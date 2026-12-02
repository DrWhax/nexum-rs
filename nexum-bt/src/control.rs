//! Local `SO_PEERCRED`-authenticated Unix domain socket control plane for `nexum-bt`.
//!
//! Allows an unprivileged desktop tray (`nexum-tray`) to query live firewall stats,
//! open/close pairing windows, toggle policy flags, and add/remove allowlisted MACs
//! without giving the desktop user direct access to `/dev/vhci`, `/dev/uhid`, or USB hardware.

use crate::firewall::{BdAddr, HciFirewall};
use crate::hci::ScoLinkTracker;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Semaphore};

const MAX_CONCURRENT_CONTROL_CLIENTS: usize = 8;
const MAX_ALLOWLIST_ENTRIES: usize = 256;

#[allow(dead_code)]
pub const DEFAULT_CONTROL_SOCKET: &str = "/run/nexum-bt/control.sock";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum ControlRequest {
    Status,
    /// Open a pairing window. With `addr`, only that peer may connect through it; without, the
    /// window binds to the first new peer that connects. Either way it admits one new peer.
    OpenPairing {
        secs: u64,
        #[serde(default)]
        addr: Option<String>,
    },
    ClosePairing,
    SetPolicy {
        block_a2mp: Option<bool>,
        block_connectionless: Option<bool>,
        allowlist_only: Option<bool>,
    },
    AllowAdd { addr: String },
    AllowRemove { addr: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum ControlResponse {
    Status(DaemonStatus),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub hci_id: u16,
    pub usb_port: String,
    pub firmware: String,
    pub sco_enabled: bool,
    pub sco_alt: u32,
    pub sco_mtu: usize,
    pub pairing_remaining_secs: u64,
    pub block_a2mp: bool,
    pub block_connectionless: bool,
    pub allowlist_only: bool,
    pub allowlist_enforced: bool,
    pub allowlist: Vec<String>,
    pub recent_blocked: Vec<BlockedPeerInfo>,
    pub stats: StatsSnapshot,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedPeerInfo {
    pub addr: String,
    pub reason: String,
    pub secs_ago: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StatsSnapshot {
    pub dropped_malformed: u64,
    pub dropped_a2mp: u64,
    pub dropped_connectionless: u64,
    pub dropped_unallowlisted: u64,
    pub dropped_adv_anomaly: u64,
    pub swallowed_fw_cmd_events: u64,
}

pub struct ControlContext {
    pub hci_id: u16,
    pub usb_port: String,
    pub firmware: String,
    pub sco_enabled: bool,
    pub sco_tracker: Arc<Mutex<ScoLinkTracker>>,
    pub firewall: Arc<Mutex<HciFirewall>>,
    pub allow_file: Option<PathBuf>,
}

#[cfg(unix)]
pub fn spawn_control_server(
    sock_path: PathBuf,
    allowed_uid: Option<u32>,
    ctx: Arc<ControlContext>,
) -> anyhow::Result<tokio::task::JoinHandle<()>> {
    use anyhow::Context;
    use std::os::unix::fs::PermissionsExt;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::UnixListener;
    use tokio::time::timeout;
    use tracing::{debug, info, warn};

    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::symlink_metadata(&sock_path).is_ok() {
        let _ = std::fs::remove_file(&sock_path);
    }

    let listener = UnixListener::bind(&sock_path)
        .with_context(|| format!("Failed binding control socket {}", sock_path.display()))?;

    // Socket inode allows connect(), while kernel-enforced `SO_PEERCRED` strictly gates
    // every connection to UID 0 or `allowed_uid` (prevents unauthorized local users).
    let mode = if allowed_uid.is_some() { 0o666 } else { 0o600 };
    std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed setting permissions on {}", sock_path.display()))?;

    info!(
        socket = %sock_path.display(),
        allowed_uid = ?allowed_uid,
        "Control socket listening (SO_PEERCRED enforced)"
    );

    let client_slots = Arc::new(Semaphore::new(MAX_CONCURRENT_CONTROL_CLIENTS));
    let handle = tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("Control socket accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer_uid = match stream.peer_cred() {
                Ok(cred) => cred.uid(),
                Err(e) => {
                    warn!("Control socket peer_cred failed: {e}");
                    continue;
                }
            };
            let authorized = peer_uid == 0 || Some(peer_uid) == allowed_uid;
            if !authorized {
                warn!(peer_uid, "SECURITY: Rejected unauthorized control socket peer");
                continue;
            }
            let Ok(permit) = Arc::clone(&client_slots).try_acquire_owned() else {
                warn!(peer_uid, "Control socket busy (max concurrent clients reached); dropping");
                continue;
            };

            let ctx = Arc::clone(&ctx);
            tokio::spawn(async move {
                let _permit = permit;
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                // Cap read size & time to prevent slowloris
                let read_res = timeout(Duration::from_secs(2), async {
                    let mut total = 0usize;
                    let mut buf = Vec::with_capacity(256);
                    loop {
                        let avail = reader.fill_buf().await?;
                        if avail.is_empty() {
                            break;
                        }
                        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                            buf.extend_from_slice(&avail[..pos]);
                            reader.consume(pos + 1);
                            break;
                        }
                        total += avail.len();
                        if total > 4096 {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                "Control request exceeds 4096 bytes",
                            ));
                        }
                        buf.extend_from_slice(avail);
                        let len = avail.len();
                        reader.consume(len);
                    }
                    line = String::from_utf8(buf).map_err(|_| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid UTF-8")
                    })?;
                    Ok::<(), std::io::Error>(())
                })
                .await;

                let resp = match read_res {
                    Ok(Ok(())) => match serde_json::from_str::<ControlRequest>(line.trim()) {
                        Ok(req) => {
                            debug!(peer_uid, ?req, "Control socket request");
                            handle_request(&ctx, req).await
                        }
                        Err(e) => ControlResponse::Error {
                            message: format!("Invalid request JSON: {e}"),
                        },
                    },
                    Ok(Err(e)) => ControlResponse::Error {
                        message: format!("Read error: {e}"),
                    },
                    Err(_) => ControlResponse::Error {
                        message: "Timed out reading request".into(),
                    },
                };

                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = timeout(Duration::from_secs(2), stream.write_all(out.as_bytes())).await;
                }
            });
        }
    });

    Ok(handle)
}

#[cfg(unix)]
async fn handle_request(ctx: &ControlContext, req: ControlRequest) -> ControlResponse {
    match req {
        ControlRequest::Status => ControlResponse::Status(build_status(ctx).await),
        ControlRequest::OpenPairing { secs, addr } => {
            let target = match addr.as_deref().map(BdAddr::parse).transpose() {
                Ok(t) => t,
                Err(e) => return ControlResponse::Error { message: e },
            };
            // Cap pairing window to 600s (10 min) to prevent Instant+Duration overflow panic & indefinite open pairing
            let bounded_secs = secs.min(600);
            ctx.firewall
                .lock()
                .await
                .open_pairing_window_for_addr(Duration::from_secs(bounded_secs), target);
            ControlResponse::Status(build_status(ctx).await)
        }
        ControlRequest::ClosePairing => {
            ctx.firewall.lock().await.close_pairing_window();
            ControlResponse::Status(build_status(ctx).await)
        }
        ControlRequest::SetPolicy {
            block_a2mp,
            block_connectionless,
            allowlist_only,
        } => {
            ctx.firewall
                .lock()
                .await
                .set_policy(block_a2mp, block_connectionless, allowlist_only);
            ControlResponse::Status(build_status(ctx).await)
        }
        ControlRequest::AllowAdd { addr } => match BdAddr::parse(&addr) {
            Ok(parsed) => {
                // Keep firewall lock held across persistence so concurrent AllowAdd/AllowRemove
                // calls cannot reorder writes or resurrect a removed address on disk.
                let mut fw = ctx.firewall.lock().await;
                if !fw.config().allowlist.contains(&parsed)
                    && fw.config().allowlist.len() >= MAX_ALLOWLIST_ENTRIES
                {
                    return ControlResponse::Error {
                        message: format!(
                            "Allowlist full (max {MAX_ALLOWLIST_ENTRIES} entries)"
                        ),
                    };
                }
                fw.add_allow(parsed);
                let list = fw.allowlist_sorted();
                let save_res = persist_allowlist(ctx.allow_file.as_deref(), &list);
                drop(fw);
                if let Err(e) = save_res {
                    return ControlResponse::Error {
                        message: format!("Added in memory, but failed saving allowlist file: {e}"),
                    };
                }
                ControlResponse::Status(build_status(ctx).await)
            }
            Err(e) => ControlResponse::Error { message: e },
        },
        ControlRequest::AllowRemove { addr } => match BdAddr::parse(&addr) {
            Ok(parsed) => {
                let mut fw = ctx.firewall.lock().await;
                fw.remove_allow(parsed);
                let list = fw.allowlist_sorted();
                let save_res = persist_allowlist(ctx.allow_file.as_deref(), &list);
                drop(fw);
                if let Err(e) = save_res {
                    return ControlResponse::Error {
                        message: format!("Removed in memory, but failed saving allowlist file: {e}"),
                    };
                }
                ControlResponse::Status(build_status(ctx).await)
            }
            Err(e) => ControlResponse::Error { message: e },
        },
    }
}

#[cfg(unix)]
async fn build_status(ctx: &ControlContext) -> DaemonStatus {
    let sco_alt = ctx.sco_tracker.lock().await.current_alt();
    let mut fw = ctx.firewall.lock().await;
    let pairing_remaining_secs = fw.pairing_remaining_secs();
    let cfg = fw.config().clone();
    let allowlist: Vec<String> = fw.allowlist_sorted().into_iter().map(|a| a.to_string()).collect();
    let now = Instant::now();
    let recent_blocked: Vec<BlockedPeerInfo> = fw
        .recent_blocked()
        .iter()
        .map(|b| BlockedPeerInfo {
            addr: b.addr.to_string(),
            reason: b.reason.to_string(),
            secs_ago: now.saturating_duration_since(b.at).as_secs(),
        })
        .collect();
    let stats = StatsSnapshot {
        dropped_malformed: fw.stats.dropped_malformed,
        dropped_a2mp: fw.stats.dropped_a2mp,
        dropped_connectionless: fw.stats.dropped_connectionless,
        dropped_unallowlisted: fw.stats.dropped_unallowlisted,
        dropped_adv_anomaly: fw.stats.dropped_adv_anomaly,
        swallowed_fw_cmd_events: fw.stats.swallowed_fw_cmd_events,
    };
    let allowlist_enforced =
        (cfg.allowlist_only || !cfg.allowlist.is_empty()) && pairing_remaining_secs == 0;

    DaemonStatus {
        hci_id: ctx.hci_id,
        usb_port: ctx.usb_port.clone(),
        firmware: ctx.firmware.clone(),
        sco_enabled: ctx.sco_enabled,
        sco_alt: sco_alt.alt,
        sco_mtu: sco_alt.mtu,
        pairing_remaining_secs,
        block_a2mp: cfg.block_a2mp,
        block_connectionless: cfg.block_connectionless,
        allowlist_only: cfg.allowlist_only,
        allowlist_enforced,
        allowlist,
        recent_blocked,
        stats,
    }
}

#[cfg(unix)]
fn persist_allowlist(path: Option<&std::path::Path>, list: &[BdAddr]) -> anyhow::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    let Some(path) = path else {
        return Ok(());
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut body = String::from("# Managed by nexum-bt (one BD_ADDR per line)\n");
    for addr in list {
        body.push_str(&addr.to_string());
        body.push('\n');
    }
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp.{}.{seq}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = std::fs::File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}
