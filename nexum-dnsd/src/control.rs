//! `SO_PEERCRED`-authenticated Unix domain socket control plane for `nexum-dnsd`.
//!
//! - `nexum-net` UID (or root): pushes dynamic per-interface DHCP/RDNSS servers (`SetDynamicDns`).
//! - Desktop `control_uid` (or root): queries status, toggles Captive Portal mode, flushes cache,
//!   and toggles DNS rebinding protection.

use crate::resolver::DnsEngine;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, info, warn};

const MAX_CONCURRENT_CLIENTS: usize = 8;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum DnsControlRequest {
    Status,
    EnableCaptivePortal { secs: u64 },
    DisableCaptivePortal,
    SetRebindingProtection { enabled: bool },
    SetBlocklist { enabled: bool },
    FlushCache,
    /// Sent by `nexum-netd` (`uid = nexum-net`) whenever an interface lease changes.
    SetDynamicDns {
        iface: String,
        metric: u32,
        servers: Vec<IpAddr>,
        search_domains: Vec<String>,
    },
    /// Sent by `nexum-netd` when a managed interface loses carrier or its lease expires.
    ClearDynamicDns { iface: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum DnsControlResponse {
    Status(DnsDaemonStatus),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DynamicDnsInfo {
    pub iface: String,
    pub metric: u32,
    pub servers: Vec<String>,
    pub search_domains: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DnsStatsSnapshot {
    pub queries_total: u64,
    pub queries_encrypted_dot: u64,
    #[serde(default)]
    pub queries_encrypted_doh: u64,
    pub queries_tailscale: u64,
    pub queries_lan_split: u64,
    pub queries_captive_portal: u64,
    pub blocked_rebinding: u64,
    #[serde(default)]
    pub blocked_domains: u64,
    pub upstream_errors: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsDaemonStatus {
    pub listen: String,
    pub mode: String,
    /// Active encrypted upstream transport state: `"dot"`, `"doh_fallback"`, `"dot_probe"`, or `"captive_portal"`.
    #[serde(default)]
    pub active_transport: String,
    /// Seconds until next DoT (port 853) recovery probe when in `"doh_fallback"` state (`0` otherwise).
    #[serde(default)]
    pub dot_retry_in_secs: u64,
    pub dnssec_enabled: bool,
    pub block_dns_rebinding: bool,
    #[serde(default)]
    pub blocklist_enabled: bool,
    #[serde(default)]
    pub blocklist_entries: usize,
    pub captive_portal_remaining_secs: u64,
    pub dot_upstreams: Vec<String>,
    #[serde(default)]
    pub doh_upstreams: Vec<String>,
    pub split_dns_domains: Vec<String>,
    pub dynamic_interfaces: Vec<DynamicDnsInfo>,
    pub active_lan_iface: Option<String>,
    pub landlock_abi: u32,
    pub seccomp_active: bool,
    pub stats: DnsStatsSnapshot,
}

/// Bind `/run/nexum-dnsd/control.sock` BEFORE applying Landlock/Seccomp!
pub fn bind_control_socket(
    sock_path: &PathBuf,
    allow_non_root: bool,
) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(sock_path)
        .with_context(|| format!("Failed binding DNS control socket {}", sock_path.display()))?;
    listener.set_nonblocking(true)?;
    let mode = if allow_non_root { 0o666 } else { 0o600 };
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(mode))
        .with_context(|| format!("Failed setting permissions on {}", sock_path.display()))?;
    Ok(listener)
}

pub fn spawn_control_server(
    std_listener: std::os::unix::net::UnixListener,
    control_uid: Option<u32>,
    netd_uid: Option<u32>,
    engine: Arc<DnsEngine>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = UnixListener::from_std(std_listener)?;
    info!(
        ?control_uid,
        ?netd_uid,
        "DNS control socket listening (SO_PEERCRED role-enforced)"
    );

    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));
    let handle = tokio::spawn(async move {
        loop {
            let (mut stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!("DNS control accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer_uid = match stream.peer_cred() {
                Ok(c) => c.uid(),
                Err(e) => {
                    warn!("DNS control peer_cred failed: {e}");
                    continue;
                }
            };
            let is_root = peer_uid == 0;
            let is_desktop = Some(peer_uid) == control_uid;
            let is_netd = Some(peer_uid) == netd_uid;
            if !is_root && !is_desktop && !is_netd {
                warn!(peer_uid, "SECURITY: Rejected unauthorized nexum-dnsd control peer");
                continue;
            }
            let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                continue;
            };

            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                let _permit = permit;
                let mut reader = BufReader::new(&mut stream);
                let mut line = String::new();
                let read_res = timeout(Duration::from_secs(2), async {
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
                        if buf.len() + avail.len() > 4096 {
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
                    Ok(Ok(())) => match serde_json::from_str::<DnsControlRequest>(line.trim()) {
                        Ok(req) => {
                            debug!(peer_uid, ?req, "DNS control request");
                            handle_request(&engine, req, is_root, is_desktop, is_netd).await
                        }
                        Err(e) => DnsControlResponse::Error {
                            message: format!("Invalid JSON: {e}"),
                        },
                    },
                    Ok(Err(e)) => DnsControlResponse::Error {
                        message: format!("Read error: {e}"),
                    },
                    Err(_) => DnsControlResponse::Error {
                        message: "Request timed out".into(),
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

async fn handle_request(
    engine: &DnsEngine,
    req: DnsControlRequest,
    is_root: bool,
    is_desktop: bool,
    is_netd: bool,
) -> DnsControlResponse {
    match req {
        DnsControlRequest::Status => DnsControlResponse::Status(engine.status_snapshot().await),
        DnsControlRequest::EnableCaptivePortal { secs } => {
            if !is_root && !is_desktop {
                return DnsControlResponse::Error {
                    message: "Only desktop/root may toggle Captive Portal mode".into(),
                };
            }
            if let Err(message) = engine.enable_captive_portal(secs).await {
                return DnsControlResponse::Error { message };
            }
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::DisableCaptivePortal => {
            if !is_root && !is_desktop {
                return DnsControlResponse::Error {
                    message: "Only desktop/root may toggle Captive Portal mode".into(),
                };
            }
            engine.disable_captive_portal().await;
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::SetRebindingProtection { enabled } => {
            if !is_root && !is_desktop {
                return DnsControlResponse::Error {
                    message: "Only desktop/root may change rebinding protection".into(),
                };
            }
            engine.set_rebinding_protection(enabled);
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::SetBlocklist { enabled } => {
            if !is_root && !is_desktop {
                return DnsControlResponse::Error {
                    message: "Only desktop/root may toggle DNS blocklist".into(),
                };
            }
            engine.set_blocklist_enabled(enabled);
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::FlushCache => {
            if !is_root && !is_desktop && !is_netd {
                return DnsControlResponse::Error {
                    message: "Unauthorized".into(),
                };
            }
            engine.flush_caches().await;
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::SetDynamicDns {
            iface,
            metric,
            servers,
            search_domains,
        } => {
            if !is_root && !is_netd {
                return DnsControlResponse::Error {
                    message: "Only nexum-netd/root may push dynamic DNS servers".into(),
                };
            }
            engine
                .set_dynamic_dns(iface, metric, servers, search_domains)
                .await;
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
        DnsControlRequest::ClearDynamicDns { iface } => {
            if !is_root && !is_netd {
                return DnsControlResponse::Error {
                    message: "Only nexum-netd/root may clear dynamic DNS servers".into(),
                };
            }
            engine.clear_dynamic_dns(&iface).await;
            DnsControlResponse::Status(engine.status_snapshot().await)
        }
    }
}
