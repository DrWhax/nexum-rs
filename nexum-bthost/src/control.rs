//! `SO_PEERCRED`-authenticated Unix domain socket control plane for `nexum-bthost`.
//!
//! Post Round 1 Audit invariants:
//! - Authenticates `SO_PEERCRED` BEFORE acquiring concurrency semaphore permit.
//! - Bounds request reads strictly with `AsyncReadExt::take(8193)` BEFORE `read_line` (blocks OOM!).
//! - Wraps response writes in a 2-second timeout so stalled clients cannot pin permits.

use anyhow::{Context, Result};
use nexum_ble::ble_host::BleDeviceStatus;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::timeout;
use tracing::{debug, warn};

pub const DEFAULT_BTHOST_CONTROL_SOCKET: &str = "/run/nexum-bthost/control.sock";
const MAX_CONCURRENT_CLIENTS: usize = 8;
const MAX_CONTROL_LINE_BYTES: u64 = 8192;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum BtHostRequest {
    Status,
    Connect { addr: String },
    Disconnect { addr: String },
    /// Open a pairing window for exactly one device. Pairing, link-key notification and inbound
    /// connections from any other address are refused while the window is open.
    OpenPairing { secs: u64, addr: String },
    ClosePairing,
    /// Accept or reject the pending SSP pairing confirmation for `addr` (see
    /// `BtHostStatus::pending_confirmation`). When `accept == true`, `confirm_id` and
    /// `numeric_value` MUST match the currently pending confirmation (blocks TOCTOU code swaps).
    ConfirmPairing {
        addr: String,
        accept: bool,
        #[serde(default)]
        confirm_id: Option<u64>,
        #[serde(default)]
        numeric_value: Option<u32>,
    },
    SetVolume { pct: u8 },
    StartHfpAudio { addr: String },
    StopHfpAudio,
    RemoveDevice { addr: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
#[allow(clippy::large_enum_variant)]
pub enum BtHostResponse {
    Status(BtHostStatus),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConnectedPeerSummary {
    pub addr: String,
    pub name: String,
    pub acl_handle: u16,
    pub authenticated: bool,
    pub encrypted: bool,
    pub encryption_key_size: u8,
    pub avdtp_state: String,
    pub active_codec: Option<String>,
    pub advertised_codecs: Vec<String>,
    pub avrcp_volume_pct: u8,
    pub hfp_slc_ready: bool,
    pub hfp_codec: Option<String>,
    pub sco_active: bool,
    pub battery_pct: Option<u8>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingConfirmation {
    #[serde(default)]
    pub confirm_id: u64,
    pub addr: String,
    /// Six-digit Numeric Comparison code. Only meaningful when `remote_has_display` is true: the
    /// user must check that the same code is shown on the device.
    pub numeric_value: u32,
    pub remote_has_display: bool,
    pub expires_in_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BtHostStatus {
    pub local_bd_addr: String,
    pub usb_port: String,
    pub pairing_remaining_secs: u64,
    #[serde(default)]
    pub pairing_target: Option<String>,
    /// An SSP pairing waiting for the user to accept or reject it.
    #[serde(default)]
    pub pending_confirmation: Option<PendingConfirmation>,
    pub paired_devices: Vec<String>,
    pub connected_peers: Vec<ConnectedPeerSummary>,
    pub ble_devices: Vec<BleDeviceStatus>,
    pub a2dp_frames_sent: u64,
    pub sco_frames_tx: u64,
    pub sco_frames_rx: u64,
    pub rejected_unencrypted: u64,
    pub rejected_knob: u64,
    pub landlock_abi: u32,
    pub seccomp_active: bool,
}

pub struct ControlEnvelope {
    pub request: BtHostRequest,
    pub reply: oneshot::Sender<BtHostResponse>,
}

pub fn bind_control_socket(
    path: &Path,
    allow_non_root: bool,
) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    crate::audio_ipc::remove_stale_socket(path);
    let listener = std::os::unix::net::UnixListener::bind(path)
        .with_context(|| format!("Failed binding control socket {}", path.display()))?;
    listener.set_nonblocking(true)?;
    let mode = if allow_non_root { 0o666 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

pub fn spawn_control_server(
    std_listener: std::os::unix::net::UnixListener,
    allowed_uid: Option<u32>,
    cmd_tx: mpsc::Sender<ControlEnvelope>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = UnixListener::from_std(std_listener)?;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));

    let handle = tokio::spawn(async move {
        loop {
            let stream = match listener.accept().await {
                Ok((s, _)) => s,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            // Authenticate peer UID BEFORE consuming concurrency semaphore permits!
            if let Err(e) = crate::audio_ipc::check_peer_uid(&stream, allowed_uid) {
                warn!("Control socket rejected client: {e}");
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                continue;
            };
            let tx = cmd_tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let (r, mut w) = stream.into_split();
                // Hard byte cap BEFORE read_line prevents 128M OOM DoS!
                let mut reader = BufReader::new(r.take(MAX_CONTROL_LINE_BYTES + 1));
                let mut line = String::new();
                let Ok(Ok(n)) = timeout(Duration::from_secs(2), reader.read_line(&mut line)).await
                else {
                    return;
                };
                if n == 0 || line.len() > MAX_CONTROL_LINE_BYTES as usize {
                    return;
                }
                let resp = match serde_json::from_str::<BtHostRequest>(line.trim()) {
                    Ok(req) => {
                        let (reply_tx, reply_rx) = oneshot::channel();
                        if tx
                            .send(ControlEnvelope {
                                request: req,
                                reply: reply_tx,
                            })
                            .await
                            .is_err()
                        {
                            BtHostResponse::Error {
                                message: "Daemon shutting down".into(),
                            }
                        } else {
                            timeout(Duration::from_secs(3), reply_rx)
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .unwrap_or(BtHostResponse::Error {
                                    message: "Control request timed out".into(),
                                })
                        }
                    }
                    Err(e) => BtHostResponse::Error {
                        message: format!("Invalid request: {e}"),
                    },
                };
                if let Ok(mut out) = serde_json::to_string(&resp) {
                    out.push('\n');
                    let _ = timeout(Duration::from_secs(2), async {
                        let _ = w.write_all(out.as_bytes()).await;
                        let _ = w.flush().await;
                    })
                    .await;
                }
                debug!("Handled nexum-bthost control request");
            });
        }
    });
    Ok(handle)
}
