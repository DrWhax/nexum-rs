//! `SO_PEERCRED`-authenticated Unix domain socket control plane for `nexum-eth`.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tracing::{debug, warn};

pub const DEFAULT_ETH_CONTROL_SOCKET: &str = "/run/nexum-eth/control.sock";
const MAX_CONCURRENT_CLIENTS: usize = 8;
const MAX_CONTROL_LINE_BYTES: usize = 4096;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum EthControlRequest {
    Status,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum EthControlResponse {
    Status(EthDaemonStatus),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EthDaemonStatus {
    pub tap_iface: String,
    pub mac_addr: String,
    pub usb_port: String,
    pub vid_pid: String,
    pub product: String,
    #[serde(default)]
    pub protocol: String,
    pub link_up: bool,
    pub speed_mbps: u32,
    pub rx_frames: u64,
    pub tx_frames: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub tx_drops: u64,
    pub uptime_secs: u64,
    pub landlock_abi: u32,
    pub seccomp_active: bool,
}

pub struct EthRuntimeMetrics {
    pub tap_iface: String,
    pub mac_addr: String,
    pub usb_port: String,
    pub vid_pid: String,
    pub product: String,
    pub protocol: String,
    pub started_at: Instant,
    pub link_up: AtomicBool,
    pub speed_mbps: AtomicU32,
    pub rx_frames: AtomicU64,
    pub tx_frames: AtomicU64,
    pub rx_bytes: AtomicU64,
    pub tx_bytes: AtomicU64,
    pub tx_drops: AtomicU64,
    pub landlock_abi: AtomicU32,
    pub seccomp_active: AtomicBool,
}

impl EthRuntimeMetrics {
    pub fn snapshot(&self) -> EthDaemonStatus {
        EthDaemonStatus {
            tap_iface: self.tap_iface.clone(),
            mac_addr: self.mac_addr.clone(),
            usb_port: self.usb_port.clone(),
            vid_pid: self.vid_pid.clone(),
            product: self.product.clone(),
            protocol: self.protocol.clone(),
            link_up: self.link_up.load(Ordering::Relaxed),
            speed_mbps: self.speed_mbps.load(Ordering::Relaxed),
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            tx_frames: self.tx_frames.load(Ordering::Relaxed),
            rx_bytes: self.rx_bytes.load(Ordering::Relaxed),
            tx_bytes: self.tx_bytes.load(Ordering::Relaxed),
            tx_drops: self.tx_drops.load(Ordering::Relaxed),
            uptime_secs: self.started_at.elapsed().as_secs(),
            landlock_abi: self.landlock_abi.load(Ordering::Relaxed),
            seccomp_active: self.seccomp_active.load(Ordering::Relaxed),
        }
    }
}

/// Bind `/run/nexum-eth/control.sock` BEFORE applying Landlock/Seccomp!
pub fn bind_control_socket(
    sock_path: &Path,
    allow_non_root: bool,
) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::symlink_metadata(sock_path).is_ok() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(sock_path)
        .with_context(|| format!("Failed binding nexum-eth control socket {}", sock_path.display()))?;
    listener.set_nonblocking(true)?;
    let mode = if allow_non_root { 0o666 } else { 0o600 };
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

pub fn spawn_control_server(
    std_listener: std::os::unix::net::UnixListener,
    control_uid: Option<u32>,
    metrics: Arc<EthRuntimeMetrics>,
) -> Result<tokio::task::JoinHandle<()>> {
    let listener = UnixListener::from_std(std_listener)?;
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_CLIENTS));

    Ok(tokio::spawn(async move {
        let mut last_reject_log: Option<std::time::Instant> = None;
        let mut suppressed_rejects: u64 = 0;
        loop {
            let (stream, _) = match listener.accept().await {
                Ok(v) => v,
                Err(e) => {
                    warn!(err = %e, "nexum-eth control accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let peer_uid = match stream.peer_cred() {
                Ok(cred) => cred.uid(),
                Err(_) => continue,
            };
            let allowed = peer_uid == 0 || control_uid.is_some_and(|u| peer_uid == u);
            if !allowed {
                let should_log = last_reject_log
                    .map(|t| t.elapsed() >= Duration::from_secs(5))
                    .unwrap_or(true);
                if should_log {
                    warn!(
                        peer_uid,
                        suppressed = suppressed_rejects,
                        "SECURITY: Rejected unauthorized nexum-eth control peer"
                    );
                    last_reject_log = Some(std::time::Instant::now());
                    suppressed_rejects = 0;
                } else {
                    suppressed_rejects = suppressed_rejects.saturating_add(1);
                }
                // Brief sleep yields the single-threaded Tokio runtime back to USB packet forwarding.
                tokio::time::sleep(Duration::from_millis(5)).await;
                continue;
            }
            let Ok(permit) = Arc::clone(&sem).try_acquire_owned() else {
                continue;
            };
            let m = Arc::clone(&metrics);
            tokio::spawn(async move {
                let _permit = permit;
                let (r, mut w) = stream.into_split();
                let mut reader = BufReader::new(r.take((MAX_CONTROL_LINE_BYTES + 1) as u64));
                let mut line = String::new();
                if let Ok(Ok(n)) = timeout(Duration::from_secs(2), reader.read_line(&mut line)).await
                    && n > 0
                    && n <= MAX_CONTROL_LINE_BYTES
                {
                    let resp = match serde_json::from_str::<EthControlRequest>(line.trim()) {
                        Ok(EthControlRequest::Status) => {
                            debug!(peer_uid, "Served nexum-eth status");
                            EthControlResponse::Status(m.snapshot())
                        }
                        Err(e) => EthControlResponse::Error {
                            message: format!("Invalid request: {e}"),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_vec(&resp) {
                        out.push(b'\n');
                        let _ = timeout(Duration::from_secs(2), w.write_all(&out)).await;
                    }
                }
            });
        }
    }))
}
