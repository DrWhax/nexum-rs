//! `SO_PEERCRED`-authenticated local PCM audio IPC socket between the sandboxed
//! `nexum-bthost` system daemon and the unprivileged desktop `nexum-audio-bridge` (PipeWire).
//!
//! Post Round 1 Audit invariants:
//! - Continuous `accept()` loop cancels/replaces any prior client on reconnect (no lockup).
//! - Handles `broadcast::error::RecvError::Lagged` without killing HFP mic uplink.
//! - Fails closed on non-Linux in `check_peer_uid`.
//! - Safe stale-socket removal via `symlink_metadata` + `remove_file`.

use anyhow::{Context, Result, bail};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{broadcast, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

pub const DEFAULT_AUDIO_SOCKET: &str = "/run/nexum-bthost/audio.sock";
pub const MAX_AUDIO_FRAME_BYTES: usize = 4096;

pub const STREAM_A2DP_STEREO_PCM: u8 = 1;
pub const STREAM_HFP_DOWNLINK_PCM: u8 = 2;
pub const STREAM_HFP_UPLINK_PCM: u8 = 3;

/// Sample rate flags packed in audio IPC header byte 1 (`hdr[1]`).
pub const RATE_FLAG_48000: u8 = 0;
pub const RATE_FLAG_44100: u8 = 1;

#[derive(Debug, Clone)]
pub struct AudioPcmFrame {
    pub stream_id: u8,
    pub sample_rate_hz: u32,
    pub pcm: Vec<i16>,
}

pub fn encode_audio_frame(stream_id: u8, pcm: &[i16]) -> Vec<u8> {
    encode_audio_frame_with_rate(stream_id, 48_000, pcm)
}

pub fn encode_audio_frame_with_rate(stream_id: u8, sample_rate_hz: u32, pcm: &[i16]) -> Vec<u8> {
    let max_samples = MAX_AUDIO_FRAME_BYTES / 2;
    let slice = &pcm[..pcm.len().min(max_samples)];
    let byte_len = slice.len() * 2;
    let mut out = Vec::with_capacity(4 + byte_len);
    out.push(stream_id);
    out.push(if sample_rate_hz == 44_100 {
        RATE_FLAG_44100
    } else {
        RATE_FLAG_48000
    });
    out.extend_from_slice(&(byte_len as u16).to_le_bytes());
    for &s in slice {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

pub fn decode_audio_payload(bytes: &[u8]) -> Vec<i16> {
    bytes
        .chunks_exact(2)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect()
}

#[cfg(target_os = "linux")]
pub fn check_peer_uid(stream: &UnixStream, allowed_uid: Option<u32>) -> Result<u32> {
    let cred = stream.peer_cred().context("Failed reading SO_PEERCRED")?;
    let uid = cred.uid();
    if uid == 0 || allowed_uid == Some(uid) {
        Ok(uid)
    } else {
        bail!("Unauthorized IPC peer UID {uid}")
    }
}

#[cfg(not(target_os = "linux"))]
pub fn check_peer_uid(_stream: &UnixStream, _allowed_uid: Option<u32>) -> Result<u32> {
    bail!("SO_PEERCRED authentication is only supported on Linux")
}

pub fn remove_stale_socket(path: &Path) {
    if std::fs::symlink_metadata(path).is_ok() {
        let _ = std::fs::remove_file(path);
    }
}

pub fn bind_audio_socket(
    path: &Path,
    allow_non_root: bool,
) -> Result<std::os::unix::net::UnixListener> {
    use std::os::unix::fs::PermissionsExt;

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    remove_stale_socket(path);
    let listener = std::os::unix::net::UnixListener::bind(path)
        .with_context(|| format!("Failed binding audio IPC socket {}", path.display()))?;
    listener.set_nonblocking(true)?;
    let mode = if allow_non_root { 0o666 } else { 0o600 };
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub fn spawn_audio_server(
    std_listener: std::os::unix::net::UnixListener,
    allowed_uid: Option<u32>,
    pcm_in_tx: mpsc::Sender<AudioPcmFrame>,
    mic_out_tx: broadcast::Sender<Vec<u8>>,
) -> Result<JoinHandle<()>> {
    let listener = UnixListener::from_std(std_listener)?;
    let handle = tokio::spawn(async move {
        let mut active_client: Option<AbortOnDrop> = None;
        loop {
            let stream = match listener.accept().await {
                Ok((s, _)) => s,
                Err(_) => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    continue;
                }
            };
            match check_peer_uid(&stream, allowed_uid) {
                Ok(uid) => info!(uid, "Accepted nexum-audio-bridge PipeWire connection"),
                Err(e) => {
                    warn!("{e}");
                    continue;
                }
            }
            // Preempt any stale/prior client task cleanly so reconnects never leak FDs or interleave PCM!
            active_client.take();

            let (mut reader, mut writer) = stream.into_split();
            let mut mic_rx = mic_out_tx.subscribe();
            let pcm_tx = pcm_in_tx.clone();
            // Run reader & writer inline inside select! (no detached child tasks!) so aborting
            // `client_task` or EOF on either half immediately closes the socket FD.
            let client_task = tokio::spawn(async move {
                let writer_fut = async move {
                    loop {
                        match mic_rx.recv().await {
                            Ok(frame) => {
                                if writer.write_all(&frame).await.is_err() {
                                    break;
                                }
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                debug!(skipped, "HFP mic uplink lagged; resuming live stream");
                                continue;
                            }
                            Err(broadcast::error::RecvError::Closed) => break,
                        }
                    }
                };

                let reader_fut = async move {
                    let mut hdr = [0u8; 4];
                    let mut body = vec![0u8; MAX_AUDIO_FRAME_BYTES];
                    loop {
                        if reader.read_exact(&mut hdr).await.is_err() {
                            break;
                        }
                        let stream_id = hdr[0];
                        let rate_hz = if hdr[1] == RATE_FLAG_44100 {
                            44_100
                        } else {
                            48_000
                        };
                        let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                        let align = if stream_id == STREAM_A2DP_STEREO_PCM { 4 } else { 2 };
                        if len == 0 || len > MAX_AUDIO_FRAME_BYTES || (len % align) != 0 {
                            debug!(len, stream_id, "Dropping malformed/misaligned audio IPC frame");
                            break;
                        }
                        if reader.read_exact(&mut body[..len]).await.is_err() {
                            break;
                        }
                        let pcm = decode_audio_payload(&body[..len]);
                        let _ = pcm_tx.try_send(AudioPcmFrame {
                            stream_id,
                            sample_rate_hz: rate_hz,
                            pcm,
                        });
                    }
                    debug!("nexum-audio-bridge disconnected");
                };

                tokio::select! {
                    _ = reader_fut => {}
                    _ = writer_fut => {}
                }
            });

            active_client = Some(AbortOnDrop(client_task));
        }
    });
    Ok(handle)
}
