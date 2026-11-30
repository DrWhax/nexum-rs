//! `nexum-audio-bridge` — unprivileged desktop-session PipeWire bridge for `nexum-bthost`.
//!
//! Post Round 1 Audit invariants:
//! - Splits capture (`pw-cat --record -> sock_w`) and playback (`sock_r -> pw-cat --playback`)
//!   into two independent tasks (100% eliminates non-cancel-safe `read_exact` inside `select!`!).
//! - Uses fixed `/usr/bin/pw-cat` (no `PATH` hijacking).
//! - Validates `--sink-name` (`[A-Za-z0-9._-]`, non-empty, no leading `-`) and `--rate` (`44100|48000`).
//! - Verifies daemon peer UID via `SO_PEERCRED` (must be root or `nexum-bt`).
//! - Rejects odd-length PCM payloads to prevent S16LE channel misalignment.

use anyhow::{Result, bail};
use clap::Parser;
use nexum_bthost::audio_ipc::{
    DEFAULT_AUDIO_SOCKET, MAX_AUDIO_FRAME_BYTES, STREAM_A2DP_STEREO_PCM, STREAM_HFP_UPLINK_PCM,
    decode_audio_payload, encode_audio_frame_with_rate,
};
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::process::Command;
use tracing::{info, warn};

const PW_CAT_BIN: &str = "/usr/bin/pw-cat";

#[derive(Parser, Debug)]
#[command(
    name = "nexum-audio-bridge",
    about = "Unprivileged PipeWire <-> nexum-bthost PCM audio bridge"
)]
struct Args {
    /// Path to `nexum-bthost` `SO_PEERCRED`-authenticated audio socket
    #[arg(long, default_value = DEFAULT_AUDIO_SOCKET)]
    audio_socket: PathBuf,

    /// PipeWire sink/target name to record stereo A2DP output from
    #[arg(long, default_value = "nexum-bt-sink")]
    sink_name: String,

    /// PipeWire target for the HFP mic uplink stream (e.g. a virtual source's input). When unset,
    /// headset mic audio is dropped instead of being played on the default output device.
    #[arg(long)]
    mic_target: Option<String>,

    /// Stereo A2DP sample rate in Hz (48000 or 44100)
    #[arg(long, default_value_t = 48000)]
    rate: u32,
}

fn validate_pw_target(name: &str) -> Result<&str> {
    if name.is_empty()
        || name.len() > 64
        || name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        bail!("Invalid PipeWire target name '{name}'");
    }
    Ok(name)
}

#[cfg(target_os = "linux")]
fn verify_bthost_server_cred(stream: &UnixStream) -> Result<()> {
    let cred = stream.peer_cred()?;
    let uid = cred.uid();
    if uid == 0 {
        return Ok(());
    }
    // Resolve `nexum-bt` UID cleanly via getpwnam
    let cname = std::ffi::CString::new("nexum-bt").unwrap();
    let pw = unsafe { libc::getpwnam(cname.as_ptr()) };
    if !pw.is_null() && unsafe { (*pw).pw_uid } == uid {
        return Ok(());
    }
    bail!("Refusing audio IPC server running as unexpected UID {uid} (expected root or nexum-bt)");
}

#[cfg(not(target_os = "linux"))]
fn verify_bthost_server_cred(_stream: &UnixStream) -> Result<()> {
    bail!("SO_PEERCRED server verification is only supported on Linux")
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_target(false).init();
    let args = Args::parse();

    let sink_name = validate_pw_target(&args.sink_name)?.to_string();
    let mic_target = match &args.mic_target {
        Some(t) => Some(validate_pw_target(t)?.to_string()),
        None => None,
    };
    if args.rate != 48_000 && args.rate != 44_100 {
        bail!("Unsupported --rate {} (expected 48000 or 44100)", args.rate);
    }

    info!(
        socket = %args.audio_socket.display(),
        sink = %sink_name,
        rate = args.rate,
        "Starting nexum-audio-bridge (PipeWire <-> nexum-bthost)"
    );

    loop {
        let stream = match UnixStream::connect(&args.audio_socket).await {
            Ok(s) => s,
            Err(_) => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if let Err(e) = verify_bthost_server_cred(&stream) {
            warn!("{e}");
            tokio::time::sleep(Duration::from_secs(5)).await;
            continue;
        }
        info!("Connected to authenticated nexum-bthost audio IPC");

        let (mut sock_r, mut sock_w) = stream.into_split();

        let mut rec_child = match Command::new(PW_CAT_BIN)
            .args([
                "--record",
                "--raw",
                "--format",
                "s16",
                "--rate",
                &args.rate.to_string(),
                "--channels",
                "2",
                "--latency",
                "20ms",
                "-P",
                // Never fall back to the default sink's monitor if `--sink-name` is missing:
                // that would silently capture ALL desktop audio for Bluetooth.
                "stream.capture.sink=true media.name=nexum-bt-a2dp node.dont-fallback=true node.dont-reconnect=true",
                "--target",
                &sink_name,
                "-",
            ])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                warn!(err = %e, "Failed launching {PW_CAT_BIN} --record; retrying in 3s");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
        };
        let mut rec_stdout = rec_child.stdout.take().expect("piped stdout");

        // HFP uplink audio comes from the remote headset: only play it into an explicitly configured
        // target (never the default sink, where a headset could play arbitrary audio out of the
        // PC speakers), and never let PipeWire fall back to another node.
        let mut play_child = None;
        if let Some(ref mt) = mic_target {
            let mut play_cmd = Command::new(PW_CAT_BIN);
            play_cmd.args([
                "--playback",
                "--raw",
                "--format",
                "s16",
                "--rate",
                "16000",
                "--channels",
                "1",
                "--latency",
                "20ms",
                "-P",
                "media.name=nexum-bt-hfp-mic node.dont-fallback=true node.dont-reconnect=true",
            ]);
            play_cmd.args(["--target", mt]);
            play_cmd
                .arg("-")
                .stdin(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            play_child = play_cmd.spawn().ok();
        }
        let mut play_stdin = play_child.as_mut().and_then(|c| c.stdin.take());

        // Two completely independent tasks -> `read_exact` is NEVER cancelled mid-frame!
        let rate_hz = args.rate;
        let mut capture_task = tokio::spawn(async move {
            let mut rec_buf = [0u8; 512];
            loop {
                if rec_stdout.read_exact(&mut rec_buf).await.is_err() {
                    break;
                }
                let pcm = decode_audio_payload(&rec_buf);
                let wire = encode_audio_frame_with_rate(STREAM_A2DP_STEREO_PCM, rate_hz, &pcm);
                if sock_w.write_all(&wire).await.is_err() {
                    break;
                }
            }
        });

        let mut uplink_task = tokio::spawn(async move {
            let mut hdr = [0u8; 4];
            let mut mic_buf = vec![0u8; MAX_AUDIO_FRAME_BYTES];
            loop {
                if sock_r.read_exact(&mut hdr).await.is_err() {
                    break;
                }
                let sid = hdr[0];
                let len = u16::from_le_bytes([hdr[2], hdr[3]]) as usize;
                if len == 0 || len > MAX_AUDIO_FRAME_BYTES || (len % 2) != 0 {
                    break;
                }
                if sock_r.read_exact(&mut mic_buf[..len]).await.is_err() {
                    break;
                }
                if sid == STREAM_HFP_UPLINK_PCM
                    && let Some(stdin) = play_stdin.as_mut()
                    && stdin.write_all(&mic_buf[..len]).await.is_err()
                {
                    break;
                }
            }
        });

        let mut should_exit = false;
        tokio::select! {
            _ = &mut capture_task => {}
            _ = &mut uplink_task => {}
            _ = tokio::signal::ctrl_c() => {
                should_exit = true;
            }
        }
        // Deterministically abort both tasks and reap both pw-cat children (zero detached tasks / zombies!)
        capture_task.abort();
        uplink_task.abort();
        let _ = rec_child.kill().await;
        let _ = rec_child.wait().await;
        if let Some(mut p) = play_child {
            let _ = p.kill().await;
            let _ = p.wait().await;
        }
        if should_exit {
            return Ok(());
        }
        warn!("Audio IPC or pw-cat closed; reconnecting in 2s...");
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
