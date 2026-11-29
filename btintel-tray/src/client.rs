//! Blocking Unix-socket client for `btintel-vhci`, Travel Mode telemetry reader,
//! and Polkit-authorized `systemctl` mode switcher.

use anyhow::{Context, Result, bail};
use btintel_vhci::control::{ControlRequest, ControlResponse, DaemonStatus};
use iwlwifi_vfio::control::{
    DEFAULT_WIFI_CONTROL_SOCKET, DEFAULT_WIFI_STATUS_FILE, WifiControlRequest, WifiControlResponse,
    WifiDaemonStatus,
};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_millis(1500);
pub const DEFAULT_BLE_STATUS_FILE: &str = "/run/btintel-ble-uhid/status.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackMode {
    VhciFirewall,
    KernelFreeBle,
    Stopped,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BleUhidStatus {
    pub state: String,
    pub target_addr: String,
    pub device_name: String,
    pub usb_port: String,
    pub mouse_only: bool,
    pub report_map_sha256: Option<String>,
    pub connected: bool,
    pub reports_forwarded: u64,
}

pub fn send_request(sock_path: &Path, req: &ControlRequest) -> Result<DaemonStatus> {
    let mut stream = UnixStream::connect(sock_path)
        .with_context(|| format!("Cannot connect to {}", sock_path.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    let write_res = stream.write_all(wire.as_bytes()).and_then(|_| stream.flush());
    // Scrub serialized JSON request buffer (may contain Wi-Fi passphrase) immediately after send
    unsafe {
        for b in wire.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    write_res?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    match serde_json::from_str::<ControlResponse>(line.trim())
        .with_context(|| format!("Invalid response from daemon: '{}'", line.trim()))?
    {
        ControlResponse::Status(s) => Ok(s),
        ControlResponse::Error { message } => bail!("{message}"),
    }
}

pub fn read_ble_status() -> Option<BleUhidStatus> {
    let txt = std::fs::read_to_string(DEFAULT_BLE_STATUS_FILE).ok()?;
    serde_json::from_str(&txt).ok()
}

pub fn detect_stack_mode() -> StackMode {
    if is_service_active("btintel-vhci.service") {
        StackMode::VhciFirewall
    } else if is_service_active("btintel-ble-uhid.service") {
        StackMode::KernelFreeBle
    } else {
        StackMode::Stopped
    }
}

pub fn is_service_active(unit: &str) -> bool {
    Command::new("systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("systemctl")
        .args(args)
        .output()
        .with_context(|| format!("Failed executing systemctl {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            if stderr.is_empty() {
                format!("exit {:?}", out.status.code())
            } else {
                stderr
            }
        );
    }
    Ok(())
}

/// Switch between Full Mode (`btintel-vhci` + `bluetooth.service`) and
/// Travel Mode (`btintel-ble-uhid`, zero `bluetooth.ko` / zero `bluetoothd`).
/// Authorized seamlessly via `/etc/polkit-1/rules.d/50-btintel-mode.rules`
/// with zero `pkexec` root shells or password prompts.
pub fn switch_mode(target: StackMode) -> Result<()> {
    match target {
        StackMode::VhciFirewall => {
            let _ = run_systemctl(&["stop", "btintel-ble-uhid.service"]);
            run_systemctl(&["start", "btintel-vhci.service", "bluetooth.service"])?;
        }
        StackMode::KernelFreeBle => {
            let _ = run_systemctl(&["stop", "bluetooth.service", "btintel-vhci.service"]);
            run_systemctl(&["start", "btintel-ble-uhid.service"])?;
        }
        StackMode::Stopped => {
            let _ = run_systemctl(&[
                "stop",
                "bluetooth.service",
                "btintel-vhci.service",
                "btintel-ble-uhid.service",
            ]);
        }
    }
    Ok(())
}

pub fn send_wifi_request(req: &WifiControlRequest) -> Result<WifiDaemonStatus> {
    let sock = Path::new(DEFAULT_WIFI_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("Cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    let write_res = stream.write_all(wire.as_bytes()).and_then(|_| stream.flush());
    // Scrub serialized JSON request buffer (may contain Wi-Fi passphrase) immediately after send
    unsafe {
        for b in wire.as_bytes_mut() {
            std::ptr::write_volatile(b, 0);
        }
    }
    write_res?;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    let resp: WifiControlResponse = serde_json::from_str(line.trim())
        .with_context(|| format!("Invalid Wi-Fi daemon response: '{}'", line.trim()))?;
    if !resp.ok {
        bail!("{}", resp.error.unwrap_or_else(|| "Wi-Fi command failed".into()));
    }
    Ok(resp.status)
}

pub fn read_wifi_status() -> Option<WifiDaemonStatus> {
    if let Ok(st) = send_wifi_request(&WifiControlRequest::Status) {
        return Some(st);
    }
    let txt = std::fs::read_to_string(DEFAULT_WIFI_STATUS_FILE).ok()?;
    serde_json::from_str(&txt).ok()
}

pub fn set_wifi_service(enable: bool) -> Result<()> {
    if enable {
        run_systemctl(&["start", "iwlwifi-vfio-prep.service", "iwlwifi-vfio.service"])
    } else {
        run_systemctl(&["stop", "iwlwifi-vfio.service"])
    }
}

pub fn read_iface_ipv4(iface: &str) -> Option<String> {
    let out = Command::new("ip")
        .args(["-4", "-o", "addr", "show", "dev", iface])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .skip_while(|&tok| tok != "inet")
        .nth(1)
        .map(|s| s.to_string())
}
