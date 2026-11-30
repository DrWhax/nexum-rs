//! Blocking Unix-socket client for `nexum-bt`, `nexum-wifi`, `nexum-netd`, `nexum-dnsd`,
//! Travel Mode telemetry reader, and Polkit-authorized `systemctl` mode switcher.

use anyhow::{Context, Result, bail};
use nexum_bt::control::{ControlRequest, ControlResponse, DaemonStatus};
use nexum_dnsd::config::DEFAULT_DNS_CONTROL_SOCKET;
use nexum_dnsd::control::{DnsControlRequest, DnsControlResponse, DnsDaemonStatus};
use nexum_eth::control::{
    DEFAULT_ETH_CONTROL_SOCKET, EthControlRequest, EthControlResponse, EthDaemonStatus,
};
use nexum_netd::config::DEFAULT_NET_CONTROL_SOCKET;
use nexum_netd::ipc::{NetControlRequest, NetControlResponse, NetDaemonStatus};
use nexum_wifi::control::{
    DEFAULT_WIFI_CONTROL_SOCKET, DEFAULT_WIFI_STATUS_FILE, WifiControlRequest, WifiControlResponse,
    WifiDaemonStatus,
};
use serde::Deserialize;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_millis(1500);
pub const DEFAULT_BLE_STATUS_FILE: &str = "/run/nexum-ble/status.json";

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
    if is_service_active("nexum-bt.service") {
        StackMode::VhciFirewall
    } else if is_service_active("nexum-ble.service") {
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

/// Switch between Full Mode (`nexum-bt` + `bluetooth.service`) and
/// Travel Mode (`nexum-ble`, zero `bluetooth.ko` / zero `bluetoothd`).
/// Authorized seamlessly via `/etc/polkit-1/rules.d/50-nexum-polkit.rules`
/// with zero `pkexec` root shells or password prompts.
pub fn switch_mode(target: StackMode) -> Result<()> {
    match target {
        StackMode::VhciFirewall => {
            let _ = run_systemctl(&["stop", "nexum-ble.service"]);
            run_systemctl(&["start", "nexum-bt.service", "bluetooth.service"])?;
        }
        StackMode::KernelFreeBle => {
            let _ = run_systemctl(&["stop", "bluetooth.service", "nexum-bt.service"]);
            run_systemctl(&["start", "nexum-ble.service"])?;
        }
        StackMode::Stopped => {
            let _ = run_systemctl(&[
                "stop",
                "bluetooth.service",
                "nexum-bt.service",
                "nexum-ble.service",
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
        run_systemctl(&["start", "nexum-wifi-prep.service", "nexum-wifi.service"])
    } else {
        run_systemctl(&["stop", "nexum-wifi.service"])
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

pub fn send_netd_request(req: &NetControlRequest) -> Result<NetDaemonStatus> {
    let sock = Path::new(DEFAULT_NET_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("Cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    stream.write_all(wire.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream).take(65_536);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    match serde_json::from_str::<NetControlResponse>(line.trim())
        .with_context(|| format!("Invalid nexum-netd response: '{}'", line.trim()))?
    {
        NetControlResponse::Status(s) => Ok(s),
        NetControlResponse::Error { message } => bail!("{message}"),
    }
}

pub fn send_dnsd_request(req: &DnsControlRequest) -> Result<DnsDaemonStatus> {
    let sock = Path::new(DEFAULT_DNS_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("Cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    stream.write_all(wire.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream).take(65_536);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    match serde_json::from_str::<DnsControlResponse>(line.trim())
        .with_context(|| format!("Invalid nexum-dnsd response: '{}'", line.trim()))?
    {
        DnsControlResponse::Status(s) => Ok(s),
        DnsControlResponse::Error { message } => bail!("{message}"),
    }
}

pub fn read_eth_status() -> Option<EthDaemonStatus> {
    let sock = Path::new(DEFAULT_ETH_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock).ok()?;
    stream.set_read_timeout(Some(IO_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(IO_TIMEOUT)).ok()?;
    let mut wire = serde_json::to_string(&EthControlRequest::Status).ok()?;
    wire.push('\n');
    stream.write_all(wire.as_bytes()).ok()?;
    stream.flush().ok()?;
    let mut reader = BufReader::new(stream).take(65_536);
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    match serde_json::from_str::<EthControlResponse>(line.trim()).ok()? {
        EthControlResponse::Status(s) => Some(s),
        EthControlResponse::Error { .. } => None,
    }
}

/// Strictly validate an untrusted RFC 8910 Captive Portal URL before passing it to `xdg-open`.
/// Allows ONLY `https://` or `http://` with no control characters or whitespace.
pub fn validate_portal_url(url: &str) -> Result<&str> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        bail!("Invalid captive portal URL length");
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        bail!("Refusing non-HTTP(S) captive portal URL scheme");
    }
    if trimmed
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        bail!("Refusing captive portal URL containing control characters or whitespace");
    }
    Ok(trimmed)
}

/// One-click Captive Portal login helper: validates the RFC 8910 URL, enables time-bounded
/// `nexum-dnsd` captive portal mode, and opens the login page via `xdg-open` (zero shell).
pub fn open_captive_portal(url: &str, secs: u64) -> Result<DnsDaemonStatus> {
    let clean = validate_portal_url(url)?;
    let st = send_dnsd_request(&DnsControlRequest::EnableCaptivePortal { secs })?;
    Command::new("xdg-open")
        .arg(clean)
        .spawn()
        .with_context(|| format!("Enabled captive DNS mode, but failed launching xdg-open for {clean}"))?;
    Ok(st)
}

/// Immediately exit Captive Portal mode, flush temporary LAN DNS entries, and optionally renew
/// the interface lease so encrypted DoT + DNSSEC resumes cleanly.
pub fn finish_captive_portal(iface: Option<&str>) -> Result<DnsDaemonStatus> {
    let _ = send_dnsd_request(&DnsControlRequest::DisableCaptivePortal)?;
    let st = send_dnsd_request(&DnsControlRequest::FlushCache)?;
    if let Some(ifname) = iface {
        let _ = send_netd_request(&NetControlRequest::Renew {
            iface: ifname.to_string(),
        });
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portal_url_validation_allows_http_https_and_rejects_dangerous_schemes() {
        assert_eq!(
            validate_portal_url("https://portal.hotel.example/login?id=42").unwrap(),
            "https://portal.hotel.example/login?id=42"
        );
        assert_eq!(
            validate_portal_url("http://192.168.10.1/captive").unwrap(),
            "http://192.168.10.1/captive"
        );
        assert!(validate_portal_url("file:///etc/passwd").is_err());
        assert!(validate_portal_url("javascript:alert(1)").is_err());
        assert!(validate_portal_url("https://portal.example/a\nb").is_err());
        assert!(validate_portal_url("https://portal.example/a b").is_err());
        assert!(validate_portal_url("").is_err());
    }
}
