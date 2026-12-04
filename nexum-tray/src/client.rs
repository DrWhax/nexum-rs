//! Blocking Unix-socket client for `nexum-bt`, `nexum-wifi`, `nexum-netd`, `nexum-dnsd`,
//! Travel Mode telemetry reader, and Polkit-authorized `systemctl` mode switcher.

use anyhow::{Context, Result, bail};
use nexum_bt::control::{ControlRequest, ControlResponse, DaemonStatus};
use nexum_bthost::control::{
    BtHostRequest, BtHostResponse, BtHostStatus, DEFAULT_BTHOST_CONTROL_SOCKET,
};
use nexum_dnsd::config::DEFAULT_DNS_CONTROL_SOCKET;
use nexum_dnsd::control::{DnsControlRequest, DnsControlResponse, DnsDaemonStatus};
use nexum_eth::control::{
    DEFAULT_ETH_CONTROL_SOCKET, EthControlRequest, EthControlResponse, EthDaemonStatus,
};
use nexum_netd::config::DEFAULT_NET_CONTROL_SOCKET;
use nexum_netd::ipc::{
    NetControlRequest, NetControlResponse, NetDaemonStatus, sanitize_captive_portal_url,
    sanitize_display,
};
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
const MAX_IPC_RESPONSE_BYTES: u64 = 262_144;
const MAX_STATUS_FILE_BYTES: u64 = 65_536;
pub const DEFAULT_BLE_STATUS_FILE: &str = "/run/nexum-ble/status.json";

/// Safely read a small local status JSON file using `O_NOFOLLOW`, regular-file check, and hard byte cap.
fn read_bounded_file(path: &str, max_bytes: u64) -> Option<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let mut buf = String::new();
    file.take(max_bytes + 1).read_to_string(&mut buf).ok()?;
    if buf.len() as u64 > max_bytes {
        return None;
    }
    Some(buf)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StackMode {
    /// `nexum-bt` firewall + kernel BlueZ (Full Mode)
    VhciFirewall,
    /// `nexum-ble` kernel-free BLE HID host (Travel Mode)
    KernelFreeBle,
    /// `nexum-bthost` kernel-free dual-mode host: Classic audio (A2DP/HFP) + BLE HID
    BtHost,
    /// Every Bluetooth stack unit (including `bluetooth.service`) is inactive or failed.
    Stopped,
    /// Unknown / transitioning: a `systemctl` query failed, a stack unit is activating
    /// (incl. auto-restart) or deactivating, or `bluetooth.service` runs without `nexum-bt`.
    /// Never treated as "off".
    Unknown,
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

    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *wire, req)?;
    wire.push(b'\n');
    stream.write_all(&wire)?;
    stream.flush()?;
    drop(wire);

    let mut reader = BufReader::new(stream).take(MAX_IPC_RESPONSE_BYTES);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    match serde_json::from_str::<ControlResponse>(line.trim()).with_context(|| {
        format!(
            "Invalid response from daemon: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })? {
        ControlResponse::Status(s) => Ok(s),
        ControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 160)),
    }
}

pub fn read_ble_status() -> Option<BleUhidStatus> {
    let txt = read_bounded_file(DEFAULT_BLE_STATUS_FILE, MAX_STATUS_FILE_BYTES)?;
    serde_json::from_str(&txt).ok()
}

/// Every Bluetooth stack service; "Bluetooth off" stops all of them.
const BT_STACK_UNITS: [&str; 4] = [
    "nexum-bthost.service",
    "nexum-bt.service",
    "nexum-ble.service",
    "bluetooth.service",
];

/// Parse `systemctl show -p LoadState -p ActiveState` output (`Key=Value` lines, any order).
fn parse_unit_state(unit: &str, out: &str) -> Result<(String, String)> {
    let (mut load, mut active) = (None, None);
    for line in out.lines() {
        match line.split_once('=') {
            Some(("LoadState", v)) => load = Some(v.trim().to_owned()),
            Some(("ActiveState", v)) => active = Some(v.trim().to_owned()),
            _ => {}
        }
    }
    let load = load.with_context(|| format!("systemctl show {unit}: no LoadState"))?;
    let active = active.with_context(|| format!("systemctl show {unit}: no ActiveState"))?;
    Ok((load, active))
}

/// Fallible `(LoadState, ActiveState)` query. Any failure is an error, never "inactive".
pub fn unit_state(unit: &str) -> Result<(String, String)> {
    let o = Command::new("/usr/bin/systemctl")
        .env("LC_ALL", "C")
        .args(["show", "-p", "LoadState", "-p", "ActiveState", unit])
        .output()
        .with_context(|| format!("Failed executing /usr/bin/systemctl show {unit}"))?;
    if !o.status.success() {
        bail!("systemctl show {unit} failed ({})", o.status);
    }
    parse_unit_state(unit, &String::from_utf8_lossy(&o.stdout))
}

/// Stop a unit unless it is both inactive and not installed (`systemctl stop` exits 5 for
/// not-loaded units). Units in activating/auto-restart/deactivating are stopped too.
fn unit_must_stop((load, active): &(String, String)) -> bool {
    active != "inactive" || load == "loaded" || load == "masked"
}

fn unit_stopped_ok((_, active): &(String, String)) -> bool {
    active == "inactive" || active == "failed"
}

/// Map the ActiveStates of [`BT_STACK_UNITS`] (same order) to a [`StackMode`].
fn stack_mode_from_states(states: &[&str; 4]) -> StackMode {
    let mut running = [false; 4];
    for (i, st) in states.iter().enumerate() {
        match *st {
            "active" | "reloading" | "refreshing" => running[i] = true,
            "inactive" | "failed" => {}
            // activating (incl. auto-restart), deactivating, maintenance, anything new
            _ => return StackMode::Unknown,
        }
    }
    match running {
        // `nexum-bthost` conflicts with the other stacks, so check it first.
        [true, ..] => StackMode::BtHost,
        [false, true, ..] => StackMode::VhciFirewall,
        [false, false, true, _] => StackMode::KernelFreeBle,
        // bluetoothd without nexum-bt: Bluetooth is not off, but it is no nexum mode either.
        [false, false, false, true] => StackMode::Unknown,
        [false, false, false, false] => StackMode::Stopped,
    }
}

/// Current Bluetooth stack. Query failures and transitional states map to
/// [`StackMode::Unknown`], never to [`StackMode::Stopped`].
pub fn detect_stack_mode() -> StackMode {
    let mut states: [String; 4] = Default::default();
    for (slot, unit) in states.iter_mut().zip(BT_STACK_UNITS) {
        match unit_state(unit) {
            Ok((_, active)) => *slot = active,
            Err(_) => return StackMode::Unknown,
        }
    }
    stack_mode_from_states(&[
        states[0].as_str(),
        states[1].as_str(),
        states[2].as_str(),
        states[3].as_str(),
    ])
}

pub fn is_service_active(unit: &str) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_systemctl(args: &[&str]) -> Result<()> {
    let out = Command::new("/usr/bin/systemctl")
        .args(args)
        .output()
        .with_context(|| format!("Failed executing /usr/bin/systemctl {:?}", args))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "systemctl {} failed: {}",
            args.join(" "),
            if stderr.is_empty() {
                format!("exit {:?}", out.status.code())
            } else {
                sanitize_display(&stderr, 160)
            }
        );
    }
    Ok(())
}

/// Switch between Full Mode (`nexum-bt` + `bluetooth.service`) and
/// Travel Mode (`nexum-ble`, zero `bluetooth.ko` / zero `bluetoothd`).
/// Authorized seamlessly via `/etc/polkit-1/rules.d/50-nexum-polkit.rules`
/// with zero `pkexec` root shells or password prompts.
fn is_service_enabled(unit: &str) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-enabled", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The Bluetooth stack to start when Bluetooth is switched on: the one enabled at boot
/// (`nexum-bthost`, else `nexum-bt`, else `nexum-ble`), defaulting to `nexum-bthost`.
pub fn preferred_bt_mode() -> StackMode {
    if is_service_enabled("nexum-bthost.service") {
        StackMode::BtHost
    } else if is_service_enabled("nexum-bt.service") {
        StackMode::VhciFirewall
    } else if is_service_enabled("nexum-ble.service") {
        StackMode::KernelFreeBle
    } else {
        StackMode::BtHost
    }
}

/// Switch Bluetooth on (preferred stack) or completely off (all stacks stopped; the host daemon
/// resets the controller on exit so the radio stops scanning and drops all links).
pub fn set_bluetooth(on: bool) -> Result<()> {
    switch_mode(if on { preferred_bt_mode() } else { StackMode::Stopped })
}

/// Stop `units` and fail closed: every unit that is not (inactive and not installed) is
/// stopped, including ones in activating/auto-restart; afterwards each must be inactive or
/// failed. Any `systemctl` query error is an error, never "stopped".
fn stop_active_units(units: &[&str]) -> Result<()> {
    let mut must_stop: Vec<&str> = Vec::with_capacity(units.len());
    for &u in units {
        if unit_must_stop(&unit_state(u)?) {
            must_stop.push(u);
        }
    }
    if !must_stop.is_empty() {
        let mut args = Vec::with_capacity(1 + must_stop.len());
        args.push("stop");
        args.extend_from_slice(&must_stop);
        run_systemctl(&args)?;
    }
    let mut still_running: Vec<String> = Vec::new();
    for &u in units {
        let st = unit_state(u)?;
        if !unit_stopped_ok(&st) {
            still_running.push(format!("{u} ({})", sanitize_display(&st.1, 24)));
        }
    }
    if !still_running.is_empty() {
        bail!(
            "Failed stopping Bluetooth service(s): {}",
            still_running.join(", ")
        );
    }
    Ok(())
}

pub fn switch_mode(target: StackMode) -> Result<()> {
    match target {
        StackMode::VhciFirewall => {
            stop_active_units(&["nexum-ble.service", "nexum-bthost.service"])?;
            run_systemctl(&["start", "nexum-bt.service", "bluetooth.service"])?;
        }
        StackMode::KernelFreeBle => {
            stop_active_units(&[
                "bluetooth.service",
                "nexum-bt.service",
                "nexum-bthost.service",
            ])?;
            run_systemctl(&["start", "nexum-ble.service"])?;
        }
        StackMode::BtHost => {
            stop_active_units(&[
                "bluetooth.service",
                "nexum-bt.service",
                "nexum-ble.service",
            ])?;
            run_systemctl(&["start", "nexum-bthost.service"])?;
        }
        StackMode::Stopped => {
            // Includes bluetooth.service: "Bluetooth off" stops every stack.
            stop_active_units(&BT_STACK_UNITS)?;
        }
        StackMode::Unknown => bail!("Refusing to switch to an unknown Bluetooth mode"),
    }
    Ok(())
}

pub fn send_wifi_request(req: &WifiControlRequest) -> Result<WifiDaemonStatus> {
    let sock = Path::new(DEFAULT_WIFI_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("Cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *wire, req)?;
    wire.push(b'\n');
    stream.write_all(&wire)?;
    stream.flush()?;
    drop(wire);

    let mut reader = BufReader::new(stream).take(MAX_IPC_RESPONSE_BYTES);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    let resp: WifiControlResponse = serde_json::from_str(line.trim()).with_context(|| {
        format!(
            "Invalid Wi-Fi daemon response: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })?;
    if !resp.ok {
        bail!(
            "{}",
            resp.error
                .as_deref()
                .map(|e| sanitize_display(e, 160))
                .unwrap_or_else(|| "Wi-Fi command failed".into())
        );
    }
    Ok(resp.status)
}

pub fn read_wifi_status() -> Option<WifiDaemonStatus> {
    if let Ok(st) = send_wifi_request(&WifiControlRequest::Status) {
        return Some(st);
    }
    let txt = read_bounded_file(DEFAULT_WIFI_STATUS_FILE, MAX_STATUS_FILE_BYTES)?;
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
    let out = Command::new("/usr/bin/ip")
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

    match serde_json::from_str::<NetControlResponse>(line.trim()).with_context(|| {
        format!(
            "Invalid nexum-netd response: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })? {
        NetControlResponse::Status(s) => Ok(s),
        NetControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 160)),
    }
}

/// Whether the Classic audio host (`nexum-bthost`) control socket exists.
pub fn bthost_available() -> bool {
    Path::new(DEFAULT_BTHOST_CONTROL_SOCKET).exists()
}

pub fn send_bthost_request(req: &BtHostRequest) -> Result<BtHostStatus> {
    let sock = Path::new(DEFAULT_BTHOST_CONTROL_SOCKET);
    let mut stream = UnixStream::connect(sock)
        .with_context(|| format!("Cannot connect to {}", sock.display()))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    stream.write_all(wire.as_bytes())?;
    stream.flush()?;

    let mut reader = BufReader::new(stream).take(MAX_IPC_RESPONSE_BYTES);
    let mut line = String::new();
    reader.read_line(&mut line)?;

    match serde_json::from_str::<BtHostResponse>(line.trim()).with_context(|| {
        format!(
            "Invalid nexum-bthost response: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })? {
        BtHostResponse::Status(s) => Ok(s),
        BtHostResponse::Error { message } => bail!("{}", sanitize_display(&message, 160)),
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

    match serde_json::from_str::<DnsControlResponse>(line.trim()).with_context(|| {
        format!(
            "Invalid nexum-dnsd response: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })? {
        DnsControlResponse::Status(s) => Ok(s),
        DnsControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 160)),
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
/// Reuses `nexum_netd::ipc::sanitize_captive_portal_url` (blocks non-HTTP(S), `@` userinfo,
/// loopback, link-local, Tailscale, and obfuscated numeric IPs).
pub fn validate_portal_url(url: &str) -> Result<String> {
    sanitize_captive_portal_url(url)
        .ok_or_else(|| anyhow::anyhow!("Refusing unsafe or malformed RFC 8910 captive portal URL"))
}

/// One-click Captive Portal login helper: validates the RFC 8910 URL, enables time-bounded
/// `nexum-dnsd` captive portal mode, and opens the login page via `/usr/bin/xdg-open` (zero shell).
pub fn open_captive_portal(url: &str, secs: u64) -> Result<DnsDaemonStatus> {
    let clean = validate_portal_url(url)?;
    let st = send_dnsd_request(&DnsControlRequest::EnableCaptivePortal { secs })?;
    let mut child = match Command::new("/usr/bin/xdg-open").arg(&clean).spawn() {
        Ok(c) => c,
        Err(e) => {
            let _ = send_dnsd_request(&DnsControlRequest::DisableCaptivePortal);
            return Err(e).with_context(|| {
                format!(
                    "Failed launching /usr/bin/xdg-open for {} (rolled back captive DNS mode)",
                    sanitize_display(&clean, 128)
                )
            });
        }
    };
    // Reap xdg-open in a detached thread so the long-lived tray never leaks zombie processes.
    std::thread::spawn(move || {
        let _ = child.wait();
    });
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
    fn stack_mode_is_fail_closed_for_transitional_and_unmanaged_states() {
        let st = parse_unit_state("x", "ActiveState=activating\nLoadState=loaded\n").unwrap();
        assert_eq!(st, ("loaded".to_string(), "activating".to_string()));
        assert!(unit_must_stop(&st));
        assert!(!unit_stopped_ok(&st));
        assert!(parse_unit_state("x", "ActiveState=active\n").is_err());
        let absent = ("not-found".to_string(), "inactive".to_string());
        assert!(!unit_must_stop(&absent));
        assert!(unit_stopped_ok(&absent));
        assert!(unit_must_stop(&("masked".to_string(), "inactive".to_string())));

        let off = ["inactive", "inactive", "failed", "inactive"];
        assert_eq!(stack_mode_from_states(&off), StackMode::Stopped);
        assert_eq!(
            stack_mode_from_states(&["active", "inactive", "inactive", "inactive"]),
            StackMode::BtHost
        );
        assert_eq!(
            stack_mode_from_states(&["inactive", "active", "inactive", "active"]),
            StackMode::VhciFirewall
        );
        // auto-restart reports ActiveState=activating: never "off"
        assert_eq!(
            stack_mode_from_states(&["inactive", "inactive", "activating", "inactive"]),
            StackMode::Unknown
        );
        assert_eq!(
            stack_mode_from_states(&["deactivating", "inactive", "inactive", "inactive"]),
            StackMode::Unknown
        );
        // bluetoothd alone is not "Bluetooth off"
        assert_eq!(
            stack_mode_from_states(&["inactive", "inactive", "inactive", "active"]),
            StackMode::Unknown
        );
    }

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
        assert!(validate_portal_url("http://127.0.0.1:631/admin").is_err());
        assert!(validate_portal_url("http://100.64.0.1/").is_err());
        assert!(validate_portal_url("https://hotel.com@127.0.0.1/").is_err());
        assert!(validate_portal_url("http://2130706433/").is_err());
        assert!(validate_portal_url("").is_err());
    }
}
