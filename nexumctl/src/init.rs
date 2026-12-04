//! Interactive setup wizard (`nexumctl init`) for bootstrapping `nexum-rs` on any Linux host.
//!
//! Probes `/sys` for Intel AX201 Wi-Fi (PCI + VT-d IOMMU group + OTP MAC), Intel AX201 USB BT,
//! USB CDC-ECM Gigabit Ethernet, physical wired NICs, Tailscale MagicDNS suffix, Landlock/VT-d
//! readiness, and desktop user/UID — then generates a tailored, ready-to-install deployment bundle.

use anyhow::{Context, Result, bail};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Write};
use std::path::Path;
use std::process::Command;

/// Directory holding the nexum binaries referenced by generated units. Overridable at build time
/// (e.g. `NEXUM_BINDIR=/usr/bin` for distro packages); defaults to where `deploy/install-*.sh`
/// install them.
const BINDIR: &str = match option_env!("NEXUM_BINDIR") {
    Some(d) => d,
    None => "/usr/local/bin",
};
/// Directory holding the prep helper scripts (`nexum-wifi-prep.sh`, `nexum-eth-prep.sh`).
/// Overridable at build time (`NEXUM_LIBEXECDIR=/usr/lib/nexum-rs` for distro packages).
const LIBEXECDIR: &str = match option_env!("NEXUM_LIBEXECDIR") {
    Some(d) => d,
    None => "/usr/local/libexec",
};

#[derive(Debug, Clone, Default)]
pub struct WifiProbe {
    pub pci_dev: String,
    pub iommu_group: u32,
    pub sole_in_group: bool,
    pub otp_mac: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UsbEthProbe {
    pub vid_pid: String,
    pub vid: String,
    pub pid: String,
    pub usb_port: String,
    pub mac: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct HostProbe {
    /// Desktop account `(name, uid)` resolved via getpwnam; `None` if it could not be determined.
    pub desktop_user: Option<(String, u32)>,
    pub vtd_enabled: bool,
    pub landlock_enabled: bool,
    pub wifi: Option<WifiProbe>,
    /// Set only when exactly one Intel AX201 BT device (8087:0026) is attached.
    pub bt_usb_port: Option<String>,
    /// All 8087:0026 ports when more than one was found (port left undecided).
    pub bt_usb_ambiguous: Vec<String>,
    pub usb_eth: Option<UsbEthProbe>,
    pub wired_ifaces: Vec<String>,
    pub tailscale_suffix: Option<String>,
    /// This host's own tailnet addresses (`tailscale ip`), used as split-DNS `source_ips`.
    pub tailscale_ips: Vec<std::net::IpAddr>,
    pub has_ntpd_rs: bool,
}

#[derive(Debug, Clone)]
pub struct InitAnswers {
    pub desktop_user: String,
    pub desktop_uid: u32,
    pub enable_wifi: bool,
    pub wifi_pci: String,
    pub wifi_iommu_group: u32,
    pub wifi_mac: String,
    pub enable_bt: bool,
    pub bt_usb_port: String,
    pub enable_usb_eth: bool,
    pub usb_eth_vid: String,
    pub usb_eth_pid: String,
    pub usb_eth_mac: String,
    pub enable_netd: bool,
    pub wired_ifaces: Vec<String>,
    pub enable_ipv6: bool,
    pub enable_dnsd: bool,
    pub dnssec: bool,
    pub blocklist: bool,
    pub tailscale_suffix: Option<String>,
    pub tailscale_ips: Vec<std::net::IpAddr>,
    pub enable_nts: bool,
}

impl InitAnswers {
    pub fn from_probe(p: &HostProbe) -> Self {
        let (enable_wifi, wifi_pci, wifi_iommu_group, wifi_mac) = match &p.wifi {
            Some(w) => (
                w.sole_in_group && p.vtd_enabled,
                w.pci_dev.clone(),
                w.iommu_group,
                w.otp_mac
                    .clone()
                    .unwrap_or_else(|| "02:00:00:00:00:01".into()),
            ),
            None => (
                false,
                "0000:00:14.3".into(),
                10,
                "02:00:00:00:00:01".into(),
            ),
        };
        let (enable_bt, bt_usb_port) = match &p.bt_usb_port {
            Some(port) => (true, port.clone()),
            // Hardware present but the port is ambiguous: leave it empty (fails validation)
            // so `--yes` refuses and interactive mode must pick one.
            None if !p.bt_usb_ambiguous.is_empty() => (true, String::new()),
            None => (false, "3-10".into()),
        };
        // An undetermined desktop user yields an empty name / UID 0, which validate_answers rejects.
        let (desktop_user, desktop_uid) = p.desktop_user.clone().unwrap_or_default();
        let (enable_usb_eth, usb_eth_vid, usb_eth_pid, usb_eth_mac) = match &p.usb_eth {
            Some(e) => (
                true,
                e.vid.clone(),
                e.pid.clone(),
                e.mac.clone().unwrap_or_else(|| "02:00:00:00:00:02".into()),
            ),
            None => (false, "0bda".into(), "8153".into(), "02:00:00:00:00:02".into()),
        };
        Self {
            desktop_user,
            desktop_uid,
            enable_wifi,
            wifi_pci,
            wifi_iommu_group,
            wifi_mac,
            enable_bt,
            bt_usb_port,
            enable_usb_eth,
            usb_eth_vid,
            usb_eth_pid,
            usb_eth_mac,
            enable_netd: true,
            wired_ifaces: p.wired_ifaces.clone(),
            enable_ipv6: true,
            enable_dnsd: true,
            dnssec: true,
            blocklist: true,
            tailscale_suffix: p.tailscale_suffix.clone(),
            tailscale_ips: p.tailscale_ips.clone(),
            enable_nts: p.has_ntpd_rs,
        }
    }
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

/// Resolve a login name through getpwnam. The UID always comes from that account (never
/// synthesized); unknown accounts and UID 0 yield `None`.
#[cfg(unix)]
fn lookup_desktop_user(name: &str) -> Option<(String, u32)> {
    if name.is_empty() || name == "root" {
        return None;
    }
    let c = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(c.as_ptr()) };
    if pw.is_null() {
        return None;
    }
    let uid = unsafe { (*pw).pw_uid };
    (uid != 0).then(|| (name.to_string(), uid))
}

#[cfg(not(unix))]
fn lookup_desktop_user(_name: &str) -> Option<(String, u32)> {
    None
}

/// Name of the invoking (non-root) account from getpwuid(getuid()).
#[cfg(unix)]
fn current_login_name() -> Option<String> {
    let uid = unsafe { libc::getuid() };
    if uid == 0 {
        return None;
    }
    let pw = unsafe { libc::getpwuid(uid) };
    if pw.is_null() {
        return None;
    }
    let name_ptr = unsafe { (*pw).pw_name };
    if name_ptr.is_null() {
        return None;
    }
    unsafe { std::ffi::CStr::from_ptr(name_ptr) }
        .to_str()
        .ok()
        .map(str::to_owned)
}

#[cfg(not(unix))]
fn current_login_name() -> Option<String> {
    None
}

/// Auto-detect the desktop account: SUDO_USER, else USER (each non-empty and != root), else the
/// invoking account if not root. The chosen name must resolve via getpwnam; otherwise `None`.
fn detect_desktop_user() -> Option<(String, u32)> {
    let env_user = |var: &str| {
        std::env::var(var)
            .ok()
            .filter(|u| !u.is_empty() && u != "root")
    };
    let name = env_user("SUDO_USER")
        .or_else(|| env_user("USER"))
        .or_else(current_login_name)?;
    lookup_desktop_user(&name)
}

/// Resolve an explicitly supplied `--desktop-user` (or interactively entered) account name.
/// Unknown accounts and UID 0 are errors.
fn resolve_desktop_user(name: &str) -> Result<(String, u32)> {
    let name = name.trim();
    if !is_valid_unix_user(name) {
        bail!("Invalid desktop username {:?}", name);
    }
    lookup_desktop_user(name).with_context(|| {
        format!("Desktop user {name:?} does not exist (getpwnam) or is UID 0")
    })
}

fn probe_wifi() -> Option<WifiProbe> {
    let entries = fs::read_dir("/sys/bus/pci/devices").ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        let vid = read_trimmed(&path.join("vendor")).unwrap_or_default();
        let pid = read_trimmed(&path.join("device")).unwrap_or_default();
        let class = read_trimmed(&path.join("class")).unwrap_or_default();
        if vid == "0x8086" && pid == "0xa0f0" && class == "0x028000" {
            let pci_dev = entry.file_name().to_string_lossy().into_owned();
            let iommu_link = fs::read_link(path.join("iommu_group")).ok();
            let iommu_group = iommu_link
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let group_devs: Vec<String> = fs::read_dir(path.join("iommu_group/devices"))
                .ok()
                .map(|rd| {
                    rd.flatten()
                        .map(|d| d.file_name().to_string_lossy().into_owned())
                        .collect()
                })
                .unwrap_or_default();
            let sole_in_group = group_devs.len() == 1 && group_devs[0] == pci_dev;

            // Check kernel netdev under PCI device (before unbind) OR existing wlan-rs0 TAP MAC
            let mut otp_mac = fs::read_dir(path.join("net"))
                .ok()
                .and_then(|mut rd| rd.next())
                .and_then(|e| e.ok())
                .and_then(|e| read_trimmed(&e.path().join("address")));
            if otp_mac.is_none() {
                otp_mac = read_trimmed(Path::new("/sys/class/net/wlan-rs0/address"));
            }

            return Some(WifiProbe {
                pci_dev,
                iommu_group,
                sole_in_group,
                otp_mac,
            });
        }
    }
    None
}

/// Pick the Intel AX201 BT USB port only if exactly one 8087:0026 device was found.
/// Returns `(port, ambiguous_ports)`; with several matches the port is left undecided.
fn pick_bt_port(mut matches: Vec<String>) -> (Option<String>, Vec<String>) {
    matches.sort();
    matches.dedup();
    if matches.len() == 1 {
        (matches.pop(), Vec::new())
    } else {
        (None, matches)
    }
}

/// Returns `(bt_port, bt_ambiguous_ports, usb_eth)`.
fn probe_usb_devices() -> (Option<String>, Vec<String>, Option<UsbEthProbe>) {
    let mut bt_ports: Vec<String> = Vec::new();
    let mut usb_eth = None;

    let Ok(entries) = fs::read_dir("/sys/bus/usb/devices") else {
        return (None, Vec::new(), None);
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.contains(':') || name.starts_with("usb") {
            continue;
        }
        let path = entry.path();
        let Some(vid) = read_trimmed(&path.join("idVendor")) else {
            continue;
        };
        let Some(pid) = read_trimmed(&path.join("idProduct")) else {
            continue;
        };
        if vid.eq_ignore_ascii_case("8087") && pid.eq_ignore_ascii_case("0026") {
            bt_ports.push(name.clone());
        }
        let is_rtl8153 = vid.eq_ignore_ascii_case("0bda") && pid.eq_ignore_ascii_case("8153");
        let has_cdc_ecm = fs::read_dir(&path)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|sub| {
                let p = sub.path();
                read_trimmed(&p.join("bInterfaceClass")).as_deref() == Some("02")
                    && read_trimmed(&p.join("bInterfaceSubClass")).as_deref() == Some("06")
            });
        if (is_rtl8153 || has_cdc_ecm) && usb_eth.is_none() {
            let mut mac = read_trimmed(Path::new("/sys/class/net/eth-rs0/address"));
            if mac.is_none() {
                mac = fs::read_dir(&path)
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .find_map(|sub| {
                        fs::read_dir(sub.path().join("net"))
                            .ok()
                            .and_then(|mut rd| rd.next())
                            .and_then(|n| n.ok())
                            .and_then(|n| read_trimmed(&n.path().join("address")))
                    });
            }
            usb_eth = Some(UsbEthProbe {
                vid_pid: format!("{vid}:{pid}"),
                vid,
                pid,
                usb_port: name,
                mac,
            });
        }
    }
    let (bt_port, bt_ambiguous) = pick_bt_port(bt_ports);
    (bt_port, bt_ambiguous, usb_eth)
}

fn probe_wired_ifaces() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return out;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "lo"
            || name.starts_with("docker")
            || name.starts_with("tailscale")
            || name.starts_with("veth")
            || name.starts_with("br-")
            || name.starts_with("virbr")
            || name.starts_with("wg")
            || name.starts_with("wlan")
            || name.starts_with("wlp")
            || name.starts_with("eth-rs")
        {
            continue;
        }
        let path = entry.path();
        if !path.join("device").exists() || path.join("wireless").exists() {
            continue;
        }
        if read_trimmed(&path.join("type")).as_deref() == Some("1") {
            out.push(name);
        }
    }
    out.sort();
    out
}

/// A MagicDNS suffix is interpolated into the generated TOML, so only accept plain DNS names
/// (lowercase letters, digits, `-`, `.`), at least two labels, with a trailing dot.
pub fn validate_tailnet_suffix(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    let s = if s.ends_with('.') { s } else { format!("{s}.") };
    let ok = s.len() <= 253
        && s.matches('.').count() >= 2
        && !s.starts_with('.')
        && !s.contains("..")
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    ok.then_some(s)
}

/// This host's tailnet IPs (`tailscale ip`): only Tailscale's own ranges are accepted.
fn probe_tailscale_ips() -> Vec<std::net::IpAddr> {
    let Ok(out) = Command::new("/usr/bin/tailscale").arg("ip").output() else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.trim().parse::<std::net::IpAddr>().ok())
        .filter(|ip| match ip {
            std::net::IpAddr::V4(v4) => v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64,
            std::net::IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
        })
        .take(2)
        .collect()
}

fn probe_tailscale_suffix() -> Option<String> {
    let out = Command::new("/usr/bin/tailscale")
        .args(["status", "--json"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let val: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let suf = val.get("MagicDNSSuffix")?.as_str()?.trim();
    validate_tailnet_suffix(suf)
}

pub fn probe_host() -> HostProbe {
    // Never bails: interactive mode and --dry-run must work; the wizard decides on `None`.
    let desktop_user = detect_desktop_user();
    let vtd_enabled = fs::read_dir("/sys/kernel/iommu_groups")
        .ok()
        .and_then(|mut rd| rd.next())
        .is_some();
    let landlock_enabled = read_trimmed(Path::new("/sys/kernel/security/lsm"))
        .map(|s| s.split(',').any(|m| m.trim() == "landlock"))
        .unwrap_or(false);
    let wifi = probe_wifi();
    let (bt_usb_port, bt_usb_ambiguous, usb_eth) = probe_usb_devices();
    let wired_ifaces = probe_wired_ifaces();
    let tailscale_suffix = probe_tailscale_suffix();
    let tailscale_ips = if tailscale_suffix.is_some() {
        probe_tailscale_ips()
    } else {
        Vec::new()
    };
    let has_ntpd_rs = Path::new("/usr/bin/ntp-ctl").exists()
        || Path::new("/usr/bin/ntp-daemon").exists()
        || Path::new("/etc/ntpd-rs").exists();

    HostProbe {
        desktop_user,
        vtd_enabled,
        landlock_enabled,
        wifi,
        bt_usb_port,
        bt_usb_ambiguous,
        usb_eth,
        wired_ifaces,
        tailscale_suffix,
        tailscale_ips,
        has_ntpd_rs,
    }
}

fn prompt_bool(label: &str, default: bool) -> Result<bool> {
    let hint = if default { "Y/n" } else { "y/N" };
    print!("{label} [{hint}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim().to_ascii_lowercase();
    Ok(match trimmed.as_str() {
        "" => default,
        "y" | "yes" => true,
        "n" | "no" => false,
        _ => default,
    })
}

fn prompt_string(label: &str, default: &str) -> Result<String> {
    print!("{label} [{default}]: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    let trimmed = line.trim();
    Ok(if trimmed.is_empty() {
        default.to_string()
    } else {
        trimmed.to_string()
    })
}

fn is_valid_unix_user(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 32 || s == "root" {
        return false;
    }
    (bytes[0].is_ascii_lowercase() || bytes[0] == b'_')
        && bytes[1..]
            .iter()
            .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

fn is_valid_pci_addr(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 12
        && b[4] == b':'
        && b[7] == b':'
        && b[10] == b'.'
        && b[0..4].iter().all(|c| c.is_ascii_hexdigit())
        && b[5..7].iter().all(|c| c.is_ascii_hexdigit())
        && b[8..10].iter().all(|c| c.is_ascii_hexdigit())
        && (b'0'..=b'7').contains(&b[11])
}

fn is_valid_mac(s: &str) -> bool {
    let parts: Vec<&str> = s.split(':').collect();
    parts.len() == 6
        && parts
            .iter()
            .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

fn is_valid_hex4(s: &str) -> bool {
    s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn is_valid_usb_port(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let Some((bus, path)) = s.split_once('-') else {
        return false;
    };
    !bus.is_empty()
        && bus.bytes().all(|b| b.is_ascii_digit())
        && !path.is_empty()
        && path
            .split('.')
            .all(|seg| !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()))
}

fn is_valid_iface_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 15
        && !s.contains("..")
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
}

/// Strictly validate all interpolated fields of [`InitAnswers`] before generating Polkit JS,
/// systemd units, udev rules, sysctl files, or TOML configs.
pub fn validate_answers(ans: &InitAnswers) -> Result<()> {
    if !is_valid_unix_user(&ans.desktop_user) {
        bail!("Invalid desktop username '{}'", ans.desktop_user);
    }
    if ans.desktop_uid == 0 {
        bail!("Refusing desktop_uid = 0 (root)");
    }
    if ans.enable_wifi {
        if !is_valid_pci_addr(&ans.wifi_pci) {
            bail!("Invalid Wi-Fi PCI address '{}'", ans.wifi_pci);
        }
        if !is_valid_mac(&ans.wifi_mac) {
            bail!("Invalid Wi-Fi MAC address '{}'", ans.wifi_mac);
        }
    }
    if ans.enable_bt && !is_valid_usb_port(&ans.bt_usb_port) {
        bail!("Invalid Bluetooth USB port '{}'", ans.bt_usb_port);
    }
    if ans.enable_usb_eth {
        if !is_valid_hex4(&ans.usb_eth_vid) {
            bail!("Invalid USB Ethernet VID '{}'", ans.usb_eth_vid);
        }
        if !is_valid_hex4(&ans.usb_eth_pid) {
            bail!("Invalid USB Ethernet PID '{}'", ans.usb_eth_pid);
        }
        if !is_valid_mac(&ans.usb_eth_mac) {
            bail!("Invalid USB Ethernet MAC '{}'", ans.usb_eth_mac);
        }
    }
    if ans.enable_netd {
        for nic in &ans.wired_ifaces {
            if !is_valid_iface_name(nic) {
                bail!("Invalid wired interface name '{}'", nic);
            }
        }
    }
    if let Some(suf) = &ans.tailscale_suffix
        && validate_tailnet_suffix(suf).is_none()
    {
        bail!("Invalid Tailscale MagicDNS suffix '{}'", suf);
    }
    Ok(())
}

/// Generate a complete, internally consistent map of `<relative_filename> -> <file_contents>`
/// tailored for the target host. Pure function (zero host side effects; easy to unit-test).
pub fn generate_bundle(ans: &InitAnswers) -> Result<BTreeMap<String, String>> {
    validate_answers(ans)?;
    let mut files = BTreeMap::new();

    // 1. nexum-netd config.toml + sysctl
    if ans.enable_netd {
        let mut net_toml = String::from(
            "# Generated by `nexumctl init` — Pure-Rust L3 Network Manager (`/etc/nexum-netd/config.toml`).\n\
             # Only interfaces listed here are managed; lo, tailscale0, and docker0 are untouched.\n\n",
        );
        net_toml.push_str("control_socket = \"/run/nexum-netd/control.sock\"\n");
        net_toml.push_str(&format!("control_uid = {}\n", ans.desktop_uid));
        net_toml.push_str("dnsd_socket = \"/run/nexum-dnsd/control.sock\"\n\n");

        let mut sysctl = String::from(
            "# Generated by `nexumctl init` — disable in-kernel IPv6 RA on nexum-netd managed interfaces.\n",
        );

        let mut push_iface = |name: &str, metric: u32, with_static: bool| {
            net_toml.push_str("[[interfaces]]\n");
            net_toml.push_str(&format!("name = \"{name}\"\n"));
            net_toml.push_str(&format!("metric = {metric}\n"));
            net_toml.push_str("dhcp4 = true\n");
            net_toml.push_str(&format!("ipv6_slaac = {}\n", ans.enable_ipv6));
            net_toml.push_str(&format!("dhcp6 = {}\n", ans.enable_ipv6));
            if with_static {
                net_toml.push_str("\n  [interfaces.static_profiles.switch-static]\n");
                net_toml.push_str("  ipv4 = \"10.0.0.1/24\"\n");
                net_toml.push_str(&format!("  ipv6_slaac = {}\n", ans.enable_ipv6));
            }
            net_toml.push('\n');
            sysctl.push_str(&format!("net.ipv6.conf.{name}.accept_ra = 0\n"));
        };

        if ans.enable_usb_eth {
            push_iface("eth-rs0", 90, true);
        }
        for (i, nic) in ans.wired_ifaces.iter().enumerate() {
            push_iface(nic, 100 + (i as u32 * 10), i == 0);
        }
        if ans.enable_wifi {
            push_iface("wlan-rs0", 600, false);
        }

        files.insert("nexum-netd.toml".into(), net_toml);
        files.insert("99-nexum-netd-sysctl.conf".into(), sysctl);
    }

    // 2. nexum-dnsd config.toml
    if ans.enable_dnsd {
        let mut dns_toml = String::from(
            "# Generated by `nexumctl init` — Pure-Rust hickory-dns encrypted stub (`/etc/nexum-dnsd/config.toml`).\n\n",
        );
        dns_toml.push_str("listen = \"127.0.0.53:53\"\n");
        dns_toml.push_str("control_socket = \"/run/nexum-dnsd/control.sock\"\n");
        dns_toml.push_str(&format!("control_uid = {}\n", ans.desktop_uid));
        dns_toml.push_str("netd_user = \"nexum-net\"\n");
        dns_toml.push_str(&format!("dnssec = {}\n", ans.dnssec));
        dns_toml.push_str("block_dns_rebinding = true\n");
        dns_toml.push_str(&format!("blocklist_enabled = {}\n", ans.blocklist));
        if ans.blocklist {
            dns_toml.push_str("blocklist_files = [\"/var/lib/nexum-dnsd/blocklist.txt\"]\n");
        }
        dns_toml.push_str("captive_portal_max_secs = 900\n\n");

        dns_toml.push_str(
            "[[dot_upstreams]]\nip = \"9.9.9.9\"\nport = 853\ntls_dns_name = \"dns.quad9.net\"\n\n\
             [[dot_upstreams]]\nip = \"1.1.1.1\"\nport = 853\ntls_dns_name = \"cloudflare-dns.com\"\n\n",
        );
        if ans.enable_ipv6 {
            dns_toml.push_str(
                "[[dot_upstreams]]\nip = \"2620:fe::9\"\nport = 853\ntls_dns_name = \"dns.quad9.net\"\n\n\
                 [[dot_upstreams]]\nip = \"2606:4700:4700::1111\"\nport = 853\ntls_dns_name = \"cloudflare-dns.com\"\n\n",
            );
        }

        dns_toml.push_str(
            "[[doh_upstreams]]\nip = \"9.9.9.9\"\nport = 443\ntls_dns_name = \"dns.quad9.net\"\nhttp_endpoint = \"/dns-query\"\n\n\
             [[doh_upstreams]]\nip = \"1.1.1.1\"\nport = 443\ntls_dns_name = \"cloudflare-dns.com\"\nhttp_endpoint = \"/dns-query\"\n\n",
        );
        if ans.enable_ipv6 {
            dns_toml.push_str(
                "[[doh_upstreams]]\nip = \"2620:fe::9\"\nport = 443\ntls_dns_name = \"dns.quad9.net\"\nhttp_endpoint = \"/dns-query\"\n\n\
                 [[doh_upstreams]]\nip = \"2606:4700:4700::1111\"\nport = 443\ntls_dns_name = \"cloudflare-dns.com\"\nhttp_endpoint = \"/dns-query\"\n\n",
            );
        }

        if let Some(suf) = ans.tailscale_suffix.as_deref().and_then(validate_tailnet_suffix) {
            // Only this tailnet's own suffix (never the bare `ts.net.`, which covers every tailnet).
            let have_v4 = ans.tailscale_ips.iter().any(|ip| ip.is_ipv4());
            let have_v6 = ans.tailscale_ips.iter().any(|ip| ip.is_ipv6());
            let mut servers = vec!["\"100.100.100.100:53\""];
            if ans.enable_ipv6 && (have_v6 || !have_v4) {
                servers.push("\"[fd7a:115c:a1e0::53]:53\"");
            }
            dns_toml.push_str(&format!(
                "[[split_dns]]\ndomains = [\"{suf}\"]\nservers = [{}]\nallow_private_answers = true\n",
                servers.join(", ")
            ));
            if ans.tailscale_ips.is_empty() {
                dns_toml.push_str(
                    "# SECURITY: set source_ips to this host's tailnet IPs (`tailscale ip`) so MagicDNS\n\
                     # queries are never sent via the default gateway while Tailscale is down.\n\
                     # source_ips = [\"100.x.y.z\", \"fd7a:115c:a1e0::...\"]\n",
                );
            } else {
                let ips: Vec<String> = ans.tailscale_ips.iter().map(|ip| format!("\"{ip}\"")).collect();
                dns_toml.push_str(&format!("source_ips = [{}]\n", ips.join(", ")));
            }
        }
        files.insert("nexum-dnsd.toml".into(), dns_toml);
    }

    // 3. Polkit rule tailored to desktop_user
    files.insert(
        "50-nexum-polkit.rules".into(),
        format!(
            "// Generated by `nexumctl init` — allow local desktop user `{}` to manage nexum-rs units.\n\
             polkit.addRule(function(action, subject) {{\n\
                 if (action.id == \"org.freedesktop.systemd1.manage-units\" &&\n\
                     subject.local && subject.active && subject.user == \"{}\") {{\n\
                     var unit = action.lookup(\"unit\");\n\
                     var verb = action.lookup(\"verb\");\n\
                     if (verb != \"start\" && verb != \"stop\" && verb != \"restart\") {{\n\
                         return polkit.Result.NOT_HANDLED;\n\
                     }}\n\
                     if (unit == \"nexum-bt.service\" ||\n\
                         unit == \"nexum-ble.service\" ||\n\
                         unit == \"nexum-bthost.service\" ||\n\
                         unit == \"bluetooth.service\" ||\n\
                         unit == \"nexum-wifi.service\" ||\n\
                         unit == \"nexum-wifi-prep.service\" ||\n\
                         unit == \"nexum-eth.service\" ||\n\
                         unit == \"nexum-eth-prep.service\" ||\n\
                         unit == \"nexum-netd.service\" ||\n\
                         unit == \"nexum-dnsd.service\") {{\n\
                         return polkit.Result.YES;\n\
                     }}\n\
                 }}\n\
             }});\n",
            ans.desktop_user, ans.desktop_user
        ),
    );

    // 4. Wi-Fi VFIO units + .link tailored to PCI, IOMMU group, MAC, UID
    if ans.enable_wifi {
        files.insert(
            "10-wlan-rs0.link".into(),
            format!("[Match]\nOriginalName=wlan-rs0\n\n[Link]\nMACAddress={}\n", ans.wifi_mac),
        );
        files.insert(
            "nexum-wifi-prep.service".into(),
            format!(
                "[Unit]\n\
                 Description=Prepare VT-d VFIO Group {} and Persistent TAP wlan-rs0 for nexum-wifi\n\
                 After=systemd-udev-settle.service\n\
                 Before=nexum-wifi.service nexum-netd.service\n\n\
                 [Service]\n\
                 Type=oneshot\n\
                 RemainAfterExit=yes\n\
                 ExecStart={LIBEXECDIR}/nexum-wifi-prep.sh {} wlan-rs0 {}\n\
                 NoNewPrivileges=yes\n\
                 ProtectHome=yes\n\
                 PrivateTmp=yes\n\
                 LimitCORE=0\n\
                 RestrictNamespaces=yes\n\
                 RestrictSUIDSGID=yes\n\
                 LockPersonality=yes\n\n\
                 [Install]\n\
                 WantedBy=multi-user.target\n",
                ans.wifi_iommu_group, ans.wifi_pci, ans.wifi_mac
            ),
        );
        files.insert(
            "nexum-wifi.service".into(),
            format!(
                "[Unit]\n\
                 Description=Hardened 100% Pure-Rust VT-d VFIO Intel AX201 Wi-Fi Driver (nexum-wifi)\n\
                 After=nexum-wifi-prep.service\n\
                 Requires=nexum-wifi-prep.service\n\
                 Wants=nexum-netd.service\n\n\
                 [Service]\n\
                 Type=simple\n\
                 User=nexum-wifi\n\
                 Group=nexum-wifi\n\
                 RuntimeDirectory=nexum-wifi\n\
                 RuntimeDirectoryMode=0755\n\
                 StateDirectory=nexum-wifi\n\
                 StateDirectoryMode=0700\n\
                 ExecStart={BINDIR}/nexum-wifi --daemon --pci-dev {} --tap wlan-rs0 --control-socket /run/nexum-wifi/control.sock --control-uid {} --status-file /run/nexum-wifi/status.json --profiles-file /var/lib/nexum-wifi/profiles.json\n\
                 Restart=on-failure\n\
                 RestartSec=3\n\
                 LimitMEMLOCK=64M\n\
                 LimitCORE=0\n\
                 MemoryMax=128M\n\
                 NoNewPrivileges=yes\n\
                 CapabilityBoundingSet=\n\
                 AmbientCapabilities=\n\
                 ProtectSystem=strict\n\
                 ProtectHome=yes\n\
                 PrivateTmp=yes\n\
                 PrivateIPC=yes\n\
                 ProtectProc=invisible\n\
                 ProcSubset=pid\n\
                 InaccessiblePaths=-/var/lib/nexum-bt -/var/lib/nexum-ble -/var/lib/nexum-bthost -/run/nexum-bt -/run/nexum-ble -/run/nexum-bthost -/run/nexum-netd -/run/nexum-dnsd -/run/nexum-eth\n\
                 ProtectKernelTunables=yes\n\
                 ProtectKernelModules=yes\n\
                 ProtectKernelLogs=yes\n\
                 ProtectControlGroups=yes\n\
                 ProtectClock=yes\n\
                 ProtectHostname=yes\n\
                 LockPersonality=yes\n\
                 MemoryDenyWriteExecute=yes\n\
                 RestrictRealtime=yes\n\
                 RestrictNamespaces=yes\n\
                 RestrictSUIDSGID=yes\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 SystemCallFilter=@system-service\n\
                 SystemCallFilter=~@privileged @resources\n\
                 SystemCallArchitectures=native\n\
                 UMask=0077\n\
                 DevicePolicy=closed\n\
                 DeviceAllow=/dev/vfio/vfio rw\n\
                 DeviceAllow=/dev/vfio/{} rw\n\
                 DeviceAllow=/dev/net/tun rw\n\n\
                 [Install]\n\
                 WantedBy=multi-user.target\n",
                ans.wifi_pci, ans.desktop_uid, ans.wifi_iommu_group
            ),
        );
    }

    // 5. Bluetooth units tailored to USB port & UID
    if ans.enable_bt {
        files.insert(
            "nexum-bt.service".into(),
            format!(
                "[Unit]\n\
                 Description=Sandboxed Pure-Rust Intel AX201 USB Bluetooth Driver + HCI/L2CAP Firewall (nexum-bt)\n\
                 After=systemd-udev-settle.service usbguard-rs-desktop.service\n\
                 Before=bluetooth.service\n\
                 Wants=bluetooth.service\n\
                 Conflicts=nexum-ble.service nexum-bthost.service\n\n\
                 [Service]\n\
                 Type=simple\n\
                 User=nexum-bt\n\
                 Group=nexum-bt\n\
                 RuntimeDirectory=nexum-bt\n\
                 RuntimeDirectoryMode=0755\n\
                 StateDirectory=nexum-bt\n\
                 StateDirectoryMode=0750\n\
                 ExecStart={BINDIR}/nexum-bt --usb-port {} --allowlist-only --allow-file /var/lib/nexum-bt/allowlist.txt --control-socket /run/nexum-bt/control.sock --control-uid {}\n\
                 Restart=on-failure\n\
                 RestartSec=2\n\
                 LimitCORE=0\n\
                 MemoryMax=128M\n\
                 NoNewPrivileges=yes\n\
                 CapabilityBoundingSet=\n\
                 AmbientCapabilities=\n\
                 ProtectSystem=strict\n\
                 ProtectHome=yes\n\
                 PrivateTmp=yes\n\
                 PrivateIPC=yes\n\
                 PrivateNetwork=yes\n\
                 ProtectProc=invisible\n\
                 ProcSubset=pid\n\
                 InaccessiblePaths=-/var/lib/nexum-wifi -/var/lib/nexum-ble -/var/lib/nexum-bthost -/run/nexum-wifi -/run/nexum-ble -/run/nexum-bthost -/run/nexum-netd -/run/nexum-dnsd -/run/nexum-eth\n\
                 ProtectKernelTunables=yes\n\
                 ProtectKernelModules=yes\n\
                 ProtectKernelLogs=yes\n\
                 ProtectControlGroups=yes\n\
                 ProtectClock=yes\n\
                 ProtectHostname=yes\n\
                 LockPersonality=yes\n\
                 MemoryDenyWriteExecute=yes\n\
                 RestrictRealtime=yes\n\
                 RestrictNamespaces=yes\n\
                 RestrictSUIDSGID=yes\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 SystemCallFilter=@system-service\n\
                 SystemCallFilter=~@privileged @resources\n\
                 SystemCallArchitectures=native\n\
                 UMask=0077\n\
                 DevicePolicy=closed\n\
                 DeviceAllow=/dev/vhci rw\n\
                 DeviceAllow=char-usb_device rw\n\n\
                 [Install]\n\
                 WantedBy=multi-user.target\n",
                ans.bt_usb_port, ans.desktop_uid
            ),
        );
        // udev rule pinned to the detected/chosen port (same lines as deploy/99-nexum-bt.rules).
        files.insert(
            "99-nexum-bt.rules".into(),
            format!(
                "# Generated by `nexumctl init` — grant unprivileged `nexum-bt` group access to Intel AX201 USB, /dev/vhci, and /dev/uhid\n\
                 # Install to: /etc/udev/rules.d/99-nexum-bt.rules\n\
                 SUBSYSTEM==\"usb\", ENV{{DEVTYPE}}==\"usb_device\", KERNEL==\"{}\", ATTR{{idVendor}}==\"8087\", ATTR{{idProduct}}==\"0026\", GROUP=\"nexum-bt\", MODE=\"0660\"\n\
                 SUBSYSTEM==\"misc\", KERNEL==\"vhci\", GROUP=\"nexum-bt\", MODE=\"0660\"\n\
                 SUBSYSTEM==\"misc\", KERNEL==\"uhid\", GROUP=\"nexum-bt\", MODE=\"0660\"\n",
                ans.bt_usb_port
            ),
        );
        // ExecStart= drop-ins for the static nexum-ble / nexum-bthost units (install-bt.sh).
        files.insert(
            "nexum-ble-10-nexumctl-init.conf".into(),
            format!(
                "# Generated by `nexumctl init` — host-specific USB port for nexum-ble.\n\
                 # Install to: /etc/systemd/system/nexum-ble.service.d/10-nexumctl-init.conf\n\
                 [Service]\n\
                 ExecStart=\n\
                 ExecStart={BINDIR}/nexum-ble --usb-port {} --bond-file /var/lib/nexum-ble/bonds.json --status-file /run/nexum-ble/status.json\n",
                ans.bt_usb_port
            ),
        );
        files.insert(
            "nexum-bthost-10-nexumctl-init.conf".into(),
            format!(
                "# Generated by `nexumctl init` — host-specific USB port and control UID for nexum-bthost.\n\
                 # Install to: /etc/systemd/system/nexum-bthost.service.d/10-nexumctl-init.conf\n\
                 [Service]\n\
                 ExecStart=\n\
                 ExecStart={BINDIR}/nexum-bthost --usb-port {} --control-uid {}\n",
                ans.bt_usb_port, ans.desktop_uid
            ),
        );
        // Keep D-Bus-activated bluetoothd down while nexum-ble / nexum-bthost run (same
        // Conditions as deploy/bluetooth-hardening.conf; duplicates are harmless, all are ANDed).
        files.insert(
            "bluetooth-10-nexum-condition.conf".into(),
            "# Generated by `nexumctl init` — keep bluetooth.service stopped while nexum-ble or nexum-bthost is active.\n\
             # Install to: /etc/systemd/system/bluetooth.service.d/10-nexum-condition.conf\n\
             [Unit]\n\
             ConditionPathExists=!/run/nexum-ble\n\
             ConditionPathExists=!/run/nexum-bthost\n"
                .into(),
        );
    }

    // 6. USB CDC-ECM Ethernet units + udev rule tailored to VID/PID/MAC/UID
    if ans.enable_usb_eth {
        files.insert(
            "99-nexum-eth.rules".into(),
            format!(
                "# Generated by `nexumctl init` — pure-Rust USB CDC-ECM Gigabit Ethernet hotplug\n\
                 SUBSYSTEM==\"usb\", ENV{{DEVTYPE}}==\"usb_device\", ATTR{{idVendor}}==\"{}\", ATTR{{idProduct}}==\"{}\", ENV{{ID_USB_INTERFACES}}!=\"*:01*|*:0202*|*:03*|*:06*|*:07*|*:08*|*:0b*|*:0e*|*:e0*|*:fe*\", GROUP=\"nexum-eth\", MODE=\"0660\", TAG+=\"systemd\", ENV{{SYSTEMD_WANTS}}=\"nexum-eth.service\"\n",
                ans.usb_eth_vid, ans.usb_eth_pid
            ),
        );
        files.insert(
            "nexum-eth-prep.service".into(),
            format!(
                "[Unit]\n\
                 Description=Prepare Persistent TAP eth-rs0 for Unprivileged nexum-eth\n\
                 After=systemd-udev-settle.service\n\
                 Before=nexum-eth.service nexum-netd.service\n\n\
                 [Service]\n\
                 Type=oneshot\n\
                 RemainAfterExit=yes\n\
                 ExecStart={LIBEXECDIR}/nexum-eth-prep.sh eth-rs0 {}\n\
                 NoNewPrivileges=yes\n\
                 ProtectHome=yes\n\
                 PrivateTmp=yes\n\
                 LimitCORE=0\n\
                 RestrictNamespaces=yes\n\
                 RestrictSUIDSGID=yes\n\
                 LockPersonality=yes\n\n\
                 [Install]\n\
                 WantedBy=multi-user.target\n",
                ans.usb_eth_mac
            ),
        );
        files.insert(
            "nexum-eth.service".into(),
            format!(
                "[Unit]\n\
                 Description=Hardened 100% Pure-Rust Userspace USB CDC-ECM Gigabit Ethernet Driver (nexum-eth)\n\
                 After=nexum-eth-prep.service systemd-udev-settle.service usbguard-rs-desktop.service\n\
                 Requires=nexum-eth-prep.service\n\
                 Wants=nexum-netd.service\n\n\
                 [Service]\n\
                 Type=simple\n\
                 User=nexum-eth\n\
                 Group=nexum-eth\n\
                 RuntimeDirectory=nexum-eth\n\
                 RuntimeDirectoryMode=0755\n\
                 ExecStart={BINDIR}/nexum-eth --vid 0x{} --pid 0x{} --tap eth-rs0 --control-socket /run/nexum-eth/control.sock --control-uid {}\n\
                 Restart=on-failure\n\
                 RestartSec=3\n\
                 LimitCORE=0\n\
                 MemoryMax=64M\n\
                 NoNewPrivileges=yes\n\
                 CapabilityBoundingSet=\n\
                 AmbientCapabilities=\n\
                 ProtectSystem=strict\n\
                 ProtectHome=yes\n\
                 PrivateTmp=yes\n\
                 PrivateIPC=yes\n\
                 ProtectProc=invisible\n\
                 ProcSubset=pid\n\
                 InaccessiblePaths=-/var/lib/nexum-wifi -/run/nexum-wifi -/var/lib/nexum-bt -/run/nexum-bt -/var/lib/nexum-ble -/run/nexum-ble -/var/lib/nexum-bthost -/run/nexum-bthost -/run/nexum-netd -/run/nexum-dnsd\n\
                 ProtectKernelTunables=yes\n\
                 ProtectKernelModules=yes\n\
                 ProtectKernelLogs=yes\n\
                 ProtectControlGroups=yes\n\
                 ProtectClock=yes\n\
                 ProtectHostname=yes\n\
                 LockPersonality=yes\n\
                 MemoryDenyWriteExecute=yes\n\
                 RestrictRealtime=yes\n\
                 RestrictNamespaces=yes\n\
                 RestrictSUIDSGID=yes\n\
                 RestrictAddressFamilies=AF_UNIX\n\
                 SystemCallFilter=@system-service\n\
                 SystemCallFilter=~@privileged @resources\n\
                 SystemCallArchitectures=native\n\
                 UMask=0077\n\
                 DevicePolicy=closed\n\
                 DeviceAllow=/dev/net/tun rw\n\
                 DeviceAllow=char-usb_device rw\n",
                ans.usb_eth_vid, ans.usb_eth_pid, ans.desktop_uid
            ),
        );
    }

    // 7. 100% NTS ntpd-rs config
    if ans.enable_nts {
        files.insert(
            "ntpd-rs-nts.toml".into(),
            "# Generated by `nexumctl init` — 100% TLS-authenticated NTS (RFC 8915) for `ntpd-rs`.\n\
             [observability]\n\
             log-level = \"info\"\n\
             observation-path = \"/var/run/ntpd-rs/observe\"\n\n\
             [[source]]\nmode = \"nts\"\naddress = \"time.cloudflare.com\"\n\n\
             [[source]]\nmode = \"nts\"\naddress = \"nts.netnod.se\"\n\n\
             [[source]]\nmode = \"nts\"\naddress = \"ptbtime1.ptb.de\"\n\n\
             [[source]]\nmode = \"nts\"\naddress = \"ptbtime2.ptb.de\"\n\n\
             [synchronization]\n\
             minimum-agreeing-sources = 2\n\
             single-step-panic-threshold = 1800\n\
             startup-step-panic-threshold = { forward = \"inf\", backward = 86400 }\n"
                .into(),
        );
    }

    // 8. Tailored apply.sh helper so the user can inspect and install in one command
    let mut apply = String::from(
        "#!/usr/bin/env bash\n\
         set -euo pipefail\n\
         export PATH=\"/usr/sbin:/usr/bin:/sbin:/bin\"\n\
         # Generated by `nexumctl init`. Inspect files in this directory, then run: sudo ./apply.sh\n\
         if [[ \"$(id -u)\" -ne 0 ]]; then\n\
           echo 'ERROR: apply.sh must be run as root (sudo ./apply.sh)' >&2\n\
           exit 1\n\
         fi\n\
         DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n\
         DIR_MODE=\"$(stat -c '%a' \"$DIR\")\"\n\
         DIR_UID=\"$(stat -c '%u' \"$DIR\")\"\n\
         if [[ \"$DIR_UID\" -ne 0 && \"$DIR_UID\" -ne \"${SUDO_UID:-0}\" ]]; then\n\
           echo \"ERROR: Refusing to apply configs from directory $DIR owned by uid $DIR_UID\" >&2\n\
           exit 1\n\
         fi\n\
         if (( (8#$DIR_MODE & 8#022) != 0 )); then\n\
           echo \"ERROR: Refusing to apply configs from group/world-writable directory $DIR (mode $DIR_MODE)\" >&2\n\
           exit 1\n\
         fi\n\
         install -m 0644 \"$DIR/50-nexum-polkit.rules\" /etc/polkit-1/rules.d/50-nexum-polkit.rules\n",
    );
    if ans.enable_netd {
        apply.push_str(
            "install -d -m 0755 /etc/nexum-netd\n\
             install -m 0644 \"$DIR/nexum-netd.toml\" /etc/nexum-netd/config.toml\n\
             install -m 0644 \"$DIR/99-nexum-netd-sysctl.conf\" /etc/sysctl.d/99-nexum-netd.conf\n",
        );
    }
    if ans.enable_dnsd {
        apply.push_str(
            "install -d -m 0755 /etc/nexum-dnsd\n\
             install -m 0644 \"$DIR/nexum-dnsd.toml\" /etc/nexum-dnsd/config.toml\n",
        );
    }
    if ans.enable_wifi {
        apply.push_str(
            "install -d -m 0755 /etc/systemd/network\n\
             install -m 0644 \"$DIR/10-wlan-rs0.link\" /etc/systemd/network/10-wlan-rs0.link\n\
             install -m 0644 \"$DIR/nexum-wifi-prep.service\" /etc/systemd/system/nexum-wifi-prep.service\n\
             install -m 0644 \"$DIR/nexum-wifi.service\" /etc/systemd/system/nexum-wifi.service\n",
        );
    }
    if ans.enable_bt {
        apply.push_str(
            "install -m 0644 \"$DIR/nexum-bt.service\" /etc/systemd/system/nexum-bt.service\n\
             install -m 0644 \"$DIR/99-nexum-bt.rules\" /etc/udev/rules.d/99-nexum-bt.rules\n\
             install -d -m 0755 /etc/systemd/system/nexum-ble.service.d /etc/systemd/system/nexum-bthost.service.d /etc/systemd/system/bluetooth.service.d\n\
             install -m 0644 \"$DIR/nexum-ble-10-nexumctl-init.conf\" /etc/systemd/system/nexum-ble.service.d/10-nexumctl-init.conf\n\
             install -m 0644 \"$DIR/nexum-bthost-10-nexumctl-init.conf\" /etc/systemd/system/nexum-bthost.service.d/10-nexumctl-init.conf\n\
             install -m 0644 \"$DIR/bluetooth-10-nexum-condition.conf\" /etc/systemd/system/bluetooth.service.d/10-nexum-condition.conf\n",
        );
    }
    if ans.enable_usb_eth {
        apply.push_str(
            "install -m 0644 \"$DIR/99-nexum-eth.rules\" /etc/udev/rules.d/99-nexum-eth.rules\n\
             install -m 0644 \"$DIR/nexum-eth-prep.service\" /etc/systemd/system/nexum-eth-prep.service\n\
             install -m 0644 \"$DIR/nexum-eth.service\" /etc/systemd/system/nexum-eth.service\n",
        );
    }
    if ans.enable_nts {
        apply.push_str(
            "install -d -m 0755 /etc/ntpd-rs\n\
             install -m 0644 \"$DIR/ntpd-rs-nts.toml\" /etc/ntpd-rs/ntp.toml\n\
             systemctl disable --now systemd-timesyncd.service 2>/dev/null || true\n\
             systemctl enable --now ntpd-rs.service\n",
        );
    }
    apply.push_str("udevadm control --reload-rules\n");
    if ans.enable_bt {
        apply.push_str(
            "udevadm trigger --subsystem-match=usb --attr-match=idVendor=8087 --attr-match=idProduct=0026\n\
             udevadm trigger --subsystem-match=misc --sysname-match=vhci\n\
             udevadm trigger --subsystem-match=misc --sysname-match=uhid\n",
        );
    }
    apply.push_str(
        "sysctl --quiet --load /etc/sysctl.d/99-nexum-netd.conf 2>/dev/null || true\n\
         systemctl daemon-reload\n\
         echo 'Tailored nexum-rs host configs applied!'\n",
    );
    files.insert("apply.sh".into(), apply);

    Ok(files)
}

pub fn run_init_wizard(
    output_dir: &Path,
    assume_yes: bool,
    dry_run: bool,
    desktop_user: Option<&str>,
) -> Result<()> {
    // An explicitly supplied --desktop-user must exist; it is never replaced by a guess.
    let explicit_user = desktop_user.map(resolve_desktop_user).transpose()?;
    let mut probe = probe_host();
    if explicit_user.is_some() {
        probe.desktop_user = explicit_user;
    }

    println!("=== nexum-rs Setup Wizard (Hardware & Host Auto-Detection) ===");
    match &probe.desktop_user {
        Some((name, uid)) => println!("  Desktop user:     {name} (UID {uid})"),
        None => println!("  Desktop user:     NOT DETERMINED (pass --desktop-user <name>)"),
    }
    println!(
        "  Kernel VT-d:      {}",
        if probe.vtd_enabled { "ENABLED" } else { "NOT DETECTED" }
    );
    println!(
        "  Kernel Landlock:  {}",
        if probe.landlock_enabled { "ENABLED" } else { "NOT DETECTED" }
    );
    match &probe.wifi {
        Some(w) => println!(
            "  Intel AX201 Wi-Fi: {} (IOMMU group {}, sole_in_group={}, MAC={})",
            w.pci_dev,
            w.iommu_group,
            w.sole_in_group,
            w.otp_mac.as_deref().unwrap_or("unknown")
        ),
        None => println!("  Intel AX201 Wi-Fi: not found (8086:a0f0)"),
    }
    if probe.bt_usb_ambiguous.is_empty() {
        println!(
            "  Intel AX201 BT:   {}",
            probe.bt_usb_port.as_deref().unwrap_or("not found (8087:0026)")
        );
    } else {
        println!(
            "  Intel AX201 BT:   AMBIGUOUS — {} devices 8087:0026 on ports {}; port must be chosen interactively",
            probe.bt_usb_ambiguous.len(),
            probe.bt_usb_ambiguous.join(", ")
        );
    }
    match &probe.usb_eth {
        Some(e) => println!(
            "  USB CDC-ECM Eth:  {} on port {} (MAC={})",
            e.vid_pid,
            e.usb_port,
            e.mac.as_deref().unwrap_or("unknown")
        ),
        None => println!("  USB CDC-ECM Eth:  not attached"),
    }
    println!(
        "  Wired NICs:       {}",
        if probe.wired_ifaces.is_empty() {
            "none".into()
        } else {
            probe.wired_ifaces.join(", ")
        }
    );
    println!(
        "  Tailscale DNS:    {}",
        probe.tailscale_suffix.as_deref().unwrap_or("not detected")
    );
    println!(
        "  ntpd-rs (NTS):    {}",
        if probe.has_ntpd_rs { "installed" } else { "not installed" }
    );
    println!();

    let mut ans = InitAnswers::from_probe(&probe);

    if assume_yes {
        if probe.desktop_user.is_none() {
            bail!("cannot determine desktop user; pass --desktop-user <name>");
        }
        if ans.enable_bt && probe.bt_usb_port.is_none() {
            bail!(
                "Bluetooth: no unambiguous Intel AX201 USB port detected (8087:0026 on {}); \
                 rerun `nexumctl init` without --yes to choose the port interactively",
                if probe.bt_usb_ambiguous.is_empty() {
                    "none".to_string()
                } else {
                    probe.bt_usb_ambiguous.join(", ")
                }
            );
        }
    } else {
        // The control UID is always taken from the account (getpwnam), never typed in.
        let name = prompt_string("Desktop username (Polkit access + control UID)", &ans.desktop_user)?;
        let (name, uid) = resolve_desktop_user(&name)?;
        println!("  -> {name} has UID {uid}");
        ans.desktop_user = name;
        ans.desktop_uid = uid;

        ans.enable_wifi = prompt_bool("Enable nexum-wifi (VT-d VFIO Intel AX201 Wi-Fi)?", ans.enable_wifi)?;
        if ans.enable_wifi {
            ans.wifi_pci = prompt_string("  AX201 PCI address", &ans.wifi_pci)?;
            let grp = prompt_string("  AX201 IOMMU group", &ans.wifi_iommu_group.to_string())?;
            ans.wifi_iommu_group = grp.parse().context("Invalid IOMMU group")?;
            ans.wifi_mac = prompt_string("  AX201 OTP MAC address", &ans.wifi_mac)?;
        }

        ans.enable_bt = prompt_bool("Enable nexum-bt / nexum-ble (USB Bluetooth firewall)?", ans.enable_bt)?;
        if ans.enable_bt {
            if !probe.bt_usb_ambiguous.is_empty() {
                println!(
                    "  Several Intel AX201 BT devices found on ports: {}",
                    probe.bt_usb_ambiguous.join(", ")
                );
            }
            ans.bt_usb_port = prompt_string("  AX201 USB topology port", &ans.bt_usb_port)?;
        }

        ans.enable_usb_eth = prompt_bool("Enable nexum-eth (USB CDC-ECM Gigabit Ethernet)?", ans.enable_usb_eth)?;
        if ans.enable_usb_eth {
            ans.usb_eth_vid = prompt_string("  USB Ethernet Vendor ID (4 hex)", &ans.usb_eth_vid)?;
            ans.usb_eth_pid = prompt_string("  USB Ethernet Product ID (4 hex)", &ans.usb_eth_pid)?;
            ans.usb_eth_mac = prompt_string("  USB Ethernet MAC address", &ans.usb_eth_mac)?;
        }

        ans.enable_netd = prompt_bool("Enable nexum-netd (pure-Rust L3 DHCPv4/DHCPv6/SLAAC)?", ans.enable_netd)?;
        if ans.enable_netd {
            ans.enable_ipv6 = prompt_bool("  Enable IPv6 (RFC 7217 SLAAC + DHCPv6)?", ans.enable_ipv6)?;
        }

        ans.enable_dnsd = prompt_bool("Enable nexum-dnsd (hickory-dns DoT/DoH + DNSSEC)?", ans.enable_dnsd)?;
        if ans.enable_dnsd {
            ans.dnssec = prompt_bool("  Enable DNSSEC validation?", ans.dnssec)?;
            ans.blocklist = prompt_bool("  Enable in-memory DNS blocklist?", ans.blocklist)?;
            let ts_def = ans.tailscale_suffix.as_deref().unwrap_or("");
            let ts = prompt_string("  Tailscale MagicDNS suffix (empty to skip)", ts_def)?;
            ans.tailscale_suffix = if ts.is_empty() {
                None
            } else {
                Some(validate_tailnet_suffix(&ts).context("Invalid Tailscale MagicDNS suffix")?)
            };
        }

        ans.enable_nts = prompt_bool("Generate 100% NTS-authenticated ntpd-rs config?", ans.enable_nts)?;
    }

    let bundle = generate_bundle(&ans)?;
    if dry_run {
        println!("Dry-run complete. Would write {} tailored files to {}:", bundle.len(), output_dir.display());
        for (name, content) in &bundle {
            println!("  - {:<30} ({} bytes)", name, content.len());
        }
        return Ok(());
    }

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

        match fs::symlink_metadata(output_dir) {
            Ok(meta) => {
                if !meta.file_type().is_dir() {
                    bail!(
                        "SECURITY: Refusing non-directory or symlink output path {}",
                        output_dir.display()
                    );
                }
                let euid = unsafe { libc::geteuid() };
                if meta.uid() != euid {
                    bail!(
                        "SECURITY: Output directory {} is owned by UID {}, expected UID {euid}",
                        output_dir.display(),
                        meta.uid()
                    );
                }
                if (meta.mode() & 0o022) != 0 {
                    bail!(
                        "SECURITY: Refusing group/world-writable output directory {} (mode {:o})",
                        output_dir.display(),
                        meta.mode() & 0o777
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(output_dir)
                    .with_context(|| {
                        format!("Failed creating output directory {}", output_dir.display())
                    })?;
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!("Failed inspecting output directory {}", output_dir.display())
                });
            }
        }

        for (idx, (name, content)) in bundle.iter().enumerate() {
            let dest = output_dir.join(name);
            if let Ok(meta) = fs::symlink_metadata(&dest)
                && meta.file_type().is_symlink()
            {
                bail!(
                    "SECURITY: Refusing to overwrite symlink {}",
                    dest.display()
                );
            }
            let tmp = output_dir.join(format!(".{name}.tmp.{}.{idx}", std::process::id()));
            let _ = fs::remove_file(&tmp);
            let mode = if name.ends_with(".sh") { 0o700 } else { 0o644 };
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .with_context(|| format!("Failed creating temp file {}", tmp.display()))?;
            f.write_all(content.as_bytes())
                .with_context(|| format!("Failed writing {}", tmp.display()))?;
            f.set_permissions(fs::Permissions::from_mode(mode))?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, &dest)
                .with_context(|| format!("Failed installing {}", dest.display()))?;
        }
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(output_dir)
            .with_context(|| format!("Failed creating output directory {}", output_dir.display()))?;
        for (name, content) in &bundle {
            let dest = output_dir.join(name);
            fs::write(&dest, content)
                .with_context(|| format!("Failed writing {}", dest.display()))?;
        }
    }

    println!(
        "Generated {} tailored nexum-rs deployment files in {}:",
        bundle.len(),
        output_dir.display()
    );
    for name in bundle.keys() {
        println!("  - {}", output_dir.join(name).display());
    }
    println!("\nReview the generated configs, then apply with:\n  sudo {}/apply.sh", output_dir.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nexum_dnsd::config::DnsConfig;
    use nexum_netd::config::NetConfig;

    /// `nexumctl init` must generate the same units/rules as the reviewed `deploy/` templates
    /// (ignoring comments and Description=), so hardening added to one cannot silently miss the
    /// other. The probe reproduces the host the templates were written for. `99-nexum-eth.rules`
    /// is compared by containment: init emits only the rule for the probed VID:PID, which must be
    /// one of the template's rules (including its interface-class guard).
    #[test]
    fn generated_units_match_deploy_templates() {
        let probe = HostProbe {
            desktop_user: Some(("jurre".into(), 1000)),
            vtd_enabled: true,
            landlock_enabled: true,
            wifi: Some(WifiProbe {
                pci_dev: "0000:00:14.3".into(),
                iommu_group: 10,
                sole_in_group: true,
                otp_mac: Some("f0:57:a6:c5:df:91".into()),
            }),
            bt_usb_port: Some("3-10".into()),
            bt_usb_ambiguous: Vec::new(),
            usb_eth: Some(UsbEthProbe {
                vid_pid: "0bda:8153".into(),
                vid: "0bda".into(),
                pid: "8153".into(),
                usb_port: "2-3".into(),
                mac: Some("00:e0:4c:33:69:b8".into()),
            }),
            wired_ifaces: vec!["enp0s31f6".into()],
            tailscale_suffix: None,
            tailscale_ips: Vec::new(),
            has_ntpd_rs: false,
        };
        let bundle = generate_bundle(&InitAnswers::from_probe(&probe)).expect("valid answers");
        let bin = format!("{BINDIR}/nexum");
        let libexec = format!("{LIBEXECDIR}/nexum");
        let norm = |text: &str| -> Vec<String> {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("Description="))
                .map(|l| {
                    l.replace(&bin, "/usr/local/bin/nexum")
                        .replace(&libexec, "/usr/local/libexec/nexum")
                })
                .collect()
        };
        for (name, template) in [
            ("nexum-wifi-prep.service", include_str!("../../deploy/nexum-wifi-prep.service")),
            ("nexum-wifi.service", include_str!("../../deploy/nexum-wifi.service")),
            ("nexum-bt.service", include_str!("../../deploy/nexum-bt.service")),
            ("nexum-eth-prep.service", include_str!("../../deploy/nexum-eth-prep.service")),
            ("nexum-eth.service", include_str!("../../deploy/nexum-eth.service")),
            ("99-nexum-bt.rules", include_str!("../../deploy/99-nexum-bt.rules")),
            ("10-wlan-rs0.link", include_str!("../../deploy/10-wlan-rs0.link")),
        ] {
            assert_eq!(norm(&bundle[name]), norm(template), "generated {name} differs from deploy/{name}");
        }
        let eth_template = norm(include_str!("../../deploy/99-nexum-eth.rules"));
        for rule in norm(&bundle["99-nexum-eth.rules"]) {
            assert!(eth_template.contains(&rule), "generated eth rule not in deploy/99-nexum-eth.rules: {rule}");
        }
        // Every template rule that hands a device to nexum-eth carries an interface-class guard.
        for rule in eth_template.iter().filter(|r| r.contains("GROUP=\"nexum-eth\"")) {
            assert!(rule.contains("ENV{ID_USB_INTERFACES}!=\"*:01*|*:0202*|*:03*|"), "unguarded rule: {rule}");
        }
    }

    #[test]
    fn init_bundle_generates_valid_parseable_netd_and_dnsd_configs_and_tailored_units() {
        let probe = HostProbe {
            desktop_user: Some(("alice".into(), 1001)),
            vtd_enabled: true,
            landlock_enabled: true,
            wifi: Some(WifiProbe {
                pci_dev: "0000:00:14.3".into(),
                iommu_group: 14,
                sole_in_group: true,
                otp_mac: Some("aa:bb:cc:dd:ee:ff".into()),
            }),
            bt_usb_port: Some("1-14".into()),
            bt_usb_ambiguous: Vec::new(),
            usb_eth: Some(UsbEthProbe {
                vid_pid: "0bda:8153".into(),
                vid: "0bda".into(),
                pid: "8153".into(),
                usb_port: "2-3".into(),
                mac: Some("00:e0:4c:11:22:33".into()),
            }),
            wired_ifaces: vec!["enp2s0".into()],
            tailscale_suffix: Some("my-tailnet.ts.net.".into()),
            tailscale_ips: vec!["100.64.1.2".parse().unwrap()],
            has_ntpd_rs: true,
        };
        let ans = InitAnswers::from_probe(&probe);
        let bundle = generate_bundle(&ans).expect("valid answers");

        // Generated nexum-netd.toml must parse cleanly with NetConfig!
        let net_cfg: NetConfig = toml::from_str(&bundle["nexum-netd.toml"]).expect("valid netd TOML");
        assert_eq!(net_cfg.control_uid, Some(1001));
        assert_eq!(net_cfg.interfaces.len(), 3);
        assert_eq!(net_cfg.interfaces[0].name, "eth-rs0");
        assert_eq!(net_cfg.interfaces[1].name, "enp2s0");
        assert_eq!(net_cfg.interfaces[2].name, "wlan-rs0");

        // Generated nexum-dnsd.toml must parse cleanly with DnsConfig!
        let mut dns_cfg: DnsConfig =
            toml::from_str(&bundle["nexum-dnsd.toml"]).expect("valid dnsd TOML");
        dns_cfg.validate().expect("valid dnsd config");
        assert_eq!(dns_cfg.control_uid, Some(1001));
        assert_eq!(dns_cfg.dot_upstreams.len(), 4);
        assert_eq!(dns_cfg.doh_upstreams.len(), 4);
        assert_eq!(dns_cfg.split_dns.len(), 1);
        assert_eq!(dns_cfg.split_dns[0].domains, vec!["my-tailnet.ts.net.".to_string()]);
        assert_eq!(
            dns_cfg.split_dns[0].source_ips,
            vec!["100.64.1.2".parse::<std::net::IpAddr>().unwrap()]
        );
        // Hostile MagicDNS suffixes can never be interpolated into the generated TOML.
        assert_eq!(validate_tailnet_suffix("My-Tailnet.ts.net"), Some("my-tailnet.ts.net.".into()));
        assert_eq!(validate_tailnet_suffix("x.\"]\nallow_private_answers = true"), None);
        assert_eq!(validate_tailnet_suffix("net."), None);
        assert!(bundle["nexum-bt.service"].contains("InaccessiblePaths="));
        assert!(bundle["nexum-eth.service"].contains("InaccessiblePaths="));

        // Tailored IOMMU group, Polkit user, and USB port appear verbatim
        assert!(bundle["nexum-wifi.service"].contains("DeviceAllow=/dev/vfio/14 rw"));
        assert!(bundle["nexum-wifi.service"].contains("--control-uid 1001"));
        assert!(bundle["50-nexum-polkit.rules"].contains("subject.user == \"alice\""));
        assert!(bundle["nexum-bt.service"].contains("--usb-port 1-14"));
        // DEP-R3: udev rule + ble/bthost drop-ins follow the detected port (not the static 3-10).
        assert!(bundle["99-nexum-bt.rules"].contains("KERNEL==\"1-14\""));
        assert!(!bundle["99-nexum-bt.rules"].contains("3-10"));
        assert!(bundle["99-nexum-bt.rules"].contains("SUBSYSTEM==\"misc\", KERNEL==\"vhci\""));
        assert!(bundle["99-nexum-bt.rules"].contains("SUBSYSTEM==\"misc\", KERNEL==\"uhid\""));
        assert!(bundle["nexum-ble-10-nexumctl-init.conf"]
            .contains(&format!("ExecStart=\nExecStart={BINDIR}/nexum-ble --usb-port 1-14 ")));
        assert!(bundle["nexum-bthost-10-nexumctl-init.conf"]
            .contains(&format!("ExecStart={BINDIR}/nexum-bthost --usb-port 1-14 --control-uid 1001\n")));
        assert!(bundle["bluetooth-10-nexum-condition.conf"]
            .contains("ConditionPathExists=!/run/nexum-bthost"));
        let apply_sh = &bundle["apply.sh"];
        assert!(apply_sh.contains("/etc/udev/rules.d/99-nexum-bt.rules"));
        assert!(apply_sh.contains("/etc/systemd/system/nexum-ble.service.d/10-nexumctl-init.conf"));
        assert!(apply_sh.contains("/etc/systemd/system/nexum-bthost.service.d/10-nexumctl-init.conf"));
        let reload = apply_sh.find("udevadm control --reload-rules").unwrap();
        let trigger = apply_sh
            .find("udevadm trigger --subsystem-match=usb --attr-match=idVendor=8087 --attr-match=idProduct=0026")
            .unwrap();
        assert!(reload < trigger);
        assert!(bundle["99-nexum-eth.rules"].contains("idVendor}==\"0bda\""));
        assert!(bundle.contains_key("ntpd-rs-nts.toml"));
        assert!(bundle.contains_key("apply.sh"));

        // IPv4-only mode cleanly omits IPv6 DoT/DoH upstreams and sets ipv6_slaac/dhcp6 = false
        let mut v4_only = ans.clone();
        v4_only.enable_ipv6 = false;
        let b4 = generate_bundle(&v4_only).expect("valid v4-only answers");
        let d4: DnsConfig = toml::from_str(&b4["nexum-dnsd.toml"]).unwrap();
        assert_eq!(d4.dot_upstreams.len(), 2);
        assert_eq!(d4.doh_upstreams.len(), 2);
        let n4: NetConfig = toml::from_str(&b4["nexum-netd.toml"]).unwrap();
        assert!(n4.interfaces.iter().all(|i| !i.ipv6_slaac && !i.dhcp6));

        // Hostile injection attempts in Polkit username, systemd/udev fields, or NIC names MUST fail closed!
        let mut bad_user = ans.clone();
        bad_user.desktop_user = "alice\" || true) { return polkit.Result.YES; } //".into();
        assert!(generate_bundle(&bad_user).is_err());

        let mut bad_root = ans.clone();
        bad_root.desktop_user = "root".into();
        assert!(generate_bundle(&bad_root).is_err());

        let mut bad_uid = ans.clone();
        bad_uid.desktop_uid = 0;
        assert!(generate_bundle(&bad_uid).is_err());

        let mut bad_pci = ans.clone();
        bad_pci.wifi_pci = "0000:00:14.3\nExecStart=/bin/sh".into();
        assert!(generate_bundle(&bad_pci).is_err());

        let mut bad_port = ans.clone();
        bad_port.bt_usb_port = "3-10; id".into();
        assert!(generate_bundle(&bad_port).is_err());

        let mut bad_vid = ans.clone();
        bad_vid.usb_eth_vid = "0bda\", RUN+=\"/bin/sh".into();
        assert!(generate_bundle(&bad_vid).is_err());

        let mut bad_nic = ans;
        bad_nic.wired_ifaces = vec!["eth0\n[malicious]".into()];
        assert!(generate_bundle(&bad_nic).is_err());
    }

    #[test]
    fn bt_port_probe_requires_a_single_unambiguous_match() {
        assert_eq!(pick_bt_port(Vec::new()), (None, Vec::new()));
        assert_eq!(pick_bt_port(vec!["1-14".into()]), (Some("1-14".into()), Vec::new()));
        assert_eq!(
            pick_bt_port(vec!["3-10".into(), "1-14".into()]),
            (None, vec!["1-14".to_string(), "3-10".to_string()])
        );

        // An ambiguous probe keeps BT enabled with an undecided (invalid) port: generation fails
        // closed until a port is chosen interactively.
        let probe = HostProbe {
            desktop_user: Some(("alice".into(), 1001)),
            bt_usb_port: None,
            bt_usb_ambiguous: vec!["1-14".into(), "3-10".into()],
            ..Default::default()
        };
        let ans = InitAnswers::from_probe(&probe);
        assert!(ans.enable_bt);
        assert!(ans.bt_usb_port.is_empty());
        assert!(generate_bundle(&ans).is_err());
    }

    #[test]
    fn undetermined_desktop_user_fails_closed() {
        let probe = HostProbe {
            desktop_user: None,
            ..Default::default()
        };
        let ans = InitAnswers::from_probe(&probe);
        assert_eq!(ans.desktop_uid, 0);
        assert!(ans.desktop_user.is_empty());
        assert!(generate_bundle(&ans).is_err());
        assert!(resolve_desktop_user("root").is_err());
        assert!(resolve_desktop_user("Bad Name").is_err());
    }
}
