//! `nexumctl doctor` — full-stack security & runtime self-audit for `nexum-rs`.
//!
//! Verifies kernel module isolation, daemon capabilities (`CapEff=0`), in-process
//! Landlock/Seccomp sandboxes, systemd unit health, L3 IPv4+IPv6 leases, live DNSSEC
//! validation (`AD=1`), DNS blocklist freshness, and `ntpd-rs` NTS time sync.

use anyhow::{Result, bail};
use nexum_bt::control::ControlRequest;
use nexum_bthost::control::BtHostRequest;
use nexum_dnsd::control::DnsControlRequest;
use nexum_eth::control::EthControlRequest;
use nexum_netd::ipc::{NetControlRequest, sanitize_display};
use nexum_wifi::control::WifiControlRequest;
use serde::Serialize;
use std::io::{IsTerminal, Read};
use std::net::UdpSocket;
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::{bt_call, bthost_call, dns_call, eth_call, net_call, unit_is_active, wifi_call};

const BLE_STATUS_PATH: &str = "/run/nexum-ble/status.json";
const BLOCKLIST_PATH: &str = "/var/lib/nexum-dnsd/blocklist.txt";
const LEGACY_BLOCKLIST_PATH: &str = "/etc/nexum-dnsd/blocklist.txt";
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub category: &'static str,
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

#[derive(Debug, Serialize)]
pub struct DoctorReport {
    pub passed: usize,
    pub warnings: usize,
    pub failed: usize,
    pub checks: Vec<CheckItem>,
}

pub fn run_doctor(as_json: bool) -> Result<()> {
    let mut checks = Vec::new();

    check_kernel_modules(&mut checks);
    check_daemons_and_sandboxes(&mut checks);
    check_systemd_health(&mut checks);
    check_l3_connectivity(&mut checks);
    check_dns_and_dnssec(&mut checks);
    check_nts_time(&mut checks);

    let passed = checks.iter().filter(|c| c.status == CheckStatus::Pass).count();
    let warnings = checks.iter().filter(|c| c.status == CheckStatus::Warn).count();
    let failed = checks.iter().filter(|c| c.status == CheckStatus::Fail).count();

    let report = DoctorReport {
        passed,
        warnings,
        failed,
        checks,
    };

    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let color = std::io::stdout().is_terminal();
        for item in &report.checks {
            let badge = match (item.status, color) {
                (CheckStatus::Pass, true) => "\x1b[32m[PASS]\x1b[0m",
                (CheckStatus::Warn, true) => "\x1b[33m[WARN]\x1b[0m",
                (CheckStatus::Fail, true) => "\x1b[31m[FAIL]\x1b[0m",
                (CheckStatus::Pass, false) => "[PASS]",
                (CheckStatus::Warn, false) => "[WARN]",
                (CheckStatus::Fail, false) => "[FAIL]",
            };
            println!(
                "{badge} {:<10} {:<24} {}",
                item.category, item.name, item.detail
            );
        }
        println!();
        println!(
            "Summary: {} passed, {} warning(s), {} failed",
            report.passed, report.warnings, report.failed
        );
    }

    if report.failed > 0 {
        bail!("nexumctl doctor reported {} failing check(s)", report.failed);
    }
    Ok(())
}

fn find_loaded_modules(proc_modules: &str, forbidden: &[&str]) -> Vec<String> {
    let mut found = Vec::new();
    for line in proc_modules.lines() {
        if let Some(name) = line.split_whitespace().next()
            && forbidden.contains(&name)
        {
            found.push(name.to_string());
        }
    }
    found
}

fn check_kernel_modules(checks: &mut Vec<CheckItem>) {
    let Ok(proc_mods) = std::fs::read_to_string("/proc/modules") else {
        checks.push(CheckItem {
            category: "kernel",
            name: "Module isolation".into(),
            status: CheckStatus::Warn,
            detail: "Cannot read /proc/modules".into(),
        });
        return;
    };

    let wifi_mods = find_loaded_modules(&proc_mods, &["iwlwifi", "iwlmvm", "mac80211", "cfg80211"]);
    if wifi_mods.is_empty() {
        checks.push(CheckItem {
            category: "kernel",
            name: "Wi-Fi modules".into(),
            status: CheckStatus::Pass,
            detail: "0 kernel Wi-Fi modules loaded (iwlwifi/iwlmvm/mac80211/cfg80211 absent)".into(),
        });
    } else {
        checks.push(CheckItem {
            category: "kernel",
            name: "Wi-Fi modules".into(),
            status: CheckStatus::Fail,
            detail: format!("Conflicting kernel Wi-Fi modules loaded: {}", wifi_mods.join(", ")),
        });
    }

    let eth_mods = find_loaded_modules(&proc_mods, &["r8152", "cdc_ether", "cdc_ncm", "usbnet"]);
    if eth_mods.is_empty() {
        checks.push(CheckItem {
            category: "kernel",
            name: "USB-Eth modules".into(),
            status: CheckStatus::Pass,
            detail: "0 kernel USB-Ethernet modules loaded (r8152/cdc_ether/cdc_ncm/usbnet absent)".into(),
        });
    } else {
        checks.push(CheckItem {
            category: "kernel",
            name: "USB-Eth modules".into(),
            status: CheckStatus::Warn,
            detail: format!("Kernel USB-Ethernet modules loaded: {}", eth_mods.join(", ")),
        });
    }
}

fn parse_proc_status_field(status_txt: &str, prefix: &str) -> Option<String> {
    for line in status_txt.lines() {
        if let Some(rest) = line.strip_prefix(prefix) {
            return Some(rest.trim().to_string());
        }
    }
    None
}

#[cfg(test)]
fn parse_proc_status_cap_eff(status_txt: &str) -> Option<String> {
    parse_proc_status_field(status_txt, "CapEff:")
}

fn service_main_pid(unit: &str) -> Option<u32> {
    let out = Command::new("/usr/bin/systemctl")
        .args(["show", "-p", "MainPID", "--value", unit])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let pid: u32 = String::from_utf8_lossy(&out.stdout).trim().parse().ok()?;
    (pid > 0).then_some(pid)
}

fn is_zero_cap_hex(cap: &str) -> bool {
    !cap.is_empty() && cap.chars().all(|c| c == '0')
}

/// Independently verify from `/proc/{pid}/status` that a daemon has ZERO effective/permitted/ambient
/// capabilities, `NoNewPrivs: 1`, and `Seccomp: 2` (BPF filter mode).
fn check_pid_sandbox(pid: u32) -> Option<(bool, String)> {
    let txt = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let cap_eff = parse_proc_status_field(&txt, "CapEff:")?;
    let cap_prm = parse_proc_status_field(&txt, "CapPrm:").unwrap_or_default();
    let cap_amb = parse_proc_status_field(&txt, "CapAmb:").unwrap_or_default();
    let nnp = parse_proc_status_field(&txt, "NoNewPrivs:").unwrap_or_default();
    let seccomp = parse_proc_status_field(&txt, "Seccomp:").unwrap_or_default();
    let ok = is_zero_cap_hex(&cap_eff)
        && is_zero_cap_hex(&cap_prm)
        && is_zero_cap_hex(&cap_amb)
        && nnp == "1"
        && seccomp == "2";
    let desc = if ok {
        "CapEff/Prm/Amb=0, NNP=1, Seccomp=2".to_string()
    } else {
        format!("CapEff={cap_eff} CapPrm={cap_prm} CapAmb={cap_amb} NNP={nnp} Seccomp={seccomp}")
    };
    Some((ok, desc))
}

fn check_service_zero_cap(unit: &str) -> Option<(u32, bool, String)> {
    let pid = service_main_pid(unit)?;
    let (ok, desc) = check_pid_sandbox(pid)?;
    Some((pid, ok, desc))
}

fn check_daemons_and_sandboxes(checks: &mut Vec<CheckItem>) {
    // 1. nexum-wifi
    match wifi_call(&WifiControlRequest::Status) {
        Ok(w) => {
            let cap_info = check_service_zero_cap("nexum-wifi.service");
            let (status, cap_str) = match &cap_info {
                Some((_, true, d)) => (CheckStatus::Pass, d.clone()),
                Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
                None => (CheckStatus::Warn, "sandbox=unverified".to_string()),
            };
            let state_desc = if w.connected {
                format!(
                    "CONNECTED {} ({} dBm, {})",
                    sanitize_display(w.ssid.as_deref().unwrap_or("?"), 48),
                    w.rssi_dbm.unwrap_or(0),
                    sanitize_display(w.phy_mode.as_deref().unwrap_or("-"), 24)
                )
            } else {
                sanitize_display(&w.state, 48)
            };
            checks.push(CheckItem {
                category: "daemon",
                name: "nexum-wifi".into(),
                status,
                detail: format!("{state_desc}, IOMMU grp {}, {cap_str}", w.iommu_group),
            });
        }
        Err(e) => checks.push(CheckItem {
            category: "daemon",
            name: "nexum-wifi".into(),
            status: CheckStatus::Fail,
            detail: format!("Unreachable: {e}"),
        }),
    }

    // 2. nexum-netd
    match net_call(&NetControlRequest::Status) {
        Ok(n) => {
            let worker_proc = check_pid_sandbox(n.worker_pid);
            let worker_ok = match &worker_proc {
                Some((ok, _)) => *ok,
                None => n.worker_zero_cap,
            };
            let sandbox_ok = n.worker_zero_cap && worker_ok && n.landlock_abi > 0 && n.seccomp_active;
            let worker_desc = worker_proc
                .map(|(_, d)| d)
                .unwrap_or_else(|| format!("CapEff=0={} (unverified)", n.worker_zero_cap));
            checks.push(CheckItem {
                category: "daemon",
                name: "nexum-netd".into(),
                status: if sandbox_ok {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                detail: format!(
                    "worker PID {} ({worker_desc}), Landlock v{}, Seccomp={}",
                    n.worker_pid,
                    n.landlock_abi,
                    if n.seccomp_active { "ON" } else { "OFF" }
                ),
            });
        }
        Err(e) => checks.push(CheckItem {
            category: "daemon",
            name: "nexum-netd".into(),
            status: CheckStatus::Fail,
            detail: format!("Unreachable: {e}"),
        }),
    }

    // 3. nexum-dnsd
    match dns_call(&DnsControlRequest::Status) {
        Ok(d) => {
            let cap_info = check_service_zero_cap("nexum-dnsd.service");
            let sandbox_base = d.landlock_abi > 0 && d.seccomp_active;
            let (status, cap_desc) = match &cap_info {
                Some((_, true, d)) if sandbox_base => (CheckStatus::Pass, d.clone()),
                Some((_, true, d)) => (CheckStatus::Fail, d.clone()),
                Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
                None if sandbox_base => (CheckStatus::Warn, "sandbox=unverified".to_string()),
                None => (CheckStatus::Fail, "sandbox=unverified".to_string()),
            };
            checks.push(CheckItem {
                category: "daemon",
                name: "nexum-dnsd".into(),
                status,
                detail: format!(
                    "{cap_desc}, Landlock v{}, Seccomp={}, mode={}",
                    d.landlock_abi,
                    if d.seccomp_active { "ON" } else { "OFF" },
                    sanitize_display(&d.mode, 32)
                ),
            });
        }
        Err(e) => checks.push(CheckItem {
            category: "daemon",
            name: "nexum-dnsd".into(),
            status: CheckStatus::Fail,
            detail: format!("Unreachable: {e}"),
        }),
    }

    // 4. nexum-bthost (Dual-Mode) / nexum-bt (Full Mode) / nexum-ble (Travel Mode)
    if let Ok(bh) = bthost_call(&BtHostRequest::Status) {
        let cap_info = check_service_zero_cap("nexum-bthost.service");
        let sandbox_base = bh.landlock_abi > 0 && bh.seccomp_active;
        let (status, cap_desc) = match &cap_info {
            Some((_, true, d)) if sandbox_base => (CheckStatus::Pass, d.clone()),
            Some((_, true, d)) => (CheckStatus::Fail, d.clone()),
            Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
            None if sandbox_base => (CheckStatus::Warn, "sandbox=unverified".to_string()),
            None => (CheckStatus::Fail, "sandbox=unverified".to_string()),
        };
        checks.push(CheckItem {
            category: "daemon",
            name: "nexum-bthost".into(),
            status,
            detail: format!(
                "Dual-Mode (port {}, {} paired, {} BLE, {cap_desc}, Landlock v{}, Seccomp={})",
                sanitize_display(&bh.usb_port, 16),
                bh.paired_devices.len(),
                bh.ble_devices.len(),
                bh.landlock_abi,
                if bh.seccomp_active { "ON" } else { "OFF" }
            ),
        });
    } else if let Ok(b) = bt_call(&ControlRequest::Status) {
        let cap_info = check_service_zero_cap("nexum-bt.service");
        let (status, cap_desc) = match &cap_info {
            Some((_, true, d)) if b.allowlist_enforced => (CheckStatus::Pass, d.clone()),
            Some((_, true, d)) => (CheckStatus::Warn, format!("{d}, allowlist NOT enforced")),
            Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
            None if b.allowlist_enforced => (CheckStatus::Warn, "sandbox=unverified".to_string()),
            None => (CheckStatus::Warn, "allowlist NOT enforced".to_string()),
        };
        checks.push(CheckItem {
            category: "daemon",
            name: "nexum-bt".into(),
            status,
            detail: format!(
                "hci{}, port {}, allowlist={}, enforced={}, {cap_desc}",
                b.hci_id,
                sanitize_display(&b.usb_port, 24),
                b.allowlist.len(),
                b.allowlist_enforced
            ),
        });
    } else if unit_is_active("nexum-ble.service") {
        let cap_info = check_service_zero_cap("nexum-ble.service");
        let (status, cap_desc) = match &cap_info {
            Some((_, true, d)) => (CheckStatus::Pass, d.clone()),
            Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
            None => (CheckStatus::Warn, "sandbox=unverified".to_string()),
        };
        let has_status = std::fs::symlink_metadata(BLE_STATUS_PATH)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false);
        checks.push(CheckItem {
            category: "daemon",
            name: "nexum-ble".into(),
            status,
            detail: format!("Travel Mode active (status_file={has_status}, {cap_desc})"),
        });
    } else {
        checks.push(CheckItem {
            category: "daemon",
            name: "bluetooth".into(),
            status: CheckStatus::Warn,
            detail: "Neither nexum-bthost, nexum-bt, nor nexum-ble is active".into(),
        });
    }

    // 5. nexum-eth (optional hotplug USB Ethernet)
    if let Ok(e) = eth_call(&EthControlRequest::Status) {
        let proto = if e.protocol.is_empty() {
            "CDC-ECM"
        } else {
            e.protocol.as_str()
        };
        let cap_info = check_service_zero_cap("nexum-eth.service");
        let sandbox_base = e.landlock_abi > 0 && e.seccomp_active;
        let (status, cap_desc) = match &cap_info {
            Some((_, true, d)) if sandbox_base => (CheckStatus::Pass, d.clone()),
            Some((_, true, d)) => (CheckStatus::Fail, d.clone()),
            Some((_, false, d)) => (CheckStatus::Fail, d.clone()),
            None if sandbox_base => (CheckStatus::Warn, "sandbox=unverified".to_string()),
            None => (CheckStatus::Fail, "sandbox=unverified".to_string()),
        };
        checks.push(CheckItem {
            category: "daemon",
            name: "nexum-eth".into(),
            status,
            detail: format!(
                "{} [{}] {} Mbps, {cap_desc}, Landlock v{}, Seccomp={}",
                e.tap_iface,
                sanitize_display(proto, 16),
                e.speed_mbps,
                e.landlock_abi,
                if e.seccomp_active { "ON" } else { "OFF" }
            ),
        });
    } else {
        checks.push(CheckItem {
            category: "daemon",
            name: "nexum-eth".into(),
            status: CheckStatus::Pass,
            detail: "Standby (udev-activated on USB Ethernet plug-in)".into(),
        });
    }
}

fn check_systemd_health(checks: &mut Vec<CheckItem>) {
    match Command::new("/usr/bin/systemctl")
        .args(["--failed", "--no-legend", "--plain"])
        .output()
    {
        Ok(out) => {
            let failed_units: Vec<String> = String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter_map(|l| l.split_whitespace().next())
                .map(|s| s.to_string())
                .collect();
            if failed_units.is_empty() {
                checks.push(CheckItem {
                    category: "systemd",
                    name: "Failed units".into(),
                    status: CheckStatus::Pass,
                    detail: "0 failed systemd units".into(),
                });
            } else {
                checks.push(CheckItem {
                    category: "systemd",
                    name: "Failed units".into(),
                    status: CheckStatus::Fail,
                    detail: format!("Failed units: {}", failed_units.join(", ")),
                });
            }
        }
        Err(e) => checks.push(CheckItem {
            category: "systemd",
            name: "Failed units".into(),
            status: CheckStatus::Warn,
            detail: format!("Could not run systemctl: {e}"),
        }),
    }

    let timer_active = Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", "nexum-dnsd-blocklist-update.timer"])
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    checks.push(CheckItem {
        category: "systemd",
        name: "Blocklist timer".into(),
        status: if timer_active {
            CheckStatus::Pass
        } else {
            CheckStatus::Warn
        },
        detail: if timer_active {
            "nexum-dnsd-blocklist-update.timer active (weekly)".into()
        } else {
            "nexum-dnsd-blocklist-update.timer is not active".into()
        },
    });
}

fn check_l3_connectivity(checks: &mut Vec<CheckItem>) {
    let Ok(net) = net_call(&NetControlRequest::Status) else {
        return;
    };

    let Some(def_if) = &net.default_route_iface else {
        checks.push(CheckItem {
            category: "network",
            name: "Default route".into(),
            status: CheckStatus::Fail,
            detail: "No active default route interface".into(),
        });
        return;
    };

    if let Some(iface) = net.interfaces.iter().find(|i| &i.name == def_if) {
        let has_v4 = iface.ipv4.is_some();
        let has_v6 = !iface.ipv6_addrs.is_empty();
        checks.push(CheckItem {
            category: "network",
            name: "Dual-stack L3".into(),
            status: if has_v4 && has_v6 {
                CheckStatus::Pass
            } else if has_v4 {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            },
            detail: format!(
                "{def_if}: v4={}  v6={}",
                iface.ipv4.as_deref().unwrap_or("none"),
                if has_v6 {
                    iface.ipv6_addrs.join(", ")
                } else {
                    "none".into()
                }
            ),
        });
    }

    if let Some((ifname, url)) = net.interfaces.iter().find_map(|i| {
        i.captive_portal_url
            .as_ref()
            .map(|u| (i.name.as_str(), u.as_str()))
    }) {
        checks.push(CheckItem {
            category: "network",
            name: "Captive portal".into(),
            status: CheckStatus::Warn,
            detail: format!(
                "Detected on {}: {} (run `nexumctl net portal`)",
                sanitize_display(ifname, 24),
                sanitize_display(url, 128)
            ),
        });
    } else {
        checks.push(CheckItem {
            category: "network",
            name: "Captive portal".into(),
            status: CheckStatus::Pass,
            detail: "No RFC 8910 captive portal advertised".into(),
        });
    }
}

/// Build a minimal RFC 1035 + EDNS0 (`DO=1`) DNS query packet for `domain` (type `A`).
fn build_dnssec_query_packet(txid: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&txid.to_be_bytes());
    pkt.extend_from_slice(&0x0120u16.to_be_bytes()); // RD=1, AD=1
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
    pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
    pkt.extend_from_slice(&1u16.to_be_bytes()); // ARCOUNT=1 (EDNS0 OPT)
    for label in domain.trim_end_matches('.').split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0); // root label
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QTYPE = A
    pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS = IN
    // EDNS0 OPT RR: root(0), TYPE=41, UDP payload=1232, ext_rcode=0, ver=0, flags=0x8000 (DO=1), rdlen=0
    pkt.push(0);
    pkt.extend_from_slice(&41u16.to_be_bytes());
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt.extend_from_slice(&0x8000u16.to_be_bytes());
    pkt.extend_from_slice(&0u16.to_be_bytes());
    pkt
}

/// Parse `(rcode, ad_bit, ancount)` from a DNS UDP response matching `expected_txid`.
fn parse_dns_response_flags(resp: &[u8], expected_txid: u16) -> Option<(u8, bool, u16)> {
    if resp.len() < 12 {
        return None;
    }
    let txid = u16::from_be_bytes([resp[0], resp[1]]);
    if txid != expected_txid {
        return None;
    }
    let flags = u16::from_be_bytes([resp[2], resp[3]]);
    let qr = (flags & 0x8000) != 0;
    if !qr {
        return None;
    }
    let rcode = (flags & 0x000F) as u8;
    let ad = (flags & 0x0020) != 0;
    let ancount = u16::from_be_bytes([resp[6], resp[7]]);
    Some((rcode, ad, ancount))
}

fn random_dns_txid() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(&mut b).is_ok()
    {
        return u16::from_be_bytes(b);
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    ((nanos ^ (std::process::id().wrapping_mul(0x9E37))) & 0xFFFF) as u16
}

fn check_resolv_conf_text(txt: &str) -> (bool, bool, Vec<String>) {
    let mut nameservers = Vec::new();
    let mut has_trust_ad = false;
    for raw_line in txt.lines() {
        let line = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        let mut toks = line.split_whitespace();
        match toks.next() {
            Some("nameserver") => {
                if let Some(ns) = toks.next() {
                    nameservers.push(ns.to_string());
                }
            }
            Some("options") => {
                if toks.any(|opt| opt == "trust-ad") {
                    has_trust_ad = true;
                }
            }
            _ => {}
        }
    }
    let only_local_stub = nameservers.len() == 1 && nameservers[0] == "127.0.0.53";
    (only_local_stub, has_trust_ad, nameservers)
}

fn probe_live_dnssec(domain: &str) -> Result<(u8, bool, u16, u128)> {
    let sock = UdpSocket::bind("127.0.0.1:0")?;
    sock.connect("127.0.0.53:53")?;
    sock.set_read_timeout(Some(Duration::from_secs(4)))?;
    sock.set_write_timeout(Some(Duration::from_secs(2)))?;
    let txid = random_dns_txid();
    let query = build_dnssec_query_packet(txid, domain);
    let started = Instant::now();
    sock.send(&query)?;
    let mut buf = [0u8; 2048];
    let n = sock.recv(&mut buf)?;
    let elapsed_ms = started.elapsed().as_millis();
    let (rcode, ad, ancount) = parse_dns_response_flags(&buf[..n], txid)
        .ok_or_else(|| anyhow::anyhow!("Invalid DNS response header"))?;
    Ok((rcode, ad, ancount, elapsed_ms))
}

fn check_dns_and_dnssec(checks: &mut Vec<CheckItem>) {
    // /etc/resolv.conf
    match std::fs::read_to_string(RESOLV_CONF_PATH) {
        Ok(txt) => {
            let (only_stub, has_trust_ad, nameservers) = check_resolv_conf_text(&txt);
            checks.push(CheckItem {
                category: "dns",
                name: "/etc/resolv.conf".into(),
                status: if only_stub && has_trust_ad {
                    CheckStatus::Pass
                } else {
                    CheckStatus::Fail
                },
                detail: format!(
                    "nameservers=[{}], trust-ad={has_trust_ad}",
                    nameservers.join(", ")
                ),
            });
        }
        Err(e) => checks.push(CheckItem {
            category: "dns",
            name: "/etc/resolv.conf".into(),
            status: CheckStatus::Fail,
            detail: format!("Cannot read {RESOLV_CONF_PATH}: {e}"),
        }),
    }

    // Live DNSSEC probe against 127.0.0.53:53
    match probe_live_dnssec("example.com") {
        Ok((0, true, ancount, ms)) if ancount > 0 => checks.push(CheckItem {
            category: "dns",
            name: "Live DNSSEC probe".into(),
            status: CheckStatus::Pass,
            detail: format!("example.com -> NOERROR, AD=1, {ancount} answer(s) in {ms}ms"),
        }),
        Ok((rcode, ad, ancount, ms)) => checks.push(CheckItem {
            category: "dns",
            name: "Live DNSSEC probe".into(),
            status: CheckStatus::Fail,
            detail: format!("example.com -> rcode={rcode}, AD={ad}, answers={ancount} ({ms}ms)"),
        }),
        Err(e) => checks.push(CheckItem {
            category: "dns",
            name: "Live DNSSEC probe".into(),
            status: CheckStatus::Fail,
            detail: format!("Query to 127.0.0.53:53 failed: {e}"),
        }),
    }

    // Blocklist loaded + freshness
    if let Ok(d) = dns_call(&DnsControlRequest::Status) {
        let meta = std::fs::metadata(BLOCKLIST_PATH)
            .or_else(|_| std::fs::metadata(LEGACY_BLOCKLIST_PATH));
        let age_days = meta
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .map(|dur| dur.as_secs() / 86_400);
        let status = if !d.blocklist_enabled || d.blocklist_entries == 0 {
            CheckStatus::Warn
        } else if age_days.unwrap_or(0) > 14 {
            CheckStatus::Warn
        } else {
            CheckStatus::Pass
        };
        let age_txt = age_days
            .map(|days| format!(", updated {days}d ago"))
            .unwrap_or_default();
        checks.push(CheckItem {
            category: "dns",
            name: "DNS blocklist".into(),
            status,
            detail: format!(
                "{} ({} domains loaded, {} blocked{age_txt})",
                if d.blocklist_enabled { "ON" } else { "PAUSED" },
                d.blocklist_entries,
                d.stats.blocked_domains
            ),
        });
    }
}

fn check_nts_time(checks: &mut Vec<CheckItem>) {
    let Ok(out) = Command::new("/usr/bin/ntp-ctl").arg("status").output() else {
        checks.push(CheckItem {
            category: "time",
            name: "NTS (ntpd-rs)".into(),
            status: CheckStatus::Warn,
            detail: "ntp-ctl not installed".into(),
        });
        return;
    };
    if !out.status.success() {
        checks.push(CheckItem {
            category: "time",
            name: "NTS (ntpd-rs)".into(),
            status: CheckStatus::Fail,
            detail: "ntpd-rs daemon not running or unreachable".into(),
        });
        return;
    }

    let txt = String::from_utf8_lossy(&out.stdout);
    let mut stratum: Option<u32> = None;
    let mut nts_sources = 0usize;
    let mut cookie_lines_ok = 0usize;
    for line in txt.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("stratum:") {
            stratum = rest.trim().parse().ok();
        } else if trimmed.contains("[NTS]") {
            nts_sources += 1;
        } else if lower.starts_with("nts cookies:") && !lower.contains("0/8") {
            cookie_lines_ok += 1;
        }
    }

    let status = match stratum {
        Some(s) if s <= 3 && nts_sources >= 2 && cookie_lines_ok >= 2 => CheckStatus::Pass,
        Some(_) => CheckStatus::Warn,
        None => CheckStatus::Fail,
    };
    checks.push(CheckItem {
        category: "time",
        name: "NTS (ntpd-rs)".into(),
        status,
        detail: format!(
            "Stratum {}, {} NTS sources ({} with valid cookies)",
            stratum.map(|s| s.to_string()).unwrap_or_else(|| "?".into()),
            nts_sources,
            cookie_lines_ok
        ),
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_modules_and_cap_eff_and_dnssec_flags() {
        let mods = "vfio_pci 16384 1 - Live 0x0\niwlwifi 450560 0 - Live 0x0\n";
        assert_eq!(
            find_loaded_modules(mods, &["iwlwifi", "mac80211"]),
            vec!["iwlwifi".to_string()]
        );
        assert!(find_loaded_modules(mods, &["r8152", "cdc_ncm"]).is_empty());

        let proc_status = "Name:\tnexum-dnsd\nCapPrm:\t0000000000000000\nCapEff:\t0000000000000000\n";
        assert_eq!(
            parse_proc_status_cap_eff(proc_status).as_deref(),
            Some("0000000000000000")
        );

        let q = build_dnssec_query_packet(0x1234, "example.com");
        assert!(q.len() > 24);
        assert_eq!(&q[0..2], &[0x12, 0x34]);

        // Synthetic response: QR=1, RD=1, RA=1, AD=1, RCODE=0, ANCOUNT=2
        let resp = [
            0x12, 0x34, 0x81, 0xa0, 0x00, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(parse_dns_response_flags(&resp, 0x1234), Some((0, true, 2)));
        assert_eq!(parse_dns_response_flags(&resp, 0x9999), None);

        // CapEff empty string must NOT evaluate to zero-cap!
        assert!(is_zero_cap_hex("0000000000000000"));
        assert!(!is_zero_cap_hex(""));
        assert!(!is_zero_cap_hex("0000000000001000"));

        // /etc/resolv.conf strict validation: reject extra nameservers & commented-out trust-ad
        assert_eq!(
            check_resolv_conf_text("nameserver 127.0.0.53\noptions edns0 trust-ad\n"),
            (true, true, vec!["127.0.0.53".to_string()])
        );
        let (only_stub, trust_ad, _) = check_resolv_conf_text(
            "nameserver 127.0.0.53\nnameserver 8.8.8.8\noptions edns0 # trust-ad\n",
        );
        assert!(!only_stub, "extra rogue nameserver must fail resolv.conf check");
        assert!(!trust_ad, "commented-out trust-ad must fail resolv.conf check");
        let (_, trust_ad_sub, _) =
            check_resolv_conf_text("nameserver 127.0.0.53\noptions not-trust-ad\n");
        assert!(!trust_ad_sub, "substring match for trust-ad must not pass");
    }
}
