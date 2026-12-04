//! `nexumctl` — command-line control utility for `nexum-rs`.
//!
//! Talks directly to `nexum-wifi`, `nexum-bt`, `nexum-netd`, and `nexum-dnsd` over their
//! `SO_PEERCRED`-authenticated Unix domain sockets (zero root required for authorized desktop UID).

mod doctor;
mod init;
mod top;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use nexum_bt::control::{ControlRequest, ControlResponse, DEFAULT_CONTROL_SOCKET, DaemonStatus};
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
    DEFAULT_WIFI_CONTROL_SOCKET, WifiControlRequest, WifiControlResponse, WifiDaemonStatus,
};
use serde::{Serialize, de::DeserializeOwned};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Parser, Debug)]
#[command(
    name = "nexumctl",
    about = "Control CLI for nexum-rs (pure-Rust Wi-Fi, Bluetooth, L3 network, and encrypted DNS)"
)]
struct Cli {
    /// Emit raw JSON responses for scripting
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: TopCmd,
}

#[derive(Subcommand, Debug)]
enum TopCmd {
    /// Show unified status across Wi-Fi, Bluetooth, L3 Network, and Encrypted DNS
    Status,
    /// Full-stack security & runtime self-audit (modules, CapEff=0, Landlock/Seccomp, DNSSEC, NTS)
    Doctor,
    /// Live real-time terminal dashboard (`ratatui`) for Wi-Fi, USB Ethernet, Bluetooth, L3, DNS & NTS
    Top {
        /// Refresh interval in milliseconds (default 1000ms)
        #[arg(long, default_value_t = 1000)]
        interval_ms: u64,
        /// Render a single plain-text snapshot to stdout and exit (useful over non-TTY pipes)
        #[arg(long)]
        once: bool,
    },
    /// Interactive setup wizard: auto-detect hardware & generate tailored configs/units for this machine
    Init {
        /// Output directory for generated host-specific configs, rules, and systemd units
        #[arg(long, default_value = "./nexum-deploy")]
        output_dir: PathBuf,
        /// Accept all auto-detected sane defaults without interactive prompts
        #[arg(short = 'y', long)]
        yes: bool,
        /// Show detected hardware and files that would be generated without writing anything
        #[arg(long)]
        dry_run: bool,
        /// Desktop account granted Polkit access and control-socket UID (must exist; never root).
        /// Default: SUDO_USER, then USER, then the invoking non-root account.
        #[arg(long, value_name = "NAME")]
        desktop_user: Option<String>,
    },
    /// Manage pure-Rust VFIO Wi-Fi (`nexum-wifi`)
    Wifi {
        #[command(subcommand)]
        cmd: WifiCmd,
    },
    /// Inspect pure-Rust USB CDC-ECM Gigabit Ethernet (`nexum-eth`)
    Eth {
        #[command(subcommand)]
        cmd: EthCmd,
    },
    /// Manage pure-Rust L3 Network Manager (`nexum-netd`)
    Net {
        #[command(subcommand)]
        cmd: NetCmd,
    },
    /// Manage pure-Rust Encrypted DNS Stub (`nexum-dnsd`)
    Dns {
        #[command(subcommand)]
        cmd: DnsCmd,
    },
    /// Manage pure-Rust Bluetooth Firewall / Travel Mode (`nexum-bt` / `nexum-ble`)
    Bt {
        #[command(subcommand)]
        cmd: BtCmd,
    },
    /// Manage the pure-Rust Classic audio host (`nexum-bthost`): pairing, confirmation, connections
    Audio {
        #[command(subcommand)]
        cmd: AudioCmd,
    },
}

#[derive(Subcommand, Debug)]
enum AudioCmd {
    Status,
    /// Open a pairing window for one device and connect to it; then confirm with `audio confirm`
    Pair {
        mac: String,
        #[arg(long, default_value_t = 120)]
        secs: u64,
    },
    /// Accept the pending pairing for MAC (pass --id from `nexumctl audio status`, plus --code if the device shows one)
    Confirm {
        mac: String,
        /// Confirmation sequence ID shown by `nexumctl audio status` (required to prevent TOCTOU swaps)
        #[arg(long)]
        id: u64,
        /// 6-digit numeric comparison code displayed on the remote device (required if it has a display)
        #[arg(long)]
        code: Option<u32>,
    },
    /// Reject the pending pairing for MAC
    Reject { mac: String },
    /// Close the pairing window (rejects any pending confirmation)
    Lock,
    Connect { mac: String },
    Disconnect { mac: String },
    /// Forget a paired device (deletes its link key)
    Remove { mac: String },
}

#[derive(Subcommand, Debug)]
enum WifiCmd {
    Status,
    Scan,
    Connect {
        ssid: String,
        #[arg(long)]
        password: Option<String>,
        /// Read Wi-Fi passphrase from stdin (avoids exposing it in `/proc/<pid>/cmdline`)
        #[arg(long, conflicts_with = "password")]
        password_stdin: bool,
        #[arg(long, default_value = "auto")]
        band: String,
        #[arg(long)]
        min_security: Option<String>,
        /// Use a stable per-SSID locally-administered randomized MAC over the air
        #[arg(long)]
        random_mac: bool,
        /// Explicitly force hardware OTP MAC (overrides saved randomized setting)
        #[arg(long)]
        hardware_mac: bool,
    },
    Disconnect,
    Forget {
        ssid: String,
    },
    /// Turn Wi-Fi on (start nexum-wifi-prep + nexum-wifi)
    On,
    /// Turn Wi-Fi off (stop nexum-wifi; the AX201 is reset, radio off)
    Off,
}

#[derive(Subcommand, Debug)]
enum EthCmd {
    Status,
}

#[derive(Subcommand, Debug)]
enum NetCmd {
    Status,
    Renew { iface: String },
    Profile { iface: String, profile: String },
    /// One-click RFC 8910 Captive Portal flow (enable captive DNS + open login URL, or `--done` to restore DoT)
    Portal {
        /// Temporary captive DNS window in seconds (default 300s)
        #[arg(long, default_value_t = 300)]
        secs: u64,
        /// Enable captive DNS mode and print the URL without launching `xdg-open`
        #[arg(long)]
        no_open: bool,
        /// Finish captive login: disable captive DNS, flush cache, and renew the interface lease
        #[arg(long)]
        done: bool,
    },
}

#[derive(Subcommand, Debug)]
enum DnsCmd {
    Status,
    Flush,
    Captive {
        #[arg(default_value_t = 300)]
        secs: u64,
    },
    CaptiveOff,
    Rebinding {
        /// Enable (`on`) or disable (`off`) DNS rebinding protection
        state: String,
    },
    Blocklist {
        /// Enable (`on`) or disable (`off`) in-memory DNS domain blocklist
        state: String,
    },
}

#[derive(Subcommand, Debug)]
enum BtCmd {
    Status,
    Pair {
        #[arg(default_value_t = 60)]
        secs: u64,
    },
    Lock,
    Allow { mac: String },
    Remove { mac: String },
    /// Switch to Travel Mode (`nexum-ble`, zero bluetooth.ko / zero bluetoothd)
    Travel,
    /// Switch to Full Mode (`nexum-bt` + `bluetooth.service`)
    Full,
    /// Turn Bluetooth on: start the stack enabled at boot, or the one given with --mode
    On {
        /// bthost (Classic audio + BLE host), full (nexum-bt + BlueZ) or travel (nexum-ble)
        #[arg(long)]
        mode: Option<String>,
    },
    /// Turn Bluetooth off: stop every Bluetooth stack (the controller is reset, radio off)
    Off,
}

/// Bluetooth stack services; exactly one may run at a time.
const BT_STACK_UNITS: [&str; 4] = [
    "nexum-bthost.service",
    "nexum-bt.service",
    "nexum-ble.service",
    "bluetooth.service",
];

fn bt_units_for_mode(mode: &str) -> Result<&'static [&'static str]> {
    Ok(match mode {
        "bthost" => &["nexum-bthost.service"],
        "full" => &["nexum-bt.service", "bluetooth.service"],
        "travel" => &["nexum-ble.service"],
        other => bail!("Unknown Bluetooth mode '{}' (use bthost, full or travel)", sanitize_display(other, 16)),
    })
}

fn unit_is_enabled(unit: &str) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-enabled", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The Bluetooth stack enabled at boot (bthost, then full, then travel), defaulting to bthost.
fn preferred_bt_mode() -> &'static str {
    if unit_is_enabled("nexum-bthost.service") {
        "bthost"
    } else if unit_is_enabled("nexum-bt.service") {
        "full"
    } else if unit_is_enabled("nexum-ble.service") {
        "travel"
    } else {
        "bthost"
    }
}

/// Run systemctl with the terminal attached so it can ask for authentication (polkit) if needed.
fn run_systemctl_interactive(args: &[&str]) -> Result<()> {
    let status = Command::new("/usr/bin/systemctl")
        .args(args)
        .status()
        .with_context(|| format!("Failed executing /usr/bin/systemctl {:?}", args))?;
    if !status.success() {
        bail!("systemctl {} failed ({status})", args.join(" "));
    }
    Ok(())
}

fn unit_is_active(unit: &str) -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-active", "--quiet", unit])
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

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
fn unit_state(unit: &str) -> Result<(String, String)> {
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

/// Stop every Bluetooth stack except `keep`, then start `keep`. Fails closed if any unit to be
/// stopped cannot be stopped, remains in any state other than inactive/failed, or its state
/// cannot be queried.
fn switch_bt_stack(keep: &[&str]) -> Result<()> {
    let to_stop: Vec<&str> = BT_STACK_UNITS
        .iter()
        .copied()
        .filter(|u| !keep.contains(u))
        .collect();
    let mut must_stop: Vec<&str> = Vec::new();
    for &u in &to_stop {
        if unit_must_stop(&unit_state(u)?) {
            must_stop.push(u);
        }
    }
    if !must_stop.is_empty() {
        let mut args = vec!["stop"];
        args.extend_from_slice(&must_stop);
        run_systemctl_interactive(&args)?;
    }
    let mut still_running: Vec<String> = Vec::new();
    for &u in &to_stop {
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
    if !keep.is_empty() {
        let mut args = vec!["start"];
        args.extend_from_slice(keep);
        run_systemctl_interactive(&args)?;
    }
    Ok(())
}

fn ipc_call<Req: Serialize, Resp: DeserializeOwned>(sock: &str, req: &Req) -> Result<Resp> {
    let mut stream = UnixStream::connect(Path::new(sock))
        .with_context(|| format!("Cannot connect to {sock}"))?;
    stream.set_read_timeout(Some(IO_TIMEOUT))?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;

    let mut wire = zeroize::Zeroizing::new(Vec::with_capacity(512));
    serde_json::to_writer(&mut *wire, req)?;
    wire.push(b'\n');
    stream.write_all(&wire)?;
    stream.flush()?;
    drop(wire);

    let mut reader = BufReader::new(stream).take(262_144);
    let mut line = String::new();
    reader.read_line(&mut line)?;
    serde_json::from_str(line.trim()).with_context(|| {
        format!(
            "Invalid response from {sock}: '{}'",
            sanitize_display(line.trim(), 120)
        )
    })
}

fn wifi_call(req: &WifiControlRequest) -> Result<WifiDaemonStatus> {
    let resp: WifiControlResponse = ipc_call(DEFAULT_WIFI_CONTROL_SOCKET, req)?;
    if !resp.ok {
        let msg = resp.error.unwrap_or_else(|| "Wi-Fi command failed".into());
        bail!("{}", sanitize_display(&msg, 200));
    }
    Ok(resp.status)
}

fn eth_call(req: &EthControlRequest) -> Result<EthDaemonStatus> {
    match ipc_call::<_, EthControlResponse>(DEFAULT_ETH_CONTROL_SOCKET, req)? {
        EthControlResponse::Status(s) => Ok(s),
        EthControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 200)),
    }
}

fn net_call(req: &NetControlRequest) -> Result<NetDaemonStatus> {
    match ipc_call::<_, NetControlResponse>(DEFAULT_NET_CONTROL_SOCKET, req)? {
        NetControlResponse::Status(s) => Ok(s),
        NetControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 200)),
    }
}

fn dns_call(req: &DnsControlRequest) -> Result<DnsDaemonStatus> {
    match ipc_call::<_, DnsControlResponse>(DEFAULT_DNS_CONTROL_SOCKET, req)? {
        DnsControlResponse::Status(s) => Ok(s),
        DnsControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 200)),
    }
}

fn bt_call(req: &ControlRequest) -> Result<DaemonStatus> {
    match ipc_call::<_, ControlResponse>(DEFAULT_CONTROL_SOCKET, req)? {
        ControlResponse::Status(s) => Ok(s),
        ControlResponse::Error { message } => bail!("{}", sanitize_display(&message, 200)),
    }
}

fn bthost_call(req: &BtHostRequest) -> Result<BtHostStatus> {
    match ipc_call::<_, BtHostResponse>(DEFAULT_BTHOST_CONTROL_SOCKET, req)? {
        BtHostResponse::Status(s) => Ok(s),
        BtHostResponse::Error { message } => bail!("{}", sanitize_display(&message, 200)),
    }
}

fn print_bthost(s: &BtHostStatus) {
    println!(
        "Classic audio host: local={}  pairing={}",
        sanitize_display(&s.local_bd_addr, 24),
        match &s.pairing_target {
            Some(t) if s.pairing_remaining_secs > 0 => {
                format!("open for {} ({}s)", sanitize_display(t, 24), s.pairing_remaining_secs)
            }
            _ => "closed".to_string(),
        }
    );
    if let Some(p) = &s.pending_confirmation {
        let addr = sanitize_display(&p.addr, 24);
        if p.remote_has_display {
            println!(
                "  PAIRING CONFIRMATION PENDING (id={}) for {addr}: code {:06} — accept ONLY if the device shows the same code ({}s left)",
                p.confirm_id, p.numeric_value, p.expires_in_secs
            );
            println!(
                "  -> nexumctl audio confirm {addr} --code {:06} --id {}   |   nexumctl audio reject {addr}",
                p.numeric_value, p.confirm_id
            );
        } else {
            println!(
                "  PAIRING CONFIRMATION PENDING (id={}) for {addr} (device has no display; accept only if you are pairing it right now, {}s left)",
                p.confirm_id, p.expires_in_secs
            );
            println!(
                "  -> nexumctl audio confirm {addr} --id {}   |   nexumctl audio reject {addr}",
                p.confirm_id
            );
        }
    }
    for d in &s.paired_devices {
        println!("  paired: {}", sanitize_display(d, 80));
    }
    for p in &s.connected_peers {
        println!(
            "  connected: {} ({})  enc={}  codec={}",
            sanitize_display(&p.addr, 24),
            sanitize_display(&p.name, 48),
            p.encrypted,
            sanitize_display(p.active_codec.as_deref().unwrap_or("-"), 16)
        );
    }
}

fn print_wifi(w: &WifiDaemonStatus) {
    let mac_tag = if w.mac_randomized { " (random)" } else { "" };
    if w.connected {
        println!(
            "Wi-Fi (VFIO): CONNECTED  ssid={}  bssid={}  ch={} ({})  rssi={} dBm  sec={}  mac={}{mac_tag}",
            sanitize_display(w.ssid.as_deref().unwrap_or("?"), 64),
            w.bssid.as_deref().unwrap_or("?"),
            w.channel.unwrap_or(0),
            w.band.as_deref().unwrap_or("?"),
            w.rssi_dbm.unwrap_or(0),
            w.security.as_deref().unwrap_or("?"),
            w.mac_addr,
        );
        if let Some(phy) = &w.phy_mode {
            println!(
                "              phy={}  rx_ba={}  rx={:.2} Mbps  tx={:.2} Mbps  up={}s",
                sanitize_display(phy, 32),
                w.rx_ba_active,
                w.rx_mbps,
                w.tx_mbps,
                w.uptime_secs
            );
        }
    } else {
        println!(
            "Wi-Fi (VFIO): {}  tap={}  mac={}{mac_tag}  iommu_group={}",
            sanitize_display(&w.state, 48),
            w.tap_iface,
            w.mac_addr,
            w.iommu_group
        );
    }
}

fn print_eth(e: &EthDaemonStatus) {
    let link = if e.link_up {
        if e.speed_mbps > 0 {
            format!("LINK UP ({} Mbps)", e.speed_mbps)
        } else {
            "LINK UP".into()
        }
    } else {
        "NO CARRIER".into()
    };
    let proto = if e.protocol.is_empty() {
        "CDC-ECM"
    } else {
        e.protocol.as_str()
    };
    println!(
        "USB Ethernet: {link}  [{proto}]  tap={}  mac={}  usb={} ({})  rx={}  tx={}  sandbox=Landlock v{} / Seccomp={}",
        e.tap_iface,
        e.mac_addr,
        e.usb_port,
        e.vid_pid,
        e.rx_frames,
        e.tx_frames,
        e.landlock_abi,
        if e.seccomp_active { "ON" } else { "OFF" }
    );
}

fn print_net(n: &NetDaemonStatus) {
    println!(
        "Network L3:   ACTIVE  default={}  worker_pid={}  sandbox=Landlock v{} / Seccomp={}",
        n.default_route_iface.as_deref().unwrap_or("none"),
        n.worker_pid,
        n.landlock_abi,
        if n.seccomp_active { "ON" } else { "OFF" }
    );
    for iface in &n.interfaces {
        let v4 = iface.ipv4.as_deref().unwrap_or("none");
        let v6 = if iface.ipv6_addrs.is_empty() {
            "none".to_string()
        } else {
            iface.ipv6_addrs.join(", ")
        };
        let portal = iface
            .captive_portal_url
            .as_deref()
            .map(|u| format!("  captive_portal={}", sanitize_display(u, 128)))
            .unwrap_or_default();
        println!(
            "              {:<10} carrier={}  profile={}  metric={}  v4={}  v6={}{portal}",
            iface.name,
            if iface.carrier_up { "UP" } else { "DOWN" },
            iface.active_profile,
            iface.metric,
            v4,
            v6
        );
    }
}

fn print_dns(d: &DnsDaemonStatus) {
    println!(
        "Encrypted DNS: {}  listen={}  rebinding={}  blocklist={} ({})  sandbox=Landlock v{} / Seccomp={}",
        d.mode,
        d.listen,
        if d.block_dns_rebinding { "ON" } else { "OFF" },
        if d.blocklist_enabled { "ON" } else { "OFF" },
        d.blocklist_entries,
        d.landlock_abi,
        if d.seccomp_active { "ON" } else { "OFF" }
    );
    println!(
        "              queries={}  dot={}  doh={}  tailscale={}  lan={}  blocked={}  rebind_blocked={}",
        d.stats.queries_total,
        d.stats.queries_encrypted_dot,
        d.stats.queries_encrypted_doh,
        d.stats.queries_tailscale,
        d.stats.queries_lan_split,
        d.stats.blocked_domains,
        d.stats.blocked_rebinding,
    );
}

fn print_bt(b: &DaemonStatus) {
    let pairing = if b.pairing_remaining_secs > 0 {
        format!("PAIRING OPEN ({}s)", b.pairing_remaining_secs)
    } else {
        "LOCKED".into()
    };
    println!(
        "Bluetooth:    hci{}  usb={}  fw={}  pairing={pairing}  allowlist={}  blocked={}",
        b.hci_id,
        sanitize_display(&b.usb_port, 24),
        sanitize_display(&b.firmware, 48),
        b.allowlist.len(),
        b.stats.dropped_unallowlisted + b.stats.dropped_a2mp
    );
}

fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        TopCmd::Status => {
            let wifi = wifi_call(&WifiControlRequest::Status).ok();
            let eth = eth_call(&EthControlRequest::Status).ok();
            let bt = bt_call(&ControlRequest::Status).ok();
            let net = net_call(&NetControlRequest::Status).ok();
            let dns = dns_call(&DnsControlRequest::Status).ok();

            if cli.json {
                let summary = serde_json::json!({
                    "wifi": wifi,
                    "usb_ethernet": eth,
                    "bluetooth": bt,
                    "network": net,
                    "dns": dns,
                });
                println!("{}", serde_json::to_string_pretty(&summary)?);
            } else {
                match &wifi {
                    Some(w) => print_wifi(w),
                    None => println!("Wi-Fi (VFIO): OFFLINE"),
                }
                if let Some(e) = &eth {
                    print_eth(e);
                }
                match &bt {
                    Some(b) => print_bt(b),
                    None => match bthost_call(&BtHostRequest::Status) {
                        Ok(b) => {
                            let mut devs: Vec<String> = b
                                .connected_peers
                                .iter()
                                .map(|p| sanitize_display(&p.name, 32))
                                .collect();
                            devs.extend(
                                b.ble_devices
                                    .iter()
                                    .filter(|d| d.connected)
                                    .map(|d| sanitize_display(&d.device_name, 32)),
                            );
                            println!(
                                "Bluetooth:    ON (nexum-bthost)  connected={}{}",
                                if devs.is_empty() { "none".to_string() } else { devs.join(", ") },
                                if b.pending_confirmation.is_some() {
                                    "  PAIRING CONFIRMATION PENDING (nexumctl audio status)"
                                } else {
                                    ""
                                }
                            );
                        }
                        Err(_) => println!("Bluetooth:    OFFLINE (or Travel Mode)"),
                    },
                }
                match &net {
                    Some(n) => print_net(n),
                    None => println!("Network L3:   OFFLINE"),
                }
                match &dns {
                    Some(d) => print_dns(d),
                    None => println!("Encrypted DNS: OFFLINE"),
                }
            }
        }
        TopCmd::Doctor => {
            doctor::run_doctor(cli.json)?;
        }
        TopCmd::Top { interval_ms, once } => {
            top::run_top(interval_ms, once)?;
        }
        TopCmd::Init {
            output_dir,
            yes,
            dry_run,
            desktop_user,
        } => {
            init::run_init_wizard(&output_dir, yes, dry_run, desktop_user.as_deref())?;
        }
        TopCmd::Eth { cmd } => match cmd {
            EthCmd::Status => {
                let st = eth_call(&EthControlRequest::Status)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_eth(&st);
                }
            }
        },
        TopCmd::Wifi { cmd } => match cmd {
            WifiCmd::On => {
                run_systemctl_interactive(&["start", "nexum-wifi-prep.service", "nexum-wifi.service"])?;
                println!("Wi-Fi on (nexum-wifi started)");
            }
            WifiCmd::Off => {
                run_systemctl_interactive(&["stop", "nexum-wifi.service"])?;
                println!("Wi-Fi off (nexum-wifi stopped, radio reset)");
            }
            WifiCmd::Status => {
                let st = wifi_call(&WifiControlRequest::Status)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_wifi(&st);
                }
            }
            WifiCmd::Scan => {
                let st = wifi_call(&WifiControlRequest::Scan)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Scan requested (showing {} cached APs):", st.scan_results.len());
                    for ap in &st.scan_results {
                        let band = if ap.is_5ghz { "5G" } else { "2.4G" };
                        let star = if ap.saved { "*" } else { " " };
                        println!(
                            "  {star} {:<32}  {}  {:>4} dBm  {:>4} CH {:<3}  {}",
                            sanitize_display(&ap.ssid, 32),
                            ap.bssid,
                            ap.rssi_dbm,
                            band,
                            ap.channel,
                            sanitize_display(&ap.security, 24)
                        );
                    }
                }
            }
            WifiCmd::Connect {
                ssid,
                password,
                password_stdin,
                band,
                min_security,
                random_mac,
                hardware_mac,
            } => {
                let passphrase = if password_stdin {
                    let mut raw = zeroize::Zeroizing::new(String::new());
                    std::io::stdin()
                        .lock()
                        .take(512)
                        .read_line(&mut raw)
                        .context("Failed reading Wi-Fi passphrase from stdin")?;
                    while raw.ends_with('\n') || raw.ends_with('\r') {
                        raw.pop();
                    }
                    if raw.is_empty() {
                        bail!("--password-stdin received an empty passphrase");
                    }
                    Some(std::mem::take(&mut *raw))
                } else {
                    password
                };
                let randomize_mac = if random_mac {
                    Some(true)
                } else if hardware_mac {
                    Some(false)
                } else {
                    None
                };
                let st = wifi_call(&WifiControlRequest::Connect {
                    ssid,
                    passphrase,
                    band: Some(band),
                    min_security,
                    randomize_mac,
                })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("{}", st.state);
                }
            }
            WifiCmd::Disconnect => {
                let st = wifi_call(&WifiControlRequest::Disconnect)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("{}", st.state);
                }
            }
            WifiCmd::Forget { ssid } => {
                let st = wifi_call(&WifiControlRequest::Forget { ssid: ssid.clone() })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Forgot Wi-Fi profile '{ssid}'");
                }
            }
        },
        TopCmd::Net { cmd } => match cmd {
            NetCmd::Status => {
                let st = net_call(&NetControlRequest::Status)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_net(&st);
                }
            }
            NetCmd::Renew { iface } => {
                let st = net_call(&NetControlRequest::Renew { iface: iface.clone() })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Triggered DHCP/IPv6 renewal on {iface}");
                    print_net(&st);
                }
            }
            NetCmd::Profile { iface, profile } => {
                let st = net_call(&NetControlRequest::SetProfile {
                    iface: iface.clone(),
                    profile: profile.clone(),
                })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Switched {iface} to profile '{profile}'");
                    print_net(&st);
                }
            }
            NetCmd::Portal {
                secs,
                no_open,
                done,
            } => {
                let net_st = net_call(&NetControlRequest::Status)?;
                let detected = net_st.interfaces.iter().find_map(|i| {
                    i.captive_portal_url
                        .as_ref()
                        .map(|u| (i.name.clone(), u.clone()))
                });

                if done {
                    let _ = dns_call(&DnsControlRequest::DisableCaptivePortal)?;
                    let dns_st = dns_call(&DnsControlRequest::FlushCache)?;
                    if let Some((iface, _)) = &detected {
                        let _ = net_call(&NetControlRequest::Renew {
                            iface: iface.clone(),
                        });
                    }
                    if cli.json {
                        println!("{}", serde_json::to_string_pretty(&dns_st)?);
                    } else {
                        println!("Captive portal mode disabled, DNS cache flushed, encrypted DoT restored.");
                        print_dns(&dns_st);
                    }
                } else {
                    let Some((iface, url)) = detected else {
                        if cli.json {
                            println!("{}", serde_json::json!({ "captive_portal": null }));
                        } else {
                            println!("No RFC 8910 captive portal detected on any active interface.");
                            println!("(If you still need temporary LAN DNS, run `nexumctl dns captive 300`.)");
                        }
                        return Ok(());
                    };
                    let Some(clean_url) = sanitize_captive_portal_url(&url) else {
                        bail!("Refusing unsafe or malformed RFC 8910 captive portal URL");
                    };
                    let dns_st = dns_call(&DnsControlRequest::EnableCaptivePortal { secs })?;
                    if !no_open {
                        if let Err(e) = Command::new("/usr/bin/xdg-open").arg(&clean_url).spawn() {
                            let _ = dns_call(&DnsControlRequest::DisableCaptivePortal);
                            bail!("Failed launching /usr/bin/xdg-open ({e}); rolled back captive DNS mode");
                        }
                    }
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&serde_json::json!({
                                "iface": iface,
                                "portal_url": clean_url,
                                "opened": !no_open,
                                "dns": dns_st,
                            }))?
                        );
                    } else {
                        println!(
                            "Captive portal on {}: {}",
                            sanitize_display(&iface, 24),
                            sanitize_display(&clean_url, 160)
                        );
                        println!(
                            "Enabled temporary captive DNS for {secs}s{}.",
                            if no_open { "" } else { " and launched browser via xdg-open" }
                        );
                        println!("Run `nexumctl net portal --done` once logged in to immediately restore DoT + DNSSEC.");
                    }
                }
            }
        },
        TopCmd::Dns { cmd } => match cmd {
            DnsCmd::Status => {
                let st = dns_call(&DnsControlRequest::Status)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_dns(&st);
                }
            }
            DnsCmd::Flush => {
                let st = dns_call(&DnsControlRequest::FlushCache)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    println!("Flushed nexum-dnsd caches");
                }
            }
            DnsCmd::Captive { secs } => {
                let st = dns_call(&DnsControlRequest::EnableCaptivePortal { secs })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_dns(&st);
                }
            }
            DnsCmd::CaptiveOff => {
                let st = dns_call(&DnsControlRequest::DisableCaptivePortal)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_dns(&st);
                }
            }
            DnsCmd::Rebinding { state } => {
                let enabled = match state.to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" | "enable" => true,
                    "off" | "false" | "0" | "disable" => false,
                    other => bail!("Invalid state '{other}'; expected 'on' or 'off'"),
                };
                let st = dns_call(&DnsControlRequest::SetRebindingProtection { enabled })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_dns(&st);
                }
            }
            DnsCmd::Blocklist { state } => {
                let enabled = match state.to_ascii_lowercase().as_str() {
                    "on" | "true" | "1" | "enable" => true,
                    "off" | "false" | "0" | "disable" => false,
                    other => bail!("Invalid state '{other}'; expected 'on' or 'off'"),
                };
                let st = dns_call(&DnsControlRequest::SetBlocklist { enabled })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_dns(&st);
                }
            }
        },
        TopCmd::Bt { cmd } => match cmd {
            BtCmd::Status => {
                let st = bt_call(&ControlRequest::Status)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_bt(&st);
                }
            }
            BtCmd::Pair { secs } => {
                let st = bt_call(&ControlRequest::OpenPairing { secs, addr: None })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_bt(&st);
                }
            }
            BtCmd::Lock => {
                let st = bt_call(&ControlRequest::ClosePairing)?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_bt(&st);
                }
            }
            BtCmd::Allow { mac } => {
                let st = bt_call(&ControlRequest::AllowAdd { addr: mac })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_bt(&st);
                }
            }
            BtCmd::Remove { mac } => {
                let st = bt_call(&ControlRequest::AllowRemove { addr: mac })?;
                if cli.json {
                    println!("{}", serde_json::to_string_pretty(&st)?);
                } else {
                    print_bt(&st);
                }
            }
            BtCmd::Travel => {
                switch_bt_stack(bt_units_for_mode("travel")?)?;
                println!("Switched Bluetooth to Travel Mode (nexum-ble — zero bluetooth.ko)");
            }
            BtCmd::Full => {
                switch_bt_stack(bt_units_for_mode("full")?)?;
                println!("Switched Bluetooth to Full Mode (nexum-bt + BlueZ)");
            }
            BtCmd::On { mode } => {
                let mode = mode.unwrap_or_else(|| preferred_bt_mode().to_string());
                switch_bt_stack(bt_units_for_mode(&mode)?)?;
                println!("Bluetooth on ({mode})");
            }
            BtCmd::Off => {
                switch_bt_stack(&[])?;
                println!("Bluetooth off (all Bluetooth stacks stopped)");
            }
        },
        TopCmd::Audio { cmd } => {
            let st = match cmd {
                AudioCmd::Status => bthost_call(&BtHostRequest::Status)?,
                AudioCmd::Pair { mac, secs } => {
                    bthost_call(&BtHostRequest::OpenPairing { secs, addr: mac.clone() })?;
                    bthost_call(&BtHostRequest::Connect { addr: mac })?
                }
                AudioCmd::Confirm { mac, id, code } => {
                    let cur = bthost_call(&BtHostRequest::Status)?;
                    let Some(p) = cur.pending_confirmation else {
                        bail!("No pending pairing confirmation");
                    };
                    if !p.addr.eq_ignore_ascii_case(&mac) {
                        bail!(
                            "Pending confirmation is for {}, not {}",
                            sanitize_display(&p.addr, 24),
                            sanitize_display(&mac, 24)
                        );
                    }
                    if id != p.confirm_id {
                        bail!(
                            "Confirmation ID mismatch (requested {id}, current pending is {})",
                            p.confirm_id
                        );
                    }
                    if p.remote_has_display {
                        match code {
                            Some(c) if c == p.numeric_value => {}
                            Some(c) => bail!(
                                "Numeric code mismatch ({c:06} != pending {:06}); refusing confirmation",
                                p.numeric_value
                            ),
                            None => bail!(
                                "Remote device has a display; verify code {:06} on the device and pass --id {} --code {:06}",
                                p.numeric_value,
                                p.confirm_id,
                                p.numeric_value
                            ),
                        }
                    } else if let Some(c) = code
                        && c != p.numeric_value
                    {
                        bail!(
                            "Numeric code mismatch ({c:06} != pending {:06}); refusing confirmation",
                            p.numeric_value
                        );
                    }
                    bthost_call(&BtHostRequest::ConfirmPairing {
                        addr: mac,
                        accept: true,
                        confirm_id: Some(id),
                        numeric_value: Some(code.unwrap_or(p.numeric_value)),
                    })?
                }
                AudioCmd::Reject { mac } => bthost_call(&BtHostRequest::ConfirmPairing {
                    addr: mac,
                    accept: false,
                    confirm_id: None,
                    numeric_value: None,
                })?,
                AudioCmd::Lock => bthost_call(&BtHostRequest::ClosePairing)?,
                AudioCmd::Connect { mac } => bthost_call(&BtHostRequest::Connect { addr: mac })?,
                AudioCmd::Disconnect { mac } => {
                    bthost_call(&BtHostRequest::Disconnect { addr: mac })?
                }
                AudioCmd::Remove { mac } => bthost_call(&BtHostRequest::RemoveDevice { addr: mac })?,
            };
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                print_bthost(&st);
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unit_state_parsing_and_stop_rules() {
        let st = parse_unit_state("x", "ActiveState=activating\nLoadState=loaded\n").unwrap();
        assert_eq!(st, ("loaded".to_string(), "activating".to_string()));
        assert!(unit_must_stop(&st));
        assert!(!unit_stopped_ok(&st));
        assert!(parse_unit_state("x", "LoadState=loaded\n").is_err());
        assert!(parse_unit_state("x", "").is_err());

        let absent = ("not-found".to_string(), "inactive".to_string());
        assert!(!unit_must_stop(&absent));
        assert!(unit_stopped_ok(&absent));
        assert!(unit_must_stop(&("loaded".to_string(), "inactive".to_string())));
        assert!(unit_must_stop(&("masked".to_string(), "inactive".to_string())));
        assert!(unit_must_stop(&("not-found".to_string(), "deactivating".to_string())));
        assert!(unit_stopped_ok(&("loaded".to_string(), "failed".to_string())));
        assert!(!unit_stopped_ok(&("loaded".to_string(), "deactivating".to_string())));
    }
}
