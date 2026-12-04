mod bluez;
mod client;
mod gui;
mod icon;

use anyhow::Result;
use nexum_bt::control::{ControlRequest, DEFAULT_CONTROL_SOCKET, DaemonStatus};
use clap::Parser;
use client::{
    BleUhidStatus, StackMode, detect_stack_mode, finish_captive_portal, open_captive_portal,
    is_service_active, read_ble_status, read_wifi_status, send_bthost_request, send_dnsd_request,
    send_netd_request, send_request, set_bluetooth, set_wifi_service, switch_mode,
};
use nexum_bthost::control::{BtHostRequest, BtHostStatus};
use nexum_dnsd::control::{DnsControlRequest, DnsDaemonStatus};
use nexum_netd::ipc::{
    NetControlRequest, NetDaemonStatus, captive_portal_host, sanitize_captive_portal_url,
    sanitize_display,
};
use nexum_wifi::control::WifiDaemonStatus;
use icon::{TrayBadge, render_tray_icon};
use ksni::blocking::TrayMethods;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(
    name = "nexum-tray",
    about = "egui control panel and StatusNotifierItem system tray for nexum-rs (Wi-Fi, Bluetooth, L3 network, and DNS)"
)]
struct Args {
    /// Open the egui control panel window directly (instead of running the background tray icon)
    #[arg(long)]
    window: bool,

    /// Immediately start a 60s Scan & Pair session when launching `--window`
    #[arg(long)]
    scan: bool,

    /// Start hidden in the system tray (accepted for compatibility with systemd autostart)
    #[arg(long)]
    start_hidden: bool,

    /// Path to nexum-bt Unix control socket
    #[arg(long, default_value = DEFAULT_CONTROL_SOCKET)]
    socket: PathBuf,
}

struct SharedState {
    sock_path: PathBuf,
    status: Option<DaemonStatus>,
    ble_status: Option<BleUhidStatus>,
    wifi_status: Option<WifiDaemonStatus>,
    netd_status: Option<NetDaemonStatus>,
    dnsd_status: Option<DnsDaemonStatus>,
    bthost_status: Option<BtHostStatus>,
    wifi_active: bool,
    mode: StackMode,
    child_window: Option<Child>,
}

/// One-line summary of what `nexum-bthost` has connected (audio peers + BLE HID devices).
fn bthost_summary(b: &BtHostStatus) -> String {
    let mut parts: Vec<String> = b
        .connected_peers
        .iter()
        .map(|p| sanitize_display(&p.name, 32))
        .collect();
    parts.extend(
        b.ble_devices
            .iter()
            .filter(|d| d.connected)
            .map(|d| sanitize_display(&d.device_name, 32)),
    );
    if parts.is_empty() {
        "no devices connected".into()
    } else {
        parts.join(", ")
    }
}

/// State that, when it changes, requires the tray menu/icon to be re-rendered.
fn bthost_fingerprint(
    b: &Option<BtHostStatus>,
) -> Option<(String, u64, Option<(u64, String, u32, bool)>)> {
    b.as_ref().map(|s| {
        (
            bthost_summary(s),
            s.pairing_remaining_secs,
            s.pending_confirmation
                .as_ref()
                .map(|p| (p.confirm_id, p.addr.clone(), p.numeric_value, p.remote_has_display)),
        )
    })
}

impl SharedState {
    fn refresh(&mut self) {
        self.mode = detect_stack_mode();
        self.status = send_request(&self.sock_path, &ControlRequest::Status).ok();
        self.ble_status = if self.mode == StackMode::KernelFreeBle {
            read_ble_status()
        } else {
            None
        };
        self.wifi_active = is_service_active("nexum-wifi.service");
        self.wifi_status = if self.wifi_active {
            read_wifi_status()
        } else {
            None
        };
        self.netd_status = send_netd_request(&NetControlRequest::Status).ok();
        self.dnsd_status = send_dnsd_request(&DnsControlRequest::Status).ok();
        self.bthost_status = if self.mode == StackMode::BtHost {
            send_bthost_request(&BtHostRequest::Status).ok()
        } else {
            None
        };
    }

    fn badge(&self) -> TrayBadge {
        if self.mode == StackMode::BtHost {
            return match &self.bthost_status {
                Some(b) if b.pending_confirmation.is_some() || b.pairing_remaining_secs > 0 => {
                    TrayBadge::PairingOpen
                }
                Some(_) => TrayBadge::BtHost,
                None => TrayBadge::Offline,
            };
        }
        if self.mode == StackMode::Unknown {
            return TrayBadge::Unknown;
        }
        match (&self.status, self.mode) {
            (Some(st), _) if st.pairing_remaining_secs > 0 => TrayBadge::PairingOpen,
            (Some(_), _) => TrayBadge::Protected,
            (None, StackMode::KernelFreeBle) => TrayBadge::KernelFreeBle,
            (None, _) => TrayBadge::Offline,
        }
    }

    fn resolve_exe_path() -> PathBuf {
        let is_trusted_exe = |p: &std::path::Path| -> bool {
            if !p.is_absolute() {
                return false;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let Ok(meta) = std::fs::symlink_metadata(p) else {
                    return false;
                };
                if !meta.file_type().is_file() {
                    return false;
                }
                let uid = meta.uid();
                let euid = unsafe { libc::geteuid() };
                (uid == 0 || uid == euid) && (meta.mode() & 0o022) == 0
            }
            #[cfg(not(unix))]
            {
                p.is_file()
            }
        };
        if let Ok(exe) = std::env::current_exe() {
            // On Linux, upgrading the binary on disk causes `/proc/self/exe` to end with
            // `" (deleted)"`, which fails `execve` with ENOENT until the tray restarts.
            let raw = exe.to_string_lossy();
            if let Some(stripped) = raw.strip_suffix(" (deleted)") {
                let live = PathBuf::from(stripped);
                if is_trusted_exe(&live) {
                    return live;
                }
            }
            if is_trusted_exe(&exe) {
                return exe;
            }
        }
        // Build-time install prefix (`NEXUM_BINDIR=/usr/bin` for distro packages).
        match option_env!("NEXUM_BINDIR") {
            Some(dir) => PathBuf::from(dir).join("nexum-tray"),
            None => PathBuf::from("/usr/local/bin/nexum-tray"),
        }
    }

    fn open_control_window(&mut self, auto_scan: bool) {
        if let Some(child) = &mut self.child_window {
            match child.try_wait() {
                Ok(None) => return, // Already open
                _ => self.child_window = None,
            }
        }
        let exe = Self::resolve_exe_path();
        let mut cmd = Command::new(&exe);
        cmd.arg("--window").arg("--socket").arg(&self.sock_path);
        if auto_scan {
            cmd.arg("--scan");
        }
        match cmd.spawn() {
            Ok(child) => self.child_window = Some(child),
            Err(e) => eprintln!("nexum-tray: failed spawning {}: {e}", exe.display()),
        }
    }
}

struct NexumTray {
    state: Arc<Mutex<SharedState>>,
}

impl ksni::Tray for NexumTray {
    fn id(&self) -> String {
        "nexum-tray".into()
    }

    fn title(&self) -> String {
        let st = self.state.lock().unwrap();
        if st.mode == StackMode::BtHost {
            return match &st.bthost_status {
                Some(b) if b.pending_confirmation.is_some() => {
                    "nexum: Bluetooth pairing request — open panel to confirm".into()
                }
                Some(b) => format!("nexum: Bluetooth ({})", bthost_summary(b)),
                None => "nexum: Bluetooth host starting…".into(),
            };
        }
        if st.mode == StackMode::Unknown {
            return "nexum: Bluetooth state unknown / transitioning".into();
        }
        match (&st.status, &st.ble_status, st.mode) {
            (Some(s), _, _) if s.pairing_remaining_secs > 0 => {
                format!("nexum: PAIRING OPEN ({}s)", s.pairing_remaining_secs)
            }
            (Some(s), _, _) => format!("nexum: Protected (hci{})", s.hci_id),
            (None, Some(b), StackMode::KernelFreeBle) if b.connected => {
                format!("nexum: Travel Mode ({})", sanitize_display(&b.device_name, 48))
            }
            (None, _, StackMode::KernelFreeBle) => "nexum: Travel Mode (Scanning…)".into(),
            (None, _, _) => "nexum: Offline".into(),
        }
    }

    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        let badge = self.state.lock().unwrap().badge();
        vec![render_tray_icon(badge)]
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        self.state.lock().unwrap().open_control_window(false);
    }

    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        use ksni::menu::*;

        let bthost_opt = self.state.lock().unwrap().bthost_status.clone();
        let (status_opt, ble_opt, wifi_opt, portal_opt, captive_rem, mode) = {
            let st = self.state.lock().unwrap();
            let portal = st.netd_status.as_ref().and_then(|n| {
                n.interfaces.iter().find_map(|i| {
                    i.captive_portal_url
                        .as_ref()
                        .map(|u| (i.name.clone(), u.clone()))
                })
            });
            let cap_rem = st
                .dnsd_status
                .as_ref()
                .map(|d| d.captive_portal_remaining_secs)
                .unwrap_or(0);
            (
                st.status.clone(),
                st.ble_status.clone(),
                st.wifi_status.clone(),
                portal,
                cap_rem,
                st.mode,
            )
        };

        let header = match (&status_opt, &ble_opt, mode) {
            (_, _, StackMode::BtHost) => match &bthost_opt {
                Some(b) => format!("Bluetooth (nexum-bthost) • {}", bthost_summary(b)),
                None => "Bluetooth (nexum-bthost) • starting…".into(),
            },
            (_, _, StackMode::Unknown) => "Bluetooth • state unknown / transitioning".into(),
            (Some(s), _, _) if s.pairing_remaining_secs > 0 => {
                format!("Pairing Open ({}s remaining)", s.pairing_remaining_secs)
            }
            (Some(s), _, _) => format!(
                "hci{} • {} allowed • {} blocked",
                s.hci_id,
                s.allowlist.len(),
                s.stats.dropped_unallowlisted + s.stats.dropped_a2mp
            ),
            (None, Some(b), StackMode::KernelFreeBle) if b.connected => {
                format!(
                    "Travel Mode • {} (zero bluetooth.ko)",
                    sanitize_display(&b.device_name, 48)
                )
            }
            (None, Some(b), StackMode::KernelFreeBle) => {
                format!(
                    "Travel Mode • {} ({})",
                    sanitize_display(&b.device_name, 48),
                    sanitize_display(&b.state, 32)
                )
            }
            (None, None, StackMode::KernelFreeBle) => {
                "Travel Mode • Kernel-Free BLE (zero bluetooth.ko)".into()
            }
            (None, _, _) => "nexum offline".into(),
        };

        let mut items: Vec<ksni::MenuItem<Self>> = vec![
            StandardItem {
                label: header,
                enabled: false,
                ..Default::default()
            }
            .into(),
        ];
        if let Some(w) = &wifi_opt {
            let wifi_line = if w.connected {
                let phy = w
                    .phy_mode
                    .as_deref()
                    .map(|p| format!(" • {p}"))
                    .unwrap_or_default();
                format!(
                    "Wi-Fi (VFIO) • {} • {} dBm{phy} ({})",
                    sanitize_display(w.ssid.as_deref().unwrap_or("Connected"), 48),
                    w.rssi_dbm.unwrap_or(0),
                    w.tap_iface
                )
            } else {
                format!("Wi-Fi (VFIO) • {}", sanitize_display(&w.state, 32))
            };
            items.push(
                StandardItem {
                    label: wifi_line,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
        }
        if let Some((ref iface, ref url)) = portal_opt
            && let Some(clean_url) = sanitize_captive_portal_url(url)
            && let Some(host) = captive_portal_host(&clean_url)
        {
            let url_clone = clean_url;
            let host_disp = sanitize_display(&host, 48);
            let iface_disp = sanitize_display(iface, 24);
            items.push(
                StandardItem {
                    label: format!("⚠ Open Captive Portal ({host_disp} on {iface_disp}, 5m)…"),
                    activate: Box::new(move |this: &mut Self| {
                        let state = Arc::clone(&this.state);
                        let u = url_clone.clone();
                        std::thread::spawn(move || {
                            let _ = open_captive_portal(&u, 300);
                            state.lock().unwrap().refresh();
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        if captive_rem > 0 {
            let iface_opt = portal_opt.as_ref().map(|(i, _)| i.clone());
            items.push(
                StandardItem {
                    label: format!("Restore Encrypted DoT Now ({captive_rem}s left)"),
                    activate: Box::new(move |this: &mut Self| {
                        let state = Arc::clone(&this.state);
                        let ifn = iface_opt.clone();
                        std::thread::spawn(move || {
                            let _ = finish_captive_portal(ifn.as_deref());
                            state.lock().unwrap().refresh();
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }
        items.push(
            StandardItem {
                label: "Open Control Panel…".into(),
                activate: Box::new(|this: &mut Self| {
                    this.state.lock().unwrap().open_control_window(false);
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

        if let Some(s) = status_opt {
            if s.pairing_remaining_secs > 0 {
                items.push(
                    StandardItem {
                        label: "Lock Pairing Window Now".into(),
                        activate: Box::new(|this: &mut Self| {
                            let mut st = this.state.lock().unwrap();
                            if let Ok(new_s) =
                                send_request(&st.sock_path, &ControlRequest::ClosePairing)
                            {
                                st.status = Some(new_s);
                            }
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            } else {
                items.push(
                    StandardItem {
                        label: "Scan & Pair New Device (60s)…".into(),
                        activate: Box::new(|this: &mut Self| {
                            let mut st = this.state.lock().unwrap();
                            if let Ok(new_s) = send_request(
                                &st.sock_path,
                                &ControlRequest::OpenPairing {
                                    secs: 60,
                                    addr: None,
                                },
                            ) {
                                st.status = Some(new_s);
                            }
                            st.open_control_window(true);
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }

            items.push(
                CheckmarkItem {
                    label: "Allow-list only".into(),
                    checked: s.allowlist_only,
                    activate: Box::new(|this: &mut Self| {
                        let mut st = this.state.lock().unwrap();
                        let cur = st.status.as_ref().map(|x| x.allowlist_only).unwrap_or(true);
                        if let Ok(new_s) = send_request(
                            &st.sock_path,
                            &ControlRequest::SetPolicy {
                                block_a2mp: None,
                                block_connectionless: None,
                                allowlist_only: Some(!cur),
                            },
                        ) {
                            st.status = Some(new_s);
                        }
                    }),
                    ..Default::default()
                }
                .into(),
            );

            items.push(MenuItem::Separator);
        }

        // nexum-bthost: surface a pending SSP pairing confirmation right in the menu.
        if let Some(p) = bthost_opt.as_ref().and_then(|b| b.pending_confirmation.clone()) {
            let addr = sanitize_display(&p.addr, 24);
            let label = if p.remote_has_display {
                format!("Pairing request: {addr} — code {:06}", p.numeric_value)
            } else {
                format!("Pairing request: {addr} (no display on device)")
            };
            items.push(
                StandardItem {
                    label,
                    enabled: false,
                    ..Default::default()
                }
                .into(),
            );
            for (label, accept) in [("Accept pairing", true), ("Reject pairing", false)] {
                let addr = p.addr.clone();
                let confirm_id = p.confirm_id;
                let numeric_value = p.numeric_value;
                items.push(
                    StandardItem {
                        label: label.into(),
                        activate: Box::new(move |this: &mut Self| {
                            let mut st = this.state.lock().unwrap();
                            if let Ok(s) = send_bthost_request(&BtHostRequest::ConfirmPairing {
                                addr: addr.clone(),
                                accept,
                                confirm_id: Some(confirm_id),
                                numeric_value: Some(numeric_value),
                            }) {
                                st.bthost_status = Some(s);
                            }
                        }),
                        ..Default::default()
                    }
                    .into(),
                );
            }
            items.push(MenuItem::Separator);
        }

        // Radio power switches (also available as `nexumctl wifi on|off` / `nexumctl bt on|off`).
        let wifi_on = self.state.lock().unwrap().wifi_active;
        items.push(
            CheckmarkItem {
                label: "Wi-Fi".into(),
                checked: wifi_on,
                activate: Box::new(|this: &mut Self| {
                    let state = Arc::clone(&this.state);
                    let turn_on = !state.lock().unwrap().wifi_active;
                    std::thread::spawn(move || {
                        let _ = set_wifi_service(turn_on);
                        state.lock().unwrap().refresh();
                    });
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(
            CheckmarkItem {
                label: "Bluetooth".into(),
                checked: mode != StackMode::Stopped,
                activate: Box::new(|this: &mut Self| {
                    let state = Arc::clone(&this.state);
                    let turn_on = state.lock().unwrap().mode == StackMode::Stopped;
                    std::thread::spawn(move || {
                        let _ = set_bluetooth(turn_on);
                        state.lock().unwrap().refresh();
                    });
                }),
                ..Default::default()
            }
            .into(),
        );
        items.push(MenuItem::Separator);

        // Bluetooth stack mode (radio-style; switching stops the other stacks).
        for (label, target) in [
            ("Bluetooth: Audio + BLE host (nexum-bthost)", StackMode::BtHost),
            ("Bluetooth: Full Mode (nexum-bt + BlueZ)", StackMode::VhciFirewall),
            ("Bluetooth: Travel Mode (mouse only, nexum-ble)", StackMode::KernelFreeBle),
        ] {
            items.push(
                CheckmarkItem {
                    label: label.into(),
                    checked: mode == target,
                    activate: Box::new(move |this: &mut Self| {
                        let state = Arc::clone(&this.state);
                        if state.lock().unwrap().mode == target {
                            return;
                        }
                        std::thread::spawn(move || {
                            let _ = switch_mode(target);
                            state.lock().unwrap().refresh();
                        });
                    }),
                    ..Default::default()
                }
                .into(),
            );
        }

        items.push(MenuItem::Separator);
        items.push(
            StandardItem {
                label: "Quit".into(),
                activate: Box::new(|_| std::process::exit(0)),
                ..Default::default()
            }
            .into(),
        );

        items
    }
}

fn main() -> Result<()> {
    let args = Args::parse();

    if args.window {
        gui::run_window(args.socket, args.scan)
            .map_err(|e| anyhow::anyhow!("eframe error: {e}"))?;
        return Ok(());
    }

    let state = Arc::new(Mutex::new(SharedState {
        sock_path: args.socket,
        status: None,
        ble_status: None,
        wifi_status: None,
        netd_status: None,
        dnsd_status: None,
        bthost_status: None,
        wifi_active: false,
        mode: StackMode::Stopped,
        child_window: None,
    }));
    state.lock().unwrap().refresh();

    let tray = NexumTray {
        state: Arc::clone(&state),
    };
    let handle = tray
        .spawn()
        .map_err(|e| anyhow::anyhow!("Failed spawning StatusNotifierItem tray: {e}"))?;

    // Background polling loop to keep tray icon badge (Green/Amber/Cyan/Gray) and status fresh
    loop {
        std::thread::sleep(Duration::from_secs(2));
        let changed = {
            let mut st = state.lock().unwrap();
            let old_badge = st.badge();
            let old_rem = st
                .status
                .as_ref()
                .map(|s| s.pairing_remaining_secs)
                .unwrap_or(0);
            let old_ble_conn = st.ble_status.as_ref().map(|b| b.connected);
            let old_bthost = bthost_fingerprint(&st.bthost_status);
            let old_power = (st.wifi_active, st.mode);
            let old_wifi = st.wifi_status.as_ref().map(|w| (w.connected, w.state.clone()));
            let old_portal = st.netd_status.as_ref().and_then(|n| {
                n.interfaces.iter().find_map(|i| i.captive_portal_url.clone())
            });
            let old_cap = st
                .dnsd_status
                .as_ref()
                .map(|d| d.captive_portal_remaining_secs > 0)
                .unwrap_or(false);
            st.refresh();
            let new_badge = st.badge();
            let new_rem = st
                .status
                .as_ref()
                .map(|s| s.pairing_remaining_secs)
                .unwrap_or(0);
            let new_ble_conn = st.ble_status.as_ref().map(|b| b.connected);
            let new_bthost = bthost_fingerprint(&st.bthost_status);
            let new_power = (st.wifi_active, st.mode);
            let new_wifi = st.wifi_status.as_ref().map(|w| (w.connected, w.state.clone()));
            let new_portal = st.netd_status.as_ref().and_then(|n| {
                n.interfaces.iter().find_map(|i| i.captive_portal_url.clone())
            });
            let new_cap = st
                .dnsd_status
                .as_ref()
                .map(|d| d.captive_portal_remaining_secs > 0)
                .unwrap_or(false);
            old_badge != new_badge
                || old_rem != new_rem
                || old_ble_conn != new_ble_conn
                || old_bthost != new_bthost
                || old_power != new_power
                || old_wifi != new_wifi
                || old_portal != new_portal
                || old_cap != new_cap
        };
        if changed {
            handle.update(|_| {});
        }
    }
}
