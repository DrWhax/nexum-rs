//! `egui` (`eframe` 0.37) control panel window for `nexum-rs`:
//! `nexum-wifi`, `nexum-bt`, `nexum-ble`, `nexum-netd`, and `nexum-dnsd`.

use crate::bluez::{
    BluezClient, BluezDevice, connect_device, disconnect_device, pair_trust_connect, remove_device,
};
use crate::client::{
    BleUhidStatus, StackMode, bthost_available, detect_stack_mode, send_bthost_request, finish_captive_portal, is_service_active,
    open_captive_portal, read_ble_status, read_eth_status, read_iface_ipv4, read_wifi_status,
    send_dnsd_request, send_netd_request, send_request, send_wifi_request, set_wifi_service,
    switch_mode,
};
use eframe::egui;
use nexum_bt::control::{ControlRequest, DaemonStatus};
use nexum_bthost::control::{BtHostRequest, BtHostStatus};
use nexum_dnsd::control::{DnsControlRequest, DnsDaemonStatus};
use nexum_eth::control::EthDaemonStatus;
use nexum_netd::ipc::{
    NetControlRequest, NetDaemonStatus, sanitize_captive_portal_url, sanitize_display,
};
use nexum_wifi::control::{WifiControlRequest, WifiDaemonStatus};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::{Duration, Instant};
use zeroize::Zeroize;

pub fn run_window(sock_path: PathBuf, auto_scan: bool) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([540.0, 680.0])
            .with_min_inner_size([460.0, 480.0])
            .with_title("nexum-rs — Pure-Rust Wireless & Network Control"),
        ..Default::default()
    };

    eframe::run_native(
        "nexum-tray",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            Ok(Box::new(ControlPanelApp::new(sock_path, auto_scan)))
        }),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Bluetooth,
    WifiVfio,
    NetworkDns,
}

enum BgResult {
    Message {
        text: String,
        is_err: bool,
        relock: bool,
    },
}

struct ControlPanelApp {
    active_tab: ActiveTab,
    sock_path: PathBuf,
    status: Option<DaemonStatus>,
    ble_status: Option<BleUhidStatus>,
    wifi_status: Option<WifiDaemonStatus>,
    wifi_service_active: bool,
    wifi_ip: Option<String>,
    wifi_selected_ssid: Option<String>,
    wifi_selected_min_security: Option<String>,
    wifi_passphrase_input: String,
    wifi_randomize_mac: bool,
    netd_status: Option<NetDaemonStatus>,
    dnsd_status: Option<DnsDaemonStatus>,
    eth_status: Option<EthDaemonStatus>,
    bthost_status: Option<BtHostStatus>,
    audio_mac_input: String,
    mode: StackMode,
    bluez: Option<BluezClient>,
    adapter_path: Option<String>,
    discovering: bool,
    /// True when discovery was started by this pairing session (so expiry auto-stops scan).
    scan_bound_to_window: bool,
    devices: Vec<BluezDevice>,
    named_only: bool,
    pairing_secs: u64,
    new_mac_input: String,
    last_refresh: Instant,
    banner_msg: Option<(String, bool)>,
    busy_action: Option<String>,
    bg_rx: mpsc::Receiver<BgResult>,
    bg_tx: mpsc::Sender<BgResult>,
}

impl ControlPanelApp {
    fn new(sock_path: PathBuf, auto_scan: bool) -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let bluez = BluezClient::connect().ok();
        let mut app = Self {
            active_tab: ActiveTab::Bluetooth,
            sock_path,
            status: None,
            ble_status: None,
            wifi_status: None,
            wifi_service_active: false,
            wifi_ip: None,
            wifi_selected_ssid: None,
            wifi_selected_min_security: None,
            wifi_passphrase_input: String::with_capacity(128),
            wifi_randomize_mac: false,
            netd_status: None,
            dnsd_status: None,
            eth_status: None,
            bthost_status: None,
            audio_mac_input: String::new(),
            mode: StackMode::Stopped,
            bluez,
            adapter_path: None,
            discovering: false,
            scan_bound_to_window: false,
            devices: Vec::new(),
            named_only: true,
            pairing_secs: 60,
            new_mac_input: String::new(),
            last_refresh: Instant::now() - Duration::from_secs(10),
            banner_msg: None,
            busy_action: None,
            bg_rx,
            bg_tx,
        };
        app.refresh();
        if auto_scan && app.mode == StackMode::VhciFirewall {
            app.start_pairing_session();
        }
        app
    }

    fn refresh(&mut self) {
        self.mode = detect_stack_mode();
        self.status = send_request(&self.sock_path, &ControlRequest::Status).ok();
        self.ble_status = if self.mode == StackMode::KernelFreeBle {
            read_ble_status()
        } else {
            None
        };
        self.wifi_service_active = is_service_active("nexum-wifi.service");
        self.wifi_status = if self.wifi_service_active {
            read_wifi_status()
        } else {
            None
        };
        self.wifi_ip = self
            .wifi_status
            .as_ref()
            .and_then(|w| read_iface_ipv4(&w.tap_iface));
        self.netd_status = send_netd_request(&NetControlRequest::Status).ok();
        self.dnsd_status = send_dnsd_request(&DnsControlRequest::Status).ok();
        self.eth_status = read_eth_status();
        self.bthost_status = if bthost_available() {
            send_bthost_request(&BtHostRequest::Status).ok()
        } else {
            None
        };

        // Auto-stop scanning when the pairing window expires & locks
        if self.scan_bound_to_window
            && self
                .status
                .as_ref()
                .map(|s| s.pairing_remaining_secs == 0)
                .unwrap_or(true)
        {
            self.stop_scan();
            self.scan_bound_to_window = false;
            if self.busy_action.is_none() {
                self.banner_msg = Some(("Pairing window expired — firewall locked".into(), false));
            }
        }

        if self.mode == StackMode::VhciFirewall {
            if self.bluez.is_none() {
                self.bluez = BluezClient::connect().ok();
            }
            if let Some(bz) = &mut self.bluez
                && let Ok(snap) = bz.snapshot()
            {
                self.adapter_path = snap.adapter_path;
                self.discovering = snap.discovering;
                self.devices = snap.devices;
            }
        } else {
            self.discovering = false;
        }
        self.last_refresh = Instant::now();
    }

    fn exec_cmd(&mut self, req: ControlRequest, ok_msg: &str) -> bool {
        match send_request(&self.sock_path, &req) {
            Ok(st) => {
                self.status = Some(st);
                self.banner_msg = Some((ok_msg.to_string(), false));
                true
            }
            Err(e) => {
                self.banner_msg = Some((format!("{e}"), true));
                false
            }
        }
    }

    /// Unified 1-click action: open firewall pairing window AND start BlueZ discovery.
    fn start_pairing_session(&mut self) {
        let secs = self.pairing_secs;
        if !self.exec_cmd(
            ControlRequest::OpenPairing { secs, addr: None },
            &format!("Scanning & pairing open for {secs}s…"),
        ) {
            return;
        }
        if let Some(bz) = &mut self.bluez {
            match bz.start_discovery() {
                Ok(()) => {
                    self.discovering = true;
                    self.scan_bound_to_window = true;
                }
                Err(e) => {
                    self.banner_msg =
                        Some((format!("Pairing window open, but scan failed: {e}"), true));
                }
            }
        }
    }

    /// Unified 1-click action: stop BlueZ discovery AND lock firewall pairing window immediately.
    fn stop_and_lock(&mut self) {
        self.stop_scan();
        self.scan_bound_to_window = false;
        self.exec_cmd(
            ControlRequest::ClosePairing,
            "Scan stopped & firewall locked",
        );
    }

    fn stop_scan(&mut self) {
        if let Some(bz) = &mut self.bluez {
            let _ = bz.stop_discovery();
            self.discovering = false;
        }
    }

    fn spawn_switch_mode(&mut self, target: StackMode) {
        self.stop_scan();
        self.scan_bound_to_window = false;
        let label = match target {
            StackMode::KernelFreeBle => {
                "Entering Travel Mode (stopping BlueZ, starting pure-Rust BLE)…"
            }
            StackMode::VhciFirewall => "Switching to Full Mode (starting nexum-bt + BlueZ)…",
            StackMode::BtHost => "Starting nexum-bthost (Classic audio + BLE HID)…",
            StackMode::Stopped => "Stopping Bluetooth stack…",
            StackMode::Unknown => "Bluetooth state unknown / transitioning…",
        };
        self.busy_action = Some(label.to_string());
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let msg = match switch_mode(target) {
                Ok(()) => {
                    let text = match target {
                        StackMode::KernelFreeBle => {
                            "Travel Mode active — zero bluetooth.ko / zero bluetoothd".to_string()
                        }
                        StackMode::VhciFirewall => {
                            "Full Mode active — Classic Audio + PipeWire + BLE".to_string()
                        }
                        StackMode::BtHost => {
                            "nexum-bthost active — Classic audio + BLE HID, zero bluetooth.ko"
                                .to_string()
                        }
                        StackMode::Stopped => "Bluetooth stack stopped".to_string(),
                        StackMode::Unknown => {
                            "Bluetooth state unknown / transitioning".to_string()
                        }
                    };
                    BgResult::Message {
                        text,
                        is_err: false,
                        relock: false,
                    }
                }
                Err(e) => BgResult::Message {
                    text: format!("Mode switch failed: {e}"),
                    is_err: true,
                    relock: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn spawn_allow_and_pair(&mut self, dev: &BluezDevice) {
        let addr = dev.address.clone();
        let name = sanitize_display(dev.display_name(), 48);
        let path = dev.path.clone();
        let already_paired = dev.paired;
        let sock = self.sock_path.clone();
        let tx = self.bg_tx.clone();

        // Pause discovery during BLE handshake (improves reliability on Intel AX201)
        self.stop_scan();
        self.scan_bound_to_window = false;
        self.busy_action = Some(format!("Pairing & connecting to {name} ({addr})…"));

        std::thread::spawn(move || {
            // RAII guard ensures the pairing window is ALWAYS re-locked on the worker thread
            // (even on pairing failure or if the user closes the GUI window mid-handshake).
            struct RelockGuard(PathBuf);
            impl Drop for RelockGuard {
                fn drop(&mut self) {
                    let _ = send_request(&self.0, &ControlRequest::ClosePairing);
                }
            }

            if let Err(e) = send_request(
                &sock,
                &ControlRequest::OpenPairing {
                    secs: 60,
                    addr: Some(addr.clone()),
                },
            ) {
                let _ = tx.send(BgResult::Message {
                    text: format!("Firewall pairing window error: {e}"),
                    is_err: true,
                    relock: false,
                });
                return;
            }
            let _relock = RelockGuard(sock.clone());

            let msg = match pair_trust_connect(&path, already_paired) {
                Ok(()) => match send_request(&sock, &ControlRequest::AllowAdd { addr: addr.clone() }) {
                    Ok(_) => BgResult::Message {
                        text: format!("Paired, allowlisted & connected to {name} ({addr}) — firewall locked"),
                        is_err: false,
                        relock: true,
                    },
                    Err(e) => BgResult::Message {
                        text: format!("Paired {addr}, but allowlist persist failed: {e}"),
                        is_err: true,
                        relock: true,
                    },
                },
                Err(e) => BgResult::Message {
                    text: format!("Pairing/connect failed for {addr} (NOT allowlisted): {e}"),
                    is_err: true,
                    relock: true,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn spawn_connect(&mut self, dev: &BluezDevice) {
        let addr = dev.address.clone();
        let name = sanitize_display(dev.display_name(), 48);
        let path = dev.path.clone();
        let sock = self.sock_path.clone();
        let tx = self.bg_tx.clone();

        self.busy_action = Some(format!("Connecting to {name} ({addr})…"));
        std::thread::spawn(move || {
            let _ = send_request(&sock, &ControlRequest::AllowAdd { addr: addr.clone() });
            let msg = match connect_device(&path) {
                Ok(()) => BgResult::Message {
                    text: format!("Connected to {name} ({addr})"),
                    is_err: false,
                    relock: false,
                },
                Err(e) => BgResult::Message {
                    text: format!("Connect failed for {name}: {e}"),
                    is_err: true,
                    relock: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn spawn_disconnect(&mut self, dev: &BluezDevice) {
        let name = sanitize_display(dev.display_name(), 48);
        let path = dev.path.clone();
        let tx = self.bg_tx.clone();

        self.busy_action = Some(format!("Disconnecting {name}…"));
        std::thread::spawn(move || {
            let msg = match disconnect_device(&path) {
                Ok(()) => BgResult::Message {
                    text: format!("Disconnected {name}"),
                    is_err: false,
                    relock: false,
                },
                Err(e) => BgResult::Message {
                    text: format!("Disconnect failed: {e}"),
                    is_err: true,
                    relock: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn spawn_forget(&mut self, dev: &BluezDevice) {
        let Some(adapter) = self.adapter_path.clone() else {
            return;
        };
        let addr = dev.address.clone();
        let name = sanitize_display(dev.display_name(), 48);
        let path = dev.path.clone();
        let sock = self.sock_path.clone();
        let tx = self.bg_tx.clone();

        self.busy_action = Some(format!("Forgetting {name}…"));
        std::thread::spawn(move || {
            let _ = send_request(&sock, &ControlRequest::AllowRemove { addr: addr.clone() });
            let msg = match remove_device(&adapter, &path) {
                Ok(()) => BgResult::Message {
                    text: format!("Removed {name} ({addr}) from BlueZ & allowlist"),
                    is_err: false,
                    relock: false,
                },
                Err(e) => BgResult::Message {
                    text: format!("Removed from allowlist; BlueZ remove failed: {e}"),
                    is_err: true,
                    relock: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn spawn_wifi_service_toggle(&mut self, enable: bool) {
        self.busy_action = Some(if enable {
            "Starting pure-Rust VT-d VFIO Wi-Fi service…".into()
        } else {
            "Stopping nexum-wifi.service…".into()
        });
        let tx = self.bg_tx.clone();
        std::thread::spawn(move || {
            let msg = match set_wifi_service(enable) {
                Ok(()) => BgResult::Message {
                    text: if enable {
                        "nexum-wifi.service started (zero iwlwifi/mac80211)".into()
                    } else {
                        "nexum-wifi.service stopped".into()
                    },
                    is_err: false,
                    relock: false,
                },
                Err(e) => BgResult::Message {
                    text: format!("Wi-Fi service toggle failed: {e}"),
                    is_err: true,
                    relock: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    fn exec_wifi_cmd(&mut self, req: WifiControlRequest, ok_msg: &str) {
        match send_wifi_request(&req) {
            Ok(st) => {
                self.wifi_status = Some(st);
                self.banner_msg = Some((ok_msg.to_string(), false));
            }
            Err(e) => {
                self.banner_msg = Some((format!("{e}"), true));
            }
        }
    }

    fn exec_netd_cmd(&mut self, req: NetControlRequest, ok_msg: &str) {
        match send_netd_request(&req) {
            Ok(st) => {
                self.netd_status = Some(st);
                self.banner_msg = Some((ok_msg.to_string(), false));
            }
            Err(e) => {
                self.banner_msg = Some((format!("{e}"), true));
            }
        }
    }

    fn exec_dnsd_cmd(&mut self, req: DnsControlRequest, ok_msg: &str) {
        match send_dnsd_request(&req) {
            Ok(st) => {
                self.dnsd_status = Some(st);
                self.banner_msg = Some((ok_msg.to_string(), false));
            }
            Err(e) => {
                self.banner_msg = Some((format!("{e}"), true));
            }
        }
    }

    fn render_network_dns_tab(&mut self, ui: &mut egui::Ui, busy: bool) {
        // 1. Encrypted DNS Card (nexum-dnsd / hickory-dns)
        card(ui, |ui| {
            let (badge_text, badge_color) = match &self.dnsd_status {
                Some(d) if d.captive_portal_remaining_secs > 0 => (
                    format!(
                        "DNS — CAPTIVE PORTAL MODE ({}s left)",
                        d.captive_portal_remaining_secs
                    ),
                    egui::Color32::from_rgb(245, 158, 11),
                ),
                Some(d) => (
                    format!("DNS — {}", d.mode.to_uppercase()),
                    egui::Color32::from_rgb(34, 197, 94),
                ),
                None => (
                    "DNS — nexum-dnsd OFFLINE".to_string(),
                    egui::Color32::from_rgb(248, 113, 113),
                ),
            };
            ui.label(
                egui::RichText::new(badge_text)
                    .strong()
                    .size(15.0)
                    .color(badge_color),
            );

            if let Some(d) = self.dnsd_status.clone() {
                ui.add_space(4.0);
                egui::Grid::new("dnsd_status_grid")
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Stub Listener:");
                        ui.monospace(&d.listen);
                        ui.end_row();

                        ui.label("Sandbox:");
                        ui.monospace(format!(
                            "CapEff=0 • Landlock v{} • Seccomp={}",
                            d.landlock_abi,
                            if d.seccomp_active { "ON" } else { "OFF" }
                        ));
                        ui.end_row();

                        ui.label("DoT Upstreams:");
                        ui.monospace(d.dot_upstreams.join(", "));
                        ui.end_row();

                        if !d.split_dns_domains.is_empty() {
                            ui.label("Split-DNS:");
                            ui.monospace(sanitize_display(&d.split_dns_domains.join(", "), 128));
                            ui.end_row();
                        }

                        if let Some(lan) = &d.active_lan_iface {
                            ui.label("Active LAN DNS:");
                            ui.monospace(lan);
                            ui.end_row();
                        }
                    });

                ui.add_space(6.0);
                let mut rebind = d.block_dns_rebinding;
                if ui
                    .checkbox(&mut rebind, "Block DNS rebinding on public upstreams")
                    .changed()
                {
                    self.exec_dnsd_cmd(
                        DnsControlRequest::SetRebindingProtection { enabled: rebind },
                        "Updated DNS rebinding protection",
                    );
                }

                if d.blocklist_entries > 0 {
                    let mut bl = d.blocklist_enabled;
                    if ui
                        .checkbox(
                            &mut bl,
                            format!("In-memory DNS blocklist ({} domains)", d.blocklist_entries),
                        )
                        .changed()
                    {
                        self.exec_dnsd_cmd(
                            DnsControlRequest::SetBlocklist { enabled: bl },
                            "Updated DNS blocklist state",
                        );
                    }
                }

                // One-click RFC 8910 Captive Portal flow when nexum-netd detects a login portal
                let detected_portal = self.netd_status.as_ref().and_then(|n| {
                    n.interfaces.iter().find_map(|i| {
                        i.captive_portal_url
                            .as_ref()
                            .map(|u| (i.name.clone(), u.clone()))
                    })
                });
                if let Some((portal_iface, portal_url)) = &detected_portal
                    && let Some(clean_portal) = sanitize_captive_portal_url(portal_url)
                {
                    let clean_disp = sanitize_display(&clean_portal, 128);
                    let iface_disp = sanitize_display(portal_iface, 24);
                    ui.add_space(6.0);
                    ui.colored_label(
                        egui::Color32::from_rgb(250, 204, 21),
                        format!("⚠ Captive Portal detected on {iface_disp}: {clean_disp}"),
                    );
                    ui.add_enabled_ui(!busy, |ui| {
                        ui.horizontal(|ui| {
                            if ui
                                .button(
                                    egui::RichText::new("Open Login Portal (Captive DNS 5m)")
                                        .strong()
                                        .color(egui::Color32::from_rgb(250, 204, 21)),
                                )
                                .clicked()
                            {
                                match open_captive_portal(&clean_portal, 300) {
                                    Ok(st) => {
                                        self.dnsd_status = Some(st);
                                        self.banner_msg = Some((
                                            format!("Opened portal {clean_disp} (captive DNS active 5m)"),
                                            false,
                                        ));
                                    }
                                    Err(e) => {
                                        self.banner_msg = Some((format!("{e}"), true));
                                    }
                                }
                            }
                            if d.captive_portal_remaining_secs > 0
                                && ui
                                    .button(
                                        egui::RichText::new("Done — Restore Encrypted DoT")
                                            .strong()
                                            .color(egui::Color32::from_rgb(74, 222, 128)),
                                    )
                                    .clicked()
                            {
                                match finish_captive_portal(Some(portal_iface.as_str())) {
                                    Ok(st) => {
                                        self.dnsd_status = Some(st);
                                        self.banner_msg = Some((
                                            "Captive mode closed, cache flushed, encrypted DoT restored".into(),
                                            false,
                                        ));
                                    }
                                    Err(e) => {
                                        self.banner_msg = Some((format!("{e}"), true));
                                    }
                                }
                            }
                        });
                    });
                }

                ui.add_enabled_ui(!busy, |ui| {
                    ui.horizontal(|ui| {
                        if d.captive_portal_remaining_secs > 0 {
                            if ui.button("Lock Encrypted DoT Now").clicked() {
                                let iface = detected_portal.as_ref().map(|(i, _)| i.as_str());
                                match finish_captive_portal(iface) {
                                    Ok(st) => {
                                        self.dnsd_status = Some(st);
                                        self.banner_msg = Some(("Resumed encrypted DoT DNS".into(), false));
                                    }
                                    Err(e) => self.banner_msg = Some((format!("{e}"), true)),
                                }
                            }
                        } else if ui.button("Captive Portal Mode (5m)").clicked() {
                            self.exec_dnsd_cmd(
                                DnsControlRequest::EnableCaptivePortal { secs: 300 },
                                "Enabled Captive Portal DNS mode (5m)",
                            );
                        }
                        if ui.button("Flush DNS Cache").clicked() {
                            self.exec_dnsd_cmd(
                                DnsControlRequest::FlushCache,
                                "Flushed nexum-dnsd cache",
                            );
                        }
                    });
                });

                ui.separator();
                ui.label(
                    egui::RichText::new(format!(
                        "Queries: {}  •  DoT: {}  •  DoH: {}  •  Tailscale: {}  •  LAN: {}  •  Blocked: {} (rebind: {})",
                        d.stats.queries_total,
                        d.stats.queries_encrypted_dot,
                        d.stats.queries_encrypted_doh,
                        d.stats.queries_tailscale,
                        d.stats.queries_lan_split,
                        d.stats.blocked_domains,
                        d.stats.blocked_rebinding,
                    ))
                    .small()
                    .weak(),
                );
            }
        });

        // 1b. Pure-Rust USB-C Ethernet Card (nexum-eth, shown when dongle is attached)
        if let Some(eth) = self.eth_status.clone() {
            card(ui, |ui| {
                let (title, color) = if eth.link_up {
                    (
                        format!(
                            "USB ETHERNET — {} ACTIVE ({} Mbps)",
                            eth.tap_iface, eth.speed_mbps
                        ),
                        egui::Color32::from_rgb(34, 197, 94),
                    )
                } else {
                    (
                        format!("USB ETHERNET — {} NO CARRIER", eth.tap_iface),
                        egui::Color32::from_rgb(250, 204, 21),
                    )
                };
                ui.label(egui::RichText::new(title).strong().size(15.0).color(color));
                ui.add_space(4.0);
                egui::Grid::new("nexum_eth_grid")
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Hardware:");
                        ui.monospace(format!(
                            "{} ({}) on USB {}",
                            sanitize_display(&eth.product, 64),
                            sanitize_display(&eth.vid_pid, 16),
                            sanitize_display(&eth.usb_port, 24)
                        ));
                        ui.end_row();
                        ui.label("MAC / Driver:");
                        let proto = if eth.protocol.is_empty() {
                            "CDC-ECM"
                        } else {
                            eth.protocol.as_str()
                        };
                        ui.monospace(format!("{} ({proto})", eth.mac_addr));
                        ui.end_row();
                        ui.label("Sandbox:");
                        ui.monospace(format!(
                            "CapEff=0 • Landlock v{} • Seccomp={}",
                            eth.landlock_abi,
                            if eth.seccomp_active { "ON" } else { "OFF" }
                        ));
                        ui.end_row();
                        ui.label("Frames:");
                        ui.monospace(format!(
                            "RX {} ({} KB)  •  TX {} ({} KB)",
                            eth.rx_frames,
                            eth.rx_bytes / 1024,
                            eth.tx_frames,
                            eth.tx_bytes / 1024
                        ));
                        ui.end_row();
                    });
            });
        }

        // 2. Managed Interfaces Card (nexum-netd)
        card(ui, |ui| {
            let (badge_text, badge_color) = match &self.netd_status {
                Some(n) => (
                    format!(
                        "L3 NETWORK — nexum-netd ACTIVE (default: {})",
                        n.default_route_iface.as_deref().unwrap_or("none")
                    ),
                    egui::Color32::from_rgb(56, 189, 248),
                ),
                None => (
                    "L3 NETWORK — nexum-netd OFFLINE".to_string(),
                    egui::Color32::from_rgb(248, 113, 113),
                ),
            };
            ui.label(
                egui::RichText::new(badge_text)
                    .strong()
                    .size(15.0)
                    .color(badge_color),
            );

            if let Some(n) = self.netd_status.clone() {
                ui.label(
                    egui::RichText::new(format!(
                        "Worker PID {} (CapEff=0={}) • Landlock v{} • Seccomp={}",
                        n.worker_pid, n.worker_zero_cap, n.landlock_abi, n.seccomp_active
                    ))
                    .small()
                    .weak(),
                );

                for iface in &n.interfaces {
                    ui.separator();
                    ui.horizontal(|ui| {
                        let dot = if iface.carrier_up { "●" } else { "○" };
                        let col = if iface.carrier_up {
                            egui::Color32::from_rgb(34, 197, 94)
                        } else {
                            egui::Color32::from_rgb(148, 163, 184)
                        };
                        ui.colored_label(col, format!("{dot} {}", iface.name));
                        ui.label(
                            egui::RichText::new(format!(
                                "metric {} • profile: {}",
                                iface.metric, iface.active_profile
                            ))
                            .small()
                            .weak(),
                        );
                        ui.with_layout(
                            egui::Layout::right_to_left(egui::Align::Center),
                            |ui| {
                                if iface.carrier_up
                                    && iface.active_profile == "dhcp"
                                    && ui.small_button("Renew").clicked()
                                {
                                    self.exec_netd_cmd(
                                        NetControlRequest::Renew {
                                            iface: iface.name.clone(),
                                        },
                                        &format!("Renewing DHCP lease on {}…", iface.name),
                                    );
                                }
                                if iface.available_profiles.len() > 1 {
                                    for prof in &iface.available_profiles {
                                        if prof != &iface.active_profile
                                            && ui.small_button(format!("Use {prof}")).clicked()
                                        {
                                            self.exec_netd_cmd(
                                                NetControlRequest::SetProfile {
                                                    iface: iface.name.clone(),
                                                    profile: prof.clone(),
                                                },
                                                &format!("Switched {} to {prof}", iface.name),
                                            );
                                        }
                                    }
                                }
                            },
                        );
                    });

                    if let Some(ip4) = &iface.ipv4 {
                        let gw = iface.gateway4.as_deref().unwrap_or("none");
                        let ttl = iface
                            .lease4_remaining_secs
                            .map(|s| format!(" • lease {s}s"))
                            .unwrap_or_default();
                        ui.monospace(format!("  IPv4: {ip4}  gw {gw}{ttl}"));
                    }
                    for ip6 in &iface.ipv6_addrs {
                        ui.monospace(format!("  IPv6: {ip6}"));
                    }
                    if !iface.dns_servers.is_empty() {
                        ui.label(
                            egui::RichText::new(format!(
                                "  DHCP/RA DNS: {}",
                                iface.dns_servers.join(", ")
                            ))
                            .small()
                            .weak(),
                        );
                    }
                }
            }
        });
    }

    fn exec_bthost_cmd(&mut self, req: BtHostRequest, ok_msg: &str) {
        match send_bthost_request(&req) {
            Ok(st) => {
                self.bthost_status = Some(st);
                self.banner_msg = Some((ok_msg.to_string(), false));
            }
            Err(e) => self.banner_msg = Some((format!("{e}"), true)),
        }
    }

    /// Modal prompt for an SSP pairing held by `nexum-bthost`: pairing never completes without
    /// an explicit Accept here (or `nexumctl audio confirm`).
    fn render_pairing_confirmation(&mut self, ui: &mut egui::Ui) {
        let Some(p) = self
            .bthost_status
            .as_ref()
            .and_then(|s| s.pending_confirmation.clone())
        else {
            return;
        };
        let addr = sanitize_display(&p.addr, 24);
        let mut answer: Option<bool> = None;
        egui::Window::new("Bluetooth pairing request")
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .show(ui.ctx(), |ui| {
                ui.label(format!("{addr} wants to pair with this computer."));
                if p.remote_has_display {
                    ui.heading(format!("{:06}", p.numeric_value));
                    ui.label("Accept only if the device shows exactly this code.");
                } else {
                    ui.label(
                        "This device has no display. Accept only if you are pairing this \
                         device right now; otherwise reject.",
                    );
                }
                ui.label(egui::RichText::new(format!("Expires in {}s", p.expires_in_secs)).weak());
                ui.horizontal(|ui| {
                    if ui.button("Accept").clicked() {
                        answer = Some(true);
                    }
                    if ui.button("Reject").clicked() {
                        answer = Some(false);
                    }
                });
            });
        if let Some(accept) = answer {
            let msg = if accept {
                format!("Accepted pairing with {addr}")
            } else {
                format!("Rejected pairing with {addr}")
            };
            self.exec_bthost_cmd(
                BtHostRequest::ConfirmPairing {
                    addr: p.addr.clone(),
                    accept,
                    confirm_id: Some(p.confirm_id),
                    numeric_value: Some(p.numeric_value),
                },
                &msg,
            );
        }
    }

    fn render_audio_host_card(&mut self, ui: &mut egui::Ui, busy: bool) {
        let Some(st) = self.bthost_status.clone() else {
            return;
        };
        card(ui, |ui| {
            ui.label(egui::RichText::new("Bluetooth Audio (nexum-bthost)").strong());
            match &st.pairing_target {
                Some(t) if st.pairing_remaining_secs > 0 => {
                    ui.label(format!(
                        "Pairing open for {} ({}s left)",
                        sanitize_display(t, 24),
                        st.pairing_remaining_secs
                    ));
                }
                _ => {
                    ui.label(egui::RichText::new("Pairing closed").weak());
                }
            }
            for d in &st.paired_devices {
                ui.monospace(sanitize_display(d, 80));
            }
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.audio_mac_input)
                        .hint_text("AA:BB:CC:DD:EE:FF")
                        .desired_width(180.0),
                );
                if ui
                    .add_enabled(!busy, egui::Button::new("Pair audio device"))
                    .clicked()
                    && !self.audio_mac_input.trim().is_empty()
                {
                    let addr = self.audio_mac_input.trim().to_uppercase();
                    self.audio_mac_input.clear();
                    match send_bthost_request(&BtHostRequest::OpenPairing {
                        secs: 120,
                        addr: addr.clone(),
                    }) {
                        Ok(_) => self.exec_bthost_cmd(
                            BtHostRequest::Connect { addr: addr.clone() },
                            &format!("Pairing with {addr}: confirm the prompt when it appears"),
                        ),
                        Err(e) => self.banner_msg = Some((format!("{e}"), true)),
                    }
                }
                if st.pairing_remaining_secs > 0 && ui.button("Cancel pairing").clicked() {
                    self.exec_bthost_cmd(BtHostRequest::ClosePairing, "Pairing window closed");
                }
            });
        });
    }

    fn render_wifi_tab(&mut self, ui: &mut egui::Ui, busy: bool) {
        // 1. VFIO Wi-Fi Status Overview Card
        card(ui, |ui| {
            let (badge_text, badge_color) = match &self.wifi_status {
                Some(w) if w.connected => (
                    format!(
                        "CONNECTED — {} (ZERO iwlwifi/mac80211)",
                        sanitize_display(w.ssid.as_deref().unwrap_or("Wi-Fi"), 48)
                    ),
                    egui::Color32::from_rgb(34, 197, 94),
                ),
                Some(w) if self.wifi_service_active => (
                    format!("VFIO WI-FI — {}", w.state.to_uppercase()),
                    egui::Color32::from_rgb(56, 189, 248),
                ),
                _ if self.wifi_service_active => (
                    "VFIO WI-FI — STARTING…".to_string(),
                    egui::Color32::from_rgb(245, 158, 11),
                ),
                _ => (
                    "VFIO WI-FI — STOPPED".to_string(),
                    egui::Color32::from_rgb(248, 113, 113),
                ),
            };

            ui.label(
                egui::RichText::new(badge_text)
                    .strong()
                    .size(15.0)
                    .color(badge_color),
            );

            if let Some(w) = &self.wifi_status {
                ui.add_space(4.0);
                egui::Grid::new("wifi_status_grid")
                    .num_columns(2)
                    .spacing([16.0, 4.0])
                    .show(ui, |ui| {
                        ui.label("Isolation:");
                        ui.monospace(format!(
                            "VT-d IOMMU Group {} • Zero Ring-0 Wi-Fi",
                            w.iommu_group
                        ));
                        ui.end_row();

                        ui.label("Interface:");
                        ui.monospace(format!(
                            "{} ({}) • IPv4: {}",
                            w.tap_iface,
                            w.mac_addr,
                            self.wifi_ip.as_deref().unwrap_or("DHCP pending")
                        ));
                        ui.end_row();

                        if w.connected {
                            ui.label("Access Point:");
                            ui.monospace(format!(
                                "{} • CH {} ({}) • {} dBm • {}",
                                w.bssid.as_deref().unwrap_or("-"),
                                w.channel.unwrap_or(0),
                                w.band.as_deref().unwrap_or("-"),
                                w.rssi_dbm.unwrap_or(0),
                                w.security.as_deref().unwrap_or("-"),
                            ));
                            ui.end_row();

                            if let Some(phy) = &w.phy_mode {
                                ui.label("PHY Link:");
                                let ba = if w.rx_ba_active {
                                    " • RX A-MPDU BA"
                                } else {
                                    ""
                                };
                                ui.monospace(format!("{phy}{ba} • Hardware AES-CCMP"));
                                ui.end_row();
                            }

                            ui.label("Throughput:");
                            let rx_mb = w.rx_bytes as f64 / (1024.0 * 1024.0);
                            let tx_mb = w.tx_bytes as f64 / (1024.0 * 1024.0);
                            ui.monospace(format!(
                                "↓ {:.2} Mbps ({:.1} MiB)  •  ↑ {:.2} Mbps ({:.1} MiB)",
                                w.rx_mbps, rx_mb, w.tx_mbps, tx_mb
                            ));
                            ui.end_row();

                            ui.label("Frames / Up:");
                            let mins = w.uptime_secs / 60;
                            let secs = w.uptime_secs % 60;
                            ui.monospace(format!(
                                "RX: {}  •  TX: {}  •  Up: {}m {:02}s",
                                w.rx_frames, w.tx_frames, mins, secs
                            ));
                            ui.end_row();
                        }
                    });

                if let Some(err) = &w.last_error {
                    ui.add_space(4.0);
                    ui.colored_label(
                        egui::Color32::from_rgb(248, 113, 113),
                        format!("Last error: {}", sanitize_display(err, 160)),
                    );
                }
            } else {
                ui.label(
                    egui::RichText::new(
                        "Unprivileged Intel AX201 VT-d VFIO driver is not running.",
                    )
                    .weak(),
                );
            }

            ui.add_space(6.0);
            ui.add_enabled_ui(!busy, |ui| {
                ui.horizontal(|ui| {
                    if self.wifi_service_active {
                        if ui.button("Scan Networks").clicked() {
                            self.exec_wifi_cmd(
                                WifiControlRequest::Scan,
                                "Scanning 2.4 & 5 GHz via AX201 VFIO…",
                            );
                        }
                        if self
                            .wifi_status
                            .as_ref()
                            .map(|w| w.connected)
                            .unwrap_or(false)
                            && ui.button("Disconnect").clicked()
                        {
                            self.exec_wifi_cmd(
                                WifiControlRequest::Disconnect,
                                "Disconnecting from Wi-Fi AP…",
                            );
                        }
                        if ui.button("Stop VFIO Service").clicked() {
                            self.spawn_wifi_service_toggle(false);
                        }
                    } else if ui.button("Start VFIO Wi-Fi Service").clicked() {
                        self.spawn_wifi_service_toggle(true);
                    }
                });
            });
        });

        // 2. Password Prompt Card (when connecting to an unsaved WPA2 network)
        if let Some(target_ssid) = self.wifi_selected_ssid.clone() {
            let target_ssid_disp = sanitize_display(&target_ssid, 48);
            card(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!("Connect to {target_ssid_disp}"))
                        .strong(),
                );
                ui.horizontal(|ui| {
                    // Fixed id (no undo history shared via an auto id across SSIDs) and an undoer
                    // cleared every frame: egui snapshots the plaintext into it even in password mode.
                    let pass_id = wifi_passphrase_edit_id();
                    let mut out = egui::TextEdit::singleline(&mut self.wifi_passphrase_input)
                        .id(pass_id)
                        .password(true)
                        .hint_text("Wi-Fi passphrase")
                        .desired_width(240.0)
                        .show(ui);
                    out.state.clear_undoer();
                    out.state.store(ui.ctx(), pass_id);
                    if ui.button("Connect").clicked() && !self.wifi_passphrase_input.is_empty() {
                        forget_wifi_passphrase_edit_state(ui.ctx());
                        // WifiControlRequest implements Drop zeroization on `passphrase`;
                        // keep a fresh 128-byte buffer in place so future typing avoids reallocs.
                        let pass = std::mem::replace(
                            &mut self.wifi_passphrase_input,
                            String::with_capacity(128),
                        );
                        let rand_mac = self.wifi_randomize_mac;
                        let min_sec = self.wifi_selected_min_security.take();
                        self.wifi_selected_ssid = None;
                        self.exec_wifi_cmd(
                            WifiControlRequest::Connect {
                                ssid: target_ssid.clone(),
                                passphrase: Some(pass),
                                band: Some("auto".into()),
                                min_security: min_sec,
                                randomize_mac: Some(rand_mac),
                            },
                            &format!("Connecting to {target_ssid_disp}…"),
                        );
                    }
                    if ui.button("Cancel").clicked() {
                        self.wifi_passphrase_input.zeroize();
                        forget_wifi_passphrase_edit_state(ui.ctx());
                        self.wifi_selected_ssid = None;
                        self.wifi_selected_min_security = None;
                    }
                });
                ui.checkbox(
                    &mut self.wifi_randomize_mac,
                    "Use randomized per-SSID MAC address (anti-tracking on public Wi-Fi)",
                );
            });
        }

        // 3. Nearby Wi-Fi Networks Card
        if let Some(w) = self.wifi_status.clone() {
            card(ui, |ui| {
                ui.label(
                    egui::RichText::new(format!(
                        "Nearby Wi-Fi Networks ({})",
                        w.scan_results.len()
                    ))
                    .strong(),
                );
                if w.scan_results.is_empty() {
                    ui.label(
                        egui::RichText::new("No scan results yet — click 'Scan Networks'.")
                            .weak(),
                    );
                } else {
                    // Deduplicate by SSID (keep strongest band entry per SSID)
                    let mut seen = std::collections::BTreeSet::new();
                    for ap in &w.scan_results {
                        if !seen.insert(ap.ssid.clone()) {
                            continue;
                        }
                        let is_current = w.connected && w.ssid.as_deref() == Some(ap.ssid.as_str());
                        ui.horizontal(|ui| {
                            let band_str = if ap.is_5ghz { "5G" } else { "2.4G" };
                            let badge = if is_current {
                                "● "
                            } else if ap.saved {
                                "★ "
                            } else {
                                "  "
                            };
                            ui.label(
                                egui::RichText::new(format!(
                                    "{badge}{}",
                                    sanitize_display(&ap.ssid, 48)
                                ))
                                .strong(),
                            );
                            ui.label(
                                egui::RichText::new(format!(
                                    "{} dBm • {} CH {} • {}",
                                    ap.rssi_dbm, band_str, ap.channel, ap.security
                                ))
                                .small()
                                .weak(),
                            );
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if ap.saved && ui.small_button("Forget").clicked() {
                                        let disp = sanitize_display(&ap.ssid, 48);
                                        self.exec_wifi_cmd(
                                            WifiControlRequest::Forget {
                                                ssid: ap.ssid.clone(),
                                            },
                                            &format!("Forgot {disp}…"),
                                        );
                                    }
                                    if is_current {
                                        ui.colored_label(
                                            egui::Color32::from_rgb(34, 197, 94),
                                            "Connected",
                                        );
                                    } else if ap.saved || ap.security == "Open" {
                                        if ui.small_button("Connect").clicked() {
                                            let disp = sanitize_display(&ap.ssid, 48);
                                            self.exec_wifi_cmd(
                                                WifiControlRequest::Connect {
                                                    ssid: ap.ssid.clone(),
                                                    passphrase: None,
                                                    band: Some("auto".into()),
                                                    min_security: None,
                                                    randomize_mac: None,
                                                },
                                                &format!("Connecting to {disp}…"),
                                            );
                                        }
                                    } else if ui.small_button("Connect…").clicked() {
                                        self.wifi_selected_ssid = Some(ap.ssid.clone());
                                        // Pin minimum security from the advertised AP so first-connect
                                        // cannot be downgraded from WPA3-SAE/Transition to WPA2-PSK!
                                        self.wifi_selected_min_security =
                                            if ap.security.contains("WPA3") {
                                                Some("wpa3".into())
                                            } else if ap.security.contains("WPA2") {
                                                Some("wpa2".into())
                                            } else {
                                                None
                                            };
                                        self.wifi_passphrase_input.zeroize();
                                        forget_wifi_passphrase_edit_state(ui.ctx());
                                    }
                                },
                            );
                        });
                    }
                }
            });
        }
    }
}

/// Fixed widget id of the Wi-Fi passphrase field (TRAY-R1).
fn wifi_passphrase_edit_id() -> egui::Id {
    egui::Id::unique("nexum-wifi-passphrase")
}

/// Drop the passphrase field's egui state (cursor + undo history) when the prompt closes.
fn forget_wifi_passphrase_edit_state(ctx: &egui::Context) {
    ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(wifi_passphrase_edit_id()));
}

impl Drop for ControlPanelApp {
    fn drop(&mut self) {
        self.wifi_passphrase_input.zeroize();
        self.stop_scan();
    }
}

impl eframe::App for ControlPanelApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        while let Ok(res) = self.bg_rx.try_recv() {
            self.busy_action = None;
            match res {
                BgResult::Message {
                    text,
                    is_err,
                    relock,
                } => {
                    if relock {
                        let _ = send_request(&self.sock_path, &ControlRequest::ClosePairing);
                    }
                    self.banner_msg = Some((text, is_err));
                }
            }
            self.refresh();
        }

        let refresh_interval = if self.discovering {
            Duration::from_millis(800)
        } else {
            Duration::from_secs(1)
        };
        if self.last_refresh.elapsed() >= refresh_interval {
            self.refresh();
        }
        ui.ctx().request_repaint_after(Duration::from_millis(400));

        let name_map: BTreeMap<String, String> = self
            .devices
            .iter()
            .filter(|d| d.has_real_name())
            .map(|d| (d.address.clone(), sanitize_display(d.display_name(), 48)))
            .collect();

        let busy = self.busy_action.is_some();

        self.render_pairing_confirmation(ui);

        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                ui.spacing_mut().item_spacing = egui::vec2(8.0, 10.0);

                // Header + Tab Bar
                ui.horizontal(|ui| {
                    ui.heading("nexum-rs — Pure-Rust Wireless & Network Control");
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.button("Refresh").clicked() {
                            self.refresh();
                        }
                    });
                });

                let prev_tab = self.active_tab;
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut self.active_tab, ActiveTab::Bluetooth, "Bluetooth");
                    let wifi_tab_label = match &self.wifi_status {
                        Some(w) if w.connected => format!(
                            "Wi-Fi (VFIO • {})",
                            sanitize_display(w.ssid.as_deref().unwrap_or("Connected"), 32)
                        ),
                        _ if self.wifi_service_active => "Wi-Fi (VFIO • Active)".to_string(),
                        _ => "Wi-Fi (VFIO)".to_string(),
                    };
                    ui.selectable_value(&mut self.active_tab, ActiveTab::WifiVfio, wifi_tab_label);
                    let net_tab_label = match &self.dnsd_status {
                        Some(d) if d.captive_portal_remaining_secs > 0 => {
                            "Network & DNS (Captive)".to_string()
                        }
                        Some(_) => "Network & DNS (DoT)".to_string(),
                        None => "Network & DNS".to_string(),
                    };
                    ui.selectable_value(
                        &mut self.active_tab,
                        ActiveTab::NetworkDns,
                        net_tab_label,
                    );
                });
                if prev_tab != self.active_tab && self.active_tab != ActiveTab::WifiVfio {
                    self.wifi_passphrase_input.zeroize();
                    forget_wifi_passphrase_edit_state(ui.ctx());
                    self.wifi_selected_ssid = None;
                    self.wifi_selected_min_security = None;
                }
                ui.separator();

                if let Some(busy_msg) = &self.busy_action {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.colored_label(egui::Color32::from_rgb(96, 165, 250), busy_msg);
                    });
                } else if let Some((msg, is_err)) = &self.banner_msg {
                    let color = if *is_err {
                        egui::Color32::from_rgb(248, 113, 113)
                    } else {
                        egui::Color32::from_rgb(74, 222, 128)
                    };
                    ui.colored_label(color, msg);
                }

                if self.active_tab == ActiveTab::WifiVfio {
                    self.render_wifi_tab(ui, busy);
                    return;
                }
                if self.active_tab == ActiveTab::NetworkDns {
                    self.render_network_dns_tab(ui, busy);
                    return;
                }

                if self.bthost_status.is_some() {
                    self.render_audio_host_card(ui, busy);
                }

                // Status Overview Card
                card(ui, |ui| {
                    let (badge_text, badge_color) = match (&self.status, self.mode) {
                        (_, StackMode::BtHost) => match &self.bthost_status {
                            Some(b) if b.pending_confirmation.is_some() => (
                                "BLUETOOTH — PAIRING REQUEST WAITING FOR YOUR CONFIRMATION"
                                    .to_string(),
                                egui::Color32::from_rgb(245, 158, 11),
                            ),
                            Some(_) => (
                                "BLUETOOTH ON — nexum-bthost (CLASSIC AUDIO + BLE HID, ZERO bluetooth.ko)"
                                    .to_string(),
                                egui::Color32::from_rgb(167, 139, 250),
                            ),
                            None => (
                                "BLUETOOTH — nexum-bthost STARTING / UNREACHABLE".to_string(),
                                egui::Color32::from_rgb(250, 204, 21),
                            ),
                        },
                        // Query failed, a unit is activating/deactivating, or bluetoothd runs
                        // without nexum-bt: never shown as "stopped".
                        (_, StackMode::Unknown) => (
                            "BLUETOOTH — STATE UNKNOWN / TRANSITIONING".to_string(),
                            egui::Color32::from_rgb(250, 204, 21),
                        ),
                        (Some(st), _) if st.pairing_remaining_secs > 0 => (
                            format!("PAIRING & SCANNING ({}s left)", st.pairing_remaining_secs),
                            egui::Color32::from_rgb(245, 158, 11),
                        ),
                        (Some(st), _) if st.allowlist_enforced => (
                            "FULL MODE — PROTECTED (ALLOWLIST LOCKED)".to_string(),
                            egui::Color32::from_rgb(34, 197, 94),
                        ),
                        (Some(_), _) => (
                            "FULL MODE — ACTIVE (SANITIZER ONLY)".to_string(),
                            egui::Color32::from_rgb(250, 204, 21),
                        ),
                        (None, StackMode::KernelFreeBle) => (
                            "TRAVEL MODE — KERNEL-FREE BLE (ZERO bluetooth.ko)".to_string(),
                            egui::Color32::from_rgb(56, 189, 248),
                        ),
                        (None, _) => (
                            "OFFLINE / BLUETOOTH STOPPED".to_string(),
                            egui::Color32::from_rgb(248, 113, 113),
                        ),
                    };

                    ui.label(
                        egui::RichText::new(badge_text)
                            .strong()
                            .size(15.0)
                            .color(badge_color),
                    );

                    if self.mode == StackMode::BtHost
                        && let Some(b) = &self.bthost_status
                    {
                        ui.label(format!(
                            "Controller: {}  •  USB Port: {}",
                            sanitize_display(&b.local_bd_addr, 24),
                            sanitize_display(&b.usb_port, 16)
                        ));
                        for p in &b.connected_peers {
                            ui.label(format!(
                                "Audio: {} ({})  •  codec {}  •  {}",
                                sanitize_display(&p.name, 40),
                                sanitize_display(&p.addr, 24),
                                sanitize_display(p.active_codec.as_deref().unwrap_or("-"), 16),
                                if p.encrypted { "encrypted" } else { "NOT encrypted" }
                            ));
                        }
                        for d in &b.ble_devices {
                            ui.label(format!(
                                "BLE: {} ({})  •  {}{}",
                                sanitize_display(&d.device_name, 40),
                                sanitize_display(&d.target_addr, 24),
                                sanitize_display(&d.state, 24),
                                if d.mouse_only { "  •  mouse-only" } else { "" }
                            ));
                        }
                    }

                    if let Some(st) = &self.status {
                        let sco_desc = if !st.sco_enabled {
                            "Disabled".to_string()
                        } else if st.sco_alt == 0 {
                            "Ready (Alt 0 idle)".to_string()
                        } else if st.sco_alt == 6 {
                            format!("Active mSBC 16kHz (Alt 6, {}B)", st.sco_mtu)
                        } else {
                            format!("Active CVSD 8kHz (Alt {}, {}B)", st.sco_alt, st.sco_mtu)
                        };
                        ui.label(format!(
                            "Controller: hci{}  •  USB Port: {}  •  FW: {}",
                            st.hci_id, st.usb_port, st.firmware
                        ));
                        ui.label(format!("HFP Voice (SCO ISO): {sco_desc}"));
                    }
                });

                // Travel Mode Live Telemetry Card (when nexum-ble is active)
                if self.mode == StackMode::KernelFreeBle {
                    card(ui, |ui| {
                        ui.label(
                            egui::RichText::new("Travel Mode — 100% Pure-Rust BLE Host")
                                .strong()
                                .color(egui::Color32::from_rgb(56, 189, 248)),
                        );
                        ui.label(
                            egui::RichText::new(
                                "bluetooth.ko detached • bluetoothd stopped • zero network sockets",
                            )
                            .small()
                            .weak(),
                        );

                        ui.separator();
                        if let Some(b) = &self.ble_status {
                            let (st_label, st_color) = if b.connected {
                                ("Connected", egui::Color32::from_rgb(74, 222, 128))
                            } else {
                                (b.state.as_str(), egui::Color32::from_rgb(245, 158, 11))
                            };
                            ui.horizontal(|ui| {
                                ui.label(
                                    egui::RichText::new(sanitize_display(&b.device_name, 48))
                                        .strong(),
                                );
                                ui.colored_label(st_color, sanitize_display(st_label, 32));
                            });
                            ui.label(
                                egui::RichText::new(format!(
                                    "Peer: {}  •  USB Port: {}  •  HID Reports: {}",
                                    b.target_addr, b.usb_port, b.reports_forwarded
                                ))
                                .small()
                                .monospace()
                                .weak(),
                            );
                            let guard_txt = if b.mouse_only {
                                "Anti-BadUSB Guard: Mouse-Only (keyboards blocked)"
                            } else {
                                "Anti-BadUSB Guard: Keyboard allowed"
                            };
                            ui.label(egui::RichText::new(guard_txt).small());
                            if let Some(hash) = &b.report_map_sha256 {
                                let short = sanitize_display(hash, 16);
                                ui.label(
                                    egui::RichText::new(format!("Report Map SHA-256 Pin: {short}"))
                                        .small()
                                        .monospace()
                                        .weak(),
                                );
                            }
                        } else {
                            ui.label(
                                egui::RichText::new("Initializing pure-Rust BLE stack…").weak(),
                            );
                        }

                        ui.separator();
                        ui.add_enabled_ui(!busy, |ui| {
                            if ui
                                .button(
                                    egui::RichText::new("Exit Travel Mode (Enable Classic Audio)")
                                        .strong()
                                        .color(egui::Color32::from_rgb(74, 222, 128)),
                                )
                                .clicked()
                            {
                                self.spawn_switch_mode(StackMode::VhciFirewall);
                            }
                        });
                    });
                }

                // Unified Devices & Pairing Card (Full Mode)
                if let Some(st) = self.status.clone() {
                    card(ui, |ui| {
                        let pairing_rem = st.pairing_remaining_secs;
                        let active = pairing_rem > 0 || self.discovering;

                        ui.horizontal(|ui| {
                            ui.label(egui::RichText::new("Devices & Pairing").strong());
                            if self.discovering {
                                ui.spinner();
                            }
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    ui.checkbox(&mut self.named_only, "Named only");
                                },
                            );
                        });

                        if active {
                            if pairing_rem > 0 {
                                let frac = (pairing_rem as f32 / self.pairing_secs.max(1) as f32)
                                    .clamp(0.0, 1.0);
                                ui.add(
                                    egui::ProgressBar::new(frac)
                                        .text(format!("Auto-locks in {pairing_rem}s")),
                                );
                            }
                            ui.horizontal(|ui| {
                                if ui
                                    .button(
                                        egui::RichText::new("Stop & Lock Now")
                                            .color(egui::Color32::from_rgb(248, 113, 113)),
                                    )
                                    .clicked()
                                {
                                    self.stop_and_lock();
                                }
                                if !self.discovering && ui.button("Resume Scan").clicked() {
                                    self.start_pairing_session();
                                }
                            });
                        } else {
                            ui.horizontal(|ui| {
                                if ui
                                    .button(
                                        egui::RichText::new(format!(
                                            "Scan & Pair ({}s)",
                                            self.pairing_secs
                                        ))
                                        .strong()
                                        .color(egui::Color32::from_rgb(245, 158, 11)),
                                    )
                                    .clicked()
                                {
                                    self.start_pairing_session();
                                }
                                ui.selectable_value(&mut self.pairing_secs, 30, "30s");
                                ui.selectable_value(&mut self.pairing_secs, 60, "60s");
                                ui.selectable_value(&mut self.pairing_secs, 180, "3m");
                            });
                        }

                        let allowlist = &st.allowlist;

                        let visible: Vec<BluezDevice> = self
                            .devices
                            .iter()
                            .filter(|d| {
                                !self.named_only || d.has_real_name() || d.paired || d.connected
                            })
                            .take(64)
                            .cloned()
                            .collect();

                        if visible.is_empty() {
                            ui.label(
                                egui::RichText::new(if self.discovering {
                                    "Scanning… put your device into pairing mode."
                                } else {
                                    "Click \"Scan & Pair\" to open a pairing window and discover nearby devices."
                                })
                                .weak(),
                            );
                        } else {
                            let mut act_pair: Option<BluezDevice> = None;
                            let mut act_connect: Option<BluezDevice> = None;
                            let mut act_disconnect: Option<BluezDevice> = None;
                            let mut act_forget: Option<BluezDevice> = None;

                            for dev in &visible {
                                let is_allowed = allowlist
                                    .iter()
                                    .any(|m| m.eq_ignore_ascii_case(&dev.address));
                                ui.separator();
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                egui::RichText::new(sanitize_display(
                                                    dev.display_name(),
                                                    48,
                                                ))
                                                .strong(),
                                            );
                                            if dev.connected {
                                                ui.colored_label(
                                                    egui::Color32::from_rgb(74, 222, 128),
                                                    "Connected",
                                                );
                                            } else if dev.paired {
                                                ui.colored_label(
                                                    egui::Color32::from_rgb(96, 165, 250),
                                                    "Paired",
                                                );
                                            }
                                            if is_allowed {
                                                ui.colored_label(
                                                    egui::Color32::from_rgb(163, 230, 53),
                                                    "Allowed",
                                                );
                                            }
                                        });
                                        let rssi_str = dev
                                            .rssi
                                            .map(|r| format!("  •  {r} dBm"))
                                            .unwrap_or_default();
                                        let icon_str = dev
                                            .icon
                                            .as_deref()
                                            .map(|i| format!("  •  {i}"))
                                            .unwrap_or_default();
                                        ui.label(
                                            egui::RichText::new(format!(
                                                "{}{rssi_str}{icon_str}",
                                                dev.address
                                            ))
                                            .small()
                                            .monospace()
                                            .weak(),
                                        );
                                    });

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            ui.add_enabled_ui(!busy, |ui| {
                                                if dev.paired && ui.small_button("Forget").clicked()
                                                {
                                                    act_forget = Some(dev.clone());
                                                }
                                                if dev.connected {
                                                    if ui.small_button("Disconnect").clicked() {
                                                        act_disconnect = Some(dev.clone());
                                                    }
                                                } else if dev.paired {
                                                    if ui.small_button("Connect").clicked() {
                                                        act_connect = Some(dev.clone());
                                                    }
                                                } else if ui
                                                    .small_button(
                                                        egui::RichText::new("Allow & Pair")
                                                            .color(egui::Color32::from_rgb(
                                                                74, 222, 128,
                                                            )),
                                                    )
                                                    .clicked()
                                                {
                                                    act_pair = Some(dev.clone());
                                                }
                                            });
                                        },
                                    );
                                });
                            }

                            if let Some(d) = act_pair {
                                self.spawn_allow_and_pair(&d);
                            } else if let Some(d) = act_connect {
                                self.spawn_connect(&d);
                            } else if let Some(d) = act_disconnect {
                                self.spawn_disconnect(&d);
                            } else if let Some(d) = act_forget {
                                self.spawn_forget(&d);
                            }
                        }
                    });

                    // Firewall Policy & Live Drop Counters
                    card(ui, |ui| {
                        ui.label(egui::RichText::new("HCI / L2CAP Firewall Policy").strong());

                        let mut allowlist_only = st.allowlist_only;
                        let mut block_connless = st.block_connectionless;
                        let mut changed = false;

                        changed |= ui
                            .checkbox(&mut allowlist_only, "Allow-list only")
                            .changed();
                        changed |= ui
                            .checkbox(&mut block_connless, "Block connectionless L2CAP")
                            .changed();

                        if changed {
                            self.exec_cmd(
                                ControlRequest::SetPolicy {
                                    block_a2mp: None,
                                    block_connectionless: Some(block_connless),
                                    allowlist_only: Some(allowlist_only),
                                },
                                "Updated firewall policy",
                            );
                        }

                        ui.separator();
                        ui.label(
                            egui::RichText::new(format!(
                                "Dropped — Unallowlisted: {}  •  A2MP: {}  •  Connless: {}  •  Malformed: {}  •  Adv: {}",
                                st.stats.dropped_unallowlisted,
                                st.stats.dropped_a2mp,
                                st.stats.dropped_connectionless,
                                st.stats.dropped_malformed,
                                st.stats.dropped_adv_anomaly,
                            ))
                            .small()
                            .weak(),
                        );
                    });

                    // Firewall Allowlist
                    card(ui, |ui| {
                        ui.label(egui::RichText::new("Firewall Allowlist").strong());
                        if st.allowlist.is_empty() {
                            ui.label(egui::RichText::new("No devices allowlisted.").weak());
                        } else {
                            let mut to_remove = None;
                            for mac in &st.allowlist {
                                ui.horizontal(|ui| {
                                    let label = match name_map.get(&mac.to_uppercase()) {
                                        Some(name) => format!("{mac}  —  {name}"),
                                        None => mac.clone(),
                                    };
                                    ui.monospace(label);
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Remove").clicked() {
                                                to_remove = Some(mac.clone());
                                            }
                                        },
                                    );
                                });
                            }
                            if let Some(mac) = to_remove {
                                self.exec_cmd(
                                    ControlRequest::AllowRemove { addr: mac.clone() },
                                    &format!("Removed {mac} from allowlist"),
                                );
                            }
                        }

                        ui.separator();
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.new_mac_input)
                                    .hint_text("AA:BB:CC:DD:EE:FF")
                                    .desired_width(180.0),
                            );
                            if ui.button("Add MAC").clicked()
                                && !self.new_mac_input.trim().is_empty()
                            {
                                let addr = self.new_mac_input.trim().to_uppercase();
                                self.new_mac_input.clear();
                                self.exec_cmd(
                                    ControlRequest::AllowAdd { addr: addr.clone() },
                                    &format!("Allowlisted {addr}"),
                                );
                            }
                        });
                    });

                    // Recently Blocked Peers Card
                    if !st.recent_blocked.is_empty() {
                        card(ui, |ui| {
                            ui.label(egui::RichText::new("Recently Blocked Peers").strong());
                            let mut allow_addr = None;
                            for peer in &st.recent_blocked {
                                ui.horizontal(|ui| {
                                    ui.monospace(&peer.addr);
                                    ui.label(
                                        egui::RichText::new(format!(
                                            "{} ({}s ago)",
                                            peer.reason, peer.secs_ago
                                        ))
                                        .small()
                                        .weak(),
                                    );
                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.small_button("Allow").clicked() {
                                                allow_addr = Some(peer.addr.clone());
                                            }
                                        },
                                    );
                                });
                            }
                            if let Some(addr) = allow_addr {
                                self.exec_cmd(
                                    ControlRequest::AllowAdd { addr: addr.clone() },
                                    &format!("Allowlisted previously blocked {addr}"),
                                );
                            }
                        });
                    }
                }

                // Stack Mode Switcher Card (1-click via scoped Polkit rule — zero password prompt)
                card(ui, |ui| {
                    ui.label(egui::RichText::new("Bluetooth Stack Mode").strong());
                    ui.add_enabled_ui(!busy, |ui| {
                        ui.horizontal(|ui| {
                            let bthost_active = self.mode == StackMode::BtHost;
                            let vhci_active = self.mode == StackMode::VhciFirewall;
                            let ble_active = self.mode == StackMode::KernelFreeBle;
                            if ui
                                .selectable_label(bthost_active, "Audio + BLE host (nexum-bthost)")
                                .clicked()
                                && !bthost_active
                            {
                                self.spawn_switch_mode(StackMode::BtHost);
                            }
                            if ui
                                .selectable_label(vhci_active, "Full Mode (Classic Audio + BLE)")
                                .clicked()
                                && !vhci_active
                            {
                                self.spawn_switch_mode(StackMode::VhciFirewall);
                            }
                            if ui
                                .selectable_label(
                                    ble_active,
                                    "Travel Mode (Zero bluetooth.ko — Mouse Only)",
                                )
                                .clicked()
                                && !ble_active
                            {
                                self.spawn_switch_mode(StackMode::KernelFreeBle);
                            }
                            let off = self.mode == StackMode::Stopped;
                            if ui.selectable_label(off, "Off (radio off)").clicked() && !off {
                                self.spawn_switch_mode(StackMode::Stopped);
                            }
                        });
                    });
                });
            });
        });
    }
}

fn card(ui: &mut egui::Ui, add_contents: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::group(ui.style())
        .corner_radius(egui::CornerRadius::same(8))
        .inner_margin(egui::Margin::same(10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add_contents(ui);
        });
}
