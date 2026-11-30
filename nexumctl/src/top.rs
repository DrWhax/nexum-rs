//! Live `ratatui` terminal dashboard (`nexumctl top`) for `nexum-rs`.
//!
//! Displays real-time Wi-Fi VFIO RSSI/throughput sparklines, USB Ethernet (CDC-NCM/ECM),
//! Bluetooth Firewall / Travel Mode, L3 IPv4/IPv6 + Captive Portal state, Encrypted DNS
//! (DoT/DoH circuit breaker, DNSSEC, blocklist), and `ntpd-rs` NTS stratum/offset.

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use nexum_bt::control::{ControlRequest, DaemonStatus};
use nexum_dnsd::control::{DnsControlRequest, DnsDaemonStatus};
use nexum_eth::control::{EthControlRequest, EthDaemonStatus};
use nexum_netd::ipc::{NetControlRequest, NetDaemonStatus, sanitize_display};
use nexum_wifi::control::{WifiControlRequest, WifiDaemonStatus};
use ratatui::backend::{CrosstermBackend, TestBackend};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Sparkline, Table, Wrap};
use ratatui::{Frame, Terminal};
use serde::Deserialize;
use std::collections::VecDeque;
use std::io::{self, Read};
use std::process::Command;
use std::time::{Duration, Instant};

use crate::{bt_call, dns_call, eth_call, net_call, wifi_call};

const HISTORY_LEN: usize = 48;
const BLE_STATUS_PATH: &str = "/run/nexum-ble/status.json";
const MAX_STATUS_FILE_BYTES: u64 = 65_536;

fn read_bounded_status_file(path: &str) -> Option<String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_STATUS_FILE_BYTES {
        return None;
    }
    let mut buf = String::new();
    file.take(MAX_STATUS_FILE_BYTES + 1)
        .read_to_string(&mut buf)
        .ok()?;
    (buf.len() as u64 <= MAX_STATUS_FILE_BYTES).then_some(buf)
}

#[derive(Debug, Clone, Default)]
struct NtsSummary {
    available: bool,
    stratum: Option<String>,
    offset: Option<String>,
    sources_synced: usize,
}

#[derive(Debug, Clone, Deserialize)]
struct BleTravelDeviceStatus {
    connected: bool,
}

#[derive(Debug, Clone, Deserialize)]
struct BleTravelStatus {
    state: String,
    device_name: String,
    connected: bool,
    mouse_only: bool,
    reports_forwarded: u64,
    #[serde(default)]
    devices: Vec<BleTravelDeviceStatus>,
}

#[derive(Default)]
struct TopState {
    wifi: Option<WifiDaemonStatus>,
    eth: Option<EthDaemonStatus>,
    bt: Option<DaemonStatus>,
    ble_travel: Option<BleTravelStatus>,
    net: Option<NetDaemonStatus>,
    dns: Option<DnsDaemonStatus>,
    nts: NtsSummary,
    rssi_hist: VecDeque<u64>,
    throughput_hist: VecDeque<u64>,
    toast: Option<(String, Instant)>,
    ticks: u64,
}

impl TopState {
    fn refresh(&mut self) {
        self.ticks += 1;
        self.wifi = wifi_call(&WifiControlRequest::Status).ok();
        self.eth = eth_call(&EthControlRequest::Status).ok();
        self.bt = bt_call(&ControlRequest::Status).ok();
        self.ble_travel = read_bounded_status_file(BLE_STATUS_PATH)
            .and_then(|s| serde_json::from_str(&s).ok());
        self.net = net_call(&NetControlRequest::Status).ok();
        self.dns = dns_call(&DnsControlRequest::Status).ok();

        // Poll `ntp-ctl status` every 5 ticks (or first tick) so subprocess overhead stays tiny
        if self.ticks == 1 || self.ticks.is_multiple_of(5) {
            self.nts = query_nts_status();
        }

        if let Some(w) = &self.wifi {
            // Map RSSI (-95..-35 dBm) -> 0..60 for clean sparkline
            let rssi_val = w
                .rssi_dbm
                .map(|dbm| (dbm.clamp(-95, -35) + 95) as u64)
                .unwrap_or(0);
            push_capped(&mut self.rssi_hist, rssi_val, HISTORY_LEN);
            let mbps_x10 = ((w.rx_mbps + w.tx_mbps).max(0.0) * 10.0) as u64;
            push_capped(&mut self.throughput_hist, mbps_x10.max(1), HISTORY_LEN);
        }

        if let Some((_, at)) = &self.toast
            && at.elapsed() > Duration::from_secs(4)
        {
            self.toast = None;
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast = Some((msg.into(), Instant::now()));
    }
}

fn push_capped(buf: &mut VecDeque<u64>, val: u64, cap: usize) {
    if buf.len() >= cap {
        buf.pop_front();
    }
    buf.push_back(val);
}

fn parse_nts_status_text(txt: &str) -> NtsSummary {
    let mut out = NtsSummary {
        available: true,
        ..Default::default()
    };
    for line in txt.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("stratum:") {
            out.stratum = Some(rest.trim().to_string());
        } else if let Some(rest) = lower.strip_prefix("dispersion:") {
            if out.offset.is_none() {
                out.offset = Some(rest.trim().to_string());
            }
        } else if let Some(rest) = lower.strip_prefix("offset:") {
            // Capture the first source's live offset (e.g. `-0.004673` -> `-4.7ms`)
            let val = rest.trim().trim_end_matches('s').trim();
            if let Ok(secs) = val.parse::<f64>() {
                out.offset = Some(format!("{:+.1}ms", secs * 1000.0));
            } else {
                out.offset = Some(rest.trim().to_string());
            }
        } else if trimmed.contains("[NTS]") || (lower.contains("offset:") && lower.contains("poll:")) {
            out.sources_synced += 1;
        }
    }
    out
}

fn query_nts_status() -> NtsSummary {
    let Ok(output) = Command::new("/usr/bin/ntp-ctl").arg("status").output() else {
        return NtsSummary::default();
    };
    if !output.status.success() {
        return NtsSummary::default();
    }
    parse_nts_status_text(&String::from_utf8_lossy(&output.stdout))
}

fn format_bytes(b: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let bf = b as f64;
    if bf >= GIB {
        format!("{:.2} GiB", bf / GIB)
    } else if bf >= MIB {
        format!("{:.1} MiB", bf / MIB)
    } else if bf >= KIB {
        format!("{:.1} KiB", bf / KIB)
    } else {
        format!("{b} B")
    }
}

pub fn run_top(interval_ms: u64, once: bool) -> Result<()> {
    let mut state = TopState::default();
    state.refresh();

    if once {
        let backend = TestBackend::new(104, 30);
        let mut terminal = Terminal::new(backend)?;
        terminal.draw(|f| draw_dashboard(f, &state))?;
        let buf = terminal.backend().buffer();
        for y in 0..buf.area.height {
            let mut line = String::with_capacity(buf.area.width as usize);
            for x in 0..buf.area.width {
                line.push_str(buf[(x, y)].symbol());
            }
            println!("{}", line.trim_end());
        }
        return Ok(());
    }

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_interactive_loop(&mut terminal, &mut state, Duration::from_millis(interval_ms.max(200)));

    let _ = disable_raw_mode();
    let _ = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let _ = terminal.show_cursor();
    res
}

fn run_interactive_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    state: &mut TopState,
    tick_rate: Duration,
) -> Result<()> {
    let mut last_tick = Instant::now();
    loop {
        terminal.draw(|f| draw_dashboard(f, state))?;

        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout)?
            && let Event::Key(key) = event::read()?
        {
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => return Ok(()),
                KeyCode::Char('r') => {
                    state.refresh();
                    state.set_toast("Refreshed all daemons");
                    last_tick = Instant::now();
                }
                KeyCode::Char('f') => match dns_call(&DnsControlRequest::FlushCache) {
                    Ok(_) => {
                        state.refresh();
                        state.set_toast("Flushed nexum-dnsd cache");
                    }
                    Err(e) => state.set_toast(format!("DNS flush failed: {e}")),
                },
                KeyCode::Char('b') => {
                    let next = !state.dns.as_ref().map(|d| d.blocklist_enabled).unwrap_or(true);
                    match dns_call(&DnsControlRequest::SetBlocklist { enabled: next }) {
                        Ok(_) => {
                            state.refresh();
                            state.set_toast(format!(
                                "DNS blocklist {}",
                                if next { "ENABLED" } else { "PAUSED" }
                            ));
                        }
                        Err(e) => state.set_toast(format!("Blocklist toggle failed: {e}")),
                    }
                }
                KeyCode::Char('s') => match wifi_call(&WifiControlRequest::Scan) {
                    Ok(_) => {
                        state.refresh();
                        state.set_toast("Triggered Wi-Fi scan");
                    }
                    Err(e) => state.set_toast(format!("Wi-Fi scan failed: {e}")),
                },
                _ => {}
            }
        }

        if last_tick.elapsed() >= tick_rate {
            state.refresh();
            last_tick = Instant::now();
        }
    }
}

fn draw_dashboard(f: &mut Frame, state: &TopState) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(9),
            Constraint::Min(9),
            Constraint::Length(8),
            Constraint::Length(1),
        ])
        .split(f.area());

    draw_header(f, outer[0], state);

    let top_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(55), Constraint::Percentage(45)])
        .split(outer[1]);
    draw_wifi_pane(f, top_row[0], state);
    draw_eth_bt_pane(f, top_row[1], state);

    draw_net_pane(f, outer[2], state);
    draw_dns_pane(f, outer[3], state);
    draw_footer(f, outer[4], state);
}

fn hostname_short() -> String {
    std::fs::read_to_string("/etc/hostname")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "localhost".into())
}

fn draw_header(f: &mut Frame, area: Rect, state: &TopState) {
    let default_if = state
        .net
        .as_ref()
        .and_then(|n| n.default_route_iface.as_deref())
        .unwrap_or("none");
    let nts_badge = if state.nts.available {
        format!(
            "S{} ({}, {} src)",
            state.nts.stratum.as_deref().unwrap_or("?"),
            state.nts.offset.as_deref().unwrap_or("?"),
            state.nts.sources_synced
        )
    } else {
        "offline".into()
    };

    let line = Line::from(vec![
        Span::styled(
            " nexumctl ",
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("  {}  │  ", hostname_short())),
        Span::styled("Route: ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            default_if,
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  │  "),
        Span::styled("NTS: ", Style::default().fg(Color::DarkGray)),
        Span::styled(nts_badge, Style::default().fg(Color::Yellow)),
    ]);
    let p = Paragraph::new(line).block(Block::default().borders(Borders::ALL));
    f.render_widget(p, area);
}

fn draw_wifi_pane(f: &mut Frame, area: Rect, state: &TopState) {
    let block = Block::default()
        .title(" Wi-Fi (nexum-wifi) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Cyan));
    let inner = block.inner(area);
    f.render_widget(block, area);

    let Some(w) = &state.wifi else {
        f.render_widget(
            Paragraph::new("nexum-wifi offline or unreachable").style(Style::default().fg(Color::DarkGray)),
            inner,
        );
        return;
    };

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(2)])
        .split(inner);

    let status_color = if w.connected { Color::Green } else { Color::Yellow };
    let mac_badge = if w.mac_randomized { " (rand)" } else { " (otp)" };
    let lines = vec![
        Line::from(vec![
            Span::styled(
                if w.connected { "CONNECTED" } else { &w.state },
                Style::default()
                    .fg(status_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "  {}  ch {} ({})  {} dBm",
                sanitize_display(w.ssid.as_deref().unwrap_or("-"), 32),
                w.channel.unwrap_or(0),
                w.band.as_deref().unwrap_or("-"),
                w.rssi_dbm.unwrap_or(0),
            )),
        ]),
        Line::from(format!(
            "PHY: {}  Sec: {}  RX-BA: {}",
            w.phy_mode.as_deref().unwrap_or("-"),
            w.security.as_deref().unwrap_or("-"),
            if w.rx_ba_active { "ON" } else { "OFF" },
        )),
        Line::from(format!(
            "MAC: {}{mac_badge}  IOMMU grp {}  Up: {}s",
            w.mac_addr, w.iommu_group, w.uptime_secs
        )),
        Line::from(format!(
            "Rate: RX {:.2} Mbps  TX {:.2} Mbps  BSSID: {}",
            w.rx_mbps,
            w.tx_mbps,
            w.bssid.as_deref().unwrap_or("-")
        )),
    ];
    f.render_widget(Paragraph::new(lines), chunks[0]);

    let spark_row = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(chunks[1]);

    let rssi_data: Vec<u64> = state.rssi_hist.iter().copied().collect();
    let rssi_spark = Sparkline::default()
        .block(Block::default().title("RSSI"))
        .data(&rssi_data)
        .max(60)
        .style(Style::default().fg(Color::Green));
    f.render_widget(rssi_spark, spark_row[0]);

    let tput_data: Vec<u64> = state.throughput_hist.iter().copied().collect();
    let tput_spark = Sparkline::default()
        .block(Block::default().title("Mbps"))
        .data(&tput_data)
        .style(Style::default().fg(Color::LightCyan));
    f.render_widget(tput_spark, spark_row[1]);
}

fn draw_eth_bt_pane(f: &mut Frame, area: Rect, state: &TopState) {
    let splits = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(4), Constraint::Min(4)])
        .split(area);

    // USB Ethernet card
    let eth_block = Block::default()
        .title(" USB Ethernet (nexum-eth) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Blue));
    let eth_lines = match &state.eth {
        Some(e) => {
            let proto = if e.protocol.is_empty() {
                "CDC-ECM"
            } else {
                &e.protocol
            };
            vec![
                Line::from(vec![
                    Span::styled(
                        if e.link_up { "UP" } else { "NO CARRIER" },
                        Style::default()
                            .fg(if e.link_up { Color::Green } else { Color::Yellow })
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(
                        "  {} Mbps  {}  [{}]",
                        e.speed_mbps, e.tap_iface, proto
                    )),
                ]),
                Line::from(format!(
                    "RX: {} ({})  TX: {} ({})  LL v{}",
                    e.rx_frames,
                    format_bytes(e.rx_bytes),
                    e.tx_frames,
                    format_bytes(e.tx_bytes),
                    e.landlock_abi
                )),
            ]
        }
        None => vec![Line::from(Span::styled(
            "Standby (no USB adapter)",
            Style::default().fg(Color::DarkGray),
        ))],
    };
    f.render_widget(Paragraph::new(eth_lines).block(eth_block), splits[0]);

    // Bluetooth card
    let bt_block = Block::default()
        .title(" Bluetooth ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Magenta));
    let bt_lines = if let Some(b) = &state.bt {
        let pair_txt = if b.pairing_remaining_secs > 0 {
            format!("PAIRING ({}s left)", b.pairing_remaining_secs)
        } else {
            "LOCKED".into()
        };
        let blocked_total = b.stats.dropped_unallowlisted
            + b.stats.dropped_a2mp
            + b.stats.dropped_malformed
            + b.stats.dropped_connectionless
            + b.stats.dropped_adv_anomaly;
        vec![
            Line::from(vec![
                Span::styled(
                    "FIREWALL ACTIVE",
                    Style::default().fg(Color::Green).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!("  hci{}  Mode: {pair_txt}  Port: {}", b.hci_id, b.usb_port)),
            ]),
            Line::from(format!(
                "Allowlist: {}  Blocked: {}  A2MP: {}  SCO: {}",
                b.allowlist.len(),
                blocked_total,
                if b.block_a2mp { "DENY" } else { "ALLOW" },
                if b.sco_enabled { "ON" } else { "OFF" }
            )),
            Line::from(format!(
                "Firmware: {}  Enforced: {}",
                sanitize_display(&b.firmware, 32),
                if b.allowlist_enforced { "STRICT" } else { "OPEN" }
            )),
        ]
    } else if let Some(ble) = &state.ble_travel {
        let dev_count = ble.devices.len().max(1);
        let conn_count = if ble.devices.is_empty() {
            usize::from(ble.connected)
        } else {
            ble.devices.iter().filter(|d| d.connected).count()
        };
        vec![
            Line::from(vec![
                Span::styled(
                    "TRAVEL MODE",
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
                Span::raw(format!(
                    "  {conn_count}/{dev_count} connected ({})",
                    sanitize_display(&ble.state, 24)
                )),
            ]),
            Line::from(format!(
                "Devices: {}  Mouse-only: {}  HID reports: {}",
                sanitize_display(&ble.device_name, 36),
                if ble.mouse_only { "ALL" } else { "MIXED" },
                ble.reports_forwarded
            )),
        ]
    } else {
        vec![Line::from(Span::styled(
            "Bluetooth daemon offline",
            Style::default().fg(Color::DarkGray),
        ))]
    };
    f.render_widget(Paragraph::new(bt_lines).block(bt_block), splits[1]);
}

fn draw_net_pane(f: &mut Frame, area: Rect, state: &TopState) {
    let title = match &state.net {
        Some(n) => format!(
            " Network L3 (nexum-netd · PID {} · LL v{} · Seccomp={}) ",
            n.worker_pid,
            n.landlock_abi,
            if n.seccomp_active { "ON" } else { "OFF" }
        ),
        None => " Network L3 (nexum-netd) ".into(),
    };
    let block = Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Green));

    let Some(net) = &state.net else {
        f.render_widget(
            Paragraph::new("nexum-netd offline")
                .style(Style::default().fg(Color::DarkGray))
                .block(block),
            area,
        );
        return;
    };

    let header = Row::new(["Iface", "Carrier", "Metric", "IPv4", "IPv6 / Captive Portal"])
        .style(Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD));

    let rows: Vec<Row> = net
        .interfaces
        .iter()
        .map(|iface| {
            let carrier_cell = if iface.carrier_up {
                Cell::from("UP").style(Style::default().fg(Color::Green).add_modifier(Modifier::BOLD))
            } else {
                Cell::from("DOWN").style(Style::default().fg(Color::DarkGray))
            };
            let v4 = iface.ipv4.as_deref().unwrap_or("none");
            let mut v6 = if iface.ipv6_addrs.is_empty() {
                "none".to_string()
            } else {
                iface.ipv6_addrs.join(", ")
            };
            if let Some(portal) = &iface.captive_portal_url {
                v6.push_str(&format!("  [CAPTIVE: {}]", sanitize_display(portal, 96)));
            }
            Row::new([
                Cell::from(iface.name.clone()),
                carrier_cell,
                Cell::from(iface.metric.to_string()),
                Cell::from(v4.to_string()),
                Cell::from(v6),
            ])
        })
        .collect();

    let table = Table::new(
        rows,
        [
            Constraint::Length(11),
            Constraint::Length(8),
            Constraint::Length(7),
            Constraint::Length(19),
            Constraint::Min(28),
        ],
    )
    .header(header)
    .block(block);

    f.render_widget(table, area);
}

fn draw_dns_pane(f: &mut Frame, area: Rect, state: &TopState) {
    let block = Block::default()
        .title(" DNS (nexum-dnsd) ")
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::Yellow));

    let Some(d) = &state.dns else {
        f.render_widget(
            Paragraph::new("nexum-dnsd offline")
                .style(Style::default().fg(Color::DarkGray))
                .block(block),
            area,
        );
        return;
    };

    let mode_color = if d.mode.contains("DoT") {
        Color::Green
    } else if d.mode.contains("DoH") {
        Color::Cyan
    } else {
        Color::LightRed
    };
    let lines = vec![
        Line::from(vec![
            Span::raw("Transport: "),
            Span::styled(
                &d.mode,
                Style::default().fg(mode_color).add_modifier(Modifier::BOLD),
            ),
            Span::raw(format!(
                "   Listen: {}   DNSSEC: {}   Rebind Guard: {}   Sandbox: Landlock v{} / Seccomp={}",
                d.listen,
                if d.dnssec_enabled { "ON" } else { "OFF" },
                if d.block_dns_rebinding { "ON" } else { "OFF" },
                d.landlock_abi,
                if d.seccomp_active { "ON" } else { "OFF" }
            )),
        ]),
        Line::from(format!(
            "Blocklist: {} ({} domains loaded)   Blocked hits: {}   Rebinding blocked: {}",
            if d.blocklist_enabled { "ON" } else { "PAUSED" },
            d.blocklist_entries,
            d.stats.blocked_domains,
            d.stats.blocked_rebinding,
        )),
        Line::from(format!(
            "Queries: total={}  DoT={}  DoH={}  tailscale={}  lan={}  captive={}  err={}",
            d.stats.queries_total,
            d.stats.queries_encrypted_dot,
            d.stats.queries_encrypted_doh,
            d.stats.queries_tailscale,
            d.stats.queries_lan_split,
            d.stats.queries_captive_portal,
            d.stats.upstream_errors,
        )),
        Line::from(format!(
            "Upstreams: {} DoT / {} DoH   Split-DNS: {}   Active LAN: {}",
            d.dot_upstreams.len(),
            d.doh_upstreams.len(),
            sanitize_display(&d.split_dns_domains.join(", "), 80),
            d.active_lan_iface.as_deref().unwrap_or("none")
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: true }).block(block),
        area,
    );
}

fn draw_footer(f: &mut Frame, area: Rect, state: &TopState) {
    let text = if let Some((msg, _)) = &state.toast {
        Line::from(vec![
            Span::styled(" Status: ", Style::default().fg(Color::Yellow)),
            Span::styled(msg, Style::default().fg(Color::White).add_modifier(Modifier::BOLD)),
        ])
    } else {
        Line::from(vec![
            Span::styled(" [q]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Quit  "),
            Span::styled("[r]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Refresh  "),
            Span::styled("[f]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Flush DNS  "),
            Span::styled("[b]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Toggle Blocklist  "),
            Span::styled("[s]", Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD)),
            Span::raw(" Wi-Fi Scan"),
        ])
    };
    f.render_widget(Paragraph::new(text), area);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ntp_ctl_status_output() {
        let sample = r#"
Synchronization status:
	Dispersion:	0.004200s
	Delay:		0.077656s
	Stratum:	2

Sources:

nts.netnod.se:4460 194.58.205.196:4123 [NTS] (5)
	Offset:			-0.004673
	NTS cookies:		8/8 available

time.cloudflare.com:4460 162.159.200.123:123 [NTS] (8)
	Offset:			+0.002781
	NTS cookies:		8/8 available
"#;
        let parsed = parse_nts_status_text(sample);
        assert!(parsed.available);
        assert_eq!(parsed.stratum.as_deref(), Some("2"));
        assert_eq!(parsed.offset.as_deref(), Some("+2.8ms"));
        assert_eq!(parsed.sources_synced, 2);
    }

    #[test]
    fn renders_dashboard_cleanly_to_test_backend() {
        let state = TopState::default();
        let backend = TestBackend::new(104, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw_dashboard(f, &state)).unwrap();
        let buf = terminal.backend().buffer();
        let full: String = (0..buf.area.height)
            .map(|y| {
                (0..buf.area.width)
                    .map(|x| buf[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(full.contains("nexumctl"));
        assert!(full.contains("Wi-Fi (nexum-wifi)"));
        assert!(full.contains("USB Ethernet"));
        assert!(full.contains("DNS (nexum-dnsd)"));
    }
}
