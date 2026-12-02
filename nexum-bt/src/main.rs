mod control;
mod firewall;
mod hci;
mod intel;
mod sco_usb;
mod usb;
mod vhci;

use anyhow::{Context, Result, bail};
use clap::Parser;
use control::ControlContext;
use firewall::{AclVerdict, BdAddr, FirewallConfig, HciFirewall, Verdict};
use hci::{
    HCI_ACLDATA_PKT, HCI_COMMAND_PKT, HCI_EVENT_PKT, HCI_ISODATA_PKT, HCI_SCODATA_PKT,
    HCI_VENDOR_PKT, ScoLinkTracker,
};
use intel::{InitOutcome, initialize_intel_bt};
use nexum_sandbox::{LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp};
use sco_usb::ScoIsoTransport;
use std::collections::HashSet;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, info, trace, warn};
use usb::{DEFAULT_PID, DEFAULT_VID, UsbBtTransport};
use vhci::VhciDevice;

#[derive(Parser, Debug)]
#[command(
    name = "nexum-bt",
    about = "Pure-Rust userspace USB Bluetooth driver + hardened HCI/L2CAP firewall for Intel AX201 bridged to Linux /dev/vhci"
)]
struct Args {
    /// USB Vendor ID (hex or decimal; default 0x8087 = Intel)
    #[arg(long, default_value_t = DEFAULT_VID, value_parser = parse_u16)]
    vid: u16,

    /// USB Product ID (hex or decimal; default 0x0026 = AX201 Bluetooth)
    #[arg(long, default_value_t = DEFAULT_PID, value_parser = parse_u16)]
    pid: u16,

    /// Optional USB topology port pin (e.g. `3-10` on Tiger Lake PCH) to reject spoofed external dongles
    #[arg(long)]
    usb_port: Option<String>,

    /// Firmware directory containing `intel/ibt-*.sfi(.zst)` and `.ddc(.zst)`
    #[arg(long, default_value = "/lib/firmware")]
    firmware_dir: PathBuf,

    /// Path to the Linux Virtual HCI character device
    #[arg(long, default_value = "/dev/vhci")]
    vhci_path: PathBuf,

    /// Allowlisted peer BD_ADDR (repeatable, e.g. --allow C8:D0:E6:38:F0:1F).
    /// Send SIGUSR1 to open a temporary pairing window.
    #[arg(long = "allow", value_parser = BdAddr::parse)]
    allow: Vec<BdAddr>,

    /// Path to a newline-separated BD_ADDR allowlist file (`#` comments ignored).
    #[arg(long)]
    allow_file: Option<PathBuf>,

    /// Enforce allowlist mode even if the allowlist is empty (fail-closed).
    #[arg(long)]
    allowlist_only: bool,

    /// Duration in seconds of the temporary pairing window opened by SIGUSR1.
    #[arg(long, default_value_t = 60)]
    pairing_window_secs: u64,

    /// Disable blocking L2CAP CID 0x0003 (AMP Manager / A2MP).
    #[arg(long)]
    no_block_a2mp: bool,

    /// Disable blocking L2CAP CID 0x0002 (Connectionless L2CAP).
    #[arg(long)]
    no_block_connectionless: bool,

    /// If operational firmware is already running, send Intel hard reset to bootloader
    /// and perform a full `.sfi` + `.ddc` reload from scratch.
    #[arg(long)]
    force_reload: bool,

    /// Only open USB and run Intel firmware initialization, then exit without opening /dev/vhci.
    #[arg(long)]
    dry_run_init: bool,

    /// Optional Unix domain socket path for live status & control (e.g. /run/nexum-bt/control.sock)
    #[arg(long)]
    control_socket: Option<PathBuf>,

    /// Additional UID authorized via SO_PEERCRED to access `--control-socket` (UID 0 is always allowed)
    #[arg(long)]
    control_uid: Option<u32>,

    /// Enable verbose debug logging (pass twice for packet-level trace)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn parse_u16(s: &str) -> Result<u16, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u16>().map_err(|e| e.to_string())
    }
}

fn load_allowlist(args: &Args) -> Result<HashSet<BdAddr>> {
    let mut set: HashSet<BdAddr> = args.allow.iter().copied().collect();
    if let Some(path) = &args.allow_file {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("Failed to read allowlist file {}", path.display()))?;
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.split('#').next().unwrap_or("").trim();
            if trimmed.is_empty() {
                continue;
            }
            let addr = BdAddr::parse(trimmed)
                .map_err(|e| anyhow::anyhow!("{}:{}: {}", path.display(), idx + 1, e))?;
            set.insert(addr);
        }
    }
    Ok(set)
}

async fn write_vhci_checked(vhci: &VhciDevice, pkt_type: u8, payload: &[u8]) -> Result<()> {
    match vhci.write_packet(pkt_type, payload).await {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => {
            warn!(
                pkt_type = format_args!("0x{:02x}", pkt_type),
                len = payload.len(),
                "Kernel /dev/vhci rejected packet with EINVAL; dropping without crashing daemon"
            );
            Ok(())
        }
        // ENXIO/ENODEV: the host side of hciN is down (rfkill, `hciconfig down`, or still
        // initialising after a restart). `hci_recv_frame()` refuses frames in that state; dropping
        // them is correct, exiting would turn every stray event into a restart loop.
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENXIO) | Some(libc::ENODEV)) => {
            debug!(
                pkt_type = format_args!("0x{:02x}", pkt_type),
                "Kernel hciN is down (ENXIO/ENODEV); dropping controller packet"
            );
            Ok(())
        }
        Err(e) => Err(e).context("Failed writing packet to /dev/vhci"),
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
        // Prevent ptrace attachment and core dumps from exposing HCI traffic/keys
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
    }

    let args = Args::parse();

    let default_level = match args.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let allowlist = load_allowlist(&args)?;
    let fw_cfg = FirewallConfig {
        allowlist: allowlist.clone(),
        allowlist_only: args.allowlist_only,
        block_a2mp: !args.no_block_a2mp,
        block_connectionless: !args.no_block_connectionless,
        pairing_window: Duration::from_secs(args.pairing_window_secs),
    };

    info!(
        vid = format_args!("0x{:04x}", args.vid),
        pid = format_args!("0x{:04x}", args.pid),
        usb_port = ?args.usb_port,
        firmware_dir = %args.firmware_dir.display(),
        block_a2mp = fw_cfg.block_a2mp,
        block_connectionless = fw_cfg.block_connectionless,
        allowlist_count = allowlist.len(),
        allowlist_enforced = fw_cfg.allowlist_only || !allowlist.is_empty(),
        "Starting nexum-bt"
    );

    let (transport, mut rx, fw_ver) = open_and_initialize(&args).await?;
    let fw_str = format!(
        "{}.{}-{}.{}",
        fw_ver.fw_revision >> 4,
        fw_ver.fw_revision & 0x0f,
        fw_ver.fw_build_num,
        fw_ver.fw_build_ww
    );
    info!(port = transport.port_id(), firmware = %fw_str, "Bound Intel AX201 USB device");

    if args.dry_run_init {
        info!("--dry-run-init complete; exiting cleanly");
        return Ok(());
    }

    let (bus_num, dev_addr) = transport.usb_location();
    let (sco_transport, mut sco_rx) = match ScoIsoTransport::open(bus_num, dev_addr) {
        Ok((sco, srx)) => {
            info!(
                "Initialized USB Isochronous Interface 1 (EP 0x03/0x83) — HFP/HSP SCO voice enabled"
            );
            (Some(Arc::new(sco)), Some(srx))
        }
        Err(e) => {
            warn!("Could not initialize USB SCO Isochronous Interface 1 (HFP voice disabled): {e}");
            (None, None)
        }
    };

    let vhci = VhciDevice::open_primary(&args.vhci_path).await?;
    let hci_id = vhci.hci_id();
    info!(
        "Created Linux Virtual HCI controller hci{} via {} — BlueZ & PipeWire can now use it",
        hci_id,
        args.vhci_path.display()
    );

    let usb_port_str = transport.port_id().to_string();
    let transport = Arc::new(transport);
    let sco_tracker = Arc::new(Mutex::new(ScoLinkTracker::new()));
    let firewall = Arc::new(Mutex::new(HciFirewall::new(fw_cfg)));

    #[cfg(unix)]
    let control_task = if let Some(sock_path) = &args.control_socket {
        let ctx = Arc::new(ControlContext {
            hci_id,
            usb_port: usb_port_str,
            firmware: fw_str,
            sco_enabled: sco_transport.is_some(),
            sco_tracker: Arc::clone(&sco_tracker),
            firewall: Arc::clone(&firewall),
            allow_file: args.allow_file.clone(),
        });
        Some(control::spawn_control_server(
            sock_path.clone(),
            args.control_uid,
            ctx,
        )?)
    } else {
        None
    };

    // Hardware USB/SCO/VHCI FDs, firmware, and control.sock are now open:
    // lock down filesystem via Landlock LSM and install strict x86_64 Seccomp-BPF allowlist!
    {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> = Vec::new();
        if let Some(p) = args.control_socket.as_deref().and_then(|p| p.parent()) {
            ll_paths.push((p, LandlockAccess::ReadWrite));
        }
        if let Some(p) = args.allow_file.as_deref().and_then(|p| p.parent()) {
            ll_paths.push((p, LandlockAccess::ReadWrite));
        }
        let ll_abi = apply_landlock(&ll_paths)?;
        apply_seccomp(SeccompProfile::BtVhci)?;
        info!(
            landlock_abi = ll_abi,
            seccomp = true,
            "nexum-bt confined with in-process Landlock + Seccomp-BPF"
        );
    }

    #[cfg(unix)]
    let usr1_task = {
        let fw_sig = Arc::clone(&firewall);
        tokio::spawn(async move {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut sigusr1) = signal(SignalKind::user_defined1()) {
                while sigusr1.recv().await.is_some() {
                    fw_sig.lock().await.open_pairing_window();
                }
            }
        })
    };

    // Full-duplex Task 1: Linux Bluetooth stack (/dev/vhci) -> AX201 USB OUT
    let tx_vhci = vhci.clone();
    let tx_usb = Arc::clone(&transport);
    let tx_sco = sco_transport.clone();
    let tx_tracker = Arc::clone(&sco_tracker);
    let tx_fw = Arc::clone(&firewall);
    let mut tx_task = tokio::spawn(async move {
        let mut iso_warned = false;
        loop {
            let pkt = tx_vhci
                .read_packet()
                .await
                .context("Failed reading from /dev/vhci")?;
            if pkt.is_empty() {
                continue;
            }
            let pkt_type = pkt[0];
            let payload = &pkt[1..];
            match pkt_type {
                HCI_COMMAND_PKT => {
                    trace!(len = payload.len(), "VHCI -> USB HCI Command");
                    tx_fw.lock().await.on_host_command(payload);
                    if let Some(new_alt) = tx_tracker.lock().await.on_hci_command(payload)
                        && let Some(sco) = &tx_sco
                    {
                        info!(
                            alt = new_alt.alt,
                            mtu = new_alt.mtu,
                            "Updating USB SCO Interface 1 alt setting (from HCI command)"
                        );
                        sco.set_alt(new_alt).await?;
                    }
                    tx_usb.send_hci_command(payload).await?;
                }
                HCI_ACLDATA_PKT => {
                    trace!(len = payload.len(), "VHCI -> USB ACL Data");
                    tx_usb.send_bulk_out(payload).await?;
                }
                HCI_SCODATA_PKT => {
                    trace!(len = payload.len(), "VHCI -> USB SCO Data");
                    if let Some(sco) = &tx_sco {
                        sco.send_sco(payload.to_vec()).await?;
                    }
                }
                HCI_ISODATA_PKT => {
                    if !iso_warned {
                        warn!("ISO (LE Audio) packet received; LE ISO is not yet implemented");
                        iso_warned = true;
                    }
                }
                HCI_VENDOR_PKT => {
                    debug!(payload = ?payload, "VHCI vendor notification");
                }
                other => {
                    warn!(
                        "Ignoring unknown H:4 packet type 0x{:02x} from /dev/vhci",
                        other
                    );
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });

    // Full-duplex Task 2: AX201 USB IN (Events + ACL + SCO) -> Firewall -> Linux Bluetooth stack (/dev/vhci)
    let rx_vhci = vhci.clone();
    let rx_usb = Arc::clone(&transport);
    let rx_sco_ctrl = sco_transport.clone();
    let rx_tracker = Arc::clone(&sco_tracker);
    let rx_fw = Arc::clone(&firewall);
    let mut rx_task = tokio::spawn(async move {
        let mut revoke_tick = tokio::time::interval(Duration::from_secs(1));
        revoke_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                biased;
                maybe_evt = rx.events.recv() => {
                    let Some(evt) = maybe_evt else {
                        bail!("USB Interrupt IN reader exited unexpectedly");
                    };
                    trace!(
                        len = evt.len(),
                        evt_code = format_args!("0x{:02x}", evt.first().copied().unwrap_or(0)),
                        "USB -> VHCI HCI Event"
                    );
                    match rx_fw.lock().await.filter_event(&evt) {
                        Verdict::Allow => {}
                        Verdict::Drop { reason, reply_cmd } => {
                            debug!(reason, "Dropped HCI Event before /dev/vhci");
                            if let Some(cmd) = reply_cmd
                                && let Err(e) = rx_usb.send_hci_command(&cmd).await
                            {
                                warn!("Failed sending firewall reply command to controller: {e}");
                                rx_fw.lock().await.cancel_fw_reply(&cmd);
                            }
                            continue;
                        }
                    }
                    if let Some(new_alt) = rx_tracker.lock().await.on_hci_event(&evt)
                        && let Some(sco) = &rx_sco_ctrl
                    {
                        info!(
                            alt = new_alt.alt,
                            mtu = new_alt.mtu,
                            "Updating USB SCO Interface 1 alt setting (SCO link state changed)"
                        );
                        sco.set_alt(new_alt).await?;
                    }
                    write_vhci_checked(&rx_vhci, HCI_EVENT_PKT, &evt).await?;
                }
                _ = revoke_tick.tick() => {
                    // Disconnect links the policy no longer permits (pairing window closed,
                    // allowlist entry removed, policy tightened) even if they are idle.
                    let cmds = rx_fw.lock().await.revoke_stale_links();
                    for cmd in cmds {
                        if let Err(e) = rx_usb.send_hci_command(&cmd).await {
                            warn!("Failed sending firewall revocation disconnect: {e}");
                            rx_fw.lock().await.cancel_fw_reply(&cmd);
                        }
                    }
                }
                maybe_acl = rx.acl.recv() => {
                    let Some(acl) = maybe_acl else {
                        bail!("USB Bulk IN reader exited unexpectedly");
                    };
                    // Drain any queued HCI events first so Disconnection_Complete / Connection_Complete
                    // always update firewall handle state before ACL frames are evaluated!
                    while let Ok(evt) = rx.events.try_recv() {
                        match rx_fw.lock().await.filter_event(&evt) {
                            Verdict::Allow => {
                                if let Some(new_alt) = rx_tracker.lock().await.on_hci_event(&evt)
                                    && let Some(sco) = &rx_sco_ctrl
                                {
                                    sco.set_alt(new_alt).await?;
                                }
                                write_vhci_checked(&rx_vhci, HCI_EVENT_PKT, &evt).await?;
                            }
                            Verdict::Drop { reason, reply_cmd } => {
                                debug!(reason, "Dropped HCI Event before /dev/vhci");
                                if let Some(cmd) = reply_cmd
                                    && let Err(e) = rx_usb.send_hci_command(&cmd).await
                                {
                                    warn!("Failed sending firewall reply command to controller: {e}");
                                    rx_fw.lock().await.cancel_fw_reply(&cmd);
                                }
                            }
                        }
                    }
                    trace!(len = acl.len(), "USB -> VHCI ACL Data");
                    let frames = match rx_fw.lock().await.filter_acl(&acl) {
                        AclVerdict::Forward(frames) => frames,
                        AclVerdict::Drop { reason } => {
                            debug!(reason, "Dropped HCI ACL packet before /dev/vhci");
                            continue;
                        }
                    };
                    for frame in frames {
                        write_vhci_checked(&rx_vhci, HCI_ACLDATA_PKT, &frame).await?;
                    }
                }
                maybe_sco = recv_opt(&mut sco_rx) => {
                    let Some(sco_frame) = maybe_sco else {
                        warn!("USB SCO ISO IN reader exited");
                        sco_rx = None;
                        continue;
                    };
                    trace!(len = sco_frame.len(), "USB -> VHCI SCO Data");
                    if let Verdict::Drop { reason, .. } = rx_fw.lock().await.filter_sco(&sco_frame) {
                        debug!(reason, "Dropped HCI SCO frame before /dev/vhci");
                        continue;
                    }
                    write_vhci_checked(&rx_vhci, HCI_SCODATA_PKT, &sco_frame).await?;
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    });

    let outcome: Result<()> = tokio::select! {
        _ = shutdown_signal() => {
            let stats = &firewall.lock().await.stats;
            info!(
                hci = hci_id,
                dropped_malformed = stats.dropped_malformed,
                dropped_a2mp = stats.dropped_a2mp,
                dropped_connectionless = stats.dropped_connectionless,
                dropped_unallowlisted = stats.dropped_unallowlisted,
                dropped_adv_anomaly = stats.dropped_adv_anomaly,
                swallowed_fw_cmd_events = stats.swallowed_fw_cmd_events,
                "Received shutdown signal; closing controller and releasing USB device"
            );
            Ok(())
        }
        res = &mut tx_task => res.context("TX task panicked")?,
        res = &mut rx_task => res.context("RX task panicked")?,
    };

    tx_task.abort();
    rx_task.abort();
    #[cfg(unix)]
    {
        usr1_task.abort();
        if let Some(t) = control_task {
            t.abort();
        }
        if let Some(sock_path) = &args.control_socket {
            let _ = std::fs::remove_file(sock_path);
        }
    }
    if let Some(sco) = &sco_transport {
        sco.shutdown().await;
    }
    outcome
}

async fn recv_opt(rx: &mut Option<tokio::sync::mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match rx {
        Some(ch) => ch.recv().await,
        None => std::future::pending().await,
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = sigterm.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn open_and_initialize(
    args: &Args,
) -> Result<(UsbBtTransport, usb::UsbRxChannels, intel::IntelVersion)> {
    let port = args.usb_port.as_deref();
    let (transport, mut rx) = UsbBtTransport::open(args.vid, args.pid, port).await?;

    match initialize_intel_bt(&transport, &mut rx.events, &args.firmware_dir, args.force_reload)
        .await?
    {
        InitOutcome::Ready(ver) => Ok((transport, rx, ver)),
        InitOutcome::NeedsReenumerate => {
            drop(rx);
            drop(transport);
            info!("Waiting for Intel AX201 USB re-enumeration in bootloader mode...");
            tokio::time::sleep(Duration::from_millis(600)).await;

            let mut last_err = None;
            for attempt in 1..=20 {
                match UsbBtTransport::open(args.vid, args.pid, port).await {
                    Ok((transport, mut rx)) => {
                        info!(
                            "Re-opened {:04x}:{:04x} on attempt {}",
                            args.vid, args.pid, attempt
                        );
                        match initialize_intel_bt(
                            &transport,
                            &mut rx.events,
                            &args.firmware_dir,
                            false,
                        )
                        .await?
                        {
                            InitOutcome::Ready(ver) => return Ok((transport, rx, ver)),
                            InitOutcome::NeedsReenumerate => {
                                bail!("Unexpected second re-enumeration request");
                            }
                        }
                    }
                    Err(e) => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow::anyhow!("Device did not re-enumerate")))
        }
    }
}
