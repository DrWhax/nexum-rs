use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use nexum_ble::ble_host::{
    BleHostConfig, build_initial_status, import_bluez_bond_text, load_or_create_bond_store,
    merge_imported_bond, read_existing_bond_store, run_ble_hid_host, save_bond_store,
    write_status_file,
};
use nexum_ble::usb_hci::UsbHciTransport;
use nexum_bt::firewall::BdAddr;
use nexum_bt::intel::{InitOutcome, initialize_intel_bt};
use nexum_bt::usb::{DEFAULT_PID, DEFAULT_VID, UsbBtTransport};
use nexum_sandbox::{LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};
use zeroize::Zeroize;

#[derive(Parser, Debug)]
#[command(
    name = "nexum-ble",
    about = "Hardened 100% pure-Rust kernel-free BLE HID-over-GATT host (trouble-host + /dev/uhid) for Intel AX201 — zero bluetooth.ko"
)]
struct Args {
    /// Target BLE HID peripheral MAC address (optional if stored in `--bond-file`)
    #[arg(long, value_parser = BdAddr::parse)]
    target: Option<BdAddr>,

    /// Target BLE address type: `random` or `public` (optional if stored in `--bond-file`)
    #[arg(long)]
    addr_type: Option<String>,

    /// Human-readable name registered with Linux `/dev/uhid`
    #[arg(long)]
    device_name: Option<String>,

    /// Path to 0600 JSON file for persisting BLE SMP bond keys (LTK/IRK) & pinned HID Report Map hash
    #[arg(long, default_value = "/var/lib/nexum-ble/bonds.json")]
    bond_file: PathBuf,

    /// Import an existing BlueZ LE Secure Connections bond file (`/var/lib/bluetooth/<ADAPTER>/<PEER>/info`) and exit
    #[arg(long)]
    import_bluez: Option<PathBuf>,

    /// Optional path to write non-secret JSON telemetry for `nexum-tray` (keeps RestrictAddressFamilies=none)
    #[arg(long)]
    status_file: Option<PathBuf>,

    /// Explicitly authorize creating a new BLE SMP bond (and pinning a new HID Report Map hash)
    #[arg(long)]
    pair: bool,

    /// Allow HID Report Maps declaring Keyboard/Keypad/System Control usages (blocked by default)
    #[arg(long)]
    allow_keyboard: bool,

    /// USB Vendor ID (default 0x8087 = Intel)
    #[arg(long, default_value_t = DEFAULT_VID, value_parser = parse_u16)]
    vid: u16,

    /// USB Product ID (default 0x0026 = AX201 Bluetooth)
    #[arg(long, default_value_t = DEFAULT_PID, value_parser = parse_u16)]
    pid: u16,

    /// Optional USB topology port pin (e.g. `3-10` on Tiger Lake PCH)
    #[arg(long)]
    usb_port: Option<String>,

    /// Firmware directory containing `intel/ibt-*.sfi(.zst)` and `.ddc(.zst)`
    #[arg(long, default_value = "/lib/firmware")]
    firmware_dir: PathBuf,

    /// Path to Linux `/dev/uhid`
    #[arg(long, default_value = "/dev/uhid")]
    uhid_path: PathBuf,

    /// Hard-reset AX201 to bootloader and reload `.sfi` + `.ddc` before starting BLE
    #[arg(long)]
    force_reload: bool,

    /// Enable verbose logging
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

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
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

    if let Some(bluez_path) = &args.import_bluez {
        let mut ini = std::fs::read_to_string(bluez_path)
            .with_context(|| format!("Failed reading BlueZ info file {}", bluez_path.display()))?;
        let inferred_mac = args.target.or_else(|| {
            bluez_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .and_then(|s| BdAddr::parse(s).ok())
        });
        let imported_res = import_bluez_bond_text(&ini, inferred_mac);
        ini.zeroize();
        let imported = imported_res?;
        let existing = match read_existing_bond_store(&args.bond_file) {
            Ok(s) => Some(s),
            Err(e) => {
                let is_not_found = e
                    .chain()
                    .any(|cause| {
                        cause
                            .downcast_ref::<std::io::Error>()
                            .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                    });
                if is_not_found {
                    None
                } else {
                    return Err(e).with_context(|| {
                        format!(
                            "Refusing to overwrite existing unreadable BLE bond store {}",
                            args.bond_file.display()
                        )
                    });
                }
            }
        };
        let store = merge_imported_bond(existing, imported, args.allow_keyboard)?;
        save_bond_store(&args.bond_file, &store)?;
        info!(
            devices = store.devices.len(),
            allow_keyboard = args.allow_keyboard,
            bond_file = %args.bond_file.display(),
            "Successfully imported BlueZ LE Secure Connections bond into Travel Mode store!"
        );
        return Ok(());
    }

    let bond_store = load_or_create_bond_store(
        &args.bond_file,
        args.pair,
        args.target,
        args.addr_type.as_deref(),
        args.device_name.as_deref(),
        args.allow_keyboard,
    )?;

    let mut cfg = BleHostConfig {
        bond_file: args.bond_file.clone(),
        uhid_path: args.uhid_path.clone(),
        status_file: args.status_file.clone(),
        usb_port: args.usb_port.clone().unwrap_or_else(|| "auto".into()),
        pair: args.pair,
        pair_target: args.target,
        allow_keyboard: args.allow_keyboard,
    };

    let mut init_status = build_initial_status(&bond_store, &cfg)?;
    init_status.state = "initializing".into();
    write_status_file(cfg.status_file.as_deref(), &init_status);

    let (usb, mut rx) = open_and_initialize(&args).await?;
    cfg.usb_port = usb.port_id().to_string();
    info!(port = usb.port_id(), "Bound Intel AX201 USB device");

    {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> =
            vec![(&args.uhid_path, LandlockAccess::ReadWrite)];
        if let Some(p) = args.status_file.as_deref().and_then(|p| p.parent()) {
            ll_paths.push((p, LandlockAccess::ReadWrite));
        }
        if let Some(p) = args.bond_file.parent()
            && !p.as_os_str().is_empty()
        {
            ll_paths.push((p, LandlockAccess::ReadWrite));
        }
        let ll_abi = apply_landlock(&ll_paths)?;
        apply_seccomp(SeccompProfile::BleHost)?;
        info!(
            landlock_abi = ll_abi,
            seccomp = true,
            "nexum-ble confined with in-process Landlock + zero-socket Seccomp-BPF"
        );
    }

    while rx.acl.try_recv().is_ok() {}
    let transport = UsbHciTransport::new(usb, rx);

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    });

    let local = tokio::task::LocalSet::new();
    let res = local
        .run_until(async move {
            let jh = tokio::task::spawn_local(run_ble_hid_host(
                transport,
                bond_store,
                cfg,
                None,
                shutdown_rx,
            ));
            match jh.await {
                Ok(r) => r,
                Err(e) => Err(anyhow!("BLE HID task panicked/cancelled: {e}")),
            }
        })
        .await;
    if let Err(e) = res {
        warn!("BLE HID host exited with error: {e}");
    }
    Ok(())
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
) -> Result<(UsbBtTransport, nexum_bt::usb::UsbRxChannels)> {
    let port = args.usb_port.as_deref();
    let (transport, mut rx) = UsbBtTransport::open(args.vid, args.pid, port).await?;

    match initialize_intel_bt(&transport, &mut rx.events, &args.firmware_dir, args.force_reload)
        .await?
    {
        InitOutcome::Ready(_) => Ok((transport, rx)),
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
                            InitOutcome::Ready(_) => return Ok((transport, rx)),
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
            Err(last_err.unwrap_or_else(|| anyhow!("Device did not re-enumerate")))
        }
    }
}
