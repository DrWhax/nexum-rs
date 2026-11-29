mod hid_guard;
mod uhid;
mod usb_hci;

use anyhow::{Context, Result, anyhow, bail};
use bt_hci::controller::ExternalController;
use nexum_bt::firewall::BdAddr;
use nexum_bt::intel::{InitOutcome, initialize_intel_bt};
use nexum_bt::usb::{DEFAULT_PID, DEFAULT_VID, UsbBtTransport};
use clap::Parser;
use embassy_futures::join::join;
use hid_guard::{report_map_sha256, validate_report_map};
use nexum_sandbox::{LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tracing::{debug, info, trace, warn};
use trouble_host::prelude::*;
use uhid::{UhidConfig, UhidDevice};
use usb_hci::UsbHciTransport;
use zeroize::Zeroize;

const CONNECTIONS_MAX: usize = 1;
const L2CAP_CHANNELS_MAX: usize = 3; // Signal + ATT + SMP

const UUID_HID_SERVICE: u16 = 0x1812;
const UUID_DIS_SERVICE: u16 = 0x180A;
const UUID_HID_REPORT_MAP: u16 = 0x2A4B;
const UUID_HID_CONTROL_POINT: u16 = 0x2A4C;
const UUID_HID_REPORT: u16 = 0x2A4D;
const UUID_HID_PROTOCOL_MODE: u16 = 0x2A4E;
const UUID_PNP_ID: u16 = 0x2A50;
const UUID_REPORT_REF: u16 = 0x2908;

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

    /// Human-readable name registered with Linux /dev/uhid
    #[arg(long)]
    device_name: Option<String>,

    /// Path to 0600 JSON file for persisting BLE SMP bond keys (LTK/IRK) & pinned HID Report Map hash
    #[arg(long, default_value = "nexum-ble-bonds.json")]
    bond_file: PathBuf,

    /// Import an existing BlueZ LE Secure Connections bond file (e.g. `/var/lib/bluetooth/<ADAPTER>/<PEER>/info`)
    /// into `--bond-file` using the adapter's hardware Public address so Travel Mode works without re-pairing, then exit.
    #[arg(long)]
    import_bluez: Option<PathBuf>,

    /// Optional path to write non-secret JSON telemetry for `nexum-tray` (keeps RestrictAddressFamilies=none)
    #[arg(long)]
    status_file: Option<PathBuf>,

    /// Explicitly authorize creating a new BLE SMP bond (and pinning a new HID Report Map hash).
    /// Without `--pair`, refuses to bond with unknown/unbonded peripherals!
    #[arg(long)]
    pair: bool,

    /// Allow HID Report Maps declaring Keyboard/Keypad/System Control usages.
    /// By default (`--mouse-only`), keyboard descriptors are BLOCKED to prevent BadUSB-over-BLE.
    #[arg(long)]
    allow_keyboard: bool,

    /// USB Vendor ID (default 0x8087 = Intel)
    #[arg(long, default_value_t = DEFAULT_VID, value_parser = parse_u16)]
    vid: u16,

    /// USB Product ID (default 0x0026 = AX201 Bluetooth)
    #[arg(long, default_value_t = DEFAULT_PID, value_parser = parse_u16)]
    pid: u16,

    /// Optional USB topology port pin (e.g. `3-10` on Tiger Lake PCH) to reject spoofed external dongles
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

#[derive(Serialize, Deserialize)]
struct BondStore {
    /// When true, use the controller's native hardware Public BD_ADDR (for BlueZ-shared bonds).
    /// When false, configure `local_random_addr` via `set_random_address`.
    #[serde(default)]
    use_public_local_addr: bool,
    local_random_addr: [u8; 6],
    /// Bonded peripheral BD_ADDR (`"AA:BB:CC:DD:EE:FF"`).
    #[serde(default)]
    target_addr: Option<String>,
    /// `"random"` or `"public"`.
    #[serde(default)]
    target_addr_type: Option<String>,
    /// Human-readable name of the bonded HID peripheral.
    #[serde(default)]
    device_name: Option<String>,
    bonds: Vec<BondInformation>,
    /// TOFU-pinned SHA-256 hex digest of the peripheral's HID Report Map (`0x2A4B`).
    #[serde(default)]
    report_map_sha256: Option<String>,
}

/// Non-secret status telemetry written atomically for `nexum-tray`.
#[derive(Serialize, Deserialize, Debug, Clone)]
struct BleUhidStatus {
    state: String,
    target_addr: String,
    device_name: String,
    usb_port: String,
    mouse_only: bool,
    report_map_sha256: Option<String>,
    connected: bool,
    reports_forwarded: u64,
}

fn write_status_file(path: Option<&Path>, status: &BleUhidStatus) {
    let Some(path) = path else {
        return;
    };
    let Ok(json) = serde_json::to_string(status) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = opts.open(&tmp)
        && f.write_all(json.as_bytes()).is_ok()
    {
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644));
        }
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Sanitize an untrusted peripheral name (from BlueZ INI, bond store, or CLI) by stripping
/// ASCII/Unicode control characters and Unicode BiDi override/isolate controls, and capping
/// length at 64 chars so `/dev/uhid` and `status.json` never receive terminal/UI spoofing payloads.
fn sanitize_device_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
                )
        })
        .take(64)
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        "BLE HID Device".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_hex_16(s: &str) -> Result<[u8; 16]> {
    let s = s.trim();
    if s.len() != 32 {
        bail!("Expected 32 hex chars for 128-bit key, got {}", s.len());
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .with_context(|| format!("Invalid hex byte at offset {i}"))?;
    }
    Ok(out)
}

/// Parse a BlueZ `/var/lib/bluetooth/<ADAPTER>/<PEER>/info` file into a `BondStore`
/// compatible with `trouble-host` (LE Secure Connections, `EDiv=0`, `Rand=0`, `EncSize=16`).
fn import_bluez_bond_text(
    ini: &str,
    peer_mac_hint: Option<BdAddr>,
) -> Result<BondStore> {
    let peer = peer_mac_hint.ok_or_else(|| {
        anyhow!("Could not infer peer BD_ADDR from BlueZ path — pass --target AA:BB:CC:DD:EE:FF")
    })?;

    let mut section = String::new();
    let mut name: Option<String> = None;
    let mut addr_type = "random".to_string();
    let mut ltk_hex: Option<String> = None;
    let mut ltk_ediv: u16 = 0;
    let mut ltk_rand: u64 = 0;
    let mut ltk_enc_size: u8 = 16;
    let mut ltk_auth: u8 = 0;
    let mut irk_hex: Option<String> = None;

    for raw in ini.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(sec) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = sec.trim().to_string();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let k = k.trim();
        let v = v.trim();
        match section.as_str() {
            "General" => match k {
                "Name" => name = Some(v.to_string()),
                "AddressType" => {
                    addr_type = if v.eq_ignore_ascii_case("public") {
                        "public".to_string()
                    } else {
                        "random".to_string()
                    };
                }
                _ => {}
            },
            "PeripheralLongTermKey" | "LongTermKey" | "SlaveLongTermKey" => {
                // Prefer PeripheralLongTermKey / LongTermKey over legacy alias if already parsed
                if section == "SlaveLongTermKey" && ltk_hex.is_some() {
                    continue;
                }
                match k {
                    "Key" => ltk_hex = Some(v.to_string()),
                    "EDiv" => ltk_ediv = v.parse().unwrap_or(0),
                    "Rand" => ltk_rand = v.parse().unwrap_or(0),
                    "EncSize" => ltk_enc_size = v.parse().unwrap_or(16),
                    "Authenticated" => ltk_auth = v.parse().unwrap_or(0),
                    _ => {}
                }
            }
            "IdentityResolvingKey" => {
                if k == "Key" {
                    irk_hex = Some(v.to_string());
                }
            }
            _ => {}
        }
    }

    let mut ltk_str = ltk_hex.ok_or_else(|| {
        anyhow!("No [PeripheralLongTermKey] or [LongTermKey] found in BlueZ info file")
    })?;
    if ltk_ediv != 0 || ltk_rand != 0 {
        ltk_str.zeroize();
        if let Some(ref mut h) = irk_hex {
            h.zeroize();
        }
        bail!(
            "BlueZ bond uses BLE Legacy Pairing (EDiv={ltk_ediv}, Rand={ltk_rand}); \
             nexum-ble enforces LE Secure Connections (EDiv=0, Rand=0). \
             Pair directly with --pair instead."
        );
    }
    if ltk_enc_size < 16 {
        ltk_str.zeroize();
        if let Some(ref mut h) = irk_hex {
            h.zeroize();
        }
        bail!(
            "Refusing to import weak LTK with EncSize={ltk_enc_size} (< 16 bytes)"
        );
    }

    let mut ltk_bytes = parse_hex_16(&ltk_str)?;
    ltk_str.zeroize();
    let ltk = LongTermKey::from_le_bytes(ltk_bytes);
    ltk_bytes.zeroize();
    let irk = match irk_hex {
        Some(mut h) => {
            let mut irk_bytes = parse_hex_16(&h)?;
            h.zeroize();
            let parsed = IdentityResolvingKey::from_le_bytes(irk_bytes);
            irk_bytes.zeroize();
            parsed
        }
        None => None,
    };

    let peer_address = if addr_type == "public" {
        Address::new(AddrKind::PUBLIC, bt_hci::param::BdAddr::new(peer.0))
    } else {
        Address::random(peer.0)
    };
    let security_level = if ltk_auth >= 3 {
        SecurityLevel::EncryptedAuthenticated
    } else {
        SecurityLevel::Encrypted
    };

    let bond = BondInformation {
        ltk,
        identity: Identity {
            addr: peer_address,
            irk,
        },
        is_bonded: true,
        security_level,
    };

    let display_name = name
        .map(|n| format!("{} (Rust BLE)", sanitize_device_name(&n)))
        .unwrap_or_else(|| "BLE HID Mouse (Rust BLE)".to_string());

    Ok(BondStore {
        use_public_local_addr: true,
        local_random_addr: [0u8; 6],
        target_addr: Some(peer.to_string()),
        target_addr_type: Some(addr_type),
        device_name: Some(display_name),
        bonds: vec![bond],
        report_map_sha256: None,
    })
}

fn load_or_create_bond_store(
    path: &Path,
    allow_new_pair: bool,
    cli_target: Option<BdAddr>,
    cli_addr_type: Option<&str>,
    cli_name: Option<&str>,
) -> Result<BondStore> {
    if !allow_new_pair {
        if !path.exists() {
            bail!(
                "Bond store {} does not exist and --pair was not passed. \
                 Refusing to auto-bond with an unauthenticated peripheral! \
                 Import an existing BlueZ bond (`--import-bluez`) or run once with `--pair`.",
                path.display()
            );
        }
        let mut txt = std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading bond store {}", path.display()))?;
        let store_res: Result<BondStore> = serde_json::from_str(&txt)
            .with_context(|| format!("Failed parsing bond store {}", path.display()));
        txt.zeroize();
        let store = store_res?;
        if store.bonds.is_empty() {
            bail!(
                "Bond store {} contains no bonds; import a BlueZ bond or run once with `--pair`.",
                path.display()
            );
        }
        info!(
            path = %path.display(),
            bonds = store.bonds.len(),
            use_public_local_addr = store.use_public_local_addr,
            pinned_report_map = store.report_map_sha256.is_some(),
            "Loaded BLE bond store"
        );
        return Ok(store);
    }

    let target = cli_target.ok_or_else(|| {
        anyhow!("--pair requires --target AA:BB:CC:DD:EE:FF")
    })?;
    // `--pair` mode: generate a fresh persistent static random address (top 2 bits = 11)
    let mut addr = [0u8; 6];
    rand::RngCore::fill_bytes(&mut OsRng, &mut addr);
    addr[5] |= 0xc0;
    info!("--pair enabled: creating fresh BLE bond state (will persist with 0600 permissions)");
    Ok(BondStore {
        use_public_local_addr: false,
        local_random_addr: addr,
        target_addr: Some(target.to_string()),
        target_addr_type: Some(cli_addr_type.unwrap_or("random").to_string()),
        device_name: Some(
            cli_name
                .unwrap_or("ERGO M575 (Rust BLE)")
                .to_string(),
        ),
        bonds: Vec::new(),
        report_map_sha256: None,
    })
}

/// Atomically persist `BondStore` (containing BLE LTK/IRK) with strict `0600` permissions
/// and `O_NOFOLLOW` to prevent symlink attacks or world-readable key leaks.
fn save_bond_store(path: &Path, store: &BondStore) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }

    let mut json = serde_json::to_string_pretty(store)?;
    let tmp_path = path.with_extension(format!("tmp.{}", std::process::id()));

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    let write_res = (|| -> Result<()> {
        let mut file = opts
            .open(&tmp_path)
            .with_context(|| format!("Failed creating temp bond file {}", tmp_path.display()))?;
        file.write_all(json.as_bytes())
            .context("Failed writing bond store")?;
        file.sync_all().context("Failed fsyncing bond store")?;
        Ok(())
    })();
    json.zeroize();
    write_res?;

    std::fs::rename(&tmp_path, path).with_context(|| {
        format!(
            "Failed atomically replacing bond store {}",
            path.display()
        )
    })?;
    info!(
        path = %path.display(),
        bonds = store.bonds.len(),
        "Atomically saved 0600 BLE bond store"
    );
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    #[cfg(target_os = "linux")]
    unsafe {
        // Prevent ptrace attachment and core dumps from exposing BLE LTK/IRK material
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

    // One-shot BlueZ bond importer (no USB hardware touched!)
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
        let store_res = import_bluez_bond_text(&ini, inferred_mac);
        ini.zeroize();
        let store = store_res?;
        save_bond_store(&args.bond_file, &store)?;
        info!(
            target = ?store.target_addr,
            device = ?store.device_name,
            bond_file = %args.bond_file.display(),
            "Successfully imported BlueZ LE Secure Connections bond for Travel Mode!"
        );
        return Ok(());
    }

    // Validate bond store policy up front before touching USB
    let mut bond_store = load_or_create_bond_store(
        &args.bond_file,
        args.pair,
        args.target,
        args.addr_type.as_deref(),
        args.device_name.as_deref(),
    )?;

    let target = match args.target {
        Some(t) => t,
        None => match &bond_store.target_addr {
            Some(s) => BdAddr::parse(s).map_err(|e| anyhow!("{e}"))?,
            None => bail!("No --target specified and bond store has no target_addr"),
        },
    };
    let addr_type = args
        .addr_type
        .clone()
        .or_else(|| bond_store.target_addr_type.clone())
        .unwrap_or_else(|| "random".to_string());
    let device_name = sanitize_device_name(
        &args
            .device_name
            .clone()
            .or_else(|| bond_store.device_name.clone())
            .unwrap_or_else(|| "ERGO M575 (Rust BLE)".to_string()),
    );

    let mut status = BleUhidStatus {
        state: "initializing".into(),
        target_addr: target.to_string(),
        device_name: device_name.clone(),
        usb_port: args.usb_port.clone().unwrap_or_else(|| "auto".into()),
        mouse_only: !args.allow_keyboard,
        report_map_sha256: bond_store.report_map_sha256.clone(),
        connected: false,
        reports_forwarded: 0,
    };
    write_status_file(args.status_file.as_deref(), &status);

    info!(
        target = %target,
        addr_type = %addr_type,
        device_name = %device_name,
        usb_port = ?args.usb_port,
        use_public_local_addr = bond_store.use_public_local_addr,
        mouse_only = !args.allow_keyboard,
        pair_mode = args.pair,
        bond_file = %args.bond_file.display(),
        "Starting hardened nexum-ble (100% pure-Rust BLE host, ZERO bluetooth.ko)"
    );

    let (usb, mut rx) = open_and_initialize(&args).await?;
    status.usb_port = usb.port_id().to_string();
    status.state = "scanning".into();
    write_status_file(args.status_file.as_deref(), &status);
    info!(port = usb.port_id(), "Bound Intel AX201 USB device");

    // USB device and firmware are loaded: confine filesystem via Landlock (status dir, bond dir,
    // /dev/uhid only) and install zero-socket BleHost Seccomp-BPF allowlist!
    {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> =
            vec![(Path::new("/dev/uhid"), LandlockAccess::ReadWrite)];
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

    // Drain any stale ACL frames buffered before controller takeover
    while rx.acl.try_recv().is_ok() {}

    let transport = UsbHciTransport::new(usb, rx);
    let controller: ExternalController<UsbHciTransport, 20> = ExternalController::new(transport);

    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let builder = trouble_host::new(controller, &mut resources);
    let stack = if bond_store.use_public_local_addr {
        info!("Using controller hardware Public BD_ADDR (shared BlueZ bond mode)");
        builder.build()
    } else {
        let local_addr = Address::random(bond_store.local_random_addr);
        info!("Local BLE static random address: {:?}", local_addr);
        builder.set_random_address(local_addr).build()
    };

    for bond in &bond_store.bonds {
        if let Err(e) = stack.add_bond_information(bond.clone()) {
            warn!("Could not load stored bond into stack: {e:?}");
        }
    }

    let mut runner = stack.runner();
    let mut central = stack.central();

    let target_addr = match addr_type.as_str() {
        "public" => Address::new(AddrKind::PUBLIC, bt_hci::param::BdAddr::new(target.0)),
        "random" => Address::random(target.0),
        other => bail!("Invalid --addr-type '{other}': expected 'random' or 'public'"),
    };

    let mut shutdown = std::pin::pin!(shutdown_signal());

    tokio::select! {
        _ = &mut shutdown => {
            info!("Shutdown signal received; exiting nexum-ble");
        }
        _ = join(
            async {
                if let Err(e) = runner.run().await {
                    warn!("trouble-host runner exited: {e:?}");
                }
            },
            run_hid_central_loop(
                &stack,
                &mut central,
                target,
                target_addr,
                &device_name,
                &args,
                &mut bond_store,
                &mut status,
            ),
        ) => {}
    }

    if let Some(p) = &args.status_file {
        let _ = std::fs::remove_file(p);
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_hid_central_loop<'a, 'stack, C>(
    stack: &'a Stack<'stack, C, DefaultPacketPool>,
    central: &mut Central<'a, C, DefaultPacketPool>,
    target: BdAddr,
    target_addr: Address,
    device_name: &str,
    args: &Args,
    bond_store: &mut BondStore,
    status: &mut BleUhidStatus,
) where
    C: Controller,
{
    let filter = [target_addr];
    let connect_cfg = ConnectConfig {
        connect_params: Default::default(),
        scan_config: ScanConfig {
            filter_accept_list: &filter,
            ..Default::default()
        },
    };
    let mut pairing_allowed = args.pair;

    loop {
        status.connected = false;
        status.state = "scanning".into();
        write_status_file(args.status_file.as_deref(), status);

        info!(%target, "Scanning / connecting to BLE HID device...");
        let conn = match central.connect(&connect_cfg).await {
            Ok(c) => c,
            Err(e) => {
                warn!("BLE connect failed ({e:?}); retrying in 2s...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        status.state = "authenticating".into();
        write_status_file(args.status_file.as_deref(), status);
        info!(%target, "BLE link established!");
        if let Err(e) = conn.set_bondable(pairing_allowed) {
            warn!("set_bondable failed: {e:?}");
        }

        if let Err(e) = conn.request_security() {
            warn!("request_security failed: {e:?}");
        }

        let requires_auth = bond_store
            .bonds
            .iter()
            .any(|b| matches!(b.security_level, SecurityLevel::EncryptedAuthenticated));
        let mut encrypted = false;
        let auth_res = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match conn.next().await {
                    ConnectionEvent::PairingComplete {
                        security_level,
                        bond,
                    } => {
                        if matches!(security_level, SecurityLevel::NoEncryption) {
                            warn!("SECURITY: Rejecting unencrypted BLE connection (SecurityLevel::NoEncryption)!");
                            break;
                        }
                        if requires_auth
                            && !matches!(security_level, SecurityLevel::EncryptedAuthenticated)
                        {
                            warn!(
                                ?security_level,
                                "SECURITY: Rejecting BLE security downgrade below pinned EncryptedAuthenticated bond!"
                            );
                            break;
                        }
                        info!(?security_level, "BLE SMP encryption verified!");
                        if let Some(new_bond) = bond {
                            if !pairing_allowed {
                                warn!("SECURITY: Ignoring unexpected new bond while not in --pair mode");
                                break;
                            }
                            bond_store.bonds.retain(|b| b.identity != new_bond.identity);
                            bond_store.bonds.push(new_bond);
                            if let Err(e) = save_bond_store(&args.bond_file, bond_store) {
                                warn!("Failed saving bond file: {e}");
                            }
                            // Close pairing mode after first successful bond!
                            pairing_allowed = false;
                        }
                        encrypted = true;
                        break;
                    }
                    ConnectionEvent::PairingFailed(err) => {
                        warn!(
                            ?err,
                            "BLE SMP pairing failed — re-import BlueZ bond or run once with --pair"
                        );
                        status.state = format!("auth_failed: {err:?}");
                        write_status_file(args.status_file.as_deref(), status);
                        break;
                    }
                    ConnectionEvent::Disconnected { reason } => {
                        warn!(?reason, "BLE peer disconnected during security setup");
                        break;
                    }
                    ConnectionEvent::RequestConnectionParams(_req) => {
                        // Do not accept attacker-controlled L2CAP conn params prior to SMP encryption
                        debug!("Deferring unauthenticated RequestConnectionParams before SMP encryption");
                    }
                    other => {
                        debug!(?other, "Connection event during security setup");
                    }
                }
            }
        })
        .await;
        if auth_res.is_err() {
            warn!("Timed out after 15s waiting for BLE SMP authentication — disconnecting peer");
            status.state = "auth_timeout".into();
            write_status_file(args.status_file.as_deref(), status);
        }

        if !encrypted {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        if let Err(e) = run_hogp_session(stack, &conn, target, device_name, args, bond_store, status).await {
            warn!("HOGP session ended: {e}");
            status.state = format!("error: {e}");
            status.connected = false;
            write_status_file(args.status_file.as_deref(), status);
        }

        info!("Reconnecting in 1s...");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_hogp_session<'a, 'stack, C>(
    stack: &'a Stack<'stack, C, DefaultPacketPool>,
    conn: &Connection<'a, DefaultPacketPool>,
    target: BdAddr,
    device_name: &str,
    args: &Args,
    bond_store: &mut BondStore,
    status: &mut BleUhidStatus,
) -> Result<()>
where
    C: Controller,
{
    let client = GattClient::<C, DefaultPacketPool, 16>::new(stack, conn)
        .await
        .map_err(|e| anyhow!("GattClient::new failed: {e:?}"))?;

    let session_res = join(client.task(), async {
        // Bound GATT HID discovery & Report Map read to 15s so a stalled peer cannot hang the daemon
        let (vendor, product, version, rmap_buf, control_point_char, listeners) =
            tokio::time::timeout(Duration::from_secs(15), async {
                let (vendor, product, version) = read_pnp_id(&client)
                    .await
                    .unwrap_or((0x046D, 0xB027, 0x0009));
                info!(
                    vendor = format_args!("0x{:04x}", vendor),
                    product = format_args!("0x{:04x}", product),
                    version = format_args!("0x{:04x}", version),
                    "HID device PnP ID"
                );

                let hid_services = client
                    .services_by_uuid(&Uuid::new_short(UUID_HID_SERVICE))
                    .await
                    .map_err(|e| anyhow!("Failed discovering HID service 0x1812: {e:?}"))?;
                let hid_service = hid_services
                    .first()
                    .ok_or_else(|| anyhow!("Peripheral does not expose HID Service 0x1812"))?
                    .clone();
                info!(
                    handles = ?hid_service.handle_range(),
                    "Found HID Service (0x1812)"
                );

                let chars = client
                    .characteristics::<32>(&hid_service)
                    .await
                    .map_err(|e| anyhow!("Failed discovering HID characteristics: {e:?}"))?;

                let mut report_map_char = None;
                let mut protocol_mode_char = None;
                let mut control_point_char = None;
                let mut report_chars = Vec::new();

                for ch in chars {
                    if ch.uuid == Uuid::new_short(UUID_HID_REPORT_MAP) {
                        report_map_char = Some(ch);
                    } else if ch.uuid == Uuid::new_short(UUID_HID_PROTOCOL_MODE) {
                        protocol_mode_char = Some(ch);
                    } else if ch.uuid == Uuid::new_short(UUID_HID_CONTROL_POINT) {
                        control_point_char = Some(ch);
                    } else if ch.uuid == Uuid::new_short(UUID_HID_REPORT) {
                        report_chars.push(ch);
                    }
                }

                if let Some(pm) = &protocol_mode_char {
                    let _ = client.write_characteristic_without_response(pm, &[0x01]).await;
                }

                // Read & SECURITY-VALIDATE HID Report Map (0x2A4B) before touching /dev/uhid!
                let rmap_ch =
                    report_map_char.ok_or_else(|| anyhow!("HID Report Map (0x2A4B) not found"))?;
                let mut rmap_buf = vec![0u8; 4096];
                let rmap_len = client
                    .read_characteristic(&rmap_ch, &mut rmap_buf)
                    .await
                    .map_err(|e| anyhow!("Failed reading HID Report Map 0x2A4B: {e:?}"))?;
                rmap_buf.truncate(rmap_len);

                let mut listeners = Vec::new();
                for ch in &report_chars {
                    if ch.cccd_handle.is_none() {
                        continue;
                    }
                    let (report_id, report_type) = match client
                        .descriptor_by_uuid::<[u8], [u8]>(ch, &Uuid::new_short(UUID_REPORT_REF))
                        .await
                    {
                        Ok(desc) => {
                            let mut ref_buf = [0u8; 4];
                            match client.read_handle(desc.handle(), &mut ref_buf).await {
                                Ok(n) if n >= 2 => (ref_buf[0], ref_buf[1]),
                                _ => (0, 1),
                            }
                        }
                        Err(_) => (0, 1),
                    };

                    if report_type != 1 {
                        continue;
                    }

                    match client.subscribe(ch, false).await {
                        Ok(listener) => {
                            info!(handle = ch.handle, report_id, "Subscribed to HID Input Report");
                            listeners.push((report_id, listener));
                        }
                        Err(e) => {
                            warn!(handle = ch.handle, "Failed subscribing to HID Report: {e:?}");
                        }
                    }
                }

                Ok::<_, anyhow::Error>((
                    vendor,
                    product,
                    version,
                    rmap_buf,
                    control_point_char,
                    listeners,
                ))
            })
            .await
            .map_err(|_| anyhow!("Timed out after 15s during BLE GATT HID discovery"))??;

        let rmap_len = rmap_buf.len();

        // 1. Structural & anti-BadUSB keyboard-injection check
        validate_report_map(&rmap_buf, !args.allow_keyboard)
            .context("SECURITY: Rejected HID Report Map")?;

        // 2. TOFU SHA-256 pinning across reconnects
        let rmap_hash = report_map_sha256(&rmap_buf);
        match &bond_store.report_map_sha256 {
            Some(pinned) => {
                if pinned != &rmap_hash {
                    bail!(
                        "SECURITY: HID Report Map SHA-256 MISMATCH! Expected {pinned}, got {rmap_hash}. \
                         Refusing to expose /dev/uhid device (run with --pair to re-pin intentionally)."
                    );
                }
                info!(sha256 = %rmap_hash, bytes = rmap_len, "Verified pinned HID Report Map SHA-256");
            }
            None => {
                info!(sha256 = %rmap_hash, bytes = rmap_len, "Pinning HID Report Map SHA-256 (TOFU)");
                bond_store.report_map_sha256 = Some(rmap_hash.clone());
                if let Err(e) = save_bond_store(&args.bond_file, bond_store) {
                    warn!("Failed saving pinned Report Map hash: {e}");
                }
            }
        }

        if listeners.is_empty() {
            bail!("No subscribable HID Input Reports found");
        }

        if let Some(cp) = &control_point_char {
            let _ = client.write_characteristic_without_response(cp, &[0x01]).await;
        }

        let uniq = target.to_string();
        let uhid = Arc::new(
            UhidDevice::create(
                &args.uhid_path,
                &UhidConfig {
                    name: device_name,
                    phys: "usb-nexum-ble",
                    uniq: &uniq,
                    vendor,
                    product,
                    version,
                    country: 0,
                    report_map: &rmap_buf,
                },
            )
            .await?,
        );

        status.connected = true;
        status.state = "connected".into();
        status.report_map_sha256 = Some(rmap_hash);
        write_status_file(args.status_file.as_deref(), status);

        info!(
            name = %device_name,
            reports = listeners.len(),
            "Linux /dev/uhid device LIVE — move your mouse! (ZERO bluetooth.ko!)"
        );

        let report_counter = Arc::new(AtomicU64::new(status.reports_forwarded));
        let mut futs = Vec::new();
        for (report_id, mut listener) in listeners {
            let uhid_clone = Arc::clone(&uhid);
            let counter_clone = Arc::clone(&report_counter);
            let status_path = args.status_file.clone();
            let base_status = status.clone();
            futs.push(async move {
                loop {
                    let data = listener.next().await;
                    let bytes = data.as_ref();
                    trace!(report_id, len = bytes.len(), "BLE HID Input Report -> /dev/uhid");
                    if let Err(e) = uhid_clone.send_input_report(report_id, bytes).await {
                        warn!("UHID_INPUT2 failed: {e}");
                        break;
                    }
                    let count = counter_clone.fetch_add(1, Ordering::Relaxed) + 1;
                    if count == 1 || count.is_multiple_of(100) {
                        let mut st = base_status.clone();
                        st.reports_forwarded = count;
                        write_status_file(status_path.as_deref(), &st);
                    }
                }
            });
        }

        let conn_monitor = async {
            loop {
                match conn.next().await {
                    ConnectionEvent::Disconnected { reason } => {
                        info!(?reason, "BLE HID peripheral disconnected");
                        break;
                    }
                    ConnectionEvent::PairingComplete {
                        security_level: SecurityLevel::NoEncryption,
                        ..
                    } => {
                        warn!("SECURITY: BLE link dropped to NoEncryption mid-session — tearing down /dev/uhid!");
                        break;
                    }
                    ConnectionEvent::PairingFailed(err) => {
                        warn!(?err, "SECURITY: BLE SMP failure mid-session — tearing down /dev/uhid!");
                        break;
                    }
                    ConnectionEvent::RequestConnectionParams(req) => {
                        let _ = req.accept(None, stack).await;
                    }
                    _ => {}
                }
            }
        };

        let all_reports = drive_all(futs);
        embassy_futures::select::select(conn_monitor, all_reports).await;
        status.reports_forwarded = report_counter.load(Ordering::Relaxed);
        Ok::<(), anyhow::Error>(())
    })
    .await;

    session_res.1
}

async fn drive_all<F: std::future::Future<Output = ()>>(futs: Vec<F>) {
    let mut pinned: Vec<std::pin::Pin<Box<F>>> = futs.into_iter().map(Box::pin).collect();
    std::future::poll_fn(|cx| {
        for f in &mut pinned {
            if f.as_mut().poll(cx).is_ready() {
                return std::task::Poll::Ready(());
            }
        }
        std::task::Poll::Pending
    })
    .await
}

async fn read_pnp_id<C: Controller>(
    client: &GattClient<'_, C, DefaultPacketPool, 16>,
) -> Option<(u32, u32, u32)> {
    let services = client
        .services_by_uuid(&Uuid::new_short(UUID_DIS_SERVICE))
        .await
        .ok()?;
    let dis = services.first()?;
    let mut buf = [0u8; 7];
    let n = client
        .read_characteristic_by_uuid(dis, &Uuid::new_short(UUID_PNP_ID), &mut buf)
        .await
        .ok()?;
    if n < 7 {
        return None;
    }
    let vendor = u16::from_le_bytes([buf[1], buf[2]]) as u32;
    let product = u16::from_le_bytes([buf[3], buf[4]]) as u32;
    let version = u16::from_le_bytes([buf[5], buf[6]]) as u32;
    Some((vendor, product, version))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_bluez_lesc_bond_and_rejects_legacy_or_short_key() {
        let ini = r#"
[General]
Name=ERGO M575
AddressType=static

[IdentityResolvingKey]
Key=00112233445566778899AABBCCDDEEFF

[PeripheralLongTermKey]
Key=0102030405060708090A0B0C0D0E0F10
Authenticated=2
EncSize=16
EDiv=0
Rand=0
"#;
        let peer = BdAddr::parse("C8:D0:E6:38:F0:2C").unwrap();
        let store = import_bluez_bond_text(ini, Some(peer)).unwrap();
        assert!(store.use_public_local_addr);
        assert_eq!(store.target_addr.as_deref(), Some("C8:D0:E6:38:F0:2C"));
        assert_eq!(store.target_addr_type.as_deref(), Some("random"));
        assert_eq!(store.device_name.as_deref(), Some("ERGO M575 (Rust BLE)"));
        assert_eq!(store.bonds.len(), 1);
        assert_eq!(
            store.bonds[0].ltk.to_le_bytes(),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
        assert!(store.bonds[0].identity.irk.is_some());

        // Legacy pairing (EDiv != 0) must be rejected
        let legacy = ini.replace("EDiv=0", "EDiv=42");
        assert!(import_bluez_bond_text(&legacy, Some(peer)).is_err());

        // Control chars and Unicode BiDi spoofing in BlueZ Name= must be stripped
        let spoofed = ini.replace("Name=ERGO M575", "Name=Mouse\x1b[31m\u{202E}Evil\x07");
        let sanitized_store = import_bluez_bond_text(&spoofed, Some(peer)).unwrap();
        assert_eq!(
            sanitized_store.device_name.as_deref(),
            Some("Mouse[31mEvil (Rust BLE)")
        );
        assert_eq!(
            sanitize_device_name("Mouse\x1b[31m\u{202E}Evil\nInject"),
            "Mouse[31mEvilInject"
        );

        // Short EncSize (< 16) must be rejected
        let weak = ini.replace("EncSize=16", "EncSize=7");
        assert!(import_bluez_bond_text(&weak, Some(peer)).is_err());
    }
}
