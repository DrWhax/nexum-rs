//! Reusable 100% pure-Rust BLE HID-over-GATT (HOGP + `/dev/uhid`) host engine.
//!
//! Shared by both standalone `nexum-ble` (Travel Mode) and unified dual-mode `nexum-bthost`
//! (Classic BR/EDR A2DP/AVRCP/HFP + BLE HID simultaneously on one Intel AX201 radio).

use crate::hid_guard::{
    CANONICAL_MOUSE_REPORT_MAP, MouseTranslator, NEUTRAL_UHID_PRODUCT, NEUTRAL_UHID_VENDOR,
    NEUTRAL_UHID_VERSION, report_map_sha256, validate_report_map,
};
use crate::uhid::{UhidConfig, UhidDevice};
use anyhow::{Context, Result, anyhow, bail};
use bt_hci::controller::ExternalController;
use bt_hci::transport::Transport;
use embassy_futures::join::join;
use nexum_bt::firewall::BdAddr;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::{debug, info, trace, warn};
use trouble_host::prelude::*;
use zeroize::{Zeroize, Zeroizing};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const CONNECTIONS_MAX: usize = 4;
pub const L2CAP_CHANNELS_MAX: usize = 12; // (Signal + ATT + SMP) * 4 concurrent BLE HID peripherals

const UUID_HID_SERVICE: u16 = 0x1812;
const UUID_DIS_SERVICE: u16 = 0x180A;
const UUID_HID_REPORT_MAP: u16 = 0x2A4B;
const UUID_HID_CONTROL_POINT: u16 = 0x2A4C;
const UUID_HID_REPORT: u16 = 0x2A4D;
const UUID_HID_PROTOCOL_MODE: u16 = 0x2A4E;
const UUID_PNP_ID: u16 = 0x2A50;
const UUID_REPORT_REF: u16 = 0x2908;

fn default_addr_type() -> String {
    "random".to_string()
}

fn default_device_name() -> String {
    "BLE HID Device (Rust BLE)".to_string()
}

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BondedHidDevice {
    /// Bonded peripheral BD_ADDR (`"AA:BB:CC:DD:EE:FF"`).
    pub addr: String,
    /// `"random"` or `"public"`.
    #[serde(default = "default_addr_type")]
    pub addr_type: String,
    /// Human-readable name registered with Linux `/dev/uhid`.
    #[serde(default = "default_device_name")]
    pub device_name: String,
    /// Per-device opt-in to allow Keyboard/Keypad/System Control HID usages.
    /// Defaults to `false` (mouse-only anti-BadUSB enforcement).
    #[serde(default)]
    pub allow_keyboard: bool,
    /// Per-device TOFU-pinned SHA-256 hex digest of HID Report Map (`0x2A4B`).
    #[serde(default)]
    pub report_map_sha256: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub struct BondStore {
    /// When true, use the controller's native hardware Public BD_ADDR (for BlueZ-shared bonds).
    /// When false, configure `local_random_addr` via `set_random_address`.
    #[serde(default)]
    pub use_public_local_addr: bool,
    pub local_random_addr: [u8; 6],
    /// Legacy single-device fields (automatically migrated into `devices[0]` on load).
    #[serde(default)]
    pub target_addr: Option<String>,
    #[serde(default)]
    pub target_addr_type: Option<String>,
    #[serde(default)]
    pub device_name: Option<String>,
    pub bonds: Vec<BondInformation>,
    /// Legacy single-device TOFU-pinned SHA-256 hex digest of HID Report Map (`0x2A4B`).
    #[serde(default)]
    pub report_map_sha256: Option<String>,
    /// Multi-device inventory (up to `CONNECTIONS_MAX` concurrent BLE HID devices).
    #[serde(default)]
    pub devices: Vec<BondedHidDevice>,
}

impl BondStore {
    /// Migrate legacy single-device top-level fields into `self.devices` if needed.
    pub fn migrate_legacy(&mut self) {
        if self.devices.is_empty()
            && let Some(addr) = self.target_addr.clone()
        {
            self.devices.push(BondedHidDevice {
                addr,
                addr_type: self
                    .target_addr_type
                    .clone()
                    .unwrap_or_else(default_addr_type),
                device_name: sanitize_device_name(
                    self.device_name
                        .as_deref()
                        .unwrap_or("ERGO M575 (Rust BLE)"),
                ),
                allow_keyboard: false,
                report_map_sha256: self.report_map_sha256.clone(),
            });
        }
    }

    /// Upsert a peripheral into `self.devices` (preserving existing TOFU pin unless `reset_pin`).
    pub fn upsert_device(&mut self, dev: BondedHidDevice, reset_pin: bool) -> Result<()> {
        if let Some(existing) = self
            .devices
            .iter_mut()
            .find(|d| d.addr.eq_ignore_ascii_case(&dev.addr))
        {
            existing.addr_type = dev.addr_type;
            existing.device_name = dev.device_name;
            // Re-importing / re-pairing states the policy explicitly; it must be able to turn
            // keyboard pass-through back OFF (previously it could only ever be OR-ed on).
            existing.allow_keyboard = dev.allow_keyboard;
            if reset_pin {
                existing.report_map_sha256 = None;
            }
        } else {
            if self.devices.len() >= CONNECTIONS_MAX {
                bail!(
                    "Bond store already has {} devices (max {CONNECTIONS_MAX} concurrent BLE HID devices)",
                    self.devices.len()
                );
            }
            self.devices.push(dev);
        }
        if let Some(first) = self.devices.first() {
            self.target_addr = Some(first.addr.clone());
            self.target_addr_type = Some(first.addr_type.clone());
            self.device_name = Some(first.device_name.clone());
            self.report_map_sha256 = first.report_map_sha256.clone();
        }
        Ok(())
    }

    pub fn device_pin(&self, addr: &str) -> Option<String> {
        self.devices
            .iter()
            .find(|d| d.addr.eq_ignore_ascii_case(addr))
            .and_then(|d| d.report_map_sha256.clone())
    }

    pub fn set_device_pin(&mut self, addr: &str, hash: String) {
        if let Some(dev) = self
            .devices
            .iter_mut()
            .find(|d| d.addr.eq_ignore_ascii_case(addr))
        {
            dev.report_map_sha256 = Some(hash.clone());
        }
        if let Some(first) = self.devices.first()
            && first.addr.eq_ignore_ascii_case(addr)
        {
            self.report_map_sha256 = Some(hash);
        }
    }

    pub fn requires_auth_for(&self, addr: Address) -> bool {
        self.bonds.iter().any(|b| {
            b.identity.addr == addr
                && matches!(b.security_level, SecurityLevel::EncryptedAuthenticated)
        })
    }
}

/// Per-device non-secret status telemetry.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct BleDeviceStatus {
    pub target_addr: String,
    pub device_name: String,
    pub mouse_only: bool,
    pub state: String,
    pub connected: bool,
    pub report_map_sha256: Option<String>,
    pub reports_forwarded: u64,
}

/// Non-secret status telemetry written atomically for `nexum-tray`, `nexumctl`, and `nexum-bthost`.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct BleUhidStatus {
    pub state: String,
    pub target_addr: String,
    pub device_name: String,
    pub usb_port: String,
    pub mouse_only: bool,
    pub report_map_sha256: Option<String>,
    pub connected: bool,
    pub reports_forwarded: u64,
    #[serde(default)]
    pub devices: Vec<BleDeviceStatus>,
}

impl BleUhidStatus {
    pub fn recompute_summary(&mut self) {
        let connected_devs: Vec<&BleDeviceStatus> =
            self.devices.iter().filter(|d| d.connected).collect();
        self.connected = !connected_devs.is_empty();
        self.reports_forwarded = self.devices.iter().map(|d| d.reports_forwarded).sum();
        self.mouse_only = self.devices.iter().all(|d| d.mouse_only);
        if !connected_devs.is_empty() {
            self.state = if self.devices.len() > 1 {
                format!("connected ({}/{})", connected_devs.len(), self.devices.len())
            } else {
                "connected".into()
            };
            self.device_name = connected_devs
                .iter()
                .map(|d| d.device_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            self.target_addr = connected_devs[0].target_addr.clone();
            self.report_map_sha256 = connected_devs[0].report_map_sha256.clone();
        } else if let Some(first) = self.devices.first() {
            self.state = first.state.clone();
            self.device_name = self
                .devices
                .iter()
                .map(|d| d.device_name.as_str())
                .collect::<Vec<_>>()
                .join(", ");
            self.target_addr = first.target_addr.clone();
            self.report_map_sha256 = first.report_map_sha256.clone();
        }
    }
}

pub fn write_status_file(path: Option<&Path>, status: &BleUhidStatus) {
    let Some(path) = path else {
        return;
    };
    let Ok(json) = serde_json::to_string(status) else {
        return;
    };
    let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
    }
    if let Ok(mut f) = opts.open(&tmp)
        && f.write_all(json.as_bytes()).is_ok()
    {
        drop(f);
        let _ = std::fs::rename(&tmp, path);
    }
}

/// Sanitize an untrusted peripheral name by stripping ASCII/Unicode control characters and
/// Unicode BiDi override/isolate controls, and capping length at 64 chars.
pub fn sanitize_device_name(raw: &str) -> String {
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
    if s.len() != 32 || !s.is_ascii() {
        bail!("Expected 32 ASCII hex chars for 128-bit key, got {}", s.len());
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
pub fn import_bluez_bond_text(ini: &str, peer_mac_hint: Option<BdAddr>) -> Result<BondStore> {
    let peer = peer_mac_hint.ok_or_else(|| {
        anyhow!("Could not infer peer BD_ADDR from BlueZ path — pass --target AA:BB:CC:DD:EE:FF")
    })?;

    /// One `[...LongTermKey]` section. Fields are kept per section so Key/EDiv/Rand/EncSize can
    /// never be mixed across sections.
    #[derive(Default)]
    struct LtkSection {
        key: Option<Zeroizing<String>>,
        ediv: Option<String>,
        rand: Option<String>,
        enc_size: Option<String>,
        authenticated: Option<String>,
    }

    let mut section = String::new();
    let mut name: Option<String> = None;
    let mut addr_type = "random".to_string();
    // Preference order: [LongTermKey] (BlueZ LESC), then [PeripheralLongTermKey], then [SlaveLongTermKey].
    let mut ltk_sections: [LtkSection; 3] = Default::default();
    let mut irk_hex: Option<Zeroizing<String>> = None;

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
        let ltk_idx = match section.as_str() {
            "LongTermKey" => Some(0),
            "PeripheralLongTermKey" => Some(1),
            "SlaveLongTermKey" => Some(2),
            _ => None,
        };
        if let Some(idx) = ltk_idx {
            let sec = &mut ltk_sections[idx];
            match k {
                "Key" => sec.key = Some(Zeroizing::new(v.to_string())),
                "EDiv" => sec.ediv = Some(v.to_string()),
                "Rand" => sec.rand = Some(v.to_string()),
                "EncSize" => sec.enc_size = Some(v.to_string()),
                "Authenticated" => sec.authenticated = Some(v.to_string()),
                _ => {}
            }
            continue;
        }
        match (section.as_str(), k) {
            ("General", "Name") => name = Some(v.to_string()),
            ("General", "AddressType") => {
                addr_type = if v.eq_ignore_ascii_case("public") {
                    "public".to_string()
                } else {
                    "random".to_string()
                };
            }
            ("IdentityResolvingKey", "Key") => irk_hex = Some(Zeroizing::new(v.to_string())),
            _ => {}
        }
    }

    let ltk_sec = ltk_sections
        .iter()
        .find(|s| s.key.is_some())
        .ok_or_else(|| anyhow!("No [LongTermKey] or [PeripheralLongTermKey] found in BlueZ info file"))?;
    let parse_field = |field: &Option<String>, what: &str| -> Result<u64> {
        field
            .as_deref()
            .ok_or_else(|| anyhow!("BlueZ LTK section is missing {what}="))?
            .parse::<u64>()
            .map_err(|_| anyhow!("BlueZ LTK section has an invalid {what}= value"))
    };
    let ltk_ediv = parse_field(&ltk_sec.ediv, "EDiv")?;
    let ltk_rand = parse_field(&ltk_sec.rand, "Rand")?;
    let ltk_enc_size = parse_field(&ltk_sec.enc_size, "EncSize")?;
    let ltk_auth = parse_field(&ltk_sec.authenticated, "Authenticated")?;
    if ltk_ediv != 0 || ltk_rand != 0 {
        bail!(
            "BlueZ bond uses BLE Legacy Pairing (EDiv={ltk_ediv}, Rand={ltk_rand}); \
             LE Secure Connections (EDiv=0, Rand=0) required."
        );
    }
    if ltk_enc_size < 16 {
        bail!("Refusing to import weak LTK with EncSize={ltk_enc_size} (< 16 bytes)");
    }
    // BlueZ `Authenticated=` stores the SMP key type: 0/1 legacy, 2/3 P-256 (LESC)
    // unauthenticated/authenticated, 4 P-256 *debug* key. Only real LESC keys are accepted.
    let security_level = match ltk_auth {
        2 => SecurityLevel::Encrypted,
        3 => SecurityLevel::EncryptedAuthenticated,
        other => bail!(
            "Refusing to import BlueZ LTK with key type Authenticated={other} \
             (only LE Secure Connections key types 2 and 3 are accepted; 4 is a debug key)"
        ),
    };

    let mut ltk_bytes = parse_hex_16(ltk_sec.key.as_deref().map(String::as_str).unwrap_or(""))?;
    let ltk = LongTermKey::from_le_bytes(ltk_bytes);
    ltk_bytes.zeroize();
    let irk = match &irk_hex {
        Some(h) => {
            let mut irk_bytes = parse_hex_16(h)?;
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

    let device_entry = BondedHidDevice {
        addr: peer.to_string(),
        addr_type: addr_type.clone(),
        device_name: display_name.clone(),
        allow_keyboard: false,
        report_map_sha256: None,
    };

    Ok(BondStore {
        use_public_local_addr: true,
        local_random_addr: [0u8; 6],
        target_addr: Some(peer.to_string()),
        target_addr_type: Some(addr_type),
        device_name: Some(display_name),
        bonds: vec![bond],
        report_map_sha256: None,
        devices: vec![device_entry],
    })
}

/// Merge a newly imported BlueZ single-device `BondStore` into an existing `BondStore`.
pub fn merge_imported_bond(
    existing: Option<BondStore>,
    mut imported: BondStore,
    allow_keyboard: bool,
) -> Result<BondStore> {
    imported.migrate_legacy();
    for d in &mut imported.devices {
        d.allow_keyboard = allow_keyboard;
    }
    let Some(mut store) = existing else {
        return Ok(imported);
    };
    store.migrate_legacy();
    if !store.use_public_local_addr && !store.bonds.is_empty() {
        bail!(
            "Refusing to merge a BlueZ-imported bond (public local address) into a bond store whose \
             existing bonds were paired with a random local address: switching the store's local \
             address mode would silently break them. Use a separate --bond-file."
        );
    }
    store.use_public_local_addr = true;
    for bond in imported.bonds {
        // Replace by peer address (not full Identity): an IRK change must not leave a stale duplicate.
        store.bonds.retain(|b| b.identity.addr != bond.identity.addr);
        store.bonds.push(bond);
    }
    for dev in imported.devices {
        store.upsert_device(dev, false)?;
    }
    Ok(store)
}

pub fn read_existing_bond_store(path: &Path) -> Result<BondStore> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let f = opts
        .open(path)
        .with_context(|| format!("Failed opening bond store {}", path.display()))?;
    let meta = f
        .metadata()
        .with_context(|| format!("Failed statting bond store {}", path.display()))?;
    if !meta.is_file() {
        bail!("Refusing non-regular BLE bond store {}", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        if meta.uid() != euid {
            bail!(
                "SECURITY: BLE bond store {} is owned by uid {} (expected our euid {euid})",
                path.display(),
                meta.uid()
            );
        }
    }
    if meta.len() > 256 * 1024 {
        bail!("BLE bond store {} exceeds 256 KiB safety limit", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            bail!(
                "SECURITY: BLE bond store {} has overly permissive mode {:04o} (must be 0600)",
                path.display(),
                mode
            );
        }
    }
    let mut txt = Zeroizing::new(String::new());
    f.take(256 * 1024 + 1)
        .read_to_string(&mut txt)
        .with_context(|| format!("Failed reading bond store {}", path.display()))?;
    if txt.len() > 256 * 1024 {
        bail!("BLE bond store {} exceeds 256 KiB safety limit", path.display());
    }
    let mut store: BondStore = serde_json::from_str(&txt)
        .with_context(|| format!("Failed parsing bond store {}", path.display()))?;
    store.migrate_legacy();
    Ok(store)
}

pub fn load_or_create_bond_store(
    path: &Path,
    allow_new_pair: bool,
    cli_target: Option<BdAddr>,
    cli_addr_type: Option<&str>,
    cli_name: Option<&str>,
    cli_allow_keyboard: bool,
) -> Result<BondStore> {
    if !allow_new_pair {
        if !path.exists() {
            bail!(
                "Bond store {} does not exist and --pair was not passed. \
                 Import an existing BlueZ bond (`--import-bluez`) or run once with `--pair`.",
                path.display()
            );
        }
        let mut store = read_existing_bond_store(path)?;
        if store.bonds.is_empty() {
            bail!(
                "Bond store {} contains no bonds; import a BlueZ bond or run once with `--pair`.",
                path.display()
            );
        }
        if store.devices.is_empty()
            && let Some(t) = cli_target
        {
            store.upsert_device(
                BondedHidDevice {
                    addr: t.to_string(),
                    addr_type: cli_addr_type.unwrap_or("random").to_string(),
                    device_name: sanitize_device_name(
                        cli_name.unwrap_or("ERGO M575 (Rust BLE)"),
                    ),
                    allow_keyboard: cli_allow_keyboard,
                    report_map_sha256: store.report_map_sha256.clone(),
                },
                false,
            )?;
        }
        if store.devices.is_empty() {
            bail!(
                "Bond store {} has no configured devices and no --target given",
                path.display()
            );
        }
        info!(
            path = %path.display(),
            devices = store.devices.len(),
            bonds = store.bonds.len(),
            use_public_local_addr = store.use_public_local_addr,
            "Loaded BLE bond store"
        );
        return Ok(store);
    }

    let target = cli_target.ok_or_else(|| anyhow!("--pair requires --target AA:BB:CC:DD:EE:FF"))?;
    let new_dev = BondedHidDevice {
        addr: target.to_string(),
        addr_type: cli_addr_type.unwrap_or("random").to_string(),
        device_name: sanitize_device_name(cli_name.unwrap_or("BLE HID Device (Rust BLE)")),
        allow_keyboard: cli_allow_keyboard,
        report_map_sha256: None,
    };

    if path.exists() {
        // Never silently replace an existing store: an unreadable or BlueZ-mode store would
        // otherwise be overwritten on the first save, dropping every other device's bond and pin.
        let mut existing = read_existing_bond_store(path).with_context(|| {
            format!(
                "Refusing --pair: existing bond store {} could not be loaded (fix or move it first)",
                path.display()
            )
        })?;
        if existing.use_public_local_addr && !existing.bonds.is_empty() {
            bail!(
                "Refusing --pair: bond store {} holds BlueZ-imported bonds that use the public local \
                 address; new pairings use a random local address. Use a separate --bond-file.",
                path.display()
            );
        }
        if existing.use_public_local_addr {
            // Bond-less BlueZ-mode store: switch to a fresh random local address for new pairings.
            let mut addr = [0u8; 6];
            rand::RngCore::fill_bytes(&mut OsRng, &mut addr);
            addr[5] |= 0xc0;
            existing.use_public_local_addr = false;
            existing.local_random_addr = addr;
        }
        existing.upsert_device(new_dev, true)?;
        info!(
            devices = existing.devices.len(),
            "--pair enabled: adding/re-pinning peripheral in existing multi-device bond store"
        );
        return Ok(existing);
    }

    let mut addr = [0u8; 6];
    rand::RngCore::fill_bytes(&mut OsRng, &mut addr);
    addr[5] |= 0xc0;
    info!("--pair enabled: creating fresh BLE bond state (will persist with 0600 permissions)");
    let mut store = BondStore {
        use_public_local_addr: false,
        local_random_addr: addr,
        target_addr: Some(new_dev.addr.clone()),
        target_addr_type: Some(new_dev.addr_type.clone()),
        device_name: Some(new_dev.device_name.clone()),
        bonds: Vec::new(),
        report_map_sha256: None,
        devices: Vec::new(),
    };
    store.upsert_device(new_dev, true)?;
    Ok(store)
}

/// Atomically persist `BondStore` (containing BLE LTK/IRK) with strict `0600` permissions,
/// `O_NOFOLLOW`, `create_new`, and no `chmod`/`mkdir` syscalls when parent already exists
/// (compatible with `SeccompProfile::BtHost` and `SeccompProfile::BleHost`).
pub fn save_bond_store(path: &Path, store: &BondStore) -> Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.is_dir()
    {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let json = Zeroizing::new(serde_json::to_string_pretty(store)?);
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = path.with_extension(format!("tmp.{}.{}.{}", std::process::id(), seq, nanos));

    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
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
    drop(json);
    if let Err(e) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e);
    }

    if let Err(e) = std::fs::rename(&tmp_path, path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(e).with_context(|| {
            format!(
                "Failed atomically replacing bond store {}",
                path.display()
            )
        });
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(dir) = OpenOptions::new().read(true).open(parent)
    {
        let _ = dir.sync_all();
    }
    info!(
        path = %path.display(),
        bonds = store.bonds.len(),
        "Atomically saved 0600 BLE bond store"
    );
    Ok(())
}

/// Runtime parameters for the BLE HID subsystem.
#[derive(Clone, Debug)]
pub struct BleHostConfig {
    pub bond_file: PathBuf,
    pub uhid_path: PathBuf,
    pub status_file: Option<PathBuf>,
    pub usb_port: String,
    pub pair: bool,
    pub pair_target: Option<BdAddr>,
    pub allow_keyboard: bool,
}

struct ResolvedDevice {
    index: usize,
    target: BdAddr,
    target_addr: Address,
    device_name: String,
    allow_keyboard: bool,
    pair_allowed: bool,
}

/// Build the initial `BleUhidStatus` and validate all configured devices in `bond_store`.
pub fn build_initial_status(
    bond_store: &BondStore,
    cfg: &BleHostConfig,
) -> Result<BleUhidStatus> {
    let mut dev_statuses = Vec::with_capacity(bond_store.devices.len());
    for dev in bond_store.devices.iter().take(CONNECTIONS_MAX) {
        let mac = BdAddr::parse(&dev.addr).map_err(|e| anyhow!("Invalid MAC '{}': {e}", dev.addr))?;
        let clean_name = sanitize_device_name(&dev.device_name);
        let allow_kbd = dev.allow_keyboard || cfg.allow_keyboard;
        dev_statuses.push(BleDeviceStatus {
            target_addr: mac.to_string(),
            device_name: clean_name,
            mouse_only: !allow_kbd,
            state: "scanning".into(),
            connected: false,
            report_map_sha256: dev.report_map_sha256.clone(),
            reports_forwarded: 0,
        });
    }
    let mut status = BleUhidStatus {
        state: "scanning".into(),
        target_addr: dev_statuses
            .first()
            .map(|d| d.target_addr.clone())
            .unwrap_or_default(),
        device_name: dev_statuses
            .first()
            .map(|d| d.device_name.clone())
            .unwrap_or_default(),
        usb_port: cfg.usb_port.clone(),
        mouse_only: dev_statuses.iter().all(|d| d.mouse_only),
        report_map_sha256: dev_statuses
            .first()
            .and_then(|d| d.report_map_sha256.clone()),
        connected: false,
        reports_forwarded: 0,
        devices: dev_statuses,
    };
    status.recompute_summary();
    Ok(status)
}

/// Run the full pure-Rust `trouble-host` BLE HID-over-GATT (`/dev/uhid`) engine over any
/// `bt_hci::transport::Transport` (direct `UsbHciTransport` or dual-mode `BleMuxTransport`).
pub async fn run_ble_hid_host<T>(
    transport: T,
    mut bond_store: BondStore,
    cfg: BleHostConfig,
    live_status: Option<Arc<std::sync::Mutex<BleUhidStatus>>>,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<()>
where
    T: Transport,
    ExternalController<T, 20>: trouble_host::Controller,
{
    let mut resolved_devices: Vec<ResolvedDevice> = Vec::with_capacity(bond_store.devices.len());
    for (idx, dev) in bond_store.devices.iter().take(CONNECTIONS_MAX).enumerate() {
        let mac = BdAddr::parse(&dev.addr).map_err(|e| anyhow!("Invalid MAC '{}': {e}", dev.addr))?;
        let target_addr = match dev.addr_type.as_str() {
            "public" => Address::new(AddrKind::PUBLIC, bt_hci::param::BdAddr::new(mac.0)),
            "random" => Address::random(mac.0),
            other => bail!(
                "Invalid addr_type '{other}' for {}: expected 'random' or 'public'",
                dev.addr
            ),
        };
        let clean_name = sanitize_device_name(&dev.device_name);
        let allow_kbd = dev.allow_keyboard || cfg.allow_keyboard;
        let pair_this = cfg.pair && cfg.pair_target.map(|t| t == mac).unwrap_or(idx == 0);
        resolved_devices.push(ResolvedDevice {
            index: idx,
            target: mac,
            target_addr,
            device_name: clean_name,
            allow_keyboard: allow_kbd,
            pair_allowed: pair_this,
        });
    }
    if resolved_devices.is_empty() {
        bail!("No BLE HID devices configured in bond store");
    }

    let initial_status = build_initial_status(&bond_store, &cfg)?;
    write_status_file(cfg.status_file.as_deref(), &initial_status);
    if let Some(ref shared) = live_status
        && let Ok(mut g) = shared.lock()
    {
        *g = initial_status.clone();
    }

    for d in &resolved_devices {
        info!(
            target = %d.target,
            device_name = %d.device_name,
            mouse_only = !d.allow_keyboard,
            pair = d.pair_allowed,
            "Configured BLE HID peripheral"
        );
    }

    let controller: ExternalController<T, 20> = ExternalController::new(transport);
    let mut resources: HostResources<DefaultPacketPool, CONNECTIONS_MAX, L2CAP_CHANNELS_MAX> =
        HostResources::new();
    let builder = trouble_host::new(controller, &mut resources);
    let stack = if bond_store.use_public_local_addr {
        info!("BLE HID using controller hardware Public BD_ADDR (shared BlueZ bond mode)");
        builder.build()
    } else {
        let local_addr = Address::random(bond_store.local_random_addr);
        info!("BLE HID using static random address: {:?}", local_addr);
        builder.set_random_address(local_addr).build()
    };

    // SECURITY: Strip peer IRKs IN PLACE on `bond_store.bonds` before loading into trouble-host
    // AND before `bond_lock` is created so rollback paths (`expected_bond`) can never re-inject
    // a pre-upgrade IRK into trouble-host RAM and cause a false `bond_intact` lockout!
    for bond in &mut bond_store.bonds {
        bond.identity.irk = None;
    }
    // Fail closed: every persisted bond must be in trouble-host RAM exactly as stored (sanitized),
    // otherwise later drift checks could never converge.
    resync_stack_bonds(&stack, &bond_store).context("Loading stored BLE bonds into trouble-host")?;

    let mut runner = stack.runner();
    let central_lock = tokio::sync::Mutex::new(stack.central());
    let bond_lock = tokio::sync::Mutex::new(bond_store);
    let status_lock = tokio::sync::Mutex::new(initial_status);
    let multi_device = resolved_devices.len() > 1;

    let worker_futs: Vec<_> = resolved_devices
        .iter()
        .map(|dev| {
            run_hid_device_worker(
                &stack,
                &central_lock,
                dev.index,
                dev.target,
                dev.target_addr,
                &dev.device_name,
                dev.allow_keyboard,
                dev.pair_allowed,
                multi_device,
                &cfg,
                &bond_lock,
                &status_lock,
                live_status.as_ref(),
            )
        })
        .collect();

    let mut runner_err: Option<String> = None;
    tokio::select! {
        _ = wait_shutdown(&mut shutdown) => {
            info!("BLE HID subsystem received shutdown signal");
        }
        res = runner.run() => {
            let msg = match res {
                Ok(()) => "trouble-host BLE runner stopped unexpectedly".to_string(),
                Err(e) => format!("trouble-host BLE runner exited: {e:?}"),
            };
            warn!("{msg}");
            runner_err = Some(msg);
        }
        res = run_all_forever(worker_futs) => {
            // Workers only return on a fatal error (e.g. the trouble-host bond table could not be
            // brought back in sync with bonds.json): stop the whole BLE host fail-closed.
            let msg = match res {
                Ok(()) => "BLE HID device workers stopped unexpectedly".to_string(),
                Err(e) => format!("BLE HID device worker failed: {e:#}"),
            };
            warn!("{msg}");
            runner_err = Some(msg);
        }
    }

    // Mark all BLE devices disconnected when the subsystem stops (and UhidDevice drops destroy /dev/uhid!)
    {
        let mut guard = status_lock.lock().await;
        for d in &mut guard.devices {
            d.connected = false;
            d.state = "stopped".into();
        }
        guard.recompute_summary();
        if let Some(ref shared) = live_status
            && let Ok(mut g) = shared.lock()
        {
            *g = guard.clone();
        }
    }

    if let Some(p) = &cfg.status_file {
        let _ = std::fs::remove_file(p);
    }
    if let Some(msg) = runner_err {
        bail!("{msg}");
    }
    Ok(())
}

async fn wait_shutdown(rx: &mut tokio::sync::watch::Receiver<bool>) {
    if *rx.borrow() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow() {
            return;
        }
    }
}

async fn update_device_status(
    status_lock: &tokio::sync::Mutex<BleUhidStatus>,
    live_status: Option<&Arc<std::sync::Mutex<BleUhidStatus>>>,
    status_path: Option<&Path>,
    idx: usize,
    f: impl FnOnce(&mut BleDeviceStatus),
) {
    let mut guard = status_lock.lock().await;
    if let Some(d) = guard.devices.get_mut(idx) {
        f(d);
    }
    guard.recompute_summary();
    write_status_file(status_path, &guard);
    if let Some(shared) = live_status
        && let Ok(mut g) = shared.lock()
    {
        *g = guard.clone();
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_hid_device_worker<'a, 'stack, C>(
    stack: &'a Stack<'stack, C, DefaultPacketPool>,
    central_lock: &tokio::sync::Mutex<Central<'a, C, DefaultPacketPool>>,
    dev_index: usize,
    target: BdAddr,
    target_addr: Address,
    device_name: &str,
    allow_keyboard: bool,
    initial_pair_allowed: bool,
    multi_device: bool,
    cfg: &BleHostConfig,
    bond_lock: &tokio::sync::Mutex<BondStore>,
    status_lock: &tokio::sync::Mutex<BleUhidStatus>,
    live_status: Option<&Arc<std::sync::Mutex<BleUhidStatus>>>,
) -> Result<()>
where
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
    let mut pairing_allowed = initial_pair_allowed;
    let target_str = target.to_string();

    loop {
        // A PairingComplete that trouble-host could not deliver (e.g. 2-slot connection event
        // queue overflow) leaves a peer IRK in RAM; resync before every connection attempt so a
        // stray entry can neither persist nor lock out the other bonded devices.
        {
            let bs = bond_lock.lock().await;
            resync_stack_bonds(stack, &bs)?;
        }
        update_device_status(
            status_lock,
            live_status,
            cfg.status_file.as_deref(),
            dev_index,
            |d| {
                d.connected = false;
                d.state = "scanning".into();
            },
        )
        .await;

        info!(%target, device_name, "Scanning / connecting to BLE HID device...");
        let conn_res = {
            let mut central = central_lock.lock().await;
            if multi_device {
                match tokio::time::timeout(Duration::from_secs(6), central.connect(&connect_cfg))
                    .await
                {
                    Ok(Ok(c)) => Ok(c),
                    Ok(Err(e)) => Err(format!("{e:?}")),
                    Err(_) => Err("scan window elapsed".into()),
                }
            } else {
                central.connect(&connect_cfg).await.map_err(|e| format!("{e:?}"))
            }
        };
        let conn = match conn_res {
            Ok(c) => c,
            Err(msg) => {
                debug!(%target, err = %msg, "BLE connect attempt deferred; retrying in 2s...");
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };

        update_device_status(
            status_lock,
            live_status,
            cfg.status_file.as_deref(),
            dev_index,
            |d| {
                d.state = "authenticating".into();
            },
        )
        .await;
        info!(%target, device_name, "BLE link established!");
        if let Err(e) = conn.set_bondable(pairing_allowed) {
            warn!(%target, "set_bondable failed: {e:?}");
        }
        if let Err(e) = conn.request_security() {
            warn!(%target, "request_security failed: {e:?}");
        }

        let (requires_auth, expected_bond) = {
            let bs = bond_lock.lock().await;
            let req_auth = bs.requires_auth_for(target_addr);
            let stored = bs
                .bonds
                .iter()
                .find(|b| b.identity.addr == target_addr)
                .cloned();
            (req_auth, stored)
        };
        let mut encrypted = false;
        let auth_res = tokio::time::timeout(Duration::from_secs(15), async {
            loop {
                match conn.next().await {
                    ConnectionEvent::BondLost => {
                        if !pairing_allowed {
                            warn!(
                                %target,
                                "SECURITY: BLE BondLost while not in --pair mode (possible spoof/downgrade) — disconnecting!"
                            );
                            conn.disconnect();
                            break;
                        }
                        debug!(%target, "BLE BondLost during authorized --pair mode");
                    }
                    ConnectionEvent::PairingComplete {
                        security_level,
                        bond,
                    } => {
                        if matches!(security_level, SecurityLevel::NoEncryption) {
                            warn!(%target, "SECURITY: Rejecting unencrypted BLE connection (NoEncryption)!");
                            conn.disconnect();
                            break;
                        }
                        if requires_auth
                            && !matches!(security_level, SecurityLevel::EncryptedAuthenticated)
                        {
                            warn!(%target, ?security_level, "SECURITY: Rejecting BLE security downgrade!");
                            conn.disconnect();
                            break;
                        }
                        if !pairing_allowed {
                            if bond.is_some() {
                                warn!(%target, "SECURITY: Rejecting unexpected new bond while not in --pair mode");
                                conn.disconnect();
                                break;
                            }
                            // Verify trouble-host did NOT fall back to unauthenticated NoBonding
                            // Just Works pairing AND no cross-device IRK could match this peer!
                            let bond_intact = expected_bond.as_ref().is_some_and(|exp| {
                                stack.with_bond_information(|bonds| {
                                    bonds.iter().all(|b| b.identity.irk.is_none())
                                        && bonds.iter().any(|b| {
                                            b.is_bonded
                                                && b.identity.addr == exp.identity.addr
                                                && b.ltk == exp.ltk
                                        })
                                })
                            });
                            if !bond_intact {
                                warn!(
                                    %target,
                                    "SECURITY: Rejecting BLE fallback unbonded pairing / LTK mismatch — disconnecting & restoring pinned bond!"
                                );
                                conn.disconnect();
                                break;
                            }
                        } else {
                            // In --pair mode only a real bond is acceptable: a non-bonding pairing
                            // would forward input from a key that is never persisted or re-verified.
                            let Some(new_bond) = bond else {
                                warn!(%target, "SECURITY: Rejecting non-bonding pairing in --pair mode — disconnecting!");
                                conn.disconnect();
                                break;
                            };
                            // CRITICAL: Prevent SMP IdentityAddressInformation (0x09) spoofing AND
                            // cross-device IRK forgery (trouble-host 0.8.0 resolve_address ignores
                            // AddrKind::RANDOM, letting a forged IRK hijack another bonded device!).
                            let mut bs = bond_lock.lock().await;
                            let irk_cross_matches = new_bond.identity.irk.is_some_and(|irk| {
                                bs.bonds.iter().any(|b| {
                                    b.identity.addr != target_addr
                                        && irk.resolve_address(&b.identity.addr.addr)
                                })
                            });
                            if new_bond.identity.addr != target_addr || irk_cross_matches {
                                warn!(
                                    %target,
                                    addr_mismatch = (new_bond.identity.addr != target_addr),
                                    irk_cross_matches,
                                    "SECURITY: Rejecting BLE SMP spoofed identity address or cross-device forged IRK — rolling back RAM bond & disconnecting!"
                                );
                                let _ = stack.remove_bond_information(new_bond.identity);
                                for b in &bs.bonds {
                                    let mut restored = b.clone();
                                    restored.identity.irk = None;
                                    let _ = stack.add_bond_information(restored);
                                }
                                conn.disconnect();
                                break;
                            }
                            // Always strip peer IRK before persisting and replace in trouble-host RAM
                            // using `sanitized_bond.identity` (irk=None) so removal matches strictly by
                            // `target_addr` and never via IRK resolution!
                            let mut sanitized_bond = new_bond.clone();
                            sanitized_bond.identity.irk = None;
                            let _ = stack.remove_bond_information(sanitized_bond.identity);
                            let _ = stack.add_bond_information(sanitized_bond.clone());
                            let prev_bonds = bs.bonds.clone();
                            // Replace by peer address: an IRK change must not leave a stale duplicate.
                            bs.bonds.retain(|b| b.identity.addr != sanitized_bond.identity.addr);
                            bs.bonds.push(sanitized_bond.clone());
                            if let Err(e) = save_bond_store(&cfg.bond_file, &bs) {
                                warn!("SECURITY: Failed saving new BLE bond file ({e}) — rolling back & disconnecting!");
                                // Roll back trouble-host's in-RAM bond table as well as the file side.
                                let _ = stack.remove_bond_information(sanitized_bond.identity);
                                for b in prev_bonds.iter().filter(|b| b.identity.addr == sanitized_bond.identity.addr) {
                                    let mut restored = b.clone();
                                    restored.identity.irk = None;
                                    let _ = stack.add_bond_information(restored);
                                }
                                bs.bonds = prev_bonds;
                                conn.disconnect();
                                break;
                            }
                            // One pairing per --pair session: later connections must use the bond.
                            pairing_allowed = false;
                            let _ = conn.set_bondable(false);
                        }
                        info!(%target, ?security_level, "BLE SMP encryption verified!");
                        encrypted = true;
                        break;
                    }
                    ConnectionEvent::PairingFailed(err) => {
                        warn!(%target, ?err, "BLE SMP pairing failed");
                        update_device_status(
                            status_lock,
                            live_status,
                            cfg.status_file.as_deref(),
                            dev_index,
                            |d| d.state = format!("auth_failed: {err:?}"),
                        )
                        .await;
                        conn.disconnect();
                        break;
                    }
                    ConnectionEvent::Disconnected { reason } => {
                        warn!(%target, ?reason, "BLE peer disconnected during security setup");
                        break;
                    }
                    ConnectionEvent::RequestConnectionParams(_) => {
                        debug!(%target, "Deferring unauthenticated RequestConnectionParams before SMP encryption");
                    }
                    _ => {
                        // Never Debug-print ConnectionEvent: `Encrypted { bond: Some(..) }` carries
                        // the LTK, whose type derives Debug.
                        debug!(%target, "Ignoring other connection event during security setup");
                    }
                }
            }
        })
        .await;
        if auth_res.is_err() {
            warn!(%target, "Timed out after 15s waiting for BLE SMP authentication");
            update_device_status(
                status_lock,
                live_status,
                cfg.status_file.as_deref(),
                dev_index,
                |d| d.state = "auth_timeout".into(),
            )
            .await;
        }

        if !encrypted {
            conn.disconnect();
            drop(conn);
            // Bring trouble-host RAM back to exactly the persisted (IRK-stripped) bond set: undoes
            // fallback-pairing eviction, partial rollbacks, and bonds stored by trouble-host whose
            // PairingComplete event was never observed.
            {
                let bs = bond_lock.lock().await;
                resync_stack_bonds(stack, &bs)?;
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        if let Err(e) = run_hogp_session(
            stack,
            &conn,
            dev_index,
            target,
            &target_str,
            device_name,
            allow_keyboard,
            requires_auth,
            cfg,
            bond_lock,
            status_lock,
            live_status,
        )
        .await
        {
            warn!(%target, "HOGP session ended: {e}");
            update_device_status(
                status_lock,
                live_status,
                cfg.status_file.as_deref(),
                dev_index,
                |d| {
                    d.state = format!("error: {e}");
                    d.connected = false;
                },
            )
            .await;
        }

        info!(%target, "BLE HID reconnecting in 1s...");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn security_level_satisfies(level: SecurityLevel, requires_auth: bool) -> bool {
    match level {
        SecurityLevel::NoEncryption => false,
        SecurityLevel::Encrypted => !requires_auth,
        SecurityLevel::EncryptedAuthenticated => true,
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_hogp_session<'a, 'stack, C>(
    stack: &'a Stack<'stack, C, DefaultPacketPool>,
    conn: &Connection<'a, DefaultPacketPool>,
    dev_index: usize,
    target: BdAddr,
    target_str: &str,
    device_name: &str,
    allow_keyboard: bool,
    requires_auth: bool,
    cfg: &BleHostConfig,
    bond_lock: &tokio::sync::Mutex<BondStore>,
    status_lock: &tokio::sync::Mutex<BleUhidStatus>,
    live_status: Option<&Arc<std::sync::Mutex<BleUhidStatus>>>,
) -> Result<()>
where
    C: Controller,
{
    let client = GattClient::<C, DefaultPacketPool, 16>::new(stack, conn)
        .await
        .map_err(|e| anyhow!("GattClient::new failed: {e:?}"))?;

    let conn_monitor = async {
        loop {
            match conn.next().await {
                ConnectionEvent::Disconnected { reason } => {
                    info!(%target, ?reason, "BLE HID peripheral disconnected");
                    break;
                }
                ConnectionEvent::BondLost => {
                    warn!(%target, "SECURITY: BLE BondLost mid-session — tearing down /dev/uhid!");
                    conn.disconnect();
                    break;
                }
                ConnectionEvent::PairingComplete {
                    security_level,
                    bond,
                } => {
                    // Any mid-session re-pairing/re-encryption that drops security, introduces an
                    // unbonded key, or alters our pinned bond triggers immediate /dev/uhid teardown!
                    if !security_level_satisfies(security_level, requires_auth) || bond.is_some() {
                        warn!(%target, ?security_level, "SECURITY: Unexpected/downgraded BLE PairingComplete mid-session — tearing down /dev/uhid!");
                        conn.disconnect();
                        break;
                    }
                    let still_valid = {
                        let bs = bond_lock.lock().await;
                        let target_addr_check = bs.bonds.iter().find(|b| {
                            b.identity.addr.addr.raw() == target.0
                        });
                        target_addr_check.is_some_and(|exp| {
                            let auth_ok = !matches!(exp.security_level, SecurityLevel::EncryptedAuthenticated)
                                || matches!(security_level, SecurityLevel::EncryptedAuthenticated);
                            auth_ok
                                && stack.with_bond_information(|bonds| {
                                    bonds.iter().any(|b| {
                                        b.is_bonded
                                            && b.identity.addr == exp.identity.addr
                                            && b.ltk == exp.ltk
                                    })
                                })
                        })
                    };
                    if !still_valid {
                        warn!(%target, "SECURITY: Mid-session BLE bond/LTK verification failed — tearing down /dev/uhid!");
                        conn.disconnect();
                        break;
                    }
                }
                ConnectionEvent::PairingFailed(err) => {
                    warn!(%target, ?err, "SECURITY: BLE SMP failure mid-session — tearing down /dev/uhid!");
                    conn.disconnect();
                    break;
                }
                ConnectionEvent::RequestConnectionParams(req) => {
                    let _ = req.accept(None, stack).await;
                }
                _ => {}
            }
        }
    };

    // Run `conn_monitor` concurrently across BOTH GATT discovery AND live HID forwarding so
    // trouble-host's 2-slot ConnectionEvent channel can never overflow and drop security events!
    let hogp_body = async {
        let res = async {
            let (rmap_buf, control_point_char, listeners) =
                tokio::time::timeout(Duration::from_secs(15), async {
                    // PnP ID is informational only: it is NEVER passed to /dev/uhid, because the
                    // kernel binds specialised HID drivers by vendor/product (driver-selection bypass).
                    if let Some((vendor, product, version)) = read_pnp_id(&client).await {
                        info!(
                            %target,
                            vendor = format_args!("0x{:04x}", vendor),
                            product = format_args!("0x{:04x}", product),
                            version = format_args!("0x{:04x}", version),
                            "HID device PnP ID (informational; not forwarded to UHID)"
                        );
                    }

                    let hid_services = client
                        .services_by_uuid(&Uuid::new_short(UUID_HID_SERVICE))
                        .await
                        .map_err(|e| anyhow!("Failed discovering HID service 0x1812: {e:?}"))?;
                    let hid_service = hid_services
                        .first()
                        .ok_or_else(|| anyhow!("Peripheral does not expose HID Service 0x1812"))?
                        .clone();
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
                                info!(%target, handle = ch.handle, report_id, "Subscribed to HID Input Report");
                                listeners.push((report_id, listener));
                            }
                            Err(e) => {
                                warn!(%target, handle = ch.handle, "Failed subscribing to HID Report: {e:?}");
                            }
                        }
                    }

                    Ok::<_, anyhow::Error>((rmap_buf, control_point_char, listeners))
                })
                .await
                .map_err(|_| anyhow!("Timed out after 15s during BLE GATT HID discovery"))??;

            let rmap_len = rmap_buf.len();
            // Mouse-only (default): the peripheral's descriptor never reaches the kernel. We only parse
            // it to locate pointer fields, register the fixed canonical mouse descriptor, and re-encode
            // every report. `--allow-keyboard` is an explicit opt-in to raw descriptor pass-through.
            let translator = if allow_keyboard {
                validate_report_map(&rmap_buf)
                    .with_context(|| format!("SECURITY: Rejected HID Report Map for {target_str}"))?;
                None
            } else {
                let t = MouseTranslator::from_report_map(&rmap_buf)
                    .with_context(|| format!("SECURITY: Rejected HID Report Map for {target_str}"))?;
                Some(Arc::new(std::sync::Mutex::new(t)))
            };
            let uhid_report_map: &[u8] = if translator.is_some() {
                CANONICAL_MOUSE_REPORT_MAP
            } else {
                &rmap_buf
            };

            let rmap_hash = report_map_sha256(&rmap_buf);
            {
                let mut bs = bond_lock.lock().await;
                match bs.device_pin(target_str) {
                    Some(pinned) => {
                        if pinned != rmap_hash {
                            bail!(
                                "SECURITY: HID Report Map SHA-256 MISMATCH for {target_str}! Expected {pinned}, got {rmap_hash}."
                            );
                        }
                        info!(%target, sha256 = %rmap_hash, bytes = rmap_len, "Verified pinned HID Report Map SHA-256");
                    }
                    None => {
                        info!(%target, sha256 = %rmap_hash, bytes = rmap_len, "Pinning HID Report Map SHA-256 (TOFU)");
                        bs.set_device_pin(target_str, rmap_hash.clone());
                        if let Err(e) = save_bond_store(&cfg.bond_file, &bs) {
                            // Fail closed: revert in-memory TOFU pin if persistence fails!
                            for d in &mut bs.devices {
                                if d.addr.eq_ignore_ascii_case(target_str) {
                                    d.report_map_sha256 = None;
                                }
                            }
                            if let Some(first) = bs.devices.first()
                                && first.addr.eq_ignore_ascii_case(target_str)
                            {
                                bs.report_map_sha256 = None;
                            }
                            bail!("SECURITY: Failed persisting TOFU HID Report Map pin to {}: {e}", cfg.bond_file.display());
                        }
                    }
                }
            }

            if listeners.is_empty() {
                bail!("No subscribable HID Input Reports found");
            }
            // Re-verify live connection security level right before creating /dev/uhid:
            // trouble-host may downgrade `security_level` to NoEncryption silently in multi-device mode!
            let live_sec = conn
                .security_level()
                .map_err(|e| anyhow!("Failed reading BLE security level before UHID: {e:?}"))?;
            if !security_level_satisfies(live_sec, requires_auth) {
                conn.disconnect();
                bail!("SECURITY: BLE link encryption dropped ({live_sec:?}) before UHID creation");
            }
            if let Some(cp) = &control_point_char {
                let _ = client.write_characteristic_without_response(cp, &[0x01]).await;
            }

            let uhid = Arc::new(
                UhidDevice::create(
                    &cfg.uhid_path,
                    &UhidConfig {
                        name: device_name,
                        phys: "ble-nexum",
                        uniq: target_str,
                        vendor: NEUTRAL_UHID_VENDOR,
                        product: NEUTRAL_UHID_PRODUCT,
                        version: NEUTRAL_UHID_VERSION,
                        country: 0,
                        report_map: uhid_report_map,
                    },
                )
                .await?,
            );

            let initial_reports = {
                let mut guard = status_lock.lock().await;
                let count = if let Some(d) = guard.devices.get_mut(dev_index) {
                    d.connected = true;
                    d.state = "connected".into();
                    d.report_map_sha256 = Some(rmap_hash);
                    d.reports_forwarded
                } else {
                    0
                };
                guard.recompute_summary();
                write_status_file(cfg.status_file.as_deref(), &guard);
                if let Some(shared) = live_status
                    && let Ok(mut g) = shared.lock()
                {
                    *g = guard.clone();
                }
                count
            };

            info!(
                %target,
                name = %device_name,
                reports = listeners.len(),
                mouse_only = !allow_keyboard,
                "Linux /dev/uhid BLE HID device LIVE (ZERO bluetooth.ko!)"
            );

            let report_counter = Arc::new(AtomicU64::new(initial_reports));
            let mut futs = Vec::new();
            for (report_id, mut listener) in listeners {
                let uhid_clone = Arc::clone(&uhid);
                let translator_clone = translator.clone();
                let counter_clone = Arc::clone(&report_counter);
                let status_path = cfg.status_file.clone();
                futs.push(async move {
                    loop {
                        let data = listener.next().await;
                        // Gate EVERY HID report on live link encryption (defends against multi-device
                        // trouble-host EncryptionChange(OFF) not emitting a ConnectionEvent!).
                        match conn.security_level() {
                            Ok(sec) if security_level_satisfies(sec, requires_auth) => {}
                            other => {
                                warn!(
                                    %target,
                                    ?other,
                                    "SECURITY: BLE link encryption lost mid-session — dropping HID report & tearing down /dev/uhid!"
                                );
                                conn.disconnect();
                                break;
                            }
                        }
                        let bytes = data.as_ref();
                        trace!(%target, report_id, len = bytes.len(), "BLE HID Input Report -> /dev/uhid");
                        let sent = match &translator_clone {
                            Some(t) => {
                                let canonical = t
                                    .lock()
                                    .map(|mut t| t.translate(report_id, bytes))
                                    .unwrap_or(None);
                                match canonical {
                                    Some(report) => uhid_clone.send_input_report(0, &report).await,
                                    None => continue,
                                }
                            }
                            None => uhid_clone.send_input_report(report_id, bytes).await,
                        };
                        if let Err(e) = sent {
                            warn!(%target, "UHID_INPUT2 failed: {e}");
                            break;
                        }
                        let count = counter_clone.fetch_add(1, Ordering::Relaxed) + 1;
                        if count == 1 || count.is_multiple_of(100) {
                            update_device_status(
                                status_lock,
                                live_status,
                                status_path.as_deref(),
                                dev_index,
                                |d| d.reports_forwarded = count,
                            )
                            .await;
                        }
                    }
                });
            }

            let all_reports = drive_all(futs);
            all_reports.await;
            let final_reports = report_counter.load(Ordering::Relaxed);
            update_device_status(
                status_lock,
                live_status,
                cfg.status_file.as_deref(),
                dev_index,
                |d| {
                    d.connected = false;
                    d.reports_forwarded = final_reports;
                },
            )
            .await;
            Ok::<(), anyhow::Error>(())
        }
        .await;
        // Always drop the link when the session ends: on rejection (bad/unpinned report map,
        // discovery timeout, UHID failure) or when report forwarding stops. Otherwise
        // `client.task()` keeps the join alive until the peer chooses to leave.
        if let Err(e) = &res {
            warn!(%target, "Disconnecting BLE HID peer after session error: {e:#}");
        }
        conn.disconnect();
        res
    };

    let session_res = join(client.task(), async {
        match embassy_futures::select::select(conn_monitor, hogp_body).await {
            embassy_futures::select::Either::First(()) => {
                conn.disconnect();
                Ok(())
            }
            embassy_futures::select::Either::Second(r) => r,
        }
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

/// Poll all workers concurrently. Resolves with the first worker error (fail-closed), or `Ok(())`
/// once every worker has returned `Ok(())`.
async fn run_all_forever<F: std::future::Future<Output = Result<()>>>(futs: Vec<F>) -> Result<()> {
    let mut pinned: Vec<Option<std::pin::Pin<Box<F>>>> =
        futs.into_iter().map(|f| Some(Box::pin(f))).collect();
    std::future::poll_fn(|cx| {
        let mut any_pending = false;
        for slot in &mut pinned {
            if let Some(f) = slot {
                match f.as_mut().poll(cx) {
                    std::task::Poll::Ready(Err(e)) => return std::task::Poll::Ready(Err(e)),
                    std::task::Poll::Ready(Ok(())) => *slot = None,
                    std::task::Poll::Pending => any_pending = true,
                }
            }
        }
        if any_pending {
            std::task::Poll::Pending
        } else {
            std::task::Poll::Ready(Ok(()))
        }
    })
    .await
}

fn sanitized_bond(b: &BondInformation) -> BondInformation {
    let mut r = b.clone();
    r.identity.irk = None;
    r
}

/// True iff trouble-host's RAM bond table equals the persisted bond set with every IRK stripped,
/// comparing complete records (LTK, identity, is_bonded, security_level and, with
/// `legacy-pairing`, EDIV/Rand/key length).
fn stack_bonds_in_sync(ram: &[BondInformation], persisted: &[BondInformation]) -> bool {
    let expected: Vec<BondInformation> = persisted.iter().map(sanitized_bond).collect();
    ram.len() == expected.len()
        && expected.iter().all(|e| ram.contains(e))
        && ram.iter().all(|r| expected.contains(r))
}

/// Make trouble-host's RAM bond table exactly the persisted, IRK-stripped bond set.
///
/// MUST stay synchronous (no `.await`): the runner and all workers are polled from one task, so a
/// synchronous resync is atomic with respect to them and no reconnect can observe a partial table.
/// Only rewrites on drift so normal reconnects do not churn the controller resolving list. Any
/// failure is returned so the caller can stop the BLE host instead of running with a partial table.
fn resync_stack_bonds<C: Controller>(
    stack: &Stack<'_, C, DefaultPacketPool>,
    bs: &BondStore,
) -> Result<()> {
    if stack.with_bond_information(|ram| stack_bonds_in_sync(ram, &bs.bonds)) {
        return Ok(());
    }
    // An empty table is the initial load at startup, not drift.
    if stack.with_bond_information(|ram| !ram.is_empty()) {
        warn!("SECURITY: trouble-host bond table drifted from the bond file — resyncing");
    }
    // Always remove the FIRST entry by its own identity: trouble-host's `match_identity` also
    // matches via IRK resolution, so removing by an arbitrary identity could hit a different entry.
    let max_iters = stack.with_bond_information(|ram| ram.len()) + 1;
    for _ in 0..max_iters {
        let Some(id) = stack.with_bond_information(|ram| ram.first().map(|b| b.identity)) else {
            break;
        };
        stack
            .remove_bond_information(id)
            .map_err(|e| anyhow!("removing bond from trouble-host RAM failed: {e:?}"))?;
    }
    if stack.with_bond_information(|ram| !ram.is_empty()) {
        bail!("trouble-host bond table could not be cleared during resync");
    }
    for b in &bs.bonds {
        stack
            .add_bond_information(sanitized_bond(b))
            .map_err(|e| anyhow!("restoring bond into trouble-host RAM failed: {e:?}"))?;
    }
    if !stack.with_bond_information(|ram| stack_bonds_in_sync(ram, &bs.bonds)) {
        bail!("trouble-host bond table does not match the bond file after resync");
    }
    Ok(())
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_bond(last: u8, ltk: u128, irk: Option<u128>) -> BondInformation {
        BondInformation::new(
            Identity {
                addr: Address::random([0xc0, 0x11, 0x22, 0x33, 0x44, last]),
                irk: irk.map(|k| IdentityResolvingKey(std::num::NonZeroU128::new(k).unwrap())),
            },
            LongTermKey::new(ltk),
            SecurityLevel::EncryptedAuthenticated,
            true,
        )
    }

    #[test]
    fn bond_sync_detects_stray_irk_extra_missing_and_changed_records() {
        let persisted = vec![test_bond(1, 0xaa, None), test_bond(2, 0xbb, None)];
        // Persisted bonds that still carry an IRK compare equal to their stripped RAM form.
        let persisted_with_irk = vec![test_bond(1, 0xaa, Some(7)), test_bond(2, 0xbb, None)];
        let ram_ok = vec![test_bond(2, 0xbb, None), test_bond(1, 0xaa, None)];
        assert!(stack_bonds_in_sync(&ram_ok, &persisted));
        assert!(stack_bonds_in_sync(&ram_ok, &persisted_with_irk));

        // Stray bond stored by trouble-host whose PairingComplete was never observed.
        let mut ram_stray = ram_ok.clone();
        ram_stray.push(test_bond(3, 0xcc, Some(9)));
        assert!(!stack_bonds_in_sync(&ram_stray, &persisted));
        // IRK left on an otherwise matching entry.
        let ram_irk = vec![test_bond(1, 0xaa, Some(9)), test_bond(2, 0xbb, None)];
        assert!(!stack_bonds_in_sync(&ram_irk, &persisted));
        // Missing entry, changed LTK, changed security level.
        assert!(!stack_bonds_in_sync(&ram_ok[..1], &persisted));
        let ram_ltk = vec![test_bond(1, 0xab, None), test_bond(2, 0xbb, None)];
        assert!(!stack_bonds_in_sync(&ram_ltk, &persisted));
        let mut ram_level = ram_ok.clone();
        ram_level[0].security_level = SecurityLevel::Encrypted;
        assert!(!stack_bonds_in_sync(&ram_level, &persisted));
    }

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

        let legacy = ini.replace("EDiv=0", "EDiv=42");
        assert!(import_bluez_bond_text(&legacy, Some(peer)).is_err());

        let spoofed = ini.replace("Name=ERGO M575", "Name=Mouse\x1b[31m\u{202E}Evil\x07");
        let sanitized_store = import_bluez_bond_text(&spoofed, Some(peer)).unwrap();
        assert_eq!(
            sanitized_store.device_name.as_deref(),
            Some("Mouse[31mEvil (Rust BLE)")
        );

        let weak = ini.replace("EncSize=16", "EncSize=7");
        assert!(import_bluez_bond_text(&weak, Some(peer)).is_err());

        // SMP key types: 4 = P-256 debug key, 0/1 = legacy; missing/garbage fields are hard errors.
        let debug_key = ini.replace("Authenticated=2", "Authenticated=4");
        assert!(import_bluez_bond_text(&debug_key, Some(peer)).is_err());
        let legacy_type = ini.replace("Authenticated=2", "Authenticated=1");
        assert!(import_bluez_bond_text(&legacy_type, Some(peer)).is_err());
        let missing_auth = ini.replace("Authenticated=2\n", "");
        assert!(import_bluez_bond_text(&missing_auth, Some(peer)).is_err());
        let garbage_rand = ini.replace("Rand=0", "Rand=zero");
        assert!(import_bluez_bond_text(&garbage_rand, Some(peer)).is_err());
        let authenticated = ini.replace("Authenticated=2", "Authenticated=3");
        assert!(matches!(
            import_bluez_bond_text(&authenticated, Some(peer)).unwrap().bonds[0].security_level,
            SecurityLevel::EncryptedAuthenticated
        ));

        // Fields from a second LTK section must not leak into the chosen one.
        let mixed = format!("{ini}\n[SlaveLongTermKey]\nKey=FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF\nEDiv=42\nRand=7\n");
        let mixed_store = import_bluez_bond_text(&mixed, Some(peer)).unwrap();
        assert_eq!(
            mixed_store.bonds[0].ltk.to_le_bytes(),
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]
        );
    }

    #[test]
    fn multi_device_bond_store_migrates_legacy_and_enforces_per_device_policy() {
        let mouse_ini = r#"
[General]
Name=ERGO M575
AddressType=static
[PeripheralLongTermKey]
Key=0102030405060708090A0B0C0D0E0F10
Authenticated=2
EncSize=16
EDiv=0
Rand=0
"#;
        let kbd_ini = r#"
[General]
Name=HHKB Studio
AddressType=static
[PeripheralLongTermKey]
Key=1112131415161718191A1B1C1D1E1F20
Authenticated=3
EncSize=16
EDiv=0
Rand=0
"#;
        let mouse_mac = BdAddr::parse("C8:D0:E6:38:F0:2C").unwrap();
        let kbd_mac = BdAddr::parse("D1:22:33:44:55:66").unwrap();

        let mut legacy_store = import_bluez_bond_text(mouse_ini, Some(mouse_mac)).unwrap();
        legacy_store.devices.clear();
        legacy_store.report_map_sha256 = Some("deadbeef".into());

        let kbd_imported = import_bluez_bond_text(kbd_ini, Some(kbd_mac)).unwrap();
        let mut merged = merge_imported_bond(Some(legacy_store), kbd_imported, true).unwrap();
        assert_eq!(merged.devices.len(), 2);
        assert_eq!(merged.bonds.len(), 2);
        assert!(!merged.devices[0].allow_keyboard);
        assert_eq!(merged.device_pin("C8:D0:E6:38:F0:2C").as_deref(), Some("deadbeef"));
        assert!(merged.devices[1].allow_keyboard);
        merged.set_device_pin("D1:22:33:44:55:66", "cafebabe".into());
        assert_eq!(merged.device_pin("D1:22:33:44:55:66").as_deref(), Some("cafebabe"));
    }
}
