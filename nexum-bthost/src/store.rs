//! Hardened `0600` device & link-key store for `nexum-bthost` with BlueZ `[LinkKey]` importer.
//!
//! Security invariants:
//! - Enforces Secure Simple Pairing (SSP) link key types on BOTH `load()` and `upsert()`.
//! - Wraps link key material in `SecretLinkKeyHex` (`Drop { zeroize() }` + redacted `Debug`).
//! - Uses `O_NOFOLLOW`, 64 KiB size cap, and `mode & 0o077 == 0` check on `load()`.
//! - Uses `O_CREAT | O_EXCL | O_NOFOLLOW` with unpredictable temp suffix, `0600` mode,
//!   error cleanup, atomic `rename()`, and parent directory `fsync()` on `save()`.

use anyhow::{Context, Result, anyhow, bail};
use nexum_bt::firewall::BdAddr;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_STORE_PATH: &str = "/var/lib/nexum-bthost/devices.json";
pub const MAX_PAIRED_DEVICES: usize = 32;
const MAX_STORE_FILE_BYTES: u64 = 65_536;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Permitted BR/EDR SSP Link Key types (rejecting legacy Combination/Unit keys 0x00..0x02):
/// - `0x04`: Unauthenticated Combination Key generated from P-192
/// - `0x05`: Authenticated Combination Key generated from P-192
/// - `0x07`: Unauthenticated Combination Key generated from P-256 (Secure Connections)
/// - `0x08`: Authenticated Combination Key generated from P-256 (Secure Connections)
pub fn is_safe_ssp_link_key_type(key_type: u8) -> bool {
    matches!(key_type, 0x04 | 0x05 | 0x07 | 0x08)
}

/// Returns `true` for P-256 Secure Connections link key types (`0x07`/`0x08`), which MUST
/// enforce AES-CCM encryption (`EncryptionChange.enabled == 0x02`) to prevent BIAS downgrade.
pub fn is_secure_connections_key_type(key_type: u8) -> bool {
    matches!(key_type, 0x07 | 0x08)
}

/// Zeroized-on-drop, Debug-redacted wrapper for a 32-hex-char BR/EDR Link Key.
#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretLinkKeyHex(String);

impl SecretLinkKeyHex {
    pub fn new(hex: String) -> Self {
        Self(hex)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretLinkKeyHex {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for SecretLinkKeyHex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PairedClassicDevice {
    pub addr: String,
    pub name: String,
    /// 16-byte BR/EDR Link Key hex-encoded (HCI wire order; redacted in Debug & zeroized on Drop).
    pub link_key_hex: SecretLinkKeyHex,
    /// HCI Link Key Type (0x04/0x05/0x07/0x08).
    pub key_type: u8,
    #[serde(default = "default_true")]
    pub allow_a2dp: bool,
    #[serde(default = "default_true")]
    pub allow_avrcp: bool,
    #[serde(default = "default_true")]
    pub allow_hfp: bool,
    #[serde(default)]
    pub auto_connect: bool,
}

fn default_true() -> bool {
    true
}

impl PairedClassicDevice {
    pub fn parsed_addr(&self) -> Result<BdAddr> {
        BdAddr::parse(&self.addr).map_err(|e| anyhow!("{e}"))
    }

    /// Decode the 16-byte BR/EDR Link Key in HCI wire byte order (LSB first).
    pub fn link_key_bytes(&self) -> Result<Zeroizing<[u8; 16]>> {
        parse_hex_16(self.link_key_hex.as_str())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DeviceStore {
    #[serde(default)]
    pub devices: Vec<PairedClassicDevice>,
}

impl DeviceStore {
    pub fn load(path: &Path) -> Result<Self> {
        let mut opts = OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = match opts.open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(e) => {
                return Err(e)
                    .with_context(|| format!("Failed opening device store {}", path.display()));
            }
        };
        let meta = file.metadata()?;
        if !meta.is_file() {
            bail!(
                "Refusing non-regular device store {} (FIFO/symlink/device rejected)",
                path.display()
            );
        }
        if meta.len() > MAX_STORE_FILE_BYTES {
            bail!(
                "Refusing oversized device store {} ({} bytes > {MAX_STORE_FILE_BYTES})",
                path.display(),
                meta.len()
            );
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let euid = unsafe { libc::geteuid() };
            if meta.uid() != euid {
                bail!(
                    "Refusing device store {} owned by UID {} (expected current euid {euid})",
                    path.display(),
                    meta.uid()
                );
            }
            let mode = meta.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                bail!(
                    "Refusing device store {} with insecure permissions {:04o} (must be 0600)",
                    path.display(),
                    mode
                );
            }
        }

        let mut txt = Zeroizing::new(String::new());
        file.take(MAX_STORE_FILE_BYTES + 1)
            .read_to_string(&mut txt)
            .with_context(|| format!("Failed reading device store {}", path.display()))?;
        let mut store: Self = serde_json::from_str(&txt)
            .with_context(|| format!("Invalid JSON in device store {}", path.display()))?;

        // Validate every loaded entry against SSP policy, valid MAC, and valid key length
        for d in &mut store.devices {
            d.name = sanitize_name(&d.name);
            let _ = d.parsed_addr()?;
            let _ = d.link_key_bytes()?;
            if !is_safe_ssp_link_key_type(d.key_type) {
                bail!(
                    "Refusing device {} with insecure legacy key_type 0x{:02x} in {}",
                    d.addr,
                    d.key_type,
                    path.display()
                );
            }
        }
        if store.devices.len() > MAX_PAIRED_DEVICES {
            store.devices.truncate(MAX_PAIRED_DEVICES);
        }
        Ok(store)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.is_dir()
        {
            std::fs::create_dir_all(parent)?;
        }
        let json = Zeroizing::new(serde_json::to_string_pretty(self)?);
        let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let tmp = path.with_extension(format!("tmp.{}.{}.{}", std::process::id(), seq, nanos));

        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let write_res = (|| -> Result<()> {
            let mut f = opts
                .open(&tmp)
                .with_context(|| format!("Failed creating temp store {}", tmp.display()))?;
            f.write_all(json.as_bytes())?;
            f.sync_all()?;
            Ok(())
        })();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e).with_context(|| format!("Failed atomically replacing {}", path.display()));
        }
        // Fsync parent directory so the rename is crash-durable
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        Ok(())
    }

    pub fn find_by_addr(&self, addr: BdAddr) -> Option<&PairedClassicDevice> {
        let s = addr.to_string();
        self.devices
            .iter()
            .find(|d| d.addr.eq_ignore_ascii_case(&s))
    }

    pub fn upsert(&mut self, mut dev: PairedClassicDevice) -> Result<()> {
        dev.name = sanitize_name(&dev.name);
        let _ = dev.parsed_addr()?;
        let _ = dev.link_key_bytes()?;
        if !is_safe_ssp_link_key_type(dev.key_type) {
            bail!(
                "Refusing insecure legacy BR/EDR link key type 0x{:02x} (SSP required)",
                dev.key_type
            );
        }
        if let Some(existing) = self
            .devices
            .iter_mut()
            .find(|d| d.addr.eq_ignore_ascii_case(&dev.addr))
        {
            *existing = dev;
        } else {
            if self.devices.len() >= MAX_PAIRED_DEVICES {
                bail!("Device store full (max {MAX_PAIRED_DEVICES} paired devices)");
            }
            self.devices.push(dev);
        }
        Ok(())
    }

    pub fn remove(&mut self, addr: BdAddr) -> bool {
        let s = addr.to_string();
        let before = self.devices.len();
        self.devices.retain(|d| !d.addr.eq_ignore_ascii_case(&s));
        self.devices.len() != before
    }
}

/// Sanitize an untrusted Bluetooth device name by stripping control chars and BiDi overrides.
pub fn sanitize_name(raw: &str) -> String {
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
        "Bluetooth Audio Device".to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn parse_hex_16(s: &str) -> Result<Zeroizing<[u8; 16]>> {
    let s = s.trim();
    if !s.is_ascii() || s.len() != 32 {
        bail!(
            "Expected 32 ASCII hex chars for 128-bit link key, got {} bytes",
            s.len()
        );
    }
    let mut out = Zeroizing::new([0u8; 16]);
    for (i, pair) in s.as_bytes().chunks_exact(2).enumerate() {
        let hex_pair = std::str::from_utf8(pair).context("Invalid ASCII hex")?;
        out[i] = u8::from_str_radix(hex_pair, 16)
            .with_context(|| format!("Invalid hex at byte {i}"))?;
    }
    Ok(out)
}

pub fn encode_hex_16(bytes: &[u8; 16]) -> SecretLinkKeyHex {
    let mut s = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{b:02X}");
    }
    SecretLinkKeyHex::new(s)
}

/// Parse a BlueZ `/var/lib/bluetooth/<ADAPTER>/<PEER>/info` Classic BR/EDR `[LinkKey]` entry.
pub fn import_bluez_classic_ini(ini: &str, peer_mac: BdAddr) -> Result<PairedClassicDevice> {
    let mut section = String::new();
    let mut name: Option<String> = None;
    let mut key_hex: Option<Zeroizing<String>> = None;
    let mut key_type: Option<u8> = None;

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
        match section.as_str() {
            "General" if k.trim() == "Name" => name = Some(v.trim().to_string()),
            "LinkKey" => match k.trim() {
                "Key" => key_hex = Some(Zeroizing::new(v.trim().to_string())),
                "Type" => key_type = v.trim().parse::<u8>().ok(),
                _ => {}
            },
            _ => {}
        }
    }

    let raw_hex = key_hex.ok_or_else(|| anyhow!("No [LinkKey] Key= found in BlueZ info file"))?;
    let kt = key_type.unwrap_or(0);
    if !is_safe_ssp_link_key_type(kt) {
        bail!("Refusing BlueZ [LinkKey] with legacy/non-SSP Type={kt} (require SSP 4/5/7/8)");
    }

    let mut be_bytes = parse_hex_16(&raw_hex)?;
    // BlueZ writes BR/EDR LinkKey in big-endian; HCI Link_Key_Request_Reply takes little-endian!
    be_bytes.reverse();
    let wire_hex = encode_hex_16(&be_bytes);

    Ok(PairedClassicDevice {
        addr: peer_mac.to_string(),
        name: sanitize_name(name.as_deref().unwrap_or("Bluetooth Headphones")),
        link_key_hex: wire_hex,
        key_type: kt,
        allow_a2dp: true,
        allow_avrcp: true,
        allow_hfp: true,
        auto_connect: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imports_bluez_classic_link_key_reverses_endianness_redacts_debug_and_rejects_utf8_panic() {
        let ini = r#"
[General]
Name=WH-1000XM5

[LinkKey]
Key=00112233445566778899AABBCCDDEEFF
Type=7
PINLength=0
"#;
        let mac = BdAddr::parse("14:3F:A6:11:22:33").unwrap();
        let dev = import_bluez_classic_ini(ini, mac).unwrap();
        assert_eq!(dev.key_type, 7);
        assert!(is_secure_connections_key_type(dev.key_type));
        assert_eq!(
            *dev.link_key_bytes().unwrap(),
            [
                0xFF, 0xEE, 0xDD, 0xCC, 0xBB, 0xAA, 0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22,
                0x11, 0x00
            ]
        );
        // Debug output MUST NEVER leak plaintext link key!
        let dbg = format!("{dev:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("FFEEDDCC"));

        // Legacy Combination Key (Type=0) must be rejected
        let legacy = ini.replace("Type=7", "Type=0");
        assert!(import_bluez_classic_ini(&legacy, mac).is_err());

        // Adversarial UTF-8 32-byte non-ASCII string MUST return Err cleanly (no char-boundary panic!)
        let non_ascii_32b = format!("€{}", "0".repeat(29));
        assert_eq!(non_ascii_32b.len(), 32);
        assert!(parse_hex_16(&non_ascii_32b).is_err());

        // BiDi & control char sanitization
        assert_eq!(sanitize_name("Sony\x1b[31m\u{202E}Evil\n"), "Sony[31mEvil");
    }
}
