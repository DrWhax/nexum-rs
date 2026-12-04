//! Shared JSON-over-Unix-socket IPC protocol and saved Wi-Fi profile store for `nexum-wifi`
//! and `nexum-tray`.
//!
//! Passphrases are stored ONLY in the `0600` profiles file (`nexum-wifi:nexum-wifi`) and are NEVER
//! echoed back in status snapshots or logs.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use tracing::error;
use zeroize::Zeroize;

pub const DEFAULT_WIFI_CONTROL_SOCKET: &str = "/run/nexum-wifi/control.sock";
pub const DEFAULT_WIFI_STATUS_FILE: &str = "/run/nexum-wifi/status.json";
pub const DEFAULT_WIFI_PROFILES_FILE: &str = "/var/lib/nexum-wifi/profiles.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiApInfo {
    pub ssid: String,
    pub bssid: String,
    pub channel: u8,
    pub is_5ghz: bool,
    pub rssi_dbm: i8,
    pub security: String,
    pub wifi6_he: bool,
    pub saved: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiDaemonStatus {
    pub state: String,
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
    pub channel: Option<u8>,
    pub band: Option<String>,
    #[serde(default)]
    pub phy_mode: Option<String>,
    #[serde(default)]
    pub rx_ba_active: bool,
    pub rssi_dbm: Option<i8>,
    pub security: Option<String>,
    pub tap_iface: String,
    pub mac_addr: String,
    #[serde(default)]
    pub mac_randomized: bool,
    pub iommu_group: u32,
    pub rx_frames: u64,
    pub tx_frames: u64,
    #[serde(default)]
    pub rx_bytes: u64,
    #[serde(default)]
    pub tx_bytes: u64,
    #[serde(default)]
    pub rx_mbps: f32,
    #[serde(default)]
    pub tx_mbps: f32,
    #[serde(default)]
    pub uptime_secs: u64,
    pub saved_ssids: Vec<String>,
    pub scan_results: Vec<WifiApInfo>,
    pub last_error: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum WifiControlRequest {
    Status,
    Scan,
    Connect {
        ssid: String,
        #[serde(default)]
        passphrase: Option<String>,
        #[serde(default)]
        band: Option<String>,
        /// Optional minimum security policy (`"wpa3"` or `"wpa2"`) to prevent first-connect downgrade.
        #[serde(default)]
        min_security: Option<String>,
        /// Optional per-SSID locally-administered randomized OTA MAC mode (default: false = hardware OTP MAC).
        #[serde(default)]
        randomize_mac: Option<bool>,
    },
    Disconnect,
    Forget {
        ssid: String,
    },
}

impl fmt::Debug for WifiControlRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status => f.write_str("Status"),
            Self::Scan => f.write_str("Scan"),
            Self::Connect {
                ssid,
                passphrase,
                band,
                min_security,
                randomize_mac,
            } => f
                .debug_struct("Connect")
                .field("ssid", ssid)
                .field("passphrase", &passphrase.as_ref().map(|_| "[REDACTED]"))
                .field("band", band)
                .field("min_security", min_security)
                .field("randomize_mac", randomize_mac)
                .finish(),
            Self::Disconnect => f.write_str("Disconnect"),
            Self::Forget { ssid } => f.debug_struct("Forget").field("ssid", ssid).finish(),
        }
    }
}

impl Drop for WifiControlRequest {
    fn drop(&mut self) {
        if let Self::Connect {
            passphrase: Some(p),
            ..
        } = self
        {
            p.zeroize();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WifiControlResponse {
    pub ok: bool,
    pub error: Option<String>,
    pub status: WifiDaemonStatus,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct SavedWifiProfile {
    pub ssid: String,
    #[serde(default)]
    pub passphrase: Option<String>,
    #[serde(default = "default_band")]
    pub band: String,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    /// Pinned minimum security level (`"wpa3"` or `"wpa2"`) recorded after successful auth
    /// to block evil-twin downgrades to `Open` or `WPA2-PSK`.
    #[serde(default)]
    pub min_security: Option<String>,
    /// When true, use a stable per-SSID locally-administered randomized MAC over the air.
    #[serde(default)]
    pub randomize_mac: bool,
    /// Stable per-SSID locally-administered MAC (`xx:xx:xx:xx:xx:xx`) generated once when `randomize_mac=true`.
    #[serde(default)]
    pub random_mac: Option<String>,
    /// `(bssid, channel, rsn_ie_raw)` of BSSes with which a full SAE / 4-way handshake (including
    /// the M3 RSN IE match against the beacon) completed for this profile. Most-recent-first, at
    /// most [`MAX_VERIFIED_BSS_PINS`]. Never recorded for Open networks or for SSIDs containing
    /// U+FFFD (lossy-decoded SSIDs are not a unique identity). Pinned scan entries are protected
    /// from quota eviction by spoofed beacons.
    #[serde(default)]
    pub verified_bss: Vec<([u8; 6], u8, Vec<u8>)>,
}

/// Maximum number of verified BSS pins kept per saved profile.
pub const MAX_VERIFIED_BSS_PINS: usize = 8;

impl fmt::Debug for SavedWifiProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SavedWifiProfile")
            .field("ssid", &self.ssid)
            .field("passphrase", &self.passphrase.as_ref().map(|_| "[REDACTED]"))
            .field("band", &self.band)
            .field("auto_connect", &self.auto_connect)
            .field("min_security", &self.min_security)
            .field("randomize_mac", &self.randomize_mac)
            .field("random_mac", &self.random_mac)
            .field("verified_bss", &self.verified_bss.len())
            .finish()
    }
}

impl Drop for SavedWifiProfile {
    fn drop(&mut self) {
        if let Some(ref mut p) = self.passphrase {
            p.zeroize();
        }
    }
}

fn default_band() -> String {
    "auto".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WifiProfileStore {
    pub last_ssid: Option<String>,
    pub profiles: BTreeMap<String, SavedWifiProfile>,
}

impl WifiProfileStore {
    pub fn load(path: &Path) -> Self {
        match std::fs::read_to_string(path) {
            Ok(mut txt) => {
                let parsed = serde_json::from_str::<Self>(&txt);
                txt.zeroize();
                match parsed {
                    Ok(store) => store,
                    Err(e) => {
                        let corrupt = path.with_extension("json.corrupt");
                        error!(
                            path = %path.display(),
                            backup = %corrupt.display(),
                            err = %e,
                            "Corrupt Wi-Fi profiles.json! Moving aside instead of silently overwriting"
                        );
                        let _ = std::fs::rename(path, &corrupt);
                        Self::default()
                    }
                }
            }
            Err(_) => Self::default(),
        }
    }

    /// Atomically persist profiles with `0600` permissions from file creation (zero TOCTOU window).
    pub fn save(&self, path: &Path) -> Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        use zeroize::Zeroize;

        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let tmp = path.with_extension("json.tmp");
        let _ = std::fs::remove_file(&tmp);
        let mut data = serde_json::to_vec_pretty(self)?;
        let write_res = (|| -> Result<()> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)
                .with_context(|| format!("Failed creating {}", tmp.display()))?;
            f.write_all(&data)
                .with_context(|| format!("Failed writing {}", tmp.display()))?;
            f.sync_all()?;
            Ok(())
        })();
        data.zeroize();
        if let Err(e) = write_res {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, path)
            .with_context(|| format!("Failed renaming {} -> {}", tmp.display(), path.display()))?;
        Ok(())
    }

    pub fn saved_ssids(&self) -> Vec<String> {
        self.profiles.keys().cloned().collect()
    }
}

/// Atomically write owner-only (`0600`, `O_NOFOLLOW`) non-secret telemetry JSON with
/// `scan_results` and `saved_ssids` stripped so local unprivileged users cannot track Wi-Fi BSSID geolocation.
/// Authorized UI clients (`nexum-tray`) retrieve full scan/saved status over `SO_PEERCRED`-gated `control.sock`.
pub fn write_status_file(path: &Path, status: &WifiDaemonStatus) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;

    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut redacted = status.clone();
    redacted.scan_results.clear();
    redacted.saved_ssids.clear();

    let tmp = path.with_extension("json.tmp");
    let _ = std::fs::remove_file(&tmp);
    if let Ok(data) = serde_json::to_vec_pretty(&redacted)
        && let Ok(mut f) = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
        && f.write_all(&data).is_ok()
    {
        drop(f);
        let _ = std::fs::rename(&tmp, path);
    } else {
        let _ = std::fs::remove_file(&tmp);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_protocol_roundtrips_without_leaking_secrets() {
        let req = WifiControlRequest::Connect {
            ssid: "MEO-945780".into(),
            passphrase: Some("supersecret".into()),
            band: Some("5g".into()),
            min_security: Some("wpa3".into()),
            randomize_mac: Some(true),
        };
        let dbg = format!("{req:?}");
        assert!(!dbg.contains("supersecret"), "Debug impl must redact passphrase!");
        assert!(dbg.contains("[REDACTED]"));
        let line = serde_json::to_string(&req).unwrap();
        let decoded: WifiControlRequest = serde_json::from_str(&line).unwrap();
        match &decoded {
            WifiControlRequest::Connect {
                ssid,
                band,
                min_security,
                ..
            } => {
                assert_eq!(ssid, "MEO-945780");
                assert_eq!(band.as_deref(), Some("5g"));
                assert_eq!(min_security.as_deref(), Some("wpa3"));
            }
            _ => panic!("unexpected variant"),
        }
    }
}
