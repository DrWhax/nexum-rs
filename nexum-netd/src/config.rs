//! Configuration schema for `nexum-netd` (`/etc/nexum-netd/config.toml`).

use anyhow::{Context, Result, bail};
use nexum_dnsd::config::DEFAULT_DNS_CONTROL_SOCKET;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};

pub const DEFAULT_NET_CONFIG_PATH: &str = "/etc/nexum-netd/config.toml";
pub const DEFAULT_NET_CONTROL_SOCKET: &str = "/run/nexum-netd/control.sock";

fn default_true() -> bool {
    true
}

fn default_control_socket() -> PathBuf {
    PathBuf::from(DEFAULT_NET_CONTROL_SOCKET)
}

fn default_dnsd_socket() -> PathBuf {
    PathBuf::from(DEFAULT_DNS_CONTROL_SOCKET)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StaticProfile {
    /// IPv4 address in CIDR notation, e.g. `"10.0.0.1/24"`.
    pub ipv4: Option<String>,
    /// Optional IPv4 default gateway.
    pub gateway4: Option<Ipv4Addr>,
    /// Optional static DNS servers.
    #[serde(default)]
    pub dns: Vec<IpAddr>,
    /// Whether IPv6 SLAAC remains active alongside the static IPv4 config.
    #[serde(default = "default_true")]
    pub ipv6_slaac: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfaceConfig {
    pub name: String,
    pub metric: u32,
    #[serde(default = "default_true")]
    pub dhcp4: bool,
    #[serde(default = "default_true")]
    pub ipv6_slaac: bool,
    #[serde(default = "default_true")]
    pub dhcp6: bool,
    #[serde(default)]
    pub static_profiles: BTreeMap<String, StaticProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetConfig {
    #[serde(default = "default_control_socket")]
    pub control_socket: PathBuf,
    #[serde(default)]
    pub control_uid: Option<u32>,
    #[serde(default = "default_dnsd_socket")]
    pub dnsd_socket: PathBuf,
    pub interfaces: Vec<IfaceConfig>,
}

impl Default for NetConfig {
    fn default() -> Self {
        let mut eth_profiles = BTreeMap::new();
        eth_profiles.insert(
            "switch-static".into(),
            StaticProfile {
                ipv4: Some("10.0.0.1/24".into()),
                gateway4: None,
                dns: Vec::new(),
                ipv6_slaac: true,
            },
        );
        Self {
            control_socket: default_control_socket(),
            control_uid: Some(1000),
            dnsd_socket: default_dnsd_socket(),
            interfaces: vec![
                IfaceConfig {
                    name: "enp0s31f6".into(),
                    metric: 100,
                    dhcp4: true,
                    ipv6_slaac: true,
                    dhcp6: true,
                    static_profiles: eth_profiles,
                },
                IfaceConfig {
                    name: "wlan-rs0".into(),
                    metric: 600,
                    dhcp4: true,
                    ipv6_slaac: true,
                    dhcp6: true,
                    static_profiles: BTreeMap::new(),
                },
            ],
        }
    }
}

impl NetConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading network config {}", path.display()))?;
        let cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("Invalid TOML in {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<()> {
        if self.interfaces.is_empty() {
            bail!("At least one managed interface must be configured");
        }
        for iface in &self.interfaces {
            if !is_valid_iface_name(&iface.name) {
                bail!("Invalid interface name '{}'", iface.name);
            }
            if matches!(iface.name.as_str(), "lo" | "tailscale0" | "docker0") {
                bail!("Refusing to manage protected interface '{}'", iface.name);
            }
            for (pname, prof) in &iface.static_profiles {
                if pname == "dhcp" || pname.is_empty() {
                    bail!("Invalid static profile name '{pname}'");
                }
                if let Some(cidr) = &prof.ipv4 {
                    parse_ipv4_cidr(cidr).with_context(|| {
                        format!("Invalid ipv4 CIDR '{cidr}' in profile '{pname}'")
                    })?;
                }
            }
        }
        Ok(())
    }

    pub fn iface(&self, name: &str) -> Option<&IfaceConfig> {
        self.interfaces.iter().find(|i| i.name == name)
    }
}

pub fn is_valid_iface_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 15
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
}

pub fn parse_ipv4_cidr(cidr: &str) -> Result<(Ipv4Addr, u8)> {
    let (ip_s, plen_s) = cidr
        .split_once('/')
        .ok_or_else(|| anyhow::anyhow!("Expected IPv4/prefixlen CIDR, got '{cidr}'"))?;
    let ip: Ipv4Addr = ip_s.parse()?;
    let plen: u8 = plen_s.parse()?;
    if !(8..=32).contains(&plen) {
        bail!("IPv4 prefix length {plen} out of range 8..=32");
    }
    Ok((ip, plen))
}
