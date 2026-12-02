//! Configuration schema for `nexum-dnsd` (`/etc/nexum-dnsd/config.toml`).

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_DNS_CONFIG_PATH: &str = "/etc/nexum-dnsd/config.toml";
pub const DEFAULT_DNS_CONTROL_SOCKET: &str = "/run/nexum-dnsd/control.sock";
pub const DEFAULT_DNS_LISTEN_ADDR: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 53)), 53);

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DotUpstream {
    pub ip: IpAddr,
    #[serde(default = "default_dot_port")]
    pub port: u16,
    pub tls_dns_name: String,
}

fn default_dot_port() -> u16 {
    853
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DohUpstream {
    pub ip: IpAddr,
    #[serde(default = "default_doh_port")]
    pub port: u16,
    pub tls_dns_name: String,
    #[serde(default = "default_doh_path")]
    pub http_endpoint: String,
}

fn default_doh_port() -> u16 {
    443
}

fn default_doh_path() -> String {
    "/dns-query".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SplitDnsRule {
    pub domains: Vec<String>,
    pub servers: Vec<SocketAddr>,
    #[serde(default = "default_true")]
    pub allow_private_answers: bool,
    /// Local source addresses to send queries from (one per address family used by `servers`).
    /// For Tailscale MagicDNS set this to the host's own tailnet IP(s): when Tailscale is down
    /// that address does not exist, so the kernel refuses to send the query instead of leaking it
    /// in plaintext through the default gateway. Servers with no same-family source are dropped.
    #[serde(default)]
    pub source_ips: Vec<IpAddr>,
}

fn default_true() -> bool {
    true
}

fn default_control_socket() -> PathBuf {
    PathBuf::from(DEFAULT_DNS_CONTROL_SOCKET)
}

fn default_listen() -> SocketAddr {
    DEFAULT_DNS_LISTEN_ADDR
}

fn default_captive_max_secs() -> u64 {
    900
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    #[serde(default = "default_control_socket")]
    pub control_socket: PathBuf,
    #[serde(default)]
    pub control_uid: Option<u32>,
    #[serde(default)]
    pub netd_user: Option<String>,
    #[serde(default)]
    pub netd_uid: Option<u32>,
    #[serde(default = "default_true")]
    pub dnssec: bool,
    #[serde(default = "default_true")]
    pub block_dns_rebinding: bool,
    #[serde(default = "default_true")]
    pub blocklist_enabled: bool,
    #[serde(default)]
    pub blocklist_files: Vec<PathBuf>,
    #[serde(default = "default_captive_max_secs")]
    pub captive_portal_max_secs: u64,
    #[serde(default = "default_dot_upstreams")]
    pub dot_upstreams: Vec<DotUpstream>,
    #[serde(default = "default_doh_upstreams")]
    pub doh_upstreams: Vec<DohUpstream>,
    #[serde(default)]
    pub split_dns: Vec<SplitDnsRule>,
}

pub fn default_doh_upstreams() -> Vec<DohUpstream> {
    vec![
        DohUpstream {
            ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            port: 443,
            tls_dns_name: "dns.quad9.net".into(),
            http_endpoint: "/dns-query".into(),
        },
        DohUpstream {
            ip: IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 9)),
            port: 443,
            tls_dns_name: "dns.quad9.net".into(),
            http_endpoint: "/dns-query".into(),
        },
        DohUpstream {
            ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 443,
            tls_dns_name: "cloudflare-dns.com".into(),
            http_endpoint: "/dns-query".into(),
        },
        DohUpstream {
            ip: IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            port: 443,
            tls_dns_name: "cloudflare-dns.com".into(),
            http_endpoint: "/dns-query".into(),
        },
    ]
}

pub fn default_dot_upstreams() -> Vec<DotUpstream> {
    vec![
        DotUpstream {
            ip: IpAddr::V4(Ipv4Addr::new(9, 9, 9, 9)),
            port: 853,
            tls_dns_name: "dns.quad9.net".into(),
        },
        DotUpstream {
            ip: IpAddr::V6(Ipv6Addr::new(0x2620, 0x00fe, 0, 0, 0, 0, 0, 9)),
            port: 853,
            tls_dns_name: "dns.quad9.net".into(),
        },
        DotUpstream {
            ip: IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            port: 853,
            tls_dns_name: "cloudflare-dns.com".into(),
        },
        DotUpstream {
            ip: IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            port: 853,
            tls_dns_name: "cloudflare-dns.com".into(),
        },
    ]
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            listen: DEFAULT_DNS_LISTEN_ADDR,
            control_socket: PathBuf::from(DEFAULT_DNS_CONTROL_SOCKET),
            control_uid: Some(1000),
            netd_user: Some("nexum-net".into()),
            netd_uid: None,
            dnssec: true,
            block_dns_rebinding: true,
            blocklist_enabled: true,
            blocklist_files: vec![PathBuf::from("/var/lib/nexum-dnsd/blocklist.txt")],
            captive_portal_max_secs: 900,
            dot_upstreams: default_dot_upstreams(),
            doh_upstreams: default_doh_upstreams(),
            split_dns: vec![SplitDnsRule {
                domains: vec!["ts.net.".into()],
                servers: vec![SocketAddr::new(
                    IpAddr::V4(Ipv4Addr::new(100, 100, 100, 100)),
                    53,
                )],
                allow_private_answers: true,
                source_ips: Vec::new(),
            }],
        }
    }
}

impl DnsConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading DNS config {}", path.display()))?;
        let mut cfg: Self = toml::from_str(&raw)
            .with_context(|| format!("Invalid TOML in {}", path.display()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&mut self) -> Result<()> {
        if self.dot_upstreams.is_empty() {
            bail!("dot_upstreams must contain at least one encrypted DoT upstream");
        }
        for up in &self.dot_upstreams {
            if up.tls_dns_name.trim().is_empty() {
                bail!("DoT upstream {} missing tls_dns_name", up.ip);
            }
            if up.port == 0 {
                bail!("DoT upstream {} has invalid port 0", up.ip);
            }
        }
        for up in &self.doh_upstreams {
            if up.tls_dns_name.trim().is_empty() {
                bail!("DoH upstream {} missing tls_dns_name", up.ip);
            }
            if up.port == 0 {
                bail!("DoH upstream {} has invalid port 0", up.ip);
            }
            if !up.http_endpoint.starts_with('/') {
                bail!("DoH upstream {} http_endpoint must start with '/'", up.ip);
            }
        }
        for rule in &mut self.split_dns {
            for d in &mut rule.domains {
                *d = normalize_dns_suffix(d);
            }
            rule.domains.retain(|d| !d.is_empty());
        }
        self.captive_portal_max_secs = self.captive_portal_max_secs.clamp(60, 3600);
        Ok(())
    }

    /// Resolve `netd_user` to a numeric UID BEFORE Landlock/Seccomp removes `/etc/passwd` access!
    pub fn resolve_netd_uid(&self) -> Option<u32> {
        if let Some(uid) = self.netd_uid {
            return Some(uid);
        }
        let user = self.netd_user.as_deref()?;
        lookup_uid_by_name(user)
    }
}

/// Normalize a domain suffix to lowercase with a trailing dot (`"ts.net."`).
/// Rejects control chars and non-DNS-label bytes.
pub fn normalize_dns_suffix(raw: &str) -> String {
    let trimmed = raw.trim().trim_start_matches('.').trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 || trimmed.contains("..") {
        return String::new();
    }
    if trimmed.split('.').any(|lbl| lbl.is_empty() || lbl.len() > 63) {
        return String::new();
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.' || b == b'_')
    {
        return String::new();
    }
    format!("{}.", trimmed.to_ascii_lowercase())
}

/// Returns `true` ONLY for safe private/local LAN suffixes that an untrusted DHCPv4/IPv6-RA
/// server is permitted to claim for plaintext LAN split-DNS (blocks rogue hotspots from
/// advertising `"com."` or `"github.com."` to hijack encrypted DoT traffic!).
pub fn is_safe_dynamic_lan_suffix(norm_dot: &str) -> bool {
    const ALLOWED_PRIVATE_ROOTS: &[&str] = &[
        "home.",
        "home.arpa.",
        "lan.",
        "local.",
        "localdomain.",
        "internal.",
        "intranet.",
        "corp.",
        "private.",
        "fritz.box.",
    ];
    ALLOWED_PRIVATE_ROOTS.iter().any(|&root| {
        norm_dot == root
            || norm_dot
                .strip_suffix(root)
                .is_some_and(|prefix| prefix.ends_with('.'))
    })
}

#[cfg(unix)]
fn lookup_uid_by_name(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let pw = unsafe { libc::getpwnam(c_name.as_ptr()) };
    if pw.is_null() {
        None
    } else {
        Some(unsafe { (*pw).pw_uid })
    }
}

#[cfg(not(unix))]
fn lookup_uid_by_name(_name: &str) -> Option<u32> {
    None
}
