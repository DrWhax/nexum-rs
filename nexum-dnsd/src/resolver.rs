//! Pure-Rust encrypted local DNS stub engine built on `hickory-resolver` (`0.26`).
//!
//! Supports:
//! - Encrypted **DNS-over-TLS (DoT)** default upstreams with **DNSSEC** validation (`webpki-roots`).
//! - Longest-suffix **split-DNS** routing (Tailscale MagicDNS `*.ts.net.` -> `100.100.100.100`,
//!   active interface DHCP/DNSSL local search domain -> LAN DNS).
//! - **DNS Rebinding protection** on public encrypted answers (blocks RFC1918, loopback,
//!   link-local, CGNAT, and IPv6 ULA/loopback/link-local answers from public resolvers).
//! - Auto-expiring **Captive Portal mode** (temporarily routes all queries to active LAN DHCP DNS).

use crate::config::{
    DnsConfig, DohUpstream, DotUpstream, is_safe_dynamic_lan_suffix, normalize_dns_suffix,
};
use crate::control::{DnsDaemonStatus, DnsStatsSnapshot, DynamicDnsInfo};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::op::{Message, MessageType, Metadata, OpCode, ResponseCode};
use hickory_resolver::proto::rr::{RData, Record};
use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{RwLock, Semaphore};
use tracing::{debug, info, warn};

const MAX_CONCURRENT_QUERIES: usize = 128;
const MAX_UDP_DNS_LEN: usize = 4096;
const MAX_TCP_DNS_LEN: usize = 16384;
const MAX_DYNAMIC_IFACES: usize = 16;
/// TTL cap for answers from plaintext LAN / captive-portal resolvers, so a hostile network's
/// answers do not outlive the network (or the captive window) in client caches.
const MAX_UNTRUSTED_ROUTE_TTL: u32 = 30;
const DOT_FALLBACK_INITIAL_SECS: u64 = 60;
const DOT_FALLBACK_MAX_SECS: u64 = 300;
const DOT_PROBE_TIMEOUT_SECS: u64 = 3;
const MAX_BLOCKLIST_ENTRIES: usize = 500_000;
pub const MAX_BLOCKLIST_FILE_BYTES: usize = 20 * 1024 * 1024;

/// Critical infrastructure domains that MUST NEVER be blocked by any downloaded or local blocklist
/// (including via a parent suffix such as `quad9.net.` or `githubusercontent.com.`).
pub const PROTECTED_INFRA_DOMAINS: &[&str] = &[
    "dns.quad9.net.",
    "cloudflare-dns.com.",
    "time.cloudflare.com.",
    "nts.netnod.se.",
    "ntppool1.time.nl.",
    "ptbtime1.ptb.de.",
    "github.com.",
    "raw.githubusercontent.com.",
    "archlinux.org.",
    "tailscale.com.",
];

/// Returns `true` if blocking `entry` (normalized lowercase with trailing dot) would also block
/// any protected infrastructure domain via exact or parent-suffix match.
pub fn is_protected_infra_domain(entry: &str) -> bool {
    PROTECTED_INFRA_DOMAINS
        .iter()
        .any(|protected| domain_matches_suffix(protected, entry))
}

/// Parse a single blocklist line (plain domain, hosts format, or AdGuard `||domain^`) into a
/// normalized lowercase FQDN with trailing dot, rejecting TLDs, localhost entries, and any domain
/// that matches or is a parent suffix of [`PROTECTED_INFRA_DOMAINS`].
fn parse_blocklist_line(raw_line: &str) -> Option<String> {
    let line = raw_line.split('#').next().unwrap_or("").trim();
    if line.is_empty()
        || line.starts_with('!')
        || line.starts_with('[')
        || line.starts_with("@@")
    {
        return None;
    }
    let candidate = if let Some(rest) = line.strip_prefix("||") {
        // AdGuard / ABP syntax: strictly pure domain rules `||tracker.example.com^`
        // (reject path/option/negation filters like `||cdn.example.com^/a.js` or `^$third-party`!)
        let Some(dom) = rest.strip_suffix('^') else {
            return None;
        };
        if dom.contains('/') || dom.contains('*') || dom.contains('$') || dom.contains('^') {
            return None;
        }
        dom
    } else {
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        match parts.next() {
            // Hosts format (`0.0.0.0 ads.example.com` or `127.0.0.1 ads.example.com`)
            Some(second)
                if first == "0.0.0.0" || first == "127.0.0.1" || first == "::" || first == "::1" =>
            {
                second
            }
            None => first,
            _ => return None,
        }
    };
    let norm = normalize_dns_suffix(candidate);
    if norm.is_empty()
        || !norm.contains('.')
        || matches!(
            norm.as_str(),
            "localhost."
                | "localhost.localdomain."
                | "local."
                | "broadcasthost."
                | "ip6-localhost."
                | "ip6-loopback."
        )
    {
        return None;
    }
    // Require at least 2 labels (`a.b.`) so nobody accidentally blocks an entire TLD like `com.`
    if norm.matches('.').count() < 2 {
        return None;
    }
    if is_protected_infra_domain(&norm) {
        return None;
    }
    Some(norm)
}

/// Parse a local DNS blocklist string supporting plain domains, hosts format (`0.0.0.0 domain`),
/// and AdGuard/ABP rules (`||domain^`). Loaded into memory BEFORE Landlock locks out the FS!
pub fn parse_blocklist_str(text: &str, out: &mut HashSet<String>) {
    for raw_line in text.lines() {
        if out.len() >= MAX_BLOCKLIST_ENTRIES {
            break;
        }
        if let Some(norm) = parse_blocklist_line(raw_line) {
            out.insert(norm);
        }
    }
}

/// Stream-parse a blocklist file safely using `O_NOFOLLOW`, rejecting non-regular files and
/// files exceeding [`MAX_BLOCKLIST_FILE_BYTES`] (20 MiB), and capping entries at `max_entries`.
pub fn load_blocklist_file(
    path: &std::path::Path,
    out: &mut HashSet<String>,
    max_entries: usize,
) -> std::io::Result<()> {
    use std::io::{BufRead, BufReader, Error, ErrorKind, Read};

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(Error::new(
            ErrorKind::InvalidInput,
            "blocklist path is not a regular file",
        ));
    }
    if meta.len() > MAX_BLOCKLIST_FILE_BYTES as u64 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            format!(
                "blocklist file exceeds {} byte limit",
                MAX_BLOCKLIST_FILE_BYTES
            ),
        ));
    }

    let cap = max_entries.min(MAX_BLOCKLIST_ENTRIES);
    let mut reader = BufReader::new(file.take(MAX_BLOCKLIST_FILE_BYTES as u64 + 1));
    let mut total_bytes: usize = 0;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n);
        if total_bytes > MAX_BLOCKLIST_FILE_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                format!(
                    "blocklist stream exceeds {} byte limit",
                    MAX_BLOCKLIST_FILE_BYTES
                ),
            ));
        }
        if out.len() >= cap {
            break;
        }
        if let Some(norm) = parse_blocklist_line(&line) {
            out.insert(norm);
        }
    }
    Ok(())
}

/// O(label-depth) subdomain match: blocking `doubleclick.net.` blocks `ad.doubleclick.net.` too.
pub fn is_domain_blocked(qname_lower: &str, blocked: &HashSet<String>) -> bool {
    if blocked.is_empty() || qname_lower.is_empty() {
        return false;
    }
    let mut cur = qname_lower;
    loop {
        if blocked.contains(cur) {
            return true;
        }
        match cur.find('.') {
            Some(dot) if dot + 1 < cur.len() => {
                cur = &cur[dot + 1..];
                if cur.matches('.').count() < 2 {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// 3-state circuit breaker governing DoT (port 853) -> DoH (port 443) failover and recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpstreamTransportState {
    /// Normal operation: DoT (port 853) is primary.
    DotPrimary,
    /// DoT failed: all public queries go directly to DoH (port 443) with zero 853 timeout penalty.
    DohFallback {
        retry_dot_at: Instant,
        backoff_secs: u64,
    },
    /// Exactly one in-flight query is probing DoT (port 853) for recovery; concurrent queries stay on DoH.
    HalfOpenProbe {
        backoff_secs: u64,
        started_at: Instant,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportChoice {
    TryDot { is_probe: bool },
    UseDohDirect,
}

#[derive(Debug)]
pub struct DotCircuitBreaker {
    state: UpstreamTransportState,
}

impl DotCircuitBreaker {
    pub fn new() -> Self {
        Self {
            state: UpstreamTransportState::DotPrimary,
        }
    }

    pub fn state(&self) -> UpstreamTransportState {
        self.state
    }

    pub fn choose(&mut self, now: Instant, has_doh: bool) -> TransportChoice {
        self.choose_with_probe(now, has_doh, true)
    }

    /// Like `choose`, but when `allow_probe` is `false` (e.g. RFC 6761 special-use names like
    /// `localhost.` / `invalid.` / `onion.` answered locally by `hickory-resolver`'s `CachingClient`
    /// without touching the network), refuse to initiate a `HalfOpenProbe` so local answers cannot
    /// falsely transition `DohFallback` back to `DotPrimary`.
    pub fn choose_with_probe(
        &mut self,
        now: Instant,
        has_doh: bool,
        allow_probe: bool,
    ) -> TransportChoice {
        if !has_doh {
            return TransportChoice::TryDot { is_probe: false };
        }
        match self.state {
            UpstreamTransportState::DotPrimary => TransportChoice::TryDot { is_probe: false },
            UpstreamTransportState::DohFallback {
                retry_dot_at,
                backoff_secs,
            } => {
                if allow_probe && now >= retry_dot_at {
                    self.state = UpstreamTransportState::HalfOpenProbe {
                        backoff_secs,
                        started_at: now,
                    };
                    TransportChoice::TryDot { is_probe: true }
                } else {
                    TransportChoice::UseDohDirect
                }
            }
            UpstreamTransportState::HalfOpenProbe {
                backoff_secs,
                started_at,
            } => {
                // Safety valve in case an in-flight probe task was cancelled before reporting
                if allow_probe && now.saturating_duration_since(started_at) >= Duration::from_secs(10) {
                    self.state = UpstreamTransportState::HalfOpenProbe {
                        backoff_secs,
                        started_at: now,
                    };
                    TransportChoice::TryDot { is_probe: true }
                } else {
                    TransportChoice::UseDohDirect
                }
            }
        }
    }

    /// Record a successful DoT reply (including real `NXDomain`/`NoRecordsFound` from the DoT server).
    /// Returns `true` if the circuit transitioned back from fallback/probe to `DotPrimary`.
    pub fn on_dot_success(&mut self) -> bool {
        let recovered = self.state != UpstreamTransportState::DotPrimary;
        self.state = UpstreamTransportState::DotPrimary;
        recovered
    }

    /// Record a DoT transport/timeout failure. Returns the newly scheduled backoff duration (seconds)
    /// when tripping or extending `DohFallback`, or `None` if DoH is unavailable.
    pub fn on_dot_transport_failure(&mut self, now: Instant, has_doh: bool) -> Option<u64> {
        if !has_doh {
            return None;
        }
        match self.state {
            UpstreamTransportState::DotPrimary => {
                let next = DOT_FALLBACK_INITIAL_SECS;
                self.state = UpstreamTransportState::DohFallback {
                    retry_dot_at: now + Duration::from_secs(next),
                    backoff_secs: next,
                };
                Some(next)
            }
            UpstreamTransportState::HalfOpenProbe { backoff_secs, .. } => {
                let next = (backoff_secs.saturating_mul(2)).min(DOT_FALLBACK_MAX_SECS);
                self.state = UpstreamTransportState::DohFallback {
                    retry_dot_at: now + Duration::from_secs(next),
                    backoff_secs: next,
                };
                Some(next)
            }
            UpstreamTransportState::DohFallback { backoff_secs, .. } => {
                // Another concurrent in-flight DoT query failed after we already tripped; don't double-backoff
                Some(backoff_secs)
            }
        }
    }

    /// Reset circuit to `DotPrimary` when the underlying network/DNS servers genuinely change.
    /// Returns `true` if a degraded state was reset.
    pub fn on_network_changed(&mut self) -> bool {
        let was_degraded = self.state != UpstreamTransportState::DotPrimary;
        self.state = UpstreamTransportState::DotPrimary;
        was_degraded
    }

    pub fn snapshot(&self, now: Instant) -> (&'static str, u64) {
        match self.state {
            UpstreamTransportState::DotPrimary => ("dot", 0),
            UpstreamTransportState::DohFallback { retry_dot_at, .. } => {
                let rem = retry_dot_at.saturating_duration_since(now).as_secs();
                ("doh_fallback", rem)
            }
            UpstreamTransportState::HalfOpenProbe { .. } => ("dot_probe", 0),
        }
    }
}

impl Default for DotCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

/// Captive Portal mode is bound to the network it was enabled on and measured in boot time
/// (`CLOCK_BOOTTIME` keeps counting during suspend, unlike `Instant`/`CLOCK_MONOTONIC`).
struct CaptiveState {
    until_boot: Duration,
    /// Active LAN interface and its DNS servers when captive mode was enabled.
    bound_iface: String,
    bound_servers: Vec<IpAddr>,
}

/// Time since boot including suspend (`CLOCK_BOOTTIME`); falls back to a monotonic clock elsewhere.
fn boottime_now() -> Duration {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } == 0 {
            return Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32);
        }
    }
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    START.get_or_init(Instant::now).elapsed()
}

struct StaticSplitEntry {
    domains: Vec<String>,
    allow_private_answers: bool,
    resolver: TokioResolver,
}

struct DynamicIfaceDns {
    metric: u32,
    servers: Vec<IpAddr>,
    search_domains: Vec<String>,
    resolver: Option<TokioResolver>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteKind {
    TailscaleSplit,
    LanSplit,
    CaptivePortal,
    EncryptedDot,
}

pub struct DnsEngine {
    cfg: DnsConfig,
    dot_resolver: TokioResolver,
    /// Uncached DoT resolver (`cache_size = 0`) used exclusively for `HalfOpenProbe` so cached
    /// or RFC 6761 answers can never falsely reset the DoT circuit breaker while port 853 is blocked.
    dot_probe_resolver: TokioResolver,
    doh_resolver: Option<TokioResolver>,
    dot_circuit: std::sync::Mutex<DotCircuitBreaker>,
    static_splits: Vec<StaticSplitEntry>,
    dynamic_dns: RwLock<BTreeMap<String, DynamicIfaceDns>>,
    captive: RwLock<Option<CaptiveState>>,
    block_rebinding: AtomicBool,
    blocklist_enabled: AtomicBool,
    blocklist: HashSet<String>,
    landlock_abi: AtomicU32,
    seccomp_active: AtomicBool,
    queries_total: AtomicU64,
    queries_encrypted_dot: AtomicU64,
    queries_encrypted_doh: AtomicU64,
    queries_tailscale: AtomicU64,
    queries_lan_split: AtomicU64,
    queries_captive_portal: AtomicU64,
    blocked_rebinding: AtomicU64,
    blocked_domains: AtomicU64,
    upstream_errors: AtomicU64,
}

fn build_doh_resolver(upstreams: &[DohUpstream], dnssec: bool) -> Option<TokioResolver> {
    if upstreams.is_empty() {
        return None;
    }
    let servers: Vec<NameServerConfig> = upstreams
        .iter()
        .map(|up| {
            let mut conn = ConnectionConfig::https(
                Arc::from(up.tls_dns_name.as_str()),
                Some(Arc::from(up.http_endpoint.as_str())),
            );
            conn.port = up.port;
            NameServerConfig::new(up.ip, true, vec![conn])
        })
        .collect();
    let rcfg = ResolverConfig::from_name_servers(servers);
    let mut opts = ResolverOpts::default();
    opts.validate = dnssec;
    opts.cache_size = 2048;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.timeout = Duration::from_secs(4);
    opts.attempts = 2;
    opts.edns0 = true;

    let mut builder =
        TokioResolver::builder_with_config(rcfg, TokioRuntimeProvider::default());
    *builder.options_mut() = opts;
    Some(builder.build().expect("valid DoH resolver config"))
}

fn build_dot_resolver(upstreams: &[DotUpstream], dnssec: bool, cache_size: u64) -> TokioResolver {
    let servers: Vec<NameServerConfig> = upstreams
        .iter()
        .map(|up| {
            let mut conn = ConnectionConfig::tls(Arc::from(up.tls_dns_name.as_str()));
            conn.port = up.port;
            NameServerConfig::new(up.ip, true, vec![conn])
        })
        .collect();
    let rcfg = ResolverConfig::from_name_servers(servers);
    let mut opts = ResolverOpts::default();
    opts.validate = dnssec;
    opts.cache_size = cache_size;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.timeout = Duration::from_secs(4);
    opts.attempts = 2;
    opts.edns0 = true;

    let mut builder =
        TokioResolver::builder_with_config(rcfg, TokioRuntimeProvider::default());
    *builder.options_mut() = opts;
    builder.build().expect("valid DoT resolver config")
}

/// Resolver for a static split-DNS rule. With `source_ips`, each server is queried from the
/// same-family source address (servers without one are dropped, fail closed); see
/// [`crate::config::SplitDnsRule::source_ips`].
fn build_split_resolver(servers: &[SocketAddr], source_ips: &[IpAddr], domains: &[String]) -> TokioResolver {
    let tailnet_server = servers.iter().any(|s| match s.ip() {
        IpAddr::V4(v4) => v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64,
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    });
    if source_ips.is_empty() {
        if tailnet_server {
            warn!(
                ?domains,
                "SECURITY: Tailscale split-DNS has no `source_ips`; while Tailscale is down these \
                 plaintext queries leave via the default gateway. Set source_ips to this host's tailnet IPs."
            );
        }
        return build_plain_resolver_from(servers, None, |_| Some(None));
    }
    build_plain_resolver_from(servers, None, |addr| {
        let src = source_ips.iter().find(|ip| ip.is_ipv4() == addr.is_ipv4());
        if src.is_none() {
            warn!(%addr, "Dropping split-DNS server with no same-family source_ip");
        }
        src.map(|ip| Some(SocketAddr::new(*ip, 0)))
    })
}

fn build_plain_resolver(servers: &[SocketAddr]) -> TokioResolver {
    // Clamp in-memory cache TTL for untrusted plaintext LAN/Captive-Portal resolvers to
    // MAX_UNTRUSTED_ROUTE_TTL (30s) so poisoned answers cannot stick in cache for 24h!
    build_plain_resolver_from(
        servers,
        Some(Duration::from_secs(MAX_UNTRUSTED_ROUTE_TTL as u64)),
        |_| Some(None),
    )
}

/// `bind_for(server)` returns `None` to drop the server, `Some(None)` for no explicit source,
/// or `Some(Some(addr))` to bind queries to `addr`.
fn build_plain_resolver_from(
    servers: &[SocketAddr],
    max_ttl: Option<Duration>,
    bind_for: impl Fn(SocketAddr) -> Option<Option<SocketAddr>>,
) -> TokioResolver {
    let ns_list: Vec<NameServerConfig> = servers
        .iter()
        .filter_map(|&addr| {
            let bind = bind_for(addr)?;
            let mut udp = ConnectionConfig::udp();
            udp.port = addr.port();
            udp.bind_addr = bind;
            let mut tcp = ConnectionConfig::tcp();
            tcp.port = addr.port();
            tcp.bind_addr = bind;
            Some(NameServerConfig::new(addr.ip(), true, vec![udp, tcp]))
        })
        .collect();
    let rcfg = ResolverConfig::from_name_servers(ns_list);
    let mut opts = ResolverOpts::default();
    opts.validate = false;
    opts.cache_size = 512;
    opts.positive_max_ttl = max_ttl;
    opts.negative_max_ttl = max_ttl;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.timeout = Duration::from_secs(2);
    opts.attempts = 2;
    opts.edns0 = true;

    let mut builder =
        TokioResolver::builder_with_config(rcfg, TokioRuntimeProvider::default());
    *builder.options_mut() = opts;
    builder.build().expect("valid plain resolver config")
}

/// Embedded IPv4 address of an IPv6 address that carries one:
/// - IPv4-mapped (`::ffff:a.b.c.d`)
/// - SIIT IPv4-translated (`::ffff:0:a.b.c.d`, RFC 2765)
/// - Deprecated IPv4-compatible (`::a.b.c.d`)
/// - Well-known NAT64 (`64:ff9b::/96`)
/// - 6to4 (`2002::/16`, IPv4 in segments 1..3)
/// - Teredo (`2001:0000::/32`, XOR-inverted IPv4 in segments 6..8)
fn embedded_ipv4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    if let Some(m) = v6.to_ipv4_mapped() {
        return Some(m);
    }
    let s = v6.segments();
    let last32 = Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8);
    // SIIT IPv4-translated ::ffff:0:0/96
    let is_siit = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0;
    // Deprecated IPv4-compatible ::a.b.c.d
    let is_compat = s[..6].iter().all(|&x| x == 0) && (s[6] != 0 || s[7] > 1);
    // RFC 6052 Well-Known NAT64 64:ff9b::/96
    let is_nat64_wkp = s[0] == 0x0064 && s[1] == 0xff9b && s[2..6].iter().all(|&x| x == 0);
    if is_siit || is_compat || is_nat64_wkp {
        return Some(last32);
    }
    // 6to4 2002::/16 (embeds IPv4 in segments [1..3])
    if s[0] == 0x2002 {
        return Some(Ipv4Addr::new(
            (s[1] >> 8) as u8,
            s[1] as u8,
            (s[2] >> 8) as u8,
            s[2] as u8,
        ));
    }
    // Teredo 2001:0000::/32 (embeds bitwise-inverted client IPv4 in segments [6..8])
    if s[0] == 0x2001 && s[1] == 0x0000 {
        let hi = !s[6];
        let lo = !s[7];
        return Some(Ipv4Addr::new(
            (hi >> 8) as u8,
            hi as u8,
            (lo >> 8) as u8,
            lo as u8,
        ));
    }
    None
}

/// Extract all IP addresses carried by a DNS record, including `A`, `AAAA`, and `HTTPS`/`SVCB`
/// (`ipv4hint` / `ipv6hint` SvcParams, which modern browsers and `curl` connect to directly!).
pub fn extract_record_ips(data: &RData) -> Vec<IpAddr> {
    use hickory_resolver::proto::rr::rdata::svcb::SvcParamValue;
    let mut ips = Vec::new();
    match data {
        RData::A(a) => ips.push(IpAddr::V4(Ipv4Addr::from(*a))),
        RData::AAAA(aaaa) => ips.push(IpAddr::V6(Ipv6Addr::from(*aaaa))),
        RData::HTTPS(https) => {
            for (_, val) in &https.0.svc_params {
                match val {
                    SvcParamValue::Ipv4Hint(hints) => {
                        ips.extend(hints.0.iter().map(|a| IpAddr::V4(Ipv4Addr::from(*a))));
                    }
                    SvcParamValue::Ipv6Hint(hints) => {
                        ips.extend(hints.0.iter().map(|a| IpAddr::V6(Ipv6Addr::from(*a))));
                    }
                    _ => {}
                }
            }
        }
        RData::SVCB(svcb) => {
            for (_, val) in &svcb.svc_params {
                match val {
                    SvcParamValue::Ipv4Hint(hints) => {
                        ips.extend(hints.0.iter().map(|a| IpAddr::V4(Ipv4Addr::from(*a))));
                    }
                    SvcParamValue::Ipv6Hint(hints) => {
                        ips.extend(hints.0.iter().map(|a| IpAddr::V6(Ipv6Addr::from(*a))));
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
    ips
}

/// Addresses that no resolver on **any** route may return: loopback, unspecified, `0.0.0.0/8`,
/// multicast and broadcast, in every IPv6 encoding of them. No LAN, captive-portal or tailnet DNS
/// server legitimately answers with these, while they are the classic rebinding targets.
pub fn is_always_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.octets()[0] == 0
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_ipv4(v6) {
                return is_always_forbidden_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // RFC 8215 local-use NAT64
        }
    }
}

/// Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`) and link-local (`169.254.0.0/16`, `fe80::/10`)
/// addresses: permitted ONLY on `RouteKind::TailscaleSplit` (for Tailscale ranges), NEVER from
/// untrusted Captive Portal or LAN DHCP resolvers!
pub fn is_tailscale_or_link_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_link_local() || (o[0] == 100 && (o[1] & 0xc0) == 64)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_ipv4(v6) {
                return is_tailscale_or_link_local_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            (s[0] & 0xffc0) == 0xfe80
                || (s[0] == 0xfd7a && s[1] == 0x115c && s[2] == 0xa1e0)
        }
    }
}

/// Returns `true` if `ip` is a private, loopback, link-local, CGNAT, multicast, or unspecified
/// address that should NEVER be returned by a public encrypted DNS resolver (DNS rebinding guard).
pub fn is_rebinding_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_unspecified()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 CGNAT / Tailscale
                || o[0] == 0 // 0.0.0.0/8
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15 benchmarking ("fake-ip" proxies)
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            // IPv4-mapped, SIIT, IPv4-compatible, NAT64, 6to4, and Teredo are judged by their embedded IPv4.
            if let Some(v4) = embedded_ipv4(v6) {
                return is_rebinding_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local (ULA, incl. Tailscale fd7a::)
                || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // RFC 8215 local-use NAT64 (all prefix layouts)
                || (s[0] == 0x0100 && s[1] == 0 && s[2] == 0 && s[3] == 0) // 100::/64 discard prefix
        }
    }
}

/// Extract the target domain name carried by indirection records (`HTTPS`/`SVCB` `target_name`,
/// `CNAME`, `DNAME`, `SRV`, `MX`) so public routes cannot pivot browsers/clients into private
/// Tailnet/LAN/localhost split-DNS domains to bypass DNS rebinding protection.
pub fn extract_record_target_name(data: &RData) -> Option<hickory_resolver::proto::rr::Name> {
    let target = match data {
        RData::HTTPS(https) => https.0.target_name.clone(),
        RData::SVCB(svcb) => svcb.target_name.clone(),
        RData::CNAME(c) => c.0.clone(),
        RData::ANAME(a) => a.0.clone(),
        RData::SRV(s) => s.target.clone(),
        RData::MX(m) => m.exchange.clone(),
        _ => return None,
    };
    if target.is_root() {
        return None;
    }
    Some(target)
}

/// Label-aware DNS suffix check using parsed wire `Name` labels (`zone_of`) so escaped literal
/// dots inside a label (e.g. `evil\.lan.`) can never masquerade as label separators.
pub fn name_matches_suffix(name: &hickory_resolver::proto::rr::Name, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    let Ok(zone) = hickory_resolver::proto::rr::Name::from_ascii(suffix) else {
        return false;
    };
    if zone.is_root() {
        return false;
    }
    zone.zone_of(&name.to_lowercase())
}

/// Returns `true` for RFC 6761 special-use zones synthesized locally by `hickory-resolver`'s
/// `CachingClient` BEFORE contacting any upstream resolver (even when `cache_size = 0`).
pub fn is_rfc6761_local_name(name: &hickory_resolver::proto::rr::Name) -> bool {
    name_matches_suffix(name, "localhost.")
        || name_matches_suffix(name, "invalid.")
        || name_matches_suffix(name, "onion.")
        || name_matches_suffix(name, "127.in-addr.arpa.")
        || name_matches_suffix(
            name,
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa.",
        )
}

/// Verify that every non-CNAME answer record in `answers` is reachable from `qname` via an
/// unbroken chain of `Proof::Secure` CNAME records (or matches `qname` directly with `Proof::Secure`).
/// Prevents `hickory-resolver`'s `CachingClient` from causing a false `AD=1` when an unsigned
/// domain CNAME-chains to an already-cached signed target and drops the insecure CNAME!
pub fn answer_chain_authentic(
    qname: &hickory_resolver::proto::rr::Name,
    answers: &[Record],
) -> bool {
    use hickory_resolver::proto::dnssec::Proof;
    use hickory_resolver::proto::rr::RecordType;

    let mut allowed_owners = vec![qname.to_lowercase()];
    let mut progressed = true;
    while progressed && allowed_owners.len() < 16 {
        progressed = false;
        for rec in answers {
            if rec.record_type() == RecordType::CNAME
                && rec.proof == Proof::Secure
                && let RData::CNAME(target) = &rec.data
            {
                let owner = rec.name.to_lowercase();
                let tgt = target.0.to_lowercase();
                if allowed_owners.contains(&owner) && !allowed_owners.contains(&tgt) {
                    allowed_owners.push(tgt);
                    progressed = true;
                }
            }
        }
    }

    let mut saw_target = false;
    for rec in answers {
        let rtype = rec.record_type();
        if matches!(
            rtype,
            RecordType::RRSIG | RecordType::NSEC | RecordType::NSEC3 | RecordType::CNAME
        ) {
            continue;
        }
        saw_target = true;
        if rec.proof != Proof::Secure || !allowed_owners.contains(&rec.name.to_lowercase()) {
            return false;
        }
    }
    // If the query itself was for CNAME (only CNAME records in answers), ensure qname was directly answered securely
    if !saw_target {
        return answers.iter().any(|r| {
            r.record_type() == RecordType::CNAME
                && r.proof == Proof::Secure
                && r.name.to_lowercase() == qname.to_lowercase()
        });
    }
    true
}

/// Exact DNS domain suffix match (`qname` and `suffix` must be lowercase with trailing dot).
pub fn domain_matches_suffix(qname: &str, suffix: &str) -> bool {
    if suffix.is_empty() {
        return false;
    }
    if qname == suffix {
        return true;
    }
    qname
        .strip_suffix(suffix)
        .is_some_and(|prefix| prefix.ends_with('.'))
}

impl DnsEngine {
    pub fn new(cfg: DnsConfig) -> Self {
        let dot_resolver = build_dot_resolver(&cfg.dot_upstreams, cfg.dnssec, 2048);
        let dot_probe_resolver = build_dot_resolver(&cfg.dot_upstreams, cfg.dnssec, 0);
        let doh_resolver = build_doh_resolver(&cfg.doh_upstreams, cfg.dnssec);
        let static_splits = cfg
            .split_dns
            .iter()
            .filter(|r| !r.domains.is_empty() && !r.servers.is_empty())
            .map(|r| StaticSplitEntry {
                domains: r.domains.clone(),
                allow_private_answers: r.allow_private_answers,
                resolver: build_split_resolver(&r.servers, &r.source_ips, &r.domains),
            })
            .collect();

        let mut blocklist = HashSet::new();
        for path in &cfg.blocklist_files {
            let before = blocklist.len();
            match load_blocklist_file(path, &mut blocklist, MAX_BLOCKLIST_ENTRIES) {
                Ok(()) => {
                    info!(
                        path = %path.display(),
                        added = blocklist.len().saturating_sub(before),
                        total = blocklist.len(),
                        "Loaded in-memory DNS blocklist before Landlock confinement"
                    );
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    debug!(path = %path.display(), "Optional DNS blocklist file not found; skipping");
                }
                Err(e) => {
                    warn!(path = %path.display(), err = %e, "Failed reading DNS blocklist file");
                }
            }
        }

        Self {
            block_rebinding: AtomicBool::new(cfg.block_dns_rebinding),
            blocklist_enabled: AtomicBool::new(cfg.blocklist_enabled),
            blocklist,
            cfg,
            dot_resolver,
            dot_probe_resolver,
            doh_resolver,
            dot_circuit: std::sync::Mutex::new(DotCircuitBreaker::new()),
            static_splits,
            dynamic_dns: RwLock::new(BTreeMap::new()),
            captive: RwLock::new(None),
            landlock_abi: AtomicU32::new(0),
            seccomp_active: AtomicBool::new(false),
            queries_total: AtomicU64::new(0),
            queries_encrypted_dot: AtomicU64::new(0),
            queries_encrypted_doh: AtomicU64::new(0),
            queries_tailscale: AtomicU64::new(0),
            queries_lan_split: AtomicU64::new(0),
            queries_captive_portal: AtomicU64::new(0),
            blocked_rebinding: AtomicU64::new(0),
            blocked_domains: AtomicU64::new(0),
            upstream_errors: AtomicU64::new(0),
        }
    }

    pub fn set_sandbox_state(&self, landlock_abi: u32, seccomp_active: bool) {
        self.landlock_abi.store(landlock_abi, Ordering::Relaxed);
        self.seccomp_active.store(seccomp_active, Ordering::Relaxed);
    }

    /// The lowest-metric interface with a LAN resolver, and its servers.
    async fn active_lan(&self) -> Option<(String, Vec<IpAddr>)> {
        let dyn_map = self.dynamic_dns.read().await;
        dyn_map
            .iter()
            .filter(|(_, v)| v.resolver.is_some())
            .min_by_key(|(_, v)| v.metric)
            .map(|(k, v)| (k.clone(), v.servers.clone()))
    }

    /// Enable Captive Portal mode for the network that is active *now*. It ends early if that
    /// network goes away or its DNS servers change, so it can never carry over to another network
    /// (e.g. after suspend). Refused when no LAN resolver exists (nothing to bind to).
    pub async fn enable_captive_portal(&self, secs: u64) -> Result<(), String> {
        let Some((iface, servers)) = self.active_lan().await else {
            return Err("No LAN DNS server is known for the active network; captive portal mode not enabled".into());
        };
        let bounded = secs.clamp(30, self.cfg.captive_portal_max_secs);
        *self.captive.write().await = Some(CaptiveState {
            until_boot: boottime_now() + Duration::from_secs(bounded),
            bound_iface: iface.clone(),
            bound_servers: servers,
        });
        info!(
            secs = bounded,
            iface = %iface,
            "Captive Portal DNS mode ENABLED (routing via this network's LAN DNS until expiry)"
        );
        Ok(())
    }

    pub async fn disable_captive_portal(&self) {
        if self.captive.write().await.take().is_some() {
            info!("Captive Portal DNS mode DISABLED (resumed encrypted DoT)");
            // Flush untrusted LAN resolver caches so captive-portal redirects cannot linger
            let dyn_map = self.dynamic_dns.read().await;
            for entry in dyn_map.values() {
                if let Some(r) = &entry.resolver {
                    r.clear_cache();
                }
            }
        }
    }

    /// End captive mode if the network it was enabled for is no longer the active one.
    async fn revalidate_captive_binding(&self) {
        let active = self.active_lan().await;
        let mut guard = self.captive.write().await;
        if let Some(c) = guard.as_ref() {
            let still_same = active
                .as_ref()
                .is_some_and(|(iface, servers)| *iface == c.bound_iface && *servers == c.bound_servers);
            if !still_same {
                warn!(
                    bound_iface = %c.bound_iface,
                    "SECURITY: Active network changed — Captive Portal DNS mode ended (resumed encrypted DoT)"
                );
                *guard = None;
            }
        }
    }

    pub fn set_rebinding_protection(&self, enabled: bool) {
        self.block_rebinding.store(enabled, Ordering::Relaxed);
        info!(enabled, "Updated DNS rebinding protection");
    }

    pub fn set_blocklist_enabled(&self, enabled: bool) {
        self.blocklist_enabled.store(enabled, Ordering::Relaxed);
        info!(enabled, entries = self.blocklist.len(), "Updated DNS blocklist state");
    }

    pub async fn flush_caches(&self) {
        self.dot_resolver.clear_cache();
        if let Some(doh) = &self.doh_resolver {
            doh.clear_cache();
        }
        for s in &self.static_splits {
            s.resolver.clear_cache();
        }
        for d in self.dynamic_dns.read().await.values() {
            if let Some(r) = &d.resolver {
                r.clear_cache();
            }
        }
        info!("Flushed all nexum-dnsd DNS caches");
    }

    pub async fn set_dynamic_dns(
        &self,
        iface: String,
        metric: u32,
        servers: Vec<IpAddr>,
        search_domains: Vec<String>,
    ) {
        if iface.is_empty()
            || iface.len() > 15
            || !iface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.')
        {
            warn!(iface = %iface, "SECURITY: Rejected invalid interface name in SetDynamicDns");
            return;
        }
        // Filter out loopback/unspecified/multicast/Tailscale/link-local (including all IPv6
        // embedded forms) so a rogue hotspot cannot redirect LAN/captive queries to local or Tailnet hosts.
        let valid_servers: Vec<IpAddr> = servers
            .into_iter()
            .map(|ip| ip.to_canonical())
            .filter(|ip| !is_always_forbidden_ip(*ip) && !is_tailscale_or_link_local_ip(*ip))
            .take(4)
            .collect();
        // SECURITY: Only allow safe private/local suffixes from untrusted DHCP/RA advertisements
        // so a rogue hotspot cannot advertise "com." or "github.com." to hijack DoT!
        let mut clean_domains = Vec::new();
        for raw_d in search_domains {
            let norm = normalize_dns_suffix(&raw_d);
            if norm.is_empty() {
                continue;
            }
            if !is_safe_dynamic_lan_suffix(&norm) {
                warn!(
                    iface = %iface,
                    domain = %norm,
                    "SECURITY: Ignored non-private DHCP/RA search domain to prevent DoT downgrade"
                );
                continue;
            }
            if !clean_domains.contains(&norm) && clean_domains.len() < 4 {
                clean_domains.push(norm);
            }
        }
        let sock_addrs: Vec<SocketAddr> = valid_servers
            .iter()
            .map(|&ip| SocketAddr::new(ip, 53))
            .collect();
        let resolver = if sock_addrs.is_empty() {
            None
        } else {
            Some(build_plain_resolver(&sock_addrs))
        };
        let mut dyn_map = self.dynamic_dns.write().await;
        if !dyn_map.contains_key(&iface) && dyn_map.len() >= MAX_DYNAMIC_IFACES {
            warn!(
                iface = %iface,
                "SECURITY: Ignoring SetDynamicDns — max tracked interfaces ({MAX_DYNAMIC_IFACES}) reached"
            );
            return;
        }
        let prev_active = dyn_map
            .iter()
            .filter(|(_, v)| v.resolver.is_some())
            .min_by_key(|(_, v)| v.metric)
            .map(|(k, _)| k.clone());
        let entry_changed = dyn_map.get(&iface).is_none_or(|prev| {
            prev.servers != valid_servers || prev.search_domains != clean_domains || prev.metric != metric
        });
        info!(
            iface = %iface,
            metric,
            servers = ?valid_servers,
            domains = ?clean_domains,
            "Updated dynamic interface DNS servers from nexum-netd"
        );
        dyn_map.insert(
            iface,
            DynamicIfaceDns {
                metric,
                servers: valid_servers,
                search_domains: clean_domains,
                resolver,
            },
        );
        let new_active = dyn_map
            .iter()
            .filter(|(_, v)| v.resolver.is_some())
            .min_by_key(|(_, v)| v.metric)
            .map(|(k, _)| k.clone());
        drop(dyn_map);
        // Only reset DoH fallback circuit when network topology/DNS servers actually changed
        // (ignores identical periodic IPv6 RA refreshes on the same firewalled network).
        if (entry_changed || prev_active != new_active)
            && self.dot_circuit.lock().unwrap().on_network_changed()
        {
            info!("Network/DNS configuration changed; reset DoT circuit breaker to DotPrimary");
        }
        self.revalidate_captive_binding().await;
    }

    pub async fn clear_dynamic_dns(&self, iface: &str) {
        if self.dynamic_dns.write().await.remove(iface).is_some() {
            info!(iface = %iface, "Cleared dynamic DNS servers for interface");
            if self.dot_circuit.lock().unwrap().on_network_changed() {
                info!("Interface removed; reset DoT circuit breaker to DotPrimary");
            }
        }
        self.revalidate_captive_binding().await;
    }

    pub async fn captive_remaining_secs(&self) -> u64 {
        let expired = {
            let mut guard = self.captive.write().await;
            if let Some(c) = guard.as_ref() {
                let now = boottime_now();
                if now < c.until_boot {
                    return (c.until_boot - now).as_secs().max(1);
                }
                *guard = None;
                info!("Captive Portal DNS mode EXPIRED — resumed encrypted DoT");
                true
            } else {
                false
            }
        };
        if expired {
            let dyn_map = self.dynamic_dns.read().await;
            for entry in dyn_map.values() {
                if let Some(r) = &entry.resolver {
                    r.clear_cache();
                }
            }
        }
        0
    }

    pub async fn status_snapshot(&self) -> DnsDaemonStatus {
        let captive_rem = self.captive_remaining_secs().await;
        let dyn_map = self.dynamic_dns.read().await;
        let active_lan_iface = dyn_map
            .iter()
            .filter(|(_, v)| v.resolver.is_some())
            .min_by_key(|(_, v)| v.metric)
            .map(|(k, _)| k.clone());

        let dynamic_interfaces = dyn_map
            .iter()
            .map(|(iface, v)| DynamicDnsInfo {
                iface: iface.clone(),
                metric: v.metric,
                servers: v.servers.iter().map(|s| s.to_string()).collect(),
                search_domains: v.search_domains.clone(),
            })
            .collect();

        let split_dns_domains: Vec<String> = self
            .static_splits
            .iter()
            .flat_map(|s| s.domains.iter().cloned())
            .collect();

        let (transport_state, dot_retry_in_secs) =
            self.dot_circuit.lock().unwrap().snapshot(Instant::now());
        let active_transport = if captive_rem > 0 {
            "captive_portal".to_string()
        } else {
            transport_state.to_string()
        };

        let dnssec_tag = if self.cfg.dnssec { " + DNSSEC" } else { "" };
        let mode = if captive_rem > 0 {
            format!("Captive Portal ({captive_rem}s)")
        } else {
            match transport_state {
                "doh_fallback" => {
                    format!("Encrypted DoH fallback (retry DoT in {dot_retry_in_secs}s){dnssec_tag}")
                }
                "dot_probe" => format!("Probing DoT (DoH active){dnssec_tag}"),
                _ if self.doh_resolver.is_some() => {
                    format!("Encrypted DoT (DoH standby){dnssec_tag}")
                }
                _ => format!("Encrypted DoT{dnssec_tag}"),
            }
        };

        DnsDaemonStatus {
            listen: self.cfg.listen.to_string(),
            mode,
            active_transport,
            dot_retry_in_secs: if captive_rem > 0 { 0 } else { dot_retry_in_secs },
            dnssec_enabled: self.cfg.dnssec,
            block_dns_rebinding: self.block_rebinding.load(Ordering::Relaxed),
            blocklist_enabled: self.blocklist_enabled.load(Ordering::Relaxed),
            blocklist_entries: self.blocklist.len(),
            captive_portal_remaining_secs: captive_rem,
            dot_upstreams: self
                .cfg
                .dot_upstreams
                .iter()
                .map(|u| format!("{} ({})", u.tls_dns_name, u.ip))
                .collect(),
            doh_upstreams: self
                .cfg
                .doh_upstreams
                .iter()
                .map(|u| format!("{} ({}{})", u.tls_dns_name, u.ip, u.http_endpoint))
                .collect(),
            split_dns_domains,
            dynamic_interfaces,
            active_lan_iface,
            landlock_abi: self.landlock_abi.load(Ordering::Relaxed),
            seccomp_active: self.seccomp_active.load(Ordering::Relaxed),
            stats: DnsStatsSnapshot {
                queries_total: self.queries_total.load(Ordering::Relaxed),
                queries_encrypted_dot: self.queries_encrypted_dot.load(Ordering::Relaxed),
                queries_encrypted_doh: self.queries_encrypted_doh.load(Ordering::Relaxed),
                queries_tailscale: self.queries_tailscale.load(Ordering::Relaxed),
                queries_lan_split: self.queries_lan_split.load(Ordering::Relaxed),
                queries_captive_portal: self.queries_captive_portal.load(Ordering::Relaxed),
                blocked_rebinding: self.blocked_rebinding.load(Ordering::Relaxed),
                blocked_domains: self.blocked_domains.load(Ordering::Relaxed),
                upstream_errors: self.upstream_errors.load(Ordering::Relaxed),
            },
        }
    }

    /// Handle a single raw DNS wire query and return the serialized wire response.
    /// If `is_udp` is true, cleanly truncates oversized replies via RFC 1035 `Message::truncate()`.
    pub async fn handle_dns_packet(&self, raw: &[u8], is_udp: bool) -> Option<Vec<u8>> {
        let req = Message::from_vec(raw).ok()?;
        if req.metadata.message_type != MessageType::Query {
            return None;
        }
        self.queries_total.fetch_add(1, Ordering::Relaxed);

        let mut resp = Message::response(req.metadata.id, req.metadata.op_code);
        resp.metadata = Metadata::response_from_request(&req.metadata);
        resp.metadata.recursion_available = true;
        resp.metadata.authoritative = false;
        resp.metadata.authentic_data = false;

        if req.metadata.op_code != OpCode::Query || req.queries.is_empty() {
            resp.metadata.response_code = ResponseCode::NotImp;
            return resp.to_vec().ok();
        }

        // RFC 6891 §6.1.3: respond with BADVERS and a clean version-0 OPT if EDNS version > 0.
        if req.edns.as_ref().is_some_and(|e| e.version() > 0) {
            resp.add_query(req.queries[0].clone());
            resp.metadata.response_code = ResponseCode::BADVERS;
            let mut opt = hickory_resolver::proto::op::Edns::new();
            opt.set_max_payload(MAX_UDP_DNS_LEN as u16);
            resp.set_edns(opt);
            return resp.to_vec().ok();
        }

        let query = req.queries[0].clone();
        resp.add_query(query.clone());
        // Use ASCII punycode (`to_ascii`, NOT `to_utf8`) so `xn--...` blocklists & split-DNS
        // rules match consistently and use `name_matches_suffix` (label-aware) for routing!
        let qname_name = query.name().to_lowercase();
        let qname_lower = qname_name.to_ascii();
        let qtype = query.query_type();
        let client_dnssec_ok = req
            .edns
            .as_ref()
            .map(|e| e.flags().dnssec_ok)
            .unwrap_or(false);
        let client_wants_ad = req.metadata.authentic_data || client_dnssec_ok;

        // 1. Static split-DNS (e.g. Tailscale MagicDNS `*.ts.net.`)
        let mut chosen: Option<(RouteKind, bool, TokioResolver)> = None;
        let mut best_suffix_len = 0usize;
        for entry in &self.static_splits {
            for suf in &entry.domains {
                if name_matches_suffix(&qname_name, suf) && suf.len() > best_suffix_len {
                    best_suffix_len = suf.len();
                    chosen = Some((
                        RouteKind::TailscaleSplit,
                        entry.allow_private_answers,
                        entry.resolver.clone(),
                    ));
                }
            }
        }

        // 2. Dynamic LAN split-DNS (active lowest-metric interface's search domains)
        let active_lan_domains: Vec<String> = {
            let dyn_map = self.dynamic_dns.read().await;
            let best_lan = dyn_map
                .values()
                .filter(|v| v.resolver.is_some())
                .min_by_key(|v| v.metric);
            if let Some(lan) = best_lan
                && let Some(r) = &lan.resolver
            {
                if chosen.is_none() {
                    let matches_lan = lan
                        .search_domains
                        .iter()
                        .any(|suf| name_matches_suffix(&qname_name, suf))
                        || name_matches_suffix(&qname_name, "lan.")
                        || name_matches_suffix(&qname_name, "home.arpa.");
                    if matches_lan {
                        chosen = Some((RouteKind::LanSplit, true, r.clone()));
                    } else if self.captive_remaining_secs().await > 0 {
                        chosen = Some((RouteKind::CaptivePortal, true, r.clone()));
                    }
                }
                lan.search_domains.clone()
            } else {
                Vec::new()
            }
        };

        // 3. Default: encrypted DNS-over-TLS/DoH + DNSSEC (check in-memory blocklist first!)
        let (route_kind, allow_private, resolver) = chosen.unwrap_or_else(|| {
            (RouteKind::EncryptedDot, false, self.dot_resolver.clone())
        });

        if route_kind == RouteKind::EncryptedDot
            && self.blocklist_enabled.load(Ordering::Relaxed)
            && is_domain_blocked(&qname_lower, &self.blocklist)
        {
            self.blocked_domains.fetch_add(1, Ordering::Relaxed);
            debug!(qname = %qname_lower, ?qtype, "Blocked domain via in-memory blocklist (NXDOMAIN)");
            resp.metadata.response_code = ResponseCode::NXDomain;
            return resp.to_vec().ok();
        }

        match route_kind {
            RouteKind::TailscaleSplit => {
                self.queries_tailscale.fetch_add(1, Ordering::Relaxed);
            }
            RouteKind::LanSplit => {
                self.queries_lan_split.fetch_add(1, Ordering::Relaxed);
            }
            RouteKind::CaptivePortal => {
                self.queries_captive_portal.fetch_add(1, Ordering::Relaxed);
            }
            RouteKind::EncryptedDot => {}
        }

        debug!(qname = %qname_lower, ?qtype, ?route_kind, "Resolving DNS query");

        let lookup_res = if route_kind == RouteKind::EncryptedDot {
            let has_doh = self.doh_resolver.is_some();
            let is_local_rfc6761 = is_rfc6761_local_name(&qname_name);
            let choice = self.dot_circuit.lock().unwrap().choose_with_probe(
                Instant::now(),
                has_doh,
                !is_local_rfc6761,
            );
            match choice {
                TransportChoice::UseDohDirect => {
                    // Circuit breaker open (or another query is already probing DoT):
                    // go directly to DoH (443) with zero 853 timeout penalty & full DoH cache hit!
                    self.queries_encrypted_doh.fetch_add(1, Ordering::Relaxed);
                    self.doh_resolver
                        .as_ref()
                        .unwrap()
                        .lookup(query.name().clone(), qtype)
                        .await
                }
                TransportChoice::TryDot { is_probe } => {
                    let dot_attempt = if is_probe {
                        // Use the 0-cache probe resolver so cached/local hits never falsely mark DoT recovered!
                        match tokio::time::timeout(
                            Duration::from_secs(DOT_PROBE_TIMEOUT_SECS),
                            self.dot_probe_resolver.lookup(query.name().clone(), qtype),
                        )
                        .await
                        {
                            Ok(r) => Some(r),
                            Err(_) => None, // Probe timed out -> treat as transport failure
                        }
                    } else {
                        Some(self.dot_resolver.lookup(query.name().clone(), qtype).await)
                    };

                    // Only genuine transport/timeout errors trip the DoT -> DoH circuit breaker;
                    // SERVFAIL, REFUSED, DNSSEC-Bogus, NXDOMAIN, and NODATA stay on DoT!
                    let dot_is_transport_err = match &dot_attempt {
                        None => true,
                        Some(Ok(_)) => false,
                        Some(Err(e)) => e.is_transport_error(),
                    };

                    if !dot_is_transport_err {
                        self.queries_encrypted_dot.fetch_add(1, Ordering::Relaxed);
                        if !is_local_rfc6761 && self.dot_circuit.lock().unwrap().on_dot_success() {
                            info!(
                                qname = %qname_lower,
                                "DoT (port 853) recovered; switched back from DoH fallback to DotPrimary"
                            );
                        }
                        dot_attempt.unwrap()
                    } else if let Some(doh) = &self.doh_resolver {
                        if let Some(backoff_secs) = self
                            .dot_circuit
                            .lock()
                            .unwrap()
                            .on_dot_transport_failure(Instant::now(), true)
                        {
                            warn!(
                                qname = %qname_lower,
                                is_probe,
                                retry_dot_in_secs = backoff_secs,
                                "DoT (port 853) unreachable; using encrypted DoH (port 443) fallback"
                            );
                        }
                        self.queries_encrypted_doh.fetch_add(1, Ordering::Relaxed);
                        doh.lookup(query.name().clone(), qtype).await
                    } else {
                        self.queries_encrypted_dot.fetch_add(1, Ordering::Relaxed);
                        dot_attempt.unwrap()
                    }
                }
            }
        } else {
            resolver.lookup(query.name().clone(), qtype).await
        };

        match lookup_res {
            Ok(lookup) => {
                let enforce_rebind =
                    !allow_private && self.block_rebinding.load(Ordering::Relaxed);
                // Plaintext routes (LAN, captive portal, static split such as Tailscale) are where
                // attacker-controlled DNS lives: never let them return loopback/unspecified/0.0.0.0
                // (any form), regardless of `allow_private_answers` or the rebinding toggle.
                let untrusted_route = route_kind != RouteKind::EncryptedDot;
                let block_tailscale_and_ll =
                    matches!(route_kind, RouteKind::LanSplit | RouteKind::CaptivePortal);
                let cap_ttl = matches!(route_kind, RouteKind::LanSplit | RouteKind::CaptivePortal);
                let check_cname_blocklist = route_kind == RouteKind::EncryptedDot
                    && self.blocklist_enabled.load(Ordering::Relaxed);
                let mut rebind_blocked = false;
                let mut cname_cloaked = false;
                // Compute cryptographic DNSSEC summary on the UNSTRIPPED lookup answers BEFORE
                // filtering NSEC/NSEC3/RRSIG!
                let raw_dnssec_secure = !lookup.answers().is_empty()
                    && hickory_resolver::proto::dnssec::DnssecSummary::from_records(
                        lookup.answers().iter(),
                    ) == hickory_resolver::proto::dnssec::DnssecSummary::Secure
                    && answer_chain_authentic(&qname_name, lookup.answers());
                let mut records: Vec<Record> = Vec::new();
                for rec in lookup.answers() {
                    // RFC 4035 §3.2.1: omit DNSSEC meta-records unless client requested DO=1 or queried them
                    let rtype = rec.record_type();
                    if !client_dnssec_ok
                        && rtype != qtype
                        && matches!(
                            rtype,
                            hickory_resolver::proto::rr::RecordType::RRSIG
                                | hickory_resolver::proto::rr::RecordType::NSEC
                                | hickory_resolver::proto::rr::RecordType::NSEC3
                        )
                    {
                        continue;
                    }
                    // Block CNAME cloaking against the in-memory domain blocklist
                    if check_cname_blocklist
                        && let RData::CNAME(c) = &rec.data
                        && is_domain_blocked(&c.0.to_lowercase().to_ascii(), &self.blocklist)
                    {
                        cname_cloaked = true;
                        break;
                    }
                    // Block DNS rebinding pivots via HTTPS/SVCB target_name, CNAME, DNAME, SRV, MX
                    // pointing into localhost, LAN, or private split-DNS (e.g. Tailnet) zones!
                    if enforce_rebind
                        && let Some(target_name) = extract_record_target_name(&rec.data)
                    {
                        let targets_private_zone =
                            name_matches_suffix(&target_name, "localhost.")
                                || name_matches_suffix(&target_name, "localhost.localdomain.")
                                || name_matches_suffix(&target_name, "ip6-localhost.")
                                || name_matches_suffix(&target_name, "ip6-loopback.")
                                || name_matches_suffix(&target_name, "local.")
                                || name_matches_suffix(&target_name, "lan.")
                                || name_matches_suffix(&target_name, "home.arpa.")
                                || active_lan_domains
                                    .iter()
                                    .any(|s| name_matches_suffix(&target_name, s))
                                || self.static_splits.iter().any(|sp| {
                                    sp.allow_private_answers
                                        && sp
                                            .domains
                                            .iter()
                                            .any(|s| name_matches_suffix(&target_name, s))
                                });
                        if targets_private_zone {
                            rebind_blocked = true;
                            warn!(
                                qname = %qname_lower,
                                target = %target_name,
                                ?rtype,
                                "SECURITY: Blocked DNS rebinding target-name pivot into private/local zone"
                            );
                            continue;
                        }
                    }
                    let rec_ips = extract_record_ips(&rec.data);
                    if enforce_rebind
                        && let Some(&ip) = rec_ips.iter().find(|&&ip| is_rebinding_ip(ip))
                    {
                        rebind_blocked = true;
                        warn!(
                            qname = %qname_lower,
                            %ip,
                            ?rtype,
                            "SECURITY: Blocked DNS rebinding private/special IP from public resolver"
                        );
                        continue;
                    }
                    if untrusted_route
                        && let Some(&ip) = rec_ips.iter().find(|&&ip| {
                            is_always_forbidden_ip(ip)
                                || (block_tailscale_and_ll && is_tailscale_or_link_local_ip(ip))
                        })
                    {
                        rebind_blocked = true;
                        warn!(
                            qname = %qname_lower,
                            %ip,
                            ?rtype,
                            ?route_kind,
                            "SECURITY: Blocked forbidden/Tailscale/link-local answer from plaintext resolver"
                        );
                        continue;
                    }
                    let mut rec = rec.clone();
                    if cap_ttl {
                        rec.ttl = rec.ttl.min(MAX_UNTRUSTED_ROUTE_TTL);
                    }
                    records.push(rec);
                }
                if cname_cloaked {
                    self.blocked_domains.fetch_add(1, Ordering::Relaxed);
                    debug!(qname = %qname_lower, ?qtype, "Blocked CNAME-cloaked domain via blocklist (NXDOMAIN)");
                    resp.metadata.response_code = ResponseCode::NXDomain;
                } else {
                    if rebind_blocked {
                        self.blocked_rebinding.fetch_add(1, Ordering::Relaxed);
                        // Mutated RRset must NEVER carry stale RRSIGs or AD=1!
                        records.retain(|r| {
                            r.record_type() != hickory_resolver::proto::rr::RecordType::RRSIG
                        });
                    }
                    // If rebind stripping left no address/target-bearing records (e.g. only dangling
                    // intermediate CNAMEs when qtype != CNAME), return REFUSED with empty answers!
                    let only_dangling_cnames = qtype != hickory_resolver::proto::rr::RecordType::CNAME
                        && !records
                            .iter()
                            .any(|r| r.record_type() != hickory_resolver::proto::rr::RecordType::CNAME);
                    if rebind_blocked && (records.is_empty() || only_dangling_cnames) {
                        resp.metadata.response_code = ResponseCode::Refused;
                    } else {
                        // RFC 4035 §3.2.3 & RFC 6840 §5.8: derive AD=1 strictly from unstripped
                        // local cryptographic DnssecSummary::Secure + verified qname->answer chain!
                        if route_kind == RouteKind::EncryptedDot
                            && self.cfg.dnssec
                            && !rebind_blocked
                            && raw_dnssec_secure
                            && client_wants_ad
                        {
                            resp.metadata.authentic_data = true;
                        }
                        resp.add_answers(records);
                        resp.metadata.response_code = ResponseCode::NoError;
                    }
                }
            }
            Err(e) => {
                if e.is_nx_domain() {
                    resp.metadata.response_code = ResponseCode::NXDomain;
                } else if e.is_no_records_found() {
                    resp.metadata.response_code = ResponseCode::NoError;
                } else {
                    self.upstream_errors.fetch_add(1, Ordering::Relaxed);
                    debug!(qname = %qname_lower, err = %e, "Upstream DNS lookup failed");
                    resp.metadata.response_code = ResponseCode::ServFail;
                }
            }
        }

        // Construct a clean version-0 EDNS0 OPT record (never cloning arbitrary client OPT blobs!)
        let max_udp = req
            .edns
            .as_ref()
            .map(|e| e.max_payload() as usize)
            .unwrap_or(512)
            .clamp(512, MAX_UDP_DNS_LEN);
        if req.edns.is_some() {
            let mut resp_edns = hickory_resolver::proto::op::Edns::new();
            resp_edns.set_max_payload(max_udp as u16);
            resp_edns.set_dnssec_ok(client_dnssec_ok && self.cfg.dnssec);
            resp.set_edns(resp_edns);
        }

        let wire = resp.to_vec().ok()?;
        if is_udp && wire.len() > max_udp {
            // Clean RFC 1035 truncation (drops answer RRs & sets TC=1 instead of slicing mid-RR)
            return resp.truncate().to_vec().ok();
        }
        Some(wire)
    }
}

pub async fn serve_udp(socket: UdpSocket, engine: Arc<DnsEngine>) {
    let socket = Arc::new(socket);
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
    let mut buf = vec![0u8; MAX_UDP_DNS_LEN];
    loop {
        let Ok((n, peer)) = socket.recv_from(&mut buf).await else {
            continue;
        };
        if n < 12 || n > MAX_UDP_DNS_LEN {
            continue;
        }
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let packet = buf[..n].to_vec();
        let sock = Arc::clone(&socket);
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) = eng.handle_dns_packet(&packet, true).await {
                let _ = sock.send_to(&reply, peer).await;
            }
        });
    }
}

pub async fn serve_tcp(listener: TcpListener, engine: Arc<DnsEngine>) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_QUERIES));
    loop {
        let Ok((stream, _peer)) = listener.accept().await else {
            continue;
        };
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            continue;
        };
        let eng = Arc::clone(&engine);
        tokio::spawn(async move {
            let _permit = permit;
            let _ = handle_tcp_client(stream, eng).await;
        });
    }
}

async fn handle_tcp_client(mut stream: TcpStream, engine: Arc<DnsEngine>) -> anyhow::Result<()> {
    let _ = stream.set_nodelay(true);
    let conn_deadline = Instant::now() + Duration::from_secs(15);
    // Support up to 16 pipelined queries on one TCP connection with a 15s total connection deadline
    // and 2s write timeout so slow local readers cannot pin all 128 semaphore permits!
    for _ in 0..16 {
        let Some(rem) = conn_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let io_wait = rem.min(Duration::from_secs(5));
        let mut len_buf = [0u8; 2];
        match tokio::time::timeout(io_wait, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {}
            _ => break,
        }
        let qlen = u16::from_be_bytes(len_buf) as usize;
        if qlen < 12 || qlen > MAX_TCP_DNS_LEN {
            break;
        }
        let Some(rem) = conn_deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        let mut qbuf = vec![0u8; qlen];
        if tokio::time::timeout(rem.min(Duration::from_secs(5)), stream.read_exact(&mut qbuf))
            .await
            .is_err()
        {
            break;
        }
        if let Some(reply) = engine.handle_dns_packet(&qbuf, false).await {
            if reply.len() > u16::MAX as usize {
                break;
            }
            let rlen = (reply.len() as u16).to_be_bytes();
            let write_ok = tokio::time::timeout(Duration::from_secs(2), async {
                stream.write_all(&rlen).await?;
                stream.write_all(&reply).await
            })
            .await
            .is_ok_and(|r| r.is_ok());
            if !write_ok {
                break;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rebinding_guard_blocks_private_loopback_cgnat_and_ula_but_allows_public() {
        assert!(is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))));
        assert!(is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 254))));
        assert!(is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(100, 96, 133, 56))));
        assert!(is_rebinding_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        assert!(is_rebinding_ip(IpAddr::V6("fd7a:115c:a1e0::53".parse().unwrap())));
        // SIIT, 6to4, Teredo, RFC 8215 /48 NAT64, fec0::/10, 100::/64
        assert!(is_rebinding_ip(IpAddr::V6("::ffff:0:127.0.0.1".parse().unwrap())));
        assert!(is_rebinding_ip(IpAddr::V6("2002:7f00:0001::1".parse().unwrap())));
        assert!(is_rebinding_ip(IpAddr::V6("2001:0:4136:e378:8000:63bf:80ff:fffe".parse().unwrap()))); // Teredo -> 127.0.0.1
        assert!(is_rebinding_ip(IpAddr::V6("64:ff9b:1:0:7f00:0001:0101:0101".parse().unwrap())));
        assert!(is_rebinding_ip(IpAddr::V6("fec0::1".parse().unwrap())));
        assert!(is_rebinding_ip(IpAddr::V6("100::1".parse().unwrap())));
        // Tailscale & link-local blocked on Captive/LAN routes
        assert!(is_tailscale_or_link_local_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_tailscale_or_link_local_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))));
        assert!(is_tailscale_or_link_local_ip(IpAddr::V6("fd7a:115c:a1e0::1".parse().unwrap())));
        assert!(is_tailscale_or_link_local_ip(IpAddr::V6("fe80::1".parse().unwrap())));
        assert!(!is_tailscale_or_link_local_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
        assert!(is_rebinding_ip(IpAddr::V6("fe80::1".parse().unwrap())));

        assert!(!is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));
        assert!(!is_rebinding_ip(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))));
        assert!(!is_rebinding_ip(IpAddr::V6("2606:4700:4700::1111".parse().unwrap())));
    }

    #[test]
    fn always_forbidden_covers_every_encoding_of_loopback_and_unspecified() {
        let forbidden = [
            "127.0.0.1", "127.8.9.10", "0.0.0.0", "0.1.2.3", "224.0.0.1", "255.255.255.255",
            "::1", "::", "::ffff:127.0.0.1", "::ffff:0.0.0.0", "::127.0.0.53", "64:ff9b::7f00:1",
            "ff02::1",
        ];
        for ip in forbidden {
            assert!(is_always_forbidden_ip(ip.parse().unwrap()), "{ip} must be forbidden");
        }
        // LAN / tailnet answers stay allowed on their own routes.
        for ip in ["192.168.1.10", "10.0.0.1", "100.101.102.103", "fd7a:115c:a1e0::1", "fe80::1", "1.1.1.1"] {
            assert!(!is_always_forbidden_ip(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[test]
    fn rebinding_guard_covers_nat64_compat_benchmark_and_reserved() {
        for ip in ["64:ff9b::c0a8:101", "64:ff9b:1::a00:1", "::ffff:10.0.0.1", "198.18.0.1", "198.19.255.1", "240.0.0.1"] {
            assert!(is_rebinding_ip(ip.parse().unwrap()), "{ip} must be blocked");
        }
        for ip in ["64:ff9b::808:808", "198.20.0.1", "2001:db8::1"] {
            assert!(!is_rebinding_ip(ip.parse().unwrap()), "{ip} must be allowed");
        }
    }

    #[tokio::test]
    async fn captive_mode_needs_a_lan_and_ends_when_the_network_changes() {
        let engine = DnsEngine::new(DnsConfig::default());
        // No LAN resolver yet: refusing prevents "pre-arming" captive mode for the next network.
        assert!(engine.enable_captive_portal(300).await.is_err());

        let cafe: IpAddr = "192.168.1.1".parse().unwrap();
        engine.set_dynamic_dns("wlan-rs0".into(), 600, vec![cafe], vec![]).await;
        engine.enable_captive_portal(300).await.unwrap();
        assert!(engine.captive_remaining_secs().await > 0);

        // Same network refreshed (e.g. RA/DHCP renew): captive mode stays.
        engine.set_dynamic_dns("wlan-rs0".into(), 600, vec![cafe], vec![]).await;
        assert!(engine.captive_remaining_secs().await > 0);

        // Different DNS servers (new network after suspend): captive mode ends immediately.
        let other: IpAddr = "10.66.0.1".parse().unwrap();
        engine.set_dynamic_dns("wlan-rs0".into(), 600, vec![other], vec![]).await;
        assert_eq!(engine.captive_remaining_secs().await, 0);

        // Interface going away ends it too.
        engine.enable_captive_portal(300).await.unwrap();
        engine.clear_dynamic_dns("wlan-rs0").await;
        assert_eq!(engine.captive_remaining_secs().await, 0);
    }

    #[tokio::test]
    async fn dynamic_dns_rejects_mapped_loopback_servers() {
        let engine = DnsEngine::new(DnsConfig::default());
        let bad: Vec<IpAddr> = ["::ffff:127.0.0.53", "127.0.0.53", "::", "::127.0.0.1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        engine.set_dynamic_dns("eth-rs0".into(), 90, bad, vec![]).await;
        assert!(engine.active_lan().await.is_none());
    }

    #[test]
    fn split_dns_suffix_matching_prevents_partial_label_bypass() {
        assert!(domain_matches_suffix("kafkax64.cloudforest-halibut.ts.net.", "ts.net."));
        assert!(domain_matches_suffix("ts.net.", "ts.net."));
        // MUST NOT match "evilts.net."!
        assert!(!domain_matches_suffix("evilts.net.", "ts.net."));
        assert!(!domain_matches_suffix("notts.net.", "ts.net."));
    }

    #[test]
    fn dns_suffix_normalizer_rejects_control_and_shell_injection() {
        assert_eq!(normalize_dns_suffix("Home"), "home.");
        assert_eq!(normalize_dns_suffix(".ts.net."), "ts.net.");
        assert_eq!(normalize_dns_suffix("evil;rm -rf /"), "");
        assert_eq!(normalize_dns_suffix("bad\nnameserver 6.6.6.6"), "");
    }

    #[test]
    fn dynamic_lan_split_dns_rejects_public_tlds_and_domains_to_prevent_dot_downgrade() {
        assert!(is_safe_dynamic_lan_suffix("home."));
        assert!(is_safe_dynamic_lan_suffix("home.arpa."));
        assert!(is_safe_dynamic_lan_suffix("lan."));
        assert!(is_safe_dynamic_lan_suffix("office.lan."));
        assert!(is_safe_dynamic_lan_suffix("fritz.box."));

        // Rogue DHCP/RA advertisements MUST NOT hijack public TLDs or domains out of DoT!
        assert!(!is_safe_dynamic_lan_suffix("com."));
        assert!(!is_safe_dynamic_lan_suffix("org."));
        assert!(!is_safe_dynamic_lan_suffix("net."));
        assert!(!is_safe_dynamic_lan_suffix("google.com."));
        assert!(!is_safe_dynamic_lan_suffix("github.com."));
        assert!(!is_safe_dynamic_lan_suffix("evilhome."));
    }

    #[test]
    fn dot_doh_circuit_breaker_transitions_backoff_single_probe_and_recovery() {
        let mut cb = DotCircuitBreaker::new();
        let t0 = Instant::now();

        // 1. Starts in DotPrimary
        assert_eq!(cb.choose(t0, true), TransportChoice::TryDot { is_probe: false });
        assert_eq!(cb.snapshot(t0), ("dot", 0));

        // 2. First DoT transport failure trips circuit into DohFallback for 60s
        assert_eq!(cb.on_dot_transport_failure(t0, true), Some(60));
        assert_eq!(cb.snapshot(t0 + Duration::from_secs(10)), ("doh_fallback", 50));

        // 3. Subsequent queries during backoff bypass 853 completely (zero timeout penalty!)
        assert_eq!(
            cb.choose(t0 + Duration::from_secs(30), true),
            TransportChoice::UseDohDirect
        );

        // 4. When 60s expires, EXACTLY ONE query gets HalfOpenProbe; concurrent queries stay on DoH!
        let t60 = t0 + Duration::from_secs(60);
        assert_eq!(cb.choose(t60, true), TransportChoice::TryDot { is_probe: true });
        assert_eq!(cb.snapshot(t60), ("dot_probe", 0));
        assert_eq!(
            cb.choose(t60 + Duration::from_millis(50), true),
            TransportChoice::UseDohDirect
        );

        // 5. Probe fails -> exponential backoff doubles 60 -> 120 -> 240 -> 300 (capped)
        assert_eq!(cb.on_dot_transport_failure(t60 + Duration::from_secs(1), true), Some(120));
        let t181 = t60 + Duration::from_secs(121);
        assert_eq!(cb.choose(t181, true), TransportChoice::TryDot { is_probe: true });
        assert_eq!(cb.on_dot_transport_failure(t181, true), Some(240));
        let t421 = t181 + Duration::from_secs(240);
        assert_eq!(cb.choose(t421, true), TransportChoice::TryDot { is_probe: true });
        assert_eq!(cb.on_dot_transport_failure(t421, true), Some(300));

        // 6. Probe succeeds -> immediately recovers to DotPrimary and resets backoff!
        let t721 = t421 + Duration::from_secs(300);
        assert_eq!(cb.choose(t721, true), TransportChoice::TryDot { is_probe: true });
        assert!(cb.on_dot_success());
        assert_eq!(cb.snapshot(t721), ("dot", 0));
        assert_eq!(cb.on_dot_transport_failure(t721, true), Some(60));

        // 7. Network change immediately resets DohFallback -> DotPrimary
        assert!(cb.on_network_changed());
        assert_eq!(cb.snapshot(t721), ("dot", 0));
        assert!(!cb.on_network_changed());
    }

    #[test]
    fn blocklist_parses_hosts_adguard_plain_and_matches_subdomains_without_blocking_tlds() {
        let sample = "\
# Comment line
! AdGuard comment
0.0.0.0 doubleclick.net
127.0.0.1 localhost
||telemetry.example.org^
@@||allowed.example.org^
ads.tracker.test # inline comment
com
";
        let mut set = HashSet::new();
        parse_blocklist_str(sample, &mut set);
        assert_eq!(set.len(), 3);
        assert!(is_domain_blocked("doubleclick.net.", &set));
        assert!(is_domain_blocked("stats.g.doubleclick.net.", &set));
        assert!(is_domain_blocked("sub.telemetry.example.org.", &set));
        assert!(is_domain_blocked("ads.tracker.test.", &set));
        assert!(!is_domain_blocked("notdoubleclick.net.", &set));
        assert!(!is_domain_blocked("localhost.", &set));
        assert!(!is_domain_blocked("example.com.", &set));
    }

    #[test]
    fn blocklist_rejects_protected_infra_domains_and_their_parent_suffixes() {
        let adversarial = "\
dns.quad9.net
quad9.net
raw.githubusercontent.com
githubusercontent.com
time.cloudflare.com
cloudflare.com
github.com
tailscale.com
evilgithub.com
ads.doubleclick.net
";
        let mut set = HashSet::new();
        parse_blocklist_str(adversarial, &mut set);
        assert!(!is_domain_blocked("dns.quad9.net.", &set));
        assert!(!is_domain_blocked("raw.githubusercontent.com.", &set));
        assert!(!is_domain_blocked("time.cloudflare.com.", &set));
        assert!(!is_domain_blocked("github.com.", &set));
        assert!(!is_domain_blocked("tailscale.com.", &set));
        assert!(is_domain_blocked("evilgithub.com.", &set));
        assert!(is_domain_blocked("ads.doubleclick.net.", &set));
    }

    #[test]
    fn rfc6761_local_names_cannot_probe_dot_and_root_suffix_never_matches() {
        use hickory_resolver::proto::rr::Name;

        let example = Name::from_ascii("example.com.").unwrap();
        assert!(!name_matches_suffix(&example, "."));
        assert!(!name_matches_suffix(&example, ""));
        assert!(name_matches_suffix(&example, "com."));
        assert!(name_matches_suffix(&example, "example.com."));

        let escaped = Name::from_ascii(r"evil\.lan.").unwrap();
        assert!(!name_matches_suffix(&escaped, "lan."));

        assert!(is_rfc6761_local_name(&Name::from_ascii("localhost.").unwrap()));
        assert!(is_rfc6761_local_name(&Name::from_ascii("foo.localhost.").unwrap()));
        assert!(is_rfc6761_local_name(&Name::from_ascii("test.invalid.").unwrap()));
        assert!(is_rfc6761_local_name(&Name::from_ascii("x.onion.").unwrap()));
        assert!(is_rfc6761_local_name(&Name::from_ascii("1.0.0.127.in-addr.arpa.").unwrap()));
        assert!(!is_rfc6761_local_name(&example));

        let t0 = Instant::now();
        let mut cb = DotCircuitBreaker::new();
        assert_eq!(cb.on_dot_transport_failure(t0, true), Some(60));
        let t60 = t0 + Duration::from_secs(60);
        // Local RFC 6761 query must NOT trigger a HalfOpenProbe!
        assert_eq!(
            cb.choose_with_probe(t60, true, false),
            TransportChoice::UseDohDirect
        );
        assert_eq!(cb.snapshot(t60).0, "doh_fallback");
        // Real external query triggers HalfOpenProbe as expected
        assert_eq!(
            cb.choose_with_probe(t60, true, true),
            TransportChoice::TryDot { is_probe: true }
        );
    }
}
