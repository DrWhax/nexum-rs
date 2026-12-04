//! IPC protocols for `nexum-netd`:
//! - External `SO_PEERCRED`-authenticated Unix control socket (`/run/nexum-netd/control.sock`)
//!   for `nexum-tray` & CLI.
//! - Internal supervisor <-> zero-cap worker JSON-over-socketpair protocol + `SCM_RIGHTS` FD passing.

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::RawFd;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum NetControlRequest {
    Status,
    Renew { iface: String },
    SetProfile { iface: String, profile: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "ok", rename_all = "snake_case")]
pub enum NetControlResponse {
    Status(NetDaemonStatus),
    Error { message: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IfaceLeaseStatus {
    pub name: String,
    pub carrier_up: bool,
    pub metric: u32,
    pub active_profile: String,
    pub available_profiles: Vec<String>,
    pub ipv4: Option<String>,
    pub gateway4: Option<String>,
    pub lease4_remaining_secs: Option<u64>,
    pub ipv6_addrs: Vec<String>,
    pub gateway6: Option<String>,
    pub dns_servers: Vec<String>,
    pub search_domains: Vec<String>,
    /// RFC 8910 Captive Portal URI advertised by DHCPv4 Option 114 or IPv6 RA Option 37.
    #[serde(default)]
    pub captive_portal_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetDaemonStatus {
    pub interfaces: Vec<IfaceLeaseStatus>,
    pub default_route_iface: Option<String>,
    pub worker_pid: u32,
    pub worker_zero_cap: bool,
    pub landlock_abi: u32,
    pub seccomp_active: bool,
}

/// Validated DHCPv4 lease sent from the zero-cap worker to the `CAP_NET_ADMIN` supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedLeaseV4 {
    pub iface: String,
    pub address: Ipv4Addr,
    pub prefix_len: u8,
    pub gateway: Option<Ipv4Addr>,
    pub server_id: Ipv4Addr,
    pub dns_servers: Vec<Ipv4Addr>,
    pub domain: Option<String>,
    pub mtu: Option<u16>,
    pub lease_secs: u32,
    pub t1_secs: u32,
    pub t2_secs: u32,
    /// RFC 8910 DHCPv4 Option 114 Captive Portal URI (sanitized `http://`/`https://`).
    #[serde(default)]
    pub captive_portal_url: Option<String>,
}

/// Validated IPv6 SLAAC / DHCPv6 lease sent from the zero-cap worker to the supervisor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedLeaseV6 {
    pub iface: String,
    pub addresses: Vec<(Ipv6Addr, u8, u32, u32)>, // (addr, prefix_len, preferred_lft, valid_lft)
    /// Link-local source address of the router that sent this RA (used per RFC 4861 §6.3.4 so a
    /// `router_lifetime == 0` RA from a different router cannot withdraw the active default route).
    #[serde(default)]
    pub router_src: Option<Ipv6Addr>,
    pub gateway: Option<Ipv6Addr>,
    pub router_lifetime_secs: u16,
    pub dns_servers: Vec<Ipv6Addr>,
    pub search_domains: Vec<String>,
    pub mtu: Option<u32>,
    /// RFC 8910 IPv6 RA Option 37 Captive Portal URI (sanitized `http://`/`https://`).
    #[serde(default)]
    pub captive_portal_url: Option<String>,
}

/// Strip ASCII/Unicode control characters (including ANSI ESC / 8-bit C1 CSI) and BiDi/invisible
/// formatting codepoints from untrusted over-the-air strings (SSIDs, BT/BLE names, USB product
/// strings, RFC 8910 portal URLs, split-DNS domains) before rendering to a terminal or GUI.
pub fn sanitize_display(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    let mut count = 0usize;
    for c in s.chars() {
        let forbidden = c.is_control()
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            );
        if forbidden {
            continue;
        }
        if count >= max_chars {
            out.push('…');
            break;
        }
        out.push(c);
        count += 1;
    }
    out
}

fn is_forbidden_portal_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_loopback()
        || v4.is_unspecified()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_multicast()
        || o[0] == 0
        || o[0] >= 224
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10 Tailscale / CGNAT
}

fn is_forbidden_portal_ipv6(v6: Ipv6Addr) -> bool {
    if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_forbidden_portal_ipv4(mapped);
    }
    let ip = std::net::IpAddr::V6(v6);
    if nexum_dnsd::resolver::is_always_forbidden_ip(ip)
        || nexum_dnsd::resolver::is_tailscale_or_link_local_ip(ip)
    {
        return true;
    }
    let seg = v6.segments();
    // Reject deprecated IPv4-compatible (::a.b.c.d), site-local (fec0::/10), RFC 8215 NAT64,
    // and discard (100::/64) prefixes as well.
    (seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001)
        || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0)
}

/// Returns `true` if `label` looks like a numeric (decimal, octal, or `0x` hex) IPv4 component
/// accepted by legacy `inet_aton` / browser parsers (e.g. `127`, `0177`, `0x7f000001`, `2130706433`).
fn is_numeric_or_hex_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label.strip_prefix("0x").or_else(|| label.strip_prefix("0X")) {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

/// Parse and validate the authority host of an RFC 8910 Captive Portal URL, returning the
/// validated host string (without port) if safe, or `None` if it targets loopback, link-local,
/// multicast, unspecified, Tailscale (`100.64.0.0/10`, `fd7a:115c:a1e0::/48`, `*.ts.net`),
/// contains `@` userinfo, or uses shorthand/hex/octal/integer IPv4 obfuscation.
pub fn captive_portal_host(url: &str) -> Option<String> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))?;
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return None;
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal (no zone IDs permitted)
        let close = after_open.find(']')?;
        let host_inner = &after_open[..close];
        let port_part = &after_open[close + 1..];
        if !port_part.is_empty() {
            let p_str = port_part.strip_prefix(':')?;
            let port: u16 = p_str.parse().ok()?;
            if port == 0 {
                return None;
            }
        }
        if host_inner.contains('%') {
            return None;
        }
        let v6: Ipv6Addr = host_inner.parse().ok()?;
        if is_forbidden_portal_ipv6(v6) {
            return None;
        }
        return Some(format!("[{v6}]"));
    }

    // Hostname or IPv4 literal with optional :port
    let host_raw = match authority.rfind(':') {
        Some(idx) => {
            let p_str = &authority[idx + 1..];
            let port: u16 = p_str.parse().ok()?;
            if port == 0 {
                return None;
            }
            &authority[..idx]
        }
        None => authority,
    };
    if host_raw.is_empty() || host_raw.contains(':') {
        return None;
    }

    let lower = host_raw.to_ascii_lowercase();
    let trimmed_dot = lower.strip_suffix('.').unwrap_or(&lower);
    if trimmed_dot.is_empty()
        || trimmed_dot.starts_with('.')
        || trimmed_dot.ends_with('.')
        || trimmed_dot.contains("..")
    {
        return None;
    }

    // Reject localhost / Tailnet MagicDNS names outright
    if trimmed_dot == "localhost"
        || trimmed_dot.ends_with(".localhost")
        || trimmed_dot == "localhost.localdomain"
        || trimmed_dot.ends_with(".localhost.localdomain")
        || trimmed_dot == "ip6-localhost"
        || trimmed_dot == "ip6-loopback"
        || trimmed_dot == "ts.net"
        || trimmed_dot.ends_with(".ts.net")
    {
        return None;
    }

    let labels: Vec<&str> = trimmed_dot.split('.').collect();
    // If all labels are numeric/hex (or 1..=4 labels ending in numeric/hex), require canonical dotted-quad IPv4!
    // This blocks `127.1`, `0177.0.0.1`, `0x7f000001`, `2130706433`, etc.
    if labels.len() <= 4 && labels.iter().all(|l| is_numeric_or_hex_label(l)) {
        if labels.len() != 4 {
            return None;
        }
        // Reject octal / leading-zero octets like `0177.0.0.1` or `0x7f.0.0.1`
        for l in &labels {
            if !l.bytes().all(|b| b.is_ascii_digit()) || (l.len() > 1 && l.starts_with('0')) {
                return None;
            }
        }
        let v4: Ipv4Addr = trimmed_dot.parse().ok()?;
        if is_forbidden_portal_ipv4(v4) {
            return None;
        }
        return Some(v4.to_string());
    }

    // Standard DNS hostname validation (RFC 1123): TLD must not be all-numeric
    if labels
        .last()
        .is_none_or(|tld| tld.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    for l in &labels {
        if l.is_empty()
            || l.len() > 63
            || l.starts_with('-')
            || l.ends_with('-')
            || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
    }

    Some(trimmed_dot.to_string())
}

/// Strictly validate and sanitize an untrusted RFC 8910 Captive Portal URI from DHCPv4 Option 114
/// or IPv6 RA Option 37.
///
/// - Returns `None` for `"urn:ietf:params:capport:unrestricted"` (RFC 8910 §2: no captive portal).
/// - Accepts ONLY `https://` or `http://` ASCII URIs up to 256 bytes with no control characters,
///   whitespace, or shell metacharacters, no `@` userinfo in authority, and a validated host that
///   cannot target loopback, link-local, unspecified, multicast, Tailscale, or obfuscated numeric IPs.
pub fn sanitize_captive_portal_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim_end_matches('\0').trim();
    if trimmed.is_empty() || trimmed.len() > 256 {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("urn:ietf:params:capport:unrestricted") {
        return None;
    }
    if !(trimmed.starts_with("https://") || trimmed.starts_with("http://")) {
        return None;
    }
    if !trimmed.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.' | b'_' | b'~' | b':' | b'/' | b'?' | b'#' | b'[' | b']' | b'@'
                    | b'!' | b'&' | b'+' | b',' | b'=' | b'%'
            )
    }) {
        return None;
    }
    // Validate authority & host strictly (rejects `@` userinfo, loopback, link-local, Tailnet, shorthand IPs)
    captive_portal_host(trimmed)?;
    Some(trimmed.to_string())
}

/// Initialization metadata sent once per managed interface along with its 3 pre-opened socket FDs
/// (`dhcp4_packet_fd`, `icmp6_fd`, `dhcp6_udp_fd`) via `SCM_RIGHTS`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerIfaceInit {
    pub name: String,
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub dhcp4: bool,
    pub ipv6_slaac: bool,
    pub dhcp6: bool,
    pub initial_carrier_up: bool,
}

/// Commands from `nexum-netd` supervisor -> zero-cap `nexum-netd --worker`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SupToWorker {
    CarrierUp { iface: String },
    CarrierDown { iface: String },
    Renew { iface: String },
    SetDhcpEnabled { iface: String, dhcp4: bool, ipv6_slaac: bool, dhcp6: bool },
    Shutdown,
}

/// Events from zero-cap `nexum-netd --worker` -> `nexum-netd` supervisor.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerToSup {
    Ready { landlock_abi: u32, seccomp_active: bool },
    LeaseV4(ValidatedLeaseV4),
    LeaseV4Expired { iface: String },
    LeaseV6(ValidatedLeaseV6),
    /// Composed IPv6 DNS state (live RA RDNSS/DNSSL ∪ DHCPv6 Info-Reply, plus the live RA
    /// captive portal URL) after a per-entry lifetime expiry, withdrawal, or DHCPv6 reply. Updates
    /// ONLY the DNS/portal fields of the supervisor's existing IPv6 lease (never addresses or
    /// routes); ignored when there is no IPv6 lease. Re-validated with
    /// [`crate::ipv6::validate_v6_dns_fields`].
    DnsV6 {
        iface: String,
        dns_servers: Vec<Ipv6Addr>,
        search_domains: Vec<String>,
        #[serde(default)]
        captive_portal_url: Option<String>,
    },
}

/// Send a JSON byte payload + up to 3 file descriptors over a `SOCK_SEQPACKET` / `SOCK_STREAM`
/// Unix socketpair using `SCM_RIGHTS`.
#[cfg(unix)]
pub fn send_msg_with_fds(sock: RawFd, payload: &[u8], fds: &[RawFd]) -> Result<()> {
    let mut iov = libc::iovec {
        iov_base: payload.as_ptr() as *mut libc::c_void,
        iov_len: payload.len(),
    };
    let fds_bytes = std::mem::size_of_val(fds);
    let cmsg_space = unsafe { libc::CMSG_SPACE(fds_bytes as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space.max(64)];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    if !fds.is_empty() {
        msg.msg_control = cmsg_buf.as_mut_ptr().cast();
        msg.msg_controllen = cmsg_space as _;
        unsafe {
            let cmsg = libc::CMSG_FIRSTHDR(&msg);
            (*cmsg).cmsg_level = libc::SOL_SOCKET;
            (*cmsg).cmsg_type = libc::SCM_RIGHTS;
            (*cmsg).cmsg_len = libc::CMSG_LEN(fds_bytes as u32) as _;
            std::ptr::copy_nonoverlapping(
                fds.as_ptr().cast::<u8>(),
                libc::CMSG_DATA(cmsg),
                fds_bytes,
            );
        }
    }
    let n = unsafe { libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL) };
    if n < 0 {
        bail!("sendmsg(SCM_RIGHTS) failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Receive a JSON message + optional `SCM_RIGHTS` file descriptors over a `SOCK_SEQPACKET` Unix socketpair.
#[cfg(unix)]
pub fn recv_msg_with_fds(sock: RawFd, max_fds: usize) -> Result<(Vec<u8>, Vec<RawFd>)> {
    let mut data_buf = vec![0u8; 4096];
    let mut iov = libc::iovec {
        iov_base: data_buf.as_mut_ptr().cast(),
        iov_len: data_buf.len(),
    };
    let cmsg_space =
        unsafe { libc::CMSG_SPACE((max_fds * std::mem::size_of::<RawFd>()) as u32) } as usize;
    let mut cmsg_buf = vec![0u8; cmsg_space.max(64)];

    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_space as _;

    let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
    if n <= 0 {
        bail!(
            "recvmsg(SCM_RIGHTS) failed/EOF (rc={n}): {}",
            std::io::Error::last_os_error()
        );
    }
    data_buf.truncate(n as usize);

    let mut fds = Vec::new();
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let hdr_len = libc::CMSG_LEN(0) as usize;
                let data_len = ((*cmsg).cmsg_len as usize).saturating_sub(hdr_len);
                let count = data_len / std::mem::size_of::<RawFd>();
                let ptr = libc::CMSG_DATA(cmsg) as *const RawFd;
                for i in 0..count {
                    fds.push(std::ptr::read_unaligned(ptr.add(i)));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((data_buf, fds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn captive_portal_url_validator_blocks_loopback_tailnet_userinfo_and_obfuscated_ips() {
        // Legitimate portals allowed
        assert_eq!(
            sanitize_captive_portal_url("https://portal.hotel.example/login?id=42").as_deref(),
            Some("https://portal.hotel.example/login?id=42")
        );
        assert_eq!(
            captive_portal_host("https://portal.hotel.example:8443/login").as_deref(),
            Some("portal.hotel.example")
        );
        assert_eq!(
            sanitize_captive_portal_url("http://192.168.10.1/captive").as_deref(),
            Some("http://192.168.10.1/captive")
        );
        assert_eq!(
            sanitize_captive_portal_url("https://[2001:db8::1]/login").as_deref(),
            Some("https://[2001:db8::1]/login")
        );
        // RFC 8910 unrestricted sentinel -> None
        assert_eq!(
            sanitize_captive_portal_url("urn:ietf:params:capport:unrestricted"),
            None
        );

        // Dangerous schemes & control chars
        assert_eq!(sanitize_captive_portal_url("file:///etc/passwd"), None);
        assert_eq!(sanitize_captive_portal_url("javascript:alert(1)"), None);
        assert_eq!(sanitize_captive_portal_url("https://portal.example/a\nb"), None);
        assert_eq!(sanitize_captive_portal_url("https://portal.example/a b"), None);

        // Userinfo phishing (`@` in authority)
        assert_eq!(
            sanitize_captive_portal_url("https://hotel.com@127.0.0.1:8080/admin"),
            None
        );
        assert_eq!(
            sanitize_captive_portal_url("https://user:pass@portal.example/login"),
            None
        );

        // Loopback, localhost, link-local, unspecified, broadcast, multicast
        assert_eq!(sanitize_captive_portal_url("http://127.0.0.1:631/admin"), None);
        assert_eq!(sanitize_captive_portal_url("http://localhost:8080/"), None);
        assert_eq!(sanitize_captive_portal_url("http://foo.localhost./"), None);
        assert_eq!(sanitize_captive_portal_url("http://[::1]:8080/"), None);
        assert_eq!(sanitize_captive_portal_url("http://[::ffff:127.0.0.1]/"), None);
        assert_eq!(sanitize_captive_portal_url("http://[::127.0.0.1]/"), None);
        assert_eq!(sanitize_captive_portal_url("http://0.0.0.0/"), None);
        assert_eq!(sanitize_captive_portal_url("http://169.254.169.254/latest/meta-data"), None);
        assert_eq!(sanitize_captive_portal_url("http://[fe80::1]/"), None);
        assert_eq!(sanitize_captive_portal_url("http://255.255.255.255/"), None);

        // Obfuscated numeric/hex/octal/shorthand IPv4 forms
        assert_eq!(sanitize_captive_portal_url("http://127.1/"), None);
        assert_eq!(sanitize_captive_portal_url("http://2130706433/"), None);
        assert_eq!(sanitize_captive_portal_url("http://0x7f000001/"), None);
        assert_eq!(sanitize_captive_portal_url("http://0177.0.0.1/"), None);

        // Tailscale IPv4 CGNAT, IPv6 ULA, and MagicDNS names
        assert_eq!(sanitize_captive_portal_url("http://100.64.0.1/"), None);
        assert_eq!(sanitize_captive_portal_url("http://100.100.100.100/"), None);
        assert_eq!(sanitize_captive_portal_url("http://[fd7a:115c:a1e0::1]/"), None);
        assert_eq!(sanitize_captive_portal_url("https://box.tailnet.ts.net/"), None);
    }

    #[test]
    fn sanitize_display_strips_ansi_c1_and_bidi_controls() {
        let hostile = "\x1b[31mEvil\u{202E}SSID\u{009B}2J\r\n\u{200B}OK";
        assert_eq!(sanitize_display(hostile, 64), "[31mEvilSSID2JOK");
        assert_eq!(sanitize_display("abcdef", 4), "abcd…");
    }
}
