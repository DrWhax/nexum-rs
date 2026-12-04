//! Pure-Rust IPv6 Router Solicitation / Router Advertisement (RFC 4861 / 8106),
//! RFC 7217 stable-privacy SLAAC address generation (zero MAC leakage!), and DHCPv6 (`dhcproto::v6`).

use crate::ipc::{ValidatedLeaseV6, sanitize_captive_portal_url};
use anyhow::{Result, bail};
use nexum_dnsd::config::normalize_dns_suffix;
use dhcproto::v6::{DhcpOption, Message, MessageType, OptionCode};
use dhcproto::{Decodable, Decoder, Encodable, Encoder};
use sha2::{Digest, Sha256};
use std::net::{Ipv6Addr, SocketAddrV6};

pub const ICMPV6_ROUTER_SOLICITATION: u8 = 133;
pub const ICMPV6_ROUTER_ADVERTISEMENT: u8 = 134;
pub const DHCPV6_CLIENT_PORT: u16 = 546;
pub const DHCPV6_SERVER_PORT: u16 = 547;
pub const ALL_ROUTERS_MCAST: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
pub const ALL_DHCPV6_RELAYS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const ND_OPT_SRC_LINKADDR: u8 = 1;
const ND_OPT_PREFIX_INFO: u8 = 3;
const ND_OPT_MTU: u8 = 5;
const ND_OPT_RDNSS: u8 = 25;
const ND_OPT_DNSSL: u8 = 31;

/// Build an 8-byte (or 16-byte with Source Link-Layer Address option) ICMPv6 Router Solicitation.
/// The kernel fills the ICMPv6 checksum automatically on `IPPROTO_ICMPV6` sockets.
pub fn build_router_solicitation(our_mac: [u8; 6]) -> [u8; 16] {
    let mut rs = [0u8; 16];
    rs[0] = ICMPV6_ROUTER_SOLICITATION; // type = 133
    rs[1] = 0; // code = 0
    // bytes 2..4 = checksum (computed by kernel for IPPROTO_ICMPV6)
    // bytes 4..8 = reserved (0)
    // Source Link-Layer Address option (type=1, len=1 -> 8 bytes)
    rs[8] = ND_OPT_SRC_LINKADDR;
    rs[9] = 1;
    rs[10..16].copy_from_slice(&our_mac);
    rs
}

/// Generate an RFC 7217 stable-privacy SLAAC IPv6 address for a `/64` prefix using SHA-256
/// (never embeds the interface MAC address in the IID!).
pub fn derive_rfc7217_slaac_addr(
    secret: &[u8; 32],
    iface: &str,
    prefix: Ipv6Addr,
    dad_counter: u8,
) -> Ipv6Addr {
    let mut hasher = Sha256::new();
    hasher.update(&prefix.octets()[..8]);
    hasher.update(iface.as_bytes());
    hasher.update([dad_counter]);
    hasher.update(secret);
    let digest = hasher.finalize();

    let mut octets = [0u8; 16];
    octets[..8].copy_from_slice(&prefix.octets()[..8]);
    octets[8..16].copy_from_slice(&digest[..8]);
    // Exclude RFC 5453 reserved IIDs: all-zeros (subnet-router anycast) and fdff:ffff:ffff:ff80..ffff
    let is_reserved_anycast = octets[8..15] == [0xfd, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]
        && octets[15] >= 0x80;
    if octets[8..16] == [0u8; 8] || is_reserved_anycast {
        octets[15] ^= 0x01;
        octets[8] ^= 0x02;
    }
    Ipv6Addr::from(octets)
}

/// Most IPv6 DNS servers / search domains carried in one lease or `DnsV6` update.
pub const MAX_V6_DNS_ENTRIES: usize = 4;

#[derive(Debug, Clone)]
pub struct ParsedRa {
    pub managed_flag: bool,
    pub other_flag: bool,
    pub lease: ValidatedLeaseV6,
    /// Every validated RDNSS server with its own option lifetime (RFC 8106 §5.1), including
    /// lifetime 0 (= withdraw that server). At most [`MAX_V6_DNS_ENTRIES`] live entries plus
    /// [`MAX_V6_DNS_ENTRIES`] withdrawals; first occurrence of an address wins.
    pub rdnss: Vec<(Ipv6Addr, u32)>,
    /// Every normalized DNSSL suffix with its own option lifetime (RFC 8106 §5.2), including
    /// lifetime 0 (= withdraw that suffix). Same caps as `rdnss`.
    pub dnssl: Vec<(String, u32)>,
}

/// Strictly parse an ICMPv6 Router Advertisement (RFC 4861 §6.1.2 + RFC 8106).
///
/// Enforces:
/// - `hoplimit == 255` (prevents off-link forged RAs!)
/// - `src` is a unicast link-local address (`fe80::/10`)
/// - `type == 134 && code == 0 && len >= 16`
/// - `opt_len > 0` on every ND option (prevents infinite-loop DoS)
pub fn parse_router_advertisement(
    iface: &str,
    secret: &[u8; 32],
    src: Ipv6Addr,
    hoplimit: u8,
    packet: &[u8],
) -> Option<ParsedRa> {
    if hoplimit != 255 {
        return None;
    }
    if !is_ipv6_link_local(src) {
        return None;
    }
    if packet.len() < 16 || packet[0] != ICMPV6_ROUTER_ADVERTISEMENT || packet[1] != 0 {
        return None;
    }
    let flags = packet[5];
    let managed_flag = (flags & 0x80) != 0;
    let other_flag = (flags & 0x40) != 0;
    let router_lifetime_secs = u16::from_be_bytes([packet[6], packet[7]]);

    let mut addresses = Vec::new();
    let mut dns_servers = Vec::new();
    let mut search_domains = Vec::new();
    let mut rdnss: Vec<(Ipv6Addr, u32)> = Vec::new();
    let mut dnssl: Vec<(String, u32)> = Vec::new();
    let (mut rdnss_withdrawn, mut dnssl_withdrawn) = (0usize, 0usize);
    let mut mtu = None;
    let mut captive_portal_url: Option<String> = None;

    let mut pos = 16usize;
    while pos + 2 <= packet.len() {
        let opt_type = packet[pos];
        let opt_units = packet[pos + 1] as usize;
        if opt_units == 0 {
            // RFC 4861 §6.1.2: MUST discard RA containing 0-length option!
            return None;
        }
        let opt_bytes = opt_units.checked_mul(8)?;
        if pos.checked_add(opt_bytes)? > packet.len() {
            return None;
        }
        let opt = &packet[pos..pos + opt_bytes];

        match opt_type {
            ND_OPT_PREFIX_INFO if opt.len() >= 32 => {
                let prefix_len = opt[2];
                let pflags = opt[3];
                let autonomous = (pflags & 0x40) != 0;
                let valid_lft = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                let pref_lft = u32::from_be_bytes([opt[8], opt[9], opt[10], opt[11]]);
                let mut prefix_bytes: [u8; 16] = opt[16..32].try_into().ok()?;
                // Mask to the top 64 bits BEFORE validating so `::2/64` cannot slip past as `::/64`!
                prefix_bytes[8..16].fill(0);
                let prefix = Ipv6Addr::from(prefix_bytes);
                if autonomous
                    && prefix_len == 64
                    && valid_lft > 0
                    && pref_lft <= valid_lft
                    && is_allowed_ipv6_prefix(prefix)
                    && addresses.len() < 4
                {
                    let slaac_ip = derive_rfc7217_slaac_addr(secret, iface, prefix, 0);
                    addresses.push((
                        slaac_ip,
                        64,
                        pref_lft.min(86_400),
                        valid_lft.min(86_400),
                    ));
                }
            }
            ND_OPT_MTU if opt.len() >= 8 => {
                let raw_mtu = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                if (1280..=1500).contains(&raw_mtu) {
                    mtu = Some(raw_mtu);
                }
            }
            // RFC 8106 §5.1: each RDNSS option carries its own lifetime; lifetime 0 withdraws
            // the listed servers, so those are kept (as withdrawals) instead of being dropped.
            ND_OPT_RDNSS if opt.len() >= 24 => {
                let lifetime = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                for chunk in opt[8..].chunks_exact(16) {
                    let addr = Ipv6Addr::from(<[u8; 16]>::try_from(chunk).ok()?);
                    if !is_allowed_ipv6_dns_server(addr) || rdnss.iter().any(|(a, _)| *a == addr) {
                        continue;
                    }
                    if lifetime > 0 {
                        if dns_servers.len() >= MAX_V6_DNS_ENTRIES {
                            continue;
                        }
                        dns_servers.push(addr);
                    } else {
                        if rdnss_withdrawn >= MAX_V6_DNS_ENTRIES {
                            continue;
                        }
                        rdnss_withdrawn += 1;
                    }
                    rdnss.push((addr, lifetime));
                }
            }
            // RFC 8106 §5.2: same per-option lifetime semantics for DNSSL.
            ND_OPT_DNSSL if opt.len() >= 16 => {
                let lifetime = u32::from_be_bytes([opt[4], opt[5], opt[6], opt[7]]);
                for dom in parse_dns_wire_domain_list(&opt[8..]) {
                    let norm = normalize_dns_suffix(&dom);
                    if norm.is_empty() || dnssl.iter().any(|(d, _)| *d == norm) {
                        continue;
                    }
                    if lifetime > 0 {
                        if search_domains.len() >= MAX_V6_DNS_ENTRIES {
                            continue;
                        }
                        search_domains.push(norm.clone());
                    } else {
                        if dnssl_withdrawn >= MAX_V6_DNS_ENTRIES {
                            continue;
                        }
                        dnssl_withdrawn += 1;
                    }
                    dnssl.push((norm, lifetime));
                }
            }
            // Option 37: RFC 8910 Captive Portal URI (padded with trailing NULs to 8-octet boundary)
            37 if opt.len() >= 8 => {
                if let Ok(raw) = std::str::from_utf8(&opt[2..]) {
                    captive_portal_url = sanitize_captive_portal_url(raw);
                }
            }
            _ => {}
        }
        pos += opt_bytes;
    }

    let lease = ValidatedLeaseV6 {
        iface: iface.to_string(),
        addresses,
        router_src: Some(src),
        gateway: if router_lifetime_secs > 0 {
            Some(src)
        } else {
            None
        },
        router_lifetime_secs,
        dns_servers,
        search_domains,
        mtu,
        captive_portal_url,
    };
    validate_lease_v6(&lease).ok()?;
    Some(ParsedRa {
        managed_flag,
        other_flag,
        lease,
        rdnss,
        dnssl,
    })
}

/// Safely decode RFC 1035 uncompressed wire-format domain labels (used by ND DNSSL & DHCPv6 opt 24).
pub fn parse_dns_wire_domain_list(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < data.len() && out.len() < 8 {
        if data[i] == 0 {
            i += 1;
            continue;
        }
        let mut labels = Vec::new();
        let mut total_len = 0usize;
        let mut valid = true;
        while i < data.len() {
            let len = data[i] as usize;
            i += 1;
            if len == 0 {
                break;
            }
            // Reject compression pointers (>= 64) or out-of-bounds labels
            if len > 63 || i + len > data.len() {
                valid = false;
                break;
            }
            let Ok(lbl) = std::str::from_utf8(&data[i..i + len]) else {
                valid = false;
                break;
            };
            total_len += len + 1;
            if total_len > 253 {
                valid = false;
                break;
            }
            labels.push(lbl);
            i += len;
        }
        if !valid {
            break;
        }
        if !labels.is_empty() {
            out.push(labels.join("."));
        }
    }
    out
}

pub fn is_ipv6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

/// Strict allowlist for SLAAC / DHCPv6 prefixes: permits ONLY Global Unicast (`2000::/3`,
/// excluding 6to4 `2002::/16` and Teredo `2001::/32`) or ULA (`fc00::/7`, excluding Tailscale
/// `fd7a:115c:a1e0::/48`). Blocks `::/64`, `::ffff:0:0/96`, `64:ff9b::/64`, `100::/64`,
/// `fec0::/10`, `fe80::/10`, and `ff00::/8`.
pub fn is_allowed_ipv6_prefix(ip: Ipv6Addr) -> bool {
    let seg = ip.segments();
    let is_gua = (seg[0] & 0xe000) == 0x2000
        && seg[0] != 0x2002 // reject 6to4
        && !(seg[0] == 0x2001 && seg[1] == 0x0000); // reject Teredo
    let is_ula = (seg[0] & 0xfe00) == 0xfc00
        && !(seg[0] == 0xfd7a && seg[1] == 0x115c && seg[2] == 0xa1e0); // reject Tailscale ULA
    is_gua || is_ula
}

/// Most addresses accepted from one RA/DHCPv6 lease (the worker emits at most 4).
pub const MAX_LEASE_V6_ADDRS: usize = 4;
/// Largest valid lifetime accepted (the worker clamps RA lifetimes to one day); rejects infinity.
pub const MAX_LEASE_V6_LIFETIME: u32 = 86_400;

pub fn is_allowed_ipv6_dns_server(ip: Ipv6Addr) -> bool {
    let addr = std::net::IpAddr::V6(ip);
    let seg = ip.segments();
    !nexum_dnsd::resolver::is_always_forbidden_ip(addr)
        && !nexum_dnsd::resolver::is_tailscale_or_link_local_ip(addr)
        && ip.to_ipv4_mapped().is_none()
        && !(seg[0] == 0 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0 && seg[4] == 0 && seg[5] == 0)
        && (seg[0] & 0xffc0) != 0xfec0
        && !(seg[0] == 0x0064 && seg[1] == 0xff9b)
}

/// Strict security validation for IPv6 leases — enforced in BOTH worker and supervisor!
pub fn validate_lease_v6(lease: &ValidatedLeaseV6) -> Result<()> {
    if let Some(rs) = lease.router_src
        && !is_ipv6_link_local(rs)
    {
        bail!("Refusing non-link-local IPv6 router source {rs}");
    }
    if let Some(gw) = lease.gateway
        && !is_ipv6_link_local(gw)
    {
        bail!("Refusing non-link-local IPv6 default router {gw}");
    }
    // Hard caps re-checked on the privileged side: a compromised worker must not be able to make
    // the CAP_NET_ADMIN supervisor install unbounded, permanent (infinite-lifetime) or odd state.
    if lease.addresses.len() > MAX_LEASE_V6_ADDRS {
        bail!("Refusing IPv6 lease with {} addresses (max {MAX_LEASE_V6_ADDRS})", lease.addresses.len());
    }
    validate_v6_dns_fields(
        &lease.dns_servers,
        &lease.search_domains,
        lease.captive_portal_url.as_deref(),
    )?;
    for &(addr, plen, pref, valid) in &lease.addresses {
        if !is_allowed_ipv6_prefix(addr) {
            bail!("Refusing reserved/Tailscale-overlapping IPv6 address {addr}");
        }
        // SLAAC addresses are /64; DHCPv6 IA_NA addresses are /128.
        if plen != 64 && plen != 128 {
            bail!("Refusing invalid IPv6 prefix length /{plen}");
        }
        if valid == 0 || pref > valid || valid > MAX_LEASE_V6_LIFETIME {
            bail!("Invalid IPv6 lifetimes pref={pref} valid={valid}");
        }
    }
    Ok(())
}

/// DNS server / search domain / captive portal checks shared by [`validate_lease_v6`] and the
/// supervisor's `WorkerToSup::DnsV6` handler — enforced on the privileged side too.
pub fn validate_v6_dns_fields(
    dns_servers: &[Ipv6Addr],
    search_domains: &[String],
    captive_portal_url: Option<&str>,
) -> Result<()> {
    if dns_servers.len() > MAX_V6_DNS_ENTRIES || search_domains.len() > MAX_V6_DNS_ENTRIES {
        bail!("Refusing IPv6 lease with too many DNS servers/search domains");
    }
    for &dns in dns_servers {
        if !is_allowed_ipv6_dns_server(dns) {
            bail!("Refusing forbidden IPv6 DNS server {dns}");
        }
    }
    for d in search_domains {
        if d.is_empty() || d.len() > 253 || normalize_dns_suffix(d) != *d {
            bail!("Refusing unnormalized/invalid IPv6 search domain");
        }
    }
    if let Some(url) = captive_portal_url
        && sanitize_captive_portal_url(url).as_deref() != Some(url)
    {
        bail!("Refusing invalid RFC 8910 captive portal URL in IPv6 RA lease");
    }
    Ok(())
}

/// Build a stateless DHCPv6 `Information-Request` (RFC 8415) asking for DNS servers & search domains.
///
/// Sent **without a Client Identifier** (RFC 7844 §4.3, DHCP anonymity profile): a stateless
/// request needs no client identity, and a DUID-LL would carry the interface's hardware MAC on the
/// wire, defeating per-network MAC randomization (the TAP keeps the OTP MAC; only 802.11 headers
/// and known L2-address fields are rewritten to the random MAC).
pub fn build_dhcpv6_info_request(xid: [u8; 3]) -> Result<Vec<u8>> {
    let mut msg = Message::new_with_id(MessageType::InformationRequest, xid);
    msg.opts_mut().insert(DhcpOption::ORO(dhcproto::v6::ORO {
        opts: vec![OptionCode::DomainNameServers, OptionCode::DomainSearchList],
    }));

    let mut out = Vec::with_capacity(64);
    let mut enc = Encoder::new(&mut out);
    msg.encode(&mut enc)?;
    Ok(out)
}

/// Parse a DHCPv6 `Reply` packet matching `expected_xid`, returning `(dns_servers, search_domains)`.
pub fn parse_dhcpv6_reply(
    expected_xid: [u8; 3],
    packet: &[u8],
) -> Option<(Vec<Ipv6Addr>, Vec<String>)> {
    let mut dec = Decoder::new(packet);
    let msg = Message::decode(&mut dec).ok()?;
    if msg.msg_type() != MessageType::Reply || msg.xid() != expected_xid {
        return None;
    }
    let mut dns = Vec::new();
    let mut domains = Vec::new();
    if let Some(DhcpOption::DomainNameServers(list)) = msg.opts().get(OptionCode::DomainNameServers)
    {
        for &ip in list.iter().take(4) {
            if is_allowed_ipv6_dns_server(ip) {
                dns.push(ip);
            }
        }
    }
    if let Some(DhcpOption::DomainSearchList(list)) = msg.opts().get(OptionCode::DomainSearchList) {
        for name in list.iter().take(4) {
            let norm = normalize_dns_suffix(&name.to_utf8());
            if !norm.is_empty() && !domains.contains(&norm) {
                domains.push(norm);
            }
        }
    }
    Some((dns, domains))
}

/// Open an `IPPROTO_ICMPV6` socket filtered strictly to Router Advertisements (Type 134),
/// bound to `iface`, with `IPV6_RECVHOPLIMIT` and `IPV6_MULTICAST_HOPS = 255`.
#[cfg(target_os = "linux")]
pub fn open_icmpv6_ra_socket(iface: &str, ifindex: u32) -> Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let raw = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::IPPROTO_ICMPV6,
        )
    };
    if raw < 0 {
        bail!(
            "socket(AF_INET6, IPPROTO_ICMPV6) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // Bind socket strictly to this managed interface
    let c_if = CString::new(iface)?;
    unsafe {
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr().cast(),
            (iface.len() + 1) as libc::socklen_t,
        ) < 0
        {
            bail!(
                "SO_BINDTODEVICE({iface}) on ICMPv6 failed: {}",
                std::io::Error::last_os_error()
            );
        }
        // RFC 4861: outgoing RS must have hop limit 255; incoming RAs must expose hop limit via cmsg
        let hops: libc::c_int = 255;
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            (&hops as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_RECVHOPLIMIT,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let idx = ifindex as libc::c_uint;
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            (&idx as *const libc::c_uint).cast(),
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        );

        // ICMP6_FILTER: block ALL ICMPv6 types except Type 134 (Router Advertisement)!
        const ICMP6_FILTER: libc::c_int = 1;
        let mut filter = [0xffff_ffffu32; 8]; // 1 = block, 0 = pass
        let bit = ICMPV6_ROUTER_ADVERTISEMENT as usize;
        filter[bit >> 5] &= !(1u32 << (bit & 31));
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_ICMPV6,
            ICMP6_FILTER,
            filter.as_ptr().cast(),
            std::mem::size_of_val(&filter) as libc::socklen_t,
        );
    }
    Ok(fd)
}

/// Open a UDPv6 socket bound to `[::]:546` with `SO_BINDTODEVICE(iface)` for DHCPv6.
#[cfg(target_os = "linux")]
pub fn open_dhcpv6_udp_socket(iface: &str) -> Result<std::os::fd::OwnedFd> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let raw = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_DGRAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw < 0 {
        bail!(
            "socket(AF_INET6, DHCPv6) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let c_if = CString::new(iface)?;
    unsafe {
        let one: libc::c_int = 1;
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let _ = libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_REUSEPORT,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) < 0
        {
            bail!(
                "setsockopt(IPV6_V6ONLY) failed on {iface}: {}",
                std::io::Error::last_os_error()
            );
        }
        if libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr().cast(),
            (iface.len() + 1) as libc::socklen_t,
        ) < 0
        {
            bail!(
                "setsockopt(SO_BINDTODEVICE={iface}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, DHCPV6_CLIENT_PORT, 0, 0);
        let sa: socket2::SockAddr = addr.into();
        if libc::bind(fd.as_raw_fd(), sa.as_ptr().cast(), sa.len()) < 0 {
            bail!(
                "bind(DHCPv6 [::]:{DHCPV6_CLIENT_PORT} on {iface}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
    }
    Ok(fd)
}

/// Receive one DHCPv6 UDP packet along with its source IPv6 address and UDP source port
/// so the worker can enforce RFC 8415 §13.1 (link-local source `fe80::/10` + port `547`).
#[cfg(target_os = "linux")]
pub fn recv_dhcpv6_packet_from(
    fd: std::os::fd::RawFd,
) -> std::io::Result<(Vec<u8>, Ipv6Addr, u16)> {
    let mut buf = vec![0u8; 2048];
    let mut src_sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut sa_len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    let n = unsafe {
        libc::recvfrom(
            fd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            0,
            (&mut src_sa as *mut libc::sockaddr_in6).cast(),
            &mut sa_len,
        )
    };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    let src_ip = Ipv6Addr::from(src_sa.sin6_addr.s6_addr);
    let src_port = u16::from_be(src_sa.sin6_port);
    Ok((buf, src_ip, src_port))
}

/// Receive one ICMPv6 packet along with its source IPv6 address and IPv6 hop limit (`cmsg`).
#[cfg(target_os = "linux")]
pub fn recv_icmpv6_with_hoplimit(fd: std::os::fd::RawFd) -> std::io::Result<(Vec<u8>, Ipv6Addr, u8)> {
    let mut buf = vec![0u8; 2048];
    let mut src_sa: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    let mut cmsg_buf = [0u8; 128];
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = (&mut src_sa as *mut libc::sockaddr_in6).cast();
    msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.as_mut_ptr().cast();
    msg.msg_controllen = cmsg_buf.len() as _;

    let n = unsafe { libc::recvmsg(fd, &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC)) != 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "Truncated ICMPv6 packet or ancillary cmsg",
        ));
    }
    buf.truncate(n as usize);
    let src = Ipv6Addr::from(src_sa.sin6_addr.s6_addr);
    let mut hoplimit = 0u8;
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::IPPROTO_IPV6
                && (*cmsg).cmsg_type == libc::IPV6_HOPLIMIT
            {
                let val = std::ptr::read_unaligned(libc::CMSG_DATA(cmsg) as *const libc::c_int);
                hoplimit = val.clamp(0, 255) as u8;
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
    }
    Ok((buf, src, hoplimit))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supervisor_side_v6_validator_caps_count_lifetime_and_prefix() {
        let base = ValidatedLeaseV6 {
            iface: "wlan-rs0".into(),
            addresses: vec![("2001:db8:1::1".parse().unwrap(), 64, 3600, 7200)],
            router_src: Some("fe80::1".parse().unwrap()),
            gateway: Some("fe80::1".parse().unwrap()),
            router_lifetime_secs: 1800,
            dns_servers: vec![],
            search_domains: vec![],
            mtu: None,
            captive_portal_url: None,
        };
        assert!(validate_lease_v6(&base).is_ok());
        let mut infinite = base.clone();
        infinite.addresses[0].2 = u32::MAX;
        infinite.addresses[0].3 = u32::MAX;
        assert!(validate_lease_v6(&infinite).is_err());
        let mut wide = base.clone();
        wide.addresses[0].1 = 48;
        assert!(validate_lease_v6(&wide).is_err());
        let mut many = base.clone();
        many.addresses = (0..5u16)
            .map(|i| (Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 1), 64, 60, 60))
            .collect();
        assert!(validate_lease_v6(&many).is_err());
    }

    #[test]
    fn ra_parses_rfc7217_slaac_rdnss_dnssl_and_blocks_forged_hoplimit_or_zero_opt() {
        let secret = [0x42u8; 32];
        let src: Ipv6Addr = "fe80::1".parse().unwrap();

        let mut ra = vec![0u8; 16];
        ra[0] = ICMPV6_ROUTER_ADVERTISEMENT;
        ra[5] = 0x40; // O-flag set
        ra[6..8].copy_from_slice(&1800u16.to_be_bytes()); // router lifetime

        // PIO option (32 bytes = 4 units): 2001:db8:1::/64 autonomous
        let mut pio = vec![0u8; 32];
        pio[0] = ND_OPT_PREFIX_INFO;
        pio[1] = 4;
        pio[2] = 64;
        pio[3] = 0xc0; // L + A
        pio[4..8].copy_from_slice(&3600u32.to_be_bytes());
        pio[8..12].copy_from_slice(&1800u32.to_be_bytes());
        let pfx: Ipv6Addr = "2001:db8:1::".parse().unwrap();
        pio[16..32].copy_from_slice(&pfx.octets());
        ra.extend_from_slice(&pio);

        // RDNSS option (24 bytes = 3 units): 2606:4700:4700::1111
        let mut rdnss = vec![0u8; 24];
        rdnss[0] = ND_OPT_RDNSS;
        rdnss[1] = 3;
        rdnss[4..8].copy_from_slice(&600u32.to_be_bytes());
        let dns_ip: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        rdnss[8..24].copy_from_slice(&dns_ip.octets());
        ra.extend_from_slice(&rdnss);

        // DNSSL option (16 bytes = 2 units): "home"
        let mut dnssl = vec![0u8; 16];
        dnssl[0] = ND_OPT_DNSSL;
        dnssl[1] = 2;
        dnssl[4..8].copy_from_slice(&600u32.to_be_bytes());
        dnssl[8] = 4;
        dnssl[9..13].copy_from_slice(b"home");
        dnssl[13] = 0;
        ra.extend_from_slice(&dnssl);

        let parsed = parse_router_advertisement("wlan-rs0", &secret, src, 255, &ra).unwrap();
        assert!(parsed.other_flag);
        assert_eq!(parsed.lease.gateway, Some(src));
        assert_eq!(parsed.lease.addresses.len(), 1);
        assert_eq!(parsed.lease.dns_servers, vec![dns_ip]);
        assert_eq!(parsed.lease.search_domains, vec!["home.".to_string()]);
        // Verify RFC 7217 IID does not leak a MAC EUI-64 pattern (ff:fe)
        let oct = parsed.lease.addresses[0].0.octets();
        assert_ne!(&oct[11..13], &[0xff, 0xfe]);

        // Off-link forged RA (hoplimit = 64) MUST be rejected!
        assert!(parse_router_advertisement("wlan-rs0", &secret, src, 64, &ra).is_none());

        // Non-link-local source MUST be rejected!
        let bad_src: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert!(parse_router_advertisement("wlan-rs0", &secret, bad_src, 255, &ra).is_none());

        // Zero-length option (DoS) MUST be rejected!
        let mut bad_zero = ra.clone();
        bad_zero.extend_from_slice(&[ND_OPT_MTU, 0, 0, 0, 0, 0, 0, 0]);
        assert!(parse_router_advertisement("wlan-rs0", &secret, src, 255, &bad_zero).is_none());

        // Tailscale fd7a:115c:a1e0::/48 prefix MUST be rejected!
        assert!(!is_allowed_ipv6_prefix("fd7a:115c:a1e0::1".parse().unwrap()));

        // Non-GUA/ULA reserved prefixes (::2/64, 64:ff9b::/96 NAT64, 2002::/16 6to4, 2001::/32 Teredo) MUST be rejected!
        assert!(!is_allowed_ipv6_prefix("::2".parse().unwrap()));
        assert!(!is_allowed_ipv6_prefix("64:ff9b::1".parse().unwrap()));
        assert!(!is_allowed_ipv6_prefix("2002:c0a8:101::1".parse().unwrap()));
        assert!(!is_allowed_ipv6_prefix("2001:0000:4136::1".parse().unwrap()));
        assert!(is_allowed_ipv6_prefix("2001:db8:1::1".parse().unwrap()));
        assert!(is_allowed_ipv6_prefix("fd12:3456:789a::1".parse().unwrap()));
    }

    #[test]
    fn ra_keeps_per_option_rdnss_dnssl_lifetimes_including_zero_withdrawals() {
        let secret = [0x42u8; 32];
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut ra = vec![0u8; 16];
        ra[0] = ICMPV6_ROUTER_ADVERTISEMENT;
        ra[6..8].copy_from_slice(&1800u16.to_be_bytes());

        let live: Ipv6Addr = "2001:db8::53".parse().unwrap();
        let gone: Ipv6Addr = "2001:db8::54".parse().unwrap();
        let forbidden: Ipv6Addr = "::1".parse().unwrap();
        for (addr, lt) in [(live, 600u32), (gone, 0), (forbidden, 600)] {
            let mut opt = vec![0u8; 24];
            opt[0] = ND_OPT_RDNSS;
            opt[1] = 3;
            opt[4..8].copy_from_slice(&lt.to_be_bytes());
            opt[8..24].copy_from_slice(&addr.octets());
            ra.extend_from_slice(&opt);
        }
        for (name, lt) in [(&b"home"[..], 900u32), (&b"lan"[..], 0)] {
            let mut opt = vec![0u8; 16];
            opt[0] = ND_OPT_DNSSL;
            opt[1] = 2;
            opt[4..8].copy_from_slice(&lt.to_be_bytes());
            opt[8] = name.len() as u8;
            opt[9..9 + name.len()].copy_from_slice(name);
            ra.extend_from_slice(&opt);
        }

        let parsed = parse_router_advertisement("wlan-rs0", &secret, src, 255, &ra).unwrap();
        assert_eq!(parsed.rdnss, vec![(live, 600), (gone, 0)]);
        assert_eq!(
            parsed.dnssl,
            vec![("home.".to_string(), 900), ("lan.".to_string(), 0)]
        );
        // The lease lists only carry live (lifetime > 0) entries.
        assert_eq!(parsed.lease.dns_servers, vec![live]);
        assert_eq!(parsed.lease.search_domains, vec!["home.".to_string()]);
    }
}
