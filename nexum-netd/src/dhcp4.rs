//! Pure-Rust RFC 2131 / 2132 DHCPv4 client frame builder, parser, and strict lease validator.
//!
//! Runs inside the zero-capability, Landlock-empty, Seccomp-strict `nexum-netd --worker`,
//! and its `validate_lease_v4()` invariants are ALSO re-checked by the `CAP_NET_ADMIN` supervisor.

use crate::ipc::{ValidatedLeaseV4, sanitize_captive_portal_url};
use anyhow::{Result, bail};
use nexum_dnsd::config::normalize_dns_suffix;
use dhcproto::v4::{DhcpOption, Message, MessageType, Opcode, OptionCode};
use dhcproto::{Decodable, Decoder, Encodable, Encoder};
use std::net::Ipv4Addr;

pub const DHCP_SERVER_PORT: u16 = 67;
pub const DHCP_CLIENT_PORT: u16 = 68;
const ETH_P_IP: u16 = 0x0800;

/// Compute standard RFC 1071 Internet checksum (used for IPv4 header and UDP).
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, udp_packet: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + udp_packet.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(17); // IPPROTO_UDP
    pseudo.extend_from_slice(&(udp_packet.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(udp_packet);
    let csum = internet_checksum(&pseudo);
    if csum == 0 { 0xffff } else { csum }
}

/// Encapsulate a serialized DHCPv4 payload into an Ethernet + IPv4 + UDP (68 -> 67) broadcast frame.
pub fn wrap_dhcpv4_ethernet(
    our_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    dhcp_payload: &[u8],
) -> Vec<u8> {
    let udp_len = 8 + dhcp_payload.len();
    let ip_len = 20 + udp_len;
    let mut frame = Vec::with_capacity(14 + ip_len);

    // Ethernet header (14B) — broadcast dst MAC
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&ETH_P_IP.to_be_bytes());

    // IPv4 header (20B)
    let ip_start = frame.len();
    frame.push(0x45); // version=4, ihl=5
    frame.push(0x10); // DSCP/TOS
    frame.extend_from_slice(&(ip_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // ID
    frame.extend_from_slice(&0u16.to_be_bytes()); // flags/frag
    frame.push(64); // TTL
    frame.push(17); // UDP
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    frame.extend_from_slice(&src_ip.octets());
    frame.extend_from_slice(&dst_ip.octets());
    let ip_csum = internet_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());

    // UDP header (8B) + payload
    let udp_start = frame.len();
    frame.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
    frame.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
    frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
    frame.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    frame.extend_from_slice(dhcp_payload);
    let udp_csum = udp_ipv4_checksum(src_ip, dst_ip, &frame[udp_start..]);
    frame[udp_start + 6..udp_start + 8].copy_from_slice(&udp_csum.to_be_bytes());

    frame
}

fn encode_dhcp_msg(msg: &Message) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(300);
    let mut enc = Encoder::new(&mut buf);
    msg.encode(&mut enc)?;
    Ok(buf)
}

fn build_base_client_msg(our_mac: [u8; 6], xid: u32, broadcast_flag: bool) -> Message {
    let mut msg = Message::default();
    msg.set_opcode(Opcode::BootRequest);
    msg.set_xid(xid);
    msg.set_chaddr(&our_mac);
    if broadcast_flag {
        msg.set_flags(dhcproto::v4::Flags::default().set_broadcast());
    }
    // Client Identifier (Option 61): type 1 (Ethernet) + MAC
    let mut cid = Vec::with_capacity(7);
    cid.push(1);
    cid.extend_from_slice(&our_mac);
    msg.opts_mut().insert(DhcpOption::ClientIdentifier(cid));
    msg.opts_mut().insert(DhcpOption::ParameterRequestList(vec![
        OptionCode::SubnetMask,
        OptionCode::Router,
        OptionCode::DomainNameServer,
        OptionCode::DomainName,
        OptionCode::InterfaceMtu,
        OptionCode::AddressLeaseTime,
        OptionCode::Renewal,
        OptionCode::Rebinding,
        OptionCode::Unknown(114), // RFC 8910 Captive Portal API URI
    ]));
    msg
}

pub fn build_discover_frame(our_mac: [u8; 6], xid: u32) -> Result<Vec<u8>> {
    let mut msg = build_base_client_msg(our_mac, xid, false);
    msg.opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Discover));
    let payload = encode_dhcp_msg(&msg)?;
    Ok(wrap_dhcpv4_ethernet(
        our_mac,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::BROADCAST,
        &payload,
    ))
}

pub fn build_request_frame(
    our_mac: [u8; 6],
    xid: u32,
    requested_ip: Ipv4Addr,
    server_id: Ipv4Addr,
    renew_ciaddr: Option<Ipv4Addr>,
) -> Result<Vec<u8>> {
    let mut msg = build_base_client_msg(our_mac, xid, false);
    msg.opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Request));
    if let Some(ci) = renew_ciaddr {
        msg.set_ciaddr(ci);
    } else {
        msg.opts_mut()
            .insert(DhcpOption::RequestedIpAddress(requested_ip));
        msg.opts_mut()
            .insert(DhcpOption::ServerIdentifier(server_id));
    }
    let payload = encode_dhcp_msg(&msg)?;
    let (src_ip, dst_ip) = match renew_ciaddr {
        Some(ci) => (ci, server_id),
        None => (Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST),
    };
    Ok(wrap_dhcpv4_ethernet(our_mac, src_ip, dst_ip, &payload))
}

pub fn build_release_frame(
    our_mac: [u8; 6],
    xid: u32,
    ciaddr: Ipv4Addr,
    server_id: Ipv4Addr,
) -> Result<Vec<u8>> {
    let mut msg = Message::default();
    msg.set_opcode(Opcode::BootRequest);
    msg.set_xid(xid);
    msg.set_chaddr(&our_mac);
    msg.set_ciaddr(ciaddr);
    msg.opts_mut()
        .insert(DhcpOption::MessageType(MessageType::Release));
    msg.opts_mut()
        .insert(DhcpOption::ServerIdentifier(server_id));
    let payload = encode_dhcp_msg(&msg)?;
    Ok(wrap_dhcpv4_ethernet(our_mac, ciaddr, server_id, &payload))
}

#[derive(Debug, Clone)]
pub enum ParsedDhcp4Reply {
    Offer(ValidatedLeaseV4),
    Ack(ValidatedLeaseV4),
    Nak { server_id: Option<Ipv4Addr> },
}

/// Strictly parse an incoming Ethernet+IPv4+UDP+DHCPv4 packet and validate all security invariants.
pub fn parse_dhcpv4_ethernet(
    iface: &str,
    our_mac: [u8; 6],
    expected_xid: u32,
    frame: &[u8],
) -> Option<ParsedDhcp4Reply> {
    if frame.len() < 14 + 20 + 8 + 240 {
        return None;
    }
    let dst_mac = &frame[0..6];
    if dst_mac != our_mac && dst_mac != [0xff; 6] {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETH_P_IP {
        return None;
    }
    let ip = &frame[14..];
    if (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 8 {
        return None;
    }
    // Reject fragmented IPv4 packets (anti-fragmentation evasion)
    let frag = u16::from_be_bytes([ip[6], ip[7]]);
    if (frag & 0x3fff) != 0 {
        return None;
    }
    if ip[9] != 17 {
        return None; // Not UDP
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl + 8 || total_len > ip.len() {
        return None;
    }
    if internet_checksum(&ip[..ihl]) != 0 {
        return None;
    }
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let udp = &ip[ihl..total_len];
    let src_port = u16::from_be_bytes([udp[0], udp[1]]);
    let dst_port = u16::from_be_bytes([udp[2], udp[3]]);
    let udp_len = u16::from_be_bytes([udp[4], udp[5]]) as usize;
    let udp_csum = u16::from_be_bytes([udp[6], udp[7]]);
    if src_port != DHCP_SERVER_PORT || dst_port != DHCP_CLIENT_PORT || udp_len < 8 || udp_len > udp.len() {
        return None;
    }
    if udp_csum != 0 {
        // Verify non-zero UDP checksum over pseudo-header + UDP datagram
        let mut pseudo = Vec::with_capacity(12 + udp_len);
        pseudo.extend_from_slice(&src_ip.octets());
        pseudo.extend_from_slice(&dst_ip.octets());
        pseudo.push(0);
        pseudo.push(17);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp[..udp_len]);
        if internet_checksum(&pseudo) != 0 {
            return None;
        }
    }
    let dhcp_bytes = &udp[8..udp_len];
    let mut dec = Decoder::new(dhcp_bytes);
    let msg = Message::decode(&mut dec).ok()?;
    if msg.opcode() != Opcode::BootReply {
        return None;
    }
    if msg.xid() != expected_xid {
        return None;
    }
    if msg.chaddr().len() < 6 || msg.chaddr()[..6] != our_mac {
        return None;
    }

    let msg_type = match msg.opts().get(OptionCode::MessageType)? {
        DhcpOption::MessageType(t) => *t,
        _ => return None,
    };
    let server_id = match msg.opts().get(OptionCode::ServerIdentifier) {
        Some(DhcpOption::ServerIdentifier(ip)) => Some(*ip),
        _ => None,
    };
    if msg_type == MessageType::Nak {
        return Some(ParsedDhcp4Reply::Nak { server_id });
    }
    if !matches!(msg_type, MessageType::Offer | MessageType::Ack) {
        return None;
    }

    let server_id = server_id?;
    let address = msg.yiaddr();
    let mask = match msg.opts().get(OptionCode::SubnetMask) {
        Some(DhcpOption::SubnetMask(m)) => *m,
        _ => return None,
    };
    let prefix_len = subnet_mask_to_prefix(mask)?;

    let gateway = match msg.opts().get(OptionCode::Router) {
        Some(DhcpOption::Router(list)) => list.first().copied(),
        _ => None,
    };
    let dns_servers = match msg.opts().get(OptionCode::DomainNameServer) {
        Some(DhcpOption::DomainNameServer(list)) => list
            .iter()
            .copied()
            .filter(|&ip| is_allowed_ipv4_dns_server(ip))
            .take(4)
            .collect(),
        _ => Vec::new(),
    };
    let domain = match msg.opts().get(OptionCode::DomainName) {
        Some(DhcpOption::DomainName(d)) => {
            let norm = normalize_dns_suffix(d);
            if norm.is_empty() { None } else { Some(norm) }
        }
        _ => None,
    };
    let mtu = match msg.opts().get(OptionCode::InterfaceMtu) {
        Some(DhcpOption::InterfaceMtu(m)) => Some((*m).clamp(576, 1500)),
        _ => None,
    };
    let lease_secs = match msg.opts().get(OptionCode::AddressLeaseTime) {
        Some(DhcpOption::AddressLeaseTime(s)) => (*s).clamp(60, 86_400),
        _ => 3600,
    };
    let t1_secs = match msg.opts().get(OptionCode::Renewal) {
        Some(DhcpOption::Renewal(s)) if *s >= 30 && *s < lease_secs => *s,
        _ => (lease_secs / 2).max(30),
    };
    let t2_secs = match msg.opts().get(OptionCode::Rebinding) {
        Some(DhcpOption::Rebinding(s)) if *s > t1_secs && *s < lease_secs => *s,
        _ => ((lease_secs as u64 * 7) / 8) as u32,
    };

    let captive_portal_url = extract_dhcp4_option_114(dhcp_bytes);

    let lease = ValidatedLeaseV4 {
        iface: iface.to_string(),
        address,
        prefix_len,
        gateway,
        server_id,
        dns_servers,
        domain,
        mtu,
        lease_secs,
        t1_secs,
        t2_secs,
        captive_portal_url,
    };
    validate_lease_v4(&lease).ok()?;

    match msg_type {
        MessageType::Offer => Some(ParsedDhcp4Reply::Offer(lease)),
        MessageType::Ack => Some(ParsedDhcp4Reply::Ack(lease)),
        _ => None,
    }
}

/// Extract RFC 8910 DHCPv4 Option 114 (Captive Portal URI) directly from raw BOOTP/DHCP bytes.
fn extract_dhcp4_option_114(dhcp_bytes: &[u8]) -> Option<String> {
    if dhcp_bytes.len() < 240 || dhcp_bytes[236..240] != [99, 130, 83, 99] {
        return None;
    }
    let mut pos = 240;
    while pos < dhcp_bytes.len() {
        let code = dhcp_bytes[pos];
        if code == 255 {
            break;
        }
        if code == 0 {
            pos += 1;
            continue;
        }
        if pos + 2 > dhcp_bytes.len() {
            break;
        }
        let olen = dhcp_bytes[pos + 1] as usize;
        if pos + 2 + olen > dhcp_bytes.len() {
            break;
        }
        if code == 114 {
            let raw = std::str::from_utf8(&dhcp_bytes[pos + 2..pos + 2 + olen]).ok()?;
            return sanitize_captive_portal_url(raw);
        }
        pos += 2 + olen;
    }
    None
}

/// Convert a contiguous IPv4 subnet mask (`255.255.255.0`) to a prefix length (`24`).
/// Rejects non-contiguous bitmasks (`255.0.255.0`).
pub fn subnet_mask_to_prefix(mask: Ipv4Addr) -> Option<u8> {
    let bits = u32::from(mask);
    let ones = bits.leading_ones();
    if bits.count_ones() != ones {
        return None;
    }
    Some(ones as u8)
}

fn cidr_overlaps(a_start: u32, a_end: u32, b_net: Ipv4Addr, b_prefix: u8) -> bool {
    let b_mask = if b_prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - b_prefix)
    };
    let b_start = u32::from(b_net) & b_mask;
    let b_end = b_start | !b_mask;
    a_start <= b_end && b_start <= a_end
}

/// Returns `true` if a DHCPv4-offered DNS server IP is safe to accept (rejecting loopback,
/// unspecified, link-local, multicast, broadcast, `0.0.0.0/8`, Class E `>= 240/4`, and Tailscale /
/// CGNAT `100.64.0.0/10`).
pub fn is_allowed_ipv4_dns_server(dns: Ipv4Addr) -> bool {
    let dnso = dns.octets();
    !(dns.is_unspecified()
        || dns.is_loopback()
        || dns.is_link_local()
        || dns.is_multicast()
        || dns.is_broadcast()
        || dnso[0] == 0
        || dnso[0] >= 240
        || (dnso[0] == 100 && (dnso[1] & 0xc0) == 64))
}

/// Strict security validation for DHCPv4 leases — enforced in BOTH worker and supervisor!
pub fn validate_lease_v4(lease: &ValidatedLeaseV4) -> Result<()> {
    let ip = lease.address;
    let o = ip.octets();
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
    {
        bail!("Refusing reserved/martian/Tailscale-overlapping IPv4 lease {ip}");
    }
    if !(8..=30).contains(&lease.prefix_len) {
        bail!("Refusing invalid IPv4 prefix length /{}", lease.prefix_len);
    }
    // Reject network or broadcast address within assigned subnet
    let mask = !0u32 << (32 - lease.prefix_len);
    let ip_u32 = u32::from(ip);
    if (ip_u32 & !mask) == 0 || (ip_u32 & !mask) == !mask {
        bail!("Refusing subnet network/broadcast address {ip}/{}", lease.prefix_len);
    }
    // Reject any assigned CIDR subnet whose connected route would overlap Tailscale, loopback,
    // link-local, benchmarking, multicast, or reserved ranges (blocks `100.0.0.1/9`, `169.0.0.1/8`!).
    let net_start = ip_u32 & mask;
    let net_end = net_start | !mask;
    const FORBIDDEN_SUBNETS: &[(Ipv4Addr, u8)] = &[
        (Ipv4Addr::new(0, 0, 0, 0), 8),
        (Ipv4Addr::new(100, 64, 0, 0), 10),
        (Ipv4Addr::new(127, 0, 0, 0), 8),
        (Ipv4Addr::new(169, 254, 0, 0), 16),
        (Ipv4Addr::new(198, 18, 0, 0), 15),
        (Ipv4Addr::new(224, 0, 0, 0), 4),
        (Ipv4Addr::new(240, 0, 0, 0), 4),
    ];
    for &(f_net, f_plen) in FORBIDDEN_SUBNETS {
        if cidr_overlaps(net_start, net_end, f_net, f_plen) {
            bail!(
                "Refusing IPv4 subnet {ip}/{} overlapping reserved/Tailscale range {f_net}/{f_plen}",
                lease.prefix_len
            );
        }
    }
    if let Some(gw) = lease.gateway {
        let gwo = gw.octets();
        let gw_u32 = u32::from(gw);
        if gw.is_unspecified()
            || gw.is_loopback()
            || gw.is_link_local()
            || gw.is_multicast()
            || gw.is_broadcast()
            || gwo[0] == 0
            || gwo[0] >= 240
            || gw == ip
            || (gwo[0] == 100 && (gwo[1] & 0xc0) == 64)
            || (gw_u32 & !mask) == 0
            || (gw_u32 & !mask) == !mask
        {
            bail!("Refusing invalid/martian IPv4 gateway {gw}");
        }
        // Gateway must lie within the assigned subnet (prevents off-link route hijacking)
        if (gw_u32 & mask) != (ip_u32 & mask) {
            bail!(
                "Refusing out-of-subnet gateway {gw} for lease {ip}/{}",
                lease.prefix_len
            );
        }
    }
    if lease.dns_servers.len() > 4 {
        bail!(
            "Refusing DHCPv4 lease with {} DNS servers (max 4)",
            lease.dns_servers.len()
        );
    }
    for &dns in &lease.dns_servers {
        if !is_allowed_ipv4_dns_server(dns) {
            bail!("Refusing forbidden IPv4 DNS server {dns}");
        }
    }
    if let Some(ref dom) = lease.domain
        && (dom.is_empty() || dom.len() > 253 || normalize_dns_suffix(dom) != *dom)
    {
        bail!("Refusing unnormalized/invalid DHCPv4 domain");
    }
    if lease.lease_secs < 60 || lease.lease_secs > 86_400 {
        bail!("Lease duration {} out of bounds", lease.lease_secs);
    }
    if let Some(ref url) = lease.captive_portal_url
        && sanitize_captive_portal_url(url).as_deref() != Some(url.as_str())
    {
        bail!("Refusing invalid RFC 8910 captive portal URL in DHCPv4 lease");
    }
    Ok(())
}

/// Attach a classic kernel BPF filter on an `AF_PACKET` (`SOCK_RAW`) socket so the kernel drops
/// every non-IPv4 / non-UDP / non-port-68 frame BEFORE waking up `nexum-netd --worker`!
#[cfg(target_os = "linux")]
pub fn open_dhcpv4_packet_socket(ifindex: u32) -> Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let raw = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            ETH_P_IP.to_be() as libc::c_int,
        )
    };
    if raw < 0 {
        bail!(
            "socket(AF_PACKET) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // Classic BPF filter: EtherType == 0x0800 && IPv4 proto == 17 (UDP) && not fragmented && UDP dst port == 68
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }
    const BPF: [SockFilter; 10] = [
        // 0: load EtherType (offset 12, half-word)
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 12 },
        // 1: if == 0x0800 continue else drop (jump +7 -> idx 9)
        SockFilter { code: 0x15, jt: 0, jf: 7, k: 0x0800 },
        // 2: load IPv4 proto (offset 23, byte)
        SockFilter { code: 0x30, jt: 0, jf: 0, k: 23 },
        // 3: if == 17 (UDP) continue else drop (jump +5 -> idx 9)
        SockFilter { code: 0x15, jt: 0, jf: 5, k: 17 },
        // 4: load IPv4 frag flags/offset (offset 20, half-word)
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 20 },
        // 5: if (frag & 0x1fff) != 0 drop (jump +3 -> idx 9)
        SockFilter { code: 0x45, jt: 3, jf: 0, k: 0x1fff },
        // 6: X = 4 * (ip[0] & 0x0f) (offset 14)
        SockFilter { code: 0xb1, jt: 0, jf: 0, k: 14 },
        // 7: load UDP dst port at [X + 16] (14 + IHL + 2)
        SockFilter { code: 0x48, jt: 0, jf: 0, k: 16 },
        // 8: if == 68 allow (ret 2048) else drop
        SockFilter { code: 0x15, jt: 0, jf: 0, k: DHCP_CLIENT_PORT as u32 },
        // 9: placeholder fixed below -> actually build clean 11-insn slice
        SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 },
    ];
    let _ = BPF;
    let prog_insns: [SockFilter; 11] = [
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 12 },   // 0: ldh [12]
        SockFilter { code: 0x15, jt: 0, jf: 8, k: 0x0800 }, // 1: jeq #0x800 -> 2, else 10
        SockFilter { code: 0x30, jt: 0, jf: 0, k: 23 },   // 2: ldb [23]
        SockFilter { code: 0x15, jt: 0, jf: 6, k: 17 },   // 3: jeq #17 -> 4, else 10
        SockFilter { code: 0x28, jt: 0, jf: 0, k: 20 },   // 4: ldh [20]
        SockFilter { code: 0x45, jt: 4, jf: 0, k: 0x1fff }, // 5: jset #0x1fff -> 10, else 6
        SockFilter { code: 0xb1, jt: 0, jf: 0, k: 14 },   // 6: ldxb 4*([14]&0xf)
        SockFilter { code: 0x48, jt: 0, jf: 0, k: 16 },   // 7: ldh [x + 16] (UDP dst port)
        SockFilter { code: 0x15, jt: 0, jf: 1, k: DHCP_CLIENT_PORT as u32 }, // 8: jeq #68 -> 9, else 10
        SockFilter { code: 0x06, jt: 0, jf: 0, k: 2048 }, // 9: ret #2048 (ALLOW)
        SockFilter { code: 0x06, jt: 0, jf: 0, k: 0 },    // 10: ret #0 (DROP)
    ];
    let fprog = SockFprog {
        len: prog_insns.len() as u16,
        filter: prog_insns.as_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&fprog as *const SockFprog).cast(),
            std::mem::size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        bail!(
            "SO_ATTACH_FILTER(DHCPv4 BPF) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    // Lock the filter so the zero-capability worker that receives this socket can never detach or
    // replace it (defence in depth on top of NetWorkerStrict killing setsockopt).
    let one: libc::c_int = 1;
    let lrc = unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LOCK_FILTER,
            (&one as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if lrc < 0 {
        bail!(
            "SO_LOCK_FILTER(DHCPv4 BPF) failed: {}",
            std::io::Error::last_os_error()
        );
    }

    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = ETH_P_IP.to_be();
    sll.sll_ifindex = ifindex as i32;
    let brc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sll as *const libc::sockaddr_ll).cast(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if brc < 0 {
        bail!(
            "bind(AF_PACKET, ifindex={ifindex}) failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_synthetic_reply(
        mac: [u8; 6],
        xid: u32,
        mtype: MessageType,
        yiaddr: Ipv4Addr,
        mask: Ipv4Addr,
        gw: Ipv4Addr,
        domain: &str,
    ) -> Vec<u8> {
        let mut msg = Message::default();
        msg.set_opcode(Opcode::BootReply);
        msg.set_xid(xid);
        msg.set_chaddr(&mac);
        msg.set_yiaddr(yiaddr);
        msg.opts_mut().insert(DhcpOption::MessageType(mtype));
        msg.opts_mut().insert(DhcpOption::ServerIdentifier(gw));
        msg.opts_mut().insert(DhcpOption::SubnetMask(mask));
        msg.opts_mut().insert(DhcpOption::Router(vec![gw]));
        msg.opts_mut()
            .insert(DhcpOption::DomainNameServer(vec![gw]));
        msg.opts_mut()
            .insert(DhcpOption::DomainName(domain.to_string()));
        msg.opts_mut().insert(DhcpOption::AddressLeaseTime(3600));
        let payload = encode_dhcp_msg(&msg).unwrap();

        // Build Ethernet + IPv4 + UDP (67 -> 68)
        let udp_len = 8 + payload.len();
        let ip_len = 20 + udp_len;
        let mut frame = Vec::with_capacity(14 + ip_len);
        frame.extend_from_slice(&mac);
        frame.extend_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame.extend_from_slice(&ETH_P_IP.to_be_bytes());
        let ip_s = frame.len();
        frame.push(0x45);
        frame.push(0);
        frame.extend_from_slice(&(ip_len as u16).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.push(64);
        frame.push(17);
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&gw.octets());
        frame.extend_from_slice(&yiaddr.octets());
        let csum = internet_checksum(&frame[ip_s..ip_s + 20]);
        frame[ip_s + 10..ip_s + 12].copy_from_slice(&csum.to_be_bytes());
        frame.extend_from_slice(&DHCP_SERVER_PORT.to_be_bytes());
        frame.extend_from_slice(&DHCP_CLIENT_PORT.to_be_bytes());
        frame.extend_from_slice(&(udp_len as u16).to_be_bytes());
        frame.extend_from_slice(&0u16.to_be_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn dhcp4_roundtrip_and_adversarial_martian_tailscale_and_injection_rejection() {
        let mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let xid = 0x1234_5678;
        let disc = build_discover_frame(mac, xid).unwrap();
        assert!(disc.len() > 280);

        // 1. Valid OFFER parses cleanly
        let ok_frame = make_synthetic_reply(
            mac,
            xid,
            MessageType::Offer,
            Ipv4Addr::new(192, 168, 1, 82),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 1, 254),
            "Home",
        );
        match parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &ok_frame) {
            Some(ParsedDhcp4Reply::Offer(l)) => {
                assert_eq!(l.address, Ipv4Addr::new(192, 168, 1, 82));
                assert_eq!(l.prefix_len, 24);
                assert_eq!(l.gateway, Some(Ipv4Addr::new(192, 168, 1, 254)));
                assert_eq!(l.domain.as_deref(), Some("home."));
            }
            other => panic!("expected Offer, got {other:?}"),
        }

        // 2. Wrong XID rejected
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid ^ 1, &ok_frame).is_none());

        // 3. Loopback & Tailscale CGNAT (100.64.0.0/10) leases rejected
        let bad_loop = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(127, 0, 0, 5),
            Ipv4Addr::new(255, 0, 0, 0),
            Ipv4Addr::new(127, 0, 0, 1),
            "evil",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_loop).is_none());

        let bad_ts = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(100, 96, 133, 10),
            Ipv4Addr::new(255, 192, 0, 0),
            Ipv4Addr::new(100, 64, 0, 1),
            "evil",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_ts).is_none());

        // 4. Out-of-subnet gateway rejected
        let bad_gw = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(192, 168, 1, 82),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(10, 0, 0, 1),
            "Home",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_gw).is_none());

        // 5. Malicious domain name sanitized to None
        let bad_dom = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(192, 168, 1, 82),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(192, 168, 1, 254),
            "evil\nnameserver 6.6.6.6",
        );
        match parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_dom) {
            Some(ParsedDhcp4Reply::Ack(l)) => assert_eq!(l.domain, None),
            other => panic!("expected Ack with sanitized domain=None, got {other:?}"),
        }

        // 6. Wrong Ethernet dst MAC, wrong UDP src port, bad UDP checksum, and Class-E 240.0.0.1 rejected
        let mut bad_dst_mac = ok_frame.clone();
        bad_dst_mac[0..6].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_dst_mac).is_none());

        let mut bad_sport = ok_frame.clone();
        bad_sport[34..36].copy_from_slice(&12345u16.to_be_bytes());
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_sport).is_none());

        let mut bad_udp_csum = ok_frame.clone();
        bad_udp_csum[40..42].copy_from_slice(&0x1234u16.to_be_bytes());
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_udp_csum).is_none());

        let bad_class_e = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(240, 0, 0, 5),
            Ipv4Addr::new(255, 255, 255, 0),
            Ipv4Addr::new(240, 0, 0, 1),
            "Home",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_class_e).is_none());

        // 7. RFC 8910 Captive Portal URL sanitization (Option 114)
        assert_eq!(
            sanitize_captive_portal_url("https://portal.hotel.example/api/v1?id=42\0\0"),
            Some("https://portal.hotel.example/api/v1?id=42".to_string())
        );
        assert_eq!(
            sanitize_captive_portal_url("urn:ietf:params:capport:unrestricted"),
            None
        );
        assert_eq!(sanitize_captive_portal_url("javascript:alert(1)"), None);
        assert_eq!(sanitize_captive_portal_url("https://evil.test/$(id)"), None);
        assert_eq!(sanitize_captive_portal_url("file:///etc/passwd"), None);

        // 8. Wide-subnet CIDR overlap with Tailscale (100.64.0.0/10) or Link-Local (169.254.0.0/16) MUST be rejected!
        let bad_ts_overlap = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(100, 0, 0, 5),
            Ipv4Addr::new(255, 128, 0, 0), // 100.0.0.0/9 overlaps 100.64.0.0/10
            Ipv4Addr::new(100, 0, 0, 1),
            "Home",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_ts_overlap).is_none());

        let bad_ll_overlap = make_synthetic_reply(
            mac,
            xid,
            MessageType::Ack,
            Ipv4Addr::new(169, 0, 0, 5),
            Ipv4Addr::new(255, 0, 0, 0), // 169.0.0.0/8 overlaps 169.254.0.0/16
            Ipv4Addr::new(169, 0, 0, 1),
            "Home",
        );
        assert!(parse_dhcpv4_ethernet("wlan-rs0", mac, xid, &bad_ll_overlap).is_none());

        // 9. Supervisor-side validate_lease_v4 rejects unnormalized domain, >4 DNS servers, and loopback DNS
        let base_lease = ValidatedLeaseV4 {
            iface: "wlan-rs0".into(),
            address: Ipv4Addr::new(192, 168, 1, 82),
            prefix_len: 24,
            gateway: Some(Ipv4Addr::new(192, 168, 1, 254)),
            dns_servers: vec![Ipv4Addr::new(192, 168, 1, 254)],
            domain: Some("home.".into()),
            server_id: Ipv4Addr::new(192, 168, 1, 254),
            lease_secs: 3600,
            t1_secs: 1800,
            t2_secs: 3150,
            mtu: None,
            captive_portal_url: None,
        };
        assert!(validate_lease_v4(&base_lease).is_ok());
        let mut bad_dns = base_lease.clone();
        bad_dns.dns_servers.push(Ipv4Addr::new(127, 0, 0, 53));
        assert!(validate_lease_v4(&bad_dns).is_err());
        let mut bad_dom_norm = base_lease.clone();
        bad_dom_norm.domain = Some("Home".into()); // not normalized (uppercase, missing trailing dot)
        assert!(validate_lease_v4(&bad_dom_norm).is_err());
    }
}
