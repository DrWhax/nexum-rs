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
    pub gateway: Option<Ipv6Addr>,
    pub router_lifetime_secs: u16,
    pub dns_servers: Vec<Ipv6Addr>,
    pub search_domains: Vec<String>,
    pub mtu: Option<u32>,
    /// RFC 8910 IPv6 RA Option 37 Captive Portal URI (sanitized `http://`/`https://`).
    #[serde(default)]
    pub captive_portal_url: Option<String>,
}

/// Strictly validate and sanitize an untrusted RFC 8910 Captive Portal URI from DHCPv4 Option 114
/// or IPv6 RA Option 37.
///
/// - Returns `None` for `"urn:ietf:params:capport:unrestricted"` (RFC 8910 §2: no captive portal).
/// - Accepts ONLY `https://` or `http://` ASCII URIs up to 256 bytes containing no control,
///   whitespace, or shell metacharacters.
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
    LeaseV6Expired { iface: String },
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
