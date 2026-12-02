//! Unprivileged, zero-capability, Landlock-empty, Seccomp-strict packet-parsing worker
//! (`nexum-netd --worker`).
//!
//! Receives pre-opened per-interface BPF-filtered `AF_PACKET` (DHCPv4), `IPPROTO_ICMPV6` (RA),
//! and UDP `[::]:546` (DHCPv6) sockets from the supervisor over FD 3 (`SCM_RIGHTS`), immediately
//! drops ALL capabilities (`CapEff=0, CapBnd=0`), installs an empty Landlock ruleset (ZERO FS
//! access) and `SeccompProfile::NetWorkerStrict` (kills `execve`, `fork`, `clone`, `open*`,
//! `socket`, `connect`, `bind`), then drives the DHCPv4/IPv6/DHCPv6 state machines.

use crate::dhcp4::{
    ParsedDhcp4Reply, build_discover_frame, build_release_frame, build_request_frame,
    parse_dhcpv4_ethernet,
};
use crate::ipc::{
    SupToWorker, ValidatedLeaseV4, ValidatedLeaseV6, WorkerIfaceInit, WorkerToSup,
    recv_msg_with_fds,
};
use crate::ipv6::{
    ALL_DHCPV6_RELAYS, ALL_ROUTERS_MCAST, DHCPV6_SERVER_PORT, build_dhcpv6_info_request,
    build_router_solicitation, is_ipv6_link_local, parse_dhcpv6_reply, parse_router_advertisement,
    recv_dhcpv6_packet_from, recv_icmpv6_with_hoplimit,
};
use anyhow::{Context, Result, bail};
use nexum_dnsd::sandbox::{
    SeccompProfile, apply_landlock, apply_seccomp, drop_all_capabilities, harden_process_dumpable,
};
use rand::RngCore;
use std::collections::HashMap;
use std::net::{Ipv4Addr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::{debug, info, warn};

/// Per-interface per-tick receive cap to prevent a LAN packet flood from starving the worker loop.
const MAX_PKTS_PER_TICK: usize = 32;

/// Maximum lifetime of an outstanding stateless DHCPv6 Information-Request transaction ID.
const DHCPV6_XID_TTL: Duration = Duration::from_secs(20);

#[derive(Debug, Clone)]
enum Dhcp4State {
    Idle,
    Discovering {
        xid: u32,
        next_tx: Instant,
        retries: u32,
    },
    Requesting {
        xid: u32,
        offer: ValidatedLeaseV4,
        next_tx: Instant,
        retries: u32,
    },
    Bound {
        lease: ValidatedLeaseV4,
        xid: u32,
        renew_at: Instant,
        rebind_at: Instant,
        expires_at: Instant,
        next_renew_tx: Option<Instant>,
        /// Ethernet MAC of the server that ACKed the lease: renewals are unicast to it (RFC 2131
        /// §4.4.5), so the renewal xid is never broadcast to every station on the segment.
        server_mac: Option<[u8; 6]>,
    },
}

struct WorkerIface {
    init: WorkerIfaceInit,
    carrier_up: bool,
    dhcp4_fd: OwnedFd,
    icmp6_fd: OwnedFd,
    dhcp6_fd: OwnedFd,
    dhcp4_state: Dhcp4State,
    next_rs_tx: Option<Instant>,
    rs_sent: u8,
    dhcp6_xid: Option<([u8; 3], Instant)>,
    last_v6_lease: Option<ValidatedLeaseV6>,
}

async fn send_ev(w: &mut tokio::net::unix::OwnedWriteHalf, msg: &WorkerToSup) {
    if let Ok(mut line) = serde_json::to_string(msg) {
        line.push('\n');
        let _ = w.write_all(line.as_bytes()).await;
    }
}

fn send_raw_fd(fd: RawFd, data: &[u8]) {
    let _ = unsafe { libc::send(fd, data.as_ptr().cast(), data.len(), libc::MSG_NOSIGNAL) };
}

fn send_to_ipv6(fd: RawFd, data: &[u8], dst: SocketAddrV6) {
    let sa: socket2::SockAddr = dst.into();
    let _ = unsafe {
        libc::sendto(
            fd,
            data.as_ptr().cast(),
            data.len(),
            libc::MSG_NOSIGNAL,
            sa.as_ptr().cast(),
            sa.len(),
        )
    };
}

fn recv_raw_packet(fd: RawFd) -> std::io::Result<Vec<u8>> {
    let mut buf = vec![0u8; 2048];
    let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

/// Entry point for `nexum-netd --worker`.
pub fn run_worker(no_sandbox: bool) -> Result<()> {
    harden_process_dumpable();

    // FD 3 is the inherited SOCK_SEQPACKET handshake socketpair for SCM_RIGHTS socket transfer;
    // FD 4 is the inherited SOCK_STREAM JSON event channel to the supervisor.
    const HANDSHAKE_FD: RawFd = 3;
    const EVENT_FD: RawFd = 4;

    // 1. Receive per-interface metadata + pre-opened packet/ICMPv6/DHCPv6 socket FDs before locking down!
    let (count_bytes, _) = recv_msg_with_fds(HANDSHAKE_FD, 0)
        .context("Worker failed reading interface count from supervisor")?;
    let iface_count: usize = serde_json::from_slice(&count_bytes)?;

    let mut raw_ifaces: Vec<(WorkerIfaceInit, OwnedFd, OwnedFd, OwnedFd)> =
        Vec::with_capacity(iface_count);
    for _ in 0..iface_count {
        let (meta_bytes, fds) = recv_msg_with_fds(HANDSHAKE_FD, 4)
            .context("Worker failed receiving interface sockets via SCM_RIGHTS")?;
        if fds.len() != 3 {
            bail!("Expected 3 socket FDs per interface, received {}", fds.len());
        }
        let init: WorkerIfaceInit = serde_json::from_slice(&meta_bytes)?;
        let f0 = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let f1 = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let f2 = unsafe { OwnedFd::from_raw_fd(fds[2]) };
        raw_ifaces.push((init, f0, f1, f2));
    }
    // Close handshake FD now that all sockets are received
    unsafe { libc::close(HANDSHAKE_FD) };

    // Generate ephemeral RFC 7217 SLAAC secret BEFORE seccomp (getrandom is allowed too)
    let mut slaac_secret = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut slaac_secret);

    // Configure EVENT_FD non-blocking BEFORE NetWorkerStrict Seccomp kills `ioctl(FIONBIO)`!
    let std_event = unsafe { std::os::unix::net::UnixStream::from_raw_fd(EVENT_FD) };
    std_event.set_nonblocking(true)?;

    // Build single-threaded Tokio runtime BEFORE installing strict Seccomp (blocks clone/clone3!)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Worker failed creating single-threaded Tokio runtime")?;

    // 2. Drop ALL capabilities + EMPTY Landlock ruleset + STRICT Seccomp-BPF!
    let mut landlock_abi = 0u32;
    let mut seccomp_active = false;
    if !no_sandbox {
        drop_all_capabilities()?;
        landlock_abi = apply_landlock(&[])?;
        apply_seccomp(SeccompProfile::NetWorkerStrict)?;
        seccomp_active = true;
    }

    info!(
        ifaces = raw_ifaces.len(),
        landlock_abi,
        seccomp_active,
        "nexum-netd --worker confined (CapEff=0, Landlock=EMPTY, Seccomp=NetWorkerStrict)"
    );

    rt.block_on(async move {
        let event_stream = UnixStream::from_std(std_event)?;
        let (ev_read, mut ev_write) = event_stream.into_split();
        let mut sup_lines = BufReader::new(ev_read).lines();

        send_ev(
            &mut ev_write,
            &WorkerToSup::Ready {
                landlock_abi,
                seccomp_active,
            },
        )
        .await;

        let mut ifaces: HashMap<String, WorkerIface> = HashMap::new();
        for (init, dhcp4_raw, icmp6_raw, dhcp6_raw) in raw_ifaces {
            let name = init.name.clone();
            let up = init.initial_carrier_up;
            let mut wi = WorkerIface {
                dhcp4_state: Dhcp4State::Idle,
                next_rs_tx: None,
                rs_sent: 0,
                dhcp6_xid: None,
                last_v6_lease: None,
                carrier_up: up,
                dhcp4_fd: dhcp4_raw,
                icmp6_fd: icmp6_raw,
                dhcp6_fd: dhcp6_raw,
                init,
            };
            if up {
                start_interface_acquisitions(&mut wi);
            }
            ifaces.insert(name, wi);
        }

        let mut tick = tokio::time::interval(Duration::from_millis(250));
        loop {
            tokio::select! {
                line_res = sup_lines.next_line() => {
                    let Ok(Some(line)) = line_res else {
                        break;
                    };
                    if let Ok(cmd) = serde_json::from_str::<SupToWorker>(line.trim()) {
                        match cmd {
                            SupToWorker::Shutdown => {
                                // Send clean DHCPRELEASE on bound interfaces before exiting
                                for wi in ifaces.values() {
                                    if let Dhcp4State::Bound { lease, xid, .. } = &wi.dhcp4_state
                                        && let Ok(rel) = build_release_frame(
                                            wi.init.mac,
                                            *xid,
                                            lease.address,
                                            lease.server_id,
                                        )
                                    {
                                        send_raw_fd(wi.dhcp4_fd.as_raw_fd(), &rel);
                                    }
                                }
                                break;
                            }
                            SupToWorker::CarrierUp { iface } => {
                                if let Some(wi) = ifaces.get_mut(&iface) {
                                    wi.carrier_up = true;
                                    start_interface_acquisitions(wi);
                                }
                            }
                            SupToWorker::CarrierDown { iface } => {
                                if let Some(wi) = ifaces.get_mut(&iface) {
                                    wi.carrier_up = false;
                                    wi.dhcp4_state = Dhcp4State::Idle;
                                    wi.next_rs_tx = None;
                                    wi.dhcp6_xid = None;
                                    wi.last_v6_lease = None;
                                }
                            }
                            SupToWorker::Renew { iface } => {
                                if let Some(wi) = ifaces.get_mut(&iface)
                                    && wi.carrier_up
                                {
                                    start_interface_acquisitions(wi);
                                }
                            }
                            SupToWorker::SetDhcpEnabled { iface, dhcp4, ipv6_slaac, dhcp6 } => {
                                if let Some(wi) = ifaces.get_mut(&iface) {
                                    wi.init.dhcp4 = dhcp4;
                                    wi.init.ipv6_slaac = ipv6_slaac;
                                    wi.init.dhcp6 = dhcp6;
                                    if !dhcp4 {
                                        wi.dhcp4_state = Dhcp4State::Idle;
                                    }
                                    if !dhcp6 {
                                        wi.dhcp6_xid = None;
                                    }
                                    if wi.carrier_up {
                                        start_interface_acquisitions(wi);
                                    }
                                }
                            }
                        }
                    }
                }
                _ = tick.tick() => {
                    let now = Instant::now();
                    for wi in ifaces.values_mut() {
                        // Drain non-blocking DHCPv4, ICMPv6 RA, and DHCPv6 sockets
                        if let Some(ev) = poll_dhcp4(wi, now) {
                            send_ev(&mut ev_write, &ev).await;
                        }
                        if let Some(ev) = poll_ipv6(wi, &slaac_secret, now) {
                            send_ev(&mut ev_write, &ev).await;
                        }
                    }
                }
            }
        }
        Ok(())
    })
}

fn start_interface_acquisitions(wi: &mut WorkerIface) {
    let now = Instant::now();
    if wi.init.dhcp4 {
        let xid = rand::rngs::OsRng.next_u32();
        wi.dhcp4_state = Dhcp4State::Discovering {
            xid,
            next_tx: now,
            retries: 0,
        };
    }
    if wi.init.ipv6_slaac {
        wi.next_rs_tx = Some(now);
        wi.rs_sent = 0;
    }
}

fn poll_dhcp4(wi: &mut WorkerIface, now: Instant) -> Option<WorkerToSup> {
    if !wi.carrier_up || !wi.init.dhcp4 {
        // Bounded drain to discard stale packets without allowing flood starvation
        for _ in 0..MAX_PKTS_PER_TICK {
            if recv_raw_packet(wi.dhcp4_fd.as_raw_fd()).is_err() {
                break;
            }
        }
        return None;
    }

    // 1. Transmit scheduled DHCPv4 frames
    match &mut wi.dhcp4_state {
        Dhcp4State::Idle => {}
        Dhcp4State::Discovering {
            xid,
            next_tx,
            retries,
        } => {
            if now >= *next_tx {
                if let Ok(frame) = build_discover_frame(wi.init.mac, *xid) {
                    send_raw_fd(wi.dhcp4_fd.as_raw_fd(), &frame);
                    debug!(iface = %wi.init.name, xid = format_args!("0x{xid:08x}"), "Sent DHCPv4 DISCOVER");
                }
                *retries = retries.saturating_add(1);
                let backoff = (1u64 << (*retries).min(4)).min(16);
                *next_tx = now + Duration::from_secs(backoff);
            }
        }
        Dhcp4State::Requesting {
            xid,
            offer,
            next_tx,
            retries,
        } => {
            if now >= *next_tx {
                if *retries >= 4 {
                    let new_xid = rand::rngs::OsRng.next_u32();
                    wi.dhcp4_state = Dhcp4State::Discovering {
                        xid: new_xid,
                        next_tx: now,
                        retries: 0,
                    };
                } else {
                    if let Ok(frame) =
                        build_request_frame(wi.init.mac, *xid, offer.address, offer.server_id, None)
                    {
                        send_raw_fd(wi.dhcp4_fd.as_raw_fd(), &frame);
                        debug!(iface = %wi.init.name, ip = %offer.address, "Sent DHCPv4 REQUEST");
                    }
                    *retries += 1;
                    *next_tx = now + Duration::from_secs(2);
                }
            }
        }
        Dhcp4State::Bound {
            lease,
            xid,
            renew_at,
            rebind_at,
            expires_at,
            next_renew_tx,
            server_mac,
        } => {
            if now >= *expires_at {
                warn!(iface = %wi.init.name, ip = %lease.address, "DHCPv4 lease expired; restarting DISCOVER");
                let new_xid = rand::rngs::OsRng.next_u32();
                wi.dhcp4_state = Dhcp4State::Discovering {
                    xid: new_xid,
                    next_tx: now,
                    retries: 0,
                };
                return Some(WorkerToSup::LeaseV4Expired {
                    iface: wi.init.name.clone(),
                });
            }
            if now >= *renew_at && next_renew_tx.map(|t| now >= t).unwrap_or(true) {
                if next_renew_tx.is_none() {
                    // Rotate to a fresh random XID when starting renewal so passive observers of
                    // the original broadcast DISCOVER cannot spoof a DHCPNAK during Bound!
                    *xid = rand::rngs::OsRng.next_u32();
                }
                let rebinding = now >= *rebind_at;
                let dst_server = if rebinding {
                    Ipv4Addr::BROADCAST
                } else {
                    lease.server_id
                };
                if let Ok(mut frame) = build_request_frame(
                    wi.init.mac,
                    *xid,
                    lease.address,
                    dst_server,
                    Some(lease.address),
                ) {
                    // RENEWING: unicast to the leasing server's MAC. REBINDING stays broadcast.
                    if !rebinding && let Some(mac) = server_mac {
                        frame[0..6].copy_from_slice(mac);
                    }
                    send_raw_fd(wi.dhcp4_fd.as_raw_fd(), &frame);
                    debug!(iface = %wi.init.name, rebinding, "Sent DHCPv4 RENEW/REBIND");
                }
                *next_renew_tx = Some(now + Duration::from_secs(10));
            }
        }
    }

    // 2. Drain incoming BPF-filtered DHCPv4 frames (bounded per tick against LAN floods)
    let expected_xid = match &wi.dhcp4_state {
        Dhcp4State::Discovering { xid, .. }
        | Dhcp4State::Requesting { xid, .. }
        | Dhcp4State::Bound { xid, .. } => *xid,
        Dhcp4State::Idle => return None,
    };
    for _ in 0..MAX_PKTS_PER_TICK {
        let Ok(pkt) = recv_raw_packet(wi.dhcp4_fd.as_raw_fd()) else {
            break;
        };
        let Some(reply) = parse_dhcpv4_ethernet(&wi.init.name, wi.init.mac, expected_xid, &pkt)
        else {
            continue;
        };
        // Source MAC of the reply (frame length already checked by the parser); only a unicast,
        // non-zero address is usable as a renewal destination.
        let src_mac: Option<[u8; 6]> = pkt
            .get(6..12)
            .and_then(|m| <[u8; 6]>::try_from(m).ok())
            .filter(|m| m[0] & 0x01 == 0 && *m != [0u8; 6]);
        match (&wi.dhcp4_state, reply) {
            (Dhcp4State::Discovering { xid, .. }, ParsedDhcp4Reply::Offer(offer)) => {
                let xid = *xid;
                if let Ok(frame) =
                    build_request_frame(wi.init.mac, xid, offer.address, offer.server_id, None)
                {
                    send_raw_fd(wi.dhcp4_fd.as_raw_fd(), &frame);
                }
                wi.dhcp4_state = Dhcp4State::Requesting {
                    xid,
                    offer,
                    next_tx: now + Duration::from_secs(2),
                    retries: 1,
                };
            }
            // ACK for our REQUEST must come from the server whose OFFER we selected. While bound, an
            // ACK is only accepted during an outstanding renewal and, unless rebinding, only from
            // the leasing server: an unsolicited/foreign ACK must not reconfigure a bound lease.
            (Dhcp4State::Requesting { xid, offer, .. }, ParsedDhcp4Reply::Ack(lease))
                if lease.server_id == offer.server_id =>
            {
                let xid = *xid;
                let renew_at = now + Duration::from_secs(lease.t1_secs as u64);
                let rebind_at = now + Duration::from_secs(lease.t2_secs as u64);
                let expires_at = now + Duration::from_secs(lease.lease_secs as u64);
                let ev = WorkerToSup::LeaseV4(lease.clone());
                wi.dhcp4_state = Dhcp4State::Bound {
                    lease,
                    xid,
                    renew_at,
                    rebind_at,
                    expires_at,
                    next_renew_tx: None,
                    server_mac: src_mac,
                };
                return Some(ev);
            }
            (
                Dhcp4State::Bound {
                    xid,
                    lease: bound,
                    rebind_at,
                    next_renew_tx,
                    server_mac,
                    ..
                },
                ParsedDhcp4Reply::Ack(lease),
            ) if next_renew_tx.is_some()
                && (now >= *rebind_at || lease.server_id == bound.server_id) =>
            {
                let xid = *xid;
                let server_mac = if lease.server_id == bound.server_id {
                    server_mac.or(src_mac)
                } else {
                    src_mac
                };
                let renew_at = now + Duration::from_secs(lease.t1_secs as u64);
                let rebind_at = now + Duration::from_secs(lease.t2_secs as u64);
                let expires_at = now + Duration::from_secs(lease.lease_secs as u64);
                let ev = WorkerToSup::LeaseV4(lease.clone());
                wi.dhcp4_state = Dhcp4State::Bound {
                    lease,
                    xid,
                    renew_at,
                    rebind_at,
                    expires_at,
                    next_renew_tx: None,
                    server_mac,
                };
                return Some(ev);
            }
            (Dhcp4State::Requesting { offer, .. }, ParsedDhcp4Reply::Nak { server_id })
                if server_id.is_none() || server_id == Some(offer.server_id) =>
            {
                warn!(iface = %wi.init.name, "Received DHCPv4 NAK during REQUEST; restarting DISCOVER");
                let new_xid = rand::rngs::OsRng.next_u32();
                wi.dhcp4_state = Dhcp4State::Discovering {
                    xid: new_xid,
                    next_tx: now,
                    retries: 0,
                };
                return Some(WorkerToSup::LeaseV4Expired {
                    iface: wi.init.name.clone(),
                });
            }
            (
                Dhcp4State::Bound {
                    lease,
                    rebind_at,
                    next_renew_tx,
                    ..
                },
                ParsedDhcp4Reply::Nak { server_id },
            ) if next_renew_tx.is_some()
                && (now >= *rebind_at || server_id == Some(lease.server_id)) =>
            {
                warn!(iface = %wi.init.name, "Received DHCPv4 NAK during active renewal; restarting DISCOVER");
                let new_xid = rand::rngs::OsRng.next_u32();
                wi.dhcp4_state = Dhcp4State::Discovering {
                    xid: new_xid,
                    next_tx: now,
                    retries: 0,
                };
                return Some(WorkerToSup::LeaseV4Expired {
                    iface: wi.init.name.clone(),
                });
            }
            _ => {}
        }
    }
    None
}

fn poll_ipv6(wi: &mut WorkerIface, secret: &[u8; 32], now: Instant) -> Option<WorkerToSup> {
    if !wi.carrier_up || !wi.init.ipv6_slaac {
        for _ in 0..MAX_PKTS_PER_TICK {
            if recv_icmpv6_with_hoplimit(wi.icmp6_fd.as_raw_fd()).is_err() {
                break;
            }
        }
        for _ in 0..MAX_PKTS_PER_TICK {
            if recv_raw_packet(wi.dhcp6_fd.as_raw_fd()).is_err() {
                break;
            }
        }
        return None;
    }

    // 1. Send up to 3 ICMPv6 Router Solicitations after carrier-up (RFC 4861: 4s interval)
    if let Some(when) = wi.next_rs_tx
        && now >= when
    {
        let rs = build_router_solicitation(wi.init.mac);
        let dst = SocketAddrV6::new(ALL_ROUTERS_MCAST, 0, 0, wi.init.ifindex);
        send_to_ipv6(wi.icmp6_fd.as_raw_fd(), &rs, dst);
        wi.rs_sent += 1;
        wi.next_rs_tx = if wi.rs_sent < 3 {
            Some(now + Duration::from_secs(4))
        } else {
            None
        };
    }

    // 2. Drain ICMPv6 Router Advertisements (bounded per tick)
    let mut updated_v6: Option<ValidatedLeaseV6> = None;
    for _ in 0..MAX_PKTS_PER_TICK {
        let Ok((pkt, src, hoplimit)) = recv_icmpv6_with_hoplimit(wi.icmp6_fd.as_raw_fd()) else {
            break;
        };
        let Some(ra) = parse_router_advertisement(&wi.init.name, secret, src, hoplimit, &pkt)
        else {
            continue;
        };
        if (ra.other_flag || ra.managed_flag) && wi.init.dhcp6 {
            let mut xid = [0u8; 3];
            rand::rngs::OsRng.fill_bytes(&mut xid);
            if let Ok(req) = build_dhcpv6_info_request(xid) {
                let dst = SocketAddrV6::new(ALL_DHCPV6_RELAYS, DHCPV6_SERVER_PORT, 0, wi.init.ifindex);
                send_to_ipv6(wi.dhcp6_fd.as_raw_fd(), &req, dst);
                wi.dhcp6_xid = Some((xid, now + DHCPV6_XID_TTL));
            }
        }
        wi.next_rs_tx = None;
        let prev_gw = wi.last_v6_lease.as_ref().and_then(|l| l.gateway);
        let is_secondary_non_default =
            ra.lease.gateway.is_none() && prev_gw.is_some() && prev_gw != ra.lease.router_src;
        if !is_secondary_non_default {
            wi.last_v6_lease = Some(ra.lease.clone());
        }
        // Do not let a secondary router_lifetime==0 RA clobber an already-pending primary RA in this tick
        if !is_secondary_non_default || updated_v6.as_ref().is_none_or(|u| u.gateway.is_none()) {
            updated_v6 = Some(ra.lease);
        }
    }

    // Expire stale DHCPv6 transaction IDs after DHCPV6_XID_TTL
    if let Some((_, exp)) = wi.dhcp6_xid
        && now >= exp
    {
        wi.dhcp6_xid = None;
    }

    // 3. Always drain DHCPv6 socket (bounded per tick) so stale/off-link packets cannot wedge the queue;
    //    accept a reply ONLY from an on-link fe80:: server on UDP port 547 matching an active XID.
    for _ in 0..MAX_PKTS_PER_TICK {
        let Ok((pkt, src_ip, src_port)) = recv_dhcpv6_packet_from(wi.dhcp6_fd.as_raw_fd()) else {
            break;
        };
        let Some((xid, _)) = wi.dhcp6_xid else {
            continue;
        };
        if !is_ipv6_link_local(src_ip) || src_port != DHCPV6_SERVER_PORT {
            continue;
        }
        if let Some((dns, domains)) = parse_dhcpv6_reply(xid, &pkt) {
            wi.dhcp6_xid = None;
            let lease = wi.last_v6_lease.get_or_insert_with(|| ValidatedLeaseV6 {
                iface: wi.init.name.clone(),
                addresses: Vec::new(),
                router_src: None,
                gateway: None,
                router_lifetime_secs: 0,
                dns_servers: Vec::new(),
                search_domains: Vec::new(),
                mtu: None,
                captive_portal_url: None,
            });
            for ip in dns {
                if !lease.dns_servers.contains(&ip) && lease.dns_servers.len() < 4 {
                    lease.dns_servers.push(ip);
                }
            }
            for dom in domains {
                if !lease.search_domains.contains(&dom) && lease.search_domains.len() < 4 {
                    lease.search_domains.push(dom);
                }
            }
            updated_v6 = Some(lease.clone());
            break;
        }
    }

    updated_v6.map(WorkerToSup::LeaseV6)
}
