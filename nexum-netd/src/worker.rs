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
    ALL_DHCPV6_RELAYS, ALL_ROUTERS_MCAST, DHCPV6_SERVER_PORT, MAX_V6_DNS_ENTRIES, ParsedRa,
    build_dhcpv6_info_request, build_router_solicitation, is_ipv6_link_local, parse_dhcpv6_reply,
    parse_router_advertisement, recv_dhcpv6_packet_from, recv_icmpv6_with_hoplimit,
};
use anyhow::{Context, Result, bail};
use nexum_dnsd::sandbox::{
    SeccompProfile, apply_landlock, apply_seccomp, drop_all_capabilities, harden_process_dumpable,
};
use rand::RngCore;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tracing::{debug, info, warn};

/// Per-interface per-tick receive cap to prevent a LAN packet flood from starving the worker loop.
const MAX_PKTS_PER_TICK: usize = 32;

/// Maximum lifetime of an outstanding stateless DHCPv6 Information-Request transaction ID.
const DHCPV6_XID_TTL: Duration = Duration::from_secs(20);

/// Longest an RA RDNSS/DNSSL entry is held without being re-advertised, whatever its advertised
/// option lifetime (RFC 4861 allows RA intervals up to 1800 s; infinity is never honoured).
const RA_DNS_MAX_HOLD_SECS: u64 = 3600;

/// How long DHCPv6 Information-Reply DNS servers / search domains are held (no refresh timer is
/// implemented, so the next Info-Reply, triggered by an O/M-flagged RA, replaces them).
const DHCPV6_INFO_HOLD: Duration = Duration::from_secs(3600);

/// Bound on tracked RA DNS servers / search domains per interface: a flood of spoofed RAs with
/// distinct entries evicts the soonest-expiring entry instead of growing without bound.
const MAX_RA_DNS_TRACKED: usize = 8;

/// `(dns_servers, search_domains, captive_portal_url)` as composed for the supervisor.
type ComposedDnsV6 = (Vec<Ipv6Addr>, Vec<String>, Option<String>);

/// Per-interface IPv6 DNS / captive-portal state with per-entry lifetimes (RFC 8106 §5.1/5.2).
/// The worker is authoritative: every `LeaseV6` it sends carries [`V6DnsState::compose`], and a
/// change without a `LeaseV6` (expiry, withdrawal, DHCPv6 reply) is sent as `WorkerToSup::DnsV6`.
#[derive(Debug, Default)]
struct V6DnsState {
    /// (server, router_src, expiry) from primary RAs only.
    ra_dns: Vec<(Ipv6Addr, Option<Ipv6Addr>, Instant)>,
    /// (suffix, router_src, expiry) from primary RAs only.
    ra_doms: Vec<(String, Option<Ipv6Addr>, Instant)>,
    /// DHCPv6 Information-Reply servers, replaced (never merged) by each accepted reply.
    dhcp6_dns: Vec<(Ipv6Addr, Instant)>,
    dhcp6_doms: Vec<(String, Instant)>,
    /// RFC 8910 portal URL from the latest primary RA, held for its router lifetime.
    ra_portal: Option<(String, Option<Ipv6Addr>, Instant)>,
    /// What the supervisor was last told; `None` = unknown (forces a resync on the next tick).
    last_published_dns: Option<ComposedDnsV6>,
}

/// Insert/refresh (`lifetime > 0`) or withdraw (`lifetime == 0`) one RA DNS entry.
fn upsert_ra_entry<T: PartialEq>(
    list: &mut Vec<(T, Option<Ipv6Addr>, Instant)>,
    item: T,
    src: Option<Ipv6Addr>,
    lifetime: u32,
    now: Instant,
) {
    if lifetime == 0 {
        list.retain(|e| e.0 != item);
        return;
    }
    let expiry = now + Duration::from_secs(u64::from(lifetime).min(RA_DNS_MAX_HOLD_SECS));
    if let Some(e) = list.iter_mut().find(|e| e.0 == item) {
        e.1 = src;
        e.2 = expiry;
        return;
    }
    if list.len() >= MAX_RA_DNS_TRACKED
        && let Some(idx) = (0..list.len()).min_by_key(|&i| list[i].2)
    {
        list.remove(idx);
    }
    list.push((item, src, expiry));
}

impl V6DnsState {
    /// Apply the RDNSS/DNSSL/portal of a PRIMARY RA (secondary RAs must never reach this).
    fn apply_primary_ra(
        &mut self,
        src: Option<Ipv6Addr>,
        rdnss: &[(Ipv6Addr, u32)],
        dnssl: &[(String, u32)],
        portal: Option<String>,
        router_lifetime_secs: u16,
        now: Instant,
    ) {
        // A different primary router: entries learned from the previous router are dropped.
        self.ra_dns.retain(|e| e.1 == src);
        self.ra_doms.retain(|e| e.1 == src);
        for &(addr, lifetime) in rdnss {
            upsert_ra_entry(&mut self.ra_dns, addr, src, lifetime, now);
        }
        for (dom, lifetime) in dnssl {
            upsert_ra_entry(&mut self.ra_doms, dom.clone(), src, *lifetime, now);
        }
        // Option 37 has no lifetime of its own: absent means "no portal"; held for the router
        // lifetime, and withdrawn together with the default router (router_lifetime == 0).
        self.ra_portal = if router_lifetime_secs == 0 {
            None
        } else {
            let hold = u64::from(router_lifetime_secs).clamp(60, 9000);
            portal.map(|url| (url, src, now + Duration::from_secs(hold)))
        };
    }

    /// Replace (never merge) the DHCPv6 Information-Reply DNS state.
    fn apply_dhcp6_reply(&mut self, dns: Vec<Ipv6Addr>, domains: Vec<String>, now: Instant) {
        let expiry = now + DHCPV6_INFO_HOLD;
        self.dhcp6_dns = dns
            .into_iter()
            .take(MAX_V6_DNS_ENTRIES)
            .map(|ip| (ip, expiry))
            .collect();
        self.dhcp6_doms = domains
            .into_iter()
            .take(MAX_V6_DNS_ENTRIES)
            .map(|d| (d, expiry))
            .collect();
    }

    fn prune(&mut self, now: Instant) {
        self.ra_dns.retain(|e| e.2 > now);
        self.ra_doms.retain(|e| e.2 > now);
        self.dhcp6_dns.retain(|e| e.1 > now);
        self.dhcp6_doms.retain(|e| e.1 > now);
        if self.ra_portal.as_ref().is_some_and(|p| p.2 <= now) {
            self.ra_portal = None;
        }
    }

    /// Live RA entries first, then live DHCPv6 entries; deduplicated, capped at 4 each.
    fn compose(&self, now: Instant) -> ComposedDnsV6 {
        let mut dns: Vec<Ipv6Addr> = Vec::new();
        let ra_dns = self.ra_dns.iter().filter(|e| e.2 > now).map(|e| e.0);
        let dhcp6_dns = self.dhcp6_dns.iter().filter(|e| e.1 > now).map(|e| e.0);
        for ip in ra_dns.chain(dhcp6_dns) {
            if dns.len() >= MAX_V6_DNS_ENTRIES {
                break;
            }
            if !dns.contains(&ip) {
                dns.push(ip);
            }
        }
        let mut doms: Vec<String> = Vec::new();
        let ra_doms = self.ra_doms.iter().filter(|e| e.2 > now).map(|e| &e.0);
        let dhcp6_doms = self.dhcp6_doms.iter().filter(|e| e.1 > now).map(|e| &e.0);
        for d in ra_doms.chain(dhcp6_doms) {
            if doms.len() >= MAX_V6_DNS_ENTRIES {
                break;
            }
            if !doms.contains(d) {
                doms.push(d.clone());
            }
        }
        let portal = self
            .ra_portal
            .as_ref()
            .filter(|p| p.2 > now)
            .map(|p| p.0.clone());
        (dns, doms, portal)
    }

    fn clear(&mut self) {
        *self = Self::default();
    }
}

/// Feed one parsed RA into the interface's RA state. Returns `true` for a secondary non-default
/// RA (router_lifetime 0 from a router other than the active default router): such an RA still
/// reaches the supervisor for its PIO handling but contributes NO DNS/domains/portal.
fn ingest_ra(
    last_v6_lease: &mut Option<ValidatedLeaseV6>,
    dns6: &mut V6DnsState,
    ra: &ParsedRa,
    now: Instant,
) -> bool {
    let prev_gw = last_v6_lease.as_ref().and_then(|l| l.gateway);
    let is_secondary_non_default =
        ra.lease.gateway.is_none() && prev_gw.is_some() && prev_gw != ra.lease.router_src;
    if !is_secondary_non_default {
        dns6.apply_primary_ra(
            ra.lease.router_src,
            &ra.rdnss,
            &ra.dnssl,
            ra.lease.captive_portal_url.clone(),
            ra.lease.router_lifetime_secs,
            now,
        );
        *last_v6_lease = Some(ra.lease.clone());
    }
    is_secondary_non_default
}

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
    dns6: V6DnsState,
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
                dns6: V6DnsState::default(),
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
                                    wi.dns6.clear();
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
        // IPv6 is not being acquired here (the supervisor holds no RA lease): drop DNS state.
        wi.dns6.clear();
        for _ in 0..MAX_PKTS_PER_TICK {
            // MSG_TRUNC/MSG_CTRUNC (InvalidData): the datagram was consumed (no MSG_PEEK); keep
            // draining. Any other error (EAGAIN) ends the drain.
            if let Err(e) = recv_icmpv6_with_hoplimit(wi.icmp6_fd.as_raw_fd())
                && e.kind() != std::io::ErrorKind::InvalidData
            {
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
    // (lease, is_secondary_non_default)
    let mut updated_v6: Option<(ValidatedLeaseV6, bool)> = None;
    for _ in 0..MAX_PKTS_PER_TICK {
        let (pkt, src, hoplimit) = match recv_icmpv6_with_hoplimit(wi.icmp6_fd.as_raw_fd()) {
            Ok(v) => v,
            // MSG_TRUNC/MSG_CTRUNC: the datagram was consumed (no MSG_PEEK); skip it, keep
            // draining. Still bounded by MAX_PKTS_PER_TICK.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => continue,
            Err(_) => break,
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
        let is_secondary_non_default = ingest_ra(&mut wi.last_v6_lease, &mut wi.dns6, &ra, now);
        // Do not let a secondary router_lifetime==0 RA clobber an already-pending primary RA in this tick
        if !is_secondary_non_default
            || updated_v6.as_ref().is_none_or(|(u, _)| u.gateway.is_none())
        {
            updated_v6 = Some((ra.lease, is_secondary_non_default));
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
            // Replace (never merge) the DHCPv6 DNS state; it is published below as part of the
            // composed DNS set (a `DnsV6` unless an RA lease goes out this tick), so the reply
            // never re-sends addresses and never renews their lifetimes.
            wi.dns6.apply_dhcp6_reply(dns, domains, now);
            break;
        }
    }

    // 4. Expire RA/DHCPv6 DNS entries and publish the composed DNS state. A `LeaseV6` always
    //    carries it (self-contained); otherwise a change goes out as `DnsV6`.
    wi.dns6.prune(now);
    let composed = wi.dns6.compose(now);
    if let Some((mut lease, is_secondary_non_default)) = updated_v6 {
        lease.dns_servers = composed.0.clone();
        lease.search_domains = composed.1.clone();
        lease.captive_portal_url = composed.2.clone();
        // The supervisor keeps the primary's DNS verbatim for a secondary RA lease, so only a
        // primary lease counts as published; otherwise the next tick resyncs via `DnsV6`.
        if !is_secondary_non_default {
            wi.dns6.last_published_dns = Some(composed);
        }
        return Some(WorkerToSup::LeaseV6(lease));
    }
    if wi.dns6.last_published_dns.as_ref() != Some(&composed) {
        wi.dns6.last_published_dns = Some(composed.clone());
        let (dns_servers, search_domains, captive_portal_url) = composed;
        return Some(WorkerToSup::DnsV6 {
            iface: wi.init.name.clone(),
            dns_servers,
            search_domains,
            captive_portal_url,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const R1: &str = "fe80::1";
    const R2: &str = "fe80::2";

    fn ip(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    fn ra(
        src: &str,
        router_lifetime_secs: u16,
        rdnss: &[(&str, u32)],
        dnssl: &[(&str, u32)],
        portal: Option<&str>,
    ) -> ParsedRa {
        let src = ip(src);
        let live_dns: Vec<Ipv6Addr> = rdnss.iter().filter(|e| e.1 > 0).map(|e| ip(e.0)).collect();
        let live_doms: Vec<String> =
            dnssl.iter().filter(|e| e.1 > 0).map(|e| e.0.to_string()).collect();
        ParsedRa {
            managed_flag: false,
            other_flag: false,
            lease: ValidatedLeaseV6 {
                iface: "wlan-rs0".into(),
                addresses: Vec::new(),
                router_src: Some(src),
                gateway: (router_lifetime_secs > 0).then_some(src),
                router_lifetime_secs,
                dns_servers: live_dns,
                search_domains: live_doms,
                mtu: None,
                captive_portal_url: portal.map(str::to_string),
            },
            rdnss: rdnss.iter().map(|&(a, lt)| (ip(a), lt)).collect(),
            dnssl: dnssl.iter().map(|&(d, lt)| (d.to_string(), lt)).collect(),
        }
    }

    #[test]
    fn per_entry_lifetime_zero_withdraws_only_that_entry() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        let first = ra(R1, 1800, &[("2001:db8::a", 600), ("2001:db8::b", 600)], &[("home.", 600), ("lan.", 600)], None);
        assert!(!ingest_ra(&mut last, &mut st, &first, t0));
        let withdraw = ra(R1, 1800, &[("2001:db8::a", 0)], &[("lan.", 0)], None);
        assert!(!ingest_ra(&mut last, &mut st, &withdraw, t0 + Duration::from_secs(1)));
        let (dns, doms, _) = st.compose(t0 + Duration::from_secs(1));
        assert_eq!(dns, vec![ip("2001:db8::b")]);
        assert_eq!(doms, vec!["home.".to_string()]);
    }

    #[test]
    fn short_lived_entry_expires_independently_and_ra_without_rdnss_keeps_entries() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        let first = ra(R1, 1800, &[("2001:db8::a", 30), ("2001:db8::b", 1200)], &[], None);
        ingest_ra(&mut last, &mut st, &first, t0);
        // A later RA without RDNSS does not withdraw anything (RFC 8106 per-entry lifetimes).
        ingest_ra(&mut last, &mut st, &ra(R1, 1800, &[], &[], None), t0 + Duration::from_secs(10));
        assert_eq!(st.compose(t0 + Duration::from_secs(20)).0.len(), 2);
        let later = t0 + Duration::from_secs(31);
        st.prune(later);
        assert_eq!(st.compose(later).0, vec![ip("2001:db8::b")]);
        // Lifetimes are capped at RA_DNS_MAX_HOLD_SECS, so even "infinite" entries age out.
        let mut st2 = V6DnsState::default();
        let mut last2 = None;
        ingest_ra(&mut last2, &mut st2, &ra(R1, 1800, &[("2001:db8::c", u32::MAX)], &[], None), t0);
        let past_hold = t0 + Duration::from_secs(RA_DNS_MAX_HOLD_SECS + 1);
        st2.prune(past_hold);
        assert!(st2.compose(past_hold).0.is_empty());
    }

    #[test]
    fn secondary_ra_contributes_no_dns_domains_or_portal() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        let primary = ra(R1, 1800, &[("2001:db8::a", 600)], &[("home.", 600)], Some("https://portal.example/"));
        assert!(!ingest_ra(&mut last, &mut st, &primary, t0));
        let before = st.compose(t0);
        // router_lifetime 0 from a different router: secondary. Neither additions nor
        // withdrawals nor a portal from it may touch the state.
        let secondary = ra(
            R2,
            0,
            &[("2001:db8::bad", 600), ("2001:db8::a", 0)],
            &[("evil.", 600), ("home.", 0)],
            Some("https://evil.example/"),
        );
        assert!(ingest_ra(&mut last, &mut st, &secondary, t0));
        assert_eq!(st.compose(t0), before);
        assert_eq!(before.2.as_deref(), Some("https://portal.example/"));
        assert_eq!(last.as_ref().and_then(|l| l.router_src), Some(ip(R1)));
    }

    #[test]
    fn primary_router_src_change_drops_old_entries_and_portal() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        let r1 = ra(R1, 1800, &[("2001:db8::a", 600)], &[("home.", 600)], Some("https://portal.example/"));
        ingest_ra(&mut last, &mut st, &r1, t0);
        let r2 = ra(R2, 1800, &[("2001:db8::b", 600)], &[], None);
        assert!(!ingest_ra(&mut last, &mut st, &r2, t0));
        assert_eq!(st.compose(t0), (vec![ip("2001:db8::b")], Vec::new(), None));
        // Primary router withdrawing itself (router_lifetime 0) clears the portal too.
        let mut st2 = V6DnsState::default();
        let mut last2 = None;
        ingest_ra(&mut last2, &mut st2, &r1, t0);
        ingest_ra(&mut last2, &mut st2, &ra(R1, 0, &[], &[], Some("https://portal.example/")), t0);
        assert_eq!(st2.compose(t0).2, None);
        assert_eq!(st2.compose(t0).0, vec![ip("2001:db8::a")]);
    }

    #[test]
    fn dhcp6_reply_replaces_and_does_not_bind_to_router() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        st.apply_dhcp6_reply(vec![ip("2001:db8::d1"), ip("2001:db8::d2")], vec!["corp.".into()], t0);
        st.apply_dhcp6_reply(vec![ip("2001:db8::d3")], Vec::new(), t0);
        assert_eq!(st.compose(t0), (vec![ip("2001:db8::d3")], Vec::new(), None));
        // A primary router change does not drop DHCPv6 entries.
        ingest_ra(&mut last, &mut st, &ra(R2, 1800, &[], &[], None), t0);
        assert_eq!(st.compose(t0).0, vec![ip("2001:db8::d3")]);
        let past = t0 + DHCPV6_INFO_HOLD + Duration::from_secs(1);
        st.prune(past);
        assert!(st.compose(past).0.is_empty());
    }

    #[test]
    fn compose_orders_ra_first_dedups_and_caps_at_four() {
        let t0 = Instant::now();
        let (mut last, mut st) = (None, V6DnsState::default());
        let r = ra(
            R1,
            1800,
            &[("2001:db8::1", 600), ("2001:db8::2", 600), ("2001:db8::3", 600)],
            &[("a.", 600), ("b.", 600)],
            None,
        );
        ingest_ra(&mut last, &mut st, &r, t0);
        st.apply_dhcp6_reply(
            vec![ip("2001:db8::2"), ip("2001:db8::4"), ip("2001:db8::5")],
            vec!["b.".into(), "c.".into(), "d.".into(), "e.".into()],
            t0,
        );
        let (dns, doms, _) = st.compose(t0);
        assert_eq!(
            dns,
            vec![ip("2001:db8::1"), ip("2001:db8::2"), ip("2001:db8::3"), ip("2001:db8::4")]
        );
        assert_eq!(doms, vec!["a.", "b.", "c.", "d."]);
    }

    #[test]
    fn ra_dns_tracking_is_bounded_under_flood() {
        let t0 = Instant::now();
        let mut st = V6DnsState::default();
        for i in 0..50u16 {
            let lt = 100 + u32::from(i);
            upsert_ra_entry(&mut st.ra_dns, Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, i + 1), Some(ip(R1)), lt, t0);
        }
        assert_eq!(st.ra_dns.len(), MAX_RA_DNS_TRACKED);
    }
}
