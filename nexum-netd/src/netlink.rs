//! Supervisor `rtnetlink` manager (holds `CAP_NET_ADMIN` ONLY — zero `CAP_NET_RAW`!).
//!
//! - Watches kernel link state (`IFF_LOWER_UP`) strictly for configured allowlisted interfaces.
//! - Applies/flushes IPv4 & IPv6 addresses and per-interface metric default routes.
//! - Supports static profiles (e.g. `switch-static` on `enp0s31f6`).
//! - Pushes sanitized dynamic DNS servers & search domains to `nexum-dnsd`.

use crate::config::{IfaceConfig, NetConfig, parse_ipv4_cidr};
use crate::dhcp4::validate_lease_v4;
use crate::ipc::{IfaceLeaseStatus, ValidatedLeaseV4, ValidatedLeaseV6};
use crate::ipv6::{validate_lease_v6, validate_v6_dns_fields};
use anyhow::{Context, Result, bail};
use nexum_dnsd::control::DnsControlRequest;
use futures::stream::TryStreamExt;
use rtnetlink::packet_route::address::{AddressAttribute, CacheInfo};
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol};
use rtnetlink::{Handle, LinkUnspec, RouteMessageBuilder};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct LinkInfo {
    pub name: String,
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub carrier_up: bool,
}

#[derive(Debug, Clone)]
pub struct ManagedIfaceState {
    pub cfg: IfaceConfig,
    pub ifindex: u32,
    pub mac: [u8; 6],
    pub carrier_up: bool,
    pub active_profile: String,
    pub ipv4_lease: Option<(ValidatedLeaseV4, Instant)>,
    pub static_ipv4: Option<(Ipv4Addr, u8, Option<Ipv4Addr>)>,
    pub ipv6_lease: Option<ValidatedLeaseV6>,
    /// Deadline after which the active IPv6 default router (`fe80::`) expires and must be flushed.
    pub ipv6_gw_expires: Option<Instant>,
    /// Global IPv6 addresses netd installed from RA/DHCPv6 leases, with each entry's expiry time.
    /// Bounded to [`MAX_INSTALLED_V6_ADDRS`]: expired entries are pruned first, and once full with
    /// live addresses new entries are rejected instead of evicting legitimate ones on a rogue RA flood.
    pub installed_v6: Vec<(Ipv6Addr, Instant)>,
}

/// Same cap as the kernel's own SLAAC (`net.ipv6.conf.*.max_addresses = 16`).
pub const MAX_INSTALLED_V6_ADDRS: usize = 16;

impl ManagedIfaceState {
    /// Whether IPv6 (RA/SLAAC/DHCPv6) configuration is permitted under the active profile.
    pub fn ipv6_permitted(&self) -> bool {
        if self.active_profile == "dhcp" {
            self.cfg.ipv6_slaac || self.cfg.dhcp6
        } else {
            self.cfg
                .static_profiles
                .get(&self.active_profile)
                .is_some_and(|p| p.ipv6_slaac)
        }
    }
    pub fn to_status(&self) -> IfaceLeaseStatus {
        let mut available = vec!["dhcp".to_string()];
        available.extend(self.cfg.static_profiles.keys().cloned());

        let (ipv4, gateway4, lease4_remaining_secs) = if let Some((ip, plen, gw)) = self.static_ipv4
        {
            (Some(format!("{ip}/{plen}")), gw.map(|g| g.to_string()), None)
        } else if let Some((lease, exp)) = &self.ipv4_lease {
            let rem = exp.saturating_duration_since(Instant::now()).as_secs();
            (
                Some(format!("{}/{}", lease.address, lease.prefix_len)),
                lease.gateway.map(|g| g.to_string()),
                Some(rem),
            )
        } else {
            (None, None, None)
        };

        let mut dns_servers = Vec::new();
        let mut search_domains = Vec::new();
        if let Some((lease, _)) = &self.ipv4_lease {
            for s in &lease.dns_servers {
                dns_servers.push(s.to_string());
            }
            if let Some(d) = &lease.domain {
                search_domains.push(d.clone());
            }
        }
        if let Some(v6) = &self.ipv6_lease {
            for s in &v6.dns_servers {
                dns_servers.push(s.to_string());
            }
            for d in &v6.search_domains {
                if !search_domains.contains(d) {
                    search_domains.push(d.clone());
                }
            }
        }
        if let Some(prof) = self.cfg.static_profiles.get(&self.active_profile) {
            for s in &prof.dns {
                dns_servers.push(s.to_string());
            }
        }

        IfaceLeaseStatus {
            name: self.cfg.name.clone(),
            carrier_up: self.carrier_up,
            metric: self.cfg.metric,
            active_profile: self.active_profile.clone(),
            available_profiles: available,
            ipv4,
            gateway4,
            lease4_remaining_secs,
            ipv6_addrs: self
                .ipv6_lease
                .as_ref()
                .map(|v| {
                    v.addresses
                        .iter()
                        .map(|(a, p, _, _)| format!("{a}/{p}"))
                        .collect()
                })
                .unwrap_or_default(),
            gateway6: self
                .ipv6_lease
                .as_ref()
                .and_then(|v| v.gateway)
                .map(|g| g.to_string()),
            dns_servers,
            search_domains,
            captive_portal_url: self
                .ipv4_lease
                .as_ref()
                .and_then(|(l, _)| l.captive_portal_url.clone())
                .or_else(|| {
                    self.ipv6_lease
                        .as_ref()
                        .and_then(|v| v.captive_portal_url.clone())
                }),
        }
    }

    pub fn effective_dns(&self) -> (Vec<IpAddr>, Vec<String>) {
        let mut servers = Vec::new();
        let mut domains = Vec::new();
        if let Some(prof) = self.cfg.static_profiles.get(&self.active_profile) {
            servers.extend(prof.dns.iter().copied());
        } else if let Some((lease, _)) = &self.ipv4_lease {
            servers.extend(lease.dns_servers.iter().map(|&ip| IpAddr::V4(ip)));
            if let Some(d) = &lease.domain {
                domains.push(d.clone());
            }
        }
        if let Some(v6) = &self.ipv6_lease {
            servers.extend(v6.dns_servers.iter().map(|&ip| IpAddr::V6(ip)));
            for d in &v6.search_domains {
                if !domains.contains(d) {
                    domains.push(d.clone());
                }
            }
        }
        (servers, domains)
    }
}

/// Query initial link metadata (`ifindex`, MAC, `IFF_LOWER_UP`) and bring managed interfaces UP.
pub async fn discover_managed_links(
    handle: &Handle,
    cfg: &NetConfig,
) -> Result<BTreeMap<String, LinkInfo>> {
    let mut out = BTreeMap::new();
    let mut links = handle.link().get().execute();
    while let Some(msg) = links.try_next().await? {
        let mut name = None;
        let mut mac = [0u8; 6];
        for attr in &msg.attributes {
            match attr {
                LinkAttribute::IfName(n) => name = Some(n.clone()),
                LinkAttribute::Address(bytes) if bytes.len() == 6 => {
                    mac.copy_from_slice(bytes);
                }
                _ => {}
            }
        }
        let Some(name) = name else {
            continue;
        };
        if cfg.iface(&name).is_none() {
            continue;
        }
        let ifindex = msg.header.index;
        let is_up = msg.header.flags.contains(LinkFlags::Up);
        let carrier_up = msg.header.flags.contains(LinkFlags::LowerUp);
        if !is_up {
            // Ensure managed interface is administratively UP so carrier events fire!
            let _ = handle
                .link()
                .set(LinkUnspec::new_with_index(ifindex).up().build())
                .execute()
                .await;
        }
        out.insert(
            name.clone(),
            LinkInfo {
                name,
                ifindex,
                mac,
                carrier_up,
            },
        );
    }
    Ok(out)
}

/// Disable in-kernel IPv6 RA processing (`accept_ra = 0`) on managed interfaces BEFORE Landlock,
/// so all untrusted RA parsing runs inside our zero-cap Rust worker instead of Ring 0!
pub fn disable_kernel_accept_ra(cfg: &NetConfig) {
    for iface in &cfg.interfaces {
        let path = format!("/proc/sys/net/ipv6/conf/{}/accept_ra", iface.name);
        if let Err(e) = std::fs::write(&path, "0\n") {
            debug!(path, err = %e, "Could not set accept_ra=0 (non-fatal if read-only /proc/sys)");
        }
    }
}

/// Apply a validated DHCPv4 lease via `rtnetlink` (re-validating all security invariants!).
pub async fn apply_lease_v4(
    handle: &Handle,
    state: &mut ManagedIfaceState,
    lease: ValidatedLeaseV4,
    dnsd_sock: &Path,
) -> Result<()> {
    if lease.iface != state.cfg.name {
        bail!("Lease interface mismatch: {} != {}", lease.iface, state.cfg.name);
    }
    validate_lease_v4(&lease)?;

    // Flush stale dynamic IPv4 addresses on this interface that don't match the new lease
    flush_iface_ipv4(handle, state.ifindex, Some(lease.address)).await;

    let mut add_req = handle
        .address()
        .add(state.ifindex, IpAddr::V4(lease.address), lease.prefix_len)
        .replace();
    // Set kernel IFA_CACHEINFO so the OS automatically expires the lease if nexum-netd stops
    let mut cache = CacheInfo::default();
    cache.ifa_preferred = lease.lease_secs;
    cache.ifa_valid = lease.lease_secs;
    add_req
        .message_mut()
        .attributes
        .push(AddressAttribute::CacheInfo(cache));
    add_req.execute().await.with_context(|| {
        format!(
            "Failed adding {}/{} to {}",
            lease.address, lease.prefix_len, state.cfg.name
        )
    })?;

    flush_iface_default_routes_v4(handle, state.ifindex).await;
    if let Some(gw) = lease.gateway {
        let route = RouteMessageBuilder::<Ipv4Addr>::new()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .gateway(gw)
            .output_interface(state.ifindex)
            .priority(state.cfg.metric)
            .protocol(RouteProtocol::Dhcp)
            .pref_source(lease.address)
            .build();
        handle
            .route()
            .add(route)
            .replace()
            .execute()
            .await
            .with_context(|| format!("Failed adding IPv4 default route via {gw}"))?;
    }

    let expires_at = Instant::now() + Duration::from_secs(lease.lease_secs as u64);
    info!(
        iface = %state.cfg.name,
        ip = %lease.address,
        plen = lease.prefix_len,
        gw = ?lease.gateway,
        metric = state.cfg.metric,
        lease_secs = lease.lease_secs,
        "Applied DHCPv4 lease via rtnetlink"
    );
    state.static_ipv4 = None;
    state.ipv4_lease = Some((lease, expires_at));
    push_dns_update(state, dnsd_sock).await;
    Ok(())
}

/// Apply a named static profile (e.g. `switch-static` -> `10.0.0.1/24`) via `rtnetlink`.
pub async fn apply_static_profile(
    handle: &Handle,
    state: &mut ManagedIfaceState,
    profile_name: &str,
    dnsd_sock: &Path,
) -> Result<()> {
    let prof = state
        .cfg
        .static_profiles
        .get(profile_name)
        .cloned()
        .ok_or_else(|| {
            anyhow::anyhow!(
                "Unknown static profile '{profile_name}' for {}",
                state.cfg.name
            )
        })?;

    flush_iface_ipv4(handle, state.ifindex, None).await;
    flush_iface_default_routes_v4(handle, state.ifindex).await;
    state.ipv4_lease = None;
    // A static profile without SLAAC must not keep untrusted RA/DHCPv6 state (addresses, routes, DNS).
    if !prof.ipv6_slaac {
        flush_iface_global_ipv6(handle, state.ifindex).await;
        flush_iface_default_routes_v6(handle, state.ifindex).await;
        state.ipv6_lease = None;
        state.ipv6_gw_expires = None;
        state.installed_v6.clear();
    }

    if let Some(cidr) = &prof.ipv4 {
        let (ip, plen) = parse_ipv4_cidr(cidr)?;
        handle
            .address()
            .add(state.ifindex, IpAddr::V4(ip), plen)
            .replace()
            .execute()
            .await?;
        if let Some(gw) = prof.gateway4 {
            let route = RouteMessageBuilder::<Ipv4Addr>::new()
                .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                .gateway(gw)
                .output_interface(state.ifindex)
                .priority(state.cfg.metric)
                .protocol(RouteProtocol::Static)
                .pref_source(ip)
                .build();
            handle.route().add(route).replace().execute().await?;
        }
        state.static_ipv4 = Some((ip, plen, prof.gateway4));
    } else {
        state.static_ipv4 = None;
    }

    state.active_profile = profile_name.to_string();
    info!(
        iface = %state.cfg.name,
        profile = profile_name,
        static_ipv4 = ?state.static_ipv4,
        "Applied static profile via rtnetlink"
    );
    push_dns_update(state, dnsd_sock).await;
    Ok(())
}

/// Apply a validated IPv6 SLAAC/DHCPv6 lease via `rtnetlink`.
pub async fn apply_lease_v6(
    handle: &Handle,
    state: &mut ManagedIfaceState,
    mut lease: ValidatedLeaseV6,
    dnsd_sock: &Path,
) -> Result<()> {
    if lease.iface != state.cfg.name {
        bail!("IPv6 lease interface mismatch");
    }
    validate_lease_v6(&lease)?;

    // Prune expired tracked addresses first; once full with live addresses, reject new ones
    // rather than evicting legitimate addresses during a rogue RA prefix flood.
    // Record new entries into `installed_v6` ONLY after rtnetlink confirms installation so a
    // failed netlink add never permanently consumes a slot.
    let now = Instant::now();
    state.installed_v6.retain(|&(_, exp)| exp > now);
    let mut admitted_addrs = Vec::with_capacity(lease.addresses.len());
    for &(addr, plen, pref, valid) in &lease.addresses {
        let exp = now + Duration::from_secs(valid.min(86_400) as u64);
        let already_present = state.installed_v6.iter().any(|(a, _)| *a == addr);
        if !already_present && state.installed_v6.len() >= MAX_INSTALLED_V6_ADDRS {
            warn!(
                iface = %state.cfg.name,
                addr = %addr,
                "IPv6 address cap ({MAX_INSTALLED_V6_ADDRS}) reached with live entries; refusing new address"
            );
            continue;
        }
        let mut add_req = handle
            .address()
            .add(state.ifindex, IpAddr::V6(addr), plen)
            .replace();
        let mut cache = CacheInfo::default();
        cache.ifa_preferred = pref;
        cache.ifa_valid = valid;
        add_req
            .message_mut()
            .attributes
            .push(AddressAttribute::CacheInfo(cache));
        if let Err(e) = add_req.execute().await {
            warn!(iface = %state.cfg.name, addr = %addr, err = %e, "Failed installing IPv6 address via rtnetlink");
            continue;
        }
        if let Some(entry) = state.installed_v6.iter_mut().find(|(a, _)| *a == addr) {
            entry.1 = exp;
        } else {
            state.installed_v6.push((addr, exp));
        }
        admitted_addrs.push((addr, plen, pref, valid));
    }
    lease.addresses = admitted_addrs;

    let prev_lease = state.ipv6_lease.clone();
    let prev_gw = prev_lease.as_ref().and_then(|v| v.gateway);
    let mut effective_gw = prev_gw;
    let mut effective_router_lifetime = prev_lease.as_ref().map(|v| v.router_lifetime_secs).unwrap_or(0);
    match lease.gateway {
        Some(gw) => {
            if prev_gw != Some(gw) {
                flush_iface_default_routes_v6(handle, state.ifindex).await;
            }
            let route = RouteMessageBuilder::<Ipv6Addr>::new()
                .destination_prefix(Ipv6Addr::UNSPECIFIED, 0)
                .gateway(gw)
                .output_interface(state.ifindex)
                .priority(state.cfg.metric)
                .protocol(RouteProtocol::Ra)
                .build();
            let _ = handle.route().add(route).replace().execute().await;
            let ttl = (lease.router_lifetime_secs as u64).clamp(60, 9000);
            state.ipv6_gw_expires = Some(now + Duration::from_secs(ttl));
            effective_gw = Some(gw);
            effective_router_lifetime = lease.router_lifetime_secs;
        }
        None => {
            // RFC 4861 §6.3.4: ONLY withdraw the default route when the RA with
            // router_lifetime == 0 came from the CURRENTLY ACTIVE default router!
            if prev_gw.is_some() && prev_gw == lease.router_src {
                flush_iface_default_routes_v6(handle, state.ifindex).await;
                state.ipv6_gw_expires = None;
                effective_gw = None;
                effective_router_lifetime = 0;
            }
        }
    }
    // The worker's lease DNS/search-domain/portal fields are authoritative: it tracks per-entry
    // RDNSS/DNSSL lifetimes and expiries and always sends the composed state, so nothing is
    // inherited from the previous lease here (an empty list or `None` portal means "none").
    // A secondary non-default router RA (e.g. Thread/Matter border router or rogue on-link node
    // with router_lifetime==0) contributes NO DNS/portal: keep the primary's values verbatim.
    if let Some(prev) = prev_lease {
        let is_secondary_non_default =
            lease.gateway.is_none() && prev_gw.is_some() && prev_gw != lease.router_src;
        lease.gateway = effective_gw;
        lease.router_lifetime_secs = effective_router_lifetime;
        if is_secondary_non_default {
            lease.router_src = prev.router_src;
            lease.dns_servers = prev.dns_servers;
            lease.search_domains = prev.search_domains;
            lease.captive_portal_url = prev.captive_portal_url;
        }
        for prev_addr in prev.addresses {
            if state.installed_v6.iter().any(|(a, _)| *a == prev_addr.0)
                && !lease.addresses.iter().any(|(a, _, _, _)| *a == prev_addr.0)
            {
                lease.addresses.push(prev_addr);
            }
        }
    }
    info!(
        iface = %state.cfg.name,
        addrs = lease.addresses.len(),
        gw = ?lease.gateway,
        dns = lease.dns_servers.len(),
        "Applied IPv6 SLAAC/DHCPv6 lease via rtnetlink"
    );
    state.ipv6_lease = Some(lease);
    push_dns_update(state, dnsd_sock).await;
    Ok(())
}

/// Apply a worker `DnsV6` update (an RA RDNSS/DNSSL/portal entry expired or was withdrawn, or a
/// DHCPv6 Info-Reply changed the DNS set) to the existing IPv6 lease: replaces ONLY its DNS
/// servers, search domains and captive portal URL, never addresses or routes (re-applying a full
/// lease would re-install addresses and renew their lifetimes). Ignored without an IPv6 lease.
pub async fn apply_dns_v6(
    state: &mut ManagedIfaceState,
    dns_servers: Vec<Ipv6Addr>,
    search_domains: Vec<String>,
    captive_portal_url: Option<String>,
    dnsd_sock: &Path,
) -> Result<()> {
    validate_v6_dns_fields(&dns_servers, &search_domains, captive_portal_url.as_deref())?;
    let Some(lease) = state.ipv6_lease.as_mut() else {
        debug!(iface = %state.cfg.name, "Ignored IPv6 DNS update without an active IPv6 lease");
        return Ok(());
    };
    if lease.dns_servers == dns_servers
        && lease.search_domains == search_domains
        && lease.captive_portal_url == captive_portal_url
    {
        return Ok(());
    }
    lease.dns_servers = dns_servers;
    lease.search_domains = search_domains;
    lease.captive_portal_url = captive_portal_url;
    info!(
        iface = %state.cfg.name,
        dns = lease.dns_servers.len(),
        domains = lease.search_domains.len(),
        portal = lease.captive_portal_url.is_some(),
        "Updated IPv6 DNS/captive-portal state"
    );
    push_dns_update(state, dnsd_sock).await;
    Ok(())
}

/// Flush addresses & routes on carrier drop or lease expiry (never touches link-local `fe80::`!).
/// Drop only the DHCPv4 lease (addresses, v4 default route) after a NAK or expiry. IPv6/RA state
/// is independent and must not be torn down by an IPv4 event (a spoofed DHCPNAK would otherwise
/// flush IPv6 and DNS too); DNS is re-pushed from whatever remains (e.g. RA RDNSS).
pub async fn flush_interface_v4_lease(
    handle: &Handle,
    state: &mut ManagedIfaceState,
    dnsd_sock: &Path,
) {
    flush_iface_ipv4(handle, state.ifindex, None).await;
    flush_iface_default_routes_v4(handle, state.ifindex).await;
    state.ipv4_lease = None;
    push_dns_update(state, dnsd_sock).await;
}

pub async fn flush_interface_leases(
    handle: &Handle,
    state: &mut ManagedIfaceState,
    dnsd_sock: &Path,
) {
    flush_iface_ipv4(handle, state.ifindex, None).await;
    flush_iface_default_routes_v4(handle, state.ifindex).await;
    flush_iface_global_ipv6(handle, state.ifindex).await;
    flush_iface_default_routes_v6(handle, state.ifindex).await;
    state.ipv4_lease = None;
    state.ipv6_lease = None;
    state.ipv6_gw_expires = None;
    state.installed_v6.clear();
    let _ = send_dnsd_cmd(
        dnsd_sock,
        &DnsControlRequest::ClearDynamicDns {
            iface: state.cfg.name.clone(),
        },
    )
    .await;
}

async fn flush_iface_ipv4(handle: &Handle, ifindex: u32, keep: Option<Ipv4Addr>) {
    let Ok(mut stream) = Ok::<_, anyhow::Error>(
        handle
            .address()
            .get()
            .set_link_index_filter(ifindex)
            .execute(),
    ) else {
        return;
    };
    while let Ok(Some(msg)) = stream.try_next().await {
        for attr in &msg.attributes {
            if let AddressAttribute::Address(IpAddr::V4(ip)) = attr
                && Some(*ip) != keep
            {
                let _ = handle.address().del(msg.clone()).execute().await;
                break;
            }
        }
    }
}

async fn flush_iface_global_ipv6(handle: &Handle, ifindex: u32) {
    let mut stream = handle
        .address()
        .get()
        .set_link_index_filter(ifindex)
        .execute();
    while let Ok(Some(msg)) = stream.try_next().await {
        for attr in &msg.attributes {
            if let AddressAttribute::Address(IpAddr::V6(ip)) = attr
                && !crate::ipv6::is_ipv6_link_local(*ip)
            {
                let _ = handle.address().del(msg.clone()).execute().await;
                break;
            }
        }
    }
}

const RT_TABLE_MAIN: u8 = 254;

fn is_main_table_managed_default_route(
    table: u8,
    protocol: RouteProtocol,
    attrs: &[RouteAttribute],
) -> bool {
    if table != RT_TABLE_MAIN {
        return false;
    }
    if attrs
        .iter()
        .any(|a| matches!(a, RouteAttribute::Table(t) if *t != u32::from(RT_TABLE_MAIN)))
    {
        return false;
    }
    matches!(
        protocol,
        RouteProtocol::Dhcp | RouteProtocol::Static | RouteProtocol::Ra
    )
}

async fn flush_iface_default_routes_v4(handle: &Handle, ifindex: u32) {
    let route = RouteMessageBuilder::<Ipv4Addr>::new().build();
    let mut stream = handle.route().get(route).execute();
    while let Ok(Some(msg)) = stream.try_next().await {
        if msg.header.destination_prefix_length != 0 {
            continue;
        }
        if !is_main_table_managed_default_route(
            msg.header.table,
            msg.header.protocol,
            &msg.attributes,
        ) {
            continue;
        }
        let matches_oif = msg
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Oif(idx) if *idx == ifindex));
        let has_gw = msg
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Gateway(RouteAddress::Inet(_))));
        if matches_oif && has_gw {
            let _ = handle.route().del(msg).execute().await;
        }
    }
}

pub async fn flush_iface_default_routes_v6(handle: &Handle, ifindex: u32) {
    let route = RouteMessageBuilder::<Ipv6Addr>::new().build();
    let mut stream = handle.route().get(route).execute();
    while let Ok(Some(msg)) = stream.try_next().await {
        if msg.header.destination_prefix_length != 0 {
            continue;
        }
        if !is_main_table_managed_default_route(
            msg.header.table,
            msg.header.protocol,
            &msg.attributes,
        ) {
            continue;
        }
        let matches_oif = msg
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Oif(idx) if *idx == ifindex));
        let has_gw = msg
            .attributes
            .iter()
            .any(|a| matches!(a, RouteAttribute::Gateway(RouteAddress::Inet6(_))));
        if matches_oif && has_gw {
            let _ = handle.route().del(msg).execute().await;
        }
    }
}

async fn push_dns_update(state: &ManagedIfaceState, dnsd_sock: &Path) {
    let (servers, search_domains) = state.effective_dns();
    let req = if servers.is_empty() && search_domains.is_empty() {
        DnsControlRequest::ClearDynamicDns {
            iface: state.cfg.name.clone(),
        }
    } else {
        DnsControlRequest::SetDynamicDns {
            iface: state.cfg.name.clone(),
            metric: state.cfg.metric,
            servers,
            search_domains,
        }
    };
    if let Err(e) = send_dnsd_cmd(dnsd_sock, &req).await {
        warn!(iface = %state.cfg.name, err = %e, "Failed pushing dynamic DNS update to nexum-dnsd");
    }
}

async fn send_dnsd_cmd(dnsd_sock: &Path, req: &DnsControlRequest) -> Result<()> {
    let mut stream =
        tokio::time::timeout(Duration::from_secs(1), UnixStream::connect(dnsd_sock)).await??;
    let mut wire = serde_json::to_string(req)?;
    wire.push('\n');
    tokio::time::timeout(Duration::from_secs(2), stream.write_all(wire.as_bytes())).await??;
    Ok(())
}
