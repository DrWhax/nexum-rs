use anyhow::{Context, Result, bail};
use clap::Parser;
use nexum_dnsd::sandbox::{
    LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp, drop_to_net_admin_only,
    harden_process_dumpable,
};
use nexum_netd::config::{DEFAULT_NET_CONFIG_PATH, NetConfig};
use nexum_netd::dhcp4::open_dhcpv4_packet_socket;
use nexum_netd::ipc::{
    IfaceLeaseStatus, NetControlRequest, NetControlResponse, NetDaemonStatus, SupToWorker,
    WorkerIfaceInit, WorkerToSup, send_msg_with_fds,
};
use nexum_netd::ipv6::{open_dhcpv6_udp_socket, open_icmpv6_ra_socket};
use nexum_netd::netlink::{
    ManagedIfaceState, apply_dns_v6, apply_lease_v4, apply_lease_v6, apply_static_profile,
    disable_kernel_accept_ra, discover_managed_links, flush_iface_default_routes_v6,
    flush_interface_leases, flush_interface_v4_lease,
};
use futures::stream::StreamExt;
use rtnetlink::constants::RTMGRP_LINK;
use rtnetlink::packet_core::NetlinkPayload;
use rtnetlink::packet_route::RouteNetlinkMessage;
use rtnetlink::packet_route::link::{LinkAttribute, LinkFlags};
use rtnetlink::sys::AsyncSocket;
use std::collections::BTreeMap;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Semaphore};
use tokio::time::timeout;
use tracing::{debug, info, warn};

const MAX_CONTROL_CLIENTS: usize = 8;

#[derive(Parser, Debug)]
#[command(
    name = "nexum-netd",
    about = "Privilege-separated pure-Rust L3 network manager (DHCPv4, DHCPv6, IPv6 SLAAC/RA, rtnetlink, static profiles, Landlock/Seccomp)"
)]
struct Args {
    /// Path to TOML configuration file
    #[arg(long, default_value = DEFAULT_NET_CONFIG_PATH)]
    config: PathBuf,

    /// Internal flag: run as the zero-cap, Landlock-empty, Seccomp-strict packet-parsing worker
    #[arg(long, hide = true)]
    worker: bool,

    /// Skip Landlock/Seccomp (only for debugging; never use in production)
    #[arg(long)]
    no_sandbox: bool,

    /// Verbose logging
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn create_socketpair(sock_type: libc::c_int) -> Result<(RawFd, RawFd)> {
    let mut sv = [0 as libc::c_int; 2];
    if unsafe { libc::socketpair(libc::AF_UNIX, sock_type | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) }
        != 0
    {
        bail!(
            "socketpair() failed: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok((sv[0], sv[1]))
}

fn bind_control_socket(
    sock_path: &Path,
    allow_non_root: bool,
) -> Result<std::os::unix::net::UnixListener> {
    if let Some(parent) = sock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = std::fs::create_dir_all(parent);
    }
    if sock_path.exists() {
        let _ = std::fs::remove_file(sock_path);
    }
    let listener = std::os::unix::net::UnixListener::bind(sock_path)
        .with_context(|| format!("Failed binding control socket {}", sock_path.display()))?;
    listener.set_nonblocking(true)?;
    let mode = if allow_non_root { 0o666 } else { 0o600 };
    std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

fn main() -> Result<()> {
    harden_process_dumpable();
    let args = Args::parse();

    let default_level = match args.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(default_level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    if args.worker {
        return nexum_netd::worker::run_worker(args.no_sandbox);
    }

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Failed creating supervisor Tokio runtime")?;
    rt.block_on(run_supervisor(args))
}

async fn run_supervisor(args: Args) -> Result<()> {

    let cfg = if args.config.exists() {
        NetConfig::load(&args.config)?
    } else {
        warn!(
            path = %args.config.display(),
            "Config file not found; using built-in enp0s31f6 + wlan-rs0 defaults"
        );
        NetConfig::default()
    };

    // 1. Disable in-kernel IPv6 RA processing on managed interfaces BEFORE Landlock
    disable_kernel_accept_ra(&cfg);

    // 2. Open rtnetlink connection (subscribed to RTMGRP_LINK) & discover managed interfaces
    let (mut nl_conn, nl_handle, mut nl_msgs) = rtnetlink::new_connection()?;
    let mgroup_flags = RTMGRP_LINK;
    nl_conn
        .socket_mut()
        .socket_mut()
        .bind(&rtnetlink::sys::SocketAddr::new(0, mgroup_flags))
        .context("Failed binding rtnetlink RTMGRP_LINK multicast group")?;
    tokio::spawn(nl_conn);

    let links = discover_managed_links(&nl_handle, &cfg).await?;
    if links.is_empty() {
        bail!("None of the configured managed interfaces were found on this host");
    }

    // 3. Open per-interface BPF-filtered AF_PACKET + ICMPv6 RA + DHCPv6 sockets while CAP_NET_RAW is active
    let mut init_bundles = Vec::new();
    let mut managed_states: BTreeMap<String, ManagedIfaceState> = BTreeMap::new();
    for iface_cfg in &cfg.interfaces {
        let Some(link) = links.get(&iface_cfg.name) else {
            warn!(iface = %iface_cfg.name, "Configured interface not currently present; skipping");
            continue;
        };
        let dhcp4_fd = open_dhcpv4_packet_socket(link.ifindex)?;
        let icmp6_fd = open_icmpv6_ra_socket(&link.name, link.ifindex)?;
        let dhcp6_fd = open_dhcpv6_udp_socket(&link.name)?;

        init_bundles.push((
            WorkerIfaceInit {
                name: link.name.clone(),
                ifindex: link.ifindex,
                mac: link.mac,
                dhcp4: iface_cfg.dhcp4,
                ipv6_slaac: iface_cfg.ipv6_slaac,
                dhcp6: iface_cfg.dhcp6,
                initial_carrier_up: link.carrier_up,
            },
            dhcp4_fd,
            icmp6_fd,
            dhcp6_fd,
        ));

        managed_states.insert(
            link.name.clone(),
            ManagedIfaceState {
                cfg: iface_cfg.clone(),
                ifindex: link.ifindex,
                mac: link.mac,
                carrier_up: link.carrier_up,
                active_profile: "dhcp".into(),
                ipv4_lease: None,
                static_ipv4: None,
                ipv6_lease: None,
                ipv6_gw_expires: None,
                installed_v6: Vec::new(),
            },
        );
    }

    // 4. Spawn unprivileged worker subprocess BEFORE dropping CAP_NET_RAW or applying supervisor Seccomp!
    let (hs_sup, hs_wrk) = create_socketpair(libc::SOCK_SEQPACKET)?;
    let (ev_sup, ev_wrk) = create_socketpair(libc::SOCK_STREAM)?;

    let exe = std::env::current_exe().context("Cannot determine nexum-netd executable path")?;
    let mut child_cmd = std::process::Command::new(exe);
    child_cmd.arg("--worker");
    if args.no_sandbox {
        child_cmd.arg("--no-sandbox");
    }
    for _ in 0..args.verbose {
        child_cmd.arg("-v");
    }
    // Map handshake socketpair -> FD 3 and event socketpair -> FD 4 in child (clearing CLOEXEC!)
    unsafe {
        child_cmd.pre_exec(move || {
            if libc::dup2(hs_wrk, 3) < 0 || libc::dup2(ev_wrk, 4) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::fcntl(3, libc::F_SETFD, 0);
            libc::fcntl(4, libc::F_SETFD, 0);
            if hs_wrk > 4 {
                libc::close(hs_wrk);
            }
            if ev_wrk > 4 {
                libc::close(ev_wrk);
            }
            Ok(())
        });
    }
    let mut worker_child = child_cmd
        .spawn()
        .context("Failed spawning zero-cap nexum-netd --worker")?;
    let worker_pid = worker_child.id();
    unsafe {
        libc::close(hs_wrk);
        libc::close(ev_wrk);
    }

    // Transfer pre-opened packet/ICMPv6/DHCPv6 sockets to worker over SCM_RIGHTS, then drop our copies!
    let count_json = serde_json::to_vec(&init_bundles.len())?;
    send_msg_with_fds(hs_sup, &count_json, &[])?;
    for (meta, f0, f1, f2) in init_bundles {
        let meta_json = serde_json::to_vec(&meta)?;
        send_msg_with_fds(hs_sup, &meta_json, &[f0.as_raw_fd(), f1.as_raw_fd(), f2.as_raw_fd()])?;
        // f0, f1, f2 drop & close here — supervisor no longer holds raw packet FDs!
    }
    unsafe { libc::close(hs_sup) };

    // 5. Bind SO_PEERCRED control socket BEFORE confining supervisor with Landlock + Seccomp!
    let std_ctrl = bind_control_socket(&cfg.control_socket, cfg.control_uid.is_some())?;
    let ctrl_listener = UnixListener::from_std(std_ctrl)?;

    // 6. Drop CAP_NET_RAW permanently (keep ONLY CAP_NET_ADMIN), apply Landlock + Seccomp!
    let mut sup_landlock_abi = 0u32;
    let mut sup_seccomp = false;
    if !args.no_sandbox {
        drop_to_net_admin_only()?;
        let ctrl_dir = cfg
            .control_socket
            .parent()
            .unwrap_or_else(|| Path::new("/run/nexum-netd"));
        let dnsd_dir = cfg
            .dnsd_socket
            .parent()
            .unwrap_or_else(|| Path::new("/run/nexum-dnsd"));
        sup_landlock_abi = apply_landlock(&[
            (ctrl_dir, LandlockAccess::ReadWrite),
            (dnsd_dir, LandlockAccess::ReadWrite),
        ])?;
        apply_seccomp(SeccompProfile::NetSupervisor)?;
        sup_seccomp = true;
    }

    info!(
        worker_pid,
        managed_ifaces = managed_states.len(),
        landlock_abi = sup_landlock_abi,
        seccomp = sup_seccomp,
        "nexum-netd supervisor ready (CAP_NET_ADMIN only; worker CapEff=0)"
    );

    // 7. Wire up async event stream to worker + SO_PEERCRED control plane
    let std_ev_sup = unsafe { std::os::unix::net::UnixStream::from_raw_fd(ev_sup) };
    std_ev_sup.set_nonblocking(true)?;
    let worker_stream = UnixStream::from_std(std_ev_sup)?;
    let (wrk_read, wrk_write) = worker_stream.into_split();
    let mut wrk_reader = BufReader::new(wrk_read);
    let mut wrk_buf: Vec<u8> = Vec::new();
    let wrk_tx = Arc::new(Mutex::new(wrk_write));

    let states = Arc::new(Mutex::new(managed_states));
    let worker_zero_cap = Arc::new(AtomicBool::new(false));
    let landlock_abi_atom = Arc::new(AtomicU32::new(sup_landlock_abi));
    let seccomp_atom = Arc::new(AtomicBool::new(sup_seccomp));

    // Spawn SO_PEERCRED control socket loop for nexum-tray
    {
        let states = Arc::clone(&states);
        let wrk_tx = Arc::clone(&wrk_tx);
        let nl_handle = nl_handle.clone();
        let dnsd_sock = cfg.dnsd_socket.clone();
        let allowed_uid = cfg.control_uid;
        let worker_zero_cap = Arc::clone(&worker_zero_cap);
        let landlock_abi_atom = Arc::clone(&landlock_abi_atom);
        let seccomp_atom = Arc::clone(&seccomp_atom);
        let slots = Arc::new(Semaphore::new(MAX_CONTROL_CLIENTS));

        tokio::spawn(async move {
            loop {
                let (mut stream, _) = match ctrl_listener.accept().await {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(err = %e, "nexum-netd control socket accept failed; retrying");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                        continue;
                    }
                };
                let peer_uid = match stream.peer_cred() {
                    Ok(c) => c.uid(),
                    Err(_) => continue,
                };
                if peer_uid != 0 && Some(peer_uid) != allowed_uid {
                    warn!(peer_uid, "SECURITY: Rejected unauthorized nexum-netd control peer");
                    continue;
                }
                let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
                    continue;
                };
                let states = Arc::clone(&states);
                let wrk_tx = Arc::clone(&wrk_tx);
                let nl_handle = nl_handle.clone();
                let dnsd_sock = dnsd_sock.clone();
                let worker_zero_cap = Arc::clone(&worker_zero_cap);
                let landlock_abi_atom = Arc::clone(&landlock_abi_atom);
                let seccomp_atom = Arc::clone(&seccomp_atom);

                tokio::spawn(async move {
                    let _permit = permit;
                    let mut reader = BufReader::new(&mut stream);
                    let mut line = String::new();
                    let ok_read = timeout(Duration::from_secs(2), async {
                        let mut buf = Vec::with_capacity(256);
                        loop {
                            let avail = reader.fill_buf().await?;
                            if avail.is_empty() {
                                break;
                            }
                            if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
                                buf.extend_from_slice(&avail[..pos]);
                                reader.consume(pos + 1);
                                break;
                            }
                            if buf.len() + avail.len() > 4096 {
                                return Err(std::io::Error::new(
                                    std::io::ErrorKind::InvalidData,
                                    "Request too large",
                                ));
                            }
                            buf.extend_from_slice(avail);
                            let len = avail.len();
                            reader.consume(len);
                        }
                        line = String::from_utf8(buf).map_err(|_| {
                            std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid UTF-8")
                        })?;
                        Ok::<(), std::io::Error>(())
                    })
                    .await;

                    let resp = match ok_read {
                        Ok(Ok(())) => match serde_json::from_str::<NetControlRequest>(line.trim()) {
                            Ok(NetControlRequest::Status) => NetControlResponse::Status(
                                build_status(
                                    &states,
                                    worker_pid,
                                    worker_zero_cap.load(Ordering::Relaxed),
                                    landlock_abi_atom.load(Ordering::Relaxed),
                                    seccomp_atom.load(Ordering::Relaxed),
                                )
                                .await,
                            ),
                            Ok(NetControlRequest::Renew { iface }) => {
                                let exists = states.lock().await.contains_key(&iface);
                                if !exists {
                                    NetControlResponse::Error {
                                        message: format!("Unknown managed interface '{iface}'"),
                                    }
                                } else {
                                    let _ = send_sup_cmd(&wrk_tx, &SupToWorker::Renew { iface }).await;
                                    NetControlResponse::Status(
                                        build_status(
                                            &states,
                                            worker_pid,
                                            worker_zero_cap.load(Ordering::Relaxed),
                                            landlock_abi_atom.load(Ordering::Relaxed),
                                            seccomp_atom.load(Ordering::Relaxed),
                                        )
                                        .await,
                                    )
                                }
                            }
                            Ok(NetControlRequest::SetProfile { iface, profile }) => {
                                let res = {
                                    let mut map = states.lock().await;
                                    if let Some(st) = map.get_mut(&iface) {
                                        if profile == "dhcp" {
                                            st.active_profile = "dhcp".into();
                                            st.static_ipv4 = None;
                                            flush_interface_leases(&nl_handle, st, &dnsd_sock).await;
                                            let _ = send_sup_cmd(
                                                &wrk_tx,
                                                &SupToWorker::SetDhcpEnabled {
                                                    iface: iface.clone(),
                                                    dhcp4: st.cfg.dhcp4,
                                                    ipv6_slaac: st.cfg.ipv6_slaac,
                                                    dhcp6: st.cfg.dhcp6,
                                                },
                                            )
                                            .await;
                                            Ok(())
                                        } else if let Some(prof) =
                                            st.cfg.static_profiles.get(&profile).cloned()
                                        {
                                            let _ = send_sup_cmd(
                                                &wrk_tx,
                                                &SupToWorker::SetDhcpEnabled {
                                                    iface: iface.clone(),
                                                    dhcp4: false,
                                                    ipv6_slaac: prof.ipv6_slaac,
                                                    dhcp6: false,
                                                },
                                            )
                                            .await;
                                            apply_static_profile(&nl_handle, st, &profile, &dnsd_sock)
                                                .await
                                        } else {
                                            Err(anyhow::anyhow!(
                                                "Profile '{profile}' not configured on '{iface}'"
                                            ))
                                        }
                                    } else {
                                        Err(anyhow::anyhow!(
                                            "Unknown managed interface '{iface}'"
                                        ))
                                    }
                                };
                                match res {
                                    Ok(()) => NetControlResponse::Status(
                                        build_status(
                                            &states,
                                            worker_pid,
                                            worker_zero_cap.load(Ordering::Relaxed),
                                            landlock_abi_atom.load(Ordering::Relaxed),
                                            seccomp_atom.load(Ordering::Relaxed),
                                        )
                                        .await,
                                    ),
                                    Err(e) => NetControlResponse::Error {
                                        message: e.to_string(),
                                    },
                                }
                            }
                            Err(e) => NetControlResponse::Error {
                                message: format!("Invalid JSON: {e}"),
                            },
                        },
                        _ => NetControlResponse::Error {
                            message: "Control request read failed/timed out".into(),
                        },
                    };
                    if let Ok(mut out) = serde_json::to_string(&resp) {
                        out.push('\n');
                        let _ = timeout(Duration::from_secs(2), stream.write_all(out.as_bytes())).await;
                    }
                });
            }
        });
    }

    // 8. Main supervisor loop: bridge rtnetlink carrier changes <-> worker lease events
    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut v6_expiry_tick = tokio::time::interval(Duration::from_secs(5));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received SIGINT; shutting down nexum-netd");
                break;
            }
            _ = sigterm.recv() => {
                info!("Received SIGTERM; shutting down nexum-netd");
                break;
            }
            _ = v6_expiry_tick.tick() => {
                let now = std::time::Instant::now();
                let mut map = states.lock().await;
                for st in map.values_mut() {
                    if let Some(exp) = st.ipv6_gw_expires
                        && now >= exp
                    {
                        warn!(iface = %st.cfg.name, "IPv6 default router lifetime expired; flushing v6 default route");
                        flush_iface_default_routes_v6(&nl_handle, st.ifindex).await;
                        st.ipv6_gw_expires = None;
                        if let Some(v6) = st.ipv6_lease.as_mut() {
                            v6.gateway = None;
                            v6.router_lifetime_secs = 0;
                        }
                    }
                }
            }
            nl_item = nl_msgs.next() => {
                let Some((msg, _)) = nl_item else {
                    break;
                };
                if let NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(link)) = msg.payload {
                    let name = link.attributes.iter().find_map(|a| {
                        if let LinkAttribute::IfName(n) = a { Some(n.clone()) } else { None }
                    });
                    if let Some(name) = name {
                        let new_up = link.header.flags.contains(LinkFlags::LowerUp);
                        let mut map = states.lock().await;
                        if let Some(st) = map.get_mut(&name)
                            && st.carrier_up != new_up
                        {
                            st.carrier_up = new_up;
                            info!(iface = %name, carrier_up = new_up, "Link carrier state changed");
                            if new_up {
                                if st.active_profile == "dhcp" {
                                    let _ = send_sup_cmd(
                                        &wrk_tx,
                                        &SupToWorker::CarrierUp { iface: name },
                                    )
                                    .await;
                                } else {
                                    let prof = st.active_profile.clone();
                                    let _ = apply_static_profile(&nl_handle, st, &prof, &cfg.dnsd_socket).await;
                                    if st.ipv6_permitted() {
                                        let _ = send_sup_cmd(
                                            &wrk_tx,
                                            &SupToWorker::CarrierUp { iface: name },
                                        )
                                        .await;
                                    }
                                }
                            } else {
                                let _ = send_sup_cmd(
                                    &wrk_tx,
                                    &SupToWorker::CarrierDown { iface: name },
                                )
                                .await;
                                flush_interface_leases(&nl_handle, st, &cfg.dnsd_socket).await;
                            }
                        }
                    }
                }
            }
            line_res = read_worker_line(&mut wrk_reader, &mut wrk_buf) => {
                let line = match line_res {
                    Ok(Some(line)) => line,
                    Ok(None) => bail!("nexum-netd --worker exited unexpectedly"),
                    Err(e) => bail!("Invalid message stream from nexum-netd --worker: {e:#}"),
                };
                let Ok(ev) = serde_json::from_str::<WorkerToSup>(line.trim()) else {
                    continue;
                };
                match ev {
                    WorkerToSup::Ready { landlock_abi, seccomp_active } => {
                        worker_zero_cap.store(true, Ordering::Relaxed);
                        info!(landlock_abi, seccomp_active, "Worker reported ready and confined");
                    }
                    WorkerToSup::LeaseV4(lease) => {
                        let mut map = states.lock().await;
                        if let Some(st) = map.get_mut(&lease.iface)
                            && st.active_profile == "dhcp"
                            && st.cfg.dhcp4
                            && st.carrier_up
                        {
                            if let Err(e) = apply_lease_v4(&nl_handle, st, lease, &cfg.dnsd_socket).await {
                                warn!(iface = %st.cfg.name, err = %e, "Rejected/failed applying DHCPv4 lease");
                            }
                        } else {
                            debug!(iface = %lease.iface, "Ignored DHCPv4 lease for unmanaged/static/down interface");
                        }
                    }
                    WorkerToSup::LeaseV4Expired { iface } => {
                        let mut map = states.lock().await;
                        if let Some(st) = map.get_mut(&iface)
                            && st.active_profile == "dhcp"
                        {
                            flush_interface_v4_lease(&nl_handle, st, &cfg.dnsd_socket).await;
                        }
                    }
                    WorkerToSup::LeaseV6(lease) => {
                        let mut map = states.lock().await;
                        if let Some(st) = map.get_mut(&lease.iface)
                            && st.carrier_up
                            && st.ipv6_permitted()
                            && let Err(e) = apply_lease_v6(&nl_handle, st, lease, &cfg.dnsd_socket).await
                        {
                            warn!(iface = %st.cfg.name, err = %e, "Rejected/failed applying IPv6 lease");
                        }
                    }
                    WorkerToSup::DnsV6 { iface, dns_servers, search_domains, captive_portal_url } => {
                        let mut map = states.lock().await;
                        if let Some(st) = map.get_mut(&iface)
                            && st.carrier_up
                            && st.ipv6_permitted()
                            && let Err(e) = apply_dns_v6(
                                st,
                                dns_servers,
                                search_domains,
                                captive_portal_url,
                                &cfg.dnsd_socket,
                            )
                            .await
                        {
                            warn!(iface = %st.cfg.name, err = %e, "Rejected/failed applying IPv6 DNS update");
                        }
                    }
                }
            }
        }
    }

    let _ = send_sup_cmd(&wrk_tx, &SupToWorker::Shutdown).await;
    let _ = worker_child.wait();
    Ok(())
}

/// Largest single message accepted from the worker (one JSON line).
const MAX_WORKER_LINE_BYTES: usize = 64 * 1024;

/// Read one newline-terminated message from the worker with a hard size limit, so a compromised
/// worker cannot grow the supervisor's memory with an endless line. Cancel-safe in `select!`:
/// partially read bytes stay in `buf` across calls.
async fn read_worker_line(
    reader: &mut BufReader<tokio::net::unix::OwnedReadHalf>,
    buf: &mut Vec<u8>,
) -> Result<Option<String>> {
    loop {
        let remaining = MAX_WORKER_LINE_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            bail!("worker message exceeds {MAX_WORKER_LINE_BYTES} bytes");
        }
        let n = (&mut *reader)
            .take(remaining as u64)
            .read_until(b'\n', buf)
            .await?;
        if n == 0 {
            if buf.is_empty() {
                return Ok(None);
            }
            bail!("worker stream ended mid-message");
        }
        if buf.last() == Some(&b'\n') {
            let line = String::from_utf8_lossy(buf).into_owned();
            buf.clear();
            return Ok(Some(line));
        }
    }
}

async fn send_sup_cmd(
    tx: &Arc<Mutex<tokio::net::unix::OwnedWriteHalf>>,
    cmd: &SupToWorker,
) -> Result<()> {
    let mut line = serde_json::to_string(cmd)?;
    line.push('\n');
    // Callers may hold the interface-state mutex: never block forever on a worker that stopped
    // reading (that would wedge the supervisor and every control client).
    timeout(Duration::from_secs(2), async {
        tx.lock().await.write_all(line.as_bytes()).await
    })
    .await
    .context("Timed out writing command to nexum-netd --worker")??;
    Ok(())
}

async fn build_status(
    states: &Arc<Mutex<BTreeMap<String, ManagedIfaceState>>>,
    worker_pid: u32,
    worker_zero_cap: bool,
    landlock_abi: u32,
    seccomp_active: bool,
) -> NetDaemonStatus {
    let map = states.lock().await;
    let mut interfaces: Vec<IfaceLeaseStatus> = map.values().map(|s| s.to_status()).collect();
    interfaces.sort_by_key(|i| i.metric);
    let default_route_iface = map
        .values()
        .filter(|s| {
            s.carrier_up
                && (s
                    .ipv4_lease
                    .as_ref()
                    .and_then(|(l, _)| l.gateway)
                    .is_some()
                    || s.static_ipv4.and_then(|(_, _, g)| g).is_some())
        })
        .min_by_key(|s| s.cfg.metric)
        .map(|s| s.cfg.name.clone());

    NetDaemonStatus {
        interfaces,
        default_route_iface,
        worker_pid,
        worker_zero_cap,
        landlock_abi,
        seccomp_active,
    }
}
