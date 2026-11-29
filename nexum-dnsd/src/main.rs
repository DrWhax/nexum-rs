use anyhow::{Context, Result, bail};
use clap::Parser;
use nexum_dnsd::config::{DEFAULT_DNS_CONFIG_PATH, DnsConfig};
use nexum_dnsd::control::{bind_control_socket, spawn_control_server};
use nexum_dnsd::resolver::{DnsEngine, parse_blocklist_str, serve_tcp, serve_udp};
use nexum_dnsd::sandbox::{
    SeccompProfile, apply_landlock, apply_seccomp, harden_process_dumpable,
};
use std::collections::HashSet;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::net::{TcpListener, UdpSocket};
use tracing::{info, warn};

const PROTECTED_INFRA_DOMAINS: &[&str] = &[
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

#[derive(Parser, Debug)]
#[command(
    name = "nexum-dnsd",
    about = "Zero-capability pure-Rust encrypted local DNS stub resolver (hickory-dns DoT + DNSSEC + Tailscale split-DNS + Landlock/Seccomp)"
)]
struct Args {
    /// Path to TOML configuration file
    #[arg(long, default_value = DEFAULT_DNS_CONFIG_PATH)]
    config: PathBuf,

    /// Offline blocklist validator/sanitizer mode: parse & validate raw downloaded list and exit
    #[arg(long)]
    validate_blocklist: Option<PathBuf>,

    /// Output path for atomically written sanitized blocklist (used with --validate-blocklist)
    #[arg(long)]
    write_sanitized: Option<PathBuf>,

    /// Minimum valid domain count required by --validate-blocklist (guards against truncated fetches)
    #[arg(long, default_value_t = 100)]
    min_entries: usize,

    /// Skip Landlock/Seccomp (only for debugging; never use in production)
    #[arg(long)]
    no_sandbox: bool,

    /// Verbose logging
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn run_validate_blocklist(input: &Path, output: Option<&Path>, min_entries: usize) -> Result<()> {
    let raw = std::fs::read_to_string(input)
        .with_context(|| format!("Failed reading blocklist input {}", input.display()))?;
    let mut set = HashSet::new();
    parse_blocklist_str(&raw, &mut set);
    for protected in PROTECTED_INFRA_DOMAINS {
        set.remove(*protected);
    }
    if set.len() < min_entries {
        bail!(
            "Sanitized blocklist has only {} valid domains (minimum required: {min_entries}); aborting update",
            set.len()
        );
    }
    let mut sorted: Vec<String> = set
        .into_iter()
        .map(|d| d.trim_end_matches('.').to_string())
        .collect();
    sorted.sort_unstable();

    if let Some(out_path) = output {
        let tmp_path = out_path.with_extension(format!("tmp.{}", std::process::id()));
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644).custom_flags(libc::O_NOFOLLOW);
        }
        let mut f = opts
            .open(&tmp_path)
            .with_context(|| format!("Failed creating temp blocklist {}", tmp_path.display()))?;
        writeln!(f, "# Sanitized by nexum-dnsd --validate-blocklist ({} domains)", sorted.len())?;
        for dom in &sorted {
            writeln!(f, "{dom}")?;
        }
        f.sync_all()?;
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o644));
        }
        std::fs::rename(&tmp_path, out_path).with_context(|| {
            format!("Failed atomically swapping blocklist {}", out_path.display())
        })?;
        println!("Wrote {} validated domains to {}", sorted.len(), out_path.display());
    } else {
        println!("Validated {} domains from {}", sorted.len(), input.display());
    }
    Ok(())
}

/// Adopt systemd socket-activated UDP + TCP FDs (`LISTEN_FDS` starting at FD 3)
/// so `nexum-dnsd` can serve `127.0.0.53:53` with ZERO Linux capabilities (`CapEff=0`).
fn adopt_systemd_sockets() -> Result<(Option<std::net::UdpSocket>, Option<std::net::TcpListener>)> {
    let listen_fds: usize = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    if listen_fds == 0 {
        return Ok((None, None));
    }
    if let Ok(pid_str) = std::env::var("LISTEN_PID")
        && let Ok(pid) = pid_str.parse::<u32>()
        && pid != std::process::id()
    {
        return Ok((None, None));
    }

    let mut udp = None;
    let mut tcp = None;
    for i in 0..listen_fds {
        let fd = (3 + i) as libc::c_int;
        let mut sock_type: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut sock_type as *mut libc::c_int).cast(),
                &mut opt_len,
            )
        };
        if rc != 0 {
            continue;
        }
        unsafe {
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }
        if sock_type == libc::SOCK_DGRAM && udp.is_none() {
            let s = unsafe { std::net::UdpSocket::from_raw_fd(fd) };
            s.set_nonblocking(true)?;
            udp = Some(s);
        } else if sock_type == libc::SOCK_STREAM && tcp.is_none() {
            let s = unsafe { std::net::TcpListener::from_raw_fd(fd) };
            s.set_nonblocking(true)?;
            tcp = Some(s);
        }
    }
    Ok((udp, tcp))
}

fn main() -> Result<()> {
    harden_process_dumpable();
    let args = Args::parse();

    if let Some(input) = &args.validate_blocklist {
        return run_validate_blocklist(input, args.write_sanitized.as_deref(), args.min_entries);
    }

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

    let cfg = if args.config.exists() {
        DnsConfig::load(&args.config)?
    } else {
        warn!(
            path = %args.config.display(),
            "Config file not found; using built-in Quad9+Cloudflare DoT defaults"
        );
        DnsConfig::default()
    };

    // Resolve `netd_user` -> numeric UID BEFORE Landlock/Seccomp locks out `/etc/passwd`!
    let netd_uid = cfg.resolve_netd_uid();
    let control_uid = cfg.control_uid;

    // 1. Adopt systemd socket-activated 127.0.0.53:53 UDP+TCP FDs (or bind directly if standalone)
    let (mut std_udp, mut std_tcp) = adopt_systemd_sockets()?;
    if std_udp.is_none() {
        let s = std::net::UdpSocket::bind(cfg.listen)
            .with_context(|| format!("Failed binding UDP {}", cfg.listen))?;
        s.set_nonblocking(true)?;
        std_udp = Some(s);
    }
    if std_tcp.is_none() {
        let s = std::net::TcpListener::bind(cfg.listen)
            .with_context(|| format!("Failed binding TCP {}", cfg.listen))?;
        s.set_nonblocking(true)?;
        std_tcp = Some(s);
    }
    let std_udp = std_udp.ok_or_else(|| anyhow::anyhow!("Missing UDP listener"))?;
    let std_tcp = std_tcp.ok_or_else(|| anyhow::anyhow!("Missing TCP listener"))?;

    // 2. Bind SO_PEERCRED Unix control socket BEFORE Landlock removes all filesystem access!
    let allow_non_root = control_uid.is_some() || netd_uid.is_some();
    let std_ctrl = bind_control_socket(&cfg.control_socket, allow_non_root)?;

    // 3. Build single-threaded Tokio runtime BEFORE installing Seccomp-BPF (no clone/clone3 needed!)
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("Failed creating Tokio runtime")?;

    let engine = Arc::new(DnsEngine::new(cfg.clone()));

    // 4. Lock down with EMPTY Landlock ruleset (ZERO filesystem access!) + strict Seccomp-BPF!
    if !args.no_sandbox {
        let abi = apply_landlock(&[])?;
        apply_seccomp(SeccompProfile::DnsResolver)?;
        engine.set_sandbox_state(abi, true);
    }

    info!(
        listen = %cfg.listen,
        dnssec = cfg.dnssec,
        rebinding_guard = cfg.block_dns_rebinding,
        dot_upstreams = cfg.dot_upstreams.len(),
        split_rules = cfg.split_dns.len(),
        ?control_uid,
        ?netd_uid,
        "nexum-dnsd ready (pure-Rust hickory-dns DoT + Landlock/Seccomp)"
    );

    rt.block_on(async move {
        let udp = UdpSocket::from_std(std_udp)?;
        let tcp = TcpListener::from_std(std_tcp)?;
        let _ctrl = spawn_control_server(std_ctrl, control_uid, netd_uid, Arc::clone(&engine))?;

        let udp_task = tokio::spawn(serve_udp(udp, Arc::clone(&engine)));
        let tcp_task = tokio::spawn(serve_tcp(tcp, Arc::clone(&engine)));

        let mut sigterm =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! {
            _ = tokio::signal::ctrl_c() => info!("Received SIGINT; shutting down nexum-dnsd"),
            _ = sigterm.recv() => info!("Received SIGTERM; shutting down nexum-dnsd"),
            _ = udp_task => bail!("UDP DNS listener exited unexpectedly"),
            _ = tcp_task => bail!("TCP DNS listener exited unexpectedly"),
        }
        Ok(())
    })
}
