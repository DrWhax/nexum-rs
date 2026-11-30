//! `nexum-eth` — Hardened 100% pure-Rust userspace USB CDC-NCM / CDC-ECM Ethernet driver.
//!
//! Drives Realtek RTL8153 / RTL8156B and any standard USB CDC-NCM 1.0 or CDC-ECM Ethernet adapter
//! directly over Linux `usbfs` (`nusb`) -> persistent TAP (`eth-rs0`) with ZERO
//! `r8152`/`cdc_ether`/`cdc_ncm`/`usbnet` kernel modules, ZERO Linux capabilities (`CapEff=0`),
//! in-process Landlock LSM, and strict x86_64 Seccomp-BPF (`EthUsb`).

use anyhow::{Context, Result, bail};
use clap::Parser;
use nexum_eth::cdc_ecm::{
    CDC_CLASS_COMM, CDC_CLASS_DATA, CDC_PACKET_FILTER_DEFAULT, CDC_REQ_SET_ETHERNET_PACKET_FILTER,
    CDC_SUBCLASS_ECM, CdcNotification, EcmFuncInfo, apply_cdc_cs_descriptor,
    compute_bulk_rx_buf_len, format_mac, needs_tx_zlp, parse_cdc_notification,
    parse_ecm_mac_string,
};
use nexum_eth::cdc_ncm::{
    CDC_REQ_GET_NTB_PARAMETERS, CDC_REQ_SET_NTB_INPUT_SIZE, CDC_SUBCLASS_NCM, NtbParameters,
    pack_ntb16, unpack_ntb16,
};
use nexum_eth::control::{
    DEFAULT_ETH_CONTROL_SOCKET, EthRuntimeMetrics, bind_control_socket, spawn_control_server,
};
use nexum_eth::tap::TapDevice;
use nexum_sandbox::{
    LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp, harden_process_dumpable,
};
use nusb::descriptors::TransferType;
use nusb::descriptors::language_id::US_ENGLISH;
use nusb::transfer::{
    Buffer, Bulk, ControlIn, ControlOut, ControlType, Direction, In, Interrupt, Out, Recipient,
    TransferError,
};
use nusb::{Device, DeviceInfo, Endpoint};
use std::io;
use std::num::NonZeroU8;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::io::unix::AsyncFd;
use tracing::{debug, info, trace, warn};

const BULK_IN_QUEUE_DEPTH: usize = 16;
const BULK_OUT_QUEUE_DEPTH: usize = 8;
const INTR_IN_QUEUE_DEPTH: usize = 2;
const CTRL_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Parser, Debug)]
#[command(
    name = "nexum-eth",
    about = "Hardened 100% pure-Rust userspace USB CDC-ECM Gigabit Ethernet driver (zero r8152/cdc_ether)"
)]
struct Args {
    /// Optional USB Vendor ID filter (hex or decimal, e.g. 0x0bda for Realtek RTL8153)
    #[arg(long, value_parser = parse_u16)]
    vid: Option<u16>,

    /// Optional USB Product ID filter (hex or decimal, e.g. 0x8153 for Realtek RTL8153)
    #[arg(long, value_parser = parse_u16)]
    pid: Option<u16>,

    /// Optional USB topology port pin (e.g. `2-1`)
    #[arg(long)]
    usb_port: Option<String>,

    /// Persistent TAP interface name pre-created by `nexum-eth-prep.service`
    #[arg(long, default_value = "eth-rs0")]
    tap: String,

    /// Path to `SO_PEERCRED`-authenticated Unix control socket
    #[arg(long, default_value = DEFAULT_ETH_CONTROL_SOCKET)]
    control_socket: PathBuf,

    /// Additional UID authorized via `SO_PEERCRED` to query `--control-socket` (UID 0 always allowed)
    #[arg(long)]
    control_uid: Option<u32>,

    /// Disable in-process Landlock + Seccomp (debugging only)
    #[arg(long)]
    no_sandbox: bool,

    /// Verbose logging (`-v`, `-vv`)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn parse_u16(s: &str) -> std::result::Result<u16, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u16>().map_err(|e| e.to_string())
    }
}

fn format_usb_port(dev: &DeviceInfo) -> String {
    let bus_num = dev.bus_id().parse::<u8>().unwrap_or(0);
    let chain = dev.port_chain();
    if chain.is_empty() {
        format!("{bus_num}")
    } else {
        let ports: Vec<String> = chain.iter().map(|p| p.to_string()).collect();
        format!("{bus_num}-{}", ports.join("."))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EthProtocol {
    Ncm,
    Ecm,
}

impl EthProtocol {
    fn as_str(self) -> &'static str {
        match self {
            EthProtocol::Ncm => "CDC-NCM",
            EthProtocol::Ecm => "CDC-ECM",
        }
    }
}

struct CdcConfigLayout {
    protocol: EthProtocol,
    config_value: u8,
    comm_iface: u8,
    data_iface: u8,
    data_alt: u8,
    ep_intr_in: u8,
    ep_bulk_in: u8,
    ep_bulk_out: u8,
    func_info: EcmFuncInfo,
}

/// Inspect all USB configurations of `device` and locate a standard CDC-NCM (`0x02/0x0D`) or
/// CDC-ECM (`0x02/0x06`) Ethernet configuration + `CDC Data 0x0A` alternate setting with Bulk IN+OUT.
/// Prefers CDC-NCM (NTB16 multi-frame aggregation) when both are offered.
fn find_cdc_layout(device: &Device) -> Option<CdcConfigLayout> {
    let mut fallback_ecm: Option<CdcConfigLayout> = None;

    for cfg in device.configurations() {
        let mut comm_iface: Option<u8> = None;
        let mut protocol: Option<EthProtocol> = None;
        let mut ep_intr_in: Option<u8> = None;
        let mut func_info = EcmFuncInfo::default();

        for iface in cfg.interfaces() {
            for alt in iface.alt_settings() {
                if alt.class() == CDC_CLASS_COMM
                    && (alt.subclass() == CDC_SUBCLASS_NCM || alt.subclass() == CDC_SUBCLASS_ECM)
                {
                    let proto = if alt.subclass() == CDC_SUBCLASS_NCM {
                        EthProtocol::Ncm
                    } else {
                        EthProtocol::Ecm
                    };
                    // Prefer NCM if multiple comm interfaces exist in the same configuration
                    if protocol == Some(EthProtocol::Ncm) && proto == EthProtocol::Ecm {
                        continue;
                    }
                    protocol = Some(proto);
                    comm_iface = Some(alt.interface_number());
                    func_info = EcmFuncInfo::default();
                    ep_intr_in = None;
                    for desc in alt.descriptors() {
                        apply_cdc_cs_descriptor(desc.as_bytes(), &mut func_info);
                    }
                    for ep in alt.endpoints() {
                        if ep.direction() == Direction::In
                            && ep.transfer_type() == TransferType::Interrupt
                        {
                            ep_intr_in = Some(ep.address());
                        }
                    }
                }
            }
        }

        let (Some(proto), Some(master_if)) = (protocol, comm_iface) else {
            continue;
        };

        // Find CDC Data interface (prefer union slave_interface, fall back to any class 0x0A)
        let mut found_data: Option<(u8, u8, u8, u8)> = None;
        for iface in cfg.interfaces() {
            let if_num = iface.interface_number();
            if let Some(slave) = func_info.slave_interface
                && if_num != slave
            {
                continue;
            }
            for alt in iface.alt_settings() {
                if alt.class() != CDC_CLASS_DATA {
                    continue;
                }
                let mut bin = None;
                let mut bout = None;
                for ep in alt.endpoints() {
                    if ep.transfer_type() == TransferType::Bulk {
                        match ep.direction() {
                            Direction::In => bin = Some(ep.address()),
                            Direction::Out => bout = Some(ep.address()),
                        }
                    }
                }
                if let (Some(ep_in), Some(ep_out)) = (bin, bout) {
                    found_data = Some((if_num, alt.alternate_setting(), ep_in, ep_out));
                    break;
                }
            }
            if found_data.is_some() {
                break;
            }
        }

        if let (Some(ep_intr), Some((data_if, data_alt, ep_in, ep_out))) =
            (ep_intr_in, found_data)
        {
            let layout = CdcConfigLayout {
                protocol: proto,
                config_value: cfg.configuration_value(),
                comm_iface: master_if,
                data_iface: data_if,
                data_alt,
                ep_intr_in: ep_intr,
                ep_bulk_in: ep_in,
                ep_bulk_out: ep_out,
                func_info,
            };
            if proto == EthProtocol::Ncm {
                return Some(layout);
            }
            if fallback_ecm.is_none() {
                fallback_ecm = Some(layout);
            }
        }
    }
    fallback_ecm
}

async fn find_and_open_cdc_device(
    args: &Args,
) -> Result<(DeviceInfo, Device, CdcConfigLayout)> {
    let devices: Vec<DeviceInfo> = nusb::list_devices()
        .await
        .context("Failed enumerating USB devices")?
        .collect();

    for info in devices {
        if let Some(v) = args.vid
            && info.vendor_id() != v
        {
            continue;
        }
        if let Some(p) = args.pid
            && info.product_id() != p
        {
            continue;
        }
        if let Some(expected_port) = &args.usb_port
            && format_usb_port(&info) != *expected_port
        {
            continue;
        }
        // Only try opening candidate devices matching VID/PID or Communications/Composite class
        let maybe_cdc = args.vid.is_some()
            || info.class() == CDC_CLASS_COMM
            || info.class() == 0x00
            || info.interfaces().any(|i| {
                i.class() == CDC_CLASS_COMM
                    && (i.subclass() == CDC_SUBCLASS_NCM || i.subclass() == CDC_SUBCLASS_ECM)
            });
        if !maybe_cdc {
            continue;
        }
        let Ok(dev) = info.open().await else {
            continue;
        };
        if let Some(layout) = find_cdc_layout(&dev) {
            return Ok((info, dev, layout));
        }
    }
    bail!(
        "No accessible USB CDC-NCM/ECM Ethernet adapter found (vid={:?}, pid={:?}, port={:?})",
        args.vid.map(|v| format!("0x{v:04x}")),
        args.pid.map(|p| format!("0x{p:04x}")),
        args.usb_port
    );
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    harden_process_dumpable();
    let args = Args::parse();

    let level = match args.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_target(false)
        .init();

    let (dev_info, device, layout) = find_and_open_cdc_device(&args).await?;
    let port_id = format_usb_port(&dev_info);
    let vid_pid = format!("{:04x}:{:04x}", dev_info.vendor_id(), dev_info.product_id());
    let proto_name = layout.protocol.as_str();
    let product = dev_info
        .product_string()
        .unwrap_or("USB CDC Ethernet")
        .to_string();

    info!(
        protocol = proto_name,
        port = %port_id,
        vid_pid = %vid_pid,
        product = %product,
        config = layout.config_value,
        comm_if = layout.comm_iface,
        data_if = layout.data_iface,
        data_alt = layout.data_alt,
        mss = layout.func_info.max_segment_size,
        "Found USB Ethernet adapter"
    );

    // Select CDC configuration (e.g. Configuration 2 on Realtek RTL8153 / RTL8156B)
    let active_cfg = device
        .active_configuration()
        .ok()
        .map(|c| c.configuration_value());
    if active_cfg != Some(layout.config_value) {
        info!(
            from = ?active_cfg,
            to = layout.config_value,
            protocol = proto_name,
            "Switching USB device to CDC Ethernet configuration"
        );
        device
            .set_configuration(layout.config_value)
            .await
            .context("USB set_configuration(CDC) failed")?;
    }

    // Read hardware MAC from CDC Ethernet Functional Descriptor `iMacAddress` string
    let mac = if let Some(idx) = layout.func_info.mac_string_index.and_then(NonZeroU8::new) {
        let s = device
            .get_string_descriptor(idx, US_ENGLISH, CTRL_TIMEOUT)
            .await
            .with_context(|| format!("Failed reading CDC MAC string descriptor {idx}"))?;
        parse_ecm_mac_string(&s)?
    } else {
        bail!("CDC Ethernet adapter missing iMacAddress descriptor");
    };
    let mac_str = format_mac(mac);

    let comm_iface = device
        .detach_and_claim_interface(layout.comm_iface)
        .await
        .with_context(|| format!("Failed claiming CDC Communications interface {}", layout.comm_iface))?;
    let data_iface = device
        .detach_and_claim_interface(layout.data_iface)
        .await
        .with_context(|| format!("Failed claiming CDC Data interface {}", layout.data_iface))?;

    // Negotiate CDC-NCM NTB16 parameters BEFORE enabling data alt setting (per USB NCM 1.0 §7.1)
    let ntb_params = if layout.protocol == EthProtocol::Ncm {
        let raw_params = comm_iface
            .control_in(
                ControlIn {
                    control_type: ControlType::Class,
                    recipient: Recipient::Interface,
                    request: CDC_REQ_GET_NTB_PARAMETERS,
                    value: 0,
                    index: layout.comm_iface as u16,
                    length: 28,
                },
                CTRL_TIMEOUT,
            )
            .await
            .context("CDC-NCM GET_NTB_PARAMETERS failed")?;
        let params = NtbParameters::parse(&raw_params)?;
        info!(
            ntb_in_max = params.ntb_in_max_size,
            ntb_out_max = params.ntb_out_max_size,
            out_max_datagrams = params.ntb_out_max_datagrams,
            out_divisor = params.ndp_out_divisor,
            out_rem = params.ndp_out_payload_remainder,
            out_align = params.ndp_out_alignment,
            "Negotiated USB CDC-NCM 1.0 NTB16 parameters"
        );
        let in_size_le = params.ntb_in_max_size.to_le_bytes();
        if let Err(e) = comm_iface
            .control_out(
                ControlOut {
                    control_type: ControlType::Class,
                    recipient: Recipient::Interface,
                    request: CDC_REQ_SET_NTB_INPUT_SIZE,
                    value: 0,
                    index: layout.comm_iface as u16,
                    data: &in_size_le,
                },
                CTRL_TIMEOUT,
            )
            .await
        {
            warn!(err = %e, "CDC-NCM SET_NTB_INPUT_SIZE returned warning (continuing)");
        }
        Some(params)
    } else {
        None
    };

    data_iface
        .set_alt_setting(layout.data_alt)
        .await
        .with_context(|| format!("Failed setting CDC Data alt setting {}", layout.data_alt))?;

    // Enable Directed + Broadcast + All-Multicast RX filter (required for ARP/DHCP/IPv6 NDP)
    if let Err(e) = comm_iface
        .control_out(
            ControlOut {
                control_type: ControlType::Class,
                recipient: Recipient::Interface,
                request: CDC_REQ_SET_ETHERNET_PACKET_FILTER,
                value: CDC_PACKET_FILTER_DEFAULT,
                index: layout.comm_iface as u16,
                data: &[],
            },
            CTRL_TIMEOUT,
        )
        .await
    {
        warn!(err = %e, "SET_ETHERNET_PACKET_FILTER returned warning (continuing)");
    }

    let mut intr_in: Endpoint<Interrupt, In> = comm_iface
        .endpoint(layout.ep_intr_in)
        .with_context(|| format!("Failed opening Interrupt IN 0x{:02x}", layout.ep_intr_in))?;
    let mut bulk_in: Endpoint<Bulk, In> = data_iface
        .endpoint(layout.ep_bulk_in)
        .with_context(|| format!("Failed opening Bulk IN 0x{:02x}", layout.ep_bulk_in))?;
    let mut bulk_out: Endpoint<Bulk, Out> = data_iface
        .endpoint(layout.ep_bulk_out)
        .with_context(|| format!("Failed opening Bulk OUT 0x{:02x}", layout.ep_bulk_out))?;

    // IN transfer lengths MUST be a multiple of the endpoint's max packet size: nusb rejects other
    // lengths with an immediately-completed InvalidArgument transfer, which (resubmitted in a loop)
    // would spin the single-threaded runtime. Device-reported sizes (`dwNtbInMaxSize`, odd
    // interrupt MPS) are therefore always rounded up.
    let round_up = |n: usize, mps: usize| n.div_ceil(mps) * mps;
    let intr_raw_mps = intr_in.max_packet_size().max(1);
    let intr_mps = round_up(intr_raw_mps.max(16), intr_raw_mps);
    let bulk_in_raw_mps = bulk_in.max_packet_size().max(1);
    let bulk_in_mps = bulk_in.max_packet_size().max(64);
    let bulk_out_mps = bulk_out.max_packet_size().max(64);
    let rx_buf_len = round_up(
        match ntb_params {
            Some(p) => (p.ntb_in_max_size as usize).max(bulk_in_mps),
            None => compute_bulk_rx_buf_len(layout.func_info.max_segment_size, bulk_in_mps),
        },
        bulk_in_raw_mps,
    );

    let tap = TapDevice::open(&args.tap)?;
    let _ = tap.set_carrier(false);
    // SAFETY: `TapDevice` exclusively owns the underlying `/dev/net/tun` FD for its entire lifetime.
    let tap_async = Arc::new(
        unsafe { AsyncFd::register(tap) }.context("Failed registering TAP fd with Tokio")?,
    );

    let std_ctrl = bind_control_socket(&args.control_socket, args.control_uid.is_some())?;

    let metrics = Arc::new(EthRuntimeMetrics {
        tap_iface: tap_async.get_ref().name().to_string(),
        mac_addr: mac_str.clone(),
        usb_port: port_id.clone(),
        vid_pid: vid_pid.clone(),
        product: product.clone(),
        protocol: proto_name.to_string(),
        started_at: Instant::now(),
        link_up: AtomicBool::new(false),
        speed_mbps: std::sync::atomic::AtomicU32::new(0),
        rx_frames: std::sync::atomic::AtomicU64::new(0),
        tx_frames: std::sync::atomic::AtomicU64::new(0),
        rx_bytes: std::sync::atomic::AtomicU64::new(0),
        tx_bytes: std::sync::atomic::AtomicU64::new(0),
        tx_drops: std::sync::atomic::AtomicU64::new(0),
        landlock_abi: std::sync::atomic::AtomicU32::new(0),
        seccomp_active: AtomicBool::new(false),
    });

    // USB device, TAP eth-rs0, and control.sock are all open:
    // confine filesystem via Landlock strictly to /run/nexum-eth and apply EthUsb Seccomp-BPF!
    if !args.no_sandbox {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> = Vec::new();
        if let Some(parent) = args.control_socket.parent()
            && !parent.as_os_str().is_empty()
        {
            ll_paths.push((parent, LandlockAccess::ReadWrite));
        }
        let abi = apply_landlock(&ll_paths)?;
        apply_seccomp(SeccompProfile::EthUsb)?;
        metrics.landlock_abi.store(abi, Ordering::Relaxed);
        metrics.seccomp_active.store(true, Ordering::Relaxed);
        info!(
            landlock_abi = abi,
            seccomp = true,
            "nexum-eth confined with in-process Landlock + Seccomp-BPF"
        );
    }

    let ctrl_task = spawn_control_server(std_ctrl, args.control_uid, Arc::clone(&metrics))?;

    info!(
        protocol = proto_name,
        tap = tap_async.get_ref().name(),
        mac = %mac_str,
        bulk_in_mps,
        bulk_out_mps,
        rx_buf_len,
        "nexum-eth ready (100% pure-Rust USB Ethernet — zero r8152/cdc_ether/cdc_ncm)"
    );

    let (disconnect_tx, mut disconnect_rx) = tokio::sync::mpsc::channel::<&'static str>(4);

    // Task 1: USB Interrupt IN (link carrier UP/DOWN + negotiated speed notifications)
    let intr_tap = Arc::clone(&tap_async);
    let intr_metrics = Arc::clone(&metrics);
    let intr_disc = disconnect_tx.clone();
    let intr_task = tokio::spawn(async move {
        for _ in 0..INTR_IN_QUEUE_DEPTH {
            let buf = intr_in.allocate(intr_mps);
            intr_in.submit(buf);
        }
        loop {
            let comp = intr_in.next_complete().await;
            match comp.status {
                Ok(()) => {
                    if let Some(notif) = parse_cdc_notification(&comp.buffer) {
                        match notif {
                            CdcNotification::NetworkConnection { connected } => {
                                let prev = intr_metrics.link_up.swap(connected, Ordering::Relaxed);
                                if prev != connected {
                                    info!(
                                        tap = intr_tap.get_ref().name(),
                                        carrier_up = connected,
                                        "USB CDC Ethernet link state changed"
                                    );
                                }
                                if let Err(e) = intr_tap.get_ref().set_carrier(connected) {
                                    warn!(err = %e, "Failed updating TAP carrier state");
                                }
                            }
                            CdcNotification::ConnectionSpeedChange { dl_bps, ul_bps } => {
                                let mbps = dl_bps / 1_000_000;
                                let prev = intr_metrics.speed_mbps.swap(mbps, Ordering::Relaxed);
                                if prev != mbps {
                                    info!(
                                        dl_mbps = mbps,
                                        ul_mbps = ul_bps / 1_000_000,
                                        "USB CDC Ethernet negotiated link speed"
                                    );
                                }
                            }
                        }
                    }
                    let mut buf = comp.buffer;
                    buf.clear();
                    intr_in.submit(buf);
                }
                Err(TransferError::Disconnected) => {
                    let _ = intr_disc.try_send("USB device disconnected (interrupt)");
                    return;
                }
                Err(TransferError::Cancelled) => return,
                Err(e) => {
                    debug!(err = ?e, "CDC Interrupt IN error; resubmitting");
                    // Back off so a device that fails every transfer cannot spin the runtime.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let mut buf = comp.buffer;
                    buf.clear();
                    intr_in.submit(buf);
                }
            }
        }
    });

    // Task 2: USB Bulk IN -> TAP eth-rs0 (16 pipelined SuperSpeed URBs; single-frame ECM or multi-frame NTB16 NCM)
    let rx_tap = Arc::clone(&tap_async);
    let rx_metrics = Arc::clone(&metrics);
    let rx_disc = disconnect_tx.clone();
    let rx_is_ncm = ntb_params.is_some();
    let rx_task = tokio::spawn(async move {
        for _ in 0..BULK_IN_QUEUE_DEPTH {
            let buf = bulk_in.allocate(rx_buf_len);
            bulk_in.submit(buf);
        }
        loop {
            let comp = bulk_in.next_complete().await;
            match comp.status {
                Ok(()) => {
                    let data = &comp.buffer[..];
                    if rx_is_ncm {
                        let frames = unpack_ntb16(data);
                        if !frames.is_empty() && !rx_metrics.link_up.swap(true, Ordering::Relaxed) {
                            let _ = rx_tap.get_ref().set_carrier(true);
                        }
                        for frame in frames {
                            trace!(len = frame.len(), "USB NCM NTB16 -> TAP Ethernet frame");
                            if rx_tap.get_ref().write_frame(frame).is_ok() {
                                rx_metrics.rx_frames.fetch_add(1, Ordering::Relaxed);
                                rx_metrics
                                    .rx_bytes
                                    .fetch_add(frame.len() as u64, Ordering::Relaxed);
                            }
                        }
                    } else if (14..=1522).contains(&data.len()) {
                        trace!(len = data.len(), "USB ECM -> TAP Ethernet frame");
                        // If dongle delivered traffic before an interrupt notification arrived, ensure carrier UP
                        if !rx_metrics.link_up.swap(true, Ordering::Relaxed) {
                            let _ = rx_tap.get_ref().set_carrier(true);
                        }
                        if rx_tap.get_ref().write_frame(data).is_ok() {
                            rx_metrics.rx_frames.fetch_add(1, Ordering::Relaxed);
                            rx_metrics
                                .rx_bytes
                                .fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                    }
                    let mut buf = comp.buffer;
                    buf.clear();
                    bulk_in.submit(buf);
                }
                Err(TransferError::Disconnected) => {
                    let _ = rx_disc.try_send("USB device disconnected (bulk IN)");
                    return;
                }
                Err(TransferError::Cancelled) => return,
                Err(e) => {
                    debug!(err = ?e, "CDC Bulk IN error; resubmitting");
                    // Back off so a device that fails every transfer cannot spin the runtime.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    let mut buf = comp.buffer;
                    buf.clear();
                    bulk_in.submit(buf);
                }
            }
        }
    });

    // Task 3: TAP eth-rs0 -> USB Bulk OUT (pipelined SuperSpeed URBs + ZLP framing; NTB16 batching for NCM)
    let tx_tap = Arc::clone(&tap_async);
    let tx_metrics = Arc::clone(&metrics);
    let tx_disc = disconnect_tx.clone();
    let tx_task = tokio::spawn(async move {
        let mut frame_buf = [0u8; 2048];
        let tx_buf_cap = ntb_params
            .map(|p| (p.ntb_out_max_size as usize).max(2048))
            .unwrap_or(2048);
        let mut free_bufs: Vec<Buffer> = (0..BULK_OUT_QUEUE_DEPTH)
            .map(|_| Buffer::new(tx_buf_cap))
            .collect();
        let mut tx_seq: u16 = 0;
        let mut batch: Vec<Vec<u8>> = Vec::with_capacity(
            ntb_params
                .map(|p| p.ntb_out_max_datagrams as usize)
                .unwrap_or(1),
        );
        let mut carry_frame: Option<Vec<u8>> = None;

        loop {
            // Reap any completed TX URBs non-blockingly first
            while let Some(comp) = bulk_out.pending().gt(&0).then(|| bulk_out.next_complete()) {
                // Only poll immediately ready completions via try-poll
                match futures_now_or_never(comp) {
                    Some(c) => {
                        if matches!(c.status, Err(TransferError::Disconnected)) {
                            let _ = tx_disc.try_send("USB device disconnected (bulk OUT)");
                            return;
                        }
                        if c.buffer.capacity() >= tx_buf_cap && free_bufs.len() < BULK_OUT_QUEUE_DEPTH {
                            let mut b = c.buffer;
                            b.clear();
                            free_bufs.push(b);
                        }
                    }
                    None => break,
                }
            }

            // If TX queue is saturated, wait for one completion before reading more from TAP
            if bulk_out.pending() >= BULK_OUT_QUEUE_DEPTH {
                let comp = bulk_out.next_complete().await;
                if matches!(comp.status, Err(TransferError::Disconnected)) {
                    let _ = tx_disc.try_send("USB device disconnected (bulk OUT)");
                    return;
                }
                if comp.buffer.capacity() >= tx_buf_cap && free_bufs.len() < BULK_OUT_QUEUE_DEPTH {
                    let mut b = comp.buffer;
                    b.clear();
                    free_bufs.push(b);
                }
                continue;
            }

            if let Some(params) = ntb_params {
                // If we carried a frame from a saturated queue, don't block waiting for TAP readability
                let mut guard = if carry_frame.is_none() {
                    match tx_tap.readable().await {
                        Ok(g) => Some(g),
                        Err(_) => return,
                    }
                } else {
                    None
                };

                // CDC-NCM multi-frame NTB16 TX batching loop
                let max_dg = params.ntb_out_max_datagrams as usize;
                let max_ntb = params.ntb_out_max_size as usize;
                let align_slack = (params.ndp_out_divisor as usize).max(4);
                let header_slack = 12 + (params.ndp_out_alignment as usize).max(4) + 12 + max_dg * 4;

                loop {
                    if bulk_out.pending() >= BULK_OUT_QUEUE_DEPTH {
                        break;
                    }
                    batch.clear();
                    let mut est_bytes = header_slack;
                    let mut hit_would_block = false;
                    let mut queue_full = false;

                    if let Some(cf) = carry_frame.take() {
                        est_bytes += cf.len() + align_slack;
                        batch.push(cf);
                    }

                    while batch.len() < max_dg {
                        match tx_tap.get_ref().read_frame(&mut frame_buf) {
                            Ok(n) if (14..=1522).contains(&n) => {
                                let frame_cost = n + align_slack;
                                if !batch.is_empty() && est_bytes + frame_cost > max_ntb {
                                    // Flush current NTB16 first, then enforce queue depth bound!
                                    submit_ncm_batch(
                                        &batch,
                                        &params,
                                        &mut tx_seq,
                                        &mut free_bufs,
                                        tx_buf_cap,
                                        max_ntb,
                                        bulk_out_mps,
                                        &mut bulk_out,
                                        &tx_metrics,
                                    );
                                    batch.clear();
                                    est_bytes = header_slack;
                                    if bulk_out.pending() >= BULK_OUT_QUEUE_DEPTH {
                                        carry_frame = Some(frame_buf[..n].to_vec());
                                        queue_full = true;
                                        break;
                                    }
                                }
                                batch.push(frame_buf[..n].to_vec());
                                est_bytes += frame_cost;
                            }
                            Ok(_) => {
                                tx_metrics.tx_drops.fetch_add(1, Ordering::Relaxed);
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                if let Some(ref mut g) = guard {
                                    g.clear_ready();
                                }
                                hit_would_block = true;
                                break;
                            }
                            Err(e) => {
                                warn!(err = %e, "TAP read error on eth-rs0");
                                if let Some(ref mut g) = guard {
                                    g.clear_ready();
                                }
                                hit_would_block = true;
                                break;
                            }
                        }
                    }

                    if !batch.is_empty() {
                        submit_ncm_batch(
                            &batch,
                            &params,
                            &mut tx_seq,
                            &mut free_bufs,
                            tx_buf_cap,
                            max_ntb,
                            bulk_out_mps,
                            &mut bulk_out,
                            &tx_metrics,
                        );
                    }

                    if hit_would_block || queue_full {
                        break;
                    }
                }
            } else {
                let mut guard = match tx_tap.readable().await {
                    Ok(g) => g,
                    Err(_) => return,
                };
                // CDC-ECM single-frame TX path
                loop {
                    if bulk_out.pending() >= BULK_OUT_QUEUE_DEPTH {
                        break;
                    }
                    match tx_tap.get_ref().read_frame(&mut frame_buf) {
                        Ok(n) if (14..=1522).contains(&n) => {
                            let mut usb_buf = free_bufs
                                .pop()
                                .unwrap_or_else(|| Buffer::new(tx_buf_cap));
                            usb_buf.clear();
                            usb_buf.extend_from_slice(&frame_buf[..n]);
                            bulk_out.submit(usb_buf);
                            if needs_tx_zlp(n, bulk_out_mps) {
                                bulk_out.submit(Buffer::new(0));
                            }
                            tx_metrics.tx_frames.fetch_add(1, Ordering::Relaxed);
                            tx_metrics.tx_bytes.fetch_add(n as u64, Ordering::Relaxed);
                        }
                        Ok(_) => {
                            tx_metrics.tx_drops.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            guard.clear_ready();
                            break;
                        }
                        Err(e) => {
                            warn!(err = %e, "TAP read error on eth-rs0");
                            guard.clear_ready();
                            break;
                        }
                    }
                }
            }
        }
    });

    // Wait for SIGINT, SIGTERM, or clean USB unplug
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {
            info!("Received SIGINT; shutting down nexum-eth");
        }
        _ = sigterm.recv() => {
            info!("Received SIGTERM; shutting down nexum-eth");
        }
        reason = disconnect_rx.recv() => {
            info!(reason = ?reason, "USB Ethernet adapter unplugged; lowering carrier and exiting cleanly");
        }
    }

    let _ = tap_async.get_ref().set_carrier(false);
    ctrl_task.abort();
    intr_task.abort();
    rx_task.abort();
    tx_task.abort();
    let _ = std::fs::remove_file(&args.control_socket);
    // Keep `device`, `comm_iface`, `data_iface` alive until tasks are aborted
    drop((comm_iface, data_iface, device));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn submit_ncm_batch(
    batch: &[Vec<u8>],
    params: &NtbParameters,
    tx_seq: &mut u16,
    free_bufs: &mut Vec<Buffer>,
    tx_buf_cap: usize,
    max_ntb: usize,
    bulk_out_mps: usize,
    bulk_out: &mut Endpoint<Bulk, Out>,
    tx_metrics: &EthRuntimeMetrics,
) {
    let slices: Vec<&[u8]> = batch.iter().map(|v| v.as_slice()).collect();
    match pack_ntb16(&slices, *tx_seq, params) {
        Ok((ntb, packed)) => {
            *tx_seq = tx_seq.wrapping_add(1);
            let mut usb_buf = free_bufs
                .pop()
                .unwrap_or_else(|| Buffer::new(tx_buf_cap));
            usb_buf.clear();
            usb_buf.extend_from_slice(&ntb);
            let ntb_len = ntb.len();
            bulk_out.submit(usb_buf);
            if ntb_len < max_ntb && needs_tx_zlp(ntb_len, bulk_out_mps) {
                bulk_out.submit(Buffer::new(0));
            }
            let packed_bytes: u64 = batch.iter().take(packed).map(|f| f.len() as u64).sum();
            tx_metrics
                .tx_frames
                .fetch_add(packed as u64, Ordering::Relaxed);
            tx_metrics
                .tx_bytes
                .fetch_add(packed_bytes, Ordering::Relaxed);
            let dropped = batch.len().saturating_sub(packed);
            if dropped > 0 {
                tx_metrics
                    .tx_drops
                    .fetch_add(dropped as u64, Ordering::Relaxed);
            }
        }
        Err(_) => {
            tx_metrics
                .tx_drops
                .fetch_add(batch.len() as u64, Ordering::Relaxed);
        }
    }
}

/// Zero-dependency single-poll helper (`now_or_never`) for reaping already-ready USB completions.
fn futures_now_or_never<F: std::future::Future>(fut: F) -> Option<F::Output> {
    use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};
    const VTABLE: RawWakerVTable = RawWakerVTable::new(
        |p| RawWaker::new(p, &VTABLE),
        |_| {},
        |_| {},
        |_| {},
    );
    let waker = unsafe { Waker::from_raw(RawWaker::new(std::ptr::null(), &VTABLE)) };
    let mut cx = Context::from_waker(&waker);
    let mut pinned = std::pin::pin!(fut);
    match pinned.as_mut().poll(&mut cx) {
        Poll::Ready(v) => Some(v),
        Poll::Pending => None,
    }
}
