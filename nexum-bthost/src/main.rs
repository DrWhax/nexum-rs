//! `nexum-bthost` — 100% pure-Rust, zero-`bluetooth.ko`, zero-`bluetoothd` Classic BR/EDR
//! Bluetooth Audio & Voice Host (A2DP SBC/AAC/LDAC + AVRCP 1.6 + HFP 1.8 RFCOMM/mSBC/CVSD).
//!
//! Hardened post Round 1 Security & State/Race Audits:
//! - BIAS (CVE-2020-10135) & KNOB (CVE-2019-9506) defenses: requires `AuthenticationComplete(0)`,
//!   enforces `enabled == 0x02` (AES-CCM) for P-256 SC keys, verifies `key_size >= 16` on BOTH
//!   `EncryptionChange` AND `EncryptionKeyRefreshComplete`, clears encryption & tears down SCO
//!   immediately on downgrade/disable/refresh.
//! - Rejects legacy PIN (`0x040e`), locked SSP (`0x0434`), unauthorized SCO (`0x042a`), and
//!   silent Link-Key overwrites of existing paired devices.
//! - Uses `SeccompProfile::BtHost` (kills `chmod*`/`socket`/`connect`/`bind`/`listen`) + Landlock.
//! - Per-handle ACL credit tracking, atomic PDU enqueue with signaling headroom, `biased;` HCI event
//!   priority, hardware CVSD S16LE PCM pass-through (`0x0060`), and clean exit on USB disconnect.

use anyhow::{Context, Result, anyhow, bail};
use clap::Parser;
use nexum_ble::ble_host::{
    BleHostConfig, BleUhidStatus, build_initial_status, import_bluez_bond_text,
    merge_imported_bond, read_existing_bond_store, run_ble_hid_host, save_bond_store,
};
use nexum_bt::firewall::BdAddr;
use nexum_bt::hci::{AIR_MODE_TRANSPARENT, ScoAltConfig};
use nexum_bt::intel::{InitOutcome, initialize_intel_bt};
use nexum_bt::sco_usb::ScoIsoTransport;
use nexum_bt::usb::{DEFAULT_PID, DEFAULT_VID, UsbBtTransport, UsbRxChannels};
use nexum_bthost::audio_ipc::{
    AudioPcmFrame, DEFAULT_AUDIO_SOCKET, STREAM_A2DP_STEREO_PCM, STREAM_HFP_DOWNLINK_PCM,
    STREAM_HFP_UPLINK_PCM, bind_audio_socket, encode_audio_frame, spawn_audio_server,
};
use nexum_bthost::avdtp::{
    AvdtpEvent, AvdtpSession, AvdtpState, NegotiatedCodec, RtpSbcPacketizer,
    clamp_sbc_config_for_mtu,
};
use nexum_bthost::avrcp::{AvrcpEvent, AvrcpSession};
use nexum_bthost::control::{
    BtHostRequest, BtHostResponse, BtHostStatus, ConnectedPeerSummary, ControlEnvelope,
    DEFAULT_BTHOST_CONTROL_SOCKET, PendingConfirmation, bind_control_socket, spawn_control_server,
};
use nexum_bthost::hci_bredr::{
    AclFlowControl, BredrHciEvent, EVT_LINK_KEY_NOTIFICATION, MIN_ENCRYPTION_KEY_SIZE,
    OP_ACCEPT_SYNC_CONN_REQ, OP_READ_BD_ADDR, OP_READ_BUFFER_SIZE, OP_RESET, OP_SETUP_SYNC_CONN,
    REASON_INSUFFICIENT_SECURITY, REASON_PAIRING_NOT_ALLOWED, REASON_REMOTE_USER_TERM,
    cmd_accept_connection, cmd_accept_sync_connection, cmd_auth_requested, cmd_create_connection,
    cmd_disconnect, cmd_io_cap_neg_reply, cmd_io_cap_reply, cmd_link_key_neg_reply,
    cmd_link_key_reply, cmd_pin_code_neg_reply, cmd_read_encryption_key_size,
    cmd_reject_connection, cmd_reject_sync_connection, cmd_set_conn_encryption,
    cmd_set_event_mask_all, cmd_setup_sync_connection, cmd_user_confirm_reply,
    cmd_write_class_of_device, cmd_write_le_host_support, cmd_write_local_name,
    cmd_write_page_timeout, cmd_write_scan_enable, cmd_write_secure_connections_host,
    cmd_write_simple_pairing_mode, cmd_write_voice_setting, fragment_acl_pdu, parse_bredr_event,
};
use nexum_bthost::hci_mux::{ClassicHciTx, spawn_hci_mux};
use nexum_bthost::hfp::{HfpAgSession, HfpCodec, HfpEvent};
use nexum_bthost::l2cap::{
    L2capEvent, L2capManager, L2capReassembler, PSM_AVCTP, PSM_AVDTP, PSM_RFCOMM, PSM_SDP,
    ProfilePolicy,
};
use nexum_bthost::rfcomm::{RfcommEvent, RfcommSession};
use nexum_bthost::sbc::{
    MSBC_SAMPLES_PER_FRAME, MsbcH2Decoder, MsbcH2Encoder, SampleFreq, SbcConfig, SbcEncoder,
};
use nexum_bthost::sdp::{
    UUID_HFP_HANDSFREE, build_service_search_attr_req, handle_sdp_request, is_sdp_server_request,
    parse_rfcomm_channel_from_sdp_rsp, sdp_response_tx_id,
};
use nexum_bthost::store::{
    DEFAULT_STORE_PATH, DeviceStore, PairedClassicDevice, encode_hex_16, import_bluez_classic_ini,
    is_safe_ssp_link_key_type, is_secure_connections_key_type,
};
use nexum_sandbox::{
    LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp, harden_process_dumpable,
};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::{broadcast, mpsc};
use tracing::{debug, info, trace, warn};
use zeroize::Zeroize;

const DEFAULT_BLE_BONDS_PATH: &str = "/var/lib/nexum-bthost/ble-bonds.json";
const MAX_ACTIVE_PEERS: usize = 4;
const MAX_PENDING_INBOUND: usize = 16;
const MAX_QUEUED_ACL_FRAGS: usize = 128;
const MAX_QUEUED_MEDIA_FRAGS: usize = 96; // Reserves 32 slots strictly for signaling/control PDUs!
const MAX_PCM_ACCUM_SAMPLES: usize = 4096;
const MAX_SCO_PCM_ACCUM_SAMPLES: usize = 960;

#[derive(Parser, Debug)]
#[command(
    name = "nexum-bthost",
    about = "Zero-bluetooth.ko pure-Rust Dual-Mode Bluetooth Host (BR/EDR A2DP/AVRCP/HFP + BLE HID /dev/uhid)"
)]
struct Args {
    /// Path to 0600 JSON paired Classic BR/EDR device & SSP link-key store
    #[arg(long, default_value = DEFAULT_STORE_PATH)]
    store: PathBuf,

    /// Path to optional 0600 JSON BLE HID bond store (if present, enables unified BLE HID over /dev/uhid!)
    #[arg(long, default_value = DEFAULT_BLE_BONDS_PATH)]
    ble_bonds: PathBuf,

    /// Import an existing BlueZ Classic `[LinkKey]` file (`/var/lib/bluetooth/<ADAPTER>/<PEER>/info`) and exit
    #[arg(long)]
    import_bluez: Option<PathBuf>,

    /// Import an existing BlueZ BLE LE Secure Connections bond (`/var/lib/bluetooth/<ADAPTER>/<PEER>/info`) into `--ble-bonds` and exit
    #[arg(long)]
    import_bluez_ble: Option<PathBuf>,

    /// Path to Linux `/dev/uhid` for unified BLE HID peripherals
    #[arg(long, default_value = "/dev/uhid")]
    uhid_path: PathBuf,

    /// Allow BLE HID Report Maps declaring Keyboard/Keypad/System Control usages (blocked by default)
    #[arg(long)]
    allow_keyboard: bool,

    /// Target peer BD_ADDR (optional hint for `--import-bluez*`, or auto-connect Classic target)
    #[arg(long, value_parser = BdAddr::parse)]
    target: Option<BdAddr>,

    /// Local Bluetooth adapter name advertised during pairing
    #[arg(long, default_value = "nexum-bthost")]
    name: String,

    /// `SO_PEERCRED`-authenticated control socket path
    #[arg(long, default_value = DEFAULT_BTHOST_CONTROL_SOCKET)]
    control_socket: PathBuf,

    /// `SO_PEERCRED`-authenticated PCM audio IPC socket path (for `nexum-audio-bridge`)
    #[arg(long, default_value = DEFAULT_AUDIO_SOCKET)]
    audio_socket: PathBuf,

    /// Additional UID authorized via `SO_PEERCRED` (UID 0 always allowed)
    #[arg(long)]
    control_uid: Option<u32>,

    /// USB Vendor ID (default 0x8087 = Intel)
    #[arg(long, default_value_t = DEFAULT_VID, value_parser = parse_u16)]
    vid: u16,

    /// USB Product ID (default 0x0026 = AX201 Bluetooth)
    #[arg(long, default_value_t = DEFAULT_PID, value_parser = parse_u16)]
    pid: u16,

    /// Optional USB topology port pin (e.g. `3-10`)
    #[arg(long)]
    usb_port: Option<String>,

    /// Firmware directory containing `intel/ibt-*.sfi(.zst)` and `.ddc(.zst)`
    #[arg(long, default_value = "/lib/firmware")]
    firmware_dir: PathBuf,

    /// Disable in-process Landlock + Seccomp (debugging only)
    #[arg(long)]
    no_sandbox: bool,

    /// Verbose logging (`-v`, `-vv`)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

fn parse_u16(s: &str) -> Result<u16, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u16::from_str_radix(hex, 16).map_err(|e| e.to_string())
    } else {
        s.parse::<u16>().map_err(|e| e.to_string())
    }
}

struct QueuedAclPdu {
    handle: u16,
    is_media: bool,
    frags: Vec<Vec<u8>>,
    next_idx: usize,
}

/// Whole-PDU ACL TX queue with reserved signaling headroom.
/// Never splits or evicts an already-started multi-fragment PDU.
#[derive(Default)]
struct AclTxQueue {
    pdus: VecDeque<QueuedAclPdu>,
    queued_frags: usize,
}

impl AclTxQueue {
    fn enqueue(&mut self, acl_handle: u16, l2cap_pdu: &[u8], max_acl_len: usize, is_media: bool) -> bool {
        let frags = fragment_acl_pdu(acl_handle, l2cap_pdu, max_acl_len);
        if frags.is_empty() {
            return true;
        }
        let limit = if is_media {
            MAX_QUEUED_MEDIA_FRAGS
        } else {
            MAX_QUEUED_ACL_FRAGS
        };
        if self.queued_frags + frags.len() > limit {
            if !is_media {
                // Only evict WHOLE untouched media PDUs (`next_idx == 0`) so in-flight PDUs stay intact!
                while self.queued_frags + frags.len() > MAX_QUEUED_ACL_FRAGS {
                    if let Some(pos) = self
                        .pdus
                        .iter()
                        .position(|p| p.is_media && p.next_idx == 0)
                    {
                        if let Some(removed) = self.pdus.remove(pos) {
                            self.queued_frags = self.queued_frags.saturating_sub(removed.frags.len());
                        }
                    } else {
                        break;
                    }
                }
            }
            if self.queued_frags + frags.len() > limit {
                return false;
            }
        }
        self.queued_frags += frags.len();
        self.pdus.push_back(QueuedAclPdu {
            handle: acl_handle & 0x0fff,
            is_media,
            frags,
            next_idx: 0,
        });
        true
    }

    fn purge_handle(&mut self, acl_handle: u16) {
        let h = acl_handle & 0x0fff;
        self.pdus.retain(|p| p.handle != h);
        self.queued_frags = self
            .pdus
            .iter()
            .map(|p| p.frags.len().saturating_sub(p.next_idx))
            .sum();
    }

    fn front_handle(&self) -> Option<u16> {
        self.pdus.front().map(|p| p.handle)
    }

    fn pop_next_frag(&mut self) -> Option<(u16, Vec<u8>)> {
        while let Some(front) = self.pdus.front_mut() {
            if front.next_idx < front.frags.len() {
                let h = front.handle;
                let pkt = std::mem::take(&mut front.frags[front.next_idx]);
                front.next_idx += 1;
                self.queued_frags = self.queued_frags.saturating_sub(1);
                if front.next_idx >= front.frags.len() {
                    self.pdus.pop_front();
                }
                return Some((h, pkt));
            }
            self.pdus.pop_front();
        }
        None
    }
}

struct PeerContext {
    addr: BdAddr,
    name: String,
    acl_handle: u16,
    outbound: bool,
    outbound_profiles_initiated: bool,
    authenticated: bool,
    cipher_verified: bool,
    disconnecting: bool,
    expected_sc: bool,
    ssp_active: bool,
    ssp_user_confirmed: bool,
    allow_hfp: bool,
    encrypted: bool,
    encryption_key_size: u8,
    reasm: L2capReassembler,
    l2cap: L2capManager,
    avdtp: AvdtpSession,
    avrcp: AvrcpSession,
    rfcomm: RfcommSession,
    hfp: HfpAgSession,
    pending_avdtp_sig_cid: Option<u16>,
    pending_avdtp_media_cid: Option<u16>,
    sdp_local_cid: Option<u16>,
    pending_sdp_tx_id: Option<u16>,
    pending_hfp_channel: Option<u8>,
    sbc_encoder: Option<SbcEncoder>,
    rtp: RtpSbcPacketizer,
    pcm_accum: Vec<i16>,
    resample_prev: Option<[i16; 2]>,
    resample_phase: f64,
}

impl PeerContext {
    fn new(
        addr: BdAddr,
        name: String,
        acl_handle: u16,
        outbound: bool,
        expected_sc: bool,
        policy: ProfilePolicy,
    ) -> Self {
        Self {
            addr,
            name,
            acl_handle,
            outbound,
            outbound_profiles_initiated: false,
            authenticated: false,
            cipher_verified: false,
            disconnecting: false,
            expected_sc,
            ssp_active: false,
            ssp_user_confirmed: false,
            allow_hfp: policy.allow_hfp,
            encrypted: false,
            encryption_key_size: 0,
            reasm: L2capReassembler::new(),
            l2cap: L2capManager::new(policy),
            avdtp: AvdtpSession::new(),
            avrcp: AvrcpSession::new(),
            rfcomm: RfcommSession::new(false),
            hfp: HfpAgSession::new(),
            pending_avdtp_sig_cid: None,
            pending_avdtp_media_cid: None,
            sdp_local_cid: None,
            pending_sdp_tx_id: None,
            pending_hfp_channel: None,
            sbc_encoder: None,
            rtp: RtpSbcPacketizer::new(0x4E58_0000 | (acl_handle as u32)),
            pcm_accum: Vec::with_capacity(512),
            resample_prev: None,
            resample_phase: 0.0,
        }
    }

    fn revoke_security(&mut self) {
        self.ssp_active = false;
        self.ssp_user_confirmed = false;
        self.authenticated = false;
        self.cipher_verified = false;
        self.encrypted = false;
        self.l2cap.encrypted_and_verified = false;
        self.disconnecting = true;
        self.sbc_encoder = None;
        self.pcm_accum.clear();
        self.resample_prev = None;
    }

    fn is_secure(&self) -> bool {
        !self.disconnecting
            && self.authenticated
            && self.cipher_verified
            && self.encrypted
            && self.l2cap.encrypted_and_verified
    }

    fn summary(&self, sco_active: bool) -> ConnectedPeerSummary {
        let active_codec = self.avdtp.negotiated.map(|c| match c {
            NegotiatedCodec::Sbc(s) => format!("SBC {}Hz BP{}", s.freq.hz(), s.bitpool),
            NegotiatedCodec::Aac { sample_rate, .. } => format!("AAC {sample_rate}Hz"),
            NegotiatedCodec::Ldac { sample_rate } => format!("LDAC {sample_rate}Hz"),
        });
        ConnectedPeerSummary {
            addr: self.addr.to_string(),
            name: self.name.clone(),
            acl_handle: self.acl_handle,
            authenticated: self.authenticated,
            encrypted: self.encrypted,
            encryption_key_size: self.encryption_key_size,
            avdtp_state: format!("{:?}", self.avdtp.state),
            active_codec,
            advertised_codecs: self
                .avdtp
                .advertised_codecs
                .iter()
                .map(|s| s.to_string())
                .collect(),
            avrcp_volume_pct: ((self.avrcp.volume_127 as u16 * 100) / 127) as u8,
            hfp_slc_ready: self.hfp.slc_ready,
            hfp_codec: self.hfp.slc_ready.then(|| match self.hfp.selected_codec {
                HfpCodec::Msbc => "mSBC 16kHz".into(),
                HfpCodec::Cvsd => "CVSD 8kHz".into(),
            }),
            sco_active,
            battery_pct: self.hfp.battery_pct,
        }
    }
}

struct ActiveSco {
    sco_handle: u16,
    peer_addr: BdAddr,
    msbc: bool,
    tx_pkt_len: usize,
    msbc_enc: MsbcH2Encoder,
    msbc_dec: MsbcH2Decoder,
    tx_pcm_accum: Vec<i16>,
    prev_cvsd_rx_sample: i16,
}

/// How long a pairing confirmation waits for the user before it is rejected.
const PAIRING_CONFIRM_TIMEOUT: Duration = Duration::from_secs(30);
const IO_CAP_DISPLAY_ONLY: u8 = 0x00;
const IO_CAP_DISPLAY_YES_NO: u8 = 0x01;
const IO_CAP_KEYBOARD_ONLY: u8 = 0x02;
const IO_CAP_NO_INPUT_NO_OUTPUT: u8 = 0x03;
/// MITM protection required + General Bonding.
const AUTH_REQ_MITM_GENERAL_BONDING: u8 = 0x05;

struct PendingConfirm {
    confirm_id: u64,
    addr: BdAddr,
    numeric_value: u32,
    remote_io_cap: Option<u8>,
    deadline: Instant,
}

struct HostState {
    store_path: PathBuf,
    store: DeviceStore,
    local_bd_addr: String,
    usb_port: String,
    pairing_until: Option<Instant>,
    /// The single device the open pairing window is bound to.
    pairing_target: Option<BdAddr>,
    /// The single A2DP sink that receives desktop audio (never fanned out to every streaming peer).
    /// Set by a local `Connect`; otherwise claimed by the first secure streaming peer.
    audio_sink: Option<BdAddr>,
    /// Remote SSP IO capabilities from IO_Capability_Response, per address (pairing attempts only).
    remote_io_cap: HashMap<BdAddr, u8>,
    /// Monotonic confirmation ID bound into `ConfirmPairing` to block TOCTOU code swaps.
    next_confirm_id: u64,
    /// SSP User Confirmation held until the user accepts/rejects it (or it times out).
    pending_confirm: Option<PendingConfirm>,
    outbound_pending: HashMap<BdAddr, Instant>,
    inbound_accepted: HashMap<BdAddr, Instant>,
    peers: HashMap<u16, PeerContext>,
    flow: AclFlowControl,
    tx_queue: AclTxQueue,
    active_sco: Option<ActiveSco>,
    pending_sco_until: Option<Instant>,
    a2dp_frames_sent: u64,
    sco_frames_tx: u64,
    sco_frames_rx: u64,
    rejected_unencrypted: u64,
    rejected_knob: u64,
    landlock_abi: u32,
    seccomp_active: bool,
    ble_status: Option<Arc<std::sync::Mutex<BleUhidStatus>>>,
}

impl HostState {
    fn pairing_open(&self) -> bool {
        self.pairing_until.is_some_and(|t| Instant::now() < t)
    }

    /// Pairing is only ever open for the one address the user named in `OpenPairing`.
    fn pairing_open_for(&self, addr: BdAddr) -> bool {
        self.pairing_open() && self.pairing_target == Some(addr)
    }

    fn close_pairing(&mut self) {
        self.pairing_until = None;
        self.pairing_target = None;
        self.pending_confirm = None;
        self.remote_io_cap.clear();
    }

    /// Unauthenticated SSP keys (0x04/0x07) are only acceptable when the remote device cannot
    /// do MITM-protected pairing (NoInputNoOutput or DisplayOnly). If it could, getting an
    /// unauthenticated key means the exchange was downgraded to Just Works.
    fn key_type_acceptable_for(&self, addr: BdAddr, key_type: u8) -> bool {
        match key_type {
            0x05 | 0x08 => true,
            0x04 | 0x07 => matches!(
                self.remote_io_cap.get(&addr),
                Some(&IO_CAP_NO_INPUT_NO_OUTPUT) | Some(&IO_CAP_DISPLAY_ONLY)
            ),
            _ => false,
        }
    }

    fn pairing_remaining_secs(&self) -> u64 {
        self.pairing_until
            .and_then(|t| t.checked_duration_since(Instant::now()))
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn sco_busy(&self) -> bool {
        self.active_sco.is_some() || self.pending_sco_until.is_some_and(|t| Instant::now() < t)
    }

    /// Atomically enqueue all ACL fragments for one L2CAP PDU (never partially truncates or splits a PDU!).
    /// Media frames respect `MAX_QUEUED_MEDIA_FRAGS` so signaling PDUs always keep reserved headroom.
    fn enqueue_l2cap_pdu(&mut self, acl_handle: u16, l2cap_pdu: &[u8], is_media: bool) {
        self.tx_queue
            .enqueue(acl_handle, l2cap_pdu, self.flow.max_acl_len, is_media);
    }

    fn purge_handle_tx(&mut self, acl_handle: u16) {
        self.tx_queue.purge_handle(acl_handle);
    }

    async fn flush_acl_tx(&mut self, usb: &ClassicHciTx) {
        while let Some(h) = self.tx_queue.front_handle() {
            if !self.flow.try_consume_for(h, 1) {
                break;
            }
            let Some((h, pkt)) = self.tx_queue.pop_next_frag() else {
                self.flow.complete_for(h, 1);
                break;
            };
            if let Err(e) = usb.send_bulk_out(&pkt).await {
                warn!(handle = h, err = %e, "USB Bulk OUT ACL send failed; dropping remaining queued fragments for handle");
                self.flow.complete_for(h, 1);
                self.purge_handle_tx(h);
                break;
            }
        }
    }

    async fn teardown_peer_sco(&mut self, addr: BdAddr, usb: &ClassicHciTx, sco_opt: Option<&ScoIsoTransport>) {
        if let Some(sco) = &self.active_sco
            && sco.peer_addr == addr
        {
            let h = sco.sco_handle;
            self.active_sco = None;
            let _ = usb
                .send_hci_command(&cmd_disconnect(h, REASON_INSUFFICIENT_SECURITY))
                .await;
            if let Some(iso) = sco_opt {
                let _ = iso.set_alt(ScoAltConfig::IDLE).await;
            }
        }
    }

    fn status_snapshot(&self) -> BtHostStatus {
        let sco_peer = self.active_sco.as_ref().map(|s| s.peer_addr);
        let ble_devices = self
            .ble_status
            .as_ref()
            .and_then(|m| m.lock().ok())
            .map(|s| s.devices.clone())
            .unwrap_or_default();
        BtHostStatus {
            local_bd_addr: self.local_bd_addr.clone(),
            usb_port: self.usb_port.clone(),
            pairing_remaining_secs: self.pairing_remaining_secs(),
            pairing_target: self
                .pairing_open()
                .then(|| self.pairing_target.map(|a| a.to_string()))
                .flatten(),
            pending_confirmation: self.pending_confirm.as_ref().map(|p| PendingConfirmation {
                confirm_id: p.confirm_id,
                addr: p.addr.to_string(),
                numeric_value: p.numeric_value,
                remote_has_display: p.remote_io_cap == Some(IO_CAP_DISPLAY_YES_NO),
                expires_in_secs: p.deadline.saturating_duration_since(Instant::now()).as_secs(),
            }),
            paired_devices: self
                .store
                .devices
                .iter()
                .map(|d| format!("{} ({})", d.addr, d.name))
                .collect(),
            connected_peers: self
                .peers
                .values()
                .map(|p| p.summary(sco_peer == Some(p.addr)))
                .collect(),
            ble_devices,
            a2dp_frames_sent: self.a2dp_frames_sent,
            sco_frames_tx: self.sco_frames_tx,
            sco_frames_rx: self.sco_frames_rx,
            rejected_unencrypted: self.rejected_unencrypted,
            rejected_knob: self.rejected_knob,
            landlock_abi: self.landlock_abi,
            seccomp_active: self.seccomp_active,
        }
    }
}

fn validate_sandbox_dir(p: &Path) -> Result<()> {
    let forbidden = [Path::new("/"), Path::new("/tmp"), Path::new("/run"), Path::new("/var")];
    if forbidden.contains(&p) {
        bail!(
            "Refusing overly broad shared directory '{}' as Landlock ReadWrite path; use a dedicated subdirectory",
            p.display()
        );
    }
    Ok(())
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

    if let Some(bluez_path) = &args.import_bluez {
        let mut ini = std::fs::read_to_string(bluez_path)
            .with_context(|| format!("Failed reading BlueZ info file {}", bluez_path.display()))?;
        let mac = args
            .target
            .or_else(|| {
                bluez_path
                    .parent()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .and_then(|s| BdAddr::parse(s).ok())
            })
            .ok_or_else(|| anyhow!("Could not infer MAC from BlueZ path — pass --target MAC"))?;
        let dev_res = import_bluez_classic_ini(&ini, mac);
        ini.zeroize();
        let dev = dev_res?;
        let mut store = DeviceStore::load(&args.store)?;
        store.upsert(dev.clone())?;
        store.save(&args.store)?;
        info!(
            addr = %dev.addr,
            name = %dev.name,
            key_type = dev.key_type,
            store = %args.store.display(),
            "Imported BlueZ Classic SSP LinkKey into nexum-bthost!"
        );
        return Ok(());
    }

    if let Some(bluez_ble_path) = &args.import_bluez_ble {
        let mut ini = std::fs::read_to_string(bluez_ble_path).with_context(|| {
            format!(
                "Failed reading BlueZ BLE info file {}",
                bluez_ble_path.display()
            )
        })?;
        let inferred_mac = args.target.or_else(|| {
            bluez_ble_path
                .parent()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .and_then(|s| BdAddr::parse(s).ok())
        });
        let imported_res = import_bluez_bond_text(&ini, inferred_mac);
        ini.zeroize();
        let imported = imported_res?;
        let existing = match read_existing_bond_store(&args.ble_bonds) {
            Ok(s) => Some(s),
            Err(e) => {
                let is_not_found = e.chain().any(|cause| {
                    cause
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|ioe| ioe.kind() == std::io::ErrorKind::NotFound)
                });
                if is_not_found {
                    None
                } else {
                    return Err(e).with_context(|| {
                        format!(
                            "Refusing to overwrite existing unreadable BLE bond store {}",
                            args.ble_bonds.display()
                        )
                    });
                }
            }
        };
        let store = merge_imported_bond(existing, imported, args.allow_keyboard)?;
        save_bond_store(&args.ble_bonds, &store)?;
        info!(
            ble_devices = store.devices.len(),
            allow_keyboard = args.allow_keyboard,
            ble_bonds = %args.ble_bonds.display(),
            "Imported BlueZ LE Secure Connections bond into nexum-bthost!"
        );
        return Ok(());
    }

    // Ensure dedicated store parent dir exists (0700) BEFORE Landlock!
    if let Some(parent) = args.store.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }

    let store = DeviceStore::load(&args.store)?;
    let ble_bond_store = match read_existing_bond_store(&args.ble_bonds) {
        Ok(bs) if !bs.devices.is_empty() && !bs.bonds.is_empty() => {
            info!(
                ble_devices = bs.devices.len(),
                ble_bonds = %args.ble_bonds.display(),
                "Loaded unified BLE HID bond store (dual-mode BR/EDR + BLE HID active!)"
            );
            Some(bs)
        }
        Ok(_) => {
            debug!(ble_bonds = %args.ble_bonds.display(), "BLE bond store has no bonded devices; running Classic BR/EDR only");
            None
        }
        Err(e) => {
            if args.ble_bonds.exists() {
                warn!(err = %e, ble_bonds = %args.ble_bonds.display(), "Ignoring unreadable/invalid BLE bond store; running Classic BR/EDR only");
            }
            None
        }
    };
    let ble_enabled = ble_bond_store.is_some();

    info!(
        paired_classic = store.devices.len(),
        ble_hid_enabled = ble_enabled,
        store = %args.store.display(),
        "Starting nexum-bthost (zero-bluetooth.ko Dual-Mode Bluetooth Host)"
    );

    let (usb, mut rx) = open_and_initialize(&args).await?;
    let (bus, addr) = usb.usb_location();
    let usb_port = usb.port_id().to_string();

    let (sco_opt, mut sco_rx) = match ScoIsoTransport::open(bus, addr) {
        Ok((t, r)) => {
            info!(bus, addr, "Opened AX201 USB Isochronous Interface 1 for HFP voice");
            (Some(t), Some(r))
        }
        Err(e) => {
            warn!(err = %e, "USB Isochronous Interface 1 unavailable (A2DP stereo audio unaffected)");
            (None, None)
        }
    };

    let std_ctrl = bind_control_socket(&args.control_socket, args.control_uid.is_some())?;
    let std_audio = bind_audio_socket(&args.audio_socket, args.control_uid.is_some())?;

    let mut landlock_abi = 0u32;
    let mut seccomp_active = false;
    if !args.no_sandbox {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> = Vec::new();
        for p_opt in [
            args.control_socket.parent(),
            args.audio_socket.parent(),
            args.store.parent(),
            ble_enabled
                .then(|| args.ble_bonds.parent())
                .flatten(),
        ] {
            if let Some(p) = p_opt
                && !p.as_os_str().is_empty()
            {
                validate_sandbox_dir(p)?;
                if !ll_paths.iter().any(|(x, _)| *x == p) {
                    ll_paths.push((p, LandlockAccess::ReadWrite));
                }
            }
        }
        if ble_enabled {
            ll_paths.push((&args.uhid_path, LandlockAccess::ReadWrite));
        }
        landlock_abi = apply_landlock(&ll_paths)?;
        // Dedicated BtHost profile kills chmod* + socket/connect/bind/listen!
        apply_seccomp(SeccompProfile::BtHost)?;
        seccomp_active = true;
        info!(
            landlock_abi,
            seccomp = true,
            ble_uhid = ble_enabled,
            "nexum-bthost confined with Landlock + SeccompProfile::BtHost"
        );
    }

    let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<ControlEnvelope>(32);
    let ctrl_task = spawn_control_server(std_ctrl, args.control_uid, ctrl_tx)?;

    let (pcm_in_tx, mut pcm_in_rx) = mpsc::channel::<AudioPcmFrame>(64);
    let (mic_out_tx, _) = broadcast::channel::<Vec<u8>>(64);
    let audio_task = spawn_audio_server(std_audio, args.control_uid, pcm_in_tx, mic_out_tx.clone())?;

    // Pace BR/EDR (+ LE Host Support when BLE HID enabled) controller initialization commands.
    // Start with a single clean HCI_Reset so no stale LE scan/connect/resolving-list state remains!
    let mut local_bd_addr = "00:00:00:00:00:00".to_string();
    let mut flow = AclFlowControl::default();
    let mut init_cmds = vec![
        nexum_bt::hci::build_command(OP_RESET, &[]),
        cmd_set_event_mask_all(),
        cmd_write_simple_pairing_mode(true),
        cmd_write_secure_connections_host(true),
    ];
    if ble_enabled {
        init_cmds.push(cmd_write_le_host_support(true));
    }
    init_cmds.extend([
        cmd_write_class_of_device([0x0C, 0x01, 0x0C]),
        cmd_write_local_name(&args.name),
        cmd_write_page_timeout(0x2000),
        cmd_write_voice_setting(0x0060),
        cmd_write_scan_enable(0x02),
        nexum_bt::hci::build_command(OP_READ_BUFFER_SIZE, &[]),
        nexum_bt::hci::build_command(OP_READ_BD_ADDR, &[]),
    ]);
    for cmd in init_cmds {
        let opcode = u16::from_le_bytes([cmd[0], cmd[1]]);
        usb.send_hci_command(&cmd).await?;
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(evt_bytes) = rx.events.recv().await {
                if let Some(evt) = parse_bredr_event(&evt_bytes) {
                    match evt {
                        BredrHciEvent::ReadBufferSizeComplete {
                            status: 0,
                            acl_pkt_len,
                            acl_num_pkts,
                            ..
                        } if opcode == OP_READ_BUFFER_SIZE => {
                            flow.configure(acl_pkt_len, acl_num_pkts);
                            break;
                        }
                        BredrHciEvent::ReadBdAddrComplete { status: 0, addr }
                            if opcode == OP_READ_BD_ADDR =>
                        {
                            local_bd_addr = addr.to_string();
                            break;
                        }
                        BredrHciEvent::CommandComplete { opcode: op, .. } if op == opcode => break,
                        _ => {}
                    }
                }
            }
        })
        .await;
    }

    info!(
        bd_addr = %local_bd_addr,
        acl_pkt_len = flow.max_acl_len,
        acl_credits = flow.total_credits,
        ble_hid = ble_enabled,
        "Intel AX201 dual-mode controller initialized"
    );

    // Spawn dual-mode HCI Multiplexer (serializes Control EP0 commands & demuxes Classic vs BLE handles)
    let (hci_tx, mut hci_rx, ble_transport_opt, mux_task) = spawn_hci_mux(usb, rx, ble_enabled);

    // Spawn dedicated BLE HID thread (`trouble-host` + `/dev/uhid`) inheriting Landlock + Seccomp!
    let (ble_shutdown_tx, ble_shutdown_rx) = tokio::sync::watch::channel(false);
    let mut ble_thread: Option<std::thread::JoinHandle<()>> = None;
    let ble_status_shared = if let (Some(ble_store), Some(ble_transport)) =
        (ble_bond_store, ble_transport_opt)
    {
        let ble_cfg = BleHostConfig {
            bond_file: args.ble_bonds.clone(),
            uhid_path: args.uhid_path.clone(),
            status_file: None,
            usb_port: usb_port.clone(),
            pair: false,
            pair_target: None,
            allow_keyboard: args.allow_keyboard,
        };
        let init_ble = build_initial_status(&ble_store, &ble_cfg).unwrap_or_default();
        let shared = Arc::new(std::sync::Mutex::new(init_ble));
        let shared_clone = Arc::clone(&shared);
        let handle = std::thread::Builder::new()
            .name("nexum-ble-hid".into())
            .spawn(move || {
                match tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                {
                    Ok(rt) => {
                        // Run inside a LocalSet spawned task so Tokio uses its single-vtable task
                        // Waker (avoids rust-lang/rust#66281 will_wake=false spin in embassy-time's
                        // generic-queue-8 when polled directly under current_thread::block_on!).
                        let local = tokio::task::LocalSet::new();
                        let res = rt.block_on(local.run_until(async move {
                            let jh = tokio::task::spawn_local(run_ble_hid_host(
                                ble_transport,
                                ble_store,
                                ble_cfg,
                                Some(shared_clone),
                                ble_shutdown_rx,
                            ));
                            match jh.await {
                                Ok(r) => r,
                                Err(e) => Err(anyhow!("BLE HID task panicked/cancelled: {e}")),
                            }
                        }));
                        if let Err(e) = res {
                            warn!(err = %e, "Unified BLE HID subsystem exited with error");
                        }
                    }
                    Err(e) => {
                        warn!(err = %e, "Failed building Tokio runtime for BLE HID thread");
                    }
                }
            })
            .context("Failed spawning unified BLE HID worker thread")?;
        ble_thread = Some(handle);
        Some(shared)
    } else {
        None
    };

    let mut state = HostState {
        store_path: args.store.clone(),
        store,
        local_bd_addr,
        usb_port,
        pairing_until: None,
        pairing_target: None,
        audio_sink: None,
        remote_io_cap: HashMap::new(),
        next_confirm_id: 1,
        pending_confirm: None,
        outbound_pending: HashMap::new(),
        inbound_accepted: HashMap::new(),
        peers: HashMap::new(),
        flow,
        tx_queue: AclTxQueue::default(),
        active_sco: None,
        pending_sco_until: None,
        a2dp_frames_sent: 0,
        sco_frames_tx: 0,
        sco_frames_rx: 0,
        rejected_unencrypted: 0,
        rejected_knob: 0,
        landlock_abi,
        seccomp_active,
        ble_status: ble_status_shared,
    };

    if let Some(target_mac) = args.target {
        if state.store.find_by_addr(target_mac).is_some() {
            info!(%target_mac, "Initiating BR/EDR connection to paired --target");
            state.outbound_pending.insert(target_mac, Instant::now());
            let _ = hci_tx.send_hci_command(&cmd_create_connection(target_mac)).await;
        } else {
            warn!(%target_mac, "--target is not paired in store; open pairing window first");
        }
    }

    let mut tick = tokio::time::interval(Duration::from_secs(1));
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut usb_disconnected = false;

    loop {
        if hci_rx.events_lost.swap(false, std::sync::atomic::Ordering::AcqRel) {
            fail_closed_after_event_loss(&mut state, &hci_tx, sco_opt.as_ref()).await;
        }
        // `biased;` prioritizes HCI Events (encryption/disconnect/credits) strictly over ACL RX!
        tokio::select! {
            biased;

            _ = tokio::signal::ctrl_c() => {
                info!("SIGINT received; shutting down nexum-bthost");
                break;
            }
            _ = sigterm.recv() => {
                info!("SIGTERM received; shutting down nexum-bthost");
                break;
            }
            evt_opt = hci_rx.events.recv() => {
                let Some(mut evt_bytes) = evt_opt else {
                    warn!("USB Interrupt IN event channel closed (controller reset/unplugged)");
                    usb_disconnected = true;
                    break;
                };
                let parsed = parse_bredr_event(&evt_bytes);
                if evt_bytes.first() == Some(&EVT_LINK_KEY_NOTIFICATION) {
                    evt_bytes.zeroize();
                }
                if let Some(evt) = parsed {
                    handle_hci_event(&mut state, &hci_tx, sco_opt.as_ref(), evt).await;
                    state.flush_acl_tx(&hci_tx).await;
                }
                if hci_rx.events_lost.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    fail_closed_after_event_loss(&mut state, &hci_tx, sco_opt.as_ref()).await;
                }
            }
            acl_opt = hci_rx.acl.recv() => {
                let Some(acl_bytes) = acl_opt else {
                    warn!("USB Bulk IN ACL channel closed (controller reset/unplugged)");
                    usb_disconnected = true;
                    break;
                };
                // Drain any pending HCI events first so EncryptionChange/DisconnectionComplete never lag behind ACL!
                while let Ok(mut evt_bytes) = hci_rx.events.try_recv() {
                    let parsed = parse_bredr_event(&evt_bytes);
                    if evt_bytes.first() == Some(&EVT_LINK_KEY_NOTIFICATION) {
                        evt_bytes.zeroize();
                    }
                    if let Some(evt) = parsed {
                        handle_hci_event(&mut state, &hci_tx, sco_opt.as_ref(), evt).await;
                    }
                }
                if hci_rx.events_lost.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    fail_closed_after_event_loss(&mut state, &hci_tx, sco_opt.as_ref()).await;
                    continue;
                }
                handle_acl_rx(&mut state, &hci_tx, &acl_bytes).await;
                state.flush_acl_tx(&hci_tx).await;
            }
            sco_frame_opt = recv_optional(&mut sco_rx) => {
                match sco_frame_opt {
                    Some(sco_frame) => handle_sco_rx(&mut state, &mic_out_tx, &sco_frame),
                    None => {
                        warn!("USB Isochronous SCO RX channel closed; disabling HFP voice RX");
                        sco_rx = None;
                    }
                }
            }
            Some(pcm_frame) = pcm_in_rx.recv() => {
                handle_audio_in(&mut state, sco_opt.as_ref(), pcm_frame).await;
                state.flush_acl_tx(&hci_tx).await;
            }
            Some(env) = ctrl_rx.recv() => {
                let resp = handle_control_request(&mut state, &hci_tx, sco_opt.as_ref(), env.request).await;
                let _ = env.reply.send(resp);
                state.flush_acl_tx(&hci_tx).await;
            }
            _ = tick.tick() => {
                if let Some(p) = state.pending_confirm.take_if(|p| Instant::now() >= p.deadline) {
                    warn!(addr = %p.addr, "SSP pairing confirmation timed out — rejecting");
                    let _ = hci_tx.send_hci_command(&cmd_user_confirm_reply(p.addr, false)).await;
                }
                if hci_rx.events_lost.swap(false, std::sync::atomic::Ordering::AcqRel) {
                    fail_closed_after_event_loss(&mut state, &hci_tx, sco_opt.as_ref()).await;
                }
                if let Some(until) = state.pairing_until
                    && Instant::now() >= until
                {
                    state.close_pairing();
                    let _ = hci_tx.send_hci_command(&cmd_write_scan_enable(0x02)).await;
                    info!("Pairing window expired; disabled inquiry scan (allowlist locked)");
                }
                if let Some(until) = state.pending_sco_until
                    && Instant::now() >= until
                {
                    state.pending_sco_until = None;
                }
                state.outbound_pending.retain(|_, ts| ts.elapsed() < Duration::from_secs(20));
                state.inbound_accepted.retain(|_, ts| ts.elapsed() < Duration::from_secs(20));
            }
        }
    }

    let _ = ble_shutdown_tx.send(true);
    // Clean stop (e.g. "Bluetooth off"): actually take the radio off the air. Without a host the
    // controller would otherwise stay page-scannable and keep existing (BLE/ACL) links up.
    // Write_Scan_Enable(0) stops being connectable/discoverable; HCI_Reset drops every link and
    // stops all scanning/advertising. Give the mux a moment to send both before tearing down.
    if !usb_disconnected {
        info!("Quiescing Bluetooth controller (scan off + HCI_Reset) before exit");
        let _ = hci_tx.send_hci_command(&cmd_write_scan_enable(0x00)).await;
        let _ = hci_tx
            .send_hci_command(&nexum_bt::hci::build_command(OP_RESET, &[]))
            .await;
        tokio::time::sleep(Duration::from_millis(800)).await;
    }
    mux_task.abort();
    let _ = mux_task.await;
    if let Some(t) = ble_thread {
        let _ = t.join();
    }
    if let Some(sco) = sco_opt {
        sco.shutdown().await;
    }
    ctrl_task.abort();
    audio_task.abort();
    let _ = std::fs::remove_file(&args.control_socket);
    let _ = std::fs::remove_file(&args.audio_socket);
    if usb_disconnected {
        bail!("USB Bluetooth controller disconnected; exiting so systemd can restart cleanly");
    }
    Ok(())
}

async fn recv_optional(opt: &mut Option<mpsc::Receiver<Vec<u8>>>) -> Option<Vec<u8>> {
    match opt {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

async fn handle_hci_event(
    state: &mut HostState,
    usb: &ClassicHciTx,
    sco_opt: Option<&ScoIsoTransport>,
    evt: BredrHciEvent,
) {
    match evt {
        BredrHciEvent::ReadBufferSizeComplete {
            status: 0,
            acl_pkt_len,
            acl_num_pkts,
            ..
        } => {
            state.flow.configure(acl_pkt_len, acl_num_pkts);
        }
        BredrHciEvent::ReadBdAddrComplete { status: 0, addr } => {
            state.local_bd_addr = addr.to_string();
        }
        BredrHciEvent::ConnectionRequest { addr, link_type, .. } => {
            if link_type == 0x01 {
                state
                    .inbound_accepted
                    .retain(|_, ts| ts.elapsed() < Duration::from_secs(20));
                let allowed = state.store.find_by_addr(addr).is_some() || state.pairing_open_for(addr);
                let already_connected = state.peers.values().any(|p| p.addr == addr);
                let pending_ok = state.inbound_accepted.contains_key(&addr)
                    || state.inbound_accepted.len() < MAX_PENDING_INBOUND;
                if allowed
                    && !already_connected
                    && state.peers.len() < MAX_ACTIVE_PEERS
                    && pending_ok
                {
                    info!(%addr, "Accepting BR/EDR ACL connection request");
                    state.inbound_accepted.insert(addr, Instant::now());
                    let _ = usb.send_hci_command(&cmd_accept_connection(addr, true)).await;
                } else {
                    warn!(%addr, "Rejecting unallowlisted/duplicate BR/EDR ACL connection request");
                    let _ = usb.send_hci_command(&cmd_reject_connection(addr, 0x0d)).await;
                }
            } else {
                // Inbound eSCO/SCO request: require authenticated + encrypted + KNOB-verified + HFP SLC + allow_hfp + no active SCO!
                let peer_msbc = (!state.sco_busy())
                    .then(|| {
                        state.peers.values().find_map(|p| {
                            (p.addr == addr && p.is_secure() && p.allow_hfp && p.hfp.slc_ready)
                                .then_some(p.hfp.selected_codec == HfpCodec::Msbc)
                        })
                    })
                    .flatten();
                if let Some(msbc) = peer_msbc {
                    info!(%addr, msbc, "Accepting HFP eSCO voice connection request");
                    state.pending_sco_until = Some(Instant::now() + Duration::from_secs(10));
                    let _ = usb.send_hci_command(&cmd_accept_sync_connection(addr, msbc)).await;
                } else {
                    warn!(%addr, "Rejecting unauthorized/busy SCO/eSCO connection request (0x042a)");
                    let _ = usb.send_hci_command(&cmd_reject_sync_connection(addr, 0x0d)).await;
                }
            }
        }
        BredrHciEvent::ConnectionComplete {
            status,
            handle,
            addr,
            link_type: 0x01,
            ..
        } => {
            if status != 0 {
                // On simultaneous page glare (both maps populated), clear only one side so the
                // surviving ConnectionComplete(status=0) preserves its true direction!
                if state.outbound_pending.remove(&addr).is_none() {
                    state.inbound_accepted.remove(&addr);
                }
                warn!(%addr, status, "BR/EDR ACL connection failed");
                return;
            }
            let was_inbound = state.inbound_accepted.remove(&addr).is_some();
            let was_outbound_pending = state.outbound_pending.remove(&addr).is_some();
            let was_outbound = !was_inbound && was_outbound_pending;
            let allowed_peer = state.store.find_by_addr(addr).is_some() || state.pairing_open_for(addr);
            if !allowed_peer
                || state.peers.len() >= MAX_ACTIVE_PEERS
                || state.peers.contains_key(&handle)
                || state.peers.values().any(|p| p.addr == addr)
            {
                warn!(%addr, handle, allowed_peer, "Rejecting unauthorized, duplicate, or over-limit BR/EDR ACL connection");
                let reason = if allowed_peer {
                    REASON_REMOTE_USER_TERM
                } else {
                    REASON_INSUFFICIENT_SECURITY
                };
                let _ = usb.send_hci_command(&cmd_disconnect(handle, reason)).await;
                return;
            }
            let stored = state.store.find_by_addr(addr);
            let (name, expected_sc, policy) = match stored {
                Some(d) => (
                    d.name.clone(),
                    is_secure_connections_key_type(d.key_type),
                    ProfilePolicy {
                        allow_a2dp: d.allow_a2dp,
                        allow_avrcp: d.allow_avrcp,
                        allow_hfp: d.allow_hfp,
                    },
                ),
                None => ("Bluetooth Audio".into(), false, ProfilePolicy::default()),
            };
            info!(%addr, handle, outbound = was_outbound, expected_sc, "BR/EDR ACL connected — requesting authentication");
            state.peers.insert(
                handle,
                PeerContext::new(addr, name, handle, was_outbound, expected_sc, policy),
            );
            let _ = usb.send_hci_command(&cmd_auth_requested(handle)).await;
        }
        BredrHciEvent::PinCodeRequest { addr } => {
            warn!(%addr, "SECURITY: Rejecting legacy PIN_Code_Request (SSP required)");
            let _ = usb.send_hci_command(&cmd_pin_code_neg_reply(addr)).await;
        }
        BredrHciEvent::LinkKeyRequest { addr } => {
            if let Some(dev) = state.store.find_by_addr(addr)
                && let Ok(key) = dev.link_key_bytes()
            {
                debug!(%addr, "Replying to Link_Key_Request from 0600 store");
                let cmd = cmd_link_key_reply(addr, &key);
                let _ = usb.send_hci_command(&cmd).await;
                return;
            }
            debug!(%addr, "No stored link key — sending Negative Reply");
            let _ = usb.send_hci_command(&cmd_link_key_neg_reply(addr)).await;
        }
        BredrHciEvent::IoCapabilityRequest { addr } => {
            let is_existing = state.store.find_by_addr(addr).is_some();
            if state.pairing_open_for(addr) && !is_existing {
                if let Some(p) = state
                    .peers
                    .values_mut()
                    .find(|p| p.addr == addr && !p.disconnecting)
                {
                    p.ssp_active = true;
                    p.ssp_user_confirmed = false;
                }
                info!(%addr, "SSP IO Capability Request during pairing window");
                // DisplayYesNo + MITM: the user confirms every pairing in the tray/CLI, and a
                // device with a display gets authenticated Numeric Comparison (not Just Works).
                let _ = usb
                    .send_hci_command(&cmd_io_cap_reply(
                        addr,
                        IO_CAP_DISPLAY_YES_NO,
                        AUTH_REQ_MITM_GENERAL_BONDING,
                    ))
                    .await;
            } else {
                warn!(%addr, is_existing, "Rejecting SSP pairing via IO_Capability_Request_Negative_Reply (0x0434)");
                let _ = usb
                    .send_hci_command(&cmd_io_cap_neg_reply(addr, REASON_PAIRING_NOT_ALLOWED))
                    .await;
            }
        }
        BredrHciEvent::UserConfirmationRequest {
            addr,
            numeric_value,
        } => {
            let allow = state.pairing_open_for(addr)
                && state.store.find_by_addr(addr).is_none()
                && state
                    .peers
                    .values()
                    .any(|p| p.addr == addr && p.ssp_active && !p.disconnecting);
            if !allow {
                for p in state.peers.values_mut().filter(|p| p.addr == addr) {
                    p.ssp_active = false;
                }
            }
            if !allow {
                info!(%addr, "Rejecting SSP User Confirmation Request (no pairing window for this device)");
                let _ = usb.send_hci_command(&cmd_user_confirm_reply(addr, false)).await;
                return;
            }
            // Never auto-confirm: hold the request until the user accepts it (ConfirmPairing).
            if let Some(prev) = state.pending_confirm.take()
                && prev.addr != addr
            {
                let _ = usb.send_hci_command(&cmd_user_confirm_reply(prev.addr, false)).await;
            }
            let remote_io_cap = state.remote_io_cap.get(&addr).copied();
            let confirm_id = state.next_confirm_id;
            state.next_confirm_id = state.next_confirm_id.wrapping_add(1).max(1);
            info!(%addr, confirm_id, ?remote_io_cap, "SSP pairing awaiting user confirmation");
            state.pending_confirm = Some(PendingConfirm {
                confirm_id,
                addr,
                numeric_value,
                remote_io_cap,
                deadline: Instant::now() + PAIRING_CONFIRM_TIMEOUT,
            });
        }
        BredrHciEvent::IoCapabilityResponse {
            addr,
            io_cap,
            oob_data_present,
            auth_req,
        } => {
            if state.pairing_open_for(addr) {
                // Reject OOB_Data_Present != 0 (would bypass UserConfirmationRequest with local r=0!),
                // KeyboardOnly (0x02, unsupported Passkey Entry), and reserved io_cap > 0x03 immediately.
                if oob_data_present != 0 || io_cap == IO_CAP_KEYBOARD_ONLY || io_cap > 0x03 {
                    warn!(
                        %addr,
                        io_cap,
                        oob_data_present,
                        auth_req,
                        "SECURITY: Rejecting peer SSP IO capability (OOB/KeyboardOnly bypass blocked) — disconnecting!"
                    );
                    let mut drop_handles = Vec::new();
                    for (&h, p) in &mut state.peers {
                        if p.addr == addr {
                            p.revoke_security();
                            drop_handles.push(h);
                        }
                    }
                    state.teardown_peer_sco(addr, usb, sco_opt).await;
                    for h in drop_handles {
                        state.purge_handle_tx(h);
                        let _ = usb
                            .send_hci_command(&cmd_disconnect(h, REASON_INSUFFICIENT_SECURITY))
                            .await;
                    }
                    return;
                }
                debug!(%addr, io_cap, auth_req, "Remote SSP IO capability");
                state.remote_io_cap.insert(addr, io_cap);
            }
        }
        BredrHciEvent::SimplePairingComplete { status, addr } => {
            if state.pending_confirm.as_ref().is_some_and(|p| p.addr == addr) {
                state.pending_confirm = None;
            }
            // Per Bluetooth Core Spec Vol 2 Part F §4.2.5, Simple_Pairing_Complete(0) arrives
            // BEFORE Link_Key_Notification(0x18). Only clear `ssp_active` on failure (`status != 0`);
            // on success, `LinkKeyNotification` validates the key and clears `ssp_active`.
            if status != 0 {
                let mut drop_handles = Vec::new();
                let unpaired = state.store.find_by_addr(addr).is_none();
                for (&h, p) in &mut state.peers {
                    if p.addr == addr {
                        p.ssp_active = false;
                        p.ssp_user_confirmed = false;
                        if unpaired {
                            p.revoke_security();
                            drop_handles.push(h);
                        }
                    }
                }
                warn!(%addr, status, "SSP Simple_Pairing_Complete failed");
                for h in drop_handles {
                    state.purge_handle_tx(h);
                    let _ = usb
                        .send_hci_command(&cmd_disconnect(h, REASON_INSUFFICIENT_SECURITY))
                        .await;
                }
                if unpaired {
                    state.teardown_peer_sco(addr, usb, sco_opt).await;
                }
            }
        }
        BredrHciEvent::LinkKeyNotification {
            addr,
            link_key,
            key_type,
        } => {
            let valid_session = state.pairing_open_for(addr)
                && state.store.find_by_addr(addr).is_none()
                && state.peers.values().any(|p| {
                    p.addr == addr && p.ssp_active && p.ssp_user_confirmed && !p.disconnecting
                });
            let safe_key =
                is_safe_ssp_link_key_type(key_type) && state.key_type_acceptable_for(addr, key_type);
            if !valid_session || !safe_key {
                warn!(
                    %addr,
                    key_type,
                    valid_session,
                    safe_key,
                    "SECURITY: Rejecting unsolicited, overwrite, or unsafe (debug/legacy) Link_Key_Notification — disconnecting!"
                );
                let mut drop_handles = Vec::new();
                for (&h, p) in &mut state.peers {
                    if p.addr == addr {
                        p.revoke_security();
                        drop_handles.push(h);
                    }
                }
                state.teardown_peer_sco(addr, usb, sco_opt).await;
                for h in drop_handles {
                    state.purge_handle_tx(h);
                    let _ = usb
                        .send_hci_command(&cmd_disconnect(h, REASON_INSUFFICIENT_SECURITY))
                        .await;
                }
                return;
            }
            let dev = PairedClassicDevice {
                addr: addr.to_string(),
                name: "Bluetooth Audio".into(),
                link_key_hex: encode_hex_16(&link_key),
                key_type,
                allow_a2dp: true,
                allow_avrcp: true,
                allow_hfp: true,
                auto_connect: true,
            };
            let persist_res = state.store.upsert(dev).and_then(|_| {
                if let Err(e) = state.store.save(&state.store_path) {
                    state.store.remove(addr);
                    return Err(e);
                }
                Ok(())
            });
            if let Err(e) = persist_res {
                warn!(%addr, err = %e, "Failed persisting new SSP Link Key — rolled back & disconnecting");
                let mut drop_handles = Vec::new();
                for (&h, p) in &mut state.peers {
                    if p.addr == addr {
                        p.revoke_security();
                        drop_handles.push(h);
                    }
                }
                state.teardown_peer_sco(addr, usb, sco_opt).await;
                for h in drop_handles {
                    state.purge_handle_tx(h);
                    let _ = usb
                        .send_hci_command(&cmd_disconnect(h, REASON_INSUFFICIENT_SECURITY))
                        .await;
                }
            } else {
                if let Some(p) = state.peers.values_mut().find(|p| p.addr == addr) {
                    p.expected_sc = is_secure_connections_key_type(key_type);
                    p.ssp_active = false;
                }
                info!(%addr, key_type, "Saved new BR/EDR SSP Link Key (0600) — closing pairing window");
                state.close_pairing();
                let _ = usb.send_hci_command(&cmd_write_scan_enable(0x02)).await;
            }
        }
        BredrHciEvent::AuthenticationComplete { status, handle } => {
            let ok = status == 0
                && state.peers.get(&handle).is_some_and(|p| {
                    !p.disconnecting && !p.ssp_active && state.store.find_by_addr(p.addr).is_some()
                });
            if ok {
                if let Some(peer) = state.peers.get_mut(&handle) {
                    peer.authenticated = true;
                }
                info!(handle, "BR/EDR authentication succeeded — enabling link encryption");
                let _ = usb.send_hci_command(&cmd_set_conn_encryption(handle, true)).await;
            } else {
                warn!(handle, status, "SECURITY: BR/EDR authentication failed or unverified peer — disconnecting");
                let peer_addr = state.peers.get_mut(&handle).map(|p| {
                    p.revoke_security();
                    p.addr
                });
                state.purge_handle_tx(handle);
                if let Some(addr) = peer_addr {
                    state.teardown_peer_sco(addr, usb, sco_opt).await;
                }
                let _ = usb
                    .send_hci_command(&cmd_disconnect(handle, REASON_INSUFFICIENT_SECURITY))
                    .await;
            }
        }
        BredrHciEvent::EncryptionChange {
            status,
            handle,
            enabled,
        } => {
            // ALWAYS clear verified state immediately on any EncryptionChange until re-verified!
            let peer_info = state.peers.get_mut(&handle).map(|p| {
                p.encrypted = false;
                p.cipher_verified = false;
                p.l2cap.encrypted_and_verified = false;
                (p.addr, p.disconnecting, p.authenticated, p.expected_sc)
            });
            let Some((peer_addr, disconnecting, authenticated, expected_sc)) = peer_info else {
                return;
            };
            let sc_ok = !expected_sc || enabled == 0x02;
            if status == 0 && enabled > 0 && !disconnecting && authenticated && sc_ok {
                if let Some(p) = state.peers.get_mut(&handle) {
                    p.cipher_verified = true;
                }
                info!(handle, enabled, "Link encryption active — verifying key size (KNOB guard)");
                let _ = usb.send_hci_command(&cmd_read_encryption_key_size(handle)).await;
            } else {
                warn!(
                    handle,
                    status,
                    enabled,
                    disconnecting,
                    authenticated,
                    expected_sc,
                    "SECURITY: Encryption disabled/downgraded (BIAS/unauthenticated) — disconnecting!"
                );
                if let Some(p) = state.peers.get_mut(&handle) {
                    p.revoke_security();
                }
                state.rejected_unencrypted += 1;
                state.purge_handle_tx(handle);
                state.teardown_peer_sco(peer_addr, usb, sco_opt).await;
                let _ = usb
                    .send_hci_command(&cmd_disconnect(handle, REASON_INSUFFICIENT_SECURITY))
                    .await;
            }
        }
        BredrHciEvent::EncryptionKeyRefreshComplete { status, handle } => {
            // Re-verify encryption key size after every key refresh (prevents KNOB re-keying!).
            // Requires `cipher_verified` to already be true from a passing `EncryptionChange`.
            let peer_info = state.peers.get_mut(&handle).map(|p| {
                p.encrypted = false;
                p.l2cap.encrypted_and_verified = false;
                (p.addr, p.disconnecting, p.authenticated, p.cipher_verified)
            });
            let Some((peer_addr, disconnecting, authenticated, cipher_verified)) = peer_info else {
                return;
            };
            if status == 0 && !disconnecting && authenticated && cipher_verified {
                info!(handle, "Encryption key refreshed — re-verifying 128-bit key size");
                let _ = usb.send_hci_command(&cmd_read_encryption_key_size(handle)).await;
            } else {
                warn!(
                    handle,
                    status,
                    disconnecting,
                    authenticated,
                    cipher_verified,
                    "SECURITY: Encryption key refresh failed or unverified link — disconnecting"
                );
                if let Some(p) = state.peers.get_mut(&handle) {
                    p.revoke_security();
                }
                state.rejected_knob += 1;
                state.purge_handle_tx(handle);
                state.teardown_peer_sco(peer_addr, usb, sco_opt).await;
                let _ = usb
                    .send_hci_command(&cmd_disconnect(handle, REASON_INSUFFICIENT_SECURITY))
                    .await;
            }
        }
        BredrHciEvent::ReadEncryptionKeySizeComplete {
            status,
            handle,
            key_size,
        } => {
            let sec_ok = state
                .peers
                .get(&handle)
                .is_some_and(|p| !p.disconnecting && p.authenticated && p.cipher_verified);
            if status != 0 || key_size < MIN_ENCRYPTION_KEY_SIZE || !sec_ok {
                warn!(
                    handle,
                    status,
                    key_size,
                    sec_ok,
                    "SECURITY (KNOB/BIAS): Rejecting unverified or <128-bit encryption key — disconnecting!"
                );
                state.rejected_knob += 1;
                let peer_addr = state.peers.get_mut(&handle).map(|p| {
                    p.revoke_security();
                    p.addr
                });
                state.purge_handle_tx(handle);
                if let Some(addr) = peer_addr {
                    state.teardown_peer_sco(addr, usb, sco_opt).await;
                }
                let _ = usb
                    .send_hci_command(&cmd_disconnect(handle, REASON_INSUFFICIENT_SECURITY))
                    .await;
                return;
            }
            let mut outbound_pdus = Vec::new();
            if let Some(peer) = state.peers.get_mut(&handle) {
                peer.encrypted = true;
                peer.encryption_key_size = key_size;
                peer.l2cap.encrypted_and_verified = true;
                info!(
                    addr = %peer.addr,
                    handle,
                    key_size,
                    "128-bit authenticated encryption verified — L2CAP profiles unlocked!"
                );
                if peer.outbound && !peer.outbound_profiles_initiated {
                    peer.outbound_profiles_initiated = true;
                    if let Some((cid, pdu)) = peer.l2cap.connect_channel(PSM_AVDTP, 1008) {
                        peer.pending_avdtp_sig_cid = Some(cid);
                        outbound_pdus.push(pdu);
                    }
                    if let Some((_cid, pdu)) = peer.l2cap.connect_channel(PSM_AVCTP, 672) {
                        outbound_pdus.push(pdu);
                    }
                    if let Some((_cid, pdu)) = peer.l2cap.connect_channel(PSM_SDP, 672) {
                        outbound_pdus.push(pdu);
                    }
                }
            }
            for pdu in outbound_pdus {
                state.enqueue_l2cap_pdu(handle, &pdu, false);
            }
        }
        BredrHciEvent::CommandStatus { opcode, status } => {
            if status != 0 && matches!(opcode, OP_SETUP_SYNC_CONN | OP_ACCEPT_SYNC_CONN_REQ) {
                warn!(opcode = format_args!("0x{opcode:04x}"), status, "HCI SCO setup/accept rejected by controller; clearing pending lock");
                state.pending_sco_until = None;
            }
        }
        BredrHciEvent::NumberOfCompletedPackets(entries) => {
            for (h, count) in entries {
                // Only credit tracked ACL handles (ignores SCO/unknown handles!)
                if state.peers.contains_key(&h) {
                    state.flow.complete_for(h, count);
                }
            }
        }
        BredrHciEvent::SyncConnectionComplete {
            status,
            handle,
            addr,
            air_mode,
            tx_pkt_len,
            ..
        } => {
            state.pending_sco_until = None;
            if status != 0 {
                warn!(%addr, status, "HFP eSCO/SCO setup failed");
                return;
            }
            let authorized = state.active_sco.is_none()
                && state
                    .peers
                    .values()
                    .any(|p| p.addr == addr && p.is_secure() && p.allow_hfp && p.hfp.slc_ready);
            if !authorized {
                warn!(%addr, handle, "SECURITY: Disconnecting unauthorized or duplicate SCO handle");
                let _ = usb
                    .send_hci_command(&cmd_disconnect(handle, REASON_INSUFFICIENT_SECURITY))
                    .await;
                return;
            }
            let msbc = air_mode == AIR_MODE_TRANSPARENT;
            let alt = if msbc { 6 } else { 2 };
            let pkt_len = (tx_pkt_len as usize).clamp(16, 60);
            info!(%addr, handle, msbc, alt, tx_pkt_len = pkt_len, "HFP eSCO voice link LIVE — switching USB ISO Alt {alt}");
            if let Some(sco) = sco_opt {
                let _ = sco.set_alt(ScoAltConfig::for_alt(alt)).await;
            }
            state.active_sco = Some(ActiveSco {
                sco_handle: handle,
                peer_addr: addr,
                msbc,
                tx_pkt_len: pkt_len,
                msbc_enc: MsbcH2Encoder::new(),
                msbc_dec: MsbcH2Decoder::new(),
                tx_pcm_accum: Vec::with_capacity(256),
                prev_cvsd_rx_sample: 0,
            });
        }
        BredrHciEvent::DisconnectionComplete {
            status,
            handle,
            reason,
        } => {
            if status != 0 {
                warn!(handle, status, reason, "Ignoring failed Disconnection_Complete (status != 0)");
                return;
            }
            if let Some(sco) = &state.active_sco
                && sco.sco_handle == handle
            {
                info!(handle, reason, "HFP eSCO voice link closed — returning USB ISO to Alt 0");
                state.active_sco = None;
                state.pending_sco_until = None;
                if let Some(iso) = sco_opt {
                    let _ = iso.set_alt(ScoAltConfig::IDLE).await;
                }
                return;
            }
            if let Some(peer) = state.peers.remove(&handle) {
                info!(addr = %peer.addr, handle, reason, "BR/EDR ACL disconnected");
                state.remote_io_cap.remove(&peer.addr);
                if state.pending_confirm.as_ref().is_some_and(|p| p.addr == peer.addr) {
                    state.pending_confirm = None;
                }
                state.flow.release_handle(handle);
                state.purge_handle_tx(handle);
                state.teardown_peer_sco(peer.addr, usb, sco_opt).await;
            }
        }
        _ => {}
    }
}

async fn handle_acl_rx(state: &mut HostState, usb: &ClassicHciTx, acl_bytes: &[u8]) {
    if acl_bytes.len() < 4 {
        return;
    }
    let handle = u16::from_le_bytes([acl_bytes[0], acl_bytes[1]]) & 0x0fff;
    let mut outbound_pdus: Vec<Vec<u8>> = Vec::new();
    let mut pending_sco_cmds: Vec<Vec<u8>> = Vec::new();
    let sco_already_busy = state.sco_busy();

    if let Some(peer) = state.peers.get_mut(&handle) {
        if peer.disconnecting {
            return;
        }
        let Some((cid, payload)) = peer.reasm.push_acl_frame(acl_bytes) else {
            return;
        };
        let (mut l2_tx, l2_evs) = peer.l2cap.handle_sdu(cid, payload);
        outbound_pdus.append(&mut l2_tx);

        for ev in l2_evs {
            match ev {
                L2capEvent::ChannelOpened {
                    local_cid,
                    psm,
                    outbound,
                    remote_mtu,
                    ..
                } => {
                    info!(addr = %peer.addr, local_cid, psm = format_args!("0x{psm:04x}"), outbound, remote_mtu, "L2CAP channel OPEN");
                    match psm {
                        PSM_SDP => {
                            if outbound {
                                peer.sdp_local_cid = Some(local_cid);
                                if peer.is_secure() {
                                    peer.pending_sdp_tx_id = Some(1);
                                    let req = build_service_search_attr_req(1, UUID_HFP_HANDSFREE);
                                    if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &req) {
                                        outbound_pdus.push(pdu);
                                    }
                                }
                            }
                        }
                        PSM_AVDTP => {
                            let was_pending_media = peer.pending_avdtp_media_cid == Some(local_cid);
                            if was_pending_media {
                                peer.pending_avdtp_media_cid = None;
                            }
                            if peer.pending_avdtp_sig_cid == Some(local_cid) {
                                peer.pending_avdtp_sig_cid = None;
                            }
                            // Classify as Media Transport when AVDTP is Open/Streaming (or matches our pending media CID)
                            // and a signaling channel is already established on a different CID.
                            if (was_pending_media
                                || matches!(peer.avdtp.state, AvdtpState::Open | AvdtpState::Streaming))
                                && peer.avdtp.sig_local_cid.is_some()
                                && peer.avdtp.sig_local_cid != Some(local_cid)
                            {
                                peer.avdtp.media_local_cid = Some(local_cid);
                                // Clamp SBC bitpool to negotiated media remote_mtu so RTP never overflows MTU
                                if let Some(NegotiatedCodec::Sbc(cfg)) = peer.avdtp.negotiated
                                    && let Some(clamped) = clamp_sbc_config_for_mtu(cfg, remote_mtu as usize)
                                {
                                    peer.avdtp.negotiated = Some(NegotiatedCodec::Sbc(clamped));
                                    if peer.avdtp.state == AvdtpState::Streaming {
                                        peer.sbc_encoder = Some(SbcEncoder::new(clamped));
                                    }
                                }
                                info!(addr = %peer.addr, local_cid, "AVDTP Media Transport channel OPEN");
                                if peer.avdtp.host_initiated_open
                                    && peer.avdtp.state == AvdtpState::Open
                                    && let Some(sig_cid) = peer.avdtp.sig_local_cid
                                    && let Some(start_cmd) = peer.avdtp.start_streaming()
                                    && let Some(pdu) = peer.l2cap.build_channel_data(sig_cid, &start_cmd)
                                {
                                    outbound_pdus.push(pdu);
                                }
                            } else if peer.avdtp.sig_local_cid.is_none()
                                || peer.avdtp.sig_local_cid == Some(local_cid)
                            {
                                peer.avdtp.sig_local_cid = Some(local_cid);
                                if outbound && peer.avdtp.state == AvdtpState::Idle {
                                    let disc = peer.avdtp.start_discovery();
                                    if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &disc) {
                                        outbound_pdus.push(pdu);
                                    }
                                }
                            } else {
                                // Duplicate/glare AVDTP signaling channel: disconnect immediately so slot 2 stays free for Media!
                                debug!(addr = %peer.addr, local_cid, "Disconnecting duplicate AVDTP signaling glare channel");
                                if let Some(disc) = peer.l2cap.disconnect_channel(local_cid) {
                                    outbound_pdus.push(disc);
                                }
                            }
                        }
                        PSM_AVCTP => {
                            peer.avrcp.local_cid = Some(local_cid);
                        }
                        PSM_RFCOMM => {
                            peer.rfcomm.set_l2cap_mtu(remote_mtu);
                            peer.rfcomm.local_cid = Some(local_cid);
                            if outbound {
                                let sabm = peer.rfcomm.start_mux();
                                if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &sabm) {
                                    outbound_pdus.push(pdu);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                L2capEvent::ChannelClosed { local_cid, psm } => {
                    debug!(addr = %peer.addr, local_cid, psm, "L2CAP channel closed");
                    if peer.sdp_local_cid == Some(local_cid) {
                        peer.sdp_local_cid = None;
                        peer.pending_sdp_tx_id = None;
                    }
                    if peer.pending_avdtp_sig_cid == Some(local_cid) {
                        peer.pending_avdtp_sig_cid = None;
                    }
                    let closed_pending_media = peer.pending_avdtp_media_cid == Some(local_cid);
                    if closed_pending_media {
                        peer.pending_avdtp_media_cid = None;
                    }
                    if peer.avdtp.media_local_cid == Some(local_cid)
                        || (closed_pending_media && peer.avdtp.media_local_cid.is_none())
                    {
                        // Reset AVDTP stream state back to Idle while keeping signaling open so peer can reconfigure!
                        peer.avdtp.reset_stream_keep_sig();
                        peer.sbc_encoder = None;
                        peer.pcm_accum.clear();
                        peer.resample_prev = None;
                    } else if peer.avdtp.sig_local_cid == Some(local_cid) {
                        if let Some(mcid) = peer
                            .avdtp
                            .media_local_cid
                            .take()
                            .or_else(|| peer.pending_avdtp_media_cid.take())
                            && let Some(disc) = peer.l2cap.disconnect_channel(mcid)
                        {
                            outbound_pdus.push(disc);
                        }
                        peer.avdtp.reset_all();
                        peer.sbc_encoder = None;
                        peer.pcm_accum.clear();
                        peer.resample_prev = None;
                    }
                    if peer.avrcp.local_cid == Some(local_cid) {
                        peer.avrcp.reset_on_close();
                    }
                    if peer.rfcomm.local_cid == Some(local_cid) {
                        peer.rfcomm.reset_all();
                        peer.hfp.reset_all();
                        peer.pending_hfp_channel = None;
                    }
                }
                L2capEvent::Data {
                    local_cid,
                    psm,
                    payload,
                } => match psm {
                    PSM_SDP => {
                        if is_sdp_server_request(&payload) {
                            let mtu = peer
                                .l2cap
                                .channel(local_cid)
                                .map(|c| c.remote_mtu as usize)
                                .unwrap_or(672);
                            let rsp = handle_sdp_request(&payload, mtu);
                            if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &rsp) {
                                outbound_pdus.push(pdu);
                            }
                        } else if peer.is_secure()
                            && peer.sdp_local_cid == Some(local_cid)
                            && let Some(expected_tx) = peer.pending_sdp_tx_id
                            && sdp_response_tx_id(&payload) == Some(expected_tx)
                        {
                            peer.pending_sdp_tx_id = None;
                            if let Some((_tx_id, ch)) = parse_rfcomm_channel_from_sdp_rsp(&payload) {
                                info!(addr = %peer.addr, hfp_channel = ch, "Discovered remote HFP RFCOMM channel via SDP");
                                if peer.hfp.dlci.is_none() {
                                    if peer.rfcomm.mux_open {
                                        if peer.rfcomm.initiator
                                            && let Some(rf_cid) = peer.rfcomm.local_cid
                                            && let Some(pn) = peer.rfcomm.open_channel(ch)
                                            && let Some(pdu) = peer.l2cap.build_channel_data(rf_cid, &pn)
                                        {
                                            outbound_pdus.push(pdu);
                                        }
                                    } else {
                                        peer.pending_hfp_channel = Some(ch);
                                        if peer.rfcomm.local_cid.is_none()
                                            && let Some((_rcid, pdu)) =
                                                peer.l2cap.connect_channel(PSM_RFCOMM, 672)
                                        {
                                            outbound_pdus.push(pdu);
                                        }
                                    }
                                }
                            }
                            // Close our outbound SDP client channel cleanly once the query completes!
                            if let Some(disc) = peer.l2cap.disconnect_channel(local_cid) {
                                outbound_pdus.push(disc);
                            }
                        }
                    }
                    PSM_AVDTP if peer.avdtp.sig_local_cid == Some(local_cid) => {
                        let (sig_tx, sig_evs) = peer.avdtp.handle_signal_pdu(&payload);
                        for s in sig_tx {
                            if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &s) {
                                outbound_pdus.push(pdu);
                            }
                        }
                        for aev in sig_evs {
                            match aev {
                                AvdtpEvent::NeedMediaChannel => {
                                    if peer.avdtp.media_local_cid.is_none()
                                        && peer.pending_avdtp_media_cid.is_none()
                                        && let Some((mcid, pdu)) =
                                            peer.l2cap.connect_channel(PSM_AVDTP, 1008)
                                    {
                                        peer.pending_avdtp_media_cid = Some(mcid);
                                        outbound_pdus.push(pdu);
                                    }
                                }
                                AvdtpEvent::StreamingStarted(codec) => {
                                    info!(addr = %peer.addr, ?codec, "A2DP audio STREAMING active!");
                                    peer.pcm_accum.clear();
                                    peer.resample_prev = None;
                                    peer.resample_phase = 0.0;
                                    if let NegotiatedCodec::Sbc(cfg) = codec {
                                        let mtu = peer
                                            .avdtp
                                            .media_local_cid
                                            .and_then(|c| peer.l2cap.channel(c))
                                            .map(|c| c.remote_mtu as usize)
                                            .unwrap_or(672);
                                        if let Some(clamped) = clamp_sbc_config_for_mtu(cfg, mtu) {
                                            peer.sbc_encoder = Some(SbcEncoder::new(clamped));
                                        }
                                    }
                                }
                                AvdtpEvent::StreamingStopped => {
                                    info!(addr = %peer.addr, "A2DP stream suspended");
                                    peer.sbc_encoder = None;
                                    peer.pcm_accum.clear();
                                    peer.resample_prev = None;
                                }
                                AvdtpEvent::Closed => {
                                    info!(addr = %peer.addr, "A2DP stream closed — tearing down media transport");
                                    peer.sbc_encoder = None;
                                    peer.pcm_accum.clear();
                                    peer.resample_prev = None;
                                    if let Some(mcid) = peer
                                        .avdtp
                                        .media_local_cid
                                        .take()
                                        .or_else(|| peer.pending_avdtp_media_cid.take())
                                        && let Some(disc) = peer.l2cap.disconnect_channel(mcid)
                                    {
                                        outbound_pdus.push(disc);
                                    }
                                }
                            }
                        }
                    }
                    PSM_AVCTP if peer.avrcp.local_cid == Some(local_cid) => {
                        let (av_tx, av_evs) = peer.avrcp.handle_pdu(&payload);
                        for pkt in av_tx {
                            if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &pkt) {
                                outbound_pdus.push(pdu);
                            }
                        }
                        for aev in av_evs {
                            info!(addr = %peer.addr, event = ?aev, "AVRCP event");
                            if matches!(aev, AvrcpEvent::Pause | AvrcpEvent::Stop)
                                && let Some(sig_cid) = peer.avdtp.sig_local_cid
                                && let Some(cmd) = peer.avdtp.suspend_streaming()
                                && let Some(pdu) = peer.l2cap.build_channel_data(sig_cid, &cmd)
                            {
                                outbound_pdus.push(pdu);
                            } else if matches!(aev, AvrcpEvent::Play)
                                && let Some(sig_cid) = peer.avdtp.sig_local_cid
                                && let Some(cmd) = peer.avdtp.start_streaming()
                                && let Some(pdu) = peer.l2cap.build_channel_data(sig_cid, &cmd)
                            {
                                outbound_pdus.push(pdu);
                            }
                        }
                    }
                    PSM_RFCOMM if peer.rfcomm.local_cid == Some(local_cid) => {
                        let was_mux_open = peer.rfcomm.mux_open;
                        let (rf_tx, rf_evs) = peer.rfcomm.handle_pdu(&payload);
                        for f in rf_tx {
                            if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &f) {
                                outbound_pdus.push(pdu);
                            }
                        }
                        if !was_mux_open
                            && peer.rfcomm.mux_open
                            && peer.rfcomm.initiator
                            && peer.hfp.dlci.is_none()
                            && let Some(ch) = peer.pending_hfp_channel.take()
                            && let Some(pn) = peer.rfcomm.open_channel(ch)
                            && let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &pn)
                        {
                            outbound_pdus.push(pdu);
                        }
                        for rev in rf_evs {
                            match rev {
                                RfcommEvent::DlcOpened { dlci, channel } => {
                                    if peer.hfp.dlci.is_none() {
                                        info!(addr = %peer.addr, dlci, channel, "HFP RFCOMM DLC open");
                                        peer.hfp.dlci = Some(dlci);
                                        peer.pending_hfp_channel = None;
                                    } else if peer.hfp.dlci != Some(dlci) {
                                        // Resolve HFP dual-DLC glare cleanly by closing the redundant DLC!
                                        debug!(addr = %peer.addr, dlci, channel, "Closing redundant RFCOMM HFP glare DLC");
                                        if let Some(disc) = peer.rfcomm.close_dlc(dlci)
                                            && let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &disc)
                                        {
                                            outbound_pdus.push(pdu);
                                        }
                                    }
                                }
                                RfcommEvent::DlcClosed { dlci } => {
                                    if peer.hfp.dlci == Some(dlci) {
                                        peer.hfp.reset_all();
                                    }
                                }
                                RfcommEvent::Data { dlci, payload } => {
                                    // Strictly accept AT data ONLY from the registered HFP DLCI!
                                    if peer.hfp.dlci != Some(dlci) {
                                        continue;
                                    }
                                    let (at_tx, hfp_evs) = peer.hfp.push_bytes(&payload);
                                    for reply in at_tx {
                                        for frame in peer.rfcomm.send_data(dlci, &reply) {
                                            if let Some(pdu) = peer.l2cap.build_channel_data(local_cid, &frame) {
                                                outbound_pdus.push(pdu);
                                            }
                                        }
                                    }
                                    for hev in hfp_evs {
                                        match hev {
                                            HfpEvent::SlcEstablished { supports_msbc } => {
                                                info!(addr = %peer.addr, supports_msbc, "HFP 1.8 SLC established");
                                            }
                                            HfpEvent::SetupSco { codec } => {
                                                if !sco_already_busy && pending_sco_cmds.is_empty() && peer.allow_hfp {
                                                    let msbc = codec == HfpCodec::Msbc;
                                                    info!(addr = %peer.addr, msbc, "Setting up HFP eSCO voice link");
                                                    pending_sco_cmds.push(cmd_setup_sync_connection(peer.acl_handle, msbc));
                                                }
                                            }
                                            HfpEvent::BatteryLevel(pct) => {
                                                info!(addr = %peer.addr, battery_pct = pct, "Headset battery level reported");
                                            }
                                            HfpEvent::SpeakerGain(g) => debug!(addr = %peer.addr, speaker_gain = g),
                                            HfpEvent::MicGain(g) => debug!(addr = %peer.addr, mic_gain = g),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                },
            }
        }
    }

    // Flush ACL replies (including AT+BCS `OK`) BEFORE dispatching HCI Setup_Synchronous_Connection!
    for pdu in outbound_pdus {
        state.enqueue_l2cap_pdu(handle, &pdu, false);
    }
    if !pending_sco_cmds.is_empty() {
        state.flush_acl_tx(usb).await;
        state.pending_sco_until = Some(Instant::now() + Duration::from_secs(10));
        for cmd in pending_sco_cmds {
            let _ = usb.send_hci_command(&cmd).await;
        }
    }
}

/// Continuous linear stereo resampler with inter-chunk sample carry-over
/// (supports both 48 kHz -> 44.1 kHz downsampling and 44.1 kHz -> 48 kHz upsampling
/// with zero clicks or phase drift across arbitrary PipeWire chunk boundaries).
fn resample_stereo(
    input: &[i16],
    in_hz: u32,
    out_hz: u32,
    prev: &mut Option<[i16; 2]>,
    phase: &mut f64,
    out: &mut Vec<i16>,
) {
    if in_hz == 0 || out_hz == 0 {
        return;
    }
    let step = in_hz as f64 / out_hz as f64;
    let frames = input.len() / 2;
    if frames == 0 {
        return;
    }
    if prev.is_none() && *phase < 0.0 {
        *phase = 0.0;
    }
    let get_frame = |idx: isize| -> [f64; 2] {
        if idx < 0 {
            let p = prev.unwrap_or([input[0], input[1]]);
            [p[0] as f64, p[1] as f64]
        } else {
            let u = idx as usize;
            [input[u * 2] as f64, input[u * 2 + 1] as f64]
        }
    };
    let limit = (frames - 1) as f64;
    while *phase < limit {
        let i = phase.floor() as isize;
        let frac = *phase - i as f64;
        let a = get_frame(i);
        let b = get_frame(i + 1);
        let l = a[0] * (1.0 - frac) + b[0] * frac;
        let r = a[1] * (1.0 - frac) + b[1] * frac;
        out.push(l.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16);
        out.push(r.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16);
        *phase += step;
    }
    *prev = Some([input[(frames - 1) * 2], input[(frames - 1) * 2 + 1]]);
    *phase -= frames as f64;
}

/// The HCI mux dropped at least one Classic event (consumer backpressure). It may have been an
/// Encryption Change (off), Key Refresh or Disconnection Complete, so no link's security state can be
/// trusted any more: revoke security on every peer and disconnect them all (fail closed).
async fn fail_closed_after_event_loss(
    state: &mut HostState,
    usb: &ClassicHciTx,
    sco_opt: Option<&ScoIsoTransport>,
) {
    warn!(
        peers = state.peers.len(),
        "SECURITY: Classic HCI events were dropped under backpressure — revoking security and disconnecting all peers"
    );
    let mut victims = Vec::new();
    for (&h, p) in &mut state.peers {
        p.revoke_security();
        victims.push((h, p.addr));
    }
    for (h, addr) in victims {
        state.teardown_peer_sco(addr, usb, sco_opt).await;
        state.purge_handle_tx(h);
        let _ = usb
            .send_hci_command(&cmd_disconnect(h, REASON_REMOTE_USER_TERM))
            .await;
    }
}

async fn handle_audio_in(
    state: &mut HostState,
    sco_opt: Option<&ScoIsoTransport>,
    frame: AudioPcmFrame,
) {
    match frame.stream_id {
        STREAM_A2DP_STEREO_PCM => {
            let pcm_even = &frame.pcm[..frame.pcm.len() & !1];
            // Exactly one sink: keep the current one while it is connected; otherwise the first
            // (lowest-handle) secure streaming peer claims it. Other bonded peers that open a
            // stream in the background never receive a copy of desktop audio.
            let sink_connected = state
                .audio_sink
                .is_some_and(|a| state.peers.values().any(|p| p.addr == a && !p.disconnecting));
            if !sink_connected {
                let mut streaming: Vec<(u16, BdAddr)> = state
                    .peers
                    .iter()
                    .filter(|(_, p)| p.is_secure() && p.avdtp.state == AvdtpState::Streaming)
                    .map(|(&h, p)| (h, p.addr))
                    .collect();
                streaming.sort_by_key(|(h, _)| *h);
                state.audio_sink = streaming.first().map(|(_, a)| *a);
                if let Some(a) = state.audio_sink {
                    info!(%a, "A2DP audio sink selected");
                }
            }
            let sink = state.audio_sink;
            let mut outbound: Vec<(u16, Vec<u8>)> = Vec::new();
            for (&handle, peer) in &mut state.peers {
                // Strictly gate audio TX on verified 128-bit encryption!
                if !peer.is_secure() || peer.avdtp.state != AvdtpState::Streaming {
                    continue;
                }
                if Some(peer.addr) != sink {
                    continue;
                }
                let Some(media_cid) = peer.avdtp.media_local_cid else {
                    continue;
                };
                let Some(ch) = peer.l2cap.channel(media_cid) else {
                    continue;
                };
                let remote_mtu = ch.remote_mtu as usize;
                let enc = peer.sbc_encoder.get_or_insert_with(|| {
                    let base = SbcConfig::a2dp_hq(SampleFreq::Hz48000, true, 53);
                    let cfg = clamp_sbc_config_for_mtu(base, remote_mtu).unwrap_or(base);
                    SbcEncoder::new(cfg)
                });
                let target_freq = enc.config().freq;
                let samples_needed =
                    enc.config().pcm_samples_per_channel() * enc.config().channel_mode.channels();
                let spf = enc.config().pcm_samples_per_channel() as u32;

                if frame.sample_rate_hz != target_freq.hz() {
                    resample_stereo(
                        pcm_even,
                        frame.sample_rate_hz,
                        target_freq.hz(),
                        &mut peer.resample_prev,
                        &mut peer.resample_phase,
                        &mut peer.pcm_accum,
                    );
                } else {
                    peer.pcm_accum.extend_from_slice(pcm_even);
                }
                if peer.pcm_accum.len() > MAX_PCM_ACCUM_SAMPLES {
                    // Always drop an EVEN number of samples so Left/Right channels never swap!
                    let drop_n = (peer.pcm_accum.len() - MAX_PCM_ACCUM_SAMPLES + 1) & !1;
                    let drop_n = drop_n.min(peer.pcm_accum.len() & !1);
                    peer.pcm_accum.drain(..drop_n);
                }

                let mut sbc_frames = Vec::new();
                while peer.pcm_accum.len() >= samples_needed {
                    let slice: Vec<i16> = peer.pcm_accum.drain(..samples_needed).collect();
                    sbc_frames.push(enc.encode_frame(&slice));
                }
                if !sbc_frames.is_empty() {
                    let rtp_pkts = peer.rtp.pack_sbc_frames(&sbc_frames, spf, remote_mtu);
                    for pkt in rtp_pkts {
                        if let Some(pdu) = peer.l2cap.build_channel_data(media_cid, &pkt) {
                            outbound.push((handle, pdu));
                            state.a2dp_frames_sent += 1;
                        }
                    }
                }
            }
            for (h, pdu) in outbound {
                state.enqueue_l2cap_pdu(h, &pdu, true);
            }
        }
        STREAM_HFP_DOWNLINK_PCM => {
            let Some(sco_iso) = sco_opt else {
                return;
            };
            let Some(active) = &mut state.active_sco else {
                return;
            };
            // Verify owning peer is still encrypted before sending voice frames!
            let peer_encrypted = state
                .peers
                .values()
                .any(|p| p.addr == active.peer_addr && p.is_secure());
            if !peer_encrypted {
                return;
            }
            active.tx_pcm_accum.extend_from_slice(&frame.pcm);
            if active.tx_pcm_accum.len() > MAX_SCO_PCM_ACCUM_SAMPLES {
                let drop_n = active.tx_pcm_accum.len() - MAX_SCO_PCM_ACCUM_SAMPLES;
                active.tx_pcm_accum.drain(..drop_n);
            }
            if active.msbc {
                while active.tx_pcm_accum.len() >= MSBC_SAMPLES_PER_FRAME {
                    let pcm: Vec<i16> = active.tx_pcm_accum.drain(..MSBC_SAMPLES_PER_FRAME).collect();
                    let h2 = active.msbc_enc.encode_h2_packet(&pcm);
                    let mut sco_pkt = Vec::with_capacity(3 + h2.len());
                    sco_pkt.extend_from_slice(&(active.sco_handle & 0x0fff).to_le_bytes());
                    sco_pkt.push(h2.len() as u8);
                    sco_pkt.extend_from_slice(&h2);
                    // Non-blocking try_send_sco so ISO backpressure never stalls HCI/ACL events!
                    if sco_iso.try_send_sco(sco_pkt).is_ok() {
                        state.sco_frames_tx += 1;
                    }
                }
            } else {
                // Hardware CVSD (`voice_setting=0x0060`): controller expects raw 8 kHz S16LE PCM!
                // Downsample 16 kHz mono input -> 8 kHz (2:1) and pack `tx_pkt_len` bytes cleanly.
                let samples_per_pkt = (active.tx_pkt_len / 2).max(8);
                while active.tx_pcm_accum.len() >= samples_per_pkt * 2 {
                    let raw16: Vec<i16> = active.tx_pcm_accum.drain(..samples_per_pkt * 2).collect();
                    let mut sco_pkt = Vec::with_capacity(3 + samples_per_pkt * 2);
                    sco_pkt.extend_from_slice(&(active.sco_handle & 0x0fff).to_le_bytes());
                    sco_pkt.push((samples_per_pkt * 2) as u8);
                    for pair in raw16.chunks_exact(2) {
                        let avg = ((pair[0] as i32 + pair[1] as i32) / 2) as i16;
                        sco_pkt.extend_from_slice(&avg.to_le_bytes());
                    }
                    if sco_iso.try_send_sco(sco_pkt).is_ok() {
                        state.sco_frames_tx += 1;
                    }
                }
            }
        }
        _ => {}
    }
}

fn handle_sco_rx(
    state: &mut HostState,
    mic_out_tx: &broadcast::Sender<Vec<u8>>,
    sco_frame: &[u8],
) {
    if sco_frame.len() < 4 {
        return;
    }
    let handle = u16::from_le_bytes([sco_frame[0], sco_frame[1]]) & 0x0fff;
    let dlen = sco_frame[2] as usize;
    if sco_frame.len() < 3 + dlen {
        return;
    }
    let payload = &sco_frame[3..3 + dlen];
    let peer_addr = match &state.active_sco {
        Some(active) if active.sco_handle == handle => active.peer_addr,
        _ => return,
    };
    // Verify owning ACL link is still authenticated & KNOB-verified before broadcasting mic PCM!
    let peer_secure = state
        .peers
        .values()
        .any(|p| p.addr == peer_addr && p.is_secure());
    if !peer_secure {
        return;
    }
    let Some(active) = &mut state.active_sco else {
        return;
    };
    state.sco_frames_rx += 1;

    if active.msbc {
        for pcm in active.msbc_dec.push_esco_bytes(payload) {
            trace!(samples = pcm.len(), "Decoded HFP mSBC mic frame");
            let _ = mic_out_tx.send(encode_audio_frame(STREAM_HFP_UPLINK_PCM, &pcm));
        }
    } else {
        // Hardware CVSD (`voice_setting=0x0060`): payload is already controller-decoded 8 kHz S16LE PCM!
        // Linear 2x upsample 8 kHz -> 16 kHz mono so PipeWire `pw-cat --rate 16000` plays at exact pitch.
        let mut up16 = Vec::with_capacity(payload.len());
        for c in payload.chunks_exact(2) {
            let s = i16::from_le_bytes([c[0], c[1]]);
            let mid = ((active.prev_cvsd_rx_sample as i32 + s as i32) / 2) as i16;
            up16.push(mid);
            up16.push(s);
            active.prev_cvsd_rx_sample = s;
        }
        if !up16.is_empty() {
            let _ = mic_out_tx.send(encode_audio_frame(STREAM_HFP_UPLINK_PCM, &up16));
        }
    }
}

async fn handle_control_request(
    state: &mut HostState,
    usb: &ClassicHciTx,
    sco_opt: Option<&ScoIsoTransport>,
    req: BtHostRequest,
) -> BtHostResponse {
    match req {
        BtHostRequest::Status => BtHostResponse::Status(state.status_snapshot()),
        BtHostRequest::Connect { addr } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                if state.peers.values().any(|p| p.addr == mac)
                    || state.inbound_accepted.contains_key(&mac)
                    || state.outbound_pending.contains_key(&mac)
                {
                    return BtHostResponse::Status(state.status_snapshot());
                }
                if state.peers.len() >= MAX_ACTIVE_PEERS {
                    return BtHostResponse::Error {
                        message: format!("Max {MAX_ACTIVE_PEERS} concurrent peers already connected"),
                    };
                }
                if state.store.find_by_addr(mac).is_none() && !state.pairing_open_for(mac) {
                    return BtHostResponse::Error {
                        message: format!("Device {mac} is not paired; open a pairing window for it first"),
                    };
                }
                state.outbound_pending.insert(mac, Instant::now());
                // A local Connect is explicit user intent: this device becomes the audio sink.
                state.audio_sink = Some(mac);
                let _ = usb.send_hci_command(&cmd_create_connection(mac)).await;
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
        BtHostRequest::Disconnect { addr } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                if let Some(&h) = state
                    .peers
                    .iter()
                    .find_map(|(h, p)| (p.addr == mac).then_some(h))
                {
                    let _ = usb
                        .send_hci_command(&cmd_disconnect(h, REASON_REMOTE_USER_TERM))
                        .await;
                }
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
        BtHostRequest::OpenPairing { secs, addr } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                if state.store.find_by_addr(mac).is_some() {
                    return BtHostResponse::Error {
                        message: format!("Device {mac} is already paired; remove it first to re-pair"),
                    };
                }
                // Clear any stale SSP confirmation / cached remote IO capability from a previous pairing attempt
                if let Some(prev) = state.pending_confirm.take() {
                    let _ = usb.send_hci_command(&cmd_user_confirm_reply(prev.addr, false)).await;
                }
                state.remote_io_cap.clear();
                for p in state.peers.values_mut() {
                    p.ssp_active = false;
                    p.ssp_user_confirmed = false;
                }
                let clamped = secs.clamp(10, 300);
                state.pairing_until = Some(Instant::now() + Duration::from_secs(clamped));
                state.pairing_target = Some(mac);
                let _ = usb.send_hci_command(&cmd_write_scan_enable(0x03)).await;
                info!(secs = clamped, %mac, "Opened BR/EDR SSP pairing window for a single device");
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
        BtHostRequest::ConfirmPairing {
            addr,
            accept,
            confirm_id,
            numeric_value,
        } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                let Some(p) = state.pending_confirm.as_ref().filter(|p| p.addr == mac) else {
                    return BtHostResponse::Error {
                        message: format!("No pairing confirmation is pending for {mac}"),
                    };
                };
                if accept {
                    let id_ok = confirm_id == Some(p.confirm_id);
                    let code_ok = numeric_value == Some(p.numeric_value);
                    if !id_ok || !code_ok {
                        return BtHostResponse::Error {
                            message: format!(
                                "Stale or mismatched SSP confirmation for {mac} (refresh and verify the 6-digit code)"
                            ),
                        };
                    }
                }
                let p = state.pending_confirm.take().unwrap();
                let accept = accept && Instant::now() < p.deadline && state.pairing_open_for(mac);
                if accept {
                    for peer in state
                        .peers
                        .values_mut()
                        .filter(|peer| peer.addr == mac && peer.ssp_active && !peer.disconnecting)
                    {
                        peer.ssp_user_confirmed = true;
                    }
                }
                info!(%mac, confirm_id = p.confirm_id, accept, "User answered SSP pairing confirmation");
                let _ = usb.send_hci_command(&cmd_user_confirm_reply(mac, accept)).await;
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
        BtHostRequest::ClosePairing => {
            if let Some(p) = state.pending_confirm.take() {
                let _ = usb.send_hci_command(&cmd_user_confirm_reply(p.addr, false)).await;
            }
            state.close_pairing();
            let _ = usb.send_hci_command(&cmd_write_scan_enable(0x02)).await;
            info!("Closed BR/EDR pairing window (allowlist locked)");
            BtHostResponse::Status(state.status_snapshot())
        }
        BtHostRequest::SetVolume { pct } => {
            let mut outbound = Vec::new();
            for (&h, peer) in &mut state.peers {
                if peer.is_secure()
                    && let Some(cid) = peer.avrcp.local_cid
                {
                    let cmd = peer.avrcp.build_set_volume_pct(pct);
                    if let Some(pdu) = peer.l2cap.build_channel_data(cid, &cmd) {
                        outbound.push((h, pdu));
                    }
                    if let Some(notif) = peer.avrcp.notify_volume_changed(peer.avrcp.volume_127)
                        && let Some(pdu) = peer.l2cap.build_channel_data(cid, &notif)
                    {
                        outbound.push((h, pdu));
                    }
                }
            }
            for (h, pdu) in outbound {
                state.enqueue_l2cap_pdu(h, &pdu, false);
            }
            BtHostResponse::Status(state.status_snapshot())
        }
        BtHostRequest::StartHfpAudio { addr } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                if state.sco_busy() {
                    return BtHostResponse::Error {
                        message: "HFP voice link is already active or connecting".into(),
                    };
                }
                let mut outbound = Vec::new();
                let mut hci_cmds = Vec::new();
                for (&h, peer) in &mut state.peers {
                    if peer.addr == mac
                        && peer.is_secure()
                        && peer.allow_hfp
                        && peer.hfp.slc_ready
                        && let (Some(rf_cid), Some(dlci)) = (peer.rfcomm.local_cid, peer.hfp.dlci)
                    {
                        let (at_tx, hfp_evs) = peer.hfp.start_audio_connection();
                        for r in at_tx {
                            for frame in peer.rfcomm.send_data(dlci, &r) {
                                if let Some(pdu) = peer.l2cap.build_channel_data(rf_cid, &frame) {
                                    outbound.push((h, pdu));
                                }
                            }
                        }
                        for ev in hfp_evs {
                            if let HfpEvent::SetupSco { codec } = ev {
                                hci_cmds.push(cmd_setup_sync_connection(h, codec == HfpCodec::Msbc));
                            }
                        }
                    }
                }
                for (h, pdu) in outbound {
                    state.enqueue_l2cap_pdu(h, &pdu, false);
                }
                if !hci_cmds.is_empty() {
                    state.flush_acl_tx(usb).await;
                    state.pending_sco_until = Some(Instant::now() + Duration::from_secs(10));
                    for c in hci_cmds {
                        let _ = usb.send_hci_command(&c).await;
                    }
                }
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
        BtHostRequest::StopHfpAudio => {
            if let Some(sco) = &state.active_sco {
                let _ = usb
                    .send_hci_command(&cmd_disconnect(sco.sco_handle, REASON_REMOTE_USER_TERM))
                    .await;
            }
            BtHostResponse::Status(state.status_snapshot())
        }
        BtHostRequest::RemoveDevice { addr } => match BdAddr::parse(&addr) {
            Ok(mac) => {
                state.store.remove(mac);
                let persist_err = state.store.save(&state.store_path).err();
                state.outbound_pending.remove(&mac);
                state.inbound_accepted.remove(&mac);
                // Immediately revoke and disconnect any live ACL/SCO session for the removed device!
                let mut drop_handles = Vec::new();
                for (&h, p) in &mut state.peers {
                    if p.addr == mac {
                        p.revoke_security();
                        drop_handles.push(h);
                    }
                }
                state.teardown_peer_sco(mac, usb, sco_opt).await;
                for h in drop_handles {
                    state.purge_handle_tx(h);
                    let _ = usb
                        .send_hci_command(&cmd_disconnect(h, REASON_REMOTE_USER_TERM))
                        .await;
                }
                // The device stays removed (and disconnected) for this run either way, but never
                // report success while its link key is still on disk: it would return on restart.
                if let Some(e) = persist_err {
                    warn!(%mac, "SECURITY: RemoveDevice could not persist the device store: {e:#}");
                    return BtHostResponse::Error {
                        message: format!(
                            "Removed {mac} for this session, but failed to update the device store ({e}); \
                             its link key is still on disk and it will be trusted again after a restart"
                        ),
                    };
                }
                BtHostResponse::Status(state.status_snapshot())
            }
            Err(e) => BtHostResponse::Error { message: e },
        },
    }
}

async fn open_and_initialize(args: &Args) -> Result<(UsbBtTransport, UsbRxChannels)> {
    let port = args.usb_port.as_deref();
    let (transport, mut rx) = UsbBtTransport::open(args.vid, args.pid, port).await?;

    match initialize_intel_bt(&transport, &mut rx.events, &args.firmware_dir, false).await? {
        InitOutcome::Ready(_) => Ok((transport, rx)),
        InitOutcome::NeedsReenumerate => {
            drop(rx);
            drop(transport);
            tokio::time::sleep(Duration::from_millis(600)).await;
            let mut last_err = None;
            for _ in 0..20 {
                match UsbBtTransport::open(args.vid, args.pid, port).await {
                    Ok((t, mut r)) => {
                        match initialize_intel_bt(&t, &mut r.events, &args.firmware_dir, false).await? {
                            InitOutcome::Ready(_) => return Ok((t, r)),
                            InitOutcome::NeedsReenumerate => {
                                bail!("Unexpected second Intel bootloader re-enumeration");
                            }
                        }
                    }
                    Err(e) => {
                        last_err = Some(e);
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            }
            Err(last_err.unwrap_or_else(|| anyhow!("AX201 did not re-enumerate")))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resample_stereo_is_click_free_and_chunk_invariant_both_directions() {
        for (in_hz, out_hz, expected_min, expected_max) in [
            (48_000u32, 44_100u32, 917usize, 919usize),
            (44_100u32, 48_000u32, 1086usize, 1089usize),
        ] {
            let total_frames = 1000usize;
            let mut pcm = Vec::with_capacity(total_frames * 2);
            for n in 0..total_frames {
                let t = n as f64 / in_hz as f64;
                let l = (16_000.0 * (2.0 * std::f64::consts::PI * 1000.0 * t).sin()).round() as i16;
                let r = (12_000.0 * (2.0 * std::f64::consts::PI * 500.0 * t).cos()).round() as i16;
                pcm.push(l);
                pcm.push(r);
            }

            // Single-shot reference
            let mut ref_out = Vec::new();
            let mut ref_prev = None;
            let mut ref_phase = 0.0;
            resample_stereo(&pcm, in_hz, out_hz, &mut ref_prev, &mut ref_phase, &mut ref_out);

            // Chunked across odd/irregular PipeWire chunk sizes (128 frames, 7 frames, 1 frame)
            for chunk_frames in [128usize, 7, 1] {
                let mut out = Vec::new();
                let mut prev = None;
                let mut phase = 0.0;
                for chunk in pcm.chunks(chunk_frames * 2) {
                    resample_stereo(chunk, in_hz, out_hz, &mut prev, &mut phase, &mut out);
                }
                assert_eq!(
                    out.len(),
                    ref_out.len(),
                    "{in_hz}->{out_hz} chunk_frames={chunk_frames}: sample count mismatch ({} vs {})",
                    out.len(),
                    ref_out.len()
                );
                for (idx, (&a, &b)) in out.iter().zip(ref_out.iter()).enumerate() {
                    assert!(
                        (a as i32 - b as i32).abs() <= 1,
                        "{in_hz}->{out_hz} chunk_frames={chunk_frames}: click/drift at sample {idx}: {a} vs {b}"
                    );
                }
            }

            let out_frames = ref_out.len() / 2;
            assert!(
                (expected_min..=expected_max).contains(&out_frames),
                "{in_hz}->{out_hz}: got {out_frames} frames"
            );
        }
    }

    #[test]
    fn acl_tx_queue_never_evicts_in_flight_media_pdu() {
        let mut q = AclTxQueue::default();
        let max_acl_len = 27; // forces a 100-byte PDU into 4 fragments!
        let media_pdu = vec![0xAA; 100];
        let sig_pdu = vec![0xBB; 100];

        // Fill up to media limit (96 frags = 24 PDUs of 4 frags each)
        for _ in 0..24 {
            assert!(q.enqueue(0x0001, &media_pdu, max_acl_len, true));
        }
        assert_eq!(q.queued_frags, 96);

        // Start transmitting the FIRST media PDU (pop 1 of its 4 fragments)
        let (h, first_frag) = q.pop_next_frag().unwrap();
        assert_eq!(h, 0x0001);
        assert_eq!(first_frag[1] & 0x30, 0x20); // First fragment PB=10 (Host-to-Controller auto-flushable)
        assert_eq!(q.queued_frags, 95);

        // Fill remaining signaling headroom so eviction is required
        for _ in 0..8 {
            assert!(q.enqueue(0x0001, &sig_pdu, max_acl_len, false));
        }
        assert_eq!(q.queued_frags, 127);

        // Enqueue one more signaling PDU (4 frags -> exceeds 128 -> must evict an UNTOUCHED media PDU, NOT the in-flight front!)
        assert!(q.enqueue(0x0001, &sig_pdu, max_acl_len, false));
        assert_eq!(q.queued_frags, 127);

        // Next 3 popped fragments MUST be the remaining 3 continuing fragments of the in-flight first media PDU!
        for _ in 0..3 {
            let (_, frag) = q.pop_next_frag().unwrap();
            assert_eq!(frag[1] & 0x30, 0x10, "in-flight media PDU must not be torn apart");
        }
    }
}
