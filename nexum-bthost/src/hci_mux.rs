//! Dual-mode BR/EDR + BLE HCI Command, Event, and ACL Multiplexer for a single Intel AX201 USB radio.
//!
//! Allows Classic BR/EDR (`nexum-bthost` A2DP/AVRCP/HFP) and BLE HID-over-GATT (`trouble-host`
//! + `/dev/uhid`) to run concurrently on one `UsbBtTransport` with ZERO `bluetooth.ko`:
//! - Serializes HCI commands (1 in-flight at a time, honoring Intel AX201's 1-slot command credit)
//!   and routes every `CommandComplete` / `CommandStatus` strictly back to the issuing subsystem.
//! - Synthesizes `EVT_CMD_STATUS(HardwareFailure)` to BLE on command send failure, queue overflow,
//!   or 3s timeout so `bt-hci::ExternalController` never deadlocks at `permits == 0`.
//! - Intercepts `trouble-host`'s startup `HCI_Reset (0x0c03)` and `HCI_Host_Buffer_Size (0x0c33)`
//!   (synthesizes success so BR/EDR config & shared buffer geometry are never wiped).
//! - Merges `HCI_Set_Event_Mask (0x0c01)` with `DUAL_MODE_EVENT_MASK` (`0x3fff_ffff_ffff_ffff`)
//!   and clears bit 25 (`EncryptionChangeV2`) in `HCI_Set_Event_Mask_Page_2 (0x0c63)` so both
//!   BR/EDR and BLE consistently receive `EVT_ENCRYPTION_CHANGE (0x08)` (with `0x59` defense-in-depth).
//! - Tracks active BLE connection handles from `LE_Connection_Complete` (`0x01`),
//!   `LE_Enhanced_Connection_Complete` (`0x0a`), and `LE_Enhanced_Connection_Complete_v2` (`0x29`),
//!   demultiplexing disconnect/encryption/NOCP/ACL by handle ownership and broadcasting `HardwareError`.
//! - Uses `Zeroizing<Vec<u8>>` for outbound HCI command buffers (Link Keys / LTKs / IRKs) and
//!   bounded/non-blocking dispatch so neither subsystem can AB-BA deadlock `HciMux`.

use crate::hci_bredr::{
    EVT_CMD_COMPLETE, EVT_CMD_STATUS, EVT_CONN_COMPLETE, EVT_DISCONN_COMPLETE,
    EVT_ENCRYPTION_CHANGE, EVT_ENCRYPTION_CHANGE_V2, EVT_ENCRYPTION_KEY_REFRESH_COMPLETE,
    EVT_HARDWARE_ERROR, EVT_LINK_KEY_NOTIFICATION, EVT_NUM_COMPLETED_PACKETS, OP_HOST_BUFFER_SIZE,
    OP_RESET, OP_SET_EVENT_MASK, OP_SET_EVENT_MASK_PAGE_2,
};
use bt_hci::transport::{PacketKind, PacketToController, PacketToHost, Transport};
use bt_hci::{FromHciBytesError, ReadHciError};
use nexum_bt::usb::{UsbBtTransport, UsbRxChannels};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, mpsc};
use tracing::{debug, trace, warn};
use zeroize::{Zeroize, Zeroizing};

/// HCI LE Meta Event code (`0x3e`).
pub const EVT_LE_META: u8 = 0x3e;
const LE_SUBEVT_CONN_COMPLETE: u8 = 0x01;
const LE_SUBEVT_ADV_REPORT: u8 = 0x02;
const LE_SUBEVT_ENH_CONN_COMPLETE: u8 = 0x0a;
const LE_SUBEVT_DIRECT_ADV_REPORT: u8 = 0x0b;
const LE_SUBEVT_EXT_ADV_REPORT: u8 = 0x0d;
const LE_SUBEVT_PERIODIC_ADV_REPORT: u8 = 0x0f;
const BLE_EVT_ADV_HEADROOM: usize = 32;
const LE_SUBEVT_ENH_CONN_COMPLETE_V2: u8 = 0x29;

/// Combined BR/EDR + LE Meta (bit 61) HCI event mask (`0x3fff_ffff_ffff_ffff`).
pub const DUAL_MODE_EVENT_MASK: u64 = 0x3fff_ffff_ffff_ffff;

/// Bit 25 in `HCI_Set_Event_Mask_Page_2` enables `EncryptionChangeV2 (0x59)` instead of `0x08`.
const EVENT_MASK_PAGE2_ENCRYPTION_CHANGE_V2_BIT: u64 = 1u64 << 25;
/// `HCI_LE_Set_Event_Mask` (`0x2001`) + unused LE advertising report bits (nexum-ble uses Filter Accept List).
const OP_LE_SET_EVENT_MASK: u16 = 0x2001;
const LE_ADV_REPORT_EVENT_MASK_BITS: u64 = (1 << 1) | (1 << 10) | (1 << 12) | (1 << 14);
const EVT_SYNC_CONN_COMPLETE: u8 = 0x2c;

const CMD_TIMEOUT: Duration = Duration::from_secs(3);
const STALE_OWNER_TTL: Duration = Duration::from_secs(15);
const MAX_STALE_OPCODE_KEYS: usize = 32;
const DISPATCH_SEND_TIMEOUT: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmdOwner {
    Classic,
    Ble,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StaleAction {
    /// Route delayed completion to the original owner (Classic).
    Route(CmdOwner),
    /// Discard delayed completion because the owner (BLE) already received synthetic HardwareFailure!
    Discard,
}

struct OutboundCmd {
    owner: CmdOwner,
    bytes: Zeroizing<Vec<u8>>,
}

/// Pure event-routing result for `HciMuxState::route_event` (enables exhaustive unit testing).
#[derive(Debug, PartialEq, Eq)]
pub struct RoutedEvents {
    pub classic: Option<Vec<u8>>,
    pub ble: Option<Vec<u8>>,
    /// True for disposable LE advertising reports (`0x02`, `0x0d`) that must never block `HciMux`.
    pub ble_disposable: bool,
}

/// Pure command-preparation decision for `HciMuxState::prepare_command`.
#[derive(Debug, PartialEq, Eq)]
pub enum PreparedCommand {
    /// Forward (possibly rewritten) HCI command bytes to USB Control EP0.
    Forward {
        opcode: u16,
        bytes: Zeroizing<Vec<u8>>,
    },
    /// Synthesize an immediate HCI event back to the caller without touching USB.
    Synthesize { owner: CmdOwner, event: Vec<u8> },
    /// Drop malformed command.
    Drop,
}

fn synth_cmd_complete_ok(opcode: u16) -> Vec<u8> {
    vec![
        EVT_CMD_COMPLETE,
        0x04,
        0x01, // Num_HCI_Command_Packets
        (opcode & 0xff) as u8,
        (opcode >> 8) as u8,
        0x00, // Status: Success
    ]
}

pub fn synth_cmd_status_hw_failure(opcode: u16) -> Vec<u8> {
    vec![
        EVT_CMD_STATUS,
        0x04,
        0x03, // Status: Hardware Failure
        0x01, // Num_HCI_Command_Packets = 1 (restores ExternalController permit!)
        (opcode & 0xff) as u8,
        (opcode >> 8) as u8,
    ]
}

#[derive(Default)]
pub struct HciMuxState {
    pub le_handles: HashSet<u16>,
    pub in_flight: Option<(u16, CmdOwner, Instant)>,
    pub stale_owners: HashMap<u16, VecDeque<(StaleAction, Instant)>>,
    pub cmd_queue: VecDeque<(CmdOwner, Zeroizing<Vec<u8>>)>,
}

impl HciMuxState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rewrite or intercept an HCI command before sending to the controller.
    pub fn prepare_command(owner: CmdOwner, mut bytes: Zeroizing<Vec<u8>>) -> PreparedCommand {
        if bytes.len() < 3 || bytes.len() != 3 + bytes[2] as usize {
            // A BLE (`trouble-host`) command must always get a reply, or its command permit is
            // never returned and the whole BLE host hangs. Classic callers do not wait on one.
            return if owner == CmdOwner::Ble && bytes.len() >= 2 {
                PreparedCommand::Synthesize {
                    owner,
                    event: synth_cmd_status_hw_failure(u16::from_le_bytes([bytes[0], bytes[1]])),
                }
            } else {
                PreparedCommand::Drop
            };
        }
        let opcode = u16::from_le_bytes([bytes[0], bytes[1]]);

        // Never allow BLE (`trouble-host`) startup `HCI_Reset` or `HCI_Host_Buffer_Size`
        // to wipe BR/EDR state or shrink shared host ACL/SCO buffer geometry!
        if owner == CmdOwner::Ble && matches!(opcode, OP_RESET | OP_HOST_BUFFER_SIZE) {
            return PreparedCommand::Synthesize {
                owner,
                event: synth_cmd_complete_ok(opcode),
            };
        }

        // Merge `HCI_Set_Event_Mask` with DUAL_MODE_EVENT_MASK (fail closed on malformed length!).
        if opcode == OP_SET_EVENT_MASK {
            if bytes.len() != 11 || bytes[2] != 8 {
                return if owner == CmdOwner::Ble {
                    PreparedCommand::Synthesize {
                        owner,
                        event: synth_cmd_status_hw_failure(opcode),
                    }
                } else {
                    PreparedCommand::Drop
                };
            }
            let req_mask = u64::from_le_bytes([
                bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
            ]);
            let merged = req_mask | DUAL_MODE_EVENT_MASK;
            bytes[3..11].copy_from_slice(&merged.to_le_bytes());
        }

        // Clear bit 25 (`EncryptionChangeV2`) in `HCI_Set_Event_Mask_Page_2` (fail closed on malformed length!).
        if opcode == OP_SET_EVENT_MASK_PAGE_2 {
            if bytes.len() != 11 || bytes[2] != 8 {
                return if owner == CmdOwner::Ble {
                    PreparedCommand::Synthesize {
                        owner,
                        event: synth_cmd_status_hw_failure(opcode),
                    }
                } else {
                    PreparedCommand::Drop
                };
            }
            let req_mask = u64::from_le_bytes([
                bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
            ]);
            let filtered = req_mask & !EVENT_MASK_PAGE2_ENCRYPTION_CHANGE_V2_BIT;
            bytes[3..11].copy_from_slice(&filtered.to_le_bytes());
        }

        // Strip unused LE advertising report bits in `HCI_LE_Set_Event_Mask` so unauthenticated
        // nearby advertisers cannot crash `trouble-host` (`unwrap!` on advertising reports).
        if opcode == OP_LE_SET_EVENT_MASK && bytes.len() == 11 && bytes[2] == 8 {
            let req_mask = u64::from_le_bytes([
                bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9], bytes[10],
            ]);
            let filtered = req_mask & !LE_ADV_REPORT_EVENT_MASK_BITS;
            bytes[3..11].copy_from_slice(&filtered.to_le_bytes());
        }

        PreparedCommand::Forward { opcode, bytes }
    }

    fn prune_stale_owners(&mut self, now: Instant) {
        self.stale_owners.retain(|_, q| {
            while let Some(&(_, ts)) = q.front() {
                if now.saturating_duration_since(ts) >= STALE_OWNER_TTL {
                    q.pop_front();
                } else {
                    break;
                }
            }
            !q.is_empty()
        });
    }

    fn resolve_cmd_action(&mut self, opcode: u16, now: Instant) -> StaleAction {
        self.prune_stale_owners(now);
        // Check stale completions FIRST in FIFO order so a delayed response to a timed-out
        // command never steals a newer `in_flight` command of the same opcode!
        if let Some(q) = self.stale_owners.get_mut(&opcode)
            && let Some((action, _)) = q.pop_front()
        {
            if q.is_empty() {
                self.stale_owners.remove(&opcode);
            }
            return action;
        }
        if let Some((in_op, owner, _)) = self.in_flight
            && in_op == opcode
        {
            self.in_flight = None;
            return StaleAction::Route(owner);
        }
        // Unsolicited / init-time CommandComplete defaults to Classic
        StaleAction::Route(CmdOwner::Classic)
    }

    /// If an in-flight command timed out (> 3s), move it to `stale_owners` (using `Discard` for
    /// BLE since we immediately synthesize `HardwareFailure` to unblock `ExternalController`).
    pub fn expire_in_flight_if_stale(&mut self, now: Instant) -> Option<(u16, CmdOwner)> {
        self.prune_stale_owners(now);
        if let Some((op, owner, ts)) = self.in_flight
            && now.saturating_duration_since(ts) >= CMD_TIMEOUT
        {
            warn!(
                opcode = format_args!("0x{op:04x}"),
                ?owner,
                "HCI command timed out waiting for CommandComplete/Status"
            );
            self.in_flight = None;
            let action = match owner {
                CmdOwner::Ble => StaleAction::Discard,
                CmdOwner::Classic => StaleAction::Route(CmdOwner::Classic),
            };
            if self.stale_owners.contains_key(&op) || self.stale_owners.len() < MAX_STALE_OPCODE_KEYS
            {
                let q = self.stale_owners.entry(op).or_default();
                if q.len() < 8 {
                    q.push_back((action, now));
                }
            }
            return Some((op, owner));
        }
        None
    }

    /// Classify and route an inbound HCI event packet (`evt[0] = code, evt[1] = plen, ...`).
    pub fn route_event(&mut self, mut evt: Vec<u8>) -> RoutedEvents {
        if evt.len() < 2 {
            if evt.first() == Some(&EVT_LINK_KEY_NOTIFICATION) {
                evt.zeroize();
            }
            return RoutedEvents {
                classic: None,
                ble: None,
                ble_disposable: false,
            };
        }
        let code = evt[0];
        let plen = evt[1] as usize;
        if evt.len() < 2 + plen {
            if code == EVT_LINK_KEY_NOTIFICATION {
                evt.zeroize();
            }
            return RoutedEvents {
                classic: None,
                ble: None,
                ble_disposable: false,
            };
        }

        match code {
            EVT_CMD_COMPLETE if plen >= 3 => {
                let opcode = u16::from_le_bytes([evt[3], evt[4]]);
                match self.resolve_cmd_action(opcode, Instant::now()) {
                    StaleAction::Route(CmdOwner::Ble) => RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    },
                    StaleAction::Route(CmdOwner::Classic) => RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    },
                    StaleAction::Discard => RoutedEvents {
                        classic: None,
                        ble: None,
                        ble_disposable: false,
                    },
                }
            }
            EVT_CMD_STATUS if plen >= 4 => {
                let opcode = u16::from_le_bytes([evt[4], evt[5]]);
                match self.resolve_cmd_action(opcode, Instant::now()) {
                    StaleAction::Route(CmdOwner::Ble) => RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    },
                    StaleAction::Route(CmdOwner::Classic) => RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    },
                    StaleAction::Discard => RoutedEvents {
                        classic: None,
                        ble: None,
                        ble_disposable: false,
                    },
                }
            }
            EVT_CONN_COMPLETE | EVT_SYNC_CONN_COMPLETE if plen >= 3 => {
                // Evict any stale LE handle on a fresh BR/EDR ACL or eSCO Connection_Complete(status=0).
                if evt[2] == 0 {
                    let handle = u16::from_le_bytes([evt[3], evt[4]]) & 0x0fff;
                    self.le_handles.remove(&handle);
                }
                RoutedEvents {
                    classic: Some(evt),
                    ble: None,
                    ble_disposable: false,
                }
            }
            EVT_HARDWARE_ERROR => {
                let hw_code = evt.get(2).copied().unwrap_or(0);
                warn!(hw_code = format_args!("0x{hw_code:02x}"), "HCI Hardware_Error event from controller; clearing tracked LE handles");
                self.le_handles.clear();
                RoutedEvents {
                    classic: Some(evt.clone()),
                    ble: Some(evt),
                    ble_disposable: false,
                }
            }
            EVT_LE_META if plen >= 1 => {
                let subevt = evt[2];
                if matches!(
                    subevt,
                    LE_SUBEVT_CONN_COMPLETE
                        | LE_SUBEVT_ENH_CONN_COMPLETE
                        | LE_SUBEVT_ENH_CONN_COMPLETE_V2
                ) && plen >= 4
                    && evt[3] == 0x00
                {
                    let handle = u16::from_le_bytes([evt[4], evt[5]]) & 0x0fff;
                    debug!(handle, subevt, "HciMux registered BLE connection handle");
                    self.le_handles.insert(handle);
                }
                // Drop unused LE advertising report subevents before `trouble-host`:
                // nexum-ble connects strictly via Filter Accept List and never runs a scanner.
                let unused_adv = matches!(
                    subevt,
                    LE_SUBEVT_ADV_REPORT
                        | LE_SUBEVT_DIRECT_ADV_REPORT
                        | LE_SUBEVT_EXT_ADV_REPORT
                        | LE_SUBEVT_PERIODIC_ADV_REPORT
                );
                if unused_adv {
                    return RoutedEvents {
                        classic: None,
                        ble: None,
                        ble_disposable: true,
                    };
                }
                RoutedEvents {
                    classic: None,
                    ble: Some(evt),
                    ble_disposable: false,
                }
            }
            EVT_DISCONN_COMPLETE if plen >= 4 => {
                let status = evt[2];
                let handle = u16::from_le_bytes([evt[3], evt[4]]) & 0x0fff;
                if self.le_handles.contains(&handle) {
                    if status == 0 {
                        self.le_handles.remove(&handle);
                        debug!(handle, "HciMux released BLE connection handle");
                    }
                    RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    }
                } else {
                    RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    }
                }
            }
            EVT_ENCRYPTION_CHANGE if plen >= 4 => {
                let handle = u16::from_le_bytes([evt[3], evt[4]]) & 0x0fff;
                if self.le_handles.contains(&handle) {
                    RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    }
                } else {
                    RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    }
                }
            }
            EVT_ENCRYPTION_CHANGE_V2 if plen >= 5 => {
                let handle = u16::from_le_bytes([evt[3], evt[4]]) & 0x0fff;
                if self.le_handles.contains(&handle) {
                    RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    }
                } else {
                    RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    }
                }
            }
            EVT_ENCRYPTION_KEY_REFRESH_COMPLETE if plen >= 3 => {
                let handle = u16::from_le_bytes([evt[3], evt[4]]) & 0x0fff;
                if self.le_handles.contains(&handle) {
                    RoutedEvents {
                        classic: None,
                        ble: Some(evt),
                        ble_disposable: false,
                    }
                } else {
                    RoutedEvents {
                        classic: Some(evt),
                        ble: None,
                        ble_disposable: false,
                    }
                }
            }
            EVT_NUM_COMPLETED_PACKETS if plen >= 1 => {
                let n = evt[2] as usize;
                if plen < 1 + n * 4 {
                    return RoutedEvents {
                        classic: None,
                        ble: None,
                        ble_disposable: false,
                    };
                }
                let mut le_entries: Vec<(u16, u16)> = Vec::new();
                let mut cl_entries: Vec<(u16, u16)> = Vec::new();
                for i in 0..n {
                    let off = 3 + i * 4;
                    let h = u16::from_le_bytes([evt[off], evt[off + 1]]) & 0x0fff;
                    let cnt = u16::from_le_bytes([evt[off + 2], evt[off + 3]]);
                    if self.le_handles.contains(&h) {
                        le_entries.push((h, cnt));
                    } else {
                        cl_entries.push((h, cnt));
                    }
                }
                let build_nocp = |entries: &[(u16, u16)]| -> Option<Vec<u8>> {
                    if entries.is_empty() {
                        return None;
                    }
                    let mut out = Vec::with_capacity(3 + entries.len() * 4);
                    out.push(EVT_NUM_COMPLETED_PACKETS);
                    out.push((1 + entries.len() * 4) as u8);
                    out.push(entries.len() as u8);
                    for &(h, cnt) in entries {
                        out.extend_from_slice(&h.to_le_bytes());
                        out.extend_from_slice(&cnt.to_le_bytes());
                    }
                    Some(out)
                };
                RoutedEvents {
                    classic: build_nocp(&cl_entries),
                    ble: build_nocp(&le_entries),
                    ble_disposable: false,
                }
            }
            _ => RoutedEvents {
                classic: Some(evt),
                ble: None,
                ble_disposable: false,
            },
        }
    }

    /// Returns `CmdOwner::Ble` if this ACL packet belongs to a tracked BLE connection handle.
    pub fn route_acl_owner(&self, acl: &[u8]) -> CmdOwner {
        if acl.len() >= 2 {
            let handle = u16::from_le_bytes([acl[0], acl[1]]) & 0x0fff;
            if self.le_handles.contains(&handle) {
                return CmdOwner::Ble;
            }
        }
        CmdOwner::Classic
    }
}

/// Classic BR/EDR side of the dual-mode HCI Multiplexer.
#[derive(Clone)]
pub struct ClassicHciTx {
    usb: Arc<UsbBtTransport>,
    cmd_tx: mpsc::Sender<OutboundCmd>,
}

impl ClassicHciTx {
    pub async fn send_hci_command(&self, cmd: &[u8]) -> anyhow::Result<()> {
        self.cmd_tx
            .send(OutboundCmd {
                owner: CmdOwner::Classic,
                bytes: Zeroizing::new(cmd.to_vec()),
            })
            .await
            .map_err(|_| anyhow::anyhow!("HciMux command channel closed"))
    }

    pub async fn send_bulk_out(&self, acl: &[u8]) -> anyhow::Result<()> {
        self.usb.send_bulk_out(acl).await
    }
}

pub struct ClassicHciRx {
    pub events: mpsc::Receiver<Vec<u8>>,
    pub acl: mpsc::Receiver<Vec<u8>>,
    /// Set when the mux had to drop a Classic event under backpressure. Dropped events may include
    /// Encryption Change (off), Key Refresh or Disconnection Complete, so the consumer must fail
    /// closed (revoke security and disconnect every peer) when it observes this flag.
    pub events_lost: Arc<AtomicBool>,
}

#[derive(Debug)]
pub struct MuxBleError(pub String);

impl fmt::Display for MuxBleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MuxBleError {}

impl embedded_io::Error for MuxBleError {
    fn kind(&self) -> embedded_io::ErrorKind {
        embedded_io::ErrorKind::Other
    }
}

impl<E: fmt::Debug + embedded_io::Error> From<ReadHciError<E>> for MuxBleError {
    fn from(e: ReadHciError<E>) -> Self {
        Self(format!("ReadHciError: {e:?}"))
    }
}

impl From<FromHciBytesError> for MuxBleError {
    fn from(e: FromHciBytesError) -> Self {
        Self(format!("FromHciBytesError: {e:?}"))
    }
}

struct VecWriter(Zeroizing<Vec<u8>>);

impl embedded_io::ErrorType for VecWriter {
    type Error = MuxBleError;
}

impl embedded_io::Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct SliceReader<'a>(&'a [u8]);

impl embedded_io::ErrorType for SliceReader<'_> {
    type Error = MuxBleError;
}

impl embedded_io::Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let take = self.0.len().min(buf.len());
        buf[..take].copy_from_slice(&self.0[..take]);
        self.0 = &self.0[take..];
        Ok(take)
    }
}

/// BLE (`trouble-host`) side of the dual-mode HCI Multiplexer, implementing `bt_hci::transport::Transport`.
pub struct BleMuxTransport {
    usb: Arc<UsbBtTransport>,
    cmd_tx: mpsc::Sender<OutboundCmd>,
    rx: Mutex<(mpsc::Receiver<Vec<u8>>, mpsc::Receiver<Vec<u8>>)>,
}

impl embedded_io::ErrorType for BleMuxTransport {
    type Error = MuxBleError;
}

impl Transport for BleMuxTransport {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let mut guard = self.rx.lock().await;
        let (events, acl) = &mut *guard;
        // Prioritize HCI events strictly over ACL frames!
        let (kind, frame) = tokio::select! {
            biased;
            maybe_evt = events.recv() => {
                let evt = maybe_evt.ok_or_else(|| MuxBleError("HciMux BLE event channel closed".into()))?;
                (PacketKind::Event, evt)
            }
            maybe_acl = acl.recv() => {
                let acl = maybe_acl.ok_or_else(|| MuxBleError("HciMux BLE ACL channel closed".into()))?;
                (PacketKind::AclData, acl)
            }
        };
        drop(guard);

        trace!(?kind, len = frame.len(), "HciMux -> trouble-host BLE packet");
        let mut reader = SliceReader(&frame);
        let pkt = P::read_hci(kind, &mut reader, rx)?;
        Ok(pkt)
    }

    async fn write<P: PacketToController>(&self, val: &P) -> Result<(), Self::Error> {
        let mut writer = VecWriter(Zeroizing::new(Vec::with_capacity(val.size())));
        val.write_hci(&mut writer)?;
        let payload = writer.0;
        trace!(kind = ?P::KIND, len = payload.len(), "trouble-host BLE -> HciMux packet");
        match P::KIND {
            PacketKind::Cmd => self
                .cmd_tx
                .send(OutboundCmd {
                    owner: CmdOwner::Ble,
                    bytes: payload,
                })
                .await
                .map_err(|_| MuxBleError("HciMux command channel closed".into())),
            PacketKind::AclData => self
                .usb
                .send_bulk_out(&payload)
                .await
                .map_err(|e| MuxBleError(format!("send_bulk_out failed: {e}"))),
            other => {
                warn!("Ignoring unsupported BLE HCI packet kind {:?}", other);
                Ok(())
            }
        }
    }
}

/// Drop-guard that zeroizes `EVT_LINK_KEY_NOTIFICATION` if a send times out, closes, or is aborted.
struct SensitiveEventGuard(Option<Vec<u8>>);

impl SensitiveEventGuard {
    fn take(mut self) -> Vec<u8> {
        self.0.take().unwrap_or_default()
    }
}

impl Drop for SensitiveEventGuard {
    fn drop(&mut self) {
        if let Some(mut buf) = self.0.take()
            && buf.first() == Some(&EVT_LINK_KEY_NOTIFICATION)
        {
            buf.zeroize();
        }
    }
}

/// Returns `true` if the payload was delivered, `false` if it was dropped.
async fn send_bounded(tx: &mpsc::Sender<Vec<u8>>, payload: Vec<u8>, label: &str) -> bool {
    let guard = SensitiveEventGuard(Some(payload));
    match tx.try_reserve() {
        Ok(permit) => {
            permit.send(guard.take());
            true
        }
        Err(mpsc::error::TrySendError::Full(())) => {
            match tokio::time::timeout(DISPATCH_SEND_TIMEOUT, tx.reserve()).await {
                Ok(Ok(permit)) => {
                    permit.send(guard.take());
                    true
                }
                Ok(Err(_)) => {
                    // Channel closed; `guard` drop zeroizes if EVT_LINK_KEY_NOTIFICATION
                    false
                }
                Err(_) => {
                    warn!(channel = label, "HciMux consumer stalled; dropped packet to prevent AB-BA deadlock");
                    // `guard` drop zeroizes if EVT_LINK_KEY_NOTIFICATION
                    false
                }
            }
        }
        Err(mpsc::error::TrySendError::Closed(())) => {
            // `guard` drop zeroizes if EVT_LINK_KEY_NOTIFICATION
            false
        }
    }
}

/// Spawn the single dual-mode `HciMux` task owning `UsbRxChannels` and serializing HCI commands.
/// When `enable_ble` is `true`, returns `Some(BleMuxTransport)` for `trouble-host`.
pub fn spawn_hci_mux(
    usb: UsbBtTransport,
    mut rx: UsbRxChannels,
    enable_ble: bool,
) -> (
    ClassicHciTx,
    ClassicHciRx,
    Option<BleMuxTransport>,
    tokio::task::JoinHandle<()>,
) {
    let usb = Arc::new(usb);
    let (cmd_tx, mut cmd_rx) = mpsc::channel::<OutboundCmd>(64);
    let (cl_evt_tx, cl_evt_rx) = mpsc::channel::<Vec<u8>>(128);
    let (cl_acl_tx, cl_acl_rx) = mpsc::channel::<Vec<u8>>(128);
    let classic_events_lost = Arc::new(AtomicBool::new(false));
    let classic_events_lost_mux = Arc::clone(&classic_events_lost);

    let (mut ble_evt_tx, ble_acl_tx, ble_transport) = if enable_ble {
        let (be_tx, be_rx) = mpsc::channel::<Vec<u8>>(128);
        let (ba_tx, ba_rx) = mpsc::channel::<Vec<u8>>(128);
        let tr = BleMuxTransport {
            usb: Arc::clone(&usb),
            cmd_tx: cmd_tx.clone(),
            rx: Mutex::new((be_rx, ba_rx)),
        };
        (Some(be_tx), Some(ba_tx), Some(tr))
    } else {
        (None, None, None)
    };

    let usb_mux = Arc::clone(&usb);
    let task = tokio::spawn(async move {
        let mut st = HciMuxState::new();
        let mut watchdog = tokio::time::interval(Duration::from_millis(500));

        async fn dispatch_event(
            st: &mut HciMuxState,
            evt: Vec<u8>,
            cl_evt_tx: &mpsc::Sender<Vec<u8>>,
            ble_evt_tx: &mut Option<mpsc::Sender<Vec<u8>>>,
            classic_lost: &AtomicBool,
        ) {
            let routed = st.route_event(evt);
            if let Some(c) = routed.classic
                && !send_bounded(cl_evt_tx, c, "classic_evt").await
            {
                classic_lost.store(true, Ordering::Release);
            }
            if let Some(b) = routed.ble
                && let Some(btx) = ble_evt_tx.as_ref()
            {
                if routed.ble_disposable {
                    // Reserve channel headroom for critical BLE security/control events
                    // so an advertising flood can never starve EncryptionChange or CmdComplete!
                    if btx.capacity() >= BLE_EVT_ADV_HEADROOM {
                        let _ = btx.try_send(b);
                    }
                } else if !send_bounded(btx, b, "ble_evt").await {
                    // Fail closed: dropping a critical BLE event (EncryptionChange/Disconnect/CmdComplete)
                    // closes the BLE event channel so BleMuxTransport shuts down and tears down /dev/uhid!
                    warn!("SECURITY: Critical BLE HCI event dropped by HciMux — closing BLE channel (fail closed)");
                    *ble_evt_tx = None;
                }
            }
        }

        async fn pump_cmd_queue(
            st: &mut HciMuxState,
            usb: &UsbBtTransport,
            cl_evt_tx: &mpsc::Sender<Vec<u8>>,
            ble_evt_tx: &mut Option<mpsc::Sender<Vec<u8>>>,
            classic_lost: &AtomicBool,
        ) {
            while st.in_flight.is_none() {
                let Some((owner, raw)) = st.cmd_queue.pop_front() else {
                    break;
                };
                match HciMuxState::prepare_command(owner, raw) {
                    PreparedCommand::Drop => {}
                    PreparedCommand::Synthesize { owner, event } => match owner {
                        CmdOwner::Ble => {
                            if let Some(ref btx) = *ble_evt_tx
                                && !send_bounded(btx, event, "ble_evt_synth").await
                            {
                                warn!("SECURITY: Closing BLE event channel after dropped synthesized reply (fail-closed)");
                                *ble_evt_tx = None;
                            }
                        }
                        CmdOwner::Classic => {
                            if !send_bounded(cl_evt_tx, event, "classic_evt_synth").await {
                                classic_lost.store(true, Ordering::Release);
                            }
                        }
                    },
                    PreparedCommand::Forward { opcode, bytes } => {
                        st.in_flight = Some((opcode, owner, Instant::now()));
                        if let Err(e) = usb.send_hci_command(&bytes).await {
                            warn!(
                                opcode = format_args!("0x{opcode:04x}"),
                                ?owner,
                                err = %e,
                                "USB send_hci_command failed"
                            );
                            st.in_flight = None;
                            // Unblock bt-hci ExternalController immediately with HardwareFailure!
                            if owner == CmdOwner::Ble
                                && let Some(ref btx) = *ble_evt_tx
                                && !send_bounded(
                                    btx,
                                    synth_cmd_status_hw_failure(opcode),
                                    "ble_cmd_fail",
                                )
                                .await
                            {
                                warn!("SECURITY: Closing BLE event channel after dropped cmd-failure event (fail-closed)");
                                *ble_evt_tx = None;
                            }
                            continue;
                        }
                        break;
                    }
                }
            }
        }

        loop {
            tokio::select! {
                biased;

                evt_opt = rx.events.recv() => {
                    let Some(evt) = evt_opt else {
                        warn!("HciMux: USB Interrupt IN closed");
                        break;
                    };
                    dispatch_event(&mut st, evt, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;
                    pump_cmd_queue(&mut st, &usb_mux, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;
                }
                acl_opt = rx.acl.recv() => {
                    let Some(acl) = acl_opt else {
                        warn!("HciMux: USB Bulk IN closed");
                        break;
                    };
                    // Drain all pending HCI events first so LE_Connection_Complete / EncryptionChange
                    // NEVER lag behind ACL frames!
                    while let Ok(evt) = rx.events.try_recv() {
                        dispatch_event(&mut st, evt, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;
                    }
                    pump_cmd_queue(&mut st, &usb_mux, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;

                    match st.route_acl_owner(&acl) {
                        CmdOwner::Ble => {
                            if let Some(ref btx) = ble_acl_tx {
                                send_bounded(btx, acl, "ble_acl").await;
                            }
                        }
                        CmdOwner::Classic => {
                            send_bounded(&cl_acl_tx, acl, "classic_acl").await;
                        }
                    }
                }
                cmd_opt = cmd_rx.recv() => {
                    let Some(cmd) = cmd_opt else {
                        break;
                    };
                    if st.cmd_queue.len() < 64 {
                        st.cmd_queue.push_back((cmd.owner, cmd.bytes));
                    } else {
                        warn!(owner = ?cmd.owner, "HciMux command queue full; dropping command");
                        if cmd.owner == CmdOwner::Ble
                            && cmd.bytes.len() >= 2
                            && let Some(ref btx) = ble_evt_tx
                        {
                            let op = u16::from_le_bytes([cmd.bytes[0], cmd.bytes[1]]);
                            if !send_bounded(btx, synth_cmd_status_hw_failure(op), "ble_cmd_drop").await {
                                warn!("SECURITY: Closing BLE event channel after dropped cmd-drop event (fail-closed)");
                                ble_evt_tx = None;
                            }
                        }
                    }
                    pump_cmd_queue(&mut st, &usb_mux, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;
                }
                _ = watchdog.tick() => {
                    if let Some((op, owner)) = st.expire_in_flight_if_stale(Instant::now()) {
                        if owner == CmdOwner::Ble
                            && let Some(ref btx) = ble_evt_tx
                            && !send_bounded(btx, synth_cmd_status_hw_failure(op), "ble_cmd_timeout").await
                        {
                            warn!("SECURITY: Closing BLE event channel after dropped cmd-timeout event (fail-closed)");
                            ble_evt_tx = None;
                        }
                        pump_cmd_queue(&mut st, &usb_mux, &cl_evt_tx, &mut ble_evt_tx, &classic_events_lost_mux).await;
                    }
                }
            }
        }
    });

    (
        ClassicHciTx { usb, cmd_tx },
        ClassicHciRx {
            events: cl_evt_rx,
            acl: cl_acl_rx,
            events_lost: classic_events_lost,
        },
        ble_transport,
        task,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hci_mux_intercepts_ble_reset_host_buf_mask2_merges_mask_and_splits_nocp_and_acl() {
        let mut st = HciMuxState::new();

        // 1. BLE HCI_Reset & HCI_Host_Buffer_Size MUST synthesize CommandComplete(opcode, 0)!
        for op in [OP_RESET, OP_HOST_BUFFER_SIZE] {
            let cmd = Zeroizing::new(vec![(op & 0xff) as u8, (op >> 8) as u8, 0x00]);
            match HciMuxState::prepare_command(CmdOwner::Ble, cmd) {
                PreparedCommand::Synthesize { owner, event } => {
                    assert_eq!(owner, CmdOwner::Ble);
                    assert_eq!(event, synth_cmd_complete_ok(op));
                }
                _ => panic!("BLE opcode 0x{op:04x} must be synthesized"),
            }
        }

        // 2. BLE Set_Event_Mask with LE-only bit 61 MUST be OR-merged with DUAL_MODE_EVENT_MASK!
        let mut mask_cmd = vec![0x01, 0x0c, 0x08];
        mask_cmd.extend_from_slice(&(1u64 << 61).to_le_bytes());
        match HciMuxState::prepare_command(CmdOwner::Ble, Zeroizing::new(mask_cmd)) {
            PreparedCommand::Forward { opcode, bytes } => {
                assert_eq!(opcode, OP_SET_EVENT_MASK);
                let out_mask = u64::from_le_bytes(bytes[3..11].try_into().unwrap());
                assert_eq!(out_mask, DUAL_MODE_EVENT_MASK);
            }
            _ => panic!("Set_Event_Mask must be forwarded with merged mask"),
        }

        // 3. Set_Event_Mask_Page_2 (0x0c63) MUST strip bit 25 (EncryptionChangeV2)!
        let mut mask2_cmd = vec![0x63, 0x0c, 0x08];
        mask2_cmd.extend_from_slice(&((1u64 << 25) | (1u64 << 23)).to_le_bytes());
        match HciMuxState::prepare_command(CmdOwner::Ble, Zeroizing::new(mask2_cmd)) {
            PreparedCommand::Forward { opcode, bytes } => {
                assert_eq!(opcode, OP_SET_EVENT_MASK_PAGE_2);
                let out_mask = u64::from_le_bytes(bytes[3..11].try_into().unwrap());
                assert_eq!(out_mask, 1u64 << 23);
                assert_eq!(out_mask & (1u64 << 25), 0);
            }
            _ => panic!("Set_Event_Mask_Page_2 must strip bit 25"),
        }

        // 4. CommandComplete routes strictly to the in-flight owner!
        st.in_flight = Some((0x200d, CmdOwner::Ble, Instant::now()));
        let cc = vec![EVT_CMD_COMPLETE, 4, 1, 0x0d, 0x20, 0x00];
        let routed = st.route_event(cc.clone());
        assert_eq!(routed.ble, Some(cc));
        assert!(routed.classic.is_none());
        assert!(st.in_flight.is_none());

        // 5. LE_Enhanced_Connection_Complete (0x0a) & v2 (0x29) register LE handles!
        let le_conn = vec![
            EVT_LE_META,
            10,
            LE_SUBEVT_ENH_CONN_COMPLETE,
            0x00,
            0x40,
            0x00,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let r_le = st.route_event(le_conn);
        assert!(r_le.ble.is_some() && r_le.classic.is_none() && !r_le.ble_disposable);
        assert!(st.le_handles.contains(&0x0040));

        let le_conn_v2 = vec![
            EVT_LE_META,
            10,
            LE_SUBEVT_ENH_CONN_COMPLETE_V2,
            0x00,
            0x41,
            0x00,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        let _ = st.route_event(le_conn_v2);
        assert!(st.le_handles.contains(&0x0041));

        // Unused LE Advertising Report dropped before trouble-host (`ble = None`)
        let adv = vec![EVT_LE_META, 4, LE_SUBEVT_EXT_ADV_REPORT, 1, 0, 0];
        let r_adv = st.route_event(adv);
        assert!(r_adv.ble.is_none() && r_adv.ble_disposable);

        // 6. ACL demux routes handle 0x0040 to BLE and handle 0x000c to Classic!
        assert_eq!(st.route_acl_owner(&[0x40, 0x20, 4, 0]), CmdOwner::Ble);
        assert_eq!(st.route_acl_owner(&[0x0c, 0x20, 4, 0]), CmdOwner::Classic);

        // 7. EncryptionChange (0x08) & EncryptionChangeV2 (0x59) route strictly by handle!
        let enc_le = vec![EVT_ENCRYPTION_CHANGE, 4, 0x00, 0x40, 0x00, 0x01];
        let r_enc_le = st.route_event(enc_le);
        assert!(r_enc_le.ble.is_some() && r_enc_le.classic.is_none());
        let enc2_cl = vec![EVT_ENCRYPTION_CHANGE_V2, 5, 0x00, 0x0c, 0x00, 0x02, 16];
        let r_enc2_cl = st.route_event(enc2_cl);
        assert!(r_enc2_cl.classic.is_some() && r_enc2_cl.ble.is_none());

        // 8. Mixed NumberOfCompletedPackets splits cleanly!
        let nocp = vec![
            EVT_NUM_COMPLETED_PACKETS,
            9,
            2,
            0x0c,
            0x00,
            0x02,
            0x00,
            0x40,
            0x00,
            0x01,
            0x00,
        ];
        let r_nocp = st.route_event(nocp);
        assert_eq!(
            r_nocp.classic,
            Some(vec![EVT_NUM_COMPLETED_PACKETS, 5, 1, 0x0c, 0x00, 0x02, 0x00])
        );
        assert_eq!(
            r_nocp.ble,
            Some(vec![EVT_NUM_COMPLETED_PACKETS, 5, 1, 0x40, 0x00, 0x01, 0x00])
        );

        // 9. DisconnectionComplete(status=0, handle=0x0040) routes to BLE and releases handle!
        let disc_le = vec![EVT_DISCONN_COMPLETE, 4, 0x00, 0x40, 0x00, 0x13];
        let r_disc = st.route_event(disc_le);
        assert!(r_disc.ble.is_some() && r_disc.classic.is_none());
        assert!(!st.le_handles.contains(&0x0040));

        // 10. HardwareError (0x10) broadcasts to BOTH Classic & BLE and clears stale LE handles!
        let hw_err = vec![EVT_HARDWARE_ERROR, 1, 0x42];
        let r_hw = st.route_event(hw_err.clone());
        assert_eq!(r_hw.classic, Some(hw_err.clone()));
        assert_eq!(r_hw.ble, Some(hw_err));
        assert!(st.le_handles.is_empty());

        // 11. Stale in-flight BLE command expiry discards delayed real completion (never steals Classic)!
        let past = Instant::now() - Duration::from_secs(5);
        st.in_flight = Some((0x0406, CmdOwner::Ble, past));
        assert_eq!(
            st.expire_in_flight_if_stale(Instant::now()),
            Some((0x0406, CmdOwner::Ble))
        );
        st.in_flight = Some((0x0406, CmdOwner::Classic, Instant::now()));
        let delayed_ble = vec![EVT_CMD_STATUS, 4, 0x00, 1, 0x06, 0x04];
        let r_delayed = st.route_event(delayed_ble.clone());
        assert!(r_delayed.classic.is_none() && r_delayed.ble.is_none()); // Discarded!
        let real_classic = st.route_event(delayed_ble.clone());
        assert_eq!(real_classic.classic, Some(delayed_ble)); // Classic receives its own!

        // 12. Malformed-length Set_Event_Mask_Page_2 fails closed!
        assert!(matches!(
            HciMuxState::prepare_command(CmdOwner::Ble, Zeroizing::new(vec![0x63, 0x0c, 0x04, 1, 2, 3, 4])),
            PreparedCommand::Synthesize { owner: CmdOwner::Ble, .. }
        ));
    }
}
