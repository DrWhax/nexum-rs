//! Hardened in-line Rust HCI & L2CAP packet firewall / sanitizer sitting between the Intel AX201
//! hardware and Linux's `/dev/vhci` (`bluetooth.ko`).
//!
//! Defends `bluetooth.ko` (ring 0 C) against:
//! - Malformed/truncated/oversized HCI Event, ACL, and SCO frames
//! - Invalid Controller->Host ACL `PB` (`0b00`/`0b11`) or `BC` (`!= 0`) flags, orphaned continuations,
//!   and overlong L2CAP payloads
//! - Multi-fragment L2CAP signaling bypasses (buffers fragmented CID 0x0001/0x0005 signaling PDUs
//!   until complete and validated before releasing to `/dev/vhci`)
//! - Legacy/dangerous fixed L2CAP CIDs (`0x0003` A2MP BleedingTooth CVE-2020-12351, `0x0002` Connectionless)
//! - Malformed LE Legacy, Directed, Extended (CVE-2020-24490), and Periodic Advertising reports
//! - Unsolicited connections from non-allowlisted BD_ADDRs (with TTL-bounded host-initiated tracking,
//!   correct SCO vs ACL reject opcodes, and Command Status/Complete swallowing to preserve HCI flow control)

use crate::hci::{
    MAX_ACL_FRAME_SIZE, MAX_EVENT_FRAME_SIZE, MAX_SCO_FRAME_SIZE, build_command,
    parse_cmd_complete, parse_cmd_status, parse_disconn_complete, parse_sync_conn_complete,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

const HCI_EVT_CONN_COMPLETE: u8 = 0x03;
const HCI_EVT_CONN_REQUEST: u8 = 0x04;
const HCI_EVT_LE_META: u8 = 0x3e;

const LE_SUBEVT_CONN_COMPLETE: u8 = 0x01;
const LE_SUBEVT_ADV_REPORT: u8 = 0x02;
const LE_SUBEVT_ENHANCED_CONN_COMPLETE: u8 = 0x0a;
const LE_SUBEVT_DIRECT_ADV_REPORT: u8 = 0x0b;
const LE_SUBEVT_EXT_ADV_REPORT: u8 = 0x0d;
const LE_SUBEVT_PERIODIC_ADV_REPORT: u8 = 0x0f;
const LE_SUBEVT_ENHANCED_CONN_COMPLETE_V2: u8 = 0x29;

const HCI_OP_CREATE_CONN: u16 = 0x0405;
const HCI_OP_DISCONNECT: u16 = 0x0406;
const HCI_OP_REJECT_CONN_REQ: u16 = 0x040a;
const HCI_OP_REJECT_SYNC_CONN_REQ: u16 = 0x042a;
const HCI_OP_LE_CREATE_CONN: u16 = 0x200d;
const HCI_OP_LE_EXT_CREATE_CONN: u16 = 0x2043;

const L2CAP_CID_NULL: u16 = 0x0000;
const L2CAP_CID_SIGNALING: u16 = 0x0001;
const L2CAP_CID_CONNECTIONLESS: u16 = 0x0002;
const L2CAP_CID_AMP_MANAGER: u16 = 0x0003;
const L2CAP_CID_LE_SIGNALING: u16 = 0x0005;

const MAX_L2CAP_SIGNALING_PDU: usize = 1024;
const MAX_SIGNALING_FRAGMENTS: usize = 32;
const MAX_TRACKED_HANDLES: usize = 256;
const MAX_HOST_INITIATED: usize = 64;
const MAX_PENDING_FW_CMDS: usize = 64;
const HOST_INITIATED_TTL: Duration = Duration::from_secs(30);

/// 6-byte Bluetooth device address stored in canonical wire order (LSB first, matching HCI).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct BdAddr(pub [u8; 6]);

impl BdAddr {
    /// Parse `"AA:BB:CC:DD:EE:FF"` (MSB-first display order) into wire order (LSB first).
    pub fn parse(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        if parts.len() != 6 {
            return Err(format!(
                "Invalid BD_ADDR '{s}': expected 6 colon-separated hex bytes"
            ));
        }
        let mut wire = [0u8; 6];
        for (i, part) in parts.iter().enumerate() {
            if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!(
                    "Invalid hex byte '{part}' in BD_ADDR '{s}' (expected exactly 2 hex digits)"
                ));
            }
            let b = u8::from_str_radix(part, 16)
                .map_err(|_| format!("Invalid hex byte '{part}' in BD_ADDR '{s}'"))?;
            wire[5 - i] = b;
        }
        Ok(Self(wire))
    }

    pub fn from_wire(slice: &[u8]) -> Option<Self> {
        if slice.len() < 6 {
            return None;
        }
        let mut wire = [0u8; 6];
        wire.copy_from_slice(&slice[..6]);
        Some(Self(wire))
    }

    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 6]
    }
}

impl fmt::Display for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.0[5], self.0[4], self.0[3], self.0[2], self.0[1], self.0[0]
        )
    }
}

impl fmt::Debug for BdAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

#[derive(Debug, Clone)]
pub struct FirewallConfig {
    /// If non-empty (or `allowlist_only` is true), only connections to/from these BD_ADDRs
    /// (plus peers our host explicitly initiates connections to within TTL) are allowed.
    pub allowlist: HashSet<BdAddr>,
    pub allowlist_only: bool,
    /// Block L2CAP CID 0x0003 (AMP Manager / A2MP — BleedingTooth CVE-2020-12351).
    pub block_a2mp: bool,
    /// Block L2CAP CID 0x0002 (Connectionless L2CAP).
    pub block_connectionless: bool,
    /// Duration of temporary pairing window opened on SIGUSR1.
    pub pairing_window: Duration,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            allowlist: HashSet::new(),
            allowlist_only: false,
            block_a2mp: true,
            block_connectionless: true,
            pairing_window: Duration::from_secs(60),
        }
    }
}

/// Decision returned by the firewall for an HCI Event or SCO frame.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Drop {
        reason: &'static str,
        reply_cmd: Option<Vec<u8>>,
    },
}

/// Decision returned by the firewall for an HCI ACL frame.
/// Signaling PDUs split across multiple ACL fragments are buffered until complete & validated.
#[derive(Debug, PartialEq, Eq)]
pub enum AclVerdict {
    /// Forward these zero, one, or reassembled-and-validated ACL frames to `/dev/vhci`.
    Forward(Vec<Vec<u8>>),
    /// Drop the ACL packet.
    Drop { reason: &'static str },
}

#[derive(Debug, Default, Clone)]
pub struct FirewallStats {
    pub dropped_malformed: u64,
    pub dropped_a2mp: u64,
    pub dropped_connectionless: u64,
    pub dropped_unallowlisted: u64,
    pub dropped_adv_anomaly: u64,
    pub swallowed_fw_cmd_events: u64,
}

#[derive(Debug, Clone)]
pub struct BlockedEvent {
    pub addr: BdAddr,
    pub reason: &'static str,
    pub at: Instant,
}

const MAX_RECENT_BLOCKED: usize = 16;

#[derive(Debug)]
enum HandleAclState {
    /// Active non-signaling L2CAP PDU: tracks remaining payload bytes expected across continuations.
    Streaming { remaining: usize },
    /// Current L2CAP PDU on this handle was blocked/malformed: drop continuations until next Start.
    Dropping { remaining: usize },
    /// Fragmented L2CAP signaling PDU (CID 0x0001 / 0x0005): buffer raw ACL frames & reassembled
    /// signaling payload until all `expected_len` bytes arrive and pass `validate_l2cap_signaling`.
    BufferingSignaling {
        cid: u16,
        expected_len: usize,
        payload: Vec<u8>,
        frames: Vec<Vec<u8>>,
    },
}

/// Why a connection handle was admitted. Determines whether it stays valid when the pairing
/// window closes or the allowlist changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Via {
    /// Allowlist enforcement was off when the link came up.
    Open,
    /// The peer was on the allowlist.
    Allowlist,
    /// Our host explicitly initiated the connection.
    HostInitiated,
    /// Admitted only because a pairing window was open.
    Pairing,
}

#[derive(Clone, Copy, Debug)]
struct Admitted {
    addr: BdAddr,
    via: Via,
}

pub struct HciFirewall {
    cfg: FirewallConfig,
    /// Peers our host explicitly initiated a connection to, with short expiration TTL.
    host_initiated: HashMap<BdAddr, Instant>,
    /// Connection handles currently blocked (unallowlisted peer awaiting disconnect).
    blocked_handles: HashSet<u16>,
    /// Connection handles (ACL/LE/SCO) the firewall admitted, with the peer and reason. ACL, SCO and
    /// per-connection traffic is only forwarded for admitted handles (default-deny).
    admitted: HashMap<u16, Admitted>,
    /// Handles revoked after `bluetooth.ko` already saw their Connection Complete: their data is
    /// blocked, but their Disconnection Complete must still reach the kernel to keep it in sync.
    revoked: HashSet<u16>,
    /// Per-ACL-handle L2CAP framing & signaling-reassembly state.
    acl_state: HashMap<u16, HandleAclState>,
    /// Opcodes injected directly by the firewall (so their Command Status/Complete events
    /// are swallowed instead of leaking to `bluetooth.ko` and desyncing HCI flow control).
    pending_fw_cmds: HashMap<u16, usize>,
    /// Temporary pairing window expiration (opened by SIGUSR1 or control socket).
    pairing_until: Option<Instant>,
    /// The one new peer the open pairing window admits. Set when the window is opened for a
    /// specific address, or bound to the first new peer admitted through an address-less window.
    pairing_target: Option<BdAddr>,
    /// Ring buffer of recently rejected peer MACs for UI visibility & 1-click allowlisting.
    recent_blocked: VecDeque<BlockedEvent>,
    pub stats: FirewallStats,
}

impl HciFirewall {
    pub fn new(cfg: FirewallConfig) -> Self {
        Self {
            cfg,
            host_initiated: HashMap::new(),
            blocked_handles: HashSet::new(),
            admitted: HashMap::new(),
            revoked: HashSet::new(),
            acl_state: HashMap::new(),
            pending_fw_cmds: HashMap::new(),
            pairing_until: None,
            pairing_target: None,
            recent_blocked: VecDeque::with_capacity(MAX_RECENT_BLOCKED),
            stats: FirewallStats::default(),
        }
    }

    /// Open a temporary pairing window with the default configured duration.
    pub fn open_pairing_window(&mut self) {
        self.open_pairing_window_for(self.cfg.pairing_window);
    }

    /// Open a temporary pairing window for a specific duration (clamped 1..=600s).
    pub fn open_pairing_window_for(&mut self, dur: Duration) {
        self.open_pairing_window_for_addr(dur, None);
    }

    /// Open a temporary pairing window admitting exactly one new peer: `target` if given, otherwise
    /// the first new peer that connects (the window then binds to it). Links admitted only through
    /// the window are disconnected when it closes unless the peer has been allowlisted by then.
    pub fn open_pairing_window_for_addr(&mut self, dur: Duration, target: Option<BdAddr>) {
        let clamped = dur.clamp(Duration::from_secs(1), Duration::from_secs(600));
        self.pairing_until = Some(Instant::now() + clamped);
        self.pairing_target = target;
        info!(
            secs = clamped.as_secs(),
            target = ?target.map(|a| a.to_string()),
            "Firewall pairing window OPENED — admitting one new peer temporarily"
        );
    }

    /// Immediately close any active pairing window and resume allowlist enforcement.
    pub fn close_pairing_window(&mut self) {
        self.pairing_target = None;
        if self.pairing_until.take().is_some() {
            info!("Firewall pairing window CLOSED — allowlist enforcement resumed");
        }
    }

    pub fn pairing_remaining_secs(&mut self) -> u64 {
        if let Some(until) = self.pairing_until {
            let now = Instant::now();
            if now < until {
                return until.duration_since(now).as_secs().max(1);
            }
            self.pairing_until = None;
            self.pairing_target = None;
            info!("Firewall pairing window EXPIRED — allowlist enforcement resumed");
        }
        0
    }

    pub fn config(&self) -> &FirewallConfig {
        &self.cfg
    }

    pub fn set_policy(
        &mut self,
        block_a2mp: Option<bool>,
        block_connectionless: Option<bool>,
        allowlist_only: Option<bool>,
    ) {
        if let Some(v) = block_a2mp {
            self.cfg.block_a2mp = v;
        }
        if let Some(v) = block_connectionless {
            self.cfg.block_connectionless = v;
        }
        if let Some(v) = allowlist_only {
            self.cfg.allowlist_only = v;
        }
        info!(
            block_a2mp = self.cfg.block_a2mp,
            block_connectionless = self.cfg.block_connectionless,
            allowlist_only = self.cfg.allowlist_only,
            "Updated firewall policy live"
        );
    }

    pub fn add_allow(&mut self, addr: BdAddr) -> bool {
        let added = self.cfg.allowlist.insert(addr);
        if added {
            info!(%addr, "Added peer to firewall allowlist");
        }
        added
    }

    pub fn remove_allow(&mut self, addr: BdAddr) -> bool {
        let removed = self.cfg.allowlist.remove(&addr);
        self.host_initiated.remove(&addr);
        // Demote any existing HostInitiated link for this address so revoke_stale_links()
        // immediately disconnects it and handle_permitted() blocks its ACL/SCO traffic!
        for a in self.admitted.values_mut() {
            if a.addr == addr && a.via == Via::HostInitiated {
                a.via = Via::Allowlist;
            }
        }
        if removed {
            info!(%addr, "Removed peer from firewall allowlist");
        }
        removed
    }

    pub fn allowlist_sorted(&self) -> Vec<BdAddr> {
        let mut list: Vec<BdAddr> = self.cfg.allowlist.iter().copied().collect();
        list.sort_by_key(|a| a.to_string());
        list
    }

    pub fn recent_blocked(&self) -> &VecDeque<BlockedEvent> {
        &self.recent_blocked
    }

    fn record_blocked(&mut self, addr: BdAddr, reason: &'static str) {
        self.recent_blocked.retain(|e| e.addr != addr);
        if self.recent_blocked.len() >= MAX_RECENT_BLOCKED {
            self.recent_blocked.pop_back();
        }
        self.recent_blocked.push_front(BlockedEvent {
            addr,
            reason,
            at: Instant::now(),
        });
    }

    fn is_pairing_open(&mut self) -> bool {
        if let Some(until) = self.pairing_until {
            if Instant::now() < until {
                return true;
            }
            self.pairing_until = None;
            self.pairing_target = None;
            info!("Firewall pairing window EXPIRED — allowlist enforcement resumed");
        }
        false
    }

    fn allowlist_policy_active(&self) -> bool {
        self.cfg.allowlist_only || !self.cfg.allowlist.is_empty()
    }

    /// Decide whether `addr` may connect now, and why.
    fn admission_for(&mut self, addr: BdAddr) -> Option<Via> {
        if !self.allowlist_policy_active() {
            return Some(Via::Open);
        }
        if self.cfg.allowlist.contains(&addr) {
            return Some(Via::Allowlist);
        }
        // When a pairing window is open, classify non-allowlisted links as Via::Pairing even if
        // outbound (`bluetoothctl connect`) so closing the window without allowlisting revokes them!
        if self.is_pairing_open() && self.pairing_target.is_none_or(|t| t == addr) {
            return Some(Via::Pairing);
        }
        let now = Instant::now();
        self.host_initiated.retain(|_, exp| *exp > now);
        if self.host_initiated.contains_key(&addr) {
            return Some(Via::HostInitiated);
        }
        None
    }

    fn is_peer_allowed(&mut self, addr: BdAddr) -> bool {
        self.admission_for(addr).is_some()
    }

    /// Record a successfully established link. An address-less pairing window binds to the first
    /// new peer it admits, so it can never admit a second one.
    fn admit(&mut self, handle: u16, addr: BdAddr, via: Via) {
        if via == Via::Pairing && self.pairing_target.is_none() {
            info!(%addr, "Firewall pairing window bound to first new peer");
            self.pairing_target = Some(addr);
        }
        self.blocked_handles.remove(&handle);
        self.admitted.insert(handle, Admitted { addr, via });
    }

    /// Whether an admitted link is still permitted under the current policy.
    fn still_valid(&mut self, a: Admitted) -> bool {
        match a.via {
            Via::HostInitiated => !self.cfg.allowlist_only || self.cfg.allowlist.contains(&a.addr),
            Via::Open => !self.allowlist_policy_active() || self.cfg.allowlist.contains(&a.addr),
            Via::Allowlist => self.cfg.allowlist.contains(&a.addr),
            Via::Pairing => {
                self.cfg.allowlist.contains(&a.addr)
                    || (self.is_pairing_open() && self.pairing_target == Some(a.addr))
            }
        }
    }

    /// Disconnect every admitted link that the current policy no longer permits (pairing window
    /// closed, peer removed from the allowlist, policy tightened). Returns the HCI_Disconnect
    /// commands to send to the controller. Call periodically and after policy changes.
    pub fn revoke_stale_links(&mut self) -> Vec<Vec<u8>> {
        let stale: Vec<(u16, Admitted)> = self
            .admitted
            .iter()
            .map(|(&h, &a)| (h, a))
            .collect::<Vec<_>>()
            .into_iter()
            .filter(|&(_, a)| !self.still_valid(a))
            .collect();
        let mut cmds = Vec::new();
        for (handle, a) in stale {
            warn!(addr = %a.addr, handle, via = ?a.via, "Firewall REVOKING link no longer permitted by policy");
            self.admitted.remove(&handle);
            self.acl_state.remove(&handle);
            self.blocked_handles.insert(handle);
            self.revoked.insert(handle);
            self.record_blocked(a.addr, "revoked_link");
            cmds.push(self.disconnect_cmd(handle));
        }
        cmds
    }

    /// Default-deny gate for ACL/SCO data: the handle must be admitted and still permitted.
    fn handle_permitted(&mut self, handle: u16) -> bool {
        match self.admitted.get(&handle).copied() {
            Some(a) => self.still_valid(a),
            None => false,
        }
    }

    fn record_fw_reply(&mut self, opcode: u16, params: &[u8]) -> Vec<u8> {
        if self.pending_fw_cmds.len() < MAX_PENDING_FW_CMDS || self.pending_fw_cmds.contains_key(&opcode) {
            let entry = self.pending_fw_cmds.entry(opcode).or_insert(0);
            *entry = entry.saturating_add(1);
        }
        build_command(opcode, params)
    }

    /// Roll back a `record_fw_reply` counter when sending the HCI command over USB fails, so the
    /// next legitimate `bluetooth.ko` command with the same opcode doesn't have its status swallowed.
    pub fn cancel_fw_reply(&mut self, cmd: &[u8]) {
        if cmd.len() >= 2 {
            let opcode = u16::from_le_bytes([cmd[0], cmd[1]]);
            if let Some(cnt) = self.pending_fw_cmds.get_mut(&opcode) {
                if *cnt <= 1 {
                    self.pending_fw_cmds.remove(&opcode);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }

    fn insert_host_initiated(&mut self, addr: BdAddr, exp: Instant) {
        let now = Instant::now();
        self.host_initiated.retain(|_, e| *e > now);
        if self.host_initiated.len() >= MAX_HOST_INITIATED && !self.host_initiated.contains_key(&addr) {
            return;
        }
        self.host_initiated.insert(addr, exp);
    }

    fn insert_blocked_handle(&mut self, handle: u16) {
        // Handles are 12-bit, so this set is naturally bounded (<= 4096); never skip an insert
        // (silently failing to block would be fail-open).
        self.admitted.remove(&handle);
        self.blocked_handles.insert(handle);
    }

    fn insert_acl_state(&mut self, handle: u16, state: HandleAclState) -> bool {
        if self.acl_state.len() >= MAX_TRACKED_HANDLES && !self.acl_state.contains_key(&handle) {
            self.stats.dropped_malformed += 1;
            warn!(handle, "Firewall DROPPED ACL fragment (tracked handle table full)");
            return false;
        }
        self.acl_state.insert(handle, state);
        true
    }

    /// Observe an outgoing HCI Command from the host (`/dev/vhci` -> USB).
    pub fn on_host_command(&mut self, cmd: &[u8]) {
        if cmd.len() < 3 {
            return;
        }
        let opcode = u16::from_le_bytes([cmd[0], cmd[1]]);
        let plen = cmd[2] as usize;
        if cmd.len() < 3 + plen {
            return;
        }
        let params = &cmd[3..3 + plen];
        let now = Instant::now();

        match opcode {
            // HCI_Reset
            0x0c03 => {
                self.blocked_handles.clear();
                self.admitted.clear();
                self.revoked.clear();
                self.acl_state.clear();
                self.host_initiated.clear();
                self.pending_fw_cmds.clear();
            }
            // HCI_Create_Connection: params[0..6] = BD_ADDR
            HCI_OP_CREATE_CONN => {
                if let Some(addr) = BdAddr::from_wire(params)
                    && !addr.is_zero()
                {
                    self.insert_host_initiated(addr, now + HOST_INITIATED_TTL);
                }
            }
            // HCI_LE_Create_Connection: params[4] = Initiator_Filter_Policy, params[6..12] = Peer_Address
            HCI_OP_LE_CREATE_CONN => {
                if params.len() >= 12 && params[4] == 0x00
                    && let Some(addr) = BdAddr::from_wire(&params[6..12])
                    && !addr.is_zero()
                {
                    self.insert_host_initiated(addr, now + HOST_INITIATED_TTL);
                }
            }
            // HCI_LE_Extended_Create_Connection: params[0] = Initiator_Filter_Policy, params[3..9] = Peer_Address
            HCI_OP_LE_EXT_CREATE_CONN => {
                if params.len() >= 9 && params[0] == 0x00
                    && let Some(addr) = BdAddr::from_wire(&params[3..9])
                    && !addr.is_zero()
                {
                    self.insert_host_initiated(addr, now + HOST_INITIATED_TTL);
                }
            }
            _ => {}
        }
    }

    /// Inspect an incoming HCI Event (`0x04`) before forwarding to `/dev/vhci`.
    pub fn filter_event(&mut self, evt: &[u8]) -> Verdict {
        if evt.len() < 2
            || evt.len() > MAX_EVENT_FRAME_SIZE
            || evt.len() != 2 + evt[1] as usize
        {
            self.stats.dropped_malformed += 1;
            warn!(len = evt.len(), "Firewall DROPPED malformed HCI event");
            return Verdict::Drop {
                reason: "malformed_hci_event",
                reply_cmd: None,
            };
        }

        // Swallow Command Status / Command Complete events belonging to firewall-injected commands
        // so `bluetooth.ko` never sees unsolicited replies or loses HCI command slot tracking.
        if let Some(cs) = parse_cmd_status(evt)
            && let Some(cnt) = self.pending_fw_cmds.get_mut(&cs.opcode)
            && *cnt > 0
        {
            *cnt -= 1;
            if *cnt == 0 {
                self.pending_fw_cmds.remove(&cs.opcode);
            }
            self.stats.swallowed_fw_cmd_events += 1;
            debug!(opcode = format_args!("0x{:04x}", cs.opcode), "Swallowed Command Status for firewall reply");
            return Verdict::Drop {
                reason: "swallowed_fw_cmd_status",
                reply_cmd: None,
            };
        }
        if let Some(cc) = parse_cmd_complete(evt)
            && let Some(cnt) = self.pending_fw_cmds.get_mut(&cc.opcode)
            && *cnt > 0
        {
            *cnt -= 1;
            if *cnt == 0 {
                self.pending_fw_cmds.remove(&cc.opcode);
            }
            self.stats.swallowed_fw_cmd_events += 1;
            debug!(opcode = format_args!("0x{:04x}", cc.opcode), "Swallowed Command Complete for firewall reply");
            return Verdict::Drop {
                reason: "swallowed_fw_cmd_complete",
                reply_cmd: None,
            };
        }

        let code = evt[0];
        let params = &evt[2..];

        match code {
            // Incoming BR/EDR Connection Request: [bd_addr: 6, cod: 3, link_type: 1]
            HCI_EVT_CONN_REQUEST => {
                if params.len() < 10 {
                    self.stats.dropped_malformed += 1;
                    return Verdict::Drop {
                        reason: "truncated_conn_request",
                        reply_cmd: None,
                    };
                }
                let addr = BdAddr::from_wire(&params[0..6]).unwrap();
                let link_type = params[9];
                if !self.is_peer_allowed(addr) {
                    self.stats.dropped_unallowlisted += 1;
                    self.record_blocked(addr, "unallowlisted_conn_request");
                    warn!(%addr, link_type, "Firewall REJECTED unsolicited BR/EDR Connection Request");
                    let mut reject_params = [0u8; 7];
                    reject_params[0..6].copy_from_slice(&addr.0);
                    reject_params[6] = 0x0d; // Limited Resources
                    let reject_op = if link_type == 0x01 {
                        HCI_OP_REJECT_CONN_REQ
                    } else {
                        HCI_OP_REJECT_SYNC_CONN_REQ
                    };
                    let cmd = self.record_fw_reply(reject_op, &reject_params);
                    return Verdict::Drop {
                        reason: "unallowlisted_conn_request",
                        reply_cmd: Some(cmd),
                    };
                }
            }
            // BR/EDR Connection Complete: [status: 1, handle: 2, bd_addr: 6, link_type: 1, enc: 1]
            HCI_EVT_CONN_COMPLETE => {
                if params.len() < 11 {
                    self.stats.dropped_malformed += 1;
                    return Verdict::Drop {
                        reason: "truncated_conn_complete",
                        reply_cmd: None,
                    };
                }
                let status = params[0];
                let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0fff;
                let addr = BdAddr::from_wire(&params[3..9]).unwrap();
                let via = if status == 0 { self.admission_for(addr) } else { None };
                if status == 0
                    && let Some(via) = via
                {
                    self.admit(handle, addr, via);
                }
                if status == 0 && via.is_none() {
                    self.stats.dropped_unallowlisted += 1;
                    self.record_blocked(addr, "unallowlisted_conn_complete");
                    self.insert_blocked_handle(handle);
                    warn!(%addr, handle, "Firewall DISCONNECTING unallowlisted BR/EDR peer");
                    let cmd = self.disconnect_cmd(handle);
                    return Verdict::Drop {
                        reason: "unallowlisted_conn_complete",
                        reply_cmd: Some(cmd),
                    };
                }
            }
            // Disconnection Complete
            0x05 => {
                if let Some(dc) = parse_disconn_complete(evt) {
                    // A failed disconnect (status != 0) means the link is still up: keep its
                    // block/admission state, otherwise its traffic would stop being filtered.
                    if dc.status != 0 {
                        return Verdict::Allow;
                    }
                    self.acl_state.remove(&dc.handle);
                    self.admitted.remove(&dc.handle);
                    if self.revoked.remove(&dc.handle) {
                        // The kernel knows this link: forward its Disconnection Complete.
                        self.blocked_handles.remove(&dc.handle);
                        return Verdict::Allow;
                    }
                    if self.blocked_handles.remove(&dc.handle) {
                        return Verdict::Drop {
                            reason: "blocked_handle_disconn",
                            reply_cmd: None,
                        };
                    }
                }
            }
            // Synchronous Connection Complete
            0x2c => {
                if let Some(sc) = parse_sync_conn_complete(evt)
                    && sc.status == 0
                    && params.len() >= 9
                {
                    let addr = BdAddr::from_wire(&params[3..9]).unwrap();
                    // SCO rides on an ACL link: it is only permitted for a peer with an admitted,
                    // still-valid ACL link (or one the current policy admits outright).
                    let acl_via = self
                        .admitted
                        .values()
                        .copied()
                        .filter(|a| a.addr == addr)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .find(|&a| self.still_valid(a))
                        .map(|a| a.via);
                    let via = acl_via.or_else(|| self.admission_for(addr));
                    if let Some(via) = via {
                        self.admitted.insert(sc.handle, Admitted { addr, via });
                    } else {
                        self.stats.dropped_unallowlisted += 1;
                        self.insert_blocked_handle(sc.handle);
                        warn!(%addr, handle = sc.handle, "Firewall DISCONNECTING unallowlisted SCO link");
                        let cmd = self.disconnect_cmd(sc.handle);
                        return Verdict::Drop {
                            reason: "unallowlisted_sco",
                            reply_cmd: Some(cmd),
                        };
                    }
                }
            }
            // LE Meta Event
            HCI_EVT_LE_META => {
                if params.is_empty() {
                    self.stats.dropped_malformed += 1;
                    return Verdict::Drop {
                        reason: "empty_le_meta",
                        reply_cmd: None,
                    };
                }
                let subevent = params[0];
                match subevent {
                    LE_SUBEVT_CONN_COMPLETE
                    | LE_SUBEVT_ENHANCED_CONN_COMPLETE
                    | LE_SUBEVT_ENHANCED_CONN_COMPLETE_V2 => {
                        // All three share prefix: [sub:1, status:1, handle:2, role:1, addr_type:1, addr:6, ...]
                        if params.len() < 12 {
                            self.stats.dropped_malformed += 1;
                            return Verdict::Drop {
                                reason: "truncated_le_conn_complete",
                                reply_cmd: None,
                            };
                        }
                        let status = params[1];
                        let handle = u16::from_le_bytes([params[2], params[3]]) & 0x0fff;
                        let addr = BdAddr::from_wire(&params[6..12]).unwrap();
                        let via = if status == 0 { self.admission_for(addr) } else { None };
                        if status == 0
                            && let Some(via) = via
                        {
                            self.admit(handle, addr, via);
                        }
                        if status == 0 && via.is_none() {
                            self.stats.dropped_unallowlisted += 1;
                            self.record_blocked(addr, "unallowlisted_le_conn");
                            self.insert_blocked_handle(handle);
                            warn!(%addr, handle, subevent, "Firewall DISCONNECTING unallowlisted LE peer");
                            let cmd = self.disconnect_cmd(handle);
                            return Verdict::Drop {
                                reason: "unallowlisted_le_conn",
                                reply_cmd: Some(cmd),
                            };
                        }
                    }
                    LE_SUBEVT_ADV_REPORT => {
                        if !validate_le_adv_report(&params[1..]) {
                            self.stats.dropped_adv_anomaly += 1;
                            warn!("Firewall DROPPED malformed LE Advertising Report");
                            return Verdict::Drop {
                                reason: "malformed_le_adv_report",
                                reply_cmd: None,
                            };
                        }
                    }
                    LE_SUBEVT_DIRECT_ADV_REPORT => {
                        if !validate_le_direct_adv_report(&params[1..]) {
                            self.stats.dropped_adv_anomaly += 1;
                            warn!("Firewall DROPPED malformed LE Direct Advertising Report");
                            return Verdict::Drop {
                                reason: "malformed_le_direct_adv_report",
                                reply_cmd: None,
                            };
                        }
                    }
                    LE_SUBEVT_EXT_ADV_REPORT => {
                        if !validate_le_ext_adv_report(&params[1..]) {
                            self.stats.dropped_adv_anomaly += 1;
                            warn!("Firewall DROPPED malformed/oversized LE Extended Advertising Report");
                            return Verdict::Drop {
                                reason: "malformed_le_ext_adv_report",
                                reply_cmd: None,
                            };
                        }
                    }
                    LE_SUBEVT_PERIODIC_ADV_REPORT => {
                        if !validate_le_periodic_adv_report(&params[1..]) {
                            self.stats.dropped_adv_anomaly += 1;
                            warn!("Firewall DROPPED malformed LE Periodic Advertising Report");
                            return Verdict::Drop {
                                reason: "malformed_le_periodic_adv_report",
                                reply_cmd: None,
                            };
                        }
                    }
                    // Drop handle-bearing LE Meta subevents targeting blocked handles before /dev/vhci:
                    // 0x03 Connection Update Complete (status + handle@2..4),
                    // 0x04 Read Remote Features Complete (status + handle@2..4),
                    // 0x05 Long Term Key Request (handle@1..3),
                    // 0x06 Remote Connection Parameter Request (handle@1..3),
                    // 0x07 Data Length Change (handle@1..3),
                    // 0x0c PHY Update Complete (status + handle@2..4)
                    0x03 | 0x04 | 0x0c if params.len() >= 4 => {
                        let handle = u16::from_le_bytes([params[2], params[3]]) & 0x0fff;
                        if self.blocked_handles.contains(&handle) {
                            return Verdict::Drop {
                                reason: "le_meta_event_for_blocked_handle",
                                reply_cmd: None,
                            };
                        }
                    }
                    0x05 | 0x06 | 0x07 if params.len() >= 3 => {
                        let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0fff;
                        if self.blocked_handles.contains(&handle) {
                            return Verdict::Drop {
                                reason: "le_meta_event_for_blocked_handle",
                                reply_cmd: None,
                            };
                        }
                    }
                    _ => {}
                }
            }
            // Drop handle-bearing classic/common HCI events targeting blocked handles before /dev/vhci:
            // 0x08 Encryption Change, 0x0b Read Remote Supported Features, 0x0c Read Remote Version,
            // 0x20 Page Scan Repetition Mode? (addr), 0x30 Encryption Key Refresh Complete, 0x59 Encryption Change v2
            0x08 | 0x0b | 0x0c | 0x30 | 0x59 if params.len() >= 3 => {
                let handle = u16::from_le_bytes([params[1], params[2]]) & 0x0fff;
                if self.blocked_handles.contains(&handle) {
                    return Verdict::Drop {
                        reason: "hci_event_for_blocked_handle",
                        reply_cmd: None,
                    };
                }
            }
            _ => {}
        }

        Verdict::Allow
    }

    /// Inspect an incoming HCI ACL frame (`0x02`) before forwarding to `/dev/vhci`.
    pub fn filter_acl(&mut self, acl: &[u8]) -> AclVerdict {
        if acl.len() < 4 || acl.len() > MAX_ACL_FRAME_SIZE {
            self.stats.dropped_malformed += 1;
            return AclVerdict::Drop {
                reason: "invalid_acl_size",
            };
        }
        let handle_flags = u16::from_le_bytes([acl[0], acl[1]]);
        let handle = handle_flags & 0x0fff;
        let pb = (handle_flags >> 12) & 0x03;
        let bc = (handle_flags >> 14) & 0x03;
        let dlen = u16::from_le_bytes([acl[2], acl[3]]) as usize;

        if acl.len() != 4 + dlen {
            self.stats.dropped_malformed += 1;
            warn!(actual = acl.len(), expected = 4 + dlen, "Firewall DROPPED mismatched ACL length");
            return AclVerdict::Drop {
                reason: "mismatched_acl_len",
            };
        }

        // Controller->Host broadcast ACL packets (BC != 0) are never valid for point-to-point links.
        if bc != 0 {
            self.stats.dropped_malformed += 1;
            warn!(handle, bc, "Firewall DROPPED Controller->Host broadcast ACL packet");
            return AclVerdict::Drop {
                reason: "invalid_acl_bc_flag",
            };
        }

        // Core Spec Vol 4 Part E 5.4.2: Controller->Host PB MUST be 0b10 (Start) or 0b01 (Continuation).
        if pb != 0b10 && pb != 0b01 {
            self.stats.dropped_malformed += 1;
            warn!(handle, pb, "Firewall DROPPED invalid Controller->Host ACL PB flag");
            return AclVerdict::Drop {
                reason: "invalid_acl_pb_flag",
            };
        }

        if self.blocked_handles.contains(&handle) {
            self.stats.dropped_unallowlisted += 1;
            return AclVerdict::Drop {
                reason: "blocked_handle_acl",
            };
        }
        // Default-deny: only admitted links that the current policy still permits get data through
        // (covers links admitted during a pairing window that has since closed, peers removed from
        // the allowlist, and ACL racing ahead of its Connection Complete).
        if !self.handle_permitted(handle) {
            self.stats.dropped_unallowlisted += 1;
            self.acl_state.remove(&handle);
            return AclVerdict::Drop {
                reason: "unadmitted_handle_acl",
            };
        }

        let payload = &acl[4..];

        // Continuation fragment (PB == 0b01)
        if pb == 0b01 {
            // Reject 0-byte continuation fragments (prevents infinite BufferingSignaling OOM DoS!)
            if payload.is_empty() {
                self.stats.dropped_malformed += 1;
                self.acl_state.remove(&handle);
                warn!(handle, "Firewall DROPPED empty (0-byte) ACL continuation fragment");
                return AclVerdict::Drop {
                    reason: "empty_acl_continuation",
                };
            }
            let Some(state) = self.acl_state.remove(&handle) else {
                // Orphaned continuation without a prior Start fragment!
                self.stats.dropped_malformed += 1;
                warn!(handle, "Firewall DROPPED orphaned ACL continuation fragment");
                return AclVerdict::Drop {
                    reason: "orphaned_acl_continuation",
                };
            };

            match state {
                HandleAclState::Streaming { remaining } => {
                    if payload.len() > remaining {
                        self.stats.dropped_malformed += 1;
                        warn!(handle, got = payload.len(), remaining, "Firewall DROPPED oversized ACL continuation");
                        return AclVerdict::Drop {
                            reason: "oversized_acl_continuation",
                        };
                    }
                    let next_rem = remaining - payload.len();
                    if next_rem > 0 {
                        self.acl_state
                            .insert(handle, HandleAclState::Streaming { remaining: next_rem });
                    }
                    return AclVerdict::Forward(vec![acl.to_vec()]);
                }
                HandleAclState::Dropping { remaining } => {
                    let next_rem = remaining.saturating_sub(payload.len());
                    if next_rem > 0 {
                        self.acl_state
                            .insert(handle, HandleAclState::Dropping { remaining: next_rem });
                    }
                    return AclVerdict::Drop {
                        reason: "dropped_start_continuation",
                    };
                }
                HandleAclState::BufferingSignaling {
                    cid,
                    expected_len,
                    payload: mut sig_buf,
                    mut frames,
                } => {
                    if frames.len() >= MAX_SIGNALING_FRAGMENTS {
                        self.stats.dropped_malformed += 1;
                        warn!(handle, cid = format_args!("0x{:04x}", cid), "Firewall DROPPED excessively fragmented L2CAP signaling");
                        return AclVerdict::Drop {
                            reason: "too_many_l2cap_signaling_frags",
                        };
                    }
                    if sig_buf.len() + payload.len() > expected_len {
                        self.stats.dropped_malformed += 1;
                        warn!(handle, cid = format_args!("0x{:04x}", cid), "Firewall DROPPED oversized fragmented L2CAP signaling");
                        return AclVerdict::Drop {
                            reason: "oversized_l2cap_signaling",
                        };
                    }
                    sig_buf.extend_from_slice(payload);
                    frames.push(acl.to_vec());

                    if sig_buf.len() < expected_len {
                        self.acl_state.insert(
                            handle,
                            HandleAclState::BufferingSignaling {
                                cid,
                                expected_len,
                                payload: sig_buf,
                                frames,
                            },
                        );
                        // Hold until complete signaling PDU arrives and validates.
                        return AclVerdict::Forward(Vec::new());
                    }

                    if !validate_l2cap_signaling(cid, &sig_buf) {
                        self.stats.dropped_malformed += 1;
                        warn!(handle, cid = format_args!("0x{:04x}", cid), "Firewall DROPPED malformed multi-fragment L2CAP signaling");
                        return AclVerdict::Drop {
                            reason: "malformed_l2cap_signaling",
                        };
                    }

                    return AclVerdict::Forward(frames);
                }
            }
        }

        // Start fragment (PB == 0b10): must carry a 4-byte L2CAP header
        if payload.len() < 4 {
            self.stats.dropped_malformed += 1;
            self.acl_state.remove(&handle);
            warn!(handle, len = payload.len(), "Firewall DROPPED ACL start shorter than L2CAP header");
            return AclVerdict::Drop {
                reason: "truncated_l2cap_hdr",
            };
        }

        let l2cap_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
        let l2cap_cid = u16::from_le_bytes([payload[2], payload[3]]);
        let l2cap_body = &payload[4..];

        // Reject start fragments carrying MORE bytes than the L2CAP header declares.
        if l2cap_body.len() > l2cap_len {
            self.stats.dropped_malformed += 1;
            self.acl_state.remove(&handle);
            warn!(handle, body = l2cap_body.len(), l2cap_len, "Firewall DROPPED overlong L2CAP start fragment");
            return AclVerdict::Drop {
                reason: "overlong_l2cap_start",
            };
        }

        let remaining = l2cap_len - l2cap_body.len();

        // Reject L2CAP NULL CID (0x0000, forbidden by Bluetooth Core Spec Vol 3 Part A §2.1)
        if l2cap_cid == L2CAP_CID_NULL {
            self.stats.dropped_malformed += 1;
            if remaining > 0 {
                self.insert_acl_state(handle, HandleAclState::Dropping { remaining });
            } else {
                self.acl_state.remove(&handle);
            }
            warn!(handle, "Firewall DROPPED L2CAP NULL CID (0x0000) frame");
            return AclVerdict::Drop {
                reason: "invalid_l2cap_null_cid",
            };
        }

        if self.cfg.block_a2mp && l2cap_cid == L2CAP_CID_AMP_MANAGER {
            self.stats.dropped_a2mp += 1;
            if remaining > 0 {
                self.insert_acl_state(handle, HandleAclState::Dropping { remaining });
            } else {
                self.acl_state.remove(&handle);
            }
            warn!(handle, "Firewall BLOCKED L2CAP A2MP (CID 0x0003) frame");
            return AclVerdict::Drop {
                reason: "blocked_l2cap_a2mp",
            };
        }

        if self.cfg.block_connectionless && l2cap_cid == L2CAP_CID_CONNECTIONLESS {
            self.stats.dropped_connectionless += 1;
            if remaining > 0 {
                self.insert_acl_state(handle, HandleAclState::Dropping { remaining });
            } else {
                self.acl_state.remove(&handle);
            }
            warn!(handle, "Firewall BLOCKED L2CAP Connectionless (CID 0x0002) frame");
            return AclVerdict::Drop {
                reason: "blocked_l2cap_connectionless",
            };
        }

        if l2cap_cid == L2CAP_CID_SIGNALING || l2cap_cid == L2CAP_CID_LE_SIGNALING {
            if l2cap_len == 0 || l2cap_len > MAX_L2CAP_SIGNALING_PDU {
                self.stats.dropped_malformed += 1;
                if remaining > 0 {
                    self.insert_acl_state(handle, HandleAclState::Dropping { remaining });
                } else {
                    self.acl_state.remove(&handle);
                }
                warn!(handle, l2cap_len, "Firewall DROPPED oversized/empty L2CAP signaling PDU");
                return AclVerdict::Drop {
                    reason: "invalid_l2cap_signaling_len",
                };
            }

            if remaining == 0 {
                self.acl_state.remove(&handle);
                if !validate_l2cap_signaling(l2cap_cid, l2cap_body) {
                    self.stats.dropped_malformed += 1;
                    warn!(handle, cid = format_args!("0x{:04x}", l2cap_cid), "Firewall DROPPED malformed L2CAP signaling frame");
                    return AclVerdict::Drop {
                        reason: "malformed_l2cap_signaling",
                    };
                }
                return AclVerdict::Forward(vec![acl.to_vec()]);
            }

            // Fragmented signaling PDU: buffer until all fragments arrive and validate!
            let mut sig_buf = Vec::with_capacity(l2cap_len);
            sig_buf.extend_from_slice(l2cap_body);
            if !self.insert_acl_state(
                handle,
                HandleAclState::BufferingSignaling {
                    cid: l2cap_cid,
                    expected_len: l2cap_len,
                    payload: sig_buf,
                    frames: vec![acl.to_vec()],
                },
            ) {
                return AclVerdict::Drop {
                    reason: "acl_table_full",
                };
            }
            return AclVerdict::Forward(Vec::new());
        }

        if remaining > 0 {
            if !self.insert_acl_state(handle, HandleAclState::Streaming { remaining }) {
                return AclVerdict::Drop {
                    reason: "acl_table_full",
                };
            }
        } else {
            self.acl_state.remove(&handle);
        }
        AclVerdict::Forward(vec![acl.to_vec()])
    }

    /// Inspect an incoming HCI SCO frame (`0x03`) before forwarding to `/dev/vhci`.
    pub fn filter_sco(&mut self, sco: &[u8]) -> Verdict {
        if sco.len() < 3
            || sco.len() > MAX_SCO_FRAME_SIZE
            || sco.len() != 3 + sco[2] as usize
        {
            self.stats.dropped_malformed += 1;
            return Verdict::Drop {
                reason: "malformed_sco_frame",
                reply_cmd: None,
            };
        }
        let handle = u16::from_le_bytes([sco[0], sco[1]]) & 0x0fff;
        if self.blocked_handles.contains(&handle) || !self.handle_permitted(handle) {
            self.stats.dropped_unallowlisted += 1;
            return Verdict::Drop {
                reason: "blocked_handle_sco",
                reply_cmd: None,
            };
        }
        Verdict::Allow
    }

    fn disconnect_cmd(&mut self, handle: u16) -> Vec<u8> {
        let h = handle.to_le_bytes();
        self.record_fw_reply(HCI_OP_DISCONNECT, &[h[0], h[1], 0x13])
    }
}

/// Validate an L2CAP signaling PDU (`[code:1, ident:1, len:2, data:len]` commands) per command:
/// framing, nonzero identifier, a code valid for the channel (BR/EDR CID 1 vs LE CID 5), the exact
/// per-command length, PSM/CID/MTU/MPS ranges, and strict configuration-option TLVs.
fn validate_l2cap_signaling(cid: u16, mut data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let le = cid == L2CAP_CID_LE_SIGNALING;
    while !data.is_empty() {
        if data.len() < 4 {
            return false;
        }
        let code = data[0];
        let ident = data[1];
        let cmd_len = u16::from_le_bytes([data[2], data[3]]) as usize;
        // Identifier 0x00 is invalid for signaling commands (Core Vol 3 Part A §4).
        if code == 0x00 || ident == 0x00 || data.len() < 4 + cmd_len {
            return false;
        }
        let body = &data[4..4 + cmd_len];
        let ok = if le {
            validate_le_signaling_command(code, body)
        } else {
            validate_bredr_signaling_command(code, body)
        };
        if !ok {
            return false;
        }
        data = &data[4 + cmd_len..];
        // The LE signaling channel carries exactly one command per C-frame (Core Vol 3 Part A §4).
        if le && !data.is_empty() {
            return false;
        }
    }
    true
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

/// A valid BR/EDR PSM is odd (LSB of the low octet set) with the LSB of the high octet clear.
fn is_valid_bredr_psm(psm: u16) -> bool {
    psm & 0x0001 == 0x0001 && psm & 0x0100 == 0
}

/// Dynamically allocated channel IDs (connection-oriented channels) start at 0x0040.
fn is_dynamic_cid(cid: u16) -> bool {
    cid >= 0x0040
}

/// Command Reject (0x01): reason 0 (not understood) carries no data, reason 1 (MTU exceeded) 2 bytes,
/// reason 2 (invalid CID) 4 bytes.
fn valid_command_reject(b: &[u8]) -> bool {
    if b.len() < 2 {
        return false;
    }
    matches!((le16(b, 0), b.len()), (0x0000, 2) | (0x0001, 4) | (0x0002, 6))
}

/// Enhanced credit based (ECRED) commands, valid on both BR/EDR (Core 5.2+) and LE signaling.
fn valid_ecred_command(code: u8, b: &[u8]) -> Option<bool> {
    Some(match code {
        // Credit Based Connection Request: SPSM, MTU, MPS, credits, 1..=5 source CIDs.
        0x17 => {
            let n = b.len().saturating_sub(8);
            b.len() >= 10
                && n.is_multiple_of(2)
                && n / 2 <= 5
                && le16(b, 0) != 0
                && le16(b, 2) >= 64
                && (64..=65533).contains(&le16(b, 4))
                && b[8..].chunks_exact(2).all(|c| is_dynamic_cid(le16(c, 0)))
        }
        // Credit Based Connection Response: MTU, MPS, credits, result, 0..=5 destination CIDs.
        0x18 => {
            let n = b.len().saturating_sub(8);
            b.len() >= 8 && n.is_multiple_of(2) && n / 2 <= 5
        }
        // Credit Based Reconfigure Request: MTU, MPS, 1..=5 destination CIDs.
        0x19 => {
            let n = b.len().saturating_sub(4);
            b.len() >= 6 && n.is_multiple_of(2) && n / 2 <= 5 && le16(b, 0) >= 64 && le16(b, 2) >= 64
        }
        // Credit Based Reconfigure Response: result.
        0x1a => b.len() == 2,
        _ => return None,
    })
}

/// Validate BR/EDR signaling (CID 0x0001) commands by code with exact per-command lengths.
/// AMP commands (0x0c..=0x11, removed in Core 5.3) and LE-only codes are refused.
fn validate_bredr_signaling_command(code: u8, b: &[u8]) -> bool {
    if let Some(ok) = valid_ecred_command(code, b) {
        return ok;
    }
    match code {
        0x01 => valid_command_reject(b),
        // Connection Request: PSM, SCID. PSM 0 / malformed PSMs and fixed CIDs are refused.
        0x02 => b.len() == 4 && is_valid_bredr_psm(le16(b, 0)) && is_dynamic_cid(le16(b, 2)),
        // Connection Response: DCID, SCID, result, status.
        0x03 => b.len() == 8,
        // Configuration Request: DCID, flags, options.
        0x04 => b.len() >= 4 && validate_l2cap_config_options(&b[4..]),
        // Configuration Response: SCID, flags, result, options.
        0x05 => b.len() >= 6 && validate_l2cap_config_options(&b[6..]),
        // Disconnection Request / Response: DCID, SCID.
        0x06 | 0x07 => b.len() == 4,
        // Echo Request / Response: arbitrary data (already bounded by the PDU size limit).
        0x08 | 0x09 => true,
        // Information Request: InfoType 1 (MTU), 2 (extended features), 3 (fixed channels).
        0x0a => b.len() == 2 && (1..=3).contains(&le16(b, 0)),
        // Information Response: InfoType, result, then type-specific data on success.
        0x0b => {
            if b.len() < 4 {
                return false;
            }
            let (info_type, result) = (le16(b, 0), le16(b, 2));
            if result != 0 {
                return b.len() == 4;
            }
            matches!((info_type, b.len() - 4), (1, 2) | (2, 4) | (3, 8))
        }
        _ => false,
    }
}

/// Validate LE signaling (CID 0x0005) commands: only the LE command set, exact lengths.
fn validate_le_signaling_command(code: u8, b: &[u8]) -> bool {
    if let Some(ok) = valid_ecred_command(code, b) {
        return ok;
    }
    match code {
        0x01 => valid_command_reject(b),
        0x06 | 0x07 => b.len() == 4,
        // Connection Parameter Update Request: interval min/max, latency, timeout.
        0x12 => {
            b.len() == 8 && {
                let (min, max, latency, timeout) = (le16(b, 0), le16(b, 2), le16(b, 4), le16(b, 6));
                (6..=3200).contains(&min)
                    && (min..=3200).contains(&max)
                    && latency <= 499
                    && (10..=3200).contains(&timeout)
            }
        }
        // Connection Parameter Update Response: result.
        0x13 => b.len() == 2,
        // LE Credit Based Connection Request: SPSM 0x0001..=0x00ff (never 0, CVE-2022-42896),
        // SCID dynamic (0x0040..=0x007f on LE), MTU >= 23, MPS 23..=65533, credits.
        0x14 => {
            b.len() == 10
                && (0x0001..=0x00ff).contains(&le16(b, 0))
                && (0x0040..=0x007f).contains(&le16(b, 2))
                && le16(b, 4) >= 23
                && (23..=65533).contains(&le16(b, 6))
        }
        // LE Credit Based Connection Response: DCID, MTU, MPS, credits, result.
        0x15 => b.len() == 10,
        // Flow Control Credit Indication: CID, credits.
        0x16 => b.len() == 4,
        _ => false,
    }
}

/// Walk L2CAP configuration options (Core Vol 3 Part A §5) as strict TLVs: every option must fit,
/// known options must have their exact length and may appear at most once, and the total number of
/// options is bounded. Covers the option-parsing class of kernel bugs (CVE-2017-1000251,
/// CVE-2019-3459, CVE-2022-42895).
fn validate_l2cap_config_options(mut opts: &[u8]) -> bool {
    const MAX_OPTIONS: usize = 16;
    let mut seen: u8 = 0; // bitmap of known option types 1..=7
    let mut count = 0usize;
    while !opts.is_empty() {
        if opts.len() < 2 {
            return false;
        }
        let opt_type = opts[0] & 0x7f; // high bit = hint
        let opt_len = opts[1] as usize;
        if opts.len() < 2 + opt_len {
            return false;
        }
        let expected = match opt_type {
            0x01 => Some(2),  // MTU
            0x02 => Some(2),  // Flush Timeout
            0x03 => Some(22), // QoS
            0x04 => Some(9),  // Retransmission and Flow Control
            0x05 => Some(1),  // FCS
            0x06 => Some(16), // Extended Flow Specification
            0x07 => Some(2),  // Extended Window Size
            _ => None,
        };
        if let Some(exp) = expected {
            let bit = 1u8 << opt_type;
            if opt_len != exp || seen & bit != 0 {
                return false;
            }
            seen |= bit;
            // MTU below the BR/EDR minimum (48) is invalid.
            if opt_type == 0x01 && le16(&opts[2..], 0) < 48 {
                return false;
            }
        }
        count += 1;
        if count > MAX_OPTIONS {
            return false;
        }
        opts = &opts[2 + opt_len..];
    }
    true
}

/// Validate standard LE Advertising Report (`0x3e 0x02`).
fn validate_le_adv_report(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let num = body[0] as usize;
    let mut off = 1usize;
    for _ in 0..num {
        if off + 9 > body.len() {
            return false;
        }
        let data_len = body[off + 8] as usize;
        if data_len > 31 || off + 9 + data_len + 1 > body.len() {
            return false;
        }
        off += 9 + data_len + 1;
    }
    off == body.len()
}

/// Validate LE Direct Advertising Report (`0x3e 0x0b`): 16 bytes per report.
fn validate_le_direct_adv_report(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let num = body[0] as usize;
    body.len() == 1 + num * 16
}

/// Validate LE Extended Advertising Report (`0x3e 0x0d`): guards CVE-2020-24490.
fn validate_le_ext_adv_report(body: &[u8]) -> bool {
    if body.is_empty() {
        return false;
    }
    let num = body[0] as usize;
    let mut off = 1usize;
    for _ in 0..num {
        if off + 24 > body.len() {
            return false;
        }
        let data_len = body[off + 23] as usize;
        if data_len > 229 || off + 24 + data_len > body.len() {
            return false;
        }
        off += 24 + data_len;
    }
    off == body.len()
}

/// Validate LE Periodic Advertising Report (`0x3e 0x0f`): `[sync_handle:2, tx:1, rssi:1, cte:1, status:1, data_len:1, data:data_len]`.
fn validate_le_periodic_adv_report(body: &[u8]) -> bool {
    if body.len() < 7 {
        return false;
    }
    let data_len = body[6] as usize;
    data_len <= 247 && body.len() == 7 + data_len
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feed a successful BR/EDR Connection Complete for `handle` from `addr`.
    fn conn_complete(fw: &mut HciFirewall, handle: u16, addr: BdAddr) -> Verdict {
        let mut ev = vec![HCI_EVT_CONN_COMPLETE, 11, 0x00];
        ev.extend_from_slice(&handle.to_le_bytes());
        ev.extend_from_slice(&addr.0);
        ev.extend_from_slice(&[0x01, 0x00]);
        fw.filter_event(&ev)
    }

    fn admit(fw: &mut HciFirewall, handle: u16) {
        let addr = BdAddr([handle as u8, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(conn_complete(fw, handle, addr), Verdict::Allow);
    }

    fn data_acl(handle: u16) -> Vec<u8> {
        let h = (handle | 0x2000).to_le_bytes();
        vec![h[0], h[1], 0x06, 0x00, 0x02, 0x00, 0x40, 0x00, 0xaa, 0xbb]
    }

    #[test]
    fn acl_for_unknown_or_unadmitted_handles_is_dropped() {
        let mut fw = HciFirewall::new(FirewallConfig::default());
        assert!(matches!(
            fw.filter_acl(&data_acl(7)),
            AclVerdict::Drop { reason: "unadmitted_handle_acl" }
        ));
        admit(&mut fw, 7);
        assert_eq!(fw.filter_acl(&data_acl(7)), AclVerdict::Forward(vec![data_acl(7)]));
        // A *failed* disconnect keeps the link admitted; a successful one forgets it.
        let failed_dc = [0x05, 4, 0x0c, 7, 0, 0x13];
        assert_eq!(fw.filter_event(&failed_dc), Verdict::Allow);
        assert!(matches!(fw.filter_acl(&data_acl(7)), AclVerdict::Forward(_)));
        let dc = [0x05, 4, 0x00, 7, 0, 0x13];
        assert_eq!(fw.filter_event(&dc), Verdict::Allow);
        assert!(matches!(
            fw.filter_acl(&data_acl(7)),
            AclVerdict::Drop { reason: "unadmitted_handle_acl" }
        ));
    }

    #[test]
    fn pairing_window_admits_one_peer_and_revokes_it_when_closed() {
        let trusted = BdAddr::parse("C8:D0:E6:38:F0:1F").unwrap();
        let new_peer = BdAddr::parse("AA:BB:CC:DD:EE:01").unwrap();
        let second = BdAddr::parse("AA:BB:CC:DD:EE:02").unwrap();
        let mut cfg = FirewallConfig::default();
        cfg.allowlist.insert(trusted);
        let mut fw = HciFirewall::new(cfg);

        fw.open_pairing_window_for(Duration::from_secs(60));
        assert_eq!(conn_complete(&mut fw, 1, new_peer), Verdict::Allow);
        // The address-less window is now bound to the first new peer: a second one is refused.
        assert!(matches!(conn_complete(&mut fw, 2, second), Verdict::Drop { .. }));
        assert!(matches!(fw.filter_acl(&data_acl(1)), AclVerdict::Forward(_)));
        assert!(fw.revoke_stale_links().is_empty());

        // Window closes without the peer being allowlisted: its link is revoked and its data dropped.
        fw.close_pairing_window();
        let cmds = fw.revoke_stale_links();
        assert_eq!(cmds.len(), 1);
        assert_eq!(u16::from_le_bytes([cmds[0][0], cmds[0][1]]), HCI_OP_DISCONNECT);
        assert!(matches!(fw.filter_acl(&data_acl(1)), AclVerdict::Drop { .. }));

        // A window opened for a specific address admits only that address.
        fw.open_pairing_window_for_addr(Duration::from_secs(60), Some(second));
        assert!(matches!(conn_complete(&mut fw, 3, new_peer), Verdict::Drop { .. }));
        assert_eq!(conn_complete(&mut fw, 4, second), Verdict::Allow);
        // Allowlisting the paired peer keeps its link after the window closes.
        fw.add_allow(second);
        fw.close_pairing_window();
        assert!(fw.revoke_stale_links().is_empty());
        assert!(matches!(fw.filter_acl(&data_acl(4)), AclVerdict::Forward(_)));

        // Removing an allowlisted peer revokes its live link.
        assert_eq!(conn_complete(&mut fw, 5, trusted), Verdict::Allow);
        fw.remove_allow(trusted);
        assert_eq!(fw.revoke_stale_links().len(), 1);
        assert!(matches!(fw.filter_acl(&data_acl(5)), AclVerdict::Drop { .. }));
        // ...and its Disconnection Complete still reaches bluetooth.ko (which saw the connection),
        // while the firewall-reply Command Status for our injected Disconnect is swallowed.
        assert!(matches!(
            fw.filter_event(&[0x0f, 4, 0x00, 0x01, 0x06, 0x04]),
            Verdict::Drop { reason: "swallowed_fw_cmd_status", .. }
        ));
        assert_eq!(fw.filter_event(&[0x05, 4, 0x00, 5, 0, 0x13]), Verdict::Allow);
    }

    #[test]
    fn bdaddr_parse_and_display_roundtrip() {
        let addr = BdAddr::parse("C8:D0:E6:38:F0:1F").unwrap();
        assert_eq!(addr.0, [0x1f, 0xf0, 0x38, 0xe6, 0xd0, 0xc8]);
        assert_eq!(addr.to_string(), "C8:D0:E6:38:F0:1F");
    }

    #[test]
    fn blocks_bleedingtooth_a2mp_cid_and_trailing_continuations() {
        let mut fw = HciFirewall::new(FirewallConfig::default());
        admit(&mut fw, 1);
        // ACL start (PB=0b10, handle=0x0001), L2CAP len=8, CID=0x0003 (A2MP), 4 bytes now + 4 later
        let a2mp_start = vec![0x01, 0x20, 0x08, 0x00, 0x08, 0x00, 0x03, 0x00, 1, 2, 3, 4];
        assert!(matches!(
            fw.filter_acl(&a2mp_start),
            AclVerdict::Drop { reason: "blocked_l2cap_a2mp" }
        ));
        let a2mp_cont = vec![0x01, 0x10, 0x04, 0x00, 5, 6, 7, 8];
        assert!(matches!(
            fw.filter_acl(&a2mp_cont),
            AclVerdict::Drop { reason: "dropped_start_continuation" }
        ));
        let normal = vec![0x01, 0x20, 0x06, 0x00, 0x02, 0x00, 0x40, 0x00, 0xaa, 0xbb];
        assert_eq!(fw.filter_acl(&normal), AclVerdict::Forward(vec![normal]));
    }

    #[test]
    fn blocks_multi_fragment_malformed_l2cap_signaling_and_orphaned_pb() {
        let mut fw = HciFirewall::new(FirewallConfig::default());
        admit(&mut fw, 1);

        // Invalid C->H PB=0b00 must be dropped
        let bad_pb = vec![0x01, 0x00, 0x06, 0x00, 0x02, 0x00, 0x40, 0x00, 1, 2];
        assert!(matches!(
            fw.filter_acl(&bad_pb),
            AclVerdict::Drop { reason: "invalid_acl_pb_flag" }
        ));

        // Orphaned continuation PB=0b01 must be dropped
        let orphan = vec![0x01, 0x10, 0x04, 0x00, 1, 2, 3, 4];
        assert!(matches!(
            fw.filter_acl(&orphan),
            AclVerdict::Drop { reason: "orphaned_acl_continuation" }
        ));

        // Split a malformed signaling PDU (claims cmd_len=99 inside a 6-byte L2CAP PDU) across 2 fragments
        let frag1 = vec![0x01, 0x20, 0x08, 0x00, 0x06, 0x00, 0x01, 0x00, 0x02, 0x01, 99, 0x00];
        assert_eq!(fw.filter_acl(&frag1), AclVerdict::Forward(vec![])); // buffered, not leaked!
        let frag2 = vec![0x01, 0x10, 0x02, 0x00, 0xaa, 0xbb];
        assert!(matches!(
            fw.filter_acl(&frag2),
            AclVerdict::Drop { reason: "malformed_l2cap_signaling" }
        ));

        // Valid 2-fragment signaling PDU (code=0x0a InfoReq, ident=1, cmd_len=2, payload=0x0002) releases both frames
        let ok1 = vec![0x01, 0x20, 0x08, 0x00, 0x06, 0x00, 0x01, 0x00, 0x0a, 0x01, 0x02, 0x00];
        assert_eq!(fw.filter_acl(&ok1), AclVerdict::Forward(vec![]));
        let ok2 = vec![0x01, 0x10, 0x02, 0x00, 0x02, 0x00];
        assert_eq!(fw.filter_acl(&ok2), AclVerdict::Forward(vec![ok1, ok2]));
    }

    #[test]
    fn allowlist_rejects_unknown_swallows_cmd_status_and_handles_sco_reject_opcode() {
        let trusted = BdAddr::parse("C8:D0:E6:38:F0:1F").unwrap();
        let attacker = BdAddr::parse("DE:AD:BE:EF:00:01").unwrap();
        let mut cfg = FirewallConfig::default();
        cfg.allowlist.insert(trusted);
        let mut fw = HciFirewall::new(cfg);

        // Unsolicited BR/EDR ACL Connection Request -> 0x040a
        let mut req = vec![HCI_EVT_CONN_REQUEST, 10];
        req.extend_from_slice(&attacker.0);
        req.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]);
        match fw.filter_event(&req) {
            Verdict::Drop { reason, reply_cmd } => {
                assert_eq!(reason, "unallowlisted_conn_request");
                let cmd = reply_cmd.unwrap();
                assert_eq!(u16::from_le_bytes([cmd[0], cmd[1]]), HCI_OP_REJECT_CONN_REQ);
            }
            Verdict::Allow => panic!("attacker must be blocked"),
        }

        // Resulting Command Status (0x0f) for 0x040a MUST be swallowed so bluetooth.ko stays in sync
        let cs = vec![0x0f, 4, 0x00, 0x01, 0x0a, 0x04];
        assert!(matches!(
            fw.filter_event(&cs),
            Verdict::Drop { reason: "swallowed_fw_cmd_status", .. }
        ));

        // Unsolicited SCO Connection Request (link_type=0x00) -> 0x042a
        let mut sco_req = vec![HCI_EVT_CONN_REQUEST, 10];
        sco_req.extend_from_slice(&attacker.0);
        sco_req.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
        match fw.filter_event(&sco_req) {
            Verdict::Drop { reply_cmd, .. } => {
                let cmd = reply_cmd.unwrap();
                assert_eq!(u16::from_le_bytes([cmd[0], cmd[1]]), HCI_OP_REJECT_SYNC_CONN_REQ);
            }
            Verdict::Allow => panic!("SCO attacker must be blocked"),
        }

        // LE_Create_Connection with filter_policy=1 (Filter Accept List) must NOT poison host_initiated with 00:00:00:00:00:00
        let mut le_create = vec![0x0d, 0x20, 25];
        le_create.extend_from_slice(&[0u8; 25]);
        le_create[3 + 4] = 0x01; // filter_policy = 1
        fw.on_host_command(&le_create);
        assert!(fw.host_initiated.is_empty());
    }

    #[test]
    fn drops_malformed_le_ext_adv_report() {
        let mut fw = HciFirewall::new(FirewallConfig::default());
        let mut bad = vec![0x3e, 26, 0x0d, 1];
        bad.extend_from_slice(&[0u8; 23]);
        bad.push(250);
        assert!(matches!(
            fw.filter_event(&bad),
            Verdict::Drop { reason: "malformed_le_ext_adv_report", .. }
        ));
    }

    #[test]
    fn adversarial_pass6_blocks_zero_len_cont_oom_excessive_sig_frags_and_null_cid() {
        let mut fw = HciFirewall::new(FirewallConfig::default());
        admit(&mut fw, 1);
        admit(&mut fw, 2);

        // 1. L2CAP NULL CID (0x0000) MUST be dropped
        let null_cid = vec![0x01, 0x20, 0x06, 0x00, 0x02, 0x00, 0x00, 0x00, 0xaa, 0xbb];
        assert!(matches!(
            fw.filter_acl(&null_cid),
            AclVerdict::Drop { reason: "invalid_l2cap_null_cid" }
        ));

        // 2. 0-byte continuation fragment during BufferingSignaling MUST be dropped & abort state (anti-OOM!)
        let sig_start = vec![0x01, 0x20, 0x08, 0x00, 0x20, 0x00, 0x01, 0x00, 0x0a, 0x01, 0x1c, 0x00];
        assert_eq!(fw.filter_acl(&sig_start), AclVerdict::Forward(vec![]));
        let zero_cont = vec![0x01, 0x10, 0x00, 0x00]; // PB=0b01, payload len=0!
        assert!(matches!(
            fw.filter_acl(&zero_cont),
            AclVerdict::Drop { reason: "empty_acl_continuation" }
        ));
        assert!(!fw.acl_state.contains_key(&1));

        // 3. Excessively fragmented L2CAP signaling (> MAX_SIGNALING_FRAGMENTS 1-byte fragments) MUST be dropped
        let sig_start2 = vec![0x02, 0x20, 0x08, 0x00, 0x40, 0x00, 0x01, 0x00, 0x0a, 0x01, 0x3c, 0x00];
        assert_eq!(fw.filter_acl(&sig_start2), AclVerdict::Forward(vec![]));
        let mut hit_limit = false;
        for _ in 0..40 {
            let one_byte = vec![0x02, 0x10, 0x01, 0x00, 0x42];
            if matches!(
                fw.filter_acl(&one_byte),
                AclVerdict::Drop { reason: "too_many_l2cap_signaling_frags" }
            ) {
                hit_limit = true;
                break;
            }
        }
        assert!(hit_limit, "excessive signaling fragment count must be dropped");
    }

    /// Wrap one signaling command `[code, ident, len, body]`.
    fn sig_cmd(code: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![code, 0x01];
        v.extend_from_slice(&(body.len() as u16).to_le_bytes());
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn l2cap_signaling_is_validated_per_command() {
        const BR: u16 = L2CAP_CID_SIGNALING;
        const LE: u16 = L2CAP_CID_LE_SIGNALING;
        // Connection Request: valid PSM 0x0019 (AVDTP) / SCID 0x0040 ok; PSM 0, even PSM, fixed SCID refused.
        assert!(validate_l2cap_signaling(BR, &sig_cmd(0x02, &[0x19, 0x00, 0x40, 0x00])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x02, &[0x00, 0x00, 0x40, 0x00])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x02, &[0x18, 0x00, 0x40, 0x00])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x02, &[0x19, 0x00, 0x01, 0x00])));
        // Identifier 0 refused.
        assert!(!validate_l2cap_signaling(BR, &[0x0a, 0x00, 0x02, 0x00, 0x02, 0x00]));
        // AMP commands (0x0c..=0x11) and LE-only commands are refused on BR/EDR.
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x0c, &[0x19, 0x00, 0x40, 0x00, 0x01])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x12, &[6, 0, 6, 0, 0, 0, 10, 0])));

        // Configuration Request options: exact lengths, no duplicates, sane MTU.
        let cfg = |opts: &[u8]| {
            let mut b = vec![0x40, 0x00, 0x00, 0x00];
            b.extend_from_slice(opts);
            sig_cmd(0x04, &b)
        };
        assert!(validate_l2cap_signaling(BR, &cfg(&[0x01, 2, 0xa0, 0x02])));
        assert!(!validate_l2cap_signaling(BR, &cfg(&[0x01, 2, 0xa0, 0x02, 0x01, 2, 0xa0, 0x02]))); // duplicate MTU
        assert!(!validate_l2cap_signaling(BR, &cfg(&[0x06, 15, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]))); // EFS != 16
        assert!(!validate_l2cap_signaling(BR, &cfg(&[0x04, 2, 0, 0]))); // RFC != 9
        assert!(!validate_l2cap_signaling(BR, &cfg(&[0x01, 2, 0x10, 0x00]))); // MTU 16 < 48
        assert!(!validate_l2cap_signaling(BR, &cfg(&[0x01, 5, 0xa0]))); // option overruns PDU

        // Information Request / Response.
        assert!(validate_l2cap_signaling(BR, &sig_cmd(0x0a, &[0x02, 0x00])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x0a, &[0x07, 0x00])));
        assert!(validate_l2cap_signaling(BR, &sig_cmd(0x0b, &[0x02, 0x00, 0x00, 0x00, 0xb8, 0x02, 0x00, 0x00])));
        assert!(!validate_l2cap_signaling(BR, &sig_cmd(0x0b, &[0x02, 0x00, 0x00, 0x00, 0xb8])));

        // LE: credit based connection with SPSM 0 refused (CVE-2022-42896); valid one accepted.
        let le_cb = |spsm: u16| {
            let mut b = spsm.to_le_bytes().to_vec();
            b.extend_from_slice(&[0x40, 0x00, 0x00, 0x02, 0x00, 0x02, 0x0a, 0x00]);
            sig_cmd(0x14, &b)
        };
        assert!(validate_l2cap_signaling(LE, &le_cb(0x0080)));
        assert!(!validate_l2cap_signaling(LE, &le_cb(0x0000)));
        // LE refuses BR/EDR-only commands and more than one command per C-frame.
        assert!(!validate_l2cap_signaling(LE, &sig_cmd(0x02, &[0x19, 0x00, 0x40, 0x00])));
        let mut two = sig_cmd(0x16, &[0x40, 0x00, 0x01, 0x00]);
        two.extend_from_slice(&sig_cmd(0x16, &[0x40, 0x00, 0x01, 0x00]));
        assert!(!validate_l2cap_signaling(LE, &two));
        assert!(validate_l2cap_signaling(LE, &sig_cmd(0x16, &[0x40, 0x00, 0x01, 0x00])));
    }

    #[test]
    fn bd_addr_parse_requires_exact_two_hex_digits_per_octet() {
        assert!(BdAddr::parse("AA:BB:CC:DD:EE:FF").is_ok());
        assert!(BdAddr::parse("+A:BB:CC:DD:EE:FF").is_err());
        assert!(BdAddr::parse("0001:BB:CC:DD:EE:FF").is_err());
        assert!(BdAddr::parse("A:BB:CC:DD:EE:FF").is_err());
    }
}
