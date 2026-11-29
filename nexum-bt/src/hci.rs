//! Bluetooth HCI H:4 packet types, command builders, and USB fragment reassemblers.

pub const HCI_COMMAND_PKT: u8 = 0x01;
pub const HCI_ACLDATA_PKT: u8 = 0x02;
pub const HCI_SCODATA_PKT: u8 = 0x03;
pub const HCI_EVENT_PKT: u8 = 0x04;
pub const HCI_ISODATA_PKT: u8 = 0x05;
pub const HCI_VENDOR_PKT: u8 = 0xff;

pub const HCI_EVT_DISCONN_COMPLETE: u8 = 0x05;
pub const HCI_EVT_CMD_COMPLETE: u8 = 0x0e;
pub const HCI_EVT_CMD_STATUS: u8 = 0x0f;
pub const HCI_EVT_SYNC_CONN_COMPLETE: u8 = 0x2c;
pub const HCI_EVT_VENDOR: u8 = 0xff;

/// Maximum legal HCI frame sizes matching Linux `HCI_MAX_FRAME_SIZE` (`1028`).
pub const MAX_ACL_FRAME_SIZE: usize = 1028;
pub const MAX_EVENT_FRAME_SIZE: usize = 257;
pub const MAX_SCO_FRAME_SIZE: usize = 258;

pub const HCI_OP_RESET: u16 = 0x0c03;
pub const HCI_OP_WRITE_VOICE_SETTING: u16 = 0x0c26;

/// SCO air coding modes reported in Synchronous Connection Complete (`0x2c`).
#[allow(dead_code)]
pub const AIR_MODE_CVSD: u8 = 0x02;
pub const AIR_MODE_TRANSPARENT: u8 = 0x03;

/// Build a raw HCI command frame (without the H:4 packet type byte):
/// `[opcode_lo, opcode_hi, param_len, params...]`.
pub fn build_command(opcode: u16, params: &[u8]) -> Vec<u8> {
    assert!(
        params.len() <= u8::MAX as usize,
        "HCI command parameter length {} exceeds 255",
        params.len()
    );
    let mut buf = Vec::with_capacity(3 + params.len());
    buf.extend_from_slice(&opcode.to_le_bytes());
    buf.push(params.len() as u8);
    buf.extend_from_slice(params);
    buf
}

/// Parsed fields of an HCI Command Complete event (`0x0e`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdComplete<'a> {
    pub num_hci_cmd_pkts: u8,
    pub opcode: u16,
    pub return_params: &'a [u8],
}

/// Parse an HCI Event frame (starting at event code) as Command Complete if it matches.
pub fn parse_cmd_complete(event: &[u8]) -> Option<CmdComplete<'_>> {
    if event.len() < 5 || event[0] != HCI_EVT_CMD_COMPLETE {
        return None;
    }
    let plen = event[1] as usize;
    if plen < 3 || event.len() < 2 + plen {
        return None;
    }
    let num_hci_cmd_pkts = event[2];
    let opcode = u16::from_le_bytes([event[3], event[4]]);
    let return_params = &event[5..2 + plen];
    Some(CmdComplete {
        num_hci_cmd_pkts,
        opcode,
        return_params,
    })
}

/// Parsed fields of an HCI Command Status event (`0x0f`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CmdStatus {
    pub status: u8,
    pub num_hci_cmd_pkts: u8,
    pub opcode: u16,
}

/// Parse an HCI Event frame (starting at event code) as Command Status if it matches.
pub fn parse_cmd_status(event: &[u8]) -> Option<CmdStatus> {
    if event.len() < 6 || event[0] != HCI_EVT_CMD_STATUS {
        return None;
    }
    let plen = event[1] as usize;
    if plen < 4 || event.len() < 2 + plen {
        return None;
    }
    Some(CmdStatus {
        status: event[2],
        num_hci_cmd_pkts: event[3],
        opcode: u16::from_le_bytes([event[4], event[5]]),
    })
}

/// Reassembles USB Interrupt IN chunks (e.g. 64-byte packets) into complete HCI Event frames.
///
/// HCI Event layout: `[event_code: u8, param_len: u8, params: [u8; param_len]]`.
#[derive(Debug, Default)]
pub struct EventReassembler {
    buf: Vec<u8>,
    expected: usize,
}

impl EventReassembler {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(260),
            expected: 0,
        }
    }

    /// Feed a raw USB chunk and emit every complete HCI Event frame produced.
    pub fn push(&mut self, mut chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();

        while !chunk.is_empty() {
            if self.buf.is_empty() {
                if chunk.len() < 2 {
                    self.buf.extend_from_slice(chunk);
                    break;
                }
                let total = 2 + chunk[1] as usize;
                if chunk.len() >= total {
                    completed.push(chunk[..total].to_vec());
                    chunk = &chunk[total..];
                } else {
                    self.expected = total;
                    self.buf.extend_from_slice(chunk);
                    break;
                }
            } else {
                // We already have a partial header or payload buffered.
                if self.buf.len() < 2 {
                    let need_hdr = 2 - self.buf.len();
                    let take = need_hdr.min(chunk.len());
                    self.buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if self.buf.len() < 2 {
                        break;
                    }
                    self.expected = 2 + self.buf[1] as usize;
                }

                let remaining = self.expected.saturating_sub(self.buf.len());
                let take = remaining.min(chunk.len());
                self.buf.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];

                if self.buf.len() == self.expected {
                    let frame = std::mem::replace(&mut self.buf, Vec::with_capacity(260));
                    self.expected = 0;
                    completed.push(frame);
                }
            }
        }

        completed
    }
}

/// Reassembles USB Bulk IN chunks (e.g. 64-byte packets) into complete HCI ACL Data frames.
///
/// HCI ACL layout: `[handle_flags: u16 LE, data_len: u16 LE, payload: [u8; data_len]]`.
#[derive(Debug, Default)]
pub struct AclReassembler {
    buf: Vec<u8>,
    expected: usize,
}

impl AclReassembler {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(1028),
            expected: 0,
        }
    }

    /// Feed a raw USB chunk and emit every complete HCI ACL frame produced.
    pub fn push(&mut self, mut chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();

        while !chunk.is_empty() {
            if self.buf.is_empty() {
                if chunk.len() < 4 {
                    self.buf.extend_from_slice(chunk);
                    break;
                }
                let dlen = u16::from_le_bytes([chunk[2], chunk[3]]) as usize;
                let total = 4 + dlen;
                if total > MAX_ACL_FRAME_SIZE {
                    // Drop oversized/desynced USB Bulk IN chunk rather than buffering up to 64 KiB
                    // and crashing `/dev/vhci` with EINVAL.
                    self.buf.clear();
                    self.expected = 0;
                    break;
                }
                if chunk.len() >= total {
                    completed.push(chunk[..total].to_vec());
                    chunk = &chunk[total..];
                } else {
                    self.expected = total;
                    self.buf.extend_from_slice(chunk);
                    break;
                }
            } else {
                if self.buf.len() < 4 {
                    let need_hdr = 4 - self.buf.len();
                    let take = need_hdr.min(chunk.len());
                    self.buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if self.buf.len() < 4 {
                        break;
                    }
                    let dlen = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
                    let total = 4 + dlen;
                    if total > MAX_ACL_FRAME_SIZE {
                        self.buf.clear();
                        self.expected = 0;
                        break;
                    }
                    self.expected = total;
                }

                let remaining = self.expected.saturating_sub(self.buf.len());
                let take = remaining.min(chunk.len());
                self.buf.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];

                if self.buf.len() == self.expected {
                    let frame = std::mem::replace(&mut self.buf, Vec::with_capacity(1028));
                    self.expected = 0;
                    completed.push(frame);
                }
            }
        }

        completed
    }
}

/// Reassembles USB Isochronous IN packets into complete HCI SCO Data frames.
///
/// HCI SCO layout: `[handle_flags: u16 LE, data_len: u8, payload: [u8; data_len]]`.
#[derive(Debug, Default)]
pub struct ScoReassembler {
    buf: Vec<u8>,
    expected: usize,
}

impl ScoReassembler {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(260),
            expected: 0,
        }
    }

    pub fn clear(&mut self) {
        self.buf.clear();
        self.expected = 0;
    }

    /// Feed raw bytes from one USB ISO IN packet slot and emit every complete HCI SCO frame.
    pub fn push(&mut self, mut chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut completed = Vec::new();

        while !chunk.is_empty() {
            if self.buf.is_empty() {
                if chunk.len() < 3 {
                    self.buf.extend_from_slice(chunk);
                    break;
                }
                let total = 3 + chunk[2] as usize;
                if chunk.len() >= total {
                    completed.push(chunk[..total].to_vec());
                    chunk = &chunk[total..];
                } else {
                    self.expected = total;
                    self.buf.extend_from_slice(chunk);
                    break;
                }
            } else {
                if self.buf.len() < 3 {
                    let need_hdr = 3 - self.buf.len();
                    let take = need_hdr.min(chunk.len());
                    self.buf.extend_from_slice(&chunk[..take]);
                    chunk = &chunk[take..];
                    if self.buf.len() < 3 {
                        break;
                    }
                    self.expected = 3 + self.buf[2] as usize;
                }

                let remaining = self.expected.saturating_sub(self.buf.len());
                let take = remaining.min(chunk.len());
                self.buf.extend_from_slice(&chunk[..take]);
                chunk = &chunk[take..];

                if self.buf.len() == self.expected {
                    let frame = std::mem::replace(&mut self.buf, Vec::with_capacity(260));
                    self.expected = 0;
                    completed.push(frame);
                }
            }
        }

        completed
    }
}

/// Parsed fields of an HCI Synchronous Connection Complete event (`0x2c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SyncConnComplete {
    pub status: u8,
    pub handle: u16,
    pub link_type: u8,
    pub air_mode: u8,
}

pub fn parse_sync_conn_complete(event: &[u8]) -> Option<SyncConnComplete> {
    if event.len() < 19 || event[0] != HCI_EVT_SYNC_CONN_COMPLETE || event[1] < 17 {
        return None;
    }
    Some(SyncConnComplete {
        status: event[2],
        handle: u16::from_le_bytes([event[3], event[4]]) & 0x0fff,
        link_type: event[11],
        air_mode: event[18],
    })
}

/// Parsed fields of an HCI Disconnection Complete event (`0x05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DisconnComplete {
    pub status: u8,
    pub handle: u16,
    pub reason: u8,
}

pub fn parse_disconn_complete(event: &[u8]) -> Option<DisconnComplete> {
    if event.len() < 6 || event[0] != HCI_EVT_DISCONN_COMPLETE || event[1] < 4 {
        return None;
    }
    Some(DisconnComplete {
        status: event[2],
        handle: u16::from_le_bytes([event[3], event[4]]) & 0x0fff,
        reason: event[5],
    })
}

/// Parse an outgoing raw HCI command to detect `HCI_Reset` (`0x0c03`).
pub fn is_hci_reset(cmd: &[u8]) -> bool {
    cmd.len() >= 3 && u16::from_le_bytes([cmd[0], cmd[1]]) == HCI_OP_RESET
}

/// Parse an outgoing raw HCI command to detect `HCI_Write_Voice_Setting` (`0x0c26`).
pub fn parse_write_voice_setting(cmd: &[u8]) -> Option<u16> {
    if cmd.len() >= 5 && u16::from_le_bytes([cmd[0], cmd[1]]) == HCI_OP_WRITE_VOICE_SETTING && cmd[2] >= 2 {
        Some(u16::from_le_bytes([cmd[3], cmd[4]]))
    } else {
        None
    }
}

/// Target USB Interface 1 alternate setting and endpoint `wMaxPacketSize` for Intel AX201.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScoAltConfig {
    pub alt: u32,
    pub mtu: usize,
}

impl ScoAltConfig {
    pub const IDLE: Self = Self { alt: 0, mtu: 0 };

    pub fn for_alt(alt: u32) -> Self {
        let mtu = match alt {
            0 => 0,
            1 => 9,
            2 => 17,
            3 => 25,
            4 => 33,
            5 => 49,
            6 => 63,
            _ => 0,
        };
        Self { alt, mtu }
    }
}

/// Tracks active SCO/eSCO links by snooping HCI events/commands and computes
/// the required USB Interface 1 alternate setting (matching Linux `btusb_work()`).
#[derive(Debug)]
pub struct ScoLinkTracker {
    /// Active SCO connection handles and their `air_mode`.
    handles: Vec<(u16, u8)>,
    /// Current HCI voice setting (default 0x0060 = 16-bit linear PCM CVSD).
    voice_setting: u16,
    /// Last reported alt setting.
    current_alt: ScoAltConfig,
}

impl Default for ScoLinkTracker {
    fn default() -> Self {
        Self::new()
    }
}

impl ScoLinkTracker {
    pub fn new() -> Self {
        Self {
            handles: Vec::new(),
            voice_setting: 0x0060,
            current_alt: ScoAltConfig::IDLE,
        }
    }

    pub fn current_alt(&self) -> ScoAltConfig {
        self.current_alt
    }

    /// Observe an outgoing HCI command from the Linux host.
    /// Returns `Some(new_cfg)` if the USB Interface 1 alt setting must change.
    pub fn on_hci_command(&mut self, cmd: &[u8]) -> Option<ScoAltConfig> {
        if is_hci_reset(cmd) {
            self.handles.clear();
            self.voice_setting = 0x0060;
            return self.recompute();
        }
        if let Some(vs) = parse_write_voice_setting(cmd) {
            self.voice_setting = vs;
            return self.recompute();
        }
        None
    }

    /// Observe an incoming HCI event from the controller.
    /// Returns `Some(new_cfg)` if the USB Interface 1 alt setting must change.
    pub fn on_hci_event(&mut self, event: &[u8]) -> Option<ScoAltConfig> {
        if let Some(sc) = parse_sync_conn_complete(event)
            && sc.status == 0
        {
            if let Some(existing) = self.handles.iter_mut().find(|(h, _)| *h == sc.handle) {
                existing.1 = sc.air_mode;
            } else {
                self.handles.push((sc.handle, sc.air_mode));
            }
            return self.recompute();
        }

        if let Some(dc) = parse_disconn_complete(event)
            && dc.status == 0
        {
            let before = self.handles.len();
            self.handles.retain(|(h, _)| *h != dc.handle);
            if self.handles.len() != before {
                return self.recompute();
            }
        }

        None
    }

    fn recompute(&mut self) -> Option<ScoAltConfig> {
        let target = if self.handles.is_empty() {
            ScoAltConfig::IDLE
        } else {
            // If any active link uses Transparent / mSBC wideband speech, select Alt 6 (63B)
            // which Intel AX201 natively supports (matching btusb_work()).
            let any_transparent = self
                .handles
                .iter()
                .any(|(_, mode)| *mode == AIR_MODE_TRANSPARENT);
            if any_transparent {
                ScoAltConfig::for_alt(6)
            } else {
                let count = self.handles.len().min(3);
                let alt = if (self.voice_setting & 0x0020) != 0 {
                    // 16-bit CVSD: alts [2, 4, 5] for 1..3 channels
                    [2u32, 4, 5][count - 1]
                } else {
                    // 8-bit CVSD/u-law/A-law: alts 1..3
                    count as u32
                };
                ScoAltConfig::for_alt(alt)
            }
        };

        if target != self.current_alt {
            self.current_alt = target;
            Some(target)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_reassembler_handles_64_byte_fragments() {
        let mut full = vec![0x3e, 140];
        full.extend((0u8..140).map(|i| i.wrapping_mul(3)));

        let mut r = EventReassembler::new();
        assert!(r.push(&full[..64]).is_empty());
        assert!(r.push(&full[64..128]).is_empty());
        let out = r.push(&full[128..]);
        assert_eq!(out, vec![full]);
    }

    #[test]
    fn event_reassembler_handles_exact_64_byte_frame_and_split_header() {
        let mut exact = vec![0x0e, 62];
        exact.extend(vec![0xaa; 62]);
        assert_eq!(exact.len(), 64);

        let mut r = EventReassembler::new();
        assert_eq!(r.push(&exact), vec![exact.clone()]);

        // Split right inside the 2-byte header
        assert!(r.push(&[0x0e]).is_empty());
        assert!(r.push(&[0x04, 0x01, 0x05]).is_empty());
        let out = r.push(&[0xfc, 0x00]);
        assert_eq!(out, vec![vec![0x0e, 0x04, 0x01, 0x05, 0xfc, 0x00]]);
    }

    #[test]
    fn acl_reassembler_handles_multi_fragment_and_back_to_back() {
        let mut acl1 = vec![0x01, 0x20, 0x80, 0x00]; // handle 0x2001, len 128
        acl1.extend(vec![0x55; 128]);
        let acl2 = vec![0x02, 0x20, 0x02, 0x00, 0xde, 0xad];

        let mut combined = acl1.clone();
        combined.extend_from_slice(&acl2);

        let mut r = AclReassembler::new();
        let mut out = Vec::new();
        for chunk in combined.chunks(64) {
            out.extend(r.push(chunk));
        }
        assert_eq!(out, vec![acl1, acl2]);
    }

    #[test]
    fn parse_command_complete_and_status() {
        let cc = vec![0x0e, 0x04, 0x01, 0x05, 0xfc, 0x00];
        let parsed = parse_cmd_complete(&cc).unwrap();
        assert_eq!(parsed.num_hci_cmd_pkts, 1);
        assert_eq!(parsed.opcode, 0xfc05);
        assert_eq!(parsed.return_params, &[0x00]);

        let cs = vec![0x0f, 0x04, 0x00, 0x01, 0x01, 0x04];
        let parsed_cs = parse_cmd_status(&cs).unwrap();
        assert_eq!(parsed_cs.status, 0x00);
        assert_eq!(parsed_cs.opcode, 0x0401);
    }

    #[test]
    fn sco_reassembler_handles_cvsd_and_msbc_fragments() {
        // CVSD 16-bit: 3-byte header + 48-byte payload = 51 bytes over three 17-byte Alt 2 slots
        let mut cvsd = vec![0x01, 0x00, 48];
        cvsd.extend((0u8..48).map(|i| i.wrapping_mul(7)));
        let mut r = ScoReassembler::new();
        assert!(r.push(&cvsd[..17]).is_empty());
        assert!(r.push(&cvsd[17..34]).is_empty());
        assert_eq!(r.push(&cvsd[34..]), vec![cvsd]);

        // mSBC Transparent: 3-byte header + 60-byte payload = 63 bytes in one Alt 6 slot
        let mut msbc = vec![0x02, 0x00, 60];
        msbc.extend(vec![0xab; 60]);
        assert_eq!(r.push(&msbc), vec![msbc]);
    }

    #[test]
    fn sco_link_tracker_selects_alt2_for_cvsd_and_alt6_for_msbc() {
        let mut tracker = ScoLinkTracker::new();

        // Sync Conn Complete: handle=0x0003, link_type=0x02 (eSCO), air_mode=CVSD (0x02)
        let mut evt_cvsd = vec![0x2c, 17, 0x00, 0x03, 0x00, 1, 2, 3, 4, 5, 6, 0x02, 12, 2, 48, 0, 48, 0, AIR_MODE_CVSD];
        assert_eq!(tracker.on_hci_event(&evt_cvsd), Some(ScoAltConfig::for_alt(2)));

        // Disconnect handle 0x0003 -> back to Alt 0
        let disc = vec![0x05, 4, 0x00, 0x03, 0x00, 0x13];
        assert_eq!(tracker.on_hci_event(&disc), Some(ScoAltConfig::IDLE));

        // Sync Conn Complete with Transparent (mSBC) -> Alt 6 (63 bytes)
        evt_cvsd[18] = AIR_MODE_TRANSPARENT;
        assert_eq!(tracker.on_hci_event(&evt_cvsd), Some(ScoAltConfig::for_alt(6)));

        // HCI_Reset clears active links -> Alt 0
        assert_eq!(tracker.on_hci_command(&[0x03, 0x0c, 0x00]), Some(ScoAltConfig::IDLE));
    }
}
