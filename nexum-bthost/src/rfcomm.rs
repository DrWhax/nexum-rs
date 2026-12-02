//! Hardened Bluetooth RFCOMM (GSM 07.10) multiplexer (`PSM 0x0003`) for HFP 1.8.
//!
//! Post Round 1 Audit invariants:
//! - Tracks RFCOMM initiator direction independently of ACL direction (`SABM(0)` sets responder mode).
//! - Requires `mux_open == true` before accepting any non-zero `SABM`, `PN`, or `UIH` frame.
//! - Rejects `target_dlci < 2`, restricts inbound server `SABM` to `HFP_AG_RFCOMM_CHANNEL` (1),
//!   requires `dlc.open == true` before delivering `UIH` data, and guards `PN` response `SABM` on
//!   existing pending outbound DLCs.
//! - Maintains a bounded per-DLC pending TX queue (`MAX_PENDING_TX = 32`) drained automatically
//!   whenever peer credits arrive (preventing silent AT drops when `initial_credits == 0`!).

use crate::sdp::HFP_AG_RFCOMM_CHANNEL;
use std::collections::{HashMap, VecDeque};

pub const CTRL_SABM: u8 = 0x2f;
pub const CTRL_UA: u8 = 0x63;
pub const CTRL_DM: u8 = 0x0f;
pub const CTRL_DISC: u8 = 0x43;
pub const CTRL_UIH: u8 = 0xef;
pub const CTRL_PF_BIT: u8 = 0x10;

pub const MCC_PN: u8 = 0x20;
pub const MCC_MSC: u8 = 0x38;
pub const MCC_NSC: u8 = 0x04;

const MAX_RFCOMM_FRAME_SIZE: u16 = 660;
const MAX_DLCIS: usize = 8;
const INITIAL_CREDITS: u8 = 7;
const MAX_PENDING_TX_PER_DLC: usize = 32;

pub fn rfcomm_fcs(data: &[u8]) -> u8 {
    let mut fcs: u8 = 0xFF;
    for &b in data {
        fcs ^= b;
        for _ in 0..8 {
            if (fcs & 1) != 0 {
                fcs = (fcs >> 1) ^ 0xE0;
            } else {
                fcs >>= 1;
            }
        }
    }
    0xFF - fcs
}

pub fn verify_rfcomm_fcs(header: &[u8], received_fcs: u8) -> bool {
    rfcomm_fcs(header) == received_fcs
}

pub fn build_rfcomm_frame(
    dlci: u8,
    is_command: bool,
    initiator: bool,
    ctrl: u8,
    credits: Option<u8>,
    payload: &[u8],
) -> Vec<u8> {
    let cr = u8::from(if initiator { is_command } else { !is_command });
    let addr = ((dlci & 0x3f) << 2) | (cr << 1) | 0x01;
    let ctrl_wire = if credits.is_some() {
        ctrl | CTRL_PF_BIT
    } else {
        ctrl
    };

    let len = payload.len().min(MAX_RFCOMM_FRAME_SIZE as usize);
    let mut out = Vec::with_capacity(6 + len);
    out.push(addr);
    out.push(ctrl_wire);
    if len <= 127 {
        out.push(((len as u8) << 1) | 0x01);
    } else {
        out.push(((len & 0x7f) as u8) << 1);
        out.push((len >> 7) as u8);
    }
    let fcs_slice_len = if (ctrl & !CTRL_PF_BIT) == CTRL_UIH {
        2
    } else {
        out.len()
    };
    let fcs = rfcomm_fcs(&out[..fcs_slice_len]);

    if let Some(c) = credits {
        out.push(c);
    }
    out.extend_from_slice(&payload[..len]);
    out.push(fcs);
    out
}

#[derive(Debug, Clone)]
pub struct RfcommDlc {
    pub dlci: u8,
    pub outbound: bool,
    pub open: bool,
    pub mtu: u16,
    pub tx_credits: u32,
    pub rx_credits: u8,
    pending_tx: VecDeque<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RfcommEvent {
    DlcOpened { dlci: u8, channel: u8 },
    DlcClosed { dlci: u8 },
    Data { dlci: u8, payload: Vec<u8> },
}

pub struct RfcommSession {
    pub local_cid: Option<u16>,
    pub initiator: bool,
    pub mux_open: bool,
    pub credit_flow: bool,
    max_frame_size: u16,
    dlcs: HashMap<u8, RfcommDlc>,
}

impl RfcommSession {
    pub fn new(initiator: bool) -> Self {
        Self {
            local_cid: None,
            initiator,
            mux_open: false,
            // RFCOMM 1.2 §6.5: credit-based flow control starts FALSE until negotiated via PN!
            credit_flow: false,
            max_frame_size: MAX_RFCOMM_FRAME_SIZE,
            dlcs: HashMap::new(),
        }
    }

    /// Clamp RFCOMM max frame payload size to fit within the negotiated L2CAP `remote_mtu`.
    pub fn set_l2cap_mtu(&mut self, l2cap_remote_mtu: u16) {
        self.max_frame_size = l2cap_remote_mtu
            .saturating_sub(6)
            .clamp(32, MAX_RFCOMM_FRAME_SIZE);
    }

    pub fn reset_all(&mut self) {
        self.local_cid = None;
        self.initiator = false;
        self.mux_open = false;
        self.credit_flow = false;
        self.max_frame_size = MAX_RFCOMM_FRAME_SIZE;
        self.dlcs.clear();
    }

    pub fn start_mux(&mut self) -> Vec<u8> {
        self.initiator = true;
        build_rfcomm_frame(0, true, true, CTRL_SABM | CTRL_PF_BIT, None, &[])
    }

    pub fn open_channel(&mut self, channel: u8) -> Option<Vec<u8>> {
        if !self.mux_open || !(1..=30).contains(&channel) || self.dlcs.len() >= MAX_DLCIS {
            return None;
        }
        let d_bit = u8::from(!self.initiator);
        let dlci = (channel << 1) | d_bit;
        if self.dlcs.contains_key(&dlci) {
            return None;
        }
        let mtu = self.max_frame_size;
        self.dlcs.insert(
            dlci,
            RfcommDlc {
                dlci,
                outbound: true,
                open: false,
                mtu,
                tx_credits: 0,
                rx_credits: INITIAL_CREDITS,
                pending_tx: VecDeque::new(),
            },
        );
        let mut pn = [0u8; 10];
        pn[0] = (MCC_PN << 2) | 0x03;
        pn[1] = (8 << 1) | 0x01;
        pn[2] = dlci & 0x3f;
        pn[3] = 0xF0;
        pn[4] = 0x07;
        pn[5] = 0x00;
        pn[6..8].copy_from_slice(&mtu.to_le_bytes());
        pn[8] = 0x00;
        pn[9] = INITIAL_CREDITS;
        Some(build_rfcomm_frame(0, true, self.initiator, CTRL_UIH, None, &pn))
    }

    /// Queue & emit `UIH` data frames on `dlci`, chunked to `dlc.mtu` and respecting credit flow
    /// (buffers in `pending_tx` when `tx_credits == 0` instead of silently dropping AT replies!).
    pub fn send_data(&mut self, dlci: u8, data: &[u8]) -> Vec<Vec<u8>> {
        let Some(dlc) = self.dlcs.get_mut(&dlci) else {
            return Vec::new();
        };
        if !dlc.open || data.is_empty() {
            return Vec::new();
        }
        let chunk_max = (dlc.mtu as usize).clamp(32, MAX_RFCOMM_FRAME_SIZE as usize);
        for chunk in data.chunks(chunk_max) {
            if dlc.pending_tx.len() < MAX_PENDING_TX_PER_DLC {
                dlc.pending_tx.push_back(chunk.to_vec());
            }
        }
        self.drain_dlc_tx(dlci)
    }

    fn drain_dlc_tx(&mut self, dlci: u8) -> Vec<Vec<u8>> {
        let initiator = self.initiator;
        let credit_flow = self.credit_flow;
        let Some(dlc) = self.dlcs.get_mut(&dlci) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while !dlc.pending_tx.is_empty() {
            if credit_flow && dlc.tx_credits == 0 {
                break;
            }
            if credit_flow {
                dlc.tx_credits -= 1;
            }
            let payload = dlc.pending_tx.pop_front().unwrap();
            let give_credits = if credit_flow && dlc.rx_credits < 3 {
                let add = INITIAL_CREDITS.saturating_sub(dlc.rx_credits);
                dlc.rx_credits = dlc.rx_credits.saturating_add(add);
                Some(add)
            } else {
                None
            };
            out.push(build_rfcomm_frame(
                dlci,
                true,
                initiator,
                CTRL_UIH,
                give_credits,
                &payload,
            ));
        }
        out
    }

    /// Close a specific RFCOMM DLC (e.g., to resolve HFP dual-DLC glare cleanly).
    pub fn close_dlc(&mut self, dlci: u8) -> Option<Vec<u8>> {
        if self.dlcs.remove(&dlci).is_some() {
            Some(build_rfcomm_frame(
                dlci,
                true,
                self.initiator,
                CTRL_DISC | CTRL_PF_BIT,
                None,
                &[],
            ))
        } else {
            None
        }
    }

    pub fn handle_pdu(&mut self, pdu: &[u8]) -> (Vec<Vec<u8>>, Vec<RfcommEvent>) {
        if pdu.len() < 4 {
            return (Vec::new(), Vec::new());
        }
        let addr = pdu[0];
        if (addr & 0x01) == 0 {
            return (Vec::new(), Vec::new());
        }
        let dlci = addr >> 2;
        let ctrl_raw = pdu[1];
        let ctrl = ctrl_raw & !CTRL_PF_BIT;
        let pf = (ctrl_raw & CTRL_PF_BIT) != 0;

        let (payload_len, hdr_len) = if (pdu[2] & 0x01) != 0 {
            ((pdu[2] >> 1) as usize, 3usize)
        } else {
            if pdu.len() < 5 {
                return (Vec::new(), Vec::new());
            }
            (
                ((pdu[2] >> 1) as usize) | ((pdu[3] as usize) << 7),
                4usize,
            )
        };

        let fcs_check_len = if ctrl == CTRL_UIH { 2 } else { hdr_len };
        let received_fcs = pdu[pdu.len() - 1];
        if !verify_rfcomm_fcs(&pdu[..fcs_check_len], received_fcs) {
            return (Vec::new(), Vec::new());
        }

        let mut offset = hdr_len;
        let mut peer_credits = 0u8;
        if ctrl == CTRL_UIH && pf && dlci != 0 && self.credit_flow {
            if offset >= pdu.len() - 1 {
                return (Vec::new(), Vec::new());
            }
            peer_credits = pdu[offset];
            offset += 1;
        }
        if offset + payload_len > pdu.len() - 1 {
            return (Vec::new(), Vec::new());
        }
        let info = &pdu[offset..offset + payload_len];

        let mut tx = Vec::new();
        let mut events = Vec::new();

        match ctrl {
            CTRL_SABM => {
                if dlci == 0 {
                    // Peer initiated RFCOMM mux: we are responder (initiator = false)!
                    if !self.mux_open {
                        self.initiator = false;
                    }
                    self.mux_open = true;
                    tx.push(build_rfcomm_frame(
                        0,
                        false,
                        self.initiator,
                        CTRL_UA | CTRL_PF_BIT,
                        None,
                        &[],
                    ));
                } else {
                    // Reject non-zero SABM if mux not open, invalid channel, or non-HFP channel!
                    let ch = dlci >> 1;
                    let expected_d = u8::from(self.initiator);
                    let valid_server_dlci = self.mux_open
                        && ch == HFP_AG_RFCOMM_CHANNEL
                        && (dlci & 1) == expected_d;
                    if valid_server_dlci && (self.dlcs.len() < MAX_DLCIS || self.dlcs.contains_key(&dlci)) {
                        let max_mtu = self.max_frame_size;
                        let entry = self.dlcs.entry(dlci).or_insert(RfcommDlc {
                            dlci,
                            outbound: false,
                            open: false,
                            mtu: max_mtu,
                            tx_credits: INITIAL_CREDITS as u32,
                            rx_credits: INITIAL_CREDITS,
                            pending_tx: VecDeque::new(),
                        });
                        entry.open = true;
                        tx.push(build_rfcomm_frame(
                            dlci,
                            false,
                            self.initiator,
                            CTRL_UA | CTRL_PF_BIT,
                            None,
                            &[],
                        ));
                        tx.push(self.build_msc(dlci, true));
                        events.push(RfcommEvent::DlcOpened { dlci, channel: ch });
                    } else {
                        tx.push(build_rfcomm_frame(
                            dlci,
                            false,
                            self.initiator,
                            CTRL_DM | CTRL_PF_BIT,
                            None,
                            &[],
                        ));
                    }
                }
            }
            CTRL_UA => {
                if dlci == 0 {
                    // Only honor UA(0) if we initiated the mux!
                    if self.initiator {
                        self.mux_open = true;
                    }
                } else if let Some(dlc) = self.dlcs.get_mut(&dlci)
                    && dlc.outbound
                    && !dlc.open
                {
                    dlc.open = true;
                    tx.push(self.build_msc(dlci, true));
                    events.push(RfcommEvent::DlcOpened {
                        dlci,
                        channel: dlci >> 1,
                    });
                }
            }
            CTRL_DISC => {
                tx.push(build_rfcomm_frame(
                    dlci,
                    false,
                    self.initiator,
                    CTRL_UA | CTRL_PF_BIT,
                    None,
                    &[],
                ));
                if dlci == 0 {
                    self.mux_open = false;
                    // Emit DlcClosed for EVERY open DLC so HFP resets slc_ready & dlci!
                    for (open_dlci, dlc) in self.dlcs.drain() {
                        if dlc.open {
                            events.push(RfcommEvent::DlcClosed { dlci: open_dlci });
                        }
                    }
                } else if self.dlcs.remove(&dlci).is_some() {
                    events.push(RfcommEvent::DlcClosed { dlci });
                }
            }
            CTRL_DM => {
                if dlci == 0 {
                    self.mux_open = false;
                    for (open_dlci, dlc) in self.dlcs.drain() {
                        if dlc.open {
                            events.push(RfcommEvent::DlcClosed { dlci: open_dlci });
                        }
                    }
                } else if self.dlcs.remove(&dlci).is_some() {
                    events.push(RfcommEvent::DlcClosed { dlci });
                }
            }
            CTRL_UIH => {
                if dlci == 0 {
                    if self.mux_open {
                        self.handle_mcc(info, &mut tx);
                    }
                } else if self.mux_open
                    && let Some(dlc) = self.dlcs.get_mut(&dlci)
                    && dlc.open
                {
                    if peer_credits > 0 {
                        dlc.tx_credits = dlc.tx_credits.saturating_add(peer_credits as u32).min(255);
                    }
                    if !info.is_empty() {
                        dlc.rx_credits = dlc.rx_credits.saturating_sub(1);
                        if self.credit_flow && dlc.rx_credits <= 2 {
                            let replenish = INITIAL_CREDITS.saturating_sub(dlc.rx_credits);
                            dlc.rx_credits = dlc.rx_credits.saturating_add(replenish);
                            tx.push(build_rfcomm_frame(
                                dlci,
                                true,
                                self.initiator,
                                CTRL_UIH,
                                Some(replenish),
                                &[],
                            ));
                        }
                        events.push(RfcommEvent::Data {
                            dlci,
                            payload: info.to_vec(),
                        });
                    }
                    // Drain any queued outbound AT replies now that peer replenished credits!
                    if peer_credits > 0 {
                        let mut drained = self.drain_dlc_tx(dlci);
                        tx.append(&mut drained);
                    }
                }
            }
            _ => {}
        }

        (tx, events)
    }

    fn build_msc(&self, dlci: u8, is_cmd: bool) -> Vec<u8> {
        let typ = (MCC_MSC << 2) | if is_cmd { 0x03 } else { 0x01 };
        let msc = [typ, (2 << 1) | 0x01, ((dlci & 0x3f) << 2) | 0x03, 0x8D];
        build_rfcomm_frame(0, true, self.initiator, CTRL_UIH, None, &msc)
    }

    fn handle_mcc(&mut self, info: &[u8], tx: &mut Vec<Vec<u8>>) {
        if info.len() < 2 {
            return;
        }
        let typ_byte = info[0];
        let mcc_type = typ_byte >> 2;
        let is_cmd = (typ_byte & 0x02) != 0;
        // Reject 2-byte MCC length encoding (EA bit 0 == 0) rather than misinterpreting payload byte 0
        if (info[1] & 0x01) == 0 {
            return;
        }
        let len = (info[1] >> 1) as usize;
        if info.len() < 2 + len {
            return;
        }
        let data = &info[2..2 + len];

        match mcc_type {
            MCC_PN if data.len() >= 8 => {
                let target_dlci = data[0] & 0x3f;
                let ch = target_dlci >> 1;
                if target_dlci < 2 || !(1..=30).contains(&ch) {
                    return;
                }
                let conv_layer = data[1] & 0xf0;
                let peer_mtu = u16::from_le_bytes([data[4], data[5]]).clamp(32, self.max_frame_size);
                let peer_credits = data[7];

                if is_cmd {
                    let expected_d = u8::from(self.initiator);
                    if ch != HFP_AG_RFCOMM_CHANNEL || (target_dlci & 1) != expected_d {
                        return;
                    }
                    let credit_ok = conv_layer == 0xF0;
                    if let Some(existing) = self.dlcs.get_mut(&target_dlci) {
                        if !existing.open {
                            existing.mtu = peer_mtu;
                            existing.tx_credits = peer_credits as u32;
                        }
                    } else if self.dlcs.len() < MAX_DLCIS {
                        self.dlcs.insert(
                            target_dlci,
                            RfcommDlc {
                                dlci: target_dlci,
                                outbound: false,
                                open: false,
                                mtu: peer_mtu,
                                tx_credits: peer_credits as u32,
                                rx_credits: INITIAL_CREDITS,
                                pending_tx: VecDeque::new(),
                            },
                        );
                    } else {
                        return;
                    }
                    if !self.dlcs.values().any(|d| d.open) {
                        self.credit_flow = credit_ok;
                    }
                    let mut rsp = [0u8; 10];
                    rsp[0] = (MCC_PN << 2) | 0x01;
                    rsp[1] = (8 << 1) | 0x01;
                    rsp[2] = target_dlci;
                    rsp[3] = if self.credit_flow { 0xE0 } else { 0x00 };
                    rsp[4] = data[2];
                    rsp[5] = 0;
                    rsp[6..8].copy_from_slice(&peer_mtu.to_le_bytes());
                    rsp[8] = 0;
                    rsp[9] = if self.credit_flow { INITIAL_CREDITS } else { 0 };
                    tx.push(build_rfcomm_frame(0, true, self.initiator, CTRL_UIH, None, &rsp));
                } else {
                    // Only transmit SABM if target_dlci is a pending outbound DLC we initiated!
                    if let Some(dlc) = self.dlcs.get_mut(&target_dlci)
                        && dlc.outbound
                        && !dlc.open
                    {
                        dlc.mtu = peer_mtu;
                        if conv_layer == 0xE0 {
                            self.credit_flow = true;
                            dlc.tx_credits = peer_credits as u32;
                        } else {
                            self.credit_flow = false;
                        }
                        tx.push(build_rfcomm_frame(
                            target_dlci,
                            true,
                            self.initiator,
                            CTRL_SABM | CTRL_PF_BIT,
                            None,
                            &[],
                        ));
                    }
                }
            }
            MCC_MSC if data.len() >= 2 => {
                if is_cmd {
                    let target_dlci = data[0] >> 2;
                    tx.push(self.build_msc(target_dlci, false));
                }
            }
            _ => {
                if is_cmd {
                    let nsc = [(MCC_NSC << 2) | 0x01, (1 << 1) | 0x01, typ_byte];
                    tx.push(build_rfcomm_frame(0, true, self.initiator, CTRL_UIH, None, &nsc));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfcomm_queues_tx_when_zero_credits_rejects_unopened_uih_and_unsolicited_pn() {
        let mut client = RfcommSession::new(true);
        let mut server = RfcommSession::new(false);

        // Pre-mux SABM on DLCI 2 MUST be rejected with DM!
        let early_sabm = build_rfcomm_frame(2, true, true, CTRL_SABM | CTRL_PF_BIT, None, &[]);
        let (dm_tx, dm_ev) = server.handle_pdu(&early_sabm);
        assert!(dm_ev.is_empty());
        assert_eq!(dm_tx[0][1] & !CTRL_PF_BIT, CTRL_DM);

        // Normal mux + PN + SABM + UA handshake
        let sabm0 = client.start_mux();
        let (srv_tx, _) = server.handle_pdu(&sabm0);
        let _ = client.handle_pdu(&srv_tx[0]);

        // Unsolicited PN Response for unknown DLCI 10 MUST NOT trigger SABM!
        let fake_pn_rsp = build_rfcomm_frame(
            0,
            false,
            false,
            CTRL_UIH,
            None,
            &[(MCC_PN << 2) | 0x01, (8 << 1) | 0x01, 10, 0xE0, 7, 0, 128, 0, 0, 5],
        );
        let (no_sabm, _) = client.handle_pdu(&fake_pn_rsp);
        assert!(no_sabm.is_empty());

        // Open channel 1 cleanly
        let pn_req = client.open_channel(1).unwrap();
        let (pn_rsp, _) = server.handle_pdu(&pn_req);
        // UIH before SABM/UA (dlc.open == false) MUST be dropped!
        let early_uih = build_rfcomm_frame(2, true, true, CTRL_UIH, None, b"AT+BCS=1\r");
        let (_, early_ev) = server.handle_pdu(&early_uih);
        assert!(early_ev.is_empty());

        let (sabm_ch, _) = client.handle_pdu(&pn_rsp[0]);
        let (ua_ch, srv_ev) = server.handle_pdu(&sabm_ch[0]);
        assert!(matches!(srv_ev.as_slice(), [RfcommEvent::DlcOpened { channel: 1, .. }]));
        let (_, cli_ev) = client.handle_pdu(&ua_ch[0]);
        let dlci = match cli_ev[0] {
            RfcommEvent::DlcOpened { dlci, .. } => dlci,
            _ => unreachable!(),
        };

        // Drain all 7 TX credits -> 8th frame MUST queue (not drop!) and flush automatically on credit grant!
        for _ in 0..7 {
            assert_eq!(client.send_data(dlci, b"AT\r").len(), 1);
        }
        assert!(client.send_data(dlci, b"AT+BRSF=1\r").is_empty()); // Queued while credits == 0
        let grant = build_rfcomm_frame(dlci, true, false, CTRL_UIH, Some(2), &[]);
        let (flushed, _) = client.handle_pdu(&grant);
        assert_eq!(flushed.len(), 1); // Queued AT+BRSF=1 automatically flushed!

        // DISC(0) tears down the mux AND emits DlcClosed for all open DLCs!
        let disc0 = build_rfcomm_frame(0, true, false, CTRL_DISC | CTRL_PF_BIT, None, &[]);
        let (ua0, closed_evs) = client.handle_pdu(&disc0);
        assert_eq!(ua0.len(), 1);
        assert!(!client.mux_open);
        assert!(closed_evs.contains(&RfcommEvent::DlcClosed { dlci }));

        // Spoofed UA(0) on a non-initiator responder MUST NOT open mux!
        let mut resp = RfcommSession::new(false);
        let spoof_ua0 = build_rfcomm_frame(0, false, true, CTRL_UA | CTRL_PF_BIT, None, &[]);
        let _ = resp.handle_pdu(&spoof_ua0);
        assert!(!resp.mux_open);
    }
}
