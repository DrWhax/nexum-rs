//! Hardened AVRCP 1.6 (over AVCTP 1.4, `PSM 0x0017`) media button handling and Absolute Volume sync.
//!
//! Post Round 1 Audit invariants:
//! - Validates `ctype` on both inbound responses (rejecting `REJECTED`/`NOT_IMPLEMENTED` error bytes
//!   from corrupting `volume_127`) and inbound commands.
//! - Tracks outstanding `SetAbsoluteVolume` transaction label and clears notification labels on close.

pub const AVRCP_PID: u16 = 0x110E;
pub const BT_SIG_COMPANY_ID: [u8; 3] = [0x00, 0x19, 0x58];

pub const AVC_CTYPE_CONTROL: u8 = 0x00;
pub const AVC_CTYPE_STATUS: u8 = 0x01;
pub const AVC_CTYPE_NOTIFY: u8 = 0x03;
pub const AVC_CTYPE_NOT_IMPLEMENTED: u8 = 0x08;
pub const AVC_CTYPE_ACCEPTED: u8 = 0x09;
pub const AVC_CTYPE_REJECTED: u8 = 0x0a;
pub const AVC_CTYPE_STABLE: u8 = 0x0c;
pub const AVC_CTYPE_CHANGED: u8 = 0x0d;
pub const AVC_CTYPE_INTERIM: u8 = 0x0f;

pub const AVC_OP_VENDOR_DEP: u8 = 0x00;
pub const AVC_OP_PASS_THROUGH: u8 = 0x7c;

pub const PT_VOLUME_UP: u8 = 0x41;
pub const PT_VOLUME_DOWN: u8 = 0x42;
pub const PT_PLAY: u8 = 0x44;
pub const PT_STOP: u8 = 0x45;
pub const PT_PAUSE: u8 = 0x46;
pub const PT_FORWARD: u8 = 0x4b;
pub const PT_BACKWARD: u8 = 0x4c;

pub const PDU_GET_CAPABILITIES: u8 = 0x10;
pub const PDU_REGISTER_NOTIFICATION: u8 = 0x31;
pub const PDU_SET_ABSOLUTE_VOLUME: u8 = 0x50;

pub const EVENT_PLAYBACK_STATUS_CHANGED: u8 = 0x01;
pub const EVENT_VOLUME_CHANGED: u8 = 0x0d;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvrcpEvent {
    Play,
    Pause,
    Stop,
    NextTrack,
    PrevTrack,
    VolumeUp,
    VolumeDown,
    AbsoluteVolumeChanged(u8),
}

pub struct AvrcpSession {
    pub local_cid: Option<u16>,
    pub volume_127: u8,
    pub playing: bool,
    next_tx_label: u8,
    pending_vol_cmd_label: Option<u8>,
    volume_notify_label: Option<u8>,
    playback_notify_label: Option<u8>,
}

impl AvrcpSession {
    pub fn new() -> Self {
        Self {
            local_cid: None,
            volume_127: 96,
            playing: false,
            next_tx_label: 0,
            pending_vol_cmd_label: None,
            volume_notify_label: None,
            playback_notify_label: None,
        }
    }

    pub fn reset_on_close(&mut self) {
        self.local_cid = None;
        self.pending_vol_cmd_label = None;
        self.volume_notify_label = None;
        self.playback_notify_label = None;
    }

    fn alloc_label(&mut self) -> u8 {
        let l = self.next_tx_label & 0x0f;
        self.next_tx_label = (self.next_tx_label + 1) & 0x0f;
        l
    }

    pub fn build_set_volume_pct(&mut self, pct: u8) -> Vec<u8> {
        let vol = ((pct.min(100) as u16 * 127) / 100) as u8;
        self.volume_127 = vol;
        let lbl = self.alloc_label();
        self.pending_vol_cmd_label = Some(lbl);
        build_avrcp_vendor(
            lbl,
            false,
            AVC_CTYPE_CONTROL,
            PDU_SET_ABSOLUTE_VOLUME,
            &[vol & 0x7f],
        )
    }

    pub fn notify_volume_changed(&mut self, vol_127: u8) -> Option<Vec<u8>> {
        self.volume_127 = vol_127 & 0x7f;
        let lbl = self.volume_notify_label.take()?;
        Some(build_avrcp_vendor(
            lbl,
            true,
            AVC_CTYPE_CHANGED,
            PDU_REGISTER_NOTIFICATION,
            &[EVENT_VOLUME_CHANGED, self.volume_127],
        ))
    }

    pub fn handle_pdu(&mut self, pdu: &[u8]) -> (Vec<Vec<u8>>, Vec<AvrcpEvent>) {
        if pdu.len() < 6 {
            return (Vec::new(), Vec::new());
        }
        let tx_label = pdu[0] >> 4;
        let pkt_type = (pdu[0] >> 2) & 0x03;
        let is_rsp = (pdu[0] & 0x02) != 0;
        let pid = u16::from_be_bytes([pdu[1], pdu[2]]);
        if pkt_type != 0 || pid != AVRCP_PID {
            return (Vec::new(), Vec::new());
        }

        let avc = &pdu[3..];
        let ctype = avc[0] & 0x0f;
        let opcode = avc[2];
        let mut tx = Vec::new();
        let mut events = Vec::new();

        if is_rsp {
            // Only process positive response ctypes (ignore REJECTED / NOT_IMPLEMENTED error bytes!)
            if !matches!(
                ctype,
                AVC_CTYPE_ACCEPTED | AVC_CTYPE_STABLE | AVC_CTYPE_INTERIM | AVC_CTYPE_CHANGED
            ) {
                if self.pending_vol_cmd_label == Some(tx_label) {
                    self.pending_vol_cmd_label = None;
                }
                return (tx, events);
            }
            if opcode == AVC_OP_VENDOR_DEP && avc.len() >= 11 && avc[3..6] == BT_SIG_COMPANY_ID {
                let pdu_id = avc[6];
                let plen = u16::from_be_bytes([avc[8], avc[9]]) as usize;
                if avc.len() >= 10 + plen {
                    let params = &avc[10..10 + plen];
                    if pdu_id == PDU_SET_ABSOLUTE_VOLUME
                        && self.pending_vol_cmd_label == Some(tx_label)
                        && !params.is_empty()
                    {
                        self.pending_vol_cmd_label = None;
                        let v = params[0] & 0x7f;
                        self.volume_127 = v;
                        events.push(AvrcpEvent::AbsoluteVolumeChanged(v));
                    } else if pdu_id == PDU_REGISTER_NOTIFICATION
                        && params.len() >= 2
                        && params[0] == EVENT_VOLUME_CHANGED
                    {
                        let v = params[1] & 0x7f;
                        self.volume_127 = v;
                        events.push(AvrcpEvent::AbsoluteVolumeChanged(v));
                    }
                }
            }
            return (tx, events);
        }

        match opcode {
            AVC_OP_PASS_THROUGH if avc.len() >= 5 && ctype == AVC_CTYPE_CONTROL => {
                let op_byte = avc[3];
                let released = (op_byte & 0x80) != 0;
                let op_id = op_byte & 0x7f;
                if !released {
                    match op_id {
                        PT_PLAY => {
                            self.playing = true;
                            events.push(AvrcpEvent::Play);
                        }
                        PT_PAUSE => {
                            self.playing = false;
                            events.push(AvrcpEvent::Pause);
                        }
                        PT_STOP => {
                            self.playing = false;
                            events.push(AvrcpEvent::Stop);
                        }
                        PT_FORWARD => events.push(AvrcpEvent::NextTrack),
                        PT_BACKWARD => events.push(AvrcpEvent::PrevTrack),
                        PT_VOLUME_UP => events.push(AvrcpEvent::VolumeUp),
                        PT_VOLUME_DOWN => events.push(AvrcpEvent::VolumeDown),
                        _ => {}
                    }
                }
                let mut rsp = vec![(tx_label << 4) | 0x02, (AVRCP_PID >> 8) as u8, AVRCP_PID as u8];
                rsp.push(AVC_CTYPE_ACCEPTED);
                rsp.push(avc[1]);
                rsp.push(AVC_OP_PASS_THROUGH);
                rsp.push(op_byte);
                rsp.push(0x00);
                tx.push(rsp);
            }
            AVC_OP_VENDOR_DEP if avc.len() >= 10 && avc[3..6] == BT_SIG_COMPANY_ID => {
                let pdu_id = avc[6];
                let plen = u16::from_be_bytes([avc[8], avc[9]]) as usize;
                if avc.len() < 10 + plen {
                    return (tx, events);
                }
                let params = &avc[10..10 + plen];
                match pdu_id {
                    PDU_GET_CAPABILITIES if ctype == AVC_CTYPE_STATUS && !params.is_empty() => {
                        match params[0] {
                            0x02 => tx.push(build_avrcp_vendor(
                                tx_label,
                                true,
                                AVC_CTYPE_STABLE,
                                PDU_GET_CAPABILITIES,
                                &[0x02, 0x01, 0x00, 0x19, 0x58],
                            )),
                            0x03 => tx.push(build_avrcp_vendor(
                                tx_label,
                                true,
                                AVC_CTYPE_STABLE,
                                PDU_GET_CAPABILITIES,
                                &[0x03, 0x02, EVENT_PLAYBACK_STATUS_CHANGED, EVENT_VOLUME_CHANGED],
                            )),
                            _ => tx.push(build_avrcp_vendor(
                                tx_label,
                                true,
                                AVC_CTYPE_REJECTED,
                                PDU_GET_CAPABILITIES,
                                &[0x01],
                            )),
                        }
                    }
                    PDU_REGISTER_NOTIFICATION
                        if ctype == AVC_CTYPE_NOTIFY && !params.is_empty() =>
                    {
                        match params[0] {
                            EVENT_VOLUME_CHANGED => {
                                self.volume_notify_label = Some(tx_label);
                                tx.push(build_avrcp_vendor(
                                    tx_label,
                                    true,
                                    AVC_CTYPE_INTERIM,
                                    PDU_REGISTER_NOTIFICATION,
                                    &[EVENT_VOLUME_CHANGED, self.volume_127],
                                ));
                            }
                            EVENT_PLAYBACK_STATUS_CHANGED => {
                                self.playback_notify_label = Some(tx_label);
                                let st = if self.playing { 0x01 } else { 0x02 };
                                tx.push(build_avrcp_vendor(
                                    tx_label,
                                    true,
                                    AVC_CTYPE_INTERIM,
                                    PDU_REGISTER_NOTIFICATION,
                                    &[EVENT_PLAYBACK_STATUS_CHANGED, st],
                                ));
                            }
                            _ => tx.push(build_avrcp_vendor(
                                tx_label,
                                true,
                                AVC_CTYPE_NOT_IMPLEMENTED,
                                PDU_REGISTER_NOTIFICATION,
                                &[0x01],
                            )),
                        }
                    }
                    PDU_SET_ABSOLUTE_VOLUME
                        if ctype == AVC_CTYPE_CONTROL && !params.is_empty() =>
                    {
                        let v = params[0] & 0x7f;
                        self.volume_127 = v;
                        events.push(AvrcpEvent::AbsoluteVolumeChanged(v));
                        tx.push(build_avrcp_vendor(
                            tx_label,
                            true,
                            AVC_CTYPE_ACCEPTED,
                            PDU_SET_ABSOLUTE_VOLUME,
                            &[v],
                        ));
                    }
                    _ => tx.push(build_avrcp_vendor(
                        tx_label,
                        true,
                        AVC_CTYPE_NOT_IMPLEMENTED,
                        pdu_id,
                        &[],
                    )),
                }
            }
            _ => {}
        }

        (tx, events)
    }
}

impl Default for AvrcpSession {
    fn default() -> Self {
        Self::new()
    }
}

fn build_avrcp_vendor(tx_label: u8, is_rsp: bool, ctype: u8, pdu_id: u8, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(13 + params.len());
    out.push(((tx_label & 0x0f) << 4) | if is_rsp { 0x02 } else { 0x00 });
    out.extend_from_slice(&AVRCP_PID.to_be_bytes());
    out.push(ctype & 0x0f);
    out.push(0x48);
    out.push(AVC_OP_VENDOR_DEP);
    out.extend_from_slice(&BT_SIG_COMPANY_ID);
    out.push(pdu_id);
    out.push(0x00);
    out.extend_from_slice(&(params.len() as u16).to_be_bytes());
    out.extend_from_slice(params);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avrcp_ignores_rejected_volume_response_and_handles_passthrough() {
        let mut avrcp = AvrcpSession::new();
        let cmd = avrcp.build_set_volume_pct(50);
        let orig_vol = avrcp.volume_127;
        // Peer replies REJECTED with error code 0x01 -> MUST NOT overwrite volume_127!
        let rej = build_avrcp_vendor(
            cmd[0] >> 4,
            true,
            AVC_CTYPE_REJECTED,
            PDU_SET_ABSOLUTE_VOLUME,
            &[0x01],
        );
        let (_, evs) = avrcp.handle_pdu(&rej);
        assert!(evs.is_empty());
        assert_eq!(avrcp.volume_127, orig_vol);

        let pause_cmd = [
            0x10, 0x11, 0x0E, AVC_CTYPE_CONTROL, 0x48, AVC_OP_PASS_THROUGH, PT_PAUSE, 0x00,
        ];
        let (tx, ev) = avrcp.handle_pdu(&pause_cmd);
        assert_eq!(ev, vec![AvrcpEvent::Pause]);
        assert_eq!(tx[0][3], AVC_CTYPE_ACCEPTED);
    }
}
