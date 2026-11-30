//! Hardened AVDTP 1.3 signaling state machine, multi-codec capability negotiation (SBC / AAC / LDAC),
//! and RFC 3550 RTP media packetizer for A2DP Source (`PSM 0x0019`).
//!
//! Post Round 1 Audit invariants:
//! - Enforces `MAX_SIGNAL_REASM_LEN` on `PKT_SINGLE` as well as fragmented PDUs; preserves in-flight
//!   fragment reassembly when an interleaved `PKT_SINGLE` arrives with a different `tx_label`.
//! - Reports `in_use = 1` ONLY in `Configured|Open|Streaming|Closing`; resolves dual-initiator glare
//!   by yielding cleanly to peer's `SIG_SET_CONFIGURATION` while in `Discovering|GettingCapabilities`.
//! - Advances `pending_cap_idx` on `GET_CAPABILITIES` reject; validates `tx_label` on responses and
//!   `seid == LOCAL_SBC_SEID` on inbound commands; implements mandatory `GET_CONFIGURATION` & `RECONFIGURE`.
//! - Never exceeds `media_mtu` in `RtpSbcPacketizer` (drops oversized frames & provides bitpool clamping).

use crate::sbc::{AllocationMethod, ChannelMode, SampleFreq, SbcConfig};

pub const SIG_DISCOVER: u8 = 0x01;
pub const SIG_GET_CAPABILITIES: u8 = 0x02;
pub const SIG_SET_CONFIGURATION: u8 = 0x03;
pub const SIG_GET_CONFIGURATION: u8 = 0x04;
pub const SIG_RECONFIGURE: u8 = 0x05;
pub const SIG_OPEN: u8 = 0x06;
pub const SIG_START: u8 = 0x07;
pub const SIG_CLOSE: u8 = 0x08;
pub const SIG_SUSPEND: u8 = 0x09;
pub const SIG_ABORT: u8 = 0x0a;
pub const SIG_GET_ALL_CAPABILITIES: u8 = 0x0c;

pub const MSG_COMMAND: u8 = 0x00;
pub const MSG_GENERAL_REJECT: u8 = 0x01;
pub const MSG_RESPONSE_ACCEPT: u8 = 0x02;
pub const MSG_RESPONSE_REJECT: u8 = 0x03;

pub const PKT_SINGLE: u8 = 0x00;
pub const PKT_START: u8 = 0x01;
pub const PKT_CONTINUE: u8 = 0x02;
pub const PKT_END: u8 = 0x03;

pub const CAT_MEDIA_TRANSPORT: u8 = 0x01;
pub const CAT_MEDIA_CODEC: u8 = 0x07;

pub const CODEC_SBC: u8 = 0x00;
pub const CODEC_AAC: u8 = 0x02;
pub const CODEC_VENDOR: u8 = 0xFF;

pub const LDAC_VENDOR_ID: u32 = 0x0000_012D;
pub const LDAC_CODEC_ID: u16 = 0x00AA;

pub const LOCAL_SBC_SEID: u8 = 1;
const MAX_SIGNAL_REASM_LEN: usize = 1024;
const MAX_REMOTE_SEPS: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvdtpState {
    Idle,
    Discovering,
    GettingCapabilities,
    Configuring,
    Configured,
    Opening,
    Open,
    Streaming,
    Closing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NegotiatedCodec {
    Sbc(SbcConfig),
    Aac { sample_rate: u32, channels: u8 },
    Ldac { sample_rate: u32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteSep {
    pub seid: u8,
    pub in_use: bool,
    pub media_type: u8,
    pub is_sink: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AvdtpEvent {
    NeedMediaChannel,
    StreamingStarted(NegotiatedCodec),
    StreamingStopped,
    Closed,
}

#[derive(Debug, Default)]
struct SignalReassembler {
    active_label: u8,
    active_sig: u8,
    active_msg_type: u8,
    rem_packets: u8,
    buf: Vec<u8>,
}

impl SignalReassembler {
    fn reset(&mut self) {
        self.rem_packets = 0;
        self.buf.clear();
    }

    fn push(&mut self, pdu: &[u8]) -> Option<(u8, u8, u8, Vec<u8>)> {
        if pdu.len() < 2 {
            return None;
        }
        let tx_label = pdu[0] >> 4;
        let pkt_type = (pdu[0] >> 2) & 0x03;
        let msg_type = pdu[0] & 0x03;

        match pkt_type {
            PKT_SINGLE => {
                if pdu.len() - 2 > MAX_SIGNAL_REASM_LEN {
                    return None;
                }
                // Only clear in-flight fragmented reassembly if same transaction label
                if self.rem_packets > 0 && tx_label == self.active_label {
                    self.reset();
                }
                let sig_id = pdu[1] & 0x3f;
                Some((tx_label, msg_type, sig_id, pdu[2..].to_vec()))
            }
            PKT_START => {
                if pdu.len() < 3 {
                    return None;
                }
                let num_pkts = pdu[1];
                let sig_id = pdu[2] & 0x3f;
                if !(2..=16).contains(&num_pkts) || pdu.len() - 3 > MAX_SIGNAL_REASM_LEN {
                    return None;
                }
                self.active_label = tx_label;
                self.active_sig = sig_id;
                self.active_msg_type = msg_type;
                self.rem_packets = num_pkts - 1;
                self.buf.clear();
                self.buf.extend_from_slice(&pdu[3..]);
                None
            }
            PKT_CONTINUE | PKT_END => {
                if self.rem_packets == 0 || tx_label != self.active_label {
                    return None;
                }
                if self.buf.len() + (pdu.len() - 1) > MAX_SIGNAL_REASM_LEN {
                    self.reset();
                    return None;
                }
                self.buf.extend_from_slice(&pdu[1..]);
                self.rem_packets = self.rem_packets.saturating_sub(1);
                if pkt_type == PKT_END || self.rem_packets == 0 {
                    let out = std::mem::take(&mut self.buf);
                    self.rem_packets = 0;
                    return Some((self.active_label, self.active_msg_type, self.active_sig, out));
                }
                None
            }
            _ => None,
        }
    }
}

pub fn build_avdtp_sig(tx_label: u8, msg_type: u8, sig_id: u8, params: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + params.len());
    out.push(((tx_label & 0x0f) << 4) | (PKT_SINGLE << 2) | (msg_type & 0x03));
    out.push(sig_id & 0x3f);
    out.extend_from_slice(params);
    out
}

fn local_sbc_capabilities() -> Vec<u8> {
    vec![
        CAT_MEDIA_TRANSPORT,
        0x00,
        CAT_MEDIA_CODEC,
        0x06,
        0x00, // Audio
        CODEC_SBC,
        0x33, // 44.1 | 48 kHz, Stereo | Joint Stereo
        0x15, // 16 blocks, 8 subbands, Loudness
        2,
        53,
    ]
}

fn encode_sbc_config_tlv(info: &[u8; 4]) -> Vec<u8> {
    vec![
        CAT_MEDIA_TRANSPORT,
        0x00,
        CAT_MEDIA_CODEC,
        0x06,
        0x00,
        CODEC_SBC,
        info[0],
        info[1],
        info[2],
        info[3],
    ]
}

pub fn select_best_sbc_from_capabilities(caps: &[u8]) -> Option<(SbcConfig, [u8; 4])> {
    let mut i = 0;
    while i + 2 <= caps.len() {
        let cat = caps[i];
        let len = caps[i + 1] as usize;
        if i + 2 + len > caps.len() {
            break;
        }
        let body = &caps[i + 2..i + 2 + len];
        i += 2 + len;

        if cat == CAT_MEDIA_CODEC && body.len() >= 6 && body[0] == 0x00 && body[1] == CODEC_SBC {
            let b0 = body[2];
            let b1 = body[3];
            let min_bp = body[4].max(2);
            let max_bp = body[5].min(53);
            if min_bp > max_bp {
                continue;
            }
            let (freq, freq_bit) = if (b0 & 0x10) != 0 {
                (SampleFreq::Hz48000, 0x10u8)
            } else if (b0 & 0x20) != 0 {
                (SampleFreq::Hz44100, 0x20u8)
            } else {
                continue;
            };
            let (joint, ch_bit) = if (b0 & 0x01) != 0 {
                (true, 0x01u8)
            } else if (b0 & 0x02) != 0 {
                (false, 0x02u8)
            } else {
                continue;
            };
            if (b1 & 0x04) == 0 {
                continue;
            }
            let (blocks, blk_bit) = if (b1 & 0x10) != 0 {
                (16, 0x10u8)
            } else if (b1 & 0x20) != 0 {
                (12, 0x20u8)
            } else if (b1 & 0x40) != 0 {
                (8, 0x40u8)
            } else if (b1 & 0x80) != 0 {
                (4, 0x80u8)
            } else {
                continue;
            };
            let (alloc, alloc_bit) = if (b1 & 0x01) != 0 {
                (AllocationMethod::Loudness, 0x01u8)
            } else if (b1 & 0x02) != 0 {
                (AllocationMethod::Snr, 0x02u8)
            } else {
                continue;
            };

            let cfg = SbcConfig {
                freq,
                blocks,
                channel_mode: if joint {
                    ChannelMode::JointStereo
                } else {
                    ChannelMode::Stereo
                },
                allocation: alloc,
                bitpool: max_bp,
                msbc: false,
            };
            let sbc_info = [freq_bit | ch_bit, blk_bit | 0x04 | alloc_bit, min_bp, max_bp];
            return Some((cfg, sbc_info));
        }
    }
    None
}

/// Clamp an SBC configuration's bitpool so at least 1 SBC frame + 13B RTP/SBC header fits inside `media_mtu`.
pub fn clamp_sbc_config_for_mtu(mut cfg: SbcConfig, media_mtu: usize) -> Option<SbcConfig> {
    const RTP_SBC_OVERHEAD: usize = 13;
    while cfg.bitpool > 2 && RTP_SBC_OVERHEAD + cfg.frame_bytes() > media_mtu {
        cfg.bitpool -= 1;
    }
    if RTP_SBC_OVERHEAD + cfg.frame_bytes() <= media_mtu {
        Some(cfg)
    } else {
        None
    }
}

pub fn detect_advertised_codecs(caps: &[u8]) -> Vec<&'static str> {
    let mut codecs = Vec::new();
    let mut i = 0;
    while i + 2 <= caps.len() {
        let cat = caps[i];
        let len = caps[i + 1] as usize;
        if i + 2 + len > caps.len() {
            break;
        }
        let body = &caps[i + 2..i + 2 + len];
        i += 2 + len;
        if cat == CAT_MEDIA_CODEC && body.len() >= 2 && body[0] == 0x00 {
            match body[1] {
                CODEC_SBC => codecs.push("SBC"),
                CODEC_AAC => codecs.push("AAC"),
                CODEC_VENDOR if body.len() >= 8 => {
                    let vid = u32::from_le_bytes([body[2], body[3], body[4], body[5]]);
                    let cid = u16::from_le_bytes([body[6], body[7]]);
                    if vid == LDAC_VENDOR_ID && cid == LDAC_CODEC_ID {
                        codecs.push("LDAC");
                    }
                }
                _ => {}
            }
        }
    }
    codecs
}

pub struct AvdtpSession {
    pub state: AvdtpState,
    pub sig_local_cid: Option<u16>,
    pub media_local_cid: Option<u16>,
    pub remote_seid: Option<u8>,
    pub negotiated: Option<NegotiatedCodec>,
    pub negotiated_sbc_info: Option<[u8; 4]>,
    pub advertised_codecs: Vec<&'static str>,
    pub host_initiated_open: bool,
    next_label: u8,
    pending_cmd: Option<(u8, u8)>, // (tx_label, sig_id)
    pending_seps: Vec<RemoteSep>,
    pending_cap_idx: usize,
    pending_cfg: Option<(SbcConfig, [u8; 4])>,
    reasm: SignalReassembler,
}

impl AvdtpSession {
    pub fn new() -> Self {
        Self {
            state: AvdtpState::Idle,
            sig_local_cid: None,
            media_local_cid: None,
            remote_seid: None,
            negotiated: None,
            negotiated_sbc_info: None,
            advertised_codecs: Vec::new(),
            host_initiated_open: false,
            next_label: 0,
            pending_cmd: None,
            pending_seps: Vec::new(),
            pending_cap_idx: 0,
            pending_cfg: None,
            reasm: SignalReassembler::default(),
        }
    }

    pub fn reset_all(&mut self) {
        self.sig_local_cid = None;
        self.reset_stream_keep_sig();
        self.pending_seps.clear();
        self.pending_cap_idx = 0;
        self.reasm.reset();
    }

    /// Reset active stream state (e.g., on unannounced media L2CAP close or failed media connect)
    /// while keeping the signaling channel open so the peer can reconfigure cleanly.
    pub fn reset_stream_keep_sig(&mut self) {
        self.state = AvdtpState::Idle;
        self.media_local_cid = None;
        self.remote_seid = None;
        self.negotiated = None;
        self.negotiated_sbc_info = None;
        self.host_initiated_open = false;
        self.pending_cmd = None;
        self.pending_cfg = None;
    }

    fn alloc_label(&mut self) -> u8 {
        let l = self.next_label & 0x0f;
        self.next_label = (self.next_label + 1) & 0x0f;
        l
    }

    fn issue_cmd(&mut self, sig_id: u8, params: &[u8]) -> Vec<u8> {
        let lbl = self.alloc_label();
        self.pending_cmd = Some((lbl, sig_id));
        build_avdtp_sig(lbl, MSG_COMMAND, sig_id, params)
    }

    pub fn start_discovery(&mut self) -> Vec<u8> {
        self.state = AvdtpState::Discovering;
        self.issue_cmd(SIG_DISCOVER, &[])
    }

    pub fn start_streaming(&mut self) -> Option<Vec<u8>> {
        if self.state != AvdtpState::Open || self.media_local_cid.is_none() {
            return None;
        }
        let rseid = self.remote_seid?;
        Some(self.issue_cmd(SIG_START, &[rseid << 2]))
    }

    pub fn suspend_streaming(&mut self) -> Option<Vec<u8>> {
        if self.state != AvdtpState::Streaming {
            return None;
        }
        let rseid = self.remote_seid?;
        Some(self.issue_cmd(SIG_SUSPEND, &[rseid << 2]))
    }

    fn is_in_use(&self) -> bool {
        matches!(
            self.state,
            AvdtpState::Configured
                | AvdtpState::Opening
                | AvdtpState::Open
                | AvdtpState::Streaming
                | AvdtpState::Closing
        )
    }

    pub fn handle_signal_pdu(&mut self, pdu: &[u8]) -> (Vec<Vec<u8>>, Vec<AvdtpEvent>) {
        let Some((tx_label, msg_type, sig_id, params)) = self.reasm.push(pdu) else {
            return (Vec::new(), Vec::new());
        };
        let mut tx = Vec::new();
        let mut events = Vec::new();

        match msg_type {
            MSG_COMMAND => match sig_id {
                SIG_DISCOVER => {
                    let in_use = u8::from(self.is_in_use()) << 1;
                    let sep = [(LOCAL_SBC_SEID << 2) | in_use, 0x00];
                    tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, SIG_DISCOVER, &sep));
                }
                SIG_GET_CAPABILITIES | SIG_GET_ALL_CAPABILITIES if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid == LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_ACCEPT,
                            sig_id,
                            &local_sbc_capabilities(),
                        ));
                    } else {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, sig_id, &[0x12]));
                    }
                }
                SIG_SET_CONFIGURATION if params.len() >= 2 => {
                    let acp_seid = params[0] >> 2;
                    let int_seid = params[1] >> 2;
                    let caps = &params[2..];
                    // Glare resolution: yield cleanly if we are only in Idle/Discovering/GettingCapabilities!
                    let can_accept = matches!(
                        self.state,
                        AvdtpState::Idle | AvdtpState::Discovering | AvdtpState::GettingCapabilities
                    );
                    if acp_seid != LOCAL_SBC_SEID || int_seid == 0 || int_seid == 63 {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_SET_CONFIGURATION,
                            &[CAT_MEDIA_CODEC, 0x12], // Bad ACP/INT SEID
                        ));
                    } else if !can_accept {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_SET_CONFIGURATION,
                            &[CAT_MEDIA_CODEC, 0x13], // SEP in use
                        ));
                    } else if let Some((cfg, info)) = select_best_sbc_from_capabilities(caps) {
                        self.pending_cmd = None;
                        self.host_initiated_open = false;
                        self.remote_seid = Some(int_seid);
                        self.negotiated = Some(NegotiatedCodec::Sbc(cfg));
                        self.negotiated_sbc_info = Some(info);
                        self.state = AvdtpState::Configured;
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_ACCEPT,
                            SIG_SET_CONFIGURATION,
                            &[],
                        ));
                    } else {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_SET_CONFIGURATION,
                            &[CAT_MEDIA_CODEC, 0x29],
                        ));
                    }
                }
                SIG_GET_CONFIGURATION if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, sig_id, &[0x12]));
                    } else if let Some(info) = &self.negotiated_sbc_info {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_ACCEPT,
                            sig_id,
                            &encode_sbc_config_tlv(info),
                        ));
                    } else {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, sig_id, &[0x31]));
                    }
                }
                SIG_RECONFIGURE if params.len() >= 2 => {
                    let seid = params[0] >> 2;
                    let caps = &params[1..];
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            sig_id,
                            &[CAT_MEDIA_CODEC, 0x12],
                        ));
                    } else if self.state != AvdtpState::Open {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            sig_id,
                            &[CAT_MEDIA_CODEC, 0x31],
                        ));
                    } else if let Some((cfg, info)) = select_best_sbc_from_capabilities(caps) {
                        self.negotiated = Some(NegotiatedCodec::Sbc(cfg));
                        self.negotiated_sbc_info = Some(info);
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, sig_id, &[]));
                    } else {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            sig_id,
                            &[CAT_MEDIA_CODEC, 0x29],
                        ));
                    }
                }
                SIG_OPEN if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, SIG_OPEN, &[0x12]));
                    } else if self.state == AvdtpState::Configured {
                        self.state = AvdtpState::Open;
                        self.host_initiated_open = false;
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, SIG_OPEN, &[]));
                    } else {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, SIG_OPEN, &[0x31]));
                    }
                }
                SIG_START if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_START,
                            &[params[0], 0x12],
                        ));
                    } else if self.state == AvdtpState::Open && self.media_local_cid.is_some() {
                        self.state = AvdtpState::Streaming;
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, SIG_START, &[]));
                        if let Some(codec) = self.negotiated {
                            events.push(AvdtpEvent::StreamingStarted(codec));
                        }
                    } else {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_START,
                            &[params[0], 0x31],
                        ));
                    }
                }
                SIG_SUSPEND if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_SUSPEND,
                            &[params[0], 0x12],
                        ));
                    } else if self.state == AvdtpState::Streaming {
                        self.state = AvdtpState::Open;
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, SIG_SUSPEND, &[]));
                        events.push(AvdtpEvent::StreamingStopped);
                    } else {
                        tx.push(build_avdtp_sig(
                            tx_label,
                            MSG_RESPONSE_REJECT,
                            SIG_SUSPEND,
                            &[params[0], 0x31],
                        ));
                    }
                }
                SIG_CLOSE | SIG_ABORT if !params.is_empty() => {
                    let seid = params[0] >> 2;
                    if seid != LOCAL_SBC_SEID {
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_REJECT, sig_id, &[0x12]));
                    } else {
                        self.state = AvdtpState::Idle;
                        self.remote_seid = None;
                        self.negotiated = None;
                        self.negotiated_sbc_info = None;
                        self.host_initiated_open = false;
                        self.pending_cmd = None;
                        self.pending_cfg = None;
                        tx.push(build_avdtp_sig(tx_label, MSG_RESPONSE_ACCEPT, sig_id, &[]));
                        events.push(AvdtpEvent::Closed);
                    }
                }
                _ => {
                    tx.push(build_avdtp_sig(tx_label, MSG_GENERAL_REJECT, sig_id, &[]));
                }
            },

            MSG_RESPONSE_ACCEPT => {
                // Strictly verify response matches our outstanding command label & signal ID!
                if self.pending_cmd != Some((tx_label, sig_id)) {
                    return (tx, events);
                }
                self.pending_cmd = None;
                match sig_id {
                    SIG_DISCOVER if self.state == AvdtpState::Discovering => {
                        self.pending_seps.clear();
                        for pair in params.chunks_exact(2) {
                            if self.pending_seps.len() >= MAX_REMOTE_SEPS {
                                break;
                            }
                            let seid = pair[0] >> 2;
                            let in_use = (pair[0] & 0x02) != 0;
                            let media_type = pair[1] >> 4;
                            let is_sink = (pair[1] & 0x08) != 0;
                            if seid > 0 && seid < 63 && media_type == 0x00 && is_sink && !in_use {
                                self.pending_seps.push(RemoteSep {
                                    seid,
                                    in_use,
                                    media_type,
                                    is_sink,
                                });
                            }
                        }
                        self.pending_cap_idx = 0;
                        if let Some(first_seid) = self.pending_seps.first().map(|s| s.seid) {
                            self.state = AvdtpState::GettingCapabilities;
                            tx.push(self.issue_cmd(SIG_GET_CAPABILITIES, &[first_seid << 2]));
                        } else {
                            self.state = AvdtpState::Idle;
                        }
                    }
                    SIG_GET_CAPABILITIES | SIG_GET_ALL_CAPABILITIES
                        if self.state == AvdtpState::GettingCapabilities =>
                    {
                        for c in detect_advertised_codecs(&params) {
                            if !self.advertised_codecs.contains(&c) {
                                self.advertised_codecs.push(c);
                            }
                        }
                        if let Some((cfg, sbc_info)) = select_best_sbc_from_capabilities(&params)
                            && let Some(rseid) = self.pending_seps.get(self.pending_cap_idx).map(|s| s.seid)
                        {
                            self.remote_seid = Some(rseid);
                            self.pending_cfg = Some((cfg, sbc_info));
                            self.state = AvdtpState::Configuring;
                            let mut set_cfg = Vec::with_capacity(12);
                            set_cfg.push(rseid << 2);
                            set_cfg.push(LOCAL_SBC_SEID << 2);
                            set_cfg.extend_from_slice(&encode_sbc_config_tlv(&sbc_info));
                            tx.push(self.issue_cmd(SIG_SET_CONFIGURATION, &set_cfg));
                        } else {
                            self.advance_capability_probe(&mut tx);
                        }
                    }
                    SIG_SET_CONFIGURATION if self.state == AvdtpState::Configuring => {
                        if let (Some(rseid), Some((cfg, info))) = (self.remote_seid, self.pending_cfg) {
                            self.negotiated = Some(NegotiatedCodec::Sbc(cfg));
                            self.negotiated_sbc_info = Some(info);
                            self.state = AvdtpState::Opening;
                            self.host_initiated_open = true;
                            tx.push(self.issue_cmd(SIG_OPEN, &[rseid << 2]));
                        }
                    }
                    SIG_OPEN if self.state == AvdtpState::Opening => {
                        self.state = AvdtpState::Open;
                        events.push(AvdtpEvent::NeedMediaChannel);
                    }
                    SIG_START if self.state == AvdtpState::Open => {
                        self.state = AvdtpState::Streaming;
                        if let Some(codec) = self.negotiated {
                            events.push(AvdtpEvent::StreamingStarted(codec));
                        }
                    }
                    SIG_SUSPEND if self.state == AvdtpState::Streaming => {
                        self.state = AvdtpState::Open;
                        events.push(AvdtpEvent::StreamingStopped);
                    }
                    SIG_CLOSE | SIG_ABORT => {
                        self.state = AvdtpState::Idle;
                        self.remote_seid = None;
                        self.negotiated = None;
                        self.negotiated_sbc_info = None;
                        self.host_initiated_open = false;
                        self.pending_cfg = None;
                        events.push(AvdtpEvent::Closed);
                    }
                    _ => {}
                }
            }

            MSG_RESPONSE_REJECT | MSG_GENERAL_REJECT => {
                if self.pending_cmd != Some((tx_label, sig_id)) {
                    return (tx, events);
                }
                self.pending_cmd = None;
                if self.state == AvdtpState::GettingCapabilities {
                    // Advance to next SEP instead of abandoning discovery on first unsupported SEP!
                    self.advance_capability_probe(&mut tx);
                } else if matches!(
                    self.state,
                    AvdtpState::Discovering | AvdtpState::Configuring | AvdtpState::Opening
                ) {
                    self.state = AvdtpState::Idle;
                }
            }
            _ => {}
        }

        (tx, events)
    }

    fn advance_capability_probe(&mut self, tx: &mut Vec<Vec<u8>>) {
        self.pending_cap_idx += 1;
        if let Some(next_seid) = self.pending_seps.get(self.pending_cap_idx).map(|s| s.seid) {
            tx.push(self.issue_cmd(SIG_GET_CAPABILITIES, &[next_seid << 2]));
        } else {
            self.state = AvdtpState::Idle;
        }
    }
}

impl Default for AvdtpSession {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub struct RtpSbcPacketizer {
    seq: u16,
    timestamp: u32,
    ssrc: u32,
}

impl RtpSbcPacketizer {
    pub fn new(ssrc: u32) -> Self {
        Self {
            seq: 1,
            timestamp: 0,
            ssrc,
        }
    }

    /// Pack 1..=15 complete SBC frames into RTP v2 media L2CAP SDUs strictly <= `media_mtu`.
    pub fn pack_sbc_frames(
        &mut self,
        sbc_frames: &[Vec<u8>],
        samples_per_frame: u32,
        media_mtu: usize,
    ) -> Vec<Vec<u8>> {
        const RTP_SBC_OVERHEAD: usize = 12 + 1;
        let Some(max_payload) = media_mtu.checked_sub(RTP_SBC_OVERHEAD) else {
            return Vec::new();
        };
        if max_payload == 0 {
            return Vec::new();
        }
        let mut packets = Vec::new();
        let mut idx = 0;

        while idx < sbc_frames.len() {
            // Skip any frame that cannot individually fit inside media_mtu
            if sbc_frames[idx].len() > max_payload {
                idx += 1;
                continue;
            }
            let mut batch_len = 0usize;
            let mut count = 0usize;
            while idx + count < sbc_frames.len() && count < 15 {
                let flen = sbc_frames[idx + count].len();
                if batch_len + flen > max_payload {
                    break;
                }
                batch_len += flen;
                count += 1;
            }
            if count == 0 {
                idx += 1;
                continue;
            }
            let mut pkt = Vec::with_capacity(RTP_SBC_OVERHEAD + batch_len);
            pkt.push(0x80);
            pkt.push(96);
            pkt.extend_from_slice(&self.seq.to_be_bytes());
            pkt.extend_from_slice(&self.timestamp.to_be_bytes());
            pkt.extend_from_slice(&self.ssrc.to_be_bytes());
            pkt.push((count as u8) & 0x0f);
            for frame in &sbc_frames[idx..idx + count] {
                pkt.extend_from_slice(frame);
            }
            self.seq = self.seq.wrapping_add(1);
            self.timestamp = self.timestamp.wrapping_add(samples_per_frame * count as u32);
            packets.push(pkt);
            idx += count;
        }
        packets
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avdtp_handles_glare_rejects_unsolicited_responses_and_respects_tight_mtu() {
        let mut src = AvdtpSession::new();
        let disc_cmd = src.start_discovery();
        assert_eq!(src.state, AvdtpState::Discovering);

        // Unsolicited CLOSE response with wrong label MUST NOT reset state!
        let fake_close = build_avdtp_sig(9, MSG_RESPONSE_ACCEPT, SIG_CLOSE, &[]);
        let (_, ev_fake) = src.handle_signal_pdu(&fake_close);
        assert!(ev_fake.is_empty());
        assert_eq!(src.state, AvdtpState::Discovering);

        // Dual-initiator glare: peer sends SET_CONFIGURATION while host is Discovering -> yield cleanly!
        let mut peer_set_cfg = vec![LOCAL_SBC_SEID << 2, 2 << 2];
        peer_set_cfg.extend_from_slice(&local_sbc_capabilities());
        let peer_cmd = build_avdtp_sig(4, MSG_COMMAND, SIG_SET_CONFIGURATION, &peer_set_cfg);
        let (glare_rsp, _) = src.handle_signal_pdu(&peer_cmd);
        assert_eq!(glare_rsp[0][0] & 0x03, MSG_RESPONSE_ACCEPT);
        assert_eq!(src.state, AvdtpState::Configured);

        // Mandatory GET_CONFIGURATION works while Configured
        let get_cfg = build_avdtp_sig(5, MSG_COMMAND, SIG_GET_CONFIGURATION, &[LOCAL_SBC_SEID << 2]);
        let (cfg_rsp, _) = src.handle_signal_pdu(&get_cfg);
        assert_eq!(cfg_rsp[0][0] & 0x03, MSG_RESPONSE_ACCEPT);
        assert!(cfg_rsp[0].len() >= 12);

        // Tight MTU clamping: 100B MTU clamps bitpool cleanly so RTP packets never exceed 100B!
        let clamped = clamp_sbc_config_for_mtu(SbcConfig::a2dp_hq(SampleFreq::Hz48000, true, 53), 100).unwrap();
        assert!(13 + clamped.frame_bytes() <= 100);
        let mut rtp = RtpSbcPacketizer::new(0x1122_3344);
        let pkts = rtp.pack_sbc_frames(&[vec![0x9C; 119]], 128, 100);
        assert!(pkts.is_empty()); // Oversized frame dropped cleanly rather than violating MTU!
        let _ = disc_cmd;
    }
}
