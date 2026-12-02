//! Hardened Classic BR/EDR L2CAP reassembler, signaling codec (`CID 0x0001`), and channel state machine.
//!
//! Security & state invariants enforced (post Round 1 Security & State Audits):
//! - Rejects broadcast ACL (`BC != 0`), Host->Controller-only `PB == 0b00`, `l2cap_len == 0`,
//!   Connectionless (`CID 0x0002`), and A2MP (`CID 0x0003`); clears reassembly on any framing error.
//! - Enforces encryption + KNOB verification (`encrypted_and_verified`) on BOTH inbound AND outbound
//!   data and channel open for all non-SDP PSMs.
//! - Enforces per-device profile allowlist (`allow_a2dp`, `allow_avrcp`, `allow_hfp`), per-PSM
//!   channel limits, and unique `remote_cid` allocation (`0x0007`).
//! - Never reflects `SIG_CMD_REJECT` on reject/response opcodes (zero reflection loop).
//! - Rejects mandatory non-Basic config options (e.g. ERTM `0x04`), retries MTU on `Unacceptable Parameters`,
//!   and validates state + CIDs on `CONF_REQ`/`DISCONN_REQ`/`DISCONN_RSP`.

use std::collections::HashMap;

pub const CID_SIGNALING: u16 = 0x0001;
pub const CID_CONNECTIONLESS: u16 = 0x0002;
pub const CID_A2MP: u16 = 0x0003;
pub const CID_DYNAMIC_START: u16 = 0x0040;
pub const CID_DYNAMIC_END: u16 = 0x00FF;

pub const PSM_SDP: u16 = 0x0001;
pub const PSM_RFCOMM: u16 = 0x0003;
pub const PSM_AVCTP: u16 = 0x0017;
pub const PSM_AVDTP: u16 = 0x0019;

pub const SIG_CMD_REJECT: u8 = 0x01;
pub const SIG_CONN_REQ: u8 = 0x02;
pub const SIG_CONN_RSP: u8 = 0x03;
pub const SIG_CONF_REQ: u8 = 0x04;
pub const SIG_CONF_RSP: u8 = 0x05;
pub const SIG_DISCONN_REQ: u8 = 0x06;
pub const SIG_DISCONN_RSP: u8 = 0x07;
pub const SIG_ECHO_REQ: u8 = 0x08;
pub const SIG_ECHO_RSP: u8 = 0x09;
pub const SIG_INFO_REQ: u8 = 0x0a;
pub const SIG_INFO_RSP: u8 = 0x0b;

pub const MAX_L2CAP_PDU_LEN: usize = 8192;
pub const MAX_CHANNELS_PER_LINK: usize = 16;
pub const DEFAULT_L2CAP_MTU: u16 = 672;
pub const MIN_L2CAP_MTU: u16 = 48;
pub const MAX_L2CAP_MTU: u16 = 4096;

pub fn is_allowed_psm(psm: u16) -> bool {
    matches!(psm, PSM_SDP | PSM_RFCOMM | PSM_AVCTP | PSM_AVDTP)
}

#[derive(Debug, Clone, Copy)]
pub struct ProfilePolicy {
    pub allow_a2dp: bool,
    pub allow_avrcp: bool,
    pub allow_hfp: bool,
}

impl Default for ProfilePolicy {
    fn default() -> Self {
        Self {
            allow_a2dp: true,
            allow_avrcp: true,
            allow_hfp: true,
        }
    }
}

impl ProfilePolicy {
    pub fn permits_psm(self, psm: u16) -> bool {
        match psm {
            PSM_SDP => true,
            PSM_AVDTP => self.allow_a2dp,
            PSM_AVCTP => self.allow_avrcp,
            PSM_RFCOMM => self.allow_hfp,
            _ => false,
        }
    }
}

/// Bounded L2CAP PDU reassembler for a single BR/EDR ACL handle.
#[derive(Debug, Default)]
pub struct L2capReassembler {
    cid: u16,
    expected_len: usize,
    buf: Vec<u8>,
}

impl L2capReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.buf.clear();
        self.expected_len = 0;
        self.cid = 0;
    }

    /// Push a single Controller->Host HCI ACL frame (`[handle_pb_bc: u16 LE, dlen: u16 LE, payload...]`).
    /// Returns `Some((cid, payload))` when a complete, bounds-checked L2CAP SDU is ready.
    pub fn push_acl_frame(&mut self, acl_frame: &[u8]) -> Option<(u16, Vec<u8>)> {
        if acl_frame.len() < 4 {
            self.reset();
            return None;
        }
        let handle_flags = u16::from_le_bytes([acl_frame[0], acl_frame[1]]);
        let pb = (handle_flags >> 12) & 0x03;
        let bc = (handle_flags >> 14) & 0x03;
        let dlen = u16::from_le_bytes([acl_frame[2], acl_frame[3]]) as usize;
        // Reject broadcast ACL frames (BC != 0) and truncated frames
        if bc != 0 || acl_frame.len() < 4 + dlen {
            self.reset();
            return None;
        }
        let data = &acl_frame[4..4 + dlen];

        match pb {
            // Controller->Host First Automatically Flushable Packet (PB == 0b10 only!)
            0x02 => {
                self.reset();
                if data.len() < 4 {
                    return None;
                }
                let l2cap_len = u16::from_le_bytes([data[0], data[1]]) as usize;
                let cid = u16::from_le_bytes([data[2], data[3]]);
                if l2cap_len == 0
                    || l2cap_len > MAX_L2CAP_PDU_LEN
                    || cid == CID_CONNECTIONLESS
                    || cid == CID_A2MP
                {
                    return None;
                }
                let frag = &data[4..];
                if frag.len() > l2cap_len {
                    return None;
                }
                if frag.len() == l2cap_len {
                    return Some((cid, frag.to_vec()));
                }
                self.cid = cid;
                self.expected_len = l2cap_len;
                self.buf.extend_from_slice(frag);
                None
            }
            // Continuing fragment (PB == 0b01)
            0x01 => {
                if self.expected_len == 0 {
                    return None;
                }
                if self.buf.len() + data.len() > self.expected_len {
                    self.reset();
                    return None;
                }
                self.buf.extend_from_slice(data);
                if self.buf.len() == self.expected_len {
                    let cid = self.cid;
                    let out = std::mem::take(&mut self.buf);
                    self.expected_len = 0;
                    self.cid = 0;
                    return Some((cid, out));
                }
                None
            }
            // PB == 0b00 (Host->Controller only) or 0b11 (reserved): reject & reset!
            _ => {
                self.reset();
                None
            }
        }
    }
}

pub fn build_l2cap_pdu(cid: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&(payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&cid.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub fn build_sig_packet(code: u8, ident: u8, data: &[u8]) -> Vec<u8> {
    let mut sig = Vec::with_capacity(4 + data.len());
    sig.push(code);
    sig.push(ident);
    sig.extend_from_slice(&(data.len() as u16).to_le_bytes());
    sig.extend_from_slice(data);
    build_l2cap_pdu(CID_SIGNALING, &sig)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelState {
    WaitConnectRsp,
    Config {
        local_configured: bool,
        remote_configured: bool,
        retries: u8,
    },
    Open,
    WaitDisconnectRsp,
}

#[derive(Debug, Clone)]
pub struct L2capChannel {
    pub local_cid: u16,
    pub remote_cid: u16,
    pub psm: u16,
    pub outbound: bool,
    pub state: ChannelState,
    pub local_mtu: u16,
    pub remote_mtu: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L2capEvent {
    ChannelOpened {
        local_cid: u16,
        remote_cid: u16,
        psm: u16,
        outbound: bool,
        remote_mtu: u16,
    },
    ChannelClosed {
        local_cid: u16,
        psm: u16,
    },
    Data {
        local_cid: u16,
        psm: u16,
        payload: Vec<u8>,
    },
}

pub struct L2capManager {
    pub encrypted_and_verified: bool,
    pub policy: ProfilePolicy,
    next_ident: u8,
    next_cid: u16,
    channels: HashMap<u16, L2capChannel>,
}

impl L2capManager {
    pub fn new(policy: ProfilePolicy) -> Self {
        Self {
            encrypted_and_verified: false,
            policy,
            next_ident: 1,
            next_cid: CID_DYNAMIC_START,
            channels: HashMap::new(),
        }
    }

    fn alloc_ident(&mut self) -> u8 {
        let id = self.next_ident;
        self.next_ident = self.next_ident.wrapping_add(1).max(1);
        id
    }

    fn alloc_cid(&mut self) -> Option<u16> {
        if self.channels.len() >= MAX_CHANNELS_PER_LINK {
            return None;
        }
        for _ in CID_DYNAMIC_START..=CID_DYNAMIC_END {
            let candidate = self.next_cid;
            self.next_cid = if self.next_cid >= CID_DYNAMIC_END {
                CID_DYNAMIC_START
            } else {
                self.next_cid + 1
            };
            if !self.channels.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn psm_channel_limit(psm: u16) -> usize {
        if matches!(psm, PSM_AVDTP | PSM_SDP) { 2 } else { 1 }
    }

    fn psm_count(&self, psm: u16) -> usize {
        self.channels.values().filter(|c| c.psm == psm).count()
    }

    fn remote_cid_in_use(&self, rcid: u16) -> bool {
        self.channels.values().any(|c| c.remote_cid == rcid)
    }

    pub fn channel(&self, local_cid: u16) -> Option<&L2capChannel> {
        self.channels.get(&local_cid)
    }

    pub fn find_open_by_psm(&self, psm: u16) -> Option<&L2capChannel> {
        self.channels
            .values()
            .find(|c| c.psm == psm && c.state == ChannelState::Open)
    }

    pub fn connect_channel(&mut self, psm: u16, local_mtu: u16) -> Option<(u16, Vec<u8>)> {
        if !is_allowed_psm(psm) || !self.policy.permits_psm(psm) {
            return None;
        }
        if psm != PSM_SDP && !self.encrypted_and_verified {
            return None;
        }
        if self.psm_count(psm) >= Self::psm_channel_limit(psm) {
            return None;
        }
        let local_cid = self.alloc_cid()?;
        let ident = self.alloc_ident();
        let mtu = local_mtu.clamp(MIN_L2CAP_MTU, MAX_L2CAP_MTU);
        self.channels.insert(
            local_cid,
            L2capChannel {
                local_cid,
                remote_cid: 0,
                psm,
                outbound: true,
                state: ChannelState::WaitConnectRsp,
                local_mtu: mtu,
                remote_mtu: DEFAULT_L2CAP_MTU,
            },
        );
        let mut data = [0u8; 4];
        data[0..2].copy_from_slice(&psm.to_le_bytes());
        data[2..4].copy_from_slice(&local_cid.to_le_bytes());
        Some((local_cid, build_sig_packet(SIG_CONN_REQ, ident, &data)))
    }

    pub fn disconnect_channel(&mut self, local_cid: u16) -> Option<Vec<u8>> {
        let remote_cid = self.channels.get(&local_cid)?.remote_cid;
        if remote_cid == 0 {
            // Channel is still in WaitConnectRsp with no remote CID yet: remove locally to avoid leaking a slot.
            self.channels.remove(&local_cid);
            return None;
        }
        let ch = self.channels.get_mut(&local_cid)?;
        ch.state = ChannelState::WaitDisconnectRsp;
        let ident = self.alloc_ident();
        let mut data = [0u8; 4];
        data[0..2].copy_from_slice(&remote_cid.to_le_bytes());
        data[2..4].copy_from_slice(&local_cid.to_le_bytes());
        Some(build_sig_packet(SIG_DISCONN_REQ, ident, &data))
    }

    /// Build a data L2CAP PDU targeting an open channel's `remote_cid`.
    /// Enforces encryption gate on outbound data too (prevents cleartext leaks on EncryptionChange(0)!).
    pub fn build_channel_data(&self, local_cid: u16, payload: &[u8]) -> Option<Vec<u8>> {
        let ch = self.channels.get(&local_cid)?;
        if ch.state != ChannelState::Open || payload.len() > ch.remote_mtu as usize {
            return None;
        }
        if ch.psm != PSM_SDP && !self.encrypted_and_verified {
            return None;
        }
        Some(build_l2cap_pdu(ch.remote_cid, payload))
    }

    pub fn handle_sdu(&mut self, cid: u16, payload: Vec<u8>) -> (Vec<Vec<u8>>, Vec<L2capEvent>) {
        if cid == CID_SIGNALING {
            return self.handle_signaling(&payload);
        }
        if cid == CID_CONNECTIONLESS || cid == CID_A2MP {
            return (Vec::new(), Vec::new());
        }
        if let Some(ch) = self.channels.get(&cid)
            && ch.state == ChannelState::Open
        {
            if ch.psm != PSM_SDP && !self.encrypted_and_verified {
                return (Vec::new(), Vec::new());
            }
            if payload.len() > ch.local_mtu as usize {
                return (Vec::new(), Vec::new());
            }
            return (
                Vec::new(),
                vec![L2capEvent::Data {
                    local_cid: cid,
                    psm: ch.psm,
                    payload,
                }],
            );
        }
        (Vec::new(), Vec::new())
    }

    fn handle_signaling(&mut self, mut buf: &[u8]) -> (Vec<Vec<u8>>, Vec<L2capEvent>) {
        let mut tx = Vec::new();
        let mut events = Vec::new();

        let mut cmd_count = 0usize;
        while buf.len() >= 4 && cmd_count < 8 {
            cmd_count += 1;
            let code = buf[0];
            let ident = buf[1];
            let len = u16::from_le_bytes([buf[2], buf[3]]) as usize;
            if buf.len() < 4 + len {
                break;
            }
            let data = &buf[4..4 + len];
            buf = &buf[4 + len..];

            // Ignore Command Reject / Echo Response / Info Response cleanly (never reflect CMD_REJECT!)
            if matches!(code, SIG_CMD_REJECT | SIG_ECHO_RSP | SIG_INFO_RSP) {
                continue;
            }
            if ident == 0 {
                // Spec §4.1: ident 0 is invalid on requests; ignore on responses
                if matches!(
                    code,
                    SIG_CONN_REQ | SIG_CONF_REQ | SIG_DISCONN_REQ | SIG_ECHO_REQ | SIG_INFO_REQ
                ) {
                    tx.push(build_sig_packet(SIG_CMD_REJECT, 0, &0u16.to_le_bytes()));
                }
                continue;
            }

            match code {
                SIG_CONN_REQ if data.len() >= 4 => {
                    let psm = u16::from_le_bytes([data[0], data[1]]);
                    let scid = u16::from_le_bytes([data[2], data[3]]);
                    let (dcid, result) = if !is_allowed_psm(psm) || !self.policy.permits_psm(psm) {
                        (0u16, 0x0002u16) // PSM not supported / disabled by policy
                    } else if psm != PSM_SDP && !self.encrypted_and_verified {
                        (0u16, 0x0003u16) // Security block
                    } else if scid < CID_DYNAMIC_START {
                        (0u16, 0x0006u16) // Invalid Source CID
                    } else if self.remote_cid_in_use(scid) {
                        (0u16, 0x0007u16) // Source CID already allocated
                    } else if self.psm_count(psm) >= Self::psm_channel_limit(psm) {
                        (0u16, 0x0004u16) // No resources available (per-PSM limit)
                    } else if let Some(lcid) = self.alloc_cid() {
                        let mtu = if psm == PSM_AVDTP { 1008 } else { DEFAULT_L2CAP_MTU };
                        self.channels.insert(
                            lcid,
                            L2capChannel {
                                local_cid: lcid,
                                remote_cid: scid,
                                psm,
                                outbound: false,
                                state: ChannelState::Config {
                                    local_configured: false,
                                    remote_configured: false,
                                    retries: 0,
                                },
                                local_mtu: mtu,
                                remote_mtu: DEFAULT_L2CAP_MTU,
                            },
                        );
                        (lcid, 0x0000u16)
                    } else {
                        (0u16, 0x0004u16)
                    };

                    let mut rsp = [0u8; 8];
                    rsp[0..2].copy_from_slice(&dcid.to_le_bytes());
                    rsp[2..4].copy_from_slice(&scid.to_le_bytes());
                    rsp[4..6].copy_from_slice(&result.to_le_bytes());
                    rsp[6..8].copy_from_slice(&0u16.to_le_bytes());
                    tx.push(build_sig_packet(SIG_CONN_RSP, ident, &rsp));

                    if result == 0x0000 {
                        let mtu = self.channels[&dcid].local_mtu;
                        let cfg_ident = self.alloc_ident();
                        tx.push(build_config_req(cfg_ident, scid, mtu));
                    }
                }
                SIG_CONN_RSP if data.len() >= 8 => {
                    let dcid = u16::from_le_bytes([data[0], data[1]]);
                    let scid = u16::from_le_bytes([data[2], data[3]]);
                    let result = u16::from_le_bytes([data[4], data[5]]);
                    let collision = dcid >= CID_DYNAMIC_START && self.remote_cid_in_use(dcid);
                    if let Some(ch) = self.channels.get_mut(&scid)
                        && ch.state == ChannelState::WaitConnectRsp
                    {
                        if result == 0x0000 {
                            if dcid < CID_DYNAMIC_START || collision {
                                let psm = ch.psm;
                                self.channels.remove(&scid);
                                events.push(L2capEvent::ChannelClosed {
                                    local_cid: scid,
                                    psm,
                                });
                                continue;
                            }
                            ch.remote_cid = dcid;
                            ch.state = ChannelState::Config {
                                local_configured: false,
                                remote_configured: false,
                                retries: 0,
                            };
                            let mtu = ch.local_mtu;
                            let cfg_ident = self.alloc_ident();
                            tx.push(build_config_req(cfg_ident, dcid, mtu));
                        } else if result == 0x0001 {
                            // Pending
                        } else {
                            let psm = ch.psm;
                            self.channels.remove(&scid);
                            events.push(L2capEvent::ChannelClosed {
                                local_cid: scid,
                                psm,
                            });
                        }
                    }
                }
                SIG_CONF_REQ if data.len() >= 4 => {
                    let dcid = u16::from_le_bytes([data[0], data[1]]);
                    let flags = u16::from_le_bytes([data[2], data[3]]);
                    let opts = &data[4..];

                    let Some(ch) = self.channels.get_mut(&dcid) else {
                        let mut rej = [0u8; 6];
                        rej[0..2].copy_from_slice(&0x0002u16.to_le_bytes()); // Invalid CID
                        rej[2..4].copy_from_slice(&dcid.to_le_bytes());
                        tx.push(build_sig_packet(SIG_CMD_REJECT, ident, &rej));
                        continue;
                    };
                    // Reject out-of-order CONF_REQ when channel is not in Config or Open!
                    if !matches!(ch.state, ChannelState::Config { .. } | ChannelState::Open) {
                        let mut rej = [0u8; 6];
                        rej[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
                        rej[2..4].copy_from_slice(&dcid.to_le_bytes());
                        rej[4..6].copy_from_slice(&ch.remote_cid.to_le_bytes());
                        tx.push(build_sig_packet(SIG_CMD_REJECT, ident, &rej));
                        continue;
                    }

                    match parse_config_options(opts) {
                        ConfigParseResult::Ok(peer_mtu) => {
                            if let Some(m) = peer_mtu {
                                ch.remote_mtu = m.clamp(MIN_L2CAP_MTU, MAX_L2CAP_MTU);
                            }
                            let remote_cid = ch.remote_cid;
                            let mut rsp = Vec::with_capacity(10);
                            rsp.extend_from_slice(&remote_cid.to_le_bytes());
                            rsp.extend_from_slice(&(flags & 0x0001).to_le_bytes());
                            rsp.extend_from_slice(&0x0000u16.to_le_bytes()); // Success
                            rsp.push(0x01);
                            rsp.push(0x02);
                            rsp.extend_from_slice(&ch.remote_mtu.to_le_bytes());
                            tx.push(build_sig_packet(SIG_CONF_RSP, ident, &rsp));

                            if (flags & 0x0001) == 0
                                && let ChannelState::Config {
                                    local_configured,
                                    ref mut remote_configured,
                                    ..
                                } = ch.state
                            {
                                *remote_configured = true;
                                if local_configured {
                                    ch.state = ChannelState::Open;
                                    events.push(L2capEvent::ChannelOpened {
                                        local_cid: dcid,
                                        remote_cid: ch.remote_cid,
                                        psm: ch.psm,
                                        outbound: ch.outbound,
                                        remote_mtu: ch.remote_mtu,
                                    });
                                }
                            }
                        }
                        ConfigParseResult::RejectNonBasicRfc => {
                            // Reject ERTM / Streaming mode cleanly and propose Basic Mode (mode=0)
                            let mut rsp = Vec::with_capacity(17);
                            rsp.extend_from_slice(&ch.remote_cid.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&0x0001u16.to_le_bytes()); // Unacceptable Parameters
                            rsp.extend_from_slice(&[0x04, 0x09, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]);
                            tx.push(build_sig_packet(SIG_CONF_RSP, ident, &rsp));
                        }
                        ConfigParseResult::UnknownMandatoryOption(bad_type) => {
                            let mut rsp = Vec::with_capacity(8);
                            rsp.extend_from_slice(&ch.remote_cid.to_le_bytes());
                            rsp.extend_from_slice(&0u16.to_le_bytes());
                            rsp.extend_from_slice(&0x0003u16.to_le_bytes()); // Unknown Options
                            rsp.push(bad_type);
                            rsp.push(0x00);
                            tx.push(build_sig_packet(SIG_CONF_RSP, ident, &rsp));
                        }
                    }
                }
                SIG_CONF_RSP if data.len() >= 6 => {
                    let scid = u16::from_le_bytes([data[0], data[1]]);
                    let flags = u16::from_le_bytes([data[2], data[3]]);
                    let result = u16::from_le_bytes([data[4], data[5]]);
                    let opts = &data[6..];
                    let mut disconnect_scid = None;
                    let mut retry_cfg: Option<(u16, u16)> = None;

                    if let Some(ch) = self.channels.get_mut(&scid)
                        && let ChannelState::Config {
                            ref mut local_configured,
                            remote_configured,
                            ref mut retries,
                        } = ch.state
                    {
                        if result == 0x0000 {
                            if (flags & 0x0001) == 0 {
                                *local_configured = true;
                                if remote_configured {
                                    ch.state = ChannelState::Open;
                                    events.push(L2capEvent::ChannelOpened {
                                        local_cid: scid,
                                        remote_cid: ch.remote_cid,
                                        psm: ch.psm,
                                        outbound: ch.outbound,
                                        remote_mtu: ch.remote_mtu,
                                    });
                                }
                            }
                        } else if result == 0x0001 && *retries < 2 {
                            // Unacceptable Parameters: clamp local MTU to peer suggestion or DEFAULT_L2CAP_MTU
                            *retries += 1;
                            let suggested = match parse_config_options(opts) {
                                ConfigParseResult::Ok(Some(m)) => m.clamp(MIN_L2CAP_MTU, ch.local_mtu),
                                _ => DEFAULT_L2CAP_MTU.min(ch.local_mtu),
                            };
                            ch.local_mtu = suggested;
                            retry_cfg = Some((ch.remote_cid, ch.local_mtu));
                        } else if result != 0x0004 {
                            // Permanent config failure (not Pending): disconnect channel cleanly
                            disconnect_scid = Some(scid);
                        }
                    }
                    if let Some((rcid, mtu)) = retry_cfg {
                        let cfg_ident = self.alloc_ident();
                        tx.push(build_config_req(cfg_ident, rcid, mtu));
                    }
                    if let Some(cid) = disconnect_scid
                        && let Some(disc_pdu) = self.disconnect_channel(cid)
                    {
                        tx.push(disc_pdu);
                    }
                }
                SIG_DISCONN_REQ if data.len() >= 4 => {
                    let dcid = u16::from_le_bytes([data[0], data[1]]);
                    let scid = u16::from_le_bytes([data[2], data[3]]);
                    let matches_ch = self
                        .channels
                        .get(&dcid)
                        .is_some_and(|ch| ch.remote_cid == scid);
                    if matches_ch {
                        let mut rsp = [0u8; 4];
                        rsp[0..2].copy_from_slice(&dcid.to_le_bytes());
                        rsp[2..4].copy_from_slice(&scid.to_le_bytes());
                        tx.push(build_sig_packet(SIG_DISCONN_RSP, ident, &rsp));
                        if let Some(ch) = self.channels.remove(&dcid) {
                            events.push(L2capEvent::ChannelClosed {
                                local_cid: dcid,
                                psm: ch.psm,
                            });
                        }
                    } else {
                        let mut rej = [0u8; 6];
                        rej[0..2].copy_from_slice(&0x0002u16.to_le_bytes()); // Invalid CID
                        rej[2..4].copy_from_slice(&dcid.to_le_bytes());
                        rej[4..6].copy_from_slice(&scid.to_le_bytes());
                        tx.push(build_sig_packet(SIG_CMD_REJECT, ident, &rej));
                    }
                }
                SIG_DISCONN_RSP if data.len() >= 4 => {
                    let dcid = u16::from_le_bytes([data[0], data[1]]);
                    let scid = u16::from_le_bytes([data[2], data[3]]);
                    let valid = self.channels.get(&scid).is_some_and(|ch| {
                        ch.state == ChannelState::WaitDisconnectRsp && ch.remote_cid == dcid
                    });
                    if valid && let Some(ch) = self.channels.remove(&scid) {
                        events.push(L2capEvent::ChannelClosed {
                            local_cid: scid,
                            psm: ch.psm,
                        });
                    }
                }
                SIG_ECHO_REQ => {
                    let echo = &data[..data.len().min(64)];
                    tx.push(build_sig_packet(SIG_ECHO_RSP, ident, echo));
                }
                SIG_INFO_REQ if data.len() >= 2 => {
                    let info_type = u16::from_le_bytes([data[0], data[1]]);
                    match info_type {
                        0x0002 => {
                            let mut rsp = [0u8; 8];
                            rsp[0..2].copy_from_slice(&0x0002u16.to_le_bytes());
                            rsp[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
                            rsp[4..8].copy_from_slice(&0x0000_0000u32.to_le_bytes());
                            tx.push(build_sig_packet(SIG_INFO_RSP, ident, &rsp));
                        }
                        0x0003 => {
                            let mut rsp = [0u8; 12];
                            rsp[0..2].copy_from_slice(&0x0003u16.to_le_bytes());
                            rsp[2..4].copy_from_slice(&0x0000u16.to_le_bytes());
                            rsp[4] = 0x02;
                            tx.push(build_sig_packet(SIG_INFO_RSP, ident, &rsp));
                        }
                        _ => {
                            let mut rsp = [0u8; 4];
                            rsp[0..2].copy_from_slice(&info_type.to_le_bytes());
                            rsp[2..4].copy_from_slice(&0x0001u16.to_le_bytes());
                            tx.push(build_sig_packet(SIG_INFO_RSP, ident, &rsp));
                        }
                    }
                }
                _ => {
                    // Only reject unrecognized *request* codes, never responses
                    if code % 2 == 0 {
                        tx.push(build_sig_packet(SIG_CMD_REJECT, ident, &0u16.to_le_bytes()));
                    }
                }
            }
        }

        (tx, events)
    }
}

fn build_config_req(ident: u8, dcid: u16, mtu: u16) -> Vec<u8> {
    let mut data = [0u8; 8];
    data[0..2].copy_from_slice(&dcid.to_le_bytes());
    data[2..4].copy_from_slice(&0u16.to_le_bytes());
    data[4] = 0x01;
    data[5] = 0x02;
    data[6..8].copy_from_slice(&mtu.to_le_bytes());
    build_sig_packet(SIG_CONF_REQ, ident, &data)
}

enum ConfigParseResult {
    Ok(Option<u16>),
    RejectNonBasicRfc,
    UnknownMandatoryOption(u8),
}

fn parse_config_options(mut opts: &[u8]) -> ConfigParseResult {
    let mut mtu = None;
    while opts.len() >= 2 {
        let raw_type = opts[0];
        let is_hint = (raw_type & 0x80) != 0;
        let opt_type = raw_type & 0x7f;
        let opt_len = opts[1] as usize;
        if opts.len() < 2 + opt_len {
            return ConfigParseResult::UnknownMandatoryOption(raw_type);
        }
        let body = &opts[2..2 + opt_len];
        opts = &opts[2 + opt_len..];
        match opt_type {
            0x01 if opt_len == 2 => {
                mtu = Some(u16::from_le_bytes([body[0], body[1]]));
            }
            0x02 => {
                // Flush Timeout: accept
            }
            0x04 => {
                // Retransmission & Flow Control: must be 9 bytes and Basic Mode (mode=0)!
                if opt_len != 9 || body[0] != 0x00 {
                    return ConfigParseResult::RejectNonBasicRfc;
                }
            }
            _ if !is_hint => {
                return ConfigParseResult::UnknownMandatoryOption(raw_type);
            }
            _ => {}
        }
    }
    ConfigParseResult::Ok(mtu)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn l2cap_enforces_encryption_policy_blocks_cmd_reject_loop_and_duplicate_rcid() {
        let mut mgr = L2capManager::new(ProfilePolicy {
            allow_a2dp: true,
            allow_avrcp: true,
            allow_hfp: false,
        });

        // 1. Unencrypted AVDTP rejected with Security Block (0x0003)
        let avdtp_req = [SIG_CONN_REQ, 1, 4, 0, 0x19, 0x00, 0x45, 0x00];
        let (tx, ev) = mgr.handle_sdu(CID_SIGNALING, avdtp_req.to_vec());
        assert!(ev.is_empty());
        assert_eq!(u16::from_le_bytes([tx[0][12], tx[0][13]]), 0x0003);

        // 2. CMD_REJECT MUST NOT trigger a reflection CMD_REJECT loop!
        let cmd_rej = [SIG_CMD_REJECT, 1, 2, 0, 0, 0];
        let (tx_rej, _) = mgr.handle_sdu(CID_SIGNALING, cmd_rej.to_vec());
        assert!(tx_rej.is_empty());

        // 3. Policy enforcement: RFCOMM blocked when allow_hfp == false even when encrypted!
        mgr.encrypted_and_verified = true;
        let rfcomm_req = [SIG_CONN_REQ, 2, 4, 0, 0x03, 0x00, 0x46, 0x00];
        let (tx_rf, _) = mgr.handle_sdu(CID_SIGNALING, rfcomm_req.to_vec());
        assert_eq!(u16::from_le_bytes([tx_rf[0][12], tx_rf[0][13]]), 0x0002);

        // 4. Open AVDTP + reject duplicate remote_cid (0x0007)
        let (tx2, _) = mgr.handle_sdu(CID_SIGNALING, avdtp_req.to_vec());
        let lcid = u16::from_le_bytes([tx2[0][8], tx2[0][9]]);
        assert_eq!(u16::from_le_bytes([tx2[0][12], tx2[0][13]]), 0x0000);
        let (tx_dup, _) = mgr.handle_sdu(CID_SIGNALING, avdtp_req.to_vec());
        assert_eq!(u16::from_le_bytes([tx_dup[0][12], tx_dup[0][13]]), 0x0007);

        // 5. ERTM config option (0x04 mode=3) MUST be rejected with Unacceptable Parameters (0x0001)
        let ertm_conf = [
            SIG_CONF_REQ, 3, 15, 0, lcid as u8, (lcid >> 8) as u8, 0, 0,
            0x04, 0x09, 0x03, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        let (tx_ertm, _) = mgr.handle_sdu(CID_SIGNALING, ertm_conf.to_vec());
        assert_eq!(u16::from_le_bytes([tx_ertm[0][12], tx_ertm[0][13]]), 0x0001);

        // 6. Normal Basic Mode handshake opens channel; unsolicited DISCONN_RSP ignored; EncryptionChange(0) blocks build_channel_data!
        let peer_conf_req = [SIG_CONF_REQ, 4, 8, 0, lcid as u8, (lcid >> 8) as u8, 0, 0, 1, 2, 0x00, 0x04];
        let _ = mgr.handle_sdu(CID_SIGNALING, peer_conf_req.to_vec());
        let peer_conf_rsp = [SIG_CONF_RSP, 1, 6, 0, lcid as u8, (lcid >> 8) as u8, 0, 0, 0, 0];
        let (_, ev2) = mgr.handle_sdu(CID_SIGNALING, peer_conf_rsp.to_vec());
        assert!(matches!(ev2.as_slice(), [L2capEvent::ChannelOpened { psm: PSM_AVDTP, .. }]));

        // Unsolicited DISCONN_RSP while Open MUST be ignored!
        let fake_disc_rsp = [SIG_DISCONN_RSP, 5, 4, 0, 0x45, 0x00, lcid as u8, (lcid >> 8) as u8];
        let (_, ev_fake) = mgr.handle_sdu(CID_SIGNALING, fake_disc_rsp.to_vec());
        assert!(ev_fake.is_empty());
        assert!(mgr.build_channel_data(lcid, &[1, 2, 3]).is_some());

        // Dropping encryption immediately blocks outbound data!
        mgr.encrypted_and_verified = false;
        assert!(mgr.build_channel_data(lcid, &[1, 2, 3]).is_none());

        // 7. Disconnecting a channel still in WaitConnectRsp (remote_cid == 0) must release its slot immediately!
        mgr.encrypted_and_verified = true;
        let (pending_cid, _) = mgr.connect_channel(PSM_AVDTP, 1008).unwrap();
        assert!(mgr.connect_channel(PSM_AVDTP, 1008).is_none()); // 2 AVDTP slots full
        assert!(mgr.disconnect_channel(pending_cid).is_none()); // remote_cid == 0 -> freed locally
        assert!(mgr.connect_channel(PSM_AVDTP, 1008).is_some()); // slot cleanly reclaimed!

        // 8. PSM_SDP allows 2 concurrent channels (outbound client query + inbound peer query)
        let (_sdp1, _) = mgr.connect_channel(PSM_SDP, 672).unwrap();
        let sdp_in = [SIG_CONN_REQ, 6, 4, 0, 0x01, 0x00, 0x55, 0x00];
        let (tx_sdp, _) = mgr.handle_sdu(CID_SIGNALING, sdp_in.to_vec());
        assert_eq!(u16::from_le_bytes([tx_sdp[0][12], tx_sdp[0][13]]), 0x0000);

        // Reassembler must reject BC!=0, PB==0b00, l2cap_len==0, and A2MP!
        let mut reasm = L2capReassembler::new();
        assert!(reasm.push_acl_frame(&[0x42, 0x20, 6, 0, 2, 0, 0x03, 0x00, 1, 2]).is_none()); // A2MP
        assert!(reasm.push_acl_frame(&[0x42, 0x00, 6, 0, 2, 0, 0x40, 0x00, 1, 2]).is_none()); // PB=00
        assert!(reasm.push_acl_frame(&[0x42, 0x60, 6, 0, 2, 0, 0x40, 0x00, 1, 2]).is_none()); // BC=01
        assert!(reasm.push_acl_frame(&[0x42, 0x20, 4, 0, 0, 0, 0x40, 0x00]).is_none()); // len=0
    }
}
