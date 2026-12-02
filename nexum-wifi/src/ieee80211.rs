//! Pure-Rust 802.11 management, Block Ack (ADDBA/DELBA), HT/VHT/WMM, QoS Data encoder/decoder,
//! and Intel AX201 `REPLY_RX_MPDU_CMD` (`iwl_rx_mpdu_desc` v1 / API ver 4) parser.

use std::fmt;

pub const IWL_RX_DESC_SIZE_V1: usize = 48;

// `iwl_rx_mpdu_desc` v1 status & flags bits
const IWL_RX_MPDU_MFLG2_PAD: u8 = 0x20;
const IWL_RX_MPDU_MFLG2_AMSDU: u8 = 0x40;
const IWL_RX_MPDU_STATUS_SEC_MASK: u32 = 0x7 << 8;
const IWL_RX_MPDU_STATUS_SEC_NONE: u32 = 0x0 << 8;
const IWL_RX_MPDU_STATUS_SEC_CCM: u32 = 0x2 << 8;
const IWL_RX_MPDU_STATUS_SEC_GCM: u32 = 0x5 << 8;
const IWL_RX_MPDU_STATUS_MIC_OK: u32 = 1 << 6;

const IEEE80211_FTYPE_MASK: u16 = 0x000c;
const IEEE80211_STYPE_MASK: u16 = 0x00f0;
const IEEE80211_FTYPE_MGMT: u16 = 0x0000;
const IEEE80211_FTYPE_DATA: u16 = 0x0008;

const IEEE80211_STYPE_ASSOC_REQ: u16 = 0x0000;
const IEEE80211_STYPE_ASSOC_RESP: u16 = 0x0010;
const IEEE80211_STYPE_PROBE_RESP: u16 = 0x0050;
const IEEE80211_STYPE_BEACON: u16 = 0x0080;
const IEEE80211_STYPE_DISASSOC: u16 = 0x00a0;
const IEEE80211_STYPE_AUTH: u16 = 0x00b0;
const IEEE80211_STYPE_DEAUTH: u16 = 0x00c0;
const IEEE80211_STYPE_ACTION: u16 = 0x00d0;
const IEEE80211_STYPE_DATA: u16 = 0x0000;
const IEEE80211_STYPE_QOS_DATA: u16 = 0x0080;
const IEEE80211_STYPE_QOS_NULLFUNC: u16 = 0x00c0;

const IEEE80211_FCTL_TODS: u16 = 0x0100;
const IEEE80211_FCTL_FROMDS: u16 = 0x0200;
const IEEE80211_FCTL_MOREFRAGS: u16 = 0x0400;
const IEEE80211_FCTL_PROTECTED: u16 = 0x4000;
const IEEE80211_FCTL_ORDER: u16 = 0x8000;
const ETHERTYPE_EAPOL: u16 = 0x888e;

const IEEE80211_ACTION_CAT_BACK: u8 = 3;
const IEEE80211_BACK_ADDBA_REQ: u8 = 0;
const IEEE80211_BACK_ADDBA_RESP: u8 = 1;
const IEEE80211_BACK_DELBA: u8 = 2;

const IEEE80211_ACTION_CAT_SA_QUERY: u8 = 8;
const IEEE80211_SA_QUERY_REQ: u8 = 0;
const IEEE80211_SA_QUERY_RESP: u8 = 1;

/// Standard IEEE 802.2 LLC / RFC 1042 SNAP header for Ethernet-over-802.11.
const LLC_SNAP_HDR: [u8; 6] = [0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00];

/// WMM/WME Info Element (Vendor Specific `00:50:f2:02`, subtype 0, ver 1, QoS info 0).
const WMM_INFO_IE: [u8; 9] = [221, 7, 0x00, 0x50, 0xf2, 0x02, 0x00, 0x01, 0x00];

/// 802.11n HT Capabilities IE (ID=45, len=26) advertising AX201 2x2 MIMO, 20/40 MHz, SGI 20/40,
/// 64 KiB A-MPDU, 4 us MPDU spacing, MCS 0..15.
const HT_CAP_IE: [u8; 28] = [
    45, 26, // Element ID 45 (HT Capabilities), length 26
    0x6e, 0x01, // HT Cap Info: LDPC(0)? no -> SupChanWidth40(1)|SMPS_OFF(2:3=3)|SGI20(5)|SGI40(6)|RX_STBC_1(8) = 0x016e
    0x17, // A-MPDU Params: MaxLen=64K (3), MinSpacing=4us (5 << 2 = 0x14) -> 0x17
    0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // Supported MCS Set: 2x2 MIMO MCS 0..15
    0x00, 0x00, // Highest Supported Data Rate
    0x00, 0x00, 0x00, 0x00, // TX MCS Set + reserved
    0x00, 0x00, // HT Extended Cap
    0x00, 0x00, 0x00, 0x00, // Transmit Beamforming Cap
    0x00, // ASEL Cap
];

/// 802.11ac VHT Capabilities IE (ID=191, len=12) advertising AX201 80 MHz, SGI 80, RX LDPC,
/// MaxMPDU=3895 (fits inside 4 KiB Gen2 RX RB), 2x2 MIMO MCS 0..9 (`0xfffa`), Max A-MPDU exp 7.
const VHT_CAP_IE: [u8; 14] = [
    191, 12, // Element ID 191 (VHT Capabilities), length 12
    // VHT Cap Info (u32 LE): MaxMPDU=3895(0) | RX_LDPC(1<<4) | SGI80(1<<5) | RX_STBC_1(1<<8) | MaxAMPDUExp=7(7<<23) = 0x0380_0130
    0x30, 0x01, 0x80, 0x03,
    // Supported VHT MCS & NSS Set (8 bytes):
    // RX MCS Map = 0xfffa (2 streams MCS 0..9), RX Highest Long GI = 0
    0xfa, 0xff, 0x00, 0x00,
    // TX MCS Map = 0xfffa (2 streams MCS 0..9), TX Highest Long GI = 0
    0xfa, 0xff, 0x00, 0x00,
];

/// 802.11ax HE Capabilities IE (Ext ID 255/35, len=22, 24 bytes total) for <= 80 MHz:
/// AX201 2x2 MIMO MCS 0..11 (1024-QAM), LDPC, STBC RX, 4xHE-LTF 0.8us GI, 16us nominal PPE.
const HE_CAP_IE_80: [u8; 24] = [
    255, 22, 35, // Element ID 255 (Ext), len=22, Ext ID 35 (HE Capabilities)
    // HE MAC Cap Info (6 bytes): HTC_HE | TF_MAC_PAD_16US | 32BIT_BA_BITMAP | OMI_CONTROL
    0x01, 0x08, 0x04, 0x02, 0x00, 0x00,
    // HE PHY Cap Info (11 bytes):
    // [0]=0x06 (40MHz 2G | 40/80MHz 5G), [1]=0x20 (LDPC), [2]=0x22 (NDP 4xLTF + STBC RX <=80),
    // [7]=0x04 (SU/MU 4xLTF 0.8us GI), [9]=0x80 (Nominal Packet Padding = 16us)
    0x06, 0x20, 0x22, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x80, 0x00,
    // Supported HE-MCS and NSS Set (4 bytes for <= 80 MHz):
    // RX MCS Map = 0xfffa (2 streams MCS 0..11), TX MCS Map = 0xfffa (2 streams MCS 0..11)
    0xfa, 0xff, 0xfa, 0xff,
];

/// 802.11ax HE Capabilities IE (Ext ID 255/35, len=26, 28 bytes total) for 160 MHz:
/// AX201 2x2 MIMO 160 MHz MCS 0..11 (1024-QAM, up to 2.4 Gbps PHY).
const HE_CAP_IE_160: [u8; 28] = [
    255, 26, 35, // Element ID 255 (Ext), len=26, Ext ID 35 (HE Capabilities)
    0x01, 0x08, 0x04, 0x02, 0x00, 0x00,
    // [0]=0x0e (40MHz 2G | 40/80MHz 5G | 160MHz 5G)
    0x0e, 0x20, 0x22, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x80, 0x00,
    // <= 80 MHz RX/TX MCS 0..11 (2x2) + 160 MHz RX/TX MCS 0..11 (2x2)
    0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff, 0xfa, 0xff,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WifiSecurity {
    Open,
    Wep,
    Wpa,
    Wpa2Psk,
    Wpa2Enterprise,
    Wpa3Sae,
    Wpa2Wpa3Transition,
}

impl fmt::Display for WifiSecurity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => write!(f, "Open"),
            Self::Wep => write!(f, "WEP"),
            Self::Wpa => write!(f, "WPA"),
            Self::Wpa2Psk => write!(f, "WPA2-PSK"),
            Self::Wpa2Enterprise => write!(f, "WPA2-EAP"),
            Self::Wpa3Sae => write!(f, "WPA3-SAE"),
            Self::Wpa2Wpa3Transition => write!(f, "WPA2/WPA3"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScannedAp {
    pub bssid: [u8; 6],
    pub ssid: String,
    pub channel: u8,
    pub rssi_dbm: i8,
    pub security: WifiSecurity,
    /// Raw RSN Information Element bytes (`[0x30, len, body...]`) advertised by the AP's Beacon/Probe Response,
    /// verified against EAPOL-Key M3 Key Data to prevent WPA3/PMF downgrade attacks.
    pub rsn_ie_raw: Vec<u8>,
    /// AP RSN Capabilities indicate 802.11w PMF Capable (`MFPC`, bit 7).
    pub rsn_mfpc: bool,
    /// AP RSN Capabilities indicate 802.11w PMF Required (`MFPR`, bit 6).
    pub rsn_mfpr: bool,
    /// AP RSN IE advertises AKM 6 (`00:0f:ac:06`, WPA2-PSK-SHA256).
    pub rsn_psk_sha256: bool,
    pub wifi6_he: bool,
    pub he_bss_color: u8,
    pub he_bss_color_disabled: bool,
    pub he_32bit_ba: bool,
    pub he_ack_enabled: bool,
    pub he_default_pe_dur: u8,
    pub he_txop_rts_th: u16,
    pub ht_cap: bool,
    pub ht_secondary_offset: u8,
    pub vht_cap: bool,
    pub vht_chan_width: u8,
    pub vht_center_ch: u8,
    pub vht_center_ch1: u8,
    pub wmm_supported: bool,
    pub beacon_interval: u16,
    pub capability: u16,
    pub beacons_seen: u32,
}

impl ScannedAp {
    pub fn bssid_string(&self) -> String {
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.bssid[0],
            self.bssid[1],
            self.bssid[2],
            self.bssid[3],
            self.bssid[4],
            self.bssid[5],
        )
    }

    pub fn is_5ghz(&self) -> bool {
        self.channel > 14
    }

    /// Compute Intel `IwlFwChannelInfo` `(width, ctrl_pos)` matching Linux `iwl_mvm_get_ctrl_pos`.
    /// Returns `(0=20MHz | 1=40MHz | 2=80MHz | 3=160MHz, ctrl_pos)`.
    pub fn phy_width_and_ctrl_pos(&self) -> (u8, u8) {
        if self.is_5ghz() && (self.vht_cap || self.wifi6_he) {
            // 160 MHz (802.11ac/ax: vht_chan_width==1 with |CCFS1 - CCFS0| == 8, or legacy width==2)
            let center_160 = if self.vht_chan_width == 1
                && self.vht_center_ch != 0
                && self.vht_center_ch1 != 0
                && (self.vht_center_ch1 as i32 - self.vht_center_ch as i32).abs() == 8
            {
                Some(self.vht_center_ch1)
            } else if self.vht_chan_width == 2 && self.vht_center_ch != 0 {
                Some(self.vht_center_ch)
            } else {
                None
            };
            if let Some(c160) = center_160 {
                let offs_mhz = (self.channel as i32 - c160 as i32) * 5;
                let a = offs_mhz.abs();
                if a == 10 || a == 30 || a == 50 || a == 70 {
                    return (3, compute_ctrl_pos(offs_mhz));
                }
            }
            // 80 MHz
            if self.vht_chan_width == 1 && self.vht_center_ch != 0 {
                let offs_mhz = (self.channel as i32 - self.vht_center_ch as i32) * 5;
                if offs_mhz.abs() == 10 || offs_mhz.abs() == 30 {
                    return (2, compute_ctrl_pos(offs_mhz));
                }
            }
        }
        if self.ht_cap && (self.ht_secondary_offset == 1 || self.ht_secondary_offset == 3) {
            let offs_mhz = if self.ht_secondary_offset == 1 { -10 } else { 10 };
            return (1, compute_ctrl_pos(offs_mhz));
        }
        (0, 0)
    }

    pub fn bandwidth_mhz(&self) -> u16 {
        match self.phy_width_and_ctrl_pos().0 {
            3 => 160,
            2 => 80,
            1 => 40,
            _ => 20,
        }
    }
}

/// Exact Intel `iwl_mvm_get_ctrl_pos` formula for `primary_freq - center_freq1` in MHz.
pub fn compute_ctrl_pos(offs_mhz: i32) -> u8 {
    if offs_mhz == 0 {
        return 0;
    }
    let abs_offs = offs_mhz.unsigned_abs();
    let mut ret = ((abs_offs.saturating_sub(10)) / 20) as u8;
    ret = (ret & 0x03) | ((ret & 0x04) << 1);
    if offs_mhz > 0 {
        ret |= 0x04; // IWL_PHY_CTRL_POS_ABOVE
    }
    ret
}

/// Decoded incoming 802.11 frame from AX201 `REPLY_RX_MPDU_CMD`.
#[derive(Debug, Clone)]
pub enum RxFrame {
    AuthResp {
        bssid: [u8; 6],
        algo: u16,
        seq: u16,
        status: u16,
        /// Optional variable-length Authentication body after the 6-byte fixed fields (e.g. WPA3-SAE Commit/Confirm).
        body: Vec<u8>,
    },
    AssocResp {
        bssid: [u8; 6],
        capability: u16,
        status: u16,
        aid: u16,
    },
    AddbaReq {
        bssid: [u8; 6],
        dialog_token: u8,
        tid: u8,
        buf_size: u16,
        ssn: u16,
        protected: bool,
    },
    AddbaResp {
        bssid: [u8; 6],
        dialog_token: u8,
        status: u16,
        tid: u8,
        buf_size: u16,
        protected: bool,
    },
    Delba {
        bssid: [u8; 6],
        tid: u8,
        initiator: bool,
        protected: bool,
    },
    /// 802.11w SA Query Request (Category 8, Action 0) — STA MUST reply with protected SA Query Response.
    SaQueryReq {
        bssid: [u8; 6],
        transaction_id: [u8; 2],
        protected: bool,
    },
    /// 802.11w SA Query Response (Category 8, Action 1) — confirms AP still holds our security association.
    SaQueryResp {
        bssid: [u8; 6],
        transaction_id: [u8; 2],
        protected: bool,
    },
    Deauth {
        bssid: [u8; 6],
        reason: u16,
        protected: bool,
        unicast: bool,
    },
    Disassoc {
        bssid: [u8; 6],
        reason: u16,
        protected: bool,
        unicast: bool,
    },
    /// Beacon received from our currently associated AP (used for live RSSI & beacon-loss watchdog).
    Beacon {
        bssid: [u8; 6],
        rssi_dbm: i8,
    },
    /// Decoded 802.3 Ethernet payload (with LLC/SNAP already stripped).
    Data {
        bssid: [u8; 6],
        dst: [u8; 6],
        src: [u8; 6],
        ethertype: u16,
        protected: bool,
        /// True ONLY when `protected && !outer_is_mcast && key_id == 0` (PTK-encrypted unicast
        /// from the AP, never Hole196 GTK-encrypted multicast/broadcast from a peer on the BSS).
        ptk_unicast: bool,
        payload: Vec<u8>,
        /// Firmware RSSI of the carrying MPDU. For `ptk_unicast` frames this comes from a unicast
        /// PTK frame verified by hardware CCMP/GCMP MIC (cannot be spoofed by outsiders or peers).
        rssi_dbm: i8,
    },
}

/// Sliding-window 48-bit CCMP Packet Number (`PN`) replay tracker (IEEE 802.11 §12.5.3.4).
#[derive(Debug, Clone, Default)]
struct ReplayWindow {
    initialized: bool,
    max_pn: u64,
    bitmap: u64,
}

impl ReplayWindow {
    /// Validate and record `pn` (`0..2^48`).
    /// When `strict_monotonic == true` (802.11w PMF Management frames), rejects any `pn <= max_pn`.
    /// Otherwise allows up to 63 packets of out-of-order A-MPDU delivery while blocking all duplicates/replays.
    fn check_and_update(&mut self, pn: u64, strict_monotonic: bool) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_pn = pn;
            self.bitmap = 1;
            return true;
        }
        if pn > self.max_pn {
            let shift = pn - self.max_pn;
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.max_pn = pn;
            return true;
        }
        if strict_monotonic {
            return false;
        }
        let diff = self.max_pn - pn;
        if diff >= 64 {
            return false;
        }
        let bit = 1u64 << diff;
        if (self.bitmap & bit) != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }

    fn reset(&mut self) {
        self.initialized = false;
        self.max_pn = 0;
        self.bitmap = 0;
    }

    /// Seed the window from an authenticated EAPOL-Key `Key RSC` so any frame with `pn <= rsc`
    /// (captured prior to our association) is strictly rejected as a replay.
    fn seed(&mut self, rsc: u64) {
        if rsc == 0 {
            self.reset();
        } else {
            self.initialized = true;
            self.max_pn = rsc;
            self.bitmap = u64::MAX;
        }
    }
}

/// Per-association software 48-bit AES-CCMP Packet Number (`PN`) replay filter across:
/// - Unicast QoS Data TIDs `0..15` (64-packet sliding window for A-MPDU reordering)
/// - Unicast non-QoS Data (64-packet sliding window)
/// - Unicast 802.11w PMF Management frames (**strictly monotonic**)
/// - Multicast/Broadcast GTK keys `0..3` (64-packet sliding window, reset on GTK rotation)
#[derive(Debug, Clone, Default)]
pub struct CcmpReplayFilter {
    ucast_tid: [ReplayWindow; 16],
    ucast_non_qos: ReplayWindow,
    ucast_mgmt: ReplayWindow,
    mcast_gtk: [ReplayWindow; 4],
}

impl CcmpReplayFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn check_ucast_qos(&mut self, tid: u8, pn: u64) -> bool {
        self.ucast_tid[(tid & 0x0f) as usize].check_and_update(pn, false)
    }

    pub fn check_ucast_non_qos(&mut self, pn: u64) -> bool {
        // IEEE 802.11 §12.5.3.4: non-QoS unicast frames have no A-MPDU reordering -> strictly monotonic PN
        self.ucast_non_qos.check_and_update(pn, true)
    }

    pub fn check_ucast_mgmt(&mut self, pn: u64) -> bool {
        self.ucast_mgmt.check_and_update(pn, true)
    }

    pub fn check_gtk(&mut self, key_id: u8, pn: u64) -> bool {
        // IEEE 802.11 §12.5.3.4: multicast/broadcast GTK frames are never A-MPDU reordered -> strictly monotonic PN
        self.mcast_gtk[(key_id & 0x03) as usize].check_and_update(pn, true)
    }

    /// Seed or reset the replay window for `key_id` from an authenticated EAPOL-Key `Key RSC`.
    pub fn seed_gtk(&mut self, key_id: u8, rsc: u64) {
        self.mcast_gtk[(key_id & 0x03) as usize].seed(rsc);
    }
}

/// Parse `(key_id, pn48)` from the 8-byte IEEE 802.11 CCMP/GCMP header left by AX201 after hardware decryption.
/// Returns `None` if the mandatory Extended IV (`ExtIV`, bit 5 = `0x20`) is unset (rejecting 4-byte WEP IVs).
#[inline]
fn parse_ccmp_iv(iv: &[u8]) -> Option<(u8, u64)> {
    if (iv[3] & 0x20) == 0 {
        return None;
    }
    let key_id = (iv[3] >> 6) & 0x03;
    let pn = u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0]);
    Some((key_id, pn))
}

/// Sanitize untrusted AP SSID bytes before printing to terminals or journals
/// (strips control chars and Unicode BiDi/format override characters to prevent log/UI spoofing).
pub fn sanitize_ssid_display(ssid: &str) -> String {
    ssid.chars()
        .map(|c| {
            let is_format_or_bidi = matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{180E}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            );
            if c.is_control() || is_format_or_bidi {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Extract signed RSSI in dBm from an AX201 `iwl_rx_mpdu_desc` v1 header (`energy_a` / `energy_b`).
fn extract_mpdu_rssi(payload: &[u8]) -> i8 {
    let energy_a = payload[32];
    let energy_b = payload[33];
    let valid_energy = |e: u8| if e == 0 || e >= 0x7f { None } else { Some(e) };
    let best_energy = match (valid_energy(energy_a), valid_energy(energy_b)) {
        (Some(a), Some(b)) => a.min(b),
        (Some(a), None) => a,
        (None, Some(b)) => b,
        (None, None) => 100,
    };
    -(best_energy.min(127) as i8)
}

/// Decode an AX201 `REPLY_RX_MPDU_CMD` (`group=0, cmd=0xc1`, v1/API v4) payload into a
/// `ScannedAp` if it carries an 802.11 Beacon or Probe Response.
pub fn parse_rx_mpdu_scan_frame(payload: &[u8]) -> Option<ScannedAp> {
    if payload.len() < IWL_RX_DESC_SIZE_V1 {
        return None;
    }

    let mpdu_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let rx_channel = payload[34];
    let rssi_dbm = extract_mpdu_rssi(payload);

    let frame_start = IWL_RX_DESC_SIZE_V1;
    if frame_start >= payload.len() {
        return None;
    }
    let avail = payload.len() - frame_start;
    let frame_len = mpdu_len.min(avail);
    let frame = &payload[frame_start..frame_start + frame_len];

    parse_80211_beacon_or_probe_resp(frame, rx_channel, rssi_dbm)
}

/// Decode an AX201 `REPLY_RX_MPDU_CMD` (`group=0, cmd=0xc1`, v1/API v4) payload into one or more
/// `RxFrame`s (supporting multi-subframe A-MSDUs when present) without replay tracking.
pub fn parse_rx_mpdu_frames(
    payload: &[u8],
    expected_bssid: &[u8; 6],
    our_mac: &[u8; 6],
) -> Vec<RxFrame> {
    parse_rx_mpdu_frames_checked(payload, expected_bssid, our_mac, None)
}

/// Decode an AX201 `REPLY_RX_MPDU_CMD` payload into one or more `RxFrame`s, optionally enforcing
/// software 48-bit AES-CCMP Packet Number (`PN`) replay detection once per encrypted MPDU.
pub fn parse_rx_mpdu_frames_checked(
    payload: &[u8],
    expected_bssid: &[u8; 6],
    our_mac: &[u8; 6],
    mut replay: Option<&mut CcmpReplayFilter>,
) -> Vec<RxFrame> {
    if payload.len() < IWL_RX_DESC_SIZE_V1 + 24 {
        return Vec::new();
    }
    let mpdu_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let mac_flags2 = payload[3];
    let status = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);

    let frame_start = IWL_RX_DESC_SIZE_V1;
    let avail = payload.len() - frame_start;
    let frame_len = mpdu_len.min(avail);
    if frame_len < 24 {
        return Vec::new();
    }
    let frame = &payload[frame_start..frame_start + frame_len];
    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let ftype = fc & IEEE80211_FTYPE_MASK;
    let stype = fc & IEEE80211_STYPE_MASK;

    if ftype == IEEE80211_FTYPE_DATA && stype == IEEE80211_STYPE_QOS_DATA && frame.len() >= 26 {
        // FragAttacks (CVE-2020-24586/24587): reject fragmented Data frames (no fragment reassembly)
        let seq_ctrl = u16::from_le_bytes([frame[22], frame[23]]);
        if (fc & IEEE80211_FCTL_MOREFRAGS) != 0 || (seq_ctrl & 0x000f) != 0 {
            return Vec::new();
        }
        let from_ds = (fc & IEEE80211_FCTL_FROMDS) != 0;
        let to_ds = (fc & IEEE80211_FCTL_TODS) != 0;
        let qos_amsdu = (frame[24] & 0x80) != 0;
        let is_amsdu = (mac_flags2 & IWL_RX_MPDU_MFLG2_AMSDU) != 0 || qos_amsdu;
        if from_ds && !to_ds && is_amsdu {
            let Ok(outer_dst): Result<[u8; 6], _> = frame[4..10].try_into() else {
                return Vec::new();
            };
            let Ok(bssid): Result<[u8; 6], _> = frame[10..16].try_into() else {
                return Vec::new();
            };
            if bssid != *expected_bssid {
                return Vec::new();
            }
            let outer_is_mcast = (outer_dst[0] & 0x01) != 0;
            // Hole196 / IEEE 802.11: reject multicast/broadcast A-MSDUs (prevents GTK-encrypted unicast spoofing)
            if outer_is_mcast || outer_dst != *our_mac {
                return Vec::new();
            }
            let tid = frame[24] & 0x0f;
            let mut off = 26usize;
            // IEEE 802.11n/ac/ax: Order (+HTC) bit inserts a 4-byte HT/HE Control field before the CCMP IV
            if (fc & IEEE80211_FCTL_ORDER) != 0 {
                off += 4;
            }
            let protected = (fc & IEEE80211_FCTL_PROTECTED) != 0;
            if protected {
                let sec_alg = status & IWL_RX_MPDU_STATUS_SEC_MASK;
                if (sec_alg == IWL_RX_MPDU_STATUS_SEC_CCM || sec_alg == IWL_RX_MPDU_STATUS_SEC_GCM)
                    && (status & IWL_RX_MPDU_STATUS_MIC_OK) != 0
                    && off + 8 <= frame.len()
                {
                    let Some((key_id, pn)) = parse_ccmp_iv(&frame[off..off + 8]) else {
                        return Vec::new();
                    };
                    // Hole196: unicast frames MUST use PTK (key_id == 0), never shared GTK (key_id 1..3)
                    if key_id != 0 {
                        return Vec::new();
                    }
                    if let Some(rf) = replay.as_deref_mut()
                        && !rf.check_ucast_qos(tid, pn)
                    {
                        return Vec::new();
                    }
                    off += 8;
                } else {
                    return Vec::new();
                }
            }
            if (mac_flags2 & IWL_RX_MPDU_MFLG2_PAD) != 0 {
                off += 2;
            }
            let mut out = Vec::new();
            while off + 14 <= frame.len() {
                let dst: [u8; 6] = frame[off..off + 6].try_into().unwrap();
                let src: [u8; 6] = frame[off + 6..off + 12].try_into().unwrap();
                let sub_len = u16::from_be_bytes([frame[off + 12], frame[off + 13]]) as usize;
                let data_start = off + 14;
                // FragAttacks CVE-2020-24588: reject A-MSDU subframe whose DA mimics RFC 1042 LLC/SNAP header
                if dst == LLC_SNAP_HDR {
                    return Vec::new();
                }
                if sub_len < 8 || data_start + sub_len > frame.len() {
                    break;
                }
                let is_multicast = (dst[0] & 0x01) != 0;
                if src != *our_mac
                    && (dst == *our_mac || is_multicast)
                    && frame[data_start..data_start + 6] == LLC_SNAP_HDR
                {
                    let ethertype =
                        u16::from_be_bytes([frame[data_start + 6], frame[data_start + 7]]);
                    // IEEE 802.11-2020 / FragAttacks: forbid EAPOL inside A-MSDUs
                    if ethertype != ETHERTYPE_EAPOL {
                        let data_payload = frame[data_start + 8..data_start + sub_len].to_vec();
                        out.push(RxFrame::Data {
                            bssid,
                            dst,
                            src,
                            ethertype,
                            protected,
                            ptk_unicast: protected,
                            payload: data_payload,
                            rssi_dbm: extract_mpdu_rssi(payload),
                        });
                    }
                }
                let total_sub = 14 + sub_len;
                let padded = (total_sub + 3) & !3;
                match off.checked_add(padded) {
                    Some(next) if next > off => off = next,
                    _ => break,
                }
            }
            return out;
        }
    }

    parse_rx_mpdu_frame_checked(payload, expected_bssid, our_mac, replay)
        .into_iter()
        .collect()
}

/// Decode an AX201 `REPLY_RX_MPDU_CMD` (`group=0, cmd=0xc1`, v1/API v4) payload into a
/// connection-phase `RxFrame` (AuthResp, AssocResp, ADDBA/DELBA, Deauth/Disassoc, or Data/EAPOL).
pub fn parse_rx_mpdu_frame(
    payload: &[u8],
    expected_bssid: &[u8; 6],
    our_mac: &[u8; 6],
) -> Option<RxFrame> {
    parse_rx_mpdu_frame_checked(payload, expected_bssid, our_mac, None)
}

fn parse_rx_mpdu_frame_checked(
    payload: &[u8],
    expected_bssid: &[u8; 6],
    our_mac: &[u8; 6],
    mut replay: Option<&mut CcmpReplayFilter>,
) -> Option<RxFrame> {
    if payload.len() < IWL_RX_DESC_SIZE_V1 + 24 {
        return None;
    }
    let mpdu_len = u16::from_le_bytes([payload[0], payload[1]]) as usize;
    let mac_flags2 = payload[3];
    // DW5 (`status`) is at byte offset 12..16 of `struct iwl_rx_mpdu_desc`
    let status = u32::from_le_bytes([payload[12], payload[13], payload[14], payload[15]]);

    let frame_start = IWL_RX_DESC_SIZE_V1;
    let avail = payload.len() - frame_start;
    let frame_len = mpdu_len.min(avail);
    if frame_len < 24 {
        return None;
    }
    let frame = &payload[frame_start..frame_start + frame_len];

    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let ftype = fc & IEEE80211_FTYPE_MASK;
    let stype = fc & IEEE80211_STYPE_MASK;

    if ftype == IEEE80211_FTYPE_MGMT {
        // FragAttacks defense: reject fragmented Management frames (no fragment reassembly)
        let seq_ctrl = u16::from_le_bytes([frame[22], frame[23]]);
        if (fc & IEEE80211_FCTL_MOREFRAGS) != 0 || (seq_ctrl & 0x000f) != 0 {
            return None;
        }
        let dst = &frame[4..10];
        let src: [u8; 6] = frame[10..16].try_into().ok()?;
        let bssid: [u8; 6] = frame[16..22].try_into().ok()?;
        if bssid != *expected_bssid || src != *expected_bssid {
            return None;
        }
        let is_bcast_dst = dst == [0xff; 6];
        if dst != our_mac && !is_bcast_dst {
            return None;
        }
        let mut body_off = 24usize;
        // IEEE 802.11n/ac/ax: +HTC (Order bit) inserts a 4-byte HT/HE Control field before the CCMP IV
        if (fc & IEEE80211_FCTL_ORDER) != 0 {
            body_off += 4;
        }
        let mut mgmt_protected = false;
        if (fc & IEEE80211_FCTL_PROTECTED) != 0 {
            if is_bcast_dst {
                return None; // Broadcast Mgmt frames use BIP MMIE, never CCMP Protected bit
            }
            // 802.11w PMF (MFP): AX201 hardware decrypts protected unicast management frames
            // (ADDBA/DELBA/Deauth/Disassoc) using the installed PTK and leaves 8B CCMP IV (+ optional 2B pad).
            let sec_alg = status & IWL_RX_MPDU_STATUS_SEC_MASK;
            if (sec_alg == IWL_RX_MPDU_STATUS_SEC_CCM || sec_alg == IWL_RX_MPDU_STATUS_SEC_GCM)
                && (status & IWL_RX_MPDU_STATUS_MIC_OK) != 0
                && body_off + 8 <= frame.len()
            {
                let Some((key_id, pn)) = parse_ccmp_iv(&frame[body_off..body_off + 8]) else {
                    return None;
                };
                if key_id != 0 {
                    return None; // Unicast 802.11w PMF management frames MUST use PTK (key_id == 0)
                }
                if let Some(rf) = replay.as_deref_mut()
                    && !rf.check_ucast_mgmt(pn)
                {
                    return None; // Drop replayed 802.11w PMF management frame
                }
                mgmt_protected = true;
                body_off += 8;
                if (mac_flags2 & IWL_RX_MPDU_MFLG2_PAD) != 0 {
                    body_off += 2;
                }
            } else {
                return None;
            }
        }
        if body_off > frame.len() {
            return None;
        }
        let body = &frame[body_off..];
        return match stype {
            IEEE80211_STYPE_BEACON => Some(RxFrame::Beacon {
                bssid,
                rssi_dbm: extract_mpdu_rssi(payload),
            }),
            // Auth, AssocResp, and Block-Ack/SA-Query Action frames are strictly unicast to our_mac!
            IEEE80211_STYPE_AUTH if !is_bcast_dst && body.len() >= 6 => Some(RxFrame::AuthResp {
                bssid,
                algo: u16::from_le_bytes([body[0], body[1]]),
                seq: u16::from_le_bytes([body[2], body[3]]),
                status: u16::from_le_bytes([body[4], body[5]]),
                body: body[6..].to_vec(),
            }),
            IEEE80211_STYPE_ASSOC_RESP if !is_bcast_dst && body.len() >= 6 => {
                Some(RxFrame::AssocResp {
                    bssid,
                    capability: u16::from_le_bytes([body[0], body[1]]),
                    status: u16::from_le_bytes([body[2], body[3]]),
                    aid: u16::from_le_bytes([body[4], body[5]]) & 0x3fff,
                })
            }
            IEEE80211_STYPE_ACTION
                if !is_bcast_dst && body.len() >= 2 && body[0] == IEEE80211_ACTION_CAT_BACK =>
            {
                match body[1] {
                    IEEE80211_BACK_ADDBA_REQ if body.len() >= 9 => {
                        let dialog_token = body[2];
                        let params = u16::from_le_bytes([body[3], body[4]]);
                        let tid = ((params >> 2) & 0x0f) as u8;
                        let buf_size = (params >> 6) & 0x03ff;
                        let ssn = u16::from_le_bytes([body[7], body[8]]) >> 4;
                        Some(RxFrame::AddbaReq {
                            bssid,
                            dialog_token,
                            tid,
                            buf_size,
                            ssn,
                            protected: mgmt_protected,
                        })
                    }
                    IEEE80211_BACK_ADDBA_RESP if body.len() >= 9 => {
                        let dialog_token = body[2];
                        let status = u16::from_le_bytes([body[3], body[4]]);
                        let params = u16::from_le_bytes([body[5], body[6]]);
                        let tid = ((params >> 2) & 0x0f) as u8;
                        let buf_size = (params >> 6) & 0x03ff;
                        Some(RxFrame::AddbaResp {
                            bssid,
                            dialog_token,
                            status,
                            tid,
                            buf_size,
                            protected: mgmt_protected,
                        })
                    }
                    IEEE80211_BACK_DELBA if body.len() >= 6 => {
                        let params = u16::from_le_bytes([body[2], body[3]]);
                        let initiator = ((params >> 11) & 1) != 0;
                        let tid = ((params >> 12) & 0x0f) as u8;
                        Some(RxFrame::Delba {
                            bssid,
                            tid,
                            initiator,
                            protected: mgmt_protected,
                        })
                    }
                    _ => None,
                }
            }
            IEEE80211_STYPE_ACTION
                if !is_bcast_dst
                    && body.len() >= 4
                    && body[0] == IEEE80211_ACTION_CAT_SA_QUERY =>
            {
                let transaction_id = [body[2], body[3]];
                match body[1] {
                    IEEE80211_SA_QUERY_REQ => Some(RxFrame::SaQueryReq {
                        bssid,
                        transaction_id,
                        protected: mgmt_protected,
                    }),
                    IEEE80211_SA_QUERY_RESP => Some(RxFrame::SaQueryResp {
                        bssid,
                        transaction_id,
                        protected: mgmt_protected,
                    }),
                    _ => None,
                }
            }
            IEEE80211_STYPE_DEAUTH if body.len() >= 2 => Some(RxFrame::Deauth {
                bssid,
                reason: u16::from_le_bytes([body[0], body[1]]),
                protected: mgmt_protected,
                unicast: !is_bcast_dst,
            }),
            IEEE80211_STYPE_DISASSOC if body.len() >= 2 => Some(RxFrame::Disassoc {
                bssid,
                reason: u16::from_le_bytes([body[0], body[1]]),
                protected: mgmt_protected,
                unicast: !is_bcast_dst,
            }),
            _ => None,
        };
    }

    if ftype == IEEE80211_FTYPE_DATA
        && (stype == IEEE80211_STYPE_DATA || stype == IEEE80211_STYPE_QOS_DATA)
    {
        // FragAttacks (CVE-2020-24586/24587): reject fragmented Data frames (no fragment reassembly)
        let seq_ctrl = u16::from_le_bytes([frame[22], frame[23]]);
        if (fc & IEEE80211_FCTL_MOREFRAGS) != 0 || (seq_ctrl & 0x000f) != 0 {
            return None;
        }
        // Infrastructure BSS downlink frames: FromDS=1, ToDS=0
        let from_ds = (fc & IEEE80211_FCTL_FROMDS) != 0;
        let to_ds = (fc & IEEE80211_FCTL_TODS) != 0;
        if !from_ds || to_ds {
            return None;
        }
        let mut dst: [u8; 6] = frame[4..10].try_into().ok()?;
        let bssid: [u8; 6] = frame[10..16].try_into().ok()?;
        let mut src: [u8; 6] = frame[16..22].try_into().ok()?;
        if bssid != *expected_bssid {
            return None;
        }

        let outer_is_mcast = (dst[0] & 0x01) != 0;
        if dst != *our_mac && !outer_is_mcast {
            return None;
        }
        let is_qos = stype == IEEE80211_STYPE_QOS_DATA;
        let mut off = if is_qos { 26 } else { 24 };
        // IEEE 802.11n/ac/ax: +HTC (Order bit) on QoS Data inserts a 4-byte HT/HE Control field before the CCMP IV
        if is_qos && (fc & IEEE80211_FCTL_ORDER) != 0 {
            off += 4;
        }
        let qos_tid = if is_qos && frame.len() >= 26 {
            frame[24] & 0x0f
        } else {
            0
        };
        let qos_amsdu = is_qos && frame.len() >= 26 && (frame[24] & 0x80) != 0;
        let is_amsdu = (mac_flags2 & IWL_RX_MPDU_MFLG2_AMSDU) != 0 || qos_amsdu;
        if outer_is_mcast && is_amsdu {
            return None; // Hole196: forbid multicast/broadcast A-MSDUs
        }

        let protected = (fc & IEEE80211_FCTL_PROTECTED) != 0;
        let mut ptk_unicast = false;
        if protected {
            let sec_alg = status & IWL_RX_MPDU_STATUS_SEC_MASK;
            if sec_alg == IWL_RX_MPDU_STATUS_SEC_CCM || sec_alg == IWL_RX_MPDU_STATUS_SEC_GCM {
                if (status & IWL_RX_MPDU_STATUS_MIC_OK) == 0 || off + 8 > frame.len() {
                    return None;
                }
                let Some((key_id, pn)) = parse_ccmp_iv(&frame[off..off + 8]) else {
                    return None;
                };
                // Hole196 key-ID enforcement: unicast MUST use PTK (key_id=0); multicast MUST use GTK (key_id 1..3)
                if (!outer_is_mcast && key_id != 0) || (outer_is_mcast && key_id == 0) {
                    return None;
                }
                ptk_unicast = !outer_is_mcast && key_id == 0;
                if let Some(rf) = replay.as_deref_mut() {
                    let ok = if outer_is_mcast {
                        rf.check_gtk(key_id, pn)
                    } else if is_qos {
                        rf.check_ucast_qos(qos_tid, pn)
                    } else {
                        rf.check_ucast_non_qos(pn)
                    };
                    if !ok {
                        return None; // Drop replayed CCMP frame
                    }
                }
                off += 8; // 8-byte CCMP IV left after hardware decryption
            } else if sec_alg == IWL_RX_MPDU_STATUS_SEC_NONE {
                return None;
            } else {
                return None;
            }
        }

        // AX201 inserts 2-byte DWORD alignment padding AFTER (MAC header + IV) when MFLG2_PAD is set
        if (mac_flags2 & IWL_RX_MPDU_MFLG2_PAD) != 0 {
            off += 2;
        }

        // Hardware-deaggregated A-MSDU subframe starts with 14-byte [DA(6)][SA(6)][len(2)]
        let mut payload_end = frame.len();
        if is_amsdu {
            if off + 14 > frame.len() {
                return None;
            }
            dst.copy_from_slice(&frame[off..off + 6]);
            // FragAttacks CVE-2020-24588: reject A-MSDU subframe whose DA mimics RFC 1042 LLC/SNAP
            if dst == LLC_SNAP_HDR {
                return None;
            }
            src.copy_from_slice(&frame[off + 6..off + 12]);
            let sub_len = u16::from_be_bytes([frame[off + 12], frame[off + 13]]) as usize;
            off += 14;
            if sub_len < 8 || off + sub_len > frame.len() {
                return None;
            }
            payload_end = off + sub_len;
        }

        // Ignore our own reflected broadcast/multicast frames
        if src == *our_mac {
            return None;
        }
        let is_multicast = (dst[0] & 0x01) != 0;
        if dst != *our_mac && !is_multicast {
            return None;
        }

        if off + 8 > payload_end {
            return None;
        }
        if frame[off..off + 6] != LLC_SNAP_HDR {
            return None;
        }
        let ethertype = u16::from_be_bytes([frame[off + 6], frame[off + 7]]);
        // IEEE 802.11i / FragAttacks: forbid EAPOL inside A-MSDUs, multicast/broadcast EAPOL, and non-AP SA EAPOL
        if ethertype == ETHERTYPE_EAPOL
            && (is_amsdu || outer_is_mcast || is_multicast || dst != *our_mac || src != *expected_bssid)
        {
            return None;
        }
        let data_payload = frame[off + 8..payload_end].to_vec();

        return Some(RxFrame::Data {
            bssid,
            dst,
            src,
            ethertype,
            protected,
            ptk_unicast,
            payload: data_payload,
            rssi_dbm: extract_mpdu_rssi(payload),
        });
    }

    None
}

/// Build an 802.11 Deauthentication frame (`reason = 3` = `DEAUTH_LEAVING`) so the AP
/// immediately releases our STA entry & Block Ack sessions on clean disconnect/suspend.
pub fn build_deauth_frame(bssid: [u8; 6], our_mac: [u8; 6], reason: u16, seq_num: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(26);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_DEAUTH).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&reason.to_le_bytes());
    frame
}

/// Build an 802.11 QoS Null Data keepalive probe (`ToDS=1`, 26-byte header, no payload)
/// to verify AP reachability and prevent AP inactivity timeouts during idle periods.
pub fn build_qos_null_frame(bssid: [u8; 6], our_mac: [u8; 6], tid: u8, seq_num: u16) -> Vec<u8> {
    let fc = IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_NULLFUNC | IEEE80211_FCTL_TODS;
    let mut frame = Vec::with_capacity(26);
    frame.extend_from_slice(&fc.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&((tid as u16) & 0x0f).to_le_bytes());
    frame
}

/// Set the 802.11 Protected bit (`0x4000`) on a robust Management frame (Deauth/Disassoc/Action)
/// when 802.11w PMF (MFP) is negotiated (e.g., WPA3-SAE) so AX201 hardware CCMP-encrypts it.
pub fn mark_mgmt_protected(frame: &mut [u8]) {
    if frame.len() >= 2 {
        let fc = u16::from_le_bytes([frame[0], frame[1]]) | IEEE80211_FCTL_PROTECTED;
        frame[0..2].copy_from_slice(&fc.to_le_bytes());
    }
}

/// Build an 802.11 WPA3-SAE Authentication frame (`algo = 3`, `seq = 1 Commit | 2 Confirm`, `status`).
pub fn build_sae_auth_frame(
    bssid: [u8; 6],
    our_mac: [u8; 6],
    sae_seq: u16,
    sae_status: u16,
    sae_payload: &[u8],
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(30 + sae_payload.len());
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_AUTH).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&3u16.to_le_bytes()); // Auth Algo = 3 (SAE)
    frame.extend_from_slice(&sae_seq.to_le_bytes());
    frame.extend_from_slice(&sae_status.to_le_bytes());
    frame.extend_from_slice(sae_payload);
    frame
}

/// Build an 802.11 Open System Authentication Request (`algo=0, seq=1, status=0`).
pub fn build_auth_request(bssid: [u8; 6], our_mac: [u8; 6], seq_num: u16) -> Vec<u8> {
    let mut frame = Vec::with_capacity(30);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_AUTH).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&1u16.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame
}

/// Build an 802.11 Association Request with optional RSN, WMM, HT (802.11n), and VHT (802.11ac) IEs.
pub fn build_assoc_request(
    ap: &ScannedAp,
    our_mac: [u8; 6],
    rsn_ie: Option<&[u8]>,
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(192);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ASSOC_REQ).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&ap.bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&ap.bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());

    let mut cap: u16 = 0x0001 | 0x0020 | 0x0400; // ESS | Short Preamble | Short Slot Time
    if rsn_ie.is_some() {
        cap |= 0x0010; // Privacy
    }
    frame.extend_from_slice(&cap.to_le_bytes());
    frame.extend_from_slice(&10u16.to_le_bytes()); // Listen Interval

    // IE 0: SSID
    let ssid_bytes = ap.ssid.as_bytes();
    frame.push(0);
    frame.push(ssid_bytes.len().min(32) as u8);
    frame.extend_from_slice(&ssid_bytes[..ssid_bytes.len().min(32)]);

    if ap.is_5ghz() {
        // IE 1: Supported Rates (5 GHz OFDM: 6*, 9, 12*, 18, 24*, 36, 48, 54 Mbps)
        frame.extend_from_slice(&[1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    } else {
        // IE 1: Supported Rates (2.4 GHz) + IE 50: Extended Supported Rates
        frame.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        frame.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
    }

    // IE 48: RSN (WPA2-PSK CCMP-128)
    if let Some(rsn) = rsn_ie {
        frame.extend_from_slice(rsn);
    }

    // IE 45: 802.11n HT Capabilities (2x2 MIMO, 20/40 MHz, SGI, 64K A-MPDU)
    if ap.ht_cap {
        frame.extend_from_slice(&HT_CAP_IE);
    }

    // IE 191: 802.11ac VHT Capabilities (80 MHz, 2x2 MIMO MCS 0..9, SGI80)
    if ap.is_5ghz() && ap.vht_cap {
        frame.extend_from_slice(&VHT_CAP_IE);
    }

    // Ext IE 255/35: 802.11ax HE Capabilities (Wi-Fi 6, 2x2 MIMO MCS 0..11 1024-QAM, 80/160 MHz)
    if ap.wifi6_he {
        if ap.phy_width_and_ctrl_pos().0 >= 3 {
            frame.extend_from_slice(&HE_CAP_IE_160);
        } else {
            frame.extend_from_slice(&HE_CAP_IE_80);
        }
    }

    // IE 221: WMM Info Element (unlocks QoS Data + Block Ack A-MPDU)
    if ap.wmm_supported {
        frame.extend_from_slice(&WMM_INFO_IE);
    }

    frame
}

/// Build an 802.11w SA Query Request Action frame (`Category=8, Action=0, TransID[2]`, 28 bytes).
pub fn build_sa_query_request(
    bssid: [u8; 6],
    our_mac: [u8; 6],
    transaction_id: [u8; 2],
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(28);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.push(IEEE80211_ACTION_CAT_SA_QUERY);
    frame.push(IEEE80211_SA_QUERY_REQ);
    frame.extend_from_slice(&transaction_id);
    frame
}

/// Build an 802.11w SA Query Response Action frame (`Category=8, Action=1, TransID[2]`, 28 bytes).
pub fn build_sa_query_response(
    bssid: [u8; 6],
    our_mac: [u8; 6],
    transaction_id: [u8; 2],
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(28);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.push(IEEE80211_ACTION_CAT_SA_QUERY);
    frame.push(IEEE80211_SA_QUERY_RESP);
    frame.extend_from_slice(&transaction_id);
    frame
}

/// Build an 802.11 Block Ack ADDBA Response Action frame (33 bytes).
pub fn build_addba_response(
    bssid: [u8; 6],
    our_mac: [u8; 6],
    dialog_token: u8,
    status: u16,
    tid: u8,
    buf_size: u16,
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(33);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    // Action body: Category=3 (Block Ack), Action=1 (ADDBA Resp)
    frame.push(IEEE80211_ACTION_CAT_BACK);
    frame.push(IEEE80211_BACK_ADDBA_RESP);
    frame.push(dialog_token);
    frame.extend_from_slice(&status.to_le_bytes());
    // BA Parameter Set: A-MSDU supported=0 (clean single-MSDU per MPDU inside 64-frame A-MPDU),
    // Immediate BA (bit 1 = 1), TID [5:2], BufSize [15:6]
    let params: u16 = 0x0002 | (((tid as u16) & 0x0f) << 2) | ((buf_size & 0x03ff) << 6);
    frame.extend_from_slice(&params.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes()); // Timeout = 0 (no timeout)
    frame
}

/// Build an 802.11 Block Ack ADDBA Request Action frame (33 bytes) to negotiate TX A-MPDU.
pub fn build_addba_request(
    bssid: [u8; 6],
    our_mac: [u8; 6],
    dialog_token: u8,
    tid: u8,
    buf_size: u16,
    ssn: u16,
    seq_num: u16,
) -> Vec<u8> {
    let mut frame = Vec::with_capacity(33);
    frame.extend_from_slice(&(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION).to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&our_mac);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    // Action body: Category=3 (Block Ack), Action=0 (ADDBA Req)
    frame.push(IEEE80211_ACTION_CAT_BACK);
    frame.push(IEEE80211_BACK_ADDBA_REQ);
    frame.push(dialog_token);
    // Immediate BA (bit 1 = 1), TID [5:2], BufSize [15:6]
    let params: u16 = 0x0002 | (((tid as u16) & 0x0f) << 2) | ((buf_size & 0x03ff) << 6);
    frame.extend_from_slice(&params.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes()); // Timeout = 0
    frame.extend_from_slice(&((ssn & 0x0fff) << 4).to_le_bytes()); // Starting Sequence Control
    frame
}

/// Build an 802.11 Infrastructure uplink non-QoS Data frame (`ToDS=1`, 24-byte MAC header + LLC/SNAP + payload).
pub fn build_data_frame(
    bssid: [u8; 6],
    src: [u8; 6],
    dst: [u8; 6],
    ethertype: u16,
    payload: &[u8],
    seq_num: u16,
    protected: bool,
) -> Vec<u8> {
    let mut fc = IEEE80211_FTYPE_DATA | IEEE80211_STYPE_DATA | IEEE80211_FCTL_TODS;
    if protected {
        fc |= IEEE80211_FCTL_PROTECTED;
    }

    let mut frame = Vec::with_capacity(24 + 8 + payload.len());
    frame.extend_from_slice(&fc.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&LLC_SNAP_HDR);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Build an 802.11 Infrastructure uplink QoS Data frame (`ToDS=1`, 26-byte MAC header + LLC/SNAP + payload)
/// for transmission over Gen2 TVQM `data_txq` (`tid = 0` Best Effort, enabling VHT/HT & A-MPDU).
pub fn build_qos_data_frame(
    bssid: [u8; 6],
    src: [u8; 6],
    dst: [u8; 6],
    ethertype: u16,
    payload: &[u8],
    seq_num: u16,
    tid: u8,
    protected: bool,
) -> Vec<u8> {
    let mut fc = IEEE80211_FTYPE_DATA | IEEE80211_STYPE_QOS_DATA | IEEE80211_FCTL_TODS;
    if protected {
        fc |= IEEE80211_FCTL_PROTECTED;
    }

    let mut frame = Vec::with_capacity(26 + 8 + payload.len());
    frame.extend_from_slice(&fc.to_le_bytes());
    frame.extend_from_slice(&0u16.to_le_bytes());
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&((seq_num & 0x0fff) << 4).to_le_bytes());
    frame.extend_from_slice(&((tid as u16) & 0x0f).to_le_bytes()); // 2-byte QoS Control
    frame.extend_from_slice(&LLC_SNAP_HDR);
    frame.extend_from_slice(&ethertype.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Wrap decoded 802.11 Data fields (`dst`, `src`, `ethertype`, `payload`) into a standard 802.3 Ethernet frame for TAP.
pub fn to_ethernet_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(&dst);
    eth.extend_from_slice(&src);
    eth.extend_from_slice(&ethertype.to_be_bytes());
    eth.extend_from_slice(payload);
    eth
}

/// Parse an 802.3 Ethernet frame read from TAP into `(dst, src, ethertype, payload)`.
pub fn parse_ethernet_frame(eth: &[u8]) -> Option<([u8; 6], [u8; 6], u16, &[u8])> {
    if eth.len() < 14 {
        return None;
    }
    let dst: [u8; 6] = eth[0..6].try_into().ok()?;
    let src: [u8; 6] = eth[6..12].try_into().ok()?;
    let ethertype = u16::from_be_bytes([eth[12], eth[13]]);
    Some((dst, src, ethertype, &eth[14..]))
}

/// Parse a raw 802.11 MAC Beacon (`0x0080`) or Probe Response (`0x0050`) frame.
pub fn parse_80211_beacon_or_probe_resp(
    frame: &[u8],
    rx_channel: u8,
    rssi_dbm: i8,
) -> Option<ScannedAp> {
    if frame.len() < 36 {
        return None;
    }

    let fc = u16::from_le_bytes([frame[0], frame[1]]);
    let ftype = fc & IEEE80211_FTYPE_MASK;
    let stype = fc & IEEE80211_STYPE_MASK;
    if ftype != IEEE80211_FTYPE_MGMT
        || (stype != IEEE80211_STYPE_BEACON && stype != IEEE80211_STYPE_PROBE_RESP)
    {
        return None;
    }

    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&frame[16..22]);
    // Reject invalid zero/multicast BSSID or mismatched TA (Addr2 != Addr3) on infrastructure Beacons/ProbeResps
    if bssid == [0u8; 6] || (bssid[0] & 0x01) != 0 || frame[10..16] != bssid {
        return None;
    }
    let beacon_interval = u16::from_le_bytes([frame[32], frame[33]]);
    let capability = u16::from_le_bytes([frame[34], frame[35]]);
    let privacy = (capability & 0x0010) != 0;

    let mut ssid = String::new();
    let mut channel = rx_channel;
    let mut has_wpa1 = false;
    let mut has_rsn = false;
    let mut rsn_ie_raw = Vec::new();
    let mut rsn_mfpc = false;
    let mut rsn_mfpr = false;
    let mut rsn_psk_sha256 = false;
    let mut has_psk = false;
    let mut has_sae = false;
    let mut has_eap = false;
    let mut wifi6_he = false;
    let mut he_bss_color = 0u8;
    let mut he_bss_color_disabled = true;
    let mut he_32bit_ba = false;
    let mut he_ack_enabled = false;
    let mut he_default_pe_dur = 0u8;
    let mut he_txop_rts_th = 0u16;
    let mut ht_cap = false;
    let mut ht_secondary_offset = 0u8;
    let mut vht_cap = false;
    let mut vht_chan_width = 0u8;
    let mut vht_center_ch = 0u8;
    let mut vht_center_ch1 = 0u8;
    let mut wmm_supported = false;

    let mut off = 36usize;
    while off + 2 <= frame.len() {
        let ie_id = frame[off];
        let ie_len = frame[off + 1] as usize;
        off += 2;
        if off + ie_len > frame.len() {
            break;
        }
        let body = &frame[off..off + ie_len];
        off += ie_len;

        match ie_id {
            // SSID (IEEE 802.11 mandates <= 32 bytes)
            0 => {
                if !body.is_empty() && body.len() <= 32 && !body.iter().all(|&b| b == 0) {
                    ssid = String::from_utf8_lossy(body).into_owned();
                }
            }
            // DS Parameter Set (2.4 GHz channel)
            3 if !body.is_empty() && channel == 0 => {
                channel = body[0];
            }
            // HT Capabilities (802.11n)
            45 if body.len() >= 26 => {
                ht_cap = true;
            }
            // RSN (802.11i WPA2 / WPA3) — only accept the FIRST RSN IE to prevent duplicate-IE differentials
            48 if !has_rsn => {
                has_rsn = true;
                rsn_ie_raw.push(48);
                rsn_ie_raw.push(ie_len as u8);
                rsn_ie_raw.extend_from_slice(body);
                parse_rsn_akms(
                    body,
                    &mut has_psk,
                    &mut has_sae,
                    &mut has_eap,
                    &mut rsn_mfpc,
                    &mut rsn_mfpr,
                    &mut rsn_psk_sha256,
                );
            }
            // HT Operation (primary channel + secondary channel offset)
            61 if body.len() >= 2 => {
                if channel == 0 {
                    channel = body[0];
                }
                ht_secondary_offset = body[1] & 0x03;
            }
            // VHT Capabilities (802.11ac)
            191 if body.len() >= 12 => {
                vht_cap = true;
            }
            // VHT Operation (channel width & center freq segment 0 / segment 1 for 160 MHz)
            192 if body.len() >= 3 => {
                vht_chan_width = body[0];
                vht_center_ch = body[1];
                vht_center_ch1 = body[2];
            }
            // Vendor Specific (WPA1 00:50:F2:01 & WMM 00:50:F2:02)
            221 if body.len() >= 4 && body[0..3] == [0x00, 0x50, 0xf2] => match body[3] {
                0x01 => has_wpa1 = true,
                0x02 => wmm_supported = true,
                _ => {}
            },
            // Element ID Extension: 35 = HE Capabilities, 36 = HE Operation (Wi-Fi 6 / 802.11ax)
            255 if !body.is_empty() => match body[0] {
                35 => {
                    wifi6_he = true;
                    if body.len() >= 4 {
                        he_32bit_ba = (body[3] & 0x04) != 0;
                        he_ack_enabled = (body[3] & 0x08) != 0;
                    }
                }
                36 if body.len() >= 5 => {
                    wifi6_he = true;
                    he_default_pe_dur = body[1] & 0x07;
                    let op_lo = u16::from_le_bytes([body[1], body[2]]);
                    he_txop_rts_th = (op_lo >> 4) & 0x03ff;
                    he_bss_color = body[4] & 0x3f;
                    he_bss_color_disabled = (body[4] & 0x80) != 0;
                }
                _ => {}
            },
            _ => {}
        }
    }

    let security = if has_rsn && (has_sae || has_psk || has_eap) {
        if has_sae && has_psk {
            WifiSecurity::Wpa2Wpa3Transition
        } else if has_sae {
            WifiSecurity::Wpa3Sae
        } else if has_eap && !has_psk {
            WifiSecurity::Wpa2Enterprise
        } else {
            WifiSecurity::Wpa2Psk
        }
    } else if has_wpa1 || has_rsn {
        // Weak/non-CCMP RSN (e.g. TKIP-only or version != 1) downgraded to legacy Wpa (refused by policy)
        WifiSecurity::Wpa
    } else if privacy {
        WifiSecurity::Wep
    } else {
        WifiSecurity::Open
    };

    Some(ScannedAp {
        bssid,
        ssid,
        channel,
        rssi_dbm,
        security,
        rsn_ie_raw,
        rsn_mfpc,
        rsn_mfpr,
        rsn_psk_sha256,
        wifi6_he,
        he_bss_color,
        he_bss_color_disabled,
        he_32bit_ba,
        he_ack_enabled,
        he_default_pe_dur,
        he_txop_rts_th,
        ht_cap,
        ht_secondary_offset,
        vht_cap,
        vht_chan_width,
        vht_center_ch,
        vht_center_ch1,
        wmm_supported,
        beacon_interval: if beacon_interval == 0 { 100 } else { beacon_interval },
        capability,
        beacons_seen: 1,
    })
}

fn parse_rsn_akms(
    body: &[u8],
    has_psk: &mut bool,
    has_sae: &mut bool,
    has_eap: &mut bool,
    mfpc: &mut bool,
    mfpr: &mut bool,
    psk_sha256: &mut bool,
) {
    if body.len() < 8 {
        return;
    }
    // Enforce IEEE 802.11i RSN version == 1
    let version = u16::from_le_bytes([body[0], body[1]]);
    if version != 1 {
        return;
    }
    // Reject weak/null Group Data Ciphers (NONE/WEP-40/WEP-104); allow CCMP-128 (4) or GCMP (8/9)
    let group_ok = body[2..5] == [0x00, 0x0f, 0xac] && matches!(body[5], 4 | 8 | 9);
    if !group_ok {
        return;
    }
    let pairwise_cnt = u16::from_le_bytes([body[6], body[7]]) as usize;
    let akm_off = 8usize.saturating_add(pairwise_cnt.saturating_mul(4));
    if pairwise_cnt == 0 || akm_off + 2 > body.len() {
        return;
    }
    // Require AES-CCMP-128 (00:0f:ac:04) in the Pairwise Cipher Suite list
    let mut has_ccmp_pairwise = false;
    for i in 0..pairwise_cnt {
        let p = 8 + i * 4;
        if body[p..p + 4] == [0x00, 0x0f, 0xac, 0x04] {
            has_ccmp_pairwise = true;
            break;
        }
    }
    if !has_ccmp_pairwise {
        return;
    }
    let akm_cnt = u16::from_le_bytes([body[akm_off], body[akm_off + 1]]) as usize;
    let Some(akm_end) = akm_off
        .checked_add(2)
        .and_then(|v| akm_cnt.checked_mul(4).and_then(|n| v.checked_add(n)))
    else {
        return;
    };
    if akm_end > body.len() {
        return; // Truncated AKM list: never misread partial AKM bytes as RSN Capabilities
    }
    let mut pos = akm_off + 2;
    for _ in 0..akm_cnt {
        if body[pos..pos + 3] == [0x00, 0x0f, 0xac] {
            match body[pos + 3] {
                1 | 3 | 5 => *has_eap = true,
                2 | 4 => *has_psk = true,
                6 => {
                    *has_psk = true;
                    *psk_sha256 = true;
                }
                8 | 9 => *has_sae = true,
                _ => {}
            }
        }
        pos += 4;
    }
    // Parse optional RSN Capabilities (MFPR = bit 6 = 0x0040, MFPC = bit 7 = 0x0080)
    if pos + 2 <= body.len() {
        let rsn_cap = u16::from_le_bytes([body[pos], body[pos + 1]]);
        *mfpr = (rsn_cap & 0x0040) != 0;
        *mfpc = (rsn_cap & 0x0080) != 0;
    }
    // IEEE 802.11-2020 §12.6.14: WPA3-SAE mandates 802.11w PMF Capable (MFPC), even if RSN Cap was omitted!
    if *has_sae && !*mfpc {
        *has_sae = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_rx_mpdu_v1_wpa2_wpa3_wifi6_and_vht80_beacon() {
        let mut frame = vec![0u8; 36];
        frame[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        frame[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[16..22].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        frame[32..34].copy_from_slice(&100u16.to_le_bytes());
        frame[34..36].copy_from_slice(&0x0011u16.to_le_bytes());
        frame.extend_from_slice(&[0, 7]);
        frame.extend_from_slice(b"MEO-Lab");
        let rsn: [u8; 24] = [
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00,
            0x00, 0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08, 0x80, 0x00, // RSN Cap: MFPC=1 (required for SAE)
        ];
        frame.push(48);
        frame.push(rsn.len() as u8);
        frame.extend_from_slice(&rsn);
        // HT Cap + VHT Cap + VHT Op (80 MHz, center ch 42) + WMM + HE Cap
        frame.extend_from_slice(&HT_CAP_IE);
        frame.extend_from_slice(&VHT_CAP_IE);
        frame.extend_from_slice(&[192, 5, 1, 42, 0, 0, 0]);
        frame.extend_from_slice(&WMM_INFO_IE);
        frame.extend_from_slice(&[255, 2, 35, 0]);

        let mut mpdu = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
        mpdu[32] = 48;
        mpdu[33] = 53;
        mpdu[34] = 48; // primary ch 48 inside 80 MHz center ch 42
        mpdu.extend_from_slice(&frame);

        let ap = parse_rx_mpdu_scan_frame(&mpdu).unwrap();
        assert_eq!(ap.ssid, "MEO-Lab");
        assert_eq!(ap.channel, 48);
        assert_eq!(ap.rssi_dbm, -48);
        assert_eq!(ap.security, WifiSecurity::Wpa2Wpa3Transition);
        assert!(ap.wifi6_he && ap.ht_cap && ap.vht_cap && ap.wmm_supported);
        // Primary CH 48 vs Center CH 42 => +30 MHz => width=2 (80MHz), ctrl_pos=0x05!
        assert_eq!(ap.phy_width_and_ctrl_pos(), (2, 0x05));

        // Regression: an RSN IE advertising SAE (AKM 8) while omitting RSN Capabilities (MFPC=0)
        // MUST NOT be treated as WPA3-SAE (IEEE 802.11-2020 §12.6.14 mandates MFPC=1).
        let rsn_no_cap: [u8; 22] = [
            0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x01, 0x00, 0x00, 0x0f, 0xac, 0x04, 0x02, 0x00,
            0x00, 0x0f, 0xac, 0x02, 0x00, 0x0f, 0xac, 0x08,
        ];
        let (mut psk, mut sae, mut eap, mut mfpc, mut mfpr, mut psk256) =
            (false, false, false, false, false, false);
        parse_rsn_akms(
            &rsn_no_cap,
            &mut psk,
            &mut sae,
            &mut eap,
            &mut mfpc,
            &mut mfpr,
            &mut psk256,
        );
        assert!(psk && !sae && !eap && !mfpc && !mfpr && !psk256);
    }

    #[test]
    fn parses_hw_decrypted_qos_ccmp_padded_data_frame() {
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let src_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];

        let mut frame = Vec::new();
        frame.extend_from_slice(&0x4288u16.to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&our_mac);
        frame.extend_from_slice(&bssid);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&[0x01, 0x02, 0x00, 0x20, 0x05, 0x06, 0x07, 0x08]);
        frame.extend_from_slice(&[0x00, 0x00]);
        frame.extend_from_slice(&LLC_SNAP_HDR);
        frame.extend_from_slice(&0x0806u16.to_be_bytes());
        frame.extend_from_slice(b"arp-body");

        let mut mpdu = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu[0..2].copy_from_slice(&(frame.len() as u16).to_le_bytes());
        mpdu[3] = IWL_RX_MPDU_MFLG2_PAD;
        let status = IWL_RX_MPDU_STATUS_SEC_CCM | IWL_RX_MPDU_STATUS_MIC_OK;
        mpdu[12..16].copy_from_slice(&status.to_le_bytes());
        mpdu.extend_from_slice(&frame);

        match parse_rx_mpdu_frame(&mpdu, &bssid, &our_mac).unwrap() {
            RxFrame::Data { dst, src, ethertype, protected, payload, .. } => {
                assert_eq!(dst, our_mac);
                assert_eq!(src, src_mac);
                assert_eq!(ethertype, 0x0806);
                assert!(protected);
                assert_eq!(payload, b"arp-body");
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn parses_addba_request_and_builds_response() {
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let req = build_addba_request(our_mac, bssid, 7, 0, 64, 42, 1);
        let mut mpdu = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu[0..2].copy_from_slice(&(req.len() as u16).to_le_bytes());
        mpdu.extend_from_slice(&req);
        // Set Addr3=BSSID for downlink test
        mpdu[IWL_RX_DESC_SIZE_V1 + 16..IWL_RX_DESC_SIZE_V1 + 22].copy_from_slice(&bssid);

        match parse_rx_mpdu_frame(&mpdu, &bssid, &our_mac).unwrap() {
            RxFrame::AddbaReq { dialog_token, tid, buf_size, ssn, .. } => {
                assert_eq!(dialog_token, 7);
                assert_eq!(tid, 0);
                assert_eq!(buf_size, 64);
                assert_eq!(ssn, 42);
            }
            other => panic!("expected AddbaReq, got {other:?}"),
        }
    }

    #[test]
    fn builds_deauth_and_qos_null_and_parses_associated_beacon_rssi() {
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];

        let deauth = build_deauth_frame(bssid, our_mac, 3, 9);
        assert_eq!(deauth.len(), 26);
        assert_eq!(u16::from_le_bytes([deauth[0], deauth[1]]), 0x00c0);
        assert_eq!(u16::from_le_bytes([deauth[24], deauth[25]]), 3);

        let qnull = build_qos_null_frame(bssid, our_mac, 0, 12);
        assert_eq!(qnull.len(), 26);
        assert_eq!(u16::from_le_bytes([qnull[0], qnull[1]]), 0x01c8);

        let mut beacon = vec![0u8; 36];
        beacon[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        beacon[4..10].copy_from_slice(&[0xff; 6]);
        beacon[10..16].copy_from_slice(&bssid);
        beacon[16..22].copy_from_slice(&bssid);
        let mut mpdu = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu[0..2].copy_from_slice(&(beacon.len() as u16).to_le_bytes());
        mpdu[32] = 31; // -31 dBm
        mpdu[33] = 28; // -28 dBm (stronger antenna wins)
        mpdu.extend_from_slice(&beacon);

        match parse_rx_mpdu_frame(&mpdu, &bssid, &our_mac).unwrap() {
            RxFrame::Beacon { bssid: b, rssi_dbm } => {
                assert_eq!(b, bssid);
                assert_eq!(rssi_dbm, -28);
            }
            other => panic!("expected Beacon, got {other:?}"),
        }
    }

    #[test]
    fn parses_wifi6_he_operation_160mhz_and_builds_he_assoc_ie() {
        let mut beacon = vec![0u8; 36];
        beacon[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        beacon[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06]);
        beacon[16..22].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x06]);
        beacon[32..34].copy_from_slice(&100u16.to_le_bytes());
        beacon[34..36].copy_from_slice(&0x0011u16.to_le_bytes());
        beacon.extend_from_slice(&[0, 6, b'W', b'i', b'F', b'i', b'6', b'!']);
        beacon.extend_from_slice(&HT_CAP_IE);
        beacon.extend_from_slice(&VHT_CAP_IE);
        // VHT Op IE: width=1, CCFS0=42 (80MHz), CCFS1=50 (160MHz centered at CH 50!)
        beacon.extend_from_slice(&[192, 5, 1, 42, 50, 0, 0]);
        // Ext IE 35 (HE Cap): mac_cap[2]=0x0c (32bit BA + Ack enabled)
        beacon.extend_from_slice(&[255, 6, 35, 0x01, 0x00, 0x0c, 0x00, 0x00]);
        // Ext IE 36 (HE Op): bss_color=27 (not disabled)
        beacon.extend_from_slice(&[255, 7, 36, 0x04, 0x00, 0x00, 27, 0xff, 0xff]);
        beacon.extend_from_slice(&WMM_INFO_IE);

        let ap = parse_80211_beacon_or_probe_resp(&beacon, 36, -35).unwrap();
        assert!(ap.wifi6_he);
        assert_eq!(ap.he_bss_color, 27);
        assert!(!ap.he_bss_color_disabled);
        assert!(ap.he_32bit_ba);
        assert!(ap.he_ack_enabled);
        // CH 36 with center CH 50 => offs = -70 MHz => width=3 (160 MHz), ctrl_pos=0x03 (BELOW_70)
        assert_eq!(ap.phy_width_and_ctrl_pos(), (3, 0x03));
        assert_eq!(ap.bandwidth_mhz(), 160);

        let assoc = build_assoc_request(&ap, [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91], None, 1);
        assert!(assoc.windows(HE_CAP_IE_160.len()).any(|w| w == HE_CAP_IE_160));
    }

    #[test]
    fn adversarial_blocks_fragattacks_amsdu_spoof_and_tracks_pmf_protected_flag() {
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let evil_src = [0xde, 0xad, 0xbe, 0xef, 0x00, 0x01];

        // 1. FragAttacks CVE-2020-24586: fragmented Data frame (MoreFrags or frag_num != 0) MUST be dropped
        let mut frag = Vec::new();
        frag.extend_from_slice(&(0x4288u16 | IEEE80211_FCTL_MOREFRAGS).to_le_bytes());
        frag.extend_from_slice(&0u16.to_le_bytes());
        frag.extend_from_slice(&our_mac);
        frag.extend_from_slice(&bssid);
        frag.extend_from_slice(&evil_src);
        frag.extend_from_slice(&0x0001u16.to_le_bytes()); // frag_num = 1
        frag.extend_from_slice(&0u16.to_le_bytes());
        frag.extend_from_slice(&[0u8; 8]); // CCMP IV
        frag.extend_from_slice(&LLC_SNAP_HDR);
        frag.extend_from_slice(&0x0800u16.to_be_bytes());
        frag.extend_from_slice(b"frag-payload");
        let mut mpdu = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu[0..2].copy_from_slice(&(frag.len() as u16).to_le_bytes());
        let ok_ccmp = IWL_RX_MPDU_STATUS_SEC_CCM | IWL_RX_MPDU_STATUS_MIC_OK;
        mpdu[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu.extend_from_slice(&frag);
        assert!(parse_rx_mpdu_frames(&mpdu, &bssid, &our_mac).is_empty());

        // 2. FragAttacks CVE-2020-24588: A-MSDU with DA == AA:AA:03:00:00:00 MUST be dropped
        let mut amsdu = Vec::new();
        amsdu.extend_from_slice(&0x4288u16.to_le_bytes());
        amsdu.extend_from_slice(&0u16.to_le_bytes());
        amsdu.extend_from_slice(&our_mac);
        amsdu.extend_from_slice(&bssid);
        amsdu.extend_from_slice(&evil_src);
        amsdu.extend_from_slice(&0u16.to_le_bytes());
        amsdu.extend_from_slice(&0x0080u16.to_le_bytes()); // QoS A-MSDU bit set
        amsdu.extend_from_slice(&[0u8; 8]); // CCMP IV
        amsdu.extend_from_slice(&LLC_SNAP_HDR); // fake DA == LLC_SNAP_HDR
        amsdu.extend_from_slice(&evil_src);
        amsdu.extend_from_slice(&12u16.to_be_bytes());
        amsdu.extend_from_slice(&LLC_SNAP_HDR);
        amsdu.extend_from_slice(&0x0800u16.to_be_bytes());
        amsdu.extend_from_slice(b"evil");
        let mut mpdu2 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu2[0..2].copy_from_slice(&(amsdu.len() as u16).to_le_bytes());
        mpdu2[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu2.extend_from_slice(&amsdu);
        assert!(parse_rx_mpdu_frames(&mpdu2, &bssid, &our_mac).is_empty());

        // 3. EAPOL inside A-MSDU MUST be dropped
        let mut eapol_amsdu = amsdu.clone();
        eapol_amsdu[34..40].copy_from_slice(&our_mac); // legitimate DA
        eapol_amsdu[54..56].copy_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
        let mut mpdu3 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu3[0..2].copy_from_slice(&(eapol_amsdu.len() as u16).to_le_bytes());
        mpdu3[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu3.extend_from_slice(&eapol_amsdu);
        assert!(parse_rx_mpdu_frames(&mpdu3, &bssid, &our_mac).is_empty());

        // 4. Spoofed Deauth with Addr2 != BSSID MUST be dropped; unprotected Deauth has protected=false
        let mut deauth = build_deauth_frame(our_mac, evil_src, 7, 1);
        deauth[16..22].copy_from_slice(&bssid);
        let mut mpdu4 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu4[0..2].copy_from_slice(&(deauth.len() as u16).to_le_bytes());
        mpdu4.extend_from_slice(&deauth);
        assert!(parse_rx_mpdu_frame(&mpdu4, &bssid, &our_mac).is_none());

        let mut unprot_deauth = build_deauth_frame(our_mac, bssid, 7, 1);
        unprot_deauth[16..22].copy_from_slice(&bssid);
        let mut mpdu5 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu5[0..2].copy_from_slice(&(unprot_deauth.len() as u16).to_le_bytes());
        mpdu5.extend_from_slice(&unprot_deauth);
        match parse_rx_mpdu_frame(&mpdu5, &bssid, &our_mac).unwrap() {
            RxFrame::Deauth { protected, reason, .. } => {
                assert!(!protected);
                assert_eq!(reason, 7);
            }
            other => panic!("unexpected frame: {other:?}"),
        }
    }

    #[test]
    fn adversarial_ccmp_pn_replay_window_and_duplicate_rsn_ie_guard() {
        let mut rf = CcmpReplayFilter::new();

        // 1. 802.11w PMF Management frames: strictly monotonic PN (no reorder or replay!)
        assert!(rf.check_ucast_mgmt(10));
        assert!(!rf.check_ucast_mgmt(10)); // duplicate replay rejected
        assert!(!rf.check_ucast_mgmt(9));  // older PN rejected even within 64
        assert!(rf.check_ucast_mgmt(11));

        // 2. Unicast QoS Data (A-MPDU): allows out-of-order within 64, blocks duplicates & >63 stale
        assert!(rf.check_ucast_qos(0, 100));
        assert!(rf.check_ucast_qos(0, 98));  // valid out-of-order A-MPDU delivery
        assert!(!rf.check_ucast_qos(0, 98)); // replay of 98 rejected
        assert!(!rf.check_ucast_qos(0, 100)); // replay of 100 rejected
        assert!(!rf.check_ucast_qos(0, 36)); // 100 - 36 == 64 -> outside window, rejected
        assert!(rf.check_ucast_qos(0, 37));  // 100 - 37 == 63 -> edge of window, accepted
        assert!(!rf.check_ucast_qos(0, 37)); // replay rejected

        // 3. GTK multicast replay + authenticated Key RSC seeding (blocks pre-join replays!)
        assert!(rf.check_gtk(1, 5));
        assert!(!rf.check_gtk(1, 5));
        rf.seed_gtk(1, 50_000);
        assert!(!rf.check_gtk(1, 50_000)); // pn == rsc rejected
        assert!(!rf.check_gtk(1, 49_999)); // pn < rsc (even within 64) rejected!
        assert!(!rf.check_gtk(1, 1));      // old pre-join broadcast rejected!
        assert!(rf.check_gtk(1, 50_001));  // fresh post-join broadcast accepted!
        rf.seed_gtk(1, 0);
        assert!(rf.check_gtk(1, 1));       // fresh rotated key with RSC=0 starts cleanly

        // 3b. Hole196: reject multicast/broadcast A-MSDU, unicast under GTK (key_id=1), multicast under PTK (key_id=0)
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let src_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let ok_ccmp = IWL_RX_MPDU_STATUS_SEC_CCM | IWL_RX_MPDU_STATUS_MIC_OK;

        // Unicast Data encrypted with GTK key_id=1 (iv[3]=0x60) -> MUST BE DROPPED!
        let mut h196_ucast = Vec::new();
        h196_ucast.extend_from_slice(&0x4288u16.to_le_bytes());
        h196_ucast.extend_from_slice(&0u16.to_le_bytes());
        h196_ucast.extend_from_slice(&our_mac);
        h196_ucast.extend_from_slice(&bssid);
        h196_ucast.extend_from_slice(&src_mac);
        h196_ucast.extend_from_slice(&0u16.to_le_bytes());
        h196_ucast.extend_from_slice(&0u16.to_le_bytes());
        h196_ucast.extend_from_slice(&[1, 0, 0, 0x60, 0, 0, 0, 0]); // key_id = 1 (GTK)!
        h196_ucast.extend_from_slice(&LLC_SNAP_HDR);
        h196_ucast.extend_from_slice(&0x0806u16.to_be_bytes());
        h196_ucast.extend_from_slice(b"spoofed-arp");
        let mut mpdu_h1 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_h1[0..2].copy_from_slice(&(h196_ucast.len() as u16).to_le_bytes());
        mpdu_h1[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu_h1.extend_from_slice(&h196_ucast);
        assert!(parse_rx_mpdu_frames_checked(&mpdu_h1, &bssid, &our_mac, Some(&mut rf)).is_empty());

        // Multicast Data encrypted with PTK key_id=0 (iv[3]=0x20) -> MUST BE DROPPED!
        let mut h196_mcast = h196_ucast.clone();
        h196_mcast[4..10].copy_from_slice(&[0xff; 6]); // broadcast outer DA
        h196_mcast[29] = 0x20; // key_id = 0 (PTK)!
        let mut mpdu_h2 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_h2[0..2].copy_from_slice(&(h196_mcast.len() as u16).to_le_bytes());
        mpdu_h2[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu_h2.extend_from_slice(&h196_mcast);
        assert!(parse_rx_mpdu_frames_checked(&mpdu_h2, &bssid, &our_mac, Some(&mut rf)).is_empty());

        // Broadcast A-MSDU with inner unicast subframe -> MUST BE DROPPED!
        let mut bcast_amsdu = Vec::new();
        bcast_amsdu.extend_from_slice(&0x4288u16.to_le_bytes());
        bcast_amsdu.extend_from_slice(&0u16.to_le_bytes());
        bcast_amsdu.extend_from_slice(&[0xff; 6]); // broadcast outer DA
        bcast_amsdu.extend_from_slice(&bssid);
        bcast_amsdu.extend_from_slice(&src_mac);
        bcast_amsdu.extend_from_slice(&0u16.to_le_bytes());
        bcast_amsdu.extend_from_slice(&0x0080u16.to_le_bytes()); // A-MSDU bit set
        bcast_amsdu.extend_from_slice(&[2, 0, 0, 0x60, 0, 0, 0, 0]); // GTK key_id=1
        bcast_amsdu.extend_from_slice(&our_mac); // inner unicast DA!
        bcast_amsdu.extend_from_slice(&src_mac);
        bcast_amsdu.extend_from_slice(&12u16.to_be_bytes());
        bcast_amsdu.extend_from_slice(&LLC_SNAP_HDR);
        bcast_amsdu.extend_from_slice(&0x0800u16.to_be_bytes());
        bcast_amsdu.extend_from_slice(b"evil");
        let mut mpdu_h3 = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_h3[0..2].copy_from_slice(&(bcast_amsdu.len() as u16).to_le_bytes());
        mpdu_h3[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu_h3.extend_from_slice(&bcast_amsdu);
        assert!(parse_rx_mpdu_frames_checked(&mpdu_h3, &bssid, &our_mac, Some(&mut rf)).is_empty());

        // 4. Duplicate RSN IE in Beacon: only FIRST RSN IE is parsed (no parser differential)
        let mut beacon = vec![0u8; 36];
        beacon[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        beacon[10..16].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        beacon[16..22].copy_from_slice(&[0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01]);
        beacon[32..34].copy_from_slice(&100u16.to_le_bytes());
        beacon[34..36].copy_from_slice(&0x0011u16.to_le_bytes());
        beacon.extend_from_slice(&[0, 4, b'T', b'e', b's', b't']);
        // First RSN IE: WPA3-SAE only
        let rsn_sae = [
            48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0xc0, 0,
        ];
        // Second (injected) RSN IE: WPA2-PSK
        let rsn_psk = [
            48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 2, 0, 0,
        ];
        beacon.extend_from_slice(&rsn_sae);
        beacon.extend_from_slice(&rsn_psk);
        let ap = parse_80211_beacon_or_probe_resp(&beacon, 40, -40).unwrap();
        assert_eq!(ap.security, WifiSecurity::Wpa3Sae);
        assert_eq!(ap.rsn_ie_raw, rsn_sae);

        // 5. Terminal escape sanitization in SSID display
        assert_eq!(sanitize_ssid_display("Evil\x1b[2JAP\n"), "Evil?[2JAP?");

        // 6. Broadcast/multicast EAPOL MUST be dropped (IEEE 802.11i: EAPOL is strictly unicast)
        let mut bcast_eapol = Vec::new();
        bcast_eapol.extend_from_slice(&0x0208u16.to_le_bytes()); // FromDS Data (unencrypted)
        bcast_eapol.extend_from_slice(&0u16.to_le_bytes());
        bcast_eapol.extend_from_slice(&[0xff; 6]); // broadcast DA
        bcast_eapol.extend_from_slice(&bssid);
        bcast_eapol.extend_from_slice(&bssid);
        bcast_eapol.extend_from_slice(&0u16.to_le_bytes());
        bcast_eapol.extend_from_slice(&LLC_SNAP_HDR);
        bcast_eapol.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
        bcast_eapol.extend_from_slice(&[0u8; 99]);
        let mut mpdu_be = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_be[0..2].copy_from_slice(&(bcast_eapol.len() as u16).to_le_bytes());
        mpdu_be.extend_from_slice(&bcast_eapol);
        assert!(parse_rx_mpdu_frame(&mpdu_be, &bssid, &our_mac).is_none());

        // 7. Weak/TKIP-only RSN IE must NOT be classified as Wpa2Psk
        let mut weak_bcn = vec![0u8; 36];
        weak_bcn[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        weak_bcn[10..16].copy_from_slice(&bssid);
        weak_bcn[16..22].copy_from_slice(&bssid);
        weak_bcn[32..34].copy_from_slice(&100u16.to_le_bytes());
        weak_bcn[34..36].copy_from_slice(&0x0011u16.to_le_bytes());
        weak_bcn.extend_from_slice(&[0, 4, b'T', b'k', b'i', b'p']);
        // RSN with Group=TKIP(2), Pairwise=TKIP(2), AKM=PSK(2) -> must NOT qualify as Wpa2Psk
        let rsn_tkip = [
            48, 20, 1, 0, 0, 0x0f, 0xac, 2, 1, 0, 0, 0x0f, 0xac, 2, 1, 0, 0, 0x0f, 0xac, 2, 0, 0,
        ];
        weak_bcn.extend_from_slice(&rsn_tkip);
        let weak_ap = parse_80211_beacon_or_probe_resp(&weak_bcn, 6, -40).unwrap();
        assert_eq!(weak_ap.security, WifiSecurity::Wpa);
    }

    #[test]
    fn adversarial_pass6_blocks_mgmt_frags_bad_extiv_bad_bssid_and_parses_htc_offset() {
        let bssid = [0xcc, 0x19, 0xa8, 0x94, 0x57, 0x81];
        let our_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let src_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let ok_ccmp = IWL_RX_MPDU_STATUS_SEC_CCM | IWL_RX_MPDU_STATUS_MIC_OK;

        // 1. Fragmented Management frame (MoreFrags=1) MUST be rejected
        let mut frag_deauth = build_deauth_frame(our_mac, bssid, 7, 1);
        let fc = u16::from_le_bytes([frag_deauth[0], frag_deauth[1]]) | IEEE80211_FCTL_MOREFRAGS;
        frag_deauth[0..2].copy_from_slice(&fc.to_le_bytes());
        frag_deauth[16..22].copy_from_slice(&bssid);
        let mut mpdu_f = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_f[0..2].copy_from_slice(&(frag_deauth.len() as u16).to_le_bytes());
        mpdu_f.extend_from_slice(&frag_deauth);
        assert!(parse_rx_mpdu_frame(&mpdu_f, &bssid, &our_mac).is_none());

        // 2. Wi-Fi 6 +HTC (Order=1, 0x8000) QoS Data frame: 4B HTC precedes 8B CCMP IV
        let mut htc_frame = Vec::new();
        htc_frame.extend_from_slice(&(0x4288u16 | IEEE80211_FCTL_ORDER).to_le_bytes());
        htc_frame.extend_from_slice(&0u16.to_le_bytes());
        htc_frame.extend_from_slice(&our_mac);
        htc_frame.extend_from_slice(&bssid);
        htc_frame.extend_from_slice(&src_mac);
        htc_frame.extend_from_slice(&0u16.to_le_bytes());
        htc_frame.extend_from_slice(&0u16.to_le_bytes()); // QoS Ctrl
        htc_frame.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // 4-byte +HTC Control field!
        htc_frame.extend_from_slice(&[0x07, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00]); // CCMP IV (PN=7, key_id=0, ExtIV=1)
        htc_frame.extend_from_slice(&LLC_SNAP_HDR);
        htc_frame.extend_from_slice(&0x0800u16.to_be_bytes());
        htc_frame.extend_from_slice(b"wifi6-htc-ok");
        let mut mpdu_htc = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_htc[0..2].copy_from_slice(&(htc_frame.len() as u16).to_le_bytes());
        mpdu_htc[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu_htc.extend_from_slice(&htc_frame);
        let mut rf = CcmpReplayFilter::new();
        let parsed = parse_rx_mpdu_frames_checked(&mpdu_htc, &bssid, &our_mac, Some(&mut rf));
        assert_eq!(parsed.len(), 1);
        match &parsed[0] {
            RxFrame::Data { payload, protected, .. } => {
                assert!(*protected);
                assert_eq!(payload, b"wifi6-htc-ok");
            }
            other => panic!("unexpected: {other:?}"),
        }
        // Replay of the exact same +HTC frame (PN=7) MUST be blocked!
        assert!(parse_rx_mpdu_frames_checked(&mpdu_htc, &bssid, &our_mac, Some(&mut rf)).is_empty());

        // 3. CCMP IV with ExtIV=0 (iv[3]=0x00 instead of 0x20) MUST be rejected
        let mut bad_iv = htc_frame.clone();
        bad_iv[33] = 0x00; // clear ExtIV bit
        let mut mpdu_bad_iv = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_bad_iv[0..2].copy_from_slice(&(bad_iv.len() as u16).to_le_bytes());
        mpdu_bad_iv[12..16].copy_from_slice(&ok_ccmp.to_le_bytes());
        mpdu_bad_iv.extend_from_slice(&bad_iv);
        assert!(parse_rx_mpdu_frames(&mpdu_bad_iv, &bssid, &our_mac).is_empty());

        // 4. Beacon with multicast BSSID or mismatched Addr2 != BSSID MUST be rejected
        let mut bad_bcn = vec![0u8; 36];
        bad_bcn[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        bad_bcn[10..16].copy_from_slice(&[0x01, 0x22, 0x33, 0x44, 0x55, 0x66]); // multicast!
        bad_bcn[16..22].copy_from_slice(&[0x01, 0x22, 0x33, 0x44, 0x55, 0x66]);
        assert!(parse_80211_beacon_or_probe_resp(&bad_bcn, 36, -40).is_none());

        // 5. Rogue WPA3-SAE Beacon with MFPC=0 (rsn_cap=0x0000) MUST NOT qualify as Wpa3Sae!
        let mut no_pmf_sae = vec![0u8; 36];
        no_pmf_sae[0..2].copy_from_slice(&0x0080u16.to_le_bytes());
        no_pmf_sae[10..16].copy_from_slice(&bssid);
        no_pmf_sae[16..22].copy_from_slice(&bssid);
        no_pmf_sae[32..34].copy_from_slice(&100u16.to_le_bytes());
        no_pmf_sae[34..36].copy_from_slice(&0x0011u16.to_le_bytes());
        no_pmf_sae.extend_from_slice(&[0, 5, b'R', b'o', b'g', b'u', b'e']);
        let rsn_no_pmf = [
            48, 20, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 8, 0x00, 0x00,
        ];
        no_pmf_sae.extend_from_slice(&rsn_no_pmf);
        let parsed_rogue = parse_80211_beacon_or_probe_resp(&no_pmf_sae, 40, -35).unwrap();
        assert_eq!(parsed_rogue.security, WifiSecurity::Wpa);

        // 6. Short QoS A-MSDU descriptor (mpdu_len=24 with MFLG2_AMSDU) MUST NOT panic!
        let mut short_qos = vec![0u8; IWL_RX_DESC_SIZE_V1 + 24];
        short_qos[0..2].copy_from_slice(&24u16.to_le_bytes());
        short_qos[3] = IWL_RX_MPDU_MFLG2_AMSDU;
        short_qos[IWL_RX_DESC_SIZE_V1..IWL_RX_DESC_SIZE_V1 + 2].copy_from_slice(&0x0288u16.to_le_bytes());
        assert!(parse_rx_mpdu_frames(&short_qos, &bssid, &our_mac).is_empty());

        // 7. 802.11w SA Query Request / Response build & parse roundtrip
        let mut saq_req = build_sa_query_request(our_mac, bssid, [0x12, 0x34], 5);
        saq_req[16..22].copy_from_slice(&bssid);
        let mut mpdu_saq = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_saq[0..2].copy_from_slice(&(saq_req.len() as u16).to_le_bytes());
        mpdu_saq.extend_from_slice(&saq_req);
        match parse_rx_mpdu_frame(&mpdu_saq, &bssid, &our_mac).unwrap() {
            RxFrame::SaQueryReq { transaction_id, .. } => assert_eq!(transaction_id, [0x12, 0x34]),
            other => panic!("expected SaQueryReq, got {other:?}"),
        }

        // 8. EAPOL with SA != BSSID MUST be dropped
        let mut bad_sa_eapol = Vec::new();
        bad_sa_eapol.extend_from_slice(&0x0208u16.to_le_bytes());
        bad_sa_eapol.extend_from_slice(&0u16.to_le_bytes());
        bad_sa_eapol.extend_from_slice(&our_mac);
        bad_sa_eapol.extend_from_slice(&bssid);
        bad_sa_eapol.extend_from_slice(&src_mac); // NOT bssid!
        bad_sa_eapol.extend_from_slice(&0u16.to_le_bytes());
        bad_sa_eapol.extend_from_slice(&LLC_SNAP_HDR);
        bad_sa_eapol.extend_from_slice(&ETHERTYPE_EAPOL.to_be_bytes());
        bad_sa_eapol.extend_from_slice(&[0u8; 99]);
        let mut mpdu_eap = vec![0u8; IWL_RX_DESC_SIZE_V1];
        mpdu_eap[0..2].copy_from_slice(&(bad_sa_eapol.len() as u16).to_le_bytes());
        mpdu_eap.extend_from_slice(&bad_sa_eapol);
        assert!(parse_rx_mpdu_frame(&mpdu_eap, &bssid, &our_mac).is_none());

        // 9. Strict monotonic GTK & non-QoS PN (no reorder/delay accepted!)
        let mut rf_strict = CcmpReplayFilter::new();
        assert!(rf_strict.check_gtk(1, 20));
        assert!(!rf_strict.check_gtk(1, 19));
        assert!(rf_strict.check_ucast_non_qos(20));
        assert!(!rf_strict.check_ucast_non_qos(19));

        // 10. BiDi override Unicode characters sanitized in SSID display
        assert_eq!(sanitize_ssid_display("Safe\u{202E}AP"), "Safe?AP");

        // 11. Per-SSID locally-administered randomized MAC + L2/ARP/DHCPv4/NDP translator
        let laa = generate_random_laa_mac();
        assert_eq!(laa[0] & 0x03, 0x02, "must be unicast + locally administered");
        let tap_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let ota_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];

        // ARP TX rewrites SHA; ARP RX rewrites THA + dst
        let mut arp = vec![0u8; 28];
        arp[0..2].copy_from_slice(&1u16.to_be_bytes());
        arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
        arp[4] = 6;
        arp[5] = 4;
        arp[8..14].copy_from_slice(&tap_mac);
        let arp_ota = translate_tx_mac_for_ota(0x0806, &arp, tap_mac, ota_mac);
        assert_eq!(&arp_ota[8..14], &ota_mac);

        let mut arp_reply = vec![0u8; 28];
        arp_reply[4] = 6;
        arp_reply[5] = 4;
        arp_reply[18..24].copy_from_slice(&ota_mac);
        let (rx_dst, arp_tap) = translate_rx_mac_for_tap(ota_mac, 0x0806, &arp_reply, tap_mac, ota_mac);
        assert_eq!(rx_dst, tap_mac);
        assert_eq!(&arp_tap[18..24], &tap_mac);

        // DHCPv4 TX rewrites BOOTP chaddr + Option 61 client-id and clears UDP checksum
        let mut dhcp_ip = vec![0u8; 20 + 8 + 252];
        dhcp_ip[0] = 0x45;
        dhcp_ip[9] = 17; // UDP
        dhcp_ip[20..22].copy_from_slice(&68u16.to_be_bytes());
        dhcp_ip[22..24].copy_from_slice(&67u16.to_be_bytes());
        dhcp_ip[26..28].copy_from_slice(&0x1234u16.to_be_bytes()); // non-zero csum
        let bo = 28;
        dhcp_ip[bo + 28..bo + 34].copy_from_slice(&tap_mac);
        dhcp_ip[bo + 236..bo + 240].copy_from_slice(&[99, 130, 83, 99]); // DHCP magic
        dhcp_ip[bo + 240] = 61; // Client-ID
        dhcp_ip[bo + 241] = 7;
        dhcp_ip[bo + 242] = 1;
        dhcp_ip[bo + 243..bo + 249].copy_from_slice(&tap_mac);
        dhcp_ip[bo + 249] = 255;
        let dhcp_ota = translate_tx_mac_for_ota(0x0800, &dhcp_ip, tap_mac, ota_mac);
        assert_eq!(&dhcp_ota[bo + 28..bo + 34], &ota_mac);
        assert_eq!(&dhcp_ota[bo + 243..bo + 249], &ota_mac);
        assert_eq!(&dhcp_ota[26..28], &[0, 0]);
    }
}

/// Generate a cryptographically random locally-administered unicast MAC address (RFC 7042 / IEEE 802).
pub fn generate_random_laa_mac() -> [u8; 6] {
    use rand::RngCore;
    let mut mac = [0u8; 6];
    loop {
        rand::rngs::OsRng.fill_bytes(&mut mac);
        mac[0] = (mac[0] & 0xfe) | 0x02; // unicast (bit 0 = 0), locally administered (bit 1 = 1)
        if mac != [0x02, 0, 0, 0, 0, 0] {
            return mac;
        }
    }
}

/// Parse a `xx:xx:xx:xx:xx:xx` MAC string into 6 bytes.
pub fn parse_mac_str(s: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let parts: Vec<&str> = s.trim().split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    for (i, p) in parts.iter().enumerate() {
        if p.len() != 2 {
            return None;
        }
        out[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(out)
}

fn icmpv6_checksum(src: &[u8], dst: &[u8], icmp: &[u8]) -> u16 {
    fn sum_words(bytes: &[u8]) -> u32 {
        let mut s = 0u32;
        let mut i = 0;
        while i + 1 < bytes.len() {
            s += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
            i += 2;
        }
        if i < bytes.len() {
            s += (bytes[i] as u32) << 8;
        }
        s
    }
    let len = icmp.len() as u32;
    let mut sum = sum_words(src)
        + sum_words(dst)
        + ((len >> 16) & 0xffff)
        + (len & 0xffff)
        + 58u32
        + sum_words(icmp);
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn rewrite_ndp_lladdr(ip6: &mut [u8], from_mac: [u8; 6], to_mac: [u8; 6]) {
    if ip6.len() < 48 || (ip6[0] >> 4) != 6 || ip6[6] != 58 {
        return;
    }
    let payload_len = u16::from_be_bytes([ip6[4], ip6[5]]) as usize;
    let icmp_end = 40usize.saturating_add(payload_len);
    if payload_len < 8 || icmp_end > ip6.len() {
        return;
    }
    let icmp_type = ip6[40];
    let opt_start = match icmp_type {
        133 => 48, // Router Solicitation (8-byte header)
        135 | 136 => 64, // Neighbor Solicitation / Advertisement (24-byte header)
        _ => return,
    };
    if icmp_end < opt_start {
        return;
    }
    let mut changed = false;
    let mut off = opt_start;
    while off + 2 <= icmp_end {
        let opt_type = ip6[off];
        let opt_units = ip6[off + 1] as usize;
        if opt_units == 0 {
            break;
        }
        let opt_len = opt_units * 8;
        if off + opt_len > icmp_end {
            break;
        }
        if (opt_type == 1 || opt_type == 2) && opt_len >= 8 && ip6[off + 2..off + 8] == from_mac {
            ip6[off + 2..off + 8].copy_from_slice(&to_mac);
            changed = true;
        }
        off += opt_len;
    }
    if changed {
        ip6[42] = 0;
        ip6[43] = 0;
        let csum = icmpv6_checksum(&ip6[8..24], &ip6[24..40], &ip6[40..icmp_end]);
        ip6[42..44].copy_from_slice(&csum.to_be_bytes());
    }
}

/// Rewrite embedded L2 hardware addresses inside ARP, DHCPv4, and IPv6 NDP payloads on TAP -> OTA TX
/// when per-SSID MAC randomization is active (`tap_mac != ota_mac`), keeping `nexum-wifi` zero-cap!
pub fn translate_tx_mac_for_ota(
    ethertype: u16,
    payload: &[u8],
    tap_mac: [u8; 6],
    ota_mac: [u8; 6],
) -> Vec<u8> {
    let mut out = payload.to_vec();
    if tap_mac == ota_mac {
        return out;
    }
    match ethertype {
        0x0806 => {
            // ARP: hlen=6, plen=4, SHA at 8..14
            if out.len() >= 28 && out[4] == 6 && out[5] == 4 && out[8..14] == tap_mac {
                out[8..14].copy_from_slice(&ota_mac);
            }
        }
        0x0800 => {
            // IPv4 UDP 68 -> 67 (DHCPv4): rewrite BOOTP chaddr + Option 61 client-id
            if out.len() >= 28 && (out[0] >> 4) == 4 && out[9] == 17 {
                let ihl = ((out[0] & 0x0f) as usize) * 4;
                if ihl >= 20 && out.len() >= ihl + 8 + 240 {
                    let sport = u16::from_be_bytes([out[ihl], out[ihl + 1]]);
                    let dport = u16::from_be_bytes([out[ihl + 2], out[ihl + 3]]);
                    if sport == 68 && dport == 67 {
                        let bo = ihl + 8;
                        let mut changed = false;
                        if out[bo + 28..bo + 34] == tap_mac {
                            out[bo + 28..bo + 34].copy_from_slice(&ota_mac);
                            changed = true;
                        }
                        if out[bo + 236..bo + 240] == [99, 130, 83, 99] {
                            let mut pos = bo + 240;
                            while pos < out.len() {
                                let code = out[pos];
                                if code == 255 {
                                    break;
                                }
                                if code == 0 {
                                    pos += 1;
                                    continue;
                                }
                                if pos + 2 > out.len() {
                                    break;
                                }
                                let olen = out[pos + 1] as usize;
                                if pos + 2 + olen > out.len() {
                                    break;
                                }
                                if code == 61
                                    && olen == 7
                                    && out[pos + 2] == 1
                                    && out[pos + 3..pos + 9] == tap_mac
                                {
                                    out[pos + 3..pos + 9].copy_from_slice(&ota_mac);
                                    changed = true;
                                }
                                pos += 2 + olen;
                            }
                        }
                        if changed {
                            // IPv4 UDP checksum 0 = disabled (RFC 768)
                            out[ihl + 6] = 0;
                            out[ihl + 7] = 0;
                        }
                    }
                }
            }
        }
        0x86dd => {
            rewrite_ndp_lladdr(&mut out, tap_mac, ota_mac);
        }
        _ => {}
    }
    out
}

/// Reverse-translate destination MAC and embedded ARP/DHCPv4/NDP addresses on OTA -> TAP RX
/// when per-SSID MAC randomization is active (`tap_mac != ota_mac`).
pub fn translate_rx_mac_for_tap(
    dst: [u8; 6],
    ethertype: u16,
    payload: &[u8],
    tap_mac: [u8; 6],
    ota_mac: [u8; 6],
) -> ([u8; 6], Vec<u8>) {
    if tap_mac == ota_mac {
        return (dst, payload.to_vec());
    }
    let rx_dst = if dst == ota_mac { tap_mac } else { dst };
    let mut out = payload.to_vec();
    match ethertype {
        0x0806 => {
            if out.len() >= 28 && out[4] == 6 && out[5] == 4 && out[18..24] == ota_mac {
                out[18..24].copy_from_slice(&tap_mac);
            }
        }
        0x0800 => {
            if out.len() >= 28 && (out[0] >> 4) == 4 && out[9] == 17 {
                let ihl = ((out[0] & 0x0f) as usize) * 4;
                if ihl >= 20 && out.len() >= ihl + 8 + 34 {
                    let sport = u16::from_be_bytes([out[ihl], out[ihl + 1]]);
                    let dport = u16::from_be_bytes([out[ihl + 2], out[ihl + 3]]);
                    if sport == 67 && dport == 68 {
                        let bo = ihl + 8;
                        if out[bo + 28..bo + 34] == ota_mac {
                            out[bo + 28..bo + 34].copy_from_slice(&tap_mac);
                            out[ihl + 6] = 0;
                            out[ihl + 7] = 0;
                        }
                    }
                }
            }
        }
        0x86dd => {
            rewrite_ndp_lladdr(&mut out, ota_mac, tap_mac);
        }
        _ => {}
    }
    (rx_dst, out)
}
