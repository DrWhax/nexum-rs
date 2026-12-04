//! Pure-Rust Intel `iwlmvm` Host Command protocol layer for AX201 (`QuZ-a0-hr-b0-77`).
//!
//! Implements:
//! - Unified firmware initialization (`INIT_EXTENDED_CFG_CMD`, `NVM_ACCESS_COMPLETE`, `INIT_COMPLETE_NOTIF`)
//! - `NVM_GET_INFO` (SKU capabilities, 2.4/5 GHz, 11ax, TX/RX antenna chains)
//! - `SCAN_CFG_CMD` (API v5) + `SCAN_REQ_UMAC` (API v15/v17) passive & active Wi-Fi scanning
//! - Live 802.11 Beacon / Probe Response collection via `REPLY_RX_MPDU_CMD`

use crate::csr::{
    MSIX_FH_INT_CAUSES_Q0, MSIX_HW_INT_CAUSES_REG_ALIVE, MSIX_HW_INT_CAUSES_REG_RF_KILL,
    MSIX_HW_INT_CAUSES_REG_SW_ERR, NicRegs,
};
use crate::ieee80211::{ScannedAp, parse_rx_mpdu_scan_frame};
use crate::ring::{Gen2DmaState, INIT_COMPLETE_NOTIF, REPLY_RX_MPDU_CMD, RxPacket};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, VecDeque};
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, trace, warn};

// Command groups
pub const LEGACY_GROUP: u8 = 0x00;
pub const LONG_GROUP: u8 = 0x01;
pub const SYSTEM_GROUP: u8 = 0x02;
pub const MAC_CONF_GROUP: u8 = 0x03;
pub const DATA_PATH_GROUP: u8 = 0x05;
pub const REGULATORY_AND_NVM_GROUP: u8 = 0x0c;

// System group commands
const INIT_EXTENDED_CFG_CMD: u8 = 0x03;

// MAC_CONF_GROUP commands & notifications (`fw/api/mac-cfg.h`)
const SESSION_PROTECTION_CMD: u8 = 0x05;
const SESSION_PROTECTION_NOTIF: u8 = 0xfb;
const SESSION_PROTECT_CONF_ASSOC: u32 = 0;

// DATA_PATH_GROUP commands & notifications (`fw/api/datapath.h`)
const STA_HE_CTXT_CMD: u8 = 0x07;
const RLC_CONFIG_CMD: u8 = 0x08;
const TLC_MNG_CONFIG_CMD: u8 = 0x0f;
const RX_BAID_ALLOCATION_CONFIG_CMD: u8 = 0x16;
pub const TLC_MNG_UPDATE_NOTIF: u8 = 0xf7;

const STA_CTXT_HE_BSS_COLOR_DIS: u32 = 1 << 5;
const STA_CTXT_HE_32BIT_BA_BITMAP: u32 = 1 << 7;
const STA_CTXT_HE_ACK_ENABLED: u32 = 1 << 11;
const IWL_HE_HTC_SUPPORT: u32 = 1 << 0;

const IWL_RX_BAID_ACTION_ADD: u32 = 0;
const IWL_RX_BAID_ACTION_REMOVE: u32 = 2;
const IWL_RX_REORDER_DATA_INVALID_BAID: u32 = 0x7f;

// Regulatory & NVM group commands
const NVM_ACCESS_COMPLETE: u8 = 0x00;
const NVM_GET_INFO: u8 = 0x02;

// Legacy / Long-group commands (`LONG_GROUP = 0x01` on Gen2)
const PHY_CONTEXT_CMD: u8 = 0x08;
const SCAN_CFG_CMD: u8 = 0x0c;
const SCAN_REQ_UMAC: u8 = 0x0d;
const SCAN_COMPLETE_UMAC: u8 = 0x0f;
const ADD_STA_KEY: u8 = 0x17;
const ADD_STA: u8 = 0x18;
const MAC_CONTEXT_CMD: u8 = 0x28;
const BINDING_CONTEXT_CMD: u8 = 0x2b;
const TIME_QUOTA_CMD: u8 = 0x2c;
const POWER_TABLE_CMD: u8 = 0x77;
const TX_ANT_CONFIGURATION_CMD: u8 = 0x98;
const BT_CONFIG: u8 = 0x9b;
pub const MISSED_BEACONS_NOTIFICATION: u8 = 0xa2;
const SCAN_ITERATION_COMPLETE_UMAC: u8 = 0xb5;
pub const BA_NOTIF: u8 = 0xc5;
const MCC_UPDATE_CMD: u8 = 0xc8;
const MCAST_FILTER_CMD: u8 = 0xd0;

// Context management constants (`fw/api/context.h`)
const FW_CTXT_ACTION_ADD: u32 = 1;
const FW_CTXT_ACTION_MODIFY: u32 = 2;
const FW_CTXT_ACTION_REMOVE: u32 = 3;
const FW_CTXT_INVALID: u32 = 0xffff_ffff;
const fn fw_id_and_color(id: u32, color: u32) -> u32 {
    (id & 0xff) | ((color & 0xff) << 8)
}

// MAC / STA / Key / TLC flags
const FW_MAC_TYPE_BSS_STA: u32 = 5;
const MAC_FILTER_ACCEPT_GRP: u32 = 1 << 2;
const MAC_QOS_FLG_UPDATE_EDCA: u32 = 1 << 0;
const IWL_MVM_MAX_QUOTA: u32 = 128;

const IWL_STA_LINK: u8 = 0;
const ADD_STA_SUCCESS: u8 = 0x01;
const STA_MODIFY_TID_DISABLE_TX: u8 = 1 << 1;

const STA_FLG_RTS_MIMO_PROT: u32 = 1 << 17;
const STA_FLG_MAX_AGG_SIZE_256K: u32 = 5 << 19;
const STA_FLG_MAX_AGG_SIZE_MSK: u32 = 0xf << 19;
const STA_FLG_AGG_MPDU_DENS_4US: u32 = 5 << 23;
const STA_FLG_AGG_MPDU_DENS_MSK: u32 = 0x7 << 23;
const STA_FLG_FAT_EN_20MHZ: u32 = 0 << 26;
const STA_FLG_FAT_EN_40MHZ: u32 = 1 << 26;
const STA_FLG_FAT_EN_80MHZ: u32 = 2 << 26;
const STA_FLG_FAT_EN_160MHZ: u32 = 3 << 26;
const STA_FLG_FAT_EN_MSK: u32 = 0x3 << 26;
const STA_FLG_MIMO_EN_MIMO2: u32 = 1 << 28;
const STA_FLG_MIMO_EN_MSK: u32 = 0x3 << 28;

const IWL_TLC_MNG_MODE_NON_HT: u8 = 0;
const IWL_TLC_MNG_MODE_HT: u8 = 1;
const IWL_TLC_MNG_MODE_VHT: u8 = 2;
const IWL_TLC_MNG_MODE_HE: u8 = 3;
const IWL_TLC_MNG_CFG_FLAGS_STBC_MSK: u16 = 1 << 0;
const IWL_TLC_MNG_CFG_FLAGS_LDPC_MSK: u16 = 1 << 1;

const STA_KEY_FLG_CCM: u16 = 2;
const STA_KEY_FLG_WEP_KEY_MAP: u16 = 1 << 3;
const STA_KEY_FLG_KEYID_POS: u16 = 8;
const STA_KEY_MULTICAST: u16 = 1 << 14;
const STA_KEY_MFP: u16 = 1 << 15;

// Scan UMAC v15/v17 constants (verified against QuZ-a0-hr-b0-77.ucode)
const SCAN_MAX_NUM_CHANS_V3: usize = 67;
const IWL_MAX_SCHED_SCAN_PLANS: usize = 2;
const PROBE_OPTION_MAX: usize = 20;
const SCAN_SHORT_SSID_MAX_SIZE: usize = 8;
const SCAN_BSSID_MAX_SIZE: usize = 16;
const SCAN_OFFLOAD_PROBE_REQ_SIZE: usize = 512;
const IWL_SCAN_PRIORITY_EXT_6: u32 = 6; // High priority foreground scan

// Intel PHY band IDs (from fw/api/phy-ctxt.h: 5 GHz = 0, 2.4 GHz = 1!)
const PHY_BAND_5: u8 = 0;
const PHY_BAND_24: u8 = 1;

// `enum iwl_umac_scan_general_flags_v2` (from fw/api/scan.h)
const IWL_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL: u16 = 1 << 1;
const IWL_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE: u16 = 1 << 2;
const IWL_UMAC_SCAN_GEN_FLAGS_V2_USE_ALL_RX_CHAINS: u16 = 1 << 6;
const IWL_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE: u16 = 1 << 11;

// Standard 2.4 GHz (band 0) + 5 GHz (band 1) non-DFS & common channels
const SCAN_CHANNELS_2G: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13];
const SCAN_CHANNELS_5G: &[u8] = &[
    36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 149,
    153, 157, 161, 165,
];

#[derive(Debug, Clone)]
pub struct NvmInfo {
    pub flags: u32,
    pub nvm_version: u16,
    pub board_type: u8,
    pub n_hw_addrs: u8,
    pub mac_sku_flags: u32,
    pub tx_chains: u32,
    pub rx_chains: u32,
}

impl NvmInfo {
    pub fn parse(payload: &[u8]) -> Result<Self> {
        // general (8B) + mac_sku (4B) + phy_sku (8B) = 20 bytes minimum
        if payload.len() < 20 {
            bail!(
                "NVM_GET_INFO response too short ({} bytes, need >= 20)",
                payload.len()
            );
        }
        Ok(Self {
            flags: u32::from_le_bytes(payload[0..4].try_into().unwrap()),
            nvm_version: u16::from_le_bytes(payload[4..6].try_into().unwrap()),
            board_type: payload[6],
            n_hw_addrs: payload[7],
            mac_sku_flags: u32::from_le_bytes(payload[8..12].try_into().unwrap()),
            tx_chains: u32::from_le_bytes(payload[12..16].try_into().unwrap()),
            rx_chains: u32::from_le_bytes(payload[16..20].try_into().unwrap()),
        })
    }

    pub fn band_2g(&self) -> bool {
        (self.mac_sku_flags & (1 << 0)) != 0
    }
    pub fn band_5g(&self) -> bool {
        (self.mac_sku_flags & (1 << 1)) != 0
    }
    pub fn wifi6_11ax(&self) -> bool {
        (self.mac_sku_flags & (1 << 4)) != 0
    }
}

/// `struct iwl_scan_config` (API v5, 12 bytes)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanConfigV5 {
    enable_cam_mode: u8,
    enable_promiscuous_mode: u8,
    bcast_sta_id: u8,
    reserved: u8,
    tx_chains: u32,
    rx_chains: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanGeneralParamsV11 {
    flags: u16,
    reserved: u8,
    scan_start_mac_or_link_id: u8,
    active_dwell: [u8; 2],
    adwell_default_2g: u8,
    adwell_default_5g: u8,
    adwell_default_social_chn: u8,
    flags2: u8,
    adwell_max_budget: u16,
    max_out_of_time: [u32; 2],
    suspend_time: [u32; 2],
    scan_priority: u32,
    passive_dwell: [u8; 2],
    num_of_fragments: [u8; 2],
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanChannelCfgUmac {
    flags: u32,
    channel_num: u8,
    /// For scan API v14..v16 (`QuZ-77` is v15): `v2.band` (`PHY_BAND_5 = 0`, `PHY_BAND_24 = 1`).
    band: u8,
    iter_count: u8,
    iter_interval: u8,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlScanChannelParamsV7 {
    flags: u8,
    count: u8,
    n_aps_override: [u8; 2],
    channel_config: [IwlScanChannelCfgUmac; SCAN_MAX_NUM_CHANS_V3],
}

impl Default for IwlScanChannelParamsV7 {
    fn default() -> Self {
        Self {
            flags: 0,
            count: 0,
            n_aps_override: [0; 2],
            channel_config: [IwlScanChannelCfgUmac::default(); SCAN_MAX_NUM_CHANS_V3],
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanUmacSchedule {
    interval: u16,
    iter_count: u8,
    reserved: u8,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanPeriodicParamsV1 {
    schedule: [IwlScanUmacSchedule; IWL_MAX_SCHED_SCAN_PLANS],
    delay: u16,
    reserved: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanProbeSegment {
    offset: u16,
    len: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlScanProbeReq {
    mac_header: IwlScanProbeSegment,
    band_data: [IwlScanProbeSegment; 3],
    common_data: IwlScanProbeSegment,
    buf: [u8; SCAN_OFFLOAD_PROBE_REQ_SIZE],
}

impl Default for IwlScanProbeReq {
    fn default() -> Self {
        Self {
            mac_header: Default::default(),
            band_data: [Default::default(); 3],
            common_data: Default::default(),
            buf: [0u8; SCAN_OFFLOAD_PROBE_REQ_SIZE],
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlSsidIe {
    id: u8,
    len: u8,
    ssid: [u8; 32],
}

impl Default for IwlSsidIe {
    fn default() -> Self {
        Self {
            id: 0,
            len: 0,
            ssid: [0u8; 32],
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlScanProbeParamsV4 {
    preq: IwlScanProbeReq,
    short_ssid_num: u8,
    bssid_num: u8,
    reserved: u16,
    direct_scan: [IwlSsidIe; PROBE_OPTION_MAX],
    short_ssid: [u32; SCAN_SHORT_SSID_MAX_SIZE],
    bssid_array: [[u8; 6]; SCAN_BSSID_MAX_SIZE],
}

impl Default for IwlScanProbeParamsV4 {
    fn default() -> Self {
        Self {
            preq: Default::default(),
            short_ssid_num: 0,
            bssid_num: 0,
            reserved: 0,
            direct_scan: [IwlSsidIe::default(); PROBE_OPTION_MAX],
            short_ssid: [0u32; SCAN_SHORT_SSID_MAX_SIZE],
            bssid_array: [[0u8; 6]; SCAN_BSSID_MAX_SIZE],
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanReqParamsV17 {
    general_params: IwlScanGeneralParamsV11,
    channel_params: IwlScanChannelParamsV7,
    periodic_params: IwlScanPeriodicParamsV1,
    probe_params: IwlScanProbeParamsV4,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScanReqUmacV17 {
    uid: u32,
    ooc_priority: u32,
    scan_params: IwlScanReqParamsV17,
}

// ================= Phase 2 Connection Context & Station Structs =================

/// `struct iwl_fw_channel_info` (8 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlFwChannelInfo {
    channel: u32,
    band: u8,
    width: u8,
    ctrl_pos: u8,
    reserved: u8,
}

/// `struct iwl_phy_context_cmd` (API v4 on `QuZ-77`, 32 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlPhyContextCmdV4 {
    id_and_color: u32,
    action: u32,
    ci: IwlFwChannelInfo,
    lmac_id: u32,
    rxchain_info: u32,
    dsp_cfg_flags: u32,
    secondary_ctrl_chnl_loc: u8,
    reserved: [u8; 3],
}

/// `struct iwl_rlc_config_cmd` (`DATA_PATH_GROUP = 0x05`, `RLC_CONFIG_CMD = 0x08`, v2, 32 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlRlcConfigCmdV2 {
    phy_id: u32,
    rx_chain_info: u32,
    rlc_reserved: u32,
    sad_chain_a: u32,
    sad_chain_b: u32,
    sad_mac_id: u32,
    sad_reserved: u32,
    flags: u8,
    reserved: [u8; 3],
}

/// `struct iwl_tlc_config_cmd_v4` (`DATA_PATH_GROUP = 0x05`, `TLC_MNG_CONFIG_CMD = 0x0f`, v4, 28 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlTlcConfigCmdV4 {
    sta_id: u8,
    reserved1: [u8; 3],
    max_ch_width: u8,
    mode: u8,
    chains: u8,
    sgi_ch_width_supp: u8,
    flags: u16,
    non_ht_rates: u16,
    ht_rates: [[u16; 3]; 2],
    max_mpdu_len: u16,
    max_tx_op: u16,
}

/// `struct iwl_he_backoff_conf` (8 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlHeBackoffConf {
    cwmin: u16,
    cwmax: u16,
    aifsn: u16,
    mu_time: u16,
}

/// `struct iwl_he_sta_context_cmd_v2` (`DATA_PATH_GROUP = 0x05`, `STA_HE_CTXT_CMD = 0x07`,
/// API v2 on `QuZ-77`, 88 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlHeStaContextCmdV2 {
    sta_id: u8,
    tid_limit: u8,
    reserved1: u8,
    reserved2: u8,
    flags: u32,
    ref_bssid_addr: [u8; 6],
    reserved0: u16,
    htc_flags: u32,
    frag_flags: u8,
    frag_level: u8,
    frag_max_num: u8,
    frag_min_size: u8,
    pkt_ext_qam_th: [[[u8; 2]; 4]; 2],
    bss_color: u8,
    htc_trig_based_pkt_ext: u8,
    frame_time_rts_th: u16,
    rand_alloc_ecwmin: u8,
    rand_alloc_ecwmax: u8,
    reserved3: u16,
    trig_based_txf: [IwlHeBackoffConf; 4],
    max_bssid_indicator: u8,
    bssid_index: u8,
    ema_ap: u8,
    profile_periodicity: u8,
    bssid_count: u8,
    reserved4: [u8; 3],
}

/// `struct iwl_rx_baid_cfg_cmd` for ADD (`DATA_PATH_GROUP = 0x05`, `0x16`, API v2, 16 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlRxBaidCfgCmdAlloc {
    action: u32,
    sta_id_mask: u32,
    tid: u8,
    reserved: [u8; 3],
    ssn: u16,
    win_size: u16,
}

/// `struct iwl_rx_baid_cfg_cmd` for REMOVE (`DATA_PATH_GROUP = 0x05`, `0x16`, API v2, 16 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlRxBaidCfgCmdRemove {
    action: u32,
    sta_id_mask: u32,
    tid: u32,
    pad: u32,
}

/// `struct iwl_ac_qos` (8 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlAcQos {
    cw_min: u16,
    cw_max: u16,
    aifsn: u8,
    fifos_mask: u8,
    edca_txop: u16,
}

/// `struct iwl_mac_data_sta` (44 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlMacDataSta {
    is_assoc: u32,
    dtim_time: u32,
    dtim_tsf: u64,
    bi: u32,
    reserved1: u32,
    dtim_interval: u32,
    data_policy: u32,
    listen_interval: u32,
    assoc_id: u32,
    assoc_beacon_arrive_time: u32,
}

/// `struct iwl_mac_ctx_cmd` (API v5 on `QuZ-77`, 148 bytes packed; union padded to 48B = `iwl_mac_data_p2p_sta`)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlMacCtxCmd {
    id_and_color: u32,
    action: u32,
    mac_type: u32,
    tsf_id: u32,
    node_addr: [u8; 6],
    reserved_for_node_addr: u16,
    bssid_addr: [u8; 6],
    reserved_for_bssid_addr: u16,
    cck_rates: u32,
    ofdm_rates: u32,
    protection_flags: u32,
    cck_short_preamble: u32,
    short_slot: u32,
    filter_flags: u32,
    qos_flags: u32,
    ac: [IwlAcQos; 5],
    sta: IwlMacDataSta,
    union_pad: u32,
}

/// `struct iwl_mcast_filter_cmd` (`MCAST_FILTER_CMD = 0xd0`, 12 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlMcastFilterCmd {
    filter_own: u8,
    port_id: u8,
    count: u8,
    pass_all: u8,
    bssid: [u8; 6],
    reserved: [u8; 2],
}

/// `struct iwl_binding_cmd` (API v2, 28 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlBindingCmdV2 {
    id_and_color: u32,
    action: u32,
    macs: [u32; 3],
    phy: u32,
    lmac_id: u32,
}

/// `struct iwl_time_quota_data` (API v2, 16 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlTimeQuotaDataV2 {
    id_and_color: u32,
    quota: u32,
    max_duration: u32,
    low_latency: u32,
}

/// `struct iwl_time_quota_cmd` (API v2, 64 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlTimeQuotaCmdV2 {
    quotas: [IwlTimeQuotaDataV2; 4],
}

/// `struct iwl_session_prot_cmd` (`MAC_CONF_GROUP = 0x03`, `SESSION_PROTECTION_CMD = 0x05`, 24 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlSessionProtCmd {
    id_and_color: u32,
    action: u32,
    conf_id: u32,
    duration_tu: u32,
    repetition_count: u32,
    interval: u32,
}

/// `struct iwl_mvm_add_sta_cmd` (API v10/v12, 48 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlAddStaCmdV12 {
    add_modify: u8,
    awake_acs: u8,
    tid_disable_tx: u16,
    mac_id_n_color: u32,
    addr: [u8; 6],
    reserved2: u16,
    sta_id: u8,
    modify_mask: u8,
    reserved3: u16,
    station_flags: u32,
    station_flags_msk: u32,
    add_immediate_ba_tid: u8,
    remove_immediate_ba_tid: u8,
    add_immediate_ba_ssn: u16,
    sleep_tx_count: u16,
    sleep_state_flags: u8,
    station_type: u8,
    assoc_id: u16,
    beamform_flags: u16,
    tfd_queue_msk: u32,
    rx_ba_window: u16,
    sp_length: u8,
    uapsd_acs: u8,
}

/// `struct iwl_mvm_add_sta_key_cmd` (API v3, 76 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct IwlAddStaKeyCmdV3 {
    sta_id: u8,
    key_offset: u8,
    key_flags: u16,
    key: [u8; 32],
    rx_secur_seq_cnt: [u8; 16],
    rx_mic_key: u64,
    tx_mic_key: u64,
    transmit_seq_cnt: u64,
}

impl Default for IwlAddStaKeyCmdV3 {
    fn default() -> Self {
        Self {
            sta_id: 0,
            key_offset: 0,
            key_flags: 0,
            key: [0u8; 32],
            rx_secur_seq_cnt: [0u8; 16],
            rx_mic_key: 0,
            tx_mic_key: 0,
            transmit_seq_cnt: 0,
        }
    }
}

fn as_bytes<T>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

pub struct MvmClient<'a> {
    regs: &'a NicRegs<'a>,
    dma: Gen2DmaState,
    irq_fd: RawFd,
    lmac_err_ptr: u32,
    umac_err_ptr: u32,
    pending_notifs: VecDeque<RxPacket>,
    shutdown: Option<&'static AtomicBool>,
}

const MAX_PENDING_NOTIFS: usize = 2048;

/// Guarantee AX201 DMA bus-mastering is ALWAYS stopped BEFORE `self.dma` drops and unmaps VT-d pages,
/// even on early init errors (`run_unified_init()?`) or SIGTERM!
impl Drop for MvmClient<'_> {
    fn drop(&mut self) {
        self.regs.stop_and_reset();
    }
}

impl<'a> MvmClient<'a> {
    fn push_pending_notif(&mut self, pkt: RxPacket) {
        if self.pending_notifs.len() >= MAX_PENDING_NOTIFS {
            self.pending_notifs.pop_front();
        }
        self.pending_notifs.push_back(pkt);
    }
    pub fn new(regs: &'a NicRegs<'a>, dma: Gen2DmaState, irq_fd: RawFd) -> Self {
        Self {
            regs,
            dma,
            irq_fd,
            lmac_err_ptr: 0,
            umac_err_ptr: 0,
            pending_notifs: VecDeque::new(),
            shutdown: None,
        }
    }

    pub fn set_shutdown_flag(&mut self, flag: &'static AtomicBool) {
        self.shutdown = Some(flag);
    }

    fn is_shutting_down(&self) -> bool {
        self.shutdown
            .map(|f| f.load(Ordering::Relaxed))
            .unwrap_or(false)
    }

    pub fn set_error_ptrs(&mut self, lmac_err_ptr: u32, umac_err_ptr: u32) {
        self.lmac_err_ptr = lmac_err_ptr;
        self.umac_err_ptr = umac_err_ptr;
    }

    pub fn regs(&self) -> &'a NicRegs<'a> {
        self.regs
    }

    pub fn irq_fd(&self) -> RawFd {
        self.irq_fd
    }

    pub fn has_pending_rx(&self) -> bool {
        !self.pending_notifs.is_empty() || self.dma.rx_closed_count() != self.dma.rx_read_idx
    }

    /// Drain any queued unsolicited notifications plus any newly arrived RX packets from the ring.
    /// If `wait_ms == 0`, checks non-blockingly (ideal when using an external `poll()` across IRQ + TAP).
    pub fn drain_rx(&mut self, wait_ms: i32) -> Result<Vec<RxPacket>> {
        let mut out: Vec<RxPacket> = self.pending_notifs.drain(..).collect();
        out.extend(self.pump_rx(wait_ms)?);
        Ok(out)
    }

    /// Non-blocking drain after an external `poll()` indicated `irq_fd` is readable.
    pub fn drain_rx_now(&mut self) -> Result<Vec<RxPacket>> {
        let mut count = 0u64;
        let _ = unsafe { libc::read(self.irq_fd, (&mut count as *mut u64).cast(), 8) };
        let (fh, hw) = self.regs.ack_msix_causes();
        if (hw & MSIX_HW_INT_CAUSES_REG_SW_ERR) != 0 {
            self.regs.dump_fw_error(self.lmac_err_ptr, self.umac_err_ptr);
            bail!("AX201 firmware signaled SW_ERR (hw=0x{hw:08x})");
        }
        if (hw & MSIX_HW_INT_CAUSES_REG_RF_KILL) != 0 && self.regs.is_hw_rfkill_active() {
            bail!("Hardware RF-kill asserted");
        }
        let mut out: Vec<RxPacket> = self.pending_notifs.drain(..).collect();
        if (fh & MSIX_FH_INT_CAUSES_Q0) != 0
            || (hw & MSIX_HW_INT_CAUSES_REG_ALIVE) != 0
            || self.dma.rx_closed_count() != self.dma.rx_read_idx
        {
            out.extend(self.dma.poll_rx_packets(self.regs));
        }
        Ok(out)
    }

    /// Wait for MSI-X interrupt (or poll timeout) and drain any new RX packets.
    fn pump_rx(&mut self, wait_ms: i32) -> Result<Vec<RxPacket>> {
        let mut pfd = libc::pollfd {
            fd: self.irq_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut count = 0u64;
            let _ = unsafe { libc::read(self.irq_fd, (&mut count as *mut u64).cast(), 8) };
        }

        let (fh, hw) = self.regs.ack_msix_causes();
        if (hw & MSIX_HW_INT_CAUSES_REG_SW_ERR) != 0 {
            self.regs.dump_fw_error(self.lmac_err_ptr, self.umac_err_ptr);
            bail!("AX201 firmware signaled SW_ERR (hw=0x{hw:08x})");
        }
        if (hw & MSIX_HW_INT_CAUSES_REG_RF_KILL) != 0 && self.regs.is_hw_rfkill_active() {
            bail!("Hardware RF-kill asserted");
        }
        if (fh & MSIX_FH_INT_CAUSES_Q0) != 0
            || (hw & MSIX_HW_INT_CAUSES_REG_ALIVE) != 0
            || self.dma.rx_closed_count() != self.dma.rx_read_idx
        {
            return Ok(self.dma.poll_rx_packets(self.regs));
        }
        Ok(Vec::new())
    }

    /// Send a Host Command synchronously and wait for the firmware response matching `sequence`.
    pub fn send_cmd_sync(
        &mut self,
        group_id: u8,
        cmd_id: u8,
        version: u8,
        payload: &[u8],
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let seq = self
            .dma
            .submit_hcmd(self.regs, group_id, cmd_id, version, payload)?;
        debug!(
            grp = format_args!("0x{group_id:02x}"),
            cmd = format_args!("0x{cmd_id:02x}"),
            ver = version,
            len = payload.len(),
            seq,
            "Sent iwlmvm Host Command"
        );

        let is_key_cmd = group_id == LONG_GROUP && cmd_id == ADD_STA_KEY;
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline && !self.is_shutting_down() {
            let batch = match self.pump_rx(50) {
                Ok(b) => b,
                Err(e) => {
                    if is_key_cmd {
                        self.dma.zeroize_cmd_slot(seq);
                    }
                    return Err(e);
                }
            };
            for pkt in batch {
                let group_matches = pkt.group_id == group_id
                    || ((group_id == LEGACY_GROUP || group_id == LONG_GROUP)
                        && (pkt.group_id == LEGACY_GROUP || pkt.group_id == LONG_GROUP));
                if !pkt.is_notification()
                    && pkt.sequence == seq
                    && pkt.cmd_id == cmd_id
                    && group_matches
                {
                    debug!(
                        grp = format_args!("0x{:02x}", pkt.group_id),
                        cmd = format_args!("0x{:02x}", pkt.cmd_id),
                        seq = pkt.sequence,
                        resp_len = pkt.payload.len(),
                        "Received iwlmvm command response"
                    );
                    if is_key_cmd {
                        self.dma.zeroize_cmd_slot(seq);
                    }
                    return Ok(pkt.payload);
                }
                if !pkt.is_notification() && pkt.sequence == seq {
                    warn!(
                        expected_grp = format_args!("0x{group_id:02x}"),
                        expected_cmd = format_args!("0x{cmd_id:02x}"),
                        got_grp = format_args!("0x{:02x}", pkt.group_id),
                        got_cmd = format_args!("0x{:02x}", pkt.cmd_id),
                        seq = pkt.sequence,
                        "SECURITY: Ignored mismatched command response sharing sequence number"
                    );
                    continue;
                }
                trace!(
                    grp = format_args!("0x{:02x}", pkt.group_id),
                    cmd = format_args!("0x{:02x}", pkt.cmd_id),
                    seq = format_args!("0x{:04x}", pkt.sequence),
                    len = pkt.payload.len(),
                    "Queued unsolicited notification while awaiting cmd response"
                );
                self.push_pending_notif(pkt);
            }
        }
        if is_key_cmd {
            // Scrub key bytes from the DMA slot even on timeout/shutdown
            self.dma.zeroize_cmd_slot(seq);
        }
        self.regs
            .dump_fw_error(self.lmac_err_ptr, self.umac_err_ptr);
        let (fh, hw) = self.regs.ack_msix_causes();
        warn!(
            grp = format_args!("0x{group_id:02x}"),
            cmd = format_args!("0x{cmd_id:02x}"),
            seq,
            rx_closed = self.dma.rx_closed_count(),
            rx_read = self.dma.rx_read_idx,
            fh = format_args!("0x{fh:08x}"),
            hw = format_args!("0x{hw:08x}"),
            "Host Command timed out — dumped AX201 error tables"
        );
        bail!("Timed out waiting for response to cmd grp=0x{group_id:02x} cmd=0x{cmd_id:02x} seq={seq}");
    }

    fn wait_notification(
        &mut self,
        expected_grp: u8,
        expected_cmd: u8,
        timeout: Duration,
    ) -> Result<RxPacket> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(pos) = self
                .pending_notifs
                .iter()
                .position(|p| p.group_id == expected_grp && p.cmd_id == expected_cmd)
            {
                return Ok(self.pending_notifs.remove(pos).unwrap());
            }
            if Instant::now() >= deadline {
                bail!(
                    "Timed out waiting for notification grp=0x{expected_grp:02x} cmd=0x{expected_cmd:02x}"
                );
            }
            for pkt in self.pump_rx(50)? {
                self.push_pending_notif(pkt);
            }
        }
    }

    /// Run Intel unified firmware initialization (`iwl_run_unified_mvm_ucode`) and read NVM info.
    pub fn run_unified_init(&mut self) -> Result<NvmInfo> {
        // 1. INIT_EXTENDED_CFG_CMD (grp=0x02, cmd=0x03, ver=0): init_flags = BIT(1) = IWL_INIT_NVM
        let init_flags = (1u32 << 1).to_le_bytes();
        self.send_cmd_sync(
            SYSTEM_GROUP,
            INIT_EXTENDED_CFG_CMD,
            0,
            &init_flags,
            Duration::from_secs(3),
        )?;

        // 2. NVM_ACCESS_COMPLETE (grp=0x0c, cmd=0x00, hdr_ver=0): reserved = 0
        let zero = 0u32.to_le_bytes();
        self.send_cmd_sync(
            REGULATORY_AND_NVM_GROUP,
            NVM_ACCESS_COMPLETE,
            0,
            &zero,
            Duration::from_secs(3),
        )?;

        // 3. Wait for INIT_COMPLETE_NOTIF (grp=0x00, cmd=0x04)
        let notif = self.wait_notification(LEGACY_GROUP, INIT_COMPLETE_NOTIF, Duration::from_secs(5))?;
        info!(
            len = notif.payload.len(),
            "Received INIT_COMPLETE_NOTIF — AX201 unified firmware initialized!"
        );

        // 4. NVM_GET_INFO (grp=0x0c, cmd=0x02, hdr_ver=0)
        let resp = self.send_cmd_sync(
            REGULATORY_AND_NVM_GROUP,
            NVM_GET_INFO,
            0,
            &zero,
            Duration::from_secs(3),
        )?;
        let nvm = NvmInfo::parse(&resp)?;
        info!(
            nvm_ver = format_args!("0x{:04x}", nvm.nvm_version),
            board_type = nvm.board_type,
            band_2g = nvm.band_2g(),
            band_5g = nvm.band_5g(),
            wifi6_11ax = nvm.wifi6_11ax(),
            tx_chains = format_args!("0x{:x}", nvm.tx_chains),
            rx_chains = format_args!("0x{:x}", nvm.rx_chains),
            "Read AX201 NVM info via pure-Rust VFIO!"
        );
        // 5. Radio init commands matching Linux `iwl_mvm_up()`:
        //    TX_ANT_CONFIGURATION_CMD -> BT_CONFIG -> POWER_TABLE_CMD (CAM) -> MCC_UPDATE_CMD (LAR)
        let tx_chains = if nvm.tx_chains != 0 { nvm.tx_chains } else { 0x3 };
        self.send_cmd_sync(
            LONG_GROUP,
            TX_ANT_CONFIGURATION_CMD,
            0,
            &tx_chains.to_le_bytes(),
            Duration::from_secs(3),
        )?;

        // BT_CONFIG (0x9b, 8 bytes): mode = BT_COEX_NW (1), enabled_modules = MPLUT | HIGH_BAND_RET (0x11)
        let mut bt_cmd = [0u8; 8];
        bt_cmd[0..4].copy_from_slice(&1u32.to_le_bytes());
        bt_cmd[4..8].copy_from_slice(&0x11u32.to_le_bytes());
        self.send_cmd_sync(LONG_GROUP, BT_CONFIG, 0, &bt_cmd, Duration::from_secs(3))?;

        // POWER_TABLE_CMD (0x77, 4 bytes): flags = 0 (Constantly Awake Mode — no power save)
        let pwr_cmd = [0u8; 4];
        self.send_cmd_sync(LONG_GROUP, POWER_TABLE_CMD, 0, &pwr_cmd, Duration::from_secs(3))?;

        // MCC_UPDATE_CMD (0xc8, 28 bytes): mcc = "ZZ" (0x5a5a, NVM/LAR default), source_id = GET_CURRENT (0x10)
        let mut mcc_cmd = [0u8; 28];
        mcc_cmd[0..2].copy_from_slice(&0x5a5au16.to_le_bytes());
        mcc_cmd[2] = 0x10; // MCC_SOURCE_GET_CURRENT
        let mcc_resp = self.send_cmd_sync(
            LONG_GROUP,
            MCC_UPDATE_CMD,
            0,
            &mcc_cmd,
            Duration::from_secs(3),
        )?;
        if mcc_resp.len() >= 8 {
            let mcc = u16::from_le_bytes([mcc_resp[4], mcc_resp[5]]);
            let c0 = ((mcc >> 8) & 0xff) as u8 as char;
            let c1 = (mcc & 0xff) as u8 as char;
            info!(
                mcc = format_args!("{c0}{c1}"),
                resp_len = mcc_resp.len(),
                "Initialized AX201 BT-Coex, CAM power, and LAR regulatory MCC!"
            );
        }

        Ok(nvm)
    }

    /// Configure UMAC scanner (`SCAN_CFG_CMD` API v5) and run a passive 2.4 + 5 GHz Wi-Fi scan,
    /// returning all discovered access points sorted by signal strength (strongest first).
    pub fn scan_wifi(&mut self, nvm: &NvmInfo, timeout: Duration) -> Result<Vec<ScannedAp>> {
        self.scan_wifi_prioritized(nvm, timeout, &[], &[])
    }

    /// Passive 2.4 + 5 GHz Wi-Fi scan that prioritizes `priority_ssids` (saved / target SSIDs)
    /// against scan-table exhaustion and keys entries by `(bssid, ssid, channel, rsn_ie_raw)` so
    /// spoofed Channel-1 beacons can neither shadow a real AP nor bypass SAE downgrade locking.
    /// `pinned` holds full scan keys of previously handshake-verified BSSes; such entries are
    /// never evicted by quota pressure.
    pub fn scan_wifi_prioritized(
        &mut self,
        nvm: &NvmInfo,
        timeout: Duration,
        priority_ssids: &[String],
        pinned: &[ScanEntryKey],
    ) -> Result<Vec<ScannedAp>> {
        let tx_chains = if nvm.tx_chains != 0 { nvm.tx_chains } else { 0x3 };
        let rx_chains = if nvm.rx_chains != 0 { nvm.rx_chains } else { 0x3 };

        // 0. TX_ANT_CONFIGURATION_CMD (grp=0x01 LONG_GROUP, cmd=0x98) — required before radio/scan ops
        self.send_cmd_sync(
            LONG_GROUP,
            TX_ANT_CONFIGURATION_CMD,
            0,
            &tx_chains.to_le_bytes(),
            Duration::from_secs(3),
        )?;

        // 1. SCAN_CFG_CMD (grp=0x01, cmd=0x0c, hdr_ver=0, API v5) — 12 bytes
        let cfg = IwlScanConfigV5 {
            enable_cam_mode: 0,
            enable_promiscuous_mode: 0,
            bcast_sta_id: 0xff,
            reserved: 0,
            tx_chains: tx_chains.to_le(),
            rx_chains: rx_chains.to_le(),
        };
        let cfg_bytes = unsafe {
            std::slice::from_raw_parts(
                (&cfg as *const IwlScanConfigV5).cast::<u8>(),
                std::mem::size_of::<IwlScanConfigV5>(),
            )
        };
        let cfg_resp = self.send_cmd_sync(
            LONG_GROUP,
            SCAN_CFG_CMD,
            0,
            cfg_bytes,
            Duration::from_secs(3),
        )?;
        debug!(resp_len = cfg_resp.len(), "SCAN_CFG_CMD v5 succeeded");

        // 2. Build passive SCAN_REQ_UMAC (grp=0x01, cmd=0x0d, API v15 -> struct iwl_scan_req_umac_v17)
        let mut req = IwlScanReqUmacV17::default();
        req.uid = 0u32.to_le();
        req.ooc_priority = IWL_SCAN_PRIORITY_EXT_6.to_le();

        let gp = &mut req.scan_params.general_params;
        gp.flags = (IWL_UMAC_SCAN_GEN_FLAGS_V2_PASS_ALL
            | IWL_UMAC_SCAN_GEN_FLAGS_V2_NTFY_ITER_COMPLETE
            | IWL_UMAC_SCAN_GEN_FLAGS_V2_USE_ALL_RX_CHAINS
            | IWL_UMAC_SCAN_GEN_FLAGS_V2_FORCE_PASSIVE)
            .to_le();
        gp.active_dwell = [10, 10];
        gp.passive_dwell = [110, 110];
        gp.adwell_default_2g = 2;
        gp.adwell_default_5g = 4;
        gp.adwell_default_social_chn = 10;
        gp.adwell_max_budget = 300u16.to_le();
        gp.scan_priority = IWL_SCAN_PRIORITY_EXT_6.to_le();

        let cp = &mut req.scan_params.channel_params;
        let mut idx = 0usize;
        if nvm.band_2g() {
            for &ch in SCAN_CHANNELS_2G {
                if idx < SCAN_MAX_NUM_CHANS_V3 {
                    cp.channel_config[idx] = IwlScanChannelCfgUmac {
                        flags: 0,
                        channel_num: ch,
                        band: PHY_BAND_24,
                        iter_count: 1,
                        iter_interval: 0,
                    };
                    idx += 1;
                }
            }
        }
        if nvm.band_5g() {
            for &ch in SCAN_CHANNELS_5G {
                if idx < SCAN_MAX_NUM_CHANS_V3 {
                    cp.channel_config[idx] = IwlScanChannelCfgUmac {
                        flags: 0,
                        channel_num: ch,
                        band: PHY_BAND_5,
                        iter_count: 1,
                        iter_interval: 0,
                    };
                    idx += 1;
                }
            }
        }
        cp.count = idx as u8;

        req.scan_params.periodic_params.schedule[0] = IwlScanUmacSchedule {
            interval: 0,
            iter_count: 1,
            reserved: 0,
        };

        let req_bytes = unsafe {
            std::slice::from_raw_parts(
                (&req as *const IwlScanReqUmacV17).cast::<u8>(),
                std::mem::size_of::<IwlScanReqUmacV17>(),
            )
        };
        info!(
            channels = idx,
            req_bytes = req_bytes.len(),
            "Issuing UMAC passive Wi-Fi scan across 2.4 GHz & 5 GHz…"
        );
        let scan_resp = self.send_cmd_sync(
            LONG_GROUP,
            SCAN_REQ_UMAC,
            0,
            req_bytes,
            Duration::from_secs(3),
        )?;
        if scan_resp.len() >= 4 {
            let status = u32::from_le_bytes(scan_resp[0..4].try_into().unwrap());
            debug!(status = format_args!("0x{status:08x}"), "SCAN_REQ_UMAC response");
            if status != 1 && status != 0 {
                warn!(status = format_args!("0x{status:08x}"), "SCAN_REQ_UMAC returned non-standard status");
            }
        }

        // 3. Collect REPLY_RX_MPDU_CMD (0xc1) Beacons until SCAN_COMPLETE_UMAC (0x0f) or timeout.
        // Key by `(bssid, ssid, channel, rsn_ie_raw)` with per-BSSID & per-channel quotas and
        // RSSI/priority-aware eviction so spoofed beacons on Channel 1 can NEVER poison a real AP
        // entry or exhaust the 256-entry cap before 5 GHz channels are scanned!
        let mut aps: BTreeMap<ScanEntryKey, ScannedAp> = BTreeMap::new();
        let mut raw_mpdus = 0usize;
        let deadline = Instant::now() + timeout;
        let mut scan_done = false;

        while Instant::now() < deadline && !scan_done && !self.is_shutting_down() {
            let mut batch: Vec<RxPacket> = self.pending_notifs.drain(..).collect();
            batch.extend(self.pump_rx(50)?);

            for pkt in batch {
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                    raw_mpdus += 1;
                    if let Some(ap) = parse_rx_mpdu_scan_frame(&pkt.payload) {
                        insert_scan_ap(&mut aps, ap, priority_ssids, pinned);
                    }
                } else if pkt.cmd_id == SCAN_COMPLETE_UMAC
                    || pkt.cmd_id == SCAN_ITERATION_COMPLETE_UMAC
                {
                    info!(
                        cmd = format_args!("0x{:02x}", pkt.cmd_id),
                        raw_mpdus,
                        unique_aps = aps.len(),
                        "UMAC Wi-Fi scan complete!"
                    );
                    if pkt.cmd_id == SCAN_COMPLETE_UMAC {
                        scan_done = true;
                    }
                }
            }
        }

        let mut list: Vec<ScannedAp> = aps.into_values().collect();
        list.sort_by(|a, b| b.rssi_dbm.cmp(&a.rssi_dbm));
        Ok(list)
    }

    // ================= Phase 2 Connection Context & Station Commands =================

    /// Configure AX201 PHY context 0 on `channel` with channel width (`0=20MHz, 1=40MHz, 2=80MHz`)
    /// and primary channel offset `ctrl_pos`, and enable RX antenna chains via `RLC_CONFIG_CMD` v2.
    /// On CDB AX201 (`QuZ-77`), LMAC 0 handles 5 GHz and LMAC 1 handles 2.4 GHz.
    pub fn add_phy_context(
        &mut self,
        channel: u8,
        is_5ghz: bool,
        width: u8,
        ctrl_pos: u8,
        rx_chains: u32,
    ) -> Result<()> {
        let lmac_id: u32 = if is_5ghz { 0 } else { 1 };
        let cmd = IwlPhyContextCmdV4 {
            id_and_color: fw_id_and_color(0, 0).to_le(),
            action: FW_CTXT_ACTION_ADD.to_le(),
            ci: IwlFwChannelInfo {
                channel: (channel as u32).to_le(),
                band: if is_5ghz { PHY_BAND_5 } else { PHY_BAND_24 },
                width,
                ctrl_pos,
                reserved: 0,
            },
            lmac_id: lmac_id.to_le(),
            rxchain_info: 0,
            dsp_cfg_flags: 0,
            secondary_ctrl_chnl_loc: 0,
            reserved: [0; 3],
        };
        self.send_cmd_sync(LONG_GROUP, PHY_CONTEXT_CMD, 0, as_bytes(&cmd), Duration::from_secs(3))?;

        // Enable RX chains on PHY 0 (mandatory on QuZ-77 where RLC_CONFIG_CMD is v2!)
        let valid_rx = if rx_chains != 0 { rx_chains & 0x7 } else { 0x3 };
        let chain_cnt = valid_rx.count_ones().clamp(1, 2);
        let rx_chain_info = (valid_rx << 1) | (chain_cnt << 10) | (chain_cnt << 12);
        let rlc = IwlRlcConfigCmdV2 {
            phy_id: 0,
            rx_chain_info: rx_chain_info.to_le(),
            ..Default::default()
        };
        self.send_cmd_sync(
            DATA_PATH_GROUP,
            RLC_CONFIG_CMD,
            0,
            as_bytes(&rlc),
            Duration::from_secs(3),
        )?;
        let bw_mhz = match width {
            3 => 160,
            2 => 80,
            1 => 40,
            _ => 20,
        };
        info!(
            channel,
            is_5ghz,
            bw_mhz,
            ctrl_pos = format_args!("0x{ctrl_pos:02x}"),
            lmac_id,
            rx_chain_info = format_args!("0x{rx_chain_info:04x}"),
            "Added AX201 PHY context 0 + enabled RX chains via RLC_CONFIG_CMD"
        );
        Ok(())
    }

    /// Add or modify BSS Station MAC context 0 (`is_assoc = false` before Assoc, `true` after Assoc).
    pub fn set_mac_context(
        &mut self,
        modify: bool,
        our_mac: [u8; 6],
        bssid: [u8; 6],
        is_5ghz: bool,
        beacon_interval: u16,
        is_assoc: bool,
        aid: u16,
        wmm: bool,
    ) -> Result<()> {
        let bi = if beacon_interval == 0 { 100 } else { beacon_interval } as u32;
        let default_ac = [
            // AC_VO
            IwlAcQos { cw_min: 3u16.to_le(), cw_max: 7u16.to_le(), aifsn: 2, fifos_mask: 0, edca_txop: 47u16.to_le() },
            // AC_VI
            IwlAcQos { cw_min: 7u16.to_le(), cw_max: 15u16.to_le(), aifsn: 2, fifos_mask: 0, edca_txop: 94u16.to_le() },
            // AC_BE
            IwlAcQos { cw_min: 15u16.to_le(), cw_max: 1023u16.to_le(), aifsn: 3, fifos_mask: 0, edca_txop: 0 },
            // AC_BK
            IwlAcQos { cw_min: 15u16.to_le(), cw_max: 1023u16.to_le(), aifsn: 7, fifos_mask: 0, edca_txop: 0 },
            IwlAcQos::default(),
        ];

        let cmd = IwlMacCtxCmd {
            id_and_color: fw_id_and_color(0, 0).to_le(),
            action: (if modify { FW_CTXT_ACTION_MODIFY } else { FW_CTXT_ACTION_ADD }).to_le(),
            mac_type: FW_MAC_TYPE_BSS_STA.to_le(),
            tsf_id: 0,
            node_addr: our_mac,
            reserved_for_node_addr: 0,
            bssid_addr: bssid,
            reserved_for_bssid_addr: 0,
            cck_rates: (if is_5ghz { 0u32 } else { 0x0fu32 }).to_le(),
            ofdm_rates: 0xffu32.to_le(),
            protection_flags: 0,
            cck_short_preamble: (if is_5ghz { 0u32 } else { 0x20u32 }).to_le(),
            short_slot: 0x10u32.to_le(),
            filter_flags: MAC_FILTER_ACCEPT_GRP.to_le(),
            qos_flags: if wmm { MAC_QOS_FLG_UPDATE_EDCA.to_le() } else { 0 },
            ac: default_ac,
            sta: IwlMacDataSta {
                is_assoc: (u32::from(is_assoc)).to_le(),
                dtim_time: 0,
                dtim_tsf: 0,
                bi: bi.to_le(),
                reserved1: 0,
                dtim_interval: bi.to_le(),
                data_policy: 0,
                listen_interval: 10u32.to_le(),
                assoc_id: (aid as u32).to_le(),
                assoc_beacon_arrive_time: 0,
            },
            union_pad: 0,
        };
        self.send_cmd_sync(LONG_GROUP, MAC_CONTEXT_CMD, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        info!(modify, is_assoc, aid, wmm, "Configured AX201 BSS_STA MAC context 0");
        Ok(())
    }

    /// Configure AX201 firmware multicast RX filter (`MCAST_FILTER_CMD`, `0xd0`) to pass all
    /// multicast groups (IPv6 RA `33:33:00:00:00:01`, NDP `33:33:ff:*`, mDNS) while filtering our own reflections.
    pub fn set_mcast_filter_pass_all(&mut self, bssid: [u8; 6]) -> Result<()> {
        let cmd = IwlMcastFilterCmd {
            filter_own: 1,
            port_id: 0,
            count: 0,
            pass_all: 1,
            bssid,
            reserved: [0; 2],
        };
        self.send_cmd_sync(LONG_GROUP, MCAST_FILTER_CMD, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        info!("Enabled AX201 multicast RX filter (MCAST_FILTER_CMD pass_all=1 for IPv6 RA/NDP)");
        Ok(())
    }

    /// Bind MAC 0 to PHY 0 on Binding 0 (`BINDING_CONTEXT_CMD` v2, matching CDB `lmac_id`).
    pub fn add_binding_context(&mut self, is_5ghz: bool) -> Result<()> {
        let lmac_id: u32 = if is_5ghz { 0 } else { 1 };
        let cmd = IwlBindingCmdV2 {
            id_and_color: fw_id_and_color(0, 0).to_le(),
            action: FW_CTXT_ACTION_ADD.to_le(),
            macs: [
                fw_id_and_color(0, 0).to_le(),
                FW_CTXT_INVALID.to_le(),
                FW_CTXT_INVALID.to_le(),
            ],
            phy: fw_id_and_color(0, 0).to_le(),
            lmac_id: lmac_id.to_le(),
        };
        self.send_cmd_sync(LONG_GROUP, BINDING_CONTEXT_CMD, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        info!(lmac_id, "Bound MAC 0 -> PHY 0 on Binding 0");
        Ok(())
    }

    /// Assign 100% air-time quota (`IWL_MVM_MAX_QUOTA = 128`) to Binding 0 (`TIME_QUOTA_CMD` v2).
    pub fn set_time_quota(&mut self) -> Result<()> {
        let invalid = IwlTimeQuotaDataV2 {
            id_and_color: FW_CTXT_INVALID.to_le(),
            quota: 0,
            max_duration: 0,
            low_latency: 0,
        };
        let cmd = IwlTimeQuotaCmdV2 {
            quotas: [
                IwlTimeQuotaDataV2 {
                    id_and_color: fw_id_and_color(0, 0).to_le(),
                    quota: IWL_MVM_MAX_QUOTA.to_le(),
                    max_duration: 0,
                    low_latency: 0,
                },
                invalid,
                invalid,
                invalid,
            ],
        };
        self.send_cmd_sync(LONG_GROUP, TIME_QUOTA_CMD, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        info!("Allocated 100% time quota to Binding 0");
        Ok(())
    }

    /// Start an immediate Session Protection (`MAC_CONF_GROUP = 0x03`, `SESSION_PROTECTION_CMD = 0x05`)
    /// so AX201 locks onto the AP's channel for Auth/Assoc/4-Way Handshake.
    /// Firmware automatically removes it when MAC context is modified to `is_assoc = true`.
    pub fn start_session_protection(&mut self, duration_tu: u32) -> Result<()> {
        let cmd = IwlSessionProtCmd {
            id_and_color: fw_id_and_color(0, 0).to_le(),
            action: FW_CTXT_ACTION_ADD.to_le(),
            conf_id: SESSION_PROTECT_CONF_ASSOC.to_le(),
            duration_tu: duration_tu.to_le(),
            repetition_count: 0,
            interval: 0,
        };
        self.send_cmd_sync(
            MAC_CONF_GROUP,
            SESSION_PROTECTION_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(3),
        )?;

        // Wait briefly for SESSION_PROTECTION_NOTIF (start=1); if firmware started immediately
        // without a separate start notification, proceed after 150ms so we don't block until end!
        match self.wait_notification(
            MAC_CONF_GROUP,
            SESSION_PROTECTION_NOTIF,
            Duration::from_millis(150),
        ) {
            Ok(notif) if notif.payload.len() >= 12 => {
                let status = u32::from_le_bytes(notif.payload[4..8].try_into().unwrap());
                let start = u32::from_le_bytes(notif.payload[8..12].try_into().unwrap());
                if status == 0 {
                    bail!("SESSION_PROTECTION_NOTIF reported failure (status=0, start={start})");
                }
                info!(
                    status,
                    start,
                    duration_tu,
                    "AX201 session protection active — radio locked onto AP channel!"
                );
            }
            _ => {
                info!(
                    duration_tu,
                    "AX201 session protection scheduled — proceeding with 802.11 Auth!"
                );
            }
        }
        Ok(())
    }

    /// Explicitly cancel Session Protection (`FW_CTXT_ACTION_REMOVE`).
    pub fn stop_session_protection(&mut self) -> Result<()> {
        let cmd = IwlSessionProtCmd {
            id_and_color: fw_id_and_color(0, 0).to_le(),
            action: FW_CTXT_ACTION_REMOVE.to_le(),
            conf_id: SESSION_PROTECT_CONF_ASSOC.to_le(),
            duration_tu: 0,
            repetition_count: 0,
            interval: 0,
        };
        let _ = self.send_cmd_sync(
            MAC_CONF_GROUP,
            SESSION_PROTECTION_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(2),
        )?;
        Ok(())
    }

    /// Add (`modify = false`) or update (`modify = true`) the AP station (`sta_id = 0`) in AX201's station table.
    pub fn set_ap_station(
        &mut self,
        modify: bool,
        sta_id: u8,
        bssid: [u8; 6],
        authenticated: bool,
        associated: bool,
        aid: u16,
        width: u8,
        ht_or_vht: bool,
    ) -> Result<()> {
        let mut flags = 0u32;
        let mut flags_msk = STA_FLG_FAT_EN_MSK | STA_FLG_MIMO_EN_MSK | STA_FLG_RTS_MIMO_PROT;
        if associated && ht_or_vht {
            flags |= match width {
                3 => STA_FLG_FAT_EN_160MHZ,
                2 => STA_FLG_FAT_EN_80MHZ,
                1 => STA_FLG_FAT_EN_40MHZ,
                _ => STA_FLG_FAT_EN_20MHZ,
            };
            flags |= STA_FLG_MIMO_EN_MIMO2 | STA_FLG_MAX_AGG_SIZE_256K | STA_FLG_AGG_MPDU_DENS_4US;
            flags_msk |= STA_FLG_MAX_AGG_SIZE_MSK | STA_FLG_AGG_MPDU_DENS_MSK;
        }

        let cmd = IwlAddStaCmdV12 {
            add_modify: u8::from(modify),
            awake_acs: 0,
            tid_disable_tx: 0xffffu16.to_le(), // No A-MPDU BA sessions yet (bit=1 disables aggregation, NOT normal TX)
            mac_id_n_color: fw_id_and_color(0, 0).to_le(),
            addr: bssid,
            reserved2: 0,
            sta_id,
            modify_mask: 0,
            reserved3: 0,
            station_flags: flags.to_le(),
            station_flags_msk: flags_msk.to_le(),
            add_immediate_ba_tid: 0,
            remove_immediate_ba_tid: 0,
            add_immediate_ba_ssn: 0,
            sleep_tx_count: 0,
            sleep_state_flags: 0,
            station_type: IWL_STA_LINK,
            assoc_id: if associated { aid.to_le() } else { 0 },
            beamform_flags: 0,
            tfd_queue_msk: 0, // Obsolete for Gen2 TVQM (TX API >= 9)
            rx_ba_window: 0,
            sp_length: 0,
            uapsd_acs: 0,
        };
        let resp = self.send_cmd_sync(LONG_GROUP, ADD_STA, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        let status = resp.first().copied().unwrap_or(0);
        if status != ADD_STA_SUCCESS {
            bail!("ADD_STA(sta_id={sta_id}, modify={modify}) failed with status=0x{status:02x}");
        }
        info!(
            sta_id,
            modify,
            authenticated,
            associated,
            aid,
            width,
            ht_or_vht,
            flags = format_args!("0x{flags:08x}"),
            "Updated AX201 AP station entry"
        );
        Ok(())
    }

    /// Install a hardware RX Block Ack (A-MPDU) session via `RX_BAID_ALLOCATION_CONFIG_CMD`
    /// (`DATA_PATH_GROUP = 0x05`, `0x16`, API v2 on `QuZ-77`), returning the firmware-allocated BAID (`0..=31`).
    pub fn add_rx_ba_session(&mut self, sta_id: u8, tid: u8, ssn: u16, buf_size: u16) -> Result<u8> {
        let win = buf_size.clamp(1, 64);
        let cmd = IwlRxBaidCfgCmdAlloc {
            action: IWL_RX_BAID_ACTION_ADD.to_le(),
            sta_id_mask: (1u32 << sta_id).to_le(),
            tid,
            reserved: [0; 3],
            ssn: ssn.to_le(),
            win_size: win.to_le(),
        };
        let resp = self.send_cmd_sync(
            DATA_PATH_GROUP,
            RX_BAID_ALLOCATION_CONFIG_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(3),
        )?;
        if resp.len() < 4 {
            bail!(
                "RX_BAID_ALLOCATION_CONFIG_CMD ADD response too short ({} bytes)",
                resp.len()
            );
        }
        let baid = u32::from_le_bytes(resp[0..4].try_into().unwrap());
        if baid >= 32 || baid == IWL_RX_REORDER_DATA_INVALID_BAID {
            bail!(
                "RX_BAID_ALLOCATION_CONFIG_CMD ADD(sta_id={sta_id}, tid={tid}, ssn={ssn}, win={win}) failed (baid=0x{baid:x})"
            );
        }
        info!(
            sta_id,
            tid,
            ssn,
            win,
            baid,
            "Installed hardware RX Block Ack (A-MPDU) session in AX201 silicon!"
        );
        Ok(baid as u8)
    }

    /// Tear down a hardware RX Block Ack session (`RX_BAID_ALLOCATION_CONFIG_CMD` REMOVE) upon DELBA.
    pub fn remove_rx_ba_session(&mut self, sta_id: u8, tid: u8) -> Result<()> {
        let cmd = IwlRxBaidCfgCmdRemove {
            action: IWL_RX_BAID_ACTION_REMOVE.to_le(),
            sta_id_mask: (1u32 << sta_id).to_le(),
            tid: (tid as u32).to_le(),
            pad: 0,
        };
        let _ = self.send_cmd_sync(
            DATA_PATH_GROUP,
            RX_BAID_ALLOCATION_CONFIG_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(2),
        )?;
        info!(sta_id, tid, "Removed hardware RX Block Ack session");
        Ok(())
    }

    /// Enable hardware TX A-MPDU Block Ack aggregation on `tid` (`STA_MODIFY_TID_DISABLE_TX`).
    pub fn enable_tx_ba_tid(&mut self, sta_id: u8, tid: u8) -> Result<()> {
        let tid_disable_tx = !(1u16 << (tid & 0x0f));
        let cmd = IwlAddStaCmdV12 {
            add_modify: 1,
            mac_id_n_color: fw_id_and_color(0, 0).to_le(),
            sta_id,
            modify_mask: STA_MODIFY_TID_DISABLE_TX,
            tid_disable_tx: tid_disable_tx.to_le(),
            ..Default::default()
        };
        let resp = self.send_cmd_sync(LONG_GROUP, ADD_STA, 0, as_bytes(&cmd), Duration::from_secs(3))?;
        let status = resp.first().copied().unwrap_or(0);
        if status != ADD_STA_SUCCESS {
            bail!(
                "ADD_STA TX BA enable(sta_id={sta_id}, tid={tid}) failed (status=0x{status:02x})"
            );
        }
        info!(
            sta_id,
            tid,
            tid_disable_tx = format_args!("0x{tid_disable_tx:04x}"),
            "Enabled hardware TX A-MPDU aggregation on AX201!"
        );
        Ok(())
    }

    /// Install a hardware AES-CCMP-128 key (PTK unicast or GTK multicast) via `ADD_STA_KEY` (API v3).
    /// When `mfp && !mcast` (e.g., WPA3-SAE / 802.11w PMF), sets `STA_KEY_MFP` (`BIT(15)`) so AX201
    /// hardware encrypts/decrypts protected unicast management frames (ADDBA/DELBA/Deauth) with the
    /// 802.11w management CCMP nonce flag.
    pub fn install_ccmp_key(
        &mut self,
        sta_id: u8,
        key_offset: u8,
        key_id: u8,
        mcast: bool,
        mfp: bool,
        key: &[u8; 16],
    ) -> Result<()> {
        use zeroize::Zeroize;
        let mut key_flags = STA_KEY_FLG_CCM
            | STA_KEY_FLG_WEP_KEY_MAP
            | (((key_id as u16) & 0x03) << STA_KEY_FLG_KEYID_POS);
        if mcast {
            key_flags |= STA_KEY_MULTICAST;
        }
        if mfp && !mcast {
            key_flags |= STA_KEY_MFP;
        }
        let mut cmd = IwlAddStaKeyCmdV3 {
            sta_id,
            key_offset,
            key_flags: key_flags.to_le(),
            transmit_seq_cnt: if mcast { 0u64 } else { 1u64 }.to_le(),
            ..Default::default()
        };
        cmd.key[..16].copy_from_slice(key);

        let resp_res = self.send_cmd_sync(LONG_GROUP, ADD_STA_KEY, 0, as_bytes(&cmd), Duration::from_secs(3));
        cmd.key.zeroize();
        let resp = resp_res?;
        let status = resp.first().copied().unwrap_or(0);
        if status != ADD_STA_SUCCESS {
            bail!(
                "ADD_STA_KEY(sta_id={sta_id}, key_id={key_id}, mcast={mcast}, mfp={mfp}) failed (status=0x{status:02x})"
            );
        }
        info!(
            sta_id,
            key_offset,
            key_id,
            mcast,
            mfp = mfp && !mcast,
            "Installed hardware AES-CCMP-128 key in AX201 silicon!"
        );
        Ok(())
    }

    /// Configure AX201 firmware Wi-Fi 6 (802.11ax HE) station context (`STA_HE_CTXT_CMD` v2, 88B).
    pub fn configure_he_sta_context(&mut self, sta_id: u8, ap: &ScannedAp) -> Result<()> {
        let mut flags = 0u32;
        if ap.he_bss_color == 0 || ap.he_bss_color_disabled {
            flags |= STA_CTXT_HE_BSS_COLOR_DIS;
        }
        if ap.he_32bit_ba {
            flags |= STA_CTXT_HE_32BIT_BA_BITMAP;
        }
        if ap.he_ack_enabled {
            flags |= STA_CTXT_HE_ACK_ENABLED;
        }
        let cmd = IwlHeStaContextCmdV2 {
            sta_id,
            tid_limit: 8,
            flags: flags.to_le(),
            htc_flags: IWL_HE_HTC_SUPPORT.to_le(),
            bss_color: ap.he_bss_color,
            htc_trig_based_pkt_ext: ap.he_default_pe_dur,
            frame_time_rts_th: ap.he_txop_rts_th.to_le(),
            ..Default::default()
        };
        self.send_cmd_sync(
            DATA_PATH_GROUP,
            STA_HE_CTXT_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(3),
        )?;
        info!(
            sta_id,
            bss_color = ap.he_bss_color,
            color_dis = ap.he_bss_color_disabled,
            flags = format_args!("0x{flags:08x}"),
            "Configured AX201 Wi-Fi 6 (802.11ax HE) station context (STA_HE_CTXT_CMD v2)!"
        );
        Ok(())
    }

    /// Configure AX201 firmware TLC hardware rate scaling (`TLC_MNG_CONFIG_CMD` v4):
    /// - 802.11ax HE (Wi-Fi 6): 160/80/40/20 MHz, 2x2 MIMO MCS 0..11 (1024-QAM, up to 2.4 Gbps PHY!)
    /// - 802.11ac VHT (Wi-Fi 5): 80/40/20 MHz, 2x2 MIMO MCS 0..9, SGI, STBC, LDPC (up to 866.7 Mbps PHY!)
    /// - 802.11n HT (Wi-Fi 4): 40/20 MHz, 2x2 MIMO MCS 0..15, SGI, STBC (up to 300 Mbps PHY!)
    /// - Legacy OFDM/CCK fallback (up to 54 Mbps PHY)
    pub fn configure_tlc_rate_scaling(
        &mut self,
        sta_id: u8,
        is_5ghz: bool,
        tx_chains: u32,
        width: u8,
        ht_cap: bool,
        vht_cap: bool,
        he_cap: bool,
    ) -> Result<()> {
        let chains = if tx_chains != 0 { (tx_chains & 0x3) as u8 } else { 0x3 };
        let two_streams = chains.count_ones() >= 2;
        let non_ht_rates: u16 = if is_5ghz { 0x0ff0 } else { 0x0fff };

        let (mode, mode_name, max_ch_width, sgi_supp, flags, mcs_mask, max_mpdu_len): (
            u8,
            &str,
            u8,
            u8,
            u16,
            u16,
            u16,
        ) = if he_cap {
            let cw = if is_5ghz { width.min(3) } else { width.min(1) };
            (
                IWL_TLC_MNG_MODE_HE,
                "HE (Wi-Fi 6 / 802.11ax)",
                cw,
                0, // HE uses GI/LTF signaling, not HT/VHT SGI bitmap
                IWL_TLC_MNG_CFG_FLAGS_STBC_MSK | IWL_TLC_MNG_CFG_FLAGS_LDPC_MSK,
                0x0fff, // HE MCS 0..11 (1024-QAM!)
                3895,
            )
        } else if is_5ghz && vht_cap {
            let cw = width.min(2);
            let sgi = match cw {
                2 => 0x07, // 20 + 40 + 80 MHz SGI
                1 => 0x03, // 20 + 40 MHz SGI
                _ => 0x01, // 20 MHz SGI
            };
            (
                IWL_TLC_MNG_MODE_VHT,
                "VHT (802.11ac)",
                cw,
                sgi,
                IWL_TLC_MNG_CFG_FLAGS_STBC_MSK | IWL_TLC_MNG_CFG_FLAGS_LDPC_MSK,
                0x03ff, // VHT MCS 0..9
                3895,
            )
        } else if ht_cap {
            let cw = width.min(1);
            let sgi = if cw >= 1 { 0x03 } else { 0x01 };
            (
                IWL_TLC_MNG_MODE_HT,
                "HT (802.11n)",
                cw,
                sgi,
                IWL_TLC_MNG_CFG_FLAGS_STBC_MSK,
                0x00ff, // HT MCS 0..7 per spatial stream (2x2 = MCS 0..15)
                3839,
            )
        } else {
            (IWL_TLC_MNG_MODE_NON_HT, "Legacy OFDM/CCK", 0, 0, 0, 0, 0)
        };

        let mut ht_rates = [[0u16; 3]; 2];
        if mcs_mask != 0 {
            ht_rates[0][0] = mcs_mask.to_le();
            if two_streams {
                ht_rates[1][0] = mcs_mask.to_le();
            }
            if max_ch_width >= 3 {
                // Populate IWL_TLC_MCS_PER_BW_160 (index 1) for 160 MHz Wi-Fi 6!
                ht_rates[0][1] = mcs_mask.to_le();
                if two_streams {
                    ht_rates[1][1] = mcs_mask.to_le();
                }
            }
        }

        let cmd = IwlTlcConfigCmdV4 {
            sta_id,
            reserved1: [0; 3],
            max_ch_width,
            mode,
            chains,
            sgi_ch_width_supp: sgi_supp,
            flags: flags.to_le(),
            non_ht_rates: non_ht_rates.to_le(),
            ht_rates,
            max_mpdu_len: max_mpdu_len.to_le(),
            max_tx_op: 0,
        };
        self.send_cmd_sync(
            DATA_PATH_GROUP,
            TLC_MNG_CONFIG_CMD,
            0,
            as_bytes(&cmd),
            Duration::from_secs(3),
        )?;
        let bw_mhz = match max_ch_width {
            3 => 160,
            2 => 80,
            1 => 40,
            _ => 20,
        };
        info!(
            sta_id,
            mode = mode_name,
            bw_mhz,
            nss = if two_streams { 2 } else { 1 },
            chains = format_args!("0x{chains:x}"),
            sgi = format_args!("0x{sgi_supp:02x}"),
            mcs = format_args!("0x{mcs_mask:04x}"),
            "Configured AX201 firmware TLC hardware rate scaling!"
        );
        Ok(())
    }
}

/// Scan-table key `(bssid, ssid, channel, rsn_ie_raw)`. Also used as the identity of a
/// handshake-verified ("pinned") BSS so a pinned tuple replayed under another SSID is not pinned.
pub type ScanEntryKey = ([u8; 6], String, u8, Vec<u8>);

const MAX_SCAN_ENTRIES: usize = 256;
const MAX_SCAN_ENTRIES_PER_BSSID: usize = 4;
const MAX_SCAN_ENTRIES_PER_CHANNEL: usize = 48;

/// Single security bit kept in the scan ranking: SAE-capable (WPA3-SAE or WPA2/WPA3 transition).
/// It stops strong WPA2-claiming spoofs from evicting an unpinned real SAE AP (which would let
/// the client fall back to a WPA2 4-way handshake with the attacker).
fn sae_capable(sec: &crate::ieee80211::WifiSecurity) -> bool {
    use crate::ieee80211::WifiSecurity;
    matches!(sec, WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition)
}

/// Insert a discovered AP into the scan table keyed by `(bssid, ssid, channel, rsn_ie_raw)`.
/// Enforces per-(BSSID, channel), per-channel and global quotas, evicting the lowest-ranked
/// entry by `(priority SSID, pinned, SAE-capable, RSSI)`. Pinned (handshake-verified) entries are
/// never evicted, and spoofed copies of a BSSID on one channel never count against (or evict)
/// that BSSID's entries on another channel.
fn insert_scan_ap(
    aps: &mut BTreeMap<ScanEntryKey, ScannedAp>,
    ap: ScannedAp,
    priority_ssids: &[String],
    pinned: &[ScanEntryKey],
) {
    let key: ScanEntryKey = (ap.bssid, ap.ssid.clone(), ap.channel, ap.rsn_ie_raw.clone());
    if let Some(existing) = aps.get_mut(&key) {
        existing.beacons_seen = existing.beacons_seen.saturating_add(1);
        if ap.rssi_dbm > existing.rssi_dbm {
            // Refresh capability & PHY fields from the stronger authentic beacon so a weak
            // spoofed first beacon cannot permanently poison WMM/VHT/HE/beacon_interval.
            let seen = existing.beacons_seen;
            *existing = ap;
            existing.beacons_seen = seen;
        }
        return;
    }

    let is_priority = !ap.ssid.is_empty() && priority_ssids.iter().any(|s| s == &ap.ssid);
    let in_rank = (is_priority, pinned.contains(&key), sae_capable(&ap.security), ap.rssi_dbm);
    let entry_rank = |k: &ScanEntryKey, v: &ScannedAp| {
        let v_prio = !v.ssid.is_empty() && priority_ssids.iter().any(|s| s == &v.ssid);
        (v_prio, pinned.contains(k), sae_capable(&v.security), v.rssi_dbm)
    };
    // An entry may be evicted only if it is not pinned and ranks strictly below `ap`.
    let evictable =
        |k: &ScanEntryKey, v: &ScannedAp| !pinned.contains(k) && in_rank > entry_rank(k, v);

    // Determine all required evictions BEFORE mutating `aps` so a failed per-channel or global
    // quota check never evicts a per-BSSID entry without inserting `ap`.
    let mut victims: Vec<ScanEntryKey> = Vec::new();

    // Per-(BSSID, channel) quota: prevent 1 spoofed BSSID with 256 random RSN IEs from filling
    // the table. Counted per channel so spoofs of a real BSSID on Ch 1 (scanned before 5 GHz)
    // can neither fill the real AP's quota nor evict its entry on another channel.
    let bssid_count = aps
        .keys()
        .filter(|k| k.0 == ap.bssid && k.2 == ap.channel)
        .count();
    if bssid_count >= MAX_SCAN_ENTRIES_PER_BSSID {
        if let Some(victim) = aps
            .iter()
            .filter(|(k, v)| k.0 == ap.bssid && k.2 == ap.channel && evictable(k, v))
            .min_by_key(|(k, v)| entry_rank(k, v))
            .map(|(k, _)| k.clone())
        {
            victims.push(victim);
        } else {
            return;
        }
    }

    // Per-channel quota: prevent a flood on Channel 1 from filling all 256 slots before 5 GHz!
    let ch_count = aps
        .keys()
        .filter(|k| k.2 == ap.channel && !victims.contains(k))
        .count();
    if ch_count >= MAX_SCAN_ENTRIES_PER_CHANNEL {
        if let Some(victim) = aps
            .iter()
            .filter(|(k, v)| k.2 == ap.channel && !victims.contains(k) && evictable(k, v))
            .min_by_key(|(k, v)| entry_rank(k, v))
            .map(|(k, _)| k.clone())
        {
            victims.push(victim);
        } else {
            return;
        }
    }

    // Global cap: evict the lowest-ranked non-pinned entry by (priority, pinned, SAE, rssi)
    if aps.len().saturating_sub(victims.len()) >= MAX_SCAN_ENTRIES {
        if let Some(victim) = aps
            .iter()
            .filter(|(k, v)| !victims.contains(k) && evictable(k, v))
            .min_by_key(|(k, v)| entry_rank(k, v))
            .map(|(k, _)| k.clone())
        {
            victims.push(victim);
        } else {
            return;
        }
    }

    for v in victims {
        aps.remove(&v);
    }
    aps.insert(key, ap);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_table_blocks_ch1_bssid_ssid_shadowing_and_256_entry_exhaustion() {
        let mut aps = BTreeMap::new();
        let priority = vec!["HomeWiFi".to_string()];
        let real_bssid = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];
        let real_rsn = vec![0x30, 0x14, 0x01, 0x00];

        // Attacker sends bogus SSID copying (real_bssid, real_rsn) on Ch 1 + floods 255 dummy APs
        for i in 0u16..256 {
            let mut ap = ScannedAp {
                bssid: if i == 0 {
                    real_bssid
                } else {
                    [0xaa, 0xbb, (i >> 8) as u8, i as u8, 0x01, 0x02]
                },
                ssid: format!("FakeAP-{i}"),
                channel: 1,
                rssi_dbm: -45,
                security: crate::ieee80211::WifiSecurity::Wpa2Psk,
                rsn_ie_raw: real_rsn.clone(),
                rsn_mfpc: true,
                rsn_mfpr: false,
                rsn_psk_sha256: false,
                wifi6_he: false,
                he_bss_color: 0,
                he_bss_color_disabled: false,
                he_32bit_ba: false,
                he_ack_enabled: false,
                he_default_pe_dur: 0,
                he_txop_rts_th: 0,
                ht_cap: false,
                ht_secondary_offset: 0,
                vht_cap: false,
                vht_chan_width: 0,
                vht_center_ch: 0,
                vht_center_ch1: 0,
                wmm_supported: true,
                beacon_interval: 100,
                capability: 0x0011,
                beacons_seen: 1,
            };
            if i > 0 {
                ap.channel = ((i % 11) + 1) as u8;
            }
            insert_scan_ap(&mut aps, ap, &priority, &[]);
        }

        // Regression: 4 spoofed Ch1 WPA2-PSK beacons copying (real_bssid, "HomeWiFi") with
        // 4 distinct RSN IEs MUST NOT fill the per-BSSID quota and block the 5 GHz WPA3-SAE AP!
        for j in 0..4u8 {
            let mut fake_rsn = vec![0x30, 0x14, 0x01, 0x00];
            fake_rsn.push(j);
            let spoof_wpa2 = ScannedAp {
                bssid: real_bssid,
                ssid: "HomeWiFi".into(),
                channel: 1,
                rssi_dbm: -25,
                security: crate::ieee80211::WifiSecurity::Wpa2Psk,
                rsn_ie_raw: fake_rsn,
                rsn_mfpc: false,
                rsn_mfpr: false,
                rsn_psk_sha256: false,
                wifi6_he: false,
                he_bss_color: 0,
                he_bss_color_disabled: false,
                he_32bit_ba: false,
                he_ack_enabled: false,
                he_default_pe_dur: 0,
                he_txop_rts_th: 0,
                ht_cap: true,
                ht_secondary_offset: 0,
                vht_cap: false,
                vht_chan_width: 0,
                vht_center_ch: 0,
                vht_center_ch1: 0,
                wmm_supported: true,
                beacon_interval: 100,
                capability: 0x0011,
                beacons_seen: 1,
            };
            insert_scan_ap(&mut aps, spoof_wpa2, &priority, &[]);
        }

        // Now real 5 GHz WPA3-SAE AP arrives on Ch 36 with SAME (real_bssid, real_rsn)
        let real_ap = ScannedAp {
            bssid: real_bssid,
            ssid: "HomeWiFi".into(),
            channel: 36,
            rssi_dbm: -62,
            security: crate::ieee80211::WifiSecurity::Wpa3Sae,
            rsn_ie_raw: real_rsn,
            rsn_mfpc: true,
            rsn_mfpr: true,
            rsn_psk_sha256: false,
            wifi6_he: true,
            he_bss_color: 1,
            he_bss_color_disabled: false,
            he_32bit_ba: false,
            he_ack_enabled: false,
            he_default_pe_dur: 0,
            he_txop_rts_th: 0,
            ht_cap: true,
            ht_secondary_offset: 0,
            vht_cap: true,
            vht_chan_width: 1,
            vht_center_ch: 42,
            vht_center_ch1: 0,
            wmm_supported: true,
            beacon_interval: 100,
            capability: 0x0011,
            beacons_seen: 1,
        };
        insert_scan_ap(&mut aps, real_ap, &priority, &[]);

        assert!(
            aps.values()
                .any(|a| a.ssid == "HomeWiFi" && a.channel == 36 && a.bssid == real_bssid),
            "Priority 5 GHz SAE AP must never be shadowed or dropped by Ch 1 floods"
        );
    }

    fn mk_scan_ap(
        bssid: [u8; 6],
        ssid: &str,
        channel: u8,
        rssi_dbm: i8,
        security: crate::ieee80211::WifiSecurity,
        rsn_ie_raw: Vec<u8>,
    ) -> ScannedAp {
        ScannedAp {
            bssid,
            ssid: ssid.into(),
            channel,
            rssi_dbm,
            security,
            rsn_ie_raw,
            rsn_mfpc: true,
            rsn_mfpr: false,
            rsn_psk_sha256: false,
            wifi6_he: false,
            he_bss_color: 0,
            he_bss_color_disabled: false,
            he_32bit_ba: false,
            he_ack_enabled: false,
            he_default_pe_dur: 0,
            he_txop_rts_th: 0,
            ht_cap: true,
            ht_secondary_offset: 0,
            vht_cap: false,
            vht_chan_width: 0,
            vht_center_ch: 0,
            vht_center_ch1: 0,
            wmm_supported: true,
            beacon_interval: 100,
            capability: 0x0011,
            beacons_seen: 1,
        }
    }

    fn scan_key(ap: &ScannedAp) -> ScanEntryKey {
        (ap.bssid, ap.ssid.clone(), ap.channel, ap.rsn_ie_raw.clone())
    }

    fn has_entry(aps: &BTreeMap<ScanEntryKey, ScannedAp>, key: &ScanEntryKey) -> bool {
        aps.contains_key(key)
    }

    const REAL_BSSID: [u8; 6] = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60];

    /// Fill channel `ch` up to the per-channel quota with non-priority filler APs so later
    /// inserts on that channel must evict.
    fn fill_channel(aps: &mut BTreeMap<ScanEntryKey, ScannedAp>, ch: u8, rssi: i8) {
        use crate::ieee80211::WifiSecurity;
        for i in 0..MAX_SCAN_ENTRIES_PER_CHANNEL {
            let ap = mk_scan_ap(
                [0xaa, 0xbb, ch, i as u8, 0x01, 0x02],
                &format!("Filler-{ch}-{i}"),
                ch,
                rssi,
                WifiSecurity::Wpa3Sae,
                vec![0x30, 0x02, 0x01, 0x00],
            );
            insert_scan_ap(aps, ap, &[], &[]);
        }
    }

    #[test]
    fn sae_claiming_ch1_spoofs_cannot_block_pinned_real_wpa2_ap() {
        use crate::ieee80211::WifiSecurity;
        let priority = vec!["HomeWiFi".to_string()];
        let real_rsn = vec![0x30, 0x14, 0x01, 0x00, 0xaa];
        let real = mk_scan_ap(REAL_BSSID, "HomeWiFi", 36, -70, WifiSecurity::Wpa2Psk, real_rsn);
        let pinned = vec![scan_key(&real)];

        let mut aps = BTreeMap::new();
        // Ch 36 is already full of strong SAE-claiming entries: the real WPA2 AP must evict one.
        fill_channel(&mut aps, 36, -30);
        // 4 SAE-claiming spoofs with the real BSSID + SSID on Ch 1 (scanned before 5 GHz).
        for j in 0..4u8 {
            let spoof = mk_scan_ap(
                REAL_BSSID,
                "HomeWiFi",
                1,
                -20,
                WifiSecurity::Wpa3Sae,
                vec![0x30, 0x14, 0x01, 0x00, j],
            );
            insert_scan_ap(&mut aps, spoof, &priority, &pinned);
        }
        insert_scan_ap(&mut aps, real.clone(), &priority, &pinned);
        assert!(has_entry(&aps, &scan_key(&real)), "pinned real WPA2 AP must be in the table");

        // More spoofs afterwards (same channel, strong, SAE-claiming) must never evict it.
        for j in 0..8u8 {
            let spoof = mk_scan_ap(
                REAL_BSSID,
                "HomeWiFi",
                36,
                -20,
                WifiSecurity::Wpa3Sae,
                vec![0x30, 0x14, 0x02, 0x00, j],
            );
            insert_scan_ap(&mut aps, spoof, &priority, &pinned);
        }
        assert!(has_entry(&aps, &scan_key(&real)), "pinned entry must never be a victim");
    }

    #[test]
    fn strong_wpa2_spoofs_cannot_evict_or_block_unpinned_real_sae_ap() {
        use crate::ieee80211::WifiSecurity;
        let priority = vec!["HomeWiFi".to_string()];
        let real = mk_scan_ap(
            REAL_BSSID,
            "HomeWiFi",
            36,
            -62,
            WifiSecurity::Wpa3Sae,
            vec![0x30, 0x14, 0x01, 0x00, 0xaa],
        );
        let spoof = |j: u8| {
            mk_scan_ap(
                REAL_BSSID,
                "HomeWiFi",
                36,
                -25,
                WifiSecurity::Wpa2Psk,
                vec![0x30, 0x14, 0x01, 0x00, j],
            )
        };

        // Spoofs first: they fill the (bssid, channel) quota, the real SAE AP must still get in.
        let mut aps = BTreeMap::new();
        for j in 0..4u8 {
            insert_scan_ap(&mut aps, spoof(j), &priority, &[]);
        }
        insert_scan_ap(&mut aps, real.clone(), &priority, &[]);
        assert!(has_entry(&aps, &scan_key(&real)), "real SAE AP blocked by WPA2 spoofs");

        // Real SAE AP first: later strong WPA2 spoofs must never evict it.
        let mut aps = BTreeMap::new();
        insert_scan_ap(&mut aps, real.clone(), &priority, &[]);
        for j in 0..8u8 {
            insert_scan_ap(&mut aps, spoof(j), &priority, &[]);
        }
        assert!(has_entry(&aps, &scan_key(&real)), "real SAE AP evicted by WPA2 spoofs");

        // Same with a full channel: per-channel eviction must not pick the SAE AP either.
        let mut aps = BTreeMap::new();
        insert_scan_ap(&mut aps, real.clone(), &priority, &[]);
        for i in 0..(2 * MAX_SCAN_ENTRIES_PER_CHANNEL) {
            let ap = mk_scan_ap(
                [0xcc, 0xdd, 0x00, i as u8, 0x01, 0x02],
                "HomeWiFi",
                36,
                -25,
                WifiSecurity::Wpa2Psk,
                vec![0x30, 0x02, 0x01, 0x00],
            );
            insert_scan_ap(&mut aps, ap, &priority, &[]);
        }
        assert!(has_entry(&aps, &scan_key(&real)), "real SAE AP evicted by channel flood");
    }

    #[test]
    fn pinned_tuple_copied_under_other_ssids_does_not_block_real_pinned_entry() {
        use crate::ieee80211::WifiSecurity;
        let priority = vec!["HomeWiFi".to_string()];
        let real_rsn = vec![0x30, 0x14, 0x01, 0x00, 0xaa];
        let real = mk_scan_ap(REAL_BSSID, "HomeWiFi", 36, -70, WifiSecurity::Wpa2Psk, real_rsn.clone());
        let pinned = vec![scan_key(&real)];

        let mut aps = BTreeMap::new();
        // Attacker replays the pinned (bssid, channel, rsn) under 4 other SSIDs first.
        for j in 0..4u8 {
            let copy = mk_scan_ap(
                REAL_BSSID,
                &format!("Other-{j}"),
                36,
                -20,
                WifiSecurity::Wpa3Sae,
                real_rsn.clone(),
            );
            assert!(!pinned.contains(&scan_key(&copy)));
            insert_scan_ap(&mut aps, copy, &priority, &pinned);
        }
        insert_scan_ap(&mut aps, real.clone(), &priority, &pinned);
        assert!(has_entry(&aps, &scan_key(&real)), "copies under other SSIDs blocked the real AP");
    }

    #[test]
    fn ch1_bssid_spoofs_do_not_consume_real_aps_quota_on_other_channel() {
        use crate::ieee80211::WifiSecurity;
        let priority = vec!["HomeWiFi".to_string()];
        let real = mk_scan_ap(
            REAL_BSSID,
            "HomeWiFi",
            36,
            -70,
            WifiSecurity::Wpa2Psk,
            vec![0x30, 0x14, 0x01, 0x00, 0xaa],
        );

        // No pins: 4 stronger SAE-claiming spoofs with the real BSSID on Ch 1 come first.
        let mut aps = BTreeMap::new();
        for j in 0..4u8 {
            let spoof = mk_scan_ap(
                REAL_BSSID,
                "HomeWiFi",
                1,
                -20,
                WifiSecurity::Wpa3Sae,
                vec![0x30, 0x14, 0x01, 0x00, j],
            );
            insert_scan_ap(&mut aps, spoof, &priority, &[]);
        }
        assert_eq!(aps.len(), 4);
        insert_scan_ap(&mut aps, real.clone(), &priority, &[]);
        assert!(has_entry(&aps, &scan_key(&real)), "per-(bssid, channel) quota must apply");
        assert_eq!(aps.len(), 5, "no Ch 1 entry should have been evicted either");
    }

    #[test]
    fn umac_scan_struct_sizes_match_linux_iwlwifi_v15_v17() {
        assert_eq!(std::mem::size_of::<IwlScanConfigV5>(), 12);
        assert_eq!(std::mem::size_of::<IwlScanChannelCfgUmac>(), 8);
        assert_eq!(std::mem::size_of::<IwlScanGeneralParamsV11>(), 36);
        assert_eq!(std::mem::size_of::<IwlScanChannelParamsV7>(), 4 + 67 * 8);
        assert_eq!(std::mem::size_of::<IwlScanPeriodicParamsV1>(), 12);
        assert_eq!(std::mem::size_of::<IwlSsidIe>(), 34);
        assert_eq!(std::mem::size_of::<IwlScanProbeReq>(), 20 + 512);
        assert!(std::mem::size_of::<IwlScanReqUmacV17>() < 2048);
    }

    #[test]
    fn phase2_mvm_command_struct_sizes_match_linux_iwlwifi() {
        assert_eq!(std::mem::size_of::<IwlFwChannelInfo>(), 8);
        assert_eq!(std::mem::size_of::<IwlPhyContextCmdV4>(), 32);
        assert_eq!(std::mem::size_of::<IwlRlcConfigCmdV2>(), 32);
        assert_eq!(std::mem::size_of::<IwlTlcConfigCmdV4>(), 28);
        assert_eq!(std::mem::size_of::<IwlHeBackoffConf>(), 8);
        assert_eq!(std::mem::size_of::<IwlHeStaContextCmdV2>(), 88);
        assert_eq!(std::mem::size_of::<IwlRxBaidCfgCmdAlloc>(), 16);
        assert_eq!(std::mem::size_of::<IwlRxBaidCfgCmdRemove>(), 16);
        assert_eq!(std::mem::size_of::<IwlAcQos>(), 8);
        assert_eq!(std::mem::size_of::<IwlMacDataSta>(), 44);
        assert_eq!(std::mem::size_of::<IwlMacCtxCmd>(), 148);
        assert_eq!(std::mem::size_of::<IwlMcastFilterCmd>(), 12);
        assert_eq!(std::mem::size_of::<IwlBindingCmdV2>(), 28);
        assert_eq!(std::mem::size_of::<IwlTimeQuotaDataV2>(), 16);
        assert_eq!(std::mem::size_of::<IwlTimeQuotaCmdV2>(), 64);
        assert_eq!(std::mem::size_of::<IwlSessionProtCmd>(), 24);
        assert_eq!(std::mem::size_of::<IwlAddStaCmdV12>(), 48);
        assert_eq!(std::mem::size_of::<IwlAddStaKeyCmdV3>(), 76);
    }
}
