//! Pure-Rust Gen2 TVQM Data & Management TX Queue (`SCD_QUEUE_CFG` + `TX_CMD` v9)
//! for Intel AX201 (`QuZ` / `22000` family).

use crate::csr::NicRegs;
use crate::mvm::{DATA_PATH_GROUP, MvmClient};
use crate::ring::{IwlTfhTb, IwlTfhTfd};
use crate::vfio::{DmaBuffer, VfioPciDevice};
use anyhow::{Result, bail};
use std::sync::atomic::{Ordering, fence};
use tracing::info;

pub const SCD_QUEUE_CONFIG_CMD: u8 = 0x17;
pub const TX_CMD: u8 = 0x1c;
const IWL_SCD_QUEUE_ADD: u32 = 0;

pub const IWL_MGMT_TID: u8 = 15;
pub const IWL_DATA_TID_BE: u8 = 0;

// Gen2 (`22000` / AX201) `enum iwl_tx_cmd_flags` for `iwl_tx_cmd_v9.flags`
pub const IWL_TX_FLAGS_CMD_RATE: u32 = 1 << 0;
pub const IWL_TX_FLAGS_ENCRYPT_DIS: u32 = 1 << 1;
pub const IWL_TX_FLAGS_HIGH_PRI: u32 = 1 << 2;

// `enum iwl_tx_offload_assist_flags_pos`
const TX_CMD_OFFLD_MH_SIZE_POS: u16 = 8;
const TX_CMD_OFFLD_PAD_BIT: u16 = 1 << 13;

// `fw_rates_ver = 2` rate_n_flags for AX201 (`QuZ-77`, TX_CMD API v9):
// bits [10:8] = MOD_TYPE (0 = CCK, 1 = Legacy OFDM), bits [3:0] = rate index, bit 14 = ANT_A
const RATE_MOD_CCK: u32 = 0 << 8;
const RATE_MOD_OFDM: u32 = 1 << 8;
const RATE_ANT_A: u32 = 1 << 14;
pub const RATE_6M_5GHZ_ANT_A: u32 = RATE_MOD_OFDM | RATE_ANT_A; // rate index 0
pub const RATE_24M_OFDM_ANT_A: u32 = RATE_MOD_OFDM | 4 | RATE_ANT_A;
pub const RATE_1M_24GHZ_ANT_A: u32 = RATE_MOD_CCK | RATE_ANT_A; // rate index 0

const TXQ_RING_SIZE: usize = 256;
const TXQ_BUF_SLOTS: usize = 256;
const TXQ_BUF_SIZE: usize = 4096;
/// Maximum in-flight TFDs allowed before backpressure halts TAP reads (leaves 8 guard slots).
const TXQ_MAX_IN_FLIGHT: usize = TXQ_RING_SIZE - 8;

/// Gen2 hardware requirement (`IWL_FIRST_TB_SIZE`): TB0 MUST be 20 bytes
/// (`iwl_cmd_header`[4] + `iwl_tx_cmd_v9`[0..16] up through `dram_info`).
const IWL_FIRST_TB_SIZE: usize = 20;

/// `struct iwl_scd_queue_cfg_cmd` (API v3 on `QuZ-77`, `DATA_PATH_GROUP = 0x05`, `0x17`, 36 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlScdQueueCfgCmdV3 {
    operation: u32,
    sta_mask: u32,
    tid: u8,
    reserved: [u8; 3],
    flags: u32,
    cb_size: u32,
    bc_dram_addr: u64,
    tfdq_dram_addr: u64,
}

/// `struct iwl_dram_sec_info` (8 bytes packed)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlDramSecInfo {
    pn_low: u32,
    pn_high: u16,
    aux_info: u16,
}

/// `struct iwl_tx_cmd_v9` (20 bytes packed — TX_CMD API v9 on AX201 `QuZ-77`)
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
struct IwlTxCmdV9 {
    len: u16,
    offload_assist: u16,
    flags: u32,
    dram_info: IwlDramSecInfo,
    rate_n_flags: u32,
}

pub struct Gen2TxQueue {
    pub queue_id: u16,
    pub sta_id: u8,
    pub tid: u8,
    tfd_ring: DmaBuffer,
    bc_tbl: DmaBuffer,
    frame_bufs: Vec<DmaBuffer>,
    write_ptr: u16,
    read_ptr: u16,
}

impl Gen2TxQueue {
    /// Allocate a VT-d DMA TFD ring + byte-count table and register it with AX201 firmware via `SCD_QUEUE_CFG`.
    pub fn open(
        dev: &VfioPciDevice,
        mvm: &mut MvmClient<'_>,
        sta_id: u8,
        tid: u8,
    ) -> Result<Self> {
        // TX descriptors and byte-count table are strictly device-read-only under Intel VT-d.
        let tfd_ring = dev.alloc_dma_ro(TXQ_RING_SIZE * std::mem::size_of::<IwlTfhTfd>())?;
        // Pre-AX210 byte count table: 256 + 64 duplicate entries * 2 bytes = 640 bytes
        let bc_tbl = dev.alloc_dma_ro((TXQ_RING_SIZE + 64) * 2)?;
        // Frame buffers contain TB0 (`iwl_tx_cmd_v9.dram_info`), into which AX201 crypto hardware
        // writes back the CCMP packet number (matching Linux `dma_pool_zalloc` coherent RW TB0).
        let mut frame_bufs = Vec::with_capacity(TXQ_BUF_SLOTS);
        for _ in 0..TXQ_BUF_SLOTS {
            frame_bufs.push(dev.alloc_dma(TXQ_BUF_SIZE)?);
        }

        let cfg = IwlScdQueueCfgCmdV3 {
            operation: IWL_SCD_QUEUE_ADD.to_le(),
            sta_mask: (1u32 << sta_id).to_le(),
            tid,
            reserved: [0; 3],
            flags: 0,
            // cb_size = ilog2(256) - 3 = 5
            cb_size: (TXQ_RING_SIZE.trailing_zeros() - 3).to_le(),
            bc_dram_addr: bc_tbl.iova().to_le(),
            tfdq_dram_addr: tfd_ring.iova().to_le(),
        };
        let cfg_bytes = unsafe {
            std::slice::from_raw_parts(
                (&cfg as *const IwlScdQueueCfgCmdV3).cast::<u8>(),
                std::mem::size_of::<IwlScdQueueCfgCmdV3>(),
            )
        };
        let resp = match mvm.send_cmd_sync(
            DATA_PATH_GROUP,
            SCD_QUEUE_CONFIG_CMD,
            0,
            cfg_bytes,
            std::time::Duration::from_secs(3),
        ) {
            Ok(r) => r,
            Err(e) => {
                // Halt AX201 DMA before local VT-d DMA buffers drop in case firmware partially armed the ring.
                mvm.regs().stop_and_reset();
                return Err(e);
            }
        };
        if resp.len() < 6 {
            mvm.regs().stop_and_reset();
            bail!(
                "SCD_QUEUE_CFG response too short ({} bytes, need >= 6)",
                resp.len()
            );
        }
        let queue_id = u16::from_le_bytes([resp[0], resp[1]]);
        let rsp_flags = u16::from_le_bytes([resp[2], resp[3]]);
        let write_ptr = u16::from_le_bytes([resp[4], resp[5]]) & ((TXQ_RING_SIZE - 1) as u16);
        if queue_id == 0 || queue_id >= 512 {
            mvm.regs().stop_and_reset();
            bail!(
                "SCD_QUEUE_CONFIG_CMD failed for sta={sta_id} tid={tid} (qid={queue_id}, flags=0x{rsp_flags:04x})"
            );
        }
        info!(
            queue_id,
            sta_id,
            tid,
            write_ptr,
            rsp_flags = format_args!("0x{rsp_flags:04x}"),
            "Opened Gen2 TVQM TX queue on AX201"
        );

        Ok(Self {
            queue_id,
            sta_id,
            tid,
            tfd_ring,
            bc_tbl,
            frame_bufs,
            write_ptr,
            read_ptr: write_ptr,
        })
    }

    /// Number of unacknowledged TFDs currently in flight on this TX ring.
    pub fn in_flight(&self) -> usize {
        ((self.write_ptr as usize) + TXQ_RING_SIZE - (self.read_ptr as usize)) % TXQ_RING_SIZE
    }

    /// Returns `true` when the TX ring has reached its flow-control high-water mark (`TXQ_MAX_IN_FLIGHT`).
    pub fn is_full(&self) -> bool {
        self.in_flight() >= TXQ_MAX_IN_FLIGHT
    }

    /// Advance `read_ptr` past `new_read_ptr` if it lies within the currently occupied `[read_ptr, write_ptr]` window.
    pub fn reclaim_to(&mut self, new_read_ptr: u16) {
        let target = (new_read_ptr as usize) % TXQ_RING_SIZE;
        let in_fl = self.in_flight();
        let adv = (target + TXQ_RING_SIZE - (self.read_ptr as usize)) % TXQ_RING_SIZE;
        if adv > 0 && adv <= in_fl {
            self.read_ptr = target as u16;
        }
    }

    /// Reclaim completed TFD slot from a `TX_CMD` (`0x1c`) completion notification sequence number.
    pub fn on_tx_resp(&mut self, seq: u16) -> bool {
        let qid_low = (seq >> 8) & 0x1f;
        if qid_low != (self.queue_id & 0x1f) {
            return false;
        }
        let next_idx = (((seq & 0xff) as usize) + 1) % TXQ_RING_SIZE;
        self.reclaim_to(next_idx as u16);
        true
    }

    /// Reclaim completed aggregated TFDs from a Gen2 `BA_NOTIF` (`0xc5`) `(q_num, tfd_index)` update.
    pub fn on_ba_notif(&mut self, q_num: u16, tfd_index: u16) -> bool {
        if q_num != self.queue_id {
            return false;
        }
        self.reclaim_to((tfd_index as usize % TXQ_RING_SIZE) as u16);
        true
    }

    /// Transmit a raw 802.11 Management or Data frame over this Gen2 TVQM TX queue.
    ///
    /// - `mac_hdr_len`: 802.11 MAC header length in bytes (24 for non-QoS, 26 for QoS).
    /// - `encrypt`: if `true`, clears `IWL_TX_FLAGS_ENCRYPT_DIS` so AX201 firmware inserts
    ///   the 8-byte CCMP IV, encrypts with the installed PTK, and appends the 8-byte CCMP MIC.
    /// - `high_pri`: sets `IWL_TX_FLAGS_HIGH_PRI` (recommended for Mgmt & EAPOL).
    /// - `fixed_rate`: optional legacy `rate_n_flags` override (`IWL_TX_FLAGS_CMD_RATE`).
    pub fn send_80211_frame(
        &mut self,
        regs: &NicRegs<'_>,
        frame: &[u8],
        mac_hdr_len: usize,
        encrypt: bool,
        high_pri: bool,
        fixed_rate: Option<u32>,
    ) -> Result<()> {
        if frame.len() < mac_hdr_len || mac_hdr_len < 24 || mac_hdr_len > 36 {
            bail!("Invalid 802.11 frame/header length (frame={}, hdr={mac_hdr_len})", frame.len());
        }
        if self.is_full() {
            bail!(
                "TX queue {} full ({} / {TXQ_RING_SIZE} TFDs in flight; flow-control backpressure)",
                self.queue_id,
                self.in_flight()
            );
        }

        let need_pad = (mac_hdr_len % 4) != 0;
        let pad_bytes = if need_pad { 2 } else { 0 };
        let tx_hdr_len = 4 + std::mem::size_of::<IwlTxCmdV9>();
        let total_len = tx_hdr_len + frame.len() + pad_bytes;
        if total_len > TXQ_BUF_SIZE {
            bail!("802.11 TX frame too large ({total_len} > {TXQ_BUF_SIZE})");
        }

        let mut flags = 0u32;
        if !encrypt {
            flags |= IWL_TX_FLAGS_ENCRYPT_DIS;
        }
        if high_pri {
            flags |= IWL_TX_FLAGS_HIGH_PRI;
        }
        let rate_n_flags = if let Some(rate) = fixed_rate {
            flags |= IWL_TX_FLAGS_CMD_RATE;
            rate
        } else {
            0
        };

        let mut offload_assist = ((mac_hdr_len / 2) as u16) << TX_CMD_OFFLD_MH_SIZE_POS;
        if need_pad {
            offload_assist |= TX_CMD_OFFLD_PAD_BIT;
        }

        let idx = (self.write_ptr as usize) % TXQ_RING_SIZE;
        let seq: u16 = ((self.queue_id & 0x1f) << 8) | (idx as u16 & 0xff);

        let buf = &mut self.frame_bufs[idx % TXQ_BUF_SLOTS];
        let slice = buf.as_mut_slice();
        // 4-byte iwl_cmd_header (`TX_CMD = 0x1c`, `group_id = 0`)
        slice[0] = TX_CMD;
        slice[1] = 0;
        slice[2..4].copy_from_slice(&seq.to_le_bytes());

        // 20-byte iwl_tx_cmd_v9
        let tx_cmd = IwlTxCmdV9 {
            len: (frame.len() as u16).to_le(),
            offload_assist: offload_assist.to_le(),
            flags: flags.to_le(),
            dram_info: IwlDramSecInfo::default(),
            rate_n_flags: rate_n_flags.to_le(),
        };
        let tx_cmd_bytes = unsafe {
            std::slice::from_raw_parts(
                (&tx_cmd as *const IwlTxCmdV9).cast::<u8>(),
                std::mem::size_of::<IwlTxCmdV9>(),
            )
        };
        slice[4..tx_hdr_len].copy_from_slice(tx_cmd_bytes);
        // Copy 802.11 MAC header
        slice[tx_hdr_len..tx_hdr_len + mac_hdr_len].copy_from_slice(&frame[..mac_hdr_len]);
        if need_pad {
            slice[tx_hdr_len + mac_hdr_len..tx_hdr_len + mac_hdr_len + 2].fill(0);
        }
        // Copy 802.11 body (if any)
        let body_dst = tx_hdr_len + mac_hdr_len + pad_bytes;
        if frame.len() > mac_hdr_len {
            slice[body_dst..body_dst + (frame.len() - mac_hdr_len)]
                .copy_from_slice(&frame[mac_hdr_len..]);
        }
        let buf_iova = buf.iova();

        // Populate 256-byte Gen2 TFH TFD matching `iwl_txq_gen2_build_tx`:
        // TB0 = first 20 bytes (IWL_FIRST_TB_SIZE: cmd_header + tx_cmd through dram_info)
        // TB1 = remainder of tx_cmd (4B rate_n_flags) + 802.11 MAC header (+ 2B pad if needed)
        // TB2 = 802.11 frame body (if non-empty)
        // filled_tfd_size <= 4 + 3*12 = 40 bytes -> num_fetch_chunks = 0
        let tb1_len = (tx_hdr_len + mac_hdr_len + pad_bytes) - IWL_FIRST_TB_SIZE;
        let tb2_len = frame.len() - mac_hdr_len;

        let mut tfd = IwlTfhTfd::default();
        tfd.tbs[0] = IwlTfhTb {
            tb_len: (IWL_FIRST_TB_SIZE as u16).to_le(),
            addr: buf_iova.to_le(),
        };
        tfd.tbs[1] = IwlTfhTb {
            tb_len: (tb1_len as u16).to_le(),
            addr: (buf_iova + IWL_FIRST_TB_SIZE as u64).to_le(),
        };
        if tb2_len > 0 {
            tfd.num_tbs = 3u16.to_le();
            tfd.tbs[2] = IwlTfhTb {
                tb_len: (tb2_len as u16).to_le(),
                addr: (buf_iova + (IWL_FIRST_TB_SIZE + tb1_len) as u64).to_le(),
            };
        } else {
            tfd.num_tbs = 2u16.to_le();
        }
        let tfd_size = std::mem::size_of::<IwlTfhTfd>();
        let tfd_bytes = unsafe {
            std::slice::from_raw_parts((&tfd as *const IwlTfhTfd).cast::<u8>(), tfd_size)
        };
        let tfd_off = idx * tfd_size;
        self.tfd_ring.as_mut_slice()[tfd_off..tfd_off + tfd_size].copy_from_slice(tfd_bytes);

        // Update pre-AX210 byte-count table matching `iwl_pcie_gen2_update_byte_tbl`:
        // `DIV_ROUND_UP(frame_len + FCS(4) + CCMP(16 if encrypted), 4)` (num_fetch_chunks = 0)
        let wire_len = frame.len() + 4 + if encrypt { 16 } else { 0 };
        let len_dw = wire_len.div_ceil(4) as u16;
        let bc_ent = len_dw.to_le_bytes();
        self.bc_tbl.as_mut_slice()[idx * 2..idx * 2 + 2].copy_from_slice(&bc_ent);
        if idx < 64 {
            let dup = (TXQ_RING_SIZE + idx) * 2;
            self.bc_tbl.as_mut_slice()[dup..dup + 2].copy_from_slice(&bc_ent);
        }

        self.write_ptr = ((idx + 1) % TXQ_RING_SIZE) as u16;
        fence(Ordering::Release);
        regs.ring_tx_doorbell(self.queue_id, self.write_ptr);
        Ok(())
    }
}

/// Parse an Intel AX201 Gen2 `BA_NOTIF` (`0xc5`, `struct iwl_compressed_ba_notif`) payload.
///
/// Exact Linux `drivers/net/wireless/intel/iwlwifi/fw/api/tx.h` layout (packed):
/// - 32-byte header ending with `tfd_cnt: u16` (`28..30`) and `ra_tid_cnt: u16` (`30..32`)
/// - Followed by `tfd_cnt` 8-byte `struct iwl_compressed_ba_tfd` records (`q_num: u16`, `tfd_index: u16`,
///   `scd_queue: u8`, `tid: u8`, `reserved: [u8; 2]`).
///
/// Returns `(q_num, tfd_index)` pairs to reclaim on matching `Gen2TxQueue` instances.
pub fn parse_compressed_ba_notif(payload: &[u8]) -> Vec<(u16, u16)> {
    const HEADER_LEN: usize = 32;
    const TFD_ENTRY_LEN: usize = 8;
    if payload.len() < HEADER_LEN {
        return Vec::new();
    }
    let tfd_cnt = u16::from_le_bytes([payload[28], payload[29]]) as usize;
    if tfd_cnt == 0 {
        return Vec::new();
    }
    let Some(required) = tfd_cnt
        .checked_mul(TFD_ENTRY_LEN)
        .and_then(|n| n.checked_add(HEADER_LEN))
    else {
        return Vec::new();
    };
    if required > payload.len() {
        return Vec::new();
    }
    let mut out = Vec::with_capacity(tfd_cnt);
    for i in 0..tfd_cnt {
        let off = HEADER_LEN + i * TFD_ENTRY_LEN;
        let q_num = u16::from_le_bytes([payload[off], payload[off + 1]]);
        let tfd_index = u16::from_le_bytes([payload[off + 2], payload[off + 3]]);
        out.push((q_num, tfd_index));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tx_queue_and_tx_cmd_v9_sizes_match_linux_iwlwifi() {
        assert_eq!(std::mem::size_of::<IwlScdQueueCfgCmdV3>(), 36);
        assert_eq!(std::mem::size_of::<IwlDramSecInfo>(), 8);
        assert_eq!(std::mem::size_of::<IwlTxCmdV9>(), 20);
        // Verify TB0 split covers exactly cmd_header (4) + len (2) + offload (2) + flags (4) + dram_info (8) = 20
        assert_eq!(4 + 2 + 2 + 4 + std::mem::size_of::<IwlDramSecInfo>(), IWL_FIRST_TB_SIZE);
    }

    #[test]
    fn parses_gen2_compressed_ba_notif_and_rejects_truncated_or_overflow() {
        // Too short (< 32-byte header)
        assert!(parse_compressed_ba_notif(&[0u8; 22]).is_empty());

        // Valid header with 2 TFD entries (32 + 2*8 = 48 bytes)
        let mut buf = vec![0u8; 48];
        buf[28..30].copy_from_slice(&2u16.to_le_bytes()); // tfd_cnt = 2
        // Entry 0: q_num = 4, tfd_index = 17, tid = 0
        buf[32..34].copy_from_slice(&4u16.to_le_bytes());
        buf[34..36].copy_from_slice(&17u16.to_le_bytes());
        // Entry 1: q_num = 5, tfd_index = 250, tid = 15
        buf[40..42].copy_from_slice(&5u16.to_le_bytes());
        buf[42..44].copy_from_slice(&250u16.to_le_bytes());
        assert_eq!(parse_compressed_ba_notif(&buf), vec![(4, 17), (5, 250)]);

        // Truncated (claims tfd_cnt = 3 in a 48-byte buffer) -> rejected cleanly
        buf[28..30].copy_from_slice(&3u16.to_le_bytes());
        assert!(parse_compressed_ba_notif(&buf).is_empty());

        // Max u16 tfd_cnt -> rejected without integer overflow
        buf[28..30].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(parse_compressed_ba_notif(&buf).is_empty());
    }
}
