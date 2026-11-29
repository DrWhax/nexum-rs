//! Intel AX201 Gen2 (`22000` / `QuZ`) DMA ring descriptors, `iwl_context_info` boot block,
//! TFH Command Queue TX submission, and RFH RX packet decoding — verified byte-for-byte against Linux `iwlwifi`.

use crate::csr::NicRegs;
use crate::ucode::ParsedUcode;
use crate::vfio::{DmaBuffer, VfioPciDevice};
use anyhow::{Result, bail};
use std::sync::atomic::{Ordering, fence};
use tracing::{info, warn};

pub const IWL_MAX_DRAM_ENTRY: usize = 64;
pub const IWL_TFH_NUM_TBS: usize = 25;
pub const DEFAULT_RX_RING_SIZE: usize = 256;
pub const DEFAULT_RX_BUF_SIZE: usize = 4096;
pub const DEFAULT_CMD_RING_SIZE: usize = 256;
pub const CMD_DMA_POOL_SLOTS: usize = 16;
pub const CMD_DMA_BUF_SIZE: usize = 4096;

/// Intel Gen2 RFH multi-packet RX buffer constants (`iwl-fh.h` / `pcie/rx.c`).
const FH_RSCSR_FRAME_SIZE_MSK: u32 = 0x0000_3fff;
const FH_RSCSR_FRAME_INVALID: u32 = 0x5555_0000;
const FH_RSCSR_FRAME_ALIGN: usize = 64;

// `enum iwl_context_info_flags` (from Linux fw/api/ctxt-info.h)
pub const IWL_CTXT_INFO_TFD_FORMAT_LONG: u32 = 0x0100;
pub const IWL_CTXT_INFO_RB_SIZE_4K: u32 = 0x4;

// Firmware notification IDs (group 0 = legacy/system)
pub const MVM_ALIVE: u8 = 0x01;
pub const INIT_COMPLETE_NOTIF: u8 = 0x04;
pub const REPLY_RX_MPDU_CMD: u8 = 0xc1;

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoVersion {
    pub mac_id: u16,
    pub version: u16,
    pub size: u16,
    pub reserved: u16,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoControl {
    pub control_flags: u32,
    pub reserved: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IwlContextInfoDramNonFseq {
    pub umac_img: [u64; IWL_MAX_DRAM_ENTRY],
    pub lmac_img: [u64; IWL_MAX_DRAM_ENTRY],
    pub virtual_img: [u64; IWL_MAX_DRAM_ENTRY],
}

impl Default for IwlContextInfoDramNonFseq {
    fn default() -> Self {
        Self {
            umac_img: [0u64; IWL_MAX_DRAM_ENTRY],
            lmac_img: [0u64; IWL_MAX_DRAM_ENTRY],
            virtual_img: [0u64; IWL_MAX_DRAM_ENTRY],
        }
    }
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoRbdCfg {
    pub free_rbd_addr: u64,
    pub used_rbd_addr: u64,
    pub status_wr_ptr: u64,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoHcmdCfg {
    pub cmd_queue_addr: u64,
    pub cmd_queue_size: u8,
    pub reserved: [u8; 7],
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoDumpCfg {
    pub core_dump_addr: u64,
    pub core_dump_size: u32,
    pub reserved: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoEarlyDbgCfg {
    pub early_debug_addr: u64,
    pub early_debug_size: u32,
    pub reserved: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlContextInfoPnvmCfg {
    pub platform_nvm_addr: u64,
    pub platform_nvm_size: u32,
    pub reserved: u32,
}

/// Top-level Gen2 Context Information structure (`BOOT_LOADER_CONTEXT_INFO_S`),
/// passed via `CSR_CTXT_INFO_BA` (`0x40`). Exact size: 1792 bytes (448 DWs).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IwlContextInfo {
    pub version: IwlContextInfoVersion,
    pub control: IwlContextInfoControl,
    pub reserved0: u64,
    pub rbd_cfg: IwlContextInfoRbdCfg,
    pub hcmd_cfg: IwlContextInfoHcmdCfg,
    pub reserved1: [u32; 4],
    pub dump_cfg: IwlContextInfoDumpCfg,
    pub edbg_cfg: IwlContextInfoEarlyDbgCfg,
    pub pnvm_cfg: IwlContextInfoPnvmCfg,
    pub reserved2: [u32; 16],
    pub dram: IwlContextInfoDramNonFseq,
    pub reserved3: [u32; 16],
}

impl Default for IwlContextInfo {
    fn default() -> Self {
        Self {
            version: Default::default(),
            control: Default::default(),
            reserved0: 0,
            rbd_cfg: Default::default(),
            hcmd_cfg: Default::default(),
            reserved1: [0; 4],
            dump_cfg: Default::default(),
            edbg_cfg: Default::default(),
            pnvm_cfg: Default::default(),
            reserved2: [0; 16],
            dram: Default::default(),
            reserved3: [0; 16],
        }
    }
}

/// Gen2 TFH Transmit Buffer Descriptor (10 bytes packed).
#[repr(C, packed)]
#[derive(Clone, Copy, Default)]
pub struct IwlTfhTb {
    pub tb_len: u16,
    pub addr: u64,
}

/// Gen2 TFH Transmit Frame Descriptor (256 bytes packed on AX201 / 22000 family).
#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct IwlTfhTfd {
    pub num_tbs: u16,
    pub tbs: [IwlTfhTb; IWL_TFH_NUM_TBS],
    pub _pad: u32,
}

impl Default for IwlTfhTfd {
    fn default() -> Self {
        Self {
            num_tbs: 0,
            tbs: [IwlTfhTb::default(); IWL_TFH_NUM_TBS],
            _pad: 0,
        }
    }
}

/// Hardware-updated RX Reserve Buffer Status block (`struct iwl_rb_status`, 12 bytes).
#[repr(C, packed)]
#[derive(Clone, Copy, Default, Debug)]
pub struct IwlRbStatus {
    pub closed_rb_num: u16,
    pub closed_fr_num: u16,
    pub finished_rb_num: u16,
    pub finished_fr_num: u16,
    pub _spare: u32,
}

/// Decoded RX packet delivered from the AX201 firmware over RFH Queue 0.
#[derive(Debug, Clone)]
pub struct RxPacket {
    pub cmd_id: u8,
    pub group_id: u8,
    pub sequence: u16,
    pub payload: Vec<u8>,
}

impl RxPacket {
    /// Bit 15 of `sequence` is set by uCode for unsolicited notifications (not command responses).
    pub fn is_notification(&self) -> bool {
        (self.sequence & 0x8000) != 0
    }
}

/// Owned VT-d DMA rings & firmware section buffers required to boot the AX201 and exchange
/// RX notifications / TX host commands.
pub struct Gen2DmaState {
    pub ctxt_info_buf: DmaBuffer,
    pub rx_free_ring: DmaBuffer,
    pub rx_used_ring: DmaBuffer,
    pub rx_status: DmaBuffer,
    pub rx_buffers: Vec<DmaBuffer>,
    pub cmd_ring: DmaBuffer,
    pub cmd_bufs: Vec<DmaBuffer>,
    pub fw_dma_sections: Vec<DmaBuffer>,
    pub paging_dma_sections: Vec<DmaBuffer>,
    pub rx_read_idx: u16,
    pub rx_free_write_idx: u16,
    pub tx_cmd_write_idx: u16,
    /// Tracks which RX buffers are currently owned by the NIC (posted below the RFH free-ring doorbell).
    /// Rejects duplicate or out-of-window `rb_idx` completions from buggy/compromised firmware.
    rx_owned_by_nic: [bool; DEFAULT_RX_RING_SIZE],
    /// Consumed RX buffer indices waiting for the next 8-aligned RFH free-ring restock batch.
    rx_deferred_restock: Vec<usize>,
}

/// Pure parser for a snapshot of one 4 KiB AX201 Gen2 RFH Receive Buffer.
/// Returns `(decoded_packets, consumed_header_offsets)` so the caller can volatile-poison
/// consumed headers in DMA memory without holding `&mut [u8]` over live DMA pages.
pub fn parse_rx_rb_buffer(buf: &[u8]) -> (Vec<RxPacket>, Vec<usize>) {
    let mut out = Vec::new();
    let mut consumed_offsets = Vec::new();
    let mut offset = 0usize;
    while offset + 8 <= buf.len() {
        let len_and_flags = u32::from_le_bytes(buf[offset..offset + 4].try_into().unwrap());
        if len_and_flags == FH_RSCSR_FRAME_INVALID || len_and_flags == 0 {
            break;
        }
        let pkt_len = (len_and_flags & FH_RSCSR_FRAME_SIZE_MSK) as usize;
        let Some(payload_end) = offset.checked_add(4).and_then(|v| v.checked_add(pkt_len)) else {
            break;
        };
        if pkt_len < 4 || payload_end > buf.len() {
            break;
        }
        let cmd_id = buf[offset + 4];
        let group_id = buf[offset + 5];
        let sequence = u16::from_le_bytes([buf[offset + 6], buf[offset + 7]]);
        // `struct iwl_rx_packet` ALWAYS has 4B `len_n_flags` + 4B `iwl_cmd_header`
        // regardless of `group_id` (`iwl_cmd_header_wide` is TX-only).
        let hdr_end = offset + 8;
        let payload = if payload_end > hdr_end {
            buf[hdr_end..payload_end].to_vec()
        } else {
            Vec::new()
        };
        out.push(RxPacket {
            cmd_id,
            group_id,
            sequence,
            payload,
        });
        consumed_offsets.push(offset);

        let next = offset
            + ((4 + pkt_len + (FH_RSCSR_FRAME_ALIGN - 1)) & !(FH_RSCSR_FRAME_ALIGN - 1));
        if next <= offset || next >= buf.len() {
            break;
        }
        offset = next;
    }
    (out, consumed_offsets)
}

impl Gen2DmaState {
    /// Allocate and populate all VT-d DMA rings + Gen2 `IwlContextInfo` for `ucode`.
    pub fn allocate(dev: &VfioPciDevice, hw_rev: u32, ucode: &ParsedUcode) -> Result<Self> {
        if ucode.lmac_sections.len() > IWL_MAX_DRAM_ENTRY
            || ucode.umac_sections.len() > IWL_MAX_DRAM_ENTRY
            || ucode.paging_sections.len() > IWL_MAX_DRAM_ENTRY
        {
            bail!("Firmware exceeds IWL_MAX_DRAM_ENTRY ({IWL_MAX_DRAM_ENTRY})");
        }

        // 1. RX Queue 0: 256 x 8B free descriptors (device-RO), 256 x 4B used descriptors (RW),
        //    12B rb_status (RW), 256 x 4K RBs (RW)
        let mut rx_free_ring = dev.alloc_dma_ro(DEFAULT_RX_RING_SIZE * 8)?;
        let rx_used_ring = dev.alloc_dma(DEFAULT_RX_RING_SIZE * 4)?;
        let rx_status = dev.alloc_dma(std::mem::size_of::<IwlRbStatus>())?;

        let mut rx_buffers = Vec::with_capacity(DEFAULT_RX_RING_SIZE);
        for i in 0..DEFAULT_RX_RING_SIZE {
            let rb = dev.alloc_dma(DEFAULT_RX_BUF_SIZE)?;
            // Gen2 (pre-AX210): low 12 bits of the 4K-aligned IOVA carry the virtual RB ID (`vid`)
            let entry = rb.iova() | (i as u64 & 0x0fff);
            rx_free_ring.as_mut_slice()[i * 8..i * 8 + 8].copy_from_slice(&entry.to_le_bytes());
            rx_buffers.push(rb);
        }

        // 2. TX Command Queue 0: 256 x 256B TFH TFDs (64 KiB) + 16 reusable 4 KiB command payload buffers
        //    All device-read-only under Intel VT-d so compromised firmware cannot tamper with host TX rings.
        let cmd_ring = dev.alloc_dma_ro(DEFAULT_CMD_RING_SIZE * std::mem::size_of::<IwlTfhTfd>())?;
        let mut cmd_bufs = Vec::with_capacity(CMD_DMA_POOL_SLOTS);
        for _ in 0..CMD_DMA_POOL_SLOTS {
            cmd_bufs.push(dev.alloc_dma_ro(CMD_DMA_BUF_SIZE)?);
        }

        // 3. Populate Gen2 Context Info block
        let mut ctxt = IwlContextInfo::default();
        ctxt.version.mac_id = (hw_rev as u16).to_le();
        ctxt.version.version = 0u16.to_le();
        ctxt.version.size = ((std::mem::size_of::<IwlContextInfo>() / 4) as u16).to_le();

        // cb_size = ilog2(256) = 8; rb_size = 4K (0x4)
        let cb_size = DEFAULT_RX_RING_SIZE.trailing_zeros();
        let control_flags = IWL_CTXT_INFO_TFD_FORMAT_LONG
            | ((cb_size & 0x0f) << 4)
            | ((IWL_CTXT_INFO_RB_SIZE_4K & 0x0f) << 9);
        ctxt.control.control_flags = control_flags.to_le();

        ctxt.rbd_cfg.free_rbd_addr = rx_free_ring.iova().to_le();
        ctxt.rbd_cfg.used_rbd_addr = rx_used_ring.iova().to_le();
        ctxt.rbd_cfg.status_wr_ptr = rx_status.iova().to_le();

        ctxt.hcmd_cfg.cmd_queue_addr = cmd_ring.iova().to_le();
        // TFD_QUEUE_CB_SIZE(256) = ilog2(256) - 3 = 5
        ctxt.hcmd_cfg.cmd_queue_size = (DEFAULT_CMD_RING_SIZE.trailing_zeros() - 3) as u8;

        // 4. Copy LMAC/UMAC static sections (device-RO) and Paging sections (DMA_BIDIRECTIONAL per Linux paging.c)
        let mut fw_dma_sections =
            Vec::with_capacity(ucode.lmac_sections.len() + ucode.umac_sections.len());
        for (i, sec) in ucode.lmac_sections.iter().enumerate() {
            let mut dma = dev.alloc_dma_ro(sec.data.len().max(4))?;
            dma.as_mut_slice()[..sec.data.len()].copy_from_slice(&sec.data);
            ctxt.dram.lmac_img[i] = dma.iova().to_le();
            fw_dma_sections.push(dma);
        }
        for (i, sec) in ucode.umac_sections.iter().enumerate() {
            let mut dma = dev.alloc_dma_ro(sec.data.len().max(4))?;
            dma.as_mut_slice()[..sec.data.len()].copy_from_slice(&sec.data);
            ctxt.dram.umac_img[i] = dma.iova().to_le();
            fw_dma_sections.push(dma);
        }

        let mut paging_dma_sections = Vec::with_capacity(ucode.paging_sections.len());
        for (i, sec) in ucode.paging_sections.iter().enumerate() {
            let mut dma = dev.alloc_dma(sec.data.len().max(4))?;
            dma.as_mut_slice()[..sec.data.len()].copy_from_slice(&sec.data);
            ctxt.dram.virtual_img[i] = dma.iova().to_le();
            paging_dma_sections.push(dma);
        }

        let mut ctxt_info_buf = dev.alloc_dma_ro(std::mem::size_of::<IwlContextInfo>())?;
        let ctxt_bytes = unsafe {
            std::slice::from_raw_parts(
                (&ctxt as *const IwlContextInfo).cast::<u8>(),
                std::mem::size_of::<IwlContextInfo>(),
            )
        };
        ctxt_info_buf.as_mut_slice()[..ctxt_bytes.len()].copy_from_slice(ctxt_bytes);

        info!(
            lmac = ucode.lmac_sections.len(),
            umac = ucode.umac_sections.len(),
            paging = ucode.paging_sections.len(),
            ctxt_iova = format_args!("0x{:x}", ctxt_info_buf.iova()),
            "Prepared Gen2 VT-d DMA rings (RO TX/FW/CtxtInfo) and Context Info block"
        );

        let initial_posted = DEFAULT_RX_RING_SIZE - 8;
        let mut rx_owned_by_nic = [false; DEFAULT_RX_RING_SIZE];
        for slot in &mut rx_owned_by_nic[..initial_posted] {
            *slot = true;
        }

        Ok(Self {
            ctxt_info_buf,
            rx_free_ring,
            rx_used_ring,
            rx_status,
            rx_buffers,
            cmd_ring,
            cmd_bufs,
            fw_dma_sections,
            paging_dma_sections,
            rx_read_idx: 0,
            rx_free_write_idx: initial_posted as u16,
            tx_cmd_write_idx: 0,
            rx_owned_by_nic,
            rx_deferred_restock: Vec::with_capacity(32),
        })
    }

    /// Submit a Host Command on TFH Queue 0 and ring `HBUS_TARG_WRPTR`.
    /// Uses 4-byte `iwl_cmd_header` for `group_id == 0` and 8-byte `iwl_cmd_header_wide`
    /// for `group_id != 0`. Returns the 16-bit `sequence` echoed back in firmware's response.
    pub fn submit_hcmd(
        &mut self,
        regs: &NicRegs<'_>,
        group_id: u8,
        cmd_id: u8,
        version: u8,
        payload: &[u8],
    ) -> Result<u16> {
        let hdr_len = if group_id == 0 { 4 } else { 8 };
        let total_len = hdr_len + payload.len();
        if total_len > CMD_DMA_BUF_SIZE {
            bail!(
                "Host command (grp=0x{group_id:02x}, cmd=0x{cmd_id:02x}) too large ({total_len} > {CMD_DMA_BUF_SIZE})"
            );
        }

        let tfd_idx = self.tx_cmd_write_idx as usize % DEFAULT_CMD_RING_SIZE;
        let seq: u16 = tfd_idx as u16; // Queue 0 (bits 8..12 = 0), host-originated (bit 15 = 0)

        let buf_slot = tfd_idx % self.cmd_bufs.len();
        let buf = &mut self.cmd_bufs[buf_slot];
        let slice = buf.as_mut_slice();
        slice[0] = cmd_id;
        slice[1] = group_id;
        slice[2..4].copy_from_slice(&seq.to_le_bytes());
        if group_id != 0 {
            slice[4..6].copy_from_slice(&(payload.len() as u16).to_le_bytes());
            slice[6] = 0;
            slice[7] = version;
        }
        slice[hdr_len..total_len].copy_from_slice(payload);
        let cmd_iova = buf.iova();

        // Populate 256-byte Gen2 TFH TFD
        let mut tfd = IwlTfhTfd::default();
        tfd.num_tbs = 1u16.to_le();
        tfd.tbs[0] = IwlTfhTb {
            tb_len: (total_len as u16).to_le(),
            addr: cmd_iova.to_le(),
        };

        let tfd_size = std::mem::size_of::<IwlTfhTfd>();
        let tfd_bytes = unsafe {
            std::slice::from_raw_parts((&tfd as *const IwlTfhTfd).cast::<u8>(), tfd_size)
        };
        let off = tfd_idx * tfd_size;
        self.cmd_ring.as_mut_slice()[off..off + tfd_size].copy_from_slice(tfd_bytes);

        self.tx_cmd_write_idx = ((tfd_idx + 1) % DEFAULT_CMD_RING_SIZE) as u16;
        fence(Ordering::Release);
        regs.ring_tx_doorbell(0, self.tx_cmd_write_idx);

        Ok(seq)
    }

    /// Scrub the DMA command buffer slot used by a completed sensitive Host Command (e.g., `ADD_STA_KEY`).
    pub fn zeroize_cmd_slot(&mut self, seq: u16) {
        let slot = (seq as usize) % self.cmd_bufs.len();
        zeroize::Zeroize::zeroize(self.cmd_bufs[slot].as_mut_slice());
    }

    /// Volatile read of hardware's `closed_rb_num` from `rx_status`.
    pub fn rx_closed_count(&self) -> u16 {
        let ptr = self.rx_status.as_ptr() as *const u16;
        let raw = unsafe { std::ptr::read_volatile(ptr) };
        u16::from_le(raw) & 0x0fff
    }

    /// Drain newly received RX packets and restock consumed RBDs back into the RFH free ring.
    pub fn poll_rx_packets(&mut self, regs: &NicRegs<'_>) -> Vec<RxPacket> {
        let mut out = Vec::new();
        fence(Ordering::Acquire);
        let closed = (self.rx_closed_count() as usize) % DEFAULT_RX_RING_SIZE;
        let mut processed = 0usize;
        let mut local_buf = [0u8; DEFAULT_RX_BUF_SIZE];

        while (self.rx_read_idx as usize) != closed && processed < DEFAULT_RX_RING_SIZE {
            processed += 1;
            let idx = self.rx_read_idx as usize % DEFAULT_RX_RING_SIZE;
            // Read the used RBD descriptor (u32): bits [0:11] = virtual RB ID (`vid`)
            let used_ptr = unsafe { (self.rx_used_ring.as_ptr() as *const u32).add(idx) };
            let used_desc = u32::from_le(unsafe { std::ptr::read_volatile(used_ptr) });
            let rb_idx = (used_desc & 0x0fff) as usize;

            if rb_idx < self.rx_buffers.len() && self.rx_owned_by_nic[rb_idx] {
                self.rx_owned_by_nic[rb_idx] = false;
                // Snapshot the 4 KiB DMA page into local RAM without creating `&mut [u8]` over
                // concurrent DMA memory, then parse AX201 Gen2 RFH packed packets safely.
                let rb_len = self.rx_buffers[rb_idx].len().min(DEFAULT_RX_BUF_SIZE);
                unsafe {
                    std::ptr::copy_nonoverlapping(
                        self.rx_buffers[rb_idx].as_ptr(),
                        local_buf.as_mut_ptr(),
                        rb_len,
                    );
                }
                let (pkts, consumed_offsets) = parse_rx_rb_buffer(&local_buf[..rb_len]);
                out.extend(pkts);
                // Volatile-poison consumed packet headers before recycling RB to prevent stale reads.
                let rb_mut_ptr = self.rx_buffers[rb_idx].as_mut_ptr();
                for off in consumed_offsets {
                    if off + 4 <= rb_len {
                        unsafe {
                            std::ptr::write_volatile(
                                rb_mut_ptr.add(off) as *mut u32,
                                FH_RSCSR_FRAME_INVALID.to_le(),
                            );
                        }
                    }
                }
                self.rx_deferred_restock.push(rb_idx);
            } else {
                warn!(
                    rb_idx,
                    used_idx = idx,
                    "SECURITY: Firmware returned out-of-range or duplicate unowned RX buffer index; ignoring"
                );
            }

            self.rx_read_idx = ((self.rx_read_idx as usize + 1) % DEFAULT_RX_RING_SIZE) as u16;
        }

        // Restock in hardware-aligned 8-RBD batches and only flip `rx_owned_by_nic = true`
        // as each entry is committed to the free ring before ringing the RFH doorbell.
        let mut restocked_any = false;
        while self.rx_deferred_restock.len() >= 8 {
            for rb_idx in self.rx_deferred_restock.drain(..8) {
                let free_idx = self.rx_free_write_idx as usize % DEFAULT_RX_RING_SIZE;
                let entry = self.rx_buffers[rb_idx].iova() | (rb_idx as u64 & 0x0fff);
                self.rx_free_ring.as_mut_slice()[free_idx * 8..free_idx * 8 + 8]
                    .copy_from_slice(&entry.to_le_bytes());
                self.rx_free_write_idx = ((free_idx + 1) % DEFAULT_RX_RING_SIZE) as u16;
                self.rx_owned_by_nic[rb_idx] = true;
            }
            restocked_any = true;
        }

        if restocked_any {
            fence(Ordering::Release);
            regs.ring_rx_q0_doorbell(self.rx_free_write_idx);
        }

        out
    }
}

#[derive(Debug, Clone)]
pub struct AliveInfo {
    pub status: u16,
    pub flags: u16,
    pub ucode_major: u32,
    pub ucode_minor: u32,
    pub lmac_error_ptr: u32,
    pub umac_error_ptr: u32,
}

/// Parse Intel Gen2/MVM `ALIVE` (`group=0, cmd=0x01`) notification payload (v4/v5/v6).
pub fn parse_alive_payload(payload: &[u8]) -> Option<AliveInfo> {
    if payload.len() < 12 {
        return None;
    }
    let status = u16::from_le_bytes([payload[0], payload[1]]);
    let flags = u16::from_le_bytes([payload[2], payload[3]]);
    let ucode_major = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
    let ucode_minor = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
    let lmac_error_ptr = if payload.len() >= 24 {
        u32::from_le_bytes(payload[20..24].try_into().ok()?)
    } else {
        0
    };
    let umac_error_ptr = if payload.len() >= 112 {
        u32::from_le_bytes(payload[108..112].try_into().ok()?)
    } else if payload.len() >= 64 {
        u32::from_le_bytes(payload[60..64].try_into().ok()?)
    } else {
        0
    };
    Some(AliveInfo {
        status,
        flags,
        ucode_major,
        ucode_minor,
        lmac_error_ptr,
        umac_error_ptr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gen2_hardware_descriptor_sizes_match_linux_iwlwifi() {
        assert_eq!(std::mem::size_of::<IwlTfhTb>(), 10);
        assert_eq!(std::mem::size_of::<IwlTfhTfd>(), 256);
        assert_eq!(std::mem::size_of::<IwlRbStatus>(), 12);
        assert_eq!(std::mem::size_of::<IwlContextInfo>(), 1792);
        assert_eq!(std::mem::size_of::<IwlContextInfo>() % 4, 0);
    }

    #[test]
    fn parse_rx_rb_buffer_decodes_multi_packet_and_stops_on_invalid_or_oob() {
        let mut rb = [0u8; DEFAULT_RX_BUF_SIZE];
        // Packet 0 at offset 0: pkt_len = 8 (4B cmd hdr + 4B payload)
        rb[0..4].copy_from_slice(&8u32.to_le_bytes());
        rb[4] = 0xc1; // cmd_id
        rb[5] = 0x00; // group_id
        rb[6..8].copy_from_slice(&0x8001u16.to_le_bytes());
        rb[8..12].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);

        // Packet 1 at offset 64 (64B aligned): pkt_len = 6 (4B cmd hdr + 2B payload)
        rb[64..68].copy_from_slice(&6u32.to_le_bytes());
        rb[68] = 0xc5;
        rb[69] = 0x00;
        rb[70..72].copy_from_slice(&0x8002u16.to_le_bytes());
        rb[72..74].copy_from_slice(&[0xaa, 0xbb]);

        // Terminator at offset 128
        rb[128..132].copy_from_slice(&FH_RSCSR_FRAME_INVALID.to_le_bytes());

        let (pkts, offsets) = parse_rx_rb_buffer(&rb);
        assert_eq!(pkts.len(), 2);
        assert_eq!(offsets, vec![0, 64]);
        assert_eq!(pkts[0].cmd_id, 0xc1);
        assert_eq!(pkts[0].payload, vec![0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(pkts[1].cmd_id, 0xc5);
        assert_eq!(pkts[1].payload, vec![0xaa, 0xbb]);

        // Out-of-bounds packet length must stop safely without panic
        let mut oob = [0u8; 64];
        oob[0..4].copy_from_slice(&1024u32.to_le_bytes());
        let (pkts2, offsets2) = parse_rx_rb_buffer(&oob);
        assert!(pkts2.is_empty());
        assert!(offsets2.is_empty());
    }
}
