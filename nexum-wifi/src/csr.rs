//! Intel AX201 (`QuZ` / `22000` Gen2) PCIe CSR, HBUS, PRPH, and MSI-X register definitions
//! and low-level hardware access helpers matching upstream Linux `iwlwifi` (`iwl-csr.h`, `iwl-prph.h`).

use crate::vfio::MmioBar;
use anyhow::{Result, bail};
use std::time::{Duration, Instant};
use tracing::{debug, info};

// Base CSR offsets (BAR0 MMIO)
pub const CSR_HW_IF_CONFIG_REG: usize = 0x000;
pub const CSR_INT_COALESCING: usize = 0x004;
pub const CSR_INT: usize = 0x008;
pub const CSR_INT_MASK: usize = 0x00c;
pub const CSR_FH_INT_STATUS: usize = 0x010;
pub const CSR_RESET: usize = 0x020;
pub const CSR_GP_CNTRL: usize = 0x024;
pub const CSR_HW_REV: usize = 0x028;
pub const CSR_CTXT_INFO_BA: usize = 0x040;
pub const CSR_UCODE_DRV_GP1_SET: usize = 0x058;
pub const CSR_UCODE_DRV_GP1_CLR: usize = 0x05c;
pub const CSR_HW_RF_ID: usize = 0x09c;
pub const CSR_MAC_SHADOW_REG_CTRL: usize = 0x0a8;
pub const CSR_GIO_CHICKEN_BITS: usize = 0x100;
pub const CSR_DBG_HPET_MEM_REG: usize = 0x240;

// HBUS registers (require grab_nic_access for PRPH)
pub const HBUS_TARG_MEM_RADDR: usize = 0x40c;
const HBUS_TARG_MEM_RDAT: usize = 0x41c;
const HBUS_TARG_PRPH_WADDR: usize = 0x444;
pub const HBUS_TARG_PRPH_RADDR: usize = 0x448;
pub const HBUS_TARG_PRPH_WDAT: usize = 0x44c;
pub const HBUS_TARG_PRPH_RDAT: usize = 0x450;
pub const HBUS_TARG_WRPTR: usize = 0x460;

// RFH direct doorbell (BAR0 MMIO)
pub const RFH_Q0_FRBDCB_WIDX_TRG: usize = 0x1c80;

// MSI-X registers (Gen2 / 22000 family)
pub const CSR_MSIX_BASE: usize = 0x2000;
pub const CSR_MSIX_FH_INT_CAUSES_AD: usize = CSR_MSIX_BASE + 0x800;
pub const CSR_MSIX_FH_INT_MASK_AD: usize = CSR_MSIX_BASE + 0x804;
pub const CSR_MSIX_HW_INT_CAUSES_AD: usize = CSR_MSIX_BASE + 0x808;
pub const CSR_MSIX_HW_INT_MASK_AD: usize = CSR_MSIX_BASE + 0x80c;
pub const CSR_MSIX_AUTOMASK_ST_AD: usize = CSR_MSIX_BASE + 0x810;
pub const CSR_MSIX_RX_IVAR_AD_REG: usize = CSR_MSIX_BASE + 0x880;
pub const CSR_MSIX_IVAR_AD_REG: usize = CSR_MSIX_BASE + 0x890;

// PRPH addresses (accessed via HBUS_TARG_PRPH_*)
pub const UREG_CHICK: u32 = 0x00a0_5c00;
pub const UREG_CHICK_MSIX_ENABLE: u32 = 1 << 25;
pub const UREG_CPU_INIT_RUN: u32 = 0x00a0_5c44;

// RFH (Receive Flow Handler) PRPH addresses (Gen2 / AX201)
pub const RFH_Q0_FRBDCB_BA_LSB: u32 = 0x00a0_8000;
pub const RFH_Q0_FRBDCB_WIDX: u32 = 0x00a0_8080;
pub const RFH_Q0_FRBDCB_RIDX: u32 = 0x00a0_80c0;
pub const RFH_Q0_URBDCB_BA_LSB: u32 = 0x00a0_8100;
pub const RFH_Q0_URBDCB_WIDX: u32 = 0x00a0_8180;
pub const RFH_Q0_URBD_STTS_WPTR_LSB: u32 = 0x00a0_8200;
pub const RFH_GEN_CFG: u32 = 0x00a0_9800;
pub const RFH_RXF_RXQ_ACTIVE: u32 = 0x00a0_980c;
pub const RFH_RXF_DMA_CFG: u32 = 0x00a0_9820;

const RFH_DMA_EN_ENABLE_VAL: u32 = 1 << 31;
const RFH_RXF_DMA_DROP_TOO_LARGE_MASK: u32 = 1 << 26;
const RFH_RXF_DMA_MIN_RB_4_8: u32 = 3 << 24;
const RFH_RXF_DMA_RBDCB_SIZE_256: u32 = 0x8 << 20;
const RFH_RXF_DMA_RB_SIZE_4K: u32 = 0x4 << 16;
const RFH_GEN_CFG_SERVICE_DMA_SNOOP: u32 = 1 << 0;
const RFH_GEN_CFG_RFH_DMA_SNOOP: u32 = 1 << 1;

// CSR_HW_IF_CONFIG_REG bits
pub const CSR_HW_IF_CONFIG_REG_HAP_WAKE: u32 = 0x0008_0000;

// CSR_GIO_CHICKEN_BITS bits
pub const CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX: u32 = 0x0080_0000;

// CSR_DBG_HPET_MEM_REG value
pub const CSR_DBG_HPET_MEM_REG_VAL: u32 = 0xffff_0000;

// CSR_RESET bits (0x020 — Gen2 / AX201 / 22000 family)
pub const CSR_RESET_REG_FLAG_STOP_MASTER: u32 = 1 << 1;
pub const CSR_RESET_REG_FLAG_SW_RESET: u32 = 1 << 7;
pub const CSR_RESET_REG_FLAG_MASTER_DISABLED: u32 = 1 << 8;

// CSR_GP_CNTRL bits
pub const CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY: u32 = 0x0000_0001;
pub const CSR_GP_CNTRL_REG_FLAG_INIT_DONE: u32 = 0x0000_0004;
pub const CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ: u32 = 0x0000_0008;
pub const CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP: u32 = 0x0000_0010;
pub const CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW: u32 = 0x0800_0000;
pub const CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_STATUS: u32 = 1 << 28;
pub const CSR_GP_CNTRL_REG_FLAG_BUS_MASTER_DISABLE_REQ: u32 = 1 << 29;
pub const CSR_GP_CNTRL_REG_FLAG_SW_RESET: u32 = 1 << 31;

// CSR_UCODE_DRV_GP1 bits
pub const CSR_UCODE_SW_BIT_RFKILL: u32 = 1 << 1;
pub const CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED: u32 = 1 << 2;

// MSI-X cause bits
pub const MSIX_FH_INT_CAUSES_Q0: u32 = 1 << 0;
pub const MSIX_HW_INT_CAUSES_REG_ALIVE: u32 = 1 << 0;
pub const MSIX_HW_INT_CAUSES_REG_WAKEUP: u32 = 1 << 1;
pub const MSIX_HW_INT_CAUSES_REG_RF_KILL: u32 = 1 << 7;
pub const MSIX_HW_INT_CAUSES_REG_SW_ERR: u32 = 1 << 25;

pub const MSIX_IVAR_VALID: u8 = 0x80;
pub const MSIX_IVAR_CAUSE_DONT_CARE: u8 = 0x80;

pub struct NicRegs<'a> {
    bar0: &'a MmioBar,
}

impl<'a> NicRegs<'a> {
    pub fn new(bar0: &'a MmioBar) -> Self {
        Self { bar0 }
    }

    pub fn hw_rev(&self) -> u32 {
        self.bar0.read32(CSR_HW_REV)
    }

    pub fn hw_rf_id(&self) -> u32 {
        self.bar0.read32(CSR_HW_RF_ID)
    }

    pub fn is_hw_rfkill_active(&self) -> bool {
        (self.bar0.read32(CSR_GP_CNTRL) & CSR_GP_CNTRL_REG_FLAG_HW_RF_KILL_SW) == 0
    }

    /// Wake the AX201 MAC and hold bus access for PRPH register reads/writes.
    pub fn grab_nic_access(&self) -> Result<()> {
        self.bar0
            .set_bits(CSR_GP_CNTRL, CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
        let deadline = Instant::now() + Duration::from_millis(50);
        let ready_mask =
            CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY | CSR_GP_CNTRL_REG_FLAG_GOING_TO_SLEEP;
        loop {
            let val = self.bar0.read32(CSR_GP_CNTRL);
            if val != 0xffff_ffff && (val & ready_mask) == CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY {
                return Ok(());
            }
            if Instant::now() >= deadline {
                bail!("Timed out grabbing AX201 NIC access (CSR_GP_CNTRL=0x{val:08x})");
            }
            std::thread::sleep(Duration::from_micros(50));
        }
    }

    pub fn release_nic_access(&self) {
        self.bar0
            .clear_bits(CSR_GP_CNTRL, CSR_GP_CNTRL_REG_FLAG_MAC_ACCESS_REQ);
    }

    /// Read a 32-bit PRPH peripheral register (caller must hold or let this grab NIC access).
    /// Read a 32-bit word from AX201 internal SRAM via `HBUS_TARG_MEM_RADDR`/`RDAT`.
    pub fn read_sram32(&self, addr: u32) -> Result<u32> {
        self.grab_nic_access()?;
        self.bar0.write32(HBUS_TARG_MEM_RADDR, addr);
        let val = self.bar0.read32(HBUS_TARG_MEM_RDAT);
        self.release_nic_access();
        Ok(val)
    }

    /// Dump LMAC and UMAC firmware error tables from SRAM when `SW_ERR` fires.
    pub fn dump_fw_error(&self, lmac_err_ptr: u32, umac_err_ptr: u32) {
        if lmac_err_ptr != 0 {
            let mut w = [0u32; 10];
            for (i, slot) in w.iter_mut().enumerate() {
                *slot = self.read_sram32(lmac_err_ptr + (i as u32) * 4).unwrap_or(0);
            }
            if w[0] != 0 {
                tracing::error!(
                    valid = w[0],
                    error_id = format_args!("0x{:08x}", w[1]),
                    pc = format_args!("0x{:08x}", w[5]),
                    ilink2 = format_args!("0x{:08x}", w[6]),
                    data1 = format_args!("0x{:08x}", w[7]),
                    data2 = format_args!("0x{:08x}", w[8]),
                    data3 = format_args!("0x{:08x}", w[9]),
                    "AX201 LMAC SW_ERR dump"
                );
            }
        }
        if umac_err_ptr != 0 {
            let mut w = [0u32; 10];
            for (i, slot) in w.iter_mut().enumerate() {
                *slot = self.read_sram32(umac_err_ptr + (i as u32) * 4).unwrap_or(0);
            }
            if w[0] != 0 {
                tracing::error!(
                    valid = w[0],
                    error_id = format_args!("0x{:08x}", w[1]),
                    blink1 = format_args!("0x{:08x}", w[2]),
                    blink2 = format_args!("0x{:08x}", w[3]),
                    ilink1 = format_args!("0x{:08x}", w[4]),
                    ilink2 = format_args!("0x{:08x}", w[5]),
                    data1 = format_args!("0x{:08x}", w[6]),
                    data2 = format_args!("0x{:08x}", w[7]),
                    data3 = format_args!("0x{:08x}", w[8]),
                    "AX201 UMAC SW_ERR dump"
                );
            }
        }
    }

    pub fn read_prph(&self, addr: u32) -> Result<u32> {
        self.grab_nic_access()?;
        self.bar0
            .write32(HBUS_TARG_PRPH_RADDR, (addr & 0x000f_ffff) | (3 << 24));
        let val = self.bar0.read32(HBUS_TARG_PRPH_RDAT);
        self.release_nic_access();
        Ok(val)
    }

    /// Write a 32-bit PRPH peripheral register.
    pub fn write_prph(&self, addr: u32, val: u32) -> Result<()> {
        self.grab_nic_access()?;
        self.write_prph_no_grab(addr, val);
        self.release_nic_access();
        Ok(())
    }

    #[inline]
    fn write_prph_no_grab(&self, addr: u32, val: u32) {
        self.bar0
            .write32(HBUS_TARG_PRPH_WADDR, (addr & 0x000f_ffff) | (3 << 24));
        self.bar0.write32(HBUS_TARG_PRPH_WDAT, val);
    }

    #[inline]
    fn write_prph64_no_grab(&self, addr: u32, val: u64) {
        self.write_prph_no_grab(addr, val as u32);
        self.write_prph_no_grab(addr + 4, (val >> 32) as u32);
    }

    /// Initialize Gen2 RFH RX Queue 0 DMA engine (`iwl_pcie_rx_mq_hw_init` in Linux `pcie/rx.c`).
    pub fn init_rfh_rx_q0(
        &self,
        free_rbd_iova: u64,
        used_rbd_iova: u64,
        status_iova: u64,
    ) -> Result<()> {
        self.grab_nic_access()?;
        // Stop RX DMA and deactivate queues
        self.write_prph_no_grab(RFH_RXF_DMA_CFG, 0);
        self.write_prph_no_grab(RFH_RXF_RXQ_ACTIVE, 0);

        // Program Queue 0 free RBD, used RBD, and RB status DMA addresses
        self.write_prph64_no_grab(RFH_Q0_FRBDCB_BA_LSB, free_rbd_iova);
        self.write_prph64_no_grab(RFH_Q0_URBDCB_BA_LSB, used_rbd_iova);
        self.write_prph64_no_grab(RFH_Q0_URBD_STTS_WPTR_LSB, status_iova);

        // Reset Q0 read/write indices
        self.write_prph_no_grab(RFH_Q0_FRBDCB_WIDX, 0);
        self.write_prph_no_grab(RFH_Q0_FRBDCB_RIDX, 0);
        self.write_prph_no_grab(RFH_Q0_URBDCB_WIDX, 0);

        // Enable RX DMA (4K RBs, 256 RBDs, min 4/8, drop oversized)
        self.write_prph_no_grab(
            RFH_RXF_DMA_CFG,
            RFH_DMA_EN_ENABLE_VAL
                | RFH_RXF_DMA_RB_SIZE_4K
                | RFH_RXF_DMA_MIN_RB_4_8
                | RFH_RXF_DMA_DROP_TOO_LARGE_MASK
                | RFH_RXF_DMA_RBDCB_SIZE_256,
        );

        // Enable DMA snooping; AX201 CNVi is integrated (64B chunk size = bit 4 cleared), default RXQ = 0
        self.write_prph_no_grab(
            RFH_GEN_CFG,
            RFH_GEN_CFG_SERVICE_DMA_SNOOP | RFH_GEN_CFG_RFH_DMA_SNOOP,
        );

        // Activate RX Queue 0 (free + used bits)
        self.write_prph_no_grab(RFH_RXF_RXQ_ACTIVE, (1 << 0) | (1 << 16));
        self.release_nic_access();

        // Default interrupt coalescing timer (64 * 32us = 2048us)
        self.bar0.write8(CSR_INT_COALESCING, 64);
        debug!("Initialized AX201 Gen2 RFH RX Queue 0 DMA engine");
        Ok(())
    }

    /// Gen2 NIC APM initialization matching `iwl_pcie_gen2_apm_init` in Linux `trans-gen2.c`.
    pub fn apm_init(&self) -> Result<()> {
        // Disable L0s without affecting L1 (ICH workaround)
        self.bar0.set_bits(
            CSR_GIO_CHICKEN_BITS,
            CSR_GIO_CHICKEN_BITS_REG_BIT_L1A_NO_L0S_RX,
        );
        // Set FH wait threshold to max
        self.bar0
            .set_bits(CSR_DBG_HPET_MEM_REG, CSR_DBG_HPET_MEM_REG_VAL);
        // Enable HAP wake
        self.bar0
            .set_bits(CSR_HW_IF_CONFIG_REG, CSR_HW_IF_CONFIG_REG_HAP_WAKE);

        // Request hardware init & poll CSR_GP_CNTRL_REG_FLAG_INIT_DONE
        self.bar0
            .set_bits(CSR_GP_CNTRL, CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        let deadline = Instant::now() + Duration::from_millis(50);
        loop {
            let val = self.bar0.read32(CSR_GP_CNTRL);
            if val != 0xffff_ffff && (val & CSR_GP_CNTRL_REG_FLAG_MAC_CLOCK_READY) != 0 {
                break;
            }
            if Instant::now() >= deadline {
                bail!("Timed out waiting for AX201 MAC_CLOCK_READY (CSR_GP_CNTRL=0x{val:08x})");
            }
            std::thread::sleep(Duration::from_micros(100));
        }

        // Clear any stale SW RFKILL / CMD_BLOCKED bits & enable shadow regs
        self.bar0.write32(
            CSR_UCODE_DRV_GP1_CLR,
            CSR_UCODE_SW_BIT_RFKILL | CSR_UCODE_DRV_GP1_BIT_CMD_BLOCKED,
        );
        self.bar0.set_bits(CSR_MAC_SHADOW_REG_CTRL, 0x800f_ffff);
        debug!("AX201 Gen2 APM initialized and shadow registers enabled");
        Ok(())
    }

    /// Configure Gen2 MSI-X routing so RX Q0 + HW causes (ALIVE, RFKILL, SW_ERR) map to MSI-X vector 0.
    pub fn configure_msix_single_vector(&self) -> Result<()> {
        // Enable MSI-X inside UREG_CHICK
        let chick = self.read_prph(UREG_CHICK)?;
        self.write_prph(UREG_CHICK, chick | UREG_CHICK_MSIX_ENABLE)?;

        // Map default RX queue 0 and all HW causes to vector 0 (valid bit 0x80 | vector 0)
        self.bar0.write8(CSR_MSIX_RX_IVAR_AD_REG, MSIX_IVAR_VALID);
        for cause in 0..32usize {
            self.bar0
                .write8(CSR_MSIX_IVAR_AD_REG + cause, MSIX_IVAR_VALID);
        }

        // Mask all causes initially, then clear any latched causes
        self.bar0.write32(CSR_MSIX_FH_INT_MASK_AD, 0xffff_ffff);
        self.bar0.write32(CSR_MSIX_HW_INT_MASK_AD, 0xffff_ffff);
        self.bar0.write32(CSR_MSIX_FH_INT_CAUSES_AD, 0xffff_ffff);
        self.bar0.write32(CSR_MSIX_HW_INT_CAUSES_AD, 0xffff_ffff);
        Ok(())
    }

    /// Unmask RX Q0 + ALIVE + RFKILL + SW_ERR interrupts for firmware boot.
    pub fn enable_fw_load_interrupts(&self) {
        // MSI-X mask registers are active-low (0 = unmasked, 1 = masked)
        let fh_mask = !MSIX_FH_INT_CAUSES_Q0;
        let hw_mask = !(MSIX_HW_INT_CAUSES_REG_ALIVE
            | MSIX_HW_INT_CAUSES_REG_WAKEUP
            | MSIX_HW_INT_CAUSES_REG_RF_KILL
            | MSIX_HW_INT_CAUSES_REG_SW_ERR);
        self.bar0.write32(CSR_MSIX_FH_INT_MASK_AD, fh_mask);
        self.bar0.write32(CSR_MSIX_HW_INT_MASK_AD, hw_mask);
    }

    /// Read and acknowledge pending MSI-X (FH, HW) interrupt causes and re-arm vector 0 automask.
    pub fn ack_msix_causes(&self) -> (u32, u32) {
        let fh = self.bar0.read32(CSR_MSIX_FH_INT_CAUSES_AD);
        let hw = self.bar0.read32(CSR_MSIX_HW_INT_CAUSES_AD);
        if fh != 0 {
            self.bar0.write32(CSR_MSIX_FH_INT_CAUSES_AD, fh);
        }
        if hw != 0 {
            self.bar0.write32(CSR_MSIX_HW_INT_CAUSES_AD, hw);
        }
        // Clear auto-mask bit for MSI-X vector 0 so subsequent interrupts fire immediately!
        self.bar0.write32(CSR_MSIX_AUTOMASK_ST_AD, 0xffff_ffff);
        (fh, hw)
    }

    /// Write Gen2 Context Info 64-bit DMA address (`CSR_CTXT_INFO_BA`) and release ARC CPU (`UREG_CPU_INIT_RUN = 1`).
    pub fn kick_gen2_fw_boot(&self, ctxt_info_iova: u64) -> Result<()> {
        info!(
            ctxt_info_iova = format_args!("0x{:016x}", ctxt_info_iova),
            "Writing CSR_CTXT_INFO_BA and kicking AX201 ARC CPU (UREG_CPU_INIT_RUN=1)"
        );
        self.bar0.write64(CSR_CTXT_INFO_BA, ctxt_info_iova);
        self.write_prph(UREG_CPU_INIT_RUN, 1)?;
        Ok(())
    }

    /// Ring the RX Free Buffer Descriptor doorbell for Queue 0.
    pub fn ring_rx_q0_doorbell(&self, write_idx: u16) {
        self.bar0
            .write32(RFH_Q0_FRBDCB_WIDX_TRG, (write_idx & !7) as u32);
    }

    /// Ring the TX/HCMD queue doorbell (`HBUS_TARG_WRPTR`, Gen2 uses `queue_id << 16`).
    pub fn ring_tx_doorbell(&self, queue_id: u16, write_idx: u16) {
        let val = ((queue_id as u32) << 16) | (write_idx as u32 & 0xff);
        self.bar0.write32(HBUS_TARG_WRPTR, val);
    }

    /// Read OTP factory MAC address from AX201 CSR (`0x380`/`0x384` on 22000/QuZ family).
    pub fn read_mac_addr_otp(&self) -> [u8; 6] {
        let w0 = self.bar0.read32(0x380);
        let w1 = self.bar0.read32(0x384);
        [
            ((w0 >> 24) & 0xff) as u8,
            ((w0 >> 16) & 0xff) as u8,
            ((w0 >> 8) & 0xff) as u8,
            (w0 & 0xff) as u8,
            ((w1 >> 8) & 0xff) as u8,
            (w1 & 0xff) as u8,
        ]
    }

    /// Stop AX201 RX/TX DMA bus-mastering cleanly BEFORE any VFIO VT-d DMA unmap occurs,
    /// matching Linux `iwl_pcie_apm_stop_master` + `iwl_pcie_gen2_apm_stop`.
    pub fn stop_and_reset(&self) {
        // 1. Mask all MSI-X causes so no interrupts fire during teardown
        self.bar0.write32(CSR_MSIX_FH_INT_MASK_AD, 0xffff_ffff);
        self.bar0.write32(CSR_MSIX_HW_INT_MASK_AD, 0xffff_ffff);

        // 2. Halt Gen2 RFH RX DMA queues if NIC access is available
        if self.grab_nic_access().is_ok() {
            self.write_prph_no_grab(RFH_RXF_DMA_CFG, 0);
            self.write_prph_no_grab(RFH_RXF_RXQ_ACTIVE, 0);
            self.release_nic_access();
        }

        // 3. Stop PCIe DMA bus master via CSR_RESET (0x020) and wait for MASTER_DISABLED
        self.bar0
            .set_bits(CSR_RESET, CSR_RESET_REG_FLAG_STOP_MASTER);
        let deadline = Instant::now() + Duration::from_millis(100);
        while Instant::now() < deadline {
            let val = self.bar0.read32(CSR_RESET);
            if val == 0xffff_ffff || (val & CSR_RESET_REG_FLAG_MASTER_DISABLED) != 0 {
                break;
            }
            std::thread::sleep(Duration::from_micros(100));
        }

        // 4. Clear INIT_DONE and trigger clean software reset via CSR_RESET
        self.bar0
            .clear_bits(CSR_GP_CNTRL, CSR_GP_CNTRL_REG_FLAG_INIT_DONE);
        self.bar0
            .set_bits(CSR_RESET, CSR_RESET_REG_FLAG_SW_RESET);
        std::thread::sleep(Duration::from_millis(10));
    }
}
