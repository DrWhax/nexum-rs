//! Pure-Rust Intel Bluetooth (`btintel`) firmware & DDC loader for Intel AX201 (`ibt-19-0-4`).
//!
//! Matches the Linux kernel's `drivers/bluetooth/btintel.c` + `btusb.c` bootloader sequence:
//! 1. `0xfc05` Read Version -> detect bootloader (`0x06`) vs operational firmware (`0x23`).
//! 2. In bootloader mode:
//!    - `0xfc0d` Read Boot Params
//!    - Load `intel/ibt-<hw_variant>-<hw_rev>-<fw_rev>.sfi` (or `.sfi.zst`)
//!    - Scan payload (`offset 644..`) for `0xfc0e` (`CMD_WRITE_BOOT_PARAMS`) to get `boot_addr` & version
//!    - Stream RSA CSS header (`0x00`, 128B), pubkey (`0x03`, 256B), signature (`0x02`, 256B), and
//!      4-byte-aligned payload fragments (`0x01`) via `0xfc09` over **Bulk OUT EP 0x02**
//!    - Wait for vendor event `0xff` subevent `0x06` (`intel_secure_send_result`)
//!    - Send Intel Soft Reset (`0xfc01`) with `boot_addr` (no Cmd Complete sent by bootloader!)
//!    - Wait for vendor event `0xff` subevent `0x02` (`intel_bootup`)
//!    - Load & apply `intel/ibt-...ddc` (or `.ddc.zst`) via `0xfc8b` (`Intel_Write_DDC`)
//!    - Re-read version (`0xfc05`)
//! 3. Set Intel event mask (`0xfc52`).

use crate::hci::{HCI_EVT_VENDOR, build_command, parse_cmd_complete, parse_cmd_status};
use crate::usb::UsbBtTransport;
use anyhow::{Context, Result, anyhow, bail};
use ruzstd::decoding::StreamingDecoder;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tracing::{debug, info, warn};

const OP_INTEL_RESET: u16 = 0xfc01;
const OP_INTEL_READ_VERSION: u16 = 0xfc05;
const OP_INTEL_SECURE_SEND: u16 = 0xfc09;
const OP_INTEL_READ_BOOT_PARAMS: u16 = 0xfc0d;
const OP_INTEL_WRITE_BOOT_PARAMS: u16 = 0xfc0e;
const OP_INTEL_SET_EVENT_MASK: u16 = 0xfc52;
const OP_INTEL_WRITE_DDC: u16 = 0xfc8b;

const RSA_HEADER_LEN: usize = 644;
const MAX_FIRMWARE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB hard cap against zstd bombs
const CMD_TIMEOUT: Duration = Duration::from_secs(5);
const DOWNLOAD_WAIT_TIMEOUT: Duration = Duration::from_secs(5);
const BOOT_WAIT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelVersion {
    pub status: u8,
    pub hw_platform: u8,
    pub hw_variant: u8,
    pub hw_revision: u8,
    pub fw_variant: u8,
    pub fw_revision: u8,
    pub fw_build_num: u8,
    pub fw_build_ww: u8,
    pub fw_build_yy: u8,
    pub fw_patch_num: u8,
}

impl IntelVersion {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != 10 {
            bail!(
                "Intel version response size mismatch: expected 10, got {}",
                data.len()
            );
        }
        let ver = Self {
            status: data[0],
            hw_platform: data[1],
            hw_variant: data[2],
            hw_revision: data[3],
            fw_variant: data[4],
            fw_revision: data[5],
            fw_build_num: data[6],
            fw_build_ww: data[7],
            fw_build_yy: data[8],
            fw_patch_num: data[9],
        };
        if ver.status != 0 {
            bail!("Intel Read Version failed with status 0x{:02x}", ver.status);
        }
        if ver.hw_platform != 0x37 {
            bail!(
                "Unsupported Intel hardware platform: 0x{:02x}",
                ver.hw_platform
            );
        }
        Ok(ver)
    }

    pub fn is_bootloader(&self) -> bool {
        self.fw_variant == 0x06
    }

    pub fn is_operational(&self) -> bool {
        self.fw_variant == 0x23
    }

    pub fn variant_name(&self) -> &'static str {
        match self.fw_variant {
            0x01 => "Legacy ROM 2.5",
            0x06 => "Bootloader",
            0x22 => "Legacy ROM 2.x",
            0x23 => "Firmware",
            _ => "Unknown",
        }
    }

    pub fn fw_filename(&self, dev_revid: u16, suffix: &str) -> Result<String> {
        match self.hw_variant {
            0x0b | 0x0c => Ok(format!("intel/ibt-{}-{}.{}", self.hw_variant, dev_revid, suffix)),
            0x11 | 0x12 | 0x13 | 0x14 => Ok(format!(
                "intel/ibt-{}-{}-{}.{}",
                self.hw_variant, self.hw_revision, self.fw_revision, suffix
            )),
            other => bail!("Unsupported Intel hw_variant 0x{:02x}", other),
        }
    }

    pub fn log_info(&self) {
        info!(
            "{} revision {}.{} build {} week {} {} (hw_variant={}, hw_rev={}, fw_rev={})",
            self.variant_name(),
            self.fw_revision >> 4,
            self.fw_revision & 0x0f,
            self.fw_build_num,
            self.fw_build_ww,
            2000u16 + self.fw_build_yy as u16,
            self.hw_variant,
            self.hw_revision,
            self.fw_revision,
        );
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IntelBootParams {
    pub status: u8,
    pub otp_format: u8,
    pub otp_content: u8,
    pub otp_patch: u8,
    pub dev_revid: u16,
    pub secure_boot: u8,
    pub key_from_hdr: u8,
    pub key_type: u8,
    pub otp_lock: u8,
    pub api_lock: u8,
    pub debug_lock: u8,
    pub otp_bdaddr: [u8; 6],
    pub min_fw_build_nn: u8,
    pub min_fw_build_cw: u8,
    pub min_fw_build_yy: u8,
    pub limited_cce: u8,
    pub unlocked_state: u8,
}

impl IntelBootParams {
    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() != 23 {
            bail!(
                "Intel boot params size mismatch: expected 23, got {}",
                data.len()
            );
        }
        let mut bdaddr = [0u8; 6];
        bdaddr.copy_from_slice(&data[12..18]);
        let params = Self {
            status: data[0],
            otp_format: data[1],
            otp_content: data[2],
            otp_patch: data[3],
            dev_revid: u16::from_le_bytes([data[4], data[5]]),
            secure_boot: data[6],
            key_from_hdr: data[7],
            key_type: data[8],
            otp_lock: data[9],
            api_lock: data[10],
            debug_lock: data[11],
            otp_bdaddr: bdaddr,
            min_fw_build_nn: data[18],
            min_fw_build_cw: data[19],
            min_fw_build_yy: data[20],
            limited_cce: data[21],
            unlocked_state: data[22],
        };
        if params.status != 0 {
            bail!(
                "Intel Read Boot Params failed with status 0x{:02x}",
                params.status
            );
        }
        Ok(params)
    }

    pub fn bdaddr_string(&self) -> String {
        format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            self.otp_bdaddr[5],
            self.otp_bdaddr[4],
            self.otp_bdaddr[3],
            self.otp_bdaddr[2],
            self.otp_bdaddr[1],
            self.otp_bdaddr[0],
        )
    }

    pub fn log_info(&self) {
        let on_off = |v: u8| if v != 0 { "enabled" } else { "disabled" };
        info!("Device revision is {}", self.dev_revid);
        info!("Secure boot is {}", on_off(self.secure_boot));
        info!("OTP lock is {}", on_off(self.otp_lock));
        info!("API lock is {}", on_off(self.api_lock));
        info!("Debug lock is {}", on_off(self.debug_lock));
        info!(
            "Minimum firmware build {} week {} {}",
            self.min_fw_build_nn,
            self.min_fw_build_cw,
            2000u16 + self.min_fw_build_yy as u16
        );
        info!("OTP BD_ADDR: {}", self.bdaddr_string());
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfiBootInfo {
    pub boot_addr: u32,
    pub fw_build_num: u8,
    pub fw_build_ww: u8,
    pub fw_build_yy: u8,
}

/// Scan an Intel `.sfi` firmware image (after the 644-byte RSA header) for `0xfc0e`
/// (`CMD_WRITE_BOOT_PARAMS`) to extract the boot address and firmware version.
pub fn parse_sfi_boot_info(fw: &[u8]) -> Result<SfiBootInfo> {
    if fw.len() < RSA_HEADER_LEN {
        bail!(
            "SFI firmware too short ({} bytes, need >= {})",
            fw.len(),
            RSA_HEADER_LEN
        );
    }

    let mut off = RSA_HEADER_LEN;
    while off + 3 <= fw.len() {
        let opcode = u16::from_le_bytes([fw[off], fw[off + 1]]);
        let plen = fw[off + 2] as usize;
        if off + 3 + plen > fw.len() {
            bail!(
                "SFI command overrun at offset {} (opcode 0x{:04x}, plen {}, total {})",
                off,
                opcode,
                plen,
                fw.len()
            );
        }

        if opcode == OP_INTEL_WRITE_BOOT_PARAMS {
            if plen < 7 {
                bail!("SFI CMD_WRITE_BOOT_PARAMS too short ({} bytes)", plen);
            }
            let p = &fw[off + 3..off + 3 + plen];
            return Ok(SfiBootInfo {
                boot_addr: u32::from_le_bytes([p[0], p[1], p[2], p[3]]),
                fw_build_num: p[4],
                fw_build_ww: p[5],
                fw_build_yy: p[6],
            });
        }

        off += 3 + plen;
    }

    bail!("SFI image did not contain CMD_WRITE_BOOT_PARAMS (0xfc0e)")
}

/// Parse Intel `.ddc` file into individual `0xfc8b` parameter records.
/// Each record is `[len, id_lo, id_hi, value...]` with total length `len + 1`.
pub fn parse_ddc_records(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut records = Vec::new();
    let mut off = 0usize;
    while off < data.len() {
        let cmd_plen = data[off] as usize + 1;
        let remaining = data.len() - off;
        if cmd_plen < 3 || cmd_plen > 255 || cmd_plen > remaining {
            bail!(
                "Malformed DDC record at offset {} (cmd_plen={}, remaining={})",
                off,
                cmd_plen,
                remaining
            );
        }
        records.push(&data[off..off + cmd_plen]);
        off += cmd_plen;
    }
    Ok(records)
}

/// Load a firmware file from `firmware_dir`, transparently decompressing `.zst` if present.
/// Enforces strict size and zstd window bounds to prevent decompression-bomb OOMs.
pub fn load_firmware_file(firmware_dir: &Path, rel_name: &str) -> Result<(PathBuf, Vec<u8>)> {
    let raw_path = firmware_dir.join(rel_name);
    if raw_path.exists() {
        let meta = std::fs::metadata(&raw_path)
            .with_context(|| format!("Failed to stat firmware {}", raw_path.display()))?;
        if meta.len() > MAX_FIRMWARE_BYTES {
            bail!(
                "Firmware {} exceeds {} byte safety cap ({} bytes)",
                raw_path.display(),
                MAX_FIRMWARE_BYTES,
                meta.len()
            );
        }
        let bytes = std::fs::read(&raw_path)
            .with_context(|| format!("Failed to read firmware {}", raw_path.display()))?;
        return Ok((raw_path, bytes));
    }

    let zst_path = firmware_dir.join(format!("{rel_name}.zst"));
    if zst_path.exists() {
        let meta = std::fs::metadata(&zst_path)
            .with_context(|| format!("Failed to stat firmware {}", zst_path.display()))?;
        if meta.len() > MAX_FIRMWARE_BYTES {
            bail!(
                "Compressed firmware {} exceeds {} byte safety cap ({} bytes)",
                zst_path.display(),
                MAX_FIRMWARE_BYTES,
                meta.len()
            );
        }
        let file = File::open(&zst_path)
            .with_context(|| format!("Failed to open firmware {}", zst_path.display()))?;
        let decoder = StreamingDecoder::new(file)
            .map_err(|e| anyhow!("Failed to init zstd decoder for {}: {e}", zst_path.display()))?;
        let mut bytes = Vec::new();
        decoder
            .take(MAX_FIRMWARE_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("Failed to decompress {}", zst_path.display()))?;
        if bytes.len() as u64 > MAX_FIRMWARE_BYTES {
            bail!(
                "Decompressed firmware {} exceeds {} byte safety cap",
                zst_path.display(),
                MAX_FIRMWARE_BYTES
            );
        }
        return Ok((zst_path, bytes));
    }

    bail!(
        "Firmware not found at {} or {}",
        raw_path.display(),
        zst_path.display()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InitOutcome {
    Ready(IntelVersion),
    NeedsReenumerate,
}

/// Run the full Intel AX201 initialization sequence over `transport` + `evt_rx`.
pub async fn initialize_intel_bt(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    firmware_dir: &Path,
    force_reload: bool,
) -> Result<InitOutcome> {
    let ver = read_version(transport, evt_rx).await?;
    ver.log_info();

    if ver.is_operational() {
        if force_reload {
            info!("Operational firmware already running; sending Intel hard reset to bootloader (--force-reload)");
            send_reset_to_bootloader(transport).await?;
            return Ok(InitOutcome::NeedsReenumerate);
        }

        info!("Controller is already running operational firmware; verifying version & applying event mask");
        if let Ok(fw_name) = ver.fw_filename(0, "sfi")
            && let Ok((path, fw)) = load_firmware_file(firmware_dir, &fw_name)
            && let Ok(boot_info) = parse_sfi_boot_info(&fw)
        {
            let matches = ver.fw_build_num == boot_info.fw_build_num
                && ver.fw_build_ww == boot_info.fw_build_ww
                && ver.fw_build_yy == boot_info.fw_build_yy;
            info!(
                "Disk firmware {} is {}-{}.{} (matches running: {})",
                path.display(),
                boot_info.fw_build_num,
                boot_info.fw_build_ww,
                boot_info.fw_build_yy,
                matches
            );
        }

        if let Err(e) = set_event_mask(transport, evt_rx, false).await {
            warn!("Setting Intel event mask failed (non-fatal): {e}");
        }
        return Ok(InitOutcome::Ready(ver));
    }

    if !ver.is_bootloader() {
        bail!(
            "Unsupported Intel firmware variant 0x{:02x} ({})",
            ver.fw_variant,
            ver.variant_name()
        );
    }

    // Bootloader mode: read secure boot parameters
    let params = read_boot_params(transport, evt_rx).await?;
    params.log_info();

    if params.limited_cce != 0 {
        bail!(
            "Unsupported Intel firmware loading method (limited_cce={})",
            params.limited_cce
        );
    }

    let sfi_name = ver.fw_filename(params.dev_revid, "sfi")?;
    let (sfi_path, fw) = load_firmware_file(firmware_dir, &sfi_name)?;
    info!(
        "Loaded device firmware: {} ({} bytes)",
        sfi_path.display(),
        fw.len()
    );

    let boot_info = parse_sfi_boot_info(&fw)?;
    info!("Boot Address: 0x{:x}", boot_info.boot_addr);
    info!(
        "Firmware Version: {}-{}.{}",
        boot_info.fw_build_num, boot_info.fw_build_ww, boot_info.fw_build_yy
    );

    let dl_start = Instant::now();
    // Intel bootloader returns `0xfc09` Command Complete (and `0xff 0x06`) over Bulk IN (`0x82`)!
    transport.set_bootloader_mode(true);
    let mut saw_download_done = false;
    let dl_res: Result<()> = async {
        // 1. Send RSA header: CSS (128B, type 0x00), PKey (256B, type 0x03), Signature (256B, type 0x02)
        debug!("Sending RSA CSS header (128 bytes)");
        secure_send(transport, evt_rx, 0x00, &fw[0..128], &mut saw_download_done).await?;
        debug!("Sending RSA public key (256 bytes)");
        secure_send(transport, evt_rx, 0x03, &fw[128..384], &mut saw_download_done).await?;
        debug!("Sending RSA signature (256 bytes)");
        secure_send(transport, evt_rx, 0x02, &fw[388..644], &mut saw_download_done).await?;

        // 2. Send 4-byte-aligned command groups from payload starting at byte 644
        debug!("Streaming SFI payload ({} bytes)", fw.len() - RSA_HEADER_LEN);
        let mut off = RSA_HEADER_LEN;
        let mut frag_len = 0usize;
        let mut frags_sent = 0usize;
        while off + frag_len < fw.len() {
            let remain = fw.len() - off;
            if frag_len + 3 > remain {
                bail!("SFI payload header overrun at offset {}", off + frag_len);
            }
            let plen = fw[off + frag_len + 2] as usize;
            if frag_len + 3 + plen > remain {
                bail!("SFI payload body overrun at offset {}", off + frag_len);
            }
            frag_len += 3 + plen;

            if frag_len % 4 == 0 {
                secure_send(
                    transport,
                    evt_rx,
                    0x01,
                    &fw[off..off + frag_len],
                    &mut saw_download_done,
                )
                .await?;
                off += frag_len;
                frag_len = 0;
                frags_sent += 1;
            }
        }
        if frag_len != 0 {
            bail!("SFI payload ended with unaligned trailing {} bytes", frag_len);
        }

        if !saw_download_done {
            info!(
                "Sent {} firmware fragments; waiting for download-complete vendor event",
                frags_sent
            );
            wait_vendor_event(evt_rx, 0x06, DOWNLOAD_WAIT_TIMEOUT)
                .await
                .context("Timed out waiting for Intel firmware download complete event (0xff 0x06)")?;
        } else {
            info!(
                "Sent {} firmware fragments (download-complete event already received)",
                frags_sent
            );
        }
        info!("Firmware loaded in {} ms", dl_start.elapsed().as_millis());

        // 3. Boot into operational firmware
        let boot_start = Instant::now();
        send_intel_boot_reset(transport, boot_info.boot_addr).await?;
        info!("Waiting for device to boot operational firmware");
        wait_vendor_event(evt_rx, 0x02, BOOT_WAIT_TIMEOUT)
            .await
            .context("Timed out waiting for Intel bootup event (0xff 0x02)")?;
        info!("Device booted in {} ms", boot_start.elapsed().as_millis());
        Ok(())
    }
    .await;
    transport.set_bootloader_mode(false);
    dl_res?;

    // 4. Load and apply DDC parameters (non-fatal if missing, matching Linux btintel.c)
    match ver.fw_filename(params.dev_revid, "ddc") {
        Ok(ddc_name) => match load_firmware_file(firmware_dir, &ddc_name) {
            Ok((ddc_path, ddc_bytes)) => {
                info!("Applying Intel DDC parameters: {}", ddc_path.display());
                let records = parse_ddc_records(&ddc_bytes)?;
                for rec in records {
                    let rp = hci_cmd_sync_ctrl(transport, evt_rx, OP_INTEL_WRITE_DDC, rec).await?;
                    if !rp.is_empty() && rp[0] != 0 {
                        warn!("Intel_Write_DDC returned non-zero status 0x{:02x}", rp[0]);
                    }
                }
                info!("Applying Intel DDC parameters completed");
            }
            Err(e) => warn!("Skipping DDC config ({e})"),
        },
        Err(e) => warn!("Could not determine DDC filename: {e}"),
    }

    // 5. Verify new operational firmware version
    let new_ver = read_version(transport, evt_rx).await?;
    new_ver.log_info();
    if !new_ver.is_operational() {
        bail!(
            "Controller did not enter operational mode after boot (fw_variant=0x{:02x})",
            new_ver.fw_variant
        );
    }

    // 6. Set Intel event mask
    if let Err(e) = set_event_mask(transport, evt_rx, false).await {
        warn!("Setting Intel event mask failed (non-fatal): {e}");
    }

    Ok(InitOutcome::Ready(new_ver))
}

async fn read_version(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<IntelVersion> {
    let rp = hci_cmd_sync_ctrl(transport, evt_rx, OP_INTEL_READ_VERSION, &[]).await?;
    IntelVersion::parse(&rp)
}

async fn read_boot_params(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
) -> Result<IntelBootParams> {
    let rp = hci_cmd_sync_ctrl(transport, evt_rx, OP_INTEL_READ_BOOT_PARAMS, &[]).await?;
    IntelBootParams::parse(&rp)
}

async fn set_event_mask(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    debug_events: bool,
) -> Result<()> {
    let mut mask = [0x87u8, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
    if debug_events {
        mask[1] |= 0x62;
    }
    let rp = hci_cmd_sync_ctrl(transport, evt_rx, OP_INTEL_SET_EVENT_MASK, &mask).await?;
    if !rp.is_empty() && rp[0] != 0 {
        bail!("Intel Set Event Mask failed with status 0x{:02x}", rp[0]);
    }
    Ok(())
}

/// Send `0xfc09` secure-send fragments (max 252 payload bytes + 1-byte `fragment_type`)
/// over **Bulk OUT EP 0x02**, waiting for Command Complete (delivered on Bulk IN `0x82`)
/// after each fragment.
async fn secure_send(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    fragment_type: u8,
    mut data: &[u8],
    saw_download_done: &mut bool,
) -> Result<()> {
    while !data.is_empty() {
        let take = data.len().min(252);
        let mut params = Vec::with_capacity(1 + take);
        params.push(fragment_type);
        params.extend_from_slice(&data[..take]);

        let cmd = build_command(OP_INTEL_SECURE_SEND, &params);
        transport.send_bulk_out(&cmd).await?;

        let rp = wait_cmd_complete(
            evt_rx,
            OP_INTEL_SECURE_SEND,
            CMD_TIMEOUT,
            Some(saw_download_done),
        )
        .await?;
        if !rp.is_empty() && rp[0] != 0 {
            bail!(
                "Intel secure_send (type 0x{:02x}) failed with status 0x{:02x}",
                fragment_type,
                rp[0]
            );
        }

        data = &data[take..];
    }
    Ok(())
}

/// Send `0xfc01` soft reset to jump from bootloader to `boot_addr`.
/// Note: Intel bootloader does NOT return a Command Complete event for `0xfc01`.
async fn send_intel_boot_reset(transport: &UsbBtTransport, boot_addr: u32) -> Result<()> {
    let mut params = [0u8; 8];
    params[0] = 0x00; // Soft reset
    params[1] = 0x01; // Enable patches
    params[2] = 0x00; // Do not reload DDC
    params[3] = 0x01; // Boot specified address
    params[4..8].copy_from_slice(&boot_addr.to_le_bytes());

    let cmd = build_command(OP_INTEL_RESET, &params);
    transport.send_hci_command(&cmd).await
}

/// Send `0xfc01` hard reset to reboot from operational firmware back to bootloader.
/// This causes USB re-enumeration.
async fn send_reset_to_bootloader(transport: &UsbBtTransport) -> Result<()> {
    let params = [0x01u8, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00];
    let cmd = build_command(OP_INTEL_RESET, &params);
    transport.send_hci_command(&cmd).await
}

async fn hci_cmd_sync_ctrl(
    transport: &UsbBtTransport,
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    opcode: u16,
    params: &[u8],
) -> Result<Vec<u8>> {
    let cmd = build_command(opcode, params);
    transport.send_hci_command(&cmd).await?;
    wait_cmd_complete(evt_rx, opcode, CMD_TIMEOUT, None).await
}

async fn wait_cmd_complete(
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    expected_opcode: u16,
    dur: Duration,
    mut saw_download_done: Option<&mut bool>,
) -> Result<Vec<u8>> {
    timeout(dur, async {
        loop {
            let evt = evt_rx
                .recv()
                .await
                .ok_or_else(|| anyhow!("USB HCI event channel closed"))?;
            if let Some(cc) = parse_cmd_complete(&evt)
                && cc.opcode == expected_opcode
            {
                return Ok(cc.return_params.to_vec());
            }
            if let Some(cs) = parse_cmd_status(&evt)
                && cs.opcode == expected_opcode
            {
                if cs.status != 0 {
                    bail!(
                        "HCI command 0x{:04x} failed with Command Status 0x{:02x}",
                        expected_opcode,
                        cs.status
                    );
                }
                return Ok(vec![cs.status]);
            }
            if evt.len() >= 3
                && evt[0] == HCI_EVT_VENDOR
                && evt[2] == 0x06
                && let Some(done_flag) = saw_download_done.as_deref_mut()
            {
                validate_secure_send_result(&evt[3..])?;
                *done_flag = true;
                continue;
            }
            debug!(evt = ?evt, "Ignoring unrelated HCI event while awaiting 0x{:04x}", expected_opcode);
        }
    })
    .await
    .with_context(|| format!("Timed out waiting for Command Complete for 0x{:04x}", expected_opcode))?
}

fn validate_secure_send_result(payload: &[u8]) -> Result<()> {
    if payload.len() < 4 {
        bail!(
            "Truncated Intel secure_send_result vendor event ({} bytes, expected >= 4)",
            payload.len()
        );
    }
    let result = payload[0];
    let opcode = u16::from_le_bytes([payload[1], payload[2]]);
    let status = payload[3];
    debug!(
        result,
        opcode = format_args!("0x{:04x}", opcode),
        status,
        "Intel secure_send_result event"
    );
    if result != 0 || status != 0 {
        bail!(
            "Intel firmware download failed (result=0x{:02x}, opcode=0x{:04x}, status=0x{:02x})",
            result,
            opcode,
            status
        );
    }
    Ok(())
}

async fn wait_vendor_event(
    evt_rx: &mut mpsc::Receiver<Vec<u8>>,
    expected_subevent: u8,
    dur: Duration,
) -> Result<Vec<u8>> {
    timeout(dur, async {
        loop {
            let evt = evt_rx
                .recv()
                .await
                .ok_or_else(|| anyhow!("USB HCI event channel closed"))?;
            if evt.len() >= 3 && evt[0] == HCI_EVT_VENDOR && evt[2] == expected_subevent {
                let payload = evt[3..].to_vec();
                if expected_subevent == 0x06 {
                    validate_secure_send_result(&payload)?;
                }
                return Ok(payload);
            }
            debug!(evt = ?evt, "Ignoring unrelated HCI event while awaiting vendor subevent 0x{:02x}", expected_subevent);
        }
    })
    .await
    .with_context(|| format!("Timed out waiting for Intel vendor event 0xff 0x{:02x}", expected_subevent))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_ddc_bytes_from_ax201() {
        // Exact bytes from kafkax64 `/lib/firmware/intel/ibt-19-0-4.ddc.zst`
        let ddc = [0x03, 0x28, 0x01, 0x18, 0x04, 0x29, 0x01, 0x03, 0x00];
        let recs = parse_ddc_records(&ddc).unwrap();
        assert_eq!(recs.len(), 2);
        assert_eq!(recs[0], &[0x03, 0x28, 0x01, 0x18]);
        assert_eq!(recs[1], &[0x04, 0x29, 0x01, 0x03, 0x00]);
    }

    #[test]
    fn parses_ax201_version_and_filename() {
        // Bootloader: hw_platform=0x37, hw_variant=19 (0x13 HrP), hw_rev=0, fw_variant=0x06, fw_rev=0x04
        let raw = [0x00, 0x37, 0x13, 0x00, 0x06, 0x04, 0x00, 30, 18, 0x00];
        let ver = IntelVersion::parse(&raw).unwrap();
        assert!(ver.is_bootloader());
        assert_eq!(ver.fw_filename(2, "sfi").unwrap(), "intel/ibt-19-0-4.sfi");
        assert_eq!(ver.fw_filename(2, "ddc").unwrap(), "intel/ibt-19-0-4.ddc");
    }

    #[test]
    fn parses_synthetic_sfi_boot_params() {
        let mut fw = vec![0u8; RSA_HEADER_LEN];
        // One dummy command (opcode 0xfc8e, plen 1)
        fw.extend_from_slice(&[0x8e, 0xfc, 0x01, 0xaa]);
        // CMD_WRITE_BOOT_PARAMS (0xfc0e, plen 7): boot_addr=0x24800, 83-7.26
        fw.extend_from_slice(&[0x0e, 0xfc, 0x07, 0x00, 0x48, 0x02, 0x00, 83, 7, 26]);

        let info = parse_sfi_boot_info(&fw).unwrap();
        assert_eq!(info.boot_addr, 0x24800);
        assert_eq!(info.fw_build_num, 83);
        assert_eq!(info.fw_build_ww, 7);
        assert_eq!(info.fw_build_yy, 26);
    }

    #[test]
    fn parses_system_ax201_firmware_if_present() {
        let fw_dir = Path::new("/lib/firmware");
        if !fw_dir.join("intel/ibt-19-0-4.sfi.zst").exists()
            && !fw_dir.join("intel/ibt-19-0-4.sfi").exists()
        {
            return;
        }
        let (_sfi_path, sfi) = load_firmware_file(fw_dir, "intel/ibt-19-0-4.sfi").unwrap();
        let boot = parse_sfi_boot_info(&sfi).unwrap();
        assert_eq!(boot.boot_addr, 0x24800);

        let (_ddc_path, ddc) = load_firmware_file(fw_dir, "intel/ibt-19-0-4.ddc").unwrap();
        let recs = parse_ddc_records(&ddc).unwrap();
        assert!(!recs.is_empty());
    }
}
