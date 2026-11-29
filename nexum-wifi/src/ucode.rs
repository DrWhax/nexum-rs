//! Pure-Rust Intel Wi-Fi TLV `.ucode` / `.ucode.zst` firmware parser.
//!
//! Parses `iwlwifi-QuZ-a0-hr-b0-77.ucode(.zst)` into LMAC (CPU1), UMAC (CPU2), and Paging
//! (virtual) firmware sections split at Intel's exact `0xFFFFCCCC` and `0xAAAABBBB` sentinels,
//! with a strict 16 MiB decompression cap to guard against zstd bombs.

use anyhow::{Context, Result, anyhow, bail};
use ruzstd::decoding::StreamingDecoder;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const IWL_TLV_UCODE_MAGIC: u32 = 0x0a4c_5749; // "IWL\n"
pub const CPU1_CPU2_SEPARATOR_SECTION: u32 = 0xffff_cccc;
pub const PAGING_SEPARATOR_SECTION: u32 = 0xaaaa_bbbb;

const TLV_HEADER_LEN: usize = 88;
const MAX_UCODE_BYTES: u64 = 16 * 1024 * 1024; // 16 MiB cap

pub const IWL_UCODE_TLV_SEC_RT: u32 = 19;
pub const IWL_UCODE_TLV_SEC_INIT: u32 = 20;
pub const IWL_UCODE_TLV_NUM_OF_CPU: u32 = 22;
pub const IWL_UCODE_TLV_PAGING: u32 = 32;
pub const IWL_UCODE_TLV_IML: u32 = 52;

#[derive(Debug, Clone)]
pub struct FwSection {
    /// Target device SRAM/virtual address stored in the first 4 bytes of `IWL_UCODE_TLV_SEC_RT`.
    pub offset: u32,
    /// Raw firmware bytes (excluding the 4-byte `offset` header).
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ParsedUcode {
    pub human_readable: String,
    pub api_ver: u32,
    pub build: u32,
    pub num_cpus: u32,
    pub paging_mem_size: u32,
    /// Runtime LMAC (CPU1) firmware sections (each <= 32 KiB, ready for `context_info.dram.lmac_img`).
    pub lmac_sections: Vec<FwSection>,
    /// Runtime UMAC (CPU2) firmware sections (`context_info.dram.umac_img`).
    pub umac_sections: Vec<FwSection>,
    /// Runtime Paging/virtual firmware sections (`context_info.dram.virtual_img`).
    pub paging_sections: Vec<FwSection>,
    /// Total TLV entries parsed.
    pub tlv_count: usize,
}

impl ParsedUcode {
    pub fn load_file(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("Failed to stat firmware {}", path.display()))?;
        if meta.len() > MAX_UCODE_BYTES {
            bail!(
                "Firmware {} exceeds {} byte safety cap ({} bytes)",
                path.display(),
                MAX_UCODE_BYTES,
                meta.len()
            );
        }

        let is_zst = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("zst"))
            .unwrap_or(false);

        let bytes = if is_zst {
            let file = File::open(path)
                .with_context(|| format!("Failed to open {}", path.display()))?;
            let decoder = StreamingDecoder::new(file)
                .map_err(|e| anyhow!("Failed initializing zstd decoder for {}: {e}", path.display()))?;
            let mut out = Vec::new();
            decoder
                .take(MAX_UCODE_BYTES + 1)
                .read_to_end(&mut out)
                .with_context(|| format!("Failed decompressing {}", path.display()))?;
            if out.len() as u64 > MAX_UCODE_BYTES {
                bail!(
                    "Decompressed firmware {} exceeds {} byte cap",
                    path.display(),
                    MAX_UCODE_BYTES
                );
            }
            out
        } else {
            std::fs::read(path).with_context(|| format!("Failed reading {}", path.display()))?
        };

        Self::parse(&bytes)
    }

    pub fn parse(data: &[u8]) -> Result<Self> {
        if data.len() < TLV_HEADER_LEN {
            bail!(
                "ucode image too short ({} bytes, need >= {TLV_HEADER_LEN})",
                data.len()
            );
        }

        let zero = u32::from_le_bytes(data[0..4].try_into().unwrap());
        let magic = u32::from_le_bytes(data[4..8].try_into().unwrap());
        if zero != 0 || magic != IWL_TLV_UCODE_MAGIC {
            bail!(
                "Not an Intel TLV ucode image (zero=0x{zero:08x}, magic=0x{magic:08x}, expected 0x{IWL_TLV_UCODE_MAGIC:08x})"
            );
        }

        let hr_raw = &data[8..72];
        let hr_end = hr_raw.iter().position(|&b| b == 0).unwrap_or(hr_raw.len());
        let human_readable = String::from_utf8_lossy(&hr_raw[..hr_end]).into_owned();
        let api_ver = u32::from_le_bytes(data[72..76].try_into().unwrap());
        let build = u32::from_le_bytes(data[76..80].try_into().unwrap());

        let mut off = TLV_HEADER_LEN;
        let mut tlv_count = 0usize;
        let mut num_cpus = 1u32;
        let mut paging_mem_size = 0u32;

        // Runtime section phase: 0 = LMAC, 1 = UMAC, 2 = Paging
        let mut rt_phase = 0u8;
        let mut lmac_sections = Vec::new();
        let mut umac_sections = Vec::new();
        let mut paging_sections = Vec::new();

        while off + 8 <= data.len() {
            let tlv_type = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
            let tlv_len = u32::from_le_bytes(data[off + 4..off + 8].try_into().unwrap()) as usize;
            off += 8;

            let Some(tlv_end) = off.checked_add(tlv_len) else {
                bail!("TLV length overflow at offset {off}");
            };
            if tlv_end > data.len() {
                bail!(
                    "Truncated TLV (type={tlv_type}, len={tlv_len}) at offset {off} (file len {})",
                    data.len()
                );
            }
            let payload = &data[off..tlv_end];
            tlv_count += 1;

            match tlv_type {
                IWL_UCODE_TLV_NUM_OF_CPU if payload.len() >= 4 => {
                    num_cpus = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                }
                IWL_UCODE_TLV_PAGING if payload.len() >= 4 => {
                    paging_mem_size = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                }
                IWL_UCODE_TLV_SEC_RT => {
                    if payload.len() < 4 {
                        bail!("Malformed IWL_UCODE_TLV_SEC_RT shorter than 4 bytes");
                    }
                    let sec_offset = u32::from_le_bytes(payload[0..4].try_into().unwrap());
                    if sec_offset == CPU1_CPU2_SEPARATOR_SECTION {
                        rt_phase = 1;
                    } else if sec_offset == PAGING_SEPARATOR_SECTION {
                        rt_phase = 2;
                    } else {
                        let sec = FwSection {
                            offset: sec_offset,
                            data: payload[4..].to_vec(),
                        };
                        match rt_phase {
                            0 => lmac_sections.push(sec),
                            1 => umac_sections.push(sec),
                            _ => paging_sections.push(sec),
                        }
                    }
                }
                IWL_UCODE_TLV_SEC_INIT | IWL_UCODE_TLV_IML => {
                    // Recognized but not needed for AX201 QuZ Gen2 Context Info boot
                }
                _ => {}
            }

            let Some(padded) = tlv_len.checked_add(3).map(|v| v & !3) else {
                break;
            };
            let Some(next_off) = off.checked_add(padded) else {
                break;
            };
            if next_off > data.len() {
                break;
            }
            off = next_off;
        }

        if lmac_sections.is_empty() || umac_sections.is_empty() {
            bail!(
                "Firmware missing LMAC ({}) or UMAC ({}) runtime sections",
                lmac_sections.len(),
                umac_sections.len()
            );
        }

        Ok(Self {
            human_readable,
            api_ver,
            build,
            num_cpus,
            paging_mem_size,
            lmac_sections,
            umac_sections,
            paging_sections,
            tlv_count,
        })
    }

    pub fn total_code_bytes(&self) -> usize {
        self.lmac_sections
            .iter()
            .chain(self.umac_sections.iter())
            .chain(self.paging_sections.iter())
            .map(|s| s.data.len())
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_synthetic_tlv_ucode_with_lmac_umac_and_paging() {
        let mut buf = vec![0u8; TLV_HEADER_LEN];
        buf[4..8].copy_from_slice(&IWL_TLV_UCODE_MAGIC.to_le_bytes());
        buf[8..18].copy_from_slice(b"test-ucode");
        buf[72..76].copy_from_slice(&77u32.to_le_bytes());
        buf[76..80].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        let push_tlv = |out: &mut Vec<u8>, t: u32, payload: &[u8]| {
            out.extend_from_slice(&t.to_le_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
            out.extend_from_slice(payload);
            while out.len() % 4 != 0 {
                out.push(0);
            }
        };

        let mut sec = 0x0043_3000u32.to_le_bytes().to_vec();
        sec.extend_from_slice(&[0xaa; 16]);
        push_tlv(&mut buf, IWL_UCODE_TLV_SEC_RT, &sec);

        push_tlv(
            &mut buf,
            IWL_UCODE_TLV_SEC_RT,
            &CPU1_CPU2_SEPARATOR_SECTION.to_le_bytes(),
        );

        let mut umac = 0x8043_3000u32.to_le_bytes().to_vec();
        umac.extend_from_slice(&[0xbb; 24]);
        push_tlv(&mut buf, IWL_UCODE_TLV_SEC_RT, &umac);

        push_tlv(
            &mut buf,
            IWL_UCODE_TLV_SEC_RT,
            &PAGING_SEPARATOR_SECTION.to_le_bytes(),
        );

        let mut page = 0x0100_0000u32.to_le_bytes().to_vec();
        page.extend_from_slice(&[0xcc; 32]);
        push_tlv(&mut buf, IWL_UCODE_TLV_SEC_RT, &page);

        let parsed = ParsedUcode::parse(&buf).unwrap();
        assert_eq!(parsed.human_readable, "test-ucode");
        assert_eq!(parsed.api_ver, 77);
        assert_eq!(parsed.lmac_sections.len(), 1);
        assert_eq!(parsed.umac_sections.len(), 1);
        assert_eq!(parsed.paging_sections.len(), 1);
        assert_eq!(parsed.total_code_bytes(), 72);
    }

    #[test]
    fn parses_real_system_ax201_quz_firmware_if_present() {
        let p = Path::new("/lib/firmware/iwlwifi-QuZ-a0-hr-b0-77.ucode.zst");
        if !p.exists() {
            return;
        }
        let parsed = ParsedUcode::load_file(p).unwrap();
        assert_eq!(parsed.api_ver, 77);
        assert_eq!(parsed.lmac_sections.len(), 14);
        assert_eq!(parsed.umac_sections.len(), 15);
        assert_eq!(parsed.paging_sections.len(), 20);
        assert!(parsed.total_code_bytes() > 1_300_000);
    }
}
