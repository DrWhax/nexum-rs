//! Pure-Rust USB CDC-NCM 1.0 (NTB16) multi-frame aggregation parser & packer.
//!
//! Enables line-rate Gigabit & 2.5GbE USB-C Ethernet adapters (e.g. Realtek RTL8156B,
//! Apple/Belkin/Anker CDC-NCM dongles) with ZERO `cdc_ncm`/`r8152`/`usbnet` kernel modules.

use anyhow::{Result, bail};

pub const CDC_SUBCLASS_NCM: u8 = 0x0D;
pub const CDC_REQ_GET_NTB_PARAMETERS: u8 = 0x80;
pub const CDC_REQ_SET_NTB_INPUT_SIZE: u8 = 0x86;

const NTH16_SIG: [u8; 4] = *b"NCMH";
const NDP16_SIG_NOCRC: [u8; 4] = *b"NCM0";

const MAX_NDP_CHAIN_HOPS: usize = 16;
const MAX_FRAMES_PER_NTB: usize = 64;

/// Parsed 28-byte USB CDC-NCM `GET_NTB_PARAMETERS` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NtbParameters {
    pub ntb_formats_supported: u16,
    pub ntb_in_max_size: u32,
    pub ndp_in_divisor: u16,
    pub ndp_in_payload_remainder: u16,
    pub ndp_in_alignment: u16,
    pub ntb_out_max_size: u32,
    pub ndp_out_divisor: u16,
    pub ndp_out_payload_remainder: u16,
    pub ndp_out_alignment: u16,
    pub ntb_out_max_datagrams: u16,
}

impl Default for NtbParameters {
    fn default() -> Self {
        Self {
            ntb_formats_supported: 1,
            ntb_in_max_size: 16_384,
            ndp_in_divisor: 4,
            ndp_in_payload_remainder: 0,
            ndp_in_alignment: 4,
            ntb_out_max_size: 16_384,
            ndp_out_divisor: 4,
            ndp_out_payload_remainder: 0,
            ndp_out_alignment: 4,
            ntb_out_max_datagrams: 16,
        }
    }
}

impl NtbParameters {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() < 28 {
            bail!("GET_NTB_PARAMETERS too short ({} bytes, expected 28)", raw.len());
        }
        let len = u16::from_le_bytes([raw[0], raw[1]]);
        if len < 28 {
            bail!("Invalid NTB parameters wLength={len}");
        }
        let ntb_formats_supported = u16::from_le_bytes([raw[2], raw[3]]);
        if (ntb_formats_supported & 1) == 0 {
            bail!(
                "USB CDC-NCM device does not support NTB-16 format (bmNtbFormatsSupported=0x{ntb_formats_supported:04x})"
            );
        }
        let ntb_in_max_size = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]).clamp(2048, 16_384);
        let ndp_in_divisor = u16::from_le_bytes([raw[8], raw[9]]).max(1);
        let ndp_in_payload_remainder = u16::from_le_bytes([raw[10], raw[11]]);
        let ndp_in_alignment = u16::from_le_bytes([raw[12], raw[13]]).max(4);
        let ntb_out_max_size = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]).clamp(2048, 16_384);
        let ndp_out_divisor = u16::from_le_bytes([raw[20], raw[21]]);
        let ndp_out_payload_remainder = u16::from_le_bytes([raw[22], raw[23]]);
        let ndp_out_alignment = u16::from_le_bytes([raw[24], raw[25]]);

        // CDC-NCM 1.0 §6.2.1: alignment must be a power of two >= 4, divisor a power of two >= 1,
        // and remainder < divisor. Cap at 64 so a hostile USB descriptor cannot waste NTB budget.
        if !(4..=64).contains(&ndp_out_alignment) || !ndp_out_alignment.is_power_of_two() {
            bail!("Invalid CDC-NCM wNdpOutAlignment={ndp_out_alignment}");
        }
        if !(1..=64).contains(&ndp_out_divisor) || !ndp_out_divisor.is_power_of_two() {
            bail!("Invalid CDC-NCM wNdpOutDivisor={ndp_out_divisor}");
        }
        if ndp_out_payload_remainder >= ndp_out_divisor {
            bail!(
                "Invalid CDC-NCM wNdpOutPayloadRemainder={ndp_out_payload_remainder} >= divisor={ndp_out_divisor}"
            );
        }

        // Verify at least one max-size Ethernet frame (1522 B) fits inside ntb_out_max_size.
        let min_ndp_off = align_up(12, ndp_out_alignment as usize);
        let min_payload_off = align_payload(
            min_ndp_off + 16, // 8B NDP header + 1 entry (4B) + terminator (4B)
            ndp_out_divisor as usize,
            ndp_out_payload_remainder as usize,
        );
        if min_payload_off + 1522 > ntb_out_max_size as usize {
            bail!(
                "CDC-NCM ntb_out_max_size={ntb_out_max_size} too small for 1522B frame with alignment overhead ({min_payload_off})"
            );
        }

        let max_dg = u16::from_le_bytes([raw[26], raw[27]]);
        let ntb_out_max_datagrams = if max_dg == 0 {
            16
        } else {
            max_dg.min(MAX_FRAMES_PER_NTB as u16)
        };
        Ok(Self {
            ntb_formats_supported,
            ntb_in_max_size,
            ndp_in_divisor,
            ndp_in_payload_remainder,
            ndp_in_alignment,
            ntb_out_max_size,
            ndp_out_divisor,
            ndp_out_payload_remainder,
            ndp_out_alignment,
            ntb_out_max_datagrams,
        })
    }
}

fn align_up(val: usize, align: usize) -> usize {
    let a = align.max(1);
    let rem = val % a;
    if rem == 0 { val } else { val + (a - rem) }
}

fn align_payload(val: usize, divisor: usize, remainder: usize) -> usize {
    let d = divisor.max(1);
    let r = remainder % d;
    let cur = val % d;
    if cur == r {
        val
    } else if cur < r {
        val + (r - cur)
    } else {
        val + (d - cur + r)
    }
}

/// Unpack all validated Ethernet frames (`14..=1522` bytes) from a single USB CDC-NCM NTB16 transfer.
/// Bounds-checks every header, NDP chain pointer (capped against cycles), and datagram slice,
/// and rejects overlapping datagrams or header-aliasing ranges (blocking ~54x RX amplification DoS).
pub fn unpack_ntb16(buf: &[u8]) -> Vec<&[u8]> {
    let mut frames = Vec::new();
    if buf.len() < 12 || buf[0..4] != NTH16_SIG {
        return frames;
    }
    let header_len = u16::from_le_bytes([buf[4], buf[5]]) as usize;
    let block_len = u16::from_le_bytes([buf[8], buf[9]]) as usize;
    let mut ndp_idx = u16::from_le_bytes([buf[10], buf[11]]) as usize;
    if header_len != 12 || block_len < 12 || block_len > buf.len() {
        return frames;
    }
    let block = &buf[..block_len];
    let max_payload_bytes = block.len().saturating_sub(12);
    let mut total_payload_bytes: usize = 0;
    let mut accepted_ranges: Vec<(usize, usize)> = Vec::new();

    let mut visited_ndps = [0usize; MAX_NDP_CHAIN_HOPS];
    let mut hop = 0usize;
    while ndp_idx != 0 && hop < MAX_NDP_CHAIN_HOPS {
        if ndp_idx < 12 || visited_ndps[..hop].contains(&ndp_idx) {
            break; // Guard against NTH16 overlap or cyclic NDP pointer attack
        }
        visited_ndps[hop] = ndp_idx;
        hop += 1;

        if ndp_idx.checked_add(12).is_none_or(|end| end > block.len()) {
            break;
        }
        let sig = &block[ndp_idx..ndp_idx + 4];
        // nexum-eth configures non-CRC NCM mode (`NCM0`); reject `NCM1` frames that carry an
        // unstripped 4-byte trailing CRC-32 per USB CDC-NCM 1.0 §3.3.1.
        if sig != NDP16_SIG_NOCRC {
            break;
        }
        let ndp_len = u16::from_le_bytes([block[ndp_idx + 4], block[ndp_idx + 5]]) as usize;
        let next_ndp = u16::from_le_bytes([block[ndp_idx + 6], block[ndp_idx + 7]]) as usize;
        if ndp_len < 12 || ndp_idx.checked_add(ndp_len).is_none_or(|end| end > block.len()) {
            break;
        }

        let mut pos = ndp_idx + 8;
        let ndp_end = ndp_idx + ndp_len;
        while pos + 4 <= ndp_end && frames.len() < MAX_FRAMES_PER_NTB {
            let dg_idx = u16::from_le_bytes([block[pos], block[pos + 1]]) as usize;
            let dg_len = u16::from_le_bytes([block[pos + 2], block[pos + 3]]) as usize;
            pos += 4;
            if dg_idx == 0 && dg_len == 0 {
                break;
            }
            if dg_idx < 12 || !(14..=1522).contains(&dg_len) {
                continue;
            }
            let Some(dg_end) = dg_idx.checked_add(dg_len) else {
                continue;
            };
            if dg_end > block.len() {
                continue;
            }
            // Reject datagrams overlapping the NTH16 header, current NDP, or any prior datagram
            if dg_idx < ndp_end && ndp_idx < dg_end {
                continue;
            }
            if accepted_ranges
                .iter()
                .any(|&(s, e)| dg_idx < e && s < dg_end)
            {
                continue;
            }
            if total_payload_bytes.saturating_add(dg_len) > max_payload_bytes {
                continue;
            }
            total_payload_bytes += dg_len;
            accepted_ranges.push((dg_idx, dg_end));
            frames.push(&block[dg_idx..dg_end]);
        }
        ndp_idx = next_ndp;
    }

    frames
}

/// Pack 1..N Ethernet frames into a single aligned USB CDC-NCM NTB16 transfer.
/// Returns `(ntb_bytes, packed_frame_count)` so callers can account exact TX frames & drops.
pub fn pack_ntb16(frames: &[&[u8]], seq: u16, params: &NtbParameters) -> Result<(Vec<u8>, usize)> {
    if frames.is_empty() {
        bail!("Cannot pack empty NTB16");
    }
    let count = frames.len().min(params.ntb_out_max_datagrams as usize);
    let ndp_offset = align_up(12, params.ndp_out_alignment as usize);
    // NDP16 header (8B) + count datagram entries (4B each) + 4B terminating (0, 0) entry
    let ndp_len = 8 + (count + 1) * 4;
    let mut cur_off = ndp_offset + ndp_len;

    let mut placements: Vec<(usize, usize)> = Vec::with_capacity(count);
    for frame in &frames[..count] {
        cur_off = align_payload(
            cur_off,
            params.ndp_out_divisor as usize,
            params.ndp_out_payload_remainder as usize,
        );
        if cur_off + frame.len() > params.ntb_out_max_size as usize || cur_off + frame.len() > u16::MAX as usize {
            break;
        }
        placements.push((cur_off, frame.len()));
        cur_off += frame.len();
    }
    if placements.is_empty() {
        bail!("Ethernet frame exceeds NTB16 max size");
    }

    let mut out = vec![0u8; cur_off];
    // 12-byte NTH16 header
    out[0..4].copy_from_slice(&NTH16_SIG);
    out[4..6].copy_from_slice(&12u16.to_le_bytes());
    out[6..8].copy_from_slice(&seq.to_le_bytes());
    out[8..10].copy_from_slice(&(cur_off as u16).to_le_bytes());
    out[10..12].copy_from_slice(&(ndp_offset as u16).to_le_bytes());

    // NDP16 table
    let actual_ndp_len = 8 + (placements.len() + 1) * 4;
    out[ndp_offset..ndp_offset + 4].copy_from_slice(&NDP16_SIG_NOCRC);
    out[ndp_offset + 4..ndp_offset + 6].copy_from_slice(&(actual_ndp_len as u16).to_le_bytes());
    out[ndp_offset + 6..ndp_offset + 8].copy_from_slice(&0u16.to_le_bytes()); // wNextNdpIndex = 0

    for (i, &(off, len)) in placements.iter().enumerate() {
        let entry_pos = ndp_offset + 8 + i * 4;
        out[entry_pos..entry_pos + 2].copy_from_slice(&(off as u16).to_le_bytes());
        out[entry_pos + 2..entry_pos + 4].copy_from_slice(&(len as u16).to_le_bytes());
        out[off..off + len].copy_from_slice(frames[i]);
    }

    let packed_count = placements.len();
    Ok((out, packed_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ntb16_packs_and_unpacks_multiple_frames_with_alignment_and_rejects_malformed_ntbs() {
        let params = NtbParameters {
            ndp_out_divisor: 4,
            ndp_out_payload_remainder: 2,
            ndp_out_alignment: 8,
            ..Default::default()
        };
        let f1 = vec![0xaa; 60];
        let f2 = vec![0xbb; 1514];
        let f3 = vec![0xcc; 64];
        let (ntb, packed) = pack_ntb16(&[&f1, &f2, &f3], 7, &params).unwrap();
        assert_eq!(packed, 3);
        let unpacked = unpack_ntb16(&ntb);
        assert_eq!(unpacked.len(), 3);
        assert_eq!(unpacked[0], f1.as_slice());
        assert_eq!(unpacked[1], f2.as_slice());
        assert_eq!(unpacked[2], f3.as_slice());

        // Adversarial 1: cyclic wNextNdpIndex pointing back to itself MUST NOT infinite-loop!
        let mut cyclic = ntb.clone();
        let ndp_idx = u16::from_le_bytes([cyclic[10], cyclic[11]]);
        cyclic[ndp_idx as usize + 6..ndp_idx as usize + 8].copy_from_slice(&ndp_idx.to_le_bytes());
        assert_eq!(unpack_ntb16(&cyclic).len(), 3);

        // Adversarial 2: out-of-bounds wBlockLength or bad signature rejected cleanly
        let mut bad_sig = ntb.clone();
        bad_sig[0] = b'X';
        assert!(unpack_ntb16(&bad_sig).is_empty());

        let mut oob_len = ntb;
        oob_len[8..10].copy_from_slice(&u16::MAX.to_le_bytes());
        assert!(unpack_ntb16(&oob_len).is_empty());
    }

    #[test]
    fn ntb16_blocks_overlapping_datagram_amplification_and_invalid_ntb_parameters() {
        // Adversarial: 32 NDP entries all pointing to the same 1500-byte payload (~32x amplification)
        let mut pkt = vec![0u8; 12 + 8 + 33 * 4 + 1500];
        pkt[0..4].copy_from_slice(&NTH16_SIG);
        pkt[4..6].copy_from_slice(&12u16.to_le_bytes());
        let pkt_len = pkt.len() as u16;
        pkt[8..10].copy_from_slice(&pkt_len.to_le_bytes());
        pkt[10..12].copy_from_slice(&12u16.to_le_bytes());
        let ndp_len = (8 + 33 * 4) as u16;
        pkt[12..16].copy_from_slice(&NDP16_SIG_NOCRC);
        pkt[16..18].copy_from_slice(&ndp_len.to_le_bytes());
        let payload_off = (12 + ndp_len) as u16;
        for i in 0..32 {
            let p = 12 + 8 + i * 4;
            pkt[p..p + 2].copy_from_slice(&payload_off.to_le_bytes());
            pkt[p + 2..p + 4].copy_from_slice(&1500u16.to_le_bytes());
        }
        let unpacked = unpack_ntb16(&pkt);
        assert_eq!(unpacked.len(), 1, "overlapping datagrams must be dropped");

        // Adversarial NtbParameters: missing NTB-16 support, non-power-of-two alignment, remainder >= divisor
        let mut raw = [0u8; 28];
        raw[0..2].copy_from_slice(&28u16.to_le_bytes());
        raw[2..4].copy_from_slice(&0x0002u16.to_le_bytes()); // NTB-32 only, no NTB-16
        raw[4..8].copy_from_slice(&16384u32.to_le_bytes());
        raw[16..20].copy_from_slice(&16384u32.to_le_bytes());
        raw[20..22].copy_from_slice(&4u16.to_le_bytes());
        raw[24..26].copy_from_slice(&4u16.to_le_bytes());
        assert!(NtbParameters::parse(&raw).is_err());

        raw[2..4].copy_from_slice(&0x0001u16.to_le_bytes()); // NTB-16 supported
        raw[24..26].copy_from_slice(&12u16.to_le_bytes()); // alignment not power of two
        assert!(NtbParameters::parse(&raw).is_err());

        raw[24..26].copy_from_slice(&4u16.to_le_bytes());
        raw[22..24].copy_from_slice(&4u16.to_le_bytes()); // remainder == divisor (invalid)
        assert!(NtbParameters::parse(&raw).is_err());

        raw[22..24].copy_from_slice(&2u16.to_le_bytes()); // valid remainder < divisor
        assert!(NtbParameters::parse(&raw).is_ok());
    }
}
