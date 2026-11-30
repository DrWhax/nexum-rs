//! 100% pure-Rust Bluetooth **SBC** (A2DP stereo audio) and **mSBC** (HFP 1.8 16 kHz wideband speech)
//! encoder & decoder implementing Bluetooth A2DP Specification Annex B.
//!
//! Zero C FFI, zero `unsafe`, exact Bluetooth CRC-8, exact 8-subband polyphase filterbank,
//! Loudness/SNR bit allocation, Joint Stereo M/S coding, and H2 eSCO framing (60-byte packets).

use std::f64::consts::PI;

pub const SBC_SYNCWORD: u8 = 0x9C;
pub const MSBC_SYNCWORD: u8 = 0xAD;
pub const MSBC_FRAME_BYTES: usize = 57;
pub const MSBC_H2_PACKET_BYTES: usize = 60;
pub const MSBC_SAMPLES_PER_FRAME: usize = 120; // 15 blocks * 8 subbands @ 16 kHz = 7.5 ms

/// H2 synchronization header sequence numbers (Bluetooth HFP 1.8 §5.7.2).
pub const H2_SEQ_BYTES: [u8; 4] = [0x08, 0x38, 0xC8, 0xF8];

/// Bluetooth A2DP Spec Table 12.16: 8-subband prototype window coefficients (`D[0..80]`).
#[allow(clippy::excessive_precision)]
const PROTO_8: [f64; 80] = [
    0.00000000e+00, 1.56575398e-04, 3.43256425e-04, 5.54620202e-04,
    8.23919506e-04, 1.13992507e-03, 1.47640169e-03, 1.78371725e-03,
    2.01182542e-03, 2.10371989e-03, 1.99454554e-03, 1.61656283e-03,
    9.02154502e-04, -1.78805361e-04, -1.64973098e-03, -3.49717454e-03,
    5.65949473e-03, 8.02941163e-03, 1.04584443e-02, 1.27472335e-02,
    1.46525263e-02, 1.59045603e-02, 1.62208471e-02, 1.53184106e-02,
    1.29371806e-02, 8.85757540e-03, 2.92408442e-03, -4.91578024e-03,
    -1.46404076e-02, -2.61098752e-02, -3.90751381e-02, -5.31873032e-02,
    6.79989431e-02, 8.29847578e-02, 9.75753918e-02, 1.11196689e-01,
    1.23264548e-01, 1.33264415e-01, 1.40753505e-01, 1.45389847e-01,
    1.46955068e-01, 1.45389847e-01, 1.40753505e-01, 1.33264415e-01,
    1.23264548e-01, 1.11196689e-01, 9.75753918e-02, 8.29847578e-02,
    -6.79989431e-02, -5.31873032e-02, -3.90751381e-02, -2.61098752e-02,
    -1.46404076e-02, -4.91578024e-03, 2.92408442e-03, 8.85757540e-03,
    1.29371806e-02, 1.53184106e-02, 1.62208471e-02, 1.59045603e-02,
    1.46525263e-02, 1.27472335e-02, 1.04584443e-02, 8.02941163e-03,
    -5.65949473e-03, -3.49717454e-03, -1.64973098e-03, -1.78805361e-04,
    9.02154502e-04, 1.61656283e-03, 1.99454554e-03, 2.10371989e-03,
    2.01182542e-03, 1.78371725e-03, 1.47640169e-03, 1.13992507e-03,
    8.23919506e-04, 5.54620202e-04, 3.43256425e-04, 1.56575398e-04,
];

/// Bluetooth A2DP Spec Table 12.18: Loudness offset table for 8 subbands (`[freq_idx][subband]`).
const LOUDNESS_OFFSET_8: [[i32; 8]; 4] = [
    [-2, 0, 0, 0, 0, 0, 0, 1], // 16 kHz
    [-3, 0, 0, 0, 0, 0, 1, 2], // 32 kHz
    [-4, 0, 0, 0, 0, 0, 1, 2], // 44.1 kHz
    [-4, 0, 0, 0, 0, 0, 1, 2], // 48 kHz
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SampleFreq {
    Hz16000 = 0,
    Hz32000 = 1,
    Hz44100 = 2,
    Hz48000 = 3,
}

impl SampleFreq {
    pub fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Hz16000,
            1 => Self::Hz32000,
            2 => Self::Hz44100,
            _ => Self::Hz48000,
        }
    }

    pub fn hz(self) -> u32 {
        match self {
            Self::Hz16000 => 16_000,
            Self::Hz32000 => 32_000,
            Self::Hz44100 => 44_100,
            Self::Hz48000 => 48_000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelMode {
    Mono = 0,
    DualChannel = 1,
    Stereo = 2,
    JointStereo = 3,
}

impl ChannelMode {
    pub fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Mono,
            1 => Self::DualChannel,
            2 => Self::Stereo,
            _ => Self::JointStereo,
        }
    }

    pub fn channels(self) -> usize {
        if self == Self::Mono { 1 } else { 2 }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocationMethod {
    Loudness = 0,
    Snr = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SbcConfig {
    pub freq: SampleFreq,
    pub blocks: usize, // 4, 8, 12, 16 (or 15 for mSBC)
    pub channel_mode: ChannelMode,
    pub allocation: AllocationMethod,
    pub bitpool: u8,
    pub msbc: bool,
}

impl SbcConfig {
    pub fn a2dp_hq(freq: SampleFreq, joint_stereo: bool, bitpool: u8) -> Self {
        Self {
            freq,
            blocks: 16,
            channel_mode: if joint_stereo {
                ChannelMode::JointStereo
            } else {
                ChannelMode::Stereo
            },
            allocation: AllocationMethod::Loudness,
            bitpool: bitpool.clamp(2, 53),
            msbc: false,
        }
    }

    pub fn msbc() -> Self {
        Self {
            freq: SampleFreq::Hz16000,
            blocks: 15,
            channel_mode: ChannelMode::Mono,
            allocation: AllocationMethod::Loudness,
            bitpool: 26,
            msbc: true,
        }
    }

    /// Exact SBC frame size in bytes (Bluetooth A2DP Spec §12.9).
    pub fn frame_bytes(&self) -> usize {
        let nch = self.channel_mode.channels();
        let nsb = 8usize;
        let nblk = self.blocks;
        let bp = self.bitpool as usize;
        let body_bits = match self.channel_mode {
            ChannelMode::Mono | ChannelMode::DualChannel => nblk * nch * bp,
            ChannelMode::Stereo => nblk * bp,
            ChannelMode::JointStereo => nsb + nblk * bp,
        };
        4 + (4 * nsb * nch) / 8 + body_bits.div_ceil(8)
    }

    pub fn pcm_samples_per_channel(&self) -> usize {
        self.blocks * 8
    }
}

/// Bluetooth SBC CRC-8 (`x^8 + x^4 + x^3 + x^2 + 1`, poly `0x1D`, init `0x0F`).
pub fn sbc_crc8(data: &[u8], bit_len: usize) -> u8 {
    let mut crc: u8 = 0x0F;
    let full_bytes = bit_len / 8;
    let rem_bits = bit_len % 8;

    for &byte in &data[..full_bytes.min(data.len())] {
        crc ^= byte;
        for _ in 0..8 {
            if (crc & 0x80) != 0 {
                crc = (crc << 1) ^ 0x1D;
            } else {
                crc <<= 1;
            }
        }
    }
    if rem_bits > 0 && full_bytes < data.len() {
        let byte = data[full_bytes];
        for i in 0..rem_bits {
            let bit = (byte >> (7 - i)) & 1;
            let msb = (crc >> 7) & 1;
            crc <<= 1;
            if (msb ^ bit) != 0 {
                crc ^= 0x1D;
            }
        }
    }
    crc
}

/// Bit allocation algorithm (Bluetooth A2DP Spec §12.6.3) for 8 subbands.
fn compute_bit_allocation(
    cfg: &SbcConfig,
    scale_factors: &[[u8; 8]; 2],
) -> [[u8; 8]; 2] {
    let nch = cfg.channel_mode.channels();
    let mut bitneed = [[0i32; 8]; 2];
    let mut max_bitneed = 0i32;

    for ch in 0..nch {
        for sb in 0..8 {
            let sf = scale_factors[ch][sb] as i32;
            let bn = match cfg.allocation {
                AllocationMethod::Snr => sf,
                AllocationMethod::Loudness => {
                    if sf == 0 {
                        -5
                    } else {
                        let loudness = sf - LOUDNESS_OFFSET_8[cfg.freq as usize][sb];
                        if loudness > 0 {
                            loudness / 2
                        } else {
                            loudness
                        }
                    }
                }
            };
            bitneed[ch][sb] = bn;
            if bn > max_bitneed {
                max_bitneed = bn;
            }
        }
    }

    let mut bits = [[0u8; 8]; 2];
    match cfg.channel_mode {
        ChannelMode::Mono | ChannelMode::DualChannel => {
            for ch in 0..nch {
                let ch_max = bitneed[ch].iter().copied().max().unwrap_or(0);
                allocate_slice(
                    &bitneed[ch],
                    ch_max,
                    cfg.bitpool as i32,
                    &mut bits[ch],
                );
            }
        }
        ChannelMode::Stereo | ChannelMode::JointStereo => {
            // Bluetooth A2DP Spec §12.6.3.2: MUST iterate subband-major, channel-interleaved:
            // (ch=0,sb=0), (ch=1,sb=0), (ch=0,sb=1), (ch=1,sb=1), ..., (ch=0,sb=7), (ch=1,sb=7).
            let mut flat_bn = [0i32; 16];
            for sb in 0..8 {
                for ch in 0..2 {
                    flat_bn[sb * 2 + ch] = bitneed[ch][sb];
                }
            }
            let mut flat_bits = [0u8; 16];
            allocate_slice(&flat_bn, max_bitneed, cfg.bitpool as i32, &mut flat_bits);
            for sb in 0..8 {
                for ch in 0..2 {
                    bits[ch][sb] = flat_bits[sb * 2 + ch];
                }
            }
        }
    }
    bits
}

fn allocate_slice(bitneed: &[i32], max_bitneed: i32, bitpool: i32, out_bits: &mut [u8]) {
    // Hard safety cap: each subband/channel entry can hold at most 16 bits!
    let bitpool = bitpool.clamp(2, (bitneed.len() as i32) * 16);
    let mut bitcount = 0i32;
    let mut slicecount = 0i32;
    let mut bitslice = max_bitneed + 1;

    loop {
        bitslice -= 1;
        bitcount += slicecount;
        slicecount = 0;
        for &bn in bitneed {
            if bn > bitslice + 1 && bn < bitslice + 16 {
                slicecount += 1;
            } else if bn == bitslice + 1 {
                slicecount += 2;
            }
        }
        if bitcount + slicecount >= bitpool || bitslice <= -32 {
            break;
        }
    }

    if bitcount + slicecount == bitpool {
        bitcount += slicecount;
        bitslice -= 1;
    }

    for (i, &bn) in bitneed.iter().enumerate() {
        out_bits[i] = if bn < bitslice + 2 {
            0
        } else {
            (bn - bitslice).min(16) as u8
        };
    }

    let mut i = 0;
    while bitcount < bitpool && i < bitneed.len() {
        if out_bits[i] >= 2 && out_bits[i] < 16 {
            out_bits[i] += 1;
            bitcount += 1;
        } else if bitneed[i] == bitslice + 1 && bitpool > bitcount + 1 {
            out_bits[i] = 2;
            bitcount += 2;
        }
        i += 1;
    }

    let mut i = 0;
    while bitcount < bitpool && i < bitneed.len() {
        if out_bits[i] < 16 {
            out_bits[i] += 1;
            bitcount += 1;
        }
        i += 1;
    }
}

struct BitWriter {
    buf: Vec<u8>,
    cur: u8,
    bits_in_cur: u8,
}

impl BitWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
            cur: 0,
            bits_in_cur: 0,
        }
    }

    fn write_bits(&mut self, val: u32, count: u8) {
        for i in (0..count).rev() {
            let bit = ((val >> i) & 1) as u8;
            self.cur = (self.cur << 1) | bit;
            self.bits_in_cur += 1;
            if self.bits_in_cur == 8 {
                self.buf.push(self.cur);
                self.cur = 0;
                self.bits_in_cur = 0;
            }
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.bits_in_cur > 0 {
            self.cur <<= 8 - self.bits_in_cur;
            self.buf.push(self.cur);
        }
        self.buf
    }
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: u8) -> Option<u32> {
        if count == 0 {
            return Some(0);
        }
        if self.bit_pos + count as usize > self.data.len() * 8 {
            return None;
        }
        let mut val = 0u32;
        for _ in 0..count {
            let byte = self.data[self.bit_pos / 8];
            let shift = 7 - (self.bit_pos % 8);
            val = (val << 1) | (((byte >> shift) & 1) as u32);
            self.bit_pos += 1;
        }
        Some(val)
    }
}

/// 8-subband polyphase analysis filterbank (Bluetooth A2DP Spec §12.6.6).
pub struct SbcEncoder {
    cfg: SbcConfig,
    x: [[f64; 80]; 2],
    ana_cos: [[f64; 16]; 8],
}

impl SbcEncoder {
    pub fn new(cfg: SbcConfig) -> Self {
        let mut ana_cos = [[0.0f64; 16]; 8];
        for k in 0..8 {
            for i in 0..16 {
                ana_cos[k][i] = ((k as f64 + 0.5) * (i as f64 - 4.0) * PI / 8.0).cos();
            }
        }
        Self {
            cfg,
            x: [[0.0; 80]; 2],
            ana_cos,
        }
    }

    pub fn config(&self) -> SbcConfig {
        self.cfg
    }

    fn analyze_block(&mut self, ch: usize, pcm8: &[i16; 8]) -> [f64; 8] {
        // Shift X right by 8 samples
        for i in (8..80).rev() {
            self.x[ch][i] = self.x[ch][i - 8];
        }
        for i in 0..8 {
            self.x[ch][7 - i] = pcm8[i] as f64;
        }
        let mut y = [0.0f64; 16];
        for i in 0..16 {
            let mut sum = 0.0;
            for j in 0..5 {
                let idx = i + j * 16;
                sum += self.x[ch][idx] * PROTO_8[idx];
            }
            y[i] = sum;
        }
        let mut sb = [0.0f64; 8];
        for k in 0..8 {
            let mut sum = 0.0;
            for i in 0..16 {
                sum += self.ana_cos[k][i] * y[i];
            }
            sb[k] = sum;
        }
        sb
    }

    /// Encode one frame of interleaved 16-bit PCM (`blocks * 8 * channels` samples) into an SBC/mSBC frame.
    pub fn encode_frame(&mut self, pcm: &[i16]) -> Vec<u8> {
        let nch = self.cfg.channel_mode.channels();
        let nblk = self.cfg.blocks.min(16);
        let expected_samples = nblk * 8 * nch;

        let mut sb_samples = [[[0.0f64; 8]; 16]; 2];
        for blk in 0..nblk {
            for ch in 0..nch {
                let mut block_pcm = [0i16; 8];
                for s in 0..8 {
                    let idx = (blk * 8 + s) * nch + ch;
                    block_pcm[s] = if idx < pcm.len() && idx < expected_samples {
                        pcm[idx]
                    } else {
                        0
                    };
                }
                sb_samples[ch][blk] = self.analyze_block(ch, &block_pcm);
            }
        }

        // Compute scale factors per channel & subband
        let mut scale_factors = [[0u8; 8]; 2];
        for ch in 0..nch {
            for sb in 0..8 {
                let mut max_abs = 0.0f64;
                for blk in 0..nblk {
                    let a = sb_samples[ch][blk][sb].abs();
                    if a > max_abs {
                        max_abs = a;
                    }
                }
                scale_factors[ch][sb] = calc_scale_factor(max_abs);
            }
        }

        // Joint Stereo M/S decision per subband 0..7 (subband 7 never joined per A2DP spec)
        let mut join_mask: u8 = 0;
        if self.cfg.channel_mode == ChannelMode::JointStereo {
            for sb in 0..7 {
                let mut max_m = 0.0f64;
                let mut max_s = 0.0f64;
                for blk in 0..nblk {
                    let l = sb_samples[0][blk][sb];
                    let r = sb_samples[1][blk][sb];
                    let m = (l + r) * 0.5;
                    let s = (l - r) * 0.5;
                    if m.abs() > max_m {
                        max_m = m.abs();
                    }
                    if s.abs() > max_s {
                        max_s = s.abs();
                    }
                }
                let sf_m = calc_scale_factor(max_m);
                let sf_s = calc_scale_factor(max_s);
                if (sf_m as u16 + sf_s as u16) < (scale_factors[0][sb] as u16 + scale_factors[1][sb] as u16) {
                    join_mask |= 1 << (7 - sb);
                    scale_factors[0][sb] = sf_m;
                    scale_factors[1][sb] = sf_s;
                    for blk in 0..nblk {
                        let l = sb_samples[0][blk][sb];
                        let r = sb_samples[1][blk][sb];
                        sb_samples[0][blk][sb] = (l + r) * 0.5;
                        sb_samples[1][blk][sb] = (l - r) * 0.5;
                    }
                }
            }
        }

        let bits = compute_bit_allocation(&self.cfg, &scale_factors);

        // Assemble header + CRC input
        let (hdr1, hdr2) = if self.cfg.msbc {
            (0x00u8, 0x00u8)
        } else {
            let blk_code = match self.cfg.blocks {
                4 => 0u8,
                8 => 1,
                12 => 2,
                _ => 3, // 16
            };
            let b1 = ((self.cfg.freq as u8) << 6)
                | (blk_code << 4)
                | ((self.cfg.channel_mode as u8) << 2)
                | ((self.cfg.allocation as u8) << 1)
                | 1; // subbands = 8
            (b1, self.cfg.bitpool)
        };

        // CRC-8 covers hdr1, hdr2, optional join_mask (8 bits), and scale_factors (nch*8*4 bits)
        let mut crc_buf = Vec::with_capacity(12);
        crc_buf.push(hdr1);
        crc_buf.push(hdr2);
        if self.cfg.channel_mode == ChannelMode::JointStereo {
            crc_buf.push(join_mask);
        }
        for ch in 0..nch {
            for sb_pair in 0..4 {
                let hi = scale_factors[ch][sb_pair * 2] & 0x0F;
                let lo = scale_factors[ch][sb_pair * 2 + 1] & 0x0F;
                crc_buf.push((hi << 4) | lo);
            }
        }
        let crc_bits = crc_buf.len() * 8;
        let crc = sbc_crc8(&crc_buf, crc_bits);

        let mut bw = BitWriter::with_capacity(self.cfg.frame_bytes());
        bw.write_bits(
            if self.cfg.msbc { SBC_SYNCWORD_MSBC } else { SBC_SYNCWORD } as u32,
            8,
        );
        bw.write_bits(hdr1 as u32, 8);
        bw.write_bits(hdr2 as u32, 8);
        bw.write_bits(crc as u32, 8);

        if self.cfg.channel_mode == ChannelMode::JointStereo {
            bw.write_bits(join_mask as u32, 8);
        }
        for ch in 0..nch {
            for sb in 0..8 {
                bw.write_bits(scale_factors[ch][sb] as u32, 4);
            }
        }

        // Quantize and pack audio samples
        for blk in 0..nblk {
            for ch in 0..nch {
                for sb in 0..8 {
                    let b = bits[ch][sb];
                    if b == 0 {
                        continue;
                    }
                    let levels = ((1u32 << b) - 1) as f64;
                    let sf_val = (1u32 << (scale_factors[ch][sb] + 1)) as f64;
                    let norm = (sb_samples[ch][blk][sb] / sf_val + 1.0) * levels * 0.5;
                    let q = (norm.floor() as i64).clamp(0, (1i64 << b) - 2) as u32;
                    bw.write_bits(q, b);
                }
            }
        }

        bw.finish()
    }
}

const SBC_SYNCWORD_MSBC: u8 = MSBC_SYNCWORD;

fn calc_scale_factor(max_abs: f64) -> u8 {
    let mut sf = 0u8;
    let mut thresh = 2.0f64;
    while sf < 15 && max_abs >= thresh {
        sf += 1;
        thresh *= 2.0;
    }
    sf
}

/// 8-subband polyphase synthesis filterbank decoder (for mSBC HFP mic uplink & SBC self-tests).
pub struct SbcDecoder {
    v: [[f64; 160]; 2],
    syn_cos: [[f64; 8]; 16],
}

impl SbcDecoder {
    pub fn new() -> Self {
        let mut syn_cos = [[0.0f64; 8]; 16];
        for i in 0..16 {
            for k in 0..8 {
                syn_cos[i][k] = ((i as f64 + 4.0) * (k as f64 + 0.5) * PI / 8.0).cos();
            }
        }
        Self {
            v: [[0.0; 160]; 2],
            syn_cos,
        }
    }

    fn synthesize_block(&mut self, ch: usize, sb: &[f64; 8]) -> [i16; 8] {
        // Shift V right by 16
        for i in (16..160).rev() {
            self.v[ch][i] = self.v[ch][i - 16];
        }
        for i in 0..16 {
            let mut sum = 0.0;
            for k in 0..8 {
                sum += self.syn_cos[i][k] * sb[k];
            }
            self.v[ch][i] = sum;
        }
        let mut u = [0.0f64; 80];
        for i in 0..5 {
            for j in 0..8 {
                u[i * 16 + j] = self.v[ch][i * 32 + j];
                u[i * 16 + 8 + j] = self.v[ch][i * 32 + 24 + j];
            }
        }
        let mut w = [0.0f64; 80];
        for i in 0..80 {
            w[i] = u[i] * (-8.0 * PROTO_8[i]);
        }
        let mut out = [0i16; 8];
        for j in 0..8 {
            let mut sum = 0.0;
            for i in 0..10 {
                sum += w[j + 8 * i];
            }
            out[j] = sum.round().clamp(i16::MIN as f64, i16::MAX as f64) as i16;
        }
        out
    }

    /// Decode a single SBC or mSBC frame into interleaved 16-bit PCM samples.
    pub fn decode_frame(&mut self, frame: &[u8]) -> Option<(SbcConfig, Vec<i16>)> {
        if frame.len() < 8 {
            return None;
        }
        let cfg = match frame[0] {
            MSBC_SYNCWORD => {
                // HFP 1.8 §5.7.4: mSBC reserved header bytes 1..2 MUST be 0x00, 0x00
                if frame[1] != 0x00 || frame[2] != 0x00 {
                    return None;
                }
                SbcConfig::msbc()
            }
            SBC_SYNCWORD => {
                let b1 = frame[1];
                let freq = SampleFreq::from_u8(b1 >> 6);
                let blocks = match (b1 >> 4) & 0x03 {
                    0 => 4,
                    1 => 8,
                    2 => 12,
                    _ => 16,
                };
                let channel_mode = ChannelMode::from_u8(b1 >> 2);
                let allocation = if ((b1 >> 1) & 1) == 0 {
                    AllocationMethod::Loudness
                } else {
                    AllocationMethod::Snr
                };
                if (b1 & 1) != 1 {
                    return None; // Only 8-subband frames supported
                }
                let bitpool = frame[2];
                // Bluetooth A2DP Spec §12.5: max bitpool is 16*nsb (128) for Mono/DualChannel,
                // 32*nsb (256, capped at 250) for Stereo/JointStereo!
                let max_bp = match channel_mode {
                    ChannelMode::Mono | ChannelMode::DualChannel => 128u8,
                    ChannelMode::Stereo | ChannelMode::JointStereo => 250u8,
                };
                if bitpool < 2 || bitpool > max_bp {
                    return None;
                }
                SbcConfig {
                    freq,
                    blocks,
                    channel_mode,
                    allocation,
                    bitpool,
                    msbc: false,
                }
            }
            _ => return None,
        };

        let expected_len = cfg.frame_bytes();
        if frame.len() < expected_len {
            return None;
        }

        let nch = cfg.channel_mode.channels();
        let joint_bytes = usize::from(cfg.channel_mode == ChannelMode::JointStereo);
        let sf_bytes = nch * 4;
        if frame.len() < 4 + joint_bytes + sf_bytes {
            return None;
        }

        // Verify CRC-8
        let mut crc_buf = Vec::with_capacity(2 + joint_bytes + sf_bytes);
        crc_buf.push(frame[1]);
        crc_buf.push(frame[2]);
        crc_buf.extend_from_slice(&frame[4..4 + joint_bytes + sf_bytes]);
        let expected_crc = sbc_crc8(&crc_buf, crc_buf.len() * 8);
        if expected_crc != frame[3] {
            return None;
        }

        let mut br = BitReader::new(&frame[4..expected_len]);
        let join_mask = if cfg.channel_mode == ChannelMode::JointStereo {
            br.read_bits(8)? as u8
        } else {
            0
        };

        let mut scale_factors = [[0u8; 8]; 2];
        for ch in 0..nch {
            for sb in 0..8 {
                scale_factors[ch][sb] = br.read_bits(4)? as u8;
            }
        }

        let bits = compute_bit_allocation(&cfg, &scale_factors);
        let mut sb_samples = [[[0.0f64; 8]; 16]; 2];
        for blk in 0..cfg.blocks {
            for ch in 0..nch {
                for sb in 0..8 {
                    let b = bits[ch][sb];
                    if b == 0 {
                        sb_samples[ch][blk][sb] = 0.0;
                    } else {
                        let q = br.read_bits(b)? as f64;
                        let levels = ((1u32 << b) - 1) as f64;
                        let sf_val = (1u32 << (scale_factors[ch][sb] + 1)) as f64;
                        sb_samples[ch][blk][sb] = sf_val * (((q * 2.0 + 1.0) / levels) - 1.0);
                    }
                }
            }
        }

        if cfg.channel_mode == ChannelMode::JointStereo {
            for sb in 0..7 {
                if (join_mask & (1 << (7 - sb))) != 0 {
                    for blk in 0..cfg.blocks {
                        let m = sb_samples[0][blk][sb];
                        let s = sb_samples[1][blk][sb];
                        sb_samples[0][blk][sb] = m + s;
                        sb_samples[1][blk][sb] = m - s;
                    }
                }
            }
        }

        let mut pcm = vec![0i16; cfg.blocks * 8 * nch];
        for blk in 0..cfg.blocks {
            for ch in 0..nch {
                let s8 = self.synthesize_block(ch, &sb_samples[ch][blk]);
                for s in 0..8 {
                    pcm[(blk * 8 + s) * nch + ch] = s8[s];
                }
            }
        }
        Some((cfg, pcm))
    }
}

impl Default for SbcDecoder {
    fn default() -> Self {
        Self::new()
    }
}

/// HFP 1.8 Wideband Speech mSBC H2 packet encoder (120 mono 16 kHz samples -> 60-byte eSCO packet).
pub struct MsbcH2Encoder {
    enc: SbcEncoder,
    seq: usize,
}

impl MsbcH2Encoder {
    pub fn new() -> Self {
        Self {
            enc: SbcEncoder::new(SbcConfig::msbc()),
            seq: 0,
        }
    }

    pub fn encode_h2_packet(&mut self, pcm120: &[i16]) -> [u8; MSBC_H2_PACKET_BYTES] {
        let mut pkt = [0u8; MSBC_H2_PACKET_BYTES];
        pkt[0] = 0x01;
        pkt[1] = H2_SEQ_BYTES[self.seq & 3];
        self.seq = self.seq.wrapping_add(1);
        let frame = self.enc.encode_frame(pcm120);
        let copy_len = frame.len().min(MSBC_FRAME_BYTES);
        pkt[2..2 + copy_len].copy_from_slice(&frame[..copy_len]);
        pkt[59] = 0x00;
        pkt
    }
}

impl Default for MsbcH2Encoder {
    fn default() -> Self {
        Self::new()
    }
}

/// HFP 1.8 Wideband Speech mSBC H2 stream reassembler & decoder (60-byte eSCO packets -> 120 mono 16 kHz PCM).
pub struct MsbcH2Decoder {
    dec: SbcDecoder,
    buf: Vec<u8>,
}

impl MsbcH2Decoder {
    pub fn new() -> Self {
        Self {
            dec: SbcDecoder::new(),
            buf: Vec::with_capacity(128),
        }
    }

    /// Feed raw eSCO payload bytes and return every decoded 120-sample 16 kHz mono PCM frame.
    pub fn push_esco_bytes(&mut self, bytes: &[u8]) -> Vec<Vec<i16>> {
        self.buf.extend_from_slice(bytes);
        if self.buf.len() > 512 {
            let drain = self.buf.len() - 128;
            self.buf.drain(..drain);
        }
        let mut out = Vec::new();
        loop {
            // Find H2 sync header `[0x01, 0x08|0x38|0xC8|0xF8, 0xAD]`
            let pos = self.buf.windows(3).position(|w| {
                w[0] == 0x01 && H2_SEQ_BYTES.contains(&w[1]) && w[2] == MSBC_SYNCWORD
            });
            let Some(idx) = pos else {
                if self.buf.len() > 2 {
                    let keep = self.buf.len() - 2;
                    self.buf.drain(..keep);
                }
                break;
            };
            if idx > 0 {
                self.buf.drain(..idx);
            }
            if self.buf.len() < MSBC_H2_PACKET_BYTES {
                break;
            }
            let frame_slice = &self.buf[2..2 + MSBC_FRAME_BYTES];
            // Per HFP 1.8 §5.7.2, byte 59 is ignored padding (may be 0x00 or 0xFF);
            // rely on H2 sync header + mSBC 0xAD 0x00 0x00 header + CRC-8 validation.
            if let Some((_, pcm)) = self.dec.decode_frame(frame_slice) {
                out.push(pcm);
                self.buf.drain(..MSBC_H2_PACKET_BYTES);
            } else {
                // False sync or corrupted CRC; advance by 1 byte to resync
                self.buf.drain(..1);
            }
        }
        out
    }
}

impl Default for MsbcH2Decoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a2dp_sbc_and_hfp_msbc_encode_decode_roundtrip_with_valid_crc_and_frame_sizes() {
        // 1. A2DP 48 kHz Joint Stereo Bitpool 53
        let cfg = SbcConfig::a2dp_hq(SampleFreq::Hz48000, true, 53);
        assert_eq!(cfg.frame_bytes(), 119);
        let mut enc = SbcEncoder::new(cfg);
        let mut dec = SbcDecoder::new();

        // Generate 4 frames of a 1 kHz stereo sine wave
        let mut last_pcm = Vec::new();
        for f in 0..4 {
            let mut pcm = Vec::with_capacity(256);
            for i in 0..128 {
                let t = (f * 128 + i) as f64 / 48_000.0;
                let s = (2.0 * PI * 1000.0 * t).sin() * 16_000.0;
                pcm.push(s as i16);
                pcm.push(s as i16);
            }
            let frame = enc.encode_frame(&pcm);
            assert_eq!(frame.len(), 119);
            assert_eq!(frame[0], SBC_SYNCWORD);
            let (dcfg, decoded) = dec.decode_frame(&frame).expect("valid SBC frame");
            assert_eq!(dcfg.bitpool, 53);
            assert_eq!(decoded.len(), 256);
            last_pcm = decoded;

            // Flipping a bit in header/scale factor MUST fail CRC-8 check
            let mut bad = frame.clone();
            bad[5] ^= 0x01;
            assert!(dec.decode_frame(&bad).is_none());
        }
        // Verify non-silent energy survived filterbank roundtrip
        let energy: f64 = last_pcm.iter().map(|&s| (s as f64).abs()).sum::<f64>() / 256.0;
        assert!(energy > 3000.0, "expected strong decoded signal, got {energy}");

        // 2. HFP mSBC H2 60-byte packet roundtrip
        let mut menc = MsbcH2Encoder::new();
        let mut mdec = MsbcH2Decoder::new();
        let mut decoded_frames = 0;
        for f in 0..4 {
            let pcm: Vec<i16> = (0..MSBC_SAMPLES_PER_FRAME)
                .map(|i| {
                    let t = (f * MSBC_SAMPLES_PER_FRAME + i) as f64 / 16_000.0;
                    ((2.0 * PI * 600.0 * t).sin() * 14_000.0) as i16
                })
                .collect();
            let pkt = menc.encode_h2_packet(&pcm);
            assert_eq!(pkt.len(), 60);
            assert_eq!(pkt[0], 0x01);
            assert_eq!(pkt[1], H2_SEQ_BYTES[f & 3]);
            assert_eq!(pkt[2], MSBC_SYNCWORD);
            let res = mdec.push_esco_bytes(&pkt);
            assert_eq!(res.len(), 1);
            assert_eq!(res[0].len(), MSBC_SAMPLES_PER_FRAME);
            decoded_frames += 1;
        }
        assert_eq!(decoded_frames, 4);

        // Adversarial 1: Mono SBC frame with bitpool=200 (>128) MUST be rejected cleanly (no hang!)
        let mut mono_evil = vec![0u8; 300];
        mono_evil[0] = SBC_SYNCWORD;
        mono_evil[1] = 0b11_11_00_0_1; // 48kHz, 16 blocks, Mono, Loudness, 8 subbands
        mono_evil[2] = 200;
        let crc = sbc_crc8(&[mono_evil[1], mono_evil[2], 0, 0, 0, 0], 48);
        mono_evil[3] = crc;
        assert!(dec.decode_frame(&mono_evil).is_none());

        // Regression: Stereo bit allocation MUST assign remainder bits subband-major (0,0),(1,0),(0,1),(1,1)...
        let mut stereo_cfg = SbcConfig::a2dp_hq(SampleFreq::Hz48000, false, 33);
        stereo_cfg.allocation = AllocationMethod::Snr;
        let equal_sfs = [[4u8; 8]; 2];
        let alloc = compute_bit_allocation(&stereo_cfg, &equal_sfs);
        let mut stereo_cfg_34 = stereo_cfg;
        stereo_cfg_34.bitpool = 34;
        let alloc34 = compute_bit_allocation(&stereo_cfg_34, &equal_sfs);
        assert_eq!(alloc[0][0], alloc[1][0] + 1);
        assert_eq!(alloc34[0][0], alloc34[1][0]);
        assert!(alloc34[1][0] > alloc34[0][1]);
    }
}
