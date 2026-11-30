//! 100% pure-Rust Bluetooth **CVSD** (Continuously Variable Slope Delta Modulation) 8 kHz voice
//! encoder & decoder implementing Bluetooth Core Spec Vol 2, Part B, §9.
//!
//! Used as automatic fallback for legacy HFP headsets that do not support 16 kHz mSBC (WBS).

const DELTA_MIN: f64 = 10.0;
const DELTA_MAX: f64 = 1280.0;
const H_DECAY: f64 = 1.0 - (1.0 / 1024.0); // 1 - 2^-10
const BETA_DECAY: f64 = 1.0 - (1.0 / 32.0); // 1 - 2^-5

/// CVSD 64 kbps encoder (1 byte of CVSD output per 8 kHz PCM sample via 8x linear oversampling).
#[derive(Debug, Clone)]
pub struct CvsdEncoder {
    acc: f64,
    delta: f64,
    last_bits: u8,
    prev_pcm: f64,
}

impl CvsdEncoder {
    pub fn new() -> Self {
        Self {
            acc: 0.0,
            delta: DELTA_MIN,
            last_bits: 0xAA,
            prev_pcm: 0.0,
        }
    }

    pub fn encode(&mut self, pcm_8khz: &[i16]) -> Vec<u8> {
        let mut out = Vec::with_capacity(pcm_8khz.len());
        for &sample in pcm_8khz {
            let target = sample as f64;
            let mut byte = 0u8;
            for step in 0..8 {
                let frac = (step + 1) as f64 / 8.0;
                let interp = self.prev_pcm + (target - self.prev_pcm) * frac;
                let bit = u8::from(interp >= self.acc);
                byte |= bit << step;
                self.last_bits = ((self.last_bits << 1) | bit) & 0x0F;
                if self.last_bits == 0x0F || self.last_bits == 0x00 {
                    self.delta = (self.delta + DELTA_MIN).min(DELTA_MAX);
                } else {
                    self.delta = (self.delta * BETA_DECAY).max(DELTA_MIN);
                }
                if bit == 1 {
                    self.acc = (self.acc + self.delta).min(32767.0);
                } else {
                    self.acc = (self.acc - self.delta).max(-32768.0);
                }
                self.acc *= H_DECAY;
            }
            self.prev_pcm = target;
            out.push(byte);
        }
        out
    }
}

impl Default for CvsdEncoder {
    fn default() -> Self {
        Self::new()
    }
}

/// CVSD 64 kbps decoder (1 byte of CVSD input -> 1 decimated 8 kHz PCM sample).
#[derive(Debug, Clone)]
pub struct CvsdDecoder {
    acc: f64,
    delta: f64,
    last_bits: u8,
}

impl CvsdDecoder {
    pub fn new() -> Self {
        Self {
            acc: 0.0,
            delta: DELTA_MIN,
            last_bits: 0xAA,
        }
    }

    pub fn decode(&mut self, cvsd_bytes: &[u8]) -> Vec<i16> {
        let mut out = Vec::with_capacity(cvsd_bytes.len());
        for &byte in cvsd_bytes {
            let mut avg = 0.0f64;
            for step in 0..8 {
                let bit = (byte >> step) & 1;
                self.last_bits = ((self.last_bits << 1) | bit) & 0x0F;
                if self.last_bits == 0x0F || self.last_bits == 0x00 {
                    self.delta = (self.delta + DELTA_MIN).min(DELTA_MAX);
                } else {
                    self.delta = (self.delta * BETA_DECAY).max(DELTA_MIN);
                }
                if bit == 1 {
                    self.acc = (self.acc + self.delta).min(32767.0);
                } else {
                    self.acc = (self.acc - self.delta).max(-32768.0);
                }
                self.acc *= H_DECAY;
                avg += self.acc;
            }
            out.push((avg / 8.0).round().clamp(i16::MIN as f64, i16::MAX as f64) as i16);
        }
        out
    }
}

impl Default for CvsdDecoder {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::f64::consts::PI;

    #[test]
    fn cvsd_roundtrips_8khz_voice_sine_wave_with_positive_correlation() {
        let pcm: Vec<i16> = (0..160)
            .map(|i| ((2.0 * PI * 400.0 * i as f64 / 8000.0).sin() * 14_000.0) as i16)
            .collect();
        let mut enc = CvsdEncoder::new();
        let mut dec = CvsdDecoder::new();
        let bits = enc.encode(&pcm);
        assert_eq!(bits.len(), 160);
        let rec = dec.decode(&bits);
        assert_eq!(rec.len(), 160);

        let dot: f64 = pcm[16..]
            .iter()
            .zip(&rec[16..])
            .map(|(&a, &b)| a as f64 * b as f64)
            .sum();
        assert!(dot > 1e8, "expected strong CVSD signal correlation, got {dot}");
    }
}
