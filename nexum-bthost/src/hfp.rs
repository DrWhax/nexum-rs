//! Hardened HFP 1.8 Audio Gateway (AG) AT command engine over RFCOMM (`PSM 0x0003`).
//!
//! Post Round 1 Audit invariants:
//! - Requires `slc_ready == true` before honoring `AT+BCC` or `AT+BCS=`.
//! - Tracks `awaiting_bcs` so unsolicited `AT+BCS=` cannot trigger SCO without codec negotiation.
//! - Caps AT commands processed per RFCOMM PDU (`MAX_AT_CMDS_PER_PDU = 8`) to block HCI storms.
//! - Sets `discard_until_eol` when a line exceeds `MAX_AT_LINE_LEN` (512B), eliminating tail smuggling!

const MAX_AT_LINE_LEN: usize = 512;
const MAX_AT_CMDS_PER_PDU: usize = 8;

pub const AG_SUPPORTED_FEATURES: u16 = 0x0360;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HfpCodec {
    Cvsd = 1,
    Msbc = 2,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HfpEvent {
    SlcEstablished { supports_msbc: bool },
    SetupSco { codec: HfpCodec },
    SpeakerGain(u8),
    MicGain(u8),
    BatteryLevel(u8),
}

pub struct HfpAgSession {
    pub dlci: Option<u8>,
    pub slc_ready: bool,
    pub hf_features: u32,
    pub supports_msbc: bool,
    pub selected_codec: HfpCodec,
    pub speaker_gain: u8,
    pub mic_gain: u8,
    pub battery_pct: Option<u8>,
    awaiting_bcs: Option<HfpCodec>,
    discard_until_eol: bool,
    line_buf: Vec<u8>,
}

impl HfpAgSession {
    pub fn new() -> Self {
        Self {
            dlci: None,
            slc_ready: false,
            hf_features: 0,
            supports_msbc: false,
            selected_codec: HfpCodec::Cvsd,
            speaker_gain: 12,
            mic_gain: 12,
            battery_pct: None,
            awaiting_bcs: None,
            discard_until_eol: false,
            line_buf: Vec::with_capacity(128),
        }
    }

    pub fn reset_all(&mut self) {
        self.dlci = None;
        self.slc_ready = false;
        self.hf_features = 0;
        self.supports_msbc = false;
        self.selected_codec = HfpCodec::Cvsd;
        self.battery_pct = None;
        self.awaiting_bcs = None;
        self.discard_until_eol = false;
        self.line_buf.clear();
    }

    pub fn start_audio_connection(&mut self) -> (Vec<Vec<u8>>, Vec<HfpEvent>) {
        if !self.slc_ready {
            return (Vec::new(), Vec::new());
        }
        if self.supports_msbc {
            self.selected_codec = HfpCodec::Msbc;
            self.awaiting_bcs = Some(HfpCodec::Msbc);
            (vec![b"\r\n+BCS:2\r\n".to_vec()], Vec::new())
        } else if (self.hf_features & 0x80) != 0 {
            // HFP 1.8 §4.11.3: HF supports Codec Negotiation but only CVSD -> send +BCS:1!
            self.selected_codec = HfpCodec::Cvsd;
            self.awaiting_bcs = Some(HfpCodec::Cvsd);
            (vec![b"\r\n+BCS:1\r\n".to_vec()], Vec::new())
        } else {
            self.selected_codec = HfpCodec::Cvsd;
            self.awaiting_bcs = None;
            (Vec::new(), vec![HfpEvent::SetupSco { codec: HfpCodec::Cvsd }])
        }
    }

    pub fn push_bytes(&mut self, data: &[u8]) -> (Vec<Vec<u8>>, Vec<HfpEvent>) {
        let mut tx = Vec::new();
        let mut events = Vec::new();
        let mut cmds_processed = 0usize;

        for &b in data {
            if b == b'\r' || b == b'\n' {
                if self.discard_until_eol {
                    self.discard_until_eol = false;
                    self.line_buf.clear();
                    continue;
                }
                if !self.line_buf.is_empty() {
                    let line = String::from_utf8_lossy(&self.line_buf).trim().to_string();
                    self.line_buf.clear();
                    if !line.is_empty() && cmds_processed < MAX_AT_CMDS_PER_PDU {
                        cmds_processed += 1;
                        self.handle_at_line(&line, &mut tx, &mut events);
                    }
                }
            } else if self.discard_until_eol {
                continue;
            } else if self.line_buf.len() < MAX_AT_LINE_LEN {
                if b.is_ascii_graphic() || b == b' ' {
                    self.line_buf.push(b);
                }
            } else {
                // Overflowed 512B line: discard EVERY remaining byte until \r/\n (no tail smuggling!)
                self.line_buf.clear();
                self.discard_until_eol = true;
            }
        }
        (tx, events)
    }

    fn handle_at_line(&mut self, line: &str, tx: &mut Vec<Vec<u8>>, events: &mut Vec<HfpEvent>) {
        let upper = line.to_ascii_uppercase();

        if let Some(rest) = upper.strip_prefix("AT+BRSF=") {
            self.hf_features = rest.trim().parse::<u32>().unwrap_or(0);
            if (self.hf_features & 0x80) != 0 {
                self.supports_msbc = true;
            }
            tx.push(format!("\r\n+BRSF:{AG_SUPPORTED_FEATURES}\r\n\r\nOK\r\n").into_bytes());
        } else if let Some(rest) = upper.strip_prefix("AT+BAC=") {
            let codecs: Vec<u8> = rest
                .split(',')
                .filter_map(|s| s.trim().parse::<u8>().ok())
                .collect();
            self.supports_msbc = codecs.contains(&2);
            tx.push(b"\r\nOK\r\n".to_vec());
        } else if upper == "AT+CIND=?" {
            tx.push(
                b"\r\n+CIND:(\"service\",(0-1)),(\"call\",(0-1)),(\"callsetup\",(0-3)),(\"callheld\",(0-2)),(\"signal\",(0-5)),(\"roam\",(0-1)),(\"battchg\",(0-5))\r\n\r\nOK\r\n"
                    .to_vec(),
            );
        } else if upper == "AT+CIND?" {
            tx.push(b"\r\n+CIND:1,0,0,0,5,0,5\r\n\r\nOK\r\n".to_vec());
        } else if upper.starts_with("AT+CMER=") {
            tx.push(b"\r\nOK\r\n".to_vec());
            if !self.slc_ready {
                self.slc_ready = true;
                events.push(HfpEvent::SlcEstablished {
                    supports_msbc: self.supports_msbc,
                });
            }
        } else if upper == "AT+CHLD=?" {
            tx.push(b"\r\n+CHLD:(0,1,2,3)\r\n\r\nOK\r\n".to_vec());
        } else if upper == "AT+BCC" {
            if !self.slc_ready {
                tx.push(b"\r\nERROR\r\n".to_vec());
                return;
            }
            tx.push(b"\r\nOK\r\n".to_vec());
            let (mut codec_tx, mut codec_ev) = self.start_audio_connection();
            tx.append(&mut codec_tx);
            events.append(&mut codec_ev);
        } else if let Some(rest) = upper.strip_prefix("AT+BCS=") {
            if !self.slc_ready {
                tx.push(b"\r\nERROR\r\n".to_vec());
                return;
            }
            match (self.awaiting_bcs, rest.trim().parse::<u8>()) {
                (Some(HfpCodec::Msbc), Ok(2)) if self.supports_msbc => {
                    self.awaiting_bcs = None;
                    self.selected_codec = HfpCodec::Msbc;
                    tx.push(b"\r\nOK\r\n".to_vec());
                    events.push(HfpEvent::SetupSco {
                        codec: HfpCodec::Msbc,
                    });
                }
                (Some(HfpCodec::Cvsd), Ok(1)) | (Some(HfpCodec::Msbc), Ok(1)) => {
                    self.awaiting_bcs = None;
                    self.selected_codec = HfpCodec::Cvsd;
                    tx.push(b"\r\nOK\r\n".to_vec());
                    events.push(HfpEvent::SetupSco {
                        codec: HfpCodec::Cvsd,
                    });
                }
                _ => tx.push(b"\r\nERROR\r\n".to_vec()),
            }
        } else if let Some(rest) = upper.strip_prefix("AT+VGS=") {
            if let Ok(v) = rest.trim().parse::<u8>() {
                let clamped = v.min(15);
                self.speaker_gain = clamped;
                events.push(HfpEvent::SpeakerGain(clamped));
            }
            tx.push(b"\r\nOK\r\n".to_vec());
        } else if let Some(rest) = upper.strip_prefix("AT+VGM=") {
            if let Ok(v) = rest.trim().parse::<u8>() {
                let clamped = v.min(15);
                self.mic_gain = clamped;
                events.push(HfpEvent::MicGain(clamped));
            }
            tx.push(b"\r\nOK\r\n".to_vec());
        } else if let Some(rest) = upper.strip_prefix("AT+IPHONEACCEV=") {
            if let Some(pct) = parse_iphone_battery(rest) {
                self.battery_pct = Some(pct);
                events.push(HfpEvent::BatteryLevel(pct));
            }
            tx.push(b"\r\nOK\r\n".to_vec());
        } else if let Some(rest) = upper.strip_prefix("AT+XEVENT=BATTERY,") {
            if let Some(pct) = parse_xevent_battery(rest) {
                self.battery_pct = Some(pct);
                events.push(HfpEvent::BatteryLevel(pct));
            }
            tx.push(b"\r\nOK\r\n".to_vec());
        } else if upper.starts_with("AT+BIA=")
            || upper.starts_with("AT+CLIP=")
            || upper.starts_with("AT+NREC=")
            || upper.starts_with("AT+XAPL=")
            || upper.starts_with("AT+CSCS=")
            || upper == "AT+CMEE=1"
            || upper == "AT"
        {
            tx.push(b"\r\nOK\r\n".to_vec());
        } else {
            tx.push(b"\r\nERROR\r\n".to_vec());
        }
    }
}

impl Default for HfpAgSession {
    fn default() -> Self {
        Self::new()
    }
}

fn parse_iphone_battery(rest: &str) -> Option<u8> {
    let nums: Vec<u8> = rest
        .split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect();
    if nums.len() < 3 {
        return None;
    }
    let pairs = nums[0] as usize;
    for i in 0..pairs {
        let k_idx = 1 + i * 2;
        let v_idx = k_idx + 1;
        if v_idx >= nums.len() {
            break;
        }
        if nums[k_idx] == 1 {
            let level = nums[v_idx].min(9);
            return Some((level + 1) * 10);
        }
    }
    None
}

fn parse_xevent_battery(rest: &str) -> Option<u8> {
    let nums: Vec<u16> = rest
        .split(',')
        .filter_map(|s| s.trim().parse::<u16>().ok())
        .collect();
    if nums.len() < 2 || nums[1] == 0 {
        return None;
    }
    let pct = ((nums[0].min(nums[1]) as u32 * 100) / nums[1] as u32).min(100) as u8;
    Some(pct)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hfp_blocks_pre_slc_sco_prevents_line_overflow_smuggling_and_caps_at_bursts() {
        let mut ag = HfpAgSession::new();

        // 1. Pre-SLC AT+BCC / AT+BCS=1 MUST fail with ERROR and emit NO SetupSco!
        let (tx_pre, ev_pre) = ag.push_bytes(b"AT+BCC\rAT+BCS=1\r");
        assert!(ev_pre.is_empty());
        assert!(tx_pre.iter().all(|b| b == b"\r\nERROR\r\n"));

        // 2. Establish SLC cleanly
        let _ = ag.push_bytes(b"AT+BRSF=255\rAT+BAC=1,2\rAT+CIND=?\rAT+CIND?\rAT+CMER=3,0,0,1\r");
        assert!(ag.slc_ready);

        // 3. Unsolicited AT+BCS=2 without AT+BCC MUST be rejected!
        let (_, ev_unsol) = ag.push_bytes(b"AT+BCS=2\r");
        assert!(ev_unsol.is_empty());

        // 4. Line-overflow smuggling (>512B garbage + "AT+BCC\r") MUST be discarded entirely!
        let mut smuggle = vec![b'A'; 520];
        smuggle.extend_from_slice(b"AT+BCC\r");
        let (tx_smug, ev_smug) = ag.push_bytes(&smuggle);
        assert!(tx_smug.is_empty() && ev_smug.is_empty());

        // 5. Burst of 50 AT commands in one PDU MUST be capped at MAX_AT_CMDS_PER_PDU (8)!
        let burst = "AT\r".repeat(50);
        let (tx_burst, _) = ag.push_bytes(burst.as_bytes());
        assert_eq!(tx_burst.len(), MAX_AT_CMDS_PER_PDU);

        // 6. Legitimate AT+BCC -> +BCS:2 -> AT+BCS=2 -> SetupSco(Msbc)
        let (tx_bcc, _) = ag.push_bytes(b"AT+BCC\r");
        assert!(tx_bcc.iter().any(|b| String::from_utf8_lossy(b).contains("+BCS:2")));
        let (_, evs) = ag.push_bytes(b"AT+BCS=2\rAT+IPHONEACCEV=1,1,7\r");
        assert_eq!(
            evs,
            vec![
                HfpEvent::SetupSco { codec: HfpCodec::Msbc },
                HfpEvent::BatteryLevel(80),
            ]
        );

        // 7. CVSD-only HF that advertises Codec Negotiation (hf_features & 0x80) MUST get +BCS:1!
        let mut ag_cvsd = HfpAgSession::new();
        let _ = ag_cvsd.push_bytes(b"AT+BRSF=128\rAT+BAC=1\rAT+CIND=?\rAT+CIND?\rAT+CMER=3,0,0,1\r");
        assert!(ag_cvsd.slc_ready);
        let (tx_cvsd_bcc, ev_cvsd_bcc) = ag_cvsd.push_bytes(b"AT+BCC\r");
        assert!(ev_cvsd_bcc.is_empty());
        assert!(tx_cvsd_bcc.iter().any(|b| String::from_utf8_lossy(b).contains("+BCS:1")));
        let (_, ev_cvsd_bcs) = ag_cvsd.push_bytes(b"AT+BCS=1\r");
        assert_eq!(ev_cvsd_bcs, vec![HfpEvent::SetupSco { codec: HfpCodec::Cvsd }]);
    }
}
