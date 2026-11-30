//! Pure-Rust USB CDC-ECM 1.10 protocol parser & framing helpers.
//!
//! Supports Realtek RTL8153 (`0bda:8153`, Configuration 2) and any standard
//! USB CDC-ECM Gigabit Ethernet adapter (`Class 0x02 / SubClass 0x06`).

use anyhow::{Result, bail};

pub const CDC_CLASS_COMM: u8 = 0x02;
pub const CDC_SUBCLASS_ECM: u8 = 0x06;
pub const CDC_CLASS_DATA: u8 = 0x0A;

pub const CS_INTERFACE_DESC: u8 = 0x24;
pub const CDC_SUBTYPE_UNION: u8 = 0x06;
pub const CDC_SUBTYPE_ETHERNET: u8 = 0x0F;

/// CDC-ECM class-specific request: `SET_ETHERNET_PACKET_FILTER`.
pub const CDC_REQ_SET_ETHERNET_PACKET_FILTER: u8 = 0x43;

/// Directed + Broadcast + All-Multicast (no promiscuous mode).
pub const CDC_PACKET_FILTER_DEFAULT: u16 = 0x0002 | 0x0004 | 0x0008;

/// USB CDC Interrupt IN notification types (`bmRequestType == 0xA1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CdcNotification {
    NetworkConnection { connected: bool },
    ConnectionSpeedChange { dl_bps: u32, ul_bps: u32 },
}

/// Parsed CDC-ECM functional descriptor fields extracted from the Communications interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EcmFuncInfo {
    pub slave_interface: Option<u8>,
    pub mac_string_index: Option<u8>,
    pub max_segment_size: u16,
}

impl Default for EcmFuncInfo {
    fn default() -> Self {
        Self {
            slave_interface: None,
            mac_string_index: None,
            max_segment_size: 1514,
        }
    }
}

/// Parse a single class-specific (`0x24`) CDC descriptor byte slice (including `bLength` & `bDescriptorType`).
pub fn apply_cdc_cs_descriptor(desc: &[u8], info: &mut EcmFuncInfo) {
    if desc.len() < 3 || desc[1] != CS_INTERFACE_DESC {
        return;
    }
    match desc[2] {
        CDC_SUBTYPE_UNION if desc.len() >= 5 => {
            info.slave_interface = Some(desc[4]);
        }
        CDC_SUBTYPE_ETHERNET if desc.len() >= 10 => {
            if desc[3] != 0 {
                info.mac_string_index = Some(desc[3]);
            }
            let mss = u16::from_le_bytes([desc[8], desc[9]]);
            if (64..=9018).contains(&mss) {
                info.max_segment_size = mss;
            }
        }
        _ => {}
    }
}

/// Parse a USB CDC-ECM `iMacAddress` string descriptor (12 hex chars, e.g. `"00E04C3369B8"`).
pub fn parse_ecm_mac_string(s: &str) -> Result<[u8; 6]> {
    let clean: String = s
        .trim()
        .chars()
        .filter(|c| *c != ':' && *c != '-')
        .collect();
    if !clean.is_ascii() || clean.len() != 12 {
        bail!("Expected 12 ASCII hex digits in CDC-ECM MAC string");
    }
    let mut mac = [0u8; 6];
    for i in 0..6 {
        mac[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16)
            .map_err(|_| anyhow::anyhow!("Invalid hex in CDC-ECM MAC string '{}'", s))?;
    }
    if (mac[0] & 0x01) != 0 || mac == [0u8; 6] {
        bail!("Invalid multicast or all-zero CDC-ECM MAC '{:02x?}'", mac);
    }
    Ok(mac)
}

/// Format a 6-byte MAC address as lowercase colon-separated hex.
pub fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

/// Parse an 8..=16 byte USB CDC Interrupt IN notification packet.
pub fn parse_cdc_notification(pkt: &[u8]) -> Option<CdcNotification> {
    if pkt.len() < 8 || pkt[0] != 0xA1 {
        return None;
    }
    let b_notification = pkt[1];
    let w_value = u16::from_le_bytes([pkt[2], pkt[3]]);
    let w_length = u16::from_le_bytes([pkt[6], pkt[7]]) as usize;
    match b_notification {
        0x00 => Some(CdcNotification::NetworkConnection {
            connected: w_value != 0,
        }),
        0x2A if w_length >= 8 && pkt.len() >= 16 => {
            let dl_bps = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
            let ul_bps = u32::from_le_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]);
            Some(CdcNotification::ConnectionSpeedChange { dl_bps, ul_bps })
        }
        _ => None,
    }
}

/// Compute USB Bulk IN transfer buffer size for CDC-ECM:
/// Must be strictly greater than `max_segment_size` AND a multiple of `bulk_mps`
/// so a single URB receives an entire Ethernet frame + short-packet termination.
pub fn compute_bulk_rx_buf_len(max_segment_size: u16, bulk_mps: usize) -> usize {
    let mps = bulk_mps.max(64);
    let min_needed = (max_segment_size as usize).max(1522) + 1;
    let rem = min_needed % mps;
    if rem == 0 {
        min_needed
    } else {
        min_needed + (mps - rem)
    }
}

/// Returns `true` if a Bulk OUT transfer of `frame_len` bytes requires a trailing
/// Zero-Length Packet (ZLP) on an endpoint with `bulk_mps` max packet size.
pub fn needs_tx_zlp(frame_len: usize, bulk_mps: usize) -> bool {
    let mps = bulk_mps.max(64);
    frame_len > 0 && (frame_len % mps) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_realtek_rtl8153_cdc_ecm_descriptors_mac_and_notifications() {
        let mut info = EcmFuncInfo::default();
        // CDC Union: master=0, slave=1
        apply_cdc_cs_descriptor(&[5, 0x24, 0x06, 0x00, 0x01], &mut info);
        // CDC Ethernet: iMacAddress=3, wMaxSegmentSize=1514 (0x05ea)
        apply_cdc_cs_descriptor(
            &[13, 0x24, 0x0F, 0x03, 0, 0, 0, 0, 0xea, 0x05, 0, 0, 0],
            &mut info,
        );
        assert_eq!(info.slave_interface, Some(1));
        assert_eq!(info.mac_string_index, Some(3));
        assert_eq!(info.max_segment_size, 1514);

        // MAC string from live RTL8153
        let mac = parse_ecm_mac_string("00E04C3369B8").unwrap();
        assert_eq!(mac, [0x00, 0xe0, 0x4c, 0x33, 0x69, 0xb8]);
        assert_eq!(format_mac(mac), "00:e0:4c:33:69:b8");
        assert!(parse_ecm_mac_string("01005E000001").is_err(), "multicast MAC rejected");
        assert!(parse_ecm_mac_string("000000000000").is_err(), "all-zero MAC rejected");
        assert!(parse_ecm_mac_string("éééééé").is_err(), "multi-byte UTF-8 12-byte MAC must not panic");

        // NETWORK_CONNECTION = 1 (link up)
        assert_eq!(
            parse_cdc_notification(&[0xA1, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Some(CdcNotification::NetworkConnection { connected: true })
        );
        // CONNECTION_SPEED_CHANGE = 1000 Mbps full duplex
        let mut spd = [0u8; 16];
        spd[0] = 0xA1;
        spd[1] = 0x2A;
        spd[6] = 8;
        spd[8..12].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        spd[12..16].copy_from_slice(&1_000_000_000u32.to_le_bytes());
        assert_eq!(
            parse_cdc_notification(&spd),
            Some(CdcNotification::ConnectionSpeedChange {
                dl_bps: 1_000_000_000,
                ul_bps: 1_000_000_000
            })
        );

        // SuperSpeed (1024B MPS) RX buf = 2048B; 1024B TX needs ZLP, 1514B does not
        assert_eq!(compute_bulk_rx_buf_len(1514, 1024), 2048);
        assert_eq!(compute_bulk_rx_buf_len(1514, 512), 1536);
        assert!(needs_tx_zlp(1024, 1024));
        assert!(needs_tx_zlp(512, 512));
        assert!(!needs_tx_zlp(1514, 1024));
    }
}
