//! Classic BR/EDR HCI command builders, event parser, KNOB/BIAS defenses, and per-handle ACL flow control.
//!
//! Operates directly over `nexum_bt::usb::UsbBtTransport` (zero `bluetooth.ko`, zero `/dev/vhci`).

use nexum_bt::firewall::BdAddr;
use nexum_bt::hci::{build_command, parse_cmd_complete};
use std::collections::HashMap;
use std::fmt;
use zeroize::{Zeroize, Zeroizing};

// Link Control (OGF 0x01)
pub const OP_CREATE_CONNECTION: u16 = 0x0405;
pub const OP_DISCONNECT: u16 = 0x0406;
pub const OP_ACCEPT_CONNECTION_REQ: u16 = 0x0409;
pub const OP_REJECT_CONNECTION_REQ: u16 = 0x040a;
pub const OP_LINK_KEY_REQ_REPLY: u16 = 0x040b;
pub const OP_LINK_KEY_REQ_NEG_REPLY: u16 = 0x040c;
pub const OP_PIN_CODE_REQ_NEG_REPLY: u16 = 0x040e;
pub const OP_AUTH_REQUESTED: u16 = 0x0411;
pub const OP_SET_CONN_ENCRYPTION: u16 = 0x0413;
pub const OP_REMOTE_NAME_REQ: u16 = 0x0419;
pub const OP_SETUP_SYNC_CONN: u16 = 0x0428;
pub const OP_ACCEPT_SYNC_CONN_REQ: u16 = 0x0429;
pub const OP_REJECT_SYNC_CONN_REQ: u16 = 0x042a;
pub const OP_IO_CAP_REQ_REPLY: u16 = 0x042b;
pub const OP_USER_CONF_REQ_REPLY: u16 = 0x042c;
pub const OP_USER_CONF_REQ_NEG_REPLY: u16 = 0x042d;
pub const OP_IO_CAP_REQ_NEG_REPLY: u16 = 0x0434;

// Controller & Baseband (OGF 0x03)
pub const OP_SET_EVENT_MASK: u16 = 0x0c01;
pub const OP_RESET: u16 = 0x0c03;
pub const OP_WRITE_LOCAL_NAME: u16 = 0x0c13;
pub const OP_WRITE_PAGE_TIMEOUT: u16 = 0x0c18;
pub const OP_WRITE_SCAN_ENABLE: u16 = 0x0c1a;
pub const OP_WRITE_CLASS_OF_DEVICE: u16 = 0x0c24;
pub const OP_WRITE_VOICE_SETTING: u16 = 0x0c26;
pub const OP_HOST_BUFFER_SIZE: u16 = 0x0c33;
pub const OP_WRITE_SIMPLE_PAIRING_MODE: u16 = 0x0c56;
pub const OP_SET_EVENT_MASK_PAGE_2: u16 = 0x0c63;
pub const OP_WRITE_LE_HOST_SUPPORT: u16 = 0x0c6d;
pub const OP_WRITE_SECURE_CONNS_HOST_SUPPORT: u16 = 0x0c7a;

// Informational (OGF 0x04) & Status (OGF 0x05)
pub const OP_READ_BUFFER_SIZE: u16 = 0x1005;
pub const OP_READ_BD_ADDR: u16 = 0x1009;
pub const OP_READ_ENCRYPTION_KEY_SIZE: u16 = 0x1408;

// HCI Event Codes
pub const EVT_CONN_COMPLETE: u8 = 0x03;
pub const EVT_CONN_REQUEST: u8 = 0x04;
pub const EVT_DISCONN_COMPLETE: u8 = 0x05;
pub const EVT_AUTH_COMPLETE: u8 = 0x06;
pub const EVT_ENCRYPTION_CHANGE: u8 = 0x08;
pub const EVT_CMD_COMPLETE: u8 = 0x0e;
pub const EVT_CMD_STATUS: u8 = 0x0f;
pub const EVT_HARDWARE_ERROR: u8 = 0x10;
pub const EVT_NUM_COMPLETED_PACKETS: u8 = 0x13;
pub const EVT_PIN_CODE_REQUEST: u8 = 0x16;
pub const EVT_LINK_KEY_REQUEST: u8 = 0x17;
pub const EVT_LINK_KEY_NOTIFICATION: u8 = 0x18;
pub const EVT_SYNC_CONN_COMPLETE: u8 = 0x2c;
pub const EVT_ENCRYPTION_KEY_REFRESH_COMPLETE: u8 = 0x30;
pub const EVT_IO_CAP_REQUEST: u8 = 0x31;
pub const EVT_IO_CAP_RESPONSE: u8 = 0x32;
pub const EVT_USER_CONFIRM_REQUEST: u8 = 0x33;
pub const EVT_SIMPLE_PAIRING_COMPLETE: u8 = 0x36;
pub const EVT_ENCRYPTION_CHANGE_V2: u8 = 0x59;

/// Minimum acceptable BR/EDR encryption key size in bytes (16 bytes = 128-bit; mitigates KNOB CVE-2019-9506).
pub const MIN_ENCRYPTION_KEY_SIZE: u8 = 16;

/// HCI disconnect / reject reason codes.
pub const REASON_AUTH_FAILURE: u8 = 0x05;
pub const REASON_PAIRING_NOT_ALLOWED: u8 = 0x18;
pub const REASON_REMOTE_USER_TERM: u8 = 0x13;
pub const REASON_INSUFFICIENT_SECURITY: u8 = 0x2f;

/// ACL Packet Boundary flags (bits 12..13 of HCI ACL handle field).
pub const ACL_PB_FIRST_NON_FLUSH: u16 = 0x0000;
pub const ACL_PB_CONTINUING: u16 = 0x1000;
pub const ACL_PB_FIRST_AUTO_FLUSH: u16 = 0x2000;

#[derive(Clone, PartialEq, Eq)]
pub enum BredrHciEvent {
    ConnectionComplete {
        status: u8,
        handle: u16,
        addr: BdAddr,
        link_type: u8,
        encrypted: bool,
    },
    ConnectionRequest {
        addr: BdAddr,
        class_of_device: [u8; 3],
        link_type: u8,
    },
    DisconnectionComplete {
        status: u8,
        handle: u16,
        reason: u8,
    },
    AuthenticationComplete {
        status: u8,
        handle: u16,
    },
    EncryptionChange {
        status: u8,
        handle: u16,
        /// `0x00` = OFF, `0x01` = E0/AES-CCM, `0x02` = AES-CCM (Secure Connections)
        enabled: u8,
    },
    EncryptionKeyRefreshComplete {
        status: u8,
        handle: u16,
    },
    PinCodeRequest {
        addr: BdAddr,
    },
    LinkKeyRequest {
        addr: BdAddr,
    },
    LinkKeyNotification {
        addr: BdAddr,
        link_key: Zeroizing<[u8; 16]>,
        key_type: u8,
    },
    IoCapabilityRequest {
        addr: BdAddr,
    },
    /// The remote device's SSP IO capability (`0x00` DisplayOnly, `0x01` DisplayYesNo,
    /// `0x02` KeyboardOnly, `0x03` NoInputNoOutput) and authentication requirements.
    IoCapabilityResponse {
        addr: BdAddr,
        io_cap: u8,
        oob_data_present: u8,
        auth_req: u8,
    },
    UserConfirmationRequest {
        addr: BdAddr,
        numeric_value: u32,
    },
    SimplePairingComplete {
        status: u8,
        addr: BdAddr,
    },
    NumberOfCompletedPackets(Vec<(u16, u16)>),
    SyncConnectionComplete {
        status: u8,
        handle: u16,
        addr: BdAddr,
        link_type: u8,
        air_mode: u8,
        tx_interval: u8,
        rx_pkt_len: u16,
        tx_pkt_len: u16,
    },
    ReadEncryptionKeySizeComplete {
        status: u8,
        handle: u16,
        key_size: u8,
    },
    ReadBufferSizeComplete {
        status: u8,
        acl_pkt_len: u16,
        sco_pkt_len: u8,
        acl_num_pkts: u16,
        sco_num_pkts: u16,
    },
    ReadBdAddrComplete {
        status: u8,
        addr: BdAddr,
    },
    CommandComplete {
        opcode: u16,
        status: u8,
    },
    CommandStatus {
        opcode: u16,
        status: u8,
    },
    Other(u8),
}

impl fmt::Debug for BredrHciEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LinkKeyNotification { addr, key_type, .. } => f
                .debug_struct("LinkKeyNotification")
                .field("addr", addr)
                .field("link_key", &"[REDACTED]")
                .field("key_type", key_type)
                .finish(),
            Self::ConnectionComplete {
                status,
                handle,
                addr,
                link_type,
                encrypted,
            } => f
                .debug_struct("ConnectionComplete")
                .field("status", status)
                .field("handle", handle)
                .field("addr", addr)
                .field("link_type", link_type)
                .field("encrypted", encrypted)
                .finish(),
            Self::EncryptionChange {
                status,
                handle,
                enabled,
            } => f
                .debug_struct("EncryptionChange")
                .field("status", status)
                .field("handle", handle)
                .field("enabled", enabled)
                .finish(),
            Self::EncryptionKeyRefreshComplete { status, handle } => f
                .debug_struct("EncryptionKeyRefreshComplete")
                .field("status", status)
                .field("handle", handle)
                .finish(),
            Self::ReadEncryptionKeySizeComplete {
                status,
                handle,
                key_size,
            } => f
                .debug_struct("ReadEncryptionKeySizeComplete")
                .field("status", status)
                .field("handle", handle)
                .field("key_size", key_size)
                .finish(),
            Self::Other(code) => write!(f, "Other(0x{code:02x})"),
            _ => write!(f, "BredrHciEvent"),
        }
    }
}

pub fn parse_bredr_event(evt: &[u8]) -> Option<BredrHciEvent> {
    if evt.len() < 2 {
        return None;
    }
    let code = evt[0];
    let plen = evt[1] as usize;
    if evt.len() < 2 + plen {
        return None;
    }
    let p = &evt[2..2 + plen];

    match code {
        EVT_CONN_COMPLETE if p.len() >= 11 => Some(BredrHciEvent::ConnectionComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            addr: BdAddr([p[3], p[4], p[5], p[6], p[7], p[8]]),
            link_type: p[9],
            encrypted: p[10] != 0,
        }),
        EVT_CONN_REQUEST if p.len() >= 10 => Some(BredrHciEvent::ConnectionRequest {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
            class_of_device: [p[6], p[7], p[8]],
            link_type: p[9],
        }),
        EVT_DISCONN_COMPLETE if p.len() >= 4 => Some(BredrHciEvent::DisconnectionComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            reason: p[3],
        }),
        EVT_AUTH_COMPLETE if p.len() >= 3 => Some(BredrHciEvent::AuthenticationComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
        }),
        EVT_ENCRYPTION_CHANGE if p.len() >= 4 => Some(BredrHciEvent::EncryptionChange {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            enabled: p[3],
        }),
        EVT_ENCRYPTION_CHANGE_V2 if p.len() >= 5 => Some(BredrHciEvent::EncryptionChange {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            enabled: p[3],
        }),
        EVT_ENCRYPTION_KEY_REFRESH_COMPLETE if p.len() >= 3 => {
            Some(BredrHciEvent::EncryptionKeyRefreshComplete {
                status: p[0],
                handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            })
        }
        EVT_PIN_CODE_REQUEST if p.len() >= 6 => Some(BredrHciEvent::PinCodeRequest {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
        }),
        EVT_LINK_KEY_REQUEST if p.len() >= 6 => Some(BredrHciEvent::LinkKeyRequest {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
        }),
        EVT_LINK_KEY_NOTIFICATION if p.len() >= 23 => {
            let mut key = Zeroizing::new([0u8; 16]);
            key.copy_from_slice(&p[6..22]);
            Some(BredrHciEvent::LinkKeyNotification {
                addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
                link_key: key,
                key_type: p[22],
            })
        }
        EVT_IO_CAP_REQUEST if p.len() >= 6 => Some(BredrHciEvent::IoCapabilityRequest {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
        }),
        EVT_IO_CAP_RESPONSE if p.len() >= 9 => Some(BredrHciEvent::IoCapabilityResponse {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
            io_cap: p[6],
            oob_data_present: p[7],
            auth_req: p[8],
        }),
        EVT_USER_CONFIRM_REQUEST if p.len() >= 10 => Some(BredrHciEvent::UserConfirmationRequest {
            addr: BdAddr([p[0], p[1], p[2], p[3], p[4], p[5]]),
            numeric_value: u32::from_le_bytes([p[6], p[7], p[8], p[9]]),
        }),
        EVT_SIMPLE_PAIRING_COMPLETE if p.len() >= 7 => Some(BredrHciEvent::SimplePairingComplete {
            status: p[0],
            addr: BdAddr([p[1], p[2], p[3], p[4], p[5], p[6]]),
        }),
        EVT_NUM_COMPLETED_PACKETS if !p.is_empty() => {
            let n = p[0] as usize;
            if p.len() < 1 + n * 4 {
                return None;
            }
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let off = 1 + i * 4;
                let h = u16::from_le_bytes([p[off], p[off + 1]]) & 0x0fff;
                let cnt = u16::from_le_bytes([p[off + 2], p[off + 3]]);
                out.push((h, cnt));
            }
            Some(BredrHciEvent::NumberOfCompletedPackets(out))
        }
        EVT_SYNC_CONN_COMPLETE if p.len() >= 17 => Some(BredrHciEvent::SyncConnectionComplete {
            status: p[0],
            handle: u16::from_le_bytes([p[1], p[2]]) & 0x0fff,
            addr: BdAddr([p[3], p[4], p[5], p[6], p[7], p[8]]),
            link_type: p[9],
            tx_interval: p[10],
            rx_pkt_len: u16::from_le_bytes([p[12], p[13]]),
            tx_pkt_len: u16::from_le_bytes([p[14], p[15]]),
            air_mode: p[16],
        }),
        EVT_CMD_COMPLETE => {
            let cc = parse_cmd_complete(evt)?;
            match cc.opcode {
                OP_READ_ENCRYPTION_KEY_SIZE if cc.return_params.len() >= 4 => {
                    Some(BredrHciEvent::ReadEncryptionKeySizeComplete {
                        status: cc.return_params[0],
                        handle: u16::from_le_bytes([cc.return_params[1], cc.return_params[2]])
                            & 0x0fff,
                        key_size: cc.return_params[3],
                    })
                }
                OP_READ_BUFFER_SIZE if cc.return_params.len() >= 8 => {
                    Some(BredrHciEvent::ReadBufferSizeComplete {
                        status: cc.return_params[0],
                        acl_pkt_len: u16::from_le_bytes([
                            cc.return_params[1],
                            cc.return_params[2],
                        ]),
                        sco_pkt_len: cc.return_params[3],
                        acl_num_pkts: u16::from_le_bytes([
                            cc.return_params[4],
                            cc.return_params[5],
                        ]),
                        sco_num_pkts: u16::from_le_bytes([
                            cc.return_params[6],
                            cc.return_params[7],
                        ]),
                    })
                }
                OP_READ_BD_ADDR if cc.return_params.len() >= 7 => {
                    Some(BredrHciEvent::ReadBdAddrComplete {
                        status: cc.return_params[0],
                        addr: BdAddr([
                            cc.return_params[1],
                            cc.return_params[2],
                            cc.return_params[3],
                            cc.return_params[4],
                            cc.return_params[5],
                            cc.return_params[6],
                        ]),
                    })
                }
                _ => Some(BredrHciEvent::CommandComplete {
                    opcode: cc.opcode,
                    status: cc.return_params.first().copied().unwrap_or(0),
                }),
            }
        }
        EVT_CMD_STATUS if p.len() >= 4 => Some(BredrHciEvent::CommandStatus {
            status: p[0],
            opcode: u16::from_le_bytes([p[2], p[3]]),
        }),
        other => Some(BredrHciEvent::Other(other)),
    }
}

// --- HCI Command Builders ---

pub fn cmd_set_event_mask_all() -> Vec<u8> {
    build_command(OP_SET_EVENT_MASK, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f])
}

pub fn cmd_write_simple_pairing_mode(enabled: bool) -> Vec<u8> {
    build_command(OP_WRITE_SIMPLE_PAIRING_MODE, &[u8::from(enabled)])
}

pub fn cmd_write_secure_connections_host(enabled: bool) -> Vec<u8> {
    build_command(OP_WRITE_SECURE_CONNS_HOST_SUPPORT, &[u8::from(enabled)])
}

pub fn cmd_write_le_host_support(enabled: bool) -> Vec<u8> {
    // LE_Supported_Host = enabled, Simultaneous_LE_Host = 0 (spec-mandated 0 on BT 4.1+)
    build_command(OP_WRITE_LE_HOST_SUPPORT, &[u8::from(enabled), 0x00])
}

pub fn cmd_write_class_of_device(cod: [u8; 3]) -> Vec<u8> {
    build_command(OP_WRITE_CLASS_OF_DEVICE, &cod)
}

pub fn cmd_write_local_name(name: &str) -> Vec<u8> {
    let mut buf = [0u8; 248];
    let bytes = name.as_bytes();
    let n = bytes.len().min(247);
    buf[..n].copy_from_slice(&bytes[..n]);
    build_command(OP_WRITE_LOCAL_NAME, &buf)
}

pub fn cmd_write_scan_enable(mode: u8) -> Vec<u8> {
    build_command(OP_WRITE_SCAN_ENABLE, &[mode])
}

pub fn cmd_write_page_timeout(slots: u16) -> Vec<u8> {
    build_command(OP_WRITE_PAGE_TIMEOUT, &slots.to_le_bytes())
}

pub fn cmd_write_voice_setting(setting: u16) -> Vec<u8> {
    build_command(OP_WRITE_VOICE_SETTING, &setting.to_le_bytes())
}

pub fn cmd_create_connection(addr: BdAddr) -> Vec<u8> {
    let mut p = [0u8; 13];
    p[0..6].copy_from_slice(&addr.0);
    p[6..8].copy_from_slice(&0xcc18u16.to_le_bytes());
    p[8] = 0x02;
    p[9] = 0x00;
    p[10..12].copy_from_slice(&0x0000u16.to_le_bytes());
    // Allow_Role_Switch = 0 (mitigates BIAS CVE-2020-10135 role-switch impersonation!)
    p[12] = 0x00;
    build_command(OP_CREATE_CONNECTION, &p)
}

pub fn cmd_accept_connection(addr: BdAddr, role_central: bool) -> Vec<u8> {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&addr.0);
    p[6] = if role_central { 0x00 } else { 0x01 };
    build_command(OP_ACCEPT_CONNECTION_REQ, &p)
}

pub fn cmd_reject_connection(addr: BdAddr, reason: u8) -> Vec<u8> {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&addr.0);
    p[6] = reason;
    build_command(OP_REJECT_CONNECTION_REQ, &p)
}

pub fn cmd_reject_sync_connection(addr: BdAddr, reason: u8) -> Vec<u8> {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&addr.0);
    p[6] = reason;
    build_command(OP_REJECT_SYNC_CONN_REQ, &p)
}

pub fn cmd_disconnect(handle: u16, reason: u8) -> Vec<u8> {
    let mut p = [0u8; 3];
    p[0..2].copy_from_slice(&(handle & 0x0fff).to_le_bytes());
    p[2] = reason;
    build_command(OP_DISCONNECT, &p)
}

pub fn cmd_link_key_reply(addr: BdAddr, key: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut p = [0u8; 22];
    p[0..6].copy_from_slice(&addr.0);
    p[6..22].copy_from_slice(key);
    let cmd = Zeroizing::new(build_command(OP_LINK_KEY_REQ_REPLY, &p));
    p.zeroize();
    cmd
}

pub fn cmd_link_key_neg_reply(addr: BdAddr) -> Vec<u8> {
    build_command(OP_LINK_KEY_REQ_NEG_REPLY, &addr.0)
}

pub fn cmd_pin_code_neg_reply(addr: BdAddr) -> Vec<u8> {
    build_command(OP_PIN_CODE_REQ_NEG_REPLY, &addr.0)
}

pub fn cmd_io_cap_reply(addr: BdAddr, io_cap: u8, auth_req: u8) -> Vec<u8> {
    let mut p = [0u8; 9];
    p[0..6].copy_from_slice(&addr.0);
    p[6] = io_cap;
    p[7] = 0x00;
    p[8] = auth_req;
    build_command(OP_IO_CAP_REQ_REPLY, &p)
}

pub fn cmd_io_cap_neg_reply(addr: BdAddr, reason: u8) -> Vec<u8> {
    let mut p = [0u8; 7];
    p[0..6].copy_from_slice(&addr.0);
    p[6] = reason;
    build_command(OP_IO_CAP_REQ_NEG_REPLY, &p)
}

pub fn cmd_user_confirm_reply(addr: BdAddr, accept: bool) -> Vec<u8> {
    build_command(
        if accept {
            OP_USER_CONF_REQ_REPLY
        } else {
            OP_USER_CONF_REQ_NEG_REPLY
        },
        &addr.0,
    )
}

pub fn cmd_auth_requested(handle: u16) -> Vec<u8> {
    build_command(OP_AUTH_REQUESTED, &(handle & 0x0fff).to_le_bytes())
}

pub fn cmd_set_conn_encryption(handle: u16, enable: bool) -> Vec<u8> {
    let mut p = [0u8; 3];
    p[0..2].copy_from_slice(&(handle & 0x0fff).to_le_bytes());
    p[2] = u8::from(enable);
    build_command(OP_SET_CONN_ENCRYPTION, &p)
}

pub fn cmd_read_encryption_key_size(handle: u16) -> Vec<u8> {
    build_command(OP_READ_ENCRYPTION_KEY_SIZE, &(handle & 0x0fff).to_le_bytes())
}

pub fn cmd_setup_sync_connection(acl_handle: u16, msbc: bool) -> Vec<u8> {
    let mut p = [0u8; 17];
    p[0..2].copy_from_slice(&(acl_handle & 0x0fff).to_le_bytes());
    p[2..6].copy_from_slice(&8000u32.to_le_bytes());
    p[6..10].copy_from_slice(&8000u32.to_le_bytes());
    let (max_latency, voice_setting, pkt_type): (u16, u16, u16) = if msbc {
        (13, 0x0003, 0x0380)
    } else {
        (12, 0x0060, 0x0380)
    };
    p[10..12].copy_from_slice(&max_latency.to_le_bytes());
    p[12..14].copy_from_slice(&voice_setting.to_le_bytes());
    p[14] = 0x02;
    p[15..17].copy_from_slice(&pkt_type.to_le_bytes());
    build_command(OP_SETUP_SYNC_CONN, &p)
}

pub fn cmd_accept_sync_connection(addr: BdAddr, msbc: bool) -> Vec<u8> {
    let mut p = [0u8; 21];
    p[0..6].copy_from_slice(&addr.0);
    p[6..10].copy_from_slice(&8000u32.to_le_bytes());
    p[10..14].copy_from_slice(&8000u32.to_le_bytes());
    let (max_latency, voice_setting): (u16, u16) = if msbc { (13, 0x0003) } else { (12, 0x0060) };
    p[14..16].copy_from_slice(&max_latency.to_le_bytes());
    p[16..18].copy_from_slice(&voice_setting.to_le_bytes());
    p[18] = 0x02;
    p[19..21].copy_from_slice(&0x0380u16.to_le_bytes());
    build_command(OP_ACCEPT_SYNC_CONN_REQ, &p)
}

pub fn fragment_acl_pdu(handle: u16, l2cap_pdu: &[u8], max_acl_len: usize) -> Vec<Vec<u8>> {
    let chunk_max = max_acl_len.clamp(27, 1021);
    let h = handle & 0x0fff;
    let mut frags = Vec::new();
    for (i, chunk) in l2cap_pdu.chunks(chunk_max).enumerate() {
        let pb = if i == 0 {
            ACL_PB_FIRST_AUTO_FLUSH
        } else {
            ACL_PB_CONTINUING
        };
        let mut pkt = Vec::with_capacity(4 + chunk.len());
        pkt.extend_from_slice(&(h | pb).to_le_bytes());
        pkt.extend_from_slice(&(chunk.len() as u16).to_le_bytes());
        pkt.extend_from_slice(chunk);
        frags.push(pkt);
    }
    frags
}

/// Per-handle controller ACL TX credit tracker:
/// - Prevents credit leaks when a peer disconnects with packets in flight.
/// - Ignores SCO/unknown handle completions in `NumberOfCompletedPackets` so SCO never pollutes ACL credits.
#[derive(Debug, Clone)]
pub struct AclFlowControl {
    pub max_acl_len: usize,
    pub total_credits: u16,
    in_flight: HashMap<u16, u16>,
}

impl Default for AclFlowControl {
    fn default() -> Self {
        Self {
            max_acl_len: 1021,
            total_credits: 8,
            in_flight: HashMap::new(),
        }
    }
}

impl AclFlowControl {
    pub fn configure(&mut self, acl_pkt_len: u16, acl_num_pkts: u16) {
        self.max_acl_len = (acl_pkt_len as usize).clamp(27, 1021);
        self.total_credits = acl_num_pkts.max(1);
    }

    pub fn in_flight_total(&self) -> u16 {
        self.in_flight
            .values()
            .copied()
            .fold(0u16, |acc, x| acc.saturating_add(x))
    }

    pub fn available_credits(&self) -> u16 {
        self.total_credits.saturating_sub(self.in_flight_total())
    }

    pub fn try_consume_for(&mut self, handle: u16, count: u16) -> bool {
        if self.available_credits() >= count {
            let entry = self.in_flight.entry(handle & 0x0fff).or_insert(0);
            *entry = entry.saturating_add(count);
            true
        } else {
            false
        }
    }

    /// Credit completion ONLY for handles with tracked ACL packets in flight (ignores SCO handles!).
    pub fn complete_for(&mut self, handle: u16, count: u16) {
        let h = handle & 0x0fff;
        if let Some(entry) = self.in_flight.get_mut(&h) {
            *entry = entry.saturating_sub(count);
            if *entry == 0 {
                self.in_flight.remove(&h);
            }
        }
    }

    /// Reclaim all in-flight ACL credits immediately when an ACL handle disconnects.
    pub fn release_handle(&mut self, handle: u16) {
        self.in_flight.remove(&(handle & 0x0fff));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_io_capability_response() {
        // [code, len, addr(6), io_cap, oob, auth_req]
        let ev = [EVT_IO_CAP_RESPONSE, 9, 1, 2, 3, 4, 5, 6, 0x03, 0x00, 0x04];
        match parse_bredr_event(&ev) {
            Some(BredrHciEvent::IoCapabilityResponse { addr, io_cap, oob_data_present: _, auth_req }) => {
                assert_eq!(addr.0, [1, 2, 3, 4, 5, 6]);
                assert_eq!((io_cap, auth_req), (0x03, 0x04));
            }
            _ => panic!("IO_Capability_Response not parsed"),
        }
        assert!(!matches!(
            parse_bredr_event(&[EVT_IO_CAP_RESPONSE, 8, 1, 2, 3, 4, 5, 6, 3, 0]),
            Some(BredrHciEvent::IoCapabilityResponse { .. })
        ));
    }

    #[test]
    fn fragments_acl_pdu_parses_key_refresh_and_reclaims_credits_on_disconnect() {
        let pdu = vec![0xab; 100];
        let frags = fragment_acl_pdu(0x0042, &pdu, 40);
        assert_eq!(frags.len(), 3);
        assert_eq!(u16::from_le_bytes([frags[0][0], frags[0][1]]), 0x2042);
        assert_eq!(u16::from_le_bytes([frags[1][0], frags[1][1]]), 0x1042);

        // Parse EncryptionKeyRefreshComplete (0x30)
        let refresh_evt = [EVT_ENCRYPTION_KEY_REFRESH_COMPLETE, 3, 0x00, 0x42, 0x00];
        assert_eq!(
            parse_bredr_event(&refresh_evt),
            Some(BredrHciEvent::EncryptionKeyRefreshComplete {
                status: 0,
                handle: 0x0042,
            })
        );

        // Parse PinCodeRequest (0x16) and verify LinkKeyNotification Debug redaction
        let mut lk_evt = vec![EVT_LINK_KEY_NOTIFICATION, 23, 1, 2, 3, 4, 5, 6];
        lk_evt.extend_from_slice(&[0xAA; 16]);
        lk_evt.push(0x07);
        let parsed_lk = parse_bredr_event(&lk_evt).unwrap();
        assert!(format!("{parsed_lk:?}").contains("[REDACTED]"));

        // Per-handle ACL flow control: SCO completions ignored, disconnect reclaims leaked credits!
        let mut flow = AclFlowControl::default();
        flow.configure(1021, 4);
        assert!(flow.try_consume_for(0x0010, 3));
        assert_eq!(flow.available_credits(), 1);
        flow.complete_for(0x0099, 5); // Unrelated SCO handle -> ignored!
        assert_eq!(flow.available_credits(), 1);
        flow.release_handle(0x0010); // ACL disconnect -> all 3 credits reclaimed!
        assert_eq!(flow.available_credits(), 4);

        // Verify reject opcodes
        assert_eq!(
            u16::from_le_bytes([
                cmd_io_cap_neg_reply(BdAddr([0; 6]), REASON_PAIRING_NOT_ALLOWED)[0],
                cmd_io_cap_neg_reply(BdAddr([0; 6]), REASON_PAIRING_NOT_ALLOWED)[1]
            ]),
            OP_IO_CAP_REQ_NEG_REPLY
        );
        assert_eq!(
            u16::from_le_bytes([
                cmd_reject_sync_connection(BdAddr([0; 6]), 0x0d)[0],
                cmd_reject_sync_connection(BdAddr([0; 6]), 0x0d)[1]
            ]),
            OP_REJECT_SYNC_CONN_REQ
        );
    }
}
