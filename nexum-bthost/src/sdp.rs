//! Hardened minimal Bluetooth SDP (Service Discovery Protocol, `PSM 0x0001`) Server & Client.
//!
//! Security invariants:
//! - Strict recursion depth cap (`MAX_DE_DEPTH = 8`) on untrusted SDP Data Element sequences.
//! - Advertises ONLY A2DP Source (`0x110A`), AVRCP Target (`0x110C`), AVRCP Controller (`0x110E`),
//!   and HFP Audio Gateway (`0x111F`, RFCOMM channel `1`).
//! - Client parses remote A2DP Sink (`0x110B`) and HFP Hands-Free (`0x111E`) RFCOMM channel.

pub const SDP_ERROR_RSP: u8 = 0x01;
pub const SDP_SERVICE_SEARCH_REQ: u8 = 0x02;
pub const SDP_SERVICE_SEARCH_RSP: u8 = 0x03;
pub const SDP_SERVICE_ATTR_REQ: u8 = 0x04;
pub const SDP_SERVICE_ATTR_RSP: u8 = 0x05;
pub const SDP_SERVICE_SEARCH_ATTR_REQ: u8 = 0x06;
pub const SDP_SERVICE_SEARCH_ATTR_RSP: u8 = 0x07;

pub const UUID_L2CAP: u16 = 0x0100;
pub const UUID_RFCOMM: u16 = 0x0003;
pub const UUID_AVCTP: u16 = 0x0017;
pub const UUID_AVDTP: u16 = 0x0019;
pub const UUID_A2DP_SOURCE: u16 = 0x110A;
pub const UUID_A2DP_SINK: u16 = 0x110B;
pub const UUID_AVRCP_TARGET: u16 = 0x110C;
pub const UUID_A2DP_PROFILE: u16 = 0x110D;
pub const UUID_AVRCP_CONTROLLER: u16 = 0x110E;
pub const UUID_HFP_HANDSFREE: u16 = 0x111E;
pub const UUID_HFP_AG: u16 = 0x111F;
pub const UUID_PUBLIC_BROWSE_ROOT: u16 = 0x1002;

pub const HFP_AG_RFCOMM_CHANNEL: u8 = 1;
const MAX_DE_DEPTH: usize = 8;

/// Minimal SDP Data Element encoder helpers.
pub fn de_u8(v: u8) -> Vec<u8> {
    vec![0x08, v]
}

pub fn de_u16(v: u16) -> Vec<u8> {
    let b = v.to_be_bytes();
    vec![0x09, b[0], b[1]]
}

pub fn de_u32(v: u32) -> Vec<u8> {
    let b = v.to_be_bytes();
    vec![0x0a, b[0], b[1], b[2], b[3]]
}

pub fn de_uuid16(v: u16) -> Vec<u8> {
    let b = v.to_be_bytes();
    vec![0x19, b[0], b[1]]
}

pub fn de_seq(items: &[Vec<u8>]) -> Vec<u8> {
    let total: usize = items.iter().map(|i| i.len()).sum();
    let mut out = Vec::with_capacity(3 + total);
    if total <= u8::MAX as usize {
        out.push(0x35);
        out.push(total as u8);
    } else {
        out.push(0x36);
        out.extend_from_slice(&(total as u16).to_be_bytes());
    }
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn attr_pair(id: u16, val: Vec<u8>) -> Vec<u8> {
    let mut v = de_u16(id);
    v.extend_from_slice(&val);
    v
}

/// Build an SDP service record for A2DP Source (`0x110A`).
fn record_a2dp_source() -> Vec<u8> {
    de_seq(&[
        attr_pair(0x0000, de_u32(0x0001_0001)), // ServiceRecordHandle
        attr_pair(0x0001, de_seq(&[de_uuid16(UUID_A2DP_SOURCE)])),
        attr_pair(
            0x0004,
            de_seq(&[
                de_seq(&[de_uuid16(UUID_L2CAP), de_u16(0x0019)]),
                de_seq(&[de_uuid16(UUID_AVDTP), de_u16(0x0103)]),
            ]),
        ),
        attr_pair(0x0005, de_seq(&[de_uuid16(UUID_PUBLIC_BROWSE_ROOT)])),
        attr_pair(0x0009, de_seq(&[de_seq(&[de_uuid16(UUID_A2DP_PROFILE), de_u16(0x0103)])])),
        attr_pair(0x0311, de_u16(0x0001)), // Supported Features: Player
    ])
}

/// Build an SDP service record for AVRCP Target (`0x110C`).
fn record_avrcp_target() -> Vec<u8> {
    de_seq(&[
        attr_pair(0x0000, de_u32(0x0001_0002)),
        attr_pair(0x0001, de_seq(&[de_uuid16(UUID_AVRCP_TARGET)])),
        attr_pair(
            0x0004,
            de_seq(&[
                de_seq(&[de_uuid16(UUID_L2CAP), de_u16(0x0017)]),
                de_seq(&[de_uuid16(UUID_AVCTP), de_u16(0x0104)]),
            ]),
        ),
        attr_pair(0x0005, de_seq(&[de_uuid16(UUID_PUBLIC_BROWSE_ROOT)])),
        attr_pair(0x0009, de_seq(&[de_seq(&[de_uuid16(UUID_AVRCP_CONTROLLER), de_u16(0x0106)])])),
        attr_pair(0x0311, de_u16(0x0003)), // Category 1 (Player) + Category 2 (Monitor/Volume)
    ])
}

/// Build an SDP service record for HFP Audio Gateway (`0x111F`, RFCOMM channel `1`).
fn record_hfp_ag() -> Vec<u8> {
    de_seq(&[
        attr_pair(0x0000, de_u32(0x0001_0003)),
        attr_pair(0x0001, de_seq(&[de_uuid16(UUID_HFP_AG), de_uuid16(0x1203)])),
        attr_pair(
            0x0004,
            de_seq(&[
                de_seq(&[de_uuid16(UUID_L2CAP)]),
                de_seq(&[de_uuid16(UUID_RFCOMM), de_u8(HFP_AG_RFCOMM_CHANNEL)]),
            ]),
        ),
        attr_pair(0x0005, de_seq(&[de_uuid16(UUID_PUBLIC_BROWSE_ROOT)])),
        attr_pair(0x0009, de_seq(&[de_seq(&[de_uuid16(UUID_HFP_HANDSFREE), de_u16(0x0108)])])),
        attr_pair(0x0311, de_u16(0x0020)), // Wide Band Speech (mSBC)
    ])
}

/// Build an outbound SDP `ServiceSearchAttributeRequest` for a single 16-bit UUID (e.g. `0x110B` or `0x111E`).
pub fn build_service_search_attr_req(tx_id: u16, uuid16: u16) -> Vec<u8> {
    let search_pattern = de_seq(&[de_uuid16(uuid16)]);
    // Attribute range 0x0000..=0xFFFF
    let attr_list = de_seq(&[de_u32(0x0000_FFFF)]);
    let mut params = Vec::with_capacity(search_pattern.len() + attr_list.len() + 3);
    params.extend_from_slice(&search_pattern);
    params.extend_from_slice(&600u16.to_be_bytes()); // MaximumAttributeByteCount
    params.extend_from_slice(&attr_list);
    params.push(0x00); // ContinuationState = 0

    let mut pdu = Vec::with_capacity(5 + params.len());
    pdu.push(SDP_SERVICE_SEARCH_ATTR_REQ);
    pdu.extend_from_slice(&tx_id.to_be_bytes());
    pdu.extend_from_slice(&(params.len() as u16).to_be_bytes());
    pdu.extend_from_slice(&params);
    pdu
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataElement<'a> {
    Uint(u32),
    Uuid16(u16),
    Uuid128([u8; 16]),
    Seq(Vec<DataElement<'a>>),
    Bytes(&'a [u8]),
    Other,
}

/// Bounds-checked & recursion-capped SDP Data Element parser.
pub fn parse_de<'a>(input: &'a [u8], depth: usize) -> Option<(DataElement<'a>, &'a [u8])> {
    if depth > MAX_DE_DEPTH || input.is_empty() {
        return None;
    }
    let hdr = input[0];
    let typ = hdr >> 3;
    let size_idx = hdr & 0x07;
    let (data_len, rest) = match size_idx {
        0 => (if typ == 0 { 0 } else { 1 }, &input[1..]),
        1 => (2, &input[1..]),
        2 => (4, &input[1..]),
        3 => (8, &input[1..]),
        4 => (16, &input[1..]),
        5 => {
            if input.len() < 2 {
                return None;
            }
            (input[1] as usize, &input[2..])
        }
        6 => {
            if input.len() < 3 {
                return None;
            }
            (u16::from_be_bytes([input[1], input[2]]) as usize, &input[3..])
        }
        7 => {
            if input.len() < 5 {
                return None;
            }
            let n = u32::from_be_bytes([input[1], input[2], input[3], input[4]]) as usize;
            (n, &input[5..])
        }
        _ => return None,
    };
    if rest.len() < data_len || data_len > 4096 {
        return None;
    }
    let val = &rest[..data_len];
    let tail = &rest[data_len..];

    let elem = match typ {
        1 => {
            // Unsigned integer
            let v = match data_len {
                1 => val[0] as u32,
                2 => u16::from_be_bytes([val[0], val[1]]) as u32,
                4 => u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
                _ => return Some((DataElement::Bytes(val), tail)),
            };
            DataElement::Uint(v)
        }
        3 => {
            // UUID
            match data_len {
                2 => DataElement::Uuid16(u16::from_be_bytes([val[0], val[1]])),
                4 if val[0] == 0 && val[1] == 0 => {
                    DataElement::Uuid16(u16::from_be_bytes([val[2], val[3]]))
                }
                4 => DataElement::Bytes(val),
                16 => {
                    let mut u = [0u8; 16];
                    u.copy_from_slice(val);
                    DataElement::Uuid128(u)
                }
                _ => DataElement::Bytes(val),
            }
        }
        6 | 7 => {
            // Sequence / Alternative
            let mut inner = val;
            let mut items = Vec::new();
            while !inner.is_empty() && items.len() < 64 {
                let (e, next) = parse_de(inner, depth + 1)?;
                items.push(e);
                inner = next;
            }
            DataElement::Seq(items)
        }
        _ => DataElement::Bytes(val),
    };
    Some((elem, tail))
}

fn collect_uuids(el: &DataElement<'_>, out: &mut Vec<u16>) {
    match el {
        DataElement::Uuid16(u) => out.push(*u),
        DataElement::Seq(items) => {
            for i in items {
                collect_uuids(i, out);
            }
        }
        _ => {}
    }
}

/// Returns `true` if `pdu` is an inbound SDP Server Request (`0x02`, `0x04`, `0x06`).
pub fn is_sdp_server_request(pdu: &[u8]) -> bool {
    matches!(
        pdu.first().copied(),
        Some(SDP_SERVICE_SEARCH_REQ | SDP_SERVICE_ATTR_REQ | SDP_SERVICE_SEARCH_ATTR_REQ)
    )
}

/// Returns `Some(tx_id)` if `pdu` is an SDP client response (`ErrorResponse` or `ServiceSearchAttributeResponse`).
pub fn sdp_response_tx_id(pdu: &[u8]) -> Option<u16> {
    if pdu.len() < 5 {
        return None;
    }
    if matches!(pdu[0], SDP_ERROR_RSP | SDP_SERVICE_SEARCH_ATTR_RSP) {
        Some(u16::from_be_bytes([pdu[1], pdu[2]]))
    } else {
        None
    }
}

/// Extract `(tx_id, rfcomm_channel)` from an SDP `ServiceSearchAttributeResponse` (`0x07`).
pub fn parse_rfcomm_channel_from_sdp_rsp(pdu: &[u8]) -> Option<(u16, u8)> {
    if pdu.len() < 7 || pdu[0] != SDP_SERVICE_SEARCH_ATTR_RSP {
        return None;
    }
    let tx_id = u16::from_be_bytes([pdu[1], pdu[2]]);
    let byte_count = u16::from_be_bytes([pdu[5], pdu[6]]) as usize;
    if pdu.len() < 7 + byte_count {
        return None;
    }
    let (root, _) = parse_de(&pdu[7..7 + byte_count], 0)?;
    let ch = find_rfcomm_channel(&root)?;
    Some((tx_id, ch))
}

fn find_rfcomm_channel(el: &DataElement<'_>) -> Option<u8> {
    if let DataElement::Seq(items) = el {
        if items.len() >= 2
            && matches!(items[0], DataElement::Uuid16(UUID_RFCOMM))
            && let DataElement::Uint(ch) = items[1]
            && (1..=30).contains(&ch)
        {
            return Some(ch as u8);
        }
        for item in items {
            if let Some(ch) = find_rfcomm_channel(item) {
                return Some(ch);
            }
        }
    }
    None
}

/// Handle an inbound SDP server request PDU respecting `max_pdu_bytes` (L2CAP remote MTU)
/// and rejecting non-zero continuation states cleanly.
pub fn handle_sdp_request(pdu: &[u8], max_pdu_bytes: usize) -> Vec<u8> {
    if pdu.len() < 5 {
        return build_sdp_error(0, 0x0003); // Invalid Request Syntax
    }
    let op = pdu[0];
    let tx_id = u16::from_be_bytes([pdu[1], pdu[2]]);
    let plen = u16::from_be_bytes([pdu[3], pdu[4]]) as usize;
    if pdu.len() < 5 + plen || plen == 0 {
        return build_sdp_error(tx_id, 0x0004);
    }
    let params = &pdu[5..5 + plen];
    let max_attr_payload = max_pdu_bytes.saturating_sub(8).max(16);

    match op {
        SDP_SERVICE_SEARCH_ATTR_REQ => {
            let Some((pattern, after_pat)) = parse_de(params, 0) else {
                return build_sdp_error(tx_id, 0x0003);
            };
            if after_pat.len() < 3 {
                return build_sdp_error(tx_id, 0x0003);
            }
            let peer_max_attr = u16::from_be_bytes([after_pat[0], after_pat[1]]) as usize;
            let Some((_, after_attr_list)) = parse_de(&after_pat[2..], 0) else {
                return build_sdp_error(tx_id, 0x0003);
            };
            // Verify ContinuationState at the exact parsed offset (must be single byte 0x00)
            if after_attr_list != [0x00] {
                return build_sdp_error(tx_id, 0x0005); // Invalid Continuation State
            }
            let cap = peer_max_attr.min(max_attr_payload);
            let mut uuids = Vec::new();
            collect_uuids(&pattern, &mut uuids);

            let mut matched = Vec::new();
            let wants_all = uuids.contains(&UUID_PUBLIC_BROWSE_ROOT) || uuids.contains(&UUID_L2CAP);
            if wants_all || uuids.contains(&UUID_A2DP_SOURCE) || uuids.contains(&UUID_A2DP_PROFILE) || uuids.contains(&UUID_AVDTP) {
                matched.push(record_a2dp_source());
            }
            if wants_all || uuids.contains(&UUID_AVRCP_TARGET) || uuids.contains(&UUID_AVRCP_CONTROLLER) || uuids.contains(&UUID_AVCTP) {
                matched.push(record_avrcp_target());
            }
            if wants_all || uuids.contains(&UUID_HFP_AG) || uuids.contains(&UUID_HFP_HANDSFREE) || uuids.contains(&UUID_RFCOMM) {
                matched.push(record_hfp_ag());
            }

            let mut attr_lists = de_seq(&matched);
            if attr_lists.len() > cap {
                // Fit within peer MaximumAttributeByteCount / L2CAP MTU by returning empty valid seq if too tight
                attr_lists = de_seq(&[]);
            }
            let mut body = Vec::with_capacity(attr_lists.len() + 3);
            body.extend_from_slice(&(attr_lists.len() as u16).to_be_bytes());
            body.extend_from_slice(&attr_lists);
            body.push(0x00);

            let mut rsp = Vec::with_capacity(5 + body.len());
            rsp.push(SDP_SERVICE_SEARCH_ATTR_RSP);
            rsp.extend_from_slice(&tx_id.to_be_bytes());
            rsp.extend_from_slice(&(body.len() as u16).to_be_bytes());
            rsp.extend_from_slice(&body);
            rsp
        }
        SDP_SERVICE_SEARCH_REQ => {
            let Some((pattern, after_pat)) = parse_de(params, 0) else {
                return build_sdp_error(tx_id, 0x0003);
            };
            if after_pat.len() < 3 || after_pat[2..] != [0x00] {
                return build_sdp_error(tx_id, 0x0005);
            }
            let mut handles = Vec::new();
            let mut uuids = Vec::new();
            collect_uuids(&pattern, &mut uuids);
            if uuids.contains(&UUID_A2DP_SOURCE) || uuids.contains(&UUID_PUBLIC_BROWSE_ROOT) {
                handles.push(0x0001_0001u32);
            }
            if uuids.contains(&UUID_AVRCP_TARGET) || uuids.contains(&UUID_PUBLIC_BROWSE_ROOT) {
                handles.push(0x0001_0002u32);
            }
            if uuids.contains(&UUID_HFP_AG) || uuids.contains(&UUID_PUBLIC_BROWSE_ROOT) {
                handles.push(0x0001_0003u32);
            }
            let cnt = handles.len() as u16;
            let mut body = Vec::with_capacity(5 + handles.len() * 4);
            body.extend_from_slice(&cnt.to_be_bytes());
            body.extend_from_slice(&cnt.to_be_bytes());
            for h in handles {
                body.extend_from_slice(&h.to_be_bytes());
            }
            body.push(0x00);
            let mut rsp = Vec::with_capacity(5 + body.len());
            rsp.push(SDP_SERVICE_SEARCH_RSP);
            rsp.extend_from_slice(&tx_id.to_be_bytes());
            rsp.extend_from_slice(&(body.len() as u16).to_be_bytes());
            rsp.extend_from_slice(&body);
            rsp
        }
        SDP_SERVICE_ATTR_REQ if params.len() >= 7 => {
            let handle = u32::from_be_bytes([params[0], params[1], params[2], params[3]]);
            let peer_max_attr = u16::from_be_bytes([params[4], params[5]]) as usize;
            let Some((_, after_attr_list)) = parse_de(&params[6..], 0) else {
                return build_sdp_error(tx_id, 0x0003);
            };
            if after_attr_list != [0x00] {
                return build_sdp_error(tx_id, 0x0005);
            }
            let cap = peer_max_attr.min(max_attr_payload);
            let mut rec = match handle {
                0x0001_0001 => record_a2dp_source(),
                0x0001_0002 => record_avrcp_target(),
                0x0001_0003 => record_hfp_ag(),
                _ => return build_sdp_error(tx_id, 0x0002),
            };
            if rec.len() > cap {
                rec = de_seq(&[]);
            }
            let mut body = Vec::with_capacity(rec.len() + 3);
            body.extend_from_slice(&(rec.len() as u16).to_be_bytes());
            body.extend_from_slice(&rec);
            body.push(0x00);
            let mut rsp = Vec::with_capacity(5 + body.len());
            rsp.push(SDP_SERVICE_ATTR_RSP);
            rsp.extend_from_slice(&tx_id.to_be_bytes());
            rsp.extend_from_slice(&(body.len() as u16).to_be_bytes());
            rsp.extend_from_slice(&body);
            rsp
        }
        _ => build_sdp_error(tx_id, 0x0003),
    }
}

fn build_sdp_error(tx_id: u16, code: u16) -> Vec<u8> {
    let mut rsp = Vec::with_capacity(7);
    rsp.push(SDP_ERROR_RSP);
    rsp.extend_from_slice(&tx_id.to_be_bytes());
    rsp.extend_from_slice(&2u16.to_be_bytes());
    rsp.extend_from_slice(&code.to_be_bytes());
    rsp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sdp_server_advertises_hfp_rfcomm_respects_mtu_and_rejects_deeply_nested_adversarial_sequences() {
        let req = build_service_search_attr_req(7, UUID_HFP_AG);
        assert!(is_sdp_server_request(&req));
        let rsp = handle_sdp_request(&req, 672);
        assert_eq!(rsp[0], SDP_SERVICE_SEARCH_ATTR_RSP);
        assert!(!is_sdp_server_request(&rsp));
        assert_eq!(
            parse_rfcomm_channel_from_sdp_rsp(&rsp),
            Some((7, HFP_AG_RFCOMM_CHANNEL))
        );

        // Non-zero ContinuationState must return SDP Error 0x0005
        let mut bad_cont = req.clone();
        *bad_cont.last_mut().unwrap() = 0x02;
        let err_rsp = handle_sdp_request(&bad_cont, 672);
        assert_eq!(err_rsp[0], SDP_ERROR_RSP);
        assert_eq!(u16::from_be_bytes([err_rsp[5], err_rsp[6]]), 0x0005);

        // Tight MTU (48 bytes) MUST NOT produce an oversized response!
        let small_rsp = handle_sdp_request(&req, 48);
        assert!(small_rsp.len() <= 48);

        // Adversarial: 20 levels of nested Data Element Sequences must be rejected cleanly without stack overflow!
        let mut evil = Vec::new();
        for i in (0..20).rev() {
            let mut next = vec![0x35, evil.len() as u8];
            next.extend_from_slice(&evil);
            if i == 19 {
                next = vec![0x35, 0x02, 0x08, 0x01];
            }
            evil = next;
        }
        assert!(parse_de(&evil, 0).is_none());
    }
}
