//! HID Report Map validation, SHA-256 pinning, and canonical mouse translation
//! (anti-BadUSB-over-BLE).
//!
//! # Mouse-only mode: canonical descriptor
//!
//! The peripheral's own Report Map is **never handed to the kernel** in mouse-only mode. Trying
//! to block "dangerous" usages in an untrusted descriptor is a parser-differential problem: the
//! Linux HID core resolves Usage Min/Max ranges, extended (4-byte) usages, and Usage Page binding
//! in ways that are easy to model incorrectly, and any mismatch turns a "mouse" into a keyboard.
//!
//! Instead, [`MouseTranslator`] parses the peripheral's Report Map in userspace only to find where
//! the pointer fields live (buttons 1-5, X, Y, wheel, AC Pan). `/dev/uhid` is created with the fixed
//! [`CANONICAL_MOUSE_REPORT_MAP`], and every incoming report is re-encoded into the fixed
//! [`CANONICAL_MOUSE_REPORT_LEN`]-byte format. Whatever the peripheral declares, the kernel only ever
//! sees a 5-button relative mouse with a wheel and horizontal pan, so no keyboard, system-control,
//! consumer, or vendor usage can reach the input layer.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// Neutral UHID vendor/product IDs. Deliberately **not** taken from the peripheral's PnP ID: the
/// kernel binds specialised HID drivers by bus/vendor/product, and those drivers can rewrite the
/// descriptor after validation (`report_fixup`) or synthesise key events from raw reports.
/// `0x0000:0x0000` matches no vendor driver, so `hid-generic` always binds.
pub const NEUTRAL_UHID_VENDOR: u32 = 0x0000;
pub const NEUTRAL_UHID_PRODUCT: u32 = 0x0000;
pub const NEUTRAL_UHID_VERSION: u32 = 0x0000;

/// Fixed HID Report Map registered with `/dev/uhid` in mouse-only mode (no Report ID).
///
/// Report layout (7 bytes): `[buttons(5 bits + 3 pad), X lo, X hi, Y lo, Y hi, wheel, AC pan]`.
#[rustfmt::skip]
pub const CANONICAL_MOUSE_REPORT_MAP: &[u8] = &[
    0x05, 0x01,             // Usage Page (Generic Desktop)
    0x09, 0x02,             // Usage (Mouse)
    0xa1, 0x01,             // Collection (Application)
    0x09, 0x01,             //   Usage (Pointer)
    0xa1, 0x00,             //   Collection (Physical)
    0x05, 0x09,             //     Usage Page (Button)
    0x19, 0x01,             //     Usage Minimum (1)
    0x29, 0x05,             //     Usage Maximum (5)
    0x15, 0x00,             //     Logical Minimum (0)
    0x25, 0x01,             //     Logical Maximum (1)
    0x95, 0x05,             //     Report Count (5)
    0x75, 0x01,             //     Report Size (1)
    0x81, 0x02,             //     Input (Data,Var,Abs)
    0x95, 0x01,             //     Report Count (1)
    0x75, 0x03,             //     Report Size (3)
    0x81, 0x01,             //     Input (Const)
    0x05, 0x01,             //     Usage Page (Generic Desktop)
    0x09, 0x30,             //     Usage (X)
    0x09, 0x31,             //     Usage (Y)
    0x16, 0x01, 0x80,       //     Logical Minimum (-32767)
    0x26, 0xff, 0x7f,       //     Logical Maximum (32767)
    0x75, 0x10,             //     Report Size (16)
    0x95, 0x02,             //     Report Count (2)
    0x81, 0x06,             //     Input (Data,Var,Rel)
    0x09, 0x38,             //     Usage (Wheel)
    0x15, 0x81,             //     Logical Minimum (-127)
    0x25, 0x7f,             //     Logical Maximum (127)
    0x75, 0x08,             //     Report Size (8)
    0x95, 0x01,             //     Report Count (1)
    0x81, 0x06,             //     Input (Data,Var,Rel)
    0x05, 0x0c,             //     Usage Page (Consumer)
    0x0a, 0x38, 0x02,       //     Usage (AC Pan)
    0x95, 0x01,             //     Report Count (1)
    0x81, 0x06,             //     Input (Data,Var,Rel)
    0xc0,                   //   End Collection
    0xc0,                   // End Collection
];

/// Length of a canonical mouse input report (see [`CANONICAL_MOUSE_REPORT_MAP`]).
pub const CANONICAL_MOUSE_REPORT_LEN: usize = 7;

const MAX_REPORT_MAP_LEN: usize = 4096;
const MAX_GLOBAL_STACK: usize = 16;
const MAX_LOCAL_USAGES: usize = 1024;
/// Largest Usage Min..Max span we expand while locating pointer fields (larger ranges are ignored).
const MAX_RANGE_SPAN: u32 = 256;
/// Upper bound on bits in one input report (UHID data limit).
const MAX_REPORT_BITS: u32 = 4096 * 8;

const USAGE_BUTTON_1: u32 = 0x0009_0001;
const USAGE_BUTTON_5: u32 = 0x0009_0005;
const USAGE_GD_X: u32 = 0x0001_0030;
const USAGE_GD_Y: u32 = 0x0001_0031;
const USAGE_GD_WHEEL: u32 = 0x0001_0038;
const USAGE_CONSUMER_AC_PAN: u32 = 0x000c_0238;

/// Compute lowercase hex SHA-256 digest of a HID Report Map for TOFU pinning.
pub fn report_map_sha256(report_map: &[u8]) -> String {
    let digest = Sha256::digest(report_map);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

/// One decoded short item of a HID Report Descriptor.
struct ShortItem {
    item_type: u8,
    tag: u8,
    size: usize,
    /// Raw little-endian data, zero-extended.
    data: u32,
}

impl ShortItem {
    /// Data interpreted as a two's-complement signed value of `size` bytes (HID 1.11 §6.2.2.7).
    fn signed(&self) -> i32 {
        match self.size {
            0 => 0,
            1 => self.data as u8 as i8 as i32,
            2 => self.data as u16 as i16 as i32,
            _ => self.data as i32,
        }
    }
}

/// Walk a HID Report Descriptor, enforcing structural framing, and call `f` for every short item.
/// Long items are skipped (Linux HID core ignores them too).
fn walk_items(report_map: &[u8], mut f: impl FnMut(&ShortItem) -> Result<()>) -> Result<()> {
    if report_map.is_empty() || report_map.len() > MAX_REPORT_MAP_LEN {
        bail!(
            "Invalid HID Report Map length {} (must be 1..={MAX_REPORT_MAP_LEN})",
            report_map.len()
        );
    }
    let mut off = 0usize;
    while off < report_map.len() {
        let prefix = report_map[off];
        off += 1;

        // Long item (0xfe): [0xfe, data_size, long_item_tag, data...]
        if prefix == 0xfe {
            if off + 2 > report_map.len() {
                bail!("Truncated HID long item header at offset {}", off - 1);
            }
            let data_size = report_map[off] as usize;
            off += 2;
            if off + data_size > report_map.len() {
                bail!("Truncated HID long item payload at offset {off}");
            }
            off += data_size;
            continue;
        }

        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        if off + size > report_map.len() {
            bail!(
                "Truncated HID short item at offset {} (need {size} bytes, have {})",
                off - 1,
                report_map.len() - off
            );
        }
        let mut raw = [0u8; 4];
        raw[..size].copy_from_slice(&report_map[off..off + size]);
        off += size;

        f(&ShortItem {
            item_type: (prefix >> 2) & 0x03,
            tag: (prefix >> 4) & 0x0f,
            size,
            data: u32::from_le_bytes(raw),
        })?;
    }
    Ok(())
}

/// Structurally validate a HID Report Map (framing, length, Usage Page width, Push/Pop balance).
///
/// This is **not** a security filter for usages: in mouse-only mode the descriptor never reaches
/// the kernel (see [`MouseTranslator`]). It is used for the explicit `--allow-keyboard` pass-through
/// mode, where the user has opted in to forwarding the peripheral's own descriptor.
pub fn validate_report_map(report_map: &[u8]) -> Result<()> {
    let mut depth = 0usize;
    walk_items(report_map, |it| {
        if it.item_type == 1 {
            match it.tag {
                // Usage Page: Linux hid-core truncates to 16 bits, so a wider value is ambiguous.
                0x0 if it.data > 0xffff => {
                    bail!("Invalid >16-bit Global Usage Page 0x{:08x}", it.data)
                }
                0xa => {
                    depth += 1;
                    if depth > MAX_GLOBAL_STACK {
                        bail!("HID Report Map Push stack overflow");
                    }
                }
                0xb => {
                    depth = depth
                        .checked_sub(1)
                        .ok_or_else(|| anyhow::anyhow!("HID Report Map Pop underflow"))?;
                }
                _ => {}
            }
        }
        Ok(())
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Field {
    bit_off: u32,
    bits: u32,
    signed: bool,
}

impl Field {
    /// Extract this field from a report payload (bits past the end read as zero, like the kernel's
    /// zero-extension of short reports).
    fn extract(&self, payload: &[u8]) -> i32 {
        let mut v: u64 = 0;
        for i in 0..self.bits {
            let bit = self.bit_off + i;
            let byte = (bit / 8) as usize;
            if byte >= payload.len() {
                break;
            }
            if payload[byte] & (1 << (bit % 8)) != 0 {
                v |= 1 << i;
            }
        }
        if self.signed && self.bits < 64 && v & (1 << (self.bits - 1)) != 0 {
            v |= !0u64 << self.bits;
        }
        if self.signed {
            v as i64 as i32
        } else {
            v.min(i32::MAX as u64) as i32
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct ReportLayout {
    buttons: [Option<Field>; 5],
    x: Option<Field>,
    y: Option<Field>,
    wheel: Option<Field>,
    pan: Option<Field>,
}

impl ReportLayout {
    fn is_empty(&self) -> bool {
        self.buttons.iter().all(Option::is_none)
            && self.x.is_none()
            && self.y.is_none()
            && self.wheel.is_none()
            && self.pan.is_none()
    }
}

#[derive(Clone, Copy)]
struct Globals {
    usage_page: u32,
    logical_min: i32,
    report_size: u32,
    report_count: u32,
    report_id: u8,
}

/// Translates a peripheral's mouse reports into the fixed [`CANONICAL_MOUSE_REPORT_MAP`] format.
#[derive(Debug)]
pub struct MouseTranslator {
    layouts: BTreeMap<u8, ReportLayout>,
    uses_report_ids: bool,
    buttons: u8,
}

impl MouseTranslator {
    /// Parse the peripheral's Report Map to locate pointer fields.
    ///
    /// Fails if the map is structurally invalid or declares no relative X/Y pointer. Any other
    /// declared usage (keyboard, consumer, system control, vendor, ...) is simply never translated.
    pub fn from_report_map(report_map: &[u8]) -> Result<Self> {
        validate_report_map(report_map)?;

        let mut g = Globals {
            usage_page: 0,
            logical_min: 0,
            report_size: 0,
            report_count: 0,
            report_id: 0,
        };
        let mut stack: Vec<Globals> = Vec::new();
        // Local usages as (item size, raw data); resolved against the Usage Page at the Main item.
        let mut usages: Vec<(usize, u32)> = Vec::new();
        let mut usage_min: Option<(usize, u32)> = None;
        let mut uses_report_ids = false;
        let mut bit_pos: BTreeMap<u8, u32> = BTreeMap::new();
        let mut layouts: BTreeMap<u8, ReportLayout> = BTreeMap::new();

        walk_items(report_map, |it| {
            match it.item_type {
                // Main
                0 => {
                    if it.tag == 0x8 {
                        // Input
                        let constant = it.data & 0x01 != 0;
                        let variable = it.data & 0x02 != 0;
                        let relative = it.data & 0x04 != 0;
                        if g.report_size == 0 {
                            // USB HID 1.11 §6.2.2.8: every Main item must clear Local state!
                            usages.clear();
                            usage_min = None;
                            return Ok(());
                        }
                        if g.report_count > MAX_REPORT_BITS {
                            bail!(
                                "HID Report Count {} exceeds {MAX_REPORT_BITS}",
                                g.report_count
                            );
                        }
                        let resolve = |(size, raw): (usize, u32)| {
                            if size == 4 {
                                raw
                            } else {
                                (g.usage_page << 16) | (raw & 0xffff)
                            }
                        };
                        let pos = bit_pos.entry(g.report_id).or_insert(0);
                        let layout = layouts.entry(g.report_id).or_default();
                        for i in 0..g.report_count {
                            let bit_off = *pos;
                            *pos = pos
                                .checked_add(g.report_size)
                                .filter(|p| *p <= MAX_REPORT_BITS)
                                .ok_or_else(|| {
                                    anyhow::anyhow!(
                                        "HID input report exceeds {MAX_REPORT_BITS} bits"
                                    )
                                })?;
                            if constant || !variable || usages.is_empty() {
                                continue;
                            }
                            let idx = (i as usize).min(usages.len() - 1);
                            let usage = resolve(usages[idx]);
                            let field = Field {
                                bit_off,
                                bits: g.report_size,
                                signed: g.logical_min < 0,
                            };
                            if field.bits == 0 || field.bits > 32 {
                                continue;
                            }
                            match usage {
                                USAGE_BUTTON_1..=USAGE_BUTTON_5 => {
                                    let b = (usage - USAGE_BUTTON_1) as usize;
                                    layout.buttons[b].get_or_insert(field);
                                }
                                USAGE_GD_X if relative => {
                                    layout.x.get_or_insert(field);
                                }
                                USAGE_GD_Y if relative => {
                                    layout.y.get_or_insert(field);
                                }
                                USAGE_GD_WHEEL if relative => {
                                    layout.wheel.get_or_insert(field);
                                }
                                USAGE_CONSUMER_AC_PAN if relative => {
                                    layout.pan.get_or_insert(field);
                                }
                                _ => {}
                            }
                        }
                    }
                    // Every Main item (Input/Output/Feature/Collection/End Collection) clears Local state.
                    usages.clear();
                    usage_min = None;
                }
                // Global
                1 => match it.tag {
                    0x0 => g.usage_page = it.data & 0xffff,
                    0x1 => g.logical_min = it.signed(),
                    0x7 => g.report_size = it.data,
                    0x8 => {
                        if it.data == 0 || it.data > 0xff {
                            bail!("Invalid HID Report ID {}", it.data);
                        }
                        g.report_id = it.data as u8;
                        uses_report_ids = true;
                    }
                    0x9 => g.report_count = it.data,
                    0xa => {
                        if stack.len() >= MAX_GLOBAL_STACK {
                            bail!("HID Report Map Push stack overflow");
                        }
                        stack.push(g);
                    }
                    0xb => {
                        g = stack
                            .pop()
                            .ok_or_else(|| anyhow::anyhow!("HID Report Map Pop underflow"))?;
                    }
                    _ => {}
                },
                // Local
                2 => match it.tag {
                    0x0 => {
                        if usages.len() < MAX_LOCAL_USAGES {
                            usages.push((it.size, it.data));
                        }
                    }
                    0x1 => usage_min = Some((it.size, it.data)),
                    0x2 => {
                        // Only well-formed ranges (same width class, min <= max, small span) are
                        // expanded; anything else simply maps no pointer fields.
                        if let Some((min_size, min_raw)) = usage_min.take()
                            && (min_size == 4) == (it.size == 4)
                            && min_raw <= it.data
                            && it.data - min_raw < MAX_RANGE_SPAN
                        {
                            for raw in min_raw..=it.data {
                                if usages.len() >= MAX_LOCAL_USAGES {
                                    break;
                                }
                                usages.push((it.size, raw));
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
            Ok(())
        })?;

        layouts.retain(|_, l| !l.is_empty());
        if !layouts.values().any(|l| l.x.is_some() && l.y.is_some()) {
            bail!("HID Report Map declares no relative X/Y pointer input (not a mouse)");
        }
        Ok(Self {
            layouts,
            uses_report_ids,
            buttons: 0,
        })
    }

    /// Translate one HOGP input report notification into a canonical mouse report.
    ///
    /// `report_id` is the ID from the characteristic's Report Reference descriptor; `payload` is the
    /// notification value (without a Report ID prefix, per HOGP). Returns `None` for reports that
    /// carry no pointer fields (they are dropped, never forwarded).
    pub fn translate(
        &mut self,
        report_id: u8,
        payload: &[u8],
    ) -> Option<[u8; CANONICAL_MOUSE_REPORT_LEN]> {
        let key = if self.uses_report_ids { report_id } else { 0 };
        let layout = self.layouts.get(&key)?;

        for (i, f) in layout.buttons.iter().enumerate() {
            if let Some(f) = f {
                if f.extract(payload) != 0 {
                    self.buttons |= 1 << i;
                } else {
                    self.buttons &= !(1 << i);
                }
            }
        }
        let axis =
            |f: &Option<Field>, lim: i32| f.map_or(0, |f| f.extract(payload).clamp(-lim, lim));
        let x = axis(&layout.x, 32767) as i16;
        let y = axis(&layout.y, 32767) as i16;
        let wheel = axis(&layout.wheel, 127) as i8;
        let pan = axis(&layout.pan, 127) as i8;

        let [xl, xh] = x.to_le_bytes();
        let [yl, yh] = y.to_le_bytes();
        Some([self.buttons, xl, xh, yl, yh, wheel as u8, pan as u8])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Typical BLE mouse: Report ID 2, 5 buttons, 12-bit X/Y, 8-bit wheel and AC Pan.
    #[rustfmt::skip]
    const LOGI_STYLE_MOUSE: &[u8] = &[
        0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xa1, 0x00,
        0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00, 0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02,
        0x95, 0x01, 0x75, 0x03, 0x81, 0x01,
        0x05, 0x01, 0x16, 0x01, 0xf8, 0x26, 0xff, 0x07, 0x75, 0x0c, 0x95, 0x02, 0x09, 0x30, 0x09, 0x31, 0x81, 0x06,
        0x15, 0x81, 0x25, 0x7f, 0x75, 0x08, 0x95, 0x01, 0x09, 0x38, 0x81, 0x06,
        0x05, 0x0c, 0x0a, 0x38, 0x02, 0x95, 0x01, 0x81, 0x06,
        0xc0, 0xc0,
    ];

    fn pack_logi(buttons: u8, x: i16, y: i16, wheel: i8, pan: i8) -> Vec<u8> {
        let xy = ((x as u32) & 0xfff) | (((y as u32) & 0xfff) << 12);
        vec![
            buttons,
            xy as u8,
            (xy >> 8) as u8,
            (xy >> 16) as u8,
            wheel as u8,
            pan as u8,
        ]
    }

    #[test]
    fn canonical_map_is_structurally_valid_and_is_a_mouse() {
        validate_report_map(CANONICAL_MOUSE_REPORT_MAP).unwrap();
        let mut t = MouseTranslator::from_report_map(CANONICAL_MOUSE_REPORT_MAP).unwrap();
        // Round-trip: canonical in -> canonical out.
        let report = [0x05, 0x34, 0x12, 0xfe, 0xff, 0x01, 0xff];
        assert_eq!(t.translate(0, &report), Some(report));
    }

    #[test]
    fn translates_report_id_mouse_with_signed_12bit_axes() {
        let mut t = MouseTranslator::from_report_map(LOGI_STYLE_MOUSE).unwrap();
        let out = t
            .translate(2, &pack_logi(0b0_0101, -5, 300, -1, 2))
            .unwrap();
        assert_eq!(out[0], 0b0_0101);
        assert_eq!(i16::from_le_bytes([out[1], out[2]]), -5);
        assert_eq!(i16::from_le_bytes([out[3], out[4]]), 300);
        assert_eq!(out[5] as i8, -1);
        assert_eq!(out[6] as i8, 2);
        // Reports for other IDs are dropped.
        assert_eq!(t.translate(3, &pack_logi(1, 1, 1, 0, 0)), None);
    }

    #[test]
    fn keyboard_collection_in_a_mouse_never_reaches_output() {
        // Mouse report (ID 1) plus a full keyboard report (ID 2).
        let mut map = vec![
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
            0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05,
            0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08,
            0x95, 0x02, 0x81, 0x06, 0xc0,
        ];
        map.extend_from_slice(&[
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x85, 0x02, 0x05, 0x07, 0x19, 0x00, 0x29, 0xff,
            0x15, 0x00, 0x26, 0xff, 0x00, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xc0,
        ]);
        let mut t = MouseTranslator::from_report_map(&map).unwrap();
        assert_eq!(t.translate(2, &[0x04, 0x05, 0x06, 0, 0, 0]), None);
        let out = t.translate(1, &[0b011, 2, 0xfe]).unwrap();
        assert_eq!(out, [0b011, 2, 0, 0xfe, 0xff, 0, 0]);
    }

    #[test]
    fn extended_and_cross_page_ranges_cannot_map_to_anything_but_pointer_fields() {
        // A "mouse" whose only extra input is a 4-byte cross-page Usage Min/Max range. Whatever the
        // kernel would make of it, the translator never emits it: output stays canonical mouse.
        let mut map = vec![
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f,
            0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
        ];
        map.extend_from_slice(&[0x1b, 0xff, 0xff, 0x06, 0x00, 0x2b, 0x00, 0x00, 0x09, 0x00]);
        map.extend_from_slice(&[
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x96, 0x00, 0x01, 0x81, 0x02, 0xc0,
        ]);
        let mut t = MouseTranslator::from_report_map(&map).unwrap();
        let mut payload = vec![3u8, 4u8];
        payload.extend_from_slice(&[0xff; 32]);
        let out = t.translate(0, &payload).unwrap();
        assert_eq!(out, [0, 3, 0, 4, 0, 0, 0]);
    }

    #[test]
    fn rejects_descriptors_without_relative_pointer() {
        // Keyboard only.
        let kbd = [
            0x05, 0x01, 0x09, 0x06, 0xa1, 0x01, 0x05, 0x07, 0x19, 0x00, 0x29, 0x65, 0x15, 0x00,
            0x25, 0x65, 0x75, 0x08, 0x95, 0x06, 0x81, 0x00, 0xc0,
        ];
        assert!(MouseTranslator::from_report_map(&kbd).is_err());
        // Absolute X/Y (tablet) is not a relative mouse.
        let abs = [
            0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00, 0x26, 0xff, 0x7f, 0x75, 0x10, 0x95,
            0x02, 0x81, 0x02,
        ];
        assert!(MouseTranslator::from_report_map(&abs).is_err());
    }

    #[test]
    fn button_state_persists_across_reports_without_buttons() {
        // Buttons in report 1, motion in report 2.
        let map = [
            0x05, 0x01, 0x09, 0x02, 0xa1, 0x01, 0x85, 0x01, 0x05, 0x09, 0x19, 0x01, 0x29, 0x02,
            0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95, 0x02, 0x81, 0x02, 0x95, 0x06, 0x81, 0x01,
            0x85, 0x02, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81, 0x25, 0x7f, 0x75, 0x08,
            0x95, 0x02, 0x81, 0x06, 0xc0,
        ];
        let mut t = MouseTranslator::from_report_map(&map).unwrap();
        assert_eq!(t.translate(1, &[0b10]).unwrap()[0], 0b10);
        let out = t.translate(2, &[1, 1]).unwrap();
        assert_eq!(out, [0b10, 1, 0, 1, 0, 0, 0]);
    }

    #[test]
    fn short_and_hostile_payloads_do_not_panic() {
        let mut t = MouseTranslator::from_report_map(LOGI_STYLE_MOUSE).unwrap();
        assert_eq!(t.translate(2, &[]), Some([0; 7]));
        assert!(t.translate(2, &[0xff; 4096]).is_some());
    }

    #[test]
    fn structural_validation() {
        assert!(validate_report_map(&[]).is_err());
        assert!(validate_report_map(&[0x05, 0x01, 0x06, 0x43]).is_err()); // truncated 2-byte item
        assert!(validate_report_map(&[0xfe, 0x05, 0x00, 0x01]).is_err()); // truncated long item
        assert!(validate_report_map(&[0x07, 0x07, 0x00, 0x01, 0x00]).is_err()); // >16-bit usage page
        assert!(validate_report_map(&[0xb4]).is_err()); // Pop underflow
        assert!(validate_report_map(&[0xa4; 17]).is_err()); // Push overflow
        assert!(MouseTranslator::from_report_map(&[0x85, 0x00]).is_err()); // Report ID 0
        // Huge Report Count with zero-size fields must be rejected, not iterated.
        let huge = [
            0x09, 0x30, 0x75, 0x00, 0x97, 0xff, 0xff, 0xff, 0xff, 0x81, 0x06,
        ];
        assert!(MouseTranslator::from_report_map(&huge).is_err());
        assert_eq!(report_map_sha256(CANONICAL_MOUSE_REPORT_MAP).len(), 64);
    }
}
