//! HID Report Map security validator and SHA-256 pinning (anti-BadUSB-over-BLE).
//!
//! Parses standard USB/BLE HID Report Descriptors (Device Class Definition for HID 1.11)
//! and rejects any peripheral claiming to be a mouse that tries to declare Keyboard/Keypad
//! or System Power/Sleep usages into Linux `/dev/uhid`.

use anyhow::{Result, bail};
use sha2::{Digest, Sha256};

const USAGE_PAGE_GENERIC_DESKTOP: u32 = 0x01;
const USAGE_PAGE_KEYBOARD: u32 = 0x07;

const USAGE_GD_KEYBOARD: u32 = 0x06;
const USAGE_GD_KEYPAD: u32 = 0x07;
const USAGE_GD_SYSTEM_CONTROL_START: u32 = 0x80;
const USAGE_GD_SYSTEM_CONTROL_END: u32 = 0x83;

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

/// Strictly parse and validate a HID Report Map.
///
/// When `mouse_only` is true, rejects any descriptor declaring:
/// - Usage Page `0x07` (Keyboard/Keypad)
/// - Generic Desktop (`0x01`) Keyboard (`0x06`), Keypad (`0x07`), or System Control (`0x80..=0x83`)
///
/// Always validates structural item framing (no truncated short/long items).
pub fn validate_report_map(report_map: &[u8], mouse_only: bool) -> Result<()> {
    if report_map.is_empty() || report_map.len() > 4096 {
        bail!(
            "Invalid HID Report Map length {} (must be 1..=4096)",
            report_map.len()
        );
    }

    let mut off = 0usize;
    let mut usage_page: u32 = 0;
    let mut page_stack: Vec<u32> = Vec::new();
    let mut local_min: Option<(u32, u32)> = None;
    let mut local_max: Option<(u32, u32)> = None;

    let check_range = |min_opt: Option<(u32, u32)>, max_opt: Option<(u32, u32)>| -> Result<()> {
        if !mouse_only {
            return Ok(());
        }
        if let (Some((pmin, umin)), Some((pmax, umax))) = (min_opt, max_opt) {
            if pmin == USAGE_PAGE_KEYBOARD || pmax == USAGE_PAGE_KEYBOARD {
                bail!("Blocked HID Report Map: Usage Min..Max spans Keyboard/Keypad page (0x07)");
            }
            if pmin == USAGE_PAGE_GENERIC_DESKTOP && pmax == USAGE_PAGE_GENERIC_DESKTOP && umin <= umax {
                let spans_kbd = umin <= USAGE_GD_KEYPAD && umax >= USAGE_GD_KEYBOARD;
                let spans_sys = umin <= USAGE_GD_SYSTEM_CONTROL_END && umax >= USAGE_GD_SYSTEM_CONTROL_START;
                if spans_kbd || spans_sys {
                    bail!(
                        "Blocked HID Report Map: Generic Desktop Usage Min..Max (0x{umin:02x}..=0x{umax:02x}) overlaps forbidden Keyboard/System Control usages while --mouse-only is active"
                    );
                }
            }
        }
        Ok(())
    };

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

        // Short item: bits 0..2 = bSize (0->0, 1->1, 2->2, 3->4), bits 2..4 = bType, bits 4..8 = bTag
        let size = match prefix & 0x03 {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 4,
            _ => unreachable!(),
        };
        let item_type = (prefix >> 2) & 0x03; // 0=Main, 1=Global, 2=Local
        let tag = (prefix >> 4) & 0x0f;

        if off + size > report_map.len() {
            bail!(
                "Truncated HID short item at offset {} (need {size} bytes, have {})",
                off - 1,
                report_map.len() - off
            );
        }

        let val = match size {
            0 => 0u32,
            1 => report_map[off] as u32,
            2 => u16::from_le_bytes([report_map[off], report_map[off + 1]]) as u32,
            4 => u32::from_le_bytes([
                report_map[off],
                report_map[off + 1],
                report_map[off + 2],
                report_map[off + 3],
            ]),
            _ => unreachable!(),
        };
        off += size;

        match item_type {
            // Main items commit & clear Local state (Usage Minimum / Usage Maximum)
            0 => {
                check_range(local_min, local_max)?;
                local_min = None;
                local_max = None;
            }
            // Global items
            1 => match tag {
                // Usage Page
                0x00 => {
                    if val > 0xffff {
                        bail!(
                            "Blocked HID Report Map: invalid >16-bit Global Usage Page 0x{val:08x} (truncation bypass defense)"
                        );
                    }
                    usage_page = val;
                    if mouse_only && usage_page == USAGE_PAGE_KEYBOARD {
                        bail!(
                            "Blocked HID Report Map: declares Keyboard/Keypad Usage Page (0x07) while --mouse-only is active"
                        );
                    }
                }
                // Push
                0x0a => {
                    if page_stack.len() >= 16 {
                        bail!("HID Report Map Push stack overflow");
                    }
                    page_stack.push(usage_page);
                }
                // Pop
                0x0b => {
                    usage_page = page_stack
                        .pop()
                        .ok_or_else(|| anyhow::anyhow!("HID Report Map Pop underflow"))?;
                }
                _ => {}
            },
            // Local items (Usage, Usage Minimum, Usage Maximum)
            2 => {
                if matches!(tag, 0x00 | 0x01 | 0x02) && mouse_only {
                    // 4-byte extended usage encodes [usage_page: high 16, usage_id: low 16]
                    let (eff_page, eff_usage) = if size == 4 {
                        (val >> 16, val & 0xffff)
                    } else {
                        (usage_page, val)
                    };
                    if eff_page == USAGE_PAGE_KEYBOARD {
                        bail!(
                            "Blocked HID Report Map: declares Keyboard/Keypad extended usage (0x07:{eff_usage:#x}) while --mouse-only is active"
                        );
                    }
                    if eff_page == USAGE_PAGE_GENERIC_DESKTOP
                        && (eff_usage == USAGE_GD_KEYBOARD
                            || eff_usage == USAGE_GD_KEYPAD
                            || (USAGE_GD_SYSTEM_CONTROL_START..=USAGE_GD_SYSTEM_CONTROL_END)
                                .contains(&eff_usage))
                    {
                        bail!(
                            "Blocked HID Report Map: declares forbidden Generic Desktop usage 0x{eff_usage:02x} (keyboard/system control) while --mouse-only is active"
                        );
                    }
                    if tag == 0x01 {
                        local_min = Some((eff_page, eff_usage));
                        check_range(local_min, local_max)?;
                    } else if tag == 0x02 {
                        local_max = Some((eff_page, eff_usage));
                        check_range(local_min, local_max)?;
                    }
                }
            }
            _ => {}
        }
    }

    check_range(local_min, local_max)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_mouse_consumer_and_logitech_hidpp_report_map() {
        // Generic Desktop (0x01) -> Mouse (0x02) + Button (0x09) + Consumer (0x0C) + Vendor (0xFF43)
        let mouse_map: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xa1, 0x01, // Collection (Application)
            0x09, 0x01, //   Usage (Pointer)
            0x05, 0x09, //   Usage Page (Button)
            0x19, 0x01, //   Usage Min (1)
            0x29, 0x05, //   Usage Max (5)
            0xc0,       // End Collection
            0x05, 0x0c, // Usage Page (Consumer)
            0x09, 0x01, // Usage (Consumer Control)
            0x06, 0x43, 0xff, // Usage Page (Vendor 0xFF43 - Logitech HID++)
            0x09, 0x01, // Usage (Vendor 1)
        ];
        assert!(validate_report_map(mouse_map, true).is_ok());
        assert_eq!(report_map_sha256(mouse_map).len(), 64);
    }

    #[test]
    fn blocks_keyboard_injection_in_mouse_only_mode() {
        // Composite mouse + sneaky Keyboard (Usage Page 0x07)
        let bad_keyboard_page: &[u8] = &[
            0x05, 0x01, 0x09, 0x02, // Mouse
            0x05, 0x07, // Usage Page (Keyboard/Keypad) -> MUST BLOCK
            0x19, 0x00, 0x29, 0x65,
        ];
        assert!(validate_report_map(bad_keyboard_page, true).is_err());
        // Allowed only if explicitly opted out of mouse_only
        assert!(validate_report_map(bad_keyboard_page, false).is_ok());

        // Generic Desktop -> Keyboard (0x01 / 0x06)
        let bad_gd_kbd: &[u8] = &[0x05, 0x01, 0x09, 0x06];
        assert!(validate_report_map(bad_gd_kbd, true).is_err());

        // Extended 4-byte usage sneaking Keyboard page (0x0007_0004 = 'a')
        let bad_ext: &[u8] = &[0x05, 0x01, 0x0b, 0x04, 0x00, 0x07, 0x00];
        assert!(validate_report_map(bad_ext, true).is_err());

        // Sneaky Generic Desktop Usage Min (0x01) .. Usage Max (0x08) spanning Keyboard (0x06) & Keypad (0x07)
        let bad_range_kbd: &[u8] = &[0x05, 0x01, 0x19, 0x01, 0x29, 0x08, 0x81, 0x00];
        assert!(validate_report_map(bad_range_kbd, true).is_err());

        // Sneaky Generic Desktop Usage Min (0x70) .. Usage Max (0x90) spanning System Control (0x80..=0x83)
        let bad_range_sys: &[u8] = &[0x05, 0x01, 0x19, 0x70, 0x29, 0x90, 0x81, 0x00];
        assert!(validate_report_map(bad_range_sys, true).is_err());
    }

    #[test]
    fn blocks_truncated_hid_report_map() {
        let trunc: &[u8] = &[0x05, 0x01, 0x06, 0x43]; // 2-byte Usage Page missing 2nd byte
        assert!(validate_report_map(trunc, false).is_err());
        // 4-byte Global Usage Page `0x0001_0007` MUST be blocked (Linux hid-core truncates to 16 bits = Keyboard!)
        let trunc_bypass = [0x07, 0x07, 0x00, 0x01, 0x00, 0x09, 0x04, 0x81, 0x02];
        assert!(validate_report_map(&trunc_bypass, true).is_err());
        assert!(validate_report_map(&trunc_bypass, false).is_err());
    }
}
