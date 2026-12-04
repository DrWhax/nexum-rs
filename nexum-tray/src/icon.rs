//! Procedurally rendered 32x32 ARGB32 shield + Bluetooth rune tray icons (no external PNGs).

use ksni::Icon;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayBadge {
    /// `nexum-bt` running with allowlist locked & firewall protecting `bluetooth.ko`
    Protected,
    /// Temporary pairing window OPEN
    PairingOpen,
    /// `nexum-ble` kernel-free pure-Rust BLE mode active
    KernelFreeBle,
    /// `nexum-bthost` kernel-free Classic audio + BLE HID host active
    BtHost,
    /// No Rust Bluetooth daemon currently running
    Offline,
    /// Bluetooth stack state unknown or transitioning (query failed / activating / deactivating)
    Unknown,
}

pub fn render_tray_icon(badge: TrayBadge) -> Icon {
    const W: i32 = 32;
    const H: i32 = 32;

    let (fill_r, fill_g, fill_b) = match badge {
        TrayBadge::Protected => (34u8, 197u8, 94u8),      // Emerald green
        TrayBadge::PairingOpen => (245u8, 158u8, 11u8),   // Warm amber
        TrayBadge::KernelFreeBle => (56u8, 189u8, 248u8), // Sky cyan
        TrayBadge::BtHost => (167u8, 139u8, 250u8),       // Violet
        TrayBadge::Offline => (148u8, 163u8, 184u8),      // Slate gray
        TrayBadge::Unknown => (250u8, 204u8, 21u8),       // Yellow
    };

    let mut data = vec![0u8; (W * H * 4) as usize];

    for y in 0..H {
        for x in 0..W {
            // Rounded shield silhouette
            let nx = (x as f32 - 15.5) / 13.0;
            let ny = (y as f32 - 15.5) / 13.5;

            let in_shield = if ny < 0.1 {
                nx.abs() <= 0.92 && ny >= -0.92
            } else {
                let taper = (1.0 - ((ny - 0.1) / 0.92).powf(1.55)).max(0.0);
                nx.abs() <= 0.92 * taper && ny <= 0.96
            };

            if !in_shield {
                continue;
            }

            // Crisp dark border around shield edge
            let on_border = if ny < 0.1 {
                nx.abs() > 0.78 || ny < -0.78
            } else {
                let taper = (1.0 - ((ny - 0.1) / 0.92).powf(1.55)).max(0.0);
                nx.abs() > 0.78 * taper || ny > 0.84
            };

            let (a, r, g, b) = if is_bt_rune(x, y) {
                (255u8, 255u8, 255u8, 255u8)
            } else if on_border {
                (255u8, fill_r / 2, fill_g / 2, fill_b / 2)
            } else {
                (245u8, fill_r, fill_g, fill_b)
            };

            let idx = ((y * W + x) * 4) as usize;
            // ksni expects ARGB32 in network byte order (big-endian: A, R, G, B)
            data[idx] = a;
            data[idx + 1] = r;
            data[idx + 2] = g;
            data[idx + 3] = b;
        }
    }

    Icon {
        width: W,
        height: H,
        data,
    }
}

/// Simple crisp pixel Bluetooth rune centered inside the shield.
fn is_bt_rune(x: i32, y: i32) -> bool {
    // Vertical spine at x = 15..=16, y = 7..=24
    if (x == 15 || x == 16) && (7..=24).contains(&y) {
        return true;
    }
    // Upper-right diagonal (16,7) -> (21,12) -> (16,16)
    let dx = x - 16;
    if dx >= 0 && dx <= 5 {
        let up_top = 7 + dx;
        let up_bot = 16 - dx;
        let lo_top = 15 + dx;
        let lo_bot = 24 - dx;
        if (y - up_top).abs() <= 1 && y <= 12 {
            return true;
        }
        if (y - up_bot).abs() <= 1 && y >= 11 && y <= 16 {
            return true;
        }
        if (y - lo_top).abs() <= 1 && y >= 15 && y <= 20 {
            return true;
        }
        if (y - lo_bot).abs() <= 1 && y >= 19 && y <= 24 {
            return true;
        }
    }
    // Left crossing tails (11,11) -> (15,15) and (11,20) -> (15,16)
    if (11..=15).contains(&x) {
        let d = 15 - x;
        if (y - (15 - d)).abs() <= 1 || (y - (16 + d)).abs() <= 1 {
            return true;
        }
    }
    false
}
