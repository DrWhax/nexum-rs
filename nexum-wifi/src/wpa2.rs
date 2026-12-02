//! Pure-Rust WPA2-PSK & WPA3-SAE (IEEE 802.11i / 802.11-2020 RSN CCMP-128 + 802.11w PMF)
//! 4-Way Handshake cryptography and state machine.
//!
//! Security-hardened implementation:
//! - WPA2-PSK: PBKDF2-HMAC-SHA1 (4096 rounds) -> PRF-384 -> HMAC-SHA1-128 EAPOL-Key MIC (`key_ver=2`)
//! - WPA3-SAE: Dragonfly P-256 PMK -> KDF-SHA256-384 -> AES-128-CMAC EAPOL-Key MIC (`key_ver=0`) + 802.11w PMF
//! - RFC 3394 AES-128-Key-Unwrap with constant-time IV verification (`subtle::ConstantTimeEq`)
//! - KRACK (CVE-2017-13077 / 13078 / 13080) defenses: strict monotonic replay counters, single PTK install,
//!   GTK reinstallation guard, M1->M3 ANonce binding, post-install encrypted EAPOL enforcement
//! - Downgrade protection: verifies M3 decrypted AP RSN IE matches Beacon/Probe Response RSN IE
//! - Automatic secret key zeroization (`zeroize::ZeroizeOnDrop`) on all master/session keys & temp buffers

use crate::wpa3_sae::kdf_sha256;
use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit};
use anyhow::{Result, bail};
use cmac::Cmac;
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type HmacSha1 = Hmac<Sha1>;
type Aes128Cmac = Cmac<Aes128>;

pub const ETHERTYPE_EAPOL: u16 = 0x888e;

// Standard WPA2-PSK CCMP-128 RSN Information Element (20-byte body, plus [0x30, 0x14] header)
pub const WPA2_PSK_CCMP_RSN_IE: [u8; 22] = [
    0x30, 0x14, // Element ID = 48 (RSN), Length = 20
    0x01, 0x00, // Version = 1
    0x00, 0x0f, 0xac, 0x04, // Group Cipher: CCMP-128
    0x01, 0x00, // Pairwise Cipher Count = 1
    0x00, 0x0f, 0xac, 0x04, // Pairwise Cipher: CCMP-128
    0x01, 0x00, // AKM Suite Count = 1
    0x00, 0x0f, 0xac, 0x02, // AKM: PSK (WPA2-Personal)
    0x00, 0x00, // RSN Capabilities
];

// WPA2-PSK CCMP-128 + 802.11w PMF Capable (MFPC + BIP-CMAC-128) RSN IE (28 bytes)
pub const WPA2_PSK_PMF_RSN_IE: [u8; 28] = [
    0x30, 0x1a, // Element ID = 48 (RSN), Length = 26
    0x01, 0x00, // Version = 1
    0x00, 0x0f, 0xac, 0x04, // Group Data Cipher: CCMP-128
    0x01, 0x00, // Pairwise Cipher Count = 1
    0x00, 0x0f, 0xac, 0x04, // Pairwise Cipher: CCMP-128
    0x01, 0x00, // AKM Suite Count = 1
    0x00, 0x0f, 0xac, 0x02, // AKM: PSK (WPA2-Personal)
    0x80, 0x00, // RSN Capabilities: MFPC (bit 7) — 802.11w PMF enabled
    0x00, 0x00, // PMKID Count = 0
    0x00, 0x0f, 0xac, 0x06, // Group Management Cipher: BIP-CMAC-128
];

// WPA2-PSK-SHA256 (AKM 6) CCMP-128 + 802.11w PMF Required (MFPR|MFPC + BIP-CMAC-128) RSN IE (28 bytes)
pub const WPA2_PSK_SHA256_PMF_RSN_IE: [u8; 28] = [
    0x30, 0x1a, // Element ID = 48 (RSN), Length = 26
    0x01, 0x00, // Version = 1
    0x00, 0x0f, 0xac, 0x04, // Group Data Cipher: CCMP-128
    0x01, 0x00, // Pairwise Cipher Count = 1
    0x00, 0x0f, 0xac, 0x04, // Pairwise Cipher: CCMP-128
    0x01, 0x00, // AKM Suite Count = 1
    0x00, 0x0f, 0xac, 0x06, // AKM: PSK-SHA256 (WPA2-Personal + 802.11w)
    0xc0, 0x00, // RSN Capabilities: MFPR | MFPC
    0x00, 0x00, // PMKID Count = 0
    0x00, 0x0f, 0xac, 0x06, // Group Management Cipher: BIP-CMAC-128
];

// Standard WPA3-SAE CCMP-128 + 802.11w PMF (MFPR|MFPC + BIP-CMAC-128) RSN Information Element (28 bytes)
pub const WPA3_SAE_CCMP_RSN_IE: [u8; 28] = [
    0x30, 0x1a, // Element ID = 48 (RSN), Length = 26
    0x01, 0x00, // Version = 1
    0x00, 0x0f, 0xac, 0x04, // Group Data Cipher: CCMP-128
    0x01, 0x00, // Pairwise Cipher Count = 1
    0x00, 0x0f, 0xac, 0x04, // Pairwise Cipher: CCMP-128
    0x01, 0x00, // AKM Suite Count = 1
    0x00, 0x0f, 0xac, 0x08, // AKM: SAE (WPA3-Personal)
    0xc0, 0x00, // RSN Capabilities: MFPR (bit 6) | MFPC (bit 7) — 802.11w PMF mandatory
    0x00, 0x00, // PMKID Count = 0
    0x00, 0x0f, 0xac, 0x06, // Group Management Cipher: BIP-CMAC-128
];

const KEY_INFO_VERSION_MASK: u16 = 0x0007;
const KEY_INFO_PAIRWISE: u16 = 1 << 3;
const KEY_INFO_INSTALL: u16 = 1 << 6;
const KEY_INFO_ACK: u16 = 1 << 7;
const KEY_INFO_MIC: u16 = 1 << 8;
const KEY_INFO_SECURE: u16 = 1 << 9;
const KEY_INFO_ERROR: u16 = 1 << 10;
const KEY_INFO_REQUEST: u16 = 1 << 11;
const KEY_INFO_ENC_KEY_DATA: u16 = 1 << 12;
const KEY_INFO_SMK: u16 = 1 << 13;

const MAX_KEY_WRAP_BYTES: usize = 1024;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ptk {
    pub kck: [u8; 16],
    pub kek: [u8; 16],
    pub tk: [u8; 16],
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Gtk {
    #[zeroize(skip)]
    pub key_id: u8,
    pub key: [u8; 16],
    /// Authenticated 48-bit GTK Receive Sequence Counter (`Key RSC`, EAPOL-Key bytes `65..71`)
    /// used to seed the software CCMP replay window (IEEE 802.11i §12.7.6.4).
    #[zeroize(skip)]
    pub rsc: u64,
}

pub enum EapolAction {
    /// Send EAPOL-Key Message 2 back to the AP.
    SendM2(Vec<u8>),
    /// Send EAPOL-Key Message 4 and install PTK + optional GTK into hardware AES-CCMP (first time only).
    SendM4AndInstall {
        m4: Vec<u8>,
        tk: Zeroizing<[u8; 16]>,
        gtk: Option<Gtk>,
    },
    /// Send Group Key Handshake Message 2 and rotate GTK.
    SendGroupM2AndInstall {
        m2: Vec<u8>,
        gtk: Gtk,
    },
    /// Send Group Key Handshake Message 2 without reinstalling an already-installed GTK (KRACK guard).
    SendGroupM2Only(Vec<u8>),
    /// Ignored / duplicate / invalid state frame.
    Ignore,
}

/// Returns `true` if `passphrase` is either a valid WPA2-PSK ASCII passphrase (8..=63 bytes)
/// or a 64-hex-character raw 256-bit PMK (IEEE 802.11i).
pub fn is_valid_wpa2_passphrase_or_psk(passphrase: &str) -> bool {
    let bytes = passphrase.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    (8..=63).contains(&bytes.len()) && bytes.iter().all(|&b| (0x20..=0x7e).contains(&b))
}

/// Derive 32-byte WPA2-PSK Pairwise Master Key:
/// - If `passphrase` is 64 ASCII hex digits, decode it directly as a raw 256-bit PMK (IEEE 802.11i).
/// - Otherwise run `PBKDF2-HMAC-SHA1` (4096 iterations).
pub fn derive_pmk(passphrase: &str, ssid: &str) -> [u8; 32] {
    let mut pmk = [0u8; 32];
    let bytes = passphrase.as_bytes();
    if bytes.len() == 64 && bytes.iter().all(|b| b.is_ascii_hexdigit()) {
        for (i, chunk) in bytes.chunks_exact(2).enumerate() {
            let s = std::str::from_utf8(chunk).unwrap_or("00");
            pmk[i] = u8::from_str_radix(s, 16).unwrap_or(0);
        }
        return pmk;
    }
    pbkdf2::pbkdf2_hmac::<Sha1>(bytes, ssid.as_bytes(), 4096, &mut pmk);
    pmk
}

/// Derive WPA2-PSK CCMP-128 PTK (48 bytes = KCK[16] || KEK[16] || TK[16]) using IEEE 802.11i PRF-384.
pub fn derive_ptk(
    pmk: &[u8; 32],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Ptk {
    let mut data = Vec::with_capacity(76);
    if aa < spa {
        data.extend_from_slice(aa);
        data.extend_from_slice(spa);
    } else {
        data.extend_from_slice(spa);
        data.extend_from_slice(aa);
    }
    if anonce < snonce {
        data.extend_from_slice(anonce);
        data.extend_from_slice(snonce);
    } else {
        data.extend_from_slice(snonce);
        data.extend_from_slice(anonce);
    }

    let label = b"Pairwise key expansion";
    let mut out = [0u8; 60];
    for i in 0u8..3 {
        let mut mac = <HmacSha1 as Mac>::new_from_slice(pmk).expect("HMAC accepts 32-byte key");
        mac.update(label);
        mac.update(&[0u8]);
        mac.update(&data);
        mac.update(&[i]);
        let block = mac.finalize().into_bytes();
        out[i as usize * 20..(i as usize + 1) * 20].copy_from_slice(&block);
    }

    let mut kck = [0u8; 16];
    let mut kek = [0u8; 16];
    let mut tk = [0u8; 16];
    kck.copy_from_slice(&out[0..16]);
    kek.copy_from_slice(&out[16..32]);
    tk.copy_from_slice(&out[32..48]);
    out.zeroize();
    Ptk { kck, kek, tk }
}

/// Derive WPA3-SAE CCMP-128 PTK (48 bytes = KCK[16] || KEK[16] || TK[16]) using IEEE 802.11 KDF-SHA256-384.
pub fn derive_ptk_sha256(
    pmk: &[u8; 32],
    aa: &[u8; 6],
    spa: &[u8; 6],
    anonce: &[u8; 32],
    snonce: &[u8; 32],
) -> Ptk {
    let mut data = Vec::with_capacity(76);
    if aa < spa {
        data.extend_from_slice(aa);
        data.extend_from_slice(spa);
    } else {
        data.extend_from_slice(spa);
        data.extend_from_slice(aa);
    }
    if anonce < snonce {
        data.extend_from_slice(anonce);
        data.extend_from_slice(snonce);
    } else {
        data.extend_from_slice(snonce);
        data.extend_from_slice(anonce);
    }

    let mut out = kdf_sha256(pmk, b"Pairwise key expansion", &data, 384);
    let mut kck = [0u8; 16];
    let mut kek = [0u8; 16];
    let mut tk = [0u8; 16];
    kck.copy_from_slice(&out[0..16]);
    kek.copy_from_slice(&out[16..32]);
    tk.copy_from_slice(&out[32..48]);
    out.zeroize();
    Ptk { kck, kek, tk }
}

/// Compute 16-byte WPA3-SAE EAPOL-Key MIC (`AES-128-CMAC`, RFC 4493 / IEEE 802.11-2020 AKM 8).
pub fn eapol_mic_aes_cmac(kck: &[u8; 16], eapol_frame: &[u8]) -> [u8; 16] {
    let mut mac = <Aes128Cmac as Mac>::new_from_slice(kck).expect("AES-128-CMAC accepts 16-byte key");
    mac.update(eapol_frame);
    mac.finalize().into_bytes().into()
}

/// Compute 16-byte WPA2 EAPOL-Key MIC (`HMAC-SHA1-128`, truncated to first 16 bytes).
pub fn eapol_mic_hmac_sha1(kck: &[u8; 16], eapol_frame: &[u8]) -> [u8; 16] {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(kck).expect("HMAC accepts 16-byte key");
    mac.update(eapol_frame);
    let digest = mac.finalize().into_bytes();
    let mut mic = [0u8; 16];
    mic.copy_from_slice(&digest[..16]);
    mic
}

/// RFC 3394 AES-128 Key Unwrap (NIST SP 800-38F) with constant-time IV check and zeroization.
pub fn aes_key_unwrap(kek: &[u8; 16], wrapped: &[u8]) -> Result<Vec<u8>> {
    if wrapped.len() < 24 || wrapped.len() > MAX_KEY_WRAP_BYTES || !wrapped.len().is_multiple_of(8) {
        bail!(
            "Invalid AES Key Wrap ciphertext length ({} bytes; must be 24..={MAX_KEY_WRAP_BYTES} and multiple of 8)",
            wrapped.len()
        );
    }
    let n = (wrapped.len() / 8) - 1;
    let mut a = u64::from_be_bytes(wrapped[0..8].try_into().unwrap());
    let mut r: Vec<u64> = (0..n)
        .map(|i| u64::from_be_bytes(wrapped[(i + 1) * 8..(i + 2) * 8].try_into().unwrap()))
        .collect();

    let cipher = Aes128::new_from_slice(kek).expect("16-byte AES-128 key");
    let mut block = [0u8; 16];
    for j in (0..6u64).rev() {
        for i in (1..=n).rev() {
            let t = (n as u64) * j + (i as u64);
            block[0..8].copy_from_slice(&(a ^ t).to_be_bytes());
            block[8..16].copy_from_slice(&r[i - 1].to_be_bytes());
            cipher.decrypt_block((&mut block).into());
            a = u64::from_be_bytes(block[0..8].try_into().unwrap());
            r[i - 1] = u64::from_be_bytes(block[8..16].try_into().unwrap());
        }
    }
    block.zeroize();

    let expected_iv = 0xA6A6_A6A6_A6A6_A6A6u64.to_be_bytes();
    let got_iv = a.to_be_bytes();
    if !bool::from(got_iv.ct_eq(&expected_iv)) {
        r.zeroize();
        bail!("AES-128 Key Unwrap integrity check (IV=0xA6A6...) FAILED");
    }

    let mut plain = Vec::with_capacity(n * 8);
    for val in &r {
        plain.extend_from_slice(&val.to_be_bytes());
    }
    r.zeroize();
    Ok(plain)
}

/// Parse GTK KDE (`0xdd <len> 00 0f ac 01 <key_id_byte> <reserved> <gtk[16]>`) from unwrapped Key Data.
/// Returns `Err` if a GTK KDE is present with an invalid `key_id == 0` (PTK slot collision).
fn extract_gtk_kde(key_data: &[u8], rsc: u64) -> Result<Option<Gtk>> {
    let mut off = 0usize;
    while off + 2 <= key_data.len() {
        let id = key_data[off];
        let len = key_data[off + 1] as usize;
        if id == 0xdd {
            if len == 0 || off + 2 + len > key_data.len() {
                break;
            }
            let body = &key_data[off + 2..off + 2 + len];
            // OUI 00:0f:ac, Data Type 0x01 (GTK KDE): [00, 0f, ac, 01, key_id_flags, 0x00, gtk(16)]
            if body.len() >= 22 && body[0..4] == [0x00, 0x0f, 0xac, 0x01] {
                let key_id = body[4] & 0x03;
                // IEEE 802.11i: GTK key_id is 1..=3 (0 is reserved for unicast PTK slot)
                if key_id == 0 {
                    bail!("Rejected invalid GTK KDE with key_id=0 (collides with unicast PTK slot)");
                }
                let mut key = [0u8; 16];
                key.copy_from_slice(&body[6..22]);
                return Ok(Some(Gtk { key_id, key, rsc }));
            }
            off += 2 + len;
        } else {
            if off + 2 + len > key_data.len() {
                break;
            }
            off += 2 + len;
        }
    }
    Ok(None)
}

/// Extract the AP's RSN IE (`0x30 <len> <body...>`) from unwrapped M3 Key Data for downgrade verification.
fn extract_rsn_ie(key_data: &[u8]) -> Option<&[u8]> {
    let mut off = 0usize;
    while off + 2 <= key_data.len() {
        let id = key_data[off];
        let len = key_data[off + 1] as usize;
        if id == 0xdd && len == 0 {
            break; // IEEE 802.11 AES Key Wrap padding
        }
        if off + 2 + len > key_data.len() {
            break;
        }
        if id == 0x30 {
            return Some(&key_data[off..off + 2 + len]);
        }
        off += 2 + len;
    }
    None
}

const MAX_PENDING_M1_CANDIDATES: usize = 16;
const MAX_M2_REPLIES_PER_HANDSHAKE: u8 = 12;

pub struct Wpa2Handshake {
    pmk: [u8; 32],
    aa: [u8; 6],
    spa: [u8; 6],
    snonce: [u8; 32],
    /// Up to 16 unauthenticated `(ANonce, PTK)` candidates so a spoofed M1 cannot clobber the real AP's M1.
    pending_m1: Vec<([u8; 32], Ptk)>,
    m2_sent_count: u8,
    ptk: Option<Ptk>,
    rsn_ie: Vec<u8>,
    expected_ap_rsn_ie: Option<Vec<u8>>,
    /// True for AKMs using KDF-SHA256-384 + AES-128-CMAC MIC (WPA3-SAE AKM 8 and WPA2-PSK-SHA256 AKM 6).
    use_sha256_cmac: bool,
    /// Expected EAPOL-Key Descriptor Version (0 for WPA3-SAE, 3 for WPA2-PSK-SHA256, 2 for WPA2-PSK).
    expected_key_ver: u16,
    /// True when 802.11w PMF (MFP) is negotiated (always for WPA3-SAE; enabled for WPA2 when AP supports MFPC/MFPR).
    pmf: bool,
    ptk_installed: bool,
    last_rx_replay: Option<u64>,
    installed_gtk: Option<(u8, [u8; 16])>,
}

impl Drop for Wpa2Handshake {
    fn drop(&mut self) {
        self.pmk.zeroize();
        self.snonce.zeroize();
        self.pending_m1.clear();
        if let Some((_, ref mut g)) = self.installed_gtk {
            g.zeroize();
        }
    }
}

impl Wpa2Handshake {
    pub fn new(
        passphrase: &str,
        ssid: &str,
        aa: [u8; 6],
        spa: [u8; 6],
        ap_rsn_ie: Option<&[u8]>,
    ) -> Self {
        Self::new_with_pmf(passphrase, ssid, aa, spa, ap_rsn_ie, false, false)
    }

    /// Create a WPA2-PSK handshake state machine with optional 802.11w PMF (`use_pmf`) and
    /// AKM 6 PSK-SHA256 (`use_sha256_akm`, `key_ver = 3`, KDF-SHA256 + AES-128-CMAC).
    pub fn new_with_pmf(
        passphrase: &str,
        ssid: &str,
        aa: [u8; 6],
        spa: [u8; 6],
        ap_rsn_ie: Option<&[u8]>,
        use_pmf: bool,
        use_sha256_akm: bool,
    ) -> Self {
        let pmk = derive_pmk(passphrase, ssid);
        let mut snonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut snonce);
        let (rsn_ie, use_sha256_cmac, expected_key_ver, pmf) = if use_sha256_akm {
            (WPA2_PSK_SHA256_PMF_RSN_IE.to_vec(), true, 3u16, true)
        } else if use_pmf {
            (WPA2_PSK_PMF_RSN_IE.to_vec(), false, 2u16, true)
        } else {
            (WPA2_PSK_CCMP_RSN_IE.to_vec(), false, 2u16, false)
        };
        Self {
            pmk,
            aa,
            spa,
            snonce,
            pending_m1: Vec::new(),
            m2_sent_count: 0,
            ptk: None,
            rsn_ie,
            expected_ap_rsn_ie: ap_rsn_ie.filter(|r| !r.is_empty()).map(|r| r.to_vec()),
            use_sha256_cmac,
            expected_key_ver,
            pmf,
            ptk_installed: false,
            last_rx_replay: None,
            installed_gtk: None,
        }
    }

    /// Create a WPA3-SAE 4-Way Handshake state machine from a Dragonfly-derived 32-byte `PMK`
    /// (uses KDF-SHA256-384, AES-128-CMAC EAPOL-Key MIC, and mandatory 802.11w PMF RSN IE).
    pub fn new_sae(
        pmk: [u8; 32],
        aa: [u8; 6],
        spa: [u8; 6],
        ap_rsn_ie: Option<&[u8]>,
    ) -> Self {
        let mut snonce = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut snonce);
        Self {
            pmk,
            aa,
            spa,
            snonce,
            pending_m1: Vec::new(),
            m2_sent_count: 0,
            ptk: None,
            rsn_ie: WPA3_SAE_CCMP_RSN_IE.to_vec(),
            expected_ap_rsn_ie: ap_rsn_ie.filter(|r| !r.is_empty()).map(|r| r.to_vec()),
            use_sha256_cmac: true,
            expected_key_ver: 0,
            pmf: true,
            ptk_installed: false,
            last_rx_replay: None,
            installed_gtk: None,
        }
    }

    pub fn pmf_enabled(&self) -> bool {
        self.pmf
    }

    pub fn rsn_ie(&self) -> &[u8] {
        &self.rsn_ie
    }

    /// Process an incoming EAPOL frame (starting with EAPOL header `[ver, type, len_hi, len_lo]`).
    /// `link_encrypted` MUST reflect whether the containing 802.11 MPDU was hardware-decrypted with CCMP.
    pub fn handle_eapol(&mut self, frame: &[u8], link_encrypted: bool) -> Result<EapolAction> {
        // EAPOL header (4B) + EAPOL-Key body (95B minimum) = 99 bytes
        if frame.len() < 99 {
            return Ok(EapolAction::Ignore);
        }
        // Once PTK is installed, reject any unencrypted EAPOL frame (prevents plaintext injection / KRACK reset)
        if self.ptk_installed && !link_encrypted {
            return Ok(EapolAction::Ignore);
        }
        let eapol_type = frame[1];
        if eapol_type != 3 {
            return Ok(EapolAction::Ignore); // Not EAPOL-Key
        }
        let eapol_body_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
        let total_len = 4 + eapol_body_len;
        if total_len > frame.len() || total_len < 99 {
            bail!("Truncated EAPOL-Key frame (body_len={eapol_body_len}, got {})", frame.len());
        }
        let eapol = &frame[..total_len];

        let desc_type = eapol[4];
        // Strictly enforce IEEE 802.11 RSN descriptor (2); reject legacy WPA1 (254)
        if desc_type != 2 {
            return Ok(EapolAction::Ignore);
        }
        let key_info = u16::from_be_bytes([eapol[5], eapol[6]]);
        if (key_info & (KEY_INFO_ERROR | KEY_INFO_REQUEST | KEY_INFO_SMK)) != 0 {
            return Ok(EapolAction::Ignore);
        }
        let key_len = u16::from_be_bytes([eapol[7], eapol[8]]);
        let key_ver = key_info & KEY_INFO_VERSION_MASK;
        let expected_key_ver = self.expected_key_ver;
        if key_ver != expected_key_ver {
            bail!(
                "Unexpected EAPOL-Key descriptor version {key_ver} (expected {expected_key_ver})"
            );
        }

        let replay = &eapol[9..17];
        let replay_num = u64::from_be_bytes(replay.try_into().unwrap());
        let anonce: [u8; 32] = eapol[17..49].try_into().unwrap();
        let key_rsc = u64::from_le_bytes([
            eapol[65], eapol[66], eapol[67], eapol[68], eapol[69], eapol[70], 0, 0,
        ]);
        let rx_mic = &eapol[81..97];
        let key_data_len = u16::from_be_bytes([eapol[97], eapol[98]]) as usize;
        if 99 + key_data_len > eapol.len() {
            bail!("EAPOL-Key key_data_len overflow");
        }
        let key_data = &eapol[99..99 + key_data_len];

        let is_pairwise = (key_info & KEY_INFO_PAIRWISE) != 0;
        let is_ack = (key_info & KEY_INFO_ACK) != 0;
        let is_mic = (key_info & KEY_INFO_MIC) != 0;
        let is_install = (key_info & KEY_INFO_INSTALL) != 0;
        let is_secure = (key_info & KEY_INFO_SECURE) != 0;
        let is_enc_data = (key_info & KEY_INFO_ENC_KEY_DATA) != 0;

        // Message 1 of 4-Way Handshake: Pairwise + Ack, no MIC/Install/Secure/EncKeyData
        if is_pairwise && is_ack && !is_mic {
            if is_install || is_secure || is_enc_data {
                bail!("Invalid EAPOL M1 flags (install={is_install}, secure={is_secure}, enc={is_enc_data})");
            }
            if key_len != 16 {
                bail!("Unexpected EAPOL M1 key_len={key_len} (expected 16 for AES-CCMP-128)");
            }
            if anonce == [0u8; 32] {
                bail!("Rejected EAPOL M1 with all-zero ANonce");
            }
            // Never allow M1 to overwrite an already-installed PTK or reuse SNonce
            if self.ptk_installed {
                return Ok(EapolAction::Ignore);
            }
            // Cap total M2 replies per handshake so an unauthenticated M1 flood cannot exhaust mgmt_txq
            if self.m2_sent_count >= MAX_M2_REPLIES_PER_HANDSHAKE {
                return Ok(EapolAction::Ignore);
            }
            self.m2_sent_count = self.m2_sent_count.saturating_add(1);
            // Preserve the first M1 candidate (index 0) and up to 15 additional unique ANonces
            // so a post-M1 flood of spoofed M1s can NEVER evict the real AP's M1!
            let kck = if let Some((_, existing_ptk)) = self
                .pending_m1
                .iter()
                .find(|(a, _)| bool::from(a.ct_eq(&anonce)))
            {
                existing_ptk.kck
            } else {
                let ptk = if self.use_sha256_cmac {
                    derive_ptk_sha256(&self.pmk, &self.aa, &self.spa, &anonce, &self.snonce)
                } else {
                    derive_ptk(&self.pmk, &self.aa, &self.spa, &anonce, &self.snonce)
                };
                let kck = ptk.kck;
                if self.pending_m1.len() >= MAX_PENDING_M1_CANDIDATES {
                    // Evict slot 1 (preserving index 0) so an attacker flooding after real M1 cannot evict slot 0
                    self.pending_m1.remove(1);
                }
                self.pending_m1.push((anonce, ptk));
                kck
            };
            let m2 = self.build_eapol_key(
                desc_type,
                key_ver | KEY_INFO_PAIRWISE | KEY_INFO_MIC,
                replay,
                &self.snonce,
                &self.rsn_ie,
                &kck,
            );
            return Ok(EapolAction::SendM2(m2));
        }

        // Message 3 of 4-Way Handshake: Pairwise + Ack + MIC + Secure + Encrypted Key Data
        if is_pairwise && is_ack && is_mic {
            if key_len != 16 {
                bail!("Unexpected EAPOL M3 key_len={key_len} (expected 16 for AES-CCMP-128)");
            }
            if !is_secure || !is_enc_data || !is_install {
                bail!("Invalid EAPOL M3 flags (secure={is_secure}, enc={is_enc_data}, install={is_install})");
            }
            // KRACK CVE-2017-13077: never allow M3 replay or second PTK installation
            if self.ptk_installed {
                return Ok(EapolAction::Ignore);
            }
            if let Some(prev) = self.last_rx_replay
                && replay_num <= prev
            {
                bail!("Replayed EAPOL M3 counter ({replay_num} <= {prev})");
            }
            let Some((_, ptk)) = self
                .pending_m1
                .iter()
                .find(|(a, _)| bool::from(a.ct_eq(&anonce)))
                .cloned()
            else {
                bail!("EAPOL M3 ANonce does not match any received M1 ANonce");
            };
            self.verify_mic(&ptk.kck, eapol, rx_mic)?;

            let mut unwrapped = aes_key_unwrap(&ptk.kek, key_data)?;
            // Downgrade protection (IEEE 802.11i §12.7.6.4): ALWAYS require M3 AP RSN IE to match Beacon RSN IE
            let Some(expected_rsn) = self.expected_ap_rsn_ie.as_deref() else {
                unwrapped.zeroize();
                bail!("Missing Beacon RSN IE for EAPOL M3 downgrade verification");
            };
            let Some(m3_rsn) = extract_rsn_ie(&unwrapped) else {
                unwrapped.zeroize();
                bail!("EAPOL M3 missing AP RSN IE (possible downgrade attack)");
            };
            if m3_rsn != expected_rsn {
                unwrapped.zeroize();
                bail!("EAPOL M3 RSN IE does not match Beacon RSN IE (possible WPA3/PMF downgrade attack!)");
            }
            let gtk = extract_gtk_kde(&unwrapped, key_rsc);
            unwrapped.zeroize();
            let gtk = gtk?;

            let m4 = self.build_eapol_key(
                desc_type,
                key_ver | KEY_INFO_PAIRWISE | KEY_INFO_MIC | KEY_INFO_SECURE,
                replay,
                &[0u8; 32],
                &[],
                &ptk.kck,
            );
            let tk = Zeroizing::new(ptk.tk);
            self.last_rx_replay = Some(replay_num);
            self.ptk_installed = true;
            self.ptk = Some(ptk);
            self.pending_m1.clear();
            if let Some(ref g) = gtk {
                self.installed_gtk = Some((g.key_id, g.key));
            }
            return Ok(EapolAction::SendM4AndInstall { m4, tk, gtk });
        }

        // Group Key Handshake Message 1: !Pairwise + !Install + Ack + MIC + Secure + Encrypted Key Data
        if !is_pairwise && !is_install && is_ack && is_mic && is_secure && is_enc_data {
            if !self.ptk_installed || !link_encrypted {
                return Ok(EapolAction::Ignore);
            }
            if let Some(prev) = self.last_rx_replay
                && replay_num <= prev
            {
                return Ok(EapolAction::Ignore); // Drop replayed Group M1
            }
            let Some(ptk) = self.ptk.as_ref() else {
                return Ok(EapolAction::Ignore);
            };
            self.verify_mic(&ptk.kck, eapol, rx_mic)?;
            let mut unwrapped = aes_key_unwrap(&ptk.kek, key_data)?;
            let gtk = extract_gtk_kde(&unwrapped, key_rsc);
            unwrapped.zeroize();
            let gtk = gtk?;
            if let Some(gtk) = gtk {
                let m2 = self.build_eapol_key(
                    desc_type,
                    key_ver | KEY_INFO_MIC | KEY_INFO_SECURE,
                    replay,
                    &[0u8; 32],
                    &[],
                    &ptk.kck,
                );
                self.last_rx_replay = Some(replay_num);
                // KRACK CVE-2017-13078: never reinstall an identical GTK (prevents RX PN reset)
                let same_gtk = self
                    .installed_gtk
                    .map(|(id, k)| id == gtk.key_id && bool::from(k.ct_eq(&gtk.key)))
                    .unwrap_or(false);
                if same_gtk {
                    return Ok(EapolAction::SendGroupM2Only(m2));
                }
                self.installed_gtk = Some((gtk.key_id, gtk.key));
                return Ok(EapolAction::SendGroupM2AndInstall { m2, gtk });
            }
        }

        Ok(EapolAction::Ignore)
    }

    fn verify_mic(&self, kck: &[u8; 16], eapol: &[u8], rx_mic: &[u8]) -> Result<()> {
        let mut zeroed = eapol.to_vec();
        zeroed[81..97].fill(0);
        let expected = if self.use_sha256_cmac {
            eapol_mic_aes_cmac(kck, &zeroed)
        } else {
            eapol_mic_hmac_sha1(kck, &zeroed)
        };
        zeroed.zeroize();
        if rx_mic.len() != 16 || !bool::from(expected.ct_eq(rx_mic)) {
            bail!("EAPOL-Key MIC verification FAILED (wrong Wi-Fi passphrase or spoofed frame)");
        }
        Ok(())
    }

    fn build_eapol_key(
        &self,
        desc_type: u8,
        key_info: u16,
        replay: &[u8],
        nonce: &[u8; 32],
        key_data: &[u8],
        kck: &[u8; 16],
    ) -> Vec<u8> {
        let body_len = 95 + key_data.len();
        let mut out = vec![0u8; 4 + body_len];
        out[0] = if self.use_sha256_cmac { 0x02 } else { 0x01 }; // 802.1X-2004 for SAE/SHA256, 2001 for WPA2-SHA1
        out[1] = 0x03; // EAPOL-Key
        out[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
        out[4] = desc_type;
        out[5..7].copy_from_slice(&key_info.to_be_bytes());
        out[7..9].copy_from_slice(&16u16.to_be_bytes()); // Key Length = 16 (CCMP-128)
        out[9..17].copy_from_slice(replay);
        out[17..49].copy_from_slice(nonce);
        // IV [49..65], RSC [65..73], Reserved [73..81], MIC [81..97] = 0 initially
        out[97..99].copy_from_slice(&(key_data.len() as u16).to_be_bytes());
        out[99..99 + key_data.len()].copy_from_slice(key_data);

        let mic = if self.use_sha256_cmac {
            eapol_mic_aes_cmac(kck, &out)
        } else {
            eapol_mic_hmac_sha1(kck, &out)
        };
        out[81..97].copy_from_slice(&mic);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::cipher::BlockEncrypt;

    fn aes_key_wrap_test_helper(kek: &[u8; 16], plain: &[u8]) -> Vec<u8> {
        assert!(plain.len() >= 16 && plain.len().is_multiple_of(8));
        let n = plain.len() / 8;
        let mut a: u64 = 0xA6A6_A6A6_A6A6_A6A6;
        let mut r: Vec<u64> = (0..n)
            .map(|i| u64::from_be_bytes(plain[i * 8..(i + 1) * 8].try_into().unwrap()))
            .collect();
        let cipher = Aes128::new_from_slice(kek).unwrap();
        for j in 0..6u64 {
            for i in 1..=n {
                let mut block = [0u8; 16];
                block[0..8].copy_from_slice(&a.to_be_bytes());
                block[8..16].copy_from_slice(&r[i - 1].to_be_bytes());
                cipher.encrypt_block((&mut block).into());
                let t = (n as u64) * j + (i as u64);
                a = u64::from_be_bytes(block[0..8].try_into().unwrap()) ^ t;
                r[i - 1] = u64::from_be_bytes(block[8..16].try_into().unwrap());
            }
        }
        let mut out = Vec::with_capacity((n + 1) * 8);
        out.extend_from_slice(&a.to_be_bytes());
        for val in r {
            out.extend_from_slice(&val.to_be_bytes());
        }
        out
    }

    fn make_eapol(
        is_sae: bool,
        key_info: u16,
        replay: u64,
        nonce: &[u8; 32],
        key_data: &[u8],
        kck: Option<&[u8; 16]>,
    ) -> Vec<u8> {
        let body_len = 95 + key_data.len();
        let mut out = vec![0u8; 4 + body_len];
        out[0] = if is_sae { 0x02 } else { 0x01 };
        out[1] = 0x03;
        out[2..4].copy_from_slice(&(body_len as u16).to_be_bytes());
        out[4] = 2; // RSN
        out[5..7].copy_from_slice(&key_info.to_be_bytes());
        out[7..9].copy_from_slice(&16u16.to_be_bytes());
        out[9..17].copy_from_slice(&replay.to_be_bytes());
        out[17..49].copy_from_slice(nonce);
        out[97..99].copy_from_slice(&(key_data.len() as u16).to_be_bytes());
        out[99..99 + key_data.len()].copy_from_slice(key_data);
        if let Some(k) = kck {
            let mic = if is_sae {
                eapol_mic_aes_cmac(k, &out)
            } else {
                eapol_mic_hmac_sha1(k, &out)
            };
            out[81..97].copy_from_slice(&mic);
        }
        out
    }

    #[test]
    fn rfc3394_aes128_key_unwrap_matches_official_vector() {
        let kek: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
            0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        ];
        let wrapped: [u8; 24] = [
            0x1f, 0xa6, 0x8b, 0x0a, 0x81, 0x12, 0xb4, 0x47,
            0xae, 0xf3, 0x4b, 0xd8, 0xfb, 0x5a, 0x7b, 0x82,
            0x9d, 0x3e, 0x86, 0x23, 0x71, 0xd2, 0xcf, 0xe5,
        ];
        let expected: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        ];
        let plain = aes_key_unwrap(&kek, &wrapped).unwrap();
        assert_eq!(plain, expected);

        let mut bad = wrapped;
        bad[0] ^= 0x01;
        assert!(aes_key_unwrap(&kek, &bad).is_err());
    }

    #[test]
    fn pbkdf2_wpa2_pmk_matches_ieee_80211i_vector() {
        let pmk = derive_pmk("password", "IEEE");
        let expected: [u8; 32] = [
            0xf4, 0x2c, 0x6f, 0xc5, 0x2d, 0xf0, 0xeb, 0xef,
            0x9e, 0xbb, 0x4b, 0x90, 0xb3, 0x8a, 0x5f, 0x90,
            0x2e, 0x83, 0xfe, 0x1b, 0x13, 0x5a, 0x70, 0xe2,
            0x3a, 0xed, 0x76, 0x2e, 0x97, 0x10, 0xa1, 0x2e,
        ];
        assert_eq!(pmk, expected);
    }

    #[test]
    fn aes_cmac_matches_rfc4493_official_vector() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
            0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c,
        ];
        let msg: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
            0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
        ];
        let expected: [u8; 16] = [
            0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44,
            0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a, 0x28, 0x7c,
        ];
        assert_eq!(eapol_mic_aes_cmac(&key, &msg), expected);
    }

    #[test]
    fn adversarial_blocks_krack_replay_downgrade_and_plaintext_eapol() {
        let pmk = [0x42u8; 32];
        let aa = [0x82, 0xaf, 0xca, 0xb9, 0x7c, 0xde];
        let spa = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let anonce = [0x11u8; 32];
        let mut hs = Wpa2Handshake::new_sae(pmk, aa, spa, Some(&WPA3_SAE_CCMP_RSN_IE));

        // Wrong key_ver (e.g. 2 instead of 0 for WPA3-SAE) must be rejected
        let bad_ver_m1 = make_eapol(true, 2 | KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &anonce, &[], None);
        assert!(hs.handle_eapol(&bad_ver_m1, false).is_err());

        // Valid M1 -> M2
        let m1 = make_eapol(true, KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &anonce, &[], None);
        let m2 = match hs.handle_eapol(&m1, false).unwrap() {
            EapolAction::SendM2(m2) => m2,
            _ => panic!("expected SendM2"),
        };
        let snonce: [u8; 32] = m2[17..49].try_into().unwrap();
        let ptk = derive_ptk_sha256(&pmk, &aa, &spa, &anonce, &snonce);

        // Downgrade test: M3 with tampered WPA2 RSN IE instead of Beacon's WPA3 RSN IE MUST FAIL!
        let mut bad_kd = WPA2_PSK_CCMP_RSN_IE.to_vec();
        bad_kd.extend_from_slice(&[0xdd, 0x00]); // pad to 24 bytes
        let wrapped_bad = aes_key_wrap_test_helper(&ptk.kek, &bad_kd);
        let m3_downgrade = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &anonce,
            &wrapped_bad,
            Some(&ptk.kck),
        );
        assert!(hs.handle_eapol(&m3_downgrade, false).is_err());

        // Valid M3 with matching WPA3 RSN IE + GTK KDE
        let gtk_bytes = [0x77u8; 16];
        let mut kd = WPA3_SAE_CCMP_RSN_IE.to_vec();
        kd.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]);
        kd.extend_from_slice(&gtk_bytes);
        while !kd.len().is_multiple_of(8) {
            kd.push(if kd.len() == 52 { 0xdd } else { 0x00 });
        }
        let wrapped = aes_key_wrap_test_helper(&ptk.kek, &kd);
        let m3 = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &anonce,
            &wrapped,
            Some(&ptk.kck),
        );
        assert!(matches!(
            hs.handle_eapol(&m3, false).unwrap(),
            EapolAction::SendM4AndInstall { .. }
        ));

        // KRACK CVE-2017-13077: Replayed M3 (even encrypted with higher replay!) MUST NOT reinstall PTK!
        let m3_replay = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            3,
            &anonce,
            &wrapped,
            Some(&ptk.kck),
        );
        assert!(matches!(hs.handle_eapol(&m3_replay, true).unwrap(), EapolAction::Ignore));

        // Post-install plaintext M1 or Group M1 MUST be ignored
        assert!(matches!(hs.handle_eapol(&m1, false).unwrap(), EapolAction::Ignore));

        // KRACK CVE-2017-13078: Group M1 with SAME GTK must return SendGroupM2Only (no key reinstall)
        let mut gkd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00];
        gkd.extend_from_slice(&gtk_bytes);
        let g_wrapped = aes_key_wrap_test_helper(&ptk.kek, &gkd);
        let gm1_same = make_eapol(
            true,
            KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            4,
            &[0u8; 32],
            &g_wrapped,
            Some(&ptk.kck),
        );
        assert!(matches!(
            hs.handle_eapol(&gm1_same, true).unwrap(),
            EapolAction::SendGroupM2Only(_)
        ));
        // Stale replay counter on Group M1 MUST be ignored
        assert!(matches!(hs.handle_eapol(&gm1_same, true).unwrap(), EapolAction::Ignore));
    }

    #[test]
    fn adversarial_spoofed_m1_cannot_clobber_real_handshake_and_gtk_keyid0_rejected() {
        let pmk = [0x99u8; 32];
        let aa = [0x82, 0xaf, 0xca, 0xb9, 0x7c, 0xde];
        let spa = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let real_anonce = [0x22u8; 32];
        let evil_anonce = [0xeeu8; 32];
        let mut hs = Wpa2Handshake::new_sae(pmk, aa, spa, Some(&WPA3_SAE_CCMP_RSN_IE));

        // 1. Real AP sends M1
        let m1_real = make_eapol(true, KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &real_anonce, &[], None);
        let m2_real = match hs.handle_eapol(&m1_real, false).unwrap() {
            EapolAction::SendM2(m2) => m2,
            _ => panic!("expected SendM2"),
        };
        let snonce: [u8; 32] = m2_real[17..49].try_into().unwrap();
        let real_ptk = derive_ptk_sha256(&pmk, &aa, &spa, &real_anonce, &snonce);

        // 2. Attacker injects spoofed M1 with evil_anonce BEFORE real M3 arrives
        let m1_evil = make_eapol(true, KEY_INFO_PAIRWISE | KEY_INFO_ACK, 99, &evil_anonce, &[], None);
        let _ = hs.handle_eapol(&m1_evil, false).unwrap();

        // 3. M3 with invalid GTK key_id == 0 MUST return Err (blocks PTK slot collision!)
        let mut kd_bad_gtk = WPA3_SAE_CCMP_RSN_IE.to_vec();
        kd_bad_gtk.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x00, 0x00]); // key_id = 0!
        kd_bad_gtk.extend_from_slice(&[0x55u8; 16]);
        while !kd_bad_gtk.len().is_multiple_of(8) {
            kd_bad_gtk.push(if kd_bad_gtk.len() == 52 { 0xdd } else { 0x00 });
        }
        let wrapped_bad_gtk = aes_key_wrap_test_helper(&real_ptk.kek, &kd_bad_gtk);
        let m3_bad_gtk = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &real_anonce,
            &wrapped_bad_gtk,
            Some(&real_ptk.kck),
        );
        assert!(hs.handle_eapol(&m3_bad_gtk, false).is_err());

        // 4. Legacy WPA1 descriptor type (254), ERROR/REQUEST/SMK bits, and wrong key_len (32) MUST be rejected
        let mut wpa1_m1 = m1_real.clone();
        wpa1_m1[4] = 254;
        assert!(matches!(hs.handle_eapol(&wpa1_m1, false).unwrap(), EapolAction::Ignore));
        let mut err_m1 = m1_real.clone();
        let bad_ki = KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_ERROR;
        err_m1[5..7].copy_from_slice(&bad_ki.to_be_bytes());
        assert!(matches!(hs.handle_eapol(&err_m1, false).unwrap(), EapolAction::Ignore));
        let mut wrong_klen = m1_real.clone();
        wrong_klen[7..9].copy_from_slice(&32u16.to_be_bytes());
        assert!(hs.handle_eapol(&wrong_klen, false).is_err());

        // 5. Real AP's valid M3 MUST still succeed (neither spoofed M1 nor rejected M3 clobbered real_ptk!)
        let mut kd = WPA3_SAE_CCMP_RSN_IE.to_vec();
        kd.extend_from_slice(&[0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x01, 0x00]); // key_id = 1
        kd.extend_from_slice(&[0x55u8; 16]);
        while !kd.len().is_multiple_of(8) {
            kd.push(if kd.len() == 52 { 0xdd } else { 0x00 });
        }
        let wrapped = aes_key_wrap_test_helper(&real_ptk.kek, &kd);
        let m3_real = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &real_anonce,
            &wrapped,
            Some(&real_ptk.kck),
        );
        match hs.handle_eapol(&m3_real, false).unwrap() {
            EapolAction::SendM4AndInstall { gtk, .. } => {
                assert_eq!(gtk.unwrap().key_id, 1);
            }
            _ => panic!("real M3 should still succeed despite spoofed M1"),
        }

        // 6. Pass-6 checks: M1 with Install/Secure/EncKeyData or all-zero ANonce MUST fail;
        //    Group M1 with Install=1 MUST be ignored; M3 without Beacon RSN IE MUST fail closed!
        let mut hs2 = Wpa2Handshake::new_sae(pmk, aa, spa, None);
        let zero_anonce = [0u8; 32];
        let m1_zero = make_eapol(true, KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &zero_anonce, &[], None);
        assert!(hs2.handle_eapol(&m1_zero, false).is_err());

        let m1_bad_flags = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_INSTALL,
            1,
            &real_anonce,
            &[],
            None,
        );
        assert!(hs2.handle_eapol(&m1_bad_flags, false).is_err());

        let m2_no_rsn = match hs2.handle_eapol(&m1_real, false).unwrap() {
            EapolAction::SendM2(m2) => m2,
            _ => panic!("expected SendM2"),
        };
        let sn2: [u8; 32] = m2_no_rsn[17..49].try_into().unwrap();
        let ptk2 = derive_ptk_sha256(&pmk, &aa, &spa, &real_anonce, &sn2);
        let wrapped2 = aes_key_wrap_test_helper(&ptk2.kek, &kd);
        let m3_no_rsn = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &real_anonce,
            &wrapped2,
            Some(&ptk2.kck),
        );
        // Must fail closed because expected_ap_rsn_ie is None!
        assert!(hs2.handle_eapol(&m3_no_rsn, false).is_err());

        // Group M1 with Install=1 set on hs (already installed PTK) MUST be ignored
        let mut grp_kd = vec![0xdd, 22, 0x00, 0x0f, 0xac, 0x01, 0x02, 0x00];
        grp_kd.extend_from_slice(&[0x77u8; 16]);
        let wrapped_grp = aes_key_wrap_test_helper(&real_ptk.kek, &grp_kd);
        let bad_grp_m1 = make_eapol(
            true,
            KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            3,
            &[0u8; 32],
            &wrapped_grp,
            Some(&real_ptk.kck),
        );
        assert!(matches!(hs.handle_eapol(&bad_grp_m1, true).unwrap(), EapolAction::Ignore));

        // 7. M1 flood (> 16 spoofed M1s) must NEVER evict slot 0 (first real AP M1)!
        let mut hs_flood = Wpa2Handshake::new_sae(pmk, aa, spa, Some(&WPA3_SAE_CCMP_RSN_IE));
        let m2_first = match hs_flood.handle_eapol(&m1_real, false).unwrap() {
            EapolAction::SendM2(m2) => m2,
            _ => panic!("expected SendM2"),
        };
        let sn_first: [u8; 32] = m2_first[17..49].try_into().unwrap();
        let ptk_first = derive_ptk_sha256(&pmk, &aa, &spa, &real_anonce, &sn_first);
        for i in 1u8..=24 {
            let spoof_anonce = [i.wrapping_add(0x40); 32];
            let m1_sp = make_eapol(true, KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &spoof_anonce, &[], None);
            let _ = hs_flood.handle_eapol(&m1_sp, false).unwrap();
        }
        let wrapped_first = aes_key_wrap_test_helper(&ptk_first.kek, &kd);
        let m3_first = make_eapol(
            true,
            KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &real_anonce,
            &wrapped_first,
            Some(&ptk_first.kck),
        );
        assert!(matches!(
            hs_flood.handle_eapol(&m3_first, false).unwrap(),
            EapolAction::SendM4AndInstall { .. }
        ));

        // 8. WPA2-PSK-SHA256 (AKM 6, key_ver=3, PMF enabled) completes cleanly
        let mut hs_akm6 = Wpa2Handshake::new_with_pmf(
            "password123",
            "CorpWiFi",
            aa,
            spa,
            Some(&WPA2_PSK_SHA256_PMF_RSN_IE),
            true,
            true,
        );
        assert!(hs_akm6.pmf_enabled());
        let pmk6 = derive_pmk("password123", "CorpWiFi");
        let m1_6 = make_eapol(true, 3 | KEY_INFO_PAIRWISE | KEY_INFO_ACK, 1, &real_anonce, &[], None);
        let m2_6 = match hs_akm6.handle_eapol(&m1_6, false).unwrap() {
            EapolAction::SendM2(m2) => m2,
            _ => panic!("expected SendM2"),
        };
        let sn6: [u8; 32] = m2_6[17..49].try_into().unwrap();
        let ptk6 = derive_ptk_sha256(&pmk6, &aa, &spa, &real_anonce, &sn6);
        let mut kd6 = WPA2_PSK_SHA256_PMF_RSN_IE.to_vec();
        kd6.extend_from_slice(&[0xdd, 0x00, 0x00, 0x00]); // pad 28 -> 32 bytes
        let wrapped6 = aes_key_wrap_test_helper(&ptk6.kek, &kd6);
        let m3_6 = make_eapol(
            true,
            3 | KEY_INFO_PAIRWISE | KEY_INFO_ACK | KEY_INFO_MIC | KEY_INFO_INSTALL | KEY_INFO_SECURE | KEY_INFO_ENC_KEY_DATA,
            2,
            &real_anonce,
            &wrapped6,
            Some(&ptk6.kck),
        );
        assert!(matches!(
            hs_akm6.handle_eapol(&m3_6, false).unwrap(),
            EapolAction::SendM4AndInstall { .. }
        ));
    }

    #[test]
    fn supports_64_hex_raw_pmk_and_validates_wpa2_credential_bounds() {
        assert!(!is_valid_wpa2_passphrase_or_psk("short7!"));
        assert!(is_valid_wpa2_passphrase_or_psk("valid8ch"));
        assert!(is_valid_wpa2_passphrase_or_psk(&"a".repeat(63)));
        assert!(is_valid_wpa2_passphrase_or_psk(&"a".repeat(64))); // 64 hex chars = valid raw PMK
        assert!(!is_valid_wpa2_passphrase_or_psk(&"a".repeat(65))); // >64 rejected
        assert!(!is_valid_wpa2_passphrase_or_psk(&"z".repeat(64))); // non-hex 64 chars rejected!
        assert!(!is_valid_wpa2_passphrase_or_psk("has\x00nullbyte"));

        let raw_hex = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        assert!(is_valid_wpa2_passphrase_or_psk(raw_hex));
        let pmk = derive_pmk(raw_hex, "AnySsidIgnoredForRawPmk");
        let expected: [u8; 32] = std::array::from_fn(|i| i as u8);
        assert_eq!(pmk, expected);
    }
}
