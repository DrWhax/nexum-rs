//! Pure-Rust WPA3-SAE (IEEE 802.11-2020 §12.4 Dragonfly, Group 19 / NIST P-256).
//!
//! Security-hardened implementation:
//! - IEEE 802.11-2020 `KDF-SHA256-Length` (`KDF-256`, `KDF-384`, `KDF-512`)
//! - **Constant-time** 40-round Hunt-and-Peck Password Element (`PWE`) derivation on NIST P-256
//!   using `p256::AffinePoint::decompress` + `subtle::ConditionallySelectable` (zero secret-dependent
//!   branches or memory writes, mitigating Dragonblood CVE-2019-9494)
//! - Unbiased `OsRng` scalar generation (`1 < s < q`), strict peer scalar/point validation,
//!   reflection attack rejection, and strict single-use state machine transitions
//! - `subtle::ConstantTimeEq` Confirm MAC verification + `zeroize::ZeroizeOnDrop` on all secret material

use anyhow::{Result, anyhow, bail};
use hmac::{Hmac, Mac};
use p256::elliptic_curve::point::DecompressPoint;
use p256::elliptic_curve::sec1::{FromSec1Point, ToSec1Point};
use p256::elliptic_curve::{Field, Generate, Group, PrimeField};
use p256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar, Sec1Point};
use sha2::Sha256;
use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

type HmacSha256 = Hmac<Sha256>;

pub const SAE_AUTH_ALGO: u16 = 3;
pub const SAE_SEQ_COMMIT: u16 = 1;
pub const SAE_SEQ_CONFIRM: u16 = 2;
pub const SAE_GROUP_P256: u16 = 19;
pub const SAE_STATUS_SUCCESS: u16 = 0;
pub const SAE_STATUS_ANTI_CLOGGING_TOKEN: u16 = 76;
pub const SAE_MAX_ANTI_CLOG_TOKEN_LEN: usize = 256;

/// NIST P-256 prime modulus `p` (32 bytes big-endian) used as context in Hunt-and-Peck KDF.
const P256_PRIME_BE: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

/// Stack-allocated 256-bit `KDF-SHA256-256` (zero heap allocations for constant-time Hunt-and-Peck).
fn kdf_sha256_256(key: &[u8], label: &[u8], context: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key");
    mac.update(&1u16.to_le_bytes());
    mac.update(label);
    mac.update(context);
    mac.update(&256u16.to_le_bytes());
    mac.finalize().into_bytes().into()
}

/// IEEE 802.11-2020 §12.7.1.7.2 `KDF-SHA256-Length(Key, Label, Context, length_bits)`.
pub fn kdf_sha256(key: &[u8], label: &[u8], context: &[u8], length_bits: u16) -> Vec<u8> {
    let total_bytes = (length_bits as usize).div_ceil(8);
    let iterations = (length_bits as usize).div_ceil(256);
    let mut out = Vec::with_capacity(iterations * 32);
    let len_le = length_bits.to_le_bytes();

    for i in 1..=iterations {
        let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key");
        mac.update(&(i as u16).to_le_bytes());
        mac.update(label);
        mac.update(context);
        mac.update(&len_le);
        out.extend_from_slice(&mac.finalize().into_bytes());
    }
    // Scrub trailing unused KDF bytes before truncating so they never linger in heap capacity
    if total_bytes < out.len() {
        out[total_bytes..].zeroize();
    }
    out.truncate(total_bytes);
    out
}

fn hmac_sha256(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC-SHA256 accepts any key");
    for p in parts {
        mac.update(p);
    }
    mac.finalize().into_bytes().into()
}

/// Strictly parse a 32-byte big-endian peer scalar requiring `1 < scalar < q` (RFC 7664 §3.4).
fn scalar_from_be_strict(bytes: &[u8; 32]) -> Result<Scalar> {
    let opt = Scalar::from_repr(FieldBytes::from(*bytes));
    if bool::from(opt.is_none()) {
        bail!("SAE peer scalar >= group order q");
    }
    let s = opt.unwrap();
    if bool::from(s.is_zero()) || bool::from(s.ct_eq(&Scalar::ONE)) {
        bail!("SAE peer scalar is 0 or 1");
    }
    Ok(s)
}

/// Generate a uniformly random scalar `1 < s < q` from the OS CSPRNG (`getrandom`; rejection
/// sampling, so no modular bias). Panics only if the OS RNG is unavailable.
fn random_nonzero_scalar() -> Scalar {
    loop {
        let s = <Scalar as Generate>::generate();
        if !bool::from(s.is_zero()) && !bool::from(s.ct_eq(&Scalar::ONE)) {
            return s;
        }
    }
}

fn point_to_xy_be(pt: &AffinePoint) -> Result<([u8; 32], [u8; 32])> {
    let ep = pt.to_sec1_point(false);
    let x = ep.x().ok_or_else(|| anyhow!("SAE point is identity (no x)"))?;
    let y = ep.y().ok_or_else(|| anyhow!("SAE point is identity (no y)"))?;
    let mut xb = [0u8; 32];
    let mut yb = [0u8; 32];
    xb.copy_from_slice(x.as_slice());
    yb.copy_from_slice(y.as_slice());
    Ok((xb, yb))
}

fn point_from_xy_be(x: &[u8; 32], y: &[u8; 32]) -> Result<AffinePoint> {
    let mut sec1 = [0u8; 65];
    sec1[0] = 0x04;
    sec1[1..33].copy_from_slice(x);
    sec1[33..65].copy_from_slice(y);
    let ep = Sec1Point::from_bytes(sec1).map_err(|e| anyhow!("Invalid SAE point SEC1: {e}"))?;
    // NIST P-256 has cofactor h = 1 (prime order), so every valid on-curve non-identity point
    // has full prime order q (no small-subgroup confinement attack is possible).
    let opt = AffinePoint::from_sec1_point(&ep);
    if bool::from(opt.is_none()) {
        bail!("SAE peer element is not a valid NIST P-256 curve point");
    }
    let pt = opt.unwrap();
    if bool::from(ProjectivePoint::from(pt).is_identity()) {
        bail!("SAE peer element is the point at infinity");
    }
    Ok(pt)
}

/// Derive NIST P-256 Password Element (`PWE`) using IEEE 802.11-2020 §12.4.4.2.2 Hunt-and-Peck.
///
/// **Constant-time hardening (Dragonblood CVE-2019-9494 mitigation):**
/// - Always executes all 40 iterations unconditionally.
/// - Never branches on `pwd_seed` parity bit, `x < p`, quadratic residuosity, or first-hit index.
/// - Uses `AffinePoint::decompress(x, y_is_odd)` + `subtle::ConditionallySelectable` (`cmov`/mask)
///   and immediately zeroizes intermediate `pwd_seed`/`pwd_value` on every round.
pub fn derive_pwe_hunt_and_peck(
    passphrase: &str,
    mac_a: &[u8; 6],
    mac_b: &[u8; 6],
) -> Result<AffinePoint> {
    // MAC addresses are public wire metadata, so lexicographic ordering does not depend on secrets.
    let mut addrs = [0u8; 12];
    if mac_a >= mac_b {
        addrs[0..6].copy_from_slice(mac_a);
        addrs[6..12].copy_from_slice(mac_b);
    } else {
        addrs[0..6].copy_from_slice(mac_b);
        addrs[6..12].copy_from_slice(mac_a);
    }

    let mut pwe = AffinePoint::GENERATOR;
    let mut found = Choice::from(0u8);

    for counter in 1u8..=40 {
        let mut pwd_seed = hmac_sha256(&addrs, &[passphrase.as_bytes(), &[counter]]);
        let mut pwd_value = kdf_sha256_256(&pwd_seed, b"SAE Hunting and Pecking", &P256_PRIME_BE);

        // Constant-time parity & curve decompression (zero secret-dependent branches, zero heap allocs)
        let y_is_odd = Choice::from(pwd_seed[31] & 1);
        // Borrow (no copy) so no extra copy of the secret x-coordinate is left behind.
        let x_bytes: &FieldBytes = pwd_value
            .as_slice()
            .try_into()
            .expect("KDF-256 output is exactly 32 bytes");
        let pt_opt = AffinePoint::decompress(x_bytes, y_is_odd);
        let is_valid = pt_opt.is_some();
        let candidate = pt_opt.unwrap_or(AffinePoint::GENERATOR);

        let take = is_valid & !found;
        pwe = AffinePoint::conditional_select(&pwe, &candidate, take);
        found |= take;

        pwd_seed.zeroize();
        pwd_value.zeroize();
    }

    if bool::from(found) {
        Ok(pwe)
    } else {
        bail!("Failed deriving NIST P-256 SAE PWE within 40 Hunt-and-Peck rounds")
    }
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SaeResult {
    pub pmk: [u8; 32],
    #[zeroize(skip)]
    pub pmkid: [u8; 16],
}

#[derive(Zeroize, ZeroizeOnDrop)]
struct SaePeerCandidate {
    #[zeroize(skip)]
    peer_scalar_be: [u8; 32],
    #[zeroize(skip)]
    peer_elem_x: [u8; 32],
    #[zeroize(skip)]
    peer_elem_y: [u8; 32],
    kck: [u8; 32],
    pmk: [u8; 32],
    #[zeroize(skip)]
    pmkid: [u8; 16],
}

/// Exactly one peer Commit is answered per session. Every Confirm we send lets the sender test one
/// password guess offline (a rogue AP builds each Commit from a different guess), so answering
/// several Commits would multiply a rogue AP's guesses per session. A spoofed first Commit can
/// still make this session fail, but an attacker able to inject frames can always jam the exchange;
/// the connect loop backs off exponentially after authentication failures.
const MAX_SAE_PEER_CANDIDATES: usize = 1;

/// Stateful WPA3-SAE (Group 19, NIST P-256) authentication session.
/// All secret scalars and derived keys are automatically zeroized on drop.
pub struct SaeSession {
    pwe: ProjectivePoint,
    rand_scalar: Scalar,
    commit_scalar: Scalar,
    commit_scalar_be: [u8; 32],
    commit_elem_x: [u8; 32],
    commit_elem_y: [u8; 32],
    candidates: Vec<SaePeerCandidate>,
    send_confirm: u16,
    confirmed: bool,
}

impl Drop for SaeSession {
    fn drop(&mut self) {
        unsafe {
            std::ptr::write_volatile(&mut self.pwe, ProjectivePoint::IDENTITY);
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        self.rand_scalar.zeroize();
        self.commit_scalar.zeroize();
        self.candidates.clear();
    }
}

impl SaeSession {
    /// Initialize a new WPA3-SAE Group 19 session and generate our Commit scalar & element.
    pub fn new(passphrase: &str, ap_bssid: [u8; 6], our_mac: [u8; 6]) -> Result<Self> {
        let pwe_aff = derive_pwe_hunt_and_peck(passphrase, &ap_bssid, &our_mac)?;
        let pwe = ProjectivePoint::from(pwe_aff);

        loop {
            let rand_scalar = random_nonzero_scalar();
            let mut mask_scalar = random_nonzero_scalar();
            let commit_scalar = rand_scalar + mask_scalar;
            if bool::from(commit_scalar.is_zero()) || bool::from(commit_scalar.ct_eq(&Scalar::ONE)) {
                mask_scalar.zeroize();
                continue;
            }
            let commit_pt = (-(pwe * mask_scalar)).to_affine();
            mask_scalar.zeroize();
            if let Ok((cx, cy)) = point_to_xy_be(&commit_pt) {
                let mut cs = [0u8; 32];
                cs.copy_from_slice(&commit_scalar.to_bytes());
                return Ok(Self {
                    pwe,
                    rand_scalar,
                    commit_scalar,
                    commit_scalar_be: cs,
                    commit_elem_x: cx,
                    commit_elem_y: cy,
                    candidates: Vec::new(),
                    send_confirm: 0,
                    confirmed: false,
                });
            }
        }
    }

    /// Build the SAE Commit payload bytes (following the 6-byte 802.11 Auth fixed header):
    /// `[group_id(2 LE)] [optional anti_clogging_token] [commit_scalar(32)] [commit_x(32)] [commit_y(32)]`.
    pub fn build_commit_payload(&self, anti_clogging_token: Option<&[u8]>) -> Vec<u8> {
        let tok = anti_clogging_token.map(|t| &t[..t.len().min(SAE_MAX_ANTI_CLOG_TOKEN_LEN)]);
        let tok_len = tok.map(|t| t.len()).unwrap_or(0);
        let mut out = Vec::with_capacity(2 + tok_len + 96);
        out.extend_from_slice(&SAE_GROUP_P256.to_le_bytes());
        if let Some(t) = tok {
            out.extend_from_slice(t);
        }
        out.extend_from_slice(&self.commit_scalar_be);
        out.extend_from_slice(&self.commit_elem_x);
        out.extend_from_slice(&self.commit_elem_y);
        out
    }

    /// Process an AP's SAE Commit payload (bytes after the 6-byte Auth fixed header),
    /// derive `K`, `KCK`, `PMK`, `PMKID`, and return our SAE Confirm payload (`[send_confirm(2)] [confirm(32)]`).
    /// Only the first valid peer Commit is answered (see [`MAX_SAE_PEER_CANDIDATES`]).
    pub fn handle_peer_commit(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if self.confirmed {
            bail!("SAE peer Commit rejected (session already confirmed)");
        }
        if payload.len() < 2 + 32 + 64 {
            bail!("SAE peer Commit too short ({} bytes, need >= 98)", payload.len());
        }
        let group_id = u16::from_le_bytes([payload[0], payload[1]]);
        if group_id != SAE_GROUP_P256 {
            bail!("Unsupported SAE peer finite cyclic group {group_id} (expected 19 / NIST P-256)");
        }
        let mut peer_scalar_be = [0u8; 32];
        let mut peer_x = [0u8; 32];
        let mut peer_y = [0u8; 32];
        peer_scalar_be.copy_from_slice(&payload[2..34]);
        peer_x.copy_from_slice(&payload[34..66]);
        peer_y.copy_from_slice(&payload[66..98]);

        // Reflection attack check: peer commit must not equal our commit
        if peer_scalar_be == self.commit_scalar_be
            && peer_x == self.commit_elem_x
            && peer_y == self.commit_elem_y
        {
            bail!("SAE reflection attack detected (peer Commit mirrors our Commit)");
        }

        // Duplicate Commit with identical (scalar, x, y) is rejected
        if self.candidates.iter().any(|c| {
            c.peer_scalar_be == peer_scalar_be
                && c.peer_elem_x == peer_x
                && c.peer_elem_y == peer_y
        }) {
            bail!("Duplicate SAE peer Commit rejected (Commit already processed)");
        }
        if self.candidates.len() >= MAX_SAE_PEER_CANDIDATES {
            bail!("SAE peer Commit candidate limit ({MAX_SAE_PEER_CANDIDATES}) reached");
        }

        let peer_scalar = scalar_from_be_strict(&peer_scalar_be)?;
        let peer_elem = ProjectivePoint::from(point_from_xy_be(&peer_x, &peer_y)?);

        // Shared secret K = rand * (peer_scalar * PWE + peer_element)
        let k_proj = ((self.pwe * peer_scalar) + peer_elem) * self.rand_scalar;
        if bool::from(k_proj.is_identity()) {
            bail!("SAE shared secret K collapsed to identity");
        }
        let k_aff = k_proj.to_affine();
        let (mut k_x, mut k_y) = point_to_xy_be(&k_aff)
            .map_err(|_| anyhow!("SAE shared secret K collapsed to identity"))?;

        // keyseed = HMAC-SHA256(0^32, K.x)
        let mut keyseed = hmac_sha256(&[0u8; 32], &[&k_x]);
        k_x.zeroize();
        k_y.zeroize();

        // context = (commit_scalar + peer_scalar) mod q (32B big-endian)
        let scalar_sum = self.commit_scalar + peer_scalar;
        let mut ctx = [0u8; 32];
        ctx.copy_from_slice(&scalar_sum.to_bytes());

        // KCK || PMK = KDF-SHA256-512(keyseed, "SAE KCK and PMK", context)
        let mut kck_pmk = kdf_sha256(&keyseed, b"SAE KCK and PMK", &ctx, 512);
        keyseed.zeroize();

        let mut kck = [0u8; 32];
        let mut pmk = [0u8; 32];
        let mut pmkid = [0u8; 16];
        kck.copy_from_slice(&kck_pmk[0..32]);
        pmk.copy_from_slice(&kck_pmk[32..64]);
        pmkid.copy_from_slice(&ctx[0..16]);
        kck_pmk.zeroize();

        self.candidates.push(SaePeerCandidate {
            peer_scalar_be,
            peer_elem_x: peer_x,
            peer_elem_y: peer_y,
            kck,
            pmk,
            pmkid,
        });

        self.send_confirm = self.send_confirm.saturating_add(1);
        let confirm = hmac_sha256(
            &kck,
            &[
                &self.send_confirm.to_le_bytes(),
                &self.commit_scalar_be,
                &self.commit_elem_x,
                &self.commit_elem_y,
                &peer_scalar_be,
                &peer_x,
                &peer_y,
            ],
        );

        let mut out = Vec::with_capacity(34);
        out.extend_from_slice(&self.send_confirm.to_le_bytes());
        out.extend_from_slice(&confirm);
        Ok(out)
    }

    /// Verify the AP's SAE Confirm payload (`[peer_send_confirm(2)] [peer_confirm(32)]`)
    /// in constant time against all pending Commit candidates and return `(PMK, PMKID)`.
    pub fn handle_peer_confirm(&mut self, payload: &[u8]) -> Result<SaeResult> {
        if self.confirmed {
            bail!("Duplicate SAE peer Confirm rejected (session already confirmed)");
        }
        if payload.len() < 34 {
            bail!("SAE peer Confirm too short ({} bytes, need >= 34)", payload.len());
        }
        if self.candidates.is_empty() {
            bail!("Received SAE Confirm before Commit");
        }

        let peer_sc_bytes = &payload[0..2];
        let peer_sc = u16::from_le_bytes([peer_sc_bytes[0], peer_sc_bytes[1]]);
        // IEEE 802.11-2020 §12.4.8.6.4: send_confirm=0 is invalid; 0xffff is valid when the AP
        // already transitioned to ACCEPTED and retransmits Confirm after a lost frame.
        if peer_sc == 0 {
            bail!("Invalid SAE peer send_confirm == 0");
        }
        let peer_confirm = &payload[2..34];
        for cand in &self.candidates {
            let expected = hmac_sha256(
                &cand.kck,
                &[
                    peer_sc_bytes,
                    &cand.peer_scalar_be,
                    &cand.peer_elem_x,
                    &cand.peer_elem_y,
                    &self.commit_scalar_be,
                    &self.commit_elem_x,
                    &self.commit_elem_y,
                ],
            );
            if bool::from(expected.ct_eq(peer_confirm)) {
                let res = SaeResult {
                    pmk: cand.pmk,
                    pmkid: cand.pmkid,
                };
                self.confirmed = true;
                self.candidates.clear();
                return Ok(res);
            }
        }
        bail!("WPA3-SAE peer Confirm verification FAILED (wrong passphrase or spoofed AP)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sae_full_sta_ap_exchange_derives_identical_pmk_and_verifies_confirm() {
        let ap_mac = [0x82, 0xaf, 0xca, 0xb9, 0x7c, 0xde];
        let sta_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];

        let mut sta = SaeSession::new("dragonfly-secret-123", ap_mac, sta_mac).unwrap();
        let mut ap = SaeSession::new("dragonfly-secret-123", sta_mac, ap_mac).unwrap();

        let sta_commit = sta.build_commit_payload(None);
        let ap_commit = ap.build_commit_payload(None);
        assert_eq!(sta_commit.len(), 98);

        let sta_confirm = sta.handle_peer_commit(&ap_commit).unwrap();
        let ap_confirm = ap.handle_peer_commit(&sta_commit).unwrap();
        assert_eq!(sta_confirm.len(), 34);

        let sta_res = sta.handle_peer_confirm(&ap_confirm).unwrap();
        let ap_res = ap.handle_peer_confirm(&sta_confirm).unwrap();
        assert_eq!(sta_res.pmk, ap_res.pmk);
        assert_eq!(sta_res.pmkid, ap_res.pmkid);

        // Wrong passphrase must fail Confirm verification
        let mut bad_sta = SaeSession::new("wrong-passphrase", ap_mac, sta_mac).unwrap();
        let bad_confirm = bad_sta.handle_peer_commit(&ap_commit).unwrap();
        let mut ap2 = SaeSession::new("dragonfly-secret-123", sta_mac, ap_mac).unwrap();
        let _ = ap2.handle_peer_commit(&bad_sta.build_commit_payload(None)).unwrap();
        assert!(ap2.handle_peer_confirm(&bad_confirm).is_err());
    }

    #[test]
    fn sae_adversarial_rejects_reflection_invalid_scalars_off_curve_points_and_replays() {
        let ap_mac = [0x82, 0xaf, 0xca, 0xb9, 0x7c, 0xde];
        let sta_mac = [0xf0, 0x57, 0xa6, 0xc5, 0xdf, 0x91];
        let mut sta = SaeSession::new("adversarial-test", ap_mac, sta_mac).unwrap();
        let sta_commit = sta.build_commit_payload(None);

        // 1. Reflection attack (peer mirrors our exact Commit)
        assert!(sta.handle_peer_commit(&sta_commit).is_err());

        // 2. Peer scalar = 0, scalar = 1, scalar = 0xff..ff (>= q)
        for bad_scalar in [[0u8; 32], {
            let mut one = [0u8; 32];
            one[31] = 1;
            one
        }, [0xffu8; 32]] {
            let mut evil = sta_commit.clone();
            evil[2..34].copy_from_slice(&bad_scalar);
            assert!(sta.handle_peer_commit(&evil).is_err());
        }

        // 3. Off-curve peer element (corrupt Y coordinate)
        let mut off_curve = sta_commit.clone();
        off_curve[2] ^= 0x01; // change scalar so it's not reflection
        off_curve[97] ^= 0x01; // break y^2 = x^3 - 3x + b
        assert!(sta.handle_peer_commit(&off_curve).is_err());

        // 4. Unsupported finite cyclic group (e.g., group 20 / 21 / 22 downgrade)
        let mut wrong_grp = sta_commit.clone();
        wrong_grp[0..2].copy_from_slice(&20u16.to_le_bytes());
        assert!(sta.handle_peer_commit(&wrong_grp).is_err());

        // 5. Duplicate Commit & send_confirm == 0 & duplicate Confirm rejected
        let mut ap = SaeSession::new("adversarial-test", sta_mac, ap_mac).unwrap();
        let ap_commit = ap.build_commit_payload(None);
        let _sta_confirm = sta.handle_peer_commit(&ap_commit).unwrap();
        assert!(sta.handle_peer_commit(&ap_commit).is_err());

        let mut zero_sc = ap.handle_peer_commit(&sta_commit).unwrap();
        zero_sc[0] = 0;
        zero_sc[1] = 0;
        assert!(sta.handle_peer_confirm(&zero_sc).is_err());

        // send_confirm == 0xffff with an invalid/tampered MAC MUST still be rejected
        let mut bad_max_sc = zero_sc.clone();
        bad_max_sc[0] = 0xff;
        bad_max_sc[1] = 0xff;
        assert!(sta.handle_peer_confirm(&bad_max_sc).is_err());

        let valid_confirm = ap.handle_peer_commit(&sta_commit); // duplicate on AP rejected too
        assert!(valid_confirm.is_err());

        // 6. Only ONE peer Commit is ever answered per session: a second Commit (e.g. a rogue AP
        //    trying another password guess) gets no Confirm, so it yields no extra offline guess.
        let mut sta2 = SaeSession::new("anti-dos-pass", ap_mac, sta_mac).unwrap();
        let sta2_commit = sta2.build_commit_payload(None);
        let mut real_ap = SaeSession::new("anti-dos-pass", sta_mac, ap_mac).unwrap();
        let real_ap_commit = real_ap.build_commit_payload(None);
        let _sta2_confirm = sta2.handle_peer_commit(&real_ap_commit).unwrap();
        let attacker = SaeSession::new("attacker-guess", sta_mac, ap_mac).unwrap();
        assert!(sta2.handle_peer_commit(&attacker.build_commit_payload(None)).is_err());
        let real_ap_confirm = real_ap.handle_peer_commit(&sta2_commit).unwrap();
        let res = sta2.handle_peer_confirm(&real_ap_confirm).unwrap();
        assert_ne!(res.pmk, [0u8; 32]);
    }
}
