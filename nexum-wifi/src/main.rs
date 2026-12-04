use anyhow::{Context, Result, bail};
use clap::Parser;
use nexum_sandbox::{LandlockAccess, SeccompProfile, apply_landlock, apply_seccomp};
use nexum_wifi::control::{
    DEFAULT_WIFI_CONTROL_SOCKET, DEFAULT_WIFI_PROFILES_FILE, DEFAULT_WIFI_STATUS_FILE,
    MAX_VERIFIED_BSS_PINS, SavedWifiProfile, WifiApInfo, WifiControlRequest, WifiControlResponse,
    WifiDaemonStatus, WifiProfileStore, write_status_file,
};
use nexum_wifi::csr::{
    CSR_INT_COALESCING, MSIX_FH_INT_CAUSES_Q0, MSIX_HW_INT_CAUSES_REG_ALIVE,
    MSIX_HW_INT_CAUSES_REG_RF_KILL, MSIX_HW_INT_CAUSES_REG_SW_ERR, NicRegs,
};
use nexum_wifi::ieee80211::{
    CcmpReplayFilter, RxFrame, ScannedAp, WifiSecurity, build_addba_request, build_addba_response,
    build_assoc_request, build_auth_request, build_data_frame, build_deauth_frame,
    build_qos_data_frame, build_qos_null_frame, build_sa_query_request, build_sa_query_response,
    build_sae_auth_frame, generate_random_laa_mac, mark_mgmt_protected, parse_ethernet_frame,
    parse_mac_str, parse_rx_mpdu_frame, parse_rx_mpdu_frames_checked, sanitize_ssid_display,
    to_ethernet_frame, translate_rx_mac_for_tap, translate_tx_mac_for_ota,
};
use nexum_wifi::mvm::{
    BA_NOTIF, DATA_PATH_GROUP, LEGACY_GROUP, MISSED_BEACONS_NOTIFICATION, MvmClient, NvmInfo,
    ScanEntryKey, TLC_MNG_UPDATE_NOTIF,
};
use nexum_wifi::ring::{
    DEFAULT_RX_RING_SIZE, Gen2DmaState, MVM_ALIVE, REPLY_RX_MPDU_CMD, parse_alive_payload,
};
use nexum_wifi::tap::TapDevice;
use nexum_wifi::txq::{
    Gen2TxQueue, IWL_DATA_TID_BE, IWL_MGMT_TID, RATE_1M_24GHZ_ANT_A, RATE_6M_5GHZ_ANT_A,
    parse_compressed_ba_notif,
};
use nexum_wifi::ucode::ParsedUcode;
use nexum_wifi::vfio::{VfioPciDevice, pci_vendor_device};
use nexum_wifi::wpa2::{
    ETHERTYPE_EAPOL, EapolAction, Wpa2Handshake, is_valid_wpa2_passphrase_or_psk,
};
use nexum_wifi::wpa3_sae::{
    SAE_AUTH_ALGO, SAE_GROUP_P256, SAE_MAX_ANTI_CLOG_TOKEN_LEN, SAE_SEQ_COMMIT, SAE_SEQ_CONFIRM,
    SAE_STATUS_ANTI_CLOGGING_TOKEN, SAE_STATUS_SUCCESS, SaeSession,
};
use rand::RngCore;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use zeroize::{Zeroize, Zeroizing};

const INTEL_VID: u16 = 0x8086;
const AX201_PID: u16 = 0xa0f0;
const DEFAULT_FIRMWARE: &str = "/lib/firmware/iwlwifi-QuZ-a0-hr-b0-77.ucode.zst";
const AP_STA_ID: u8 = 0;

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

#[derive(Parser, Debug)]
#[command(
    name = "nexum-wifi",
    about = "Pure-Rust VT-d IOMMU userspace Intel AX201 Wi-Fi driver (vfio-pci + TAP, zero iwlwifi/mac80211/cfg80211)"
)]
struct Args {
    /// PCI address of Intel AX201 Wi-Fi device (IOMMU Group 10 on kafkax64)
    #[arg(long, default_value = "0000:00:14.3")]
    pci_dev: String,

    /// Path to Intel AX201 TLV firmware (`.ucode` or `.ucode.zst`)
    #[arg(long, default_value = DEFAULT_FIRMWARE)]
    firmware: PathBuf,

    /// Only decompress and inspect the firmware TLV sections without touching PCI/VFIO hardware
    #[arg(long)]
    inspect_fw: bool,

    /// Run a live passive Wi-Fi scan (2.4 + 5 GHz) after firmware init and print nearby APs
    #[arg(long)]
    scan: bool,

    /// Connect once to a Wi-Fi AP (WPA2-PSK or Open) and bridge L2 Ethernet over TAP (`--tap`)
    #[arg(long)]
    connect: bool,

    /// Run as a persistent unprivileged Wi-Fi daemon with Unix control socket & auto-reconnect
    #[arg(long)]
    daemon: bool,

    /// Target SSID for `--connect`
    #[arg(long)]
    ssid: Option<String>,

    /// Path to a file containing the WPA2-PSK passphrase (first line; never logged)
    #[arg(long)]
    passphrase_file: Option<PathBuf>,

    /// Preferred frequency band (`auto`, `5g`, or `2g`)
    #[arg(long, default_value = "auto")]
    band: String,

    /// TAP interface name to create/attach for `--connect` / `--daemon`
    #[arg(long, default_value = "wlan-rs0")]
    tap: String,

    /// Unix control socket path for `--daemon`
    #[arg(long, default_value = DEFAULT_WIFI_CONTROL_SOCKET)]
    control_socket: PathBuf,

    /// Non-secret JSON telemetry status file for `--daemon`
    #[arg(long, default_value = DEFAULT_WIFI_STATUS_FILE)]
    status_file: PathBuf,

    /// Saved Wi-Fi profiles JSON (`0600`) for `--daemon`
    #[arg(long, default_value = DEFAULT_WIFI_PROFILES_FILE)]
    profiles_file: PathBuf,

    /// Additional local UID authorized via `SO_PEERCRED` to access `--control-socket` (UID 0 is always allowed)
    #[arg(long)]
    control_uid: Option<u32>,

    /// Minimum security level for CLI `--connect` (`wpa3` or `wpa2`) to block first-connect downgrade
    #[arg(long)]
    min_security: Option<String>,

    /// Timeout in seconds waiting for AX201 firmware ALIVE notification
    #[arg(long, default_value_t = 5)]
    alive_timeout_secs: u64,

    /// Verbose logging (`-v`, `-vv`)
    #[arg(short, long, action = clap::ArgAction::Count)]
    verbose: u8,
}

enum DaemonCmd {
    Scan,
    Connect {
        ssid: String,
        passphrase: Option<Zeroizing<String>>,
        band: String,
        min_security: Option<String>,
        randomize_mac: Option<bool>,
    },
    Disconnect,
    Forget {
        ssid: String,
    },
}

struct DesiredTarget {
    ssid: String,
    passphrase: Option<Zeroizing<String>>,
    band: String,
    min_security: Option<String>,
    randomize_mac: bool,
    random_mac: Option<[u8; 6]>,
    /// True when initiated by an explicit `Connect` request (persisted only AFTER connection succeeds!).
    persist_on_connect: bool,
}

fn format_mac(mac: [u8; 6]) -> String {
    format!(
        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
    )
}

fn aps_to_info(aps: &[ScannedAp], profiles: &WifiProfileStore) -> Vec<WifiApInfo> {
    aps.iter()
        .filter(|ap| !ap.ssid.is_empty())
        .map(|ap| WifiApInfo {
            ssid: ap.ssid.clone(),
            bssid: ap.bssid_string(),
            channel: ap.channel,
            is_5ghz: ap.is_5ghz(),
            rssi_dbm: ap.rssi_dbm,
            security: ap.security.to_string(),
            wifi6_he: ap.wifi6_he,
            saved: profiles.profiles.contains_key(&ap.ssid),
        })
        .collect()
}

/// Marker context on errors from a failed SAE / 4-way handshake attempt (as opposed to e.g. the SSID
/// not being found), used to drive the authentication-failure backoff.
#[derive(Debug)]
struct AuthAttemptFailed;

impl std::fmt::Display for AuthAttemptFailed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Wi-Fi authentication attempt failed")
    }
}

/// Delay before retrying after `failures` consecutive authentication failures.
fn auth_failure_backoff(failures: u32) -> Duration {
    if failures <= 1 {
        return Duration::from_secs(3);
    }
    let secs = 3u64.saturating_mul(1u64 << (failures - 1).min(10));
    Duration::from_secs(secs.min(300))
}

fn security_rank(sec: &WifiSecurity) -> u8 {
    match sec {
        WifiSecurity::Wpa3Sae => 4,
        WifiSecurity::Wpa2Wpa3Transition => 3,
        WifiSecurity::Wpa2Psk => 2,
        WifiSecurity::Wpa2Enterprise => 1,
        WifiSecurity::Wpa | WifiSecurity::Wep | WifiSecurity::Open => 0,
    }
}

fn ap_satisfies_security_policy(
    sec: &WifiSecurity,
    has_passphrase: bool,
    min_security: Option<&str>,
) -> bool {
    // Never join WEP, legacy WPA1, or unsupported WPA2-Enterprise (even if passphrase is None!)
    if matches!(
        sec,
        WifiSecurity::Wep | WifiSecurity::Wpa | WifiSecurity::Wpa2Enterprise
    ) {
        return false;
    }
    // Never silently downgrade to Open when a passphrase is configured (Evil-Twin defense)
    if has_passphrase
        && !matches!(
            sec,
            WifiSecurity::Wpa2Psk | WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition
        )
    {
        return false;
    }
    match min_security {
        None => true,
        Some("wpa3") => matches!(
            sec,
            WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition
        ),
        Some("wpa2") => matches!(
            sec,
            WifiSecurity::Wpa2Psk | WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition
        ),
        // Fail closed on any unknown/miscased policy string (never silently weaken security!)
        Some(_) => false,
    }
}

/// Return all policy-compliant AP candidates for `ssid` ordered by:
/// 1. Strongest security (`WPA3-SAE > WPA2/WPA3 > WPA2-PSK > Open`)
/// 2. 5 GHz with strong signal (`> -70 dBm`) when `band == "auto"`
/// 3. Strongest RSSI
/// Returning all candidates lets the daemon fall back to the next legitimate AP if a rogue
/// evil-twin spoofs a higher-ranked WPA3 beacon and fails SAE authentication.
fn select_target_aps<'a>(
    aps: &'a [ScannedAp],
    ssid: &str,
    band: &str,
    has_passphrase: bool,
    min_security: Option<&str>,
) -> Result<Vec<&'a ScannedAp>> {
    let mut matching: Vec<&ScannedAp> = aps
        .iter()
        .filter(|ap| ap.ssid == ssid)
        .filter(|ap| match band {
            "5g" => ap.is_5ghz(),
            "2g" => !ap.is_5ghz(),
            _ => true,
        })
        .collect();

    if matching.is_empty() {
        bail!("SSID '{}' (band={band}) not found in scan results", sanitize_ssid_display(ssid));
    }

    matching.retain(|ap| ap_satisfies_security_policy(&ap.security, has_passphrase, min_security));
    // Never fall back from SAE to WPA2-PSK within one connect cycle: if any BSS for this SSID offers
    // SAE (WPA3 or WPA2/WPA3 transition), only SAE-capable candidates are tried. Otherwise an
    // attacker could spoof a WPA2-only beacon, make SAE fail, and capture the WPA2 4-way handshake
    // (M2) to crack the shared WPA3/WPA2 passphrase offline.
    if has_passphrase
        && matching
            .iter()
            .any(|ap| matches!(ap.security, WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition))
    {
        matching.retain(|ap| {
            matches!(ap.security, WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition)
        });
    }
    if matching.is_empty() {
        bail!(
            "Refusing evil-twin security downgrade on SSID '{}' (min_security={min_security:?}, passphrase={has_passphrase})",
            sanitize_ssid_display(ssid)
        );
    }

    matching.sort_by(|a, b| {
        let a_5g_good = band == "auto" && a.is_5ghz() && a.rssi_dbm > -70;
        let b_5g_good = band == "auto" && b.is_5ghz() && b.rssi_dbm > -70;
        security_rank(&b.security)
            .cmp(&security_rank(&a.security))
            .then_with(|| b_5g_good.cmp(&a_5g_good))
            .then_with(|| b.rssi_dbm.cmp(&a.rssi_dbm))
    });
    Ok(matching)
}

fn select_target_ap<'a>(
    aps: &'a [ScannedAp],
    ssid: &str,
    band: &str,
    has_passphrase: bool,
    min_security: Option<&str>,
) -> Result<&'a ScannedAp> {
    select_target_aps(aps, ssid, band, has_passphrase, min_security).map(|v| v[0])
}

/// Maximum connection attempts per scan cycle.
const MAX_CANDIDATES_PER_CYCLE: usize = 4;
/// Maximum connection attempts per BSSID per scan cycle.
const MAX_CANDIDATES_PER_BSSID: usize = 2;
/// Slots (after the best candidate) reserved for handshake-verified ("pinned") BSSes.
const MAX_PINNED_RESERVED_CANDIDATES: usize = 2;
/// Pinned BSSes at or below this RSSI get no reserved slot: mesh roaming triggers at <= -76 dBm,
/// so retrying a weak pinned AP first would cause a roam loop.
const PINNED_RESERVE_MIN_RSSI_DBM: i8 = -76;

/// Build the per-cycle connection candidate list from `ordered` (the output of
/// `select_target_aps`, already policy/SAE filtered and sorted). Deduplicates by
/// `(bssid, channel, rsn_ie_raw)`, allows at most [`MAX_CANDIDATES_PER_BSSID`] per BSSID and
/// [`MAX_CANDIDATES_PER_CYCLE`] in total. After the best candidate, up to
/// [`MAX_PINNED_RESERVED_CANDIDATES`] slots go to not-yet-selected pinned BSSes stronger than
/// [`PINNED_RESERVE_MIN_RSSI_DBM`], so rogue beacons cannot crowd the real AP out of the cycle.
/// The remaining slots are filled in `ordered` order. Only entries from `ordered` are used, so
/// pins never bypass the policy / SAE-only filter.
fn build_connect_candidates<'a>(
    ordered: &[&'a ScannedAp],
    is_pinned: impl Fn(&ScannedAp) -> bool,
) -> Vec<&'a ScannedAp> {
    fn try_push<'a>(
        ap: &'a ScannedAp,
        candidates: &mut Vec<&'a ScannedAp>,
        seen_keys: &mut Vec<([u8; 6], u8, &'a [u8])>,
        bssid_counts: &mut std::collections::BTreeMap<[u8; 6], usize>,
    ) -> bool {
        if candidates.len() >= MAX_CANDIDATES_PER_CYCLE {
            return false;
        }
        let key = (ap.bssid, ap.channel, ap.rsn_ie_raw.as_slice());
        if seen_keys.contains(&key) {
            return false;
        }
        let cnt = bssid_counts.entry(ap.bssid).or_insert(0);
        if *cnt >= MAX_CANDIDATES_PER_BSSID {
            return false;
        }
        *cnt += 1;
        seen_keys.push(key);
        candidates.push(ap);
        true
    }

    let mut seen_keys: Vec<([u8; 6], u8, &'a [u8])> = Vec::new();
    let mut bssid_counts: std::collections::BTreeMap<[u8; 6], usize> =
        std::collections::BTreeMap::new();
    let mut candidates: Vec<&'a ScannedAp> = Vec::new();

    // 1. Best candidate in normal order.
    if let Some(&first) = ordered.first() {
        try_push(first, &mut candidates, &mut seen_keys, &mut bssid_counts);
    }
    // 2. Reserved slots for strong-enough pinned BSSes not yet selected.
    let mut reserved = 0usize;
    for &ap in ordered {
        if reserved >= MAX_PINNED_RESERVED_CANDIDATES
            || candidates.len() >= MAX_CANDIDATES_PER_CYCLE
        {
            break;
        }
        if is_pinned(ap)
            && ap.rssi_dbm > PINNED_RESERVE_MIN_RSSI_DBM
            && try_push(ap, &mut candidates, &mut seen_keys, &mut bssid_counts)
        {
            reserved += 1;
        }
    }
    // 3. Fill the rest in normal order.
    for &ap in ordered {
        if candidates.len() >= MAX_CANDIDATES_PER_CYCLE {
            break;
        }
        try_push(ap, &mut candidates, &mut seen_keys, &mut bssid_counts);
    }
    candidates
}

/// Full scan keys `(bssid, ssid, channel, rsn_ie_raw)` of every handshake-verified BSS across
/// all saved profiles. The SSID (the profile key) is part of the key, so a pinned tuple replayed
/// under another SSID is not pinned.
fn pinned_scan_keys(profiles: &WifiProfileStore) -> Vec<ScanEntryKey> {
    let mut keys = Vec::new();
    for (ssid, p) in &profiles.profiles {
        if ssid.contains('\u{FFFD}') {
            continue;
        }
        for (bssid, channel, rsn) in &p.verified_bss {
            keys.push((*bssid, ssid.clone(), *channel, rsn.clone()));
        }
    }
    keys
}

/// Return `old` with `ap`'s `(bssid, channel, rsn_ie_raw)` moved/inserted at the front when the
/// connection was keyed (`verified_pin` non-empty, i.e. SAE / 4-way handshake completed with the
/// M3 RSN IE checked against the beacon), truncated to [`MAX_VERIFIED_BSS_PINS`]. Open
/// connections and SSIDs containing U+FFFD (lossy-decoded, not a unique identity) are never pinned.
fn record_verified_bss(
    old: &[([u8; 6], u8, Vec<u8>)],
    verified_pin: &str,
    ssid: &str,
    ap: &ScannedAp,
) -> Vec<([u8; 6], u8, Vec<u8>)> {
    let mut v = old.to_vec();
    if !verified_pin.is_empty()
        && !ap.rsn_ie_raw.is_empty()
        && !ssid.contains('\u{FFFD}')
        && !ap.ssid.contains('\u{FFFD}')
    {
        let entry = (ap.bssid, ap.channel, ap.rsn_ie_raw.clone());
        v.retain(|e| *e != entry);
        v.insert(0, entry);
    }
    v.truncate(MAX_VERIFIED_BSS_PINS);
    v
}

/// Boot AX201 firmware via VFIO Gen2 Context Info and run unified init -> `MvmClient` + `NvmInfo`.
fn boot_ax201<'a>(
    dev: &'a VfioPciDevice,
    regs: &'a NicRegs<'a>,
    ucode: &ParsedUcode,
    msix_fds: &[OwnedFd],
    alive_timeout_secs: u64,
) -> Result<(MvmClient<'a>, NvmInfo)> {
    // Issue PCIe Function Level Reset (FLR) before every firmware boot cycle to guarantee quiesced DMA
    let _ = dev.reset();
    let hw_rev = regs.hw_rev();
    if regs.is_hw_rfkill_active() {
        bail!("Hardware RF-kill switch is ACTIVE on AX201");
    }

    regs.apm_init()?;
    regs.configure_msix_single_vector()?;

    let mut dma = Gen2DmaState::allocate(dev, hw_rev, ucode)?;
    // Low-latency interrupt coalescing (4 * 32 us = 128 us) for tight TCP ACK RTT + A-MPDU bursts
    dev.bar0().write8(CSR_INT_COALESCING, 4);

    regs.enable_fw_load_interrupts();
    let boot_start = Instant::now();
    regs.kick_gen2_fw_boot(dma.ctxt_info_buf.iova())?;

    let deadline = Instant::now() + Duration::from_secs(alive_timeout_secs);
    let irq_fd = msix_fds[0].as_raw_fd();
    let mut alive_info = None;
    let mut restocked_after_hw_alive = false;

    while Instant::now() < deadline && !SHUTDOWN.load(Ordering::Relaxed) {
        let mut pfd = libc::pollfd {
            fd: irq_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
        if rc > 0 && (pfd.revents & libc::POLLIN) != 0 {
            let mut count = 0u64;
            let _ = unsafe { libc::read(irq_fd, (&mut count as *mut u64).cast(), 8) };
        }

        let (fh, hw) = regs.ack_msix_causes();
        if (hw & MSIX_HW_INT_CAUSES_REG_SW_ERR) != 0 {
            regs.stop_and_reset();
            bail!("AX201 firmware signaled SW_ERR (hw=0x{hw:08x}) during boot");
        }
        if (hw & MSIX_HW_INT_CAUSES_REG_RF_KILL) != 0 && regs.is_hw_rfkill_active() {
            regs.stop_and_reset();
            bail!("Hardware RF-kill asserted during AX201 firmware boot");
        }

        if (hw & MSIX_HW_INT_CAUSES_REG_ALIVE) != 0 && !restocked_after_hw_alive {
            info!(
                elapsed_ms = boot_start.elapsed().as_millis(),
                "Received hardware ALIVE MSI-X IRQ — restocking RX Q0 free RBDs!"
            );
            regs.ring_rx_q0_doorbell((DEFAULT_RX_RING_SIZE - 8) as u16);
            restocked_after_hw_alive = true;
        }

        if (fh & MSIX_FH_INT_CAUSES_Q0) != 0
            || (hw & MSIX_HW_INT_CAUSES_REG_ALIVE) != 0
            || dma.rx_closed_count() != dma.rx_read_idx
        {
            for pkt in dma.poll_rx_packets(regs) {
                if pkt.group_id == 0 && pkt.cmd_id == MVM_ALIVE {
                    if let Some(alive) = parse_alive_payload(&pkt.payload) {
                        info!(
                            elapsed_ms = boot_start.elapsed().as_millis(),
                            status = format_args!("0x{:04x}", alive.status),
                            ucode_major = alive.ucode_major,
                            ucode_minor = format_args!("0x{:08x}", alive.ucode_minor),
                            "AX201 FIRMWARE ALIVE IN PURE-RUST VFIO USERSPACE!"
                        );
                        alive_info = Some(alive);
                    }
                    break;
                }
            }
        }

        if alive_info.is_some() {
            break;
        }
    }

    let Some(alive) = alive_info else {
        regs.stop_and_reset();
        bail!(
            "Timed out after {}s waiting for AX201 ALIVE notification (closed_rb={})",
            alive_timeout_secs,
            dma.rx_closed_count()
        );
    };

    let mut mvm = MvmClient::new(regs, dma, irq_fd);
    mvm.set_error_ptrs(alive.lmac_error_ptr, alive.umac_error_ptr);
    mvm.set_shutdown_flag(&SHUTDOWN);
    let nvm = mvm.run_unified_init()?;
    Ok((mvm, nvm))
}

/// RAII guard that guarantees AX201 DMA bus-mastering is halted and reset BEFORE
/// any locally-owned `Gen2TxQueue` or `Gen2DmaState` unmaps its VT-d IOMMU pages!
struct ResetOnDrop<'a>(&'a NicRegs<'a>);

impl Drop for ResetOnDrop<'_> {
    fn drop(&mut self) {
        self.0.stop_and_reset();
    }
}

enum BridgeExit {
    Shutdown,
    Command(DaemonCmd),
    Disconnected(String),
    RoamNeeded { current_bssid: [u8; 6], current_rssi: i8 },
}

/// Hysteresis guard for mesh BSSID roaming: avoids flapping on normal signal variance.
fn should_trigger_mesh_roam(
    current_rssi_dbm: i8,
    has_peer_bssid: bool,
    low_rssi_secs: u64,
    connected_secs: u64,
) -> bool {
    if connected_secs < 30 {
        return false;
    }
    if has_peer_bssid {
        current_rssi_dbm <= -76 && low_rssi_secs >= 12
    } else {
        current_rssi_dbm <= -82 && low_rssi_secs >= 20
    }
}

fn connect_and_bridge(
    dev: &VfioPciDevice,
    mvm: &mut MvmClient<'_>,
    nvm: &NvmInfo,
    tap: &mut TapDevice,
    ap: &ScannedAp,
    tap_mac: [u8; 6],
    our_mac: [u8; 6],
    passphrase: Option<&str>,
    min_security: Option<&str>,
    shared_status: Option<&Arc<Mutex<WifiDaemonStatus>>>,
    status_file: Option<&Path>,
    cmd_rx: Option<&mpsc::Receiver<DaemonCmd>>,
    mut on_auth_pin: Option<&mut dyn FnMut(&str)>,
) -> Result<BridgeExit> {
    let safe_ssid = sanitize_ssid_display(&ap.ssid);
    if !ap_satisfies_security_policy(&ap.security, passphrase.is_some(), min_security) {
        bail!(
            "Refusing evil-twin security downgrade on '{}' ({}; min_security={min_security:?})",
            safe_ssid,
            ap.security
        );
    }
    let use_sae = matches!(
        ap.security,
        WifiSecurity::Wpa3Sae | WifiSecurity::Wpa2Wpa3Transition
    );
    let needs_wpa2 = matches!(ap.security, WifiSecurity::Wpa2Psk);
    let mut sae_session = if use_sae {
        let pass = passphrase.context(
            "Target AP uses WPA3-SAE, so a passphrase is required to connect",
        )?;
        info!(
            ssid = %safe_ssid,
            bssid = %ap.bssid_string(),
            ch = ap.channel,
            rssi = ap.rssi_dbm,
            "Deriving WPA3-SAE NIST P-256 Password Element (Dragonfly Hunt-and-Peck)…"
        );
        Some(SaeSession::new(pass, ap.bssid, our_mac)?)
    } else {
        None
    };
    let mut handshake = if needs_wpa2 {
        let pass = passphrase.context(
            "Target AP uses WPA2-PSK, so a passphrase is required to connect",
        )?;
        if !is_valid_wpa2_passphrase_or_psk(pass) {
            bail!(
                "Invalid WPA2-PSK credential (expected 8..=63 printable ASCII bytes or 64-hex raw PMK)"
            );
        }
        // Negotiate 802.11w PMF (and AKM 6 SHA256 if advertised) whenever AP supports MFPC/MFPR
        let use_sha256_akm = ap.rsn_psk_sha256 && (ap.rsn_mfpr || ap.rsn_mfpc);
        let use_pmf = ap.rsn_mfpc || ap.rsn_mfpr || use_sha256_akm;
        info!(
            ssid = %safe_ssid,
            bssid = %ap.bssid_string(),
            ch = ap.channel,
            rssi = ap.rssi_dbm,
            pmf = use_pmf,
            sha256_akm = use_sha256_akm,
            "Deriving WPA2-PSK PMK…"
        );
        Some(Wpa2Handshake::new_with_pmf(
            pass,
            &ap.ssid,
            ap.bssid,
            our_mac,
            Some(ap.rsn_ie_raw.as_slice()),
            use_pmf,
            use_sha256_akm,
        ))
    } else {
        None
    };

    let basic_rate = if ap.is_5ghz() {
        RATE_6M_5GHZ_ANT_A
    } else {
        RATE_1M_24GHZ_ANT_A
    };
    let (phy_width, ctrl_pos) = ap.phy_width_and_ctrl_pos();
    let use_qos = ap.wmm_supported;
    let use_he = ap.wifi6_he && nvm.wifi6_11ax();
    let ht_or_vht = ap.ht_cap || ap.vht_cap || use_he;
    let bw_mhz = match phy_width {
        3 => 160,
        2 => 80,
        1 => 40,
        _ => 20,
    };
    info!(
        ssid = %safe_ssid,
        bssid = %ap.bssid_string(),
        ch = ap.channel,
        bw_mhz,
        ctrl_pos = format_args!("0x{ctrl_pos:02x}"),
        ht = ap.ht_cap,
        vht = ap.vht_cap,
        he = use_he,
        bss_color = ap.he_bss_color,
        wmm = ap.wmm_supported,
        "Negotiating high-throughput AX201 link parameters"
    );

    // 1. Setup AX201 PHY (20/40/80 MHz + RLC RX chains), MAC, Binding (CDB lmac_id), AP Station, and Gen2 TVQM TX Queues
    mvm.add_phy_context(ap.channel, ap.is_5ghz(), phy_width, ctrl_pos, nvm.rx_chains)?;
    mvm.set_mac_context(
        false,
        our_mac,
        ap.bssid,
        ap.is_5ghz(),
        ap.beacon_interval,
        false,
        0,
        use_qos,
    )?;
    mvm.add_binding_context(ap.is_5ghz())?;
    mvm.set_ap_station(false, AP_STA_ID, ap.bssid, false, false, 0, 0, false)?;

    let mut mgmt_txq = Gen2TxQueue::open(dev, mvm, AP_STA_ID, IWL_MGMT_TID)?;
    let mut data_txq = match Gen2TxQueue::open(dev, mvm, AP_STA_ID, IWL_DATA_TID_BE) {
        Ok(q) => q,
        Err(e) => {
            // Halt AX201 DMA before `mgmt_txq` drops and unmaps its VT-d IOMMU rings!
            mvm.regs().stop_and_reset();
            return Err(e);
        }
    };
    // Declared AFTER txqs so Rust drops it FIRST -> stops AX201 DMA before txq VT-d unmap!
    let _stop_hw_before_unmap = ResetOnDrop(mvm.regs());

    mvm.start_session_protection(2500)?;

    let mut seq_num: u16 = 1;
    let mut next_seq = || {
        let s = seq_num;
        seq_num = (seq_num + 1) & 0x0fff;
        s
    };
    let mut qos_tid0_seq: u16 = 0;

    // 2. 802.11 Authentication (WPA3-SAE Dragonfly P-256 OR Open System)
    let mut authed = false;
    let mut next_tx = Instant::now();
    if let Some(sae) = sae_session.as_mut() {
        let mut sae_commit_done = false;
        let mut sae_confirm_payload: Option<Vec<u8>> = None;
        let mut anti_clog_token: Option<Vec<u8>> = None;
        let mut anti_clog_retries = 0u8;
        let mut retry_tick = 0u32;
        let auth_deadline = Instant::now() + Duration::from_secs(5);

        while Instant::now() < auth_deadline && !authed && !SHUTDOWN.load(Ordering::Relaxed) {
            if Instant::now() >= next_tx {
                // Keep alternating Commit retransmissions even after a peer Commit arrives:
                // if our initial Commit was lost over RF and a spoofed Commit arrived first,
                // resending Commit ensures the real AP still replies and completes SAE!
                let send_commit = !sae_commit_done || (retry_tick % 2 == 1);
                if send_commit {
                    let payload = sae.build_commit_payload(anti_clog_token.as_deref());
                    let frame = build_sae_auth_frame(
                        ap.bssid,
                        our_mac,
                        SAE_SEQ_COMMIT,
                        SAE_STATUS_SUCCESS,
                        &payload,
                        next_seq(),
                    );
                    mgmt_txq.send_80211_frame(
                        mvm.regs(),
                        &frame,
                        24,
                        false,
                        true,
                        Some(basic_rate),
                    )?;
                    info!(
                        bssid = %ap.bssid_string(),
                        ch = ap.channel,
                        has_token = anti_clog_token.is_some(),
                        "Sent WPA3-SAE Commit (Group 19 / NIST P-256)"
                    );
                } else if let Some(ref confirm_body) = sae_confirm_payload {
                    let frame = build_sae_auth_frame(
                        ap.bssid,
                        our_mac,
                        SAE_SEQ_CONFIRM,
                        SAE_STATUS_SUCCESS,
                        confirm_body,
                        next_seq(),
                    );
                    mgmt_txq.send_80211_frame(
                        mvm.regs(),
                        &frame,
                        24,
                        false,
                        true,
                        Some(basic_rate),
                    )?;
                    info!(bssid = %ap.bssid_string(), "Sent WPA3-SAE Confirm");
                }
                retry_tick = retry_tick.wrapping_add(1);
                next_tx = Instant::now() + Duration::from_millis(600);
            }

            for pkt in mvm.drain_rx(40)? {
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == 0x1c {
                    mgmt_txq.on_tx_resp(pkt.sequence);
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                    if let Some(RxFrame::AuthResp {
                        algo,
                        seq,
                        status,
                        body,
                        ..
                    }) = parse_rx_mpdu_frame(&pkt.payload, &ap.bssid, &our_mac)
                    {
                        if algo != SAE_AUTH_ALGO {
                            continue;
                        }
                        if seq == SAE_SEQ_COMMIT && status == SAE_STATUS_ANTI_CLOGGING_TOKEN {
                            let token_group = if body.len() >= 2 {
                                u16::from_le_bytes([body[0], body[1]])
                            } else {
                                0
                            };
                            if !sae_commit_done
                                && anti_clog_retries < 1
                                && token_group == SAE_GROUP_P256
                                && body.len() > 2
                                && body.len() - 2 <= SAE_MAX_ANTI_CLOG_TOKEN_LEN
                            {
                                anti_clog_retries += 1;
                                anti_clog_token = Some(body[2..].to_vec());
                                info!(
                                    token_len = body.len() - 2,
                                    "Received WPA3-SAE Anti-Clogging Token — retrying Commit!"
                                );
                                next_tx = Instant::now();
                            }
                            continue;
                        }
                        if status != SAE_STATUS_SUCCESS {
                            // Do not immediately abort on a single unauthenticated error frame (anti-spoofing DoS)
                            warn!(
                                seq,
                                status,
                                "Ignoring non-success WPA3-SAE Auth frame while awaiting authentic AP response"
                            );
                            continue;
                        }
                        if seq == SAE_SEQ_COMMIT {
                            let confirm_body = match sae.handle_peer_commit(&body) {
                                Ok(cb) => cb,
                                Err(e) => {
                                    warn!(err = %e, "Ignoring invalid/spoofed WPA3-SAE Commit frame");
                                    continue;
                                }
                            };
                            let frame = build_sae_auth_frame(
                                ap.bssid,
                                our_mac,
                                SAE_SEQ_CONFIRM,
                                SAE_STATUS_SUCCESS,
                                &confirm_body,
                                next_seq(),
                            );
                            mgmt_txq.send_80211_frame(
                                mvm.regs(),
                                &frame,
                                24,
                                false,
                                true,
                                Some(basic_rate),
                            )?;
                            sae_commit_done = true;
                            sae_confirm_payload = Some(confirm_body);
                            next_tx = Instant::now() + Duration::from_millis(600);
                            info!(
                                bssid = %ap.bssid_string(),
                                "WPA3-SAE Commit SUCCESS — derived P-256 PMK -> sent Confirm!"
                            );
                        } else if seq == SAE_SEQ_CONFIRM && sae_commit_done {
                            let sae_res = match sae.handle_peer_confirm(&body) {
                                Ok(res) => res,
                                Err(e) => {
                                    warn!(err = %e, "Ignoring invalid/spoofed WPA3-SAE Confirm frame");
                                    continue;
                                }
                            };
                            handshake = Some(Wpa2Handshake::new_sae(
                                sae_res.pmk,
                                ap.bssid,
                                our_mac,
                                Some(ap.rsn_ie_raw.as_slice()),
                            ));
                            info!(
                                pmkid = format_args!("{:02x?}", &sae_res.pmkid[..4]),
                                "WPA3-SAE Dragonfly P-256 Authentication VERIFIED & COMPLETE!"
                            );
                            authed = true;
                            break;
                        }
                    }
                }
            }
        }
        if !authed {
            bail!(
                "Timed out during WPA3-SAE Authentication with {} (commit_done={sae_commit_done})",
                ap.bssid_string()
            );
        }
    } else {
        let auth_deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < auth_deadline && !authed && !SHUTDOWN.load(Ordering::Relaxed) {
            if Instant::now() >= next_tx {
                let auth_req = build_auth_request(ap.bssid, our_mac, next_seq());
                mgmt_txq.send_80211_frame(
                    mvm.regs(),
                    &auth_req,
                    24,
                    false,
                    true,
                    Some(basic_rate),
                )?;
                info!(bssid = %ap.bssid_string(), ch = ap.channel, "Sent 802.11 Open Auth Request");
                next_tx = Instant::now() + Duration::from_millis(500);
            }
            for pkt in mvm.drain_rx(40)? {
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == 0x1c {
                    mgmt_txq.on_tx_resp(pkt.sequence);
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                    if let Some(RxFrame::AuthResp {
                        algo, seq, status, ..
                    }) = parse_rx_mpdu_frame(&pkt.payload, &ap.bssid, &our_mac)
                    {
                        if algo != 0 || seq != 2 {
                            continue;
                        }
                        if status != 0 {
                            warn!(
                                algo,
                                seq,
                                status,
                                "Ignoring non-success 802.11 Open Auth frame while awaiting authentic AP response"
                            );
                            continue;
                        }
                        info!(algo, seq, status, "Received 802.11 Authentication SUCCESS!");
                        authed = true;
                        break;
                    }
                }
            }
        }
        if !authed {
            bail!(
                "Timed out waiting for 802.11 Auth Response from {}",
                ap.bssid_string()
            );
        }
    }
    // Scrub and drop SAE session (PWE, rand_scalar, KCK, PMK) immediately after authentication
    drop(sae_session);

    // 3. 802.11 Association
    let mut assoc_aid: Option<u16> = None;
    let assoc_deadline = Instant::now() + Duration::from_secs(3);
    next_tx = Instant::now();
    while Instant::now() < assoc_deadline && assoc_aid.is_none() && !SHUTDOWN.load(Ordering::Relaxed) {
        if Instant::now() >= next_tx {
            let rsn_ie = handshake.as_ref().map(|h| h.rsn_ie());
            let assoc_req = build_assoc_request(ap, our_mac, rsn_ie, next_seq());
            mgmt_txq.send_80211_frame(mvm.regs(), &assoc_req, 24, false, true, Some(basic_rate))?;
            info!(ssid = %safe_ssid, bssid = %ap.bssid_string(), "Sent 802.11 Association Request");
            next_tx = Instant::now() + Duration::from_millis(500);
        }
        for pkt in mvm.drain_rx(40)? {
            if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == 0x1c {
                mgmt_txq.on_tx_resp(pkt.sequence);
                continue;
            }
            if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                if let Some(RxFrame::AssocResp { status, aid, capability, .. }) =
                    parse_rx_mpdu_frame(&pkt.payload, &ap.bssid, &our_mac)
                {
                    if status != 0 {
                        warn!(
                            status,
                            "Ignoring non-success 802.11 Assoc Response while awaiting authentic AP response"
                        );
                        continue;
                    }
                    if aid == 0 || aid > 2007 {
                        warn!(aid, "Ignoring invalid 802.11 Association ID (must be 1..=2007)");
                        continue;
                    }
                    info!(
                        aid,
                        capability = format_args!("0x{capability:04x}"),
                        "Received 802.11 Association SUCCESS!"
                    );
                    assoc_aid = Some(aid);
                    break;
                }
            }
        }
    }
    let aid = assoc_aid.context("Timed out waiting for 802.11 Association Response")?;

    // Update firmware MAC context & AP station as ASSOCIATED (with HT/VHT/WMM flags), and configure TLC!
    mvm.set_mac_context(
        true,
        our_mac,
        ap.bssid,
        ap.is_5ghz(),
        ap.beacon_interval,
        true,
        aid,
        use_qos,
    )?;
    if let Err(e) = mvm.set_mcast_filter_pass_all(ap.bssid) {
        warn!(err = %e, "MCAST_FILTER_CMD returned warning (IPv6 multicast RA may be filtered)");
    }
    mvm.set_ap_station(
        true,
        AP_STA_ID,
        ap.bssid,
        true,
        true,
        aid,
        phy_width,
        ht_or_vht,
    )?;
    if use_he {
        mvm.configure_he_sta_context(AP_STA_ID, ap)?;
    }
    mvm.configure_tlc_rate_scaling(
        AP_STA_ID,
        ap.is_5ghz(),
        nvm.tx_chains,
        phy_width,
        ap.ht_cap,
        ap.vht_cap,
        use_he,
    )?;

    // 4. WPA2-PSK / WPA3-SAE 4-Way Handshake (if secured)
    let mut encrypted = false;
    let mut initial_gtk_rsc: Option<(u8, u64)> = None;
    if let Some(hs) = handshake.as_mut() {
        let hs_label = if hs.pmf_enabled() { "WPA3-SAE" } else { "WPA2-PSK" };
        info!(protocol = hs_label, "Awaiting 4-Way Handshake EAPOL-Key M1 from AP…");
        let hs_deadline = Instant::now() + Duration::from_secs(6);
        while Instant::now() < hs_deadline && !encrypted && !SHUTDOWN.load(Ordering::Relaxed) {
            for pkt in mvm.drain_rx(40)? {
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == 0x1c {
                    mgmt_txq.on_tx_resp(pkt.sequence);
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                    match parse_rx_mpdu_frame(&pkt.payload, &ap.bssid, &our_mac) {
                        Some(RxFrame::Data {
                            ethertype,
                            protected: rx_prot,
                            payload,
                            ..
                        }) if ethertype == ETHERTYPE_EAPOL => {
                            let action = match hs.handle_eapol(&payload, rx_prot) {
                                Ok(act) => act,
                                Err(e) => {
                                    // Silently drop invalid/spoofed EAPOL frames rather than aborting before real AP responds
                                    warn!(protocol = hs_label, err = %e, "Ignoring invalid/spoofed EAPOL frame during 4-Way Handshake");
                                    continue;
                                }
                            };
                            match action {
                                EapolAction::SendM2(m2) => {
                                    if mgmt_txq.is_full() {
                                        warn!(protocol = hs_label, "mgmt_txq full during M1 flood; skipping M2 transmit");
                                        continue;
                                    }
                                    let frame = build_data_frame(
                                        ap.bssid,
                                        our_mac,
                                        ap.bssid,
                                        ETHERTYPE_EAPOL,
                                        &m2,
                                        next_seq(),
                                        false,
                                    );
                                    if let Err(e) = mgmt_txq.send_80211_frame(
                                        mvm.regs(),
                                        &frame,
                                        24,
                                        false,
                                        true,
                                        Some(basic_rate),
                                    ) {
                                        warn!(protocol = hs_label, err = %e, "Failed transmitting M2; awaiting next AP M1");
                                        continue;
                                    }
                                    info!(protocol = hs_label, "4-Way Handshake: received M1 -> sent signed M2!");
                                }
                                EapolAction::SendM4AndInstall { m4, tk, gtk } => {
                                    let frame = build_data_frame(
                                        ap.bssid,
                                        our_mac,
                                        ap.bssid,
                                        ETHERTYPE_EAPOL,
                                        &m4,
                                        next_seq(),
                                        false,
                                    );
                                    mgmt_txq.send_80211_frame(
                                        mvm.regs(),
                                        &frame,
                                        24,
                                        false,
                                        true,
                                        Some(basic_rate),
                                    )?;
                                    info!(protocol = hs_label, "4-Way Handshake: verified M3 MIC & AP RSN IE -> sent M4!");
                                    std::thread::sleep(Duration::from_millis(25));
                                    let mfp = hs.pmf_enabled();
                                    mvm.install_ccmp_key(
                                        AP_STA_ID,
                                        0,
                                        0,
                                        false,
                                        mfp,
                                        &tk,
                                    )?;
                                    drop(tk);
                                    if let Some(gtk) = gtk {
                                        mvm.install_ccmp_key(
                                            AP_STA_ID,
                                            1,
                                            gtk.key_id,
                                            true,
                                            false,
                                            &gtk.key,
                                        )?;
                                        initial_gtk_rsc = Some((gtk.key_id, gtk.rsc));
                                    }
                                    encrypted = true;
                                    break;
                                }
                                EapolAction::SendGroupM2AndInstall { .. }
                                | EapolAction::SendGroupM2Only(_)
                                | EapolAction::Ignore => {}
                            }
                        }
                        Some(RxFrame::Deauth { reason, .. }) => {
                            // Unauthenticated pre-PTK Deauth is trivially spoofable; warn and await real AP or timeout
                            warn!(
                                protocol = hs_label,
                                reason,
                                "Ignoring unauthenticated Deauth during 4-Way Handshake (anti-spoofing DoS)"
                            );
                        }
                        Some(RxFrame::Disassoc { reason, .. }) => {
                            warn!(
                                protocol = hs_label,
                                reason,
                                "Ignoring unauthenticated Disassoc during 4-Way Handshake (anti-spoofing DoS)"
                            );
                        }
                        _ => {}
                    }
                }
            }
        }
        if !encrypted {
            bail!("Timed out waiting for {hs_label} 4-Way Handshake completion");
        }
    }

    let _ = mvm.stop_session_protection();

    let pmf_protect = encrypted
        && handshake
            .as_ref()
            .map(|h| h.pmf_enabled())
            .unwrap_or(false);

    // Pin minimum security level & persist profile ONLY AFTER cryptographic auth + 4-Way Handshake succeed
    // (or after Open association succeeds when explicitly requested).
    if let Some(cb) = on_auth_pin.as_deref_mut() {
        let verified_pin = if encrypted {
            if use_sae { "wpa3" } else { "wpa2" }
        } else {
            ""
        };
        cb(verified_pin);
    }
    let sec_label = if pmf_protect {
        if use_sae {
            "WPA3-SAE (PMF)".to_string()
        } else {
            "WPA2-PSK (PMF)".to_string()
        }
    } else {
        ap.security.to_string()
    };

    // 5. Link UP! Flip TAP carrier -> triggers DHCP / NetworkManager / Tailscale / WireGuard!
    tap.set_carrier(true)?;
    info!(
        ssid = %safe_ssid,
        bssid = %ap.bssid_string(),
        ch = ap.channel,
        tap = tap.name(),
        encrypted,
        pmf = pmf_protect,
        "LINK UP! Pure-Rust VFIO AX201 <-> TAP L2 bridge is LIVE (ZERO iwlwifi/mac80211)!"
    );

    let phy_mode = if use_he {
        format!("Wi-Fi 6 HE · {bw_mhz} MHz · 2×2")
    } else if ap.is_5ghz() && ap.vht_cap {
        format!("802.11ac VHT · {bw_mhz} MHz · 2×2")
    } else if ap.ht_cap {
        format!("802.11n HT · {bw_mhz} MHz · 2×2")
    } else {
        format!("802.11a/g OFDM · {bw_mhz} MHz")
    };

    if let Some(st) = shared_status {
        let mut s = st.lock().unwrap();
        s.state = "Connected".into();
        s.connected = true;
        s.ssid = Some(ap.ssid.clone());
        s.bssid = Some(ap.bssid_string());
        s.channel = Some(ap.channel);
        s.band = Some(if ap.is_5ghz() { "5 GHz" } else { "2.4 GHz" }.into());
        s.phy_mode = Some(phy_mode.clone());
        s.rx_ba_active = false;
        s.rssi_dbm = Some(ap.rssi_dbm);
        s.security = Some(sec_label);
        s.mac_addr = format_mac(our_mac);
        s.mac_randomized = our_mac != tap_mac;
        s.rx_frames = 0;
        s.tx_frames = 0;
        s.rx_bytes = 0;
        s.tx_bytes = 0;
        s.rx_mbps = 0.0;
        s.tx_mbps = 0.0;
        s.uptime_secs = 0;
        s.last_error = None;
        if let Some(sf) = status_file {
            write_status_file(sf, &s);
        }
    }

    let irq_fd = mvm.irq_fd();
    let tap_fd = tap.as_raw_fd();
    let mut tap_buf = [0u8; 2048];
    let mut rx_frames = 0u64;
    let mut tx_frames = 0u64;
    let mut rx_bytes = 0u64;
    let mut tx_bytes = 0u64;
    let mut prev_rx_bytes = 0u64;
    let mut prev_tx_bytes = 0u64;
    let connected_at = Instant::now();
    let mut last_stats = Instant::now();
    let mut last_rx_activity = Instant::now();
    let mut last_keepalive = Instant::now();
    let mut current_rssi_dbm = ap.rssi_dbm;
    let mut rx_ba_active = false;
    let mut rx_ba_tids = [false; 16];
    let mut ccmp_replay = CcmpReplayFilter::new();
    if let Some((kid, rsc)) = initial_gtk_rsc {
        ccmp_replay.seed_gtk(kid, rsc);
    }
    let mut tx_ba_active = false;
    let mut tx_ba_attempts = 0u8;
    let mut pending_tx_ba_token: Option<u8> = None;
    let mut pending_sa_query: Option<([u8; 2], Instant)> = None;
    let mut last_sa_query_tx: Option<Instant> = None;
    let mut tx_full_since: Option<Instant> = None;
    let mut low_rssi_since: Option<Instant> = None;
    let mut next_tx_ba_try = if use_qos && ht_or_vht {
        Some(Instant::now())
    } else {
        None
    };

    while !SHUTDOWN.load(Ordering::Relaxed) {
        if let Some(rx) = cmd_rx {
            if let Ok(cmd) = rx.try_recv() {
                if matches!(cmd, DaemonCmd::Disconnect | DaemonCmd::Forget { .. }) {
                    let mut deauth = build_deauth_frame(ap.bssid, our_mac, 3, next_seq());
                    if pmf_protect {
                        mark_mgmt_protected(&mut deauth);
                    }
                    let _ = mgmt_txq.send_80211_frame(
                        mvm.regs(),
                        &deauth,
                        24,
                        pmf_protect,
                        true,
                        Some(basic_rate),
                    );
                    std::thread::sleep(Duration::from_millis(15));
                }
                let _ = tap.set_carrier(false);
                return Ok(BridgeExit::Command(cmd));
            }
        }

        // Send periodic QoS Null keepalive on non-HE stations when idle for >= 15s (on mgmt_txq per iwlwifi)
        if use_qos
            && !use_he
            && last_rx_activity.elapsed() >= Duration::from_secs(15)
            && last_keepalive.elapsed() >= Duration::from_secs(15)
        {
            let qnull = build_qos_null_frame(ap.bssid, our_mac, IWL_DATA_TID_BE, next_seq());
            let _ = mgmt_txq.send_80211_frame(
                mvm.regs(),
                &qnull,
                26,
                false,
                true,
                Some(basic_rate),
            );
            last_keepalive = Instant::now();
            debug!("Sent 802.11 QoS Null keepalive probe to AP");
        }

        // Check pending 802.11w STA-side SA Query timeout (recovers from silent AP SA loss!)
        if let Some((_, deadline)) = pending_sa_query
            && Instant::now() >= deadline
        {
            warn!("802.11w SA Query timed out with no protected response from AP — reconnecting!");
            let _ = tap.set_carrier(false);
            return Ok(BridgeExit::Disconnected(
                "802.11w SA Query timeout (AP security association lost)".into(),
            ));
        }

        // Negotiate TX Block Ack A-MPDU for Best-Effort TID 0 (up to 2 attempts)
        if !tx_ba_active
            && let Some(when) = next_tx_ba_try
            && Instant::now() >= when
        {
            tx_ba_attempts += 1;
            pending_tx_ba_token = Some(tx_ba_attempts);
            let mut addba_req = build_addba_request(
                ap.bssid,
                our_mac,
                tx_ba_attempts,
                IWL_DATA_TID_BE,
                64,
                qos_tid0_seq,
                next_seq(),
            );
            if pmf_protect {
                mark_mgmt_protected(&mut addba_req);
            }
            if let Err(e) = mgmt_txq.send_80211_frame(
                mvm.regs(),
                &addba_req,
                24,
                pmf_protect,
                true,
                Some(basic_rate),
            ) {
                warn!(err = %e, "Failed sending TX ADDBA Request");
            } else {
                info!(
                    tid = IWL_DATA_TID_BE,
                    ssn = qos_tid0_seq,
                    attempt = tx_ba_attempts,
                    "Sent 802.11 ADDBA Request (negotiating TX A-MPDU Block Ack)"
                );
            }
            next_tx_ba_try = if tx_ba_attempts < 2 {
                Some(Instant::now() + Duration::from_millis(1500))
            } else {
                None
            };
        }

        // TX flow-control backpressure: stop polling TAP while data_txq is full so ring never overruns
        let active_tx_full = if use_qos {
            data_txq.is_full()
        } else {
            mgmt_txq.is_full()
        };
        if active_tx_full {
            let since = *tx_full_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= Duration::from_secs(2) {
                warn!("TX ring stayed full for >= 2s without firmware completion — triggering reconnect");
                let _ = tap.set_carrier(false);
                return Ok(BridgeExit::Disconnected("TX queue stalled".into()));
            }
        } else {
            tx_full_since = None;
        }

        let mut pfds = [
            libc::pollfd {
                fd: irq_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: tap_fd,
                events: if active_tx_full { 0 } else { libc::POLLIN },
                revents: 0,
            },
        ];
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 10) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            let _ = tap.set_carrier(false);
            bail!("poll() failed: {err}");
        }

        // AX201 RX -> TAP
        if (pfds[0].revents & libc::POLLIN) != 0 || mvm.has_pending_rx() {
            for pkt in mvm.drain_rx_now()? {
                if pkt.group_id == LEGACY_GROUP
                    && pkt.cmd_id == MISSED_BEACONS_NOTIFICATION
                    && pkt.payload.len() >= 12
                {
                    let since_rx = u32::from_le_bytes(pkt.payload[4..8].try_into().unwrap());
                    let consec_missed = u32::from_le_bytes(pkt.payload[8..12].try_into().unwrap());
                    debug!(
                        since_rx,
                        consec_missed,
                        "AX201 firmware MISSED_BEACONS_NOTIFICATION"
                    );
                    if consec_missed >= 25 {
                        warn!(
                            consec_missed,
                            since_rx,
                            "AP beacon loss threshold reached — triggering clean auto-reconnect!"
                        );
                        let _ = tap.set_carrier(false);
                        return Ok(BridgeExit::Disconnected(format!(
                            "Lost AP beacons ({consec_missed} missed)"
                        )));
                    }
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == 0x1c && pkt.payload.len() >= 16 {
                    // TX_CMD completion response (`iwl_mvm_tx_resp`): reclaim TFD slot for flow control
                    data_txq.on_tx_resp(pkt.sequence);
                    mgmt_txq.on_tx_resp(pkt.sequence);
                    let status = u16::from_le_bytes([pkt.payload[8], pkt.payload[9]]);
                    let rate = u32::from_le_bytes(pkt.payload[4..8].try_into().unwrap());
                    debug!(
                        seq = format_args!("0x{:04x}", pkt.sequence),
                        status = format_args!("0x{status:04x}"),
                        rate = format_args!("0x{rate:08x}"),
                        "TX_CMD completion"
                    );
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == BA_NOTIF {
                    // Gen2 `struct iwl_compressed_ba_notif`: reclaim TX A-MPDU window up to `tfd_index`
                    for (q_num, tfd_index) in parse_compressed_ba_notif(&pkt.payload) {
                        data_txq.on_ba_notif(q_num, tfd_index);
                        mgmt_txq.on_ba_notif(q_num, tfd_index);
                    }
                    continue;
                }
                if pkt.group_id == DATA_PATH_GROUP
                    && pkt.cmd_id == TLC_MNG_UPDATE_NOTIF
                    && pkt.payload.len() >= 8
                {
                    let sta_id = pkt.payload[0];
                    let flags = u16::from_le_bytes([pkt.payload[2], pkt.payload[3]]);
                    let val0 = u32::from_le_bytes(pkt.payload[4..8].try_into().unwrap());
                    debug!(
                        sta_id,
                        flags = format_args!("0x{flags:04x}"),
                        val0 = format_args!("0x{val0:08x}"),
                        "Received AX201 firmware TLC rate/AMSDU update notification"
                    );
                    continue;
                }
                if pkt.group_id == LEGACY_GROUP && pkt.cmd_id == REPLY_RX_MPDU_CMD {
                    let replay_opt = if encrypted {
                        Some(&mut ccmp_replay)
                    } else {
                        None
                    };
                    for rx_frame in
                        parse_rx_mpdu_frames_checked(&pkt.payload, &ap.bssid, &our_mac, replay_opt)
                    {
                    match rx_frame {
                        RxFrame::Data {
                            ethertype,
                            protected: rx_prot,
                            payload,
                            ..
                        } if ethertype == ETHERTYPE_EAPOL => {
                            if encrypted && !rx_prot {
                                warn!("Dropped unencrypted post-handshake EAPOL frame on encrypted link");
                                continue;
                            }
                            if let Some(hs) = handshake.as_mut() {
                                match hs.handle_eapol(&payload, rx_prot) {
                                    Ok(EapolAction::SendGroupM2AndInstall { m2, gtk }) => {
                                        let frame = build_data_frame(
                                            ap.bssid,
                                            our_mac,
                                            ap.bssid,
                                            ETHERTYPE_EAPOL,
                                            &m2,
                                            next_seq(),
                                            encrypted,
                                        );
                                        let _ = mgmt_txq.send_80211_frame(
                                            mvm.regs(),
                                            &frame,
                                            24,
                                            encrypted,
                                            true,
                                            Some(basic_rate),
                                        );
                                        if let Err(e) = mvm.install_ccmp_key(
                                            AP_STA_ID,
                                            1,
                                            gtk.key_id,
                                            true,
                                            false,
                                            &gtk.key,
                                        ) {
                                            warn!(key_id = gtk.key_id, err = %e, "Failed rotating Group Key (GTK) in AX201 silicon — tearing down link");
                                            let _ = tap.set_carrier(false);
                                            return Ok(BridgeExit::Disconnected(format!(
                                                "GTK key rotation failed: {e}"
                                            )));
                                        }
                                        ccmp_replay.seed_gtk(gtk.key_id, gtk.rsc);
                                        info!(key_id = gtk.key_id, rsc = gtk.rsc, "Rotated Group Key (GTK)");
                                    }
                                    Ok(EapolAction::SendGroupM2Only(m2)) => {
                                        let frame = build_data_frame(
                                            ap.bssid,
                                            our_mac,
                                            ap.bssid,
                                            ETHERTYPE_EAPOL,
                                            &m2,
                                            next_seq(),
                                            encrypted,
                                        );
                                        let _ = mgmt_txq.send_80211_frame(
                                            mvm.regs(),
                                            &frame,
                                            24,
                                            encrypted,
                                            true,
                                            Some(basic_rate),
                                        );
                                        debug!("Acknowledged duplicate Group Key without reinstalling GTK (KRACK guard)");
                                    }
                                    _ => {}
                                }
                            }
                        }
                        RxFrame::Beacon { rssi_dbm, .. } => {
                            // Beacons are unauthenticated (no BIP/beacon protection): on encrypted links
                            // they must not drive liveness OR the roam decision, or spoofed weak beacons
                            // could force a deauth/rescan loop that sidesteps 802.11w PMF.
                            if !encrypted {
                                last_rx_activity = Instant::now();
                                current_rssi_dbm =
                                    ((current_rssi_dbm as i16 * 3 + rssi_dbm as i16) / 4) as i8;
                            }
                        }
                        RxFrame::Data {
                            dst,
                            src,
                            ethertype,
                            protected: rx_prot,
                            ptk_unicast,
                            payload,
                            rssi_dbm,
                            ..
                        } => {
                            // Block plaintext frame injection (FragAttacks / CVE-2020-24588 class) on encrypted links
                            if encrypted && !rx_prot {
                                debug!(ethertype = format_args!("0x{ethertype:04x}"), "Dropped unencrypted Data frame on encrypted link");
                                continue;
                            }
                            last_rx_activity = Instant::now();
                            // On encrypted links RSSI is taken ONLY from PTK-encrypted unicast frames
                            // (key_id == 0, non-multicast) so Hole196 peers knowing the shared GTK cannot spoof RSSI.
                            if encrypted && ptk_unicast {
                                current_rssi_dbm =
                                    ((current_rssi_dbm as i16 * 3 + rssi_dbm as i16) / 4) as i8;
                            }
                            let (rx_dst, rx_payload) = translate_rx_mac_for_tap(
                                dst,
                                ethertype,
                                &payload,
                                tap_mac,
                                our_mac,
                            );
                            let eth = to_ethernet_frame(rx_dst, src, ethertype, &rx_payload);
                            rx_bytes += eth.len() as u64;
                            let _ = tap.write_frame(&eth);
                            rx_frames += 1;
                        }
                        RxFrame::SaQueryReq {
                            transaction_id,
                            protected: rx_prot,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                warn!("Dropped unprotected 802.11w SA Query Request");
                                continue;
                            }
                            last_rx_activity = Instant::now();
                            let mut resp =
                                build_sa_query_response(ap.bssid, our_mac, transaction_id, next_seq());
                            if pmf_protect {
                                mark_mgmt_protected(&mut resp);
                            }
                            let _ = mgmt_txq.send_80211_frame(
                                mvm.regs(),
                                &resp,
                                24,
                                pmf_protect,
                                true,
                                Some(basic_rate),
                            );
                            debug!(
                                tid = format_args!("{:02x}{:02x}", transaction_id[0], transaction_id[1]),
                                "Answered AP 802.11w SA Query Request (maintaining PMF security association)"
                            );
                        }
                        RxFrame::SaQueryResp {
                            transaction_id,
                            protected: rx_prot,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                warn!("Dropped unprotected 802.11w SA Query Response");
                                continue;
                            }
                            if let Some((expected_tid, _)) = pending_sa_query
                                && expected_tid == transaction_id
                            {
                                pending_sa_query = None;
                                last_rx_activity = Instant::now();
                                info!("802.11w SA Query Response verified — AP security association intact!");
                            }
                        }
                        RxFrame::AddbaReq {
                            dialog_token,
                            tid,
                            buf_size,
                            ssn,
                            protected: rx_prot,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                warn!(tid, "Dropped unprotected ADDBA Request (802.11w PMF enforced)");
                                continue;
                            }
                            if tid >= 8 {
                                warn!(tid, "Dropped invalid ADDBA Request with TID >= 8");
                                continue;
                            }
                            last_rx_activity = Instant::now();
                            let win = buf_size.clamp(1, 64);
                            if (tid as usize) < rx_ba_tids.len() && rx_ba_tids[tid as usize] {
                                // Remove existing AX201 BAID before re-allocating to prevent QuZ UMAC SW_ERR 0x2010350b
                                let _ = mvm.remove_rx_ba_session(AP_STA_ID, tid);
                                rx_ba_tids[tid as usize] = false;
                            }
                            let status = match mvm.add_rx_ba_session(AP_STA_ID, tid, ssn, win) {
                                Ok(_baid) => {
                                    if (tid as usize) < rx_ba_tids.len() {
                                        rx_ba_tids[tid as usize] = true;
                                    }
                                    rx_ba_active = true;
                                    0u16
                                }
                                Err(e) => {
                                    warn!(tid, ssn, win, err = %e, "Failed installing RX BA session; declining ADDBA");
                                    37u16 // IEEE80211_STATUS_REQUEST_DECLINED
                                }
                            };
                            let mut resp = build_addba_response(
                                ap.bssid,
                                our_mac,
                                dialog_token,
                                status,
                                tid,
                                win,
                                next_seq(),
                            );
                            if pmf_protect {
                                mark_mgmt_protected(&mut resp);
                            }
                            let _ = mgmt_txq.send_80211_frame(
                                mvm.regs(),
                                &resp,
                                24,
                                pmf_protect,
                                true,
                                Some(basic_rate),
                            );
                            info!(
                                dialog_token,
                                tid,
                                ssn,
                                win,
                                status,
                                "Responded to AP ADDBA Request (RX A-MPDU Block Ack)"
                            );
                        }
                        RxFrame::AddbaResp {
                            dialog_token,
                            status,
                            tid,
                            buf_size,
                            protected: rx_prot,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                warn!(tid, "Dropped unprotected ADDBA Response (802.11w PMF enforced)");
                                continue;
                            }
                            if tid != IWL_DATA_TID_BE || pending_tx_ba_token != Some(dialog_token) {
                                debug!(tid, dialog_token, "Dropped unsolicited or mismatched ADDBA Response");
                                continue;
                            }
                            pending_tx_ba_token = None;
                            if status == 0 {
                                if let Err(e) = mvm.enable_tx_ba_tid(AP_STA_ID, tid) {
                                    warn!(tid, err = %e, "Failed enabling TX BA in AX201 silicon");
                                } else {
                                    tx_ba_active = true;
                                    next_tx_ba_try = None;
                                    info!(
                                        dialog_token,
                                        tid,
                                        buf_size,
                                        "AP accepted TX ADDBA — TX A-MPDU Block Ack is LIVE!"
                                    );
                                }
                            } else {
                                warn!(dialog_token, tid, status, "AP declined TX ADDBA Request");
                            }
                        }
                        RxFrame::Delba {
                            tid,
                            initiator,
                            protected: rx_prot,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                warn!(tid, "Dropped unprotected DELBA (802.11w PMF enforced)");
                                continue;
                            }
                            if tid >= 8 {
                                warn!(tid, "Dropped invalid DELBA with TID >= 8");
                                continue;
                            }
                            info!(tid, initiator, "Received 802.11 DELBA from AP");
                            if initiator {
                                let _ = mvm.remove_rx_ba_session(AP_STA_ID, tid);
                                if (tid as usize) < rx_ba_tids.len() {
                                    rx_ba_tids[tid as usize] = false;
                                }
                                rx_ba_active = rx_ba_tids.iter().any(|&a| a);
                            } else if tid == IWL_DATA_TID_BE {
                                tx_ba_active = false;
                            }
                        }
                        RxFrame::Deauth {
                            reason,
                            protected: rx_prot,
                            unicast,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                // IEEE 802.11w §12.6.13: ONLY individually addressed (unicast) unprotected
                                // Deauth reason 6/7 triggers a protected SA Query! Broadcast frames are dropped.
                                if unicast
                                    && (reason == 6 || reason == 7)
                                    && pending_sa_query.is_none()
                                    && last_sa_query_tx
                                        .map(|t| t.elapsed() >= Duration::from_secs(2))
                                        .unwrap_or(true)
                                {
                                    let mut tid = [0u8; 2];
                                    rand::rngs::OsRng.fill_bytes(&mut tid);
                                    let mut saq =
                                        build_sa_query_request(ap.bssid, our_mac, tid, next_seq());
                                    mark_mgmt_protected(&mut saq);
                                    if mgmt_txq
                                        .send_80211_frame(
                                            mvm.regs(),
                                            &saq,
                                            24,
                                            true,
                                            true,
                                            Some(basic_rate),
                                        )
                                        .is_ok()
                                    {
                                        pending_sa_query =
                                            Some((tid, Instant::now() + Duration::from_secs(1)));
                                        last_sa_query_tx = Some(Instant::now());
                                        info!(
                                            reason,
                                            "Unprotected Deauth under PMF — sent 802.11w SA Query to verify AP state"
                                        );
                                    }
                                } else {
                                    warn!(reason, "Dropped spoofed/unprotected 802.11 Deauth (802.11w PMF enforced!)");
                                }
                                continue;
                            }
                            warn!(reason, "Received 802.11 Deauthentication from AP");
                            let _ = tap.set_carrier(false);
                            return Ok(BridgeExit::Disconnected(format!(
                                "Deauthenticated by AP (reason={reason})"
                            )));
                        }
                        RxFrame::Disassoc {
                            reason,
                            protected: rx_prot,
                            unicast,
                            ..
                        } => {
                            if pmf_protect && !rx_prot {
                                if unicast
                                    && (reason == 6 || reason == 7)
                                    && pending_sa_query.is_none()
                                    && last_sa_query_tx
                                        .map(|t| t.elapsed() >= Duration::from_secs(2))
                                        .unwrap_or(true)
                                {
                                    let mut tid = [0u8; 2];
                                    rand::rngs::OsRng.fill_bytes(&mut tid);
                                    let mut saq =
                                        build_sa_query_request(ap.bssid, our_mac, tid, next_seq());
                                    mark_mgmt_protected(&mut saq);
                                    if mgmt_txq
                                        .send_80211_frame(
                                            mvm.regs(),
                                            &saq,
                                            24,
                                            true,
                                            true,
                                            Some(basic_rate),
                                        )
                                        .is_ok()
                                    {
                                        pending_sa_query =
                                            Some((tid, Instant::now() + Duration::from_secs(1)));
                                        last_sa_query_tx = Some(Instant::now());
                                        info!(
                                            reason,
                                            "Unprotected Disassoc under PMF — sent 802.11w SA Query to verify AP state"
                                        );
                                    }
                                } else {
                                    warn!(reason, "Dropped spoofed/unprotected 802.11 Disassoc (802.11w PMF enforced!)");
                                }
                                continue;
                            }
                            warn!(reason, "Received 802.11 Disassociation from AP");
                            let _ = tap.set_carrier(false);
                            return Ok(BridgeExit::Disconnected(format!(
                                "Disassociated by AP (reason={reason})"
                            )));
                        }
                        _ => {}
                    }
                    }
                }
            }
        }

        // TAP -> AX201 TX (QoS Data on Gen2 TVQM data_txq with flow control, capped at 32 frames per poll)
        if (pfds[1].revents & libc::POLLIN) != 0 {
            for _ in 0..32 {
                if (use_qos && data_txq.is_full()) || (!use_qos && mgmt_txq.is_full()) {
                    break;
                }
                match tap.read_frame(&mut tap_buf) {
                    Ok(n) if n >= 14 => {
                        if let Some((dst, src, ethertype, payload)) =
                            parse_ethernet_frame(&tap_buf[..n])
                        {
                            // Block local raw-socket EAPOL injection, 802.3 length frames (< 0x0600), and TX MAC spoofing
                            if ethertype == ETHERTYPE_EAPOL || ethertype < 0x0600 || src != tap_mac {
                                debug!(
                                    ethertype = format_args!("0x{ethertype:04x}"),
                                    "Dropped unauthorized TAP TX frame (EAPOL, < 0x0600, or mismatched source MAC)"
                                );
                                continue;
                            }
                            let tx_payload = translate_tx_mac_for_ota(
                                ethertype,
                                payload,
                                tap_mac,
                                our_mac,
                            );
                            if use_qos {
                                let tid_seq = qos_tid0_seq;
                                qos_tid0_seq = (qos_tid0_seq + 1) & 0x0fff;
                                let frame = build_qos_data_frame(
                                    ap.bssid,
                                    our_mac,
                                    dst,
                                    ethertype,
                                    &tx_payload,
                                    tid_seq,
                                    IWL_DATA_TID_BE,
                                    encrypted,
                                );
                                data_txq.send_80211_frame(
                                    mvm.regs(),
                                    &frame,
                                    26,
                                    encrypted,
                                    false,
                                    None,
                                )?;
                            } else {
                                let frame = build_data_frame(
                                    ap.bssid,
                                    our_mac,
                                    dst,
                                    ethertype,
                                    &tx_payload,
                                    next_seq(),
                                    encrypted,
                                );
                                mgmt_txq.send_80211_frame(
                                    mvm.regs(),
                                    &frame,
                                    24,
                                    encrypted,
                                    false,
                                    None,
                                )?;
                            }
                            tx_frames += 1;
                            tx_bytes += n as u64;
                        }
                    }
                    Ok(_) => break,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        warn!(err = %e, "TAP read error");
                        break;
                    }
                }
            }
        }

        if last_stats.elapsed() >= Duration::from_secs(2) {
            let elapsed_s = last_stats.elapsed().as_secs_f32().max(0.1);
            let rx_mbps = ((rx_bytes.saturating_sub(prev_rx_bytes)) as f32 * 8.0)
                / (elapsed_s * 1_000_000.0);
            let tx_mbps = ((tx_bytes.saturating_sub(prev_tx_bytes)) as f32 * 8.0)
                / (elapsed_s * 1_000_000.0);
            prev_rx_bytes = rx_bytes;
            prev_tx_bytes = tx_bytes;

            if let Some(st) = shared_status {
                let has_peer_bssid = {
                    let mut s = st.lock().unwrap();
                    s.rx_frames = rx_frames;
                    s.tx_frames = tx_frames;
                    s.rx_bytes = rx_bytes;
                    s.tx_bytes = tx_bytes;
                    s.rx_mbps = (rx_mbps * 100.0).round() / 100.0;
                    s.tx_mbps = (tx_mbps * 100.0).round() / 100.0;
                    s.rx_ba_active = rx_ba_active;
                    s.rssi_dbm = Some(current_rssi_dbm);
                    s.uptime_secs = connected_at.elapsed().as_secs();
                    if let Some(sf) = status_file {
                        write_status_file(sf, &s);
                    }
                    let cur_bssid = ap.bssid_string();
                    s.scan_results
                        .iter()
                        .any(|r| r.ssid == ap.ssid && r.bssid != cur_bssid)
                };
                if current_rssi_dbm <= -76 {
                    let since = *low_rssi_since.get_or_insert_with(Instant::now);
                    if should_trigger_mesh_roam(
                        current_rssi_dbm,
                        has_peer_bssid,
                        since.elapsed().as_secs(),
                        connected_at.elapsed().as_secs(),
                    ) {
                        info!(
                            ssid = %safe_ssid,
                            bssid = %ap.bssid_string(),
                            rssi = current_rssi_dbm,
                            has_peer_bssid,
                            "Sustained weak RSSI detected; initiating mesh BSSID roam scan"
                        );
                        let mut deauth = build_deauth_frame(ap.bssid, our_mac, 3, next_seq());
                        if pmf_protect {
                            mark_mgmt_protected(&mut deauth);
                        }
                        let _ = mgmt_txq.send_80211_frame(
                            mvm.regs(),
                            &deauth,
                            24,
                            pmf_protect,
                            true,
                            Some(basic_rate),
                        );
                        let _ = tap.set_carrier(false);
                        return Ok(BridgeExit::RoamNeeded {
                            current_bssid: ap.bssid,
                            current_rssi: current_rssi_dbm,
                        });
                    }
                } else {
                    low_rssi_since = None;
                }
            } else {
                debug!(
                    rx_frames,
                    tx_frames,
                    rx_mbps = format_args!("{rx_mbps:.2}"),
                    tx_mbps = format_args!("{tx_mbps:.2}"),
                    "AX201 <-> TAP bridge traffic counters"
                );
            }
            last_stats = Instant::now();
        }
    }

    // Send clean 802.11 Deauthentication (reason=3 DEAUTH_LEAVING) before halting DMA for shutdown/suspend
    let mut deauth = build_deauth_frame(ap.bssid, our_mac, 3, next_seq());
    if pmf_protect {
        mark_mgmt_protected(&mut deauth);
    }
    let _ = mgmt_txq.send_80211_frame(
        mvm.regs(),
        &deauth,
        24,
        pmf_protect,
        true,
        Some(basic_rate),
    );
    std::thread::sleep(Duration::from_millis(15));

    let _ = tap.set_carrier(false);
    info!(rx_frames, tx_frames, "Shutting down AX201 <-> TAP bridge cleanly");
    Ok(BridgeExit::Shutdown)
}

fn read_line_with_deadline(
    stream: &mut std::os::unix::net::UnixStream,
    max_bytes: usize,
    total_timeout: Duration,
) -> std::io::Result<Zeroizing<String>> {
    let deadline = Instant::now() + total_timeout;
    let mut buf = Vec::with_capacity(256);
    let mut chunk = [0u8; 256];
    loop {
        let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
            buf.zeroize();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "Control request exceeded total deadline",
            ));
        };
        let _ = stream.set_read_timeout(Some(rem));
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(nl) = chunk[..n].iter().position(|&b| b == b'\n') {
                    buf.extend_from_slice(&chunk[..nl]);
                    chunk.zeroize();
                    break;
                }
                if buf.len() + n > max_bytes {
                    buf.zeroize();
                    chunk.zeroize();
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "Control request exceeds 4096 bytes",
                    ));
                }
                buf.extend_from_slice(&chunk[..n]);
                chunk.zeroize();
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                buf.zeroize();
                chunk.zeroize();
                return Err(e);
            }
        }
    }
    let s = String::from_utf8(buf).map_err(|e| {
        let mut raw = e.into_bytes();
        raw.zeroize();
        std::io::Error::new(std::io::ErrorKind::InvalidData, "Invalid UTF-8")
    })?;
    Ok(Zeroizing::new(s))
}

fn bind_control_socket(sock_path: &Path, control_uid: Option<u32>) -> Result<UnixListener> {
    if let Some(parent) = sock_path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let _ = std::fs::remove_file(sock_path);
    let listener = UnixListener::bind(sock_path)
        .with_context(|| format!("Failed binding Wi-Fi control socket {}", sock_path.display()))?;
    // Socket inode allows connect() when `--control-uid` is configured; kernel SO_PEERCRED strictly gates every peer
    let mode = if control_uid.is_some() { 0o666 } else { 0o600 };
    let _ = std::fs::set_permissions(sock_path, std::fs::Permissions::from_mode(mode));
    info!(
        socket = %sock_path.display(),
        control_uid = ?control_uid,
        "Listening on nexum-wifi Unix control socket (SO_PEERCRED enforced)"
    );
    Ok(listener)
}

fn spawn_control_server(
    listener: UnixListener,
    control_uid: Option<u32>,
    status: Arc<Mutex<WifiDaemonStatus>>,
    cmd_tx: mpsc::SyncSender<DaemonCmd>,
) -> Result<()> {

    const MAX_CONCURRENT_CLIENTS: usize = 8;
    let active_clients = Arc::new(AtomicUsize::new(0));
    let last_reject_log = Arc::new(Mutex::new(None::<Instant>));

    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            // Verify peer UID via Linux SO_PEERCRED: allow ONLY root (0) or explicit `--control-uid`
            // (never allow daemon's own UID so sibling daemons cannot control Wi-Fi even if UID were shared!)
            let mut cred = libc::ucred {
                pid: 0,
                uid: u32::MAX,
                gid: u32::MAX,
            };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            let rc = unsafe {
                libc::getsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_PEERCRED,
                    (&mut cred as *mut libc::ucred).cast(),
                    &mut len,
                )
            };
            let authorized = rc == 0 && (cred.uid == 0 || control_uid == Some(cred.uid));
            if !authorized {
                let mut last = last_reject_log.lock().unwrap();
                if last.map(|t| t.elapsed() >= Duration::from_secs(5)).unwrap_or(true) {
                    warn!(
                        peer_uid = cred.uid,
                        peer_pid = cred.pid,
                        "Rejected unauthorized local peer on nexum-wifi control socket"
                    );
                    *last = Some(Instant::now());
                }
                continue;
            }
            if active_clients.fetch_add(1, Ordering::AcqRel) >= MAX_CONCURRENT_CLIENTS {
                active_clients.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            let status = Arc::clone(&status);
            let cmd_tx = cmd_tx.clone();
            let active = Arc::clone(&active_clients);
            std::thread::spawn(move || {
                struct ActiveGuard(Arc<AtomicUsize>);
                impl Drop for ActiveGuard {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                let _guard = ActiveGuard(active);

                let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                let line = match read_line_with_deadline(&mut stream, 4096, Duration::from_secs(2)) {
                    Ok(s) if !s.trim().is_empty() => s,
                    _ => return,
                };
                let mut parsed = serde_json::from_str::<WifiControlRequest>(line.trim());
                drop(line);
                let resp = match &mut parsed {
                    Ok(WifiControlRequest::Status) => WifiControlResponse {
                        ok: true,
                        error: None,
                        status: status.lock().unwrap().clone(),
                    },
                    Ok(WifiControlRequest::Scan) => {
                        if cmd_tx.try_send(DaemonCmd::Scan).is_err() {
                            WifiControlResponse {
                                ok: false,
                                error: Some("Daemon command queue full".into()),
                                status: status.lock().unwrap().clone(),
                            }
                        } else {
                            let mut st = status.lock().unwrap().clone();
                            st.state = "Scanning".into();
                            WifiControlResponse {
                                ok: true,
                                error: None,
                                status: st,
                            }
                        }
                    }
                    Ok(WifiControlRequest::Connect {
                        ssid,
                        passphrase,
                        band,
                        min_security,
                        randomize_mac,
                    }) => {
                        let norm_band = band.clone().unwrap_or_else(|| "auto".into());
                        let valid_min_sec = matches!(
                            min_security.as_deref(),
                            None | Some("wpa3") | Some("wpa2")
                        );
                        if ssid.is_empty() || ssid.len() > 32 {
                            WifiControlResponse {
                                ok: false,
                                error: Some("SSID must be 1..=32 bytes".into()),
                                status: status.lock().unwrap().clone(),
                            }
                        } else if passphrase
                            .as_deref()
                            .map(|p| {
                                let is_raw_pmk =
                                    p.len() == 64 && p.bytes().all(|b| b.is_ascii_hexdigit());
                                p.len() > 63 && !is_raw_pmk
                            })
                            .unwrap_or(false)
                        {
                            WifiControlResponse {
                                ok: false,
                                error: Some(
                                    "Passphrase must be <= 63 bytes (or 64-hex raw PMK)".into(),
                                ),
                                status: status.lock().unwrap().clone(),
                            }
                        } else if !matches!(norm_band.as_str(), "auto" | "5g" | "2g") {
                            WifiControlResponse {
                                ok: false,
                                error: Some("Band must be 'auto', '5g', or '2g'".into()),
                                status: status.lock().unwrap().clone(),
                            }
                        } else if !valid_min_sec {
                            WifiControlResponse {
                                ok: false,
                                error: Some("min_security must be 'wpa3' or 'wpa2'".into()),
                                status: status.lock().unwrap().clone(),
                            }
                        } else {
                            let safe_ssid = sanitize_ssid_display(ssid);
                            if cmd_tx
                                .try_send(DaemonCmd::Connect {
                                    ssid: std::mem::take(ssid),
                                    passphrase: passphrase.take().map(Zeroizing::new),
                                    band: norm_band,
                                    min_security: min_security.take(),
                                    randomize_mac: *randomize_mac,
                                })
                                .is_err()
                            {
                                WifiControlResponse {
                                    ok: false,
                                    error: Some("Daemon command queue full".into()),
                                    status: status.lock().unwrap().clone(),
                                }
                            } else {
                                let mut st = status.lock().unwrap().clone();
                                st.state = format!("Connecting to {safe_ssid}…");
                                WifiControlResponse {
                                    ok: true,
                                    error: None,
                                    status: st,
                                }
                            }
                        }
                    }
                    Ok(WifiControlRequest::Disconnect) => {
                        let _ = cmd_tx.try_send(DaemonCmd::Disconnect);
                        let mut st = status.lock().unwrap().clone();
                        st.state = "Disconnecting…".into();
                        WifiControlResponse {
                            ok: true,
                            error: None,
                            status: st,
                        }
                    }
                    Ok(WifiControlRequest::Forget { ssid }) => {
                        let _ = cmd_tx.try_send(DaemonCmd::Forget {
                            ssid: std::mem::take(ssid),
                        });
                        let st = status.lock().unwrap().clone();
                        WifiControlResponse {
                            ok: true,
                            error: None,
                            status: st,
                        }
                    }
                    Err(e) => WifiControlResponse {
                        ok: false,
                        error: Some(format!("Invalid request: {e}")),
                        status: status.lock().unwrap().clone(),
                    },
                };
                if let Ok(mut bytes) = serde_json::to_vec(&resp) {
                    bytes.push(b'\n');
                    let _ = stream.write_all(&bytes);
                }
            });
        }
    });
    Ok(())
}

fn run_daemon(
    args: &Args,
    dev: &VfioPciDevice,
    regs: &NicRegs<'_>,
    ucode: &ParsedUcode,
    msix_fds: &[OwnedFd],
    our_mac: [u8; 6],
) -> Result<()> {
    let mut tap = TapDevice::open(&args.tap)?;
    if let Err(e) = tap.configure_mac_and_up(our_mac) {
        debug!(tap = tap.name(), err = %e, "Using pre-configured persistent TAP (unprivileged mode)");
    }

    let mut profiles = WifiProfileStore::load(&args.profiles_file);
    let shared_status = Arc::new(Mutex::new(WifiDaemonStatus {
        state: "Starting".into(),
        connected: false,
        tap_iface: tap.name().to_string(),
        mac_addr: format_mac(our_mac),
        iommu_group: dev.group_id(),
        saved_ssids: profiles.saved_ssids(),
        ..Default::default()
    }));
    write_status_file(&args.status_file, &shared_status.lock().unwrap());

    // Pre-bind Unix control socket BEFORE applying Landlock + Seccomp-BPF so `WifiVfio` can kill
    // socket/connect/bind/listen/chmod* post-sandbox (blocks abstract Unix socket confinement bypass).
    let control_listener = bind_control_socket(&args.control_socket, args.control_uid)?;

    // VFIO PCI/DMA/MSIX, TAP wlan-rs0, firmware, and control.sock are now open in memory:
    // confine filesystem via Landlock strictly to our runtime & state directories and
    // install the WifiVfio x86_64 Seccomp-BPF allowlist BEFORE spawning control threads!
    {
        let mut ll_paths: Vec<(&Path, LandlockAccess)> = Vec::new();
        for candidate in [
            args.control_socket.parent(),
            args.status_file.parent(),
            args.profiles_file.parent(),
        ]
        .into_iter()
        .flatten()
        {
            if !candidate.as_os_str().is_empty()
                && !ll_paths.iter().any(|(existing, _)| *existing == candidate)
            {
                ll_paths.push((candidate, LandlockAccess::ReadWrite));
            }
        }
        let ll_abi = apply_landlock(&ll_paths)?;
        apply_seccomp(SeccompProfile::WifiVfio)?;
        info!(
            landlock_abi = ll_abi,
            seccomp = true,
            "nexum-wifi confined with in-process Landlock + Seccomp-BPF"
        );
    }

    let (cmd_tx, cmd_rx) = mpsc::sync_channel::<DaemonCmd>(16);
    spawn_control_server(
        control_listener,
        args.control_uid,
        Arc::clone(&shared_status),
        cmd_tx,
    )?;

    let mut desired_target: Option<DesiredTarget> = profiles
        .last_ssid
        .as_ref()
        .and_then(|s| profiles.profiles.get(s))
        .filter(|p| p.auto_connect)
        .map(|p| DesiredTarget {
            ssid: p.ssid.clone(),
            passphrase: p.passphrase.clone().map(Zeroizing::new),
            band: p.band.clone(),
            min_security: p.min_security.clone(),
            randomize_mac: p.randomize_mac,
            random_mac: p.random_mac.as_deref().and_then(parse_mac_str),
            persist_on_connect: false,
        });

    let mut pending_cmd: Option<DaemonCmd> = None;
    // Consecutive authentication (SAE / 4-way) failures, for exponential retry backoff.
    let mut auth_failures: u32 = 0;

    while !SHUTDOWN.load(Ordering::Relaxed) {
        // Apply any queued command from Unix control socket
        let next_cmd = pending_cmd.take().or_else(|| cmd_rx.try_recv().ok());
        let mut force_scan = false;
        if let Some(cmd) = next_cmd {
            match cmd {
                DaemonCmd::Scan => {
                    force_scan = true;
                }
                DaemonCmd::Disconnect => {
                    auth_failures = 0;
                    desired_target = None;
                    let _ = tap.set_carrier(false);
                    let mut s = shared_status.lock().unwrap();
                    s.state = "Disconnected".into();
                    s.connected = false;
                    s.ssid = None;
                    s.bssid = None;
                    s.channel = None;
                    s.band = None;
                    s.phy_mode = None;
                    s.rx_ba_active = false;
                    s.rssi_dbm = None;
                    s.security = None;
                    s.rx_mbps = 0.0;
                    s.tx_mbps = 0.0;
                    s.uptime_secs = 0;
                    write_status_file(&args.status_file, &s);
                }
                DaemonCmd::Forget { ssid } => {
                    auth_failures = 0;
                    profiles.profiles.remove(&ssid);
                    if profiles.last_ssid.as_deref() == Some(ssid.as_str()) {
                        profiles.last_ssid = None;
                    }
                    if let Err(e) = profiles.save(&args.profiles_file) {
                        warn!(err = %e, "Failed persisting Wi-Fi profile store after Forget");
                    }
                    let was_target = desired_target
                        .as_ref()
                        .map(|t| t.ssid == ssid)
                        .unwrap_or(false);
                    if was_target {
                        desired_target = None;
                        let _ = tap.set_carrier(false);
                    }
                    let mut s = shared_status.lock().unwrap();
                    s.saved_ssids = profiles.saved_ssids();
                    for ap in &mut s.scan_results {
                        if ap.ssid == ssid {
                            ap.saved = false;
                        }
                    }
                    if was_target {
                        s.state = "Disconnected".into();
                        s.connected = false;
                        s.ssid = None;
                        s.bssid = None;
                        s.channel = None;
                        s.band = None;
                        s.phy_mode = None;
                        s.rx_ba_active = false;
                        s.rssi_dbm = None;
                        s.security = None;
                        s.rx_mbps = 0.0;
                        s.tx_mbps = 0.0;
                        s.uptime_secs = 0;
                    }
                    write_status_file(&args.status_file, &s);
                    info!(ssid = %sanitize_ssid_display(&ssid), "Forgot saved Wi-Fi network profile");
                }
                DaemonCmd::Connect {
                    ssid,
                    passphrase,
                    band,
                    min_security,
                    randomize_mac,
                } => {
                    let existing = profiles.profiles.get(&ssid);
                    let effective_pass: Option<Zeroizing<String>> = passphrase.or_else(|| {
                        existing
                            .and_then(|p| p.passphrase.clone())
                            .map(Zeroizing::new)
                    });
                    // Keep the stronger of requested `min_security` and existing saved pin (never downgrade!)
                    let existing_pin = existing.and_then(|p| p.min_security.as_deref());
                    let effective_min_sec = match (existing_pin, min_security.as_deref()) {
                        (Some("wpa3"), _) | (_, Some("wpa3")) => Some("wpa3".to_string()),
                        (Some("wpa2"), _) | (_, Some("wpa2")) => Some("wpa2".to_string()),
                        _ => None,
                    };
                    let effective_rand = randomize_mac
                        .unwrap_or_else(|| existing.map(|p| p.randomize_mac).unwrap_or(false));
                    let effective_rand_mac = if effective_rand {
                        Some(
                            existing
                                .and_then(|p| p.random_mac.as_deref())
                                .and_then(parse_mac_str)
                                .unwrap_or_else(generate_random_laa_mac),
                        )
                    } else {
                        None
                    };
                    // Do NOT persist profile to disk until connection + authentication SUCCEED (anti-poisoning)
                    {
                        let mut s = shared_status.lock().unwrap();
                        s.last_error = None;
                        write_status_file(&args.status_file, &s);
                    }
                    auth_failures = 0;
                    desired_target = Some(DesiredTarget {
                        ssid,
                        passphrase: effective_pass,
                        band,
                        min_security: effective_min_sec,
                        randomize_mac: effective_rand,
                        random_mac: effective_rand_mac,
                        persist_on_connect: true,
                    });
                }
            }
        }

        // If idle with no target and no scan requested, wait efficiently on control channel
        if desired_target.is_none() && !force_scan {
            let has_scan = !shared_status.lock().unwrap().scan_results.is_empty();
            if has_scan {
                match cmd_rx.recv_timeout(Duration::from_millis(250)) {
                    Ok(cmd) => pending_cmd = Some(cmd),
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                continue;
            }
        }

        // Boot fresh AX201 firmware (~111ms) -> Scan -> Optionally Connect!
        {
            let mut s = shared_status.lock().unwrap();
            s.state = "Scanning".into();
            s.connected = false;
            write_status_file(&args.status_file, &s);
        }

        let mut verified_connection = false;
        let cycle_res: Result<Option<DaemonCmd>> = (|| {
            let (mut mvm, nvm) = boot_ax201(dev, regs, ucode, msix_fds, args.alive_timeout_secs)?;
            // Declared AFTER `mvm` so AX201 DMA halts BEFORE `mvm`'s Gen2DmaState unmaps on exit or error!
            let _stop_hw_before_dma_unmap = ResetOnDrop(regs);
            let mut priority_ssids: Vec<String> = profiles.saved_ssids();
            if let Some(ref target) = desired_target
                && !priority_ssids.contains(&target.ssid)
            {
                priority_ssids.push(target.ssid.clone());
            }
            let pinned = pinned_scan_keys(&profiles);
            let aps = mvm.scan_wifi_prioritized(
                &nvm,
                Duration::from_secs(10),
                &priority_ssids,
                &pinned,
            )?;
            if SHUTDOWN.load(Ordering::Relaxed) {
                return Ok(None);
            }
            {
                let mut s = shared_status.lock().unwrap();
                s.scan_results = aps_to_info(&aps, &profiles);
                s.saved_ssids = profiles.saved_ssids();
                write_status_file(&args.status_file, &s);
            }

            // Pick auto-connect target if none explicitly requested
            if desired_target.is_none() && !force_scan {
                for ap in &aps {
                    if let Some(p) = profiles.profiles.get(&ap.ssid)
                        && p.auto_connect
                    {
                        desired_target = Some(DesiredTarget {
                            ssid: p.ssid.clone(),
                            passphrase: p.passphrase.clone().map(Zeroizing::new),
                            band: p.band.clone(),
                            min_security: p.min_security.clone(),
                            randomize_mac: p.randomize_mac,
                            random_mac: p.random_mac.as_deref().and_then(parse_mac_str),
                            persist_on_connect: false,
                        });
                        break;
                    }
                }
            }

            if let Some(ref target) = desired_target {
                let ssid = &target.ssid;
                let pass = &target.passphrase;
                let band = &target.band;
                let min_sec: Option<String> = target.min_security.clone().or_else(|| {
                    profiles
                        .profiles
                        .get(ssid)
                        .and_then(|p| p.min_security.clone())
                });
                {
                    let mut s = shared_status.lock().unwrap();
                    s.state = format!("Connecting to {}…", sanitize_ssid_display(ssid));
                    write_status_file(&args.status_file, &s);
                }
                let raw_candidates = select_target_aps(
                    &aps,
                    ssid,
                    band,
                    pass.is_some(),
                    min_sec.as_deref(),
                )?;
                // Deduplicate by (bssid, channel, rsn_ie_raw) with at most 2 entries per BSSID and
                // cap attempts per cycle (max 4). Never deduplicate strictly by BSSID alone: 1 spoofed
                // beacon claiming WPA3-SAE on a fake channel/RSN IE would otherwise shadow the real AP!
                // Pinned (handshake-verified) BSSes that passed the SAE-only filter above get up to 2
                // reserved slots after the best candidate so rogue SAE beacons cannot crowd them out.
                let candidates = build_connect_candidates(&raw_candidates, |a: &ScannedAp| {
                    pinned.iter().any(|k| {
                        k.0 == a.bssid && k.2 == a.channel && k.1 == a.ssid && k.3 == a.rsn_ie_raw
                    })
                });
                let mut last_err = None;
                for (cand_idx, ap) in candidates.iter().enumerate() {
                    if cand_idx > 0 {
                        // Reset & re-boot AX201 firmware cleanly before trying fallback candidate AP
                        drop(mvm);
                        let (new_mvm, new_nvm) =
                            boot_ax201(dev, regs, ucode, msix_fds, args.alive_timeout_secs)?;
                        mvm = new_mvm;
                        let _ = new_nvm;
                    }
                    let effective_ota_mac = if target.randomize_mac {
                        target.random_mac.unwrap_or_else(generate_random_laa_mac)
                    } else {
                        our_mac
                    };
                    let mut on_connected = |verified_pin: &str| {
                        verified_connection = true;
                        let existing_pin = profiles
                            .profiles
                            .get(ssid)
                            .and_then(|p| p.min_security.as_deref());
                        let new_pin = match (existing_pin, verified_pin) {
                            (Some("wpa3"), _) | (_, "wpa3") => Some("wpa3".to_string()),
                            (Some("wpa2"), _) | (_, "wpa2") => Some("wpa2".to_string()),
                            _ => None,
                        };
                        // Carry over verified BSS pins (the profile is rebuilt from scratch below)
                        // and MRU-insert this BSS if the connection was keyed.
                        let old_verified_bss: Vec<([u8; 6], u8, Vec<u8>)> = profiles
                            .profiles
                            .get(ssid)
                            .map(|p| p.verified_bss.clone())
                            .unwrap_or_default();
                        let verified_bss =
                            record_verified_bss(&old_verified_bss, verified_pin, ssid, ap);
                        let should_save = target.persist_on_connect
                            || profiles
                                .profiles
                                .get(ssid)
                                .map(|p| p.min_security != new_pin || p.verified_bss != verified_bss)
                                .unwrap_or(false);
                        if should_save {
                            profiles.last_ssid = Some(ssid.clone());
                            profiles.profiles.insert(
                                ssid.clone(),
                                SavedWifiProfile {
                                    ssid: ssid.clone(),
                                    passphrase: pass.as_ref().map(|p| p.as_str().to_owned()),
                                    band: band.clone(),
                                    auto_connect: true,
                                    min_security: new_pin,
                                    randomize_mac: target.randomize_mac,
                                    random_mac: if target.randomize_mac {
                                        Some(format_mac(effective_ota_mac))
                                    } else {
                                        None
                                    },
                                    verified_bss,
                                },
                            );
                            if let Err(e) = profiles.save(&args.profiles_file) {
                                warn!(err = %e, "Failed persisting Wi-Fi profile store after auth");
                            }
                            let mut s = shared_status.lock().unwrap();
                            s.saved_ssids = profiles.saved_ssids();
                            write_status_file(&args.status_file, &s);
                        }
                    };
                    match connect_and_bridge(
                        dev,
                        &mut mvm,
                        &nvm,
                        &mut tap,
                        ap,
                        our_mac,
                        effective_ota_mac,
                        pass.as_deref().map(|s| s.as_str()),
                        min_sec.as_deref(),
                        Some(&shared_status),
                        Some(&args.status_file),
                        Some(&cmd_rx),
                        Some(&mut on_connected),
                    ) {
                        Ok(BridgeExit::Shutdown) => return Ok(None),
                        Ok(BridgeExit::Command(cmd)) => return Ok(Some(cmd)),
                        Ok(BridgeExit::RoamNeeded { current_bssid, current_rssi }) => {
                            info!(
                                from_bssid = %format_mac(current_bssid),
                                current_rssi,
                                "Roaming: triggering fresh scan to select strongest BSSID"
                            );
                            let mut s = shared_status.lock().unwrap();
                            s.state = "Roaming…".into();
                            s.connected = false;
                            write_status_file(&args.status_file, &s);
                            return Ok(None);
                        }
                        Ok(BridgeExit::Disconnected(reason)) => {
                            let mut s = shared_status.lock().unwrap();
                            s.state = "Reconnecting…".into();
                            s.connected = false;
                            s.last_error = Some(reason);
                            write_status_file(&args.status_file, &s);
                            return Ok(None);
                        }
                        Err(e) => {
                            warn!(
                                bssid = %ap.bssid_string(),
                                security = %ap.security,
                                err = %e,
                                "Candidate AP connection failed"
                            );
                            last_err = Some(e);
                        }
                    }
                }
                if let Some(e) = last_err {
                    return Err(e.context(AuthAttemptFailed));
                }
            }

            let mut s = shared_status.lock().unwrap();
            s.state = "Idle".into();
            s.connected = false;
            write_status_file(&args.status_file, &s);
            Ok(None)
        })();

        // Reset `auth_failures` ONLY after a verified cryptographic connection (never on scan-miss
        // or downgrade-rejection errors, which an attacker could trigger to clear exponential backoff!).
        if verified_connection {
            auth_failures = 0;
        } else if let Err(e) = &cycle_res
            && e.downcast_ref::<AuthAttemptFailed>().is_some()
        {
            auth_failures = auth_failures.saturating_add(1);
        }
        match cycle_res {
            Ok(Some(cmd)) => pending_cmd = Some(cmd),
            Ok(None) => {
                if desired_target.is_some() && !SHUTDOWN.load(Ordering::Relaxed) {
                    // Interruptible 2s backoff before auto-reconnecting (exits immediately on SIGTERM/suspend)
                    let until = Instant::now() + Duration::from_secs(2);
                    while Instant::now() < until && !SHUTDOWN.load(Ordering::Relaxed) {
                        if let Ok(cmd) = cmd_rx.recv_timeout(Duration::from_millis(150)) {
                            pending_cmd = Some(cmd);
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                let _ = tap.set_carrier(false);
                if SHUTDOWN.load(Ordering::Relaxed) {
                    break;
                }
                warn!(err = %e, "AX201 connection cycle failed; will retry");
                {
                    let mut s = shared_status.lock().unwrap();
                    s.state = "Error".into();
                    s.connected = false;
                    s.rx_mbps = 0.0;
                    s.tx_mbps = 0.0;
                    s.last_error = Some(format!("{e}"));
                    write_status_file(&args.status_file, &s);
                }
                // Authentication failures back off exponentially (3s, 6s, 12s, ... capped at 5 min)
                // so a rogue AP for a saved SSID gets at most a handful of online password guesses
                // per hour without user interaction. A user command still interrupts the wait.
                let backoff = auth_failure_backoff(auth_failures);
                if auth_failures > 1 {
                    warn!(
                        failures = auth_failures,
                        secs = backoff.as_secs(),
                        "Repeated Wi-Fi authentication failures; backing off before retrying"
                    );
                }
                let until = Instant::now() + backoff;
                while Instant::now() < until && !SHUTDOWN.load(Ordering::Relaxed) {
                    if let Ok(cmd) = cmd_rx.recv_timeout(Duration::from_millis(150)) {
                        pending_cmd = Some(cmd);
                        break;
                    }
                }
            }
        }
    }

    let _ = tap.set_carrier(false);
    let _ = std::fs::remove_file(&args.control_socket);
    regs.stop_and_reset();
    Ok(())
}

// Synchronous main() — NEVER use #[tokio::main] here so the process stays strictly
// single-threaded when apply_landlock() runs (no pre-existing unconfined worker threads!).
fn main() -> Result<()> {
    let args = Args::parse();
    if let Some(ref ms) = args.min_security
        && !matches!(ms.as_str(), "wpa2" | "wpa3")
    {
        bail!("Invalid --min-security '{ms}' (expected 'wpa2' or 'wpa3')");
    }

    unsafe {
        // Prevent ptrace attachment and core dumps containing Wi-Fi PSKs/PMKs/PTKs
        libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }

    let level = match args.verbose {
        0 => "info",
        1 => "debug",
        _ => "trace",
    };
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    let ucode = ParsedUcode::load_file(&args.firmware)?;
    info!(
        firmware = %args.firmware.display(),
        human_readable = %ucode.human_readable,
        api_ver = ucode.api_ver,
        build = format_args!("0x{:08x}", ucode.build),
        lmac_sections = ucode.lmac_sections.len(),
        umac_sections = ucode.umac_sections.len(),
        paging_sections = ucode.paging_sections.len(),
        total_bytes = ucode.total_code_bytes(),
        tlvs = ucode.tlv_count,
        "Parsed Intel AX201 TLV firmware image"
    );

    if args.inspect_fw {
        return Ok(());
    }

    let passphrase: Option<Zeroizing<String>> = if let Some(path) = &args.passphrase_file {
        let mut raw = std::fs::read_to_string(path)
            .with_context(|| format!("Failed reading passphrase file {}", path.display()))?;
        let trimmed = Zeroizing::new(raw.lines().next().unwrap_or("").trim_end_matches('\r').to_owned());
        raw.zeroize();
        if trimmed.is_empty() {
            bail!("Passphrase file {} is empty", path.display());
        }
        Some(trimmed)
    } else {
        None
    };

    let (vid, pid) = pci_vendor_device(&args.pci_dev)?;
    if vid != INTEL_VID || pid != AX201_PID {
        bail!(
            "Refusing to bind unexpected PCI device {} ({:04x}:{:04x}, expected Intel AX201 {:04x}:{:04x})",
            args.pci_dev,
            vid,
            pid,
            INTEL_VID,
            AX201_PID
        );
    }

    let dev = VfioPciDevice::open(&args.pci_dev)?;
    let _ = dev.reset();
    let regs = NicRegs::new(dev.bar0());

    let hw_rev = regs.hw_rev();
    let hw_rf_id = regs.hw_rf_id();
    let rfkill = regs.is_hw_rfkill_active();
    let mac = regs.read_mac_addr_otp();
    info!(
        pci = dev.pci_addr(),
        iommu_group = dev.group_id(),
        hw_rev = format_args!("0x{:08x}", hw_rev),
        hw_rf_id = format_args!("0x{:08x}", hw_rf_id),
        otp_mac = %format_mac(mac),
        hw_rfkill = rfkill,
        "Identified Intel AX201 silicon via VFIO BAR0"
    );
    if rfkill {
        bail!("Hardware RF-kill switch is ACTIVE on AX201; unblock rfkill before booting Wi-Fi");
    }

    let msix_fds = dev.enable_msix_eventfds(1)?;

    if args.daemon {
        return run_daemon(&args, &dev, &regs, &ucode, &msix_fds, mac);
    }

    // Open TAP before sandboxing in CLI --connect mode, then apply Landlock (empty FS) + Seccomp!
    let mut cli_tap = if args.connect {
        let tap = TapDevice::open(&args.tap)?;
        if let Err(e) = tap.configure_mac_and_up(mac) {
            warn!(tap = tap.name(), err = %e, "Could not auto-configure TAP MAC/UP (expected if unprivileged with pre-configured TAP)");
        }
        Some(tap)
    } else {
        None
    };
    let abi = apply_landlock(&[])?;
    apply_seccomp(SeccompProfile::WifiVfio)?;
    info!(
        landlock_abi = abi,
        seccomp = true,
        "nexum-wifi CLI mode confined with Landlock + Seccomp-BPF"
    );

    let (mut mvm, nvm) = boot_ax201(&dev, &regs, &ucode, &msix_fds, args.alive_timeout_secs)?;
    let _stop_hw_before_dma_unmap = ResetOnDrop(&regs);
    let result: Result<()> = (|| {
        if args.scan || args.connect {
            let aps = mvm.scan_wifi(&nvm, Duration::from_secs(10))?;
            if SHUTDOWN.load(Ordering::Relaxed) {
                return Ok(());
            }
            if args.scan {
                println!(
                    "\n=== LIVE PURE-RUST VFIO WI-FI SCAN ({} APs found — ZERO iwlwifi/mac80211!) ===",
                    aps.len()
                );
                println!(
                    "{:<32}  {:<17}  {:>4}  {:>7}  {:<10}  {}",
                    "SSID", "BSSID", "CH", "RSSI", "SECURITY", "MODE"
                );
                println!("{}", "-".repeat(82));
                for ap in &aps {
                    let ssid = if ap.ssid.is_empty() {
                        "<hidden>".to_string()
                    } else {
                        sanitize_ssid_display(&ap.ssid)
                    };
                    let (w, _) = ap.phy_width_and_ctrl_pos();
                    let bw = match w {
                        3 => "160MHz",
                        2 => "80MHz",
                        1 => "40MHz",
                        _ => "20MHz",
                    };
                    let mode = if ap.wifi6_he {
                        format!("Wi-Fi 6 ({bw})")
                    } else if ap.vht_cap {
                        format!("11ac ({bw})")
                    } else if ap.ht_cap {
                        format!("11n ({bw})")
                    } else {
                        "802.11".into()
                    };
                    println!(
                        "{:<32}  {:<17}  {:>4}  {:>4}dBm  {:<10}  {}",
                        ssid,
                        ap.bssid_string(),
                        ap.channel,
                        ap.rssi_dbm,
                        ap.security.to_string(),
                        mode
                    );
                }
            }
            if args.connect {
                let target_ssid = args
                    .ssid
                    .as_deref()
                    .context("--ssid <SSID> is required when using --connect")?;
                let min_sec = args.min_security.as_deref();
                let ap = select_target_ap(&aps, target_ssid, &args.band, passphrase.is_some(), min_sec)?;
                info!(
                    ssid = %sanitize_ssid_display(&ap.ssid),
                    bssid = %ap.bssid_string(),
                    ch = ap.channel,
                    rssi = ap.rssi_dbm,
                    security = %ap.security,
                    "Selected target AP for pure-Rust VFIO connection"
                );
                let tap = cli_tap.as_mut().expect("cli_tap opened before sandbox");
                let _ = connect_and_bridge(
                    &dev,
                    &mut mvm,
                    &nvm,
                    tap,
                    ap,
                    mac,
                    mac,
                    passphrase.as_deref().map(|s| s.as_str()),
                    min_sec,
                    None,
                    None,
                    None,
                    None,
                )?;
            }
        }
        Ok(())
    })();

    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mock_ap(ssid: &str, bssid_last: u8, ch: u8, rssi: i8, sec: WifiSecurity) -> ScannedAp {
        ScannedAp {
            bssid: [0x82, 0xaf, 0xca, 0xb9, 0x7c, bssid_last],
            ssid: ssid.into(),
            channel: ch,
            rssi_dbm: rssi,
            security: sec,
            rsn_ie_raw: Vec::new(),
            rsn_mfpc: false,
            rsn_mfpr: false,
            rsn_psk_sha256: false,
            wifi6_he: true,
            he_bss_color: 1,
            he_bss_color_disabled: false,
            he_32bit_ba: false,
            he_ack_enabled: false,
            he_default_pe_dur: 0,
            he_txop_rts_th: 0,
            ht_cap: true,
            ht_secondary_offset: 0,
            vht_cap: true,
            vht_chan_width: 1,
            vht_center_ch: 42,
            vht_center_ch1: 0,
            wmm_supported: true,
            beacon_interval: 100,
            capability: 0x0011,
            beacons_seen: 1,
        }
    }

    #[test]
    fn adversarial_evil_twin_downgrade_to_open_or_wpa2_is_blocked() {
        let rogue_open = mock_ap("CorpNet", 0x01, 40, -20, WifiSecurity::Open);
        let rogue_wpa2 = mock_ap("CorpNet", 0x02, 40, -25, WifiSecurity::Wpa2Psk);
        let real_wpa3 = mock_ap("CorpNet", 0x03, 40, -45, WifiSecurity::Wpa3Sae);

        // 1. Only rogue Open AP present when passphrase is saved -> MUST FAIL!
        assert!(select_target_ap(&[rogue_open.clone()], "CorpNet", "auto", true, None).is_err());

        // 2. Only rogue WPA2-PSK AP present when profile is pinned to WPA3 -> MUST FAIL!
        assert!(select_target_ap(&[rogue_wpa2.clone()], "CorpNet", "auto", true, Some("wpa3")).is_err());

        // 3. When rogue Open (-20 dBm), rogue WPA2 (-25 dBm), and real WPA3 (-45 dBm) all exist,
        //    select_target_ap MUST pick real WPA3 despite weaker RSSI!
        let aps = [rogue_open, rogue_wpa2, real_wpa3];
        let picked = select_target_ap(
            &aps,
            "CorpNet",
            "auto",
            true,
            Some("wpa3"),
        )
        .unwrap();
        assert_eq!(picked.security, WifiSecurity::Wpa3Sae);
        assert_eq!(picked.bssid[5], 0x03);
        // 4. WEP / WPA1 / Enterprise must NEVER be joined in plaintext even when passphrase == None!
        let wep_ap = mock_ap("LegacyWep", 0x04, 6, -30, WifiSecurity::Wep);
        let eap_ap = mock_ap("CorpEap", 0x05, 40, -30, WifiSecurity::Wpa2Enterprise);
        assert!(select_target_ap(&[wep_ap], "LegacyWep", "auto", false, None).is_err());
        assert!(select_target_ap(&[eap_ap], "CorpEap", "auto", false, None).is_err());

        // 5. Even unpinned, once any SAE-capable BSS is seen for the SSID there is NO WPA2-PSK
        //    fallback candidate (a failed SAE must never lead to sending a WPA2 M2).
        let cands = select_target_aps(&aps, "CorpNet", "auto", true, None).unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].security, WifiSecurity::Wpa3Sae);
        let transition = mock_ap("CorpNet", 0x06, 40, -50, WifiSecurity::Wpa2Wpa3Transition);
        let mixed = [aps[1].clone(), transition];
        let cands = select_target_aps(&mixed, "CorpNet", "auto", true, None).unwrap();
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].security, WifiSecurity::Wpa2Wpa3Transition);
        // A WPA2-only network (no SAE BSS seen) still works.
        let wpa2_only = [aps[1].clone()];
        assert_eq!(select_target_aps(&wpa2_only, "CorpNet", "auto", true, None).unwrap().len(), 1);
    }

    fn count_bssid(cands: &[&ScannedAp], bssid: [u8; 6]) -> usize {
        cands.iter().filter(|a| a.bssid == bssid).count()
    }

    #[test]
    fn pinned_real_ap_gets_reserved_slot_against_rogue_sae_flood() {
        // 4 strong rogue SAE BSSIDs + the pinned real SAE AP: the real AP must still be tried.
        let mut aps: Vec<ScannedAp> = (0..4u8)
            .map(|i| mock_ap("HomeNet", 0x20 + i, 36, -30, WifiSecurity::Wpa3Sae))
            .collect();
        let real = mock_ap("HomeNet", 0x10, 36, -60, WifiSecurity::Wpa3Sae);
        let real_bssid = real.bssid;
        aps.push(real);
        let ordered = select_target_aps(&aps, "HomeNet", "auto", true, None).unwrap();
        // Without pins the real AP is crowded out (documents the attack).
        let unpinned = build_connect_candidates(&ordered, |_: &ScannedAp| false);
        assert_eq!(unpinned.len(), MAX_CANDIDATES_PER_CYCLE);
        assert!(!unpinned.iter().any(|a| a.bssid == real_bssid));
        let cands = build_connect_candidates(&ordered, |a: &ScannedAp| a.bssid == real_bssid);
        assert!(cands.len() <= MAX_CANDIDATES_PER_CYCLE);
        assert!(cands.iter().any(|a| a.bssid == real_bssid), "pinned real AP crowded out");
        // Best normal candidate stays first (no "pinned first" roam loop).
        assert_eq!(cands[0].bssid, ordered[0].bssid);

        // Pins never bypass the SAE-only filter: a pinned WPA2 BSS is not a candidate when an
        // SAE-capable BSS exists for the SSID.
        let wpa2_pinned = mock_ap("HomeNet", 0x11, 36, -40, WifiSecurity::Wpa2Psk);
        let wpa2_bssid = wpa2_pinned.bssid;
        let mixed = [mock_ap("HomeNet", 0x30, 36, -30, WifiSecurity::Wpa3Sae), wpa2_pinned];
        let ordered = select_target_aps(&mixed, "HomeNet", "auto", true, None).unwrap();
        let cands = build_connect_candidates(&ordered, |a: &ScannedAp| a.bssid == wpa2_bssid);
        assert!(cands.iter().all(|a| a.security != WifiSecurity::Wpa2Psk));
    }

    #[test]
    fn candidate_per_bssid_cap_holds_for_pinned_entries() {
        let rogue_x = mock_ap("HomeNet", 0x10, 1, -20, WifiSecurity::Wpa3Sae);
        let x = rogue_x.bssid;
        let pinned_x36 = mock_ap("HomeNet", 0x10, 36, -50, WifiSecurity::Wpa3Sae);
        let pinned_x40 = mock_ap("HomeNet", 0x10, 40, -55, WifiSecurity::Wpa3Sae);
        let pinned_x44 = mock_ap("HomeNet", 0x10, 44, -58, WifiSecurity::Wpa3Sae);
        let other_y = mock_ap("HomeNet", 0x40, 36, -70, WifiSecurity::Wpa3Sae);
        let y = other_y.bssid;
        let ordered: Vec<&ScannedAp> =
            vec![&rogue_x, &pinned_x36, &pinned_x40, &pinned_x44, &other_y];
        let cands = build_connect_candidates(&ordered, |a: &ScannedAp| {
            a.bssid == x && a.channel != 1
        });
        assert!(cands.len() <= MAX_CANDIDATES_PER_CYCLE);
        assert_eq!(count_bssid(&cands, x), MAX_CANDIDATES_PER_BSSID);
        assert_eq!(count_bssid(&cands, y), 1);
        assert_eq!(cands.len(), 3);

        // All pinned, same BSSID: still capped at 2 per BSSID.
        let ordered: Vec<&ScannedAp> = vec![&pinned_x36, &pinned_x40, &pinned_x44];
        let cands = build_connect_candidates(&ordered, |_: &ScannedAp| true);
        assert_eq!(cands.len(), MAX_CANDIDATES_PER_BSSID);

        // Duplicate (bssid, channel, rsn) entries are never selected twice.
        let ordered: Vec<&ScannedAp> = vec![&pinned_x36, &pinned_x36, &other_y];
        let cands = build_connect_candidates(&ordered, |_: &ScannedAp| true);
        assert_eq!(cands.len(), 2);
    }

    #[test]
    fn weak_pinned_ap_gets_no_reserved_slot() {
        let rogues: Vec<ScannedAp> = (0..4u8)
            .map(|i| mock_ap("HomeNet", 0x20 + i, 36, -30, WifiSecurity::Wpa3Sae))
            .collect();
        let weak = mock_ap("HomeNet", 0x10, 36, -80, WifiSecurity::Wpa3Sae);
        let weak_bssid = weak.bssid;
        let mut ordered: Vec<&ScannedAp> = rogues.iter().collect();
        ordered.push(&weak);
        let cands = build_connect_candidates(&ordered, |a: &ScannedAp| a.bssid == weak_bssid);
        assert_eq!(cands.len(), MAX_CANDIDATES_PER_CYCLE);
        assert!(!cands.iter().any(|a| a.bssid == weak_bssid));
        // At exactly the roam threshold (-76 dBm) there is no reservation either.
        let edge = mock_ap("HomeNet", 0x10, 36, -76, WifiSecurity::Wpa3Sae);
        let mut ordered: Vec<&ScannedAp> = rogues.iter().collect();
        ordered.push(&edge);
        let cands = build_connect_candidates(&ordered, |a: &ScannedAp| a.bssid == weak_bssid);
        assert!(!cands.iter().any(|a| a.bssid == weak_bssid));
    }

    #[test]
    fn verified_bss_pins_are_mru_capped_and_never_for_open_or_lossy_ssids() {
        let mut ap = mock_ap("HomeNet", 0x10, 36, -50, WifiSecurity::Wpa3Sae);
        ap.rsn_ie_raw = vec![0x30, 0x02, 0x01, 0x00];
        // Open / unkeyed connection: no pin.
        assert!(record_verified_bss(&[], "", "HomeNet", &ap).is_empty());
        // Lossy-decoded SSID: no pin.
        let mut lossy = ap.clone();
        lossy.ssid = "Home\u{FFFD}".into();
        assert!(record_verified_bss(&[], "wpa3", "Home\u{FFFD}", &lossy).is_empty());
        // Keyed: MRU insert, dedup, cap.
        let old: Vec<([u8; 6], u8, Vec<u8>)> =
            (0..8u8).map(|i| ([0xaa, 0, 0, 0, 0, i], 1, vec![0x30, 0x00])).collect();
        let v = record_verified_bss(&old, "wpa3", "HomeNet", &ap);
        assert_eq!(v.len(), MAX_VERIFIED_BSS_PINS);
        assert_eq!(v[0], (ap.bssid, ap.channel, ap.rsn_ie_raw.clone()));
        let v2 = record_verified_bss(&v, "wpa3", "HomeNet", &ap);
        assert_eq!(v2, v, "re-connecting to the MRU BSS must not change the pin list");
    }

    #[test]
    fn auth_failure_backoff_grows_exponentially_and_caps() {
        assert_eq!(auth_failure_backoff(0), Duration::from_secs(3));
        assert_eq!(auth_failure_backoff(1), Duration::from_secs(3));
        assert_eq!(auth_failure_backoff(2), Duration::from_secs(6));
        assert_eq!(auth_failure_backoff(3), Duration::from_secs(12));
        assert_eq!(auth_failure_backoff(8), Duration::from_secs(300));
        assert_eq!(auth_failure_backoff(u32::MAX), Duration::from_secs(300));
        let e = anyhow::anyhow!("SAE timeout").context(AuthAttemptFailed);
        assert!(e.downcast_ref::<AuthAttemptFailed>().is_some());
    }

    #[test]
    fn mesh_roam_hysteresis_prevents_flapping_and_triggers_on_sustained_weak_rssi() {
        // Never roam within first 30s of association
        assert!(!should_trigger_mesh_roam(-85, true, 20, 15));
        // Healthy signal (-65 dBm) never roams
        assert!(!should_trigger_mesh_roam(-65, true, 60, 120));
        // Peer BSSID present: -76 dBm sustained >= 12s triggers roam
        assert!(!should_trigger_mesh_roam(-76, true, 5, 120));
        assert!(should_trigger_mesh_roam(-76, true, 12, 120));
        // No peer BSSID known yet: requires <= -82 dBm for >= 20s
        assert!(!should_trigger_mesh_roam(-78, false, 30, 120));
        assert!(should_trigger_mesh_roam(-82, false, 20, 120));
    }
}
