# cnvi-rs

**A hardened, 100% pure-Rust, userspace wireless stack for Intel CNVi silicon on Linux.**

`cnvi-rs` moves both halves of an Intel CNVi wireless chipset—**Wi-Fi (PCIe via Intel VT-d / VFIO)** and **Bluetooth (USB via `nusb` / `usbfs`)**—out of Ring 0 and into mutually isolated, zero-capability Linux userspace daemons, managed by a single desktop tray & `egui` control panel.

- **Zero Ring-0 Wi-Fi kernel modules:** `iwlwifi`, `iwlmvm`, `mac80211`, and `cfg80211` are completely unloaded. The NIC runs inside an Intel VT-d IOMMU domain via `/dev/vfio/*` and bridges L2 Ethernet frames to a persistent TAP interface (`wlan-rs0`).
- **Zero Ring-0 USB Bluetooth driver (`btusb`):** Bluetooth firmware loading, HCI/L2CAP firewalling, and (in Travel Mode) the entire BLE GATT/SMP/HID host stack run in unprivileged userspace—optionally eliminating `bluetooth.ko` and `bluetoothd` altogether.
- **Strict privilege & trust-boundary separation:** Wi-Fi runs as dedicated `iwlwifi` (`CapEff=0`), Bluetooth runs as dedicated `btintel` (`CapEff=0`), and neither daemon can read the other's secrets or sockets.

---

## Supported Hardware

| Hardware | Wi-Fi PCI ID | Wi-Fi Firmware | Bluetooth USB ID | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Intel Wi-Fi 6 AX201 (CNVi, Gen2 `QuZ` / `22000` family)** | `8086:a0f0` | `iwlwifi-QuZ-a0-hr-b0-77.ucode(.zst)` | `8087:0026` (`ibt-19-0-4.sfi` / `.ddc`) | **Supported & live-verified** |

> Only **1 card** (Intel AX201 CNVi) is currently supported. `iwlwifi-vfio` explicitly verifies PCI vendor `0x8086`, device `0xa0f0`, class `0x028000`, and sole IOMMU group membership before binding. Supporting additional Intel Gen2/Gen3 CNVi/PCIe cards (e.g., AX200, AX210, AX211, BE200) would require matching their context-info/TFD/RFH layout, NVM/firmware TLV format, and PCI/USB IDs.

---

## Workspace Crates & How They Combine

`cnvi-rs` is a 4-crate Cargo workspace whose daemons operate independently under separate Unix identities and converge in a single desktop UI:

```text
                    ┌──────────────────────────────────────────┐
                    │       btintel-tray (Desktop UID 1000)    │
                    │   StatusNotifierItem + egui Control UI   │
                    └──────┬────────────────────────────┬──────┘
           SO_PEERCRED     │                            │  SO_PEERCRED
         /run/iwlwifi-vfio │                            │ /run/btintel-vhci
            /control.sock  │                            │    /control.sock
                           ▼                            ▼
┌────────────────────────────────────┐   ┌──────────────────────────────────────┐
│    iwlwifi-vfio (uid: iwlwifi)     │   │  Full Mode: btintel-vhci (btintel)   │
│  • Pure-Rust VFIO/VT-d AX201 drv   │   │  • Pure-Rust USB BT drv (zero btusb) │
│  • WPA3-SAE P-256, WPA2-PSK, PMF   │   │  • Fail-closed MAC allowlist         │
│  • HW AES-CCMP + VHT80/HE + BA     │   │  • L2CAP/A2MP/ACL/Adv HCI firewall   │
│  • L2 TAP bridge -> wlan-rs0       │   │  • Bridges to /dev/vhci -> BlueZ     │
│  • Zero iwlwifi/mac80211/cfg80211  │   ├──────────────────────────────────────┤
└──────────────────┬─────────────────┘   │ Travel Mode: btintel-ble-uhid        │
                   │ /dev/vfio/<grp>     │  • Pure-Rust BLE host (trouble-host) │
                   │ (VT-d IOMMU)        │  • Zero bluetooth.ko / bluetoothd    │
                   ▼                     │  • Mouse-only HID guard + TOFU hash  │
         ┌───────────────────┐           │  • Direct /dev/uhid input injection  │
         │ Intel AX201 PCIe  │           └──────────────────┬───────────────────┘
         │   (0000:00:14.3)  │                              │ /dev/bus/usb
         └───────────────────┘                              ▼
                                                  ┌───────────────────┐
                                                  │ Intel AX201 USB   │
                                                  │   (8087:0026)     │
                                                  └───────────────────┘
```

### 1. [`iwlwifi-vfio`](iwlwifi-vfio/) — Userspace VT-d Wi-Fi Driver
- Drives the AX201 directly over VFIO BAR0 MMIO + MSI-X `eventfd` interrupts + Intel VT-d DMA rings (with **device-read-only** VT-d mappings for firmware sections, context info, command rings/buffers, RX free ring, TFD rings, and byte-count tables).
- Implements 802.11 scanning, authentication, association, **WPA3-SAE (Dragonfly NIST P-256)**, **WPA2-PSK (SHA-1 & AKM-6 SHA-256)**, **802.11w PMF + SA Query**, hardware AES-CCMP offload, software CCMP PN replay filtering, HT/VHT 80 MHz & Wi-Fi 6 HE negotiation, RX/TX A-MPDU Block Ack, and TX ring flow control.
- Bridges L2 frames to a pre-created persistent TAP device (`wlan-rs0`) managed by NetworkManager for standard IPv4/IPv6 DHCP.
- Persists saved networks (`0600`) in `/var/lib/iwlwifi-vfio/profiles.json` only after authentication succeeds, with post-auth security-floor (`min_security`) downgrade pinning.

### 2. [`btintel-vhci`](btintel-vhci/) — Userspace USB Bluetooth Driver & HCI/L2CAP Firewall
- Replaces kernel `btusb.ko` by driving the AX201 USB Bluetooth controller directly from userspace (`nusb` + `usbfs` isochronous SCO audio), loading `.sfi`/`.ddc` firmware, and exposing a filtered controller to BlueZ via `/dev/vhci`.
- Enforces a **fail-closed BD_ADDR allowlist** (with temporary pairing windows), drops deprecated L2CAP A2MP (`CID 0x0003`) and connectionless L2CAP (`CID 0x0002`), validates L2CAP signaling/ACL reassembly & LE Extended Advertising reports, and pins to the internal CNVi USB port to reject spoofed external dongles.

### 3. [`btintel-ble-uhid`](btintel-ble-uhid/) — Travel Mode (Kernel-Free BLE HID Host)
- Mutually exclusive with `btintel-vhci` + `bluetooth.service` (toggled seamlessly from the tray via a scoped Polkit rule).
- Runs a complete userspace BLE Central / SMP / GATT / HID-over-GATT host (`trouble-host`) directly over USB and injects validated mouse input into Linux `/dev/uhid` with **zero `bluetooth.ko` and zero `bluetoothd`**.
- Enforces LE Secure Connections (P-256), blocks keyboard/system-control HID descriptors by default (anti-BadUSB-over-BLE), and TOFU-pins the peripheral's HID Report Map SHA-256 hash. Supports importing existing BlueZ LESC bonds (`--import-bluez`).

### 4. [`btintel-tray`](btintel-tray/) — Desktop Tray & `egui` Control Panel
- Runs as a normal desktop user service (`btintel-tray.service`), showing live Wi-Fi & Bluetooth status in a StatusNotifierItem tray icon and providing a two-tab `egui` control panel (**Bluetooth** + **Wi-Fi (VFIO)**).
- Communicates with `iwlwifi-vfio` and `btintel-vhci` strictly over `SO_PEERCRED`-authenticated Unix domain sockets, and switches between Full Mode, Travel Mode, and VFIO Wi-Fi via scoped Polkit rules (`deploy/50-btintel-mode.rules`) without root shells.

---

## Security Highlights

- **Isolated UIDs & mutual path denial:** `iwlwifi` (`iwlwifi-vfio.service`) and `btintel` (`btintel-vhci.service`, `btintel-ble-uhid.service`) run under separate system accounts with `InaccessiblePaths=` blocking cross-access to each other's state/runtime directories and `SO_PEERCRED` rejecting unauthorized local peers.
- **Zero capabilities & tight sandboxes:** All three system daemons run with `CapabilityBoundingSet=`, `AmbientCapabilities=`, `NoNewPrivileges=yes`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateIPC=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `MemoryDenyWriteExecute=yes`, `LimitCORE=0`, `MemoryMax=128M`, `prctl(PR_SET_DUMPABLE, 0)`, `DevicePolicy=closed`, and `SystemCallFilter=@system-service` / `~@privileged @resources`:
  - `iwlwifi-vfio.service`: **`1.2 OK`** (`systemd-analyze security`)
  - `btintel-vhci.service`: **`0.7 SAFE`**
  - `btintel-ble-uhid.service`: **`0.7 SAFE`**
- **Over-the-air & DMA hardening:** Hardware VT-d read-only DMA on firmware/command/descriptor rings, `MADV_DONTDUMP` + `Zeroize` on key/DMA buffers, KRACK/FragAttacks/Hole196/PMF/evil-twin downgrade defenses, and 71 adversarial workspace unit tests.

---

## Prerequisites

1. **Linux x86_64 with Intel VT-d enabled** in BIOS/UEFI and kernel cmdline:
   ```text
   intel_iommu=on iommu=pt
   ```
   Verify the AX201 is alone in its IOMMU group:
   ```bash
   ls -l /sys/bus/pci/devices/0000:00:14.3/iommu_group/devices
   ```
2. **Stock Linux firmware files** (from `linux-firmware`):
   - Wi-Fi: `/lib/firmware/iwlwifi-QuZ-a0-hr-b0-77.ucode` (or `.zst`)
   - Bluetooth: `/lib/firmware/intel/ibt-*.sfi` and `.ddc` (or `.zst`)
3. **Kernel modules available:** `vfio-pci`, `tun`, `hci_vhci`, `uhid`.
4. **Rust toolchain** (edition 2024 / Rust 1.85+) and NetworkManager (for `wlan-rs0` DHCP).

---

## Hardware-Specific Configuration Before Installing

The deployment templates in [`deploy/`](deploy/) default to the reference Tiger Lake laptop (`kafkax64`). Check and update these 5 values for your machine before installing:

| Value | Where to check on your machine | Files to update in `deploy/` |
| :--- | :--- | :--- |
| **PCI address** (`0000:00:14.3`) | `lspci -Dnn \| grep -i a0f0` | `iwlwifi-vfio.service`, `iwlwifi-vfio-prep.service`, `90-iwlwifi-vfio-sleep.sh` |
| **IOMMU group** (`10`) | `basename $(readlink -f /sys/bus/pci/devices/<PCI>/iommu_group)` | `iwlwifi-vfio.service` (`DeviceAllow=/dev/vfio/<GRP> rw`), `99-iwlwifi-vfio.rules` |
| **AX201 OTP MAC** | `cat /sys/class/net/wlp*/address` *(before unbinding `iwlwifi`)* | `iwlwifi-vfio-prep.service`, `10-wlan-rs0.link` |
| **Internal USB port** (`3-10`) | `grep -l 0026 /sys/bus/usb/devices/*/idProduct` | `btintel-vhci.service`, `btintel-ble-uhid.service` |
| **Desktop UID** (`1000`) | `id -u` | `iwlwifi-vfio.service`, `btintel-vhci.service` (`--control-uid`), `50-btintel-mode.rules` |

---

## Build, Test & Install

### 1. Build & Run Unit Tests
```bash
cargo test --workspace --all-targets
cargo build --workspace --release
```

### 2. Install Bluetooth Daemons, Firewall, Travel Mode & Tray
```bash
./deploy/install-sandboxed.sh
```
Add any trusted Bluetooth device MACs to `/var/lib/btintel-vhci/allowlist.txt` (or pair them later via the tray's 60-second pairing window), then enable the Bluetooth daemon:
```bash
sudo systemctl enable --now btintel-vhci.service
```

*(Optional — Travel Mode without re-pairing):* Import an existing BlueZ LE Secure Connections mouse bond:
```bash
sudo -u btintel /usr/local/bin/btintel-ble-uhid \
  --import-bluez /var/lib/bluetooth/<ADAPTER_MAC>/<MOUSE_MAC>/info \
  --bond-file /var/lib/btintel-ble-uhid/bonds.json
```

### 3. Install VT-d Userspace Wi-Fi (`iwlwifi-vfio`)
```bash
./deploy/install-wifi-vfio.sh
```
This installs `/usr/local/bin/iwlwifi-vfio`, creates the isolated `iwlwifi` system user, sets up the VT-d + persistent TAP (`wlan-rs0`) prep service, installs the systemd suspend/resume hook (`90-iwlwifi-vfio-sleep.sh`), and enables `iwlwifi-vfio-prep.service` + `iwlwifi-vfio.service`.

### 4. Enable the Desktop Tray & Control Panel
```bash
systemctl --user daemon-reload
systemctl --user enable --now btintel-tray.service
```
Right-click the tray icon and select **Open Control Panel…** to manage both **Bluetooth** (Full Mode / Travel Mode / Allow-list / Pairing) and **Wi-Fi (VFIO)** (scan, connect, disconnect, forget).

---

## Verification

```bash
# 1. Confirm zero Ring-0 Wi-Fi / btusb kernel modules are loaded
lsmod | grep -E '^(iwlwifi|iwlmvm|mac80211|cfg80211|btusb)\b' || echo "ZERO_KERNEL_MODULES"

# 2. Confirm services are active under separate unprivileged accounts
systemctl is-active iwlwifi-vfio.service btintel-vhci.service
systemctl --user is-active btintel-tray.service

# 3. Confirm wlan-rs0 has its hardware MAC & IPv4 lease
ip -4 addr show dev wlan-rs0

# 4. Audit systemd sandbox exposure scores
systemd-analyze security iwlwifi-vfio.service btintel-vhci.service btintel-ble-uhid.service

# 5. Confirm zero Intel VT-d DMAR faults
sudo dmesg | grep -iE 'dmar|iommu fault|pte write' || echo "ZERO_DMAR_FAULTS"
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0** (see [`Cargo.toml`](Cargo.toml)).
