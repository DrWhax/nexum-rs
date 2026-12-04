# nexum-rs

**A hardened, 100% pure-Rust, userspace wireless, L3 network, and encrypted DNS stack for Linux.**

`nexum-rs` replaces the C kernel wireless drivers, `NetworkManager`, and `systemd-resolved` with mutually isolated, sandboxed Rust daemons—managed from a single desktop tray & `egui` control panel:

- **Zero Ring-0 Wi-Fi kernel modules:** `iwlwifi`, `iwlmvm`, `mac80211`, and `cfg80211` are completely unloaded. The Intel AX201 NIC runs inside an Intel VT-d IOMMU domain via `/dev/vfio/*` and bridges L2 Ethernet frames to a persistent TAP interface (`wlan-rs0`).
- **Zero Ring-0 USB Bluetooth driver (`btusb`):** Bluetooth firmware loading, HCI/L2CAP firewalling, and (in Travel Mode) the entire BLE GATT/SMP/HID host stack run in unprivileged userspace—optionally eliminating `bluetooth.ko` and `bluetoothd` altogether.
- **Zero `NetworkManager` / zero C DHCP or kernel IPv6 RA parsers:** A privilege-separated pure-Rust L3 manager (`nexum-netd`) parses untrusted DHCPv4, DHCPv6, and ICMPv6 Router Advertisements inside a **zero-capability, empty-Landlock, Seccomp-BPF-jailed worker** (`CapEff=0`, `execve`/`fork`/`clone`/`ioctl`/`open*` killed with `SIGSYS`).
- **Zero `systemd-resolved`:** A zero-capability pure-Rust stub resolver (`nexum-dnsd`, built on `hickory-resolver`) binds `127.0.0.53:53` via systemd socket activation, enforces DNS-over-TLS (port 853) with automatic **DNS-over-HTTPS (port 443) fallback** and DNSSEC validation, Tailscale MagicDNS split-DNS, DNS rebinding protection, and a time-boxed Captive Portal mode inside an empty Landlock ruleset + Seccomp-BPF allowlist.
- **Four isolated Unix identities + unified in-process Landlock/Seccomp:** `nexum-wifi`, `nexum-bt`, `nexum-net`, and `nexum-dns` cannot access each other's secrets, sockets, or device nodes, and **all 5 system daemons** enforce in-process Landlock LSM + strict x86_64 Seccomp-BPF allowlists via `nexum-sandbox`.

---

## Supported Hardware

| Hardware | Wi-Fi PCI ID | Wi-Fi Firmware | Bluetooth USB ID | Status |
| :--- | :--- | :--- | :--- | :--- |
| **Intel Wi-Fi 6 AX201 (CNVi, Gen2 `QuZ` / `22000` family)** | `8086:a0f0` | `iwlwifi-QuZ-a0-hr-b0-77.ucode(.zst)` | `8087:0026` (`ibt-19-0-4.sfi` / `.ddc`) | **Supported & live-verified** |
| **USB-C Gigabit Ethernet (Realtek RTL8153 / standard USB CDC-ECM 1.10)** | — | None (USB CDC-ECM) | `0bda:8153` (or any CDC-ECM `02:06`) | **Supported & live-verified (`nexum-eth`)** |

> Only **1 wireless card** (Intel AX201 CNVi) is currently supported for the userspace L2 Wi-Fi/BT drivers. `nexum-wifi` explicitly verifies PCI vendor `0x8086`, device `0xa0f0`, class `0x028000`, and sole IOMMU group membership before binding. `nexum-netd` and `nexum-dnsd` are hardware-agnostic and manage any configured Linux Ethernet/TAP interfaces (e.g., `enp0s31f6`, `wlan-rs0`).

---

## Workspace Crates & How They Combine

`nexum-rs` is a 6-crate Cargo workspace whose daemons operate under 4 separate Unix accounts and converge in a single desktop UI:

```text
                    ┌──────────────────────────────────────────────────┐
                    │         nexum-tray (Desktop UID 1000)            │
                    │     StatusNotifierItem + egui Control Panel      │
                    │   [ Bluetooth | Wi-Fi (VFIO) | Network & DNS ]   │
                    └────┬──────────────┬──────────────┬───────────┬───┘
             SO_PEERCRED │              │              │           │ SO_PEERCRED
       /run/nexum-wifi   │  /run/nexum-bt   /run/nexum-netd   /run/nexum-dnsd
                         ▼              ▼              ▼           ▼
┌──────────────────────────────┐ ┌───────────────────────────┐ ┌───────────────────────────┐
│  nexum-wifi (uid: nexum-wifi)│ │ Full: nexum-bt (nexum-bt) │ │ nexum-netd (nexum-net)    │
│ • VT-d VFIO AX201 driver     │ │ • Pure-Rust USB BT driver │ │ • Sup: CAP_NET_ADMIN only │
│ • WPA3-SAE P-256, WPA2, PMF  │ │ • Fail-closed allowlist   │ │ • Worker: CapEff=0,       │
│ • HW AES-CCMP, VHT80/HE, BA  │ │ • HCI/L2CAP/A2MP firewall │ │   Landlock=EMPTY, Seccomp │
│ • L2 TAP bridge -> wlan-rs0  │ │ • /dev/vhci -> BlueZ      │ │ • DHCPv4/DHCPv6/SLAAC     │
│ • Zero iwlwifi/mac80211      │ ├───────────────────────────┤ │ • Static profiles (L3)    │
└──────────────┬───────────────┘ │ Travel: nexum-ble         │ └─────────────┬─────────────┘
               │ /dev/vfio/<grp> │ • Pure-Rust BLE host      │               │ SetDynamicDns
               ▼                 │ • Zero bluetooth.ko       │               │ (SO_PEERCRED)
      ┌─────────────────┐        │ • Mouse-only HID + TOFU   │               ▼
      │ Intel AX201 PCI │        │ • Direct /dev/uhid        │ ┌───────────────────────────┐
      │ (0000:00:14.3)  │        └─────────────┬─────────────┘ │ nexum-dnsd (nexum-dns)    │
      └─────────────────┘                      │ /dev/bus/usb  │ • CapEff=0 (socket-act.)  │
                                               ▼               │ • hickory-dns DoT+DNSSEC  │
                                      ┌─────────────────┐      │ • Tailscale split-DNS     │
                                      │ Intel AX201 USB │      │ • Rebinding guard +       │
                                      │  (8087:0026)    │      │   Captive Portal (5m)     │
                                      └─────────────────┘      │ • Landlock=EMPTY+Seccomp  │
                                                               └───────────────────────────┘
```

### 1. [`nexum-wifi`](nexum-wifi/) — Userspace VT-d Wi-Fi Driver
- Drives the AX201 directly over VFIO BAR0 MMIO + MSI-X `eventfd` interrupts + Intel VT-d DMA rings (with **device-read-only** VT-d mappings for firmware sections, context info, command rings/buffers, RX free ring, TFD rings, and byte-count tables).
- Implements 802.11 scanning, authentication, association, **WPA3-SAE (Dragonfly NIST P-256)**, **WPA2-PSK (SHA-1 & AKM-6 SHA-256)**, **802.11w PMF + SA Query**, hardware AES-CCMP offload, software CCMP PN replay filtering, HT/VHT 80 MHz & Wi-Fi 6 HE negotiation, RX/TX A-MPDU Block Ack, and TX ring flow control.
- Bridges L2 frames to a pre-created persistent TAP device (`wlan-rs0`) with OTP MAC pinning (`10-wlan-rs0.link`), managed at L3 by `nexum-netd`.
- Persists saved networks (`0600`) in `/var/lib/nexum-wifi/profiles.json` only after authentication succeeds, with post-auth security-floor (`min_security`) downgrade pinning.

### 2. [`nexum-bt`](nexum-bt/) — Userspace USB Bluetooth Driver & HCI/L2CAP Firewall
- Replaces kernel `btusb.ko` by driving the AX201 USB Bluetooth controller directly from userspace (`nusb` + `usbfs` isochronous SCO audio), loading `.sfi`/`.ddc` firmware, and exposing a filtered controller to BlueZ via `/dev/vhci`.
- Enforces a **fail-closed BD_ADDR allowlist** (with temporary pairing windows), drops deprecated L2CAP A2MP (`CID 0x0003`) and connectionless L2CAP (`CID 0x0002`), validates L2CAP signaling/ACL reassembly & LE Extended Advertising reports, and pins to the internal CNVi USB port to reject spoofed external dongles.

### 3. [`nexum-ble`](nexum-ble/) — Travel Mode (Kernel-Free BLE HID Host)
- Mutually exclusive with `nexum-bt` + `bluetooth.service` (toggled seamlessly from the tray via a scoped Polkit rule).
- Runs a complete userspace BLE Central / SMP / GATT / HID-over-GATT host (`trouble-host`) directly over USB and injects validated mouse input into Linux `/dev/uhid` with **zero `bluetooth.ko` and zero `bluetoothd`**.
- Enforces LE Secure Connections (P-256), blocks keyboard/system-control HID descriptors by default (anti-BadUSB-over-BLE), and TOFU-pins the peripheral's HID Report Map SHA-256 hash. Supports importing existing BlueZ LESC bonds (`--import-bluez`).

### 4. [`nexum-netd`](nexum-netd/) — Privilege-Separated Pure-Rust L3 Network Manager
- Replaces `NetworkManager` on explicitly configured interfaces (`enp0s31f6`, `wlan-rs0`) while leaving `lo`, `tailscale0`, and `docker0` completely untouched.
- **Privilege separation:** The supervisor opens BPF-filtered `AF_PACKET` DHCPv4, `ICMPv6` RA/RS (`IPV6_HOPLIMIT == 255` RFC 4861 enforcement), and `DHCPv6` (`udp/546`) sockets at startup, hands them via `SCM_RIGHTS` to `nexum-netd --worker`, drops `CAP_NET_RAW` + `CAP_NET_BIND_SERVICE` down to `CAP_NET_ADMIN` only, and confines itself with Landlock + Seccomp-BPF (`NetSupervisor`).
- The `--worker` drops to **`CapEff=0`**, installs an **empty Landlock ruleset** (zero filesystem access), and activates **`NetWorkerStrict` Seccomp-BPF** (killing `execve`, `execveat`, `fork`, `clone`, `ioctl`, `open*`, `socket`, `connect`, `bind`, `ptrace`, `bpf`, `io_uring`, and x32 syscalls).
- Supports DHCPv4 (RFC 2131 with kernel `IFA_CACHEINFO` lease expiration), RFC 7217 opaque IPv6 SLAAC + RDNSS/DNSSL, DHCPv6 (stateless & stateful IA_NA), per-interface route metrics (`enp0s31f6` 100 > `wlan-rs0` 600), and named static profiles (e.g. `switch-static` `10.0.0.1/24`).

### 5. [`nexum-dnsd`](nexum-dnsd/) — Zero-Capability Encrypted Local DNS Stub (`hickory-dns`)
- Replaces `systemd-resolved` on `127.0.0.53:53` (UDP + TCP) using systemd socket activation (`nexum-dnsd.socket`) so the process runs with **`CapEff=0`** from start to finish.
- Forwards general queries exclusively over **DNS-over-TLS (port 853)** to Quad9 (`9.9.9.9` / `2620:fe::9`) and Cloudflare (`1.1.1.1` / `2606:4700:4700::1111`) with **DNSSEC validation** (honoring RFC 4035 `AD` bit semantics), routes Tailscale MagicDNS zones (`*.ts.net.`) to `100.100.100.100:53`, blocks DNS rebinding (`RFC 1918` / loopback / link-local / ULA answers from public upstreams), and supports a time-boxed **Captive Portal mode** (max 15 min) triggered from the tray.
- Confines itself post-init with an **empty Landlock ruleset** and **`DnsResolver` Seccomp-BPF** allowlist.

### 6. [`nexum-tray`](nexum-tray/) & [`nexumctl`](nexumctl/) — Desktop Tray, `egui` Control Panel & CLI
- `nexum-tray` runs as a desktop user service (`nexum-tray.service`), showing live Wi-Fi & Bluetooth status in a StatusNotifierItem tray icon and providing a three-tab `egui` control panel (**Bluetooth**, **Wi-Fi (VFIO)**, and **Network & DNS**).
- `nexumctl` provides a fast CLI (`nexumctl status`, `nexumctl wifi scan|connect --random-mac`, `nexumctl net profile ...`, `nexumctl dns flush|captive`, `nexumctl bt pair|travel|full`) over the same `SO_PEERCRED`-authenticated Unix domain sockets (plus `--json` output for scripting).
- [`nexum-sandbox`](nexum-sandbox/) provides the shared pure-Rust Linux Landlock LSM + x86_64 Seccomp-BPF confinement used by all 5 system daemons.

### 7. [`nexum-eth`](nexum-eth/) — Userspace USB CDC-ECM Gigabit Ethernet Driver
- Replaces kernel `r8152`, `cdc_ether`, and `cdc_ncm` by driving USB 3.x CDC-ECM Gigabit Ethernet adapters (e.g. Realtek RTL8153 `0bda:8153`) directly from unprivileged userspace (`nusb` SuperSpeed pipelined bulk IN/OUT + Interrupt IN carrier/speed notifications + ZLP framing) into persistent TAP `eth-rs0` (managed at L3 by `nexum-netd`).
- Runs as dedicated isolated user `nexum-eth` with **`CapEff=0`**, udev hotplug activation (`99-nexum-eth.rules`), in-process Landlock LSM, and strict `EthUsb` Seccomp-BPF.

---

## Security Highlights

- **Four isolated UIDs & mutual path denial:** `nexum-wifi`, `nexum-bt`, `nexum-net`, and `nexum-dns` run under separate system accounts with `InaccessiblePaths=` blocking cross-access to each other's state/runtime directories and `SO_PEERCRED` rejecting unauthorized local peers.
- **In-process Landlock (ABI v11) + Seccomp-BPF + systemd sandboxes:**
  - `nexum-bt.service`: **`0.7 SAFE`** (`CapEff=0`)
  - `nexum-ble.service`: **`0.7 SAFE`** (`CapEff=0`, `RestrictAddressFamilies=none`)
  - `nexum-wifi.service`: **`1.2 OK`** (`CapEff=0`, VT-d RO DMA)
  - `nexum-dnsd.service`: **`1.3 OK`** (`CapEff=0`, empty Landlock + `DnsResolver` Seccomp-BPF)
  - `nexum-netd.service`: **`1.9 OK`** (supervisor `CAP_NET_ADMIN` + Landlock/Seccomp; worker `CapEff=0` + empty Landlock + `NetWorkerStrict` Seccomp-BPF)
- **Over-the-air, DMA & L3/DNS hardening:** Hardware VT-d read-only DMA on firmware/command/descriptor rings, `MADV_DONTDUMP` + `Zeroize` on key/DMA buffers, KRACK/FragAttacks/Hole196/PMF/evil-twin downgrade defenses, BPF-filtered DHCPv4 sockets, RFC 4861 hop-limit 255 checks, DNS rebinding protection, and **78 workspace unit + sandbox tests**.

---

## Prerequisites

1. **Linux x86_64 with Intel VT-d & Landlock enabled** in BIOS/UEFI and kernel cmdline:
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
4. **Rust toolchain** (edition 2024 / Rust 1.85+).

---

## Hardware-Specific Configuration Before Installing

Run the interactive setup wizard to auto-detect this machine's hardware (Intel AX201 PCI slot, VT-d IOMMU group, OTP MAC, BT USB port, USB CDC-ECM Ethernet adapter, wired NICs, desktop user/UID, Tailscale MagicDNS suffix, and `ntpd-rs`) and generate a tailored deployment bundle with sane defaults:

```bash
nexumctl init --output-dir ./my-host-deploy
# Inspect generated configs, then apply:
sudo ./my-host-deploy/apply.sh
```

Or pass `--yes --dry-run` to preview auto-detected hardware non-interactively.

If configuring manually, the templates in [`deploy/`](deploy/) default to the reference Tiger Lake laptop (`kafkax64`). Check and update these values for your machine:

| Value | Where to check on your machine | Files to update in `deploy/` |
| :--- | :--- | :--- |
| **PCI address** (`0000:00:14.3`) | `lspci -Dnn \| grep -i a0f0` | `nexum-wifi.service`, `nexum-wifi-prep.service`, `90-nexum-wifi-sleep.sh` |
| **IOMMU group** (`10`) | `basename $(readlink -f /sys/bus/pci/devices/<PCI>/iommu_group)` | `nexum-wifi.service` (`DeviceAllow=/dev/vfio/<GRP> rw`) |
| **AX201 OTP MAC** | `cat /sys/class/net/wlp*/address` *(before unbinding `iwlwifi`)* | `nexum-wifi-prep.service`, `10-wlan-rs0.link` |
| **Internal USB port** (`3-10`) | `grep -l 0026 /sys/bus/usb/devices/*/idProduct` | `nexum-bt.service`, `nexum-ble.service` |
| **Managed NICs & Tailnet** | `ip -br link`, `tailscale status` | `nexum-netd.toml`, `99-nexum-netd-sysctl.conf`, `nexum-dnsd.toml` |
| **Desktop UID & User** (`1000` / `jurre`) | `id -u`, `whoami` | `nexum-wifi.service`, `nexum-bt.service`, `nexum-netd.toml`, `nexum-dnsd.toml`, `50-nexum-polkit.rules` |

---

## Build, Test & Install

### Arch Linux package

[`pkg/arch/PKGBUILD`](pkg/arch/PKGBUILD) builds `nexum-rs-git` from `main`:

```bash
cd pkg/arch && makepkg -si
```

The package installs binaries to `/usr/bin` and helper scripts to `/usr/lib/nexum-rs`. It also ships the generic systemd units (netd, dnsd, ble, bthost, tray), sysusers and tmpfiles, and puts every template from `deploy/` in `/usr/share/nexum-rs/deploy`. It enables nothing and changes no host configuration. `nexumctl init` generates the host-specific units, udev rules and polkit rule; the pacman install message lists the steps. Switching away from NetworkManager and systemd-resolved, and blacklisting kernel drivers, are manual steps, described in sections 2–4 below. Script installs (sections 2–5) use `/usr/local` instead.

### 1. Build & Run All Tests (including Landlock/Seccomp tests)
```bash
cargo test --workspace --all-targets
cargo build --workspace --release
```

### 2. Install Bluetooth Daemons, Firewall, Travel Mode & Tray
```bash
./deploy/install-bt.sh
```
Add any trusted Bluetooth device MACs to `/var/lib/nexum-bt/allowlist.txt` (or pair them later via the tray's 60-second pairing window).

*(Optional — Travel Mode without re-pairing):* Import an existing BlueZ LE Secure Connections mouse bond:
```bash
sudo -u nexum-bt /usr/local/bin/nexum-ble \
  --import-bluez /var/lib/bluetooth/<ADAPTER_MAC>/<MOUSE_MAC>/info \
  --bond-file /var/lib/nexum-ble/bonds.json
```

### 3. Install VT-d Userspace Wi-Fi (`nexum-wifi`)
```bash
./deploy/install-wifi.sh
```
This installs `/usr/local/bin/nexum-wifi`, creates the isolated `nexum-wifi` system user, sets up the VT-d + persistent TAP (`wlan-rs0`) prep service, installs the systemd suspend/resume hook (`90-nexum-wifi-sleep.sh`), and enables `nexum-wifi-prep.service` + `nexum-wifi.service`.

### 4. Install Pure-Rust L3 Network Manager & Encrypted DNS (`nexum-netd` + `nexum-dnsd`)
```bash
./deploy/install-net-dns.sh
```
This creates the isolated `nexum-net` and `nexum-dns` users, switches DNS from `systemd-resolved` to `nexum-dnsd`, switches L3 management from `NetworkManager` to `nexum-netd`, and installs a one-command atomic rollback helper at `/usr/local/libexec/nexum-net-rollback.sh`.

### 5. Enable the Desktop Tray & Control Panel
```bash
systemctl --user daemon-reload
systemctl --user enable --now nexum-tray.service
```
Right-click the tray icon and select **Open Control Panel…** to manage **Bluetooth**, **Wi-Fi (VFIO)**, and **Network & DNS** (static profiles, lease renewal, DNS cache flush, and Captive Portal mode).

---

## Verification

```bash
# 1. Confirm zero Ring-0 Wi-Fi / btusb kernel modules are loaded
lsmod | grep -E '^(iwlwifi|iwlmvm|mac80211|cfg80211|btusb)\b' || echo "ZERO_KERNEL_MODULES"

# 2. Confirm all nexum-* services are active under 4 separate unprivileged accounts
systemctl is-active nexum-wifi.service nexum-bt.service nexum-netd.service nexum-dnsd.socket nexum-dnsd.service
systemctl --user is-active nexum-tray.service
ps -eo user:12,pid,comm | grep nexum-

# 3. Confirm wlan-rs0 has its hardware MAC & IPv4 lease, and DoT + DNSSEC + Tailscale DNS work
ip -4 addr show dev wlan-rs0
dig +dnssec example.com | grep -E 'flags:|ANSWER:'

# 4. Audit systemd sandbox exposure scores
systemd-analyze security nexum-bt.service nexum-ble.service nexum-wifi.service nexum-dnsd.service nexum-netd.service \
  | grep -E 'Overall exposure'

# 5. Confirm zero Intel VT-d DMAR faults
sudo dmesg | grep -iE 'dmar|iommu fault|pte write' || echo "ZERO_DMAR_FAULTS"
```

---

## License

Dual-licensed under **MIT** or **Apache-2.0** (see [`Cargo.toml`](Cargo.toml)).
