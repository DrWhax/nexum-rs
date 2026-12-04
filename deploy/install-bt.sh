#!/usr/bin/env bash
set -euo pipefail

# Install hardened, 100% unprivileged `nexum-bt`, `nexum-ble` (Travel Mode),
# `nexum-tray`, and Tier-1 BlueZ/kernel-module hardening.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VHCI_BIN="$ROOT_DIR/target/release/nexum-bt"
BLE_BIN="$ROOT_DIR/target/release/nexum-ble"
TRAY_BIN="$ROOT_DIR/target/release/nexum-tray"

if [[ ! -x "$VHCI_BIN" || ! -x "$BLE_BIN" || ! -x "$TRAY_BIN" ]]; then
  echo "Release binaries not found in $ROOT_DIR/target/release — run cargo build --workspace --release first" >&2
  exit 1
fi

sudo install -Dm755 "$VHCI_BIN" /usr/local/bin/nexum-bt
sudo install -Dm755 "$BLE_BIN" /usr/local/bin/nexum-ble
sudo install -Dm755 "$TRAY_BIN" /usr/local/bin/nexum-tray
sudo install -Dm644 "$ROOT_DIR/deploy/nexum-bt.sysusers" /etc/sysusers.d/nexum-bt.conf
sudo systemd-sysusers
sudo install -Dm644 "$ROOT_DIR/deploy/nexum-bt-modules.conf" /etc/modules-load.d/nexum-bt.conf
# Never clobber an existing rule: `nexumctl init` generates one pinned to this host's detected
# USB port, and the static deploy copy is pinned to 3-10.
if [[ -e /etc/udev/rules.d/99-nexum-bt.rules || -L /etc/udev/rules.d/99-nexum-bt.rules ]]; then
  echo "NOTICE: keeping existing /etc/udev/rules.d/99-nexum-bt.rules (not overwritten; compare with $ROOT_DIR/deploy/99-nexum-bt.rules)" >&2
else
  sudo install -Dm644 "$ROOT_DIR/deploy/99-nexum-bt.rules" /etc/udev/rules.d/99-nexum-bt.rules
fi
sudo install -Dm644 "$ROOT_DIR/deploy/blacklist-btusb.conf" /etc/modprobe.d/blacklist-btusb.conf

# Tier 1: Hardened BlueZ config + systemd sandbox drop-in + scoped Polkit rule
sudo install -Dm644 "$ROOT_DIR/deploy/bluez-main.conf" /etc/bluetooth/main.conf
sudo install -Dm644 "$ROOT_DIR/deploy/bluez-input.conf" /etc/bluetooth/input.conf
sudo install -Dm644 "$ROOT_DIR/deploy/bluetooth-hardening.conf" /etc/systemd/system/bluetooth.service.d/hardening.conf
sudo install -Dm644 "$ROOT_DIR/deploy/50-nexum-polkit.rules" /etc/polkit-1/rules.d/50-nexum-polkit.rules

sudo install -d -o nexum-bt -g nexum-bt -m 750 /var/lib/nexum-bt
sudo install -d -o nexum-bt -g nexum-bt -m 700 /var/lib/nexum-ble
if [[ ! -f /var/lib/nexum-bt/allowlist.txt ]]; then
  sudo install -o nexum-bt -g nexum-bt -m 640 "$ROOT_DIR/deploy/allowlist.txt.example" /var/lib/nexum-bt/allowlist.txt
fi

sudo install -Dm644 "$ROOT_DIR/deploy/nexum-bt.service" /etc/systemd/system/nexum-bt.service
sudo install -Dm644 "$ROOT_DIR/deploy/nexum-ble.service" /etc/systemd/system/nexum-ble.service
sudo install -Dm644 "$ROOT_DIR/deploy/nexum-tray.service" /usr/lib/systemd/user/nexum-tray.service

sudo modprobe hci_vhci
sudo modprobe uhid
for mod in btusb hidp cmtp bluetooth_6lowpan; do
  if lsmod | grep -q "^${mod} "; then
    sudo modprobe -r "$mod" || true
  fi
done

sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb --attr-match=idVendor=8087 --attr-match=idProduct=0026
sudo udevadm trigger --subsystem-match=misc --sysname-match=vhci
sudo udevadm trigger --subsystem-match=misc --sysname-match=uhid
sudo systemctl daemon-reload
sudo systemctl enable --now nexum-bt.service
sudo systemctl restart bluetooth.service || true

# Unload bnep now that bluetoothd has disabled the network plugin
if lsmod | grep -q '^bnep '; then
  sudo modprobe -r bnep || true
fi

echo "Installed hardened unprivileged nexum-bt, nexum-ble, nexum-tray, and Tier-1 BlueZ hardening!"
