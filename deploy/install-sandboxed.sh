#!/usr/bin/env bash
set -euo pipefail

# Install hardened, 100% unprivileged btintel-vhci, btintel-ble-uhid (Travel Mode),
# btintel-tray, and Tier-1 BlueZ/kernel-module hardening on kafkax64.
ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
VHCI_BIN="$ROOT_DIR/target/release/btintel-vhci"
BLE_BIN="$ROOT_DIR/target/release/btintel-ble-uhid"
TRAY_BIN="$ROOT_DIR/target/release/btintel-tray"

if [[ ! -x "$VHCI_BIN" || ! -x "$BLE_BIN" || ! -x "$TRAY_BIN" ]]; then
  echo "Release binaries not found in $ROOT_DIR/target/release — run cargo build --workspace --release first" >&2
  exit 1
fi

sudo install -Dm755 "$VHCI_BIN" /usr/local/bin/btintel-vhci
sudo install -Dm755 "$BLE_BIN" /usr/local/bin/btintel-ble-uhid
sudo install -Dm755 "$TRAY_BIN" /usr/local/bin/btintel-tray
sudo install -Dm644 "$ROOT_DIR/deploy/btintel.sysusers" /etc/sysusers.d/btintel.conf
sudo systemd-sysusers
sudo install -Dm644 "$ROOT_DIR/deploy/btintel-modules.conf" /etc/modules-load.d/btintel.conf
sudo install -Dm644 "$ROOT_DIR/deploy/99-btintel-vhci.rules" /etc/udev/rules.d/99-btintel-vhci.rules
sudo install -Dm644 "$ROOT_DIR/deploy/blacklist-btusb.conf" /etc/modprobe.d/blacklist-btusb.conf

# Tier 1: Hardened BlueZ config + systemd sandbox drop-in + scoped Polkit rule for Travel Mode
sudo install -Dm644 "$ROOT_DIR/deploy/bluez-main.conf" /etc/bluetooth/main.conf
sudo install -Dm644 "$ROOT_DIR/deploy/bluez-input.conf" /etc/bluetooth/input.conf
sudo install -Dm644 "$ROOT_DIR/deploy/bluetooth-hardening.conf" /etc/systemd/system/bluetooth.service.d/hardening.conf
sudo install -Dm644 "$ROOT_DIR/deploy/50-btintel-mode.rules" /etc/polkit-1/rules.d/50-btintel-mode.rules

sudo install -d -o btintel -g btintel -m 750 /var/lib/btintel-vhci
sudo install -d -o btintel -g btintel -m 700 /var/lib/btintel-ble-uhid
if [[ ! -f /var/lib/btintel-vhci/allowlist.txt ]]; then
  if [[ -f /etc/btintel-vhci/allowlist.txt ]]; then
    sudo install -o btintel -g btintel -m 640 /etc/btintel-vhci/allowlist.txt /var/lib/btintel-vhci/allowlist.txt
  else
    sudo install -o btintel -g btintel -m 640 "$ROOT_DIR/deploy/allowlist.txt.example" /var/lib/btintel-vhci/allowlist.txt
  fi
fi

sudo install -Dm644 "$ROOT_DIR/deploy/btintel-vhci.service" /etc/systemd/system/btintel-vhci.service
sudo install -Dm644 "$ROOT_DIR/deploy/btintel-ble-uhid.service" /etc/systemd/system/btintel-ble-uhid.service
sudo install -Dm644 "$ROOT_DIR/deploy/btintel-tray.service" /usr/lib/systemd/user/btintel-tray.service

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
sudo systemctl restart bluetooth.service || true

# Unload bnep now that bluetoothd has disabled the network plugin
if lsmod | grep -q '^bnep '; then
  sudo modprobe -r bnep || true
fi

echo "Installed hardened unprivileged services, Tier-1 BlueZ hardening, and Travel Mode!"
