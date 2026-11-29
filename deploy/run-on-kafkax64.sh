#!/usr/bin/env bash
set -euo pipefail

# Interactive test script to run on kafkax64 (requires sudo).
# Unloads C `btusb`, loads `hci_vhci`, runs pure-Rust `btintel-vhci`,
# and optionally restores `btusb` on Ctrl-C if RESTORE_BTUSB=1.

BIN="${BIN:-$HOME/dev/iwlwifi-rs/target/release/btintel-vhci}"
RESTORE_BTUSB="${RESTORE_BTUSB:-0}"

if [[ ! -x "$BIN" ]]; then
  echo "Binary not found at $BIN; build with: cargo build --release" >&2
  exit 1
fi

cleanup() {
  if [[ "$RESTORE_BTUSB" == "1" ]]; then
    echo "Restoring kernel btusb driver..."
    sudo modprobe btusb || true
  fi
}
trap cleanup EXIT

sudo modprobe hci_vhci
if lsmod | grep -q '^btusb '; then
  echo "Unloading kernel btusb module..."
  sudo modprobe -r btusb
fi

echo "Starting btintel-vhci ($BIN $*)..."
sudo "$BIN" "$@" || true
