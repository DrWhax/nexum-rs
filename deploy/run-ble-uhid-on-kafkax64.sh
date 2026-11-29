#!/usr/bin/env bash
set -euo pipefail

# Interactive test runner for btintel-ble-uhid (100% kernel-free pure-Rust BLE HID stack).
# Keeps bond keys in a 0700 root-safe state dir (never creates root-owned files inside $HOME!).

BIN="${BIN:-$HOME/dev/iwlwifi-rs/target/release/btintel-ble-uhid}"
BOND_DIR="${BOND_DIR:-/var/lib/btintel-ble-uhid}"
BOND_FILE="${BOND_FILE:-$BOND_DIR/bonds.json}"

if [[ ! -x "$BIN" ]]; then
  echo "Binary not found at $BIN; build with: cargo build --workspace --release" >&2
  exit 1
fi

sudo modprobe uhid
if lsmod | grep -q '^btusb '; then
  echo "Unloading kernel btusb..."
  sudo modprobe -r btusb
fi

sudo install -d -m 700 "$BOND_DIR"
echo "Starting hardened btintel-ble-uhid (bond file: $BOND_FILE)..."
echo "Tip: on first run, hold Easy-Switch on ERGO M575 and pass --pair"
sudo "$BIN" --usb-port 3-10 --bond-file "$BOND_FILE" "$@"
