#!/usr/bin/env bash
set -euo pipefail

# Install hardened, 100% unprivileged `nexum-eth` (pure-Rust USB CDC-ECM Gigabit Ethernet)
# for Realtek RTL8153 (0bda:8153) & generic CDC-ECM adapters — zero r8152/cdc_ether!

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$REPO_DIR/deploy"

if [[ ! -x "$REPO_DIR/target/release/nexum-eth" ]]; then
  echo "ERROR: $REPO_DIR/target/release/nexum-eth not found — run cargo build --workspace --release first" >&2
  exit 1
fi

echo "[1/5] Installing nexum-eth binary and prep helper..."
sudo install -m 0755 "$REPO_DIR/target/release/nexum-eth" /usr/local/bin/nexum-eth
sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 "$DEPLOY_DIR/nexum-eth-prep.sh" /usr/local/libexec/nexum-eth-prep.sh

echo "[2/5] Creating isolated nexum-eth user & installing udev/modprobe rules..."
sudo install -m 0644 "$DEPLOY_DIR/nexum-eth.sysusers" /etc/sysusers.d/nexum-eth.conf
sudo systemd-sysusers
sudo install -m 0644 "$DEPLOY_DIR/99-nexum-eth.rules" /etc/udev/rules.d/99-nexum-eth.rules
sudo install -m 0644 "$DEPLOY_DIR/blacklist-usb-eth.conf" /etc/modprobe.d/blacklist-usb-eth.conf
sudo udevadm control --reload-rules
sudo udevadm trigger --subsystem-match=usb --attr-match=idVendor=0bda --attr-match=idProduct=8153 || true

echo "[3/5] Installing systemd units..."
sudo install -m 0644 "$DEPLOY_DIR/nexum-eth-prep.service" /etc/systemd/system/nexum-eth-prep.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-eth.service" /etc/systemd/system/nexum-eth.service
sudo systemctl daemon-reload

echo "[4/5] Enabling nexum-eth-prep.service (nexum-eth.service is auto-started by udev on plug-in)..."
sudo systemctl disable nexum-eth.service 2>/dev/null || true
sudo systemctl enable --now nexum-eth-prep.service
sudo udevadm trigger --action=add --subsystem-match=usb --attr-match=idVendor=0bda --attr-match=idProduct=8153 || true

echo "[5/5] Security audit:"
systemd-analyze security nexum-eth.service | grep -E 'Overall exposure' || true
