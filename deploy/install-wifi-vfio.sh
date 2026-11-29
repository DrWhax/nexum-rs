#!/usr/bin/env bash
set -euo pipefail

# Install hardened, unprivileged `iwlwifi-vfio` (VT-d IOMMU userspace AX201 Wi-Fi driver)
# alongside `btintel-vhci` / `btintel-ble-uhid` / `btintel-tray`.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$REPO_DIR/deploy"

echo "[1/6] Installing binaries..."
sudo install -m 0755 "$REPO_DIR/target/release/iwlwifi-vfio" /usr/local/bin/iwlwifi-vfio
if [[ -x "$REPO_DIR/target/release/btintel-tray" ]]; then
  sudo install -m 0755 "$REPO_DIR/target/release/btintel-tray" /usr/local/bin/btintel-tray
fi
sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 "$DEPLOY_DIR/iwlwifi-vfio-prep.sh" /usr/local/libexec/iwlwifi-vfio-prep.sh

echo "[2/6] Creating isolated iwlwifi user & installing udev/Polkit rules..."
sudo install -m 0644 "$DEPLOY_DIR/iwlwifi.sysusers" /etc/sysusers.d/iwlwifi.conf
sudo systemd-sysusers
sudo install -m 0644 "$DEPLOY_DIR/99-iwlwifi-vfio.rules" /etc/udev/rules.d/99-iwlwifi-vfio.rules
sudo install -m 0644 "$DEPLOY_DIR/50-btintel-mode.rules" /etc/polkit-1/rules.d/50-btintel-mode.rules
sudo udevadm control --reload-rules

echo "[3/6] Installing systemd units & suspend/resume hook..."
sudo install -m 0644 "$DEPLOY_DIR/iwlwifi-vfio-prep.service" /etc/systemd/system/iwlwifi-vfio-prep.service
sudo install -m 0644 "$DEPLOY_DIR/iwlwifi-vfio.service" /etc/systemd/system/iwlwifi-vfio.service
sudo install -d -m 0755 /usr/lib/systemd/system-sleep
sudo install -m 0755 "$DEPLOY_DIR/90-iwlwifi-vfio-sleep.sh" /usr/lib/systemd/system-sleep/90-iwlwifi-vfio
sudo systemctl daemon-reload

echo "[4/6] Ensuring state directory /var/lib/iwlwifi-vfio (0700 iwlwifi:iwlwifi)..."
sudo install -d -o iwlwifi -g iwlwifi -m 0700 /var/lib/iwlwifi-vfio
sudo chown -R iwlwifi:iwlwifi /var/lib/iwlwifi-vfio

echo "[5/6] Starting iwlwifi-vfio-prep.service and iwlwifi-vfio.service..."
sudo systemctl enable --now iwlwifi-vfio-prep.service
sudo systemctl enable --now iwlwifi-vfio.service

echo "[6/6] Security audit:"
systemd-analyze security iwlwifi-vfio.service | tail -n 5 || true
