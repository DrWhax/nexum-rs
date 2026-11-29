#!/usr/bin/env bash
set -euo pipefail

# Install hardened, unprivileged `nexum-wifi` (VT-d IOMMU userspace AX201 Wi-Fi driver)
# alongside `nexum-tray`.

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$REPO_DIR/deploy"

echo "[1/6] Installing binaries..."
sudo install -m 0755 "$REPO_DIR/target/release/nexum-wifi" /usr/local/bin/nexum-wifi
if [[ -x "$REPO_DIR/target/release/nexum-tray" ]]; then
  sudo install -m 0755 "$REPO_DIR/target/release/nexum-tray" /usr/local/bin/nexum-tray
fi
sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 "$DEPLOY_DIR/nexum-wifi-prep.sh" /usr/local/libexec/nexum-wifi-prep.sh

echo "[2/6] Creating isolated nexum-wifi user & installing udev/Polkit rules..."
sudo install -m 0644 "$DEPLOY_DIR/nexum-wifi.sysusers" /etc/sysusers.d/nexum-wifi.conf
sudo systemd-sysusers
sudo install -m 0644 "$DEPLOY_DIR/99-nexum-wifi.rules" /etc/udev/rules.d/99-nexum-wifi.rules
sudo install -m 0644 "$DEPLOY_DIR/50-nexum-polkit.rules" /etc/polkit-1/rules.d/50-nexum-polkit.rules
sudo udevadm control --reload-rules

echo "[3/6] Installing systemd units & suspend/resume hook..."
sudo install -m 0644 "$DEPLOY_DIR/nexum-wifi-prep.service" /etc/systemd/system/nexum-wifi-prep.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-wifi.service" /etc/systemd/system/nexum-wifi.service
sudo install -d -m 0755 /usr/lib/systemd/system-sleep
sudo install -m 0755 "$DEPLOY_DIR/90-nexum-wifi-sleep.sh" /usr/lib/systemd/system-sleep/90-nexum-wifi
sudo systemctl daemon-reload

echo "[4/6] Ensuring state directory /var/lib/nexum-wifi (0700 nexum-wifi:nexum-wifi)..."
sudo install -d -o nexum-wifi -g nexum-wifi -m 0700 /var/lib/nexum-wifi
sudo chown -R nexum-wifi:nexum-wifi /var/lib/nexum-wifi

echo "[5/6] Starting nexum-wifi-prep.service and nexum-wifi.service..."
sudo systemctl enable --now nexum-wifi-prep.service
sudo systemctl enable --now nexum-wifi.service

echo "[6/6] Security audit:"
systemd-analyze security nexum-wifi.service | tail -n 5 || true
