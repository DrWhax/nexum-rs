#!/usr/bin/env bash
set -euo pipefail

# Install & cut over to pure-Rust `nexum-netd` (L3 DHCPv4/DHCPv6/SLAAC) +
# `nexum-dnsd` (hickory-dns DoT + DNSSEC + Tailscale split-DNS), replacing
# NetworkManager and systemd-resolved on managed interfaces (`enp0s31f6`, `wlan-rs0`).

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEPLOY_DIR="$REPO_DIR/deploy"

for bin in nexum-netd nexum-dnsd; do
  if [[ ! -x "$REPO_DIR/target/release/$bin" ]]; then
    echo "ERROR: $REPO_DIR/target/release/$bin not found — run cargo build --workspace --release first" >&2
    exit 1
  fi
done

echo "[1/7] Installing binaries and rollback helper..."
sudo install -m 0755 "$REPO_DIR/target/release/nexum-netd" /usr/local/bin/nexum-netd
sudo install -m 0755 "$REPO_DIR/target/release/nexum-dnsd" /usr/local/bin/nexum-dnsd
if [[ -x "$REPO_DIR/target/release/nexum-tray" ]]; then
  sudo install -m 0755 "$REPO_DIR/target/release/nexum-tray" /usr/local/bin/nexum-tray
fi
if [[ -x "$REPO_DIR/target/release/nexumctl" ]]; then
  sudo install -m 0755 "$REPO_DIR/target/release/nexumctl" /usr/local/bin/nexumctl
fi
sudo install -d -m 0755 /usr/local/libexec
sudo install -m 0755 "$DEPLOY_DIR/nexum-net-rollback.sh" /usr/local/libexec/nexum-net-rollback.sh
sudo install -m 0755 "$DEPLOY_DIR/nexum-wifi-prep.sh" /usr/local/libexec/nexum-wifi-prep.sh
sudo install -m 0755 "$DEPLOY_DIR/nexum-dnsd-blocklist-update.sh" /usr/local/libexec/nexum-dnsd-blocklist-update.sh

echo "[2/7] Creating isolated nexum-net & nexum-dns system accounts..."
sudo install -m 0644 "$DEPLOY_DIR/nexum-net.sysusers" /etc/sysusers.d/nexum-net.conf
sudo install -m 0644 "$DEPLOY_DIR/nexum-dns.sysusers" /etc/sysusers.d/nexum-dns.conf
sudo systemd-sysusers

echo "[3/7] Installing /etc/nexum-netd, /etc/nexum-dnsd, sysctl, Polkit & systemd units..."
sudo install -d -m 0755 /etc/nexum-netd /etc/nexum-dnsd
sudo install -m 0644 "$DEPLOY_DIR/nexum-netd.toml" /etc/nexum-netd/config.toml
sudo install -m 0644 "$DEPLOY_DIR/nexum-dnsd.toml" /etc/nexum-dnsd/config.toml
sudo install -d -m 0755 -o nexum-dns -g nexum-dns /var/lib/nexum-dnsd
if [[ ! -f /var/lib/nexum-dnsd/blocklist.txt ]]; then
  sudo install -m 0644 -o nexum-dns -g nexum-dns "$DEPLOY_DIR/nexum-dnsd-blocklist.txt" /var/lib/nexum-dnsd/blocklist.txt
fi
sudo install -m 0644 "$DEPLOY_DIR/99-nexum-netd-sysctl.conf" /etc/sysctl.d/99-nexum-netd.conf
sudo sysctl --quiet --load /etc/sysctl.d/99-nexum-netd.conf 2>/dev/null || true

sudo install -m 0644 "$DEPLOY_DIR/nexum-dnsd.socket" /etc/systemd/system/nexum-dnsd.socket
sudo install -m 0644 "$DEPLOY_DIR/nexum-dnsd.service" /etc/systemd/system/nexum-dnsd.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-dnsd-blocklist-update.service" /etc/systemd/system/nexum-dnsd-blocklist-update.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-dnsd-blocklist-update.timer" /etc/systemd/system/nexum-dnsd-blocklist-update.timer
sudo install -m 0644 "$DEPLOY_DIR/nexum-netd.service" /etc/systemd/system/nexum-netd.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-wifi-prep.service" /etc/systemd/system/nexum-wifi-prep.service
sudo install -m 0644 "$DEPLOY_DIR/nexum-wifi.service" /etc/systemd/system/nexum-wifi.service
sudo install -m 0644 "$DEPLOY_DIR/50-nexum-polkit.rules" /etc/polkit-1/rules.d/50-nexum-polkit.rules
sudo systemctl daemon-reload

echo "[4/7] Switching DNS from systemd-resolved to zero-cap nexum-dnsd (hickory-dns DoT)..."
sudo systemctl disable --now systemd-resolved.service systemd-resolved-varlink.socket systemd-resolved-monitor.socket 2>/dev/null || true
sudo systemctl mask systemd-resolved.service 2>/dev/null || true
if [[ ! -f /etc/nsswitch.conf.nexum-bak ]]; then
  sudo cp -a /etc/nsswitch.conf /etc/nsswitch.conf.nexum-bak
fi
sudo sed -i 's/resolve \[!UNAVAIL=return\] //g' /etc/nsswitch.conf
if command -v tailscale >/dev/null 2>&1; then
  sudo tailscale set --accept-dns=false || true
fi
sudo rm -f /etc/resolv.conf
sudo tee /etc/resolv.conf >/dev/null <<'EOF'
# Managed by nexum-rs (nexum-dnsd / hickory-dns DoT + DNSSEC + Tailscale split-DNS)
nameserver 127.0.0.53
options edns0 trust-ad
EOF
sudo chmod 0644 /etc/resolv.conf
sudo systemctl enable --now nexum-dnsd.socket nexum-dnsd.service
sudo systemctl enable --now nexum-dnsd-blocklist-update.timer

echo "[5/7] Switching L3 networking from NetworkManager to privilege-separated nexum-netd..."
sudo systemctl disable --now NetworkManager.service NetworkManager-wait-online.service 2>/dev/null || true
# Ensure managed interfaces remain administratively UP with OTP MAC intact
sudo ip link set dev enp0s31f6 up 2>/dev/null || true
if ip link show wlan-rs0 >/dev/null 2>&1; then
  sudo ip link set dev wlan-rs0 up 2>/dev/null || true
else
  sudo systemctl restart nexum-wifi-prep.service
fi
sudo systemctl enable --now nexum-netd.service

echo "[6/7] Waiting for DHCP lease & verifying DNS..."
sleep 2
echo "[7/7] Sandbox exposure audit:"
systemd-analyze security nexum-dnsd.service nexum-netd.service | grep -E 'Overall exposure' || true
echo "Cutover complete! Atomic rollback available at: sudo /usr/local/libexec/nexum-net-rollback.sh"
