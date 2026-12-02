#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

# One-command atomic rollback from nexum-netd + nexum-dnsd back to NetworkManager + systemd-resolved.
echo "Rolling back nexum-netd & nexum-dnsd -> NetworkManager & systemd-resolved..."
systemctl disable --now nexum-dnsd-blocklist-update.timer 2>/dev/null || true
systemctl disable --now nexum-netd.service 2>/dev/null || true
systemctl disable --now nexum-dnsd.service nexum-dnsd.socket 2>/dev/null || true
if [[ -f /etc/nsswitch.conf.nexum-bak ]]; then
  cp -a /etc/nsswitch.conf.nexum-bak /etc/nsswitch.conf
elif [[ -f /etc/nsswitch.conf.cnvi-bak ]]; then
  cp -a /etc/nsswitch.conf.cnvi-bak /etc/nsswitch.conf
fi
systemctl unmask systemd-resolved.service 2>/dev/null || true
systemctl enable --now systemd-resolved.service
systemctl enable --now NetworkManager.service
if command -v tailscale >/dev/null 2>&1; then
  tailscale set --accept-dns=true || true
fi
echo "Rollback complete."
