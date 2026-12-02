#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

# Root oneshot preparation helper for unprivileged `nexum-eth.service`.
# Pre-creates persistent TAP `eth-rs0` owned by dedicated `nexum-eth:nexum-eth` with
# hardware MAC pinning and `accept_ra=0` so `nexum-eth` runs with ZERO capabilities.

TAP_IF="${1:-eth-rs0}"
HW_MAC="${2:-00:e0:4c:33:69:b8}"
SVC_USER="nexum-eth"
SVC_GROUP="nexum-eth"

if [[ ! "$TAP_IF" =~ ^[A-Za-z0-9_.-]{1,15}$ || "$TAP_IF" == *..* ]]; then
  echo "ERROR: Invalid TAP interface name: $TAP_IF" >&2
  exit 1
fi
if [[ ! "$HW_MAC" =~ ^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$ ]]; then
  echo "ERROR: Invalid MAC address: $HW_MAC" >&2
  exit 1
fi

modprobe tun
modprobe -r r8152 cdc_ether cdc_ncm 2>/dev/null || true

ETH_UID=$(id -u "$SVC_USER")

mkdir -p /etc/systemd/network
cat > "/etc/systemd/network/10-${TAP_IF}.link" <<EOF
[Match]
OriginalName=${TAP_IF}

[Link]
MACAddress=${HW_MAC}
EOF

if ip link show "$TAP_IF" >/dev/null 2>&1; then
  CUR_OWNER=$(cat "/sys/class/net/$TAP_IF/owner" 2>/dev/null || echo "")
  if [[ "$CUR_OWNER" != "$ETH_UID" ]]; then
    ip link delete dev "$TAP_IF" 2>/dev/null || true
  fi
fi
if ! ip link show "$TAP_IF" >/dev/null 2>&1; then
  ip tuntap add dev "$TAP_IF" mode tap user "$SVC_USER" group "$SVC_GROUP"
fi
ip link set dev "$TAP_IF" address "$HW_MAC"
ip link set dev "$TAP_IF" up
sysctl -qw "net.ipv6.conf.${TAP_IF}.accept_ra=0" 2>/dev/null || true

echo "Prepared persistent TAP $TAP_IF ($HW_MAC) for isolated $SVC_USER."
