#!/usr/bin/env bash
set -euo pipefail
export PATH="/usr/sbin:/usr/bin:/sbin:/bin"

# Root oneshot preparation helper for unprivileged `nexum-wifi.service`.
# Verifies Intel AX201 VID/PID/class & sole IOMMU group membership BEFORE binding to vfio-pci,
# unloads Ring-0 kernel Wi-Fi modules, sets VFIO group permissions for dedicated `nexum-wifi` user,
# and pre-creates persistent TAP `wlan-rs0` owned by `nexum-wifi:nexum-wifi` so the daemon runs with ZERO capabilities.

PCI_DEV="${1:-0000:00:14.3}"
TAP_IF="${2:-wlan-rs0}"
OTP_MAC="${3:-f0:57:a6:c5:df:91}"
SVC_USER="nexum-wifi"
SVC_GROUP="nexum-wifi"

if [[ ! "$PCI_DEV" =~ ^[0-9a-fA-F]{4}:[0-9a-fA-F]{2}:[0-9a-fA-F]{2}\.[0-7]$ ]]; then
  echo "ERROR: Invalid PCI device address: $PCI_DEV" >&2
  exit 1
fi
if [[ ! "$TAP_IF" =~ ^[A-Za-z0-9_.-]{1,15}$ || "$TAP_IF" == *..* ]]; then
  echo "ERROR: Invalid TAP interface name: $TAP_IF" >&2
  exit 1
fi
if [[ ! "$OTP_MAC" =~ ^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$ ]]; then
  echo "ERROR: Invalid MAC address: $OTP_MAC" >&2
  exit 1
fi

DEV_SYSFS="/sys/bus/pci/devices/$PCI_DEV"
if [[ ! -d "$DEV_SYSFS" ]]; then
  echo "ERROR: PCI device $PCI_DEV not found in sysfs" >&2
  exit 1
fi

# Strictly verify Intel AX201 VID (0x8086), PID (0xa0f0), and Wi-Fi Network class (0x028000) before touching driver!
PCI_VID=$(cat "$DEV_SYSFS/vendor")
PCI_PID=$(cat "$DEV_SYSFS/device")
PCI_CLASS=$(cat "$DEV_SYSFS/class")
if [[ "$PCI_VID" != "0x8086" || "$PCI_PID" != "0xa0f0" || "$PCI_CLASS" != "0x028000" ]]; then
  echo "ERROR: Refusing to bind unexpected PCI device $PCI_DEV (vid=$PCI_VID pid=$PCI_PID class=$PCI_CLASS)" >&2
  exit 1
fi

# Verify VT-d IOMMU group contains ONLY this single PCI device (no unintended sibling device passthrough!)
GROUP_DEVS=$(ls -1 "$DEV_SYSFS/iommu_group/devices")
if [[ "$GROUP_DEVS" != "$PCI_DEV" ]]; then
  echo "ERROR: IOMMU group for $PCI_DEV contains multiple devices: $GROUP_DEVS" >&2
  exit 1
fi

modprobe vfio-pci
modprobe tun

CUR_DRV=""
if [[ -L "$DEV_SYSFS/driver" ]]; then
  CUR_DRV=$(basename "$(readlink -f "$DEV_SYSFS/driver")")
fi

if [[ "$CUR_DRV" != "vfio-pci" ]]; then
  if [[ -n "$CUR_DRV" ]]; then
    echo "$PCI_DEV" > "$DEV_SYSFS/driver/unbind"
  fi
  echo "vfio-pci" > "$DEV_SYSFS/driver_override"
  echo "$PCI_DEV" > /sys/bus/pci/drivers/vfio-pci/bind
fi

# Unload Ring-0 kernel Wi-Fi modules (best-effort; succeeds when no other Wi-Fi NIC is attached)
modprobe -r iwlmvm iwlwifi mac80211 cfg80211 2>/dev/null || true

GROUP=$(basename "$(readlink -f "$DEV_SYSFS/iommu_group")")
chgrp "$SVC_GROUP" /dev/vfio/vfio "/dev/vfio/$GROUP"
chmod 0660 /dev/vfio/vfio "/dev/vfio/$GROUP"

WIFI_UID=$(id -u "$SVC_USER")
WIFI_GID=$(id -g "$SVC_GROUP")

# Persist OTP MAC for `wlan-rs0` via systemd-udevd `.link` so even if anything
# recreates the `tun` TAP interface it always keeps the AX201 hardware MAC address.
mkdir -p /etc/systemd/network
cat > "/etc/systemd/network/10-${TAP_IF}.link" <<EOF
[Match]
OriginalName=${TAP_IF}

[Link]
MACAddress=${OTP_MAC}
EOF

# Pre-create persistent TAP owned by dedicated unprivileged `nexum-wifi` user (recreate if owner changed)
if ip link show "$TAP_IF" >/dev/null 2>&1; then
  CUR_OWNER=$(cat "/sys/class/net/$TAP_IF/owner" 2>/dev/null || echo "")
  if [[ "$CUR_OWNER" != "$WIFI_UID" ]]; then
    ip link delete dev "$TAP_IF" 2>/dev/null || true
  fi
fi
if ! ip link show "$TAP_IF" >/dev/null 2>&1; then
  ip tuntap add dev "$TAP_IF" mode tap user "$SVC_USER" group "$SVC_GROUP"
fi
ip link set dev "$TAP_IF" address "$OTP_MAC"
ip link set dev "$TAP_IF" up
# Disable in-kernel IPv6 RA parsing on wlan-rs0 so nexum-netd's zero-cap worker handles all RAs
sysctl -qw "net.ipv6.conf.${TAP_IF}.accept_ra=0" 2>/dev/null || true

# Only configure NetworkManager profile if NetworkManager is actually active (skipped when nexum-netd manages wlan-rs0)
if command -v nmcli >/dev/null 2>&1 && systemctl is-active --quiet NetworkManager.service; then
  nmcli dev set "$TAP_IF" managed yes 2>/dev/null || true
  if nmcli -t -f NAME,TYPE con show | grep -qx "wlan-rs0-dhcp:802-3-ethernet"; then
    nmcli con delete "wlan-rs0-dhcp" >/dev/null 2>&1 || true
  fi
  if ! nmcli -t -f NAME con show | grep -qx "wlan-rs0-dhcp"; then
    nmcli con add type tun ifname "$TAP_IF" con-name "wlan-rs0-dhcp" \
      mode tap owner "$WIFI_UID" group "$WIFI_GID" \
      ipv4.method auto ipv4.route-metric 600 ipv4.may-fail yes \
      ipv6.method auto ipv6.may-fail yes connection.autoconnect yes >/dev/null 2>&1 || true
  else
    nmcli con mod "wlan-rs0-dhcp" tun.owner "$WIFI_UID" tun.group "$WIFI_GID" \
      ipv4.route-metric 600 ipv4.may-fail yes ipv6.may-fail yes >/dev/null 2>&1 || true
  fi
fi

echo "Prepared VFIO Group $GROUP + persistent TAP $TAP_IF ($OTP_MAC) for isolated $SVC_USER."
