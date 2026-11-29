#!/usr/bin/env bash
set -euo pipefail

# Safely switch Intel AX201 Wi-Fi (0000:00:14.3, IOMMU Group 10) between kernel `iwlwifi`
# and userspace `vfio-pci`. Refuses to unbind Wi-Fi unless an Ethernet link is UP (unless --force).

PCI_DEV="0000:00:14.3"
VID_PID="8086 a0f0"

if [[ "${1:-}" == "--restore" ]]; then
  echo "Restoring $PCI_DEV back to kernel iwlwifi..."
  if [[ -e "/sys/bus/pci/devices/$PCI_DEV/driver" ]]; then
    echo "$PCI_DEV" | sudo tee "/sys/bus/pci/devices/$PCI_DEV/driver/unbind" >/dev/null
  fi
  echo "" | sudo tee "/sys/bus/pci/devices/$PCI_DEV/driver_override" >/dev/null
  sudo modprobe iwlwifi
  echo "$PCI_DEV" | sudo tee /sys/bus/pci/drivers/iwlwifi/bind >/dev/null
  echo "Restored $PCI_DEV to iwlwifi."
  exit 0
fi

if [[ "${1:-}" != "--force" ]]; then
  if ! ip -br link show | grep -qE '^(en|eth)[^ ]+\s+UP'; then
    echo "SAFETY ABORT: No wired Ethernet interface is UP! Connect Ethernet before unbinding Wi-Fi (or pass --force)." >&2
    exit 1
  fi
fi

sudo modprobe vfio-pci
if [[ -e "/sys/bus/pci/devices/$PCI_DEV/driver" ]]; then
  echo "$PCI_DEV" | sudo tee "/sys/bus/pci/devices/$PCI_DEV/driver/unbind" >/dev/null
fi
echo "vfio-pci" | sudo tee "/sys/bus/pci/devices/$PCI_DEV/driver_override" >/dev/null
echo "$PCI_DEV" | sudo tee /sys/bus/pci/drivers/vfio-pci/bind >/dev/null || \
  echo "$VID_PID" | sudo tee /sys/bus/pci/drivers/vfio-pci/new_id >/dev/null

GROUP=$(basename "$(readlink -f "/sys/bus/pci/devices/$PCI_DEV/iommu_group")")
echo "Bound $PCI_DEV to vfio-pci (IOMMU Group $GROUP -> /dev/vfio/$GROUP)."
echo "Run: sudo /usr/local/bin/iwlwifi-vfio --pci-dev $PCI_DEV"
