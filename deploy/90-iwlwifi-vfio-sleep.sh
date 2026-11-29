#!/usr/bin/env bash
set -euo pipefail

# systemd-sleep hook for pure-Rust VFIO Intel AX201 Wi-Fi (`iwlwifi-vfio.service`).
# Installed at: /usr/lib/systemd/system-sleep/90-iwlwifi-vfio
#
# - pre:  Cleanly deauthenticates, halts AX201 DMA via CSR_RESET, unmaps VT-d DMA,
#         and closes /dev/vfio/10 BEFORE the kernel suspends CNVi PCIe (prevents D3cold wedge).
# - post: Re-verifies vfio-pci binding & TAP permissions and resumes iwlwifi-vfio.service
#         asynchronously so laptop wake is instantaneous.

STATE_FLAG="/run/iwlwifi-vfio.was-active"

case "${1:-}" in
  pre)
    if systemctl is-active --quiet iwlwifi-vfio.service; then
      touch "$STATE_FLAG"
      systemctl stop iwlwifi-vfio.service || true
    else
      rm -f "$STATE_FLAG"
    fi
    ;;
  post)
    if [[ -f "$STATE_FLAG" ]]; then
      rm -f "$STATE_FLAG"
      sleep 0.5
      systemctl restart iwlwifi-vfio-prep.service || true
      systemctl start --no-block iwlwifi-vfio.service || true
    fi
    ;;
esac
