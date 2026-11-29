//! Pure-Rust Linux `/dev/net/tun` Layer-2 TAP interface (`IFF_TAP | IFF_NO_PI`) with
//! `TUNSETCARRIER` link-state signaling so DHCP, NetworkManager, Tailscale, and WireGuard
//! behave identically to a hardware Ethernet/Wi-Fi NIC.

use anyhow::{Context, Result, bail};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

const IFF_TAP: i16 = 0x0002;
const IFF_NO_PI: i16 = 0x1000;

// Linux <linux/if_tun.h> & <linux/sockios.h> ioctls on x86_64:
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETCARRIER: libc::c_ulong = 0x4004_54e2;
const SIOCSIFHWADDR: libc::c_ulong = 0x8924;
const SIOCGIFFLAGS: libc::c_ulong = 0x8913;
const SIOCSIFFLAGS: libc::c_ulong = 0x8914;
const ARPHRD_ETHER: u16 = 1;

#[repr(C)]
struct IfReqFlags {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: i16,
    _pad: [u8; 22],
}

#[repr(C)]
struct IfReqHwAddr {
    ifr_name: [u8; libc::IFNAMSIZ],
    sa_family: u16,
    sa_data: [u8; 14],
    _pad: [u8; 8],
}

pub struct TapDevice {
    file: File,
    name: String,
}

impl TapDevice {
    /// Attach to an existing pre-created persistent TAP device (zero capabilities needed!)
    /// or create one named `ifname` (e.g. `"wlan-rs0"`). Starts with carrier DOWN.
    pub fn open(ifname: &str) -> Result<Self> {
        if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
            bail!(
                "Invalid TAP interface name '{ifname}' (must be 1..{} bytes)",
                libc::IFNAMSIZ - 1
            );
        }

        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/net/tun")
            .context("Failed opening /dev/net/tun")?;

        let mut ifr = IfReqFlags {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TAP | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());

        if unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF, &mut ifr) } < 0 {
            bail!(
                "TUNSETIFF('{ifname}') failed: {}",
                std::io::Error::last_os_error()
            );
        }

        let nul = ifr
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(libc::IFNAMSIZ);
        let actual_name = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();

        let dev = Self {
            file,
            name: actual_name,
        };
        // Start with carrier DOWN until 802.11 + WPA2/WPA3 association completes
        let _ = dev.set_carrier(false);
        Ok(dev)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }

    /// Set the TAP interface's hardware MAC address (e.g. AX201 OTP MAC) and bring the link UP.
    /// Requires `CAP_NET_ADMIN` (for unprivileged Phase 3 daemons, pre-configure the persistent TAP via systemd).
    pub fn configure_mac_and_up(&self, mac: [u8; 6]) -> Result<()> {
        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
        if sock < 0 {
            bail!("socket(AF_INET) failed: {}", std::io::Error::last_os_error());
        }

        let mut hw = IfReqHwAddr {
            ifr_name: [0u8; libc::IFNAMSIZ],
            sa_family: ARPHRD_ETHER,
            sa_data: [0u8; 14],
            _pad: [0u8; 8],
        };
        hw.ifr_name[..self.name.len()].copy_from_slice(self.name.as_bytes());
        hw.sa_data[..6].copy_from_slice(&mac);

        let rc_hw = unsafe { libc::ioctl(sock, SIOCSIFHWADDR, &hw) };
        if rc_hw < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(sock) };
            bail!("SIOCSIFHWADDR on {} failed: {err}", self.name);
        }

        let mut fl = IfReqFlags {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: 0,
            _pad: [0u8; 22],
        };
        fl.ifr_name[..self.name.len()].copy_from_slice(self.name.as_bytes());
        if unsafe { libc::ioctl(sock, SIOCGIFFLAGS, &mut fl) } == 0 {
            fl.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as i16;
            let _ = unsafe { libc::ioctl(sock, SIOCSIFFLAGS, &fl) };
        }

        unsafe { libc::close(sock) };
        Ok(())
    }

    /// Toggle L2 link carrier (`true` triggers DHCP + Tailscale endpoint re-probe).
    pub fn set_carrier(&self, up: bool) -> Result<()> {
        let val: libc::c_int = if up { 1 } else { 0 };
        if unsafe { libc::ioctl(self.file.as_raw_fd(), TUNSETCARRIER, &val) } < 0 {
            bail!(
                "TUNSETCARRIER({up}) on {} failed: {}",
                self.name,
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn read_frame(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.file.read(buf)
    }

    pub fn write_frame(&mut self, frame: &[u8]) -> std::io::Result<usize> {
        self.file.write(frame)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifreq_layout_matches_linux_uapi() {
        assert_eq!(libc::IFNAMSIZ, 16);
        assert_eq!(std::mem::size_of::<IfReqFlags>(), 40);
        assert_eq!(std::mem::size_of::<IfReqHwAddr>(), 40);
    }
}
