//! Pure-Rust Linux `/dev/net/tun` TAP device wrapper (`IFF_TAP | IFF_NO_PI | IFF_NONBLOCK`)
//! for `nexum-eth` (`eth-rs0`).

use anyhow::{Context, Result, bail};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;

const IFF_TAP: libc::c_short = 0x0002;
const IFF_NO_PI: libc::c_short = 0x1000;
const TUNSETIFF: libc::c_ulong = 0x4004_54ca;
const TUNSETCARRIER: libc::c_ulong = 0x4004_54e2;

#[repr(C)]
struct IfReq {
    ifr_name: [u8; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

pub struct TapDevice {
    file: File,
    name: String,
}

impl TapDevice {
    pub fn open(ifname: &str) -> Result<Self> {
        if ifname.is_empty() || ifname.len() >= libc::IFNAMSIZ {
            bail!("Invalid TAP interface name '{ifname}'");
        }
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open("/dev/net/tun")
            .context("Failed opening /dev/net/tun")?;

        let mut ifr = IfReq {
            ifr_name: [0u8; libc::IFNAMSIZ],
            ifr_flags: IFF_TAP | IFF_NO_PI,
            _pad: [0u8; 22],
        };
        ifr.ifr_name[..ifname.len()].copy_from_slice(ifname.as_bytes());

        let rc = unsafe { libc::ioctl(file.as_raw_fd(), TUNSETIFF as _, &mut ifr) };
        if rc < 0 {
            bail!(
                "ioctl(TUNSETIFF, {ifname}) failed: {}",
                io::Error::last_os_error()
            );
        }
        let nul = ifr
            .ifr_name
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(libc::IFNAMSIZ);
        let name = String::from_utf8_lossy(&ifr.ifr_name[..nul]).into_owned();
        Ok(Self { file, name })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn set_carrier(&self, up: bool) -> Result<()> {
        let val: libc::c_int = if up { 1 } else { 0 };
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), TUNSETCARRIER as _, &val) };
        if rc < 0 {
            bail!(
                "ioctl(TUNSETCARRIER={up}) on {} failed: {}",
                self.name,
                io::Error::last_os_error()
            );
        }
        Ok(())
    }

    pub fn read_frame(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&self.file).read(buf)
    }

    pub fn write_frame(&self, frame: &[u8]) -> io::Result<usize> {
        (&self.file).write(frame)
    }
}

impl AsRawFd for TapDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.file.as_raw_fd()
    }
}

impl AsFd for TapDevice {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.file.as_fd()
    }
}
