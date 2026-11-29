//! Async Linux `/dev/vhci` Virtual HCI bridge.
//!
//! Protocol (from Linux `drivers/bluetooth/hci_vhci.c`):
//! - Open `/dev/vhci` with `O_RDWR | O_NONBLOCK`.
//! - Write `[HCI_VENDOR_PKT (0xff), opcode]` (`0x00` = `HCI_PRIMARY`) to create `hciN`.
//! - Read `[0xff, opcode, id_lo, id_hi]` confirming creation of `hci<id>`.
//! - Thereafter:
//!   - `read()` yields H:4 frames sent by the Linux Bluetooth stack (`0x01` cmd, `0x02` ACL, `0x03` SCO, `0x05` ISO).
//!   - `write()` injects H:4 frames from the hardware into the Linux Bluetooth stack (`0x04` event, `0x02` ACL, `0x03` SCO, `0x05` ISO).

#[cfg(target_os = "linux")]
mod imp {
    use crate::hci::HCI_VENDOR_PKT;
    use anyhow::{Context, Result, bail};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;

    const HCI_PRIMARY: u8 = 0x00;
    const VHCI_MAX_READ_BUF: usize = 2048;

    #[derive(Clone)]
    pub struct VhciDevice {
        fd: Arc<AsyncFd<File>>,
        hci_id: u16,
    }

    impl VhciDevice {
        /// Open `/dev/vhci` and register a new primary Bluetooth controller (`hciN`).
        pub async fn open_primary(path: &Path) -> Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(path)
                .with_context(|| {
                    format!(
                        "Failed to open {} (is hci_vhci loaded and do you have root/udev permissions?)",
                        path.display()
                    )
                })?;

            // SAFETY: `file` is an owned `std::fs::File` whose descriptor remains valid
            // and exclusively owned by `AsyncFd` for its entire lifetime.
            let fd = Arc::new(
                unsafe {
                    AsyncFd::register_with_interest(file, Interest::READABLE | Interest::WRITABLE)
                }
                .context("Failed to register /dev/vhci with epoll")?,
            );

            // Tell hci_vhci to create a primary BR/EDR+LE controller (opcode = 0x00).
            write_raw(&fd, &[HCI_VENDOR_PKT, HCI_PRIMARY])
                .await
                .context("Failed to send VHCI create-device vendor packet")?;

            // hci_vhci responds with [0xff, opcode, id_lo, id_hi].
            let resp = read_raw(&fd)
                .await
                .context("Failed to read VHCI create-device confirmation")?;
            if resp.len() < 4 || resp[0] != HCI_VENDOR_PKT {
                bail!("Unexpected VHCI creation response: {:02x?}", resp);
            }
            let hci_id = u16::from_le_bytes([resp[2], resp[3]]);

            Ok(Self { fd, hci_id })
        }

        pub fn hci_id(&self) -> u16 {
            self.hci_id
        }

        /// Read one complete H:4 frame sent by the Linux Bluetooth stack.
        pub async fn read_packet(&self) -> io::Result<Vec<u8>> {
            read_raw(&self.fd).await
        }

        /// Inject one complete H:4 frame (`[pkt_type, payload...]`) into the Linux Bluetooth stack.
        pub async fn write_packet(&self, pkt_type: u8, payload: &[u8]) -> io::Result<()> {
            let mut frame = Vec::with_capacity(1 + payload.len());
            frame.push(pkt_type);
            frame.extend_from_slice(payload);
            write_raw(&self.fd, &frame).await
        }
    }

    async fn read_raw(fd: &AsyncFd<File>) -> io::Result<Vec<u8>> {
        let mut buf = vec![0u8; VHCI_MAX_READ_BUF];
        loop {
            let mut guard = fd.readable().await?;
            match guard.try_io(|inner| (&*inner.get_ref()).read(&mut buf)) {
                Ok(Ok(n)) => {
                    buf.truncate(n);
                    return Ok(buf);
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    async fn write_raw(fd: &AsyncFd<File>, data: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = fd.writable().await?;
            match guard.try_io(|inner| (&*inner.get_ref()).write(data)) {
                Ok(Ok(n)) => {
                    if n != data.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("Short write to /dev/vhci: wrote {n} of {} bytes", data.len()),
                        ));
                    }
                    return Ok(());
                }
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use anyhow::{Result, bail};
    use std::io;
    use std::path::Path;

    #[derive(Clone)]
    pub struct VhciDevice;

    impl VhciDevice {
        pub async fn open_primary(_path: &Path) -> Result<Self> {
            bail!("/dev/vhci is only supported on Linux");
        }

        pub fn hci_id(&self) -> u16 {
            0
        }

        pub async fn read_packet(&self) -> io::Result<Vec<u8>> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "/dev/vhci is only supported on Linux",
            ))
        }

        pub async fn write_packet(&self, _pkt_type: u8, _payload: &[u8]) -> io::Result<()> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "/dev/vhci is only supported on Linux",
            ))
        }
    }
}

pub use imp::VhciDevice;
