//! Pure-Rust Linux `/dev/uhid` virtual HID device driver.
//!
//! Uses `AsyncFd` for both reads and writes (`O_NONBLOCK`) so `EAGAIN`/`EINTR` never
//! kill the mouse report loop, and avoids 4 KiB stack copies on hot mouse input packets.

#[cfg(target_os = "linux")]
mod imp {
    use anyhow::{Context, Result, bail};
    use std::fs::{File, OpenOptions};
    use std::io::{self, Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    use std::path::Path;
    use std::sync::Arc;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::task::JoinHandle;
    use tracing::{debug, trace, warn};

    const BUS_BLUETOOTH: u16 = 0x0005;
    const HID_MAX_DESCRIPTOR_SIZE: usize = 4096;
    const UHID_DATA_MAX: usize = 4096;

    const UHID_DESTROY: u32 = 1;
    const UHID_START: u32 = 2;
    const UHID_STOP: u32 = 3;
    const UHID_OPEN: u32 = 4;
    const UHID_CLOSE: u32 = 5;
    const UHID_OUTPUT: u32 = 6;
    const UHID_GET_REPORT: u32 = 9;
    const UHID_GET_REPORT_REPLY: u32 = 10;
    const UHID_CREATE2: u32 = 11;
    const UHID_INPUT2: u32 = 12;
    const UHID_SET_REPORT: u32 = 13;
    const UHID_SET_REPORT_REPLY: u32 = 14;

    #[repr(C, packed)]
    struct UhidCreate2Event {
        event_type: u32,
        name: [u8; 128],
        phys: [u8; 64],
        uniq: [u8; 64],
        rd_size: u16,
        bus: u16,
        vendor: u32,
        product: u32,
        version: u32,
        country: u32,
        rd_data: [u8; HID_MAX_DESCRIPTOR_SIZE],
    }

    #[repr(C, packed)]
    struct UhidDestroyEvent {
        event_type: u32,
    }

    #[repr(C, packed)]
    struct UhidGetReportReplyHdr {
        event_type: u32,
        id: u32,
        err: u16,
        size: u16,
    }

    #[repr(C, packed)]
    struct UhidSetReportReplyEvent {
        event_type: u32,
        id: u32,
        err: u16,
    }

    pub struct UhidConfig<'a> {
        pub name: &'a str,
        pub phys: &'a str,
        pub uniq: &'a str,
        pub vendor: u32,
        pub product: u32,
        pub version: u32,
        pub country: u32,
        pub report_map: &'a [u8],
    }

    pub struct UhidDevice {
        fd: Arc<AsyncFd<File>>,
        reader_task: JoinHandle<()>,
    }

    impl UhidDevice {
        pub async fn create(uhid_path: &Path, cfg: &UhidConfig<'_>) -> Result<Self> {
            if cfg.report_map.is_empty() || cfg.report_map.len() > HID_MAX_DESCRIPTOR_SIZE {
                bail!(
                    "Invalid HID report map length: {} (must be 1..={HID_MAX_DESCRIPTOR_SIZE})",
                    cfg.report_map.len()
                );
            }

            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(uhid_path)
                .with_context(|| {
                    format!(
                        "Failed to open {} (is `uhid` kernel module loaded and permissions granted?)",
                        uhid_path.display()
                    )
                })?;

            // SAFETY: `file` is owned by `AsyncFd` for its entire lifetime.
            let fd = Arc::new(
                unsafe {
                    AsyncFd::register_with_interest(file, Interest::READABLE | Interest::WRITABLE)
                }
                .context("Failed to register /dev/uhid with epoll")?,
            );

            let mut ev = Box::new(UhidCreate2Event {
                event_type: UHID_CREATE2,
                name: [0u8; 128],
                phys: [0u8; 64],
                uniq: [0u8; 64],
                rd_size: cfg.report_map.len() as u16,
                bus: BUS_BLUETOOTH,
                vendor: cfg.vendor,
                product: cfg.product,
                version: cfg.version,
                country: cfg.country,
                rd_data: [0u8; HID_MAX_DESCRIPTOR_SIZE],
            });
            copy_cstr(&mut ev.name, cfg.name);
            copy_cstr(&mut ev.phys, cfg.phys);
            copy_cstr(&mut ev.uniq, cfg.uniq);
            ev.rd_data[..cfg.report_map.len()].copy_from_slice(cfg.report_map);

            let create_bytes = unsafe {
                std::slice::from_raw_parts(
                    (&*ev as *const UhidCreate2Event).cast::<u8>(),
                    std::mem::size_of::<UhidCreate2Event>(),
                )
            };
            write_uhid_async(&fd, create_bytes)
                .await
                .context("Failed writing UHID_CREATE2 to /dev/uhid")?;

            let reader_fd = Arc::clone(&fd);
            let reader_task = tokio::spawn(async move {
                let mut buf = vec![0u8; 4380];
                loop {
                    let Ok(mut guard) = reader_fd.readable().await else {
                        break;
                    };
                    match guard.try_io(|inner| (&*inner.get_ref()).read(&mut buf)) {
                        Ok(Ok(n)) if n >= 4 => {
                            let ev_type = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
                            match ev_type {
                                UHID_START => debug!("UHID_START received from kernel hid-generic"),
                                UHID_STOP => debug!("UHID_STOP received"),
                                UHID_OPEN => debug!("UHID_OPEN (input consumer opened HID device)"),
                                UHID_CLOSE => debug!("UHID_CLOSE"),
                                UHID_OUTPUT => trace!(len = n, "UHID_OUTPUT received"),
                                UHID_GET_REPORT if n >= 8 => {
                                    let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
                                    let reply = UhidGetReportReplyHdr {
                                        event_type: UHID_GET_REPORT_REPLY,
                                        id,
                                        err: libc::EIO as u16,
                                        size: 0,
                                    };
                                    let rbytes = unsafe {
                                        std::slice::from_raw_parts(
                                            (&reply as *const UhidGetReportReplyHdr).cast::<u8>(),
                                            std::mem::size_of::<UhidGetReportReplyHdr>(),
                                        )
                                    };
                                    if let Err(e) = write_uhid_async(&reader_fd, rbytes).await {
                                        warn!("Failed writing UHID_GET_REPORT_REPLY: {e}");
                                    }
                                }
                                UHID_SET_REPORT if n >= 8 => {
                                    let id = u32::from_ne_bytes([buf[4], buf[5], buf[6], buf[7]]);
                                    let reply = UhidSetReportReplyEvent {
                                        event_type: UHID_SET_REPORT_REPLY,
                                        id,
                                        err: 0,
                                    };
                                    let rbytes = unsafe {
                                        std::slice::from_raw_parts(
                                            (&reply as *const UhidSetReportReplyEvent).cast::<u8>(),
                                            std::mem::size_of::<UhidSetReportReplyEvent>(),
                                        )
                                    };
                                    if let Err(e) = write_uhid_async(&reader_fd, rbytes).await {
                                        warn!("Failed writing UHID_SET_REPORT_REPLY: {e}");
                                    }
                                }
                                other => trace!(ev_type = other, "Unhandled UHID event"),
                            }
                        }
                        Ok(Ok(_)) => {}
                        Ok(Err(e)) => {
                            warn!("UHID read error: {e}");
                            break;
                        }
                        Err(_would_block) => continue,
                    }
                }
            });

            Ok(Self { fd, reader_task })
        }

        /// Inject a HID Input Report into Linux `hid-generic` asynchronously (handles `EAGAIN`/`EINTR`).
        /// If `report_id != 0`, prepends `report_id` (matching HOGP -> UHID convention).
        pub async fn send_input_report(&self, report_id: u8, payload: &[u8]) -> Result<()> {
            let prefix_len = usize::from(report_id != 0);
            let total = prefix_len + payload.len();
            if total > UHID_DATA_MAX {
                bail!("HID input report too large ({total} > {UHID_DATA_MAX})");
            }

            // Fast path: small stack buffer for typical 4..64-byte mouse/HID reports (kernel zero-extends short writes).
            let write_len = 6 + total;
            if write_len <= 262 {
                let mut stack_buf = [0u8; 262];
                stack_buf[0..4].copy_from_slice(&UHID_INPUT2.to_ne_bytes());
                stack_buf[4..6].copy_from_slice(&(total as u16).to_ne_bytes());
                if report_id != 0 {
                    stack_buf[6] = report_id;
                    stack_buf[7..7 + payload.len()].copy_from_slice(payload);
                } else {
                    stack_buf[6..6 + payload.len()].copy_from_slice(payload);
                }
                write_uhid_async(&self.fd, &stack_buf[..write_len])
                    .await
                    .context("Failed writing UHID_INPUT2 to /dev/uhid")
            } else {
                let mut heap_buf = Vec::with_capacity(write_len);
                heap_buf.extend_from_slice(&UHID_INPUT2.to_ne_bytes());
                heap_buf.extend_from_slice(&(total as u16).to_ne_bytes());
                if report_id != 0 {
                    heap_buf.push(report_id);
                }
                heap_buf.extend_from_slice(payload);
                write_uhid_async(&self.fd, &heap_buf)
                    .await
                    .context("Failed writing UHID_INPUT2 to /dev/uhid")
            }
        }
    }

    impl Drop for UhidDevice {
        fn drop(&mut self) {
            self.reader_task.abort();
            let ev = UhidDestroyEvent {
                event_type: UHID_DESTROY,
            };
            let bytes = unsafe {
                std::slice::from_raw_parts(
                    (&ev as *const UhidDestroyEvent).cast::<u8>(),
                    std::mem::size_of::<UhidDestroyEvent>(),
                )
            };
            let _ = (&*self.fd.get_ref()).write_all(bytes);
        }
    }

    async fn write_uhid_async(fd: &AsyncFd<File>, data: &[u8]) -> io::Result<()> {
        loop {
            let mut guard = fd.writable().await?;
            match guard.try_io(|inner| (&*inner.get_ref()).write(data)) {
                Ok(Ok(n)) => {
                    if n != data.len() {
                        return Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            format!("Short write to /dev/uhid: wrote {n} of {} bytes", data.len()),
                        ));
                    }
                    return Ok(());
                }
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Err(_would_block) => continue,
            }
        }
    }

    fn copy_cstr(dst: &mut [u8], s: &str) {
        let bytes = s.as_bytes();
        let take = bytes.len().min(dst.len().saturating_sub(1));
        dst[..take].copy_from_slice(&bytes[..take]);
        dst[take] = 0;
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::mem::{offset_of, size_of};

        #[test]
        fn uhid_abi_layout_matches_linux_uhid_h() {
            assert_eq!(offset_of!(UhidCreate2Event, event_type), 0);
            assert_eq!(offset_of!(UhidCreate2Event, name), 4);
            assert_eq!(offset_of!(UhidCreate2Event, phys), 132);
            assert_eq!(offset_of!(UhidCreate2Event, uniq), 196);
            assert_eq!(offset_of!(UhidCreate2Event, rd_size), 260);
            assert_eq!(offset_of!(UhidCreate2Event, bus), 262);
            assert_eq!(offset_of!(UhidCreate2Event, vendor), 264);
            assert_eq!(offset_of!(UhidCreate2Event, product), 268);
            assert_eq!(offset_of!(UhidCreate2Event, version), 272);
            assert_eq!(offset_of!(UhidCreate2Event, country), 276);
            assert_eq!(offset_of!(UhidCreate2Event, rd_data), 280);
            assert_eq!(size_of::<UhidCreate2Event>(), 280 + 4096);
            assert_eq!(size_of::<UhidGetReportReplyHdr>(), 12);
            assert_eq!(size_of::<UhidSetReportReplyEvent>(), 10);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use anyhow::{Result, bail};
    use std::path::Path;

    pub struct UhidConfig<'a> {
        pub name: &'a str,
        pub phys: &'a str,
        pub uniq: &'a str,
        pub vendor: u32,
        pub product: u32,
        pub version: u32,
        pub country: u32,
        pub report_map: &'a [u8],
    }

    pub struct UhidDevice;

    impl UhidDevice {
        pub async fn create(_uhid_path: &Path, _cfg: &UhidConfig<'_>) -> Result<Self> {
            bail!("/dev/uhid is only supported on Linux");
        }

        pub async fn send_input_report(&self, _report_id: u8, _payload: &[u8]) -> Result<()> {
            bail!("/dev/uhid is only supported on Linux");
        }
    }
}

pub use imp::{UhidConfig, UhidDevice};
