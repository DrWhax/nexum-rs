//! Pure-Rust Linux `usbfs` Isochronous USB transport for Bluetooth SCO/eSCO (HFP voice).
//!
//! Claims USB Interface 1 (EP `0x03` ISO OUT / EP `0x83` ISO IN) on its own `/dev/bus/usb/BBB/DDD`
//! file descriptor so it operates completely independently of `nusb`'s Interface 0 event loop.
//!
//! Memory-safety invariant:
//! Every submitted URB's `UsbdevfsIsoUrb` is converted to a raw pointer via `Box::into_raw`
//! *before* `USBDEVFS_SUBMITURB`, and reconstructed via `Box::from_raw` *only* after
//! `USBDEVFS_REAPURBNDELAY` returns ownership from the kernel (avoiding Stacked/Tree Borrows UB).

#[cfg(target_os = "linux")]
mod imp {
    use crate::hci::{ScoAltConfig, ScoReassembler};
    use anyhow::{Context, Result, bail};
    use std::collections::HashMap;
    use std::fs::{File, OpenOptions};
    use std::io;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use tokio::io::Interest;
    use tokio::io::unix::AsyncFd;
    use tokio::sync::mpsc;
    use tokio::task::JoinHandle;
    use tracing::{debug, trace, warn};

    const SCO_INTERFACE: u32 = 1;
    const EP_ISOC_OUT: u8 = 0x03;
    const EP_ISOC_IN: u8 = 0x83;
    const MAX_ISOC_FRAMES: usize = 10;
    const IN_URB_COUNT: usize = 2;
    const MAX_OUT_IN_FLIGHT: usize = 16;

    // Exact Linux x86_64/generic `linux/usbdevice_fs.h` constants (verified on kafkax64).
    const USBDEVFS_URB_TYPE_ISO: u8 = 0;
    const USBDEVFS_URB_ISO_ASAP: u32 = 0x02;

    const USBDEVFS_SETINTERFACE: libc::c_ulong = 0x8008_5504;
    const USBDEVFS_SUBMITURB: libc::c_ulong = 0x8038_550a;
    const USBDEVFS_DISCARDURB: libc::c_ulong = 0x0000_550b;
    const USBDEVFS_REAPURBNDELAY: libc::c_ulong = 0x4008_550d;
    const USBDEVFS_CLAIMINTERFACE: libc::c_ulong = 0x8004_550f;
    const USBDEVFS_RELEASEINTERFACE: libc::c_ulong = 0x8004_5510;
    const USBDEVFS_DISCONNECT_CLAIM: libc::c_ulong = 0x8108_551b;

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UsbdevfsSetInterface {
        interface: u32,
        altsetting: u32,
    }

    #[repr(C)]
    struct UsbdevfsDisconnectClaim {
        interface: u32,
        flags: u32,
        driver: [u8; 256],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UsbdevfsIsoPacketDesc {
        length: u32,
        actual_length: u32,
        status: u32,
    }

    /// Exact ABI layout of `struct usbdevfs_urb` + `MAX_ISOC_FRAMES` trailing descriptors.
    #[repr(C)]
    struct UsbdevfsIsoUrb {
        typ: u8,
        endpoint: u8,
        _pad: [u8; 2],
        status: i32,
        flags: u32,
        _pad2: u32,
        buffer: *mut u8,
        buffer_length: i32,
        actual_length: i32,
        start_frame: i32,
        number_of_packets: i32,
        error_count: i32,
        signr: u32,
        usercontext: *mut libc::c_void,
        iso_frame_desc: [UsbdevfsIsoPacketDesc; MAX_ISOC_FRAMES],
    }

    enum IsoDir {
        In { mtu: usize },
        Out,
    }

    /// Owned buffer + raw `Box::into_raw` URB pointer while an URB is owned by the kernel.
    struct InFlightUrb {
        urb_ptr: *mut UsbdevfsIsoUrb,
        /// Owned backing buffer (pointer handed to kernel via `urb.buffer`; never reallocated while in flight).
        data: Box<[u8]>,
        dir: IsoDir,
    }

    // SAFETY: `InFlightUrb` lives exclusively on the single SCO worker task.
    unsafe impl Send for InFlightUrb {}

    struct PreparedUrb {
        urb: Box<UsbdevfsIsoUrb>,
        data: Box<[u8]>,
        dir: IsoDir,
    }

    impl PreparedUrb {
        fn new_in(mtu: usize) -> Self {
            let total = mtu * MAX_ISOC_FRAMES;
            let mut data = vec![0u8; total].into_boxed_slice();
            let urb = Box::new(UsbdevfsIsoUrb {
                typ: USBDEVFS_URB_TYPE_ISO,
                endpoint: EP_ISOC_IN,
                _pad: [0; 2],
                status: 0,
                flags: USBDEVFS_URB_ISO_ASAP,
                _pad2: 0,
                buffer: data.as_mut_ptr(),
                buffer_length: total as i32,
                actual_length: 0,
                start_frame: 0,
                number_of_packets: MAX_ISOC_FRAMES as i32,
                error_count: 0,
                signr: 0,
                usercontext: std::ptr::null_mut(),
                iso_frame_desc: [UsbdevfsIsoPacketDesc {
                    length: mtu as u32,
                    actual_length: 0,
                    status: 0,
                }; MAX_ISOC_FRAMES],
            });
            Self {
                urb,
                data,
                dir: IsoDir::In { mtu },
            }
        }

        fn new_out(payload: Vec<u8>, alt: u32, mtu: usize, alt6_flow: &mut bool) -> Result<Self> {
            let len = payload.len();
            if len == 0 {
                bail!("Refusing to submit empty SCO OUT payload");
            }
            let mut descs = [UsbdevfsIsoPacketDesc::default(); MAX_ISOC_FRAMES];
            let num_packets: usize;

            if alt == 6 {
                if len > mtu {
                    bail!(
                        "SCO OUT Alt 6 payload ({len} bytes) exceeds wMaxPacketSize ({mtu} bytes)"
                    );
                }
                let interval = if *alt6_flow {
                    *alt6_flow = false;
                    7
                } else {
                    *alt6_flow = true;
                    6
                };
                for d in &mut descs[..interval] {
                    d.length = 0;
                }
                descs[interval].length = len as u32;
                num_packets = interval + 1;
            } else {
                let mut rem = len;
                let mut i = 0;
                while i < MAX_ISOC_FRAMES && rem >= mtu {
                    descs[i].length = mtu as u32;
                    rem -= mtu;
                    i += 1;
                }
                if rem > 0 && i < MAX_ISOC_FRAMES {
                    descs[i].length = rem as u32;
                    rem = 0;
                    i += 1;
                }
                if rem > 0 {
                    bail!(
                        "SCO OUT payload ({len} bytes) exceeds {MAX_ISOC_FRAMES} * {mtu} bytes"
                    );
                }
                num_packets = i;
            }

            let mut data = payload.into_boxed_slice();
            let urb = Box::new(UsbdevfsIsoUrb {
                typ: USBDEVFS_URB_TYPE_ISO,
                endpoint: EP_ISOC_OUT,
                _pad: [0; 2],
                status: 0,
                flags: USBDEVFS_URB_ISO_ASAP,
                _pad2: 0,
                buffer: data.as_mut_ptr(),
                buffer_length: len as i32,
                actual_length: 0,
                start_frame: 0,
                number_of_packets: num_packets as i32,
                error_count: 0,
                signr: 0,
                usercontext: std::ptr::null_mut(),
                iso_frame_desc: descs,
            });

            Ok(Self {
                urb,
                data,
                dir: IsoDir::Out,
            })
        }
    }

    enum ScoCmd {
        SetAlt(ScoAltConfig),
        SendSco(Vec<u8>),
        Shutdown,
    }

    pub struct ScoIsoTransport {
        cmd_tx: mpsc::Sender<ScoCmd>,
        worker: Option<JoinHandle<()>>,
    }

    impl ScoIsoTransport {
        pub fn open(bus_num: u8, dev_addr: u8) -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
            let path = format!("/dev/bus/usb/{bus_num:03}/{dev_addr:03}");
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .with_context(|| format!("Failed to open usbfs node {path} for SCO Interface 1"))?;

            let raw_fd = file.as_raw_fd();

            let mut dc = UsbdevfsDisconnectClaim {
                interface: SCO_INTERFACE,
                flags: 0,
                driver: [0u8; 256],
            };
            let ret = unsafe { libc::ioctl(raw_fd, USBDEVFS_DISCONNECT_CLAIM, &mut dc) };
            if ret < 0 {
                let mut iface = SCO_INTERFACE;
                let ret2 = unsafe { libc::ioctl(raw_fd, USBDEVFS_CLAIMINTERFACE, &mut iface) };
                if ret2 < 0 {
                    let err = io::Error::last_os_error();
                    bail!("Failed to claim USB SCO Interface 1 on {path}: {err}");
                }
            }

            set_interface_alt(raw_fd, SCO_INTERFACE, 0)
                .context("Failed to set initial USB SCO Interface 1 alt 0")?;

            // SAFETY: `file` is owned by `AsyncFd` for its entire lifetime.
            let async_fd = unsafe { AsyncFd::register_with_interest(file, Interest::WRITABLE) }
                .context("Failed to register usbfs fd with epoll")?;

            let (cmd_tx, cmd_rx) = mpsc::channel::<ScoCmd>(256);
            let (rx_tx, rx_rx) = mpsc::channel::<Vec<u8>>(256);

            let worker = tokio::spawn(async move {
                run_sco_worker(async_fd, cmd_rx, rx_tx).await;
            });

            debug!(path, "Opened Linux usbfs SCO Isochronous Interface 1");
            Ok((
                Self {
                    cmd_tx,
                    worker: Some(worker),
                },
                rx_rx,
            ))
        }

        pub async fn set_alt(&self, cfg: ScoAltConfig) -> Result<()> {
            self.cmd_tx
                .send(ScoCmd::SetAlt(cfg))
                .await
                .map_err(|_| anyhow::anyhow!("SCO ISO worker has exited"))
        }

        pub async fn send_sco(&self, payload: Vec<u8>) -> Result<()> {
            self.cmd_tx
                .send(ScoCmd::SendSco(payload))
                .await
                .map_err(|_| anyhow::anyhow!("SCO ISO worker has exited"))
        }

        /// Non-blocking SCO TX send for single-threaded event loops (drops real-time frame on backpressure).
        #[allow(dead_code)]
        pub fn try_send_sco(&self, payload: Vec<u8>) -> Result<()> {
            self.cmd_tx
                .try_send(ScoCmd::SendSco(payload))
                .map_err(|_| anyhow::anyhow!("SCO ISO TX queue full or worker exited"))
        }

        /// Deterministically discard & reap all in-flight URBs, reset Alt 0, and release Interface 1.
        pub async fn shutdown(&self) {
            let _ = self.cmd_tx.send(ScoCmd::Shutdown).await;
        }
    }

    impl Drop for ScoIsoTransport {
        fn drop(&mut self) {
            let _ = self.cmd_tx.try_send(ScoCmd::Shutdown);
            if let Some(worker) = self.worker.take() {
                worker.abort();
            }
        }
    }

    struct WorkerState {
        fd: AsyncFd<File>,
        in_flight: HashMap<usize, InFlightUrb>,
        out_in_flight: usize,
        active_cfg: ScoAltConfig,
        alt6_flow: bool,
        reasm: ScoReassembler,
    }

    impl WorkerState {
        fn raw_fd(&self) -> libc::c_int {
            self.fd.get_ref().as_raw_fd()
        }

        fn submit(&mut self, prepared: PreparedUrb) -> io::Result<()> {
            let PreparedUrb { urb, data, dir } = prepared;
            // Convert `Box` to raw pointer BEFORE giving it to the kernel so Rust never holds
            // a live unique `Box` reference while the kernel concurrently accesses the URB.
            let urb_ptr = Box::into_raw(urb);
            unsafe {
                (*urb_ptr).usercontext = urb_ptr.cast::<libc::c_void>();
            }
            let key = urb_ptr as usize;
            let ret = unsafe { libc::ioctl(self.raw_fd(), USBDEVFS_SUBMITURB, urb_ptr) };
            if ret < 0 {
                // Submission failed: kernel does not own it, reclaim `Box` safely.
                let _ = unsafe { Box::from_raw(urb_ptr) };
                return Err(io::Error::last_os_error());
            }
            if matches!(dir, IsoDir::Out) {
                self.out_in_flight += 1;
            }
            self.in_flight.insert(
                key,
                InFlightUrb {
                    urb_ptr,
                    data,
                    dir,
                },
            );
            Ok(())
        }

        fn discard_and_drain_all(&mut self) {
            if self.in_flight.is_empty() {
                return;
            }
            let raw_fd = self.raw_fd();
            for entry in self.in_flight.values() {
                unsafe {
                    libc::ioctl(raw_fd, USBDEVFS_DISCARDURB, entry.urb_ptr);
                }
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
            while !self.in_flight.is_empty() && std::time::Instant::now() < deadline {
                let mut reaped: *mut UsbdevfsIsoUrb = std::ptr::null_mut();
                let ret = unsafe { libc::ioctl(raw_fd, USBDEVFS_REAPURBNDELAY, &mut reaped) };
                if ret == 0 && !reaped.is_null() {
                    let key = reaped as usize;
                    if let Some(entry) = self.in_flight.remove(&key) {
                        if matches!(entry.dir, IsoDir::Out) {
                            self.out_in_flight = self.out_in_flight.saturating_sub(1);
                        }
                        let _ = unsafe { Box::from_raw(entry.urb_ptr) };
                    }
                } else {
                    std::thread::sleep(std::time::Duration::from_millis(1));
                }
            }
            if !self.in_flight.is_empty() {
                warn!(
                    count = self.in_flight.len(),
                    "Leaking unreaped ISO URBs on shutdown to preserve memory safety"
                );
                for (_, entry) in self.in_flight.drain() {
                    // Intentionally leak both raw `urb_ptr` and backing `data` buffer.
                    std::mem::forget(entry.data);
                }
                self.out_in_flight = 0;
            }
        }

        fn switch_alt(&mut self, new_cfg: ScoAltConfig) {
            if new_cfg == self.active_cfg {
                return;
            }
            debug!(
                old_alt = self.active_cfg.alt,
                new_alt = new_cfg.alt,
                mtu = new_cfg.mtu,
                "Switching USB SCO Interface 1 alt setting"
            );
            self.discard_and_drain_all();
            self.reasm.clear();
            self.alt6_flow = false;

            if let Err(e) = set_interface_alt(self.raw_fd(), SCO_INTERFACE, new_cfg.alt) {
                warn!("USBDEVFS_SETINTERFACE alt {} failed: {e}", new_cfg.alt);
                self.active_cfg = ScoAltConfig::IDLE;
                return;
            }
            self.active_cfg = new_cfg;

            if new_cfg.mtu > 0 {
                for _ in 0..IN_URB_COUNT {
                    let urb = PreparedUrb::new_in(new_cfg.mtu);
                    if let Err(e) = self.submit(urb) {
                        warn!("Failed to submit initial SCO ISO IN URB: {e}");
                        break;
                    }
                }
            }
        }

        fn reap_completed(&mut self, rx_tx: &mpsc::Sender<Vec<u8>>) {
            let raw_fd = self.raw_fd();
            loop {
                let mut reaped: *mut UsbdevfsIsoUrb = std::ptr::null_mut();
                let ret = unsafe { libc::ioctl(raw_fd, USBDEVFS_REAPURBNDELAY, &mut reaped) };
                if ret < 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() == Some(libc::EAGAIN) {
                        break;
                    }
                    warn!("USBDEVFS_REAPURBNDELAY error: {err}");
                    break;
                }
                if reaped.is_null() {
                    break;
                }
                let key = reaped as usize;
                let Some(entry) = self.in_flight.remove(&key) else {
                    continue;
                };

                // Kernel has returned ownership; safely reconstruct Box.
                let mut urb = unsafe { Box::from_raw(entry.urb_ptr) };
                let data = entry.data;

                match entry.dir {
                    IsoDir::Out => {
                        self.out_in_flight = self.out_in_flight.saturating_sub(1);
                        if urb.status != 0 {
                            trace!(status = urb.status, "SCO ISO OUT completed with status");
                        }
                    }
                    IsoDir::In { mtu } => {
                        if urb.status == 0 {
                            let n = (urb.number_of_packets as usize).min(MAX_ISOC_FRAMES);
                            for i in 0..n {
                                let desc = urb.iso_frame_desc[i];
                                if desc.status != 0 || desc.actual_length == 0 {
                                    continue;
                                }
                                let offset = i * mtu;
                                let end = (offset + desc.actual_length as usize).min(data.len());
                                if offset < end {
                                    for frame in self.reasm.push(&data[offset..end]) {
                                        if rx_tx.try_send(frame).is_err() {
                                            trace!("Dropping SCO RX frame (VHCI queue full)");
                                        }
                                    }
                                }
                            }
                        } else if urb.status != -libc::ENOENT {
                            trace!(status = urb.status, "SCO ISO IN URB error");
                        }

                        if self.active_cfg.mtu == mtu && mtu > 0 {
                            urb.status = 0;
                            urb.actual_length = 0;
                            urb.error_count = 0;
                            for d in &mut urb.iso_frame_desc {
                                d.length = mtu as u32;
                                d.actual_length = 0;
                                d.status = 0;
                            }
                            let prepared = PreparedUrb {
                                urb,
                                data,
                                dir: IsoDir::In { mtu },
                            };
                            if let Err(e) = self.submit(prepared) {
                                warn!("Failed to resubmit SCO ISO IN URB: {e}");
                            }
                        }
                    }
                }
            }
        }
    }

    impl Drop for WorkerState {
        fn drop(&mut self) {
            self.discard_and_drain_all();
            let _ = set_interface_alt(self.raw_fd(), SCO_INTERFACE, 0);
            let mut iface = SCO_INTERFACE;
            unsafe {
                libc::ioctl(self.raw_fd(), USBDEVFS_RELEASEINTERFACE, &mut iface);
            }
        }
    }

    async fn run_sco_worker(
        fd: AsyncFd<File>,
        mut cmd_rx: mpsc::Receiver<ScoCmd>,
        rx_tx: mpsc::Sender<Vec<u8>>,
    ) {
        let mut state = WorkerState {
            fd,
            in_flight: HashMap::new(),
            out_in_flight: 0,
            active_cfg: ScoAltConfig::IDLE,
            alt6_flow: false,
            reasm: ScoReassembler::new(),
        };

        loop {
            if state.in_flight.is_empty() {
                match cmd_rx.recv().await {
                    Some(ScoCmd::Shutdown) | None => break,
                    Some(cmd) => handle_cmd(&mut state, cmd),
                }
            } else {
                tokio::select! {
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(ScoCmd::Shutdown) | None => break,
                            Some(cmd) => handle_cmd(&mut state, cmd),
                        }
                    }
                    ready = state.fd.writable() => {
                        match ready {
                            Ok(mut guard) => {
                                guard.clear_ready();
                                drop(guard);
                                state.reap_completed(&rx_tx);
                            }
                            Err(e) => {
                                warn!("SCO usbfs epoll error: {e}");
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    fn handle_cmd(state: &mut WorkerState, cmd: ScoCmd) {
        match cmd {
            ScoCmd::SetAlt(cfg) => state.switch_alt(cfg),
            ScoCmd::SendSco(payload) => {
                if state.active_cfg.mtu == 0 {
                    trace!("Dropping SCO OUT packet while USB Interface 1 is idle (Alt 0)");
                    return;
                }
                if state.out_in_flight >= MAX_OUT_IN_FLIGHT {
                    trace!("Dropping SCO OUT packet (max {} ISO OUT URBs in flight)", MAX_OUT_IN_FLIGHT);
                    return;
                }
                match PreparedUrb::new_out(
                    payload,
                    state.active_cfg.alt,
                    state.active_cfg.mtu,
                    &mut state.alt6_flow,
                ) {
                    Ok(urb) => {
                        if let Err(e) = state.submit(urb) {
                            warn!("Failed to submit SCO ISO OUT URB: {e}");
                        }
                    }
                    Err(e) => warn!("Failed to build SCO ISO OUT URB: {e}"),
                }
            }
            ScoCmd::Shutdown => {}
        }
    }

    fn set_interface_alt(raw_fd: libc::c_int, interface: u32, altsetting: u32) -> io::Result<()> {
        let arg = UsbdevfsSetInterface {
            interface,
            altsetting,
        };
        let ret = unsafe { libc::ioctl(raw_fd, USBDEVFS_SETINTERFACE, &arg) };
        if ret < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::mem::{offset_of, size_of};

        #[test]
        fn usbfs_abi_layout_matches_linux_x86_64() {
            assert_eq!(size_of::<UsbdevfsIsoPacketDesc>(), 12);
            assert_eq!(size_of::<UsbdevfsSetInterface>(), 8);
            assert_eq!(size_of::<UsbdevfsDisconnectClaim>(), 264);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, typ), 0);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, endpoint), 1);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, status), 4);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, flags), 8);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, buffer), 16);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, buffer_length), 24);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, actual_length), 28);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, start_frame), 32);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, number_of_packets), 36);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, error_count), 40);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, signr), 44);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, usercontext), 48);
            assert_eq!(offset_of!(UsbdevfsIsoUrb, iso_frame_desc), 56);
        }

        #[test]
        fn alt6_msbc_pacing_and_bounds_check() {
            let mut flow = false;
            // Empty or oversized payload must be rejected
            assert!(PreparedUrb::new_out(vec![], 6, 63, &mut flow).is_err());
            assert!(PreparedUrb::new_out(vec![0u8; 64], 6, 63, &mut flow).is_err());

            let u1 = PreparedUrb::new_out(vec![0u8; 63], 6, 63, &mut flow).unwrap();
            assert_eq!(u1.urb.number_of_packets, 7);
            for i in 0..6 {
                assert_eq!(u1.urb.iso_frame_desc[i].length, 0);
            }
            assert_eq!(u1.urb.iso_frame_desc[6].length, 63);

            let u2 = PreparedUrb::new_out(vec![0u8; 63], 6, 63, &mut flow).unwrap();
            assert_eq!(u2.urb.number_of_packets, 8);
            for i in 0..7 {
                assert_eq!(u2.urb.iso_frame_desc[i].length, 0);
            }
            assert_eq!(u2.urb.iso_frame_desc[7].length, 63);

            // Alt 2 CVSD (mtu = 17): non-MTU-multiple payloads (33B, 63B) must succeed cleanly!
            let cvsd33 = PreparedUrb::new_out(vec![0u8; 33], 2, 17, &mut flow).unwrap();
            assert_eq!(cvsd33.urb.number_of_packets, 2);
            assert_eq!(cvsd33.urb.iso_frame_desc[0].length, 17);
            assert_eq!(cvsd33.urb.iso_frame_desc[1].length, 16);

            let cvsd63 = PreparedUrb::new_out(vec![0u8; 63], 2, 17, &mut flow).unwrap();
            assert_eq!(cvsd63.urb.number_of_packets, 4);
            assert_eq!(cvsd63.urb.iso_frame_desc[0].length, 17);
            assert_eq!(cvsd63.urb.iso_frame_desc[1].length, 17);
            assert_eq!(cvsd63.urb.iso_frame_desc[2].length, 17);
            assert_eq!(cvsd63.urb.iso_frame_desc[3].length, 12);
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use crate::hci::ScoAltConfig;
    use anyhow::{Result, bail};
    use tokio::sync::mpsc;

    pub struct ScoIsoTransport;

    impl ScoIsoTransport {
        pub fn open(_bus_num: u8, _dev_addr: u8) -> Result<(Self, mpsc::Receiver<Vec<u8>>)> {
            bail!("SCO usbfs isochronous transport is only supported on Linux");
        }

        pub async fn set_alt(&self, _cfg: ScoAltConfig) -> Result<()> {
            Ok(())
        }

        pub async fn send_sco(&self, _payload: Vec<u8>) -> Result<()> {
            Ok(())
        }

        #[allow(dead_code)]
        pub fn try_send_sco(&self, _payload: Vec<u8>) -> Result<()> {
            Ok(())
        }

        pub async fn shutdown(&self) {}
    }
}

pub use imp::ScoIsoTransport;
