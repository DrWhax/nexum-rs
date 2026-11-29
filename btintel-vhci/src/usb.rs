//! Pure-Rust USB HCI transport backed by `nusb` (direct Linux `usbfs`, no `libusb`).

use crate::hci::{AclReassembler, EventReassembler};
use anyhow::{Context, Result, anyhow, bail};
use nusb::transfer::{Buffer, Bulk, ControlOut, ControlType, In, Interrupt, Out, Recipient};
use nusb::{Device, DeviceInfo, Endpoint, Interface};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tracing::{debug, trace, warn};

pub const DEFAULT_VID: u16 = 0x8087;
pub const DEFAULT_PID: u16 = 0x0026;

pub const EP_INTR_IN: u8 = 0x81;
pub const EP_BULK_OUT: u8 = 0x02;
pub const EP_BULK_IN: u8 = 0x82;

const INTR_IN_QUEUE_DEPTH: usize = 4;
const BULK_IN_QUEUE_DEPTH: usize = 16;
const DEFAULT_CTRL_TIMEOUT: Duration = Duration::from_secs(5);

pub struct UsbBtTransport {
    _device: Device,
    iface0: Interface,
    /// Serializes Control EP0 HCI command submissions across TX and firewall reply tasks.
    ctrl_lock: Arc<Mutex<()>>,
    bulk_out: Arc<Mutex<Endpoint<Bulk, Out>>>,
    /// When true (Intel bootloader firmware download), USB Bulk IN (`0x82`) carries
    /// HCI Event packets (e.g. `0xfc09` Command Complete & `0xff 0x06`), matching Linux
    /// `btusb_recv_bulk_intel` (`BTUSB_BOOTLOADER`).
    bootloader_bulk_events: Arc<AtomicBool>,
    bus_num: u8,
    dev_addr: u8,
    port_id: String,
    intr_task: JoinHandle<()>,
    bulk_task: JoinHandle<()>,
}

pub struct UsbRxChannels {
    pub events: mpsc::Receiver<Vec<u8>>,
    pub acl: mpsc::Receiver<Vec<u8>>,
}

/// Format Linux-style USB topology string (e.g. `"3-10"` or `"3-5.2"`).
pub fn format_usb_port(dev: &DeviceInfo) -> String {
    let bus_num = dev.bus_id().parse::<u8>().unwrap_or(0);
    let chain = dev.port_chain();
    if chain.is_empty() {
        format!("{bus_num}")
    } else {
        let ports: Vec<String> = chain.iter().map(|p| p.to_string()).collect();
        format!("{bus_num}-{}", ports.join("."))
    }
}

impl UsbBtTransport {
    /// Locate `(vid, pid)` (optionally pinned to a specific USB topology port like `"3-10"`),
    /// detach any kernel driver (`btusb`) from Interface 0, claim it, and start continuous
    /// pipelined Interrupt IN + Bulk IN readers.
    pub async fn open(
        vid: u16,
        pid: u16,
        usb_port: Option<&str>,
    ) -> Result<(Self, UsbRxChannels)> {
        let dev_info = nusb::list_devices()
            .await
            .context("Failed to enumerate USB devices")?
            .find(|d| {
                if d.vendor_id() != vid || d.product_id() != pid {
                    return false;
                }
                if let Some(expected_port) = usb_port {
                    format_usb_port(d) == expected_port
                } else {
                    true
                }
            })
            .ok_or_else(|| match usb_port {
                Some(p) => anyhow!(
                    "USB Bluetooth device {:04x}:{:04x} on pinned port '{}' not found",
                    vid,
                    pid,
                    p
                ),
                None => anyhow!("USB Bluetooth device {:04x}:{:04x} not found", vid, pid),
            })?;

        let bus_num = dev_info.bus_id().parse::<u8>().unwrap_or(0);
        let dev_addr = dev_info.device_address();
        let port_id = format_usb_port(&dev_info);

        debug!(
            bus = bus_num,
            addr = dev_addr,
            port = %port_id,
            vid = format_args!("{:04x}", vid),
            pid = format_args!("{:04x}", pid),
            "Opening Intel Bluetooth USB device"
        );

        let device = dev_info
            .open()
            .await
            .with_context(|| format!("Failed to open USB device {:04x}:{:04x} ({port_id})", vid, pid))?;

        let iface0 = device
            .detach_and_claim_interface(0)
            .await
            .with_context(|| {
                format!(
                    "Failed to detach kernel driver and claim USB interface 0 on {port_id} (check if USBGuard blocked authorization)"
                )
            })?;

        let mut intr_in: Endpoint<Interrupt, In> = iface0
            .endpoint(EP_INTR_IN)
            .context("Failed to open Interrupt IN endpoint 0x81")?;
        let bulk_out: Endpoint<Bulk, Out> = iface0
            .endpoint(EP_BULK_OUT)
            .context("Failed to open Bulk OUT endpoint 0x02")?;
        let mut bulk_in: Endpoint<Bulk, In> = iface0
            .endpoint(EP_BULK_IN)
            .context("Failed to open Bulk IN endpoint 0x82")?;

        let intr_mps = intr_in.max_packet_size().max(64);
        let bulk_mps = bulk_in.max_packet_size().max(64);
        debug!(
            intr_mps,
            bulk_mps,
            "Opened USB endpoints (0x81 intr-in, 0x02 bulk-out, 0x82 bulk-in)"
        );

        let (evt_tx, evt_rx) = mpsc::channel::<Vec<u8>>(256);
        let (acl_tx, acl_rx) = mpsc::channel::<Vec<u8>>(512);
        let bootloader_bulk_events = Arc::new(AtomicBool::new(false));
        let bulk_evt_tx = evt_tx.clone();
        let bulk_boot_flag = Arc::clone(&bootloader_bulk_events);

        let intr_task = tokio::spawn(async move {
            let mut reasm = EventReassembler::new();
            for _ in 0..INTR_IN_QUEUE_DEPTH {
                let buf = intr_in.allocate(intr_mps);
                intr_in.submit(buf);
            }
            loop {
                let completion = intr_in.next_complete().await;
                match completion.status {
                    Ok(()) => {
                        let data = &completion.buffer[..];
                        if !data.is_empty() {
                            trace!(len = data.len(), "USB Interrupt IN chunk");
                            for frame in reasm.push(data) {
                                if evt_tx.send(frame).await.is_err() {
                                    return;
                                }
                            }
                        }
                        let mut buf = completion.buffer;
                        buf.clear();
                        buf.set_requested_len(intr_mps);
                        intr_in.submit(buf);
                    }
                    Err(e) => {
                        warn!("USB Interrupt IN error (stopping reader): {e:?}");
                        return;
                    }
                }
            }
        });

        let bulk_task = tokio::spawn(async move {
            let mut acl_reasm = AclReassembler::new();
            let mut evt_reasm = EventReassembler::new();
            let mut was_bootloader = false;
            for _ in 0..BULK_IN_QUEUE_DEPTH {
                let buf = bulk_in.allocate(bulk_mps);
                bulk_in.submit(buf);
            }
            loop {
                let completion = bulk_in.next_complete().await;
                match completion.status {
                    Ok(()) => {
                        let data = &completion.buffer[..];
                        if !data.is_empty() {
                            let is_bootloader = bulk_boot_flag.load(Ordering::Acquire);
                            if is_bootloader != was_bootloader {
                                acl_reasm = AclReassembler::new();
                                evt_reasm = EventReassembler::new();
                                was_bootloader = is_bootloader;
                            }
                            if is_bootloader {
                                trace!(len = data.len(), "USB Bulk IN bootloader event chunk");
                                for frame in evt_reasm.push(data) {
                                    if bulk_evt_tx.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                            } else {
                                trace!(len = data.len(), "USB Bulk IN ACL chunk");
                                for frame in acl_reasm.push(data) {
                                    if acl_tx.send(frame).await.is_err() {
                                        return;
                                    }
                                }
                            }
                        }
                        let mut buf = completion.buffer;
                        buf.clear();
                        buf.set_requested_len(bulk_mps);
                        bulk_in.submit(buf);
                    }
                    Err(e) => {
                        warn!("USB Bulk IN error (stopping reader): {e:?}");
                        return;
                    }
                }
            }
        });

        let transport = Self {
            _device: device,
            iface0,
            ctrl_lock: Arc::new(Mutex::new(())),
            bulk_out: Arc::new(Mutex::new(bulk_out)),
            bootloader_bulk_events,
            bus_num,
            dev_addr,
            port_id,
            intr_task,
            bulk_task,
        };

        Ok((
            transport,
            UsbRxChannels {
                events: evt_rx,
                acl: acl_rx,
            },
        ))
    }

    pub fn usb_location(&self) -> (u8, u8) {
        (self.bus_num, self.dev_addr)
    }

    pub fn port_id(&self) -> &str {
        &self.port_id
    }

    /// Enable or disable routing USB Bulk IN (`0x82`) packets as HCI Events
    /// (required during Intel bootloader `0xfc09` firmware download).
    pub fn set_bootloader_mode(&self, enabled: bool) {
        self.bootloader_bulk_events
            .store(enabled, Ordering::Release);
    }

    /// Send a standard Bluetooth HCI Command over Control Endpoint 0
    /// (`bmRequestType = 0x20` = Class | Device | Host-to-Device, `bRequest = 0x00`).
    /// Serialized via `ctrl_lock` so concurrent tasks never race on EP0.
    pub async fn send_hci_command(&self, cmd: &[u8]) -> Result<()> {
        let _guard = self.ctrl_lock.lock().await;
        trace!(len = cmd.len(), "USB Control OUT HCI command");
        self.iface0
            .control_out(
                ControlOut {
                    control_type: ControlType::Class,
                    recipient: Recipient::Device,
                    request: 0x00,
                    value: 0x0000,
                    index: 0x0000,
                    data: cmd,
                },
                DEFAULT_CTRL_TIMEOUT,
            )
            .await
            .context("USB control_out HCI command failed")?;
        Ok(())
    }

    /// Send data over Bulk OUT endpoint 0x02 (used for HCI ACL data and Intel `0xfc09` firmware download).
    pub async fn send_bulk_out(&self, data: &[u8]) -> Result<()> {
        trace!(len = data.len(), "USB Bulk OUT transfer");
        let mut ep = self.bulk_out.lock().await;
        ep.submit(Buffer::from(data.to_vec()));
        let completion = ep.next_complete().await;
        if let Err(e) = completion.status {
            bail!("USB Bulk OUT transfer failed: {e:?}");
        }
        Ok(())
    }
}

impl Drop for UsbBtTransport {
    fn drop(&mut self) {
        self.intr_task.abort();
        self.bulk_task.abort();
    }
}
