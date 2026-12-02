//! `bt_hci::transport::Transport` adapter directly over our pure-Rust `nusb` Intel AX201 USB transport.
//!
//! Feeds `bt_hci::controller::ExternalController` -> `trouble-host` with ZERO kernel Bluetooth stack.

use bt_hci::transport::{PacketKind, PacketToController, PacketToHost, Transport};
use bt_hci::{FromHciBytesError, ReadHciError};
use nexum_bt::usb::{UsbBtTransport, UsbRxChannels};
use std::fmt;
use tokio::sync::Mutex;
use tracing::{trace, warn};

#[derive(Debug)]
pub struct UsbHciError(pub String);

impl fmt::Display for UsbHciError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for UsbHciError {}

impl embedded_io::Error for UsbHciError {
    fn kind(&self) -> embedded_io::ErrorKind {
        embedded_io::ErrorKind::Other
    }
}

impl<E: fmt::Debug + embedded_io::Error> From<ReadHciError<E>> for UsbHciError {
    fn from(e: ReadHciError<E>) -> Self {
        Self(format!("ReadHciError: {e:?}"))
    }
}

impl From<FromHciBytesError> for UsbHciError {
    fn from(e: FromHciBytesError) -> Self {
        Self(format!("FromHciBytesError: {e:?}"))
    }
}

/// Bridges `UsbBtTransport` (Control EP0 + Bulk OUT 0x02 + Interrupt IN 0x81 + Bulk IN 0x82)
/// to `bt-hci`'s `Transport` trait.
pub struct UsbHciTransport {
    usb: UsbBtTransport,
    rx: Mutex<UsbRxChannels>,
}

impl UsbHciTransport {
    pub fn new(usb: UsbBtTransport, rx: UsbRxChannels) -> Self {
        Self {
            usb,
            rx: Mutex::new(rx),
        }
    }
}

impl embedded_io::ErrorType for UsbHciTransport {
    type Error = UsbHciError;
}

struct VecWriter(zeroize::Zeroizing<Vec<u8>>);

impl embedded_io::ErrorType for VecWriter {
    type Error = UsbHciError;
}

impl embedded_io::Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> Result<usize, Self::Error> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct SliceReader<'a>(&'a [u8]);

impl embedded_io::ErrorType for SliceReader<'_> {
    type Error = UsbHciError;
}

impl embedded_io::Read for SliceReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, Self::Error> {
        let take = self.0.len().min(buf.len());
        buf[..take].copy_from_slice(&self.0[..take]);
        self.0 = &self.0[take..];
        Ok(take)
    }
}

/// HCI opcodes intercepted on the standalone `nexum-ble` USB transport.
const OP_SET_EVENT_MASK_PAGE_2: u16 = 0x0c63;
const OP_LE_SET_EVENT_MASK: u16 = 0x2001;
/// Unused LE advertising report subevents (nexum-ble connects strictly via Filter Accept List).
const LE_ADV_REPORT_EVENT_MASK_BITS: u64 = (1 << 1) | (1 << 10) | (1 << 12) | (1 << 14);

fn is_unused_le_adv_event(evt: &[u8]) -> bool {
    evt.len() >= 3 && evt[0] == 0x3e && matches!(evt[2], 0x02 | 0x0b | 0x0d | 0x0f)
}

impl Transport for UsbHciTransport {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
        let (kind, frame) = loop {
            let mut channels = self.rx.lock().await;
            let UsbRxChannels { events, acl } = &mut *channels;
            let (kind, frame) = tokio::select! {
                biased;
                maybe_evt = events.recv() => {
                    let evt = maybe_evt.ok_or_else(|| UsbHciError("USB Interrupt IN closed".into()))?;
                    (PacketKind::Event, evt)
                }
                maybe_acl = acl.recv() => {
                    let acl = maybe_acl.ok_or_else(|| UsbHciError("USB Bulk IN closed".into()))?;
                    (PacketKind::AclData, acl)
                }
            };
            drop(channels);

            if kind == PacketKind::Event && is_unused_le_adv_event(&frame) {
                trace!(subevt = frame[2], "Dropping unused LE advertising report before trouble-host");
                continue;
            }
            break (kind, frame);
        };

        trace!(?kind, len = frame.len(), "USB -> trouble-host HCI packet");

        let mut reader = SliceReader(&frame);
        let pkt = P::read_hci(kind, &mut reader, rx)?;
        Ok(pkt)
    }

    async fn write<P: PacketToController>(&self, val: &P) -> Result<(), Self::Error> {
        let mut writer = VecWriter(zeroize::Zeroizing::new(Vec::with_capacity(val.size())));
        val.write_hci(&mut writer)?;
        let mut payload = writer.0;
        trace!(kind = ?P::KIND, len = payload.len(), "trouble-host -> USB HCI packet");
        match P::KIND {
            PacketKind::Cmd => {
                if payload.len() >= 3 {
                    let opcode = u16::from_le_bytes([payload[0], payload[1]]);
                    if opcode == OP_SET_EVENT_MASK_PAGE_2 {
                        // trouble-host 0.8.0 unmasks EncryptionChangeV2 (bit 25) but only handles
                        // EncryptionChangeV1 (0x08). Clear bit 25 so BT 5.1+ controllers emit V1!
                        if payload.len() != 11 || payload[2] != 8 {
                            return Err(UsbHciError(
                                "Malformed HCI_Set_Event_Mask_Page_2 command".into(),
                            ));
                        }
                        let mut mask = u64::from_le_bytes(payload[3..11].try_into().unwrap());
                        mask &= !(1u64 << 25);
                        payload[3..11].copy_from_slice(&mask.to_le_bytes());
                    } else if opcode == OP_LE_SET_EVENT_MASK
                        && payload.len() == 11
                        && payload[2] == 8
                    {
                        let mut mask = u64::from_le_bytes(payload[3..11].try_into().unwrap());
                        mask &= !LE_ADV_REPORT_EVENT_MASK_BITS;
                        payload[3..11].copy_from_slice(&mask.to_le_bytes());
                    }
                }
                self.usb
                    .send_hci_command(&payload)
                    .await
                    .map_err(|e| UsbHciError(format!("send_hci_command failed: {e}")))
            }
            PacketKind::AclData => self
                .usb
                .send_bulk_out(&payload)
                .await
                .map_err(|e| UsbHciError(format!("send_bulk_out failed: {e}"))),
            other => {
                warn!("Ignoring unsupported HCI packet kind {:?} from trouble-host", other);
                Ok(())
            }
        }
    }
}
