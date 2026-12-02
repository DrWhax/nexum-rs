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

impl Transport for UsbHciTransport {
    async fn read<'a, P: PacketToHost<'a>>(&self, rx: &'a mut [u8]) -> Result<P, Self::Error> {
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

        trace!(?kind, len = frame.len(), "USB -> trouble-host HCI packet");

        let mut reader = SliceReader(&frame);
        let pkt = P::read_hci(kind, &mut reader, rx)?;
        Ok(pkt)
    }

    async fn write<P: PacketToController>(&self, val: &P) -> Result<(), Self::Error> {
        let mut writer = VecWriter(zeroize::Zeroizing::new(Vec::with_capacity(val.size())));
        val.write_hci(&mut writer)?;
        let payload = writer.0;
        trace!(kind = ?P::KIND, len = payload.len(), "trouble-host -> USB HCI packet");
        match P::KIND {
            PacketKind::Cmd => self
                .usb
                .send_hci_command(&payload)
                .await
                .map_err(|e| UsbHciError(format!("send_hci_command failed: {e}"))),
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
