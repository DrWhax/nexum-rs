//! Direct D-Bus (`org.bluez`) client for live device discovery, pairing, trust, and connect/disconnect.
//!
//! Holding an open `zbus::blocking::Connection` keeps BlueZ discovery active while scanning
//! and automatically releases discovery when stopped or when the window closes.

use anyhow::{Context, Result, anyhow};
use std::collections::HashMap;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

#[derive(Debug, Clone)]
pub struct BluezDevice {
    pub path: String,
    pub address: String,
    pub name: Option<String>,
    pub alias: String,
    pub icon: Option<String>,
    pub rssi: Option<i16>,
    pub paired: bool,
    #[allow(dead_code)]
    pub trusted: bool,
    pub connected: bool,
}

impl BluezDevice {
    /// True if the device advertised an actual human-readable name (not just its MAC with dashes).
    pub fn has_real_name(&self) -> bool {
        if let Some(n) = &self.name {
            let trimmed = n.trim();
            if !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case(&self.address.replace(':', "-")) {
                return true;
            }
        }
        let a = self.alias.trim();
        !a.is_empty()
            && !a.eq_ignore_ascii_case(&self.address)
            && !a.eq_ignore_ascii_case(&self.address.replace(':', "-"))
    }

    pub fn display_name(&self) -> &str {
        if let Some(n) = &self.name
            && !n.trim().is_empty()
        {
            return n.trim();
        }
        self.alias.trim()
    }
}

pub struct BluezSnapshot {
    pub adapter_path: Option<String>,
    pub discovering: bool,
    pub devices: Vec<BluezDevice>,
}

pub struct BluezClient {
    conn: Connection,
    discovering_held: bool,
    adapter_path: Option<String>,
}

impl BluezClient {
    pub fn connect() -> Result<Self> {
        let conn = Connection::system().context("Failed connecting to system D-Bus")?;
        Ok(Self {
            conn,
            discovering_held: false,
            adapter_path: None,
        })
    }

    /// Fetch the current BlueZ adapter state and all known/discovered devices via `ObjectManager`.
    pub fn snapshot(&mut self) -> Result<BluezSnapshot> {
        let proxy = Proxy::new(
            &self.conn,
            "org.bluez",
            "/",
            "org.freedesktop.DBus.ObjectManager",
        )?;

        type Interfaces = HashMap<String, HashMap<String, OwnedValue>>;
        type ManagedObjects = HashMap<OwnedObjectPath, Interfaces>;

        let objects: ManagedObjects = proxy
            .call("GetManagedObjects", &())
            .context("org.bluez GetManagedObjects failed")?;

        let mut adapter_path: Option<String> = None;
        let mut discovering = false;
        let mut devices = Vec::new();

        for (path, ifaces) in objects {
            let path_str = path.as_str().to_string();
            if let Some(props) = ifaces.get("org.bluez.Adapter1") {
                // Prefer hci0 if multiple exist
                if adapter_path.is_none() || path_str.ends_with("/hci0") {
                    adapter_path = Some(path_str.clone());
                    discovering = prop_bool(props, "Discovering").unwrap_or(false);
                }
            }
            if let Some(props) = ifaces.get("org.bluez.Device1")
                && let Some(address) = prop_str(props, "Address")
            {
                let name = prop_str(props, "Name");
                let alias = prop_str(props, "Alias").unwrap_or_else(|| address.clone());
                let icon = prop_str(props, "Icon");
                let rssi = prop_i16(props, "RSSI");
                let paired = prop_bool(props, "Paired").unwrap_or(false);
                let trusted = prop_bool(props, "Trusted").unwrap_or(false);
                let connected = prop_bool(props, "Connected").unwrap_or(false);

                devices.push(BluezDevice {
                    path: path_str,
                    address: address.to_uppercase(),
                    name,
                    alias,
                    icon,
                    rssi,
                    paired,
                    trusted,
                    connected,
                });
            }
        }

        // Sort: Connected -> Paired -> Named (by strongest RSSI) -> Unnamed (by strongest RSSI)
        devices.sort_by(|a, b| {
            b.connected
                .cmp(&a.connected)
                .then(b.paired.cmp(&a.paired))
                .then(b.has_real_name().cmp(&a.has_real_name()))
                .then(
                    b.rssi
                        .unwrap_or(i16::MIN)
                        .cmp(&a.rssi.unwrap_or(i16::MIN)),
                )
                .then(a.address.cmp(&b.address))
        });

        self.adapter_path = adapter_path.clone();
        Ok(BluezSnapshot {
            adapter_path,
            discovering,
            devices,
        })
    }

    pub fn start_discovery(&mut self) -> Result<()> {
        let adapter = self.ensure_adapter_path()?;
        if self.discovering_held {
            return Ok(());
        }
        let proxy = Proxy::new(&self.conn, "org.bluez", adapter.as_str(), "org.bluez.Adapter1")?;
        proxy
            .call::<_, _, ()>("StartDiscovery", &())
            .context("BlueZ StartDiscovery failed")?;
        self.discovering_held = true;
        Ok(())
    }

    pub fn stop_discovery(&mut self) -> Result<()> {
        if !self.discovering_held {
            return Ok(());
        }
        if let Some(adapter) = &self.adapter_path {
            let proxy = Proxy::new(&self.conn, "org.bluez", adapter.as_str(), "org.bluez.Adapter1")?;
            let _ = proxy.call::<_, _, ()>("StopDiscovery", &());
        }
        self.discovering_held = false;
        Ok(())
    }

    fn ensure_adapter_path(&mut self) -> Result<String> {
        if let Some(p) = &self.adapter_path {
            return Ok(p.clone());
        }
        let snap = self.snapshot()?;
        snap.adapter_path
            .ok_or_else(|| anyhow!("No BlueZ Bluetooth adapter found"))
    }
}

/// Pair (if needed), verify `Paired` via D-Bus, and Connect to a BlueZ device.
/// Does NOT blindly set `Trusted = true` (which would bypass `AuthorizeService` for all profiles
/// including `/dev/uhid` HID keyboard injection).
pub fn pair_trust_connect(device_path: &str, already_paired: bool) -> Result<()> {
    let conn = Connection::system().context("Failed connecting to system D-Bus")?;
    let dev = Proxy::new(&conn, "org.bluez", device_path, "org.bluez.Device1")?;

    if !already_paired {
        match dev.call::<_, _, ()>("Pair", &()) {
            Ok(()) => {}
            Err(e) if e.to_string().contains("AlreadyExists") => {}
            Err(e) => return Err(e).context("BlueZ Pair() failed"),
        }
    }

    let dev_props = Proxy::new(
        &conn,
        "org.bluez",
        device_path,
        "org.freedesktop.DBus.Properties",
    )?;
    let is_paired: bool = dev_props
        .call::<_, _, OwnedValue>("Get", &("org.bluez.Device1", "Paired"))
        .ok()
        .and_then(|v| bool::try_from(v).ok())
        .unwrap_or(false);
    if !is_paired {
        anyhow::bail!("BlueZ device is not Paired after Pair()");
    }

    match dev.call::<_, _, ()>("Connect", &()) {
        Ok(()) => Ok(()),
        Err(e) if e.to_string().contains("AlreadyConnected") => Ok(()),
        Err(e) => Err(e).context("BlueZ Connect() failed"),
    }
}

pub fn connect_device(device_path: &str) -> Result<()> {
    let conn = Connection::system().context("Failed connecting to system D-Bus")?;
    let dev = Proxy::new(&conn, "org.bluez", device_path, "org.bluez.Device1")?;
    dev.call::<_, _, ()>("Connect", &())
        .context("BlueZ Connect() failed")
}

pub fn disconnect_device(device_path: &str) -> Result<()> {
    let conn = Connection::system().context("Failed connecting to system D-Bus")?;
    let dev = Proxy::new(&conn, "org.bluez", device_path, "org.bluez.Device1")?;
    dev.call::<_, _, ()>("Disconnect", &())
        .context("BlueZ Disconnect() failed")
}

pub fn remove_device(adapter_path: &str, device_path: &str) -> Result<()> {
    let conn = Connection::system().context("Failed connecting to system D-Bus")?;
    let adapter = Proxy::new(&conn, "org.bluez", adapter_path, "org.bluez.Adapter1")?;
    let obj = OwnedObjectPath::try_from(device_path.to_string())?;
    adapter
        .call::<_, _, ()>("RemoveDevice", &(obj,))
        .context("BlueZ RemoveDevice() failed")
}

fn prop_str(props: &HashMap<String, OwnedValue>, key: &str) -> Option<String> {
    let val = props.get(key)?;
    String::try_from(val.clone()).ok()
}

fn prop_bool(props: &HashMap<String, OwnedValue>, key: &str) -> Option<bool> {
    let val = props.get(key)?;
    bool::try_from(val.clone()).ok()
}

fn prop_i16(props: &HashMap<String, OwnedValue>, key: &str) -> Option<i16> {
    let val = props.get(key)?;
    i16::try_from(val.clone()).ok()
}
