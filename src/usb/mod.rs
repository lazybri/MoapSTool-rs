//! USB transport abstraction built on `nusb` (pure Rust, no libusb).
//!
//! The public surface mirrors the Python `USBTransport`: discovery, descriptor
//! configuration, interface claiming, control transfers and bulk transfers with
//! per-call millisecond timeouts.
//!
//! Platform notes follow `nusb`'s model:
//!
//! * Control transfers must go through a claimed [`nusb::Interface`] on
//!   Windows, so the transport claims (and keeps) an interface for every
//!   control request. Once claimed, the interface is reused for later calls.
//! * `read` maps a transfer timeout to an empty buffer, exactly like the
//!   Python transport; `write` and `control` report timeouts as errors.
//! * Claimed interfaces and opened endpoints are cached so repeated
//!   reads/writes reuse handles; [`UsbDevice::close`] (and `Drop`) releases
//!   them.

use std::collections::BTreeMap;
use std::time::Duration;

use nusb::transfer::{
    Buffer, Bulk, Completion, ControlIn, ControlOut, ControlType, In, Interrupt, Out, Recipient,
    TransferError,
};
use nusb::{Endpoint, MaybeFuture};

use crate::error::{Error, Result, ResultExt};

pub mod descriptors;

/// Timeout for operations whose public signature carries no timeout: the
/// descriptor reads performed by [`UsbDevice::configure`] and the interface
/// alternate check performed by [`UsbDevice::claim`]. Matches the Python CLI's
/// default `--timeout` (5 s).
const DEFAULT_TIMEOUT_MS: u64 = 5000;
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(DEFAULT_TIMEOUT_MS);

/// The maximum read size used by [`UsbDevice::drain`], matching the Python
/// transport's fixed 16384-byte notification reads.
const DRAIN_READ_LEN: usize = 16384;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceInfo {
    pub vid: u16,
    pub pid: u16,
    pub bus: String,
    pub address: u8,
    pub serial: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EndpointInfo {
    pub address: u8,
    pub transfer_type: u8,
    pub max_packet: u16,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub number: u8,
    pub alternate: u8,
    pub class: u8,
    pub endpoints: Vec<EndpointInfo>,
    /// CDC Union descriptor payload(s): master interface number followed by its
    /// slave interface numbers. Multiple union descriptors are concatenated in
    /// descriptor order (real devices expose exactly one).
    pub union: Vec<u8>,
    /// Mode bytes advertised by descriptor type `0x44`, subtype `0x11`
    /// (falling back to subtype `0x12` when no `0x11` descriptor is present).
    pub modes: Vec<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ConfigInfo {
    pub configuration_value: u8,
    pub interfaces: Vec<InterfaceInfo>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InterfaceSelection {
    pub control: u8,
    pub data: u8,
    pub bulk_in: u8,
    pub bulk_out: u8,
    pub notify: Option<u8>,
}

/// An opened USB device with its claimed interfaces and opened endpoints.
pub struct UsbDevice {
    device: Option<nusb::Device>,
    interfaces: BTreeMap<u8, nusb::Interface>,
    bulk_in: BTreeMap<u8, Endpoint<Bulk, In>>,
    bulk_out: BTreeMap<u8, Endpoint<Bulk, Out>>,
    interrupt_in: BTreeMap<u8, Endpoint<Interrupt, In>>,
}

impl UsbDevice {
    /// Enumerate matching devices sorted by (bus, address).
    pub fn find_all(vid: u16, pid: u16) -> Result<Vec<DeviceInfo>> {
        let devices = nusb::list_devices().wait().ctx("USB enumeration failed")?;
        let mut rows: Vec<DeviceInfo> = devices
            .filter(|device| device.vendor_id() == vid && device.product_id() == pid)
            .map(|device| DeviceInfo {
                vid: device.vendor_id(),
                pid: device.product_id(),
                bus: device.bus_id().to_owned(),
                address: device.device_address(),
                serial: device.serial_number().map(str::to_owned),
            })
            .collect();
        rows.sort_by(|left, right| {
            bus_sort_key(&left.bus)
                .cmp(&bus_sort_key(&right.bus))
                .then_with(|| left.address.cmp(&right.address))
        });
        Ok(rows)
    }

    /// Open the first matching device.
    pub fn open_first(vid: u16, pid: u16) -> Result<Self> {
        let info = Self::find_all(vid, pid)?
            .into_iter()
            .next()
            .ok_or_else(|| {
                Error::failed(format!(
                    "Phone not found (VID=0x{vid:04x}, PID=0x{pid:04x}). \
                 Connect the phone and check USB permissions."
                ))
            })?;
        Self::open(&info)
    }

    /// Open a specific enumerated device.
    pub fn open(info: &DeviceInfo) -> Result<Self> {
        let devices = nusb::list_devices().wait().ctx("USB enumeration failed")?;
        let found = devices.into_iter().find(|device| {
            device.vendor_id() == info.vid
                && device.product_id() == info.pid
                && device.bus_id() == info.bus.as_str()
                && device.device_address() == info.address
                && match (&info.serial, device.serial_number()) {
                    (Some(expected), Some(actual)) => expected.as_str() == actual,
                    _ => true,
                }
        });
        let device = found.ok_or_else(|| {
            Error::failed(format!(
                "USB device VID=0x{:04x} PID=0x{:04x} at bus {} address {} was not found",
                info.vid, info.pid, info.bus, info.address
            ))
        })?;
        let device = device.open().wait().ctx("failed to open the USB device")?;
        Ok(Self {
            device: Some(device),
            interfaces: BTreeMap::new(),
            bulk_in: BTreeMap::new(),
            bulk_out: BTreeMap::new(),
            interrupt_in: BTreeMap::new(),
        })
    }

    /// Read descriptors and optionally select a configuration.
    ///
    /// Mirrors the Python `USBTransport.configure`: reads the device
    /// descriptor, resolves the active configuration value (optionally applying
    /// `set_configuration`), then scans the configuration descriptors for the
    /// active one.
    pub fn configure(&mut self, set_configuration: Option<u8>) -> Result<ConfigInfo> {
        let device = self
            .device
            .as_ref()
            .ok_or_else(|| Error::failed("USB device is not open"))?;

        let descriptor = device
            .get_descriptor(1, 0, 0, DEFAULT_TIMEOUT)
            .wait()
            .ctx("USB device descriptor read failed")?;

        let mut value = self.active_configuration().unwrap_or(0);
        if let Some(selected) = set_configuration {
            if value != selected {
                device
                    .set_configuration(selected)
                    .wait()
                    .ctx(format!("USB SET_CONFIGURATION {selected} failed"))?;
                if self.active_configuration().unwrap_or(0) != selected {
                    return Err(Error::failed("SET_CONFIGURATION did not take effect"));
                }
                value = selected;
            }
        }
        if value == 0 {
            return Err(Error::failed(
                "USB configuration is zero; pass --set-configuration 1",
            ));
        }
        if let Ok(active) = device.active_configuration() {
            if active.configuration_value() != value {
                return Err(Error::failed("USB device configuration mismatch"));
            }
        }
        if descriptor.len() != 18 {
            return Err(Error::failed("short device descriptor"));
        }

        for index in 0..descriptor[17] {
            let raw = device
                .get_descriptor(2, index, 0, DEFAULT_TIMEOUT)
                .wait()
                .ctx(format!("USB configuration descriptor {index} read failed"))?;
            if raw.len() < 9
                || raw[0] != 0x09
                || raw[1] != 0x02
                || u16::from_le_bytes([raw[2], raw[3]]) < 9
            {
                return Err(Error::failed("invalid configuration header"));
            }
            let config = descriptors::parse_config(&raw)?;
            if config.configuration_value == value {
                return Ok(config);
            }
        }
        Err(Error::failed(
            "active configuration not found in descriptors",
        ))
    }

    /// Choose control/data interfaces and endpoints from a parsed configuration.
    pub fn select_transport(
        &self,
        config: &ConfigInfo,
        number: u8,
        normal: bool,
        model: usize,
    ) -> Result<InterfaceSelection> {
        descriptors::select_transport(config, number, normal, model)
    }

    /// Claim the control and data interfaces and verify they use alternate 0.
    pub fn claim(&mut self, selection: &InterfaceSelection) -> Result<()> {
        let mut numbers: Vec<u8> = Vec::new();
        for number in [selection.control, selection.data] {
            if !numbers.contains(&number) {
                numbers.push(number);
            }
        }
        for number in numbers {
            self.ensure_interface(number)?;
            let interface = self
                .interfaces
                .get(&number)
                .ok_or_else(|| Error::failed("USB interface was not claimed"))?;
            let reply = interface
                .control_in(
                    ControlIn {
                        control_type: ControlType::Standard,
                        recipient: Recipient::Interface,
                        request: 10, // GET_INTERFACE
                        value: 0,
                        index: number as u16,
                        length: 1,
                    },
                    DEFAULT_TIMEOUT,
                )
                .wait()
                .ctx(format!("USB GET_INTERFACE {number} failed"))?;
            if reply.len() != 1 || reply[0] != 0 {
                return Err(Error::failed("interface alternate is not zero"));
            }
        }
        Ok(())
    }

    /// Perform a control transfer. For IN requests (`bm & 0x80 != 0`) the reply
    /// bytes are returned; for OUT requests the slice is sent and an empty Vec
    /// is returned.
    ///
    /// For IN requests `data.len()` is the number of bytes requested from the
    /// device (`wLength`); the contents are ignored. For OUT requests the slice
    /// is the payload.
    pub fn control(
        &mut self,
        bm_request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: &[u8],
        timeout_ms: u64,
    ) -> Result<Vec<u8>> {
        let direction_in = bm_request_type & 0x80 != 0;
        let control_type = control_type(bm_request_type)?;
        let recipient = recipient(bm_request_type)?;
        let number = self.control_interface(recipient, index)?;
        let interface = self
            .interfaces
            .get(&number)
            .ok_or_else(|| Error::failed("USB interface was not claimed"))?;

        if data.len() > u16::MAX as usize {
            return Err(Error::failed(
                "USB control transfer payload exceeds 65535 bytes",
            ));
        }
        let timeout = Duration::from_millis(timeout_ms);
        if direction_in {
            let reply = interface
                .control_in(
                    ControlIn {
                        control_type,
                        recipient,
                        request,
                        value,
                        index,
                        length: data.len() as u16,
                    },
                    timeout,
                )
                .wait()
                .map_err(|error| control_error(error, timeout_ms, "read"))?;
            Ok(reply)
        } else {
            interface
                .control_out(
                    ControlOut {
                        control_type,
                        recipient,
                        request,
                        value,
                        index,
                        data,
                    },
                    timeout,
                )
                .wait()
                .map_err(|error| control_error(error, timeout_ms, "write"))?;
            Ok(Vec::new())
        }
    }

    pub fn read(&mut self, endpoint: u8, max_len: usize, timeout_ms: u64) -> Result<Vec<u8>> {
        if endpoint & 0x80 == 0 {
            return Err(Error::failed(format!(
                "USB endpoint 0x{endpoint:02x} is not an IN endpoint"
            )));
        }
        if max_len == 0 {
            return Ok(Vec::new());
        }
        if max_len > u32::MAX as usize {
            return Err(Error::failed("USB read length exceeds 4 GiB"));
        }
        self.ensure_in_endpoint(endpoint)?;
        let timeout = Duration::from_millis(timeout_ms);
        if let Some(endpoint) = self.bulk_in.get_mut(&endpoint) {
            return read_completion(endpoint.transfer_blocking(Buffer::new(max_len), timeout));
        }
        if let Some(endpoint) = self.interrupt_in.get_mut(&endpoint) {
            return read_completion(endpoint.transfer_blocking(Buffer::new(max_len), timeout));
        }
        Err(Error::failed(format!(
            "USB endpoint 0x{endpoint:02x} is not open"
        )))
    }

    pub fn write(&mut self, endpoint: u8, data: &[u8], timeout_ms: u64) -> Result<()> {
        if endpoint & 0x80 != 0 {
            return Err(Error::failed(format!(
                "USB endpoint 0x{endpoint:02x} is not an OUT endpoint"
            )));
        }
        if data.len() > u32::MAX as usize {
            return Err(Error::failed("USB write length exceeds 4 GiB"));
        }
        self.ensure_out_endpoint(endpoint)?;
        let timeout = Duration::from_millis(timeout_ms);
        let bulk = self
            .bulk_out
            .get_mut(&endpoint)
            .ok_or_else(|| Error::failed(format!("USB endpoint 0x{endpoint:02x} is not open")))?;
        let completion = bulk.transfer_blocking(Buffer::from(data), timeout);
        match completion.status {
            Ok(()) => {
                if completion.actual_len != data.len() {
                    Err(Error::failed("short bulk write"))
                } else {
                    Ok(())
                }
            }
            Err(TransferError::Cancelled) => Err(Error::failed(format!(
                "USB bulk write timed out after {timeout_ms} ms"
            ))),
            Err(error) => Err(Error::failed(format!("USB bulk write failed: {error}"))),
        }
    }

    /// Read until the endpoint is idle for 16 consecutive 20 ms polls.
    pub fn drain(&mut self, endpoint: u8) -> Result<()> {
        for _ in 0..16 {
            if self.read(endpoint, DRAIN_READ_LEN, 20)?.is_empty() {
                return Ok(());
            }
        }
        Err(Error::failed("notification endpoint did not become idle"))
    }

    pub fn active_configuration(&self) -> Option<u8> {
        self.device
            .as_ref()?
            .active_configuration()
            .ok()
            .map(|config| config.configuration_value())
    }

    /// Release every endpoint and claimed interface. Safe to call repeatedly.
    pub fn close(&mut self) {
        self.bulk_in.clear();
        self.bulk_out.clear();
        self.interrupt_in.clear();
        let interfaces = std::mem::take(&mut self.interfaces);
        for (_, interface) in interfaces.into_iter().rev() {
            let _ = interface.release().wait();
        }
        self.device = None;
    }

    /// Claim `number` if it is not already claimed, reusing the cached handle.
    fn ensure_interface(&mut self, number: u8) -> Result<()> {
        if self.interfaces.contains_key(&number) {
            return Ok(());
        }
        let device = self
            .device
            .as_ref()
            .ok_or_else(|| Error::failed("USB device is not open"))?;
        // Linux: a bound cdc_acm/usbhid driver makes claim_interface fail with
        // EBUSY, so detach the kernel driver first. Windows/macOS have no
        // kernel-driver detach path; claim_interface is the correct call there.
        #[cfg(target_os = "linux")]
        let interface = device
            .detach_and_claim_interface(number)
            .wait()
            .ctx(format!("failed to detach/claim USB interface {number}"))?;
        #[cfg(not(target_os = "linux"))]
        let interface = device
            .claim_interface(number)
            .wait()
            .ctx(format!("failed to claim USB interface {number}"))?;
        self.interfaces.insert(number, interface);
        Ok(())
    }

    /// Pick (and if needed claim) the interface used for a control transfer.
    ///
    /// WinUSB requires the low byte of `wIndex` to equal the interface number
    /// when the recipient is an interface, so that request is routed to the
    /// matching claimed interface. Device/endpoint/other requests can use any
    /// claimed interface; the first interface is claimed if none is open yet.
    fn control_interface(&mut self, recipient: Recipient, index: u16) -> Result<u8> {
        if recipient == Recipient::Interface {
            let number = (index & 0x00ff) as u8;
            self.ensure_interface(number)?;
            return Ok(number);
        }
        if let Some((&number, _)) = self.interfaces.iter().next() {
            return Ok(number);
        }
        let number = self
            .device
            .as_ref()
            .and_then(|device| device.active_configuration().ok())
            .and_then(|config| config.interfaces().next())
            .map(|group| group.interface_number())
            .unwrap_or(0);
        self.ensure_interface(number)?;
        Ok(number)
    }

    /// Locate the claimed interface that owns `address`, returning its number
    /// and transfer type.
    fn find_endpoint(&self, address: u8) -> Option<(u8, u8)> {
        for (&number, interface) in &self.interfaces {
            let Some(descriptor) = interface.descriptor() else {
                continue;
            };
            for endpoint in descriptor.endpoints() {
                if endpoint.address() == address {
                    return Some((number, endpoint.transfer_type() as u8));
                }
            }
        }
        None
    }

    fn ensure_in_endpoint(&mut self, address: u8) -> Result<()> {
        if self.bulk_in.contains_key(&address) || self.interrupt_in.contains_key(&address) {
            return Ok(());
        }
        let (number, transfer_type) = self.find_endpoint(address).ok_or_else(|| {
            Error::failed(format!(
                "USB endpoint 0x{address:02x} is not on a claimed interface"
            ))
        })?;
        let interface = self
            .interfaces
            .get(&number)
            .ok_or_else(|| Error::failed("USB interface was not claimed"))?;
        match transfer_type {
            2 => {
                let endpoint = interface
                    .endpoint::<Bulk, In>(address)
                    .map_err(|error| open_endpoint_error(address, error))?;
                self.bulk_in.insert(address, endpoint);
            }
            3 => {
                let endpoint = interface
                    .endpoint::<Interrupt, In>(address)
                    .map_err(|error| open_endpoint_error(address, error))?;
                self.interrupt_in.insert(address, endpoint);
            }
            other => {
                return Err(Error::failed(format!(
                    "USB endpoint 0x{address:02x} has unsupported transfer type {other}"
                )));
            }
        }
        Ok(())
    }

    fn ensure_out_endpoint(&mut self, address: u8) -> Result<()> {
        if self.bulk_out.contains_key(&address) {
            return Ok(());
        }
        let (number, transfer_type) = self.find_endpoint(address).ok_or_else(|| {
            Error::failed(format!(
                "USB endpoint 0x{address:02x} is not on a claimed interface"
            ))
        })?;
        if transfer_type != 2 {
            return Err(Error::failed(format!(
                "USB endpoint 0x{address:02x} is not a bulk OUT endpoint"
            )));
        }
        let interface = self
            .interfaces
            .get(&number)
            .ok_or_else(|| Error::failed("USB interface was not claimed"))?;
        let endpoint = interface
            .endpoint::<Bulk, Out>(address)
            .map_err(|error| open_endpoint_error(address, error))?;
        self.bulk_out.insert(address, endpoint);
        Ok(())
    }
}

impl Drop for UsbDevice {
    fn drop(&mut self) {
        self.close();
    }
}

/// Map a `bmRequestType` byte to the `nusb` control type. Bit 7 carries the
/// direction and the low five bits the recipient, so bits 5-6 are the type.
fn control_type(bm_request_type: u8) -> Result<ControlType> {
    match (bm_request_type >> 5) & 0x03 {
        0 => Ok(ControlType::Standard),
        1 => Ok(ControlType::Class),
        2 => Ok(ControlType::Vendor),
        _ => Err(Error::failed(format!(
            "unsupported USB control request type bmRequestType=0x{bm_request_type:02x}"
        ))),
    }
}

/// Map a `bmRequestType` byte to the `nusb` recipient. Values 0-3 round-trip
/// exactly; reserved recipient codes are rejected rather than silently
/// rewritten, so the wire bytes are never altered.
fn recipient(bm_request_type: u8) -> Result<Recipient> {
    match bm_request_type & 0x1f {
        0 => Ok(Recipient::Device),
        1 => Ok(Recipient::Interface),
        2 => Ok(Recipient::Endpoint),
        3 => Ok(Recipient::Other),
        _ => Err(Error::failed(format!(
            "unsupported USB control recipient bmRequestType=0x{bm_request_type:02x}"
        ))),
    }
}

fn control_error(error: TransferError, timeout_ms: u64, direction: &str) -> Error {
    match error {
        TransferError::Cancelled => Error::failed(format!(
            "USB control {direction} timed out after {timeout_ms} ms"
        )),
        other => Error::failed(format!("USB control {direction} failed: {other}")),
    }
}

fn read_completion(completion: Completion) -> Result<Vec<u8>> {
    match completion.status {
        Ok(()) => Ok(completion.buffer.into_vec()),
        // A cancelled transfer is the timeout path; the Python transport
        // reports it as an empty read.
        Err(TransferError::Cancelled) => Ok(Vec::new()),
        Err(error) => Err(Error::failed(format!("USB read failed: {error}"))),
    }
}

fn open_endpoint_error(address: u8, error: nusb::Error) -> Error {
    Error::failed(format!(
        "failed to open USB endpoint 0x{address:02x}: {error}"
    ))
}

/// Sort key that orders numeric bus identifiers numerically and falls back to
/// lexicographic order for platform bus IDs such as Windows' `0000:00:14.0`.
fn bus_sort_key(bus: &str) -> (u8, u32, String) {
    match bus.parse::<u32>() {
        Ok(value) => (0, value, String::new()),
        Err(_) => (1, 0, bus.to_owned()),
    }
}

/// Force a Windows PnP re-enumeration of every present device matching VID/PID.
///
/// Some Fujitsu G5 handsets (F-02D, F-07F) ignore the Maker END frame but
/// restart when their USB device is disabled and re-enabled. This runs the same
/// `Disable-PnpDevice` / `Enable-PnpDevice` sequence that recovered those
/// units during testing. It requires an elevated process; the caller keeps the
/// original `finish` error if the reset is unavailable.
#[cfg(windows)]
pub fn pnp_reset_device(vid: u16, pid: u16) -> Result<()> {
    let pattern = format!("USB\\VID_{vid:04X}&PID_{pid:04X}*");
    let script = format!(
        "$ErrorActionPreference='Stop'; \
         $ids = Get-PnpDevice -PresentOnly | Where-Object {{ $_.InstanceId -like '{pattern}' }} | Select-Object -ExpandProperty InstanceId; \
         foreach ($id in $ids) {{ Disable-PnpDevice -InstanceId $id -Confirm:$false; Start-Sleep -Milliseconds 800; Enable-PnpDevice -InstanceId $id -Confirm:$false }}"
    );
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|error| {
            Error::failed(format!("failed to run PowerShell for PnP reset: {error}"))
        })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(Error::failed(format!(
            "PnP reset failed ({}) {}{}",
            output.status,
            stderr.trim(),
            stdout.trim()
        )));
    }
    Ok(())
}

#[cfg(not(windows))]
pub fn pnp_reset_device(_vid: u16, _pid: u16) -> Result<()> {
    Err(Error::failed(
        "automatic PnP reset is only available on Windows",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_type_and_recipient_round_trip_reference_values() {
        assert_eq!(control_type(0x80).expect("standard"), ControlType::Standard);
        assert_eq!(control_type(0xc1).expect("vendor"), ControlType::Vendor);
        assert_eq!(control_type(0x41).expect("vendor out"), ControlType::Vendor);
        assert_eq!(control_type(0x21).expect("class"), ControlType::Class);
        assert!(control_type(0xe1).is_err());

        assert_eq!(recipient(0x80).expect("device"), Recipient::Device);
        assert_eq!(recipient(0x81).expect("interface"), Recipient::Interface);
        assert_eq!(recipient(0x82).expect("endpoint"), Recipient::Endpoint);
        assert_eq!(recipient(0x83).expect("other"), Recipient::Other);
        assert!(recipient(0x84).is_err());
    }

    #[test]
    fn bus_sort_key_orders_numeric_buses_numerically() {
        assert!(bus_sort_key("2") < bus_sort_key("10"));
        assert!(bus_sort_key("0000:00:14.0") > bus_sort_key("9"));
    }
}
