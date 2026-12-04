//! Serial transport used for Sharp commands on macOS and explicit `--serial-port`.
//!
//! Mirrors `protocol/shtestmode/serial_transport.py`: 8N1, no flow control,
//! DTR/RTS cleared, exclusive access on non-Windows, and a read timeout of
//! `min(0.1 s, timeout)`.

use std::io::{self, Read, Write};
use std::time::{Duration, Instant};

use serialport::{DataBits, FlowControl, Parity, SerialPort, SerialPortType, StopBits};

use crate::error::{Error, Result, ResultExt};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SerialPortInfo {
    pub device: String,
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub serial: Option<String>,
}

/// macOS defaults to serial for Sharp; other platforms only when a port is given.
pub fn uses_serial(explicit_port: Option<&str>) -> bool {
    explicit_port.is_some() || cfg!(target_os = "macos")
}

/// All ports whose USB VID/PID match. macOS exposes both `/dev/tty.*` and
/// `/dev/cu.*` for one device; the `tty` alias is dropped when the `cu` twin
/// exists, matching the Python `matching_ports` de-duplication.
pub fn matching_ports(vid: u16, pid: u16) -> Result<Vec<SerialPortInfo>> {
    let ports = serialport::available_ports().ctx("enumerating serial ports")?;
    let mut matches = Vec::new();
    for port in ports {
        if let SerialPortType::UsbPort(usb) = port.port_type {
            if usb.vid == vid && usb.pid == pid {
                matches.push(SerialPortInfo {
                    device: port.port_name,
                    vid: Some(usb.vid),
                    pid: Some(usb.pid),
                    serial: usb.serial_number,
                });
            }
        }
    }
    matches.sort_by(|left, right| left.device.cmp(&right.device));
    matches.dedup_by(|left, right| left.device == right.device);
    let names: std::collections::HashSet<String> =
        matches.iter().map(|item| item.device.clone()).collect();
    matches.retain(|item| {
        if let Some(rest) = item.device.strip_prefix("/dev/tty.") {
            !names.contains(&format!("/dev/cu.{rest}"))
        } else {
            true
        }
    });
    Ok(matches)
}

/// Pick the unique matching port, optionally constrained to an explicit device
/// path. Multiple matches require the explicit path.
pub fn selected_port(vid: u16, pid: u16, explicit: Option<&str>) -> Result<SerialPortInfo> {
    let all = matching_ports(vid, pid)?;
    let mut matches: Vec<SerialPortInfo> = match explicit {
        Some(device) => all
            .into_iter()
            .filter(|item| item.device == device)
            .collect(),
        None => all,
    };
    if matches.is_empty() {
        if let Some(device) = explicit {
            if serial_port_exists(device) {
                return Err(Error::failed(
                    "--serial-port VID/PID does not match --vid/--pid",
                ));
            }
        }
        return Err(Error::failed(
            "matching Sharp Maker serial port not found; enter Maker first or specify --serial-port",
        ));
    }
    if matches.len() > 1 {
        let devices = matches
            .iter()
            .map(|item| item.device.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        return Err(Error::failed(format!(
            "multiple matching Sharp serial ports; specify --serial-port: {devices}"
        )));
    }
    Ok(matches.remove(0))
}

fn serial_port_exists(device: &str) -> bool {
    serialport::available_ports()
        .map(|ports| ports.iter().any(|port| port.port_name == device))
        .unwrap_or(false)
}

/// An opened serial port with Sharp's read/write timeout behaviour.
pub struct SerialStream {
    port: Box<dyn SerialPort>,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl SerialStream {
    /// Write every byte, retrying partial writes until `timeout_ms` elapses.
    pub fn write_all(&mut self, data: &[u8]) -> Result<()> {
        let deadline = Instant::now() + self.write_timeout;
        let mut written = 0usize;
        while written < data.len() {
            match self.port.write(&data[written..]) {
                Ok(0) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Ok(count) => written += count,
                Err(error) if error.kind() == io::ErrorKind::TimedOut => {
                    if Instant::now() >= deadline {
                        break;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                Err(error) => {
                    return Err(Error::failed(format!("serial write failed: {error}")));
                }
            }
        }
        if written != data.len() {
            return Err(Error::failed(format!(
                "short serial write: {written}/{}",
                data.len()
            )));
        }
        Ok(())
    }

    /// Non-blocking read of whatever is buffered, returning an empty vector on
    /// timeout. When nothing is buffered a one-byte read waits up to the read
    /// timeout, exactly like pyserial's `read(max(1, min(size, in_waiting)))`.
    pub fn read_available(&mut self, max: usize) -> Result<Vec<u8>> {
        let available = self.port.bytes_to_read().unwrap_or(0) as usize;
        let size = if available == 0 {
            1
        } else {
            available.min(max.max(1)).max(1)
        };
        let mut buffer = vec![0u8; size];
        match self.port.read(&mut buffer) {
            Ok(count) => {
                buffer.truncate(count);
                Ok(buffer)
            }
            Err(error) if error.kind() == io::ErrorKind::TimedOut => Ok(Vec::new()),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => Ok(Vec::new()),
            Err(error) => Err(Error::failed(format!("serial read failed: {error}"))),
        }
    }

    pub fn read_timeout(&self) -> Duration {
        self.read_timeout
    }
}

/// Open `info` at `baud` with 8N1, no flow control, DTR/RTS cleared and
/// exclusive access on non-Windows. The read timeout is `min(0.1 s, timeout)`.
pub fn open(info: &SerialPortInfo, baud: u32, timeout_ms: u64) -> Result<SerialStream> {
    if !(1..=4_000_000).contains(&baud) {
        return Err(Error::failed("baud must be in 1..4000000"));
    }
    if timeout_ms == 0 {
        return Err(Error::failed("serial timeout must be positive"));
    }
    if info.device.is_empty() {
        return Err(Error::failed("serial device path must not be empty"));
    }
    let timeout = Duration::from_millis(timeout_ms);
    let read_timeout = timeout.min(Duration::from_millis(100));
    let builder = serialport::new(info.device.as_str(), baud)
        .data_bits(DataBits::Eight)
        .parity(Parity::None)
        .stop_bits(StopBits::One)
        .flow_control(FlowControl::None)
        .timeout(read_timeout)
        .dtr_on_open(false);
    #[cfg(unix)]
    let builder = builder.exclusive(true);
    let mut port = builder
        .open()
        .ctx(format!("opening serial port {}", info.device))?;
    port.write_data_terminal_ready(false)
        .ctx(format!("clearing DTR on {}", info.device))?;
    port.write_request_to_send(false)
        .ctx(format!("clearing RTS on {}", info.device))?;
    Ok(SerialStream {
        port,
        read_timeout,
        write_timeout: timeout,
    })
}
