//! Sharp SHTESTMODE / CCPU clients and the Symbian PDTF application codec.
//!
//! Wire formats (from `protocol/shtestmode/client.py`):
//!
//! - CCPU request: `"UVB"` + big-endian body length + body, where the body is
//!   `E4 00 00 00 E0 00 00 00 40 00 00 00` + little-endian command length +
//!   `00 00` + command. The request is written unmasked.
//! - Device replies are prefixed `56 FC 42` (`"V\xfcB"`) + big-endian body
//!   length + body. A CCPU reply body begins
//!   `E0 00 00 00 E4 00 00 00 40 00 00 00` with a little-endian payload count
//!   at bytes 12..16.
//! - Local request: `FC 56 42` + big-endian body length + body, where the body
//!   is `F0 <field>` + big-endian command length + command. A local reply body
//!   is `F0 <status>` + big-endian text length + ASCII text.

pub mod entry;
pub mod g4;
pub mod pdtf_codec;
pub mod serial;

use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::usb::{ConfigInfo, InterfaceSelection, UsbDevice};

use self::serial::SerialStream;

/// Prefix of every Sharp device reply frame: `56 FC 42`.
pub const REPLY_PREFIX: [u8; 3] = [0x56, 0xFC, 0x42];
/// Prefix of a CCPU request frame: `"UVB"`.
pub const CCPU_ROUTE: [u8; 3] = [0x55, 0x56, 0x42];
/// Leading 12 bytes of a CCPU reply body.
pub const CCPU_REPLY_HEADER: [u8; 12] = [
    0xE0, 0x00, 0x00, 0x00, 0xE4, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
];
/// Default SHTESTMODE local field byte (`local_frame(command, field=0x0D)`).
pub const DEFAULT_LOCAL_FIELD: u8 = 0x0D;
/// Default Sharp USB/serial transaction timeout, matching the Python default.
pub const DEFAULT_TIMEOUT_MS: u64 = 4000;

#[derive(Clone, Debug, Default)]
pub struct SharpOptions {
    pub vid: u16,
    pub pid: u16,
    pub protocol: Option<Protocol>,
    pub serial_port: Option<String>,
    pub baud: u32,
    pub timeout_ms: u64,
}

/// `ccpu_frame(command)` from the Python reference.
pub fn ccpu_frame(command: &[u8]) -> Result<Vec<u8>> {
    if command.len() > u16::MAX as usize {
        return Err(Error::failed("CCPU command exceeds 65535 bytes"));
    }
    let mut body = Vec::with_capacity(16 + command.len());
    body.extend_from_slice(&[
        0xE4, 0x00, 0x00, 0x00, 0xE0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
    ]);
    body.extend_from_slice(&(command.len() as u16).to_le_bytes());
    body.extend_from_slice(&[0x00, 0x00]);
    body.extend_from_slice(command);
    let mut wire = Vec::with_capacity(5 + body.len());
    wire.extend_from_slice(&CCPU_ROUTE);
    wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
    wire.extend_from_slice(&body);
    Ok(wire)
}

/// `local_frame(command, field=0x0D)` from the Python reference.
pub fn local_frame(command: &[u8], field: u8) -> Result<Vec<u8>> {
    if command.len() > u16::MAX as usize {
        return Err(Error::failed("local command exceeds 65535 bytes"));
    }
    let mut body = Vec::with_capacity(4 + command.len());
    body.push(0xF0);
    body.push(field);
    body.extend_from_slice(&(command.len() as u16).to_be_bytes());
    body.extend_from_slice(command);
    let mut wire = Vec::with_capacity(5 + body.len());
    wire.extend_from_slice(&[0xFC, 0x56, 0x42]);
    wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
    wire.extend_from_slice(&body);
    Ok(wire)
}

/// Decoded Sharp reply body (`client.decode`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    Ccpu { payload: Vec<u8> },
    Local { status: u8, text: Vec<u8> },
    Other { body: Vec<u8> },
}

impl Frame {
    /// The `status` field the Python decoder exposes, when present.
    pub fn status(&self) -> Option<u8> {
        match self {
            Self::Ccpu { payload } => payload.get(2).copied(),
            Self::Local { status, .. } => Some(*status),
            Self::Other { .. } => None,
        }
    }
}

/// Decode one Sharp reply body (bytes after the `56 FC 42` + length header).
pub fn decode(body: &[u8]) -> Result<Frame> {
    if body.len() >= 16 && body[..12] == CCPU_REPLY_HEADER {
        let count = u32::from_le_bytes([body[12], body[13], body[14], body[15]]) as usize;
        if count != body.len() - 16 {
            return Err(Error::failed("CCPU reply length mismatch"));
        }
        return Ok(Frame::Ccpu {
            payload: body[16..].to_vec(),
        });
    }
    if body.len() >= 4 && body[0] == 0xF0 {
        let count = u16::from_be_bytes([body[2], body[3]]) as usize;
        if count != body.len() - 4 {
            return Err(Error::failed("local text length mismatch"));
        }
        return Ok(Frame::Local {
            status: body[1],
            text: body[4..].to_vec(),
        });
    }
    Ok(Frame::Other {
        body: body.to_vec(),
    })
}

/// A decoded local reply.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalReply {
    pub status: u8,
    pub text: Vec<u8>,
}

impl LocalReply {
    pub fn text_lossy(&self) -> String {
        String::from_utf8_lossy(&self.text).into_owned()
    }
}

enum SharpTransport {
    Usb {
        device: UsbDevice,
        selection: InterfaceSelection,
    },
    Serial(SerialStream),
}

/// Sharp client abstraction. G5 uses SHTESTMODE local/CCPU frames; G4 uses the
/// dedicated G4 client or a serial transport on macOS.
pub struct SharpClient {
    transport: SharpTransport,
    timeout_ms: u64,
    protocol: Option<Protocol>,
    closed: bool,
    verbose: bool,
    log_path: Option<std::path::PathBuf>,
}

/// True when `config` exposes the two SHTESTMODE interfaces (0 and 1) and the
/// expected bulk-out/bulk-in endpoints (`client.has_shtest_layout`).
pub fn has_shtest_layout(config: &ConfigInfo) -> bool {
    let mut numbers = std::collections::BTreeSet::new();
    let mut endpoints = std::collections::BTreeSet::new();
    for interface in &config.interfaces {
        if interface.alternate == 0 && (interface.number == 0 || interface.number == 1) {
            numbers.insert(interface.number);
            for endpoint in &interface.endpoints {
                endpoints.insert((endpoint.address, endpoint.transfer_type));
            }
        }
    }
    numbers == std::collections::BTreeSet::from([0u8, 1u8])
        && endpoints.contains(&(0x01u8, 2u8))
        && endpoints.contains(&(0x82u8, 2u8))
}

impl SharpClient {
    pub fn connect(options: SharpOptions) -> Result<Self> {
        let timeout_ms = if options.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            options.timeout_ms
        };
        if serial::uses_serial(options.serial_port.as_deref()) {
            let info =
                serial::selected_port(options.vid, options.pid, options.serial_port.as_deref())?;
            let baud = if options.baud == 0 {
                115_200
            } else {
                options.baud
            };
            let stream = serial::open(&info, baud, timeout_ms)?;
            return Ok(Self {
                transport: SharpTransport::Serial(stream),
                timeout_ms,
                protocol: options.protocol,
                closed: false,
                verbose: false,
                log_path: None,
            });
        }

        let devices = UsbDevice::find_all(options.vid, options.pid)?;
        if devices.len() != 1 {
            return Err(Error::failed(
                "requires exactly one matching VID/PID device; enter SHTESTMODE first",
            ));
        }
        let mut device = UsbDevice::open(&devices[0])?;
        let config = match device.configure(None) {
            Ok(config) => config,
            Err(error) => {
                device.close();
                return Err(error);
            }
        };
        if !has_shtest_layout(&config) {
            device.close();
            return Err(Error::failed(
                "Sharp device lacks supported SHTESTMODE interfaces; run sharp maker first",
            ));
        }
        let selection = InterfaceSelection {
            control: 0,
            data: 1,
            bulk_in: 0x82,
            bulk_out: 0x01,
            notify: None,
        };
        if let Err(error) = device.claim(&selection) {
            device.close();
            return Err(error);
        }
        Ok(Self {
            transport: SharpTransport::Usb { device, selection },
            timeout_ms,
            protocol: options.protocol,
            closed: false,
            verbose: false,
            log_path: None,
        })
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    pub fn protocol(&self) -> Option<Protocol> {
        self.protocol
    }

    /// Enable `-v` console tracing and/or `-savelog` TX/RX logging.
    pub fn set_trace(&mut self, verbose: bool, log_path: Option<std::path::PathBuf>) {
        self.verbose = verbose;
        self.log_path = log_path;
    }

    fn trace(&self, direction: &str, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let line = format!("{direction} {}", hex::encode_upper(data));
        if self.verbose {
            crate::cli::output::ok(&line);
        }
        if let Some(path) = &self.log_path {
            let _ = crate::cli::output::append_text(path, &format!("{line}\n"));
        }
    }

    fn write_wire(&mut self, wire: &[u8]) -> Result<()> {
        let timeout_ms = self.timeout_ms;
        match &mut self.transport {
            SharpTransport::Usb { device, selection } => {
                device.write(selection.bulk_out, wire, timeout_ms)
            }
            SharpTransport::Serial(stream) => stream.write_all(wire),
        }
    }

    fn read_chunk(&mut self) -> Result<Vec<u8>> {
        match &mut self.transport {
            // Python polls the reply endpoint with a 200 ms USB timeout.
            SharpTransport::Usb { device, .. } => device.read(0x82, 4096, 200),
            SharpTransport::Serial(stream) => stream.read_available(4096),
        }
    }

    /// Write `wire` and collect complete reply frames until the final frame
    /// (status != 1) arrives or the transaction timeout expires.
    fn exchange(&mut self, wire: &[u8]) -> Result<Vec<Frame>> {
        self.trace("TX->", wire);
        self.write_wire(wire)?;
        let timeout_ms = self.timeout_ms;
        let start = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        let mut buffer: Vec<u8> = Vec::new();
        let mut frames: Vec<Frame> = Vec::new();
        while start.elapsed() < deadline {
            let chunk = self.read_chunk()?;
            self.trace("RX->", &chunk);
            buffer.extend_from_slice(&chunk);
            parse_frames(&mut buffer, &mut frames)?;
            if let Some(last) = frames.last() {
                if last.status() != Some(1) {
                    break;
                }
            }
        }
        if frames.is_empty() {
            return Err(Error::failed("Sharp response timeout"));
        }
        if !buffer.is_empty() {
            return Err(Error::failed(format!(
                "incomplete Sharp reply frame: {}",
                hex::encode_upper(&buffer)
            )));
        }
        Ok(frames)
    }

    /// CCPU command request (`UVB` + length + body, unmasked). Returns the
    /// reply payload (command byte pair + status + data), exactly like the
    /// Python `frame['payload_hex']`.
    pub fn ccpu(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        if command.len() < 2 {
            return Err(Error::failed("CCPU command requires at least 2 bytes"));
        }
        let wire = ccpu_frame(command)?;
        let frames = self.exchange(&wire)?;
        if frames.len() != 1 {
            return Err(Error::failed("missing or multiple Sharp CCPU responses"));
        }
        let payload = match &frames[0] {
            Frame::Ccpu { payload } => payload.clone(),
            _ => return Err(Error::failed("reply does not match CCPU request")),
        };
        if payload.len() < 2 || payload[..2] != command[..2] {
            return Err(Error::failed("reply does not match CCPU request"));
        }
        let expected = expected_ccpu_length(command)?;
        if let Some(expected) = expected {
            let received = payload.len().saturating_sub(3);
            if received != expected {
                return Err(Error::failed(format!(
                    "received {received} data bytes, expected {expected}"
                )));
            }
        }
        Ok(payload)
    }

    /// Local text/record request (`FC 56 42` + length + body). Returns the
    /// concatenated reply text.
    pub fn local(&mut self, command: &[u8], field: u8) -> Result<Vec<u8>> {
        Ok(self.local_reply(command, field)?.text)
    }

    /// Local request returning both the final status and the concatenated text.
    pub fn local_reply(&mut self, command: &[u8], field: u8) -> Result<LocalReply> {
        let wire = local_frame(command, field)?;
        let frames = self.exchange(&wire)?;
        let mut text = Vec::new();
        let mut status = 0u8;
        for frame in frames {
            match frame {
                Frame::Local {
                    status: frame_status,
                    text: frame_text,
                } => {
                    status = frame_status;
                    text.extend_from_slice(&frame_text);
                }
                _ => return Err(Error::failed("unexpected non-local Sharp response")),
            }
        }
        Ok(LocalReply { status, text })
    }

    pub fn prepare_session(&mut self) -> Result<()> {
        let reply = self.local_reply(b"F194\r", DEFAULT_LOCAL_FIELD)?;
        if reply.text == b"NON\r" {
            let prepared = self.local_reply(b"F184\r", DEFAULT_LOCAL_FIELD)?;
            if prepared.status != 0 || prepared.text != b"OK\r" {
                return Err(Error::failed(
                    "F184 did not acknowledge session preparation",
                ));
            }
            let verify = self.local_reply(b"F194\r", DEFAULT_LOCAL_FIELD)?;
            return ready_reply(&verify);
        }
        ready_reply(&reply)
    }

    /// `F952 3 <record> <offset> <length>` read of a File Manager record.
    pub fn read_record(&mut self, record: u32, offset: u16, length: u16) -> Result<Vec<u8>> {
        if length == 0 {
            return Err(Error::failed("record length must be positive"));
        }
        let command = format!("F952 3 {record:08X} {offset:03} {length}\r");
        let reply = self.local_reply(command.as_bytes(), DEFAULT_LOCAL_FIELD)?;
        if reply.status != 0 {
            return Err(Error::failed("F952 record read failed"));
        }
        let text = reply.text_lossy();
        let trimmed = text.trim();
        let hex_part = trimmed
            .strip_prefix("OK")
            .map(str::trim)
            .ok_or_else(|| Error::failed("F952 record read returned an unexpected value"))?;
        let compact: String = hex_part.chars().filter(|c| !c.is_whitespace()).collect();
        let data = hex::decode(&compact)
            .map_err(|error| Error::failed(format!("invalid F952 read data: {error}")))?;
        if data.len() != length as usize {
            return Err(Error::failed(format!(
                "F952 returned {} bytes, expected {length}",
                data.len()
            )));
        }
        Ok(data)
    }

    /// `F952 4 <record> <offset> <length> <HEX>` write of a File Manager record.
    pub fn write_record(&mut self, record: u32, offset: u16, data: &[u8]) -> Result<()> {
        if data.is_empty() || data.len() > u16::MAX as usize {
            return Err(Error::failed("record data requires 1..65535 bytes"));
        }
        let command = format!(
            "F952 4 {record:08X} {offset:03} {} {}\r",
            data.len(),
            hex::encode_upper(data)
        );
        let reply = self.local_reply(command.as_bytes(), DEFAULT_LOCAL_FIELD)?;
        if reply.status != 0 || reply.text_lossy().trim() != "OK" {
            return Err(Error::failed("F952 record write was not acknowledged"));
        }
        Ok(())
    }

    /// `F001` version check followed by the raw `C1 01 00` END frame. The
    /// handset reboots and no reply to END is expected.
    pub fn finish(&mut self) -> Result<()> {
        self.prepare_session()?;
        let reply = self.local_reply(b"F001\r", DEFAULT_LOCAL_FIELD)?;
        if reply.status != 0 || !reply.text.starts_with(b"V") {
            return Err(Error::failed("F001 did not return a version"));
        }
        std::thread::sleep(Duration::from_secs(1));
        self.write_wire(&[0xFC, 0x56, 0x42, 0x00, 0x03, 0xC1, 0x01, 0x00])?;
        Ok(())
    }

    pub fn close(&mut self) {
        if self.closed {
            return;
        }
        if let SharpTransport::Usb { device, .. } = &mut self.transport {
            device.close();
        }
        self.closed = true;
    }
}

impl Drop for SharpClient {
    fn drop(&mut self) {
        self.close();
    }
}

fn ready_reply(reply: &LocalReply) -> Result<()> {
    if reply.status == 0 && reply.text == b"OK\r" {
        Ok(())
    } else {
        Err(Error::failed("Sharp session is not ready"))
    }
}

fn expected_ccpu_length(command: &[u8]) -> Result<Option<usize>> {
    match &command[..2] {
        [0xC4, 0x04] => {
            if command.len() < 10 {
                return Err(Error::failed("malformed C4 04 NV read request"));
            }
            Ok(Some(u16::from_be_bytes([command[8], command[9]]) as usize))
        }
        [0xC4, 0x02] => {
            if command.len() < 9 {
                return Err(Error::failed("malformed C4 02 memory read request"));
            }
            let width = match command[2] {
                0 => 4usize,
                1 => 2,
                2 => 1,
                other => {
                    return Err(Error::failed(format!("invalid C4 02 memory unit {other}")));
                }
            };
            Ok(Some(
                u16::from_be_bytes([command[7], command[8]]) as usize * width,
            ))
        }
        [0xC4, 0x05] => Ok(Some(0)),
        _ => Ok(None),
    }
}

fn parse_frames(buffer: &mut Vec<u8>, frames: &mut Vec<Frame>) -> Result<()> {
    loop {
        if buffer.len() < 5 {
            return Ok(());
        }
        if buffer[..3] != REPLY_PREFIX {
            return Err(Error::failed(format!(
                "unrecognized Sharp reply header: {}",
                hex::encode_upper(&buffer[..3])
            )));
        }
        let count = u16::from_be_bytes([buffer[3], buffer[4]]) as usize;
        if buffer.len() < count + 5 {
            return Ok(());
        }
        let body = buffer[5..5 + count].to_vec();
        buffer.drain(..5 + count);
        frames.push(decode(&body)?);
    }
}

// ---------------------------------------------------------------------------
// Shared MCPC link negotiation helpers (entry.rs, g4.rs and the PDTF session).
// ---------------------------------------------------------------------------

/// C1 31 ACK notification value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ack {
    pub result: u8,
    pub mode: u8,
}

/// Split the 8-byte ACK notification stream (`a1`/`c1` records).
#[derive(Debug, Default)]
pub struct NotificationDecoder {
    buffer: Vec<u8>,
}

impl NotificationDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<Vec<u8>> {
        self.buffer.extend_from_slice(data);
        let mut packets = Vec::new();
        while self.buffer.len() >= 8 {
            if !matches!(self.buffer[0], 0xA1 | 0xC1) {
                self.buffer.remove(0);
                continue;
            }
            let length = 8 + u16::from_le_bytes([self.buffer[6], self.buffer[7]]) as usize;
            if length > 4096 {
                self.buffer.remove(0);
                continue;
            }
            if self.buffer.len() < length {
                break;
            }
            packets.push(self.buffer[..length].to_vec());
            self.buffer.drain(..length);
        }
        packets
    }
}

/// Drain an endpoint until it has been idle for 16 consecutive 20 ms polls.
pub fn drain(device: &mut UsbDevice, endpoint: u8) -> Result<()> {
    for _ in 0..16 {
        if device.read(endpoint, 16_384, 20)?.is_empty() {
            return Ok(());
        }
    }
    Err(Error::failed("notification endpoint did not become idle"))
}

/// Wait for one `C1 31` ACK for `interface`, returning its raw result/mode.
/// Timeout and I/O failures become errors; a negative result is returned to
/// the caller for interpretation.
pub fn wait_ack(
    device: &mut UsbDevice,
    notify: u8,
    interface: u8,
    label: &str,
    timeout_ms: u64,
) -> Result<Ack> {
    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    let mut decoder = NotificationDecoder::new();
    while start.elapsed() < deadline {
        let remaining = deadline.saturating_sub(start.elapsed()).as_millis().max(1) as u64;
        let chunk = device.read(notify, 16_384, remaining.min(250))?;
        for packet in decoder.feed(&chunk) {
            if packet.len() != 8 || packet[..2] != [0xC1, 0x31] {
                continue;
            }
            let value = u16::from_le_bytes([packet[2], packet[3]]);
            let iface = u16::from_le_bytes([packet[4], packet[5]]);
            if iface != interface as u16 {
                continue;
            }
            return Ok(Ack {
                result: (value & 0xFF) as u8,
                mode: (value >> 8) as u8,
            });
        }
    }
    Err(Error::failed(format!("{label}: ACK timeout")))
}

/// Wait for an ACK and reject a negative result or an unexpected mode.
pub fn ack(
    device: &mut UsbDevice,
    notify: u8,
    interface: u8,
    modes: &[u8],
    label: &str,
    timeout_ms: u64,
) -> Result<()> {
    let reply = wait_ack(device, notify, interface, label, timeout_ms)?;
    if reply.result != 1 || (!modes.is_empty() && !modes.contains(&reply.mode)) {
        return Err(Error::failed(format!(
            "{label}: negative ACK or unexpected mode ({:02x}{:02x})",
            reply.mode, reply.result
        )));
    }
    Ok(())
}

/// Set CDC line coding and clear DTR/RTS. Failures are ignored, matching the
/// Python `cdc_lines`, which only logs them.
pub fn cdc_lines(device: &mut UsbDevice, interface: u8, baud: u32, timeout_ms: u64) {
    let mut coding = Vec::with_capacity(7);
    coding.extend_from_slice(&baud.to_le_bytes());
    coding.extend_from_slice(&[0, 0, 8]);
    let _ = device.control(0x21, 0x20, 0, interface as u16, &coding, timeout_ms);
    // 3 == DTR | RTS; the Python default `cdc_control_lines`.
    let _ = device.control(0x21, 0x22, 3, interface as u16, &[], timeout_ms);
}

/// One MCPC request step: drain, issue the vendor control transfer, wait ACK.
fn negotiate_step(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    notify: u8,
    request: u8,
    value: u16,
    data: &[u8],
    modes: &[u8],
    label: &str,
    timeout_ms: u64,
    cleanup: bool,
    allow_closed: bool,
) -> Result<bool> {
    let interface = selection.control;
    drain(device, notify)?;
    device.control(0x41, request, value, interface as u16, data, timeout_ms)?;
    let reply = wait_ack(device, notify, interface, label, timeout_ms)?;
    if reply.result != 1 || (!modes.is_empty() && !modes.contains(&reply.mode)) {
        if cleanup && allow_closed && reply.result == 0 && reply.mode == 0xFF {
            // Negative result with the no-link sentinel: the link was already
            // closed. No activation is inferred.
            return Ok(true);
        }
        return Err(Error::failed(format!(
            "{label}: negative ACK or unexpected mode ({:02x}{:02x})",
            reply.mode, reply.result
        )));
    }
    Ok(false)
}

/// Mirrors `entry.USB.negotiate`: query the mode list, then either deactivate
/// and close the link (`cleanup`) or set-link/activate `mode`.
pub fn negotiate(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    model: u8,
    mode: u8,
    cleanup: bool,
    allow_closed: bool,
    timeout_ms: u64,
) -> Result<()> {
    let notify = selection
        .notify
        .ok_or_else(|| Error::failed("MCPC negotiation requires a notification endpoint"))?;
    let interface = selection.control;
    if cleanup {
        if negotiate_step(
            device,
            selection,
            notify,
            0x60,
            0,
            &[],
            &[0],
            "deactivate",
            timeout_ms,
            cleanup,
            allow_closed,
        )? {
            return Ok(());
        }
        negotiate_step(
            device,
            selection,
            notify,
            0x63,
            model as u16,
            &[],
            &[0, 0xC0, 0xFF],
            "close-link",
            timeout_ms,
            cleanup,
            allow_closed,
        )?;
        return Ok(());
    }

    let query = [0u8; 64];
    let raw = device.control(
        0xC1,
        0x61,
        model as u16,
        interface as u16,
        &query,
        timeout_ms,
    )?;
    if raw.is_empty() || raw[0] as usize != raw.len() || !raw[1..].contains(&mode) {
        return Err(Error::failed(format!(
            "query-modes did not advertise {mode:02x}"
        )));
    }
    negotiate_step(
        device,
        selection,
        notify,
        0x62,
        model as u16,
        &[2, mode],
        &[0, mode],
        "set-link",
        timeout_ms,
        false,
        false,
    )?;
    negotiate_step(
        device,
        selection,
        notify,
        0x60,
        mode as u16,
        &[],
        &[mode],
        "activate",
        timeout_ms,
        false,
        false,
    )?;
    Ok(())
}

/// The AT terminal state from `entry.at_terminal`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtTerminal {
    Ok,
    Error,
}

/// Inspect an accumulated AT response for `OK`/`0` or an error terminal.
pub fn at_terminal(raw: &[u8]) -> Option<AtTerminal> {
    let text = String::from_utf8_lossy(raw).replace('\r', "\n");
    let mut lines: Vec<&str> = text.split('\n').collect();
    lines.pop();
    for line in lines.iter().rev() {
        let line = line.trim();
        if line == "OK" || line == "0" {
            return Some(AtTerminal::Ok);
        }
        if line == "ERROR"
            || line == "4"
            || line == "NO CARRIER"
            || line.starts_with("+CME ERROR:")
            || line.starts_with("+CMS ERROR:")
        {
            return Some(AtTerminal::Error);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ccpu_frame_layout() {
        let wire = ccpu_frame(&[0xC4, 0x04]).unwrap();
        assert_eq!(
            hex::encode_upper(&wire),
            "5556420012E4000000E00000004000000002000000C404"
        );
        // Header check: "UVB" + big-endian body length.
        assert_eq!(&wire[..3], b"UVB");
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            wire.len() - 5
        );
        // Little-endian command length (body offset 12 -> wire offset 17).
        assert_eq!(&wire[17..19], &[0x02, 0x00]);
    }

    #[test]
    fn local_frame_layout() {
        let wire = local_frame(b"F194\r", 0x0D).unwrap();
        assert_eq!(hex::encode_upper(&wire), "FC56420009F00D0005463139340D");
        assert_eq!(&wire[..3], &[0xFC, 0x56, 0x42]);
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            wire.len() - 5
        );
    }

    #[test]
    fn decodes_ccpu_reply() {
        let mut body = CCPU_REPLY_HEADER.to_vec();
        body.extend_from_slice(&4u32.to_le_bytes());
        body.extend_from_slice(&[0xC4, 0x04, 0x00, 0xAA]);
        assert_eq!(
            decode(&body).unwrap(),
            Frame::Ccpu {
                payload: vec![0xC4, 0x04, 0x00, 0xAA]
            }
        );
    }

    #[test]
    fn decodes_local_reply() {
        let body = [0xF0, 0x00, 0x00, 0x03, b'O', b'K', b'\r'];
        assert_eq!(
            decode(&body).unwrap(),
            Frame::Local {
                status: 0,
                text: b"OK\r".to_vec()
            }
        );
    }

    #[test]
    fn rejects_length_mismatch() {
        let body = [0xF0, 0x00, 0x00, 0x04, b'O', b'K', b'\r'];
        assert!(decode(&body).is_err());
        let mut body = CCPU_REPLY_HEADER.to_vec();
        body.extend_from_slice(&5u32.to_le_bytes());
        body.extend_from_slice(&[0xC4, 0x04]);
        assert!(decode(&body).is_err());
    }

    #[test]
    fn at_terminal_matches_reference() {
        assert_eq!(at_terminal(b"AT\r\r\nOK\r\n"), Some(AtTerminal::Ok));
        assert_eq!(at_terminal(b"AT\r\r\nERROR\r\n"), Some(AtTerminal::Error));
        assert_eq!(at_terminal(b"AT\r\r\n"), None);
        assert_eq!(
            at_terminal(b"\r\n+CME ERROR: 1\r\n"),
            Some(AtTerminal::Error)
        );
    }

    #[test]
    fn notification_decoder_splits_ack() {
        let mut packet = vec![0xC1, 0x31];
        packet.extend_from_slice(&1u16.to_le_bytes());
        packet.extend_from_slice(&0u16.to_le_bytes());
        packet.extend_from_slice(&0u16.to_le_bytes());
        let mut decoder = NotificationDecoder::new();
        assert_eq!(decoder.feed(&packet[..4]).len(), 0);
        let packets = decoder.feed(&packet[4..]);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0], packet);
    }
}
