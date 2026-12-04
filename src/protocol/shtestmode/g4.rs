//! Sharp G4 SHTESTMODE client (AT handshake + 1 second request pacing).
//!
//! The G4 handset keeps the same USB PID. `open` activates MCPC mode 1, checks
//! the `AT` handshake, then activates mode `C0` and wraps every supported local
//! command in an MCPC `UVB` frame on the host route.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use crate::error::{Error, Result};
use crate::protocol::mcpc::{DEVICE_ROUTE, Decoder, HOST_ROUTE, LengthEndian, Packet, frame};
use crate::usb::{InterfaceSelection, UsbDevice};

use super::{DEFAULT_LOCAL_FIELD, Frame, LocalReply, cdc_lines, decode, negotiate};

const DEFAULT_TIMEOUT_MS: u64 = 4000;
const AT_BAUD: u32 = 115_200;

#[derive(Clone, Debug, Default)]
pub struct G4Options {
    pub vid: u16,
    pub pid: u16,
    pub timeout_ms: u64,
}

pub struct G4Client {
    device: UsbDevice,
    selection: InterfaceSelection,
    timeout_ms: u64,
    prepared: bool,
    version_text: Option<String>,
    synchronized: bool,
    next_request_at: Instant,
    decoder: Decoder,
    pending: VecDeque<Packet>,
    closed: bool,
    verbose: bool,
    log_path: Option<std::path::PathBuf>,
}

impl G4Client {
    pub fn connect(options: G4Options) -> Result<Self> {
        let timeout_ms = if options.timeout_ms == 0 {
            DEFAULT_TIMEOUT_MS
        } else {
            options.timeout_ms
        };
        let devices = UsbDevice::find_all(options.vid, options.pid)?;
        if devices.len() != 1 {
            return Err(Error::failed(
                "G4 requires exactly one matching VID/PID device",
            ));
        }
        let mut device = UsbDevice::open(&devices[0])?;
        let setup = (|| {
            let config = device.configure(Some(1))?;
            let selection = device.select_transport(&config, 0, true, 0)?;
            device.claim(&selection)?;
            negotiate(&mut device, &selection, 0, 1, true, true, timeout_ms)?;
            negotiate(&mut device, &selection, 0, 1, false, false, timeout_ms)?;
            cdc_lines(&mut device, selection.control, AT_BAUD, timeout_ms);
            at_ready(&mut device, &selection, timeout_ms)?;
            negotiate(&mut device, &selection, 0, 0xC0, true, true, timeout_ms)?;
            negotiate(&mut device, &selection, 0, 0xC0, false, false, timeout_ms)?;
            Ok(selection)
        })();
        match setup {
            Ok(selection) => Ok(Self {
                device,
                selection,
                timeout_ms,
                prepared: false,
                version_text: None,
                synchronized: true,
                next_request_at: Instant::now(),
                decoder: Decoder::new(LengthEndian::Big),
                pending: VecDeque::new(),
                closed: false,
                verbose: false,
                log_path: None,
            }),
            Err(error) => {
                device.close();
                Err(error)
            }
        }
    }

    pub fn timeout_ms(&self) -> u64 {
        self.timeout_ms
    }

    /// The `F001` version captured during `prepare_session`, with CR/LF removed.
    pub fn version_text(&self) -> Option<&str> {
        self.version_text.as_deref()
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

    /// Send one local command (`F001\r`, `F194\r`, ...) and return its reply.
    pub fn local(&mut self, command: &[u8], field: u8) -> Result<LocalReply> {
        if command.len() > u16::MAX as usize {
            return Err(Error::failed("local command exceeds 65535 bytes"));
        }
        let mut body = Vec::with_capacity(4 + command.len());
        body.push(0xF0);
        body.push(field);
        body.extend_from_slice(&(command.len() as u16).to_be_bytes());
        body.extend_from_slice(command);
        self.request_body(&body)
    }

    /// CCPU command (`C4 02` / `C4 04` / `C4 05`). The shared G5 API supplies a
    /// `UVB` envelope; G4 carries only the command bytes inside its escaped
    /// frame and answers with `command || status || data`, like
    /// `SharpClient::ccpu`.
    pub fn ccpu(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        let wire = crate::protocol::shtestmode::ccpu_frame(command)?;
        let command = match ccpu_command(&wire)? {
            Some(command) => command,
            None => return Err(Error::failed("This CCPU operation is not supported on G4")),
        };
        let (_, payload) = self.exchange(command.as_slice(), Some(command.as_slice()))?;
        Ok(payload)
    }

    fn request_body(&mut self, body: &[u8]) -> Result<LocalReply> {
        if body.len() < 4 || body[0] != 0xF0 {
            return Err(Error::failed("This operation is not supported on G4"));
        }
        let declared = u16::from_be_bytes([body[2], body[3]]) as usize;
        if declared != body.len() - 4 {
            return Err(Error::failed("This operation is not supported on G4"));
        }
        let text = std::str::from_utf8(&body[4..])
            .map_err(|_| Error::failed("This operation is not supported on G4"))?;
        if !g4_operation_supported(text) {
            return Err(Error::failed("This operation is not supported on G4"));
        }
        let (status, text) = self.exchange(body, None)?;
        Ok(LocalReply { status, text })
    }

    /// Core transaction: write one payload on the host route and collect the
    /// reply. `ccpu` carries the command pair to match for a CCPU request, or
    /// `None` for a local command. Returns the final status and the local text
    /// (or the whole CCPU reply body).
    fn exchange(&mut self, payload: &[u8], ccpu: Option<&[u8]>) -> Result<(u8, Vec<u8>)> {
        if !self.synchronized {
            return Err(Error::failed(
                "G4 response was incomplete; open a new session before another request",
            ));
        }

        let delay = self
            .next_request_at
            .saturating_duration_since(Instant::now());
        if !delay.is_zero() {
            std::thread::sleep(delay);
        }
        let timeout_ms = self.timeout_ms;
        let packet = frame(HOST_ROUTE, payload, LengthEndian::Big)?;
        self.trace("TX->", &packet);
        self.device
            .write(self.selection.bulk_out, &packet, timeout_ms)?;
        self.synchronized = false;

        let start = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        let mut text = Vec::new();
        let mut status = 0u8;
        let mut ccpu_reply: Option<Vec<u8>> = None;
        let mut complete = false;
        while start.elapsed() < deadline && !complete {
            if self.pending.is_empty() {
                let raw = self.device.read(self.selection.bulk_in, 16_384, 100)?;
                self.trace("RX->", &raw);
                self.pending.extend(self.decoder.feed(&raw));
                if !self.decoder.errors().is_empty() {
                    let errors = self.decoder.take_errors();
                    return Err(Error::failed(format!(
                        "malformed G4 escaped frame: {}",
                        errors.join(", ")
                    )));
                }
            }
            while let Some(packet) = self.pending.pop_front() {
                // Startup and mode/control notifications may precede or follow
                // the real reply; they are never extra/unknown replies.
                if is_notification(&packet) {
                    continue;
                }
                if complete {
                    return Err(Error::failed(format!(
                        "unexpected extra G4 response on route {} (payload {})",
                        hex::encode(&packet.route[..]),
                        hex::encode(packet.payload.as_slice())
                    )));
                }
                if packet.route != DEVICE_ROUTE {
                    return Err(Error::failed(format!(
                        "unexpected G4 reply route {} (payload {})",
                        hex::encode(&packet.route[..]),
                        hex::encode(packet.payload.as_slice())
                    )));
                }
                if let Some(command) = ccpu {
                    if packet.payload.len() < 3 || packet.payload.get(..2) != command.get(..2) {
                        return Err(Error::failed("G4 CCPU reply does not match request"));
                    }
                    status = packet.payload[2];
                    ccpu_reply = Some(packet.payload.clone());
                    complete = true;
                } else {
                    match decode(&packet.payload)? {
                        Frame::Local {
                            status: frame_status,
                            text: frame_text,
                        } => {
                            status = frame_status;
                            text.extend_from_slice(&frame_text);
                            if status != 1 {
                                complete = true;
                                break;
                            }
                        }
                        _ => return Err(Error::failed("unexpected G4 response type")),
                    }
                }
            }
        }
        if !complete {
            let kind = if ccpu.is_some() { "CCPU" } else { "local" };
            return Err(Error::failed(format!("G4 {kind} response timeout")));
        }
        for leftover in &self.pending {
            if !is_notification(leftover) {
                return Err(Error::failed(format!(
                    "unexpected extra G4 response on route {} (payload {})",
                    hex::encode(&leftover.route[..]),
                    hex::encode(leftover.payload.as_slice())
                )));
            }
        }
        self.pending.clear();
        self.synchronized = true;
        self.next_request_at = Instant::now() + Duration::from_secs(1);
        Ok(match ccpu {
            Some(_) => (status, ccpu_reply.unwrap_or_default()),
            None => (status, text),
        })
    }

    /// `F194` / `F001` / `F184` / `F194` / `F001` session preparation.
    pub fn prepare_session(&mut self) -> Result<bool> {
        if !local_ok(&self.local(b"F194\r", DEFAULT_LOCAL_FIELD)?) {
            return Ok(false);
        }
        if !self.prepared {
            let probe = self.local(b"F001\r", DEFAULT_LOCAL_FIELD)?;
            if version_ready(&probe) {
                self.version_text = Some(strip(&probe.text_lossy()).to_string());
            } else {
                let probe_text = probe.text_lossy();
                let stripped = strip(&probe_text);
                if stripped != "ERR" && stripped != "NON" {
                    return Ok(false);
                }
                if !local_ok(&self.local(b"F184\r", DEFAULT_LOCAL_FIELD)?) {
                    return Err(Error::failed("Could not prepare the G4 session"));
                }
                if !local_ok(&self.local(b"F194\r", DEFAULT_LOCAL_FIELD)?) {
                    return Ok(false);
                }
                let verified = self.local(b"F001\r", DEFAULT_LOCAL_FIELD)?;
                if !version_ready(&verified) {
                    return Ok(false);
                }
                self.version_text = Some(strip(&verified.text_lossy()).to_string());
            }
            self.prepared = true;
        }
        Ok(true)
    }

    /// Write `C1 01 <mode>` on the host route (`1` enters, `0` exits).
    pub fn switch_mode(&mut self, mode: u8) -> Result<()> {
        if mode != 0 && mode != 1 {
            return Err(Error::usage("unsupported G4 session mode"));
        }
        let wire = frame(HOST_ROUTE, &[0xC1, 0x01, mode], LengthEndian::Big)?;
        self.trace("TX->", &wire);
        self.device
            .write(self.selection.bulk_out, &wire, self.timeout_ms)
    }

    /// Verify the version then send the END (`C1 01 00`) frame. The handset
    /// reboots and no reply is expected.
    pub fn finish(&mut self) -> Result<()> {
        if !self.prepare_session()? {
            return Err(Error::failed("G4 session is not ready"));
        }
        if !version_ready(&self.local(b"F001\r", DEFAULT_LOCAL_FIELD)?) {
            return Err(Error::failed("F001 did not return a version"));
        }
        std::thread::sleep(Duration::from_secs(1));
        self.switch_mode(0)
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.device.close();
            self.closed = true;
        }
    }
}

impl Drop for G4Client {
    fn drop(&mut self) {
        self.close();
    }
}

/// Open and prepare a G4 session (kept as `open` for the original stub name).
pub fn open(options: G4Options) -> Result<G4Client> {
    G4Client::connect(options)
}

fn at_ready(device: &mut UsbDevice, selection: &InterfaceSelection, timeout_ms: u64) -> Result<()> {
    device.write(selection.bulk_out, b"AT\r", timeout_ms)?;
    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    let mut raw = Vec::new();
    while start.elapsed() < deadline {
        let chunk = device.read(selection.bulk_in, 4096, 100)?;
        raw.extend_from_slice(&chunk);
        if raw
            .windows(6)
            .any(|window| window == b"\r\nOK\r\n".as_slice())
        {
            return Ok(());
        }
        if raw.windows(5).any(|window| window == b"ERROR".as_slice()) {
            break;
        }
    }
    Err(Error::failed("Could not connect to the G4 handset"))
}

fn strip(text: &str) -> &str {
    text.trim_matches(|c| c == '\r' || c == '\n')
}

fn local_ok(reply: &LocalReply) -> bool {
    reply.status == 0 && strip(&reply.text_lossy()) == "OK"
}

fn version_ready(reply: &LocalReply) -> bool {
    reply.status == 0 && reply.text.starts_with(b"V")
}

/// G4 startup frames and SH-08C mode/control notifications. They may precede
/// or follow the local command's reply and are never treated as replies.
fn is_notification(packet: &Packet) -> bool {
    if packet.route == DEVICE_ROUTE
        && matches!(
            packet.payload.as_slice(),
            [0xC1, 0x01, 0x00] | [0xC1, 0x0E, 0x00] | [0xC1, 0x0F, 0x00]
        )
    {
        return true;
    }
    matches!(packet.route, [0x01, 0x20, 0x15] | [0x01, 0x10, 0x01])
}

const CCPU_ENVELOPE_HEADER: [u8; 12] = [
    0xE4, 0x00, 0x00, 0x00, 0xE0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x00,
];

/// `ccpu_command(wire)` from the Python reference: unwrap the G5-style CCPU
/// envelope into the command bytes G4 puts on the wire. `Ok(None)` means the
/// wire is not a CCPU envelope at all; a malformed envelope or an unsupported
/// command is an error.
pub(crate) fn ccpu_command(wire: &[u8]) -> Result<Option<Vec<u8>>> {
    if wire.len() < 3
        || &wire[..3] != b"UVB"
        || wire.len() < 5 + 16
        || u16::from_be_bytes([wire[3], wire[4]]) as usize != wire.len() - 5
    {
        return Ok(None);
    }
    let body = &wire[5..];
    if body[..12] != CCPU_ENVELOPE_HEADER
        || body[14..16] != [0x00, 0x00]
        || u16::from_le_bytes([body[12], body[13]]) as usize != body.len() - 16
    {
        return Err(Error::failed("malformed G4 CCPU envelope"));
    }
    let command = &body[16..];
    if command.len() < 2 || !matches!(&command[..2], [0xC4, 0x02] | [0xC4, 0x04] | [0xC4, 0x05]) {
        return Err(Error::failed("This CCPU operation is not supported on G4"));
    }
    let malformed = match &command[..2] {
        [0xC4, 0x02] => command.len() != 9,
        [0xC4, 0x04] => command.len() != 10,
        [0xC4, 0x05] => command.len() < 9,
        _ => true,
    };
    if malformed {
        return Err(Error::failed("malformed G4 CCPU command"));
    }
    Ok(Some(command.to_vec()))
}

/// The `G4Client.request` allow-list: reads, F950 navigation and F952 dbgflg.
fn g4_operation_supported(text: &str) -> bool {
    const READS: [&str; 11] = [
        "F001\r",
        "F003\r",
        "F017\r",
        "F194\r",
        "F184\r",
        "F000 0\r",
        "F000 *\r",
        "F000 #\r",
        "F950 S\r",
        "F950 O\r",
        "F950 DIR\r",
    ];
    if READS.contains(&text) {
        return true;
    }
    if let Some(rest) = text.strip_suffix('\r') {
        if let Some(navigation) = rest.strip_prefix("F950 ") {
            if matches!(navigation, "C:" | "D:" | "E:" | "Z:") {
                return true;
            }
            if let Some(target) = navigation.strip_prefix("CD ") {
                return !target.is_empty()
                    && target.bytes().all(|byte| (0x21..=0x7E).contains(&byte));
            }
        }
        return g4_dbgflg_supported(rest);
    }
    false
}

fn g4_dbgflg_supported(text: &str) -> bool {
    let parts: Vec<&str> = text.split(' ').collect();
    if !(5..=6).contains(&parts.len()) {
        return false;
    }
    if parts[0] != "F952" || parts[2] != "00100001" || parts[4] != "1" {
        return false;
    }
    let operation = parts[1];
    if operation != "3" && operation != "4" {
        return false;
    }
    let offset = parts[3];
    if offset != "004" && offset != "006" {
        return false;
    }
    let value = parts.get(5).copied();
    match operation {
        "3" => value.is_none(),
        "4" => match (offset, value) {
            ("004", Some(value)) => value == "00" || value == "01",
            ("006", Some(value)) => {
                matches!(value, "2A" | "30" | "39" | "62" | "63" | "81" | "9A")
            }
            _ => false,
        },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_reference_operations() {
        assert!(g4_operation_supported("F001\r"));
        assert!(g4_operation_supported("F194\r"));
        assert!(g4_operation_supported("F950 S\r"));
        assert!(g4_operation_supported("F950 DIR\r"));
        assert!(g4_operation_supported("F950 CD \\resource\r"));
        assert!(g4_operation_supported("F950 Z:\r"));
        assert!(g4_operation_supported("F952 3 00100001 004 1\r"));
        assert!(g4_operation_supported("F952 3 00100001 006 1\r"));
        assert!(g4_operation_supported("F952 4 00100001 004 1 01\r"));
        assert!(g4_operation_supported("F952 4 00100001 006 1 62\r"));
    }

    #[test]
    fn rejects_unsupported_operations() {
        assert!(!g4_operation_supported("F950 DELETE Z:\\a.txt\r"));
        assert!(!g4_operation_supported("F952 3 00100001 004 1 30\r"));
        assert!(!g4_operation_supported("F952 4 00100001 004 1 02\r"));
        assert!(!g4_operation_supported("F952 4 00100001 006 1 00\r"));
        assert!(!g4_operation_supported("F952 3 00100001 004\r"));
        assert!(!g4_operation_supported("F000 1\r"));
    }

    #[test]
    fn accepts_prdflag_writes() {
        assert!(g4_operation_supported("F000 *\r"));
        assert!(g4_operation_supported("F000 #\r"));
    }

    #[test]
    fn recognizes_g4_notifications() {
        let startup = Packet {
            route: DEVICE_ROUTE,
            payload: vec![0xC1, 0x0E, 0x00],
        };
        assert!(is_notification(&startup));
        let mode = Packet {
            route: [0x01, 0x20, 0x15],
            payload: vec![0xC6, 0x81],
        };
        assert!(is_notification(&mode));
        let control = Packet {
            route: [0x01, 0x10, 0x01],
            payload: vec![0x00],
        };
        assert!(is_notification(&control));
        let other = Packet {
            route: [0x01, 0x20, 0x02],
            payload: vec![0xC6, 0x81],
        };
        assert!(!is_notification(&other));
        let reply = Packet {
            route: DEVICE_ROUTE,
            payload: vec![0xF0, 0x00, 0x00, 0x01, b'O'],
        };
        assert!(!is_notification(&reply));
    }

    #[test]
    fn unwraps_ccpu_envelope() {
        let command = [0xC4, 0x04, 1, 2, 0x03, 0xE8, 0x01, 0x02, 0x00, 0x10];
        let wire = crate::protocol::shtestmode::ccpu_frame(&command).unwrap();
        assert_eq!(ccpu_command(&wire).unwrap(), Some(command.to_vec()));
    }

    #[test]
    fn non_envelope_is_not_ccpu() {
        let wire =
            crate::protocol::shtestmode::local_frame(b"F001\r", DEFAULT_LOCAL_FIELD).unwrap();
        assert_eq!(ccpu_command(&wire).unwrap(), None);
    }

    #[test]
    fn rejects_malformed_ccpu_envelope() {
        let command = [0xC4, 0x02, 0, 0, 0x10, 0, 0, 0, 0x10];
        let mut wire = crate::protocol::shtestmode::ccpu_frame(&command).unwrap();
        wire[5] ^= 0xFF;
        assert!(ccpu_command(&wire).is_err());
    }

    #[test]
    fn validates_ccpu_command_shape() {
        let unsupported =
            crate::protocol::shtestmode::ccpu_frame(&[0xC4, 0x06, 0, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(ccpu_command(&unsupported).is_err());
        let short_memory_read =
            crate::protocol::shtestmode::ccpu_frame(&[0xC4, 0x02, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(ccpu_command(&short_memory_read).is_err());
        let short_nv_write =
            crate::protocol::shtestmode::ccpu_frame(&[0xC4, 0x05, 0, 0, 0, 0, 0, 0]).unwrap();
        assert!(ccpu_command(&short_nv_write).is_err());
        let shortest_nv_write = [0xC4, 0x05, 0, 0, 0, 0, 0, 0, 0];
        let wire = crate::protocol::shtestmode::ccpu_frame(&shortest_nv_write).unwrap();
        assert_eq!(
            ccpu_command(&wire).unwrap().map(|command| command.len()),
            Some(9)
        );
    }
}
