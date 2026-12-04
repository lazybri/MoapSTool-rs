//! Symbian PDTF (CP/record transfer) session orchestration.
//!
//! Mirrors `protocol/pdtf/symbian.py`: open the post-entry ACM interface,
//! activate MCPC mode 1, then speak the `C6 8x` application protocol over the
//! host route (`55 56 42`). Device replies arrive on the device route
//! (`56 55 42`).
//!
//! Sharp G4 handsets do not expose the post-entry ACM layout. [`PdtfSession::open`]
//! therefore runs a dedicated handshake for them: claim the normal transport,
//! prove the AT link, then re-activate mode C0 (see `open_sharp_g4`).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::cli::args::Vendor;
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::mcpc::{DEVICE_ROUTE, Decoder, HOST_ROUTE, LengthEndian, Packet, frame};
use crate::protocol::shtestmode::pdtf_codec as codec;
use crate::protocol::shtestmode::{AtTerminal, ack, at_terminal, cdc_lines, drain, negotiate};
use crate::usb::{ConfigInfo, DeviceInfo, InterfaceSelection, UsbDevice};

const DEFAULT_TIMEOUT_MS: u64 = 3000;
const DEFAULT_RESPONSE_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_TRANSFER_TIMEOUT_MS: u64 = 600_000;
const DEFAULT_ENTRY_WAIT_SECS: u64 = 120;
const AT_BAUD: u32 = 115_200;
/// Sharp G4 `at_session` waits this long for an AT terminal reply.
const SHARP_G4_AT_RESPONSE_SECS: u64 = 3;

#[derive(Clone, Debug, Default)]
pub struct PdtfOptions {
    pub vid: u16,
    pub pid: u16,
    pub protocol: Option<crate::protocol::Protocol>,
    /// Vendor selected by the CLI; Sharp G4 has its own open/handshake path.
    pub vendor: Option<Vendor>,
    pub interface: u8,
    pub timeout_ms: u64,
    pub response_timeout_ms: u64,
    pub transfer_timeout_ms: u64,
    pub entry_wait_secs: u64,
    pub in_pdtf: bool,
}

/// `uses_sharp_g4(args)`: Sharp vendor with the G4 platform.
fn is_sharp_g4(options: &PdtfOptions) -> bool {
    options.vendor == Some(Vendor::Sharp) && options.protocol == Some(Protocol::G4)
}

/// Detect the SH-08C Maker "PDTF application is not ready" `ModeInfo` reply.
///
/// Mirrors the `wait()` guard in `protocol/pdtf/symbian.py`: a `C6 81` payload
/// whose text (after `strip()`) is `ERR`, `NG` or `NG >` means the Maker
/// application rejected the ModeInfo request.
fn sharp_g4_ready_error(payload: &[u8]) -> Option<String> {
    if payload.len() < 2 || payload[0] != 0xC6 || payload[1] != 0x81 {
        return None;
    }
    let text = payload[2..].trim_ascii();
    if text == b"ERR" || text == b"NG" || text == b"NG >" {
        Some(format!(
            "SH-08C Maker answered ModeInfo with {}; PDTF application is not ready",
            String::from_utf8_lossy(text)
        ))
    } else {
        None
    }
}

/// Byte/fragment accounting for a completed backup or restore stream.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TransferStats {
    pub bytes: u64,
    pub fragments: u32,
    pub sha256: String,
}

pub struct PdtfSession {
    device: UsbDevice,
    selection: InterfaceSelection,
    options: PdtfOptions,
    decoder: Decoder,
    pending: VecDeque<Packet>,
    closed: bool,
}

impl PdtfSession {
    pub fn open(options: PdtfOptions) -> Result<Self> {
        let timeout_ms = option_timeout(options.timeout_ms, DEFAULT_TIMEOUT_MS);
        let info = wait_for_device(&options)?;
        let mut device = UsbDevice::open(&info)?;
        let setup = (|| {
            let config = device.configure(Some(1))?;
            if is_sharp_g4(&options) {
                // Sharp G4 does not use the generic post-entry ACM path: it
                // claims the normal transport, proves AT, then re-activates C0.
                open_sharp_g4(&mut device, &config, &options, timeout_ms)
            } else {
                open_post_entry_acm(&mut device, &config, &options, timeout_ms)
            }
        })();
        match setup {
            Ok(selection) => Ok(Self {
                device,
                selection,
                options,
                decoder: Decoder::new(LengthEndian::Big),
                pending: VecDeque::new(),
                closed: false,
            }),
            Err(error) => {
                device.close();
                Err(error)
            }
        }
    }

    pub fn timeout_ms(&self) -> u64 {
        option_timeout(self.options.timeout_ms, DEFAULT_TIMEOUT_MS)
    }

    pub fn response_timeout_ms(&self) -> u64 {
        option_timeout(
            self.options.response_timeout_ms,
            DEFAULT_RESPONSE_TIMEOUT_MS,
        )
    }

    pub fn transfer_timeout_ms(&self) -> u64 {
        option_timeout(
            self.options.transfer_timeout_ms,
            DEFAULT_TRANSFER_TIMEOUT_MS,
        )
    }

    /// Send one application payload on the host route.
    pub fn send(&mut self, payload: &[u8]) -> Result<()> {
        let wire = frame(HOST_ROUTE, payload, LengthEndian::Big)?;
        self.device
            .write(self.selection.bulk_out, &wire, self.timeout_ms())
    }

    /// Read the next device-route payload, discarding other routes.
    pub fn next_payload(&mut self, timeout_ms: u64) -> Result<Vec<u8>> {
        self.next_payload_optional(timeout_ms)?
            .ok_or_else(|| Error::failed("Symbian application response timeout"))
    }

    /// Read and decode the next application reply.
    pub fn next_reply(&mut self, timeout_ms: u64) -> Result<codec::DeviceReply> {
        let payload = self.next_payload(timeout_ms)?;
        codec::decode_device(&payload)
    }

    /// Initialise the PDTF direction: expect (or request) `mode`, then set the
    /// transfer identity and wait for its acknowledgement.
    pub fn initialize(&mut self, mode: u8, identity: &str) -> Result<()> {
        let response_timeout = self.response_timeout_ms();
        if !is_sharp_g4(&self.options)
            && matches!(
                self.options.protocol,
                Some(Protocol::G3) | Some(Protocol::G4)
            )
        {
            // Fujitsu G3/G4 send C1 01 00 when the application starts. Poll
            // briefly without treating a missing notification as fatal.
            let _ = self.poll_reply(response_timeout.min(2_000))?;
        }

        let observed = match self.poll_mode_info(1_000)? {
            Some(reply) => Some(reply),
            None => {
                self.send(&codec::mode_info())?;
                Some(self.wait_for(response_timeout, "mode-info", |reply| {
                    matches!(reply, codec::DeviceReply::ModeInfo { .. })
                })?)
            }
        };
        let observed_mode = match observed {
            Some(codec::DeviceReply::ModeInfo { mode }) => mode,
            _ => return Err(Error::failed("handset is in a different PDTF direction")),
        };
        if observed_mode != mode {
            return Err(Error::failed("handset is in a different PDTF direction"));
        }

        let max_id = max_id_length(&self.options);
        let identify = codec::set_transfer_id_max(identity, max_id)?;
        self.send(&identify)?;
        self.wait_for(response_timeout, "id-accepted", |reply| {
            matches!(reply, codec::DeviceReply::IdAccepted)
        })?;
        Ok(())
    }

    /// Send `C1 01 00` and wait for the handset's mode-change-zero reply.
    pub fn finish(&mut self) -> Result<()> {
        let response_timeout = self.response_timeout_ms();
        self.send(&codec::mode_change_zero())?;
        self.wait_for(response_timeout, "mode-change-zero", |reply| {
            matches!(reply, codec::DeviceReply::ModeChangeZero)
        })?;
        Ok(())
    }

    /// Send `C6 84` (reset for restore) and wait for `reset-accepted`.
    pub fn reset(&mut self) -> Result<()> {
        let transfer_timeout = self.transfer_timeout_ms();
        self.send(&codec::reset_for_restore())?;
        self.wait_for(transfer_timeout, "reset-accepted", |reply| {
            matches!(reply, codec::DeviceReply::ResetAccepted)
        })?;
        Ok(())
    }

    /// Download the selected records: send `C6 86`, write every `get-data`
    /// payload to `stream`, acknowledge each fragment and stop on `get-end`.
    pub fn backup<W: Write>(
        &mut self,
        selector: &[u8],
        selector_is_file: bool,
        stream: &mut W,
    ) -> Result<TransferStats> {
        let response_timeout = self.response_timeout_ms();
        let transfer_timeout = self.transfer_timeout_ms();
        self.send(&codec::get_request(!selector_is_file, 1, 0, selector)?)?;

        let deadline = Instant::now() + Duration::from_millis(transfer_timeout);
        let mut sequence = 0u32;
        let mut final_chunk = false;
        let mut bytes = 0u64;
        let mut digest = Sha256::new();
        loop {
            if Instant::now() >= deadline {
                return Err(Error::failed("Symbian Get total deadline exceeded"));
            }
            let remaining = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .max(1) as u64;
            let reply = self.next_reply(response_timeout.min(remaining))?;
            match reply {
                codec::DeviceReply::GetData {
                    sequence: received,
                    final_chunk: is_final,
                    data,
                } => {
                    if final_chunk || received != sequence + 1 {
                        return Err(Error::failed("Symbian Get sequence mismatch"));
                    }
                    stream.write_all(&data)?;
                    digest.update(&data);
                    bytes += data.len() as u64;
                    sequence += 1;
                    final_chunk = is_final;
                    self.send(&codec::get_ack(sequence, false))?;
                }
                codec::DeviceReply::GetEnd if final_chunk => break,
                other => {
                    return Err(Error::failed(format!(
                        "unexpected Symbian Get reply: {other:?}"
                    )));
                }
            }
        }
        Ok(TransferStats {
            bytes,
            fragments: sequence,
            sha256: hex::encode(digest.finalize()),
        })
    }

    /// Restore a stream: `C6 84`, `C6 87 80`, then 2038-byte `put-data` chunks
    /// acknowledged by `put-ack`, followed by `put-end`.
    pub fn restore<R: Read>(&mut self, stream: &mut R) -> Result<TransferStats> {
        let response_timeout = self.response_timeout_ms();
        let transfer_timeout = self.transfer_timeout_ms();
        self.reset()?;
        self.send(&codec::put_begin(1, 0))?;
        let initial = self.wait_for(response_timeout, "put-ack", |reply| {
            matches!(reply, codec::DeviceReply::PutAck { .. })
        })?;
        if initial != (codec::DeviceReply::PutAck { sequence: 0 }) {
            return Err(Error::failed("missing initial Put sequence-zero ACK"));
        }

        let deadline = Instant::now() + Duration::from_millis(transfer_timeout);
        let mut sequence = 0u32;
        let mut bytes = 0u64;
        let mut digest = Sha256::new();
        let mut lookahead: Option<u8> = None;
        loop {
            if Instant::now() >= deadline {
                return Err(Error::failed("Symbian Put total deadline exceeded"));
            }
            let mut chunk = Vec::with_capacity(codec::MAX_DATA);
            if let Some(byte) = lookahead.take() {
                chunk.push(byte);
            }
            while chunk.len() < codec::MAX_DATA {
                let mut buffer = vec![0u8; codec::MAX_DATA - chunk.len()];
                let read = stream.read(&mut buffer)?;
                if read == 0 {
                    break;
                }
                chunk.extend_from_slice(&buffer[..read]);
            }
            if chunk.is_empty() {
                break;
            }

            // One-byte lookahead tells us whether this is the final chunk.
            let mut probe = [0u8; 1];
            let read = stream.read(&mut probe)?;
            let final_chunk = read == 0;
            if read == 1 {
                lookahead = Some(probe[0]);
            }

            sequence += 1;
            bytes += chunk.len() as u64;
            digest.update(&chunk);
            self.send(&codec::put_data(sequence, &chunk, final_chunk)?)?;
            let reply = self.wait_for(response_timeout, "put-ack", |reply| {
                matches!(reply, codec::DeviceReply::PutAck { .. })
            })?;
            match reply {
                codec::DeviceReply::PutAck {
                    sequence: acknowledged,
                } if acknowledged == sequence => {}
                _ => return Err(Error::failed("Symbian Put ACK sequence mismatch")),
            }
            if final_chunk {
                break;
            }
        }
        self.wait_for(transfer_timeout, "put-end", |reply| {
            matches!(reply, codec::DeviceReply::PutEnd)
        })?;
        Ok(TransferStats {
            bytes,
            fragments: sequence,
            sha256: hex::encode(digest.finalize()),
        })
    }

    pub fn close(&mut self) {
        if !self.closed {
            self.device.close();
            self.closed = true;
        }
    }

    fn next_payload_optional(&mut self, timeout_ms: u64) -> Result<Option<Vec<u8>>> {
        let start = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        loop {
            if let Some(packet) = self.pending.pop_front() {
                if packet.route == DEVICE_ROUTE {
                    return Ok(Some(packet.payload));
                }
                continue;
            }
            let elapsed = start.elapsed();
            if elapsed >= deadline {
                return Ok(None);
            }
            let wait = deadline.saturating_sub(elapsed).as_millis().max(1).min(100) as u64;
            let raw = self.device.read(self.selection.bulk_in, 16_384, wait)?;
            self.pending.extend(self.decoder.feed(&raw));
            if !self.decoder.errors().is_empty() {
                let errors = self.decoder.take_errors();
                return Err(Error::failed(format!(
                    "malformed Symbian wire frame: {}",
                    errors.join(", ")
                )));
            }
        }
    }

    fn poll_reply(&mut self, timeout_ms: u64) -> Result<Option<codec::DeviceReply>> {
        match self.next_payload_optional(timeout_ms)? {
            Some(payload) => {
                if is_sharp_g4(&self.options) {
                    if let Some(message) = sharp_g4_ready_error(&payload) {
                        return Err(Error::failed(message));
                    }
                }
                let reply = codec::decode_device(&payload)?;
                if reply.is_error() {
                    return Err(Error::failed(format!(
                        "Symbian device rejected request: {reply:?}"
                    )));
                }
                Ok(Some(reply))
            }
            None => Ok(None),
        }
    }

    fn poll_mode_info(&mut self, timeout_ms: u64) -> Result<Option<codec::DeviceReply>> {
        let start = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        loop {
            let elapsed = start.elapsed();
            if elapsed >= deadline {
                return Ok(None);
            }
            let wait = deadline.saturating_sub(elapsed).as_millis().max(1) as u64;
            match self.poll_reply(wait)? {
                Some(reply @ codec::DeviceReply::ModeInfo { .. }) => return Ok(Some(reply)),
                Some(_) => continue,
                None => return Ok(None),
            }
        }
    }

    fn wait_for<F>(&mut self, timeout_ms: u64, label: &str, wanted: F) -> Result<codec::DeviceReply>
    where
        F: Fn(&codec::DeviceReply) -> bool,
    {
        let start = Instant::now();
        let deadline = Duration::from_millis(timeout_ms);
        loop {
            let elapsed = start.elapsed();
            if elapsed >= deadline {
                return Err(Error::failed(format!(
                    "Symbian expected reply not received: {label}"
                )));
            }
            let wait = deadline.saturating_sub(elapsed).as_millis().max(1) as u64;
            match self.poll_reply(wait)? {
                Some(reply) => {
                    if wanted(&reply) {
                        return Ok(reply);
                    }
                }
                None => {
                    return Err(Error::failed(format!(
                        "Symbian expected reply not received: {label}"
                    )));
                }
            }
        }
    }
}

impl Drop for PdtfSession {
    fn drop(&mut self) {
        self.close();
    }
}

fn option_timeout(value: u64, default: u64) -> u64 {
    if value == 0 { default } else { value }
}

/// Generic post-entry path: activate the ACM interface and set CDC lines.
fn open_post_entry_acm(
    device: &mut UsbDevice,
    config: &ConfigInfo,
    options: &PdtfOptions,
    timeout_ms: u64,
) -> Result<InterfaceSelection> {
    let mut selection = device.select_transport(config, options.interface, false, 0)?;
    let notify = notification_endpoint(config, selection.control)?;
    selection.notify = Some(notify);
    device.claim(&selection)?;
    drain(device, notify)?;
    device.control(0x41, 0x60, 1, selection.control as u16, &[], timeout_ms)?;
    ack(
        device,
        notify,
        selection.control,
        &[1],
        "activate-post-entry-acm",
        timeout_ms,
    )?;
    cdc_lines(device, selection.control, AT_BAUD, timeout_ms);
    Ok(selection)
}

/// Sharp G4 handshake (`Session.open` in `protocol/pdtf/symbian.py`): claim the
/// normal transport, prove the AT link, then re-activate MCPC mode C0.
fn open_sharp_g4(
    device: &mut UsbDevice,
    config: &ConfigInfo,
    options: &PdtfOptions,
    timeout_ms: u64,
) -> Result<InterfaceSelection> {
    let selection = device.select_transport(config, options.interface, true, 0)?;
    device.claim(&selection)?;
    negotiate(device, &selection, 0, 0xC0, true, true, timeout_ms)?;
    negotiate(device, &selection, 0, 1, false, false, timeout_ms)?;
    at_session(device, &selection, timeout_ms)?;
    negotiate(device, &selection, 0, 0xC0, true, true, timeout_ms)?;
    negotiate(device, &selection, 0, 0xC0, false, false, timeout_ms)?;
    Ok(selection)
}

/// `at_session` for the Sharp G4 pre-handshake: set CDC lines, write `AT\r` and
/// require an `OK` terminal within three seconds.
fn at_session(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    timeout_ms: u64,
) -> Result<()> {
    cdc_lines(device, selection.control, AT_BAUD, timeout_ms);
    device.write(selection.bulk_out, b"AT\r", timeout_ms)?;
    let deadline = Instant::now() + Duration::from_secs(SHARP_G4_AT_RESPONSE_SECS);
    let mut response = Vec::new();
    let mut terminal = None;
    while Instant::now() < deadline {
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .max(1)
            .min(100) as u64;
        response.extend_from_slice(&device.read(selection.bulk_in, 4096, remaining)?);
        if let Some(notify) = selection.notify {
            let _ = device.read(notify, 64, 20);
        }
        terminal = at_terminal(&response);
        if terminal.is_some() {
            break;
        }
    }
    match terminal {
        Some(AtTerminal::Ok) => Ok(()),
        Some(AtTerminal::Error) => Err(Error::failed("AT command 'AT': error")),
        None => Err(Error::failed("AT command 'AT': response timeout")),
    }
}

fn max_id_length(options: &PdtfOptions) -> usize {
    match options.protocol {
        Some(Protocol::G5) | None => 255,
        _ => codec::G3_MAX_ID,
    }
}

fn wait_for_device(options: &PdtfOptions) -> Result<DeviceInfo> {
    let wait_secs = if options.in_pdtf {
        0
    } else if options.entry_wait_secs == 0 {
        DEFAULT_ENTRY_WAIT_SECS
    } else {
        options.entry_wait_secs
    };
    let deadline = Instant::now() + Duration::from_secs(wait_secs);
    loop {
        let devices = UsbDevice::find_all(options.vid, options.pid)?;
        if devices.len() == 1 {
            return devices
                .into_iter()
                .next()
                .ok_or_else(|| Error::failed("expected one matching handset; found 0"));
        }
        if devices.len() > 1 {
            return Err(Error::failed(format!(
                "expected one matching handset; found {}",
                devices.len()
            )));
        }
        if Instant::now() >= deadline {
            return Err(Error::failed("expected one matching handset; found 0"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn notification_endpoint(config: &ConfigInfo, interface: u8) -> Result<u8> {
    let row = config
        .interfaces
        .iter()
        .find(|row| row.number == interface && row.alternate == 0)
        .ok_or_else(|| Error::failed("selected interface has no alternate 0"))?;
    let endpoints: Vec<u8> = row
        .endpoints
        .iter()
        .filter(|endpoint| endpoint.transfer_type == 3 && (endpoint.address & 0x80) != 0)
        .map(|endpoint| endpoint.address)
        .collect();
    if endpoints.len() != 1 {
        return Err(Error::failed(
            "interface lacks a unique notification endpoint",
        ));
    }
    Ok(endpoints[0])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(vendor: Option<Vendor>, protocol: Option<Protocol>) -> PdtfOptions {
        PdtfOptions {
            vendor,
            protocol,
            ..PdtfOptions::default()
        }
    }

    #[test]
    fn sharp_g4_needs_sharp_vendor_and_g4() {
        assert!(is_sharp_g4(&options(
            Some(Vendor::Sharp),
            Some(Protocol::G4)
        )));
        assert!(!is_sharp_g4(&options(
            Some(Vendor::Fujitsu),
            Some(Protocol::G4)
        )));
        assert!(!is_sharp_g4(&options(None, Some(Protocol::G4))));
        assert!(!is_sharp_g4(&options(
            Some(Vendor::Sharp),
            Some(Protocol::G5)
        )));
        assert!(!is_sharp_g4(&options(Some(Vendor::Sharp), None)));
    }

    #[test]
    fn sharp_g4_modeinfo_error_text() {
        assert_eq!(
            sharp_g4_ready_error(b"\xc6\x81ERR").as_deref(),
            Some("SH-08C Maker answered ModeInfo with ERR; PDTF application is not ready")
        );
        assert_eq!(
            sharp_g4_ready_error(b"\xc6\x81 NG > \r\n").as_deref(),
            Some("SH-08C Maker answered ModeInfo with NG >; PDTF application is not ready")
        );
        assert!(sharp_g4_ready_error(b"\xc6\x81NG").is_some());
    }

    #[test]
    fn sharp_g4_modeinfo_error_ignores_other_payloads() {
        assert!(sharp_g4_ready_error(b"\xc6\x81\x00").is_none());
        assert!(sharp_g4_ready_error(b"\xc6\x81READY").is_none());
        assert!(sharp_g4_ready_error(b"\xc6\x82NG").is_none());
        assert!(sharp_g4_ready_error(b"\xc6").is_none());
        assert!(sharp_g4_ready_error(b"").is_none());
    }
}
