//! Sharp normal-mode C0 entry / handoff helpers.
//!
//! `enter` mirrors the `enter` action of `protocol/shtestmode/entry.py`:
//! negotiate the normal MCPC link (optionally with an AT preflight), write one
//! TLPC or SHTESTMODE request, optionally switch the handset to PDTF, and watch
//! for USB re-enumeration.

use std::time::{Duration, Instant};

use crate::error::{Error, Result, ResultExt};
use crate::protocol::Protocol;
use crate::protocol::mcpc::{Decoder, HOST_ROUTE, LengthEndian, NORMAL_ROUTE, frame};
use crate::usb::{InterfaceSelection, UsbDevice};

use super::{AtTerminal, DEFAULT_LOCAL_FIELD, at_terminal, cdc_lines, local_frame, negotiate};

pub const TLPC_STATUS: u8 = 0x10;
pub const TLPC_EXPORT: u8 = 0x20;
pub const TLPC_IMPORT: u8 = 0x30;

const DEFAULT_ENTRY_TIMEOUT_MS: u64 = 3000;
const DEFAULT_LISTEN_SECS: u64 = 45;
const AT_BAUD: u32 = 115_200;

#[derive(Clone, Debug, Default)]
pub struct EntryOptions {
    pub vid: u16,
    pub pid: u16,
    pub timeout_ms: u64,
    pub listen_secs: u64,
    pub request: Option<String>,
    pub fresh_session: bool,
    pub preflight_at: Option<String>,
    pub switch_after_secs: Option<u64>,
    /// Explicit PDTF mode-switch selector (`1`, `4` or `0x81`). The default is
    /// `1` for export and `4` for import.
    pub switch_selector: Option<u8>,
    /// Switch only after the preparation reply (`28 A0` / `38 C0`), never on
    /// the delay.
    pub require_preparation: bool,
    /// Drain stale bulk data and require a fresh `18 00` TLPC status reply
    /// before the export switch (upstream `--preflight-status`).
    pub preflight_status: bool,
    /// `true` selects the little-endian normal-mode length encoding; `false`
    /// keeps the big-endian default used by the Python tool.
    pub normal_endian: bool,
}

fn timeout_of(options: &EntryOptions) -> u64 {
    if options.timeout_ms == 0 {
        DEFAULT_ENTRY_TIMEOUT_MS
    } else {
        options.timeout_ms
    }
}

fn length_endian(options: &EntryOptions) -> LengthEndian {
    if options.normal_endian {
        LengthEndian::Little
    } else {
        LengthEndian::Big
    }
}

/// `pdtf_switch_wire(args)`: the `C1 01 <selector>` switch, defaulting to
/// selector `1` for export and `4` for import.
pub(crate) fn pdtf_switch_wire(
    request: Option<u8>,
    switch_selector: Option<u8>,
) -> Result<Vec<u8>> {
    let selector = switch_selector.unwrap_or(match request {
        Some(TLPC_EXPORT) => 1,
        _ => 4,
    });
    frame(HOST_ROUTE, &[0xC1, 0x01, selector], LengthEndian::Big)
}

/// Open the normal-mode device, select interface 0 and claim its interfaces,
/// without touching the MCPC link state.
fn open_claimed_normal(vid: u16, pid: u16) -> Result<(UsbDevice, InterfaceSelection)> {
    let devices = UsbDevice::find_all(vid, pid)?;
    if devices.len() != 1 {
        return Err(Error::failed(
            "Sharp normal-mode entry requires exactly one matching USB device",
        ));
    }
    let mut device = UsbDevice::open(&devices[0])?;
    let result = (|| {
        let config = device.configure(Some(1))?;
        let selection = device.select_transport(&config, 0, true, 0)?;
        device.claim(&selection)?;
        Ok(selection)
    })();
    match result {
        Ok(selection) => Ok((device, selection)),
        Err(error) => {
            device.close();
            Err(error)
        }
    }
}

/// Open the device, activate the normal C0 MCPC link and return the claimed
/// transport (the Rust equivalent of `activate_normal_c0`).
pub fn open_normal_c0(
    vid: u16,
    pid: u16,
    timeout_ms: u64,
) -> Result<(UsbDevice, InterfaceSelection)> {
    open_normal_c0_for(vid, pid, timeout_ms, None)
}

/// Protocol-aware `open_normal_c0`: G4 performs the mode-1 AT preflight before
/// activating C0, matching upstream `activate_normal_c0(at_timeout=...)`.
pub fn open_normal_c0_for(
    vid: u16,
    pid: u16,
    timeout_ms: u64,
    protocol: Option<Protocol>,
) -> Result<(UsbDevice, InterfaceSelection)> {
    let (mut device, selection) = open_claimed_normal(vid, pid)?;
    let result = (|| {
        if protocol == Some(Protocol::G4) {
            // Mirror Python `activate_normal_c0(at_timeout=...)`: the cleanup
            // steps activate mode 0 (not mode 1), then the G4 AT session runs,
            // then the link is cleaned up and mode C0 is activated.
            negotiate(&mut device, &selection, 0, 0, true, true, timeout_ms)?;
            negotiate(&mut device, &selection, 0, 1, false, false, timeout_ms)?;
            cdc_lines(&mut device, selection.control, AT_BAUD, timeout_ms);
            at_handshake(&mut device, &selection, timeout_ms)?;
            negotiate(&mut device, &selection, 0, 0, true, true, timeout_ms)?;
            return negotiate(&mut device, &selection, 0, 0xC0, false, false, timeout_ms);
        }
        negotiate(&mut device, &selection, 0, 0xC0, true, true, timeout_ms)?;
        negotiate(&mut device, &selection, 0, 0xC0, false, false, timeout_ms)
    })();
    match result {
        Ok(()) => Ok((device, selection)),
        Err(error) => {
            device.close();
            Err(error)
        }
    }
}

/// `sharp maker` entry: write the SHTESTMODE `C1 01 01` request and confirm USB
/// re-enumeration.
pub fn enter(options: EntryOptions) -> Result<()> {
    let timeout_ms = timeout_of(&options);
    let listen_secs = if options.listen_secs == 0 {
        DEFAULT_LISTEN_SECS
    } else {
        options.listen_secs
    };
    let request = options
        .request
        .as_deref()
        .map(|value| value.to_ascii_lowercase());
    let request = match request.as_deref() {
        None | Some("maker") => None,
        Some("status") => Some(TLPC_STATUS),
        Some("export") => Some(TLPC_EXPORT),
        Some("import") => Some(TLPC_IMPORT),
        Some(other) => {
            return Err(Error::usage(format!(
                "invalid entry request {other:?}; expected status, export or import"
            )));
        }
    };
    if options.switch_after_secs.is_some() && request.is_none() {
        return Err(Error::usage(
            "PDTF switching requires the export or import request",
        ));
    }
    if options.switch_after_secs.is_some() && request == Some(TLPC_STATUS) {
        return Err(Error::usage(
            "PDTF switching is not available for the status request",
        ));
    }
    if let Some(selector) = options.switch_selector {
        if !matches!(selector, 1 | 4 | 0x81) {
            return Err(Error::usage("mode-switch selector must be 1, 4 or 0x81"));
        }
    }
    let switches = matches!(request, Some(TLPC_EXPORT) | Some(TLPC_IMPORT));
    if options.switch_selector.is_some() && !switches {
        return Err(Error::usage(
            "the PDTF mode-switch selector requires the export or import request",
        ));
    }
    if options.require_preparation {
        if !switches {
            return Err(Error::usage(
                "requiring the preparation reply requires the export or import request",
            ));
        }
        if options.switch_after_secs.is_some() {
            return Err(Error::usage(
                "require-preparation cannot be combined with switch-after-seconds",
            ));
        }
    }
    if let Some(delay) = options.switch_after_secs {
        if listen_secs <= delay {
            return Err(Error::usage(
                "listen-seconds must exceed switch-after-seconds",
            ));
        }
    }

    let (mut device, selection) = open_claimed_normal(options.vid, options.pid)?;
    let outcome = run_entry(
        &mut device,
        &selection,
        &options,
        request,
        timeout_ms,
        listen_secs,
    );
    device.close();
    outcome
}

fn run_entry(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    options: &EntryOptions,
    request: Option<u8>,
    timeout_ms: u64,
    listen_secs: u64,
) -> Result<()> {
    if options.preflight_at.is_some() {
        negotiate(device, selection, 0, 1, true, true, timeout_ms)?;
        negotiate(device, selection, 0, 1, false, false, timeout_ms)?;
        cdc_lines(device, selection.control, AT_BAUD, timeout_ms);
        at_handshake(device, selection, timeout_ms)?;
    }
    // SHTESTMODE entry (`C1 01 01`) and `--fresh-session` both start from a
    // deactivated link, matching `activate_normal_c0`.
    if options.fresh_session || request.is_none() {
        negotiate(device, selection, 0, 0xC0, true, true, timeout_ms)?;
    }
    negotiate(device, selection, 0, 0xC0, false, false, timeout_ms)?;

    if options.preflight_status {
        preflight_status(device, selection, options, timeout_ms)?;
    }

    let (wire, expects_reenumeration) = match request {
        None => (
            frame(HOST_ROUTE, &[0xC1, 0x01, 0x01], LengthEndian::Big)?,
            true,
        ),
        Some(tlpc) => (
            frame(NORMAL_ROUTE, &[tlpc], length_endian(options))?,
            tlpc != TLPC_STATUS,
        ),
    };
    device.write(selection.bulk_out, &wire, timeout_ms)?;

    // A PDTF switch (`C1 01 <selector>`) is sent after the delay or as soon as
    // the preparation reply (`28 A0` / `38 C0`) arrives. With
    // `require_preparation` the delay path is disabled.
    let switch_wire = if matches!(request, Some(TLPC_EXPORT) | Some(TLPC_IMPORT)) {
        Some(pdtf_switch_wire(request, options.switch_selector)?)
    } else {
        None
    };
    let mut switched = switch_wire.is_none();
    let switch_deadline = if options.require_preparation {
        None
    } else {
        options.switch_after_secs.map(Duration::from_secs)
    };

    let start = Instant::now();
    let listen_deadline = Duration::from_secs(listen_secs);
    let mut next_inventory = start.elapsed();
    let mut disappeared = false;
    let mut reappeared = false;
    let mut decoder = crate::protocol::mcpc::Decoder::new(LengthEndian::Big);

    while start.elapsed() < listen_deadline {
        match device.read(selection.bulk_in, 16_384, 100) {
            Ok(chunk) => {
                for packet in decoder.feed(&chunk) {
                    if !switched
                        && packet.route == NORMAL_ROUTE
                        && matches!(packet.payload.as_slice(), [0x28, 0xA0] | [0x38, 0xC0])
                    {
                        switched = true;
                    }
                }
            }
            Err(error) => {
                // The handset drops the bulk interface while re-enumerating.
                if !switched {
                    return Err(error);
                }
            }
        }

        if !switched {
            if switch_deadline.is_some_and(|delay| start.elapsed() >= delay) {
                switched = true;
            }
        }
        if switched {
            if let Some(wire) = &switch_wire {
                if let Err(error) = device.write(selection.bulk_out, wire, timeout_ms) {
                    // A write failure right after the switch means the handset
                    // has already left the normal-mode link.
                    let _ = error;
                }
                // Only one PDTF switch is ever written.
                return await_reenumeration(
                    options,
                    selection.bulk_in,
                    listen_secs,
                    start,
                    &mut decoder,
                    &mut disappeared,
                    &mut reappeared,
                    device,
                );
            }
        }

        if start.elapsed() >= next_inventory {
            watch_inventory(options, &mut disappeared, &mut reappeared);
            next_inventory = start.elapsed() + Duration::from_secs(1);
            if expects_reenumeration && reappeared {
                return Ok(());
            }
        }
    }

    if expects_reenumeration && !reappeared {
        return Err(Error::failed(
            "USB re-enumeration was not observed during the entry listen window",
        ));
    }
    Ok(())
}

/// Wait for the post-switch USB disappearance/reappearance pair.
#[allow(clippy::too_many_arguments)]
fn await_reenumeration(
    options: &EntryOptions,
    bulk_in: u8,
    listen_secs: u64,
    started: Instant,
    decoder: &mut crate::protocol::mcpc::Decoder,
    disappeared: &mut bool,
    reappeared: &mut bool,
    device: &mut UsbDevice,
) -> Result<()> {
    let deadline = Duration::from_secs(listen_secs);
    let mut next_inventory = started.elapsed();
    // The device handle is expected to disappear; keep reading best-effort so
    // any final frames are consumed.
    while started.elapsed() < deadline {
        if let Ok(chunk) = device.read(bulk_in, 16_384, 100) {
            let _ = decoder.feed(&chunk);
        }
        if started.elapsed() >= next_inventory {
            watch_inventory(options, disappeared, reappeared);
            next_inventory = started.elapsed() + Duration::from_secs(1);
            if *reappeared {
                return Ok(());
            }
        }
    }
    Err(Error::failed(
        "PDTF switch was written but USB re-enumeration was not confirmed",
    ))
}

/// Best-effort inventory check; enumeration errors while the handset is
/// rebooting are treated as "not observed this second".
fn watch_inventory(options: &EntryOptions, disappeared: &mut bool, reappeared: &mut bool) {
    let devices = match UsbDevice::find_all(options.vid, options.pid) {
        Ok(devices) => devices,
        Err(_) => return,
    };
    let present = devices
        .iter()
        .any(|device| device.vid == options.vid && device.pid == options.pid);
    if !present {
        *disappeared = true;
    } else if *disappeared {
        *reappeared = true;
    }
}

/// G4 normal-mode probe: send `F194`, then acknowledge a Sharp mode-control
/// indication on route `012002` by replying on route `200102` with
/// `[body[0], 0x81, body[2..]]` (mirrors `entry.py`'s `mode_control_reply`).
///
/// SH-07B answers the F194 probe with `012002 / 38 80` instead of a local
/// reply; without this acknowledgement the subsequent `C1 01 01` entry request
/// is ignored and the handset stays in normal mode.
pub fn g4_ack_mode_control(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    timeout_ms: u64,
) -> Result<()> {
    // Clear any control/AT notifications queued on the interrupt endpoint;
    // the reference `at_session` drains `notify` after every bulk read.
    if let Some(notify) = selection.notify {
        let _ = device.drain(notify);
    }
    // The handset needs a moment after the C0 activation before it answers a
    // local request (the G4 client paces requests by one second).
    std::thread::sleep(Duration::from_millis(1_000));
    let inner = local_frame(b"F194\r", DEFAULT_LOCAL_FIELD)?;
    // `local_frame` builds the inner `FC 56 42` frame. On the G4 wire the local
    // body (from offset 5) is wrapped in the MCPC `UVB` frame, matching the
    // Python `G4Client.request` path.
    let body = inner
        .get(5..)
        .ok_or_else(|| Error::failed("malformed F194 local frame"))?;
    let wire = frame(HOST_ROUTE, body, LengthEndian::Big)?;
    device.write(selection.bulk_out, &wire, timeout_ms)?;
    let mut decoder = Decoder::new(LengthEndian::Big);
    let start = Instant::now();
    let deadline = Duration::from_millis(1_000);
    while start.elapsed() < deadline {
        let chunk = device.read(selection.bulk_in, 16_384, 100)?;
        for packet in decoder.feed(&chunk) {
            if packet.route == [0x01, 0x20, 0x02] && packet.payload.len() >= 2 {
                let mut reply = vec![packet.payload[0], 0x81];
                reply.extend_from_slice(&packet.payload[2..]);
                let reply_wire = frame([0x20, 0x01, 0x02], &reply, LengthEndian::Big)?;
                device.write(selection.bulk_out, &reply_wire, timeout_ms)?;
                return Ok(());
            }
        }
    }
    Ok(())
}

/// Drain stale bulk data, send the TLPC status request and require a fresh
/// `18 00` reply (upstream `preflight_status`).
fn preflight_status(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    options: &EntryOptions,
    timeout_ms: u64,
) -> Result<()> {
    device.drain(selection.bulk_in)?;
    let wire = frame(NORMAL_ROUTE, &[TLPC_STATUS], length_endian(options))?;
    device.write(selection.bulk_out, &wire, timeout_ms)?;
    let mut decoder = Decoder::new(length_endian(options));
    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    while start.elapsed() < deadline {
        let chunk = device.read(selection.bulk_in, 16_384, 100)?;
        for packet in decoder.feed(&chunk) {
            if packet.route == [0xFE, 0xFF, 0x6D]
                && packet.payload.len() == 2
                && packet.payload[0] == 0x18
            {
                if packet.payload != [0x18, 0x00] {
                    return Err(Error::failed(format!(
                        "preflight status differs from observed standby 1800: {}",
                        hex::encode(&packet.payload)
                    )));
                }
                return Ok(());
            }
        }
    }
    Err(Error::failed("preflight TLPC status reply timeout"))
}

fn at_handshake(
    device: &mut UsbDevice,
    selection: &InterfaceSelection,
    timeout_ms: u64,
) -> Result<()> {
    device
        .write(selection.bulk_out, b"AT\r", timeout_ms)
        .ctx("writing the AT readiness probe")?;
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
        if at_terminal(&raw) == Some(AtTerminal::Error) {
            break;
        }
    }
    Err(Error::failed("Could not connect to the handset"))
}

/// `sharp fjmaker`: normal C0, then `FF FE 6C / 83 01`, wait 8 seconds and
/// write `C1 01 82` to request Maker Command.
pub fn enter_fjmaker(options: EntryOptions) -> Result<()> {
    let timeout_ms = timeout_of(&options);
    let (mut device, selection) = open_normal_c0(options.vid, options.pid, timeout_ms)?;
    let outcome = (|| {
        let preparation = frame([0xFF, 0xFE, 0x6C], &[0x83, 0x01], LengthEndian::Big)?;
        device
            .write(selection.bulk_out, &preparation, timeout_ms)
            .ctx("writing the FJMaker preparation frame")?;
        std::thread::sleep(Duration::from_secs(8));
        let switch = frame(HOST_ROUTE, &[0xC1, 0x01, 0x82], LengthEndian::Big)?;
        device
            .write(selection.bulk_out, &switch, timeout_ms)
            .ctx("writing the FJMaker mode-switch frame")?;
        Ok(())
    })();
    device.close();
    outcome
}

/// `sharp shedl`: normal C0, then the `55 00 42 / 01` downloader request.
pub fn enter_shedl(options: EntryOptions) -> Result<()> {
    let timeout_ms = timeout_of(&options);
    let (mut device, selection) = open_normal_c0(options.vid, options.pid, timeout_ms)?;
    let outcome = (|| {
        let wire = frame([0x55, 0x00, 0x42], &[0x01], LengthEndian::Big)?;
        device
            .write(selection.bulk_out, &wire, timeout_ms)
            .ctx("writing the SHEDL request")?;
        Ok(())
    })();
    device.close();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdtf_switch_wire_defaults_and_override() {
        let export = pdtf_switch_wire(Some(TLPC_EXPORT), None).unwrap();
        assert_eq!(hex::encode_upper(&export), "FF5556420003C10101FE");
        let import = pdtf_switch_wire(Some(TLPC_IMPORT), None).unwrap();
        assert_eq!(hex::encode_upper(&import), "FF5556420003C10104FE");
        let selected = pdtf_switch_wire(Some(TLPC_EXPORT), Some(0x81)).unwrap();
        assert_eq!(hex::encode_upper(&selected), "FF5556420003C10181FE");
    }

    #[test]
    fn entry_options_default_to_no_selector_and_no_preparation() {
        let options = EntryOptions::default();
        assert!(options.switch_selector.is_none());
        assert!(!options.require_preparation);
    }
}
