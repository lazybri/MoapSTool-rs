//! `sharp maker`: enter SHTESTMODE (or reuse it) and prepare the Maker session.
//!
//! Mirrors `function/sharp_maker.py:prepare_with_entry`. The normal-mode USB
//! device is switched with `C1 01 81` for G5 (G4 uses mode `01`); the code then
//! polls for a device exposing the SHTESTMODE interfaces (0 and 1 with bulk OUT
//! 0x01 and bulk IN 0x82) and runs the `F194`/`F184` handshake.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::mcpc::{HOST_ROUTE, LengthEndian, frame};
use crate::protocol::shtestmode::entry;
use crate::protocol::shtestmode::has_shtest_layout;
use crate::protocol::shtestmode::serial;
use crate::usb::{DeviceInfo, UsbDevice};

use super::{
    DEFAULT_BAUD, Session, create_new_dir, default_capture_dir, positive_seconds, save_report,
    seconds_to_ms, sharp_options,
};

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id of the normal-mode device
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// Sharp protocol profile
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: Protocol,
    /// PID after entry (defaults to --pid)
    #[arg(long, value_parser = parse_usb_id)]
    pub test_pid: Option<UsbId>,
    /// USB I/O timeout in seconds
    #[arg(long, default_value_t = 4.0)]
    pub timeout: f64,
    /// USB re-enumeration timeout in seconds
    #[arg(long, default_value_t = 90.0)]
    pub entry_timeout: f64,
    /// New directory for the entry capture
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
    /// Sharp Maker serial port
    #[arg(long)]
    pub serial_port: Option<String>,
    /// Serial baud rate
    #[arg(long, default_value_t = DEFAULT_BAUD)]
    pub baud: u32,
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    positive_seconds(args.timeout, "timeout")?;
    positive_seconds(args.entry_timeout, "entry-timeout")?;
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    let timeout_ms = seconds_to_ms(args.timeout);
    let entry_timeout = Duration::from_secs_f64(args.entry_timeout);
    let vid = args.vid.value();
    let pid = args.pid.value();
    let target_pid = args.test_pid.map(UsbId::value).unwrap_or(pid);

    // An implicit capture directory is only created when `-savelog` is on;
    // otherwise the session works in a temporary directory, matching the
    // reference CLI.
    let (output, _temporary) = match args.output.clone() {
        Some(path) => (path, None),
        None if crate::cli::output::logging_enabled() => (default_capture_dir("sharp-maker"), None),
        None => {
            let directory = tempfile::Builder::new()
                .prefix("moapstool-maker-")
                .tempdir()?;
            (directory.path().join("session"), Some(directory))
        }
    };
    create_new_dir(&output)?;

    let protocol_name = args.protocol.as_str().to_string();
    let summary = if serial::uses_serial(args.serial_port.as_deref()) {
        serial_maker(
            vid,
            pid,
            target_pid,
            args.protocol,
            &output,
            timeout_ms,
            entry_timeout,
            args.serial_port.clone(),
            args.baud,
        )?
    } else {
        usb_maker(
            vid,
            pid,
            target_pid,
            args.protocol,
            args.verbose,
            &output,
            timeout_ms,
            entry_timeout,
        )?
    };

    save_report(&output.join("session.log"), &summary)?;
    let mut message = format!("Sharp Maker ready ({protocol_name}).");
    if args.output.is_some() || crate::cli::output::logging_enabled() {
        message.push_str(&format!(" Capture: {}", output.display()));
    }
    crate::cli::output::ok(message);
    Ok(())
}

/// `has_shtest_layout(dev)` with USB errors treated as "not ready".
fn probe_layout(info: &DeviceInfo) -> bool {
    let Ok(mut device) = UsbDevice::open(info) else {
        return false;
    };
    let layout = device
        .configure(None)
        .map(|config| has_shtest_layout(&config))
        .unwrap_or(false);
    device.close();
    layout
}

/// SHTESTMODE entry mode byte: G4 uses mode `1`, G5 uses `0x81`.
fn entry_mode(protocol: Protocol) -> u8 {
    if protocol == Protocol::G4 { 0x01 } else { 0x81 }
}

/// Write the SHTESTMODE entry request over normal-mode C0.
///
/// G5 uses `C1 01 81`; G4 uses `C1 01 01` (mode 1) and leaves the AT/C0
/// preflight to the protocol-aware entry helper.
///
/// The write failure is returned for the caller to record; the Python reference
/// still waits for re-enumeration after a USB write error.
fn write_maker_request(
    vid: u16,
    pid: u16,
    protocol: Protocol,
    timeout_ms: u64,
    artifact_dir: Option<&Path>,
) -> Result<std::result::Result<(), String>> {
    let mode = entry_mode(protocol);
    let wire = frame(HOST_ROUTE, &[0xC1, 0x01, mode], LengthEndian::Big)?;
    if let Some(dir) = artifact_dir {
        std::fs::create_dir_all(dir)?;
        std::fs::write(dir.join(format!("c101{mode:02x}-request.bin")), &wire)?;
    }
    let (mut device, selection) = entry::open_normal_c0_for(vid, pid, timeout_ms, Some(protocol))?;
    if protocol == Protocol::G4 {
        entry::g4_ack_mode_control(&mut device, &selection, timeout_ms)?;
    }
    let outcome = device.write(selection.bulk_out, &wire, timeout_ms);
    device.close();
    match outcome {
        Ok(()) => Ok(Ok(())),
        Err(error) => Ok(Err(error.to_string())),
    }
}

#[allow(clippy::too_many_arguments)]
fn usb_maker(
    vid: u16,
    pid: u16,
    target_pid: u16,
    protocol: Protocol,
    verbose: bool,
    output: &Path,
    timeout_ms: u64,
    entry_timeout: Duration,
) -> Result<serde_json::Value> {
    let mut summary = serde_json::json!({
        "entry_needed": false,
        "prepared": false,
    });

    let mut devices = UsbDevice::find_all(vid, pid)?;
    let mut using_test_fallback = false;
    if devices.is_empty() && target_pid != pid {
        using_test_fallback = true;
        devices = UsbDevice::find_all(vid, target_pid)?;
    }
    if devices.len() > 1 {
        return Err(Error::failed("multiple matching USB devices detected"));
    }
    if devices.is_empty() {
        return Err(Error::failed(
            "Sharp Maker entry requires exactly one matching VID/PID device",
        ));
    }
    let device_info = devices.remove(0);

    // SH-07B (and similar older G4 handsets) answer the local F194 probe with
    // OK without re-enumerating into the SHTESTMODE layout. In that state the
    // G4 client is already usable, so try a direct session before forcing an
    // entry request and waiting for a layout that will never appear.
    if protocol == Protocol::G4 {
        let options = sharp_options(
            vid,
            device_info.pid,
            protocol,
            None,
            DEFAULT_BAUD,
            timeout_ms,
        );
        if let Ok(mut session) = Session::connect(Protocol::G4, options) {
            let log_path = crate::cli::output::logging_enabled().then(|| output.join("events.log"));
            session.set_trace(verbose, log_path.clone());
            if let Some(path) = &log_path {
                crate::cli::output::ok(format!("Log: {}", path.display()));
            }
            let prepared = session.prepare_session().unwrap_or(false);
            if prepared {
                summary["prepared"] = serde_json::json!(true);
                if let Some(text) = session.version_text() {
                    crate::cli::output::ok(format!("Sharp G4 Maker version: {text}"));
                }
                session.close();
                return Ok(summary);
            }
            session.close();
        }
    }

    let has_layout = probe_layout(&device_info);
    let client_pid = if !has_layout {
        if using_test_fallback {
            return Err(Error::failed("test PID device lacks SHTESTMODE interfaces"));
        }
        summary["entry_needed"] = serde_json::json!(true);
        let entry_dir = output.join("entry");
        create_new_dir(&entry_dir)?;
        let entry_result = serde_json::json!({
            "normal_vid": format!("0x{:x}", vid),
            "normal_pid": format!("0x{:x}", pid),
            "target_vid": format!("0x{:x}", vid),
            "target_pid": format!("0x{:x}", target_pid),
            "write_attempted": true,
            "request_written": false,
            "target_seen": false,
            "complete": false,
        });
        let write = write_maker_request(vid, pid, protocol, timeout_ms, Some(&entry_dir));
        let mut entry_result = entry_result;
        match write {
            Ok(Ok(())) => entry_result["request_written"] = serde_json::json!(true),
            Ok(Err(message)) => entry_result["write_usb_error"] = serde_json::json!(message),
            Err(error) => {
                let _ = save_report(&entry_dir.join("result.log"), &entry_result);
                return Err(error);
            }
        }
        let poll = poll_shtestmode(vid, target_pid, entry_timeout);
        match poll {
            Ok(()) => {
                entry_result["target_seen"] = serde_json::json!(true);
                entry_result["complete"] = serde_json::json!(true);
                save_report(&entry_dir.join("result.log"), &entry_result)?;
            }
            Err(error) => {
                entry_result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
                let _ = save_report(&entry_dir.join("result.log"), &entry_result);
                return Err(error);
            }
        }
        target_pid
    } else {
        // Python uses the actual device PID when --test-pid is supplied but the
        // device already exposes SHTESTMODE interfaces.
        device_info.pid
    };

    summary["test_pid"] = serde_json::json!(format!("0x{client_pid:x}"));
    let mut session = Session::connect(
        protocol,
        sharp_options(vid, client_pid, protocol, None, DEFAULT_BAUD, timeout_ms),
    )?;
    let prepared = session.prepare_session()?;
    if prepared {
        print_g4_maker_version(&mut session, protocol);
    }
    session.close();
    summary["prepared"] = serde_json::json!(prepared);
    if !prepared {
        return Err(Error::failed(
            "Sharp Maker session preparation was not confirmed",
        ));
    }
    Ok(summary)
}

/// Print the G4 Maker version text captured by `prepare_session`.
fn print_g4_maker_version(session: &mut Session, protocol: Protocol) {
    if protocol != Protocol::G4 {
        return;
    }
    if let Some(text) = session.version_text() {
        if !text.is_empty() {
            crate::cli::output::ok(format!(
                "Sharp G4 Maker version: {}",
                text.replace('\r', " / ")
            ));
        }
    }
}

/// Poll for a matching device exposing SHTESTMODE interfaces.
fn poll_shtestmode(vid: u16, pid: u16, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        let devices = match UsbDevice::find_all(vid, pid) {
            Ok(devices) => devices,
            Err(_) => Vec::new(),
        };
        if devices.len() > 1 {
            return Err(Error::failed("multiple matching USB devices detected"));
        }
        if let Some(info) = devices.first() {
            if probe_layout(info) {
                return Ok(());
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::failed(
                "SHTESTMODE entry timed out: no matching device with supported test interfaces appeared",
            ));
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(250)));
    }
}

#[allow(clippy::too_many_arguments)]
fn serial_maker(
    vid: u16,
    pid: u16,
    target_pid: u16,
    protocol: Protocol,
    output: &Path,
    timeout_ms: u64,
    entry_timeout: Duration,
    serial_port: Option<String>,
    baud: u32,
) -> Result<serde_json::Value> {
    let mut summary = serde_json::json!({
        "entry_needed": false,
        "prepared": false,
        "transport": "serial",
        "test_pid": format!("0x{target_pid:x}"),
    });

    let existing = serial::matching_ports(vid, target_pid).unwrap_or_default();
    if !existing.is_empty() {
        let mut session = Session::connect(
            protocol,
            sharp_options(
                vid,
                target_pid,
                protocol,
                serial_port.clone(),
                baud,
                timeout_ms,
            ),
        )?;
        let prepared = session.prepare_session().unwrap_or(false);
        if prepared {
            print_g4_maker_version(&mut session, protocol);
        }
        session.close();
        if prepared {
            summary["serial_port"] = serde_json::json!(existing[0].device.clone());
            summary["prepared"] = serde_json::json!(true);
            return Ok(summary);
        }
        if target_pid != pid {
            return Err(Error::failed(
                "existing test PID serial port did not confirm Maker",
            ));
        }
    }

    // No usable serial port: switch the normal-mode USB device.
    let devices = UsbDevice::find_all(vid, pid)?;
    if devices.len() > 1 {
        return Err(Error::failed(
            "Sharp normal-mode entry requires exactly one matching USB device",
        ));
    }
    if devices.is_empty() {
        return Err(Error::failed(
            "Sharp normal-mode entry requires exactly one matching USB device",
        ));
    }
    summary["entry_needed"] = serde_json::json!(true);
    let entry_dir = output.join("entry");
    create_new_dir(&entry_dir)?;
    let mut entry_result = serde_json::json!({
        "normal_vid": format!("0x{:x}", vid),
        "normal_pid": format!("0x{:x}", pid),
        "target_vid": format!("0x{:x}", vid),
        "target_pid": format!("0x{:x}", target_pid),
        "write_attempted": true,
        "request_written": false,
        "complete": false,
    });
    match write_maker_request(vid, pid, protocol, timeout_ms, Some(&entry_dir)) {
        Ok(Ok(())) => entry_result["request_written"] = serde_json::json!(true),
        Ok(Err(message)) => entry_result["write_usb_error"] = serde_json::json!(message),
        Err(error) => {
            let _ = save_report(&entry_dir.join("result.log"), &entry_result);
            return Err(error);
        }
    }

    let deadline = Instant::now() + entry_timeout;
    let port = loop {
        if let Ok(ports) = serial::matching_ports(vid, target_pid) {
            if let Some(port) = ports.into_iter().next() {
                break port;
            }
        }
        let now = Instant::now();
        if now >= deadline {
            entry_result["error"] = serde_json::json!("RuntimeError: Maker serial entry timed out");
            let _ = save_report(&entry_dir.join("result.log"), &entry_result);
            return Err(Error::failed("Maker serial entry timed out"));
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(250)),
        );
    };
    entry_result["target_seen"] = serde_json::json!(true);
    entry_result["complete"] = serde_json::json!(true);
    entry_result["serial_port"] = serde_json::json!(port.device.clone());
    save_report(&entry_dir.join("result.log"), &entry_result)?;

    let mut session = Session::connect(
        protocol,
        sharp_options(vid, target_pid, protocol, serial_port, baud, timeout_ms),
    )?;
    let prepared = session.prepare_session().unwrap_or(false);
    if prepared {
        print_g4_maker_version(&mut session, protocol);
    }
    session.close();
    summary["serial_port"] = serde_json::json!(port.device);
    summary["prepared"] = serde_json::json!(prepared);
    if !prepared {
        return Err(Error::failed(
            "Sharp Maker serial session preparation was not confirmed",
        ));
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maker_request_is_ff_wrapped_big_endian() {
        let wire = frame(HOST_ROUTE, &[0xC1, 0x01, 0x81], LengthEndian::Big).unwrap();
        assert_eq!(hex::encode_upper(&wire), "FF5556420003C10181FE");
    }

    #[test]
    fn entry_mode_is_protocol_aware() {
        assert_eq!(entry_mode(Protocol::G4), 0x01);
        assert_eq!(entry_mode(Protocol::G5), 0x81);
        let wire = frame(
            HOST_ROUTE,
            &[0xC1, 0x01, entry_mode(Protocol::G4)],
            LengthEndian::Big,
        )
        .unwrap();
        assert_eq!(hex::encode_upper(&wire), "FF5556420003C10101FE");
    }
}
