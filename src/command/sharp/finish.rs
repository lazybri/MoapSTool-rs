//! `sharp finish`: send the END frame and verify the reboot/normal-mode link.
//!
//! Mirrors `function/finish.py` for the Sharp vendor: `F001` version check,
//! `C1 01 00` END, then reboot confirmation over USB (`C0` capability plus the
//! absence of SHTESTMODE interfaces) or, on a serial transport, an `AT` reply.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::serial::{self, SerialPortInfo};
use crate::protocol::shtestmode::{AtTerminal, at_terminal, has_shtest_layout};
use crate::usb::{DeviceInfo, UsbDevice};

use super::{
    DEFAULT_BAUD, Session, create_new_dir, default_capture_dir, seconds_to_ms, sharp_options,
    write_report,
};

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id in Maker mode
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// Sharp protocol profile
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: Protocol,
    /// Sharp PID after reboot (defaults to --pid)
    #[arg(long, value_parser = parse_usb_id)]
    pub normal_pid: Option<UsbId>,
    /// USB/serial timeout in seconds
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Reboot verification timeout in seconds
    #[arg(long, default_value_t = 120.0)]
    pub reboot_timeout: f64,
    /// New directory for the finish capture
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Sharp Maker serial port
    #[arg(long)]
    pub serial_port: Option<String>,
    /// Serial baud rate
    #[arg(long, default_value_t = DEFAULT_BAUD)]
    pub baud: u32,
    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
}

enum Before {
    Usb(Option<(String, u8)>),
    Serial(SerialPortInfo),
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp finish supports --protocol G4|G5"));
    }
    if !args.timeout.is_finite() || args.timeout <= 0.0 || args.timeout > 120.0 {
        return Err(Error::usage("invalid timeout or reboot-timeout"));
    }
    if !args.reboot_timeout.is_finite() || args.reboot_timeout <= 0.0 || args.reboot_timeout > 600.0
    {
        return Err(Error::usage("invalid timeout or reboot-timeout"));
    }
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }

    let timeout_ms = seconds_to_ms(args.timeout);
    let vid = args.vid.value();
    let pid = args.pid.value();
    let target = args.normal_pid.map(UsbId::value).unwrap_or(pid);
    let serial_mode = serial::uses_serial(args.serial_port.as_deref());
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_capture_dir("finish"));
    create_new_dir(&output)?;

    let mut result = serde_json::json!({
        "vendor": "sharp",
        "protocol": args.protocol.as_str(),
        "complete": false,
        "finalize_attempted": false,
        "finalize_written": false,
        "reboot_confirmed": false,
        "post_reboot_usb_verified": false,
        "vid": vid,
        "maker_pid": pid,
        "normal_pid": target,
        "transport": if serial_mode { "serial" } else { "usb" },
    });
    write_report(&output.join("result.log"), &result)?;

    // Pre-END observations, matching `finish.py:run`.
    let before = if serial_mode {
        let info = serial::selected_port(vid, pid, args.serial_port.as_deref())?;
        if target != pid && !serial::matching_ports(vid, target)?.is_empty() {
            return Err(Error::failed(
                "normal PID serial port already exists before END",
            ));
        }
        Before::Serial(info)
    } else {
        let found = inventory(vid, pid)?;
        if found.is_empty() {
            return Err(Error::failed("Maker device not found"));
        }
        let location = Some((found[0].bus.clone(), found[0].address));
        if target != pid && !inventory(vid, target)?.is_empty() {
            return Err(Error::failed("normal PID already exists before END"));
        }
        Before::Usb(location)
    };

    let mut session = Session::connect(
        args.protocol,
        sharp_options(
            vid,
            pid,
            args.protocol,
            args.serial_port.clone(),
            args.baud,
            timeout_ms,
        ),
    )?;

    let log_path = super::trace_log("sharp-finish", args.output.as_deref());
    session.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }

    // Run the shared prepare/session check first so an unprepared handset does
    // not leave `finish` waiting for a reboot that was never requested.
    match session.prepare_session() {
        Ok(true) => {}
        Ok(false) => {
            result["error"] = serde_json::json!("RuntimeError: Sharp session is not ready");
            let _ = write_report(&output.join("result.log"), &result);
            session.close();
            return Err(Error::failed("Sharp session is not ready"));
        }
        Err(error) => {
            result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
            let _ = write_report(&output.join("result.log"), &result);
            session.close();
            return Err(error);
        }
    }

    result["finalize_attempted"] = serde_json::json!(true);
    let exit_request = [0xFCu8, 0x56, 0x42, 0x00, 0x03, 0xC1, 0x01, 0x00];
    let _ = std::fs::create_dir_all(output.join("request"));
    let _ = std::fs::write(
        output.join("request").join("exit-request.bin"),
        exit_request,
    );
    let finish = session.finish();
    session.close();
    match finish {
        Ok(()) => {
            result["finalize_written"] = serde_json::json!(true);
            result["f001_verified"] = serde_json::json!(true);
        }
        Err(error) => {
            result["request_completion_error"] =
                serde_json::json!(format!("RuntimeError: {error}"));
        }
    }
    write_report(&output.join("result.log"), &result)?;

    crate::cli::output::ng("Waiting for reboot and normal-mode response...");

    match before {
        Before::Serial(info) => wait_serial_reboot(
            vid,
            pid,
            target,
            args.protocol,
            &info,
            args.baud,
            args.timeout,
            args.reboot_timeout,
            timeout_ms,
            &output,
            &mut result,
        )?,
        Before::Usb(location) => wait_reboot(
            vid,
            pid,
            target,
            args.protocol,
            location,
            args.reboot_timeout,
            timeout_ms,
            &output,
            &mut result,
        )?,
    }

    result["complete"] = serde_json::json!(true);
    write_report(&output.join("result.log"), &result)?;
    let proof = if result["post_reboot_serial_verified"].as_bool() == Some(true) {
        "serial + AT"
    } else {
        "USB + C0"
    };
    crate::cli::output::ok(format!("Maker reboot verified ({proof})"));
    Ok(())
}

fn inventory(vid: u16, pid: u16) -> Result<Vec<DeviceInfo>> {
    let devices = UsbDevice::find_all(vid, pid)?;
    if devices.len() > 1 {
        return Err(Error::failed("multiple matching USB devices found"));
    }
    Ok(devices)
}

/// Observe the normal-mode `C0` capability and, for G5, that SHTESTMODE is gone.
fn observe_normal(info: &DeviceInfo, protocol: Protocol, timeout_ms: u64) -> Result<Vec<u8>> {
    let mut device = UsbDevice::open(info)?;
    let outcome = (|| {
        let raw = device.control(0xC1, 0x61, 0, 0, &[0u8; 64], timeout_ms)?;
        if raw.is_empty() || raw[0] as usize != raw.len() || !raw[1..].contains(&0xC0) {
            return Err(Error::failed("normal USB C0 capability was not confirmed"));
        }
        if protocol == Protocol::G5 {
            let config = device.configure(None)?;
            if has_shtest_layout(&config) {
                return Err(Error::failed("handset still exposes SHTESTMODE interfaces"));
            }
        }
        Ok(raw)
    })();
    device.close();
    outcome
}

#[allow(clippy::too_many_arguments)]
fn wait_reboot(
    vid: u16,
    pid: u16,
    target: u16,
    protocol: Protocol,
    before: Option<(String, u8)>,
    reboot_timeout: f64,
    timeout_ms: u64,
    output: &std::path::Path,
    result: &mut serde_json::Value,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs_f64(reboot_timeout);
    loop {
        let mut devices: Vec<DeviceInfo> = Vec::new();
        let mut observation_error: Option<String> = None;

        match UsbDevice::find_all(vid, pid) {
            Ok(found) => {
                if found.len() > 1 {
                    return Err(Error::failed("multiple matching USB devices found"));
                }
                if found.is_empty() {
                    result["usb_disappearance_seen"] = serde_json::json!(true);
                } else if target == pid {
                    if let Some((bus, address)) = &before {
                        let current = &found[0];
                        if &current.bus == bus && current.address != *address {
                            result["usb_address_changed"] = serde_json::json!(true);
                        }
                    }
                }
                devices = found;
            }
            Err(error) => observation_error = Some(error.to_string()),
        }

        if target != pid {
            devices = match UsbDevice::find_all(vid, target) {
                Ok(found) => found,
                Err(error) => {
                    observation_error = Some(error.to_string());
                    Vec::new()
                }
            };
        }

        let transitioned = result["usb_disappearance_seen"].as_bool() == Some(true)
            || result["usb_address_changed"].as_bool() == Some(true);
        if transitioned && !devices.is_empty() {
            match observe_normal(&devices[0], protocol, timeout_ms) {
                Ok(raw) => {
                    result["usb_reappearance_seen"] = serde_json::json!(true);
                    result["normal_capability_hex"] = serde_json::json!(hex::encode(&raw));
                    result["reboot_confirmed"] = serde_json::json!(true);
                    result["post_reboot_usb_verified"] = serde_json::json!(true);
                    result["normal_pid"] = serde_json::json!(target);
                    let _ = write_report(&output.join("result.log"), result);
                    return Ok(());
                }
                Err(error) => observation_error = Some(error.to_string()),
            }
        }
        if let Some(message) = observation_error {
            result["last_observation_error"] = serde_json::json!(message);
        }
        let _ = write_report(&output.join("result.log"), result);
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Error::failed(
        "reboot/normal USB was not confirmed (check --normal-pid)",
    ))
}

#[allow(clippy::too_many_arguments)]
fn wait_serial_reboot(
    vid: u16,
    pid: u16,
    target: u16,
    protocol: Protocol,
    before: &SerialPortInfo,
    baud: u32,
    timeout_secs: f64,
    reboot_timeout: f64,
    timeout_ms: u64,
    output: &std::path::Path,
    result: &mut serde_json::Value,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs_f64(reboot_timeout);
    loop {
        let old_present = serial::matching_ports(vid, pid)
            .map(|ports| ports.iter().any(|port| port.device == before.device))
            .unwrap_or(false);
        if !old_present {
            result["serial_disappearance_seen"] = serde_json::json!(true);
        }

        if result["serial_disappearance_seen"].as_bool() == Some(true) {
            let ports = match serial::matching_ports(vid, target) {
                Ok(ports) => ports,
                Err(error) => {
                    result["last_observation_error"] = serde_json::json!(error.to_string());
                    Vec::new()
                }
            };
            if !ports.is_empty() {
                let remaining = deadline
                    .saturating_duration_since(Instant::now())
                    .as_secs_f64();
                let timeout = timeout_secs.min(remaining.max(0.01));
                match serial::open(&ports[0], baud, seconds_to_ms(timeout)) {
                    Ok(mut stream) => {
                        let mut observation_error: Option<String> = None;
                        match stream.write_all(b"AT\r") {
                            Ok(()) => {
                                let mut raw = Vec::new();
                                let end = (Instant::now() + Duration::from_secs_f64(timeout_secs))
                                    .min(deadline);
                                while Instant::now() < end {
                                    match stream.read_available(4096) {
                                        Ok(chunk) => raw.extend_from_slice(&chunk),
                                        Err(error) => {
                                            observation_error = Some(error.to_string());
                                            break;
                                        }
                                    }
                                    if at_terminal(&raw).is_some() {
                                        break;
                                    }
                                }
                                if at_terminal(&raw) == Some(AtTerminal::Ok) {
                                    result["reboot_confirmed"] = serde_json::json!(true);
                                    result["post_reboot_serial_verified"] = serde_json::json!(true);
                                    result["serial_reappearance_seen"] = serde_json::json!(true);
                                    result["normal_serial_port"] =
                                        serde_json::json!(ports[0].device.clone());
                                    result["normal_at_reply_hex"] =
                                        serde_json::json!(hex::encode(&raw));
                                    let _ = write_report(&output.join("result.log"), result);
                                    return Ok(());
                                }
                                if observation_error.is_none() {
                                    observation_error =
                                        Some("normal-mode AT response not confirmed".to_string());
                                }
                            }
                            Err(error) => observation_error = Some(error.to_string()),
                        }
                        if let Some(message) = observation_error {
                            result["last_observation_error"] = serde_json::json!(message);
                        }
                    }
                    Err(error) => {
                        result["last_observation_error"] = serde_json::json!(error.to_string());
                    }
                }
            } else {
                // USB fallback, matching the reference serial branch.
                match UsbDevice::find_all(vid, target) {
                    Ok(devices) => {
                        if let Some(info) = devices.first() {
                            match observe_normal(info, protocol, timeout_ms) {
                                Ok(raw) => {
                                    result["reboot_confirmed"] = serde_json::json!(true);
                                    result["post_reboot_usb_verified"] = serde_json::json!(true);
                                    result["usb_reappearance_seen"] = serde_json::json!(true);
                                    result["normal_capability_hex"] =
                                        serde_json::json!(hex::encode(&raw));
                                    let _ = write_report(&output.join("result.log"), result);
                                    return Ok(());
                                }
                                Err(error) => {
                                    result["last_observation_error"] =
                                        serde_json::json!(error.to_string());
                                }
                            }
                        }
                    }
                    Err(error) => {
                        result["last_observation_error"] = serde_json::json!(error.to_string());
                    }
                }
            }
        }

        let _ = write_report(&output.join("result.log"), result);
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Error::failed(
        "Maker serial disappearance and normal-mode AT response not confirmed",
    ))
}

#[cfg(test)]
mod tests {
    #[test]
    fn end_frame_bytes() {
        assert_eq!(
            hex::encode_upper([0xFCu8, 0x56, 0x42, 0x00, 0x03, 0xC1, 0x01, 0x00]),
            "FC56420003C10100"
        );
    }
}
