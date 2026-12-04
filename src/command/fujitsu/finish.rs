//! `fujitsu finish`: send END (`C1 01 00`) and prove the handset rebooted.
//!
//! Ported from `function/finish.py`. Fujitsu has no `--normal-pid`, so the
//! success criteria are: the Maker PID disappeared (or changed USB address)
//! and then answered the normal-mode `C1 61` capability query with a C0 mode.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Map, Value};

use super::console;
use crate::cli::args::{Port, UsbId, parse_port, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;
use crate::usb::UsbDevice;

#[derive(clap::Args, Debug)]
pub struct Args {
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    #[arg(long)]
    pub protocol: Protocol,
    #[arg(long, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    /// Per-command timeout in seconds (0..=120).
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// How long to wait for reboot and normal-mode USB, in seconds.
    #[arg(long = "reboot-timeout", default_value_t = 120.0)]
    pub reboot_timeout: f64,
    /// New directory for `result.log` (default `captures/finish-<ns>`).
    #[arg(long)]
    pub output: Option<PathBuf>,
    #[arg(short, long)]
    pub verbose: bool,
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite()
        || args.timeout <= 0.0
        || args.timeout > 120.0
        || !args.reboot_timeout.is_finite()
        || args.reboot_timeout <= 0.0
        || args.reboot_timeout > 600.0
    {
        return Err(Error::usage("invalid timeout or reboot-timeout"));
    }
    let output_dir = args.output.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "captures/finish-{}",
            crate::command::fujitsu::time_ns()
        ))
    });

    let found = UsbDevice::find_all(args.vid.value(), args.pid.value())?;
    if found.len() > 1 {
        return Err(Error::failed("multiple matching USB devices found"));
    }
    let device = found
        .first()
        .ok_or_else(|| Error::failed("Maker device not found"))?;
    let before = (device.bus.clone(), device.address);

    if output_dir.exists() {
        return Err(Error::failed(format!(
            "output already exists: {}",
            output_dir.display()
        )));
    }
    std::fs::create_dir_all(&output_dir)?;

    let mut result = Map::new();
    result.insert("vendor".into(), Value::String("fujitsu".into()));
    result.insert("protocol".into(), Value::String(args.protocol.to_string()));
    result.insert("complete".into(), Value::Bool(false));
    result.insert("finalize_attempted".into(), Value::Bool(false));
    result.insert("finalize_written".into(), Value::Bool(false));
    result.insert("reboot_confirmed".into(), Value::Bool(false));
    result.insert("post_reboot_usb_verified".into(), Value::Bool(false));
    result.insert("vid".into(), Value::from(args.vid.value()));
    result.insert("maker_pid".into(), Value::from(args.pid.value()));
    result.insert("normal_pid".into(), Value::from(args.pid.value()));
    result.insert("transport".into(), Value::String("usb".into()));
    checkpoint(&output_dir, &result);

    match drive(&args, &before, &output_dir, &mut result) {
        Ok(()) => {
            console("Maker reboot verified (USB + C0)");
            Ok(())
        }
        Err(error) => {
            result.insert("error".into(), Value::String(error.to_string()));
            checkpoint(&output_dir, &result);
            Err(error)
        }
    }
}

fn drive(
    args: &Args,
    before: &(String, u8),
    output_dir: &Path,
    result: &mut Map<String, Value>,
) -> Result<()> {
    let mut client = MakerCmdClient::connect(
        args.vid.value(),
        args.pid.value(),
        args.protocol,
        args.port.0,
        false,
        crate::command::fujitsu::timeout_ms(args.timeout),
        120,
    )?;
    let log_path = crate::cli::output::logging_enabled().then(|| output_dir.join("events.log"));
    client.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        console(format!("Log: {}", path.display()));
    }

    result.insert("finalize_attempted".into(), Value::Bool(true));
    checkpoint(output_dir, result);

    match client.finish() {
        Ok(()) => {
            result.insert("finalize_written".into(), Value::Bool(true));
        }
        Err(error) => {
            // The Python reference records a failed END but still watches for
            // the reboot: the handset may have received the frame already.
            result.insert(
                "request_completion_error".into(),
                Value::String(error.to_string()),
            );
        }
    }
    drop(client);
    checkpoint(output_dir, result);

    crate::command::fujitsu::info_stderr("Waiting for reboot and normal-mode response...");
    let first_timeout = if args.protocol == Protocol::G5 {
        Duration::from_secs(15)
    } else {
        Duration::from_secs_f64(args.reboot_timeout)
    };
    let first = wait_reboot(args, before, output_dir, result, first_timeout);
    #[allow(unused_mut)]
    let mut recovered = first.is_ok();
    if let Err(error) = first {
        #[cfg(windows)]
        {
            if args.protocol == Protocol::G5 {
                result.insert("pnp_reset_attempted".into(), Value::Bool(true));
                checkpoint(output_dir, result);
                crate::command::fujitsu::info_stderr(
                    "END did not reboot the handset; forcing a USB re-enumeration...",
                );
                match crate::usb::pnp_reset_device(args.vid.value(), args.pid.value()) {
                    Ok(()) => {
                        result.insert("pnp_reset_issued".into(), Value::Bool(true));
                        checkpoint(output_dir, result);
                        if wait_reboot(
                            args,
                            before,
                            output_dir,
                            result,
                            Duration::from_secs_f64(args.reboot_timeout),
                        )
                        .is_ok()
                        {
                            recovered = true;
                        }
                    }
                    Err(reset_error) => {
                        result.insert(
                            "pnp_reset_error".into(),
                            Value::String(reset_error.to_string()),
                        );
                        checkpoint(output_dir, result);
                    }
                }
            }
        }
        if !recovered {
            return Err(error);
        }
    }

    result.insert("complete".into(), Value::Bool(true));
    checkpoint(output_dir, result);
    Ok(())
}

fn wait_reboot(
    args: &Args,
    before: &(String, u8),
    output_dir: &Path,
    result: &mut Map<String, Value>,
    timeout: Duration,
) -> Result<()> {
    let deadline = Instant::now() + timeout;
    // Leave the handset alone while it reboots: F-02D disappears for about
    // five seconds. Opening/claiming it every 250 ms during that window can
    // stall the control endpoint and prevent the normal-mode transition.
    let mut next_probe = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        let devices = match UsbDevice::find_all(args.vid.value(), args.pid.value()) {
            Ok(found) => {
                if found.is_empty() {
                    result.insert("usb_disappearance_seen".into(), Value::Bool(true));
                } else if found[0].bus == before.0 && found[0].address != before.1 {
                    result.insert("usb_address_changed".into(), Value::Bool(true));
                }
                found
            }
            Err(error) => {
                result.insert(
                    "last_observation_error".into(),
                    Value::String(error.to_string()),
                );
                Vec::new()
            }
        };

        // The C1/61 capability query is itself a reliable normal-mode probe:
        // in Maker mode the control request STALLs, while normal mode answers
        // `03 01 C0`. Do not require an observed disappearance/address change,
        // because the handset can re-enumerate at the same address (F-02D) and
        // a fast reboot can be missed by the 250 ms inventory poll.
        if !devices.is_empty() {
            result.insert("usb_reappearance_seen".into(), Value::Bool(true));
            if Instant::now() < next_probe {
                checkpoint(output_dir, result);
                std::thread::sleep(Duration::from_millis(250));
                continue;
            }
            next_probe = Instant::now() + Duration::from_secs(1);
            match UsbDevice::open(&devices[0]) {
                Ok(mut device) => {
                    let buffer = vec![0u8; 64];
                    let timeout = crate::command::fujitsu::timeout_ms(args.timeout);
                    match device.control(0xC1, 0x61, 0, 0, &buffer, timeout) {
                        Ok(raw) => {
                            result.insert(
                                "normal_capability_hex".into(),
                                Value::String(hex::encode(&raw)),
                            );
                            trace_line(output_dir, &format!("C1/61 -> {}", hex::encode(&raw)));
                            let normal = !raw.is_empty()
                                && raw[0] as usize == raw.len()
                                && raw[1..].contains(&0xC0);
                            if !normal {
                                result.insert(
                                    "last_observation_error".into(),
                                    Value::String(
                                        "normal USB C0 capability was not confirmed".into(),
                                    ),
                                );
                            } else {
                                result.insert("reboot_confirmed".into(), Value::Bool(true));
                                result.insert("post_reboot_usb_verified".into(), Value::Bool(true));
                                result.insert("normal_pid".into(), Value::from(args.pid.value()));
                                let _ = result.remove("last_observation_error");
                                checkpoint(output_dir, result);
                                device.close();
                                return Ok(());
                            }
                        }
                        Err(error) => {
                            trace_line(output_dir, &format!("C1/61 error: {error}"));
                            result.insert(
                                "last_observation_error".into(),
                                Value::String(error.to_string()),
                            );
                        }
                    }
                    device.close();
                }
                Err(error) => {
                    result.insert(
                        "last_observation_error".into(),
                        Value::String(error.to_string()),
                    );
                }
            }
        }

        checkpoint(output_dir, result);
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Error::failed("reboot/normal USB was not confirmed"))
}

fn trace_line(output_dir: &Path, text: &str) {
    if crate::cli::output::logging_enabled() {
        let _ =
            crate::cli::output::append_text(&output_dir.join("events.log"), &format!("{text}\n"));
    }
}

fn checkpoint(output_dir: &Path, result: &Map<String, Value>) {
    let value = Value::Object(result.clone());
    if let Err(error) =
        crate::command::fujitsu::write_report(&output_dir.join("result.log"), &value)
    {
        eprintln!("[NG] result.log write failed: {error}");
    }
}
