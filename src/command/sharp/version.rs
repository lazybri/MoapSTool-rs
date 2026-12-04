//! `sharp version`: read Sharp device/software versions.
//!
//! G4 queries `F001`/`F003`/`F017`; G5 queries `F001`/`F017`/`F101` (SUS
//! Version). Mirrors `function/versions.py:sharp_versions`.

use std::path::PathBuf;
use std::time::Duration;

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result, ResultExt};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::DEFAULT_LOCAL_FIELD;

use super::{DEFAULT_BAUD, Session, create_new_dir, save_report, seconds_to_ms, sharp_options};

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// Sharp protocol profile
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: Protocol,
    /// Save query results to a new directory
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Per-command timeout in seconds
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Seconds between queries
    #[arg(long, default_value_t = 1.0)]
    pub interval: f64,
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

pub fn commands_for(protocol: Protocol) -> &'static [&'static str] {
    match protocol {
        Protocol::G4 => &["F001", "F003", "F017"],
        _ => &["F001", "F017", "F101"],
    }
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    if !args.timeout.is_finite() || args.timeout <= 0.0 || args.timeout > 120.0 {
        return Err(Error::usage("timeout/interval outside bounds"));
    }
    if !args.interval.is_finite() || !(0.0..=30.0).contains(&args.interval) {
        return Err(Error::usage("timeout/interval outside bounds"));
    }
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    let timeout_ms = seconds_to_ms(args.timeout);

    let explicit_output = args.output.is_some();
    let (output, _temp_guard) = match args.output.clone() {
        Some(path) => {
            create_new_dir(&path)?;
            (path, None)
        }
        None => {
            let directory = tempfile::Builder::new()
                .prefix("moap-version-")
                .tempdir()
                .ctx("creating temporary directory")?;
            let path = directory.path().to_path_buf();
            (path, Some(directory))
        }
    };
    let queries_dir = output.join("queries");
    create_new_dir(&queries_dir)?;

    let mut result = serde_json::json!({
        "vendor": "sharp",
        "complete": false,
        "validation": "response-format-checked",
        "protocol": args.protocol.as_str(),
    });

    let mut session = Session::connect(
        args.protocol,
        sharp_options(
            args.vid.value(),
            args.pid.value(),
            args.protocol,
            args.serial_port.clone(),
            args.baud,
            timeout_ms,
        ),
    )?;

    let log_path = super::trace_log("sharp-version", args.output.as_deref());
    session.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }

    let outcome = (|| -> Result<Vec<serde_json::Value>> {
        if !session.prepare_session()? {
            return Err(Error::failed(
                "F194 did not confirm the special Sharp handshake",
            ));
        }
        let mut rows = Vec::new();
        for command in commands_for(args.protocol) {
            let wire = format!("{command}\r");
            let reply = session.local(wire.as_bytes(), DEFAULT_LOCAL_FIELD)?;
            let text = reply.text_lossy();
            let trimmed = text.trim();
            if reply.status != 0 || matches!(trimmed, "ERR" | "NON" | "NG") {
                return Err(Error::failed(format!(
                    "Rejected/incomplete Sharp query: {command}"
                )));
            }
            let mut row = serde_json::json!({
                "command": *command,
                "frames": [{
                    "kind": "local",
                    "status": reply.status,
                    "text": text.clone(),
                }],
            });
            if *command == "F101" {
                let version = text.trim();
                if version.is_empty() || version == "OK" || version == "ERROR" {
                    return Err(Error::failed(
                        "Sharp SUS Version query returned no version: F101",
                    ));
                }
                row["name"] = serde_json::json!("SUS Version (F101)");
                row["version"] = serde_json::json!(version);
            }
            rows.push(row);
            if args.interval > 0.0 {
                std::thread::sleep(Duration::from_secs_f64(args.interval));
            }
        }
        Ok(rows)
    })();
    session.close();

    match outcome {
        Ok(rows) => {
            result["queries"] = serde_json::Value::Array(rows.clone());
            result["complete"] = serde_json::json!(true);
            save_report(&output.join("result.log"), &result)?;
            for row in &rows {
                if let Some(version) = row.get("version").and_then(|value| value.as_str()) {
                    let name = row
                        .get("name")
                        .and_then(|value| value.as_str())
                        .unwrap_or("SUS Version (F101)");
                    crate::cli::output::ok(format!("{name}: {version}"));
                } else {
                    let command = row
                        .get("command")
                        .and_then(|value| value.as_str())
                        .unwrap_or_default();
                    let texts: Vec<String> = row
                        .get("frames")
                        .and_then(|value| value.as_array())
                        .map(|frames| {
                            frames
                                .iter()
                                .filter_map(|frame| {
                                    frame.get("text").and_then(|text| text.as_str())
                                })
                                .map(|text| text.trim().to_string())
                                .filter(|text| !text.is_empty())
                                .collect()
                        })
                        .unwrap_or_default();
                    let joined = if texts.is_empty() {
                        "No version data".to_string()
                    } else {
                        texts.join(" | ")
                    };
                    crate::cli::output::ok(format!("{command}: {joined}"));
                }
            }
            if explicit_output {
                crate::cli::output::ok(format!("Capture: {}", output.display()));
            }
            Ok(())
        }
        Err(error) => {
            result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
            let _ = save_report(&output.join("result.log"), &result);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_match_reference() {
        assert_eq!(commands_for(Protocol::G4), &["F001", "F003", "F017"][..]);
        assert_eq!(commands_for(Protocol::G5), &["F001", "F017", "F101"][..]);
    }
}
