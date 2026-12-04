//! Sharp command implementations (maker, fjmaker, shedl, finish, nv, raw,
//! version, dbgflg, prdflag, fs).
//!
//! Every submodule exposes `Args` (a `clap::Args` struct) and
//! `run(args) -> crate::Result<()>`. The helpers below keep the G4/G5 client
//! split and the Python-compatible capture logging in one place.

pub mod dbgflg;
pub mod finish;
pub mod fjmaker;
pub mod fs;
pub mod maker;
pub mod nv;
pub mod prdflag;
pub mod raw;
pub mod shedl;
pub mod version;

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::g4::{G4Client, G4Options};
use crate::protocol::shtestmode::{LocalReply, SharpClient, SharpOptions};

/// Default Sharp serial baud rate (`sharp_serial_options` default).
pub const DEFAULT_BAUD: u32 = 115_200;

/// `time.time_ns()`-style suffix used for default capture directories.
pub fn timestamp_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or_default()
}

/// `Path(base) / f'{prefix}-{time.time_ns()}'`.
pub fn capture_dir(base: &str, prefix: &str) -> PathBuf {
    PathBuf::from(base).join(format!("{prefix}-{}", timestamp_ns()))
}

/// `Path('captures') / f'{prefix}-{time.time_ns()}'`.
pub fn default_capture_dir(prefix: &str) -> PathBuf {
    capture_dir("captures", prefix)
}

/// Build a `-savelog` `events.log` path, preferring an explicit capture/output
/// directory when the command has one.
pub fn trace_log(prefix: &str, directory: Option<&Path>) -> Option<PathBuf> {
    if !crate::cli::output::logging_enabled() {
        return None;
    }
    Some(match directory {
        Some(directory) => directory.join("events.log"),
        None => default_capture_dir(prefix).join("events.log"),
    })
}

/// `Path.mkdir(parents=True, exist_ok=False)`.
pub fn create_new_dir(path: &Path) -> Result<()> {
    if path.exists() {
        return Err(Error::failed(format!(
            "output already exists: {}",
            path.display()
        )));
    }
    std::fs::create_dir_all(path)?;
    Ok(())
}

/// Validate a positive, finite number of seconds.
pub fn positive_seconds(value: f64, label: &str) -> Result<f64> {
    if !value.is_finite() || value <= 0.0 {
        return Err(Error::usage(format!("{label} must be positive and finite")));
    }
    Ok(value)
}

/// Validate `0 < value <= max` seconds.
pub fn bounded_seconds(value: f64, max: f64, label: &str) -> Result<f64> {
    if !value.is_finite() || value <= 0.0 || value > max {
        return Err(Error::usage(format!(
            "{label} must be in (0, {max}] seconds"
        )));
    }
    Ok(value)
}

/// Convert seconds to the millisecond timeouts used by the USB transport.
pub fn seconds_to_ms(value: f64) -> u64 {
    let millis = (value * 1000.0).round();
    if millis < 1.0 {
        1
    } else if millis > u64::MAX as f64 {
        u64::MAX
    } else {
        millis as u64
    }
}

/// Build `SharpOptions` for the G5 client.
pub fn sharp_options(
    vid: u16,
    pid: u16,
    protocol: Protocol,
    serial_port: Option<String>,
    baud: u32,
    timeout_ms: u64,
) -> SharpOptions {
    SharpOptions {
        vid,
        pid,
        protocol: Some(protocol),
        serial_port,
        baud,
        timeout_ms,
    }
}

/// A Sharp session: the G4 client or the G5 SHTESTMODE client.
///
/// The G4 client performs its own AT/C0 entry when constructed, matching the
/// Python `make_client(protocol='G4')` path. G4 over a serial port has no port
/// in this crate yet, so it is rejected explicitly.
pub enum Session {
    G4(G4Client),
    G5(SharpClient),
}

impl Session {
    pub fn connect(protocol: Protocol, options: SharpOptions) -> Result<Self> {
        match protocol {
            Protocol::G4 => {
                if options.serial_port.is_some() {
                    return Err(Error::failed(
                        "Sharp G4 serial transport is not implemented; use USB",
                    ));
                }
                let client = G4Client::connect(G4Options {
                    vid: options.vid,
                    pid: options.pid,
                    timeout_ms: options.timeout_ms,
                })?;
                Ok(Self::G4(client))
            }
            Protocol::G5 => Ok(Self::G5(SharpClient::connect(options)?)),
            other => Err(Error::usage(format!(
                "Sharp protocol must be G4 or G5, got {other}"
            ))),
        }
    }

    /// `prepare_session(client)`; G5 returns `true` on success.
    pub fn prepare_session(&mut self) -> Result<bool> {
        match self {
            Self::G4(client) => client.prepare_session(),
            Self::G5(client) => {
                client.prepare_session()?;
                Ok(true)
            }
        }
    }

    /// `client.request(name, local_frame(text))`: one local command.
    pub fn local(&mut self, command: &[u8], field: u8) -> Result<LocalReply> {
        match self {
            Self::G4(client) => client.local(command, field),
            Self::G5(client) => client.local_reply(command, field),
        }
    }

    /// Enable `-v` console tracing and/or `-savelog` TX/RX logging.
    pub fn set_trace(&mut self, verbose: bool, log_path: Option<PathBuf>) {
        match self {
            Self::G4(client) => client.set_trace(verbose, log_path),
            Self::G5(client) => client.set_trace(verbose, log_path),
        }
    }

    /// CCPU command request. G4 carries only the command bytes on the wire and
    /// returns the same `command || status || data` shape as the G5 client.
    pub fn ccpu(&mut self, command: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::G4(client) => client.ccpu(command),
            Self::G5(client) => client.ccpu(command),
        }
    }

    /// The `F001` version captured during G4 preparation; `None` for G5.
    pub fn version_text(&self) -> Option<String> {
        match self {
            Self::G4(client) => client.version_text().map(|text| text.to_string()),
            Self::G5(_) => None,
        }
    }

    /// Send the shared `C1 01 00` END frame after the version check.
    pub fn finish(&mut self) -> Result<()> {
        match self {
            Self::G4(client) => client.finish(),
            Self::G5(client) => client.finish(),
        }
    }

    pub fn close(&mut self) {
        match self {
            Self::G4(client) => client.close(),
            Self::G5(client) => client.close(),
        }
    }
}

// ---------------------------------------------------------------------------
// Python `common.textlog.write_report` compatible diagnostic logs.
// ---------------------------------------------------------------------------

fn python_is_identifier(key: &str) -> bool {
    let mut chars = key.chars();
    match chars.next() {
        Some(first) if first == '_' || first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    chars.all(|character| character == '_' || character.is_ascii_alphanumeric())
}

fn python_repr_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('\'');
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 || (other as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out.push('\'');
    out
}

/// `common.textlog.report_text`: flatten one JSON value into `a.b = repr` lines.
pub fn report_text(value: &serde_json::Value, prefix: &str, out: &mut String) {
    match value {
        serde_json::Value::Object(map) if !map.is_empty() => {
            for (key, item) in map {
                let child = if python_is_identifier(key) {
                    if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    }
                } else if prefix.is_empty() {
                    format!("[{}]", python_repr_str(key))
                } else {
                    format!("{prefix}[{}]", python_repr_str(key))
                };
                report_text(item, &child, out);
            }
        }
        serde_json::Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                report_text(item, &format!("{prefix}[{index}]"), out);
            }
        }
        serde_json::Value::Null => {
            out.push_str(&format!(
                "{} = None\n",
                if prefix.is_empty() { "value" } else { prefix }
            ));
        }
        serde_json::Value::Bool(value) => {
            out.push_str(&format!(
                "{} = {}\n",
                if prefix.is_empty() { "value" } else { prefix },
                if *value { "True" } else { "False" }
            ));
        }
        serde_json::Value::Number(number) => {
            out.push_str(&format!(
                "{} = {number}\n",
                if prefix.is_empty() { "value" } else { prefix }
            ));
        }
        serde_json::Value::String(text) => {
            out.push_str(&format!(
                "{} = {}\n",
                if prefix.is_empty() { "value" } else { prefix },
                python_repr_str(text)
            ));
        }
        other => {
            out.push_str(&format!(
                "{} = {other}\n",
                if prefix.is_empty() { "value" } else { prefix }
            ));
        }
    }
}

/// Always write a Python-style report (`write_report`).
pub fn write_report(path: &Path, value: &serde_json::Value) -> Result<()> {
    let mut text = String::new();
    report_text(value, "", &mut text);
    crate::io_util::atomic_write(path, text.as_bytes())
}

/// `save_log`: only write the report when `-savelog` is active.
pub fn save_report(path: &Path, value: &serde_json::Value) -> Result<()> {
    if crate::cli::output::logging_enabled() {
        write_report(path, value)?;
    }
    Ok(())
}

/// Python `bytes.decode('ascii', 'backslashreplace')` for local reply text.
pub fn ascii_backslashreplace(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii() {
            out.push(byte as char);
        } else {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// `{:02X}` bytes with single spaces (`bytes.hex(' ').upper()`).
pub fn hex_spaced_upper(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn report_text_flattens_like_python() {
        let value = json!({
            "complete": true,
            "count": 3,
            "list": [null, "a'b\n"],
            "dash-key": "v",
        });
        let mut text = String::new();
        report_text(&value, "", &mut text);
        assert!(text.contains("complete = True\n"));
        assert!(text.contains("count = 3\n"));
        assert!(text.contains("list[0] = None\n"));
        assert!(text.contains("list[1] = 'a\\'b\\n'\n"));
        assert!(text.contains("['dash-key'] = 'v'\n"));
    }

    #[test]
    fn ascii_backslashreplace_matches_python() {
        assert_eq!(ascii_backslashreplace(b"OK\x82"), "OK\\x82");
        assert_eq!(ascii_backslashreplace(b"AB"), "AB");
    }

    #[test]
    fn seconds_convert_to_milliseconds() {
        assert_eq!(seconds_to_ms(4.0), 4000);
        assert_eq!(seconds_to_ms(0.0001), 1);
    }
}
