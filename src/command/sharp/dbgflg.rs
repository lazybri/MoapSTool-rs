//! `sharp dbgflg`: read or toggle the Sharp File Manager debug flag.
//!
//! The debug flag lives in File Manager record `00100001`; offset 4 is the
//! enable flag and offset 6 is the start key. Mirrors
//! `function/sharp_commands.py:dbgflg_operation`.

use std::path::PathBuf;

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::DEFAULT_LOCAL_FIELD;

use super::{
    DEFAULT_BAUD, Session, create_new_dir, default_capture_dir, positive_seconds, save_report,
    seconds_to_ms, sharp_options,
};

pub const DBGFLG_RECORD: &str = "00100001";
pub const DBGFLG_ENABLED_OFFSET: u32 = 4;
pub const DBGFLG_KEY_OFFSET: u32 = 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum Key {
    #[value(name = "digit0")]
    Digit0,
    #[value(name = "digit9")]
    Digit9,
    Offhook,
    Power,
    Shutter,
}

impl Key {
    pub fn byte(self) -> u8 {
        match self {
            Self::Digit0 => 0x30,
            Self::Digit9 => 0x39,
            Self::Offhook => 0x62,
            Self::Power => 0x63,
            Self::Shutter => 0x81,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Digit0 => "digit0",
            Self::Digit9 => "digit9",
            Self::Offhook => "offhook",
            Self::Power => "power",
            Self::Shutter => "shutter",
        }
    }

    pub fn from_byte(value: u8) -> Option<Self> {
        match value {
            0x30 => Some(Self::Digit0),
            0x39 => Some(Self::Digit9),
            0x62 => Some(Self::Offhook),
            0x63 => Some(Self::Power),
            0x81 => Some(Self::Shutter),
            _ => None,
        }
    }

    /// `dbgflg_key_label`: `power (0x63)` or `unknown (0xNN)`.
    pub fn label(value: u8) -> String {
        match Self::from_byte(value) {
            Some(key) => format!("{} (0x{value:02X})", key.name()),
            None => format!("unknown (0x{value:02X})"),
        }
    }
}

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Read the enable flag and key
    Read,
    /// Enable the debug flag (optionally setting the start key)
    On {
        /// Start key to select before enabling
        #[arg(long, value_enum)]
        key: Option<Key>,
        /// Confirm writing File Manager settings
        #[arg(long)]
        yes: bool,
    },
    /// Disable the debug flag
    Off {
        /// Confirm writing File Manager settings
        #[arg(long)]
        yes: bool,
    },
}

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
    /// Per-command timeout in seconds
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Directory for the capture log (defaults to captures/shtest-<ns>)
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
    #[command(subcommand)]
    pub action: Action,
}

pub fn dbgflg_read_command(offset: u32) -> String {
    format!("F952 3 {DBGFLG_RECORD} {offset:03} 1\r")
}

pub fn dbgflg_write_command(offset: u32, value: u8) -> String {
    format!("F952 4 {DBGFLG_RECORD} {offset:03} 1 {value:02X}\r")
}

fn read_field(session: &mut Session, field: &str) -> Result<u8> {
    let offset = match field {
        "enabled" => DBGFLG_ENABLED_OFFSET,
        "key" => DBGFLG_KEY_OFFSET,
        other => return Err(Error::failed(format!("unknown dbgflg field {other}"))),
    };
    let command = dbgflg_read_command(offset);
    let reply = session.local(command.as_bytes(), DEFAULT_LOCAL_FIELD)?;
    if reply.status != 0 {
        return Err(Error::failed(format!(
            "F952 read of File Manager {field} failed"
        )));
    }
    let text = reply.text_lossy();
    let trimmed = text.trim();
    let value = trimmed.strip_prefix("OK").map(str::trim).ok_or_else(|| {
        Error::failed(format!(
            "F952 read of File Manager {field} returned an unexpected value"
        ))
    })?;
    if value.len() != 2 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Error::failed(format!(
            "F952 read of File Manager {field} returned an unexpected value"
        )));
    }
    u8::from_str_radix(value, 16).map_err(|_| Error::failed(format!("invalid F952 {field} value")))
}

fn write_field(session: &mut Session, field: &str, value: u8) -> Result<u8> {
    let offset = match field {
        "enabled" => DBGFLG_ENABLED_OFFSET,
        "key" => DBGFLG_KEY_OFFSET,
        other => return Err(Error::failed(format!("unknown dbgflg field {other}"))),
    };
    let command = dbgflg_write_command(offset, value);
    let reply = session.local(command.as_bytes(), DEFAULT_LOCAL_FIELD)?;
    if reply.status != 0 || reply.text_lossy().trim() != "OK" {
        return Err(Error::failed(format!(
            "F952 write of File Manager {field} was not acknowledged"
        )));
    }
    if read_field(session, field)? != value {
        return Err(Error::failed(format!(
            "F952 readback of File Manager {field} does not match"
        )));
    }
    Ok(value)
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    positive_seconds(args.timeout, "timeout")?;
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    let needs_yes = match &args.action {
        Action::On { yes, .. } | Action::Off { yes } => !*yes,
        Action::Read => false,
    };
    if needs_yes {
        return Err(Error::usage(
            "dbgflg on/off writes File Manager settings and requires --yes",
        ));
    }
    let timeout_ms = seconds_to_ms(args.timeout);
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_capture_dir("shtest"));
    create_new_dir(&output)?;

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

    let log_path = super::trace_log("sharp-dbgflg", args.output.as_deref());
    session.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }

    let outcome = (|| -> Result<()> {
        if !session.prepare_session()? {
            return Err(Error::failed("F194 did not confirm session preparation"));
        }
        let enabled = read_field(&mut session, "enabled")?;
        let key = read_field(&mut session, "key")?;
        match &args.action {
            Action::Read => {
                let state_text = if enabled == 1 {
                    "Enabled DBGFLG"
                } else {
                    "Disabled DBGFLG"
                };
                crate::cli::output::ok(format!("{state_text}; key: {}", Key::label(key)));
                Ok(())
            }
            Action::On { key: requested, .. } => {
                save_report(
                    &output.join("dbgflg-before.log"),
                    &serde_json::json!({
                        "format": "MoapSTool.sharp-dbgflg.v1",
                        "record": DBGFLG_RECORD,
                        "protocol": args.protocol.as_str(),
                        "enabled": enabled,
                        "key": key,
                    }),
                )?;
                if let Some(requested) = requested {
                    let target = requested.byte();
                    if key != target {
                        write_field(&mut session, "key", target)?;
                    }
                }
                if enabled != 1 {
                    write_field(&mut session, "enabled", 1)?;
                }
                let final_enabled = read_field(&mut session, "enabled")?;
                let final_key = read_field(&mut session, "key")?;
                if final_enabled != 1 {
                    return Err(Error::failed(
                        "File Manager enable flag readback does not match",
                    ));
                }
                let expected_key = (*requested).map(Key::byte).unwrap_or(key);
                if final_key != expected_key {
                    return Err(Error::failed("File Manager key readback does not match"));
                }
                let state_text = if final_enabled == 1 {
                    "Enabled DBGFLG"
                } else {
                    "Disabled DBGFLG"
                };
                crate::cli::output::ok(format!("{state_text}; key: {}", Key::label(final_key)));
                Ok(())
            }
            Action::Off { .. } => {
                save_report(
                    &output.join("dbgflg-before.log"),
                    &serde_json::json!({
                        "format": "MoapSTool.sharp-dbgflg.v1",
                        "record": DBGFLG_RECORD,
                        "protocol": args.protocol.as_str(),
                        "enabled": enabled,
                        "key": key,
                    }),
                )?;
                if enabled != 0 {
                    write_field(&mut session, "enabled", 0)?;
                }
                let final_enabled = read_field(&mut session, "enabled")?;
                let final_key = read_field(&mut session, "key")?;
                if final_enabled != 0 {
                    return Err(Error::failed(
                        "File Manager enable flag readback does not match",
                    ));
                }
                if final_key != key {
                    return Err(Error::failed("File Manager key readback does not match"));
                }
                let state_text = if final_enabled == 1 {
                    "Enabled DBGFLG"
                } else {
                    "Disabled DBGFLG"
                };
                crate::cli::output::ok(format!("{state_text}; key: {}", Key::label(final_key)));
                Ok(())
            }
        }
    })();
    session.close();
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_bytes_match_reference() {
        assert_eq!(Key::Digit0.byte(), 0x30);
        assert_eq!(Key::Digit9.byte(), 0x39);
        assert_eq!(Key::Offhook.byte(), 0x62);
        assert_eq!(Key::Power.byte(), 0x63);
        assert_eq!(Key::Shutter.byte(), 0x81);
    }

    #[test]
    fn key_labels_include_known_and_unknown() {
        assert_eq!(Key::label(0x30), "digit0 (0x30)");
        assert_eq!(Key::label(0x62), "offhook (0x62)");
        assert_eq!(Key::label(0x63), "power (0x63)");
        assert_eq!(Key::label(0x9A), "unknown (0x9A)");
        assert_eq!(Key::label(0x00), "unknown (0x00)");
    }

    #[test]
    fn commands_use_three_digit_offsets() {
        assert_eq!(dbgflg_read_command(4), "F952 3 00100001 004 1\r");
        assert_eq!(dbgflg_read_command(6), "F952 3 00100001 006 1\r");
        assert_eq!(dbgflg_write_command(4, 1), "F952 4 00100001 004 1 01\r");
        assert_eq!(dbgflg_write_command(6, 0x62), "F952 4 00100001 006 1 62\r");
    }
}
