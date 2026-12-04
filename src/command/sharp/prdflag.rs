//! `sharp prdflag`: read or toggle the Sharp production flag (`F000`).
//!
//! Mirrors `function/sharp_prdflag.py`: `F000 0` reads, `F000 *` enables and
//! `F000 #` disables, with an immediate readback after a write.

use std::path::PathBuf;

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::DEFAULT_LOCAL_FIELD;

use super::{
    DEFAULT_BAUD, Session, create_new_dir, default_capture_dir, positive_seconds, save_report,
    seconds_to_ms, sharp_options,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum State {
    Read,
    On,
    Off,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::On => "on",
            Self::Off => "off",
        }
    }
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
    /// read, on or off (defaults to read)
    #[arg(value_enum, default_value = "read")]
    pub state: State,
    /// Confirm writing the production flag
    #[arg(long)]
    pub yes: bool,
}

pub fn prdflag_command(parameter: char) -> String {
    format!("F000 {parameter}\r")
}

fn prdflag_request(session: &mut Session, parameter: char) -> Result<bool> {
    if !matches!(parameter, '0' | '*' | '#') {
        return Err(Error::usage("F000 parameter must be 0, * or #"));
    }
    let command = prdflag_command(parameter);
    let reply = session.local(command.as_bytes(), DEFAULT_LOCAL_FIELD)?;
    if reply.status != 0 {
        return Err(Error::failed(
            "F000 missing, rejected or incomplete local response",
        ));
    }
    let text = reply.text_lossy();
    let text = text.trim_matches(|character| character == '\r' || character == '\n');
    match text {
        "ON" => Ok(true),
        "OFF" => Ok(false),
        other => Err(Error::failed(format!(
            "F000 returned unexpected text: {other:?}"
        ))),
    }
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    positive_seconds(args.timeout, "timeout")?;
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    if args.state != State::Read && !args.yes {
        return Err(Error::usage(
            "F000 on/off writes the production flag and requires --yes",
        ));
    }
    let timeout_ms = seconds_to_ms(args.timeout);
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_capture_dir("shtest"));
    create_new_dir(&output)?;

    let mut result = serde_json::json!({
        "command": "F000",
        "field": "0x1000",
        "action": args.state.as_str(),
        "complete": false,
        "write_attempted": false,
        "write_reply_verified": false,
        "readback_verified": false,
    });
    let log_path = output.join("prdflag.log");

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

    let trace_log_path = super::trace_log("sharp-prdflag", args.output.as_deref());
    session.set_trace(args.verbose, trace_log_path.clone());
    if let Some(path) = &trace_log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }

    let outcome = (|| -> Result<()> {
        if !session.prepare_session()? {
            return Err(Error::failed("F194 did not confirm session preparation"));
        }
        let before = prdflag_request(&mut session, '0')?;
        result["before"] = serde_json::json!(if before { "ON" } else { "OFF" });
        let mut message = format!("PRDFLAG: {}", if before { "ON" } else { "OFF" });

        if args.state != State::Read {
            let target = args.state == State::On;
            result["target"] = serde_json::json!(if target { "ON" } else { "OFF" });
            if before == target {
                result["write_skipped_already_matches"] = serde_json::json!(true);
                message.push_str(" (already set)");
            } else {
                let parameter = if target { '*' } else { '#' };
                result["write_attempted"] = serde_json::json!(true);
                result["write_parameter"] = serde_json::json!(parameter.to_string());
                save_report(&log_path, &result)?;
                let reply = prdflag_request(&mut session, parameter)?;
                if reply != target {
                    return Err(Error::failed(
                        "F000 write response does not match requested state",
                    ));
                }
                result["write_reply_verified"] = serde_json::json!(true);
                let after = prdflag_request(&mut session, '0')?;
                result["readback"] = serde_json::json!(if after { "ON" } else { "OFF" });
                if after != target {
                    return Err(Error::failed(
                        "F000 immediate readback does not match requested state",
                    ));
                }
                result["readback_verified"] = serde_json::json!(true);
                message.push_str(" -> ");
                message.push_str(if after { "ON" } else { "OFF" });
                message.push_str(" (verified)");
            }
        }

        result["complete"] = serde_json::json!(true);
        save_report(&log_path, &result)?;
        crate::cli::output::ok(message);
        Ok(())
    })();
    session.close();
    match outcome {
        Ok(()) => Ok(()),
        Err(error) => {
            result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
            let _ = save_report(&log_path, &result);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_match_reference() {
        assert_eq!(prdflag_command('0'), "F000 0\r");
        assert_eq!(prdflag_command('*'), "F000 *\r");
        assert_eq!(prdflag_command('#'), "F000 #\r");
    }
}
