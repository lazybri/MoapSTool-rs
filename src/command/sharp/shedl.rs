//! `sharp shedl`: send the Sharp downloader entry request over normal USB C0.
//!
//! Mirrors `function/sharp_shedl.py`: activate the normal-mode MCPC link and
//! write `55 00 42 / 01`.

use std::path::PathBuf;

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::Result;
use crate::protocol::mcpc::{LengthEndian, frame};
use crate::protocol::shtestmode::entry;

use super::{create_new_dir, default_capture_dir, positive_seconds, save_report, seconds_to_ms};

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id in normal mode
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// USB I/O timeout in seconds
    #[arg(long, default_value_t = 4.0)]
    pub timeout: f64,
    /// New directory for the entry capture
    #[arg(long)]
    pub output: Option<PathBuf>,
}

pub fn run(args: Args) -> Result<()> {
    positive_seconds(args.timeout, "timeout")?;
    let timeout_ms = seconds_to_ms(args.timeout);
    let vid = args.vid.value();
    let pid = args.pid.value();
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_capture_dir("sharp-shedl"));
    create_new_dir(&output)?;

    let wire = frame([0x55, 0x00, 0x42], &[0x01], LengthEndian::Big)?;
    std::fs::write(output.join("shedl-request.bin"), &wire)?;

    let mut result = serde_json::json!({
        "vid": format!("0x{vid:x}"),
        "pid": format!("0x{pid:x}"),
        "write_attempted": true,
        "request_written": false,
    });

    let outcome = entry::enter_shedl(entry::EntryOptions {
        vid,
        pid,
        timeout_ms,
        ..Default::default()
    });
    match outcome {
        Ok(()) => {
            result["request_written"] = serde_json::json!(true);
            save_report(&output.join("result.log"), &result)?;
            crate::cli::output::ok(format!("SHEDL request sent. Capture: {}", output.display()));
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
    fn shedl_frame_matches_reference() {
        let wire = frame([0x55, 0x00, 0x42], &[0x01], LengthEndian::Big).unwrap();
        assert_eq!(hex::encode_upper(&wire), "FF550042000101FE");
    }
}
