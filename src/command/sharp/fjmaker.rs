//! `sharp fjmaker`: request Maker Command over the normal-mode C0 link.
//!
//! Sequence from `function/sharp_fjmaker.py`: activate C0, write
//! `FF FE 6C / 83 01`, wait 8 seconds, write `C1 01 82`, wait for USB
//! re-enumeration (`REBOOT_SETTLE_SECONDS`), then open the Maker Command link
//! and read `CGetVersion`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::version::{VERSION_REQUEST, decode_reply};
use crate::protocol::makercmd::{MakerCmdClient, Timing};
use crate::protocol::mcpc::{HOST_ROUTE, LengthEndian, frame};
use crate::protocol::shtestmode::entry;
use crate::usb::UsbDevice;

use super::{capture_dir, create_new_dir, positive_seconds, save_report, seconds_to_ms};

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id in normal mode
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// Sharp protocol profile (G5 only)
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: Protocol,
    /// USB I/O timeout in seconds
    #[arg(long, default_value_t = 4.0)]
    pub timeout: f64,
    /// USB re-enumeration timeout in seconds
    #[arg(long, default_value_t = 90.0)]
    pub entry_timeout: f64,
    /// New directory for the entry capture
    #[arg(long)]
    pub output: Option<PathBuf>,
}

pub fn run(args: Args) -> Result<()> {
    if args.protocol != Protocol::G5 {
        return Err(Error::usage("FJMaker uses the Sharp G5 MakerCmd path"));
    }
    positive_seconds(args.timeout, "timeout")?;
    positive_seconds(args.entry_timeout, "entry-timeout")?;
    let timeout_ms = seconds_to_ms(args.timeout);
    let vid = args.vid.value();
    let pid = args.pid.value();

    let output = match args.output.clone() {
        Some(path) => Some(path),
        None if crate::cli::output::logging_enabled() => {
            Some(capture_dir("captures", "sharp-fjmaker"))
        }
        None => None,
    };
    if let Some(path) = &output {
        create_new_dir(path)?;
    }

    let mut result = serde_json::json!({
        "vid": format!("0x{vid:x}"),
        "pid": format!("0x{pid:x}"),
        "preparation_written": false,
        "switch_attempted": false,
        "switch_written": false,
        "maker_command_verified": false,
    });

    let outcome = (|| -> Result<()> {
        let preparation = frame([0xFF, 0xFE, 0x6C], &[0x83, 0x01], LengthEndian::Big)?;
        let switch = frame(HOST_ROUTE, &[0xC1, 0x01, 0x82], LengthEndian::Big)?;
        if let Some(path) = &output {
            std::fs::write(path.join("movement-start.bin"), &preparation)?;
            result["preparation_written"] = serde_json::json!(true);
        }
        // The entry helper writes the preparation frame, waits 8 seconds and
        // writes the mode-switch request, all over normal-mode C0.
        entry::enter_fjmaker(entry::EntryOptions {
            vid,
            pid,
            timeout_ms,
            ..Default::default()
        })?;
        if let Some(path) = &output {
            std::fs::write(path.join("mode-switch-request.bin"), &switch)?;
        }
        result["preparation_written"] = serde_json::json!(true);
        result["switch_attempted"] = serde_json::json!(true);
        result["switch_written"] = serde_json::json!(true);

        let info = wait_reenumeration(vid, pid, Duration::from_secs_f64(args.entry_timeout))?;
        let _ = info; // `connect_after_switch` settles for REBOOT_SETTLE_SECONDS.
        std::thread::sleep(Duration::from_secs(Timing::default().reboot_settle_secs));

        // Re-enter Maker Command: query normal-mode C0, then the normal G5
        // entry and version verification (the Python `_connect_fujitsu_maker`).
        let mut client = MakerCmdClient::connect(
            vid,
            pid,
            Protocol::G5,
            0,
            true,
            timeout_ms,
            args.entry_timeout.max(1.0) as u64,
        )?;
        let version = client
            .request(&VERSION_REQUEST)
            .and_then(|reply| decode_reply(&reply));
        drop(client);
        let version = version?;
        result["maker_command_verified"] = serde_json::json!(true);
        result["version"] = serde_json::json!({
            "raw_hex": hex::encode(&version.raw),
            "blocks": version.blocks,
        });
        Ok(())
    })();

    if let Some(path) = &output {
        save_report(&path.join("result.log"), &result)?;
    }
    match outcome {
        Ok(()) => {
            let capture = output
                .as_ref()
                .map(|path| format!(". Capture: {}", path.display()))
                .unwrap_or_default();
            crate::cli::output::ok(format!("FJMaker ready (CGetVersion){capture}"));
            Ok(())
        }
        Err(error) => {
            result["error"] = serde_json::json!(error.to_string());
            if let Some(path) = &output {
                let _ = save_report(&path.join("result.log"), &result);
            }
            Err(error)
        }
    }
}

/// `_wait_reenumeration`: wait for disappearance then reappearance.
fn wait_reenumeration(vid: u16, pid: u16, timeout: Duration) -> Result<()> {
    let deadline = Instant::now() + timeout;
    let mut absent = false;
    loop {
        let present = UsbDevice::find_all(vid, pid)
            .map(|devices| !devices.is_empty())
            .unwrap_or(false);
        if !present {
            absent = true;
        } else if absent {
            return Ok(());
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Error::failed("USB re-enumeration was not confirmed"));
        }
        std::thread::sleep(
            deadline
                .saturating_duration_since(now)
                .min(Duration::from_millis(200)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preparation_frame_matches_reference() {
        let wire = frame([0xFF, 0xFE, 0x6C], &[0x83, 0x01], LengthEndian::Big).unwrap();
        assert_eq!(hex::encode_upper(&wire), "FFFDEFFDEE6C00028301FE");
    }
}
