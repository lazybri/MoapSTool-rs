//! `fujitsu version`: read the `C2 01 00` MakerCmd version blocks.
//!
//! Ported from `function/versions.py` (`fujitsu_versions`).

use std::path::PathBuf;
use std::time::Duration;

use super::console;
use crate::cli::args::{Port, UsbId, parse_port, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;
use crate::protocol::makercmd::version::{VERSION_REQUEST, decode_reply};

/// Only selector 0 is in the recovered CGetVersion allow list.
const VERSION_SELECTORS: [u8; 1] = [0];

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
    /// Seconds between queries (0..=30).
    #[arg(long, default_value_t = 1.0)]
    pub interval: f64,
    /// New directory for request/response binary captures.
    #[arg(long)]
    pub output: Option<PathBuf>,
    #[arg(short, long)]
    pub verbose: bool,
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite()
        || args.timeout <= 0.0
        || args.timeout > 120.0
        || !args.interval.is_finite()
        || args.interval < 0.0
        || args.interval > 30.0
    {
        return Err(Error::usage("timeout/interval outside bounds"));
    }
    if let Some(directory) = &args.output {
        if directory.exists() {
            return Err(Error::failed(format!(
                "output already exists: {}",
                directory.display()
            )));
        }
        std::fs::create_dir_all(directory)?;
    }
    let capture = match (&args.output, crate::cli::output::logging_enabled()) {
        (Some(directory), _) => Some(directory.clone()),
        (None, true) => Some(PathBuf::from(format!(
            "captures/fujitsu-version-{}",
            crate::command::fujitsu::time_ns()
        ))),
        (None, false) => None,
    };
    if let Some(directory) = &capture {
        std::fs::create_dir_all(directory)?;
    }

    let mut client = MakerCmdClient::connect(
        args.vid.value(),
        args.pid.value(),
        args.protocol,
        args.port.0,
        false,
        crate::command::fujitsu::timeout_ms(args.timeout),
        120,
    )?;

    let log_path = crate::cli::output::logging_enabled()
        .then(|| {
            capture
                .as_ref()
                .map(|directory| directory.join("events.log"))
        })
        .flatten();
    client.set_trace(args.verbose, log_path);

    for selector in VERSION_SELECTORS {
        // `version_request`: only selector 0 exists, and it is `C2 01 00`.
        let request = if selector == 0 {
            VERSION_REQUEST.to_vec()
        } else {
            vec![0xC2, 0x01, selector]
        };
        let stem = format!("version-{selector:02x}");
        if let Some(directory) = &capture {
            std::fs::write(directory.join(format!("{stem}-request.bin")), &request)?;
        }

        let response = client.request(&request)?;
        if let Some(directory) = &capture {
            std::fs::write(directory.join(format!("{stem}-response.bin")), &response)?;
        }

        let version = decode_reply(&response)?;
        console(format!(
            "Version {selector:02X}: {}",
            display_blocks(&version.blocks)
        ));

        std::thread::sleep(Duration::from_secs_f64(args.interval));
    }

    if let Some(directory) = &capture {
        let resolved = directory
            .canonicalize()
            .unwrap_or_else(|_| directory.clone());
        console(format!("Capture: {}", resolved.display()));
    }
    Ok(())
}

fn display_blocks(blocks: &[String]) -> String {
    let parts: Vec<&str> = blocks
        .iter()
        .map(|block| block.trim())
        .filter(|block| !block.is_empty())
        .collect();
    if parts.is_empty() {
        "No version data".to_string()
    } else {
        parts.join(" | ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_nonempty_blocks() {
        let blocks = vec![
            "HOLLYWOOD".to_string(),
            String::new(),
            "H_D1_009".to_string(),
        ];
        assert_eq!(display_blocks(&blocks), "HOLLYWOOD | H_D1_009");
    }

    #[test]
    fn empty_blocks_report_no_data() {
        assert_eq!(display_blocks(&[]), "No version data");
        assert_eq!(display_blocks(&[" ".to_string()]), "No version data");
    }
}
