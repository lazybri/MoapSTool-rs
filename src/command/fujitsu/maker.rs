//! `fujitsu maker`: negotiate and enter Fujitsu Maker mode.
//!
//! Ported from `function/fujitsu_maker.py`; all wire work happens in
//! [`MakerCmdClient::connect`] with `negotiate = true`.

use super::console;
use crate::cli::args::{Port, UsbId, parse_port, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;

#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id (decimal or 0x-prefixed hex).
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    /// USB product id (decimal or 0x-prefixed hex).
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    /// Maker protocol profile.
    #[arg(long)]
    pub protocol: Protocol,
    /// Logical Maker port (0..=2).
    #[arg(long, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    /// Per-command timeout in seconds.
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Maximum wait for USB re-enumeration during mode entry, in seconds.
    #[arg(long = "maker-wait", default_value_t = 120.0)]
    pub maker_wait: f64,
    #[arg(short, long)]
    pub verbose: bool,
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite()
        || args.timeout <= 0.0
        || !args.maker_wait.is_finite()
        || args.maker_wait <= 0.0
    {
        return Err(Error::usage(
            "timeout and maker-wait must be positive and finite",
        ));
    }
    let log_path = crate::cli::output::logging_enabled().then(|| {
        std::path::PathBuf::from(format!(
            "captures/fujitsu-maker-{}",
            crate::command::fujitsu::time_ns()
        ))
        .join("events.log")
    });
    let client = MakerCmdClient::connect_traced(
        args.vid.value(),
        args.pid.value(),
        args.protocol,
        args.port.0,
        true,
        crate::command::fujitsu::timeout_ms(args.timeout),
        args.maker_wait.max(1.0) as u64,
        args.verbose,
        log_path.clone(),
    )?;
    if let Some(path) = &log_path {
        console(format!("Log: {}", path.display()));
    }

    console(format!(
        "Fujitsu Maker ready at {:04X}:{:04X} ({}, port {})",
        args.vid.value(),
        args.pid.value(),
        args.protocol,
        args.port.0
    ));
    drop(client);
    Ok(())
}
