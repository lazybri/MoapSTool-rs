//! `sharp raw`: send raw wire bytes on the current link and capture the reply.
//!
//! Mirrors the Sharp half of `function/raw.py`: USB bulk endpoints (automatic
//! for G5, descriptor-selected for G4, or `--ep-out`/`--ep-in` overrides) or a
//! serial port with an explicit device path.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::cli::args::{HexBytes, UsbId, parse_hex_bytes, parse_prefixed_int, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::serial;
use crate::usb::{ConfigInfo, InterfaceSelection, UsbDevice};

use super::{DEFAULT_BAUD, capture_dir, create_new_dir, seconds_to_ms};

const READ_LEN: usize = 16_384;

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
    /// Sharp Maker serial port
    #[arg(long)]
    pub serial_port: Option<String>,
    /// Serial baud rate
    #[arg(long)]
    pub baud: Option<u32>,
    /// USB bulk OUT endpoint address; supply with --ep-in
    #[arg(long)]
    pub ep_out: Option<String>,
    /// USB bulk or interrupt IN endpoint address
    #[arg(long)]
    pub ep_in: Option<String>,
    /// Write timeout and response capture window in seconds
    #[arg(long, default_value_t = 4.0)]
    pub timeout: f64,
    /// New directory for binary captures
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Wire bytes as continuous hex or space separated bytes
    #[arg(value_parser = parse_hex_bytes)]
    pub hex: HexBytes,
}

fn parse_endpoint(value: &str, label: &str) -> Result<u8> {
    let parsed = parse_prefixed_int(value)
        .map_err(|error| Error::usage(format!("invalid {label} {value:?}: {error}")))?;
    u8::try_from(parsed)
        .map_err(|_| Error::usage(format!("{label} {value:?} is outside a byte range")))
}

pub fn endpoint_interface(config: &ConfigInfo, address: u8, types: &[u8]) -> Result<u8> {
    let mut matches = config
        .interfaces
        .iter()
        .filter(|interface| {
            interface.alternate == 0
                && interface.endpoints.iter().any(|endpoint| {
                    endpoint.address == address && types.contains(&endpoint.transfer_type)
                })
        })
        .map(|interface| interface.number);
    let first = matches.next();
    if first.is_none() || matches.next().is_some() {
        return Err(Error::failed(format!(
            "endpoint 0x{address:02X} must be present once on alternate 0 with a supported type"
        )));
    }
    Ok(first.unwrap_or_default())
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    if !args.timeout.is_finite() || args.timeout <= 0.0 || args.timeout > 120.0 {
        return Err(Error::usage("--timeout must be in (0, 120] seconds"));
    }
    let baud = args.baud.unwrap_or(DEFAULT_BAUD);
    if !(1..=4_000_000).contains(&baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    let use_serial = serial::uses_serial(args.serial_port.as_deref());
    if args.baud.is_some() && !use_serial {
        return Err(Error::usage("--baud requires Sharp serial transport"));
    }

    let ep_out = args
        .ep_out
        .as_deref()
        .map(|value| parse_endpoint(value, "--ep-out"))
        .transpose()?;
    let ep_in = args
        .ep_in
        .as_deref()
        .map(|value| parse_endpoint(value, "--ep-in"))
        .transpose()?;
    if ep_out.is_some() != ep_in.is_some() {
        return Err(Error::usage(
            "supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)",
        ));
    }
    if let (Some(out), Some(input)) = (ep_out, ep_in) {
        if use_serial {
            return Err(Error::usage("USB endpoint overrides require USB transport"));
        }
        if !(1..=0x0F).contains(&out) || !(0x81..=0x8F).contains(&input) {
            return Err(Error::usage(
                "supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)",
            ));
        }
    }

    let output = match args.output.clone() {
        Some(path) => {
            create_new_dir(&path)?;
            Some(path)
        }
        None if crate::cli::output::logging_enabled() => {
            let path = capture_dir("logs", "sharp-raw");
            create_new_dir(&path)?;
            Some(path)
        }
        None => None,
    };

    let wire = &args.hex.0;
    let outcome = if use_serial {
        exchange_serial(&args, baud, wire, output.as_deref())
    } else {
        exchange_usb(&args, ep_out, ep_in, wire, output.as_deref())
    };
    outcome
}

fn write_artifact(directory: &Path, name: &str, data: &[u8]) -> Result<()> {
    std::fs::write(directory.join(name), data)?;
    Ok(())
}

fn append_artifact(directory: &Path, name: &str, data: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(directory.join(name))?;
    file.write_all(data)?;
    file.flush()?;
    Ok(())
}

fn exchange_usb(
    args: &Args,
    explicit_out: Option<u8>,
    explicit_in: Option<u8>,
    wire: &[u8],
    output: Option<&Path>,
) -> Result<()> {
    let vid = args.vid.value();
    let pid = args.pid.value();
    let devices = UsbDevice::find_all(vid, pid)?;
    if devices.len() != 1 {
        return Err(Error::failed(
            "raw requires exactly one matching VID/PID device",
        ));
    }
    let mut device = UsbDevice::open(&devices[0])?;
    let outcome = (|| -> Result<()> {
        let config = device.configure(None)?;
        let (ep_out, ep_in) = match (explicit_out, explicit_in) {
            (Some(out), Some(input)) => (out, input),
            _ if args.protocol == Protocol::G4 => {
                let selected = device.select_transport(&config, 0, false, 0)?;
                (selected.bulk_out, selected.bulk_in)
            }
            _ => (0x01, 0x82),
        };
        let out_interface = endpoint_interface(&config, ep_out, &[2])?;
        let in_interface = endpoint_interface(&config, ep_in, &[2, 3])?;
        device.claim(&InterfaceSelection {
            control: out_interface,
            data: in_interface,
            bulk_in: ep_in,
            bulk_out: ep_out,
            notify: None,
        })?;
        crate::cli::output::ok(format!(
            "USB endpoints: OUT 0x{ep_out:02X}, IN 0x{ep_in:02X}"
        ));

        if let Some(directory) = output {
            write_artifact(directory, "request.bin", wire)?;
        }
        crate::cli::output::ok(format!("TX-> {} bytes", wire.len()));
        crate::cli::output::print_hex(wire, 0);
        device.write(ep_out, wire, seconds_to_ms(args.timeout))?;

        let deadline = Instant::now() + Duration::from_secs_f64(args.timeout);
        let mut pending: Vec<u8> = Vec::new();
        let mut offset: usize = 0;
        let mut printed_rx = false;
        while Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let timeout_ms = remaining.as_millis().min(100).max(1) as u64;
            let chunk = device.read(ep_in, READ_LEN, timeout_ms)?;
            if chunk.is_empty() {
                continue;
            }
            if let Some(directory) = output {
                append_artifact(directory, &format!("ep-{ep_in:02x}-in.bin"), &chunk)?;
            }
            if !printed_rx {
                crate::cli::output::ok("RX->");
                printed_rx = true;
            }
            pending.extend_from_slice(&chunk);
            let end = pending.len() / 16 * 16;
            if end > 0 {
                crate::cli::output::print_hex(&pending[..end], offset as u64);
                offset += end;
                pending.drain(..end);
            }
        }
        crate::cli::output::print_hex(&pending, offset as u64);
        offset += pending.len();
        if offset == 0 {
            return Err(Error::failed("No response bytes received before timeout"));
        }
        crate::cli::output::ok(format!("Received {offset} bytes"));
        Ok(())
    })();
    device.close();
    outcome
}

fn exchange_serial(args: &Args, baud: u32, wire: &[u8], output: Option<&Path>) -> Result<()> {
    let info = serial::selected_port(
        args.vid.value(),
        args.pid.value(),
        args.serial_port.as_deref(),
    )?;
    let mut stream = serial::open(&info, baud, seconds_to_ms(args.timeout))?;
    crate::cli::output::ok(format!("Sharp Maker serial: {}", info.device));

    if let Some(directory) = output {
        write_artifact(directory, "request.bin", wire)?;
    }
    crate::cli::output::ok(format!("TX-> {} bytes", wire.len()));
    crate::cli::output::print_hex(wire, 0);
    stream.write_all(wire)?;

    let deadline = Instant::now() + Duration::from_secs_f64(args.timeout);
    let mut pending: Vec<u8> = Vec::new();
    let mut offset: usize = 0;
    let mut printed_rx = false;
    while Instant::now() < deadline {
        let chunk = stream.read_available(READ_LEN)?;
        if chunk.is_empty() {
            continue;
        }
        if let Some(directory) = output {
            append_artifact(directory, "serial-in.bin", &chunk)?;
        }
        if !printed_rx {
            crate::cli::output::ok("RX->");
            printed_rx = true;
        }
        pending.extend_from_slice(&chunk);
        let end = pending.len() / 16 * 16;
        if end > 0 {
            crate::cli::output::print_hex(&pending[..end], offset as u64);
            offset += end;
            pending.drain(..end);
        }
    }
    crate::cli::output::print_hex(&pending, offset as u64);
    offset += pending.len();
    if offset == 0 {
        return Err(Error::failed("No response bytes received before timeout"));
    }
    crate::cli::output::ok(format!("Received {offset} bytes"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usb::{EndpointInfo, InterfaceInfo};

    fn config(interfaces: Vec<InterfaceInfo>) -> ConfigInfo {
        ConfigInfo {
            configuration_value: 1,
            interfaces,
        }
    }

    fn interface(number: u8, endpoints: Vec<EndpointInfo>) -> InterfaceInfo {
        InterfaceInfo {
            number,
            alternate: 0,
            class: 0xFF,
            endpoints,
            union: Vec::new(),
            modes: Vec::new(),
        }
    }

    fn endpoint(address: u8, transfer_type: u8) -> EndpointInfo {
        EndpointInfo {
            address,
            transfer_type,
            max_packet: 512,
        }
    }

    #[test]
    fn endpoint_lookup_requires_a_unique_match() {
        let info = config(vec![
            interface(0, vec![endpoint(0x01, 2), endpoint(0x81, 2)]),
            interface(1, vec![endpoint(0x82, 3)]),
        ]);
        assert_eq!(endpoint_interface(&info, 0x01, &[2]).unwrap(), 0);
        assert_eq!(endpoint_interface(&info, 0x82, &[2, 3]).unwrap(), 1);
        assert!(endpoint_interface(&info, 0x83, &[2, 3]).is_err());
    }

    #[test]
    fn parses_hex_and_prefixed_endpoints() {
        assert_eq!(parse_endpoint("0x82", "--ep-in").unwrap(), 0x82);
        assert_eq!(parse_endpoint("1", "--ep-out").unwrap(), 1);
        assert!(parse_endpoint("300", "--ep-in").is_err());
    }
}
