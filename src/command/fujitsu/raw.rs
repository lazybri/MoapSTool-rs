//! `fujitsu raw`: send raw wire bytes on the current link and capture the
//! response.
//!
//! Ported from `function/raw.py`. The Python tool builds a generic
//! `USBTransport`, optionally borrowing the Maker endpoint pair, writes the
//! caller's bytes verbatim and prints every response chunk as HEX | ASCII.
//! `MakerCmdClient` does not expose its raw endpoint pair or unwrapped
//! transfers, so this module performs the descriptor scan itself with the same
//! candidate ordering as the reference tool.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use super::console;
use crate::cli::args::{
    HexBytes, Port, UsbId, parse_hex_bytes, parse_int, parse_port, parse_usb_id,
};
use crate::cli::output;
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::usb::{ConfigInfo, InterfaceSelection, UsbDevice};

const READ_SIZE: usize = 16384;
const CHUNK_POLL_MS: u64 = 100;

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
    /// Bulk OUT endpoint address (0x01..0x0F); supply with --ep-in.
    #[arg(long = "ep-out", value_parser = parse_int)]
    pub ep_out: Option<u64>,
    /// Bulk/interrupt IN endpoint address (0x81..0x8F).
    #[arg(long = "ep-in", value_parser = parse_int)]
    pub ep_in: Option<u64>,
    /// Write timeout and response capture window in seconds (0..=120).
    #[arg(long, default_value_t = 4.0)]
    pub timeout: f64,
    /// New directory for binary captures.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Wire bytes as continuous hex or whitespace-separated bytes.
    #[arg(value_parser = parse_hex_bytes)]
    pub hex: HexBytes,
    #[arg(short, long)]
    pub verbose: bool,
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite() || args.timeout <= 0.0 || args.timeout > 120.0 {
        return Err(Error::usage("--timeout must be in (0, 120] seconds"));
    }
    let _ = args.verbose;

    if args.ep_out.is_some() || args.ep_in.is_some() {
        let Some(out) = args.ep_out else {
            return Err(Error::usage(
                "supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)",
            ));
        };
        let Some(incoming) = args.ep_in else {
            return Err(Error::usage(
                "supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)",
            ));
        };
        if !(1..=0x0F).contains(&out) || !(0x81..=0x8F).contains(&incoming) {
            return Err(Error::usage(
                "supply both --ep-out (0x01..0x0F) and --ep-in (0x81..0x8F)",
            ));
        }
        if args.port.0 != 0 {
            return Err(Error::usage(
                "USB endpoint overrides replace logical port selection",
            ));
        }
    } else if args.protocol.uses_mcpc_entry() && args.port.0 != 0 {
        return Err(Error::usage(format!(
            "{} uses --port 0; specify endpoint addresses for another USB pair",
            args.protocol
        )));
    }

    let devices = UsbDevice::find_all(args.vid.value(), args.pid.value())?;
    if devices.len() != 1 {
        return Err(Error::failed(
            "raw requires exactly one matching VID/PID device",
        ));
    }
    let mut usb = UsbDevice::open(&devices[0])?;
    let config = usb.configure(None)?;

    let (bulk_out, bulk_in, control, data, notify) =
        if let (Some(out), Some(incoming)) = (args.ep_out, args.ep_in) {
            let out = out as u8;
            let incoming = incoming as u8;
            let out_interface = endpoint_interface(&config, out, &[2])?;
            let in_interface = endpoint_interface(&config, incoming, &[2, 3])?;
            (out, incoming, out_interface, in_interface, None)
        } else if args.protocol.uses_g2_profile() {
            // `MakerCmdClient.connect(negotiate=False)` leaves G1/G2 on the
            // default entry endpoints instead of selecting a descriptor pair.
            let out = 0x03u8;
            let incoming = 0x82u8;
            let out_interface = endpoint_interface(&config, out, &[2])?;
            let in_interface = endpoint_interface(&config, incoming, &[2, 3])?;
            (out, incoming, out_interface, in_interface, None)
        } else {
            let candidate = select_endpoints(&config, args.protocol, args.port.0)?;
            // The reference raw path claims only the interface owning the two
            // bulk endpoints (it never issues control requests).
            (
                candidate.bulk_out,
                candidate.bulk_in,
                candidate.data,
                candidate.data,
                Some(candidate.notify),
            )
        };

    usb.claim(&InterfaceSelection {
        control,
        data,
        bulk_in,
        bulk_out,
        notify,
    })?;
    crate::command::fujitsu::info_stderr(format!(
        "USB endpoints: OUT 0x{bulk_out:02X}, IN 0x{bulk_in:02X}"
    ));

    let output_dir = match &args.output {
        Some(directory) => Some(directory.clone()),
        None if output::logging_enabled() => Some(PathBuf::from(format!(
            "logs/fujitsu-raw-{}",
            crate::command::fujitsu::time_ns()
        ))),
        None => None,
    };
    if let Some(directory) = &output_dir {
        if directory.exists() {
            return Err(Error::failed(format!(
                "output already exists: {}",
                directory.display()
            )));
        }
        std::fs::create_dir_all(directory)?;
        std::fs::write(directory.join("request.bin"), &args.hex.0)?;
    }

    exchange(
        &mut usb,
        bulk_out,
        bulk_in,
        &args.hex.0,
        args.timeout,
        output_dir.as_deref(),
    )?;

    if let Some(directory) = &output_dir {
        let resolved = directory
            .canonicalize()
            .unwrap_or_else(|_| directory.clone());
        console(format!("Capture: {}", resolved.display()));
    }
    Ok(())
}

fn exchange(
    usb: &mut UsbDevice,
    bulk_out: u8,
    bulk_in: u8,
    wire: &[u8],
    timeout: f64,
    output_dir: Option<&Path>,
) -> Result<()> {
    console(format!("TX-> {} bytes", wire.len()));
    output::print_hex(wire, 0);
    usb.write(bulk_out, wire, crate::command::fujitsu::timeout_ms(timeout))?;

    let deadline = Instant::now() + Duration::from_secs_f64(timeout);
    let mut pending: Vec<u8> = Vec::new();
    let mut offset: usize = 0;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        let poll = ((remaining.as_secs_f64() * 1000.0).ceil() as u64).clamp(1, CHUNK_POLL_MS);
        let chunk = usb.read(bulk_in, READ_SIZE, poll)?;
        if chunk.is_empty() {
            continue;
        }
        if offset == 0 && pending.is_empty() {
            console("RX->");
        }
        if let Some(directory) = output_dir {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(directory.join(format!("ep-{bulk_in:02x}-in.bin")))?;
            file.write_all(&chunk)?;
        }
        pending.extend_from_slice(&chunk);
        let aligned = pending.len() / 16 * 16;
        if aligned > 0 {
            output::print_hex(&pending[..aligned], offset as u64);
            offset += aligned;
            pending = pending.split_off(aligned);
        }
    }
    output::print_hex(&pending, offset as u64);

    let received = offset + pending.len();
    if received == 0 {
        return Err(Error::failed("No response bytes received before timeout"));
    }
    console(format!("Received {received} bytes"));
    Ok(())
}

fn endpoint_interface(config: &ConfigInfo, address: u8, types: &[u8]) -> Result<u8> {
    let matches: Vec<u8> = config
        .interfaces
        .iter()
        .filter(|interface| {
            interface.alternate == 0
                && interface.endpoints.iter().any(|endpoint| {
                    endpoint.address == address && types.contains(&endpoint.transfer_type)
                })
        })
        .map(|interface| interface.number)
        .collect();
    if matches.len() != 1 {
        return Err(Error::failed(format!(
            "endpoint 0x{address:02X} must be present once on alternate 0 with a supported type"
        )));
    }
    Ok(matches[0])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RawCandidate {
    port: u8,
    control: u8,
    data: u8,
    notify: u8,
    bulk_in: u8,
    bulk_out: u8,
    mode: u8,
}

/// Port of `MakerCmdClient._select_fujitsu_maker_transports` limited to the
/// first candidate for the requested logical port.
fn select_endpoints(config: &ConfigInfo, protocol: Protocol, port: u8) -> Result<RawCandidate> {
    let supported: &[u8] = if protocol.uses_mcpc_entry() {
        &[0xC0, 0x60, 0x01]
    } else {
        &[0x60, 0x01]
    };

    let mut control_numbers: Vec<u8> = config
        .interfaces
        .iter()
        .filter(|interface| {
            interface.alternate == 0
                && !interface.union.is_empty()
                && interface
                    .endpoints
                    .iter()
                    .any(|endpoint| endpoint.transfer_type == 3 && endpoint.address & 0x80 != 0)
        })
        .map(|interface| interface.number)
        .collect();
    control_numbers.sort_unstable();
    control_numbers.dedup();
    let control_ports: HashMap<u8, u8> = control_numbers
        .iter()
        .enumerate()
        .map(|(index, number)| (*number, index as u8))
        .collect();

    let mut candidates = Vec::new();
    for control in &config.interfaces {
        if control.alternate != 0 || control.union.is_empty() {
            continue;
        }
        if !supported.iter().any(|mode| control.modes.contains(mode)) {
            continue;
        }
        if control.union.first() != Some(&control.number) {
            continue;
        }
        let notify: Vec<u8> = control
            .endpoints
            .iter()
            .filter(|endpoint| endpoint.transfer_type == 3 && endpoint.address & 0x80 != 0)
            .map(|endpoint| endpoint.address)
            .collect();
        for slave in &control.union[1..] {
            let Some(data) = config
                .interfaces
                .iter()
                .find(|interface| interface.number == *slave && interface.alternate == 0)
            else {
                continue;
            };
            let incoming: Vec<u8> = data
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 != 0)
                .map(|endpoint| endpoint.address)
                .collect();
            let outgoing: Vec<u8> = data
                .endpoints
                .iter()
                .filter(|endpoint| endpoint.transfer_type == 2 && endpoint.address & 0x80 == 0)
                .map(|endpoint| endpoint.address)
                .collect();
            if notify.len() != 1 || incoming.len() != 1 || outgoing.len() != 1 {
                continue;
            }
            for &mode in supported {
                if !control.modes.contains(&mode) {
                    continue;
                }
                candidates.push(RawCandidate {
                    port: control_ports
                        .get(&control.number)
                        .copied()
                        .unwrap_or(control.number / 2),
                    control: control.number,
                    data: *slave,
                    notify: notify[0],
                    bulk_in: incoming[0],
                    bulk_out: outgoing[0],
                    mode,
                });
            }
        }
    }

    if candidates.is_empty() {
        return Err(Error::failed(
            "Maker descriptor has no usable Maker CDC pair",
        ));
    }
    candidates
        .into_iter()
        .find(|candidate| candidate.port == port)
        .ok_or_else(|| Error::failed(format!("Maker logical port {port} is not advertised")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usb::{EndpointInfo, InterfaceInfo};

    fn endpoint(address: u8, transfer_type: u8) -> EndpointInfo {
        EndpointInfo {
            address,
            transfer_type,
            max_packet: 64,
        }
    }

    fn interface(
        number: u8,
        endpoints: Vec<EndpointInfo>,
        union: Vec<u8>,
        modes: Vec<u8>,
    ) -> InterfaceInfo {
        InterfaceInfo {
            number,
            alternate: 0,
            class: 0,
            endpoints,
            union,
            modes,
        }
    }

    fn maker_config(modes_a: Vec<u8>, modes_b: Vec<u8>) -> ConfigInfo {
        ConfigInfo {
            configuration_value: 1,
            interfaces: vec![
                interface(0, vec![endpoint(0x81, 3)], vec![0, 1], modes_a),
                interface(
                    1,
                    vec![endpoint(0x82, 2), endpoint(0x03, 2)],
                    vec![],
                    vec![],
                ),
                interface(2, vec![endpoint(0x86, 3)], vec![2, 3], modes_b),
                interface(
                    3,
                    vec![endpoint(0x88, 2), endpoint(0x08, 2)],
                    vec![],
                    vec![],
                ),
            ],
        }
    }

    #[test]
    fn selects_first_candidate_per_port() {
        let config = maker_config(vec![0xC0], vec![0x60]);
        let primary = select_endpoints(&config, Protocol::G4, 0).unwrap();
        assert_eq!(primary.control, 0);
        assert_eq!(primary.data, 1);
        assert_eq!(primary.notify, 0x81);
        assert_eq!(primary.bulk_in, 0x82);
        assert_eq!(primary.bulk_out, 0x03);
        assert_eq!(primary.mode, 0xC0);

        let secondary = select_endpoints(&config, Protocol::G4, 1).unwrap();
        assert_eq!(secondary.control, 2);
        assert_eq!(secondary.bulk_in, 0x88);
        assert_eq!(secondary.bulk_out, 0x08);
    }

    #[test]
    fn g5_only_accepts_mode60_and_one() {
        let config = maker_config(vec![0xC0], vec![0x60, 0x01]);
        let selected = select_endpoints(&config, Protocol::G5, 1).unwrap();
        assert_eq!(selected.mode, 0x60);
        let error = select_endpoints(&config, Protocol::G5, 0).unwrap_err();
        assert!(error.to_string().contains("logical port 0"));
    }

    #[test]
    fn finds_unique_endpoint_interfaces() {
        let config = maker_config(vec![0xC0], vec![0x60]);
        assert_eq!(endpoint_interface(&config, 0x03, &[2]).unwrap(), 1);
        assert_eq!(endpoint_interface(&config, 0x81, &[2, 3]).unwrap(), 0);
        assert!(endpoint_interface(&config, 0x84, &[2, 3]).is_err());
    }
}
