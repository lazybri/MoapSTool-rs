//! `fujitsu nv`: bounded CCPU NV fragmentation / memory access.
//!
//! Ported from `function/nv.py`. All request payloads are built locally (the
//! same `C4 02/03/04/05` frames) and sent through
//! [`MakerCmdClient::request`]; the dump path adds the reference tool's
//! paced requests and resumable `manifest.json` layout.

use std::collections::HashSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::console;
use crate::cli::args::{
    HexBytes, Port, UsbId, parse_hex_bytes, parse_int, parse_port, parse_usb_id,
};
use crate::cli::output;
use crate::error::{Error, Result};
use crate::io_util;
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;

/// Largest NV fragment accepted by the device (`function/nv.py:MAX_FRAGMENT`).
pub const MAX_FRAGMENT: u64 = 0x7FD;
/// Largest single memory transfer.
pub const MEMORY_LIMIT: u64 = 2000;
/// CCPU-protected window (inclusive start, exclusive end).
pub const PROTECTED_START: u64 = 0x61E8_0000;
pub const PROTECTED_END: u64 = 0x61F0_0000;

const NOR_TABLE_UNIT: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    key: [u64; 3],
    size: u64,
}

impl Record {
    fn name(&self) -> String {
        format!(
            "{:02}_{:02}_{:02}.bin",
            self.key[0], self.key[1], self.key[2]
        )
    }

    fn key_json(&self) -> Value {
        Value::Array(self.key.iter().map(|value| Value::from(*value)).collect())
    }

    fn display_key(&self) -> String {
        self.key
            .iter()
            .map(|value| value.to_string())
            .collect::<Vec<_>>()
            .join("/")
    }
}

#[derive(clap::Args, Debug)]
pub struct Args {
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    #[arg(long)]
    pub protocol: Protocol,
    /// Maker logical port.
    #[arg(long, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    /// Per-command timeout in seconds.
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    #[arg(short, long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Read one NV fragment.
    Read {
        #[arg(value_parser = parse_int)]
        area: u64,
        #[arg(value_parser = parse_int)]
        group: u64,
        #[arg(value_parser = parse_int)]
        item: u64,
        #[arg(value_parser = parse_int)]
        offset: u64,
        #[arg(value_parser = parse_int)]
        length: u64,
        /// Save returned bytes instead of printing HEX | ASCII.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Read, write and verify one NV fragment.
    Write {
        #[arg(value_parser = parse_int)]
        area: u64,
        #[arg(value_parser = parse_int)]
        group: u64,
        #[arg(value_parser = parse_int)]
        item: u64,
        #[arg(value_parser = parse_int)]
        offset: u64,
        #[arg(value_parser = parse_hex_bytes)]
        hex_data: HexBytes,
        /// Save the verified readback bytes.
        #[arg(long)]
        output: Option<PathBuf>,
        /// Confirm this NV write.
        #[arg(long)]
        yes: bool,
    },
    /// Dump every record of a schema or runtime NV key/size table.
    Dump {
        /// New directory for `AA_GG_II.bin` files; omit for HEX | ASCII.
        #[arg(long)]
        output: Option<PathBuf>,
        /// JSON key/size inventory, or raw 6-byte little-endian NV table.
        #[arg(long)]
        schema: Option<PathBuf>,
        /// Runtime address of the firmware 6-byte NV key/size table.
        #[arg(long = "table-address", value_parser = parse_int)]
        table_address: Option<u64>,
        /// Number of entries at --table-address.
        #[arg(long = "table-count", value_parser = parse_int)]
        table_count: Option<u64>,
        /// NV read fragment size (default 512).
        #[arg(long, value_parser = parse_int, default_value = "512")]
        chunk: u64,
        /// Seconds between requests (default 1).
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
        /// Verify completed files and continue the same dump.
        #[arg(long)]
        resume: bool,
    },
    /// Read memory elements.
    Memread {
        /// 0=32-bit, 1=16-bit, 2=8-bit.
        unit: u8,
        #[arg(value_parser = parse_int)]
        address: u64,
        #[arg(value_parser = parse_int)]
        count: u64,
        /// Save returned bytes; omit for HEX | ASCII.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Dump a memory range in 8-bit transfers.
    Memdump {
        #[arg(value_parser = parse_int)]
        address: u64,
        #[arg(value_parser = parse_int)]
        length: u64,
        /// Binary output; omit for HEX | ASCII.
        #[arg(long)]
        output: Option<PathBuf>,
        #[arg(long, value_parser = parse_int, default_value = "2000")]
        chunk: u64,
    },
    /// Write memory elements and wait for the C4 03 acknowledgement.
    Memwrite {
        /// 0=32-bit, 1=16-bit, 2=8-bit.
        unit: u8,
        #[arg(value_parser = parse_int)]
        address: u64,
        #[arg(value_parser = parse_hex_bytes)]
        hex_data: HexBytes,
        /// Save acknowledged input bytes (not readback).
        #[arg(long)]
        output: Option<PathBuf>,
        /// Confirm this memory write.
        #[arg(long)]
        yes: bool,
    },
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite() || args.timeout <= 0.0 {
        return Err(Error::usage("--timeout must be positive"));
    }
    let mut records: Option<Vec<Record>> = None;
    if let Action::Dump {
        schema,
        table_address,
        table_count,
        chunk,
        interval,
        output,
        resume,
    } = &args.action
    {
        if !(1..=MAX_FRAGMENT).contains(chunk) || !interval.is_finite() || *interval < 0.0 {
            return Err(Error::failed(
                "dump requires chunk in 1..2045 and a finite nonnegative interval",
            ));
        }
        match (schema, table_address) {
            (Some(path), None) => {
                if table_count.is_some() {
                    return Err(Error::failed("--table-count requires --table-address"));
                }
                let data = std::fs::read(path)?;
                let is_json = path
                    .extension()
                    .map(|extension| extension.eq_ignore_ascii_case("json"))
                    .unwrap_or(false);
                records = Some(if is_json {
                    validate_records(&serde_json::from_slice(&data)?)?
                } else {
                    parse_record_table(&data)?
                });
            }
            (None, Some(address)) => {
                let count = (*table_count).ok_or_else(|| {
                    Error::failed("--table-address requires --table-count in 1..400000")
                })?;
                if !(1..=400_000).contains(&count) {
                    return Err(Error::failed(
                        "--table-address requires --table-count in 1..400000",
                    ));
                }
                let end = address
                    .checked_add(count * 6)
                    .ok_or_else(|| Error::failed("invalid or protected NV table memory range"))?;
                if !(*address < end && end <= 0x1_0000_0000)
                    || (*address < PROTECTED_END && end > PROTECTED_START)
                {
                    return Err(Error::failed("invalid or protected NV table memory range"));
                }
            }
            (Some(_), Some(_)) => {
                return Err(Error::usage(
                    "--schema and --table-address are mutually exclusive",
                ));
            }
            (None, None) => {
                return Err(Error::usage("dump requires --schema or --table-address"));
            }
        }
        if *resume && output.is_none() {
            return Err(Error::failed("--resume requires --output"));
        }
        if *resume {
            let directory = output.as_ref().expect("checked above");
            if !directory.join("manifest.json").is_file() {
                return Err(Error::failed(
                    "--resume requires an existing dump manifest.json",
                ));
            }
        }
    }

    if let Some(path) = action_output(&args.action) {
        let resuming = matches!(&args.action, Action::Dump { resume: true, .. });
        if path.exists() && !resuming {
            return Err(Error::failed(format!(
                "output already exists: {}",
                path.display()
            )));
        }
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

    let log_path = crate::cli::output::logging_enabled().then(|| {
        std::path::PathBuf::from(format!(
            "captures/fujitsu-nv-{}",
            crate::command::fujitsu::time_ns()
        ))
        .join("events.log")
    });
    if !matches!(&args.action, Action::Dump { .. }) {
        client.set_trace(args.verbose, log_path.clone());
        if let Some(path) = &log_path {
            console(format!("Log: {}", path.display()));
        }
    }

    match &args.action {
        Action::Read {
            area,
            group,
            item,
            offset,
            length,
            output,
        } => run_read(
            &mut client,
            (*area, *group, *item, *offset),
            *length,
            output.as_deref(),
        ),
        Action::Write {
            area,
            group,
            item,
            offset,
            hex_data,
            output,
            yes,
        } => run_write(
            &mut client,
            (*area, *group, *item, *offset),
            &hex_data.0,
            output.as_deref(),
            *yes,
        ),
        Action::Dump {
            output,
            table_address,
            table_count,
            chunk,
            interval,
            resume,
            ..
        } => {
            let mut paced = Paced::new(
                &mut client,
                Duration::from_secs_f64((*interval).min(86_400.0)),
            );
            let records = match records {
                Some(records) => records,
                None => {
                    let address = (*table_address).expect("validated for dump");
                    let count = (*table_count).expect("validated for dump");
                    read_table(&mut paced, address, count, *chunk)?
                }
            };
            let identity = dump_identity(
                args.vid.value(),
                args.pid.value(),
                args.port.0,
                args.protocol,
                &records,
            );
            dump_records(
                &mut paced,
                &records,
                output.as_deref(),
                *chunk,
                &identity,
                *resume,
                args.verbose,
            )
        }
        Action::Memread {
            unit,
            address,
            count,
            output,
        } => run_memread(&mut client, *unit, *address, *count, output.as_deref()),
        Action::Memdump {
            address,
            length,
            output,
            chunk,
        } => run_memdump(&mut client, *address, *length, output.as_deref(), *chunk),
        Action::Memwrite {
            unit,
            address,
            hex_data,
            output,
            yes,
        } => run_memwrite(
            &mut client,
            *unit,
            *address,
            &hex_data.0,
            output.as_deref(),
            *yes,
        ),
    }
}

fn action_output(action: &Action) -> Option<&Path> {
    match action {
        Action::Read { output, .. }
        | Action::Write { output, .. }
        | Action::Dump { output, .. }
        | Action::Memread { output, .. }
        | Action::Memdump { output, .. }
        | Action::Memwrite { output, .. } => output.as_deref(),
    }
}

// ----------------------------------------------------------------------
// Wire vectors
// ----------------------------------------------------------------------

fn validate_key(area: u64, group: u64, item: u64, offset: u64) -> Result<()> {
    if !(1..=4).contains(&area) {
        return Err(Error::failed("area must be in 1..4"));
    }
    if !(1..=100).contains(&group) {
        return Err(Error::failed("group must be in 1..100"));
    }
    if !(1..=1000).contains(&item) {
        return Err(Error::failed("item must be in 1..1000"));
    }
    if offset > 0xFFFF {
        return Err(Error::failed("offset must be in 0..65535"));
    }
    Ok(())
}

fn build_read(area: u64, group: u64, item: u64, offset: u64, length: u64) -> Result<Vec<u8>> {
    validate_key(area, group, item, offset)?;
    if !(1..=MAX_FRAGMENT).contains(&length) {
        return Err(Error::failed(format!(
            "length must be in 1..{MAX_FRAGMENT}"
        )));
    }
    let mut payload = vec![0xC4, 0x04, area as u8, group as u8];
    payload.extend_from_slice(&(item as u16).to_be_bytes());
    payload.extend_from_slice(&(offset as u16).to_be_bytes());
    payload.extend_from_slice(&(length as u16).to_be_bytes());
    Ok(payload)
}

fn build_write(area: u64, group: u64, item: u64, offset: u64, data: &[u8]) -> Result<Vec<u8>> {
    validate_key(area, group, item, offset)?;
    if data.is_empty() || data.len() as u64 > MAX_FRAGMENT {
        return Err(Error::failed(format!(
            "data length must be in 1..{MAX_FRAGMENT}"
        )));
    }
    let mut payload = vec![0xC4, 0x05, area as u8, group as u8];
    payload.extend_from_slice(&(item as u16).to_be_bytes());
    payload.extend_from_slice(&(offset as u16).to_be_bytes());
    payload.extend_from_slice(data);
    Ok(payload)
}

fn memory_width(unit: u8) -> Result<u8> {
    match unit {
        0 => Ok(4),
        1 => Ok(2),
        2 => Ok(1),
        _ => Err(Error::failed(
            "unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)",
        )),
    }
}

fn validate_memory(unit: u8, address: u64, byte_length: u64) -> Result<u8> {
    let width = memory_width(unit)?;
    if address > 0xFFFF_FFFF {
        return Err(Error::failed("address must be in 0..0xFFFFFFFF"));
    }
    if address % width as u64 != 0 {
        return Err(Error::failed(format!(
            "address 0x{address:08X} is not aligned to {width} bytes"
        )));
    }
    if byte_length == 0 || byte_length > MEMORY_LIMIT {
        return Err(Error::failed(format!(
            "transfer size must be in 1..{MEMORY_LIMIT} bytes"
        )));
    }
    let end = address + byte_length;
    if end > 0x1_0000_0000 {
        return Err(Error::failed("address range exceeds 32-bit address space"));
    }
    if address < PROTECTED_END && end > PROTECTED_START {
        return Err(Error::failed(format!(
            "address range intersects CCPU-protected window 0x{PROTECTED_START:08X}..0x{:08X}",
            PROTECTED_END - 1
        )));
    }
    Ok(width)
}

fn build_memory_read(unit: u8, address: u64, count: u64) -> Result<Vec<u8>> {
    if !(1..=0xFFFF).contains(&count) {
        return Err(Error::failed("count must be in 1..65535"));
    }
    let width = memory_width(unit)?;
    validate_memory(unit, address, count * width as u64)?;
    let mut payload = vec![0xC4, 0x02, unit];
    payload.extend_from_slice(&(address as u32).to_be_bytes());
    payload.extend_from_slice(&(count as u16).to_be_bytes());
    Ok(payload)
}

fn build_memory_write(unit: u8, address: u64, data: &[u8]) -> Result<Vec<u8>> {
    let width = memory_width(unit)?;
    if data.len() as u64 % width as u64 != 0 {
        return Err(Error::failed(format!(
            "data length must be a multiple of {width} bytes"
        )));
    }
    validate_memory(unit, address, data.len() as u64)?;
    let mut payload = vec![0xC4, 0x03, unit];
    payload.extend_from_slice(&(address as u32).to_be_bytes());
    payload.extend_from_slice(data);
    Ok(payload)
}

fn parse_nv_reply(reply: &[u8], subcommand: u8, expected_length: Option<usize>) -> Result<Vec<u8>> {
    let group = [0xC4, subcommand];
    if reply.len() < 3 || !reply.starts_with(&group) {
        return Err(Error::failed(format!(
            "unexpected C4 response: {}",
            hex_upper_spaced(reply)
        )));
    }
    if reply[2] != 0 {
        return Err(Error::failed(format!(
            "C4 {subcommand:02X} failed with status 0x{:02X}: {}",
            reply[2],
            hex_upper_spaced(reply)
        )));
    }
    let data = &reply[3..];
    if let Some(expected) = expected_length {
        if data.len() != expected {
            return Err(Error::failed(format!(
                "C4 {subcommand:02X} returned {} data bytes; expected {expected}",
                data.len()
            )));
        }
    }
    Ok(data.to_vec())
}

fn hex_upper_spaced(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(" ")
}

// ----------------------------------------------------------------------
// Record inventory
// ----------------------------------------------------------------------

fn validate_records(value: &Value) -> Result<Vec<Record>> {
    let rows = if value.is_object() {
        value.get("records")
    } else {
        Some(value)
    };
    let Some(rows) = rows else {
        return Err(Error::failed(
            "schema must contain a nonempty list of NV records",
        ));
    };
    let Some(array) = rows.as_array() else {
        return Err(Error::failed(
            "schema must contain a nonempty list of NV records",
        ));
    };
    if array.is_empty() {
        return Err(Error::failed(
            "schema must contain a nonempty list of NV records",
        ));
    }

    let mut records = Vec::with_capacity(array.len());
    let mut keys: HashSet<[u64; 3]> = HashSet::new();
    for row in array {
        let Some(object) = row.as_object() else {
            return Err(Error::failed("each schema record must be an object"));
        };
        let key = match object.get("key") {
            Some(value) => {
                let items = value.as_array().ok_or_else(|| {
                    Error::failed("schema requires integer key=[area,group,item] and size")
                })?;
                let mut key = Vec::with_capacity(items.len());
                for item in items {
                    key.push(item.as_i64().ok_or_else(|| {
                        Error::failed("schema requires integer key=[area,group,item] and size")
                    })?);
                }
                key
            }
            None => {
                let mut key = Vec::with_capacity(3);
                for name in ["area", "group", "item"] {
                    let item = object.get(name).and_then(Value::as_i64).ok_or_else(|| {
                        Error::failed("schema requires integer key=[area,group,item] and size")
                    })?;
                    key.push(item);
                }
                key
            }
        };
        if key.len() != 3 {
            return Err(Error::failed(
                "schema requires integer key=[area,group,item] and size",
            ));
        }
        let size = object.get("size").and_then(Value::as_i64).ok_or_else(|| {
            Error::failed("schema requires integer key=[area,group,item] and size")
        })?;

        validate_key_i64(key[0], key[1], key[2])?;
        let key = [key[0] as u64, key[1] as u64, key[2] as u64];
        if !(1..=0x1_0000).contains(&size) || !keys.insert(key) {
            return Err(Error::failed(format!(
                "duplicate NV key or invalid record size: {:?}, {size}",
                key
            )));
        }
        records.push(Record {
            key,
            size: size as u64,
        });
    }
    records.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(records)
}

fn validate_key_i64(area: i64, group: i64, item: i64) -> Result<()> {
    if !(1..=4).contains(&area) {
        return Err(Error::failed("area must be in 1..4"));
    }
    if !(1..=100).contains(&group) {
        return Err(Error::failed("group must be in 1..100"));
    }
    if !(1..=1000).contains(&item) {
        return Err(Error::failed("item must be in 1..1000"));
    }
    Ok(())
}

fn parse_record_table(data: &[u8]) -> Result<Vec<Record>> {
    if data.is_empty() || data.len() % 6 != 0 {
        return Err(Error::failed(
            "NV key/size table must contain complete 6-byte entries",
        ));
    }
    let mut records = Vec::with_capacity(data.len() / 6);
    let mut keys: HashSet<[u64; 3]> = HashSet::new();
    for entry in data.chunks_exact(6) {
        let area = entry[0] as u64;
        let group = entry[1] as u64;
        let item = u16::from_le_bytes([entry[2], entry[3]]) as u64;
        let size = u16::from_le_bytes([entry[4], entry[5]]) as u64;
        validate_key(area, group, item, 0)?;
        let key = [area, group, item];
        if !(1..=0x1_0000).contains(&size) || !keys.insert(key) {
            return Err(Error::failed(format!(
                "duplicate NV key or invalid record size: {:?}, {size}",
                key
            )));
        }
        records.push(Record { key, size });
    }
    records.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(records)
}

// ----------------------------------------------------------------------
// Request pacing
// ----------------------------------------------------------------------

struct Paced<'a> {
    client: &'a mut MakerCmdClient,
    interval: Duration,
    finished: Option<Instant>,
}

impl<'a> Paced<'a> {
    fn new(client: &'a mut MakerCmdClient, interval: Duration) -> Self {
        Self {
            client,
            interval,
            finished: None,
        }
    }

    fn request(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        if let Some(finished) = self.finished {
            let elapsed = finished.elapsed();
            if elapsed < self.interval {
                std::thread::sleep(self.interval - elapsed);
            }
        }
        let result = self.client.request(payload);
        self.finished = Some(Instant::now());
        result
    }
}

fn read_fragment(
    client: &mut MakerCmdClient,
    key: (u64, u64, u64, u64),
    length: u64,
) -> Result<Vec<u8>> {
    let payload = build_read(key.0, key.1, key.2, key.3, length)?;
    let reply = client.request(&payload)?;
    parse_nv_reply(&reply, 0x04, Some(length as usize))
}

/// Optional `-v` console trace and `-savelog` `events.log` sink.
struct Trace {
    verbose: bool,
    log_path: Option<std::path::PathBuf>,
}

impl Trace {
    fn line(&self, text: &str) {
        if self.verbose {
            crate::cli::output::ok(text);
        }
        if let Some(path) = &self.log_path {
            let _ = crate::cli::output::append_text(path, &format!("{text}\n"));
        }
    }

    fn frame(&self, direction: &str, data: &[u8]) {
        self.line(&format!("{direction} {}", hex::encode_upper(data)));
    }
}

fn read_fragment_paced(
    paced: &mut Paced<'_>,
    key: (u64, u64, u64, u64),
    length: u64,
    trace: &Trace,
) -> Result<Vec<u8>> {
    let payload = build_read(key.0, key.1, key.2, key.3, length)?;
    trace.frame("TX->", &payload);
    let reply = paced.request(&payload)?;
    trace.frame("RX->", &reply);
    parse_nv_reply(&reply, 0x04, Some(length as usize))
}

// ----------------------------------------------------------------------
// Actions
// ----------------------------------------------------------------------

fn run_read(
    client: &mut MakerCmdClient,
    key: (u64, u64, u64, u64),
    length: u64,
    output_path: Option<&Path>,
) -> Result<()> {
    let data = read_fragment(client, key, length)?;
    match output_path {
        Some(path) => {
            if path.exists() {
                return Err(Error::failed(format!(
                    "output already exists: {}",
                    path.display()
                )));
            }
            std::fs::write(path, &data)?;
            console(format!("Saved {} bytes to {}", data.len(), path.display()));
        }
        None => output::print_hex(&data, key.3),
    }
    Ok(())
}

fn run_write(
    client: &mut MakerCmdClient,
    key: (u64, u64, u64, u64),
    data: &[u8],
    output_path: Option<&Path>,
    yes: bool,
) -> Result<()> {
    if !yes {
        return Err(Error::usage("--yes is required to confirm this NV write"));
    }
    let payload = build_write(key.0, key.1, key.2, key.3, data)?;
    let before = read_fragment(client, key, data.len() as u64)?;
    if output_path.is_none() {
        console("BEFORE");
        output::print_hex(&before, key.3);
    }
    let reply = client.request(&payload)?;
    parse_nv_reply(&reply, 0x05, None)?;
    let verify = read_fragment(client, key, data.len() as u64)?;
    if output_path.is_none() {
        console("READBACK");
        output::print_hex(&verify, key.3);
    }
    if verify != data {
        return Err(Error::failed(
            "NV write readback does not match requested data",
        ));
    }
    match output_path {
        Some(path) => {
            if path.exists() {
                return Err(Error::failed(format!(
                    "output already exists: {}",
                    path.display()
                )));
            }
            std::fs::write(path, &verify)?;
            console(format!(
                "NV write verified. Readback saved to {}",
                path.display()
            ));
        }
        None => console("NV write verified"),
    }
    Ok(())
}

fn read_table(paced: &mut Paced<'_>, address: u64, count: u64, chunk: u64) -> Result<Vec<Record>> {
    let length = count * 6;
    let mut table = Vec::with_capacity(length as usize);
    let mut offset = 0u64;
    while offset < length {
        let take = chunk.min(MEMORY_LIMIT).min(length - offset);
        let payload = build_memory_read(NOR_TABLE_UNIT, address + offset, take)?;
        let reply = paced.request(&payload)?;
        table.extend(parse_nv_reply(&reply, 0x02, Some(take as usize))?);
        offset += take;
    }
    parse_record_table(&table)
}

fn dump_identity(vid: u16, pid: u16, port: u8, protocol: Protocol, records: &[Record]) -> Value {
    json!({
        "transport": "fujitsu",
        "device": {
            "vid": vid,
            "pid": pid,
            "port": port,
            "protocol": protocol.as_str(),
        },
        "records": records
            .iter()
            .map(|record| json!({"key": record.key_json(), "size": record.size}))
            .collect::<Vec<_>>(),
    })
}

fn dump_records(
    paced: &mut Paced<'_>,
    records: &[Record],
    output_path: Option<&Path>,
    chunk: u64,
    identity: &Value,
    resume: bool,
    verbose: bool,
) -> Result<()> {
    let Some(directory) = output_path else {
        let trace = Trace {
            verbose,
            log_path: None,
        };
        trace.line(&format!("nv_dump_start records={}", records.len()));
        for record in records {
            console(format!("NV {}", record.display_key()));
            let mut offset = 0u64;
            while offset < record.size {
                let count = chunk.min(record.size - offset);
                let data = read_fragment_paced(
                    paced,
                    (record.key[0], record.key[1], record.key[2], offset),
                    count,
                    &trace,
                )?;
                output::print_hex(&data, offset);
                offset += count;
            }
        }
        trace.line(&format!("nv_dump_complete records={}", records.len()));
        return Ok(());
    };

    dump_to_directory(paced, records, directory, chunk, identity, resume, verbose)
}

fn dump_to_directory(
    paced: &mut Paced<'_>,
    records: &[Record],
    directory: &Path,
    chunk: u64,
    identity: &Value,
    resume: bool,
    verbose: bool,
) -> Result<()> {
    let manifest_path = directory.join("manifest.json");
    let mut manifest = if resume {
        if !manifest_path.is_file() {
            return Err(Error::failed(
                "--resume requires an existing dump manifest.json",
            ));
        }
        let manifest: Value = io_util::read_json(&manifest_path)?;
        if manifest.get("identity") != Some(identity) {
            return Err(Error::failed(
                "resume transport/device parameters or NV schema differ from manifest",
            ));
        }
        manifest
    } else {
        if directory.exists() {
            return Err(Error::failed(format!(
                "output already exists: {}",
                directory.display()
            )));
        }
        std::fs::create_dir_all(directory)?;
        json!({"identity": identity.clone(), "complete": false, "completed": {}})
    };

    if manifest
        .get("completed")
        .and_then(Value::as_object)
        .is_none()
    {
        set_field(&mut manifest, "completed", json!({}));
    }

    for record in records {
        let name = record.name();
        let final_path = directory.join(&name);
        if let Some(entry) = manifest
            .get("completed")
            .and_then(|value| value.get(name.as_str()))
        {
            let size_ok = std::fs::metadata(&final_path)
                .map(|metadata| metadata.len() == record.size)
                .unwrap_or(false);
            let sha_ok = entry
                .get("sha256")
                .and_then(Value::as_str)
                .map(|expected| {
                    io_util::sha256_file(&final_path)
                        .map(|actual| actual == expected)
                        .unwrap_or(false)
                })
                .unwrap_or(false);
            if !final_path.is_file() || !size_ok || !sha_ok {
                return Err(Error::failed(format!(
                    "completed dump file missing or changed: {}",
                    final_path.display()
                )));
            }
        } else if final_path.exists() {
            return Err(Error::failed(format!(
                "untracked output file exists: {}",
                final_path.display()
            )));
        }
    }

    set_field(&mut manifest, "complete", Value::Bool(false));
    if let Some(object) = manifest.as_object_mut() {
        let _ = object.remove("error");
        let _ = object.remove("current");
    }
    save_manifest(&manifest_path, &manifest)?;

    let total_bytes: u64 = records.iter().map(|record| record.size).sum();
    let trace = Trace {
        verbose,
        log_path: crate::cli::output::logging_enabled().then(|| directory.join("events.log")),
    };
    trace.line(&format!(
        "nv_dump_start records={} bytes={total_bytes}",
        records.len()
    ));

    let body = (|| -> Result<()> {
        for record in records {
            let name = record.name();
            if manifest
                .get("completed")
                .and_then(|value| value.get(name.as_str()))
                .is_some()
            {
                continue;
            }
            set_field(
                &mut manifest,
                "current",
                json!({"key": record.key_json(), "file": name.clone(), "bytes_read": 0}),
            );
            save_manifest(&manifest_path, &manifest)?;

            let partial = directory.join(format!("{name}.part"));
            let final_path = directory.join(&name);
            let mut file = if resume {
                OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .open(&partial)?
            } else {
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&partial)?
            };
            let mut digest = Sha256::new();
            let mut offset = 0u64;
            while offset < record.size {
                let count = chunk.min(record.size - offset);
                let data = read_fragment_paced(
                    paced,
                    (record.key[0], record.key[1], record.key[2], offset),
                    count,
                    &trace,
                )?;
                file.write_all(&data)?;
                file.flush()?;
                digest.update(&data);
                offset += data.len() as u64;
                if let Some(current) = manifest.get_mut("current").and_then(Value::as_object_mut) {
                    current.insert("bytes_read".into(), Value::from(offset));
                }
            }
            drop(file);
            std::fs::rename(&partial, &final_path)?;

            let digest = hex::encode(digest.finalize());
            let entry = json!({
                "key": record.key_json(),
                "size": record.size,
                "sha256": digest,
            });
            if let Some(completed) = manifest.get_mut("completed").and_then(Value::as_object_mut) {
                completed.insert(name, entry);
            }
            if let Some(object) = manifest.as_object_mut() {
                let _ = object.remove("current");
            }
            save_manifest(&manifest_path, &manifest)?;
        }
        Ok(())
    })();

    match body {
        Ok(()) => {
            set_field(&mut manifest, "complete", Value::Bool(true));
            save_manifest(&manifest_path, &manifest)?;
            let resolved = directory
                .canonicalize()
                .unwrap_or_else(|_| directory.to_path_buf());
            console(format!(
                "Saved {} NV records ({} bytes) to {}",
                records.len(),
                total_bytes,
                resolved.display()
            ));
            trace.line(&format!(
                "nv_dump_complete records={} bytes={total_bytes}",
                records.len()
            ));
            Ok(())
        }
        Err(error) => {
            trace.line(&format!("nv_dump_error {error}"));
            set_field(
                &mut manifest,
                "error",
                Value::String(format!("Error: {error}")),
            );
            save_manifest(&manifest_path, &manifest)?;
            Err(error)
        }
    }
}

fn set_field(manifest: &mut Value, key: &str, value: Value) {
    if let Some(object) = manifest.as_object_mut() {
        object.insert(key.to_string(), value);
    }
}

fn save_manifest(path: &Path, manifest: &Value) -> Result<()> {
    io_util::write_json(path, manifest)
}

fn run_memread(
    client: &mut MakerCmdClient,
    unit: u8,
    address: u64,
    count: u64,
    output_path: Option<&Path>,
) -> Result<()> {
    let width = memory_width(unit)?;
    let payload = build_memory_read(unit, address, count)?;
    let reply = client.request(&payload)?;
    if reply.len() < 3 || !reply.starts_with(&[0xC4, 0x02]) {
        return Err(Error::failed(format!(
            "unexpected C4 02 response: {}",
            hex_upper_spaced(&reply)
        )));
    }
    let status = reply[2];
    let data = &reply[3..];
    let expected = count * width as u64;
    if status != 0 {
        return Err(Error::failed(format!(
            "C4 02 reported status 0x{status:02X}"
        )));
    }
    if data.len() as u64 != expected {
        return Err(Error::failed(format!(
            "C4 02 returned {} bytes; expected {expected}",
            data.len()
        )));
    }
    match output_path {
        Some(path) => {
            std::fs::write(path, data)?;
            console(format!("Saved {} bytes to {}", data.len(), path.display()));
        }
        None => output::print_hex(data, address),
    }
    Ok(())
}

fn run_memdump(
    client: &mut MakerCmdClient,
    address: u64,
    length: u64,
    output_path: Option<&Path>,
    chunk: u64,
) -> Result<()> {
    let Some(end) = address.checked_add(length) else {
        return Err(Error::failed("invalid dump range or chunk size"));
    };
    if !(address < end && end <= 0x1_0000_0000) || !(1..=MEMORY_LIMIT).contains(&chunk) {
        return Err(Error::failed("invalid dump range or chunk size"));
    }
    if address < PROTECTED_END && end > PROTECTED_START {
        return Err(Error::failed("dump intersects protected CCPU window"));
    }

    let mut digest = Sha256::new();
    let mut chunks = Vec::new();
    let mut file = match output_path {
        Some(path) => Some(OpenOptions::new().write(true).create_new(true).open(path)?),
        None => None,
    };

    let mut offset = 0u64;
    while offset < length {
        let count = chunk.min(length - offset);
        let payload = build_memory_read(2, address + offset, count)?;
        let reply = client.request(&payload)?;
        let data = parse_nv_reply(&reply, 0x02, Some(count as usize))?;
        match &mut file {
            Some(handle) => {
                handle.write_all(&data)?;
                handle.flush()?;
            }
            None => output::print_hex(&data, address + offset),
        }
        digest.update(&data);
        chunks.push(json!({
            "offset": offset,
            "address": format!("0x{:x}", address + offset),
            "length": count,
            "sha256": io_util::sha256_hex(&data),
        }));
        offset += count;
    }
    drop(file);

    let digest = hex::encode(digest.finalize());
    if let Some(path) = output_path {
        let manifest = json!({
            "address": format!("0x{address:x}"),
            "length": length,
            "complete": true,
            "sha256": digest.clone(),
            "chunks": chunks,
        });
        if output::logging_enabled() {
            let log_path = PathBuf::from(format!("{}.log", path.display()));
            let _ = crate::command::fujitsu::write_report(&log_path, &manifest);
        }
        console(format!(
            "Saved {} bytes to {}; SHA256={}",
            length,
            path.display(),
            digest
        ));
    }
    Ok(())
}

fn run_memwrite(
    client: &mut MakerCmdClient,
    unit: u8,
    address: u64,
    data: &[u8],
    output_path: Option<&Path>,
    yes: bool,
) -> Result<()> {
    if !yes {
        return Err(Error::usage(
            "--yes is required to confirm this memory write",
        ));
    }
    let payload = build_memory_write(unit, address, data)?;
    let reply = client.request(&payload)?;
    if reply.len() < 3 || !reply.starts_with(&[0xC4, 0x03]) {
        return Err(Error::failed(format!(
            "unexpected C4 03 response: {}",
            hex_upper_spaced(&reply)
        )));
    }
    if reply[2] != 0 {
        return Err(Error::failed(format!(
            "C4 03 reported status 0x{:02X}: {}",
            reply[2],
            hex_upper_spaced(&reply)
        )));
    }
    match output_path {
        Some(path) => {
            let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
            file.write_all(data)?;
            console(format!(
                "Write ACK only ({} bytes). Sent data saved to {}",
                data.len(),
                path.display()
            ));
        }
        None => {
            console("WRITTEN (ACK only)");
            output::print_hex(data, address);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_nv_read_and_write_frames() {
        assert_eq!(
            build_read(1, 18, 17, 0, 1).unwrap(),
            vec![0xC4, 0x04, 0x01, 0x12, 0x00, 0x11, 0x00, 0x00, 0x00, 0x01]
        );
        assert_eq!(
            build_write(2, 3, 0x03E8, 0x0102, &[0xAA, 0xBB]).unwrap(),
            vec![0xC4, 0x05, 0x02, 0x03, 0x03, 0xE8, 0x01, 0x02, 0xAA, 0xBB]
        );
    }

    #[test]
    fn builds_memory_frames() {
        assert_eq!(
            build_memory_read(2, 0x100000, 16).unwrap(),
            vec![0xC4, 0x02, 0x02, 0x00, 0x10, 0x00, 0x00, 0x00, 0x10]
        );
        assert_eq!(
            build_memory_write(2, 0x100000, &[1, 2, 3, 4]).unwrap(),
            vec![0xC4, 0x03, 0x02, 0x00, 0x10, 0x00, 0x00, 1, 2, 3, 4]
        );
    }

    #[test]
    fn validates_keys_and_memory_windows() {
        assert!(validate_key(0, 1, 1, 0).is_err());
        assert!(validate_key(1, 101, 1, 0).is_err());
        assert!(validate_key(1, 1, 0, 0).is_err());
        assert!(validate_key(4, 100, 1000, 0xFFFF).is_ok());
        assert!(validate_memory(0, 1, 4).is_err());
        assert!(validate_memory(0, 0x61E8_0000, 4).is_err());
        assert!(validate_memory(0, 0x61E7_FFFC, 4).is_ok());
        assert!(validate_memory(2, 0, 2001).is_err());
        assert!(build_memory_read(2, 0, 0).is_err());
        assert!(build_memory_write(2, 0, &[]).is_err());
    }

    #[test]
    fn parses_c4_replies() {
        assert_eq!(
            parse_nv_reply(&[0xC4, 0x04, 0x00, 1, 2], 0x04, Some(2)).unwrap(),
            vec![1, 2]
        );
        assert!(parse_nv_reply(&[0xC4, 0x05, 0x00], 0x05, None).is_ok());
        assert!(parse_nv_reply(&[0xC4, 0x05, 0x01], 0x05, None).is_err());
        assert!(parse_nv_reply(&[0xC4, 0x04, 0x00, 1], 0x04, Some(2)).is_err());
        assert!(parse_nv_reply(&[0xC5, 0x04], 0x04, None).is_err());
    }

    #[test]
    fn parses_little_endian_record_table() {
        let table = [
            0x01, 0x12, 0x11, 0x00, 0x01, 0x00, // 1/18/17 size 1
            0x02, 0x03, 0xE8, 0x03, 0x10, 0x00, // 2/3/1000 size 16
        ];
        let records = parse_record_table(&table).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].key, [1, 18, 17]);
        assert_eq!(records[0].size, 1);
        assert_eq!(records[1].key, [2, 3, 1000]);
        assert_eq!(records[1].size, 16);
        assert_eq!(records[0].name(), "01_18_17.bin");
        assert!(parse_record_table(&[0x01]).is_err());
        assert!(parse_record_table(&[0, 1, 1, 0, 0, 0]).is_err());
    }

    #[test]
    fn validates_schema_records() {
        let schema = json!({
            "records": [
                {"key": [2, 3, 4], "size": 8},
                {"area": 1, "group": 18, "item": 17, "size": 1},
            ]
        });
        let records = validate_records(&schema).unwrap();
        assert_eq!(records[0].key, [1, 18, 17]);
        assert_eq!(records[1].key, [2, 3, 4]);

        assert!(validate_records(&json!({"records": []})).is_err());
        assert!(validate_records(&json!({"records": [{"key": [1, 2], "size": 1}]})).is_err());
        assert!(
            validate_records(&json!({"records": [
                {"key": [1, 2, 3], "size": 1},
                {"key": [1, 2, 3], "size": 2},
            ]}))
            .is_err()
        );
        assert!(validate_records(&json!({"records": [{"key": [1, 2, 3], "size": 0}]})).is_err());
    }
}
