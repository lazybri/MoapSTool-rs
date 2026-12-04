//! `sharp nv`: bounded CCPU NV and memory access for Sharp G4/G5.
//!
//! Actions `read`, `write`, `dump`, `memread` and `memdump` mirror
//! `function/nv.py`. The CCPU command set is shared by both protocols and has
//! no `memwrite`.

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::cli::args::{HexBytes, UsbId, parse_hex_bytes, parse_prefixed_int, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;

use super::{
    DEFAULT_BAUD, Session, capture_dir, create_new_dir, hex_spaced_upper, positive_seconds,
    save_report, seconds_to_ms, sharp_options,
};

const MAX_FRAGMENT: i64 = 0x7FD;
const MEMORY_LIMIT: i64 = 2000;
const PROTECTED_START: i64 = 0x61E8_0000;
const PROTECTED_END: i64 = 0x61F0_0000;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, serde::Serialize)]
pub struct NvRecord {
    pub key: [u64; 3],
    pub size: u64,
}

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Read one NV fragment
    Read {
        area: String,
        group: String,
        item: String,
        offset: String,
        length: String,
        /// save returned bytes; omit for HEX | ASCII
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Write one NV fragment (read-back verified)
    Write {
        area: String,
        group: String,
        item: String,
        offset: String,
        #[arg(value_parser = parse_hex_bytes)]
        hex_data: HexBytes,
        /// save readback bytes; omit for HEX | ASCII
        #[arg(long)]
        output: Option<PathBuf>,
        /// confirm this NV write
        #[arg(long)]
        yes: bool,
    },
    /// Dump a set of NV records
    Dump {
        /// JSON key/size inventory, or raw 6-byte LE NV table
        #[arg(long)]
        schema: Option<PathBuf>,
        /// runtime address of the firmware 6-byte NV key/size table
        #[arg(long)]
        table_address: Option<String>,
        /// number of entries at --table-address
        #[arg(long)]
        table_count: Option<String>,
        /// NV read fragment size (default 512)
        #[arg(long, default_value = "512")]
        chunk: String,
        /// seconds between requests (default 1)
        #[arg(long, default_value_t = 1.0)]
        interval: f64,
        /// verify completed files and continue the same dump
        #[arg(long)]
        resume: bool,
        /// new directory for AA_GG_II.bin files; omit for HEX | ASCII
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Read one bounded memory range
    Memread {
        /// 0=32-bit, 1=16-bit, 2=8-bit
        unit: u8,
        address: String,
        /// number of elements; max 2000 total bytes
        count: String,
        /// save returned bytes; omit for HEX | ASCII
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Dump a memory range
    Memdump {
        address: String,
        length: String,
        /// binary output; omit for HEX | ASCII
        #[arg(long)]
        output: Option<PathBuf>,
        /// transfer chunk (max 2000)
        #[arg(long, default_value = "2000")]
        chunk: String,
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
    /// Sharp protocol profile (G4 or G5)
    #[arg(long, value_enum, ignore_case = true)]
    pub protocol: Protocol,
    /// Per-command timeout in seconds
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// New raw Sharp capture directory
    #[arg(long)]
    pub capture: Option<PathBuf>,
    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
    /// Sharp Maker serial port
    #[arg(long)]
    pub serial_port: Option<String>,
    /// Serial baud rate
    #[arg(long, default_value_t = DEFAULT_BAUD)]
    pub baud: u32,
    #[command(subcommand)]
    pub action: Action,
}

fn parse_value(value: &str, label: &str) -> Result<i64> {
    let parsed = parse_prefixed_int(value)
        .map_err(|error| Error::usage(format!("invalid {label} {value:?}: {error}")))?;
    i64::try_from(parsed).map_err(|_| Error::usage(format!("{label} {value:?} is too large")))
}

fn validate_key(area: i64, group: i64, item: i64, offset: i64) -> Result<()> {
    if !(1..=4).contains(&area) {
        return Err(Error::failed("area must be in 1..4"));
    }
    if !(1..=100).contains(&group) {
        return Err(Error::failed("group must be in 1..100"));
    }
    if !(1..=1000).contains(&item) {
        return Err(Error::failed("item must be in 1..1000"));
    }
    if !(0..=0xFFFF).contains(&offset) {
        return Err(Error::failed("offset must be in 0..65535"));
    }
    Ok(())
}

pub fn build_read(area: i64, group: i64, item: i64, offset: i64, length: i64) -> Result<Vec<u8>> {
    validate_key(area, group, item, offset)?;
    if !(1..=MAX_FRAGMENT).contains(&length) {
        return Err(Error::failed(format!(
            "length must be in 1..{MAX_FRAGMENT}"
        )));
    }
    let mut command = Vec::with_capacity(10);
    command.extend_from_slice(&[0xC4, 0x04, area as u8, group as u8]);
    command.extend_from_slice(&(item as u16).to_be_bytes());
    command.extend_from_slice(&(offset as u16).to_be_bytes());
    command.extend_from_slice(&(length as u16).to_be_bytes());
    Ok(command)
}

pub fn build_write(area: i64, group: i64, item: i64, offset: i64, data: &[u8]) -> Result<Vec<u8>> {
    validate_key(area, group, item, offset)?;
    if data.is_empty() || data.len() as i64 > MAX_FRAGMENT {
        return Err(Error::failed(format!(
            "data length must be in 1..{MAX_FRAGMENT}"
        )));
    }
    let mut command = Vec::with_capacity(8 + data.len());
    command.extend_from_slice(&[0xC4, 0x05, area as u8, group as u8]);
    command.extend_from_slice(&(item as u16).to_be_bytes());
    command.extend_from_slice(&(offset as u16).to_be_bytes());
    command.extend_from_slice(data);
    Ok(command)
}

fn width_of(unit: i64) -> Result<i64> {
    match unit {
        0 => Ok(4),
        1 => Ok(2),
        2 => Ok(1),
        _ => Err(Error::failed(
            "unit must be 0 (32-bit), 1 (16-bit), or 2 (8-bit)",
        )),
    }
}

fn validate_memory(unit: i64, address: i64, byte_length: i64) -> Result<i64> {
    let width = width_of(unit)?;
    if !(0..=0xFFFF_FFFF).contains(&address) {
        return Err(Error::failed("address must be in 0..0xFFFFFFFF"));
    }
    if address % width != 0 {
        return Err(Error::failed(format!(
            "address 0x{address:08X} is not aligned to {width} bytes"
        )));
    }
    if !(1..=MEMORY_LIMIT).contains(&byte_length) {
        return Err(Error::failed("transfer size must be in 1..2000 bytes"));
    }
    let end = address + byte_length;
    if end > 0x1_0000_0000 {
        return Err(Error::failed("address range exceeds 32-bit address space"));
    }
    if address < PROTECTED_END && end > PROTECTED_START {
        return Err(Error::failed(format!(
            "address range intersects CCPU-protected window 0x{PROTECTED_START:08X}..{:08X}",
            PROTECTED_END - 1
        )));
    }
    Ok(width)
}

pub fn build_memory_read(unit: i64, address: i64, count: i64) -> Result<Vec<u8>> {
    if !(1..=0xFFFF).contains(&count) {
        return Err(Error::failed("count must be in 1..65535"));
    }
    let width = width_of(unit)?;
    validate_memory(unit, address, count * width)?;
    let mut command = Vec::with_capacity(7);
    command.extend_from_slice(&[0xC4, 0x02, unit as u8]);
    command.extend_from_slice(&(address as u32).to_be_bytes());
    command.extend_from_slice(&(count as u16).to_be_bytes());
    Ok(command)
}

pub fn parse_nv_reply(
    reply: &[u8],
    subcommand: u8,
    expected_length: Option<usize>,
) -> Result<Vec<u8>> {
    if reply.len() < 3 || reply[0] != 0xC4 || reply[1] != subcommand {
        return Err(Error::failed(format!(
            "unexpected C4 response: {}",
            hex_spaced_upper(reply)
        )));
    }
    if reply[2] != 0 {
        return Err(Error::failed(format!(
            "C4 {subcommand:02X} failed with status 0x{:02X}: {}",
            reply[2],
            hex_spaced_upper(reply)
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

fn format_key(key: [i64; 3]) -> String {
    format!("[{}, {}, {}]", key[0], key[1], key[2])
}

fn validate_rows(rows: Vec<([i64; 3], i64)>) -> Result<Vec<NvRecord>> {
    if rows.is_empty() {
        return Err(Error::failed(
            "schema must contain a nonempty list of NV records",
        ));
    }
    let mut records = Vec::with_capacity(rows.len());
    let mut seen: HashSet<[u64; 3]> = HashSet::new();
    for (key, size) in rows {
        validate_key(key[0], key[1], key[2], 0)?;
        if !(1..=0x10000).contains(&size)
            || !seen.insert([key[0] as u64, key[1] as u64, key[2] as u64])
        {
            return Err(Error::failed(format!(
                "duplicate NV key or invalid record size: {}, {size}",
                format_key(key)
            )));
        }
        records.push(NvRecord {
            key: [key[0] as u64, key[1] as u64, key[2] as u64],
            size: size as u64,
        });
    }
    records.sort_by(|left, right| left.key.cmp(&right.key));
    Ok(records)
}

pub fn parse_record_table(data: &[u8]) -> Result<Vec<NvRecord>> {
    if data.is_empty() || data.len() % 6 != 0 {
        return Err(Error::failed(
            "NV key/size table must contain complete 6-byte entries",
        ));
    }
    let mut rows = Vec::with_capacity(data.len() / 6);
    for chunk in data.chunks_exact(6) {
        let area = chunk[0] as i64;
        let group = chunk[1] as i64;
        let item = u16::from_le_bytes([chunk[2], chunk[3]]) as i64;
        let size = u16::from_le_bytes([chunk[4], chunk[5]]) as i64;
        rows.push(([area, group, item], size));
    }
    validate_rows(rows)
}

pub fn validate_schema(value: &serde_json::Value) -> Result<Vec<NvRecord>> {
    let rows_value = match value {
        serde_json::Value::Object(map) => match map.get("records") {
            Some(records) => records,
            None => value,
        },
        _ => value,
    };
    let rows = rows_value
        .as_array()
        .ok_or_else(|| Error::failed("schema must contain a nonempty list of NV records"))?;
    if rows.is_empty() {
        return Err(Error::failed(
            "schema must contain a nonempty list of NV records",
        ));
    }
    let mut parsed = Vec::with_capacity(rows.len());
    for row in rows {
        let object = row
            .as_object()
            .ok_or_else(|| Error::failed("each schema record must be an object"))?;
        let key_value = match object.get("key") {
            Some(value) => value.clone(),
            None => {
                serde_json::json!([object.get("area"), object.get("group"), object.get("item")])
            }
        };
        let key_array = key_value.as_array().ok_or_else(|| {
            Error::failed("schema requires integer key=[area,group,item] and size")
        })?;
        if key_array.len() != 3 {
            return Err(Error::failed(
                "schema requires integer key=[area,group,item] and size",
            ));
        }
        let mut key = [0i64; 3];
        for (index, value) in key_array.iter().enumerate() {
            key[index] = value.as_i64().ok_or_else(|| {
                Error::failed("schema requires integer key=[area,group,item] and size")
            })?;
        }
        let size = object
            .get("size")
            .and_then(|value| value.as_i64())
            .ok_or_else(|| {
                Error::failed("schema requires integer key=[area,group,item] and size")
            })?;
        parsed.push((key, size));
    }
    validate_rows(parsed)
}

fn read_fragment(
    session: &mut Session,
    key: [i64; 3],
    offset: i64,
    length: i64,
) -> Result<Vec<u8>> {
    let command = build_read(key[0], key[1], key[2], offset, length)?;
    let reply = session.ccpu(&command)?;
    parse_nv_reply(&reply, 0x04, Some(length as usize))
}

struct Pace {
    interval: Duration,
    last: Option<Instant>,
}

impl Pace {
    fn new(interval_seconds: f64) -> Self {
        Self {
            interval: Duration::from_secs_f64(interval_seconds.max(0.0)),
            last: None,
        }
    }

    fn request(&mut self, session: &mut Session, command: &[u8]) -> Result<Vec<u8>> {
        if let Some(last) = self.last {
            let elapsed = last.elapsed();
            if elapsed < self.interval {
                std::thread::sleep(self.interval - elapsed);
            }
        }
        let outcome = session.ccpu(command);
        self.last = Some(Instant::now());
        outcome
    }
}

fn paced_fragment(
    session: &mut Session,
    pace: &mut Pace,
    key: [i64; 3],
    offset: i64,
    length: i64,
) -> Result<Vec<u8>> {
    let command = build_read(key[0], key[1], key[2], offset, length)?;
    let reply = pace.request(session, &command)?;
    parse_nv_reply(&reply, 0x04, Some(length as usize))
}

fn record_name(record: &NvRecord) -> String {
    format!(
        "{:02}_{:02}_{:02}.bin",
        record.key[0], record.key[1], record.key[2]
    )
}

fn append_dot_log(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".log");
    PathBuf::from(name)
}

#[allow(clippy::too_many_arguments)]
fn dump_records(
    vid: u16,
    pid: u16,
    session: &mut Session,
    pace: &mut Pace,
    output: Option<&Path>,
    records: &[NvRecord],
    chunk: i64,
    resume: bool,
) -> Result<()> {
    let Some(output) = output else {
        for record in records {
            crate::cli::output::ok(format!(
                "NV {}/{}/{}",
                record.key[0], record.key[1], record.key[2]
            ));
            let key = [
                record.key[0] as i64,
                record.key[1] as i64,
                record.key[2] as i64,
            ];
            let mut offset = 0i64;
            while offset < record.size as i64 {
                let count = chunk.min(record.size as i64 - offset);
                let data = paced_fragment(session, pace, key, offset, count)?;
                crate::cli::output::print_hex(&data, offset as u64);
                offset += count;
            }
        }
        return Ok(());
    };

    let identity = serde_json::json!({
        "transport": "sharp",
        "device": {"vid": vid, "pid": pid},
        "records": records,
    });
    let manifest_path = output.join("manifest.json");
    let mut manifest = if resume {
        if !manifest_path.is_file() {
            return Err(Error::failed(
                "--resume requires an existing dump manifest.json",
            ));
        }
        let manifest: serde_json::Value = crate::io_util::read_json(&manifest_path)?;
        if manifest.get("identity") != Some(&identity) {
            return Err(Error::failed(
                "resume transport/device parameters or NV schema differ from manifest",
            ));
        }
        manifest
    } else {
        create_new_dir(output)?;
        serde_json::json!({
            "identity": identity,
            "complete": false,
            "completed": {},
        })
    };

    let outcome = dump_into(
        session,
        pace,
        output,
        &manifest_path,
        &mut manifest,
        records,
        chunk,
        resume,
    );
    if let Err(error) = &outcome {
        manifest["error"] = serde_json::json!(format!("RuntimeError: {error}"));
        let _ = crate::io_util::write_json(&manifest_path, &manifest);
        return outcome;
    }
    outcome?;

    let total: u64 = records.iter().map(|record| record.size).sum();
    crate::cli::output::ok(format!(
        "Saved {} NV records ({total} bytes) to {}",
        records.len(),
        output.display()
    ));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn dump_into(
    session: &mut Session,
    pace: &mut Pace,
    output: &Path,
    manifest_path: &Path,
    manifest: &mut serde_json::Value,
    records: &[NvRecord],
    chunk: i64,
    resume: bool,
) -> Result<()> {
    let mut completed: serde_json::Map<String, serde_json::Value> = manifest
        .get("completed")
        .and_then(|value| value.as_object())
        .cloned()
        .unwrap_or_default();

    for record in records {
        let name = record_name(record);
        let path = output.join(&name);
        if let Some(entry) = completed.get(&name) {
            let size_ok = path
                .metadata()
                .map(|metadata| metadata.len() == record.size)
                .unwrap_or(false);
            let digest = if size_ok {
                crate::io_util::sha256_file(&path)?
            } else {
                String::new()
            };
            let expected = entry
                .get("sha256")
                .and_then(|value| value.as_str())
                .unwrap_or_default();
            if !size_ok || digest != expected {
                return Err(Error::failed(format!(
                    "completed dump file missing or changed: {}",
                    path.display()
                )));
            }
        } else if path.exists() {
            return Err(Error::failed(format!(
                "untracked output file exists: {}",
                path.display()
            )));
        }
    }

    if let Some(object) = manifest.as_object_mut() {
        object.insert("complete".into(), serde_json::json!(false));
        object.remove("error");
        object.remove("current");
    }
    manifest["completed"] = serde_json::Value::Object(completed.clone());
    crate::io_util::write_json(manifest_path, manifest)?;

    for record in records {
        let name = record_name(record);
        if completed.contains_key(&name) {
            continue;
        }
        manifest["current"] = serde_json::json!({
            "key": record.key,
            "file": name,
            "bytes_read": 0,
        });
        manifest["completed"] = serde_json::Value::Object(completed.clone());
        crate::io_util::write_json(manifest_path, manifest)?;

        let partial = output.join(format!("{name}.part"));
        let mut options = std::fs::OpenOptions::new();
        options.write(true);
        if resume {
            options.create(true).truncate(true);
        } else {
            options.create_new(true);
        }
        let mut file = options.open(&partial)?;
        let mut digest = Sha256::new();
        let key = [
            record.key[0] as i64,
            record.key[1] as i64,
            record.key[2] as i64,
        ];
        let mut offset = 0i64;
        while offset < record.size as i64 {
            let count = chunk.min(record.size as i64 - offset);
            let data = paced_fragment(session, pace, key, offset, count)?;
            file.write_all(&data)?;
            file.flush()?;
            digest.update(&data);
            offset += count;
            manifest["current"]["bytes_read"] = serde_json::json!(offset);
        }
        drop(file);
        std::fs::rename(&partial, output.join(&name))?;
        completed.insert(
            name.clone(),
            serde_json::json!({
                "key": record.key,
                "size": record.size,
                "sha256": hex::encode(digest.finalize()),
            }),
        );
        if let Some(object) = manifest.as_object_mut() {
            object.remove("current");
        }
        manifest["completed"] = serde_json::Value::Object(completed.clone());
        crate::io_util::write_json(manifest_path, manifest)?;
    }

    manifest["complete"] = serde_json::json!(true);
    crate::io_util::write_json(manifest_path, manifest)?;
    Ok(())
}

fn action_output(action: &Action) -> Option<&PathBuf> {
    match action {
        Action::Read { output, .. }
        | Action::Write { output, .. }
        | Action::Dump { output, .. }
        | Action::Memread { output, .. }
        | Action::Memdump { output, .. } => output.as_ref(),
    }
}

fn early_validation(action: &Action) -> Result<()> {
    match action {
        Action::Write { yes, .. } if !*yes => Err(Error::usage(
            "NV write requires --yes to confirm the memory change",
        )),
        Action::Dump {
            schema,
            table_address,
            table_count,
            chunk,
            interval,
            resume,
            output,
            ..
        } => {
            let chunk = parse_value(chunk, "chunk")?;
            if !(1..=MAX_FRAGMENT).contains(&chunk) || !interval.is_finite() || *interval < 0.0 {
                return Err(Error::failed(
                    "dump requires chunk in 1..2045 and a finite nonnegative interval",
                ));
            }
            if schema.is_some() {
                if table_count.is_some() {
                    return Err(Error::failed("--table-count requires --table-address"));
                }
            } else if table_count.is_none() || table_address.is_none() {
                return Err(Error::failed(
                    "--table-address requires --table-count in 1..400000",
                ));
            }
            if *resume && output.is_none() {
                return Err(Error::failed("--resume requires --output"));
            }
            if *resume {
                let output = output.as_ref().unwrap();
                if !output.join("manifest.json").is_file() {
                    return Err(Error::failed(
                        "--resume requires an existing dump manifest.json",
                    ));
                }
            }
            Ok(())
        }
        Action::Memdump {
            address,
            length,
            chunk,
            ..
        } => {
            let address = parse_value(address, "address")?;
            let length = parse_value(length, "length")?;
            let chunk = parse_value(chunk, "chunk")?;
            let end = address + length;
            if !(0 <= address && address < end && end <= 0x1_0000_0000)
                || !(1..=MEMORY_LIMIT).contains(&chunk)
            {
                return Err(Error::failed("invalid dump range or chunk size"));
            }
            if address < PROTECTED_END && end > PROTECTED_START {
                return Err(Error::failed("dump intersects protected CCPU window"));
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage(
            "Sharp NV/memory operations require --protocol G4|G5",
        ));
    }
    positive_seconds(args.timeout, "timeout")?;
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    early_validation(&args.action)?;

    let is_resume_dump = match &args.action {
        Action::Dump { resume, .. } => *resume,
        _ => false,
    };
    if let Some(output) = action_output(&args.action) {
        if output.exists() && !is_resume_dump {
            return Err(Error::failed(format!(
                "output already exists: {}",
                output.display()
            )));
        }
    }

    // Match the reference CLI: an implicit capture directory only appears when
    // `-savelog` is active; otherwise work in a temporary directory.
    let (capture, _temp_capture) = match args.capture.clone() {
        Some(path) => (path, None),
        None if crate::cli::output::logging_enabled() => (capture_dir("captures", "nvtool"), None),
        None => {
            let directory = tempfile::Builder::new().prefix("moapstool-nv-").tempdir()?;
            (directory.path().join("session"), Some(directory))
        }
    };
    create_new_dir(&capture)?;
    let timeout_ms = seconds_to_ms(args.timeout);
    let vid = args.vid.value();
    let pid = args.pid.value();

    let mut session = Session::connect(
        args.protocol,
        sharp_options(
            vid,
            pid,
            args.protocol,
            args.serial_port.clone(),
            args.baud,
            timeout_ms,
        ),
    )?;
    let log_path = super::trace_log("sharp-nv", args.capture.as_deref());
    session.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }
    let outcome = dispatch(vid, pid, &mut session, &args.action);
    session.close();
    outcome
}

fn dispatch(vid: u16, pid: u16, session: &mut Session, action: &Action) -> Result<()> {
    match action {
        Action::Read {
            area,
            group,
            item,
            offset,
            length,
            output,
        } => {
            let area = parse_value(area, "area")?;
            let group = parse_value(group, "group")?;
            let item = parse_value(item, "item")?;
            let offset = parse_value(offset, "offset")?;
            let length = parse_value(length, "length")?;
            let data = read_fragment(session, [area, group, item], offset, length)?;
            match output {
                Some(path) => {
                    std::fs::write(path, &data)?;
                    crate::cli::output::ok(format!(
                        "Saved {} bytes to {}",
                        data.len(),
                        path.display()
                    ));
                }
                None => crate::cli::output::print_hex(&data, offset as u64),
            }
            Ok(())
        }
        Action::Write {
            area,
            group,
            item,
            offset,
            hex_data,
            output,
            ..
        } => {
            let area = parse_value(area, "area")?;
            let group = parse_value(group, "group")?;
            let item = parse_value(item, "item")?;
            let offset = parse_value(offset, "offset")?;
            let data = hex_data.0.as_slice();
            let key = [area, group, item];
            let payload = build_write(area, group, item, offset, data)?;
            let before = read_fragment(session, key, offset, data.len() as i64)?;
            if output.is_none() {
                crate::cli::output::ok("BEFORE");
                crate::cli::output::print_hex(&before, offset as u64);
            }
            let reply = session.ccpu(&payload)?;
            parse_nv_reply(&reply, 0x05, None)?;
            let verify = read_fragment(session, key, offset, data.len() as i64)?;
            if output.is_none() {
                crate::cli::output::ok("READBACK");
                crate::cli::output::print_hex(&verify, offset as u64);
            }
            if verify.as_slice() != data {
                return Err(Error::failed(
                    "NV write readback does not match requested data",
                ));
            }
            match output {
                Some(path) => {
                    std::fs::write(path, &verify)?;
                    crate::cli::output::ok(format!(
                        "NV write verified. Readback saved to {}",
                        path.display()
                    ));
                }
                None => crate::cli::output::ok("NV write verified"),
            }
            Ok(())
        }
        Action::Memread {
            unit,
            address,
            count,
            output,
        } => {
            let unit = *unit as i64;
            let address = parse_value(address, "address")?;
            let count = parse_value(count, "count")?;
            let command = build_memory_read(unit, address, count)?;
            let reply = session.ccpu(&command)?;
            let width = width_of(unit)?;
            let expected = (count * width) as usize;
            let data = parse_nv_reply(&reply, 0x02, Some(expected))?;
            match output {
                Some(path) => {
                    std::fs::write(path, &data)?;
                    crate::cli::output::ok(format!(
                        "Saved {} bytes to {}",
                        data.len(),
                        path.display()
                    ));
                }
                None => crate::cli::output::print_hex(&data, address as u64),
            }
            Ok(())
        }
        Action::Memdump {
            address,
            length,
            output,
            chunk,
        } => {
            let address = parse_value(address, "address")?;
            let length = parse_value(length, "length")?;
            let chunk = parse_value(chunk, "chunk")?;
            memdump(session, address, length, chunk, output.as_deref())
        }
        Action::Dump {
            schema,
            table_address,
            table_count,
            chunk,
            interval,
            resume,
            output,
        } => {
            let chunk = parse_value(chunk, "chunk")?;
            let mut pace = Pace::new(*interval);
            let records = if let Some(schema) = schema {
                let data = std::fs::read(schema)?;
                let is_json = schema
                    .extension()
                    .and_then(|extension| extension.to_str())
                    .map(|extension| extension.eq_ignore_ascii_case("json"))
                    .unwrap_or(false);
                if is_json {
                    let value: serde_json::Value = serde_json::from_slice(&data)?;
                    validate_schema(&value)?
                } else {
                    parse_record_table(&data)?
                }
            } else {
                let count = parse_value(
                    table_count.as_deref().ok_or_else(|| {
                        Error::failed("--table-address requires --table-count in 1..400000")
                    })?,
                    "table-count",
                )?;
                if !(1..=400_000).contains(&count) {
                    return Err(Error::failed(
                        "--table-address requires --table-count in 1..400000",
                    ));
                }
                let address = parse_value(
                    table_address.as_deref().ok_or_else(|| {
                        Error::failed("--table-address requires --table-count in 1..400000")
                    })?,
                    "table-address",
                )?;
                let length = count * 6;
                let end = address + length;
                if !(0 <= address && address < end && end <= 0x1_0000_0000)
                    || (address < PROTECTED_END && end > PROTECTED_START)
                {
                    return Err(Error::failed("invalid or protected NV table memory range"));
                }
                let step = chunk.min(MEMORY_LIMIT);
                let mut table = Vec::new();
                let mut offset = 0i64;
                while offset < length {
                    let count_i = step.min(length - offset);
                    let command = build_memory_read(2, address + offset, count_i)?;
                    let reply = pace.request(session, &command)?;
                    let data = parse_nv_reply(&reply, 0x02, Some(count_i as usize))?;
                    table.extend_from_slice(&data);
                    offset += step;
                }
                parse_record_table(&table)?
            };
            dump_records(
                vid,
                pid,
                session,
                &mut pace,
                output.as_deref(),
                &records,
                chunk,
                *resume,
            )
        }
    }
}

fn memdump(
    session: &mut Session,
    address: i64,
    length: i64,
    chunk: i64,
    output: Option<&Path>,
) -> Result<()> {
    let mut file = match output {
        Some(path) => Some(std::fs::File::create(path)?),
        None => None,
    };
    let mut digest = Sha256::new();
    let mut chunks = Vec::new();
    let mut offset = 0i64;
    while offset < length {
        let count = chunk.min(length - offset);
        let command = build_memory_read(2, address + offset, count)?;
        let reply = session.ccpu(&command)?;
        let data = parse_nv_reply(&reply, 0x02, Some(count as usize))?;
        if let Some(file) = &mut file {
            file.write_all(&data)?;
            file.flush()?;
        } else {
            crate::cli::output::print_hex(&data, (address + offset) as u64);
        }
        digest.update(&data);
        chunks.push(serde_json::json!({
            "offset": offset,
            "address": format!("0x{:x}", address + offset),
            "length": count,
            "sha256": crate::io_util::sha256_hex(&data),
        }));
        offset += count;
    }
    let sha256 = hex::encode(digest.finalize());
    if let Some(path) = output {
        let manifest = serde_json::json!({
            "address": format!("0x{address:x}"),
            "length": length,
            "complete": true,
            "sha256": sha256,
            "chunks": chunks,
        });
        save_report(&append_dot_log(path), &manifest)?;
        crate::cli::output::ok(format!(
            "Saved {length} bytes to {}; SHA256={sha256}",
            path.display()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_read_matches_reference_layout() {
        let command = build_read(1, 2, 0x03E8, 0x0102, 0x10).unwrap();
        assert_eq!(hex::encode_upper(&command), "C404010203E801020010");
    }

    #[test]
    fn build_write_appends_data() {
        let command = build_write(4, 100, 1000, 0xFFFF, &[0xAA, 0xBB]).unwrap();
        assert_eq!(hex::encode_upper(&command), "C405046403E8FFFFAABB");
    }

    #[test]
    fn build_memory_read_is_big_endian() {
        let command = build_memory_read(2, 0x100000, 16).unwrap();
        assert_eq!(hex::encode_upper(&command), "C40202001000000010");
    }

    #[test]
    fn memory_validation_rejects_protected_window() {
        assert!(build_memory_read(2, 0x61E8_0000, 16).is_err());
        assert!(build_memory_read(0, 0x100001, 1).is_err());
        assert!(build_memory_read(2, 0x100000, 2001).is_err());
    }

    #[test]
    fn parses_little_endian_record_table() {
        let mut data = Vec::new();
        data.extend_from_slice(&[2, 3, 0xE8, 0x03, 0x10, 0x00]);
        let records = parse_record_table(&data).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].key, [2, 3, 1000]);
        assert_eq!(records[0].size, 0x10);
    }

    #[test]
    fn rejects_bad_record_tables() {
        assert!(parse_record_table(&[]).is_err());
        assert!(parse_record_table(&[1, 2, 3]).is_err());
        assert!(parse_record_table(&[0, 0, 0, 0, 1, 0]).is_err());
    }

    #[test]
    fn validates_json_schema_shapes() {
        let value = serde_json::json!([
            {"key": [1, 2, 3], "size": 10},
            {"area": 1, "group": 2, "item": 4, "size": 20}
        ]);
        let records = validate_schema(&value).unwrap();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].key, [1, 2, 3]);
        assert_eq!(records[1].key, [1, 2, 4]);

        let duplicate = serde_json::json!([
            {"key": [1, 2, 3], "size": 10},
            {"key": [1, 2, 3], "size": 20}
        ]);
        assert!(validate_schema(&duplicate).is_err());
        assert!(validate_schema(&serde_json::json!([])).is_err());
    }

    #[test]
    fn parse_reply_checks_status_and_length() {
        assert_eq!(
            parse_nv_reply(&[0xC4, 0x04, 0x00, 1, 2], 0x04, Some(2)).unwrap(),
            vec![1, 2]
        );
        assert!(parse_nv_reply(&[0xC4, 0x04, 0x01], 0x04, None).is_err());
        assert!(parse_nv_reply(&[0xC4, 0x04, 0x00, 1], 0x04, Some(2)).is_err());
    }
}
