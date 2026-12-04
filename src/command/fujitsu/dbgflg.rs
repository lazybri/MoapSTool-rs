//! `fujitsu dbgflg`: read, toggle or restore the File Manager debug flag.
//!
//! Ported from `function/fujitsu_dbgflg.py`. Every write first reads and stores
//! the full NOR settings region (`nor-settings.bin` + `backup.json`) and then
//! verifies a full readback.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::console;
use crate::cli::args::{Port, UsbId, parse_int, parse_port, parse_usb_id};
use crate::error::{Error, Result};
use crate::io_util;
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;

const NOR_MAX_SIZE: u64 = 0x10000;
const NOR_CHUNK: u64 = 0x0100;
const DBGFLG_OFFSET: u64 = 0x033F;
const BACKUP_FORMAT: &str = "MoapSTool.fujitsu-dbgflg.v1";

#[derive(clap::Args, Debug)]
pub struct Args {
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: UsbId,
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: UsbId,
    #[arg(long)]
    pub protocol: Protocol,
    /// Override the NOR settings length (default: auto-detect max readable).
    #[arg(long = "settings-size", value_parser = parse_int)]
    pub settings_size: Option<u64>,
    #[arg(long, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// New directory for the automatic full NOR settings backup.
    #[arg(long)]
    pub output: Option<PathBuf>,
    #[arg(short, long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub action: Action,
}

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// Read the current flag.
    Read,
    /// Enable the debug flag (value 2).
    On {
        /// Confirm the NOR settings write.
        #[arg(long)]
        yes: bool,
    },
    /// Disable the debug flag (value 0).
    Off {
        /// Confirm the NOR settings write.
        #[arg(long)]
        yes: bool,
    },
    /// Restore the flag byte recorded by an earlier backup.
    Restore {
        /// Confirm the NOR settings write.
        #[arg(long)]
        yes: bool,
        /// Backup directory from an earlier operation on this handset.
        #[arg(long)]
        backup: PathBuf,
    },
}

pub fn run(args: Args) -> Result<()> {
    if !args.timeout.is_finite() || args.timeout <= 0.0 {
        return Err(Error::usage("--timeout must be positive and finite"));
    }
    if let Some(size) = args.settings_size {
        validate_settings_size(size).map_err(|error| Error::usage(error.to_string()))?;
    }
    let identity = json!({
        "vid": args.vid.value(),
        "pid": args.pid.value(),
        "protocol": args.protocol.as_str(),
    });
    let output_dir = args.output.clone().unwrap_or_else(|| {
        PathBuf::from(format!(
            "backups/fujitsu-dbgflg-{}",
            crate::command::fujitsu::time_ns()
        ))
    });

    let (original, expected_size) = match &args.action {
        Action::Restore { backup, .. } => {
            let (value, size) = load_backup(backup, &identity, args.settings_size)?;
            (Some(value), Some(size))
        }
        _ => (None, None),
    };

    if !matches!(&args.action, Action::Read) && output_dir.exists() {
        return Err(Error::failed(
            "backup output already exists; choose a new --output directory",
        ));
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

    // Keep the trace log out of `output_dir`: `save_backup` requires that the
    // backup directory does not exist yet, so writing events.log there first
    // would make the backup fail with "output already exists".
    let log_path = crate::cli::output::logging_enabled().then(|| {
        std::path::PathBuf::from(format!(
            "captures/fujitsu-dbgflg-{}",
            crate::command::fujitsu::time_ns()
        ))
        .join("events.log")
    });
    client.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        console(format!("Log: {}", path.display()));
    }

    match &args.action {
        Action::Read => {
            let size = args.settings_size.unwrap_or(NOR_MAX_SIZE);
            let data = nor_read_checked(&mut client, DBGFLG_OFFSET, 1, size)?;
            print_state(data[0]);
        }
        Action::On { yes } => {
            confirm_write(*yes)?;
            write_flag(
                &mut client,
                2,
                &output_dir,
                &identity,
                args.settings_size,
                expected_size,
            )?;
        }
        Action::Off { yes } => {
            confirm_write(*yes)?;
            write_flag(
                &mut client,
                0,
                &output_dir,
                &identity,
                args.settings_size,
                expected_size,
            )?;
        }
        Action::Restore { yes, .. } => {
            confirm_write(*yes)?;
            let target = original
                .ok_or_else(|| Error::failed("restore requires a validated original byte"))?;
            write_flag(
                &mut client,
                target,
                &output_dir,
                &identity,
                args.settings_size,
                expected_size,
            )?;
        }
    }
    drop(client);
    Ok(())
}

fn confirm_write(yes: bool) -> Result<()> {
    if yes {
        Ok(())
    } else {
        Err(Error::usage(
            "--yes is required to confirm the NOR settings write",
        ))
    }
}

fn validate_settings_size(size: u64) -> Result<()> {
    if size <= DBGFLG_OFFSET || size > NOR_MAX_SIZE {
        return Err(Error::failed(format!(
            "--settings-size must be in 0x{:X}..0x{:X}",
            DBGFLG_OFFSET + 1,
            NOR_MAX_SIZE
        )));
    }
    Ok(())
}

fn span_text(offset: u64, length: u64) -> String {
    format!(
        "offset=0x{offset:04X}, length=0x{length:04X}, end=0x{:04X} (exclusive)",
        offset + length
    )
}

fn nor_request(offset: u64, length: u64) -> Vec<u8> {
    let mut payload = vec![0xC2, 0x0D];
    payload.extend_from_slice(&(offset as u16).to_be_bytes());
    payload.extend_from_slice(&(length as u16).to_be_bytes());
    payload
}

fn hex_lower_spaced(data: &[u8]) -> String {
    data.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn nor_read_checked(
    client: &mut MakerCmdClient,
    offset: u64,
    length: u64,
    settings_size: u64,
) -> Result<Vec<u8>> {
    validate_settings_size(settings_size)?;
    if !(offset < offset + length && offset + length <= settings_size && length <= NOR_CHUNK) {
        return Err(Error::failed("invalid NOR settings read range"));
    }
    let payload = nor_request(offset, length);
    let reply = client.request(&payload)?;
    let span = span_text(offset, length);
    if reply.len() < 3 || !reply.starts_with(&[0xC2, 0x0D]) {
        return Err(Error::failed(format!(
            "Unexpected NOR read reply ({span}): {}",
            hex_lower_spaced(&reply[..reply.len().min(3)])
        )));
    }
    if reply[2] != 0 {
        return Err(Error::failed(format!(
            "NOR read rejected ({span}): device status=0x{:02X}",
            reply[2]
        )));
    }
    if reply.len() as u64 != length + 3 {
        return Err(Error::failed(format!(
            "Incomplete NOR read ({span}): received {} bytes, expected {length}",
            reply.len() - 3
        )));
    }
    Ok(reply[3..].to_vec())
}

fn settings_read(
    client: &mut MakerCmdClient,
    settings_size: Option<u64>,
    _description: &str,
) -> Result<Vec<u8>> {
    if let Some(size) = settings_size {
        validate_settings_size(size)?;
        let mut data = Vec::with_capacity(size as usize);
        let mut offset = 0u64;
        while offset < size {
            let length = (size - offset).min(NOR_CHUNK);
            let chunk = nor_read_checked(client, offset, length, size)?;
            data.extend_from_slice(&chunk);
            offset += length;
        }
        if is_all_ff(&data) {
            return Err(Error::failed("NOR settings read returned all FF"));
        }
        return Ok(data);
    }

    let mut data: Vec<u8> = Vec::new();
    let mut offset = 0u64;
    while offset < NOR_MAX_SIZE {
        let length = (NOR_MAX_SIZE - offset).min(NOR_CHUNK);
        let payload = nor_request(offset, length);
        let reply = client.request(&payload)?;
        let span = span_text(offset, length);
        if reply.len() < 3 || !reply.starts_with(&[0xC2, 0x0D]) {
            return Err(Error::failed(format!(
                "Unexpected NOR read reply ({span}): {}",
                hex_lower_spaced(&reply[..reply.len().min(3)])
            )));
        }
        if reply[2] != 0 {
            if reply.len() == 3 && offset > DBGFLG_OFFSET {
                break;
            }
            return Err(Error::failed(format!(
                "NOR read rejected ({span}): device status=0x{:02X}",
                reply[2]
            )));
        }
        let chunk = &reply[3..];
        if chunk.len() as u64 > length {
            return Err(Error::failed(format!(
                "Unexpected NOR read length ({span}): received {} bytes, expected at most {length}",
                chunk.len()
            )));
        }
        if chunk.is_empty() {
            if offset > DBGFLG_OFFSET {
                break;
            }
            return Err(Error::failed(format!(
                "Incomplete NOR read ({span}): received 0 bytes, expected {length}"
            )));
        }
        data.extend_from_slice(chunk);
        if (chunk.len() as u64) < length {
            if data.len() as u64 > DBGFLG_OFFSET {
                break;
            }
            return Err(Error::failed(format!(
                "Incomplete NOR read ({span}): received {} bytes, expected {length}",
                chunk.len()
            )));
        }
        offset += length;
    }
    if data.len() as u64 <= DBGFLG_OFFSET {
        return Err(Error::failed(format!(
            "NOR settings region too small: {} bytes",
            data.len()
        )));
    }
    if is_all_ff(&data) {
        return Err(Error::failed("NOR settings read returned all FF"));
    }
    Ok(data)
}

fn is_all_ff(data: &[u8]) -> bool {
    !data.is_empty() && data.iter().all(|byte| *byte == 0xFF)
}

fn write_flag(
    client: &mut MakerCmdClient,
    target: u8,
    output_dir: &Path,
    identity: &Value,
    settings_size: Option<u64>,
    expected_size: Option<u64>,
) -> Result<()> {
    let before = settings_read(client, settings_size, "DBGFLG backup")
        .map_err(|error| Error::failed(format!("Pre-write settings backup failed: {error}")))?;
    let region_size = before.len() as u64;
    if let Some(expected) = expected_size {
        if region_size != expected {
            return Err(Error::failed(format!(
                "backup settings length (0x{expected:X}) does not match device NOR length (0x{region_size:X})"
            )));
        }
    }
    save_backup(output_dir, &before, identity)?;

    if before[DBGFLG_OFFSET as usize] != target {
        let verify = settings_read(client, Some(region_size), "DBGFLG verify")?;
        if verify != before {
            return Err(Error::failed("NOR settings changed during backup"));
        }
        let mut payload = vec![0xC2, 0x0E];
        payload.extend_from_slice(&(DBGFLG_OFFSET as u16).to_be_bytes());
        payload.push(target);
        let reply = client.request(&payload)?;
        if reply.as_slice() != &[0xC2u8, 0x0E, 0x00][..] {
            return Err(Error::failed("File Manager write was not acknowledged"));
        }
    }

    let mut expected = before.clone();
    expected[DBGFLG_OFFSET as usize] = target;
    let readback = settings_read(client, Some(region_size), "DBGFLG readback")?;
    if readback != expected {
        return Err(Error::failed("full NOR settings readback does not match"));
    }
    print_state(readback[DBGFLG_OFFSET as usize]);
    Ok(())
}

fn print_state(value: u8) {
    if value == 2 {
        console("Enabled DBGFLG");
    } else {
        console("Disabled DBGFLG");
    }
}

fn save_backup(directory: &Path, data: &[u8], identity: &Value) -> Result<()> {
    if directory.exists() {
        return Err(Error::failed(format!(
            "output already exists: {}",
            directory.display()
        )));
    }
    std::fs::create_dir_all(directory)?;
    let path = directory.join("nor-settings.bin");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)?;
    file.write_all(data)?;
    file.flush()?;
    file.sync_all()?;
    drop(file);
    if std::fs::read(&path)? != data {
        return Err(Error::failed("local NOR backup readback does not match"));
    }
    let metadata = json!({
        "format": BACKUP_FORMAT,
        "identity": identity.clone(),
        "bytes": data.len(),
        "sha256": io_util::sha256_hex(data),
        "offset": DBGFLG_OFFSET,
        "original_value": data[DBGFLG_OFFSET as usize],
    });
    io_util::write_json(&directory.join("backup.json"), &metadata)
}

fn load_backup(
    directory: &Path,
    identity: &Value,
    settings_size: Option<u64>,
) -> Result<(u8, u64)> {
    if let Some(size) = settings_size {
        validate_settings_size(size)?;
    }
    let metadata: Value = io_util::read_json(&directory.join("backup.json"))?;
    let data = std::fs::read(directory.join("nor-settings.bin"))?;
    let digest = io_util::sha256_hex(&data);
    let original = data.get(DBGFLG_OFFSET as usize).copied();
    let recorded_size = metadata.get("bytes").and_then(Value::as_u64);
    let size_in_range = recorded_size
        .map(|size| size > DBGFLG_OFFSET && size <= NOR_MAX_SIZE)
        .unwrap_or(false);
    let size_matches_override = settings_size
        .map(|size| recorded_size == Some(size))
        .unwrap_or(true);
    let valid = metadata.is_object()
        && metadata.get("format").and_then(Value::as_str) == Some(BACKUP_FORMAT)
        && identity_matches(metadata.get("identity"), identity)
        && size_in_range
        && size_matches_override
        && recorded_size == Some(data.len() as u64)
        && metadata.get("offset").and_then(Value::as_u64) == Some(DBGFLG_OFFSET)
        && metadata.get("sha256").and_then(Value::as_str) == Some(digest.as_str())
        && metadata.get("original_value").and_then(Value::as_u64)
            == original.map(|byte| byte as u64);
    if !valid {
        return Err(Error::failed(
            "backup integrity or USB/protocol identity does not match",
        ));
    }
    Ok((original.unwrap_or(0), recorded_size.unwrap_or(0)))
}

fn identity_matches(recorded: Option<&Value>, expected: &Value) -> bool {
    let (Some(recorded), Some(expected)) =
        (recorded.and_then(Value::as_object), expected.as_object())
    else {
        return false;
    };
    ["vid", "pid", "protocol"]
        .iter()
        .all(|key| recorded.get(*key) == expected.get(*key))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> Value {
        json!({"vid": 1221, "pid": 4584, "protocol": "G4"})
    }

    #[test]
    fn validates_settings_size_bounds() {
        assert!(validate_settings_size(0x033F).is_err());
        assert!(validate_settings_size(0x0340).is_ok());
        assert!(validate_settings_size(0x10000).is_ok());
        assert!(validate_settings_size(0x10001).is_err());
    }

    #[test]
    fn backup_round_trips_and_detects_tamper() {
        let directory = tempfile::tempdir().unwrap();
        let backup = directory.path().join("backup");
        let mut data = vec![0xFFu8; 0x400];
        data[DBGFLG_OFFSET as usize] = 2;
        data[0] = 0x12;

        save_backup(&backup, &data, &identity()).unwrap();
        let (original, size) = load_backup(&backup, &identity(), None).unwrap();
        assert_eq!(original, 2);
        assert_eq!(size, 0x400);

        assert!(load_backup(&backup, &identity(), Some(0x400)).is_ok());
        assert!(load_backup(&backup, &identity(), Some(0x500)).is_err());
        assert!(
            load_backup(
                &backup,
                &json!({"vid": 1221, "pid": 1, "protocol": "G4"}),
                None
            )
            .is_err()
        );

        let mut tampered = data.clone();
        tampered[1] = 0;
        std::fs::write(backup.join("nor-settings.bin"), &tampered).unwrap();
        assert!(load_backup(&backup, &identity(), None).is_err());
    }

    #[test]
    fn builds_nor_read_request() {
        assert_eq!(
            nor_request(0x033F, 0x0100),
            vec![0xC2, 0x0D, 0x03, 0x3F, 0x01, 0x00]
        );
    }
}
