//! Resumable `Z:` system dump for Fujitsu Maker mode.
//!
//! Mirrors `function/fujitsu_systemdump.py`. The dump walks the handset
//! filesystem breadth-first from `Z:\`, mirrors each entry below the output
//! directory with Windows-safe names and writes:
//!
//! ```text
//! <output>/.systemdump/manifest.json
//! <output>/.systemdump/errors.log
//! <output>/.systemdump/result.log
//! <output>/.systemdump/files.index
//! <output>/.systemdump/partial/<token>/payload[.part[.json]]
//! ```
//!
//! `manifest.json` records `{format, identity:{vid,pid,protocol,port},
//! remote_root, complete, phase, entries:{...}}`; `files.index` is the typed
//! percent-quoted TSV produced by [`crate::io_util::write_record`], one row per
//! completed file, and is what makes `--resume` skip unchanged files.

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::cli::args::{Port, UsbId, parse_port, parse_usb_id};
use crate::cli::output;
use crate::error::{Error, Result};
use crate::io_util;
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;
use crate::protocol::makercmd::files::{DirEntry, FileAccess, FileStat};

pub const FORMAT: &str = "MoapSTool.fujitsu-systemdump.v2";
pub const REMOTE_ROOT: &str = "Z:\\";

/// Connection options shared with `fujitsu fs`.
#[derive(Clone, Copy, Debug)]
pub struct Connection {
    pub vid: u16,
    pub pid: u16,
    pub protocol: Protocol,
    pub port: u8,
    pub timeout_ms: u64,
    pub verbose: bool,
}

/// Arguments of the `systemdump` action itself.
#[derive(clap::Args, Debug)]
pub struct SystemdumpArgs {
    /// Output directory for the dump.
    #[arg(long, value_name = "PATH", required = true)]
    pub output: PathBuf,
    /// Continue a previous dump, verifying its identity and files.
    #[arg(long)]
    pub resume: bool,
}

/// Stand-alone `systemdump` arguments (connection + dump options).
#[derive(clap::Args, Debug)]
pub struct Args {
    #[command(flatten)]
    pub dump: SystemdumpArgs,
    /// USB vendor id.
    #[arg(long, value_parser = parse_usb_id)]
    pub vid: Option<UsbId>,
    /// USB product id.
    #[arg(long, value_parser = parse_usb_id)]
    pub pid: Option<UsbId>,
    /// Fujitsu protocol (G1..G5).
    #[arg(long, value_enum)]
    pub protocol: Option<Protocol>,
    /// USB timeout in seconds.
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Logical Maker port (0, 1 or 2).
    #[arg(long, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    /// Debug output.
    #[arg(short = 'v', long)]
    pub verbose: bool,
}

pub fn run(args: Args) -> Result<()> {
    let mut missing = Vec::new();
    if args.vid.is_none() {
        missing.push("--vid");
    }
    if args.pid.is_none() {
        missing.push("--pid");
    }
    if args.protocol.is_none() {
        missing.push("--protocol");
    }
    if !missing.is_empty() {
        return Err(Error::usage(format!(
            "required arguments: {}",
            missing.join(" ")
        )));
    }
    if !args.timeout.is_finite() || args.timeout <= 0.0 {
        return Err(Error::usage("--timeout must be positive"));
    }
    let connection = Connection {
        vid: args.vid.expect("checked above").value(),
        pid: args.pid.expect("checked above").value(),
        protocol: args.protocol.expect("checked above"),
        port: args.port.0,
        timeout_ms: ((args.timeout * 1000.0) as u64).max(1),
        verbose: args.verbose,
    };
    run_dump(connection, args.dump)
}

/// Create the dump state and run it against a fresh Maker connection.
pub fn run_dump(connection: Connection, args: SystemdumpArgs) -> Result<()> {
    let mut dump = SystemDump::new(
        args.output,
        connection.vid,
        connection.pid,
        connection.protocol,
        connection.port,
        args.resume,
    )?;
    dump.set_verbose(connection.verbose);

    let mut client = match MakerCmdClient::connect(
        connection.vid,
        connection.pid,
        connection.protocol,
        connection.port,
        false,
        connection.timeout_ms,
        120,
    ) {
        Ok(client) => client,
        Err(error) => {
            let _ = dump.abort(&error);
            return Err(error);
        }
    };
    dump.run(&mut client)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryKind {
    Unknown,
    Directory,
    File,
}

impl EntryKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Directory => "directory",
            Self::File => "file",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum EntryStatus {
    Pending,
    Complete,
    Error,
}

impl EntryStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Complete => "complete",
            Self::Error => "error",
        }
    }
}

#[derive(Clone, Debug)]
struct Entry {
    remote: String,
    local: String,
    kind: EntryKind,
    status: EntryStatus,
    bytes: Option<u64>,
    skipped: Option<bool>,
}

impl Entry {
    fn to_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("remote".into(), Value::String(self.remote.clone()));
        map.insert("local".into(), Value::String(self.local.clone()));
        map.insert("kind".into(), Value::String(self.kind.as_str().into()));
        map.insert("status".into(), Value::String(self.status.as_str().into()));
        if let Some(bytes) = self.bytes {
            map.insert("bytes".into(), json!(bytes));
        }
        if let Some(skipped) = self.skipped {
            map.insert("skipped".into(), json!(skipped));
        }
        Value::Object(map)
    }
}

#[derive(Clone, Debug)]
struct ErrorRecord {
    path: String,
    operation: String,
    error: String,
}

impl ErrorRecord {
    fn to_value(&self) -> Value {
        json!({
            "path": self.path.clone(),
            "operation": self.operation.clone(),
            "error": self.error.clone(),
        })
    }
}

/// One resumable system dump.
#[derive(Debug)]
pub struct SystemDump {
    root: PathBuf,
    vid: u16,
    pid: u16,
    protocol: Protocol,
    port: u8,
    index_path: PathBuf,
    index: HashMap<String, Map<String, Value>>,
    local_owners: HashMap<String, String>,
    entries: HashMap<String, Entry>,
    order: Vec<String>,
    errors: Vec<ErrorRecord>,
    complete: bool,
    phase: String,
    files_saved: Option<u64>,
    files_skipped: Option<u64>,
    directories_saved: Option<u64>,
    bytes: Option<u64>,
    failures: Option<u64>,
    finished: bool,
    since_checkpoint: u64,
    verbose: bool,
}

impl SystemDump {
    pub fn new(
        output: PathBuf,
        vid: u16,
        pid: u16,
        protocol: Protocol,
        port: u8,
        resume: bool,
    ) -> Result<Self> {
        let root = absolute_expand(&output);
        if root.is_symlink() {
            return Err(Error::failed("systemdump output must not be a symlink"));
        }
        if resume {
            let manifest_path = safe_join(&root, ".systemdump/manifest.json")?;
            let metadata: Value = io_util::read_json(&manifest_path)?;
            if !identity_matches(&metadata, vid, pid, protocol, port) {
                return Err(Error::failed(
                    "systemdump identity or format does not match; specify the same VID/PID, protocol and port",
                ));
            }
        } else {
            if root.exists() {
                return Err(Error::failed(format!(
                    "{} already exists; remove it or pass --resume",
                    root.display()
                )));
            }
            std::fs::create_dir_all(&root)?;
        }

        let index_path = safe_join(&root, ".systemdump/files.index")?;
        let mut dump = Self {
            root,
            vid,
            pid,
            protocol,
            port,
            index_path,
            index: HashMap::new(),
            local_owners: HashMap::new(),
            entries: HashMap::new(),
            order: Vec::new(),
            errors: Vec::new(),
            complete: false,
            phase: "pending".to_string(),
            files_saved: None,
            files_skipped: None,
            directories_saved: None,
            bytes: None,
            failures: None,
            finished: false,
            since_checkpoint: 0,
            verbose: false,
        };
        if resume {
            dump.read_index()?;
        }
        dump.checkpoint()?;
        Ok(dump)
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn set_verbose(&mut self, verbose: bool) {
        self.verbose = verbose;
    }

    fn metadata_path(&self, relative: &str) -> Result<PathBuf> {
        safe_join(&self.root, &format!(".systemdump/{relative}"))
    }

    fn safe_path(&self, relative: &str) -> Result<PathBuf> {
        safe_join(&self.root, relative)
    }

    /// Read the append-only index, validating every row and truncating a torn
    /// trailing record (`_read_index`).
    fn read_index(&mut self) -> Result<()> {
        let path = self.metadata_path("files.index")?;
        if !path.exists() {
            return Ok(());
        }
        let file = std::fs::File::open(&path)?;
        let mut reader = BufReader::new(file);
        let mut valid_end: u64 = 0;
        loop {
            let mut raw: Vec<u8> = Vec::new();
            let read = {
                let mut limited = reader.by_ref().take((1024 * 1024 + 1) as u64);
                limited.read_until(b'\n', &mut raw)?
            };
            if read == 0 {
                break;
            }
            if read > 1024 * 1024 {
                return Err(Error::failed("oversized systemdump index record"));
            }
            if !raw.ends_with(b"\n") {
                break;
            }
            let mut cursor = Cursor::new(raw.as_slice());
            let row = io_util::read_record(&mut cursor)?;
            self.validate_index_row(&row)?;
            let remote = row
                .get("remote")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            self.index.insert(fold(&remote), row);
            valid_end += read as u64;
        }
        drop(reader);

        let size = std::fs::metadata(&path)?.len();
        if size != valid_end {
            let file = std::fs::OpenOptions::new().write(true).open(&path)?;
            file.set_len(valid_end)?;
        }
        Ok(())
    }

    fn validate_index_row(&self, row: &Map<String, Value>) -> Result<()> {
        let remote = row.get("remote").and_then(Value::as_str);
        let remote_ok = remote
            .map(|value| value.to_uppercase().starts_with("Z:\\"))
            .unwrap_or(false);

        let local = row.get("local").and_then(Value::as_str);
        let local_ok = local
            .map(|value| {
                if value.is_empty() || value == "." {
                    return false;
                }
                let parts: Vec<&str> = value
                    .split('/')
                    .filter(|part| !part.is_empty() && *part != ".")
                    .collect();
                if parts.is_empty() {
                    return false;
                }
                fold(parts[0]) != ".systemdump"
            })
            .unwrap_or(false);

        let bytes_ok = row
            .get("bytes")
            .and_then(Value::as_i64)
            .map(|value| value >= 0)
            .unwrap_or(false);
        let sha_ok = row
            .get("sha256")
            .and_then(Value::as_str)
            .map(|value| value.len() == 64)
            .unwrap_or(false);

        if !(remote_ok && local_ok && bytes_ok && sha_ok) {
            return Err(Error::failed("invalid systemdump index record"));
        }
        self.safe_path(local.expect("validated above"))?;
        Ok(())
    }

    /// Write `manifest.json`, `errors.log` and `result.log` atomically.
    fn checkpoint(&mut self) -> Result<()> {
        for relative in ["manifest.json.tmp", "errors.log.tmp", "result.log.tmp"] {
            self.metadata_path(relative)?;
        }

        let manifest_path = self.metadata_path("manifest.json")?;
        io_util::write_json(&manifest_path, &self.state_value())?;

        let errors = Value::Array(self.errors.iter().map(ErrorRecord::to_value).collect());
        let errors_path = self.metadata_path("errors.log")?;
        write_report(&errors_path, &json!({ "errors": errors }))?;

        let result_path = self.metadata_path("result.log")?;
        let mut result = self.state_value();
        if let Value::Object(map) = &mut result {
            map.remove("entries");
        }
        write_report(&result_path, &result)?;

        self.since_checkpoint = 0;
        Ok(())
    }

    fn state_value(&self) -> Value {
        let mut map = Map::new();
        map.insert("format".into(), Value::String(FORMAT.to_string()));
        let mut identity = Map::new();
        identity.insert("vid".into(), json!(self.vid));
        identity.insert("pid".into(), json!(self.pid));
        identity.insert(
            "protocol".into(),
            Value::String(self.protocol.as_str().to_string()),
        );
        identity.insert("port".into(), json!(self.port));
        map.insert("identity".into(), Value::Object(identity));
        map.insert("remote_root".into(), Value::String(REMOTE_ROOT.to_string()));
        map.insert("complete".into(), json!(self.complete));
        map.insert("phase".into(), Value::String(self.phase.clone()));

        let mut entries = Map::new();
        for key in &self.order {
            if let Some(entry) = self.entries.get(key) {
                entries.insert(key.clone(), entry.to_value());
            }
        }
        map.insert("entries".into(), Value::Object(entries));

        if let Some(value) = self.files_saved {
            map.insert("files_saved".into(), json!(value));
        }
        if let Some(value) = self.files_skipped {
            map.insert("files_skipped".into(), json!(value));
        }
        if let Some(value) = self.directories_saved {
            map.insert("directories_saved".into(), json!(value));
        }
        if let Some(value) = self.bytes {
            map.insert("bytes".into(), json!(value));
        }
        if let Some(value) = self.failures {
            map.insert("failures".into(), json!(value));
        }
        Value::Object(map)
    }

    fn record_error(&mut self, remote: &str, operation: &str, error: &Error, display: bool) {
        self.errors.push(ErrorRecord {
            path: remote.to_string(),
            operation: operation.to_string(),
            error: format!("{}: {error}", error_type_name(error)),
        });
        if display {
            console_err(format!("{operation} {remote}: {error}"));
        }
    }

    /// Insert (or fetch) the entry for `remote`, mirroring
    /// `SystemDump.entry`.
    fn entry(&mut self, remote: &str, directory: bool) -> Result<String> {
        let key = fold(remote);
        let relative = remote.get(3..).unwrap_or_default();
        let mut parts: Vec<String> = if relative.is_empty() {
            Vec::new()
        } else {
            relative.split('\\').map(local_component).collect()
        };
        if let Some(first) = parts.first_mut() {
            if fold(first) == ".systemdump" && !first.is_empty() {
                *first = format!("%2E{}", &first[1..]);
            }
        }
        let local = if parts.is_empty() {
            ".".to_string()
        } else {
            parts.join("/")
        };

        let owner_key = fold(&local);
        if let Some(owner) = self.local_owners.get(&owner_key) {
            if owner != &key {
                return Err(Error::failed(format!("local filename collision: {local}")));
            }
        } else {
            self.local_owners.insert(owner_key, key.clone());
        }

        if !self.entries.contains_key(&key) {
            self.entries.insert(
                key.clone(),
                Entry {
                    remote: remote.to_string(),
                    local,
                    kind: if directory {
                        EntryKind::Directory
                    } else {
                        EntryKind::Unknown
                    },
                    status: EntryStatus::Pending,
                    bytes: None,
                    skipped: None,
                },
            );
            self.order.push(key.clone());
        }
        Ok(key)
    }

    fn list_children<C: FileAccess + ?Sized>(
        &mut self,
        client: &mut C,
        key: &str,
        queue: &mut VecDeque<String>,
        listing: Option<Vec<DirEntry>>,
    ) -> Result<()> {
        let (remote, local) = {
            let entry = self
                .entries
                .get(key)
                .ok_or_else(|| Error::failed("systemdump entry is missing"))?;
            (entry.remote.clone(), entry.local.clone())
        };
        let remote_dir = format!("{}\\", remote.trim_end_matches('\\'));
        let listing = match listing {
            Some(listing) => listing,
            None => client.list_dir(&remote_dir)?,
        };

        let path = self.safe_path(&local)?;
        std::fs::create_dir_all(&path)?;
        if let Some(entry) = self.entries.get_mut(key) {
            entry.kind = EntryKind::Directory;
            entry.status = EntryStatus::Complete;
        }

        for item in listing {
            match child_path(&remote_dir, &item.name) {
                Ok(None) => continue,
                Ok(Some((path, directory))) => {
                    let child_key = fold(&path);
                    if !self.entries.contains_key(&child_key) {
                        match self.entry(&path, directory) {
                            Ok(created) => queue.push_back(created),
                            Err(error) => {
                                let target = format!("{remote_dir}{}", item.name);
                                self.record_error(&target, "path", &error, true);
                            }
                        }
                    }
                }
                Err(error) => {
                    let target = format!("{remote_dir}{}", item.name);
                    self.record_error(&target, "path", &error, true);
                }
            }
        }
        self.checkpoint()?;
        Ok(())
    }

    fn process<C: FileAccess + ?Sized>(
        &mut self,
        client: &mut C,
        key: &str,
        queue: &mut VecDeque<String>,
    ) -> Result<()> {
        let (remote, kind) = {
            let entry = self
                .entries
                .get(key)
                .ok_or_else(|| Error::failed("systemdump entry is missing"))?;
            (entry.remote.clone(), entry.kind)
        };
        if kind == EntryKind::Directory {
            return self.list_children(client, key, queue, None);
        }

        let mut info: Option<FileStat> = None;
        match client.stat(&remote) {
            Ok(stat) => info = Some(stat),
            Err(stat_error) => {
                if is_fatal_protocol_or_transport(&stat_error) {
                    return Err(stat_error);
                }
                // `FSAccessError`: the path may be a directory, so try a
                // listing before falling back to the download path.
                match client.list_dir(&remote) {
                    Ok(listing) => {
                        return self.list_children(client, key, queue, Some(listing));
                    }
                    Err(list_error) => {
                        if is_fatal_protocol_or_transport(&list_error) {
                            return Err(list_error);
                        }
                    }
                }
            }
        }

        if info
            .as_ref()
            .map(|stat| stat.attributes & 0x10 != 0)
            .unwrap_or(false)
        {
            return self.list_children(client, key, queue, None);
        }

        match self.download(client, key, info.as_ref()) {
            Ok(()) => Ok(()),
            Err(pull_error) => {
                if !is_remote_error(&pull_error) {
                    return Err(pull_error);
                }
                // `except RemoteError`: a directory failing the file pull is
                // retried as a directory listing.
                match client.list_dir(&remote) {
                    Ok(listing) => self.list_children(client, key, queue, Some(listing)),
                    Err(list_error) => {
                        if is_fatal_protocol_or_transport(&list_error) {
                            Err(list_error)
                        } else {
                            Err(pull_error)
                        }
                    }
                }
            }
        }
    }

    fn download<C: FileAccess + ?Sized>(
        &mut self,
        client: &mut C,
        key: &str,
        info: Option<&FileStat>,
    ) -> Result<()> {
        let (remote, local) = {
            let entry = self
                .entries
                .get(key)
                .ok_or_else(|| Error::failed("systemdump entry is missing"))?;
            (entry.remote.clone(), entry.local.clone())
        };
        if let Some(entry) = self.entries.get_mut(key) {
            entry.kind = EntryKind::File;
        }

        let expected_size = info.map(|stat| u64::from(stat.size));
        let target = self.safe_path(&local)?;
        let previous = self.index.get(&fold(&remote)).cloned();

        let sig_size = info
            .map(|stat| json!(u64::from(stat.size)))
            .unwrap_or(Value::Null);
        let sig_attributes = info
            .map(|stat| json!(u64::from(stat.attributes)))
            .unwrap_or(Value::Null);
        let sig_timestamp = info
            .map(|stat| Value::String(timestamp_raw(stat)))
            .unwrap_or(Value::Null);

        if let Some(previous) = &previous {
            let same_local = previous.get("local").and_then(Value::as_str) == Some(local.as_str());
            if same_local && target.is_file() {
                let signature: [(&str, &Value); 3] = [
                    ("size", &sig_size),
                    ("attributes_raw", &sig_attributes),
                    ("timestamp_raw", &sig_timestamp),
                ];
                let unchanged = signature
                    .iter()
                    .all(|(name, value)| previous.get(&format!("remote_{name}")) == Some(*value));
                if unchanged {
                    let (size, digest) = file_digest(&target)?;
                    let prev_bytes = previous.get("bytes").and_then(Value::as_u64);
                    let prev_sha = previous.get("sha256").and_then(Value::as_str);
                    if Some(size) == prev_bytes && Some(digest.as_str()) == prev_sha {
                        if let Some(entry) = self.entries.get_mut(key) {
                            entry.status = EntryStatus::Complete;
                            entry.bytes = Some(size);
                            entry.skipped = Some(true);
                        }
                        return Ok(());
                    }
                }
            }
        }

        let token = io_util::sha256_hex(fold(&remote).as_bytes());
        let stage = self.metadata_path(&format!("partial/{token}/payload"))?;
        for suffix in ["", ".part", ".part.json"] {
            self.metadata_path(&format!("partial/{token}/payload{suffix}"))?;
        }
        if stage.exists() {
            std::fs::remove_file(&stage)?;
        }
        if self.verbose {
            console_stderr_ok(format!("Pulling {remote}"));
        }
        client.pull(&remote, &stage, true, false)?;
        if !stage.is_file() {
            return Err(Error::failed(
                "pull returned without a completed local file",
            ));
        }

        let (size, digest) = file_digest(&stage)?;
        if let Some(expected) = expected_size {
            if size != expected {
                return Err(Error::failed(format!(
                    "file size mismatch: received {size}, expected {expected}"
                )));
            }
        }

        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if target.exists() {
            std::fs::remove_file(&target)?;
        }
        std::fs::rename(&stage, &target)?;

        let mut row = Map::new();
        row.insert("remote".into(), Value::String(remote.clone()));
        row.insert("local".into(), Value::String(local.clone()));
        row.insert("bytes".into(), json!(size));
        row.insert("sha256".into(), Value::String(digest));
        row.insert("remote_size".into(), sig_size);
        row.insert("remote_attributes_raw".into(), sig_attributes);
        row.insert("remote_timestamp_raw".into(), sig_timestamp);

        let mut index_file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.index_path)?;
        io_util::write_record(&mut index_file, &row)?;
        index_file.flush()?;
        index_file.sync_all()?;
        self.index.insert(fold(&remote), row);

        if let Some(entry) = self.entries.get_mut(key) {
            entry.status = EntryStatus::Complete;
            entry.bytes = Some(size);
            entry.skipped = Some(false);
        }
        Ok(())
    }

    fn process_queue<C: FileAccess + ?Sized>(
        &mut self,
        client: &mut C,
        queue: &mut VecDeque<String>,
    ) -> Result<()> {
        while let Some(key) = queue.pop_front() {
            match self.process(client, &key, queue) {
                Ok(()) => {}
                Err(error) => {
                    if let Some(entry) = self.entries.get_mut(&key) {
                        entry.status = EntryStatus::Error;
                    }
                    if is_fatal_protocol_or_transport(&error) || is_fatal_local_io(&error) {
                        return Err(error);
                    }
                    let remote = self
                        .entries
                        .get(&key)
                        .map(|entry| entry.remote.clone())
                        .unwrap_or_default();
                    self.record_error(&remote, "read", &error, true);
                }
            }
            self.since_checkpoint += 1;
            if self.since_checkpoint >= 50 {
                self.checkpoint()?;
            }
        }
        Ok(())
    }

    /// Breadth-first walk from `Z:\`.
    pub fn run<C: FileAccess + ?Sized>(&mut self, client: &mut C) -> Result<()> {
        self.phase = "running".to_string();
        let root_key = self.entry(REMOTE_ROOT, true)?;
        let mut queue = VecDeque::new();
        queue.push_back(root_key);

        match self.process_queue(client, &mut queue) {
            Ok(()) => {
                self.complete = self.errors.is_empty();
                self.phase = if self.complete {
                    "complete".to_string()
                } else {
                    "partial".to_string()
                };
                self.finish()?;
                if self.complete {
                    Ok(())
                } else {
                    Err(Error::failed(format!(
                        "system dump completed with {} error(s)",
                        self.errors.len()
                    )))
                }
            }
            Err(error) => match self.abort(&error) {
                Ok(()) => Err(error),
                Err(abort_error) => Err(abort_error),
            },
        }
    }

    fn abort(&mut self, error: &Error) -> Result<()> {
        if self.finished {
            return Ok(());
        }
        self.complete = false;
        self.phase = if matches!(error, Error::Interrupted) {
            "interrupted".to_string()
        } else {
            "failed".to_string()
        };
        self.record_error(REMOTE_ROOT, "session", error, false);
        self.finish()
    }

    fn finish(&mut self) -> Result<()> {
        let mut files_saved = 0u64;
        let mut files_skipped = 0u64;
        let mut directories_saved = 0u64;
        let mut bytes = 0u64;
        for entry in self.entries.values() {
            if entry.status != EntryStatus::Complete {
                continue;
            }
            match entry.kind {
                EntryKind::File => {
                    if entry.skipped.unwrap_or(false) {
                        files_skipped += 1;
                    } else {
                        files_saved += 1;
                    }
                }
                EntryKind::Directory => directories_saved += 1,
                EntryKind::Unknown => {}
            }
            bytes += entry.bytes.unwrap_or(0);
        }

        self.files_saved = Some(files_saved);
        self.files_skipped = Some(files_skipped);
        self.directories_saved = Some(directories_saved);
        self.bytes = Some(bytes);
        self.failures = Some(self.errors.len() as u64);
        self.checkpoint()?;
        self.finished = true;

        let message = format!(
            "System dump: {} files saved, {} skipped, {} errors. Output: {}",
            grouped(files_saved),
            grouped(files_skipped),
            grouped(self.errors.len() as u64),
            self.root.display()
        );
        if self.complete {
            console_ok(message);
        } else {
            console_err(message);
        }
        Ok(())
    }
}

/// `child_path`: turn one device directory entry into an immediate child of
/// `parent` (which always ends with `\`).
fn child_path(parent: &str, entry: &str) -> Result<Option<(String, bool)>> {
    if entry.is_empty() || entry.contains('\0') {
        return Err(Error::failed("invalid directory entry"));
    }
    let mut text = entry.replace('/', "\\");
    let directory = text.ends_with('\\');
    text = text.trim_end_matches('\\').to_string();

    if text == "." || text == ".." {
        return Ok(None);
    }
    if text.contains(':') {
        let starts = text.len() >= parent.len()
            && text.is_char_boundary(parent.len())
            && text[..parent.len()].eq_ignore_ascii_case(parent);
        if !starts {
            return Err(Error::failed("directory entry is outside its parent"));
        }
        text = text[parent.len()..].to_string();
    }
    if text.is_empty() || text == "." || text == ".." || text.contains('\\') || text.contains(':') {
        return Err(Error::failed("directory entry is not an immediate child"));
    }
    Ok(Some((format!("{parent}{text}"), directory)))
}

/// `local_component`: Windows-safe file-name mapping (see
/// [`crate::io_util::sanitize_windows_name`]).
fn local_component(name: &str) -> String {
    io_util::sanitize_windows_name(name)
}

fn fold(value: &str) -> String {
    value.to_lowercase()
}

/// Validate and join a relative POSIX-ish dump path below `root`.
fn safe_join(root: &Path, relative: &str) -> Result<PathBuf> {
    if relative == "." {
        if root.is_symlink() {
            return Err(Error::failed("symlink at dump output root"));
        }
        return Ok(root.to_path_buf());
    }
    if relative.starts_with('/') {
        return Err(Error::failed("unsafe local dump path"));
    }
    let mut path = root.to_path_buf();
    let mut components = 0usize;
    for part in relative.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." || part.contains('\\') || part.contains(':') {
            return Err(Error::failed("unsafe local dump path"));
        }
        components += 1;
        path.push(part);
        if path.is_symlink() {
            return Err(Error::failed(format!(
                "symlink in local dump path: {relative}"
            )));
        }
    }
    if components == 0 {
        return Err(Error::failed("unsafe local dump path"));
    }
    Ok(path)
}

fn timestamp_raw(stat: &FileStat) -> String {
    format!("{:04x}{:04x}", stat.year, stat.timestamp)
}

fn file_digest(path: &Path) -> Result<(u64, String)> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut size = 0u64;
    let mut buffer = vec![0u8; 1024 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        size += read as u64;
        hasher.update(&buffer[..read]);
    }
    Ok((size, hex::encode(hasher.finalize())))
}

fn identity_matches(metadata: &Value, vid: u16, pid: u16, protocol: Protocol, port: u8) -> bool {
    if metadata.get("format").and_then(Value::as_str) != Some(FORMAT) {
        return false;
    }
    if metadata.get("remote_root").and_then(Value::as_str) != Some(REMOTE_ROOT) {
        return false;
    }
    let Some(recorded) = metadata.get("identity") else {
        return false;
    };
    recorded.get("vid").and_then(Value::as_u64) == Some(u64::from(vid))
        && recorded.get("pid").and_then(Value::as_u64) == Some(u64::from(pid))
        && recorded.get("protocol").and_then(Value::as_str) == Some(protocol.as_str())
        && recorded.get("port").and_then(Value::as_u64) == Some(u64::from(port))
}

fn absolute_expand(path: &Path) -> PathBuf {
    let expanded = expand_user(path);
    if expanded.is_absolute() {
        expanded
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(expanded)
    }
}

fn expand_user(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    let text: &str = &text;
    if text == "~" || text.starts_with("~/") || text.starts_with("~\\") {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
        if let Some(home) = home {
            let mut expanded = PathBuf::from(home);
            if text.len() > 1 {
                expanded.push(&text[2..]);
            }
            return expanded;
        }
    }
    path.to_path_buf()
}

fn error_type_name(error: &Error) -> &'static str {
    match error {
        Error::Usage(_) => "UsageError",
        Error::Failed(_) => "Error",
        Error::Interrupted => "Interrupted",
    }
}

fn is_remote_error(error: &Error) -> bool {
    let text = error.to_string().to_lowercase();
    text.contains("remote status") || text.contains("insufficient free space")
}

fn is_fatal_protocol_or_transport(error: &Error) -> bool {
    let text = error.to_string().to_lowercase();
    [
        "unexpected ",
        "checksum",
        "short file information",
        "timed out",
        "timeout",
        "usb ",
        "not connected",
        "transfer",
        "enumerate",
        "input/output error",
        "payload is too large",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

fn is_fatal_local_io(error: &Error) -> bool {
    let text = error.to_string().to_lowercase();
    [
        "no space left",
        "not enough space",
        "disk is full",
        "os error 28",
        "os error 112",
        "input/output error",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}

/// Python-style decimal grouping (`1,234`); Rust's format strings do not
/// support `,`.
fn grouped(value: u64) -> String {
    let digits = value.to_string();
    let bytes = digits.as_bytes();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, byte) in bytes.iter().enumerate() {
        if index > 0 && (bytes.len() - index) % 3 == 0 {
            out.push(',');
        }
        out.push(*byte as char);
    }
    out
}

fn console_ok(message: impl AsRef<str>) {
    output::ok(message.as_ref());
}

fn console_err(message: impl AsRef<str>) {
    output::ng(message.as_ref());
}

fn console_stderr_ok(message: impl AsRef<str>) {
    eprint!("{}\n", output::format_console("[OK]", message.as_ref()));
}

// ----------------------------------------------------------------------
// Python-compatible `common.textlog.report_text`
// ----------------------------------------------------------------------

fn is_identifier(value: &str) -> bool {
    let mut chars = value.chars();
    match chars.next() {
        Some(first) if first.is_alphabetic() || first == '_' => {}
        _ => return false,
    }
    chars.all(|character| character.is_alphanumeric() || character == '_')
}

fn python_str_repr(value: &str) -> String {
    let quote = if value.contains('\'') && !value.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::new();
    out.push(quote);
    for character in value.chars() {
        match character {
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            current if current == quote => {
                out.push('\\');
                out.push(current);
            }
            current if (current as u32) < 0x20 || (current as u32) == 0x7f => {
                out.push_str(&format!("\\x{:02x}", current as u32));
            }
            current => out.push(current),
        }
    }
    out.push(quote);
    out
}

fn python_repr(value: &Value) -> String {
    match value {
        Value::Null => "None".to_string(),
        Value::Bool(true) => "True".to_string(),
        Value::Bool(false) => "False".to_string(),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                integer.to_string()
            } else if let Some(integer) = number.as_u64() {
                integer.to_string()
            } else {
                format!("{:?}", number.as_f64().unwrap_or_default())
            }
        }
        Value::String(text) => python_str_repr(text),
        Value::Array(items) => format!(
            "[{}]",
            items.iter().map(python_repr).collect::<Vec<_>>().join(", ")
        ),
        Value::Object(map) => format!(
            "{{{}}}",
            map.iter()
                .map(|(key, item)| format!("{}: {}", python_str_repr(key), python_repr(item)))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

fn report_text(value: &Value, prefix: &str, out: &mut String) {
    match value {
        Value::Object(map) if !map.is_empty() => {
            for (key, item) in map {
                let child = if prefix.is_empty() {
                    if is_identifier(key) {
                        key.clone()
                    } else {
                        format!("[{}]", python_str_repr(key))
                    }
                } else if is_identifier(key) {
                    format!("{prefix}.{key}")
                } else {
                    format!("{prefix}[{}]", python_str_repr(key))
                };
                report_text(item, &child, out);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for (index, item) in items.iter().enumerate() {
                report_text(item, &format!("{prefix}[{index}]"), out);
            }
        }
        _ => {
            let name = if prefix.is_empty() { "value" } else { prefix };
            out.push_str(&format!("{name} = {}\n", python_repr(value)));
        }
    }
}

fn write_report(path: &Path, value: &Value) -> Result<()> {
    let mut text = String::new();
    report_text(value, "", &mut text);
    io_util::atomic_write(path, text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn child_path_accepts_plain_immediate_children() {
        assert_eq!(
            child_path("Z:\\", "file.bin").unwrap(),
            Some(("Z:\\file.bin".to_string(), false))
        );
        assert_eq!(
            child_path("Z:\\", "dir\\").unwrap(),
            Some(("Z:\\dir".to_string(), true))
        );
        assert_eq!(
            child_path("Z:\\", "Z:\\file.bin").unwrap(),
            Some(("Z:\\file.bin".to_string(), false))
        );
        // A full path is accepted only under its own parent.
        assert_eq!(
            child_path("Z:\\Wcdma Mp\\", "Z:\\Wcdma Mp\\x").unwrap(),
            Some(("Z:\\Wcdma Mp\\x".to_string(), false))
        );
    }

    #[test]
    fn child_path_rejects_escapes_and_nesting() {
        assert_eq!(child_path("Z:\\", ".").unwrap(), None);
        assert_eq!(child_path("Z:\\", "..").unwrap(), None);
        assert!(child_path("Z:\\", "").is_err());
        assert!(child_path("Z:\\", "bad\0name").is_err());
        assert!(child_path("Z:\\a\\", "Z:\\b\\x").is_err());
        assert!(child_path("Z:\\", "a\\b").is_err());
        assert!(child_path("Z:\\", "C:\\x").is_err());
        assert!(child_path("Z:\\", "sub/").is_ok());
    }

    #[test]
    fn safe_join_rejects_escapes() {
        let root = Path::new("C:\\dump");
        assert!(safe_join(root, "..").is_err());
        assert!(safe_join(root, "a/../b").is_err());
        assert!(safe_join(root, "/etc/passwd").is_err());
        assert!(safe_join(root, "a\\b").is_err());
        assert!(safe_join(root, "C:x").is_err());
        assert!(safe_join(root, ".systemdump/manifest.json").is_ok());
        assert_eq!(safe_join(root, ".").unwrap(), root.to_path_buf());
    }

    #[test]
    fn report_text_matches_python_layout() {
        let value = json!({
            "format": "x",
            "identity": {"vid": 1221},
            "complete": false,
            "errors": [],
        });
        let mut text = String::new();
        report_text(&value, "", &mut text);
        assert_eq!(
            text,
            "format = 'x'\nidentity.vid = 1221\ncomplete = False\nerrors = []\n"
        );
    }

    #[test]
    fn python_string_repr_escapes_backslashes() {
        assert_eq!(python_str_repr("Z:\\"), "'Z:\\\\'");
        assert_eq!(python_str_repr("a'b"), "\"a'b\"");
    }

    #[test]
    fn local_component_escapes_windows_characters() {
        assert_eq!(local_component("CON"), "%43ON");
        assert_eq!(local_component("a:b"), "a%3Ab");
        assert_eq!(local_component("plain.txt"), "plain.txt");
    }

    #[test]
    fn file_digest_streams_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("payload.bin");
        std::fs::write(&path, b"abc").unwrap();
        let (size, digest) = file_digest(&path).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn resume_reads_index_and_truncates_a_torn_record() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("dump");
        SystemDump::new(output.clone(), 0x04C5, 0x11E8, Protocol::G4, 0, false).unwrap();

        let index_path = output.join(".systemdump/files.index");
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&index_path)
            .unwrap();
        let mut row = Map::new();
        row.insert("remote".into(), Value::String("Z:\\a.bin".into()));
        row.insert("local".into(), Value::String("a.bin".into()));
        row.insert("bytes".into(), json!(3));
        row.insert("sha256".into(), Value::String("a".repeat(64)));
        io_util::write_record(&mut file, &row).unwrap();
        // A crash mid-write leaves an unterminated trailing record.
        file.write_all(b"remote:str=Z%3A%5Cb.bin\tlocal:str")
            .unwrap();
        drop(file);

        let dump = SystemDump::new(output.clone(), 0x04C5, 0x11E8, Protocol::G4, 0, true).unwrap();
        assert_eq!(dump.index.len(), 1);
        assert!(dump.index.contains_key("z:\\a.bin"));

        let content = std::fs::read(&index_path).unwrap();
        assert!(content.ends_with(b"\n"));
        // The valid record still contains "remote:str"; only the torn tail must be gone.
        assert!(!String::from_utf8_lossy(&content).contains("Z%3A%5Cb.bin"));
    }

    #[test]
    fn new_creates_metadata_and_checks_identity_on_resume() {
        let dir = tempfile::tempdir().unwrap();
        let output = dir.path().join("dump");
        let dump = SystemDump::new(output.clone(), 0x04C5, 0x11E8, Protocol::G4, 0, false).unwrap();
        assert!(output.join(".systemdump/manifest.json").is_file());
        assert!(output.join(".systemdump/errors.log").is_file());
        assert!(output.join(".systemdump/result.log").is_file());
        assert!(output.join(".systemdump").is_dir());
        assert_eq!(dump.root(), output.as_path());

        let manifest: Value =
            io_util::read_json(&output.join(".systemdump/manifest.json")).unwrap();
        assert_eq!(manifest["format"], FORMAT);
        assert_eq!(manifest["identity"]["vid"], 0x04C5);
        assert_eq!(manifest["identity"]["protocol"], "G4");

        // A different logical port must be rejected on resume.
        let error = match SystemDump::new(output.clone(), 0x04C5, 0x11E8, Protocol::G4, 1, true) {
            Ok(_) => panic!("resume must reject a different logical port"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("identity or format"));

        // Resume with the recorded identity succeeds.
        assert!(SystemDump::new(output, 0x04C5, 0x11E8, Protocol::G4, 0, true).is_ok());
    }
}
