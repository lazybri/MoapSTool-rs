//! `sharp fs`: F950 File Manager operations (ls, copy, delete, tree).
//!
//! Mirrors `function/sharp_files.py`, including the strict absolute-path rules
//! and the `F950 S` / `F950 O` session envelope.

use std::path::{Path, PathBuf};

use crate::cli::args::{UsbId, parse_usb_id};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::shtestmode::{DEFAULT_LOCAL_FIELD, LocalReply};

use super::{
    DEFAULT_BAUD, Session, ascii_backslashreplace, create_new_dir, default_capture_dir,
    positive_seconds, save_report, seconds_to_ms, sharp_options,
};

#[derive(clap::Subcommand, Debug)]
pub enum Action {
    /// List an absolute C:/D:/E:/Z: directory
    Ls {
        /// absolute C:/D:/E:/Z: directory, no spaces
        #[arg(default_value = "D:\\")]
        path: String,
    },
    /// Copy one handset file into an existing destination directory
    Copy {
        /// absolute handset file path
        source: String,
        /// existing handset destination DIRECTORY (default E:\)
        #[arg(default_value = "E:\\")]
        destination: String,
        /// confirm handset file changes
        #[arg(long)]
        yes: bool,
    },
    /// Delete one handset file
    Delete {
        /// absolute handset file path, no wildcards
        path: String,
        /// confirm handset file changes
        #[arg(long)]
        yes: bool,
    },
    /// Write a recursive directory listing to one handset file
    Tree {
        /// absolute handset source directory
        source: String,
        /// absolute handset output file, may be overwritten
        destination: String,
        /// confirm handset file changes
        #[arg(long)]
        yes: bool,
    },
}

impl Action {
    fn requires_yes(&self) -> bool {
        matches!(
            self,
            Self::Copy { .. } | Self::Delete { .. } | Self::Tree { .. }
        )
    }

    fn has_yes(&self) -> bool {
        match self {
            Self::Copy { yes, .. } | Self::Delete { yes, .. } | Self::Tree { yes, .. } => *yes,
            Self::Ls { .. } => false,
        }
    }
}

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
    /// Per-command timeout in seconds
    #[arg(long, default_value_t = 5.0)]
    pub timeout: f64,
    /// Directory for the capture log (defaults to captures/shtest-<ns>)
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Sharp Maker serial port
    #[arg(long)]
    pub serial_port: Option<String>,
    /// Serial baud rate
    #[arg(long, default_value_t = DEFAULT_BAUD)]
    pub baud: u32,
    /// Verbose output
    #[arg(short, long)]
    pub verbose: bool,
    #[command(subcommand)]
    pub action: Action,
}

fn is_drive_only(path: &str) -> bool {
    let bytes = path.as_bytes();
    bytes.len() == 2
        && matches!(bytes[0].to_ascii_uppercase(), b'C' | b'D' | b'E' | b'Z')
        && bytes[1] == b':'
}

/// `sharp_files.file_path`: strict absolute C:/D:/E:/Z: ASCII paths.
pub fn file_path(path: &str, directory: bool) -> Result<String> {
    let mut path = path.replace('/', "\\");
    if directory && is_drive_only(&path) {
        path.push('\\');
    }
    let bytes = path.as_bytes();
    let valid = bytes.len() >= 3
        && matches!(bytes[0].to_ascii_uppercase(), b'C' | b'D' | b'E' | b'Z')
        && bytes[1] == b':'
        && bytes[2] == b'\\'
        && bytes[3..].iter().all(|byte| (0x21..=0x7E).contains(byte))
        && path.len() <= 240
        && !path.contains('\'')
        && !path[3..]
            .bytes()
            .any(|byte| matches!(byte, b'*' | b'?' | b'"' | b'<' | b'>' | b'|' | b':'))
        && !path[3..]
            .split('\\')
            .any(|component| component == "." || component == "..");
    if !valid {
        return Err(Error::usage(
            "requires an absolute C:/D:/E:/Z: ASCII path, at most 240 characters, without spaces, quotes, wildcards or dot components",
        ));
    }
    let mut upper = path[..1].to_uppercase();
    upper.push_str(&path[1..]);
    path = upper;
    if !directory && (path.len() == 3 || path.ends_with('\\')) {
        return Err(Error::usage(
            "requires a file path, not a drive root or trailing directory separator",
        ));
    }
    Ok(path)
}

fn validate_paths(action: &Action) -> Result<()> {
    match action {
        Action::Ls { path } => {
            file_path(path, true)?;
        }
        Action::Copy {
            source,
            destination,
            ..
        } => {
            let source = file_path(source, false)?;
            let destination = file_path(destination, true)?;
            let basename = source.rsplit('\\').next().unwrap_or(&source);
            let target = format!("{}\\{}", destination.trim_end_matches('\\'), basename);
            if source.to_uppercase() == target.to_uppercase() {
                return Err(Error::usage(
                    "COPY source and destination file are identical",
                ));
            }
        }
        Action::Delete { path, .. } => {
            file_path(path, false)?;
        }
        Action::Tree {
            source,
            destination,
            ..
        } => {
            file_path(source, true)?;
            file_path(destination, false)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub struct ListingEntry {
    pub name: String,
    pub name_truncated: bool,
    pub modified: String,
    pub kind: String,
    pub display_size: String,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Listing {
    pub text: String,
    pub declared_count: Option<usize>,
    pub parsed_count: usize,
    pub count_matches: bool,
    pub entries: Vec<ListingEntry>,
}

fn splitlines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < bytes.len() {
        let byte = bytes[index];
        let separator = byte == b'\r'
            || byte == b'\n'
            || byte == 0x0b
            || byte == 0x0c
            || (0x1c..=0x1e).contains(&byte);
        if separator {
            lines.push(&text[start..index]);
            if byte == b'\r' && index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                index += 2;
            } else {
                index += 1;
            }
            start = index;
        } else {
            index += 1;
        }
    }
    lines.push(&text[start..]);
    lines
}

fn digits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.iter().all(u8::is_ascii_digit)
}

fn valid_date(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 10
        && digits(&bytes[0..4])
        && bytes[4] == b'/'
        && digits(&bytes[5..7])
        && bytes[7] == b'/'
        && digits(&bytes[8..10])
}

fn valid_time(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() == 8
        && digits(&bytes[0..2])
        && bytes[2] == b':'
        && digits(&bytes[3..5])
        && bytes[5] == b'.'
        && digits(&bytes[6..8])
}

fn valid_size(token: &str) -> bool {
    if token == "Dir" {
        return true;
    }
    for suffix in ["Byte", "KB", "MB"] {
        if let Some(digits_part) = token.strip_suffix(suffix) {
            if digits(digits_part.as_bytes()) {
                return true;
            }
        }
    }
    false
}

fn parse_entry_line(line: &str) -> Option<ListingEntry> {
    let (rest, size) = line.rsplit_once(' ')?;
    let kind = if size == "Dir" {
        "directory"
    } else if valid_size(size) {
        "file"
    } else {
        return None;
    };
    let (rest, time) = rest.rsplit_once(' ')?;
    if !valid_time(time) {
        return None;
    }
    let (rest, date) = rest.rsplit_once(' ')?;
    if !valid_date(date) {
        return None;
    }
    let name = rest.trim_end();
    if name.is_empty() {
        return None;
    }
    Some(ListingEntry {
        name: name.to_string(),
        name_truncated: name.ends_with('~'),
        modified: format!("{date} {time}"),
        kind: kind.to_string(),
        display_size: size.to_string(),
    })
}

/// `protocol.shtestmode.client.parse_listing`.
pub fn parse_listing(text: &str) -> Listing {
    let lines = splitlines(text);
    let counts: Vec<usize> = lines
        .iter()
        .filter_map(|line| line.strip_suffix("Files"))
        .filter(|count| digits(count.as_bytes()))
        .filter_map(|count| count.parse::<usize>().ok())
        .collect();
    let entries: Vec<ListingEntry> = lines
        .iter()
        .filter_map(|line| parse_entry_line(line))
        .collect();
    let declared_count = if counts.len() == 1 {
        Some(counts[0])
    } else {
        None
    };
    let count_matches = declared_count == Some(entries.len());
    Listing {
        text: text.to_string(),
        declared_count,
        parsed_count: entries.len(),
        count_matches,
        entries,
    }
}

impl Listing {
    fn to_json(&self, requested_path: Option<&str>) -> serde_json::Value {
        let mut value = serde_json::json!({
            "text": &self.text,
            "declared_count": self.declared_count,
            "parsed_count": self.parsed_count,
            "count_matches": self.count_matches,
            "entries": &self.entries,
        });
        if let Some(path) = requested_path {
            value["requested_path"] = serde_json::json!(path);
        }
        value
    }
}

struct FileSession<'a> {
    session: &'a mut Session,
    started: bool,
    synchronized: bool,
    output: PathBuf,
}

impl<'a> FileSession<'a> {
    fn new(session: &'a mut Session, output: &Path) -> Self {
        Self {
            session,
            started: false,
            synchronized: true,
            output: output.to_path_buf(),
        }
    }

    fn command(&mut self, text: &str) -> Result<LocalReply> {
        let wire = format!("{text}\r");
        self.synchronized = false;
        let reply = self.session.local(wire.as_bytes(), DEFAULT_LOCAL_FIELD)?;
        if reply.status != 0 {
            return Err(Error::failed(
                "F950 response incomplete or rejected; see capture",
            ));
        }
        self.synchronized = true;
        Ok(reply)
    }

    fn ok(&mut self, text: &str) -> Result<LocalReply> {
        let reply = self.command(text)?;
        if reply.text_lossy().trim() != "OK" {
            return Err(Error::failed(format!(
                "{text} failed: {}",
                reply.text_lossy()
            )));
        }
        Ok(reply)
    }

    fn enter(&mut self) -> Result<()> {
        if !self.session.prepare_session()? {
            return Err(Error::failed("local command preflight failed"));
        }
        self.ok("F950 S")?;
        self.started = true;
        Ok(())
    }

    fn cd(&mut self, path: &str) -> Result<()> {
        self.ok(&format!("F950 {}", &path[..2]))?;
        let target = path[3..].trim_matches('\\');
        if !target.is_empty() {
            let reply = self.command(&format!("F950 CD {target}"))?;
            let expected = format!("{}{target}\\", &path[..3]).to_uppercase();
            if reply.text_lossy().to_uppercase() != expected {
                return Err(Error::failed(
                    "F950 CD did not return the requested directory",
                ));
            }
        }
        Ok(())
    }

    fn exit(&mut self, had_error: bool) -> Result<()> {
        if self.started && self.synchronized {
            match self.ok("F950 O") {
                Ok(_) => {}
                Err(error) => {
                    if !had_error {
                        return Err(error);
                    }
                    let _ = save_report(
                        &self.output.join("file-session-cleanup-error.log"),
                        &serde_json::json!({"error": error.to_string()}),
                    );
                }
            }
        } else if self.started {
            let _ = save_report(
                &self.output.join("file-session-cleanup-error.log"),
                &serde_json::json!({"error": "incomplete reply; skipped F950 O"}),
            );
        }
        Ok(())
    }
}

pub fn run(args: Args) -> Result<()> {
    if !matches!(args.protocol, Protocol::G4 | Protocol::G5) {
        return Err(Error::usage("Sharp protocol must be G4 or G5"));
    }
    if args.protocol == Protocol::G4 && !matches!(&args.action, Action::Ls { .. }) {
        return Err(Error::usage("This operation is not supported on G4"));
    }
    positive_seconds(args.timeout, "timeout")?;
    if !(1..=4_000_000).contains(&args.baud) {
        return Err(Error::usage("baud must be in 1..4000000"));
    }
    if args.action.requires_yes() && !args.action.has_yes() {
        return Err(Error::usage(
            "copy/delete/tree change handset files and require --yes",
        ));
    }
    validate_paths(&args.action)?;
    let timeout_ms = seconds_to_ms(args.timeout);
    let output = args
        .output
        .clone()
        .unwrap_or_else(|| default_capture_dir("shtest"));
    create_new_dir(&output)?;

    let mut session = Session::connect(
        args.protocol,
        sharp_options(
            args.vid.value(),
            args.pid.value(),
            args.protocol,
            args.serial_port.clone(),
            args.baud,
            timeout_ms,
        ),
    )?;
    let log_path = super::trace_log("sharp-fs", Some(output.as_path()));
    session.set_trace(args.verbose, log_path.clone());
    if let Some(path) = &log_path {
        crate::cli::output::ok(format!("Log: {}", path.display()));
    }
    let outcome = dispatch(&mut session, &args.action, &output);
    session.close();
    outcome
}

fn dispatch(session: &mut Session, action: &Action, output: &Path) -> Result<()> {
    match action {
        Action::Ls { path } => list_directory(session, path, output),
        _ => file_operation(session, action, output),
    }
}

fn list_directory(session: &mut Session, path: &str, output: &Path) -> Result<()> {
    let path = file_path(path, true)?;
    let mut fs = FileSession::new(session, output);
    fs.enter()?;
    let operation = (|| -> Result<()> {
        fs.cd(&path)?;
        let reply = fs.command("F950 DIR")?;
        let text_bytes = &reply.text;
        if !text_bytes.ends_with(b"OK\r\r") {
            return Err(Error::failed(format!(
                "F950 DIR failed: {}",
                reply.text_lossy()
            )));
        }
        let listing_text = ascii_backslashreplace(&text_bytes[..text_bytes.len() - 4]);
        let listing = parse_listing(&listing_text);
        std::fs::write(output.join("listing.txt"), listing_text.replace('\r', "\n"))?;
        save_report(
            &output.join("listing.log"),
            &listing.to_json(Some(path.as_str())),
        )?;
        let display = listing_text.replace('\r', "\n");
        let display = display.trim_end_matches('\n');
        if listing.count_matches {
            crate::cli::output::ok(display);
        } else {
            crate::cli::output::ng(display);
        }
        if !listing.count_matches {
            return Err(Error::failed(
                "DIR entry count mismatch; retain raw listing for inspection",
            ));
        }
        Ok(())
    })();
    let cleanup = fs.exit(operation.is_err());
    match operation {
        Ok(()) => cleanup,
        Err(error) => {
            let _ = cleanup;
            Err(error)
        }
    }
}

fn file_operation(session: &mut Session, action: &Action, output: &Path) -> Result<()> {
    let (action_name, source, destination, command) = match action {
        Action::Copy {
            source,
            destination,
            ..
        } => {
            let source = file_path(source, false)?;
            let destination = file_path(destination, true)?;
            let basename = source.rsplit('\\').next().unwrap_or(&source);
            let target = format!("{}\\{}", destination.trim_end_matches('\\'), basename);
            if source.to_uppercase() == target.to_uppercase() {
                return Err(Error::usage(
                    "COPY source and destination file are identical",
                ));
            }
            let command = format!("F950 COPY {source} {}", &destination[..2]);
            ("copy", source, Some(destination), command)
        }
        Action::Delete { path, .. } => {
            let source = file_path(path, false)?;
            let command = format!("F950 DELETE {source}");
            ("delete", source, None, command)
        }
        Action::Tree {
            source,
            destination,
            ..
        } => {
            let source = file_path(source, true)?;
            let destination = file_path(destination, false)?;
            let command = format!("F950 TREE {source} {destination}");
            ("tree", source, Some(destination), command)
        }
        Action::Ls { .. } => unreachable!(),
    };

    let mut result = serde_json::json!({
        "action": action_name,
        "source": source,
        "destination": destination,
        "operation_attempted": false,
        "device_acknowledged": false,
        "complete": false,
    });
    save_report(&output.join("file-operation.log"), &result)?;

    let mut fs = FileSession::new(session, output);
    fs.enter()?;
    let operation = (|| -> Result<String> {
        if action_name == "copy" {
            if let Some(destination) = &destination {
                fs.cd(destination)?;
            }
        }
        result["command"] = serde_json::json!(command);
        result["operation_attempted"] = serde_json::json!(true);
        save_report(&output.join("file-operation.log"), &result)?;
        let reply = fs.ok(&command)?;
        result["device_acknowledged"] = serde_json::json!(true);
        let response = reply.text_lossy();
        result["response_text"] = serde_json::json!(response);
        Ok(response)
    })();
    let cleanup = fs.exit(operation.is_err());

    match operation {
        Ok(_) => match cleanup {
            Ok(()) => {
                result["complete"] = serde_json::json!(true);
                save_report(&output.join("file-operation.log"), &result)?;
                let paths = match &destination {
                    Some(destination) => format!("{source} -> {destination}"),
                    None => source.clone(),
                };
                crate::cli::output::ok(format!(
                    "{} acknowledged: {paths}",
                    action_name.to_uppercase()
                ));
                Ok(())
            }
            Err(error) => {
                result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
                let _ = save_report(&output.join("file-operation.log"), &result);
                Err(error)
            }
        },
        Err(error) => {
            let _ = cleanup;
            result["error"] = serde_json::json!(format!("RuntimeError: {error}"));
            let _ = save_report(&output.join("file-operation.log"), &result);
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_path_accepts_reference_paths() {
        assert_eq!(
            file_path("Z:/resource/versions", true).unwrap(),
            "Z:\\resource\\versions"
        );
        assert_eq!(file_path("z:", true).unwrap(), "Z:\\");
        assert_eq!(
            file_path("D:\\temp\\one.txt", false).unwrap(),
            "D:\\temp\\one.txt"
        );
    }

    #[test]
    fn file_path_rejects_bad_paths() {
        assert!(file_path("D:\\", false).is_err());
        assert!(file_path("D:\\temp\\", false).is_err());
        assert!(file_path("X:\\temp", false).is_err());
        assert!(file_path("D:\\a b", false).is_err());
        assert!(file_path("D:\\a?b", false).is_err());
        assert!(file_path("D:\\a\\..\\b", false).is_err());
        assert!(file_path("D:\\it's", false).is_err());
        assert!(file_path("D:\\a:b", false).is_err());
    }

    #[test]
    fn parses_listing_and_counts() {
        let text = "2Files\rfoo.txt 2024/01/02 03:04.05 12Byte\rbar~ 2024/01/02 03:04.05 Dir\r";
        let listing = parse_listing(text);
        assert_eq!(listing.declared_count, Some(2));
        assert_eq!(listing.parsed_count, 2);
        assert!(listing.count_matches);
        assert_eq!(listing.entries[0].name, "foo.txt");
        assert_eq!(listing.entries[0].kind, "file");
        assert_eq!(listing.entries[0].display_size, "12Byte");
        assert_eq!(listing.entries[1].name, "bar~");
        assert!(listing.entries[1].name_truncated);
        assert_eq!(listing.entries[1].kind, "directory");
    }

    #[test]
    fn listing_count_mismatch_is_reported() {
        let text = "3Files\rfoo.txt 2024/01/02 03:04.05 12Byte\r";
        let listing = parse_listing(text);
        assert_eq!(listing.declared_count, Some(3));
        assert_eq!(listing.parsed_count, 1);
        assert!(!listing.count_matches);
    }
}
