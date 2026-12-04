//! `moapstool pdtf` command implementations.
//!
//! Each command exposes the crate-wide convention of a
//! `#[derive(clap::Args, Debug)] pub struct Args` plus
//! `pub fn run(args: Args) -> crate::Result<()>`; the clap tree is generated
//! mechanically from these.
//!
//! Commands:
//!
//! - `devices`, `finish` and the transfer commands speak USB through
//!   [`crate::protocol::pdtf::PdtfSession`] (after the normal-mode entry in
//!   [`crate::protocol::shtestmode::entry`] when `--in-pdtf` is absent);
//! - `unpack`, `inspect`, `build`, `prepare-restore`, `cpsencode` and
//!   `cpsdecode` are offline and only touch files and the CP codec.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cli::args::{DeviceName, UsbId, Vendor};
use crate::cli::output;
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::pdtf::{PdtfOptions, PdtfSession};
use crate::protocol::shtestmode::entry::{self, EntryOptions};
use crate::protocol::shtestmode::pdtf_codec::{MAX_PACKET, MAX_SELECTOR_LINE};
use crate::usb::UsbDevice;

use super::archive;

const SELECTOR_LIMIT: usize = MAX_PACKET - 8;

// ---------------------------------------------------------------------------
// Shared arguments and helpers

/// Arguments shared by every PDTF subcommand (the Python `flags` parent).
#[derive(clap::Args, Debug, Clone)]
pub struct CommonArgs {
    /// CP model; required for backup/archive/CP operations (case-sensitive).
    #[arg(
        long = "device",
        visible_alias = "model",
        value_parser = crate::cli::args::parse_device_name
    )]
    pub device: Option<DeviceName>,
    /// USB VID (decimal or 0x-prefixed hex).
    #[arg(long = "vid", value_parser = crate::cli::args::parse_usb_id)]
    pub vid: Option<UsbId>,
    /// USB PID (decimal or 0x-prefixed hex).
    #[arg(long = "pid", value_parser = crate::cli::args::parse_usb_id)]
    pub pid: Option<UsbId>,
    /// Platform protocol (G1..G5). Device commands require it explicitly;
    /// offline commands ignore it. Without a vendor hint it falls back to G5.
    #[arg(long, value_enum)]
    pub protocol: Option<Protocol>,
    #[arg(long, default_value_t = 0)]
    pub interface: u8,
    #[arg(long, default_value_t = 3000)]
    pub timeout: u64,
    #[arg(long = "response-timeout", default_value_t = 60.0)]
    pub response_timeout: f64,
    #[arg(long = "transfer-timeout", default_value_t = 7200.0)]
    pub transfer_timeout: f64,
    #[arg(long = "entry-wait", default_value_t = 90.0)]
    pub entry_wait: f64,
    /// Handset is already in PDTF; skip entry from normal mode.
    #[arg(long = "in-pdtf")]
    pub in_pdtf: bool,
    #[arg(short = 'v', long = "verbose")]
    pub verbose: bool,
    #[arg(long = "savelog")]
    pub savelog: bool,
    /// Vendor selected by the top-level command tree.
    ///
    /// Set by the CLI dispatcher (`sharp` vs `fujitsu`), never parsed from the
    /// command line. Sharp device commands require an explicit `--protocol`.
    #[arg(skip)]
    pub vendor: Option<Vendor>,
}

fn require_model(common: &CommonArgs) -> Result<&str> {
    common
        .device
        .as_ref()
        .map(|device| device.0.as_str())
        .ok_or_else(|| Error::usage("--device/--model is required"))
}

fn require_usb(common: &CommonArgs) -> Result<(u16, u16)> {
    match (common.vid, common.pid) {
        (Some(vid), Some(pid)) => Ok((vid.value(), pid.value())),
        _ => Err(Error::usage(
            "device operations require --vid and --pid (0..0xFFFF)",
        )),
    }
}

fn check_timeouts(common: &CommonArgs) -> Result<()> {
    if !(1..=60000).contains(&common.timeout)
        || !(common.response_timeout > 0.0)
        || !(common.transfer_timeout > 0.0)
        || !(10.0..=300.0).contains(&common.entry_wait)
    {
        return Err(Error::usage("Timeout parameters are out of range"));
    }
    Ok(())
}

/// Device commands require an explicit platform, mirroring `symbian_pdtf.py`.
///
/// Sharp accepts only G4/G5 and has no implicit default; Fujitsu keeps its
/// pre-existing requirement of an explicit G1..G5. `None` (no vendor supplied
/// by the dispatcher) keeps the legacy G5 fallback.
fn validate_vendor_protocol(vendor: Option<Vendor>, protocol: Option<Protocol>) -> Result<()> {
    match vendor {
        Some(Vendor::Sharp) => {
            if !matches!(protocol, Some(Protocol::G4) | Some(Protocol::G5)) {
                return Err(Error::usage("Sharp PDTF requires --protocol G4|G5"));
            }
        }
        Some(Vendor::Fujitsu) => {
            if protocol.is_none() {
                return Err(Error::usage(
                    "Fujitsu PDTF requires --protocol G1|G2|G3|G4|G5",
                ));
            }
        }
        None => {}
    }
    Ok(())
}

fn require_protocol(common: &CommonArgs) -> Result<()> {
    validate_vendor_protocol(common.vendor, common.protocol)
}

fn protocol_or_default(common: &CommonArgs) -> Protocol {
    common.protocol.unwrap_or(Protocol::G5)
}

fn max_id_length(common: &CommonArgs) -> usize {
    match protocol_or_default(common) {
        Protocol::G1 | Protocol::G2 | Protocol::G3 | Protocol::G4 => {
            crate::protocol::shtestmode::pdtf_codec::G3_MAX_ID
        }
        Protocol::G5 => 255,
    }
}

fn secs_to_ms(seconds: f64) -> u64 {
    (seconds * 1000.0).round().max(1.0) as u64
}

fn pdtf_options(common: &CommonArgs) -> Result<PdtfOptions> {
    let (vid, pid) = require_usb(common)?;
    Ok(PdtfOptions {
        vid,
        pid,
        protocol: common.protocol,
        vendor: common.vendor,
        interface: common.interface,
        timeout_ms: common.timeout,
        response_timeout_ms: secs_to_ms(common.response_timeout),
        transfer_timeout_ms: secs_to_ms(common.transfer_timeout),
        // The device has already re-enumerated; enumerate once, no waiting.
        entry_wait_secs: 0,
        in_pdtf: true,
    })
}

fn open_session(common: &CommonArgs) -> Result<PdtfSession> {
    PdtfSession::open(pdtf_options(common)?)
}

/// Request the normal-mode -> PDTF switch unless `--in-pdtf` was given.
fn enter_direction(common: &CommonArgs, direction: &str) -> Result<()> {
    if common.in_pdtf {
        return Ok(());
    }
    let (vid, pid) = require_usb(common)?;
    let protocol = protocol_or_default(common);
    let sharp_g4 = common.vendor == Some(Vendor::Sharp) && protocol == Protocol::G4;
    let g3 = matches!(protocol, Protocol::G3 | Protocol::G4);
    // Sharp G4 switches with selector 0x81 and only on the preparation reply;
    // export additionally verifies the TLPC status handshake first.
    let (preflight_at, switch_after_secs, switch_selector, require_preparation, preflight_status) =
        if sharp_g4 {
            (
                Some("AT".to_string()),
                None,
                Some(0x81),
                true,
                direction == "export",
            )
        } else if g3 {
            (Some("AT".to_string()), None, None, false, false)
        } else {
            (None, Some(7), None, false, false)
        };
    entry::enter(EntryOptions {
        vid,
        pid,
        timeout_ms: common.timeout,
        listen_secs: common.entry_wait as u64,
        request: Some(direction.to_string()),
        fresh_session: true,
        preflight_at,
        switch_after_secs,
        switch_selector,
        require_preparation,
        preflight_status,
        normal_endian: false,
        ..Default::default()
    })
}

fn default_dir(name: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    PathBuf::from("logs").join(format!("{name}-{nanos}"))
}

fn print_summary(manifest: &archive::Manifest) {
    output::ok(format!(
        "Model: {}; plaintext native records: {}",
        manifest.device,
        manifest.records.len()
    ));
    output::ok(format!(
        "Files and directories: {}; file content: {} bytes",
        manifest.summary.files_and_directories, manifest.summary.content_bytes
    ));
}

// ---------------------------------------------------------------------------
// Backup selector encoding (cp932, from `protocol/shtestmode/pdtf_codec.py`)

fn cp932(text: &str, what: &str) -> Result<Vec<u8>> {
    let (encoded, _, errors) = encoding_rs::SHIFT_JIS.encode(text);
    if errors {
        return Err(Error::failed(format!(
            "{what} cannot be encoded as Shift-JIS (cp932)"
        )));
    }
    Ok(encoded.into_owned())
}

fn encode_selector_items(items: &[String]) -> Result<Vec<u8>> {
    if items.is_empty() {
        return Err(Error::failed("selector list must not be empty"));
    }
    let mut lines: Vec<String> = Vec::with_capacity(items.len());
    for item in items {
        if item.contains('\r') || item.contains('\n') {
            return Err(Error::failed(
                "selector entry must be a single line without CR/LF",
            ));
        }
        let text = item.trim();
        if text.is_empty() {
            return Err(Error::failed("selector entry must not be empty"));
        }
        if text.chars().count() > MAX_SELECTOR_LINE {
            return Err(Error::failed(format!(
                "selector entry exceeds {MAX_SELECTOR_LINE} characters"
            )));
        }
        lines.push(text.to_string());
    }
    let joined = format!("{}\r\n", lines.join("\r\n"));
    let raw = cp932(&joined, "selector entry")?;
    if raw.len() > SELECTOR_LIMIT {
        return Err(Error::failed(format!(
            "selector payload exceeds {SELECTOR_LIMIT} bytes"
        )));
    }
    Ok(raw)
}

fn encode_selector_file(path: &str) -> Result<Vec<u8>> {
    if path.contains('\r') || path.contains('\n') {
        return Err(Error::failed(
            "selector file path must be a single line without CR/LF",
        ));
    }
    let text = path.trim();
    if text.is_empty() {
        return Err(Error::failed("selector file path must not be empty"));
    }
    if text.chars().count() > MAX_SELECTOR_LINE {
        return Err(Error::failed(format!(
            "selector file path exceeds {MAX_SELECTOR_LINE} characters"
        )));
    }
    let raw = cp932(text, "selector file path")?;
    if raw.len() > SELECTOR_LIMIT {
        return Err(Error::failed(format!(
            "selector file path exceeds {SELECTOR_LIMIT} bytes"
        )));
    }
    Ok(raw)
}

/// `resolve_backup_selector`: returns (payload, is_handset_file, label).
fn resolve_selector(
    select: &[String],
    select_list: Option<&Path>,
    selector_file: Option<&str>,
) -> Result<(Vec<u8>, bool, String)> {
    if selector_file.is_some() && (!select.is_empty() || select_list.is_some()) {
        return Err(Error::usage(
            "--selector-file cannot be combined with --select or --select-list",
        ));
    }
    if let Some(path) = selector_file {
        return Ok((
            encode_selector_file(path)?,
            true,
            format!("handset-file:{}", path.trim()),
        ));
    }
    let mut items: Vec<String> = select.to_vec();
    if let Some(list) = select_list {
        let text = std::fs::read_to_string(list)?;
        for line in text.lines() {
            let item = line.trim();
            if !item.is_empty() {
                items.push(item.to_string());
            }
        }
        if items.is_empty() {
            return Err(Error::usage(
                "selector list file must contain at least one path",
            ));
        }
    }
    if !items.is_empty() {
        let count = items.len();
        return Ok((
            encode_selector_items(&items)?,
            false,
            format!("inline:{count}"),
        ));
    }
    Ok((
        b"\r\n".to_vec(),
        false,
        "firmware-default-manifests".to_string(),
    ))
}

// ---------------------------------------------------------------------------
// devices

pub mod devices {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
    }

    pub fn run(args: Args) -> Result<()> {
        let (vid, pid) = require_usb(&args.common)?;
        let devices = UsbDevice::find_all(vid, pid)?;
        output::ok(format!("{} matching device(s)", devices.len()));
        for (index, device) in devices.iter().enumerate() {
            output::ok(format!("  {index}: {:04X}:{:04X}", device.vid, device.pid));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// finish

pub mod finish {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(long)]
        pub output: Option<PathBuf>,
    }

    pub fn run(args: Args) -> Result<()> {
        let common = &args.common;
        require_protocol(common)?;
        require_usb(common)?;
        check_timeouts(common)?;
        let root = args
            .output
            .clone()
            .unwrap_or_else(|| default_dir("symbian-finish"));
        std::fs::create_dir_all(&root)?;
        let mut session = open_session(common)?;
        session.finish()?;
        crate::io_util::write_json(
            &root.join("result.log"),
            &serde_json::json!({ "finalize_reply_seen": true }),
        )?;
        output::ok("PDTF exit acknowledged. Wait for reboot.");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// backup

pub mod backup {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(long)]
        pub output: PathBuf,
        #[arg(long)]
        pub id: Option<String>,
        #[arg(
            long = "select",
            help = "Inline backup path or folder (trailing backslash recurses, repeatable)"
        )]
        pub select: Vec<String>,
        #[arg(
            long = "select-list",
            help = "UTF-8 file with one backup selector path per line"
        )]
        pub select_list: Option<PathBuf>,
        #[arg(
            long = "selector-file",
            help = "Handset-side Shift-JIS selector list path for C6 86 01"
        )]
        pub selector_file: Option<String>,
    }

    pub fn run(args: Args) -> Result<()> {
        let common = &args.common;
        let model = require_model(common)?;
        require_protocol(common)?;
        require_usb(common)?;
        check_timeouts(common)?;
        let identity = args
            .id
            .clone()
            .unwrap_or_else(|| crate::model::DEFAULT_ID.to_string());
        crate::protocol::shtestmode::pdtf_codec::set_transfer_id_max(
            &identity,
            max_id_length(common),
        )?;
        let (selector, selector_is_file, label) = resolve_selector(
            &args.select,
            args.select_list.as_deref(),
            args.selector_file.as_deref(),
        )?;

        let mut capture_os = args.output.clone().into_os_string();
        capture_os.push(".capture");
        let capture_dir = PathBuf::from(capture_os);
        std::fs::create_dir_all(&capture_dir)?;
        crate::io_util::invalidate_metadata(&capture_dir.join("capture.json"));

        let mut capture = archive::Capture {
            format: archive::CAPTURE_FORMAT.to_string(),
            protocol: archive::PROTOCOL.to_string(),
            device: Some(model.to_string()),
            identity: Some(identity.clone()),
            get_complete: false,
            selection: label,
            selector_file: selector_is_file,
            ..archive::Capture::default()
        };

        let outcome = (|| -> Result<()> {
            enter_direction(common, "export")?;
            let mut session = open_session(common)?;
            session.initialize(0, &identity)?;
            let partial = capture_dir.join("backup-stream.partial.bin");
            let mut stream = std::fs::File::create(&partial)?;
            let stats = session.backup(&selector, selector_is_file, &mut stream)?;
            stream.sync_all()?;
            drop(stream);
            std::fs::rename(&partial, capture_dir.join("backup-stream.bin"))?;
            capture.get_complete = true;
            capture.stream_file = Some("backup-stream.bin".to_string());
            capture.bytes = Some(stats.bytes);
            capture.sequence = Some(stats.fragments);
            capture.sha256 = Some(stats.sha256);
            let _ = session.finish();
            Ok(())
        })();
        if let Err(error) = &outcome {
            capture.error = Some(error.to_string());
        }
        crate::io_util::write_json(&capture_dir.join("capture.json"), &capture)?;
        outcome?;

        let manifest =
            archive::unpack_capture(&capture_dir, &args.output, Some(identity.as_str()), model)?;
        print_summary(&manifest);
        if manifest.summary.files_and_directories == 0 {
            output::ng("PDTF returned no files. File backup incomplete.");
        }
        output::ok(format!("Plaintext backup saved: {}", args.output.display()));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// unpack

pub mod unpack {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "capture")]
        pub capture: PathBuf,
        #[arg(long)]
        pub id: Option<String>,
        #[arg(long)]
        pub output: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let manifest =
            archive::unpack_capture(&args.capture, &args.output, args.id.as_deref(), model)?;
        print_summary(&manifest);
        output::ok(format!("Plaintext backup saved: {}", args.output.display()));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// inspect

pub mod inspect {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "backup")]
        pub backup: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let manifest = archive::load_backup(&args.backup, Some(model))?;
        print_summary(&manifest);
        output::ok("Backup validation passed");
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// build

pub mod build {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "backup")]
        pub backup: PathBuf,
        #[arg(long)]
        pub output: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let manifest = archive::build_backup(&args.backup, &args.output, model)?;
        print_summary(&manifest);
        let changes = manifest.changes.as_ref().map_or(0, Vec::len);
        output::ok(format!(
            "Rebuilt backup saved: {}; {changes} files changed",
            args.output.display()
        ));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// prepare-restore

pub mod prepare_restore {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "backup")]
        pub backup: PathBuf,
        #[arg(long)]
        pub output: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let plan =
            archive::prepare_restore(&args.backup, &args.output, crate::model::DEFAULT_ID, model)?;
        output::ok(format!(
            "Restore plan saved: {}; {} CPs, {} bytes; ID: {}",
            args.output.display(),
            plan.records.len(),
            plan.bytes,
            plan.pdtf_id
        ));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// restore

fn upload(
    common: &CommonArgs,
    root: &Path,
    destination_root: Option<&Path>,
    prepared_here: bool,
) -> Result<()> {
    let model = require_model(common)?;
    require_protocol(common)?;
    let plan = archive::validate_plan(root, Some(model), !prepared_here)?;
    crate::protocol::shtestmode::pdtf_codec::set_transfer_id_max(
        &plan.pdtf_id,
        max_id_length(common),
    )?;
    require_usb(common)?;
    check_timeouts(common)?;
    let destination = destination_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| default_dir("symbian-restore"));
    std::fs::create_dir_all(&destination)?;

    enter_direction(common, "import")?;
    let mut session = open_session(common)?;
    session.initialize(1, &plan.pdtf_id)?;
    let mut stream = std::fs::File::open(root.join(&plan.stream_file))?;
    let stats = session.restore(&mut stream)?;
    let _ = session.finish();

    crate::io_util::write_json(
        &destination.join("result.log"),
        &serde_json::json!({
            "protocol": archive::PROTOCOL,
            "device": plan.device,
            "bytes": plan.bytes,
            "records": plan.records.len(),
            "put_complete": true,
            "confirmed_bytes": stats.bytes,
            "confirmed_fragments": stats.fragments,
        }),
    )?;
    output::ok("Restore transfer acknowledged");
    Ok(())
}

pub mod restore {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "source")]
        pub source: PathBuf,
        #[arg(long)]
        pub output: Option<PathBuf>,
        /// Confirm writing to the device (required).
        #[arg(long = "yes")]
        pub yes: bool,
    }

    pub fn run(args: Args) -> Result<()> {
        if !args.yes {
            return Err(Error::usage("restore requires --yes"));
        }
        let model = require_model(&args.common)?;
        require_protocol(&args.common)?;
        if archive::backup_metadata_exists(&args.source) {
            archive::load_backup(&args.source, Some(model))?;
            let destination = args
                .output
                .clone()
                .unwrap_or_else(|| PathBuf::from("logs").join("sharp-symbian-restore"));
            let plan_root = destination.join("plan");
            archive::prepare_restore(&args.source, &plan_root, crate::model::DEFAULT_ID, model)?;
            upload(&args.common, &plan_root, Some(destination.as_path()), true)
        } else {
            upload(&args.common, &args.source, args.output.as_deref(), false)
        }
    }
}

// ---------------------------------------------------------------------------
// reset

#[derive(Clone)]
struct UsbSnapshot {
    bus: String,
    address: u8,
}

fn usb_snapshot(vid: u16, pid: u16) -> Result<Option<UsbSnapshot>> {
    let devices = UsbDevice::find_all(vid, pid)?;
    if devices.len() > 1 {
        return Err(Error::failed("multiple matching handsets found"));
    }
    Ok(devices.into_iter().next().map(|device| UsbSnapshot {
        bus: device.bus,
        address: device.address,
    }))
}

fn wait_reset_reboot(
    vid: u16,
    pid: u16,
    normal_pid: u16,
    before: &UsbSnapshot,
    reboot_timeout: f64,
    timeout_ms: u64,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs_f64(reboot_timeout.max(0.0));
    let mut disappeared = false;
    let mut address_changed = false;
    while Instant::now() < deadline {
        let devices = UsbDevice::find_all(vid, pid).unwrap_or_default();
        if devices.len() > 1 {
            return Err(Error::failed(
                "multiple matching PDTF devices during reboot",
            ));
        }
        if devices.is_empty() {
            disappeared = true;
        } else if normal_pid == pid {
            let device = &devices[0];
            if device.bus == before.bus && device.address != before.address {
                address_changed = true;
            }
        }
        let normal = if normal_pid == pid {
            devices.clone()
        } else {
            UsbDevice::find_all(vid, normal_pid).unwrap_or_default()
        };
        if normal.len() > 1 {
            return Err(Error::failed("multiple normal-mode handsets during reboot"));
        }
        if (disappeared || address_changed) && !normal.is_empty() {
            if let Ok(mut device) = UsbDevice::open(&normal[0]) {
                let reply = device.control(0xC1, 0x61, 0, 0, &[0u8; 64], timeout_ms);
                device.close();
                if let Ok(raw) = reply {
                    if !raw.is_empty() && raw[0] as usize == raw.len() && raw[1..].contains(&0xC0) {
                        return Ok(());
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    Err(Error::failed(
        "reset was acknowledged, but reboot/normal USB was not confirmed",
    ))
}

pub mod reset {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        /// Confirm deleting user data (required).
        #[arg(long = "yes")]
        pub yes: bool,
        #[arg(long, default_value = "KEITAIWORLD")]
        pub id: String,
        /// Sharp PID after reboot (defaults to --pid).
        #[arg(long = "normal-pid", value_parser = crate::cli::args::parse_usb_id)]
        pub normal_pid: Option<UsbId>,
        #[arg(long = "reboot-timeout", default_value_t = 120.0)]
        pub reboot_timeout: f64,
        #[arg(long)]
        pub output: Option<PathBuf>,
    }

    pub fn run(args: Args) -> Result<()> {
        if !args.yes {
            return Err(Error::usage(
                "reset requires --yes; user data will be erased",
            ));
        }
        let common = &args.common;
        let model = require_model(common)?;
        require_protocol(common)?;
        let (vid, pid) = require_usb(common)?;
        check_timeouts(common)?;
        if !args.reboot_timeout.is_finite()
            || !(1.0..=600.0).contains(&args.reboot_timeout)
            || !common.response_timeout.is_finite()
            || !common.transfer_timeout.is_finite()
        {
            return Err(Error::usage(
                "reset timeouts must be finite; --reboot-timeout must be in 1..600 seconds",
            ));
        }
        let protocol = protocol_or_default(common);
        crate::protocol::shtestmode::pdtf_codec::set_transfer_id_max(
            &args.id,
            max_id_length(common),
        )?;
        let normal_pid = args.normal_pid.map(UsbId::value).unwrap_or(pid);

        let root = args
            .output
            .clone()
            .unwrap_or_else(|| default_dir("symbian-reset"));
        if root.exists() {
            return Err(Error::failed(format!(
                "reset output already exists: {}",
                root.display()
            )));
        }
        std::fs::create_dir_all(&root)?;

        let outcome = (|| -> Result<()> {
            enter_direction(common, "import")?;
            let before =
                usb_snapshot(vid, pid)?.ok_or_else(|| Error::failed("PDTF handset not found"))?;
            if normal_pid != pid && usb_snapshot(vid, normal_pid)?.is_some() {
                return Err(Error::failed("normal PID already present before reset"));
            }
            let mut session = open_session(common)?;
            session.initialize(1, &args.id)?;
            session.reset()?;
            let _ = session.finish();
            wait_reset_reboot(
                vid,
                pid,
                normal_pid,
                &before,
                args.reboot_timeout,
                common.timeout,
            )
        })();

        let result = serde_json::json!({
            "protocol": archive::PROTOCOL,
            "device": model,
            "operation": "reset",
            "output": root.display().to_string(),
            "identity": args.id,
            "vid": vid,
            "pdtf_pid": pid,
            "normal_pid": normal_pid,
            "protocol_name": protocol.as_str(),
            "complete": outcome.is_ok(),
            "error": outcome.as_ref().err().map(|error| error.to_string()),
        });
        crate::io_util::write_json(&root.join("result.log"), &result)?;
        outcome?;
        output::ok("Reset acknowledged. Reboot and normal USB verified.");
        output::ok(format!("Session: {}", root.display()));
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// cpsdecode / cpsencode

pub mod cpsdecode {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "input")]
        pub input: PathBuf,
        #[arg(long, default_value = "KEITAIWORLD")]
        pub id: String,
        #[arg(long)]
        pub output: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let data = std::fs::read(&args.input)?;
        let out = crate::crypto::cps_decode(&data, model, &args.id)?;
        write_output(&args.output, &out)?;
        output::ok(format!(
            "Saved {} bytes: {}",
            out.len(),
            args.output.display()
        ));
        Ok(())
    }
}

pub mod cpsencode {
    use super::*;

    #[derive(clap::Args, Debug)]
    pub struct Args {
        #[command(flatten)]
        pub common: CommonArgs,
        #[arg(value_name = "input")]
        pub input: PathBuf,
        #[arg(long, default_value = "KEITAIWORLD")]
        pub id: String,
        #[arg(long)]
        pub output: PathBuf,
    }

    pub fn run(args: Args) -> Result<()> {
        let model = require_model(&args.common)?;
        let data = std::fs::read(&args.input)?;
        let out = crate::crypto::cps_encode(&data, model, &args.id)?;
        write_output(&args.output, &out)?;
        output::ok(format!(
            "Saved {} bytes: {}",
            out.len(),
            args.output.display()
        ));
        Ok(())
    }
}

fn write_output(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, data)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selector_items_are_crlf_terminated() {
        let raw = encode_selector_items(&["Z:\\A".to_string(), " Z:\\B ".to_string()]).unwrap();
        assert_eq!(raw, b"Z:\\A\r\nZ:\\B\r\n".to_vec());
    }

    #[test]
    fn selector_items_reject_multiline_and_empty() {
        assert!(encode_selector_items(&["a\nb".to_string()]).is_err());
        assert!(encode_selector_items(&["   ".to_string()]).is_err());
        assert!(encode_selector_items(&[]).is_err());
    }

    #[test]
    fn selector_file_encoding() {
        assert_eq!(
            encode_selector_file("Z:\\list.txt").unwrap(),
            b"Z:\\list.txt".to_vec()
        );
        assert!(encode_selector_file("").is_err());
        assert!(encode_selector_file("a\rb").is_err());
    }

    #[test]
    fn selector_default_manifest() {
        let (payload, is_file, label) = resolve_selector(&[], None, None).unwrap();
        assert_eq!(payload, b"\r\n".to_vec());
        assert!(!is_file);
        assert_eq!(label, "firmware-default-manifests");
    }

    #[test]
    fn selector_file_conflicts_with_inline() {
        let result = resolve_selector(&["Z:\\a".to_string()], None, Some("Z:\\list.txt"));
        assert!(result.is_err());
    }

    #[test]
    fn sharp_requires_explicit_g4_or_g5() {
        assert!(validate_vendor_protocol(Some(Vendor::Sharp), None).is_err());
        assert!(validate_vendor_protocol(Some(Vendor::Sharp), Some(Protocol::G4)).is_ok());
        assert!(validate_vendor_protocol(Some(Vendor::Sharp), Some(Protocol::G5)).is_ok());
        assert!(validate_vendor_protocol(Some(Vendor::Sharp), Some(Protocol::G3)).is_err());
    }

    #[test]
    fn fujitsu_requires_explicit_protocol() {
        assert!(validate_vendor_protocol(Some(Vendor::Fujitsu), None).is_err());
        assert!(validate_vendor_protocol(Some(Vendor::Fujitsu), Some(Protocol::G1)).is_ok());
        // Without a vendor (unit callers), the legacy G5 fallback is retained.
        assert!(validate_vendor_protocol(None, None).is_ok());
    }
}
