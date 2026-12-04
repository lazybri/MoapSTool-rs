//! Fujitsu Maker filesystem commands (`fujitsu fs ...`).
//!
//! Mirrors `function/fujitsu_files.py`. The transport work lives in
//! [`crate::protocol::makercmd`]; this module only parses the command line,
//! drives the [`FileAccess`] methods and prints the same console lines as the
//! Python tool.
//!
//! The `systemdump` action is delegated to [`super::systemdump`] because it owns
//! the resumable dump state machine.

use std::path::Path;

use clap::Subcommand;

use crate::cli::args::{Port, UsbId, parse_port, parse_usb_id};
use crate::cli::output;
use crate::cli::policy::{self, WriteAction};
use crate::error::{Error, Result};
use crate::protocol::Protocol;
use crate::protocol::makercmd::MakerCmdClient;
use crate::protocol::makercmd::files::{FileAccess, FileStat, normalize_remote_path};

use super::systemdump::{self, SystemdumpArgs};

/// Print one `[OK]` line, matching `common.io.console`.
fn console(message: impl AsRef<str>) {
    output::ok(message.as_ref());
}

/// Actions accepted by `fujitsu fs`.
#[derive(Subcommand, Debug)]
pub enum Action {
    /// List the available drive letters.
    Listpartition,
    /// Report the free space on `D:`.
    Checkdavailable,
    /// List the entries of a remote directory.
    Listdir {
        #[arg(value_name = "REMOTE")]
        path: String,
    },
    /// Show information about one remote file.
    Listfile {
        #[arg(value_name = "REMOTE")]
        path: String,
    },
    /// Download a file from the handset.
    Pull {
        #[arg(value_name = "REMOTE")]
        remote: String,
        #[arg(value_name = "LOCAL")]
        local: String,
        #[arg(long)]
        no_resume: bool,
        #[arg(long)]
        overwrite: bool,
    },
    /// Upload a file to the handset.
    Push {
        #[arg(value_name = "LOCAL")]
        local: String,
        #[arg(value_name = "REMOTE")]
        remote: String,
        /// Confirm the handset write.
        #[arg(long)]
        yes: bool,
    },
    /// Create a remote directory.
    Mkdir {
        #[arg(value_name = "REMOTE")]
        path: String,
        /// Confirm the handset write.
        #[arg(long)]
        yes: bool,
    },
    /// Delete a remote file.
    Delete {
        #[arg(value_name = "REMOTE")]
        path: String,
        /// Confirm the handset write.
        #[arg(long)]
        yes: bool,
    },
    /// Set or clear the read-only attribute.
    Setreadonly {
        #[arg(value_name = "REMOTE")]
        path: String,
        #[arg(
            value_name = "STATE",
            value_parser = parse_readonly_state_clap,
            default_value = "on"
        )]
        enabled: String,
        /// Confirm the handset write.
        #[arg(long)]
        yes: bool,
    },
    /// Dump the whole `Z:` filesystem.
    Systemdump(SystemdumpArgs),
}

/// Arguments for `fujitsu fs`.
///
/// The connection options are `global` so they may be written either before or
/// after the action, exactly like the Python parser which attaches the common
/// option group to both the root and every subparser.
#[derive(clap::Args, Debug)]
pub struct Args {
    /// USB vendor id.
    #[arg(long, global = true, value_parser = parse_usb_id)]
    pub vid: Option<UsbId>,
    /// USB product id.
    #[arg(long, global = true, value_parser = parse_usb_id)]
    pub pid: Option<UsbId>,
    /// Fujitsu protocol (G1..G5).
    #[arg(long, global = true, value_enum)]
    pub protocol: Option<Protocol>,
    /// USB timeout in seconds.
    #[arg(long, global = true, default_value_t = 5.0)]
    pub timeout: f64,
    /// Logical Maker port (0, 1 or 2).
    #[arg(long, global = true, value_parser = parse_port, default_value = "0")]
    pub port: Port,
    /// Debug output.
    #[arg(short = 'v', long, global = true)]
    pub verbose: bool,
    #[command(subcommand)]
    pub action: Action,
}

/// Parse the `setreadonly` state string (`on/off`, `true/false`, ...).
pub fn readonly_state(value: &str) -> Result<bool> {
    match value.to_lowercase().as_str() {
        "1" | "on" | "true" | "yes" | "set" => Ok(true),
        "0" | "off" | "false" | "no" | "clear" => Ok(false),
        _ => Err(Error::usage(format!(
            "invalid readonly state: {value:?}; use on/off"
        ))),
    }
}

fn parse_readonly_state_clap(value: &str) -> std::result::Result<String, String> {
    readonly_state(value)
        .map(|_| value.to_string())
        .map_err(|error| error.to_string())
}

/// Collect the required `--vid`, `--pid` and `--protocol` values.
fn require_connection(
    vid: Option<UsbId>,
    pid: Option<UsbId>,
    protocol: Option<Protocol>,
    timeout: f64,
) -> Result<(u16, u16, Protocol, u64)> {
    let mut missing = Vec::new();
    if vid.is_none() {
        missing.push("--vid");
    }
    if pid.is_none() {
        missing.push("--pid");
    }
    if protocol.is_none() {
        missing.push("--protocol");
    }
    if !missing.is_empty() {
        return Err(Error::usage(format!(
            "required arguments: {}",
            missing.join(" ")
        )));
    }
    if !timeout.is_finite() || timeout <= 0.0 {
        return Err(Error::usage("--timeout must be positive"));
    }
    let timeout_ms = ((timeout * 1000.0) as u64).max(1);
    Ok((
        vid.expect("checked above").value(),
        pid.expect("checked above").value(),
        protocol.expect("checked above"),
        timeout_ms,
    ))
}

/// Reject a handset write without `--yes` before opening USB.
fn require_confirmation(action: &Action) -> Result<()> {
    match action {
        Action::Push { yes, .. } => policy::require_yes(*yes, WriteAction::FujitsuFsPush),
        Action::Mkdir { yes, .. } => policy::require_yes(*yes, WriteAction::FujitsuFsMkdir),
        Action::Delete { yes, .. } => policy::require_yes(*yes, WriteAction::FujitsuFsDelete),
        Action::Setreadonly { yes, .. } => {
            policy::require_yes(*yes, WriteAction::FujitsuFsSetReadonly)
        }
        _ => Ok(()),
    }
}

pub fn run(args: Args) -> Result<()> {
    require_confirmation(&args.action)?;
    let (vid, pid, protocol, timeout_ms) =
        require_connection(args.vid, args.pid, args.protocol, args.timeout)?;
    let port = args.port.0;
    let verbose = args.verbose;

    match args.action {
        Action::Systemdump(dump_args) => {
            let connection = systemdump::Connection {
                vid,
                pid,
                protocol,
                port,
                timeout_ms,
                verbose,
            };
            systemdump::run_dump(connection, dump_args)
        }
        action => {
            let mut client =
                MakerCmdClient::connect(vid, pid, protocol, port, false, timeout_ms, 120)?;
            execute(&mut client, action)
        }
    }
}

fn execute<C: FileAccess + ?Sized>(client: &mut C, action: Action) -> Result<()> {
    match action {
        Action::Push { local, remote, .. } => {
            client.push(Path::new(&local), &remote)?;
            let count = expand_user(&local)
                .metadata()
                .map(|meta| meta.len())
                .unwrap_or(0);
            console(format!(
                "Uploaded {} bytes to {}",
                grouped(count),
                normalize_remote_path(&remote)?
            ));
        }
        Action::Pull {
            remote,
            local,
            no_resume,
            overwrite,
        } => {
            let count = client.pull(&remote, Path::new(&local), !no_resume, overwrite)?;
            console(format!(
                "Downloaded {} bytes to {}",
                grouped(count),
                expand_user(&local).display()
            ));
        }
        Action::Mkdir { path, .. } => {
            client.mkdir(&path)?;
            console(format!("Created {}", normalize_remote_path(&path)?));
        }
        Action::Delete { path, .. } => {
            client.delete(&path)?;
            console(format!("Deleted {}", normalize_remote_path(&path)?));
        }
        Action::Checkdavailable => {
            let available = client.check_d_available()?;
            console(format!("D: {} bytes free", grouped(available)));
        }
        Action::Listdir { path } => {
            for entry in client.list_dir(&path)? {
                console(entry.name);
            }
        }
        Action::Listfile { path } => {
            let stat = client.stat(&path)?;
            let normalized = normalize_remote_path(&path)?;
            console(format_file_info(&normalized, &stat));
        }
        Action::Listpartition => {
            for partition in client.list_partitions()? {
                console(partition);
            }
        }
        Action::Setreadonly { path, enabled, .. } => {
            let enabled = readonly_state(&enabled)?;
            client.set_readonly(&path, enabled)?;
            console(format!(
                "Readonly {}: {}",
                if enabled { "enabled" } else { "disabled" },
                normalize_remote_path(&path)?
            ));
        }
        Action::Systemdump(_) => {
            return Err(Error::failed(
                "systemdump must be started before the Maker client is opened",
            ));
        }
    }
    Ok(())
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

/// `Path.expanduser()` for the small `~`/`~/...` form used by the CLI.
fn expand_user(path: &str) -> std::path::PathBuf {
    let text = path;
    if text == "~" || text.starts_with("~/") || text.starts_with("~\\") {
        let home = std::env::var_os("USERPROFILE").or_else(|| std::env::var_os("HOME"));
        if let Some(home) = home {
            let mut expanded = std::path::PathBuf::from(home);
            if text.len() > 1 {
                expanded.push(&text[2..]);
            }
            return expanded;
        }
    }
    std::path::PathBuf::from(path)
}

/// `fujitsu_files.py:_format_file_info`.
fn format_file_info(path: &str, stat: &FileStat) -> String {
    let mut parts = Vec::new();
    parts.push(path.to_string());
    parts.push(format!("size={} bytes", grouped(u64::from(stat.size))));

    let mut names = Vec::new();
    for (bit, name) in [
        (0x01u8, "archive"),
        (0x02, "hidden"),
        (0x04, "readonly"),
        (0x08, "system"),
    ] {
        if stat.attributes & bit != 0 {
            names.push(name);
        }
    }
    let mut attributes = if names.is_empty() {
        "none".to_string()
    } else {
        names.join(",")
    };
    attributes.push_str(&format!(" (0x{:02X})", stat.attributes));
    parts.push(format!("attributes={attributes}"));
    parts.push(format!("year={}", stat.year));

    // Python's `timestamp_raw` is `response[7:].hex()`. The core codec keeps
    // the two decoded words, so rebuild the same lowercase hex here.
    let timestamp_raw = format!("{:04x}{:04x}", stat.year, stat.timestamp);
    if !timestamp_raw.is_empty() {
        parts.push(format!("timestamp={timestamp_raw}"));
    }
    parts.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readonly_state_accepts_python_spellings() {
        for value in ["1", "on", "ON", "true", "yes", "set"] {
            assert!(readonly_state(value).unwrap(), "{value}");
        }
        for value in ["0", "off", "OFF", "false", "no", "clear"] {
            assert!(!readonly_state(value).unwrap(), "{value}");
        }
        assert!(
            readonly_state("maybe")
                .unwrap_err()
                .to_string()
                .contains("invalid readonly state")
        );
    }

    #[test]
    fn formats_file_info_like_python() {
        let stat = FileStat {
            attributes: 0x21,
            size: 1234,
            year: 2024,
            timestamp: 0xABCD,
        };
        let text = format_file_info("D:\\Data\\file.bin", &stat);
        assert_eq!(
            text,
            "D:\\Data\\file.bin; size=1,234 bytes; attributes=archive (0x21); year=2024; timestamp=07e8abcd"
        );

        let plain = FileStat {
            attributes: 0,
            size: 0,
            year: 0,
            timestamp: 0,
        };
        assert!(format_file_info("D:\\x", &plain).contains("attributes=none (0x00)"));
    }

    #[test]
    fn groups_decimal_digits() {
        assert_eq!(grouped(0), "0");
        assert_eq!(grouped(999), "999");
        assert_eq!(grouped(1000), "1,000");
        assert_eq!(grouped(1234567), "1,234,567");
    }

    #[test]
    fn expands_home_prefix() {
        let expanded = expand_user("~/dump");
        assert!(expanded.is_absolute() || expanded.components().count() > 1);
        assert_eq!(
            expand_user("relative"),
            std::path::PathBuf::from("relative")
        );
    }

    #[test]
    fn handset_writes_require_yes_before_usb() {
        let denied = require_confirmation(&Action::Delete {
            path: "D:\\x".into(),
            yes: false,
        })
        .unwrap_err();
        assert!(matches!(denied, Error::Usage(_)));
        assert!(
            require_confirmation(&Action::Delete {
                path: "D:\\x".into(),
                yes: true
            })
            .is_ok()
        );
        assert!(
            require_confirmation(&Action::Push {
                local: "local.bin".into(),
                remote: "D:\\x".into(),
                yes: false,
            })
            .is_err()
        );
        assert!(
            require_confirmation(&Action::Mkdir {
                path: "D:\\d".into(),
                yes: false
            })
            .is_err()
        );
        assert!(
            require_confirmation(&Action::Setreadonly {
                path: "D:\\x".into(),
                enabled: "on".into(),
                yes: false,
            })
            .is_err()
        );
    }
}
