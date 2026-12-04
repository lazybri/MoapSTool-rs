//! Command-line interface: the clap tree, the global `-savelog` switch and
//! command dispatch.
//!
//! The Python reference exposes a two-level surface,
//! `MoapSTool.py <vendor> <tool> [options]`, with `pdtf` shared by both vendors:
//!
//! ```text
//! moapstool fujitsu <maker|finish|version|raw|nv|dbgflg|fs|pdtf> ...
//! moapstool sharp   <maker|fjmaker|shedl|finish|version|raw|nv|dbgflg|prdflag|fs|pdtf> ...
//! ```
//!
//! Every leaf is one of the `Args` structs from [`crate::command`]; the clap
//! tree only names and dispatches them, so all validation and wire work stays
//! in the command modules.
//!
//! `-savelog` / `--savelog` is a global diagnostic switch in the reference tool
//! and may appear anywhere on the command line. It is removed before parsing
//! (clap would otherwise read `-savelog` as a short-flag cluster) and applied
//! through [`output::set_savelog`].

use std::ffi::{OsStr, OsString};

use clap::{CommandFactory, Parser};

use crate::cli::args::Vendor;
use crate::command::fujitsu;
use crate::command::pdtf::commands as pdtf;
use crate::command::sharp;
use crate::error::{Error, Result};

pub mod args;
pub mod output;
pub mod policy;

#[derive(clap::Parser, Debug)]
#[command(
    name = "moapstool",
    version,
    about = "Sharp and Fujitsu MOAP(Symbian) feature-phone tool",
    long_about = "Pure-Rust CLI for Sharp and Fujitsu MOAP(Symbian) feature phones.\n\n\
                  Commands: moapstool <fujitsu|sharp> <tool> [options]"
)]
pub struct Cli {
    #[command(subcommand)]
    pub vendor: VendorCommand,
}

/// Top-level vendor selector, matching the Python `sharp` / `fujitsu` split.
#[derive(clap::Subcommand, Debug)]
pub enum VendorCommand {
    /// Fujitsu MOAP(Symbian) handsets
    Fujitsu(FujitsuArgs),
    /// Sharp MOAP(Symbian) handsets
    Sharp(SharpArgs),
}

#[derive(clap::Args, Debug)]
pub struct FujitsuArgs {
    #[command(subcommand)]
    pub command: FujitsuCommand,
}

/// Fujitsu tools (the keys of `MoapSTool.py:ROUTES` for `fujitsu`).
#[derive(clap::Subcommand, Debug)]
pub enum FujitsuCommand {
    /// Negotiate and enter Fujitsu Maker mode
    Maker(fujitsu::maker::Args),
    /// Send END and prove the handset rebooted
    Finish(fujitsu::finish::Args),
    /// Read the MakerCmd version blocks
    Version(fujitsu::version::Args),
    /// Send raw wire bytes and capture the response
    Raw(fujitsu::raw::Args),
    /// NV fragment and memory access
    Nv(fujitsu::nv::Args),
    /// Read, toggle or restore the File Manager debug flag
    Dbgflg(fujitsu::dbgflg::Args),
    /// Maker-mode filesystem operations (including `systemdump`)
    Fs(fujitsu::fs::Args),
    /// Symbian PDTF backup, restore and CP commands
    Pdtf(PdtfArgs),
}

#[derive(clap::Args, Debug)]
pub struct SharpArgs {
    #[command(subcommand)]
    pub command: SharpCommand,
}

/// Sharp tools (the keys of `MoapSTool.py:ROUTES` for `sharp`).
#[derive(clap::Subcommand, Debug)]
pub enum SharpCommand {
    /// Enter Sharp Maker mode
    Maker(sharp::maker::Args),
    /// Switch a Sharp handset into Fujitsu Maker mode
    Fjmaker(sharp::fjmaker::Args),
    /// Enter the SHEDL download mode
    Shedl(sharp::shedl::Args),
    /// Send END and prove the handset rebooted (USB or serial)
    Finish(sharp::finish::Args),
    /// Read the Sharp version blocks
    Version(sharp::version::Args),
    /// Send raw wire bytes over USB or serial
    Raw(sharp::raw::Args),
    /// NV fragment and memory access (G4/G5)
    Nv(sharp::nv::Args),
    /// Read or toggle the Sharp File Manager debug flag
    Dbgflg(sharp::dbgflg::Args),
    /// Read or toggle the Sharp production flag
    Prdflag(sharp::prdflag::Args),
    /// F950 File Manager operations
    Fs(sharp::fs::Args),
    /// Symbian PDTF backup, restore and CP commands
    Pdtf(PdtfArgs),
}

#[derive(clap::Args, Debug)]
pub struct PdtfArgs {
    #[command(subcommand)]
    pub command: PdtfCommand,
}

/// Symbian PDTF subcommands, in the reference tool's listing order.
#[derive(clap::Subcommand, Debug)]
pub enum PdtfCommand {
    /// Enumerate matching USB devices
    Devices(pdtf::devices::Args),
    /// Capture a device backup into a `.capture` directory
    Backup(pdtf::backup::Args),
    /// Unpack a capture into a plaintext backup
    Unpack(pdtf::unpack::Args),
    /// Validate an existing plaintext backup
    Inspect(pdtf::inspect::Args),
    /// Rebuild a backup after editing its plaintext files
    Build(pdtf::build::Args),
    /// Prepare a restore plan from a plaintext backup
    PrepareRestore(pdtf::prepare_restore::Args),
    /// Write a prepared restore plan to a handset (requires `--yes`)
    Restore(pdtf::restore::Args),
    /// Reset a handset and verify the reboot (requires `--yes`)
    Reset(pdtf::reset::Args),
    /// Exit PDTF mode
    Finish(pdtf::finish::Args),
    /// Encode a plaintext CP stream
    Cpsencode(pdtf::cpsencode::Args),
    /// Decode an encoded CP stream
    Cpsdecode(pdtf::cpsdecode::Args),
}

/// Parse `std::env::args_os()` and dispatch.
///
/// Exit codes are produced by [`crate::error::Error`] in `main`: 0 for success
/// and help, 1 for runtime failures, 2 for usage errors and 130 for Ctrl-C.
pub fn run() -> Result<()> {
    run_from(std::env::args_os().collect())
}

fn run_from(raw: Vec<OsString>) -> Result<()> {
    let (argv, savelog) = strip_savelog(raw);
    if savelog {
        output::set_savelog(true);
    }

    // The Python router prints usage and exits 0 when no command was given.
    if argv.len() <= 1 {
        print_top_level_help()?;
        return Ok(());
    }

    match Cli::try_parse_from(argv) {
        Ok(cli) => dispatch(cli),
        Err(error) => handle_parse_error(error),
    }
}

/// Remove every `-savelog` / `--savelog` token, keeping the program name and
/// the relative order of the other arguments.
fn strip_savelog(argv: Vec<OsString>) -> (Vec<OsString>, bool) {
    let mut filtered = Vec::with_capacity(argv.len());
    let mut found = false;
    for arg in argv {
        if is_savelog_token(arg.as_os_str()) {
            found = true;
        } else {
            filtered.push(arg);
        }
    }
    (filtered, found)
}

fn is_savelog_token(arg: &OsStr) -> bool {
    arg == OsStr::new("-savelog") || arg == OsStr::new("--savelog")
}

fn print_top_level_help() -> Result<()> {
    let mut command = Cli::command();
    command
        .print_help()
        .map_err(|error| Error::failed(format!("failed to print help: {error}")))?;
    println!();
    Ok(())
}

fn handle_parse_error(error: clap::Error) -> Result<()> {
    use clap::error::ErrorKind;

    match error.kind() {
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => {
            error
                .print()
                .map_err(|io| Error::failed(format!("failed to print help: {io}")))?;
            Ok(())
        }
        _ => Err(Error::usage(error.to_string())),
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    match cli.vendor {
        VendorCommand::Fujitsu(args) => dispatch_fujitsu(args.command),
        VendorCommand::Sharp(args) => dispatch_sharp(args.command),
    }
}

fn dispatch_fujitsu(command: FujitsuCommand) -> Result<()> {
    match command {
        FujitsuCommand::Maker(args) => fujitsu::maker::run(args),
        FujitsuCommand::Finish(args) => fujitsu::finish::run(args),
        FujitsuCommand::Version(args) => fujitsu::version::run(args),
        FujitsuCommand::Raw(args) => fujitsu::raw::run(args),
        FujitsuCommand::Nv(args) => fujitsu::nv::run(args),
        FujitsuCommand::Dbgflg(args) => fujitsu::dbgflg::run(args),
        FujitsuCommand::Fs(args) => fujitsu::fs::run(args),
        FujitsuCommand::Pdtf(args) => dispatch_pdtf(args.command, Vendor::Fujitsu),
    }
}

fn dispatch_sharp(command: SharpCommand) -> Result<()> {
    match command {
        SharpCommand::Maker(args) => sharp::maker::run(args),
        SharpCommand::Fjmaker(args) => sharp::fjmaker::run(args),
        SharpCommand::Shedl(args) => sharp::shedl::run(args),
        SharpCommand::Finish(args) => sharp::finish::run(args),
        SharpCommand::Version(args) => sharp::version::run(args),
        SharpCommand::Raw(args) => sharp::raw::run(args),
        SharpCommand::Nv(args) => sharp::nv::run(args),
        SharpCommand::Dbgflg(args) => sharp::dbgflg::run(args),
        SharpCommand::Prdflag(args) => sharp::prdflag::run(args),
        SharpCommand::Fs(args) => sharp::fs::run(args),
        SharpCommand::Pdtf(args) => dispatch_pdtf(args.command, Vendor::Sharp),
    }
}

fn dispatch_pdtf(command: PdtfCommand, vendor: Vendor) -> Result<()> {
    match command {
        PdtfCommand::Devices(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::devices::run(args)
        }
        PdtfCommand::Backup(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::backup::run(args)
        }
        PdtfCommand::Unpack(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::unpack::run(args)
        }
        PdtfCommand::Inspect(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::inspect::run(args)
        }
        PdtfCommand::Build(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::build::run(args)
        }
        PdtfCommand::PrepareRestore(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::prepare_restore::run(args)
        }
        PdtfCommand::Restore(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::restore::run(args)
        }
        PdtfCommand::Reset(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::reset::run(args)
        }
        PdtfCommand::Finish(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::finish::run(args)
        }
        PdtfCommand::Cpsencode(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::cpsencode::run(args)
        }
        PdtfCommand::Cpsdecode(mut args) => {
            args.common.vendor = Some(vendor);
            pdtf::cpsdecode::run(args)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Protocol;
    use clap::Parser;

    fn parse(argv: &[&str]) -> Cli {
        let mut full = vec!["moapstool"];
        full.extend_from_slice(argv);
        Cli::try_parse_from(full).expect("command line should parse")
    }

    fn fujitsu_command(cli: Cli) -> FujitsuCommand {
        match cli.vendor {
            VendorCommand::Fujitsu(args) => args.command,
            other => panic!("expected a fujitsu command, got {other:?}"),
        }
    }

    fn sharp_command(cli: Cli) -> SharpCommand {
        match cli.vendor {
            VendorCommand::Sharp(args) => args.command,
            other => panic!("expected a sharp command, got {other:?}"),
        }
    }

    #[test]
    fn parses_fujitsu_maker() {
        let cli = parse(&[
            "fujitsu",
            "maker",
            "--vid",
            "0x04C5",
            "--pid",
            "0x1234",
            "--protocol",
            "G5",
        ]);
        match fujitsu_command(cli) {
            FujitsuCommand::Maker(args) => {
                assert_eq!(args.vid.value(), 0x04C5);
                assert_eq!(args.pid.value(), 0x1234);
                assert_eq!(args.protocol, Protocol::G5);
                assert_eq!(args.port.0, 0);
                assert_eq!(args.timeout, 5.0);
            }
            other => panic!("expected maker, got {other:?}"),
        }
    }

    #[test]
    fn parses_fujitsu_fs_with_trailing_global_flags() {
        let cli = parse(&[
            "fujitsu",
            "fs",
            "pull",
            "Z:\\a.txt",
            "local.bin",
            "--vid",
            "1221",
            "--pid",
            "4660",
            "--protocol",
            "G3",
        ]);
        match fujitsu_command(cli) {
            FujitsuCommand::Fs(args) => {
                assert_eq!(args.vid.expect("vid").value(), 1221);
                assert_eq!(args.pid.expect("pid").value(), 4660);
                assert_eq!(args.protocol, Some(Protocol::G3));
                match args.action {
                    fujitsu::fs::Action::Pull {
                        remote,
                        local,
                        no_resume,
                        overwrite,
                    } => {
                        assert_eq!(remote, "Z:\\a.txt");
                        assert_eq!(local, "local.bin");
                        assert!(!no_resume);
                        assert!(!overwrite);
                    }
                    other => panic!("expected pull, got {other:?}"),
                }
            }
            other => panic!("expected fs, got {other:?}"),
        }
    }

    #[test]
    fn parses_sharp_dbgflg_on() {
        let cli = parse(&[
            "sharp",
            "dbgflg",
            "--vid",
            "0x04C5",
            "--pid",
            "0x1234",
            "--protocol",
            "G5",
            "on",
            "--key",
            "digit0",
            "--yes",
        ]);
        match sharp_command(cli) {
            SharpCommand::Dbgflg(args) => {
                assert_eq!(args.protocol, Protocol::G5);
                match args.action {
                    sharp::dbgflg::Action::On { key, yes } => {
                        assert_eq!(key, Some(sharp::dbgflg::Key::Digit0));
                        assert!(yes);
                    }
                    other => panic!("expected on, got {other:?}"),
                }
            }
            other => panic!("expected dbgflg, got {other:?}"),
        }
    }

    #[test]
    fn parses_pdtf_devices_with_model_alias() {
        let cli = parse(&[
            "sharp", "pdtf", "devices", "--model", "FOMA", "--vid", "0x1234", "--pid", "0x5678",
        ]);
        match sharp_command(cli) {
            SharpCommand::Pdtf(args) => match args.command {
                PdtfCommand::Devices(args) => {
                    let device = args.common.device.as_ref().expect("device");
                    assert_eq!(device.0, "FOMA");
                    assert_eq!(args.common.vid.expect("vid").value(), 0x1234);
                }
                other => panic!("expected devices, got {other:?}"),
            },
            other => panic!("expected pdtf, got {other:?}"),
        }
    }

    #[test]
    fn pdtf_uses_kebab_case_subcommands() {
        let cli = parse(&[
            "sharp",
            "pdtf",
            "prepare-restore",
            "backup",
            "--output",
            "plan",
        ]);
        match sharp_command(cli) {
            SharpCommand::Pdtf(args) => {
                assert!(matches!(args.command, PdtfCommand::PrepareRestore(_)));
            }
            other => panic!("expected pdtf, got {other:?}"),
        }
    }

    #[test]
    fn finish_is_disambiguated_by_position() {
        let cli = parse(&[
            "fujitsu",
            "finish",
            "--vid",
            "1",
            "--pid",
            "2",
            "--protocol",
            "G1",
        ]);
        assert!(matches!(fujitsu_command(cli), FujitsuCommand::Finish(_)));

        let cli = parse(&["fujitsu", "pdtf", "finish", "--vid", "1", "--pid", "2"]);
        assert!(matches!(fujitsu_command(cli), FujitsuCommand::Pdtf(_)));
    }

    #[test]
    fn rejects_unknown_vendor() {
        assert!(Cli::try_parse_from(vec!["moapstool", "nokia", "maker"]).is_err());
    }

    #[test]
    fn rejects_vendor_without_tool() {
        assert!(Cli::try_parse_from(vec!["moapstool", "fujitsu"]).is_err());
    }

    #[test]
    fn model_alias_is_case_sensitive() {
        assert!(
            Cli::try_parse_from(vec![
                "moapstool",
                "sharp",
                "pdtf",
                "devices",
                "--MODEL",
                "FOMA",
            ])
            .is_err()
        );
    }

    #[test]
    fn strips_savelog_anywhere() {
        let argv: Vec<OsString> = vec!["moapstool", "-savelog", "fujitsu", "maker", "--savelog"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let (filtered, found) = strip_savelog(argv);
        assert!(found);
        assert_eq!(filtered.len(), 3);
        assert_eq!(filtered[0], OsString::from("moapstool"));
        assert_eq!(filtered[1], OsString::from("fujitsu"));
        assert_eq!(filtered[2], OsString::from("maker"));
    }

    #[test]
    fn savelog_lookalikes_are_kept() {
        let argv: Vec<OsString> = vec!["moapstool", "--savelogx", "-savelogs"]
            .into_iter()
            .map(OsString::from)
            .collect();
        let (filtered, found) = strip_savelog(argv);
        assert!(!found);
        assert_eq!(filtered.len(), 3);
    }

    #[test]
    fn savelog_prefixed_command_still_parses() {
        let argv: Vec<OsString> = vec![
            "moapstool",
            "--savelog",
            "fujitsu",
            "version",
            "--vid",
            "1",
            "--pid",
            "2",
            "--protocol",
            "G5",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        let (filtered, found) = strip_savelog(argv);
        assert!(found);
        assert!(Cli::try_parse_from(filtered).is_ok());
    }
}
