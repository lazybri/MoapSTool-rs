//! Confirmation policy shared by destructive commands.
//!
//! The reference Python tool declares some `--yes` flags with
//! `action='store_true', required=True`, so a destructive operation without the
//! flag is rejected by the argument parser; others check the flag explicitly in
//! the command body. This crate never prompts interactively: a missing `--yes`
//! is a usage error (exit code 2), exactly like the reference implementation.

use crate::error::{Error, Result};

/// A handset-mutating operation, classified by how the reference tool guards it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteAction {
    NvWrite,
    MemoryWrite,
    DebugFlagOn,
    DebugFlagOff,
    DebugFlagRestore,
    PdtfRestore,
    PdtfReset,
    FujitsuFsPush,
    FujitsuFsMkdir,
    FujitsuFsDelete,
    FujitsuFsSetReadonly,
    SharpFsCopy,
    SharpFsDelete,
    SharpFsTree,
}

impl WriteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NvWrite => "nv write",
            Self::MemoryWrite => "memwrite",
            Self::DebugFlagOn => "dbgflg on",
            Self::DebugFlagOff => "dbgflg off",
            Self::DebugFlagRestore => "dbgflg restore",
            Self::PdtfRestore => "pdtf restore",
            Self::PdtfReset => "pdtf reset",
            Self::FujitsuFsPush => "fujitsu fs push",
            Self::FujitsuFsMkdir => "fujitsu fs mkdir",
            Self::FujitsuFsDelete => "fujitsu fs delete",
            Self::FujitsuFsSetReadonly => "fujitsu fs setreadonly",
            Self::SharpFsCopy => "sharp fs copy",
            Self::SharpFsDelete => "sharp fs delete",
            Self::SharpFsTree => "sharp fs tree",
        }
    }
}

/// Whether `action` requires an explicit `--yes`.
///
/// The Python reference guards NV/memory writes, debug-flag changes, PDTF
/// restore/reset and Sharp file copy/delete/tree with `--yes`, but performs
/// Fujitsu filesystem writes without confirmation.
///
/// The Fujitsu filesystem branch is deliberately unfinished. Two defensible
/// policies:
///   1. Mirror Python: `false` for push/mkdir/delete/setreadonly.
///   2. Unify all handset-mutating operations behind `--yes` for safety.
/// Pick one in the match arm below and note the reason in a comment.
pub fn write_requires_yes(action: WriteAction) -> bool {
    match action {
        WriteAction::NvWrite
        | WriteAction::MemoryWrite
        | WriteAction::DebugFlagOn
        | WriteAction::DebugFlagOff
        | WriteAction::DebugFlagRestore
        | WriteAction::PdtfRestore
        | WriteAction::PdtfReset
        | WriteAction::SharpFsCopy
        | WriteAction::SharpFsDelete
        | WriteAction::SharpFsTree => true,
        // Rust redesign: unify every handset-mutating filesystem write behind
        // --yes. The Python tool leaves these four unguarded; we deliberately
        // choose the safer policy.
        WriteAction::FujitsuFsPush
        | WriteAction::FujitsuFsMkdir
        | WriteAction::FujitsuFsDelete
        | WriteAction::FujitsuFsSetReadonly => true,
    }
}

/// Require an explicit `--yes` before an operation that writes to or erases
/// handset data.
pub fn require_yes(yes: bool, action: WriteAction) -> Result<()> {
    if yes || !write_requires_yes(action) {
        return Ok(());
    }
    Err(Error::usage(format!(
        "{} requires --yes; this operation changes handset data and is not interactive",
        action.as_str()
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_yes_is_a_usage_error() {
        let error = require_yes(false, WriteAction::PdtfRestore).expect_err("must be rejected");
        assert!(matches!(&error, Error::Usage(_)));
        assert_eq!(error.exit_code(), 2);
        let text = error.to_string();
        assert!(text.contains("--yes"), "{text}");
        assert!(text.contains("pdtf restore"), "{text}");
    }

    #[test]
    fn explicit_yes_passes() {
        assert!(require_yes(true, WriteAction::PdtfReset).is_ok());
    }

    #[test]
    fn python_guarded_actions_require_yes() {
        for action in [
            WriteAction::NvWrite,
            WriteAction::MemoryWrite,
            WriteAction::DebugFlagOn,
            WriteAction::DebugFlagOff,
            WriteAction::DebugFlagRestore,
            WriteAction::PdtfRestore,
            WriteAction::PdtfReset,
            WriteAction::SharpFsCopy,
            WriteAction::SharpFsDelete,
            WriteAction::SharpFsTree,
        ] {
            assert!(write_requires_yes(action), "{action:?} must require --yes");
        }
    }

    #[test]
    fn fujitsu_filesystem_writes_require_yes() {
        for action in [
            WriteAction::FujitsuFsPush,
            WriteAction::FujitsuFsMkdir,
            WriteAction::FujitsuFsDelete,
            WriteAction::FujitsuFsSetReadonly,
        ] {
            assert!(write_requires_yes(action), "{action:?} must require --yes");
        }
    }
}
