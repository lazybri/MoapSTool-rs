use crate::error::{Error, Result};

pub const DEFAULT_ID: &str = "KEITAIWORLD";

/// Device/model name: 1..=16 printable ASCII bytes, no NUL, case-sensitive.
pub fn validate_device_name(name: &str) -> Result<()> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > 16 {
        return Err(Error::usage(
            "device/model name must contain 1..=16 ASCII bytes",
        ));
    }
    if !bytes.iter().all(|byte| byte.is_ascii() && *byte != 0) {
        return Err(Error::usage(
            "device/model name must be ASCII and contain no NUL",
        ));
    }
    Ok(())
}

/// PDTF transfer identity: 1..=255 ASCII alphanumeric bytes.
pub fn validate_identity(identity: &str) -> Result<()> {
    let bytes = identity.as_bytes();
    if bytes.is_empty() || bytes.len() > 255 {
        return Err(Error::usage(
            "identity must contain 1..=255 ASCII alphanumeric bytes",
        ));
    }
    if !bytes.iter().all(u8::is_ascii_alphanumeric) {
        return Err(Error::usage("identity must be ASCII alphanumeric"));
    }
    Ok(())
}
