use std::fmt;
use std::str::FromStr;

use clap::ValueEnum;

use crate::error::{Error, Result};

pub use crate::protocol::Protocol;

/// Vendor selector, matching the Python tool's `sharp` / `fujitsu` split.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Vendor {
    Fujitsu,
    Sharp,
}

impl Vendor {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fujitsu => "fujitsu",
            Self::Sharp => "sharp",
        }
    }

    pub fn protocols(self) -> &'static [Protocol] {
        match self {
            Self::Fujitsu => &Protocol::ALL,
            Self::Sharp => &Protocol::SHARP,
        }
    }
}

impl fmt::Display for Vendor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A USB vendor/product id accepted as decimal or `0x`-prefixed hex.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UsbId(pub u16);

impl UsbId {
    pub fn value(self) -> u16 {
        self.0
    }
}

impl fmt::Display for UsbId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04X}", self.0)
    }
}

impl FromStr for UsbId {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let parsed = parse_prefixed_int(value)
            .map_err(|_| Error::usage(format!("invalid USB id {value:?}")))?;
        if parsed > u16::MAX as u64 {
            return Err(Error::usage(format!(
                "USB id {value:?} is outside 0..=65535"
            )));
        }
        Ok(Self(parsed as u16))
    }
}

pub fn parse_usb_id(value: &str) -> std::result::Result<UsbId, String> {
    value.parse().map_err(|error: Error| error.to_string())
}

/// Whitespace-separated or contiguous hex bytes, e.g. `"FC 56 42"` or `"FC5642"`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HexBytes(pub Vec<u8>);

impl FromStr for HexBytes {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let compact: String = value.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        if compact.is_empty() {
            return Err(Error::usage("hex byte string must not be empty"));
        }
        if compact.len() % 2 != 0 {
            return Err(Error::usage(
                "hex byte string must contain an even number of digits",
            ));
        }
        let bytes = hex::decode(&compact)
            .map_err(|error| Error::usage(format!("invalid hex byte string: {error}")))?;
        Ok(Self(bytes))
    }
}

pub fn parse_hex_bytes(value: &str) -> std::result::Result<HexBytes, String> {
    value.parse().map_err(|error: Error| error.to_string())
}

/// Logical port on the maker transport (0, 1 or 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Port(pub u8);

impl FromStr for Port {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        let parsed = value
            .parse::<u8>()
            .map_err(|_| Error::usage(format!("invalid port {value:?}")))?;
        if parsed > 2 {
            return Err(Error::usage(format!(
                "port must be 0, 1 or 2, got {parsed}"
            )));
        }
        Ok(Self(parsed))
    }
}

pub fn parse_port(value: &str) -> std::result::Result<Port, String> {
    value.parse().map_err(|error: Error| error.to_string())
}

/// Case-sensitive Symbian device/model name (1..=16 ASCII bytes, no NUL).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceName(pub String);

impl FromStr for DeviceName {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        crate::model::validate_device_name(value)?;
        Ok(Self(value.to_string()))
    }
}

pub fn parse_device_name(value: &str) -> std::result::Result<DeviceName, String> {
    value.parse().map_err(|error: Error| error.to_string())
}

/// Parse decimal or `0x`-prefixed hexadecimal integers.
pub fn parse_prefixed_int(value: &str) -> std::result::Result<u64, std::num::ParseIntError> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16)
    } else {
        trimmed.parse::<u64>()
    }
}

pub fn parse_int(value: &str) -> std::result::Result<u64, String> {
    parse_prefixed_int(value).map_err(|error| error.to_string())
}
