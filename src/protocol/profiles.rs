use std::fmt;
use std::str::FromStr;

use crate::error::{Error, Result};

/// Maker protocol profile. G1/G2 share the USB profile group, G3/G4 share the
/// next one, and G5 uses the direct Fujitsu maker entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    G1,
    G2,
    G3,
    G4,
    G5,
}

impl Protocol {
    pub const ALL: [Protocol; 5] = [
        Protocol::G1,
        Protocol::G2,
        Protocol::G3,
        Protocol::G4,
        Protocol::G5,
    ];

    pub const SHARP: [Protocol; 2] = [Protocol::G4, Protocol::G5];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::G1 => "G1",
            Self::G2 => "G2",
            Self::G3 => "G3",
            Self::G4 => "G4",
            Self::G5 => "G5",
        }
    }

    /// G1..G4 use the MCPC maker entry; G5 has a direct entry path.
    pub fn uses_mcpc_entry(self) -> bool {
        matches!(self, Self::G1 | Self::G2 | Self::G3 | Self::G4)
    }

    pub fn uses_g2_profile(self) -> bool {
        matches!(self, Self::G1 | Self::G2)
    }

    pub fn uses_g3_profile(self) -> bool {
        matches!(self, Self::G3 | Self::G4)
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Protocol {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_uppercase().as_str() {
            "G1" => Ok(Self::G1),
            "G2" => Ok(Self::G2),
            "G3" => Ok(Self::G3),
            "G4" => Ok(Self::G4),
            "G5" => Ok(Self::G5),
            other => Err(Error::usage(format!(
                "invalid protocol {other:?}; expected G1, G2, G3, G4 or G5"
            ))),
        }
    }
}

impl clap::ValueEnum for Protocol {
    fn value_variants<'a>() -> &'a [Self] {
        &Self::ALL
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(clap::builder::PossibleValue::new(self.as_str()))
    }
}
