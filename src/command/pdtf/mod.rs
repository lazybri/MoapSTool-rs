//! Symbian PDTF commands (devices, backup, unpack, inspect, build,
//! prepare-restore, restore, reset, finish, cpsencode, cpsdecode).
//!
//! [`archive`] holds the pure CP-stream/manifest codec; [`commands`] holds the
//! clap `Args` structs and `run` entry points.

pub mod archive;
pub mod commands;

pub use commands::{
    backup, build, cpsdecode, cpsencode, devices, finish, inspect, prepare_restore, reset, restore,
    unpack,
};
