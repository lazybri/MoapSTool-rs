//! Command implementations.
//!
//! Every command module follows the same convention so the clap tree can be
//! generated mechanically:
//!
//! - `pub struct Args` deriving `clap::Args`
//! - `pub fn run(args: Args) -> crate::Result<()>`
//!
//! Vendor modules live under `fujitsu/`, `sharp/` and `pdtf/`.

pub mod fujitsu;
pub mod pdtf;
pub mod sharp;
