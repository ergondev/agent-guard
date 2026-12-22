//! Core engine library for `agent-guard`: hook I/O protocol, hardened shell command parser,
//! regex helpers, and pure-Rust path utilities.

pub mod parse;
pub mod path;
pub mod protocol;
pub mod rx;
pub mod shlex;
