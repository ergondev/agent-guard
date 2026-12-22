//! Core engine library for `agent-guard`: hook I/O protocol, hardened shell command parser,
//! regex helpers, pure-Rust path utilities, hook generator, and provider installer.

pub mod hookgen;
pub mod install;
pub mod parse;
pub mod path;
pub mod protocol;
pub mod rx;
pub mod shlex;
