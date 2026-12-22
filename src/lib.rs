//! Core engine library for `agent-guard`: declarative TOML policy configuration,
//! built-in generic security guards, rule evaluation engine, hook I/O protocol,
//! hardened shell command parser, regex helpers, pure-Rust path utilities, and
//! JSON fixture replay runner.

pub mod config;
pub mod engine;
pub mod guards;
pub mod parse;
pub mod path;
pub mod protocol;
pub mod rx;
pub mod shlex;
pub mod test_runner;
