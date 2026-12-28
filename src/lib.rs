//! Core engine library for `agent-guard`: declarative TOML policy configuration,
//! built-in generic security guards, rule evaluation engine, hook I/O protocol,
//! hardened shell command parser, regex helpers, pure-Rust path utilities,
//! hook generator, provider installer, and JSON fixture replay runner.

pub mod audit;
pub mod config;
pub mod engine;
pub mod guards;
pub mod hookgen;
pub mod install;
pub mod mcp;
pub mod parse;
pub mod path;
pub mod plugin;
pub mod policy_pack;
pub mod protocol;
pub mod rx;
pub mod shlex;
pub mod test_runner;
