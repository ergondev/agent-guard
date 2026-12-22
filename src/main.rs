//! CLI entrypoint for `agent-guard`.

use agent_guard::protocol::{self, Decision, Flavour};
use std::env;
use std::io::{self, Read, Write};
use std::process;
use std::str::FromStr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
agent-guard - policy-enforcement hook engine for coding agents

USAGE:
    agent-guard [OPTIONS]
    agent-guard session-end [OPTIONS]

OPTIONS:
    --flavour <FLAVOUR>   Output format: claude (default), decision, exit2, exit2ask
    --hint-only           Treat missing event names as PostToolUse hint hooks
    --config <PATH>       Path to guard configuration file
    -V, --version         Print version information
    -h, --help            Print this help message

ENVIRONMENT:
    AGENT_GUARD_DISABLE=1 Disable all guard checks and fail open
";

struct CliOpts {
    flavour: Flavour,
    hint_only: bool,
    config: Option<String>,
    show_version: bool,
    show_help: bool,
    session_end: bool,
    rest: Vec<String>,
}

fn parse_args(args: &[String]) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        flavour: Flavour::Claude,
        hint_only: false,
        config: None,
        show_version: false,
        show_help: false,
        session_end: false,
        rest: Vec::new(),
    };
    let mut i = 0;
    if args.first().map(String::as_str) == Some("session-end") {
        opts.session_end = true;
        opts.rest = args[1..].to_vec();
        return Ok(opts);
    }
    while i < args.len() {
        let arg = args[i].as_str();
        match arg {
            "-V" | "--version" => opts.show_version = true,
            "-h" | "--help" => opts.show_help = true,
            "--hint-only" => opts.hint_only = true,
            "--flavour" | "--flavor" => {
                i += 1;
                let val = args.get(i).ok_or("--flavour requires a value")?;
                opts.flavour = Flavour::from_str(val)?;
            }
            "--config" => {
                i += 1;
                let val = args.get(i).ok_or("--config requires a value")?;
                opts.config = Some(val.clone());
            }
            other if other.starts_with("--flavour=") || other.starts_with("--flavor=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.flavour = Flavour::from_str(val)?;
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.config = Some(val.to_string());
            }
            other => opts.rest.push(other.to_string()),
        }
        i += 1;
    }
    Ok(opts)
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            process::exit(0); // fail open on malformed invocation
        }
    };

    if opts.show_version {
        println!("agent-guard {VERSION}");
        process::exit(0);
    }
    if opts.show_help {
        print!("{HELP}");
        process::exit(0);
    }
    if protocol::is_disabled() {
        process::exit(0);
    }
    if opts.session_end {
        let code = std::panic::catch_unwind(|| protocol::run_session_end(&opts.rest)).unwrap_or(0);
        process::exit(code);
    }

    let mut raw = String::new();
    if io::stdin().read_to_string(&mut raw).is_err() {
        process::exit(0);
    }

    // Rule evaluation engine is stubbed to allow-all in this core scaffold.
    let _config = opts.config.as_deref().and_then(protocol::load_config);
    let output =
        protocol::process_stdin(&raw, opts.flavour, opts.hint_only, |_req| Decision::Allow);

    if let Some(err) = output.stderr {
        eprintln!("{err}");
    }
    if let Some(out) = output.stdout {
        let mut handle = io::stdout().lock();
        let _ = writeln!(handle, "{out}");
        let _ = handle.flush();
    }
    process::exit(output.exit_code);
}
