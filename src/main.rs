//! CLI entrypoint for `agent-guard`.

use agent_guard::protocol::{self, Decision, Flavour, MAX_STDIN_BYTES};
use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::PathBuf;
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
    config: Option<PathBuf>,
    show_version: bool,
    show_help: bool,
    session_end: bool,
    rest: Vec<String>,
}

fn parse_args(args: &[OsString]) -> Result<CliOpts, String> {
    let mut opts = CliOpts {
        flavour: Flavour::Claude,
        hint_only: false,
        config: None,
        show_version: false,
        show_help: false,
        session_end: false,
        rest: Vec::new(),
    };
    if args.first().and_then(|s| s.to_str()) == Some("session-end") {
        opts.session_end = true;
        opts.rest = args[1..]
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        return Ok(opts);
    }
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].to_str() else {
            return Err("invalid non-UTF-8 command-line argument".into());
        };
        match arg {
            "-V" | "--version" => opts.show_version = true,
            "-h" | "--help" => opts.show_help = true,
            "--hint-only" => opts.hint_only = true,
            "--flavour" | "--flavor" => {
                i += 1;
                let val = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--flavour requires a valid UTF-8 value")?;
                opts.flavour = Flavour::from_str(val)?;
            }
            "--config" => {
                i += 1;
                let val = args.get(i).ok_or("--config requires a path")?;
                opts.config = Some(PathBuf::from(val));
            }
            other if other.starts_with("--flavour=") || other.starts_with("--flavor=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.flavour = Flavour::from_str(val)?;
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.config = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option: {other}"));
            }
            other => {
                return Err(format!("unexpected positional argument: {other}"));
            }
        }
        i += 1;
    }
    Ok(opts)
}

fn read_capped_stdin() -> Result<String, String> {
    let mut buf = Vec::new();
    let limit = (MAX_STDIN_BYTES + 1) as u64;
    io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() > MAX_STDIN_BYTES {
        return Err(format!(
            "stdin exceeds maximum size of {MAX_STDIN_BYTES} bytes"
        ));
    }
    String::from_utf8(buf).map_err(|e| format!("stdin is not valid UTF-8: {e}"))
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            process::exit(2);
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

    if let Some(cfg_path) = opts.config.as_deref()
        && let Err(msg) = protocol::load_config(cfg_path)
    {
        eprintln!("agent-guard: {msg}");
        process::exit(2);
    }

    let raw = match read_capped_stdin() {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            process::exit(2);
        }
    };

    // Rule evaluation engine is stubbed to allow-all in this core scaffold.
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
