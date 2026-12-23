//! CLI entrypoint for `agent-guard`.

use agent_guard::config;
use agent_guard::engine::Engine;
use agent_guard::protocol::{self, Flavour, MAX_STDIN_BYTES};
use agent_guard::test_runner;
use std::env;
use std::ffi::OsString;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::str::FromStr;

const VERSION: &str = env!("CARGO_PKG_VERSION");

const HELP: &str = "\
agent-guard - policy-enforcement hook engine for coding agents

USAGE:
    agent-guard [OPTIONS]
    agent-guard check --config <PATH>
    agent-guard test --config <PATH> --fixtures <PATH>
    agent-guard hookgen <SUBCOMMAND> [OPTIONS]
    agent-guard install [OPTIONS]
    agent-guard session-end [OPTIONS]

SUBCOMMANDS:
    check                 Validate a TOML policy configuration and exit 0 on success
    test                  Replay a JSON fixture suite against a policy configuration
    hookgen               Generate and check provider hook configurations
    install               Install or verify provider hook configurations
    session-end           Handle session-end lifecycle cleanup

OPTIONS:
    --flavour <FLAVOUR>   Output format: claude (default), decision, exit2, exit2ask
    --hint-only           Treat missing event names as PostToolUse hint hooks
    --config <PATH>       Path to guard configuration file
    --fixtures <PATH>     Path to JSON replay fixtures (used with `test`)
    -V, --version         Print version information
    -h, --help            Print this help message

ENVIRONMENT:
    AGENT_GUARD_DISABLE=1 Disable hook guard checks and fail open
";

enum Command {
    Hook {
        flavour: Flavour,
        hint_only: bool,
        config: Option<PathBuf>,
    },
    Check {
        config: PathBuf,
    },
    Test {
        config: PathBuf,
        fixtures: PathBuf,
    },
    Hookgen {
        rest: Vec<String>,
    },
    Install {
        rest: Vec<String>,
    },
    SessionEnd {
        rest: Vec<String>,
    },
    Version,
    Help,
}

fn parse_check_args(args: &[OsString]) -> Result<Command, String> {
    let mut config: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].to_str() else {
            return Err("invalid non-UTF-8 command-line argument".into());
        };
        match arg {
            "-h" | "--help" => return Ok(Command::Help),
            "--config" => {
                i += 1;
                let val = args.get(i).ok_or("--config requires a path")?;
                config = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                config = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option for check: {other}"));
            }
            other => {
                return Err(format!("unexpected positional argument for check: {other}"));
            }
        }
        i += 1;
    }
    let config = config.ok_or("check requires --config <PATH>")?;
    Ok(Command::Check { config })
}

fn parse_test_args(args: &[OsString]) -> Result<Command, String> {
    let mut config: Option<PathBuf> = None;
    let mut fixtures: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].to_str() else {
            return Err("invalid non-UTF-8 command-line argument".into());
        };
        match arg {
            "-h" | "--help" => return Ok(Command::Help),
            "--config" => {
                i += 1;
                let val = args.get(i).ok_or("--config requires a path")?;
                config = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                config = Some(PathBuf::from(val));
            }
            "--fixtures" => {
                i += 1;
                let val = args.get(i).ok_or("--fixtures requires a path")?;
                fixtures = Some(PathBuf::from(val));
            }
            other if other.starts_with("--fixtures=") => {
                let (_, val) = other.split_once('=').unwrap();
                fixtures = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option for test: {other}"));
            }
            other => {
                return Err(format!("unexpected positional argument for test: {other}"));
            }
        }
        i += 1;
    }
    let config = config.ok_or("test requires --config <PATH>")?;
    let fixtures = fixtures.ok_or("test requires --fixtures <PATH>")?;
    Ok(Command::Test { config, fixtures })
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    match args.first().and_then(|s| s.to_str()) {
        Some("check") => return parse_check_args(&args[1..]),
        Some("test") => return parse_test_args(&args[1..]),
        Some("hookgen") => {
            let rest = args[1..]
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return Ok(Command::Hookgen { rest });
        }
        Some("install") => {
            let rest = args[1..]
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return Ok(Command::Install { rest });
        }
        Some("session-end") => {
            let rest = args[1..]
                .iter()
                .map(|a| a.to_string_lossy().into_owned())
                .collect();
            return Ok(Command::SessionEnd { rest });
        }
        _ => {}
    }

    let mut flavour = Flavour::Claude;
    let mut hint_only = false;
    let mut config: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].to_str() else {
            return Err("invalid non-UTF-8 command-line argument".into());
        };
        match arg {
            "-V" | "--version" => return Ok(Command::Version),
            "-h" | "--help" => return Ok(Command::Help),
            "--hint-only" => hint_only = true,
            "--flavour" | "--flavor" => {
                i += 1;
                let val = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--flavour requires a valid UTF-8 value")?;
                flavour = Flavour::from_str(val)?;
            }
            "--config" => {
                i += 1;
                let val = args.get(i).ok_or("--config requires a path")?;
                config = Some(PathBuf::from(val));
            }
            other if other.starts_with("--flavour=") || other.starts_with("--flavor=") => {
                let (_, val) = other.split_once('=').unwrap();
                flavour = Flavour::from_str(val)?;
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                config = Some(PathBuf::from(val));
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

    Ok(Command::Hook {
        flavour,
        hint_only,
        config,
    })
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

fn run_check(config_path: &Path) -> i32 {
    match config::load_config(config_path) {
        Ok(compiled) => {
            println!("OK: {} ({})", config_path.display(), compiled.summary());
            0
        }
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            2
        }
    }
}

fn run_test(config_path: &Path, fixtures_path: &Path) -> i32 {
    let engine = match Engine::from_file(config_path) {
        Ok(e) => e,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            return 2;
        }
    };
    let cases = match test_runner::load_fixtures(fixtures_path) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            return 2;
        }
    };
    let report = test_runner::run_suite(&engine, &cases);
    for outcome in &report.outcomes {
        if outcome.passed {
            println!("PASS: {} ({})", outcome.name, outcome.detail);
        } else {
            println!("FAIL: {} - {}", outcome.name, outcome.detail);
        }
    }
    println!(
        "Summary: {} passed, {} failed (total {})",
        report.passed,
        report.failed,
        report.passed + report.failed
    );
    if report.all_passed() { 0 } else { 1 }
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let cmd = match parse_args(&args) {
        Ok(c) => c,
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            process::exit(2);
        }
    };

    match cmd {
        Command::Version => {
            println!("agent-guard {VERSION}");
            process::exit(0);
        }
        Command::Help => {
            print!("{HELP}");
            process::exit(0);
        }
        Command::Check { config } => {
            process::exit(run_check(&config));
        }
        Command::Test { config, fixtures } => {
            process::exit(run_test(&config, &fixtures));
        }
        Command::Hookgen { rest } => {
            process::exit(agent_guard::hookgen::run_cli(&rest));
        }
        Command::Install { rest } => {
            process::exit(agent_guard::install::run_cli(&rest));
        }
        Command::SessionEnd { rest } => {
            if protocol::is_disabled() {
                process::exit(0);
            }
            let code = std::panic::catch_unwind(|| protocol::run_session_end(&rest)).unwrap_or(0);
            process::exit(code);
        }
        Command::Hook {
            flavour,
            hint_only,
            config,
        } => {
            if protocol::is_disabled() {
                process::exit(0);
            }

            let engine = match config.as_deref() {
                Some(cfg_path) => match Engine::from_file(cfg_path) {
                    Ok(e) => e,
                    Err(msg) => {
                        eprintln!("agent-guard: {msg}");
                        process::exit(2);
                    }
                },
                None => Engine::default(),
            };

            let raw = match read_capped_stdin() {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("agent-guard: {msg}");
                    process::exit(2);
                }
            };

            let output =
                protocol::process_stdin(&raw, flavour, hint_only, |req| engine.evaluate(req));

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
    }
}
