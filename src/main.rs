//! CLI entrypoint for `agent-guard`.

use agent_guard::audit::{self, DecisionEvent};
use agent_guard::engine::Engine;
use agent_guard::mcp::{self, McpServerOptions};
use agent_guard::policy_pack::{self, LoadOptions};
use agent_guard::protocol::{self, Flavour, HookEvent, MAX_STDIN_BYTES, MAX_STOP_STDIN_BYTES};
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
    agent-guard check [OPTIONS]
    agent-guard test --fixtures <PATH> [OPTIONS]
    agent-guard hookgen <SUBCOMMAND> [OPTIONS]
    agent-guard install [OPTIONS]
    agent-guard mcp [OPTIONS]
    agent-guard session-end [OPTIONS]

SUBCOMMANDS:
    check                 Validate layered TOML policy configuration and exit 0 on success
    test                  Replay a JSON fixture suite against a policy configuration
    hookgen               Generate and check provider hook configurations
    install               Install or verify provider hook configurations
    mcp                   Run stdio MCP server for policy introspection and dry-run evaluation
    session-end           Handle session-end lifecycle cleanup

OPTIONS:
    --flavour <FLAVOUR>   Output format: claude (default), decision, exit2, exit2ask, foundry-v1, agy-stop
    --event <EVENT>       Default hook event name when omitted from stdin JSON
    --hint-only           Treat missing event names as PostToolUse hint hooks
    --config <PATH>       Path to base guard configuration file
    --policy-dir <DIR>    Additional policy pack directory (repeatable)
    --allow-repo-config   Opt in to loading repo-local .agent-guard.toml
    --audit-log <PATH>    Append structured JSONL decision events to PATH
    --fixtures <PATH>     Path to JSON replay fixtures (used with `test`)
    -V, --version         Print version information
    -h, --help            Print this help message

ENVIRONMENT:
    AGENT_GUARD_DISABLE=1          Disable hook guard checks and fail open
    AGENT_GUARD_AUDIT_LOG          Absolute path to JSONL decision/audit log
    AGENT_GUARD_POLICY_DIRS        Colon-separated extra policy pack directories
    AGENT_GUARD_MANIFEST_OVERLAYS  Colon-separated manifest overlay JSON files
";

enum Command {
    Hook {
        flavour: Flavour,
        event: Option<String>,
        hint_only: bool,
        audit_log: Option<PathBuf>,
        load_opts: LoadOptions,
    },
    Check {
        load_opts: LoadOptions,
    },
    Test {
        load_opts: LoadOptions,
        fixtures: PathBuf,
    },
    Hookgen {
        rest: Vec<String>,
    },
    Install {
        rest: Vec<String>,
    },
    Mcp {
        opts: McpServerOptions,
    },
    SessionEnd {
        rest: Vec<String>,
    },
    Version,
    Help,
}

fn parse_check_args(args: &[OsString]) -> Result<Command, String> {
    let mut load_opts = LoadOptions::default();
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
                load_opts.config_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.config_path = Some(PathBuf::from(val));
            }
            "--policy-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--policy-dir requires a directory path")?;
                load_opts.policy_dirs.push(PathBuf::from(val));
            }
            other if other.starts_with("--policy-dir=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.policy_dirs.push(PathBuf::from(val));
            }
            "--allow-repo-config" => {
                load_opts.allow_repo_config = true;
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
    Ok(Command::Check { load_opts })
}

fn parse_test_args(args: &[OsString]) -> Result<Command, String> {
    let mut load_opts = LoadOptions::default();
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
                load_opts.config_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.config_path = Some(PathBuf::from(val));
            }
            "--policy-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--policy-dir requires a directory path")?;
                load_opts.policy_dirs.push(PathBuf::from(val));
            }
            other if other.starts_with("--policy-dir=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.policy_dirs.push(PathBuf::from(val));
            }
            "--allow-repo-config" => {
                load_opts.allow_repo_config = true;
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
    let fixtures = fixtures.ok_or("test requires --fixtures <PATH>")?;
    Ok(Command::Test {
        load_opts,
        fixtures,
    })
}

fn parse_mcp_args(args: &[OsString]) -> Result<Command, String> {
    let mut opts = McpServerOptions::default();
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
                opts.load_opts.config_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.load_opts.config_path = Some(PathBuf::from(val));
            }
            "--policy-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--policy-dir requires a directory path")?;
                opts.load_opts.policy_dirs.push(PathBuf::from(val));
            }
            other if other.starts_with("--policy-dir=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.load_opts.policy_dirs.push(PathBuf::from(val));
            }
            "--allow-repo-config" => {
                opts.load_opts.allow_repo_config = true;
            }
            "--manifest" => {
                i += 1;
                let val = args.get(i).ok_or("--manifest requires a path")?;
                opts.manifest_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--manifest=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.manifest_path = Some(PathBuf::from(val));
            }
            "--manifest-overlay" => {
                i += 1;
                let val = args.get(i).ok_or("--manifest-overlay requires a path")?;
                opts.manifest_overlays.push(PathBuf::from(val));
            }
            other if other.starts_with("--manifest-overlay=") => {
                let (_, val) = other.split_once('=').unwrap();
                opts.manifest_overlays.push(PathBuf::from(val));
            }
            "--allow-plugins" => {
                opts.allow_plugins = true;
            }
            other if other.starts_with('-') => {
                return Err(format!("unknown option for mcp: {other}"));
            }
            other => {
                return Err(format!("unexpected positional argument for mcp: {other}"));
            }
        }
        i += 1;
    }
    Ok(Command::Mcp { opts })
}

fn validate_event_arg(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("--event must not be empty".into());
    }
    match HookEvent::parse(trimmed) {
        HookEvent::Unknown(_) => Err(format!("unknown event: {trimmed}")),
        _ => Ok(trimmed.to_string()),
    }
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
        Some("mcp") => return parse_mcp_args(&args[1..]),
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
    let mut event: Option<String> = None;
    let mut hint_only = false;
    let mut audit_log: Option<PathBuf> = None;
    let mut load_opts = LoadOptions::default();
    let mut i = 0;
    while i < args.len() {
        let Some(arg) = args[i].to_str() else {
            return Err("invalid non-UTF-8 command-line argument".into());
        };
        match arg {
            "-V" | "--version" => return Ok(Command::Version),
            "-h" | "--help" => return Ok(Command::Help),
            "--hint-only" => hint_only = true,
            "--event" => {
                i += 1;
                let val = args
                    .get(i)
                    .and_then(|s| s.to_str())
                    .ok_or("--event requires a valid UTF-8 value")?;
                event = Some(validate_event_arg(val)?);
            }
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
                load_opts.config_path = Some(PathBuf::from(val));
            }
            "--policy-dir" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or("--policy-dir requires a directory path")?;
                load_opts.policy_dirs.push(PathBuf::from(val));
            }
            "--allow-repo-config" => {
                load_opts.allow_repo_config = true;
            }
            "--audit-log" => {
                i += 1;
                let val = args.get(i).ok_or("--audit-log requires a path")?;
                audit_log = Some(PathBuf::from(val));
            }
            other if other.starts_with("--audit-log=") => {
                let (_, val) = other.split_once('=').unwrap();
                audit_log = Some(PathBuf::from(val));
            }
            other if other.starts_with("--event=") => {
                let (_, val) = other.split_once('=').unwrap();
                event = Some(validate_event_arg(val)?);
            }
            other if other.starts_with("--flavour=") || other.starts_with("--flavor=") => {
                let (_, val) = other.split_once('=').unwrap();
                flavour = Flavour::from_str(val)?;
            }
            other if other.starts_with("--config=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.config_path = Some(PathBuf::from(val));
            }
            other if other.starts_with("--policy-dir=") => {
                let (_, val) = other.split_once('=').unwrap();
                load_opts.policy_dirs.push(PathBuf::from(val));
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
        event,
        hint_only,
        audit_log,
        load_opts,
    })
}

fn read_capped_stdin(max_bytes: usize) -> Result<String, String> {
    let mut buf = Vec::new();
    let limit = (max_bytes + 1) as u64;
    io::stdin()
        .take(limit)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read stdin: {e}"))?;
    if buf.len() > max_bytes {
        return Err(format!("stdin exceeds maximum size of {max_bytes} bytes"));
    }
    String::from_utf8(buf).map_err(|e| format!("stdin is not valid UTF-8: {e}"))
}

fn run_check(load_opts: &LoadOptions) -> i32 {
    match policy_pack::load_layered_config(load_opts) {
        Ok(compiled) => {
            println!(
                "OK: {} layer(s) loaded ({})",
                compiled.layers.len(),
                compiled.summary()
            );
            for layer in &compiled.layers {
                println!(
                    "  [{}] {} ({}/{} rules enabled)",
                    layer.kind,
                    layer.path.display(),
                    layer.enabled_rules,
                    layer.total_rules
                );
            }
            0
        }
        Err(msg) => {
            eprintln!("agent-guard: {msg}");
            2
        }
    }
}

fn run_test(load_opts: &LoadOptions, fixtures_path: &Path) -> i32 {
    let engine = match Engine::from_options(load_opts) {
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
        Command::Check { load_opts } => {
            process::exit(run_check(&load_opts));
        }
        Command::Test {
            load_opts,
            fixtures,
        } => {
            process::exit(run_test(&load_opts, &fixtures));
        }
        Command::Hookgen { rest } => {
            process::exit(agent_guard::hookgen::run_cli(&rest));
        }
        Command::Install { rest } => {
            process::exit(agent_guard::install::run_cli(&rest));
        }
        Command::Mcp { opts } => {
            if let Err(err) = mcp::serve_stdio(&opts) {
                eprintln!("agent-guard: mcp server error: {err}");
                process::exit(1);
            }
            process::exit(0);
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
            event,
            hint_only,
            audit_log,
            load_opts,
        } => {
            if protocol::is_disabled() {
                let output = protocol::allow_output_for_flavour(flavour);
                if let Some(out) = output.stdout {
                    let mut handle = io::stdout().lock();
                    let _ = writeln!(handle, "{out}");
                    let _ = handle.flush();
                }
                process::exit(output.exit_code);
            }

            let engine = match Engine::from_options(&load_opts) {
                Ok(e) => e,
                Err(msg) => {
                    eprintln!("agent-guard: {msg}");
                    process::exit(2);
                }
            };

            let audit_sink =
                match audit::resolve_audit_sink(audit_log.as_deref(), &engine.config().audit) {
                    Ok(sink) => sink,
                    Err(msg) => {
                        eprintln!("agent-guard: {msg}");
                        process::exit(2);
                    }
                };

            let raw = match read_capped_stdin(MAX_STOP_STDIN_BYTES) {
                Ok(s) => s,
                Err(msg) => {
                    eprintln!("agent-guard: {msg}");
                    process::exit(2);
                }
            };

            let effective_event = protocol::peek_effective_event(&raw, hint_only, event.as_deref());
            let is_stop_event = effective_event.as_ref() == Some(&HookEvent::Stop);

            if !is_stop_event && raw.len() > MAX_STDIN_BYTES {
                eprintln!("agent-guard: stdin exceeds maximum size of {MAX_STDIN_BYTES} bytes");
                process::exit(2);
            }

            if matches!(flavour, Flavour::FoundryV1 | Flavour::AgyStop)
                && let Some(ref ev) = effective_event
                && *ev != HookEvent::Stop
            {
                eprintln!("agent-guard: flavour '{flavour}' is only valid for Stop events");
                process::exit(2);
            }

            let audit_enabled = audit_sink.is_some();
            let mut pending_audit: Option<DecisionEvent> = None;
            let output = {
                let mut audit_slot = std::panic::AssertUnwindSafe(&mut pending_audit);
                protocol::process_stdin_with_event(
                    &raw,
                    flavour,
                    hint_only,
                    event.as_deref(),
                    move |req| {
                        let started = std::time::Instant::now();
                        let report = engine.evaluate_with_report(req);
                        if audit_enabled {
                            let duration_ms =
                                started.elapsed().as_millis().min(u64::MAX as u128) as u64;
                            **audit_slot = Some(DecisionEvent::from_report(
                                &req.event,
                                &req.tool_name,
                                flavour,
                                &report,
                                duration_ms,
                            ));
                        }
                        report.decision
                    },
                )
            };

            // Emit and flush hook decision BEFORE best-effort audit logging so a write
            // failure or SIGXFSZ (ulimit -f) on the audit file can never lose the verdict.
            if let Some(err) = output.stderr {
                let mut handle = io::stderr().lock();
                let _ = writeln!(handle, "{err}");
                let _ = handle.flush();
            }
            if let Some(out) = output.stdout {
                let mut handle = io::stdout().lock();
                let _ = writeln!(handle, "{out}");
                let _ = handle.flush();
            }
            if let (Some(sink), Some(audit_event)) = (audit_sink.as_ref(), pending_audit.as_ref()) {
                let _ = audit::emit_event(sink, audit_event);
            }
            process::exit(output.exit_code);
        }
    }
}
