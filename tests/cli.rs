//! Integration tests for the `agent-guard` CLI binary.

use std::io::Write;
use std::process::{Command, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-guard")
}

fn run_with_stdin(args: &[&str], stdin_data: &str, envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn agent-guard");
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(stdin_data.as_bytes());
    }
    let out = child.wait_with_output().expect("wait on agent-guard");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn test_version_and_help() {
    let (code, out, err) = run_with_stdin(&["--version"], "", &[]);
    assert_eq!(code, 0);
    assert!(out.contains("agent-guard 0.1.0"), "stdout: {out}");
    assert!(err.is_empty());

    let (code, out, _) = run_with_stdin(&["--help"], "", &[]);
    assert_eq!(code, 0);
    assert!(out.contains("--flavour"));
    assert!(out.contains("--hint-only"));
    assert!(out.contains("--config"));
    assert!(out.contains("session-end"));
}

#[test]
fn test_hook_stdin_modes() {
    let payload = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git status"}}"#;
    for flavour in ["claude", "decision", "exit2", "exit2ask"] {
        let (code, out, err) = run_with_stdin(&["--flavour", flavour], payload, &[]);
        assert_eq!(code, 0, "flavour={flavour}");
        assert!(out.is_empty(), "flavour={flavour} stdout={out}");
        assert!(err.is_empty(), "flavour={flavour} stderr={err}");
    }

    // AGENT_GUARD_DISABLE=1 exits 0.
    let (code, out, _) = run_with_stdin(
        &["--flavour", "exit2"],
        payload,
        &[("AGENT_GUARD_DISABLE", "1")],
    );
    assert_eq!(code, 0);
    assert!(out.is_empty());

    // --hint-only accepted.
    let (code, out, _) = run_with_stdin(&["--hint-only"], r#"{"tool_name":"Bash"}"#, &[]);
    assert_eq!(code, 0);
    assert!(out.is_empty());

    // session-end subcommand exits 0.
    let (code, out, _) = run_with_stdin(&["session-end"], "", &[]);
    assert_eq!(code, 0);
    assert!(out.is_empty());
}

#[test]
fn test_fail_closed_cli_and_config_errors() {
    // M4: unknown --flavour exits non-zero.
    let (code, _, err) = run_with_stdin(&["--flavour", "bogus"], "{}", &[]);
    assert_ne!(code, 0);
    assert!(err.contains("unknown flavour"), "stderr: {err}");

    // M4: unreadable --config exits non-zero.
    let (code, _, err) = run_with_stdin(
        &["--config", "/nonexistent/guard.toml"],
        r#"{"tool_name":"Bash"}"#,
        &[],
    );
    assert_ne!(code, 0);
    assert!(err.contains("failed to read config"), "stderr: {err}");

    // M4: invalid TOML --config exits non-zero.
    let tmp_cfg = std::env::temp_dir().join(format!("agent_guard_bad_{}.toml", std::process::id()));
    std::fs::write(&tmp_cfg, "version = [not valid toml\n").unwrap();
    let (code, _, err) = run_with_stdin(
        &["--config", tmp_cfg.to_str().unwrap()],
        r#"{"tool_name":"Bash"}"#,
        &[],
    );
    let _ = std::fs::remove_file(&tmp_cfg);
    assert_ne!(code, 0);
    assert!(err.contains("invalid TOML"), "stderr: {err}");

    // H3: oversized stdin (> MAX_STDIN_BYTES) exits non-zero.
    let huge = " ".repeat(agent_guard::protocol::MAX_STDIN_BYTES + 128);
    let (code, _, err) = run_with_stdin(&["--flavour", "claude"], &huge, &[]);
    assert_ne!(code, 0);
    assert!(err.contains("exceeds maximum size"), "stderr: {err}");

    // Strict CLI: unexpected extra positional argument exits non-zero.
    let (code, _, err) = run_with_stdin(&["extra-positional"], "{}", &[]);
    assert_ne!(code, 0);
    assert!(
        err.contains("unexpected positional argument"),
        "stderr: {err}"
    );

    // Strict config: unknown field in TOML config exits non-zero.
    let tmp_unknown =
        std::env::temp_dir().join(format!("agent_guard_unknown_{}.toml", std::process::id()));
    std::fs::write(&tmp_unknown, "version = 1\nunknown_field = true\n").unwrap();
    let (code, _, err) = run_with_stdin(
        &["--config", tmp_unknown.to_str().unwrap()],
        r#"{"tool_name":"Bash"}"#,
        &[],
    );
    let _ = std::fs::remove_file(&tmp_unknown);
    assert_ne!(code, 0);
    assert!(err.contains("invalid TOML"), "stderr: {err}");
}
