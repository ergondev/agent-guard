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

#[test]
fn test_check_subcommand_valid_and_invalid_configs() {
    let (code, out, err) =
        run_with_stdin(&["check", "--config", "examples/agent-guard.toml"], "", &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.contains("OK:"), "stdout={out}");
    assert!(out.contains("secret_read"), "stdout={out}");

    // Bad regex in config must fail `check`.
    let tmp_bad_rx =
        std::env::temp_dir().join(format!("agent_guard_bad_rx_{}.toml", std::process::id()));
    std::fs::write(
        &tmp_bad_rx,
        "[[rules]]\nid = \"bad\"\ncommand_regex = \"[unclosed\"\naction = \"deny\"\n",
    )
    .unwrap();
    let (code, _, err) = run_with_stdin(
        &["check", "--config", tmp_bad_rx.to_str().unwrap()],
        "",
        &[],
    );
    let _ = std::fs::remove_file(&tmp_bad_rx);
    assert_ne!(code, 0);
    assert!(err.contains("invalid regex"), "stderr={err}");

    // Bad glob in config must fail `check`.
    let tmp_bad_glob =
        std::env::temp_dir().join(format!("agent_guard_bad_glob_{}.toml", std::process::id()));
    std::fs::write(
        &tmp_bad_glob,
        "[builtins.secret_read]\npatterns = [\"[unclosed\"]\n",
    )
    .unwrap();
    let (code, _, err) = run_with_stdin(
        &["check", "--config", tmp_bad_glob.to_str().unwrap()],
        "",
        &[],
    );
    let _ = std::fs::remove_file(&tmp_bad_glob);
    assert_ne!(code, 0);
    assert!(err.contains("invalid glob"), "stderr={err}");
}

#[test]
fn test_replay_subcommand_pass_and_fail() {
    let (code, out, err) = run_with_stdin(
        &[
            "test",
            "--config",
            "examples/agent-guard.toml",
            "--fixtures",
            "tests/fixtures/engine_replay.json",
        ],
        "",
        &[],
    );
    assert_eq!(code, 0, "stdout={out}\nstderr={err}");
    assert!(out.contains("0 failed"), "stdout={out}");

    // Failing fixture must exit 1 and report FAIL.
    let tmp_fail =
        std::env::temp_dir().join(format!("agent_guard_fail_fix_{}.json", std::process::id()));
    std::fs::write(
        &tmp_fail,
        r#"[{"name":"expect-wrong","request":{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/workspace/app/.env"},"cwd":"/workspace/app"},"expected_decision":"allow"}]"#,
    )
    .unwrap();
    let (code, out, _) = run_with_stdin(
        &[
            "test",
            "--config",
            "examples/agent-guard.toml",
            "--fixtures",
            tmp_fail.to_str().unwrap(),
        ],
        "",
        &[],
    );
    let _ = std::fs::remove_file(&tmp_fail);
    assert_eq!(code, 1, "stdout={out}");
    assert!(out.contains("FAIL: expect-wrong"), "stdout={out}");
}

#[test]
fn test_hook_mode_enforces_engine_decisions() {
    // Secret read via Read tool denied in claude flavour.
    let (code, out, err) = run_with_stdin(
        &[
            "--config",
            "examples/agent-guard.toml",
            "--flavour",
            "claude",
        ],
        r#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/workspace/app/.env"},"cwd":"/workspace/app"}"#,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "deny");

    // Force push denied in exit2 flavour with exit code 2.
    let (code, out, err) = run_with_stdin(
        &[
            "--config",
            "examples/agent-guard.toml",
            "--flavour",
            "exit2",
        ],
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"},"cwd":"/workspace/app"}"#,
        &[],
    );
    assert_eq!(code, 2, "stdout={out}\nstderr={err}");
    assert!(err.contains("Force pushing is forbidden"), "stderr={err}");

    // Unparseable shell command fails closed with ask in decision flavour.
    let (code, out, err) = run_with_stdin(
        &[
            "--config",
            "examples/agent-guard.toml",
            "--flavour",
            "decision",
        ],
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo 'unterminated"},"cwd":"/workspace/app"}"#,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["decision"], "ask");
}
