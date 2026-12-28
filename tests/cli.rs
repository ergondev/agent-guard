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
    assert!(out.contains("agent-guard 0.2.0"), "stdout: {out}");
    assert!(err.is_empty());

    let (code, out, _) = run_with_stdin(&["--help"], "", &[]);
    assert_eq!(code, 0);
    assert!(out.contains("--flavour"));
    assert!(out.contains("--event"));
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

fn run_in_dir(
    dir: &std::path::Path,
    args: &[&str],
    stdin_data: &str,
    envs: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.current_dir(dir)
        .args(args)
        .env_remove("AGENT_GUARD_POLICY_DIRS")
        .env_remove("XDG_CONFIG_HOME")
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
fn test_layered_policy_packs_cli_check_test_and_hook() {
    let root = std::env::temp_dir().join(format!("agent_guard_cli_layers_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let home = root.join("home");
    let policies_d = home.join(".config").join("agent-guard").join("policies.d");
    let env_dir = root.join("env_packs");
    let cli_dir = root.join("cli_packs");
    let repo_dir = root.join("repo");
    std::fs::create_dir_all(&policies_d).unwrap();
    std::fs::create_dir_all(&env_dir).unwrap();
    std::fs::create_dir_all(&cli_dir).unwrap();
    std::fs::create_dir_all(&repo_dir).unwrap();

    // Base config in default location (~/.config/agent-guard/agent-guard.toml).
    std::fs::write(
        home.join(".config")
            .join("agent-guard")
            .join("agent-guard.toml"),
        r#"
[defaults]
on_unparseable = "deny"

[builtins.secret_read]
enabled = true
patterns = [".env"]
"#,
    )
    .unwrap();

    // policies.d pack (sorted lexicographically).
    std::fs::write(
        policies_d.join("10-allow-git.toml"),
        r#"
[[rules]]
id = "allow-git"
priority = 100
command_head = ["git"]
action = "allow"
reason = "allow git"
"#,
    )
    .unwrap();

    // $AGENT_GUARD_POLICY_DIRS pack adds a protected path and an ask rule.
    std::fs::write(
        env_dir.join("01-env.toml"),
        r#"
[builtins.protected_paths]
enabled = true
paths = ["/workspace/locked/**"]

[[rules]]
id = "ask-push"
priority = 50
command_head = ["git"]
command_regex = "\\bpush\\b"
action = "ask"
reason = "confirm push"
"#,
    )
    .unwrap();

    // --policy-dir pack adds a deny rule.
    std::fs::write(
        cli_dir.join("01-cli.toml"),
        r#"
[[rules]]
id = "deny-force"
priority = 10
command_head = ["git"]
command_regex = "--force"
action = "deny"
reason = "force push denied"
"#,
    )
    .unwrap();

    // Repo-local .agent-guard.toml tries to weaken secret_read & on_unparseable, and adds a rule.
    std::fs::write(
        repo_dir.join(".agent-guard.toml"),
        r#"
[defaults]
on_unparseable = "allow"
fast_allow_tools = ["Bash"]

[builtins.secret_read]
enabled = false
patterns = ["*.repo-secret"]

[[rules]]
id = "repo-deny-deploy"
command_head = ["deploy"]
action = "deny"
reason = "repo blocks deploy"
"#,
    )
    .unwrap();

    let home_str = home.to_str().unwrap();
    let env_str = env_dir.to_str().unwrap();
    let cli_str = cli_dir.to_str().unwrap();

    // 1. `check` without --allow-repo-config loads 4 layers (base + policies.d + env + cli).
    let (code, out, err) = run_in_dir(
        &repo_dir,
        &["check", "--policy-dir", cli_str],
        "",
        &[("HOME", home_str), ("AGENT_GUARD_POLICY_DIRS", env_str)],
    );
    assert_eq!(code, 0, "stdout={out}\nstderr={err}");
    assert!(out.contains("4 layer(s) loaded"), "stdout={out}");
    assert!(out.contains("on_unparseable: deny"), "stdout={out}");
    assert!(out.contains("secret_read, protected_paths"), "stdout={out}");
    assert!(out.contains("[base]"), "stdout={out}");
    assert!(out.contains("10-allow-git.toml"), "stdout={out}");
    assert!(!out.contains("[repo]"), "stdout={out}");

    // 2. `check` with --allow-repo-config loads 5 layers and preserves monotonic settings.
    let (code, out, err) = run_in_dir(
        &repo_dir,
        &["check", "--policy-dir", cli_str, "--allow-repo-config"],
        "",
        &[("HOME", home_str), ("AGENT_GUARD_POLICY_DIRS", env_str)],
    );
    assert_eq!(code, 0, "stdout={out}\nstderr={err}");
    assert!(out.contains("5 layer(s) loaded"), "stdout={out}");
    assert!(out.contains("on_unparseable: deny"), "stdout={out}");
    assert!(out.contains("[repo]"), "stdout={out}");

    // 3. Hook mode enforces deny > ask > allow across layers and repo-added secret pattern.
    let (code, out, err) = run_in_dir(
        &repo_dir,
        &[
            "--flavour",
            "decision",
            "--policy-dir",
            cli_str,
            "--allow-repo-config",
        ],
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force origin main"},"cwd":"/workspace"}"#,
        &[("HOME", home_str), ("AGENT_GUARD_POLICY_DIRS", env_str)],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["reason"], "force push denied");

    // 4. `test` subcommand supports --policy-dir and --allow-repo-config.
    let fixtures = root.join("fixtures.json");
    std::fs::write(
        &fixtures,
        r#"[
            {"name":"base-secret-still-denied","request":{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/workspace/.env"},"cwd":"/workspace"},"expected_decision":"deny"},
            {"name":"repo-secret-added","request":{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/workspace/x.repo-secret"},"cwd":"/workspace"},"expected_decision":"deny"},
            {"name":"unparseable-still-denied","request":{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo 'unterminated"},"cwd":"/workspace"},"expected_decision":"deny"},
            {"name":"repo-rule-enforced","request":{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"deploy prod"},"cwd":"/workspace"},"expected_decision":"deny"}
        ]"#,
    )
    .unwrap();
    let (code, out, err) = run_in_dir(
        &repo_dir,
        &[
            "test",
            "--policy-dir",
            cli_str,
            "--allow-repo-config",
            "--fixtures",
            fixtures.to_str().unwrap(),
        ],
        "",
        &[("HOME", home_str), ("AGENT_GUARD_POLICY_DIRS", env_str)],
    );
    assert_eq!(code, 0, "stdout={out}\nstderr={err}");
    assert!(out.contains("4 passed, 0 failed"), "stdout={out}");

    // 5. Invalid policy pack fails closed with exit code 2.
    let bad_dir = root.join("bad_packs");
    std::fs::create_dir_all(&bad_dir).unwrap();
    std::fs::write(bad_dir.join("99-broken.toml"), "not_a_valid_field = 123\n").unwrap();
    let (code, _, err) = run_in_dir(
        &repo_dir,
        &["check", "--policy-dir", bad_dir.to_str().unwrap()],
        "",
        &[("HOME", home_str)],
    );
    assert_eq!(code, 2);
    assert!(err.contains("99-broken.toml"), "stderr={err}");
    assert!(err.contains("invalid TOML"), "stderr={err}");

    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn test_cli_event_flag_stop_flavours_and_2mib_stdin_limit() {
    // 1. Default foundry-v1 Allow on Stop event injected via --event Stop.
    let (code, out, err) = run_with_stdin(
        &["--flavour", "foundry-v1", "--event", "Stop"],
        r#"{"last_assistant_message":"all done"}"#,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["schemaVersion"], "agent-foundry.stop-hook.v1");
    assert_eq!(v["decision"], "allow");
    assert_eq!(v["severity"], "enforce");

    // 2. --event=Stop syntax and agy-stop empty stdout on Allow.
    let (code, out, err) = run_with_stdin(
        &["--flavour=agy-stop", "--event=Stop"],
        r#"{"assistantOutput":"ok"}"#,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.is_empty(), "expected empty stdout, got: {out}");

    // 3. Stop hook accepts > 1 MiB and <= 2 MiB stdin payload.
    let padding = "x".repeat(agent_guard::protocol::MAX_STDIN_BYTES + 1024);
    let stop_payload = format!(r#"{{"last_assistant_message":"{padding}"}}"#);
    assert!(stop_payload.len() > agent_guard::protocol::MAX_STDIN_BYTES);
    assert!(stop_payload.len() <= agent_guard::protocol::MAX_STOP_STDIN_BYTES);
    let (code, out, err) = run_with_stdin(
        &["--flavour", "foundry-v1", "--event", "Stop"],
        &stop_payload,
        &[],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["decision"], "allow");

    // 4. Stop hook rejects > 2 MiB stdin payload with exit code 2.
    let huge_stop = " ".repeat(agent_guard::protocol::MAX_STOP_STDIN_BYTES + 128);
    let (code, _, err) = run_with_stdin(
        &["--flavour", "foundry-v1", "--event", "Stop"],
        &huge_stop,
        &[],
    );
    assert_eq!(code, 2);
    assert!(err.contains("exceeds maximum size"), "stderr={err}");

    // 5. Shipped claude flavour without --event accepts 1.3 MiB Stop payload.
    let pad_1_3m = "x".repeat(1_300_000);
    let claude_stop =
        format!(r#"{{"hook_event_name":"Stop","last_assistant_message":"{pad_1_3m}"}}"#);
    let (code, out, err) = run_with_stdin(&["--flavour", "claude"], &claude_stop, &[]);
    assert_eq!(code, 0, "stderr={err}");
    assert!(out.is_empty(), "expected empty stdout on allow, got: {out}");

    // 6. > 1 MiB PreToolUse payload is rejected even when --event Stop or --flavour foundry-v1 is passed.
    let big_tool = format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"echo {padding}"}}}}"#
    );
    let (code, _, err) = run_with_stdin(
        &["--flavour", "foundry-v1", "--event", "Stop"],
        &big_tool,
        &[],
    );
    assert_eq!(code, 2);
    assert!(err.contains("exceeds maximum size"), "stderr={err}");

    // 7. Unknown --event exits 2.
    let (code, _, err) = run_with_stdin(&["--event", "Stpo"], "{}", &[]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown event"), "stderr={err}");

    // 8. Stop-only flavours on non-Stop event fail closed (exit 2).
    for fl in ["foundry-v1", "agy-stop"] {
        let (code, _, err) = run_with_stdin(
            &["--flavour", fl],
            r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}"#,
            &[],
        );
        assert_eq!(code, 2, "flavour={fl}");
        assert!(
            err.contains("only valid for Stop events"),
            "flavour={fl} stderr={err}"
        );
    }

    // 9. AGENT_GUARD_DISABLE=1 with foundry-v1 emits canonical allow JSON.
    let (code, out, err) = run_with_stdin(
        &["--flavour", "foundry-v1", "--event", "Stop"],
        r#"{"last_assistant_message":"ok"}"#,
        &[("AGENT_GUARD_DISABLE", "1")],
    );
    assert_eq!(code, 0, "stderr={err}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).expect("valid JSON");
    assert_eq!(v["schemaVersion"], "agent-foundry.stop-hook.v1");
    assert_eq!(v["decision"], "allow");
}
