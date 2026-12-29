//! End-to-end stdio integration tests for `agent-guard mcp`.

use serde_json::{Value, json};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

static COUNTER: AtomicUsize = AtomicUsize::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "agent-guard-mcp-test-{}-{}-{}",
        std::process::id(),
        tag,
        id
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_agent-guard"))
}

fn run_mcp_session(args: &[&str], requests: &[Value]) -> (i32, Vec<Value>, String) {
    let mut cmd = Command::new(bin());
    cmd.arg("mcp")
        .args(args)
        .env_remove("AGENT_GUARD_POLICY_DIRS")
        .env_remove("AGENT_GUARD_MANIFEST_OVERLAYS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn agent-guard mcp");
    {
        let mut stdin = child.stdin.take().unwrap();
        for req in requests {
            let line = serde_json::to_string(req).unwrap();
            stdin.write_all(line.as_bytes()).unwrap();
            stdin.write_all(b"\n").unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let responses = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<Value>(l).expect("valid JSON-RPC response line"))
        .collect();
    (code, responses, stderr)
}

#[test]
fn mcp_stdio_full_session_introspection_and_dry_run() {
    let dir = unique_dir("full-session");
    let cfg = dir.join("agent-guard.toml");
    let audit_log = dir.join("should-not-exist.jsonl");

    fs::write(
        &cfg,
        format!(
            r#"
version = 1

[defaults]
on_unparseable = "ask"

[audit]
path = "{}"

[builtins.secret_read]
enabled = true
action = "deny"

[[rules]]
id = "deny-force-push"
description = "Block force pushes"
priority = 100
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["git"]
command_regex = "(?i)\\bpush\\b.*--force"
action = "deny"
reason = "force push blocked"
"#,
            audit_log.display()
        ),
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let requests = vec![
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"guard_check_policy","arguments":{}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"git push --force origin main"}}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Read","input":{"file_path":"/workspace/.env"}}}}),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"echo 'unterminated"}}}}),
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"guard_explain","arguments":{"rule_id":"deny-force-push"}}}),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"guard_explain","arguments":{"rule_id":"no-such-rule"}}}),
        json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"guard_providers","arguments":{"provider":"claude"}}}),
    ];

    let (code, resps, stderr) = run_mcp_session(&["--config", &cfg_s], &requests);
    assert_eq!(code, 0, "stderr: {stderr}");
    // 10 messages minus 1 notification = 9 responses.
    assert_eq!(resps.len(), 9);

    // 1. initialize
    assert_eq!(resps[0]["result"]["protocolVersion"], "2024-11-05");
    assert_eq!(resps[0]["result"]["serverInfo"]["name"], "agent-guard");

    // 2. tools/list
    let tools = resps[1]["result"]["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(
        names,
        vec![
            "guard_check_policy",
            "guard_evaluate",
            "guard_explain",
            "guard_providers"
        ]
    );
    for t in tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true);
    }

    // 3. guard_check_policy
    let check = &resps[2]["result"]["structuredContent"];
    assert_eq!(check["valid"], true);
    assert_eq!(check["rule_count"], 1);
    assert_eq!(check["builtins"]["secret_read"]["enabled"], true);
    assert_eq!(check["audit_configured"], true);
    assert_eq!(check["plugins_enabled_in_mcp"], false);

    // 4. guard_evaluate rule deny
    let ev_rule = &resps[3]["result"]["structuredContent"];
    assert_eq!(ev_rule["decision"], "deny");
    assert_eq!(ev_rule["source"], "rule");
    assert_eq!(ev_rule["rule_id"], "deny-force-push");
    assert_eq!(ev_rule["reason"], "force push blocked");
    assert_eq!(ev_rule["plugins_skipped"], true);
    assert_eq!(ev_rule["parsed_commands"][0]["head"], "git");

    // 5. guard_evaluate builtin secret_read deny
    let ev_builtin = &resps[4]["result"]["structuredContent"];
    assert_eq!(ev_builtin["decision"], "deny");
    assert_eq!(ev_builtin["source"], "builtin");
    assert_eq!(ev_builtin["guard"], "secret_read");

    // 6. guard_evaluate unparseable
    let ev_unparseable = &resps[5]["result"]["structuredContent"];
    assert_eq!(ev_unparseable["decision"], "ask");
    assert_eq!(ev_unparseable["source"], "unparseable");
    assert_eq!(ev_unparseable["unparseable"], true);

    // 7. guard_explain found
    let exp_found = &resps[6]["result"]["structuredContent"];
    assert_eq!(exp_found["found"], true);
    assert_eq!(exp_found["rule"]["id"], "deny-force-push");
    assert_eq!(exp_found["rule"]["priority"], 100);

    // 8. guard_explain not found
    let exp_missing = &resps[7]["result"]["structuredContent"];
    assert_eq!(exp_missing["found"], false);

    // 9. guard_providers filtered
    let prov = &resps[8]["result"]["structuredContent"];
    assert_eq!(prov["count"], 1);
    assert_eq!(prov["providers"][0]["name"], "claude");

    // Dry-run MCP evaluation must NEVER write to the configured audit log.
    assert!(
        !audit_log.exists(),
        "MCP dry-run must not write to audit log"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn mcp_plugins_are_never_executed_unless_allow_plugins_flag_is_passed() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir("plugins-gate");
    let cfg = dir.join("agent-guard.toml");
    let sentinel = dir.join("plugin-ran.marker");
    let plugin = dir.join("marker-plugin.sh");

    fs::write(
        &plugin,
        format!(
            "#!/bin/sh\ncat >/dev/null\ntouch \"{}\"\nprintf '{{\"decision\":\"deny\",\"reason\":\"from plugin\"}}\\n'\n",
            sentinel.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        &cfg,
        format!(
            r#"
version = 1

[[plugins]]
id = "marker-p"
command = "{}"
events = ["PreToolUse"]
tools = ["Bash"]
timeout_ms = 2000
"#,
            plugin.display()
        ),
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();

    // 1. Default MCP mode (no --allow-plugins): plugin is skipped, and skip_plugins=false returns isError=true.
    let (code, resps, _) = run_mcp_session(
        &["--config", &cfg_s],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"echo hi"}}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"echo hi"},"skip_plugins":false}}}),
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(resps[0]["result"]["structuredContent"]["decision"], "allow");
    assert_eq!(
        resps[0]["result"]["structuredContent"]["plugins_skipped"],
        true
    );
    assert_eq!(resps[1]["result"]["isError"], true);
    assert!(
        !sentinel.exists(),
        "plugin must not execute without --allow-plugins"
    );

    // 2. With --allow-plugins: default runs plugin, while skip_plugins=true still skips it.
    let (code, resps, _) = run_mcp_session(
        &["--config", &cfg_s, "--allow-plugins"],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"echo hi"},"skip_plugins":true}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"echo hi"}}}}),
        ],
    );
    assert_eq!(code, 0);
    assert_eq!(resps[0]["result"]["structuredContent"]["decision"], "allow");
    assert_eq!(resps[1]["result"]["structuredContent"]["decision"], "deny");
    assert_eq!(
        resps[1]["result"]["structuredContent"]["plugin_id"],
        "marker-p"
    );
    assert!(sentinel.exists(), "plugin should run with --allow-plugins");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_rejects_invalid_params_unknown_tools_and_malformed_json() {
    let dir = unique_dir("errors");
    let cfg = dir.join("agent-guard.toml");
    fs::write(&cfg, "version = 1\n").unwrap();
    let cfg_s = cfg.to_string_lossy().into_owned();

    let mut cmd = Command::new(bin());
    cmd.args(["mcp", "--config", &cfg_s])
        .env_remove("AGENT_GUARD_POLICY_DIRS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin
            .write_all(
                concat!(
                    "{not valid json}\n",
                    "[1,2,3]\n",
                    "{\"foo\":1}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"ping\"}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"unknown_tool\"}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_check_policy\",\"arguments\":{\"config_path\":\"/etc/passwd\"}}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_evaluate\",\"arguments\":{\"tool\":\"Bash\",\"input\":\"not-an-object\"}}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_evaluate\",\"arguments\":{\"tool\":\"Bash\",\"cwd\":null}}}\n",
                )
                .as_bytes(),
            )
            .unwrap();
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let lines: Vec<Value> = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 8);
    assert_eq!(lines[0]["error"]["code"], -32700); // parse error
    assert_eq!(lines[1]["error"]["code"], -32600); // invalid request (batch/non-object)
    assert_eq!(lines[2]["error"]["code"], -32600); // malformed object without id
    assert_eq!(lines[2]["id"], Value::Null);
    assert_eq!(lines[3]["error"]["code"], -32600); // id: null forbidden by MCP
    assert_eq!(lines[4]["error"]["code"], -32602); // unknown tool
    assert_eq!(lines[5]["error"]["code"], -32602); // unknown arg rejected
    assert_eq!(lines[6]["error"]["code"], -32602); // wrong arg type
    assert_eq!(lines[7]["error"]["code"], -32602); // explicit null for string arg rejected

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_evaluate_never_leaks_server_environment_variables_or_home() {
    let dir = unique_dir("env-canary");
    let cfg = dir.join("agent-guard.toml");
    fs::write(
        &cfg,
        r#"
version = 1

[builtins.secret_read]
enabled = true
action = "deny"
"#,
    )
    .unwrap();
    let cfg_s = cfg.to_string_lossy().into_owned();
    let canary = "sk-mcp-env-canary-987654321";
    let home_canary = "/home/mcp-secret-home-canary-12345";

    let mut cmd = Command::new(bin());
    cmd.args(["mcp", "--config", &cfg_s])
        .env("PROBE_CANARY_VAR", canary)
        .env("HOME", home_canary)
        .env_remove("AGENT_GUARD_POLICY_DIRS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().unwrap();
    {
        let mut stdin = child.stdin.take().unwrap();
        let reqs = [
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"cd /$PROBE_CANARY_VAR"},"cwd":"/workspace"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"cat $PROBE_CANARY_VAR/.env"},"cwd":"/workspace"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Read","input":{"file_path":"~/.env"},"cwd":"/workspace"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"cd ~"},"cwd":"/workspace"}}}),
        ];
        for r in reqs {
            writeln!(stdin, "{}", serde_json::to_string(&r).unwrap()).unwrap();
        }
    }
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains(canary),
        "MCP response leaked server env var canary: {stdout}"
    );
    assert!(
        !stdout.contains(home_canary),
        "MCP response leaked server HOME canary: {stdout}"
    );

    let resps: Vec<Value> = stdout
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(resps.len(), 4);
    assert_eq!(
        resps[0]["result"]["structuredContent"]["parsed_commands"][0]["cwd"],
        Value::Null
    );
    assert_eq!(resps[1]["result"]["structuredContent"]["decision"], "deny");
    assert_eq!(resps[2]["result"]["structuredContent"]["decision"], "deny");
    assert_eq!(
        resps[3]["result"]["structuredContent"]["parsed_commands"][0]["cwd"],
        Value::Null
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_skip_plugins_preserves_fast_allow_parity_and_reports_skipped_plugins() {
    let dir = unique_dir("fast-allow-parity");
    let cfg = dir.join("agent-guard.toml");
    fs::write(
        &cfg,
        r#"
version = 1

[defaults]
fast_allow_commands = ["git"]

[[rules]]
id = "deny-push"
priority = 100
tools = ["Bash"]
command_head = ["git"]
command_regex = "\\bpush\\b"
action = "deny"
reason = "push blocked"

[[plugins]]
id = "audit-plugin"
events = ["PreToolUse"]
tools = ["Bash"]
command = "/bin/sh"
args = ["-c", "exit 1"]
timeout_ms = 500
on_error = "ask"
"#,
    )
    .unwrap();
    let cfg_s = cfg.to_string_lossy().into_owned();

    // Verify live hook denies `git push origin main`.
    let hook_payload = json!({
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": {"command": "git push origin main"},
        "cwd": "/workspace"
    });
    let mut hook_cmd = Command::new(bin());
    hook_cmd
        .args(["--config", &cfg_s, "--flavour", "decision"])
        .env_remove("AGENT_GUARD_POLICY_DIRS")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut hook_child = hook_cmd.spawn().unwrap();
    {
        let mut stdin = hook_child.stdin.take().unwrap();
        stdin
            .write_all(serde_json::to_string(&hook_payload).unwrap().as_bytes())
            .unwrap();
    }
    let hook_out = hook_child.wait_with_output().unwrap();
    let hook_json: Value = serde_json::from_slice(&hook_out.stdout).unwrap();
    assert_eq!(hook_json["decision"], "deny");

    // MCP default (plugins skipped) MUST also deny `git push origin main` (not fast-allow it),
    // and for an allowed command (`git status`) MUST report `audit-plugin` in `skipped_plugins`.
    let (code, resps, _) = run_mcp_session(
        &["--config", &cfg_s],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"git push origin main"},"cwd":"/workspace"}}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"guard_evaluate","arguments":{"tool":"Bash","input":{"command":"git status"},"cwd":"/workspace"}}}),
        ],
    );
    assert_eq!(code, 0);
    let push_eval = &resps[0]["result"]["structuredContent"];
    assert_eq!(push_eval["decision"], "deny");
    assert_eq!(push_eval["source"], "rule");
    assert_eq!(push_eval["rule_id"], "deny-push");

    let status_eval = &resps[1]["result"]["structuredContent"];
    assert_eq!(status_eval["decision"], "allow");
    assert_eq!(status_eval["plugins_skipped"], true);
    assert_eq!(status_eval["skipped_plugins"], json!(["audit-plugin"]));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn mcp_annotations_reflect_allow_plugins_and_config_errors_are_sanitised() {
    let dir = unique_dir("annotations-and-err");
    let bad_cfg = dir.join("bad.toml");
    fs::write(
        &bad_cfg,
        "version = 1\n[[plugins]]\nid = \"p\"\ncommand = [\"secret-token-arg\"]\nbad_field = [\n",
    )
    .unwrap();
    let bad_s = bad_cfg.to_string_lossy().into_owned();

    // 1. Default mode: guard_evaluate is readOnlyHint=true, openWorldHint=false;
    //    TOML parse error does not leak multi-line source excerpt.
    let (code, resps, _) = run_mcp_session(
        &["--config", &bad_s],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"guard_check_policy"}}),
        ],
    );
    assert_eq!(code, 0);
    let tools = resps[0]["result"]["tools"].as_array().unwrap();
    let eval_tool = tools
        .iter()
        .find(|t| t["name"] == "guard_evaluate")
        .unwrap();
    assert_eq!(eval_tool["annotations"]["readOnlyHint"], true);
    assert_eq!(eval_tool["annotations"]["openWorldHint"], false);

    let check = &resps[1]["result"]["structuredContent"];
    assert_eq!(check["valid"], false);
    let err_str = check["error"].as_str().unwrap();
    assert!(
        !err_str.contains("secret-token-arg"),
        "leaked TOML line: {err_str}"
    );
    assert!(
        !err_str.contains('\n'),
        "error should be single-line: {err_str}"
    );

    // 2. With --allow-plugins: guard_evaluate flips readOnlyHint=false, openWorldHint=true.
    let (code2, resps2, _) = run_mcp_session(
        &["--config", &bad_s, "--allow-plugins"],
        &[json!({"jsonrpc":"2.0","id":1,"method":"tools/list"})],
    );
    assert_eq!(code2, 0);
    let tools2 = resps2[0]["result"]["tools"].as_array().unwrap();
    let eval_tool2 = tools2
        .iter()
        .find(|t| t["name"] == "guard_evaluate")
        .unwrap();
    assert_eq!(eval_tool2["annotations"]["readOnlyHint"], false);
    assert_eq!(eval_tool2["annotations"]["openWorldHint"], true);

    let _ = fs::remove_dir_all(&dir);
}
