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
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}}),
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
    assert_eq!(resps[0]["result"]["protocolVersion"], "2025-03-26");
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
                    "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"unknown_tool\"}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_check_policy\",\"arguments\":{\"config_path\":\"/etc/passwd\"}}}\n",
                    "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"guard_evaluate\",\"arguments\":{\"tool\":\"Bash\",\"input\":\"not-an-object\"}}}\n",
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
    assert_eq!(lines.len(), 5);
    assert_eq!(lines[0]["error"]["code"], -32700); // parse error
    assert_eq!(lines[1]["error"]["code"], -32600); // invalid request (batch/non-object)
    assert_eq!(lines[2]["error"]["code"], -32602); // unknown tool
    assert_eq!(lines[3]["error"]["code"], -32602); // unknown arg rejected
    assert_eq!(lines[4]["error"]["code"], -32602); // wrong arg type

    let _ = fs::remove_dir_all(&dir);
}
