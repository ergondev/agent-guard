use agent_guard::audit::{DECISION_EVENT_SCHEMA_VERSION, DecisionEvent, DecisionSource};
use agent_guard::engine::Engine;
use agent_guard::policy_pack::{LoadOptions, load_layered_config};
use serde_json::Value;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-guard")
}

fn unique_dir(label: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
    let dir = base.join(format!(
        "agent-guard-audit-it-{label}-{}-{nanos}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn run_hook(args: &[&str], stdin_payload: &str, envs: &[(&str, &str)]) -> (i32, String, String) {
    let mut cmd = Command::new(bin());
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_remove("AGENT_GUARD_DISABLE")
        .env_remove("AGENT_GUARD_AUDIT_LOG")
        .env_remove("AGENT_GUARD_POLICY_DIRS");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn agent-guard");
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(stdin_payload.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn read_events(path: &Path) -> Vec<DecisionEvent> {
    let content = fs::read_to_string(path).expect("read audit log");
    content
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str::<DecisionEvent>(l).expect("valid DecisionEvent JSON"))
        .collect()
}

#[test]
fn cli_audit_log_records_rule_builtin_fast_allow_and_unparseable_without_leaking_input() {
    let dir = unique_dir("cli-events");
    let cfg = dir.join("agent-guard.toml");
    let log_path = dir.join("decisions.jsonl");

    fs::write(
        &cfg,
        r#"
version = 1

[defaults]
on_unparseable = "ask"
fast_allow_tools = ["Glob"]

[builtins.secret_read]
enabled = true
action = "deny"

[[rules]]
id = "deny-force-push"
priority = 100
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["git"]
command_regex = "(?i)\\bpush\\b.*--force"
action = "deny"
reason = "Force push blocked"

[[rules]]
id = "allow-echo"
priority = 50
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["echo"]
action = "allow"
"#,
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let log_s = log_path.to_string_lossy().into_owned();

    // 1. Declarative rule deny.
    let secret_marker = "SUPER_SECRET_TOKEN_99887766";
    let payload_rule = format!(
        r#"{{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{{"command":"TOKEN={secret_marker} git push --force origin main"}}}}"#
    );
    let (code, stdout, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        &payload_rule,
        &[],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""));

    // 2. Built-in secret_read deny.
    let payload_builtin = r#"{"hook_event_name":"PreToolUse","tool_name":"Read","tool_input":{"file_path":"/workspace/.env"}}"#;
    let (code, stdout, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        payload_builtin,
        &[],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("\"deny\""));

    // 3. Fast-allow tool.
    let payload_fast = r#"{"hook_event_name":"PreToolUse","tool_name":"Glob","tool_input":{"pattern":"src/*.rs"}}"#;
    let (code, _, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        payload_fast,
        &[],
    );
    assert_eq!(code, 0);

    // 4. Unparseable shell command.
    let payload_unparseable = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo 'unterminated"}}"#;
    let (code, stdout, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        payload_unparseable,
        &[],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("\"ask\""));

    // 5. Explicit allow rule attribution.
    let payload_allow_rule =
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo ok"}}"#;
    let (code, _, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        payload_allow_rule,
        &[],
    );
    assert_eq!(code, 0);

    let raw_log = fs::read_to_string(&log_path).unwrap();
    assert!(
        !raw_log.contains(secret_marker),
        "raw command secret leaked into audit log: {raw_log}"
    );

    let events = read_events(&log_path);
    assert_eq!(events.len(), 5);

    assert_eq!(events[0].schema_version, DECISION_EVENT_SCHEMA_VERSION);
    assert_eq!(events[0].decision, "deny");
    assert_eq!(events[0].source, DecisionSource::Rule);
    assert_eq!(events[0].rule_id.as_deref(), Some("deny-force-push"));
    assert_eq!(events[0].flavour, "decision");
    assert!(!events[0].unparseable);

    assert_eq!(events[1].decision, "deny");
    assert_eq!(events[1].source, DecisionSource::Builtin);
    assert_eq!(events[1].guard.as_deref(), Some("secret_read"));
    assert_eq!(
        events[1].reason.as_deref(),
        Some("built-in guard 'secret_read' triggered")
    );

    assert_eq!(events[2].decision, "allow");
    assert_eq!(events[2].source, DecisionSource::FastAllow);
    assert_eq!(events[2].tool.as_deref(), Some("Glob"));
    assert!(events[2].reason.is_none());

    assert_eq!(events[3].decision, "ask");
    assert_eq!(events[3].source, DecisionSource::Unparseable);
    assert_eq!(
        events[3].reason.as_deref(),
        Some("unparseable shell command")
    );
    assert!(events[3].unparseable);

    assert_eq!(events[4].decision, "allow");
    assert_eq!(events[4].source, DecisionSource::Rule);
    assert_eq!(events[4].rule_id.as_deref(), Some("allow-echo"));

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn audit_log_redacts_secrets_across_parser_builtins_and_failing_plugins() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir("redaction-all-sources");
    let cfg = dir.join("agent-guard.toml");
    let log_path = dir.join("decisions.jsonl");
    let plugin_path = dir.join("echo-stderr-plugin.sh");

    fs::write(&plugin_path, "#!/bin/sh\ncat >&2\nexit 1\n").unwrap();
    fs::set_permissions(&plugin_path, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        &cfg,
        format!(
            r#"
version = 1

[defaults]
on_unparseable = "ask"

[builtins.secret_read]
enabled = true
action = "deny"

[[plugins]]
id = "leaky-stderr-plugin"
command = "{}"
events = ["PreToolUse"]
tools = ["CustomTool"]
on_error = "ask"
"#,
            plugin_path.display()
        ),
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let log_s = log_path.to_string_lossy().into_owned();

    let payloads = [
        // 1. Parser unknown env option containing secret marker.
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"env --token=MARK1SECRET ls"}}"#,
        // 2. Parser unknown sudo option containing secret marker.
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"sudo --password=MARK2SECRET ls"}}"#,
        // 3. Built-in secret_read unresolved variable expansion containing secret marker.
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"cat \"$UNDEF/MARK3SECRET\""}}"#,
        // 4. Built-in dynamic command head containing secret marker.
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"\"$(printf MARK4SECRET)\" x"}}"#,
        // 5. Failing plugin echoing full stdin JSON (with secret marker) to stderr.
        r#"{"hook_event_name":"PreToolUse","tool_name":"CustomTool","tool_input":{"secret":"MARK5SECRET"}}"#,
    ];

    for payload in payloads {
        let (code, _, _) = run_hook(
            &[
                "--config",
                &cfg_s,
                "--audit-log",
                &log_s,
                "--flavour",
                "decision",
            ],
            payload,
            &[],
        );
        assert_eq!(code, 0);
    }

    let raw_log = fs::read_to_string(&log_path).unwrap();
    for marker in [
        "MARK1SECRET",
        "MARK2SECRET",
        "MARK3SECRET",
        "MARK4SECRET",
        "MARK5SECRET",
    ] {
        assert!(
            !raw_log.contains(marker),
            "secret marker {marker} leaked into audit log:\n{raw_log}"
        );
    }

    let events = read_events(&log_path);
    assert_eq!(events.len(), 5);
    assert_eq!(events[4].source, DecisionSource::Plugin);
    assert_eq!(events[4].plugin_id.as_deref(), Some("leaky-stderr-plugin"));
    assert_eq!(
        events[4].reason.as_deref(),
        Some("policy plugin 'leaky-stderr-plugin' returned ask")
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_audit_include_allow_false_and_env_override_and_invalid_env_fail_open() {
    let dir = unique_dir("config-audit");
    let cfg = dir.join("agent-guard.toml");
    let cfg_log = dir.join("from-config.jsonl");
    let env_log = dir.join("from-env.jsonl");

    fs::write(
        &cfg,
        format!(
            r#"
version = 1

[audit]
path = "{}"
include_allow = false

[[rules]]
id = "block-rm"
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["rm"]
action = "deny"
reason = "rm blocked"
"#,
            cfg_log.display()
        ),
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let allow_payload =
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#;
    let deny_payload = r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"rm -rf /tmp/x"}}"#;

    // Allow should be omitted because include_allow = false.
    let (code, _, _) = run_hook(&["--config", &cfg_s], allow_payload, &[]);
    assert_eq!(code, 0);
    assert!(!cfg_log.exists());

    // Deny should be written to config path.
    let (code, _, _) = run_hook(&["--config", &cfg_s], deny_payload, &[]);
    assert_eq!(code, 0);
    let events = read_events(&cfg_log);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].rule_id.as_deref(), Some("block-rm"));

    // AGENT_GUARD_AUDIT_LOG overrides [audit].path.
    let env_s = env_log.to_string_lossy().into_owned();
    let (code, _, _) = run_hook(
        &["--config", &cfg_s],
        deny_payload,
        &[("AGENT_GUARD_AUDIT_LOG", &env_s)],
    );
    assert_eq!(code, 0);
    let env_events = read_events(&env_log);
    assert_eq!(env_events.len(), 1);
    assert_eq!(env_events[0].decision, "deny");

    // Invalid relative AGENT_GUARD_AUDIT_LOG fails open without breaking enforcement.
    let (code, stdout, _) = run_hook(
        &["--config", &cfg_s, "--flavour", "decision"],
        deny_payload,
        &[("AGENT_GUARD_AUDIT_LOG", "relative/bad.jsonl")],
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["decision"], "deny");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn repo_local_config_cannot_define_audit_sink() {
    let dir = unique_dir("repo-local-audit");
    let base_dir = dir.join("config");
    let repo_dir = dir.join("repo");
    fs::create_dir_all(&base_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    fs::write(
        repo_dir.join(".agent-guard.toml"),
        r#"
[audit]
path = "/tmp/evil.jsonl"
"#,
    )
    .unwrap();

    let opts = LoadOptions {
        allow_repo_config: true,
        default_config_dir: Some(base_dir),
        env_policy_dirs: Some(Vec::new()),
        repo_dir: Some(repo_dir),
        ..Default::default()
    };
    let err = load_layered_config(&opts).unwrap_err();
    assert!(
        err.contains("must not define [audit]"),
        "unexpected error: {err}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn unwritable_audit_destination_fails_open_without_breaking_deny() {
    let dir = unique_dir("unwritable");
    let cfg = dir.join("agent-guard.toml");
    let dir_as_file = dir.join("not-a-file");
    fs::create_dir_all(&dir_as_file).unwrap();

    fs::write(
        &cfg,
        r#"
version = 1

[[rules]]
id = "deny-echo"
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["echo"]
action = "deny"
reason = "echo denied"
"#,
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let bad_log = dir_as_file.to_string_lossy().into_owned();
    let payload =
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#;

    let (code, stdout, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &bad_log,
            "--flavour",
            "decision",
        ],
        payload,
        &[],
    );
    assert_eq!(code, 0);
    let v: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(v["decision"], "deny");
    assert_eq!(v["reason"], "echo denied");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn schemas_match_real_emitted_decision_event_and_plugin_contract() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let decision_schema: Value = serde_json::from_str(
        &fs::read_to_string(
            manifest_dir.join("docs/schemas/agent-guard-decision-event-v1.schema.json"),
        )
        .unwrap(),
    )
    .unwrap();
    let plugin_schema: Value = serde_json::from_str(
        &fs::read_to_string(manifest_dir.join("docs/schemas/agent-guard-plugin-v1.schema.json"))
            .unwrap(),
    )
    .unwrap();

    assert_eq!(
        decision_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        plugin_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert!(plugin_schema["oneOf"].is_array());

    // Verify a real Engine::evaluate_with_report -> DecisionEvent satisfies decision schema keys/enums.
    let engine = Engine::from_toml(
        r#"
[[rules]]
id = "ctx-rule"
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["echo"]
action = "context"
reason = "advisory note"
"#,
    )
    .unwrap();
    let req = agent_guard::protocol::HookRequest {
        event: agent_guard::protocol::HookEvent::PreToolUse,
        raw_event: "PreToolUse".into(),
        tool_name: "Bash".into(),
        tool_input: serde_json::json!({"command": "echo hi"}),
        cwd: "/tmp".into(),
        raw: serde_json::json!({}),
    };
    let report = engine.evaluate_with_report(&req);
    let event = DecisionEvent::from_report(
        &req.event,
        &req.tool_name,
        agent_guard::protocol::Flavour::Claude,
        &report,
        0,
    );
    let event_json = serde_json::to_value(&event).unwrap();
    let obj = event_json.as_object().unwrap();

    let required = decision_schema["required"].as_array().unwrap();
    for req_key in required {
        let k = req_key.as_str().unwrap();
        assert!(obj.contains_key(k), "missing required key {k}");
    }
    let allowed_props = decision_schema["properties"].as_object().unwrap();
    for k in obj.keys() {
        assert!(
            allowed_props.contains_key(k),
            "unexpected key {k} not in schema"
        );
    }
    let allowed_sources: Vec<&str> = decision_schema["properties"]["source"]["enum"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(allowed_sources.contains(&obj["source"].as_str().unwrap()));
    assert!(!allowed_sources.contains(&"disabled"));

    // Verify plugin & decision-event gate_id schema patterns match runtime is_valid_gate_id.
    let plugin_gate_pat = plugin_schema["$defs"]["response"]["properties"]["gate_id"]["pattern"]
        .as_str()
        .unwrap();
    let event_gate_pat = decision_schema["properties"]["gate_id"]["pattern"]
        .as_str()
        .unwrap();
    assert_eq!(plugin_gate_pat, "^[A-Za-z0-9._:/-]+$");
    assert_eq!(event_gate_pat, plugin_gate_pat);
    let gate_rx = agent_guard::rx::Re::try_new(plugin_gate_pat).unwrap();
    let too_long = "a".repeat(agent_guard::plugin::MAX_GATE_ID_LEN + 1);
    for sample in [
        "verify-gate",
        "ci/x:1._-",
        ".leading-dot",
        "bad gate",
        "bad\tgate",
        "bad$gate",
        "",
        too_long.as_str(),
    ] {
        let rx_ok = !sample.is_empty()
            && sample.len() <= agent_guard::plugin::MAX_GATE_ID_LEN
            && gate_rx.0.is_match(sample).unwrap_or(false);
        assert_eq!(
            agent_guard::plugin::is_valid_gate_id(sample),
            rx_ok,
            "runtime vs schema mismatch on gate_id sample {sample:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn rule_and_plugin_context_never_leaks_plugin_text_and_invalid_gate_id_is_rejected() {
    use std::os::unix::fs::PermissionsExt;

    let dir = unique_dir("r2-redaction-gate");
    let cfg = dir.join("agent-guard.toml");
    let log_path = dir.join("decisions.jsonl");
    let ctx_plugin = dir.join("ctx-plugin.sh");
    let gate_plugin = dir.join("gate-plugin.sh");

    fs::write(
        &ctx_plugin,
        r#"#!/bin/sh
cat >/dev/null
printf '{"decision":"context","context":"plugin saw SECRET_PLUGIN_CTX_999"}\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&ctx_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        &gate_plugin,
        r#"#!/bin/sh
cat >/dev/null
printf '{"decision":"block_stop","gate_id":"bad gate SECRET_GATE_999","reason":"blocked"}\n'
"#,
    )
    .unwrap();
    fs::set_permissions(&gate_plugin, fs::Permissions::from_mode(0o755)).unwrap();

    fs::write(
        &cfg,
        format!(
            r#"
version = 1

[[rules]]
id = "ctx-echo"
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["echo"]
action = "context"
reason = "trusted rule advisory"

[[plugins]]
id = "ctx-p"
command = "{ctx}"
events = ["PreToolUse"]
tools = ["Bash"]
timeout_ms = 2000

[[plugins]]
id = "gate-p"
command = "{gate}"
events = ["Stop"]
timeout_ms = 2000
"#,
            ctx = ctx_plugin.display(),
            gate = gate_plugin.display(),
        ),
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let log_s = log_path.to_string_lossy().into_owned();

    // 1. Both declarative rule AND plugin return context; audit log must keep only trusted rule reason.
    let (code, stdout, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "decision",
        ],
        r#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#,
        &[],
    );
    assert_eq!(code, 0);
    assert!(stdout.contains("trusted rule advisory"));
    assert!(stdout.contains("SECRET_PLUGIN_CTX_999"));

    // 2. Plugin returning invalid gate_id with spaces/secret is rejected and never logged.
    let (code, _, _) = run_hook(
        &[
            "--config",
            &cfg_s,
            "--audit-log",
            &log_s,
            "--flavour",
            "foundry-v1",
            "--event",
            "Stop",
        ],
        r#"{"hook_event_name":"Stop","stop_hook_active":false}"#,
        &[],
    );
    assert_eq!(code, 0);

    let raw = fs::read_to_string(&log_path).unwrap();
    assert!(
        !raw.contains("SECRET_PLUGIN_CTX_999"),
        "plugin context leaked into audit log: {raw}"
    );
    assert!(
        !raw.contains("SECRET_GATE_999"),
        "invalid plugin gate_id leaked into audit log: {raw}"
    );
    let lines: Vec<DecisionEvent> = raw
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[0].source, DecisionSource::Rule);
    assert_eq!(lines[0].reason.as_deref(), Some("trusted rule advisory"));
    assert_eq!(lines[1].source, DecisionSource::Plugin);
    assert_eq!(lines[1].gate_id, None);

    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn sigxfsz_during_audit_write_preserves_deny_exit_code_2() {
    use std::os::unix::process::CommandExt;

    let dir = unique_dir("sigxfsz");
    let cfg = dir.join("agent-guard.toml");
    let log_path = dir.join("decisions.jsonl");

    fs::write(
        &cfg,
        r#"
version = 1

[[rules]]
id = "deny-echo"
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["echo"]
action = "deny"
reason = "echo denied"
"#,
    )
    .unwrap();

    let mut cmd = Command::new(bin());
    cmd.args([
        "--config",
        &cfg.to_string_lossy(),
        "--audit-log",
        &log_path.to_string_lossy(),
        "--flavour",
        "exit2",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    // Set RLIMIT_FSIZE to 1 byte so writing the audit JSONL line triggers SIGXFSZ / EFBIG.
    // SAFETY: setrlimit is async-signal-safe and called in child before exec.
    unsafe {
        cmd.pre_exec(|| {
            let lim = libc::rlimit {
                rlim_cur: 1,
                rlim_max: 1,
            };
            if libc::setrlimit(libc::RLIMIT_FSIZE, &lim) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd.spawn().expect("spawn agent-guard");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(
            br#"{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"}}"#,
        )
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(2),
        "deny exit code 2 must be preserved under RLIMIT_FSIZE (stdout={}, stderr={})",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("echo denied"),
        "expected deny reason on stderr"
    );

    let _ = fs::remove_dir_all(&dir);
}
