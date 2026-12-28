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
    let dir = std::env::temp_dir().join(format!(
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
"#,
    )
    .unwrap();

    let cfg_s = cfg.to_string_lossy().into_owned();
    let log_s = log_path.to_string_lossy().into_owned();

    // 1. Declarative rule deny — verify raw secret token in command does NOT appear in audit log.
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

    let raw_log = fs::read_to_string(&log_path).unwrap();
    assert!(
        !raw_log.contains(secret_marker),
        "raw command secret leaked into audit log: {raw_log}"
    );

    let events = read_events(&log_path);
    assert_eq!(events.len(), 4);

    assert_eq!(events[0].schema_version, DECISION_EVENT_SCHEMA_VERSION);
    assert_eq!(events[0].decision, "deny");
    assert_eq!(events[0].source, DecisionSource::Rule);
    assert_eq!(events[0].rule_id.as_deref(), Some("deny-force-push"));
    assert_eq!(events[0].flavour, "decision");
    assert!(!events[0].unparseable);

    assert_eq!(events[1].decision, "deny");
    assert_eq!(events[1].source, DecisionSource::Builtin);
    assert_eq!(events[1].guard.as_deref(), Some("secret_read"));

    assert_eq!(events[2].decision, "allow");
    assert_eq!(events[2].source, DecisionSource::FastAllow);
    assert_eq!(events[2].tool.as_deref(), Some("Glob"));
    assert!(events[2].reason.is_none());

    assert_eq!(events[3].decision, "ask");
    assert_eq!(events[3].source, DecisionSource::Unparseable);
    assert!(events[3].unparseable);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn config_audit_include_allow_false_and_env_override() {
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
fn schemas_are_valid_json_draft_2020_12() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    for rel in [
        "docs/schemas/agent-guard-decision-event-v1.schema.json",
        "docs/schemas/agent-guard-plugin-v1.schema.json",
    ] {
        let path = manifest_dir.join(rel);
        let raw = fs::read_to_string(&path).expect("read schema file");
        let parsed: Value = serde_json::from_str(&raw).expect("valid JSON schema");
        assert_eq!(
            parsed["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
    }

    // Verify Engine::evaluate_with_report works directly for Context decisions too.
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
    assert_eq!(report.decision_label(), "context");
    assert_eq!(report.source, DecisionSource::Rule);
    assert_eq!(report.rule_id.as_deref(), Some("ctx-rule"));
}
