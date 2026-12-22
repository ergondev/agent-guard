//! Hook I/O protocol: payload normalisation across coding-agent providers,
//! event classification, output formatting per flavour, and fail-closed config loading.

use crate::{path, shlex};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::fmt;
use std::path::Path;
use std::str::FromStr;

/// Maximum total stdin payload size accepted by the CLI (`1 MiB`).
pub const MAX_STDIN_BYTES: usize = 1_048_576;

/// Placeholder configuration root parsed from TOML (rule engine expands this).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    #[serde(default)]
    pub version: Option<u32>,
}

/// Load a TOML configuration file, returning an explicit error if unreadable or invalid.
pub fn load_config(path: &Path) -> Result<GuardConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
    toml::from_str(&raw).map_err(|e| format!("invalid TOML in config '{}': {e}", path.display()))
}

/// Output wire format expected by the calling agent harness.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Flavour {
    /// Claude Code / compatible JSON `hookSpecificOutput` protocol (exit 0).
    #[default]
    Claude,
    /// Flat JSON `{"decision": "deny"|"ask", "reason": "..."}` (exit 0).
    Decision,
    /// Exit code 2 on deny with reason on stderr and JSON on stdout.
    Exit2,
    /// Exit code 2 on deny; JSON `{"decision": "ask", ...}` with exit 0 on ask.
    Exit2Ask,
}

impl FromStr for Flavour {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "decision" => Ok(Self::Decision),
            "exit2" => Ok(Self::Exit2),
            "exit2ask" => Ok(Self::Exit2Ask),
            other => Err(format!("unknown flavour: {other}")),
        }
    }
}

impl fmt::Display for Flavour {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Claude => f.write_str("claude"),
            Self::Decision => f.write_str("decision"),
            Self::Exit2 => f.write_str("exit2"),
            Self::Exit2Ask => f.write_str("exit2ask"),
        }
    }
}

/// Normalised hook lifecycle event.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HookEvent {
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    SessionStart,
    Stop,
    Unknown(String),
}

impl HookEvent {
    /// Parse a provider event name into a normalised [`HookEvent`].
    pub fn parse(raw: &str) -> Self {
        match raw.to_ascii_lowercase().replace('_', "").as_str() {
            "pretooluse" | "beforetool" => Self::PreToolUse,
            "posttooluse" | "aftertool" => Self::PostToolUse,
            "posttoolusefailure" => Self::PostToolUseFailure,
            "sessionstart" => Self::SessionStart,
            "stop" => Self::Stop,
            other => Self::Unknown(other.to_string()),
        }
    }
}

/// Normalised hook request extracted from a provider's stdin JSON payload.
#[derive(Clone, Debug, PartialEq)]
pub struct HookRequest {
    pub event: HookEvent,
    pub raw_event: String,
    pub tool_name: String,
    pub tool_input: Value,
    pub cwd: String,
    pub raw: Value,
}

/// Evaluation decision returned by a policy evaluator.
#[derive(Clone, Debug, PartialEq)]
pub enum Decision {
    Allow,
    Deny {
        reason: String,
    },
    Ask {
        reason: String,
    },
    Context {
        context: String,
    },
    Rewrite {
        updated_input: Value,
        reason: String,
    },
    BlockStop {
        reason: String,
    },
}

/// Formatted wire response to emit on stdout/stderr and exit with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HookOutput {
    pub exit_code: i32,
    pub stdout: Option<String>,
    pub stderr: Option<String>,
}

impl HookOutput {
    /// Unconditional allow: exit 0 with no output.
    pub fn allow() -> Self {
        Self {
            exit_code: 0,
            stdout: None,
            stderr: None,
        }
    }
}

/// Return `true` when `AGENT_GUARD_DISABLE` is set to a truthy disable flag (`1`, `true`, `yes`).
pub fn is_disabled() -> bool {
    std::env::var("AGENT_GUARD_DISABLE")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
        .unwrap_or(false)
}

fn is_truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}

fn value_to_string(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

fn first_truthy<'a>(data: &'a Value, keys: &[&str]) -> Option<&'a Value> {
    keys.iter()
        .filter_map(|k| data.get(*k))
        .find(|v| is_truthy(v))
}

/// Extract a JSON object from either an inline object or a JSON-encoded object string.
fn extract_object_map(v: &Value) -> Option<Map<String, Value>> {
    match v {
        Value::Object(map) => Some(map.clone()),
        Value::String(s) => {
            let trimmed = s.trim();
            if trimmed.starts_with('{')
                && let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed)
            {
                return Some(map);
            }
            None
        }
        _ => None,
    }
}

fn apply_input_aliases(ti: &mut Map<String, Value>) {
    const ALIASES: &[(&str, &str)] = &[
        ("CommandLine", "command"),
        ("TargetFile", "file_path"),
        ("AbsolutePath", "file_path"),
        ("Path", "file_path"),
    ];
    for &(source, alias) in ALIASES {
        // Treat JSON `null` as absent when falling back to alias sources.
        let alias_missing = ti.get(alias).is_none_or(Value::is_null);
        if alias_missing && let Some(v) = ti.get(source).filter(|v| !v.is_null()).cloned() {
            ti.insert(alias.into(), v);
        }
    }
}

/// Normalise `(tool_name, tool_input, cwd)` from any supported provider payload.
pub fn normalise_payload(data: &Value) -> (String, Value, String) {
    if let Some(call) = data.get("toolCall").filter(|v| v.is_object()) {
        let mut ti = call
            .get("args")
            .filter(|v| !v.is_null())
            .or_else(|| call.get("arguments").filter(|v| !v.is_null()))
            .and_then(extract_object_map)
            .unwrap_or_default();
        apply_input_aliases(&mut ti);
        let name = call
            .get("name")
            .filter(|v| is_truthy(v))
            .map(value_to_string)
            .unwrap_or_default();
        let cwd = first_truthy(data, &["cwd", "workspaceRoot"])
            .map(value_to_string)
            .or_else(|| {
                data.get("workspacePaths")
                    .and_then(Value::as_array)
                    .and_then(|a| a.first())
                    .filter(|v| is_truthy(v))
                    .map(value_to_string)
            })
            .or_else(|| ti.get("Cwd").filter(|v| is_truthy(v)).map(value_to_string))
            .or_else(|| std::env::var("CRUSH_CWD").ok().filter(|s| !s.is_empty()))
            .unwrap_or_else(path::getcwd);
        return (name, Value::Object(ti), cwd);
    }

    let tool = first_truthy(data, &["tool_name", "toolName", "tool"])
        .map(value_to_string)
        .or_else(|| {
            std::env::var("CRUSH_TOOL_NAME")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();

    let raw_ti = data
        .get("tool_input")
        .filter(|v| !v.is_null())
        .or_else(|| data.get("toolInput").filter(|v| !v.is_null()))
        .or_else(|| data.get("arguments").filter(|v| !v.is_null()))
        .or_else(|| data.get("input").filter(|v| !v.is_null()))
        .or_else(|| data.get("args").filter(|v| !v.is_null()));

    let mut ti = raw_ti.and_then(extract_object_map).unwrap_or_default();
    apply_input_aliases(&mut ti);

    let cwd = first_truthy(data, &["cwd", "workspaceRoot"])
        .map(value_to_string)
        .or_else(|| {
            data.get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .filter(|v| is_truthy(v))
                .map(value_to_string)
        })
        .or_else(|| std::env::var("CRUSH_CWD").ok().filter(|s| !s.is_empty()))
        .unwrap_or_else(path::getcwd);

    (tool, Value::Object(ti), cwd)
}

/// Extract a shell command string from a normalised `tool_input` object (`command` or `cmd`).
pub fn command_of(tool_input: &Value) -> Option<String> {
    let cmd = tool_input
        .get("command")
        .filter(|v| !v.is_null())
        .or_else(|| tool_input.get("cmd").filter(|v| !v.is_null()))?;
    match cmd {
        Value::String(s) => Some(s.clone()),
        Value::Array(arr) => {
            let parts: Vec<String> = arr.iter().map(value_to_string).collect();
            Some(shlex::join(&parts))
        }
        _ => None,
    }
}

/// Parse a raw JSON object payload into a normalised [`HookRequest`].
pub fn parse_request(data: Value, hint_only: bool) -> HookRequest {
    let default_event = if hint_only {
        "PostToolUse"
    } else {
        "PreToolUse"
    };
    let raw_event = first_truthy(&data, &["hook_event_name", "hookEventName", "event"])
        .map(value_to_string)
        .unwrap_or_else(|| default_event.to_string());
    let event = HookEvent::parse(&raw_event);
    let (tool_name, tool_input, cwd) = normalise_payload(&data);
    HookRequest {
        event,
        raw_event,
        tool_name,
        tool_input,
        cwd,
        raw: data,
    }
}

/// Format a [`Decision`] into provider-specific stdout, stderr, and exit code.
pub fn format_output(request: &HookRequest, flavour: Flavour, decision: &Decision) -> HookOutput {
    let can_ask = matches!(flavour, Flavour::Exit2Ask | Flavour::Decision)
        || (flavour == Flavour::Claude && request.raw.get("turn_id").is_none());

    match decision {
        Decision::Allow => HookOutput::allow(),
        Decision::Deny { reason } => emit_deny(reason, flavour, false),
        Decision::Ask { reason } => emit_deny(reason, flavour, can_ask),
        Decision::BlockStop { reason } => {
            if flavour == Flavour::Claude && !reason.is_empty() {
                HookOutput {
                    exit_code: 0,
                    stdout: Some(json!({"decision": "block", "reason": reason}).to_string()),
                    stderr: None,
                }
            } else {
                HookOutput::allow()
            }
        }
        Decision::Context { context } => {
            if context.is_empty() {
                return HookOutput::allow();
            }
            let event_name =
                if request.raw_event.to_ascii_lowercase().replace('_', "") == "aftertool" {
                    "AfterTool"
                } else {
                    match request.event {
                        HookEvent::SessionStart => "SessionStart",
                        HookEvent::PostToolUse => "PostToolUse",
                        _ => "PostToolUseFailure",
                    }
                };
            let mut out = Map::new();
            out.insert(
                "hookSpecificOutput".into(),
                json!({"hookEventName": event_name, "additionalContext": context}),
            );
            if std::env::var("CRUSH_EVENT").is_ok_and(|v| !v.is_empty()) {
                out.insert("context".into(), Value::String(context.clone()));
            }
            HookOutput {
                exit_code: 0,
                stdout: Some(Value::Object(out).to_string()),
                stderr: None,
            }
        }
        Decision::Rewrite {
            updated_input,
            reason,
        } => {
            if flavour == Flavour::Claude && request.raw.get("turn_id").is_none() {
                let v = json!({
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "allow",
                        "permissionDecisionReason": reason,
                        "updatedInput": updated_input,
                    }
                });
                HookOutput {
                    exit_code: 0,
                    stdout: Some(v.to_string()),
                    stderr: None,
                }
            } else {
                // Unsupported Rewrite on non-Claude flavours must fail closed (Ask or Deny),
                // never silently allow the original unrewritten input.
                let fallback_reason = if reason.is_empty() {
                    "input rewrite required but unsupported by hook flavour"
                } else {
                    reason.as_str()
                };
                emit_deny(fallback_reason, flavour, can_ask)
            }
        }
    }
}

fn emit_deny(reason: &str, flavour: Flavour, ask: bool) -> HookOutput {
    match flavour {
        Flavour::Exit2Ask if ask => HookOutput {
            exit_code: 0,
            stdout: Some(json!({"decision": "ask", "reason": reason}).to_string()),
            stderr: None,
        },
        Flavour::Decision => HookOutput {
            exit_code: 0,
            stdout: Some(
                json!({"decision": if ask { "ask" } else { "deny" }, "reason": reason}).to_string(),
            ),
            stderr: None,
        },
        Flavour::Exit2 | Flavour::Exit2Ask => HookOutput {
            exit_code: 2,
            stdout: Some(json!({"decision": "deny", "reason": reason}).to_string()),
            stderr: Some(reason.to_string()),
        },
        Flavour::Claude => {
            let v = json!({
                "hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": if ask { "ask" } else { "deny" },
                    "permissionDecisionReason": reason,
                }
            });
            HookOutput {
                exit_code: 0,
                stdout: Some(v.to_string()),
                stderr: None,
            }
        }
    }
}

/// Parse raw stdin text and evaluate it with `evaluator`, failing open on invalid JSON or panics.
pub fn process_stdin<F>(
    raw_stdin: &str,
    flavour: Flavour,
    hint_only: bool,
    evaluator: F,
) -> HookOutput
where
    F: FnOnce(&HookRequest) -> Decision + std::panic::UnwindSafe,
{
    if is_disabled() {
        return HookOutput::allow();
    }
    let trimmed = raw_stdin.trim();
    if trimmed.is_empty() {
        return HookOutput::allow();
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(trimmed) else {
        return HookOutput::allow();
    };
    let request = parse_request(Value::Object(map), hint_only);
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let decision = evaluator(&request);
        format_output(&request, flavour, &decision)
    }))
    .unwrap_or_else(|_| HookOutput::allow())
}

/// Handle the `session-end` lifecycle subcommand (stubbed allow-all for scaffold).
pub fn run_session_end(_args: &[String]) -> i32 {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalise_claude_and_gemini_payloads() {
        let req = parse_request(
            json!({
                "hook_event_name": "BeforeTool",
                "tool_name": "run_shell_command",
                "tool_input": {"command": "git status"},
                "cwd": "/workspace/app"
            }),
            false,
        );
        assert_eq!(req.event, HookEvent::PreToolUse);
        assert_eq!(req.tool_name, "run_shell_command");
        assert_eq!(command_of(&req.tool_input).as_deref(), Some("git status"));
        assert_eq!(req.cwd, "/workspace/app");
    }

    #[test]
    fn test_normalise_json_string_arguments_and_null_alias() {
        // M4: JSON-encoded string `arguments`
        let req = parse_request(
            json!({
                "tool_name": "Bash",
                "arguments": r#"{"command":"rm -rf /tmp/demo"}"#
            }),
            false,
        );
        assert_eq!(
            command_of(&req.tool_input).as_deref(),
            Some("rm -rf /tmp/demo")
        );

        // L1: JSON `null` treated as absent when falling back from `command` to `CommandLine`.
        let req2 = parse_request(
            json!({
                "tool_name": "run_command",
                "tool_input": {"command": null, "CommandLine": "ls -la"}
            }),
            false,
        );
        assert_eq!(command_of(&req2.tool_input).as_deref(), Some("ls -la"));

        // L1: `toolCall.args: null` treated as absent so `toolCall.arguments` fallback works.
        let req3 = parse_request(
            json!({
                "toolCall": {
                    "name": "Bash",
                    "args": null,
                    "arguments": {"command": "rm -rf /tmp/demo"}
                }
            }),
            false,
        );
        assert_eq!(req3.tool_name, "Bash");
        assert_eq!(
            command_of(&req3.tool_input).as_deref(),
            Some("rm -rf /tmp/demo")
        );
    }

    #[test]
    fn test_rewrite_fallback_on_non_claude_flavours() {
        let req = parse_request(
            json!({"tool_name": "Bash", "tool_input": {"command": "rm -rf /"}}),
            false,
        );
        let rewrite = Decision::Rewrite {
            updated_input: json!({"command": "echo safe"}),
            reason: "rewrite required".into(),
        };

        // Claude allows with updatedInput.
        let out = format_output(&req, Flavour::Claude, &rewrite);
        assert_eq!(out.exit_code, 0);
        let v: Value = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(v["hookSpecificOutput"]["permissionDecision"], "allow");
        assert_eq!(
            v["hookSpecificOutput"]["updatedInput"]["command"],
            "echo safe"
        );

        // Exit2 cannot rewrite or ask -> denies with exit 2.
        let out = format_output(&req, Flavour::Exit2, &rewrite);
        assert_eq!(out.exit_code, 2);
        assert_eq!(out.stderr.as_deref(), Some("rewrite required"));

        // Decision falls back to ask.
        let out = format_output(&req, Flavour::Decision, &rewrite);
        assert_eq!(out.exit_code, 0);
        let v: Value = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(v, json!({"decision": "ask", "reason": "rewrite required"}));

        // Exit2Ask falls back to ask.
        let out = format_output(&req, Flavour::Exit2Ask, &rewrite);
        assert_eq!(out.exit_code, 0);
        let v: Value = serde_json::from_str(out.stdout.as_deref().unwrap()).unwrap();
        assert_eq!(v, json!({"decision": "ask", "reason": "rewrite required"}));
    }

    #[test]
    fn test_load_config_errors_on_missing_or_invalid() {
        assert!(load_config(Path::new("/nonexistent/agent-guard-test.toml")).is_err());
        let parsed: GuardConfig = toml::from_str("version = 1\n").unwrap();
        assert_eq!(parsed, GuardConfig { version: Some(1) });
        // Unknown fields must be rejected (`#[serde(deny_unknown_fields)]`).
        assert!(toml::from_str::<GuardConfig>("version = 1\nunknown_key = true\n").is_err());
    }
}
