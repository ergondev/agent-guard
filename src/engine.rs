//! Policy evaluation engine combining shell parsing, built-in guards,
//! fast-allow checks, and priority-ordered declarative rules with deterministic
//! `deny > ask > allow` precedence.

use crate::config::{
    CompiledConfig, CompiledRule, GuardAction, RuleAction, UnparseableAction, load_config,
    parse_config,
};
use crate::guards::{self, GuardHit};
use crate::parse::{self, ParseResult, ParsedCommand};
use crate::path;
use crate::protocol::{self, Decision, HookRequest};
use crate::rx::Re;
use crate::shlex;
use serde_json::Value;
use std::path::Path;

/// Content-bearing JSON keys inspected by `content_regex` rules.
const CONTENT_INPUT_KEYS: &[&str] = &[
    "content",
    "new_string",
    "new_str",
    "replacement",
    "Replacement",
    "Content",
    "CodeContent",
    "patch",
    "message",
    "body",
    "text",
];

/// Compiled policy evaluation engine.
#[derive(Default)]
pub struct Engine {
    config: CompiledConfig,
}

impl Engine {
    /// Construct an engine from a pre-compiled configuration.
    pub fn new(config: CompiledConfig) -> Self {
        Self { config }
    }

    /// Parse and compile an engine from a TOML string.
    pub fn from_toml(raw: &str) -> Result<Self, String> {
        parse_config(raw).map(Self::new)
    }

    /// Load and compile an engine from a TOML configuration file on disk.
    pub fn from_file(path: &Path) -> Result<Self, String> {
        load_config(path).map(Self::new)
    }

    /// Borrow the compiled configuration.
    pub fn config(&self) -> &CompiledConfig {
        &self.config
    }

    /// Evaluate a normalised [`HookRequest`] and return a deterministic [`Decision`].
    pub fn evaluate(&self, request: &HookRequest) -> Decision {
        let mut deny_reason: Option<String> = None;
        let mut ask_reason: Option<String> = None;
        let mut contexts: Vec<String> = Vec::new();

        let raw_command = protocol::command_of(&request.tool_input);
        let parsed: Option<ParseResult> = raw_command
            .as_deref()
            .map(|cmd| parse::parse_shell_command(cmd, Some(&request.cwd), None));

        // 1. Handle unparseable shell commands fail-closed according to defaults.on_unparseable.
        let is_unparseable = parsed.as_ref().is_some_and(|p| p.unparseable);
        if let Some(res) = parsed.as_ref()
            && res.unparseable
        {
            let detail = res
                .unparseable_reason
                .as_deref()
                .unwrap_or("shell command could not be parsed safely");
            let msg = format!("unparseable shell command: {detail}");
            match self.config.defaults.on_unparseable {
                UnparseableAction::Deny => record_deny(&mut deny_reason, msg),
                UnparseableAction::Ask => record_ask(&mut ask_reason, msg),
                UnparseableAction::Allow => {}
            }
        }

        // 2. Always evaluate built-in guards before any fast-allow bypass.
        let mut builtin_hit = false;
        let hits: [Option<GuardHit>; 3] = [
            guards::check_secret_read(&self.config.builtins.secret_read, request, parsed.as_ref()),
            guards::check_protected_paths(
                &self.config.builtins.protected_paths,
                request,
                parsed.as_ref(),
            ),
            guards::check_git_commit_trailers(
                &self.config.builtins.git_commit_trailers,
                request,
                parsed.as_ref(),
            ),
        ];
        for hit in hits.into_iter().flatten() {
            builtin_hit = true;
            match hit.action {
                GuardAction::Deny => record_deny(&mut deny_reason, hit.reason),
                GuardAction::Ask => record_ask(&mut ask_reason, hit.reason),
            }
        }

        // 3. Fast-allow bypass (ONLY when no built-in guard triggered and shell parse succeeded).
        if !builtin_hit && !is_unparseable && self.matches_fast_allow(request, parsed.as_ref()) {
            return Decision::Allow;
        }

        // 4. Evaluate declarative rules (pre-sorted by priority descending).
        let paths = guards::extract_all_paths(request, parsed.as_ref());
        let contents = extract_contents(request, parsed.as_ref());

        for rule in &self.config.rules {
            if !rule.enabled {
                continue;
            }
            if !rule_matches(
                rule,
                request,
                raw_command.as_deref(),
                parsed.as_ref(),
                &paths,
                &contents,
            ) {
                continue;
            }
            let reason = if rule.reason.is_empty() {
                format!("matched rule '{}'", rule.id)
            } else {
                rule.reason.clone()
            };
            match rule.action {
                RuleAction::Deny => record_deny(&mut deny_reason, reason),
                RuleAction::Ask => record_ask(&mut ask_reason, reason),
                RuleAction::Context => {
                    if !rule.reason.is_empty() {
                        contexts.push(rule.reason.clone());
                    }
                }
                RuleAction::Allow => {}
            }
        }

        // 5. Deterministic precedence: deny > ask > allow (with collected context on allow).
        if let Some(reason) = deny_reason {
            Decision::Deny { reason }
        } else if let Some(reason) = ask_reason {
            Decision::Ask { reason }
        } else if !contexts.is_empty() {
            Decision::Context {
                context: contexts.join("\n"),
            }
        } else {
            Decision::Allow
        }
    }

    fn matches_fast_allow(&self, request: &HookRequest, parsed: Option<&ParseResult>) -> bool {
        if !request.tool_name.is_empty()
            && self
                .config
                .defaults
                .fast_allow_tools
                .iter()
                .any(|t| t == &request.tool_name)
        {
            return true;
        }

        if let Some(res) = parsed
            && !self.config.defaults.fast_allow_commands.is_empty()
            && !res.commands.is_empty()
            && res.redirects.is_empty()
            && res.commands.iter().all(|cmd| {
                self.config
                    .defaults
                    .fast_allow_commands
                    .iter()
                    .any(|prefix| command_matches_prefix(cmd, prefix))
            })
        {
            return true;
        }

        false
    }
}

fn record_deny(slot: &mut Option<String>, reason: String) {
    if slot.is_none() {
        *slot = Some(reason);
    }
}

fn record_ask(slot: &mut Option<String>, reason: String) {
    if slot.is_none() {
        *slot = Some(reason);
    }
}

fn command_matches_prefix(cmd: &ParsedCommand, prefix: &[String]) -> bool {
    if prefix.is_empty() || cmd.seg.len() < prefix.len() {
        return false;
    }
    if path::basename(&cmd.seg[0]) != prefix[0] {
        return false;
    }
    cmd.seg[1..prefix.len()] == prefix[1..]
}

fn regex_matches(re: &Re, text: &str, fail_closed_on_err: bool) -> bool {
    re.is_match(text).unwrap_or(fail_closed_on_err)
}

fn extract_contents(request: &HookRequest, parsed: Option<&ParseResult>) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(map) = request.tool_input.as_object() {
        for &key in CONTENT_INPUT_KEYS {
            if let Some(Value::String(s)) = map.get(key)
                && !s.is_empty()
            {
                out.push(s.clone());
            }
        }
    }
    if let Some(res) = parsed {
        for cmd in &res.commands {
            out.extend(guards::extract_git_commit_messages(cmd));
        }
    }
    // Also expose serialized tool_input so rules matching arbitrary tool inputs work cleanly.
    if !request.tool_input.is_null() {
        let serialized = request.tool_input.to_string();
        if serialized != "{}" {
            out.push(serialized);
        }
    }
    out
}

fn rule_matches(
    rule: &CompiledRule,
    request: &HookRequest,
    raw_command: Option<&str>,
    parsed: Option<&ParseResult>,
    paths: &[String],
    contents: &[String],
) -> bool {
    let fail_closed = matches!(rule.action, RuleAction::Deny | RuleAction::Ask);

    // Event filter.
    if let Some(events) = &rule.events
        && !events.iter().any(|e| e.matches(&request.event))
    {
        return false;
    }

    // Tool filter (exact name or regex).
    if let Some(tools) = &rule.tools
        && !tools
            .iter()
            .any(|re| regex_matches(re, &request.tool_name, fail_closed))
    {
        return false;
    }

    // Command head filter (parsed shell command basenames).
    if let Some(heads) = &rule.command_head {
        let Some(res) = parsed else {
            return false;
        };
        let matched = res.commands.iter().any(|cmd| {
            cmd.seg
                .first()
                .map(|s| path::basename(s))
                .is_some_and(|base| heads.iter().any(|h| h == &base))
        });
        if !matched {
            return false;
        }
    }

    // Command regex filter (matches normalised parsed argv string or raw command).
    if let Some(cmd_re) = &rule.command_regex {
        let Some(raw_cmd) = raw_command else {
            return false;
        };
        let mut matched = regex_matches(cmd_re, raw_cmd, fail_closed);
        if !matched && let Some(res) = parsed {
            matched = res.commands.iter().any(|cmd| {
                let norm = shlex::join(&cmd.seg);
                let plain = cmd.seg.join(" ");
                regex_matches(cmd_re, &norm, fail_closed)
                    || regex_matches(cmd_re, &plain, fail_closed)
            });
        }
        if !matched {
            return false;
        }
    }

    // Path glob filter.
    if let Some(globs) = &rule.path_globs {
        let matched = paths
            .iter()
            .any(|p| globs.iter().any(|g| g.matches(p, true)));
        if !matched {
            return false;
        }
    }

    // Path regex filter.
    if let Some(path_re) = &rule.path_regex {
        let matched = paths.iter().any(|p| regex_matches(path_re, p, fail_closed));
        if !matched {
            return false;
        }
    }

    // Content regex filter.
    if let Some(content_re) = &rule.content_regex {
        let matched = contents
            .iter()
            .any(|c| regex_matches(content_re, c, fail_closed));
        if !matched {
            return false;
        }
    }

    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::parse_request;
    use serde_json::json;

    fn eval_req(engine: &Engine, payload: Value) -> Decision {
        let req = parse_request(payload, false);
        engine.evaluate(&req)
    }

    #[test]
    fn test_unparseable_command_fails_closed_by_default() {
        let engine = Engine::default();
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo 'unterminated"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Ask { .. }), "got {dec:?}");

        let deny_engine = Engine::from_toml("[defaults]\non_unparseable = \"deny\"\n").unwrap();
        let dec = eval_req(
            &deny_engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo 'unterminated"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");
    }

    #[test]
    fn test_secret_read_never_bypassed_by_fast_allow_tools() {
        let engine = Engine::from_toml(
            r#"
[defaults]
fast_allow_tools = ["Read"]

[builtins.secret_read]
enabled = true
"#,
        )
        .unwrap();

        // Reading .env via Read must be denied even though Read is in fast_allow_tools.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/workspace/app/.env"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Reading a normal source file via Read is allowed.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/workspace/app/src/main.rs"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(dec, Decision::Allow);
    }

    #[test]
    fn test_secret_read_shell_commands_and_cwd_tracking() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true
"#,
        )
        .unwrap();

        for cmd in [
            "cat .env",
            "head -n 5 .env.production",
            "base64 /home/demo/.ssh/id_ed25519",
            "grep KEY /home/demo/.aws/credentials",
            "cd /workspace/secrets && xxd server.key",
            "wc -l < .netrc",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for {cmd:?}, got {dec:?}"
            );
        }

        let safe = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat src/main.rs"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(safe, Decision::Allow);
    }

    #[test]
    fn test_protected_paths_tools_commands_and_redirections() {
        let engine = Engine::from_toml(
            r#"
[builtins.protected_paths]
enabled = true
paths = ["/workspace/locked", "/etc/**"]
"#,
        )
        .unwrap();

        // Write tool on protected path -> Deny.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/workspace/locked/config.toml", "content": "x"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Shell mutations and output redirection -> Deny.
        for cmd in [
            "rm -f /workspace/locked/file.txt",
            "mv /workspace/locked/a /tmp/b",
            "cp /tmp/a /workspace/locked/b",
            "chmod 777 /etc/hosts",
            "echo bad > /workspace/locked/out.txt",
            "echo bad | tee /workspace/locked/out.txt",
            "cd /workspace && echo x >> locked/out.txt",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for {cmd:?}, got {dec:?}"
            );
        }

        // Reading from protected path (cat, cp FROM protected to /tmp) -> Allow.
        for cmd in [
            "cat /workspace/locked/file.txt",
            "cp /workspace/locked/file.txt /tmp/copy.txt",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/workspace/app"
                }),
            );
            assert_eq!(dec, Decision::Allow, "expected allow for {cmd:?}");
        }
    }

    #[test]
    fn test_git_commit_trailers_builtin() {
        let engine = Engine::from_toml(
            r#"
[builtins.git_commit_trailers]
enabled = true
forbidden_patterns = ["(?im)^Co-Authored-By:"]
"#,
        )
        .unwrap();

        for cmd in [
            "git commit -m 'feat: demo\n\nCo-Authored-By: Bot <bot@example.com>'",
            "git -C /workspace/app commit -am 'fix: x\n\nco-authored-by: Bot'",
            "git commit --message='chore: y\nCo-Authored-By: Someone'",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for {cmd:?}, got {dec:?}"
            );
        }

        let clean = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git commit -m 'feat: clean commit message'"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(clean, Decision::Allow);
    }

    #[test]
    fn test_precedence_deny_over_ask_over_allow_and_context() {
        let engine = Engine::from_toml(
            r#"
[[rules]]
id = "allow-git"
priority = 100
command_head = ["git"]
action = "allow"
reason = "git allowed"

[[rules]]
id = "ask-push"
priority = 50
command_head = ["git"]
command_regex = "\\bpush\\b"
action = "ask"
reason = "Confirm push"

[[rules]]
id = "deny-force-push"
priority = 10
command_head = ["git"]
command_regex = "--force"
action = "deny"
reason = "Force push denied"

[[rules]]
id = "ctx-git"
priority = 1
command_head = ["git"]
action = "context"
reason = "Remember to check CI"
"#,
        )
        .unwrap();

        // Force push matches allow + ask + deny + context -> Deny wins!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git push --force origin main"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(
            dec,
            Decision::Deny {
                reason: "Force push denied".into()
            }
        );

        // Normal push matches allow + ask + context -> Ask wins!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git push origin feature"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(
            dec,
            Decision::Ask {
                reason: "Confirm push".into()
            }
        );

        // git status matches allow + context -> Context collected on allow!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git status"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(
            dec,
            Decision::Context {
                context: "Remember to check CI".into()
            }
        );
    }
}
