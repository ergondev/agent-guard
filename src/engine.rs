//! Policy evaluation engine combining shell parsing, built-in guards,
//! fast-allow checks, and priority-ordered declarative rules with deterministic
//! `deny > ask > allow` precedence.

use crate::audit::{DecisionSource, EvaluationReport};
use crate::config::{
    CompiledConfig, CompiledRule, GuardAction, RuleAction, UnparseableAction, load_config,
    parse_config,
};
use crate::guards::{self, GuardHit};
use crate::parse::{self, ParseResult, ParsedCommand};
use crate::path;
use crate::plugin::{self, PluginDecision};
use crate::protocol::{self, Decision, HookEvent, HookRequest};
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

/// Options controlling policy evaluation behaviour for callers such as `agent-guard mcp`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvaluateOptions {
    /// When `true`, matching external subprocess policy plugins are not executed,
    /// while still preserving `has_matching_plugin` semantics (disabling `fast_allow`
    /// bypasses and recording skipped plugin IDs on [`EvaluationReport`]).
    pub skip_plugins: bool,
    /// When `false`, shell parsing and path expansion do not fall back to the host
    /// process environment (`std::env::var` / `HOME`).
    pub allow_process_env: bool,
}

impl Default for EvaluateOptions {
    fn default() -> Self {
        Self {
            skip_plugins: false,
            allow_process_env: true,
        }
    }
}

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

    /// Load, merge, and compile an engine from layered policy packs.
    pub fn from_options(opts: &crate::policy_pack::LoadOptions) -> Result<Self, String> {
        crate::policy_pack::load_layered_config(opts).map(Self::new)
    }

    /// Borrow the compiled configuration.
    pub fn config(&self) -> &CompiledConfig {
        &self.config
    }

    /// Evaluate a normalised [`HookRequest`] and return a deterministic [`Decision`].
    pub fn evaluate(&self, request: &HookRequest) -> Decision {
        self.evaluate_with_report(request).decision
    }

    /// Evaluate a normalised [`HookRequest`] and return a structured [`EvaluationReport`]
    /// containing both the [`Decision`] and attribution metadata for audit/diagnostics.
    pub fn evaluate_with_report(&self, request: &HookRequest) -> EvaluationReport {
        self.evaluate_with_options(request, EvaluateOptions::default())
    }

    /// Evaluate a normalised [`HookRequest`] with explicit execution options (for example,
    /// skipping external policy plugins or disabling host environment fallback in MCP dry-runs).
    pub fn evaluate_with_options(
        &self,
        request: &HookRequest,
        opts: EvaluateOptions,
    ) -> EvaluationReport {
        let mut deny: Option<ReasonHit> = None;
        let mut block_stop: Option<BlockStopHit> = None;
        let mut ask: Option<ReasonHit> = None;
        let mut rewrite: Option<RewriteHit> = None;
        let mut contexts: Vec<ContextHit> = Vec::new();
        let mut explicit_allow_rule: Option<String> = None;
        let mut explicit_allow_plugin: Option<String> = None;

        let raw_command = protocol::command_of(&request.tool_input);
        let parsed: Option<ParseResult> = raw_command.as_deref().map(|cmd| {
            parse::parse_shell_command_with_env_fallback(
                cmd,
                Some(&request.cwd),
                None,
                opts.allow_process_env,
            )
        });
        let unparseable = parsed.as_ref().is_some_and(|p| p.unparseable);

        let matching_plugins: Vec<String> = self
            .config
            .plugins
            .iter()
            .filter(|p| p.matches(request))
            .map(|p| p.id.clone())
            .collect();
        let has_matching_plugin = !matching_plugins.is_empty();
        let static_eval = self.evaluate_static_checks(
            request,
            raw_command.as_deref(),
            parsed.as_ref(),
            !has_matching_plugin,
        );
        if static_eval.fast_allowed {
            return EvaluationReport {
                decision: Decision::Allow,
                source: DecisionSource::FastAllow,
                guard: None,
                rule_id: None,
                plugin_id: None,
                gate_id: None,
                rule_reason: None,
                unparseable,
                skipped_plugins: Vec::new(),
            };
        }
        if let Some(hit) = static_eval.deny {
            record_hit(&mut deny, hit);
        }
        if let Some(hit) = static_eval.ask {
            record_hit(&mut ask, hit);
        }
        if explicit_allow_rule.is_none() {
            explicit_allow_rule = static_eval.allow_rule_id;
        }
        contexts.extend(static_eval.contexts);

        // Short-circuit before spawning external plugins if a built-in guard or declarative rule
        // already denied this call: no plugin can override a deny, and skipping plugins ensures
        // a slow or hanging plugin can never risk losing an existing deny.
        if let Some(hit) = deny {
            let rule_reason = (hit.source == DecisionSource::Rule).then(|| hit.reason.clone());
            return EvaluationReport {
                decision: Decision::Deny { reason: hit.reason },
                source: hit.source,
                guard: hit.guard,
                rule_id: hit.rule_id,
                plugin_id: hit.plugin_id,
                gate_id: None,
                rule_reason,
                unparseable,
                skipped_plugins: Vec::new(),
            };
        }

        // Evaluate matching external subprocess policy plugins within a shared wall-clock budget,
        // unless the caller explicitly requested plugin skipping (e.g. MCP dry-run).
        let is_stop = request.event == HookEvent::Stop;
        let mut skipped_plugins = Vec::new();
        if has_matching_plugin && opts.skip_plugins {
            skipped_plugins = matching_plugins;
        } else if has_matching_plugin {
            let plugin_budget_deadline = std::time::Instant::now()
                + std::time::Duration::from_millis(plugin::MAX_TOTAL_PLUGIN_BUDGET_MS);
            match plugin::build_plugin_payload(request, parsed.as_ref()) {
                Ok(payload) => {
                    for plugin in &self.config.plugins {
                        if !plugin.matches(request) {
                            continue;
                        }
                        let mut pdec = plugin::evaluate_plugin_with_deadline_opts(
                            plugin,
                            &payload,
                            plugin_budget_deadline,
                            is_stop,
                        );
                        if matches!(pdec, PluginDecision::Rewrite { .. })
                            && request.event != HookEvent::PreToolUse
                        {
                            let detail = if is_stop {
                                format!("policy plugin '{}' failed", plugin.id)
                            } else {
                                format!(
                                    "plugin '{}' returned rewrite on non-PreToolUse event",
                                    plugin.id
                                )
                            };
                            pdec = plugin::plugin_error_decision(plugin, detail);
                        }
                        match pdec {
                            PluginDecision::Deny { reason, context } => {
                                record_hit(&mut deny, ReasonHit::plugin(plugin.id.clone(), reason));
                                if let Some(ctx) = context {
                                    contexts.push(ContextHit::plugin(plugin.id.clone(), ctx));
                                }
                                break;
                            }
                            PluginDecision::BlockStop {
                                reason,
                                gate_id,
                                context,
                            } => {
                                if block_stop.is_none() {
                                    block_stop = Some(BlockStopHit {
                                        reason,
                                        gate_id,
                                        plugin_id: plugin.id.clone(),
                                    });
                                }
                                if let Some(ctx) = context {
                                    contexts.push(ContextHit::plugin(plugin.id.clone(), ctx));
                                }
                            }
                            PluginDecision::Ask { reason, context } => {
                                record_hit(&mut ask, ReasonHit::plugin(plugin.id.clone(), reason));
                                if let Some(ctx) = context {
                                    contexts.push(ContextHit::plugin(plugin.id.clone(), ctx));
                                }
                            }
                            PluginDecision::Rewrite {
                                updated_input,
                                reason,
                                context,
                            } => {
                                match &rewrite {
                                    Some(prev) if prev.updated_input != updated_input => {
                                        record_hit(
                                            &mut ask,
                                            ReasonHit::plugin(
                                                plugin.id.clone(),
                                                "conflicting input rewrites returned by multiple policy plugins".into(),
                                            ),
                                        );
                                    }
                                    None => {
                                        rewrite = Some(RewriteHit {
                                            updated_input,
                                            reason,
                                            plugin_id: plugin.id.clone(),
                                        });
                                    }
                                    _ => {}
                                }
                                if let Some(ctx) = context {
                                    contexts.push(ContextHit::plugin(plugin.id.clone(), ctx));
                                }
                            }
                            PluginDecision::Context { context } => {
                                contexts.push(ContextHit::plugin(plugin.id.clone(), context));
                            }
                            PluginDecision::Allow { context } => {
                                if explicit_allow_plugin.is_none() {
                                    explicit_allow_plugin = Some(plugin.id.clone());
                                }
                                if let Some(ctx) = context {
                                    contexts.push(ContextHit::plugin(plugin.id.clone(), ctx));
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    record_hit(
                        &mut ask,
                        ReasonHit {
                            reason: err,
                            source: DecisionSource::Plugin,
                            guard: None,
                            rule_id: None,
                            plugin_id: None,
                        },
                    );
                }
            }
        }

        // Deterministic precedence: deny > block_stop > ask > rewrite > context > allow.
        if let Some(hit) = deny {
            let rule_reason = (hit.source == DecisionSource::Rule).then(|| hit.reason.clone());
            EvaluationReport {
                decision: Decision::Deny { reason: hit.reason },
                source: hit.source,
                guard: hit.guard,
                rule_id: hit.rule_id,
                plugin_id: hit.plugin_id,
                gate_id: None,
                rule_reason,
                unparseable,
                skipped_plugins,
            }
        } else if let Some(hit) = block_stop {
            EvaluationReport {
                decision: Decision::BlockStop {
                    reason: hit.reason,
                    gate_id: hit.gate_id.clone(),
                },
                source: DecisionSource::Plugin,
                guard: None,
                rule_id: None,
                plugin_id: Some(hit.plugin_id),
                gate_id: hit.gate_id,
                rule_reason: None,
                unparseable,
                skipped_plugins,
            }
        } else if let Some(hit) = ask {
            let rule_reason = (hit.source == DecisionSource::Rule).then(|| hit.reason.clone());
            EvaluationReport {
                decision: Decision::Ask { reason: hit.reason },
                source: hit.source,
                guard: hit.guard,
                rule_id: hit.rule_id,
                plugin_id: hit.plugin_id,
                gate_id: None,
                rule_reason,
                unparseable,
                skipped_plugins,
            }
        } else if let Some(rw) = rewrite {
            // Re-evaluate the rewritten input against all built-in guards and declarative rules
            // (including input alias normalisation and unparseable shell checks) so a plugin
            // rewrite can never bypass policy.
            let mut normalised_input = rw.updated_input.clone();
            if let Some(map) = normalised_input.as_object_mut() {
                protocol::apply_input_aliases(map);
            }
            let rewritten_req = HookRequest {
                event: request.event.clone(),
                raw_event: request.raw_event.clone(),
                tool_name: request.tool_name.clone(),
                tool_input: normalised_input,
                cwd: request.cwd.clone(),
                raw: request.raw.clone(),
            };
            let rewritten_cmd = protocol::command_of(&rewritten_req.tool_input);
            let rewritten_parsed = rewritten_cmd.as_deref().map(|cmd| {
                parse::parse_shell_command_with_env_fallback(
                    cmd,
                    Some(&rewritten_req.cwd),
                    None,
                    opts.allow_process_env,
                )
            });
            let rw_unparseable =
                unparseable || rewritten_parsed.as_ref().is_some_and(|p| p.unparseable);
            let rw_eval = self.evaluate_static_checks(
                &rewritten_req,
                rewritten_cmd.as_deref(),
                rewritten_parsed.as_ref(),
                false,
            );
            if let Some(hit) = rw_eval.deny {
                let rule_reason = (hit.source == DecisionSource::Rule).then(|| hit.reason.clone());
                EvaluationReport {
                    decision: Decision::Deny { reason: hit.reason },
                    source: hit.source,
                    guard: hit.guard,
                    rule_id: hit.rule_id,
                    plugin_id: Some(rw.plugin_id),
                    gate_id: None,
                    rule_reason,
                    unparseable: rw_unparseable,
                    skipped_plugins,
                }
            } else if let Some(hit) = rw_eval.ask {
                let rule_reason = (hit.source == DecisionSource::Rule).then(|| hit.reason.clone());
                EvaluationReport {
                    decision: Decision::Ask { reason: hit.reason },
                    source: hit.source,
                    guard: hit.guard,
                    rule_id: hit.rule_id,
                    plugin_id: Some(rw.plugin_id),
                    gate_id: None,
                    rule_reason,
                    unparseable: rw_unparseable,
                    skipped_plugins,
                }
            } else {
                EvaluationReport {
                    decision: Decision::Rewrite {
                        updated_input: rw.updated_input,
                        reason: rw.reason,
                    },
                    source: DecisionSource::Plugin,
                    guard: None,
                    rule_id: None,
                    plugin_id: Some(rw.plugin_id),
                    gate_id: None,
                    rule_reason: None,
                    unparseable: rw_unparseable,
                    skipped_plugins,
                }
            }
        } else if !contexts.is_empty() {
            let first = &contexts[0];
            let source = first.source;
            let rule_id = first.rule_id.clone();
            let plugin_id = first.plugin_id.clone();
            let rule_only_ctx = contexts
                .iter()
                .filter(|c| c.source == DecisionSource::Rule)
                .map(|c| c.text.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            let rule_reason = if source == DecisionSource::Rule && !rule_only_ctx.is_empty() {
                Some(rule_only_ctx)
            } else {
                None
            };
            let joined = contexts
                .into_iter()
                .map(|c| c.text)
                .collect::<Vec<_>>()
                .join("\n");
            EvaluationReport {
                decision: Decision::Context { context: joined },
                source,
                guard: None,
                rule_id,
                plugin_id,
                gate_id: None,
                rule_reason,
                unparseable,
                skipped_plugins,
            }
        } else if let Some(rule_id) = explicit_allow_rule {
            EvaluationReport {
                decision: Decision::Allow,
                source: DecisionSource::Rule,
                guard: None,
                rule_id: Some(rule_id),
                plugin_id: None,
                gate_id: None,
                rule_reason: None,
                unparseable,
                skipped_plugins,
            }
        } else if let Some(plugin_id) = explicit_allow_plugin {
            EvaluationReport {
                decision: Decision::Allow,
                source: DecisionSource::Plugin,
                guard: None,
                rule_id: None,
                plugin_id: Some(plugin_id),
                gate_id: None,
                rule_reason: None,
                unparseable,
                skipped_plugins,
            }
        } else {
            EvaluationReport {
                decision: Decision::Allow,
                source: DecisionSource::Default,
                guard: None,
                rule_id: None,
                plugin_id: None,
                gate_id: None,
                rule_reason: None,
                unparseable,
                skipped_plugins,
            }
        }
    }

    fn evaluate_static_checks(
        &self,
        request: &HookRequest,
        raw_command: Option<&str>,
        parsed: Option<&ParseResult>,
        allow_fast_bypass: bool,
    ) -> StaticEval {
        let mut deny: Option<ReasonHit> = None;
        let mut ask: Option<ReasonHit> = None;
        let mut contexts: Vec<ContextHit> = Vec::new();
        let mut allow_rule_id: Option<String> = None;

        // 1. Handle unparseable shell commands fail-closed according to defaults.on_unparseable.
        let is_unparseable = parsed.is_some_and(|p| p.unparseable);
        if let Some(res) = parsed
            && res.unparseable
        {
            let detail = res
                .unparseable_reason
                .as_deref()
                .unwrap_or("shell command could not be parsed safely");
            let msg = format!("unparseable shell command: {detail}");
            let hit = ReasonHit {
                reason: msg,
                source: DecisionSource::Unparseable,
                guard: None,
                rule_id: None,
                plugin_id: None,
            };
            match self.config.defaults.on_unparseable {
                UnparseableAction::Deny => record_hit(&mut deny, hit),
                UnparseableAction::Ask => record_hit(&mut ask, hit),
                UnparseableAction::Allow => {}
            }
        }

        // 2. Always evaluate built-in guards before any fast-allow bypass.
        let mut builtin_hit = false;
        let hits: [Option<GuardHit>; 3] = [
            guards::check_secret_read(&self.config.builtins.secret_read, request, parsed),
            guards::check_protected_paths(&self.config.builtins.protected_paths, request, parsed),
            guards::check_git_commit_trailers(
                &self.config.builtins.git_commit_trailers,
                request,
                parsed,
            ),
        ];
        for hit in hits.into_iter().flatten() {
            builtin_hit = true;
            let rh = ReasonHit {
                reason: hit.reason,
                source: DecisionSource::Builtin,
                guard: Some(hit.guard.to_string()),
                rule_id: None,
                plugin_id: None,
            };
            match hit.action {
                GuardAction::Deny => record_hit(&mut deny, rh),
                GuardAction::Ask => record_hit(&mut ask, rh),
            }
        }

        // 3. Fast-allow bypass (ONLY when allowed, no built-in guard triggered, shell parse
        // succeeded, and no enabled external policy plugin matches this request).
        if allow_fast_bypass
            && !builtin_hit
            && !is_unparseable
            && self.matches_fast_allow(request, parsed)
        {
            return StaticEval {
                deny: None,
                ask: None,
                contexts: Vec::new(),
                allow_rule_id: None,
                fast_allowed: true,
            };
        }

        // 4. Evaluate declarative rules (pre-sorted by priority descending).
        let paths = guards::extract_all_paths(request, parsed);
        let contents = extract_contents(request, parsed);

        for rule in &self.config.rules {
            if !rule.enabled {
                continue;
            }
            if !rule_matches(rule, request, raw_command, parsed, &paths, &contents) {
                continue;
            }
            let reason = if rule.reason.is_empty() {
                format!("matched rule '{}'", rule.id)
            } else {
                rule.reason.clone()
            };
            let rh = ReasonHit {
                reason,
                source: DecisionSource::Rule,
                guard: None,
                rule_id: Some(rule.id.clone()),
                plugin_id: None,
            };
            match rule.action {
                RuleAction::Deny => record_hit(&mut deny, rh),
                RuleAction::Ask => record_hit(&mut ask, rh),
                RuleAction::Context => {
                    if !rule.reason.is_empty() {
                        contexts.push(ContextHit {
                            text: rule.reason.clone(),
                            source: DecisionSource::Rule,
                            rule_id: Some(rule.id.clone()),
                            plugin_id: None,
                        });
                    }
                }
                RuleAction::Allow => {
                    if allow_rule_id.is_none() {
                        allow_rule_id = Some(rule.id.clone());
                    }
                }
            }
        }

        StaticEval {
            deny,
            ask,
            contexts,
            allow_rule_id,
            fast_allowed: false,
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

struct ReasonHit {
    reason: String,
    source: DecisionSource,
    guard: Option<String>,
    rule_id: Option<String>,
    plugin_id: Option<String>,
}

impl ReasonHit {
    fn plugin(plugin_id: String, reason: String) -> Self {
        Self {
            reason,
            source: DecisionSource::Plugin,
            guard: None,
            rule_id: None,
            plugin_id: Some(plugin_id),
        }
    }
}

struct BlockStopHit {
    reason: String,
    gate_id: Option<String>,
    plugin_id: String,
}

struct RewriteHit {
    updated_input: Value,
    reason: String,
    plugin_id: String,
}

struct ContextHit {
    text: String,
    source: DecisionSource,
    rule_id: Option<String>,
    plugin_id: Option<String>,
}

impl ContextHit {
    fn plugin(plugin_id: String, text: String) -> Self {
        Self {
            text,
            source: DecisionSource::Plugin,
            rule_id: None,
            plugin_id: Some(plugin_id),
        }
    }
}

struct StaticEval {
    deny: Option<ReasonHit>,
    ask: Option<ReasonHit>,
    contexts: Vec<ContextHit>,
    allow_rule_id: Option<String>,
    fast_allowed: bool,
}

fn record_hit(slot: &mut Option<ReasonHit>, hit: ReasonHit) {
    if slot.is_none() {
        *slot = Some(hit);
    }
}

fn has_dangerous_git_fast_allow_flag(seg: &[String]) -> bool {
    for arg in seg.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if matches!(
            arg.as_str(),
            "--no-index"
                | "--output"
                | "-c"
                | "--config-env"
                | "--exec-path"
                | "--git-dir"
                | "--work-tree"
                | "--ext-diff"
        ) || arg.starts_with("--output=")
            || arg.starts_with("-c=")
            || arg.starts_with("--config-env=")
            || arg.starts_with("--exec-path=")
            || arg.starts_with("--git-dir=")
            || arg.starts_with("--work-tree=")
        {
            return true;
        }
    }
    false
}

fn command_matches_prefix(cmd: &ParsedCommand, prefix: &[String]) -> bool {
    if prefix.is_empty() || cmd.seg.len() < prefix.len() {
        return false;
    }
    // Reject commands with any inline or preceding shell environment assignments (e.g. GIT_EXTERNAL_DIFF=...).
    if !cmd.assigns.is_empty() || !cmd.env.is_empty() {
        return false;
    }
    // Command head must be a bare command name (no `/` such as `/tmp/x/git`).
    let head = &cmd.seg[0];
    if head.contains('/') || head != &prefix[0] {
        return false;
    }
    // Reject any unresolved shell expansions or glob metacharacters in command tokens.
    if cmd.seg.iter().any(|tok| {
        guards::has_unresolved_shell_expansion(tok)
            || parse::expand_path_with_process_env(Some(tok), &cmd.env, cmd.allow_process_env)
                .is_none()
    }) {
        return false;
    }
    // Reject dangerous git flags from fast-allow.
    if head == "git" && has_dangerous_git_fast_allow_flag(&cmd.seg) {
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

    #[test]
    fn test_h1_unresolved_shell_expansion_and_unknown_cwd_fail_closed() {
        let engine = Engine::from_toml(
            r#"
[defaults]
on_unparseable = "allow"

[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**", "/workspace/readonly"]
"#,
        )
        .unwrap();

        // Unresolved glob, brace, variable, and command-substitution expansions fail closed.
        for cmd in [
            "cat .env*",
            "cat {.env,}",
            "cat \"$f\"",
            "cat $(echo .env)",
            "rm /etc/*",
            "rm \"$TARGET\"",
            "echo x > \"$OUT\"",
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
                matches!(dec, Decision::Deny { .. } | Decision::Ask { .. }),
                "expected fail-closed for {cmd:?}, got {dec:?}"
            );
        }

        // Unknown cwd after dynamic `cd` must NEVER fall back to request.cwd for relative paths.
        for cmd in [
            "cd \"$(echo /etc)\" && cat hosts",
            "cd \"$(echo /etc)\" && rm hosts",
            "cd \"$(echo /etc)\" && echo x > hosts",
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
                matches!(dec, Decision::Deny { .. } | Decision::Ask { .. }),
                "expected fail-closed for unknown cwd in {cmd:?}, got {dec:?}"
            );
        }

        // Safe absolute path after dynamic `cd` is still allowed.
        let safe_abs = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cd \"$(echo /etc)\" && cat /workspace/app/src/main.rs"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(safe_abs, Decision::Allow);
    }

    #[cfg(unix)]
    #[test]
    fn test_h2_symlink_canonicalisation_blocks_secret_read_and_protected_paths() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "agent_guard_h2_symlink_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Symlink `n -> .env` (existing target) and `d -> .env.local` (dangling target).
        std::fs::write(base.join(".env"), "SECRET=1\n").unwrap();
        let link_env = base.join("n");
        symlink(base.join(".env"), &link_env).unwrap();
        let link_dangling = base.join("d");
        symlink(base.join(".env.local"), &link_dangling).unwrap();

        // Symlink `e -> /etc`.
        let link_etc = base.join("e");
        symlink("/etc", &link_etc).unwrap();

        let engine = Engine::from_toml(
            r#"
[defaults]
fast_allow_tools = ["Read"]

[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        // Read `n` -> resolves to `.env` -> Denied!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "n"},
                "cwd": base.to_string_lossy()
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Read dangling symlink `d -> .env.local` -> Denied!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "d"},
                "cwd": base.to_string_lossy()
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Write `e/hosts` -> resolves to `/etc/hosts` -> Denied against `/etc/**`!
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": format!("{}/hosts", link_etc.display()), "content": "x"},
                "cwd": base.to_string_lossy()
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_h3_directory_itself_and_ancestor_deletion_blocked() {
        let engine = Engine::from_toml(
            r#"
[builtins.protected_paths]
enabled = true
paths = ["/etc/**", "/workspace/readonly"]
"#,
        )
        .unwrap();

        for cmd in [
            "rm -rf /etc",
            "rm -rf /workspace",
            "rmdir /workspace",
            "mv /workspace /tmp/moved",
            "chmod -R 777 /workspace",
            "chown -R root /workspace",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/tmp"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for {cmd:?}, got {dec:?}"
            );
        }

        // Sibling directory deletion is still allowed.
        let sibling = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "rm -rf /workspace/scratch"},
                "cwd": "/tmp"
            }),
        );
        assert_eq!(sibling, Decision::Allow);
    }

    #[test]
    fn test_h4_fast_allow_hardening_rejects_dangerous_git_and_env_and_paths() {
        let engine = Engine::from_toml(
            r#"
[defaults]
fast_allow_commands = ["git status", "git diff"]

[[rules]]
id = "deny-all-git-if-not-fast-allowed"
command_head = ["git"]
action = "deny"
reason = "reached declarative rule"
"#,
        )
        .unwrap();

        // Plain bare git status / git diff ARE fast-allowed.
        for safe in ["git status", "git status --short", "git diff HEAD"] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": safe},
                    "cwd": "/workspace/app"
                }),
            );
            assert_eq!(dec, Decision::Allow, "expected fast-allow for {safe:?}");
        }

        // Dangerous flags, path-qualified heads, env assignments, and expansions are NOT fast-allowed.
        for blocked in [
            "git diff --no-index /dev/null .env",
            "git diff --output=/etc/x",
            "git diff --output /etc/x",
            "/tmp/x/git status",
            "GIT_EXTERNAL_DIFF=cmd git diff",
            "git -c core.pager=cat status",
            "git --git-dir=/tmp/repo status",
            "git --work-tree=/etc status",
            "git diff --ext-diff",
            "git status $UNRESOLVED",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": blocked},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected NOT fast-allowed for {blocked:?}, got {dec:?}"
            );
        }
    }

    #[test]
    fn test_h5_tool_path_coverage_absolute_path_grep_glob_and_apply_patch() {
        let engine = Engine::from_toml(
            r#"
[defaults]
fast_allow_tools = ["Read", "Grep", "Glob"]

[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**", "/workspace/readonly"]
"#,
        )
        .unwrap();

        // absolute_path on Read and Write.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"absolute_path": "/workspace/app/.env"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"absolute_path": "/etc/hosts", "content": "x"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Grep { glob: ".env*" } and Glob { pattern: "**/.env*" } denied and NOT fast-allowed.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Grep",
                "tool_input": {"pattern": "SECRET", "glob": ".env*"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Glob",
                "tool_input": {"pattern": "**/.env*"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(matches!(dec, Decision::Deny { .. }), "got {dec:?}");

        // Safe Grep and Glob are allowed.
        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Grep",
                "tool_input": {"pattern": ".*", "glob": "*.rs"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(dec, Decision::Allow);

        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Glob",
                "tool_input": {"pattern": "**/*.rs"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(dec, Decision::Allow);

        // apply_patch target extraction for Update, Add, Delete, Move, and secret_read.
        for patch in [
            "*** Begin Patch\n*** Update File: /etc/hosts\n@@\n-a\n+b\n*** End Patch",
            "*** Begin Patch\n*** Add File: /workspace/readonly/new.txt\n+hi\n*** End Patch",
            "*** Begin Patch\n*** Delete File: /etc/passwd\n*** End Patch",
            "*** Begin Patch\n*** Update File: src/a.rs\n*** Move to: /etc/evil.rs\n*** End Patch",
            "*** Begin Patch\n*** Update File: .env\n@@\n-A=1\n+A=2\n*** End Patch",
        ] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "apply_patch",
                    "tool_input": {"patch": patch},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for patch {patch:?}, got {dec:?}"
            );
        }
    }

    #[test]
    fn test_medium_git_commit_trailers_and_arg_cap() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true

[builtins.git_commit_trailers]
enabled = true
forbidden_patterns = ["(?im)^Co-Authored-By:"]
"#,
        )
        .unwrap();

        // --trailer and --trailer= blocked.
        for cmd in [
            "git commit -m 'feat: ok' --trailer 'Co-Authored-By: Bot <b@e.com>'",
            "git commit -m 'feat: ok' --trailer='Co-Authored-By: Bot'",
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

        // -F, --file, and dynamic -m "$MSG" fail closed with Ask.
        for cmd in [
            "git commit -F msg.txt",
            "git commit --file=msg.txt",
            "git commit -m \"$MSG\"",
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
                matches!(dec, Decision::Ask { .. }),
                "expected ask for {cmd:?}, got {dec:?}"
            );
        }

        // Oversized argument count (>512) caps collection and fails closed on guarded commands.
        let many_args = (0..600)
            .map(|i| format!("file_{i}.txt"))
            .collect::<Vec<_>>()
            .join(" ");
        let cmd = format!("cat {many_args}");
        let parsed = parse::parse_shell_command(&cmd, Some("/workspace/app"), None);
        let extracted = guards::extract_command_paths(&parsed.commands[0], "/workspace/app");
        assert!(extracted.len() <= guards::MAX_COMMAND_PATH_ARGS);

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
            matches!(dec, Decision::Deny { .. } | Decision::Ask { .. }),
            "expected fail-closed for oversized arg count, got {dec:?}"
        );
    }

    #[test]
    fn test_final_h1_codex_apply_patch_via_command_key() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        let dec = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": {
                    "command": "*** Begin Patch\n*** Delete File: /etc/passwd\n*** End Patch"
                },
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec, Decision::Deny { .. }),
            "expected deny for apply_patch command deleting /etc/passwd, got {dec:?}"
        );

        let dec_secret = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "apply_patch",
                "tool_input": {
                    "command": "*** Begin Patch\n*** Update File: .env\n@@\n-A=1\n+A=2\n*** End Patch"
                },
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec_secret, Decision::Deny { .. }),
            "expected deny for apply_patch command touching .env, got {dec_secret:?}"
        );
    }

    #[test]
    fn test_final_h2_provider_tool_names_replace_search_replace_view_read_many_files() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        for tool in ["replace", "search_replace"] {
            let dec = eval_req(
                &engine,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": tool,
                    "tool_input": {"file_path": "/etc/hosts"},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. }),
                "expected deny for {tool} on /etc/hosts, got {dec:?}"
            );
        }

        let dec_view = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "view",
                "tool_input": {"path": ".env"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec_view, Decision::Deny { .. }),
            "expected deny for view on .env, got {dec_view:?}"
        );

        let dec_many = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "read_many_files",
                "tool_input": {"paths": ["README.md", ".env"]},
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec_many, Decision::Deny { .. }),
            "expected deny for read_many_files on .env, got {dec_many:?}"
        );
    }

    #[test]
    fn test_final_h3_unquoted_variable_word_splitting_fails_closed() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        let dec_rm = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "X='-rf /etc'; rm $X"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec_rm, Decision::Deny { .. } | Decision::Ask { .. }),
            "expected fail-closed for word-split rm $X, got {dec_rm:?}"
        );

        let dec_cat = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "F='-n .env'; cat $F"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec_cat, Decision::Deny { .. } | Decision::Ask { .. }),
            "expected fail-closed for word-split cat $F, got {dec_cat:?}"
        );

        // Literal filename with spaces (no variable expansion) remains allowed.
        let dec_safe = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat 'my notes.txt'"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(dec_safe, Decision::Allow);
    }

    #[test]
    fn test_final_h4_dynamic_command_head_fails_closed() {
        let engine_protected = Engine::from_toml(
            r#"
[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        for cmd in [
            "C=rm; $C -rf /etc",
            "/bin/r? -rf /etc",
            "/bin/r* /etc/hosts",
            "/bin/[r]m /etc/hosts",
            "{rm,ls} /etc/hosts",
            "`which rm` /etc/hosts",
        ] {
            let dec = eval_req(
                &engine_protected,
                json!({
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": cmd},
                    "cwd": "/workspace/app"
                }),
            );
            assert!(
                matches!(dec, Decision::Deny { .. } | Decision::Ask { .. }),
                "expected protected_paths fail-closed for {cmd:?}, got {dec:?}"
            );
        }

        let engine_secret = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true
"#,
        )
        .unwrap();

        let dec = eval_req(
            &engine_secret,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "C=cat; $C .env"},
                "cwd": "/workspace/app"
            }),
        );
        assert!(
            matches!(dec, Decision::Deny { .. } | Decision::Ask { .. }),
            "expected secret_read fail-closed for dynamic command head, got {dec:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_final_h5_symlink_dotdot_resolved_before_normpath() {
        use std::os::unix::fs::symlink;

        let base = std::env::temp_dir().join(format!(
            "agent_guard_h5_symlink_dotdot_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();

        // Symlink `l -> /usr/bin`, so `l/../../etc/hosts` resolves to `/etc/hosts`,
        // whereas lexical normpath would collapse `l/..` to `<base>/../etc/hosts`.
        let link_bin = base.join("l");
        symlink("/usr/bin", &link_bin).unwrap();

        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true
patterns = ["/etc/hosts"]

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        let cwd = base.to_string_lossy().into_owned();

        // Shell command: `rm l/../../etc/hosts` -> Denied by protected_paths.
        let dec_rm = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "rm l/../../etc/hosts"},
                "cwd": cwd
            }),
        );
        assert!(
            matches!(dec_rm, Decision::Deny { .. }),
            "expected deny for rm l/../../etc/hosts, got {dec_rm:?}"
        );

        // Shell command: `cat l/../../etc/hosts` -> Denied by secret_read.
        let dec_cat = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cat l/../../etc/hosts"},
                "cwd": cwd
            }),
        );
        assert!(
            matches!(dec_cat, Decision::Deny { .. }),
            "expected deny for cat l/../../etc/hosts, got {dec_cat:?}"
        );

        // Tool write: `Write { file_path: "l/../../etc/hosts" }` -> Denied by protected_paths.
        let dec_write = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "l/../../etc/hosts", "content": "x"},
                "cwd": cwd
            }),
        );
        assert!(
            matches!(dec_write, Decision::Deny { .. }),
            "expected deny for Write l/../../etc/hosts, got {dec_write:?}"
        );

        // Shell output redirect: `echo x > l/../../etc/hosts` -> Denied by protected_paths.
        let dec_redir = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "echo x > l/../../etc/hosts"},
                "cwd": cwd
            }),
        );
        assert!(
            matches!(dec_redir, Decision::Deny { .. }),
            "expected deny for redirect > l/../../etc/hosts, got {dec_redir:?}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn test_final_medium_cp_mv_attached_target_dir_flags() {
        let engine = Engine::from_toml(
            r#"
[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
"#,
        )
        .unwrap();

        for cmd in [
            "cp -t/etc foo.txt",
            "cp -rt/etc foo.txt",
            "cp --target=/etc foo.txt",
            "cp --target /etc foo.txt",
            "cp --target-directory=/etc foo.txt",
            "mv -t/etc foo.txt",
            "mv -ft/etc foo.txt",
            "mv --target=/etc foo.txt",
            "mv --target-directory=/etc foo.txt",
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

        // Safe target directory remains allowed.
        let dec_safe = eval_req(
            &engine,
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "cp -t/workspace/out foo.txt"},
                "cwd": "/workspace/app"
            }),
        );
        assert_eq!(dec_safe, Decision::Allow);
    }
}
