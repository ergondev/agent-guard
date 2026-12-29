//! Lightweight, zero-extra-dependency stdio MCP (Model Context Protocol) server
//! for `agent-guard` policy introspection and dry-run evaluation (`agent-guard mcp`).
//!
//! Speaks newline-delimited JSON-RPC 2.0 over stdin/stdout with bounded message
//! framing (`MAX_MCP_MESSAGE_BYTES`) and exposes four read-only tools:
//! - `guard_check_policy`: validate active layered policy config and summarise layers/guards/counts.
//! - `guard_evaluate`: dry-run a tool call against the policy engine without executing plugins by default.
//! - `guard_explain`: inspect active rules, built-in guards, and registered policy plugins.
//! - `guard_providers`: list supported providers from the manifest and configured overlays.
//!
//! ## Security invariants
//! - All config, policy-dir, and manifest paths are fixed at server startup via CLI flags;
//!   MCP tool arguments never accept arbitrary filesystem paths to load.
//! - External subprocess policy plugins are **disabled by default** in MCP mode unless the
//!   operator explicitly passes `--allow-plugins`.
//! - Stdin lines are read with a strict 1 MiB byte cap so an unterminated or oversized stream
//!   cannot exhaust memory.

use crate::audit::DecisionSource;
use crate::config::{
    CompiledConfig, CompiledRule, GuardAction, RuleAction, RuleEvent, UnparseableAction,
};
use crate::engine::{Engine, EvaluateOptions};
use crate::hookgen;
use crate::parse;
use crate::plugin::{CompiledPlugin, PluginOnError};
use crate::policy_pack::{self, LoadOptions};
use crate::protocol::{self, Decision, HookEvent, HookRequest};
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

/// Maximum allowed size in bytes of a single newline-delimited JSON-RPC message on stdin (1 MiB).
pub const MAX_MCP_MESSAGE_BYTES: usize = 1_048_576;

/// Supported MCP protocol versions (newest first).
const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2024-11-05"];
const DEFAULT_PROTOCOL_VERSION: &str = "2024-11-05";

/// JSON-RPC 2.0 standard error codes.
const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;

/// Maximum parsed command summaries returned by `guard_evaluate`.
const MAX_PARSED_COMMAND_SUMMARIES: usize = 64;

/// Startup configuration for the `agent-guard mcp` stdio server.
#[derive(Clone, Debug, Default)]
pub struct McpServerOptions {
    /// Layered policy loading options (`--config`, `--policy-dir`, `--allow-repo-config`).
    pub load_opts: LoadOptions,
    /// Optional explicit manifest JSON path (`--manifest`).
    pub manifest_path: Option<PathBuf>,
    /// Optional explicit manifest overlay JSON paths (`--manifest-overlay`).
    pub manifest_overlays: Vec<PathBuf>,
    /// Whether `guard_evaluate` is permitted to execute external subprocess policy plugins.
    /// Defaults to `false` (read-only dry-run without spawning subprocesses).
    pub allow_plugins: bool,
}

enum LineRead {
    Eof,
    Line(Vec<u8>),
    TooLarge,
}

fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<LineRead> {
    let mut buf = Vec::new();
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            if buf.is_empty() {
                return Ok(LineRead::Eof);
            }
            return Ok(LineRead::Line(buf));
        }

        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let take = nl_pos + 1;
            if buf.len().saturating_add(take) > max_bytes {
                reader.consume(take);
                return Ok(LineRead::TooLarge);
            }
            buf.extend_from_slice(&available[..nl_pos]);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            reader.consume(take);
            return Ok(LineRead::Line(buf));
        }

        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            reader.consume(avail_len);
            return Ok(LineRead::TooLarge);
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Run the MCP server on process stdin/stdout until EOF or a fatal framing error.
pub fn serve_stdio(opts: &McpServerOptions) -> io::Result<()> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = io::BufReader::new(stdin.lock());
    let mut writer = stdout.lock();
    serve_io(&mut reader, &mut writer, opts)
}

/// Run the MCP server over arbitrary buffered reader/writer streams (used by stdio and tests).
pub fn serve_io<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    opts: &McpServerOptions,
) -> io::Result<()> {
    loop {
        match read_bounded_line(reader, MAX_MCP_MESSAGE_BYTES)? {
            LineRead::Eof => break,
            LineRead::TooLarge => {
                let err = jsonrpc_error(
                    Value::Null,
                    ERR_INVALID_REQUEST,
                    &format!("message exceeds maximum size of {MAX_MCP_MESSAGE_BYTES} bytes"),
                );
                write_frame(writer, &err)?;
                // Stop reading on oversized/unterminated stream to prevent unbounded draining.
                break;
            }
            LineRead::Line(bytes) => {
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    let err =
                        jsonrpc_error(Value::Null, ERR_PARSE, "invalid UTF-8 in JSON-RPC message");
                    write_frame(writer, &err)?;
                    continue;
                };
                if text.trim().is_empty() {
                    continue;
                }
                let handled = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    handle_jsonrpc_line(text, opts)
                }));
                match handled {
                    Ok(Some(resp)) => write_frame(writer, &resp)?,
                    Ok(None) => {}
                    Err(_) => {
                        let err = jsonrpc_error(
                            Value::Null,
                            ERR_INTERNAL,
                            "internal error handling JSON-RPC request",
                        );
                        write_frame(writer, &err)?;
                    }
                }
            }
        }
    }
    Ok(())
}

fn write_frame<W: Write>(writer: &mut W, value: &Value) -> io::Result<()> {
    let encoded =
        serde_json::to_string(value).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
    writer.write_all(encoded.as_bytes())?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Process a single JSON-RPC 2.0 request line. Returns `None` for notifications.
pub fn handle_jsonrpc_line(line: &str, opts: &McpServerOptions) -> Option<Value> {
    let parsed: Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_PARSE,
                &format!("parse error: {e}"),
            ));
        }
    };

    let Some(obj) = parsed.as_object() else {
        return Some(jsonrpc_error(
            Value::Null,
            ERR_INVALID_REQUEST,
            "JSON-RPC request must be an object",
        ));
    };

    // Determine whether this is a notification (no `id` key) or a request.
    // MCP forbids `id: null` on requests.
    let id = match obj.get("id") {
        None => None,
        Some(v @ (Value::String(_) | Value::Number(_))) => Some(v.clone()),
        Some(_) => {
            return Some(jsonrpc_error(
                Value::Null,
                ERR_INVALID_REQUEST,
                "JSON-RPC 'id' must be a string or number",
            ));
        }
    };

    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "JSON-RPC 'jsonrpc' field must be \"2.0\"",
        ));
    }

    let Some(method) = obj.get("method").and_then(Value::as_str) else {
        return Some(jsonrpc_error(
            id.unwrap_or(Value::Null),
            ERR_INVALID_REQUEST,
            "JSON-RPC 'method' must be a string",
        ));
    };

    // JSON-RPC 2.0: notifications have no `id` and MUST NOT receive a response.
    let req_id = id?;

    let params = obj.get("params");
    match method {
        "initialize" => Some(handle_initialize(req_id, params)),
        "ping" => Some(jsonrpc_result(req_id, json!({}))),
        "tools/list" => Some(jsonrpc_result(
            req_id,
            json!({ "tools": tool_definitions(opts) }),
        )),
        "tools/call" => Some(handle_tools_call(req_id, params, opts)),
        other => Some(jsonrpc_error(
            req_id,
            ERR_METHOD_NOT_FOUND,
            &format!("method not found: {other}"),
        )),
    }
}

fn handle_initialize(id: Value, params: Option<&Value>) -> Value {
    let requested = params
        .and_then(Value::as_object)
        .and_then(|m| m.get("protocolVersion"))
        .and_then(Value::as_str);

    let negotiated = requested
        .filter(|v| SUPPORTED_PROTOCOL_VERSIONS.contains(v))
        .unwrap_or(DEFAULT_PROTOCOL_VERSION);

    jsonrpc_result(
        id,
        json!({
            "protocolVersion": negotiated,
            "capabilities": {
                "tools": {
                    "listChanged": false
                }
            },
            "serverInfo": {
                "name": "agent-guard",
                "version": env!("CARGO_PKG_VERSION")
            }
        }),
    )
}

fn tool_definitions(opts: &McpServerOptions) -> Value {
    let readonly_annotations = json!({
        "readOnlyHint": true,
        "destructiveHint": false,
        "idempotentHint": true,
        "openWorldHint": false
    });
    let evaluate_annotations = if opts.allow_plugins {
        json!({
            "readOnlyHint": false,
            "destructiveHint": false,
            "idempotentHint": false,
            "openWorldHint": true
        })
    } else {
        readonly_annotations.clone()
    };

    json!([
        {
            "name": "guard_check_policy",
            "description": "Validate the active layered agent-guard policy configuration and return layer summaries, built-in guard states, rule count, and plugin count.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            },
            "annotations": readonly_annotations
        },
        {
            "name": "guard_evaluate",
            "description": "Dry-run a tool call against the active agent-guard policy engine and return the structured decision, attribution, reason, skipped matching plugins, parsed command summary, and unparseable flag without writing to the audit log. Process environment variable fallback is disabled during MCP dry-runs, and plugins (when enabled with --allow-plugins) receive an empty raw object.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "event": {
                        "type": "string",
                        "description": "Hook lifecycle event name (default: PreToolUse). Supports aliases such as BeforeTool, AfterAgent, Stop, PreInvocation, PostToolUse, SessionStart."
                    },
                    "tool": {
                        "type": "string",
                        "description": "Tool name being evaluated (e.g. Bash, Read, Write, Edit). Required for PreToolUse (the default event), PostToolUse, and PostToolUseFailure; optional for Stop, SessionStart, and PreInvocation."
                    },
                    "input": {
                        "type": "object",
                        "description": "Tool input payload object (e.g. {\"command\": \"git status\"} or {\"file_path\": \"/workspace/.env\"})."
                    },
                    "cwd": {
                        "type": "string",
                        "description": "Optional working directory used for relative path resolution."
                    },
                    "skip_plugins": {
                        "type": "boolean",
                        "description": "Skip external subprocess policy plugins (default: true unless server started with --allow-plugins)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": evaluate_annotations
        },
        {
            "name": "guard_explain",
            "description": "Inspect active declarative rules (or a specific rule by rule_id), built-in guards, and registered policy plugins.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "rule_id": {
                        "type": "string",
                        "description": "Optional rule ID to inspect in detail."
                    },
                    "include_builtins": {
                        "type": "boolean",
                        "description": "Include built-in guard summaries (default: true)."
                    },
                    "include_plugins": {
                        "type": "boolean",
                        "description": "Include registered plugin metadata summaries (default: true)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations
        },
        {
            "name": "guard_providers",
            "description": "List supported coding-agent providers and hookgen metadata from the active manifest and configured overlays.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "provider": {
                        "type": "string",
                        "description": "Optional provider name or alias filter (e.g. claude, codex, gemini, opencode, pi)."
                    }
                },
                "additionalProperties": false
            },
            "annotations": readonly_annotations
        }
    ])
}

fn handle_tools_call(id: Value, params: Option<&Value>, opts: &McpServerOptions) -> Value {
    let Some(param_obj) = params.and_then(Value::as_object) else {
        return jsonrpc_error(
            id,
            ERR_INVALID_PARAMS,
            "tools/call params must be an object",
        );
    };
    let Some(name) = param_obj.get("name").and_then(Value::as_str) else {
        return jsonrpc_error(id, ERR_INVALID_PARAMS, "tools/call requires string 'name'");
    };
    let args = match param_obj.get("arguments") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => {
            return jsonrpc_error(
                id,
                ERR_INVALID_PARAMS,
                "tools/call 'arguments' must be an object",
            );
        }
    };

    match name {
        "guard_check_policy" => match tool_check_policy(&args, opts) {
            Ok(result) => jsonrpc_result(id, call_tool_ok(result)),
            Err(msg) => jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
        },
        "guard_evaluate" => match tool_evaluate(&args, opts) {
            Ok((result, is_err)) => jsonrpc_result(id, call_tool_result(result, is_err)),
            Err(msg) => jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
        },
        "guard_explain" => match tool_explain(&args, opts) {
            Ok((result, is_err)) => jsonrpc_result(id, call_tool_result(result, is_err)),
            Err(msg) => jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
        },
        "guard_providers" => match tool_providers(&args, opts) {
            Ok((result, is_err)) => jsonrpc_result(id, call_tool_result(result, is_err)),
            Err(msg) => jsonrpc_error(id, ERR_INVALID_PARAMS, &msg),
        },
        other => jsonrpc_error(id, ERR_INVALID_PARAMS, &format!("unknown tool: {other}")),
    }
}

fn reject_unknown_keys(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), String> {
    for key in args.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(format!("unknown argument: '{key}'"));
        }
    }
    Ok(())
}

fn optional_str<'a>(args: &'a Map<String, Value>, key: &str) -> Result<Option<&'a str>, String> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(format!("argument '{key}' must be a string")),
    }
}

fn optional_bool(args: &Map<String, Value>, key: &str) -> Result<Option<bool>, String> {
    match args.get(key) {
        None => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(_) => Err(format!("argument '{key}' must be a boolean")),
    }
}

/// Strip multi-line TOML source excerpts from configuration errors so raw policy
/// lines (such as plugin command arguments) are never echoed to MCP clients.
fn sanitise_config_error(err: &str) -> String {
    err.lines().next().unwrap_or(err).trim().to_string()
}

fn tool_check_policy(args: &Map<String, Value>, opts: &McpServerOptions) -> Result<Value, String> {
    reject_unknown_keys(args, &[])?;

    match policy_pack::load_layered_config(&opts.load_opts) {
        Ok(cfg) => Ok(json!({
            "valid": true,
            "version": cfg.version,
            "layers": summarise_layers(&cfg),
            "defaults": {
                "on_unparseable": unparseable_label(cfg.defaults.on_unparseable),
                "fast_allow_tools_count": cfg.defaults.fast_allow_tools.len(),
                "fast_allow_commands_count": cfg.defaults.fast_allow_commands.len(),
                "load_repo_config": cfg.defaults.load_repo_config,
            },
            "builtins": summarise_builtins(&cfg),
            "rule_count": cfg.rules.len(),
            "enabled_rule_count": cfg.rules.iter().filter(|r| r.enabled).count(),
            "plugin_count": cfg.plugins.len(),
            "enabled_plugin_count": cfg.plugins.iter().filter(|p| p.enabled).count(),
            "plugins_enabled_in_mcp": opts.allow_plugins,
            "audit_configured": cfg.audit.path.is_some(),
        })),
        Err(err) => Ok(json!({
            "valid": false,
            "error": sanitise_config_error(&err),
        })),
    }
}

fn tool_evaluate(
    args: &Map<String, Value>,
    opts: &McpServerOptions,
) -> Result<(Value, bool), String> {
    reject_unknown_keys(args, &["event", "tool", "input", "cwd", "skip_plugins"])?;

    let raw_event = optional_str(args, "event")?.unwrap_or("PreToolUse");
    let event = HookEvent::parse(raw_event);
    let tool = optional_str(args, "tool")?.unwrap_or("");
    let requires_tool = matches!(
        event,
        HookEvent::PreToolUse | HookEvent::PostToolUse | HookEvent::PostToolUseFailure
    );
    if requires_tool && tool.trim().is_empty() {
        return Err("argument 'tool' must be a non-empty string for tool lifecycle events".into());
    }

    let mut input_map = match args.get("input") {
        None => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        Some(_) => return Err("argument 'input' must be a JSON object".into()),
    };
    protocol::apply_input_aliases(&mut input_map);
    let tool_input = Value::Object(input_map);

    let cwd = match optional_str(args, "cwd")? {
        Some(c) => c.to_string(),
        None => std::env::current_dir()
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default(),
    };

    let skip_plugins_arg = optional_bool(args, "skip_plugins")?;
    if skip_plugins_arg == Some(false) && !opts.allow_plugins {
        return Ok((
            json!({
                "error": "external policy plugin execution is disabled in MCP mode; restart with --allow-plugins to enable"
            }),
            true,
        ));
    }
    let skip_plugins = skip_plugins_arg.unwrap_or(!opts.allow_plugins);

    let cfg = match policy_pack::load_layered_config(&opts.load_opts) {
        Ok(c) => c,
        Err(err) => {
            return Ok((
                json!({ "error": format!("failed to load policy: {}", sanitise_config_error(&err)) }),
                true,
            ));
        }
    };

    let request = HookRequest {
        event,
        raw_event: raw_event.to_string(),
        tool_name: tool.to_string(),
        tool_input,
        cwd,
        raw: Value::Object(Map::new()),
    };

    let parsed_commands = protocol::command_of(&request.tool_input).map(|cmd| {
        let parsed =
            parse::parse_shell_command_with_env_fallback(&cmd, Some(&request.cwd), None, false);
        parsed
            .commands
            .iter()
            .take(MAX_PARSED_COMMAND_SUMMARIES)
            .map(|c| {
                json!({
                    "head": c.seg.first().map(String::as_str),
                    "arg_count": c.seg.len().saturating_sub(1),
                    "cwd": c.cwd.as_deref(),
                })
            })
            .collect::<Vec<_>>()
    });

    let engine = Engine::new(cfg);
    let report = engine.evaluate_with_options(
        &request,
        EvaluateOptions {
            skip_plugins,
            allow_process_env: false,
        },
    );

    let (reason, context) = if report.source == DecisionSource::Builtin {
        // Use the static built-in guard reason so host paths (e.g. expanded `~`) never leak.
        (report.audit_reason(), None)
    } else {
        match &report.decision {
            Decision::Allow => (None, None),
            Decision::Deny { reason }
            | Decision::Ask { reason }
            | Decision::Rewrite { reason, .. }
            | Decision::BlockStop { reason, .. } => (Some(reason.clone()), None),
            Decision::Context { context } => (None, Some(context.as_str())),
        }
    };

    Ok((
        json!({
            "decision": report.decision_label(),
            "source": report.source,
            "guard": report.guard,
            "rule_id": report.rule_id,
            "plugin_id": report.plugin_id,
            "gate_id": report.gate_id,
            "reason": reason,
            "context": context,
            "unparseable": report.unparseable,
            "plugins_skipped": skip_plugins,
            "skipped_plugins": report.skipped_plugins,
            "parsed_commands": parsed_commands,
        }),
        false,
    ))
}

fn tool_explain(
    args: &Map<String, Value>,
    opts: &McpServerOptions,
) -> Result<(Value, bool), String> {
    reject_unknown_keys(args, &["rule_id", "include_builtins", "include_plugins"])?;

    let rule_id = optional_str(args, "rule_id")?;
    let include_builtins = optional_bool(args, "include_builtins")?.unwrap_or(true);
    let include_plugins = optional_bool(args, "include_plugins")?.unwrap_or(true);

    let cfg = match policy_pack::load_layered_config(&opts.load_opts) {
        Ok(c) => c,
        Err(err) => {
            return Ok((
                json!({ "error": format!("failed to load policy: {}", sanitise_config_error(&err)) }),
                true,
            ));
        }
    };

    if let Some(target_id) = rule_id {
        return match cfg.rules.iter().find(|r| r.id == target_id) {
            Some(rule) => Ok((
                json!({
                    "found": true,
                    "rule": summarise_rule(rule),
                }),
                false,
            )),
            None => Ok((
                json!({
                    "found": false,
                    "rule_id": target_id,
                }),
                false,
            )),
        };
    }

    let mut out = Map::new();
    out.insert("layers".into(), summarise_layers(&cfg));
    out.insert(
        "rules".into(),
        Value::Array(cfg.rules.iter().map(summarise_rule).collect()),
    );
    if include_builtins {
        out.insert("builtins".into(), summarise_builtins(&cfg));
    }
    if include_plugins {
        out.insert(
            "plugins".into(),
            Value::Array(cfg.plugins.iter().map(summarise_plugin).collect()),
        );
    }
    Ok((Value::Object(out), false))
}

fn tool_providers(
    args: &Map<String, Value>,
    opts: &McpServerOptions,
) -> Result<(Value, bool), String> {
    reject_unknown_keys(args, &["provider"])?;
    let filter = optional_str(args, "provider")?;

    let mut overlays = hookgen::resolve_env_manifest_overlays();
    overlays.extend(opts.manifest_overlays.iter().cloned());

    let manifest =
        match hookgen::load_manifest_with_overlays(opts.manifest_path.as_deref(), &overlays) {
            Ok(m) => m,
            Err(err) => {
                return Ok((
                    json!({ "error": format!("failed to load manifest: {err}") }),
                    true,
                ));
            }
        };

    let all = hookgen::list_providers(&manifest);
    let filtered: Vec<_> = if let Some(name) = filter {
        match hookgen::canonical_provider(&manifest, name) {
            Ok(canon) => all.into_iter().filter(|p| p.name == canon).collect(),
            Err(err) => return Ok((json!({ "error": err }), true)),
        }
    } else {
        all
    };

    let providers: Vec<Value> = filtered
        .into_iter()
        .map(|p| {
            json!({
                "name": p.name,
                "flavour": p.flavour,
                "format": p.format,
                "config_path": p.config_path,
            })
        })
        .collect();

    Ok((
        json!({
            "count": providers.len(),
            "providers": providers,
        }),
        false,
    ))
}

fn summarise_layers(cfg: &CompiledConfig) -> Value {
    Value::Array(
        cfg.layers
            .iter()
            .map(|l| {
                json!({
                    "kind": l.kind.to_string(),
                    "path": l.path.display().to_string(),
                    "total_rules": l.total_rules,
                    "enabled_rules": l.enabled_rules,
                })
            })
            .collect(),
    )
}

fn summarise_builtins(cfg: &CompiledConfig) -> Value {
    json!({
        "secret_read": {
            "enabled": cfg.builtins.secret_read.enabled,
            "action": guard_action_label(cfg.builtins.secret_read.action),
            "pattern_count": cfg.builtins.secret_read.patterns.len(),
            "reason": cfg.builtins.secret_read.reason,
        },
        "protected_paths": {
            "enabled": cfg.builtins.protected_paths.enabled,
            "action": guard_action_label(cfg.builtins.protected_paths.action),
            "path_count": cfg.builtins.protected_paths.paths.len(),
            "reason": cfg.builtins.protected_paths.reason,
        },
        "git_commit_trailers": {
            "enabled": cfg.builtins.git_commit_trailers.enabled,
            "action": guard_action_label(cfg.builtins.git_commit_trailers.action),
            "pattern_count": cfg.builtins.git_commit_trailers.forbidden_patterns.len(),
            "reason": cfg.builtins.git_commit_trailers.reason,
        },
    })
}

fn summarise_rule(r: &CompiledRule) -> Value {
    json!({
        "id": r.id,
        "description": r.description,
        "enabled": r.enabled,
        "priority": r.priority,
        "action": rule_action_label(r.action),
        "events": r.events.as_ref().map(|evs| evs.iter().map(|e| rule_event_label(*e)).collect::<Vec<_>>()),
        "command_head": r.command_head,
        "reason": r.reason,
        "has_tools_filter": r.tools.is_some(),
        "has_command_regex": r.command_regex.is_some(),
        "has_path_globs": r.path_globs.is_some(),
        "has_path_regex": r.path_regex.is_some(),
        "has_content_regex": r.content_regex.is_some(),
        "source": r.source.as_ref().map(|p| p.display().to_string()),
    })
}

fn summarise_plugin(p: &CompiledPlugin) -> Value {
    json!({
        "id": p.id,
        "enabled": p.enabled,
        "events": p.events.as_ref().map(|evs| evs.iter().map(|e| rule_event_label(*e)).collect::<Vec<_>>()),
        "has_tools_filter": p.tools.is_some(),
        "timeout_ms": p.timeout_ms,
        "on_error": plugin_on_error_label(p.on_error),
        "source": p.source.as_ref().map(|s| s.display().to_string()),
    })
}

fn unparseable_label(a: UnparseableAction) -> &'static str {
    match a {
        UnparseableAction::Allow => "allow",
        UnparseableAction::Ask => "ask",
        UnparseableAction::Deny => "deny",
    }
}

fn guard_action_label(a: GuardAction) -> &'static str {
    match a {
        GuardAction::Deny => "deny",
        GuardAction::Ask => "ask",
    }
}

fn rule_action_label(a: RuleAction) -> &'static str {
    match a {
        RuleAction::Allow => "allow",
        RuleAction::Deny => "deny",
        RuleAction::Ask => "ask",
        RuleAction::Context => "context",
    }
}

fn rule_event_label(e: RuleEvent) -> &'static str {
    match e {
        RuleEvent::PreToolUse => "PreToolUse",
        RuleEvent::PostToolUse => "PostToolUse",
        RuleEvent::PostToolUseFailure => "PostToolUseFailure",
        RuleEvent::SessionStart => "SessionStart",
        RuleEvent::PreInvocation => "PreInvocation",
        RuleEvent::Stop => "Stop",
    }
}

fn plugin_on_error_label(a: PluginOnError) -> &'static str {
    match a {
        PluginOnError::Allow => "allow",
        PluginOnError::Ask => "ask",
        PluginOnError::Deny => "deny",
    }
}

fn call_tool_ok(payload: Value) -> Value {
    call_tool_result(payload, false)
}

fn call_tool_result(payload: Value, is_error: bool) -> Value {
    let text = serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string());
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "structuredContent": payload,
        "isError": is_error
    })
}

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn initialize_ping_notifications_and_unknown_method() {
        let opts = McpServerOptions::default();
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2024-11-05\"}}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"ping\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"unknown/method\"}\n",
        );
        let mut out = Vec::new();
        serve_io(&mut Cursor::new(input.as_bytes()), &mut out, &opts).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // Notification produces no response -> exactly 3 responses.
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "agent-guard");
        assert_eq!(lines[1]["id"], "p1");
        assert_eq!(lines[1]["result"], json!({}));
        assert_eq!(lines[2]["id"], 2);
        assert_eq!(lines[2]["error"]["code"], ERR_METHOD_NOT_FOUND);
    }

    #[test]
    fn oversized_message_returns_invalid_request_and_stops() {
        let opts = McpServerOptions::default();
        let huge = format!("{}\n", "x".repeat(MAX_MCP_MESSAGE_BYTES + 16));
        let mut out = Vec::new();
        serve_io(&mut Cursor::new(huge.as_bytes()), &mut out, &opts).unwrap();
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0]["error"]["code"], ERR_INVALID_REQUEST);
        assert!(
            lines[0]["error"]["message"]
                .as_str()
                .unwrap()
                .contains("maximum size")
        );
    }
}
