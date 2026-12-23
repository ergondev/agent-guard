//! External subprocess policy plugin protocol.
//!
//! Trusted policy configurations (`agent-guard.toml` and policy pack directories)
//! may declare `[[plugins]]` entries that delegate hook evaluation to external
//! executables over a versioned JSON stdin/stdout protocol.
//!
//! ## Security invariants
//! - Repo-local `.agent-guard.toml` files are NEVER permitted to define or modify
//!   `[[plugins]]` (enforced by [`crate::policy_pack`]).
//! - Configured plugin count is capped at [`MAX_PLUGINS`].
//! - Each plugin execution enforces a hard timeout (`timeout_ms`, default
//!   [`DEFAULT_PLUGIN_TIMEOUT_MS`], capped at [`MAX_PLUGIN_TIMEOUT_MS`]) and kills
//!   the child process on expiry so hooks never hang.
//! - Plugin stdout is capped at [`MAX_PLUGIN_STDOUT_BYTES`] (256 KiB) and stderr is
//!   drained with a cap so children cannot exhaust memory or deadlock on full pipes.
//! - Non-zero exit codes, spawn failures, timeouts, oversized output, and invalid
//!   JSON fail closed according to `on_error` (default: [`PluginOnError::Ask`]).

use crate::config::RuleEvent;
use crate::parse::{ParseResult, RedirectKind};
use crate::protocol::{HookEvent, HookRequest};
use crate::rx::Re;
use crate::shlex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

/// Wire protocol version sent in the stdin JSON payload to plugins.
pub const PLUGIN_PROTOCOL_VERSION: u32 = 1;

/// Default execution timeout for a policy plugin (5 seconds).
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 5_000;

/// Maximum allowed execution timeout for a policy plugin (30 seconds).
pub const MAX_PLUGIN_TIMEOUT_MS: u64 = 30_000;

/// Maximum bytes read from a plugin's stdout (256 KiB).
pub const MAX_PLUGIN_STDOUT_BYTES: usize = 262_144;

/// Maximum bytes captured from a plugin's stderr for diagnostics (4 KiB).
const MAX_PLUGIN_STDERR_BYTES: usize = 4_096;

/// Maximum total number of configured plugins across all trusted layers.
pub const MAX_PLUGINS: usize = 16;

fn default_true() -> bool {
    true
}

/// Fail-closed action applied when a plugin fails (spawn error, timeout, non-zero exit,
/// oversized stdout, or invalid JSON response).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PluginOnError {
    Deny,
    #[default]
    Ask,
    Allow,
}

/// Declarative configuration for one external policy plugin (`[[plugins]]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PluginConfig {
    /// Unique plugin identifier.
    pub id: String,
    /// Executable path or name invoked directly (no shell interpolation).
    pub command: String,
    /// Optional fixed command-line arguments passed to the plugin executable.
    #[serde(default)]
    pub args: Vec<String>,
    /// Optional hook lifecycle event filter.
    #[serde(default)]
    pub events: Option<Vec<RuleEvent>>,
    /// Optional tool name filter (exact name or anchored regex).
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    /// Optional per-invocation timeout in milliseconds (default 5000, max 30000).
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    /// Action taken if the plugin errors, times out, or emits invalid JSON (default `"ask"`).
    #[serde(default)]
    pub on_error: PluginOnError,
    /// Whether this plugin is active (default `true`).
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Validated, pre-compiled external policy plugin definition.
#[derive(Debug)]
pub struct CompiledPlugin {
    pub id: String,
    pub command: String,
    pub args: Vec<String>,
    pub events: Option<Vec<RuleEvent>>,
    pub tools: Option<Vec<Re>>,
    pub timeout_ms: u64,
    pub on_error: PluginOnError,
    pub enabled: bool,
    /// Source layer path where this plugin was defined (`None` for inline TOML strings).
    pub source: Option<PathBuf>,
}

impl CompiledPlugin {
    /// Return `true` if this plugin is enabled and matches `request`'s event and tool filters.
    pub fn matches(&self, request: &HookRequest) -> bool {
        if !self.enabled {
            return false;
        }
        if let Some(events) = &self.events
            && !events.iter().any(|e| e.matches(&request.event))
        {
            return false;
        }
        if let Some(tools) = &self.tools {
            // Fail closed (match) if a tool regex encounters an evaluation error.
            if !tools
                .iter()
                .any(|re| re.is_match(&request.tool_name).unwrap_or(true))
            {
                return false;
            }
        }
        true
    }
}

/// Validate and compile a single [`PluginConfig`] into a [`CompiledPlugin`].
pub(crate) fn compile_plugin(
    plugin: PluginConfig,
    idx: usize,
    source: Option<PathBuf>,
) -> Result<CompiledPlugin, String> {
    let id = plugin.id.trim().to_string();
    if id.is_empty() {
        return Err(format!("plugins[{idx}].id must not be empty"));
    }

    let command = plugin.command.trim().to_string();
    if command.is_empty() {
        return Err(format!("plugin '{id}': command must not be empty"));
    }
    if command.chars().any(|c| c.is_control() || c == '\0') {
        return Err(format!(
            "plugin '{id}': command must not contain control characters"
        ));
    }

    for (arg_idx, arg) in plugin.args.iter().enumerate() {
        if arg.contains('\0') {
            return Err(format!(
                "plugin '{id}': args[{arg_idx}] must not contain NUL bytes"
            ));
        }
    }

    let timeout_ms = plugin.timeout_ms.unwrap_or(DEFAULT_PLUGIN_TIMEOUT_MS);
    if timeout_ms == 0 || timeout_ms > MAX_PLUGIN_TIMEOUT_MS {
        return Err(format!(
            "plugin '{id}': timeout_ms ({timeout_ms}) must be between 1 and {MAX_PLUGIN_TIMEOUT_MS}"
        ));
    }

    let tools = match plugin.tools {
        Some(list) => {
            let mut out = Vec::with_capacity(list.len());
            for pat in list {
                let anchored = format!(r"\A(?:{pat})\z");
                let re = Re::try_new(&anchored)
                    .map_err(|e| format!("plugin '{id}' tools: invalid regex '{pat}': {e}"))?;
                out.push(re);
            }
            Some(out)
        }
        None => None,
    };

    Ok(CompiledPlugin {
        id,
        command,
        args: plugin.args,
        events: plugin.events,
        tools,
        timeout_ms,
        on_error: plugin.on_error,
        enabled: plugin.enabled,
        source,
    })
}

/// Serialised redirection entry sent inside each command in the plugin stdin payload.
#[derive(Debug, Serialize)]
struct PluginRedirection<'a> {
    kind: &'static str,
    target: &'a str,
    cwd: &'a str,
}

/// Serialised parsed shell command entry sent in the plugin stdin payload.
#[derive(Debug, Serialize)]
struct PluginCommandPayload<'a> {
    argv: &'a [String],
    cwd: &'a str,
    raw: String,
    redirections: Vec<PluginRedirection<'a>>,
}

/// Versioned stdin JSON payload delivered to external policy plugins.
#[derive(Debug, Serialize)]
struct PluginRequestPayload<'a> {
    protocol_version: u32,
    event: &'a str,
    tool: &'a str,
    input: &'a Value,
    cwd: &'a str,
    commands: Vec<PluginCommandPayload<'a>>,
    unparseable: bool,
}

fn canonical_event_name(event: &HookEvent) -> &str {
    match event {
        HookEvent::PreToolUse => "PreToolUse",
        HookEvent::PostToolUse => "PostToolUse",
        HookEvent::PostToolUseFailure => "PostToolUseFailure",
        HookEvent::SessionStart => "SessionStart",
        HookEvent::Stop => "Stop",
        HookEvent::Unknown(s) => s.as_str(),
    }
}

fn redirect_kind_name(kind: RedirectKind) -> &'static str {
    match kind {
        RedirectKind::Input => "input",
        RedirectKind::Output => "output",
        RedirectKind::ReadWrite => "read_write",
    }
}

/// Build and serialize the versioned JSON payload sent to a plugin's stdin.
pub fn build_plugin_payload(
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Result<Vec<u8>, String> {
    let mut commands = Vec::new();
    let unparseable = parsed.is_some_and(|p| p.unparseable);
    if let Some(res) = parsed {
        let single_cmd = res.commands.len() == 1;
        for cmd in &res.commands {
            let cmd_cwd = cmd.cwd.as_deref().unwrap_or(&request.cwd);
            let redirections = res
                .redirects
                .iter()
                .filter(|r| single_cmd || r.cwd == cmd.cwd)
                .map(|r| PluginRedirection {
                    kind: redirect_kind_name(r.kind),
                    target: &r.target,
                    cwd: r.cwd.as_deref().unwrap_or(&request.cwd),
                })
                .collect();
            commands.push(PluginCommandPayload {
                argv: &cmd.seg,
                cwd: cmd_cwd,
                raw: shlex::join(&cmd.seg),
                redirections,
            });
        }
    }

    let payload = PluginRequestPayload {
        protocol_version: PLUGIN_PROTOCOL_VERSION,
        event: canonical_event_name(&request.event),
        tool: &request.tool_name,
        input: &request.tool_input,
        cwd: &request.cwd,
        commands,
        unparseable,
    };
    serde_json::to_vec(&payload).map_err(|e| format!("failed to serialize plugin payload: {e}"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
enum PluginDecisionKind {
    Allow,
    Deny,
    Ask,
    Context,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PluginResponse {
    decision: PluginDecisionKind,
    #[serde(default)]
    reason: Option<String>,
    #[serde(default)]
    context: Option<String>,
}

/// Normalised decision emitted by a single plugin invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PluginDecision {
    Allow {
        context: Option<String>,
    },
    Deny {
        reason: String,
        context: Option<String>,
    },
    Ask {
        reason: String,
        context: Option<String>,
    },
    Context {
        context: String,
    },
}

fn on_error_decision(plugin: &CompiledPlugin, detail: String) -> PluginDecision {
    match plugin.on_error {
        PluginOnError::Deny => PluginDecision::Deny {
            reason: detail,
            context: None,
        },
        PluginOnError::Ask => PluginDecision::Ask {
            reason: detail,
            context: None,
        },
        PluginOnError::Allow => PluginDecision::Allow { context: None },
    }
}

fn non_empty_opt(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.trim().is_empty())
}

/// Execute one external policy plugin with capped stdin/stdout/stderr and hard timeout enforcement.
pub fn evaluate_plugin(plugin: &CompiledPlugin, payload: &[u8]) -> PluginDecision {
    let mut child = match Command::new(&plugin.command)
        .args(&plugin.args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return on_error_decision(
                plugin,
                format!(
                    "plugin '{}' failed to spawn '{}': {e}",
                    plugin.id, plugin.command
                ),
            );
        }
    };

    let stdin_handle = child.stdin.take();
    let payload_owned = payload.to_vec();
    let stdin_thread = thread::spawn(move || {
        if let Some(mut stdin) = stdin_handle {
            let _ = stdin.write_all(&payload_owned);
            let _ = stdin.flush();
        }
    });

    let stdout_handle = child.stdout.take();
    let stdout_thread = thread::spawn(move || -> Result<(Vec<u8>, bool), String> {
        let Some(stdout) = stdout_handle else {
            return Ok((Vec::new(), false));
        };
        let mut buf = Vec::new();
        let limit = (MAX_PLUGIN_STDOUT_BYTES + 1) as u64;
        stdout
            .take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        let oversized = buf.len() > MAX_PLUGIN_STDOUT_BYTES;
        Ok((buf, oversized))
    });

    let stderr_handle = child.stderr.take();
    let stderr_thread = thread::spawn(move || -> String {
        let Some(mut stderr) = stderr_handle else {
            return String::new();
        };
        let mut buf = Vec::new();
        let _ = stderr
            .by_ref()
            .take(MAX_PLUGIN_STDERR_BYTES as u64)
            .read_to_end(&mut buf);
        // Drain any remaining stderr without storing it so the child cannot block on a full pipe.
        let _ = std::io::copy(&mut stderr, &mut std::io::sink());
        String::from_utf8_lossy(&buf).trim().to_string()
    });

    let deadline = Instant::now() + Duration::from_millis(plugin.timeout_ms);
    let mut poll_ms = 2u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) => {
                let now = Instant::now();
                if now >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break None;
                }
                let remaining = deadline.saturating_duration_since(now);
                let sleep_dur = Duration::from_millis(poll_ms).min(remaining);
                thread::sleep(sleep_dur);
                poll_ms = (poll_ms * 2).min(10);
            }
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                return on_error_decision(
                    plugin,
                    format!("plugin '{}' wait error: {e}", plugin.id),
                );
            }
        }
    };

    let Some(status) = status else {
        // Do not block on I/O reader threads after timeout: a grandchild process may still
        // hold inherited stdout/stderr pipes open after the direct child is killed.
        return on_error_decision(
            plugin,
            format!(
                "plugin '{}' timed out after {}ms",
                plugin.id, plugin.timeout_ms
            ),
        );
    };

    let _ = stdin_thread.join();
    let stdout_res = stdout_thread
        .join()
        .unwrap_or_else(|_| Err("stdout reader thread panicked".into()));
    let stderr_text = stderr_thread.join().unwrap_or_default();

    let (stdout_bytes, oversized) = match stdout_res {
        Ok(pair) => pair,
        Err(e) => {
            return on_error_decision(
                plugin,
                format!("plugin '{}' failed reading stdout: {e}", plugin.id),
            );
        }
    };

    if oversized {
        return on_error_decision(
            plugin,
            format!(
                "plugin '{}' stdout exceeded maximum size of {} bytes",
                plugin.id, MAX_PLUGIN_STDOUT_BYTES
            ),
        );
    }

    if !status.success() {
        let code = status
            .code()
            .map(|c| format!("exit code {c}"))
            .unwrap_or_else(|| "terminated by signal".to_string());
        let detail = if stderr_text.is_empty() {
            format!("plugin '{}' failed ({code})", plugin.id)
        } else {
            format!("plugin '{}' failed ({code}): {stderr_text}", plugin.id)
        };
        return on_error_decision(plugin, detail);
    }

    let stdout_str = match String::from_utf8(stdout_bytes) {
        Ok(s) => s,
        Err(e) => {
            return on_error_decision(
                plugin,
                format!("plugin '{}' emitted non-UTF-8 stdout: {e}", plugin.id),
            );
        }
    };

    let trimmed = stdout_str.trim();
    if trimmed.is_empty() {
        return on_error_decision(
            plugin,
            format!("plugin '{}' emitted empty stdout", plugin.id),
        );
    }

    let resp: PluginResponse = match serde_json::from_str(trimmed) {
        Ok(r) => r,
        Err(e) => {
            return on_error_decision(
                plugin,
                format!("plugin '{}' emitted invalid JSON response: {e}", plugin.id),
            );
        }
    };

    let reason = non_empty_opt(resp.reason);
    let context = non_empty_opt(resp.context);

    match resp.decision {
        PluginDecisionKind::Allow => PluginDecision::Allow { context },
        PluginDecisionKind::Deny => PluginDecision::Deny {
            reason: reason.unwrap_or_else(|| format!("denied by plugin '{}'", plugin.id)),
            context,
        },
        PluginDecisionKind::Ask => PluginDecision::Ask {
            reason: reason
                .unwrap_or_else(|| format!("plugin '{}' requires confirmation", plugin.id)),
            context,
        },
        PluginDecisionKind::Context => {
            let ctx = context.or(reason).unwrap_or_default();
            if ctx.is_empty() {
                PluginDecision::Allow { context: None }
            } else {
                PluginDecision::Context { context: ctx }
            }
        }
    }
}
