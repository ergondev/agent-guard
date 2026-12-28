//! Structured, secret-free decision and audit event emission (`agent-guard.decision-event.v1`).
//!
//! When an audit log path is configured via `[audit]` in a trusted policy layer,
//! `$AGENT_GUARD_AUDIT_LOG`, or `--audit-log <PATH>`, `agent-guard` appends one
//! compact JSON object per hook evaluation (JSONL) without ever recording raw
//! command strings, tool inputs, or payload bodies.
//!
//! Audit write failures are always fail-open so an unwritable or full audit
//! destination can never wedge or bypass hook enforcement.

use crate::config::AuditConfig;
use crate::path as apath;
use crate::protocol::{Decision, Flavour, HookEvent};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical schema identifier for structured decision/audit events.
pub const DECISION_EVENT_SCHEMA_VERSION: &str = "agent-guard.decision-event.v1";

/// Environment variable overriding the JSONL audit log path.
pub const ENV_AUDIT_LOG: &str = "AGENT_GUARD_AUDIT_LOG";

/// Maximum Unicode scalar characters retained in the audit `reason` field.
pub const MAX_AUDIT_REASON_CHARS: usize = 512;

/// Origin of the winning policy decision.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    /// No guard, rule, or plugin triggered; default allow.
    #[default]
    Default,
    /// Matched a trusted `fast_allow_tools` or `fast_allow_commands` entry.
    FastAllow,
    /// Shell parser flagged the command as unparseable (`defaults.on_unparseable`).
    Unparseable,
    /// Triggered a built-in safety guard (`secret_read`, `protected_paths`, `git_commit_trailers`).
    Builtin,
    /// Matched a declarative `[[rules]]` entry.
    Rule,
    /// Returned by an external subprocess `[[plugins]]` policy plugin.
    Plugin,
    /// Hook evaluation was bypassed via `AGENT_GUARD_DISABLE`.
    Disabled,
}

/// Evaluation result paired with structured attribution metadata for audit logging
/// and diagnostic inspection.
#[derive(Clone, Debug, PartialEq)]
pub struct EvaluationReport {
    pub decision: Decision,
    pub source: DecisionSource,
    pub guard: Option<String>,
    pub rule_id: Option<String>,
    pub plugin_id: Option<String>,
    pub gate_id: Option<String>,
    pub unparseable: bool,
}

impl EvaluationReport {
    /// Extract the human-readable decision name used in `agent-guard.decision-event.v1`.
    pub fn decision_label(&self) -> &'static str {
        match &self.decision {
            Decision::Allow => "allow",
            Decision::Deny { .. } => "deny",
            Decision::Ask { .. } => "ask",
            Decision::Context { .. } => "context",
            Decision::Rewrite { .. } => "rewrite",
            Decision::BlockStop { .. } => "block_stop",
        }
    }

    /// Extract the optional decision reason (truncated and single-line sanitised for audit).
    pub fn audit_reason(&self) -> Option<String> {
        let raw = match &self.decision {
            Decision::Allow => return None,
            Decision::Deny { reason }
            | Decision::Ask { reason }
            | Decision::Rewrite { reason, .. }
            | Decision::BlockStop { reason, .. } => reason.as_str(),
            Decision::Context { context } => context.as_str(),
        };
        let cleaned = sanitise_reason(raw, MAX_AUDIT_REASON_CHARS);
        if cleaned.is_empty() {
            None
        } else {
            Some(cleaned)
        }
    }
}

/// Structured, secret-free decision event conforming to `agent-guard.decision-event.v1`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionEvent {
    pub schema_version: String,
    pub timestamp_ms: u64,
    pub event: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    pub decision: String,
    pub source: DecisionSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gate_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub unparseable: bool,
    pub flavour: String,
    pub duration_ms: u64,
}

impl DecisionEvent {
    /// Build a structured [`DecisionEvent`] from an [`EvaluationReport`].
    ///
    /// Never includes raw shell commands, tool inputs, or full payload JSON.
    pub fn from_report(
        event: &HookEvent,
        tool_name: &str,
        flavour: Flavour,
        report: &EvaluationReport,
        duration_ms: u64,
    ) -> Self {
        let tool = {
            let trimmed = tool_name.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        };
        let gate_id = report.gate_id.clone().or_else(|| match &report.decision {
            Decision::BlockStop { gate_id, .. } => gate_id.clone(),
            _ => None,
        });

        Self {
            schema_version: DECISION_EVENT_SCHEMA_VERSION.to_string(),
            timestamp_ms: now_unix_ms(),
            event: hook_event_label(event),
            tool,
            decision: report.decision_label().to_string(),
            source: report.source,
            guard: report.guard.clone(),
            rule_id: report.rule_id.clone(),
            plugin_id: report.plugin_id.clone(),
            gate_id,
            reason: report.audit_reason(),
            unparseable: report.unparseable,
            flavour: flavour.to_string(),
            duration_ms,
        }
    }
}

/// Resolved runtime audit sink configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedAuditSink {
    pub path: PathBuf,
    pub include_allow: bool,
}

/// Resolve the effective audit sink from CLI flag, environment variable, and compiled config.
///
/// Precedence: `--audit-log` > `$AGENT_GUARD_AUDIT_LOG` > `[audit].path` in config.
pub fn resolve_audit_sink(
    cli_path: Option<&Path>,
    config: &AuditConfig,
) -> Result<Option<ResolvedAuditSink>, String> {
    let env_path = std::env::var_os(ENV_AUDIT_LOG)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);

    let chosen = cli_path
        .map(Path::to_path_buf)
        .or(env_path)
        .or_else(|| config.path.as_ref().map(PathBuf::from));

    let Some(raw_path) = chosen else {
        return Ok(None);
    };

    let validated = validate_audit_path(&raw_path)?;
    Ok(Some(ResolvedAuditSink {
        path: validated,
        include_allow: config.include_allow,
    }))
}

/// Validate and normalise an audit log destination path.
///
/// Rejects empty paths, NUL bytes, parent traversal (`..`), and relative paths
/// so an audit sink cannot accidentally write into an untrusted repository cwd.
pub fn validate_audit_path(raw: &Path) -> Result<PathBuf, String> {
    let raw_str = raw
        .to_str()
        .ok_or_else(|| "audit log path must be valid UTF-8".to_string())?
        .trim();
    if raw_str.is_empty() {
        return Err("audit log path must not be empty".to_string());
    }
    if raw_str.contains('\0') {
        return Err("audit log path must not contain NUL bytes".to_string());
    }
    let expanded = apath::expanduser(raw_str);
    let expanded_path = Path::new(&expanded);
    if !expanded_path.is_absolute() {
        return Err(format!(
            "audit log path '{raw_str}' must be an absolute path (or start with '~/')"
        ));
    }
    if expanded_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(format!(
            "audit log path '{raw_str}' must not contain '..' path traversal segments"
        ));
    }
    Ok(expanded_path.to_path_buf())
}

/// Append a [`DecisionEvent`] as a single JSONL line to `sink`.
///
/// Enforces symlink rejection, regular-file verification, and inode consistency
/// before writing. Callers in the hook path should ignore errors (fail open).
pub fn emit_event(sink: &ResolvedAuditSink, event: &DecisionEvent) -> Result<(), String> {
    if !sink.include_allow && event.decision == "allow" {
        return Ok(());
    }
    append_jsonl_safely(&sink.path, event)
}

fn append_jsonl_safely(path: &Path, event: &DecisionEvent) -> Result<(), String> {
    // Reject any pre-existing symlink at the target path or its immediate parent.
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to append audit log through symlink '{}'",
                path.display()
            ));
        }
        if !meta.file_type().is_file() {
            return Err(format!(
                "refusing to append audit log to non-regular file '{}'",
                path.display()
            ));
        }
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        if let Ok(pmeta) = fs::symlink_metadata(parent)
            && pmeta.file_type().is_symlink()
        {
            return Err(format!(
                "refusing to write audit log inside symlinked directory '{}'",
                parent.display()
            ));
        }
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create audit log directory '{}': {e}",
                parent.display()
            )
        })?;
    }

    let mut line = serde_json::to_string(event)
        .map_err(|e| format!("failed to serialise audit event: {e}"))?;
    line.push('\n');

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("failed to open audit log '{}': {e}", path.display()))?;

    let fd_meta = file
        .metadata()
        .map_err(|e| format!("failed to stat opened audit log '{}': {e}", path.display()))?;
    if !fd_meta.is_file() {
        return Err(format!(
            "refusing to write audit log to non-regular file '{}'",
            path.display()
        ));
    }

    // Verify no symlink swap occurred between open and path lookup.
    let path_meta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to lstat audit log '{}': {e}", path.display()))?;
    if path_meta.file_type().is_symlink() {
        return Err(format!(
            "refusing to append audit log through symlink '{}'",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
            return Err(format!(
                "audit log '{}' changed concurrently during open",
                path.display()
            ));
        }
    }

    file.write_all(line.as_bytes())
        .map_err(|e| format!("failed to write audit log '{}': {e}", path.display()))?;
    Ok(())
}

fn hook_event_label(event: &HookEvent) -> String {
    match event {
        HookEvent::PreToolUse => "PreToolUse".to_string(),
        HookEvent::PostToolUse => "PostToolUse".to_string(),
        HookEvent::PostToolUseFailure => "PostToolUseFailure".to_string(),
        HookEvent::SessionStart => "SessionStart".to_string(),
        HookEvent::PreInvocation => "PreInvocation".to_string(),
        HookEvent::Stop => "Stop".to_string(),
        HookEvent::Unknown(other) => {
            if other.is_empty() {
                "Unknown".to_string()
            } else {
                format!("Unknown:{other}")
            }
        }
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis().min(u64::MAX as u128) as u64)
        .unwrap_or(0)
}

fn sanitise_reason(raw: &str, max_chars: usize) -> String {
    let collapsed: String = raw
        .chars()
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            c if c.is_control() => ' ',
            c => c,
        })
        .collect();
    let trimmed = collapsed.trim();
    if trimmed.chars().count() <= max_chars {
        return trimmed.to_string();
    }
    let keep = max_chars.saturating_sub(1);
    let mut out: String = trimmed.chars().take(keep).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn unique_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "agent-guard-audit-test-{label}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn validate_audit_path_rejects_relative_and_traversal() {
        assert!(validate_audit_path(Path::new("")).is_err());
        assert!(validate_audit_path(Path::new("audit.jsonl")).is_err());
        assert!(validate_audit_path(Path::new("./audit.jsonl")).is_err());
        assert!(validate_audit_path(Path::new("/tmp/../etc/audit.jsonl")).is_err());
        assert!(validate_audit_path(Path::new("/tmp/agent-guard-audit.jsonl")).is_ok());
    }

    #[test]
    fn emit_event_skips_allow_unless_include_allow() {
        let dir = unique_dir("skip-allow");
        let log_path = dir.join("decisions.jsonl");
        let report = EvaluationReport {
            decision: Decision::Allow,
            source: DecisionSource::Default,
            guard: None,
            rule_id: None,
            plugin_id: None,
            gate_id: None,
            unparseable: false,
        };
        let event =
            DecisionEvent::from_report(&HookEvent::PreToolUse, "Bash", Flavour::Claude, &report, 1);

        let sink_no_allow = ResolvedAuditSink {
            path: log_path.clone(),
            include_allow: false,
        };
        emit_event(&sink_no_allow, &event).unwrap();
        assert!(!log_path.exists());

        let sink_with_allow = ResolvedAuditSink {
            path: log_path.clone(),
            include_allow: true,
        };
        emit_event(&sink_with_allow, &event).unwrap();
        let contents = fs::read_to_string(&log_path).unwrap();
        let parsed: DecisionEvent = serde_json::from_str(contents.trim()).unwrap();
        assert_eq!(parsed.schema_version, DECISION_EVENT_SCHEMA_VERSION);
        assert_eq!(parsed.decision, "allow");
        assert_eq!(parsed.source, DecisionSource::Default);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn emit_event_refuses_symlink_target() {
        use std::os::unix::fs::symlink;
        let dir = unique_dir("symlink");
        let real = dir.join("real.jsonl");
        fs::write(&real, "").unwrap();
        let link = dir.join("link.jsonl");
        symlink(&real, &link).unwrap();

        let report = EvaluationReport {
            decision: Decision::Deny {
                reason: "blocked".into(),
            },
            source: DecisionSource::Rule,
            guard: None,
            rule_id: Some("r1".into()),
            plugin_id: None,
            gate_id: None,
            unparseable: false,
        };
        let event =
            DecisionEvent::from_report(&HookEvent::PreToolUse, "Bash", Flavour::Claude, &report, 2);
        let sink = ResolvedAuditSink {
            path: link,
            include_allow: true,
        };
        let err = emit_event(&sink, &event).unwrap_err();
        assert!(err.contains("symlink"), "unexpected error: {err}");
        assert!(fs::read_to_string(&real).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitise_reason_truncates_and_strips_newlines() {
        let long = format!("line1\nline2\t{}", "a".repeat(600));
        let out = sanitise_reason(&long, MAX_AUDIT_REASON_CHARS);
        assert!(!out.contains('\n'));
        assert!(!out.contains('\t'));
        assert_eq!(out.chars().count(), MAX_AUDIT_REASON_CHARS);
        assert!(out.ends_with('…'));
    }
}
