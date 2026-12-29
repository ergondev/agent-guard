//! Structured, secret-free decision and audit event emission (`agent-guard.decision-event.v1`).
//!
//! When an audit log path is configured via `[audit]` in a trusted policy layer,
//! `$AGENT_GUARD_AUDIT_LOG`, or `--audit-log <PATH>`, `agent-guard` appends one
//! compact JSON object per hook evaluation (JSONL) without ever recording raw
//! command strings, tool inputs, parser error details, built-in path details,
//! or plugin stdout/stderr payloads.
//!
//! Audit write failures are always fail-open so an unwritable or full audit
//! destination can never wedge or bypass hook enforcement.

use crate::config::AuditConfig;
use crate::path as apath;
use crate::protocol::{Decision, Flavour, HookEvent};
use serde::{Deserialize, Serialize};
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Canonical schema identifier for structured decision/audit events.
pub const DECISION_EVENT_SCHEMA_VERSION: &str = "agent-guard.decision-event.v1";

/// Environment variable overriding the JSONL audit log path.
pub const ENV_AUDIT_LOG: &str = "AGENT_GUARD_AUDIT_LOG";

/// Maximum Unicode scalar characters retained in the audit `reason` field.
pub const MAX_AUDIT_REASON_CHARS: usize = 512;

/// Maximum Unicode scalar characters retained in the audit `tool` and `event` fields.
pub const MAX_AUDIT_LABEL_CHARS: usize = 128;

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
    /// Trusted reason/context text originating strictly from declarative config rules.
    /// Never populated from external plugins, parser errors, or built-in path details.
    pub rule_reason: Option<String>,
    pub unparseable: bool,
    /// IDs of matching external policy plugins that were skipped (e.g. MCP dry-run without `--allow-plugins`).
    pub skipped_plugins: Vec<String>,
}

impl EvaluationReport {
    /// Extract the human-readable engine decision name used in `agent-guard.decision-event.v1`.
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

    /// Build a strictly secret-free audit reason from trusted static labels or
    /// configured declarative rule reasons.
    ///
    /// Never copies parser error details, built-in guard path/command details,
    /// or external plugin stdout/stderr strings into the audit log.
    pub fn audit_reason(&self) -> Option<String> {
        if matches!(self.decision, Decision::Allow) {
            return None;
        }
        let raw = match self.source {
            DecisionSource::Default | DecisionSource::FastAllow => return None,
            DecisionSource::Unparseable => "unparseable shell command".to_string(),
            DecisionSource::Builtin => match self.guard.as_deref() {
                Some(guard) => format!("built-in guard '{guard}' triggered"),
                None => "built-in guard triggered".to_string(),
            },
            DecisionSource::Plugin => match self.plugin_id.as_deref() {
                Some(pid) => format!("policy plugin '{pid}' returned {}", self.decision_label()),
                None => format!("policy plugin returned {}", self.decision_label()),
            },
            DecisionSource::Rule => {
                if let Some(configured) = self
                    .rule_reason
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    configured.to_string()
                } else if let Some(rid) = self.rule_id.as_deref() {
                    format!("matched rule '{rid}'")
                } else {
                    "matched policy rule".to_string()
                }
            }
        };
        let cleaned = sanitise_text(&raw, MAX_AUDIT_REASON_CHARS);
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
    /// Never includes raw shell commands, tool inputs, parser error text,
    /// built-in path details, or plugin output text.
    pub fn from_report(
        event: &HookEvent,
        tool_name: &str,
        flavour: Flavour,
        report: &EvaluationReport,
        duration_ms: u64,
    ) -> Self {
        let tool = {
            let cleaned = sanitise_text(tool_name, MAX_AUDIT_LABEL_CHARS);
            if cleaned.is_empty() {
                None
            } else {
                Some(cleaned)
            }
        };
        let gate_id = report
            .gate_id
            .as_deref()
            .or(match &report.decision {
                Decision::BlockStop { gate_id, .. } => gate_id.as_deref(),
                _ => None,
            })
            .filter(|g| crate::plugin::is_valid_gate_id(g))
            .map(ToString::to_string);

        Self {
            schema_version: DECISION_EVENT_SCHEMA_VERSION.to_string(),
            timestamp_ms: now_unix_ms(),
            event: sanitise_text(&hook_event_label(event), MAX_AUDIT_LABEL_CHARS),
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
/// Invalid CLI `--audit-log` paths return `Err`. An invalid `$AGENT_GUARD_AUDIT_LOG`
/// value is ignored (returning `Ok(None)`) so a misconfigured environment variable
/// never breaks hook enforcement.
pub fn resolve_audit_sink(
    cli_path: Option<&Path>,
    config: &AuditConfig,
) -> Result<Option<ResolvedAuditSink>, String> {
    if let Some(raw) = cli_path {
        let validated = validate_audit_path(raw)?;
        return Ok(Some(ResolvedAuditSink {
            path: validated,
            include_allow: config.include_allow,
        }));
    }

    if let Some(env_raw) = std::env::var_os(ENV_AUDIT_LOG).filter(|v| !v.is_empty()) {
        let env_path = PathBuf::from(env_raw);
        if let Ok(validated) = validate_audit_path(&env_path) {
            return Ok(Some(ResolvedAuditSink {
                path: validated,
                include_allow: config.include_allow,
            }));
        }
        return Ok(None);
    }

    if let Some(ref cfg_raw) = config.path {
        let validated = validate_audit_path(Path::new(cfg_raw))?;
        return Ok(Some(ResolvedAuditSink {
            path: validated,
            include_allow: config.include_allow,
        }));
    }

    Ok(None)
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
/// Enforces ancestor symlink rejection, atomic `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`
/// opening on Unix, private permissions (`0700` dirs / `0600` file), regular-file and
/// single-link (`nlink == 1`) verification, and inode consistency before writing.
/// Callers in the hook path ignore errors (fail open).
pub fn emit_event(sink: &ResolvedAuditSink, event: &DecisionEvent) -> Result<(), String> {
    if !sink.include_allow && event.decision == "allow" {
        return Ok(());
    }
    append_jsonl_safely(&sink.path, event)
}

fn verify_no_symlink_ancestors(parent: &Path) -> Result<(), String> {
    let mut current = PathBuf::new();
    for comp in parent.components() {
        current.push(comp);
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(format!(
                        "refusing to write audit log through symlinked directory '{}'",
                        current.display()
                    ));
                }
                if !meta.file_type().is_dir() {
                    return Err(format!(
                        "audit log ancestor '{}' is not a directory",
                        current.display()
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                // Remaining components will be created with private permissions.
                break;
            }
            Err(e) => {
                return Err(format!(
                    "failed to inspect audit log ancestor '{}': {e}",
                    current.display()
                ));
            }
        }
    }
    Ok(())
}

fn create_private_dir_all(parent: &Path) -> Result<(), String> {
    let mut builder = DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(parent).map_err(|e| {
        format!(
            "failed to create audit log directory '{}': {e}",
            parent.display()
        )
    })
}

fn append_jsonl_safely(path: &Path, event: &DecisionEvent) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        verify_no_symlink_ancestors(parent)?;
        if !parent.exists() {
            create_private_dir_all(parent)?;
        }
        // Re-verify after directory creation.
        verify_no_symlink_ancestors(parent)?;
    }

    let mut line = serde_json::to_string(event)
        .map_err(|e| format!("failed to serialise audit event: {e}"))?;
    line.push('\n');

    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC);
    }

    let mut file = opts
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

    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.nlink() > 1 {
            return Err(format!(
                "refusing to append audit log to hard-linked file '{}'",
                path.display()
            ));
        }
        let path_meta = fs::symlink_metadata(path)
            .map_err(|e| format!("failed to lstat audit log '{}': {e}", path.display()))?;
        if path_meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to append audit log through symlink '{}'",
                path.display()
            ));
        }
        if fd_meta.dev() != path_meta.dev() || fd_meta.ino() != path_meta.ino() {
            return Err(format!(
                "audit log '{}' changed concurrently during open",
                path.display()
            ));
        }
    }

    #[cfg(unix)]
    {
        // Ignore SIGXFSZ so writes exceeding RLIMIT_FSIZE (ulimit -f) return EFBIG
        // instead of terminating the hook process with signal 25 (exit status 153),
        // which would lose a deny exit code (2) in exit-code-based adapters.
        // SAFETY: Setting SIGXFSZ to SIG_IGN is standard POSIX and async-signal-safe.
        unsafe {
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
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

fn sanitise_text(raw: &str, max_chars: usize) -> String {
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
        let base = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let dir = base.join(format!(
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
            rule_reason: None,
            unparseable: false,
            skipped_plugins: Vec::new(),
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
    fn emit_event_refuses_symlink_target_ancestor_and_hardlink_and_sets_0600() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let dir = unique_dir("unix-safety");

        // 1. Direct symlink target rejected.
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
            rule_reason: Some("blocked".into()),
            unparseable: false,
            skipped_plugins: Vec::new(),
        };
        let event =
            DecisionEvent::from_report(&HookEvent::PreToolUse, "Bash", Flavour::Claude, &report, 2);
        let err = emit_event(
            &ResolvedAuditSink {
                path: link,
                include_allow: true,
            },
            &event,
        )
        .unwrap_err();
        assert!(
            err.contains("symlink") || err.contains("Too many levels") || err.contains("open"),
            "unexpected error: {err}"
        );
        assert!(fs::read_to_string(&real).unwrap().is_empty());

        // 2. Symlinked ancestor directory rejected even two levels deep.
        let real_sub = dir.join("real-sub");
        fs::create_dir_all(&real_sub).unwrap();
        let link_dir = dir.join("sym-dir");
        symlink(&real_sub, &link_dir).unwrap();
        let err = emit_event(
            &ResolvedAuditSink {
                path: link_dir.join("nested").join("audit.jsonl"),
                include_allow: true,
            },
            &event,
        )
        .unwrap_err();
        assert!(err.contains("symlink"), "unexpected ancestor error: {err}");

        // 3. Hard-linked target rejected.
        let hl_src = dir.join("hl-src.jsonl");
        let hl_dst = dir.join("hl-dst.jsonl");
        fs::write(&hl_src, "").unwrap();
        fs::hard_link(&hl_src, &hl_dst).unwrap();
        let err = emit_event(
            &ResolvedAuditSink {
                path: hl_dst,
                include_allow: true,
            },
            &event,
        )
        .unwrap_err();
        assert!(
            err.contains("hard-linked"),
            "unexpected hardlink error: {err}"
        );

        // 4. Newly created private dir (0700) and file (0600).
        let priv_dir = dir.join("priv");
        let priv_log = priv_dir.join("audit.jsonl");
        emit_event(
            &ResolvedAuditSink {
                path: priv_log.clone(),
                include_allow: true,
            },
            &event,
        )
        .unwrap();
        let dir_mode = fs::metadata(&priv_dir).unwrap().permissions().mode() & 0o777;
        let file_mode = fs::metadata(&priv_log).unwrap().permissions().mode() & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sanitise_text_truncates_and_strips_newlines() {
        let long = format!("line1\nline2\t{}", "a".repeat(600));
        let out = sanitise_text(&long, MAX_AUDIT_REASON_CHARS);
        assert!(!out.contains('\n'));
        assert!(!out.contains('\t'));
        assert_eq!(out.chars().count(), MAX_AUDIT_REASON_CHARS);
        assert!(out.ends_with('…'));
    }

    #[test]
    fn audit_reason_never_echoes_parser_builtin_or_plugin_detail() {
        let unparseable = EvaluationReport {
            decision: Decision::Ask {
                reason: "unparseable shell command: unknown env option '--token=SECRET'".into(),
            },
            source: DecisionSource::Unparseable,
            guard: None,
            rule_id: None,
            plugin_id: None,
            gate_id: None,
            rule_reason: None,
            unparseable: true,
            skipped_plugins: Vec::new(),
        };
        assert_eq!(
            unparseable.audit_reason().as_deref(),
            Some("unparseable shell command")
        );

        let builtin = EvaluationReport {
            decision: Decision::Deny {
                reason: "blocked reading secret path /home/user/.env/SECRET".into(),
            },
            source: DecisionSource::Builtin,
            guard: Some("secret_read".into()),
            rule_id: None,
            plugin_id: None,
            gate_id: None,
            rule_reason: None,
            unparseable: false,
            skipped_plugins: Vec::new(),
        };
        assert_eq!(
            builtin.audit_reason().as_deref(),
            Some("built-in guard 'secret_read' triggered")
        );

        let plugin = EvaluationReport {
            decision: Decision::Ask {
                reason: "plugin 'p1' exited 1: SECRET_PAYLOAD".into(),
            },
            source: DecisionSource::Plugin,
            guard: None,
            rule_id: None,
            plugin_id: Some("p1".into()),
            gate_id: None,
            rule_reason: None,
            unparseable: false,
            skipped_plugins: Vec::new(),
        };
        assert_eq!(
            plugin.audit_reason().as_deref(),
            Some("policy plugin 'p1' returned ask")
        );
    }
}
