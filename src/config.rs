//! Declarative TOML policy configuration schema, validation, and compilation.
//!
//! All configuration structs enforce `#[serde(deny_unknown_fields)]` so typos or
//! unsupported keys fail closed at load time. Every regular expression and glob
//! pattern is compiled and validated eagerly when loading the configuration.

use crate::path;
use crate::plugin::{CompiledPlugin, MAX_PLUGINS, PluginConfig, compile_plugin};
use crate::protocol::HookEvent;
use crate::rx::Re;
use glob::{MatchOptions, Pattern};
use serde::Deserialize;
use std::collections::HashSet;
use std::fmt;
use std::path::{Path, PathBuf};

/// Strict glob match options enforcing literal path separators.
pub const GLOB_MATCH_OPTIONS: MatchOptions = MatchOptions {
    case_sensitive: true,
    require_literal_separator: true,
    require_literal_leading_dot: false,
};

fn default_true() -> bool {
    true
}

/// Action to take when the hardened shell parser flags a command as unparseable.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnparseableAction {
    Deny,
    #[default]
    Ask,
    Allow,
}

impl UnparseableAction {
    /// Strictness rank (`allow < ask < deny`) used for monotonic layer merges.
    pub fn strictness(self) -> u8 {
        match self {
            Self::Allow => 0,
            Self::Ask => 1,
            Self::Deny => 2,
        }
    }

    /// Return the stricter of `self` and `other` (`deny > ask > allow`).
    pub fn strictest(self, other: Self) -> Self {
        if self.strictness() >= other.strictness() {
            self
        } else {
            other
        }
    }
}

impl fmt::Display for UnparseableAction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Deny => f.write_str("deny"),
            Self::Ask => f.write_str("ask"),
            Self::Allow => f.write_str("allow"),
        }
    }
}

/// Action emitted by a built-in guard when triggered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuardAction {
    #[default]
    Deny,
    Ask,
}

impl GuardAction {
    /// Strictness rank (`ask < deny`) used for monotonic layer merges.
    pub fn strictness(self) -> u8 {
        match self {
            Self::Ask => 0,
            Self::Deny => 1,
        }
    }

    /// Return the stricter of `self` and `other` (`deny > ask`).
    pub fn strictest(self, other: Self) -> Self {
        if self.strictness() >= other.strictness() {
            self
        } else {
            other
        }
    }
}

/// Trust and origin classification of a loaded policy layer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayerKind {
    Base,
    PolicyPack,
    RepoLocal,
}

impl fmt::Display for LayerKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base => f.write_str("base"),
            Self::PolicyPack => f.write_str("pack"),
            Self::RepoLocal => f.write_str("repo"),
        }
    }
}

/// Summary metadata for a single loaded policy layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerSummary {
    pub path: PathBuf,
    pub kind: LayerKind,
    pub total_rules: usize,
    pub enabled_rules: usize,
}

/// Action emitted by a declarative policy rule when matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum RuleAction {
    Allow,
    Deny,
    Ask,
    Context,
}

/// Hook lifecycle event matched by a declarative policy rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub enum RuleEvent {
    PreToolUse,
    PostToolUse,
    PostToolUseFailure,
    SessionStart,
    PreInvocation,
    Stop,
}

impl RuleEvent {
    /// Return `true` if this configured event matches the normalised [`HookEvent`].
    pub fn matches(&self, event: &HookEvent) -> bool {
        matches!(
            (self, event),
            (Self::PreToolUse, HookEvent::PreToolUse)
                | (Self::PostToolUse, HookEvent::PostToolUse)
                | (Self::PostToolUseFailure, HookEvent::PostToolUseFailure)
                | (Self::SessionStart, HookEvent::SessionStart)
                | (Self::PreInvocation, HookEvent::PreInvocation)
                | (Self::Stop, HookEvent::Stop)
        )
    }
}

/// Root configuration deserialised from `agent-guard.toml`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuardConfig {
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub audit: AuditConfig,
    #[serde(default)]
    pub builtins: BuiltinsConfig,
    #[serde(default)]
    pub rules: Vec<RuleConfig>,
    #[serde(default)]
    pub plugins: Vec<PluginConfig>,
}

/// Optional structured decision/audit event sink configuration (`[audit]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditConfig {
    /// Absolute (or `~/...`) path to a JSONL file receiving `agent-guard.decision-event.v1` events.
    #[serde(default)]
    pub path: Option<String>,
    /// Whether to record `allow` decisions in addition to non-allow decisions (default: `true`).
    #[serde(default = "default_true")]
    pub include_allow: bool,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            path: None,
            include_allow: true,
        }
    }
}

/// Global engine defaults (`[defaults]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsConfig {
    /// Policy decision when shell parsing fails closed (`"deny"`, `"ask"`, `"allow"`).
    #[serde(default)]
    pub on_unparseable: UnparseableAction,
    /// Safe read-only tool names that may bypass declarative rules (never built-in guards).
    #[serde(default)]
    pub fast_allow_tools: Vec<String>,
    /// Safe read-only shell command prefixes that may bypass declarative rules (never built-in guards).
    #[serde(default)]
    pub fast_allow_commands: Vec<String>,
    /// Explicitly opt in to loading a repo-local `.agent-guard.toml` layer (default: `false`).
    #[serde(default)]
    pub load_repo_config: bool,
}

/// Built-in generic guard toggles and parameters (`[builtins]`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltinsConfig {
    #[serde(default)]
    pub secret_read: SecretReadConfig,
    #[serde(default)]
    pub protected_paths: ProtectedPathsConfig,
    #[serde(default)]
    pub git_commit_trailers: GitCommitTrailersConfig,
}

/// Default sensitive file patterns blocked by the `secret_read` built-in guard.
pub fn default_secret_read_patterns() -> Vec<String> {
    vec![
        ".env".into(),
        ".env.*".into(),
        "*.pem".into(),
        "*.key".into(),
        "id_rsa".into(),
        "id_ed25519".into(),
        ".aws/credentials".into(),
        ".netrc".into(),
    ]
}

/// Configuration for the built-in `secret_read` guard (`[builtins.secret_read]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretReadConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_secret_read_patterns")]
    pub patterns: Vec<String>,
    #[serde(default)]
    pub action: GuardAction,
    #[serde(default)]
    pub reason: Option<String>,
}

impl Default for SecretReadConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            patterns: default_secret_read_patterns(),
            action: GuardAction::Deny,
            reason: None,
        }
    }
}

/// Configuration for the built-in `protected_paths` guard (`[builtins.protected_paths]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectedPathsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub action: GuardAction,
    #[serde(default)]
    pub reason: Option<String>,
}

impl Default for ProtectedPathsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            paths: Vec::new(),
            action: GuardAction::Deny,
            reason: None,
        }
    }
}

/// Configuration for the built-in `git_commit_trailers` guard (`[builtins.git_commit_trailers]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitCommitTrailersConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub forbidden_patterns: Vec<String>,
    #[serde(default)]
    pub action: GuardAction,
    #[serde(default)]
    pub reason: Option<String>,
}

impl Default for GitCommitTrailersConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            forbidden_patterns: Vec::new(),
            action: GuardAction::Deny,
            reason: None,
        }
    }
}

/// One declarative policy rule (`[[rules]]`).
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleConfig {
    pub id: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub events: Option<Vec<RuleEvent>>,
    #[serde(default)]
    pub tools: Option<Vec<String>>,
    #[serde(default)]
    pub command_head: Option<Vec<String>>,
    #[serde(default)]
    pub command_regex: Option<String>,
    #[serde(default)]
    pub path_globs: Option<Vec<String>>,
    #[serde(default)]
    pub path_regex: Option<String>,
    #[serde(default)]
    pub content_regex: Option<String>,
    pub action: RuleAction,
    #[serde(default)]
    pub reason: String,
}

/// How a compiled glob pattern should be matched against resolved paths.
#[derive(Clone, Debug)]
enum GlobMatchMode {
    /// Pattern without `/` (e.g. `.env`, `*.pem`): match basename or full path.
    Basename { pattern: Pattern },
    /// Relative pattern containing `/` (e.g. `.aws/credentials`, `secrets/*.key`):
    /// match exact relative path or any `**/<pattern>` suffix.
    RelativeSuffix {
        exact: Pattern,
        suffix: Pattern,
        base_exact: Option<Pattern>,
        base_suffix: Option<Pattern>,
        plain_suffix: Option<String>,
    },
    /// Absolute or `~`-expanded pattern (e.g. `/etc/**`, `~/.ssh/*`).
    Absolute {
        pattern: Pattern,
        base_pattern: Option<Pattern>,
        plain_prefix: Option<String>,
        static_prefix: String,
    },
}

/// Pre-compiled glob pattern with strict `require_literal_separator: true` semantics.
#[derive(Clone, Debug)]
pub struct CompiledGlob {
    pub raw: String,
    mode: GlobMatchMode,
}

pub(crate) fn has_glob_meta(s: &str) -> bool {
    s.contains('*') || s.contains('?') || s.contains('[')
}

/// Extract the longest leading path prefix of an absolute normalised glob that contains
/// no glob metacharacters (e.g. `/etc/**` -> `/etc`, `/workspace/readonly` -> `/workspace/readonly`).
fn static_absolute_prefix(norm: &str) -> String {
    let mut kept = Vec::new();
    for comp in norm.split('/').filter(|c| !c.is_empty()) {
        if has_glob_meta(comp) {
            break;
        }
        kept.push(comp);
    }
    if kept.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", kept.join("/"))
    }
}

impl CompiledGlob {
    /// Compile and validate a glob pattern.
    pub fn compile(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("glob pattern must not be empty".into());
        }
        if trimmed.starts_with('/') || trimmed.starts_with('~') {
            let expanded = path::expanduser(trimmed);
            let norm = path::normpath(&expanded);
            let pattern =
                Pattern::new(&norm).map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?;
            // A trailing `/**` pattern (e.g. `/etc/**`) must also match the base directory (`/etc`).
            let base_dir = norm
                .strip_suffix("/**")
                .map(|b| if b.is_empty() { "/" } else { b });
            let base_pattern = match base_dir {
                Some(b) => Some(
                    Pattern::new(b).map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?,
                ),
                None => None,
            };
            let plain_prefix = if !has_glob_meta(&norm) {
                Some(norm.clone())
            } else if let Some(b) = base_dir
                && !has_glob_meta(b)
            {
                Some(b.to_string())
            } else {
                None
            };
            let static_prefix = static_absolute_prefix(&norm);
            Ok(Self {
                raw: raw.to_string(),
                mode: GlobMatchMode::Absolute {
                    pattern,
                    base_pattern,
                    plain_prefix,
                    static_prefix,
                },
            })
        } else if trimmed.contains('/') {
            let norm = path::normpath(trimmed);
            let exact =
                Pattern::new(&norm).map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?;
            let suffix_pat = format!("**/{norm}");
            let suffix = Pattern::new(&suffix_pat)
                .map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?;
            let base_dir = norm.strip_suffix("/**").filter(|b| !b.is_empty());
            let base_exact = match base_dir {
                Some(b) => Some(
                    Pattern::new(b).map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?,
                ),
                None => None,
            };
            let base_suffix = match base_dir {
                Some(b) => Some(
                    Pattern::new(&format!("**/{b}"))
                        .map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?,
                ),
                None => None,
            };
            let plain_suffix = if !has_glob_meta(&norm) {
                Some(norm)
            } else if let Some(b) = base_dir
                && !has_glob_meta(b)
            {
                Some(b.to_string())
            } else {
                None
            };
            Ok(Self {
                raw: raw.to_string(),
                mode: GlobMatchMode::RelativeSuffix {
                    exact,
                    suffix,
                    base_exact,
                    base_suffix,
                    plain_suffix,
                },
            })
        } else {
            let pattern =
                Pattern::new(trimmed).map_err(|e| format!("invalid glob pattern '{raw}': {e}"))?;
            Ok(Self {
                raw: raw.to_string(),
                mode: GlobMatchMode::Basename { pattern },
            })
        }
    }

    /// Return `true` if `candidate` matches this glob either lexically or after
    /// resolving symlinks via [`path::canonicalise_with_existing_ancestor`].
    ///
    /// When `match_prefix_dir` is `true`, a plain directory path without wildcards
    /// also matches any path strictly underneath it (`path::is_under`).
    pub fn matches(&self, candidate: &str, match_prefix_dir: bool) -> bool {
        let norm_lexical = path::normpath(&path::expanduser(candidate));
        if self.matches_normalised(&norm_lexical, match_prefix_dir) {
            return true;
        }
        let resolved = path::canonicalise_with_existing_ancestor(candidate);
        resolved != norm_lexical && self.matches_normalised(&resolved, match_prefix_dir)
    }

    fn matches_normalised(&self, norm_candidate: &str, match_prefix_dir: bool) -> bool {
        match &self.mode {
            GlobMatchMode::Basename { pattern } => {
                let base = path::basename(norm_candidate);
                (!base.is_empty() && pattern.matches_with(&base, GLOB_MATCH_OPTIONS))
                    || pattern.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
            }
            GlobMatchMode::RelativeSuffix {
                exact,
                suffix,
                base_exact,
                base_suffix,
                plain_suffix,
            } => {
                if exact.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
                    || suffix.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
                {
                    return true;
                }
                if let Some(be) = base_exact
                    && be.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
                {
                    return true;
                }
                if let Some(bs) = base_suffix
                    && bs.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
                {
                    return true;
                }
                if match_prefix_dir && let Some(ps) = plain_suffix {
                    let needle = format!("/{ps}/");
                    if norm_candidate.contains(&needle)
                        || norm_candidate.starts_with(&format!("{ps}/"))
                        || norm_candidate == ps
                        || norm_candidate.ends_with(&format!("/{ps}"))
                    {
                        return true;
                    }
                }
                false
            }
            GlobMatchMode::Absolute {
                pattern,
                base_pattern,
                plain_prefix,
                ..
            } => {
                if pattern.matches_with(norm_candidate, GLOB_MATCH_OPTIONS) {
                    return true;
                }
                if let Some(bp) = base_pattern
                    && bp.matches_with(norm_candidate, GLOB_MATCH_OPTIONS)
                {
                    return true;
                }
                if match_prefix_dir && let Some(prefix) = plain_prefix {
                    return path::is_under(norm_candidate, prefix);
                }
                false
            }
        }
    }

    /// Return `true` if `target` (lexically or after symlink canonicalisation) is equal to
    /// or an ancestor directory of this glob's protected static prefix.
    ///
    /// Used to block destructive directory/tree operations such as `rm -rf /workspace`
    /// when `/workspace/readonly` is protected.
    pub fn is_ancestor_of_protected(&self, target: &str) -> bool {
        let GlobMatchMode::Absolute { static_prefix, .. } = &self.mode else {
            return false;
        };
        let norm_target = path::normpath(&path::expanduser(target));
        if path::is_abs(&norm_target) && path::is_under(static_prefix, &norm_target) {
            return true;
        }
        let resolved_target = path::canonicalise_with_existing_ancestor(target);
        resolved_target != norm_target
            && path::is_abs(&resolved_target)
            && path::is_under(static_prefix, &resolved_target)
    }
}

/// Compiled global defaults.
#[derive(Debug, Default)]
pub struct CompiledDefaults {
    pub on_unparseable: UnparseableAction,
    pub fast_allow_tools: Vec<String>,
    pub fast_allow_commands: Vec<Vec<String>>,
    pub load_repo_config: bool,
}

/// Compiled `secret_read` built-in guard.
#[derive(Debug)]
pub struct CompiledSecretRead {
    pub enabled: bool,
    pub patterns: Vec<CompiledGlob>,
    pub action: GuardAction,
    pub reason: Option<String>,
}

/// Compiled `protected_paths` built-in guard.
#[derive(Debug)]
pub struct CompiledProtectedPaths {
    pub enabled: bool,
    pub paths: Vec<CompiledGlob>,
    pub action: GuardAction,
    pub reason: Option<String>,
}

/// Compiled `git_commit_trailers` built-in guard.
#[derive(Debug)]
pub struct CompiledGitCommitTrailers {
    pub enabled: bool,
    pub forbidden_patterns: Vec<(String, Re)>,
    pub action: GuardAction,
    pub reason: Option<String>,
}

/// All compiled built-in guards.
#[derive(Debug)]
pub struct CompiledBuiltins {
    pub secret_read: CompiledSecretRead,
    pub protected_paths: CompiledProtectedPaths,
    pub git_commit_trailers: CompiledGitCommitTrailers,
}

/// Compiled declarative policy rule.
#[derive(Debug)]
pub struct CompiledRule {
    pub id: String,
    pub description: Option<String>,
    pub enabled: bool,
    pub priority: i32,
    pub events: Option<Vec<RuleEvent>>,
    pub tools: Option<Vec<Re>>,
    pub command_head: Option<Vec<String>>,
    pub command_regex: Option<Re>,
    pub path_globs: Option<Vec<CompiledGlob>>,
    pub path_regex: Option<Re>,
    pub content_regex: Option<Re>,
    pub action: RuleAction,
    pub reason: String,
    /// Source layer path where this rule was defined (`None` for inline TOML strings).
    pub source: Option<PathBuf>,
}

/// Validated, pre-compiled policy configuration ready for fast evaluation.
#[derive(Debug)]
pub struct CompiledConfig {
    pub version: Option<u32>,
    pub defaults: CompiledDefaults,
    pub audit: AuditConfig,
    pub builtins: CompiledBuiltins,
    pub rules: Vec<CompiledRule>,
    pub plugins: Vec<CompiledPlugin>,
    /// Ordered list of policy layers that contributed to this compiled configuration.
    pub layers: Vec<LayerSummary>,
}

impl Default for CompiledConfig {
    fn default() -> Self {
        GuardConfig::default()
            .compile()
            .expect("default GuardConfig must always compile")
    }
}

impl GuardConfig {
    /// Validate and compile all regexes and glob patterns in this configuration.
    pub fn compile(self) -> Result<CompiledConfig, String> {
        // Compile defaults.
        let mut fast_allow_commands = Vec::with_capacity(self.defaults.fast_allow_commands.len());
        for raw_cmd in &self.defaults.fast_allow_commands {
            let tokens = crate::shlex::split(raw_cmd).map_err(|e| {
                format!("invalid fast_allow_commands entry '{raw_cmd}' in [defaults]: {e}")
            })?;
            if tokens.is_empty() {
                return Err("empty entry in defaults.fast_allow_commands".into());
            }
            fast_allow_commands.push(tokens);
        }
        let defaults = CompiledDefaults {
            on_unparseable: self.defaults.on_unparseable,
            fast_allow_tools: self.defaults.fast_allow_tools,
            fast_allow_commands,
            load_repo_config: self.defaults.load_repo_config,
        };

        // Compile built-in secret_read.
        let mut secret_patterns = Vec::with_capacity(self.builtins.secret_read.patterns.len());
        for pat in &self.builtins.secret_read.patterns {
            secret_patterns.push(
                CompiledGlob::compile(pat)
                    .map_err(|e| format!("builtins.secret_read.patterns: {e}"))?,
            );
        }
        let secret_read = CompiledSecretRead {
            enabled: self.builtins.secret_read.enabled,
            patterns: secret_patterns,
            action: self.builtins.secret_read.action,
            reason: self.builtins.secret_read.reason,
        };

        // Compile built-in protected_paths.
        let mut protected_globs = Vec::with_capacity(self.builtins.protected_paths.paths.len());
        for pat in &self.builtins.protected_paths.paths {
            protected_globs.push(
                CompiledGlob::compile(pat)
                    .map_err(|e| format!("builtins.protected_paths.paths: {e}"))?,
            );
        }
        let protected_paths = CompiledProtectedPaths {
            enabled: self.builtins.protected_paths.enabled,
            paths: protected_globs,
            action: self.builtins.protected_paths.action,
            reason: self.builtins.protected_paths.reason,
        };

        // Compile built-in git_commit_trailers.
        let mut trailer_regexes =
            Vec::with_capacity(self.builtins.git_commit_trailers.forbidden_patterns.len());
        for pat in &self.builtins.git_commit_trailers.forbidden_patterns {
            let re = Re::try_new(pat).map_err(|e| {
                format!(
                    "builtins.git_commit_trailers.forbidden_patterns: invalid regex '{pat}': {e}"
                )
            })?;
            trailer_regexes.push((pat.clone(), re));
        }
        let git_commit_trailers = CompiledGitCommitTrailers {
            enabled: self.builtins.git_commit_trailers.enabled,
            forbidden_patterns: trailer_regexes,
            action: self.builtins.git_commit_trailers.action,
            reason: self.builtins.git_commit_trailers.reason,
        };

        // Compile declarative rules.
        let mut seen_ids = HashSet::new();
        let mut compiled_rules = Vec::with_capacity(self.rules.len());
        for (idx, rule) in self.rules.into_iter().enumerate() {
            let compiled = compile_rule(rule, idx, None)?;
            if !seen_ids.insert(compiled.id.clone()) {
                return Err(format!("duplicate rule id '{}'", compiled.id));
            }
            compiled_rules.push(compiled);
        }

        // Stable sort by priority descending so higher-priority rules evaluate first,
        // preserving config file order on equal priority.
        compiled_rules.sort_by_key(|a| std::cmp::Reverse(a.priority));

        // Compile external policy plugins.
        if self.plugins.len() > MAX_PLUGINS {
            return Err(format!(
                "plugin limit exceeded: {} configured (maximum {MAX_PLUGINS})",
                self.plugins.len()
            ));
        }
        let mut seen_plugin_ids = HashSet::new();
        let mut compiled_plugins = Vec::with_capacity(self.plugins.len());
        for (idx, plugin) in self.plugins.into_iter().enumerate() {
            let compiled = compile_plugin(plugin, idx, None)?;
            if !seen_plugin_ids.insert(compiled.id.clone()) {
                return Err(format!("duplicate plugin id '{}'", compiled.id));
            }
            compiled_plugins.push(compiled);
        }

        // Validate [audit] path if configured.
        let audit = if let Some(raw_path) = self.audit.path {
            let validated = crate::audit::validate_audit_path(Path::new(&raw_path))
                .map_err(|e| format!("invalid [audit] config: {e}"))?;
            AuditConfig {
                path: Some(validated.to_string_lossy().into_owned()),
                include_allow: self.audit.include_allow,
            }
        } else {
            AuditConfig {
                path: None,
                include_allow: self.audit.include_allow,
            }
        };

        Ok(CompiledConfig {
            version: self.version,
            defaults,
            audit,
            builtins: CompiledBuiltins {
                secret_read,
                protected_paths,
                git_commit_trailers,
            },
            rules: compiled_rules,
            plugins: compiled_plugins,
            layers: Vec::new(),
        })
    }
}

/// Validate and compile a single [`RuleConfig`] into a [`CompiledRule`].
pub(crate) fn compile_rule(
    rule: RuleConfig,
    idx: usize,
    source: Option<PathBuf>,
) -> Result<CompiledRule, String> {
    let id = rule.id.trim().to_string();
    if id.is_empty() {
        return Err(format!("rules[{idx}].id must not be empty"));
    }

    let tools = match rule.tools {
        Some(list) => {
            let mut out = Vec::with_capacity(list.len());
            for pat in list {
                let anchored = format!(r"\A(?:{pat})\z");
                let re = Re::try_new(&anchored)
                    .map_err(|e| format!("rule '{id}' tools: invalid regex '{pat}': {e}"))?;
                out.push(re);
            }
            Some(out)
        }
        None => None,
    };

    let command_regex = match rule.command_regex {
        Some(pat) => {
            let re = Re::try_new(&pat)
                .map_err(|e| format!("rule '{id}' command_regex: invalid regex '{pat}': {e}"))?;
            Some(re)
        }
        None => None,
    };

    let path_globs = match rule.path_globs {
        Some(list) => {
            let mut out = Vec::with_capacity(list.len());
            for pat in list {
                out.push(
                    CompiledGlob::compile(&pat)
                        .map_err(|e| format!("rule '{id}' path_globs: {e}"))?,
                );
            }
            Some(out)
        }
        None => None,
    };

    let path_regex = match rule.path_regex {
        Some(pat) => {
            let re = Re::try_new(&pat)
                .map_err(|e| format!("rule '{id}' path_regex: invalid regex '{pat}': {e}"))?;
            Some(re)
        }
        None => None,
    };

    let content_regex = match rule.content_regex {
        Some(pat) => {
            let re = Re::try_new(&pat)
                .map_err(|e| format!("rule '{id}' content_regex: invalid regex '{pat}': {e}"))?;
            Some(re)
        }
        None => None,
    };

    Ok(CompiledRule {
        id,
        description: rule.description,
        enabled: rule.enabled,
        priority: rule.priority,
        events: rule.events,
        tools,
        command_head: rule.command_head,
        command_regex,
        path_globs,
        path_regex,
        content_regex,
        action: rule.action,
        reason: rule.reason,
        source,
    })
}

/// Parse and compile a TOML policy string, rejecting syntax errors, unknown fields,
/// invalid regular expressions, and invalid glob patterns.
pub fn parse_config(raw: &str) -> Result<CompiledConfig, String> {
    let cfg: GuardConfig =
        toml::from_str(raw).map_err(|e| format!("invalid TOML in config: {e}"))?;
    cfg.compile()
}

/// Load, parse, and compile a TOML configuration file from disk.
pub fn load_config(path: &Path) -> Result<CompiledConfig, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read config '{}': {e}", path.display()))?;
    let cfg: GuardConfig = toml::from_str(&raw)
        .map_err(|e| format!("invalid TOML in config '{}': {e}", path.display()))?;
    let mut compiled = cfg
        .compile()
        .map_err(|e| format!("invalid config '{}': {e}", path.display()))?;
    let total_rules = compiled.rules.len();
    let enabled_rules = compiled.rules.iter().filter(|r| r.enabled).count();
    for rule in &mut compiled.rules {
        rule.source = Some(path.to_path_buf());
    }
    for plugin in &mut compiled.plugins {
        plugin.source = Some(path.to_path_buf());
    }
    compiled.layers.push(LayerSummary {
        path: path.to_path_buf(),
        kind: LayerKind::Base,
        total_rules,
        enabled_rules,
    });
    Ok(compiled)
}

impl CompiledConfig {
    /// Return a concise human-readable summary of this compiled configuration.
    pub fn summary(&self) -> String {
        let total = self.rules.len();
        let enabled = self.rules.iter().filter(|r| r.enabled).count();
        let mut active_builtins = Vec::new();
        if self.builtins.secret_read.enabled {
            active_builtins.push("secret_read");
        }
        if self.builtins.protected_paths.enabled {
            active_builtins.push("protected_paths");
        }
        if self.builtins.git_commit_trailers.enabled {
            active_builtins.push("git_commit_trailers");
        }
        let builtins_str = if active_builtins.is_empty() {
            "none".to_string()
        } else {
            active_builtins.join(", ")
        };
        let total_plugins = self.plugins.len();
        let enabled_plugins = self.plugins.iter().filter(|p| p.enabled).count();
        format!(
            "rules: {enabled}/{total} enabled, plugins: {enabled_plugins}/{total_plugins} enabled, builtins: [{builtins_str}], on_unparseable: {}",
            self.defaults.on_unparseable
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_full_config_compiles() {
        let toml_str = r#"
version = 1

[defaults]
on_unparseable = "deny"
fast_allow_tools = ["Read", "Glob"]
fast_allow_commands = ["git status", "ls"]

[builtins.secret_read]
enabled = true
patterns = [".env", ".env.*", "*.pem", ".aws/credentials"]

[builtins.protected_paths]
enabled = true
paths = ["/etc/**", "/workspace/locked"]

[builtins.git_commit_trailers]
enabled = true
forbidden_patterns = ["(?i)^Signed-off-by:"]

[[rules]]
id = "block-force-push"
priority = 10
events = ["PreToolUse"]
tools = ["Bash"]
command_head = ["git"]
command_regex = "push.*--force"
action = "deny"
reason = "Force push is forbidden"
"#;
        let compiled = parse_config(toml_str).expect("valid config should compile");
        assert_eq!(compiled.version, Some(1));
        assert_eq!(compiled.defaults.on_unparseable, UnparseableAction::Deny);
        assert!(compiled.builtins.secret_read.enabled);
        assert!(compiled.builtins.protected_paths.enabled);
        assert!(compiled.builtins.git_commit_trailers.enabled);
        assert_eq!(compiled.rules.len(), 1);
        assert_eq!(compiled.rules[0].id, "block-force-push");
    }

    #[test]
    fn test_rejects_unknown_fields_in_all_sections() {
        assert!(parse_config("unknown = 1\n").is_err());
        assert!(parse_config("[defaults]\nunknown = true\n").is_err());
        assert!(parse_config("[builtins]\nunknown = true\n").is_err());
        assert!(parse_config("[builtins.secret_read]\nunknown = true\n").is_err());
        assert!(parse_config("[builtins.protected_paths]\nunknown = true\n").is_err());
        assert!(parse_config("[builtins.git_commit_trailers]\nunknown = true\n").is_err());
        assert!(parse_config("[[rules]]\nid = \"a\"\naction = \"deny\"\nextra = 1\n").is_err());
    }

    #[test]
    fn test_rejects_invalid_regex_and_glob() {
        let bad_regex = r#"
[[rules]]
id = "bad-rx"
command_regex = "[unclosed"
action = "deny"
reason = "bad"
"#;
        let err = parse_config(bad_regex).unwrap_err();
        assert!(err.contains("command_regex"), "err={err}");

        let bad_glob = r#"
[[rules]]
id = "bad-glob"
path_globs = ["[unclosed"]
action = "deny"
reason = "bad"
"#;
        let err = parse_config(bad_glob).unwrap_err();
        assert!(err.contains("path_globs"), "err={err}");

        let bad_builtin_glob = r#"
[builtins.secret_read]
patterns = ["[invalid"]
"#;
        let err = parse_config(bad_builtin_glob).unwrap_err();
        assert!(err.contains("secret_read"), "err={err}");

        let bad_trailer_rx = r#"
[builtins.git_commit_trailers]
forbidden_patterns = ["(unclosed"]
"#;
        let err = parse_config(bad_trailer_rx).unwrap_err();
        assert!(err.contains("git_commit_trailers"), "err={err}");
    }

    #[test]
    fn test_rejects_duplicate_and_empty_rule_ids() {
        let dup = r#"
[[rules]]
id = "r1"
action = "deny"
reason = "a"

[[rules]]
id = "r1"
action = "ask"
reason = "b"
"#;
        assert!(parse_config(dup).unwrap_err().contains("duplicate rule id"));

        let empty = r#"
[[rules]]
id = "   "
action = "deny"
reason = "a"
"#;
        assert!(
            parse_config(empty)
                .unwrap_err()
                .contains("must not be empty")
        );
    }

    #[test]
    fn test_compiled_glob_literal_separator_semantics() {
        let single_star = CompiledGlob::compile("/workspace/*.txt").unwrap();
        assert!(single_star.matches("/workspace/a.txt", false));
        assert!(!single_star.matches("/workspace/sub/a.txt", false));

        let basename_glob = CompiledGlob::compile(".env.*").unwrap();
        assert!(basename_glob.matches("/workspace/app/.env.local", false));
        assert!(!basename_glob.matches("/workspace/app/env.local", false));

        let rel_suffix = CompiledGlob::compile(".aws/credentials").unwrap();
        assert!(rel_suffix.matches("/home/user/.aws/credentials", false));
        assert!(!rel_suffix.matches("/home/user/.aws/config", false));

        let dir_prefix = CompiledGlob::compile("/workspace/locked").unwrap();
        assert!(dir_prefix.matches("/workspace/locked/file.rs", true));
        assert!(!dir_prefix.matches("/workspace/locked-other/file.rs", true));
    }
}
