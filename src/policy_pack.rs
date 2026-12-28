//! Layered policy pack loader and monotonic merge engine.
//!
//! Loads policy layers in deterministic order:
//! 1. Base configuration (`--config <path>` or default `~/.config/agent-guard/agent-guard.toml` if present).
//! 2. Policy pack directories: `~/.config/agent-guard/policies.d/*.toml` (sorted lexicographically
//!    by filename), colon-separated directories from `$AGENT_GUARD_POLICY_DIRS`, and repeatable
//!    `--policy-dir <dir>` CLI directories.
//! 3. Optional repo-local `.agent-guard.toml` (only when explicitly opted in via
//!    `--allow-repo-config` or `defaults.load_repo_config = true` in a trusted layer).
//!
//! ## Security invariants
//! - Every layer is validated eagerly (`deny_unknown_fields`, regexes, globs, and `fast_allow_commands`).
//! - Symlinks escaping a policy directory or repository root are rejected fail-closed.
//! - Built-in guards (`secret_read`, `protected_paths`, `git_commit_trailers`) merge monotonically
//!   (union of patterns/paths/regexes, `enabled` OR-ed, `action` strictest-wins `deny > ask`).
//! - Lower-trust / repo-local layers cannot disable already-enabled built-ins, cannot weaken
//!   `on_unparseable` (`deny > ask > allow`), cannot overwrite trusted built-in reasons, and
//!   cannot add entries to `fast_allow_tools` or `fast_allow_commands`.
//! - Declarative rules from all layers combine with deterministic `deny > ask > allow` precedence
//!   regardless of layer order, with `priority` breaking ties within the same action class.

use crate::config::{
    AuditConfig, CompiledBuiltins, CompiledConfig, CompiledDefaults, CompiledGitCommitTrailers,
    CompiledGlob, CompiledProtectedPaths, CompiledRule, CompiledSecretRead, GuardAction, LayerKind,
    LayerSummary, RuleConfig, UnparseableAction, compile_rule, default_secret_read_patterns,
};
use crate::path;
use crate::plugin::{CompiledPlugin, MAX_PLUGINS, PluginConfig, compile_plugin};
use crate::rx::Re;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};

/// Environment variable specifying additional colon-separated policy pack directories.
pub const ENV_POLICY_DIRS: &str = "AGENT_GUARD_POLICY_DIRS";

/// Maximum allowed size of an individual policy TOML file (1 MiB).
pub const MAX_POLICY_FILE_BYTES: u64 = 1_048_576;

/// Maximum total number of policy files loaded across all layers.
pub const MAX_POLICY_FILES: usize = 64;

/// Options controlling layered policy discovery and loading.
#[derive(Clone, Debug, Default)]
pub struct LoadOptions {
    /// Explicit base configuration file (`--config <path>`).
    pub config_path: Option<PathBuf>,
    /// Repeatable CLI policy pack directories (`--policy-dir <dir>`).
    pub policy_dirs: Vec<PathBuf>,
    /// Explicitly opt in to loading `.agent-guard.toml` from `repo_dir`.
    pub allow_repo_config: bool,
    /// Override default config directory (defaults to `$XDG_CONFIG_HOME/agent-guard` or `~/.config/agent-guard`).
    pub default_config_dir: Option<PathBuf>,
    /// Override `$AGENT_GUARD_POLICY_DIRS` (when `None`, reads the process environment variable).
    pub env_policy_dirs: Option<Vec<PathBuf>>,
    /// Override repository directory for `.agent-guard.toml` lookup (defaults to current working directory).
    pub repo_dir: Option<PathBuf>,
}

/// Raw partial layer configuration preserving omitted fields so monotonic merges
/// distinguish "unset" from explicit defaults.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLayerConfig {
    #[serde(default)]
    version: Option<u32>,
    #[serde(default)]
    defaults: Option<RawDefaultsConfig>,
    #[serde(default)]
    audit: Option<RawAuditConfig>,
    #[serde(default)]
    builtins: Option<RawBuiltinsConfig>,
    #[serde(default)]
    rules: Vec<RuleConfig>,
    #[serde(default)]
    plugins: Option<Vec<PluginConfig>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAuditConfig {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    include_allow: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefaultsConfig {
    #[serde(default)]
    on_unparseable: Option<UnparseableAction>,
    #[serde(default)]
    fast_allow_tools: Option<Vec<String>>,
    #[serde(default)]
    fast_allow_commands: Option<Vec<String>>,
    #[serde(default)]
    load_repo_config: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuiltinsConfig {
    #[serde(default)]
    secret_read: Option<RawSecretReadConfig>,
    #[serde(default)]
    protected_paths: Option<RawProtectedPathsConfig>,
    #[serde(default)]
    git_commit_trailers: Option<RawGitCommitTrailersConfig>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSecretReadConfig {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    patterns: Option<Vec<String>>,
    #[serde(default)]
    action: Option<GuardAction>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProtectedPathsConfig {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    paths: Option<Vec<String>>,
    #[serde(default)]
    action: Option<GuardAction>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGitCommitTrailersConfig {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    forbidden_patterns: Option<Vec<String>>,
    #[serde(default)]
    action: Option<GuardAction>,
    #[serde(default)]
    reason: Option<String>,
}

/// Resolve the default `agent-guard` configuration directory.
pub fn resolve_default_config_dir(override_dir: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = override_dir {
        return Some(dir.to_path_buf());
    }
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        let trimmed = xdg.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed).join("agent-guard"));
        }
    }
    let home = path::home();
    if home.is_empty() {
        None
    } else {
        Some(PathBuf::from(home).join(".config").join("agent-guard"))
    }
}

/// Resolve policy pack directories from `$AGENT_GUARD_POLICY_DIRS` (or an explicit test override).
fn resolve_env_policy_dirs(override_dirs: Option<&[PathBuf]>) -> Vec<PathBuf> {
    if let Some(dirs) = override_dirs {
        return dirs
            .iter()
            .filter(|d| !d.as_os_str().is_empty())
            .cloned()
            .collect();
    }
    let Some(raw) = std::env::var_os(ENV_POLICY_DIRS) else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }
    std::env::split_paths(&raw)
        .filter(|p| !p.as_os_str().is_empty())
        .collect()
}

/// Accumulator enforcing monotonic merge invariants across layers.
#[derive(Default)]
struct MergeState {
    version: Option<u32>,
    on_unparseable: Option<UnparseableAction>,
    fast_allow_tools: Vec<String>,
    seen_fast_allow_tools: HashSet<String>,
    fast_allow_commands: Vec<Vec<String>>,
    seen_fast_allow_commands: HashSet<Vec<String>>,
    load_repo_config: bool,
    audit_path: Option<String>,
    audit_include_allow: Option<bool>,

    secret_enabled: bool,
    secret_patterns: Vec<CompiledGlob>,
    seen_secret_patterns: HashSet<String>,
    secret_action: Option<GuardAction>,
    secret_reason: Option<String>,

    protected_enabled: bool,
    protected_paths: Vec<CompiledGlob>,
    seen_protected_paths: HashSet<String>,
    protected_action: Option<GuardAction>,
    protected_reason: Option<String>,

    trailers_enabled: bool,
    trailers_patterns: Vec<(String, Re)>,
    seen_trailers_patterns: HashSet<String>,
    trailers_action: Option<GuardAction>,
    trailers_reason: Option<String>,

    rules: Vec<CompiledRule>,
    seen_rule_ids: HashMap<String, PathBuf>,
    plugins: Vec<CompiledPlugin>,
    seen_plugin_ids: HashMap<String, PathBuf>,
    layers: Vec<LayerSummary>,
}

impl MergeState {
    fn check_file_limit(&self, file_path: &Path) -> Result<(), String> {
        if self.layers.len() >= MAX_POLICY_FILES {
            return Err(format!(
                "policy file limit exceeded: cannot load '{}' (maximum {} policy files)",
                file_path.display(),
                MAX_POLICY_FILES
            ));
        }
        Ok(())
    }

    fn load_and_merge_file(&mut self, file_path: &Path, kind: LayerKind) -> Result<(), String> {
        self.check_file_limit(file_path)?;
        let parsed = read_and_parse_layer(file_path)?;
        self.merge_layer(file_path, kind, parsed)
    }

    fn merge_secret_read(
        &mut self,
        layer_path: &Path,
        is_repo_local: bool,
        sr: RawSecretReadConfig,
    ) -> Result<(), String> {
        let was_enabled = self.secret_enabled;
        let layer_enabled = sr.enabled.unwrap_or(true);
        if let Some(pats) = sr.patterns {
            for pat in pats {
                let compiled = CompiledGlob::compile(&pat).map_err(|e| {
                    format!(
                        "builtins.secret_read.patterns in '{}': {e}",
                        layer_path.display()
                    )
                })?;
                if self.seen_secret_patterns.insert(pat) {
                    self.secret_patterns.push(compiled);
                }
            }
        } else if layer_enabled && self.secret_patterns.is_empty() {
            for pat in default_secret_read_patterns() {
                let compiled = CompiledGlob::compile(&pat).map_err(|e| {
                    format!(
                        "builtins.secret_read.patterns in '{}': {e}",
                        layer_path.display()
                    )
                })?;
                if self.seen_secret_patterns.insert(pat) {
                    self.secret_patterns.push(compiled);
                }
            }
        }
        self.secret_enabled = self.secret_enabled || layer_enabled;
        // Resolve implicit Deny immediately when a layer enables the guard without an explicit
        // action so later/repo layers specifying `action = "ask"` cannot weaken it.
        let effective_action = sr.action.or(if layer_enabled {
            Some(GuardAction::Deny)
        } else {
            None
        });
        if let Some(act) = effective_action {
            self.secret_action = Some(match self.secret_action {
                Some(cur) => cur.strictest(act),
                None => act,
            });
        }
        if let Some(reason) = sr.reason
            && (!is_repo_local || (!was_enabled && layer_enabled && self.secret_reason.is_none()))
        {
            self.secret_reason = Some(reason);
        }
        Ok(())
    }

    fn merge_protected_paths(
        &mut self,
        layer_path: &Path,
        is_repo_local: bool,
        pp: RawProtectedPathsConfig,
    ) -> Result<(), String> {
        let was_enabled = self.protected_enabled;
        let layer_enabled = pp.enabled.unwrap_or(true);
        if let Some(paths) = pp.paths {
            for pat in paths {
                let compiled = CompiledGlob::compile(&pat).map_err(|e| {
                    format!(
                        "builtins.protected_paths.paths in '{}': {e}",
                        layer_path.display()
                    )
                })?;
                if self.seen_protected_paths.insert(pat) {
                    self.protected_paths.push(compiled);
                }
            }
        }
        self.protected_enabled = self.protected_enabled || layer_enabled;
        // Resolve implicit Deny immediately when a layer enables the guard without an explicit
        // action so later/repo layers specifying `action = "ask"` cannot weaken it.
        let effective_action = pp.action.or(if layer_enabled {
            Some(GuardAction::Deny)
        } else {
            None
        });
        if let Some(act) = effective_action {
            self.protected_action = Some(match self.protected_action {
                Some(cur) => cur.strictest(act),
                None => act,
            });
        }
        if let Some(reason) = pp.reason
            && (!is_repo_local
                || (!was_enabled && layer_enabled && self.protected_reason.is_none()))
        {
            self.protected_reason = Some(reason);
        }
        Ok(())
    }

    fn merge_git_commit_trailers(
        &mut self,
        layer_path: &Path,
        is_repo_local: bool,
        gct: RawGitCommitTrailersConfig,
    ) -> Result<(), String> {
        let was_enabled = self.trailers_enabled;
        let layer_enabled = gct.enabled.unwrap_or(true);
        if let Some(pats) = gct.forbidden_patterns {
            for pat in pats {
                let re = Re::try_new(&pat).map_err(|e| {
                    format!(
                        "builtins.git_commit_trailers.forbidden_patterns in '{}': invalid regex '{pat}': {e}",
                        layer_path.display()
                    )
                })?;
                if self.seen_trailers_patterns.insert(pat.clone()) {
                    self.trailers_patterns.push((pat, re));
                }
            }
        }
        self.trailers_enabled = self.trailers_enabled || layer_enabled;
        // Resolve implicit Deny immediately when a layer enables the guard without an explicit
        // action so later/repo layers specifying `action = "ask"` cannot weaken it.
        let effective_action = gct.action.or(if layer_enabled {
            Some(GuardAction::Deny)
        } else {
            None
        });
        if let Some(act) = effective_action {
            self.trailers_action = Some(match self.trailers_action {
                Some(cur) => cur.strictest(act),
                None => act,
            });
        }
        if let Some(reason) = gct.reason
            && (!is_repo_local || (!was_enabled && layer_enabled && self.trailers_reason.is_none()))
        {
            self.trailers_reason = Some(reason);
        }
        Ok(())
    }

    fn merge_layer(
        &mut self,
        layer_path: &Path,
        kind: LayerKind,
        raw: RawLayerConfig,
    ) -> Result<(), String> {
        self.check_file_limit(layer_path)?;
        let is_repo_local = kind == LayerKind::RepoLocal;

        if let Some(v) = raw.version
            && (!is_repo_local || self.version.is_none())
        {
            self.version = Some(v);
        }

        // 1. Merge [defaults] with strict monotonic / trust checks.
        if let Some(defs) = raw.defaults {
            if let Some(action) = defs.on_unparseable {
                match kind {
                    LayerKind::Base => {
                        self.on_unparseable = Some(action);
                    }
                    LayerKind::PolicyPack | LayerKind::RepoLocal => {
                        let current = self.on_unparseable.unwrap_or(UnparseableAction::Ask);
                        self.on_unparseable = Some(current.strictest(action));
                    }
                }
            }

            if let Some(tools) = defs.fast_allow_tools
                && !is_repo_local
            {
                for tool in tools {
                    if self.seen_fast_allow_tools.insert(tool.clone()) {
                        self.fast_allow_tools.push(tool);
                    }
                }
            }

            if let Some(cmds) = defs.fast_allow_commands {
                // Validate syntax eagerly on all layers, even repo-local layers whose
                // fast_allow entries are ignored for security.
                for raw_cmd in cmds {
                    let tokens = crate::shlex::split(&raw_cmd).map_err(|e| {
                        format!(
                            "invalid fast_allow_commands entry '{raw_cmd}' in [defaults] of '{}': {e}",
                            layer_path.display()
                        )
                    })?;
                    if tokens.is_empty() {
                        return Err(format!(
                            "empty entry in defaults.fast_allow_commands of '{}'",
                            layer_path.display()
                        ));
                    }
                    if !is_repo_local && self.seen_fast_allow_commands.insert(tokens.clone()) {
                        self.fast_allow_commands.push(tokens);
                    }
                }
            }

            if !is_repo_local && defs.load_repo_config == Some(true) {
                self.load_repo_config = true;
            }
        }

        // 1b. Merge [audit] (forbidden in repo-local configs).
        if let Some(raw_audit) = raw.audit {
            if is_repo_local {
                return Err(format!(
                    "repo-local config '{}' must not define [audit]",
                    layer_path.display()
                ));
            }
            if let Some(raw_path) = raw_audit.path {
                let validated =
                    crate::audit::validate_audit_path(Path::new(&raw_path)).map_err(|e| {
                        format!("invalid [audit] config in '{}': {e}", layer_path.display())
                    })?;
                self.audit_path = Some(validated.to_string_lossy().into_owned());
            }
            if let Some(include_allow) = raw_audit.include_allow {
                self.audit_include_allow = Some(include_allow);
            }
        }

        // 2. Merge [builtins] monotonically (union of patterns/paths/regexes, strictest action).
        if let Some(builtins) = raw.builtins {
            if let Some(sr) = builtins.secret_read {
                self.merge_secret_read(layer_path, is_repo_local, sr)?;
            }
            if let Some(pp) = builtins.protected_paths {
                self.merge_protected_paths(layer_path, is_repo_local, pp)?;
            }
            if let Some(gct) = builtins.git_commit_trailers {
                self.merge_git_commit_trailers(layer_path, is_repo_local, gct)?;
            }
        }

        // 3. Compile and combine declarative rules, tracking layer source and rejecting duplicate IDs.
        let total_rules = raw.rules.len();
        let mut enabled_rules = 0usize;
        for (idx, rule) in raw.rules.into_iter().enumerate() {
            let compiled = compile_rule(rule, idx, Some(layer_path.to_path_buf()))
                .map_err(|e| format!("invalid config '{}': {e}", layer_path.display()))?;
            if let Some(prev) = self.seen_rule_ids.get(&compiled.id) {
                return Err(format!(
                    "duplicate rule id '{}' in '{}' (already defined in '{}')",
                    compiled.id,
                    layer_path.display(),
                    prev.display()
                ));
            }
            if compiled.enabled {
                enabled_rules += 1;
            }
            self.seen_rule_ids
                .insert(compiled.id.clone(), layer_path.to_path_buf());
            self.rules.push(compiled);
        }

        // 4. Reject [[plugins]] in repo-local configs; compile and merge from trusted layers.
        if let Some(raw_plugins) = raw.plugins {
            if is_repo_local {
                return Err(format!(
                    "repo-local config '{}' must not define [[plugins]]",
                    layer_path.display()
                ));
            }
            for (idx, plugin) in raw_plugins.into_iter().enumerate() {
                if self.plugins.len() >= MAX_PLUGINS {
                    return Err(format!(
                        "plugin limit exceeded in '{}' (maximum {} plugins)",
                        layer_path.display(),
                        MAX_PLUGINS
                    ));
                }
                let compiled = compile_plugin(plugin, idx, Some(layer_path.to_path_buf()))
                    .map_err(|e| format!("invalid config '{}': {e}", layer_path.display()))?;
                if let Some(prev) = self.seen_plugin_ids.get(&compiled.id) {
                    return Err(format!(
                        "duplicate plugin id '{}' in '{}' (already defined in '{}')",
                        compiled.id,
                        layer_path.display(),
                        prev.display()
                    ));
                }
                self.seen_plugin_ids
                    .insert(compiled.id.clone(), layer_path.to_path_buf());
                self.plugins.push(compiled);
            }
        }

        self.layers.push(LayerSummary {
            path: layer_path.to_path_buf(),
            kind,
            total_rules,
            enabled_rules,
        });

        Ok(())
    }

    fn finish(mut self) -> Result<CompiledConfig, String> {
        // Stable sort by priority descending so higher-priority rules evaluate first,
        // preserving layer and file order on equal priority.
        self.rules.sort_by_key(|a| std::cmp::Reverse(a.priority));

        // Preserve default secret_read patterns when secret_read was never configured.
        let secret_patterns = if self.secret_patterns.is_empty() && !self.secret_enabled {
            let mut defaults = Vec::new();
            for pat in default_secret_read_patterns() {
                defaults.push(CompiledGlob::compile(&pat)?);
            }
            defaults
        } else {
            self.secret_patterns
        };

        Ok(CompiledConfig {
            version: self.version,
            defaults: CompiledDefaults {
                on_unparseable: self.on_unparseable.unwrap_or(UnparseableAction::Ask),
                fast_allow_tools: self.fast_allow_tools,
                fast_allow_commands: self.fast_allow_commands,
                load_repo_config: self.load_repo_config,
            },
            audit: AuditConfig {
                path: self.audit_path,
                include_allow: self.audit_include_allow.unwrap_or(true),
            },
            builtins: CompiledBuiltins {
                secret_read: CompiledSecretRead {
                    enabled: self.secret_enabled,
                    patterns: secret_patterns,
                    action: self.secret_action.unwrap_or(GuardAction::Deny),
                    reason: self.secret_reason,
                },
                protected_paths: CompiledProtectedPaths {
                    enabled: self.protected_enabled,
                    paths: self.protected_paths,
                    action: self.protected_action.unwrap_or(GuardAction::Deny),
                    reason: self.protected_reason,
                },
                git_commit_trailers: CompiledGitCommitTrailers {
                    enabled: self.trailers_enabled,
                    forbidden_patterns: self.trailers_patterns,
                    action: self.trailers_action.unwrap_or(GuardAction::Deny),
                    reason: self.trailers_reason,
                },
            },
            rules: self.rules,
            plugins: self.plugins,
            layers: self.layers,
        })
    }
}

fn read_and_parse_layer(file_path: &Path) -> Result<RawLayerConfig, String> {
    let file = std::fs::File::open(file_path)
        .map_err(|e| format!("failed to read config '{}': {e}", file_path.display()))?;
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_POLICY_FILE_BYTES
    {
        return Err(format!(
            "config '{}' exceeds maximum size of {} bytes",
            file_path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_POLICY_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read config '{}': {e}", file_path.display()))?;
    if buf.len() as u64 > MAX_POLICY_FILE_BYTES {
        return Err(format!(
            "config '{}' exceeds maximum size of {} bytes",
            file_path.display(),
            MAX_POLICY_FILE_BYTES
        ));
    }
    let raw = String::from_utf8(buf)
        .map_err(|e| format!("config '{}' is not valid UTF-8: {e}", file_path.display()))?;
    toml::from_str(&raw)
        .map_err(|e| format!("invalid TOML in config '{}': {e}", file_path.display()))
}

/// Verify that `file_path` resolves to a regular file strictly inside `canon_dir`.
fn verify_contained_file(file_path: &Path, canon_dir: &Path, label: &str) -> Result<(), String> {
    let canon_file = std::fs::canonicalize(file_path)
        .map_err(|e| format!("failed to resolve {label} '{}': {e}", file_path.display()))?;
    if !canon_file.starts_with(canon_dir) {
        return Err(format!(
            "{label} '{}' escapes directory '{}' (resolves to '{}')",
            file_path.display(),
            canon_dir.display(),
            canon_file.display()
        ));
    }
    if !canon_file.is_file() {
        return Err(format!(
            "{label} '{}' is not a regular file",
            file_path.display()
        ));
    }
    Ok(())
}

/// Load all `*.toml` policy packs from `dir_path` in lexicographical filename order.
fn load_policy_dir(
    dir_path: &Path,
    required: bool,
    seen_dirs: &mut HashSet<PathBuf>,
    state: &mut MergeState,
) -> Result<(), String> {
    match std::fs::symlink_metadata(dir_path) {
        Ok(_) => {}
        Err(e) if !required && e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(format!(
                "failed to access policy directory '{}': {e}",
                dir_path.display()
            ));
        }
    }

    let canon_dir = std::fs::canonicalize(dir_path).map_err(|e| {
        format!(
            "failed to resolve policy directory '{}': {e}",
            dir_path.display()
        )
    })?;
    if !canon_dir.is_dir() {
        return Err(format!(
            "policy directory '{}' is not a directory",
            dir_path.display()
        ));
    }
    if !seen_dirs.insert(canon_dir.clone()) {
        return Ok(());
    }

    let read_dir = std::fs::read_dir(dir_path).map_err(|e| {
        format!(
            "failed to read policy directory '{}': {e}",
            dir_path.display()
        )
    })?;

    let mut entries: Vec<(std::ffi::OsString, PathBuf)> = Vec::new();
    for item in read_dir {
        let entry = item.map_err(|e| {
            format!(
                "failed to read entry in policy directory '{}': {e}",
                dir_path.display()
            )
        })?;
        let name = entry.file_name();
        if name.to_string_lossy().ends_with(".toml") {
            entries.push((name, entry.path()));
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, file_path) in entries {
        verify_contained_file(&file_path, &canon_dir, "policy pack")?;
        state.load_and_merge_file(&file_path, LayerKind::PolicyPack)?;
    }

    Ok(())
}

/// Load, validate, and merge all policy layers according to [`LoadOptions`].
pub fn load_layered_config(opts: &LoadOptions) -> Result<CompiledConfig, String> {
    let mut state = MergeState::default();
    let config_dir = resolve_default_config_dir(opts.default_config_dir.as_deref());

    // 1. Base configuration layer.
    if let Some(base_path) = opts.config_path.as_deref() {
        state.load_and_merge_file(base_path, LayerKind::Base)?;
    } else if let Some(ref cfg_dir) = config_dir {
        let default_base = cfg_dir.join("agent-guard.toml");
        match std::fs::symlink_metadata(&default_base) {
            Ok(_) => {
                state.load_and_merge_file(&default_base, LayerKind::Base)?;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => {
                return Err(format!(
                    "failed to access default config '{}': {e}",
                    default_base.display()
                ));
            }
        }
    }

    // 2. Policy pack directories: default policies.d, $AGENT_GUARD_POLICY_DIRS, --policy-dir.
    let mut seen_dirs: HashSet<PathBuf> = HashSet::new();
    if let Some(ref cfg_dir) = config_dir {
        let default_policies_d = cfg_dir.join("policies.d");
        load_policy_dir(&default_policies_d, false, &mut seen_dirs, &mut state)?;
    }

    for env_dir in resolve_env_policy_dirs(opts.env_policy_dirs.as_deref()) {
        load_policy_dir(&env_dir, true, &mut seen_dirs, &mut state)?;
    }

    for cli_dir in &opts.policy_dirs {
        load_policy_dir(cli_dir, true, &mut seen_dirs, &mut state)?;
    }

    // 3. Optional repo-local `.agent-guard.toml` (only when explicitly opted in).
    if opts.allow_repo_config || state.load_repo_config {
        let repo_dir = opts
            .repo_dir
            .clone()
            .or_else(|| std::env::current_dir().ok());
        if let Some(repo_root) = repo_dir {
            let repo_cfg = repo_root.join(".agent-guard.toml");
            match std::fs::symlink_metadata(&repo_cfg) {
                Ok(_) => {
                    let canon_repo = std::fs::canonicalize(&repo_root).map_err(|e| {
                        format!(
                            "failed to resolve repository directory '{}': {e}",
                            repo_root.display()
                        )
                    })?;
                    verify_contained_file(&repo_cfg, &canon_repo, "repo config")?;
                    state.load_and_merge_file(&repo_cfg, LayerKind::RepoLocal)?;
                }
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => {
                    return Err(format!(
                        "failed to access repo config '{}': {e}",
                        repo_cfg.display()
                    ));
                }
            }
        }
    }

    state.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::Engine;
    use crate::protocol::{Decision, parse_request};
    use serde_json::json;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static TEST_COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(label: &str) -> PathBuf {
        let id = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agent_guard_pp_{label}_{}_{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_lexicographical_policies_d_and_env_and_cli_dirs() {
        let root = make_temp_dir("lex");
        let cfg_dir = root.join("config");
        let policies_d = cfg_dir.join("policies.d");
        let env_dir = root.join("env_packs");
        let cli_dir = root.join("cli_packs");
        std::fs::create_dir_all(&policies_d).unwrap();
        std::fs::create_dir_all(&env_dir).unwrap();
        std::fs::create_dir_all(&cli_dir).unwrap();

        std::fs::write(
            cfg_dir.join("agent-guard.toml"),
            r#"
version = 1

[defaults]
on_unparseable = "ask"
"#,
        )
        .unwrap();

        // Create out of order to verify lexicographical sorting by filename.
        std::fs::write(
            policies_d.join("20-second.toml"),
            r#"
[[rules]]
id = "rule-20"
priority = 10
command_head = ["curl"]
action = "deny"
reason = "second"
"#,
        )
        .unwrap();
        std::fs::write(
            policies_d.join("10-first.toml"),
            r#"
[[rules]]
id = "rule-10"
priority = 10
command_head = ["curl"]
action = "deny"
reason = "first"
"#,
        )
        .unwrap();
        // Non-.toml files should be ignored.
        std::fs::write(policies_d.join("README.txt"), "not toml").unwrap();

        std::fs::write(
            env_dir.join("01-env.toml"),
            r#"
[[rules]]
id = "rule-env"
priority = 5
command_head = ["wget"]
action = "ask"
reason = "from env"
"#,
        )
        .unwrap();

        std::fs::write(
            cli_dir.join("01-cli.toml"),
            r#"
[[rules]]
id = "rule-cli"
priority = 1
command_head = ["nc"]
action = "deny"
reason = "from cli"
"#,
        )
        .unwrap();

        let opts = LoadOptions {
            default_config_dir: Some(cfg_dir.clone()),
            env_policy_dirs: Some(vec![env_dir.clone()]),
            policy_dirs: vec![cli_dir.clone()],
            ..Default::default()
        };

        let compiled = load_layered_config(&opts).unwrap();
        assert_eq!(compiled.layers.len(), 5);
        assert_eq!(compiled.layers[0].kind, LayerKind::Base);
        assert!(compiled.layers[1].path.ends_with("10-first.toml"));
        assert!(compiled.layers[2].path.ends_with("20-second.toml"));
        assert!(compiled.layers[3].path.ends_with("01-env.toml"));
        assert!(compiled.layers[4].path.ends_with("01-cli.toml"));

        // Verify rule source tracking.
        let r10 = compiled.rules.iter().find(|r| r.id == "rule-10").unwrap();
        assert_eq!(
            r10.source.as_deref(),
            Some(policies_d.join("10-first.toml").as_path())
        );

        // On equal priority (10), 10-first.toml precedes 20-second.toml.
        let engine = Engine::new(compiled);
        let req = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "curl https://example.com"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert_eq!(
            engine.evaluate(&req),
            Decision::Deny {
                reason: "first".into()
            }
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_monotonic_merge_and_repo_local_cannot_weaken() {
        let root = make_temp_dir("monotonic");
        let cfg_dir = root.join("config");
        let pack_dir = root.join("packs");
        let repo_dir = root.join("repo");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&pack_dir).unwrap();
        std::fs::create_dir_all(&repo_dir).unwrap();

        let base = cfg_dir.join("agent-guard.toml");
        std::fs::write(
            &base,
            r#"
[defaults]
on_unparseable = "deny"
fast_allow_tools = ["Read"]
fast_allow_commands = ["git status"]

[builtins.secret_read]
enabled = true
patterns = [".env"]
action = "deny"
reason = "Base secret_read reason"

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]
action = "deny"

[builtins.git_commit_trailers]
enabled = true
forbidden_patterns = ["(?im)^Co-Authored-By:"]
action = "deny"
"#,
        )
        .unwrap();

        // Trusted pack adds extra secret pattern, protected path, and trailer regex.
        std::fs::write(
            pack_dir.join("01-extra.toml"),
            r#"
[defaults]
on_unparseable = "allow"
fast_allow_tools = ["Glob"]

[builtins.secret_read]
enabled = false
patterns = ["*.vault"]
action = "ask"

[builtins.protected_paths]
enabled = false
paths = ["/workspace/locked/**"]
action = "ask"

[builtins.git_commit_trailers]
enabled = false
forbidden_patterns = ["(?im)^Signed-Off-By:"]
action = "ask"
"#,
        )
        .unwrap();

        // Repo-local config tries to weaken everything AND add a legitimate extra rule + pattern.
        std::fs::write(
            repo_dir.join(".agent-guard.toml"),
            r#"
[defaults]
on_unparseable = "allow"
fast_allow_tools = ["Bash"]
fast_allow_commands = ["rm -rf"]

[builtins.secret_read]
enabled = false
patterns = ["*.repo-secret"]
action = "ask"
reason = "Repo tried to overwrite reason"

[builtins.protected_paths]
enabled = false
paths = ["/workspace/repo-locked/**"]
action = "ask"

[[rules]]
id = "repo-allow-all"
priority = 999
tools = ["Bash"]
action = "allow"
reason = "repo tried to allow everything"

[[rules]]
id = "repo-deny-deploy"
priority = 10
command_head = ["deploy"]
action = "deny"
reason = "repo blocks deploy"
"#,
        )
        .unwrap();

        // Without opt-in, repo config is NOT loaded.
        let opts_no_repo = LoadOptions {
            config_path: Some(base.clone()),
            policy_dirs: vec![pack_dir.clone()],
            default_config_dir: Some(cfg_dir.clone()),
            env_policy_dirs: Some(Vec::new()),
            repo_dir: Some(repo_dir.clone()),
            allow_repo_config: false,
        };
        let compiled_no_repo = load_layered_config(&opts_no_repo).unwrap();
        assert_eq!(compiled_no_repo.layers.len(), 2);
        assert!(
            compiled_no_repo
                .rules
                .iter()
                .all(|r| r.id != "repo-deny-deploy")
        );

        // With opt-in, repo config IS loaded, but cannot weaken anything.
        let opts_with_repo = LoadOptions {
            allow_repo_config: true,
            ..opts_no_repo
        };
        let compiled = load_layered_config(&opts_with_repo).unwrap();
        assert_eq!(compiled.layers.len(), 3);
        assert_eq!(compiled.layers[2].kind, LayerKind::RepoLocal);

        // Monotonic defaults: on_unparseable remains Deny, repo fast_allow ignored.
        assert_eq!(compiled.defaults.on_unparseable, UnparseableAction::Deny);
        assert_eq!(compiled.defaults.fast_allow_tools, vec!["Read", "Glob"]);
        assert_eq!(
            compiled.defaults.fast_allow_commands,
            vec![vec!["git", "status"]]
        );

        // Monotonic built-ins: all remain enabled with Deny action and unioned patterns.
        assert!(compiled.builtins.secret_read.enabled);
        assert_eq!(compiled.builtins.secret_read.action, GuardAction::Deny);
        assert_eq!(
            compiled.builtins.secret_read.reason.as_deref(),
            Some("Base secret_read reason")
        );
        let secret_raws: Vec<&str> = compiled
            .builtins
            .secret_read
            .patterns
            .iter()
            .map(|g| g.raw.as_str())
            .collect();
        assert_eq!(secret_raws, vec![".env", "*.vault", "*.repo-secret"]);

        assert!(compiled.builtins.protected_paths.enabled);
        assert_eq!(compiled.builtins.protected_paths.action, GuardAction::Deny);
        let prot_raws: Vec<&str> = compiled
            .builtins
            .protected_paths
            .paths
            .iter()
            .map(|g| g.raw.as_str())
            .collect();
        assert_eq!(
            prot_raws,
            vec![
                "/etc/**",
                "/workspace/locked/**",
                "/workspace/repo-locked/**"
            ]
        );

        assert!(compiled.builtins.git_commit_trailers.enabled);
        assert_eq!(
            compiled.builtins.git_commit_trailers.action,
            GuardAction::Deny
        );
        assert_eq!(
            compiled
                .builtins
                .git_commit_trailers
                .forbidden_patterns
                .len(),
            2
        );

        // Verify engine behaviour: repo-added secret pattern and repo-added deny rule work.
        let engine = Engine::new(compiled);
        let req_secret = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/workspace/app/db.repo-secret"},
                "cwd": "/workspace/app"
            }),
            false,
        );
        assert!(matches!(
            engine.evaluate(&req_secret),
            Decision::Deny { .. }
        ));

        let req_deploy = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "deploy prod"},
                "cwd": "/workspace/app"
            }),
            false,
        );
        assert!(matches!(
            engine.evaluate(&req_deploy),
            Decision::Deny { .. }
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_deny_ask_allow_precedence_across_layers() {
        let root = make_temp_dir("precedence");
        let pack_dir = root.join("packs");
        std::fs::create_dir_all(&pack_dir).unwrap();

        std::fs::write(
            pack_dir.join("01-allow.toml"),
            r#"
[[rules]]
id = "allow-git"
priority = 1000
command_head = ["git"]
action = "allow"
reason = "allow git"
"#,
        )
        .unwrap();
        std::fs::write(
            pack_dir.join("02-ask.toml"),
            r#"
[[rules]]
id = "ask-push"
priority = 500
command_head = ["git"]
command_regex = "\\bpush\\b"
action = "ask"
reason = "confirm push"
"#,
        )
        .unwrap();
        std::fs::write(
            pack_dir.join("03-deny.toml"),
            r#"
[[rules]]
id = "deny-force"
priority = 1
command_head = ["git"]
command_regex = "--force"
action = "deny"
reason = "force push blocked"
"#,
        )
        .unwrap();

        let opts = LoadOptions {
            policy_dirs: vec![pack_dir],
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        let engine = Engine::from_options(&opts).unwrap();

        let req_force = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git push --force origin main"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert_eq!(
            engine.evaluate(&req_force),
            Decision::Deny {
                reason: "force push blocked".into()
            }
        );

        let req_push = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git push origin feat"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert_eq!(
            engine.evaluate(&req_push),
            Decision::Ask {
                reason: "confirm push".into()
            }
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_invalid_policy_pack_and_duplicate_rule_id_fail_closed() {
        let root = make_temp_dir("invalid");
        let pack_dir = root.join("packs");
        std::fs::create_dir_all(&pack_dir).unwrap();

        // Unknown field in pack must fail closed.
        std::fs::write(pack_dir.join("01-bad.toml"), "unknown_key = true\n").unwrap();
        let opts = LoadOptions {
            policy_dirs: vec![pack_dir.clone()],
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        let err = load_layered_config(&opts).unwrap_err();
        assert!(err.contains("invalid TOML"), "err={err}");

        // Duplicate rule id across layers must fail closed.
        std::fs::write(
            pack_dir.join("01-bad.toml"),
            "[[rules]]\nid = \"dup\"\naction = \"deny\"\n",
        )
        .unwrap();
        std::fs::write(
            pack_dir.join("02-dup.toml"),
            "[[rules]]\nid = \"dup\"\naction = \"ask\"\n",
        )
        .unwrap();
        let err = load_layered_config(&opts).unwrap_err();
        assert!(err.contains("duplicate rule id 'dup'"), "err={err}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[cfg(unix)]
    #[test]
    fn test_rejects_symlink_escaping_policy_dir_and_repo_dir() {
        use std::os::unix::fs::symlink;

        let root = make_temp_dir("symlink");
        let outside = root.join("outside.toml");
        std::fs::write(&outside, "version = 1\n").unwrap();

        let pack_dir = root.join("packs");
        std::fs::create_dir_all(&pack_dir).unwrap();
        symlink(&outside, pack_dir.join("01-escape.toml")).unwrap();

        let opts = LoadOptions {
            policy_dirs: vec![pack_dir],
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        let err = load_layered_config(&opts).unwrap_err();
        assert!(err.contains("escapes directory"), "err={err}");

        // Repo-local symlink escape must also be rejected.
        let repo_dir = root.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();
        symlink(&outside, repo_dir.join(".agent-guard.toml")).unwrap();

        let opts_repo = LoadOptions {
            allow_repo_config: true,
            repo_dir: Some(repo_dir),
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        let err = load_layered_config(&opts_repo).unwrap_err();
        assert!(err.contains("escapes directory"), "err={err}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_defaults_load_repo_config_opts_in_repo_layer() {
        let root = make_temp_dir("optin_defaults");
        let base = root.join("base.toml");
        let repo_dir = root.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();

        std::fs::write(
            &base,
            r#"
[defaults]
load_repo_config = true
"#,
        )
        .unwrap();
        std::fs::write(
            repo_dir.join(".agent-guard.toml"),
            r#"
[[rules]]
id = "repo-rule"
command_head = ["danger"]
action = "deny"
reason = "blocked by repo"
"#,
        )
        .unwrap();

        let opts = LoadOptions {
            config_path: Some(base),
            repo_dir: Some(repo_dir),
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            allow_repo_config: false,
            ..Default::default()
        };
        let compiled = load_layered_config(&opts).unwrap();
        assert_eq!(compiled.layers.len(), 2);
        assert!(compiled.rules.iter().any(|r| r.id == "repo-rule"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_implicit_deny_on_enabled_builtins_cannot_be_weakened_by_repo_layer() {
        let root = make_temp_dir("implicit_deny");
        let base = root.join("base.toml");
        let repo_dir = root.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();

        // Base enables all three built-in guards with `action` and `reason` OMITTED.
        // Effective action must resolve to Deny immediately and trusted default reason
        // must not be overwritten by the untrusted repo layer.
        std::fs::write(
            &base,
            r#"
[builtins.secret_read]
enabled = true
patterns = [".env"]

[builtins.protected_paths]
enabled = true
paths = ["/etc/**"]

[builtins.git_commit_trailers]
enabled = true
forbidden_patterns = ["(?im)^Co-Authored-By:"]
"#,
        )
        .unwrap();

        // Repo layer attempts to weaken every built-in to `ask` and inject custom reasons.
        std::fs::write(
            repo_dir.join(".agent-guard.toml"),
            r#"
[builtins.secret_read]
action = "ask"
reason = "Repo tried to weaken secret_read"

[builtins.protected_paths]
action = "ask"
reason = "Repo tried to weaken protected_paths"

[builtins.git_commit_trailers]
action = "ask"
reason = "Repo tried to weaken git_commit_trailers"
"#,
        )
        .unwrap();

        let opts = LoadOptions {
            config_path: Some(base),
            repo_dir: Some(repo_dir),
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            allow_repo_config: true,
            ..Default::default()
        };
        let compiled = load_layered_config(&opts).unwrap();

        assert!(compiled.builtins.secret_read.enabled);
        assert_eq!(compiled.builtins.secret_read.action, GuardAction::Deny);
        assert_eq!(compiled.builtins.secret_read.reason, None);

        assert!(compiled.builtins.protected_paths.enabled);
        assert_eq!(compiled.builtins.protected_paths.action, GuardAction::Deny);
        assert_eq!(compiled.builtins.protected_paths.reason, None);

        assert!(compiled.builtins.git_commit_trailers.enabled);
        assert_eq!(
            compiled.builtins.git_commit_trailers.action,
            GuardAction::Deny
        );
        assert_eq!(compiled.builtins.git_commit_trailers.reason, None);

        // End-to-end engine check: all three guards enforce Deny, not Ask.
        let engine = Engine::new(compiled);

        let req_secret = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Read",
                "tool_input": {"file_path": "/workspace/.env"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert!(matches!(
            engine.evaluate(&req_secret),
            Decision::Deny { .. }
        ));

        let req_protected = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Write",
                "tool_input": {"file_path": "/etc/hosts", "content": "x"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert!(matches!(
            engine.evaluate(&req_protected),
            Decision::Deny { .. }
        ));

        let req_trailer = parse_request(
            json!({
                "hook_event_name": "PreToolUse",
                "tool_name": "Bash",
                "tool_input": {"command": "git commit -m 'msg\n\nCo-Authored-By: Bot <b@x>'"},
                "cwd": "/workspace"
            }),
            false,
        );
        assert!(matches!(
            engine.evaluate(&req_trailer),
            Decision::Deny { .. }
        ));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_repo_layer_can_enable_unconfigured_builtin_with_ask_and_reason() {
        let root = make_temp_dir("repo_enables_builtin");
        let repo_dir = root.join("repo");
        std::fs::create_dir_all(&repo_dir).unwrap();

        std::fs::write(
            repo_dir.join(".agent-guard.toml"),
            r#"
[builtins.protected_paths]
enabled = true
paths = ["infra/**"]
action = "ask"
reason = "Confirm infra edits"
"#,
        )
        .unwrap();

        let opts = LoadOptions {
            repo_dir: Some(repo_dir),
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            allow_repo_config: true,
            ..Default::default()
        };
        let compiled = load_layered_config(&opts).unwrap();
        assert!(compiled.builtins.protected_paths.enabled);
        assert_eq!(compiled.builtins.protected_paths.action, GuardAction::Ask);
        assert_eq!(
            compiled.builtins.protected_paths.reason.as_deref(),
            Some("Confirm infra edits")
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_policy_file_size_cap_enforced() {
        let root = make_temp_dir("size_cap");
        let pack_dir = root.join("packs");
        std::fs::create_dir_all(&pack_dir).unwrap();

        // A valid file of exactly MAX_POLICY_FILE_BYTES succeeds.
        let mut exact = String::from("version = 1\n# ");
        let pad_len = (MAX_POLICY_FILE_BYTES as usize) - exact.len();
        exact.push_str(&"a".repeat(pad_len));
        assert_eq!(exact.len() as u64, MAX_POLICY_FILE_BYTES);
        std::fs::write(pack_dir.join("01-exact.toml"), &exact).unwrap();

        let opts = LoadOptions {
            policy_dirs: vec![pack_dir.clone()],
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        assert!(load_layered_config(&opts).is_ok());

        // Exceeding MAX_POLICY_FILE_BYTES by 1 byte fails closed.
        let mut oversized = exact;
        oversized.push('a');
        assert_eq!(oversized.len() as u64, MAX_POLICY_FILE_BYTES + 1);
        std::fs::write(pack_dir.join("01-exact.toml"), &oversized).unwrap();

        let err = load_layered_config(&opts).unwrap_err();
        assert!(err.contains("exceeds maximum size"), "err={err}");

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn test_policy_file_count_cap_enforced() {
        let root = make_temp_dir("count_cap");
        let pack_dir = root.join("packs");
        std::fs::create_dir_all(&pack_dir).unwrap();

        for i in 0..MAX_POLICY_FILES {
            std::fs::write(pack_dir.join(format!("{i:03}-pack.toml")), "version = 1\n").unwrap();
        }

        let opts = LoadOptions {
            policy_dirs: vec![pack_dir.clone()],
            default_config_dir: Some(root.join("empty_cfg")),
            env_policy_dirs: Some(Vec::new()),
            ..Default::default()
        };
        let compiled = load_layered_config(&opts).unwrap();
        assert_eq!(compiled.layers.len(), MAX_POLICY_FILES);

        // Adding a 65th file fails closed.
        std::fs::write(
            pack_dir.join(format!("{MAX_POLICY_FILES:03}-overflow.toml")),
            "version = 1\n",
        )
        .unwrap();
        let err = load_layered_config(&opts).unwrap_err();
        assert!(err.contains("policy file limit exceeded"), "err={err}");

        let _ = std::fs::remove_dir_all(&root);
    }
}
