//! Built-in generic security guards: `secret_read`, `protected_paths`, and `git_commit_trailers`.

use crate::config::{
    CompiledGitCommitTrailers, CompiledGlob, CompiledProtectedPaths, CompiledSecretRead,
    GuardAction,
};
use crate::parse::{self, ParseResult, ParsedCommand, RedirectKind};
use crate::path;
use crate::protocol::{HookEvent, HookRequest};
use serde_json::Value;

/// Maximum number of path arguments collected from a single shell command.
pub const MAX_COMMAND_PATH_ARGS: usize = 512;

/// Maximum cumulative byte length of path arguments collected from a single shell command (256 KiB).
pub const MAX_COMMAND_PATH_BYTES: usize = 262_144;

/// A triggered built-in guard finding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GuardHit {
    pub guard: &'static str,
    pub action: GuardAction,
    pub reason: String,
}

/// File-read and search tool names inspected by `secret_read`.
const READ_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "read_many_files",
    "view",
    "view_file",
    "viewfile",
    "cat",
    "grep",
    "grep_search",
    "ripgrep",
    "search",
    "glob",
    "find_by_name",
    "head",
    "tail",
    "file_read",
];

/// Grep-like search tools whose file-filter parameters (`glob`, `include`, `file_pattern`)
/// must be checked against `secret_read`.
const GREP_TOOLS: &[&str] = &["grep", "grep_search", "ripgrep", "search"];

/// Glob-like file-discovery tools whose `pattern` / `glob` parameters must be checked
/// against `secret_read`.
const GLOB_TOOLS: &[&str] = &["glob", "find_by_name"];

/// Patch tools whose unified patch text contains `*** Update/Add/Delete/Move` target paths.
const PATCH_TOOLS: &[&str] = &["apply_patch", "patch"];

/// File-write, edit, and delete tool names inspected by `protected_paths`.
const WRITE_TOOLS: &[&str] = &[
    "write",
    "edit",
    "multiedit",
    "notebookedit",
    "write_file",
    "edit_file",
    "create_file",
    "delete_file",
    "remove_file",
    "replace",
    "search_replace",
    "replace_file_content",
    "multi_replace_file_content",
    "write_to_file",
    "apply_patch",
    "patch",
];

/// Shell commands that read file contents (inspected by `secret_read`).
const SECRET_READ_COMMANDS: &[&str] = &[
    "cat", "head", "tail", "less", "more", "grep", "egrep", "fgrep", "rg", "ag", "sed", "awk",
    "gawk", "mawk", "nawk", "base64", "xxd", "od", "hexdump", "strings", "nl", "tac", "rev",
    "sort", "uniq", "cut", "tr", "wc", "diff", "cmp", "comm", "bat", "batcat", "jq", "yq",
    "source", ".", "cp", "dd", "tar", "zip", "gzip", "scp", "python", "python3", "ruby", "perl",
    "node", "curl", "wget",
];

/// Shell commands that mutate all positional file arguments (inspected by `protected_paths`).
const MUTATING_ALL_ARGS_COMMANDS: &[&str] = &[
    "rm", "rmdir", "unlink", "shred", "truncate", "touch", "mkdir", "chmod", "chown", "chgrp",
    "chattr", "ln", "install", "tee", "patch", "mv",
];

/// Tool input JSON keys that commonly carry file or directory paths.
const PATH_INPUT_KEYS: &[&str] = &[
    "file_path",
    "path",
    "absolute_path",
    "target_file",
    "destination",
    "source",
    "notebook_path",
    "directory",
    "paths",
];

/// Tool input JSON keys that may carry `apply_patch` text.
const PATCH_TEXT_KEYS: &[&str] = &[
    "patch",
    "input",
    "patchText",
    "patch_text",
    "content",
    "text",
    "command",
];

/// Return `true` if `s` contains unresolved shell expansion or glob metacharacters.
pub fn has_unresolved_shell_expansion(s: &str) -> bool {
    s.bytes()
        .any(|b| matches!(b, b'*' | b'?' | b'[' | b'{' | b'$' | b'`'))
}

/// Outcome of resolving a single shell path argument with fail-closed tracking.
enum ExtractedPath {
    Resolved {
        lexical: String,
        canonical: Option<String>,
    },
    UnresolvedExpansion(String),
    UnknownCwd(String),
    ArgLimitExceeded,
}

/// Resolve a raw path against `cwd`, returning its lexically normalised form and,
/// when symlink resolution on the raw joined path (before `normpath` collapses `..`)
/// produces a different path, the canonicalised form as well.
fn resolve_path_variants(raw: &str, cwd: &str) -> (String, Option<String>) {
    let expanded = path::expanduser(raw);
    let raw_joined = if path::is_abs(&expanded) || cwd.is_empty() {
        expanded
    } else {
        path::join(cwd, &expanded)
    };
    let lexical = path::normpath(&raw_joined);
    let canon = path::canonicalise_with_existing_ancestor(&raw_joined);
    let canonical = (canon != lexical).then_some(canon);
    (lexical, canonical)
}

fn push_resolved_path(out: &mut Vec<String>, raw: &str, cwd: &str) {
    let (lexical, canonical) = resolve_path_variants(raw, cwd);
    out.push(lexical);
    if let Some(canon) = canonical {
        out.push(canon);
    }
}

/// Resolve a raw path against `cwd`, expanding `~` and lexically normalising.
pub fn resolve_path(raw: &str, cwd: &str) -> String {
    let expanded = path::expanduser(raw);
    if path::is_abs(&expanded) || cwd.is_empty() {
        path::normpath(&expanded)
    } else {
        path::normpath(&path::join(cwd, &expanded))
    }
}

/// Extract all target file paths from `apply_patch` text lines (`*** Update File:`,
/// `*** Add File:`, `*** Delete File:`, `*** Move to:`).
pub fn extract_apply_patch_paths(request: &HookRequest) -> Vec<String> {
    if !tool_in_list(&request.tool_name, PATCH_TOOLS) {
        return Vec::new();
    }
    let mut texts: Vec<&str> = Vec::new();
    match &request.tool_input {
        Value::String(s) => texts.push(s.as_str()),
        Value::Object(map) => {
            for &key in PATCH_TEXT_KEYS {
                if let Some(Value::String(s)) = map.get(key) {
                    texts.push(s.as_str());
                }
            }
        }
        _ => {}
    }
    let mut out = Vec::new();
    let prefixes = [
        "*** Update File:",
        "*** Add File:",
        "*** Delete File:",
        "*** Move to:",
    ];
    for text in texts {
        for line in text.lines() {
            let trimmed = line.trim();
            for prefix in prefixes {
                if let Some(rest) = trimmed.strip_prefix(prefix) {
                    let target = rest.trim();
                    if !target.is_empty() {
                        push_resolved_path(&mut out, target, &request.cwd);
                    }
                }
            }
        }
    }
    out
}

/// Extract and resolve all path-like fields from a hook request's `tool_input`.
pub fn extract_tool_paths(request: &HookRequest) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(map) = request.tool_input.as_object() {
        for &key in PATH_INPUT_KEYS {
            let Some(val) = map.get(key) else {
                continue;
            };
            match val {
                Value::String(s) if !s.trim().is_empty() => {
                    push_resolved_path(&mut out, s.trim(), &request.cwd);
                }
                Value::Array(items) => {
                    for item in items {
                        if let Value::String(s) = item
                            && !s.trim().is_empty()
                        {
                            push_resolved_path(&mut out, s.trim(), &request.cwd);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    out.extend(extract_apply_patch_paths(request));
    out
}

/// Resolve a single shell command argument without falling back to `request.cwd`
/// when `cmd.cwd` is unknown (`None`), and flagging unresolved shell expansions
/// (including variable expansions that introduce whitespace for word-splitting).
fn resolve_command_arg(raw: &str, cmd: &ParsedCommand) -> ExtractedPath {
    let Some(expanded) =
        parse::expand_path_with_process_env(Some(raw), &cmd.env, cmd.allow_process_env)
    else {
        return ExtractedPath::UnresolvedExpansion(raw.to_string());
    };
    if has_unresolved_shell_expansion(&expanded)
        || (raw.contains('$') && expanded.chars().any(char::is_whitespace))
    {
        return ExtractedPath::UnresolvedExpansion(raw.to_string());
    }
    if path::is_abs(&expanded) {
        let (lexical, canonical) = resolve_path_variants(&expanded, "");
        return ExtractedPath::Resolved { lexical, canonical };
    }
    match cmd.cwd.as_deref() {
        Some(cwd) if !cwd.is_empty() => {
            let (lexical, canonical) = resolve_path_variants(&expanded, cwd);
            ExtractedPath::Resolved { lexical, canonical }
        }
        Some(_) => {
            let (lexical, canonical) = resolve_path_variants(&expanded, "");
            ExtractedPath::Resolved { lexical, canonical }
        }
        None => ExtractedPath::UnknownCwd(raw.to_string()),
    }
}

/// Resolve a shell redirection target without falling back to `request.cwd` when `redir_cwd` is `None`.
fn resolve_redirect_target(target: &str, redir_cwd: Option<&str>) -> ExtractedPath {
    if has_unresolved_shell_expansion(target) {
        return ExtractedPath::UnresolvedExpansion(target.to_string());
    }
    let expanded = path::expanduser(target);
    if path::is_abs(&expanded) {
        let (lexical, canonical) = resolve_path_variants(&expanded, "");
        return ExtractedPath::Resolved { lexical, canonical };
    }
    match redir_cwd {
        Some(cwd) if !cwd.is_empty() => {
            let (lexical, canonical) = resolve_path_variants(&expanded, cwd);
            ExtractedPath::Resolved { lexical, canonical }
        }
        Some(_) => {
            let (lexical, canonical) = resolve_path_variants(&expanded, "");
            ExtractedPath::Resolved { lexical, canonical }
        }
        None => ExtractedPath::UnknownCwd(target.to_string()),
    }
}

/// Push a checked path into `out` while enforcing per-command count and byte caps.
fn push_capped(out: &mut Vec<ExtractedPath>, total_bytes: &mut usize, item: ExtractedPath) -> bool {
    let item_bytes = match &item {
        ExtractedPath::Resolved { lexical, canonical } => {
            lexical.len() + canonical.as_ref().map_or(0, String::len)
        }
        ExtractedPath::UnresolvedExpansion(s) | ExtractedPath::UnknownCwd(s) => s.len(),
        ExtractedPath::ArgLimitExceeded => 0,
    };
    if out.len() >= MAX_COMMAND_PATH_ARGS
        || total_bytes.saturating_add(item_bytes) > MAX_COMMAND_PATH_BYTES
    {
        out.push(ExtractedPath::ArgLimitExceeded);
        return false;
    }
    *total_bytes = total_bytes.saturating_add(item_bytes);
    out.push(item);
    true
}

/// Extract an attached target-directory value from `-t<dir>` (including short-flag
/// clusters such as `-rt<dir>` or `-ft<dir>`), `--target=<dir>`, or `--target-directory=<dir>`.
fn extract_attached_target_dir(arg: &str) -> Option<&str> {
    if let Some(target) = arg
        .strip_prefix("--target-directory=")
        .or_else(|| arg.strip_prefix("--target="))
    {
        return (!target.is_empty()).then_some(target);
    }
    if let Some(rest) = arg.strip_prefix('-')
        && !rest.starts_with('-')
        && let Some(t_pos) = rest.find('t')
        && rest[..t_pos].chars().all(|c| c.is_ascii_alphabetic())
    {
        let after_t = &rest[t_pos + 1..];
        if !after_t.is_empty() {
            return Some(after_t);
        }
    }
    None
}

/// Return `true` if `arg` is a short-flag cluster ending in `t` (e.g. `-t`, `-rt`, `-ft`)
/// that consumes the following argument as a target directory.
fn is_separate_target_dir_flag(arg: &str) -> bool {
    if arg == "-t" || arg == "--target-directory" || arg == "--target" {
        return true;
    }
    if let Some(rest) = arg.strip_prefix('-')
        && !rest.starts_with('-')
        && let Some(t_pos) = rest.find('t')
        && rest[..t_pos].chars().all(|c| c.is_ascii_alphabetic())
    {
        return rest[t_pos + 1..].is_empty();
    }
    false
}

/// Extract candidate file path arguments from a parsed shell command with fail-closed
/// expansion, unknown-`cwd`, and resource-cap tracking.
fn extract_command_paths_checked(cmd: &ParsedCommand) -> Vec<ExtractedPath> {
    let head = cmd
        .seg
        .first()
        .map(|s| path::basename(s))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut after_double_dash = false;

    for arg in cmd.seg.iter().skip(1) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if head == "mv"
                && let Some(target) = extract_attached_target_dir(arg)
            {
                if !push_capped(&mut out, &mut total_bytes, resolve_command_arg(target, cmd)) {
                    break;
                }
                continue;
            }
            if let Some((_, val)) = arg.split_once('=')
                && !val.is_empty()
                && !push_capped(&mut out, &mut total_bytes, resolve_command_arg(val, cmd))
            {
                break;
            }
            continue;
        }
        if head == "dd"
            && let Some((k, val)) = arg.split_once('=')
            && matches!(k, "if" | "of")
            && !val.is_empty()
        {
            if !push_capped(&mut out, &mut total_bytes, resolve_command_arg(val, cmd)) {
                break;
            }
            continue;
        }
        if !push_capped(&mut out, &mut total_bytes, resolve_command_arg(arg, cmd)) {
            break;
        }
    }
    out
}

/// Extract candidate file path arguments from a parsed shell command, resolved against its `cwd`.
pub fn extract_command_paths(cmd: &ParsedCommand, fallback_cwd: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    for item in extract_command_paths_checked(cmd) {
        match item {
            ExtractedPath::Resolved { lexical, canonical } => {
                for p in std::iter::once(lexical).chain(canonical) {
                    if out.len() >= MAX_COMMAND_PATH_ARGS
                        || total_bytes.saturating_add(p.len()) > MAX_COMMAND_PATH_BYTES
                    {
                        return out;
                    }
                    total_bytes = total_bytes.saturating_add(p.len());
                    out.push(p);
                }
            }
            ExtractedPath::UnresolvedExpansion(raw) => {
                let cwd = cmd.cwd.as_deref().unwrap_or(fallback_cwd);
                let p = resolve_path(&raw, cwd);
                if out.len() >= MAX_COMMAND_PATH_ARGS
                    || total_bytes.saturating_add(p.len()) > MAX_COMMAND_PATH_BYTES
                {
                    break;
                }
                total_bytes = total_bytes.saturating_add(p.len());
                out.push(p);
            }
            ExtractedPath::UnknownCwd(_) | ExtractedPath::ArgLimitExceeded => {}
        }
    }
    out
}

/// Extract all resolved paths referenced by a request (tool inputs, parsed shell args, redirects).
pub fn extract_all_paths(request: &HookRequest, parsed: Option<&ParseResult>) -> Vec<String> {
    let mut out = extract_tool_paths(request);
    if let Some(res) = parsed {
        for cmd in &res.commands {
            out.extend(extract_command_paths(cmd, &request.cwd));
        }
        for redir in &res.redirects {
            if let Some(cwd) = redir.cwd.as_deref() {
                push_resolved_path(&mut out, &redir.target, cwd);
            } else if path::is_abs(&path::expanduser(&redir.target)) {
                push_resolved_path(&mut out, &redir.target, "");
            }
        }
    }
    out
}

fn tool_in_list(tool_name: &str, list: &[&str]) -> bool {
    let lower = tool_name.to_ascii_lowercase();
    list.contains(&lower.as_str())
}

fn match_any_glob<'a>(
    candidate: &str,
    globs: &'a [CompiledGlob],
    match_prefix_dir: bool,
) -> Option<&'a CompiledGlob> {
    globs
        .iter()
        .find(|g| g.matches(candidate, match_prefix_dir))
}

fn match_any_ancestor<'a>(target: &str, globs: &'a [CompiledGlob]) -> Option<&'a CompiledGlob> {
    globs.iter().find(|g| g.is_ancestor_of_protected(target))
}

/// Synthesise a concrete probe path from a `secret_read` glob pattern so search globs
/// (e.g. `Grep { glob: ".env*" }` or `Glob { pattern: "**/.env*" }`) can be checked
/// for overlap against secret patterns.
fn secret_probe_path(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '*' => {
                while chars.peek() == Some(&'*') {
                    chars.next();
                }
                out.push_str("sample");
            }
            '?' => out.push('x'),
            '[' => {
                // Consume character class and emit a placeholder.
                let mut closed = false;
                for ch in chars.by_ref() {
                    if ch == ']' {
                        closed = true;
                        break;
                    }
                }
                if closed {
                    out.push('x');
                }
            }
            other => out.push(other),
        }
    }
    out
}

/// Return `true` if a `Grep`/`Glob` search pattern overlaps any configured `secret_read` pattern.
fn search_pattern_overlaps_secret<'a>(
    search_pat: &str,
    cwd: &str,
    secret_globs: &'a [CompiledGlob],
) -> Option<&'a CompiledGlob> {
    let trimmed = search_pat.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Expand a single top-level brace group `{a,b}` into alternatives and check each.
    if let (Some(open), Some(close)) = (trimmed.find('{'), trimmed.rfind('}'))
        && open < close
    {
        let prefix = &trimmed[..open];
        let inner = &trimmed[open + 1..close];
        let suffix = &trimmed[close + 1..];
        for alt in inner.split(',') {
            let expanded = format!("{prefix}{alt}{suffix}");
            if let Some(hit) = search_pattern_overlaps_secret(&expanded, cwd, secret_globs) {
                return Some(hit);
            }
        }
        return None;
    }

    // 1. Direct match against secret globs (literal path or filename like ".env").
    let resolved = resolve_path(trimmed, cwd);
    if let Some(pat) = match_any_glob(&resolved, secret_globs, true) {
        return Some(pat);
    }
    if let Some(pat) = match_any_glob(trimmed, secret_globs, true) {
        return Some(pat);
    }

    // 2. Glob overlap: if the search pattern itself contains glob metacharacters,
    // check whether it matches a concrete probe generated from any secret pattern.
    if crate::config::has_glob_meta(trimmed)
        && let Ok(search_glob) = CompiledGlob::compile(trimmed)
    {
        for secret in secret_globs {
            let probe = secret_probe_path(&secret.raw);
            if probe.is_empty() {
                continue;
            }
            if search_glob.matches(&probe, false) {
                return Some(secret);
            }
            if !path::is_abs(&probe) {
                let rooted = if cwd.is_empty() {
                    format!("/workspace/{probe}")
                } else {
                    resolve_path(&probe, cwd)
                };
                if search_glob.matches(&rooted, false) {
                    return Some(secret);
                }
            }
        }
    }

    None
}

/// Extract file-filter glob/pattern parameters from `Grep` and `Glob` tools.
fn extract_search_glob_params(request: &HookRequest) -> Vec<String> {
    let Some(map) = request.tool_input.as_object() else {
        return Vec::new();
    };
    let keys: &[&str] = if tool_in_list(&request.tool_name, GLOB_TOOLS) {
        &["pattern", "glob", "include", "file_pattern"]
    } else if tool_in_list(&request.tool_name, GREP_TOOLS) {
        &["glob", "include", "file_pattern"]
    } else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for &key in keys {
        if let Some(Value::String(s)) = map.get(key)
            && !s.trim().is_empty()
        {
            out.push(s.trim().to_string());
        }
    }
    out
}

/// Evaluate the built-in `secret_read` guard.
pub fn check_secret_read(
    cfg: &CompiledSecretRead,
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Option<GuardHit> {
    if !cfg.enabled || cfg.patterns.is_empty() || request.event != HookEvent::PreToolUse {
        return None;
    }

    // 1. File-read / search tools (and apply_patch target paths).
    if tool_in_list(&request.tool_name, READ_TOOLS) || tool_in_list(&request.tool_name, PATCH_TOOLS)
    {
        for p in extract_tool_paths(request) {
            if let Some(pat) = match_any_glob(&p, &cfg.patterns, true) {
                let reason = cfg.reason.clone().unwrap_or_else(|| {
                    format!(
                        "reading sensitive file '{p}' is blocked by secret_read (matched '{}')",
                        pat.raw
                    )
                });
                return Some(GuardHit {
                    guard: "secret_read",
                    action: cfg.action,
                    reason,
                });
            }
        }

        // Check Grep/Glob file-filter parameters (e.g. `Grep { glob: ".env*" }`).
        for search_pat in extract_search_glob_params(request) {
            if let Some(pat) =
                search_pattern_overlaps_secret(&search_pat, &request.cwd, &cfg.patterns)
            {
                let reason = cfg.reason.clone().unwrap_or_else(|| {
                    format!(
                        "searching sensitive file pattern '{search_pat}' is blocked by secret_read (overlaps '{}')",
                        pat.raw
                    )
                });
                return Some(GuardHit {
                    guard: "secret_read",
                    action: cfg.action,
                    reason,
                });
            }
        }
    }

    // 2. Shell commands and input redirections.
    if let Some(res) = parsed {
        for cmd in &res.commands {
            let Some(raw_head) = cmd.seg.first() else {
                continue;
            };
            if has_unresolved_shell_expansion(raw_head) {
                return Some(GuardHit {
                    guard: "secret_read",
                    action: cfg.action,
                    reason: format!(
                        "dynamic or unresolved command head '{raw_head}' is blocked by secret_read"
                    ),
                });
            }
            let head = path::basename(raw_head);
            if !SECRET_READ_COMMANDS.contains(&head.as_str()) {
                continue;
            }
            let candidates = if head == "dd" {
                let mut out = Vec::new();
                let mut total_bytes = 0usize;
                for arg in cmd.seg.iter().skip(1) {
                    if let Some(v) = arg.strip_prefix("if=")
                        && !v.is_empty()
                        && !push_capped(&mut out, &mut total_bytes, resolve_command_arg(v, cmd))
                    {
                        break;
                    }
                }
                out
            } else {
                extract_command_paths_checked(cmd)
            };
            for candidate in candidates {
                match candidate {
                    ExtractedPath::Resolved { lexical, canonical } => {
                        for p in std::iter::once(lexical.as_str()).chain(canonical.as_deref()) {
                            if let Some(pat) = match_any_glob(p, &cfg.patterns, true) {
                                let reason = cfg.reason.clone().unwrap_or_else(|| {
                                    format!(
                                        "reading sensitive file '{p}' via '{head}' is blocked by secret_read (matched '{}')",
                                        pat.raw
                                    )
                                });
                                return Some(GuardHit {
                                    guard: "secret_read",
                                    action: cfg.action,
                                    reason,
                                });
                            }
                        }
                    }
                    ExtractedPath::UnresolvedExpansion(raw) => {
                        return Some(GuardHit {
                            guard: "secret_read",
                            action: cfg.action,
                            reason: format!(
                                "unresolved shell path expansion '{raw}' in '{head}' is blocked by secret_read"
                            ),
                        });
                    }
                    ExtractedPath::UnknownCwd(raw) => {
                        return Some(GuardHit {
                            guard: "secret_read",
                            action: cfg.action,
                            reason: format!(
                                "cannot resolve relative path '{raw}' in '{head}' with unknown working directory (blocked by secret_read)"
                            ),
                        });
                    }
                    ExtractedPath::ArgLimitExceeded => {
                        return Some(GuardHit {
                            guard: "secret_read",
                            action: cfg.action,
                            reason: format!(
                                "path argument limit exceeded in '{head}' (blocked by secret_read)"
                            ),
                        });
                    }
                }
            }
        }

        for redir in &res.redirects {
            if !matches!(redir.kind, RedirectKind::Input | RedirectKind::ReadWrite) {
                continue;
            }
            match resolve_redirect_target(&redir.target, redir.cwd.as_deref()) {
                ExtractedPath::Resolved { lexical, canonical } => {
                    for p in std::iter::once(lexical.as_str()).chain(canonical.as_deref()) {
                        if let Some(pat) = match_any_glob(p, &cfg.patterns, true) {
                            let reason = cfg.reason.clone().unwrap_or_else(|| {
                                format!(
                                    "reading sensitive file '{p}' via input redirection is blocked by secret_read (matched '{}')",
                                    pat.raw
                                )
                            });
                            return Some(GuardHit {
                                guard: "secret_read",
                                action: cfg.action,
                                reason,
                            });
                        }
                    }
                }
                ExtractedPath::UnresolvedExpansion(raw) => {
                    return Some(GuardHit {
                        guard: "secret_read",
                        action: cfg.action,
                        reason: format!(
                            "unresolved shell path expansion '{raw}' in input redirection is blocked by secret_read"
                        ),
                    });
                }
                ExtractedPath::UnknownCwd(raw) => {
                    return Some(GuardHit {
                        guard: "secret_read",
                        action: cfg.action,
                        reason: format!(
                            "cannot resolve relative input redirection target '{raw}' with unknown working directory (blocked by secret_read)"
                        ),
                    });
                }
                ExtractedPath::ArgLimitExceeded => {}
            }
        }
    }

    None
}

/// Extract destination paths mutated by `cp` or `rsync`, with fail-closed expansion
/// and unknown-`cwd` tracking.
fn extract_copy_destinations_checked(cmd: &ParsedCommand) -> Vec<ExtractedPath> {
    let head = cmd
        .seg
        .first()
        .map(|s| path::basename(s))
        .unwrap_or_default();
    let is_cp = head == "cp";
    let mut out = Vec::new();
    let mut total_bytes = 0usize;
    let mut positional: Vec<ExtractedPath> = Vec::new();
    let mut i = 1;
    let mut after_double_dash = false;

    while i < cmd.seg.len() {
        let arg = &cmd.seg[i];
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if (is_cp && is_separate_target_dir_flag(arg)) || arg == "--target-directory" {
                if let Some(target) = cmd.seg.get(i + 1) {
                    if !push_capped(&mut out, &mut total_bytes, resolve_command_arg(target, cmd)) {
                        return out;
                    }
                    i += 2;
                    continue;
                }
            } else if let Some(target) = if is_cp {
                extract_attached_target_dir(arg)
            } else {
                arg.strip_prefix("--target-directory=")
                    .filter(|t| !t.is_empty())
            } && !push_capped(
                &mut out,
                &mut total_bytes,
                resolve_command_arg(target, cmd),
            ) {
                return out;
            }
            i += 1;
            continue;
        }
        if positional.len() >= MAX_COMMAND_PATH_ARGS {
            out.push(ExtractedPath::ArgLimitExceeded);
            return out;
        }
        positional.push(resolve_command_arg(arg, cmd));
        i += 1;
    }

    if out.is_empty()
        && let Some(dest) = positional.pop()
    {
        out.push(dest);
    }
    out
}

/// Return `true` if `sed` or `perl` was invoked with an in-place edit flag (`-i` / `--in-place`).
fn has_in_place_flag(seg: &[String]) -> bool {
    for arg in seg.iter().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "--in-place" || arg.starts_with("--in-place=") || arg == "-i" {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg[1..].starts_with('i') {
            return true;
        }
        if arg.starts_with('-')
            && !arg.starts_with("--")
            && arg[1..].chars().all(|c| c.is_ascii_alphabetic())
            && arg[1..].contains('i')
        {
            return true;
        }
    }
    false
}

/// Return `true` if the shell command performs a destructive directory/tree operation
/// (`rm -r/-R/-f/--recursive/--force`, `rmdir`, `mv`, `chmod -R`, `chown -R`, `chgrp -R`).
fn is_destructive_tree_op(head: &str, seg: &[String]) -> bool {
    match head {
        "rmdir" | "mv" => true,
        "rm" => seg
            .iter()
            .skip(1)
            .take_while(|a| a.as_str() != "--")
            .any(|arg| {
                arg == "--recursive"
                    || arg == "--force"
                    || (arg.starts_with('-')
                        && !arg.starts_with("--")
                        && arg[1..].chars().any(|c| matches!(c, 'r' | 'R' | 'f')))
            }),
        "chmod" | "chown" | "chgrp" => {
            seg.iter()
                .skip(1)
                .take_while(|a| a.as_str() != "--")
                .any(|arg| {
                    arg == "--recursive"
                        || (arg.starts_with('-')
                            && !arg.starts_with("--")
                            && arg[1..].contains('R'))
                })
        }
        _ => false,
    }
}

/// Evaluate the built-in `protected_paths` guard.
pub fn check_protected_paths(
    cfg: &CompiledProtectedPaths,
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Option<GuardHit> {
    if !cfg.enabled || cfg.paths.is_empty() || request.event != HookEvent::PreToolUse {
        return None;
    }

    // 1. Write / edit / delete / patch tools.
    if tool_in_list(&request.tool_name, WRITE_TOOLS) {
        for p in extract_tool_paths(request) {
            if let Some(pat) = match_any_glob(&p, &cfg.paths, true) {
                let reason = cfg.reason.clone().unwrap_or_else(|| {
                    format!(
                        "modifying protected path '{p}' is blocked by protected_paths (matched '{}')",
                        pat.raw
                    )
                });
                return Some(GuardHit {
                    guard: "protected_paths",
                    action: cfg.action,
                    reason,
                });
            }
        }
    }

    // 2. Mutating shell commands and output redirections.
    if let Some(res) = parsed {
        for cmd in &res.commands {
            let Some(raw_head) = cmd.seg.first() else {
                continue;
            };
            if has_unresolved_shell_expansion(raw_head) {
                return Some(GuardHit {
                    guard: "protected_paths",
                    action: cfg.action,
                    reason: format!(
                        "dynamic or unresolved command head '{raw_head}' is blocked by protected_paths"
                    ),
                });
            }
            let head = path::basename(raw_head);
            let check_ancestors = is_destructive_tree_op(&head, &cmd.seg);

            let targets: Vec<ExtractedPath> = if MUTATING_ALL_ARGS_COMMANDS.contains(&head.as_str())
            {
                extract_command_paths_checked(cmd)
            } else if matches!(head.as_str(), "cp" | "rsync") {
                extract_copy_destinations_checked(cmd)
            } else if head == "dd" {
                let mut out = Vec::new();
                let mut total_bytes = 0usize;
                for arg in cmd.seg.iter().skip(1) {
                    if let Some(v) = arg.strip_prefix("of=")
                        && !v.is_empty()
                        && !push_capped(&mut out, &mut total_bytes, resolve_command_arg(v, cmd))
                    {
                        break;
                    }
                }
                out
            } else if matches!(head.as_str(), "sed" | "perl") && has_in_place_flag(&cmd.seg) {
                extract_command_paths_checked(cmd)
            } else {
                continue;
            };

            for target in targets {
                match target {
                    ExtractedPath::Resolved { lexical, canonical } => {
                        for p in std::iter::once(lexical.as_str()).chain(canonical.as_deref()) {
                            if let Some(pat) = match_any_glob(p, &cfg.paths, true) {
                                let reason = cfg.reason.clone().unwrap_or_else(|| {
                                    format!(
                                        "modifying protected path '{p}' via '{head}' is blocked by protected_paths (matched '{}')",
                                        pat.raw
                                    )
                                });
                                return Some(GuardHit {
                                    guard: "protected_paths",
                                    action: cfg.action,
                                    reason,
                                });
                            }
                            if check_ancestors && let Some(pat) = match_any_ancestor(p, &cfg.paths)
                            {
                                let reason = cfg.reason.clone().unwrap_or_else(|| {
                                    format!(
                                        "destructive operation on ancestor '{p}' via '{head}' affects protected path '{}' (blocked by protected_paths)",
                                        pat.raw
                                    )
                                });
                                return Some(GuardHit {
                                    guard: "protected_paths",
                                    action: cfg.action,
                                    reason,
                                });
                            }
                        }
                    }
                    ExtractedPath::UnresolvedExpansion(raw) => {
                        return Some(GuardHit {
                            guard: "protected_paths",
                            action: cfg.action,
                            reason: format!(
                                "unresolved shell path expansion '{raw}' in '{head}' is blocked by protected_paths"
                            ),
                        });
                    }
                    ExtractedPath::UnknownCwd(raw) => {
                        return Some(GuardHit {
                            guard: "protected_paths",
                            action: cfg.action,
                            reason: format!(
                                "cannot resolve relative path '{raw}' in '{head}' with unknown working directory (blocked by protected_paths)"
                            ),
                        });
                    }
                    ExtractedPath::ArgLimitExceeded => {
                        return Some(GuardHit {
                            guard: "protected_paths",
                            action: cfg.action,
                            reason: format!(
                                "path argument limit exceeded in '{head}' (blocked by protected_paths)"
                            ),
                        });
                    }
                }
            }
        }

        for redir in &res.redirects {
            if !matches!(redir.kind, RedirectKind::Output | RedirectKind::ReadWrite) {
                continue;
            }
            match resolve_redirect_target(&redir.target, redir.cwd.as_deref()) {
                ExtractedPath::Resolved { lexical, canonical } => {
                    for p in std::iter::once(lexical.as_str()).chain(canonical.as_deref()) {
                        if let Some(pat) = match_any_glob(p, &cfg.paths, true) {
                            let reason = cfg.reason.clone().unwrap_or_else(|| {
                                format!(
                                    "writing to protected path '{p}' via shell redirection is blocked by protected_paths (matched '{}')",
                                    pat.raw
                                )
                            });
                            return Some(GuardHit {
                                guard: "protected_paths",
                                action: cfg.action,
                                reason,
                            });
                        }
                    }
                }
                ExtractedPath::UnresolvedExpansion(raw) => {
                    return Some(GuardHit {
                        guard: "protected_paths",
                        action: cfg.action,
                        reason: format!(
                            "unresolved shell path expansion '{raw}' in output redirection is blocked by protected_paths"
                        ),
                    });
                }
                ExtractedPath::UnknownCwd(raw) => {
                    return Some(GuardHit {
                        guard: "protected_paths",
                        action: cfg.action,
                        reason: format!(
                            "cannot resolve relative output redirection target '{raw}' with unknown working directory (blocked by protected_paths)"
                        ),
                    });
                }
                ExtractedPath::ArgLimitExceeded => {}
            }
        }
    }

    None
}

/// Structured inspection of a parsed `git commit` command.
struct GitCommitInspection {
    messages: Vec<String>,
    opaque_reason: Option<String>,
}

fn inspect_git_commit(cmd: &ParsedCommand) -> Option<GitCommitInspection> {
    let raw_head = cmd.seg.first()?;
    if path::basename(raw_head) != "git" {
        return None;
    }

    // Advance past global git flags before the subcommand.
    let mut i = 1;
    while i < cmd.seg.len() {
        let arg = &cmd.seg[i];
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--super-prefix"
                | "--config-env"
                | "--exec-path"
        ) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    if cmd.seg.get(i).map(String::as_str) != Some("commit") {
        return None;
    }
    i += 1;

    let mut messages = Vec::new();
    let mut opaque_reason: Option<String> = None;

    let record_value = |val: &str,
                        messages: &mut Vec<String>,
                        opaque_reason: &mut Option<String>,
                        label: &str| {
        if val.contains('$') || val.contains('`') {
            match parse::expand_path_with_process_env(Some(val), &cmd.env, cmd.allow_process_env) {
                Some(expanded) => {
                    messages.push(expanded);
                }
                None => {
                    if opaque_reason.is_none() {
                        *opaque_reason = Some(format!(
                            "git commit {label} contains unresolved shell expansion and cannot be statically verified by git_commit_trailers"
                        ));
                    }
                }
            }
        }
        messages.push(val.to_string());
    };

    while i < cmd.seg.len() {
        let arg = &cmd.seg[i];
        if arg == "--" {
            break;
        }
        if arg == "-m" || arg == "--message" {
            if let Some(msg) = cmd.seg.get(i + 1) {
                record_value(msg, &mut messages, &mut opaque_reason, "message");
                i += 2;
                continue;
            }
        } else if let Some(msg) = arg.strip_prefix("--message=") {
            record_value(msg, &mut messages, &mut opaque_reason, "message");
        } else if arg == "--trailer" {
            if let Some(val) = cmd.seg.get(i + 1) {
                record_value(val, &mut messages, &mut opaque_reason, "trailer");
                i += 2;
                continue;
            }
        } else if let Some(val) = arg.strip_prefix("--trailer=") {
            record_value(val, &mut messages, &mut opaque_reason, "trailer");
        } else if arg == "-F" || arg == "--file" {
            if opaque_reason.is_none() {
                opaque_reason = Some(
                    "git commit message comes from external file (-F/--file) and cannot be statically verified by git_commit_trailers".into(),
                );
            }
            i += 2;
            continue;
        } else if arg.starts_with("--file=") {
            if opaque_reason.is_none() {
                opaque_reason = Some(
                    "git commit message comes from external file (--file) and cannot be statically verified by git_commit_trailers".into(),
                );
            }
        } else if let Some(rest) = arg.strip_prefix('-')
            && !rest.starts_with('-')
            && !rest.is_empty()
        {
            if let Some(f_pos) = rest.find('F')
                && rest[..f_pos].chars().all(|c| c.is_ascii_alphabetic())
            {
                if opaque_reason.is_none() {
                    opaque_reason = Some(
                        "git commit message comes from external file (-F) and cannot be statically verified by git_commit_trailers".into(),
                    );
                }
                if rest[f_pos + 1..].is_empty() {
                    i += 2;
                    continue;
                }
            } else if let Some(m_pos) = rest.find('m')
                && rest[..m_pos].chars().all(|c| c.is_ascii_alphabetic())
            {
                // Short-flag cluster containing `m` (e.g. `-am`, `-sm`, `-mMsg`).
                let after_m = &rest[m_pos + 1..];
                if !after_m.is_empty() {
                    record_value(after_m, &mut messages, &mut opaque_reason, "message");
                } else if let Some(msg) = cmd.seg.get(i + 1) {
                    record_value(msg, &mut messages, &mut opaque_reason, "message");
                    i += 2;
                    continue;
                }
            }
        }
        i += 1;
    }

    Some(GitCommitInspection {
        messages,
        opaque_reason,
    })
}

/// Extract all `-m` / `--message` / `--trailer` values from a parsed `git commit` command.
pub fn extract_git_commit_messages(cmd: &ParsedCommand) -> Vec<String> {
    inspect_git_commit(cmd)
        .map(|info| info.messages)
        .unwrap_or_default()
}

/// Evaluate the built-in `git_commit_trailers` guard.
pub fn check_git_commit_trailers(
    cfg: &CompiledGitCommitTrailers,
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Option<GuardHit> {
    if !cfg.enabled || cfg.forbidden_patterns.is_empty() || request.event != HookEvent::PreToolUse {
        return None;
    }
    let res = parsed?;
    let mut opaque_hit: Option<GuardHit> = None;
    for cmd in &res.commands {
        let Some(info) = inspect_git_commit(cmd) else {
            continue;
        };
        for msg in &info.messages {
            for (pat_str, re) in &cfg.forbidden_patterns {
                // Fail closed if regex matching hits an internal limit.
                let matched = re.is_match(msg).unwrap_or(true);
                if matched {
                    let reason = cfg.reason.clone().unwrap_or_else(|| {
                        format!(
                            "forbidden commit trailer in git commit message is blocked by git_commit_trailers (matched '{pat_str}')"
                        )
                    });
                    return Some(GuardHit {
                        guard: "git_commit_trailers",
                        action: cfg.action,
                        reason,
                    });
                }
            }
        }
        if opaque_hit.is_none()
            && let Some(reason) = info.opaque_reason
        {
            opaque_hit = Some(GuardHit {
                guard: "git_commit_trailers",
                action: GuardAction::Ask,
                reason,
            });
        }
    }
    opaque_hit
}
