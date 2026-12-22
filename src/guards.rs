//! Built-in generic security guards: `secret_read`, `protected_paths`, and `git_commit_trailers`.

use crate::config::{
    CompiledGitCommitTrailers, CompiledGlob, CompiledProtectedPaths, CompiledSecretRead,
    GuardAction,
};
use crate::parse::{self, ParseResult, ParsedCommand, RedirectKind};
use crate::path;
use crate::protocol::{HookEvent, HookRequest};
use serde_json::Value;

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
    "target_file",
    "destination",
    "source",
    "notebook_path",
    "directory",
    "paths",
];

/// Resolve a raw path against `cwd`, expanding `~` and lexically normalising.
pub fn resolve_path(raw: &str, cwd: &str) -> String {
    let expanded = path::expanduser(raw);
    if path::is_abs(&expanded) || cwd.is_empty() {
        path::normpath(&expanded)
    } else {
        path::normpath(&path::join(cwd, &expanded))
    }
}

/// Extract and resolve all path-like fields from a hook request's `tool_input`.
pub fn extract_tool_paths(request: &HookRequest) -> Vec<String> {
    let mut out = Vec::new();
    let Some(map) = request.tool_input.as_object() else {
        return out;
    };
    for &key in PATH_INPUT_KEYS {
        let Some(val) = map.get(key) else {
            continue;
        };
        match val {
            Value::String(s) if !s.trim().is_empty() => {
                out.push(resolve_path(s.trim(), &request.cwd));
            }
            Value::Array(items) => {
                for item in items {
                    if let Value::String(s) = item
                        && !s.trim().is_empty()
                    {
                        out.push(resolve_path(s.trim(), &request.cwd));
                    }
                }
            }
            _ => {}
        }
    }
    out
}

/// Extract candidate file path arguments from a parsed shell command, resolved against its `cwd`.
pub fn extract_command_paths(cmd: &ParsedCommand, fallback_cwd: &str) -> Vec<String> {
    let cwd = cmd.cwd.as_deref().unwrap_or(fallback_cwd);
    let head = cmd
        .seg
        .first()
        .map(|s| path::basename(s))
        .unwrap_or_default();
    let mut out = Vec::new();
    let mut after_double_dash = false;

    for arg in cmd.seg.iter().skip(1) {
        if !after_double_dash && arg == "--" {
            after_double_dash = true;
            continue;
        }
        if !after_double_dash && arg.starts_with('-') {
            if let Some((_, val)) = arg.split_once('=')
                && !val.is_empty()
            {
                let expanded =
                    parse::expand_path(Some(val), &cmd.env).unwrap_or_else(|| val.to_string());
                out.push(resolve_path(&expanded, cwd));
            }
            continue;
        }
        if head == "dd"
            && let Some((k, val)) = arg.split_once('=')
            && matches!(k, "if" | "of")
            && !val.is_empty()
        {
            let expanded =
                parse::expand_path(Some(val), &cmd.env).unwrap_or_else(|| val.to_string());
            out.push(resolve_path(&expanded, cwd));
            continue;
        }
        let expanded = parse::expand_path(Some(arg), &cmd.env).unwrap_or_else(|| arg.clone());
        out.push(resolve_path(&expanded, cwd));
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
            let cwd = redir.cwd.as_deref().unwrap_or(&request.cwd);
            out.push(resolve_path(&redir.target, cwd));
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

/// Evaluate the built-in `secret_read` guard.
pub fn check_secret_read(
    cfg: &CompiledSecretRead,
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Option<GuardHit> {
    if !cfg.enabled || cfg.patterns.is_empty() || request.event != HookEvent::PreToolUse {
        return None;
    }

    // 1. File-read / search tools.
    if tool_in_list(&request.tool_name, READ_TOOLS) {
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
    }

    // 2. Shell commands and input redirections.
    if let Some(res) = parsed {
        for cmd in &res.commands {
            let Some(raw_head) = cmd.seg.first() else {
                continue;
            };
            let head = path::basename(raw_head);
            if !SECRET_READ_COMMANDS.contains(&head.as_str()) {
                continue;
            }
            let cwd = cmd.cwd.as_deref().unwrap_or(&request.cwd);
            let candidates = if head == "dd" {
                cmd.seg
                    .iter()
                    .skip(1)
                    .filter_map(|a| a.strip_prefix("if="))
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        let exp =
                            parse::expand_path(Some(v), &cmd.env).unwrap_or_else(|| v.to_string());
                        resolve_path(&exp, cwd)
                    })
                    .collect()
            } else {
                extract_command_paths(cmd, &request.cwd)
            };
            for p in candidates {
                if let Some(pat) = match_any_glob(&p, &cfg.patterns, true) {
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

        for redir in &res.redirects {
            if !matches!(redir.kind, RedirectKind::Input | RedirectKind::ReadWrite) {
                continue;
            }
            let cwd = redir.cwd.as_deref().unwrap_or(&request.cwd);
            let p = resolve_path(&redir.target, cwd);
            if let Some(pat) = match_any_glob(&p, &cfg.patterns, true) {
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

    None
}

/// Extract destination paths mutated by `cp` or `rsync`.
fn extract_copy_destinations(cmd: &ParsedCommand, fallback_cwd: &str) -> Vec<String> {
    let cwd = cmd.cwd.as_deref().unwrap_or(fallback_cwd);
    let mut out = Vec::new();
    let mut positional = Vec::new();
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
            if arg == "-t" || arg == "--target-directory" {
                if let Some(target) = cmd.seg.get(i + 1) {
                    let exp = parse::expand_path(Some(target), &cmd.env)
                        .unwrap_or_else(|| target.clone());
                    out.push(resolve_path(&exp, cwd));
                    i += 2;
                    continue;
                }
            } else if let Some(target) = arg.strip_prefix("--target-directory=")
                && !target.is_empty()
            {
                let exp = parse::expand_path(Some(target), &cmd.env)
                    .unwrap_or_else(|| target.to_string());
                out.push(resolve_path(&exp, cwd));
            }
            i += 1;
            continue;
        }
        let exp = parse::expand_path(Some(arg), &cmd.env).unwrap_or_else(|| arg.clone());
        positional.push(resolve_path(&exp, cwd));
        i += 1;
    }

    if out.is_empty()
        && let Some(dest) = positional.last()
    {
        out.push(dest.clone());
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

/// Evaluate the built-in `protected_paths` guard.
pub fn check_protected_paths(
    cfg: &CompiledProtectedPaths,
    request: &HookRequest,
    parsed: Option<&ParseResult>,
) -> Option<GuardHit> {
    if !cfg.enabled || cfg.paths.is_empty() || request.event != HookEvent::PreToolUse {
        return None;
    }

    // 1. Write / edit / delete tools.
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
            let head = path::basename(raw_head);
            let cwd = cmd.cwd.as_deref().unwrap_or(&request.cwd);

            let targets: Vec<String> = if MUTATING_ALL_ARGS_COMMANDS.contains(&head.as_str()) {
                extract_command_paths(cmd, &request.cwd)
            } else if matches!(head.as_str(), "cp" | "rsync") {
                extract_copy_destinations(cmd, &request.cwd)
            } else if head == "dd" {
                cmd.seg
                    .iter()
                    .skip(1)
                    .filter_map(|a| a.strip_prefix("of="))
                    .filter(|v| !v.is_empty())
                    .map(|v| {
                        let exp =
                            parse::expand_path(Some(v), &cmd.env).unwrap_or_else(|| v.to_string());
                        resolve_path(&exp, cwd)
                    })
                    .collect()
            } else if matches!(head.as_str(), "sed" | "perl") && has_in_place_flag(&cmd.seg) {
                extract_command_paths(cmd, &request.cwd)
            } else {
                continue;
            };

            for p in targets {
                if let Some(pat) = match_any_glob(&p, &cfg.paths, true) {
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
            }
        }

        for redir in &res.redirects {
            if !matches!(redir.kind, RedirectKind::Output | RedirectKind::ReadWrite) {
                continue;
            }
            let cwd = redir.cwd.as_deref().unwrap_or(&request.cwd);
            let p = resolve_path(&redir.target, cwd);
            if let Some(pat) = match_any_glob(&p, &cfg.paths, true) {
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

    None
}

/// Extract all `-m` / `--message` values from a parsed `git commit` command.
pub fn extract_git_commit_messages(cmd: &ParsedCommand) -> Vec<String> {
    let Some(raw_head) = cmd.seg.first() else {
        return Vec::new();
    };
    if path::basename(raw_head) != "git" {
        return Vec::new();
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
        return Vec::new();
    }
    i += 1;

    let mut messages = Vec::new();
    while i < cmd.seg.len() {
        let arg = &cmd.seg[i];
        if arg == "--" {
            break;
        }
        if arg == "-m" || arg == "--message" {
            if let Some(msg) = cmd.seg.get(i + 1) {
                messages.push(msg.clone());
                i += 2;
                continue;
            }
        } else if let Some(msg) = arg.strip_prefix("--message=") {
            messages.push(msg.to_string());
        } else if let Some(rest) = arg.strip_prefix('-')
            && !rest.starts_with('-')
            && !rest.is_empty()
            && let Some(m_pos) = rest.find('m')
            && rest[..m_pos].chars().all(|c| c.is_ascii_alphabetic())
        {
            // Short-flag cluster containing `m` (e.g. `-am`, `-sm`, `-mMsg`).
            let after_m = &rest[m_pos + 1..];
            if !after_m.is_empty() {
                messages.push(after_m.to_string());
            } else if let Some(msg) = cmd.seg.get(i + 1) {
                messages.push(msg.clone());
                i += 2;
                continue;
            }
        }
        i += 1;
    }

    messages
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
    for cmd in &res.commands {
        let messages = extract_git_commit_messages(cmd);
        for msg in &messages {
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
    }
    None
}
