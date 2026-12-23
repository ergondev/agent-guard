//! `agent-guard install`: safe, idempotent hook installer for coding-agent providers.
//!
//! Usage:
//! `agent-guard install [--dry-run] [--check] [--home <dir>] [--only <providers>] [--command <path>] [--config <path>] [--manifest <path>]`

use crate::hookgen::{self, RenderOptions, TOML_BEGIN, TOML_END};
use crate::path as apath;
use crate::rx::Re;
use crate::shlex;
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const OPENCODE_MARKER: &str = "id: \"agent-guard\"";
const PI_MARKER: &str = "agent-guard";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

type R<T> = Result<T, String>;

/// Options controlling `agent-guard install` and `agent-guard hookgen check`.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    pub home: String,
    pub dry_run: bool,
    pub check: bool,
    pub only: Vec<String>,
    pub render: RenderOptions,
    pub manifest: Option<PathBuf>,
}

/// Summary report returned by [`run`].
#[derive(Debug, Clone, Default)]
pub struct InstallReport {
    pub changed: u32,
    pub errors: u32,
    pub lines: Vec<String>,
}

struct Ctx {
    home_display: String,
    home_real: String,
    dry: bool,
    changed: u32,
    errors: u32,
    lines: Vec<String>,
}

impl Ctx {
    fn say(&mut self, status: &str, path: &str, note: &str) {
        let shown = if let Some(rest) = path.strip_prefix(&self.home_real) {
            format!("~{rest}")
        } else if let Some(rest) = path.strip_prefix(&self.home_display) {
            format!("~{rest}")
        } else {
            path.to_string()
        };
        let suffix = if note.is_empty() {
            String::new()
        } else {
            format!(" ({note})")
        };
        self.lines.push(format!("{status:<12} {shown}{suffix}"));
    }
}

/// Verify that `rel_path` resolves safely under `home_real` without path traversal
/// or escaping symlinks, and that the final target itself is not a symlink.
pub fn ensure_safe_target(home_real: &str, rel_path: &str) -> R<String> {
    if rel_path.is_empty() || rel_path.starts_with('/') || rel_path.contains('\0') {
        return Err(format!("invalid relative config path '{rel_path}'"));
    }
    let segments: Vec<&str> = rel_path.split('/').collect();
    if segments
        .iter()
        .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
    {
        return Err(format!("path traversal rejected in '{rel_path}'"));
    }

    let mut cur = home_real.to_string();
    for (idx, seg) in segments.iter().enumerate() {
        cur = apath::join(&cur, seg);
        let is_last = idx + 1 == segments.len();
        if apath::is_symlink(&cur) {
            if is_last {
                return Err(format!("refusing to write through symlink at '{cur}'"));
            }
            let resolved = apath::realpath(&cur);
            if !apath::is_under(&resolved, home_real) {
                return Err(format!(
                    "refusing to traverse symlink '{cur}' escaping home '{home_real}'"
                ));
            }
        }
    }

    if !apath::is_under(&cur, home_real) {
        return Err(format!(
            "resolved path '{cur}' escapes home directory '{home_real}'"
        ));
    }
    Ok(cur)
}

fn atomic_write(path: &str, content: &str, existed: bool) -> R<()> {
    let parent = apath::dirname(path);
    if !parent.is_empty() {
        std::fs::create_dir_all(&parent).map_err(|e| format!("mkdir {parent}: {e}"))?;
    }
    if apath::is_symlink(path) {
        return Err(format!("refusing to overwrite symlink '{path}'"));
    }

    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        ".{}.agent-guard.tmp.{}.{}",
        apath::basename(path),
        std::process::id(),
        seq
    );
    let tmp_path = apath::join(&parent, &tmp_name);

    let write_res = (|| -> R<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| format!("create temp {tmp_path}: {e}"))?;
        file.write_all(content.as_bytes())
            .map_err(|e| format!("write temp {tmp_path}: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("sync temp {tmp_path}: {e}"))?;
        if existed && let Ok(meta) = std::fs::metadata(path) {
            let _ = std::fs::set_permissions(&tmp_path, meta.permissions());
        }
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("rename {tmp_path} -> {path}: {e}"))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

fn read_if_exists(path: &str) -> R<Option<String>> {
    if apath::is_symlink(path) {
        return Err(format!("refusing to read symlink target '{path}'"));
    }
    if !apath::exists(path) {
        return Ok(None);
    }
    std::fs::read_to_string(path)
        .map(Some)
        .map_err(|e| format!("read {path}: {e}"))
}

fn write_if_changed(ctx: &mut Ctx, path: &str, new: &str, note: &str) -> R<bool> {
    let old = read_if_exists(path)?;
    if old.as_deref() == Some(new) {
        ctx.say("ok", path, note);
        return Ok(false);
    }
    ctx.changed += 1;
    let status = match (&old, ctx.dry) {
        (Some(_), true) => "would-update",
        (None, true) => "would-create",
        (Some(_), false) => "updated",
        (None, false) => "created",
    };
    ctx.say(status, path, note);
    if ctx.dry {
        return Ok(true);
    }
    atomic_write(path, new, old.is_some())?;
    Ok(true)
}

/// Format JSON preserving the indentation style of `existing_text` (default: 2 spaces) with trailing `\n`.
pub(crate) fn dump_json(data: &Value, existing_text: &str) -> String {
    let indent: Vec<u8> = match Re::new(r"(?m)^(\s+)\S").caps(existing_text).ok().flatten() {
        Some(m) => {
            let g = m.s(1);
            if g.contains('\t') {
                b"\t".to_vec()
            } else {
                vec![b' '; g.chars().count()]
            }
        }
        None => b"  ".to_vec(),
    };
    let mut buf = Vec::new();
    let fmt = serde_json::ser::PrettyFormatter::with_indent(&indent);
    let mut ser = serde_json::Serializer::with_formatter(&mut buf, fmt);
    let _ = data.serialize(&mut ser);
    let mut s = String::from_utf8(buf).unwrap_or_default();
    s.push('\n');
    s
}

fn parse_json(text: &str) -> R<Value> {
    if text.trim().is_empty() {
        return Ok(json!({}));
    }
    serde_json::from_str(text).map_err(|e| format!("invalid JSON: {e}"))
}

fn obj_mut(v: &mut Value) -> &mut Map<String, Value> {
    if !v.is_object() {
        *v = json!({});
    }
    v.as_object_mut().expect("object")
}

fn set_default<'a>(m: &'a mut Map<String, Value>, k: &str, d: Value) -> &'a mut Value {
    m.entry(k.to_string()).or_insert(d)
}

fn arr(v: Option<&Value>) -> Vec<Value> {
    v.and_then(Value::as_array).cloned().unwrap_or_default()
}

/// Return true if a shell command string invokes `agent-guard` (either matching `configured_bin`
/// or having `agent-guard` as its executable basename).
fn is_guard_command(cmd_str: &str, configured_bin: &str) -> bool {
    let trimmed = cmd_str.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Ok(tokens) = shlex::split(trimmed)
        && let Some(first) = tokens.first()
    {
        return first == configured_bin || apath::basename(first) == "agent-guard";
    }
    let first = trimmed.split_whitespace().next().unwrap_or("");
    let unquoted = first.trim_matches(|c| c == '\'' || c == '"');
    unquoted == configured_bin || apath::basename(unquoted) == "agent-guard"
}

fn is_ours_hook_entry(entry: &Value, configured_bin: &str) -> bool {
    if entry.get("name").and_then(Value::as_str) == Some("agent-guard") {
        return true;
    }
    entry
        .get("command")
        .and_then(Value::as_str)
        .is_some_and(|c| is_guard_command(c, configured_bin))
}

fn is_ours_group(group: &Value, configured_bin: &str) -> bool {
    group
        .get("hooks")
        .and_then(Value::as_array)
        .is_some_and(|hs| hs.iter().any(|h| is_ours_hook_entry(h, configured_bin)))
}

/// Replace entries matching `is_ours` with `new` without reordering unrelated user entries.
pub(crate) fn place(
    items: &[Value],
    is_ours: &dyn Fn(&Value) -> bool,
    new: &[Value],
) -> Vec<Value> {
    let idx: Vec<usize> = items
        .iter()
        .enumerate()
        .filter(|(_, x)| is_ours(x))
        .map(|(i, _)| i)
        .collect();
    if idx.is_empty() {
        return items.iter().chain(new.iter()).cloned().collect();
    }
    if idx.len() == new.len() {
        let mut out = items.to_vec();
        for (i, n) in idx.iter().zip(new) {
            if &out[*i] != n {
                out[*i] = n.clone();
            }
        }
        return out;
    }
    let rest: Vec<Value> = items
        .iter()
        .enumerate()
        .filter(|(i, _)| !idx.contains(i))
        .map(|(_, x)| x.clone())
        .collect();
    let at = idx[0].min(rest.len());
    rest[..at]
        .iter()
        .chain(new.iter())
        .chain(rest[at..].iter())
        .cloned()
        .collect()
}

// ------------------------------------------------------------------ Kimi TOML

fn kimi_header_offsets(text: &str) -> Vec<usize> {
    let b = text.as_bytes();
    let n = b.len();
    let (mut out, mut i, mut depth, mut bol) = (vec![], 0usize, 0i32, true);
    let find = |pat: &[u8], from: usize| -> Option<usize> {
        b.get(from..)
            .and_then(|s| s.windows(pat.len()).position(|w| w == pat))
            .map(|p| p + from)
    };
    while i < n {
        let c = b[i];
        if bol && depth == 0 && c == b'[' {
            out.push(i);
        }
        bol = c == b'\n';
        if c == b'"' || c == b'\'' {
            let triple = [c, c, c];
            if b[i..].starts_with(&triple) {
                let mut end = find(&triple, i + 3);
                while c == b'"'
                    && end.is_some_and(|e| {
                        e > 0 && b[e - 1] == b'\\' && !(e >= 2 && &b[e - 2..e] == b"\\\\")
                    })
                {
                    end = find(&triple, end.unwrap() + 1);
                }
                i = match end {
                    None => n,
                    Some(e) => e + 3,
                };
                while i < n && b[i] == c {
                    i += 1;
                }
                continue;
            }
            let mut j = i + 1;
            while j < n && b[j] != c && b[j] != b'\n' {
                j += if c == b'"' && b[j] == b'\\' { 2 } else { 1 };
            }
            i = if j < n && b[j] == c { j + 1 } else { j };
            continue;
        }
        if c == b'#' {
            i = find(b"\n", i).unwrap_or(n);
            continue;
        }
        if c == b'[' && out.last() != Some(&i) {
            depth += 1;
        } else if c == b']' && depth > 0 {
            depth -= 1;
        }
        i += 1;
    }
    out
}

fn lines_keep(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

fn kimi_drop_unmarked(mut text: String, configured_bin: &str) -> String {
    let heads = kimi_header_offsets(&text);
    for k in (0..heads.len()).rev() {
        let start = heads[k];
        let end = heads.get(k + 1).copied().unwrap_or(text.len());
        if !text[start..].starts_with("[[hooks]]\n") {
            continue;
        }
        let seg = text[start..end].to_string();
        let mut lines = lines_keep(&seg);
        let mut keep: Vec<&str> = Vec::new();
        while lines.last().is_some_and(|l| l.starts_with('#')) {
            keep.insert(0, lines.pop().unwrap());
        }
        let chunk = lines.concat();
        if let Ok(tbl) = chunk.parse::<toml::Table>()
            && let Some(hooks) = tbl.get("hooks").and_then(|v| v.as_array())
            && hooks.iter().any(|h| {
                h.get("command")
                    .and_then(|c| c.as_str())
                    .is_some_and(|c| is_guard_command(c, configured_bin))
            })
        {
            text = format!("{}{}{}", &text[..start], keep.concat(), &text[end..]);
        }
    }
    text
}

pub(crate) fn kimi_place(text: &str, block: &str, configured_bin: &str) -> String {
    let block_re = Re::new(&format!(
        r"(?m)^(?:{b}\n)?\[\[hooks\]\]\n(?:(?!\[|{b})[^\n]*\n)*?{e}\n\n?",
        b = fancy_regex::escape(TOML_BEGIN),
        e = fancy_regex::escape(TOML_END)
    ));
    let mut text = text.to_string();
    let spans: Vec<(usize, usize)> = block_re
        .all_caps(&text)
        .unwrap_or_default()
        .iter()
        .filter(|c| c.whole().contains("agent-guard"))
        .map(|c| (c.start(0), c.end(0)))
        .collect();
    for (start, end) in spans.into_iter().rev() {
        text = format!(
            "{}{}",
            text.get(..start).unwrap_or(&text),
            text.get(end..).unwrap_or("")
        );
        if text.get(start..).unwrap_or("").trim().is_empty() {
            let pre = text.get(..start).unwrap_or(&text);
            text = if !pre.trim().is_empty() {
                format!("{}\n", pre.trim_end_matches('\n'))
            } else {
                String::new()
            };
        }
    }
    text = kimi_drop_unmarked(text, configured_bin);
    let heads = kimi_header_offsets(&text);
    let (mut head, tail) = match heads.first() {
        None => (text.clone(), String::new()),
        Some(&h0) => {
            let mut cut = if h0 > 0 {
                text[..h0].rfind('\n').map(|p| p + 1).unwrap_or(0)
            } else {
                0
            };
            let mut lines = lines_keep(&text[..h0]);
            while lines.last().is_some_and(|l| l.starts_with('#')) {
                cut -= lines.pop().unwrap().len();
            }
            (text[..cut].to_string(), text[cut..].to_string())
        }
    };
    if !head.is_empty() && !head.ends_with('\n') {
        head.push('\n');
    }
    if !head.trim().is_empty() && !head.ends_with("\n\n") {
        head.push('\n');
    }
    format!(
        "{head}{block}{}",
        if tail.is_empty() {
            String::new()
        } else {
            format!("\n{tail}")
        }
    )
}

pub(crate) fn kimi_unsafe(old: &str, new: &str, configured_bin: &str) -> Option<String> {
    let before: toml::Table = match old.parse() {
        Ok(t) => t,
        Err(_) => return Some("config.toml is not valid TOML".into()),
    };
    let after: toml::Table = match new.parse() {
        Ok(t) => t,
        Err(_) => return Some("rewritten config.toml would not be valid TOML".into()),
    };
    let ours = |h: &toml::Value| {
        h.as_table().is_some_and(|t| {
            t.get("command")
                .and_then(|c| c.as_str())
                .is_some_and(|c| is_guard_command(c, configured_bin))
        })
    };
    let rest = |d: &toml::Table| {
        d.iter()
            .filter(|(k, _)| k.as_str() != "hooks")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>()
    };
    let others = |d: &toml::Table| {
        d.get("hooks")
            .and_then(|h| h.as_array())
            .map(|a| a.iter().filter(|h| !ours(h)).cloned().collect::<Vec<_>>())
            .unwrap_or_default()
    };
    if rest(&before) != rest(&after) || others(&before) != others(&after) {
        return Some("rewrite would modify unrelated settings".into());
    }
    let count = after
        .get("hooks")
        .and_then(|h| h.as_array())
        .map(|a| a.iter().filter(|h| ours(h)).count())
        .unwrap_or(0);
    if count != 1 {
        return Some("rewrite would not leave exactly one agent-guard hook".into());
    }
    None
}

// ------------------------------------------------------------------ Providers

fn install_provider(
    ctx: &mut Ctx,
    m: &Value,
    provider: &str,
    opts: &RenderOptions,
    configured_bin: &str,
) -> R<()> {
    let spec = &m["providers"][provider];
    let rel_path = spec
        .get("config_path")
        .and_then(Value::as_str)
        .ok_or_else(|| format!("provider '{provider}' missing config_path"))?;
    let dest = ensure_safe_target(&ctx.home_real, rel_path)?;
    let fmt = spec.get("format").and_then(Value::as_str).unwrap_or("");

    match fmt {
        "claude-json" => {
            let text = read_if_exists(&dest)?.unwrap_or_default();
            let mut data = parse_json(&text)?;
            let hooks = obj_mut(set_default(obj_mut(&mut data), "hooks", json!({})));
            let groups = hookgen::claude_groups(m, opts, provider)?;
            let is_ours = |g: &Value| is_ours_group(g, configured_bin);
            for (event, gs) in groups.as_object().into_iter().flatten() {
                let cur = arr(hooks.get(event));
                hooks.insert(
                    event.clone(),
                    Value::Array(place(&cur, &is_ours, &arr(Some(gs)))),
                );
            }
            write_if_changed(ctx, &dest, &dump_json(&data, &text), "claude hooks")?;
        }
        "codex-json" => {
            let text = read_if_exists(&dest)?.unwrap_or_default();
            let mut data = parse_json(&text)?;
            let hooks = obj_mut(set_default(obj_mut(&mut data), "hooks", json!({})));
            let rendered = hookgen::render_json(m, provider, opts)?;
            let is_ours = |g: &Value| is_ours_group(g, configured_bin);
            for (event, gs) in rendered["hooks"].as_object().into_iter().flatten() {
                let cur = arr(hooks.get(event));
                hooks.insert(
                    event.clone(),
                    Value::Array(place(&cur, &is_ours, &arr(Some(gs)))),
                );
            }
            write_if_changed(ctx, &dest, &dump_json(&data, &text), "codex hooks")?;
        }
        "gemini-json" => {
            let text = read_if_exists(&dest)?.unwrap_or_default();
            let mut data = parse_json(&text)?;
            let hooks = obj_mut(set_default(obj_mut(&mut data), "hooks", json!({})));
            let rendered = hookgen::render_json(m, provider, opts)?;
            let is_ours = |g: &Value| is_ours_group(g, configured_bin);
            for (event, gs) in rendered["hooks"].as_object().into_iter().flatten() {
                let cur = arr(hooks.get(event));
                hooks.insert(
                    event.clone(),
                    Value::Array(place(&cur, &is_ours, &arr(Some(gs)))),
                );
            }
            write_if_changed(ctx, &dest, &dump_json(&data, &text), "gemini hooks")?;
        }
        "agy-json" => {
            let text = read_if_exists(&dest)?.unwrap_or_default();
            let mut data = parse_json(&text)?;
            let rendered = hookgen::render_json(m, provider, opts)?;
            for (name, val) in rendered.as_object().into_iter().flatten() {
                obj_mut(&mut data).insert(name.clone(), val.clone());
            }
            write_if_changed(ctx, &dest, &dump_json(&data, &text), "antigravity hooks")?;
        }
        "grok-json" => {
            let text = hookgen::render_text(m, provider, opts)?;
            write_if_changed(ctx, &dest, &text, "grok hooks")?;
        }
        "kimi-toml" => {
            let old = read_if_exists(&dest)?.unwrap_or_default();
            let block = hookgen::render_kimi_toml(m, opts)?;
            let new = kimi_place(&old, &block, configured_bin);
            if let Some(why) = kimi_unsafe(&old, &new, configured_bin) {
                ctx.say("SKIPPED", &dest, &why);
                ctx.errors += 1;
                return Ok(());
            }
            write_if_changed(ctx, &dest, &new, "kimi [[hooks]]")?;
        }
        "crush-json" => {
            let text = read_if_exists(&dest)?.unwrap_or_default();
            let mut data = parse_json(&text)?;
            let hooks = obj_mut(set_default(obj_mut(&mut data), "hooks", json!({})));
            let rendered = hookgen::render_json(m, provider, opts)?;
            let is_ours = |h: &Value| is_ours_hook_entry(h, configured_bin);
            let mut pre = rendered.as_object().cloned().unwrap_or_default();
            pre.remove("post");
            let cur = arr(hooks.get("PreToolUse"));
            hooks.insert(
                "PreToolUse".into(),
                Value::Array(place(&cur, &is_ours, &[Value::Object(pre)])),
            );
            for (event, entry) in rendered["post"].as_object().into_iter().flatten() {
                let cur = arr(hooks.get(event));
                hooks.insert(
                    event.clone(),
                    Value::Array(place(&cur, &is_ours, std::slice::from_ref(entry))),
                );
            }
            write_if_changed(ctx, &dest, &dump_json(&data, &text), "crush hooks")?;
        }
        "plugin" => {
            let content = hookgen::render_adapter(m, provider, opts)?;
            if let Some(existing) = read_if_exists(&dest)? {
                let marker = match provider {
                    "opencode" => OPENCODE_MARKER,
                    _ => PI_MARKER,
                };
                if !existing.contains(marker) {
                    ctx.say(
                        "SKIPPED",
                        &dest,
                        "existing file is not an agent-guard adapter",
                    );
                    ctx.errors += 1;
                    return Ok(());
                }
            }
            write_if_changed(ctx, &dest, &content, &format!("{provider} adapter"))?;
        }
        other => return Err(format!("unsupported provider format '{other}'")),
    }
    Ok(())
}

/// Determine the provider root directory under `home` used for auto-discovery when `--only` is omitted.
fn provider_detect_dir(home: &str, rel_config_path: &str) -> String {
    let segs: Vec<&str> = rel_config_path.split('/').collect();
    if segs.len() >= 2 && segs[0] == ".config" {
        apath::join(&apath::join(home, ".config"), segs[1])
    } else if !segs.is_empty() {
        apath::join(home, segs[0])
    } else {
        home.to_string()
    }
}

/// Execute installation (or dry-run / drift check) against `opts.home`.
pub fn run(m: &Value, opts: &InstallOptions) -> R<InstallReport> {
    let problems = hookgen::validate_manifest(m);
    if !problems.is_empty() {
        return Err(format!("invalid manifest:\n  {}", problems.join("\n  ")));
    }
    let home_abs = apath::abspath(&apath::expanduser(&opts.home));
    let home_real = apath::realpath(&home_abs);
    let configured_bin = hookgen::configured_binary(m, &opts.render);

    let targets: Vec<String> = if !opts.only.is_empty() {
        let mut set = BTreeSet::new();
        for name in &opts.only {
            set.insert(hookgen::canonical_provider(m, name)?);
        }
        set.into_iter().collect()
    } else {
        hookgen::list_providers(m)
            .into_iter()
            .filter(|info| {
                let detect = provider_detect_dir(&home_real, &info.config_path);
                apath::is_dir(&detect)
            })
            .map(|info| info.name)
            .collect()
    };

    let mut ctx = Ctx {
        home_display: home_abs,
        home_real,
        dry: opts.dry_run || opts.check,
        changed: 0,
        errors: 0,
        lines: Vec::new(),
    };

    for provider in &targets {
        if let Err(e) = install_provider(&mut ctx, m, provider, &opts.render, &configured_bin) {
            ctx.errors += 1;
            ctx.say("ERROR", provider, &e);
        }
    }

    Ok(InstallReport {
        changed: ctx.changed,
        errors: ctx.errors,
        lines: ctx.lines,
    })
}

const INSTALL_HELP: &str = "\
agent-guard install - install or verify provider hook configurations

USAGE:
    agent-guard install [OPTIONS]

OPTIONS:
    --dry-run             Show planned changes without modifying files
    --check               Exit non-zero if any hook configuration is out of date
    --home <DIR>          Target home directory (default: $HOME)
    --only <PROVIDERS>    Comma-separated list of providers to install or check
    --command <PATH>      Path or command for agent-guard binary (default: agent-guard)
    --config <PATH>       Optional guard config file path passed via --config
    --manifest <PATH>          Custom manifest.json path (default: embedded manifest)
    --manifest-overlay <PATH>  Additional manifest overlay JSON file (repeatable)
    -h, --help                 Print this help message

ENVIRONMENT:
    AGENT_GUARD_MANIFEST_OVERLAYS   Colon-separated manifest overlay JSON files
";

/// CLI entrypoint for `agent-guard install`.
pub fn run_cli(argv: &[String]) -> i32 {
    let usage = |msg: &str| {
        eprintln!("agent-guard install: {msg}\n\n{INSTALL_HELP}");
        2
    };

    let mut dry_run = false;
    let mut check = false;
    let mut home = apath::home();
    let mut only: Vec<String> = Vec::new();
    let mut render = RenderOptions::default();
    let mut manifest: Option<PathBuf> = None;
    let mut manifest_overlays: Vec<PathBuf> = Vec::new();

    let mut it = argv.iter();
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        match flag {
            "-h" | "--help" => {
                print!("{INSTALL_HELP}");
                return 0;
            }
            "--dry-run" => dry_run = true,
            "--check" => check = true,
            "--home" | "--only" | "--command" | "--config" | "--manifest"
            | "--manifest-overlay" => {
                let Some(val) = inline.or_else(|| it.next().cloned()) else {
                    return usage(&format!("option {flag} requires a value"));
                };
                match flag {
                    "--home" => home = val,
                    "--only" => {
                        only.extend(
                            val.split(',')
                                .map(|s| s.trim().to_string())
                                .filter(|s| !s.is_empty()),
                        );
                    }
                    "--command" => render.command = Some(val),
                    "--config" => render.config = Some(val),
                    "--manifest" => manifest = Some(PathBuf::from(val)),
                    "--manifest-overlay" => manifest_overlays.push(PathBuf::from(val)),
                    _ => unreachable!(),
                }
            }
            other => return usage(&format!("unrecognized argument: {other}")),
        }
    }

    if home.is_empty() {
        eprintln!("agent-guard install: could not determine home directory (pass --home)");
        return 1;
    }

    let mut overlays = hookgen::resolve_env_manifest_overlays();
    overlays.extend(manifest_overlays);
    let m = match hookgen::load_manifest_with_overlays(manifest.as_deref(), &overlays) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("agent-guard install: {e}");
            return 1;
        }
    };
    let manifest_problems = hookgen::validate_manifest(&m);
    if !manifest_problems.is_empty() {
        for p in &manifest_problems {
            eprintln!("agent-guard install: manifest: {p}");
        }
        return 1;
    }

    let opts = InstallOptions {
        home,
        dry_run,
        check,
        only,
        render,
        manifest,
    };

    match run(&m, &opts) {
        Ok(report) => {
            for line in &report.lines {
                println!("{line}");
            }
            if check {
                println!("{} item(s) out of date", report.changed);
                return i32::from(report.changed > 0 || report.errors > 0);
            }
            println!(
                "{} {} item(s).",
                if dry_run { "Would change" } else { "Changed" },
                report.changed
            );
            i32::from(report.errors > 0)
        }
        Err(e) => {
            eprintln!("agent-guard install: {e}");
            1
        }
    }
}
