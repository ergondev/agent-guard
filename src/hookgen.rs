//! `agent-guard hookgen`: generate and validate provider hook configurations from `manifest.json`.
//!
//! Subcommands:
//! - `agent-guard hookgen providers [--manifest <path>]`
//! - `agent-guard hookgen render <provider> [--command <path>] [--config <path>] [--manifest <path>]`
//! - `agent-guard hookgen check [--home <dir>] [--only <providers>] [--command <path>] [--config <path>] [--manifest <path>]`

use crate::install;
use crate::path as apath;
use crate::protocol::Flavour;
use crate::rx::Re;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Environment variable specifying colon-separated manifest overlay JSON paths.
pub const ENV_MANIFEST_OVERLAYS: &str = "AGENT_GUARD_MANIFEST_OVERLAYS";

/// Maximum number of manifest overlays that may be merged in a single invocation.
pub const MAX_MANIFEST_OVERLAYS: usize = 32;

/// Maximum allowed size of a manifest or overlay JSON file (1 MiB).
pub const MAX_MANIFEST_BYTES: u64 = 1_048_576;

/// Embedded default manifest compiled into the binary.
pub const DEFAULT_MANIFEST_JSON: &str = include_str!("../manifest.json");

/// Embedded Pi TypeScript extension adapter.
pub const PI_ADAPTER_SRC: &str = include_str!("../adapters/agent-guard.ts");

/// Embedded OpenCode 2.x JavaScript plugin adapter.
pub const OPENCODE_ADAPTER_SRC: &str = include_str!("../adapters/agent-guard.opencode.js");

/// Marker lines used to delimit managed TOML blocks (e.g. Kimi `config.toml`).
pub const TOML_BEGIN: &str = "# >>> agent-guard >>>";
pub const TOML_END: &str = "# <<< agent-guard <<<";

type R<T> = Result<T, String>;

/// Options controlling how hook commands and adapters are rendered.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RenderOptions {
    /// Override the `agent-guard` binary path/command (default from manifest: `"agent-guard"`).
    pub command: Option<String>,
    /// Optional `--config <path>` flag injected into rendered hook commands and adapters.
    pub config: Option<String>,
}

/// Summary metadata for a supported provider in `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderInfo {
    pub name: String,
    pub flavour: String,
    pub format: String,
    pub config_path: String,
}

fn read_capped_json(path: &Path) -> R<Value> {
    let file = std::fs::File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if let Ok(meta) = file.metadata()
        && meta.len() > MAX_MANIFEST_BYTES
    {
        return Err(format!(
            "{}: exceeds maximum size of {MAX_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    let mut buf = Vec::new();
    file.take(MAX_MANIFEST_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if buf.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(format!(
            "{}: exceeds maximum size of {MAX_MANIFEST_BYTES} bytes",
            path.display()
        ));
    }
    let text =
        String::from_utf8(buf).map_err(|e| format!("{}: invalid UTF-8: {e}", path.display()))?;
    serde_json::from_str(&text).map_err(|e| format!("{}: {e}", path.display()))
}

/// Resolve overlay paths from `$AGENT_GUARD_MANIFEST_OVERLAYS` (colon-separated on Unix).
pub fn resolve_env_manifest_overlays() -> Vec<PathBuf> {
    let Some(raw) = std::env::var_os(ENV_MANIFEST_OVERLAYS) else {
        return Vec::new();
    };
    if raw.is_empty() {
        return Vec::new();
    }
    std::env::split_paths(&raw)
        .filter(|p| !p.as_os_str().is_empty())
        .collect()
}

/// Load a manifest from `path`, or parse the embedded default manifest when `path` is `None`.
pub fn load_manifest(path: Option<&Path>) -> R<Value> {
    match path {
        Some(p) => read_capped_json(p),
        None => serde_json::from_str(DEFAULT_MANIFEST_JSON)
            .map_err(|e| format!("embedded manifest.json: {e}")),
    }
}

/// Split a regex alternation string on top-level `|` characters (ignoring `|` inside
/// character classes or parentheses).
fn split_top_level_pipe(expr: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut paren_depth = 0usize;
    let mut in_class = false;
    let mut escaped = false;
    let mut start = 0usize;
    for (idx, ch) in expr.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '(' if !in_class => paren_depth += 1,
            ')' if !in_class && paren_depth > 0 => paren_depth -= 1,
            '|' if !in_class && paren_depth == 0 => {
                parts.push(&expr[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    parts.push(&expr[start..]);
    parts
}

/// Merge two `|`-delimited matcher patterns deterministically without duplicate alternatives.
fn merge_pipe_matcher(existing: &str, extra: &str) -> String {
    if existing.is_empty() {
        return extra.to_string();
    }
    if extra.is_empty() {
        return existing.to_string();
    }
    if existing == "*" || extra == "*" {
        return "*".to_string();
    }
    let mut out: Vec<&str> = Vec::new();
    for part in split_top_level_pipe(existing)
        .into_iter()
        .chain(split_top_level_pipe(extra))
    {
        if !part.is_empty() && !out.contains(&part) {
            out.push(part);
        }
    }
    out.join("|")
}

fn merge_string_array_dedup(target: &mut Vec<Value>, extra: &[Value], field: &str) -> R<()> {
    for item in extra {
        let Some(s) = item.as_str() else {
            return Err(format!("overlay field '{field}' must contain only strings"));
        };
        if s.trim().is_empty() {
            return Err(format!(
                "overlay field '{field}' must not contain empty strings"
            ));
        }
        if !target.iter().any(|v| v.as_str() == Some(s)) {
            target.push(Value::String(s.to_string()));
        }
    }
    Ok(())
}

fn merge_provider_overlay(
    base_spec: &mut Map<String, Value>,
    overlay_spec: &Map<String, Value>,
    provider_name: &str,
) -> R<()> {
    for (key, val) in overlay_spec {
        match key.as_str() {
            "events" => {
                let Some(ov_events) = val.as_object() else {
                    return Err(format!(
                        "overlay provider '{provider_name}.events' must be an object"
                    ));
                };
                let base_events = base_spec
                    .entry("events".to_string())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or_else(|| {
                        format!("base provider '{provider_name}.events' is not an object")
                    })?;
                for (event_name, groups_val) in ov_events {
                    let Some(ov_groups) = groups_val.as_array() else {
                        return Err(format!(
                            "overlay provider '{provider_name}.events.{event_name}' must be an array"
                        ));
                    };
                    let base_groups = base_events
                        .entry(event_name.clone())
                        .or_insert_with(|| Value::Array(Vec::new()))
                        .as_array_mut()
                        .ok_or_else(|| {
                            format!("base provider '{provider_name}.events.{event_name}' is not an array")
                        })?;
                    for group in ov_groups {
                        let Some(group_obj) = group.as_object() else {
                            return Err(format!(
                                "overlay provider '{provider_name}.events.{event_name}' entries must be objects"
                            ));
                        };
                        let cat = group_obj
                            .get("category")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        let flags = group_obj.get("flags").and_then(Value::as_str);
                        if !cat.is_empty()
                            && let Some(existing) = base_groups.iter_mut().find(|g| {
                                g.get("category").and_then(Value::as_str) == Some(cat)
                                    && g.get("flags").and_then(Value::as_str) == flags
                            })
                        {
                            if let (Some(ex_obj), Some(extra_matcher)) = (
                                existing.as_object_mut(),
                                group_obj.get("matcher").and_then(Value::as_str),
                            ) {
                                let cur_matcher =
                                    ex_obj.get("matcher").and_then(Value::as_str).unwrap_or("");
                                let merged = merge_pipe_matcher(cur_matcher, extra_matcher);
                                ex_obj.insert("matcher".into(), Value::String(merged));
                                if let Some(timeout) = group_obj.get("timeout") {
                                    ex_obj.insert("timeout".into(), timeout.clone());
                                }
                            }
                        } else if !base_groups.contains(group) {
                            base_groups.push(group.clone());
                        }
                    }
                }
            }
            "combined" => {
                let Some(ov_comb) = val.as_object() else {
                    return Err(format!(
                        "overlay provider '{provider_name}.combined' must be an object"
                    ));
                };
                let base_comb = base_spec
                    .entry("combined".to_string())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or_else(|| {
                        format!("base provider '{provider_name}.combined' is not an object")
                    })?;
                for (cat, m_val) in ov_comb {
                    let Some(extra_matcher) = m_val.as_str() else {
                        return Err(format!(
                            "overlay provider '{provider_name}.combined.{cat}' must be a string"
                        ));
                    };
                    if let Some(existing) = base_comb.get(cat).and_then(Value::as_str) {
                        let merged = merge_pipe_matcher(existing, extra_matcher);
                        base_comb.insert(cat.clone(), Value::String(merged));
                    } else {
                        base_comb.insert(cat.clone(), Value::String(extra_matcher.to_string()));
                    }
                }
            }
            "na" => {
                let Some(ov_na) = val.as_object() else {
                    return Err(format!(
                        "overlay provider '{provider_name}.na' must be an object"
                    ));
                };
                let base_na = base_spec
                    .entry("na".to_string())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or_else(|| {
                        format!("base provider '{provider_name}.na' is not an object")
                    })?;
                for (cat, reason) in ov_na {
                    base_na.insert(cat.clone(), reason.clone());
                }
            }
            "post" | "after" | "session_end" | "stop" => {
                if let (Some(base_sub), Some(ov_sub)) = (
                    base_spec.get_mut(key).and_then(Value::as_object_mut),
                    val.as_object(),
                ) {
                    for (sub_k, sub_v) in ov_sub {
                        if sub_k == "matcher"
                            && let (Some(cur), Some(extra)) = (
                                base_sub.get("matcher").and_then(Value::as_str),
                                sub_v.as_str(),
                            )
                        {
                            let merged = merge_pipe_matcher(cur, extra);
                            base_sub.insert("matcher".into(), Value::String(merged));
                        } else if sub_k == "events"
                            && let (Some(cur_arr), Some(extra_arr)) = (
                                base_sub.get_mut("events").and_then(Value::as_array_mut),
                                sub_v.as_array(),
                            )
                        {
                            merge_string_array_dedup(
                                cur_arr,
                                extra_arr,
                                &format!("{provider_name}.{key}.events"),
                            )?;
                        } else {
                            base_sub.insert(sub_k.clone(), sub_v.clone());
                        }
                    }
                } else {
                    base_spec.insert(key.clone(), val.clone());
                }
            }
            _ => {
                base_spec.insert(key.clone(), val.clone());
            }
        }
    }
    Ok(())
}

/// Merge a single JSON overlay object deterministically into `base`.
pub fn merge_manifest_overlay(base: &mut Value, overlay: &Value) -> R<()> {
    let Some(base_obj) = base.as_object_mut() else {
        return Err("base manifest must be a JSON object".into());
    };
    let Some(ov_obj) = overlay.as_object() else {
        return Err("manifest overlay must be a JSON object".into());
    };

    for (key, val) in ov_obj {
        match key.as_str() {
            "_doc" => {
                if !val.is_string() {
                    return Err("overlay field '_doc' must be a string".into());
                }
            }
            "version" => {
                if val.as_u64() != Some(1) {
                    return Err(format!("unsupported manifest overlay version: {val}"));
                }
            }
            "command" => {
                let Some(cmd) = val.as_str() else {
                    return Err("overlay field 'command' must be a string".into());
                };
                if cmd.trim().is_empty() {
                    return Err("overlay field 'command' must not be empty".into());
                }
                base_obj.insert("command".into(), Value::String(cmd.to_string()));
            }
            "required_categories" => {
                let Some(extra) = val.as_array() else {
                    return Err("overlay field 'required_categories' must be an array".into());
                };
                let target = base_obj
                    .entry("required_categories".to_string())
                    .or_insert_with(|| Value::Array(Vec::new()))
                    .as_array_mut()
                    .ok_or("base manifest 'required_categories' is not an array")?;
                merge_string_array_dedup(target, extra, "required_categories")?;
            }
            "categories" | "shared" | "aliases" => {
                let Some(ov_map) = val.as_object() else {
                    return Err(format!("overlay field '{key}' must be an object"));
                };
                let target = base_obj
                    .entry(key.clone())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or_else(|| format!("base manifest '{key}' is not an object"))?;
                for (k, v) in ov_map {
                    if !v.is_string() {
                        return Err(format!("overlay field '{key}.{k}' must be a string"));
                    }
                    target.insert(k.clone(), v.clone());
                }
            }
            "providers" => {
                let Some(ov_providers) = val.as_object() else {
                    return Err("overlay field 'providers' must be an object".into());
                };
                let base_providers = base_obj
                    .entry("providers".to_string())
                    .or_insert_with(|| json!({}))
                    .as_object_mut()
                    .ok_or("base manifest 'providers' is not an object")?;
                for (prov_name, prov_val) in ov_providers {
                    let Some(ov_spec) = prov_val.as_object() else {
                        return Err(format!(
                            "overlay provider '{prov_name}' must be a JSON object"
                        ));
                    };
                    if let Some(existing) = base_providers
                        .get_mut(prov_name)
                        .and_then(Value::as_object_mut)
                    {
                        merge_provider_overlay(existing, ov_spec, prov_name)?;
                    } else {
                        base_providers.insert(prov_name.clone(), Value::Object(ov_spec.clone()));
                    }
                }
            }
            other => {
                return Err(format!("unknown manifest overlay field '{other}'"));
            }
        }
    }
    Ok(())
}

/// Load a base manifest and merge `overlays` in deterministic order.
pub fn load_manifest_with_overlays(base_path: Option<&Path>, overlays: &[PathBuf]) -> R<Value> {
    if overlays.len() > MAX_MANIFEST_OVERLAYS {
        return Err(format!(
            "manifest overlay limit exceeded: {} specified (maximum {MAX_MANIFEST_OVERLAYS})",
            overlays.len()
        ));
    }
    let mut base = load_manifest(base_path)?;
    for overlay_path in overlays {
        let overlay = read_capped_json(overlay_path)?;
        merge_manifest_overlay(&mut base, &overlay)
            .map_err(|e| format!("manifest overlay '{}': {e}", overlay_path.display()))?;
    }
    Ok(base)
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn miss(k: &str) -> String {
    format!("missing required manifest field '{k}'")
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(String::from))
                .collect()
        })
        .unwrap_or_default()
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::String(x)) => !x.is_empty(),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0) != 0.0,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Validate and POSIX-quote a single shell argument when necessary.
pub fn shell_quote(arg: &str) -> R<String> {
    if arg.is_empty() {
        return Err("command or config value must not be empty".into());
    }
    if arg.chars().any(|c| c.is_control()) {
        return Err("command or config value must not contain control characters".into());
    }
    if arg
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '/' | ':' | '-'))
    {
        return Ok(arg.to_string());
    }
    let escaped = arg.replace('\'', "'\\''");
    Ok(format!("'{escaped}'"))
}

fn substitute_shared(text: &str, m: &Value) -> R<String> {
    let mut err = None;
    let out = Re::new(r"@(\w+)@")
        .sub(text, |c| {
            let key = c.s(1);
            match m.get("shared").and_then(|sh| sh.get(&key)) {
                Some(Value::String(v)) => v.clone(),
                _ => {
                    err = Some(format!("unknown shared matcher placeholder '@{key}@'"));
                    String::new()
                }
            }
        })
        .map_err(|e| format!("regex error: {e}"))?;
    err.map_or(Ok(out), Err)
}

/// Resolve a provider name or alias to its canonical provider key in `manifest.json`.
pub fn canonical_provider(m: &Value, name: &str) -> R<String> {
    let resolved = m
        .get("aliases")
        .and_then(|a| a.get(name))
        .and_then(Value::as_str)
        .unwrap_or(name)
        .to_string();
    let Some(providers) = m.get("providers").and_then(Value::as_object) else {
        return Err(miss("providers"));
    };
    if !providers.contains_key(&resolved) {
        let mut names: Vec<&str> = providers.keys().map(String::as_str).collect();
        names.sort_unstable();
        return Err(format!(
            "unknown provider '{name}' (choose from {})",
            names.join(", ")
        ));
    }
    Ok(resolved)
}

fn provider_spec<'a>(m: &'a Value, name: &str) -> R<&'a Value> {
    let canon = canonical_provider(m, name)?;
    Ok(&m["providers"][canon.as_str()])
}

/// Return sorted metadata for all providers declared in `manifest.json`.
pub fn list_providers(m: &Value) -> Vec<ProviderInfo> {
    let Some(providers) = m.get("providers").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out: Vec<ProviderInfo> = providers
        .iter()
        .map(|(name, spec)| ProviderInfo {
            name: name.clone(),
            flavour: s(spec, "flavour").to_string(),
            format: s(spec, "format").to_string(),
            config_path: s(spec, "config_path").to_string(),
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Resolve the configured `agent-guard` binary string (unquoted).
pub fn configured_binary(m: &Value, opts: &RenderOptions) -> String {
    opts.command
        .as_deref()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| {
            let cmd = s(m, "command");
            if cmd.is_empty() { "agent-guard" } else { cmd }
        })
        .to_string()
}

/// Build the full shell command string for invoking `agent-guard` in a hook entry.
pub fn guard_command(m: &Value, opts: &RenderOptions, flavour: Option<&str>) -> R<String> {
    let bin = configured_binary(m, opts);
    let mut cmd = shell_quote(&bin)?;
    if let Some(cfg) = opts.config.as_deref() {
        cmd.push_str(" --config ");
        cmd.push_str(&shell_quote(cfg)?);
    }
    if let Some(f) = flavour
        && !f.is_empty()
        && f != "claude"
    {
        cmd.push_str(" --flavour ");
        cmd.push_str(f);
    }
    Ok(cmd)
}

/// Build a lifecycle subcommand invocation (e.g. `agent-guard session-end`).
pub fn subcommand_line(m: &Value, opts: &RenderOptions, sub: &str) -> R<String> {
    let bin = configured_binary(m, opts);
    let quoted_bin = shell_quote(&bin)?;
    Ok(format!("{quoted_bin} {sub}"))
}

fn provider_categories(m: &Value, name: &str) -> R<BTreeSet<String>> {
    let p = provider_spec(m, name)?;
    if truthy(p.get("all")) {
        return Ok(strs(&m["required_categories"]).into_iter().collect());
    }
    if let Some(c) = p.get("combined").and_then(Value::as_object) {
        return Ok(c.keys().cloned().collect());
    }
    let mut out = BTreeSet::new();
    if let Some(ev) = p.get("events").and_then(Value::as_object) {
        for groups in ev.values() {
            for g in groups.as_array().into_iter().flatten() {
                let cat = s(g, "category");
                if !cat.is_empty() {
                    out.insert(cat.to_string());
                }
            }
        }
    }
    Ok(out)
}

fn category_gaps(m: &Value, name: &str) -> R<Vec<String>> {
    let p = provider_spec(m, name)?;
    let have = provider_categories(m, name)?;
    let na: BTreeSet<String> = p
        .get("na")
        .and_then(Value::as_object)
        .map(|o| o.keys().cloned().collect())
        .unwrap_or_default();
    let mut out: Vec<String> = strs(&m["required_categories"])
        .into_iter()
        .filter(|c| !have.contains(c) && !na.contains(c))
        .collect();
    out.sort();
    out.dedup();
    Ok(out)
}

fn post_hint<'a>(m: &'a Value, name: &str) -> R<Option<&'a Value>> {
    let p = provider_spec(m, name)?;
    Ok(p.get("post").filter(|v| v.is_object()))
}

fn hint_events(m: &Value, name: &str) -> R<Vec<String>> {
    let p = provider_spec(m, name)?;
    let fmt = s(p, "format");
    if fmt == "claude-json" || fmt == "codex-json" {
        let mut v: Vec<String> = p["events"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(e, gs)| {
                e.starts_with("PostTool")
                    && gs
                        .as_array()
                        .into_iter()
                        .flatten()
                        .any(|g| g.get("flags").and_then(Value::as_str) == Some("--hint-only"))
            })
            .map(|(e, _)| e.clone())
            .collect();
        v.sort();
        return Ok(v);
    }
    if fmt == "gemini-json" {
        return Ok(vec![s(&p["after"], "event").to_string()]);
    }
    if let Some(post) = post_hint(m, name)? {
        let ev = strs(post.get("events").unwrap_or(&Value::Null));
        return Ok(if ev.is_empty() {
            vec!["PostToolUse".into()]
        } else {
            ev
        });
    }
    Ok(Vec::new())
}

fn combined_matcher(m: &Value, name: &str) -> R<String> {
    let p = provider_spec(m, name)?;
    let mut parts = Vec::new();
    for c in strs(&m["required_categories"]) {
        if let Some(t) = p["combined"].get(&c).and_then(Value::as_str) {
            parts.push(substitute_shared(t, m)?);
        }
    }
    let body = parts.join("|");
    Ok(
        match p
            .get("wrap")
            .and_then(Value::as_str)
            .filter(|w| !w.is_empty())
        {
            Some(w) => w.replacen("%s", &body, 1),
            None => body,
        },
    )
}

/// Render Claude Code `hooks` object groups.
pub fn claude_groups(m: &Value, opts: &RenderOptions, name: &str) -> R<Value> {
    let p = provider_spec(m, name)?;
    let cmd = guard_command(m, opts, p.get("flavour").and_then(Value::as_str))?;
    let mut out = Map::new();
    for (event, groups) in p["events"].as_object().ok_or_else(|| miss("events"))? {
        let mut gs = Vec::new();
        for g in groups.as_array().into_iter().flatten() {
            let c = if truthy(g.get("flags")) {
                format!("{cmd} {}", s(g, "flags"))
            } else {
                cmd.clone()
            };
            let timeout = g.get("timeout").ok_or_else(|| miss("timeout"))?;
            gs.push(json!({
                "matcher": substitute_shared(s(g, "matcher"), m)?,
                "hooks": [{"type": "command", "command": c, "timeout": timeout}]
            }));
        }
        out.insert(event.clone(), Value::Array(gs));
    }
    if let Some(end) = p.get("session_end").filter(|e| truthy(Some(e))) {
        let sub = end
            .get("subcommand")
            .and_then(Value::as_str)
            .ok_or_else(|| miss("session_end.subcommand"))?;
        let end_cmd = subcommand_line(m, opts, sub)?;
        let timeout = end
            .get("timeout")
            .ok_or_else(|| miss("session_end.timeout"))?;
        out.insert(
            "SessionEnd".into(),
            json!([{
                "matcher": "*",
                "hooks": [{"type": "command", "command": end_cmd, "timeout": timeout}]
            }]),
        );
    }
    Ok(Value::Object(out))
}

/// Render Codex CLI groups for a given event (`PreToolUse`, `PostToolUse`).
pub fn codex_groups(m: &Value, opts: &RenderOptions, event: &str) -> R<Value> {
    let p = provider_spec(m, "codex")?;
    let cmd = guard_command(m, opts, p.get("flavour").and_then(Value::as_str))?;
    let mut gs = Vec::new();
    for g in p["events"]
        .get(event)
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let c = if truthy(g.get("flags")) {
            format!("{cmd} {}", s(g, "flags"))
        } else {
            cmd.clone()
        };
        gs.push(json!({
            "matcher": substitute_shared(s(g, "matcher"), m)?,
            "hooks": [{"type": "command", "command": c}]
        }));
    }
    Ok(Value::Array(gs))
}

/// Render Codex CLI `Stop` command string.
pub fn codex_stop_command(m: &Value, opts: &RenderOptions) -> R<String> {
    let p = provider_spec(m, "codex")?;
    let sub = p["stop"]
        .get("subcommand")
        .and_then(Value::as_str)
        .ok_or_else(|| miss("stop.subcommand"))?;
    subcommand_line(m, opts, sub)
}

/// Render a provider's structured JSON configuration fragment.
pub fn render_json(m: &Value, name: &str, opts: &RenderOptions) -> R<Value> {
    let canon = canonical_provider(m, name)?;
    let p = &m["providers"][canon.as_str()];
    let fmt = s(p, "format");
    let timeout = p.get("timeout").cloned().unwrap_or(Value::Null);

    match fmt {
        "claude-json" => Ok(json!({"hooks": claude_groups(m, opts, &canon)?})),
        "codex-json" => {
            let stop_cmd = codex_stop_command(m, opts)?;
            Ok(json!({
                "hooks": {
                    "PreToolUse": codex_groups(m, opts, "PreToolUse")?,
                    "PostToolUse": codex_groups(m, opts, "PostToolUse")?,
                    "Stop": [{"hooks": [{"type": "command", "command": stop_cmd}]}]
                }
            }))
        }
        "grok-json" | "kimi-toml" | "crush-json" | "gemini-json" => {
            let fcmd = guard_command(m, opts, p.get("flavour").and_then(Value::as_str))?;
            let matcher = combined_matcher(m, &canon)?;
            let post = post_hint(m, &canon)?;
            match fmt {
                "grok-json" => {
                    let mut hooks = Map::new();
                    hooks.insert(
                        "PreToolUse".into(),
                        json!([{
                            "matcher": matcher,
                            "hooks": [{"type": "command", "command": fcmd, "timeout": timeout}]
                        }]),
                    );
                    let po = post.ok_or_else(|| miss("post"))?;
                    for ev in strs(&po["events"]) {
                        hooks.insert(
                            ev,
                            json!([{
                                "matcher": po["matcher"],
                                "hooks": [{"type": "command", "command": format!("{fcmd} {}", s(po, "flags")), "timeout": timeout}]
                            }]),
                        );
                    }
                    Ok(json!({"hooks": hooks}))
                }
                "gemini-json" => {
                    let after = &p["after"];
                    let mut hooks = Map::new();
                    hooks.insert(
                        "BeforeTool".into(),
                        json!([{
                            "matcher": matcher,
                            "hooks": [{"name": "agent-guard", "type": "command", "command": fcmd, "timeout": p["timeout_ms"]}]
                        }]),
                    );
                    hooks.insert(
                        s(after, "event").to_string(),
                        json!([{
                            "matcher": after["matcher"],
                            "hooks": [{"name": "agent-guard", "type": "command", "command": format!("{fcmd} {}", s(after, "flags")), "timeout": after["timeout_ms"]}]
                        }]),
                    );
                    Ok(json!({"hooks": hooks}))
                }
                "crush-json" => {
                    let po = post.ok_or_else(|| miss("post"))?;
                    let mut pm = Map::new();
                    for ev in strs(&po["events"]) {
                        pm.insert(
                            ev,
                            json!({
                                "matcher": po["matcher"],
                                "command": format!("{fcmd} {}", s(po, "flags")),
                                "timeout": timeout
                            }),
                        );
                    }
                    Ok(json!({
                        "matcher": matcher,
                        "command": fcmd,
                        "timeout": timeout,
                        "post": pm
                    }))
                }
                "kimi-toml" => Ok(json!({
                    "event": "PreToolUse",
                    "matcher": matcher,
                    "command": fcmd,
                    "timeout": timeout
                })),
                _ => unreachable!(),
            }
        }
        "agy-json" => {
            let fcmd = guard_command(m, opts, p.get("flavour").and_then(Value::as_str))?;
            let post = post_hint(m, &canon)?.ok_or_else(|| miss("post"))?;
            let mut o = Map::new();
            o.insert(
                s(p, "hook_name").to_string(),
                json!({
                    "PreToolUse": [{
                        "matcher": "*",
                        "hooks": [{"type": "command", "command": fcmd, "timeout": timeout}]
                    }],
                    "PostToolUse": [{
                        "matcher": post["matcher"],
                        "hooks": [{"type": "command", "command": format!("{fcmd} {}", s(post, "flags")), "timeout": timeout}]
                    }]
                }),
            );
            Ok(Value::Object(o))
        }
        "plugin" => Ok(json!({
            "plugin": p["plugin"],
            "flavour": p["flavour"]
        })),
        _ => Err(format!("unknown provider format '{fmt}'")),
    }
}

/// Render Kimi's managed `[[hooks]]` TOML block with safe TOML string escaping.
pub fn render_kimi_toml(m: &Value, opts: &RenderOptions) -> R<String> {
    let h = render_json(m, "kimi", opts)?;
    let event = h["event"].as_str().ok_or_else(|| miss("event"))?;
    let matcher = h["matcher"].as_str().ok_or_else(|| miss("matcher"))?;
    let command = h["command"].as_str().ok_or_else(|| miss("command"))?;
    let timeout = h["timeout"].as_i64().ok_or_else(|| miss("timeout"))?;
    let q = |v: &str| toml::Value::String(v.to_string()).to_string();
    Ok(format!(
        "{TOML_BEGIN}\n[[hooks]]\nevent = {}\nmatcher = {}\ncommand = {}\ntimeout = {timeout}\n{TOML_END}\n",
        q(event),
        q(matcher),
        q(command)
    ))
}

/// Render a plugin adapter source (`pi` TS or `opencode` JS), parameterised with `--command` / `--config`.
pub fn render_adapter(m: &Value, name: &str, opts: &RenderOptions) -> R<String> {
    let canon = canonical_provider(m, name)?;
    let template = match canon.as_str() {
        "pi" => PI_ADAPTER_SRC,
        "opencode" => OPENCODE_ADAPTER_SRC,
        _ => {
            return Err(format!(
                "provider '{canon}' does not use an embedded adapter"
            ));
        }
    };
    let bin = configured_binary(m, opts);
    if bin.chars().any(|c| c.is_control()) {
        return Err("command value must not contain control characters".into());
    }
    let cfg = opts.config.as_deref().unwrap_or("");
    if cfg.chars().any(|c| c.is_control()) {
        return Err("config value must not contain control characters".into());
    }
    let bin_lit = serde_json::to_string(&bin).map_err(|e| e.to_string())?;
    let cfg_lit = serde_json::to_string(cfg).map_err(|e| e.to_string())?;
    let out = template
        .replacen(
            "const DEFAULT_GUARD_BIN = \"agent-guard\";",
            &format!("const DEFAULT_GUARD_BIN = {bin_lit};"),
            1,
        )
        .replacen(
            "const DEFAULT_GUARD_CONFIG = \"\";",
            &format!("const DEFAULT_GUARD_CONFIG = {cfg_lit};"),
            1,
        );
    Ok(out)
}

/// Render a provider's complete hook configuration text (JSON, TOML, TS, or JS).
pub fn render_text(m: &Value, name: &str, opts: &RenderOptions) -> R<String> {
    let canon = canonical_provider(m, name)?;
    let fmt = s(&m["providers"][canon.as_str()], "format");
    match fmt {
        "plugin" => render_adapter(m, &canon, opts),
        "kimi-toml" => render_kimi_toml(m, opts),
        _ => {
            let val = render_json(m, &canon, opts)?;
            let mut text = serde_json::to_string_pretty(&val).map_err(|e| e.to_string())?;
            text.push('\n');
            Ok(text)
        }
    }
}

fn has_shell_meta(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\0' | ';'
                    | '&'
                    | '|'
                    | '$'
                    | '`'
                    | '('
                    | ')'
                    | '<'
                    | '>'
                    | '\\'
                    | '\''
                    | '"'
                    | '*'
                    | '?'
                    | '['
                    | ']'
                    | '{'
                    | '}'
                    | '~'
                    | '#'
                    | '!'
            )
    })
}

fn validate_relative_path(path: &str) -> bool {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\0')
        || path.contains('\\')
        || path.chars().any(|c| c.is_control())
    {
        return false;
    }
    !path
        .split('/')
        .any(|seg| seg.is_empty() || seg == "." || seg == "..")
}

fn validate_flags_str(flags: &str) -> bool {
    if flags.trim().is_empty() || has_shell_meta(flags) {
        return false;
    }
    let mut count = 0usize;
    for tok in flags.split_ascii_whitespace() {
        if !tok.starts_with('-') || tok.contains("..") {
            return false;
        }
        count += 1;
    }
    count > 0
}

fn validate_subcommand_str(sub: &str) -> bool {
    if sub.trim().is_empty() || has_shell_meta(sub) {
        return false;
    }
    let mut tokens = sub.split_ascii_whitespace();
    let Some(first) = tokens.next() else {
        return false;
    };
    if first.starts_with('-')
        || first.contains('/')
        || first.contains("..")
        || !first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
    {
        return false;
    }
    for tok in tokens {
        if tok.contains("..") {
            return false;
        }
    }
    true
}

/// Validate manifest invariants: category coverage, regex validity, post-tool hints, aliases,
/// path safety, and shell metacharacter safety on flags/subcommands.
pub fn validate_manifest(m: &Value) -> Vec<String> {
    let mut problems = Vec::new();
    if let Some(cmd) = m.get("command").and_then(Value::as_str) {
        let is_abs = std::path::Path::new(cmd).is_absolute();
        let is_bare = !cmd.contains('/') && !cmd.contains('\\') && cmd != "." && cmd != "..";
        if cmd.trim().is_empty()
            || has_shell_meta(cmd)
            || cmd.chars().any(|c| c.is_whitespace())
            || cmd.split(['/', '\\']).any(|seg| seg == "..")
            || (!is_abs && !is_bare)
        {
            problems.push(format!("invalid manifest command '{cmd}'"));
        }
    }

    let Some(providers) = m.get("providers").and_then(Value::as_object) else {
        problems.push(miss("providers"));
        return problems;
    };
    let mut names: Vec<String> = providers.keys().cloned().collect();
    names.sort();
    let default_opts = RenderOptions::default();

    for name in &names {
        let p = &providers[name.as_str()];
        let cfg_path = s(p, "config_path");
        if !validate_relative_path(cfg_path) {
            problems.push(format!("{name}: invalid relative config_path '{cfg_path}'"));
        }
        let flavour = s(p, "flavour");
        if !flavour.is_empty() && Flavour::from_str(flavour).is_err() {
            problems.push(format!("{name}: invalid flavour '{flavour}'"));
        }
        if let Some(plugin_path) = p.get("plugin").and_then(Value::as_str)
            && !validate_relative_path(plugin_path)
        {
            problems.push(format!(
                "{name}: invalid relative plugin path '{plugin_path}'"
            ));
        }
        if let Some(events) = p.get("events").and_then(Value::as_object) {
            for (ev_name, groups) in events {
                for g in groups.as_array().into_iter().flatten() {
                    if let Some(flags) = g.get("flags").and_then(Value::as_str)
                        && !validate_flags_str(flags)
                    {
                        problems.push(format!(
                            "{name}: unsafe flags '{flags}' in event '{ev_name}'"
                        ));
                    }
                }
            }
        }
        if let Some(post) = p.get("post").and_then(Value::as_object)
            && let Some(flags) = post.get("flags").and_then(Value::as_str)
            && !validate_flags_str(flags)
        {
            problems.push(format!("{name}: unsafe post.flags '{flags}'"));
        }
        if let Some(after) = p.get("after").and_then(Value::as_object)
            && let Some(flags) = after.get("flags").and_then(Value::as_str)
            && !validate_flags_str(flags)
        {
            problems.push(format!("{name}: unsafe after.flags '{flags}'"));
        }
        if let Some(end) = p.get("session_end").and_then(Value::as_object)
            && let Some(sub) = end.get("subcommand").and_then(Value::as_str)
            && !validate_subcommand_str(sub)
        {
            problems.push(format!("{name}: unsafe session_end.subcommand '{sub}'"));
        }
        if let Some(stop) = p.get("stop").and_then(Value::as_object)
            && let Some(sub) = stop.get("subcommand").and_then(Value::as_str)
            && !validate_subcommand_str(sub)
        {
            problems.push(format!("{name}: unsafe stop.subcommand '{sub}'"));
        }
        for cat in category_gaps(m, name).unwrap_or_default() {
            problems.push(format!(
                "{name}: category '{cat}' is neither guarded nor listed under na"
            ));
        }
        match render_json(m, name, &default_opts) {
            Ok(data) => {
                let text = serde_json::to_string(&data).unwrap_or_default();
                for c in Re::new(r#""matcher":"([^"]*)""#)
                    .all_caps(&text)
                    .unwrap_or_default()
                {
                    let rx = c.s(1);
                    if rx != "*" {
                        let unescaped = serde_json::from_str::<String>(&format!("\"{rx}\""))
                            .unwrap_or(rx)
                            .replace("(?i)", "");
                        if fancy_regex::Regex::new(&unescaped).is_err() {
                            problems.push(format!("{name}: invalid regex {unescaped}"));
                        }
                    }
                }
            }
            Err(e) => problems.push(format!("{name}: {e}")),
        }
        if hint_events(m, name).unwrap_or_default().is_empty()
            && !p.get("post").is_some_and(Value::is_string)
            && !truthy(p.get("no_post_hint"))
        {
            problems.push(format!(
                "{name}: no post-tool hint wiring and no no_post_hint reason"
            ));
        }
    }

    if let Some(aliases) = m.get("aliases").and_then(Value::as_object) {
        for (alias, target) in aliases {
            if target.as_str().is_none_or(|t| !providers.contains_key(t)) {
                problems.push(format!(
                    "alias '{alias}' points at unknown provider '{}'",
                    target.as_str().unwrap_or("")
                ));
            }
        }
    }
    problems
}

fn split_flag<'a>(
    arg: &'a str,
    next: &mut impl Iterator<Item = &'a String>,
) -> R<(&'a str, Option<String>)> {
    if let Some((k, v)) = arg.split_once('=')
        && k.starts_with("--")
    {
        return Ok((k, Some(v.to_string())));
    }
    if matches!(
        arg,
        "--manifest" | "--manifest-overlay" | "--command" | "--config" | "--home" | "--only"
    ) {
        let Some(v) = next.next() else {
            return Err(format!("option {arg} requires a value"));
        };
        return Ok((arg, Some(v.clone())));
    }
    Ok((arg, None))
}

const HOOKGEN_HELP: &str = "\
agent-guard hookgen - generate and check provider hook configurations

USAGE:
    agent-guard hookgen providers [--manifest <PATH>] [--manifest-overlay <PATH>...]
    agent-guard hookgen render <PROVIDER> [--command <PATH>] [--config <PATH>] [--manifest <PATH>] [--manifest-overlay <PATH>...]
    agent-guard hookgen check [--home <DIR>] [--only <PROVIDERS>] [--command <PATH>] [--config <PATH>] [--manifest <PATH>] [--manifest-overlay <PATH>...]

ENVIRONMENT:
    AGENT_GUARD_MANIFEST_OVERLAYS   Colon-separated manifest overlay JSON files
";

fn load_and_validate_cli_manifest(
    manifest_path: Option<&Path>,
    cli_overlays: &[PathBuf],
) -> R<Value> {
    let mut overlays = resolve_env_manifest_overlays();
    overlays.extend(cli_overlays.iter().cloned());
    let m = load_manifest_with_overlays(manifest_path, &overlays)?;
    let problems = validate_manifest(&m);
    if !problems.is_empty() {
        return Err(format!("invalid manifest:\n  {}", problems.join("\n  ")));
    }
    Ok(m)
}

/// CLI entrypoint for `agent-guard hookgen`.
pub fn run_cli(argv: &[String]) -> i32 {
    let usage = |msg: &str| {
        eprintln!("agent-guard hookgen: {msg}\n\n{HOOKGEN_HELP}");
        2
    };
    let Some(subcmd) = argv.first().map(String::as_str) else {
        return usage("missing subcommand (providers, render, check)");
    };
    if matches!(subcmd, "-h" | "--help") {
        print!("{HOOKGEN_HELP}");
        return 0;
    }

    match subcmd {
        "providers" => {
            let mut manifest_path: Option<PathBuf> = None;
            let mut overlays: Vec<PathBuf> = Vec::new();
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if matches!(a.as_str(), "-h" | "--help") {
                    print!("{HOOKGEN_HELP}");
                    return 0;
                }
                match split_flag(a, &mut it) {
                    Ok(("--manifest", Some(v))) => manifest_path = Some(PathBuf::from(v)),
                    Ok(("--manifest-overlay", Some(v))) => overlays.push(PathBuf::from(v)),
                    Ok((other, _)) => return usage(&format!("unrecognized argument: {other}")),
                    Err(e) => return usage(&e),
                }
            }
            let m = match load_and_validate_cli_manifest(manifest_path.as_deref(), &overlays) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("agent-guard hookgen: {e}");
                    return 1;
                }
            };
            for info in list_providers(&m) {
                println!("{:<12} {:<10} {}", info.name, info.flavour, info.format);
            }
            0
        }
        "render" => {
            let mut provider: Option<String> = None;
            let mut manifest_path: Option<PathBuf> = None;
            let mut overlays: Vec<PathBuf> = Vec::new();
            let mut opts = RenderOptions::default();
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if matches!(a.as_str(), "-h" | "--help") {
                    print!("{HOOKGEN_HELP}");
                    return 0;
                }
                match split_flag(a, &mut it) {
                    Ok(("--manifest", Some(v))) => manifest_path = Some(PathBuf::from(v)),
                    Ok(("--manifest-overlay", Some(v))) => overlays.push(PathBuf::from(v)),
                    Ok(("--command", Some(v))) => opts.command = Some(v),
                    Ok(("--config", Some(v))) => opts.config = Some(v),
                    Ok((other, None)) if !other.starts_with('-') && provider.is_none() => {
                        provider = Some(other.to_string());
                    }
                    Ok((other, _)) => return usage(&format!("unrecognized argument: {other}")),
                    Err(e) => return usage(&e),
                }
            }
            let Some(provider) = provider else {
                return usage("missing required argument <PROVIDER>");
            };
            let m = match load_and_validate_cli_manifest(manifest_path.as_deref(), &overlays) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("agent-guard hookgen: {e}");
                    return 1;
                }
            };
            match render_text(&m, &provider, &opts) {
                Ok(text) => {
                    print!("{text}");
                    0
                }
                Err(e) => {
                    eprintln!("agent-guard hookgen: {e}");
                    1
                }
            }
        }
        "check" => {
            let mut manifest_path: Option<PathBuf> = None;
            let mut overlays: Vec<PathBuf> = Vec::new();
            let mut home: Option<String> = None;
            let mut only: Vec<String> = Vec::new();
            let mut opts = RenderOptions::default();
            let mut it = argv[1..].iter();
            while let Some(a) = it.next() {
                if matches!(a.as_str(), "-h" | "--help") {
                    print!("{HOOKGEN_HELP}");
                    return 0;
                }
                match split_flag(a, &mut it) {
                    Ok(("--manifest", Some(v))) => manifest_path = Some(PathBuf::from(v)),
                    Ok(("--manifest-overlay", Some(v))) => overlays.push(PathBuf::from(v)),
                    Ok(("--command", Some(v))) => opts.command = Some(v),
                    Ok(("--config", Some(v))) => opts.config = Some(v),
                    Ok(("--home", Some(v))) => home = Some(v),
                    Ok(("--only", Some(v))) => {
                        only = v
                            .split(',')
                            .map(|t| t.trim().to_string())
                            .filter(|t| !t.is_empty())
                            .collect();
                    }
                    Ok((other, _)) => return usage(&format!("unrecognized argument: {other}")),
                    Err(e) => return usage(&e),
                }
            }
            let m = match load_and_validate_cli_manifest(manifest_path.as_deref(), &overlays) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("agent-guard hookgen: {e}");
                    return 1;
                }
            };
            let home_dir = home.unwrap_or_else(apath::home);
            let inst_opts = install::InstallOptions {
                home: home_dir,
                dry_run: true,
                check: true,
                only,
                render: opts,
                manifest: manifest_path,
            };
            match install::run(&m, &inst_opts) {
                Ok(report) => {
                    for line in &report.lines {
                        println!("{line}");
                    }
                    if report.errors > 0 {
                        eprintln!("{} error(s) encountered", report.errors);
                        return 1;
                    }
                    if report.changed > 0 {
                        println!("{} item(s) out of date", report.changed);
                        return 1;
                    }
                    println!("all checked hooks up to date");
                    0
                }
                Err(e) => {
                    eprintln!("agent-guard hookgen: {e}");
                    1
                }
            }
        }
        other => usage(&format!(
            "unknown subcommand '{other}' (choose from providers, render, check)"
        )),
    }
}
