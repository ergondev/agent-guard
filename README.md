<p align="center">
  <img src="./favicon.svg" alt="agent-guard icon" width="96" height="96" />
</p>

# agent-guard

A fast, fail-closed policy-enforcement hook engine for coding agents.

`agent-guard` intercepts agent tool calls and lifecycle events before execution and evaluates them against declarative TOML rules and built-in safety guards.

## Features

- **Fail-closed shell parser**: Analyses pipelines, command lists, subshells, substitutions, heredocs, wrappers (`sudo`, `env`, `bash -c`, `xargs`, `find -exec`), and redirections. Commands that cannot be parsed safely trigger `on_unparseable` (default: `"ask"`).
- **Declarative policy engine**: Configure rules in `agent-guard.toml` and layered policy packs (`policies.d/*.toml`, `$AGENT_GUARD_POLICY_DIRS`, `--policy-dir`) with priority ordering, regex and glob matchers, tool filters, and lifecycle event filters.
- **External subprocess plugins**: Delegate stateful or custom policy checks to external executables over a versioned JSON stdin/stdout protocol with hard deadlines and Unix process-group cleanup.
- **Built-in guards**: Protect against reading secret files (`secret_read`), writing to protected paths (`protected_paths`), and committing forbidden trailers (`git_commit_trailers`).
- **Multi-provider hook generation and installation**: Generate and safely install hook configurations from a single manifest (with optional `--manifest-overlay` merging) for Claude Code, Codex CLI, Gemini CLI, Antigravity CLI, Grok CLI, Kimi CLI, Crush, OpenCode, and Pi.
- **Structured decision/audit logging**: Optionally append secret-free `agent-guard.decision-event.v1` JSONL records via `--audit-log`, `$AGENT_GUARD_AUDIT_LOG`, or `[audit]` config without recording raw tool inputs or secrets.
- **Offline validation and replay testing**: Validate policy files with `agent-guard check` and verify behaviour against JSON fixtures with `agent-guard test`.

## Installation

### Build from source

Requires Rust (edition 2024, stable toolchain):

```bash
cargo install --git https://github.com/ergondev/agent-guard --tag v0.2.0
```

Or clone and build locally:

```bash
git clone https://github.com/ergondev/agent-guard.git
cd agent-guard
cargo build --release
```

The compiled binary is written to `target/release/agent-guard`.

## Quickstart

### 1. Validate a policy file

```bash
agent-guard check --config examples/agent-guard.toml
```

### 2. Replay a test suite

```bash
agent-guard test --config examples/agent-guard.toml --fixtures tests/fixtures/engine_replay.json
```

### 3. Inspect and render provider hooks

```bash
# List supported providers
agent-guard hookgen providers

# Preview rendered hook configuration for a provider
agent-guard hookgen render claude --config /path/to/agent-guard.toml

# Check installed hook configurations against the manifest
agent-guard hookgen check --config /path/to/agent-guard.toml
```

### 4. Install provider hooks

```bash
# Preview changes without modifying files
agent-guard install --dry-run --config /path/to/agent-guard.toml

# Install hooks for specific providers
agent-guard install --only claude,codex --config /path/to/agent-guard.toml
```

### 5. Run directly as a hook command

```bash
echo '{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"git push --force"}}' \
  | agent-guard --config examples/agent-guard.toml --flavour claude
```

Set `AGENT_GUARD_DISABLE=1` to bypass hook evaluation temporarily when debugging.

## Supported Providers and Hook Flavours

`agent-guard` supports six protocol output flavours via `--flavour <flavour>` (plus optional `--event <EVENT>` to supply a default event name when omitted from stdin JSON):

| Flavour | Deny / block behaviour | Ask behaviour | Context / hint output |
| :--- | :--- | :--- | :--- |
| `claude` (default) | Exit 0 with `hookSpecificOutput.permissionDecision = "deny"` JSON (`{"decision": "block", "reason": ...}` on `block_stop`) | Exit 0 with `permissionDecision = "ask"` JSON | `hookSpecificOutput.additionalContext` JSON |
| `decision` | Exit 0 with `{"decision": "deny", "reason": ...}` JSON | Exit 0 with `{"decision": "ask", "reason": ...}` JSON | `{"additionalContext": ...}` JSON |
| `exit2` | Exit 2 with reason on stderr | Exit 2 with reason on stderr | Exit 0 (or JSON on `--hint-only`) |
| `exit2ask` | Exit 2 with reason on stderr | Exit 0 with `{"decision": "ask", "reason": ...}` JSON | Exit 0 (or JSON on `--hint-only`) |
| `foundry-v1` (`stop-hook-v1`) | Exit 0 with `agent-foundry.stop-hook.v1` JSON (`"decision": "block"`, `gateId`, `reason`, `"severity": "enforce"`) | Treated as block in Stop-hook JSON | Exit 0 with `agent-foundry.stop-hook.v1` `"decision": "allow"` JSON |
| `agy-stop` | Exit 0 with `{"decision": "continue", "reason": ...}` JSON | Treated as continue in Stop-hook JSON | Exit 0 with empty stdout |

Provider wiring is defined in [`manifest.json`](manifest.json):

| Provider | Config path | Format | Flavour |
| :--- | :--- | :--- | :--- |
| `claude` | `.claude/settings.json` | `claude-json` | `claude` |
| `codex` | `.codex/hooks.json` | `codex-json` | `claude` |
| `gemini` | `.gemini/settings.json` | `gemini-json` | `exit2` |
| `antigravity` (`agy`) | `.gemini/config/hooks.json` | `agy-json` | `decision` |
| `grok` | `.grok/hooks/agent-guard.json` | `grok-json` | `exit2` |
| `kimi` (`kimi-code`) | `.kimi-code/config.toml` | `kimi-toml` | `exit2` |
| `crush` | `.config/crush/crush.json` | `crush-json` | `exit2` |
| `opencode` | `.config/opencode/plugins/agent-guard.js` | `plugin` | `exit2ask` |
| `pi` | `.pi/agent/extensions/agent-guard.ts` | `plugin` | `exit2ask` |

## Declarative Configuration (`agent-guard.toml`)

Configuration files use strict TOML deserialisation (`deny_unknown_fields`) and eagerly compile every regex and glob pattern at load time. See [`examples/agent-guard.toml`](examples/agent-guard.toml) for a complete example.

### `[defaults]` and `fast_allow`

```toml
version = 1

[defaults]
on_unparseable = "ask" # "deny", "ask", or "allow"
fast_allow_tools = ["Read", "Glob", "Grep"]
fast_allow_commands = ["git status", "git diff", "git log", "pwd"]
```

- `on_unparseable`: Decision emitted when the shell parser cannot safely parse a command (default: `"ask"`).
- `fast_allow_tools` and `fast_allow_commands`: Safe read-only tools and shell command prefixes that skip custom declarative `[[rules]]`. Built-in safety guards always run first and cannot be bypassed by `fast_allow`.
- `load_repo_config`: Optional boolean (default: `false`) to opt in to loading a repo-local `.agent-guard.toml` layer.

### Layered Policy Packs

`agent-guard` loads and merges policy layers in deterministic order:

1. Base config (`--config <PATH>`, or `~/.config/agent-guard/agent-guard.toml` if present).
2. Policy pack directories: `~/.config/agent-guard/policies.d/*.toml` (sorted lexicographically by filename), colon-separated directories in `$AGENT_GUARD_POLICY_DIRS`, and repeatable `--policy-dir <DIR>` flags.
3. Optional repo-local `.agent-guard.toml` only when explicitly opted in via `--allow-repo-config` or `defaults.load_repo_config = true`.

Built-in guards merge monotonically (union of patterns and strictest action wins). Lower-trust repo-local configs cannot disable built-in guards, weaken `on_unparseable`, add `fast_allow` entries, or define `[[plugins]]`. Matched rules across all layers follow `deny > ask > allow` precedence (trusted `fast_allow` entries skip declarative `[[rules]]` while built-in guards and matching plugins still run).

For full details on layered policy packs, external subprocess plugins (`[[plugins]]`), and manifest overlays (`--manifest-overlay`), see the [Thin-Overlay Architecture Guide](docs/thin-overlay.md).

### Structured Decision and Audit Events (`[audit]`)

Enable optional, secret-free JSONL decision logging (`agent-guard.decision-event.v1`) via `[audit]` in a trusted policy file, `$AGENT_GUARD_AUDIT_LOG`, or `--audit-log <PATH>`:

```toml
[audit]
path = "~/.local/state/agent-guard/decisions.jsonl"
include_allow = false # omit allow decisions; default is true
```

Audit events record decision metadata (`schema_version`, `timestamp_ms`, `event`, `tool`, `decision`, `source`, `guard`, `rule_id`, `plugin_id`, `gate_id`, `reason`, `unparseable`, `flavour`, `duration_ms`) — capturing the engine policy decision prior to flavour-specific wire formatting — and never include raw shell commands, tool inputs, parser details, built-in path details, or plugin stdout/stderr text. Repo-local `.agent-guard.toml` files cannot define `[audit]`. Symlink targets, symlinked ancestor directories, hard links, and non-regular files are rejected; newly created directories and log files use `0700`/`0600` permissions on Unix; and audit write failures (as well as invalid `$AGENT_GUARD_AUDIT_LOG` values) fail open after flushing the hook decision so logging issues never disrupt hook enforcement.

JSON Schema Draft 2020-12 definitions live in [`docs/schemas/agent-guard-decision-event-v1.schema.json`](docs/schemas/agent-guard-decision-event-v1.schema.json) and [`docs/schemas/agent-guard-plugin-v1.schema.json`](docs/schemas/agent-guard-plugin-v1.schema.json).

### Stdio MCP Server (`agent-guard mcp`)

Expose read-only policy introspection and dry-run evaluation to coding agents and orchestrators over newline-delimited JSON-RPC 2.0 stdio:

```sh
agent-guard mcp --config ~/.config/agent-guard/agent-guard.toml
```

Exposed MCP tools:
- `guard_check_policy`: validate the active layered policy configuration and report layer summaries, defaults, built-in guards, and rule/plugin counts.
- `guard_evaluate`: dry-run a tool call (`event`, `tool`, `input`, optional `cwd`, optional `skip_plugins`) against the policy engine without writing to the audit log. Host process environment fallback (`std::env::var` / `~` expansion) is disabled in MCP dry-runs so server environment variables are never exposed. External subprocess plugins are disabled by default unless the server is launched with `--allow-plugins` (skipped matching plugin IDs are reported in `skipped_plugins`, and matching plugins still disable `fast_allow` shortcuts to match live hook decisions). When `--allow-plugins` is enabled, plugins receive an empty `raw: {}` object, so plugins inspecting `raw` may differ from live hooks.
- `guard_explain`: inspect active rules (or a specific `rule_id`), built-in guards, and registered policy plugins.
- `guard_providers`: list supported providers from `manifest.json` (plus any startup `--manifest` / `--manifest-overlay` / `$AGENT_GUARD_MANIFEST_OVERLAYS`).

All policy and manifest paths are fixed at server startup; MCP tool calls never accept arbitrary filesystem paths to load.

### Built-in Guards (`[builtins]`)

1. **`[builtins.secret_read]`** (off until configured; default patterns include `.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `.netrc`): Blocks reading or referencing sensitive files via file tools or shell commands.
2. **`[builtins.protected_paths]`** (off until `paths` are configured): Blocks file writes, edits, and mutating shell commands targeting configured paths or globs.
3. **`[builtins.git_commit_trailers]`** (off until `forbidden_patterns` are configured): Blocks `git commit` invocations whose message contains matching trailer patterns (for example, `(?im)^Co-Authored-By:`).

Each built-in guard supports `enabled`, `action` (`"deny"` or `"ask"`), and an optional custom `reason`.

### Custom Rules (`[[rules]]`)

Rules are evaluated in descending `priority` order (ties follow file order):

```toml
[[rules]]
id = "deny-force-push"
description = "Block destructive git force pushes"
priority = 100
events = ["PreToolUse"]
tools = ["Bash", "run_shell_command"]
command_head = ["git"]
command_regex = "(?i)\\bpush\\b.*(?:--force|-f\\b)"
action = "deny"
reason = "Force pushing is forbidden by policy"
```

Supported rule fields:
- `id` (required), `description`, `priority` (default `0`)
- `events`: `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `SessionStart`, `PreInvocation`, `Stop` (also matches `AfterAgent`, `after_agent_response`, and `turn.end`)
- `tools`: Tool names to match
- `command_head`: Base command names extracted from parsed shell segments
- `command_regex`, `path_globs`, `path_regex`, `content_regex`
- `action`: `"allow"`, `"deny"`, `"ask"`, or `"context"`
- `reason`: Message returned to the agent or user

## Fail-Closed Shell Parser and Hook Protocol Guarantees

- **Bounded stdin and protocol handling**: Stdin is capped at 1 MiB for tool hooks and 2 MiB for Stop hooks (`MAX_STOP_STDIN_BYTES`). Oversized stdin or invalid UTF-8 exits with code 2. Empty stdin, malformed JSON payloads, and unexpected evaluator panics fail open (exit 0) in `src/protocol.rs` so broken harness payloads do not wedge an agent session.
- **Fail-closed shell parsing**: Unparseable shell commands inside valid JSON payloads never silently pass. They trigger `[defaults].on_unparseable` (default: `"ask"`).
- **Full command decomposition**: Splits compound commands (`&&`, `||`, `;`, `|`, `&`, newlines), inspects nested `$(...)` and backtick substitutions, strips wrapper commands (`sudo`, `env`, `nohup`, `timeout`, `command`, `exec`), and recurses into `sh -c` / `bash -c` strings.
- **Unparseable detection**: Unmatched quotes, deeply nested substitutions, unsupported shell constructs, or ambiguous quoting flag the command as unparseable and trigger `[defaults].on_unparseable`.
- **Symlink-safe loader and installer**: Policy pack loading rejects symlinks escaping policy or repository directories, and `agent-guard install` rejects path traversal and refuses to overwrite or follow escaping symlinks.

## Licence

MIT. See [LICENSE](LICENSE).
