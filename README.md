# agent-guard

A fast, fail-closed policy-enforcement hook engine for coding agents.

`agent-guard` intercepts agent tool calls and lifecycle events before execution and evaluates them against declarative TOML rules and built-in safety guards.

## Features

- **Fail-closed shell parser**: Analyses pipelines, command lists, subshells, substitutions, heredocs, wrappers (`sudo`, `env`, `bash -c`, `xargs`, `find -exec`), and redirections. Commands that cannot be parsed safely are never silently allowed.
- **Declarative policy engine**: Configure rules in `agent-guard.toml` with priority ordering, regex and glob matchers, tool filters, and lifecycle event filters.
- **Built-in guards**: Protect against reading secret files (`secret_read`), writing to protected paths (`protected_paths`), and committing forbidden trailers (`git_commit_trailers`).
- **Multi-provider hook generation and installation**: Generate and safely install hook configurations from a single manifest for Claude Code, Codex CLI, Gemini CLI, Antigravity CLI, Grok CLI, Kimi CLI, Crush, OpenCode, and Pi.
- **Offline validation and replay testing**: Validate policy files with `agent-guard check` and verify behaviour against JSON fixtures with `agent-guard test`.

## Installation

### Build from source

Requires Rust (edition 2024, stable toolchain):

```bash
cargo install --git https://github.com/ergondev/agent-guard --tag v0.1.0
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

`agent-guard` supports four protocol output flavours via `--flavour <flavour>`:

| Flavour | Deny behaviour | Ask behaviour | Context / hint output |
| :--- | :--- | :--- | :--- |
| `claude` (default) | Exit 0 with `hookSpecificOutput.permissionDecision = "deny"` JSON | Exit 0 with `permissionDecision = "ask"` JSON | `hookSpecificOutput.additionalContext` JSON |
| `decision` | Exit 0 with `{"decision": "deny", "reason": ...}` JSON | Exit 0 with `{"decision": "ask", "reason": ...}` JSON | `{"additionalContext": ...}` JSON |
| `exit2` | Exit 2 with reason on stderr | Exit 2 with reason on stderr | Exit 0 (or JSON on `--hint-only`) |
| `exit2ask` | Exit 2 with reason on stderr | Exit 0 with `{"decision": "ask", "reason": ...}` JSON | Exit 0 (or JSON on `--hint-only`) |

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

### Built-in Guards (`[builtins]`)

1. **`[builtins.secret_read]`** (enabled by default): Blocks reading or referencing sensitive files (`.env`, `.env.*`, `*.pem`, `*.key`, `id_rsa`, `id_ed25519`, `.aws/credentials`, `.netrc`) via file tools or shell commands.
2. **`[builtins.protected_paths]`** (disabled until `paths` are configured): Blocks file writes, edits, and mutating shell commands targeting configured paths or globs.
3. **`[builtins.git_commit_trailers]`** (disabled until `forbidden_patterns` are configured): Blocks `git commit` invocations whose message contains matching trailer patterns (for example, `(?im)^Co-Authored-By:`).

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
- `events`: `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `SessionStart`, `Stop`
- `tools`: Tool names to match
- `command_head`: Base command names extracted from parsed shell segments
- `command_regex`, `path_globs`, `path_regex`, `content_regex`
- `action`: `"allow"`, `"deny"`, `"ask"`, or `"context"`
- `reason`: Message returned to the agent or user

## Fail-Closed Shell Parser Guarantees

- **Bounded input**: Stdin is capped at 1 MiB and invalid UTF-8 or malformed JSON fails closed rather than silently allowing a tool call.
- **Full command decomposition**: Splits compound commands (`&&`, `||`, `;`, `|`, `&`, newlines), inspects nested `$(...)` and backtick substitutions, strips wrapper commands (`sudo`, `env`, `nohup`, `timeout`, `command`, `exec`), and recurses into `sh -c` / `bash -c` strings.
- **Unparseable detection**: Unmatched quotes, deeply nested substitutions, unsupported shell constructs, or ambiguous quoting flag the command as unparseable and trigger `[defaults].on_unparseable`.
- **Symlink-safe installer**: `agent-guard install` rejects path traversal and refuses to overwrite symlinks or follow symlinks escaping the target home directory.

## Licence

MIT. See [LICENSE](LICENSE).
