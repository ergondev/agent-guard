# Thin-Overlay Architecture Guide

Use `agent-guard` as a generic policy engine and keep organisation, team, or personal rules in a separate thin overlay. You do not need to fork `agent-guard` to add custom rules, dynamic checks, or extra provider matchers.

## Overview

A thin overlay combines three extension points:

1. **Layered policy packs (`policies.d/*.toml`)** for declarative rules and built-in guard configuration.
2. **External subprocess plugins (`[[plugins]]`)** for stateful or domain-specific checks that require custom logic.
3. **Manifest overlays (`--manifest-overlay <PATH>`)** for adding provider matchers or tool categories to `hookgen` and `install`.

```text
~/.config/agent-guard/
├── agent-guard.toml          # Base defaults and built-in guards
├── policies.d/
│   ├── 10-org.toml           # Organisation declarative rules + plugins
│   └── 20-personal.toml      # Personal overrides (additive only)
└── manifest-overlay.json     # Optional extra provider matchers
```

## 1. Layered Policy Packs

`agent-guard` loads and merges policy files in a fixed order:

1. Base config (`--config <PATH>`, or `~/.config/agent-guard/agent-guard.toml` if present).
2. `~/.config/agent-guard/policies.d/*.toml`, sorted lexicographically by filename.
3. Colon-separated directories in `$AGENT_GUARD_POLICY_DIRS`.
4. Repeatable `--policy-dir <DIR>` flags on the command line.
5. Optional repo-local `.agent-guard.toml` only when opted in via `--allow-repo-config` or `defaults.load_repo_config = true`.

### Monotonic Merge Guarantees

- **Built-in guards** merge additively: patterns and paths are unioned, and the strictest action (`deny` over `ask`) always wins. Once a trusted layer enables a guard, later layers cannot disable it or downgrade its action.
- **`on_unparseable`** uses the strictest setting across layers (`deny > ask > allow`).
- **Declarative `[[rules]]`** across all layers follow `deny > ask > allow` precedence. Rule IDs must be unique across all loaded layers.
- **Trusted `fast_allow`** entries in base or policy-pack layers skip declarative `[[rules]]`, while built-in guards and matching plugins still run.
- **Repo-local `.agent-guard.toml`** is treated as lower trust: it cannot disable built-in guards, weaken `on_unparseable`, add `fast_allow` entries, or define `[[plugins]]`.
- **Loader safety limits**: each policy file is capped at 1 MiB, up to 64 files are loaded across all directories, and symlinks escaping a policy or repository directory are rejected.

## 2. External Subprocess Policy Plugins

When a check needs external state, custom parsing, or integration with an internal CLI, declare an external plugin in a trusted policy file (base config or policy pack):

```toml
[[plugins]]
id = "custom-policy"
command = "/usr/local/bin/my-policy-plugin"
args = ["--strict"]
events = ["PreToolUse"]
tools = ["Bash", "Write", "Edit"]
timeout_ms = 2000
on_error = "ask"
```

### Configuration Rules

- **`command`** must be an absolute path (without `..` segments) or a bare executable name resolved on `PATH`. Relative paths such as `./plugin.sh` are rejected so hooks cannot execute binaries planted in an untrusted repository.
- Avoid passing relative script paths in `args` (for example, `command = "python3"` with `args = ["./policy.py"]`), because arguments resolve against the hook's working directory. Use absolute paths for script arguments.
- **`timeout_ms`** defaults to `5000` and is capped at `10000` (10 seconds). All matching plugins in one hook call also share a single 10-second wall-clock budget, staying below host hook timeouts.
- **`on_error`** controls fail-closed behaviour (`"deny"`, `"ask"`, or `"allow"`; default `"ask"`) on spawn failures, timeouts, non-zero exit codes, oversized stdout (> 256 KiB), or invalid JSON.
- Up to 16 plugins may be configured across all trusted layers.
- Repo-local `.agent-guard.toml` files can never define, modify, or disable `[[plugins]]`.

### Wire Protocol (v1)

`agent-guard` writes one JSON object to the plugin's stdin and reads one JSON object from stdout.

**Stdin payload:**

```json
{
  "protocol_version": 1,
  "event": "PreToolUse",
  "tool": "Bash",
  "input": { "command": "git push --force" },
  "cwd": "/workspace/project",
  "commands": [
    {
      "argv": ["git", "push", "--force"],
      "cwd": "/workspace/project",
      "raw": "git push --force",
      "redirections": []
    }
  ],
  "unparseable": false,
  "raw": {
    "hook_event_name": "PreToolUse",
    "tool_name": "Bash",
    "tool_input": { "command": "git push --force" },
    "cwd": "/workspace/project"
  }
}
```

The `raw` field carries the full hook payload so plugins can inspect lifecycle fields on `Stop`, `PostToolUse`, `PostToolUseFailure`, `SessionStart`, and `PreInvocation` events (such as `last_assistant_message`, `assistantOutput`, `transcript_path`, `tool_response`, `error`, `source`, or `conversationId`).

**Stdout response:**

```json
{
  "decision": "deny",
  "reason": "Force push blocked by custom policy",
  "context": "Optional additional context string"
}
```

Valid `decision` values are `"allow"`, `"deny"`, `"ask"`, `"context"`, `"block_stop"`, and `"rewrite"`:

- `"block_stop"` requires a non-empty `reason` and accepts an optional non-blank `gate_id` (max 128 characters, no control characters). Passing `gate_id` on any other decision is rejected.
- `"rewrite"` is only valid on `PreToolUse`, requires `updated_input` to be a JSON object, and accepts an optional `reason`. Passing `updated_input` on any other decision is rejected.
- Rewritten inputs are re-evaluated against all built-in guards and declarative `[[rules]]` (including unparseable shell checks); a `deny` or `ask` from re-evaluation overrides the rewrite.
- If multiple plugins return conflicting `rewrite` payloads (different `updated_input`), `agent-guard` escalates to `ask`.
- Under the `claude` flavour, `rewrite` emits `permissionDecision: "allow"` with `updatedInput` only after passing full guard and rule re-evaluation.
- Invalid combinations fail closed via the plugin's `on_error` policy. On `Stop` events, plugin error reasons are redacted so untrusted stderr cannot leak into Stop-hook output.
- Evaluation precedence is strictly `deny > block_stop > ask > rewrite > context > allow`.

### Stop Hooks and `--event`

- Provider aliases `"AfterAgent"`, `"after_agent_response"`, and `"turn.end"` normalise to `Stop`. `"PreInvocation"` is supported as a first-class event in `events = ["PreInvocation"]`.
- Pass `--event <EVENT>` (or `--event=<EVENT>`) to set a default event name when a harness omits or leaves blank `hook_event_name`, `hookEventName`, and `event` in stdin JSON. Unknown or empty `--event` values exit with code 2. Existing non-blank event fields are never overridden.
- Stop hooks accept up to 2 MiB on stdin (`MAX_STOP_STDIN_BYTES`); non-Stop hooks remain capped at 1 MiB (`MAX_STDIN_BYTES`) regardless of CLI flags.
- Output flavours `--flavour foundry-v1` (alias `stop-hook-v1`) emit `agent-foundry.stop-hook.v1` JSON (with `reason` capped at 8192 Unicode characters, and canonical allow JSON on empty, malformed, panic, or disabled paths), and `--flavour agy-stop` emits empty stdout on allow or `{"decision":"continue","reason":"..."}` on block. Both Stop-only flavours fail closed (exit 2) if invoked on a non-Stop event.
- On `Stop` events, `deny`, `ask`, and `block_stop` always emit blocking Stop output across every flavour.

### Execution and Cleanup Guarantees

- If a built-in guard or declarative rule already returned `deny`, `agent-guard` returns immediately without spawning plugins.
- On Unix, each plugin runs in its own process group. When a plugin times out or exits, `agent-guard` kills the entire process group and bounds stdout/stderr reads by the deadline so background descendants cannot hang the hook.
- See [`examples/plugin-example.sh`](../examples/plugin-example.sh) for a minimal POSIX shell implementation.

## 3. Manifest Overlays

Use `--manifest-overlay <PATH>` with `hookgen` and `install` to merge extra tool categories or provider matchers on top of the embedded [`manifest.json`](../manifest.json):

```bash
# Validate and render hooks with an overlay
agent-guard hookgen render claude \
  --config ~/.config/agent-guard/agent-guard.toml \
  --manifest-overlay ~/.config/agent-guard/manifest-overlay.json

# Check installed hooks for drift against the merged manifest
agent-guard hookgen check \
  --config ~/.config/agent-guard/agent-guard.toml \
  --manifest-overlay ~/.config/agent-guard/manifest-overlay.json

# Install hooks across providers using the merged manifest
agent-guard install \
  --config ~/.config/agent-guard/agent-guard.toml \
  --manifest-overlay ~/.config/agent-guard/manifest-overlay.json
```

See [`examples/manifest-overlay.json`](../examples/manifest-overlay.json) for a valid overlay example.

### Merge Rules

- Overlay files are additive: new categories and extra provider matchers are merged into the base manifest without removing base categories.
- The merged manifest passes full validation before rendering or installation, rejecting shell metacharacters, path traversal, and relative command paths.

## 4. Validating Your Overlay

Run these checks in CI for your overlay repository:

```bash
# 1. Validate merged policy packs and plugin definitions
agent-guard check \
  --config path/to/agent-guard.toml \
  --policy-dir path/to/policies.d

# 2. Replay your overlay's fixture suite
agent-guard test \
  --config path/to/agent-guard.toml \
  --policy-dir path/to/policies.d \
  --fixtures path/to/replay-fixtures.json

# 3. Verify rendered provider hooks stay in sync
agent-guard hookgen check \
  --config path/to/agent-guard.toml \
  --manifest-overlay path/to/manifest-overlay.json
```
