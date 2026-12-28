# Changelog

All notable changes to `agent-guard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Structured, secret-free JSONL decision/audit event sink (`agent-guard.decision-event.v1`) configurable via `[audit]`, `$AGENT_GUARD_AUDIT_LOG`, or `--audit-log <PATH>`, with symlink/non-regular-file rejection and fail-open audit write handling.
- JSON Schema Draft 2020-12 contracts in `docs/schemas/agent-guard-decision-event-v1.schema.json` and `docs/schemas/agent-guard-plugin-v1.schema.json`.
- Zero-extra-dependency stdio MCP server subcommand (`agent-guard mcp`) exposing `guard_check_policy`, `guard_evaluate`, `guard_explain`, and `guard_providers` with bounded 1 MiB message framing and plugin execution disabled by default (`--allow-plugins` opt-in).

## [0.2.0] - 2026-12-28

### Added

- Layered policy pack loader (`policies.d/*.toml`, `$AGENT_GUARD_POLICY_DIRS`, `--policy-dir`, opt-in repo-local `.agent-guard.toml`) with monotonic guard merging and symlink/size/file-count safety limits.
- External subprocess policy plugin protocol (`[[plugins]]`, protocol v1) with shared wall-clock deadline enforcement, Unix process-group cleanup, and relative-command rejection.
- Manifest overlay merging (`--manifest-overlay`) for `hookgen` and `install`.
- Thin-overlay architecture guide (`docs/thin-overlay.md`) with example plugin and manifest overlay files.
- Event aliases (`AfterAgent`, `after_agent_response`, `turn.end` -> `Stop`) and first-class `PreInvocation` event support across `protocol`, `config`, and `plugin`.
- Validated `--event <EVENT>` / `--event=<EVENT>` CLI option to supply a default event name when omitted or blank in stdin JSON.
- Stop-hook output flavours `foundry-v1` (`stop-hook-v1`) emitting `agent-foundry.stop-hook.v1` JSON (8192-char reason cap and canonical allow JSON on fail-open/disabled paths) and `agy-stop` emitting empty stdout on allow or `{"decision":"continue","reason":"..."}` on block.
- 2 MiB stdin limit (`MAX_STOP_STDIN_BYTES`) for `Stop` events while preserving the 1 MiB limit (`MAX_STDIN_BYTES`) for non-Stop events.
- Additive plugin protocol v1 extensions: `raw` payload field, `block_stop` (with required `reason` and validated optional `gate_id`), and `rewrite` (with required JSON object `updated_input`, `PreToolUse`-only enforcement, full guard/rule re-evaluation, and conflicting-rewrite escalation to `ask`).

### Fixed

- Stop events now emit blocking Stop wire output for `deny`, `ask`, and `block_stop` across all output flavours (never emitting `hookEventName: "PreToolUse"`).
- Context output `hookEventName` now preserves `PreInvocation` and `Stop`.
- Plugin failure details on `Stop` events are redacted so untrusted stderr cannot leak into Stop-hook reasons.
- Stop-only flavours (`foundry-v1`, `agy-stop`) fail closed (exit 2) when invoked on non-Stop events.

## [0.1.0] - 2026-12-23

### Added

- Hardened, fail-closed POSIX shell parser covering pipelines, command lists, subshells, substitutions, heredocs, redirections, and nested wrapper commands.
- Multi-flavour hook protocol engine supporting `claude`, `decision`, `exit2`, and `exit2ask` output modes with bounded stdin reading.
- Declarative TOML policy engine (`agent-guard.toml`) with strict schema validation, eager regex/glob compilation, priority-ordered rules, and `fast_allow` defaults.
- Built-in safety guards: `secret_read`, `protected_paths`, and `git_commit_trailers`.
- Parameterised hook manifest (`manifest.json`), `agent-guard hookgen`, and symlink-safe `agent-guard install` for Claude Code, Codex CLI, Gemini CLI, Antigravity CLI, Grok CLI, Kimi CLI, Crush, OpenCode, and Pi.
- Public plugin adapters for OpenCode (`adapters/agent-guard.opencode.js`) and Pi (`adapters/agent-guard.ts`).
- Offline `agent-guard check` policy validator and `agent-guard test` JSON fixture replay runner.
- GitHub Actions CI and tag-triggered release workflows.
