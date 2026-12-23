# Changelog

All notable changes to `agent-guard` are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
