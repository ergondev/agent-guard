//! Unit, golden, and CLI integration tests for `manifest.json`, `hookgen`, `install`, and adapters.

use agent_guard::hookgen::{self, RenderOptions};
use agent_guard::install::{self, InstallOptions};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_agent-guard")
}

fn run_cli(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(bin())
        .args(args)
        .output()
        .expect("spawn agent-guard");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

struct TempHome(PathBuf);

impl TempHome {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "agent_guard_test_{tag}_{}_{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp home");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn str(&self) -> &str {
        self.0.to_str().expect("utf-8 temp home")
    }
}

impl Drop for TempHome {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const ALL_PROVIDERS: [&str; 9] = [
    "antigravity",
    "claude",
    "codex",
    "crush",
    "gemini",
    "grok",
    "kimi",
    "opencode",
    "pi",
];

#[test]
fn test_embedded_manifest_is_valid_and_generic() {
    let m = hookgen::load_manifest(None).expect("load embedded manifest");
    let problems = hookgen::validate_manifest(&m);
    assert!(problems.is_empty(), "manifest problems: {problems:?}");

    let providers: Vec<String> = hookgen::list_providers(&m)
        .into_iter()
        .map(|p| p.name)
        .collect();
    assert_eq!(providers, ALL_PROVIDERS);

    let cats: Vec<&str> = m["categories"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    for expected in ["shell", "file_read", "file_write", "session", "stop"] {
        assert!(cats.contains(&expected), "missing category {expected}");
    }
    assert_eq!(cats.len(), 5, "unexpected extra categories: {cats:?}");
}

#[test]
fn test_hookgen_providers_and_deterministic_render() {
    let (code, out, err) = run_cli(&["hookgen", "providers"]);
    assert_eq!(code, 0, "stderr: {err}");
    for p in ALL_PROVIDERS {
        assert!(out.contains(p), "missing provider {p} in:\n{out}");
    }

    for p in ALL_PROVIDERS {
        let (c1, out1, e1) = run_cli(&["hookgen", "render", p]);
        assert_eq!(c1, 0, "provider={p} stderr={e1}");
        assert!(!out1.trim().is_empty(), "provider={p} empty render");

        let (c2, out2, _) = run_cli(&["hookgen", "render", p]);
        assert_eq!(c2, 0);
        assert_eq!(out1, out2, "provider={p} render must be deterministic");

        match p {
            "kimi" => {
                assert!(out1.contains("[[hooks]]"));
                assert!(out1.contains("--flavour exit2"));
                let tbl: toml::Table = out1.parse().expect("valid kimi TOML");
                assert_eq!(tbl["hooks"].as_array().unwrap().len(), 1);
            }
            "pi" => {
                assert!(out1.contains("tool_call"));
                assert!(out1.contains("tool_result"));
                assert!(out1.contains("AGENT_GUARD_BIN"));
                assert!(out1.contains("exit2ask"));
                assert!(out1.contains("--hint-only"));
            }
            "opencode" => {
                assert!(out1.contains("execute.before"));
                assert!(out1.contains("execute.after"));
                assert!(out1.contains("permission.assert"));
                assert!(out1.contains("AGENT_GUARD_BIN"));
                assert!(out1.contains("exit2ask"));
                assert!(out1.contains("--hint-only"));
            }
            _ => {
                let v: Value = serde_json::from_str(&out1)
                    .unwrap_or_else(|e| panic!("provider={p} invalid JSON: {e}\n{out1}"));
                assert!(v.is_object(), "provider={p} must render JSON object");
            }
        }
    }

    // Aliases resolve cleanly.
    let (c_agy, out_agy, _) = run_cli(&["hookgen", "render", "agy"]);
    let (c_full, out_full, _) = run_cli(&["hookgen", "render", "antigravity"]);
    assert_eq!(c_agy, 0);
    assert_eq!(c_full, 0);
    assert_eq!(out_agy, out_full);
}

#[test]
fn test_hookgen_render_parameterisation_and_custom_manifest() {
    let (code, out, err) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--command",
        "/opt/my tools/agent-guard",
        "--config",
        "/etc/agent guard/policy.toml",
    ]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(
        out.contains("'/opt/my tools/agent-guard' --config '/etc/agent guard/policy.toml'"),
        "expected quoted command/config in:\n{out}"
    );

    let (code_pi, out_pi, err_pi) = run_cli(&[
        "hookgen",
        "render",
        "pi",
        "--command",
        "/usr/local/bin/agent-guard",
        "--config",
        "/etc/guard.toml",
    ]);
    assert_eq!(code_pi, 0, "stderr: {err_pi}");
    assert!(out_pi.contains("const DEFAULT_GUARD_BIN = \"/usr/local/bin/agent-guard\";"));
    assert!(out_pi.contains("const DEFAULT_GUARD_CONFIG = \"/etc/guard.toml\";"));

    // Control characters rejected.
    let m = hookgen::load_manifest(None).unwrap();
    let bad_opts = RenderOptions {
        command: Some("agent-guard\nrm -rf /".into()),
        config: None,
    };
    assert!(hookgen::render_text(&m, "claude", &bad_opts).is_err());

    // --manifest override works.
    let tmp = TempHome::new("custom_manifest");
    let custom_path = tmp.path().join("manifest.json");
    let mut custom = hookgen::load_manifest(None).unwrap();
    custom["command"] = Value::String("/custom/bin/agent-guard".into());
    fs::write(&custom_path, serde_json::to_string_pretty(&custom).unwrap()).unwrap();

    let (c, rendered, e) = run_cli(&[
        "hookgen",
        "render",
        "grok",
        "--manifest",
        custom_path.to_str().unwrap(),
    ]);
    assert_eq!(c, 0, "stderr: {e}");
    assert!(rendered.contains("/custom/bin/agent-guard --flavour exit2"));
}

#[test]
fn test_install_all_providers_dry_run_check_and_drift() {
    let tmp = TempHome::new("all_providers");
    let only = ALL_PROVIDERS.join(",");

    // 1. --dry-run reports changes and creates zero files.
    let (code, out, err) = run_cli(&["install", "--dry-run", "--home", tmp.str(), "--only", &only]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("would-create"), "stdout:\n{out}");
    assert!(
        fs::read_dir(tmp.path()).unwrap().next().is_none(),
        "dry-run must not write files"
    );

    // 2. --check fails before install.
    let (code, _, _) = run_cli(&["install", "--check", "--home", tmp.str(), "--only", &only]);
    assert_ne!(code, 0, "install --check must exit non-zero before install");

    // 3. Real install succeeds and writes all 9 provider configs.
    let (code, out, err) = run_cli(&["install", "--home", tmp.str(), "--only", &only]);
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(out.contains("Changed 9 item(s)."), "stdout:\n{out}");

    // 4. Both `install --check` and `hookgen check` pass after install.
    let (code, out, err) = run_cli(&["install", "--check", "--home", tmp.str(), "--only", &only]);
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(out.contains("0 item(s) out of date"), "stdout:\n{out}");

    let (code, out, err) = run_cli(&["hookgen", "check", "--home", tmp.str(), "--only", &only]);
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    assert!(
        out.contains("all checked hooks up to date"),
        "stdout:\n{out}"
    );

    // 5. Re-running install is idempotent (0 changes).
    let (code, out, err) = run_cli(&["install", "--home", tmp.str(), "--only", &only]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("Changed 0 item(s)."), "stdout:\n{out}");

    // 6. Mutating an installed file causes `hookgen check` to detect drift.
    let claude_cfg = tmp.path().join(".claude/settings.json");
    let drifted = fs::read_to_string(&claude_cfg)
        .unwrap()
        .replace("Bash", "DriftedMatcher");
    fs::write(&claude_cfg, drifted).unwrap();

    let (code, out, _) = run_cli(&["hookgen", "check", "--home", tmp.str(), "--only", "claude"]);
    assert_ne!(code, 0, "hookgen check must detect drift");
    assert!(out.contains("1 item(s) out of date"), "stdout:\n{out}");
}

#[test]
fn test_install_preserves_existing_user_settings_and_hooks() {
    let tmp = TempHome::new("preserve_user");

    // Pre-populate Claude settings.json with unrelated keys and custom hooks.
    let claude_path = tmp.path().join(".claude/settings.json");
    fs::create_dir_all(claude_path.parent().unwrap()).unwrap();
    fs::write(
        &claude_path,
        r#"{
  "theme": "dark",
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [{"type": "command", "command": "my-custom-linter"}]
      }
    ]
  }
}
"#,
    )
    .unwrap();

    // Pre-populate Kimi config.toml with unrelated settings and custom hook.
    let kimi_path = tmp.path().join(".kimi-code/config.toml");
    fs::create_dir_all(kimi_path.parent().unwrap()).unwrap();
    fs::write(
        &kimi_path,
        "default_model = \"k2\"\n\n[[hooks]]\nevent = \"PreToolUse\"\nmatcher = \"Bash\"\ncommand = \"my-kimi-hook\"\ntimeout = 5\n\n[models.k2]\nprovider = \"moonshot\"\n",
    )
    .unwrap();

    // Pre-populate Antigravity hooks.json with an unrelated entry.
    let agy_path = tmp.path().join(".gemini/config/hooks.json");
    fs::create_dir_all(agy_path.parent().unwrap()).unwrap();
    fs::write(&agy_path, "{\"user-hook\": {\"PreToolUse\": []}}\n").unwrap();

    // Install with auto-discovery (no --only) so only existing provider dirs are touched.
    let (code, out, err) = run_cli(&["install", "--home", tmp.str()]);
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");

    // Verify Claude preserved theme + custom hook.
    let claude_val: Value =
        serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
    assert_eq!(claude_val["theme"], "dark");
    let pre = claude_val["hooks"]["PreToolUse"].as_array().unwrap();
    assert!(
        pre.iter()
            .any(|g| g["hooks"][0]["command"] == "my-custom-linter"),
        "custom claude hook lost"
    );
    assert!(
        pre.iter()
            .any(|g| g["hooks"][0]["command"] == "agent-guard"),
        "agent-guard claude hook missing"
    );

    // Verify Kimi preserved default_model, [models.k2], and custom hook.
    let kimi_tbl: toml::Table = fs::read_to_string(&kimi_path).unwrap().parse().unwrap();
    assert_eq!(kimi_tbl["default_model"].as_str(), Some("k2"));
    assert!(kimi_tbl.contains_key("models"));
    let kimi_hooks = kimi_tbl["hooks"].as_array().unwrap();
    assert_eq!(kimi_hooks.len(), 2);
    assert!(
        kimi_hooks
            .iter()
            .any(|h| h["command"].as_str() == Some("my-kimi-hook"))
    );
    assert!(
        kimi_hooks
            .iter()
            .any(|h| h["command"].as_str().unwrap_or("").contains("agent-guard"))
    );

    // Verify Antigravity preserved user-hook and added agent-guard.
    let agy_val: Value = serde_json::from_str(&fs::read_to_string(&agy_path).unwrap()).unwrap();
    assert!(agy_val.get("user-hook").is_some());
    assert!(agy_val.get("agent-guard").is_some());

    // Updating --command replaces existing agent-guard hooks in place without duplicating.
    let (code, _, err) = run_cli(&[
        "install",
        "--home",
        tmp.str(),
        "--only",
        "claude",
        "--command",
        "/usr/local/bin/agent-guard",
    ]);
    assert_eq!(code, 0, "stderr: {err}");
    let updated: Value = serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
    let pre_after = updated["hooks"]["PreToolUse"].as_array().unwrap();
    assert_eq!(
        pre_after.len(),
        pre.len(),
        "updating --command must not duplicate agent-guard hooks"
    );
    assert!(
        pre_after
            .iter()
            .any(|g| g["hooks"][0]["command"] == "/usr/local/bin/agent-guard")
    );
}

#[test]
fn test_install_path_traversal_and_symlink_safety() {
    let tmp = TempHome::new("symlink_safety");
    let outside = TempHome::new("outside_target");
    let secret_file = outside.path().join("do-not-touch.json");
    fs::write(&secret_file, "{\"untouched\": true}\n").unwrap();

    // Reject path traversal in ensure_safe_target.
    assert!(install::ensure_safe_target(tmp.str(), "../escape").is_err());
    assert!(install::ensure_safe_target(tmp.str(), "/etc/passwd").is_err());
    assert!(install::ensure_safe_target(tmp.str(), ".claude/../../escape").is_err());

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        // 1. Symlink at target file itself must be refused.
        let claude_dir = tmp.path().join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        symlink(&secret_file, claude_dir.join("settings.json")).unwrap();

        let m = hookgen::load_manifest(None).unwrap();
        let report = install::run(
            &m,
            &InstallOptions {
                home: tmp.str().into(),
                dry_run: false,
                check: false,
                only: vec!["claude".into()],
                render: RenderOptions::default(),
                manifest: None,
            },
        )
        .unwrap();
        assert_eq!(report.errors, 1, "expected symlink refusal error");
        assert_eq!(
            fs::read_to_string(&secret_file).unwrap(),
            "{\"untouched\": true}\n",
            "symlink target outside home must not be modified"
        );

        // 2. Symlinked parent directory escaping home must be refused.
        symlink(outside.path(), tmp.path().join(".codex")).unwrap();
        let report2 = install::run(
            &m,
            &InstallOptions {
                home: tmp.str().into(),
                dry_run: false,
                check: false,
                only: vec!["codex".into()],
                render: RenderOptions::default(),
                manifest: None,
            },
        )
        .unwrap();
        assert_eq!(report2.errors, 1, "expected escaping parent symlink error");
        assert!(!outside.path().join("hooks.json").exists());
    }
}

#[test]
fn test_install_does_not_clobber_unrelated_adapter() {
    let tmp = TempHome::new("unrelated_adapter");
    let oc = tmp.path().join(".config/opencode/plugins/agent-guard.js");
    fs::create_dir_all(oc.parent().unwrap()).unwrap();
    fs::write(&oc, "export default { id: \"custom-user-plugin\" };\n").unwrap();

    let (code, out, _) = run_cli(&["install", "--home", tmp.str(), "--only", "opencode"]);
    assert_ne!(code, 0);
    assert!(out.contains("SKIPPED"), "stdout:\n{out}");
    assert_eq!(
        fs::read_to_string(&oc).unwrap(),
        "export default { id: \"custom-user-plugin\" };\n"
    );
}

#[test]
fn test_adapters_syntax_and_hygiene() {
    let forbidden = [
        "guard.sh",
        "AGENT_GUARD_SH",
        "/home/",
        "preview_",
        "t3_only",
        "t3-only",
    ];
    for (label, content) in [
        ("manifest.json", hookgen::DEFAULT_MANIFEST_JSON),
        ("adapters/agent-guard.ts", hookgen::PI_ADAPTER_SRC),
        (
            "adapters/agent-guard.opencode.js",
            hookgen::OPENCODE_ADAPTER_SRC,
        ),
    ] {
        for term in forbidden {
            assert!(!content.contains(term), "{label} must not contain '{term}'");
        }
    }

    // If `node` is available on PATH, syntax-check the OpenCode JS adapter.
    if let Ok(status) = Command::new("node")
        .args(["--check", "adapters/agent-guard.opencode.js"])
        .status()
    {
        assert!(status.success(), "node --check failed on opencode adapter");
    }
}

#[test]
fn test_hookgen_and_install_manifest_overlay_merging_and_drift() {
    let tmp = TempHome::new("manifest_overlays");

    // Overlay 1: add a custom category `mcp` across providers, extend claude shell matcher
    // (including a duplicate `Bash` to verify deduplication), and add a new provider + alias.
    let ov1 = tmp.path().join("overlay1.json");
    fs::write(
        &ov1,
        r#"{
  "version": 1,
  "required_categories": ["mcp"],
  "categories": {
    "mcp": "MCP tool invocations."
  },
  "providers": {
    "claude": {
      "events": {
        "PreToolUse": [
          {"category": "shell", "matcher": "Bash|CustomShell", "timeout": 15},
          {"category": "mcp", "matcher": "mcp__.*", "timeout": 15}
        ]
      }
    },
    "codex": {
      "events": {
        "PreToolUse": [
          {"category": "mcp", "matcher": "mcp__.*"}
        ]
      }
    },
    "gemini": {
      "combined": {
        "mcp": "mcp_.*"
      }
    },
    "grok": {
      "combined": {
        "mcp": "mcp_.*"
      }
    },
    "kimi": {
      "combined": {
        "mcp": "mcp_.*"
      }
    },
    "crush": {
      "combined": {
        "mcp": "mcp_.*"
      }
    },
    "custom_agent": {
      "doc": "Custom agent added via overlay.",
      "format": "grok-json",
      "flavour": "exit2",
      "config_path": ".custom-agent/hooks.json",
      "timeout": 15,
      "post": {
        "events": ["PostToolUse"],
        "matcher": "Shell",
        "flags": "--hint-only"
      },
      "combined": {
        "shell": "Shell",
        "file_read": "ReadFile",
        "file_write": "WriteFile",
        "mcp": "mcp_.*"
      }
    }
  },
  "aliases": {
    "custom": "custom_agent"
  }
}"#,
    )
    .unwrap();

    // Overlay 2: add another matcher to `claude` mcp category and verify deterministic ordering.
    let ov2 = tmp.path().join("overlay2.json");
    fs::write(
        &ov2,
        r#"{
  "providers": {
    "claude": {
      "events": {
        "PreToolUse": [
          {"category": "mcp", "matcher": "mcp__.*|custom_mcp", "timeout": 20}
        ]
      }
    }
  }
}"#,
    )
    .unwrap();

    // 1. `hookgen providers` lists custom_agent.
    let (code, out, err) = run_cli(&[
        "hookgen",
        "providers",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
        "--manifest-overlay",
        ov2.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "stderr: {err}");
    assert!(out.contains("custom_agent"), "stdout:\n{out}");

    // 2. `hookgen render claude` merges and deduplicates matchers deterministically.
    let (code1, r1, err1) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
        "--manifest-overlay",
        ov2.to_str().unwrap(),
    ]);
    assert_eq!(code1, 0, "stderr: {err1}");
    let (code2, r2, _) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
        "--manifest-overlay",
        ov2.to_str().unwrap(),
    ]);
    assert_eq!(code2, 0);
    assert_eq!(r1, r2, "overlay rendering must be deterministic");

    let parsed: Value = serde_json::from_str(&r1).expect("valid claude JSON");
    let pre = parsed["hooks"]["PreToolUse"].as_array().unwrap();
    let matchers: Vec<&str> = pre.iter().filter_map(|g| g["matcher"].as_str()).collect();
    assert!(
        matchers.contains(&"Bash|CustomShell"),
        "expected deduped Bash|CustomShell, got {matchers:?}"
    );
    assert!(
        matchers.contains(&"mcp__.*|custom_mcp"),
        "expected deduped mcp__.*|custom_mcp, got {matchers:?}"
    );

    // 3. `hookgen render` works with the overlay-defined alias `custom`.
    let (code_alias, r_alias, err_alias) = run_cli(&[
        "hookgen",
        "render",
        "custom",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
    ]);
    assert_eq!(code_alias, 0, "stderr: {err_alias}");
    assert!(r_alias.contains("Shell|ReadFile|WriteFile|mcp_.*"));

    // 4. `install` + `hookgen check` drift detection with overlays and $AGENT_GUARD_MANIFEST_OVERLAYS.
    let (ic, _, ierr) = run_cli(&[
        "install",
        "--home",
        tmp.str(),
        "--only",
        "claude,custom_agent",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
    ]);
    assert_eq!(ic, 0, "install stderr: {ierr}");

    // Check with ov1 via env var passes (0 drift).
    let env_check = Command::new(bin())
        .env(hookgen::ENV_MANIFEST_OVERLAYS, ov1.to_str().unwrap())
        .args([
            "hookgen",
            "check",
            "--home",
            tmp.str(),
            "--only",
            "claude,custom_agent",
        ])
        .output()
        .expect("run hookgen check with env overlay");
    assert_eq!(
        env_check.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&env_check.stderr)
    );

    // Check with ov1 + ov2 detects drift on claude!
    let (dc, dout, _) = run_cli(&[
        "hookgen",
        "check",
        "--home",
        tmp.str(),
        "--only",
        "claude",
        "--manifest-overlay",
        ov1.to_str().unwrap(),
        "--manifest-overlay",
        ov2.to_str().unwrap(),
    ]);
    assert_eq!(dc, 1, "expected drift exit 1, stdout:\n{dout}");
    assert!(dout.contains("out of date"), "stdout:\n{dout}");
}

#[test]
fn test_manifest_overlay_and_install_reject_invalid_or_unsafe_manifests() {
    let tmp = TempHome::new("invalid_overlays");

    // 1. Path traversal in overlay config_path rejected.
    let bad_path = tmp.path().join("bad_path.json");
    fs::write(
        &bad_path,
        r#"{"providers": {"claude": {"config_path": "../escape.json"}}}"#,
    )
    .unwrap();
    let (c, _, err) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--manifest-overlay",
        bad_path.to_str().unwrap(),
    ]);
    assert_ne!(c, 0);
    assert!(err.contains("invalid relative config_path"), "stderr={err}");

    // 2. Shell metacharacters in overlay flags rejected.
    let bad_flags = tmp.path().join("bad_flags.json");
    fs::write(
        &bad_flags,
        r#"{
  "providers": {
    "claude": {
      "events": {
        "PostToolUse": [
          {"category": "shell", "matcher": "Bash", "timeout": 10, "flags": "--hint-only; id"}
        ]
      }
    }
  }
}"#,
    )
    .unwrap();
    let (c, _, err) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--manifest-overlay",
        bad_flags.to_str().unwrap(),
    ]);
    assert_ne!(c, 0);
    assert!(err.contains("unsafe flags"), "stderr={err}");

    // 3. Shell metacharacters in overlay subcommand rejected.
    let bad_sub = tmp.path().join("bad_sub.json");
    fs::write(
        &bad_sub,
        r#"{
  "providers": {
    "claude": {
      "session_end": {"subcommand": "session-end && whoami", "timeout": 10}
    }
  }
}"#,
    )
    .unwrap();
    let (c, _, err) = run_cli(&[
        "hookgen",
        "render",
        "claude",
        "--manifest-overlay",
        bad_sub.to_str().unwrap(),
    ]);
    assert_ne!(c, 0);
    assert!(
        err.contains("unsafe session_end.subcommand"),
        "stderr={err}"
    );

    // 4. Unknown overlay top-level key rejected.
    let bad_key = tmp.path().join("bad_key.json");
    fs::write(&bad_key, r#"{"unknown_section": {}}"#).unwrap();
    let (c, _, err) = run_cli(&[
        "hookgen",
        "providers",
        "--manifest-overlay",
        bad_key.to_str().unwrap(),
    ]);
    assert_ne!(c, 0);
    assert!(
        err.contains("unknown manifest overlay field"),
        "stderr={err}"
    );

    // 5. `install --manifest <invalid>` validates manifest and fails closed (PR #3 finding fix).
    let mut invalid_manifest: Value = serde_json::from_str(hookgen::DEFAULT_MANIFEST_JSON).unwrap();
    invalid_manifest["providers"]["claude"]["flavour"] = Value::String("exit2; id".into());
    let bad_manifest_path = tmp.path().join("bad_manifest.json");
    fs::write(
        &bad_manifest_path,
        serde_json::to_string_pretty(&invalid_manifest).unwrap(),
    )
    .unwrap();
    let (c, _, err) = run_cli(&[
        "install",
        "--home",
        tmp.str(),
        "--only",
        "claude",
        "--manifest",
        bad_manifest_path.to_str().unwrap(),
    ]);
    assert_ne!(c, 0);
    assert!(err.contains("invalid flavour"), "stderr={err}");
}
