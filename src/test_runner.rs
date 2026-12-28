//! JSON fixture replay suite runner for `agent-guard test`.

use crate::engine::Engine;
use crate::protocol::{self, Decision};
use serde::Deserialize;
use serde_json::Value;
use std::fmt;
use std::path::Path;

/// Expected decision kind in a replay fixture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ExpectedDecision {
    Allow,
    Deny,
    Ask,
    Context,
}

impl fmt::Display for ExpectedDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Allow => f.write_str("allow"),
            Self::Deny => f.write_str("deny"),
            Self::Ask => f.write_str("ask"),
            Self::Context => f.write_str("context"),
        }
    }
}

/// One replay test case loaded from a JSON fixtures array.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FixtureCase {
    pub name: String,
    pub request: Value,
    #[serde(default)]
    pub hint_only: bool,
    pub expected_decision: ExpectedDecision,
    #[serde(default)]
    pub expected_reason_contains: Option<String>,
}

/// Result of running a single [`FixtureCase`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureOutcome {
    pub name: String,
    pub passed: bool,
    pub detail: String,
}

/// Aggregate result of running a fixture replay suite.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteReport {
    pub passed: usize,
    pub failed: usize,
    pub outcomes: Vec<FixtureOutcome>,
}

impl SuiteReport {
    /// Return `true` iff every fixture case passed.
    pub fn all_passed(&self) -> bool {
        self.failed == 0
    }
}

fn decision_kind_and_text(decision: &Decision) -> (&'static str, Option<&str>) {
    match decision {
        Decision::Allow => ("allow", None),
        Decision::Deny { reason } => ("deny", Some(reason.as_str())),
        Decision::Ask { reason } => ("ask", Some(reason.as_str())),
        Decision::Context { context } => ("context", Some(context.as_str())),
        Decision::Rewrite { reason, .. } => ("rewrite", Some(reason.as_str())),
        Decision::BlockStop { reason, .. } => ("block_stop", Some(reason.as_str())),
    }
}

/// Load a JSON array of [`FixtureCase`] entries from disk.
pub fn load_fixtures(path: &Path) -> Result<Vec<FixtureCase>, String> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("failed to read fixtures '{}': {e}", path.display()))?;
    parse_fixtures(&raw).map_err(|e| format!("invalid fixtures '{}': {e}", path.display()))
}

/// Parse a JSON array of [`FixtureCase`] entries from a string.
pub fn parse_fixtures(raw: &str) -> Result<Vec<FixtureCase>, String> {
    serde_json::from_str(raw).map_err(|e| format!("JSON parse error: {e}"))
}

/// Replay all fixture cases against `engine` and collect pass/fail outcomes.
pub fn run_suite(engine: &Engine, cases: &[FixtureCase]) -> SuiteReport {
    let mut passed = 0usize;
    let mut failed = 0usize;
    let mut outcomes = Vec::with_capacity(cases.len());

    for case in cases {
        let req = protocol::parse_request(case.request.clone(), case.hint_only);
        let actual = engine.evaluate(&req);
        let (actual_kind, actual_text) = decision_kind_and_text(&actual);
        let expected_kind = case.expected_decision.to_string();

        if actual_kind != expected_kind {
            failed += 1;
            outcomes.push(FixtureOutcome {
                name: case.name.clone(),
                passed: false,
                detail: format!(
                    "expected decision '{expected_kind}', got '{actual_kind}' (reason: {:?})",
                    actual_text.unwrap_or("")
                ),
            });
            continue;
        }

        if let Some(needle) = case.expected_reason_contains.as_deref() {
            let haystack = actual_text.unwrap_or("");
            if !haystack.contains(needle) {
                failed += 1;
                outcomes.push(FixtureOutcome {
                    name: case.name.clone(),
                    passed: false,
                    detail: format!(
                        "decision '{actual_kind}' matched, but reason {haystack:?} did not contain {needle:?}"
                    ),
                });
                continue;
            }
        }

        passed += 1;
        outcomes.push(FixtureOutcome {
            name: case.name.clone(),
            passed: true,
            detail: actual_kind.to_string(),
        });
    }

    SuiteReport {
        passed,
        failed,
        outcomes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_suite_pass_and_fail_detection() {
        let engine = Engine::from_toml(
            r#"
[builtins.secret_read]
enabled = true
"#,
        )
        .unwrap();
        let cases = parse_fixtures(
            r#"[
                {
                    "name": "block-env-read",
                    "request": {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Read",
                        "tool_input": {"file_path": "/workspace/app/.env"},
                        "cwd": "/workspace/app"
                    },
                    "expected_decision": "deny",
                    "expected_reason_contains": "secret_read"
                },
                {
                    "name": "wrong-expectation",
                    "request": {
                        "hook_event_name": "PreToolUse",
                        "tool_name": "Read",
                        "tool_input": {"file_path": "/workspace/app/README.md"},
                        "cwd": "/workspace/app"
                    },
                    "expected_decision": "deny"
                }
            ]"#,
        )
        .unwrap();

        let report = run_suite(&engine, &cases);
        assert_eq!(report.passed, 1);
        assert_eq!(report.failed, 1);
        assert!(!report.all_passed());
        assert!(report.outcomes[0].passed);
        assert!(!report.outcomes[1].passed);
    }
}
