//! Synthetic public corpus test suite and security regression tests for the
//! hardened shell parser, regex helpers, and path utilities.

use agent_guard::{parse, path, shlex};
use std::fs;
use std::sync::Arc;

#[test]
fn test_synthetic_corpus_no_panics_and_invariants() {
    let raw = fs::read_to_string("tests/fixtures/parser_corpus.json")
        .expect("tests/fixtures/parser_corpus.json must exist");
    let corpus: Vec<String> =
        serde_json::from_str(&raw).expect("corpus must be a JSON string array");
    assert!(
        (80..=150).contains(&corpus.len()),
        "expected 80-150 synthetic corpus cases, got {}",
        corpus.len()
    );

    let env: parse::Env = Arc::new(parse::EnvMap::new());
    for (idx, input) in corpus.iter().enumerate() {
        let _ = shlex::split(input);
        let _ = shlex::tokens(input);
        let quoted = shlex::quote(input);
        if !input.contains('\0') {
            assert_eq!(
                shlex::split(&quoted),
                Ok(vec![input.clone()]),
                "shlex::quote round-trip failed at corpus index {idx}: {input:?}"
            );
        }

        let res = parse::parse_commands(input, Some("/workspace/app"), Some(Arc::clone(&env)));
        for item in &res.commands {
            assert!(
                !item.seg.is_empty(),
                "parse_commands emitted empty seg at corpus index {idx}: {input:?}"
            );
        }
        if res.unparseable {
            assert!(
                res.unparseable_reason.is_some(),
                "unparseable result must include a reason at corpus index {idx}: {input:?}"
            );
        }

        let _ = parse::expand_path(Some(input), &env);
        let _ = path::normpath(input);
        let _ = path::expanduser(input);
        let _ = path::basename(input);
        let _ = path::dirname(input);
    }
}

#[test]
fn test_security_regression_all_h5_bypasses() {
    let extract_rm = [
        "( (rm -rf /) )",
        "echo $((a<<b))\nrm -rf /",
        "echo \\\\\nrm -rf /",
        "bash <<EOF\nrm -rf /\nEOF",
        "sh <<'EOF'\nrm -rf /\nEOF",
        "cat <<EOF\n$(rm -rf /)\nEOF",
        "cat <<EOF\n`rm -rf /`\nEOF",
        "# don't\nrm -rf /",
        "cat <<<x\nrm -rf /",
        "echo '((' ; rm -rf /",
        ">/dev/null rm -rf /",
        "2>&1 >/dev/null rm -rf /",
        "/usr/bin/sudo rm -rf /",
        "sudo -uroot rm -rf /",
        "sudo --user root rm -rf /",
        "env -S 'rm -rf /'",
        "command -p rm -rf /",
        "exec -a x rm -rf /",
        "time -p rm -rf /",
        "setsid -f rm -rf /",
        "nohup rm -rf /",
        "nice -n 10 rm -rf /",
        "timeout 30s rm -rf /",
        "stdbuf -oL rm -rf /",
        "ionice -c 3 rm -rf /",
        "chrt -f 50 rm -rf /",
    ];

    for cmd in extract_rm {
        let res = parse::parse_commands(cmd, Some("/workspace/app"), None);
        assert!(
            !res.unparseable,
            "unexpected unparseable for {cmd:?}: {:?}",
            res.unparseable_reason
        );
        let has_rm = res
            .commands
            .iter()
            .any(|c| c.seg.first().map(String::as_str) == Some("rm"));
        assert!(
            has_rm,
            "expected 'rm' to be extracted from {cmd:?}, got {:?}",
            res.commands
        );
    }

    // Dynamic variable inside shell heredoc must flag `unparseable`.
    let dyn_hd = parse::parse_commands(
        "bash <<EOF\n$DYNAMIC_CMD\nEOF",
        Some("/workspace/app"),
        None,
    );
    assert!(dyn_hd.unparseable);
}

#[test]
fn test_security_regression_h2_h3_h4_limits() {
    // H2: unclosed `$(` fails immediately without quadratic/exponential rescan.
    let unclosed = "$(".repeat(250);
    let res = parse::parse_commands(&unclosed, Some("/"), None);
    assert!(res.unparseable);

    // H3: oversized single line rejected as unparseable.
    let long_line = format!("echo {}", "a".repeat(parse::MAX_LINE_BYTES + 16));
    let res = parse::parse_commands(&long_line, Some("/"), None);
    assert!(res.unparseable);

    // H4: deep nesting across $(...) and eval hits MAX_PARSE_DEPTH without stack overflow.
    let mut nested_subst = String::from("echo ok");
    for _ in 0..(parse::MAX_PARSE_DEPTH + 10) {
        nested_subst = format!("$({nested_subst})");
    }
    let res = parse::parse_commands(&nested_subst, Some("/"), None);
    assert!(res.unparseable);

    let nested_eval = format!("{}echo ok", "eval ".repeat(parse::MAX_PARSE_DEPTH + 10));
    let res = parse::parse_commands(&nested_eval, Some("/"), None);
    assert!(res.unparseable);
}
