//! Corpus test suite verifying that the shell lexer, parser, and path utilities
//! handle thousands of real-world and fuzzed inputs deterministically without panicking.

use agent_guard::{parse, path, shlex};
use std::collections::HashMap;
use std::fs;

#[test]
fn test_parser_corpus_no_panics_and_invariants() {
    let raw = fs::read_to_string("tests/fixtures/parser_corpus.json")
        .expect("tests/fixtures/parser_corpus.json must exist");
    let corpus: Vec<String> =
        serde_json::from_str(&raw).expect("corpus must be a JSON string array");
    assert!(
        corpus.len() >= 5000,
        "expected a substantial parser corpus, got {}",
        corpus.len()
    );

    let env: parse::Env = HashMap::new();
    for (idx, input) in corpus.iter().enumerate() {
        // Lexer: split, tokens, quote round-trip.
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

        // Parser pipeline: heredocs, logical lines, tokenise, argv_substitutions, argv_tokens, simple_commands.
        let _ = parse::strip_heredocs(input, false);
        let _ = parse::strip_heredocs(input, true);
        let lines = parse::logical_lines(input);
        assert!(
            !lines.is_empty(),
            "logical_lines must return at least one entry at corpus index {idx}"
        );
        let _ = parse::tokenise(input);
        let _ = parse::argv_substitutions(input);
        let _ = parse::argv_tokens(input);
        let _ = parse::expand_path(Some(input), &env);

        let items_full = parse::simple_commands(input, Some("/"), None, false);
        for item in &items_full {
            assert!(
                !item.seg.is_empty(),
                "simple_commands(argv_only=false) emitted empty seg at corpus index {idx}"
            );
        }

        let items_argv = parse::simple_commands(input, Some("/"), None, true);
        for item in &items_argv {
            assert!(
                !item.seg.is_empty(),
                "simple_commands(argv_only=true) emitted empty seg at corpus index {idx}"
            );
        }

        // Path utilities on arbitrary strings.
        let _ = path::normpath(input);
        let _ = path::expanduser(input);
        let _ = path::basename(input);
        let _ = path::dirname(input);
    }
}
