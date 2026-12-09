//! Tests for triage snippet line budget (T20).
//!
//! This module tests that TRIAGE_SNIPPET_LINES controls how many lines are
//! read from a file during the triage phase. A 100-line file truncated to 80
//! lines proves the constant is effective.

use tempfile::TempDir;

#[test]
fn test_triage_snippet_window_expanded_to_80_lines() {
    use baco::scanner::phases::llm_phases::static_analysis::{
        TRIAGE_SNIPPET_LINES, triage_snippet,
    };

    let temp = TempDir::new().unwrap();
    let path = temp.path().join("expanded.rs");
    let body: String = (0..100).map(|i| format!("line{i}\n")).collect();
    std::fs::write(&path, body).unwrap();

    let snippet = triage_snippet(&path, TRIAGE_SNIPPET_LINES).unwrap();

    // The constant must feed 80 lines, not 30 (old value).
    assert_eq!(
        snippet.split_whitespace().count(),
        80,
        "TRIAGE_SNIPPET_LINES is {TRIAGE_SNIPPET_LINES}"
    );

    // First 80 lines present
    assert!(
        snippet.starts_with("line0 "),
        "got: {:?}",
        &snippet[..20.min(snippet.len())]
    );

    // Content past the budget does not leak
    assert!(
        !snippet.contains("line80"),
        "content at line 80 leaked through"
    );
}

#[test]
fn test_triage_snippet_const_is_80_not_30() {
    use baco::scanner::phases::llm_phases::static_analysis::TRIAGE_SNIPPET_LINES;

    // The constant itself must be 80, not 30 (the old buggy value).
    assert_eq!(
        TRIAGE_SNIPPET_LINES, 80,
        "TRIAGE_SNIPPET_LINES must be 80; got {TRIAGE_SNIPPET_LINES}"
    );
}
