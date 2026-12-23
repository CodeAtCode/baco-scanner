//! Nonce forgery prevention tests

use baco::agent::parse_agent_verdict;

#[test]
fn test_bare_marker_with_empty_nonce_fails() {
    // RED test: with empty expected_nonce, a bare marker (no nonce token)
    // should NOT set sink_reached=true — fail closed.
    //
    // This is the exact scenario from Gap 1: construction sites pass
    // nonce: String::new(), making "" a legitimate expected value.
    //
    // Expected: sink_reached = false (forgery prevented by fail-closed)

    let content = r#"
    compiled=true
    test_passed=true
    log=test complete
    "#;

    let marker_output = "REACHED test.rs:42"; // no nonce token

    let verdict = parse_agent_verdict(content, Some(marker_output), "");

    assert!(
        !verdict.sink_reached,
        "Empty expected_nonce must fail verification of bare marker"
    );
    assert!(
        verdict.reached_anchor.is_none(),
        "No anchor should be set when sink_reached=false"
    );
    assert!(
        verdict.nonce.is_empty(),
        "Verdict nonce should match expected empty value"
    );
}

#[test]
fn test_bare_marker_with_real_nonce_fails() {
    // With a real expected nonce, a bare marker (no nonce token) should fail.

    let content = r#"
    compiled=true
    test_passed=true
    log=test complete
    "#;

    let marker_output = "REACHED test.rs:42"; // no nonce token

    let expected_nonce = "abc123def456";
    let verdict = parse_agent_verdict(content, Some(marker_output), expected_nonce);

    assert!(
        !verdict.sink_reached,
        "Bare marker without nonce must fail when expecting real nonce"
    );
    assert!(verdict.reached_anchor.is_none());
}

#[test]
fn test_marker_with_correct_nonce_passes() {
    // Marker with exact expected nonce should pass.

    let content = r#"
    compiled=true
    test_passed=true
    log=test complete
    "#;

    let marker_output = "REACHED test.rs:42 nonce=abc123def456";

    let expected_nonce = "abc123def456";
    let verdict = parse_agent_verdict(content, Some(marker_output), expected_nonce);

    assert!(
        verdict.sink_reached,
        "Marker with correct nonce should set sink_reached=true"
    );
    assert_eq!(verdict.reached_anchor, Some(("test.rs".to_string(), 42)));
    assert_eq!(verdict.nonce, "abc123def456");
}

#[test]
fn test_marker_with_wrong_nonce_fails() {
    // Marker with wrong nonce should fail.

    let content = r#"
    compiled=true
    test_passed=true
    log=test complete
    "#;

    let marker_output = "REACHED test.rs:42 nonce=wrongnonce123";

    let expected_nonce = "abc123def456";
    let verdict = parse_agent_verdict(content, Some(marker_output), expected_nonce);

    assert!(!verdict.sink_reached, "Marker with wrong nonce must fail");
    assert!(verdict.reached_anchor.is_none());
}

#[test]
fn test_marker_missing_nonce_token_with_real_expected_fails() {
    // Marker has nonce= but wrong value, or marker has no nonce token at all.
    // Both should fail when expecting a real nonce.

    let content = r#"
    compiled=true
    test_passed=true
    log=test complete
    "#;

    let marker_output = "REACHED test.rs:42"; // no nonce token

    let expected_nonce = "realnonce456";
    let verdict = parse_agent_verdict(content, Some(marker_output), expected_nonce);

    assert!(
        !verdict.sink_reached,
        "Marker without nonce token must fail with real expected nonce"
    );
}

#[test]
fn test_json_nonce_in_verdict() {
    // Test that nonce can be extracted from JSON verdict.

    let content = r#"
    {
        "compiled": true,
        "test_passed": true,
        "log": "test complete",
        "nonce": "json_nonce_123"
    }
    "#;

    let marker_output = "REACHED test.rs:42 nonce=abc123def456";

    let verdict = parse_agent_verdict(content, Some(marker_output), "json_nonce_123");

    assert_eq!(verdict.nonce, "json_nonce_123");
    assert!(!verdict.sink_reached, "Marker nonce doesn't match expected");
}

#[test]
fn test_keyvalue_nonce_in_verdict() {
    // Test that nonce can be extracted from key=value verdict.

    let content = "compiled=true test_passed=true log=test complete nonce=keyvalue_nonce_456";

    let marker_output = "REACHED test.rs:42 nonce=abc123def456";

    let verdict = parse_agent_verdict(content, Some(marker_output), "keyvalue_nonce_456");

    assert_eq!(verdict.nonce, "keyvalue_nonce_456");
    assert!(!verdict.sink_reached, "Marker nonce doesn't match expected");
}
