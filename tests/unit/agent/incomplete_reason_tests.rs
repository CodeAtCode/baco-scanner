//! Incomplete reason guard tests (Defect C fix)

use baco::agent::{AgentVerdict, resolve_verification_outcome};

#[test]
fn test_incomplete_run_returns_needs_review() {
    // Test that incomplete runs (timeout, max turns, crash mid-run)
    // return NeedsReview with the reason leading the notes.

    let verdict = AgentVerdict {
        nonce: String::new(),
        compiled: true,
        test_passed: true,
        log: "test passed".to_string(),
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
    };

    let incomplete_reason = Some("timeout after 300s".to_string());

    let (status, notes) = resolve_verification_outcome(incomplete_reason.as_deref(), &verdict);

    assert_eq!(
        status,
        Some(baco::findings::VerificationStatus::NeedsReview)
    );
    assert!(notes.starts_with("verification incomplete:"));
    assert!(notes.contains("timeout after 300s"));
}

#[test]
fn test_incomplete_run_reason_preserved_in_notes() {
    // Verify the exact reason is preserved in notes.

    let verdict = AgentVerdict {
        compiled: true,
        test_passed: false,
        log: "partial log".to_string(),
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
    };

    let incomplete_reason = Some("max turns (10) reached without a final verdict".to_string());

    let (status, notes) = resolve_verification_outcome(incomplete_reason.as_deref(), &verdict);

    assert_eq!(
        status,
        Some(baco::findings::VerificationStatus::NeedsReview)
    );
    assert!(notes.starts_with("verification incomplete:"));
    assert!(notes.contains("max turns (10) reached without a final verdict"));
}

#[test]
fn test_complete_run_with_both_gates_returns_confirmed() {
    // Test that complete runs with both gates set return Confirmed.

    let verdict = AgentVerdict {
        compiled: true,
        test_passed: true,
        log: "test passed".to_string(),
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
    };

    let incomplete_reason: Option<&str> = None;

    let (status, notes) = resolve_verification_outcome(incomplete_reason, &verdict);

    assert_eq!(status, Some(baco::findings::VerificationStatus::Confirmed));
    assert!(notes.starts_with("compiled=true, test_passed="));
}

#[test]
fn test_complete_run_with_missing_gate_returns_needs_review() {
    // Test that complete runs missing either gate return NeedsReview.

    let verdict = AgentVerdict {
        compiled: true,
        test_passed: false, // Missing gate
        log: "test failed".to_string(),
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
    };

    let incomplete_reason: Option<&str> = None;

    let (status, notes) = resolve_verification_outcome(incomplete_reason, &verdict);

    assert_eq!(
        status,
        Some(baco::findings::VerificationStatus::NeedsReview)
    );
    assert!(notes.starts_with("compiled=true, test_passed=false"));
}
