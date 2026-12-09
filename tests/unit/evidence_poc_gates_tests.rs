//! Unit tests for PoC gates and Proven verification tier

use baco::evidence::{
    Evidence, EvidenceSource, PocGates, VerificationTier, classify_finding,
    classify_finding_with_poc_gates,
};
use chrono::Utc;

fn make_evidence(source: EvidenceSource) -> Evidence {
    Evidence {
        source,
        weight: 1.0,
        detail: "test evidence".to_string(),
        timestamp: Utc::now(),
    }
}

#[test]
fn test_classify_finding_never_returns_proven() {
    let evidence = make_evidence(EvidenceSource::SecurityAgentVerification(
        "test".to_string(),
    ));
    let tier = classify_finding(&[evidence], 0.7);
    assert_ne!(tier, VerificationTier::Proven);
}

#[test]
fn test_gated_classifier_returns_verified_when_gates_none() {
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(
            "no gates".to_string(),
        )),
    ];
    let tier = classify_finding_with_poc_gates(&evidence, 0.7, None, "src/vuln.c", 42);
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_when_normal_verified_conditions_absent() {
    let evidence = make_evidence(EvidenceSource::LlmAnalysis("test".to_string()));
    let tier = classify_finding_with_poc_gates(&[evidence], 0.7, None, "src/vuln.c", 42);
    assert_eq!(tier, VerificationTier::Unverified);
}

#[test]
fn test_gated_classifier_returns_verified_when_semgrep_plus_llm_analysis() {
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test".to_string())),
        make_evidence(EvidenceSource::LlmAnalysis("test".to_string())),
    ];
    let tier = classify_finding_with_poc_gates(&evidence, 0.5, None, "src/vuln.c", 42);
    assert_eq!(tier, VerificationTier::Supported);
}

#[test]
fn test_gated_classifier_returns_verified_when_semgrep_plus_independent_verifier() {
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test".to_string())),
        make_evidence(EvidenceSource::IndependentVerifier("test".to_string())),
    ];
    let tier = classify_finding_with_poc_gates(&evidence, 0.5, None, "src/vuln.c", 42);
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_proven_for_full_green_identity_case() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 42),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Proven);
}

#[test]
fn test_gated_classifier_returns_verified_when_sink_reached_false() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: false,
        anchor: ("src/vuln.c".to_string(), 42),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=false anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=false anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_when_anchor_file_mismatch() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/other.c".to_string(), 42),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_when_anchor_line_outside_tolerance() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 50),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_when_test_passed_false() {
    let gates = PocGates {
        compiled: true,
        test_passed: false,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 42),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=false sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=false sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_when_compiled_false() {
    let gates = PocGates {
        compiled: false,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 42),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=false test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=false test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_proven_with_anchor_at_line_44() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 44),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Proven);
}

#[test]
fn test_gated_classifier_returns_proven_with_anchor_at_line_40() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 40),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Proven);
}

#[test]
fn test_gated_classifier_returns_verified_with_anchor_at_line_39() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 39),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}

#[test]
fn test_gated_classifier_returns_verified_with_anchor_at_line_45() {
    let gates = PocGates {
        compiled: true,
        test_passed: true,
        sink_reached: true,
        anchor: ("src/vuln.c".to_string(), 45),
    };
    let evidence = vec![
        make_evidence(EvidenceSource::Semgrep("test-rule".to_string())),
        make_evidence(EvidenceSource::SecurityAgentVerification(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        ))),
    ];
    let tier = classify_finding_with_poc_gates(
        &evidence,
        0.7,
        Some(format!(
            "compiled=true test_passed=true sink_reached=true anchor={}:{}",
            gates.anchor.0, gates.anchor.1
        )),
        "src/vuln.c",
        42,
    );
    assert_eq!(tier, VerificationTier::Verified);
}
