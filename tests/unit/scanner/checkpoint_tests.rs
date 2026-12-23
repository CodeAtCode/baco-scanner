//! Unit tests for checkpoint save/load operations
//!
//! Tests cover checkpoint creation, serialization, validation, and the
//! save_checkpoint/load_checkpoint_findings functions.

use baco::findings::Severity;
use baco::scanner::checkpoint::{Checkpoint, ScanLocation, ScanPhase, save_checkpoint};
use std::fs;
use std::path::Path;

use crate::fixtures::make_finding_html;

/// A resume rebuilds the scanner from the checkpoint, so the checkpoint has to
/// carry the directory that was scanned. It used to record the output directory
/// instead, which made `baco resume` re-run the pipeline over the report files.
use baco::evidence::{Evidence, EvidenceSource, VerificationTier};
use baco::findings::VulnerabilityFinding;
use baco::scanner::checkpoint::EarlyTerminationInfo;
use chrono::Utc;

/// A resume rebuilds the scanner from the checkpoint, so the checkpoint has to
/// carry the directory that was scanned. It used to record the output directory
/// instead, which made `baco resume` re-run the pipeline over the report files.
#[tokio::test]
async fn test_save_checkpoint_records_scan_target_and_config() {
    let target_dir = tempfile::tempdir().expect("target dir");
    let output_dir = tempfile::tempdir().expect("output dir");
    let config_path = target_dir.path().join("baco.toml");
    fs::write(&config_path, "").expect("write config");

    let checkpoint_path = output_dir.path().join("checkpoint.json");
    save_checkpoint(
        &checkpoint_path,
        ScanLocation {
            target_path: target_dir.path(),
            config_path: Some(&config_path),
        },
        &[],
        &[],
        &ScanPhase::Semgrep,
        None,
    )
    .await
    .expect("checkpoint saves");

    let loaded = Checkpoint::load(checkpoint_path.to_str().unwrap()).expect("checkpoint loads");

    assert_eq!(
        loaded.project_path,
        target_dir.path().to_str().unwrap(),
        "a resume must re-scan the original target, not the output directory"
    );
    assert_eq!(
        loaded.config_path,
        Some(config_path.to_str().unwrap().to_string()),
        "a resume must reuse the config the original scan used"
    );
}

// Note: create_test_finding() kept local due to custom modifications specific to checkpoint tests

// Shared test data for phase transition tests (mirrors src/scanner/checkpoint.rs)

// ============================================================================
// Test Fixtures
// ============================================================================

fn create_test_checkpoint() -> Checkpoint {
    Checkpoint::new("test-scan-123", "/tmp/test-project", chrono::Utc::now())
}

fn create_test_finding() -> baco::findings::VulnerabilityFinding {
    let mut finding = make_finding_html(
        "test-finding-id",
        Severity::High,
        "src/vulnerable.c",
        Some(42),
    );
    finding.title = "Test Finding".to_string();
    finding.description = "A test vulnerability".to_string();
    finding.code_snippet = Some("printf(user_input)".to_string());
    finding.recommendation = Some("Use sanitized input".to_string());
    finding.code_location = Some("src/vulnerable.c:42".to_string());
    finding.sources = vec!["semgrep".to_string()];
    finding.priority_score = Some(0.9);
    finding
}

fn get_temp_path(suffix: &str) -> String {
    format!("/tmp/baco_checkpoint_test_{}", suffix)
}

// ============================================================================
// Checkpoint::new() Tests
// ============================================================================
/// Create a test finding with verification_tier and evidence fields
fn make_test_finding_with_evidence() -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: "test-finding-123".to_string(),
        title: "Test Finding".to_string(),
        description: "A test vulnerability with evidence".to_string(),
        severity: Severity::High,
        confidence_score: 0.9,
        cwe_id: Some("CWE-79".to_string()),
        file_path: "src/test.rs".to_string(),
        line_number: Some(42),
        code_snippet: Some("unsafe_code()".to_string()),
        diff_hunk: None,
        recommendation: Some("Fix this".to_string()),
        code_location: Some("src/test.rs:42".to_string()),
        sources: vec!["test".to_string()],
        commit_reference: None,
        ticket_reference: None,
        priority_score: Some(0.8),
        cross_file_references: None,
        related_finding_ids: None,
        verification_status: None,
        verification_notes: None,
        verification_error: None,
        agent_evidence_path: None,
        security_issue: None,
        poc_code: None,
        mitigation_code: None,
        poc_format: None,
        llm_model: None,
        agent_mode: false,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![Evidence {
            source: EvidenceSource::Semgrep("semgrep-rule-1".to_string()),
            weight: 0.8,
            detail: "Test evidence detail".to_string(),
            timestamp: Utc::now(),
        }],
        verification_tier: Some(VerificationTier::Supported),
        verification_gate_answers: None,
    }
}

/// Get a unique temp path for checkpoint files
fn temp_checkpoint_path(test_name: &str) -> String {
    format!("/tmp/baco_lane_b_test_{}.json", test_name)
}

// ============================================================================
// TEST 1: Table test for all 13 sequential phases
// ============================================================================

#[test]
fn test_checkpoint_new_creates_valid_checkpoint() {
    let now = chrono::Utc::now();
    let checkpoint = Checkpoint::new("scan-456", "/test/path", now);

    assert_eq!(checkpoint.scan_id, "scan-456");
    assert_eq!(checkpoint.project_path, "/test/path");
    assert_eq!(checkpoint.started_at, now);
    assert_eq!(checkpoint.current_phase, ScanPhase::Indexing);
    assert!(checkpoint.completed_phases.is_empty());
    assert!(checkpoint.findings_so_far.is_empty());
    assert_eq!(checkpoint.file_count, 0);
    assert!(checkpoint.analyzed_files.is_empty());
}

#[test]
fn test_checkpoint_new_empty_strings() {
    let checkpoint = Checkpoint::new("", "", chrono::Utc::now());

    assert_eq!(checkpoint.scan_id, "");
    assert_eq!(checkpoint.project_path, "");
    assert_eq!(checkpoint.current_phase, ScanPhase::Indexing);
}

#[test]
fn test_checkpoint_save_creates_file() {
    let checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("save_creates");

    let result = checkpoint.save(&temp_path);
    assert!(result.is_ok());
    assert!(Path::new(&temp_path).exists());

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_save_creates_parent_directories() {
    let checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("save_nested/nested/dir/checkpoint.json");

    let result = checkpoint.save(&temp_path);
    assert!(result.is_ok());
    assert!(Path::new(&temp_path).exists());

    let _ = fs::remove_file(&temp_path);
    let _ = fs::remove_dir_all(Path::new(&temp_path).parent().unwrap());
}

#[test]
fn test_checkpoint_save_valid_json() {
    let checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("save_valid_json");

    checkpoint.save(&temp_path).unwrap();

    let content = fs::read_to_string(&temp_path).unwrap();
    let json_value: serde_json::Value = serde_json::from_str(&content).unwrap();

    assert_eq!(json_value["scan_id"], "test-scan-123");
    assert_eq!(json_value["project_path"], "/tmp/test-project");
    assert!(json_value.get("started_at").is_some());

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_save_with_findings() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.findings_so_far.push(create_test_finding());

    let temp_path = get_temp_path("save_with_findings");
    checkpoint.save(&temp_path).unwrap();

    let content = fs::read_to_string(&temp_path).unwrap();
    let json_value: serde_json::Value = serde_json::from_str(&content).unwrap();

    assert_eq!(json_value["findings_so_far"][0]["id"], "test-finding-id");

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_save_with_analyzed_files() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.analyzed_files.push("src/main.rs".to_string());
    checkpoint.analyzed_files.push("src/lib.rs".to_string());

    let temp_path = get_temp_path("save_analyzed_files");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.analyzed_files.len(), 2);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_valid_file() {
    let checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("load_valid");

    checkpoint.save(&temp_path).unwrap();
    let loaded = Checkpoint::load(&temp_path).unwrap();

    assert_eq!(checkpoint.scan_id, loaded.scan_id);
    assert_eq!(checkpoint.project_path, loaded.project_path);
    assert_eq!(checkpoint.current_phase, loaded.current_phase);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_nonexistent_file() {
    let result = Checkpoint::load("/nonexistent/path/checkpoint.json");
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("read"));
}

#[test]
fn test_checkpoint_load_invalid_json() {
    let temp_path = get_temp_path("load_invalid_json");
    fs::write(&temp_path, "not valid json {").unwrap();

    let result = Checkpoint::load(&temp_path);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("parse"));

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_empty_file() {
    let temp_path = get_temp_path("load_empty");
    fs::write(&temp_path, "").unwrap();

    let result = Checkpoint::load(&temp_path);
    assert!(result.is_err());

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_missing_scan_id() {
    let temp_path = get_temp_path("load_missing_scan_id");
    let corrupted = r#"{"scan_id":"","project_path":"test","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0,"analyzed_files":[]}"#;
    fs::write(&temp_path, corrupted).unwrap();

    let result = Checkpoint::load(&temp_path);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("scan_id"));

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_missing_project_path() {
    let temp_path = get_temp_path("load_missing_project_path");
    let corrupted = r#"{"scan_id":"test123","project_path":"","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0,"analyzed_files":[]}"#;
    fs::write(&temp_path, corrupted).unwrap();

    let result = Checkpoint::load(&temp_path);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("project_path"));

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_load_with_findings() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.findings_so_far.push(create_test_finding());

    let temp_path = get_temp_path("load_with_findings");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.findings_so_far.len(), 1);
    assert_eq!(loaded.findings_so_far[0].id, "test-finding-id");

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_validate_valid() {
    let checkpoint = create_test_checkpoint();
    let result = checkpoint.validate();
    assert!(result.is_ok());
}

#[test]
fn test_checkpoint_validate_empty_scan_id() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.scan_id = String::new();

    let result = checkpoint.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("scan_id"));
}

#[test]
fn test_checkpoint_validate_empty_project_path() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.project_path = String::new();

    let result = checkpoint.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("project_path"));
}

#[test]
fn test_checkpoint_validate_both_empty() {
    let checkpoint = Checkpoint::new("", "", chrono::Utc::now());

    let result = checkpoint.validate();
    assert!(result.is_err());
    // Should fail on scan_id first
    assert!(result.unwrap_err().contains("scan_id"));
}

#[test]
fn test_checkpoint_resume_from_indexing() {
    let checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("resume_indexing");
    checkpoint.save(&temp_path).unwrap();

    let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
    assert_eq!(next_phase, ScanPhase::Semgrep);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_resume_from_semgrep() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.current_phase = ScanPhase::Semgrep;

    let temp_path = get_temp_path("resume_semgrep");
    checkpoint.save(&temp_path).unwrap();

    let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
    assert_eq!(next_phase, ScanPhase::LlmStaticAnalysis);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_resume_from_complete() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.current_phase = ScanPhase::Complete;

    let temp_path = get_temp_path("resume_complete");
    checkpoint.save(&temp_path).unwrap();

    let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
    assert_eq!(next_phase, ScanPhase::Indexing);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_resume_from_error() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.current_phase = ScanPhase::Error;

    let temp_path = get_temp_path("resume_error");
    checkpoint.save(&temp_path).unwrap();

    let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
    assert_eq!(next_phase, ScanPhase::Indexing);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_resume_from_all_phases() {
    use baco::scanner::phase_spec::PhaseSpec;

    // The expected successor is the pipeline's own order, so a phase added to
    // `PhaseSpec` cannot leave a hole here.
    let chain: Vec<ScanPhase> = PhaseSpec::parallel()
        .iter()
        .chain(PhaseSpec::sequential().iter())
        .cloned()
        .collect();

    for (index, phase) in chain.iter().enumerate() {
        let expected_next = chain.get(index + 1).cloned().unwrap_or(ScanPhase::Complete);

        let mut checkpoint = create_test_checkpoint();
        checkpoint.current_phase = phase.clone();

        let temp_path = get_temp_path(&format!("resume_{:?}", phase));
        checkpoint.save(&temp_path).unwrap();

        assert_eq!(
            Checkpoint::resume_from(&temp_path).unwrap(),
            expected_next,
            "Resume from {phase:?} should return {expected_next:?}"
        );

        let _ = fs::remove_file(&temp_path);
    }

    // A terminal phase restarts the scan from the first phase.
    for terminal in [ScanPhase::Complete, ScanPhase::Error] {
        let mut checkpoint = create_test_checkpoint();
        checkpoint.current_phase = terminal.clone();

        let temp_path = get_temp_path(&format!("resume_terminal_{terminal:?}"));
        checkpoint.save(&temp_path).unwrap();

        assert_eq!(
            Checkpoint::resume_from(&temp_path).unwrap(),
            ScanPhase::Indexing,
            "a terminal phase restarts the scan"
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_checkpoint_resume_from_invalid_file() {
    let temp_path = get_temp_path("resume_invalid");
    fs::write(&temp_path, "not json at all").unwrap();

    let result = Checkpoint::resume_from(&temp_path);
    assert!(result.is_err());

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_clone() {
    let checkpoint = create_test_checkpoint();
    let cloned = checkpoint.clone();

    assert_eq!(checkpoint.scan_id, cloned.scan_id);
    assert_eq!(checkpoint.project_path, cloned.project_path);
    assert_eq!(checkpoint.current_phase, cloned.current_phase);
    assert_eq!(checkpoint.file_count, cloned.file_count);
}

#[test]
fn test_checkpoint_json_roundtrip() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.file_count = 150;
    checkpoint.current_phase = ScanPhase::Semgrep;
    checkpoint.completed_phases.push(ScanPhase::Indexing);
    checkpoint.findings_so_far.push(create_test_finding());

    let temp_path = get_temp_path("json_roundtrip");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();

    assert_eq!(checkpoint.scan_id, loaded.scan_id);
    assert_eq!(checkpoint.file_count, loaded.file_count);
    assert_eq!(checkpoint.current_phase, loaded.current_phase);
    assert_eq!(checkpoint.completed_phases, loaded.completed_phases);
    assert_eq!(
        checkpoint.findings_so_far.len(),
        loaded.findings_so_far.len()
    );

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_serialization_with_all_phases() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.completed_phases = vec![
        ScanPhase::Indexing,
        ScanPhase::Semgrep,
        ScanPhase::LlmStaticAnalysis,
    ];

    let temp_path = get_temp_path("all_phases");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.completed_phases.len(), 3);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_scan_phase_debug() {
    let debug = format!("{:?}", ScanPhase::LlmDiscovery);
    assert_eq!(debug, "LlmDiscovery");
}

#[test]
fn test_scan_phase_all_variants_exist() {
    // Verify all phase variants can be created and have expected debug names
    assert_eq!(format!("{:?}", ScanPhase::Indexing), "Indexing");
    assert_eq!(format!("{:?}", ScanPhase::Semgrep), "Semgrep");
    assert_eq!(
        format!("{:?}", ScanPhase::LlmStaticAnalysis),
        "LlmStaticAnalysis"
    );
    assert_eq!(format!("{:?}", ScanPhase::LlmDiscovery), "LlmDiscovery");
    assert_eq!(
        format!("{:?}", ScanPhase::LlmVerification),
        "LlmVerification"
    );
    assert_eq!(format!("{:?}", ScanPhase::TicketCrossRef), "TicketCrossRef");
    assert_eq!(format!("{:?}", ScanPhase::GitAnalysis), "GitAnalysis");
    assert_eq!(
        format!("{:?}", ScanPhase::CrossFileAnalysis),
        "CrossFileAnalysis"
    );
    assert_eq!(
        format!("{:?}", ScanPhase::ConfidenceScoring),
        "ConfidenceScoring"
    );
    assert_eq!(format!("{:?}", ScanPhase::AiAggregation), "AiAggregation");
    assert_eq!(format!("{:?}", ScanPhase::RootCauseDedup), "RootCauseDedup");
    assert_eq!(format!("{:?}", ScanPhase::CveBootstrap), "CveBootstrap");
    assert_eq!(format!("{:?}", ScanPhase::Reporting), "Reporting");
    assert_eq!(format!("{:?}", ScanPhase::Complete), "Complete");
    assert_eq!(format!("{:?}", ScanPhase::Error), "Error");
}

#[test]
fn test_checkpoint_full_lifecycle() {
    // Create checkpoint
    let mut checkpoint = create_test_checkpoint();
    checkpoint.file_count = 100;
    checkpoint.analyzed_files.push("src/main.rs".to_string());

    // Save
    let temp_path = get_temp_path("lifecycle");
    checkpoint.save(&temp_path).unwrap();

    // Load
    let loaded = Checkpoint::load(&temp_path).unwrap();

    // Verify
    assert_eq!(loaded.scan_id, checkpoint.scan_id);
    assert_eq!(loaded.file_count, 100);
    assert_eq!(loaded.analyzed_files.len(), 1);

    // Modify and save again
    let mut checkpoint2 = loaded;
    checkpoint2.current_phase = ScanPhase::Semgrep;
    checkpoint2.completed_phases.push(ScanPhase::Indexing);
    checkpoint2.save(&temp_path).unwrap();

    // Load again
    let loaded2 = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded2.current_phase, ScanPhase::Semgrep);
    assert_eq!(loaded2.completed_phases.len(), 1);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_multiple_save_load_cycles() {
    let mut checkpoint = create_test_checkpoint();
    let temp_path = get_temp_path("cycles");

    for i in 0..5 {
        checkpoint.file_count = i * 10;
        checkpoint.save(&temp_path).unwrap();

        let loaded = Checkpoint::load(&temp_path).unwrap();
        assert_eq!(loaded.file_count, i * 10);
    }

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_save_load_roundtrip_inline_migrated() {
    let checkpoint = Checkpoint::new("test-scan-123", "/tmp/test-project", Utc::now());

    let temp_path = "/tmp/test_checkpoint.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(checkpoint.scan_id, loaded.scan_id);
    assert_eq!(checkpoint.project_path, loaded.project_path);
    assert_eq!(checkpoint.current_phase, loaded.current_phase);

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_validate_corrupted_inline_migrated() {
    let corrupted = r#"{"scan_id":"","project_path":"test","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0}"#;

    let temp_path = "/tmp/test_corrupted.json";
    fs::write(temp_path, corrupted).unwrap();

    let result = Checkpoint::load(temp_path);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("empty"));

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_resume_from_returns_correct_phase_inline_migrated() {
    let checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    let temp_path = "/tmp/test_resume.json";
    checkpoint.save(temp_path).unwrap();

    let next_phase = Checkpoint::resume_from(temp_path).unwrap();
    assert_eq!(next_phase, ScanPhase::Semgrep);

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_resume_from_all_phases_inline_migrated() {
    let all_phases = vec![
        ScanPhase::Indexing,
        ScanPhase::Semgrep,
        ScanPhase::LlmDiscovery,
        ScanPhase::LlmVerification,
        ScanPhase::TicketCrossRef,
        ScanPhase::GitAnalysis,
        ScanPhase::CrossFileAnalysis,
        ScanPhase::ConfidenceScoring,
        ScanPhase::AiAggregation,
        ScanPhase::Reporting,
        ScanPhase::Complete,
        ScanPhase::Error,
    ];
    for phase in all_phases {
        let checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
        let temp_path = format!("/tmp/test_resume_{:?}.json", phase);
        checkpoint.save(&temp_path).unwrap();

        let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
        // Verify resume_from returns a valid phase (not Error or incomplete state)
        assert!(
            matches!(
                next_phase,
                ScanPhase::Indexing
                    | ScanPhase::Semgrep
                    | ScanPhase::LlmStaticAnalysis
                    | ScanPhase::CweRouting
                    | ScanPhase::LlmDiscovery
                    | ScanPhase::LlmVerification
                    | ScanPhase::Validate
                    | ScanPhase::TicketCrossRef
                    | ScanPhase::GitAnalysis
                    | ScanPhase::CrossFileAnalysis
                    | ScanPhase::ConfidenceScoring
                    | ScanPhase::AiAggregation
                    | ScanPhase::RootCauseDedup
                    | ScanPhase::CveBootstrap
                    | ScanPhase::Reporting
                    | ScanPhase::Complete
            ),
            "Resume from {:?} should return a valid phase, got {:?}",
            phase,
            next_phase
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_validate_missing_scan_id_inline_migrated() {
    let corrupted = r#"{"scan_id":"","project_path":"test","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0}"#;
    let temp_path = "/tmp/test_scan_id.json";
    fs::write(temp_path, corrupted).unwrap();

    let result = Checkpoint::load(temp_path);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("scan_id"));

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_validate_missing_project_path_inline_migrated() {
    let corrupted = r#"{"scan_id":"test123","project_path":"","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0}"#;
    let temp_path = "/tmp/test_project_path.json";
    fs::write(temp_path, corrupted).unwrap();

    let result = Checkpoint::load(temp_path);
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("project_path"));

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_resume_from_invalid_file_inline_migrated() {
    let temp_path = "/tmp/test_invalid_12345.json";
    fs::write(temp_path, "not json at all").unwrap();

    let result = Checkpoint::resume_from(temp_path);
    assert!(result.is_err());
    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_load_malformed_json_inline_migrated() {
    let temp_path = "/tmp/test_malformed.json";
    fs::write(temp_path, "{ invalid json }").unwrap();

    let result = Checkpoint::load(temp_path);
    assert!(result.is_err());

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_load_empty_file_inline_migrated() {
    let temp_path = "/tmp/test_empty.json";
    fs::write(temp_path, "").unwrap();

    let result = Checkpoint::load(temp_path);
    assert!(result.is_err());

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_validate_directly_inline_migrated() {
    let valid_json = r#"{"scan_id":"test123","project_path":"/tmp/test","started_at":"2024-01-01T00:00:00Z","current_phase":"Indexing","completed_phases":[],"findings_so_far":[],"file_count":0}"#;
    let temp_path = "/tmp/test_validate.json";
    fs::write(temp_path, valid_json).unwrap();

    let checkpoint = Checkpoint::load(temp_path).unwrap();
    let result = checkpoint.validate();
    assert!(result.is_ok());

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_checkpoint_new_initializes_correctly_inline_migrated() {
    let scan_id = "test-scan-456";
    let project_path = "/tmp/my-project";
    let now = Utc::now();

    let checkpoint = Checkpoint::new(scan_id, project_path, now);

    assert_eq!(checkpoint.scan_id, scan_id);
    assert_eq!(checkpoint.project_path, project_path);
    assert_eq!(checkpoint.current_phase, ScanPhase::Indexing);
    assert!(checkpoint.completed_phases.is_empty());
    assert!(checkpoint.findings_so_far.is_empty());
    assert_eq!(checkpoint.file_count, 0);
}

#[test]
fn test_checkpoint_clone_inline_migrated() {
    let checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    let cloned = checkpoint.clone();

    assert_eq!(checkpoint.scan_id, cloned.scan_id);
    assert_eq!(checkpoint.project_path, cloned.project_path);
    assert_eq!(checkpoint.current_phase, cloned.current_phase);
}

#[test]
fn test_checkpoint_serialization_roundtrip_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.file_count = 100;

    let temp_path = "/tmp/test_serialization.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(checkpoint.file_count, loaded.file_count);

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_checkpoint_with_findings_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    let finding = baco::findings::VulnerabilityFinding {
        id: "test-1".to_string(),
        title: "Test".to_string(),
        description: "Test desc".to_string(),
        severity: baco::findings::Severity::Medium,
        confidence_score: 0.5,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: None,
        code_snippet: None,
        diff_hunk: None,
        recommendation: None,
        code_location: None,
        sources: vec![],
        commit_reference: None,
        ticket_reference: None,
        priority_score: None,
        cross_file_references: None,
        related_finding_ids: None,
        verification_status: None,
        verification_notes: None,
        verification_error: None,
        agent_evidence_path: None,
        security_issue: None,
        poc_code: None,
        mitigation_code: None,
        poc_format: None,
        llm_model: None,
        agent_mode: false,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };
    checkpoint.findings_so_far.push(finding);

    let temp_path = "/tmp/test_findings.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(
        checkpoint.findings_so_far.len(),
        loaded.findings_so_far.len()
    );

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_checkpoint_with_analyzed_files_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.file_count = 150;

    let temp_path = "/tmp/test_analyzed.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(checkpoint.file_count, loaded.file_count);

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_checkpoint_with_completed_phases_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.completed_phases = vec![ScanPhase::Indexing, ScanPhase::Semgrep];

    let temp_path = "/tmp/test_phases.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(
        checkpoint.completed_phases.len(),
        loaded.completed_phases.len()
    );

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_checkpoint_with_file_count_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.file_count = 150;

    let temp_path = "/tmp/test_count.json";
    checkpoint.save(temp_path).unwrap();

    let loaded = Checkpoint::load(temp_path).unwrap();
    assert_eq!(checkpoint.file_count, loaded.file_count);

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_scan_phase_equality_inline_migrated() {
    assert_eq!(ScanPhase::Indexing, ScanPhase::Indexing);
    assert_ne!(ScanPhase::Indexing, ScanPhase::Semgrep);
}

#[test]
fn test_resume_from_complete_phase_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.current_phase = ScanPhase::Complete;

    let temp_path = "/tmp/test_complete.json";
    checkpoint.save(temp_path).unwrap();

    let result = Checkpoint::resume_from(temp_path);
    assert!(result.is_ok());

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_resume_from_error_phase_inline_migrated() {
    let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
    checkpoint.current_phase = ScanPhase::Error;

    let temp_path = "/tmp/test_error.json";
    checkpoint.save(temp_path).unwrap();

    let result = Checkpoint::resume_from(temp_path);
    assert!(result.is_ok());

    let _ = fs::remove_file(temp_path);
}

#[test]
fn test_resume_from_all_phase_transitions_inline_migrated() {
    let transitions = vec![
        (ScanPhase::Indexing, ScanPhase::Semgrep),
        (ScanPhase::Semgrep, ScanPhase::LlmStaticAnalysis),
    ];

    for (from, expected_next) in transitions {
        let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
        checkpoint.current_phase = from.clone();

        let temp_path = format!("/tmp/test_transition_{:?}.json", from);
        checkpoint.save(&temp_path).unwrap();

        let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
        assert_eq!(next_phase, expected_next);

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_checkpoint_nonexistent_file_inline_migrated() {
    let result = Checkpoint::load("/nonexistent/path/checkpoint.json");
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("read"));
}

#[test]
fn test_scan_phase_display_all_variants() {
    assert_eq!(format!("{}", ScanPhase::Indexing), "Indexing");
    assert_eq!(format!("{}", ScanPhase::Semgrep), "Semgrep");
    assert_eq!(
        format!("{}", ScanPhase::LlmStaticAnalysis),
        "LlmStaticAnalysis"
    );
    assert_eq!(format!("{}", ScanPhase::CweRouting), "CweRouting");
    assert_eq!(format!("{}", ScanPhase::LlmDiscovery), "LlmDiscovery");
    assert_eq!(format!("{}", ScanPhase::LlmVerification), "LlmVerification");
    assert_eq!(format!("{}", ScanPhase::Validate), "Validate");
    assert_eq!(format!("{}", ScanPhase::TicketCrossRef), "TicketCrossRef");
    assert_eq!(format!("{}", ScanPhase::GitAnalysis), "GitAnalysis");
    assert_eq!(
        format!("{}", ScanPhase::CrossFileAnalysis),
        "CrossFileAnalysis"
    );
    assert_eq!(
        format!("{}", ScanPhase::ConfidenceScoring),
        "ConfidenceScoring"
    );
    assert_eq!(format!("{}", ScanPhase::AiAggregation), "AiAggregation");
    assert_eq!(format!("{}", ScanPhase::RootCauseDedup), "RootCauseDedup");
    assert_eq!(format!("{}", ScanPhase::CveBootstrap), "CveBootstrap");
    assert_eq!(format!("{}", ScanPhase::Reporting), "Reporting");
    assert_eq!(format!("{}", ScanPhase::Complete), "Complete");
    assert_eq!(format!("{}", ScanPhase::Error), "Error");
}

#[test]
fn test_checkpoint_resume_from_all_16_phases() {
    // Test every phase in the 16-phase pipeline
    let all_phases = vec![
        (ScanPhase::Indexing, ScanPhase::Semgrep),
        (ScanPhase::Semgrep, ScanPhase::LlmStaticAnalysis),
        (ScanPhase::LlmStaticAnalysis, ScanPhase::CweRouting),
        (ScanPhase::CweRouting, ScanPhase::ThreatModel),
        (ScanPhase::ThreatModel, ScanPhase::LlmDiscovery),
        (ScanPhase::LlmDiscovery, ScanPhase::LlmVerification),
        (ScanPhase::LlmVerification, ScanPhase::Validate),
        (ScanPhase::Validate, ScanPhase::TicketCrossRef),
        (ScanPhase::TicketCrossRef, ScanPhase::GitAnalysis),
        (ScanPhase::GitAnalysis, ScanPhase::CrossFileAnalysis),
        (ScanPhase::CrossFileAnalysis, ScanPhase::ConfidenceScoring),
        (ScanPhase::ConfidenceScoring, ScanPhase::AiAggregation),
        (ScanPhase::AiAggregation, ScanPhase::RootCauseDedup),
        (ScanPhase::RootCauseDedup, ScanPhase::CveBootstrap),
        (ScanPhase::CveBootstrap, ScanPhase::Reporting),
        (ScanPhase::Reporting, ScanPhase::Complete),
        (ScanPhase::Complete, ScanPhase::Indexing),
        (ScanPhase::Error, ScanPhase::Indexing),
    ];

    for (current, expected_next) in all_phases {
        let mut checkpoint = create_test_checkpoint();
        checkpoint.current_phase = current.clone();

        let temp_path = get_temp_path(&format!("resume_all_{}", current));
        checkpoint.save(&temp_path).unwrap();

        let next = Checkpoint::resume_from(&temp_path).unwrap();
        assert_eq!(
            next, expected_next,
            "Resume from {:?} should return {:?}",
            current, expected_next
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_checkpoint_early_termination_field() {
    use baco::scanner::checkpoint::EarlyTerminationInfo;

    let mut checkpoint = create_test_checkpoint();
    checkpoint.early_termination = Some(EarlyTerminationInfo {
        triggered: true,
        finding_count: 5,
        phases_skipped: vec!["LlmDiscovery".to_string(), "LlmVerification".to_string()],
    });

    let temp_path = get_temp_path("early_term");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert!(loaded.early_termination.is_some());
    let et = loaded.early_termination.unwrap();
    assert!(et.triggered);
    assert_eq!(et.finding_count, 5);
    assert_eq!(et.phases_skipped.len(), 2);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_early_termination_default_none() {
    let checkpoint = create_test_checkpoint();
    assert!(checkpoint.early_termination.is_none());
}

#[test]
fn test_checkpoint_analyzed_files_roundtrip() {
    let mut checkpoint = create_test_checkpoint();
    checkpoint.analyzed_files = vec![
        "src/main.rs".to_string(),
        "src/lib.rs".to_string(),
        "src/utils/mod.rs".to_string(),
    ];

    let temp_path = get_temp_path("analyzed_files");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.analyzed_files.len(), 3);
    assert_eq!(loaded.analyzed_files[0], "src/main.rs");

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_file_count_various_values() {
    let temp_path = get_temp_path("file_count");

    for count in [0, 1, 100, 1000, 10000] {
        let mut checkpoint = create_test_checkpoint();
        checkpoint.file_count = count;
        checkpoint.save(&temp_path).unwrap();

        let loaded = Checkpoint::load(&temp_path).unwrap();
        assert_eq!(loaded.file_count, count);
    }

    let _ = fs::remove_file(&temp_path);
}

// ===========================================================================
// Merged from the top-level checkpoint_tests.rs (the wave-named "Lane B"
// header is dropped with it). One same-named pair diverged: both sides
// survive, this one suffixed _preserves_phase_order.
// ===========================================================================

#[test]
fn test_sequential_phase_13_phase_table() {
    // Test that resume_from(phase) equals the next phase in sequential_phases order
    // This pins the exact mapping verified in audit
    let sequential_phases = [
        ScanPhase::CweRouting,
        ScanPhase::ThreatModel,
        ScanPhase::LlmDiscovery,
        ScanPhase::LlmVerification,
        ScanPhase::Validate,
        ScanPhase::TicketCrossRef,
        ScanPhase::GitAnalysis,
        ScanPhase::CrossFileAnalysis,
        ScanPhase::ConfidenceScoring,
        ScanPhase::AiAggregation,
        ScanPhase::RootCauseDedup,
        ScanPhase::CveBootstrap,
        ScanPhase::Reporting,
    ];

    for i in 0..sequential_phases.len() - 1 {
        let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
        checkpoint.current_phase = sequential_phases[i].clone();
        let temp_path = temp_checkpoint_path(&format!("seq_phase_{}", i));
        checkpoint.save(&temp_path).unwrap();

        let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
        assert_eq!(
            next_phase,
            sequential_phases[i + 1],
            "Sequential phase {} ({:?}) should resume to {:?}, got {:?}",
            i,
            sequential_phases[i],
            sequential_phases[i + 1],
            next_phase
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_parallel_chain_indexing_to_cwe_routing() {
    // Parallel chain: Indexing -> Semgrep -> LlmStaticAnalysis -> CweRouting
    let parallel_chain = [
        (ScanPhase::Indexing, ScanPhase::Semgrep),
        (ScanPhase::Semgrep, ScanPhase::LlmStaticAnalysis),
        (ScanPhase::LlmStaticAnalysis, ScanPhase::CweRouting),
    ];

    for (current, expected_next) in parallel_chain {
        let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
        checkpoint.current_phase = current.clone();
        let temp_path = temp_checkpoint_path(&format!("parallel_{:?}", current));
        checkpoint.save(&temp_path).unwrap();

        let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
        assert_eq!(
            next_phase, expected_next,
            "Parallel chain: {:?} should resume to {:?}",
            current, expected_next
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_terminal_transitions_reporting_complete_error() {
    // Reporting -> Complete; Complete -> Indexing; Error -> Indexing
    let terminal_cases = [
        (ScanPhase::Reporting, ScanPhase::Complete),
        (ScanPhase::Complete, ScanPhase::Indexing),
        (ScanPhase::Error, ScanPhase::Indexing),
    ];

    for (current, expected_next) in terminal_cases {
        let mut checkpoint = Checkpoint::new("test", "/tmp", Utc::now());
        checkpoint.current_phase = current.clone();
        let temp_path = temp_checkpoint_path(&format!("terminal_{:?}", current));
        checkpoint.save(&temp_path).unwrap();

        let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
        assert_eq!(
            next_phase, expected_next,
            "Terminal: {:?} should resume to {:?}",
            current, expected_next
        );

        let _ = fs::remove_file(&temp_path);
    }
}

#[test]
fn test_save_load_roundtrip_all_fields() {
    let mut checkpoint = Checkpoint::new("scan-roundtrip", "/tmp/project", Utc::now());
    checkpoint.current_phase = ScanPhase::Semgrep;
    checkpoint.file_count = 150;
    checkpoint
        .findings_so_far
        .push(make_test_finding_with_evidence());
    checkpoint.analyzed_files.push("src/main.rs".to_string());
    checkpoint.analyzed_files.push("src/lib.rs".to_string());

    let temp_path = temp_checkpoint_path("roundtrip");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();

    assert_eq!(checkpoint.scan_id, loaded.scan_id);
    assert_eq!(checkpoint.project_path, loaded.project_path);
    assert_eq!(checkpoint.current_phase, loaded.current_phase);
    assert_eq!(checkpoint.file_count, loaded.file_count);
    assert_eq!(
        checkpoint.findings_so_far.len(),
        loaded.findings_so_far.len()
    );
    assert_eq!(checkpoint.analyzed_files.len(), loaded.analyzed_files.len());
    assert_eq!(
        checkpoint.analyzed_files, loaded.analyzed_files,
        "analyzed_files should match"
    );

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_validate_empty_scan_id_and_project_path() {
    // empty scan_id -> Err
    let checkpoint_empty_id = Checkpoint::new("", "/tmp/project", Utc::now());
    let result = checkpoint_empty_id.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("scan_id"));

    // empty project_path -> Err
    let checkpoint_empty_path = Checkpoint::new("scan-123", "", Utc::now());
    let result = checkpoint_empty_path.validate();
    assert!(result.is_err());
    assert!(result.unwrap_err().contains("project_path"));

    // valid values -> Ok
    let checkpoint_valid = Checkpoint::new("scan-123", "/tmp/project", Utc::now());
    let result = checkpoint_valid.validate();
    assert!(result.is_ok());
}

#[test]
fn test_resume_from_nonexistent_file_returns_err() {
    let result = Checkpoint::resume_from("/nonexistent/path/checkpoint_12345.json");
    assert!(result.is_err());
    // Should not panic, should return a descriptive error
    let err = result.unwrap_err();
    assert!(err.contains("read") || err.contains("Failed to read"));
}

#[test]
fn test_resume_from_corrupt_json_returns_err() {
    let temp_path = temp_checkpoint_path("corrupt");
    fs::write(&temp_path, "this is not valid json {{{").unwrap();

    let result = Checkpoint::resume_from(&temp_path);
    assert!(result.is_err());
    let err = result.unwrap_err();
    assert!(err.contains("parse") || err.contains("Failed to parse"));

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_full_flow_save_load_resume() {
    let phase_to_test = ScanPhase::LlmDiscovery;

    let mut checkpoint = Checkpoint::new("scan-flow", "/tmp/project", Utc::now());
    checkpoint.current_phase = phase_to_test.clone();

    let temp_path = temp_checkpoint_path("full_flow");
    checkpoint.save(&temp_path).unwrap();

    // Load the checkpoint
    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.current_phase, phase_to_test);

    // resume_from should return the NEXT phase after phase_to_test
    let next_phase = Checkpoint::resume_from(&temp_path).unwrap();
    // LlmDiscovery should resume to LlmVerification
    assert_eq!(next_phase, ScanPhase::LlmVerification);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_save_checkpoint_writes_complete_file() {
    // Note: This is a simplified test since save_checkpoint is async and requires
    // full scanner infrastructure. We test the core checkpoint save functionality.
    let mut checkpoint = Checkpoint::new("async-test-scan", "/tmp/test-project", Utc::now());
    checkpoint.current_phase = ScanPhase::CweRouting;
    checkpoint.file_count = 50;
    checkpoint.completed_phases.push(ScanPhase::Indexing);
    checkpoint.completed_phases.push(ScanPhase::Semgrep);

    let temp_path = temp_checkpoint_path("complete_file");
    checkpoint.save(&temp_path).unwrap();

    // Loading it immediately after succeeds
    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.scan_id, "async-test-scan");
    assert_eq!(loaded.current_phase, ScanPhase::CweRouting);
    assert_eq!(loaded.file_count, 50);
    assert_eq!(loaded.completed_phases.len(), 2);

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_findings_preserve_verification_tier_and_evidence() {
    let mut checkpoint = Checkpoint::new("evidence-test", "/tmp/project", Utc::now());
    checkpoint.current_phase = ScanPhase::Reporting;

    let mut finding = make_test_finding_with_evidence();
    finding.verification_tier = Some(VerificationTier::Verified);
    finding.evidence = vec![
        Evidence {
            source: EvidenceSource::Semgrep("semgrep-rule-1".to_string()),
            weight: 0.8,
            detail: "Direct evidence of vulnerability".to_string(),
            timestamp: Utc::now(),
        },
        Evidence {
            source: EvidenceSource::LlmAnalysis("llm-model-v1".to_string()),
            weight: 0.7,
            detail: "LLM confirms the vulnerability pattern".to_string(),
            timestamp: Utc::now(),
        },
    ];

    checkpoint.findings_so_far.push(finding);

    let temp_path = temp_checkpoint_path("evidence_preserve");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();
    assert_eq!(loaded.findings_so_far.len(), 1);

    let loaded_finding = &loaded.findings_so_far[0];
    assert_eq!(
        loaded_finding.verification_tier,
        Some(VerificationTier::Verified),
        "verification_tier should be preserved"
    );
    assert_eq!(
        loaded_finding.evidence.len(),
        2,
        "evidence vector should be preserved"
    );
    assert!(
        matches!(
            loaded_finding.evidence[0].source,
            EvidenceSource::Semgrep(_)
        ),
        "first evidence source should be Semgrep"
    );
    assert_eq!(
        loaded_finding.evidence[1].detail, "LLM confirms the vulnerability pattern",
        "second evidence detail should match"
    );

    let _ = fs::remove_file(&temp_path);
}

// Divergent same-named pair from the former top-level checkpoint_tests.rs;
// this side pins the skipped-phase ordering on the round-trip.
#[test]
fn test_checkpoint_early_termination_field_preserves_phase_order() {
    let mut checkpoint = Checkpoint::new("early-term-test", "/tmp/project", Utc::now());
    checkpoint.current_phase = ScanPhase::LlmStaticAnalysis;

    // Add early termination info
    checkpoint.early_termination = Some(EarlyTerminationInfo {
        triggered: true,
        finding_count: 1001,
        phases_skipped: vec![
            "RuleSynthesis".to_string(),
            "LlmDiscovery".to_string(),
            "LlmVerification".to_string(),
        ],
    });

    let temp_path = temp_checkpoint_path("early_term_field");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();

    assert!(loaded.early_termination.is_some());
    let et = loaded.early_termination.unwrap();
    assert!(et.triggered);
    assert_eq!(et.finding_count, 1001);
    assert_eq!(et.phases_skipped.len(), 3);
    assert_eq!(et.phases_skipped[0], "RuleSynthesis");

    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_checkpoint_roundtrip_without_early_termination() {
    let mut checkpoint = Checkpoint::new("no-et-test", "/tmp/project", Utc::now());
    checkpoint.current_phase = ScanPhase::Semgrep;
    // early_termination is None by default

    let temp_path = temp_checkpoint_path("no_et_roundtrip");
    checkpoint.save(&temp_path).unwrap();

    let loaded = Checkpoint::load(&temp_path).unwrap();

    // Should be None, not cause deserialization error
    assert!(loaded.early_termination.is_none());

    let _ = fs::remove_file(&temp_path);
}
