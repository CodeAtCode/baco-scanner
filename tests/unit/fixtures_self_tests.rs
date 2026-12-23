//! Tests for the fixture builders themselves (moved out of the fixtures
//! module so it stays a pure helper module).

use crate::fixtures::*;
use baco::findings::{Severity, VerificationStatus};

#[test]
fn test_create_test_finding() {
    let finding = create_test_finding("test-sql-injection", "SQL Injection", "src/auth.rs", 42);

    assert_eq!(finding.id, "test-sql-injection");
    assert_eq!(finding.title, "SQL Injection");
    assert_eq!(finding.file_path, "src/auth.rs");
    assert_eq!(finding.line_number, Some(42));
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn test_create_finding_with_params() {
    let finding = create_finding_with_params("custom-id", "XSS", Severity::Medium);

    assert_eq!(finding.id, "custom-id");
    assert_eq!(finding.title, "XSS");
    assert_eq!(finding.severity, Severity::Medium);
}

#[test]
fn test_create_minimal_finding() {
    let finding = create_minimal_finding();

    assert_eq!(finding.id, "test-finding-id");
    assert_eq!(finding.severity, Severity::High);
}

#[test]
fn test_create_complete_finding() {
    let finding = create_complete_finding();

    assert_eq!(finding.id, "complete-finding-id");
    assert!(finding.code_snippet.is_some());
    assert!(finding.recommendation.is_some());
    assert_eq!(
        finding.verification_status,
        Some(VerificationStatus::Confirmed)
    );
}

#[test]
fn test_create_test_findings() {
    let findings = create_test_findings(5);

    assert_eq!(findings.len(), 5);
    for (i, finding) in findings.iter().enumerate() {
        assert_eq!(finding.id, format!("test-finding-{}", i));
    }
}

#[test]
fn test_create_test_config() {
    let config = create_test_config();

    assert_eq!(config.project.name, "test-project");
}

#[test]
fn test_create_test_scanner() {
    let (scanner, temp_dir) = create_test_scanner();

    assert!(temp_dir.path().exists());
    assert_eq!(scanner.target_path(), temp_dir.path());
}

#[test]
fn test_shared_temp_dir() {
    let temp_dir = shared_temp_dir();

    assert!(temp_dir.path().exists());
    assert!(temp_dir.path().is_dir());
}

#[test]
fn test_create_subdir_in_shared() {
    let subdir = create_subdir_in_shared("test_subdir_123");

    assert!(subdir.path().exists());
    assert!(subdir.path().is_dir());
}

#[test]
fn test_create_test_project_stack() {
    let stack = create_test_project_stack();

    assert_eq!(stack.languages, vec!["rust".to_string()]);
    assert!(stack.frameworks.is_empty());
}

#[test]
fn test_create_test_progress_bar() {
    let pb = create_test_progress_bar();

    // Just verify it was created without panicking
    assert!(pb.position() <= 100);
}
