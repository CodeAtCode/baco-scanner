//! Unit tests for `baco::cli::scan` helper functions.

use baco::checkpoint::ScanPhase;
use baco::cli::scan::{
    checkpoint_path_to_str, finalize_scan_output, format_phase, print_scan_summary, run_dry_run,
};
use baco::config::ScannerConfig;
use baco::findings::{Severity, VulnerabilityFinding};
use std::path::PathBuf;
use tempfile::TempDir;

/// Test `format_phase` with various ScanPhase variants.
#[test]
fn test_format_phase() {
    // Test a few representative phases
    let indexing = format_phase(&ScanPhase::Indexing);
    assert!(!indexing.is_empty());
    assert!(indexing.contains("Indexing"));

    let semgrep = format_phase(&ScanPhase::Semgrep);
    assert!(!semgrep.is_empty());
    assert!(semgrep.contains("Semgrep"));

    let reporting = format_phase(&ScanPhase::Reporting);
    eprintln!("DEBUG: reporting = '{}'", reporting);
    assert!(!reporting.is_empty());
    assert!(reporting.contains("Reporting"));

    // Format should be "N/24 Name"
    assert!(indexing.contains('/'));
    assert!(indexing.contains(' '));
}

/// Test `print_scan_summary` creates findings.json and findings.md.
#[test]
fn test_print_scan_summary() {
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let output_dir = temp_dir.path();

    // Create test findings with different severities
    let findings = vec![
        VulnerabilityFinding {
            id: "test-finding-1".to_string(),
            title: "SQL Injection".to_string(),
            description: "SQL injection vulnerability".to_string(),
            severity: Severity::Critical,
            confidence_score: 0.9,
            file_path: "src/main.rs".to_string(),
            line_number: Some(42),
            code_snippet: Some("execute(query)".to_string()),
            ..Default::default()
        },
        VulnerabilityFinding {
            id: "test-finding-2".to_string(),
            title: "XSS".to_string(),
            description: "Cross-site scripting".to_string(),
            severity: Severity::High,
            confidence_score: 0.8,
            file_path: "src/handler.rs".to_string(),
            line_number: Some(100),
            code_snippet: Some("render(user_input)".to_string()),
            ..Default::default()
        },
        VulnerabilityFinding {
            id: "test-finding-3".to_string(),
            title: "Info Leak".to_string(),
            description: "Information disclosure".to_string(),
            severity: Severity::Medium,
            confidence_score: 0.7,
            file_path: "src/api.rs".to_string(),
            line_number: Some(55),
            code_snippet: Some("dump_debug(data)".to_string()),
            ..Default::default()
        },
    ];

    // Call print_scan_summary with quiet=false to see output
    let result = print_scan_summary(
        &findings,
        output_dir,
        "test-project",
        false, // evidence_gate_enabled
        None,  // config (not needed for this test)
        true,  // quiet
    );

    assert!(result.is_ok(), "print_scan_summary should succeed");

    // Verify findings.json was created
    let findings_path = output_dir.join("findings.json");
    assert!(findings_path.exists(), "findings.json should be created");

    // Verify findings.md was created
    let markdown_path = output_dir.join("findings.md");
    assert!(markdown_path.exists(), "findings.md should be created");

    // Verify findings.json contains the findings
    let json_content = std::fs::read_to_string(&findings_path).unwrap();
    assert!(json_content.contains("test-finding-1"));
    assert!(json_content.contains("test-finding-2"));
    assert!(json_content.contains("test-finding-3"));
}

/// Test `run_dry_run` with a minimal project.
#[test]
fn test_run_dry_run() {
    // Create a temp target directory with a small source file
    let temp_dir = TempDir::new().expect("Failed to create temp dir");
    let target_path = temp_dir.path();

    // Create a simple Rust file
    let source_file = target_path.join("main.rs");
    std::fs::write(&source_file, "fn main() { println!(\"Hello\"); }").unwrap();

    // Create output directory for config
    let output_dir = TempDir::new().expect("Failed to create output temp dir");

    // Create a minimal config
    let mut config = ScannerConfig::default();
    config.project.path = target_path.to_string_lossy().to_string();
    config.project.languages = vec!["rust".to_string()];
    config.output.dir = output_dir.path().to_string_lossy().to_string();
    config.scanner.max_file_size_kb = 512;
    config.scanner.exclude_paths = vec![];

    // Call run_dry_run with quiet=true
    let result = run_dry_run(&config, target_path, true);

    assert!(result.is_ok(), "run_dry_run should succeed");
}

/// Test `checkpoint_path_to_str` with valid UTF-8 path.
#[test]
fn test_checkpoint_path_to_str_valid() {
    let path = PathBuf::from("/tmp/checkpoint.json");
    let result = checkpoint_path_to_str(&path);
    assert!(result.is_ok());
    assert_eq!(result.unwrap(), "/tmp/checkpoint.json");
}

/// Test `checkpoint_path_to_str` with non-UTF8 path (Unix only).
#[test]
#[cfg(unix)]
fn test_checkpoint_path_to_str_invalid_utf8() {
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;

    // Create a non-UTF8 path using raw bytes
    let non_utf8_path = PathBuf::from(OsString::from_vec(vec![0xFF, 0xFE]));
    let result = checkpoint_path_to_str(&non_utf8_path);

    assert!(result.is_err(), "Should return Err for non-UTF8 path");
    let err_msg = result.unwrap_err();
    assert!(err_msg.contains("checkpoint path is not valid UTF-8"));
}

/// Resume-path output tail: findings must pass through the same summary flow as
/// a fresh scan — suppressions applied from the config, findings.json and
/// findings.md written from the filtered set.
#[test]
fn test_finalize_scan_output_applies_suppressions_and_writes_reports() {
    let temp = TempDir::new().expect("temp dir");
    let sup_path = temp.path().join("suppressions.toml");
    std::fs::write(
        &sup_path,
        "[[suppression]]\n\
         file_path = \"src/main.rs\"\n\
         cwe_id = \"CWE-89\"\n\
         reason = \"known false positive: parameterized query upstream\"\n",
    )
    .expect("write suppressions");

    let out_dir = temp.path().join("out");
    std::fs::create_dir_all(&out_dir).expect("create output dir");
    let mut config = ScannerConfig::default();
    config.output.dir = out_dir.to_string_lossy().to_string();
    config.output.evidence_gate = false;
    config.project.name = "resume-project".to_string();
    config.scanner.suppressions_file = Some(sup_path.to_string_lossy().to_string());

    let findings = vec![
        VulnerabilityFinding {
            id: "sup-1".to_string(),
            title: "SQL Injection".to_string(),
            description: "matches the suppression entry".to_string(),
            severity: Severity::Critical,
            confidence_score: 0.9,
            cwe_id: Some("CWE-89".to_string()),
            file_path: "src/main.rs".to_string(),
            line_number: Some(42),
            ..Default::default()
        },
        VulnerabilityFinding {
            id: "keep-1".to_string(),
            title: "XSS".to_string(),
            description: "unrelated finding".to_string(),
            severity: Severity::High,
            confidence_score: 0.8,
            cwe_id: Some("CWE-79".to_string()),
            file_path: "src/handler.rs".to_string(),
            line_number: Some(100),
            ..Default::default()
        },
    ];

    let result = finalize_scan_output(&findings, &config, &out_dir, true);
    assert!(
        result.is_ok(),
        "finalize_scan_output should succeed: {result:?}"
    );

    let json_content =
        std::fs::read_to_string(out_dir.join("findings.json")).expect("findings.json written");
    assert!(json_content.contains("keep-1"), "kept finding must survive");
    assert!(
        !json_content.contains("sup-1"),
        "suppressed finding must not reach findings.json"
    );

    let md_content =
        std::fs::read_to_string(out_dir.join("findings.md")).expect("findings.md written");
    assert!(
        md_content.contains("XSS"),
        "kept finding's title in markdown"
    );
    assert!(
        md_content.contains("**Total Findings:** 1"),
        "markdown counts only kept findings"
    );
    assert!(
        !md_content.contains("SQL Injection"),
        "suppressed finding's title must not reach findings.md"
    );
}
