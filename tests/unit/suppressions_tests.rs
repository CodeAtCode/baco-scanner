use baco::config::ScannerConfig;
use baco::findings::{Severity, VulnerabilityFinding};
use baco::scanner::suppressions::{self, SuppressionEntry};
use std::fs;
use std::path::PathBuf;

/// Generate a unique temp file path for testing.
fn temp_suppressions_path() -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "baco-suppressions-test-{}-{seq:x}",
        std::process::id()
    ))
}

/// Create a test finding with the given parameters.
fn make_finding(
    file_path: &str,
    line_number: Option<u32>,
    cwe_id: Option<&str>,
) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: "test-finding".to_string(),
        title: "Test Finding".to_string(),
        description: "Test description".to_string(),
        severity: Severity::Medium,
        confidence_score: 0.8,
        cwe_id: cwe_id.map(String::from),
        file_path: file_path.to_string(),
        line_number,
        code_snippet: None,
        diff_hunk: None,
        recommendation: None,
        code_location: None,
        sources: Vec::new(),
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
        evidence: Vec::new(),
        verification_tier: None,
        verification_gate_answers: None,
    }
}

// ============================================================================
// Load Tests
// ============================================================================

#[test]
fn test_load_valid_file_with_two_entries() {
    let temp_path = temp_suppressions_path();
    let toml_content = r#"
[[suppression]]
file_path = "src/lib_json/json_value.cpp"
cwe_id = "CWE-120"
line = 128
reason = "destination size clamped by preceding malloc"

[[suppression]]
file_path = "src/utils.cpp"
cwe_id = "CWE-79"
reason = "output is escaped before rendering"
"#;

    fs::write(&temp_path, toml_content).expect("Failed to write temp file");

    let result = suppressions::load(&temp_path);
    assert!(result.is_ok(), "Expected Ok, got: {:?}", result);

    let entries = result.unwrap();
    assert_eq!(entries.len(), 2, "Expected 2 entries");

    // First entry
    assert_eq!(entries[0].file_path, "src/lib_json/json_value.cpp");
    assert_eq!(entries[0].cwe_id, "CWE-120");
    assert_eq!(entries[0].line, Some(128));
    assert_eq!(
        entries[0].reason,
        "destination size clamped by preceding malloc"
    );

    // Second entry
    assert_eq!(entries[1].file_path, "src/utils.cpp");
    assert_eq!(entries[1].cwe_id, "CWE-79");
    assert_eq!(entries[1].line, None);
    assert_eq!(entries[1].reason, "output is escaped before rendering");

    // Cleanup
    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_load_missing_reason() {
    let temp_path = temp_suppressions_path();
    let toml_content = r#"
[[suppression]]
file_path = "src/test.cpp"
cwe_id = "CWE-120"
line = 42
"#;

    fs::write(&temp_path, toml_content).expect("Failed to write temp file");

    let result = suppressions::load(&temp_path);
    assert!(result.is_err(), "Expected Err for missing reason");

    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains(&*temp_path.to_string_lossy()),
        "Error should contain path: {}",
        err_msg
    );
    assert!(
        err_msg.contains("0"),
        "Error should contain entry index: {}",
        err_msg
    );
    assert!(
        err_msg.contains("reason"),
        "Error should mention reason: {}",
        err_msg
    );

    // Cleanup
    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_load_nonexistent_path() {
    let temp_path = PathBuf::from("/tmp/nonexistent-suppressions-99999.toml");

    let result = suppressions::load(&temp_path);
    assert!(result.is_err(), "Expected Err for nonexistent path");

    let err_msg = result.unwrap_err();
    assert!(
        err_msg.contains(&*temp_path.to_string_lossy()),
        "Error should contain path: {}",
        err_msg
    );

    // Cleanup (in case file exists from previous run)
    let _ = fs::remove_file(&temp_path);
}

// ============================================================================
// Matches Tests
// ============================================================================

#[test]
fn test_matches_suffix_path_match() {
    let entry = SuppressionEntry {
        file_path: "src/lib_json/json_value.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test".to_string(),
    };

    // Finding path ends with entry file_path
    let finding = make_finding(
        "/tmp/jsoncpp/src/lib_json/json_value.cpp",
        Some(100),
        Some("CWE-120"),
    );
    assert!(
        suppressions::matches(&entry, &finding),
        "Should match suffix path"
    );
}

#[test]
fn test_matches_full_path_equality() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test".to_string(),
    };

    let finding = make_finding("src/test.cpp", Some(100), Some("CWE-120"));
    assert!(
        suppressions::matches(&entry, &finding),
        "Should match full path equality"
    );
}

#[test]
fn test_matches_different_suffix() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test".to_string(),
    };

    let finding = make_finding("src/other/test.cpp", Some(100), Some("CWE-120"));
    assert!(
        !suppressions::matches(&entry, &finding),
        "Should not match different suffix"
    );
}

#[test]
fn test_matches_cwe_prefix() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test".to_string(),
    };

    // Finding has full CWE description
    let finding = make_finding(
        "src/test.cpp",
        Some(100),
        Some("CWE-120: Buffer Copy without Checking Size of Input"),
    );
    assert!(
        suppressions::matches(&entry, &finding),
        "Should match CWE prefix"
    );

    // Different CWE
    let finding2 = make_finding("src/test.cpp", Some(100), Some("CWE-121"));
    assert!(
        !suppressions::matches(&entry, &finding2),
        "Should not match different CWE"
    );
}

#[test]
fn test_matches_line_tolerance_within() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: Some(128),
        reason: "test".to_string(),
    };

    // Finding line 133 is within ±5 of entry line 128
    let finding = make_finding("src/test.cpp", Some(133), Some("CWE-120"));
    assert!(
        suppressions::matches(&entry, &finding),
        "Should match within tolerance (133 - 128 = 5)"
    );

    // Finding line 123 is within ±5 of entry line 128
    let finding2 = make_finding("src/test.cpp", Some(123), Some("CWE-120"));
    assert!(
        suppressions::matches(&entry, &finding2),
        "Should match within tolerance (128 - 123 = 5)"
    );
}

#[test]
fn test_matches_line_tolerance_outside() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: Some(128),
        reason: "test".to_string(),
    };

    // Finding line 134 is outside ±5 of entry line 128
    let finding = make_finding("src/test.cpp", Some(134), Some("CWE-120"));
    assert!(
        !suppressions::matches(&entry, &finding),
        "Should not match outside tolerance (134 - 128 = 6)"
    );

    // Finding line 122 is outside ±5 of entry line 128
    let finding2 = make_finding("src/test.cpp", Some(122), Some("CWE-120"));
    assert!(
        !suppressions::matches(&entry, &finding2),
        "Should not match outside tolerance (128 - 122 = 6)"
    );
}

#[test]
fn test_matches_entry_line_finding_none() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: Some(128),
        reason: "test".to_string(),
    };

    // Finding has no line number; entry has line constraint
    let finding = make_finding("src/test.cpp", None, Some("CWE-120"));
    assert!(
        !suppressions::matches(&entry, &finding),
        "Finding with line_number=None should not match line-constrained entry"
    );
}

#[test]
fn test_matches_entry_no_line_finding_none() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test".to_string(),
    };

    // Both have no line constraint
    let finding = make_finding("src/test.cpp", None, Some("CWE-120"));
    assert!(
        suppressions::matches(&entry, &finding),
        "Entry with line=None should match finding with line_number=None"
    );
}

// ============================================================================
// Apply Tests
// ============================================================================

#[test]
fn test_apply_one_suppressed_two_kept() {
    let entry = SuppressionEntry {
        file_path: "src/test.cpp".to_string(),
        cwe_id: "CWE-120".to_string(),
        line: None,
        reason: "test suppression".to_string(),
    };

    // Three findings: first matches, others don't
    let findings = vec![
        make_finding("src/test.cpp", Some(100), Some("CWE-120")),
        make_finding("src/other.cpp", Some(100), Some("CWE-120")),
        make_finding("src/test.cpp", Some(200), Some("CWE-79")),
    ];

    let (kept, suppressed_count) = suppressions::apply(findings, &[entry]);

    assert_eq!(suppressed_count, 1, "Should suppress exactly 1 finding");
    assert_eq!(kept.len(), 2, "Should keep exactly 2 findings");

    // Verify kept findings by file+line identity
    assert_eq!(kept[0].file_path, "src/other.cpp");
    assert_eq!(kept[0].line_number, Some(100));
    assert_eq!(kept[1].file_path, "src/test.cpp");
    assert_eq!(kept[1].line_number, Some(200));
}

#[test]
fn test_apply_empty_entries_all_kept() {
    let findings = vec![
        make_finding("src/test.cpp", Some(100), Some("CWE-120")),
        make_finding("src/other.cpp", Some(200), Some("CWE-79")),
    ];

    let (kept, suppressed_count) = suppressions::apply(findings, &[]);

    assert_eq!(
        suppressed_count, 0,
        "Should suppress 0 findings with empty entries"
    );
    assert_eq!(kept.len(), 2, "Should keep all findings");
}

// ============================================================================
// Config Validation Tests
// ============================================================================

#[test]
fn test_config_suppressions_file_missing_path() {
    let temp_path = temp_suppressions_path();
    let toml_content = format!(
        r#"
[project]
name = "test"
path = "."
languages = ["c"]

[scanner]
suppressions_file = "{}"

[llm.phases.discovery]
base_url = "http://test.local"
model = "test"
"#,
        temp_path.to_string_lossy()
    );

    // Write to a temp config file
    let config_path = temp_suppressions_path().with_extension("config.toml");
    fs::write(&config_path, toml_content).expect("Failed to write config");

    // Ensure the suppressions file does NOT exist
    assert!(
        !temp_path.exists(),
        "Temp suppressions file should not exist"
    );

    let result = ScannerConfig::from_file(config_path.to_str().unwrap());
    assert!(result.is_ok(), "Config should parse successfully");

    let config = result.unwrap();

    // Validate should fail because suppressions file doesn't exist
    let validate_result = config.validate();
    assert!(
        validate_result.is_err(),
        "Validation should fail for missing suppressions file"
    );

    let err = validate_result.unwrap_err();
    let err_msg = format!("{:?}", err);
    assert!(
        err_msg.contains(&*temp_path.to_string_lossy()),
        "Error should contain suppressions path: {}",
        err_msg
    );

    // Cleanup
    let _ = fs::remove_file(&config_path);
    let _ = fs::remove_file(&temp_path);
}

#[test]
fn test_config_suppressions_file_existing_path() {
    let temp_suppressions_path = temp_suppressions_path();
    let temp_config_path = temp_suppressions_path.with_extension("config.toml");

    // Create the suppressions file
    fs::write(&temp_suppressions_path, "").expect("Failed to write suppressions file");

    let toml_content = format!(
        r#"
[project]
name = "test"
path = "."
languages = ["c"]

[scanner]
suppressions_file = "{}"

[llm.phases.discovery]
base_url = "http://test.local"
model = "test"
"#,
        temp_suppressions_path.to_string_lossy()
    );

    fs::write(&temp_config_path, toml_content).expect("Failed to write config");

    let result = ScannerConfig::from_file(temp_config_path.to_str().unwrap());
    assert!(result.is_ok(), "Config should parse successfully");

    let config = result.unwrap();

    // Validate should succeed because suppressions file exists
    let validate_result = config.validate();
    assert!(
        validate_result.is_ok(),
        "Validation should succeed when suppressions file exists: {:?}",
        validate_result
    );

    // Cleanup
    let _ = fs::remove_file(&temp_config_path);
    let _ = fs::remove_file(&temp_suppressions_path);
}

#[test]
fn test_config_suppressions_file_empty_string() {
    let toml_content = r#"
[project]
name = "test"
path = "."
languages = ["c"]

[scanner]
suppressions_file = ""

[llm.phases.discovery]
base_url = "http://test.local"
model = "test"
"#;

    let config_path = temp_suppressions_path().with_extension("config.toml");
    fs::write(&config_path, toml_content).expect("Failed to write config");

    let result = ScannerConfig::from_file(config_path.to_str().unwrap());
    assert!(result.is_ok(), "Config should parse successfully");

    let config = result.unwrap();

    // Validate should fail because suppressions_file is empty
    let validate_result = config.validate();
    assert!(
        validate_result.is_err(),
        "Validation should fail for empty suppressions_file"
    );

    let err = validate_result.unwrap_err();
    let err_msg = format!("{:?}", err);
    assert!(
        err_msg.contains("scanner.suppressions_file"),
        "Error should mention suppressions_file field: {}",
        err_msg
    );

    // Cleanup
    let _ = fs::remove_file(&config_path);
}

fn entry(file_path: &str, cwe_id: &str) -> SuppressionEntry {
    SuppressionEntry {
        file_path: file_path.to_string(),
        cwe_id: cwe_id.to_string(),
        line: None,
        reason: "test".to_string(),
    }
}

#[test]
fn test_matches_cwe_number_is_not_cut_short() {
    // CWE-79 (XSS) must not hide CWE-798 (hard-coded credentials)
    let xss = entry("src/app.py", "CWE-79");
    for cwe in ["CWE-798", "CWE-798: Use of Hard-coded Credentials"] {
        let finding = make_finding("src/app.py", Some(10), Some(cwe));
        assert!(!suppressions::matches(&xss, &finding), "{cwe} was hidden");
    }
    for cwe in ["CWE-79", "CWE-79: Cross-site Scripting", "CWE-79 (XSS)"] {
        let finding = make_finding("src/app.py", Some(10), Some(cwe));
        assert!(suppressions::matches(&xss, &finding), "{cwe} was kept");
    }

    // An entry that does not end in a number stays a plain prefix
    let any = entry("src/app.py", "CWE-");
    let finding = make_finding("src/app.py", Some(10), Some("CWE-798"));
    assert!(suppressions::matches(&any, &finding));
}

#[test]
fn test_matches_path_suffix_starts_at_a_component() {
    let db = entry("db.rs", "CWE-89");
    for path in ["src/mydb.rs", "mydb.rs"] {
        let finding = make_finding(path, Some(10), Some("CWE-89"));
        assert!(!suppressions::matches(&db, &finding), "{path} was hidden");
    }
    for path in ["db.rs", "src/db.rs", "/repo/src/db.rs"] {
        let finding = make_finding(path, Some(10), Some("CWE-89"));
        assert!(suppressions::matches(&db, &finding), "{path} was kept");
    }

    let nested = entry("src/db.rs", "CWE-89");
    let finding = make_finding("lib/other_src/db.rs", Some(10), Some("CWE-89"));
    assert!(!suppressions::matches(&nested, &finding));

    // A leading slash already marks the start of a component
    let anchored = entry("/src/db.rs", "CWE-89");
    let finding = make_finding("/repo/src/db.rs", Some(10), Some("CWE-89"));
    assert!(suppressions::matches(&anchored, &finding));
}
