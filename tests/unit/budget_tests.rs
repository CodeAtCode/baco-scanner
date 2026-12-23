//! Budget estimator tests

use baco::config::PriorityConfig;
use baco::config::phases::BudgetConfig;
use baco::scanner::phases::llm_phases::static_analysis::compute_file_priority_score;
use std::collections::HashMap;
use std::path::PathBuf;

// ============================================================================
// Priority & Budget Config Tests (from budget_chunk_tests.rs)
// ============================================================================

#[test]
fn test_priority_config_defaults() {
    let config = PriorityConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.git_recent_boost, 2.0);
    assert_eq!(config.entry_point_boost, 1.5);
    assert_eq!(config.small_file_boost, 1.2);
}

#[test]
fn test_budget_config_defaults() {
    let config = BudgetConfig::default();
    assert!(!config.enabled);
    assert_eq!(config.max_llm_calls, 200);
    assert_eq!(config.reserve_percent_for_high_risk, 20);
}

#[test]
fn test_priority_config_toml_parse() {
    let toml_str = r#"
        enabled = true
        git_recent_boost = 3.0
        entry_point_boost = 2.0
        small_file_boost = 1.5
    "#;
    let config: PriorityConfig = toml::from_str(toml_str).expect("Should parse");
    assert!(config.enabled);
    assert_eq!(config.git_recent_boost, 3.0);
    assert_eq!(config.entry_point_boost, 2.0);
    assert_eq!(config.small_file_boost, 1.5);
}

#[test]
fn test_budget_config_toml_parse() {
    let toml_str = r#"
        enabled = true
        max_llm_calls = 100
        reserve_percent_for_high_risk = 30
    "#;
    let config: BudgetConfig = toml::from_str(toml_str).expect("Should parse");
    assert!(config.enabled);
    assert_eq!(config.max_llm_calls, 100);
    assert_eq!(config.reserve_percent_for_high_risk, 30);
}

// ============================================================================
// Priority Scoring Tests (from budget_chunk_tests.rs)
// ============================================================================

fn make_file_info(path: &str, size: u64) -> baco::indexer::FileInfo {
    baco::indexer::FileInfo {
        path: PathBuf::from(path),
        language: "rust".to_string(),
        size,
        hash: None,
    }
}

/// The git_recent_boost applies only when the file's mtime is under seven days
/// old, so this needs a real file with a current mtime.
///
/// It previously pointed at "src/main.rs" and relied on that repository file
/// happening to be recently modified. It passed while that file was fresh and
/// started failing eight days after it was last edited, and it would have
/// started passing again if the file were touched — the assertion was about the
/// checkout, not about the function.
#[test]
fn test_entry_point_boost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("main.rs");
    std::fs::write(&path, "fn main() {}").expect("write");

    let file = baco::indexer::FileInfo {
        path: path.clone(),
        language: "rust".to_string(),
        size: 5000,
        hash: None,
    };
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    // Multiplicative: 2.0 (just written) * 1.5 (entry_point) * 1.2 (small_file)
    assert!((score - 3.6).abs() < 1e-6, "Expected ~3.6, got {}", score);
}

/// The boundary itself. A file older than seven days must not be boosted, and
/// this is the case that was broken: the old test only ever saw a file whose
/// mtime happened to be recent, so the seven-day threshold was never exercised.
/// Without this, widening the threshold to any value still above the file's age
/// leaves every other test green.
#[test]
fn test_a_file_older_than_seven_days_gets_no_git_boost() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("main.rs");
    std::fs::write(&path, "fn main() {}").expect("write");

    let ten_days = std::time::Duration::from_secs(10 * 24 * 60 * 60);
    let old = std::time::SystemTime::now() - ten_days;
    let file = std::fs::File::options()
        .write(true)
        .open(&path)
        .expect("open");
    file.set_times(std::fs::FileTimes::new().set_modified(old))
        .expect("set mtime");

    let info = baco::indexer::FileInfo {
        path,
        language: "rust".to_string(),
        size: 5000,
        hash: None,
    };
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&info, &priority, &HashMap::new());
    assert!(
        (score - 1.8).abs() < 1e-6,
        "a ten-day-old file is not a recent change, so it gets no git boost: got {score}"
    );
}

/// The same file with no existence on disk gets no git boost.
#[test]
fn test_entry_point_boost_without_a_file_gets_no_git_boost() {
    let file = baco::indexer::FileInfo {
        path: PathBuf::from("/nonexistent/main.rs"),
        language: "rust".to_string(),
        size: 5000,
        hash: None,
    };
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert!(
        (score - 1.8).abs() < 1e-6,
        "a file that is not on disk cannot be recently modified: got {score}"
    );
}

#[test]
fn test_index_entry_point() {
    let file = make_file_info("src/index.ts", 5000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.5 * 1.2);
}

#[test]
fn test_app_entry_point() {
    let file = make_file_info("app.py", 5000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.5 * 1.2);
}

#[test]
fn test_server_entry_point() {
    let file = make_file_info("server.js", 5000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.5 * 1.2);
}

#[test]
fn test_small_file_boost() {
    let file = make_file_info("src/utils.rs", 5000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.2); // small_file only
}

#[test]
fn test_large_file_no_boost() {
    let file = make_file_info("src/large.rs", 15000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.0); // no boosts
}

#[test]
fn test_non_entry_point() {
    let file = make_file_info("src/utils/helper.rs", 5000);
    let priority = baco::config::PriorityConfig {
        enabled: false,
        git_recent_boost: 2.0,
        entry_point_boost: 1.5,
        small_file_boost: 1.2,
        entry_point_patterns: vec![],
        sink_patterns: vec![],
    };
    let score = compute_file_priority_score(&file, &priority, &HashMap::new());
    assert_eq!(score, 1.2); // small_file only
}

// ============================================================================
// Budget Enforcement Tests (from budget_chunk_tests.rs)
// ============================================================================

/// Test budget enforcement logic with pure function simulation
/// Simulates: with max_llm_calls=2 and 5 files, only 2 deep calls happen
#[test]
fn test_budget_limits_calls() {
    let max_calls = 2;
    let num_files = 5;
    let mut call_count = 0;
    let mut analyzed = 0;

    for _ in 0..num_files {
        if call_count >= max_calls {
            break;
        }
        call_count += 1;
        analyzed += 1;
    }

    assert_eq!(analyzed, 2);
    assert_eq!(call_count, 2);
}

#[test]
fn test_budget_no_limit_when_disabled() {
    let max_calls = usize::MAX;
    let num_files = 5;
    let mut call_count = 0;
    let mut analyzed = 0;

    for _ in 0..num_files {
        if call_count >= max_calls {
            break;
        }
        call_count += 1;
        analyzed += 1;
    }

    assert_eq!(analyzed, 5);
    assert_eq!(call_count, 5);
}

// ============================================================================
// Existing tests
// ============================================================================

#[test]
fn test_budget_reserve_percent_zero() {
    // When reserve_percent is 0, all budget is available for triage
    let config = BudgetConfig {
        enabled: true,
        max_llm_calls: 100,
        reserve_percent_for_high_risk: 0,
    };

    let reserved = (config.max_llm_calls as f32 * config.reserve_percent_for_high_risk as f32
        / 100.0) as usize;
    let available = config.max_llm_calls - reserved;

    assert_eq!(reserved, 0, "0% reserve should reserve 0 calls");
    assert_eq!(available, 100, "All 100 calls should be available");
}

#[test]
fn test_budget_reserve_percent_30() {
    // When reserve_percent is 30, 30% is reserved for high-risk files
    let config = BudgetConfig {
        enabled: true,
        max_llm_calls: 100,
        reserve_percent_for_high_risk: 30,
    };

    let reserved = (config.max_llm_calls as f32 * config.reserve_percent_for_high_risk as f32
        / 100.0) as usize;
    let available = config.max_llm_calls - reserved;

    assert_eq!(reserved, 30, "30% of 100 should reserve 30 calls");
    assert_eq!(available, 70, "70 calls should be available for triage");
}

#[test]
fn test_budget_default_disabled() {
    // Default config should be disabled
    let config = BudgetConfig::default();

    assert!(!config.enabled, "Budget should be disabled by default");
    assert_eq!(
        config.max_llm_calls, 200,
        "Default max_llm_calls should be 200"
    );
    assert_eq!(
        config.reserve_percent_for_high_risk, 20,
        "Default reserve_percent should be 20"
    );
}

#[test]
fn test_budget_high_risk_residual() {
    // After triage consumes budget, high-risk files should have reserved budget available
    let config = BudgetConfig {
        enabled: true,
        max_llm_calls: 100,
        reserve_percent_for_high_risk: 30,
    };

    let reserved = (config.max_llm_calls as f32 * config.reserve_percent_for_high_risk as f32
        / 100.0) as usize;
    let triage_budget = config.max_llm_calls - reserved;

    // Simulate triage using 50 calls
    let triage_used = 50;
    let remaining_after_triage = triage_budget - triage_used;

    assert_eq!(triage_budget, 70, "Triage budget should be 70");
    assert_eq!(
        remaining_after_triage, 20,
        "20 calls remaining after triage"
    );
    assert_eq!(reserved, 30, "30 calls reserved for high-risk");
}

#[test]
fn test_budget_calculation_edge_cases() {
    // Test edge cases: very small budget, rounding
    let config_small = BudgetConfig {
        enabled: true,
        max_llm_calls: 10,
        reserve_percent_for_high_risk: 30,
    };

    let reserved_small = (config_small.max_llm_calls as f32
        * config_small.reserve_percent_for_high_risk as f32
        / 100.0) as usize;
    // 30% of 10 = 3
    assert_eq!(reserved_small, 3, "30% of 10 should round to 3");

    let config_uneven = BudgetConfig {
        enabled: true,
        max_llm_calls: 33,
        reserve_percent_for_high_risk: 30,
    };

    let reserved_uneven = (config_uneven.max_llm_calls as f32
        * config_uneven.reserve_percent_for_high_risk as f32
        / 100.0) as usize;
    // 30% of 33 = 9.9, truncates to 9
    assert_eq!(reserved_uneven, 9, "30% of 33 should truncate to 9");
}
