//! Unit tests for confidence normalization.
//!
//! Tests per-project confidence calibration based on:
//! Paper: Closing the Gap — arxiv:2412.14306
//!
//! Covers:
//! - NormalizationTier::None returns raw confidence
//! - ProjectRelative scaling based on FP rate
//! - Isotonic calibration with fallback conditions
//! - ProjectBaseline save/load roundtrip
//! - Empty baseline handling

use baco::confidence_normalization::{ProjectBaseline, normalize_confidence};
use baco::config::{NormalizationConfig, NormalizationTier};
use std::path::PathBuf;
use tempfile::NamedTempFile;

// ============================================================================
// Helper for temp normalization paths
// ============================================================================

fn temp_norm_path(prefix: &str) -> PathBuf {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    std::env::temp_dir().join(format!("{}-{}-{seq:x}", prefix, std::process::id()))
}

// ============================================================================
// Normalization Tier Tests
// ============================================================================

#[test]
fn test_normalization_disabled_various_cases() {
    let test_cases = vec![
        (
            "none_tier",
            NormalizationConfig {
                enabled: true,
                normalization_tier: NormalizationTier::None,
                project_baseline_path: None,
            },
            0.8,
            0.8,
        ),
        (
            "disabled",
            NormalizationConfig {
                enabled: false,
                normalization_tier: NormalizationTier::ProjectRelative,
                project_baseline_path: None,
            },
            0.8,
            0.8,
        ),
    ];

    for (name, config, input, expected) in test_cases {
        let baseline = ProjectBaseline::empty();
        let result = normalize_confidence(input, &config, &baseline);
        assert!(
            (result - expected).abs() < 0.001,
            "{} should return raw: got {}, expected {}",
            name,
            result,
            expected
        );
    }
}

// ============================================================================
// Project Relative Normalization Tests
// ============================================================================

#[test]
fn test_project_relative_fp_rate_scaling() {
    let test_cases = vec![
        (
            "high_fp_scales_down",
            (100, 40, 60, 0.7),
            0.8,
            0.64,
            "High FP rate should scale down",
        ),
        (
            "low_fp_scales_up",
            (100, 5, 95, 0.6),
            0.5,
            0.55,
            "Low FP rate should scale up",
        ),
        (
            "medium_fp_no_adjustment",
            (100, 20, 80, 0.6),
            0.7,
            0.7,
            "Medium FP rate should not adjust",
        ),
    ];

    for (name, (total, fp, tp, _mean), raw, expected, description) in test_cases {
        let mut baseline = ProjectBaseline::empty();
        baseline.total_findings = total;
        baseline.false_positives = fp;
        baseline.true_positives = tp;
        baseline.mean_confidence = _mean;

        let config = NormalizationConfig {
            enabled: true,
            normalization_tier: NormalizationTier::ProjectRelative,
            project_baseline_path: None,
        };

        let result = normalize_confidence(raw, &config, &baseline);
        assert!(
            (result - expected).abs() < 0.001,
            "{}: got {}, expected {}. {}",
            name,
            result,
            expected,
            description
        );
    }
}

#[test]
fn test_project_relative_capped_at_one() {
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 100;
    baseline.false_positives = 5;
    baseline.true_positives = 95;

    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::ProjectRelative,
        project_baseline_path: None,
    };

    let raw = 0.95;
    let result = normalize_confidence(raw, &config, &baseline);

    assert!(
        result <= 1.0,
        "Confidence should be capped at 1.0: got {}",
        result
    );
    assert_eq!(result, 1.0, "Should be exactly 1.0 when capped");
}

// ============================================================================
// Isotonic Normalization Tests
// ============================================================================

#[test]
fn test_isotonic_various_cases() {
    let test_cases = vec![
        (
            "calibrates",
            (20, 0.6, 20.0 * 0.1 * 0.1),
            0.8,
            1.0,
            "Isotonic calibration should work",
        ),
        (
            "small_baseline_fallback",
            (5, 0.6, 0.05),
            0.75,
            0.75,
            "Small baseline should fall back to raw",
        ),
        (
            "zero_stddev_fallback",
            (15, 0.7, 0.0),
            0.7,
            0.7,
            "Zero stddev should fall back to raw",
        ),
    ];

    for (name, (total, mean, sum_sq_dev), raw, expected, description) in test_cases {
        let mut baseline = ProjectBaseline::empty();
        baseline.total_findings = total;
        baseline.mean_confidence = mean;
        baseline.sum_sq_dev = sum_sq_dev;

        let config = NormalizationConfig {
            enabled: true,
            normalization_tier: NormalizationTier::Isotonic,
            project_baseline_path: None,
        };

        let result = normalize_confidence(raw, &config, &baseline);
        assert!(
            (result - expected).abs() < 0.001,
            "{}: got {}, expected {}. {}",
            name,
            result,
            expected,
            description
        );
    }
}

#[test]
fn test_isotonic_clamps_to_range() {
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 20;
    baseline.mean_confidence = 0.5;
    baseline.sum_sq_dev = 20.0 * 0.05 * 0.05;

    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::Isotonic,
        project_baseline_path: None,
    };

    let test_cases = vec![
        ("low", 0.1, 0.0, "Low confidence should clamp to >= 0.0"),
        ("high", 0.95, 1.0, "High confidence should clamp to <= 1.0"),
    ];

    for (name, raw, boundary, description) in test_cases {
        let result = normalize_confidence(raw, &config, &baseline);
        assert!(
            (result - boundary).abs() < 0.001
                || (boundary == 0.0 && result >= 0.0)
                || (boundary == 1.0 && result <= 1.0),
            "{}: {} should be at boundary {}: got {}",
            name,
            description,
            boundary,
            result
        );
    }
}

// ============================================================================
// ProjectBaseline Save/Load Tests
// ============================================================================

#[test]
fn test_baseline_save_load_various_cases() {
    let test_cases = vec![
        ("roundtrip", Some((100, 70, 30, 0.65, 1.0)), true),
        ("nonexistent_file", None, true),
        ("invalid_json", None, true),
    ];

    for (name, data, _should_succeed) in test_cases {
        match name {
            "roundtrip" => {
                let (total, tp, fp, mean, sum_sq) = data.unwrap();
                let mut baseline = ProjectBaseline::empty();
                baseline.total_findings = total;
                baseline.true_positives = tp;
                baseline.false_positives = fp;
                baseline.mean_confidence = mean;
                baseline.sum_sq_dev = sum_sq;

                let temp_file = NamedTempFile::new().expect("Failed to create temp file");
                let path = PathBuf::from(temp_file.path());

                baseline.save(&path).expect("Failed to save baseline");
                let loaded = ProjectBaseline::load(&path);

                assert_eq!(loaded.total_findings, baseline.total_findings);
                assert_eq!(loaded.true_positives, baseline.true_positives);
                assert_eq!(loaded.false_positives, baseline.false_positives);
                assert!((loaded.mean_confidence - baseline.mean_confidence).abs() < 0.001);
                assert!((loaded.sum_sq_dev - baseline.sum_sq_dev).abs() < 0.001);
            }
            "nonexistent_file" => {
                let path = temp_norm_path("nonexistent-baseline");
                let baseline = ProjectBaseline::load(&path);
                assert_eq!(baseline, ProjectBaseline::empty());
            }
            "invalid_json" => {
                let temp_file = NamedTempFile::new().expect("Failed to create temp file");
                let path = PathBuf::from(temp_file.path());

                std::fs::write(&path, "not valid json {{{").expect("Failed to write test file");

                let baseline = ProjectBaseline::load(&path);
                assert_eq!(baseline, ProjectBaseline::empty());
            }
            _ => panic!("Unknown test case: {}", name),
        }
    }
}

// ============================================================================
// Empty Baseline Tests
// ============================================================================

#[test]
fn test_empty_baseline_various_cases() {
    let baseline = ProjectBaseline::empty();

    // Test field initialization
    assert_eq!(baseline.total_findings, 0);
    assert_eq!(baseline.true_positives, 0);
    assert_eq!(baseline.false_positives, 0);
    assert_eq!(baseline.mean_confidence, 0.0);
    assert_eq!(baseline.sum_sq_dev, 0.0);
    assert_eq!(baseline.false_positive_rate(), 0.0);
    assert_eq!(baseline.std_dev(), 0.0);

    // Test normalization behavior with empty baseline
    let config_none = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::None,
        project_baseline_path: None,
    };
    assert_eq!(normalize_confidence(0.8, &config_none, &baseline), 0.8);

    let config_rel = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::ProjectRelative,
        project_baseline_path: None,
    };
    let result = normalize_confidence(0.5, &config_rel, &baseline);
    assert!(
        result > 0.5,
        "Empty baseline should scale up (treated as low FP)"
    );

    let config_iso = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::Isotonic,
        project_baseline_path: None,
    };
    assert_eq!(
        normalize_confidence(0.7, &config_iso, &baseline),
        0.7,
        "Empty baseline should fall back to raw for Isotonic"
    );
}

// ============================================================================
// Baseline Update Tests
// ============================================================================

#[test]
fn test_baseline_update_and_calculation() {
    let mut baseline = ProjectBaseline::empty();

    baseline.update(0.9, true);
    baseline.update(0.8, true);
    baseline.update(0.3, false);
    baseline.update(0.7, true);

    assert_eq!(baseline.total_findings, 4);
    assert_eq!(baseline.true_positives, 3);
    assert_eq!(baseline.false_positives, 1);

    assert!((baseline.mean_confidence - 0.675).abs() < 0.01);
}

#[test]
fn test_baseline_edge_cases() {
    let mut baseline = ProjectBaseline::empty();

    // FP rate calculation
    baseline.total_findings = 100;
    baseline.false_positives = 25;
    assert!((baseline.false_positive_rate() - 0.25).abs() < 0.001);

    // Edge case: no findings
    baseline.total_findings = 0;
    baseline.false_positives = 0;
    assert_eq!(baseline.false_positive_rate(), 0.0);

    // Std dev calculation
    baseline.total_findings = 20;
    baseline.sum_sq_dev = 20.0 * 0.1 * 0.1;
    assert!((baseline.std_dev() - 0.1).abs() < 0.001);

    // Edge case: single finding
    baseline.total_findings = 1;
    assert_eq!(baseline.std_dev(), 0.0);

    // Edge case: no findings
    baseline.total_findings = 0;
    assert_eq!(baseline.std_dev(), 0.0);
}

// ============================================================================
// Tests merged from confidence_normalization_update_tests.rs
// ============================================================================

// ============================================================================
// Cluster 1: ProjectBaseline::update() coverage (6 survivors on line 101)
// ============================================================================

/// Test that calls update() with a known sequence and verifies mean and sum_sq_dev.
///
/// Mutation survivors tested:
/// - `+=` → `*=` on sum_sq_dev accumulation
/// - `+=` → `-=` on sum_sq_dev accumulation  
/// - `-` → `+` (twice) in the deviation calculation
/// - `-` → `/` in the deviation calculation
/// - `*` → `+` in the deviation calculation
///
/// Hand-computed values (verified step-by-step):
/// Sequence: confidences [0.2, 0.9, 0.5]
/// - After update 1 (0.2): mean=0.2, sum_sq_dev=0.0
/// - After update 2 (0.9): mean=0.55, sum_sq_dev=0.245
/// - After update 3 (0.5): mean≈0.5333, sum_sq_dev≈0.2467
#[test]
fn test_update_accumulates_mean_and_sum_sq_dev() {
    let mut baseline = ProjectBaseline::empty();

    // Update 1: confidence = 0.2
    baseline.update(0.2, true);
    assert_eq!(baseline.total_findings, 1);
    assert_eq!(baseline.true_positives, 1);
    assert!(
        (baseline.mean_confidence - 0.2).abs() < 1e-6,
        "Mean after first update should be 0.2"
    );
    assert!(
        (baseline.sum_sq_dev - 0.0).abs() < 1e-6,
        "Sum sq dev after first update should be 0.0"
    );

    // Update 2: confidence = 0.9
    baseline.update(0.9, true);
    assert_eq!(baseline.total_findings, 2);
    assert!(
        (baseline.mean_confidence - 0.55).abs() < 1e-6,
        "Mean after second update should be 0.55"
    );
    // sum_sq_dev = 0.0 + (0.9 - 0.2) * (0.9 - 0.55) = 0.7 * 0.35 = 0.245
    assert!(
        (baseline.sum_sq_dev - 0.245).abs() < 1e-6,
        "Sum sq dev after second update should be 0.245"
    );

    // Update 3: confidence = 0.5
    baseline.update(0.5, false);
    assert_eq!(baseline.total_findings, 3);
    assert_eq!(baseline.true_positives, 2);
    assert_eq!(baseline.false_positives, 1);
    // mean = 0.55 + (0.5 - 0.55) / 3 = 0.55 - 0.016666... = 0.5333...
    assert!(
        (baseline.mean_confidence - 0.5333333).abs() < 1e-5,
        "Mean after third update should be ~0.5333"
    );
    // sum_sq_dev = 0.245 + (0.5 - 0.55) * (0.5 - 0.5333...) = 0.245 + (-0.05) * (-0.0333...) = 0.245 + 0.001666... = 0.246666...
    assert!(
        (baseline.sum_sq_dev - 0.2466666).abs() < 1e-5,
        "Sum sq dev after third update should be ~0.2467"
    );
}

/// Test update with constant values to verify sum_sq_dev stays zero.
///
/// When all confidences are identical, sum_sq_dev should remain 0.0
/// because there is no variance.
#[test]
fn test_update_constant_confidence_zero_variance() {
    let mut baseline = ProjectBaseline::empty();

    baseline.update(0.5, true);
    baseline.update(0.5, true);
    baseline.update(0.5, false);

    assert_eq!(baseline.total_findings, 3);
    assert!(
        (baseline.mean_confidence - 0.5).abs() < 1e-6,
        "Mean should be 0.5"
    );
    assert!(
        (baseline.sum_sq_dev - 0.0).abs() < 1e-6,
        "Sum sq dev should be 0.0 for constant values"
    );
}

/// Test update with increasing sequence to verify mean moves correctly.
///
/// This tests the division order in Welford's algorithm:
/// mean = old_mean + (confidence - old_mean) / total_findings
///
/// If the mutation changes this to `old_mean + (confidence - old_mean) * total_findings`,
/// the mean would explode instead of converging.
#[test]
fn test_update_increasing_sequence_mean_convergence() {
    let mut baseline = ProjectBaseline::empty();

    // Sequence: 0.1, 0.3, 0.5, 0.7, 0.9
    // Final mean should be (0.1 + 0.3 + 0.5 + 0.7 + 0.9) / 5 = 2.5 / 5 = 0.5
    for conf in [0.1, 0.3, 0.5, 0.7, 0.9].iter() {
        baseline.update(*conf, true);
    }

    assert_eq!(baseline.total_findings, 5);
    assert!(
        (baseline.mean_confidence - 0.5).abs() < 1e-6,
        "Mean should converge to 0.5"
    );

    // Verify standard deviation is non-zero (there is variance)
    let std_dev = baseline.std_dev();
    assert!(
        std_dev > 0.0,
        "Standard deviation should be positive for varying values"
    );
    // For uniform sequence 0.1, 0.3, 0.5, 0.7, 0.9:
    // sum_sq_dev = Σ(x_i - mean)² = 0.4² + 0.2² + 0² + 0.2² + 0.4² = 0.16 + 0.04 + 0 + 0.04 + 0.16 = 0.4
    // std_dev = sqrt(0.4 / 5) = sqrt(0.08) ≈ 0.2828
    assert!(
        (std_dev - 0.2828427).abs() < 1e-5,
        "Std dev should be ~0.2828"
    );
}

// ============================================================================
// Cluster 2: normalize_confidence boundary coverage (5 survivors)
// ============================================================================

/// Test fp_rate = 0.30 boundary (line 136: `>` vs `>=`).
///
/// At exactly 0.30, the code uses the "medium FP rate" path (no adjustment).
/// If the comparison were `>=`, it would use the "high FP rate" path (scale down).
#[test]
fn test_normalize_fp_rate_exactly_0_30_boundary() {
    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::ProjectRelative,
        project_baseline_path: None,
    };

    // fp_rate = 0.30 exactly: 30 FP out of 100 total
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 100;
    baseline.false_positives = 30;
    baseline.true_positives = 70;

    let raw = 0.8;
    let result = normalize_confidence(raw, &config, &baseline);

    // At fp_rate = 0.30, the condition `fp_rate > 0.30` is false,
    // so we fall through to the medium FP rate path (no adjustment).
    assert!(
        (result - 0.8).abs() < 1e-6,
        "At fp_rate=0.30, should use medium path (no adjustment), got {}",
        result
    );

    // Just above 0.30: 31 FP out of 100
    baseline.false_positives = 31;
    baseline.total_findings = 100;
    let result_above = normalize_confidence(raw, &config, &baseline);
    // fp_rate = 0.31, scale = 1.0 - 0.31 * 0.5 = 1.0 - 0.155 = 0.845
    // result = 0.8 * 0.845 = 0.676
    let expected_above = 0.8 * (1.0 - 0.31 * 0.5);
    assert!(
        (result_above - expected_above).abs() < 1e-6,
        "Above 0.30 should scale down, got {}",
        result_above
    );

    // Verify the boundary is real: results should differ
    assert!(
        (result - result_above).abs() > 1e-6,
        "Boundary at 0.30 should produce different results"
    );
}

/// Test fp_rate = 0.10 boundary (line 140: `<` vs `<=`).
///
/// At exactly 0.10, the code uses the "medium FP rate" path (no adjustment).
/// If the comparison were `<=`, it would use the "low FP rate" path (scale up).
#[test]
fn test_normalize_fp_rate_exactly_0_10_boundary() {
    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::ProjectRelative,
        project_baseline_path: None,
    };

    // fp_rate = 0.10 exactly: 10 FP out of 100 total
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 100;
    baseline.false_positives = 10;
    baseline.true_positives = 90;

    let raw = 0.5;
    let result = normalize_confidence(raw, &config, &baseline);

    // At fp_rate = 0.10, the condition `fp_rate < 0.10` is false,
    // so we fall through to the medium FP rate path (no adjustment).
    assert!(
        (result - 0.5).abs() < 1e-6,
        "At fp_rate=0.10, should use medium path (no adjustment), got {}",
        result
    );

    // Just below 0.10: 9 FP out of 100
    baseline.false_positives = 9;
    baseline.total_findings = 100;
    let result_below = normalize_confidence(raw, &config, &baseline);
    // fp_rate = 0.09, scale = 1.0 + (0.10 - 0.09) * 2.0 = 1.0 + 0.02 = 1.02
    // result = 0.5 * 1.02 = 0.51
    let expected_below = 0.5 * (1.0 + (0.10 - 0.09) * 2.0);
    assert!(
        (result_below - expected_below).abs() < 1e-6,
        "Below 0.10 should scale up, got {}",
        result_below
    );

    // Verify the boundary is real: results should differ
    assert!(
        (result - result_below).abs() > 1e-6,
        "Boundary at 0.10 should produce different results"
    );

    // Critical test for <= mutation: at fp_rate = 0.00, the scale should be 1.2
    // If the mutation changes `<` to `<=`, this still works the same.
    // The mutation is actually caught by verifying the boundary behavior at 0.10.
    baseline.false_positives = 0;
    baseline.true_positives = 100;
    let result_zero = normalize_confidence(raw, &config, &baseline);
    // fp_rate = 0.00, scale = 1.0 + (0.10 - 0.00) * 2.0 = 1.2
    // result = 0.5 * 1.2 = 0.6
    let expected_zero = 0.5 * (1.0 + (0.10 - 0.00) * 2.0);
    assert!(
        (result_zero - expected_zero).abs() < 1e-6,
        "At fp_rate=0.00, should scale to 0.6, got {}",
        result_zero
    );
}

/// Test total_findings = 10 boundary (line 155: `<` vs `<=`).
///
/// At exactly 10 findings, the code falls through (no fallback).
/// If the comparison were `<=`, it would fallback to raw confidence.
#[test]
fn test_normalize_total_findings_exactly_10_boundary() {
    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::Isotonic,
        project_baseline_path: None,
    };

    // total_findings = 10 exactly with non-zero std_dev
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 10;
    baseline.mean_confidence = 0.5;
    // sum_sq_dev = 10 * 0.1² = 0.1, so std_dev = sqrt(0.1/10) = sqrt(0.01) = 0.1
    baseline.sum_sq_dev = 0.1;

    let raw = 0.7;
    let result = normalize_confidence(raw, &config, &baseline);

    // At total_findings = 10, the condition `total_findings < 10` is false,
    // so we proceed with calibration (no fallback).
    // std_dev = sqrt(0.1 / 10) = 0.1
    // calibrated = (0.7 - 0.5) / 0.1 * 0.5 + 0.5 = 0.2 / 0.1 * 0.5 + 0.5 = 2.0 * 0.5 + 0.5 = 1.5
    // clamped to 1.0
    let std_dev = 0.1;
    let expected = ((raw - baseline.mean_confidence) / std_dev * 0.5 + 0.5).clamp(0.0, 1.0);
    assert!(
        (result - expected).abs() < 1e-6,
        "At total_findings=10, should calibrate, got {}",
        result
    );

    // Just below 10: 9 findings
    baseline.total_findings = 9;
    let result_below = normalize_confidence(raw, &config, &baseline);
    // Should fallback to raw
    assert!(
        (result_below - raw).abs() < 1e-6,
        "Below 10 findings should fallback to raw, got {}",
        result_below
    );

    // Verify the boundary is real: results should differ
    assert!(
        (result - result_below).abs() > 1e-6,
        "Boundary at 10 findings should produce different results"
    );
}

/// Test std_dev = 0.0 fallback (line 155).
///
/// When std_dev is exactly 0.0, the code falls back to raw confidence.
#[test]
fn test_normalize_std_dev_zero_fallback() {
    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::Isotonic,
        project_baseline_path: None,
    };

    // std_dev = 0.0 (all values identical)
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 20;
    baseline.mean_confidence = 0.5;
    baseline.sum_sq_dev = 0.0; // Zero variance

    let raw = 0.7;
    let result = normalize_confidence(raw, &config, &baseline);

    // At std_dev = 0.0, should fallback to raw
    assert!(
        (result - raw).abs() < 1e-6,
        "At std_dev=0.0, should fallback to raw, got {}",
        result
    );
}

/// Test the multiplication operator in calibration formula (line 159: `*` vs `+` or `/`).
///
/// The formula is: `(raw_confidence - mean) / std_dev * 0.5 + 0.5`
/// This tests that the `* 0.5` factor is correctly applied.
#[test]
fn test_normalize_calibration_formula_multiplication_factor() {
    let config = NormalizationConfig {
        enabled: true,
        normalization_tier: NormalizationTier::Isotonic,
        project_baseline_path: None,
    };

    // Set up baseline with known values
    let mut baseline = ProjectBaseline::empty();
    baseline.total_findings = 20;
    baseline.mean_confidence = 0.5;
    // std_dev = 0.2
    baseline.sum_sq_dev = 20.0 * 0.2 * 0.2; // = 0.8

    let raw = 0.9;
    let result = normalize_confidence(raw, &config, &baseline);

    // calibrated = (0.9 - 0.5) / 0.2 * 0.5 + 0.5 = 0.4 / 0.2 * 0.5 + 0.5 = 2.0 * 0.5 + 0.5 = 1.5
    // clamped to 1.0
    let std_dev = 0.2;
    let expected = ((raw - baseline.mean_confidence) / std_dev * 0.5 + 0.5).clamp(0.0, 1.0);
    assert!(
        (result - expected).abs() < 1e-6,
        "Calibration formula should apply *0.5 factor, got {}",
        result
    );
    assert_eq!(result, 1.0, "Result should be clamped to 1.0");

    // Test with a value that doesn't clamp
    let raw2 = 0.6;
    let result2 = normalize_confidence(raw2, &config, &baseline);
    // calibrated = (0.6 - 0.5) / 0.2 * 0.5 + 0.5 = 0.1 / 0.2 * 0.5 + 0.5 = 0.5 * 0.5 + 0.5 = 0.75
    let expected2 = ((raw2 - baseline.mean_confidence) / std_dev * 0.5 + 0.5).clamp(0.0, 1.0);
    assert!(
        (result2 - expected2).abs() < 1e-6,
        "Unclamped calibration should work, got {}",
        result2
    );
    assert!(
        (result2 - 0.75).abs() < 1e-5,
        "Result should be approximately 0.75, got {}",
        result2
    );
}

// ============================================================================
// Teeth verification: mutation re-application tests
// ============================================================================

/// This test verifies that mutating the sum_sq_dev accumulation operator catches the change.
///
/// Original: `self.sum_sq_dev += (confidence - old_mean) * (confidence - self.mean_confidence);`
/// Mutated:  `self.sum_sq_dev *= (confidence - old_mean) * (confidence - self.mean_confidence);`
///
/// If the mutation is applied, sum_sq_dev would be multiplied instead of added,
/// producing drastically different results.
#[test]
fn test_update_sum_sq_dev_accumulation_not_multiplication() {
    let mut baseline = ProjectBaseline::empty();

    baseline.update(0.5, true);
    baseline.update(0.7, true);

    // Expected: sum_sq_dev = 0.0 + (0.7 - 0.5) * (0.7 - 0.6) = 0.2 * 0.1 = 0.02
    assert!(
        (baseline.sum_sq_dev - 0.02).abs() < 1e-6,
        "Sum sq dev should accumulate, not multiply"
    );
}

/// Verify the `+=` to `-=` mutation is caught.
///
/// Original: `self.sum_sq_dev += ...`
/// Mutated:  `self.sum_sq_dev -= ...`
///
/// If mutated, sum_sq_dev would decrease instead of increase.
#[test]
fn test_update_sum_sq_dev_accumulation_not_subtraction() {
    let mut baseline = ProjectBaseline::empty();

    baseline.update(0.3, true);
    baseline.update(0.8, true);

    // Expected: sum_sq_dev = 0.0 + (0.8 - 0.3) * (0.8 - 0.55) = 0.5 * 0.25 = 0.125
    // If mutated to -=, it would be: 0.0 - 0.125 = -0.125
    assert!(
        baseline.sum_sq_dev > 0.0,
        "Sum sq dev should be positive, not negative from subtraction mutation"
    );
    assert!(
        (baseline.sum_sq_dev - 0.125).abs() < 1e-6,
        "Sum sq dev should be 0.125"
    );
}
