use std::path::{Path, PathBuf};

use crate::error::ScanResult;
use crate::findings::VulnerabilityFinding;
use crate::scanner::phases::PhaseConfig;

/// Project baseline file name.
const PROJECT_BASELINE_FILE: &str = "project-baseline.json";

/// Whether a finding's triage outcome counts as a true positive for the baseline.
///
/// Only an explicit kill is a false positive. A downgrade still reports a real
/// issue, and an un-triaged finding counts as a positive because the baseline's
/// rate feeds confidence scaling and must not be guessed downward.
pub fn counts_as_true_positive(verdict: Option<&crate::findings::TriageVerdict>) -> bool {
    !matches!(verdict, Some(crate::findings::TriageVerdict::Kill))
}

/// Run confidence scoring phase.
pub async fn run_confidence_scoring(
    _scanner: &crate::scanner::Scanner,
    cfg: PhaseConfig<'_>,
) -> ScanResult<(Vec<VulnerabilityFinding>, Vec<String>)> {
    let PhaseConfig {
        phase: _,
        findings,
        pb,
        analyzed_files,
        metrics_tracker: _,
        target_path: _,
        config,
        project_stack: _,
    } = cfg;

    // Skip if disabled via performance settings
    if !config.scanner.performance.enable_confidence_refinement {
        tracing::info!("Confidence refinement phase disabled via config, skipping");
        pb.set_position(pb.position() + 100);
        return Ok((findings, analyzed_files.to_vec()));
    }

    tracing::info!("Running confidence refinement phase...");

    // Load project baseline if present
    let output_path = PathBuf::from(&config.output.dir);
    let baseline_path = output_path.join(PROJECT_BASELINE_FILE);
    let mut baseline = crate::confidence_normalization::ProjectBaseline::load(&baseline_path);
    tracing::info!(
        "Loaded project baseline: {} findings, {:.1}% FP rate",
        baseline.total_findings,
        baseline.false_positive_rate() * 100.0
    );

    // Load analysis context
    let context = if output_path.exists() {
        match crate::analysis_context::AnalysisContext::load(&output_path) {
            Ok(ctx) => ctx,
            Err(e) => {
                tracing::warn!("Failed to load analysis context: {}, using default", e);
                crate::analysis_context::AnalysisContext::default()
            }
        }
    } else {
        crate::analysis_context::AnalysisContext::default()
    };

    // Run confidence refinement
    let refinement = crate::confidence_refinement::ConfidenceRefinementPhase::with_config_knowledge(
        &config.knowledge,
    );
    let refined_scores = refinement.run(
        findings.clone(),
        &context,
        config.scanner.performance.never_submit_enabled,
        config.scanner.performance.never_submit_multiplier,
    );

    // Apply refined scores to findings
    let mut updated_findings = Vec::new();
    for finding in findings {
        if let Some(refined) = refined_scores.get(&finding.id) {
            let mut updated = finding.clone();
            updated.confidence_score = refined.refined_score;
            updated.verification_tier = Some(crate::evidence::classify_finding(
                &updated.evidence,
                updated.confidence_score,
            ));
            updated_findings.push(updated);
        } else {
            let mut updated = finding.clone();
            updated.verification_tier = Some(crate::evidence::classify_finding(
                &updated.evidence,
                updated.confidence_score,
            ));
            updated_findings.push(updated);
        }
    }

    // The baseline's false-positive rate is what `ProjectRelative` normalization
    // scales confidence by, so a finding the triage phase killed has to count as a
    // false positive here. Recording every finding as a positive pinned the rate
    // at zero and inflated every confidence by the full scale factor.
    for finding in &updated_findings {
        baseline.update(
            finding.confidence_score,
            counts_as_true_positive(finding.triage_verdict.as_ref()),
        );
    }

    // Save updated baseline
    if let Err(e) = baseline.save(&baseline_path) {
        tracing::warn!("Failed to save project baseline: {}", e);
    } else {
        tracing::info!(
            "Saved updated project baseline: {} findings total",
            baseline.total_findings
        );
    }

    // Post-hoc calibration. This runs after the baseline has been recorded on
    // purpose: storing calibrated scores back into the baseline would let the
    // calibration feed on its own output and drift. The verification tier is
    // recomputed here because it is derived from the score, and classifying
    // the pre-calibration value would rank a finding against the wrong number.
    // Disabled by default, so this is a no-op and findings pass through as-is.
    if config.normalization.enabled {
        let norm_config = &config.normalization;
        for finding in &mut updated_findings {
            let calibrated = crate::confidence_normalization::normalize_confidence(
                finding.confidence_score,
                norm_config,
                &baseline,
            );
            if calibrated != finding.confidence_score {
                finding.confidence_score = calibrated;
                finding.verification_tier = Some(crate::evidence::classify_finding(
                    &finding.evidence,
                    finding.confidence_score,
                ));
            }
        }
        tracing::info!(
            "Applied confidence normalization (tier: {:?})",
            norm_config.normalization_tier
        );
    }

    pb.set_position(pb.position() + 100);
    Ok((updated_findings, analyzed_files.to_vec()))
}

/// Run AI aggregation phase.
pub async fn run_ai_aggregation(
    scanner: &crate::scanner::Scanner,
    cfg: PhaseConfig<'_>,
) -> ScanResult<(Vec<VulnerabilityFinding>, Vec<String>)> {
    let PhaseConfig {
        phase: _,
        findings,
        pb,
        analyzed_files,
        metrics_tracker: _,
        target_path: _,
        config,
        project_stack: _,
    } = cfg;

    tracing::info!("Running AI aggregation phase...");
    let llm_config = match crate::llm::phase_llm_config(config, "aggregation", None) {
        Ok(cfg) => cfg,
        Err(e) => {
            tracing::warn!("AI aggregation skipped: {}", e);
            pb.set_position(pb.position() + 100);
            return Ok((findings, analyzed_files.to_vec()));
        }
    };
    // Enrich findings with LLM analysis, passing the Scanner's cache so inserts persist
    let mut aggregation = crate::report::ai_aggregation::AiAggregationPhase::new(
        llm_config,
        Some(scanner.enrichment_cache().clone()),
    );
    let (enriched_findings, _llm_failed) = aggregation.enrich_findings_with_llm(&findings).await;

    tracing::debug!("AI aggregation complete");
    pb.set_position(pb.position() + 100);
    // Take ownership of the enriched cache and persist it
    if let Some(enriched_cache) = aggregation.take_enrichment_cache() {
        // Empty output dir on the SCANNER (the path source) = no configured
        // scan output (some tests); skip rather than litter the process CWD.
        if !scanner.output_dir().is_empty() {
            if let Err(e) = enriched_cache.save(&scanner.enrichment_cache_path()) {
                tracing::warn!("Failed to save enrichment cache: {}", e);
            }
        }
    }
    Ok((enriched_findings, analyzed_files.to_vec()))
}

/// Run reporting phase.
pub async fn run_reporting(
    scanner: &crate::scanner::Scanner,
    cfg: PhaseConfig<'_>,
) -> ScanResult<(
    Vec<VulnerabilityFinding>,
    Vec<String>,
    Vec<crate::scanner::phases::llm_phases::RejectedFinding>,
)> {
    let PhaseConfig {
        phase: _,
        mut findings,
        pb,
        analyzed_files,
        metrics_tracker,
        target_path: _,
        config,
        project_stack: _,
    } = cfg;

    tracing::info!("Running reporting phase to {:?}", config.output.dir);

    // Incremental carry: the previous run's findings for files the pipeline
    // skipped come back here — after every whole-project phase, so
    // aggregation never mixed stale with fresh, and before every write, so
    // findings.json, the saved run and report.html all include them. They
    // keep the metadata their run gave them. The same predicate decided
    // which fresh findings were dropped at the chokepoint, so the union is
    // disjoint by file: no loss, no duplicates.
    {
        let (previous_store, previous_findings) = {
            let state = scanner.state.borrow();
            (
                state.previous_hash_store.clone(),
                state.previous_findings.clone(),
            )
        };
        if let Some(previous_store) = previous_store.filter(|s| !s.is_empty()) {
            if !previous_findings.is_empty() {
                let mut hasher = crate::file_hash::FileHasher::new();
                let carried = crate::incremental_scan::carry_previous(
                    &previous_findings,
                    &previous_store,
                    &mut hasher,
                );
                if !carried.is_empty() {
                    tracing::info!(
                        "Incremental: carrying {} finding(s) from the previous run",
                        carried.len()
                    );
                }
                findings.extend(carried);
            }
        }
    }

    // Finalize metrics and get summary
    let llm_metrics = metrics_tracker.finalize().await;

    // Run citation verification if enabled
    if config.citation_verification.enabled {
        let report = crate::citation_verification::verify_citations(
            &mut findings,
            Path::new(&config.project.path),
        );
        tracing::info!(
            "Citation verification: {}/{} passed, {} failed",
            report.passed,
            report.checked,
            report.failed
        );
    }

    // Get rejected findings from scanner state
    let rejected_findings = scanner.state.borrow().rejected_findings.clone();
    tracing::info!(
        "Reporting: {} findings, {} rejected (include_rejected={:?})",
        findings.len(),
        rejected_findings.len(),
        config.output.include_rejected
    );

    let json_path = format!("{}/findings.json", config.output.dir);
    if let Err(e) = crate::report::json::write_findings_json(
        &findings,
        &rejected_findings,
        json_path.as_str(),
        Some(llm_metrics),
        Some(config),
        None,
        None, // scan_health - not wired yet
    ) {
        tracing::warn!("Failed to write JSON report: {}", e);
    } else if config.prior_runs.enabled {
        // Save current run findings to prior runs store
        crate::run_store::save_run(std::path::Path::new(&config.output.dir), &findings);
    }

    let html_path = format!("{}/report.html", config.output.dir);
    if let Err(e) = crate::report::html::generate_html_report(
        &findings,
        &html_path,
        Some(config),
        Some(&rejected_findings),
    ) {
        tracing::warn!("Failed to write HTML report: {}", e);
    }

    pb.set_position(pb.position() + 100);
    Ok((findings, analyzed_files.to_vec(), rejected_findings))
}
