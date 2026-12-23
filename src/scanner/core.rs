//! Scanner core types and state management

use crate::checkpoint::ScanPhase;
use crate::config;
use crate::findings::VulnerabilityFinding;
use crate::llm::metrics::LlmMetricsTracker;
use crate::scanner_types::{cve::CveEntry, project::ProjectStack};

use indicatif::{MultiProgress, ProgressBar};

use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

pub struct ScannerState {
    pub findings: Vec<VulnerabilityFinding>,
    pub current_phase: ScanPhase,
    pub files_scanned: usize,
    pub errors: Vec<String>,
    pub cve_entries: Vec<CveEntry>,
    pub project_stack: Option<ProjectStack>,
    pub rejected_findings: Vec<crate::scanner::phases::llm_phases::RejectedFinding>,
    /// Previous run's hash store, loaded before any phase runs when
    /// incremental scanning is active. `None` = analyze everything.
    pub previous_hash_store: Option<crate::incremental_scan::FileHashStore>,
    /// Previous complete run's findings, from the run store's newest run.
    /// The carry at reporting re-attaches the subset for unchanged files.
    pub previous_findings: Vec<VulnerabilityFinding>,
    /// Files the LLM phases skipped this run because their bytes and rules
    /// match the previous run. Keeps the "analysed nothing" health warning
    /// quiet on a legitimately all-unchanged project.
    pub incremental_unchanged: usize,
    /// The hash store this run's indexing phase built; saved only when the
    /// scan fully completes.
    pub last_hash_store: Option<crate::incremental_scan::FileHashStore>,
    /// Threat model output from the threat-model stage, injected into
    /// discovery prompts when enabled.
    pub threat_model: Option<crate::analysis_context::ThreatModel>,
}

pub struct Scanner {
    pub state: Arc<watch::Sender<ScannerState>>,
    pub(super) progress: MultiProgress,
    pub config: config::ScannerConfig,
    pub target_path: PathBuf,
    pub checkpoint_path: PathBuf,
    pub force: bool,
    pub metrics_tracker: LlmMetricsTracker,
    pub project_stack: Option<ProjectStack>,
    /// Config file the scan was started with, recorded in the checkpoint so a
    /// resume reproduces the same settings instead of falling back to defaults.
    pub config_path: Option<PathBuf>,
    /// Enrichment cache for LLM enrichment/hunt-prompt results.
    pub enrichment_cache: crate::enrichment_cache::EnrichmentCache,
}

impl Scanner {
    pub fn findings(&self) -> Vec<VulnerabilityFinding> {
        self.state.borrow().findings.clone()
    }

    pub fn findings_mut(&self) -> Vec<VulnerabilityFinding> {
        self.state.borrow().findings.clone()
    }

    pub fn update_findings(&self, findings: Vec<VulnerabilityFinding>) {
        self.state.send_modify(|s| {
            s.findings = findings;
        });
    }

    /// Check for early termination based on finding threshold.
    /// Returns Ok(true) if termination triggered, Ok(false) otherwise.
    pub async fn check_early_termination(
        &self,
        findings: &[VulnerabilityFinding],
        analyzed_files: &[String],
        phase: &ScanPhase,
        pb: &ProgressBar,
    ) -> Result<bool, String> {
        let threshold = self.config.scanner.performance.early_termination_threshold;

        if threshold > 0.0 && findings.len() as f32 > threshold {
            tracing::warn!(
                "Early termination triggered after phase {:?}: {} findings > threshold {}",
                phase,
                findings.len(),
                threshold
            );

            if let Err(e) = self.save_checkpoint(findings, analyzed_files, phase).await {
                tracing::warn!("Failed to save checkpoint before early termination: {}", e);
            }

            pb.set_message(format!(
                "Early termination: {} findings (threshold: {})",
                findings.len(),
                threshold
            ));
            pb.finish();

            return Ok(true);
        }

        Ok(false)
    }

    pub fn add_finding(&self, finding: VulnerabilityFinding) {
        self.state.send_modify(|s| {
            s.findings.push(finding);
        });
    }

    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    pub fn enrichment_cache(&self) -> &crate::enrichment_cache::EnrichmentCache {
        &self.enrichment_cache
    }

    pub fn new(config: config::ScannerConfig, target_path: PathBuf, force: bool) -> Self {
        Self::with_initial_findings(config, target_path, Vec::new(), force)
    }

    pub fn with_config_path(mut self, config_path: PathBuf) -> Self {
        self.config_path = Some(config_path);
        self
    }

    pub fn location(&self) -> super::checkpoint::ScanLocation<'_> {
        super::checkpoint::ScanLocation {
            target_path: &self.target_path,
            config_path: self.config_path.as_deref(),
        }
    }

    pub fn with_initial_findings(
        config: config::ScannerConfig,
        target_path: PathBuf,
        initial_findings: Vec<VulnerabilityFinding>,
        force: bool,
    ) -> Self {
        let enrichment_cache_path = PathBuf::from(&config.output.dir).join("enrichment_cache.json");
        let enrichment_cache =
            crate::enrichment_cache::EnrichmentCache::load(enrichment_cache_path.as_path())
                .unwrap_or_else(|_| {
                    tracing::debug!("Failed to load enrichment cache, using empty cache");
                    crate::enrichment_cache::EnrichmentCache::new()
                });

        let (sender, _) = watch::channel(ScannerState {
            findings: initial_findings,
            current_phase: ScanPhase::Indexing,
            files_scanned: 0,
            errors: Vec::new(),
            cve_entries: Vec::new(),
            project_stack: None,
            rejected_findings: Vec::new(),
            previous_hash_store: None,
            previous_findings: Vec::new(),
            incremental_unchanged: 0,
            last_hash_store: None,
            threat_model: None,
        });

        let output_dir = PathBuf::from(&config.output.dir);
        let checkpoint_path = output_dir.join("checkpoint.json");

        Self {
            state: Arc::new(sender),
            progress: MultiProgress::new(),
            config,
            target_path,
            checkpoint_path,
            force,
            metrics_tracker: LlmMetricsTracker::new(),
            project_stack: None,
            config_path: None,
            enrichment_cache,
        }
    }

    pub async fn run(&self) -> crate::error::ScanResult<Vec<VulnerabilityFinding>> {
        super::orchestrator::run_scanner(self)
            .await
            .map_err(|e| e.into())
    }

    /// Extract owner and repository name from a Git URL
    pub fn extract_owner_repo_from_url(url: &str) -> Option<(String, String)> {
        super::env::extract_owner_repo_from_url(url)
    }

    /// Get Git remote URL from a repository path
    pub fn get_git_remote_url(repo_path: &str) -> Option<String> {
        super::env::get_git_remote_url(repo_path)
    }

    /// The configured scan output directory (empty = not configured).
    pub fn output_dir(&self) -> &str {
        &self.config.output.dir
    }

    /// Create a cache key for enrichment.
    pub fn create_enrichment_key(
        &self,
        file_path: &str,
        function_id: &str,
        content_hash: &str,
    ) -> crate::enrichment_cache::ContentHash {
        crate::enrichment_cache::create_key(file_path, function_id, content_hash)
    }

    /// Get the cache path for enrichment.
    pub fn enrichment_cache_path(&self) -> PathBuf {
        crate::enrichment_cache::cache_path(&PathBuf::from(&self.config.output.dir))
    }
}
