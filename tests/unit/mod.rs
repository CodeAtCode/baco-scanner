//! Unit tests for baco
//!
//! These tests focus on isolated functionality without external dependencies.
pub mod cli;
pub mod common;
mod context;
pub mod corpus_tests;
pub mod hook_registry_tests;
mod prompt;
mod report;
// Error taxonomy tests (T27)
// Include centralized fixtures
pub use fixtures::*;
// Glob-based exclusion matcher tests
// Include git_analysis module tests
// Report test fixtures
// Include agent module tests
// Validation function tests
// Include centralized fixtures - copy from tests/fixtures.rs
// Tickets tests - covers extract_meaningful_words and TicketSearcher
// Checkpoint save/load tests
// Checkpoint resume functionality tests
// Checkpoint save/load/resume round-trip tests
// Scanner orchestrator integration tests
// Scanner core tests
// Scanner env tests - standalone function tests
// Threat modeling tests
// Threat generation tests (coverage gaps)
// Phase tests
// Standalone test modules
// BM25 retrieval tests
// Global false positive store tests
// MoE router tests
// CWE Routing phase tests
// CWE Routing phase integration tests
// Router unit tests
// Rule synthesis tests (T2.3)
// Six-phase orchestration tests
// Triple path context tests (T2.2)
// Statement-level localization tests
// Confidence normalization tests
// T3.1: CPG-guided slicing tests
// Report module tests (non-aggregation)
// Tools module tests
// Additional coverage: scanner_types, cpg, retrieval, exploit
// Additional coverage: scanner phases, pipeline, report/html
// Exploit test helpers
// Exploit module inline-migrated tests
// Additional coverage: agent sandbox/session/tools, cve+misc, chain analysis, core utilities
// Additional coverage: agent sandbox/session/tools, cve+misc, chain analysis, core utilities
// Additional coverage: report aggregation, rulesynth
// Additional coverage: cve_client, scanner/sequential
// Additional coverage: enrichment, exploit harness
// CVE client network tests using mockito
// Deep rulesynth tests - comprehensive coverage for rulesynth module
// Free function tests for rulesynth
// Phase dispatch tests - verify all ScanPhase variants have match arms
// Coverage gap closure — variant_search and diff_analysis edge cases
// Pipeline ordering and phase sequence tests
// Pipeline test helpers (shared between phase_dispatch and pipeline_ordering)
// Prompt test fixtures (shared between prompt_tests and prompt_templates_tests)
// Prompt templates tests - covers BacoPhase/ProjectType enums, default prompts, template rendering
// Findings module tests
// Severity ordering regression tests
// MultiVerifier phase tests
// Inline tests migrated from source files (reduces file sizes below 1000 lines)
// Additional exploit coverage
// P1-P5 paper integration module tests
// agent_scaffold_coverage_tests merged into agent_scaffold_tests
// Standalone unit test modules for core types
// Context module tests
// HTML renderer unit tests
// Markdown report unit tests
// Coverage gap closure: indexer, file_hash, incremental_scan, rate_limiter, phases
// VulInSpec module tests
// Inert config field wiring tests
// Phase scheduling tests
// Evidence-gating classification tests
// End-to-end evidence-gating pipeline tests
// CVE bootstrap tests
// Verification verdict parsing tests
// Prompt golden tests
// truncate_code UTF-8 boundary tests
// Structured output and unified config tests (T16, T26)
// Structural dedup tests
// Citation verification gate tests
// Cross-run prior-findings store tests
// Hunt-prompt engine wiring tests
// Org-context profile and symlink containment tests
// Hunt-module scope/skeptical-gate prompt structure tests
// Batch LLM processing tests (T14)
// Wave 2 migrated modules: report rendering, prompts, CPG, retrieval, scanner
mod agent;
mod analysis_context_tests;
mod batch_llm_phases_tests;
mod bm25_search;
mod budget_chunk_tests;
mod budget_tests;
mod chain_analysis_tests;
mod checkpoint_resume_tests;
mod checkpoint_tests;
mod chunked_analysis_tests;
mod citation_verification_tests;
mod confidence_aggregation_tests;
mod confidence_normalization;
mod confidence_normalization_update_tests;
mod confidence_refinement;
mod config;
mod coverage_eval_helpers_tests;
mod coverage_gate_script_tests;
mod coverage_llm_phase_pure_tests;

mod coverage_small_modules_tests;
mod coverage_static_orchestrator_tests;

mod cross_file_analysis;
mod cve_bootstrap_mutants;
mod cve_bootstrap_php_tests;
mod cve_bootstrap_tests;
mod cve_client_network_tests;
mod cve_client_tests;
mod cve_misc_tests;
mod cwe_router;
mod cwe_routing_phase_tests;
mod cwe_routing_tests;
mod diff_analysis_edge_tests;
mod diff_analysis_git2_tests;
mod discovery_partition_tests;
mod discovery_routing_tests;
mod discovery_skip_baseline_tests;
mod docs_config_coverage_tests;
mod docs_numbers_tests;
mod doctor_tests;
mod dry_run_tests;
mod error_taxonomy_edge_tests;
mod error_taxonomy_tests;
mod eval_tests;
mod evidence_gate_e2e_tests;
mod evidence_poc_gates_tests;
mod evidence_tests;
mod file_hash_tests;
mod findings_id_tests;
mod findings_tests;
mod fixtures;

mod git_analysis;
mod glob_exclude_tests;
mod global_fp;
mod historical_patterns_tests;
mod html_finding_renderer_tests;
mod incremental_scan_tests;
mod indexer_tests;
mod indexer_tests_new;
mod init_tests;
mod llm;
pub mod llm_analysis_chunking_tests;
mod orchestrator_integration_tests;
mod org_context_tests;
mod phantom_config_fields_tests;
mod phase;
mod php_support_tests;
mod pipeline_ordering_tests;
mod pipeline_test_helpers;
mod pipeline_tests;
mod poc_compiler_tests;
mod poc_generation_tests;
mod preset_from_config_tests;
mod preset_tests;
mod progress_bar_math_tests;
mod project_type;
mod prompt_test_fixtures;
mod rate_limiter_tests;
mod rejected_findings_tests;
mod report_fixtures;
mod retrieval_bm25_tests;
mod retrieval_mod_tests;
mod retrieval_tests;
mod root_cause_dedup_phase_tests;
mod root_cause_dedup_pure_tests;
mod router_hunt_wiring_tests;
mod router_tests;
mod run_store_tests;
mod scan_health_symptom_tests;
mod scan_health_tests;
mod scanner;
mod semgrep;
mod semgrep_ruleset_cpe_tests;
mod severity_order_tests;
mod specifications_config_tests;
mod statement_range;
mod static_analysis_prompt_tests;
mod structural_dedup_tests;
mod ticket_auth_tests;
mod ticket_git_cross_tests;
mod tickets;
mod tickets_coverage;
mod tools_tests;
mod triage_rag_tests;
mod triage_tests;
mod triage_window_tests;
mod truncate_code_tests;
mod ui_tests;
mod validation_success_path_tests;
mod validation_tests;

mod verification;
mod verification_batch_index_tests;
mod verification_blind_cap_tests;
mod verification_bug_fixes_tests;
mod verification_gate_tests;
mod verification_primitive_refutation_tests;
mod verification_verdict_tests;

mod vuln_spec_tests;
mod wp_primitive_prompt_tests;

mod prompt_absent_value_tests;

mod severity_label_tests;
mod skipped_phase_names_tests;

mod path_match_tests;

mod task1_noop_read_test;
mod verification_batch_guard_tests;
mod verification_prompt_guard_tests;

mod strip_between_markers_tests;
mod suppressions_tests;
mod upgrade_absence_confirmed_tests;
mod upgrade_absence_read_error_tests;
mod verification_tools_test;

// max_file_size_kb range validation regression tests
mod atomic_write_tests;
mod max_file_size_validation_tests;
mod subprocess_tests;
mod utf8_boundary_tests;

// Configuration and test-hygiene guard rails
mod log_capture;
mod output_dir_isolation_tests;
mod shipped_config_tests;
mod test_hygiene_tests;

// Bug verification tests for checkpoint resume state persistence
mod checkpoint_resume_state_bug_tests;

// Threat model tests
mod threat_model_tests;
// Bug verification tests for run_store timestamp resolution
mod run_store_timestamp_bug_tests;
// Verification test for file hash store persistence (VERIFY-ONLY)
mod file_hash_store_persistence_verification_tests;
// Verification test for scan health phase recording (VERIFY-ONLY)
mod scan_health_phase_recording_verification_tests;
