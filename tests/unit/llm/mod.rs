//! Unit tests for LLM module
//! Contains tests for AtomicModelSelector round-robin functionality and LlmClient

mod analysis_edge_case_tests;
mod analysis_helpers_tests;
mod ast_anchor_languages_tests;
mod ast_line_anchor_tests;
mod cache_tests;
mod circuit_breaker_tests;
mod client_infra_tests;
pub mod client_tests;
mod core_edge_tests;
pub mod llm_analysis_tests;
pub mod llm_tests;
mod metrics_compat_tests;
mod metrics_tests;
pub mod mod_config_tests;
pub mod model_selector_tests;
mod parse_tool_calls_string_args_tests;
mod phase_gating_tests;
mod request_count_tests;
mod snippet_restatement_tests;
mod statement_range_validation_tests;
mod structured_output_tests;
mod tools_response_tests;
mod verification_code_context_tests;
mod verification_tests;
mod wp_anchor_coverage_tests;
