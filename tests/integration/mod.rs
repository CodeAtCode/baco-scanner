//! Integration tests for baco
//!
//! These tests verify interactions between multiple components.

pub mod common;

mod agent;
mod cli;
mod cross_scan_merge;
mod cwe_rag_in_prompt_tests;
mod cwe_rag_pipeline_tests;
mod determinism;
mod moe_pipeline_tests;
mod semgrep;
mod sv_trusteval_tests;
mod wp_detection_tests;

// Triple path context integration tests (T2.2)
mod triple_path_tests;

// C++ preset detection tests
mod cpp_detection_tests;

// Eval harness oracle scoring tests
mod eval_oracle_tests;

// Lane 4: Class C method-call sink e2e regression test
mod class_c_sink_tests;

// Taint rule detection across multiple languages
mod taint_languages_e2e_tests;
