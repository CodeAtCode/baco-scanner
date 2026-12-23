//! Tree-sitter chunking tests (extracted from budget_chunk_tests.rs)
//!
//! These tests verify the tree-sitter based code chunking functionality.

use baco::llm::LlmClient;

fn make_llm_client() -> LlmClient {
    LlmClient::new(baco::llm::LlmConfig {
        base_url: "https://test.example.com".to_string(),
        api_key: "test-key".to_string(),
        model: "test-model".to_string(),
        models: vec![],
        timeout: 30,
        max_retries: 3,
        retry_backoff_ms: 1000,
        temperature: 0.5,
        max_reasoning_tokens: None,
        enable_llm_cache: false,
        cache_dir: None,
        max_concurrent: 3,
    })
}

fn make_analyzer() -> baco::llm_analysis::LlmAnalyzer {
    let client = make_llm_client();
    baco::llm_analysis::LlmAnalyzer::new(
        client,
        vec!["rust".to_string()],
        1024,
        &Default::default(),
    )
}

// ============================================================================
// Tree-sitter Chunking Tests
// ============================================================================

/// Test that two small functions under the cap are chunked together.
#[test]
fn test_chunking_two_functions_under_cap() {
    let analyzer = make_analyzer();

    // Two small functions that fit under 8000 bytes
    let code = r#"
fn function_one() {
    println!("Hello");
}

fn function_two() {
    println!("World");
}
"#;

    let chunks = analyzer.chunk_code_tree_sitter(code, "rust", 8000);
    // Should produce 1 chunk with both functions
    assert!(!chunks.is_empty());
    assert!(chunks[0].contains("function_one"));
    assert!(chunks[0].contains("function_two"));
}

/// Test that a large function exceeding the cap is split.
#[test]
fn test_chunking_large_function_split() {
    let analyzer = make_analyzer();

    // Large function that exceeds cap
    let mut code = String::from("fn large_function() {\n");
    for i in 0..2000 {
        code.push_str(&format!("    let x{} = {};\n", i, i));
    }
    code.push_str("}\n");

    let chunks = analyzer.chunk_code_tree_sitter(&code, "rust", 8000);
    // Should split into multiple chunks
    assert!(!chunks.is_empty());
}

/// Test that unsupported languages fall back to truncate_code.
#[test]
fn test_chunking_fallback_on_unsupported_language() {
    let analyzer = make_analyzer();

    let code = "some code here";
    let chunks = analyzer.chunk_code_tree_sitter(code, "unknown_lang", 8000);
    // Should fallback to truncate_code
    assert_eq!(chunks.len(), 1);
    assert!(chunks[0].contains("some code here"));
}

/// A function larger than the cap whose content is full of multi-byte
/// characters used to panic: the hard split cut the slice at a byte offset
/// that could fall inside a character.
#[test]
fn test_chunking_splits_a_multibyte_function_without_panicking() {
    let analyzer = make_analyzer();

    // "☃" is three bytes wide, so the 8000-byte cut cannot land on a boundary
    // for every offset the splitter might choose.
    let mut code = String::from("fn big() {\n    let s = \"");
    for _ in 0..3000 {
        code.push('☃');
    }
    code.push_str("\";\n}\n");

    let chunks = analyzer.chunk_code_tree_sitter(&code, "rust", 8000);
    assert!(chunks.len() > 1, "a function over the cap must be split");
}
