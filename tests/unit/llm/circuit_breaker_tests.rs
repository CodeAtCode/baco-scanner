//! Circuit breaker tests for LLM failover loop

use baco::llm::{BREAKER_THRESHOLD, LlmClient, LlmConfig, LlmMetricsTracker, apply_breaker};

// ============================================================================
// apply_breaker tests
// ============================================================================

#[test]
fn test_apply_breaker_drops_only_tripped_models() {
    // Setup: 3 models, middle one is tripped (penalty >= threshold)
    let models = vec![
        "model-a".to_string(),
        "model-b".to_string(),
        "model-c".to_string(),
    ];

    let penalties = |m: &str| match m {
        "model-a" => 0,
        "model-b" => BREAKER_THRESHOLD, // tripped
        "model-c" => 1,
        _ => 0,
    };

    let result = apply_breaker(models.clone(), penalties, BREAKER_THRESHOLD);

    // model-b should be dropped, others kept in order
    assert_eq!(result, vec!["model-a".to_string(), "model-c".to_string()]);
}

#[test]
fn test_apply_breaker_all_tripped_returns_original() {
    // All models tripped -> return original list (degrade gracefully)
    let models = vec!["model-a".to_string(), "model-b".to_string()];

    let penalties = |_m: &str| BREAKER_THRESHOLD; // all tripped

    let result = apply_breaker(models.clone(), penalties, BREAKER_THRESHOLD);

    // Should return the original list unchanged
    assert_eq!(result, models);
}

#[test]
fn test_apply_breaker_zero_penalties_returns_input() {
    // No models tripped -> return all in original order
    let models = vec![
        "model-a".to_string(),
        "model-b".to_string(),
        "model-c".to_string(),
    ];

    let penalties = |_m: &str| 0; // no penalties

    let result = apply_breaker(models.clone(), penalties, BREAKER_THRESHOLD);

    assert_eq!(result, models);
}

#[test]
fn test_apply_breaker_partial_tripping() {
    // Some models at threshold-1 (kept), some at threshold (dropped)
    let models = vec![
        "model-a".to_string(),
        "model-b".to_string(),
        "model-c".to_string(),
        "model-d".to_string(),
    ];

    let penalties = |m: &str| match m {
        "model-a" => 2, // below threshold
        "model-b" => 3, // exactly threshold (tripped)
        "model-c" => 0,
        "model-d" => 4, // above threshold
        _ => 0,
    };

    let result = apply_breaker(models.clone(), penalties, BREAKER_THRESHOLD);

    // model-b and model-d dropped
    assert_eq!(result, vec!["model-a".to_string(), "model-c".to_string()]);
}

// ============================================================================
// LlmClient integration tests
// ============================================================================

fn create_test_client() -> LlmClient {
    let config = LlmConfig {
        base_url: "http://127.0.0.1:9".to_string(),
        api_key: "test-key".to_string(),
        model: "test-model".to_string(),
        models: vec![],
        timeout: 30,
        max_retries: 3,
        retry_backoff_ms: 1000,
        temperature: 0.0,
        max_reasoning_tokens: None,
        enable_llm_cache: false,
        cache_dir: None,
        max_concurrent: 3,
    };

    LlmClient::with_metrics(config, Some(LlmMetricsTracker::new()))
}

#[test]
fn test_breaker_record_failure_increments_penalty() {
    let client = create_test_client();

    // Initial penalty should be 0
    assert_eq!(client.breaker_penalty("test-model"), 0);

    // Record one failure
    client.breaker_record_failure("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 1);

    // Record second failure
    client.breaker_record_failure("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 2);
}

#[test]
fn test_breaker_record_success_resets_penalty() {
    let client = create_test_client();

    // Record some failures
    client.breaker_record_failure("test-model");
    client.breaker_record_failure("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 2);

    // Record success
    client.breaker_record_success("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 0);
}

#[test]
fn test_breaker_trips_at_threshold() {
    let client = create_test_client();

    // Record failures up to threshold-1
    client.breaker_record_failure("test-model");
    client.breaker_record_failure("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 2);

    // One more should trip it
    client.breaker_record_failure("test-model");
    assert_eq!(client.breaker_penalty("test-model"), 3);
}

#[test]
fn test_breaker_integration_apply_breaker_after_failures() {
    let client = create_test_client();

    let models = vec!["model-a".to_string(), "model-b".to_string()];

    // model-b gets 2 failures (below threshold)
    client.breaker_record_failure("model-b");
    client.breaker_record_failure("model-b");

    // apply_breaker should keep both
    let result = apply_breaker(
        models.clone(),
        |m| client.breaker_penalty(m),
        BREAKER_THRESHOLD,
    );
    assert_eq!(result, models);

    // One more failure trips model-b
    client.breaker_record_failure("model-b");

    // apply_breaker should drop model-b
    let result = apply_breaker(
        vec!["model-a".to_string(), "model-b".to_string()],
        |m| client.breaker_penalty(m),
        BREAKER_THRESHOLD,
    );
    assert_eq!(result, vec!["model-a".to_string()]);
}

#[test]
fn test_breaker_success_restores_model() {
    let client = create_test_client();

    // Trip model-b
    client.breaker_record_failure("model-b");
    client.breaker_record_failure("model-b");
    client.breaker_record_failure("model-b");
    assert_eq!(client.breaker_penalty("model-b"), BREAKER_THRESHOLD);

    // apply_breaker should drop it
    let result = apply_breaker(
        vec!["model-a".to_string(), "model-b".to_string()],
        |m| client.breaker_penalty(m),
        BREAKER_THRESHOLD,
    );
    assert_eq!(result, vec!["model-a".to_string()]);

    // Record success for model-b
    client.breaker_record_success("model-b");
    assert_eq!(client.breaker_penalty("model-b"), 0);

    // apply_breaker should keep both now
    let result = apply_breaker(
        vec!["model-a".to_string(), "model-b".to_string()],
        |m| client.breaker_penalty(m),
        BREAKER_THRESHOLD,
    );
    assert_eq!(result, vec!["model-a".to_string(), "model-b".to_string()]);
}
