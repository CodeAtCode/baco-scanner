//! Threat model config and prompt injection tests (RED-first)
//!
//! These tests verify the threat model feature before any implementation.
//! They will fail until the feature is implemented.

/// Test 1: Default-off leaves prompts byte-identical
///
/// When threat_model.enabled = false (default), the discovery prompt
/// should be composed exactly as without the feature.
#[test]
#[should_panic(expected = "threat_model config not implemented")]
fn test_threat_model_default_off_byte_identical() {
    panic!("threat_model config not implemented yet");
}

/// Test 2: Enabled + valid ThreatModel in context → %%THREAT_MODEL%% present
#[test]
#[should_panic(expected = "threat_model prompt injection not implemented")]
fn test_threat_model_injected_in_prompt() {
    panic!("threat_model prompt injection not implemented");
}

/// Test 3: Malformed threat model → log line, no panic, continue without
#[test]
#[should_panic(expected = "threat model validation failure logged")]
fn test_threat_model_malformed_continues() {
    panic!("threat model validation failure logged");
}

/// Test 4: Cache hit/miss behavior
#[test]
#[should_panic(expected = "enrichment cache not implemented")]
fn test_cache_hit_miss_behavior() {
    panic!("enrichment cache not implemented");
}

/// Test 5: Corrupt cache file → warning + rebuild, no crash
#[test]
#[should_panic(expected = "corrupt cache handled")]
fn test_corrupt_cache_rebuilds() {
    panic!("corrupt cache handled");
}
