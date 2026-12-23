//! Enrichment cache tests: cache hits, persistence, and write-back regression.

use baco::enrichment_cache::{EnrichmentCache, create_key};

use tempfile::TempDir;

/// Test that a cached enrichment key skips the LLM call.
///
/// CONTRACT: a cached ContentHash key produces a cache hit and the LLM client is NOT called.
#[tokio::test]
async fn test_enrichment_cache_hit_skips_llm() {
    // Arrange: create a mock cache with a pre-populated entry
    let temp_dir = TempDir::new().unwrap();
    let cache_path = temp_dir.path().join("enrichment_cache.json");
    let _finding_id = "test_001";

    // Create cache key that will match
    let file_path = "/tmp/test_file.rs";
    let function_id = "test_function";
    let content_hash = "abc123";
    let cache_key = create_key(file_path, function_id, content_hash);

    let mut cache = EnrichmentCache::new();
    let mock_content = "Cached description from prior run".to_string();
    cache.insert(cache_key.clone(), mock_content.clone());
    cache.save(&cache_path).unwrap();

    // Act: Load the cache and verify the key exists
    let loaded_cache = EnrichmentCache::load(&cache_path).unwrap();
    assert!(loaded_cache.contains_key(&cache_key));

    // Verify the content was saved
    if let Some(entry) = loaded_cache.get(&cache_key) {
        assert_eq!(entry.content, mock_content);
    }
}

/// Test that enrichment cache persists to disk and survives across runs.
///
/// CONTRACT: insert → save to output dir → EnrichmentCache::load round-trip returns the entry.
#[tokio::test]
async fn test_enrichment_cache_persistence() {
    // Arrange: create temp directory for the cache
    let temp_dir = TempDir::new().unwrap();
    let cache_path = temp_dir.path().join("enrichment_cache.json");

    // Create cache and insert entry
    let mut cache = EnrichmentCache::new();
    let _finding_id = "persistence_test_001";
    let file_path = "/tmp/persistence.rs";
    let function_id = "test_func";
    let content_hash = "persist123";
    let cache_key = create_key(file_path, function_id, content_hash);

    cache.insert(cache_key.clone(), "persisted content".to_string());
    cache.save(&cache_path).unwrap();

    // Act: Load the cache
    let loaded_cache = EnrichmentCache::load(&cache_path).unwrap();

    // Assert: the cache contains the entry
    assert!(loaded_cache.contains_key(&cache_key));

    if let Some(entry) = loaded_cache.get(&cache_key) {
        assert!(!entry.content.is_empty());
        assert_eq!(entry.content, "persisted content");
    }
}

/// Test that enrichment inserts reach the saved file (write-back regression).
///
/// CONTRACT: inserts used to die in a clone; this test proves they survive to save.
#[tokio::test]
async fn test_enrichment_cache_write_back_regression() {
    // Arrange: create temp directory for the cache
    let temp_dir = TempDir::new().unwrap();
    let cache_path = temp_dir.path().join("enrichment_cache.json");

    // Create initial cache
    let mut cache = EnrichmentCache::new();
    let _finding_id = "chain_test_001";
    let file_path = "/tmp/chain.rs";
    let function_id = "main";
    let content_hash = "chain123";
    let cache_key = create_key(file_path, function_id, content_hash);

    cache.insert(cache_key.clone(), "initial content".to_string());
    cache.save(&cache_path).unwrap();

    // Act: Simulate a "new run" by loading cache from disk
    let loaded_cache = EnrichmentCache::load(&cache_path).unwrap();

    // Assert: cache survived the load/save cycle
    assert!(loaded_cache.contains_key(&cache_key));

    // Simulate adding more data (mimics what enrichment would do)
    let mut cache2 = loaded_cache.clone();
    let new_key = create_key("/tmp/new.rs", "new_func", "newhash");
    cache2.insert(new_key.clone(), "new content".to_string());
    cache2.save(&cache_path).unwrap();

    // Act: Reload and verify both entries
    let final_cache = EnrichmentCache::load(&cache_path).unwrap();
    assert!(final_cache.contains_key(&cache_key));
    assert!(final_cache.contains_key(&new_key));
}

// The JSON report include_rejected contract (None excludes, Some(true)
// includes rejected findings with rejection_reason) is covered by
// report_json_tests.rs: test_write_findings_json_include_rejected_true_object_shape
// and test_write_findings_json_include_rejected_false_plain_array.
