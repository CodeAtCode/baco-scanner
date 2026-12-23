//! Shared enrichment cache for context-builder results.
//!
//! Caches enrichment/context-builder results keyed by (file_path, function_id, content_hash).
//! Uses FileHash for content hashing, persists under output dir following incremental_scan
//! pattern, stamped with builder_versions map for invalidation.

use crate::file_hash::calculate_content_hash;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Version number for the enrichment cache schema.
pub const CACHE_SCHEMA: u32 = 1;

/// Content hash for a builder computation result.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ContentHash {
    pub file_path: String,
    pub function_id: String,
    pub content_hash: String,
}

/// Cache entry containing the actual builder result.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheEntry {
    pub content: String,
    #[serde(skip)]
    pub content_hash: String,
}

/// On-disk record format for cache entries (string-key safe).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheRecord {
    key: ContentHash,
    entry: CacheEntry,
}

/// On-disk wrapper format with record array.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct CacheWrapper {
    schema: u32,
    builder_versions: HashMap<String, u32>,
    #[serde(default)]
    records: Vec<CacheRecord>,
}

/// The persisted enrichment cache.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnrichmentCache {
    pub schema: u32,
    pub builder_versions: HashMap<String, u32>,
    #[serde(skip)]
    pub entries: HashMap<ContentHash, CacheEntry>,
}

impl Default for EnrichmentCache {
    fn default() -> Self {
        Self {
            schema: CACHE_SCHEMA,
            builder_versions: HashMap::new(),
            entries: HashMap::new(),
        }
    }
}

impl EnrichmentCache {
    /// Create a new empty cache.
    pub fn new() -> Self {
        Self::default()
    }

    /// Check if a key is in the cache.
    pub fn contains_key(&self, key: &ContentHash) -> bool {
        self.entries.contains_key(key)
    }

    /// Get an entry from the cache.
    pub fn get(&self, key: &ContentHash) -> Option<&CacheEntry> {
        self.entries.get(key)
    }

    /// Get the builder version for a builder name.
    pub fn get_builder_version(&self, builder_name: &str) -> Option<u32> {
        self.builder_versions.get(builder_name).copied()
    }

    /// Check if a builder version has changed.
    pub fn has_builder_version_changed(&self, builder_name: &str, new_version: u32) -> bool {
        self.get_builder_version(builder_name)
            .map(|v| v != new_version)
            .unwrap_or(true)
    }

    /// Check if the entire cache is invalidated (any builder version changed).
    pub fn is_invalidate_all(&self, new_builder_versions: &HashMap<String, u32>) -> bool {
        for (builder, version) in new_builder_versions {
            if self.has_builder_version_changed(builder, *version) {
                return true;
            }
        }
        false
    }

    /// Add or update an entry in the cache (idempotent).
    pub fn insert(&mut self, key: ContentHash, content: String) {
        // Compute content hash if not already stored
        let content_hash = if self.entries.contains_key(&key) {
            // Entry exists, reuse existing hash
            self.entries
                .get(&key)
                .map(|e| e.content_hash.clone())
                .unwrap_or_default()
        } else {
            // New entry, compute hash
            calculate_content_hash(content.as_bytes())
        };

        self.entries.insert(
            key,
            CacheEntry {
                content,
                content_hash,
            },
        );
    }

    /// Remove an entry from the cache.
    pub fn remove(&mut self, key: &ContentHash) -> Option<String> {
        self.entries.remove(key).map(|e| e.content)
    }

    /// Clear all entries for a specific builder (invalidation).
    pub fn clear_builder_entries(&mut self, builder_name: &str) {
        self.entries
            .retain(|key, _| key.function_id != builder_name);
    }

    /// Save the cache to disk atomically using record-based format.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        // `path` is the cache FILE path (e.g. <output_dir>/enrichment_cache.json),
        // built by cache_path(); callers that pass an output dir would silently
        // create a directory named enrichment_cache.json — the double-join bug.
        let target = path.to_path_buf();

        // Convert HashMap to Vec<CacheRecord> for string-safe serialization
        let records: Vec<CacheRecord> = self
            .entries
            .iter()
            .map(|(k, v)| CacheRecord {
                key: k.clone(),
                entry: v.clone(),
            })
            .collect();

        // Create cache wrapper with empty entries (on-disk uses records array)
        let _cache_wrapper = EnrichmentCache {
            schema: self.schema,
            builder_versions: self.builder_versions.clone(),
            entries: HashMap::new(),
        };

        let records_json = serde_json::to_string_pretty(&records)
            .map_err(|e| format!("Failed to serialize records: {}", e))?;

        let full_json = format!(
            "{{\"schema\":{},\"builder_versions\":{},\"records\":{}}}",
            _cache_wrapper.schema,
            serde_json::to_string(&_cache_wrapper.builder_versions).unwrap_or_default(),
            records_json
        );

        crate::fs_util::atomic_write(&target, full_json.as_bytes())
            .map_err(|e| format!("Failed to write enrichment cache: {}", e))
    }

    /// Load the cache from disk, rebuilding HashMap from records.
    pub fn load(path: &Path) -> Result<Self, String> {
        // `path` is the cache FILE path, same convention as save().
        let cache_path = path;

        if !cache_path.exists() {
            tracing::debug!("Enrichment cache not found, creating empty cache");
            return Ok(Self::new());
        }

        let content = fs::read_to_string(cache_path)
            .map_err(|e| format!("Failed to read enrichment cache: {}", e))?;

        // Parse as record-based wrapper format
        let wrapper: CacheWrapper = serde_json::from_str(&content)
            .map_err(|e| format!("Failed to parse enrichment cache: {}", e))?;

        // Rebuild HashMap from records
        let mut entries: HashMap<ContentHash, CacheEntry> = HashMap::new();
        for record in wrapper.records {
            entries.insert(record.key, record.entry);
        }

        // Validate schema
        if wrapper.schema != CACHE_SCHEMA {
            tracing::warn!(
                "Enrichment cache schema {} != {}, rebuilding cache",
                wrapper.schema,
                CACHE_SCHEMA
            );
            return Ok(Self::new());
        }

        Ok(Self {
            schema: wrapper.schema,
            builder_versions: wrapper.builder_versions,
            entries,
        })
    }

    /// Check if cache file exists and is valid.
    pub fn check_cache_file(path: &Path) -> bool {
        let cache_path = path.join("enrichment_cache.json");
        if !cache_path.exists() {
            return false;
        }

        // Try to read and parse
        match fs::read_to_string(&cache_path) {
            Ok(content) => match serde_json::from_str::<CacheWrapper>(&content) {
                Ok(_) => true,
                Err(e) => {
                    tracing::warn!("Corrupt enrichment cache file: {}", e);
                    false
                }
            },
            Err(e) => {
                tracing::warn!("Cannot read enrichment cache file: {}", e);
                false
            }
        }
    }
}

/// Create a cache key from file path, function ID, and content hash.
pub fn create_key(file_path: &str, function_id: &str, content_hash: &str) -> ContentHash {
    ContentHash {
        file_path: file_path.to_string(),
        function_id: function_id.to_string(),
        content_hash: content_hash.to_string(),
    }
}

/// Get the cache path relative to the output directory.
pub fn cache_path(output_dir: &Path) -> PathBuf {
    output_dir.join("enrichment_cache.json")
}
