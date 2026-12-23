//! AI aggregation module for LLM-based finding analysis

pub mod conflict_resolver;
pub mod deduplication;
pub mod enrichment;
pub mod models;

pub use enrichment::EnrichmentService;
pub use models::{AiAggregationPhase, AiAggregationResult};
// Re-export Llm::ScanError for compatibility
pub use crate::llm::ScanError;
