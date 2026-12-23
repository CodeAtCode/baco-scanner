//! Shared utilities and imports for unit tests
//!
//! Re-exports common test fixtures from report_fixtures for backward compatibility.

pub use super::report_fixtures_tests::{
    create_temp_scan_dir, create_test_finding, create_test_fp_store,
};
