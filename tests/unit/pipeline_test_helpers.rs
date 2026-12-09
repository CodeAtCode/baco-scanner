//! Shared test helpers for pipeline/phase-related tests
//!
//! Used by: phase_dispatch_tests.rs, pipeline_ordering_tests.rs

use baco::checkpoint::ScanPhase;
use baco::scanner::phase_spec::PhaseSpec;

/// All ScanPhase variants that should have match arms in run_phase.
/// Terminal/orphaned phases are handled by the _ catch-all, which is correct.
/// Derived from the single-source pipeline table (src/scanner/phase_spec.rs).
pub fn active_phases() -> Vec<ScanPhase> {
    actual_pipeline_phases()
}

/// Orphaned phases that should fall through to the _ catch-all.
/// These have no implementation and should be skipped gracefully.
pub fn orphaned_phases() -> Vec<ScanPhase> {
    vec![]
}

/// Terminal states.
pub fn terminal_phases() -> Vec<ScanPhase> {
    vec![ScanPhase::Complete, ScanPhase::Error]
}

/// All phases that appear in the sequential_phases array in orchestrator.rs
pub fn sequential_pipeline_phases() -> Vec<ScanPhase> {
    PhaseSpec::sequential().to_vec()
}

/// The actual phases executed by the hard-coded orchestrator (parallel + sequential).
/// Built from active_phases minus orphaned/terminal phases.
pub fn actual_pipeline_phases() -> Vec<ScanPhase> {
    PhaseSpec::all().to_vec()
}
