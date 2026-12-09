use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    Semgrep(String),
    LlmAnalysis(String),
    IndependentVerifier(String),
    CpgSlice(String),
    RuleSynthesis(String),
    CweSpec(String),
    SecurityAgentVerification(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    pub source: EvidenceSource,
    pub weight: f64,
    pub detail: String,
    pub timestamp: DateTime<Utc>,
}

/// Structure to hold parsed PoC gates
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct PocGates {
    pub compiled: bool,
    pub test_passed: bool,
    pub sink_reached: bool,
    pub anchor: (String, u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerificationTier {
    Verified,
    Supported,
    Unverified,
    Proven,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum EvidenceSourceKind {
    Static,
    Llm,
    Verifier,
    Specification,
}

fn source_kind(source: &EvidenceSource) -> EvidenceSourceKind {
    match source {
        EvidenceSource::Semgrep(_) | EvidenceSource::CpgSlice(_) => EvidenceSourceKind::Static,
        EvidenceSource::LlmAnalysis(_) | EvidenceSource::RuleSynthesis(_) => {
            EvidenceSourceKind::Llm
        }
        EvidenceSource::IndependentVerifier(_) | EvidenceSource::SecurityAgentVerification(_) => {
            EvidenceSourceKind::Verifier
        }
        EvidenceSource::CweSpec(_) => EvidenceSourceKind::Specification,
    }
}

/// Classify a finding's verification tier based on its evidence.
/// - Verified: >=2 different source kinds AND at least one Verifier
/// - Supported: >=2 evidence items total, OR confidence > 0.8
/// - Unverified: otherwise
pub fn classify_finding(evidence: &[Evidence], confidence_score: f32) -> VerificationTier {
    let unique_kinds: HashSet<_> = evidence.iter().map(|e| source_kind(&e.source)).collect();
    let has_verifier = evidence
        .iter()
        .any(|e| matches!(source_kind(&e.source), EvidenceSourceKind::Verifier));

    if unique_kinds.len() >= 2 && has_verifier {
        return VerificationTier::Verified;
    }
    if evidence.len() >= 2 || confidence_score > 0.8 {
        return VerificationTier::Supported;
    }
    VerificationTier::Unverified
}

/// Classify a finding's verification tier with PoC gates support.
///
/// Returns Proven only when:
/// 1. Normal Verified conditions hold (>=2 source kinds AND at least one Verifier)
/// 2. Gates are present (not None)
/// 3. All three gates are true (compiled, test_passed, sink_reached)
/// 4. Anchor identity check passes (same file, line within ±2 of finding location)
///
/// Callers with agent verification context should use this function.
/// Everything else should use classify_finding for backward compatibility.
pub fn classify_finding_with_poc_gates(
    evidence: &[Evidence],
    confidence_score: f32,
    gates_detail: Option<String>,
    finding_file: &str,
    finding_line: u32,
) -> VerificationTier {
    // First, check if we have gates
    let gates = if let Some(detail) = gates_detail {
        parse_poc_gates(&detail)
    } else {
        None
    };

    // Without gates, fall back to normal classification
    if gates.is_none() {
        return classify_finding(evidence, confidence_score);
    }

    let gates = gates.unwrap();

    // All three gates must be true
    if !gates.compiled || !gates.test_passed || !gates.sink_reached {
        return classify_finding(evidence, confidence_score);
    }

    // Anchor identity check: same file and line within ±2
    let (anchor_file, anchor_line) = gates.anchor;
    if anchor_file != finding_file {
        return classify_finding(evidence, confidence_score);
    }
    let line_diff = (finding_line as i32).abs_diff(anchor_line as i32);
    if line_diff > 2 {
        return classify_finding(evidence, confidence_score);
    }

    // Normal Verified conditions still apply
    let unique_kinds: HashSet<_> = evidence.iter().map(|e| source_kind(&e.source)).collect();
    let has_verifier = evidence
        .iter()
        .any(|e| matches!(source_kind(&e.source), EvidenceSourceKind::Verifier));

    if unique_kinds.len() >= 2 && has_verifier {
        return VerificationTier::Proven;
    }

    // If gates pass but normal conditions don't, fall back to normal classification
    classify_finding(evidence, confidence_score)
}

/// Parse PoC gates from a detail string.
///
/// Expected format: "compiled=X test_passed=Y sink_reached=Z anchor=FILE:LINE"
/// Where X, Y, Z are "true" or "false".
///
/// Returns None for malformed input (logs are done at the recording site, not here).
#[allow(clippy::needless_pass_by_value)]
pub fn parse_poc_gates(detail: &str) -> Option<PocGates> {
    let detail = detail.trim();

    // Split by whitespace
    let tokens: Vec<&str> = detail.split_whitespace().collect();

    // We need exactly 4 key=value pairs
    if tokens.len() < 4 {
        return None;
    }

    let mut compiled = None;
    let mut test_passed = None;
    let mut sink_reached = None;
    let mut anchor = None;

    for token in &tokens {
        let parts: Vec<&str> = token.splitn(2, '=').collect();
        if parts.len() != 2 {
            continue;
        }
        let key = parts[0].trim();
        let value = parts[1].trim();

        match key {
            "compiled" => {
                if value == "true" {
                    compiled = Some(true);
                } else if value == "false" {
                    compiled = Some(false);
                } else {
                    return None;
                }
            }
            "test_passed" => {
                if value == "true" {
                    test_passed = Some(true);
                } else if value == "false" {
                    test_passed = Some(false);
                } else {
                    return None;
                }
            }
            "sink_reached" => {
                if value == "true" {
                    sink_reached = Some(true);
                } else if value == "false" {
                    sink_reached = Some(false);
                } else {
                    return None;
                }
            }
            "anchor" => {
                // Parse anchor=file:line
                let colon_pos = value.find(':')?;
                let file = &value[..colon_pos];
                let line_str = &value[colon_pos + 1..];
                if let Ok(line) = line_str.parse::<u32>() {
                    anchor = Some((file.to_string(), line));
                } else {
                    return None;
                }
            }
            _ => {}
        }
    }

    // All fields must be present
    if let (Some(comp), Some(test), Some(sink), Some(anchor)) =
        (compiled, test_passed, sink_reached, anchor)
    {
        Some(PocGates {
            compiled: comp,
            test_passed: test,
            sink_reached: sink,
            anchor,
        })
    } else {
        None
    }
}
