use crate::agent;
use crate::agent::executor::execute_tool_calls;
use crate::agent::sandbox::ToolSandbox;
use crate::agent::tool_schema::ToolRegistry;
use crate::checkpoint::ScanPhase;
use crate::config;
use crate::error::ScanResult;
use crate::findings::VerificationStatus;
use crate::findings::VulnerabilityFinding;
use crate::llm::{ChatMessage, LlmChatClient, ToolSchema};
use crate::poc_compiler::PocCompiler;
use crate::poc_generation::{PoCFormat, PoCGenerationEngine};
use crate::prompt::loader::{load_hunt_prompts, load_phase_prompts};
use crate::prompt::templates::cwe_to_hunt_domain;
use crate::scanner::phases::PhaseConfig;
use crate::scanner::progress::progress_position;
use crate::scanner_types::project::ProjectStack;
use crate::semgrep::parser::extract_code_snippet;
use rand;
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::Arc;

/// Batch verification result: (status, notes, gate_answers)
type BatchVerificationResult = (VerificationStatus, String, Option<Vec<(String, bool)>>);

/// Rejected finding with its rejection reason.
pub type RejectedFinding = (VulnerabilityFinding, String);

/// Batch verification verdict item (index + verdict + reason)
#[derive(Deserialize, Debug)]
struct BatchVerdictItem {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    index: Option<usize>,
    #[serde(default)]
    verification_status: String,
    verification_notes: Option<String>,
    /// The seven-question gate the prompt asks for. It was always requested and
    /// never read, so the status was the model's unsupported word.
    #[serde(default)]
    seven_question_gate: Option<SevenQuestionGate>,
    #[serde(default)]
    concrete_impact_proof: Option<ImpactProof>,
}

#[derive(Deserialize, Debug, Default)]
pub struct SevenQuestionGate {
    #[serde(default)]
    pub reachability: Option<String>,
    #[serde(default)]
    pub controllability: Option<String>,
    #[serde(default)]
    pub preconditions: Option<String>,
    #[serde(default)]
    pub impact: Option<String>,
    #[serde(default)]
    pub context: Option<String>,
    #[serde(default)]
    pub evidence: Option<String>,
    #[serde(default)]
    pub confidence: Option<String>,
}

#[derive(Deserialize, Debug, Default)]
pub struct ImpactProof {
    #[serde(default)]
    pub attack_vector: Option<String>,
    #[serde(default)]
    pub is_theoretical: Option<bool>,
}

/// A gate answer as a decision: `Some(true)`/`Some(false)` for a stated yes or
/// no, `None` for anything else.
///
/// "unknown" must land on `None`. Treating it as a no would let an unanswered
/// question kill a finding, and treating it as a yes would let it through --
/// either way the judge would decide the finding by what it failed to say.
fn answered_yes(answer: &Option<String>) -> Option<bool> {
    let answer = answer.as_deref()?.trim().to_ascii_lowercase();
    match answer.as_str() {
        "yes" | "true" | "confirmed" => Some(true),
        "no" | "false" => Some(false),
        _ => None,
    }
}

/// Apply the gate the prompt already states, to a verdict the model returned.
///
/// The prompt defines it: a hard NO on reachability or controllability kills the
/// finding, a YES on preconditions kills it, and passing the first three still
/// needs all four remaining answers affirmative. Anything short of that is
/// `needs_review`. Without this the seven questions were decoration -- the
/// parser read `verification_status` and dropped them, so `confirmed` was the
/// model's word with nothing behind it.
///
/// Returns a reason when the verdict was downgraded.
/// Whether the judge was shown any of the finding's code.
///
/// The prompt asks the seven questions "against the CODE SHOWN", and
/// `build_volatile_verification_tail` only emits code for a finding that has a
/// line to read around or a snippet attached. A finding with neither is graded
/// from its own description, so `confirmed` on one is a judgement about prose.
pub fn judge_saw_no_code(finding: &VulnerabilityFinding) -> bool {
    let no_snippet = finding
        .code_snippet
        .as_deref()
        .map(str::trim)
        .is_none_or(str::is_empty);
    no_snippet && finding.line_number.is_none()
}

/// Refute a confirmed finding by reading the code, not the model's opinion of it.
///
/// The seven gate questions are the model judging itself: it is shown ±5 lines
/// around the anchored line and asked whether a guard is present. When the guard
/// is there but outside that window, or the model simply misreads it, it answers
/// "no" and the finding survives.
///
/// This asks the same question the detection phase asks, from the same code. If
/// the function the title names contains a required security primitive, the
/// finding is a false positive -- decided by reading the body, not by asking.
/// No LLM call is involved, and the two phases can no longer disagree about
/// what a primitive is.
///
/// Only ever downgrades. A finding that is not confirmed is left alone.
pub fn refute_with_primitive_check(
    finding: &VulnerabilityFinding,
    status: VerificationStatus,
    notes: &str,
    primitives: &std::collections::HashMap<String, Vec<String>>,
) -> (VerificationStatus, String) {
    if status != VerificationStatus::Confirmed {
        return (status, notes.to_string());
    }
    match probe_primitive(finding, primitives) {
        PrimitiveProbe::Found(found) => {
            let reason = format!(
                "not confirmed: {} found in the body of the function this finding names",
                found
            );
            let merged = if notes.trim().is_empty() {
                reason
            } else {
                format!("{notes} ({reason})")
            };
            (VerificationStatus::FalsePositive, merged)
        }
        PrimitiveProbe::Unreadable(read_error) => {
            let reason = format!("{read_error}: {path}", path = finding.file_path);
            let merged = if notes.trim().is_empty() {
                reason
            } else {
                format!("{notes} ({reason})")
            };
            (VerificationStatus::NeedsReview, merged)
        }
        // Neither outcome refutes anything: a body with no primitive, and a
        // check that could not run, both leave a confirmed finding alone.
        PrimitiveProbe::Absent | PrimitiveProbe::NotChecked => (status, notes.to_string()),
    }
}

/// Adjust a finding's status by checking for absent security primitives.
///
/// The inverse of `refute_with_primitive_check`: when a finding describes a
/// sensitive-state mutation and the function body contains NO security primitive,
/// the finding is likely a true positive.
///
/// Sensitive-state categories (matched by keyword in title/description):
/// - Privilege escalation
/// - Role/permission change
/// - Authentication state change
/// - Session manipulation
/// - CSRF protection absence
///
/// Acts on both `NeedsReview` and `Confirmed` findings:
/// - `NeedsReview` + no primitive → upgrade to `Confirmed`.
/// - `NeedsReview` + primitive found → stay `NeedsReview`.
/// - `NeedsReview` + unreadable file → stay `NeedsReview` (never confirm on a
///   missing file).
/// - `Confirmed` + no primitive → stay `Confirmed` (absence corroborates).
/// - `Confirmed` + primitive found → downgrade to `NeedsReview` (the primitive
///   may be a mitigation the model missed).
/// - `Confirmed` + unreadable file → stay `Confirmed` (don't downgrade on a
///   read error).
///
/// Returns `(status, notes)` unchanged if the finding does not match the
/// sensitive-state pattern or if absence detection is disabled.
pub fn upgrade_for_absent_primitive(
    finding: &VulnerabilityFinding,
    status: VerificationStatus,
    notes: &str,
    primitives: &std::collections::HashMap<String, Vec<String>>,
    enable_absence_detection: bool,
) -> (VerificationStatus, String) {
    if !enable_absence_detection {
        return (status, notes.to_string());
    }
    let was_confirmed = status == VerificationStatus::Confirmed;
    if status != VerificationStatus::NeedsReview && !was_confirmed {
        return (status, notes.to_string());
    }
    if !is_sensitive_state_mutation(finding) {
        return (status, notes.to_string());
    }
    match probe_primitive(finding, primitives) {
        PrimitiveProbe::Found(found) => {
            let reason = if was_confirmed {
                format!(
                    "downgraded from confirmed: {found} found in the body of the function this finding names — primitive may be a mitigation"
                )
            } else {
                format!(
                    "not confirmed by absence: {found} found in the body of the function this finding names"
                )
            };
            let merged = if notes.trim().is_empty() {
                reason
            } else {
                format!("{notes} ({reason})")
            };
            (VerificationStatus::NeedsReview, merged)
        }
        PrimitiveProbe::Unreadable(read_error) => {
            let reason = format!(
                "not confirmed by absence: cannot read file to check for primitive ({read_error}: {path})",
                path = finding.file_path
            );
            let merged = if notes.trim().is_empty() {
                reason
            } else {
                format!("{notes} ({reason})")
            };
            (status, merged)
        }
        PrimitiveProbe::Absent => {
            let reason = if was_confirmed {
                "corroborated by absence: no security primitive found in the body of the function this finding names"
            } else {
                "confirmed by absence: no security primitive found in the body of the function this finding names"
            };
            let merged = if notes.trim().is_empty() {
                reason.to_string()
            } else {
                format!("{notes} ({reason})")
            };
            (VerificationStatus::Confirmed, merged)
        }
        // The check did not run, so nothing was learned about absence and the
        // status must not move on the strength of it.
        PrimitiveProbe::NotChecked => {
            let reason = if was_confirmed {
                "not checked: no security primitive is configured for this file's language, or the function this finding names has no body in this file"
            } else {
                "not checked: no security primitive is configured for this file's language, or the function this finding names has no body in this file — absence was not established"
            };
            let merged = if notes.trim().is_empty() {
                reason.to_string()
            } else {
                format!("{notes} ({reason})")
            };
            (status, merged)
        }
    }
}

/// Check if a finding describes a sensitive-state mutation.
///
/// Matches keywords in the title and description that indicate:
/// - Privilege escalation
/// - Role/permission change
/// - Authentication state change
/// - Session manipulation
/// - CSRF protection absence
fn is_sensitive_state_mutation(finding: &VulnerabilityFinding) -> bool {
    let text = format!(
        "{} {}",
        finding.title.to_lowercase(),
        finding.description.to_lowercase()
    );
    let sensitive_keywords = [
        "privilege",
        "escalat",
        "role",
        "permission",
        "auth",
        "session",
        "capability",
        "csrf",
        "nonce",
        "token",
    ];
    sensitive_keywords.iter().any(|kw| text.contains(*kw))
}

/// Outcome of looking for a security primitive in the body of the function a
/// finding names.
///
/// `Absent` and `NotChecked` are deliberately distinct. Only a body that was
/// read and searched can support "no primitive found"; when the language has no
/// primitives configured, the title names no function, or that function has no
/// body here, nothing was searched and nothing was learned.
enum PrimitiveProbe {
    /// The body was read and contains one of the configured primitives.
    Found(String),
    /// The body was read and contains none of them.
    Absent,
    /// The check could not run, so absence was not established.
    NotChecked,
    /// The file could not be read (missing, permissions, non-UTF-8).
    Unreadable(String),
}

/// Look for a configured security primitive in the body of the named function.
fn probe_primitive(
    finding: &VulnerabilityFinding,
    primitives: &std::collections::HashMap<String, Vec<String>>,
) -> PrimitiveProbe {
    let language = extract_language_from_path(&finding.file_path);
    let Some(for_language) = primitives.get(&language) else {
        return PrimitiveProbe::NotChecked;
    };
    if for_language.is_empty() {
        return PrimitiveProbe::NotChecked;
    }
    let Some(name) = crate::llm_analysis::function_names_in_title(&finding.title)
        .into_iter()
        .next()
    else {
        return PrimitiveProbe::NotChecked;
    };
    let content = match std::fs::read_to_string(&finding.file_path) {
        Ok(c) => c,
        Err(e) => return PrimitiveProbe::Unreadable(format!("cannot read file: {}", e)),
    };
    let ranges = crate::llm_analysis::function_line_ranges(&content, &language);
    let Some((start, end)) = ranges.get(&name).copied() else {
        return PrimitiveProbe::NotChecked;
    };
    let Some(body) = body_of(&content, start, end) else {
        return PrimitiveProbe::NotChecked;
    };
    match for_language
        .iter()
        .find(|p| !p.is_empty() && body.contains(p.as_str()))
    {
        Some(found) => PrimitiveProbe::Found(found.clone()),
        None => PrimitiveProbe::Absent,
    }
}

/// The function body, by its 1-indexed line range.
fn body_of(content: &str, start_line: usize, end_line: usize) -> Option<String> {
    let lines: Vec<&str> = content.lines().collect();
    let from = start_line.checked_sub(1)?;
    let to = end_line.min(lines.len());
    if from >= to {
        return None;
    }
    Some(lines[from..to].join("\n"))
}

/// Extract the full function body containing a finding.
///
/// Returns the function body as a string if:
/// - The finding's title contains a function name
/// - The file can be read
/// - The function is found in the AST
///
/// Silently returns None if any step fails (fallback to ±5 lines context).
pub(crate) fn function_body_for_finding(finding: &VulnerabilityFinding) -> Option<String> {
    // Try to extract a function name from the title
    let name = crate::llm_analysis::function_names_in_title(&finding.title)
        .into_iter()
        .next()?;

    // Try to read the file
    let content = std::fs::read_to_string(&finding.file_path).ok()?;

    // Get the language from the file path
    let language = extract_language_from_path(&finding.file_path);
    if language.is_empty() {
        return None;
    }

    // Get function line ranges from the AST
    let ranges = crate::llm_analysis::function_line_ranges(&content, &language);
    let (start, end) = *ranges.get(&name)?;

    // Extract and return the function body
    body_of(&content, start, end)
}

/// Cap a verdict on a finding the judge was shown nothing for.
///
/// A real finding can reach here without a line: a chunked file whose reported
/// position did not map, or a hook whose handler name the AST could not
/// resolve. Losing the line is the right outcome -- a wrong line is worse --
/// but it must not also buy a confirmation nobody checked.
pub fn cap_blind_verdict(
    status: VerificationStatus,
    finding: &VulnerabilityFinding,
    notes: &str,
) -> (VerificationStatus, String) {
    if status != VerificationStatus::Confirmed || !judge_saw_no_code(finding) {
        return (status, notes.to_string());
    }
    let reason = "not confirmed: no line and no snippet, so no code was shown to verify against";
    let merged = if notes.trim().is_empty() {
        reason.to_string()
    } else {
        format!("{notes} ({reason})")
    };
    (VerificationStatus::NeedsReview, merged)
}

/// Apply the seven-question gate to a verification verdict.
///
/// Graduated gate logic:
/// - Reachability = NO → NeedsReview (not FalsePositive) - insufficient context
/// - Controllability = NO → NeedsReview (not FalsePositive) - insufficient context
/// - Preconditions = YES → FalsePositive (explicit sanitization blocking attack)
/// - Context = NO → FalsePositive (test/example code)
/// - Impact = NO → NeedsReview (not FalsePositive) - absence of evidence
/// - Evidence = NO → NeedsReview (already)
/// - Confidence = NO → NeedsReview (already)
///
/// Only downgrade to FalsePositive when there is POSITIVE evidence the finding is wrong.
pub fn apply_gate_parts(
    status: &mut VerificationStatus,
    gate: Option<&SevenQuestionGate>,
    proof: Option<&ImpactProof>,
) -> Option<String> {
    if *status != VerificationStatus::Confirmed {
        return None;
    }
    // A Confirmed verdict without a gate is a prompt bug or model error.
    // The prompt now explicitly asks for the gate, so its absence is visible.
    // Fail loudly by downgrading to NeedsReview rather than silently passing.
    let gate = match gate {
        Some(g) => g,
        None => {
            *status = VerificationStatus::NeedsReview;
            return Some("gate: missing seven_question_gate for confirmed verdict".to_string());
        }
    };

    // Graduated gate: reachability = NO means insufficient context, not a false positive
    if answered_yes(&gate.reachability) == Some(false) {
        *status = VerificationStatus::NeedsReview;
        return Some("gate: not reachable from user input (needs human review)".to_string());
    }
    // Graduated gate: controllability = NO means insufficient context, not a false positive
    if answered_yes(&gate.controllability) == Some(false) {
        *status = VerificationStatus::NeedsReview;
        return Some("gate: attacker does not control the input (needs human review)".to_string());
    }
    // Preconditions = YES means explicit sanitization blocking the attack - real false positive
    if answered_yes(&gate.preconditions) == Some(true) {
        *status = VerificationStatus::FalsePositive;
        return Some("gate: blocked by existing validation".to_string());
    }
    // Context = NO means test/example code - real false positive
    if answered_yes(&gate.context) == Some(false) {
        *status = VerificationStatus::FalsePositive;
        return Some("gate: test or example code, not a production path".to_string());
    }
    // Graduated gate: impact = NO means absence of evidence, not evidence of absence
    if answered_yes(&gate.impact) == Some(false) {
        *status = VerificationStatus::NeedsReview;
        return Some("gate: no concrete security impact (needs human review)".to_string());
    }
    if answered_yes(&gate.evidence) == Some(false) {
        *status = VerificationStatus::NeedsReview;
        return Some("gate: no code evidence for the claim".to_string());
    }
    if answered_yes(&gate.confidence) == Some(false) {
        *status = VerificationStatus::NeedsReview;
        return Some("gate: judge does not hold it a true positive".to_string());
    }

    // The prompt requires a concrete impact scenario, and downgrades a
    // theoretical one. A confirmed finding with none is unbacked.
    if let Some(proof) = proof {
        let empty = proof
            .attack_vector
            .as_deref()
            .map(str::trim)
            .is_none_or(str::is_empty);
        if empty || proof.is_theoretical == Some(true) {
            *status = VerificationStatus::NeedsReview;
            return Some("gate: impact is theoretical or unstated".to_string());
        }
    }

    None
}

/// Load the verification prompt from prompts/phases/llm_verification.md.
/// This is the single source of truth for the LLM Verification phase prompt.
pub fn load_verification_prompt() -> String {
    let loaded = load_phase_prompts(None);
    require_verification_prompt(loaded.get("llm_verification").map(String::as_str))
}

/// The guard on the verification prompt, separated from loading it.
///
/// `load_phase_prompts(None)` resolves the packaged directory, so the panic branch is
/// unreachable from a test that calls `load_verification_prompt`. Extracted so both
/// ways of failing — absent, and present but empty — can be exercised directly.
pub fn require_verification_prompt(text: Option<&str>) -> String {
    match text {
        Some(text) if !text.trim().is_empty() => text.to_string(),
        other => panic!(
            "prompts/phases/llm_verification.md is missing or empty (loaded value: {:?}). \
             The verification phase cannot run without its prompt: an empty prompt sent to the \
             model produces arbitrary verdicts for every finding, and they would be recorded as \
             if they were the model's reasoned answer. This is a packaging fault, not a runtime \
             condition to recover from.",
            other.unwrap_or("<absent>")
        ),
    }
}

/// Build stable prefix for verification prompt (byte-stable across findings in same phase+domain)
/// Returns the prefix that should be cached by LLM providers.
/// Hunt domain guidance is injected per CWE-routed domain present in the batch.
pub fn build_stable_verification_prefix(
    findings: &[VulnerabilityFinding],
    hunt_prompts: &HashMap<String, String>,
    required_primitives: &HashMap<String, Vec<String>>,
) -> String {
    // Load the prompt from the .md file - this is the single source of truth
    let mut prefix = load_verification_prompt();

    // Add hunt domain guidance (stable within phase+domain)
    let mut added_domains: std::collections::HashSet<String> = std::collections::HashSet::new();
    for finding in findings {
        if let Some(domain) = finding
            .cwe_id
            .as_ref()
            .and_then(|cwe| cwe_to_hunt_domain(cwe))
        {
            let domain_str = domain.to_string();
            if added_domains.insert(domain_str.clone()) {
                if let Some(hunt_prompt) = hunt_prompts.get(&domain_str) {
                    if !hunt_prompt.is_empty() {
                        prefix.push_str(&format!(
                            "=== HUNT DOMAIN GUIDANCE ({}) ===\n{}\n=== END HUNT GUIDANCE ===\n\n",
                            domain_str, hunt_prompt
                        ));
                    }
                }
            }
        }
    }
    // Add required security primitives section per language
    // Build set of languages present in findings based on file extensions
    let mut finding_languages: std::collections::HashSet<String> = std::collections::HashSet::new();
    for finding in findings {
        let lang = extract_language_from_path(&finding.file_path);
        finding_languages.insert(lang);
    }

    // Sort language keys alphabetically for byte-stable output
    let mut sorted_langs: Vec<&String> = required_primitives
        .keys()
        .filter(|k| finding_languages.contains(*k))
        .collect();
    sorted_langs.sort();

    for lang_key in sorted_langs {
        if let Some(primitives) = required_primitives.get(lang_key) {
            if !primitives.is_empty() {
                let primitives_str = primitives.join(", ");
                prefix.push_str(&format!(
                    "## Required Security Primitives (language: {})\n\
                     For findings in {} files that describe privileged actions (database writes, option updates, capability-gated routes, AJAX/REST handlers), the following framework primitives MUST be present in the shown code or surrounding context before the privileged action:\n\
                     {}\n\
                     If NONE of these primitives appear in the code or its surrounding context, treat the ABSENCE as evidence strengthening the finding (missing CSRF/authorization control). If any primitive IS present, treat it as a mitigating factor and record it in mitigating_factors.\n\n",
                    lang_key, lang_key, primitives_str
                ));
            }
        }
    }

    prefix
}

/// Extract language key from file path for required primitives matching.
/// .phtml -> "php"; otherwise extension string as-is.
pub fn extract_language_from_path(file_path: &str) -> String {
    if let Some(ext) = std::path::Path::new(file_path).extension() {
        let ext_str = ext.to_string_lossy().to_lowercase();
        if ext_str == "phtml" {
            return "php".to_string();
        }
        return ext_str;
    }
    String::new()
}

/// Build volatile tail for verification prompt (finding-specific content)
/// This content varies per finding and should come AFTER the stable prefix.
pub fn build_volatile_verification_tail(
    findings: &[VulnerabilityFinding],
    _hunt_prompts: &HashMap<String, String>,
) -> String {
    let mut tail = String::new();

    for (i, finding) in findings.iter().enumerate() {
        tail.push_str(&format!(
            "Finding #{}: {}\n\
             Location: {}:{}\n\
             Description: {}\n\
             Sources: {:?}\n",
            i,
            finding.title,
            finding.file_path,
            finding.line_number.unwrap_or(0),
            finding.description,
            finding.sources
        ));

        if let Some(ref snippet) = finding.code_snippet {
            tail.push_str(&format!("Vulnerable code:\n```\n{}\n```\n", snippet));
        }

        // Add surrounding code context from disk (±5 lines) using the shared helper
        if let Some(line_num) = finding.line_number {
            let context = extract_code_snippet(&finding.file_path, line_num, 5);
            tail.push_str(&format!(
                "Code context ({}:{}):\n{}\n",
                finding.file_path, line_num, context
            ));

            // Add full function body for better LLM context
            if let Some(body) = function_body_for_finding(finding) {
                tail.push_str(&format!(
                    "Full function body for context ({}):\n```\n{}\n```\n",
                    finding.title, body
                ));
            }
        }

        tail.push_str("\n---\n\n");
    }

    tail.push_str(
         "Return JSON array now. Each element must include:\n\
          - \"index\": <0-based position of the finding in the batch (0, 1, 2, ...)>\n\
          - \"verification_status\": \"confirmed|false_positive|needs_review\"\n\
          - \"verification_notes\": \"detailed reasoning including gate answers and seven-question gate application\"\n\
          - \"seven_question_gate\": {\"reachability\": \"yes|no|unknown\", \"controllability\": \"yes|no|unknown\", \"preconditions\": \"yes|no|unknown\", \"impact\": \"yes|no|unknown\", \"context\": \"yes|no|unknown\", \"evidence\": \"yes|no|unknown\", \"confidence\": \"yes|no|unknown\"}\n\
          - \"concrete_impact_proof\": {\"attack_vector\": \"exact attack scenario with input and location\", \"consequence\": \"specific security impact\", \"is_theoretical\": true|false}\n\
          Example: [{\"index\": 0, \"verification_status\": \"confirmed\", \"seven_question_gate\": {...}, \"concrete_impact_proof\": {...}}, ...]\n"
     );

    tail
}

/// Map a finding's file extension to a control-path language. Extensions outside the
/// supported set return None so the section is omitted — an explicit skip, never a
/// wrong-language parse.
/// shortcut: control_path::Language covers C, Rust, Python, JavaScript only; extend that enum (and this match) when C++/PHP/Go parsing lands.
fn control_path_language(file_path: &str) -> Option<crate::context::control_path::Language> {
    let ext = file_path.rsplit('.').next()?.to_lowercase();
    match ext.as_str() {
        "c" | "h" => Some(crate::context::control_path::Language::C),
        "rs" => Some(crate::context::control_path::Language::Rust),
        "py" => Some(crate::context::control_path::Language::Python),
        "js" | "jsx" | "mjs" | "cjs" => Some(crate::context::control_path::Language::JavaScript),
        _ => None,
    }
}

/// Build the optional control-path context section for verification prompts, from the
/// KB-free control-path extractor. Returns "" unless vultriage is enabled — when empty,
/// the composed prompt is byte-identical to the pre-vultriage prompt.
pub fn build_control_path_section(
    findings: &[VulnerabilityFinding],
    config: Option<&config::ScannerConfig>,
) -> String {
    let Some(cfg) = config else {
        return String::new();
    };
    if !cfg.vultriage.enabled {
        return String::new();
    }

    let mut section = String::new();
    for finding in findings {
        let Some(lang) = control_path_language(&finding.file_path) else {
            continue;
        };
        let source = std::fs::read_to_string(&finding.file_path)
            .unwrap_or_else(|_| finding.code_snippet.as_deref().unwrap_or("").to_string());
        if source.is_empty() {
            continue;
        }
        if let Ok(control) = crate::context::control_path::extract(&source, lang) {
            section.push_str(&format!(
                "\n=== CONTROL PATH ({}:{}) ===\nAST structure:\n{}\nControl flow:\n{}\nData flow:\n{}\n=== END CONTROL PATH ===\n",
                finding.file_path,
                finding.line_number.unwrap_or(0),
                control.ast_text,
                control.cfg_text,
                control.dfg_text
            ));
        }
    }
    section
}

/// Parse batch verification verdict from LLM output.
/// Returns Vec of (status, notes) per finding index.
/// Failed items become NeedsReview with raw text in notes.
///
/// Supports two modes:
/// - Index-based: When verdicts include "index" field, match by index
/// - Positional fallback: When index is missing, use array order (with warning)
pub fn parse_batch_verification_verdict(
    content: &str,
    expected_count: usize,
) -> Vec<BatchVerificationResult> {
    let cleaned = content
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim_start_matches("json")
        .trim();

    match serde_json::from_str::<Vec<BatchVerdictItem>>(cleaned) {
        Ok(items) => {
            let _results = vec![
                (
                    VerificationStatus::NeedsReview,
                    String::new(),
                    None::<Vec<(String, bool)>>
                );
                expected_count
            ];

            // Check if any item is missing index → positional fallback
            let has_index = items.iter().any(|item| item.index.is_some());
            let uses_fallback = !has_index;

            if uses_fallback {
                tracing::warn!(
                    "Batch verification response missing 'index' fields for {} items; using positional fallback",
                    items.len()
                );
            }

            let mut results =
                vec![(VerificationStatus::NeedsReview, String::new(), None); expected_count];

            for (pos, item) in items.into_iter().enumerate() {
                let idx = if let Some(index) = item.index {
                    index
                } else {
                    // Positional fallback
                    pos
                };
                if idx < expected_count {
                    let mut status = match item.verification_status.as_str() {
                        "confirmed" => VerificationStatus::Confirmed,
                        "false_positive" => VerificationStatus::FalsePositive,
                        _ => VerificationStatus::NeedsReview,
                    };
                    let mut notes = if item.verification_status.is_empty() {
                        "Batch parse missing verification_status for this item".to_string()
                    } else {
                        item.verification_notes.clone().unwrap_or_default()
                    };

                    // Parse gate answers from the seven_question_gate field
                    let gate_answers = item.seven_question_gate.as_ref().map(|gate| {
                        vec![
                            (
                                "reachability".to_string(),
                                answered_yes(&gate.reachability).unwrap_or(false),
                            ),
                            (
                                "controllability".to_string(),
                                answered_yes(&gate.controllability).unwrap_or(false),
                            ),
                            (
                                "preconditions".to_string(),
                                answered_yes(&gate.preconditions).unwrap_or(false),
                            ),
                            (
                                "context".to_string(),
                                answered_yes(&gate.context).unwrap_or(false),
                            ),
                            (
                                "impact".to_string(),
                                answered_yes(&gate.impact).unwrap_or(false),
                            ),
                            (
                                "evidence".to_string(),
                                answered_yes(&gate.evidence).unwrap_or(false),
                            ),
                            (
                                "confidence".to_string(),
                                answered_yes(&gate.confidence).unwrap_or(false),
                            ),
                        ]
                    });

                    if let Some(reason) = apply_gate_parts(
                        &mut status,
                        item.seven_question_gate.as_ref(),
                        item.concrete_impact_proof.as_ref(),
                    ) {
                        notes = if notes.is_empty() {
                            reason
                        } else {
                            format!("{notes} ({reason})")
                        };
                    }
                    results[idx] = (status, notes, gate_answers);
                }
            }

            // Mark missing items as NeedsReview
            for r in results.iter_mut().take(expected_count) {
                if r.1.is_empty() && r.0 == VerificationStatus::NeedsReview {
                    r.1 = "Batch parse missing this item".to_string();
                }
            }

            results
        }
        Err(_) => {
            // Entire batch failed - return all NeedsReview with raw content
            vec![(VerificationStatus::NeedsReview, content.to_string(), None); expected_count]
        }
    }
}

/// Verify findings in batches to reduce LLM API calls.
/// Returns tuple of (results Vec, positional_fallback_count).
#[allow(clippy::too_many_arguments)]
pub async fn verify_findings_batched<C: LlmChatClient>(
    client: &C,
    findings: &[VulnerabilityFinding],
    batch_size: usize,
    hunt_prompts: &HashMap<String, String>,
    required_primitives: &HashMap<String, Vec<String>>,
    project_root: &std::path::Path,
    max_turns: u32,
    config: Option<&config::ScannerConfig>,
) -> (Vec<BatchVerificationResult>, u64) {
    if batch_size <= 1 || findings.is_empty() {
        // Signal fallback needed by returning empty vec
        return (Vec::new(), 0);
    }

    // Build tool infrastructure once (read-only tools only)
    let tool_registry = {
        let mut reg = ToolRegistry::new();
        // Only include READ-ONLY tools: file_read and pattern_search
        reg.register(Box::new(crate::agent::tools::FileReadTool));
        reg.register(Box::new(crate::agent::tools::PatternSearchTool));
        reg
    };
    let sandbox = ToolSandbox::new(project_root.to_path_buf(), 30);
    let tool_schemas: Vec<ToolSchema> = tool_registry
        .get_definitions()
        .iter()
        .filter_map(|v| serde_json::from_value(v.clone()).ok())
        .collect();
    let progress_cb: Arc<dyn Fn(String) + Send + Sync> = Arc::new(|_msg: String| {});

    let mut all_results: Vec<BatchVerificationResult> = Vec::with_capacity(findings.len());
    let mut batch_start = 0;
    let mut total_fallback_count = 0u64;

    while batch_start < findings.len() {
        let batch_end = (batch_start + batch_size).min(findings.len());
        let batch = &findings[batch_start..batch_end];

        let prompt_text = format!(
            "{}{}{}",
            build_stable_verification_prefix(batch, hunt_prompts, required_primitives),
            build_volatile_verification_tail(batch, hunt_prompts),
            build_control_path_section(batch, config)
        );

        // If max_turns == 0, skip tool loop entirely (backward-compatible behavior)
        let final_content = if max_turns == 0 {
            match client
                .chat_with_tools(
                    &[ChatMessage::system(
                        "You are a security vulnerability verifier. Analyze findings and return JSON array verdicts.\n\
                         STRICT OUTPUT FORMAT: Return ONLY valid JSON array with no prose outside.\n\
                         Do NOT include any text before or after the JSON.",
                    ), ChatMessage::user(&prompt_text),],
                    &tool_schemas,
                )
                .await
            {
                Ok(response) => response.content,
                Err(e) => {
                    tracing::warn!("Batch verification failed: {}", e);
                    for finding in batch.iter() {
                        // Bug I fix: preserve Confirmed status on error
                        let new_status = if matches!(finding.verification_status, Some(VerificationStatus::Confirmed)) {
                            finding.verification_status
                        } else {
                            Some(VerificationStatus::NeedsReview)
                        };
                        all_results.push((
                            new_status.unwrap_or(VerificationStatus::NeedsReview),
                            format!("Batch error: {}", e),
                            None,
                        ));
                    }
                    batch_start = batch_end;
                    continue;
                }
            }
        } else {
            // Agentic loop with tool execution
            let mut messages = vec![
                ChatMessage::system(
                    "You are a security vulnerability verifier. Analyze findings and return JSON array verdicts.\n\
                     STRICT OUTPUT FORMAT: Return ONLY valid JSON array with no prose outside.\n\
                     Do NOT include any text before or after the JSON.",
                ),
                ChatMessage::user(&prompt_text),
            ];
            let final_content_opt: Option<String>;
            let mut turn = 0u32;

            loop {
                match client.chat_with_tools(&messages, &tool_schemas).await {
                    Ok(response) => {
                        if response.tool_calls.is_empty() || turn >= max_turns {
                            final_content_opt = Some(response.content);
                            break;
                        }
                        // Execute tool calls, append results to messages
                        let nonce = format!(
                            "batch-{}:{}:{}",
                            chrono::Utc::now().format("%Y%m%d"),
                            chrono::Utc::now().format("%H%M%S"),
                            rand::random::<u32>()
                        );
                        let (_, _, _, updated_messages, _) = execute_tool_calls(
                            &tool_registry,
                            &sandbox,
                            &response,
                            messages,
                            &progress_cb,
                            project_root,
                            turn,
                            max_turns,
                            "verification",
                            Some(nonce),
                        )
                        .await;
                        messages = updated_messages;
                        turn += 1;
                    }
                    Err(e) => {
                        tracing::warn!("Batch verification failed: {}", e);
                        for finding in batch.iter() {
                            // Bug I fix: preserve Confirmed status on error
                            let new_status = if matches!(
                                finding.verification_status,
                                Some(VerificationStatus::Confirmed)
                            ) {
                                finding.verification_status
                            } else {
                                Some(VerificationStatus::NeedsReview)
                            };
                            all_results.push((
                                new_status.unwrap_or(VerificationStatus::NeedsReview),
                                format!("Batch error: {}", e),
                                None,
                            ));
                        }
                        final_content_opt = None;
                        break;
                    }
                }
            }

            match final_content_opt {
                Some(content) => content,
                None => {
                    batch_start = batch_end;
                    continue;
                }
            }
        };

        let results = parse_batch_verification_verdict(&final_content, batch.len());

        // Count positional fallbacks
        let cleaned = final_content
            .trim_start_matches("```")
            .trim_end_matches("```")
            .trim_start_matches("json")
            .trim();
        if let Ok(items) = serde_json::from_str::<Vec<BatchVerdictItem>>(cleaned) {
            let has_index = items.iter().any(|item| item.index.is_some());
            if !has_index && !items.is_empty() {
                total_fallback_count += items.len() as u64;
                tracing::warn!(
                    "Batch verification response missing 'index' fields for {} items; using positional fallback",
                    items.len()
                );
            }
        }

        all_results.extend(results);
        batch_start = batch_end;
    }

    // Log total fallback count for this batch verification
    if total_fallback_count > 0 {
        tracing::info!(
            "Total positional fallbacks in batch verification: {}",
            total_fallback_count
        );
    }

    (all_results, total_fallback_count)
}

/// Run LLM verification phase.
pub async fn run_llm_verification(
    scanner: &crate::scanner::Scanner,
    cfg: PhaseConfig<'_>,
) -> ScanResult<(Vec<VulnerabilityFinding>, Vec<String>, Vec<RejectedFinding>)> {
    let PhaseConfig {
        phase: _,
        mut findings,
        pb,
        analyzed_files,
        metrics_tracker: _,
        target_path,
        config,
        project_stack,
    } = cfg;

    tracing::info!("Running LLM verification phase...");
    let base = pb.position();
    let phase_num =
        crate::scanner::pipeline::orchestrator::phase_index(&ScanPhase::LlmVerification);
    let total = crate::scanner::pipeline::orchestrator::total_phases();
    pb.set_message(format!(
        "Phase {}/{}: LLM verification (validating findings with AI analysis)...",
        phase_num, total
    ));

    let total_findings = findings.len();
    let use_agent_mode = config.agent.enabled;

    if let Some(_api_key) = &config.llm.phases.verification.api_key {
        pb.enable_steady_tick(std::time::Duration::from_millis(100));

        let client = match crate::llm::create_llm_client_with_metrics(scanner, "verification") {
            Some(client) => client,
            None => {
                tracing::warn!(
                    "Verification skipped: LLM client unavailable (incomplete llm.phases.verification config)"
                );
                pb.set_position(base + 100);
                return Ok((findings, analyzed_files.to_vec(), Vec::new()));
            }
        };

        if use_agent_mode {
            let progress_cb = Arc::new(move |msg: String| {
                tracing::debug!("Agent verify: {}", msg);
            });
            let agent_session =
                agent::AgentSession::new(client, &config.agent, target_path, progress_cb);

            for (i, finding) in findings.iter_mut().enumerate() {
                pb.set_position(progress_position(base, i, total_findings));
                pb.set_message(format!(
                    "Phase {}/{}: Agent verifying [{}/{}] - {}",
                    phase_num,
                    total,
                    i + 1,
                    total_findings,
                    finding.title
                ));

                match agent_session
                    .verify_finding(&finding.file_path, finding)
                    .await
                {
                    Ok(agent_finding) => {
                        let converted: crate::findings::VulnerabilityFinding =
                            agent_finding.into_finding();
                        finding.verification_status = converted.verification_status;
                        finding.verification_notes = converted
                            .verification_notes
                            .or(finding.verification_notes.clone());
                        if finding.agent_evidence_path.is_none() {
                            finding.agent_evidence_path = converted.agent_evidence_path;
                        }
                        finding.add_evidence(
                            crate::evidence::EvidenceSource::LlmAnalysis("verification".into()),
                            0.8,
                            format!(
                                "LLM verification verdict: {:?}",
                                finding.verification_status
                            ),
                        );
                        tracing::info!(
                            "Verification verdict [agent]: {:?} — {} ({}:{:?})",
                            finding.verification_status,
                            finding.title,
                            finding.file_path,
                            finding.line_number
                        );
                    }
                    Err(e) => {
                        tracing::warn!(
                            "Agent verification failed for {}: {}",
                            finding.file_path,
                            e
                        );
                        finding.verification_status = Some(VerificationStatus::NeedsReview);
                        finding.verification_notes = Some(format!("Agent error: {}", e));
                    }
                }

                tokio::task::yield_now().await;
            }
        } else {
            // Non-agent mode: use direct LLM verification
            // Load hunt prompts once for all findings
            let hunt_prompts = load_hunt_prompts(None);

            // Batched verification path: always taken since batch_size=8.
            //
            // A per-finding fallback branch was removed here. It held a different
            // prompt (strict-JSON single object vs batched array), different parsing
            // (parse_verification_verdict vs parse_batch_verification_verdict), and
            // critically, it did NOT apply the seven-question verification gate.
            // The batched path applies the gate via apply_gate_parts(), which enforces
            // the seven-question gate that decides reachability, controllability,
            // preconditions, context, impact, evidence, and confidence. Without this
            // gate, a Confirmed verdict would be the model's unsupported word.
            // This path was unreachable because batch_size is hardcoded to 8 and
            // the condition batch_size > 1 is always true.
            let batch_results = verify_findings_batched(
                &client,
                &findings,
                8,
                &hunt_prompts,
                &config.knowledge.required_security_primitives,
                target_path,
                config.agent.max_turns,
                Some(config),
            )
            .await;

            // Apply batch results to findings
            let batch_results = batch_results.0;
            for (i, finding) in findings.iter_mut().enumerate() {
                pb.set_position(progress_position(base, i, total_findings));
                pb.set_message(format!(
                    "Phase {}/{}: Verifying [{}/{}] - {} (batched)",
                    phase_num,
                    total,
                    i + 1,
                    total_findings,
                    finding.title
                ));

                if i < batch_results.len() {
                    let (status, notes, gate_answers) = &batch_results[i];
                    let (status, notes) = cap_blind_verdict(*status, finding, notes);
                    let (status, notes) = refute_with_primitive_check(
                        finding,
                        status,
                        &notes,
                        &config.knowledge.required_security_primitives,
                    );
                    let (status, notes) = upgrade_for_absent_primitive(
                        finding,
                        status,
                        &notes,
                        &config.knowledge.required_security_primitives,
                        config.scanner.performance.enable_absence_detection,
                    );
                    finding.verification_status = Some(status);
                    finding.verification_notes = Some(notes.clone());
                    // Bug H fix: persist gate answers on the finding
                    finding.verification_gate_answers = gate_answers.clone();
                    finding.add_evidence(
                        crate::evidence::EvidenceSource::LlmAnalysis("verification".into()),
                        0.8,
                        format!(
                            "LLM verification verdict: {:?}",
                            finding.verification_status
                        ),
                    );
                    tracing::info!(
                        "Verification verdict [batched]: {:?} — {} ({}:{:?})",
                        status,
                        finding.title,
                        finding.file_path,
                        finding.line_number
                    );
                }
            }
        }
        pb.set_position(base + 100);
        pb.set_message(format!(
            "Phase {}/{}: Verification complete - verified {} findings",
            phase_num, total, total_findings
        ));
    } else {
        tracing::debug!("No API key for verification, skipping LLM verification");
        pb.set_message(format!(
            "Phase {}/{}: No API key configured - skipping verification",
            phase_num, phase_num
        ));
    }

    // Step 2: Generate PoCs for high-severity confirmed findings
    pb.set_message(format!(
        "Phase {}/{}: Generating PoCs for high-severity findings...",
        phase_num, total
    ));

    let context = crate::analysis_context::AnalysisContext::default();
    let poc_engine = PoCGenerationEngine::new();

    // Determine target languages for PoC based on project stack
    let poc_formats = poc_formats_for_stack(project_stack.as_ref());

    // Generate PoCs for findings that are confirmed or have high severity
    let high_severity_findings: Vec<_> = findings
        .iter()
        .filter(|f| poc_generation_predicate(f))
        .cloned()
        .collect();

    if poc_generation_gate(&high_severity_findings) {
        let poc_result = poc_engine.generate(&high_severity_findings, &context, &poc_formats);
        let poc_count = poc_result.proofs.len();

        for poc in &poc_result.proofs {
            if let Some(finding) = find_finding_by_id(&mut findings, &poc.finding_id) {
                finding.poc_code = Some(poc.code.clone());
                finding.poc_format = Some(match poc.format {
                    PoCFormat::Rust => "rust".to_string(),
                    PoCFormat::Python => "python".to_string(),
                    PoCFormat::Shell => "shell".to_string(),
                    PoCFormat::Go => "go".to_string(),
                });

                // Step 3: Validate PoC using compiler
                let lang_str = match poc.format {
                    PoCFormat::Rust => "rust",
                    PoCFormat::Python => "python",
                    PoCFormat::Shell => "shell",
                    PoCFormat::Go => "go",
                };

                let compile_result = PocCompiler::compile_check(&poc.code, lang_str);

                if compile_result.compiles {
                    tracing::debug!("PoC compiled successfully for finding {}", finding.id);
                } else {
                    tracing::warn!(
                        "PoC compilation failed for finding {}: {:?}",
                        finding.id,
                        compile_result.errors
                    );
                }
            }
        }

        // Also generate mitigation code
        for finding in &mut findings.iter_mut().filter(|f| poc_generation_predicate(f)) {
            if let Some(mitigation) = poc_engine.generate_mitigation(finding) {
                finding.mitigation_code = Some(mitigation.code);
            }
        }

        tracing::info!(
            "Generated {} PoCs for {} high-severity findings",
            poc_count,
            high_severity_findings.len()
        );
    }

    pb.set_position(pb.position() + 100);

    // Separate rejected findings (FalsePositive status) with their reasons
    let mut kept_findings = Vec::new();
    let mut rejected_findings = Vec::new();

    for finding in findings {
        match finding.verification_status {
            Some(VerificationStatus::FalsePositive) => {
                let reason = finding.verification_notes.clone().unwrap_or_else(|| {
                    "Marked as false positive during LLM verification".to_string()
                });
                rejected_findings.push((finding, reason));
            }
            _ => kept_findings.push(finding),
        }
    }

    for (finding, reason) in &rejected_findings {
        let snippet: String = reason.chars().take(120).collect();
        tracing::info!("Rejected: {} — {}", finding.title, snippet);
    }
    tracing::info!(
        "Verification summary: {} kept, {} rejected",
        kept_findings.len(),
        rejected_findings.len()
    );

    Ok((kept_findings, analyzed_files.to_vec(), rejected_findings))
}

/// Parse a strict-JSON verification verdict from LLM output.
///
/// Code fences are stripped; if the text does not parse as the verdict
/// object, the finding degrades to `NeedsReview` with the raw response
/// preserved in the notes.
///
/// Salvage path: if strict parse fails and the content is a JSON array,
/// take element 0 and extract verification_notes/status from it.
pub fn parse_verification_verdict(content: &str) -> (VerificationStatus, String) {
    #[derive(Deserialize, Debug)]
    struct VerificationVerdict {
        #[serde(rename = "verification_status")]
        status: String,
        #[serde(rename = "verification_notes")]
        notes: Option<String>,
    }

    let cleaned = content
        .trim_start_matches("```")
        .trim_end_matches("```")
        .trim_start_matches("json")
        .trim();

    // Try strict parse first (existing behavior)
    match serde_json::from_str::<VerificationVerdict>(cleaned) {
        Ok(verdict) => {
            let status = match verdict.status.as_str() {
                "confirmed" => VerificationStatus::Confirmed,
                "false_positive" => VerificationStatus::FalsePositive,
                _ => VerificationStatus::NeedsReview,
            };
            let notes = verdict.notes.unwrap_or_default();
            (status, notes)
        }
        Err(_) => {
            // Salvage path: try to parse as JSON array and take element 0
            match serde_json::from_str::<serde_json::Value>(cleaned) {
                Ok(val) => {
                    if let Some(arr) = val.as_array() {
                        if let Some(first_elem) = arr.first().and_then(|v| v.as_object()) {
                            // Extract verification_notes
                            let notes = first_elem
                                .get("verification_notes")
                                .and_then(|v| v.as_str())
                                .map(|s| s.to_string())
                                .unwrap_or_default();

                            // Extract status from verification_status or triage_verdict
                            let status_str = first_elem
                                .get("verification_status")
                                .or_else(|| first_elem.get("triage_verdict"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");

                            let status = match status_str {
                                "confirmed" => VerificationStatus::Confirmed,
                                "false_positive" => VerificationStatus::FalsePositive,
                                _ => VerificationStatus::NeedsReview,
                            };

                            (status, notes)
                        } else {
                            // Salvage failed - empty array or first element not an object
                            (VerificationStatus::NeedsReview, content.to_string())
                        }
                    } else {
                        // Not an array - fall back to raw content
                        (VerificationStatus::NeedsReview, content.to_string())
                    }
                }
                Err(_) => {
                    // Strict parse and salvage both failed - return raw content
                    (VerificationStatus::NeedsReview, content.to_string())
                }
            }
        }
    }
}
/// Determine PoC formats from a project stack.
///
/// Extracted from `run_llm_verification` to make the format selection logic
/// testable without constructing a full `Scanner` and LLM client.
///
/// - A Rust language yields `PoCFormat::Rust`
/// - A Python language yields `PoCFormat::Python`
/// - A Go language yields `PoCFormat::Go`
/// - JavaScript/TypeScript default to `PoCFormat::Python`
/// - Unknown languages default to `PoCFormat::Python`
/// - Empty stack or no stack yields `vec![PoCFormat::Python]`
pub fn poc_formats_for_stack(stack: Option<&ProjectStack>) -> Vec<PoCFormat> {
    let Some(stack) = stack else {
        return vec![PoCFormat::Python];
    };

    let mut formats = Vec::new();
    for lang in &stack.languages {
        match lang.to_lowercase().as_str() {
            "rust" => formats.push(PoCFormat::Rust),
            "python" => formats.push(PoCFormat::Python),
            "go" => formats.push(PoCFormat::Go),
            _ => formats.push(PoCFormat::Python),
        }
    }

    if formats.is_empty() {
        vec![PoCFormat::Python]
    } else {
        formats
    }
}

/// Predicate for findings eligible for PoC generation.
///
/// Extracted from `run_llm_verification` to make the filter logic testable.
///
/// A finding qualifies if:
/// - Its verification status is `Confirmed` or `None` (unverified)
/// - Its severity is high or critical
pub fn poc_generation_predicate(finding: &VulnerabilityFinding) -> bool {
    matches!(
        finding.verification_status,
        Some(VerificationStatus::Confirmed) | None
    ) && finding.severity.is_high_or_critical()
}

/// Gate for PoC generation: true when there are high-severity findings.
///
/// Extracted from `run_llm_verification` to make the generation gate testable.
pub fn poc_generation_gate(findings: &[VulnerabilityFinding]) -> bool {
    !findings.is_empty()
}

/// Find the finding matching a PoC by ID.
///
/// Extracted from `run_llm_verification` to make the assignment logic testable.
///
/// Returns a mutable reference to the finding whose `id` equals `poc_finding_id`,
/// or `None` if no match exists.
pub fn find_finding_by_id<'a>(
    findings: &'a mut [VulnerabilityFinding],
    poc_finding_id: &str,
) -> Option<&'a mut VulnerabilityFinding> {
    findings.iter_mut().find(|f| f.id == poc_finding_id)
}
