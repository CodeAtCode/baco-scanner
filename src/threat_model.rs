//! Threat model builder for Hyenas-inspired Prepare stage.
//!
//! Builds a threat model from org context and detected project stack,
//! then invokes LLM to generate structured threat model output.

use crate::analysis_context::ThreatModel;
use crate::config::OrgContextConfig;
use crate::config::ScannerConfig;
use crate::llm::{ChatMessage, create_llm_client_with_metrics};
use crate::prompt::engine::PromptEngine;
use serde::Deserialize;

/// Maximum characters to include from detected stack info
const MAX_STACK_INFO_CHARS: usize = 2000;

/// Build the prepare context string for threat model input.
///
/// Combines org context (stack, infra, etc.) with detected project
/// languages and dependencies. Returns a single string suitable for
/// template variable %%PREPARE_CONTEXT%%.
fn build_prepare_context(
    org_ctx: &OrgContextConfig,
    stack_languages: &[String],
    stack_frameworks: &[String],
    dependencies: &[String],
) -> String {
    let mut context = String::new();

    // Org context section
    if !org_ctx.stack.is_empty() || !org_ctx.infra.is_empty() || org_ctx.data_sensitivity.is_some()
    {
        context.push_str("=== ORGANIZATIONAL CONTEXT ===\n");

        let target_parts: Vec<String> = org_ctx
            .stack
            .iter()
            .chain(org_ctx.infra.iter())
            .cloned()
            .collect();
        if !target_parts.is_empty() {
            context.push_str(&format!("Target stack: {}\n", target_parts.join(", ")));
        }

        if let Some(ref sensitivity) = org_ctx.data_sensitivity {
            context.push_str(&format!("Data sensitivity: {}\n", sensitivity));
        }

        if !org_ctx.severity_rules.is_empty() {
            for (key, value) in &org_ctx.severity_rules {
                context.push_str(&format!("Severity rule: {} -> {}\n", key, value));
            }
        }

        context.push('\n');
    }

    // Detected stack section
    context.push_str("=== DETECTED PROJECT STACK ===\n");

    if !stack_languages.is_empty() {
        context.push_str(&format!("Languages: {}\n", stack_languages.join(", ")));
    }

    if !stack_frameworks.is_empty() {
        context.push_str(&format!("Frameworks: {}\n", stack_frameworks.join(", ")));
    }

    if !dependencies.is_empty() {
        context.push_str(&format!("Dependencies: {}\n", dependencies.join(", ")));
    }

    // Cap at MAX_STACK_INFO_CHARS
    if context.len() > MAX_STACK_INFO_CHARS {
        context.truncate(MAX_STACK_INFO_CHARS);
        context.push_str("\n... [truncated]");
    }

    context
}

/// Deserialize threat model JSON from LLM response.
///
/// Unknown fields are tolerated per the spec.
#[derive(Debug, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
struct ThreatModelJson {
    trust_boundaries: Vec<String>,
    entry_points: Vec<String>,
    high_value_assets: Vec<String>,
    attacker_profile: String,
}

/// Build threat model using LLM.
///
/// Routes through [llm.phases.aggregation] model. Returns default empty
/// ThreatModel on any failure (logs ONE line, scan continues).
pub async fn build_threat_model(
    scanner: &crate::scanner::Scanner,
    prepare_context: &str,
) -> ThreatModel {
    // Check if threat model is enabled
    if !scanner.config.scanner.threat_model.enabled {
        tracing::debug!("Threat model stage disabled");
        return ThreatModel::default();
    }

    // Load threat model prompt
    let prompt_engine = PromptEngine::new();
    let threat_model_prompt =
        prompt_engine.get_prompt(&crate::prompt::templates::BacoPhase::ThreatModel);

    // Build prompt with template variable
    let prompt_with_context = threat_model_prompt.replace("%%PREPARE_CONTEXT%%", prepare_context);

    tracing::info!(
        "Building threat model with context ({} chars), using aggregation model",
        prepare_context.len()
    );

    // Create LLM client using the aggregation phase config
    let client = match create_llm_client_with_metrics(scanner, "ai_aggregation") {
        Some(client) => client,
        None => {
            tracing::warn!(
                "Threat model skipped: LLM client unavailable (incomplete llm.phases.aggregation config)"
            );
            return ThreatModel::default();
        }
    };

    // Build messages
    let messages = vec![
        ChatMessage::system(
            "You are a security threat modeler analyzing a software project. Output valid JSON only.",
        ),
        ChatMessage::user(&prompt_with_context),
    ];

    // Make the LLM call
    match client.chat(&messages).await {
        Ok(response) => {
            tracing::debug!("Got LLM response: {} bytes", response.content.len());
            // Parse JSON response
            if let Ok(json_value) = serde_json::from_str::<serde_json::Value>(&response.content) {
                if let Some(_obj) = json_value.as_object() {
                    if let Some(threat_model) =
                        serde_json::from_value::<ThreatModelJson>(json_value.clone())
                            .ok()
                            .map(|tm| ThreatModel {
                                trust_boundaries: tm.trust_boundaries,
                                entry_points: tm.entry_points,
                                high_value_assets: tm.high_value_assets,
                                attacker_profile: tm.attacker_profile,
                            })
                    {
                        tracing::info!(
                            "Threat model built successfully: {} trust boundaries, {} entry points",
                            threat_model.trust_boundaries.len(),
                            threat_model.entry_points.len()
                        );
                        return threat_model;
                    }
                }
                // JSON parsing failed - log ONE line and continue
                tracing::warn!(
                    "Threat model LLM response invalid JSON: {} chars, continuing without threat model",
                    response.content.len()
                );
            } else {
                // Response is not valid JSON - log ONE line and continue
                tracing::warn!(
                    "Threat model LLM response not JSON: {} chars, continuing without threat model",
                    response.content.len()
                );
            }
        }
        Err(e) => {
            // LLM call failed - log warning with phase name and offending values
            tracing::warn!("Threat model phase LLM call failed: {}", e);
        }
    }

    // Return default empty threat model on any failure
    ThreatModel::default()
}

/// Compose prepare context from org config and detected stack.
///
/// This is the main entry point for building threat model input.
/// Called when threat_model.enabled = true.
pub fn compose_prepare_context(
    org_ctx: &OrgContextConfig,
    stack_languages: &[String],
    stack_frameworks: &[String],
    dependencies: &[String],
) -> String {
    build_prepare_context(org_ctx, stack_languages, stack_frameworks, dependencies)
}

/// Check if threat model is enabled in config.
pub fn is_threat_model_enabled(config: &ScannerConfig) -> bool {
    config.scanner.threat_model.enabled
}

/// Run the threat model phase.
pub async fn run_threat_model(
    scanner: &crate::scanner::Scanner,
    cfg: crate::scanner::phases::PhaseConfig<'_>,
) -> crate::error::ScanResult<(Vec<crate::findings::VulnerabilityFinding>, Vec<String>)> {
    tracing::info!("Running threat model stage");

    // Build prepare context from org config and detected stack
    let prepare_context = crate::threat_model::compose_prepare_context(
        &cfg.config.org_context,
        &cfg.project_stack
            .as_ref()
            .map(|s| s.languages.clone())
            .unwrap_or_default(),
        &cfg.project_stack
            .as_ref()
            .map(|s| s.frameworks.clone())
            .unwrap_or_default(),
        &cfg.project_stack
            .as_ref()
            .map(|s| {
                s.dependencies
                    .iter()
                    .map(|d| d.name.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default(),
    );

    // Build threat model using LLM
    let threat_model = crate::threat_model::build_threat_model(scanner, &prepare_context).await;

    // Store threat model in scanner state
    scanner
        .state
        .send_modify(|s| s.threat_model = Some(threat_model.clone()));

    tracing::info!(
        "Threat model stage complete: trust_boundaries={}, entry_points={}, high_value_assets={}, attacker_profile={}",
        threat_model.trust_boundaries.len(),
        threat_model.entry_points.len(),
        threat_model.high_value_assets.len(),
        if threat_model.attacker_profile.is_empty() {
            "empty"
        } else {
            "populated"
        }
    );

    // Return unchanged findings and analyzed files
    Ok((cfg.findings, cfg.analyzed_files.to_vec()))
}
