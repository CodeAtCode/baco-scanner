//! Tool execution helper to avoid duplication in session.rs

use crate::agent::AgentFinding;
use crate::agent::sandbox::ToolSandbox;
use crate::agent::tool_schema::ToolRegistry;
use crate::findings::{Severity, VulnerabilityFinding};
use crate::llm::{ChatMessage, ChatResponse};
use std::path::PathBuf;
use std::sync::Arc;

/// Maximum size for tool output to prevent context saturation (Bug E fix)
pub const MAX_TOOL_OUTPUT_BYTES: usize = 8192;

/// Truncate tool output to prevent context saturation.
/// Output exceeding `MAX_TOOL_OUTPUT_BYTES` is cut and marked with an
/// omission notice so the agent knows data was dropped.
/// The cut point is adjusted to a valid UTF-8 character boundary.
pub fn truncate_tool_output(output: &str) -> String {
    if output.len() <= MAX_TOOL_OUTPUT_BYTES {
        return output.to_string();
    }
    // Find the nearest valid char boundary at or before MAX_TOOL_OUTPUT_BYTES
    let cut_index = (0..=MAX_TOOL_OUTPUT_BYTES)
        .rfind(|i| output.is_char_boundary(*i))
        .expect("string must have at least one valid char boundary");
    let omitted = output.len() - cut_index;
    format!(
        "{}\n\n[... truncated: {} bytes omitted ...]",
        &output[..cut_index],
        omitted
    )
}

pub type ProgressCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Create an empty AgentFinding with default values
pub fn create_empty_finding(
    file_path: &str,
    turn: u32,
    tools_used: Vec<String>,
    model_name: Option<String>,
) -> AgentFinding {
    AgentFinding {
        finding: VulnerabilityFinding {
            id: String::new(),
            title: String::new(),
            description: String::new(),
            severity: Severity::Low,
            confidence_score: 0.0,
            cwe_id: None,
            file_path: file_path.to_string(),
            line_number: None,
            code_snippet: None,
            diff_hunk: None,
            recommendation: None,
            code_location: None,
            sources: vec![],
            commit_reference: None,
            ticket_reference: None,
            priority_score: None,
            cross_file_references: None,
            related_finding_ids: None,
            verification_status: None,
            verification_notes: None,
            verification_error: None,
            agent_evidence_path: None,
            security_issue: None,
            poc_code: None,
            mitigation_code: None,
            poc_format: None,
            llm_model: model_name.filter(|m| !m.is_empty()),
            agent_mode: true,
            statement_range: None,
            triage_verdict: None,
            evidence: vec![],
            verification_tier: None,
            verification_gate_answers: None,
        },
        compile_path: None,
        test_source_path: None,
        test_log: None,
        agent_turns: turn,
        tools_used,
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
        compiled: false,
        test_passed: false,
    }
}

/// Create a security audit finding (no vulnerabilities detected)
pub fn create_audit_finding(
    file_path: &str,
    turn: u32,
    tools_used: Vec<String>,
    analysis_reasoning: String,
    model_name: Option<String>,
) -> AgentFinding {
    AgentFinding {
        finding: VulnerabilityFinding {
            id: format!("agent-{}", turn),
            title: "Security Audit - No Critical Vulnerabilities Detected".to_string(),
            description: analysis_reasoning,
            severity: Severity::Medium,
            confidence_score: 0.7,
            cwe_id: None,
            file_path: file_path.to_string(),
            line_number: None,
            code_snippet: None,
            diff_hunk: None,
            recommendation: None,
            code_location: None,
            sources: vec![],
            commit_reference: None,
            ticket_reference: None,
            priority_score: None,
            cross_file_references: None,
            related_finding_ids: None,
            verification_status: None,
            verification_notes: None,
            verification_error: None,
            agent_evidence_path: None,
            security_issue: None,
            poc_code: None,
            mitigation_code: None,
            poc_format: None,
            llm_model: model_name.filter(|m| !m.is_empty()),
            agent_mode: true,
            statement_range: None,
            triage_verdict: None,
            evidence: vec![],
            verification_tier: None,
            verification_gate_answers: None,
        },
        compile_path: None,
        test_source_path: None,
        test_log: None,
        agent_turns: turn,
        tools_used,
        sink_reached: false,
        reached_anchor: None,
        nonce: String::new(),
        compiled: false,
        test_passed: false,
    }
}

/// Execute tool calls from an LLM response and update messages
/// Returns: (tools_used, test_source_path, compile_path, updated_messages, test_run_output)
/// test_run_output contains the stdout/stderr from the last test_run tool execution
#[allow(clippy::too_many_arguments)]
pub async fn execute_tool_calls(
    tool_registry: &ToolRegistry,
    sandbox: &ToolSandbox,
    response: &ChatResponse,
    mut messages: Vec<ChatMessage>,
    progress_cb: &ProgressCallback,
    project_root: &std::path::Path,
    turn: u32,
    max_turns: u32,
    turn_label: &str,
    nonce: Option<String>,
) -> (
    Vec<String>,
    Option<PathBuf>,
    Option<PathBuf>,
    Vec<ChatMessage>,
    Option<String>,
) {
    let mut tools_used = Vec::new();
    let mut test_source_path = None;
    let mut compile_path = None;
    let mut test_run_output: Option<String> = None;

    for tool_call in &response.tool_calls {
        if let Some(tool) = tool_registry.get(&tool_call.name) {
            // Track which tools are used
            if !tools_used.contains(&tool_call.name) {
                tools_used.push(tool_call.name.clone());
            }

            let result = tool.execute(
                tool_call.arguments.clone(),
                sandbox,
                project_root,
                nonce.clone(),
            );
            let result_str = match &result {
                Ok(r) => {
                    let output = truncate_tool_output(&r.output);
                    format!("Tool {} result: {}\n\n", r.success, output)
                }
                Err(e) => format!("Tool {} error: {}\n\n", tool_call.name, e),
            };

            // Capture test_run output for marker parsing and nonce extraction
            if tool_call.name == "test_run" {
                if let Ok(ref r) = result {
                    test_run_output = Some(r.output.clone());
                }
            }

            // Capture test source path if file_write was used
            // Only set after successful write (sandbox ensures file exists in scratch dir).
            // The path is relative to sandbox temp_dir, not project_root.
            if tool_call.name == "file_write" {
                if let Ok(ref r) = result {
                    if r.success {
                        if let Some(path) = tool_call.arguments.get("path").and_then(|v| v.as_str())
                        {
                            // Path is already relative to sandbox temp_dir from sandbox.validate_test_source()
                            // We store it as-is; it's the artifact that actually ran.
                            test_source_path = Some(sandbox.temp_dir().join(path));
                        }
                    }
                }
            }

            // Capture compile path if test_compile was used
            if tool_call.name == "test_compile" {
                if let Some(path) = tool_call
                    .arguments
                    .get("source_path")
                    .and_then(|v| v.as_str())
                {
                    compile_path = Some(project_root.join(path));
                }
            }

            messages.push(ChatMessage::assistant(
                format!(
                    "Calling: {}\nArgs: {:#}",
                    tool_call.name, tool_call.arguments
                )
                .as_str(),
            ));
            messages.push(ChatMessage::user(result_str.as_str()));
        }
    }

    progress_cb(format!("{} {}/{}", turn_label, turn, max_turns));

    (
        tools_used,
        test_source_path,
        compile_path,
        messages,
        test_run_output,
    )
}
