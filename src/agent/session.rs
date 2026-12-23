use crate::agent::AgentFinding;
use crate::agent::executor::{create_audit_finding, create_empty_finding, execute_tool_calls};
use crate::agent::sandbox::ToolSandbox;
use crate::agent::tool_schema::{ToolRegistry, default_tools};
use crate::findings::{Severity, VulnerabilityFinding};
use crate::llm::{ChatResponse, LlmClient, ToolSchema};
use async_trait::async_trait;
use rand;
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub type ProgressCallback = Arc<dyn Fn(String) + Send + Sync>;

/// Trait for LLM clients used by the agent (supports both real and mock clients)
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait AgentLlmClient: Send + Sync {
    async fn chat_with_tools(
        &self,
        messages: &[crate::llm::ChatMessage],
        tools: &[ToolSchema],
    ) -> Result<ChatResponse, crate::error::ScanError>;
    fn model_name(&self) -> String;
}

// Implement trait for real LlmClient
#[async_trait]
impl AgentLlmClient for LlmClient {
    async fn chat_with_tools(
        &self,
        messages: &[crate::llm::ChatMessage],
        tools: &[ToolSchema],
    ) -> Result<ChatResponse, crate::error::ScanError> {
        LlmClient::chat_with_tools(self, messages, tools).await
    }
    fn model_name(&self) -> String {
        LlmClient::model_name(self)
    }
}

pub struct AgentSession {
    client: Box<dyn AgentLlmClient>,
    tool_registry: ToolRegistry,
    sandbox: ToolSandbox,
    max_turns: u32,
    progress_cb: ProgressCallback,
    project_root: PathBuf,
    nonce: String,
}

impl AgentSession {
    pub fn new<Client: AgentLlmClient + 'static>(
        client: Client,
        config: &crate::config::AgentConfig,
        project_root: &std::path::Path,
        progress_cb: ProgressCallback,
    ) -> Self {
        let nonce = format!(
            "{}:{}:{}",
            chrono::Utc::now().format("%Y%m%d"),
            chrono::Utc::now().format("%H%M%S"),
            rand::random::<u32>()
        );
        Self {
            client: Box::new(client),
            tool_registry: default_tools(config.run_compiled_code),
            sandbox: ToolSandbox::new(project_root.to_path_buf(), config.tool_timeout_secs),
            max_turns: config.max_turns,
            progress_cb,
            project_root: project_root.to_path_buf(),
            nonce,
        }
    }

    /// Configuration the session was built with, exposed so callers and tests can
    /// confirm the supplied `AgentConfig` was actually honoured.
    pub fn max_turns(&self) -> u32 {
        self.max_turns
    }

    pub fn project_root(&self) -> &Path {
        &self.project_root
    }

    pub fn tool_registry(&self) -> &ToolRegistry {
        &self.tool_registry
    }

    pub fn tool_timeout_secs(&self) -> u64 {
        self.sandbox.timeout_secs()
    }

    pub async fn analyze_file(&self, file_path: &str) -> Result<AgentFinding, String> {
        // Skip special placeholder paths that are not real files
        if file_path == "multiple_files" || file_path.is_empty() {
            // Return a specific error that callers can handle silently
            return Err(format!("PLACEHOLDER_PATH: {}", file_path));
        }

        // Check if file exists before trying to read it
        let file_path_buf = std::path::PathBuf::from(file_path);
        if !file_path_buf.exists() {
            // Return a specific error for missing files
            return Err(format!("FILE_NOT_FOUND: {}", file_path));
        }

        let system_prompt = r#"You are an OFFENSIVE SECURITY RESEARCHER specializing in vulnerability discovery. Your mission is to find REAL security issues, not to be polite.

**MINDSET**: Think like an attacker. Assume every input is malicious. Hunt for:
- SQL Injection: Unsanitized input in SQL queries
- Command Injection: User input in shell commands
- XSS: Unescaped output in HTML/JS
- Path Traversal: Unvalidated file paths
- Authentication Bypass: Missing or weak auth checks
- Insecure Deserialization: Unsafe object reconstruction
- SSRF: Unvalidated URLs in HTTP requests

**TOOLS STRATEGY**:
1. Read the file and identify potential sinks (dangerous functions)
2. Use pattern_search to trace data flow from sources to sinks
3. If you find a vulnerability, create a test case with file_write
4. Verify the exploit with run_test

**OUTPUT REQUIREMENTS**:
- If you find a vulnerability: Provide EXACT title, detailed description with CWE, severity, code snippet showing the flaw, and a working PoC test path
- If you find NO vulnerability: Explain SPECIFICALLY WHY the code is secure (e.g., "All inputs are sanitized via parameterized queries", "Input validation prevents path traversal")
- NEVER say "comprehensive review was performed" without evidence of what you actually checked
- Be brutal and specific. Generic findings are useless."#;
        let content =
            std::fs::read_to_string(file_path).map_err(|e| format!("Cannot read file: {}", e))?;

        let mut messages = vec![
            crate::llm::ChatMessage::system(system_prompt),
            crate::llm::ChatMessage::user(&format!("Analyze:\n\n{}", content)),
        ];

        let mut turn = 0;
        let mut tools_used = Vec::new();
        let mut test_source_path = None;
        let mut compile_path = None;

        loop {
            turn += 1;
            if turn > self.max_turns {
                turn -= 1;
                tracing::warn!("Max turns ({}) reached", self.max_turns);
                break;
            }

            let tool_schemas = self.tool_registry.get_definitions();
            let schemas: Vec<ToolSchema> = tool_schemas
                .iter()
                .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
                .collect();
            match self.client.chat_with_tools(&messages, &schemas).await {
                Ok(response) => {
                    if !response.tool_calls.is_empty() {
                        let (
                            new_tools_used,
                            new_test_path,
                            new_compile_path,
                            new_messages,
                            _new_test_run_output,
                        ) = execute_tool_calls(
                            &self.tool_registry,
                            &self.sandbox,
                            &response,
                            messages,
                            &self.progress_cb,
                            &self.project_root,
                            turn,
                            self.max_turns,
                            "Turn",
                            Some(self.nonce.clone()),
                        )
                        .await;

                        // Merge results
                        for tool_name in new_tools_used {
                            if !tools_used.contains(&tool_name) {
                                tools_used.push(tool_name);
                            }
                        }
                        if new_test_path.is_some() {
                            test_source_path = new_test_path;
                        }
                        if new_compile_path.is_some() {
                            compile_path = new_compile_path;
                        }
                        messages = new_messages;

                        continue;
                    }
                    // Parse final response for finding data
                    if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&response.content)
                    {
                        // A response with no title is not a finding. Returning
                        // one called "Agent finding" put a plausible row in the
                        // report with nothing behind it, and nothing logged that
                        // the model had said nothing useful.
                        let Some(title) = parsed
                            .get("title")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|t| !t.is_empty())
                        else {
                            return Err(format!(
                                "agent produced no finding for {file_path}: response had no title"
                            ));
                        };
                        let title = title.to_string();
                        let description = parsed
                            .get("description")
                            .and_then(|v| v.as_str())
                            .unwrap_or_default()
                            .to_string();
                        // Defaulting to Medium invents a severity in whichever
                        // direction the truth happens to lie. Info cannot
                        // inflate a report, so that is the safe side to err on.
                        let severity_str = parsed
                            .get("severity")
                            .and_then(|v| v.as_str())
                            .map(str::trim)
                            .filter(|s| !s.is_empty());
                        if severity_str.is_none() {
                            tracing::warn!(
                                "agent finding {:?} for {} stated no severity; recorded as info",
                                title,
                                file_path
                            );
                        }
                        let severity = match severity_str.map(str::to_ascii_lowercase).as_deref() {
                            Some("high") | Some("critical") => Severity::High,
                            Some("medium") => Severity::Medium,
                            Some("low") => Severity::Low,
                            _ => Severity::Info,
                        };

                        return Ok(AgentFinding {
                            finding: VulnerabilityFinding {
                                id: format!(
                                    "agent-{}",
                                    file_path.replace("/", "-").replace(".", "-")
                                ),
                                title,
                                description: description.clone(),
                                severity,
                                confidence_score: 0.7,
                                cwe_id: parsed
                                    .get("cwe_id")
                                    .and_then(|v| v.as_str())
                                    .map(String::from),
                                file_path: file_path.to_string(),
                                line_number: parsed
                                    .get("line_number")
                                    .and_then(|v| v.as_u64())
                                    .map(|n| n as u32),
                                code_snippet: parsed
                                    .get("code_snippet")
                                    .and_then(|v| v.as_str())
                                    .map(String::from),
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
                                llm_model: {
                                    let m = self.client.model_name();
                                    if m.is_empty() { None } else { Some(m) }
                                },
                                agent_mode: true,
                                statement_range: None,
                                triage_verdict: None,
                                evidence: vec![crate::evidence::Evidence {
                                    source: crate::evidence::EvidenceSource::LlmAnalysis(
                                        self.client.model_name().to_string(),
                                    ),
                                    weight: 0.7,
                                    detail: "BugHunter agent finding".to_string(),
                                    timestamp: chrono::Utc::now(),
                                }],
                                verification_tier: None,
                                verification_gate_answers: None,
                            },
                            compile_path,
                            test_source_path,
                            test_log: None,
                            agent_turns: turn,
                            tools_used,
                            sink_reached: false,
                            reached_anchor: None,
                            nonce: String::new(),
                            compiled: false,
                            test_passed: false,
                        });
                    }
                    break;
                }
                Err(e) => {
                    tracing::error!("LLM error turn {}: {}", turn, e);
                    messages.push(crate::llm::ChatMessage::user(
                        format!("Error: {}\n\n", e).as_str(),
                    ));
                }
            }
        }

        // Only create a finding if the LLM provided actual vulnerability data
        // Check if the last assistant message contains specific vulnerability keywords
        let analysis_reasoning = if let Some(last_msg) = messages.last() {
            if last_msg.role == "assistant" {
                let content = last_msg.content.clone();
                // Check if this looks like a real vulnerability finding
                let has_vuln = content.contains("Buffer Overflow")
                    || content.contains("Use-after-free")
                    || content.contains("Integer overflow")
                    || content.contains("SQL injection")
                    || content.contains("Command injection")
                    || content.contains("Path traversal")
                    || content.contains("XSS")
                    || content.contains("authentication bypass")
                    || content.contains("privilege escalation")
                    || content.contains("vulnerability")
                    || content.contains("exploit")
                    || content.contains("overflow")
                    || content.contains("injection");

                if has_vuln {
                    content
                } else {
                    // No specific vulnerability found - return empty to skip this finding
                    return Ok(create_empty_finding(
                        file_path,
                        turn,
                        tools_used.clone(),
                        Some(self.client.model_name()),
                    ));
                }
            } else {
                // No assistant message - return empty finding
                return Ok(create_empty_finding(
                    file_path,
                    turn,
                    tools_used.clone(),
                    Some(self.client.model_name()),
                ));
            }
        } else {
            // No messages - return empty finding
            return Ok(create_empty_finding(
                file_path,
                turn,
                tools_used.clone(),
                Some(self.client.model_name()),
            ));
        };

        Ok(create_audit_finding(
            file_path,
            turn,
            tools_used,
            analysis_reasoning,
            Some(self.client.model_name()),
        ))
    }

    pub async fn verify_finding(
        &self,
        _file_path: &str,
        finding: &VulnerabilityFinding,
    ) -> Result<AgentFinding, String> {
        tracing::debug!(
            "[AGENT] verify_finding called with description length: {}",
            finding.description.len()
        );
        tracing::debug!(
            "[AGENT] description preview: {}",
            finding.description.chars().take(100).collect::<String>()
        );

        // Always run agent verification loop - don't skip even if description exists
        // The agent needs to use tools to actually verify the finding
        let system_prompt = "Write a test proving this vulnerability. Use file_write to create a test, test_compile to verify it compiles, and test_run to execute it. Report in JSON: {compiled: true|false, test_passed: true|false, log: \"reason\"}";
        let description = match finding.code_snippet.as_deref() {
            Some(code) if finding.description.is_empty() => {
                format!("(no textual description; target code):\n{}", code)
            }
            _ => finding.description.clone(),
        };
        let user_content = format!(
            "Finding to verify:\nTitle: {}\nFile: {}\nLine: {}\nSeverity: {}\nDescription: {}\n\nCreate and run a proof-of-concept test.",
            finding.title,
            finding.file_path,
            finding
                .line_number
                .map(|l| l.to_string())
                .unwrap_or_default(),
            finding.severity,
            description
        );

        let mut messages = vec![
            crate::llm::ChatMessage::system(system_prompt),
            crate::llm::ChatMessage::user(&user_content),
        ];

        let mut turn = 0;
        let mut test_run_output: Option<String> = None;
        let mut final_content: Option<String> = None;
        let mut test_source_path = None;
        let mut compile_path = None;
        let mut tools_used = Vec::new();
        let mut incomplete_reason: Option<String> = None;

        loop {
            turn += 1;
            if turn > self.max_turns {
                turn -= 1;
                tracing::warn!("Max turns ({}) during verification", self.max_turns);
                incomplete_reason = Some(format!(
                    "max turns ({}) reached without a final verdict",
                    self.max_turns
                ));
                break;
            }

            let tool_schemas = self.tool_registry.get_definitions();
            let schemas: Vec<ToolSchema> = tool_schemas
                .iter()
                .map(|v| serde_json::from_value(v.clone()).unwrap_or_default())
                .collect();

            match self.client.chat_with_tools(&messages, &schemas).await {
                Ok(response) => {
                    if !response.tool_calls.is_empty() {
                        let (
                            new_tools_used,
                            new_test_path,
                            new_compile_path,
                            new_messages,
                            new_test_run_output,
                        ) = execute_tool_calls(
                            &self.tool_registry,
                            &self.sandbox,
                            &response,
                            messages,
                            &self.progress_cb,
                            &self.project_root,
                            turn,
                            self.max_turns,
                            "Verify",
                            Some(self.nonce.clone()),
                        )
                        .await;

                        // Merge results
                        for tool_name in new_tools_used {
                            if !tools_used.contains(&tool_name) {
                                tools_used.push(tool_name);
                            }
                        }
                        if new_test_path.is_some() {
                            test_source_path = new_test_path;
                        }
                        if new_compile_path.is_some() {
                            compile_path = new_compile_path;
                        }

                        // Keep the last test_run output (most recent) — it carries
                        // the REACHED marker, runtime evidence for gate 3
                        if new_test_run_output.is_some() {
                            test_run_output = new_test_run_output;
                        }

                        messages = new_messages;
                        continue;
                    }

                    final_content = Some(response.content.clone());
                    break;
                }
                Err(e) => {
                    tracing::error!("LLM verification error turn {}: {}", turn, e);
                    incomplete_reason = Some(format!("verification aborted by LLM error: {}", e));
                    break;
                }
            }
        }

        // Gates come from two distinct sources: compiled/test_passed from the
        // model's verdict, sink_reached/reached_anchor from the test process output.
        let verdict = parse_agent_verdict(
            final_content.as_deref().unwrap_or(""),
            test_run_output.as_deref(),
            &self.nonce,
        );

        // Extract fields before borrowing verdict for resolve_verification_outcome
        // We need to clone reached_anchor because it doesn't implement Copy
        let sink_reached = verdict.sink_reached;
        let reached_anchor = verdict.reached_anchor.clone();

        let mut verified_finding = finding.clone();
        let (status, notes) = resolve_verification_outcome(incomplete_reason.as_deref(), &verdict);
        verified_finding.verification_status = status;
        verified_finding.verification_notes = Some(notes);

        Ok(AgentFinding {
            finding: verified_finding,
            compile_path,
            test_source_path,
            test_log: final_content,
            agent_turns: turn,
            tools_used,
            sink_reached,
            reached_anchor,
            nonce: verdict.nonce,
            compiled: verdict.compiled,
            test_passed: verdict.test_passed,
        })
    }
}

// Note: Context window pruning is not currently implemented in AgentSession.
// The session enforces max_turns but does not prune message history based on context window size.
// This is noted for future implementation.

/// Parsed outcome of the agent's final verification message.
///
/// The three gates (compiled, test_passed, sink_reached) come from runtime evidence:
/// - compiled/test_passed: from the LLM's JSON verdict report (trust level: LLM self-report)
/// - sink_reached/reached_anchor: from the test_run tool's stdout marker "REACHED <file>:<line>"
///   (trust level: runtime evidence from test process, same as compiled/test_passed)
///
/// The marker is IGNORED if absent - this is intentional: absence of evidence is not evidence of absence.
#[derive(Clone)]
pub struct AgentVerdict {
    pub compiled: bool,
    pub test_passed: bool,
    pub log: String,
    pub sink_reached: bool,
    pub reached_anchor: Option<(String, u32)>,
    pub nonce: String,
}

/// Outcome of an agent verification run: the status to record and the notes to keep.
///
/// `incomplete_reason` is `Some` when the loop ended without a final verdict — max
/// turns reached, or an LLM error mid-run. A partial run is not evidence: verdict
/// flags parsed from a truncated log say nothing about the finding, so the status
/// is always NeedsReview and the notes lead with the reason.
pub fn resolve_verification_outcome(
    incomplete_reason: Option<&str>,
    verdict: &AgentVerdict,
) -> (Option<crate::findings::VerificationStatus>, String) {
    if let Some(reason) = incomplete_reason {
        return (
            Some(crate::findings::VerificationStatus::NeedsReview),
            format!("verification incomplete: {}\n\n{}", reason, verdict.log),
        );
    }
    let status = if verdict.compiled && verdict.test_passed {
        crate::findings::VerificationStatus::Confirmed
    } else {
        crate::findings::VerificationStatus::NeedsReview
    };
    (
        Some(status),
        format!(
            "compiled={}, test_passed={}\n\n{}",
            verdict.compiled, verdict.test_passed, verdict.log
        ),
    )
}

/// Parse agent verdict from LLM response content.
///
/// Accepts both JSON envelope and key=value protocol for compiled/test_passed.
/// The REACHED marker is parsed from the test process output (`test_run_output`),
/// never from model text — it is runtime evidence, not self-report.
pub fn parse_agent_verdict(
    content: &str,
    test_run_output: Option<&str>,
    expected_nonce: &str,
) -> AgentVerdict {
    let trimmed = content.trim();
    let json_candidate = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(str::trim)
        .and_then(|s| s.strip_suffix("```"))
        .map(str::trim)
        .unwrap_or(trimmed);

    let json_flags = serde_json::from_str::<serde_json::Value>(json_candidate)
        .ok()
        .and_then(|value| value.as_object().cloned());

    let mut verdict = if let Some(obj) = json_flags {
        let flag = |key: &str| obj.get(key).and_then(|v| v.as_bool()).unwrap_or(false);
        let log = obj
            .get("log")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .unwrap_or_else(|| content.to_string());
        // Extract nonce from JSON
        let nonce = obj
            .get("nonce")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_default();
        AgentVerdict {
            compiled: flag("compiled"),
            test_passed: flag("test_passed"),
            log,
            sink_reached: false,
            reached_anchor: None,
            nonce,
        }
    } else {
        // Extract nonce from key=value format
        let nonce = content
            .split_whitespace()
            .find(|s| s.starts_with("nonce="))
            .and_then(|s| s.strip_prefix("nonce="))
            .map(String::from)
            .unwrap_or_default();
        AgentVerdict {
            compiled: content.contains("compiled=true"),
            test_passed: content.contains("test_passed=true"),
            log: content.to_string(),
            sink_reached: false,
            reached_anchor: None,
            nonce,
        }
    };

    // MARKER PROTOCOL: parse "REACHED <file>:<line>" from the test process output.
    // The marker MUST be printed by the test program at the moment it reaches the
    // vulnerable sink. If absent, sink_reached = false and reached_anchor = None:
    // absence of evidence is not evidence of absence.
    if let Some(output) = test_run_output {
        if let Some(marker) = output
            .lines()
            .find(|line| line.trim().starts_with("REACHED "))
        {
            if let Some(colon_pos) = marker.find(':') {
                let file_part = marker["REACHED ".len()..colon_pos].trim();
                let rest = &marker[colon_pos + 1..];

                // Parse line number from rest (e.g., "42 nonce=abc123def456")
                let line_part = rest.split_whitespace().next().unwrap_or("");
                if let Ok(line) = line_part.parse::<u32>() {
                    // Parse nonce from marker if present
                    let marker_nonce = rest
                        .split_whitespace()
                        .skip(1) // Skip line number
                        .find(|s| s.starts_with("nonce="))
                        .and_then(|s| s.strip_prefix("nonce="))
                        .map(String::from)
                        .unwrap_or_default();

                    // FAIL CLOSED: expected_nonce must be non-empty AND match exactly
                    // If expected_nonce is empty (construction site), we can never verify
                    // a marker — sink_reached stays false to prevent forgery.
                    if expected_nonce.is_empty() {
                        // Empty expected_nonce = verification impossible, never accept
                    } else if marker_nonce == expected_nonce {
                        verdict.sink_reached = true;
                        verdict.reached_anchor = Some((file_part.to_string(), line));
                        verdict.nonce = marker_nonce;
                    }
                }
            }
        }
    }

    verdict
}
