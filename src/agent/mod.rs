pub mod executor;
pub mod sandbox;
pub mod session;
pub mod tool_schema;
pub mod tools;

use crate::findings::VulnerabilityFinding;
use serde::{Deserialize, Serialize};

pub type ProgressCallback = Box<dyn Fn(String) + Send + Sync>;

pub use session::AgentSession;
pub use session::{AgentVerdict, parse_agent_verdict, resolve_verification_outcome};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: Option<String>,
    pub name: String,
    pub arguments: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolResult {
    pub tool_call_id: String,
    pub output: String,
    pub success: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentFinding {
    pub finding: VulnerabilityFinding,
    #[serde(default)]
    pub compile_path: Option<std::path::PathBuf>,
    #[serde(default)]
    pub test_source_path: Option<std::path::PathBuf>,
    #[serde(default)]
    pub test_log: Option<String>,
    #[serde(default)]
    pub agent_turns: u32,
    #[serde(default)]
    pub tools_used: Vec<String>,
    #[serde(default)]
    pub sink_reached: bool,
    #[serde(default)]
    pub reached_anchor: Option<(String, u32)>,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub compiled: bool,
    #[serde(default)]
    pub test_passed: bool,
}

impl AgentFinding {
    pub fn into_finding(self) -> VulnerabilityFinding {
        let mut f = self.finding;

        let evidence_path = self
            .test_source_path
            .map(|p| p.to_string_lossy().into_owned())
            .or_else(|| self.compile_path.map(|p| p.to_string_lossy().into_owned()));

        if let Some(path) = evidence_path {
            f.agent_evidence_path = Some(path);
        } else if self.agent_turns > 0 {
            f.agent_evidence_path = Some(format!(
                "{} turns, {} tools",
                self.agent_turns,
                self.tools_used.len()
            ));
        }

        if let Some(ref log) = self.test_log {
            if f.verification_notes.is_none() {
                f.verification_notes = Some(log.clone());
            }
        }

        // MARKER PROTOCOL: Construct evidence with PoC gates from runtime execution output.
        // The gates (compiled, test_passed, sink_reached) come from the test_run tool's stdout.
        // The anchor (file:line) comes from the REACHED marker printed when execution reaches the sink.
        // Nonce verification: BACO_NONCE must match the value injected into the PoC process.
        //
        // detail format: "compiled={b} test_passed={b} sink_reached={b} anchor={file}:{line}"
        // When anchor is None, omit the anchor token.
        let mut detail = format!(
            "compiled={} test_passed={} sink_reached={}",
            self.compiled, self.test_passed, self.sink_reached,
        );

        // Add anchor if available
        if let Some((_, line)) = self.reached_anchor {
            detail.push_str(&format!(
                " anchor={}:{}",
                self.reached_anchor.as_ref().unwrap().0,
                line
            ));
        }

        // Add SecurityAgentVerification evidence with gates
        f.add_evidence(
            crate::evidence::EvidenceSource::SecurityAgentVerification(detail.clone()),
            1.0,
            "PoC verification with gates".to_string(),
        );

        // Set verification tier using the gated classifier
        // This ensures the tier is set at the source, not re-classified by consumers.
        if let Some((_, line)) = self.reached_anchor {
            f.verification_tier = Some(crate::evidence::classify_finding_with_poc_gates(
                &f.evidence,
                f.confidence_score,
                Some(detail.clone()),
                &f.file_path,
                line,
            ));
        } else {
            // If no anchor reached, still classify but won't be Proven
            f.verification_tier = Some(crate::evidence::classify_finding_with_poc_gates(
                &f.evidence,
                f.confidence_score,
                Some(format!(
                    "compiled={} test_passed={} sink_reached={}",
                    self.compiled, self.test_passed, self.sink_reached
                )),
                &f.file_path,
                f.line_number.unwrap_or(0),
            ));
        }

        f
    }
}
