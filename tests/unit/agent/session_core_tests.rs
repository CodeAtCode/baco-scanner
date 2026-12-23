//! Comprehensive unit tests for AgentSession
//!
//! Tests cover:
//! - Session creation and configuration
//! - Tool registry initialization
//! - Progress callbacks
//! - analyze_file functionality
//! - verify_finding functionality
//! - Error handling
//! - Edge cases

use crate::fixtures::create_test_finding;
use crate::fixtures::mock_llm::MockLlmClient;
use baco::agent::session::{AgentSession, ProgressCallback};
use baco::config::AgentConfig;
use baco::findings::{Severity, VerificationStatus, VulnerabilityFinding};
use baco::llm::ChatResponse;
use serde_json::json;
use std::sync::Arc;

/// Helper to create a minimal AgentConfig for tests
fn create_test_config(max_turns: u32) -> AgentConfig {
    AgentConfig {
        enabled: false,
        max_turns,
        tool_timeout_secs: 30,
        run_compiled_code: true,
    }
}

/// Helper to create a temporary directory for tests
fn create_temp_dir() -> tempfile::TempDir {
    tempfile::tempdir().expect("Failed to create temp directory")
}

/// Helper to create a test file in the temp directory
fn create_test_file(
    temp_dir: &tempfile::TempDir,
    filename: &str,
    content: &str,
) -> std::path::PathBuf {
    let file_path = temp_dir.path().join(filename);
    std::fs::write(&file_path, content).expect("Failed to write test file");
    file_path
}

// ============================================================================
// Session Creation Tests
// ============================================================================

/// Helper for creating an agent session with default test configuration
fn create_test_session(max_turns: u32) -> AgentSession {
    let mock_client = MockLlmClient::new(vec![]);
    let config = create_test_config(max_turns);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb)
}

#[test]
fn test_session_creation_with_mock_client() {
    let session = create_test_session(10);

    // A session built with a mock client is still fully wired: the five tools the
    // agent depends on must be retrievable by name.
    for tool in [
        "file_read",
        "pattern_search",
        "file_write",
        "test_compile",
        "test_run",
    ] {
        assert!(
            session.tool_registry().get(tool).is_some(),
            "{} should be registered on a fresh session",
            tool
        );
    }
    assert_eq!(session.max_turns(), 10);
}

#[test]
fn test_session_creation_with_custom_max_turns() {
    let session = create_test_session(50);
    assert_eq!(session.max_turns(), 50);
}

#[test]
fn test_session_creation_with_minimal_max_turns() {
    let session = create_test_session(1);
    assert_eq!(session.max_turns(), 1);
}

#[test]
fn test_session_uses_provided_project_root() {
    let mock_client = MockLlmClient::new(vec![]);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    assert_eq!(
        session.project_root(),
        temp_dir.path(),
        "the session must keep the project root it was constructed with"
    );
}

#[test]
fn test_session_creation_with_custom_timeout() {
    let mock_client = MockLlmClient::new(vec![]);
    let config = AgentConfig {
        enabled: false,
        max_turns: 10,
        tool_timeout_secs: 60,
        run_compiled_code: true,
    };
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    assert_eq!(
        session.tool_timeout_secs(),
        60,
        "the configured tool timeout must reach the sandbox"
    );
}

#[test]
fn test_session_has_tool_registry() {
    let session = create_test_session(10);

    let present = [
        "file_read",
        "pattern_search",
        "file_write",
        "test_compile",
        "test_run",
    ]
    .iter()
    .filter(|t| session.tool_registry().get(t).is_some())
    .count();
    assert_eq!(
        present, 5,
        "every tool the agent executor can dispatch must be registered"
    );
    assert!(
        session.tool_registry().get("no_such_tool").is_none(),
        "an unknown tool name must not resolve"
    );
}

#[test]
fn test_session_advertises_tool_schemas_to_the_llm() {
    let session = create_test_session(10);
    let definitions = session.tool_registry().get_definitions();

    let names: Vec<&str> = definitions
        .iter()
        .filter_map(|d| d.pointer("/function/name").and_then(|n| n.as_str()))
        .collect();

    for expected in [
        "file_read",
        "pattern_search",
        "file_write",
        "test_compile",
        "test_run",
    ] {
        assert!(
            names.contains(&expected),
            "the LLM must be offered {}, got {:?}",
            expected,
            names
        );
    }
    assert!(
        definitions
            .iter()
            .all(|d| d.pointer("/function/parameters").is_some()),
        "every advertised tool needs a parameter schema or the model cannot call it"
    );
}

// ============================================================================
// Progress Callback Tests
// ============================================================================

// ============================================================================
// analyze_file Tests - Basic Scenarios
// ============================================================================

#[tokio::test]
async fn test_analyze_file_success_with_mock_llm() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Test Finding", "description": "Found an issue", "severity": "Medium"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert!(!finding.finding.title.is_empty());
}

#[tokio::test]
async fn test_analyze_file_with_tool_calls() {
    let responses = vec![
        MockLlmClient::mock_tool_call("file_read", serde_json::json!({ "path": "test.rs" })),
        MockLlmClient::mock_final_response(
            r#"{"title": "After Tools", "description": "Found after using tools", "severity": "Low"}"#,
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.agent_turns, 2);
}

#[tokio::test]
async fn test_analyze_file_max_turns_reached() {
    // Keep returning responses that don't converge
    let responses: Vec<ChatResponse> = (0..20)
        .map(|i| {
            MockLlmClient::mock_tool_call(
                "file_read",
                serde_json::json!({ "path": format!("file{}.rs", i) }),
            )
        })
        .collect();

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(3);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // Should stop around max_turns
    assert!(finding.agent_turns >= 3 && finding.agent_turns <= 4);
}

#[tokio::test]
async fn test_analyze_file_empty_file() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Empty File", "description": "File is empty", "severity": "Low"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "empty.rs", "");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_analyze_file_nonexistent_file() {
    let mock_client = MockLlmClient::new(vec![]);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    // Try to analyze a file that doesn't exist
    let result = session.analyze_file("/nonexistent/path/file.rs").await;

    assert!(result.is_err());
    assert!(result.unwrap_err().contains("FILE_NOT_FOUND"));
}

// ============================================================================
// analyze_file Tests - Severity Handling
// ============================================================================

#[tokio::test]
async fn test_analyze_file_high_severity() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Critical Buffer Overflow", "description": "Buffer overflow found", "severity": "High"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.finding.severity, Severity::High);
}

#[tokio::test]
async fn test_analyze_file_low_severity() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Info Disclosure", "description": "Debug info exposed", "severity": "Low"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.finding.severity, Severity::Low);
}

#[tokio::test]
async fn test_analyze_file_omitted_severity_records_as_info() {
    // The response states no severity. Defaulting to Medium invented one, in
    // whichever direction the truth happened to lie, and put a plausible row in
    // the report. Info cannot inflate anything, so that is the side to err on.
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Missing Validation", "description": "Input not validated"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.finding.severity, Severity::Info);
}

#[tokio::test]
async fn test_analyze_file_without_a_title_is_an_error() {
    // This used to return a finding called "Agent finding" with an empty
    // description, which is a row in the report with nothing behind it. A
    // response with no title is not a finding, and saying so is the only signal
    // the caller gets.
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"description": "something is wrong somewhere"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let err = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await
        .expect_err("a response with no title must not become a finding");
    let message = err.to_string();
    assert!(
        message.contains("no title"),
        "the error must say what was missing, got: {message}"
    );
}

// ============================================================================
// analyze_file Tests - Finding Metadata
// ============================================================================

#[tokio::test]
async fn test_analyze_file_with_cwe_id() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "SQL Injection", "description": "Unsanitized SQL", "severity": "High", "cwe_id": "CWE-89"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.finding.cwe_id, Some("CWE-89".to_string()));
}

#[tokio::test]
async fn test_analyze_file_with_line_number() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Overflow", "description": "Buffer overflow", "severity": "High", "line_number": 123}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.finding.line_number, Some(123));
}

#[tokio::test]
async fn test_analyze_file_with_code_snippet() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Unsafe Code", "description": "Unsafe block", "severity": "Medium", "code_snippet": "unsafe { ptr.read() }"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert!(finding.finding.code_snippet.is_some());
    assert_eq!(
        finding.finding.code_snippet.unwrap(),
        "unsafe { ptr.read() }"
    );
}

#[tokio::test]
async fn test_analyze_file_generates_finding_id() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Test", "description": "Test desc", "severity": "Medium"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "my_file.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // ID should be based on file path
    assert!(finding.finding.id.contains("my_file"));
    assert!(finding.finding.id.starts_with("agent-"));
}

// ============================================================================
// analyze_file Tests - Error Handling
// ============================================================================

#[tokio::test]
async fn test_analyze_file_llm_error_recovery() {
    let responses = vec![
        ChatResponse {
            content: "Error: rate limit exceeded".to_string(),
            tool_calls: vec![],
            raw: serde_json::json!({}),
            model_used: "mock".to_string(),
        },
        MockLlmClient::mock_final_response(
            r#"{"title": "Recovered", "description": "Recovered from error", "severity": "Medium"}"#,
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert!(finding.finding.title.is_empty());
}

#[tokio::test]
async fn test_analyze_file_empty_response() {
    let responses = vec![ChatResponse {
        content: "".to_string(),
        tool_calls: vec![],
        raw: serde_json::json!({}),
        model_used: "mock".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    // Empty response should result in empty/audit finding
    let finding = result.unwrap();
    assert!(finding.finding.title.is_empty() || finding.finding.title.contains("Security Audit"));
}

#[tokio::test]
async fn test_analyze_file_invalid_json_response() {
    let responses = vec![ChatResponse {
        content: "This is not JSON at all".to_string(),
        tool_calls: vec![],
        raw: serde_json::json!({}),
        model_used: "mock".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // Invalid JSON should result in audit finding
    assert!(finding.finding.title.is_empty() || finding.finding.title.contains("Security Audit"));
}

#[tokio::test]
async fn test_analyze_file_no_vulnerability_found() {
    let responses = vec![ChatResponse {
        content: "After thorough review, no vulnerabilities were found. All inputs are properly validated and sanitized.".to_string(),
        tool_calls: vec![],
        raw: serde_json::json!({}),
        model_used: "mock".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "secure.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // Should create an audit finding (not a vulnerability finding)
    assert!(finding.finding.title.is_empty() || finding.finding.title.contains("Security Audit"));
}

// ============================================================================
// verify_finding Tests - Basic Scenarios
// ============================================================================

#[tokio::test]
async fn test_verify_finding_confirmed() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true\nVulnerability confirmed with test",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding", "Test Vuln", "test.rs", 42);
    let mut finding = finding;
    finding.agent_mode = true;
    finding.severity = Severity::High;

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(
        verified.finding.verification_status,
        Some(VerificationStatus::Confirmed)
    );
}

#[tokio::test]
async fn test_verify_finding_unconfirmed() {
    let responses = vec![MockLlmClient::mock_final_response(
        "Could not reproduce. Test compilation failed.",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-2", "Test Vuln", "test.rs", 42);

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(
        verified.finding.verification_status,
        Some(VerificationStatus::NeedsReview)
    );
}

#[tokio::test]
async fn test_verify_finding_with_tool_calls() {
    let responses = vec![
        MockLlmClient::mock_tool_call(
            "file_write",
            serde_json::json!({ "path": "poc.rs", "content": "fn test() {}" }),
        ),
        MockLlmClient::mock_tool_call("test_compile", serde_json::json!({ "path": "poc.rs" })),
        MockLlmClient::mock_final_response(
            "compiled=true\ntest_passed=true\nTest demonstrates the vulnerability",
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-3", "Test Vuln", "test.rs", 42);
    let mut finding = finding;
    finding.agent_mode = true;

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(verified.agent_turns, 3);
    assert!(!verified.tools_used.is_empty());
}

#[tokio::test]
async fn test_verify_finding_max_turns_reached() {
    // Keep returning tool calls
    let responses: Vec<ChatResponse> = (0..20)
        .map(|i| {
            MockLlmClient::mock_tool_call(
                "file_write",
                serde_json::json!({ "path": format!("test{}.rs", i), "content": "fn test() {}" }),
            )
        })
        .collect();

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(5);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-4", "Test Vuln", "test.rs", 42);

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    // Should stop around max_turns
    assert!(verified.agent_turns >= 5 && verified.agent_turns <= 6);
}

// ============================================================================
// verify_finding Tests - Error Handling
// ============================================================================

#[tokio::test]
async fn test_verify_finding_llm_error() {
    let responses = vec![ChatResponse {
        content: "Error: model unavailable".to_string(),
        tool_calls: vec![],
        raw: serde_json::json!({}),
        model_used: "mock".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-5", "Test Vuln", "test.rs", 42);
    let mut finding = finding;
    finding.agent_mode = true;

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert!(verified.test_log.is_some());
    assert!(verified.test_log.unwrap().contains("Error"));
    assert_eq!(
        verified.finding.verification_status,
        Some(VerificationStatus::NeedsReview)
    );
}

#[tokio::test]
async fn test_verify_finding_empty_response() {
    let responses = vec![ChatResponse {
        content: "".to_string(),
        tool_calls: vec![],
        raw: serde_json::json!({}),
        model_used: "mock".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-6", "Test Vuln", "test.rs", 42);
    let mut finding = finding;
    finding.severity = Severity::Medium;

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    // Empty response should be NeedsReview
    assert_eq!(
        verified.finding.verification_status,
        Some(VerificationStatus::NeedsReview)
    );
}

// ============================================================================
// verify_finding Tests - Finding Metadata Preservation
// ============================================================================

#[tokio::test]
async fn test_verify_finding_preserves_title() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-7", "Original Title", "test.rs", 42);

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(verified.finding.title, "Original Title");
}

#[tokio::test]
async fn test_verify_finding_preserves_severity() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let finding = create_test_finding("test-finding-8", "Test", "test.rs", 42);
    let mut finding = finding;
    finding.severity = Severity::Low;

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(verified.finding.severity, Severity::Low);
}

#[tokio::test]
async fn test_verify_finding_preserves_file_path() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let mut finding = create_test_finding("test-finding-10", "Test", "test.rs", 42);
    finding.file_path = "src/vulnerable.rs".to_string();

    let result = session.verify_finding("src/vulnerable.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(verified.finding.file_path, "src/vulnerable.rs");
}

#[tokio::test]
async fn test_verify_finding_preserves_cwe_id() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);
    let mut finding = create_test_finding("test-finding-9", "Test", "test.rs", 42);
    finding.agent_mode = true;
    finding.cwe_id = Some("CWE-119".to_string());

    let result = session.verify_finding("test.rs", &finding).await;

    assert!(result.is_ok());
    let verified = result.unwrap();
    assert_eq!(verified.finding.cwe_id, Some("CWE-119".to_string()));
}

// ============================================================================
// Integration Tests - Combined Scenarios
// ============================================================================

#[tokio::test]
async fn test_full_analyze_and_verify_flow() {
    // First, analyze a file
    let analyze_responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Buffer Overflow", "description": "Found buffer overflow", "severity": "High", "cwe_id": "CWE-120"}"#,
    )];

    let mock_client = MockLlmClient::new(analyze_responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb.clone());

    // Analyze
    let analyze_result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;
    assert!(analyze_result.is_ok());
    let finding = analyze_result.unwrap();

    // Now verify the finding (need new session with new mock client)
    let verify_responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true\nVulnerability confirmed",
    )];

    let mock_client2 = MockLlmClient::new(verify_responses);
    let session2 = AgentSession::new(mock_client2, &config, temp_dir.path(), progress_cb);

    let verify_result = session2
        .verify_finding(&finding.finding.file_path, &finding.finding)
        .await;
    assert!(verify_result.is_ok());
    let verified = verify_result.unwrap();

    assert_eq!(
        verified.finding.verification_status,
        Some(VerificationStatus::Confirmed)
    );
}

#[tokio::test]
async fn test_multiple_analyze_calls_same_session() {
    let responses = vec![
        MockLlmClient::mock_final_response(
            r#"{"title": "Finding 1", "description": "First finding", "severity": "Medium"}"#,
        ),
        MockLlmClient::mock_final_response(
            r#"{"title": "Finding 2", "description": "Second finding", "severity": "Low"}"#,
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file1 = create_test_file(&temp_dir, "file1.rs", "fn main() {}");
    let test_file2 = create_test_file(&temp_dir, "file2.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    // First analyze
    let result1 = session
        .analyze_file(test_file1.to_string_lossy().as_ref())
        .await;
    assert!(result1.is_ok());
    assert_eq!(result1.unwrap().finding.title, "Finding 1");

    // Second analyze (should get second response)
    let result2 = session
        .analyze_file(test_file2.to_string_lossy().as_ref())
        .await;
    assert!(result2.is_ok());
    assert_eq!(result2.unwrap().finding.title, "Finding 2");
}

#[tokio::test]
async fn test_session_with_custom_model_name() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Test", "description": "Test", "severity": "Medium"}"#,
    )];

    let mock_client = MockLlmClient::with_model(responses, "custom-model-v1".to_string());
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;
    assert!(result.is_ok());
    let finding = result.unwrap();

    // Model name should be recorded
    assert_eq!(
        finding.finding.llm_model,
        Some("custom-model-v1".to_string())
    );
}

// ============================================================================
// Edge Cases
// ============================================================================

#[tokio::test]
async fn test_analyze_file_with_special_characters_in_path() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Test", "description": "Test", "severity": "Medium"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    // Create file with special characters in name
    let test_file = create_test_file(&temp_dir, "test_file-v1.0.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // ID should handle special characters
    assert!(finding.finding.id.contains("test_file-v1-0"));
}

#[tokio::test]
async fn test_analyze_file_with_very_long_content() {
    let responses = vec![MockLlmClient::mock_final_response(
        r#"{"title": "Test", "description": "Test", "severity": "Medium"}"#,
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    // Create file with very long content
    let long_content = "fn main() {}\n".repeat(1000);
    let test_file = create_test_file(&temp_dir, "large.rs", &long_content);
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
}

#[tokio::test]
async fn test_verify_finding_with_minimal_finding() {
    let responses = vec![MockLlmClient::mock_final_response(
        "compiled=true\ntest_passed=true",
    )];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    // Create minimal finding
    let finding = VulnerabilityFinding {
        id: "minimal".to_string(),
        title: "".to_string(),
        description: "".to_string(),
        severity: Severity::Medium,
        confidence_score: 0.0,
        cwe_id: None,
        file_path: "test.rs".to_string(),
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
        llm_model: None,
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let result = session.verify_finding("test.rs", &finding).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_analyze_file_single_turn_limit() {
    let responses = vec![
        MockLlmClient::mock_tool_call("file_read", serde_json::json!({ "path": "test.rs" })),
        MockLlmClient::mock_tool_call("file_read", serde_json::json!({ "path": "test2.rs" })),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(1);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // Should stop at or near 1 turn
    assert!(finding.agent_turns >= 1 && finding.agent_turns <= 2);
}

// Tests merged from agent_session_inline_tests.rs

#[tokio::test]
async fn test_analyze_file_with_mock_llm_tool_call() {
    let responses = vec![
        // First turn: tool call
        MockLlmClient::mock_tool_call("file_read", json!({ "path": "test.rs" })),
        // Second turn: final response with vulnerability
        MockLlmClient::mock_final_response(
            r#"{"title": "Buffer Overflow", "description": "Found buffer overflow", "severity": "High", "cwe_id": "CWE-120"}"#,
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = AgentConfig {
        enabled: false,
        max_turns: 10,
        tool_timeout_secs: 30,
        run_compiled_code: true,
    };
    let tmpdir = tempfile::tempdir().unwrap();
    let progress_cb = Arc::new(|_| {});

    // Create a test file
    let test_file = tmpdir.path().join("test.rs");
    std::fs::write(&test_file, "fn main() {}").unwrap();

    let session = AgentSession::new(mock_client, &config, tmpdir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;
    assert!(result.is_ok());
    let finding = result.unwrap();

    // Should have parsed the JSON finding
    assert!(!finding.finding.title.is_empty());
    assert_eq!(finding.agent_turns, 2);
    assert!(!finding.tools_used.is_empty());
}

#[tokio::test]
async fn test_analyze_file_with_mock_llm_no_vulnerability() {
    let responses = vec![
        // Single response indicating no vulnerability
        ChatResponse {
            content: "After reviewing the code, no security vulnerabilities were found. All inputs are properly validated.".to_string(),
            tool_calls: vec![],
            raw: json!({}),
            model_used: "mock".to_string(),
        },
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = AgentConfig {
        enabled: false,
        max_turns: 10,
        tool_timeout_secs: 30,
        run_compiled_code: true,
    };
    let tmpdir = tempfile::tempdir().unwrap();
    let progress_cb = Arc::new(|_| {});

    // Create a test file
    let test_file = tmpdir.path().join("test.rs");
    std::fs::write(&test_file, "fn main() {}").unwrap();

    let session = AgentSession::new(mock_client, &config, tmpdir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;
    assert!(result.is_ok());
    let finding = result.unwrap();

    // Should have an audit finding
    assert!(finding.finding.title.contains("Security Audit") || finding.finding.title.is_empty());
}

#[tokio::test]
async fn test_verify_finding_with_mock_llm() {
    let responses = vec![
        // First turn: tool call to write test
        MockLlmClient::mock_tool_call(
            "file_write",
            json!({ "path": "poc.py", "content": "print('exploit')" }),
        ),
        // Second turn: verification result
        ChatResponse {
            content:
                "compiled=true\ntest_passed=true\nTest successfully demonstrated the vulnerability"
                    .to_string(),
            tool_calls: vec![],
            raw: json!({}),
            model_used: "mock".to_string(),
        },
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = AgentConfig {
        enabled: false,
        max_turns: 10,
        tool_timeout_secs: 30,
        run_compiled_code: true,
    };
    let tmpdir = tempfile::tempdir().unwrap();
    let progress_cb = Arc::new(|_| {});

    let session = AgentSession::new(mock_client, &config, tmpdir.path(), progress_cb);

    let finding = VulnerabilityFinding {
        id: "test-1".to_string(),
        title: "Test Vulnerability".to_string(),
        description: "A test vulnerability".to_string(),
        severity: Severity::High,
        confidence_score: 0.9,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(42),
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
        llm_model: None,
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let result = session.verify_finding("test.rs", &finding).await;
    assert!(result.is_ok());
    let verified = result.unwrap();

    assert_eq!(verified.agent_turns, 2);
    assert!(!verified.tools_used.is_empty());
    assert!(verified.test_log.is_some());
}

#[test]
fn test_progress_callback_type() {
    // Verify that ProgressCallback can be created and called
    let _cb: ProgressCallback = Arc::new(|_msg| {
        // Note: This test demonstrates the limitation - the closure cannot modify outer vars
        // In real usage, ProgressCallback would use channels or other mechanisms
    });

    let called = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let called_clone = called.clone();
    let cb: ProgressCallback = Arc::new(move |_msg| {
        called_clone.store(true, std::sync::atomic::Ordering::SeqCst);
    });

    cb("test message".to_string());
    assert!(called.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn test_parse_agent_verdict_fenced_json() {
    let content = "```json\n{\n  \"compiled\": false,\n  \"test_passed\": false,\n  \"log\": \"Failed to compile\"\n}\n```";
    let verdict = baco::agent::session::parse_agent_verdict(content, None, "");
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
    assert_eq!(verdict.log, "Failed to compile");
}

#[test]
fn test_parse_agent_verdict_bare_json_confirmed() {
    let verdict = baco::agent::session::parse_agent_verdict(
        "{\"compiled\": true, \"test_passed\": true, \"log\": \"ok\"}",
        None,
        "",
    );
    assert!(verdict.compiled);
    assert!(verdict.test_passed);
    assert_eq!(verdict.log, "ok");
}

#[test]
fn test_parse_agent_verdict_key_value_protocol() {
    let verdict = baco::agent::session::parse_agent_verdict(
        "compiled=true\ntest_passed=true\nVulnerability confirmed",
        None,
        "",
    );
    assert!(verdict.compiled);
    assert!(verdict.test_passed);
    assert_eq!(
        verdict.log,
        "compiled=true\ntest_passed=true\nVulnerability confirmed"
    );
}

#[test]
fn test_parse_agent_verdict_json_with_extra_fields() {
    let verdict = baco::agent::session::parse_agent_verdict(
        r#"{"compiled": true, "test_passed": false, "log": "failed", "extra": "ignored", "nested": {}}"#,
        None,
        "",
    );
    assert!(verdict.compiled);
    assert!(!verdict.test_passed);
    assert_eq!(verdict.log, "failed");
}

#[test]
fn test_parse_agent_verdict_legacy_false_values() {
    let verdict = baco::agent::session::parse_agent_verdict(
        "compiled=false\ntest_passed=false\nTest failed",
        None,
        "",
    );
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
    assert!(verdict.log.contains("Test failed"));
}

#[test]
fn test_parse_agent_verdict_json_false_values() {
    let verdict = baco::agent::session::parse_agent_verdict(
        r#"{"compiled": false, "test_passed": false, "log": "both failed"}"#,
        None,
        "",
    );
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
    assert_eq!(verdict.log, "both failed");
}

#[test]
fn test_parse_agent_verdict_malformed_json_falls_back_to_keyvalue() {
    let content = "compiled=true\ntest_passed=false\nSome notes";
    let verdict = baco::agent::session::parse_agent_verdict(content, None, "");
    assert!(verdict.compiled);
    assert!(!verdict.test_passed);
}

#[test]
fn test_parse_agent_verdict_empty_json_object() {
    let verdict = baco::agent::session::parse_agent_verdict("{}", None, "");
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
    assert_eq!(verdict.log, "{}"); // missing log falls back to the raw content
}

#[test]
fn test_parse_agent_verdict_whitespace_only() {
    let verdict = baco::agent::session::parse_agent_verdict("   \n\n   ", None, "");
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
}

#[tokio::test]
async fn test_token_accounting_empty_response() {
    let responses = vec![ChatResponse {
        content: "".to_string(),
        tool_calls: vec![],
        raw: json!({}),
        model_used: "test-model".to_string(),
    }];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    // Verify session completed without error
    assert!(finding.agent_turns > 0); // Document that turns should be positive
}

#[tokio::test]
async fn test_token_accounting_with_tool_calls() {
    let responses = vec![
        MockLlmClient::mock_tool_call("file_read", json!({ "path": "test.rs" })),
        MockLlmClient::mock_final_response(
            r#"{"title": "Found", "description": "Issue", "severity": "Medium"}"#,
        ),
    ];

    let mock_client = MockLlmClient::new(responses);
    let config = create_test_config(10);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert!(finding.agent_turns >= 1);
}

#[tokio::test]
async fn test_session_with_zero_max_turns() {
    let mock_client = MockLlmClient::new(vec![]);
    let config = create_test_config(0);
    let temp_dir = create_temp_dir();
    let progress_cb: ProgressCallback = Arc::new(|_| {});

    let test_file = create_test_file(&temp_dir, "test.rs", "fn main() {}");
    let session = AgentSession::new(mock_client, &config, temp_dir.path(), progress_cb);

    let result = session
        .analyze_file(test_file.to_string_lossy().as_ref())
        .await;

    assert!(result.is_ok());
    let finding = result.unwrap();
    assert_eq!(finding.agent_turns, 0);
}

#[test]
fn test_parse_agent_verdict_plain_text_falls_back() {
    let verdict = baco::agent::session::parse_agent_verdict("Error: sandbox unavailable", None, "");
    assert!(!verdict.compiled);
    assert!(!verdict.test_passed);
    assert_eq!(verdict.log, "Error: sandbox unavailable");
}

// Verification outcome honesty: an agent run that ended without a final verdict
// (max turns reached, or LLM error mid-run) must not be read as a compile/test
// failure — a partial run is not evidence.

use baco::agent::session::{AgentVerdict, resolve_verification_outcome};

fn verdict(compiled: bool, test_passed: bool, log: &str) -> AgentVerdict {
    AgentVerdict {
        compiled,
        test_passed,
        log: log.to_string(),
        nonce: String::new(),
        sink_reached: false,
        reached_anchor: None,
    }
}

#[test]
fn test_outcome_complete_confirmed() {
    let v = verdict(true, true, "PoC reproduced the overflow");
    let (status, notes) = resolve_verification_outcome(None, &v);
    assert_eq!(status, Some(VerificationStatus::Confirmed));
    assert!(notes.starts_with("compiled=true, test_passed=true\n\n"));
    assert!(notes.contains("PoC reproduced the overflow"));
}

#[test]
fn test_outcome_complete_not_reproduced_is_needs_review() {
    let v = verdict(false, false, "test did not compile");
    let (status, notes) = resolve_verification_outcome(None, &v);
    assert_eq!(status, Some(VerificationStatus::NeedsReview));
    assert!(notes.starts_with("compiled=false, test_passed=false\n\n"));
}

#[test]
fn test_outcome_max_turns_is_incomplete_needs_review() {
    let v = verdict(false, false, "");
    let (status, notes) =
        resolve_verification_outcome(Some("max turns (10) reached without a final verdict"), &v);
    assert_eq!(status, Some(VerificationStatus::NeedsReview));
    assert!(notes.starts_with("verification incomplete: max turns (10) reached"));
}

#[test]
fn test_outcome_partial_log_never_confirms() {
    // A partial log that happens to contain verdict-protocol text must not confirm.
    let v = verdict(true, true, "compiled=true emitted mid-run, PoC unfinished");
    let (status, _) =
        resolve_verification_outcome(Some("max turns (10) reached without a final verdict"), &v);
    assert_eq!(status, Some(VerificationStatus::NeedsReview));
}

#[test]
fn test_outcome_llm_error_is_incomplete() {
    let v = verdict(false, false, "Error: request timeout");
    let (status, notes) = resolve_verification_outcome(
        Some("verification aborted by LLM error: request timeout"),
        &v,
    );
    assert_eq!(status, Some(VerificationStatus::NeedsReview));
    assert!(notes.starts_with("verification incomplete: verification aborted by LLM error"));
}
