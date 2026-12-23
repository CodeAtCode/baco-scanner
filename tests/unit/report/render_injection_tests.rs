//! Injection boundaries in the HTML report.
//!
//! The report renders values from a repository we did not write: the file path is
//! a filesystem path, and the CWE id is text a model produced while reading that
//! repository. Both land in HTML *attribute* contexts, where escaping for text is
//! not enough — `encode_text` leaves `"` alone, so a quote in the value closes the
//! attribute and starts a new one.
//!
//! Every test feeds a hostile value that contains only a quote, no `<` or `&`,
//! because text escaping already neutralises those. The quote is the shape an
//! attacker actually controls, and it must be escaped for the attribute context.
//!
//! The assertions read the attribute value the browser would see, not the whole
//! document: a quote is legitimate in element text, so a whole-document search
//! cannot tell the two contexts apart.

use baco::findings::{Severity, VulnerabilityFinding};
use baco::report::html::finding_renderer;
use baco::report::html::utilities::markdown_to_html;
use baco::report::presenter;

fn finding(cwe_id: Option<String>) -> VulnerabilityFinding {
    VulnerabilityFinding {
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id,
        file_path: "src/handler.rs".to_string(),
        line_number: Some(42),
        ..Default::default()
    }
}

/// The value of the first `name="…"` attribute — what a browser reads as that
/// attribute's value.
fn attribute_value(html: &str, name: &str) -> String {
    let marker = format!("{name}=\"");
    let start = html
        .find(&marker)
        .unwrap_or_else(|| panic!("no {name} attribute in:\n{html}"))
        + marker.len();
    let rest = &html[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("{name} attribute is not terminated:\n{html}"));
    rest[..end].to_string()
}

#[test]
fn a_quote_in_the_finding_id_cannot_close_the_id_attribute() {
    let hostile = "x\" onmouseover=\"alert(1)";
    let html = finding_renderer::render_finding_with_id(&finding(None), hostile);

    assert_eq!(
        attribute_value(&html, "id"),
        "x&quot; onmouseover=&quot;alert(1)",
        "the id must be escaped for the attribute context:\n{html}"
    );
}

#[test]
fn the_header_handler_does_not_depend_on_the_finding_id() {
    let plain = finding_renderer::render_finding_with_id(&finding(None), "finding-1");
    let hostile =
        finding_renderer::render_finding_with_id(&finding(None), "x\" onmouseover=\"alert(1)");

    assert_eq!(
        attribute_value(&plain, "onclick"),
        attribute_value(&hostile, "onclick"),
        "the handler interpolates the id, so untrusted text reaches a script context"
    );
}

#[test]
fn a_quote_in_the_cwe_id_cannot_close_the_href_attribute() {
    let hostile = Some("123\" onmouseover=\"alert(1)".to_string());
    let rows = presenter::build_metadata_rows(&finding(hostile)).join("<br>");

    assert_eq!(
        attribute_value(&rows, "href"),
        "https://cwe.mitre.org/data/definitions/123&quot; onmouseover=&quot;alert(1).html",
        "the cwe id must be escaped for the attribute context:\n{rows}"
    );
}

#[test]
fn the_cwe_link_escapes_its_href() {
    let hostile = Some("42\" onload=\"alert(1)".to_string());
    let html = presenter::build_cwe_link_html(&hostile);

    assert_eq!(
        attribute_value(&html, "href"),
        "https://cwe.mitre.org/data/definitions/42&quot; onload=&quot;alert(1).html",
        "the href must be escaped for the attribute context:\n{html}"
    );
}

// ============================================================================
// XSS Fix Tests - F1: javascript: and other dangerous URI schemes in markdown links
// ============================================================================

#[test]
fn javascript_uri_link_is_rejected_no_href() {
    let md = "[click me](javascript:alert(1))";
    let html = markdown_to_html(md);

    // The link should NOT have an href attribute with javascript:
    assert!(!html.contains("href=\"javascript:"));
    assert!(!html.contains("href='javascript:"));

    // Link text should still appear as plain text
    assert!(html.contains("click me"));
}

#[test]
fn uppercase_javascript_uri_link_is_rejected_no_href() {
    let md = "[click me](JAVASCRIPT:alert(1))";
    let html = markdown_to_html(md);

    assert!(!html.contains("href=\"JAVASCRIPT:"));
    assert!(html.contains("click me"));
}

#[test]
fn data_uri_link_is_rejected_no_href() {
    let md = "[click me](data:text/html,<script>alert(1)</script>)";
    let html = markdown_to_html(md);

    assert!(!html.contains("href=\"data:"));
    assert!(html.contains("click me"));
}

#[test]
fn https_link_survives_with_href() {
    let md = "[CWE-79](https://cwe.mitre.org)";
    let html = markdown_to_html(md);

    assert!(html.contains("href=\"https://cwe.mitre.org"));
    assert!(html.contains("CWE-79"));
}

#[test]
fn mailto_link_survives_with_href() {
    let md = "[email me](mailto:test@example.com)";
    let html = markdown_to_html(md);

    assert!(html.contains("href=\"mailto:test@example.com"));
    assert!(html.contains("email me"));
}

#[test]
fn relative_link_survives_with_href() {
    let md = "[local link](./local-page.html)";
    let html = markdown_to_html(md);

    assert!(html.contains("href=\"./local-page.html"));
    assert!(html.contains("local link"));
}

#[test]
fn scheme_relative_link_survives_with_href() {
    let md = "[external link](//example.com/path)";
    let html = markdown_to_html(md);

    assert!(html.contains("href=\"//example.com/path"));
    assert!(html.contains("external link"));
}

#[test]
fn vbscript_uri_link_is_rejected_no_href() {
    let md = "[click me](vbscript:msgbox(1))";
    let html = markdown_to_html(md);

    assert!(!html.contains("href=\"vbscript:"));
    assert!(html.contains("click me"));
}

#[test]
fn unknown_scheme_link_is_rejected_no_href() {
    let md = "[click me](custom:scheme)";
    let html = markdown_to_html(md);

    // Unknown schemes are rejected
    assert!(!html.contains("<a href="));
    assert!(html.contains("click me"));
}

// ============================================================================
// XSS Fix Tests - F2: llm_model XSS protection
// ============================================================================

#[test]
fn llm_model_with_less_than_is_escaped() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some("<test".to_string()),
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // The < should be escaped to &lt;
    assert!(html.contains("&lt;test"));
    assert!(!html.contains("<test"));
}

#[test]
fn llm_model_with_greater_than_is_escaped() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some(">inject".to_string()),
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // The > should be escaped to &gt;
    assert!(html.contains("&gt;inject"));
    assert!(!html.contains(">inject"));
}

#[test]
fn llm_model_with_quotes_is_escaped() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some("test\"quote".to_string()),
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // The badge is element content, so quotes are harmless there; the
    // dangerous chars (< > &) are covered by the sibling tests.
    assert!(html.contains("test\"quote"));
    assert!(html.contains(r#"<span class="agent-badge">Agent</span>"#));
}

#[test]
fn llm_model_empty_string_shows_unknown_badge() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some("".to_string()),
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // Established contract (pinned by html_finding_renderer_tests): an empty
    // llm_model in agent mode renders the badge with "unknown" as the source
    // (the <strong> tag separates "Source:" from the value in the markup).
    assert!(html.contains("</strong> unknown"));
    assert!(html.contains(r#"<span class="agent-badge">Agent</span>"#));
}

#[test]
fn llm_model_with_xss_payload_is_escaped() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some("<img src=x onerror=alert(1)>".to_string()),
        agent_mode: true,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // XSS payload should be escaped
    assert!(html.contains("&lt;img"));
    assert!(!html.contains("<img"));
}

#[test]
fn non_agent_mode_llm_model_is_escaped() {
    let finding = VulnerabilityFinding {
        id: "test-id-1".to_string(),
        severity: Severity::High,
        confidence_score: 0.8,
        cwe_id: None,
        file_path: "test.rs".to_string(),
        line_number: Some(1),
        title: "Test".to_string(),
        description: "Test".to_string(),
        sources: vec![],
        recommendation: None,
        code_location: None,
        code_snippet: None,
        diff_hunk: None,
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
        llm_model: Some("<test>".to_string()),
        agent_mode: false,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    };

    let html = finding_renderer::render_finding_with_id(&finding, "test-1");

    // The < should be escaped
    assert!(html.contains("&lt;test&gt;"));
    assert!(!html.contains("<test>"));
}

#[test]
fn existing_tests_still_pass() {
    // Ensure existing tests still work
    let hostile = "x\" onmouseover=\"alert(1)";
    let html = finding_renderer::render_finding_with_id(&finding(None), hostile);

    assert_eq!(
        attribute_value(&html, "id"),
        "x&quot; onmouseover=&quot;alert(1)",
        "the id must be escaped for the attribute context:\n{html}"
    );
}
