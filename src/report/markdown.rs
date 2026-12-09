//! Markdown report generation for BACO security findings.
//!
//! This module generates diffable markdown summaries suitable for CI/PR contexts,
//! with severity-grouped tables and verification-tier breakdowns.

use crate::evidence::{VerificationTier, classify_finding};
use crate::findings::{Severity, VulnerabilityFinding};
use crate::report::presenter;
use chrono::Utc;

/// Generate a markdown-formatted security report.
///
/// The report includes:
/// - H1 title with scan metadata
/// - Executive summary table (counts by severity × verification tier)
/// - Findings grouped by severity (Critical→Low)
/// - Unverified findings appendix (when evidence tiers present)
/// - Footer with tool version
pub fn generate_markdown_report(findings: &[VulnerabilityFinding], project_name: &str) -> String {
    let scan_date = Utc::now().format("%Y-%m-%d %H:%M:%S UTC");
    let version = env!("CARGO_PKG_VERSION");

    let mut md = String::new();

    // H1 Title
    md.push_str("# 🔒 BACO Security Vulnerability Report\n\n");
    md.push_str(&format!(
        "**Project:** {} | **Scan Date:** {} | **Total Findings:** {}\n\n",
        project_name,
        scan_date,
        findings.len()
    ));

    // Executive Summary Table
    md.push_str("## Executive Summary\n\n");
    md.push_str("| Severity | Verified | Supported | Proven | Unverified | Total |\n");
    md.push_str("|----------|----------|-----------|--------|------------|-------|\n");

    let mut severity_rows = Vec::new();
    for &severity in &[
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ] {
        let verified = findings
            .iter()
            .filter(|f| {
                f.severity == severity
                    && matches!(
                        classify_finding(&f.evidence, f.confidence_score),
                        VerificationTier::Verified
                    )
            })
            .count();
        let supported = findings
            .iter()
            .filter(|f| {
                f.severity == severity
                    && matches!(
                        classify_finding(&f.evidence, f.confidence_score),
                        VerificationTier::Supported
                    )
            })
            .count();
        let proven = findings
            .iter()
            .filter(|f| {
                f.severity == severity
                    && matches!(
                        classify_finding(&f.evidence, f.confidence_score),
                        VerificationTier::Proven
                    )
            })
            .count();
        let unverified = findings
            .iter()
            .filter(|f| {
                f.severity == severity
                    && matches!(
                        classify_finding(&f.evidence, f.confidence_score),
                        VerificationTier::Unverified
                    )
            })
            .count();
        let total = verified + supported + proven + unverified;

        severity_rows.push(format!(
            "| **{:?}** | {} | {} | {} | {} | {} |",
            severity, verified, supported, proven, unverified, total
        ));
    }
    md.push_str(&severity_rows.join("\n"));
    md.push_str("\n\n");

    // Overall totals
    let total_verified = findings
        .iter()
        .filter(|f| {
            matches!(
                classify_finding(&f.evidence, f.confidence_score),
                VerificationTier::Verified
            )
        })
        .count();
    let total_supported = findings
        .iter()
        .filter(|f| {
            matches!(
                classify_finding(&f.evidence, f.confidence_score),
                VerificationTier::Supported
            )
        })
        .count();
    let total_proven = findings
        .iter()
        .filter(|f| {
            matches!(
                classify_finding(&f.evidence, f.confidence_score),
                VerificationTier::Proven
            )
        })
        .count();
    let total_unverified = findings
        .iter()
        .filter(|f| {
            matches!(
                classify_finding(&f.evidence, f.confidence_score),
                VerificationTier::Unverified
            )
        })
        .count();

    md.push_str(&format!(
        "**Totals:** {} verified | {} supported | {} proven | {} unverified\n\n",
        total_verified, total_supported, total_proven, total_unverified
    ));

    // Group findings by severity
    let mut findings_by_severity: std::collections::BTreeMap<Severity, Vec<&VulnerabilityFinding>> =
        std::collections::BTreeMap::new();
    for finding in findings {
        findings_by_severity
            .entry(finding.severity)
            .or_default()
            .push(finding);
    }

    // Output sections in order: Critical, High, Medium, Low, Info
    let severity_order = [
        Severity::Critical,
        Severity::High,
        Severity::Medium,
        Severity::Low,
        Severity::Info,
    ];

    let mut has_findings = false;
    for &severity in &severity_order {
        if let Some(sev_findings) = findings_by_severity.get(&severity) {
            if sev_findings.is_empty() {
                continue;
            }
            has_findings = true;

            md.push_str(&format!(
                "## {:?} Findings ({})\n\n",
                severity,
                sev_findings.len()
            ));

            for finding in sev_findings {
                md.push_str(&render_finding(finding));
                md.push('\n');
            }
        }
    }

    if !has_findings {
        md.push_str("## No Findings\n\n");
        md.push_str("No security issues detected.\n\n");
    }

    // Unverified findings appendix
    let unverified_findings: Vec<&VulnerabilityFinding> = findings
        .iter()
        .filter(|f| {
            matches!(
                classify_finding(&f.evidence, f.confidence_score),
                VerificationTier::Unverified
            )
        })
        .collect();

    if !unverified_findings.is_empty() {
        md.push_str("## Appendix: Unverified Findings\n\n");
        md.push_str(
            "The following findings lack sufficient evidence for inclusion in the main report.\n\n",
        );

        for finding in &unverified_findings {
            md.push_str(&render_finding(finding));
            md.push('\n');
        }
    }

    // Footer
    md.push_str(&format!(
        "---\n\n*Generated by BACO Security Scanner v{}*",
        version
    ));

    md
}

/// Render a single finding to markdown.
fn render_finding(finding: &VulnerabilityFinding) -> String {
    let mut md = String::new();

    // Title with CWE
    let cwe_str = finding
        .cwe_id
        .as_ref()
        .map(|cwe| format!(" ({})", cwe))
        .unwrap_or_default();
    md.push_str(&format!(
        "### [{}] {}{}\n\n",
        finding.severity, finding.title, cwe_str
    ));

    // Location
    md.push_str(&format!(
        "**Location:** {}\n\n",
        presenter::format_location_markdown(&finding.file_path, finding.line_number)
    ));

    // Description
    md.push_str(&format!("**Description:** {}\n\n", finding.description));

    // Confidence score
    md.push_str(&format!(
        "**Confidence:** {:.1}%\n\n",
        finding.confidence_score * 100.0
    ));

    // Evidence tier
    let tier = classify_finding(&finding.evidence, finding.confidence_score);
    md.push_str(&format!("**Evidence Tier:** {:?}\n\n", tier));

    // Code snippet and diff hunk if present
    let code_presenter = presenter::CodeSnippetPresenter::new(finding);
    md.push_str(&code_presenter.render_markdown(&finding.file_path));

    // Recommendation
    let rec_presenter = presenter::RecommendationPresenter::new(finding);
    md.push_str(&rec_presenter.render_markdown());

    // Mitigation code if present
    let code_section = presenter::CodeSectionPresenter::new(finding);
    md.push_str(&code_section.render_markdown());

    // Sources
    if !finding.sources.is_empty() {
        md.push_str(&format!("**Sources:** {}\n\n", finding.sources.join(", ")));
    }

    md
}
