use crate::findings::VulnerabilityFinding;
use std::path::Path;

/// A suppression entry from the TOML file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct SuppressionEntry {
    pub file_path: String,
    pub cwe_id: String,
    #[serde(default)]
    pub line: Option<u64>,
    pub reason: String,
}

/// Load suppression entries from a TOML file.
///
/// The file must have a `[[suppression]]` array. Every error message names
/// the path and the entry index. Entries missing `file_path`, `cwe_id` or
/// `reason` are rejected.
pub fn load(path: &Path) -> Result<Vec<SuppressionEntry>, String> {
    let content = std::fs::read_to_string(path).map_err(|e| {
        format!(
            "Failed to read suppressions file at {}: {}",
            path.display(),
            e
        )
    })?;

    #[derive(serde::Deserialize)]
    struct RawEntry {
        file_path: Option<String>,
        cwe_id: Option<String>,
        #[serde(default)]
        line: Option<u64>,
        reason: Option<String>,
    }

    #[derive(serde::Deserialize)]
    struct RawDoc {
        suppression: Vec<RawEntry>,
    }

    let doc: RawDoc = toml::from_str(&content).map_err(|e| {
        format!(
            "Failed to parse suppressions file at {}: {}",
            path.display(),
            e
        )
    })?;

    // Convert and validate entries: must have file_path, cwe_id, reason
    let mut entries = Vec::new();
    for (idx, raw) in doc.suppression.into_iter().enumerate() {
        let file_path = raw.file_path.ok_or_else(|| {
            format!(
                "Suppression entry {} at {}: missing file_path",
                idx,
                path.display()
            )
        })?;
        let cwe_id = raw.cwe_id.ok_or_else(|| {
            format!(
                "Suppression entry {} at {}: missing cwe_id",
                idx,
                path.display()
            )
        })?;
        let reason = raw.reason.ok_or_else(|| {
            format!(
                "Suppression entry {} at {}: missing reason",
                idx,
                path.display()
            )
        })?;

        if file_path.is_empty() {
            return Err(format!(
                "Suppression entry {} at {}: file_path is empty",
                idx,
                path.display()
            ));
        }
        if cwe_id.is_empty() {
            return Err(format!(
                "Suppression entry {} at {}: cwe_id is empty",
                idx,
                path.display()
            ));
        }
        if reason.is_empty() {
            return Err(format!(
                "Suppression entry {} at {}: reason is empty",
                idx,
                path.display()
            ));
        }

        entries.push(SuppressionEntry {
            file_path,
            cwe_id,
            line: raw.line,
            reason,
        });
    }

    Ok(entries)
}

/// Suffix match on whole path components.
fn path_suffix_matches(path: &str, suffix: &str) -> bool {
    match path.strip_suffix(suffix) {
        Some(rest) => {
            rest.is_empty() || suffix.starts_with(['/', '\\']) || rest.ends_with(['/', '\\'])
        }
        None => false,
    }
}

/// Prefix match that does not split a CWE number.
fn cwe_prefix_matches(cwe: &str, prefix: &str) -> bool {
    match cwe.strip_prefix(prefix) {
        Some(rest) => {
            !(prefix.ends_with(|c: char| c.is_ascii_digit())
                && rest.starts_with(|c: char| c.is_ascii_digit()))
        }
        None => false,
    }
}

/// Check if a suppression entry matches a finding.
///
/// Returns true when:
/// - finding.file_path ends with entry.file_path, starting at a path component
///   (`db.rs` matches `src/db.rs`, not `src/mydb.rs`)
/// - finding.cwe_id starts with entry.cwe_id, without cutting a number short
///   (`CWE-79` matches `CWE-79: XSS`, not `CWE-798`)
/// - entry.line is None, OR finding.line_number is Some(l) with (l as i64 - entry.line as i64).abs() <= 5
///
/// A finding with line_number None never matches a line-constrained entry.
pub fn matches(entry: &SuppressionEntry, finding: &VulnerabilityFinding) -> bool {
    if !path_suffix_matches(&finding.file_path, &entry.file_path) {
        return false;
    }

    let finding_cwe = finding.cwe_id.as_deref().unwrap_or("");
    if !cwe_prefix_matches(finding_cwe, &entry.cwe_id) {
        return false;
    }

    // Line tolerance check
    match entry.line {
        Some(entry_line) => {
            // Entry has a line constraint; finding must have a line too
            match finding.line_number {
                Some(finding_line) => {
                    let diff = (finding_line as i64 - entry_line as i64).abs();
                    diff <= 5
                }
                None => {
                    // Finding has no line; cannot match a line-constrained entry
                    false
                }
            }
        }
        None => {
            // Entry has no line constraint; matches regardless of finding's line
            true
        }
    }
}

/// Apply suppressions to a list of findings.
///
/// Partitions findings into kept and suppressed. Returns (kept, suppressed_count).
/// Logs each suppressed finding at info level with file:line, cwe and its reason,
/// plus one summary line.
pub fn apply(
    findings: Vec<VulnerabilityFinding>,
    entries: &[SuppressionEntry],
) -> (Vec<VulnerabilityFinding>, usize) {
    let mut kept = Vec::new();
    let mut suppressed_count = 0;

    for finding in findings {
        let mut is_suppressed = false;
        for entry in entries {
            if matches(entry, &finding) {
                is_suppressed = true;
                let line_str = finding
                    .line_number
                    .map(|l| l.to_string())
                    .unwrap_or_else(|| "N/A".to_string());
                let cwe_str = finding.cwe_id.as_deref().unwrap_or("N/A");
                tracing::info!(
                    "Suppressed finding: {}:{} CWE={}: {}",
                    finding.file_path,
                    line_str,
                    cwe_str,
                    entry.reason
                );
                break;
            }
        }

        if is_suppressed {
            suppressed_count += 1;
        } else {
            kept.push(finding);
        }
    }

    if suppressed_count > 0 {
        tracing::info!(
            "{} finding(s) suppressed by {} entries",
            suppressed_count,
            entries.len()
        );
    }

    (kept, suppressed_count)
}
