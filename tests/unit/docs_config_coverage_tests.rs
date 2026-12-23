//! Documentation coverage: every config.example.toml section must be documented
//! in docs/configuration.md, and every user-facing CLI subcommand must appear
//! in README.md. Keeps docs honest as new sections/subcommands are added.
//!
//! Also pins value contracts the docs have drifted on: phase counts, confidence
//! adjustments, config defaults, the built-in preset set, research-integration
//! counts, and `file.rs:NNN` citations staying inside the referenced file.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn every_example_config_section_is_documented() {
    let example =
        fs::read_to_string(repo_root().join("config.example.toml")).expect("example readable");
    let docs = fs::read_to_string(repo_root().join("docs/configuration.md"))
        .expect("configuration.md readable");

    let mut sections: Vec<String> = example
        .lines()
        .filter_map(|l| {
            let t = l.trim();
            if t.starts_with('#') {
                return None;
            }
            // Handles both [section] and [[array-of-tables]] headers
            let inner = t.trim_start_matches('[').trim_end_matches(']');
            if inner.contains(' ') || inner.is_empty() {
                return None;
            }
            Some(inner.to_string())
        })
        .collect();
    sections.sort();
    sections.dedup();

    assert!(
        !sections.is_empty(),
        "no sections extracted — the TOML parser in this test is broken"
    );

    let mut missing = Vec::new();
    for section in &sections {
        // Dotted sections like [llm.phases.discovery] are documented under
        // their root ([llm] + the LLM phases docs); check the root name.
        let root = section.split('.').next().unwrap_or(section);
        let documented = docs.contains(&format!("[{}]", root))
            || docs.contains(&format!("[[{}]]", root))
            || docs.contains(&format!("`{}`", root));
        if !documented {
            missing.push(section.clone());
        }
    }
    assert!(
        missing.is_empty(),
        "config.example.toml sections missing from docs/configuration.md: {:?}",
        missing
    );
}

#[test]
fn every_cli_subcommand_is_in_readme() {
    let readme = fs::read_to_string(repo_root().join("README.md")).expect("README readable");
    // Keep in sync with the Commands enum in src/main.rs when adding a
    // user-facing subcommand (internal listing helpers excluded).
    let subcommands = [
        "scan", "report", "verify", "resume", "preset", "doctor", "eval", "init",
    ];
    let missing: Vec<&str> = subcommands
        .iter()
        .filter(|c| !readme.contains(&format!("baco {}", c)))
        .copied()
        .collect();
    assert!(
        missing.is_empty(),
        "CLI subcommands missing from README.md: {:?}",
        missing
    );
}

#[test]
fn example_config_parses_and_eval_floor_is_valid() {
    // Guards the newest section: [eval] must parse into the config and its
    // floor must sit inside the valid range.
    let raw =
        fs::read_to_string(repo_root().join("config.example.toml")).expect("example readable");
    let config: baco::config::ScannerConfig =
        toml::from_str(&raw).expect("config.example.toml must deserialize");
    assert!(
        (0.0..=1.0).contains(&config.eval.floor),
        "example [eval] floor out of range: {}",
        config.eval.floor
    );
}

/// Every "N-phase" claim in the user-facing docs must match the pipeline.
///
/// The count drifted once already: after the experimental tier was removed, four
/// places still advertised a 23-phase pipeline. A prose number cannot be
/// generated, so it is checked instead.
#[test]
fn documented_phase_count_matches_the_pipeline() {
    let root = repo_root();
    let total = baco::scanner::phase_spec::PhaseSpec::total();

    let mut files = vec![root.join("README.md"), root.join("CONTRIBUTING.md")];
    let docs = root.join("docs");
    for entry in fs::read_dir(&docs).expect("docs directory must exist") {
        let path = entry.expect("readable docs entry").path();
        if path.extension().is_some_and(|e| e == "md") {
            files.push(path);
        }
    }
    // Source comments carry the same claim: "phase 14 of 23" survived there.
    collect_rust_sources(&root.join("src"), &mut files);

    let mut claims = 0;
    for path in &files {
        let text = fs::read_to_string(path).expect("docs file is readable");
        for (line_no, line) in text.lines().enumerate() {
            for claim in phase_count_claims(line) {
                claims += 1;
                assert_eq!(
                    claim,
                    total,
                    "{}:{} states a {}-phase pipeline, but PhaseSpec::total() is {}",
                    path.display(),
                    line_no + 1,
                    claim,
                    total
                );
            }
        }
    }

    // The walk must actually have found the claims, or this test proves nothing.
    assert!(
        claims >= 3,
        "expected at least 3 phase-count claims in the docs, found {claims}"
    );
}

/// The phase counts a line claims, from `<n>-phase` and `<n> phases`, also with
/// one word in between (`<n> analysis phases`). "parallel" and "sequential" name a
/// subset of the pipeline, so `3 parallel phases` is not a claim about the total.
fn phase_count_claims(line: &str) -> Vec<usize> {
    let mut found = Vec::new();

    for marker in ["-phase", " phases"] {
        for (idx, _) in line.match_indices(marker) {
            let before = &line[..idx];
            let mut number = trailing_digits(before);
            if number.is_empty() {
                // `<n> <word> phases`: step over one word and the space before it
                let word: String = before
                    .chars()
                    .rev()
                    .take_while(|c| c.is_ascii_alphabetic())
                    .collect::<Vec<_>>()
                    .into_iter()
                    .rev()
                    .collect();
                if !word.is_empty() && word != "parallel" && word != "sequential" {
                    let rest = &before[..before.len() - word.len()];
                    if let Some(rest) = rest.strip_suffix(' ') {
                        number = trailing_digits(rest);
                    }
                }
            }
            if let Ok(n) = number.parse::<usize>() {
                found.push(n);
            }
        }
    }

    // "phase 14 of 23" — the number after `of` is the total.
    if line.to_lowercase().contains("phase") {
        for (idx, _) in line.match_indices(" of ") {
            let digits: String = line[idx + 4..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if let Ok(n) = digits.parse::<usize>() {
                found.push(n);
            }
        }
    }

    found
}

/// The digits at the end of `text`, or an empty string.
fn trailing_digits(text: &str) -> String {
    text.chars()
        .rev()
        .take_while(|c| c.is_ascii_digit())
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect()
}

#[test]
fn phase_count_claims_reads_one_word_between_number_and_phases() {
    assert_eq!(phase_count_claims("It runs 23 analysis phases"), vec![23]);
    assert_eq!(phase_count_claims("a 16-phase core"), vec![16]);
    assert_eq!(phase_count_claims("all 16 phases"), vec![16]);
    assert!(phase_count_claims("3 parallel phases").is_empty());
    assert!(phase_count_claims("13 sequential phases").is_empty());
    assert!(phase_count_claims("the scanner phases").is_empty());
}

/// The MSRV in CONTRIBUTING.md must be the `rust-version` in Cargo.toml.
#[test]
fn contributing_msrv_matches_cargo_rust_version() {
    let root = repo_root();
    let cargo = fs::read_to_string(root.join("Cargo.toml")).expect("Cargo.toml readable");
    let manifest: toml::Value = toml::from_str(&cargo).expect("Cargo.toml parses");
    let msrv = manifest["package"]["rust-version"]
        .as_str()
        .expect("Cargo.toml sets package.rust-version");

    let contributing =
        fs::read_to_string(root.join("CONTRIBUTING.md")).expect("CONTRIBUTING.md readable");
    let line = contributing
        .lines()
        .find(|line| line.contains("MSRV"))
        .expect("CONTRIBUTING.md states an MSRV");
    assert!(
        line.contains(&format!("Rust {msrv}+")) && line.contains(&format!("after Rust {msrv}.")),
        "CONTRIBUTING.md MSRV line does not match rust-version {msrv}: {line}"
    );
}

/// Collect every `.rs` file under `dir`, recursively.
fn collect_rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Removed phases and removed config keys must not still be advertised.
///
/// The README described "optional phases" adding rule synthesis, exploit
/// synthesis, threat modeling, auto-patching and PoC compilation long after those
/// phases were deleted from the pipeline, and the docs still promised config keys
/// that no longer exist.
#[test]
fn removed_phases_are_not_advertised_in_the_docs() {
    let root = repo_root();
    let mut docs = Vec::new();
    for entry in fs::read_dir(root.join("docs")).expect("docs directory must exist") {
        let path = entry.expect("readable docs entry").path();
        if path.extension().is_some_and(|e| e == "md") {
            docs.push(path);
        }
    }
    let readme = root.join("README.md");

    // Naming a technique in the research survey is fine; advertising it as a
    // phase of the pipeline is not.
    let removed_config_keys = [
        "rulesynth.enabled",
        "cpg.enabled",
        "exploit.enabled",
        "variant_search",
        "profile = \"core\"",
    ];
    let removed_subsystems = ["joern", "cpg-guided", "cpg-based", "code property graph"];
    let removed_phases = [
        "rule synthesis",
        "exploit synthesis",
        // "threat modeling" was removed here; the ThreatModel phase ships again
        // (src/scanner/phases/other_phases/threat_model.rs), so it is no longer banned.
        "auto-patching",
        "poc compilation",
    ];

    let mut targets = docs.clone();
    targets.push(readme.clone());
    for path in &targets {
        let text = fs::read_to_string(path)
            .expect("docs file is readable")
            .to_lowercase();
        for key in removed_config_keys {
            assert!(
                !text.contains(key),
                "{} still promises the removed config key `{}`",
                path.display(),
                key
            );
        }
    }

    // The research surveys describe papers and their techniques; naming a
    // subsystem there is context, not a claim that BACO ships it.
    let mut operational = vec![readme];
    operational.extend(docs.into_iter().filter(|p| {
        !p.ends_with("research-integration.md")
            && !p.ends_with("llm-vuln-detection-papers-survey.md")
    }));
    for path in &operational {
        let text = fs::read_to_string(path)
            .expect("docs file is readable")
            .to_lowercase();
        for phrase in removed_subsystems {
            assert!(
                !text.contains(phrase),
                "{} still describes the removed CPG/Joern subsystem (`{}`)",
                path.display(),
                phrase
            );
        }
        for phrase in removed_phases {
            assert!(
                !text.contains(phrase),
                "{} still advertises the removed phase `{}`",
                path.display(),
                phrase
            );
        }
    }
}

/// Confidence-adjustment rows in docs/output-interpretation.md must match
/// src/confidence_refinement.rs. Two values were documented swapped (+0.05 and
/// +0.15), one row advertised an adjustment that does not exist ("CVE pattern
/// match +0.1"), and the never-submit penalty was described as additive when it
/// is a ×0.1 multiplier.
///
/// The refinement constants are inline expressions, not named consts, so the
/// authority is asserted by anchored substring instead of parsing; the doc rows
/// are asserted exactly.
#[test]
fn confidence_table_rows_match_refinement() {
    let root = repo_root();
    let docs = fs::read_to_string(root.join("docs/output-interpretation.md"))
        .expect("output-interpretation.md readable");
    let source = fs::read_to_string(root.join("src/confidence_refinement.rs"))
        .expect("confidence_refinement.rs readable");

    let start = docs
        .find("### How Confidence Gets Adjusted")
        .expect("confidence section present");
    let section: Vec<&str> = docs[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with('#'))
        .collect();

    let mut rows: Vec<(String, String)> = Vec::new();
    let mut in_table = false;
    for line in &section {
        if line.contains("| Factor |") {
            in_table = true;
            continue;
        }
        if !in_table {
            continue;
        }
        if !line.starts_with('|') {
            break;
        }
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() >= 3 && (cells[1].contains("---") || cells[1].is_empty()) {
            continue;
        }
        if cells.len() >= 3 {
            rows.push((cells[1].to_string(), cells[2].to_string()));
        }
    }
    assert!(
        rows.len() >= 5,
        "confidence table rows not parsed (found {}) — the parser is broken",
        rows.len()
    );

    let expected = [
        ("High/Critical severity", "+0.05"),
        ("LLM verification confirmed", "+0.15"),
        ("Multi-source confirmation", "+0.1"),
        ("False-positive pattern detected", "-0.2"),
    ];
    for (needle, delta) in expected {
        let row = rows
            .iter()
            .find(|(factor, _)| factor.contains(needle))
            .unwrap_or_else(|| panic!("confidence table row for `{needle}` missing"));
        assert_eq!(
            row.1, delta,
            "confidence row `{needle}` documents `{}`, but confidence_refinement.rs applies {delta}",
            row.1
        );
        // Anchored authority check: `(... + 0.05)` with the closing paren, so
        // `+ 0.1` cannot be satisfied by `+ 0.15`.
        let op = if delta.starts_with('-') { "- " } else { "+ " };
        let magnitude = delta.trim_start_matches(['+', '-']);
        let anchor = format!("refined_score {op}{magnitude})");
        assert!(
            source.contains(&anchor),
            "confidence_refinement.rs no longer contains `{anchor}` — the authority moved, update this test and the docs table"
        );
    }

    let never_submit = rows
        .iter()
        .find(|(factor, _)| factor.contains("Never-submit"))
        .expect("confidence table documents the never-submit penalty");
    assert!(
        never_submit.1.contains("0.1")
            && (never_submit.1.contains('×') || never_submit.1.contains("multiplier")),
        "never-submit penalty must be documented as a ×0.1 multiplier, found `{}`",
        never_submit.1
    );
    assert!(
        source.contains("refined_score * never_submit_multiplier"),
        "confidence_refinement.rs no longer multiplies by never_submit_multiplier — update this test"
    );

    assert!(
        !rows.iter().any(|(factor, _)| factor.contains("CVE")),
        "confidence table documents a CVE-pattern adjustment that does not exist in confidence_refinement.rs"
    );
}

/// Config defaults documented in docs/configuration.md must match the code:
/// the docs once claimed temperature 0.0 (actual 0.5) and
/// citation-verification default false (actual true).
#[test]
fn documented_config_defaults_match_code() {
    let root = repo_root();
    let docs =
        fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md readable");

    let temp_default = baco::config::default_llm_temperature();
    let temp_line = docs
        .lines()
        .find(|l| l.contains("Default temperature"))
        .expect("configuration.md documents the default temperature");
    assert!(
        temp_line.contains(&format!("{temp_default}")),
        "documented default temperature must be {temp_default} (default_llm_temperature): {temp_line}"
    );

    let expected_enabled = baco::config::CitationVerificationConfig::default().enabled;
    let start = docs
        .find("### Citation Verification Gate")
        .expect("citation verification section present");
    let section: Vec<&str> = docs[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("### "))
        .collect();
    let enabled_line = section
        .iter()
        .find(|l| l.contains("`enabled`") && l.contains("| bool |"))
        .expect("citation verification table documents `enabled`");
    let cells: Vec<&str> = enabled_line.split('|').map(str::trim).collect();
    assert!(
        cells.len() >= 4,
        "citation verification table row shape changed: {enabled_line}"
    );
    assert_eq!(
        cells[3],
        format!("`{expected_enabled}`"),
        "[citation_verification] enabled documented as `{}`, but CitationVerificationConfig::default() is {expected_enabled}",
        cells[3]
    );
}

/// The Built-in Presets table in docs/configuration.md must list exactly
/// BUILTIN_PRESETS: the `php` preset was dropped from the table while staying
/// registered and shipped on disk.
#[test]
fn builtin_presets_table_matches_builtin_presets() {
    let root = repo_root();
    let docs =
        fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md readable");

    let start = docs
        .find("### Built-in Presets")
        .expect("built-in presets section present");
    let section: Vec<&str> = docs[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("### "))
        .collect();
    let documented: HashSet<&str> = section
        .iter()
        .filter(|l| l.starts_with("| `"))
        .filter_map(|l| l.split('`').nth(1))
        .collect();

    assert!(
        !documented.is_empty(),
        "preset table rows not parsed — the parser is broken"
    );

    let builtin: HashSet<&str> = baco::preset::BUILTIN_PRESETS.iter().copied().collect();
    let missing: Vec<_> = builtin.difference(&documented).collect();
    let extra: Vec<_> = documented.difference(&builtin).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "preset table drift against BUILTIN_PRESETS: missing {missing:?}, documenting non-existent {extra:?}"
    );
}

/// `file.rs:NNN` citations in docs/configuration.md must point inside the
/// referenced file, so a citation cannot silently rot past the end of the file
/// after upstream edits.
#[test]
fn source_line_citations_stay_in_bounds() {
    let root = repo_root();
    let docs =
        fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md readable");

    let stop = |c: char| c.is_whitespace() || matches!(c, '`' | '(' | ')' | '[' | ']' | ',' | '"');

    let mut checked = 0;
    for (line_no, line) in docs.lines().enumerate() {
        for (idx, _) in line.match_indices(".rs:") {
            let before = &line[..idx + 3];
            let path: String = before
                .chars()
                .rev()
                .take_while(|c| !stop(*c))
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if !path.contains('/') {
                continue;
            }
            let rest = &line[idx + 4..];
            let digits = |s: &str| -> (usize, usize, usize) {
                let start_len = s.chars().take_while(|c| c.is_ascii_digit()).count();
                let start: usize = s[..start_len].parse().unwrap_or(0);
                let mut consumed = start_len;
                let end = if s[start_len..].starts_with('-') {
                    let tail = &s[start_len + 1..];
                    let end_len = tail.chars().take_while(|c| c.is_ascii_digit()).count();
                    consumed += 1 + end_len;
                    tail[..end_len].parse().unwrap_or(0)
                } else {
                    start
                };
                (start, end, consumed)
            };
            let (start_line, end_line, _) = digits(rest);
            let source = fs::read_to_string(root.join(&path)).unwrap_or_else(|e| {
                panic!(
                    "{}:{} cites `{path}`: {e}",
                    "docs/configuration.md",
                    line_no + 1
                )
            });
            let total = source.lines().count();
            assert!(
                start_line >= 1 && start_line <= total && end_line <= total,
                "{}:{} cites {}:{}-{} but the file has {} lines",
                "docs/configuration.md",
                line_no + 1,
                path,
                start_line,
                end_line,
                total
            );
            checked += 1;
        }
    }
    assert!(
        checked >= 3,
        "expected at least 3 line citations in configuration.md, checked {checked} — the parser is broken"
    );
}

/// README.md research-integration claims must equal the rows in the
/// integration table: the README advertised 19 while the table held 20.
#[test]
fn readme_research_count_matches_integration_table() {
    let root = repo_root();
    let readme = fs::read_to_string(root.join("README.md")).expect("README readable");
    let integration = fs::read_to_string(root.join("docs/research-integration.md"))
        .expect("research-integration.md readable");

    let mut rows = 0usize;
    let mut lines = integration.lines().peekable();
    while let Some(line) = lines.next() {
        if line.contains("| Paper") {
            lines.next(); // separator row
            for body in lines {
                if body.starts_with('|') {
                    rows += 1;
                } else {
                    break;
                }
            }
            break;
        }
    }
    assert!(
        rows > 0,
        "integration table rows not parsed — the parser is broken"
    );

    let phrases = [
        "research integrations",
        "research techniques",
        "integrated papers",
    ];
    let mut claims = 0;
    for (line_no, line) in readme.lines().enumerate() {
        for phrase in phrases {
            let Some(idx) = line.find(phrase) else {
                continue;
            };
            let before = &line[..idx];
            let digits: String = before
                .chars()
                .rev()
                .skip_while(|c| *c == ' ')
                .take_while(|c| c.is_ascii_digit())
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect();
            if digits.is_empty() {
                continue;
            }
            let claimed: usize = digits.parse().expect("digits parse");
            claims += 1;
            assert_eq!(
                claimed,
                rows,
                "README.md:{} claims {} research integrations but the table has {rows} rows",
                line_no + 1,
                claimed
            );
        }
    }
    assert!(
        claims >= 3,
        "expected at least 3 research-count claims in README.md, found {claims} — the parser is broken"
    );
}

/// The citation-verification docs must describe actual behavior: confidence
/// untouched, note added on failure. The docs once claimed "confidence halved"
/// while the code leaves confidence alone.
#[test]
fn citation_verification_documented_accurately() {
    let root = repo_root();
    let docs =
        fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md readable");
    let source = fs::read_to_string(root.join("src/citation_verification.rs"))
        .expect("citation_verification.rs readable");

    let start = docs
        .find("### Citation Verification Gate")
        .expect("citation verification section present");
    let section: Vec<&str> = docs[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("### "))
        .collect();
    let section = section.join("\n");

    assert!(
        !section.contains("halved"),
        "docs must not claim confidence is halved on citation failure"
    );
    assert!(
        section.contains("left untouched"),
        "docs must state confidence is left untouched on citation failure"
    );
    assert!(
        section.contains("note added"),
        "docs must state a note is added on citation failure"
    );
    assert!(
        source.contains("Confidence is deliberately left alone"),
        "citation_verification.rs authority comment drifted — update this test and the docs"
    );
}

/// Phantom config sections and dead links must not come back: the docs once
/// documented an `[agent_scaffold]` section that no ScannerConfig field backs,
/// and linked to a non-existent docs/argus-analysis.md twice.
#[test]
fn no_phantom_sections_or_dead_links() {
    let root = repo_root();
    let config_src =
        fs::read_to_string(root.join("src/config/mod.rs")).expect("config/mod.rs readable");
    let docs =
        fs::read_to_string(root.join("docs/configuration.md")).expect("configuration.md readable");

    assert!(
        !config_src.contains("agent_scaffold"),
        "`agent_scaffold` must not exist in ScannerConfig — if it is added intentionally, document it and update this test"
    );
    assert!(
        !docs.contains("[agent_scaffold]"),
        "docs/configuration.md must not document the non-existent [agent_scaffold] section"
    );
    assert!(
        !docs.contains("argus-analysis.md"),
        "docs/configuration.md must not link to the non-existent argus-analysis.md"
    );
    assert!(
        docs.contains("[citation_verification]"),
        "real sections stay documented — the parser above depends on this section"
    );
}

/// CONTRIBUTING.md and README.md must not carry stale survey counts:
/// CONTRIBUTING once claimed 31 papers while the survey holds 36.
#[test]
fn paper_counts_match_survey() {
    let root = repo_root();
    let survey = fs::read_to_string(root.join("docs/llm-vuln-detection-papers-survey.md"))
        .expect("papers survey readable");
    let contributing =
        fs::read_to_string(root.join("CONTRIBUTING.md")).expect("CONTRIBUTING.md readable");

    assert!(
        survey.contains("36 papers") || survey.contains("36-paper"),
        "papers survey header drifted — update this test and CONTRIBUTING.md"
    );
    assert!(
        contributing.contains("36 academic papers"),
        "CONTRIBUTING.md must cite the 36-paper survey"
    );
    assert!(
        !contributing.contains("31 academic papers"),
        "CONTRIBUTING.md still claims 31 academic papers"
    );
}
