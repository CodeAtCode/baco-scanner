use crate::agent;
use crate::checkpoint::ScanPhase;
use crate::cve_bootstrap::CveBootstrapper;
use crate::error::ScanResult;
use crate::findings::VulnerabilityFinding;
use crate::llm;
use crate::org_context;
use crate::prompt::engine::PromptEngine;
use crate::prompt::templates::cwe_to_hunt_domain;
use crate::scanner::phases::PhaseConfig;
use crate::scanner::progress::progress_position;
use std::collections::HashMap;
use std::sync::Arc;

/// Build stable prefix for discovery prompt (byte-stable across findings in same phase)
/// Returns the prefix that should be cached by LLM providers.
/// This is a base prefix without hunt domain guidance; domains are added per-finding.
pub fn build_stable_discovery_prefix(_findings: &[VulnerabilityFinding]) -> String {
    String::from(
        "You are a security vulnerability analyzer. Output valid JSON only.\n\n\
         Enrich the following security findings with descriptions and recommendations.\n\
         Return JSON with format:\n\
         {\n\
           \"description\": \"Detailed explanation of the vulnerability\",\n\
           \"fix_code\": \"The secure version of the code or fix suggestion\"\n\
         }\n\n",
    )
}

fn hunt_module_block(domain: &str, prompt: &str) -> String {
    format!(
        "\n\n=== HUNT MODULE: {} ===\n{}\n=== END HUNT MODULE ===\n\n",
        domain, prompt
    )
}

/// Select the hunt-module guidance for one finding: the CWE-routed domain's prompt
/// first, falling back to the language-selected domains when the finding has no
/// routed CWE or the routed domain has no prompt. Returns None when no module text
/// applies — the discovery prompt then stays without hunt guidance.
pub fn select_hunt_context_for_finding(
    finding: &VulnerabilityFinding,
    hunt_prompts: &HashMap<String, String>,
    languages: &[String],
) -> Option<String> {
    if hunt_prompts.is_empty() {
        return None;
    }

    let mut contexts: Vec<String> = Vec::new();

    if let Some(cwe) = &finding.cwe_id {
        if let Some(domain) = cwe_to_hunt_domain(cwe) {
            if let Some(prompt) = hunt_prompts.get(domain) {
                contexts.push(hunt_module_block(domain, prompt));
            }
        }
    }

    if contexts.is_empty() {
        for domain in PromptEngine::select_hunt_domains(languages) {
            if let Some(prompt) = hunt_prompts.get(&domain) {
                contexts.push(hunt_module_block(&domain, prompt));
            }
        }
    }

    if contexts.is_empty() {
        None
    } else {
        Some(contexts.join(""))
    }
}

/// Build volatile tail for discovery prompt (finding-specific content)
pub fn build_volatile_discovery_tail(finding: &VulnerabilityFinding) -> String {
    format!(
        r#"Vulnerability: {}
Location: {}:{}
Current description: {}

Respond with ONLY JSON:
{{
  "description": "Enriched description",
  "fix_code": "The secure version of the code"
}}"#,
        finding.title,
        finding.file_path,
        finding.line_number.unwrap_or(0),
        finding.description
    )
}

/// Run LLM discovery phase.
pub async fn run_llm_discovery(
    scanner: &crate::scanner::Scanner,
    cfg: PhaseConfig<'_>,
) -> ScanResult<(Vec<VulnerabilityFinding>, Vec<String>)> {
    let PhaseConfig {
        phase: _,
        findings,
        pb,
        analyzed_files,
        metrics_tracker: _,
        target_path,
        config,
        project_stack: _,
    } = cfg;

    tracing::info!("Running LLM discovery phase...");
    let base = pb.position();
    let phase_num = crate::scanner::pipeline::orchestrator::phase_index(&ScanPhase::LlmDiscovery);
    let total = crate::scanner::pipeline::orchestrator::total_phases();
    pb.set_message(format!(
        "Phase {}/{}: LLM discovery (enriching vulnerability descriptions with AI context)...",
        phase_num, total
    ));

    // Step 1: Detect project stack and fetch CVEs for threat intelligence
    pb.set_message(format!(
        "Phase {}/{}: Detecting project stack and fetching CVE data...",
        phase_num, total
    ));
    let target_path_str = target_path.to_string_lossy().to_string();
    let bootstrapper = CveBootstrapper::new(target_path_str.clone());

    // Detect project stack (languages, frameworks, dependencies)
    let stack = match bootstrapper.detect_project_stack() {
        Ok(s) => {
            tracing::info!(
                "Detected project stack: {:?} languages, {:?} frameworks, {} dependencies",
                s.languages,
                s.frameworks,
                s.dependencies.len()
            );
            s
        }
        Err(e) => {
            tracing::warn!(
                "Failed to detect project stack: {}, continuing without CVE enrichment",
                e
            );
            crate::scanner_types::project::ProjectStack::default()
        }
    };

    // Fetch relevant CVEs asynchronously (CISA KEV + NVD)
    let cve_client = crate::cve_client::CveClient::new();
    let mut cve_entries = Vec::new();

    // Fetch KEV catalog (higher priority - known exploited vulnerabilities)
    match cve_client.fetch_kev_catalog().await {
        Ok(kev_cves) => {
            tracing::info!("Fetched {} CVEs from CISA KEV catalog", kev_cves.len());
            cve_entries.extend(kev_cves);
        }
        Err(e) => {
            tracing::warn!("Failed to fetch KEV catalog: {}", e);
        }
    }

    // Fetch NVD CVEs for detected dependencies
    for dep in &stack.dependencies {
        let parts: Vec<&str> = dep.name.split('/').collect();
        let (vendor, product) = if parts.len() >= 2 {
            (parts[0].to_string(), parts[1].to_string())
        } else {
            let name = dep.name.split('-').next().unwrap_or(&dep.name).to_string();
            (name.clone(), dep.name.clone())
        };

        match cve_client.fetch_nvd_cves(&vendor, &product).await {
            Ok(nvd_cves) => {
                cve_entries.extend(nvd_cves);
            }
            Err(e) => {
                tracing::debug!("Failed to fetch NVD CVEs for {}: {}", dep.name, e);
            }
        }
        // Small delay to avoid rate limiting
        tokio::time::sleep(tokio::time::Duration::from_millis(100)).await;
    }

    // Deduplicate CVE entries (KEV takes priority)
    let kev_entries: Vec<_> = cve_entries
        .iter()
        .filter(|c| c.source == crate::scanner_types::cve::CveSource::KEV)
        .cloned()
        .collect();
    let nvd_entries: Vec<_> = cve_entries
        .iter()
        .filter(|c| c.source != crate::scanner_types::cve::CveSource::KEV)
        .cloned()
        .collect();
    cve_entries = crate::cve_client::CveClient::dedup_cve_entries(kev_entries, nvd_entries);

    tracing::info!(
        "Total unique CVEs after deduplication: {}",
        cve_entries.len()
    );

    // Store CVE entries in scanner state for checkpointing
    // Note: This requires access to scanner state, caller should handle this

    // Step 2: Continue with LLM discovery/enrichment
    let (needs_discovery, already_described) = partition_for_discovery(findings.clone());
    let already_described_count = already_described.len();

    let enriched_findings = if let Some(_api_key) = &config.llm.phases.discovery.api_key {
        tracing::debug!("API key configured, running discovery");

        tracing::info!(
            "Skipping {} findings as already-described; {} findings need discovery",
            already_described_count,
            needs_discovery.len()
        );

        // Enable steady tick for progress bar timer
        pb.enable_steady_tick(std::time::Duration::from_millis(100));

        let client = match crate::llm::create_llm_client_with_metrics(scanner, "discovery") {
            Some(client) => client,
            None => {
                tracing::warn!(
                    "Discovery skipped: LLM client unavailable (incomplete llm.phases.discovery config)"
                );
                pb.set_position(base + 100);
                return Ok((findings, analyzed_files.to_vec()));
            }
        };

        // Build prior runs skip list if enabled
        let prior_skip_list = if config.prior_runs.enabled {
            let prior_findings = crate::run_store::load_prior_runs(
                std::path::Path::new(&config.output.dir),
                config.prior_runs.max_runs,
            );
            let prior_knowledge = crate::run_store::build_prior_knowledge(&prior_findings);

            if prior_knowledge.skip_keys.is_empty() {
                None
            } else {
                // Cap at 50 entries
                let mut skip_entries: Vec<String> = prior_knowledge
                    .skip_keys
                    .iter()
                    .zip(prior_findings.iter())
                    .take(50)
                    .map(|(key, f)| format!("- {} at {}", key, f.file_path))
                    .collect();

                if prior_knowledge.skip_keys.len() > 50 {
                    let more = prior_knowledge.skip_keys.len() - 50;
                    skip_entries.push(format!("+ {} more", more));
                }

                Some(format!(
                    "KNOWN FINDINGS FROM PRIOR RUNS (do not re-report these; seek NEW distinct issues):\n{}",
                    skip_entries.join("\n")
                ))
            }
        } else {
            None
        };

        // Enrich findings that need discovery
        let total_findings = needs_discovery.len();
        let use_agent_mode = config.agent.enabled;

        let mut enriched_findings = Vec::with_capacity(total_findings);

        // Build hunt prompts once for all findings
        let hunt_prompts = if config.scanner.performance.enable_hunt_prompts {
            let engine = PromptEngine::new();
            let mut prompts: HashMap<String, String> = HashMap::new();
            for (domain, prompt) in &engine.hunt_prompts {
                if !prompt.is_empty() {
                    prompts.insert(domain.clone(), prompt.clone());
                }
            }
            prompts
        } else {
            HashMap::new()
        };

        for (i, mut finding) in needs_discovery.into_iter().enumerate() {
            pb.set_position(progress_position(base, i, total_findings));
            pb.set_message(format!(
                "Phase {}/{}: Enriching findings [{}/{}] - {}",
                phase_num,
                total,
                i + 1,
                total_findings,
                finding.title
            ));

            if use_agent_mode {
                let progress_cb = Arc::new(move |msg: String| {
                    tracing::debug!("Agent: {}", msg);
                });
                let agent_session = agent::AgentSession::new(
                    client.clone(),
                    &config.agent,
                    target_path,
                    progress_cb,
                );

                match agent_session.analyze_file(&finding.file_path).await {
                    Ok(agent_finding) => {
                        let converted: crate::findings::VulnerabilityFinding =
                            agent_finding.into_finding();
                        finding.description = converted.description;
                        finding.severity = merge_agent_severity(
                            finding.severity,
                            converted.severity,
                            &finding.title,
                        );
                        finding.cwe_id = converted.cwe_id.or(finding.cwe_id.clone());
                        finding.line_number = converted.line_number.or(finding.line_number);
                        finding.diff_hunk = converted.diff_hunk.or(finding.diff_hunk.clone());
                        // The agent's line arrives from the same model that
                        // estimated it before, so re-anchor it against the AST
                        // rather than letting it replace a corrected one.
                        if let Ok(source) = std::fs::read_to_string(&finding.file_path) {
                            let language = std::path::Path::new(&finding.file_path)
                                .extension()
                                .and_then(|e| e.to_str())
                                .and_then(crate::indexer::language_for_extension);
                            crate::llm_analysis::anchor_against_ast(
                                std::slice::from_mut(&mut finding),
                                &source,
                                language,
                            );
                        }
                        if finding.agent_evidence_path.is_none() {
                            finding.agent_evidence_path = converted.agent_evidence_path;
                        }
                        finding.add_evidence(
                            crate::evidence::EvidenceSource::LlmAnalysis("discovery".into()),
                            0.6,
                            "LLM discovery refined this finding".into(),
                        );
                    }
                    Err(e) => {
                        // Silently skip expected errors (placeholder paths, missing files)
                        if !e.starts_with("PLACEHOLDER_PATH:") && !e.starts_with("FILE_NOT_FOUND:")
                        {
                            tracing::warn!(
                                "Agent analysis failed for {}: {}",
                                finding.file_path,
                                e
                            );
                        }
                    }
                }
            } else {
                // Build stable prefix + volatile tail for prompt caching
                // Per-finding hunt guidance: CWE-routed domain first, language fallback
                let hunt_context = select_hunt_context_for_finding(
                    &finding,
                    &hunt_prompts,
                    &config.project.languages,
                );

                let stable_prefix = build_stable_discovery_prefix(std::slice::from_ref(&finding));
                let volatile_tail = build_volatile_discovery_tail(&finding);

                let mut user_prompt = format!("{}{}", stable_prefix, volatile_tail);

                // Append per-finding hunt context via CWE routing
                if let Some(ref hunt_ctx) = hunt_context {
                    user_prompt.push_str(hunt_ctx);
                }

                // Prepend prior runs skip list if available (semi-stable: stable within scan)
                if let Some(ref skip_list) = prior_skip_list {
                    user_prompt = format!("{}\n\n{}", skip_list, user_prompt);
                }

                // Append hook map info if file has registered WordPress hooks
                let hook_map =
                    crate::hook_registry::load_hook_map(&crate::hook_registry::hook_map_path(
                        std::path::PathBuf::from(&config.output.dir).as_path(),
                    ));
                if let Some(registrations) = hook_map.get(&finding.file_path) {
                    if !registrations.is_empty() {
                        user_prompt
                            .push_str("\n\n=== REGISTERED ENTRY POINT HOOKS (this file) ===\n");
                        user_prompt.push_str("This file registers these request entry points:\n");
                        for reg in registrations {
                            user_prompt.push_str(&format!("- {} -> {}\n", reg.hook, reg.handler));
                        }
                        user_prompt.push_str("Treat these handlers as reachable via HTTP requests when reasoning about reachability and attack surface.");
                    }
                }

                // Append org-context block if available (semi-stable: stable per scan)
                if let Some(ref org_ctx) = org_context::render(&config.org_context) {
                    user_prompt.push_str("\n\n");
                    user_prompt.push_str(org_ctx);
                }

                // Append threat model if available (injected from AnalysisContext)
                if let Some(ref threat_model) = scanner.state.borrow().threat_model {
                    user_prompt.push_str("\n\n=== THREAT MODEL ===\n");
                    user_prompt.push_str(&format!(
                        "Trust Boundaries: {}\n",
                        threat_model.trust_boundaries.join(", ")
                    ));
                    user_prompt.push_str(&format!(
                        "Entry Points: {}\n",
                        threat_model.entry_points.join(", ")
                    ));
                    user_prompt.push_str(&format!(
                        "High-Value Assets: {}\n",
                        threat_model.high_value_assets.join(", ")
                    ));
                    user_prompt.push_str(&format!(
                        "Attacker Profile: {}\n",
                        threat_model.attacker_profile
                    ));
                }

                let messages = vec![
                    llm::ChatMessage::system(
                        "You are a security vulnerability analyzer. Output valid JSON only.",
                    ),
                    llm::ChatMessage::user(&user_prompt),
                ];
                if let Ok(response_with_model) = client.chat(&messages).await {
                    if let Ok(parsed) =
                        serde_json::from_str::<serde_json::Value>(&response_with_model.content)
                    {
                        if let Some(desc) = parsed.get("description").and_then(|v| v.as_str()) {
                            finding.description = desc.to_string();
                        }
                        if let Some(fix) = parsed.get("fix_code").and_then(|v| v.as_str()) {
                            finding.diff_hunk = Some(fix.to_string());
                        }
                        finding.add_evidence(
                            crate::evidence::EvidenceSource::LlmAnalysis("discovery".into()),
                            0.6,
                            "LLM discovery refined this finding".into(),
                        );
                    }
                }
            }
            enriched_findings.push(finding);
        }
        pb.set_position(base + 100);
        pb.set_message(format!(
            "Phase {}/{}: Discovery complete - enriched {} findings",
            phase_num,
            total,
            enriched_findings.len()
        ));
        enriched_findings
    } else {
        tracing::debug!("No API key for discovery, skipping LLM enrichment");
        tracing::info!(
            "Skipping {} findings as already-described; {} findings would need discovery (no API key)",
            already_described_count,
            needs_discovery.len()
        );
        pb.set_message(format!(
            "Phase {}/{}: No API key configured - skipping discovery",
            phase_num, total
        ));
        pb.set_position(base + 100);
        needs_discovery
    };

    let mut all_findings = already_described;
    all_findings.extend(enriched_findings);
    tracing::info!(
        "Discovery complete: {} findings ({} already described, {} enriched)",
        all_findings.len(),
        already_described_count,
        all_findings.len() - already_described_count
    );

    Ok((all_findings, analyzed_files.to_vec()))
}

/// Split findings into (needs_discovery, already_described).
/// already_described = findings carrying LlmAnalysis evidence; they must be
/// preserved verbatim through the phase.
/// Enrichment may raise a finding's severity but never lower it: detector-derived
/// severity (rule metadata, curated) is authoritative; downgrades belong to the
/// verification phase and must be visible there, not silently applied here.
pub fn merge_agent_severity(
    current: crate::findings::Severity,
    suggested: crate::findings::Severity,
    title: &str,
) -> crate::findings::Severity {
    if suggested > current {
        suggested
    } else if suggested < current {
        tracing::warn!(
            "Discovery suggested lowering severity of '{}' from {:?} to {:?}; keeping detector severity",
            title,
            current,
            suggested
        );
        current
    } else {
        current
    }
}

pub fn partition_for_discovery(
    findings: Vec<VulnerabilityFinding>,
) -> (Vec<VulnerabilityFinding>, Vec<VulnerabilityFinding>) {
    findings.into_iter().partition(|f| {
        !f.evidence
            .iter()
            .any(|e| matches!(e.source, crate::evidence::EvidenceSource::LlmAnalysis(_)))
    })
}
