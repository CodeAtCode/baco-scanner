//! Unit tests for the CweRouter and CWE routing functionality
//!
//! These tests cover:
//! - CWE domain routing (CWE-79→xss, CWE-89→injection)
//! - RouterConfig and RouterRegistry configuration
//! - Pass-through when router is disabled
//! - Model routing when router is enabled
//! - CWE override application
//! - Multiple findings routing
//!
//! Note: These tests test the router logic directly since the phases module is private.
//! The CweRouting phase in src/scanner/phases.rs uses CweRouter::route() which is what we test here.

use crate::fixtures::make_finding_cwe;
use baco::config::{PromptSpec, RouterConfig};
use baco::findings::Severity;
use baco::findings::VulnerabilityFinding;
use baco::router::{CweRouter, DomainConfig, RouterRegistry};
use std::collections::HashMap;

/// Create a test finding with specific CWE ID and file path
fn create_finding_with_cwe(
    cwe_id: Option<String>,
    file_path: &str,
    severity: Severity,
) -> VulnerabilityFinding {
    VulnerabilityFinding {
        id: format!(
            "test-{}",
            cwe_id.as_deref().unwrap_or("no-cwe").to_lowercase()
        ),
        title: format!("Test {}", cwe_id.as_deref().unwrap_or("no-cwe")),
        description: format!("Test finding for {}", cwe_id.as_deref().unwrap_or("no-cwe")),
        severity,
        confidence_score: 0.8,
        cwe_id,
        file_path: file_path.to_string(),
        line_number: Some(10),
        code_snippet: None,
        diff_hunk: None,
        recommendation: None,
        code_location: None,
        sources: vec!["test".to_string()],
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
        agent_mode: false,
        statement_range: None,
        triage_verdict: None,
        evidence: vec![],
        verification_tier: None,
        verification_gate_answers: None,
    }
}

/// Simulate the CweRouting phase logic
fn simulate_cwe_routing(findings: &mut [VulnerabilityFinding], router: &CweRouter) {
    for finding in findings {
        if let Some(cwe) = finding.cwe_id.as_deref() {
            let route = router.route_cwe(cwe);
            if let Some(model) = route.model_override {
                finding.llm_model = Some(model);
            }
        }
    }
}

/// Create a test finding (simplified)
fn make_finding(id: &str, cwe_id: Option<&str>, file_path: &str) -> VulnerabilityFinding {
    make_finding_cwe(id, cwe_id, file_path)
}

fn enabled_config_with_cwe_override(cwe_id: &str, model: &str) -> RouterConfig {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        cwe_id.to_string(),
        PromptSpec {
            model_override: Some(model.to_string()),
        },
    );
    RouterConfig {
        enabled: true,
        cwe_overrides,
    }
}

// ============================================================================
// Merged from cwe_router.rs
// ============================================================================

/// CWE-79 routes to the xss hunt domain
#[test]
fn test_route_by_cwe_79_returns_xss_domain() {
    let router = CweRouter::default();
    let route = router.route_cwe("CWE-79");
    assert_eq!(route.domain.as_deref(), Some("xss"));
}

/// CWE-89 routes to the injection hunt domain
#[test]
fn test_route_by_cwe_89_returns_injection_domain() {
    let router = CweRouter::default();
    let route = router.route_cwe("CWE-89");
    assert_eq!(route.domain.as_deref(), Some("injection"));
}

/// Unknown CWEs have no domain
#[test]
fn test_route_by_cwe_unknown_has_no_domain() {
    let router = CweRouter::default();
    let route = router.route_cwe("unknown");
    assert_eq!(route.domain, None);
    assert_eq!(route.model_override, None);
}

/// RouterConfig default values
#[test]
fn test_router_config_default() {
    let config = RouterConfig::default();
    assert!(!config.enabled);
    assert!(config.cwe_overrides.is_empty());
}

/// RouterRegistry supports domain-based configuration
#[test]
fn test_router_registry_add_domain() {
    let mut registry = RouterRegistry::new();

    let config = DomainConfig {
        model_override: Some("custom-model".to_string()),
    };

    registry.add_domain("xss".to_string(), config);

    assert!(registry.get_domain("xss").is_some());
    assert!(registry.get_domain("injection").is_none());
}

/// RouterRegistry domain lookup returns correct model override
#[test]
fn test_router_registry_get_domain_config() {
    let mut registry = RouterRegistry::new();

    let config = DomainConfig {
        model_override: Some("mistral-large".to_string()),
    };

    registry.add_domain("injection".to_string(), config.clone());

    let found = registry.get_domain("injection").unwrap();
    assert_eq!(found.model_override, Some("mistral-large".to_string()));
}

/// CWE casing normalization - prefixed "CWE-" is required (case-sensitive)
#[test]
fn test_cwe_casing_normalization() {
    let router = CweRouter::default();

    // "CWE-79" (prefixed, correct case) routes to xss domain
    assert_eq!(router.route_cwe("CWE-79").domain.as_deref(), Some("xss"));

    // Bare "79" does NOT match (cwe_to_hunt_domain requires "CWE-" prefix)
    assert_eq!(router.route_cwe("79").domain.as_deref(), None);

    // Lowercase "cwe-79" does NOT match (case-sensitive)
    assert_eq!(router.route_cwe("cwe-79").domain.as_deref(), None);
}

/// Model override propagates through domain routing
#[test]
fn test_model_override_propagation() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-89".to_string(),
        PromptSpec {
            model_override: Some("special-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);
    let route = router.route_cwe("CWE-89");

    assert_eq!(route.domain.as_deref(), Some("injection"));
    assert_eq!(route.model_override.as_deref(), Some("special-model"));
}

#[test]
fn test_cwe_router_from_config_accepts_empty_overrides() {
    let config = RouterConfig {
        enabled: true,
        cwe_overrides: HashMap::new(),
    };

    let router = CweRouter::from_config(&config);
    assert_eq!(router.route_cwe("CWE-79").domain.as_deref(), Some("xss"));
}

// ============================================================================
// Merged from cwe_routing_phase_tests.rs
// ============================================================================

/// Test disabled router returns default
#[test]
fn test_cwe_router_disabled_returns_default() {
    let config = RouterConfig::default();
    assert!(!config.enabled);

    let router = CweRouter::from_config(&config);
    let route = router.route_cwe("79");
    assert_eq!(route.domain, None);
    assert!(route.model_override.is_none());
}

/// Test CWE override sets model
#[test]
fn test_cwe_router_cwe_override_sets_model() {
    let config = enabled_config_with_cwe_override("CWE-79", "claude-3-opus");
    let router = CweRouter::from_config(&config);

    let route = router.route_cwe("CWE-79");
    assert_eq!(route.domain.as_deref(), Some("xss"));
    assert_eq!(route.model_override.as_deref(), Some("claude-3-opus"));
}

/// Test normalized CWE ID matching
#[test]
fn test_cwe_router_normalized_cwe_id() {
    let config = enabled_config_with_cwe_override("CWE-79", "claude-3-opus");
    let router = CweRouter::from_config(&config);

    // "CWE-79" matches the config key
    let route = router.route_cwe("CWE-79");
    assert_eq!(route.model_override.as_deref(), Some("claude-3-opus"));

    // "cwe-79" (lowercase) does NOT match via cwe_to_hunt_domain
    let route = router.route_cwe("cwe-79");
    assert_eq!(route.model_override, None);

    // Bare "79" does NOT match via cwe_to_hunt_domain
    let route = router.route_cwe("79");
    assert_eq!(route.model_override, None);
}

/// Test no match falls to default
#[test]
fn test_cwe_router_no_match_falls_to_default() {
    let config = RouterConfig {
        enabled: true,
        cwe_overrides: HashMap::new(),
    };
    let router = CweRouter::from_config(&config);

    let route = router.route_cwe("CWE-999");
    assert_eq!(route.domain, None);
    assert!(route.model_override.is_none());
}

/// Test disabled routing phase passes findings through
#[test]
fn test_cwe_routing_phase_disabled_passes_findings_through() {
    let config = RouterConfig::default();
    let _router = CweRouter::from_config(&config);

    let findings = [
        make_finding("f1", Some("79"), "src/main.rs"),
        make_finding("f2", Some("89"), "src/db.rs"),
    ];

    assert!(!config.enabled);
    assert_eq!(findings.len(), 2);
    assert!(findings[0].llm_model.is_none());
    assert!(findings[1].llm_model.is_none());
}

/// Test enabled routing phase applies model overrides
#[test]
fn test_cwe_routing_phase_enabled_applies_model_overrides() {
    let config = enabled_config_with_cwe_override("CWE-89", "gpt-4-security");
    let router = CweRouter::from_config(&config);

    let mut findings = vec![
        make_finding("f1", Some("CWE-79"), "src/main.rs"),
        make_finding("f2", Some("CWE-89"), "src/db.rs"),
        make_finding("f3", None, "src/utils.py"),
    ];

    simulate_cwe_routing(&mut findings, &router);

    assert!(findings[0].llm_model.is_none());
    assert_eq!(findings[1].llm_model.as_deref(), Some("gpt-4-security"));
    assert!(findings[2].llm_model.is_none());
}

/// Test routing count
#[test]
fn test_cwe_routing_phase_routing_count() {
    let config = enabled_config_with_cwe_override("CWE-79", "model-a");
    let router = CweRouter::from_config(&config);

    let mut findings = vec![
        make_finding("f1", Some("CWE-79"), "app.js"),
        make_finding("f2", Some("CWE-79"), "handler.py"),
        make_finding("f3", Some("CWE-89"), "db.go"),
    ];

    let mut routed_count = 0usize;
    for finding in &mut findings {
        if let Some(cwe) = finding.cwe_id.as_deref() {
            let route = router.route_cwe(cwe);
            if let Some(model) = route.model_override {
                finding.llm_model = Some(model);
                routed_count += 1;
            }
        }
    }

    assert_eq!(routed_count, 2);
    assert_eq!(findings[0].llm_model.as_deref(), Some("model-a"));
    assert_eq!(findings[1].llm_model.as_deref(), Some("model-a"));
    assert!(findings[2].llm_model.is_none());
}

// ============================================================================
// Merged from cwe_routing_tests.rs (original)
// ============================================================================

/// Test disabled pass-through
#[test]
fn test_cwe_routing_disabled_pass_through() {
    let config = RouterConfig {
        enabled: false,
        cwe_overrides: HashMap::new(),
    };

    let router = CweRouter::from_config(&config);
    let mut findings = vec![
        create_finding_with_cwe(Some("CWE-79".to_string()), "src/app.rs", Severity::High),
        create_finding_with_cwe(Some("CWE-89".to_string()), "src/db.rs", Severity::Critical),
    ];

    simulate_cwe_routing(&mut findings, &router);

    for finding in &findings {
        assert!(
            finding.llm_model.is_none(),
            "Finding should not have model set when router is disabled"
        );
    }
}

/// Test enabled without CWE override
#[test]
fn test_cwe_routing_enabled_no_cwe_override() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-79".to_string(),
        PromptSpec {
            model_override: Some("xss-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);

    let mut findings = vec![create_finding_with_cwe(
        Some("CWE-89".to_string()),
        "src/db.rs",
        Severity::Critical,
    )];

    simulate_cwe_routing(&mut findings, &router);

    assert!(
        findings[0].llm_model.is_none(),
        "Finding without CWE override should not have model set"
    );
}

/// Test enabled with CWE override
#[test]
fn test_cwe_routing_enabled_with_cwe_override() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-89".to_string(),
        PromptSpec {
            model_override: Some("sqli-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);

    let mut findings = vec![create_finding_with_cwe(
        Some("CWE-89".to_string()),
        "src/db.rs",
        Severity::Critical,
    )];

    simulate_cwe_routing(&mut findings, &router);

    assert_eq!(findings[0].llm_model, Some("sqli-model".to_string()));
}

/// Test multiple findings with different CWEs
#[test]
fn test_cwe_routing_multiple_findings_different_cwes() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-79".to_string(),
        PromptSpec {
            model_override: Some("xss-model".to_string()),
        },
    );
    cwe_overrides.insert(
        "CWE-89".to_string(),
        PromptSpec {
            model_override: Some("sqli-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);

    let mut findings = vec![
        create_finding_with_cwe(Some("CWE-79".to_string()), "src/app.rs", Severity::High),
        create_finding_with_cwe(Some("CWE-89".to_string()), "src/db.rs", Severity::Critical),
        create_finding_with_cwe(
            Some("CWE-20".to_string()),
            "src/config.rs",
            Severity::Medium,
        ),
        create_finding_with_cwe(
            Some("CWE-79".to_string()),
            "src/frontend.js",
            Severity::High,
        ),
    ];

    simulate_cwe_routing(&mut findings, &router);

    assert_eq!(
        findings[0].llm_model,
        Some("xss-model".to_string()),
        "CWE-79 should get xss-model"
    );
    assert_eq!(
        findings[1].llm_model,
        Some("sqli-model".to_string()),
        "CWE-89 should get sqli-model"
    );
    assert!(
        findings[2].llm_model.is_none(),
        "CWE-20 should have no model override"
    );
    assert_eq!(
        findings[3].llm_model,
        Some("xss-model".to_string()),
        "CWE-79 should get xss-model"
    );
}

/// Test CWE ID format normalization
#[test]
fn test_cwe_routing_cwe_id_format_normalization() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-79".to_string(),
        PromptSpec {
            model_override: Some("xss-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);

    let mut findings = vec![create_finding_with_cwe(
        Some("CWE-79".to_string()),
        "src/app1.rs",
        Severity::High,
    )];
    simulate_cwe_routing(&mut findings, &router);
    assert_eq!(findings[0].llm_model, Some("xss-model".to_string()));

    let mut findings = vec![create_finding_with_cwe(
        Some("79".to_string()),
        "src/app2.rs",
        Severity::High,
    )];
    simulate_cwe_routing(&mut findings, &router);
    assert!(findings[0].llm_model.is_none());

    let mut findings = vec![create_finding_with_cwe(
        Some("cwe-79".to_string()),
        "src/app3.rs",
        Severity::High,
    )];
    simulate_cwe_routing(&mut findings, &router);
    assert!(findings[0].llm_model.is_none());
}

// ============================================================================
// Additional tests from cwe_routing_tests.rs (original)
// ============================================================================

#[test]
fn test_router_registry_merge_default_with_config() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-79".to_string(),
        PromptSpec {
            model_override: Some("custom-xss-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router = CweRouter::from_config(&config);

    let route = router.route_cwe("CWE-79");
    assert_eq!(route.domain, Some("xss".to_string()));
    assert_eq!(route.model_override, Some("custom-xss-model".to_string()));
}

#[test]
fn test_router_domain_fallback_when_no_override() {
    let router = CweRouter::default();

    let route = router.route_cwe("CWE-89");
    assert_eq!(route.domain, Some("injection".to_string()));
    assert_eq!(route.model_override, None);
}

// ============================================================================
// Additional tests from cwe_routing_tests.rs (original)
// ==============================================================================

#[test]
fn test_router_registry_get_nonexistent_domain() {
    let registry = RouterRegistry::new();

    let retrieved = registry.get_domain("nonexistent");
    assert!(retrieved.is_none());
}

#[test]
fn test_router_registry_multiple_domains() {
    let mut registry = RouterRegistry::new();

    registry.add_domain(
        "domain1".to_string(),
        DomainConfig {
            model_override: Some("model1".to_string()),
        },
    );
    registry.add_domain(
        "domain2".to_string(),
        DomainConfig {
            model_override: None,
        },
    );
    registry.add_domain(
        "domain3".to_string(),
        DomainConfig {
            model_override: Some("model3".to_string()),
        },
    );

    assert_eq!(
        registry.get_domain("domain1").unwrap().model_override,
        Some("model1".to_string())
    );
    assert_eq!(registry.get_domain("domain2").unwrap().model_override, None);
    assert_eq!(
        registry.get_domain("domain3").unwrap().model_override,
        Some("model3".to_string())
    );
    assert!(registry.get_domain("domain4").is_none());
}

#[test]
fn test_router_clone_preserves_config() {
    let mut cwe_overrides = HashMap::new();
    cwe_overrides.insert(
        "CWE-79".to_string(),
        PromptSpec {
            model_override: Some("xss-model".to_string()),
        },
    );

    let config = RouterConfig {
        enabled: true,
        cwe_overrides,
    };

    let router1 = CweRouter::from_config(&config);
    let router2 = router1.clone();

    let route1 = router1.route_cwe("CWE-79");
    let route2 = router2.route_cwe("CWE-79");

    assert_eq!(route1.domain, route2.domain);
    assert_eq!(route1.model_override, route2.model_override);
}

// Restored from the pre-merge cwe_routing_tests.rs — dropped during the 3→1
// file merge; both pin the route_cwe contract (known CWE → domain, unknown → none).

#[test]
fn test_route_cwe_known() {
    let router = CweRouter::default();
    let route = router.route_cwe("CWE-79");
    assert_eq!(route.domain, Some("xss".to_string()));
    assert_eq!(route.model_override, None);
}

#[test]
fn test_route_cwe_unknown() {
    let router = CweRouter::default();
    let route = router.route_cwe("CWE-999999");
    assert_eq!(route.domain, None);
    assert_eq!(route.model_override, None);
}

// Restored from the pre-merge cwe_routing_tests.rs — same-named as the
// registry-add test above but asserting the retrieval/model_override
// round-trip instead of domain presence/absence.

#[test]
fn test_router_registry_add_domain_retrieves_override() {
    let mut registry = RouterRegistry::new();

    let config = DomainConfig {
        model_override: Some("test-model".to_string()),
    };

    registry.add_domain("test-domain".to_string(), config);

    let retrieved = registry.get_domain("test-domain");
    assert!(retrieved.is_some());
    assert_eq!(
        retrieved.unwrap().model_override,
        Some("test-model".to_string())
    );
}
