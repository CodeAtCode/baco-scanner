pub mod env;
pub mod knowledge;
pub mod llm;
pub mod phases;
pub mod scanner;
pub mod specifications;
pub mod tickets;

use crate::vuln_spec::schema::VulnSpecConfig;
pub use env::*;
pub use knowledge::*;
pub use llm::*;
pub use phases::*;
pub use scanner::*;
pub use specifications::*;
pub use tickets::*;

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::PathBuf;

/// Eval-suite settings (`[eval]` section).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvalConfig {
    /// Minimum aggregate pass-rate for `baco eval` (0.0..=1.0).
    #[serde(default = "default_eval_floor")]
    pub floor: f32,
}

fn default_eval_floor() -> f32 {
    0.70
}

impl Default for EvalConfig {
    fn default() -> Self {
        Self {
            floor: default_eval_floor(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ScannerConfig {
    #[serde(default)]
    pub project: ProjectConfig,
    #[serde(default)]
    pub output: OutputConfig,
    #[serde(default)]
    pub scanner: ScannerSettings,
    #[serde(default)]
    pub llm: LlmConfig,
    #[serde(default)]
    pub tickets: TicketConfig,
    #[serde(default)]
    pub agent: AgentConfig,
    #[serde(default)]
    pub router: RouterConfig,
    #[serde(default)]
    pub normalization: NormalizationConfig,
    #[serde(default)]
    pub validate: ValidateConfig,
    #[serde(default)]
    pub vultriage: VultriageConfig,
    #[serde(default)]
    pub triage: TriageConfig,
    #[serde(default)]
    pub priority: PriorityConfig,
    #[serde(default)]
    pub budget: BudgetConfig,
    #[serde(default)]
    pub policy_sampling: PolicySamplingConfig,
    #[serde(default)]
    pub pacvd: PacvdConfig,
    #[serde(default)]
    pub eval: EvalConfig,
    #[serde(default)]
    pub vuln_spec: VulnSpecConfig,
    #[serde(default)]
    pub citation_verification: CitationVerificationConfig,
    #[serde(default)]
    pub prior_runs: PriorRunsConfig,
    #[serde(default)]
    pub org_context: OrgContextConfig,
    #[serde(default)]
    pub knowledge: KnowledgeConfig,
}

/// Config error with field path and TOML location information
#[derive(Debug)]
pub enum ConfigError {
    /// IO error reading config file
    Io(std::io::Error),
    /// TOML parse error with location
    Parse {
        message: String,
        line: Option<u32>,
        column: Option<u32>,
    },
    /// Validation error with field path
    Validation { field: String, message: String },
    /// Missing dependency (e.g., semgrep)
    MissingDependency {
        tool: String,
        install_hints: Vec<String>,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ConfigError::Io(err) => write!(f, "IO error: {}", err),
            ConfigError::Parse {
                message,
                line,
                column,
            } => {
                if let (Some(l), Some(c)) = (line, column) {
                    write!(
                        f,
                        "TOML parse error at line {}, column {}: {}",
                        l, c, message
                    )
                } else {
                    write!(f, "TOML parse error: {}", message)
                }
            }
            ConfigError::Validation { field, message } => {
                write!(f, "Validation error at {}: {}", field, message)
            }
            ConfigError::MissingDependency {
                tool,
                install_hints,
            } => {
                write!(f, "{} is not installed or not in PATH", tool)?;
                if !install_hints.is_empty() {
                    write!(f, "\nInstall with:")?;
                    for hint in install_hints {
                        write!(f, "\n  {}", hint)?;
                    }
                }
                Ok(())
            }
        }
    }
}

impl std::error::Error for ConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            ConfigError::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ConfigError {
    fn from(err: std::io::Error) -> Self {
        ConfigError::Io(err)
    }
}

impl From<toml::de::Error> for ConfigError {
    fn from(err: toml::de::Error) -> Self {
        // toml::de::Error implements Display with location info like "TOML parse error at line 1, column 10"
        let msg = err.to_string();
        ConfigError::Parse {
            message: msg.clone(),
            line: None, // toml::de::Error doesn't expose line/column publicly in v0.8
            column: None,
        }
    }
}

pub fn expand_env_vars(content: &str) -> String {
    let re = regex::Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").unwrap();

    // Replace after scanning so values containing ${...} are never re-expanded
    let mut replacements: Vec<(String, String)> = Vec::new();
    for cap in re.captures_iter(content) {
        let full_match = cap.get(0).unwrap().as_str().to_string();
        let var_name = cap.get(1).unwrap().as_str();
        if let Ok(var_value) = std::env::var(var_name) {
            replacements.push((full_match, var_value));
        }
    }

    // Apply all replacements
    let mut result = content.to_string();
    for (full_match, var_value) in replacements {
        result = result.replace(&full_match, &var_value);
    }
    result
}

impl ScannerConfig {
    pub fn from_file(path: &str) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        let expanded = expand_env_vars(&content);
        let config: ScannerConfig = toml::from_str(&expanded)?;
        Ok(config)
    }

    /// Load with a preset applied UNDER the user file: defaults → preset →
    /// user-explicit-keys (TOML deep merge, arrays replaced wholesale).
    /// User config wins over preset; explicit `temperature = 0.0` applies.
    ///
    /// The preset can be named two ways: with the `preset` argument, which is
    /// what the `--preset` flag supplies, or with a `preset = "name"` key in the
    /// config file. The flag wins when both are present, because passing it is a
    /// deliberate override.
    pub fn from_file_with_preset(
        path: &str,
        preset: Option<crate::preset::PresetOverlay>,
    ) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        let expanded = expand_env_vars(&content);
        let mut user_val: toml::Value = toml::from_str(&expanded)?;

        // `preset` is a directive, not a configuration field. It is taken out
        // here because deserialisation denies unknown keys, and it has to be
        // read before the user file is merged so the layering below still sees
        // only real settings.
        let preset_from_config: Option<String> = user_val
            .as_table_mut()
            .and_then(|t| t.remove("preset"))
            .and_then(|v| v.as_str().map(str::to_string));

        let preset = match preset {
            Some(explicit) => Some(explicit),
            None => match preset_from_config {
                Some(name) => Some(crate::preset::load_preset(&name).map_err(|e| {
                    ConfigError::Validation {
                        field: "preset".to_string(),
                        message: format!("preset `{name}` could not be loaded: {e}"),
                    }
                })?),
                None => None,
            },
        };

        let mut base = ScannerConfig::default();
        if let Some(overlay) = preset {
            overlay.merge_into(&mut base);
        }
        let mut base_val = toml::Value::try_from(&base).map_err(|e| ConfigError::Parse {
            message: e.to_string(),
            line: None,
            column: None,
        })?;
        fn deep_merge(base: &mut toml::Value, overlay: toml::Value) {
            match (base, overlay) {
                (toml::Value::Table(base_map), toml::Value::Table(overlay_map)) => {
                    for (key, overlay_val) in overlay_map {
                        match base_map.get_mut(&key) {
                            Some(base_val) => deep_merge(base_val, overlay_val),
                            None => {
                                base_map.insert(key, overlay_val);
                            }
                        }
                    }
                }
                (base_slot, overlay_val) => {
                    *base_slot = overlay_val;
                }
            }
        }
        deep_merge(&mut base_val, user_val);
        let config: ScannerConfig = base_val.try_into()?;
        Ok(config)
    }

    fn validate_phase(
        phase_name: &str,
        phase: &LlmPhaseConfig,
        global_base_url: &str,
    ) -> Result<(), ConfigError> {
        // If api_key is empty/None, LLM is disabled for this phase - skip validation
        if phase.api_key.as_ref().is_none_or(|k| k.is_empty()) {
            return Ok(());
        }

        if phase.base_url.is_empty() && global_base_url.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{}.base_url", phase_name),
                message:
                    "base_url is required when API key is set (per-phase or global [llm] base_url)"
                        .to_string(),
            });
        }
        let models = phase.get_models();
        if models.is_empty() {
            return Err(ConfigError::Validation {
                field: format!("{}.model or {}.models", phase_name, phase_name),
                message: "at least one model must be specified (use 'model' or 'models' field)"
                    .to_string(),
            });
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        Self::validate_phase(
            "llm.phases.discovery",
            &self.llm.phases.discovery,
            &self.llm.base_url,
        )?;
        Self::validate_phase(
            "llm.phases.verification",
            &self.llm.phases.verification,
            &self.llm.base_url,
        )?;
        Self::validate_phase(
            "llm.phases.aggregation",
            &self.llm.phases.aggregation,
            &self.llm.base_url,
        )?;
        // Validate scanner.max_file_size_kb range
        // Reject 0 (would filter out all non-empty files) and values that overflow on * 1024
        if self.scanner.max_file_size_kb == 0 {
            return Err(ConfigError::Validation {
                field: "scanner.max_file_size_kb".to_string(),
                message: format!("must be > 0, got {}", self.scanner.max_file_size_kb),
            });
        }
        // Incremental scanning carries findings from the run store's newest
        // complete run; with prior_runs disabled nothing is ever saved, so
        // the chokepoint would drop unchanged-file findings with nothing to
        // carry. Fail loudly at config load rather than lose findings.
        if self.scanner.incremental_scan && !self.prior_runs.enabled {
            return Err(ConfigError::Validation {
                field: "scanner.incremental_scan".to_string(),
                message: "requires prior_runs.enabled = true: carried findings are read from the run store".to_string(),
            });
        }
        let max_allowed = u64::MAX / 1024;
        if self.scanner.max_file_size_kb > max_allowed {
            return Err(ConfigError::Validation {
                field: "scanner.max_file_size_kb".to_string(),
                message: format!(
                    "must be <= {} (to avoid overflow on * 1024), got {}",
                    max_allowed, self.scanner.max_file_size_kb
                ),
            });
        }
        let project_path = PathBuf::from(&self.project.path);
        if !project_path.exists() {
            return Err(ConfigError::Validation {
                field: "project.path".to_string(),
                message: format!("Project path does not exist: {}", self.project.path),
            });
        }
        // Validate suppressions_file if set
        if let Some(ref suppressions_path) = self.scanner.suppressions_file {
            if suppressions_path.is_empty() {
                return Err(ConfigError::Validation {
                    field: "scanner.suppressions_file".to_string(),
                    message: "must not be empty string".to_string(),
                });
            }
            let path = PathBuf::from(suppressions_path);
            if !path.exists() {
                return Err(ConfigError::Validation {
                    field: "scanner.suppressions_file".to_string(),
                    message: format!("Suppressions file does not exist: {}", suppressions_path),
                });
            }
        }
        Self::validate_prompt_overrides(&self.llm.phases.prompt_overrides)?;
        if which::which("semgrep").is_err() {
            return Err(ConfigError::MissingDependency {
                tool: "Semgrep".to_string(),
                install_hints: vec![
                    "brew install semgrep".to_string(),
                    "pip install semgrep".to_string(),
                ],
            });
        }
        Ok(())
    }

    /// Phases that actually consult `[llm.phases.prompt_overrides.phases]`.
    ///
    /// The map accepts any key, so an override for a phase that never reads it
    /// parses cleanly and is then silently ignored -- a config that looks
    /// applied and does nothing. Naming the dead key at load time is the only
    /// way the user finds out.
    const OVERRIDABLE_PROMPT_PHASES: &[&str] = &["llm_static_analysis"];

    pub fn validate_prompt_overrides(overrides: &PromptOverrides) -> Result<(), ConfigError> {
        let mut ignored: Vec<&str> = overrides
            .phase_overrides
            .keys()
            .map(String::as_str)
            .filter(|phase| !Self::OVERRIDABLE_PROMPT_PHASES.contains(phase))
            .collect();
        if ignored.is_empty() {
            return Ok(());
        }
        ignored.sort_unstable();
        Err(ConfigError::Validation {
            field: "llm.phases.prompt_overrides.phases".to_string(),
            message: format!(
                "prompt override(s) for {} will never be read; only {} consult(s) overrides",
                ignored.join(", "),
                Self::OVERRIDABLE_PROMPT_PHASES.join(", ")
            ),
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProjectConfig {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub languages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OutputConfig {
    #[serde(default)]
    pub dir: String,
    #[serde(default)]
    pub evidence_gate: bool,
    /// Option<bool> allows presets to disable features (presence = explicit value)
    #[serde(default)]
    pub include_rejected: Option<bool>,
}

/// Citation verification gate: deterministic checks that report citations
/// (file existence, line ranges) match the scanned tree before rendering.
///
/// On by default. It is local file I/O and no LLM call, and its absence is not
/// visible: a finding citing line 3894 of a 326-line file is simply wrong, and
/// nothing downstream catches it unless this runs.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct CitationVerificationConfig {
    pub enabled: bool,
}

impl Default for CitationVerificationConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}

/// Prior-runs store: cross-run findings history used for skip directives
/// and coverage gap targeting on subsequent scans.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PriorRunsConfig {
    pub enabled: bool,
    #[serde(default = "default_prior_runs_max")]
    pub max_runs: usize,
}

impl Default for PriorRunsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_runs: default_prior_runs_max(),
        }
    }
}

pub fn default_prior_runs_max() -> usize {
    5
}

// Default value functions - these need to be in mod.rs so they can be referenced
// by submodules via crate::config::default_*
pub fn default_max_concurrent() -> usize {
    4
}

pub fn default_llm_temperature() -> f32 {
    0.5
}

pub fn default_max_turns() -> u32 {
    10
}

pub fn default_tool_timeout() -> u64 {
    30
}

pub fn default_max_tool_timeout() -> u64 {
    300
}

pub fn default_true() -> bool {
    true
}

pub fn default_four() -> usize {
    4
}

pub fn default_max_file_size_kb() -> u64 {
    512
}

/// Org-context profile: prompt calibration from organizational policy.
/// (Argus technique #5 + symlink containment #6 filesystem half)
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct OrgContextConfig {
    pub enabled: bool,
    #[serde(default)]
    pub stack: Vec<String>,
    #[serde(default)]
    pub infra: Vec<String>,
    pub data_sensitivity: Option<String>,
    pub secret_storage: Option<String>,
    pub risk_tolerance: Option<String>,
    #[serde(default)]
    pub severity_rules: HashMap<String, String>,
}

pub fn default_llm_static_analysis() -> String {
    "llm_static_analysis".to_string()
}

pub fn default_triage_model() -> String {
    "mistral-small".to_string()
}

pub fn default_triage_batch_size() -> u8 {
    8
}

pub fn default_triage_threshold() -> f32 {
    0.35
}

pub fn default_priority_git_recent_boost() -> f32 {
    2.0
}

pub fn default_priority_entry_point_boost() -> f32 {
    1.5
}

pub fn default_priority_small_file_boost() -> f32 {
    1.2
}

pub fn default_budget_max_llm_calls() -> usize {
    200
}

pub fn default_budget_reserve_percent() -> u8 {
    20
}
