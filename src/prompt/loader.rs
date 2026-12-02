use std::collections::HashMap;
use std::fs;
use std::path::Path;

pub fn load_phase_prompts(base_path: Option<&str>) -> HashMap<String, String> {
    let mut prompts = HashMap::new();
    let base = base_path.unwrap_or("prompts");
    let phases_dir = Path::new(base).join("phases");

    let phase_files = [
        ("indexing", "indexing.md"),
        ("semgrep", "semgrep.md"),
        ("llm_static_analysis", "llm_static_analysis.md"),
        ("llm_discovery", "llm_discovery.md"),
        ("llm_verification", "llm_verification.md"),
        ("ticket_crossref", "ticket_crossref.md"),
        ("git_analysis", "git_analysis.md"),
        ("cross_file_analysis", "cross_file_analysis.md"),
        ("confidence_scoring", "confidence_scoring.md"),
        ("ai_aggregation", "ai_aggregation.md"),
        ("reporting", "reporting.md"),
    ];

    for (phase_name, filename) in phase_files {
        let filepath = phases_dir.join(filename);
        let clean_content = fs::read_to_string(&filepath)
            .map(|content| content.trim().to_string())
            .unwrap_or_else(|_| {
                tracing::warn!("Warning: Could not load prompt file: {:?}", filepath);
                String::new()
            });
        prompts.insert(phase_name.to_string(), clean_content);
    }

    prompts
}

/// Load hunt domain prompts from prompts/hunt/*.md files.
///
/// Domains are derived from the directory: every `.md` file becomes a domain
/// named after its stem. A new prompt file needs no loader change — a
/// hard-coded domain list here is what silently dropped memory_safety and
/// authz_absence when their files were added.
pub fn load_hunt_prompts(base_path: Option<&str>) -> HashMap<String, String> {
    let mut prompts = HashMap::new();
    let base = base_path.unwrap_or("prompts");
    let hunt_dir = Path::new(base).join("hunt");

    let mut domain_files: Vec<(String, std::path::PathBuf)> = match fs::read_dir(&hunt_dir) {
        Ok(entries) => entries
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "md"))
            .map(|entry| {
                let path = entry.path();
                let domain = path
                    .file_stem()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                (domain, path)
            })
            .filter(|(domain, _)| !domain.is_empty())
            .collect(),
        Err(e) => {
            tracing::warn!(
                "Warning: Could not read hunt prompts directory {:?}: {}",
                hunt_dir,
                e
            );
            Vec::new()
        }
    };
    domain_files.sort();

    for (domain_name, filepath) in domain_files {
        let clean_content = fs::read_to_string(&filepath)
            .map(|content| content.trim().to_string())
            .unwrap_or_else(|e| {
                tracing::warn!(
                    "Warning: Could not load hunt prompt file {:?}: {}",
                    filepath,
                    e
                );
                String::new()
            });
        prompts.insert(domain_name, clean_content);
    }

    prompts
}

pub fn get_prompt(
    phase_name: &str,
    loaded_prompts: &HashMap<String, String>,
    config_override: Option<&str>,
    default_prompt: &str,
) -> String {
    config_override
        .map(String::from)
        .or_else(|| {
            loaded_prompts
                .get(phase_name)
                .filter(|s| !s.is_empty())
                .cloned()
        })
        .unwrap_or_else(|| default_prompt.to_string())
}
