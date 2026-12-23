//! Prompt Template Engine for BACO
//!
//! Provides template-based prompts for the scanner phases that use one
//! (12 bundled templates) with:
//! - Default prompts loaded from `prompts/phases/*.md` files
//! - Config override support via [phases.phase_name] sections
//! - Template variable substitution
//! - Validation (null bytes, max length)
//!
//! Prompt files are stored in `prompts/phases/` directory as markdown files.
//! View them on GitHub: prompts/phases/

pub mod engine;
pub mod loader;
pub mod sanitize;
pub mod templates;

pub use engine::{PromptEngine, PromptOverrides};
pub use loader::{get_prompt, load_hunt_prompts, load_phase_prompts};
pub use sanitize::{
    MAX_PROMPT_OVERRIDE_LENGTH, sanitize_prompt_override, validate_prompt_override,
};
pub use templates::{
    BacoPhase, DefaultPrompts, ProjectType, TemplateVariables, cwe_to_hunt_domain,
    get_all_defaults, get_default_prompt, get_hunt_prompt,
};
