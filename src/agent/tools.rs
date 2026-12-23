use crate::agent::ToolResult;
use crate::agent::tool_schema::{SandboxLike, Tool};
use std::io::Read;

pub struct FileReadTool;
impl Tool for FileReadTool {
    fn name(&self) -> &str {
        "file_read"
    }
    fn execute(
        &self,
        args: serde_json::Value,
        _sandbox: &dyn SandboxLike,
        project_root: &std::path::Path,
        _nonce: Option<String>,
    ) -> Result<ToolResult, String> {
        let path = args["path"].as_str().ok_or("Missing 'path' argument")?;

        // FileReadTool reads from project_root (repo), not scratch dir.
        // This allows the agent to read the code it's analyzing while writes
        // and execution happen in the isolated sandbox temp_dir.
        let repo_path = project_root.join(path);

        // Security: use canonicalization to prevent path traversal
        let canonical_repo_root = std::fs::canonicalize(project_root)
            .map_err(|e| format!("Cannot canonicalize repo root: {}", e))?;
        let canonical_repo_path = std::fs::canonicalize(&repo_path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                format!("File not found in repo: {}", path)
            } else {
                format!("Cannot resolve path: {}", e)
            }
        })?;

        if !canonical_repo_path.starts_with(&canonical_repo_root) {
            return Err(format!("Path escapes repo: {}", path));
        }

        // Verify not a symlink escaping repo
        let metadata = std::fs::symlink_metadata(&repo_path)
            .map_err(|e| format!("Cannot read metadata: {}", e))?;
        if metadata.file_type().is_symlink() {
            return Err(format!("Symlink not allowed: {}", path));
        }

        let mut content = String::new();
        std::fs::File::open(&repo_path)
            .and_then(|mut f| f.read_to_string(&mut content))
            .map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    "Open/read failed: file not found".to_string()
                } else {
                    format!("Open/read failed: {}", e)
                }
            })?;
        Ok(ToolResult {
            tool_call_id: "file_read".to_string(),
            success: true,
            output: content,
        })
    }
}

pub struct PatternSearchTool;
impl Tool for PatternSearchTool {
    fn name(&self) -> &str {
        "pattern_search"
    }
    fn execute(
        &self,
        args: serde_json::Value,
        sandbox: &dyn SandboxLike,
        _project_root: &std::path::Path,
        nonce: Option<String>,
    ) -> Result<ToolResult, String> {
        let pattern = args["pattern"]
            .as_str()
            .ok_or("Missing 'pattern' argument")?;
        let path = args["path"].as_str().ok_or("Missing 'path' argument")?;

        // Validate path is within sandbox
        let search_path = std::path::PathBuf::from(path);
        if !sandbox.is_path_allowed(&search_path) {
            return Err("Path outside sandbox".to_string());
        }

        let ctx = args
            .get("context_lines")
            .and_then(|v| v.as_i64())
            .unwrap_or(2) as usize;
        let result = sandbox.run_with_timeout(
            "grep",
            &["-rn", &format!("-C{}", ctx), "--", pattern, path],
            Some(30),
            nonce.as_deref(),
        )?;
        Ok(ToolResult {
            tool_call_id: "pattern_search".to_string(),
            success: result.success,
            output: result.output,
        })
    }
}

pub struct FileWriteTool;
impl Tool for FileWriteTool {
    fn name(&self) -> &str {
        "file_write"
    }
    fn execute(
        &self,
        args: serde_json::Value,
        sandbox: &dyn SandboxLike,
        _project_root: &std::path::Path,
        _nonce: Option<String>,
    ) -> Result<ToolResult, String> {
        let path = args["path"].as_str().ok_or("Missing 'path' argument")?;
        let content = args["content"]
            .as_str()
            .ok_or("Missing 'content' argument")?;
        sandbox
            .validate_test_source(path, content)
            .map_err(|e| format!("Validation failed: {}", e))?;
        let _ = sandbox
            .create_temp_file(path, content)
            .map_err(|e| format!("Write failed: {}", e))?;
        Ok(ToolResult {
            tool_call_id: "file_write".to_string(),
            success: true,
            output: format!("Successfully wrote to {}", path),
        })
    }
}

pub struct TestCompileTool;
impl Tool for TestCompileTool {
    fn name(&self) -> &str {
        "test_compile"
    }
    fn execute(
        &self,
        args: serde_json::Value,
        sandbox: &dyn SandboxLike,
        _project_root: &std::path::Path,
        nonce: Option<String>,
    ) -> Result<ToolResult, String> {
        let source_path = args["source_path"]
            .as_str()
            .ok_or("Missing 'source_path' argument")?;
        let language = args["language"]
            .as_str()
            .ok_or("Missing 'language' argument")?
            .to_lowercase();
        sandbox
            .resolve_safe_path(source_path)
            .map_err(|e| format!("Path error: {}", e))?;
        let (cmd, args) = match language.as_str() {
            "rust" => ("rustc", vec!["--crate-type=lib", source_path]),
            "python" => ("python3", vec!["-m", "py_compile", source_path]),
            "c" => ("gcc", vec!["-c", source_path]),
            "cpp" => ("g++", vec!["-c", source_path]),
            _ => return Err(format!("Unsupported language: {}", language)),
        };
        let result = sandbox.run_with_timeout(cmd, &args.to_vec(), None, nonce.as_deref())?;
        Ok(ToolResult {
            tool_call_id: "test_compile".to_string(),
            success: result.success,
            output: result.output,
        })
    }
}

pub struct TestRunTool;
impl Tool for TestRunTool {
    fn name(&self) -> &str {
        "test_run"
    }
    fn execute(
        &self,
        args: serde_json::Value,
        sandbox: &dyn SandboxLike,
        _project_root: &std::path::Path,
        nonce: Option<String>,
    ) -> Result<ToolResult, String> {
        let path = args["executable_path"]
            .as_str()
            .ok_or("Missing 'executable_path' argument")?;
        let timeout_raw: i64 = args
            .get("timeout_secs")
            .and_then(|v| v.as_i64())
            .unwrap_or(30);
        // Clamp timeout to MAX_TOOL_TIMEOUT (300s) to prevent unbounded execution
        let timeout: u64 = if timeout_raw > 0 {
            (timeout_raw as u64).min(crate::config::default_max_tool_timeout())
        } else {
            crate::config::default_max_tool_timeout()
        };
        let full = sandbox
            .resolve_safe_path(path)
            .map_err(|e| format!("Path error: {}", e))?;

        // Artifact-only execution: reject files not in the sandbox tempdir
        if !full.starts_with(sandbox.temp_dir()) {
            return Err(format!(
                "Artifact execution rejected: {} is not in the sandbox tempdir {}",
                full.display(),
                sandbox.temp_dir().display()
            ));
        }

        // Determine interpreter based on file extension
        let full_str = full.to_string_lossy().to_string();
        let nonce_val = nonce.as_deref();
        if path.ends_with(".py") {
            let result = sandbox.run_with_timeout(
                "python3",
                &[full_str.as_str()],
                Some(timeout),
                nonce_val,
            )?;
            Ok(ToolResult {
                tool_call_id: "test_run".to_string(),
                success: result.success,
                output: result.output,
            })
        } else if path.ends_with(".rs") {
            // Compile first
            let out_path = full
                .parent()
                .map(|p| p.join("tmp_out").to_string_lossy().to_string())
                .unwrap_or_else(|| "tmp_out".to_string());
            let compile_result = sandbox.run_with_timeout(
                "rustc",
                &["-o", &out_path, &full_str],
                Some(timeout),
                nonce_val,
            )?;
            if !compile_result.success {
                return Ok(ToolResult {
                    tool_call_id: "test_run".to_string(),
                    success: false,
                    output: compile_result.output,
                });
            }
            // Then run
            let run_result = sandbox.run_with_timeout(&out_path, &[], Some(timeout), nonce_val)?;
            Ok(ToolResult {
                tool_call_id: "test_run".to_string(),
                success: run_result.success,
                output: run_result.output,
            })
        } else {
            // Try to execute directly
            let result = sandbox.run_with_timeout(&full_str, &[], Some(timeout), nonce_val)?;
            Ok(ToolResult {
                tool_call_id: "test_run".to_string(),
                success: result.success,
                output: result.output,
            })
        }
    }
}
