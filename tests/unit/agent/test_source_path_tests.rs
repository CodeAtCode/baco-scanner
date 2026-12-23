//! Test source path tests (Defect B fix)

use baco::agent::sandbox::ToolSandbox;

use tempfile::tempdir;

#[test]
fn test_test_source_path_points_to_scratch_dir() {
    // Test that test_source_path resolves into the scratch tempdir,
    // not the repo. This verifies Defect B fix.

    let scratch_dir = tempdir().unwrap();
    let sandbox = ToolSandbox::with_scratch_isolation(scratch_dir.path().to_path_buf(), None);

    // Create a file in the sandbox
    let test_file = "test.rs";
    let content = "fn main() { println!(\"hello\"); }";

    match sandbox.create_temp_file(test_file, content) {
        Ok(path) => {
            // Verify path is within sandbox temp_dir
            assert!(
                path.starts_with(sandbox.temp_dir()),
                "test_source_path must be within sandbox tempdir"
            );

            // Verify file exists
            assert!(path.exists(), "Created file should exist");

            // Verify it's NOT in some repo path (simulated)
            let fake_repo = std::env::temp_dir().join("fake-repo");
            assert!(
                !path.starts_with(&fake_repo),
                "test_source_path should not point to repo"
            );
        }
        Err(e) => panic!("Failed to create temp file: {}", e),
    }
}

#[test]
fn test_file_write_rejects_outside_sandbox() {
    // Test that file_write rejects paths outside sandbox (artifact-only execution).

    let scratch_dir = tempdir().unwrap();
    let sandbox = ToolSandbox::with_scratch_isolation(scratch_dir.path().to_path_buf(), None);

    // Try to create file outside sandbox
    let outside_path = "outside_sandbox/test.rs";

    match sandbox.validate_test_source(outside_path, "fn main() {}") {
        Ok(_) => panic!("Should reject path outside sandbox"),
        Err(e) => {
            assert!(
                e.contains("Path escapes sandbox"),
                "Should reject path escaping sandbox"
            );
        }
    }
}

#[test]
fn test_artifact_only_execution() {
    // Test that only files created via file_write tool can be executed.

    let scratch_dir = tempdir().unwrap();
    let sandbox = ToolSandbox::with_scratch_isolation(scratch_dir.path().to_path_buf(), None);

    // Try to resolve a path that doesn't exist in sandbox
    let non_existent = "non_existent_file.rs";

    match sandbox.resolve_safe_path(non_existent) {
        Ok(_) => panic!("Should reject non-existent path"),
        Err(e) => {
            assert!(
                e.contains("Path does not exist"),
                "Should reject non-existent path"
            );
        }
    }

    // Create a file, then verify it can be resolved
    sandbox
        .create_temp_file("valid.rs", "fn main() {}")
        .unwrap();
    let resolved = sandbox.resolve_safe_path("valid.rs").unwrap();
    assert!(resolved.exists(), "Created file should be resolvable");
    assert!(
        resolved.starts_with(sandbox.temp_dir()),
        "Resolved path must be within sandbox"
    );
}
