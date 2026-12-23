//! Unit tests for `baco::indexer` module
//!
//! Covers: FileInfo, FileIndex structs and their methods

use baco::indexer::get_language_extensions;
use baco::indexer::{FileIndex, FileInfo};
use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use tempfile::TempDir;

// ============================================================================
// FileInfo Tests
// ============================================================================

#[test]
fn test_file_info_construction() {
    let info = FileInfo {
        path: PathBuf::from("test.rs"),
        size: 100,
        language: "rust".to_string(),
        hash: Some("abc123".to_string()),
    };

    assert_eq!(info.path, PathBuf::from("test.rs"));
    assert_eq!(info.size, 100);
    assert_eq!(info.language, "rust");
    assert_eq!(info.hash, Some("abc123".to_string()));
}

#[test]
fn test_file_info_without_hash() {
    let info = FileInfo {
        path: PathBuf::from("main.c"),
        size: 256,
        language: "c".to_string(),
        hash: None,
    };

    assert_eq!(info.hash, None);
}

#[test]
fn test_index_project_single_file() {
    let temp_dir = TempDir::new().unwrap();
    let test_file = temp_dir.path().join("test.c");
    let mut file = File::create(&test_file).unwrap();
    file.write_all(b"int main() { return 0; }").unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
    assert_eq!(index.files[0].language, "c");
    assert!(index.files[0].size > 0);
}

#[test]
fn test_index_project_empty_directory() {
    let temp_dir = TempDir::new().unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
    assert_eq!(index.total_size, 0);
}

#[test]
fn test_index_project_multiple_languages() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c")).unwrap();
    File::create(temp_dir.path().join("test.rs")).unwrap();
    File::create(temp_dir.path().join("test.py")).unwrap();
    File::create(temp_dir.path().join("test.js")).unwrap();
    File::create(temp_dir.path().join("test.go")).unwrap();
    File::create(temp_dir.path().join("test.java")).unwrap();
    File::create(temp_dir.path().join("test.cs")).unwrap();
    File::create(temp_dir.path().join("test.rb")).unwrap();
    File::create(temp_dir.path().join("test.php")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &[
            "c".to_string(),
            "rust".to_string(),
            "python".to_string(),
            "javascript".to_string(),
            "go".to_string(),
            "java".to_string(),
            "csharp".to_string(),
            "ruby".to_string(),
            "php".to_string(),
        ],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 9);
}

#[test]
fn test_index_project_excludes_non_matching_extensions() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c")).unwrap();
    File::create(temp_dir.path().join("test.txt")).unwrap();
    File::create(temp_dir.path().join("test.md")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
    assert_eq!(index.files[0].path.file_name().unwrap(), "test.c");
}

#[test]
fn test_index_project_with_excludes() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c")).unwrap();
    let subdir = temp_dir.path().join("tests");
    std::fs::create_dir(&subdir).unwrap();
    File::create(subdir.join("test2.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["tests/".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_index_project_over_size_limit() {
    let temp_dir = TempDir::new().unwrap();

    let large_file = temp_dir.path().join("large.c");
    let mut file = File::create(&large_file).unwrap();
    file.write_all(&"0".repeat(2000).into_bytes()).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1000,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
}

#[test]
fn test_index_project_invalid_path() {
    let result = FileIndex::index_project(
        "/nonexistent/path/that/does/not/exist",
        &["c".to_string()],
        1024 * 1024,
        &[],
    );

    assert!(result.is_err());
}

#[test]
fn test_index_project_subdirectories() {
    let temp_dir = TempDir::new().unwrap();

    let src_dir = temp_dir.path().join("src");
    std::fs::create_dir(&src_dir).unwrap();
    File::create(src_dir.join("main.c")).unwrap();
    let subdir = temp_dir.path().join("lib");
    std::fs::create_dir(&subdir).unwrap();
    File::create(subdir.join("utils.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 2);
}

#[test]
fn test_get_files_returns_empty_slice() {
    let index = FileIndex {
        files: Vec::new(),
        total_size: 0,
        hash_store: None,
    };

    assert!(index.get_files().is_empty());
    assert_eq!(index.get_files().len(), 0);
}

#[test]
fn test_get_files_returns_all_files() {
    let files = vec![
        FileInfo {
            path: PathBuf::from("test1.c"),
            size: 100,
            language: "c".to_string(),
            hash: None,
        },
        FileInfo {
            path: PathBuf::from("test2.rs"),
            size: 200,
            language: "rust".to_string(),
            hash: None,
        },
    ];

    let index = FileIndex {
        files: files.clone(),
        total_size: 300,
        hash_store: None,
    };

    let result = index.get_files();
    assert_eq!(result.len(), 2);
    assert_eq!(result[0].path, PathBuf::from("test1.c"));
    assert_eq!(result[1].path, PathBuf::from("test2.rs"));
}

#[test]
fn test_iter_returns_correct_iterator() {
    let files = vec![
        FileInfo {
            path: PathBuf::from("test1.c"),
            size: 100,
            language: "c".to_string(),
            hash: None,
        },
        FileInfo {
            path: PathBuf::from("test2.rs"),
            size: 200,
            language: "rust".to_string(),
            hash: None,
        },
    ];

    let index = FileIndex {
        files: files.clone(),
        total_size: 300,
        hash_store: None,
    };

    let collected: Vec<&FileInfo> = index.iter().collect();
    assert_eq!(collected.len(), 2);
    assert_eq!(collected[0].path, PathBuf::from("test1.c"));
    assert_eq!(collected[1].path, PathBuf::from("test2.rs"));
}

#[test]
fn test_iter_with_empty_index() {
    let index = FileIndex {
        files: Vec::new(),
        total_size: 0,
        hash_store: None,
    };

    let collected: Vec<&FileInfo> = index.iter().collect();
    assert!(collected.is_empty());
}

#[test]
fn test_get_hash_store_returns_none_when_not_set() {
    let index = FileIndex {
        files: Vec::new(),
        total_size: 0,
        hash_store: None,
    };

    assert!(index.get_hash_store().is_none());
}

#[test]
fn test_get_hash_store_returns_some_when_set() {
    use baco::indexer::FileHashStore;

    let hash_store = FileHashStore::new();
    let index = FileIndex {
        files: Vec::new(),
        total_size: 0,
        hash_store: Some(hash_store.clone()),
    };

    let result = index.get_hash_store();
    assert!(result.is_some());
}

#[test]
fn test_total_size_calculated_correctly() {
    let temp_dir = TempDir::new().unwrap();

    let file1 = temp_dir.path().join("small.c");
    let mut f1 = File::create(&file1).unwrap();
    f1.write_all(b"abc").unwrap();

    let file2 = temp_dir.path().join("medium.c");
    let mut f2 = File::create(&file2).unwrap();
    f2.write_all(b"12345").unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.total_size, 8); // 3 + 5 bytes
}

#[test]
fn test_index_cpp_extensions() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.cpp")).unwrap();
    File::create(temp_dir.path().join("test.hpp")).unwrap();
    File::create(temp_dir.path().join("test.cc")).unwrap();
    File::create(temp_dir.path().join("test.hh")).unwrap();
    File::create(temp_dir.path().join("test.cxx")).unwrap();
    File::create(temp_dir.path().join("test.hxx")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["cpp".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 6);
    for file in &index.files {
        assert_eq!(file.language, "cpp");
    }
}

#[test]
fn test_index_typescript_extensions() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.ts")).unwrap();
    File::create(temp_dir.path().join("test.tsx")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["typescript".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 2);
    for file in &index.files {
        assert_eq!(file.language, "typescript");
    }
}

#[test]
fn test_index_javascript_extensions() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.js")).unwrap();
    File::create(temp_dir.path().join("test.jsx")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["javascript".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 2);
    for file in &index.files {
        assert_eq!(file.language, "javascript");
    }
}

#[test]
fn test_index_csharp_extension() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.cs")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["csharp".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
    assert_eq!(index.files[0].language, "csharp");
}

#[test]
fn test_index_excludes_case_insensitive() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c")).unwrap();
    let subdir = temp_dir.path().join("TESTS");
    std::fs::create_dir(&subdir).unwrap();
    File::create(subdir.join("test2.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["tests/".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_get_language_extensions() {
    let exts = get_language_extensions(&["c".to_string()]);
    assert_eq!(exts.get("c"), Some(&"c".to_string()));
    assert_eq!(exts.get("h"), Some(&"c".to_string()));

    let exts = get_language_extensions(&["cpp".to_string()]);
    assert_eq!(exts.get("cpp"), Some(&"cpp".to_string()));
    assert_eq!(exts.get("hpp"), Some(&"cpp".to_string()));

    let exts = get_language_extensions(&["python".to_string()]);
    assert_eq!(exts.get("py"), Some(&"python".to_string()));

    let exts = get_language_extensions(&["rust".to_string()]);
    assert_eq!(exts.get("rs"), Some(&"rust".to_string()));
}

#[test]
fn test_get_language_extensions_unsupported() {
    let exts = get_language_extensions(&["unknown".to_string()]);
    assert!(exts.is_empty());
}

#[test]
fn test_get_language_extensions_multiple() {
    let exts =
        get_language_extensions(&["c".to_string(), "python".to_string(), "rust".to_string()]);
    assert_eq!(exts.get("c"), Some(&"c".to_string()));
    assert_eq!(exts.get("py"), Some(&"python".to_string()));
    assert_eq!(exts.get("rs"), Some(&"rust".to_string()));
}

#[test]
fn test_index_single_file() {
    let temp_dir = std::env::temp_dir().join(format!(
        "baco_test_index_{}",
        chrono::Utc::now().timestamp()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);
    let test_file = temp_dir.join("test.c");
    std::fs::write(&test_file, "int main() { return 0; }").unwrap();

    let index = FileIndex::index_project(
        temp_dir.to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
    assert_eq!(index.files[0].language, "c");

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_empty_directory() {
    let temp_dir = std::env::temp_dir().join(format!(
        "baco_test_empty_{}",
        chrono::Utc::now().timestamp()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);

    let index = FileIndex::index_project(
        temp_dir.to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
    assert_eq!(index.total_size, 0);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_multiple_files() {
    let temp_dir = std::env::temp_dir().join(format!(
        "baco_test_multi_{}",
        chrono::Utc::now().timestamp()
    ));
    let _ = std::fs::create_dir_all(&temp_dir);
    std::fs::write(temp_dir.join("test.c"), "int x;").unwrap();
    std::fs::write(temp_dir.join("test.cpp"), "int y;").unwrap();
    std::fs::write(temp_dir.join("test.py"), "z = 1").unwrap();
    std::fs::write(temp_dir.join("test.rs"), "fn main() {}").unwrap();
    std::fs::write(temp_dir.join("test.go"), "package main").unwrap();
    std::fs::write(temp_dir.join("test.java"), "public class Test {}").unwrap();
    std::fs::write(temp_dir.join("test.cs"), "class Test {}").unwrap();
    std::fs::write(temp_dir.join("test.js"), "const a = 1;").unwrap();
    std::fs::write(temp_dir.join("test.ts"), "const b: string = \"hello\";").unwrap();
    std::fs::write(temp_dir.join("test.rb"), "def hello;").unwrap();
    std::fs::write(temp_dir.join("test.php"), "<?php echo 'hi';").unwrap();

    let index = FileIndex::index_project(
        temp_dir.to_str().unwrap(),
        &[
            "c".to_string(),
            "cpp".to_string(),
            "rust".to_string(),
            "python".to_string(),
            "go".to_string(),
            "java".to_string(),
            "csharp".to_string(),
            "javascript".to_string(),
            "typescript".to_string(),
            "ruby".to_string(),
            "php".to_string(),
        ],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 11);
    assert!(index.total_size > 0);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_excludes_directories() {
    let temp_dir =
        std::env::temp_dir().join(format!("baco_test_dirs_{}", chrono::Utc::now().timestamp()));
    let _ = std::fs::create_dir_all(&temp_dir);

    std::fs::write(temp_dir.join("test.c"), "int x;").unwrap();
    let subdir = temp_dir.join("subdir");
    std::fs::create_dir(&subdir).unwrap();
    std::fs::write(subdir.join("test2.c"), "int y;").unwrap();

    let index = FileIndex::index_project(
        temp_dir.to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 2); // Both files included since no excludes

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_over_size_limit() {
    let temp_dir = std::env::temp_dir().join("baco_test_size");
    let _ = std::fs::create_dir_all(&temp_dir);

    let large_file = temp_dir.join("large.c");
    std::fs::write(&large_file, "0".repeat(2000).as_str()).unwrap();

    let index = FileIndex::index_project(temp_dir.to_str().unwrap(), &["c".to_string()], 1000, &[])
        .unwrap();

    assert_eq!(index.files.len(), 0);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_with_excludes() {
    let temp_dir = std::env::temp_dir().join("baco_test_excludes");
    let _ = std::fs::create_dir_all(&temp_dir);
    std::fs::write(temp_dir.join("test.c"), "int x;").unwrap();
    let subdir = temp_dir.join("tests");
    std::fs::create_dir(&subdir).unwrap();
    std::fs::write(subdir.join("test2.c"), "int y;").unwrap();

    let index = FileIndex::index_project(
        temp_dir.to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["tests/".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_index_invalid_path() {
    let result = FileIndex::index_project(
        "/nonexistent/path/that/does/not/exist",
        &["c".to_string()],
        1024 * 1024,
        &[],
    );
    assert!(result.is_err());
}

// ===========================================================================
// Merged from indexer_tests_new.rs (extension map, size boundaries, glob
// excludes, incremental selection, should-analyze decisions). Seven
// same-named near-duplicates were deduplicated: the versions kept here are
// the newer, assertion-equivalent copies (comment/format + tuple-shape).
// ===========================================================================

#[test]
fn test_extension_map_includes_csharp_ruby_go_java() {
    let temp_dir = TempDir::new().unwrap();

    // Create files for all required languages
    File::create(temp_dir.path().join("test.cs")).unwrap(); // C#
    File::create(temp_dir.path().join("test.rb")).unwrap(); // Ruby
    File::create(temp_dir.path().join("test.go")).unwrap(); // Go
    File::create(temp_dir.path().join("test.java")).unwrap(); // Java

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &[
            "csharp".to_string(),
            "ruby".to_string(),
            "go".to_string(),
            "java".to_string(),
        ],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 4);
}

#[test]
fn test_case_insensitive_extension_matching() {
    let temp_dir = TempDir::new().unwrap();

    // Create files with mixed case extensions
    File::create(temp_dir.path().join("test.C")).unwrap();
    File::create(temp_dir.path().join("test.RS")).unwrap();
    File::create(temp_dir.path().join("test.PY")).unwrap();
    File::create(temp_dir.path().join("test.CPP")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &[
            "c".to_string(),
            "rust".to_string(),
            "python".to_string(),
            "cpp".to_string(),
        ],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 4);
}

#[test]
fn test_size_boundary_exact_limit() {
    let temp_dir = TempDir::new().unwrap();

    // Create file exactly at size limit
    let test_file = temp_dir.path().join("test.c");
    let content = "x".repeat(1000);
    File::create(&test_file)
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1000, // Exact limit
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_size_boundary_one_byte_over() {
    let temp_dir = TempDir::new().unwrap();

    // Create file one byte over limit
    let test_file = temp_dir.path().join("test.c");
    let content = "x".repeat(1001);
    File::create(&test_file)
        .unwrap()
        .write_all(content.as_bytes())
        .unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1000, // Limit
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
}

#[test]
fn test_size_boundary_zero_limit() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c"))
        .unwrap()
        .write_all(b"int main() { return 0; }")
        .unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        0, // Zero limit excludes any file with content
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
}

#[test]
fn test_glob_exclude_star_pattern() {
    let temp_dir = TempDir::new().unwrap();

    std::fs::create_dir_all(temp_dir.path().join("src")).unwrap();
    std::fs::create_dir_all(temp_dir.path().join("tests")).unwrap();
    File::create(temp_dir.path().join("src/main.c")).unwrap();
    File::create(temp_dir.path().join("tests/test.c")).unwrap();
    File::create(temp_dir.path().join("test_helper.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["tests/*".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 2);
}

#[test]
fn test_glob_exclude_directory_trailing_slash() {
    let temp_dir = TempDir::new().unwrap();

    std::fs::create_dir_all(temp_dir.path().join("src")).unwrap();
    File::create(temp_dir.path().join("src/main.c")).unwrap();
    let vendor_dir = temp_dir.path().join("vendor");
    std::fs::create_dir(&vendor_dir).unwrap();
    File::create(vendor_dir.join("lib.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["vendor/".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_glob_exclude_nested_directories() {
    let temp_dir = TempDir::new().unwrap();

    std::fs::create_dir_all(temp_dir.path().join("a/b/c")).unwrap();
    File::create(temp_dir.path().join("a/b/c/test.c")).unwrap();
    File::create(temp_dir.path().join("a/test.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &["a/b/".to_string()],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_incremental_select_unchanged_files() {
    let temp_dir = TempDir::new().unwrap();
    let test_file = temp_dir.path().join("test.c");
    let content = b"int main() { return 0; }";
    File::create(&test_file)
        .unwrap()
        .write_all(content)
        .unwrap();

    // First index
    let index1 = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index1.files.len(), 1);

    // Second index - unchanged file should still be selected
    let (index2, _hash2) = FileIndex::index_project_incremental(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
        None,
    )
    .unwrap();

    assert_eq!(index2.files.len(), 1);
}

#[test]
fn test_incremental_select_changed_files() {
    let temp_dir = TempDir::new().unwrap();
    let test_file = temp_dir.path().join("test.c");
    File::create(&test_file)
        .unwrap()
        .write_all(b"int main() {}")
        .unwrap();

    // First index
    let _index1 = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    // Modify file
    File::create(&test_file)
        .unwrap()
        .write_all(b"int main() { return 1; }")
        .unwrap();

    // Incremental index - should detect change
    let (index2, _hash2) = FileIndex::index_project_incremental(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
        None,
    )
    .unwrap();

    assert_eq!(index2.files.len(), 1);
}

#[test]
fn test_incremental_select_new_files() {
    let temp_dir = TempDir::new().unwrap();
    File::create(temp_dir.path().join("test1.c")).unwrap();

    // First index
    let _index1 = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    // Add new file
    File::create(temp_dir.path().join("test2.c")).unwrap();

    // Incremental index - should include new file
    let (index2, _hash2) = FileIndex::index_project_incremental(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
        None,
    )
    .unwrap();

    assert_eq!(index2.files.len(), 2);
}

#[test]
fn test_incremental_select_removed_files() {
    let temp_dir = TempDir::new().unwrap();
    File::create(temp_dir.path().join("test1.c")).unwrap();
    File::create(temp_dir.path().join("test2.c")).unwrap();

    // First index
    let _index1 = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    // Remove a file
    std::fs::remove_file(temp_dir.path().join("test2.c")).unwrap();

    // Incremental index - should not include removed file
    let (index2, _hash2) = FileIndex::index_project_incremental(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
        None,
    )
    .unwrap();

    assert_eq!(index2.files.len(), 1);
    assert_eq!(index2.files[0].path.file_name().unwrap(), "test1.c");
}

#[test]
fn test_should_analyze_binary_file_excluded() {
    let temp_dir = TempDir::new().unwrap();

    // Create a file with binary content
    let test_file = temp_dir.path().join("test.dat");
    let binary_content = vec![0x00, 0x01, 0x02, 0xFF, 0xFE];
    File::create(&test_file)
        .unwrap()
        .write_all(&binary_content)
        .unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 0);
}

#[test]
fn test_should_analyze_symlink_skipped() {
    let temp_dir = TempDir::new().unwrap();

    // Create a real file
    let real_file = temp_dir.path().join("real.c");
    File::create(&real_file).unwrap();

    // Try to create symlink (may fail on some systems)
    let symlink_path = temp_dir.path().join("link.c");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_file, &symlink_path).ok();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    // Should only include the real file
    assert_eq!(index.files.len(), 1);
}

#[test]
fn test_should_analyze_hidden_files_excluded() {
    let temp_dir = TempDir::new().unwrap();

    File::create(temp_dir.path().join("test.c")).unwrap();
    File::create(temp_dir.path().join(".hidden.c")).unwrap();

    let index = FileIndex::index_project(
        temp_dir.path().to_str().unwrap(),
        &["c".to_string()],
        1024 * 1024,
        &[],
    )
    .unwrap();

    assert_eq!(index.files.len(), 1);
    assert_eq!(index.files[0].path.file_name().unwrap(), "test.c");
}
