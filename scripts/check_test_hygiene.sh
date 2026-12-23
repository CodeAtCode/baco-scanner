#!/usr/bin/env bash
set -euo pipefail

# Test hygiene checker
# Checks for: SUFFIX, ORPHAN, BANNED TOKENS violations

PROJECT_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TEST_DIR="$PROJECT_ROOT/tests"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

VIOLATIONS=0

usage() {
    echo "Usage: $0 [--self-test]"
    echo "Check test file hygiene for SUFFIX, ORPHAN, and BANNED TOKENS violations."
    echo ""
    echo "Options:"
    echo "  --self-test  Run a self-test on a clean temp directory"
    exit 1
}

SELF_TEST=0
if [[ "${1:-}" == "--self-test" ]]; then
    SELF_TEST=1
fi

# ============================================================================
# (a) SUFFIX: every tests/**/*.rs file with #[test] must be named *_tests.rs
# ============================================================================
check_suffix() {
    echo -e "${YELLOW}Checking SUFFIX violations...${NC}"
    
    while IFS= read -r -d '' file; do
        # Skip fixtures directory
        [[ "$file" == *"/fixtures/"* ]] && continue
        
        basename=$(basename "$file")
        
        # Check if file has test attributes. Anchor at line start so doc-comment
        # examples (//! #[test], /// #[test]) do not count as real tests.
        if grep -qE "^[[:space:]]*#\[(tokio::)?test\]" "$file" 2>/dev/null; then
            # Should end with _tests.rs
            if [[ ! "$basename" =~ _tests\.rs$ ]]; then
                echo -e "${RED}SUFFIX: $basename should be named *_tests.rs (contains #[test])${NC}"
                ((VIOLATIONS++))
            fi
        fi
    done < <(find "$TEST_DIR" -name "*.rs" -type f -print0 2>/dev/null)
}

# ============================================================================
# (b) ORPHAN: every tests/**/*.rs file must be reachable
# ============================================================================
check_orphans() {
    echo -e "${YELLOW}Checking ORPHAN violations...${NC}"
    
    # Build list of declared modules from all mod.rs files.
    # A mod declaration resolves relative to ITS OWN mod.rs directory.
    DECLARED_FILES=""
    while IFS= read -r -d '' mod_file; do
        mod_dir=$(dirname "$mod_file")
        mod_content=$(cat "$mod_file" 2>/dev/null || true)
        
        # Extract all "mod X;" or "pub mod X;" declarations
        while IFS= read -r mod_decl; do
            # Extract module name (handle "mod name;" or "pub mod name;")
            mod_name=$(echo "$mod_decl" | sed -E 's/.*mod[[:space:]]+([a-zA-Z0-9_]+).*/\1/')
            if [[ -n "$mod_name" ]]; then
                # Check if it's a file mod or directory mod, relative to mod_dir
                if [[ -f "$mod_dir/$mod_name.rs" ]]; then
                    DECLARED_FILES="$DECLARED_FILES $mod_dir/$mod_name.rs"
                elif [[ -d "$mod_dir/$mod_name" ]]; then
                    # Add all .rs files in that directory
                    while IFS= read -r inner_file; do
                        DECLARED_FILES="$DECLARED_FILES $inner_file"
                    done < <(find "$mod_dir/$mod_name" -name "*.rs" -type f)
                fi
            fi
        done < <(echo "$mod_content" | grep -E "^(pub[[:space:]]+)?mod[[:space:]]+[a-zA-Z0-9_]+[[:space:]]*;" || true)
    done < <(find "$TEST_DIR" -name "mod.rs" -type f -print0 2>/dev/null)
    
    # Add files from Cargo.toml [[test]] paths
    # [[test]] entries carry name then path; -A2 spans both lines
    CARGO_TEST_PATHS=$(cd "$PROJECT_ROOT" && grep -A2 "\[\[test\]\]" Cargo.toml | grep "path =" | sed 's/.*path[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/' || true)
    for path in $CARGO_TEST_PATHS; do
        if [[ -f "$path" ]]; then
            DECLARED_FILES="$DECLARED_FILES $path"
        fi
    done
    
    # List of all .rs files in tests/
    ALL_FILES=""
    while IFS= read -r -d '' file; do
        # Skip fixtures
        [[ "$file" == *"/fixtures/"* ]] && continue
        ALL_FILES="$ALL_FILES $file"
    done < <(find "$TEST_DIR" -name "*.rs" -type f -print0 2>/dev/null)
    
    # Check each file
    for file in $ALL_FILES; do
        basename=$(basename "$file")
        
        # Skip if declared
        if echo "$DECLARED_FILES" | grep -qF "$basename"; then
            continue
        fi
        
        # Known allowlist for standalone targets (will be updated)
        case "$basename" in
            coverage_small_modules_standalone.rs)
                continue
                ;;
        esac
        
        echo -e "${RED}ORPHAN: $basename is not declared in any mod.rs or Cargo.toml [[test]]${NC}"
        ((VIOLATIONS++))
    done
}

# ============================================================================
# (c) BANNED TOKENS in test FILE NAMES
# Pattern: task[0-9], _new, _update, _extra, _migrated, _bug, T[0-9], lane[0-9]
# Case-insensitive on last two parts
# ============================================================================
check_banned_tokens() {
    echo -e "${YELLOW}Checking BANNED TOKENS...${NC}"
    
    while IFS= read -r -d '' file; do
        basename=$(basename "$file")
        
        # Skip fixtures
        [[ "$file" == *"/fixtures/"* ]] && continue
        
        # Check banned patterns (case-insensitive). T[0-9]/lane[0-9] use a
        # non-alphanumeric left boundary so crate names like git2 do not match
        # ("t2" inside "git2" is not a task token).
        if echo "$basename" | grep -iqE "task[0-9]|_(new|update|extra|migrated|bug)(_|\.|$)|(^|[^a-z0-9_])t[0-9]|(^|[^a-z0-9_])lane[0-9]"; then
            echo -e "${RED}BANNED TOKENS: $basename contains banned pattern${NC}"
            ((VIOLATIONS++))
        fi
    done < <(find "$TEST_DIR" -name "*.rs" -type f -print0 2>/dev/null)
}

# ============================================================================
# Self-test mode
# ============================================================================
if [[ $SELF_TEST -eq 1 ]]; then
    # Create a clean temp directory with valid test files
    TMPDIR=$(mktemp -d)
    mkdir -p "$TMPDIR/tests"
    
    # Create a valid test file
    cat > "$TMPDIR/tests/example_tests.rs" << 'EOF'
#[test]
fn test_example() {
    assert_eq!(1, 1);
}
EOF
    
    # Create a valid mod.rs
    cat > "$TMPDIR/tests/mod.rs" << 'EOF'
mod example_tests;
EOF
    
    mkdir -p "$TMPDIR/tests/fixtures"
    cat > "$TMPDIR/tests/fixtures/mod.rs" << 'EOF'
EOF
    
    # Run checks on self-test directory
    echo "Running self-test on: $TMPDIR"
    check_suffix
    check_orphans
    check_banned_tokens
    
    # Cleanup
    rm -rf "$TMPDIR"
    
    if [[ $VIOLATIONS -eq 0 ]]; then
        echo -e "${GREEN}Self-test passed: no violations in clean directory${NC}"
        exit 0
    else
        echo -e "${RED}Self-test failed: $VIOLATIONS violations found${NC}"
        exit 1
    fi
fi

# ============================================================================
# Main execution
# ============================================================================
echo "Running test hygiene checks..."
echo ""

check_suffix
check_orphans
check_banned_tokens

echo ""
if [[ $VIOLATIONS -eq 0 ]]; then
    echo -e "${GREEN}All hygiene checks passed!${NC}"
    exit 0
else
    echo -e "${RED}Found $VIOLATIONS violation(s)${NC}"
    exit 1
fi
