//! The page's own logic (assets/*.js) against made-up node answers: the
//! tests in tools/*.test.mjs, under Node's test runner, so `cargo test`
//! runs them with the rest. Without Node they are skipped, except in CI
//! (the `CI` variable set), where a missing Node fails the test.

use std::path::Path;
use std::process::Command;

#[test]
fn the_page_logic_tests_pass_under_node() {
    let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools");
    let node = std::env::var("NODE").unwrap_or_else(|_| "node".into());
    let found = Command::new(&node).arg("--version").output().is_ok_and(|o| o.status.success());
    if !found {
        assert!(std::env::var_os("CI").is_none(), "Node is needed for the page-logic tests ({node} not found)");
        eprintln!("node not found: the page-logic tests (crates/node-ui/tools/*.test.mjs) are skipped");
        return;
    }
    // Every tools/*.test.mjs, found here rather than listed, so no file can
    // be left out. Each file runs in its own process (Node's default): the
    // zone tests set the time zone before the page's modules load.
    let mut files: Vec<_> = std::fs::read_dir(&tools)
        .expect("tools/ is readable")
        .map(|e| e.expect("an entry of tools/").path())
        .filter(|p| p.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.ends_with(".test.mjs")))
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no *.test.mjs in {}", tools.display());
    let out = Command::new(&node).arg("--test").args(&files).output().expect("node runs");
    assert!(
        out.status.success(),
        "the page-logic tests failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
