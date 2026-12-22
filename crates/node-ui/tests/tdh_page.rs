//! Check the compiled TDH guide independently of its Python renderer.

use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn page() -> &'static str {
    std::str::from_utf8(node_ui::assets::get("tdh.html").expect("tdh.html is compiled in").bytes).unwrap()
}

fn meta<'a>(html: &'a str, name: &str) -> &'a str {
    let prefix = format!("<meta name=\"{name}\" content=\"");
    assert_eq!(html.matches(&prefix).count(), 1, "expected one {name}");
    html.split_once(&prefix).unwrap().1.split_once('"').unwrap().0
}

fn files_under(dir: &Path, extension: &str, out: &mut Vec<String>) {
    for entry in std::fs::read_dir(root().join(dir)).unwrap() {
        let entry = entry.unwrap();
        let path = dir.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            files_under(&path, extension, out);
        } else if kind.is_file() && path.extension().is_some_and(|suffix| suffix == extension) {
            out.push(path.to_str().unwrap().replace('\\', "/"));
        }
    }
}

/// As in tools/tdhpage/build.py, sort paths by UTF-8 bytes. Include the length
/// and original bytes of every input, even a deliberately malformed test case.
fn source_digest() -> String {
    let mut paths = vec![];
    for (dir, extension) in [
        ("crates/tdh-core/src", "rs"),
        ("crates/tdh-b/src", "rs"),
        ("vectors/tdh", "json"),
        ("vectors/tdh-no-vector", "json"),
        ("vectors/tdh-v15", "json"),
        ("vectors/tdh-v15-no-vector", "json"),
    ] {
        let count = paths.len();
        files_under(Path::new(dir), extension, &mut paths);
        assert!(paths.len() > count, "missing inputs under {dir}");
    }
    for path in [
        "crates/node-ui/assets/tdh.js",
        "crates/node-ui/assets/tdh.css",
        "tools/tdhpage/build.py",
        "tools/tdhpage/audit.json",
        "tools/tdhpage/calculation.md",
        "tools/tdhpage/figures.html",
        "tools/tdhpage/holders.html",
    ] {
        paths.push(path.to_owned());
    }
    paths.sort();
    let mut hash = Sha256::new();
    for name in paths {
        let content = std::fs::read(root().join(&name)).unwrap();
        hash.update(format!("{name}\n{}\n", content.len()).as_bytes());
        hash.update(content);
    }
    format!("{:x}", hash.finalize())
}

#[test]
fn the_page_is_built_from_the_files_in_the_tree() {
    assert_eq!(
        meta(page(), "tdh-source-sha256"),
        source_digest(),
        "assets/tdh.html is stale. Run python tools/tdhpage/build.py"
    );
}

#[test]
fn the_installed_page_matches_its_digest() {
    let bytes = std::fs::read(root().join("crates/node-ui/assets/tdh.html")).unwrap();
    assert!(page().as_bytes() == bytes.as_slice(), "the embedded TDH guide differs from the file on disk");
    let stamp = std::fs::read_to_string(root().join("tools/tdhpage/page.sha256")).unwrap();
    assert_eq!(stamp, format!("{:x}\n", Sha256::digest(page().as_bytes())));
}

#[test]
fn every_audited_theorem_has_its_place() {
    // This checks the names in the index. It makes no claim about formal verification.
    let bytes = std::fs::read(root().join("tools/tdhpage/audit.json")).unwrap();
    let groups: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let html = page();
    let mut names = vec![];
    for group in groups.as_array().unwrap() {
        for entry in group["entries"].as_array().unwrap() {
            let name = entry["name"].as_str().unwrap();
            let article = format!("<article class=\"thm\" id=\"t-{name}\">");
            assert_eq!(html.matches(&article).count(), 1, "expected one card for {name}");
            names.push(name);
        }
    }
    names.sort();
    names.dedup();
    assert_eq!(names.len(), 127);
    assert_eq!(html.matches("<article class=\"thm\"").count(), names.len());
    let list = names.join("\n") + "\n";
    assert_eq!(
        format!("{:x}", Sha256::digest(list.as_bytes())),
        "21a3326a8aecf64f1c8f2fdc708856d17e2b443d690165df040b18abcd0478af"
    );
}

#[test]
fn the_page_runs_no_inline_script_or_style() {
    let html = page().to_ascii_lowercase();
    assert_eq!(html.matches("<script").count(), 1);
    assert_eq!(html.matches("<script src=\"/assets/tdh.js\"></script>").count(), 1);
    for bad in [" onclick=", " onload=", " style=", "<style", "javascript:", "http://", "https://"] {
        assert!(!html.contains(bad), "tdh.html contains {bad}");
    }
}
