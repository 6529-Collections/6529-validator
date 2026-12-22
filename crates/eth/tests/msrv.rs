//! The crate's `rust-version` must be what its dependencies require: the
//! highest of the exact registry pins' published `rust-version` and of the
//! workspace crates it uses. ethverify (alloy 2.5.0) requires 1.94.1. Every
//! registry dependency must be pinned exactly.

/// (crate, exact pin in Cargo.toml, rust-version of that release; "0" for
/// a release that declares none, as sha2 0.10.9 and snap 1.1.2 do).
/// `[target.'cfg(windows)'.dependencies]` holds windows-registry 0.6.1,
/// which declares 1.82.
const PINNED: [(&str, &str, &str); 7] = [
    ("serde", "=1.0.230", "1.71"),
    ("serde_json", "=1.0.157", "1.71"),
    ("sha2", "=0.10.9", "0"),
    ("snap", "=1.1.2", "0"),
    ("ureq", "=3.4.2", "1.85"),
    ("webpki-root-certs", "=1.0.11", "1.71"),
    ("rustls-native-certs", "=0.8.3", "1.71"),
];

fn version(v: &str) -> Vec<u32> {
    v.split('.').map(|p| p.parse().unwrap_or_else(|_| panic!("version {v}"))).collect()
}

/// The registry dependencies of `[dependencies]` with their exact pins;
/// path dependencies are skipped.
fn pins(manifest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if !in_deps || line.is_empty() || line.starts_with('#') || line.contains("path =") {
            continue;
        }
        let (name, rest) = line.split_once('=').expect("a dependency line");
        let pin =
            rest.split('"').find(|s| s.starts_with('=')).unwrap_or_else(|| panic!("{name} is not pinned exactly"));
        out.push((name.trim().to_string(), pin.to_string()));
    }
    out
}

fn rust_version(manifest: &str) -> String {
    manifest
        .lines()
        .find_map(|l| l.trim().strip_prefix("rust-version = \"").map(|r| r.trim_end_matches('"').to_string()))
        .expect("a rust-version")
}

#[test]
fn rust_version_is_what_the_dependencies_require() {
    let manifest = include_str!("../Cargo.toml");
    let mut listed: Vec<(String, String)> = PINNED.iter().map(|(n, p, _)| (n.to_string(), p.to_string())).collect();
    let mut found = pins(manifest);
    listed.sort();
    found.sort();
    assert_eq!(found, listed, "Cargo.toml's pins and this table differ: update the table and rust-version");

    let ethverify = rust_version(include_str!("../../ethverify/Cargo.toml"));
    let required = PINNED.iter().map(|(_, _, v)| version(v)).chain(std::iter::once(version(&ethverify))).max().unwrap();
    let declared = version(env!("CARGO_PKG_RUST_VERSION"));
    assert_eq!(declared, required, "rust-version is not the highest its dependencies require");
}
