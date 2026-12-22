//! The crate's `rust-version` must be what its pinned dependencies require.
//!
//! The workspace declares Rust 1.85, but alloy-consensus and alloy-eips
//! 2.5.0 declare `rust-version = "1.94.1"`, so the crate cannot build on
//! 1.85. Each exact pin of `Cargo.toml` is listed here with the
//! `rust-version` its published manifest declares; bumping a pin without
//! updating this table fails, and so does a `rust-version` that is not the
//! highest of them. The transitive dependencies declare at most 1.90
//! (ruint 1.20.1; `cargo metadata`, 2026-10-14).

/// (crate, exact pin in Cargo.toml, rust-version of that release).
const PINNED: [(&str, &str, &str); 6] = [
    ("alloy-consensus", "=2.5.0", "1.94.1"),
    ("alloy-eips", "=2.5.0", "1.94.1"),
    ("alloy-primitives", "=1.7.3", "1.85"),
    ("alloy-rlp", "=0.3.16", "1.71"),
    ("alloy-trie", "=0.9.8", "1.85"),
    ("serde_json", "=1.0.157", "1.71"),
];

fn version(v: &str) -> Vec<u32> {
    v.split('.').map(|p| p.parse().unwrap_or_else(|_| panic!("version {v}"))).collect()
}

/// The `name = ... "=x.y.z"` pins of the `[dependencies]` section.
fn pins(manifest: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_deps = false;
    for line in manifest.lines().map(str::trim) {
        if line.starts_with('[') {
            in_deps = line == "[dependencies]";
            continue;
        }
        if !in_deps || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, rest) = line.split_once('=').expect("a dependency line");
        let pin =
            rest.split('"').find(|s| s.starts_with('=')).unwrap_or_else(|| panic!("{name} is not pinned exactly"));
        out.push((name.trim().to_string(), pin.to_string()));
    }
    out
}

#[test]
fn rust_version_is_what_the_pins_require() {
    let manifest = include_str!("../Cargo.toml");
    let mut listed: Vec<(String, String)> = PINNED.iter().map(|(n, p, _)| (n.to_string(), p.to_string())).collect();
    let mut found = pins(manifest);
    listed.sort();
    found.sort();
    assert_eq!(found, listed, "Cargo.toml's pins and this table differ: update the table and rust-version");

    let required = PINNED.iter().map(|(_, _, v)| version(v)).max().unwrap();
    let declared = version(env!("CARGO_PKG_RUST_VERSION"));
    assert_eq!(declared, required, "rust-version is not the highest rust-version of the pinned dependencies");
}
