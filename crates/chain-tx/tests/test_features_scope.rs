//! The test features stay out of every normal build. chain-tx's
//! `test-clock` (`Rules::faults_test_only`, `Schedule::new_l`, rule set L's
//! schedule) and `test-utils` (the signing helpers), chain-econ's
//! `test-values` (the settle's price tables and rule version 1's values by
//! name) and the `test-clock` features of chain-exec and chain-state
//! are for tests. A `[dev-dependencies]`
//! entry turns them on, which resolver 2 keeps out of every normal build,
//! so no node reaches a test-only check, builds a rule set L schedule or
//! names a settle price table. One tool, chain-fuzz, turns `test-clock` on
//! as a normal dependency (`FUZZ_ALLOWED`); every shipped build is per
//! package and never pulls it in, and CI's "The test-only gates hold in a
//! normal build" step compiles the workspace without it (`cargo check
//! --workspace --exclude chain-fuzz`), so the cfg gates are compiled shut.
//!
//! The check reads Cargo's own resolution, not the manifests' text, so
//! every form a manifest can take (a `[workspace.dependencies]` entry with
//! features, a dotted key, a target table, a member's feature or default
//! that forwards) is seen as Cargo resolves it. The test first runs
//! `cargo fetch --locked` once (`fetched`): `--target all` reads every
//! platform's dependencies, which a cargo home that has built only its own
//! platform lacks, as a fresh CI runner's does. Every run after it is
//! `$CARGO ... --offline --locked`, from the workspace root:
//! - `cargo metadata --no-deps`: every feature `TEST_FEATURES` names exists
//!   in its package's manifest, so a rename can't drop one out silently;
//! - `cargo tree --workspace --exclude chain-fuzz -e normal,build --target
//!   all`: the normal build of every other member together, the build CI's
//!   step makes; no feature of `TEST_FEATURES` is on in it. Without dev
//!   edges Cargo resolves features with no dev unit, as a normal build does;
//!   together, so the set is every member's own and more;
//! - the same for chain-fuzz alone: only `FUZZ_ALLOWED`;
//! - for each release package (`RELEASE`): no tool (`TOOLS`) in its normal
//!   graph, nor among its direct dependencies of any kind.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The features for tests alone: (package, feature). Each must be
/// declared in its package's manifest, so a rename can't drop one out of
/// the check (`declared`). chain-exec's `test-clock` forwards to chain-state
/// and chain-tx for the trial records and rule set L's schedule. On a tree
/// without chain-fuzz, chain-exec need not declare it yet.
const TEST_FEATURES: [(&str, &str); 5] = [
    ("chain-tx", "test-clock"),
    ("chain-tx", "test-utils"),
    ("chain-econ", "test-values"),
    ("chain-exec", "test-clock"),
    ("chain-state", "test-clock"),
];

/// The tool allowed a test feature in its normal graph, and which: rule
/// set L's clock, including chain-exec's two forwarded features. Its targets
/// build rule set L schedules and rule sets from normal code; it is a
/// tool, every shipped build is per package (build_release.py's and CI's
/// -p), which never pulls it into the graph, and CI's check of the
/// non-test build leaves it out (`--workspace --exclude chain-fuzz`).
const FUZZ: &str = "chain-fuzz";
const FUZZ_ALLOWED: [(&str, &str); 3] =
    [("chain-tx", "test-clock"), ("chain-exec", "test-clock"), ("chain-state", "test-clock")];

/// The packages a release ships, and the tools none of them may reach.
const RELEASE: [&str; 2] = ["validator", "validator-app"];
const TOOLS: [&str; 1] = [FUZZ];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

/// The lock's crates for every target, fetched once before the first
/// reading (`cargo fetch --locked`, which may use the network): `cargo tree
/// --target all` and `cargo metadata` need every platform's manifests, and
/// a cargo home filled by building one platform has only its own (a fresh
/// runner's lacks android_system_properties, fiat-crypto and the like).
/// One fetch, rather than dropping `--offline` from every reading, keeps
/// the readings themselves off the network and the same wherever they run.
fn fetched() {
    static FETCHED: std::sync::Once = std::sync::Once::new();
    FETCHED.call_once(|| {
        let out =
            Command::new(env!("CARGO")).args(["fetch", "--locked"]).current_dir(root()).output().expect("cargo runs");
        assert!(
            out.status.success(),
            "cargo fetch --locked:
{}",
            String::from_utf8_lossy(&out.stderr)
        );
    });
}

/// `cargo <args> --offline --locked` at the workspace root, after
/// `fetched`: its stdout, or a failure naming the command and Cargo's
/// message.
fn cargo(args: &[&str]) -> String {
    fetched();
    let out = Command::new(env!("CARGO"))
        .args(args)
        .args(["--offline", "--locked"])
        .current_dir(root())
        .output()
        .expect("cargo runs");
    assert!(out.status.success(), "cargo {}:\n{}", args.join(" "), String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).expect("utf-8")
}

/// The members, each with its declared features (`cargo metadata`).
fn members() -> Vec<(String, Vec<String>)> {
    let v: Value = serde_json::from_str(&cargo(&["metadata", "--format-version", "1", "--no-deps"])).unwrap();
    let ids: Vec<&str> = v["workspace_members"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
    v["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| ids.contains(&p["id"].as_str().unwrap()))
        .map(|p| {
            let features = p["features"].as_object().unwrap().keys().cloned().collect();
            (p["name"].as_str().unwrap().to_string(), features)
        })
        .collect()
}

/// A `cargo tree` over `select`'s normal and build edges on every target,
/// one line a package: (its name, the features it has there).
fn graph(select: &[&str]) -> Vec<(String, Vec<String>)> {
    let mut args = vec!["tree"];
    args.extend_from_slice(select);
    args.extend(["-e", "normal,build", "--target", "all", "--prefix", "none", "-f", "{p}|{f}"]);
    cargo(&args)
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let l = l.trim_end().trim_end_matches(" (*)");
            let (p, f) = l.split_once('|').unwrap_or_else(|| panic!("a tree line: {l}"));
            let name = p.split_whitespace().next().unwrap().to_string();
            (name, f.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
        })
        .collect()
}

/// The test features `g` has on, as "package/feature", less `allowed`.
fn test_features_in(g: &[(String, Vec<String>)], allowed: &[(&str, &str)]) -> Vec<String> {
    let mut on: Vec<String> = g
        .iter()
        .flat_map(|(p, fs)| fs.iter().map(move |f| (p.as_str(), f.as_str())))
        .filter(|&(p, f)| TEST_FEATURES.contains(&(p, f)) && !allowed.contains(&(p, f)))
        .map(|(p, f)| format!("{p}/{f}"))
        .collect();
    on.sort();
    on.dedup();
    on
}

/// Who turns `package`'s features on in the selection's normal graph, for
/// a failure's message (`cargo tree -i -e features`).
fn who(select: &[&str], package: &str) -> String {
    let mut args = vec!["tree"];
    args.extend_from_slice(select);
    args.extend(["-i", package, "-e", "normal,build,features", "--target", "all"]);
    cargo(&args)
}

/// Each named test feature declared by its package; chain-exec's
/// `test-clock` wherever chain-fuzz, whose allowance names it, is a member.
fn declared(all: &[(String, Vec<String>)]) -> Vec<String> {
    let fuzz = all.iter().any(|(m, _)| m == FUZZ);
    let mut bad = Vec::new();
    for (p, f) in TEST_FEATURES {
        match all.iter().find(|(name, _)| name == p) {
            None => bad.push(format!("{p} is not a member")),
            Some(_) if (p, f) == ("chain-exec", "test-clock") && !fuzz => {}
            Some((_, fs)) if !fs.iter().any(|x| x == f) => bad.push(format!("{p} declares no feature {f}")),
            Some(_) => {}
        }
    }
    bad
}

#[test]
fn test_features_stay_in_tests() {
    let all = members();
    assert!(all.iter().any(|(m, _)| m == "chain-tx") && all.len() > 10, "the workspace's members");
    let mut bad = declared(&all);
    // Every member's normal build but chain-fuzz's, together.
    let normal = ["--workspace", "--exclude", FUZZ];
    for x in test_features_in(&graph(&normal), &[]) {
        let p = x.split('/').next().unwrap();
        bad.push(format!("{x} in the normal build of the workspace without {FUZZ}:\n{}", who(&normal, p)));
    }
    // chain-fuzz alone, with its allowance.
    if all.iter().any(|(m, _)| m == FUZZ) {
        let fuzz = ["-p", FUZZ];
        for x in test_features_in(&graph(&fuzz), &FUZZ_ALLOWED) {
            let p = x.split('/').next().unwrap();
            bad.push(format!("{x} in {FUZZ}'s normal build, past its allowance:\n{}", who(&fuzz, p)));
        }
    }
    // The release packages: no tool in the normal graph, nor among the
    // direct dependencies, dev ones included.
    for r in RELEASE {
        assert!(all.iter().any(|(m, _)| m == r), "release package {r} is not a member");
        for (p, _) in graph(&["-p", r]) {
            if TOOLS.contains(&p.as_str()) {
                bad.push(format!("release package {r} reaches {p} through its normal dependencies"));
            }
        }
        let direct = cargo(&["tree", "-p", r, "-e", "all", "--target", "all", "--depth", "1", "--prefix", "none"]);
        for t in TOOLS {
            if direct.lines().any(|l| l.split_whitespace().next() == Some(t)) {
                bad.push(format!("release package {r} depends on {t}"));
            }
        }
    }
    assert!(bad.is_empty(), "test features in a normal build:\n{}", bad.join("\n"));
}

/// The reading on this workspace: a dev build has chain-tx's test features
/// on, so the graph above sees features; the normal one has none.
#[test]
fn the_graphs_are_cargos() {
    let dev = cargo(&["tree", "-p", "chain-tx", "-e", "normal,build,dev", "--prefix", "none", "-f", "{p}|{f}"]);
    let line = dev.lines().find(|l| l.starts_with("chain-tx ")).unwrap();
    assert!(line.contains("test-clock") && line.contains("test-utils"), "{line}");
    let normal = graph(&["-p", "chain-tx"]);
    let own = normal.iter().find(|(p, _)| p == "chain-tx").unwrap();
    assert!(own.1.is_empty(), "{own:?}");
    assert_eq!(test_features_in(&normal, &[]), Vec::<String>::new());
    let planted = vec![("chain-tx".to_string(), vec!["test-clock".to_string(), "x".to_string()])];
    assert_eq!(test_features_in(&planted, &[]), ["chain-tx/test-clock"]);
    assert_eq!(test_features_in(&planted, &FUZZ_ALLOWED), Vec::<String>::new());
}
