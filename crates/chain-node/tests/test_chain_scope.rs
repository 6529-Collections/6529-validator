//! chain-block's `test-chain` feature, the test chain (`chain_block::testing`)
//! the engine's tests build on, stays out of every normal build. Only a
//! `[dev-dependencies]` entry turns it on, this crate's, and resolver 2
//! keeps a dev-dependency's features out of a normal build: so no node
//! builds the test chain's stand-in BLS or its genesis wallets.
//!
//! The check reads Cargo's own resolution, not the manifests' text, as
//! chain-tx's test_features_scope does for the core crates' test features.
//! It first runs `cargo fetch --locked` once, since `--target all` reads
//! every platform's dependencies; every reading after it is `$CARGO ...
//! --offline --locked` from the workspace root:
//! - `cargo metadata --no-deps`: chain-block declares the feature, so a
//!   rename can't drop it out of the check;
//! - `cargo tree -e normal,build --target all` of the workspace, of
//!   chain-block and of chain-node: chain-block never has the feature;
//! - the same of chain-node with dev edges: chain-block has it, so the
//!   reading sees the feature when it is on.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const PACKAGE: &str = "chain-block";
const FEATURE: &str = "test-chain";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().parent().unwrap().to_path_buf()
}

/// The lock's crates for every target, fetched once before the first
/// reading, which may use the network; the readings stay off it.
fn fetched() {
    static FETCHED: std::sync::Once = std::sync::Once::new();
    FETCHED.call_once(|| {
        let out =
            Command::new(env!("CARGO")).args(["fetch", "--locked"]).current_dir(root()).output().expect("cargo runs");
        assert!(out.status.success(), "cargo fetch --locked:\n{}", String::from_utf8_lossy(&out.stderr));
    });
}

/// `cargo <args> --offline --locked` at the workspace root: its stdout.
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

/// The features chain-block has on each line of `select`'s graph over
/// `edges`, on every target.
fn features(select: &[&str], edges: &str) -> Vec<Vec<String>> {
    let mut args = vec!["tree"];
    args.extend_from_slice(select);
    args.extend(["-e", edges, "--target", "all", "--prefix", "none", "-f", "{p}|{f}"]);
    cargo(&args)
        .lines()
        .map(|l| l.trim_end().trim_end_matches(" (*)"))
        .filter_map(|l| l.split_once('|'))
        .filter(|(p, _)| p.split_whitespace().next() == Some(PACKAGE))
        .map(|(_, f)| f.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
        .collect()
}

#[test]
fn the_test_chain_stays_in_tests() {
    let meta: Value = serde_json::from_str(&cargo(&["metadata", "--format-version", "1", "--no-deps"])).unwrap();
    let block = meta["packages"].as_array().unwrap().iter().find(|p| p["name"] == PACKAGE).expect("chain-block");
    assert!(block["features"].as_object().unwrap().contains_key(FEATURE), "chain-block declares {FEATURE}");
    for select in [&["--workspace"][..], &["-p", PACKAGE], &["-p", "chain-node"]] {
        let lines = features(select, "normal,build");
        assert!(!lines.is_empty(), "{select:?} reaches {PACKAGE}");
        let on: Vec<_> = lines.iter().filter(|f| f.iter().any(|x| x == FEATURE)).collect();
        if !on.is_empty() {
            let mut why = vec!["tree"];
            why.extend_from_slice(select);
            why.extend(["-i", PACKAGE, "-e", "normal,build,features", "--target", "all"]);
            panic!("{PACKAGE}/{FEATURE} in the normal build of {select:?}:\n{}", cargo(&why));
        }
    }
    // With dev edges chain-node's tests turn it on, and the reading sees it.
    let dev = features(&["-p", "chain-node"], "normal,build,dev");
    assert!(dev.iter().any(|f| f.iter().any(|x| x == FEATURE)), "{dev:?}");
}
