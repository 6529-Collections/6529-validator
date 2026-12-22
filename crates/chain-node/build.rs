//! The genesis slot (src/genesis.rs). A release that starts the chain is
//! built with its genesis files, `network-id`, `roster`, `schedule` and
//! `left-out`, in the folder `GENESIS_SLOT_DIR` names, outside the tree,
//! since the roster and `left-out` hold real wallet addresses; the tree
//! commits only `genesis.hashes`. This build compiles the files in
//! (`cfg(genesis_slot)`) and fails when they don't match the committed
//! hashes (src/slot_check.rs, which the crate's tests run too).
//!
//! Without `GENESIS_SLOT_DIR` the crate's own `genesis/` folder is read,
//! whose whole files git ignores: tests and devnets. With none of the
//! files the chain ships dormant, except under `GENESIS_REQUIRED=1`, which
//! the release workflow sets: then the build stops. With some but not all,
//! or with files and no genesis.hashes, the build stops.

use std::path::{Path, PathBuf};

use tiny_keccak::{Hasher, Keccak};

#[path = "src/slot_check.rs"]
mod slot_check;

fn keccak_hex(bytes: &[u8]) -> String {
    let mut k = Keccak::v256();
    let mut out = [0u8; 32];
    k.update(bytes);
    k.finalize(&mut out);
    out.iter().map(|b| format!("{b:02x}")).collect()
}

fn main() {
    println!("cargo::rustc-check-cfg=cfg(genesis_slot)");
    println!("cargo::rustc-check-cfg=cfg(genesis_hashes)");
    println!("cargo::rerun-if-env-changed=GENESIS_SLOT_DIR");
    println!("cargo::rerun-if-env-changed=GENESIS_REQUIRED");
    let tree = Path::new(env!("CARGO_MANIFEST_DIR")).join("genesis");
    let dir = std::env::var_os("GENESIS_SLOT_DIR").map_or_else(|| tree.clone(), PathBuf::from);
    let required = std::env::var("GENESIS_REQUIRED").is_ok_and(|v| v == "1");
    let hashes_path = tree.join("genesis.hashes");
    let imports = slot_check::IMPORT_FILES.iter().map(|f| dir.join(f));
    for p in slot_check::FILES.iter().map(|f| dir.join(f)).chain([hashes_path.clone(), dir.clone()]).chain(imports) {
        println!("cargo::rerun-if-changed={}", p.display());
    }
    let hashes = std::fs::read_to_string(&hashes_path).ok();
    if hashes.is_some() {
        println!("cargo::rustc-cfg=genesis_hashes");
    }
    match slot_check::check(&dir, hashes.as_deref(), required, &keccak_hex) {
        Ok(true) => {}
        Ok(false) => {
            write_imports("&[]");
            return;
        }
        Err(why) => panic!("the genesis slot: {why}"),
    }
    println!("cargo::rustc-cfg=genesis_slot");
    println!("cargo::rustc-env=CHAIN_GENESIS_SLOT={}", dir.display());
    // P61 1.14: each import's file the slot holds, such as the Identities
    // v1 file a release whose schedule sets importFileHash carries. The
    // node's start check holds each to its schedule hash and its rules.
    let mut listed = String::from("&[");
    for f in slot_check::IMPORT_FILES {
        let p = dir.join(f);
        if p.is_file() {
            listed.push_str(&format!("({f:?}, include_bytes!({:?})), ", p.display().to_string()));
        }
    }
    // P61 "Handle corrections: rule version 13": each handle fixes file the
    // slot holds, `handleFixes-` and its keccak256, in name order, once it
    // passes slot_check::handle_fix_files (its name its hash, Handle fixes
    // v1's rules); any file that fails stops the build. None is needed for
    // a build: the start check reads one only when the node's starting
    // state needs it.
    let fixes = slot_check::handle_fix_files(&dir, &keccak_hex)
        .unwrap_or_else(|why| panic!("the genesis slot's handle fixes files: {why}"));
    for f in fixes {
        let p = dir.join(&f);
        if p.is_file() {
            listed.push_str(&format!("({f:?}, include_bytes!({:?})), ", p.display().to_string()));
        }
    }
    listed.push(']');
    write_imports(&listed);
}

/// OUT_DIR/imports.rs: the imports' files the slot holds, as `genesis.rs`
/// includes them.
fn write_imports(list: &str) {
    let out = PathBuf::from(std::env::var_os("OUT_DIR").expect("cargo sets OUT_DIR")).join("imports.rs");
    let text = format!(
        "/// The imports' files this build carries (build.rs).\npub const IMPORTS_CARRIED: &[(&str, &[u8])] = {list};\n"
    );
    std::fs::write(&out, text).expect("OUT_DIR/imports.rs");
}
