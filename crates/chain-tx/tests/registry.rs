//! CHAIN-SPEC section 9: every number chain-tx and chain-state use lies in
//! the registry, under the registry's name where it names one, and every
//! result code and schema ID matches the spec's tables both ways.
//! `scripts/check_registry.py` checks it against the registry's own data
//! and the claims table, both pinned in vectors/manifest.json, and
//! its `--self-test` checks both invalid and valid changes. It needs
//! Python 3: the test tries `python3`, then `python`, as CI's steps do.
//! Where neither runs, the test fails, unless `CHAIN_TX_NO_PYTHON` is set
//! to say the check is knowingly skipped.

use std::path::Path;
use std::process::Command;

/// The first of `python3` and `python` that runs Python 3. On Windows the
/// Store's `python3` alias is on PATH but only prints how to install it.
fn python() -> Option<&'static str> {
    ["python3", "python"].into_iter().find(|p| {
        Command::new(p)
            .args(["-I", "-c", "import sys; print(sys.version_info[0])"])
            .output()
            .is_ok_and(|o| o.status.success() && o.stdout.starts_with(b"3"))
    })
}

fn run(python: &str, args: &[&str]) -> (bool, String) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let out =
        Command::new(python).arg("-I").arg("scripts/check_registry.py").args(args).current_dir(&root).output().unwrap();
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr))
}

#[test]
fn every_number_lies_in_the_registry() {
    let Some(python) = python() else {
        assert!(
            std::env::var_os("CHAIN_TX_NO_PYTHON").is_some(),
            "no Python 3 runs here, so scripts/check_registry.py cannot run; set CHAIN_TX_NO_PYTHON to skip it knowingly"
        );
        eprintln!("CHAIN_TX_NO_PYTHON is set: scripts/check_registry.py not run");
        return;
    };
    let (ok, text) = run(python, &[]);
    assert!(ok, "{python}: {text}");
    assert!(
        text.contains("lie in the registry")
            && text.contains("match the spec's tables both ways")
            && text.contains("the claims file passes the spec's own checks both ways (9.5)"),
        "{python}: {text}"
    );
    // Each planted breakage (a code moved within its range, two codes
    // swapped, a schema ID changed) makes the check fail.
    let (ok, text) = run(python, &["--self-test"]);
    assert!(ok, "{python}: {text}");
    assert!(text.contains("all 98 planted breakages caught and 6 planted pass"), "{python}: {text}");
    for case in ["a missing bridge action", "the storage cap omitted from the action entry"] {
        assert!(text.contains(&format!("{case}: caught")), "{python}: {text}");
    }
    for case in ["collides with a regular operation", "changes version", "removed"] {
        assert!(text.contains(&format!("a nested NETWORK action {case}: caught")), "{python}: {text}");
    }
}

/// The pinned claims file's numbers in `space` whose row is proposed (a
/// draft feature's claims, CHAIN-SPEC 9.5), after holding the file to its
/// columns, so a changed layout fails here and never reads as none.
fn proposed(space: &str) -> Vec<u32> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/spec/claims-specs.tsv");
    let text = std::fs::read_to_string(path).unwrap();
    let header: Vec<&str> = text.lines().next().unwrap_or_default().split('\t').take(6).collect();
    assert_eq!(header, ["space", "number", "name", "doc", "section", "status"], "claims-specs.tsv's columns");
    let number = |s: &str| match s.strip_prefix("0x") {
        Some(h) => u32::from_str_radix(h, 16).ok(),
        None => s.parse().ok(),
    };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let c: Vec<&str> = line.split('\t').collect();
        if c.len() < 6 || c[0] != space || c[5] != "proposed" {
            continue;
        }
        let (lo, hi) = c[1].split_once('-').unwrap_or((c[1], c[1]));
        if let (Some(lo), Some(hi)) = (number(lo), number(hi)) {
            out.extend(lo..=hi);
        }
    }
    out
}

/// chain-tx's proposed.rs (the numbers in use while the pinned spec has
/// them proposed) held to its rules, beside scripts/check_registry.py's:
/// each entry in a listable space and a proposed claim, its gate a listed
/// operation or schedule key; and no row of the first chain's table, the
/// switch included, runs a listed operation, registers a listed key, names
/// a listed key type in its definition, or a listed holder kind as a
/// transfer recipient kind. A holder kind's other ways open (chain-state's
/// `HolderKind::open_in_v1`, the code that writes balances) are read in the
/// family's code (proposed.rs).
#[test]
fn no_row_opens_a_listed_proposed_number() {
    use chain_tx::proposed::{IN_USE, SPACES};
    // The claims file's columns, held now, while the list may be empty.
    proposed("opType");
    let listed = |space: &str| -> Vec<u32> { IN_USE.iter().filter(|e| e.0 == space).map(|e| e.1).collect() };
    for &(space, x, (gspace, gx)) in IN_USE {
        assert!(SPACES.contains(&space), "{space} 0x{x:04X}: not a listable space");
        assert!(!(space == "schemaId" && (0x5300..0x5400).contains(&x)), "0x{x:04X}: a validator P2P schema ID");
        // The claims file names the SystemItem kinds' space systemKind.
        let claims_space = if space == "systemItem" { "systemKind" } else { space };
        assert!(proposed(claims_space).contains(&x), "{space} 0x{x:04X}: in no proposed claim of the pinned spec");
        let gate_listed = IN_USE.iter().any(|e| (e.0, e.1) == (gspace, gx));
        assert!(matches!(gspace, "opType" | "scheduleKey") && gate_listed, "{space} 0x{x:04X}: its gate");
    }
    let (ops, keys) = (listed("opType"), listed("scheduleKey"));
    let (key_types, holder_kinds) = (listed("keyType"), listed("holderKind"));
    for v in 1..=chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = chain_tx::versions::definition(v).unwrap();
        for (op, op_version) in &d.ops {
            assert!(!ops.contains(&u32::from(*op)), "rule version {v} runs listed 0x{op:04X} at {op_version}");
        }
        for k in chain_tx::params::registered_keys(v) {
            assert!(!keys.contains(&u32::from(*k)), "rule version {v} registers listed key 0x{k:04X}");
        }
        for t in d.key_types.iter().chain(&d.grantee_key_types) {
            assert!(!key_types.contains(&u32::from(*t)), "rule version {v} takes listed key type {t}");
        }
        for k in &d.transfer_recipient_kinds {
            assert!(!holder_kinds.contains(&u32::from(*k)), "rule version {v} pays listed holder kind {k}");
        }
    }
}
