//! The handle corrections' stateless vectors (`vectors-handle-fix.json`,
//! made by the reference's `vectors_handle_fix.py` from `handle_fix.py` at
//! the reference, P61 "Handle corrections: rule version 13";
//! the fixture manifest pins the copy), replayed against chain-tx:
//!
//! - the key and the file's schema tag;
//! - `file`: the two-entry file's bytes, size and hash from its entries;
//! - `startCheck`: every file the cases carry decodes and passes the rules
//!   exactly when the case is not refused with field 9;
//! - `schedule`: 3.2's rule for the key over each schedule, the first
//!   entry that breaks it.
//!
//! The stateful groups (`units`, `run`, `handleFixImport`, the start check
//! with its fields and `filesNeeded`) run in chain-exec
//! (`import::handle_fix`'s vectors test).

use chain_tx::handle_fix::{self as hf, EntryHashes, HandleFix};
use chain_tx::hash::{unhex, unhex32, ZERO32};
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-handle-fix.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn h32(j: &Json) -> [u8; 32] {
    unhex32(s(j)).unwrap_or_else(|| panic!("not a bytes32: {j}"))
}

/// Field 9 of 0x2C27 as P40 2.6's detail gives it.
const FIELD_9: u64 = 9 << 16;

#[test]
fn the_key_and_the_schema_tag() {
    let v = file();
    assert_eq!(s(&v["key"]), "0x0695");
    assert_eq!(chain_tx::params::HANDLE_FIX_FILE_HASH, 0x0695);
    assert_eq!(s(&v["schemaTag"]), format!("0x{:04X}", hf::HANDLE_FIX_SCHEMA));
}

#[test]
fn the_file_and_its_hash() {
    let v = file();
    let f = &v["file"];
    let fixes: Vec<HandleFix> = f["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| HandleFix { principal: h32(&e[0]), handle: s(&e[1]).to_string() })
        .collect();
    let raw = hf::encode(&fixes);
    assert_eq!(Some(raw.clone()), unhex(s(&f["bytes"])));
    assert_eq!(raw.len() as u64, f["size"].as_u64().unwrap());
    assert_eq!(hf::file_hash(&raw), h32(&f["handleFixFileHash"]));
    assert_eq!(hf::read(&raw), Ok(fixes));
}

#[test]
fn each_carried_file_passes_the_rules_exactly_when_not_refused_with_field_9() {
    let v = file();
    let cases = v["startCheck"].as_array().unwrap();
    assert_eq!(cases.len(), 12);
    for c in cases {
        let name = s(&c["case"]);
        let Some(bytes) = c["bytes"].as_str() else {
            assert_eq!(c["detail"].as_u64(), Some(8 << 16), "{name}: no file, field 8");
            continue;
        };
        let raw = unhex(bytes).unwrap();
        let broken = c["detail"].as_u64() == Some(FIELD_9);
        assert_eq!(hf::read(&raw).is_err(), broken, "{name}");
    }
}

#[test]
fn the_schedule_rule_for_the_key() {
    let v = file();
    let cases = v["schedule"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = s(&c["case"]);
        let hash = |e: &Json, k: &str| e.get(k).map_or(ZERO32, h32);
        let entries: Vec<EntryHashes> = c["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| EntryHashes {
                rule_version: e["ruleVersion"].as_u64().unwrap() as u32,
                import_file_hash: hash(e, "importFileHash"),
                handle_fix_file_hash: hash(e, "handleFixFileHash"),
            })
            .collect();
        let want = c["firstBroken"].as_u64().map(|i| i as usize);
        assert_eq!(hf::first_broken(&entries), want, "{name}");
    }
}
