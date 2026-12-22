//! CHAIN-SPEC section 6's records (`vectors.json` section "6", pinned in
//! chain-tx's `vectors/spec/chain-spec-vectors.json`): the families a fee
//! writes, FeeMarket, FeeShares, Balance, FeeSpend and a grant's FEE
//! budget among them, decode and encode back byte for byte, and the fee
//! log's and the mixed block's app trees have the roots the vectors give
//! before and after each step. At the reference FeeMarket's key is a
//! uint8 (4.3); this checks that the records section 6 writes are the ones
//! 4.3 defines.

use chain_state::records::{decode_key, decode_value, encode_key, encode_value};
use chain_state::tree::{RootClass, Tree};
use chain_tx::hash::{unhex, unhex32, B32};
use serde_json::Value as Json;

fn six() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Json = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["6"].clone()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

/// A record decodes to its family's fields and encodes back to the same
/// key and value bytes. Returns its family.
fn round_trip(key: &[u8], value: &[u8]) -> u16 {
    let (family, fields) = decode_key(key).unwrap_or_else(|e| panic!("key {key:02x?}: {e:?}"));
    assert_eq!(encode_key(family, fields).unwrap(), key);
    let v = decode_value(family, value).unwrap_or_else(|e| panic!("family 0x{family:04X}: {e:?}"));
    assert_eq!(encode_value(family, v).unwrap(), value, "family 0x{family:04X}");
    family
}

#[test]
fn the_fee_logs_records_and_roots() {
    let v = six();
    let mut families = std::collections::BTreeSet::new();
    families.extend(log_roots(&v["feeLog"], 19));
    families.extend(log_roots(&v["mixedBlock"], 3));
    // FeeShares and FeeMarket are written by fees alone; Balance, FeeSpend,
    // Capability (the FEE budget), Nonce and Receivable among the rest.
    use chain_state::keys::family;
    for f in [family::FEE_SHARES, family::BALANCE, family::FEE_SPEND, family::CAPABILITY] {
        assert!(families.contains(&f), "family 0x{f:04X} written");
    }
    // The KEEP and LEAVE log gives its changes without a starting tree.
    for s in v["keepLeaveDue"].as_array().unwrap() {
        for c in s["changes"].as_array().map(Vec::as_slice).unwrap_or_default() {
            let k = bytes(&c["stateKey"]);
            for side in ["before", "after"] {
                if let Some(x) = c[side].as_str() {
                    round_trip(&k, &unhex(x).unwrap());
                }
            }
        }
    }
}

/// A log's app tree before and after each of its `n` steps, the families
/// its steps write.
fn log_roots(log: &Json, n: usize) -> std::collections::BTreeSet<u16> {
    let mut tree = Tree::new();
    for r in log["initialRecords"].as_array().unwrap() {
        let (k, v) = (bytes(&r["stateKey"]), bytes(&r["valueBytes"]));
        round_trip(&k, &v);
        assert_eq!(chain_state::keys::class_of(&k), RootClass::App);
        tree.insert(&k, v).unwrap();
    }
    assert_eq!(tree.root(RootClass::App), b32(&log["initialAppStateRoot"]));
    let mut families = std::collections::BTreeSet::new();
    let steps = log["steps"].as_array().unwrap();
    assert_eq!(steps.len(), n);
    for s in steps {
        let name = s["step"].as_str().unwrap();
        for c in s["changes"].as_array().map(Vec::as_slice).unwrap_or_default() {
            let k = bytes(&c["stateKey"]);
            match c["after"].as_str() {
                Some(after) => {
                    let v = unhex(after).unwrap();
                    families.insert(round_trip(&k, &v));
                    tree.insert(&k, v).unwrap();
                }
                None => assert!(tree.remove(&k).unwrap(), "{name}: a deleted record existed"),
            }
            if let Some(before) = c["before"].as_str() {
                round_trip(&k, &unhex(before).unwrap());
            }
        }
        assert_eq!(tree.root(RootClass::App), b32(&s["appStateRoot"]), "{name}");
    }
    // A block's own root: its end writes FeeMarket (6.2).
    if let Some(root) = log.get("appStateRoot") {
        for r in log["feeMarketAfter"].as_array().unwrap() {
            tree.insert(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
        }
        assert_eq!(tree.root(RootClass::App), b32(root), "the block's root");
    }
    families
}

#[test]
fn fee_market_records() {
    let v = six();
    let mut n = 0;
    let mut check = |records: &Json| {
        for r in records.as_array().unwrap() {
            let f = round_trip(&bytes(&r["stateKey"]), &bytes(&r["valueBytes"]));
            assert_eq!(f, chain_state::keys::family::FEE_MARKET);
            n += 1;
        }
    };
    for c in v["ruleChanges"].as_array().unwrap() {
        check(&c["feeMarketBefore"]);
        check(&c["feeMarketAfter"]);
    }
    check(&v["field13"]["feeMarketBefore"]);
    check(&v["field13"]["feeMarketAfter"]);
    check(&v["mixedBlock"]["feeMarketAfter"]);
    assert_eq!(n, 32);
    // The key is FeeMarket[resourceId] for a uint16 id.
    assert_eq!(chain_state::keys::fee_market(3), vec![0x0A, 0x05, 0x03]);
}
