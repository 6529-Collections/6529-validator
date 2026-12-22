//! The Rust tree against the Python reference (`reference/state_tree.py`,
//! output in `vectors/state-tree.json`), and the state keys against
//! CHAIN-SPEC's own vectors.

use chain_state::keys::{self, HolderKind};
use chain_state::proof::ProofError;
use chain_state::proof::TreeProof;
use chain_state::tree::{RootClass, Tree};
use chain_state::{State, StateCommitment, StateView, StateWrite};
use chain_tx::hash::{tag, unhex, unhex32, B32};
use serde_json::Value;

fn load(path: &str) -> Value {
    let p = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{p}: {e}"))).unwrap()
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

#[test]
fn tags() {
    let v = load("vectors/state-tree.json");
    assert_eq!(b32(&v["tags"]["path"]), tag("6529.StatePath.v1"));
    assert_eq!(b32(&v["tags"]["leaf"]), tag("6529.StateLeaf.v1"));
    assert_eq!(b32(&v["tags"]["node"]), tag("6529.StateNode.v1"));
}

#[test]
fn trees_and_proofs_match_the_reference() {
    let v = load("vectors/state-tree.json");
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    let mut proofs = 0;
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let class = RootClass::from_u8(c["class"].as_u64().unwrap() as u8).unwrap();
        let mut t = Tree::new();
        match c.get("ops") {
            // A sequence of writes, then the root of what remains.
            Some(ops) => {
                for op in ops.as_array().unwrap() {
                    let op = op.as_array().unwrap();
                    match op[0].as_str().unwrap() {
                        "set" => {
                            t.insert(&bytes(&op[1]), bytes(&op[2])).unwrap();
                        }
                        "delete" => {
                            assert!(t.remove(&bytes(&op[1])).unwrap(), "{id}");
                        }
                        other => panic!("{other}"),
                    }
                }
            }
            None => {
                for e in c["entries"].as_array().unwrap() {
                    t.insert(&bytes(&e[0]), bytes(&e[1])).unwrap();
                }
            }
        }
        assert_eq!(t.len(), c["n"].as_u64().unwrap(), "{id}");
        assert_eq!(t.top_hash(), b32(&c["top"]), "{id}");
        let root = t.root(class);
        assert_eq!(root, b32(&c["root"]), "{id}");
        for p in c["proofs"].as_array().unwrap() {
            let key = bytes(&p["key"]);
            let mine = t.prove(class, &key).unwrap();
            assert_eq!(mine.depth as u64, p["depth"].as_u64().unwrap(), "{id}");
            assert_eq!(mine.terminal as u64, p["terminal"].as_u64().unwrap(), "{id}");
            assert_eq!(mine.value, p["value"].as_str().map(|s| unhex(s).unwrap()), "{id}");
            let other = p["other"].as_array().map(|o| (b32(&o[0]), b32(&o[1])));
            assert_eq!(mine.other, other, "{id}");
            assert_eq!(mine.bitmap, b32(&p["bitmap"]), "{id}");
            let sibs: Vec<B32> = p["siblings"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!(mine.siblings, sibs, "{id}");
            assert_eq!(mine.verify(&root), Ok(()), "{id}");
            assert_eq!(TreeProof::decode(&mine.encode()).as_ref(), Some(&mine));
            proofs += 1;
        }
    }
    assert_eq!(proofs, 40);
}

#[test]
fn state_commitment_matches_the_reference() {
    let v = load("vectors/state-tree.json");
    let f = &v["stateCommitment"]["fields"];
    let u = |k: &str| f[k].as_u64().unwrap();
    let c = StateCommitment {
        network_id: b32(&f["networkId"]),
        rule_version: u("ruleVersion") as u32,
        height: u("height"),
        native_time: u("nativeTime"),
        epoch: u("epoch"),
        app_state_root: b32(&f["appStateRoot"]),
        registration_root: b32(&f["registrationRoot"]),
        tdh_accounting_root: b32(&f["tdhAccountingRoot"]),
        tdh_export_hash: b32(&f["tdhExportHash"]),
        tdh_export_acc: b32(&f["tdhExportAcc"]),
        eth_input_root: b32(&f["ethInputRoot"]),
        roster_root: b32(&f["rosterRoot"]),
        next_roster_root: b32(&f["nextRosterRoot"]),
        next_roster_height: u("nextRosterHeight"),
        outbox_root: b32(&f["outboxRoot"]),
        tx_history_acc: b32(&f["txHistoryAcc"]),
        rule_schedule_root: b32(&f["ruleScheduleRoot"]),
    };
    assert_eq!(c.hash(), b32(&v["stateCommitment"]["hash"]));
}

#[test]
fn two_trees_in_one_state_match_their_cases() {
    // The 64-key case and the registration case, written into one State:
    // each root is its own case's.
    let v = load("vectors/state-tree.json");
    let cases = v["cases"].as_array().unwrap();
    let by_id = |id: &str| cases.iter().find(|c| c["id"] == id).unwrap();
    let mut s = State::new();
    for id in ["64 keys", "registration tree"] {
        for e in by_id(id)["entries"].as_array().unwrap() {
            s.set(&bytes(&e[0]), bytes(&e[1])).unwrap();
        }
    }
    let (app, reg) = s.roots();
    assert_eq!(app, b32(&by_id("64 keys")["root"]));
    assert_eq!(reg, b32(&by_id("registration tree")["root"]));
    let e = &by_id("64 keys")["entries"][0];
    assert_eq!(s.get(&bytes(&e[0])).unwrap(), Some(bytes(&e[1])));
}

#[test]
fn chain_spec_number_keys_and_holder_kinds() {
    let v = load("../chain-tx/vectors/spec/chain-spec-vectors.json");
    let n = &v["1"]["numbers"];
    let zero = [0u8; 32];
    assert_eq!(keys::number_counter(1, &zero), bytes(&n["counterKey(PRINCIPAL)"]));
    assert_eq!(keys::number_to_id(2, &zero, 1), bytes(&n["numberToIdKey(ASSET, 1)"]));
    let fake = chain_tx::ids::asset_fake6529();
    assert_eq!(keys::id_to_number(2, &zero, &fake), bytes(&n["idToNumberKey(ASSET, fake6529)"]));
    let k = bytes(&n["counterKey(SESSION_KEY, principal)"]);
    let principal: B32 = k[3..].try_into().unwrap();
    assert_eq!(keys::number_counter(6, &principal), k);
    let kinds = v["1"]["holderKinds"].as_object().unwrap();
    let mut codes: Vec<u8> = kinds.keys().map(|n| n.parse().unwrap()).collect();
    codes.sort_unstable();
    assert_eq!(codes, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 23, 24, 27]);
    for (num, name) in kinds {
        let kind = HolderKind::from_u8(num.parse().unwrap()).unwrap();
        let mine = format!("{kind:?}");
        let theirs: String =
            name.as_str().unwrap().split('_').map(|w| w[..1].to_owned() + &w[1..].to_lowercase()).collect();
        assert_eq!(mine, theirs, "{num}");
    }
}

#[test]
fn the_references_rejections_are_rejected() {
    // Proofs the Python reference refuses: the class of another tree, a
    // listed EMPTY sibling, a bitmap bit at the depth, a registration key
    // proved absent from the app tree.
    let v = load("vectors/state-tree.json");
    let rejections = v["rejections"].as_array().unwrap();
    assert_eq!(rejections.len(), 4);
    for r in rejections {
        let name = r["name"].as_str().unwrap();
        let p = TreeProof {
            root: r["cls"].as_u64().unwrap() as u8,
            n: r["n"].as_u64().unwrap(),
            top: b32(&r["top"]),
            state_key: bytes(&r["key"]),
            value: r["value"].as_str().map(|s| unhex(s).unwrap()),
            depth: r["depth"].as_u64().unwrap() as u16,
            terminal: r["terminal"].as_u64().unwrap() as u8,
            other: r["other"].as_array().map(|o| (b32(&o[0]), b32(&o[1]))),
            bitmap: b32(&r["bitmap"]),
            siblings: r["siblings"].as_array().unwrap().iter().map(b32).collect(),
        };
        let rule = match name {
            "the class of another tree" => ProofError::WrongTree,
            "a listed EMPTY sibling" => ProofError::ZeroSibling,
            "a bitmap bit at the depth" => ProofError::BitmapBelow,
            "a registration key proved absent from the app tree" => ProofError::WrongTree,
            other => panic!("a rejection this test doesn't name: {other}"),
        };
        assert_eq!(p.verify(&b32(&r["root"])), Err(rule), "{name}");
    }
}

/// The Python reference checked CHAIN-SPEC's section-4 proofs and refused
/// proofs on its own: every proof held, and each refusal was refused by
/// the rule the spec names.
#[test]
fn the_reference_agrees_on_the_specs_proofs() {
    let v = load("vectors/state-tree.json");
    let spec_path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let spec: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(spec_path).unwrap()).unwrap();
    let s4 = &spec["4"];
    let names = |a: &serde_json::Value| -> Vec<String> {
        a.as_array().unwrap().iter().map(|x| x["name"].as_str().unwrap().to_string()).collect()
    };
    let mine: Vec<String> =
        v["spec"]["proofs"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
    assert_eq!(mine, names(&s4["proofs"]));
    let refusals = v["spec"]["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), s4["proofRefusals"].as_array().unwrap().len());
    for (py, theirs) in refusals.iter().zip(s4["proofRefusals"].as_array().unwrap()) {
        assert_eq!(py["name"], theirs["name"]);
        assert_eq!(py["rule"], theirs["rule"], "{}", theirs["name"]);
    }
}
