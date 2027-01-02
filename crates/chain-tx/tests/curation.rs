//! Curation (P61 "Curation", proposed), chain-tx's part, against the
//! spec's vectors (the reference's vectors-curation.json, written by
//! its `vectors_curation.py`, in `vectors/spec/`): step 1 at rule versions 16 to
//! 19, step 6 in field order, the four operations' EIP-712 types, a body
//! of each with its CE and hashStruct, and the prices. Signer rules at step
//! 5: wallet-only, a principal, no grant. The class at step 9: EVERYDAY for
//! a wallet with its own rules (1.29), and none under an identity's policy
//! (1.30). chain-exec's tests/curation_vectors.rs replays the handlers'
//! log.
//!
//! Step 1 uses the first chain's declared rows 16 through 19. At 19 the
//! complete joint definition applies only on the first chain. The earlier
//! fixture on the validator network remains a refusal case. Tests of the
//! four operations in isolation use Rules::curation_over_row_7.

mod common;

use chain_tx::codes::{self, Reject};
use chain_tx::curation::{self, CurationClose, CurationCreate, CurationEntrySet, CurationReplace};
use chain_tx::envelope::{admit, Admitted, SignedTx};
use chain_tx::hash::{address_word, unhex, unhex32, B32, ZERO32};
use chain_tx::ids::{NETWORK_ID_CHAIN_1, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{code, CapabilityGrant, Op};
use chain_tx::schema::{registry, Ty};
use chain_tx::wallet_rules::{self as wr, WalletOp};
use chain_tx::wave_ops::GroupRef;
use chain_tx::{work, Rules, TxHeader};
use common::v1::*;
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-curation.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The vector group `<name>`.
fn group(name: &str) -> Json {
    let g = vectors()[name].clone();
    assert!(!g.is_null(), "no {name}");
    g
}

fn b32(j: &Json) -> B32 {
    unhex32(j.as_str().unwrap()).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

fn key(j: &Json) -> [u8; 16] {
    bytes(j).try_into().expect("16 bytes")
}

fn int<T: TryFrom<u64>>(j: &Json) -> T {
    T::try_from(j.as_u64().unwrap()).unwrap_or_else(|_| panic!("{j}: out of range"))
}

fn group_ref(j: &Json) -> GroupRef {
    GroupRef { group_id: b32(&j["groupId"]), version: int(&j["version"]) }
}

/// The operation a vector names, with its body from `f`, the body's
/// fields by their schema names.
fn op_of(name: &str, f: &Json) -> Op {
    match name {
        "CURATION_CREATE" => Op::CurationCreate(CurationCreate {
            wave_id: b32(&f["waveId"]),
            expected_version: int(&f["expectedVersion"]),
            curators: group_ref(&f["curators"]),
            metadata_cid: bytes(&f["metadataCid"]),
            order_key: key(&f["orderKey"]),
        }),
        "CURATION_REPLACE" => Op::CurationReplace(CurationReplace {
            curation_id: b32(&f["curationId"]),
            expected_version: int(&f["expectedVersion"]),
            curators: group_ref(&f["curators"]),
            metadata_cid: bytes(&f["metadataCid"]),
            order_key: key(&f["orderKey"]),
        }),
        "CURATION_CLOSE" => Op::CurationClose(CurationClose {
            curation_id: b32(&f["curationId"]),
            expected_version: int(&f["expectedVersion"]),
        }),
        "CURATION_ENTRY_SET" => Op::CurationEntrySet(CurationEntrySet {
            curation_id: b32(&f["curationId"]),
            expected_curation_version: int(&f["expectedCurationVersion"]),
            item_id: b32(&f["itemId"]),
            act: int(&f["act"]),
            expected_version: int(&f["expectedVersion"]),
            order_key: key(&f["orderKey"]),
        }),
        other => panic!("an operation {other}"),
    }
}

/// The four, by the vectors' names: (name, code, body type).
const FOUR: [(&str, u16, &str); 4] = [
    ("CURATION_CREATE", code::CURATION_CREATE, "CurationCreateBody"),
    ("CURATION_REPLACE", code::CURATION_REPLACE, "CurationReplaceBody"),
    ("CURATION_CLOSE", code::CURATION_CLOSE, "CurationCloseBody"),
    ("CURATION_ENTRY_SET", code::CURATION_ENTRY_SET, "CurationEntrySetBody"),
];

/// The reference's good body of an operation (`good_bodies`), as the
/// `bodies` group gives it.
fn good(name: &str) -> Op {
    let body = FOUR.iter().find(|o| o.0 == name).unwrap().2;
    op_of(name, &group("bodies")[body]["fields"])
}

/// A rule set that runs every operation curation needs but its own four.
fn before() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

fn opened() -> Rules {
    Rules::curation_over_row_7(NETWORK_ID_VALIDATOR_2)
}

/// The first chain's rule set at row `v`, as a schedule's entries raise it
/// (`versions::FIRST_CHAIN`, each row's definition and entry).
fn row(network: B32, v: u32) -> Rules {
    let mut r = Rules::v1(network);
    for at in 1..=v {
        r.version = at;
        if let Some(d) = chain_tx::versions::definition(at) {
            r.define(d);
        }
        if let Some(p) = chain_tx::versions::entry_params(at) {
            assert!(r.apply_params(&p).is_ok(), "rule version {at}'s entry applies");
        }
    }
    if v == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = chain_tx::ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    r
}

fn signed_for(rules: &Rules, op: &Op) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header: TxHeader { rule_version: rules.version, ..header() },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(wallet().entry(&id));
    tx.encode().unwrap()
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

fn outcome(r: Result<(), Reject>) -> (u16, u32) {
    r.map_or_else(|e| (e.code, e.detail), |()| (0, 0))
}

/// `step1`: rule versions 16 and 17 refuse each of the four 0x0107, detail
/// 0, before its body. Rows 18 and 19 admit it, decoded as signed. The
/// last row also needs the complete joint definition on the first chain.
#[test]
fn step_1() {
    let cases = group("step1");
    let cases = cases.as_array().unwrap();
    let versions: Vec<u64> = cases.iter().map(|c| c["ruleVersion"].as_u64().unwrap()).collect();
    assert_eq!(versions, [16, 17, 18, 19], "the vector's rule versions");
    assert_eq!(u64::from(curation::RULE_VERSION), versions[2], "the opening rule version");
    let sets = [16, 17, 18, 19].map(|v| row(if v == 19 { NETWORK_ID_CHAIN_1 } else { NETWORK_ID_VALIDATOR_2 }, v));
    assert_eq!(sets.each_ref().map(|r| r.version), [16, 17, 18, 19]);
    assert!(sets[3].joint_19());
    let other = row(NETWORK_ID_VALIDATOR_2, 19);
    assert!(!other.joint_19());
    for (name, ..) in FOUR {
        let op = good(name);
        for (case, rules) in cases.iter().zip(&sets) {
            let want = (int(&case["code"]), int(&case["detail"]));
            let bytes = if rules.version == 19 {
                let prior = signed(header(), &op);
                assert_eq!(
                    admit(&prior, &other).err(),
                    Some(Reject::new(codes::UNKNOWN_VERSION)),
                    "{name}: the other network cannot select joint rules"
                );
                signed_for(rules, &op)
            } else {
                signed(header(), &op)
            };
            let got = admit(&bytes, rules).map(|a| assert_eq!(a.op, op, "{name}: as signed"));
            assert_eq!(outcome(got), want, "{name} at rule version {}", case["ruleVersion"]);
        }
        let refused = admit(&signed(header(), &op), &before()).map(|_| ());
        assert_eq!(refused, Err(Reject::new(codes::UNKNOWN_VERSION)), "{name}: 0x0107, detail 0");
    }
}

/// Step 5: wallet-only (a session key 0x020D, header field 3), with a
/// principal (zero 0x020C, header field 2), and no grant lists any of the
/// four (a grant naming one fails 0x010D at its place in the list).
#[test]
fn step_5_a_wallet_of_the_principal_alone() {
    let r = opened();
    for (name, c, _) in FOUR {
        let op = good(name);
        let session = admit(&signed(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &r).map(|_| ());
        assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "{name}");
        let zero = admit(&signed(TxHeader { principal: ZERO32, ..header() }, &op), &r).map(|_| ());
        assert_eq!(zero.map_err(|e| e.code), Err(codes::PRE_IDENTITY_OP), "{name}");
        let g = Op::CapabilityGrant(CapabilityGrant { ops: vec![c], ..grant() });
        assert_eq!(admit(&signed(header(), &g), &r).map(|_| ()), Err(Reject::field(codes::FIELD_RULE, 5, 1)), "{name}");
    }
}

/// `step6`: each case is the reference's good body with its `change`, and
/// gives the code and detail it records; the first rule that fails gives
/// them, directly and through `Op::check`.
#[test]
fn step_6() {
    let cases = group("step6");
    let cases = cases.as_array().unwrap();
    for case in cases {
        let name = case["op"].as_str().unwrap();
        let body = FOUR.iter().find(|o| o.0 == name).unwrap().2;
        let mut f = group("bodies")[body]["fields"].clone();
        for (k, v) in case["change"].as_object().unwrap() {
            assert!(f.get(k).is_some(), "{name}: a change to {k}");
            f[k] = v.clone();
        }
        let op = op_of(name, &f);
        let direct = match &op {
            Op::CurationCreate(o) => curation::check_create(o),
            Op::CurationReplace(o) => curation::check_replace(o),
            Op::CurationClose(o) => curation::check_close(o),
            Op::CurationEntrySet(o) => curation::check_entry_set(o),
            other => panic!("{other:?}"),
        };
        let want = (int(&case["code"]), int(&case["detail"]));
        assert_eq!(outcome(direct), want, "{name} {}", case["change"]);
        assert_eq!(outcome(op.check(&header(), &opened())), want, "{name} {}: through Op::check", case["change"]);
    }
    assert_eq!(cases.len(), 28);
}

/// `types` and `bodies`: each operation's primary type and body type, their
/// encodeType and typeHash; each good body's CE and hashStruct, and the
/// body decoded back to the operation.
#[test]
fn the_types_and_the_bodies() {
    let types = group("types");
    assert_eq!(types.as_object().unwrap().len(), 8);
    for (name, c, body) in FOUR {
        let primary = body.trim_end_matches("Body");
        for t in [primary, body] {
            assert_eq!(registry().encode_type(t), types[t]["encodeType"].as_str().unwrap(), "{t}");
            assert_eq!(registry().type_hash(t), b32(&types[t]["typeHash"]), "{t}");
        }
        assert_eq!(registry().primary_type(c, 1), Some(primary), "{name}");
        assert_eq!(registry().primary_type(c, 2), None, "{name}: opVersion 1 alone");
        let g = &group("bodies")[body];
        let op = good(name);
        let v = op.to_value();
        assert_eq!(registry().encode_vec(&Ty::Struct(body), &v).unwrap(), bytes(&g["ce"]), "{name}");
        assert_eq!(registry().hash_struct(body, &v).unwrap(), b32(&g["hashStruct"]), "{name}");
        assert_eq!(Op::from_value(c, &v), Some(op), "{name}");
    }
}

/// `price`: opWork 49,100, 52,800, 44,100 and 56,900, admitted at 304,400,
/// 308,100, 299,400 and 312,200 (isManager, or isCurator, at its 69 reads),
/// over row 7 and over a later row's rule set (`handles_preview`). The new
/// state's bytes (`newStateBytes`) are measured on the handlers' own diffs
/// in chain-exec's tests/curation_vectors.rs.
#[test]
fn the_prices() {
    let g = group("price");
    for r in [opened(), Rules::handles_preview(NETWORK_ID_VALIDATOR_2).with_curation()] {
        for (name, c, _) in FOUR {
            let op = good(name);
            assert_eq!(work::base_op_work_in(c, &r), g[name]["opWork"].as_u64(), "{name}");
            assert_eq!(work::admission_op_work(&op, &r), g[name]["admission"].as_u64(), "{name}");
            assert_eq!(work::handler_bound_bytes_under(&op, &r), 0, "{name}: its handler's state is outside the bound");
        }
    }
    let state = &g["newStateBytes"];
    assert_eq!(state["CURATION_CREATE with a 36-byte CID"], 236);
    assert_eq!(state["CURATION_ENTRY_SET's add"], 154);
}

/// `between`: the floor midpoint of two neighbours' keys as unsigned
/// 128-bit integers, none when they are adjacent. JSON numbers past 2^64
/// read as floats here, so the one such bound, 2^128 - 1 standing in for
/// a missing neighbour, is taken as the float nearest it.
#[test]
fn a_key_between_two() {
    let cases = group("between");
    for c in cases.as_array().unwrap() {
        let n = |j: &Json| -> [u8; 16] {
            let v = j.as_u64().map(u128::from).unwrap_or_else(|| {
                assert_eq!(j.as_f64(), Some(u128::MAX as f64), "{j}: 2^128 - 1");
                u128::MAX
            });
            v.to_be_bytes()
        };
        let want = c["key"].as_str().map(|_| key(&c["key"]));
        assert_eq!(curation::between(&n(&c["lo"]), &n(&c["hi"])), want, "{c}");
    }
    assert_eq!(cases.as_array().unwrap().len(), 4);
}

/// `op` as step 9 takes it, entry 0 the wallet `signer`, for principal
/// `p`, at rule version 18.
fn admitted(op: Op, signer: &[u8; 20], p: B32) -> Admitted {
    let header = TxHeader {
        rule_version: curation::RULE_VERSION,
        principal: p,
        key_type: 1,
        key_id: address_word(signer),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// The class (P61 "Curation", "Class."): each of the four is EVERYDAY for
/// a wallet with its own rules, whatever its body, as step 9 reads it
/// (`wallet_op_in`); an identity's policy governs none of them
/// (`Admitted::policy_class` gives none, as for 1.15's operations).
#[test]
fn the_class() {
    let r = opened();
    for (name, c, body) in FOUR {
        let zero = Op::from_value(c, &registry().zero(&Ty::Struct(body))).expect("a typed body");
        for op in [good(name), zero] {
            assert_eq!(wr::wallet_op_in(&op, T0, &r, wr::EscrowRead::NotRead), Some(WalletOp::Everyday), "{name}");
            assert_eq!(wr::fixed_class(c), Some(WalletOp::Everyday), "{name}");
            assert_eq!(admitted(op, &[0x11; 20], principal()).policy_class(), None, "{name}");
        }
    }
}

#[test]
fn public_post_references() {
    use chain_tx::versions::{self, Definition};
    use curation::CurationPostSet;
    let vectors: Json = serde_json::from_str(include_str!("../vectors/spec/vectors-curation-posts.json")).unwrap();
    let items = |rows: &Json| {
        rows.as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let kind = match row[0].as_str().unwrap() {
                    "entry" => curation::ItemKind::Entry,
                    "post" => curation::ItemKind::Post,
                    kind => panic!("unknown item {kind}"),
                };
                (key(&row[1]), b32(&row[2]), kind)
            })
            .collect::<Vec<_>>()
    };
    let mut mixed = items(&vectors["rows"]);
    curation::sort_mixed(&mut mixed);
    assert_eq!(mixed, items(&vectors["ordered"]));
    let code = code::CURATION_POST_SET;
    assert_eq!(versions::FIRST_CHAIN.len(), 21);
    assert!(!versions::dormant(19));
    assert_ne!(versions::definition(18), versions::definition(19));
    assert_ne!(versions::definition(19), versions::definition(20));
    assert!(versions::definition(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1).is_none());
    for version in 1..=18 {
        let row = versions::definition(version).unwrap();
        assert!(!row.runs(code, 1));
        assert!(!row.wallet_only_ops.contains(&code));
        assert!(!row.grant_ops.contains(&code));
        assert!(!row.principal_zero_ops.contains(&code));
        assert!(!row.principal_zero_only_ops.contains(&code));
    }
    // The switch inherits the joint declaration. Its test view does not schedule it.
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let declared = versions::definition(version).unwrap();
        assert!(declared.runs(code, 1));
        assert!(!declared.runs(code, 2));
        assert!(declared.wallet_only_ops.contains(&code));
        assert!(!declared.grant_ops.contains(&code));
        assert!(!declared.principal_zero_ops.contains(&code));
        assert!(!declared.principal_zero_only_ops.contains(&code));
        let active = row(NETWORK_ID_CHAIN_1, version);
        assert!(curation::joint_posts(&active));
        assert!(active.accepts_op(code, 1));
        assert!(!active.accepts_op(code, 2));
    }
    assert!(!Definition::later().runs(code, 1));
    let mut rules = opened();
    let mut d = Definition::of(&rules);
    curation::open_posts(&mut d);
    let first = d.clone();
    curation::open_posts(&mut d);
    assert_eq!(d, first);
    rules.define(&d);
    assert!(rules.faults().is_empty());
    // A partial definition still has a type hash, but cannot choose the private codec.
    let partial = rules;
    let net = [7; 32];
    let rules = Rules::rule19_devnet(net);
    assert!(rules.private_full_19());
    assert_eq!(rules.version, 19);
    let row = Definition::of(&rules);
    assert!(row.runs(code, 1));
    assert!(row.wallet_only_ops.contains(&code));
    assert!(!row.grant_ops.contains(&code));
    assert!(!row.principal_zero_ops.contains(&code));
    assert!(!row.principal_zero_only_ops.contains(&code));
    let private_wire = |mut h: TxHeader, op: &Op| {
        h.rule_version = rules.version;
        let mut tx = SignedTx {
            network_id: net,
            header: h,
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures.push(match tx.header.key_type {
            2 => session().entry(&id),
            _ => wallet().entry(&id),
        });
        tx.encode().unwrap()
    };
    for name in ["CurationPostSet", "CurationPostSetBody"] {
        assert_eq!(registry().type_hash(name), b32(&vectors["types"][name]["typeHash"]));
    }
    for g in vectors["bodies"].as_object().unwrap().values() {
        let f = &g["fields"];
        let post = CurationPostSet {
            curation_id: b32(&f["curationId"]),
            expected_curation_version: int(&f["expectedCurationVersion"]),
            post_id: b32(&f["postId"]),
            act: int(&f["act"]),
            expected_version: int(&f["expectedVersion"]),
            order_key: key(&f["orderKey"]),
        };
        let op = Op::CurationPostSet(post.clone());
        assert_eq!(op.code(), int::<u16>(&vectors["opType"]));
        let body = "CurationPostSetBody";
        assert_eq!(registry().encode_vec(&Ty::Struct(body), &op.to_value()).unwrap(), bytes(&g["ce"]));
        assert_eq!(registry().hash_struct(body, &op.to_value()).unwrap(), b32(&g["hashStruct"]));
        let denied = Reject::new(codes::UNKNOWN_OP);
        // This is the unchanged historical-domain byte fixture.
        let prior = signed(header(), &op);
        assert_eq!(admit(&prior, &partial).err(), Some(denied));
        let mut historical = Rules::v1(NETWORK_ID_VALIDATOR_2);
        let raw = private_wire(header(), &op);
        assert_eq!(SignedTx::decode(&raw), Err(denied));
        for version in 1..=19 {
            historical.version = version;
            historical.define(versions::definition(version).unwrap());
            assert_eq!(admit(&prior, &historical).err(), Some(denied));
            assert_eq!(admit(&raw, &historical).err(), Some(denied));
        }
        assert_eq!(admit(&raw, &rules).unwrap().op, op);
        let session =
            admit(&private_wire(TxHeader { max_work: 1_000_000, ..session_header() }, &op), &rules).map(|_| ());
        assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
        for (invalid, reason, field) in [
            (CurationPostSet { post_id: ZERO32, ..post.clone() }, codes::FIELD_RULE, 3),
            (CurationPostSet { act: 3, ..post.clone() }, codes::BAD_ENUM, 4),
            (CurationPostSet { act: 2, expected_version: 0, ..post.clone() }, codes::FIELD_BOUND, 5),
            (CurationPostSet { act: 2, expected_version: 1, order_key: [7; 16], ..post }, codes::FIELD_RULE, 6),
        ] {
            assert_eq!(curation::check_post_set(&invalid), Err(Reject::field(reason, field, 0)));
        }
    }
}
