//! P40 §13's worked examples, built field by field as P40's
//! `operation-vectors.py` builds them, and helpers shared by the tests.
#![allow(dead_code)]

pub mod not_ours_yet;
pub mod switch_map;
pub mod v1;

use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::ids::{self, kind};
use chain_tx::ops::{self, code, BudgetLimit, Op};
use chain_tx::schema::Value;
use chain_tx::{SignedTx, TxHeader};
use sha2::Digest;

pub const NOT_BEFORE_MS: u64 = 1_800_000_000_000;
pub const EXPIRES_AT_MS: u64 = NOT_BEFORE_MS + 3_600_000;
pub const DAY_MS: u64 = 86_400_000;

/// RFC 8032 §7.1 TEST 1's public key: E2's session key.
pub const SESSION_PUB: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72,
    0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];

pub fn wallet() -> B32 {
    address_word(&[0x11; 20])
}

pub fn recipient() -> B32 {
    address_word(&[0x22; 20])
}

pub fn header() -> TxHeader {
    TxHeader { rule_version: 1, not_before: NOT_BEFORE_MS, expires_at: EXPIRES_AT_MS, ..TxHeader::default() }
}

/// CIDv1, raw codec, sha2-256: 36 bytes.
pub fn cid_raw(data: &[u8]) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend_from_slice(&sha2::Sha256::digest(data));
    c
}

pub fn tx(network_id: B32, header: TxHeader, op_type: u16, body: Value) -> SignedTx {
    SignedTx { network_id, header, op_type, op_version: 1, body, signatures: Vec::new() }
}

/// One worked example: its label, transaction and derived IDs.
pub struct Example {
    pub label: &'static str,
    pub name: &'static str,
    pub tx: SignedTx,
    pub ids: Vec<(&'static str, B32)>,
}

pub fn decision_id() -> B32 {
    ids::derived_id(&keccak256(b"example wave"), 0, kind::DECISION)
}

pub fn examples() -> Vec<Example> {
    let net = ids::network_id_p28_devnet();
    let mut out = Vec::new();

    // E1 IDENTITY_CREATE: wallet 0x11..11 creates its principal.
    let h1 = TxHeader { key_type: 1, key_id: wallet(), max_work: 60_000, ..header() };
    let b1 = Op::IdentityCreate(ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: "example1".into(),
        profile_doc_cid: cid_raw(b"example profile document"),
    });
    let e1 = tx(net, h1, code::IDENTITY_CREATE, b1.to_value());
    let principal = ids::object_id(&e1.tx_id().unwrap(), 0, kind::PRINCIPAL);
    out.push(Example { label: "E1", name: "IDENTITY_CREATE", tx: e1, ids: vec![("principalId", principal)] });

    // E2 CAPABILITY_GRANT: the wallet enrolls an Ed25519 session key.
    let session_key_id = ids::key_id(2, &SESSION_PUB);
    let h2 = TxHeader { principal, key_type: 1, key_id: wallet(), max_work: 60_000, ..header() };
    let b2 = Op::CapabilityGrant(ops::CapabilityGrant {
        grantee_kind: 1,
        grantee: session_key_id,
        grantee_key_type: 2,
        grantee_public_key: SESSION_PUB.to_vec(),
        ops: vec![0x0604, 0x0606, 0x0701],
        flags: 0,
        scopes: vec![],
        budgets: vec![BudgetLimit { kind: 4, asset_id: ZERO32, limit: 5_000_000 }],
        not_before: 0,
        expires_at: NOT_BEFORE_MS + 30 * DAY_MS,
        accept_mode: 1,
    });
    let e2 = tx(net, h2, code::CAPABILITY_GRANT, b2.to_value());
    let grant = ids::object_id(&e2.tx_id().unwrap(), 0, kind::CAPABILITY);
    out.push(Example {
        label: "E2",
        name: "CAPABILITY_GRANT",
        tx: e2,
        ids: vec![("grantId", grant), ("sessionKeyId", session_key_id)],
    });

    // E3 VOTE_SET by the session key: an operation rule version 1 does not
    // run, built from the schema alone.
    let h3 =
        TxHeader { principal, key_type: 2, key_id: session_key_id, auth_ref: grant, max_work: 3_000_000, ..header() };
    let b3 = Value::Struct(vec![
        Value::b32(&decision_id()),
        Value::Uint(1),
        Value::b32(&keccak256(b"example entry")),
        Value::Int(250),
        Value::Uint(0),
        Value::Uint(1),
    ]);
    out.push(Example {
        label: "E3",
        name: "VOTE_SET",
        tx: tx(net, h3, code::VOTE_SET, b3),
        ids: vec![("waveId", keccak256(b"example wave")), ("decisionId", decision_id())],
    });

    // E4 RATING_SET by the session key, on lane 1.
    let h4 = TxHeader {
        principal,
        key_type: 2,
        key_id: session_key_id,
        auth_ref: grant,
        nonce_lane: 1,
        max_work: 200_000,
        ..header()
    };
    let b4 = Op::RatingSet(ops::RatingSet {
        matter: 1,
        target_kind: 1,
        target: keccak256(b"example target principal"),
        category: ids::category_id("Example Category"),
        category_name: "Example Category".into(),
        value: 500,
        prior_version: 0,
    });
    out.push(Example {
        label: "E4",
        name: "RATING_SET",
        tx: tx(net, h4, code::RATING_SET, b4.to_value()),
        ids: vec![("categoryId", ids::category_id("Example Category"))],
    });

    // E5 BALANCE_TRANSFER by the wallet, tokens with a tip.
    let h5 = TxHeader {
        principal,
        key_type: 1,
        key_id: wallet(),
        nonce: 1,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 40_000,
        tip_per_ru: 10u128.pow(12),
        ..header()
    };
    let b5 = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: ids::asset_6529(),
        amount: 25 * 10u128.pow(18),
        recipient_kind: 2,
        recipient: recipient(),
        memo: ZERO32,
    });
    out.push(Example {
        label: "E5",
        name: "BALANCE_TRANSFER",
        tx: tx(net, h5, code::BALANCE_TRANSFER, b5.to_value()),
        ids: vec![("assetId($6529)", ids::asset_6529())],
    });

    // E6 NONCE_SKIP by the wallet for the session key's lane 0.
    let h6 = TxHeader { principal, key_type: 1, key_id: wallet(), nonce: 2, max_work: 40_000, ..header() };
    let b6 = Op::NonceSkip(ops::NonceSkip { key_id: session_key_id, lane: 0, new_next: 100 });
    out.push(Example {
        label: "E6",
        name: "NONCE_SKIP",
        tx: tx(net, h6, code::NONCE_SKIP, b6.to_value()),
        ids: vec![],
    });
    out
}

/// The `name: value` lines of a vector script's output.
pub fn read_vectors(file: &str) -> Vec<(String, String)> {
    let path = format!("{}/vectors/p40/{file}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.lines()
        .filter(|l| !l.is_empty())
        .map(|l| {
            let (k, v) = l.split_once(": ").unwrap_or_else(|| panic!("no ': ' in {l}"));
            (k.to_owned(), v.to_owned())
        })
        .collect()
}

// ---------------------------------------- schedules from the spec's vectors

/// A schedule entry as P61's vectors and the Lean lane's file write it:
/// exactly `ruleVersion`, `params` (each a `key` and its `value` in `0x`
/// hex), `paramsHash`, `activationSlot`, `activationTimeMs` and
/// `programIdsRoot`. A key past 0xFFFF is refused, not truncated.
pub fn spec_entry(e: &serde_json::Value) -> chain_tx::schedule::Entry {
    let names: Vec<&str> = e.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        names,
        ["activationSlot", "activationTimeMs", "params", "paramsHash", "programIdsRoot", "ruleVersion"],
        "the set of an entry's fields"
    );
    let u = |v: &serde_json::Value| v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"));
    let hex =
        |v: &serde_json::Value| chain_tx::hash::unhex(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap();
    let word =
        |v: &serde_json::Value| chain_tx::hash::unhex32(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap();
    let params = e["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let key =
                u16::try_from(u(&p["key"])).expect("a param key within 0 to 0xFFFF, refused rather than truncated");
            (key, hex(&p["value"]))
        })
        .collect();
    chain_tx::schedule::Entry {
        rule_version: u32::try_from(u(&e["ruleVersion"])).unwrap(),
        params,
        params_hash: word(&e["paramsHash"]),
        activation_slot: u(&e["activationSlot"]),
        activation_time_ms: u(&e["activationTimeMs"]),
        program_ids_root: word(&e["programIdsRoot"]),
    }
}

/// A rule set's named values as an entry's params, ascending by key, each
/// integer at the width the spec's key table gives it (`"3".keys` and
/// `"3".keysV3`). A value that doesn't fit its width is refused, not
/// truncated.
pub fn named_params(spec: &serde_json::Value, values: &serde_json::Value) -> Vec<chain_tx::params::Param> {
    let table: Vec<&serde_json::Value> =
        spec["3"]["keys"].as_array().unwrap().iter().chain(spec["3"]["keysV3"].as_array().unwrap()).collect();
    let mut out: Vec<chain_tx::params::Param> = values
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, v)| {
            let k = table
                .iter()
                .find(|k| k["name"] == name.as_str())
                .unwrap_or_else(|| panic!("no key {name} in the spec's key table"));
            let ty = k["type"].as_str().unwrap();
            let width = match ty {
                "bool" | "uint8" => 1,
                "uint16" => 2,
                "uint32" => 4,
                "uint64" => 8,
                _ => panic!("{name}: a {ty}, not a named integer"),
            };
            let x = v.as_u64().unwrap_or_else(|| panic!("{name}: an integer"));
            assert!(width == 8 || x >> (8 * width) == 0, "{name}: {x} does not fit a {ty}");
            let key = u16::try_from(k["key"].as_u64().unwrap()).unwrap();
            (key, x.to_be_bytes()[8 - width..].to_vec())
        })
        .collect();
    out.sort_unstable();
    out
}

/// A `"8".proposerLiveness` schedule whole, its entries' fields from the
/// spec's vectors (the reference's `vectors_liveness._entries`):
/// `"3".entry0` at day N0's start, rule version 2 from N0 + 1 with no
/// params, rule version 3's entry (`"3".ruleV3Entry`) from N0 + 2, then
/// the case's entries, each at its day's start, on entry 0's clock. The
/// entries after entry 0 take their paramsHash from chain-tx's
/// `params_hash` (`Entry::new`); `lean_schedule` checks every entry's
/// hash verdict against the Lean file, so a wrong hash there would show.
pub fn liveness_entries(spec: &serde_json::Value, case: &serde_json::Value) -> Vec<chain_tx::schedule::Entry> {
    use chain_tx::schedule::Entry;
    let e0 = spec_entry(&spec["3"]["entry0"]["entry"]);
    let t0 = e0.activation_time_ms;
    assert_eq!((t0 % DAY_MS, e0.activation_slot), (0, 0), "entry 0 at slot 0 and a day's start");
    let slot_ms =
        e0.params.iter().find(|(k, _)| *k == 0x0101).map(|(_, v)| u32::from_be_bytes(v[..].try_into().unwrap()));
    let spd = DAY_MS / u64::from(slot_ms.expect("entry 0's slotMs"));
    let n0 = t0 / DAY_MS;
    let mut es = vec![
        e0,
        Entry::new(2, vec![], spd, t0 + DAY_MS),
        Entry::new(3, named_params(spec, &spec["3"]["ruleV3Entry"]), 2 * spd, t0 + 2 * DAY_MS),
    ];
    for e in case["entries"].as_array().unwrap() {
        let d = e["day"].as_u64().unwrap() - n0;
        let version = u32::try_from(e["ruleVersion"].as_u64().unwrap()).unwrap();
        es.push(Entry::new(version, named_params(spec, &e["values"]), d * spd, t0 + d * DAY_MS));
    }
    es
}
