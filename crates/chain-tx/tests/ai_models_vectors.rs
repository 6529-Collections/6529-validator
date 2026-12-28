//! 6529 AI's part A vectors for the model list (docs/chain-transactions-a.md
//! at draft A, the model list under 1.29's wallet policies):
//! `vectors/ai/chain-transactions-a-vectors.json`, 6529-ai draft A's
//! docs/chain-transactions-a-vectors.json (the fixture manifest). The model
//! list's are MODEL_REGISTER's and MODEL_WITHDRAW's: 46 in sequence (41 and
//! 5) and 62 crafted (59 and 3), 108 in all. The file's other vectors are
//! the payment channels', a later rule version's.
//!
//! This test is the stateless half, steps 1 to 6 and step 8's signatures
//! (chain-exec's tests/ai_models_vectors.rs replays all 108 through step 9
//! and the handlers): each transaction's bytes, its txId, headerHash,
//! payloadHash, encodeType, typeHash, domain separator, CE header and body
//! and size. A refusal at steps 1 to 6 is found by running the stages one
//! at a time, the first that fails giving the step, and `envelope::admit`
//! must give the same refusal. Step 8 checks every entry's signature by its
//! key type, keyType 1's recovered and keyType 5 and 6's proved, against
//! the vector's `entrySigners`, under its wallet's AccountPolicy or none
//! (`envelope::verify_signature_with`): one P-256 key signs once,
//! co-signers ascend and differ from entry 0, and with no policy entry 0's
//! key address is the wallet's.
//!
//! The rule set is `Rules::ai_models_preview_at` on the vectors' network at
//! the rule version in force. The file's rule versions are stand-ins: 12 for
//! the model list's row, whose number the list's headers carry; 15 for the
//! open-network row, in force wherever a vector names no other; and 16 for
//! the proved-class row, which three crafted vectors run under with
//! AUDIT_REF_MAX 1 (`ruleVersionInForce`, `parameters`). Each carries an
//! AuditRef, and rule version 12 takes none (step 6's check 15) nor
//! registers AUDIT_REF_MAX, since no row of P61 takes an AuditRef yet: each
//! runs under the list's rule set as it stands and fails step 6, 0x0109
//! naming field 16, whatever the file expects of part D (`want_refusal`,
//! `proved_class`). Two crafted
//! headers carry 8, the first cut's minTxRuleVersion, and 15, the one in
//! force. A rule version in force before the list's row is a definition
//! without the list (`Rules::ai_preview_at`): the gate is the definition,
//! and step 1 refuses the list's operations there with 0x0107, as one
//! crafted vector does under 11. Step 4 takes a header's rule version up to
//! the one in force, so under the list's definition at a rule version below
//! a header's, the vector fails 0x0108 there.
//!
//! A body over its CE maxima has no schema here that hashes it, so its
//! hashes are taken under a registry with the same type strings and no
//! maxima (`lenient`): EIP-712 hashes no maximum.

use chain_tx::ai_models::{self as am, ModelRegister};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{self, check_header, check_signature_list, domain_separator, SignedTx, WalletPolicy};
use chain_tx::hash::{hex, keccak256_parts, unhex, word_address, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Registry, Ty, Value};
use chain_tx::sig::Native;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/ai/chain-transactions-a-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn x(v: &Json) -> Vec<u8> {
    unhex(s(v)).unwrap_or_else(|| panic!("not hex: {v}"))
}

fn b32(v: &Json) -> B32 {
    x(v).try_into().unwrap_or_else(|_| panic!("not 32 bytes: {v}"))
}

/// The model list's opTypes as the file writes them.
const MODEL_OPS: [&str; 2] = ["0x1001", "0x1002"];

fn is_model(v: &Json) -> bool {
    v["opType"].as_str().is_some_and(|c| MODEL_OPS.contains(&c))
}

/// The 108: the model list's of `vectors`, then of `craftedVectors`.
fn all(f: &Json) -> Vec<&Json> {
    f["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .chain(f["craftedVectors"].as_array().unwrap())
        .filter(|v| is_model(v))
        .collect()
}

/// The rule set a vector runs under, at the rule version in force: the
/// open-network row's stand-in unless the vector names another. From the
/// model list's row on it is the list's definition, which registers no
/// AUDIT_REF_MAX, so a vector's `parameters` change nothing; before it, the
/// AI row's without the list.
fn rules(f: &Json, v: &Json) -> Rules {
    let version = v["ruleVersionInForce"]["inForce"].as_u64().or(f["ruleVersion"]["openNetworkRow"].as_u64()).unwrap();
    let (nid, version) = (b32(&f["networkId"]), u32::try_from(version).unwrap());
    if u64::from(version) < f["ruleVersion"]["modelListRow"].as_u64().unwrap() {
        return Rules::ai_preview_at(nid, version);
    }
    Rules::ai_models_preview_at(nid, version)
}

/// Whether a vector is one of the proved-class row's, run with
/// AUDIT_REF_MAX 1 (`parameters`, which names nothing else).
fn proved_class(v: &Json) -> bool {
    let Some(p) = v["parameters"].as_object() else { return false };
    assert!(p.keys().all(|k| k == "AUDIT_REF_MAX"), "{}", s(&v["name"]));
    v["parameters"]["AUDIT_REF_MAX"].as_u64() == Some(1)
}

/// A type with no CE maximum, the inner types kept: EIP-712 names no
/// maximum, so the type strings stay as they are.
fn unbounded(t: &Ty) -> Ty {
    match t {
        Ty::Bytes(_) => Ty::Bytes(1 << 20),
        Ty::List(inner, _) => Ty::List(Box::new(unbounded(inner)), 1 << 10),
        other => other.clone(),
    }
}

/// A registry with the vectors' type strings and no CE maxima: the two
/// bodies, AuditRef and the header.
fn lenient() -> Registry {
    let fields = |name: &str| -> Vec<(&'static str, Ty)> {
        registry().fields(name).unwrap().iter().map(|(n, t)| (*n, unbounded(t))).collect()
    };
    let primary = |b: &'static str| vec![("header", Ty::Struct("TxHeader")), ("body", Ty::Struct(b))];
    Registry::with_structs(vec![
        ("TxHeader", registry().fields("TxHeader").unwrap().clone()),
        ("AuditRef", fields("AuditRef")),
        ("ModelRegisterBody", fields("ModelRegisterBody")),
        ("ModelRegister", primary("ModelRegisterBody")),
        ("ModelWithdrawBody", fields("ModelWithdrawBody")),
        ("ModelWithdraw", primary("ModelWithdrawBody")),
    ])
}

/// The parts of a transaction's bytes, read with `lenient`'s bodies: the
/// network, the header, the opType and opVersion, the body as the vector's
/// primary type reads it, and its signature list's first `sig`.
struct Parts {
    network_id: B32,
    header: TxHeader,
    op_type: u16,
    op_version: u16,
    body: Value,
    sig: Vec<u8>,
}

fn parts(raw: &[u8], primary: &'static str, lenient: &Registry) -> Parts {
    let mut r = Reader::new(raw);
    assert_eq!((r.u16().unwrap(), r.u16().unwrap()), (0x4001, 1));
    let network_id = r.b32().unwrap();
    let header = TxHeader::decode(&mut r).unwrap();
    let (op_type, op_version) = (r.u16().unwrap(), r.u16().unwrap());
    let body_name = lenient.struct_names().find(|n| *n == format!("{primary}Body")).unwrap();
    let body = lenient.decode(&Ty::Struct(body_name), &mut r).unwrap();
    // The signature list: a count, then each entry's role, keyType, sig and
    // proof. The first entry's sig.
    let n = r.u32().unwrap();
    assert!(n >= 1);
    let (_role, _key_type) = (r.u8().unwrap(), r.u8().unwrap());
    let len = r.u32().unwrap() as usize;
    let sig = r.take(len).unwrap().to_vec();
    Parts { network_id, header, op_type, op_version, body, sig }
}

/// Steps 1 to 6 one at a time (P61 1.5): the first that refuses, with its
/// refusal, or `None` when all pass.
fn staged(raw: &[u8], rules: &Rules) -> Option<(u8, Reject)> {
    let tx = match SignedTx::decode_admitted(raw, rules) {
        Ok(tx) => tx,
        Err(r) => return Some((1, r)),
    };
    if raw.len() > rules.max_tx_bytes {
        return Some((2, Reject::new(codes::OVERSIZE)));
    }
    if tx.network_id != rules.network_id {
        return Some((3, Reject::new(codes::WRONG_NETWORK)));
    }
    if !rules.accepts_rule_version(tx.header.rule_version) {
        return Some((4, Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1)));
    }
    if let Err(r) = check_header(&tx, rules).and_then(|()| check_signature_list(&tx, rules)) {
        return Some((5, r));
    }
    // The list's bodies carry no string, so step 6's text rule passes.
    let op = Op::from_value(tx.op_type, &tx.body).expect("a run operation is typed");
    op.check(&tx.header, rules).err().map(|r| (6, r))
}

/// The refusal a vector expects of the list's rule set: the file's, but
/// for the proved-class row's three, which carry an AuditRef: rule version
/// 12 takes none, so each fails step 6, 0x0109 naming field 16.
fn want_refusal(v: &Json) -> Option<(u8, Reject)> {
    if proved_class(v) {
        let body = &v["body"]["auditRef"];
        assert_eq!(body.as_array().map(Vec::len), Some(1), "{}", s(&v["name"]));
        return Some((6, Reject::field(codes::FIELD_BOUND, 16, 0)));
    }
    let e = &v["expected"];
    let step = e["refusedAtStep"].as_u64()?;
    let code = u16::from_str_radix(s(&e["code"]).trim_start_matches("0x"), 16).unwrap();
    Some((step as u8, Reject { code, detail: e["detail"].as_u64().unwrap() as u32 }))
}

/// The file's frame as the list reads it: the stand-in rule versions, the
/// network, the license table, AUDIT_REF_MAX's key, type and value, the
/// model list's 56 and its two types.
#[test]
fn the_files_frame() {
    let f = file();
    let rv = &f["ruleVersion"];
    let rows = ["modelListRow", "openNetworkRow", "provedClassRow", "minTxRuleVersion"].map(|k| rv[k].as_u64());
    assert_eq!(rows, [Some(12), Some(15), Some(16), Some(8)]);
    assert_eq!(rv["modelListOps"], serde_json::json!(["0x1001 MODEL_REGISTER", "0x1002 MODEL_WITHDRAW"]));
    assert_eq!(s(&f["networkId"]), hex(&chain_tx::ids::network_id_p28_devnet()), "the chain specification's devnet");
    let table: Vec<(u16, &str)> =
        f["licenseTable"].as_object().unwrap().iter().map(|(k, v)| (k.parse().unwrap(), s(v))).collect();
    assert_eq!(table, am::LICENSES);
    assert_eq!(s(&f["scheduleKeys"]["AUDIT_REF_MAX"]["key"]), "0x0b6d");
    assert_eq!(s(&f["scheduleKeys"]["AUDIT_REF_MAX"]["type"]), "uint8");
    assert_eq!(f["parameters"]["AUDIT_REF_MAX"].as_u64(), Some(0));
    // Rule version 12 registers no AUDIT_REF_MAX: its check 15 gives the
    // answers 0 gives.
    assert!(am::entry_params().is_empty() && !chain_tx::params::registered_keys(12).contains(&0x0B6D));
    let seq: Vec<&Json> = f["vectors"].as_array().unwrap().iter().filter(|v| is_model(v)).collect();
    let crafted: Vec<&Json> = f["craftedVectors"].as_array().unwrap().iter().filter(|v| is_model(v)).collect();
    let count = |vs: &[&Json], c: &str| vs.iter().filter(|v| s(&v["opType"]) == c).count();
    assert_eq!(MODEL_OPS.map(|c| count(&seq, c)), [41, 5]);
    assert_eq!(MODEL_OPS.map(|c| count(&crafted, c)), [59, 3]);
    assert_eq!(crafted.iter().filter(|v| proved_class(v)).count(), 3);
    assert_eq!(all(&f).len(), 108);
    // Every header at the model list's stand-in, 12, but four crafted: three
    // at minTxRuleVersion, 8, and one at 15, the rule version in force. The
    // rule versions in force the crafted name: 11, before the list's row,
    // twice; 12, its row, 52 times; and 16, the proved-class row's, three
    // times.
    for v in all(&f) {
        let name = s(&v["name"]);
        let h = TxHeader::decode(&mut Reader::new(&x(&v["tx"]["ceHeader"]))).unwrap();
        let want = match name {
            "MODEL_REGISTER accepted: a header at minTxRuleVersion, 8, not the model list's row"
            | "MODEL_REGISTER accepted: P and B with a header at 8, minTxRuleVersion, in a block under 12"
            | "MODEL_WITHDRAW accepted: B and P with a header at 8 in a block under 12" => 8,
            "MODEL_REGISTER accepted: a header at 15, the one in force, not the model list's row" => 15,
            _ => 12,
        };
        assert_eq!(h.rule_version, want, "{name}");
    }
    let mut in_force: Vec<u64> = crafted.iter().filter_map(|v| v["ruleVersionInForce"]["inForce"].as_u64()).collect();
    in_force.sort_unstable();
    let mut want = vec![11, 11];
    want.extend([12; 52]);
    want.extend([16; 3]);
    assert_eq!(in_force, want);
    for (key, primary) in [("0x1001 MODEL_REGISTER", "ModelRegister"), ("0x1002 MODEL_WITHDRAW", "ModelWithdraw")] {
        let t = &f["types"][key];
        assert_eq!(s(&t["primaryType"]), primary);
        assert_eq!(registry().encode_type(primary), s(&t["encodeType"]), "{key}");
        assert_eq!(hex(&registry().type_hash(primary)), s(&t["typeHash"]), "{key}");
        // The body's own type string, before the structs it names.
        assert!(registry().encode_type(&format!("{primary}Body")).starts_with(s(&t["bodyType"])), "{key}");
    }
}

#[test]
fn every_transactions_bytes_and_hashes() {
    let f = file();
    let lenient = lenient();
    let mut decoded = 0;
    for v in all(&f) {
        let name = s(&v["name"]);
        let t = &v["tx"];
        let raw = x(&t["signedTx"]);
        assert_eq!(t["size"].as_u64().unwrap() as usize, raw.len(), "{name}");
        let primary = lenient.struct_names().find(|n| *n == s(&t["primaryType"])).unwrap();
        let p = parts(&raw, primary, &lenient);
        let op_type = u16::from_str_radix(&s(&v["opType"])[2..], 16).unwrap();
        assert_eq!((p.op_type, u64::from(p.op_version)), (op_type, v["opVersion"].as_u64().unwrap()), "{name}");
        assert_eq!(b32(&t["domainSeparator"]), domain_separator(&p.network_id), "{name}");
        assert_eq!(b32(&t["headerHash"]), p.header.hash_struct(), "{name}");
        let mut ce_header = Vec::new();
        p.header.encode(&mut ce_header);
        assert_eq!(x(&t["ceHeader"]), ce_header, "{name}");
        assert_eq!(s(&t["encodeType"]), lenient.encode_type(primary), "{name}");
        assert_eq!(b32(&t["typeHash"]), lenient.type_hash(primary), "{name}");
        let body_name = lenient.struct_names().find(|n| *n == format!("{primary}Body")).unwrap();
        assert_eq!(b32(&t["payloadHash"]), lenient.hash_struct(body_name, &p.body).unwrap(), "{name}");
        assert_eq!(x(&t["ceBody"]), lenient.encode_vec(&Ty::Struct(body_name), &p.body).unwrap(), "{name}");
        let msg = lenient.hash_struct(primary, &Value::Struct(vec![p.header.to_value(), p.body.clone()])).unwrap();
        let tx_id = keccak256_parts(&[b"\x19\x01", &domain_separator(&p.network_id), &msg]);
        assert_eq!(b32(&t["txId"]), tx_id, "{name}");
        assert_eq!(x(&t["signature"]), p.sig, "{name}");
        // A keyType 1 entry 0 recovers to its key address: the wallet's
        // where the vector names no other. A keyType 5 or 6 entry, or one
        // that only step 8 reads, is `step_8_from_the_signatures_alone`'s.
        let entry_0 = &v["entrySigners"][0];
        if entry_0.is_null() || entry_0["keyType"].as_u64() == Some(1) {
            let sig: [u8; 65] = p.sig.as_slice().try_into().unwrap();
            let want = entry_0["keyAddress"].as_str().unwrap_or(s(&v["signer"]));
            assert_eq!(hex(&chain_tx::sig::recover_secp256k1(&tx_id, &sig).unwrap()), want, "{name}");
        }
        // Where this crate's own schema reads it, which is wherever step 1
        // passes or refuses only by the gate, 0x0107 under a rule version
        // before the list's row: the same hashes and one encoding.
        let step_1 = want_refusal(v).is_some_and(|(step, r)| step == 1 && r.code != codes::UNKNOWN_VERSION);
        match SignedTx::decode(&raw) {
            Ok(tx) => {
                assert!(!step_1, "{name}: decoded, the vector refuses it at step 1");
                assert_eq!(tx.tx_id().unwrap(), tx_id, "{name}");
                assert_eq!(tx.payload_hash().unwrap(), b32(&t["payloadHash"]), "{name}");
                assert_eq!(tx.primary_type(), Some(primary), "{name}");
                assert_eq!(tx.encode().unwrap(), raw, "{name}: one encoding");
                decoded += 1;
            }
            Err(_) => assert!(step_1, "{name}: not decoded, and the vector passes step 1"),
        }
    }
    // All but the 4 refused at step 1 by their bodies: two Cids of 65
    // bytes, two AuditRefs and an AuditRef of five proof kinds.
    assert_eq!(decoded, 108 - 4);
}

#[test]
fn steps_1_to_6_one_stage_at_a_time() {
    let f = file();
    let (mut refused, mut passed) = (0, 0);
    let mut steps = [0; 7];
    for v in all(&f) {
        let name = s(&v["name"]);
        let r = rules(&f, v);
        let raw = x(&v["tx"]["signedTx"]);
        let got = staged(&raw, &r);
        // A refusal after step 6, or none, passes steps 1 to 6.
        let want = want_refusal(v).filter(|(step, _)| *step <= 6);
        assert_eq!(got, want, "{name}");
        // `admit` runs the same checks in one call: the same refusal.
        assert_eq!(envelope::admit(&raw, &r).err(), want.map(|(_, r)| r), "{name}");
        match want {
            Some((step, _)) => {
                refused += 1;
                steps[step as usize] += 1;
            }
            None => passed += 1,
        }
        // Step 1's refusals carry no detail.
        if let Some((1, rej)) = want {
            assert_eq!(rej.detail, 0, "{name}");
        }
    }
    // Step 1: four bodies, and the two crafted under rule version 11, the
    // gate. Step 5: the header rules and entry 0's key type. Step 6: 24
    // bodies of MODEL_REGISTER in field order, MODEL_WITHDRAW's modelId
    // zero, and the proved-class row's three, each for its AuditRef.
    assert_eq!((refused, passed), (40, 68));
    assert_eq!(steps, [0, 6, 0, 0, 0, 6, 28]);
}

/// Under the list's definition at a rule version below a header's, every
/// vector that passes steps 1 to 3 fails step 4, 0x0108 naming header field
/// 1; the one header at 8 passes step 4 from 8 on, and is then refused or
/// passed as the vector has it.
#[test]
fn below_a_headers_rule_version_step_4_refuses_it() {
    let f = file();
    let nid = b32(&f["networkId"]);
    for version in 8..=11 {
        let r = Rules::ai_models_preview_at(nid, version);
        for v in all(&f) {
            let raw = x(&v["tx"]["signedTx"]);
            let h = TxHeader::decode(&mut Reader::new(&x(&v["tx"]["ceHeader"]))).unwrap();
            // The gate's refusal is its own rule set's, which has no list.
            let want = match want_refusal(v) {
                Some((step, w)) if step <= 3 && w.code != codes::UNKNOWN_VERSION => Some((step, w)),
                _ if h.rule_version > version => Some((4, Reject::header(codes::RULE_VERSION_NOT_ACCEPTED, 1))),
                w => w.filter(|(step, _)| *step <= 6),
            };
            assert_eq!(staged(&raw, &r), want, "{} under {version}", s(&v["name"]));
        }
    }
}

/// The rule set before the list, the AI row's (`Rules::ai_preview_at`),
/// and the list's own without its two operations refuse all 108 at step 1
/// with 0x0107, before either reads a body or a header's rule version; and
/// the file's module 0x10 code no specification defines, 0x1017, fails
/// 0x0106 with the list or without it.
#[test]
fn without_the_list_step_1_refuses_them() {
    let f = file();
    let nid = b32(&f["networkId"]);
    let before = Rules::ai_preview_at(nid, 11);
    let mut r = Rules::ai_models_preview_at(nid, 15);
    let mut d = chain_tx::versions::Definition::of(&r);
    d.ops.retain(|(c, _)| !am::OPS.contains(c));
    r.define(&d);
    for v in all(&f) {
        let raw = x(&v["tx"]["signedTx"]);
        for r in [&before, &r] {
            assert_eq!(envelope::admit(&raw, r).err(), Some(Reject::new(codes::UNKNOWN_VERSION)), "{}", s(&v["name"]));
        }
    }
    let undefined: Vec<&Json> =
        f["vectors"].as_array().unwrap().iter().filter(|v| v["opType"].as_str() == Some("0x1017")).collect();
    assert_eq!(undefined.len(), 1);
    for r in [before, r, Rules::ai_models_preview_at(nid, 15)] {
        let raw = x(&undefined[0]["tx"]["signedTx"]);
        assert_eq!(envelope::admit(&raw, &r).err(), Some(Reject::new(codes::UNKNOWN_OP)));
    }
}

/// The admitted transactions as the list's rules take them: principal
/// zero, a wallet, the signer's address word as `keyId`; and each
/// MODEL_REGISTER names the entry its handler reads first, the vector's
/// first `preState` record, by `ai_models::model_id`.
#[test]
fn the_admitted_name_their_signer_and_their_entry() {
    let f = file();
    let mut registers = 0;
    for v in all(&f).into_iter().filter(|v| want_refusal(v).is_none_or(|(step, _)| step > 6)) {
        let name = s(&v["name"]);
        let a = envelope::admit(&x(&v["tx"]["signedTx"]), &rules(&f, v)).unwrap();
        let w = word_address(&a.tx.header.key_id).unwrap();
        assert_eq!(hex(&w), s(&v["signer"]), "{name}");
        assert_eq!(a.tx.header.principal, [0; 32]);
        assert!(am::OPS.contains(&a.op.code()));
        // One that step 9 refuses lists no records.
        let listed = v["preState"].as_array().is_some_and(|p| !p.is_empty());
        if let (Op::ModelRegister(o), true) = (&a.op, listed) {
            let o: &ModelRegister = o;
            let entry = &v["preState"][0];
            assert_eq!(s(&entry["family"]), "0x1201 ModelEntry", "{name}");
            assert_eq!(hex(&am::model_id(o).unwrap()), s(&entry["key"]["modelId"]), "{name}");
            assert_eq!(am::body_ce(o).unwrap(), x(&v["tx"]["ceBody"]), "{name}");
            registers += 1;
        }
        assert!(a.op.code() == code::MODEL_REGISTER || a.op.code() == code::MODEL_WITHDRAW);
    }
    // Nine in sequence, 24 crafted: the proved-class row's two that its
    // file admits, an entry with an AuditRef and a proof kind's refusal,
    // fail step 6 here.
    assert_eq!(registers, 9 + 24);
}

/// Step 8 from the signatures alone, for each vector past step 6: every
/// entry's signature by its key type, under the wallet's AccountPolicy as
/// the vector gives it (`walletPolicy`) or none. A vector step 8 refuses
/// gets that refusal: the six, one P-256 key twice, three ways, a passkey
/// or a raw P-256 key for a wallet that isn't its key address, and
/// co-signers out of order. Every other passes, and the key addresses step
/// 8 proves are the vector's `entrySigners`: entry 0's (the wallet's where
/// the vector names none) and its co-signers', in list order.
#[test]
fn step_8_from_the_signatures_alone() {
    let f = file();
    let (mut refused, mut passed) = (0, 0);
    for v in all(&f).into_iter().filter(|v| want_refusal(v).is_none_or(|(step, _)| step > 6)) {
        let name = s(&v["name"]);
        let a = envelope::admit(&x(&v["tx"]["signedTx"]), &rules(&f, v)).unwrap();
        let policy = match v["walletPolicy"]["valueBytes"].is_string() {
            true => WalletPolicy::Present,
            false => WalletPolicy::Absent,
        };
        let got = envelope::verify_signature_with(&a, None, policy, &Native);
        match want_refusal(v).filter(|(step, _)| *step == 8) {
            Some((_, want)) => {
                assert_eq!(got.err(), Some(want), "{name}");
                refused += 1;
            }
            None => {
                let rec = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                let entries: Vec<&str> = v["entrySigners"]
                    .as_array()
                    .map(|e| e.iter().map(|x| s(&x["keyAddress"])).collect())
                    .unwrap_or_default();
                let signer = entries.first().copied().unwrap_or(s(&v["signer"]));
                assert_eq!(rec.signer().map(|a| hex(&a)).as_deref(), Some(signer), "{name}");
                let cosigners: Vec<String> = rec.cosigners().iter().map(|a| hex(a)).collect();
                assert_eq!(cosigners, entries.iter().skip(1).map(|a| a.to_string()).collect::<Vec<_>>(), "{name}");
                passed += 1;
            }
        }
    }
    assert_eq!((refused, passed), (6, 62));
}
