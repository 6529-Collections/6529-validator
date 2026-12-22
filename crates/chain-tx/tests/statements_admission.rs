//! The profile statements at admission (D192): PROFILE_STATEMENT_SET and
//! PROFILE_STATEMENT_REMOVE under a rule set whose definition `statements::open`
//! opened over rule version 7's (`opened`), as the row that opens them will
//! be built. Step 1 under the rule sets that don't run them; step 5's
//! signers (a wallet or a session key, principal not zero); step 6's
//! bounds in field order and check 2.1; and the grant rule (hook 18): a
//! grant may list 0x0131 and 0x0132 only under a rule set that runs them.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{admit, verify_signature, SignedTx};
use chain_tx::hash::{hex, keccak256, unhex, Abi, B32, ZERO32};
use chain_tx::header::SigEntry;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{budget, code, BudgetLimit, CapabilityGrant, Op};
use chain_tx::schema::Ty;
use chain_tx::sig::Native;
use chain_tx::statements::{self, ProfileStatementRemove, ProfileStatementSet};
use chain_tx::versions::Definition;
use chain_tx::work::{admission_bound, admission_op_work};
use chain_tx::{Rules, TxHeader};
use serde_json::Value as J;

mod common;

use common::v1::*;

fn row7() -> Rules {
    Rules::row7_preview(NETWORK_ID_VALIDATOR_2)
}

/// Rule version 7's rule set with the statements opened over its
/// definition: a test's stand-in for the row that will carry them.
fn opened() -> Rules {
    let mut r = row7();
    let mut d = Definition::of(&r);
    statements::open(&mut d);
    r.define(&d);
    r
}

fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

fn session_key() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..session_header() }
}

const HASH: B32 = [0xc7; 32];

fn set(slot: u8, expected_version: u32, statement_type: u16, content_hash: B32) -> Op {
    Op::ProfileStatementSet(ProfileStatementSet { slot, expected_version, statement_type, content_hash })
}

fn remove(slot: u8, expected_version: u32) -> Op {
    Op::ProfileStatementRemove(ProfileStatementRemove { slot, expected_version })
}

fn go(h: TxHeader, op: &Op, r: &Rules) -> Result<(), Reject> {
    admit(&signed(h, op), r).map(|_| ())
}

#[test]
fn only_a_rule_set_that_opened_them_runs_them() {
    for op in [set(1, 0, 1, HASH), remove(1, 1)] {
        let c = op.code();
        let a = admit(&signed(header(), &op), &opened()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body.
        for r in [row7(), rules(), gated(), Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2)] {
            assert_eq!(go(header(), &op, &r), Err(Reject::new(codes::UNKNOWN_VERSION)), "0x{c:04X}");
        }
    }
}

/// Step 5: a wallet or a session key signs either; the identity is the
/// principal, so principal zero is refused (0x020C, header field 2).
#[test]
fn step_5_a_wallet_or_a_session_key_of_the_identity() {
    let r = opened();
    for op in [set(1, 0, 1, HASH), remove(1, 1)] {
        let c = op.code();
        assert_eq!(go(header(), &op, &r), Ok(()), "0x{c:04X}: a wallet");
        assert_eq!(go(session_key(), &op, &r), Ok(()), "0x{c:04X}: a session key");
        let zero = TxHeader { principal: ZERO32, ..header() };
        assert_eq!(go(zero, &op, &r), Err(Reject::header(codes::PRE_IDENTITY_OP, 2)), "0x{c:04X}");
    }
}

/// Step 6 in field order, then check 2.1: a session key with a type of
/// the wallet-only class fails 0x020D naming body field 3, never header
/// field 3 as step 5's wallet-only rule does.
#[test]
fn step_6_bounds_and_check_2_1() {
    let r = opened();
    let bound = |f| Err(Reject::field(codes::FIELD_BOUND, f, 0));
    let rule = |f| Err(Reject::field(codes::FIELD_RULE, f, 0));
    assert_eq!(go(header(), &set(0, 0, 1, HASH), &r), bound(1));
    assert_eq!(go(header(), &set(65, 0, 1, HASH), &r), bound(1));
    assert_eq!(go(header(), &set(64, u32::MAX - 1, 0xFFFF, HASH), &r), Ok(()));
    assert_eq!(go(header(), &set(1, u32::MAX, 1, HASH), &r), bound(2));
    assert_eq!(go(header(), &set(1, 0, 0, HASH), &r), rule(3));
    assert_eq!(go(header(), &set(1, 0, 1, ZERO32), &r), rule(4));
    // Check 2.1.
    assert_eq!(go(header(), &set(1, 0, 0x8000, HASH), &r), Ok(()), "a wallet sets a wallet-only type");
    assert_eq!(go(session_key(), &set(1, 0, 0x7FFF, HASH), &r), Ok(()));
    let wallet_only = Err(Reject::field(codes::WALLET_ONLY_OP, 3, 0));
    assert_eq!(go(session_key(), &set(1, 0, 0x8000, HASH), &r), wallet_only);
    assert_eq!(go(session_key(), &set(1, 0, 0xFFFF, HASH), &r), wallet_only);
    // After the field rules.
    assert_eq!(go(session_key(), &set(1, 0, 0x8000, ZERO32), &r), rule(4));
    // REMOVE: two field rules and no 0x020D.
    assert_eq!(go(header(), &remove(0, 1), &r), bound(1));
    assert_eq!(go(header(), &remove(65, 1), &r), bound(1));
    assert_eq!(go(header(), &remove(1, 0), &r), bound(2));
    assert_eq!(go(session_key(), &remove(64, u32::MAX), &r), Ok(()));
}

/// Hook 18: a session key's grant may list 0x0131 and 0x0132 only when it
/// is made under a rule set that runs them, so a grant made before the
/// row that opens them never lists them (0x010D, field 5, the item).
#[test]
fn a_grant_lists_them_only_from_the_rule_set_that_runs_them() {
    let fee = BudgetLimit { kind: budget::FEE, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(18) };
    let with = |ops: Vec<u16>| Op::CapabilityGrant(CapabilityGrant { ops, budgets: vec![fee], ..grant() });
    for c in statements::OPS {
        assert_eq!(go(header(), &with(vec![c]), &opened()), Ok(()), "0x{c:04X} from the rule set that runs it");
        assert_eq!(go(header(), &with(vec![c]), &row7()), Err(Reject::field(codes::FIELD_RULE, 5, 1)), "0x{c:04X}");
    }
    // With PROFILE_REPLACE first: the item is the statement's.
    let both = with(vec![code::PROFILE_REPLACE, code::PROFILE_STATEMENT_SET]);
    assert_eq!(go(header(), &both, &opened()), Ok(()));
    assert_eq!(go(header(), &both, &row7()), Err(Reject::field(codes::FIELD_RULE, 5, 2)));
    let all = with(vec![code::PROFILE_REPLACE, code::PROFILE_STATEMENT_SET, code::PROFILE_STATEMENT_REMOVE]);
    assert_eq!(go(header(), &all, &opened()), Ok(()));
}

// ------------------------------------------------------------ the section's vectors

/// P61's vectors for the statements (`vectors/spec/vectors-statements.json`,
/// the reference): read here at steps 1 to 8 and for their prices;
/// chain-exec's tests/spec_statements.rs replays the handlers log.
fn vectors() -> J {
    let path = format!("{}/vectors/spec/vectors-statements.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &J) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn code_of(v: &J) -> u16 {
    u16::from_str_radix(v.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// `opened()` at rule version 10, the version the vectors sign at: the
/// provisional row's rule version 10 is rule version 7's definition with
/// the statements opened.
fn opened_10() -> Rules {
    Rules { version: 10, ..opened() }
}

/// The Ed25519 session keys the vectors' grants enrol, keyId and public
/// key, read from the handlers log's CAPABILITY_GRANTs: step 8 checks a
/// session key's signature against its key as state holds it.
fn session_keys(v: &J) -> Vec<(B32, [u8; 32])> {
    let mut out = Vec::new();
    for st in v["handlers"]["steps"].as_array().unwrap() {
        let Some(raw) = st["signedTx"].as_str() else { continue };
        let tx = SignedTx::decode(&unhex(raw).unwrap()).unwrap();
        if let Some(Op::CapabilityGrant(g)) = Op::from_value(tx.op_type, &tx.body) {
            if let (2, Ok(pk)) = (g.grantee_key_type, <[u8; 32]>::try_from(g.grantee_public_key.as_slice())) {
                out.push((g.grantee, pk));
            }
        }
    }
    out
}

/// Steps 1 to 8: steps 1 to 7, then the signer's signature, a session
/// key's against its public key in `keys`.
fn steps_1_to_8(raw: &[u8], r: &Rules, keys: &[(B32, [u8; 32])]) -> Result<(), Reject> {
    let a = admit(raw, r)?;
    let key = keys.iter().find(|(id, _)| *id == a.tx.header.key_id).map(|(_, pk)| pk);
    verify_signature(&a, if a.tx.header.key_type == 2 { key } else { None }, &Native).map(|_| ())
}

/// The types and the two signed examples: each type hash and encodeType,
/// then each transaction decoded and checked through step 8, its txId,
/// size and CE body.
#[test]
fn the_vectors_types_and_signed_examples() {
    let v = vectors();
    let reg = chain_tx::schema::registry();
    for (primary, t) in v["types"].as_object().unwrap() {
        assert_eq!(reg.encode_type(primary), t["encodeType"].as_str().unwrap(), "{primary}");
        assert_eq!(hex(&reg.type_hash(primary)), t["typeHash"], "{primary}");
        assert_eq!(hex(&reg.type_hash(&format!("{primary}Body"))), t["bodyTypeHash"], "{primary}");
    }
    let r = opened_10();
    let keys = session_keys(&v);
    assert!(!keys.is_empty(), "the log enrols its session keys");
    for x in v["signed"].as_array().unwrap() {
        let name = x["op"].as_str().unwrap();
        let raw = bytes(&x["signedTx"]);
        assert_eq!(raw.len() as u64, x["size"].as_u64().unwrap(), "{name}");
        steps_1_to_8(&raw, &r, &keys).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        let a = admit(&raw, &r).unwrap();
        assert_eq!(hex(&a.tx_id), x["txId"], "{name}");
        let primary = reg.primary_type(a.tx.op_type, 1).unwrap();
        assert_eq!(primary, x["primaryType"].as_str().unwrap(), "{name}");
        assert_eq!(reg.encode_type(primary), x["encodeType"].as_str().unwrap(), "{name}");
        let body = Ty::Struct(reg.struct_names().find(|n| *n == format!("{primary}Body")).unwrap());
        assert_eq!(hex(&reg.encode_vec(&body, &a.tx.body).unwrap()), x["ceBody"], "{name}");
        assert_eq!(a.tx.header.rule_version, 10, "{name}");
    }
}

/// The statement ids and their state keys, and the commitments: the
/// sample document's and the client conventions' two documents'.
#[test]
fn the_vectors_ids_and_commitments() {
    let v = vectors();
    for x in v["ids"]["statementId"].as_array().unwrap() {
        let p: B32 = bytes(&x["principal"]).try_into().unwrap();
        let slot = x["slot"].as_u64().unwrap() as u8;
        let id = statements::statement_id(&p, slot);
        assert_eq!(hex(&id), x["statementId"], "slot {slot}");
        // Family 0x0106, then the principal and the statement id (4.3).
        assert_eq!(hex(&[&[0x01, 0x06][..], &p, &id].concat()), x["stateKey"], "slot {slot}");
    }
    let commit = |nonce: &J, doc: &[u8]| {
        let n: B32 = bytes(nonce).try_into().unwrap();
        hex(&Abi::tagged("6529.OffchainDoc.v1").uint(2).bytes32(&n).bytes32(&keccak256(doc)).hash())
    };
    let c = &v["ids"]["commitment"];
    assert_eq!(c["docClass"], 2);
    assert_eq!(hex(&keccak256(&bytes(&c["document"]))), c["keccak256Doc"]);
    assert_eq!(commit(&c["nonce"], &bytes(&c["document"])), c["contentHash"]);
    let docs = v["clientDocs"].as_array().unwrap();
    assert_eq!(docs.len(), 2);
    for d in docs {
        let doc = bytes(&d["documentBytes"]);
        assert_eq!(doc, d["document"].as_str().unwrap().as_bytes(), "the document's bytes are its text");
        assert_eq!(hex(&keccak256(&doc)), d["keccak256Doc"]);
        assert_eq!(commit(&d["nonce"], &doc), d["contentHash"]);
        // The client conventions' form: its type a number, the row's.
        let j: J = serde_json::from_slice(&doc).unwrap();
        assert_eq!(j["schema"], "6529.StatementDoc.v1");
        assert_eq!(j["type"].as_u64(), Some(u64::from(code_of(&d["type"]))));
    }
}

/// Step 6's cases from their signed bytes, each its code and detail at
/// steps 1 to 8 under rule version 10, a pass where the vector says
/// 0x0000.
#[test]
fn the_vectors_step_6_cases() {
    let v = vectors();
    let r = opened_10();
    let keys = session_keys(&v);
    let cases = v["step6"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = match steps_1_to_8(&bytes(&c["signedTx"]), &r, &keys) {
            Ok(()) => (0, 0),
            Err(e) => (e.code, e.detail),
        };
        assert_eq!(got, (code_of(&c["code"]), c["detail"].as_u64().unwrap() as u32), "{name}");
    }
}

/// The rule-version cases: each operation's bytes refused at step 1 under
/// rule version 7 and passing steps 1 to 8 under rule version 10; a grant
/// listing either refused at step 5 under rule version 7, naming its item;
/// and the codes a grant may list at rule version 10.
#[test]
fn the_vectors_rule_version_cases() {
    let v = vectors();
    let (r7, r10) = (row7(), opened_10());
    let keys = session_keys(&v);
    let cases = v["ruleVersions"].as_array().unwrap();
    for c in cases.iter().filter(|c| c.get("signedTx").is_some()) {
        let name = c["name"].as_str().unwrap();
        let raw = bytes(&c["signedTx"]);
        let at7 = admit(&raw, &r7).map(|_| ()).err();
        assert_eq!(at7.as_ref().map(|e| e.code), Some(code_of(&c["codeAt7"])), "{name}: at rule version 7");
        if let Some(d) = c.get("detailAt7") {
            assert_eq!(at7.as_ref().map(|e| u64::from(e.detail)), d.as_u64(), "{name}: its detail at rule version 7");
        }
        assert_eq!(code_of(&c["codeAt10"]), 0, "{name}");
        assert_eq!(steps_1_to_8(&raw, &r10, &keys), Ok(()), "{name}: at rule version 10");
    }
    let listed = cases.iter().find(|c| c.get("atRuleVersion10").is_some()).unwrap();
    let codes_of = |j: &J| -> Vec<u16> {
        let mut v: Vec<u16> = j.as_array().unwrap().iter().map(code_of).collect();
        v.sort_unstable();
        v
    };
    let at10 = codes_of(&listed["atRuleVersion10"]);
    for c in statements::OPS {
        assert!(at10.contains(&c), "0x{c:04X} may be listed at rule version 10");
        assert!(!codes_of(&listed["atRuleVersion7"]).contains(&c), "0x{c:04X} not at rule version 7");
        assert!(!codes_of(&listed["atRuleVersion6"]).contains(&c), "0x{c:04X} not at rule version 6");
    }
    let mut ours = r10.grant_ops.clone();
    ours.sort_unstable();
    assert_eq!(ours, at10, "the codes a grant may list at rule version 10");
}

/// The prices (`prices`): opWork and admission opWork, 41,000 for both
/// operations, and its parts; the least maxWork for a wallet and an
/// Ed25519 session key with no policy record, and the record's read where
/// p has one; what a client adds for a first SET's record; the bodies' and
/// the transactions' sizes.
#[test]
fn the_vectors_prices() {
    let v = vectors();
    let r = opened_10();
    let prices = v["prices"].as_array().unwrap();
    assert_eq!(prices.len(), 2);
    let reg = chain_tx::schema::registry();
    for x in prices {
        let c = code_of(&J::String(x["op"].as_str().unwrap()[..6].to_string()));
        let op = if c == code::PROFILE_STATEMENT_SET { set(1, 0, 1, HASH) } else { remove(1, 1) };
        let num = |k: &str| x[k].as_u64().unwrap();
        assert_eq!(chain_tx::work::base_op_work_in(c, &r), Some(num("opWork")), "0x{c:04X}");
        assert_eq!(admission_op_work(&op, &r), Some(num("admissionOpWork")), "0x{c:04X}");
        let part = |k: &str| x["parts"][k].as_u64().unwrap();
        assert_eq!(part("sessionEnvelope") + part("statementRead") + part("compute"), num("opWork"), "0x{c:04X}");
        assert_eq!(part("ofWhichPayerRead"), r.prices().read(), "the paying wallet's Balance, one present read");
        let entry = |key_type: u8, n: usize| SigEntry { role: 0, key_type, sig: vec![0; n], proof: vec![] };
        assert_eq!(admission_bound(&op, &[entry(1, 65)], &r, false), Some(num("leastMaxWorkWallet")), "0x{c:04X}");
        assert_eq!(admission_bound(&op, &[entry(2, 64)], &r, false), Some(num("leastMaxWorkEd25519")), "0x{c:04X}");
        assert_eq!(chain_tx::work::POLICY_READ_MAX, num("policyRead"));
        assert_eq!(num("clientAddsRu"), num("newStateBytesAtMost") * u64::from(r.state_ru_per_byte), "0x{c:04X}");
        // The CE body, then the whole transaction with a wallet's
        // signature and with an Ed25519 key's.
        let primary = reg.primary_type(c, 1).unwrap();
        let ty = Ty::Struct(reg.struct_names().find(|n| *n == format!("{primary}Body")).unwrap());
        assert_eq!(reg.encode_vec(&ty, &op.to_value()).unwrap().len() as u64, num("bodyBytes"), "0x{c:04X}");
        assert_eq!(signed(header(), &op).len() as u64, num("txBytesWallet"), "0x{c:04X}");
        assert_eq!(signed(session_key(), &op).len() as u64, num("txBytesEd25519"), "0x{c:04X}");
    }
}

/// The vectors' wallet classes (`walletClasses`), for a
/// wallet with a policy (`wallet_rules::wallet_op`): a SET of a plain type,
/// below 0x8000, EVERYDAY; a claim type's SET POLICY; a REMOVE EVERYDAY.
#[test]
fn the_vectors_wallet_classes() {
    use chain_tx::wallet_rules::{wallet_op, WalletOp};
    let v = vectors();
    let cur = opened().currency_asset;
    let rows = v["walletClasses"].as_array().unwrap();
    assert_eq!(rows.len(), 6);
    let hex16 = |j: &J| u16::from_str_radix(j.as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    for x in rows {
        let op = match u16::from_str_radix(&x["op"].as_str().unwrap()[2..6], 16).unwrap() {
            code::PROFILE_STATEMENT_SET => set(1, 0, hex16(&x["type"]), [0xc7; 32]),
            code::PROFILE_STATEMENT_REMOVE => remove(1, 1),
            c => panic!("0x{c:04X} in walletClasses"),
        };
        let want = match x["class"].as_str().unwrap() {
            "EVERYDAY" => WalletOp::Everyday,
            "POLICY" => WalletOp::Policy,
            c => panic!("class {c}"),
        };
        assert_eq!(wallet_op(&op, 0, &cur), Some(want), "{x}");
    }
}
