//! The identity extras (rule version 10, run at the vectors' own 9)
//! against P61's reference vectors, `vectors/spec/vectors-rv9-identity.json`
//! (the network, at the commit the fixture manifest names): the EIP-712 types, the
//! prices, the numbers, the schedule's entry, each operation accepted at
//! rule version 9 alone, and step 5's and step 6's refusals, all stateless.
//! The logs, the gate and the protected holders, which need state, are
//! chain-exec's (tests/rv9_vectors.rs).
//!
//! The reference has no pTDH row (P65 is not on its base): its rule
//! version 8 is an empty entry and its rule version 9 runs without the
//! row. The family's rule set here is the crate's pTDH row with `open`
//! over it, so it holds the row's keys, and the prices compared are the
//! vectors'
//! `underPtdhRow` ones where they give them: IDENTITY_EXIT's unbinding
//! keeps the identity's receiving mask (P65 12, as IDENTITY_REMOVE's).

use chain_tx::codes;
use chain_tx::envelope::{admit, verify_signature, SignedTx};
use chain_tx::hash::{hex, unhex, unhex32, ZERO32};
use chain_tx::identity_extras as ie;
use chain_tx::ops::{code, DelegationRevoke, Op, ALL_COLLECTIONS, SCOPE_ADDRESS};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Ty};
use chain_tx::sig::Native;
use chain_tx::work::{self, V6Signer};
use chain_tx::{params, versions};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/vectors-rv9-identity.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a number: {j}"))
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

/// A code or opType as the vectors write it, `0x0130`.
fn hex16(j: &Json) -> u16 {
    u16::from_str_radix(s(j).trim_start_matches("0x"), 16).unwrap()
}

/// The rule set the vectors' rule version `v` names, on `network`, over
/// the pTDH row's values: the first chain's row `v` for the rows before the
/// family's (none runs the five), and for the vectors' 9, the family's
/// row, `open` over the table's row 16 (`identity_extras::
/// test_definition`), numbered 9 only so the vectors' headers, signed at
/// 9, are accepted.
fn rules_at(v: u32, network: [u8; 32]) -> Rules {
    if v == 9 {
        return ie::reference_rules(network);
    }
    let mut r = Rules { version: v, ..Rules::ptdh_preview(network) };
    r.define(versions::definition(v).unwrap());
    r
}

/// The network a signed transaction names.
fn network(raw: &[u8]) -> [u8; 32] {
    SignedTx::decode(raw).unwrap().network_id
}

/// Steps 1 to 6 at rule version `v`: the code and detail, 0 when admitted.
fn verdict(raw: &[u8], v: u32) -> (u16, u32) {
    match admit(raw, &rules_at(v, network(raw))) {
        Ok(_) => (0, 0),
        Err(r) => (r.code, r.detail),
    }
}

#[test]
fn the_types() {
    let v = vectors();
    let rows = v["rv9Types"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    let r = registry();
    for t in rows {
        let c = hex16(&t["opType"]);
        let op = r.op(c).unwrap_or_else(|| panic!("0x{c:04X} in the registry"));
        assert_eq!(op.name, s(&t["name"]));
        let primary = r.primary_type(c, 1).unwrap();
        assert_eq!(primary, s(&t["primary"]));
        assert_eq!(r.encode_type(&format!("{primary}Body")), s(&t["bodyType"]), "{primary}");
        assert_eq!(hex(&r.type_hash(primary)), s(&t["typeHash"]), "{primary}");
        let fields: Vec<&str> = r.fields(&format!("{primary}Body")).unwrap().iter().map(|(f, _)| *f).collect();
        let want: Vec<&str> = t["fields"].as_array().unwrap().iter().map(s).collect();
        assert_eq!(fields, want, "{primary}");
    }
}

/// One body of each at its CE maximum: a 15-byte handle; the others have
/// fixed sizes.
fn max_body(c: u16) -> Op {
    let k = DelegationRevoke {
        scope: SCOPE_ADDRESS,
        holder: chain_tx::hash::address_word(&[0x11; 20]),
        collection: ALL_COLLECTIONS,
        delegate: [0xde; 20],
        use_case: 3,
        all_tokens: 1,
        token_id: ZERO32,
    };
    match c {
        code::HANDLE_RELEASE => Op::HandleRelease(ie::HandleRelease { expected_current: "abcdefghijklmno".into() }),
        code::IDENTITY_EXIT => Op::IdentityExit(ie::IdentityExit { from: [7; 32] }),
        code::DELEGATION_MANAGER_SET => Op::DelegationManagerSet(ie::DelegationManagerSet {
            scope: k.scope,
            holder: k.holder,
            collection: k.collection,
            delegate: k.delegate,
            use_case: k.use_case,
            all_tokens: k.all_tokens,
            token_id: k.token_id,
            expiry: u64::MAX,
        }),
        code::DELEGATION_MANAGER_REVOKE => Op::DelegationManagerRevoke(k),
        code::DELEGATION_RENOUNCE => Op::DelegationRenounce(k),
        _ => panic!("0x{c:04X}"),
    }
}

/// `rv9Prices` under the family's rule set: the envelope of each signer,
/// the parts of the opWork, the handler's worst state, the body's and the
/// transaction's bytes, and step 9's least `maxWork` under the pTDH row,
/// with and without a policy read.
#[test]
fn the_prices() {
    let v = vectors();
    let all = v["rv9Prices"].as_array().unwrap();
    // The five, and DELEGATION_SET from rule version 9 (A2), whose own row
    // `delegation_set_from_rule_version_9` reads.
    assert_eq!(all.len(), 6);
    let rows: Vec<&Json> = all.iter().filter(|r| hex16(&r["opType"]) != code::DELEGATION_SET).collect();
    assert_eq!(rows.len(), 5);
    let accepted = v["rv9Accepted"].as_array().unwrap();
    let r = rules_at(9, [0; 32]);
    let p = r.prices();
    let sig = [chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    for row in rows {
        let (c, name) = (hex16(&row["opType"]), s(&row["name"]));
        for (who, signer) in [("wallet", V6Signer::Wallet), ("zero", V6Signer::Zero)] {
            if let Some(e) = row["envelope"].get(who) {
                assert_eq!(signer.envelope(p.read(), p.absent()), n(e), "{name}: the {who} envelope");
            }
        }
        let worst = row["envelope"].as_object().unwrap().values().map(n).max().unwrap();
        let own = n(&row["ownPresentReads"]) * p.read() + n(&row["ownAbsentReads"]) * p.absent();
        // The managers' two existence tests for an AccountPolicy.
        let protection = n(&row["protectionTest"]);
        let managers = [code::DELEGATION_MANAGER_SET, code::DELEGATION_MANAGER_REVOKE];
        assert_eq!(protection, u64::from(managers.contains(&c)) * 2 * ie::MANAGER_PROTECTION_TEST, "{name}");
        assert_eq!(worst + own + protection + n(&row["compute"]), n(&row["opWork"]), "{name}: the parts");
        assert_eq!(work::base_op_work_in(c, &r), Some(n(&row["opWork"])), "{name}: opWork");
        let op = max_body(c);
        assert_eq!(work::handler_bound_bytes_under(&op, &r), n(&row["handlerWorstBytes"]), "{name}: state");
        let parts: u64 = row["handlerWorstParts"].as_object().unwrap().values().map(n).sum();
        assert_eq!(parts, n(&row["handlerWorstBytes"]), "{name}: the state's parts");
        let anchor = if c == code::IDENTITY_EXIT { p.read() } else { 0 };
        assert_eq!(anchor, n(&row["perAnchorEntry"]), "{name}: an anchor move's read");
        // Under the pTDH row, as the family's rule set is.
        let under = &row["underPtdhRow"];
        assert_eq!(work::admission_op_work(&op, &r), Some(n(&under["admissionOpWork"])), "{name}: admission");
        assert_eq!(work::admission_bound(&op, &sig, &r, false), Some(n(&under["leastMaxWork"])), "{name}");
        // Step 9 reads an identity's policy; IDENTITY_EXIT, principal zero,
        // has none to read.
        let policy = n(&row["leastMaxWorkWithPolicy"]) - n(&row["leastMaxWork"]);
        if c == code::IDENTITY_EXIT {
            assert_eq!(policy, 0, "{name}: no identity policy read");
        } else {
            assert_eq!(policy, work::POLICY_READ_MAX, "{name}: the policy read");
            let bound = work::admission_bound(&op, &sig, &r, true);
            assert_eq!(bound, Some(n(&under["leastMaxWork"]) + policy), "{name}");
        }
        // Without the row the exit's admission is 4,600 less, IDENTITY_REMOVE's
        // receiving-mask upkeep (P65 12); the others are the same.
        let less = n(&under["admissionOpWork"]) - n(&row["admissionOpWork"]);
        assert_eq!(less, if c == code::IDENTITY_EXIT { 4_600 } else { 0 }, "{name}");
        // The body at its CE maximum, and the transaction with one
        // signature: the accepted vector's, with that body.
        let primary = registry().primary_type(c, 1).unwrap();
        let body = registry().struct_names().find(|x| *x == format!("{primary}Body")).unwrap();
        let ce = registry().encode_vec(&Ty::Struct(body), &op.to_value()).unwrap();
        assert_eq!(ce.len() as u64, n(&row["bodyBytesMax"]), "{name}: the body's bytes");
        let a = accepted.iter().find(|a| hex16(&a["opType"]) == c).unwrap();
        let mut tx = SignedTx::decode(&unhex(s(&a["signedTx"])).unwrap()).unwrap();
        assert_eq!(tx.signatures.len(), 1);
        tx.body = op.to_value();
        assert_eq!(tx.encode().unwrap().len() as u64, n(&row["txBytesOneSignature"]), "{name}: the bytes");
    }
}

/// `rv9Numbers`: each number under its name, operations in the schema's
/// registry and the code in codes.rs's (their rows, reserved before rule
/// version 9, are the registry copy's, `scripts/check_registry.py`).
#[test]
fn the_numbers() {
    let v = vectors();
    let rows = v["rv9Numbers"].as_array().unwrap();
    // The five operations, three codes (NOT_MANAGER, and A2's
    // DELEGATION_TERM and PRIMARY_NOT_BOUND) and E15's family.
    assert_eq!(rows.len(), 9);
    for row in rows {
        let x = hex16(&row["number"]);
        match s(&row["space"]) {
            "opType" => assert_eq!(registry().op(x).map(|o| o.name), Some(s(&row["name"]))),
            "error" => assert_eq!(codes::name(x), s(&row["name"])),
            // chain-state's HANDLE_TAKE_BACK, which chain-tx doesn't see.
            "family" => assert_eq!((x, s(&row["name"])), (0x0133, "HandleTakeBack")),
            other => panic!("space {other}"),
        }
    }
    assert_eq!(codes::NOT_MANAGER, 0x2122);
}

/// `rv9Schedule`: rule version 9's entry sets no key, so its params are
/// empty with their hash, the crate builds that entry, and
/// `minTxRuleVersion` stays 1. The vectors' rule version 7 entry is the
/// crate's; their rule version 8 is the reference's empty stand-in for the
/// pTDH row, whose entry the crate carries (`ptdh::entry_params`).
#[test]
fn the_schedule() {
    let v = vectors();
    let x = &v["rv9Schedule"];
    let entries = x["entries"].as_array().unwrap();
    let by = |rv: u64| entries.iter().find(|e| n(&e["ruleVersion"]) == rv).unwrap();
    let params_of = |e: &Json| -> Vec<params::Param> {
        e["params"].as_array().unwrap().iter().map(|p| (hex16(&p["key"]), unhex(s(&p["value"])).unwrap())).collect()
    };
    for e in entries {
        let want = unhex32(s(&e["paramsHash"])).unwrap();
        assert_eq!(params::params_hash(&params_of(e)), want, "rule version {}", e["ruleVersion"]);
    }
    assert_eq!(params_of(by(7)), chain_tx::waves::entry_params([0; 32]));
    assert!(params_of(by(8)).is_empty(), "the reference's rule version 8 sets nothing");
    assert_eq!(params_of(by(9)), ie::entry_params());
    assert!(x["rv9EntryKeys"].as_array().unwrap().is_empty());
    assert_eq!(n(&x["minTxRuleVersion"]), 1);
    assert!(ie::entry_params().iter().all(|(k, _)| *k != 0x0601), "minTxRuleVersion untouched");
}

/// `rv9Accepted`: each operation, signed at rule version 9 and at rule
/// version 1, refused at step 1 by rule versions 1 to 8 (0x0107) and
/// admitted by rule version 9, its txId the vectors' and its signature
/// the signer's (step 8).
#[test]
fn accepted_at_rule_version_9_alone() {
    let v = vectors();
    let rows = v["rv9Accepted"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for a in rows {
        let name = s(&a["name"]);
        for (tx, id) in [(&a["signedTx"], &a["txId"]), (&a["signedAtRuleVersion1"], &a["txIdAt1"])] {
            let raw = unhex(s(tx)).unwrap();
            for b in a["byRuleVersion"].as_array().unwrap() {
                let rv = n(&b["ruleVersion"]) as u32;
                let want = (hex16(&b["code"]), n(&b["detail"]) as u32);
                assert_eq!(verdict(&raw, rv), want, "{name} at rule version {rv}");
            }
            assert_eq!(hex16(&a["atRuleVersion9"]), 0);
            let r = rules_at(9, network(&raw));
            let adm = admit(&raw, &r).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(adm.tx_id, unhex32(s(id)).unwrap(), "{name}: txId");
            assert_eq!(adm.op.code(), hex16(&a["opType"]));
            verify_signature(&adm, None, &Native).unwrap_or_else(|e| panic!("{name}: step 8 {e}"));
        }
    }
}

/// `rv9Step5` and `rv9Step6`: each case's code and detail at rule version
/// 9, 0 for a body that passes.
#[test]
fn steps_5_and_6() {
    let v = vectors();
    let (five, six) = (v["rv9Step5"].as_array().unwrap(), v["rv9Step6"].as_array().unwrap());
    // Step 6's 47 since A4: DELEGATION_MANAGER_SET at use cases 1 and 17
    // (0x010A, field 5), and 2 and 16, its range's ends, passing.
    assert_eq!((five.len(), six.len()), (7, 47));
    for c in five.iter().chain(six) {
        let raw = unhex(s(&c["signedTx"])).unwrap();
        let want = (hex16(&c["code"]), n(&c["detail"]) as u32);
        assert_eq!(verdict(&raw, 9), want, "{}", s(&c["name"]));
    }
}

/// `rv9Prices`' DELEGATION_SET row (A2): its opWork stays rule version 6's
/// 34,700; a use case 997 with principal p reads the delegate's
/// AddressBinding, metered as made (3,700 present, 2,400 absent), so its
/// admission counts the present read; and step 9's least maxWork for each.
#[test]
fn delegation_set_from_rule_version_9() {
    let v = vectors();
    let row = v["rv9Prices"].as_array().unwrap().iter().find(|r| hex16(&r["opType"]) == code::DELEGATION_SET).unwrap();
    let r = rules_at(9, [0; 32]);
    let p = r.prices();
    assert_eq!(work::base_op_work_in(code::DELEGATION_SET, &r), Some(n(&row["opWork"])));
    assert_eq!((p.read(), p.absent()), (n(&row["plus997"]["present"]), n(&row["plus997"]["absent"])));
    let sig = [chain_tx::header::SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let set = |use_case| {
        Op::DelegationSet(chain_tx::ops::DelegationSet {
            collection: ALL_COLLECTIONS,
            delegate: [0xde; 20],
            use_case,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 1,
        })
    };
    for (key, use_case) in [("997", 997), ("other", 3)] {
        let op = set(use_case);
        assert_eq!(work::admission_op_work(&op, &r), Some(n(&row["admissionOpWork"][key])), "{key}: admission");
        assert_eq!(
            work::admission_bound(&op, &sig, &r, false),
            Some(n(&row["leastMaxWork"][key])),
            "{key}: least maxWork"
        );
    }
}
