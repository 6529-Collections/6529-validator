//! The spec's class vectors for rule version 13's Ethereum inputs and
//! rule version 18's batch payments (`vectors-classes-rv13.json`, P61
//! 1.29, written by the reference's `vectors_classes_rv13.py` through its
//! step 9 judgement; the draft rules lines 14894-14901
//! and 24025-24033), replayed through `judge`. The file's policy is the
//! passkeys vectors' default wallet (P the everyday key, B, R a helper;
//! dailyLimit 100), read from its CE bytes and checked against its members
//! and kinds. Each case is step 9's class judgement alone: its operation,
//! its signers in list order and the lock, with an empty bucket and W's
//! balance well above the reserve. A batch's class is checked against
//! `wallet_op` (EVERYDAY a payment of the sum, naming body field 2), and a
//! pass by its path, with the bucket charged the sum where it is EVERYDAY.
//! The file's keys and each case's are checked whole.

use super::*;
use crate::batch::{BatchOutput, BatchTransfer};
use crate::hash::{unhex, unhex32};
use serde_json::Value as J;
use std::collections::BTreeSet;

fn vectors() -> J {
    serde_json::from_str(include_str!("../../../vectors/spec/vectors-classes-rv13.json"))
        .expect("vectors-classes-rv13.json")
}

fn keys(j: &J) -> BTreeSet<String> {
    j.as_object().expect("an object").keys().cloned().collect()
}

fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn address(j: &J) -> [u8; 20] {
    unhex(j.as_str().expect("an address")).expect("hex").try_into().expect("20 bytes")
}

fn word(j: &J) -> B32 {
    unhex32(j.as_str().expect("a word")).expect("32 bytes")
}

/// The file's policy from its CE bytes, its members in order P, B and R
/// with the file's addresses and kinds.
fn policy(v: &J) -> (WalletPolicy, [[u8; 20]; 3]) {
    let bytes = unhex(v["policy"].as_str().unwrap()).expect("hex");
    let mut reader = crate::schema::Reader::new(&bytes);
    let value = registry().decode(&Ty::Struct("Policy2"), &mut reader).expect("a Policy2");
    let pol = WalletPolicy::from_value(&value).expect("a wallet policy");
    assert_eq!(pol.encode().unwrap(), bytes, "it encodes back");
    let names = ["P", "B", "R"];
    assert_eq!(keys(&v["members"]), set_of(&names), "the members");
    let people = names.map(|n| address(&v["members"][n]));
    let kinds = names.map(|n| v["kinds"][n].as_u64().unwrap() as u8);
    assert_eq!(kinds, [MEMBER_WALLET, MEMBER_WALLET, MEMBER_HELPER], "P and B wallets, R a helper");
    let want: Vec<_> = people.iter().zip(kinds).map(|(a, kind)| member(*a, kind)).collect();
    assert_eq!(pol.policy.members, want, "the members in order");
    (pol, people)
}

/// A case's signers in list order, by the file's names.
fn signers(c: &J, people: &[[u8; 20]; 3]) -> Vec<[u8; 20]> {
    let at = |s: &J| match s.as_str().unwrap() {
        "P" => people[0],
        "B" => people[1],
        "R" => people[2],
        o => panic!("{o}"),
    };
    c["signers"].as_array().unwrap().iter().map(at).collect()
}

/// A case's result, `[code, detail]`, against `got`.
fn check_result(id: &str, got: &Result<Verdict, Reject>, want: &J) {
    let (code, detail) = (want[0].as_u64().unwrap(), want[1].as_u64().unwrap());
    match got {
        Ok(_) => assert_eq!((code, detail), (0, 0), "{id}: passed"),
        Err(r) => assert_eq!((u64::from(r.code), u64::from(r.detail)), (code, detail), "{id}: {r:?}"),
    }
}

#[test]
fn the_spec_class_vectors_for_rule_versions_13_and_18() {
    let v = vectors();
    assert_eq!(
        keys(&v),
        set_of(&["members", "kinds", "policy", "fromRuleVersion", "ethProofs", "batch"]),
        "the file's keys"
    );
    assert_eq!(v["fromRuleVersion"], 13);
    let (pol, people) = policy(&v);
    let t = 1_000;
    let state_of = |locked: bool| WalletState { locked, bucket_left: pol.daily_limit, ..state(&pol) };

    // Rule version 13's two, POLICY: P and B pass, P alone is refused.
    let mut eth = 0;
    for c in v["ethProofs"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        assert_eq!(keys(c), set_of(&["id", "ruleVersion", "opType", "signers", "class", "result"]), "{id}");
        assert_eq!(c["ruleVersion"], 13, "{id}");
        assert_eq!(c["class"], "POLICY", "{id}");
        let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert!(crate::schema::ETH_INPUT_OPS.contains(&code), "{id}");
        let op = zero_op(code, 1);
        assert_eq!(wallet_op(&op, t, &rules().currency_asset), Some(WalletOp::Policy), "{id}");
        let got = judge(&state_of(false), &adm(op, 0, 0), &signers(c, &people), t, &rules());
        check_result(id, &got, &c["result"]);
        eth += 1;
    }
    assert_eq!(eth, 4, "the Ethereum inputs' cases");

    // Rule version 18's batch payments, under a rule set that runs them,
    // with the file's currency in force.
    let b = &v["batch"];
    assert_eq!(keys(b), set_of(&["currency", "dailyLimit", "rows"]), "the batch part's keys");
    let currency = word(&b["currency"]);
    assert_eq!(b["dailyLimit"].as_str().unwrap().parse::<u128>().unwrap(), pol.daily_limit, "dailyLimit 100");
    let r = crate::batch::opened(Rules { currency_asset: currency, ..rules() });
    let case_keys = set_of(&[
        "id",
        "ruleVersion",
        "opType",
        "assetId",
        "amounts",
        "sum",
        "class",
        "locked",
        "signers",
        "rule",
        "result",
    ]);
    let mut rows = 0;
    for c in b["rows"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let mut want_keys = case_keys.clone();
        if c.get("bucketAfter").is_some() {
            want_keys.insert("bucketAfter".into());
        }
        assert_eq!(keys(c), want_keys, "{id}: the case's keys");
        assert_eq!(c["ruleVersion"].as_u64(), Some(u64::from(crate::batch::OPENING_RULE_VERSION)), "{id}");
        assert_eq!(c["opType"], "0x0909", "{id}");
        let amounts = c["amounts"].as_array().unwrap().iter().map(|a| a.as_str().unwrap().parse::<u128>().unwrap());
        let outputs = amounts.enumerate().map(|(i, amount)| BatchOutput { to: [i as u8 + 1; 20], amount });
        let o = BatchTransfer { asset_id: word(&c["assetId"]), outputs: outputs.collect() };
        // The sum as the file writes it; past u128 it is 2^128.
        let sum = c["sum"].as_str().unwrap();
        match o.sum() {
            Some(s) => assert_eq!(s.to_string(), sum, "{id}"),
            None => assert_eq!(sum, "340282366920938463463374607431768211456", "{id}: 2^128"),
        }
        let op = Op::BatchTransfer(o.clone());
        let class = wallet_op(&op, t, &currency);
        match c["class"].as_str().unwrap() {
            "EVERYDAY" => {
                let amount = o.sum().expect("a sum within u128");
                assert_eq!(class, Some(WalletOp::Payment { amount, field: 2 }), "{id}");
            }
            "MONEY" => assert_eq!(class, Some(WalletOp::Money), "{id}"),
            other => panic!("{id}: class {other}"),
        }
        let got = judge(&state_of(c["locked"].as_bool().unwrap()), &adm(op, 0, 0), &signers(c, &people), t, &r);
        check_result(id, &got, &c["result"]);
        if let Ok(verdict) = &got {
            let (path, spend) = match c["rule"].as_str().unwrap() {
                "EVERYDAY" => (Path::Everyday, o.sum()),
                "MONEY" => (Path::Money, None),
                other => panic!("{id}: rule {other}"),
            };
            assert_eq!((verdict.path, verdict.everyday_spend), (path, spend), "{id}");
            // The bucket, empty before, holds the sum after.
            let after = c.get("bucketAfter").map(|a| a.as_str().unwrap().parse::<u128>().unwrap());
            assert_eq!(after, spend, "{id}: the bucket after");
        } else {
            assert!(c.get("bucketAfter").is_none(), "{id}");
        }
        rows += 1;
    }
    assert_eq!(rows, 9, "the batch rows");
}
