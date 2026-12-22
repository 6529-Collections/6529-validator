//! The spec's class vectors for the created assets
//! (`vectors-classes-assets.json`, P61 1.18, written by the reference's
//! `vectors_classes_f11.py` through its step 9 judgement), replayed through
//! `judge` over the default wallet. Each case is step 9's class judgement
//! alone: its operation, its signers in list order and the lock, with the
//! file's `context` for what every case reads (the policy, W's balance,
//! `everydayReserve`, the header's `maxFee`, the time and the bucket). The
//! file's keys, the context's and each case's are checked whole, so a key
//! this replay does not read fails it. The context's policy is checked
//! against the default wallet in full: its text, its members and their
//! kinds, each class's rule over every set of P, B and R, the limit and
//! the recovery delay. Each case's class is checked against `wallet_op`; a
//! refusal gives its code and detail exactly; `passesClassStep` gives the
//! path its class and signers take, the charge, whether the fee allowance
//! counts it and the members that signed, with MONEY's signers read from
//! the policy. The file's `identityClasses`, the class of ASSET_CREATE
//! and ASSET_MINT signed for an identity under its policy (1.9) and step
//! 9's signer check under that policy, are replayed through
//! `envelope::resolve_governed_in` over the policy the file gives as its
//! CE bytes (`check_identity_classes`). The helpers here serve the pools'
//! replay too.

use super::*;
use serde_json::Value as J;
use std::collections::BTreeSet;

fn vectors() -> J {
    serde_json::from_str(include_str!("../../../vectors/spec/vectors-classes-assets.json"))
        .expect("vectors-classes-assets.json")
}

pub(super) fn u128_of(j: &J) -> u128 {
    j.as_str().expect("an amount as a decimal string").parse().expect("an amount")
}

pub(super) fn keys(j: &J) -> BTreeSet<String> {
    j.as_object().expect("an object").keys().cloned().collect()
}

pub(super) fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The context's keys every class file has; the pools' adds the currency.
pub(super) const CONTEXT_KEYS: [&str; 8] =
    ["policy", "dailyLimit", "everydayReserve", "walletBalance", "headerFee", "maxFee", "timeMs", "bucketAtMs"];

/// The keys every case has; `bucketUsed`, `walletBalance` and `detail`
/// are a case's own where it has them.
pub(super) const CASE_KEYS: [&str; 9] =
    ["id", "ruleVersion", "opType", "policy", "signers", "locked", "body", "class", "expect"];

/// The context's policy, as the file writes it: vectors-passkeys.json's
/// `policy.default`.
const POLICY_TEXT: &str = "vectors-passkeys.json policy.default: P (WALLET) the everyday key, B (WALLET), R \
     (HELPER); EVERYDAY P alone, MONEY ALL [P, B], POLICY ANY [ALL [P, B], ALL [P, R]], RECOVERY ANY [B, R], \
     STOP ANY [B, ALL [P, R]]; dailyLimit 100, recoveryDelayDays 7";

/// The default wallet is the context's policy in full: P, B and R with
/// their kinds, each class's rule over every set of the three, the limit
/// and the recovery delay.
pub(super) fn check_policy(ctx: &J, pol: &WalletPolicy) {
    assert_eq!(ctx["policy"], POLICY_TEXT, "the context's policy");
    assert_eq!(
        pol.policy.members,
        vec![member(P, MEMBER_WALLET), member(B, MEMBER_WALLET), member(R, MEMBER_HELPER)],
        "P and B wallets, R a helper"
    );
    for set in 0u16..8 {
        let (p, b, r) = (set & 1 != 0, set & 2 != 0, set & 4 != 0);
        let want = [
            (class::EVERYDAY, p),
            (class::MONEY, p && b),
            // ANY [ALL [P, B], ALL [P, R]]
            (class::POLICY, p && (b || r)),
            (class::RECOVERY, b || r),
            (class::STOP, b || (p && r)),
        ];
        for (cls, met) in want {
            assert_eq!(pol.meets(cls, set), met, "class {cls}, members {set:03b}");
        }
    }
    assert_eq!(
        (pol.daily_limit, pol.recovery_delay_days),
        (u128_of(&ctx["dailyLimit"]), 7),
        "dailyLimit 100, recoveryDelayDays 7"
    );
}

/// A case's signers in list order, and the members that signed, bit i for
/// member i of the policy.
pub(super) fn signers_of(c: &J, id: &str) -> (Vec<[u8; 20]>, u16) {
    let signers: Vec<[u8; 20]> = c["signers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| match s.as_str().unwrap() {
            "P" => P,
            "B" => B,
            "R" => R,
            o => panic!("{id}: {o}"),
        })
        .collect();
    let set = signers.iter().fold(0u16, |s, a| s | 1 << [P, B, R].iter().position(|x| x == a).unwrap());
    (signers, set)
}

/// `identityClasses`' keys, and each of its rows'.
const IDENTITY_KEYS: [&str; 4] = ["identity", "wallets", "policy", "rows"];
const IDENTITY_ROW_KEYS: [&str; 6] = ["id", "ruleVersion", "opType", "signers", "class", "result"];

/// p's transaction of `op` with entry 0 wallet `w`'s key (key type 1), as
/// step 8 leaves it for step 9.
fn identity_tx(op: Op, p: B32, w: [u8; 20]) -> Admitted {
    let header = TxHeader { principal: p, key_type: 1, key_id: address_word(&w), ..TxHeader::default() };
    let tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// A class file's `identityClasses` (1.9): the class of the operations in
/// `ops` that a wallet of identity p signs for p, and step 9's signer
/// check under p's policy, replayed through `envelope::resolve_governed_in`
/// (the class `Admitted::policy_class_in` gives, the signers
/// `Policy::check_direct_signers_from` checks). The policy is the file's
/// `policy` bytes, decoded by the schema and checked whole: its members
/// are the file's wallets A, B and C, each a WALLET, in that order; its
/// MONEY rule holds for any two of them and its POLICY rule for all three
/// alone, over every set of the three; it has no other rule. Each row's
/// keys are checked whole. A row's first signer is entry 0 and the rest
/// its co-signers, each bound to p; its result is the code and detail step
/// 9 refuses with, or 0 and 0 for a pass. Each operation has two rows, in
/// `ops`' order: A alone refused, and A with B passing, which holds under
/// MONEY's rule and not under POLICY's.
pub(super) fn check_identity_classes(ic: &J, ops: &[u16], file: &str) {
    assert_eq!(keys(ic), set_of(&IDENTITY_KEYS), "{file}: identityClasses' keys");
    let p = crate::hash::unhex32(ic["identity"].as_str().unwrap()).expect("p, 32 bytes");
    assert_ne!(p, [0; 32], "{file}: p an identity, not principal zero");
    let ws = &ic["wallets"];
    assert_eq!(keys(ws), set_of(&["A", "B", "C"]), "{file}: the wallets' keys");
    let wallet = |x: &str| -> [u8; 20] {
        let b = crate::hash::unhex(ws[x].as_str().unwrap()).expect("an address in hex");
        b.try_into().unwrap_or_else(|_| panic!("{file}: wallet {x}, 20 bytes"))
    };
    let abc = [wallet("A"), wallet("B"), wallet("C")];
    let ce = crate::hash::unhex(ic["policy"].as_str().unwrap()).expect("the policy's CE bytes");
    let mut r = crate::schema::Reader::new(&ce);
    let value = registry().decode(&Ty::Struct("Policy"), &mut r).unwrap_or_else(|c| panic!("{file}: 0x{c:04X}"));
    assert_eq!(r.remaining(), 0, "{file}: the policy's bytes, read whole");
    let pol = Policy::from_value(&value).expect("a policy");
    assert_eq!(pol.encode().unwrap(), ce, "{file}: the policy's CE, written again");
    assert_eq!(pol.members, abc.map(|a| member(a, MEMBER_WALLET)).to_vec(), "{file}: A, B and C, wallets");
    let classes: Vec<u8> = pol.rules().iter().map(|r| r.class).collect();
    assert_eq!(classes, [class::MONEY, class::POLICY], "{file}: a MONEY rule and a POLICY rule alone");
    for set in 0u16..8 {
        let holds = |cls: u8| shared::evaluate(pol.rule(cls).unwrap().nodes, set, None);
        let n = set.count_ones();
        assert_eq!((holds(class::MONEY), holds(class::POLICY)), (n >= 2, n == 3), "{file}: members {set:03b}");
    }
    let bound = |w: &[u8; 20]| abc.contains(w);
    let mut seen = Vec::new();
    for c in ic["rows"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        assert_eq!(keys(c), set_of(&IDENTITY_ROW_KEYS), "{id}: the row's keys");
        assert_eq!(c["ruleVersion"].as_u64(), Some(12), "{id}: rule version 12");
        let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let signers: Vec<[u8; 20]> = c["signers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| match s.as_str().unwrap() {
                "A" => abc[0],
                "B" => abc[1],
                "C" => abc[2],
                o => panic!("{id}: {o}"),
            })
            .collect();
        let a = identity_tx(zero_op(code, 1), p, signers[0]);
        // The class under an identity's policy, the same with rule version
        // 12's proxy TDH classes (`ptdh_classes`) as without.
        assert_eq!(c["class"], "MONEY", "{id}");
        assert_eq!((a.policy_class(), a.policy_class_in(true)), (Some(class::MONEY), Some(class::MONEY)), "{id}");
        let account = crate::envelope::Account::Identity { policy: Some(&pol), bound: &bound };
        let got = crate::envelope::resolve_governed_in(&a, &signers[1..], account, false, true);
        let result: Vec<u64> = c["result"].as_array().unwrap().iter().map(|x| x.as_u64().unwrap()).collect();
        match got {
            Ok(_) => assert_eq!(result, [0, 0], "{id}: a pass"),
            Err(r) => assert_eq!(result, [u64::from(r.code), u64::from(r.detail)], "{id}: {r}"),
        }
        seen.push((code, signers.len(), result[0]));
    }
    let want: Vec<(u16, usize, u64)> =
        ops.iter().flat_map(|&o| [(o, 1, u64::from(codes::SIGNER_THRESHOLD)), (o, 2, 0)]).collect();
    assert_eq!(seen, want, "{file}: for each operation, A alone refused and A with B passing");
}

#[test]
fn the_spec_class_vectors_for_the_created_assets() {
    let v = vectors();
    // identityClasses is replayed on its own
    // (`the_spec_identity_classes_for_the_created_assets`).
    assert_eq!(keys(&v), set_of(&["about", "context", "assetClasses", "identityClasses"]), "the file's keys");
    let ctx = &v["context"];
    assert_eq!(keys(ctx), set_of(&CONTEXT_KEYS), "the context's keys");
    let pol = default_wallet();
    check_policy(ctx, &pol);
    let (reserve, max_fee) = (u128_of(&ctx["everydayReserve"]), u128_of(&ctx["maxFee"]));
    assert!(u128_of(&ctx["headerFee"]) <= max_fee, "the header's fee within its maxFee");
    let (t_ms, at_ms) = (ctx["timeMs"].as_u64().unwrap(), ctx["bucketAtMs"].as_u64().unwrap());
    let balance = u128_of(&ctx["walletBalance"]);
    let case_keys = set_of(&CASE_KEYS);
    let mut seen = 0;
    for c in v["assetClasses"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let k = keys(c);
        let refused = c["expect"] != "passesClassStep";
        // The case's keys whole: no per-case balance, bucket or time here.
        let mut want_keys = case_keys.clone();
        if refused {
            want_keys.insert("detail".into());
        }
        assert_eq!(k, want_keys, "{id}: the case's keys, a detail with a refusal alone");
        // Rule version 12's cases, and at rule version 14 one for each
        // operation the heir rule changes, its class unchanged: each judged
        // under its own rule version's rule set (`judged_at`).
        assert!(matches!(c["ruleVersion"].as_u64(), Some(12 | 14)), "{id}: its rule version");
        assert_eq!(c["policy"].as_bool(), Some(true), "{id}");
        let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        assert!(crate::assets::OPS.contains(&code), "{id}: a created asset's operation");
        // Each class reads no body field: the zero body is the case's.
        assert_eq!(c["body"], serde_json::json!({}), "{id}: a body no class reads");
        let op = zero_op(code, 1);
        assert_eq!(c["class"], "MONEY", "{id}");
        assert_eq!(wallet_op(&op, t_ms, &rules().currency_asset), Some(WalletOp::Money), "{id}: the class");
        assert_eq!(fixed_class(code), Some(WalletOp::Money), "{id}: the table's row");
        let (signers, set) = signers_of(c, id);
        // The bucket through the code's own refill, and what W may spend
        // above everydayReserve after the header's maxFee.
        let st = WalletState {
            locked: c["locked"].as_bool().unwrap(),
            bucket_left: Bucket { used: 0, at_ms }.left(pol.daily_limit, t_ms),
            spendable: balance.saturating_sub(max_fee).saturating_sub(reserve),
            ..state(&pol)
        };
        let got = judged_at(&st, op, &signers, c["ruleVersion"].as_u64().unwrap());
        if refused {
            let r = got.expect_err(id);
            assert_eq!(format!("0x{:04X}", r.code), c["expect"].as_str().unwrap(), "{id}");
            assert_eq!(u64::from(r.detail), c["detail"].as_u64().unwrap(), "{id}: the detail");
        } else {
            // A MONEY class passes only for signers meeting MONEY, by the
            // policy: MONEY's path, locked or not, no bucket charge, and
            // the fee allowance not counted.
            assert!(pol.meets(class::MONEY, set), "{id}: a pass by MONEY's signers");
            let verdict = got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
            assert_eq!((verdict.path, verdict.everyday_spend, verdict.counts), (Path::Money, None, false), "{id}");
            assert_eq!((verdict.set, verdict.helpers), (set, false), "{id}: the members that signed");
        }
        seen += 1;
    }
    assert_eq!(seen, 16, "every case");
}

/// The file's `identityClasses`: ASSET_CREATE and ASSET_MINT signed for an
/// identity under its policy (`check_identity_classes`).
#[test]
fn the_spec_identity_classes_for_the_created_assets() {
    check_identity_classes(
        &vectors()["identityClasses"],
        &[code::ASSET_CREATE, code::ASSET_MINT],
        "vectors-classes-assets.json",
    );
}
