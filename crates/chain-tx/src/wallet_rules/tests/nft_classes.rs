//! The spec's class vectors for the 6529 NFT (`vectors-classes-nft.json`,
//! P61 1.22, written by the reference's `vectors_classes_f11.py` through
//! its step 9 judgement), replayed through `judge` over the default wallet.
//! Each case is step 9's class judgement alone: its operation and body,
//! its signers in list order, the lock, the bucket used and W's balance,
//! with the file's `context` for what every case reads. The file's keys,
//! each case's and each body's are checked whole, so a key this replay
//! does not read fails it. The context's policy is checked against the
//! default wallet in full: its members and each class's rule over every
//! set of the three. Each case's class is checked against `wallet_op`;
//! a refusal gives its code and detail exactly; `passesClassStep` gives
//! the path its class and signers take, the charge and whether the fee
//! allowance counts it, with MONEY's signers read from the policy. The
//! file's `identityClasses`, the class of the five an identity's wallet
//! signs for it under its policy (1.9) and step 9's signer check under
//! that policy, are replayed as the created assets' are
//! (`assets_classes::check_identity_classes`).

use super::*;
use crate::nft_ops::ReceiptAccept;
use serde_json::Value as J;
use std::collections::BTreeSet;

fn vectors() -> J {
    serde_json::from_str(include_str!("../../../vectors/spec/vectors-classes-nft.json"))
        .expect("vectors-classes-nft.json")
}

fn u128_of(j: &J) -> u128 {
    j.as_str().expect("an amount as a decimal string").parse().expect("an amount")
}

fn keys(j: &J) -> BTreeSet<String> {
    j.as_object().expect("an object").keys().cloned().collect()
}

fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// The context's policy, as the file writes it: vectors-passkeys.json's
/// `policy.default`.
const POLICY_TEXT: &str = "vectors-passkeys.json policy.default: P (WALLET) the everyday key, B (WALLET), R \
     (HELPER); EVERYDAY P alone, MONEY ALL [P, B], POLICY ANY [ALL [P, B], ALL [P, R]], RECOVERY ANY [B, R], \
     STOP ANY [B, ALL [P, R]]; dailyLimit 100, recoveryDelayDays 7";

/// The default wallet is the context's policy in full: P, B and R with
/// their kinds, each class's rule over every set of the three, the limit
/// and the recovery delay.
fn check_policy(ctx: &J, pol: &WalletPolicy) {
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

/// The vector's operation: RECEIPT_ACCEPT from its body, whose keys are
/// its two fields; any other by its code with the zero body, the case's
/// body empty (its class reads no field).
fn op_of(c: &J, id: &str) -> Op {
    let code = u16::from_str_radix(c["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let b = &c["body"];
    if code == code::RECEIPT_ACCEPT {
        assert_eq!(keys(b), set_of(&["receiptId", "fee"]), "{id}: the body's keys");
        let receipt_id = crate::hash::unhex32(b["receiptId"].as_str().unwrap()).unwrap();
        return Op::ReceiptAccept(ReceiptAccept { receipt_id, fee: u128_of(&b["fee"]) });
    }
    assert_eq!(b, &serde_json::json!({}), "{id}: a body no class reads");
    zero_op(code, 1)
}

#[test]
fn the_spec_class_vectors_for_the_nft() {
    let v = vectors();
    // identityClasses is replayed on its own
    // (`the_spec_identity_classes_for_the_nft`).
    assert_eq!(keys(&v), set_of(&["about", "context", "nftClasses", "identityClasses"]), "the file's keys");
    let ctx = &v["context"];
    assert_eq!(
        keys(ctx),
        set_of(&[
            "policy",
            "dailyLimit",
            "everydayReserve",
            "walletBalance",
            "headerFee",
            "maxFee",
            "timeMs",
            "bucketAtMs"
        ]),
        "the context's keys"
    );
    let pol = default_wallet();
    check_policy(ctx, &pol);
    let (reserve, max_fee) = (u128_of(&ctx["everydayReserve"]), u128_of(&ctx["maxFee"]));
    assert!(u128_of(&ctx["headerFee"]) <= max_fee, "the header's fee within its maxFee");
    let t_ms = ctx["timeMs"].as_u64().unwrap();
    let at_ms = ctx["bucketAtMs"].as_u64().unwrap();
    let case_keys = set_of(&["id", "ruleVersion", "opType", "policy", "signers", "locked", "body", "class", "expect"]);
    let optional = set_of(&["bucketUsed", "walletBalance", "detail"]);
    let mut seen = 0;
    for c in v["nftClasses"].as_array().unwrap() {
        let id = c["id"].as_str().unwrap();
        let k = keys(c);
        assert!(case_keys.is_subset(&k), "{id}: a key missing");
        assert!(k.iter().all(|x| case_keys.contains(x) || optional.contains(x)), "{id}: an unread key");
        let refused = c["expect"] != "passesClassStep";
        assert_eq!(k.contains("detail"), refused, "{id}: a detail with a refusal alone");
        // Rule version 12's cases, and at rule version 14 one for each
        // operation the heir rule changes, its class unchanged: each judged
        // under its own rule version's rule set (`judged_at`).
        assert!(matches!(c["ruleVersion"].as_u64(), Some(12 | 14)), "{id}: its rule version");
        assert_eq!(c["policy"].as_bool(), Some(true), "{id}");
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
        // The members that signed, bit i for member i of the policy.
        let set = signers.iter().fold(0u16, |s, a| s | 1 << [P, B, R].iter().position(|x| x == a).unwrap());
        // The bucket through the code's own refill, and what W may spend
        // above everydayReserve after the header's maxFee.
        let bucket = Bucket { used: c.get("bucketUsed").map_or(0, u128_of), at_ms };
        let balance = u128_of(c.get("walletBalance").unwrap_or(&ctx["walletBalance"]));
        let st = WalletState {
            locked: c["locked"].as_bool().unwrap(),
            bucket_left: bucket.left(pol.daily_limit, t_ms),
            spendable: balance.saturating_sub(max_fee).saturating_sub(reserve),
            ..state(&pol)
        };
        let op = op_of(c, id);
        let fee = match &op {
            Op::ReceiptAccept(r) => r.fee,
            _ => 0,
        };
        // The case's class is the table's: MONEY, or EVERYDAY, a payment
        // of a receipt's fee (field 2) where it has one.
        let class = match c["class"].as_str().unwrap() {
            "MONEY" => WalletOp::Money,
            "EVERYDAY" if fee > 0 => WalletOp::Payment { amount: fee, field: 2 },
            "EVERYDAY" => WalletOp::Everyday,
            o => panic!("{id}: class {o}"),
        };
        assert_eq!(wallet_op(&op, t_ms, &rules().currency_asset), Some(class), "{id}: the class against wallet_op");
        let got = judged_at(&st, op, &signers, c["ruleVersion"].as_u64().unwrap());
        if refused {
            let r = got.expect_err(id);
            assert_eq!(format!("0x{:04X}", r.code), c["expect"].as_str().unwrap(), "{id}");
            assert_eq!(u64::from(r.detail), c["detail"].as_u64().unwrap(), "{id}: the detail");
        } else {
            let verdict = got.unwrap_or_else(|r| panic!("{id}: {r:?}"));
            // Signers meeting MONEY, by the policy, take MONEY's path for
            // either class, charge no bucket and are outside the fee
            // allowance; else EVERYDAY's, charging a receipt's fee where
            // it has one, and the allowance counts the transaction.
            let money = pol.meets(class::MONEY, set);
            let want =
                if money { (Path::Money, None, false) } else { (Path::Everyday, (fee > 0).then_some(fee), true) };
            assert_eq!((verdict.path, verdict.everyday_spend, verdict.counts), want, "{id}");
            assert_eq!((verdict.set, verdict.helpers), (set, false), "{id}: the members that signed");
        }
        seen += 1;
    }
    assert_eq!(seen, 54, "every case");
}

/// The file's `identityClasses`: the five an identity's wallet signs for
/// it, under its policy (`assets_classes::check_identity_classes`).
#[test]
fn the_spec_identity_classes_for_the_nft() {
    let five = [code::COLLECTION_CREATE, code::WORK_CREATE, code::NFT_MINT, code::CREATOR_ACCEPT, code::CLASS_ADD];
    super::assets_classes::check_identity_classes(&vectors()["identityClasses"], &five, "vectors-classes-nft.json");
}
