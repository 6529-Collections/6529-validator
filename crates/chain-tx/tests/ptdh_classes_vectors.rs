//! The pTDH classes' vectors (`vectors-ptdh.json`, group
//! `ptdhPolicyClass`, P61 1.29, 1.30 and 1.38), replayed through this
//! crate's classes and step 9's verdicts, under the rule set of each row's
//! rule version: the shared accounts row with the passkeys and the wallet
//! rules opened over it for rule version 11, and the same with
//! `ptdh_classes::open` for rule version 12 (the definition's flag, as the
//! row that opens it will hold it).
//!
//! - **Identities**: each row's operation for the identity, entry 0 its
//!   first signer and the others co-signers, every wallet named bound:
//!   under its policy, the class (`Admitted::policy_class_in`); with none
//!   in force, no class; and step 9's verdict
//!   (`envelope::check_signers_governed_in`), its code and detail.
//! - **A wallet with its own rules**: each row's operation signed by the
//!   wallet's member keys, locked or not: the class
//!   (`wallet_rules::wallet_op_in`) and step 9's judgement
//!   (`wallet_rules::judge`), its code and detail. The `revokeFees` rows'
//!   allowance and reserve are chain-exec's (tests/ptdh_revoke_fees.rs).

use chain_tx::envelope::{check_signers_governed_in, Account, Admitted, SignedTx};
use chain_tx::hash::{address_word, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{NonceSkip, Op, RatingSet};
use chain_tx::ptdh_ops::{scope, GrantScope, PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRate, PtdhRevoke};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{class, Policy};
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::{self as wr, EscrowRead, WalletOp, WalletPolicy, WalletState};
use serde_json::Value as J;

const NETWORK: B32 = [0x7d; 32];
const ONE: u128 = 1_000_000_000_000_000_000;

fn vectors() -> J {
    let path = format!("{}/vectors/spec/vectors-ptdh.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &J) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

fn address(v: &J) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

/// The rule set of rule version `rv`: 11's, or 12's with the flag.
fn rules_at(rv: u64) -> Rules {
    let mut r = Rules::multisig_preview(NETWORK);
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    wr::open(&mut d);
    r.define(&d);
    match rv {
        11 => r,
        12 => r.with_ptdh_classes(),
        other => panic!("rule version {other}"),
    }
}

/// The row's operation: its body any the class doesn't read.
fn op_of(name: &str) -> Op {
    let rating = RatingSet {
        matter: 1,
        target_kind: 1,
        target: [0x53; 32],
        category: [0x54; 32],
        category_name: String::new(),
        value: 5,
        prior_version: 0,
    };
    match name {
        "PTDH_GRANT" => Op::PtdhGrant(Box::new(PtdhGrant {
            scope: GrantScope { flags: scope::REP, ..GrantScope::default() },
            end_day: 0,
            grantees: vec![PtdhGrantee { kind: 1, id: [0x55; 32] }],
            amounts: vec![10],
        })),
        "PTDH_REVOKE" => Op::PtdhRevoke(PtdhRevoke { grant_ids: vec![[0x56; 32]] }),
        "PTDH_END_SET" => Op::PtdhEndSet(PtdhEndSet { grant_id: [0x56; 32], end_day: 0 }),
        "PTDH_RATE" => Op::PtdhRate(PtdhRate { rating, grant_id: [0x56; 32] }),
        "NONCE_SKIP" => Op::NonceSkip(NonceSkip { key_id: [0; 32], lane: 1, new_next: 1 }),
        other => panic!("{other}"),
    }
}

/// `op` for `principal`, entry 0 a key-type-1 signer whose keyId is `key`.
fn admitted(op: Op, principal: B32, key: &[u8; 20]) -> Admitted {
    let header = TxHeader { principal, key_type: 1, key_id: address_word(key), ..TxHeader::default() };
    let tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// A row's `[code, detail]`.
fn verdict(r: Result<(), chain_tx::codes::Reject>) -> (u64, u64) {
    r.map_or_else(|e| (u64::from(e.code), u64::from(e.detail)), |()| (0, 0))
}

fn want(row: &J) -> (u64, u64) {
    let r = row["result"].as_array().unwrap();
    (r[0].as_u64().unwrap(), r[1].as_u64().unwrap())
}

#[test]
fn the_identity_rows() {
    let v = vectors();
    let g = &v["ptdhPolicyClass"];
    assert_eq!(g["fromRuleVersion"], 12);
    let mut n = 0;
    for side in g["identities"].as_array().unwrap() {
        let p: B32 = bytes(&side["identity"]).try_into().unwrap();
        let wallets = side["wallets"].as_object().unwrap();
        let named: Vec<[u8; 20]> = wallets.values().map(address).collect();
        let pol = (!side["policy"].is_null()).then(|| {
            let raw = bytes(&side["policy"]);
            Policy::from_value(&registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&raw)).unwrap()).unwrap()
        });
        let bound = |w: &[u8; 20]| named.contains(w);
        for row in side["rows"].as_array().unwrap() {
            let id = row["id"].as_str().unwrap();
            let rules = rules_at(row["ruleVersion"].as_u64().unwrap());
            let op = op_of(row["op"].as_str().unwrap());
            let code = u16::from_str_radix(row["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            assert_eq!(op.code(), code, "{id}");
            let signers: Vec<[u8; 20]> =
                row["signers"].as_array().unwrap().iter().map(|s| address(&wallets[s.as_str().unwrap()])).collect();
            let a = admitted(op, p, &signers[0]);
            let class = match row["class"].as_str() {
                None => None,
                Some("MONEY") => Some(class::MONEY),
                Some("POLICY") => Some(class::POLICY),
                Some(other) => panic!("{id}: {other}"),
            };
            // The class the policy reads: none with no policy in force.
            let read = pol.as_ref().and_then(|_| a.policy_class_in(rules.ptdh_classes()));
            assert_eq!(read, class, "{id}");
            let account = match &pol {
                Some(pol) => Account::Identity { policy: Some(pol), bound: &bound },
                None => Account::NoPolicy { bound: &bound, wallets: named.len() as u8, control: rules.control_rule() },
            };
            let got = check_signers_governed_in(&a, &signers[1..], account, false, rules.ptdh_classes()).map(|_| ());
            assert_eq!(verdict(got), want(row), "{id}");
            n += 1;
        }
    }
    assert!(n >= 16, "{n} identity rows");
}

#[test]
fn the_wallet_rows() {
    let v = vectors();
    let w = &v["ptdhPolicyClass"]["wallet"];
    let members = w["members"].as_object().unwrap();
    let raw = bytes(&w["policy"]);
    let pol =
        WalletPolicy::from_value(&registry().decode(&Ty::Struct("Policy2"), &mut Reader::new(&raw)).unwrap()).unwrap();
    let mut n = 0;
    for row in w["rows"].as_array().unwrap() {
        let id = row["id"].as_str().unwrap();
        let rules = rules_at(row["ruleVersion"].as_u64().unwrap());
        let op = op_of(row["op"].as_str().unwrap());
        let signers: Vec<[u8; 20]> =
            row["signers"].as_array().unwrap().iter().map(|s| address(&members[s.as_str().unwrap()])).collect();
        let class = match row["class"].as_str().unwrap() {
            "revoke" => WalletOp::Revoke,
            "EVERYDAY" => WalletOp::Everyday,
            "POLICY" => WalletOp::Policy,
            other => panic!("{id}: {other}"),
        };
        assert_eq!(wr::wallet_op_in(&op, 1_000, &rules, EscrowRead::NotRead), Some(class), "{id}");
        let st = WalletState {
            policy: &pol,
            pending: None,
            locked: row["locked"].as_bool().unwrap(),
            bucket_left: 100 * ONE,
            spendable: 1_000 * ONE,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let a = admitted(op, [0; 32], &[0x77; 20]);
        let got = wr::judge(&st, &a, &signers, 1_000, &rules).map(|_| ());
        assert_eq!(verdict(got), want(row), "{id}");
        n += 1;
    }
    assert!(n >= 11, "{n} wallet rows");
}
