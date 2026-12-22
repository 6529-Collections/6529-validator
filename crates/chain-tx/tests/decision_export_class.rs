//! The decision export's class vectors (P61 1.28 "Decision export",
//! the draft rules; `vectors-passkeys.json`'s
//! `decisionExportClass`), replayed at rule version 18 as a test composes
//! it (`Rules::export_preview`). DECISION_EXPORT_SET is POLICY whoever
//! signs it:
//!
//! - `wallet`: a wallet with its own rules, the vectors' policy decoded
//!   from its bytes, judged by step 9's wallet rules (`wallet_rules::judge`)
//!   with the vector's signers, and the operation's class
//!   (`wallet_rules::wallet_op`).
//! - `identity`: an identity with a policy (or none), its wallets bound,
//!   judged by step 8's signer rule (`envelope::check_signers`) with the
//!   first signer as entry 0 and the rest as co-signers, and the class
//!   the admitted operation takes (`Admitted::policy_class`).
//!
//! Each row's code and detail are the vector's. The window of delayed large
//! payments (rule version 17) is a rule beside the class and is not part of
//! these rows.

use chain_tx::envelope::{check_signers, Account, Admitted, SignedTx};
use chain_tx::hash::{address_word, unhex, B32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{self, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::shared::{self, Policy};
use chain_tx::wallet_rules::{judge, wallet_op, EscrowRead, WalletOp, WalletPolicy, WalletState};
use chain_tx::wave_ops::DecisionExportSet;
use serde_json::Value as J;

const ONE: u128 = 1_000_000_000_000_000_000;
const W: [u8; 20] = [0x77; 20];

fn group() -> J {
    let v: J = serde_json::from_str(include_str!("../vectors/spec/vectors-passkeys.json")).unwrap();
    let g = v["decisionExportClass"].clone();
    assert!(!g.is_null(), "vectors-passkeys.json has no decisionExportClass: its copy predates P61 1.28");
    g
}

fn rules() -> Rules {
    Rules::export_preview([1; 32])
}

fn bytes(j: &J) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

fn address(j: &J) -> [u8; 20] {
    bytes(j).try_into().unwrap()
}

/// The last 20 bytes of a member's id: its address.
fn of_word(id: &B32) -> [u8; 20] {
    id[12..].try_into().unwrap()
}

fn code_of(j: &J) -> u16 {
    u16::from_str_radix(j.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// A row's operation: DECISION_EXPORT_SET with a line, PROFILE_REPLACE, or
/// a BALANCE_TRANSFER of the currency of the row's `amount`. The identity
/// side's transfer names no amount: an identity's policy classes a
/// transfer by its type alone (`shared::class_of`), so it moves one unit.
fn op_of(row: &J, r: &Rules) -> Op {
    match code_of(&row["opType"]) {
        ops::code::DECISION_EXPORT_SET => Op::DecisionExportSet(DecisionExportSet {
            wave_id: [1; 32],
            decision_id: [2; 32],
            expected_export_version: 0,
            export_line: [0x44; 20],
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        }),
        ops::code::PROFILE_REPLACE => Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: vec![1] }),
        ops::code::BALANCE_TRANSFER => Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id: r.currency_asset,
            amount: row["amount"].as_str().map_or(ONE, |a| a.parse().unwrap()),
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: address_word(&[0x99; 20]),
            memo: [0; 32],
        }),
        other => panic!("{}: an operation 0x{other:04X}", row["id"]),
    }
}

/// `op` signed by `key` for `principal` at rule version 18.
fn admitted(op: Op, principal: B32, key: &[u8; 20]) -> Admitted {
    let header = TxHeader {
        rule_version: chain_tx::decisions_export::RULE_VERSION,
        principal,
        key_type: 1,
        key_id: address_word(key),
        expires_at: 1,
        ..TxHeader::default()
    };
    let tx = SignedTx {
        network_id: [1; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [9; 32], size: 0 }
}

/// The vector's outcome, `admitted` or its code and detail, and what we
/// got, as strings alike.
fn outcome<T>(got: Result<T, chain_tx::codes::Reject>) -> (String, Option<String>) {
    match got {
        Ok(_) => ("admitted".into(), None),
        Err(r) => (format!("0x{:04X}", r.code), Some(format!("0x{:08X}", r.detail))),
    }
}

fn want(row: &J) -> (String, Option<String>) {
    (row["expect"].as_str().unwrap().to_string(), row["detail"].as_str().map(str::to_string))
}

#[test]
fn a_wallet_with_rules_sets_an_export_under_its_policy_rule() {
    let v = group();
    let g = &v["wallet"];
    let r = rules();
    let policies: Vec<(String, WalletPolicy)> = g["policies"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, hex)| {
            let b = bytes(hex);
            let value = registry().decode(&Ty::Struct("Policy2"), &mut Reader::new(&b)).expect("a Policy2");
            let p = WalletPolicy::from_value(&value).expect("a wallet policy");
            assert_eq!(p.encode().unwrap(), b, "{name} encodes back");
            (name.clone(), p)
        })
        .collect();
    let policy = |name: &str| &policies.iter().find(|(n, _)| n == name).expect("a named policy").1;
    // P, B and R are the default policy's three members, in order.
    let members: Vec<[u8; 20]> = policy("default").policy.members.iter().map(|m| of_word(&m.id)).collect();
    let who = |j: &J| match j.as_str().unwrap() {
        "P" => members[0],
        "B" => members[1],
        "R" => members[2],
        other => panic!("{other}"),
    };
    let rows = g["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 5);
    for row in rows {
        let id = row["id"].as_str().unwrap();
        assert_eq!(row["ruleVersion"].as_u64(), Some(u64::from(r.version)), "{id}");
        let op = op_of(row, &r);
        if op.code() == ops::code::DECISION_EXPORT_SET {
            assert_eq!(row["class"].as_str(), Some("POLICY"), "{id}");
            assert_eq!(wallet_op(&op, 1_000, &r.currency_asset), Some(WalletOp::Policy), "{id}");
        }
        let st = WalletState {
            policy: policy(row["policy"].as_str().unwrap()),
            pending: None,
            locked: false,
            bucket_left: 100 * ONE,
            spendable: 1_000 * ONE,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let signers: Vec<[u8; 20]> = row["signers"].as_array().unwrap().iter().map(who).collect();
        let a = admitted(op, [0; 32], &W);
        assert_eq!(outcome(judge(&st, &a, &signers, 1_000, &r)), want(row), "{id}");
    }
}

#[test]
fn an_identity_sets_an_export_under_its_policy_rule() {
    let v = group();
    let g = &v["identity"];
    let r = rules();
    let p: B32 = unhex(g["identity"].as_str().unwrap()).unwrap().try_into().unwrap();
    let wallets: Vec<(String, [u8; 20])> =
        g["wallets"].as_object().unwrap().iter().map(|(n, a)| (n.clone(), address(a))).collect();
    let wallet = |j: &J| wallets.iter().find(|(n, _)| j.as_str() == Some(n.as_str())).expect("a named wallet").1;
    let policies: Vec<(String, Policy)> = g["policies"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, hex)| {
            let b = bytes(hex);
            let value = registry().decode(&Ty::Struct("Policy"), &mut Reader::new(&b)).expect("a Policy");
            (name.clone(), Policy::from_value(&value).expect("an identity policy"))
        })
        .collect();
    // Every wallet the vectors name is bound to the identity.
    let bound = |a: &[u8; 20]| wallets.iter().any(|(_, w)| w == a);
    let class = |j: &J| match j.as_str() {
        Some("POLICY") => Some(shared::class::POLICY),
        Some("MONEY") => Some(shared::class::MONEY),
        None => None,
        Some(other) => panic!("{other}"),
    };
    let rows = g["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 9);
    for row in rows {
        let id = row["id"].as_str().unwrap();
        assert_eq!(row["ruleVersion"].as_u64(), Some(u64::from(r.version)), "{id}");
        let signers: Vec<[u8; 20]> = row["signers"].as_array().unwrap().iter().map(wallet).collect();
        let a = admitted(op_of(row, &r), p, &signers[0]);
        assert_eq!(a.policy_class(), class(&row["class"]), "{id}");
        let account = match row["policy"].as_str() {
            Some(name) => {
                Account::Identity { policy: Some(&policies.iter().find(|(n, _)| n == name).unwrap().1), bound: &bound }
            }
            None if r.identity_policies() => {
                Account::NoPolicy { bound: &bound, wallets: wallets.len() as u8, control: r.control_rule() }
            }
            None => Account::Identity { policy: None, bound: &bound },
        };
        assert_eq!(outcome(check_signers(&a, &signers[1..], account)), want(row), "{id}");
    }
}
