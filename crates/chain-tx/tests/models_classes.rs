//! The model list's class cases in `vectors/spec/vectors-classes-models.json`.
//! MODEL_REGISTER and
//! MODEL_WITHDRAW are EVERYDAY from rule version 12
//! (`wallet_rules::EVERYDAY_OPS`), so the default wallet's phone P alone
//! signs either, and a locked wallet holds them without MONEY (0x0216).
//!
//! Each row goes through `judge` over the file's policy, decoded from its
//! bytes and checked against its members and their kinds, with the row's
//! signers and lock. The file's keys and each row's are checked whole, so a
//! key this replay doesn't read fails it.

use std::collections::BTreeSet;

use chain_tx::ai_models::ModelWithdraw;
use chain_tx::codes::Reject;
use chain_tx::envelope::{Admitted, SignedTx};
use chain_tx::hash::{address_word, unhex, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader, Ty};
use chain_tx::wallet_rules::{judge, wallet_op, EscrowRead, WalletOp, WalletPolicy, WalletState};
use serde_json::Value as J;

fn file() -> J {
    serde_json::from_str(include_str!("../vectors/spec/vectors-classes-models.json"))
        .expect("vectors-classes-models.json")
}

fn keys(j: &J) -> BTreeSet<String> {
    j.as_object().expect("an object").keys().cloned().collect()
}

fn set_of(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn bytes(j: &J) -> Vec<u8> {
    unhex(j.as_str().expect("hex")).expect("hex")
}

fn address(j: &J) -> [u8; 20] {
    bytes(j).try_into().expect("a 20-byte address")
}

/// The row's operation: its code's, with a body no class reads.
fn op_of(op_type: u16) -> Op {
    match op_type {
        code::MODEL_REGISTER => Op::ModelRegister(Box::default()),
        code::MODEL_WITHDRAW => Op::ModelWithdraw(ModelWithdraw::default()),
        c => panic!("0x{c:04X} is not the model list's"),
    }
}

/// A wallet transaction of `op` at principal zero, as step 9 sees it.
fn admitted(op: Op, wallet: [u8; 20]) -> Admitted {
    let header = TxHeader { key_type: 1, key_id: address_word(&wallet), principal: ZERO32, ..TxHeader::default() };
    let tx = SignedTx {
        network_id: [0x7f; 32],
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    Admitted { tx, op, tx_id: [0; 32], size: 0 }
}

#[test]
fn the_spec_class_vectors_for_the_model_list() {
    let f = file();
    assert_eq!(keys(&f), set_of(&["ops", "fromRuleVersion", "atMs", "wallet"]), "the file's keys");
    assert_eq!(
        f["ops"],
        serde_json::json!({ "0x1001": "MODEL_REGISTER", "0x1002": "MODEL_WITHDRAW" }),
        "the model list's two"
    );
    assert_eq!((code::MODEL_REGISTER, code::MODEL_WITHDRAW), (0x1001, 0x1002));
    assert_eq!(f["fromRuleVersion"], 12);
    // Rule version 12's rule set runs the two; rule version 11's doesn't.
    let r = Rules::ai_models_preview([0x7f; 32]);
    let eleven = Rules::ai_sponsors_preview([0x7f; 32]);
    for c in [code::MODEL_REGISTER, code::MODEL_WITHDRAW] {
        assert!(r.runs(c, 1) && !eleven.runs(c, 1), "0x{c:04X}");
    }
    let t_ms = f["atMs"].as_u64().unwrap();

    let w = &f["wallet"];
    assert_eq!(keys(w), set_of(&["members", "kinds", "policy", "rows"]), "the wallet's keys");
    let raw = bytes(&w["policy"]);
    let value = registry().decode(&Ty::Struct("Policy2"), &mut Reader::new(&raw)).expect("a Policy2");
    let pol = WalletPolicy::from_value(&value).expect("a wallet policy");
    assert_eq!(pol.encode().unwrap(), raw, "the policy's bytes round-trip");
    let labels = ["P", "B", "R"];
    assert_eq!(keys(&w["members"]), set_of(&labels));
    assert_eq!(pol.policy.members.len(), 3);
    for (i, l) in labels.iter().enumerate() {
        let m = &pol.policy.members[i];
        assert_eq!(m.id, address_word(&address(&w["members"][l])), "member {l}");
        assert_eq!(u64::from(m.kind), w["kinds"][l].as_u64().unwrap(), "member {l}'s kind");
    }
    let wallet = address(&w["members"]["P"]);

    let rows = w["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    let row_keys = set_of(&["id", "ruleVersion", "opType", "signers", "locked", "class", "result"]);
    for row in rows {
        let id = row["id"].as_str().unwrap();
        assert_eq!(keys(row), row_keys, "{id}: its keys");
        assert_eq!(row["ruleVersion"], 12, "{id}");
        let op_type = u16::from_str_radix(row["opType"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
        let op = op_of(op_type);
        assert_eq!(row["class"], "EVERYDAY", "{id}");
        assert_eq!(wallet_op(&op, t_ms, &r.currency_asset), Some(WalletOp::Everyday), "{id}: the class");
        let signers: Vec<[u8; 20]> =
            row["signers"].as_array().unwrap().iter().map(|s| address(&w["members"][s.as_str().unwrap()])).collect();
        let st = WalletState {
            policy: &pol,
            pending: None,
            locked: row["locked"].as_bool().unwrap(),
            bucket_left: 0,
            spendable: 0,
            solo_ok: true,
            escrow: EscrowRead::NotRead,
            named_pending: None,
            control_waits: false,
            control_senior: false,
        };
        let got = judge(&st, &admitted(op, wallet), &signers, t_ms, &r);
        let want = row["result"].as_array().unwrap();
        let (code, detail) = (want[0].as_u64().unwrap() as u16, want[1].as_u64().unwrap() as u32);
        match code {
            0 => assert!(got.is_ok(), "{id}: {got:?}"),
            _ => assert_eq!(got.err(), Some(Reject { code, detail }), "{id}"),
        }
    }
}
