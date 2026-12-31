//! Exercise the existing recorded Ethereum examples through wallet admission and replay.
use super::*;
use chain_exec::{
    eth::facts,
    typed::{EthHeader, SOURCE_HEAD, SOURCE_PROVEN},
};
use chain_tx::{
    eth_ops::{ExternalCheckpointSubmit, ExternalInputSubmit},
    eth_proof as ep,
    hash::{keccak256, unhex, unhex32},
};
use serde_json::Value;
fn s(v: &Value) -> &str {
    v.as_str().unwrap_or_else(|| panic!("{v}"))
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("{v}"))
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(s(v)).unwrap()
}

fn input_body(b: &Value) -> ExternalInputSubmit {
    ExternalInputSubmit {
        trie: n(&b["trie"]) as u8,
        number: n(&b["number"]),
        account: bytes(&b["account"]).try_into().unwrap(),
        key: unhex32(s(&b["key"])).unwrap(),
        skip: n(&b["skip"]) as u8,
        nodes: b["nodes"].as_array().unwrap().iter().map(bytes).collect(),
        log_pos: n(&b["logPos"]) as u16,
        line: n(&b["line"]) as u16,
        last: n(&b["last"]) as u8,
    }
}

fn checkpoint_body(b: &Value) -> ExternalCheckpointSubmit {
    ExternalCheckpointSubmit {
        header: bytes(&b["header"]),
        via: n(&b["via"]) as u8,
        child: bytes(&b["child"]),
        anchor: n(&b["anchor"]),
    }
}

/// A header held as the reference's `held` puts it.
fn held(st: &mut State, raw: &[u8], source: u8, added: u64) -> u64 {
    let f = ep::header_fields(raw, &ep::HEADER_ITEMS).unwrap();
    let h = EthHeader {
        hash: keccak256(raw),
        state_root: f.state_root,
        receipts_root: f.receipts_root,
        timestamp: f.timestamp,
        source,
        added_ms: added,
        next: 0,
    };
    typed::put(st, &keys::eth_header(f.number), &h).unwrap();
    f.number
}

#[test]
fn a_held_child_proves_its_parent_and_an_account_proves_two_storage_values() {
    let v: Value = serde_json::from_str(include_str!("../../../chain-tx/vectors/spec/vectors-eth.json")).unwrap();
    let cp = checkpoint_body(&v["checkpoint"][0]["body"]);
    let mut x = Run::new();
    let submit = Op::ExternalCheckpointSubmit(cp.clone());
    x.wallet_action(2, &submit, 0x1101);
    let child = held(&mut x.s, &cp.child, SOURCE_HEAD, x.now);
    x.wallet_action(2, &submit, 0);
    let parent = facts::eth_header(&x.s, child - 1).unwrap().unwrap();
    assert_eq!((parent.source, parent.hash), (SOURCE_PROVEN, keccak256(&cp.header)));
    x.wallet_action(1, &submit, 0x1003);
    let expired = x.expiry_branch(0x0f80);
    assert!(facts::eth_header(&expired.s, child - 1).unwrap().is_none());
    assert!(facts::eth_header(&expired.s, child).unwrap().is_some());

    let a = &v["verifier"]["account"];
    let cases = &a["cases"];
    let input = |i: usize| input_body(&cases[i]["body"]);
    let first = input(0);
    let number = held(&mut x.s, &bytes(&a["header"]), SOURCE_HEAD, x.now);
    let account = first.account;
    x.wallet_action(1, &Op::ExternalInputSubmit(input(1)), 0x1002);
    for i in 0..5 {
        x.wallet_action(1, &Op::ExternalInputSubmit(input(i)), 0);
    }
    assert!(facts::eth_account(&x.s, number, &account).unwrap().is_some());
    let word = |i| facts::eth_slot(&x.s, number, &account, &input(i).key).unwrap().unwrap();
    assert_ne!(word(3), ZERO32);
    assert_eq!(word(4), ZERO32);
}
