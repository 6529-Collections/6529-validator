//! A draft and a signed work estimate must agree on the same standing payments.
use super::*;
use chain_tx::{
    schema::Value::{Bytes as B, List as L, Struct as S, Uint as N},
    standing as st,
};
use opening::{b, person, wallet, z};

use fixture::{apply, describe, set_slot};
fn signed(v: &Views, i: u8, code: u16, body: Value, work: u64) -> SignedTx {
    fixture::signed(v, i, person(i), (code, 1), body, work)
}

fn setup() -> (Views, [B32; 2]) {
    let slot = calendar().slot_at_ms(samples::NOW).unwrap();
    let r = calendar().rules_at(slot).unwrap();
    let mut v = fixture::view(slot);
    // Two real openings with independent IDs, both followed by a paid
    // join using the single eligible account from the executor cases.
    let size = 1u32.to_be_bytes();
    let leaf = st::sha(&[&[0][..], &person(2)].concat());
    let root = st::sha(&[&[2][..], &size, &leaf].concat());
    let mut ids = [1u128, 2].map(|n| {
        let node = S(vec![N(38), L(vec![]), B([&root[..], &size].concat())]);
        let rate = n * 10u128.pow(18);
        let pay = S(vec![
            b(r.currency_asset),
            N(rate),
            N(1),
            N(1),
            N(10 * rate),
            z(),
            B(vec![]),
            N(0),
            L(vec![node]),
            L(vec![]),
            z(),
        ]);
        let tx = signed(&v, 1, st::OPEN, pay, r.max_tx_work);
        let id = chain_tx::ids::object_id(&apply(&mut v, &tx), 0, keys::family::STANDING_PAY);
        let entry = [&size[..], &[0, 0], &8u32.to_be_bytes(), &[0; 8]].concat();
        let join = S(vec![b(id), N(1), N(0), z(), N(0), z(), B(vec![]), B(entry)]);
        let tx = signed(&v, 2, st::JOIN, join, r.max_tx_work);
        apply(&mut v, &tx);
        id
    });
    ids.sort();
    set_slot(&mut v, calendar().slot_at_ms(samples::NOW + 2 * 86_400_000).unwrap());
    (v, ids)
}

fn claim(ids: &[B32]) -> Value {
    let items = ids.iter().map(|&id| S(vec![b(id), N(0)])).collect();
    S(vec![L(items), B(vec![])])
}

#[test]
fn all_standing_terms_are_required_for_the_lower_review_price() {
    let (mut v, ids) = setup();
    let slot = v.head.at.slot + 1;
    let r = calendar().rules_at(slot).unwrap();
    let items: Vec<_> = ids.iter().map(|id| json!({"standingId":h32(id),"day":0})).collect();
    let input = json!({"opType":st::CLAIM,"principal":h32(&person(2)),"signer":h(&wallet(2).address()),
        "body":{"items":items,"evidence":"0x"}});
    let made = draft::build_draft(&v, input.as_object().unwrap(), None).unwrap();
    let tx = signed(&v, 2, st::CLAIM, claim(&ids), r.max_tx_work);
    let a = draft::precheck(&v, &tx.encode().unwrap()).unwrap();
    let stored = draft::stored_bound(&v.head, &a.op, &person(2), r);
    let high = chain_tx::work::admission_bound_stored(&a.op, &tx.signatures, r, false, &stored).unwrap();
    let actual = chain_exec::handlers::standing::price_bound(&v.head.state, &a.op, high).unwrap();
    assert_eq!(actual, 152_300);
    let suggested = draft::least_max_work(actual, r.max_tx_work).unwrap();
    assert!(high > suggested);
    assert_eq!(made["fee"]["maxWork"], suggested.to_string());
    let at = |n| signed(&v, 2, st::CLAIM, claim(&ids), n);
    for (n, ok) in [(actual - 1, false), (actual, true), (suggested, true)] {
        let review = describe(&v, &at(n)).unwrap();
        assert_eq!(review["complete"], true);
        assert_eq!(review["workOk"], ok);
        assert_eq!(review["ready"], ok);
    }
    // The original estimate remains when either term is missing.
    let tx = at(suggested);
    let full = v.head.state.fork();
    for missing in [1, 2, 3] {
        v.head.state = full.fork();
        for (i, id) in ids.iter().enumerate() {
            if (1 << i) & missing != 0 {
                v.head.state.delete(&keys::st_standing_pay(id)).unwrap();
            }
        }
        let review = describe(&v, &tx).unwrap();
        assert_eq!(review["complete"], true);
        assert_eq!(review["workOk"], false);
        assert_eq!(review["ready"], false);
    }
    v.head.state = full.fork();
    v.head.state.set(&keys::st_standing_pay(&ids[0]), vec![0x0b, 0x10, 0, 1]).unwrap();
    assert!(describe(&v, &tx).is_err());
    v.head.state = full;
    let expired = calendar().slot_at_ms(tx.header.expires_at).unwrap() + 1;
    set_slot(&mut v, expired);
    let late = describe(&v, &tx).unwrap();
    assert_eq!(late["window"]["state"], "over");
    assert_eq!(late["ready"], false);
    set_slot(&mut v, slot);
    apply(&mut v, &tx);
    let used = describe(&v, &tx).unwrap();
    assert_eq!(used["nonce"]["state"], "used");
    assert_eq!(used["ready"], false);
}

#[test]
fn earlier_standing_review_keeps_the_stateless_estimate() {
    let (mut v, ids) = setup();
    // Hold the terms fixed to isolate the version check.
    let earlier = calendar().entries().last().unwrap().activation_slot - 1;
    set_slot(&mut v, earlier);
    let tx = signed(&v, 2, st::CLAIM, claim(&ids[..1]), 296_300);
    assert_eq!(tx.header.rule_version, 19);
    let review = describe(&v, &tx).unwrap();
    assert_eq!(review["admission"], J::Null);
    assert_eq!(review["complete"], true);
    assert_eq!(review["workOk"], false);
    assert_eq!(review["ready"], false);
}
