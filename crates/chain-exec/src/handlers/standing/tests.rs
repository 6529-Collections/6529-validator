use super::*;
use crate::{
    handlers::testkit::{self as t, ADDR, P, TX_ID},
    params::Block,
};
use chain_state::{randao, State};
use Value::{Bytes as B, List as L, Struct as V, Uint as U};
static PARAMS: std::sync::LazyLock<crate::params::Params> = std::sync::LazyLock::new(|| {
    let mut p = crate::params::Params::with_later_ops();
    p.rules.held_money = true;
    p
});
fn b(x: B32) -> Value {
    B(x.to_vec())
}
fn day(d: u32) -> Env<'static> {
    let mut e = t::env();
    e.params = &PARAMS;
    e.block = Block { height: 100_000 * u64::from(d), time_ms: u64::from(d) * DAY };
    e
}
fn setup() -> State {
    let mut s = t::state();
    randao::anchor(&mut s, &[1; 32]).unwrap();
    money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &PARAMS.rules.currency_asset, 1000).unwrap();
    s
}
fn tx(s: &mut State, d: u32, op: u16, items: Vec<Value>) -> ResultOf<()> {
    let h = t::wallet_header();
    let w = t::wallet();
    let mut cx = t::cx(&h, &w, &PARAMS);
    let e = day(d);
    cx.block = &e.block;
    seed_apply(s, &e)?;
    run(s, &cx, op, &V(items))
}
fn pay() -> B32 {
    object_id(&TX_ID, 0, 0x0b10)
}
fn funds(s: &State) -> (u128, u128) {
    let asset = &PARAMS.rules.currency_asset;
    (
        money::balance(s, HolderKind::Address, &address_word(&ADDR), asset).unwrap(),
        held_money::held(s, &pay(), asset).unwrap(),
    )
}
fn payment(mode: u8, store: B32) -> Vec<Value> {
    let (leaf, arg, flags) = if store == ZERO32 { (37, [&[1][..], &[0; 40]].concat(), 0) } else { (32, vec![], 2) };
    vec![
        b(PARAMS.rules.currency_asset),
        U(10),
        U(1),
        U(mode.into()),
        U(100),
        b(store),
        B(vec![]),
        U(flags),
        L(vec![V(vec![U(leaf), L(vec![]), B(arg)])]),
        L(vec![]),
        b(ZERO32),
    ]
}
fn enter(act: u8, proof: Vec<u8>) -> Vec<Value> {
    vec![b(pay()), U(act.into()), U(0), b(ZERO32), U(0), b(ZERO32), B(proof), B(vec![])]
}
fn request(day: u32) -> Vec<Value> {
    vec![L(vec![V(vec![b(pay()), U(day.into())])]), B(vec![])]
}
#[test]
fn seeded_once_before_reveal_with_retention_and_short_days() {
    let mut s = t::state();
    assert!(seed_apply(&mut s, &day(5)).is_err());
    assert!(seed(&s, 5).is_err());
    randao::anchor(&mut s, &[2; 32]).unwrap();
    assert_eq!(seed_apply(&mut s, &day(5)).unwrap(), 2000);
    let first = seed(&s, 5).unwrap();
    assert_eq!(first, Abi::tagged("6529.StandingSeed.v1").uint(5).bytes32(&[2; 32]).hash());
    randao::block_end(&mut s, 1, &[3; 32], 0).unwrap();
    assert_eq!(seed_apply(&mut s, &day(5)).unwrap(), 0);
    assert_eq!(seed(&s, 5).unwrap(), first);
    assert!(seed_apply(&mut s, &day(4)).is_err());
    assert_eq!(seed_apply(&mut s, &day(6)).unwrap(), 2000);
    assert_eq!(resume(&s, 6).unwrap(), 0);
    assert_eq!(seed(&s, 6).unwrap(), Abi::tagged("6529.StandingSeed.v1").uint(6).bytes32(&[3; 32]).hash());
    let mut short = day(7);
    short.block.height = day(6).block.height + 1;
    seed_apply(&mut s, &short).unwrap();
    assert_eq!(resume(&s, 7).unwrap(), 7);
    assert_eq!(seed_apply(&mut s, &day(200)).unwrap(), 128000);
    assert_eq!(resume(&s, 200).unwrap(), 200);
    assert!(seed(&s, 5).is_err());
    assert!(seed(&s, 136).is_err());
    assert!(seed(&s, 137).is_ok());
}
#[test]
fn escrow_stop_refund_close_and_purge() {
    let mut s = setup();
    tx(&mut s, 10, op::OPEN, payment(1, ZERO32)).unwrap();
    assert_eq!(funds(&s), (900, 100));
    tx(&mut s, 10, op::TOPUP, vec![b(pay()), U(15)]).unwrap();
    assert_eq!(funds(&s), (885, 115));
    tx(&mut s, 10, op::JOIN, enter(1, vec![])).unwrap();
    tx(&mut s, 10, op::STOP, vec![b(pay())]).unwrap();
    assert!(tx(&mut s, 10, op::STOP, vec![b(pay())]).is_err());
    assert_eq!(funds(&s), (930, 70));
    tx(&mut s, 13, op::CLAIM, request(0)).unwrap();
    tx(&mut s, 13, op::CLAIM, request(0)).unwrap();
    assert_eq!(funds(&s), (950, 50));
    let it = Item { object_ref: pay(), data: vec![], kind: CLOSE, due_time: 48 * DAY };
    assert!(run_item(&mut s, &it, &day(47)).is_err());
    seed_apply(&mut s, &day(48)).unwrap();
    run_item(&mut s, &it, &day(48)).unwrap();
    assert_eq!(funds(&s), (950, 50), "two proof days after a halt");
    let later = queue::item(&s, queue::EXPIRY, 50, 0).unwrap();
    assert_eq!(later.due_time, 50 * DAY);
    seed_apply(&mut s, &day(49)).unwrap();
    seed_apply(&mut s, &day(50)).unwrap();
    run_item(&mut s, &later, &day(50)).unwrap();
    assert_eq!(funds(&s), (1000, 0));
    let purge = queue::item(&s, queue::EXPIRY, 50, 1).unwrap();
    assert_eq!(purge.kind, PURGE);
    assert_eq!(item_cost(&purge), 8000);
    run_item(&mut s, &purge, &day(50)).unwrap();
    run_item(&mut s, &later, &day(50)).unwrap();
    assert!(Pay::load(&s, &pay()).unwrap().is_none());
    assert!(Member::load(&s, &pay(), &P, true).unwrap().is_none());
    assert_eq!(crate::numbers::id_of(&s, 14, &ZERO32, 1).unwrap(), pay());
}
#[test]
fn permanent_numbers_are_atomic_and_stores_keep_their_number() {
    use crate::numbers::{id_of, next, number_of};
    let mut s = setup();
    let mut v = payment(1, [8; 32]);
    v[5] = b(ZERO32);
    let cid = [&[1, 0x55, 0x12, 0x20][..], &[71; 32]].concat();
    v[6] = B([&36u32.to_be_bytes()[..], &cid, &[6; 32], &(1u64 << 20).to_be_bytes()].concat());
    v[4] = U(1234);
    assert!(tx(&mut s, 10, op::OPEN, v.clone()).is_err());
    for kind in [14, 15] {
        assert_eq!(next(&s, kind, &ZERO32).unwrap(), 1);
    }
    v[4] = U(100);
    tx(&mut s, 10, op::OPEN, v).unwrap();
    let frozen = Pay::load(&s, &pay()).unwrap().unwrap().store;
    assert_eq!(id_of(&s, 15, &ZERO32, 1).unwrap(), frozen);
    let id = object_id(&TX_ID, 0, 0x0b13);
    tx(&mut s, 10, op::CREATE, vec![B(cid), b([6; 32]), U(1 << 20), U(1), U(0), b(ZERO32), b(ZERO32), U(0)]).unwrap();
    assert_eq!(id_of(&s, 15, &ZERO32, 2).unwrap(), id);
    tx(&mut s, 11, op::MOVE, vec![b(id), B(vec![]), b(ZERO32), U(0)]).unwrap();
    assert_eq!(number_of(&s, 15, &ZERO32, &id).unwrap(), Some(2));
    assert_eq!(number_of(&s, 14, &ZERO32, &pay()).unwrap(), Some(1));
}
#[test]
fn daily_claims_do_not_pay_twice() {
    for (mode, d, today) in [(2, 11, 11), (3, 12, 12), (4, 11, 12)] {
        let mut s = setup();
        tx(&mut s, 10, op::OPEN, payment(mode, ZERO32)).unwrap();
        tx(&mut s, 10, op::JOIN, enter(5, vec![])).unwrap();
        for _ in 0..2 {
            tx(&mut s, today, op::CLAIM, request(d)).unwrap();
        }
        assert_eq!(funds(&s), (910, 90));
        tx(&mut s, today, op::LEAVE, vec![L(vec![b(pay())])]).unwrap();
        assert!(tx(&mut s, today, op::LEAVE, vec![L(vec![b(pay())])]).is_err());
        assert_eq!(Pay::load(&s, &pay()).unwrap().unwrap().count, 0);
    }
}

fn proof(d: u32, version: u32, kind: u8) -> (Vec<u8>, B32) {
    let segment = [7; 64];
    let mut h = op::sha(&[&[0][..], &segment].concat());
    let mut path = vec![];
    for _ in 0..14 {
        path.extend_from_slice(&h);
        h = op::sha(&[&[1][..], &h, &h].concat())
    }
    let root = op::sha(&[&[2][..], &(1u64 << 20).to_be_bytes(), &h].concat());
    let id = object_id(&TX_ID, 0, 0x0b13);
    let n: u32 = if kind <= 2 { 2 } else { 1 };
    let mut bytes = if kind == 1 { vec![] } else { 1u32.to_be_bytes().to_vec() };
    bytes.extend(id);
    bytes.extend(d.to_be_bytes());
    bytes.extend(version.to_be_bytes());
    bytes.push(kind);
    bytes.extend(n.to_be_bytes());
    for _ in 0..n {
        bytes.extend(64u32.to_be_bytes());
        bytes.extend(segment);
        bytes.extend(14u32.to_be_bytes());
        bytes.extend_from_slice(&path)
    }
    (bytes, root)
}
#[test]
fn store_move_is_owed_next_day_and_proof_is_atomic() {
    let mut s = setup();
    let id = object_id(&TX_ID, 0, 0x0b13);
    let (join, root) = proof(10, 1, 1);
    let cid = B([&[1, 0x55, 0x12, 0x20][..], &[1; 32]].concat());
    tx(&mut s, 10, op::CREATE, vec![cid.clone(), b(root), U(1 << 20), U(1), U(0), b(ZERO32), b(ZERO32), U(0)]).unwrap();
    tx(&mut s, 10, op::OPEN, payment(1, id)).unwrap();
    let mut bad = join.clone();
    *bad.last_mut().unwrap() ^= 1;
    assert!(tx(&mut s, 10, op::JOIN, enter(1, bad)).is_err());
    assert_eq!(status(&mut s, &id, &P, 10).unwrap(), (false, 0));
    tx(&mut s, 10, op::JOIN, enter(1, join)).unwrap();
    let edit = vec![b(id), cid, b(root), U(1 << 20)];
    assert!(tx(&mut s, 10, op::MOVE, edit.clone()).is_err());
    tx(&mut s, 11, op::MOVE, edit).unwrap();
    tx(&mut s, 11, op::PROVE, vec![B(proof(11, 1, 3).0)]).unwrap();
    assert!(tx(&mut s, 12, op::PROVE, vec![B(proof(12, 1, 3).0)]).is_err());
    tx(&mut s, 12, op::PROVE, vec![B(proof(12, 2, 2).0)]).unwrap();
    assert!(tx(&mut s, 12, op::PROVE, vec![B(proof(12, 2, 2).0)]).is_err());
    assert_eq!(status(&mut s, &id, &P, 12).unwrap(), (true, 12));
    tx(&mut s, 13, op::CLAIM, request(0)).unwrap();
    assert_eq!(funds(&s), (920, 80));
    assert!(tx(&mut s, 13, op::MOVE, vec![b(id), B(vec![]), b(ZERO32), U(0)]).is_err());
    seed_apply(&mut s, &day(50)).unwrap();
    assert_eq!(status(&mut s, &id, &P, 50).unwrap(), (true, 12));
    seed_apply(&mut s, &day(51)).unwrap();
    seed_apply(&mut s, &day(52)).unwrap();
    assert_eq!(status(&mut s, &id, &P, 52).unwrap(), (false, 12));
    seed_apply(&mut s, &day(90)).unwrap();
    assert_eq!(status(&mut s, &id, &P, 90).unwrap(), (false, 12));
    tx(&mut s, 90, op::LEAVE, vec![L(vec![b(pay())])]).unwrap();
    assert_eq!(proven_through(&s, &id, &P).unwrap(), 0);
}
#[test]
fn eligibility_uses_settled_tdh_days_and_merged_raters() {
    use crate::typed::{self, BindingScan, MergeWork, Meta, RatingScan, RatingTotal};
    use chain_state::keys;
    let mut s = setup();
    let other = [90; 32];
    let mut person = t::principal();
    person.merged_from = vec![other];
    typed::put(&mut s, &keys::principal(&P), &person).unwrap();
    let rate = |s: &mut State, id, value| {
        typed::put(s, &keys::rating_total(1, &id, 2, &ZERO32), &RatingTotal { sum: value, raters: 1 }).unwrap()
    };
    let settle = |s: &mut State, t| {
        typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: t }).unwrap();
        typed::put(s, &keys::binding_scan(), &BindingScan { finished_day: t, ..Default::default() }).unwrap();
        typed::put(s, &keys::rating_scan(), &RatingScan { finished_day: t, ..Default::default() }).unwrap();
    };
    settle(&mut s, 8);
    rate(&mut s, P, 2);
    rate(&mut s, other, 3);
    let mut pay_body = payment(1, ZERO32);
    pay_body[8] = L(vec![V(vec![U(36), L(vec![]), B([&5u64.to_be_bytes()[..], &2u32.to_be_bytes()].concat())])]);
    tx(&mut s, 10, op::OPEN, pay_body).unwrap();
    typed::put(&mut s, &keys::merge_work(), &MergeWork { into: P, ..Default::default() }).unwrap();
    assert!(matches!(tx(&mut s,10,op::JOIN,enter(1,vec![])),Err(Fail::Rule(r)) if r.code==0x2b29));
    chain_state::records::remove(&mut s, &keys::merge_work()).unwrap();
    tx(&mut s, 10, op::JOIN, enter(1, vec![])).unwrap();
    rate(&mut s, other, 0);
    for d in [11, 12] {
        tx(&mut s, d, op::JOIN, enter(4, vec![])).unwrap()
    }
    let member = |s: &State| Member::load(s, &pay(), &P, true).unwrap();
    assert_eq!(member(&s).unwrap().failed, 8);
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
    assert!(matches!(tx(&mut s,12,op::JOIN,enter(4,vec![])),Err(Fail::Rule(r)) if r.code==0x2b29));
    tx(&mut s, 12, op::CLAIM, request(0)).unwrap();
    assert_eq!(member(&s).unwrap().failed, 8);
    assert_eq!(funds(&s), (900, 100));
    settle(&mut s, 9);
    tx(&mut s, 12, op::JOIN, enter(4, vec![])).unwrap();
    assert!(member(&s).is_none());
}
#[test]
fn allowlist_rejects_wrong_identity_and_noncanonical_paths() {
    let mut s = setup();
    let leaf = op::sha(&[&[0][..], &P].concat());
    let count = 1u32.to_be_bytes();
    let root = op::sha(&[&[2][..], &count, &leaf].concat());
    let mut open = payment(1, ZERO32);
    open[8] = L(vec![V(vec![U(38), L(vec![]), B([&root[..], &count].concat())])]);
    tx(&mut s, 10, op::OPEN, open).unwrap();
    let bytes = [&count[..], &[0, 0], &8u32.to_be_bytes(), &[0; 8]].concat();
    let mut take = enter(1, vec![]);
    let mut wrong = bytes.clone();
    wrong[13] = 1;
    take[7] = B(wrong);
    assert!(matches!(tx(&mut s,10,op::JOIN,take.clone()),Err(Fail::Rule(r)) if r.code==0x2b17));
    take[7] = B(bytes.clone());
    tx(&mut s, 10, op::JOIN, take).unwrap();
    let p = Pay::load(&s, &pay()).unwrap().unwrap();
    assert_eq!(
        p.join_bits(&s, &t::cx(&t::wallet_header(), &t::wallet(), &PARAMS), &pay(), &[4; 32], &bytes).unwrap(),
        0
    );
    for cut in 1..bytes.len() {
        assert!(op::evidence(&bytes[..cut]).is_err())
    }
}
#[test]
fn a_new_binding_is_not_paid_for_earlier_days() {
    use crate::{
        tdh::{HeldLists, TdhLeaf},
        typed::{self, AddressBinding, BindingScan, Meta, TdhDay},
    };
    use chain_state::keys;
    let mut s = setup();
    let mut args = payment(1, ZERO32);
    args[8] = L(vec![V(vec![U(33), L(vec![]), B(5u64.to_be_bytes().to_vec())])]);
    tx(&mut s, 10, op::OPEN, args).unwrap();
    let mut lists = HeldLists::new();
    let leaf = TdhLeaf { wallet: ADDR, cid: [8; 32], identity_tdh: 10, wallet_tdh: 10, wallet_count: 1 };
    for t in [10, 14] {
        let (wallet_root, changes_root) = lists.insert(t, vec![leaf], vec![]).unwrap();
        typed::put(
            &mut s,
            &keys::tdh_day(t),
            &TdhDay { wallet_root, wallet_count: 1, changes_root, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: t }).unwrap();
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: t, ..Default::default() }).unwrap();
        let block = day(t).block;
        let h = t::wallet_header();
        let w = t::wallet();
        let mut cx = t::cx(&h, &w, &PARAMS);
        cx.block = &block;
        cx.tdh = &lists;
        if t == 10 {
            run(&mut s, &cx, op::JOIN, &V(enter(1, vec![]))).unwrap()
        } else {
            typed::put(
                &mut s,
                &keys::address_binding(&ADDR),
                &AddressBinding { principal_id: P, via: 1, bound_cycle: 12, ..Default::default() },
            )
            .unwrap();
            run(&mut s, &cx, op::CLAIM, &V(request(0))).unwrap();
            assert_eq!(funds(&s), (910, 90), "only day 13");
        }
    }
}
#[test]
fn stale_close_tracks_topup_and_burns_retired_escrow_once() {
    use crate::typed::{self, Asset};
    let mut s = setup();
    let old = PARAMS.rules.currency_asset;
    let k = chain_state::keys::asset(&old);
    typed::put(&mut s, &k, &Asset { issued: 1000, cap: 1000, ..Default::default() }).unwrap();
    tx(&mut s, 10, op::OPEN, payment(1, ZERO32)).unwrap();
    tx(&mut s, 10, op::TOPUP, vec![b(pay()), U(40)]).unwrap();
    tx(&mut s, 10, op::JOIN, enter(1, vec![])).unwrap();
    for d in 11..=51 {
        seed_apply(&mut s, &day(d)).unwrap();
    }
    let original = queue::item(&s, queue::EXPIRY, 51, 0).unwrap();
    run_item(&mut s, &original, &day(51)).unwrap();
    assert_eq!(funds(&s), (860, 140));
    let later = queue::item(&s, queue::EXPIRY, 55, 0).unwrap();
    assert_eq!(later.due_time, 55 * DAY);
    let mut rules = crate::params::Params::with_later_ops();
    rules.rules.held_money = true;
    rules.rules.currency_asset = [70; 32];
    let mut env = day(55);
    env.params = &rules;
    for d in 52..=55 {
        seed_apply(&mut s, &day(d)).unwrap();
    }
    let h = t::wallet_header();
    let w = t::wallet();
    let mut cx = t::cx(&h, &w, &rules);
    cx.block = &env.block;
    run(&mut s, &cx, op::CLAIM, &V(request(0))).unwrap();
    assert!(run(&mut s, &cx, op::TOPUP, &V(vec![b(pay()), U(1)])).is_err());
    assert!(run(&mut s, &cx, op::STOP, &V(vec![b(pay())])).is_err());
    assert_eq!(funds(&s), (860, 140));
    run_item(&mut s, &later, &env).unwrap();
    run_item(&mut s, &later, &env).unwrap();
    run(&mut s, &cx, op::CLAIM, &V(request(0))).unwrap();
    let purge = queue::item(&s, queue::EXPIRY, 55, 1).unwrap();
    assert_eq!(purge.kind, PURGE);
    run_item(&mut s, &purge, &env).unwrap();
    run_item(&mut s, &purge, &env).unwrap();
    assert!(Member::load(&s, &pay(), &P, true).unwrap().is_none());
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&ADDR), &rules.rules.currency_asset).unwrap(), 0);
    assert_eq!(funds(&s), (860, 0));
    assert_eq!(typed::get::<Asset, _>(&s, &k).unwrap().burned, 140);
    assert!(Pay::load(&s, &pay()).unwrap().is_none());
}
#[test]
fn failed_authorization_and_state_rules_keep_funds_and_queue_intact() {
    let mut s = setup();
    let mut h = t::wallet_header();
    let w = t::wallet();
    h.principal = [7; 32];
    let ctx = t::cx(&h, &w, &PARAMS);
    assert!(matches!(run(&mut s,&ctx,op::OPEN,&V(payment(1,ZERO32))),Err(Fail::Rule(r)) if r.code==0x0205));
    let mut bad = payment(1, ZERO32);
    bad[8] = L(vec![V(vec![U(33), L(vec![]), B(vec![0; 8])])]);
    assert!(matches!(tx(&mut s,10,op::OPEN,bad),Err(Fail::Rule(r)) if r.code==0x2b11));
    let mut short = payment(1, ZERO32);
    short[4] = U(2000);
    assert!(matches!(tx(&mut s,10,op::OPEN,short),Err(Fail::Rule(r)) if r.code==0x1007));
    assert_eq!(funds(&s), (1000, 0));
    assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, 0);
}
#[test]
fn independent_raw_cid_proof_binds_both_drawn_indices() {
    // Store fixture from 1,048,577 raw bytes, byte i = (31*i + 7) mod 256.
    // The key is SHA256(03 || SHA256(bytes)). Pad the final segment with
    // zeros before applying the ChaCha20 stream with zero nonce and counter.
    // An independent implementation draws segments 16,089 and 9,750.
    let mut s = setup();
    let data = include_str!("raw-proof.hex")
        .lines()
        .flat_map(|line| {
            line.as_bytes()
                .chunks_exact(2)
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        })
        .collect::<Vec<_>>();
    let cid = data[..36].to_vec();
    let root = data[36..68].try_into().unwrap();
    let full = data[68..].to_vec();
    let id = object_id(&TX_ID, 0, 0x0b13);
    tx(&mut s, 10, op::CREATE, vec![B(cid), b(root), U((1 << 20) + 1), U(14), U(0), b(ZERO32), b(ZERO32), U(0)])
        .unwrap();
    tx(&mut s, 10, op::OPEN, payment(1, id)).unwrap();
    let mut swapped = full.clone();
    let body = &mut swapped[45..];
    body.rotate_left(body.len() / 2);
    assert!(matches!(tx(&mut s,10,op::JOIN,enter(1,swapped)),Err(Fail::Rule(r)) if r.code==0x2b18));
    tx(&mut s, 10, op::JOIN, enter(1, full)).unwrap();
    assert_eq!(status(&mut s, &id, &P, 10).unwrap(), (true, 10));
}

const WATCHER: B32 = [73; 32];
fn fixture(s: &mut State, who: B32) -> chain_tx::testing::Wallet {
    use crate::typed::{self, AddressBinding};
    use chain_state::keys;
    let w = chain_tx::testing::Wallet::from_seed(&who);
    typed::put(s, &keys::principal(&who), &t::principal()).unwrap();
    typed::put(
        s,
        &keys::address_binding(&w.address()),
        &AddressBinding { principal_id: who, via: 1, ..Default::default() },
    )
    .unwrap();
    w
}
fn watched(mode: u8, per_claim: bool, kind: u8, k: u8) -> Vec<Value> {
    let mut v = payment(mode, ZERO32);
    let mut arg = vec![0; 47];
    arg[0] = kind;
    if kind != 1 {
        arg[40] = 5
    }
    if kind == 2 {
        arg[44] = 1
    }
    arg[45] = k;
    arg[46] = per_claim as u8;
    v[8] = L(vec![V(vec![U(39), L(vec![]), B(arg)])]);
    if kind == 1 {
        v[9] = L((0..k).map(|i| b([73 + i; 32])).collect())
    }
    v
}
fn attest(signers: &[&chain_tx::testing::Wallet], network: B32, id: B32, who: B32, from: u32, to: u32) -> Value {
    let mut data = (signers.len() as u32).to_be_bytes().to_vec();
    let digest = watch::digest(&network, &id, &who, from, to, &ZERO32);
    for signer in signers {
        data.extend(from.to_be_bytes());
        data.extend(to.to_be_bytes());
        data.extend(ZERO32);
        data.extend(65u32.to_be_bytes());
        data.extend(signer.sign(&digest))
    }
    B([&1u32.to_be_bytes()[..], &[0, 0], &(data.len() as u32).to_be_bytes(), &data].concat())
}
#[test]
fn watcher_join_rejects_wrong_scope_and_repeated_identity() {
    let mut s = setup();
    let a = fixture(&mut s, WATCHER);
    let z = fixture(&mut s, [74; 32]);
    let n = PARAMS.rules.network_id;
    tx(&mut s, 10, op::OPEN, watched(1, false, 1, 2)).unwrap();
    assert!(matches!(tx(&mut s,10,op::JOIN,enter(1,vec![])),Err(Fail::Rule(r)) if r.code==0x2b17));
    let mut take = enter(1, vec![]);
    for wrong in [
        attest(&[&a, &a], n, pay(), P, 10, 10),
        attest(&[&z, &a], n, pay(), P, 10, 10),
        attest(&[&a, &z], [81; 32], pay(), P, 10, 10),
        attest(&[&a, &z], n, [91; 32], P, 10, 10),
        attest(&[&a, &z], n, pay(), [19; 32], 10, 10),
        attest(&[&a, &z], n, pay(), P, 9, 9),
    ] {
        take[7] = wrong;
        assert!(matches!(tx(&mut s,10,op::JOIN,take.clone()),Err(Fail::Rule(r)) if r.code==0x2b1e));
    }
    take[7] = attest(&[&a, &z], n, pay(), P, 10, 10);
    assert_eq!(op::evidence_work(op::JOIN, &V(take.clone())), 240000);
    tx(&mut s, 10, op::JOIN, take).unwrap();
    tx(&mut s, 14, op::CLAIM, request(0)).unwrap();
    assert_eq!(funds(&s), (930, 70));
}
#[test]
fn missing_claim_signatures_hold_without_ending_or_skipping_days() {
    let mut s = setup();
    let w = fixture(&mut s, WATCHER);
    let n = PARAMS.rules.network_id;
    tx(&mut s, 10, op::OPEN, watched(1, true, 1, 1)).unwrap();
    tx(&mut s, 10, op::JOIN, enter(1, vec![])).unwrap();
    let mut v = request(0);
    for d in 11..=13 {
        tx(&mut s, d, op::CLAIM, v.clone()).unwrap()
    }
    assert_eq!(funds(&s), (900, 100));
    for (from, to, expected) in [(12, 15, 900), (11, 12, 920), (11, 12, 920), (14, 15, 920), (13, 15, 940)] {
        v[1] = attest(&[&w], n, pay(), P, from, to);
        assert_eq!(op::evidence_work(op::CLAIM, &V(v.clone())), 120000);
        tx(&mut s, 15, op::CLAIM, v.clone()).unwrap();
        assert_eq!(funds(&s), (expected, 1000 - expected));
    }
}
#[test]
fn rep_watcher_checks_settled_score_raters_and_self_dealing() {
    use crate::typed::{self, RatingTotal};
    use chain_state::keys;
    let mut s = setup();
    let a = fixture(&mut s, WATCHER);
    let me = fixture(&mut s, P);
    let n = PARAMS.rules.network_id;
    tx(&mut s, 10, op::OPEN, watched(1, false, 2, 1)).unwrap();
    let mut take = enter(1, vec![]);
    for (id, w, sum, raters) in [(P, &me, 10, 1), (WATCHER, &a, 4, 1), (WATCHER, &a, 10, 0), (WATCHER, &a, 5, 1)] {
        typed::put(&mut s, &keys::rating_total(1, &id, 1, &ZERO32), &RatingTotal { sum, raters }).unwrap();
        take[7] = attest(&[w], n, pay(), P, 10, 10);
        let outcome = tx(&mut s, 10, op::JOIN, take.clone());
        assert_eq!(outcome.is_ok(), sum == 5, "{outcome:?}");
    }
}

#[test]
fn tdh_watcher_needs_applied_cap_and_a_finished_scan_only_at_claim() {
    use crate::{
        tdh::{HeldLists, TdhLeaf},
        typed::{self, BindingScan, BoundAt, Meta, TdhDay},
    };
    use chain_state::keys;
    let mut s = setup();
    let w = fixture(&mut s, WATCHER);
    let a = w.address();
    typed::put(&mut s, &keys::bound_at(&WATCHER, 0), &BoundAt { address: a }).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 10 }).unwrap();
    tx(&mut s, 10, op::OPEN, watched(2, true, 3, 1)).unwrap();
    tx(&mut s, 10, op::JOIN, enter(5, vec![])).unwrap();
    let h = t::wallet_header();
    let signer = t::wallet();
    let mut v = request(11);
    v[1] = attest(&[&w], PARAMS.rules.network_id, pay(), P, 11, 11);
    let body = V(v);
    for (finished, amount) in [(9, 10), (10, 4), (11, 5)] {
        let t = if finished == 9 { 10 } else { finished };
        let leaf = TdhLeaf { wallet: a, cid: [8; 32], identity_tdh: amount, wallet_tdh: amount, wallet_count: 1 };
        let mut current = HeldLists::new();
        let (wallet_root, changes_root) = current.insert(t, vec![leaf], vec![]).unwrap();
        typed::put(
            &mut s,
            &keys::tdh_day(t),
            &TdhDay { wallet_root, wallet_count: 1, changes_root, ..Default::default() },
        )
        .unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: t }).unwrap();
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: finished, ..Default::default() })
            .unwrap();
        let block = day(11).block;
        let mut cx = t::cx(&h, &signer, &PARAMS);
        cx.block = &block;
        cx.tdh = &current;
        run(&mut s, &cx, op::CLAIM, &body).unwrap();
        assert_eq!(funds(&s), if finished == 11 { (910, 90) } else { (900, 100) });
    }
}
