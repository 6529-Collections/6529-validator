use super::*;
use chain_exec::{handlers::standing::seed_apply, numbers};
use chain_tx::{schema::Value::Bytes as B, standing as st};

const DAY0: u32 = (T / DAY) as u32;
const SIZE: u64 = 1 << 20;
const RATE: u128 = 25 * ONE;

fn next_day(x: &mut Run, offset: u32) {
    x.now = T + u64::from(offset) * DAY;
    if offset == 0 {
        chain_state::randao::anchor(&mut x.s, &[7; 32]).unwrap();
    } else {
        x.height += DAY / u64::from(x.p.rules.slot_ms);
    }
    let block = Block { height: x.height, time_ms: x.now };
    let env = Env { block, params: &x.p, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
    assert_eq!(system_step(&mut x.s, |s| seed_apply(s, &env).unwrap()), 2000);
}

fn cid(byte: u8) -> Value {
    let mut bytes = vec![byte; 36];
    bytes[..4].copy_from_slice(&[1, 0x55, 0x12, 0x20]);
    B(bytes)
}

// Identical segments give the same path for every index drawn by the daily seed.
fn tree(byte: u8) -> (B32, Vec<u8>) {
    let segment = [byte; 64];
    let mut node = st::sha(&[&[0][..], &segment].concat());
    let mut opening = 64u32.to_be_bytes().to_vec();
    opening.extend(segment);
    let depth = (SIZE / 64).ilog2();
    opening.extend(depth.to_be_bytes());
    for _ in 0..depth {
        opening.extend(node);
        node = st::sha(&[&[1][..], &node, &node].concat());
    }
    (st::sha(&[&[2][..], &SIZE.to_be_bytes(), &node].concat()), opening)
}

fn proof(id: B32, offset: u32, seq: u32, kind: u8, segment: u8) -> Value {
    let mut data = vec![];
    if kind != 1 {
        data.extend(1u32.to_be_bytes());
    }
    data.extend(id);
    data.extend((DAY0 + offset).to_be_bytes());
    data.extend(seq.to_be_bytes());
    data.push(kind);
    let n = if kind <= 2 { 2u32 } else { 1 };
    data.extend(n.to_be_bytes());
    let (_, opening) = tree(segment);
    for _ in 0..n {
        data.extend(&opening);
    }
    B(data)
}

fn terms(asset: B32, store: B32, rate: u128) -> Value {
    S(vec![
        b(asset),
        N(rate),
        N(1),
        N(1),
        N(10 * rate),
        b(store),
        B(vec![]),
        N(2),
        L(vec![S(vec![N(32), L(vec![]), B(vec![])])]),
        L(vec![]),
        z(),
    ])
}

fn open(x: &mut Run, id: B32) -> B32 {
    let asset = x.cur();
    let pay = |store| terms(asset, store, RATE);
    x.request(1, person(1), (st::OPEN, 1), pay([81; 32]), codes::NOT_FOUND);
    assert_eq!(numbers::next(&x.s, 14, &ZERO32).unwrap(), 1);
    assert_eq!(x.cash(1), BAL);
    let payment = ids::object_id(&x.request(1, person(1), (st::OPEN, 1), pay(id), 0), 0, keys::family::STANDING_PAY);
    assert_eq!(numbers::id_of(&x.s, 14, &ZERO32, 1).unwrap(), payment);
    let topup = S(vec![b(payment), N(RATE + 1)]);
    x.request(2, person(2), (st::TOPUP, 1), topup.clone(), WRONG_USER);
    assert_eq!(x.cash(1), BAL - 10 * RATE);
    x.request(1, person(1), (st::TOPUP, 1), topup, 0);
    assert_eq!(held_money::held(&x.s, &payment, &asset).unwrap(), 11 * RATE + 1);
    assert_eq!(x.cash(1), BAL - 11 * RATE - 1);
    payment
}

#[test]
fn a_store_revision_changes_the_next_days_proof_and_the_provider_collects_only_once() {
    let mut x = Run::new();
    next_day(&mut x, 0);
    let first = tree(4).0;
    let create = |audit| S(vec![cid(4), b(first), N(SIZE.into()), N(audit), N(0), z(), z(), N(0)]);
    x.uncharged(1, person(1), (st::CREATE, 1), create(0), Reject::field(codes::FIELD_BOUND, 4, 0));
    // The same valid body requires an active controller's own wallet.
    x.uncharged(2, person(1), (st::CREATE, 1), create(1), Reject::signatures(codes::KEY_NOT_BOUND, 1));
    assert_eq!(numbers::next(&x.s, 15, &ZERO32).unwrap(), 1);
    let store = ids::object_id(&x.request(1, person(1), (st::CREATE, 1), create(1), 0), 0, keys::family::STORE);
    assert_eq!(numbers::id_of(&x.s, 15, &ZERO32, 1).unwrap(), store);
    let payment = open(&mut x, store);
    let held = |r: &Run| held_money::held(&r.s, &payment, &r.cur()).unwrap();
    let join = |byte| S(vec![b(payment), N(1), N(0), z(), N(0), z(), proof(store, 0, 1, 1, byte), B(vec![])]);
    let holding = keys::st_store_holding(&store, &person(2));
    x.request(2, person(2), (st::JOIN, 1), join(5), 0x2b18);
    assert!(!records::exists(&x.s, &holding).unwrap());
    x.request(2, person(2), (st::JOIN, 1), join(4), 0);
    assert!(records::exists(&x.s, &holding).unwrap());
    x.request(2, person(2), (st::JOIN, 1), join(4), 0x2b16);
    let edit = S(vec![b(store), cid(5), b(tree(5).0), N(SIZE.into())]);
    x.request(1, person(1), (st::MOVE, 1), edit.clone(), 0x2b1d);
    next_day(&mut x, 1);
    x.request(2, person(2), (st::MOVE, 1), edit.clone(), WRONG_USER);
    x.request(1, person(1), (st::MOVE, 1), edit, 0);
    assert_eq!(numbers::number_of(&x.s, 15, &ZERO32, &store).unwrap(), Some(1));
    let show = |day, seq, kind, byte| S(vec![proof(store, day, seq, kind, byte)]);
    x.request(2, person(2), (st::PROVE, 1), show(1, 1, 3, 5), 0x2b18);
    x.request(2, person(2), (st::PROVE, 1), show(1, 1, 3, 4), 0);
    next_day(&mut x, 2);
    x.request(2, person(2), (st::PROVE, 1), show(2, 1, 3, 4), 0x2b19);
    x.request(2, person(2), (st::PROVE, 1), show(2, 2, 2, 5), 0);
    x.request(2, person(2), (st::PROVE, 1), show(2, 2, 2, 5), 0x2b19);
    let stop = S(vec![b(payment)]);
    x.request(2, person(2), (st::STOP, 1), stop.clone(), WRONG_USER);
    assert_eq!(held(&x), 11 * RATE + 1);
    x.request(1, person(1), (st::STOP, 1), stop.clone(), 0);
    x.request(1, person(1), (st::STOP, 1), stop, 0x2b14);
    assert_eq!(held(&x), 7 * RATE);
    assert_eq!(x.cash(1), BAL - 7 * RATE);
    next_day(&mut x, 3);
    let claim = S(vec![L(vec![S(vec![b(payment), N(0)])]), B(vec![])]);
    let empty = Reject::new(codes::FEE_UNCOVERED);
    x.uncharged(3, person(3), (st::CLAIM, 1), claim.clone(), empty);
    let before = x.person_paid[2];
    x.request(2, person(2), (st::CLAIM, 1), claim.clone(), 0);
    let fee = x.person_paid[2] - before;
    x.uncharged(2, person(2), (st::CLAIM, 1), claim, empty);
    assert_eq!(x.cash(2) + fee, BAL + 2 * RATE);
    assert_eq!(held(&x), 5 * RATE);
    let leave = S(vec![L(vec![b(payment)])]);
    x.request(2, person(2), (st::LEAVE, 1), leave.clone(), 0);
    x.request(2, person(2), (st::LEAVE, 1), leave, 0x2b22);
    assert!(!records::exists(&x.s, &holding).unwrap());
    assert!(!records::exists(&x.s, &keys::st_seat_of(&payment, &person(2))).unwrap());
    assert_eq!(held(&x), 5 * RATE);
    assert_eq!(x.cash(2) + fee, BAL + 2 * RATE);
    finish(&mut x, payment, store, fee);
}

fn finish(x: &mut Run, payment: B32, store: B32, fee: u128) {
    let forget = S(vec![b(store), B(vec![]), z(), N(0)]);
    x.request(1, person(1), (st::MOVE, 1), forget.clone(), 0x2b2d);
    // The early stop paid through day seven. Its expiry item is due
    // 31 days later and runs when that daily bucket closes. The original
    // expiry remains in the queue and must not pay out a second time.
    for day in 4..=42 {
        next_day(x, day);
        if !matches!(day, 38 | 39 | 42) {
            continue;
        }
        let block = Block { height: x.height, time_ms: x.now };
        let env = Env { block, params: &x.p, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
        let sweep = system_step(&mut x.s, |s| chain_exec::items::run_queue(s, &env, 8, 100_000).unwrap());
        let held = held_money::held(&x.s, &payment, &x.cur()).unwrap();
        assert_eq!(sweep.ran.len(), usize::from(day > 38));
        assert_eq!(held, if day == 38 { 5 * RATE } else { 0 });
        assert_eq!(records::exists(&x.s, &keys::st_standing_pay(&payment)).unwrap(), day == 38);
        assert_eq!(x.cash(1) + held, BAL - 2 * RATE);
        assert_eq!(x.cash(2) + fee, BAL + 2 * RATE);
    }
    x.request(1, person(1), (st::MOVE, 1), forget, 0);
    assert!(!records::exists(&x.s, &keys::st_store(&store)).unwrap());
}

#[test]
fn a_single_earned_unit_can_join_another_payment_to_cover_the_claim_fee() {
    let mut x = Run::new();
    next_day(&mut x, 0);
    let asset = x.cur();
    let create = S(vec![cid(4), b(tree(4).0), N(SIZE.into()), N(1), N(0), z(), z(), N(0)]);
    let stores = [1, 2].map(|number| {
        let request = x.request(1, person(1), (st::CREATE, 1), create.clone(), 0);
        let store = ids::object_id(&request, 0, keys::family::STORE);
        assert_eq!(numbers::id_of(&x.s, 15, &ZERO32, number).unwrap(), store);
        store
    });
    assert_ne!(stores[0], stores[1]);
    let [small, large] = [(stores[0], 1), (stores[1], RATE)].map(|(store, rate)| {
        let request = x.request(1, person(1), (st::OPEN, 1), terms(asset, store, rate), 0);
        let pay = ids::object_id(&request, 0, keys::family::STANDING_PAY);
        let join = S(vec![b(pay), N(1), N(0), z(), N(0), z(), proof(store, 0, 1, 1, 4), B(vec![])]);
        x.request(2, person(2), (st::JOIN, 1), join, 0);
        pay
    });
    next_day(&mut x, 1);
    for store in stores {
        x.request(2, person(2), (st::PROVE, 1), S(vec![proof(store, 1, 1, 3, 4)]), 0);
    }
    next_day(&mut x, 2);
    let claim = |ids: &[B32]| S(vec![L(ids.iter().map(|id| S(vec![b(*id), N(0)])).collect()), B(vec![])]);
    let held = |x: &Run| [small, large].map(|id| held_money::held(&x.s, &id, &asset).unwrap());
    let unpaid = Reject::new(codes::FEE_UNCOVERED);
    let before = x.person_paid[2];
    let principal = |x: &Run| money::balance(&x.s, HolderKind::Principal, &person(2), &asset).unwrap();
    let funds = principal(&x);
    x.uncharged(2, person(2), (st::CLAIM, 1), claim(&[small]), unpaid);
    x.uncharged(2, person(2), (st::CLAIM, 1), claim(&[large, large]), Reject::field(codes::FIELD_RULE, 1, 1));
    assert_eq!(held(&x), [10, 10 * RATE]);
    assert_eq!((x.cash(2), x.person_paid[2]), (BAL, before));
    let mut both = [small, large];
    both.sort_unstable();
    x.request(2, person(2), (st::CLAIM, 1), claim(&both), 0);
    let fee = x.person_paid[2] - before;
    assert!(fee > 1 && fee < RATE);
    assert!(funds > fee);
    x.uncharged(2, person(2), (st::CLAIM, 1), claim(&both), unpaid);
    assert_eq!(principal(&x), funds);
    assert_eq!(held(&x), [9, 9 * RATE]);
    assert_eq!(x.cash(1), BAL - 10 * (RATE + 1));
    assert_eq!(x.cash(2) + fee, BAL + RATE + 1);
}
