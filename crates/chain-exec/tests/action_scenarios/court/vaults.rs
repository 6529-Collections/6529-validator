//! The count covers same-work descendants, not just the visible entries.
use super::*;
use chain_state::state::{Overlay, StateWrite};

pub(crate) fn numbered_vault(x: &mut Run, n: u128, slots: bool) -> B32 {
    let w = create(x, ZERO32, ZERO32);
    x.request(1, person(1), (0x1411, 2), nft_builders::pooled(w, true), 0);
    let S(mut class) = nft_builders::terms(w, true, false) else { unreachable!() };
    class[4] = N(50);
    x.request(1, person(1), (0x1411, 2), S(class), 0);
    if slots {
        let slots = S(vec![b(w), L(vec![S(vec![N(1), L(vec![S(vec![b(w), N(2)])])])]), N(200)]);
        x.request(1, person(1), (0x144c, 1), slots, 0);
    }
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, hash), 0);
    let mut left = n;
    while left > 0 {
        let q = left.min(8);
        x.request(1, person(1), (0x1408, 2), at_work(w, issue(2, q)), 0);
        left -= q;
    }
    w
}

fn anchors(w: &B32, serial: u64) -> Vec<u8> {
    let id = chain_exec::handlers::market::unit_id(w, 2, serial);
    keys::KeyBuilder::new(0x1c02).b32(&id).build()
}

fn vault(w: &B32, n: u64) -> Vec<u8> {
    keys::KeyBuilder::new(0x1744).b32(w).u8(2).u64(n).build()
}

#[test]
fn first_chain_vault_checks_both_numbered_grant_modes() {
    let mut x = crate::machine::calendar::first_chain_at_t();
    let w = numbered_vault(&mut x, 3, false);
    let end = x.now + DAY;
    for (child, mode, may_end) in [(2, 1, 1), (3, 3, 0)] {
        let grant =
            S(vec![b(w), N(2), N(child), N(1), N(2), N(0), N(1), b(person(4)), N(end.into()), N(mode), N(may_end)]);
        x.request(3, person(3), (0x1440, 1), grant, 0);
        let k = keys::unit_rights(&w, 2, child as u64);
        let book = x.s.get(&k).unwrap().unwrap();
        assert_eq!(&book[..5], &[0x17, 0x42, 0, 1, u8::from(mode == 3)]);
        x.attempt(3, 0x1447, place(w, 1, child), 0x3477);
        assert_eq!(x.s.get(&k).unwrap().unwrap(), book);
        assert!(x.s.get(&vault(&w, 1)).unwrap().is_none());
        assert_eq!(serial(&x, &w, child as u64).holder, addr(3));
    }
    // ENDS has no hold flag. At expiry an unrelated preview book must
    // influence neither deposit nor withdrawal of this numbered unit.
    x.now = end;
    for n in [1, 2] {
        let old = keys::KeyBuilder::new(0xe121).b32(&w).u8(2).u64(n).build();
        x.s.set(&old, vec![0xe1, 0x21, 0, 1]).unwrap();
    }
    x.pay(3, 0x1447, place(w, 1, 2));
    x.pay(3, 0x1448, place(w, 1, 2));
    assert_eq!(serial(&x, &w, 2).holder, addr(3));
    // HOLDS continues to encumber title until explicit removal.
    x.attempt(3, 0x1447, place(w, 1, 3), 0x341a);
}

#[test]
fn at_capacity_a_second_level_branch_counts_and_removal_restores_room() {
    let mut x = Run::new();
    let w = numbered_vault(&mut x, 34, false);
    let n = |x: &Run, serial| rules::anchored_count(&x.s, &w, 2, serial).unwrap();
    for child in 3..=33 {
        x.pay(3, 0x1447, place(w, 2, child));
    }
    assert_eq!(n(&x, 2), 31);
    x.pay(3, 0x1447, place(w, 1, 2));
    assert_eq!(n(&x, 1), 32);
    let list = anchors(&w, 1);
    let raw = x.s.get(&list).unwrap().unwrap();
    assert_eq!(&raw[..5], [0x1c, 0x02, 0, 1, 32]);
    assert_eq!(raw.len(), 5 + 32 * 9);
    let before = serial(&x, &w, 1).vault_hash;
    x.attempt(3, 0x1447, place(w, 1, 34), 0x3843);
    assert_eq!(x.s.get(&list).unwrap().unwrap(), raw);
    assert_eq!(serial(&x, &w, 1).vault_hash, before);
    assert_eq!(serial(&x, &w, 34).holder, addr(3));
    x.pay(2, 0x1842, at_work(w, stop(500, vec![numbered(33)])));
    assert!(rules::may_leave(&x.s, &w, 2, 1, &addr(3), 1, x.now, Leave::Send).is_err());
    x.now += 500;
    rules::may_leave(&x.s, &w, 2, 1, &addr(3), 1, x.now, Leave::Send).unwrap();
    x.pay(3, 0x1448, place(w, 1, 2));
    assert!(x.s.get(&list).unwrap().is_none());
    assert_eq!(n(&x, 1), 0);
    x.pay(3, 0x1448, place(w, 2, 33));
    assert_eq!(n(&x, 2), 30);
    assert_eq!(serial(&x, &w, 33).flags & 96, 0);
    x.pay(3, 0x1447, place(w, 1, 2));
    x.pay(3, 0x1447, place(w, 1, 34));
    assert_eq!(n(&x, 1), 32);
}

#[test]
fn missing_or_unordered_candidates_are_never_an_empty_walk() {
    let mut x = Run::new();
    let w = vault_work(&mut x);
    x.pay(3, 0x1447, place(w, 1, 2));
    x.pay(3, 0x1447, place(w, 1, 3));
    let k = anchors(&w, 1);
    let raw = x.s.get(&k).unwrap().unwrap();
    let mut v = x.s.get(&vault(&w, 1)).unwrap().unwrap();
    assert_eq!(&v[..5], [0x17, 0x44, 0, 2, 2]);
    assert_eq!((k.len(), vault(&w, 1).len(), v.len()), (34, 43, 18 + 2 * 108));
    let parent_id = chain_exec::handlers::market::unit_id(&w, 2, 1);
    let child_id = chain_exec::handlers::market::unit_id(&w, 2, 2);
    let link = keys::KeyBuilder::new(0x1c01).b32(&child_id).build();
    let parent = x.s.get(&link).unwrap().unwrap();
    assert_eq!((link.len(), parent.len()), (34, 45));
    assert_eq!(parent, [&[0x1c, 1, 0, 1][..], &w, &[2], &1u64.to_be_bytes()].concat());
    for old in [
        keys::KeyBuilder::new(0xe128).b32(&w).u8(2).u64(1).build(),
        keys::KeyBuilder::new(0xe1ba).b32(&child_id).build(),
        keys::KeyBuilder::new(0xe1bb).b32(&parent_id).build(),
    ] {
        assert!(x.s.get(&old).unwrap().is_none());
    }
    let mut trial = Overlay::new(&x.s);
    trial.delete(&k).unwrap();
    assert!(rules::anchored_count(&trial, &w, 2, 1).is_err());
    let mut duplicate = raw.clone();
    duplicate.copy_within(5..14, 14);
    trial.set(&k, duplicate).unwrap();
    assert!(rules::anchored_count(&trial, &w, 2, 1).is_err());
    trial.set(&k, raw).unwrap();
    assert_eq!(rules::anchored_count(&trial, &w, 2, 1).unwrap(), 2);
    v[3] = 1;
    v.remove(4);
    trial.delete(&k).unwrap();
    trial.set(&vault(&w, 1), v).unwrap();
    assert!(rules::anchored_count(&trial, &w, 2, 1).is_err());
}

#[test]
fn slot_changes_obey_the_dated_stop_and_release_the_last_index() {
    let mut x = Run::new();
    let w = numbered_vault(&mut x, 2, true);
    let equip = || S(vec![b(w), N(2), N(1), N(1), b(w), N(2), N(2)]);
    let remove = || S(vec![b(w), N(2), N(1), N(1)]);
    x.pay(2, 0x1842, at_work(w, stop(500, vec![numbered(1)])));
    x.attempt(3, 0x1449, equip(), 0x3842);
    x.now += 500;
    x.pay(3, 0x1449, equip());
    assert_eq!(serial(&x, &w, 1).flags & 96, 0);
    assert_eq!(rules::anchored_count(&x.s, &w, 2, 1).unwrap(), 1);
    x.pay(1, 0x184a, at_work(w, stop(500, vec![numbered(2)])));
    x.attempt(3, 0x144a, remove(), 0x3842);
    x.now += 500;
    x.pay(3, 0x144a, remove());
    let subject = serial(&x, &w, 2);
    assert_eq!((subject.flags & 96, subject.holder, subject.lock_ref), (0, addr(3), ZERO32));
    assert!(x.s.get(&anchors(&w, 1)).unwrap().is_none());
    assert!(x.s.get(&vault(&w, 1)).unwrap().is_none());
}

#[test]
fn earlier_plain_vault_allows_a_direct_exit_without_an_index() {
    use chain_tx::ops::Op;

    let mut x = Run::new();
    let w = unrelated_work(&mut x);
    let mint = nft_builders::mint(w, 1, addr(3), 1);
    assert!(matches!(mint, Op::NftMint(_)));
    x.request(1, person(1), (mint.code(), 1), mint.to_value(), 0);
    let put = || S(vec![b(w), N(1), N(1), N(2), b(w), N(1), N(2), N(1)]);
    x.pay(3, 0x1447, put());

    // The legacy envelope has no count or reverse link. Reuse its
    // unchanged, authenticated inventory with the exact old header.
    let k = keys::KeyBuilder::new(0x1744).b32(&w).u8(1).u64(1).build();
    let mut raw = x.s.get(&k).unwrap().unwrap();
    assert_eq!(&raw[..5], [0x17, 0x44, 0, 2, 0]);
    raw[3] = 1;
    raw.remove(4);
    x.s.set(&k, raw).unwrap();
    let child = chain_exec::handlers::market::unit_id(&w, 1, 2);
    x.s.delete(&keys::KeyBuilder::new(0x1c01).b32(&child).build()).unwrap();

    assert_eq!(rules::anchored_count(&x.s, &w, 1, 1).unwrap(), 0);
    x.pay(3, 0x1448, put());
    assert!(x.s.get(&k).unwrap().is_none());
    assert_eq!(x.unit(w, 2).holder, addr(3));
}

#[test]
fn narrowing_removes_a_candidate_only_when_the_last_power_ends() {
    let mut x = Run::new();
    let w = super::loaded_market(&mut x);
    let key = anchors(&w, 1);
    let disable = |target, index, field| S(vec![b(w), N(target), N(index), N(field), N(0), empty()]);
    for (i, wallet) in [(0, 1), (1, 1), (2, 2)] {
        x.pay(wallet, 0x1841, disable(2, i, 10));
    }
    x.now += 1;
    x.pay(2, 0x1841, disable(1, 0, 1));
    x.now += 7 * DAY - 1;
    assert!(rules::anchored(&x.s, &w, 2, x.now).unwrap());
    assert_eq!(rules::anchored_count(&x.s, &w, 2, 1).unwrap(), 1);
    x.now += 1;
    assert!(!rules::anchored(&x.s, &w, 2, x.now).unwrap());
    rules::may_leave(&x.s, &w, 2, 1, &addr(3), 1, x.now, Leave::Deposit).unwrap();
    // The previously stored count still bounds the walk. Refresh it
    // on the next inventory change and remove the obsolete index.
    x.pay(3, 0x1447, place(w, 1, 3));
    assert!(x.s.get(&key).unwrap().is_none());
    assert_eq!(rules::anchored_count(&x.s, &w, 2, 1).unwrap(), 0);
    assert_ne!(serial(&x, &w, 1).vault_hash, ZERO32);
}
