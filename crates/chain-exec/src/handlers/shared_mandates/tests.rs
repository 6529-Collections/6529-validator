//! Synthetic storage and policy checks only. No fixture creates an issuer
//! Authority or supplies fabricated signatures to the execution path.
use super::*;
use crate::typed::{self, Champion};
use chain_state::keys;
use chain_state::{Overlay, State};
use chain_tx::champion_lifecycle::Charter;

mod authorization;

const N: B32 = [1; 32];
const OWNER: B32 = [4; 32];
const ACCOUNT: B32 = [5; 32];
const PAYEE: B32 = [6; 32];
const ASSET: B32 = [9; 32];
const ID: B32 = [11; 32];

fn charter() -> Charter {
    Charter {
        document: account_document(&N, &OWNER, &ACCOUNT, &ASSET, &PAYEE, 20, 40).unwrap(),
        constitution: [7; 32],
        kind: 4,
        mutable: true,
        post_limit: 3,
        per_act: 20,
        per_day: 40,
        recipient: PAYEE,
        dissolve_at: 10_000,
        destination: [8; 32],
        elector: [10; 32],
    }
}

fn original(c: &Charter) -> State {
    let mut s = State::new();
    let hash = c.commitment();
    let rec = Champion { founder: OWNER, charter_hash: hash, daily_out_cap: 1000, ..Default::default() };
    typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
    amendments::capture(&mut s, &ID, &rec).unwrap();
    let mut life = 1u32.to_be_bytes().to_vec();
    life.extend([0, 0]);
    life.extend(c.bytes());
    let mut pointer = 1u32.to_be_bytes().to_vec();
    pointer.extend(1u32.to_be_bytes());
    pointer.extend(hash);
    pointer.extend(hash);
    for (f, tail, body) in
        [(0xe150u16, vec![], &life), (0xe152, 1u32.to_be_bytes().to_vec(), &life), (0xe158, vec![], &pointer)]
    {
        let k = [&f.to_be_bytes()[..], &ID, &tail].concat();
        s.set(&k, [&k[..2], &[0, 1], body].concat()).unwrap();
    }
    s
}

fn hire() -> Action {
    Action {
        account: ACCOUNT,
        network: N,
        champion: ID,
        policy_seq: 7,
        policy_hash: [15; 32],
        sequence: 1,
        prior: ZERO32,
        revoke: false,
        limits: Some(Limits {
            version: 1,
            protected: 1,
            charter: charter().commitment(),
            asset: ASSET,
            recipient: PAYEE,
            per_act: 21,
            per_day: 61,
            fee_cap: 0,
            expires: 90,
        }),
    }
}

fn update(a: &Action, digest: B32, dismiss: bool) -> Action {
    let mut b = parse_action(&a.encode()).unwrap();
    b.prior = digest;
    b.sequence += 1;
    b.policy_seq += 1;
    b.policy_hash[0] ^= 1;
    b.revoke = dismiss;
    if dismiss {
        b.limits = None;
    }
    b
}

#[test]
fn hire_and_dismiss_have_distinct_fixed_encodings() {
    let h = hire();
    let d = update(&h, [3; 32], true);
    for (a, len) in [(&h, 334), (&d, 174)] {
        let raw = a.encode();
        assert_eq!(raw.len(), len);
        assert_eq!(&parse_action(&raw).unwrap(), a);
        for i in 0..raw.len() {
            assert!(parse_action(&raw[..i]).is_err());
        }
        for range in [0..1, 1..2, 2..34, 34..66, 66..98, 106..138, 138..142] {
            let mut bad = raw.clone();
            bad[range].fill(0);
            assert!(parse_action(&bad).is_err());
        }
        let mut bad = raw.clone();
        bad[1] = 3 - bad[1];
        assert!(parse_action(&bad).is_err());
        bad = raw.clone();
        bad[142..174].fill(if a.sequence == 1 { 1 } else { 0 });
        assert!(parse_action(&bad).is_err());
        let mut trailing = raw;
        trailing.push(0);
        assert!(parse_action(&trailing).is_err());
    }
    let raw = h.encode();
    for r in [174..178, 178..182, 182..214, 214..246, 246..278, 278..294, 294..310, 326..334] {
        let mut bad = raw.clone();
        bad[r].fill(0);
        assert!(parse_action(&bad).is_err());
    }
}

#[test]
fn the_original_document_names_one_account_and_exact_terms() {
    let a = hire();
    let mut l = a.limits.unwrap();
    let c = charter();
    let s = original(&c);
    assert_eq!(opt_in(&s, &a, &l, true).unwrap(), (20, 40));
    l.protected += 1;
    assert!(opt_in(&s, &a, &l, false).is_err());
    l.protected = 1;
    l.version += 1;
    assert!(opt_in(&s, &a, &l, false).is_err());
    for i in 0..6 {
        let mut changed = charter();
        match i {
            0 => changed.document = account_document(&N, &OWNER, &[12; 32], &ASSET, &PAYEE, 20, 40).unwrap(),
            1 => changed.document = [42; 32],
            2 => changed.per_day += 1,
            3 => changed.recipient = [43; 32],
            4 => changed.kind = 1,
            _ => changed.per_act += 1,
        }
        let mut terms = a.limits.unwrap();
        terms.charter = changed.commitment();
        assert!(opt_in(&original(&changed), &a, &terms, true).is_err());
    }
}

#[test]
fn principal_and_inclusive_caps_are_independent_and_never_wrap() {
    let mut x = hire().limits.unwrap();
    let cap = (20, 40);
    assert!(within(&x, cap, 20, 40, 1, 21));
    for (one, total, fee, paid) in
        [(21, 40, 0, 0), (19, 41, 1, 1), (20, 40, 2, 2), (20, 40, 1, 22), (20, 19, 1, 1), (10, 10, 2, 1)]
    {
        assert!(!within(&x, cap, one, total, fee, paid));
    }
    assert!(within(&x, cap, 10, 20, 11, 11));
    x.fee_cap = 10;
    assert!(within(&x, cap, 10, 20, 10, 11));
    assert!(!within(&x, cap, 10, 20, 11, 11));
    x.per_day = u128::MAX;
    x.per_act = u128::MAX;
    x.fee_cap = 0;
    assert!(!within(&x, cap, 1, 1, u128::MAX, u128::MAX));
    assert!(!within(&x, cap, 1, 40, 1, u128::MAX));
}

fn stored_size(s: &State, k: &[u8]) -> usize {
    64 + k.len() + s.get(k).unwrap().unwrap().len()
}

#[test]
fn active_pointer_and_each_new_receipt_have_fixed_growth() {
    let mut s = State::new();
    let issue = hire();
    retain(&mut s, &issue, [3; 32], [4; 32], 50).unwrap();
    assert_eq!(stored_size(&s, &key(&ID, None)), 139);
    assert_eq!(stored_size(&s, &key(&ID, Some(1))), 513);
    let original = s.get(&key(&ID, Some(1))).unwrap().unwrap();
    let old = current(&s, &ID).unwrap().unwrap();
    assert_eq!(old.action, issue);
    let before = s.copy_full();
    let mut renew = update(&issue, old.digest, false);
    renew.limits.as_mut().unwrap().expires = 110;
    retain(&mut s, &renew, [5; 32], [6; 32], 56).unwrap();
    assert_eq!(stored_size(&s, &key(&ID, Some(2))), 513);
    let bound = |parent: &State, live: &State, seq: u32, at: u64| {
        bound_account((parent, live), &ID, &N, &ASSET, &PAYEE, seq, at)
    };
    assert!(bound(&before, &s, 1, 56).is_err());
    assert!(bound(&before, &s, 2, 56).is_err());
    assert!(bound(&s, &s, 1, 56).is_err());
    assert!(bound(&s, &s, 2, 55).is_err());
    assert_eq!(bound(&s, &s, 2, 109).unwrap(), ACCOUNT);
    assert!(bound(&s, &s, 2, 110).is_err());

    // Dismissal only closes the current pointer, even after expiry.
    let head = current(&s, &ID).unwrap().unwrap();
    let stop = update(&renew, head.digest, true);
    retain(&mut s, &stop, [7; 32], [8; 32], 111).unwrap();
    assert_eq!(stored_size(&s, &key(&ID, Some(3))), 353);
    assert_eq!(s.get(&key(&ID, Some(1))).unwrap().unwrap(), original);
    assert!(current(&s, &ID).unwrap().unwrap().action.revoke);
    assert!(bound(&s, &s, 3, 111).is_err());
    assert!(bound(&s, &s, 1, 111).is_err());
}

#[test]
fn no_stale_overwrite_cross_account_or_fallback_to_an_older_record() {
    let mut s = State::new();
    let a = hire();
    retain(&mut s, &a, [3; 32], [4; 32], 50).unwrap();
    let head = current(&s, &ID).unwrap().unwrap();
    for i in 0..6 {
        let mut next = update(&a, head.digest, false);
        let mut at = 51;
        match i {
            0 => next.account = [91; 32],
            1 => next.network = [92; 32],
            2 => next.prior[1] ^= 1,
            3 => next.sequence += 1,
            4 => next = hire(),
            _ => at = 49,
        }
        let mut staged = Overlay::new(&s);
        assert!(retain(&mut staged, &next, [5; 32], [6; 32], at).is_err());
        assert!(staged.diff().is_empty());
    }
    let mut lost = s.copy_full();
    lost.delete(&key(&ID, None)).unwrap();
    assert!(current(&lost, &ID).unwrap().is_none());
    assert!(retain(&mut lost, &a, [5; 32], [6; 32], 52).is_err());
    for k in [key(&ID, None), key(&ID, Some(1))] {
        let bytes = s.get(&k).unwrap().unwrap();
        for i in [0, 3, 4, 7, bytes.len() - 1] {
            let mut tampered = s.copy_full();
            let mut v = bytes.clone();
            v[i] ^= 1;
            if i == 0 {
                let before = tampered.roots();
                let digest = current(&tampered, &ID).unwrap().unwrap().digest;
                assert_eq!(digest, head.digest);
                assert_eq!(tampered.get(&k).unwrap().as_deref(), Some(bytes.as_slice()));
                assert_eq!(tampered.set(&k, v), Err(chain_state::state::StateError::ValueFamily));
                assert_eq!(tampered.roots(), before);
                assert_eq!(tampered.get(&k).unwrap().as_deref(), Some(bytes.as_slice()));
                assert_eq!(current(&tampered, &ID).unwrap().unwrap().digest, digest);
                continue;
            }
            tampered.set(&k, v).unwrap();
            assert!(current(&tampered, &ID).is_err());
        }
    }
    let close = update(&a, head.digest, true);
    retain(&mut s, &close, [7; 32], [8; 32], 56).unwrap();
    s.delete(&key(&ID, Some(2))).unwrap();
    assert!(current(&s, &ID).is_err());
}

#[test]
fn suspended_champions_cannot_start_new_business() {
    let mut s = original(&charter());
    assert!(may_hire(&s, &ID, 50).is_err());
    let mut p = crate::handlers::testkit::principal();
    p.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
    typed::put(&mut s, &keys::principal(&ID), &p).unwrap();
    may_hire(&s, &ID, 50).unwrap();
    let mut rec: Champion = typed::get(&s, &keys::champion(&ID)).unwrap();
    rec.paused = 1;
    typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
    assert!(may_hire(&s, &ID, 50).is_err());
    rec.paused = 0;
    rec.frozen_since_ms = 49;
    typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
    assert!(may_hire(&s, &ID, 50).is_err());
    rec.frozen_since_ms = 0;
    typed::put(&mut s, &keys::champion(&ID), &rec).unwrap();
    let freeze = [&0xe160u16.to_be_bytes()[..], &ID].concat();
    let mut value = vec![0xe1, 0x60, 0, 1];
    value.extend(50u64.to_be_bytes());
    value.extend(60u64.to_be_bytes());
    value.resize(292, 0);
    s.set(&freeze, value).unwrap();
    may_hire(&s, &ID, 49).unwrap();
    assert!(may_hire(&s, &ID, 50).is_err());
    may_hire(&s, &ID, 60).unwrap();
}
