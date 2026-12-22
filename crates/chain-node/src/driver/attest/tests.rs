//! The attestation message, the pool's rules, and the gossip check's
//! rounds. The duty and the proposer on a chain: tests/driver_attest.rs.

use super::*;

fn item(day: u32) -> TdhDailyApply {
    TdhDailyApply { cycle_day: day, boundary: 7, wallet_root: [3; 32], wallet_count: 2, ..TdhDailyApply::default() }
}

fn claim(day: u32, round: u32, root: B32) -> Claim {
    Claim { day, round, day_root: root, history_root: [5; 32], history_count: 9, source_class: 1 }
}

#[test]
fn a_message_round_trips_with_and_without_its_item() {
    let i = item(20_780);
    let c = claim(20_780, 20_781, attest::day_root(&i));
    let m = AttestMsg { claim: c, key_id: [1; 32], signature: [2; 96], item: Some(i) };
    let b = m.encode();
    assert_eq!(b.len(), MSG_WITH_ITEM);
    assert_eq!(AttestMsg::decode(&b), Ok(m.clone()));
    let bare = AttestMsg { item: None, ..m };
    let b = bare.encode();
    assert_eq!(b.len(), MSG_BARE);
    assert_eq!(b.len(), 211);
    assert_eq!(AttestMsg::decode(&b), Ok(bare));
}

#[test]
fn a_message_of_another_shape_does_not_decode() {
    let i = item(20_780);
    let m = AttestMsg {
        claim: claim(20_780, 20_781, attest::day_root(&i)),
        key_id: [1; 32],
        signature: [2; 96],
        item: Some(i),
    };
    let b = m.encode();
    assert!(AttestMsg::decode(&b[..b.len() - 1]).is_err(), "cut short");
    assert!(AttestMsg::decode(&[b.clone(), vec![0]].concat()).is_err(), "a byte past it");
    let mut v = b.clone();
    v[0] = 2;
    assert!(AttestMsg::decode(&v).is_err(), "another version");
    let mut f = b.clone();
    f[210] = 0;
    assert!(AttestMsg::decode(&f).is_err(), "a flag that doesn't fit the length");
    let bare = AttestMsg { item: None, ..m }.encode();
    let mut f = bare.clone();
    f[210] = 1;
    assert!(AttestMsg::decode(&f).is_err(), "an item flag with no item");
}

#[test]
fn an_item_must_name_its_claims_day_and_root() {
    let i = item(20_780);
    let good = AttestMsg {
        claim: claim(20_780, 20_781, attest::day_root(&i)),
        key_id: [1; 32],
        signature: [2; 96],
        item: Some(i),
    };
    assert!(item_fits(&good));
    assert!(!item_fits(&AttestMsg { claim: claim(20_780, 20_781, [9; 32]), ..good.clone() }), "another root");
    assert!(!item_fits(&AttestMsg { item: Some(item(20_779)), ..good.clone() }), "another day");
    let abstain = AttestMsg { claim: Claim::abstain(20_780, 20_781, 1), ..good };
    assert!(!item_fits(&abstain), "ABSTAIN carries no item");
    assert!(item_fits(&AttestMsg { item: None, ..abstain }));
}

#[test]
fn the_form_is_the_chains() {
    assert!(claim(1, 2, [1; 32]).form_ok());
    assert!(Claim::abstain(1, 2, 2).form_ok());
    assert!(!Claim { source_class: 0, ..claim(1, 2, [1; 32]) }.form_ok(), "class 0");
    assert!(!Claim { source_class: 3, ..claim(1, 2, [1; 32]) }.form_ok(), "class 3");
    assert!(!Claim { history_count: 1, ..Claim::abstain(1, 2, 1) }.form_ok(), "ABSTAIN with a history pair");
}

#[test]
fn the_digest_is_chain_execs_and_the_signers() {
    let c = claim(20_780, 20_781, [4; 32]);
    let nid = [6; 32];
    let agree = ::keys::digests::tdh_agree_root(&c.day_root, &c.history_root, c.history_count);
    assert_eq!(c.agree_root(), agree, "chain-exec's agreeRoot is the keys crate's");
    assert_eq!(c.digest(&nid), ::keys::digests::tdh_attest_digest(&nid, c.day, c.round, &agree, c.source_class));
    let a = Claim::abstain(20_780, 20_781, 2);
    assert_eq!(a.agree_root(), ZERO32, "ABSTAIN signs agreeRoot 0");
    assert_eq!(a.digest(&nid), ::keys::digests::tdh_attest_digest(&nid, a.day, a.round, &ZERO32, 2));
}

#[test]
fn a_key_gives_the_pool_one_claim_a_day_and_round() {
    let mut p = AttestPool::new();
    let r1 = claim(10, 11, [1; 32]);
    let r2 = claim(10, 11, [2; 32]);
    assert_eq!(p.add(r1, [7; 32], [1; 96]), Added::New);
    assert_eq!(p.add(r1, [7; 32], [1; 96]), Added::Known);
    assert_eq!(p.add(r2, [7; 32], [2; 96]), Added::Conflict, "a second root");
    assert_eq!(p.add(Claim { source_class: 2, ..r1 }, [7; 32], [2; 96]), Added::Conflict, "another class");
    assert_eq!(p.add(Claim::abstain(10, 11, 1), [7; 32], [3; 96]), Added::Conflict, "a root, then ABSTAIN");
    assert_eq!(p.add(r2, [7; 32].map(|b| b ^ 1), [2; 96]), Added::New, "another key");
    assert_eq!(p.add(claim(10, 12, [2; 32]), [7; 32], [2; 96]), Added::New, "another round");
    assert_eq!(p.len(), 3);
    assert_eq!(p.claim_of(10, 11, &[7; 32]), Some(r1));
}

#[test]
fn a_root_replaces_an_abstain_once() {
    let mut p = AttestPool::new();
    let a = Claim::abstain(10, 11, 1);
    assert_eq!(p.add(a, [7; 32], [1; 96]), Added::New);
    assert_eq!(p.add(claim(10, 11, [1; 32]), [7; 32], [2; 96]), Added::New);
    assert_eq!(p.len(), 1, "the ABSTAIN went");
    assert_eq!(p.claim_of(10, 11, &[7; 32]), Some(claim(10, 11, [1; 32])));
    assert_eq!(p.add(claim(10, 11, [2; 32]), [7; 32], [3; 96]), Added::Conflict);
    assert_eq!(p.add(a, [7; 32], [1; 96]), Added::Conflict);
}

#[test]
fn the_pool_lets_go_of_old_rounds_and_days() {
    let mut p = AttestPool::new();
    p.add(claim(10, 11, [1; 32]), [1; 32], [1; 96]);
    p.add(claim(10, 12, [1; 32]), [1; 32], [1; 96]);
    p.add(claim(12, 12, [1; 32]), [1; 32], [1; 96]);
    p.add_item(item(10));
    p.add_item(item(12));
    p.own_signed(claim(10, 12, [1; 32]), [1; 32], [1; 96], 5);
    p.prune(12, 11);
    assert_eq!(p.len(), 1, "round 11 and day 10 gone");
    assert!(p.item(&attest::day_root(&item(10))).is_none());
    assert!(p.item(&attest::day_root(&item(12))).is_some());
    assert!(p.own(10, 12, &[1; 32]).is_none());
    assert!(p.claim_of(12, 12, &[1; 32]).is_some());
}

#[test]
fn the_pool_is_bounded() {
    let mut p = AttestPool::new();
    for i in 0..POOL_SIGS_MAX as u32 {
        let mut k = [0; 32];
        k[..4].copy_from_slice(&i.to_be_bytes());
        assert_eq!(p.add(claim(1, 1, [1; 32]), k, [1; 96]), Added::New);
    }
    assert_eq!(p.add(claim(1, 1, [1; 32]), [0xFF; 32], [1; 96]), Added::Full);
    for d in 0..(POOL_ITEMS_MAX as u32 + 5) {
        p.add_item(item(d));
    }
    assert_eq!(p.items.len(), POOL_ITEMS_MAX);
}

#[test]
fn a_dropped_claim_frees_its_keys() {
    let mut p = AttestPool::new();
    let c = claim(10, 11, [1; 32]);
    p.add(c, [1; 32], [1; 96]);
    p.add(c, [2; 32], [1; 96]);
    p.drop_claim(&c);
    assert!(p.is_empty());
    assert_eq!(p.claim_of(10, 11, &[1; 32]), None);
    assert_eq!(p.add(claim(10, 11, [2; 32]), [1; 32], [1; 96]), Added::New);
}

#[test]
fn own_attestations_are_kept_with_their_claims() {
    let mut p = AttestPool::new();
    let c = claim(10, 11, [1; 32]);
    assert_eq!(p.own_signed(c, [1; 32], [1; 96], 100), Added::New);
    let o = *p.own(10, 11, &[1; 32]).unwrap();
    assert_eq!((o.claim, o.signed_ms, o.sent_ms, o.included), (c, 100, 100, false));
    assert!(!p.own_included(10, &[1; 32]));
    p.own.get_mut(&(10, 11, [1; 32])).unwrap().included = true;
    assert!(p.own_included(10, &[1; 32]));
    assert_eq!(p.roots(10, 11), BTreeSet::from([[1; 32]]));
}

/// An own ABSTAIN on the head's chain is no root for the late credit (the
/// next day's ABSTAIN, carried before the day applied): a root over it is
/// still signed, and only that root counts as included.
#[test]
fn an_included_abstain_is_no_root() {
    let mut p = AttestPool::new();
    assert_eq!(p.own_signed(Claim::abstain(10, 11, 1), [1; 32], [1; 96], 100), Added::New);
    p.own.get_mut(&(10, 11, [1; 32])).unwrap().included = true;
    assert!(!p.own_included(10, &[1; 32]), "an ABSTAIN on the chain");
    assert_eq!(p.own_signed(claim(10, 11, [2; 32]), [1; 32], [2; 96], 200), Added::New, "a root over it");
    p.own.get_mut(&(10, 11, [1; 32])).unwrap().included = true;
    assert!(p.own_included(10, &[1; 32]), "the root on the chain");
}

#[test]
fn near_midnight_the_round_next_to_the_clocks_is_taken_too() {
    let day = 20_781u64;
    let mid = day * DAY_MS;
    assert_eq!(Attester::rounds_at(mid + 3_600_000), (20_781, 20_781));
    assert_eq!(Attester::rounds_at(mid + 1_000), (20_780, 20_781));
    assert_eq!(Attester::rounds_at(mid - 1_000), (20_780, 20_781));
    assert_eq!(Attester::rounds_at(mid - ROUND_SKEW_MS - 1), (20_780, 20_780));
}

#[test]
fn an_own_result_gives_its_claim() {
    let i = item(20_780);
    let r = OwnResult { day: 20_780, item: i, key: [0; 32], on: None, facts: None };
    let (c, it) = claim_of(&r, 20_781);
    assert_eq!(c.day_root, attest::day_root(&i));
    assert_eq!((c.history_root, c.history_count, c.source_class), (ZERO32, 0, attest::CLASS_VERIFIED));
    assert_eq!(it, Some(i));
    let facts = crate::engine::daily::DayFacts { history_root: [8; 32], history_count: 4, source_class: 1 };
    let (c, _) = claim_of(&OwnResult { facts: Some(facts), ..r.clone() }, 20_781);
    assert_eq!((c.history_root, c.history_count, c.source_class, c.round), ([8; 32], 4, 1, 20_781));
    let bad = crate::engine::daily::DayFacts { source_class: 9, ..facts };
    assert_eq!(claim_of(&OwnResult { facts: Some(bad), ..r }, 1).0.source_class, attest::CLASS_VERIFIED);
}

#[test]
fn a_full_item_list_keeps_its_own_and_the_roots_with_signatures() {
    let mut p = AttestPool::new();
    let own = item(1_000);
    p.add_own_item(own);
    let backed = item(1_001);
    p.add_item(backed);
    p.add(claim(1_001, 1, attest::day_root(&backed)), [1; 32], [1; 96]);
    for d in 0..(POOL_ITEMS_MAX as u32 * 2) {
        p.add_item(item(d));
    }
    assert_eq!(p.items.len(), POOL_ITEMS_MAX);
    assert!(p.item(&attest::day_root(&own)).is_some(), "its own day stays");
    assert!(p.item(&attest::day_root(&backed)).is_some(), "a root with a signature behind it stays");
    // A new item with nothing behind it goes before an older backed one.
    assert!(p.item(&attest::day_root(&item(POOL_ITEMS_MAX as u32 * 2 - 1))).is_some(), "the newest of the rest");
}

#[test]
fn a_second_root_is_kept_with_the_first_as_evidence() {
    let mut p = AttestPool::new();
    let first = claim(10, 11, [1; 32]);
    let second = claim(10, 11, [2; 32]);
    assert_eq!(p.add(first, [7; 32], [1; 96]), Added::New);
    assert!(p.keep_equivocation([7; 32], (second, [2; 96])));
    assert!(!p.keep_equivocation([7; 32], (second, [2; 96])), "once");
    let e = p.equivocations()[&(10, 11, [7; 32])];
    assert_eq!((e.first, e.second), ((first, [1; 96]), (second, [2; 96])));
    assert!(!p.keep_equivocation([8; 32], (second, [2; 96])), "no first root held");
    p.prune(12, 0);
    assert!(p.equivocations().is_empty());
}

fn attester() -> Attester {
    let nid = [7; 32];
    let t0 = 20_769 * DAY_MS;
    let rules = chain_tx::rules::Rules::v1(nid);
    let sched = Schedule::new(vec![chain_tx::schedule::Entry::new(1, rules.params(), 0, t0)], nid);
    Attester::new(Arc::new(sched), Arc::new(Mutex::new(AttestView::default())))
}

fn waiting(t: u64) -> Waiting {
    let msg = AttestMsg { claim: claim(1, 1, [1; 32]), key_id: [0; 32], signature: [0; 96], item: None };
    Waiting { ticket: Some(t), msg }
}

fn peer(i: usize) -> Peer {
    Peer::Net(format!("p{i:04}"))
}

/// The judge's should-fix 3: with the backlog full, a newcomer's message
/// goes in and the newest of the longest queue goes out; a sender at its
/// own share is refused.
#[test]
fn a_full_backlog_drops_from_the_longest_queue() {
    let mut a = attester();
    let per = BACKLOG_PER_PEER;
    let senders = BACKLOG_MAX / per;
    for p in 0..senders {
        for i in 0..per {
            assert_eq!(a.queue(peer(p), waiting((p * per + i) as u64)), None);
        }
    }
    assert_eq!(a.waiting, BACKLOG_MAX);
    // A newcomer: the newest of a longest queue goes, the newcomer stays.
    let out = a.queue(peer(9_000), waiting(1_000_000));
    assert!(out.is_some_and(|t| t % per as u64 == per as u64 - 1), "{out:?}");
    assert_eq!(a.waiting, BACKLOG_MAX);
    assert_eq!(a.backlog[&peer(9_000)].len(), 1);
    // A sender at its share is refused, the others untouched.
    let full = (0..senders).find(|p| a.backlog[&peer(*p)].len() == per).unwrap();
    assert_eq!(a.queue(peer(full), waiting(2_000_000)), Some(2_000_000));
    assert_eq!(a.waiting, BACKLOG_MAX);
}

/// The judge's should-fix 2: a pass takes one message a sender in turn
/// from after the sender checked last, so with more senders than a pass
/// checks, the next pass starts where the last stopped checking.
#[test]
fn turns_start_after_the_last_sender_checked() {
    let mut a = attester();
    for p in 0..600 {
        a.queue(peer(p), waiting(p as u64));
    }
    let batch = a.take_turns(VERIFY_PER_PASS);
    assert_eq!(batch.len(), VERIFY_PER_PASS);
    assert_eq!(batch[0].0, peer(0));
    // The time checked 30; the rest go back, and the turn is the 30th's.
    for (from, w) in batch.into_iter().skip(30).rev() {
        a.backlog.entry(from).or_default().push_front(w);
        a.waiting += 1;
    }
    a.turn = Some(peer(29));
    let next = a.take_turns(VERIFY_PER_PASS);
    assert_eq!(next[0].0, peer(30), "the next pass starts after the last checked");
    assert_eq!(next.last().map(|(p, _)| p.clone()), Some(peer(541)));
}
