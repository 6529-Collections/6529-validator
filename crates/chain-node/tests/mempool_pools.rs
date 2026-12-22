//! The AUTH and FAULTS pools (CHAIN-SPEC 6.5's pool items): each rule, a
//! reorg bringing an item back, the bounds under a flood, and the pick at
//! the section caps.

use std::collections::BTreeSet;

use chain_node::sm::mempool::pools::{
    Cap, Dropped, Effect, Event, Illegal, Item, Key, Limits, Origin, Pools, Room, EXEMPT_ITEMS, MAX_AUTH_ITEMS,
    MAX_FAULT_ITEMS, PEER_AUTH_BYTES, PEER_AUTH_ITEMS, PEER_FAULT_ITEMS,
};
use chain_tx::codes::{Reject, AUTH_NO_TDH, AUTH_VERSION, FAULT_KIND, FAULT_RECORDED, PENDING_CAP};
use chain_tx::hash::B32;

fn b32(tag: u8, n: u64) -> B32 {
    let mut b = [tag; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn auth(n: u64, account: u64, version: u64, bytes: u32) -> Item {
    Item { id: b32(0xa0, n), key: Key::Auth { account: b32(0xac, account), auth_version: version }, bytes }
}

fn fault(n: u64, kind: u16, fault: u64, bytes: u32) -> Item {
    Item { id: b32(0xf0, n), key: Key::Fault { kind, fault: b32(0xfa, fault) }, bytes }
}

fn peer(n: u64) -> Origin {
    Origin::Peer(b32(0x9e, n))
}

/// Offers an item that passes, checks the state, and returns the effects.
fn offer(p: &mut Pools, item: Item, from: Origin) -> Vec<Effect> {
    offer_v(p, item, Ok(()), from)
}

fn offer_v(p: &mut Pools, item: Item, verdict: Result<(), Reject>, from: Origin) -> Vec<Effect> {
    let fx = p.apply(Event::Item { item, verdict, from });
    p.check().unwrap();
    fx
}

fn head(p: &mut Pools, included: Vec<B32>, verdicts: Vec<(B32, Result<(), Reject>)>) -> Vec<Effect> {
    let fx = p.apply(Event::Head { included, verdicts });
    p.check().unwrap();
    fx
}

/// Every held item passes at the head.
fn all_pass(p: &Pools) -> Vec<(B32, Result<(), Reject>)> {
    p.held().map(|h| (h.item.id, Ok(()))).collect()
}

fn refused(id: B32, code: u16) -> Vec<Effect> {
    vec![Effect::Refuse { id, reject: Reject::new(code) }]
}

#[test]
fn an_item_that_passes_is_held_and_forwarded_once() {
    // 6.5: "A node keeps an AUTH or FAULTS pool item while it passes ... and forwards it."
    let mut p = Pools::new(Limits::default());
    let a = auth(1, 1, 5, 400);
    assert_eq!(offer(&mut p, a, peer(1)), vec![Effect::Forward(a.id)]);
    // A copy, from anyone, is not forwarded again.
    assert_eq!(offer(&mut p, a, peer(2)), vec![]);
    assert_eq!(offer(&mut p, a, Origin::Own), vec![]);
    let f = fault(1, 1, 1, 900);
    assert_eq!(offer(&mut p, f, peer(1)), vec![Effect::Forward(f.id)]);
    assert_eq!(p.len(), 2);
}

#[test]
fn an_item_that_fails_its_checks_is_refused_with_its_code() {
    // 6.5: kept only "while it passes 8.1's or 8.5's checks".
    let mut p = Pools::new(Limits::default());
    let a = auth(1, 1, 5, 400);
    let bad = Reject::field(AUTH_NO_TDH, 2, 0);
    assert_eq!(offer_v(&mut p, a, Err(bad), peer(1)), vec![Effect::Refuse { id: a.id, reject: bad }]);
    let f = fault(1, 2, 1, 900);
    assert_eq!(offer_v(&mut p, f, Err(Reject::new(FAULT_RECORDED)), peer(1)), refused(f.id, FAULT_RECORDED));
    assert!(p.is_empty());
}

#[test]
fn kinds_three_and_four_are_refused() {
    // 6.5: "A FaultPoolItem carries kind 1 or 2 only ... a FaultPoolItem of kind 3 or 4" is refused.
    let mut p = Pools::new(Limits::default());
    for kind in [3u16, 4, 5, 0] {
        let f = fault(u64::from(kind), kind, 1, 100);
        assert_eq!(offer(&mut p, f, peer(1)), refused(f.id, FAULT_KIND), "kind {kind}");
        // Not even as the holder's own.
        assert_eq!(offer(&mut p, f, Origin::Own), refused(f.id, FAULT_KIND));
    }
    assert!(p.is_empty());
}

#[test]
fn the_same_fault_twice_is_one_item() {
    // The task's dedupe: FAULTS by content; two encodings of one fault, one item.
    let mut p = Pools::new(Limits::default());
    let f = fault(1, 1, 7, 900);
    let again = fault(2, 1, 7, 950);
    offer(&mut p, f, peer(1));
    assert_eq!(offer(&mut p, again, peer(2)), vec![]);
    assert_eq!(p.len(), 1);
    // Another kind of the same key is another fault.
    let other = fault(3, 2, 7, 950);
    assert_eq!(offer(&mut p, other, peer(2)), vec![Effect::Forward(other.id)]);
}

#[test]
fn an_auth_version_at_or_below_the_held_one_is_refused() {
    // The task's dedupe: AUTH by account; "an authVersion at or below one held or applied is refused".
    let mut p = Pools::new(Limits::default());
    let a = auth(1, 1, 5, 400);
    offer(&mut p, a, peer(1));
    let same = auth(2, 1, 5, 400);
    let lower = auth(3, 1, 4, 400);
    let code = Reject::field(AUTH_VERSION, 3, 0);
    for x in [same, lower] {
        assert_eq!(offer(&mut p, x, peer(2)), vec![Effect::Refuse { id: x.id, reject: code }]);
    }
    // At or below the applied one is the shell's verdict, check 7's code.
    let mut q = Pools::new(Limits::default());
    let stale = auth(4, 2, 1, 400);
    assert_eq!(offer_v(&mut q, stale, Err(code), peer(1)), vec![Effect::Refuse { id: stale.id, reject: code }]);
}

#[test]
fn a_higher_auth_version_that_passes_supersedes_the_held_one() {
    let mut p = Pools::new(Limits::default());
    let a = auth(1, 1, 5, 400);
    offer(&mut p, a, peer(1));
    let b = auth(2, 1, 6, 500);
    assert_eq!(
        offer(&mut p, b, peer(2)),
        vec![Effect::Forward(b.id), Effect::Drop { id: a.id, why: Dropped::Superseded }]
    );
    assert_eq!(p.of_account(&b32(0xac, 1)).map(|h| h.item.id), Some(b.id));
    // At the next head, one that fails leaves the held one in place.
    let pass = all_pass(&p);
    head(&mut p, vec![], pass);
    let c = auth(3, 1, 7, 500);
    let bad = Reject::field(AUTH_NO_TDH, 2, 0);
    assert_eq!(offer_v(&mut p, c, Err(bad), peer(2)), vec![Effect::Refuse { id: c.id, reject: bad }]);
    assert_eq!(p.of_account(&b32(0xac, 1)).map(|h| h.item.id), Some(b.id));
}

#[test]
fn an_equal_auth_item_is_a_copy_and_a_different_one_at_its_version_is_refused() {
    // Gossip brings the held item again from other peers, in other lists:
    // a copy, no effect and no refusal, as for a held fault. Only a
    // different item at the held authVersion meets 0x2C14.
    let mut p = Pools::new(Limits::default());
    let a = auth(1, 1, 5, 400);
    offer(&mut p, a, peer(1));
    for from in [peer(2), peer(3), Origin::Own, Origin::Block] {
        assert_eq!(p.screen(&a, from), Some(vec![]));
        assert_eq!(offer(&mut p, a, from), vec![]);
    }
    let other = auth(2, 1, 5, 400);
    let refusal = vec![Effect::Refuse { id: other.id, reject: Reject::field(AUTH_VERSION, 3, 0) }];
    assert_eq!(offer(&mut p, other, peer(2)), refusal);
    assert_eq!(p.held().count(), 1);
}

#[test]
fn an_account_is_replaced_at_most_once_a_head_but_by_the_holders_own() {
    // H9's M1: one account re-signing a higher authVersion as often as it
    // likes would make every node judge and forward each. The second
    // replacement in a head is refused before its verdict; the next head
    // lets one more through. The holder's own is never held back.
    let mut p = Pools::new(Limits::default());
    let acct = b32(0xac, 1);
    offer(&mut p, auth(1, 1, 5, 400), peer(1));
    let b = auth(2, 1, 6, 400);
    assert_eq!(offer(&mut p, b, peer(1))[0], Effect::Forward(b.id));
    let c = auth(3, 1, 7, 400);
    assert_eq!(p.screen(&c, peer(2)), Some(refused(c.id, PENDING_CAP)));
    assert_eq!(offer(&mut p, c, peer(2)), refused(c.id, PENDING_CAP));
    assert_eq!(p.of_account(&acct).map(|h| h.item.id), Some(b.id));
    // Another account's replacement in the same head is its own.
    offer(&mut p, auth(4, 2, 5, 400), peer(1));
    let e = auth(5, 2, 6, 400);
    assert_eq!(offer(&mut p, e, peer(1))[0], Effect::Forward(e.id));
    // The holder's own goes through.
    let own = auth(6, 1, 8, 400);
    assert_eq!(offer(&mut p, own, Origin::Own)[0], Effect::Forward(own.id));
    // After a head, a peer's is taken again.
    let pass = all_pass(&p);
    head(&mut p, vec![], pass);
    let d = auth(7, 1, 9, 400);
    assert_eq!(p.screen(&d, peer(2)), None);
    assert_eq!(offer(&mut p, d, peer(2))[0], Effect::Forward(d.id));
}

#[test]
fn the_screen_is_everything_offer_decides_before_the_verdict() {
    // What the shell asks before it judges: a copy, an authVersion at or
    // below the held one, a held fault, kinds 3 and 4, and a full bound
    // are turned away whatever the verdict; anything else waits for it.
    let small = Limits { peer_auth_items: 1, ..Limits::default() };
    let mut p = Pools::new(small);
    let a = auth(1, 1, 5, 400);
    let f = fault(2, 1, 1, 900);
    offer(&mut p, a, peer(1));
    offer(&mut p, f, peer(1));
    assert_eq!(p.screen(&a, peer(2)), Some(vec![]), "a copy");
    let low = auth(3, 1, 5, 400);
    assert_eq!(
        p.screen(&low, peer(2)),
        Some(vec![Effect::Refuse { id: low.id, reject: Reject::field(AUTH_VERSION, 3, 0) }])
    );
    assert_eq!(p.screen(&fault(4, 1, 1, 900), peer(2)), Some(vec![]), "a held fault");
    assert_eq!(p.screen(&fault(5, 3, 9, 900), peer(2)), Some(refused(fault(5, 3, 9, 900).id, FAULT_KIND)));
    // Peer 1 is at its bound of one AUTH item: refused before any verdict,
    // so a failing item there gets the bound's code, not its own.
    let full = auth(6, 2, 1, 400);
    assert_eq!(p.screen(&full, peer(1)), Some(refused(full.id, PENDING_CAP)));
    assert_eq!(offer_v(&mut p, full, Err(Reject::new(AUTH_NO_TDH)), peer(1)), refused(full.id, PENDING_CAP));
    // Room and a new key: the verdict decides.
    let fresh = auth(7, 3, 1, 400);
    assert_eq!(p.screen(&fresh, peer(2)), None);
    let held = p.clone();
    assert_eq!(offer_v(&mut p, fresh, Err(Reject::new(AUTH_NO_TDH)), peer(2)), refused(fresh.id, AUTH_NO_TDH));
    assert_eq!(p, held, "a screen and a refusal change nothing");
}

#[test]
fn a_head_drops_what_its_chain_includes_and_what_fails() {
    // 6.5: "It drops the item once a block of its head's chain includes it, or once it fails them."
    let mut p = Pools::new(Limits::default());
    let (a, b, f) = (auth(1, 1, 5, 400), auth(2, 2, 5, 400), fault(1, 1, 1, 900));
    for x in [a, b, f] {
        offer(&mut p, x, peer(1));
    }
    let fx = head(&mut p, vec![a.id, b32(0x11, 0)], vec![(b.id, Err(Reject::new(FAULT_RECORDED))), (f.id, Ok(()))]);
    assert_eq!(
        fx,
        vec![
            Effect::Drop { id: a.id, why: Dropped::Included },
            Effect::Drop { id: b.id, why: Dropped::Failed(Reject::new(FAULT_RECORDED)) }
        ]
    );
    assert_eq!(p.held().map(|h| h.item.id).collect::<Vec<_>>(), vec![f.id]);
}

#[test]
fn a_head_without_an_items_verdict_keeps_it_and_says_so() {
    let mut p = Pools::new(Limits::default());
    let (a, b) = (auth(1, 1, 5, 400), auth(2, 2, 5, 400));
    offer(&mut p, a, peer(1));
    offer(&mut p, b, peer(1));
    let fx = head(&mut p, vec![], vec![(a.id, Err(Reject::new(FAULT_RECORDED)))]);
    assert_eq!(
        fx,
        vec![
            Effect::Illegal(Illegal::VerdictMissing { id: b.id }),
            Effect::Drop { id: a.id, why: Dropped::Failed(Reject::new(FAULT_RECORDED)) }
        ]
    );
    assert_eq!(p.len(), 1);
}

#[test]
fn a_reorg_brings_an_included_item_back_while_it_passes() {
    // The task: "an item from a block no longer on the chain comes back if it still passes."
    let mut p = Pools::new(Limits::default());
    let (a, f) = (auth(1, 1, 5, 400), fault(1, 1, 1, 900));
    offer(&mut p, a, peer(1));
    offer(&mut p, f, peer(1));
    head(&mut p, vec![a.id, f.id], vec![]);
    assert!(p.is_empty());
    // The block leaves the head's chain: the shell offers its items again,
    // each with its verdict at the new head.
    assert_eq!(offer(&mut p, a, Origin::Block), vec![Effect::Forward(a.id)]);
    let gone = Reject::new(FAULT_RECORDED);
    assert_eq!(offer_v(&mut p, f, Err(gone), Origin::Block), vec![Effect::Refuse { id: f.id, reject: gone }]);
    assert_eq!(p.held().map(|h| (h.item.id, h.from)).collect::<Vec<_>>(), vec![(a.id, Origin::Block)]);
}

#[test]
fn one_peer_holds_at_most_its_bound() {
    let mut p = Pools::new(Limits::default());
    let mut held = 0;
    for n in 0..(PEER_AUTH_ITEMS as u64 + 20) {
        let fx = offer(&mut p, auth(n, n, 1, 100), peer(1));
        if fx == vec![Effect::Forward(b32(0xa0, n))] {
            held += 1;
        } else {
            assert_eq!(fx, refused(b32(0xa0, n), PENDING_CAP));
        }
    }
    assert_eq!(held, PEER_AUTH_ITEMS);
    // Another peer still gets in.
    assert_eq!(offer(&mut p, auth(999, 999, 1, 100), peer(2)), vec![Effect::Forward(b32(0xa0, 999))]);
    // FAULTS have their own count.
    for n in 0..(PEER_FAULT_ITEMS as u64 + 3) {
        offer(&mut p, fault(n, 1, n, 100), peer(1));
    }
    assert_eq!(p.held().filter(|h| matches!(h.item.key, Key::Fault { .. })).count(), PEER_FAULT_ITEMS);
}

#[test]
fn one_peer_holds_at_most_its_bytes() {
    let mut p = Pools::new(Limits::default());
    // 6,144-byte items: 42 fit in 256 KiB.
    let per = 6_144u32;
    let fit = (PEER_AUTH_BYTES / u64::from(per)) as usize;
    for n in 0..60u64 {
        offer(&mut p, auth(n, n, 1, per), peer(1));
    }
    assert_eq!(p.len(), fit);
    // An item that still fits the bytes left gets in.
    let left = (PEER_AUTH_BYTES - fit as u64 * u64::from(per)) as u32;
    assert_eq!(offer(&mut p, auth(100, 100, 1, left), peer(1)), vec![Effect::Forward(b32(0xa0, 100))]);
    assert_eq!(offer(&mut p, auth(101, 101, 1, 1), peer(1)), refused(b32(0xa0, 101), PENDING_CAP));
}

#[test]
fn a_flood_from_many_peers_stops_at_the_bound_in_all() {
    // Many fresh peers, each under its own bound: the bound in all holds.
    let mut p = Pools::new(Limits::default());
    let mut n = 0u64;
    for who in 0..40u64 {
        for _ in 0..PEER_AUTH_ITEMS {
            offer(&mut p, auth(n, n, 1, 100), peer(who));
            n += 1;
        }
    }
    let auths = p.held().filter(|h| matches!(h.item.key, Key::Auth { .. })).count();
    assert_eq!(auths, MAX_AUTH_ITEMS);
    assert_eq!(offer(&mut p, auth(n, n, 1, 100), peer(99)), refused(b32(0xa0, n), PENDING_CAP));
    // The same for FAULTS.
    let mut m = 0u64;
    for who in 0..40u64 {
        for _ in 0..PEER_FAULT_ITEMS {
            offer(&mut p, fault(m, 1 + (m % 2) as u16, m, 100), peer(who));
            m += 1;
        }
    }
    assert_eq!(p.held().filter(|h| matches!(h.item.key, Key::Fault { .. })).count(), MAX_FAULT_ITEMS);
    // Own items still get in, up to their own bound, and returning ones share it.
    for k in 0..EXEMPT_ITEMS as u64 {
        let from = if k % 2 == 0 { Origin::Own } else { Origin::Block };
        assert_eq!(
            offer(&mut p, auth(5_000 + k, 5_000 + k, 1, 100), from),
            vec![Effect::Forward(b32(0xa0, 5_000 + k))]
        );
    }
    assert_eq!(offer(&mut p, auth(9_000, 9_000, 1, 100), Origin::Own), refused(b32(0xa0, 9_000), PENDING_CAP));
}

#[test]
fn an_item_that_leaves_frees_its_peers_room() {
    let lim = Limits { peer_auth_items: 2, ..Limits::default() };
    let mut p = Pools::new(lim);
    let (a, b, c) = (auth(1, 1, 1, 100), auth(2, 2, 1, 100), auth(3, 3, 1, 100));
    offer(&mut p, a, peer(1));
    offer(&mut p, b, peer(1));
    assert_eq!(offer(&mut p, c, peer(1)), refused(c.id, PENDING_CAP));
    let v = all_pass(&p);
    head(&mut p, vec![a.id], v);
    assert_eq!(offer(&mut p, c, peer(1)), vec![Effect::Forward(c.id)]);
    // A supersede at the bound replaces in place: the old one's room is the new one's.
    let b2 = auth(4, 2, 2, 100);
    assert_eq!(
        offer(&mut p, b2, peer(1)),
        vec![Effect::Forward(b2.id), Effect::Drop { id: b.id, why: Dropped::Superseded }]
    );
}

fn room(auth_items: u32, auth_bytes: u64, fault_items: u32, fault_bytes: u64, bytes: u64) -> Room {
    Room {
        auth: Cap { items: auth_items, bytes: auth_bytes },
        faults: Cap { items: fault_items, bytes: fault_bytes },
        bytes,
        skip: BTreeSet::new(),
    }
}

#[test]
fn a_pick_stops_at_the_section_caps() {
    // 2.4: AUTH 8 items and 6,144 bytes, FAULTS 4 and 4,096; the lane: "Test it at the cap."
    let mut p = Pools::new(Limits::default());
    for n in 0..20u64 {
        offer(&mut p, auth(n, n, 1, 700), peer(n));
        offer(&mut p, fault(n, 1, n, 1_000), peer(n));
    }
    let (a, f) = p.pick(&room(8, 6_144, 4, 4_096, 1 << 20));
    // 8 x 700 = 5,600 fits; FAULTS' 4 x 1,000 = 4,000 fits.
    assert_eq!(a.len(), 8);
    assert_eq!(f.len(), 4);
    // At the byte cap: 6,144 / 700 = 8 still, and 4,096 / 1,000 = 4.
    let (a, f) = p.pick(&room(100, 6_144, 100, 4_096, 1 << 20));
    assert_eq!((a.len(), f.len()), (8, 4));
    // One byte under: one fewer of each.
    let (a, f) = p.pick(&room(100, 5_599, 100, 3_999, 1 << 20));
    assert_eq!((a.len(), f.len()), (7, 3));
    // Oldest first.
    assert_eq!(a, (0..7).map(|n| b32(0xa0, n)).collect::<Vec<_>>());
}

#[test]
fn a_pick_counts_the_prefixes_against_the_block_bytes() {
    let mut p = Pools::new(Limits::default());
    for n in 0..4u64 {
        offer(&mut p, auth(n, n, 1, 96), peer(n));
    }
    offer(&mut p, fault(0, 1, 0, 96), peer(9));
    // Each item takes 100 bytes with its prefix: 3 AUTH items fill 300, and the FAULTS item doesn't fit.
    let (a, f) = p.pick(&room(8, 6_144, 4, 4_096, 300));
    assert_eq!((a.len(), f.len()), (3, 0));
    let (a, f) = p.pick(&room(8, 6_144, 4, 4_096, 500));
    assert_eq!((a.len(), f.len()), (4, 1));
}

#[test]
fn a_pick_passes_over_an_item_too_large_and_takes_a_later_one() {
    let mut p = Pools::new(Limits::default());
    offer(&mut p, auth(0, 0, 1, 5_000), peer(0));
    offer(&mut p, auth(1, 1, 1, 2_000), peer(0));
    offer(&mut p, auth(2, 2, 1, 1_000), peer(0));
    let (a, _) = p.pick(&room(8, 6_144, 4, 4_096, 1 << 20));
    assert_eq!(a, vec![b32(0xa0, 0), b32(0xa0, 2)]);
}

#[test]
fn a_pick_takes_own_and_returning_items_first_then_skips_what_failed() {
    let mut p = Pools::new(Limits::default());
    offer(&mut p, auth(0, 0, 1, 100), peer(0));
    offer(&mut p, auth(1, 1, 1, 100), Origin::Own);
    offer(&mut p, auth(2, 2, 1, 100), Origin::Block);
    let (a, _) = p.pick(&room(2, 6_144, 4, 4_096, 1 << 20));
    assert_eq!(a, vec![b32(0xa0, 1), b32(0xa0, 2)]);
    let mut r = room(2, 6_144, 4, 4_096, 1 << 20);
    r.skip.insert(b32(0xa0, 1));
    let (a, _) = p.pick(&r);
    assert_eq!(a, vec![b32(0xa0, 2), b32(0xa0, 0)]);
}

#[test]
fn one_event_sequence_gives_one_result() {
    // Deterministic: the same events in the same order give the same pools and effects.
    let run = || {
        let mut p = Pools::new(Limits::default());
        let mut fx = Vec::new();
        for n in 0..50u64 {
            fx.extend(offer(&mut p, auth(n, n % 13, n, 100 + n as u32), peer(n % 3)));
            fx.extend(offer(&mut p, fault(n, 1 + (n % 3) as u16, n % 7, 300), peer(n % 5)));
            if n % 10 == 9 {
                let v: Vec<_> =
                    p.held().map(|h| (h.item.id, if h.seq % 4 == 0 { Err(Reject::new(1)) } else { Ok(()) })).collect();
                fx.extend(head(&mut p, vec![b32(0xa0, n - 1)], v));
            }
        }
        (p, fx)
    };
    assert_eq!(run(), run());
}

#[test]
fn a_held_fault_is_found_by_its_key_until_it_leaves() {
    let mut p = Pools::new(Limits::default());
    let f = fault(1, 1, 7, 900);
    assert!(!p.holds_fault(1, &b32(0xfa, 7)));
    offer(&mut p, f, peer(1));
    assert!(p.holds_fault(1, &b32(0xfa, 7)));
    assert!(!p.holds_fault(2, &b32(0xfa, 7)));
    assert_eq!(p.of_fault(1, &b32(0xfa, 7)).map(|h| h.item.id), Some(f.id));
    head(&mut p, vec![f.id], vec![]);
    assert!(!p.holds_fault(1, &b32(0xfa, 7)));
}

#[test]
fn a_supersede_at_the_bound_in_all_frees_the_old_items_room() {
    // Two AUTH items fill the bound in all; a later version of one, from a
    // third peer, takes its place there, as the old one's room is freed.
    let lim = Limits { auth_items: 2, ..Limits::default() };
    let mut p = Pools::new(lim);
    let (a, b) = (auth(1, 1, 1, 100), auth(2, 2, 1, 100));
    offer(&mut p, a, peer(1));
    offer(&mut p, b, peer(2));
    assert_eq!(offer(&mut p, auth(3, 3, 1, 100), peer(3)), refused(b32(0xa0, 3), PENDING_CAP));
    let a2 = auth(4, 1, 2, 100);
    assert_eq!(
        offer(&mut p, a2, peer(3)),
        vec![Effect::Forward(a2.id), Effect::Drop { id: a.id, why: Dropped::Superseded }]
    );
}
