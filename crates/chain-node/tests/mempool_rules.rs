//! The mempool machine's rules (CHAIN-SPEC 6.5), each with a case written
//! from the text where 6.6's vectors have none.

mod mempool_util;

use chain_node::sm::mempool::{Dropped, Effect, Event, Head, Illegal, Rules, Source, Tx};
use chain_tx::codes::{self, Reject};
use mempool_util::*;

fn forwarded(t: &Tx) -> Vec<Effect> {
    vec![Effect::Forward(t.tx_id)]
}

/// 6.5 entry: a transaction the shell finds inadmissible but for the nonce
/// is refused with the shell's code, and neither held nor forwarded.
#[test]
fn entry_takes_the_shells_verdict() {
    let t = tx(ns("A", 0), 0, 1_000, 0, 0);
    let r = Reject::header(codes::FEE_UNCOVERED, 13);
    let (m, fx) = pool(v1(), B2).step(refused(t, 0, r));
    assert_eq!(fx, vec![Effect::Refuse { tx_id: t.tx_id, reject: r }]);
    assert!(m.is_empty());
    assert_eq!(m.namespaces().count(), 0, "a refused transaction leaves no namespace behind");
}

/// 6.5 entry and 1.7: the window counts from the namespace's next and uses
/// the `nonceWindow` in force. The vectors pin 16; here a window of 4.
#[test]
fn entry_window_follows_the_rule_value() {
    let a = ns("A", 0);
    let rules = Rules { nonce_window: 4, ..v1() };
    let ok = tx(a, 13, 1, 0, 0);
    let (m, fx) = pool(rules, B2).step(offer(ok, 10, Source::Chosen, 0));
    assert_eq!(fx, forwarded(&ok));
    let far = tx(a, 14, 1, 0, 0);
    let (_, fx) = m.step(offer(far, 10, Source::Chosen, 0));
    assert_eq!(fx, vec![Effect::Refuse { tx_id: far.tx_id, reject: Reject::header(codes::NONCE_WINDOW, 7) }]);
}

/// A copy of a held transaction is not forwarded again. It changes only
/// where the hold counts from (6.5's hold and wait): the first copy from a
/// chosen peer, or the send for the own holder, never an inbound peer's.
#[test]
fn copies_are_not_forwarded_again() {
    let t = tx(ns("A", 0), 0, 1_000, 0, 0);
    let mut m = pool(v1(), B2);
    assert_eq!(m.apply(offer(t, 0, Source::Inbound, 100)), forwarded(&t));
    assert_eq!(m.get(&t.tx_id).unwrap().since_ms, None, "an inbound peer starts no clock");
    assert_eq!(m.apply(offer(t, 0, Source::Inbound, 200)), vec![]);
    assert_eq!(m.get(&t.tx_id).unwrap().since_ms, None);
    assert_eq!(m.apply(offer(t, 0, Source::Chosen, 300)), vec![]);
    assert_eq!(m.get(&t.tx_id).unwrap().since_ms, Some(300), "the first copy from a chosen peer");
    assert_eq!(m.apply(offer(t, 0, Source::Own, 400)), vec![]);
    let h = m.get(&t.tx_id).unwrap();
    assert_eq!((h.since_ms, h.own), (Some(300), true), "the earlier start stays");
    // The holder's own transaction counts from its send.
    let u = tx(ns("B", 0), 0, 1_000, 0, 0);
    assert_eq!(m.apply(offer(u, 0, Source::Own, 500)), forwarded(&u));
    let h = m.get(&u.tx_id).unwrap();
    assert_eq!((h.since_ms, h.own), (Some(500), true));
    // A refused copy of a held transaction is still a copy: nothing changes.
    assert_eq!(m.apply(refused(u, 0, Reject::new(codes::FEE_UNCOVERED))), vec![]);
    m.check().unwrap();
}

/// 6.5's contested nonce: two versions neither of which beats the other are
/// both held and both forwarded; one that beats both replaces them.
#[test]
fn contested_versions_are_all_forwarded() {
    let a = ns("A", 0);
    let x = tx(a, 0, 1_000_000, B2, 1);
    let y = tx(a, 0, 1_000_000, B2, 2);
    let mut m = pool(v1(), B2);
    assert_eq!(m.apply(offer(x, 0, Source::Chosen, 0)), forwarded(&x));
    assert_eq!(m.apply(offer(y, 0, Source::Chosen, 0)), forwarded(&y));
    assert!(m.versions(&a, 0).unwrap().contested());
    let z = tx(a, 0, 1_100_000, B2 + B2 / 10, 3);
    let fx = m.apply(offer(z, 0, Source::Chosen, 0));
    assert_eq!(fx[0], Effect::Forward(z.tx_id));
    let mut dropped: Vec<_> = fx[1..].to_vec();
    dropped.sort_by_key(|e| match e {
        Effect::Drop { tx_id, .. } => *tx_id,
        _ => [0; 32],
    });
    let mut want = vec![
        Effect::Drop { tx_id: x.tx_id, why: Dropped::Replaced },
        Effect::Drop { tx_id: y.tx_id, why: Dropped::Replaced },
    ];
    want.sort_by_key(|e| match e {
        Effect::Drop { tx_id, .. } => *tx_id,
        _ => [0; 32],
    });
    assert_eq!(dropped, want);
    assert!(!m.versions(&a, 0).unwrap().contested());
    assert_eq!(m.len(), 1);
    m.check().unwrap();
}

/// The version rule reads the `b2` of the latest head: a tip that rises by
/// `b2 / 10` replaces at one base fee and only contests at twice it.
#[test]
fn versions_read_the_heads_base_fee() {
    let a = ns("A", 0);
    let x = tx(a, 0, 1_000_000, B2, 1);
    let y = tx(a, 0, 1_100_000, B2 + B2 / 10, 2);
    let (m, _) = pool(v1(), B2).step(offer(x, 0, Source::Chosen, 0));
    let head = Head { b2: 2 * B2, ..head_keeping(&m, 0) };
    let (m, fx) = m.step(Event::Head(head));
    assert_eq!((fx, m.b2()), (vec![], 2 * B2));
    let (m, fx) = m.step(offer(y, 0, Source::Chosen, 0));
    assert_eq!(fx, forwarded(&y), "held beside x, not replacing it");
    assert!(m.versions(&a, 0).unwrap().contested());
}

/// 6.5's leaving at a head: the namespace's next passing the nonce, the
/// next slot reaching `expiresAt`, and no longer admissible, each dropped
/// with its reason; the others stay.
#[test]
fn leaving_at_a_head() {
    let (a, b, c) = (ns("A", 0), ns("B", 0), ns("C", 0));
    let used = tx(a, 0, 1, 0, 0);
    let stays = tx(a, 1, 1, 0, 0);
    let old = Tx { expires_at: 60_000, ..tx(b, 0, 1, 0, 0) };
    let poor = tx(c, 0, 1, 0, 0);
    let mut m = pool(v1(), B2);
    for t in [used, stays, old, poor] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let bad = Reject::new(codes::FEE_UNCOVERED);
    let head = Head {
        nexts: vec![(a, 1), (b, 0), (c, 0)],
        slot_ms: 60_000,
        inadmissible: vec![(poor.tx_id, bad)],
        ..head_keeping(&m, 0)
    };
    let mut fx = m.apply(Event::Head(head));
    fx.sort_by_key(|e| format!("{e:?}"));
    let mut want = vec![
        Effect::Drop { tx_id: used.tx_id, why: Dropped::NextPassed },
        Effect::Drop { tx_id: old.tx_id, why: Dropped::Expired },
        Effect::Drop { tx_id: poor.tx_id, why: Dropped::Inadmissible(bad) },
    ];
    want.sort_by_key(|e| format!("{e:?}"));
    assert_eq!(fx, want);
    assert_eq!(m.held().map(|h| h.tx.tx_id).collect::<Vec<_>>(), vec![stays.tx_id]);
    assert_eq!(m.namespaces().copied().collect::<Vec<_>>(), vec![a], "empty namespaces go");
    assert_eq!(m.next(&a), Some(1));
    m.check().unwrap();
}

/// Drops come in txId order, so every validator reports one head the same
/// way.
#[test]
fn drops_come_in_tx_id_order() {
    let mut m = pool(v1(), B2);
    let all: Vec<Tx> = (0..6).map(|i| Tx { expires_at: 1, ..tx(ns(&format!("W{i}"), 0), 0, 1, 0, 0) }).collect();
    for t in &all {
        m.apply(offer(*t, 0, Source::Chosen, 0));
    }
    let fx = m.apply(Event::Tick { slot_ms: 1 });
    let mut ids: Vec<_> = all.iter().map(|t| t.tx_id).collect();
    ids.sort();
    assert_eq!(fx, ids.iter().map(|id| Effect::Drop { tx_id: *id, why: Dropped::Expired }).collect::<Vec<_>>());
}

/// The window is a keeping rule: a held nonce at or past `next +
/// nonceWindow` leaves, after a reorg lowers next or a rule change
/// narrows the window.
#[test]
fn leaving_the_window() {
    let a = ns("A", 0);
    let low = tx(a, 10, 1, 0, 0);
    let high = tx(a, 25, 1, 0, 0);
    let mut m = pool(v1(), B2);
    m.apply(offer(low, 10, Source::Chosen, 0));
    m.apply(offer(high, 10, Source::Chosen, 0));
    // A reorg: next falls from 10 to 9, so 25 is at 9 + 16.
    let fx = m.apply(Event::Head(Head { nexts: vec![(a, 9)], ..head_keeping(&m, 0) }));
    assert_eq!(fx, vec![Effect::Drop { tx_id: high.tx_id, why: Dropped::OutsideWindow }]);
    m.apply(offer(high, 9, Source::Chosen, 0));
    assert_eq!(m.len(), 1, "refused now: 0x0381");
    // A narrower window.
    let mid = tx(a, 12, 1, 0, 0);
    m.apply(offer(mid, 9, Source::Chosen, 0));
    let fx = m.apply(Event::Head(Head { rules: Rules { nonce_window: 3, ..v1() }, ..head_keeping(&m, 0) }));
    assert_eq!(fx, vec![Effect::Drop { tx_id: mid.tx_id, why: Dropped::OutsideWindow }]);
    m.check().unwrap();
}

/// A tick drops what the next slot's time has expired, and nothing else.
#[test]
fn a_tick_expires() {
    let a = ns("A", 0);
    let soon = Tx { expires_at: 30_000, ..tx(a, 0, 1, 0, 0) };
    let later = Tx { expires_at: 30_001, ..tx(a, 1, 1, 0, 0) };
    let mut m = pool(v1(), B2);
    m.apply(offer(soon, 0, Source::Chosen, 0));
    m.apply(offer(later, 0, Source::Chosen, 0));
    assert_eq!(m.apply(Event::Tick { slot_ms: 29_999 }), vec![]);
    assert_eq!(
        m.apply(Event::Tick { slot_ms: 30_000 }),
        vec![Effect::Drop { tx_id: soon.tx_id, why: Dropped::Expired }]
    );
    assert_eq!(m.len(), 1);
}

/// 6.5's replacement count: eight accepted, then refused, until no version
/// is held; when the last one leaves, the count starts again.
#[test]
fn the_count_starts_again_when_the_nonce_empties() {
    let a = ns("A", 0);
    let mut m = pool(v1(), B2);
    // Exact 10% steps: each version beats the one before.
    let mut fee = 10u128.pow(18);
    let mut tip = B2;
    let mut last = None;
    for i in 0..8 {
        let t = tx(a, 0, fee, tip, i);
        assert_eq!(m.apply(offer(t, 0, Source::Chosen, 0))[0], Effect::Forward(t.tx_id));
        last = Some(t);
        fee = fee * 11 / 10;
        tip = tip * 11 / 10;
    }
    let ninth = tx(a, 0, fee, tip, 8);
    assert_eq!(
        m.apply(offer(ninth, 0, Source::Chosen, 0)),
        vec![Effect::Refuse { tx_id: ninth.tx_id, reject: Reject::new(codes::REPLACEMENT_UNDERPRICED) }]
    );
    let held = last.unwrap();
    m.apply(Event::Head(Head { inadmissible: vec![(held.tx_id, Reject::new(1))], ..head_keeping(&m, 0) }));
    assert!(m.is_empty());
    assert_eq!(m.apply(offer(ninth, 0, Source::Chosen, 0)), forwarded(&ninth));
    assert_eq!(m.versions(&a, 0).unwrap().accepted, 1);
}

/// A transaction whose next differs from the one the machine holds for its
/// namespace is reported and changes nothing; a head that leaves out a held
/// namespace is reported and keeps its next.
#[test]
fn illegal_moves_are_reported() {
    let a = ns("A", 0);
    let t = tx(a, 3, 1, 0, 0);
    let mut m = pool(v1(), B2);
    m.apply(offer(t, 3, Source::Chosen, 0));
    let u = tx(a, 4, 1, 0, 0);
    let before = m.clone();
    assert_eq!(
        m.apply(offer(u, 2, Source::Chosen, 0)),
        vec![Effect::Illegal(Illegal::NextDiffers { ns: a, held: 3, given: 2 })]
    );
    assert_eq!(m, before);
    let fx = m.apply(Event::Head(Head { nexts: vec![], ..head_keeping(&m, 0) }));
    assert_eq!(fx, vec![Effect::Illegal(Illegal::NextMissing { ns: a })]);
    assert_eq!(m.next(&a), Some(3));
    assert_eq!(m.len(), 1);
}

/// 6.5's entry judges a nonce after the lower ones the mempool holds, each
/// at its highest-ranked version. So when a new version becomes its
/// nonce's highest-ranked, or fills a gap, and the namespace holds nonces
/// above it, the machine asks the shell to re-judge those.
#[test]
fn a_new_top_version_asks_to_rejudge_above() {
    let a = ns("A", 0);
    let x = tx(a, 0, 1_000_000, B2, 1);
    let a1 = tx(a, 1, 1, 0, 0);
    let a3 = tx(a, 3, 1, 0, 0);
    let mut m = pool(v1(), B2);
    for t in [x, a1, a3] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    // Ranks below x: x stays the highest-ranked, nothing to re-judge.
    let low = tx(a, 0, 999_999, B2, 2);
    assert_eq!(m.apply(offer(low, 0, Source::Chosen, 0)), forwarded(&low));
    // Ranks above x without beating it: the reserves above change.
    let high = tx(a, 0, 1_050_000, B2, 3);
    assert_eq!(
        m.apply(offer(high, 0, Source::Chosen, 0)),
        vec![Effect::Forward(high.tx_id), Effect::Rejudge { ns: a, above: 0 }]
    );
    // Filling the gap at 2.
    let a2 = tx(a, 2, 1, 0, 0);
    assert_eq!(
        m.apply(offer(a2, 0, Source::Chosen, 0)),
        vec![Effect::Forward(a2.tx_id), Effect::Rejudge { ns: a, above: 2 }]
    );
    // The highest nonce: nothing above it.
    let a4 = tx(a, 4, 1, 0, 0);
    assert_eq!(m.apply(offer(a4, 0, Source::Chosen, 0)), forwarded(&a4));
}

/// The shell's answer to a re-judging: each listed held transaction is
/// dropped as no longer admissible, with its code, in txId order; a txId
/// the mempool does not hold is passed over.
#[test]
fn the_shells_rejudging_drops() {
    let a = ns("A", 0);
    let txs: Vec<Tx> = (1..4).map(|n| tx(a, n, 1, 0, 0)).collect();
    let mut m = pool(v1(), B2);
    m.apply(offer(tx(a, 0, 1, 0, 0), 0, Source::Chosen, 0));
    for t in &txs {
        m.apply(offer(*t, 0, Source::Chosen, 0));
    }
    let r = Reject::new(codes::FEE_UNCOVERED);
    let mut want: Vec<_> = txs[1..].iter().map(|t| t.tx_id).collect();
    want.sort();
    let fx = m.apply(Event::Inadmissible(vec![(txs[2].tx_id, r), ([9; 32], r), (txs[1].tx_id, r)]));
    assert_eq!(
        fx,
        want.iter().map(|id| Effect::Drop { tx_id: *id, why: Dropped::Inadmissible(r) }).collect::<Vec<_>>()
    );
    assert_eq!(m.len(), 2);
    m.check().unwrap();
}

/// A head that leaves out a held namespace still applies the rest: its
/// base fees, rule values, the other nexts and the drops.
#[test]
fn a_head_missing_a_namespace_applies_the_rest() {
    let (a, b) = (ns("A", 0), ns("B", 0));
    let mut m = pool(v1(), B2);
    m.apply(offer(tx(a, 3, 1, 0, 0), 3, Source::Chosen, 0));
    let b0 = tx(b, 0, 1, 0, 0);
    m.apply(offer(b0, 0, Source::Chosen, 0));
    let rules = Rules { hold_ms: 1, ..v1() };
    let fx = m.apply(Event::Head(Head { nexts: vec![(b, 1)], b1: 7, b2: 8, slot_ms: 0, rules, inadmissible: vec![] }));
    assert_eq!(
        fx,
        vec![
            Effect::Illegal(Illegal::NextMissing { ns: a }),
            Effect::Drop { tx_id: b0.tx_id, why: Dropped::NextPassed }
        ]
    );
    assert_eq!((m.b1(), m.b2(), m.rules(), m.next(&a)), (7, 8, rules, Some(3)));
}

/// When the shell's answer drops a nonce's highest-ranked version between
/// heads, the reserves above it change: a re-judging for the namespace,
/// from its lowest such nonce, after the drops. Dropping a lower-ranked
/// version, or the highest nonce, asks for none.
#[test]
fn a_dropped_first_version_asks_to_rejudge_above() {
    let a = ns("A", 0);
    let first = tx(a, 0, 1_050_000, B2, 1);
    let second = tx(a, 0, 1_000_000, B2, 2);
    let a1 = tx(a, 1, 1, 0, 0);
    let a2 = tx(a, 2, 1, 0, 0);
    let mut m = pool(v1(), B2);
    for t in [first, second, a1, a2] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let r = Reject::new(codes::FEE_UNCOVERED);
    assert_eq!(m.versions(&a, 0).unwrap().held[0].tx_id, first.tx_id);
    let fx = m.apply(Event::Inadmissible(vec![(a2.tx_id, r)]));
    assert_eq!(fx, vec![Effect::Drop { tx_id: a2.tx_id, why: Dropped::Inadmissible(r) }]);
    let fx = m.apply(Event::Inadmissible(vec![(second.tx_id, r)]));
    assert_eq!(fx, vec![Effect::Drop { tx_id: second.tx_id, why: Dropped::Inadmissible(r) }]);
    m.apply(offer(second, 0, Source::Chosen, 0));
    m.apply(offer(a2, 0, Source::Chosen, 0));
    let fx = m.apply(Event::Inadmissible(vec![(first.tx_id, r), (a1.tx_id, r)]));
    let mut drops = [first.tx_id, a1.tx_id];
    drops.sort();
    let mut want: Vec<Effect> =
        drops.iter().map(|id| Effect::Drop { tx_id: *id, why: Dropped::Inadmissible(r) }).collect();
    want.push(Effect::Rejudge { ns: a, above: 0 });
    assert_eq!(fx, want);
    m.check().unwrap();
}
