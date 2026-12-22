//! The mempool machine's hold and wait, and its selection (CHAIN-SPEC 6.5).
//! 6.6 has no vectors for either: each validator keeps its hold and wait
//! to itself. So each case is written from the text.

mod mempool_util;

use chain_node::sm::mempool::{payable_tip, wait_ms, Budget, Effect, Event, Head, Mempool, Rules, Source, Tx};
use chain_tx::hash::{keccak256, B32};
use mempool_util::*;

/// No transaction.
const NONE: Vec<B32> = Vec::new();

/// Room for everything.
const ALL: Budget = Budget { items: u32::MAX, bytes: u64::MAX, ru: u64::MAX };

/// No random wait, so eligible times are hold starts plus `holdMs`.
fn no_wait() -> Rules {
    Rules { hold_random_wait_ms: 0, ..v1() }
}

/// 6.5: the wait is uniform over 0 to `holdRandomWaitMs`, from a keyed hash
/// of the txId under the validator's secret: keccak256 of the secret and the
/// txId, reduced to the range.
#[test]
fn the_wait_is_a_keyed_hash() {
    let ids: Vec<B32> = (0..2_000u32).map(|i| keccak256(&i.to_be_bytes())).collect();
    for max in [0, 1, 7, 20_000, u32::MAX - 1, u32::MAX] {
        for id in &ids[..200] {
            let w = wait_ms(&SECRET, id, max);
            assert_eq!(w, wait_by_halves(&SECRET, id, max), "max {max}");
            assert!(w <= max);
        }
    }
    // Spread over the whole range, both ends included.
    let waits: Vec<u32> = ids.iter().map(|id| wait_ms(&SECRET, id, 20_000)).collect();
    assert!(*waits.iter().min().unwrap() < 100 && *waits.iter().max().unwrap() > 19_900);
    let mean = waits.iter().map(|w| u64::from(*w)).sum::<u64>() / waits.len() as u64;
    assert!((9_000..11_000).contains(&mean), "mean {mean}");
    // Another secret, other waits.
    let other: Vec<u32> = ids.iter().map(|id| wait_ms(&[8; 32], id, 20_000)).collect();
    assert!(waits.iter().zip(&other).filter(|(a, b)| a != b).count() > 1_900);
    assert_eq!(wait_ms(&SECRET, &ids[0], 0), 0);
}

/// 6.5's hold and wait: a transaction first copied from a chosen peer at
/// t may be proposed from t + holdMs + its wait, and not a millisecond
/// before.
#[test]
fn the_hold_and_wait_from_a_chosen_peer() {
    let t = tx(ns("A", 0), 0, FUNDED, 1, 0);
    let mut m = pool(v1(), 0);
    m.apply(offer(t, 0, Source::Chosen, 1_000));
    let w = wait_ms(&SECRET, &t.tx_id, 20_000);
    assert_eq!(m.get(&t.tx_id).unwrap().wait_ms, w);
    let at = 1_000 + 20_000 + u64::from(w);
    assert_eq!(m.eligible_at(&t.tx_id), Some(at));
    assert_eq!(m.select(at - 1, 0, ALL), NONE);
    assert_eq!(m.select(at, 0, ALL), vec![t.tx_id]);
    assert_eq!(m.apply(Event::Block { now_ms: at, slot_ms: 0, budget: ALL }), vec![Effect::Block(vec![t.tx_id])]);
}

/// 6.5: a transaction that has come only from inbound peers starts no
/// clock and is never proposed; a later copy from a chosen peer starts it.
#[test]
fn inbound_peers_start_no_clock() {
    let t = tx(ns("A", 0), 0, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(t, 0, Source::Inbound, 0));
    assert_eq!(m.eligible_at(&t.tx_id), None);
    assert_eq!(m.select(u64::MAX, 0, ALL), NONE);
    m.apply(offer(t, 0, Source::Chosen, 50_000));
    assert_eq!(m.select(69_999, 0, ALL), NONE);
    assert_eq!(m.select(70_000, 0, ALL), vec![t.tx_id]);
}

/// 6.5: the holder's own transaction counts from when the validator sends
/// it.
#[test]
fn the_own_holders_counts_from_the_send() {
    let t = tx(ns("A", 0), 0, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(t, 0, Source::Own, 5_000));
    assert_eq!(m.select(24_999, 0, ALL), NONE);
    assert_eq!(m.select(25_000, 0, ALL), vec![t.tx_id]);
}

/// The hold reads the `holdMs` in force, from the latest head.
#[test]
fn the_hold_follows_the_rule_value() {
    let t = tx(ns("A", 0), 0, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(t, 0, Source::Chosen, 0));
    assert_eq!(m.select(10_000, 0, ALL), NONE);
    m.apply(Event::Head(Head { rules: Rules { hold_ms: 10_000, ..no_wait() }, ..head_keeping(&m, 0) }));
    assert_eq!(m.select(10_000, 0, ALL), vec![t.tx_id]);
}

/// Across namespaces: the highest `tipPerRU` first, then the earliest
/// eligible time, then the lowest txId.
#[test]
fn the_order_across_namespaces() {
    let mut m = pool(no_wait(), 0);
    let by_tip: Vec<Tx> =
        [5, 9, 7].iter().enumerate().map(|(i, tip)| tx(ns(&format!("T{i}"), 0), 0, FUNDED, *tip, 0)).collect();
    for t in &by_tip {
        m.apply(offer(*t, 0, Source::Chosen, 0));
    }
    // Tip 3, two eligible later than the third.
    let late: Vec<Tx> = (0..2).map(|i| tx(ns(&format!("L{i}"), 0), 0, FUNDED, 3, 0)).collect();
    let early = tx(ns("E", 0), 0, FUNDED, 3, 0);
    m.apply(offer(early, 0, Source::Chosen, 100));
    for t in &late {
        m.apply(offer(*t, 0, Source::Chosen, 200));
    }
    let mut ties = [late[0].tx_id, late[1].tx_id];
    ties.sort();
    let want = vec![by_tip[1].tx_id, by_tip[2].tx_id, by_tip[0].tx_id, early.tx_id, ties[0], ties[1]];
    assert_eq!(m.select(1_000_000, 0, ALL), want);
}

/// 6.5's selection: a namespace goes lowest nonce first, so a high tip on
/// a higher nonce waits for the lower one.
#[test]
fn lowest_nonce_first() {
    let (a, b) = (ns("A", 0), ns("B", 0));
    let a0 = tx(a, 0, FUNDED, 1, 0);
    let a1 = tx(a, 1, FUNDED, 100, 0);
    let b0 = tx(b, 0, FUNDED, 50, 0);
    let mut m = pool(no_wait(), 0);
    for t in [a1, b0, a0] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    assert_eq!(m.select(20_000, 0, ALL), vec![b0.tx_id, a0.tx_id, a1.tx_id]);
}

/// A gap, or a lower nonce still held back, holds back the namespace's
/// higher nonces (6.5: a nonce only after every lower pending one).
#[test]
fn a_gap_or_a_held_back_nonce_holds_the_namespace() {
    let a = ns("A", 0);
    let a1 = tx(a, 1, FUNDED, 1, 0);
    let a2 = tx(a, 2, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(a1, 0, Source::Chosen, 0));
    m.apply(offer(a2, 0, Source::Chosen, 0));
    assert_eq!(m.select(1_000_000, 0, ALL), NONE, "next is 0 and 0 is missing");
    let a0 = tx(a, 0, FUNDED, 1, 0);
    m.apply(offer(a0, 0, Source::Chosen, 500_000));
    assert_eq!(m.select(519_999, 0, ALL), NONE, "0 still held back");
    assert_eq!(m.select(520_000, 0, ALL), vec![a0.tx_id, a1.tx_id, a2.tx_id]);
    // Inbound-only at nonce 1: nothing past 0.
    let b = ns("B", 0);
    let b0 = tx(b, 0, FUNDED, 0, 0);
    let b1 = tx(b, 1, FUNDED, 0, 0);
    let b2 = tx(b, 2, FUNDED, 0, 0);
    m.apply(offer(b0, 0, Source::Chosen, 0));
    m.apply(offer(b1, 0, Source::Inbound, 0));
    m.apply(offer(b2, 0, Source::Chosen, 0));
    let got = m.select(1_000_000, 0, ALL);
    assert_eq!(got[3..], [b0.tx_id]);
}

/// 6.5's contested nonce: proposed never, and the namespace's higher nonces
/// wait; a version that beats every held one settles it.
#[test]
fn contested_nonces_are_never_proposed() {
    let (a, b) = (ns("A", 0), ns("B", 0));
    let x = tx(a, 0, 1_000_000, B2, 1);
    let y = tx(a, 0, 1_000_000, B2, 2);
    let a1 = tx(a, 1, FUNDED, B2, 0);
    let b0 = tx(b, 0, FUNDED, 0, 0);
    let b1 = tx(b, 1, 1_000_000, B2, 1);
    let b1y = tx(b, 1, 1_000_000, B2, 2);
    let mut m = pool(no_wait(), 0);
    for t in [x, y, a1, b0, b1, b1y] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    assert_eq!(m.select(20_000, 0, ALL), vec![b0.tx_id], "A's nonce 0 and B's nonce 1 are contested");
    let z = tx(a, 0, 1_100_000, B2 + B2 / 10, 3);
    m.apply(offer(z, 0, Source::Chosen, 100_000));
    assert_eq!(m.select(120_000, 0, ALL), vec![z.tx_id, a1.tx_id, b0.tx_id]);
}

/// A transaction that has expired at the block's slot is not taken, and
/// holds back its namespace's higher nonces (1.5 step 7: `tau <
/// expiresAt`).
#[test]
fn expired_at_the_slot_is_not_taken() {
    let a = ns("A", 0);
    let a0 = Tx { expires_at: 60_000, ..tx(a, 0, FUNDED, 1, 0) };
    let a1 = tx(a, 1, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(a0, 0, Source::Chosen, 0));
    m.apply(offer(a1, 0, Source::Chosen, 0));
    assert_eq!(m.select(20_000, 59_999, ALL), vec![a0.tx_id, a1.tx_id]);
    assert_eq!(m.select(20_000, 60_000, ALL), NONE);
}

/// The budgets: items, bytes (each transaction's size) and RU (each one's
/// `maxWork`). One that does not fit is passed over with its namespace's
/// higher nonces, and the rest go on.
#[test]
fn the_budgets() {
    let (a, b, c) = (ns("A", 0), ns("B", 0), ns("C", 0));
    let big = Tx { bytes: 4_000, max_work: 1_000, ..tx(a, 0, FUNDED, 30, 0) };
    let after_big = Tx { bytes: 100, max_work: 1_000, ..tx(a, 1, FUNDED, 30, 0) };
    let heavy = Tx { bytes: 100, max_work: 50_000, ..tx(b, 0, FUNDED, 20, 0) };
    let small = Tx { bytes: 100, max_work: 1_000, ..tx(c, 0, FUNDED, 10, 0) };
    let small1 = Tx { bytes: 100, max_work: 1_000, ..tx(c, 1, FUNDED, 10, 0) };
    let mut m = pool(no_wait(), 0);
    for t in [big, after_big, heavy, small, small1] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let at = 20_000;
    let ids = |v: &[Tx]| v.iter().map(|t| t.tx_id).collect::<Vec<_>>();
    assert_eq!(m.select(at, 0, ALL), ids(&[big, after_big, heavy, small, small1]));
    let room = Budget { items: 10, bytes: 3_999, ru: 10_000_000 };
    assert_eq!(m.select(at, 0, room), ids(&[heavy, small, small1]), "too big, and 1 needs it");
    let room = Budget { items: 10, bytes: 4_300, ru: 10_000 };
    assert_eq!(m.select(at, 0, room), ids(&[big, after_big, small, small1]), "heavy's maxWork passes the RU");
    let room = Budget { items: 2, bytes: u64::MAX, ru: u64::MAX };
    assert_eq!(m.select(at, 0, room), ids(&[big, after_big]));
    let exact = Budget { items: 5, bytes: 4_400, ru: 54_000 };
    assert_eq!(m.select(at, 0, exact).len(), 5, "budgets are inclusive");
    assert_eq!(m.select(at, 0, Budget::default()), NONE);
}

/// A block request changes nothing.
#[test]
fn a_block_request_changes_nothing() {
    let mut m = pool(v1(), 0);
    for i in 0..5 {
        m.apply(offer(tx(ns("A", 0), i, FUNDED, 1, 0), 0, Source::Chosen, 0));
    }
    let before = m.clone();
    let fx = m.apply(Event::Block { now_ms: 1_000_000, slot_ms: 0, budget: ALL });
    assert!(matches!(fx.as_slice(), [Effect::Block(v)] if v.len() == 5));
    assert_eq!(m, before);
}

/// The budget sums are exact: two transactions whose `maxWork` together
/// pass u64 never both fit, even in the largest RU budget.
#[test]
fn the_budget_sums_are_exact() {
    let half = u64::MAX / 2 + 1;
    let a = Tx { max_work: half, ..tx(ns("A", 0), 0, FUNDED, 2, 0) };
    let b = Tx { max_work: half, ..tx(ns("B", 0), 0, FUNDED, 1, 0) };
    let mut m = pool(no_wait(), 0);
    m.apply(offer(a, 0, Source::Chosen, 0));
    m.apply(offer(b, 0, Source::Chosen, 0));
    assert_eq!(m.select(20_000, 0, ALL), vec![a.tx_id]);
}

/// Selection ranks by the tip a transaction can pay at the head's base
/// fees: `tipPerRU` capped by what `maxFee` leaves over `worst`, per RU of
/// `maxWork` (6.3). A huge tip that `maxFee` cannot pay ranks by what it
/// can.
#[test]
fn the_order_is_by_the_payable_tip() {
    let (b1, b2) = (1_000, 10);
    let worst = 342 * 1_000 + 143_200 * 10;
    let rich = tx(ns("R", 0), 0, worst, u128::MAX, 0);
    let modest = tx(ns("M", 0), 0, worst + 5 * 143_200, 5, 0);
    let capped = tx(ns("C", 0), 0, worst + 3 * 143_200 + 1, 100, 0);
    assert_eq!([payable_tip(&rich, b1, b2), payable_tip(&modest, b1, b2), payable_tip(&capped, b1, b2)], [0, 5, 3]);
    let mut m = Mempool::new(cfg(), no_wait(), b1, b2);
    for t in [rich, modest, capped] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    assert_eq!(m.select(20_000, 0, ALL), vec![modest.tx_id, capped.tx_id, rich.tx_id]);
    // No tip without maxWork, and none when worst passes u128.
    assert_eq!(payable_tip(&Tx { max_work: 0, ..modest }, b1, b2), 0);
    assert_eq!(payable_tip(&Tx { max_fee: u128::MAX, ..modest }, u128::MAX, 1), 0);
}

/// One whose `maxFee` no longer covers `worst` at the head's base fees is
/// not taken (6.3's check 2), and holds back its namespace's higher
/// nonces.
#[test]
fn uncovered_is_not_taken() {
    let a = ns("A", 0);
    let a0 = tx(a, 0, 1_432_000, 1, 0);
    let a1 = tx(a, 1, FUNDED, 1, 0);
    let mut m = pool(no_wait(), 0);
    m.apply(offer(a0, 0, Source::Chosen, 0));
    m.apply(offer(a1, 0, Source::Chosen, 0));
    m.apply(Event::Head(Head { b2: 10, ..head_keeping(&m, 0) }));
    assert_eq!(m.select(20_000, 0, ALL), vec![a0.tx_id, a1.tx_id], "worst is 1,432,000 exactly");
    m.apply(Event::Head(Head { b1: 1, ..head_keeping(&m, 0) }));
    assert_eq!(m.select(20_000, 0, ALL), NONE);
}
