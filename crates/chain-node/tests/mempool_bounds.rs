//! The mempool machine's bounds and eviction. P61 sets no mempool bounds,
//! so these cases are written from the module doc's rule.

mod mempool_util;

use chain_node::sm::mempool::{
    payable_tip, Cfg, Dropped, Effect, Event, Head, Mempool, Rules, Source, Tx, MAX_BYTES, MAX_TXS, OWN_EXEMPT,
};
use chain_tx::codes::{self, Reject};
use mempool_util::*;

/// No random wait, so hold starts order eligible times directly.
fn no_wait() -> Rules {
    Rules { hold_random_wait_ms: 0, ..v1() }
}

/// Base fees of 0, so each transaction's payable tip is its `tipPerRU`.
fn bounded(max_txs: usize, max_bytes: u64) -> Mempool {
    Mempool::new(Cfg { max_txs, max_bytes, ..cfg() }, no_wait(), 0, 0)
}

fn full(t: &Tx) -> Vec<Effect> {
    vec![Effect::Refuse { tx_id: t.tx_id, reject: Reject::new(codes::PENDING_CAP) }]
}

fn evicts(t: &Tx, gone: &[Tx]) -> Vec<Effect> {
    let mut fx = vec![Effect::Forward(t.tx_id)];
    fx.extend(gone.iter().map(|g| Effect::Drop { tx_id: g.tx_id, why: Dropped::Evicted }));
    fx
}

/// Sized as `bytes`, with `tip`.
fn sized(name: &str, nonce: u64, tip: u128, bytes: u32) -> Tx {
    let mut t = Tx { bytes, ..tx(ns(name, 0), nonce, FUNDED, tip, 0) };
    t.tx_id = id_of(&t, 0);
    t
}

/// The count bound: a higher-ranked transaction evicts the lowest-ranked
/// one; a lower-ranked one is refused (0x0382) and changes nothing.
#[test]
fn the_count_bound() {
    let mut m = bounded(3, u64::MAX);
    let held: Vec<Tx> = (1..=3).map(|i| sized(&format!("H{i}"), 0, i, 300)).collect();
    for t in &held {
        m.apply(offer(*t, 0, Source::Chosen, 0));
    }
    let low = sized("L", 0, 0, 300);
    let before = m.clone();
    assert_eq!(m.apply(offer(low, 0, Source::Chosen, 0)), full(&low));
    assert_eq!(m, before);
    let high = sized("X", 0, 5, 300);
    assert_eq!(m.apply(offer(high, 0, Source::Chosen, 0)), evicts(&high, &held[..1]));
    assert_eq!(m.len(), 3);
    m.check().unwrap();
}

/// Ties in tip: the latest eligible time goes first, one with no hold
/// start before any with one, then the highest txId.
#[test]
fn eviction_order_after_the_tip() {
    let mut m = bounded(3, u64::MAX);
    let early = sized("E", 0, 1, 300);
    let late = sized("L", 0, 1, 300);
    let none = sized("N", 0, 1, 300);
    m.apply(offer(early, 0, Source::Chosen, 100));
    m.apply(offer(late, 0, Source::Chosen, 200));
    m.apply(offer(none, 0, Source::Inbound, 50));
    let x = sized("X", 0, 2, 300);
    assert_eq!(m.apply(offer(x, 0, Source::Chosen, 0)), evicts(&x, &[none]));
    let y = sized("Y", 0, 2, 300);
    assert_eq!(m.apply(offer(y, 0, Source::Chosen, 0)), evicts(&y, &[late]));
    // Equal clocks: the highest txId first.
    let mut m = bounded(2, u64::MAX);
    let (a, b) = (sized("A", 0, 1, 300), sized("B", 0, 1, 300));
    m.apply(offer(a, 0, Source::Chosen, 100));
    m.apply(offer(b, 0, Source::Chosen, 100));
    let z = sized("Z", 0, 2, 300);
    let higher = if a.tx_id > b.tx_id { a } else { b };
    assert_eq!(m.apply(offer(z, 0, Source::Chosen, 0)), evicts(&z, &[higher]));
}

/// Never a lower nonce the namespace's higher ones depend on: A's nonce 0
/// ranks lowest of all but stays while nonce 1 is held.
#[test]
fn never_a_nonce_higher_ones_depend_on() {
    let mut m = bounded(3, u64::MAX);
    let a0 = sized("A", 0, 1, 300);
    let a1 = sized("A", 1, 100, 300);
    let b0 = sized("B", 0, 50, 300);
    for t in [a0, a1, b0] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let c = sized("C", 0, 60, 300);
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &[b0]));
    // Now the evictable ones are A's nonce 1 (tip 100) and C (60): a new
    // one at 55 ranks lowest and is refused.
    let d = sized("D", 0, 55, 300);
    assert_eq!(m.apply(offer(d, 0, Source::Chosen, 0)), full(&d));
    m.check().unwrap();
}

/// A new transaction above its namespace's highest nonce makes that nonce
/// one the new one depends on: the plan counts the namespace as it would
/// be.
#[test]
fn the_plan_sees_the_new_transactions_namespace() {
    let mut m = bounded(2, u64::MAX);
    let a0 = sized("A", 0, 1, 300);
    let b0 = sized("B", 0, 10, 300);
    m.apply(offer(a0, 0, Source::Chosen, 0));
    m.apply(offer(b0, 0, Source::Chosen, 0));
    let a1 = sized("A", 1, 20, 300);
    assert_eq!(m.apply(offer(a1, 0, Source::Chosen, 0)), evicts(&a1, &[b0]));
    m.check().unwrap();
}

/// The byte bound may need several evictions; once a namespace's highest
/// nonce is gone, the nonce below it may go too.
#[test]
fn the_byte_bound_and_a_namespace_emptied_from_the_top() {
    let mut m = bounded(100, 900);
    let a0 = sized("A", 0, 2, 300);
    let a1 = sized("A", 1, 1, 300);
    let b0 = sized("B", 0, 50, 300);
    for t in [a0, a1, b0] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let c = sized("C", 0, 40, 600);
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &[a1, a0]));
    assert_eq!(m.bytes(), 900);
    assert_eq!(m.namespaces().count(), 2);
    m.check().unwrap();
}

/// The plan is made before anything changes: a transaction that would be
/// evicted itself before the bounds hold is refused, and the lower-ranked
/// one it would have pushed out stays.
#[test]
fn the_plan_comes_first() {
    let mut m = bounded(100, 1_000);
    let low = sized("L", 0, 1, 400);
    let high = sized("H", 0, 5, 400);
    m.apply(offer(low, 0, Source::Chosen, 0));
    m.apply(offer(high, 0, Source::Chosen, 0));
    let big = sized("B", 0, 3, 900);
    let before = m.clone();
    assert_eq!(m.apply(offer(big, 0, Source::Chosen, 0)), full(&big));
    assert_eq!(m, before);
    // One too large for the bound alone.
    let huge = sized("U", 0, 1_000, 1_001);
    assert_eq!(m.apply(offer(huge, 0, Source::Own, 0)), full(&huge));
}

/// The holder's own transactions are not evicted while the mempool holds
/// 16 or fewer, nor any nonce below an own version of the namespace's
/// highest nonce.
#[test]
fn the_own_holders_stay() {
    let mut m = bounded(3, u64::MAX);
    let a0 = sized("A", 0, 1, 300);
    let a1 = sized("A", 1, 1, 300);
    let b0 = sized("B", 0, 1, 300);
    m.apply(offer(a0, 0, Source::Chosen, 0));
    m.apply(offer(a1, 0, Source::Own, 0));
    m.apply(offer(b0, 0, Source::Own, 0));
    let x = sized("X", 0, 1_000, 300);
    assert_eq!(m.apply(offer(x, 0, Source::Chosen, 0)), full(&x), "nothing may go");
    let own = sized("O", 0, 1_000, 300);
    assert_eq!(m.apply(offer(own, 0, Source::Own, 0)), full(&own), "not even for the holder's own");
    // A copy from the holder makes a held transaction its own.
    let mut m = bounded(2, u64::MAX);
    let (c, d) = (sized("C", 0, 1, 300), sized("D", 0, 2, 300));
    m.apply(offer(c, 0, Source::Chosen, 0));
    m.apply(offer(d, 0, Source::Chosen, 0));
    m.apply(offer(c, 0, Source::Own, 0));
    let e = sized("E", 0, 5, 300);
    assert_eq!(m.apply(offer(e, 0, Source::Chosen, 0)), evicts(&e, &[d]));
    m.check().unwrap();
}

/// A copy that starts a hold moves the transaction's place in the order.
#[test]
fn a_hold_start_moves_the_eviction_order() {
    let mut m = bounded(2, u64::MAX);
    let x = sized("X", 0, 1, 300);
    let y = sized("Y", 0, 1, 300);
    m.apply(offer(x, 0, Source::Inbound, 0));
    m.apply(offer(y, 0, Source::Chosen, 100));
    m.apply(offer(x, 0, Source::Chosen, 50));
    m.check().unwrap();
    let z = sized("Z", 0, 2, 300);
    assert_eq!(m.apply(offer(z, 0, Source::Chosen, 0)), evicts(&z, &[y]), "x now starts earlier");
}

/// A replacement frees its versions' room before any eviction.
#[test]
fn a_replacement_needs_no_eviction() {
    let mut m = bounded(2, u64::MAX);
    let a = ns("A", 0);
    let x = Tx { tip_per_ru: B2, ..tx(a, 0, 1_000_000, B2, 1) };
    let b0 = sized("B", 0, 0, 300);
    m.apply(offer(x, 0, Source::Chosen, 0));
    m.apply(offer(b0, 0, Source::Chosen, 0));
    let y = tx(a, 0, 1_100_000, B2 + B2 / 10, 2);
    assert_eq!(
        m.apply(offer(y, 0, Source::Chosen, 0)),
        vec![Effect::Forward(y.tx_id), Effect::Drop { tx_id: x.tx_id, why: Dropped::Replaced }]
    );
}

/// The default bounds: 8,192 transactions.
#[test]
fn the_default_bounds() {
    assert_eq!((cfg().max_txs, cfg().max_bytes, cfg().own_exempt), (MAX_TXS, MAX_BYTES, OWN_EXEMPT));
    assert_eq!((MAX_TXS, MAX_BYTES, OWN_EXEMPT), (8_192, 32 * 1024 * 1024, 16));
    let mut m = pool(no_wait(), 0);
    for i in 0..MAX_TXS as u64 {
        let mut t = Tx { bytes: 342, ..tx(ns_n(i), 0, FUNDED, 10, 0) };
        t.tx_id = id_of(&t, 0);
        assert_eq!(m.apply(offer(t, 0, Source::Chosen, 0)).len(), 1);
    }
    let low = sized("low", 0, 9, 342);
    assert_eq!(m.apply(offer(low, 0, Source::Chosen, 0)), full(&low));
    let high = sized("high", 0, 11, 342);
    let fx = m.apply(offer(high, 0, Source::Chosen, 0));
    assert!(matches!(fx.as_slice(), [Effect::Forward(_), Effect::Drop { why: Dropped::Evicted, .. }]));
    assert_eq!(m.len(), MAX_TXS);
    m.check().unwrap();
    // A tick that drops everything leaves the index empty.
    m.apply(Event::Tick { slot_ms: u64::MAX });
    assert!(m.is_empty());
    m.check().unwrap();
}

/// A contested nonce goes whole, every version at once, and before any
/// namespace without one: it can never be proposed as it is.
#[test]
fn a_contested_nonce_goes_whole_and_first() {
    let mut m = bounded(3, u64::MAX);
    let a = ns("A", 0);
    let x = tx(a, 0, FUNDED, 1_000, 1);
    let y = tx(a, 0, FUNDED, 1_000, 2);
    let b0 = sized("B", 0, 5, 342);
    for t in [x, y, b0] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    assert!(m.versions(&a, 0).unwrap().contested());
    let c = sized("C", 0, 10, 342);
    let held: Vec<Tx> =
        m.versions(&a, 0).unwrap().held.iter().map(|v| if v.tx_id == x.tx_id { x } else { y }).collect();
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &held));
    assert_eq!(m.versions(&a, 0), None);
    assert!(m.get(&b0.tx_id).is_some(), "the lower tip stays: it can be proposed");
    m.check().unwrap();
}

/// A namespace whose lower nonce is contested goes first too, from its
/// top nonce down: nothing above the contest can be proposed.
#[test]
fn a_namespace_held_back_by_a_contest_goes_first() {
    let mut m = bounded(4, u64::MAX);
    let a = ns("A", 0);
    let x = tx(a, 0, FUNDED, 1_000, 1);
    let y = tx(a, 0, FUNDED, 1_000, 2);
    let a1 = sized("A", 1, 5_000, 342);
    let b0 = sized("B", 0, 1, 342);
    for t in [x, y, a1, b0] {
        m.apply(offer(t, 0, Source::Chosen, 0));
    }
    let c = sized("C", 0, 50, 342);
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &[a1]));
    m.check().unwrap();
}

/// A version that beats nothing cannot push its rival out of the mempool:
/// the plan would take a version of its own nonce, so it is refused and
/// the rival stays alone.
#[test]
fn a_rival_version_cannot_evict_its_own_nonce() {
    let mut m = bounded(2, u64::MAX);
    let a = ns("A", 0);
    let x = tx(a, 0, FUNDED, 1, 1);
    let b0 = sized("B", 0, 100, 342);
    m.apply(offer(x, 0, Source::Chosen, 100));
    m.apply(offer(b0, 0, Source::Chosen, 0));
    // Equal fields: it contests x and beats nothing, and ranks above x by
    // its earlier hold start.
    let y = tx(a, 0, FUNDED, 1, 2);
    let before = m.clone();
    assert_eq!(m.apply(offer(y, 0, Source::Chosen, 0)), full(&y));
    assert_eq!(m, before);
}

/// The exemption has a bound: past 16 own transactions (here 2), the
/// holder's own go by rank like any other, but never below the bound.
#[test]
fn the_own_exemption_is_bounded() {
    let mut m = Mempool::new(Cfg { max_txs: 3, max_bytes: u64::MAX, own_exempt: 2, ..cfg() }, no_wait(), 0, 0);
    let own: Vec<Tx> = (1..=3).map(|i| sized(&format!("O{i}"), 0, i, 342)).collect();
    for t in &own {
        m.apply(offer(*t, 0, Source::Own, 0));
    }
    let p = sized("P", 0, 10, 342);
    assert_eq!(m.apply(offer(p, 0, Source::Chosen, 0)), evicts(&p, &own[..1]));
    assert_eq!(m.own(), 2);
    let q = sized("Q", 0, 0, 342);
    assert_eq!(m.apply(offer(q, 0, Source::Chosen, 0)), full(&q), "two own are left: none may go");
    let r = sized("R", 0, 20, 342);
    assert_eq!(m.apply(offer(r, 0, Source::Chosen, 0)), evicts(&r, &[p]));
    assert_eq!(m.own(), 2);
    m.check().unwrap();
}

/// Eviction ranks by the payable tip at the head's base fees, and a head
/// that changes them re-ranks every transaction.
#[test]
fn eviction_ranks_by_the_payable_tip() {
    let (b1, b2) = (1_000, 10);
    let worst = 342 * 1_000 + 143_200 * 10;
    let mut m = Mempool::new(Cfg { max_txs: 2, ..cfg() }, no_wait(), b1, b2);
    let rich = tx(ns("R", 0), 0, worst, u128::MAX, 0);
    let modest = tx(ns("M", 0), 0, worst + 5 * 143_200, 5, 0);
    m.apply(offer(rich, 0, Source::Chosen, 0));
    m.apply(offer(modest, 0, Source::Chosen, 0));
    let next = tx(ns("N", 0), 0, worst + 143_200, 1, 0);
    assert_eq!(m.apply(offer(next, 0, Source::Chosen, 0)), evicts(&next, &[rich]));
    // At a higher RU base fee modest pays 4 and next pays nothing.
    m.apply(Event::Head(Head { b2: 11, ..head_keeping(&m, 0) }));
    m.check().unwrap();
    assert_eq!((payable_tip(&modest, b1, 11), payable_tip(&next, b1, 11)), (4, 0));
    let last = tx(ns("L", 0), 0, FUNDED, 1, 0);
    assert_eq!(m.apply(offer(last, 0, Source::Chosen, 0)), evicts(&last, &[next]));
}

/// A namespace whose held nonces do not run unbroken from its next can
/// never be proposed as it is, so it goes before the others, whatever it
/// tips: here one missing its next, then one with a hole.
#[test]
fn a_namespace_with_a_gap_goes_first() {
    let mut m = bounded(3, u64::MAX);
    let g = ns("G", 0);
    let g1 = tx(g, 1, FUNDED, 1_000, 0);
    let g2 = tx(g, 2, FUNDED, 1_000, 0);
    let honest = sized("H", 0, 5, 342);
    m.apply(offer(g1, 0, Source::Chosen, 0));
    m.apply(offer(g2, 0, Source::Chosen, 0));
    m.apply(offer(honest, 0, Source::Chosen, 0));
    let c = sized("C", 0, 10, 342);
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &[g2]));
    let d = sized("D", 0, 10, 342);
    assert_eq!(m.apply(offer(d, 0, Source::Chosen, 0)), evicts(&d, &[g1]));
    assert!(m.get(&honest.tx_id).is_some());
    // A hole: 0 and 2 held, 1 missing.
    let mut m = bounded(3, u64::MAX);
    let h0 = tx(g, 0, FUNDED, 1_000, 0);
    m.apply(offer(h0, 0, Source::Chosen, 0));
    m.apply(offer(g2, 0, Source::Chosen, 0));
    m.apply(offer(honest, 0, Source::Chosen, 0));
    assert_eq!(m.apply(offer(c, 0, Source::Chosen, 0)), evicts(&c, &[g2]));
    // Now 0 alone runs from next: an ordinary namespace again.
    assert_eq!(m.apply(offer(d, 0, Source::Chosen, 0)), evicts(&d, &[honest]));
    m.check().unwrap();
}
