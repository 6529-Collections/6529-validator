//! Random event sequences with values across their whole ranges: nonces
//! and times near the top of u64, fees across u128, any rule values. The
//! machine never panics, and its state stays whole and within the bounds.
//! Every selection keeps 6.5's rules, and every eviction the module's:
//! a namespace's whole highest nonce, never the new transaction's, no own
//! transaction past the exemption, and namespaces that cannot be proposed
//! before those that can. No model here; each event's
//! effects are checked against the state before and after it.

mod mempool_util;

use std::collections::{BTreeMap, BTreeSet};

use chain_node::sm::mempool::{Budget, Cfg, Dropped, Effect, Event, Head, Held, Mempool, Namespace, Rules, Source, Tx};
use chain_tx::codes::Reject;
use chain_tx::hash::B32;
use mempool_util::*;
use proptest::prelude::*;

/// Any u64, with the ends and small values likely.
fn wide64() -> impl Strategy<Value = u64> {
    prop_oneof![0..64u64, (u64::MAX - 64)..=u64::MAX, any::<u64>()]
}

fn wide128() -> impl Strategy<Value = u128> {
    prop_oneof![0..64u128, (u128::MAX - 64)..=u128::MAX, any::<u128>(), (0..1u128 << 70)]
}

#[derive(Clone, Debug)]
enum Op {
    Tx {
        ns: usize,
        nonce: u64,
        max_fee: u128,
        tip: u128,
        bytes: u32,
        work: u64,
        expires: u64,
        keep_next: bool,
        next: u64,
        bad: bool,
        from: usize,
        now: u64,
        salt: u64,
    },
    Head {
        nexts: Vec<u64>,
        omit: bool,
        b1: u128,
        b2: u128,
        slot: u64,
        rules: (u16, u32, u32),
        bad: Vec<usize>,
    },
    Inadmissible {
        bad: Vec<usize>,
    },
    Tick {
        slot: u64,
    },
    Block {
        now: u64,
        slot: u64,
        items: u32,
        bytes: u64,
        ru: u64,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let tx = (
        (0..4usize, wide64(), wide128(), wide128(), prop_oneof![1..5_000u32, any::<u32>()], wide64(), wide64()),
        (prop::bool::weighted(0.8), wide64(), prop::bool::weighted(0.1), 0..3usize, wide64(), 0..3u64),
    )
        .prop_map(|((ns, nonce, max_fee, tip, bytes, work, expires), (keep_next, next, bad, from, now, salt))| {
            Op::Tx { ns, nonce, max_fee, tip, bytes, work, expires, keep_next, next, bad, from, now, salt }
        });
    // Base fees mostly small, so some transactions stay covered.
    let fee = || prop_oneof![3 => 0..1_000u128, 1 => wide128()];
    let head = (
        prop::collection::vec(wide64(), 0..5),
        prop::bool::weighted(0.1),
        (fee(), fee()),
        wide64(),
        (any::<u16>(), any::<u32>(), any::<u32>()),
        prop::collection::vec(0..32usize, 0..4),
    )
        .prop_map(|(nexts, omit, (b1, b2), slot, rules, bad)| Op::Head { nexts, omit, b1, b2, slot, rules, bad });
    let rejudged = prop::collection::vec(0..32usize, 1..4).prop_map(|bad| Op::Inadmissible { bad });
    let tick = wide64().prop_map(|slot| Op::Tick { slot });
    let block = (wide64(), wide64(), any::<u32>(), wide64(), wide64())
        .prop_map(|(now, slot, items, bytes, ru)| Op::Block { now, slot, items, bytes, ru });
    prop_oneof![6 => tx, 2 => head, 1 => rejudged, 1 => tick, 2 => block]
}

fn spaces() -> [Namespace; 4] {
    [ns("F0", 0), ns("F0", 15), ns("F1", 0), ns("F2", 3)]
}

/// The held txIds `bad` picks, each with 0x0305.
fn pick(m: &Mempool, bad: &[usize]) -> Vec<(B32, Reject)> {
    let ids: Vec<B32> = m.held().map(|h| h.tx.tx_id).collect();
    if ids.is_empty() {
        return vec![];
    }
    bad.iter().map(|i| (ids[i % ids.len()], Reject::new(0x0305))).collect()
}

/// A transaction with the nonces of the namespace close together, so
/// windows hold several: half the ops reuse a nonce near the held next.
fn event(o: &Op, m: &Mempool) -> Event {
    let spaces = spaces();
    match o {
        Op::Tx { ns, nonce, max_fee, tip, bytes, work, expires, keep_next, next, bad, from, now, salt } => {
            let n = spaces[*ns];
            let held = m.next(&n);
            let next = match held {
                Some(h) if *keep_next => h,
                _ => *next,
            };
            let nonce = if *keep_next { next.saturating_add(nonce % 6) } else { *nonce };
            let mut t = Tx {
                tx_id: [0; 32],
                ns: n,
                nonce,
                max_fee: *max_fee,
                tip_per_ru: *tip,
                bytes: *bytes,
                max_work: *work,
                expires_at: *expires,
            };
            t.tx_id = id_of(&t, *salt);
            let verdict = if *bad { Err(Reject::new(0x0305)) } else { Ok(()) };
            Event::Tx {
                tx: t,
                next,
                verdict,
                from: [Source::Chosen, Source::Inbound, Source::Own][*from],
                now_ms: *now,
            }
        }
        Op::Head { nexts, omit, b1, b2, slot, rules, bad } => {
            let mut given: Vec<(Namespace, u64)> = m
                .namespaces()
                .enumerate()
                .map(|(i, n)| (*n, nexts.get(i).copied().unwrap_or(m.next(n).unwrap())))
                .collect();
            if *omit {
                given.pop();
            }
            Event::Head(Head {
                nexts: given,
                b1: *b1,
                b2: *b2,
                slot_ms: *slot,
                rules: Rules { nonce_window: rules.0, hold_ms: rules.1, hold_random_wait_ms: rules.2 },
                inadmissible: pick(m, bad),
            })
        }
        Op::Inadmissible { bad } => Event::Inadmissible(pick(m, bad)),
        Op::Tick { slot } => Event::Tick { slot_ms: *slot },
        Op::Block { now, slot, items, bytes, ru } => {
            Event::Block { now_ms: *now, slot_ms: *slot, budget: Budget { items: *items, bytes: *bytes, ru: *ru } }
        }
    }
}

/// Every check of one event against the state before and after it.
fn audit(before: &Mempool, e: &Event, fx: &[Effect], after: &Mempool) -> Result<(), String> {
    after.check()?;
    let cfg = after.cfg();
    if after.len() > cfg.max_txs || after.bytes() > cfg.max_bytes {
        return Err("past a bound".into());
    }
    for n in after.namespaces() {
        let next = after.next(n).unwrap();
        let w = u128::from(after.rules().nonce_window);
        for h in after.held().filter(|h| h.tx.ns == *n) {
            if h.tx.nonce < next || u128::from(h.tx.nonce) >= u128::from(next) + w {
                return Err(format!("{n:?}: nonce {} outside the window from {next}", h.tx.nonce));
            }
        }
    }
    closed_first(before, e, fx, after)?;
    for f in fx {
        match f {
            Effect::Forward(id) if after.get(id).is_none() || before.get(id).is_some() => {
                return Err("a forward that is not a new held transaction".into());
            }
            Effect::Refuse { tx_id, .. } if after.get(tx_id).is_some() || before.get(tx_id).is_some() => {
                return Err("a refusal of a held transaction".into());
            }
            Effect::Drop { tx_id, .. } if after.get(tx_id).is_some() || before.get(tx_id).is_none() => {
                return Err("a drop of what was not held, or still is".into());
            }
            Effect::Drop { tx_id, why: Dropped::Evicted } => eviction(before, e, before.get(tx_id).unwrap(), after)?,
            Effect::Rejudge { ns, above } => {
                if !after.held().any(|h| h.tx.ns == *ns && h.tx.nonce > *above) {
                    return Err("a re-judging with nothing above".into());
                }
            }
            Effect::Block(ids) => {
                if before != after {
                    return Err("a block request changed the state".into());
                }
                let Event::Block { now_ms, slot_ms, budget } = e else {
                    return Err("a block without a request".into());
                };
                selection(after, ids, *now_ms, *slot_ms, *budget)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// One eviction is legal: the whole of a namespace's highest nonce, not
/// the new transaction's nonce, and no own transaction past the
/// exemption.
fn eviction(before: &Mempool, e: &Event, gone: &Held, after: &Mempool) -> Result<(), String> {
    let Event::Tx { tx, .. } = e else { return Err("an eviction without a new transaction".into()) };
    let (ns, nonce) = (gone.tx.ns, gone.tx.nonce);
    if after.versions(&ns, nonce).is_some() {
        return Err("a nonce split by eviction, or the new one's nonce evicted".into());
    }
    if after.held().any(|h| h.tx.ns == ns && h.tx.nonce > nonce) || (tx.ns == ns && tx.nonce > nonce) {
        return Err("an eviction below a nonce still held".into());
    }
    if gone.own && after.own() < after.cfg().own_exempt {
        return Err("an own transaction evicted past the exemption".into());
    }
    if before.get(&tx.tx_id).is_some() {
        return Err("an eviction for a copy".into());
    }
    Ok(())
}

/// Whether a namespace could be proposed as it is: its held nonces run
/// unbroken from its next, and none is contested.
fn open(m: &Mempool, ns: &Namespace) -> bool {
    let next = m.next(ns).unwrap();
    let nonces: BTreeSet<u64> = m.held().filter(|h| h.tx.ns == *ns).map(|h| h.tx.nonce).collect();
    let unbroken = nonces.iter().enumerate().all(|(i, n)| u128::from(*n) == u128::from(next) + i as u128);
    unbroken && nonces.iter().all(|n| !m.versions(ns, *n).unwrap().contested())
}

/// Namespaces that cannot be proposed as they are go before open ones.
/// So when an eviction took from a namespace that was open, every other
/// namespace that was not, and whose highest nonce held no own version,
/// lost that nonce in the same event.
fn closed_first(before: &Mempool, e: &Event, fx: &[Effect], after: &Mempool) -> Result<(), String> {
    let Event::Tx { tx, .. } = e else { return Ok(()) };
    let evicted: Vec<&Held> = fx
        .iter()
        .filter_map(|f| match f {
            Effect::Drop { tx_id, why: Dropped::Evicted } => before.get(tx_id),
            _ => None,
        })
        .collect();
    if !evicted.iter().any(|h| h.tx.ns != tx.ns && open(before, &h.tx.ns)) {
        return Ok(());
    }
    for ns in before.namespaces().filter(|n| **n != tx.ns && !open(before, n)) {
        let top = before.held().filter(|h| h.tx.ns == *ns).map(|h| h.tx.nonce).max().unwrap();
        let versions = &before.versions(ns, top).unwrap().held;
        if versions.iter().any(|v| before.get(&v.tx_id).unwrap().own) {
            continue;
        }
        if after.versions(ns, top).is_some() {
            return Err(format!("an open namespace evicted while {ns:?} could not be proposed and stayed"));
        }
    }
    Ok(())
}

/// 6.5's selection rules on one block's transactions.
fn selection(m: &Mempool, ids: &[B32], now: u64, slot: u64, budget: Budget) -> Result<(), String> {
    if ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err("a transaction twice".into());
    }
    let mut cursor: BTreeMap<Namespace, u64> = BTreeMap::new();
    let (mut items, mut bytes, mut ru) = (0u128, 0u128, 0u128);
    for id in ids {
        let h = m.get(id).ok_or("not held")?;
        if m.versions(&h.tx.ns, h.tx.nonce).unwrap().contested() {
            return Err("a contested nonce selected".into());
        }
        if m.eligible_at(id).is_none_or(|at| at > now) {
            return Err("a transaction still held back selected".into());
        }
        if h.tx.expires_at <= slot {
            return Err("an expired transaction selected".into());
        }
        let worst = u128::from(h.tx.bytes)
            .checked_mul(m.b1())
            .and_then(|b| u128::from(h.tx.max_work).checked_mul(m.b2()).and_then(|w| b.checked_add(w)));
        if worst.is_none_or(|w| h.tx.max_fee < w) {
            return Err("a transaction whose maxFee does not cover worst selected".into());
        }
        let want = cursor.get(&h.tx.ns).copied().unwrap_or(m.next(&h.tx.ns).unwrap());
        if h.tx.nonce != want {
            return Err(format!("nonce {} where {want} comes next", h.tx.nonce));
        }
        cursor.insert(h.tx.ns, want.wrapping_add(1));
        items += 1;
        bytes += u128::from(h.tx.bytes);
        ru += u128::from(h.tx.max_work);
    }
    if items > u128::from(budget.items) || bytes > u128::from(budget.bytes) || ru > u128::from(budget.ru) {
        return Err("past the budget".into());
    }
    Ok(())
}

fn run(cfg: Cfg, rules: Rules, ops: &[Op]) -> Result<(), TestCaseError> {
    let mut m = Mempool::new(cfg, rules, 0, 0);
    for (i, o) in ops.iter().enumerate() {
        let e = event(o, &m);
        let before = m.clone();
        let fx = m.apply(e.clone());
        if let Err(why) = audit(&before, &e, &fx, &m) {
            return Err(TestCaseError::fail(format!("event {i}: {e:?}: {why}")));
        }
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(500))]

    /// Tight bounds: eviction on nearly every offer.
    #[test]
    fn random_events_under_tight_bounds(ops in prop::collection::vec(op(), 1..120)) {
        let cfg = Cfg { max_txs: 5, max_bytes: 12_000, own_exempt: 2, ..cfg() };
        run(cfg, Rules { nonce_window: 16, hold_ms: 1_000, hold_random_wait_ms: 1_000 }, &ops)?;
    }

    /// Rule version 1's values and the default bounds.
    #[test]
    fn random_events_at_rule_version_1(ops in prop::collection::vec(op(), 1..120)) {
        run(cfg(), v1(), &ops)?;
    }
}
