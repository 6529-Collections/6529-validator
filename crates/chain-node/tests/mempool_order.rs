//! 6.5's "Order": validators that received the same versions of one
//! nonce, eight or fewer, hold the same set whatever order they came in:
//! the unbeaten versions that rank highest. One case differs. When a
//! version beats two held ones after the validator dropped another for its
//! rank, the dropped one does not come back. Each set below goes through the machine
//! in every order of its versions.

mod mempool_util;

use chain_node::sm::mempool::{Dropped, Effect, Source, Tx};
use chain_tx::hash::{keccak256, B32};
use chain_tx::mempool::{held_set, Version};
use mempool_util::*;

const E15: u128 = 1_000_000_000_000_000;
const E12: u128 = 1_000_000_000_000;

fn version(t: &Tx) -> Version {
    Version { tx_id: t.tx_id, max_fee: t.max_fee, tip_per_ru: t.tip_per_ru }
}

/// 6.5's text applied in order, written apart from chain-tx's
/// `NonceVersions`. A version a held one beats is refused, and so is one
/// that ranks below four held ones it does not beat. Any other is held.
/// The held ones it beats are dropped, and so is the lowest when five
/// would be held. Nothing dropped comes back.
fn predicted(order: &[Version], b2: u128) -> Vec<B32> {
    let mut held: Vec<Version> = Vec::new();
    for v in order {
        if held.iter().any(|h| h.beats(v, b2)) {
            continue;
        }
        let mut next: Vec<Version> = held.iter().filter(|h| !v.beats(h, b2)).copied().collect();
        next.push(*v);
        next.sort_by(Version::rank);
        next.truncate(4);
        if next.contains(v) {
            held = next;
        }
    }
    held.iter().map(|v| v.tx_id).collect()
}

/// Every order of `all` (Heap's algorithm), through a fresh mempool each:
/// the held set is the one 6.5's text predicts for that order, and
/// chain-tx's `held_set` unless the order hit the one case 6.5 names. Its
/// versions are unbeaten either way. Returns the orders run and how many
/// hit that case.
fn every_order(all: &[Tx], b2: u128) -> (usize, usize) {
    let a = all[0].ns;
    let versions: Vec<Version> = all.iter().map(version).collect();
    let want: Vec<B32> = held_set(&versions, b2).iter().map(|v| v.tx_id).collect();
    let (mut orders, mut odd) = (0, 0);
    let mut run = |idx: &[usize]| {
        let mut m = pool(v1(), b2);
        let (mut dropped_for_rank, mut case) = (false, false);
        for &k in idx {
            let fx = m.apply(offer(all[k], 0, Source::Chosen, 0));
            let new = version(&all[k]);
            let gone: Vec<Version> = fx
                .iter()
                .filter_map(|f| match f {
                    Effect::Drop { tx_id, why: Dropped::Replaced } => {
                        versions.iter().find(|v| v.tx_id == *tx_id).copied()
                    }
                    _ => None,
                })
                .collect();
            let beaten = gone.iter().filter(|v| new.beats(v, b2)).count();
            case |= dropped_for_rank && beaten >= 2;
            dropped_for_rank |= gone.iter().any(|v| !new.beats(v, b2));
        }
        let held: Vec<B32> = m.versions(&a, 0).unwrap().held.iter().map(|v| v.tx_id).collect();
        let order: Vec<Version> = idx.iter().map(|k| versions[*k]).collect();
        assert_eq!(held, predicted(&order, b2), "order {idx:?}");
        if case {
            odd += 1;
        } else {
            assert_eq!(held, want, "order {idx:?}");
        }
        for h in &held {
            let h = versions.iter().find(|v| v.tx_id == *h).unwrap();
            assert!(!versions.iter().any(|v| v.beats(h, b2)), "a beaten version held, order {idx:?}");
        }
        assert_eq!(m.len(), held.len());
        orders += 1;
    };
    let mut idx: Vec<usize> = (0..all.len()).collect();
    let mut c = vec![0usize; idx.len()];
    run(&idx);
    let mut i = 0;
    while i < idx.len() {
        if c[i] < i {
            idx.swap(if i % 2 == 0 { 0 } else { c[i] }, i);
            run(&idx);
            c[i] += 1;
            i = 0;
        } else {
            c[i] = 0;
            i += 1;
        }
    }
    (orders, odd)
}

fn versions_of(fees: &[(u128, u128)]) -> Vec<Tx> {
    let a = ns("A", 0);
    fees.iter().enumerate().map(|(i, (f, t))| tx(a, 0, *f, *t, i as u64)).collect()
}

/// Eight versions within 10% of each other: none beats another, and the
/// four that rank highest are held in all 40,320 orders.
#[test]
fn eight_within_ten_percent() {
    let all = versions_of(&(0..8).map(|i| ((100 + i) * E15, (10 + i % 3) * E12)).collect::<Vec<_>>());
    assert_eq!(every_order(&all, B2), (40_320, 0));
}

/// Eight versions each beating the one before: the last alone is held.
#[test]
fn eight_each_beating_the_last() {
    let mut fee = 100 * E15;
    let mut tip = 10 * E12;
    let mut fees = vec![];
    for _ in 0..8 {
        fees.push((fee, tip));
        fee = fee * 11 / 10;
        tip = tip * 11 / 10;
    }
    assert_eq!(every_order(&versions_of(&fees), B2), (40_320, 0));
}

/// Sets drawn from a grid where some pairs beat and some contest, of
/// sizes 5 to 8: every order holds the same set, but for 6.5's one case,
/// which these sets reach.
#[test]
fn mixed_sets_in_every_order() {
    let fees = [100, 104, 108, 110, 115, 121, 125, 133, 146, 160];
    let tips = [10, 11, 12, 13, 15, 17, 20];
    let (mut total, mut odd) = (0, 0);
    for (s, size) in [(0u32, 8usize), (1, 8), (2, 7), (3, 7), (4, 6), (5, 5)] {
        let mut fs = vec![];
        let mut seen = std::collections::BTreeSet::new();
        let mut k = 0u32;
        while fs.len() < size {
            let h = keccak256(&[s.to_be_bytes(), k.to_be_bytes()].concat());
            k += 1;
            let pick = (fees[h[0] as usize % fees.len()] * E15, tips[h[1] as usize % tips.len()] * E12);
            if seen.insert(pick) {
                fs.push(pick);
            }
        }
        let (n, o) = every_order(&versions_of(&fs), B2);
        total += n;
        odd += o;
    }
    assert_eq!(total, 2 * 40_320 + 2 * 5_040 + 720 + 120);
    assert!(odd > 0 && odd < total / 4, "6.5's one case: {odd} of {total} orders");
}
