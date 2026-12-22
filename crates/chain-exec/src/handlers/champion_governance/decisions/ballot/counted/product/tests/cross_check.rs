//! Compare a literal slot walk with the funding plan. Under every payer
//! order the same two principals count once, and only the owner gets change.
use super::*;

// Small bounded inputs. Schedule each page individually. Reserve the whole
// last slot when the count would consume its final unit, then allow the
// proof and signature to complete strictly before the cutoff.
fn walk(p: &Plan) -> Option<u128> {
    let mut amount = 0;
    for frozen in 0..=p.bound {
        let mut available = p.per_slot;
        let mut at = p.close_slot;
        let mut left = frozen;
        let mut subtotal = p.finish;
        loop {
            if available == 0 {
                at += 1;
                available = p.per_slot;
            }
            let n = left.min(p.pairs);
            subtotal += p.per_page + if n == 0 { p.empty } else { u128::from(n) * p.per_pair };
            available -= 1;
            left -= n;
            if left == 0 {
                break;
            }
        }
        if available == 0 && at + 1 >= p.cutoff {
            return None;
        }
        at += p.proof_slots;
        while at < p.session_start {
            at += 1;
        }
        if at + p.signing_slots >= p.cutoff {
            return None;
        }
        amount = amount.max(subtotal);
    }
    Some(amount)
}

#[test]
fn independent_slot_walk_matches_every_small_bound_and_inclusive_last_page() {
    let (_, x) = example();
    let mut p = x.p;
    p.close_slot = 12;
    // Include empty counts that cost more than their nonempty counterparts.
    for empty in [p.empty, 9 * p.per_pair] {
        p.empty = empty;
        for n in 0..=12 {
            p.bound = n;
            for pairs in [1, 2, 5] {
                p.pairs = pairs;
                for per in [1, 2, 4] {
                    p.per_slot = per;
                    for start in [9, 12, 17] {
                        p.session_start = start;
                        for (proof, signing) in [(0, 0), (1, 1), (2, 3)] {
                            p.proof_slots = proof;
                            p.signing_slots = signing;
                            for cutoff in 11..=30 {
                                p.cutoff = cutoff;
                                assert_eq!(p.required(), walk(&p), "{p:?}");
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn page_costs_and_completion_clock_never_wrap() {
    let (_, x) = example();
    for p in [
        Plan { per_slot: 0, ..x.p },
        Plan { pairs: 0, ..x.p },
        Plan { bound: u64::MAX, ..x.p },
        Plan { close_slot: u64::MAX - 1, cutoff: u64::MAX, ..x.p },
        Plan { session_start: u64::MAX, cutoff: u64::MAX, ..x.p },
        Plan { signing_slots: u64::MAX, ..x.p },
        Plan { proof_slots: u64::MAX, ..x.p },
        Plan { per_page: u128::MAX, ..x.p },
        Plan { per_pair: u128::MAX, ..x.p },
        Plan { finish: u128::MAX, ..x.p },
        Plan { empty: u128::MAX, ..x.p },
    ] {
        assert_eq!(p.required(), None, "{p:?}");
    }
}

#[test]
fn every_payer_order_charges_the_correct_source_once_and_refunds_only_the_owner() {
    let (mut initial, x) = example();
    x.open(&mut initial);
    x.vote(&mut initial);
    let frozen = initial.fork();
    let lock = x.locked(&initial);
    let opening_owner = x.balance(&initial, OWNER);
    for first in [false, true] {
        for second in [false, true] {
            for lookup in [LOCAL, x.rate.lookup_limit] {
                let mut s = initial.fork();
                let mut expense = 0;
                for (index, paid) in [(0, first), (1, second)] {
                    let current = checkpoint(&s, &x.d, &CUT).unwrap();
                    assert_eq!(current.expected.index, index);
                    let at = 8 + index;
                    let payer = x.balance(&s, PAYER);
                    let pool = x.pool(&s);
                    let progress = x.count(&mut s, &frozen, at, paid, current.expected, (lookup, false)).unwrap();
                    assert_eq!(progress.expected.index, index + 1);
                    assert_eq!(progress.finished, index == 1);
                    let work = x.rate.page + x.rate.pair + lookup + if index == 1 { x.rate.finish } else { 0 };
                    let cost = u128::from(work) * RU;
                    if paid {
                        let charge = cost + u128::from(BASE) * RU + 1_049 * 160_000_000_000_000;
                        assert_eq!(payer - x.balance(&s, PAYER), charge);
                        assert_eq!(x.pool(&s), pool + charge);
                    } else {
                        expense += cost;
                        assert_eq!(payer, x.balance(&s, PAYER));
                        assert_eq!(x.pool(&s), pool + cost);
                    }
                    assert_eq!(x.total(&s), 2 * FUNDS);
                    assert_eq!(x.locked(&s), if index == 0 { lock - expense } else { 0 });
                    let roots = s.roots();
                    // A reserved turn already consumed by either path is free.
                    assert_eq!(
                        x.count(&mut s, &frozen, at, false, current.expected, (lookup, false)).unwrap(),
                        progress
                    );
                    assert_eq!(s.roots(), roots);
                    let before = x.balance(&s, PAYER);
                    assert!(x.count(&mut s, &frozen, at, true, current.expected, (lookup, false)).is_err());
                    assert!(before > x.balance(&s, PAYER));
                    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap(), progress);
                    assert_eq!(x.total(&s), 2 * FUNDS);
                }
                let row = Cursor::read(&s, &x.d, &x.id()).unwrap();
                assert_eq!(row.outcome, Decision::Winner(x.d.ranked[1]));
                assert_eq!(row.spent, expense);
                assert_eq!(x.balance(&s, OWNER), opening_owner + lock - expense);
                assert_eq!(x.locked(&s), 0);
            }
        }
    }
}

#[test]
fn failed_reserved_lookup_on_the_last_row_preserves_a_paid_prefix() {
    let (mut s, x) = example();
    x.open(&mut s);
    x.vote(&mut s);
    let frozen = s.fork();
    let start = checkpoint(&s, &x.d, &CUT).unwrap().expected;
    let next = x.count(&mut s, &frozen, 8, true, start, (LOCAL, false)).unwrap();
    let prefix = s.roots();
    assert!(x.count(&mut s, &frozen, 9, false, next.expected, (x.rate.lookup_limit + 1, false),).is_err());
    assert_eq!(s.roots(), prefix);
    assert_eq!(checkpoint(&s, &x.d, &CUT).unwrap(), next);
    let end = x.count(&mut s, &frozen, 9, false, next.expected, (x.rate.lookup_limit, false)).unwrap();
    assert!(end.finished);
    assert_eq!(x.total(&s), 2 * FUNDS);
}
