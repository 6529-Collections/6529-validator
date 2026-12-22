//! The next payout's figures the node adds to chain-exec's
//! `awards::next_payout` (CHAIN-SPEC 7.4's `settle.next_payout`, P61
//! draft A, the off-roster list and walks of several days among it): its
//! days come from there, and what their releases come to from here, under
//! either vesting rule. Under vestRule 2 (D181) it also gives what is
//! vesting now is released by each day ahead. No rule reads any of them;
//! the API shows them.

use chain_econ::daily::{settle_days_at, BucketDays, Incident, SettleRules};
use chain_econ::vesting::Vesting;
use chain_econ::Error;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;

use super::BucketRead;

/// 7.4's next payout: its day, the days whose releases it holds, and
/// whether it is an estimate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Payout {
    /// The payout's day: a walk of days up to d starts on day d + 1.
    pub day: u32,
    pub first_day: u32,
    pub last_day: u32,
    /// True off the roster: the best-effort walk's estimate.
    pub expected: bool,
}

/// The releases a payout of days `first` to `last` holds over `buckets`:
/// each bucket's from the day after its daily record to `last`, its
/// unvested balance falling by each day's release (7.4's step 2). A day's
/// award joins after its release, so it changes no release of a one-day
/// payout, the settle's list's. The fees the buckets earned go in the same
/// credit and aren't in it.
pub fn payout_amount(buckets: &[BucketRead], first: u32, last: u32, vesting: &Vesting) -> u128 {
    let mut total = 0u128;
    for b in buckets {
        let from = if b.cycle != 0 { first.max(b.cycle.saturating_add(1)) } else { first };
        let mut u = b.unvested;
        for _ in from..=last {
            let r = vesting.release(u);
            u -= r;
            total = total.saturating_add(r);
            if u == 0 {
                break;
            }
        }
    }
    total
}

/// Section 7's rules as the settle reads them under `rules`, the rule set
/// in force at the head, on schedule `sched` (chain-exec's
/// `Params::settle_rules_in`): under vestRule 2 (D181) with the linear
/// rule, its day A and the release in force on day A - 1. `None` for values
/// 3.2's rules refuse.
pub fn settle_rules(sched: &Schedule, rules: &Rules) -> Option<SettleRules> {
    chain_exec::Params::new(rules.clone()).settle_rules_in(sched)
}

/// What a settle of bucket `b`'s days `from` to `through` releases when no
/// award joins and nothing is forfeited: chain-econ's step for a bucket
/// whose days take no award (`daily::settle_days_at`, as for an own
/// bucket). Under vestRule 2 that is (7.4, D181):
/// - the days before A by the release in force on day A - 1, a run of them
///   in one step, the closed form;
/// - then what the balance holds beyond its entries enters as one amount
///   on the day before the first day from A (`Linear::schedule`), so a
///   balance from before A becomes one entry at A - 1;
/// - then what the entries release each day (`Linear::vest_range`).
///
/// 0 for no days. Errs (`InvalidRecord`, `Overflow`) on entries 7.4's
/// invariant refuses, which no settle leaves.
fn walk_released(rules: &SettleRules, b: &BucketRead, from: u32, through: u32) -> Result<u128, Error> {
    if through < from || b.unvested == 0 {
        return Ok(0);
    }
    let days = BucketDays {
        key: None,
        first: from,
        last: through,
        last_day: 0,
        walk_first: from,
        held_step: None,
        incident: Incident::default(),
        unvested: b.unvested,
        fees: 0,
        forfeit_pool: 0,
        awards: &[],
    };
    Ok(settle_days_at(rules, &days, &b.entries)?.released)
}

/// The releases a payout of days `first` to `last` holds under vestRule 2
/// (7.4, D181): what a settle of each bucket's days, from the later of
/// `first` and the day after its daily record, to `last` releases
/// (`walk_released`), by `rules`, the head's (`settle_rules`). An award
/// enters after its day's release and releases from the next day, so it
/// changes no release of a one-day payout, the settle's list's. The fees
/// the buckets earned go in the same credit and aren't in it. Errs as
/// `walk_released`.
pub fn linear_payout_amount(buckets: &[BucketRead], first: u32, last: u32, rules: &SettleRules) -> Result<u128, Error> {
    buckets.iter().try_fold(0u128, |total, b| {
        let from = if b.cycle != 0 { first.max(b.cycle.saturating_add(1)) } else { first };
        total.checked_add(walk_released(rules, b, from, last)?).ok_or(Error::Overflow)
    })
}

/// Under vestRule 2 (7.4, D181), what `buckets` hold now is released by
/// each day from `from` to `through` if nothing more joins them, by
/// `rules`, the head's (`settle_rules`). Figure `i` is what a settle of
/// every bucket's days not settled yet, through day `from + i`, releases
/// (`walk_released`), so the first also holds any pending day before
/// `from`. A bucket's days start the day after its daily record, or on
/// `start` for a bucket with none (the next payout's first day, as
/// `linear_payout_amount` takes it). The list ends on the last day anything
/// is released, when the last figure is all the buckets hold, or at
/// `through`; it is empty when nothing is released. Errs as
/// `walk_released`.
pub fn linear_projection(
    buckets: &[BucketRead],
    start: u32,
    from: u32,
    through: u32,
    rules: &SettleRules,
) -> Result<Vec<u128>, Error> {
    let all = buckets.iter().try_fold(0u128, |t, b| t.checked_add(b.unvested).ok_or(Error::Overflow))?;
    let (mut out, mut keep) = (Vec::new(), 0);
    for day in from..=through {
        let mut x = 0u128;
        for b in buckets {
            let first = if b.cycle != 0 { b.cycle.saturating_add(1) } else { start };
            x = x.checked_add(walk_released(rules, b, first, day)?).ok_or(Error::Overflow)?;
        }
        if x > out.last().copied().unwrap_or(0) {
            keep = out.len() + 1;
        }
        out.push(x);
        if x >= all {
            break;
        }
    }
    out.truncate(keep);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: u32 = 20_769;

    fn bucket(cycle: u32, unvested: u128) -> BucketRead {
        BucketRead { cycle, unvested, ..BucketRead::default() }
    }

    /// One day's payout releases ceil(U / 91) of each bucket, and a bucket
    /// at or below the dust releases whole; a bucket already settled for
    /// the day releases nothing more; several days decay in turn.
    #[test]
    fn the_amount_is_the_buckets_releases_of_its_days() {
        let v = Vesting::new(91, 10u128.pow(18)).unwrap();
        let e = 10u128.pow(18);
        let one = payout_amount(&[bucket(N - 1, 910 * e), bucket(N - 1, e / 2)], N, N, &v);
        assert_eq!(one, 10 * e + e / 2);
        assert_eq!(payout_amount(&[bucket(N, 910 * e)], N, N, &v), 0, "settled for N already");
        let u = 910 * e;
        let r1 = v.release(u);
        let r2 = v.release(u - r1);
        assert_eq!(payout_amount(&[bucket(N - 2, u)], N - 1, N, &v), r1 + r2);
        assert_eq!(payout_amount(&[bucket(0, 91 * e)], N, N, &v), e, "a bucket with no record yet");
    }

    // ------------------------------------------------------------ vestRule 2

    use chain_econ::daily::LinearRule;
    use chain_econ::linear::{entries_left, Linear, VestEntry};
    use chain_tx::rules::DAY_MS;
    use chain_tx::schedule::{rule_entry, Entry};

    const E: u128 = 1_000_000_000_000_000_000;
    /// Day A: rule version 3, and vestRule 2 with it, from N + 10.
    const A: u32 = N + 10;

    /// Rule version 1 from N, rule version 2 from A - 1 and rule version 3,
    /// with its own entry's values (`RULE_V3_ENTRY`), from A.
    fn linear_sched() -> Schedule {
        let nid = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
        let e0 = Entry::new(1, Rules::v1(nid).params(), 0, u64::from(N) * DAY_MS);
        let e2 = rule_entry(&Schedule::new(vec![e0.clone()], nid), 2, Some(A - 1)).unwrap();
        let e3 = rule_entry(&Schedule::new(vec![e0.clone(), e2.clone()], nid), 3, Some(A)).unwrap();
        Schedule::new(vec![e0, e2, e3], nid)
    }

    /// The settle's rules under rule version 3.
    fn rules() -> SettleRules {
        let s = linear_sched();
        settle_rules(&s, s.rules(2).unwrap()).expect("rule version 3's values")
    }

    const L: Linear = Linear::V3;

    fn linear_bucket(cycle: u32, unvested: u128, entries: Vec<VestEntry>) -> BucketRead {
        BucketRead { cycle, unvested, entries, ..BucketRead::default() }
    }

    /// The rule the read takes is the settle's: day A, a divisor of 90, and
    /// rule version 1's release of 1/91 before A. Rule version 2 keeps
    /// vestRule 1.
    #[test]
    fn the_rules_are_the_settles() {
        let before = Vesting::new(91, E).unwrap();
        assert_eq!(rules().linear, Some(LinearRule { linear: L, from_day: A, before }));
        let s = linear_sched();
        assert_eq!(settle_rules(&s, s.rules(1).unwrap()).map(|r| r.linear), Some(None));
    }

    /// Under vestRule 2 a payout of one day is the sum of what the entries
    /// release that day: each running entry's part, and all that is left
    /// of the entry whose last day it is, the entry's day plus 90. The
    /// buckets' payouts add up. What is vesting now is all released on the
    /// newest entry's day plus 90.
    #[test]
    fn a_linear_payout_is_the_parts_its_entries_release_that_day() {
        let r = rules();
        let t = A + 120;
        // Entered on t - 90, t - 30 and t - 1, each released through t - 1.
        let mut e = Vec::new();
        for (day, x) in [(t - 90, 900 * E + 89), (t - 30, 90 * E), (t - 1, 9 * E + 5)] {
            e = L.add_entry(&e, day, x).unwrap();
        }
        let live = L.vest_range(&e, t - 89, t - 1).unwrap().1;
        assert_eq!(live[0].left, 10 * E + 89, "the oldest entry: its last part and the remainder");
        let b = linear_bucket(t - 1, entries_left(&live).unwrap(), live.clone());
        let due = (10 * E + 89) + E + E / 10;
        assert_eq!(linear_payout_amount(std::slice::from_ref(&b), t, t, &r), Ok(due));
        let k = linear_bucket(t - 1, 180 * E, vec![L.entry_of(t - 2, 180 * E)]);
        assert_eq!(linear_payout_amount(&[b.clone(), k], t, t, &r), Ok(due + 2 * E), "two buckets");
        let settled = linear_bucket(t, b.unvested - due, L.vest_range(&live, t, t).unwrap().1);
        assert_eq!(linear_payout_amount(&[settled], t, t, &r), Ok(0), "settled for t already");
        // From t: the first figure is t's payout, and the last falls on the
        // newest entry's day plus 90, all of it.
        let proj = linear_projection(std::slice::from_ref(&b), t, t, t + 181, &r).unwrap();
        assert_eq!(proj[0], due);
        assert_eq!(t + proj.len() as u32 - 1, (t - 1) + 90, "the end: the newest entry's day plus 90");
        assert_eq!(proj.last(), Some(&b.unvested));
        assert!(proj.windows(2).all(|w| w[0] < w[1]), "something is released each day to the end");
        // A horizon before the end cuts the list there.
        assert_eq!(linear_projection(&[b], t, t, t + 9, &r).unwrap(), proj[..10].to_vec());
        assert_eq!(
            linear_projection(&[linear_bucket(t - 1, 0, vec![])], t, t, t + 181, &r),
            Ok(vec![]),
            "nothing vests"
        );
        // A bucket with no daily record starts on the payout's first day in
        // both: here the day before, so the first figure holds two parts.
        let none = linear_bucket(0, 90 * E, vec![]);
        let two = linear_payout_amount(std::slice::from_ref(&none), t - 1, t, &r);
        assert_eq!(two, Ok(2 * E));
        assert_eq!(linear_projection(&[none], t - 1, t, t + 181, &r).map(|p| p[0]), two);
    }

    /// The switch to vestRule 2. A bucket the settle took through A - 1
    /// holds no entries: its balance enters as one entry at A - 1, so a
    /// 90th of it is released each day from A and the rest on A + 89. A
    /// bucket last settled before that, off the roster, vests its days
    /// before A by rule version 1's release first, in one step, and those
    /// pending days count on the first figure.
    #[test]
    fn at_the_switch_a_balance_from_before_a_is_one_entry_at_a_minus_1() {
        let r = rules();
        let u = 9_100 * E + 7;
        let p = u / 90;
        let b = linear_bucket(A - 1, u, vec![]);
        assert_eq!(linear_payout_amount(std::slice::from_ref(&b), A, A, &r), Ok(p));
        let proj = linear_projection(&[b], A, A, A + 181, &r).unwrap();
        assert_eq!(proj.len(), 90, "released from A to A + 89");
        assert_eq!((proj[0], proj[88], proj[89]), (p, 89 * p, u));
        let two = Vesting::new(91, E).unwrap().vest_days(u, 2);
        let off = linear_bucket(A - 3, u, vec![]);
        let first = two.released + two.left / 90;
        assert_eq!(linear_payout_amount(std::slice::from_ref(&off), A - 2, A, &r), Ok(first));
        let proj = linear_projection(&[off], A, A, A + 181, &r).unwrap();
        assert_eq!(proj[0], first, "the pending days before A, and A's part");
        assert_eq!((proj.len(), proj[89]), (90, u));
    }

    /// Past A each figure is the sum of the entries' daily releases, as 7.4
    /// gives them one day at a time: for a bucket with a history of awards,
    /// with and without a balance beyond its entries (a fold's, entered on
    /// the bucket's day), and for a payout of several days.
    #[test]
    fn past_the_switch_the_figures_are_the_days_releases() {
        let r = rules();
        let mut hist = L.schedule(&[], 5_000 * E + 3, A - 1).unwrap();
        for d in A..=A + 40 {
            let award = u128::from(d % 7) * 1_234 * E + u128::from(d % 3);
            hist = L.add_entry(&L.vest_range(&hist, d, d).unwrap().1, d, award).unwrap();
        }
        let held = entries_left(&hist).unwrap();
        for extra in [0, 777 * E] {
            let b = linear_bucket(A + 40, held + extra, hist.clone());
            // one day at a time, from the bucket's own schedule
            let mut e = L.schedule(&hist, held + extra, A + 40).unwrap();
            let mut daily = Vec::new();
            for d in A + 41..=A + 140 {
                let (x, rest) = L.vest_range(&e, d, d).unwrap();
                daily.push(x);
                e = rest;
            }
            let sums: Vec<u128> = daily
                .iter()
                .scan(0, |s, x| {
                    *s += *x;
                    Some(*s)
                })
                .collect();
            let proj = linear_projection(std::slice::from_ref(&b), A + 41, A + 41, A + 222, &r).unwrap();
            assert_eq!(proj, sums[..proj.len()].to_vec(), "extra {extra}");
            assert_eq!((proj.len(), proj.last()), (90, Some(&(held + extra))), "the newest entry's day plus 90");
            assert_eq!(linear_payout_amount(&[b], A + 41, A + 47, &r), Ok(sums[6]), "a week's payout");
        }
    }
}
