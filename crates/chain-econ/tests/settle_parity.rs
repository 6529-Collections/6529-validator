//! The settle over section 7's records (`daily`: the start's stored cuts,
//! then each unit of the walk from them) against the in-memory settle the
//! ledger vectors' replayers run (`settle::settle_day`). The Lean lane's
//! settle cases run through `daily` directly (`lean_daily.rs`); this file
//! is the second line, over random days:
//! every unit agrees, a fold or a bucket's record, and so do the forfeit
//! pool and the issued total. Since the Lean lane's draft A the ledger
//! format's settle walks as section 7 does: the accounts in their list's
//! order, each account's key buckets and then its own bucket, last. Since
//! its draft B the format folds as section 7 does too (7.5 in
//! draft C, lines 47426-47431 and 47464-47468): a key bucket whose account no
//! longer names its key and whose `lastDay` is below the day, and an own
//! bucket whose payout reaches another account; a step 2 or 3 incident
//! forfeits first, to FORFEIT_POOL alone (7.6), and what is left moves to
//! the bucket the walk reaches later. The days compared here hold each
//! kind: a dropped key's bucket folding into its own (`daily::unit_kind`'s
//! KeyFold, `fold_into`'s Own, `key_unit`'s plan), a named key's bucket
//! with no weight settling the day, and an own bucket folding into the
//! next account's own bucket (`OwnFold`, `own_fold`'s plan), with every
//! incident step.
//!
//! Where the two still differ:
//! - **a fold the walk has passed.** Section 7 folds into a receiving
//!   bucket the walk has already settled, settling the moved part's later
//!   days at once by the closed form (7.5, `linked_passed`); the ledger
//!   format settles a day, and refuses a fold behind the walk
//!   (`Error::FoldTarget`), as the Lean model does. The format admits
//!   only 7.5's destinations (`settle::check_folds`): a key bucket's into
//!   its account's own bucket, or [L] into the key's bucket under the
//!   account its payouts reach, and an own bucket's into the receiving
//!   account's own. Which of them a fold takes is the caller's
//!   (`daily::fold_into`);
//! - **rule changes.** Each unit of the walk vests under the rule set of
//!   its block; the in-memory settle under one;
//! - **the lists.** Section 7 keeps the walk in its records (7.3) and
//!   deletes only an own bucket with nothing to do, a key bucket keeping
//!   its record while it is listed; the ledger format's case gives the
//!   walk, and records every bucket it settles;
//! - **the payout.** The walk pays by routes with the credit fee and the
//!   credit counts (chain-exec's routing); the in-memory settle credits a
//!   rewardTo whole, its replayers following the receiving account's award
//!   mode (1.13). The records here stop before the payout.
//!
//! So the ledger files, the Lean lane's copies and their replayers give the
//! numbers the record-based settle gives, under one rule set and with
//! nothing credited between chunks, for every bucket and every fold into a
//! bucket the walk reaches later.

mod common;
mod section7;

use std::collections::BTreeMap;

use chain_econ::daily::{
    self, bucket_day, incident_step, key_unit, own_fold, unit_kind, BucketIn, DayKey, DestPrep, FoldInto, FoldPlan,
    Incident, KeyFold, KeyUnit, SettleCursor, SettlePrices, SettleRules, SettleValues, StartIn, UnitKind, B32,
};
use chain_econ::settle::{settle_day, Bucket, Day, Fold, Key};
use chain_econ::vesting::{IncidentStep, Vesting};
use proptest::prelude::*;

const C: u128 = 1_000_000_000_000_000_000;

/// One key's bucket: its key's weights (none for a bucket that only
/// vests), its balances, whether its `lastDay` is below the day, and
/// whether its account still names its key. One below the day that its
/// account no longer names folds.
type KeyRow = (Option<(u128, u128)>, u128, u128, bool, bool);

/// One account: its key buckets, its own bucket's balances, its incident
/// step, and whether its payout reaches the next account, so its own
/// bucket folds into that account's.
type Account = (Vec<KeyRow>, u128, u128, u8, bool);

fn accounts() -> impl Strategy<Value = Vec<Account>> {
    let amount = || prop_oneof![Just(0u128), 0u128..1_000 * C, Just(C), Just(C + 1), Just(6 * C / 10)];
    let key = (
        proptest::option::weighted(0.8, (0u128..6, 0u128..120)),
        amount(),
        prop_oneof![Just(0u128), 0u128..5 * C],
        proptest::bool::weighted(0.3),
        proptest::bool::weighted(0.3),
    );
    proptest::collection::vec(
        (
            proptest::collection::vec(key, 0..4),
            amount(),
            prop_oneof![Just(0u128), 0u128..5 * C],
            prop_oneof![4 => Just(0u8), 1 => 1u8..4],
            proptest::bool::weighted(0.25),
        ),
        1..5,
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    #[test]
    fn the_record_settle_is_the_in_memory_settle(
        accounts in accounts(),
        d in prop_oneof![Just(0u32), 0u32..3_000, Just(11_688)],
        issued in prop_oneof![Just(0u128), Just(chain_econ::SUPPLY_CAP - 10u128.pow(24)), Just(chain_econ::SUPPLY_CAP)],
        pool in prop_oneof![Just(0u128), 0u128..10_000 * C],
        extra_slots in 0u128..4,
        extra_votes in 0u128..200,
        bps in prop_oneof![Just(5_000u16), 0u16..=10_000],
    ) {
        // A key earns only in a bucket dated to the day, and only with
        // weight: its KeyDay comes with its first weight, and its lastDay
        // with it (7.3). The last account's payout reaches no next one.
        let n = accounts.len();
        let accounts: Vec<Account> = accounts
            .into_iter()
            .enumerate()
            .map(|(a, (ks, u, f, i, reaches))| {
                let ks = ks
                    .into_iter()
                    .map(|(w, u, f, below, named)| (w.filter(|(b, v)| b + v > 0 && !below), u, f, below, named))
                    .collect();
                (ks, u, f, i, reaches && a + 1 < n)
            })
            .collect();
        let rules = SettleRules::new(SettleValues { proposer_share_bps: bps, ..SettleValues::V1 }, SettlePrices::V1).unwrap();
        let day = rules.issuance_start_day + d;
        // Account a is [200 + a; 32]; its j-th key and that key's bucket
        // [10 a + j + 1; 32].
        let account = |a: usize| -> B32 { [200 + a as u8; 32] };
        let key = |a: usize, j: usize| -> B32 { [(10 * a + j + 1) as u8; 32] };
        let weights = || accounts.iter().flat_map(|x| x.0.iter().filter_map(|k| k.0));
        let slots = weights().map(|w| w.0).sum::<u128>() + extra_slots;
        let votes = weights().map(|w| w.1).sum::<u128>() + extra_votes;
        // The in-memory settle: the walk, each account's key buckets and
        // then its own.
        let mut buckets: Vec<Bucket<B32>> = Vec::new();
        let mut keys: Vec<Key<B32, B32>> = Vec::new();
        let mut day_keys: Vec<DayKey> = Vec::new();
        for (a, (ks, u, f, step, reaches)) in accounts.iter().enumerate() {
            let incident = IncidentStep::from_u8(*step);
            for (j, (w, ku, kf, below, named)) in ks.iter().enumerate() {
                let last_day = if *below { day - 1 } else { day };
                // A dropped key's bucket folds into its account's own (no
                // account names the key).
                let fold_to = (*below && !*named).then(|| account(a));
                buckets.push(Bucket { id: key(a, j), account: account(a), key_id: Some(key(a, j)), last_day, unvested: *ku, fees: *kf, incident, fold_to, reaches: None });
                if let Some((b, v)) = w {
                    keys.push(Key { id: key(a, j), bucket: key(a, j), proposer_weight: *b, voter_weight: *v });
                    day_keys.push(DayKey { key_id: key(a, j), blocks: *b, votes: *v, incident: *step });
                }
            }
            let next = reaches.then(|| account(a + 1));
            buckets.push(Bucket { id: account(a), account: account(a), key_id: None, last_day: 0, unvested: *u, fees: *f, incident, fold_to: next, reaches: next });
        }
        keys.sort_by_key(|k| k.id);
        day_keys.sort_by_key(|k| k.key_id);
        let old = settle_day(&Day {
            cycle: day,
            issuance: daily::day_issuance(d),
            issued_total: issued,
            forfeit_pool: pool,
            proposer_share_bps: bps,
            proposer_total: slots,
            voter_total: votes,
            buckets: &buckets,
            keys: &keys,
            vesting: Vesting::V1,
        })
        .unwrap();
        // The record settle: the start's cuts, then the walk unit by unit,
        // a fold moving the bucket's balances to the own bucket.
        let s = daily::start(&rules, &StartIn { day, issued, forfeit_pool: pool, slots, vote_total: votes, keys: &day_keys })
            .unwrap();
        // The day after the last one settled: the only day a settle starts.
        let mut c = SettleCursor { finished_day: day - 1, accounts: accounts.len() as u32, ..SettleCursor::default() };
        c.begin_day(day, &s, &rules).unwrap();
        let (mut p, mut minted) = (pool, 0u128);
        let (mut records, mut folds) = (old.records.iter(), old.folds.iter());
        // What an account's own bucket folded into the next account's.
        let mut moved: BTreeMap<B32, (u128, u128)> = BTreeMap::new();
        for (a, (ks, u, f, step, reaches)) in accounts.iter().enumerate() {
            // The account's first unit reads its Incident, a period of the
            // day at its step, into the cursor (7.5).
            let period = Incident { from_day: day, to_day: day, step: *step, ..Incident::default() };
            let c = SettleCursor { step: incident_step(&period, day).unwrap(), ..c };
            let (mu, mf) = moved.remove(&account(a)).unwrap_or((0, 0));
            let (mut own_u, mut own_f) = (*u + mu, *f + mf);
            for (j, (w, ku, kf, below, named)) in ks.iter().enumerate() {
                let last_day = if *below { day - 1 } else { day };
                // No account names the key and it has no weight for the
                // day: it folds into the own bucket, forfeiting first. A
                // named key's bucket settles the day.
                if let UnitKind::KeyFold = unit_kind(&key(a, j), *named, last_day, day, false) {
                    let into = daily::fold_into(&account(a), None, &account(a)).unwrap();
                    prop_assert_eq!(into, FoldInto::Own);
                    prop_assert_eq!(
                        key_unit(day, last_day, day, Some(into)),
                        Ok(KeyUnit { settle: None, fold: Some(KeyFold { day, into }) })
                    );
                    let f = daily::fold(*ku, *kf, c.step, p).unwrap();
                    p = f.forfeit_pool;
                    own_u += f.unvested;
                    own_f += f.fees;
                    let fold = Fold { bucket: key(a, j), into: account(a), unvested: f.unvested, fees: f.fees, forfeited: f.forfeited };
                    prop_assert_eq!(folds.next(), Some(&fold));
                    continue;
                }
                prop_assert_eq!(key_unit(day, last_day, day, None).map(|k| (k.settle, k.fold)), Ok((Some((day, day)), None)));
                let x = BucketIn { unvested: *ku, fees: *kf, key_day: *w };
                let b = bucket_day(&c, &key(a, j), &x, p, &rules.vesting).unwrap();
                p = b.forfeit_pool;
                minted += b.issued;
                let (id, rec) = records.next().unwrap();
                prop_assert_eq!(*id, key(a, j));
                prop_assert_eq!(
                    (b.award, b.released, b.fees, b.forfeited, b.unvested),
                    (rec.award, rec.released, rec.fees, rec.forfeited, rec.unvested)
                );
            }
            // An own bucket whose payout reaches the next account folds into
            // its own bucket, which the walk reaches later and whose record
            // holds the day before: the move alone, nothing settled around it.
            if let UnitKind::OwnFold = unit_kind(&[0; 32], false, 0, day, *reaches) {
                prop_assert_eq!(own_fold(day, day, Some(day - 1)), Ok(FoldPlan { dest: DestPrep::None, passed: None }));
                let f = daily::fold(own_u, own_f, c.step, p).unwrap();
                p = f.forfeit_pool;
                moved.insert(account(a + 1), (f.unvested, f.fees));
                let fold = Fold { bucket: account(a), into: account(a + 1), unvested: f.unvested, fees: f.fees, forfeited: f.forfeited };
                prop_assert_eq!(folds.next(), Some(&fold));
                continue;
            }
            let x = BucketIn { unvested: own_u, fees: own_f, key_day: None };
            let b = bucket_day(&c, &[0; 32], &x, p, &rules.vesting).unwrap();
            p = b.forfeit_pool;
            let (id, rec) = records.next().unwrap();
            prop_assert_eq!(*id, account(a));
            prop_assert_eq!(
                (b.award, b.released, b.fees, b.forfeited, b.unvested),
                (rec.award, rec.released, rec.fees, rec.forfeited, rec.unvested)
            );
        }
        prop_assert!(records.next().is_none() && folds.next().is_none());
        prop_assert_eq!((p, minted), (old.forfeit_pool, old.issued));
    }
}

/// A key bucket that folds into the own bucket is released with it, once:
/// two buckets of 0.6 $fake6529 each release whole on their own (the dust
/// rule), but their sum, 1.2, releases a 91st, rounded up. Both settles
/// fold, so they agree on it.
#[test]
fn a_fold_is_not_two_settles() {
    let rules = SettleRules::new(SettleValues::V1, SettlePrices::V1).unwrap();
    let day = rules.issuance_start_day;
    let s =
        daily::start(&rules, &StartIn { day, issued: 0, forfeit_pool: 0, slots: 4, vote_total: 0, keys: &[] }).unwrap();
    let mut c = SettleCursor { accounts: 1, ..SettleCursor::default() };
    c.begin_day(day, &s, &rules).unwrap();
    let u = 6 * C / 10;
    let one = |unvested| {
        let x = BucketIn { unvested, fees: 0, key_day: None };
        bucket_day(&c, &[0; 32], &x, 0, &rules.vesting).unwrap().released
    };
    assert_eq!(one(u) + one(u), 2 * u);
    assert_eq!(one(2 * u), (2 * u).div_ceil(91));
    assert_eq!(unit_kind(&[1; 32], false, day - 1, day, false), UnitKind::KeyFold);
    // The in-memory settle: the key bucket folds and the own bucket
    // releases the sum once.
    let buckets = [
        Bucket {
            id: [1u8; 32],
            account: [9; 32],
            key_id: Some([1; 32]),
            last_day: day - 1,
            unvested: u,
            fees: 0,
            incident: None,
            fold_to: Some([9; 32]),
            reaches: None,
        },
        Bucket {
            id: [9; 32],
            account: [9; 32],
            key_id: None,
            last_day: 0,
            unvested: u,
            fees: 0,
            incident: None,
            fold_to: None,
            reaches: None,
        },
    ];
    let out = settle_day(&Day {
        cycle: day,
        issuance: 0,
        issued_total: 0,
        forfeit_pool: 0,
        proposer_share_bps: 5_000,
        proposer_total: 4,
        voter_total: 0,
        buckets: &buckets,
        keys: &[] as &[Key<[u8; 32], [u8; 32]>],
        vesting: Vesting::V1,
    })
    .unwrap();
    assert_eq!(out.records.len(), 1);
    assert_eq!(out.records[0].1.released, (2 * u).div_ceil(91));
}

// ------------------------------------------------- move 4
//
// The settle's money at move 4 against the reference's, ported
// (`section7::port`): chain-econ's unit over a bucket's days and its start
// over a range bit-exact, per bucket and per day, over random inputs; the
// closed form within 7.4's bound of a day-by-day oracle; and, through the
// section 7 model, random chains whose every unit agrees both ways, and
// whose walks of several days pay each account what walks of a day each
// pay, within a base unit a day.

use section7::chain::{Chain, N0};
use section7::model::{holder, Prices as ModelPrices, FEE_ACCRUAL, UNVESTED};
use section7::{port, DayAward, DaysIn, DaysOut, Money, Port, Split, Src, StartDay, StartKey, Vest};

fn vest_of(small: bool) -> Vest {
    if small {
        Vest { divisor: 3, dust: 7 }
    } else {
        Vest { divisor: 91, dust: C }
    }
}

fn word(x: u32) -> B32 {
    let mut w = [0u8; 32];
    w[28..].copy_from_slice(&x.to_be_bytes());
    w
}

/// A day's four splits with `key` among the weights, from the port's cut.
fn splits(key: &B32, blocks: u128, votes: u128, other: (u128, u128), amounts: [u128; 4]) -> [Split; 4] {
    let (wp, wv) = (vec![(*key, blocks), (word(99), other.0)], vec![(*key, votes), (word(99), other.1)]);
    let (tp, tv) = (blocks + other.0 + 1, votes + other.1 + 3);
    [
        port::make_split(amounts[0], &wp, tp),
        port::make_split(amounts[1], &wv, tv),
        port::make_split(amounts[2], &wp, tp),
        port::make_split(amounts[3], &wv, tv),
    ]
}

/// One award day of a random unit: its KeyDay, whether the day has keys,
/// and its four amounts.
type AwardRow = (Option<(u128, u128)>, bool, [u128; 4]);

/// A unit's days, at random: a key bucket or the own bucket, up to 40 days
/// from its first, its lastDay, the step its walk's first unit held, its
/// account's incident period, its balances and each award day's KeyDay.
#[derive(Clone, Debug)]
struct Unit {
    key: bool,
    offset: u32,
    len: u32,
    last_day: u32,
    held: Option<u8>,
    incident: (u32, u32, u8),
    unvested: u128,
    fees: u128,
    small: bool,
    v1: bool,
    days: Vec<AwardRow>,
}

fn units() -> impl Strategy<Value = Unit> {
    let amount = prop_oneof![Just(0u128), 1u128..1_000, 1u128..1_000 * C, 1_000 * C..10_000_000 * C];
    let award = (0u128..10_000_000 * C, 0u128..10_000_000 * C, 0u128..100 * C, 0u128..100 * C)
        .prop_map(|(a, b, c, d)| [a, b, c, d]);
    (
        (any::<bool>(), 0u32..3, 1u32..40, 0u32..44),
        (prop_oneof![Just(None), (0u8..4).prop_map(Some)], (0u32..45, 0u32..45, 0u8..4)),
        (amount, prop_oneof![Just(0u128), 0u128..10 * C]),
        (proptest::bool::weighted(0.2), any::<bool>()),
        proptest::collection::vec((proptest::option::of((0u128..4, 0u128..400)), any::<bool>(), award), 44),
    )
        .prop_map(|((key, offset, len, last_day), (held, incident), (unvested, fees), (small, v1), days)| Unit {
            key,
            offset,
            len,
            last_day,
            held,
            incident,
            unvested,
            fees,
            small,
            v1,
            days,
        })
}

fn days_in<'a>(u: &Unit, awards: &'a [DayAward]) -> DaysIn<'a> {
    let first = N0 + 10 + u.offset;
    let last = first + u.len - 1;
    let p = if u.v1 { ModelPrices::V1 } else { ModelPrices::L };
    let (f, t, step) = u.incident;
    DaysIn {
        key: u.key.then_some(word(7)),
        first,
        last,
        last_day: if u.key { first - 1 + u.last_day } else { 0 },
        walk_first: N0 + 10,
        held_step: u.held,
        incident: section7::Incident {
            from_day: first + f.min(t),
            to_day: first + f.max(t),
            step,
            ..Default::default()
        },
        unvested: u.unvested,
        fees: u.fees,
        forfeit_pool: 1_000_000_000 * C,
        vest: vest_of(u.small),
        prices: p.unit(),
        awards,
        // vestRule 1: the closed form's parity; vestRule 2's segments are
        // the section 7 model's linear log (spec_settle_logs).
        lin: None,
        entries: &[],
    }
}

/// The award days a unit reads: a key bucket's first to the smaller of its
/// last and lastDay.
fn awards_of(u: &Unit) -> Vec<DayAward> {
    let first = N0 + 10 + u.offset;
    let last = first + u.len - 1;
    let to = if u.key { last.min(first - 1 + u.last_day) } else { first - 1 };
    (first..=to)
        .zip(&u.days)
        .map(|(d, (kd, has, amounts))| {
            let (b, v) = kd.unwrap_or((0, 0));
            DayAward { day: d, key_day: *kd, splits: splits(&word(7), b, v, (3, 200), *amounts), has_keys: *has }
        })
        .collect()
}

/// The unit's days walked one at a time, the closed form's days too: 7.4's
/// day-by-day oracle, over the port's daily step.
fn daily_oracle(x: &DaysIn<'_>) -> DaysOut {
    let mut awards = x.awards.to_vec();
    for d in x.first..=x.last {
        if !awards.iter().any(|a| a.day == d) {
            awards.push(DayAward { day: d, key_day: None, splits: [Split::default(); 4], has_keys: false });
        }
    }
    awards.sort_by_key(|a| a.day);
    // A key bucket whose lastDay covers every day walks them all daily.
    let y = DaysIn { key: Some(x.key.unwrap_or(word(7))), last_day: x.last, awards: &awards, ..*x };
    port::settle_days(&Port, &y)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// (a) chain-econ's unit over a bucket's days is the reference's, bit
    /// for bit, and each bucket conserves: what it held and was awarded is
    /// what it released, forfeited and keeps, and FORFEIT_POOL gains the
    /// forfeits and loses the returns.
    #[test]
    fn the_bucket_days_are_the_references(u in units()) {
        let awards = awards_of(&u);
        let x = days_in(&u, &awards);
        let (port, src) = (Port.settle_days(&x), Src.settle_days(&x));
        prop_assert_eq!(&src, &port);
        prop_assert_eq!(x.unvested + port.award, port.released + port.forfeited + port.unvested);
        prop_assert_eq!(port.forfeit_pool + (port.award - port.issued), x.forfeit_pool + port.forfeited);
    }

    /// (b) 7.4's bound: a unit with no forfeit against walking its days one
    /// at a time, `daily_left - 1 <= closed_left <= daily_left + min(j - 1,
    /// d)` for its closed-form run of j days, away from the vestDust
    /// crossings (a balance kept above vestDust by both).
    #[test]
    fn the_closed_form_keeps_7_4s_bound(mut u in units()) {
        u.incident.2 = 0;
        u.held = None;
        u.small = false;
        let awards = awards_of(&u);
        let x = days_in(&u, &awards);
        let (closed, daily) = (Src.settle_days(&x), daily_oracle(&x));
        let dust = x.vest.dust;
        prop_assume!(closed.unvested > dust && daily.unvested > dust);
        let lo = if u.key { x.last_day.min(x.last) + 1 } else { x.first }.max(x.first);
        let j = u128::from(x.last + 1 - lo.min(x.last + 1));
        prop_assert_eq!((closed.award, closed.issued), (daily.award, daily.issued));
        prop_assert!(closed.unvested + 1 >= daily.unvested, "{} {}", closed.unvested, daily.unvested);
        prop_assert!(
            closed.unvested <= daily.unvested + j.saturating_sub(1).min(x.vest.divisor),
            "{} {}",
            closed.unvested,
            daily.unvested
        );
        prop_assert_eq!(closed.released + closed.unvested, daily.released + daily.unvested);
    }

    /// (a) chain-econ's start over a range is the reference's, bit for bit,
    /// each day's D cut to the cap after the days before it and its Q from
    /// the pool they leave; and each day's four splits share its D and Q.
    #[test]
    fn the_range_start_is_the_references(
        days in proptest::collection::vec(proptest::collection::vec((0u128..5, 0u128..300, 0u8..4), 0..5), 1..6),
        issued in prop_oneof![Just(0u128), port::CAP - 10_000_000 * C..=port::CAP],
        pool in 0u128..10_000_000 * C,
        bps in 0u16..10_001,
        small in proptest::bool::weighted(0.2),
    ) {
        let start: Vec<StartDay> = days
            .iter()
            .enumerate()
            .map(|(i, keys)| StartDay {
                day: N0 + 5 + i as u32,
                issuance_start_day: N0,
                proposer_share_bps: bps,
                vest: vest_of(small),
                slots: 4 + keys.iter().map(|k| k.0).sum::<u128>(),
                vote_total: keys.iter().map(|k| k.1).sum::<u128>() + 7,
                keys: keys
                    .iter()
                    .enumerate()
                    .map(|(j, k)| StartKey { key: word(j as u32 + 1), blocks: k.0, votes: k.1, step: k.2 })
                    .collect(),
                prices: ModelPrices::L.unit(),
                start_per_key: ModelPrices::L.start_key,
                lin: None,
            })
            .collect();
        let (port, src) = (Port.start_range(issued, pool, &start), Src.start_range(issued, pool, &start));
        prop_assert_eq!(&src, &port);
        let (mut iss, mut p) = (issued, pool);
        for (d, s) in start.iter().zip(&port) {
            prop_assert_eq!(s.issuance, port::day_issuance(d.day - N0).min(port::CAP - iss));
            prop_assert_eq!(s.returned, port::release(d.vest, p));
            let paid = |i: usize, w: &dyn Fn(&StartKey) -> u128| -> u128 {
                d.keys.iter().filter(|k| k.step == 0).map(|k| port::share(&s.splits[i], &k.key, w(k))).sum()
            };
            let (dp, dv) = (paid(0, &|k| k.blocks), paid(1, &|k| k.votes));
            let (qp, qv) = (paid(2, &|k| k.blocks), paid(3, &|k| k.votes));
            prop_assert!(dp <= s.splits[0].amount && dv <= s.splits[1].amount);
            prop_assert!(qp <= s.splits[2].amount && qv <= s.splits[3].amount);
            prop_assert_eq!(s.splits[0].amount + s.splits[1].amount, s.issuance);
            prop_assert_eq!(s.splits[2].amount + s.splits[3].amount, s.returned);
            iss += dp + dv;
            p -= qp + qv;
        }
    }
}

/// 7.4 under vestRule 2's rule for a unit or a start (D181): A on day
/// `a_day`, the linear divisor 90 (3 with the small values), and the
/// release before A the unit's own vestRule 1 values.
fn lin_of(small: bool, a_day: u32) -> section7::Lin {
    section7::Lin { a_day, divisor: if small { 3 } else { 90 }, before: vest_of(small) }
}

/// A list of entries as settles make it, through day `through`: amounts
/// on days before it, each released day by day through `through` by the
/// port's linear rule.
fn entries_through(l: &section7::Lin, amounts: &[(u32, u128)], through: u32) -> Vec<chain_econ::linear::VestEntry> {
    let mut e = Vec::new();
    let mut days: Vec<(u32, u128)> = amounts.iter().map(|(back, x)| (through.saturating_sub(*back), *x)).collect();
    days.sort_by_key(|x| x.0);
    let lo = days.first().map_or(through, |x| x.0);
    for d in lo..=through {
        e = port::vest_range(&e, d, d, l.divisor).1;
        for (day, x) in days.iter().filter(|x| x.0 == d) {
            e = port::add_entry(&e, *day, *x, l.divisor);
        }
    }
    e
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// (a) under vestRule 2 (D181): chain-econ's unit over a bucket's days
    /// across a random A (`daily::settle_days_at`) is the reference's
    /// segments, ported, bit for bit, its entries included: the days before
    /// A by the release before it, the transition's entry on the day before
    /// the first linear day, and the days from A linearly. A bucket whose
    /// days start after A holds entries of its last days, and its balance
    /// may hold more, a fold's unscheduled amount. Each bucket conserves,
    /// and from A its entries hold its balance whole.
    #[test]
    fn the_linear_bucket_days_are_the_references(
        u in units(),
        a_off in 0u32..50,
        held in proptest::collection::vec((1u32..95, 1u128..1_000_000 * C), 0..40),
        extra in prop_oneof![Just(0u128), 1u128..1_000 * C],
    ) {
        // A from N0 + 5, before the walk's first day N0 + 10, to past its
        // last.
        let l = lin_of(u.small, N0 + 5 + a_off);
        let awards = awards_of(&u);
        let mut x = days_in(&u, &awards);
        x.vest = Vest { divisor: u128::from(l.divisor), dust: x.vest.dust };
        x.lin = Some(l);
        // Entries only for a bucket settled through a day from A.
        let entries = if x.first > l.a_day { entries_through(&l, &held, x.first - 1) } else { Vec::new() };
        if !entries.is_empty() {
            x.unvested = port::entries_left(&entries) + extra;
        }
        x.entries = &entries;
        let (port, src) = (Port.settle_days(&x), Src.settle_days(&x));
        prop_assert_eq!(&src, &port);
        prop_assert_eq!(x.unvested + port.award, port.released + port.forfeited + port.unvested);
        prop_assert_eq!(port.forfeit_pool + (port.award - port.issued), x.forfeit_pool + port.forfeited);
        match &port.entries {
            Some(e) => {
                prop_assert!(x.last >= l.a_day);
                prop_assert_eq!(port::entries_left(e), port.unvested);
            }
            None => prop_assert!(x.last < l.a_day),
        }
    }

    /// (a) under vestRule 2 (D181): chain-econ's start over a walk across a
    /// random A (`daily::start_walk`) is the reference's, ported, bit for
    /// bit: each day before A returns by the release before it, and what
    /// the pool holds beyond its entries enters on the day before the
    /// walk's first day, or on A - 1 for a walk that starts before A,
    /// whose earlier days return first, each day from A returning what the
    /// entries release; ForfeitEntries after, and the read and linear days
    /// in the work. A from N0 to N0 + 11 against a walk from N0 + 5 of one
    /// to five days, with `extra` above 0 half the time, draws walks that
    /// start before A and cross it with a pool to enter.
    #[test]
    fn the_linear_start_is_the_references(
        days in proptest::collection::vec(proptest::collection::vec((0u128..5, 0u128..300, 0u8..4), 0..5), 1..6),
        a_off in 0u32..12,
        held in proptest::collection::vec((1u32..95, 1u128..1_000_000 * C), 0..40),
        extra in prop_oneof![Just(0u128), 1u128..10_000 * C],
        bps in 0u16..10_001,
        small in proptest::bool::weighted(0.2),
    ) {
        // A from N0, before the walk's first day N0 + 5, to past its last.
        let l = lin_of(small, N0 + a_off);
        let first = N0 + 5;
        // ForfeitEntries exist once a walk from A has started: settled
        // through the day before this walk's first.
        let entries = if first > l.a_day { entries_through(&l, &held, first - 1) } else { Vec::new() };
        let pool = port::entries_left(&entries) + extra;
        let start: Vec<StartDay> = days
            .iter()
            .enumerate()
            .map(|(i, keys)| StartDay {
                day: first + i as u32,
                issuance_start_day: N0,
                proposer_share_bps: bps,
                vest: Vest { divisor: u128::from(l.divisor), dust: vest_of(small).dust },
                slots: 4 + keys.iter().map(|k| k.0).sum::<u128>(),
                vote_total: keys.iter().map(|k| k.1).sum::<u128>() + 7,
                keys: keys
                    .iter()
                    .enumerate()
                    .map(|(j, k)| StartKey { key: word(j as u32 + 1), blocks: k.0, votes: k.1, step: k.2 })
                    .collect(),
                prices: ModelPrices::L.unit(),
                start_per_key: ModelPrices::L.start_key,
                lin: Some(l),
            })
            .collect();
        let (port, src) =
            (Port.start_walk(0, pool, &entries, &start), Src.start_walk(0, pool, &entries, &start));
        prop_assert_eq!(&src, &port);
        let last = first + days.len() as u32 - 1;
        prop_assert_eq!(port.1.is_some(), last >= l.a_day);
        if let Some(e) = &port.1 {
            prop_assert!(port::entries_left(e) <= pool);
        }
    }
}

/// A random chain: up to four address accounts, each with a key, over
/// some days. A day's blocks are the proposals of the accounts active that
/// day, each voting for the slot before; an account may name a new key,
/// its old one dropped; a gap of days with no block makes the next walk
/// take them all at once; and incident periods are written at random.
/// A day of a plan: who is active, who names a new key, the days of gap
/// before it, and an incident written after it.
type PlanDay = (Vec<bool>, Vec<bool>, u32, Option<(usize, u8)>);

#[derive(Clone, Debug)]
struct Plan {
    accounts: usize,
    days: Vec<PlanDay>,
}

fn plans(incidents: bool) -> impl Strategy<Value = Plan> {
    (2usize..5).prop_flat_map(move |n| {
        let day = (
            proptest::collection::vec(proptest::bool::weighted(0.7), n),
            proptest::collection::vec(proptest::bool::weighted(0.15), n),
            prop_oneof![6 => Just(0u32), 1 => 1u32..5],
            if incidents { proptest::option::weighted(0.2, (0..n, 1u8..4)).boxed() } else { Just(None).boxed() },
        );
        proptest::collection::vec(day, 3..10).prop_map(move |days| Plan { accounts: n, days })
    })
}

fn account(i: usize) -> B32 {
    let mut w = [0u8; 32];
    w[12] = 0xA0;
    w[31] = i as u8;
    w
}

fn seven() -> serde_json::Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let all: serde_json::Value = serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    all["7"].clone()
}

/// Runs a plan on a chain, then a filler account's blocks until the chain
/// has settled through `until`, or a week past its last block.
fn run_plan<'m, M: Money>(m: &'m M, plan: &Plan, one_day: bool, until: Option<u32>) -> Chain<'m, M> {
    let (rules, off) = section7::replay::log_rules(&seven());
    let mut ch = Chain::new(m, rules, off, one_day);
    let mut keys: Vec<u32> = (0..plan.accounts).map(|i| 100 * i as u32 + 1).collect();
    let (mut day, mut last) = (0u64, 0u64);
    for (active, renames, gap, incident) in &plan.days {
        day += u64::from(*gap);
        let mut prev: Option<u64> = None;
        for (n, i) in (0..plan.accounts).filter(|i| active[*i]).take(3).enumerate() {
            let slot = 4 * day + 1 + n as u64;
            // Each block's votes are for the slot before it; the day's
            // first block's, for the day before's last slot, are late votes
            // for an earlier day, which bring a new voter into that day's
            // range (7.3).
            let votes: Vec<(u64, B32, B32, u128)> = match prev.or((day > 0).then(|| 4 * day - 1)) {
                Some(pv) => {
                    (0..plan.accounts).filter(|j| active[*j]).map(|j| (pv, word(keys[j]), account(j), 10)).collect()
                }
                None => Vec::new(),
            };
            let proposer = (account(i), word(keys[i]));
            let mut names = Vec::new();
            if renames[i] {
                names.push((word(keys[i]), None));
                keys[i] += 1;
                names.push((word(keys[i]), Some(account(i))));
            }
            ch.block(slot, proposer, &votes, &names);
            prev = Some(slot);
            last = slot;
        }
        if let (Some((i, step)), Some(_)) = (incident, prev) {
            let o = ch.s.open_day();
            ch.s.write_period(account(*i), o, o + 2, *step);
        }
        day += 1;
    }
    let filler = account(200);
    let target = until.unwrap_or_else(|| ch.clock.day(last + 28) - 2);
    let mut slot = last + 1;
    while ch.s.cursor.finished_day < target && slot < last + 400 {
        ch.block(slot, (filler, word(9_999)), &[], &[]);
        slot += 1;
    }
    ch
}

/// What an account is paid, and what it holds in its own bucket and its
/// keys' buckets.
fn paid_held<M: Money>(ch: &Chain<'_, M>, a: &B32) -> (u128, u128) {
    let st = &ch.s;
    let mut h = 0u128;
    for ((kind, who), x) in &st.balance {
        let mine = *who == *a || st.bucket.keys().any(|(acct, k)| acct == a && holder(acct, k) == *who);
        if mine && (*kind == UNVESTED || *kind == FEE_ACCRUAL) {
            h += x;
        }
    }
    (ch.paid.get(a).copied().unwrap_or(0), h)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// (a) A random chain through the section 7 model, its money the
    /// reference's and chain-econ's: every unit of both walks agrees whole,
    /// and so do every balance, the pools, `issued` and the cursor after.
    /// chain-econ's bookkeeping is asked at each decision too.
    #[test]
    fn random_chains_are_the_references(plan in plans(true)) {
        let (a, b) = (run_plan(&Port, &plan, false, None), run_plan(&Src, &plan, false, None));
        prop_assert_eq!(&a.units, &b.units);
        prop_assert_eq!(&a.s.balance, &b.s.balance);
        prop_assert_eq!(
            (a.s.forfeit_pool, a.s.issued, a.s.cursor, a.s.off_walk),
            (b.s.forfeit_pool, b.s.issued, b.s.cursor, b.s.off_walk)
        );
        prop_assert_eq!(&a.paid, &b.paid);
    }

    /// (c) 7.5: a walk of several days pays each account what walks of a
    /// day each pay it, to the same finished day: the same total paid and
    /// held, the paid part within a base unit a day of each bucket's days
    /// the walk took at once (7.4's bound). No incident, so no forfeit moves
    /// a return to the next walk.
    #[test]
    fn walks_of_days_pay_as_walks_of_a_day(plan in plans(false)) {
        let range = run_plan(&Src, &plan, false, None);
        let f = range.s.cursor.finished_day;
        prop_assume!(f >= N0);
        let daily = run_plan(&Src, &plan, true, Some(f));
        prop_assume!(daily.s.cursor.finished_day == f);
        let mut bound: BTreeMap<B32, u128> = BTreeMap::new();
        for u in &range.units {
            if let Some(rec) = u.get("record") {
                let cycle = section7::replay::int(&rec["cycle"]);
                let first = rec.get("firstDay").map_or(cycle, section7::replay::int);
                *bound.entry(section7::replay::b32(&u["account"])).or_insert(0) += cycle + 1 - first;
            }
        }
        for i in 0..plan.accounts {
            let a = account(i);
            let ((pr, hr), (pd, hd)) = (paid_held(&range, &a), paid_held(&daily, &a));
            prop_assert_eq!(pr + hr, pd + hd, "account {}", i);
            prop_assert!(pr.abs_diff(pd) <= bound.get(&a).copied().unwrap_or(0), "account {}: {} {}", i, pr, pd);
        }
    }
}
