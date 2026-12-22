//! CHAIN-SPEC 7.5's fold (move 4): where a dropped
//! key's bucket folds, on which day, and what an exact fold settles first
//! or at once. Pure functions over the records the caller reads, as the
//! rest of `daily` is; the reference is `settle.py`'s `chunks` (its key
//! bucket arm), `linked_namer`, `fold_bucket`, `_linked_dest_ready`,
//! `_linked_passed`, `_own_next_day` and `fold_own_exact`.
//!
//! **The rule, in every rule set.** When a's authorization no longer
//! names K, key bucket (a, K) folds into a's own bucket. What K earned
//! under a stays a's: a possession proof shows control of the key, not of
//! a's wallet, so an account that names K later starts its own bucket of
//! K from its enrolment day with nothing of a's (vector `foldTheft`).
//! - On the bucket's first day of the walk, when its `lastDay` is before
//!   it, it folds and settles nothing (`key_unit`).
//! - A bucket whose `lastDay` falls inside the walk settles all the walk's
//!   days, pays once, and folds at the next walk's first day.
//! - [L] The one exception: K named by the account a binding or merge
//!   links a to, the account a's payouts reach (`fold_into`'s `receiver`).
//!   The bucket folds into that account's bucket of K on the day d after
//!   its `lastDay`, on either path, exactly (`linked_fold`,
//!   `linked_passed`).
//!
//! An own bucket whose payout reaches another account folds into that
//! account's own bucket the same exact way (`own_next_day`, `own_fold`):
//! on the walk's first day in the settle's walk, and on the account's
//! first pending day in the best-effort walk (`off_roster`).
//!
//! The balances' move itself is `daily::fold`: a step 2 or 3 forfeits `U`
//! first, then the rest of `U` and all of `Phi` move.

use super::work::Prices;
use super::{incident_step, Folded, Incident, SettleCursor, B32};
use crate::vesting::Vesting;
use crate::Error;

/// Where a key bucket whose account no longer names its key folds (7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FoldInto {
    /// Its account's own bucket: in every rule set, whoever names the key.
    Own,
    /// [L] The bucket of the key under this account, the account a
    /// binding or merge links the folding account to, which names the key
    /// at the unit's block. The fold enrolls that bucket on the fold's day
    /// when it has no Bucket record (`lastDay` the day, `cycle` the day
    /// before).
    Linked(B32),
}

/// Where key bucket (`account`, K) folds, given `namer`, the account whose
/// authorization names K at the unit's block if any, and `receiver`, the
/// account `account`'s payouts reach (a bound address's principal, a
/// MERGING or MERGED principal's `mergedInto` and on, at most two steps;
/// the account itself otherwise, and always in rule version 1). Only a
/// namer that is the receiver takes the bucket; any other leaves it in the
/// own bucket (settle.linked_namer). Refused when `account` names K
/// itself: a named key does not fold.
pub fn fold_into(account: &B32, namer: Option<&B32>, receiver: &B32) -> Result<FoldInto, Error> {
    match namer {
        Some(n) if n == account => Err(Error::InvalidRecord),
        Some(n) if n == receiver => Ok(FoldInto::Linked(*n)),
        _ => Ok(FoldInto::Own),
    }
}

/// A key bucket's fold in a unit: its day and where it goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyFold {
    pub day: u32,
    pub into: FoldInto,
}

/// What a key bucket's unit of the settle's walk does (7.5): settle its
/// days `first` to `upto`, then fold, either, both or neither.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyUnit {
    /// The days the unit settles and pays once, `(first, upto)`.
    pub settle: Option<(u32, u32)>,
    /// The fold after them.
    pub fold: Option<KeyFold>,
}

impl KeyUnit {
    /// The unit's own price (7.5's work table), beside the block's shared
    /// reads and the account's turn: `settled` when it settles days, the
    /// days' extras (`settle_days`) on top, and `fold`, or [L]
    /// `fold_linked`, when it folds. A linked fold's `FoldPlan` adds its
    /// own (`FoldPlan::work`).
    pub fn work(&self, p: &Prices) -> u64 {
        let settled = if self.settle.is_some() { p.settled() } else { 0 };
        settled
            + match self.fold {
                None => 0,
                Some(KeyFold { into: FoldInto::Own, .. }) => p.fold(),
                Some(KeyFold { into: FoldInto::Linked(_), .. }) => p.fold_linked(),
            }
    }
}

/// The unit of key bucket (a, K) in a walk whose last day is `last`.
/// `first` is the bucket's first day of the walk: the day after its
/// record's `cycle`, and at least the walk's first. `last_day` is its
/// record's `lastDay`, and `into` is `None` while a's authorization names
/// K at the unit's block, else `fold_into`'s answer.
///
/// The fold's day is f = max(first, lastDay + 1), and a bucket folds only
/// when f is a day of the walk:
/// - into the own bucket, only when f is `first`: it folds and settles
///   nothing, and the own bucket, which comes last in a's walk, vests what
///   folded from that day. A bucket whose `lastDay` falls inside the walk
///   settles all the walk's days and folds at the next walk's first day,
///   since folding inside the walk would vest the balance again in the own
///   bucket over the days the key bucket already walked;
/// - [L] into a linked account's bucket, on f on either path: inside the
///   walk it first settles the days before f (`linked_fold` says what the
///   receiving bucket does).
///
/// A bucket whose first day is past the walk's last does nothing.
pub fn key_unit(first: u32, last_day: u32, last: u32, into: Option<FoldInto>) -> Result<KeyUnit, Error> {
    let f = first.max(last_day.checked_add(1).ok_or(Error::InvalidRecord)?);
    let fold = match into {
        Some(into) if f <= last => match into {
            FoldInto::Linked(_) => Some(KeyFold { day: f, into }),
            FoldInto::Own => (f == first).then_some(KeyFold { day: f, into }),
        },
        _ => None,
    };
    let upto = match fold {
        Some(k) => k.day - 1,
        None => last,
    };
    Ok(KeyUnit { settle: (first <= upto).then_some((first, upto)), fold })
}

/// The incident step a fold on `day` forfeits by (7.2, 7.4): on the walk's
/// first day the step the account's first unit held (`SettleCursor.step`),
/// on a later day its Incident's step on that day.
pub fn fold_step(c: &SettleCursor, day: u32, incident: &Incident) -> Result<u8, Error> {
    if day == c.day {
        return Ok(c.step);
    }
    incident_step(incident, day)
}

/// What a receiving bucket does before an exact fold into it on day d
/// (settle._linked_dest_ready).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DestPrep {
    /// Nothing: it has no record, or its next day is d.
    None,
    /// It settles its days `first` to `last`, d - 1, first, by 7.4 with no
    /// held step (each day's step its Incident's) and pays once, so it
    /// vests the moved balance from d only. It counts a unit's `settled`
    /// price, and its credits are the walk's: the settle's walk gives it
    /// `maxPayoutCredits` and the day's credits, the best-effort walk its
    /// own.
    Settle { first: u32, last: u32 },
    /// It starts on d: its record's `cycle` becomes d - 1.
    StartAt { cycle: u32 },
}

/// The receiving bucket's step before a fold into it on `day`, from its
/// record's `cycle` (`None` for no record). A record's next day is
/// `cycle + 1`; like the reference, a `cycle` of 0 is read as that too.
pub fn linked_dest(dest_cycle: Option<u32>, day: u32) -> Result<DestPrep, Error> {
    let Some(cycle) = dest_cycle else { return Ok(DestPrep::None) };
    let next = cycle.checked_add(1).ok_or(Error::InvalidRecord)?;
    Ok(if next < day {
        DestPrep::Settle { first: next, last: day - 1 }
    } else if cycle >= day {
        DestPrep::StartAt { cycle: day.checked_sub(1).ok_or(Error::InvalidRecord)? }
    } else {
        DestPrep::None
    })
}

/// What an exact fold on day d settles around the move: the receiving
/// bucket's days before d, first, or the moved part's days after d, at
/// once (`linked_passed`), at most one of the two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FoldPlan {
    /// Before the move.
    pub dest: DestPrep,
    /// After it: the moved part's days `(d + 1, last)`, settled at once.
    pub passed: Option<(u32, u32)>,
}

impl FoldPlan {
    /// [L] What an exact fold adds to its unit's price: `settled` for a
    /// receiving bucket that settles its days first (those days' extras,
    /// `settle_days`, on top), and on the passed path `fold_passed`, with
    /// `closed_form` when its days are 2 or more.
    pub fn work(&self, p: &Prices) -> u64 {
        let dest = match self.dest {
            DestPrep::Settle { .. } => p.settled(),
            DestPrep::None | DestPrep::StartAt { .. } => 0,
        };
        dest + match self.passed {
            None => 0,
            Some((lo, hi)) => p.fold_passed() + if hi > lo { p.closed_form() } else { 0 },
        }
    }
}

/// [L] A linked key fold on `day` into (to, K): `dest_cycle` is (to, K)'s
/// record's `cycle`, `None` for none, `dest_passed` whether the walk has
/// passed `to` (listed below the account it is in), and `last` the walk's
/// last day. A receiving bucket the walk has not passed prepares
/// (`linked_dest`) and is walked later in this walk, releasing what moved
/// from `day`. One it has passed has its days settled to `last`: the moved
/// part's days `day + 1` to `last` settle at once, when there are any.
pub fn linked_fold(dest_cycle: Option<u32>, dest_passed: bool, day: u32, last: u32) -> Result<FoldPlan, Error> {
    if !dest_passed {
        return Ok(FoldPlan { dest: linked_dest(dest_cycle, day)?, passed: None });
    }
    let passed = (last > day).then_some((day + 1, last));
    Ok(FoldPlan { dest: DestPrep::None, passed })
}

/// Where the walk under way stands against an account: its first and last
/// days, and whether it has passed the account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WalkAt {
    pub first: u32,
    pub last: u32,
    pub passed: bool,
}

/// [L] The first day the next settle of an own bucket takes
/// (settle._own_next_day): the day after its record's `cycle`; for no
/// record, or one whose `cycle` is 0 (a switch reset it, 3.6), the walk's
/// first day when the walk under way has not passed the account, the day
/// after the walk when it has, and with no walk under way the day after
/// `finished_day`.
pub fn own_next_day(own_cycle: Option<u32>, walk: Option<WalkAt>, finished_day: u32) -> Result<u32, Error> {
    let next = match (own_cycle.filter(|c| *c != 0), walk) {
        (Some(c), _) => c.checked_add(1),
        (None, Some(w)) if w.passed => w.last.checked_add(1),
        (None, Some(w)) => Some(w.first),
        (None, None) => finished_day.checked_add(1),
    };
    next.ok_or(Error::InvalidRecord)
}

/// [L] An own bucket's exact fold on `day` into the receiving account's
/// own bucket (settle.fold_own_exact), with `next_day` that bucket's
/// `own_next_day` and `dest_cycle` its record's `cycle`. One whose next
/// settle starts before `day`, a rejoin's pending days, settles them first
/// (`linked_dest`), so it vests the moved balance from `day` only. One
/// whose next settle starts after `day + 1`, which the walk has passed,
/// has the moved part's days `day + 1` to `next_day - 1` settled at once
/// and is paid once (`linked_passed`). Both walks use it: the settle's on
/// its walk's first day, the best-effort walk on the account's first
/// pending day.
pub fn own_fold(next_day: u32, day: u32, dest_cycle: Option<u32>) -> Result<FoldPlan, Error> {
    let dest = if next_day < day { linked_dest(dest_cycle, day)? } else { DestPrep::None };
    let after = day.checked_add(1).ok_or(Error::InvalidRecord)?;
    let passed = (next_day > after).then(|| (after, next_day - 1));
    Ok(FoldPlan { dest, passed })
}

/// What the moved part settles over its days after the fold (7.5, the
/// passed path): released and forfeited by the closed form, the rest kept
/// in the receiving bucket.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Passed {
    /// Its days, `(d + 1, last)`.
    pub first: u32,
    pub last: u32,
    /// The release, which the receiving bucket pays once with `fees`.
    pub released: u128,
    /// From the receiving account's first step 2 or 3 day among them, all
    /// that was left, to FORFEIT_POOL.
    pub forfeited: u128,
    /// What stays unvested in the receiving bucket.
    pub kept: u128,
    /// The moved fees, paid with the release.
    pub fees: u128,
    /// Whether the closed form's price applies: the days are 2 or more.
    pub closed_form: bool,
}

impl Passed {
    /// The receiving account's one payout: the release and the moved fees.
    pub fn payout(&self) -> Result<u128, Error> {
        self.released.checked_add(self.fees).ok_or(Error::Overflow)
    }
}

/// [L] The passed path (settle._linked_passed): what `moved` (the fold's
/// `daily::fold` result) settles over `first` to `last` of the receiving
/// bucket, `first` the fold's day plus 1. `forfeit_day` is the receiving
/// account's first day among them at step 2 or 3, read with no held step
/// (each day its Incident's), `None` for none. The days before it vest by
/// the closed form (`Vesting::vest_days`), and it forfeits all that is
/// left; with none, the rest is kept. The receiving bucket's balances
/// lose the release, the forfeit and the fees, FORFEIT_POOL gains the
/// forfeit, the account is paid `payout` once, and the bucket's `cycle`
/// becomes `last` when it is below. Refused for no day, or a forfeit day
/// outside the days.
pub fn linked_passed(
    moved: &Folded,
    first: u32,
    last: u32,
    forfeit_day: Option<u32>,
    vesting: &Vesting,
) -> Result<Passed, Error> {
    if first == 0 || last < first || forfeit_day.is_some_and(|d| d < first || d > last) {
        return Err(Error::InvalidRecord);
    }
    let end = match forfeit_day {
        Some(d) => d,
        None => last.checked_add(1).ok_or(Error::InvalidRecord)?,
    };
    let v = vesting.vest_days(moved.unvested, end - first);
    let forfeited = if forfeit_day.is_some() { v.left } else { 0 };
    Ok(Passed {
        first,
        last,
        released: v.released,
        forfeited,
        kept: v.left - forfeited,
        fees: moved.fees,
        // The reference prices the closed form by the days' count, d + 1
        // to last, not by the days vested before a forfeit.
        closed_form: last - first >= 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(i: u8) -> B32 {
        [i; 32]
    }

    /// In every rule set a dropped key's bucket stays with its account,
    /// whoever names the key; only the account a binding or merge links it
    /// to takes it. Mutant (vector foldTheft's): `Some(n) => Linked(n)`
    /// for any namer, which gives B the key's bucket under A.
    #[test]
    fn a_fold_stays_with_its_account() {
        let (a, b, p) = (k(1), k(2), k(3));
        assert_eq!(fold_into(&a, None, &a), Ok(FoldInto::Own));
        assert_eq!(fold_into(&a, Some(&b), &a), Ok(FoldInto::Own), "another namer takes nothing");
        assert_eq!(fold_into(&a, Some(&b), &p), Ok(FoldInto::Own), "nor one the payouts do not reach");
        assert_eq!(fold_into(&a, Some(&p), &p), Ok(FoldInto::Linked(p)), "[L] the linked namer");
        assert_eq!(fold_into(&a, None, &p), Ok(FoldInto::Own), "[L] linked, the key named by none");
        assert_eq!(fold_into(&a, Some(&a), &a), Err(Error::InvalidRecord), "a named key does not fold");
    }

    /// The fold's day and what the unit settles first. Mutants: an own
    /// fold inside the walk (vector foldWalk own's and move's), and a
    /// linked fold that waits a walk when it is not the bucket's first day
    /// (foldWalk linked's).
    #[test]
    fn the_folds_day() {
        let (n, m) = (20_770, 20_772);
        let own = Some(FoldInto::Own);
        let linked = Some(FoldInto::Linked(k(3)));
        // Its lastDay before the walk: it folds on its first day and
        // settles nothing, whichever account takes it.
        let first = KeyUnit { settle: None, fold: Some(KeyFold { day: n, into: FoldInto::Own }) };
        assert_eq!(key_unit(n, n - 1, m, own), Ok(first));
        assert_eq!(key_unit(n, n - 5, m, own), Ok(first));
        let l = key_unit(n, n - 1, m, linked).unwrap();
        assert_eq!((l.settle, l.fold.map(|f| f.day)), (None, Some(n)));
        // Its lastDay inside the walk: into the own bucket it settles the
        // walk's days and folds at the next walk; [L] into a linked one it
        // settles the days before lastDay + 1 and folds on it.
        assert_eq!(key_unit(n, n + 1, m, own), Ok(KeyUnit { settle: Some((n, m)), fold: None }));
        assert_eq!(
            key_unit(n, n + 1, m, linked),
            Ok(KeyUnit { settle: Some((n, n + 1)), fold: Some(KeyFold { day: n + 2, into: FoldInto::Linked(k(3)) }) })
        );
        // The next walk: its first day is past lastDay, and it folds.
        assert_eq!(
            key_unit(m + 1, n + 1, m + 1, own),
            Ok(KeyUnit { settle: None, fold: Some(KeyFold { day: m + 1, into: FoldInto::Own }) })
        );
        // lastDay at the walk's last day or later: no fold this walk.
        for into in [own, linked] {
            assert_eq!(key_unit(n, m, m, into), Ok(KeyUnit { settle: Some((n, m)), fold: None }));
        }
        // A named key settles its days.
        assert_eq!(key_unit(n, n - 1, m, None), Ok(KeyUnit { settle: Some((n, m)), fold: None }));
        // A bucket whose first day is past the walk does nothing.
        assert_eq!(key_unit(m + 1, n - 1, m, own), Ok(KeyUnit { settle: None, fold: None }));
        assert_eq!(key_unit(n, u32::MAX, m, own), Err(Error::InvalidRecord));
    }

    /// 7.5's work table, rule version 1's and [L] rule set
    /// L's: a key bucket folded into its own bucket 29,600 ([L] 4,000), a
    /// linked fold 33,300 ([L] 4,500), the passed path 3,700 ([L] 500) and
    /// the closed form's 1,500. foldLog's units under L: 4,000 a fold, and
    /// 8,500 for the block's first, its shared reads and the account's
    /// turn beside it.
    #[test]
    fn the_folds_prices() {
        let (v1, l) = (Prices::V1, Prices::L);
        let own = KeyUnit { settle: None, fold: Some(KeyFold { day: 9, into: FoldInto::Own }) };
        assert_eq!((own.work(&v1), own.work(&l)), (29_600, 4_000));
        assert_eq!(l.chunk() + l.account() + own.work(&l), 8_500);
        let linked = KeyUnit { settle: Some((7, 8)), fold: Some(KeyFold { day: 9, into: FoldInto::Linked(k(3)) }) };
        assert_eq!((linked.work(&v1), linked.work(&l)), (22_700 + 33_300, 3_500 + 4_500));
        let settles = KeyUnit { settle: Some((7, 9)), fold: None };
        assert_eq!((settles.work(&l), KeyUnit { settle: None, fold: None }.work(&l)), (3_500, 0));
        let plan = |dest, passed| FoldPlan { dest, passed };
        assert_eq!(plan(DestPrep::Settle { first: 1, last: 2 }, None).work(&v1), 22_700);
        assert_eq!(plan(DestPrep::StartAt { cycle: 1 }, None).work(&l), 0);
        assert_eq!(plan(DestPrep::None, Some((5, 6))).work(&v1), 3_700 + 1_500);
        assert_eq!(plan(DestPrep::None, Some((5, 6))).work(&l), 500 + 1_500);
        assert_eq!(plan(DestPrep::None, Some((5, 5))).work(&l), 500, "one day: no closed form");
    }

    #[test]
    fn the_folds_step() {
        let c = SettleCursor { day: 20_770, step: 2, ..SettleCursor::default() };
        let rec = Incident { from_day: 20_771, to_day: 20_771, step: 3, ..Incident::default() };
        assert_eq!(fold_step(&c, 20_770, &rec), Ok(2), "the walk's first day: the held step");
        assert_eq!(fold_step(&c, 20_771, &rec), Ok(3));
        assert_eq!(fold_step(&c, 20_772, &rec), Ok(0));
    }

    /// The receiving bucket before an exact fold on d. Mutant: settling
    /// the days to d (`last: day`), which vests the moved balance on d
    /// twice.
    #[test]
    fn the_receiving_bucket_first() {
        let d = 20_775;
        assert_eq!(linked_dest(None, d), Ok(DestPrep::None));
        assert_eq!(linked_dest(Some(d - 4), d), Ok(DestPrep::Settle { first: d - 3, last: d - 1 }));
        assert_eq!(linked_dest(Some(d - 2), d), Ok(DestPrep::Settle { first: d - 1, last: d - 1 }));
        assert_eq!(linked_dest(Some(d - 1), d), Ok(DestPrep::None), "its next day is d");
        assert_eq!(linked_dest(Some(d), d), Ok(DestPrep::StartAt { cycle: d - 1 }), "it starts on d");
        assert_eq!(linked_dest(Some(d + 3), d), Ok(DestPrep::StartAt { cycle: d - 1 }));
        assert_eq!(linked_dest(Some(u32::MAX), d), Err(Error::InvalidRecord));
        // A linked key fold: a passed destination settles the moved part
        // after d at once, one not passed prepares and is walked later.
        assert_eq!(
            linked_fold(Some(d - 3), false, d, d + 2),
            Ok(FoldPlan { dest: DestPrep::Settle { first: d - 2, last: d - 1 }, passed: None })
        );
        assert_eq!(
            linked_fold(Some(d + 2), true, d, d + 2),
            Ok(FoldPlan { dest: DestPrep::None, passed: Some((d + 1, d + 2)) })
        );
        assert_eq!(
            linked_fold(Some(d), true, d, d),
            Ok(FoldPlan { dest: DestPrep::None, passed: None }),
            "no day after d"
        );
    }

    /// An own bucket's exact fold, on both paths. Mutants: the rejoin's
    /// pending days left unsettled (`dest` always `None`), and the passed
    /// part paid at the next walk (`passed` always `None`).
    #[test]
    fn an_own_bucket_folds_exactly() {
        let (n, m) = (20_770, 20_773);
        // The next day of the receiving own bucket.
        assert_eq!(own_next_day(Some(n - 4), None, n - 1), Ok(n - 3));
        let before = WalkAt { first: n, last: m, passed: false };
        let after = WalkAt { passed: true, ..before };
        assert_eq!(own_next_day(None, Some(before), n - 1), Ok(n));
        assert_eq!(own_next_day(Some(0), Some(after), n - 1), Ok(m + 1), "a reset record reads as none");
        assert_eq!(own_next_day(None, None, n - 1), Ok(n));
        // A rejoin's pending days settle first.
        assert_eq!(
            own_fold(n - 3, n, Some(n - 4)),
            Ok(FoldPlan { dest: DestPrep::Settle { first: n - 3, last: n - 1 }, passed: None })
        );
        // The walk has passed it: the moved part's days to its next start.
        assert_eq!(own_fold(m + 1, n, Some(m)), Ok(FoldPlan { dest: DestPrep::None, passed: Some((n + 1, m)) }));
        // Its next day is the fold's or the one after: nothing around it.
        for next in [n, n + 1] {
            assert_eq!(own_fold(next, n, Some(next - 1)), Ok(FoldPlan { dest: DestPrep::None, passed: None }));
        }
    }

    /// The passed path conserves the moved part exactly: released,
    /// forfeited and kept add up to it, unit for unit, and the days before
    /// a forfeit vest by the closed form. Mutants: the forfeit counted from
    /// the day after (`end = d + 1`), and the kept part also forfeited.
    #[test]
    fn the_passed_part() {
        let v = Vesting::V1;
        let one = 1_000_000_000_000_000_000u128;
        let moved = Folded { forfeited: 0, unvested: 3_708 * one + 7, fees: 5, forfeit_pool: 0 };
        let p = linked_passed(&moved, 20_771, 20_772, None, &v).unwrap();
        let two = v.vest_days(moved.unvested, 2);
        assert_eq!((p.released, p.forfeited, p.kept, p.fees, p.closed_form), (two.released, 0, two.left, 5, true));
        assert_eq!(p.payout(), Ok(two.released + 5));
        assert_eq!(p.released + p.forfeited + p.kept, moved.unvested);
        // One day is the daily step, no closed form.
        let p = linked_passed(&moved, 20_771, 20_771, None, &v).unwrap();
        assert_eq!((p.released, p.closed_form), (v.release(moved.unvested), false));
        // A step 2 or 3 on the second day: the first day vests, then all
        // the rest goes.
        let p = linked_passed(&moved, 20_771, 20_773, Some(20_772), &v).unwrap();
        assert_eq!(
            (p.released, p.forfeited, p.kept),
            (v.release(moved.unvested), moved.unvested - v.release(moved.unvested), 0)
        );
        // On the first day: nothing vests.
        let p = linked_passed(&moved, 20_771, 20_773, Some(20_771), &v).unwrap();
        assert_eq!((p.released, p.forfeited, p.kept), (0, moved.unvested, 0));
        for (first, last, ff) in
            [(20_771, 20_770, None), (0, 3, None), (20_771, 20_773, Some(20_774)), (20_771, 20_773, Some(20_770))]
        {
            assert_eq!(linked_passed(&moved, first, last, ff, &v), Err(Error::InvalidRecord), "{first} {last} {ff:?}");
        }
        // The forfeit day as chain-exec reads it, the receiving account's
        // Incident with no held step (`forfeit_day(None, ...)`): a step 2
        // period from the second day forfeits from there; a step 1 one, or
        // one that ends before the days, forfeits nothing.
        let (first, last) = (20_771, 20_774);
        let step2 = Incident { from_day: 20_772, to_day: 20_800, step: 2, ..Incident::default() };
        let ff = crate::daily::forfeit_day(None, 20_770, &step2, first, last);
        assert_eq!(ff, Some(20_772));
        let p = linked_passed(&moved, first, last, ff, &v).unwrap();
        assert_eq!((p.released, p.kept), (v.release(moved.unvested), 0));
        for rec in [Incident { step: 1, ..step2 }, Incident { from_day: 20_700, to_day: 20_770, ..step2 }] {
            let ff = crate::daily::forfeit_day(None, 20_770, &rec, first, last);
            assert_eq!(ff, None);
            let p = linked_passed(&moved, first, last, ff, &v).unwrap();
            assert_eq!((p.forfeited, p.released + p.kept), (0, moved.unvested));
        }
    }
}
