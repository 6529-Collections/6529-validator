//! CHAIN-SPEC 7.5's leavers and off-roster list
//! (move 4), with 7.4's vestDust close: pure functions over the records
//! the caller reads, as the rest of `daily` is. The reference is
//! `settle.py`'s `chunks` (its own bucket arm and the close),
//! `_to_off_roster`, `_from_off_roster`, `_finish`'s top-up and
//! `off_roster_walk`.
//!
//! ```text
//! OffRosterAt[uint32 i] = (bytes32 account)       i below OffRosterWalk.count
//! OffRosterAccount[bytes32 account] = (uint32 place)   its index plus 1
//! OffRosterWalk = (uint32 count, uint32 next, uint32 left)
//! ```
//!
//! **Leavers.** An account whose list holds only its own bucket is off the
//! roster: its keys left and folded. Its own bucket's unit in the settle's
//! walk leaves it unsettled (`own_unit`), its record starting at the walk's
//! first day (`leave_record`), and the unit that closes the account sends
//! it to the end of the off-roster list (`close_account`, `push`).
//!
//! **The best-effort walk** settles that list apart from the settle's
//! walk, which never waits for it: a pass takes the list once in order,
//! each unit one account's own bucket's pending days to `finishedDay` by
//! the closed form, paid once (`off_unit`). Each walk's finish lets it take
//! `ceil(count / offRosterSettleDays)` more accounts (`top_up`).

use super::work::Prices;
use super::{Credits, B32};
use crate::Error;

/// An own bucket's unit in the settle's walk (7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnUnit {
    /// [L] Its payout reaches another account, `into`: it folds into that
    /// account's own bucket, exactly (`folds::own_fold`), on the walk's
    /// first day.
    Fold { into: B32 },
    /// Only its own bucket is left: the account has left, and its own
    /// bucket goes to the off-roster list unsettled (`leave_record`), at a
    /// leaver's price. The best-effort walk pays it.
    Leave,
    /// 7.4 over its days `first` to `last`, paid once.
    Settle { first: u32, last: u32 },
    /// Its days are settled already: nothing.
    Idle,
}

impl OwnUnit {
    /// The unit's own price (7.5's work table), beside the block's shared
    /// reads and the account's turn: [L] `fold_linked` for a fold, its
    /// `FoldPlan` adding its own; `leave` for a leaver; `settled` for a
    /// settle, its days' extras (`settle_days`) on top.
    pub fn work(&self, p: &Prices) -> u64 {
        match self {
            OwnUnit::Fold { .. } => p.fold_linked(),
            OwnUnit::Leave => p.leave(),
            OwnUnit::Settle { .. } => p.settled(),
            OwnUnit::Idle => 0,
        }
    }
}

/// The unit of `account`'s own bucket in a walk whose last day is `last`:
/// `receiver` the account its payouts reach (itself in rule version 1),
/// `buckets` its SettleAccount's count, own bucket included, and `first`
/// its own bucket's first day of the walk (the day after its record's
/// `cycle`, or the walk's first for none). A fold comes first, then a
/// leaver.
pub fn own_unit(account: &B32, receiver: &B32, buckets: u32, first: u32, last: u32) -> Result<OwnUnit, Error> {
    if buckets == 0 {
        return Err(Error::InvalidRecord);
    }
    Ok(if receiver != account {
        OwnUnit::Fold { into: *receiver }
    } else if buckets == 1 {
        OwnUnit::Leave
    } else if first <= last {
        OwnUnit::Settle { first, last }
    } else {
        OwnUnit::Idle
    })
}

/// The own Bucket record a leaver writes: the record's `cycle` `walk_first
/// - 1` when it has none, so its pending days start at the walk's first,
/// every other field 0; `None` when it has one, which stays.
pub fn leave_record(own_cycle: Option<u32>, walk_first: u32) -> Result<Option<u32>, Error> {
    match own_cycle {
        Some(_) => Ok(None),
        None => walk_first.checked_sub(1).map(Some).ok_or(Error::InvalidRecord),
    }
}

/// What the unit that closes an account (its own bucket's, index 0) does
/// with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Close {
    /// It keeps its place: the walk moves on to the next index.
    Next,
    /// Only its own bucket is left, with no record: it leaves the settle's
    /// list, keeping the walk's ranges.
    Removed,
    /// Only its own bucket is left and it holds something: it leaves the
    /// settle's list as a removed account does and joins the end of the
    /// off-roster list (`OffRosterWalk::push`), unless it kept its place
    /// there through a switch's deletion (3.6).
    OffRoster,
}

/// How the unit at index 0 closes an account whose list holds `buckets`
/// (own bucket included) after the unit, with `own_record` whether its own
/// bucket has a Bucket record.
pub fn close_account(buckets: u32, own_record: bool) -> Result<Close, Error> {
    Ok(match buckets {
        0 => return Err(Error::InvalidRecord),
        1 if own_record => Close::OffRoster,
        1 => Close::Removed,
        _ => Close::Next,
    })
}

/// Whether an account the settle lists again leaves the off-roster list:
/// when it is on it, unless a switch's deletion runs (3.6), through which
/// it keeps its place; the best-effort walk removes it when it next takes
/// that place (`OffUnit::Leave`).
pub fn listing_leaves_off_roster(on_off_roster: bool, switch_under_way: bool) -> bool {
    on_off_roster && !switch_under_way
}

/// `OffRosterWalk`, all zero when absent.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OffRosterWalk {
    /// The off-roster list's length.
    pub count: u32,
    /// The place the best-effort walk takes next, from 0 to `count` in a
    /// pass.
    pub next: u32,
    /// How many more accounts it takes before the next walk's finish adds
    /// to it.
    pub left: u32,
}

/// One entry a removal moves: `OffRosterAt[to]` takes `OffRosterAt[from]`'s
/// account, and that account's `OffRosterAccount` becomes `to + 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffMove {
    pub from: u32,
    pub to: u32,
}

/// What a removal writes, in order: up to two moves, then
/// `OffRosterAt[deleted]`, the old last place, goes with the leaving
/// account's `OffRosterAccount`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OffMoves {
    pub moves: [Option<OffMove>; 2],
    pub deleted: u32,
}

/// An `OffRosterAccount` place, its index plus 1, so no record is all zero
/// (4.1).
pub fn place_of(index: u32) -> Result<u32, Error> {
    index.checked_add(1).ok_or(Error::InvalidRecord)
}

/// The index an `OffRosterAccount` place names. Refused for 0, which no
/// record holds.
pub fn index_of(place: u32) -> Result<u32, Error> {
    place.checked_sub(1).ok_or(Error::InvalidRecord)
}

impl OffRosterWalk {
    /// The record to store: `None`, no record, when the list is empty and
    /// the walk has nothing left to take.
    pub fn record(&self) -> Option<OffRosterWalk> {
        (self.count != 0 || self.left != 0).then_some(*self)
    }

    /// An account joins the end of the list: returns its index, at which
    /// `OffRosterAt` names it, its `OffRosterAccount` `place_of` it.
    pub fn push(&mut self) -> Result<u32, Error> {
        let i = self.count;
        self.count = i.checked_add(1).ok_or(Error::InvalidRecord)?;
        Ok(i)
    }

    /// The account at index `i` leaves the list, keeping the pass's order
    /// (settle._from_off_roster). The walk has taken the places below
    /// `next` in this pass and not those from it. A place it has not taken
    /// gets the list's last account. A place it has taken gets the last
    /// one it took, at `next - 1`; that place gets the list's last
    /// account, and `next` falls by one. So no account the pass has not
    /// taken moves where it has, and none it has taken moves where it has
    /// not. `next` and `left` stay within the shorter list.
    pub fn remove(&mut self, i: u32) -> Result<OffMoves, Error> {
        let last = self.count.checked_sub(1).filter(|l| i <= *l).ok_or(Error::InvalidRecord)?;
        let (mut i, mut next) = (i, self.next.min(self.count));
        let mut moves = [None, None];
        if i < next {
            if i != next - 1 {
                moves[0] = Some(OffMove { from: next - 1, to: i });
            }
            i = next - 1;
            next -= 1;
        }
        if i != last {
            moves[1] = Some(OffMove { from: last, to: i });
        }
        *self = OffRosterWalk { count: last, next: next.min(last), left: self.left.min(last) };
        Ok(OffMoves { moves, deleted: last })
    }

    /// A walk's finish (settle._finish): with a list, a pass that has
    /// reached its end starts again from 0, and the walk may take
    /// `ceil(count / settle_days)` more accounts, up to the list's length.
    /// Refused for `settle_days` 0, which 3.2 refuses.
    pub fn top_up(&mut self, settle_days: u16) -> Result<(), Error> {
        if settle_days == 0 {
            return Err(Error::InvalidRecord);
        }
        if self.count != 0 {
            if self.next >= self.count {
                self.next = 0;
            }
            let more = self.count.div_ceil(u32::from(settle_days));
            self.left = self.count.min(self.left.saturating_add(more));
        }
        Ok(())
    }

    /// Whether the walk has an account to take: some `left`, and `next`
    /// inside the list.
    pub fn may_take(&self) -> bool {
        self.left != 0 && self.next < self.count
    }

    /// The walk moves past the account at `next`: one passed over, or one
    /// its unit settled that stays on the list.
    pub fn advance(&mut self) -> Result<(), Error> {
        if self.next >= self.count {
            return Err(Error::InvalidRecord);
        }
        self.next += 1;
        Ok(())
    }

    /// After a unit, `left` is what it was before the unit, `left_before`,
    /// less one when the unit counted, within the list's length: a removal
    /// shortens the list, never what is left beyond it.
    pub fn unit_done(&mut self, left_before: u32, counted: bool) -> Result<(), Error> {
        let left = left_before.checked_sub(u32::from(counted)).ok_or(Error::InvalidRecord)?;
        self.left = left.min(self.count);
        Ok(())
    }
}

/// What the best-effort walk's unit does with the account at `next`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OffUnit {
    /// It is back on the settle's list, through a switch (3.6), or its own
    /// bucket is gone with the switch's deletion: it leaves the off-roster
    /// list (`OffRosterWalk::remove`). Not counted.
    Leave,
    /// Settled through `finishedDay` already, as an account that came to
    /// the list during the walk is: passed over (`advance`). Not counted.
    Pass,
    /// Its own bucket's pending days, `first` to `last`, `finishedDay`, by
    /// 7.4 with each day's step its Incident's and the closed form over the
    /// days with no award, paid once with the walk's own credits
    /// (`credits`). Counted.
    Settle { first: u32, last: u32 },
    /// [L] Its payout reaches `into`: its own bucket folds into `into`'s on
    /// its first pending day, `day`, exactly (`folds::own_fold`), by the
    /// step its Incident gives that day, with the walk's own credits.
    /// Counted.
    FoldOwn { day: u32, into: B32 },
}

impl OffUnit {
    /// Whether the unit counts against `left`.
    pub fn counted(&self) -> bool {
        matches!(self, OffUnit::Settle { .. } | OffUnit::FoldOwn { .. })
    }

    /// The unit's price (7.5's work table): `off_block` for the block's
    /// first unit of the walk, the account's turn, and `settled` for a
    /// settle, its days' extras (`settle_days`) on top, or [L]
    /// `fold_linked` for a fold, its `FoldPlan` adding its own.
    pub fn work(&self, p: &Prices, first_in_block: bool) -> u64 {
        let block = if first_in_block { p.off_block() } else { 0 };
        block
            + p.account()
            + match self {
                OffUnit::Leave | OffUnit::Pass => 0,
                OffUnit::Settle { .. } => p.settled(),
                OffUnit::FoldOwn { .. } => p.fold_linked(),
            }
    }
}

/// The best-effort walk's unit of `account`: `on_settle_list` whether it
/// has a SettleAccount record, `own_cycle` its own Bucket record's `cycle`
/// (`None` for no record), `finished_day` SettleCursor's, and `receiver`
/// the account its payouts reach. A record whose `cycle` a switch reset to
/// 0 (3.6) has no pending day before `finished_day`.
pub fn off_unit(
    account: &B32,
    on_settle_list: bool,
    own_cycle: Option<u32>,
    finished_day: u32,
    receiver: &B32,
) -> Result<OffUnit, Error> {
    let cycle = match own_cycle {
        Some(c) if !on_settle_list => c,
        _ => return Ok(OffUnit::Leave),
    };
    if cycle >= finished_day {
        return Ok(OffUnit::Pass);
    }
    let first = if cycle != 0 { cycle + 1 } else { finished_day };
    Ok(if receiver != account {
        OffUnit::FoldOwn { day: first, into: *receiver }
    } else {
        OffUnit::Settle { first, last: finished_day }
    })
}

/// The best-effort walk's credits for one unit: `maxPayoutCredits` for the
/// account and as many for the day, outside `maxSettleCredits`.
pub fn off_credits(max_payout_credits: u16) -> Credits {
    Credits { account: max_payout_credits, day: u32::from(max_payout_credits) }
}

/// 7.5: the best-effort walk's share of a block's system budget,
/// `offRosterWorkBps` of it, as the reference rounds it: `offRosterWorkBps
/// x systemWorkBps x maxRu`, section 6's `maxRu`, over 10,000 twice. The
/// product is below 2^96, so only the result's u64 can overflow.
///
/// Assumption: it cannot. 3.2 holds `offRosterWorkBps` (0x090B) to 1 to
/// 10,000 and `systemWorkBps` (0x0801) to at most 10,000 (chain-tx's
/// `rule_faults`), so the share is at most `maxRu`. A share past a u64,
/// which only values outside those ranges give, is refused
/// (`InvalidRecord`), as the crate refuses every state no valid rule set
/// reaches.
pub fn off_roster_share(off_roster_work_bps: u16, system_work_bps: u16, max_ru: u64) -> Result<u64, Error> {
    let x = u128::from(off_roster_work_bps) * u128::from(system_work_bps) * u128::from(max_ru);
    u64::try_from(x / 10_000 / 10_000).map_err(|_| Error::InvalidRecord)
}

/// Whether the best-effort walk's next unit runs in a block whose walk has
/// run `units` for `used` RU: none while a switch's deletion runs (3.6);
/// otherwise while it has an account to take (`may_take`), its work is
/// below `cap`, the lesser of its share and the room the block's other
/// steps left, and it has run fewer than `systemChunkItems` units. Unlike
/// the settle's walk, its first unit waits for the room too.
pub fn off_unit_may_start(
    walk: &OffRosterWalk,
    units: u64,
    used: u64,
    cap: u64,
    chunk_items: u64,
    switch_under_way: bool,
) -> bool {
    !switch_under_way && walk.may_take() && used < cap && units < chunk_items
}

/// 7.4's vestDust close: an off-roster own bucket that its walk's unit
/// leaves holding nothing (`unvested` and `fees` 0), with no claimable,
/// its last dust released to its holder, loses its Bucket record, and the
/// account leaves the list in that unit. The dust is paid as release, so
/// no unit is lost.
pub fn dust_closes(unvested: u128, fees: u128, claimable: u128) -> bool {
    unvested == 0 && fees == 0 && claimable == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(i: u8) -> B32 {
        [i; 32]
    }

    /// The own bucket's unit: a fold first, then a leaver. Mutant: a
    /// leaver settled in the walk (`buckets == 1` read after `first <=
    /// last`), which pays the off-roster account in the settle's walk.
    #[test]
    fn an_own_bucket_in_the_walk() {
        let (a, p) = (k(1), k(2));
        let (n, m) = (20_770, 20_772);
        assert_eq!(own_unit(&a, &p, 1, n, m), Ok(OwnUnit::Fold { into: p }));
        assert_eq!(own_unit(&a, &a, 1, n, m), Ok(OwnUnit::Leave));
        assert_eq!(own_unit(&a, &a, 3, n, m), Ok(OwnUnit::Settle { first: n, last: m }));
        assert_eq!(own_unit(&a, &a, 3, m + 1, m), Ok(OwnUnit::Idle));
        assert_eq!(own_unit(&a, &a, 0, n, m), Err(Error::InvalidRecord));
        // A leaver's record starts at the walk's first day; one it has
        // stays.
        assert_eq!(leave_record(None, n), Ok(Some(n - 1)));
        assert_eq!(leave_record(Some(n - 9), n), Ok(None));
        assert_eq!(leave_record(None, 0), Err(Error::InvalidRecord));
        // The close.
        assert_eq!(close_account(1, true), Ok(Close::OffRoster));
        assert_eq!(close_account(1, false), Ok(Close::Removed));
        assert_eq!(close_account(2, true), Ok(Close::Next));
        assert_eq!(close_account(0, false), Err(Error::InvalidRecord));
        assert!(listing_leaves_off_roster(true, false));
        assert!(!listing_leaves_off_roster(true, true) && !listing_leaves_off_roster(false, false));
    }

    /// 7.5's work table: a leaver 7,400 ([L] 1,000), the list
    /// once a block it is walked 3,700 ([L] 500), an account's turn 14,800
    /// ([L] 2,000), a bucket settled 22,700 ([L] 3,500), [L] an own bucket
    /// folded 33,300 ([L] 4,500).
    #[test]
    fn the_prices() {
        let (v1, l) = (Prices::V1, Prices::L);
        assert_eq!((OwnUnit::Leave.work(&v1), OwnUnit::Leave.work(&l)), (7_400, 1_000));
        let p = k(2);
        assert_eq!((OwnUnit::Fold { into: p }.work(&v1), OwnUnit::Fold { into: p }.work(&l)), (33_300, 4_500));
        assert_eq!((OwnUnit::Settle { first: 1, last: 1 }.work(&l), OwnUnit::Idle.work(&l)), (3_500, 0));
        let s = OffUnit::Settle { first: 1, last: 2 };
        assert_eq!((s.work(&v1, true), s.work(&v1, false)), (3_700 + 14_800 + 22_700, 14_800 + 22_700));
        assert_eq!(
            (s.work(&l, true), OffUnit::FoldOwn { day: 1, into: p }.work(&l, false)),
            (500 + 2_000 + 3_500, 2_000 + 4_500)
        );
        // Leaving or passing over still takes the account's turn.
        assert_eq!((OffUnit::Pass.work(&l, false), OffUnit::Leave.work(&l, true)), (2_000, 2_500));
    }

    /// A model of the list: the accounts by index, with `next`. A removal
    /// keeps the pass's order: the set the pass has taken loses only the
    /// leaving account, and so does the set it has not. Mutant: the plain
    /// swap removal (`moves[0]` never set, `next` kept), which moves the
    /// list's last account, not yet taken, below `next`, where this pass
    /// never reaches it.
    #[test]
    fn a_removal_keeps_the_pass() {
        fn apply(list: &mut Vec<u8>, m: &OffMoves) {
            for mv in m.moves.iter().flatten() {
                list[mv.to as usize] = list[mv.from as usize];
            }
            assert_eq!(m.deleted as usize, list.len() - 1);
            list.pop();
        }
        for count in 1..7u32 {
            for next in 0..=count {
                for i in 0..count {
                    let mut list: Vec<u8> = (0..count as u8).collect();
                    let mut w = OffRosterWalk { count, next, left: count };
                    let taken: Vec<u8> = list[..next as usize].iter().copied().filter(|a| *a != i as u8).collect();
                    let not: Vec<u8> = list[next as usize..].iter().copied().filter(|a| *a != i as u8).collect();
                    let m = w.remove(i).unwrap();
                    apply(&mut list, &m);
                    assert_eq!(w.count as usize, list.len());
                    let mut now_taken = list[..w.next as usize].to_vec();
                    let mut now_not = list[w.next as usize..].to_vec();
                    now_taken.sort_unstable();
                    now_not.sort_unstable();
                    let (mut t, mut n) = (taken.clone(), not.clone());
                    t.sort_unstable();
                    n.sort_unstable();
                    assert_eq!((now_taken, now_not), (t, n), "count {count} next {next} remove {i}");
                    assert!(w.left <= w.count);
                }
            }
        }
        // offRosterOrder's case: five accounts, the walk at 3, the second
        // leaves: the last it took, at 2, takes its place, and the list's
        // last that.
        let mut w = OffRosterWalk { count: 5, next: 3, left: 1 };
        let m = w.remove(1).unwrap();
        assert_eq!(m.moves, [Some(OffMove { from: 2, to: 1 }), Some(OffMove { from: 4, to: 2 })]);
        assert_eq!((m.deleted, w), (4, OffRosterWalk { count: 4, next: 2, left: 1 }));
        assert_eq!(OffRosterWalk::default().remove(0), Err(Error::InvalidRecord));
        assert_eq!(OffRosterWalk { count: 2, ..OffRosterWalk::default() }.remove(2), Err(Error::InvalidRecord));
    }

    /// The finish's top-up and the unit's count. Mutant: floor in place of
    /// ceil, which gives a list shorter than offRosterSettleDays no turn.
    #[test]
    fn the_walks_pace() {
        let mut w = OffRosterWalk { count: 3, next: 3, left: 0 };
        w.top_up(7).unwrap();
        assert_eq!(w, OffRosterWalk { count: 3, next: 0, left: 1 }, "a new pass, ceil(3 / 7)");
        w.top_up(7).unwrap();
        assert_eq!(w.left, 2);
        let mut w = OffRosterWalk { count: 15, next: 4, left: 14 };
        w.top_up(7).unwrap();
        assert_eq!(w, OffRosterWalk { count: 15, next: 4, left: 15 }, "the pass goes on; up to the list's length");
        let mut empty = OffRosterWalk::default();
        empty.top_up(7).unwrap();
        assert_eq!((empty, empty.record()), (OffRosterWalk::default(), None));
        assert_eq!(empty.top_up(0), Err(Error::InvalidRecord));
        // Push, take, count.
        let mut w = OffRosterWalk::default();
        assert_eq!((w.push(), w.push(), place_of(1), index_of(2)), (Ok(0), Ok(1), Ok(2), Ok(1)));
        assert_eq!(index_of(0), Err(Error::InvalidRecord));
        assert!(!w.may_take(), "nothing left until a finish");
        w.top_up(7).unwrap();
        assert!(w.may_take());
        let before = w.left;
        w.advance().unwrap();
        w.unit_done(before, true).unwrap();
        assert_eq!(w, OffRosterWalk { count: 2, next: 1, left: 0 });
        assert_eq!(w.record(), Some(w));
        let mut end = OffRosterWalk { count: 1, next: 1, left: 1 };
        assert_eq!(end.advance(), Err(Error::InvalidRecord));
        assert_eq!(end.unit_done(0, true), Err(Error::InvalidRecord));
    }

    /// The unit: leave, pass over, settle the pending days, or [L] fold.
    /// Mutant: the pass-over read as `cycle > finishedDay`, which settles
    /// an account already settled through finishedDay for a day.
    #[test]
    fn the_best_effort_unit() {
        let (a, p) = (k(1), k(2));
        let fin = 20_780;
        assert_eq!(off_unit(&a, true, Some(fin - 5), fin, &a), Ok(OffUnit::Leave), "back on the settle's list");
        assert_eq!(off_unit(&a, false, None, fin, &a), Ok(OffUnit::Leave), "its bucket gone");
        assert_eq!(off_unit(&a, false, Some(fin), fin, &a), Ok(OffUnit::Pass));
        assert_eq!(off_unit(&a, false, Some(fin + 1), fin, &a), Ok(OffUnit::Pass));
        assert_eq!(off_unit(&a, false, Some(fin - 5), fin, &a), Ok(OffUnit::Settle { first: fin - 4, last: fin }));
        assert_eq!(off_unit(&a, false, Some(0), fin, &a), Ok(OffUnit::Settle { first: fin, last: fin }), "reset");
        assert_eq!(off_unit(&a, false, Some(fin - 5), fin, &p), Ok(OffUnit::FoldOwn { day: fin - 4, into: p }));
        assert!(!OffUnit::Leave.counted() && !OffUnit::Pass.counted());
        assert!(OffUnit::Settle { first: 1, last: 1 }.counted() && OffUnit::FoldOwn { day: 1, into: p }.counted());
        assert_eq!(off_credits(1_024), Credits { account: 1_024, day: 1_024 });
        // 13.5% of the launch budget, 2,000,000 RU (systemWorkBps 1,000 of
        // TXS's 20,000,000): 270,000.
        assert_eq!(off_roster_share(1_350, 1_000, 20_000_000), Ok(270_000));
        // Rounded as the reference does, the product over 10,000 twice:
        // not the share of the rounded budget, which here is 25,000 / 10^4
        // = 2 RU, 80% of it 1. Mutant: `bps x budget / 10_000`.
        assert_eq!(off_roster_share(8_000, 2_500, 10), Ok(2));
        assert_eq!(off_roster_share(9_999, 9_999, 10_001), Ok(9_998), "999,899,990,001 / 10^8");
        // At 3.2's bounds the share is maxRu; past them, beyond a u64, it
        // is refused, never wrapped or saturated.
        assert_eq!(off_roster_share(10_000, 10_000, u64::MAX), Ok(u64::MAX));
        assert_eq!(off_roster_share(10_001, 10_000, u64::MAX), Err(Error::InvalidRecord));
        assert_eq!(off_roster_share(u16::MAX, u16::MAX, u64::MAX), Err(Error::InvalidRecord));
        let w = OffRosterWalk { count: 2, next: 0, left: 1 };
        assert!(off_unit_may_start(&w, 0, 0, 10, 4, false));
        assert!(!off_unit_may_start(&w, 0, 0, 10, 4, true), "a switch runs");
        assert!(!off_unit_may_start(&w, 0, 10, 10, 4, false), "the room spent, the first unit too");
        assert!(!off_unit_may_start(&w, 4, 0, 10, 4, false));
        assert!(!off_unit_may_start(&OffRosterWalk { left: 0, ..w }, 0, 0, 10, 4, false));
        assert!(dust_closes(0, 0, 0) && !dust_closes(1, 0, 0) && !dust_closes(0, 1, 0) && !dust_closes(0, 0, 1));
    }
}
