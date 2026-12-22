//! The daily membership record (CHAIN-SPEC 1.14, rule version 6):
//! `MembershipDay[N]`, the membership TDH day N groups wallets by.
//!
//! In slot processing, at the first slot of each UTC day N that a block's
//! walk crosses (`consensus::slot::advance`, after 7.5's day boundary),
//! under native membership, once the identity import has completed in an
//! earlier block or the day before has a record, the block writes
//!
//! ```text
//! MembershipDay[N] = (height of the parent block, MembershipLog's head,
//!                     changes, wallets as the parent block left them)
//! ```
//!
//! and deletes `MembershipDay[N - 7]`. Slot processing runs before the
//! block's transactions and its system work, so the log it reads is the
//! parent's. A block after a gap crosses every day of the gap and writes the
//! same values for each. No record is written for a day whose first block
//! comes before the first import has completed: TDH day N then reads as day
//! C (INTERFACES 9.2). Once a record exists, every later day has one: a
//! later identity import (a correction) that is still running at a day's
//! first block leaves IdentityImport not completed, and the day before's
//! record carries the days on, so no day after the first record goes back
//! to day C's clusters. The membership such a day reads is the chain's
//! bindings at that height, whatever an import has written by then.
//!
//! TDH day N's clusters are the wallets bound to each principal in the state
//! after block `height`; an unbound wallet is alone. The record's head
//! commits to every binding and unbinding since the import began, in
//! execution order, so a reader that replays the changes (6529.io's mirror
//! from the change feed) checks its membership at that height. The node's
//! own TDH reads the bindings from its finalized state at that height
//! (non-consensus) and checks the wallet count against the record.
//!
//! Cost: three reads (IdentityImport, MembershipLog, `MembershipDay[N - 7]`),
//! a fourth (`MembershipDay[N - 1]`) only while an import is not completed,
//! and one or two writes a day, outside RU, as every slot-processing step.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::schedule::Schedule;

use crate::error::ExecError;
use crate::typed::{self, MembershipDay};

/// Days a record is kept: day N's write deletes day N - 7's.
pub const KEEP_DAYS: u32 = 7;

/// Slot processing's membership step at slot `x`, the first slot of day
/// `day` that the walk of the block at `height` crosses: the record when
/// the rule set at `x` has native membership and the identity import has
/// completed or `MembershipDay[day - 1]` exists; `None`, writing nothing,
/// otherwise.
pub fn at_day_start(
    s: &mut dyn StateWrite,
    sched: &Schedule,
    x: u64,
    day: u32,
    height: u64,
) -> Result<Option<MembershipDay>, ExecError> {
    let rules = sched.rules_at(x).ok_or(ExecError::Invariant("a slot past the rule schedule"))?;
    if !rules.native_membership() {
        return Ok(None);
    }
    if !crate::import::completed(&*s)? {
        // A later import under way: the days go on from the day before's
        // record. Before the first record, none.
        let before = day.checked_sub(1).map(keys::membership_day);
        if !before.map_or(Ok(false), |k| records::exists(&*s, &k))? {
            return Ok(None);
        }
    }
    let parent = height.checked_sub(1).ok_or(ExecError::Invariant("a day's first block at height 0"))?;
    let log = crate::membership::log(&*s)?;
    let rec = MembershipDay { height: parent, head: log.head, changes: log.changes, wallets: log.wallets };
    typed::put(s, &keys::membership_day(day), &rec)?;
    if let Some(old) = day.checked_sub(KEEP_DAYS) {
        let k = keys::membership_day(old);
        if records::exists(&*s, &k)? {
            records::remove(s, &k)?;
        }
    }
    Ok(Some(rec))
}

/// `MembershipDay[day]`, `None` when absent.
pub fn record<V: StateView + ?Sized>(view: &V, day: u32) -> Result<Option<MembershipDay>, ExecError> {
    let k = keys::membership_day(day);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    Ok(Some(typed::get::<MembershipDay, _>(view, &k)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::typed::{IdentityImport, MembershipLog};
    use chain_state::State;
    use chain_tx::rules::{Rules, DAY_MS};
    use chain_tx::schedule::Entry;

    const T0: u64 = 1_800_000_000_000 - 1_800_000_000_000 % DAY_MS;

    /// Rule version 1's rule set from slot 0 (`row6` false), or row 6's
    /// (native membership) as the test preview makes it.
    fn sched(row6: bool) -> Schedule {
        let r1 = Rules::v1([0; 32]);
        let s = Schedule::new(vec![Entry::new(1, r1.params(), 0, T0)], [0; 32]);
        if row6 {
            s.map_rule_sets(|r| r.clone().into_row6_preview())
        } else {
            s
        }
    }

    fn day_slot(s: &Schedule, d: u64) -> u64 {
        d * (DAY_MS / u64::from(s.rules(0).unwrap().slot_ms))
    }

    fn done(s: &mut State) {
        let rec = IdentityImport { file_hash: [7; 32], count: 3, next: 3, start_ms: T0 + 2 * DAY_MS, done_height: 9 };
        typed::put(s, &keys::identity_import(), &rec).unwrap();
    }

    fn logged(s: &mut State) -> MembershipLog {
        let log = MembershipLog::default().append(MembershipLog::BIND, &[1; 32], &[0xa1; 20]).unwrap();
        let log = log.append(MembershipLog::BIND, &[1; 32], &[0xa2; 20]).unwrap();
        typed::put(s, &keys::membership_log(), &log).unwrap();
        log
    }

    #[test]
    fn none_before_native_membership_or_before_the_import_completes() {
        let mut s = State::new();
        done(&mut s);
        logged(&mut s);
        // Rule version 1: no native membership.
        let v1 = sched(false);
        assert_eq!(at_day_start(&mut s, &v1, day_slot(&v1, 1), 1, 50).unwrap(), None);
        assert!(record(&s, 1).unwrap().is_none());
        // Native membership, the import not completed.
        let sc = sched(true);
        let mut t = State::new();
        let running = IdentityImport { file_hash: [7; 32], count: 3, next: 1, start_ms: 0, done_height: 0 };
        typed::put(&mut t, &keys::identity_import(), &running).unwrap();
        assert_eq!(at_day_start(&mut t, &sc, day_slot(&sc, 2), 2, 50).unwrap(), None);
        assert!(record(&t, 2).unwrap().is_none());
        // No import at all.
        let mut u = State::new();
        assert_eq!(at_day_start(&mut u, &sc, day_slot(&sc, 2), 2, 50).unwrap(), None);
    }

    #[test]
    fn the_parent_height_and_the_log_as_the_parent_left_it() {
        let sc = sched(true);
        let mut s = State::new();
        done(&mut s);
        let log = logged(&mut s);
        let rec = at_day_start(&mut s, &sc, day_slot(&sc, 3), 3, 120).unwrap().unwrap();
        assert_eq!(rec, MembershipDay { height: 119, head: log.head, changes: 2, wallets: 2 });
        assert_eq!(record(&s, 3).unwrap(), Some(rec));
    }

    /// A correction import under way across a midnight: IdentityImport is
    /// not completed, and the day before's record carries the day on. A
    /// day with no record the day before (the first import still running)
    /// gets none.
    #[test]
    fn a_later_import_under_way_leaves_no_day_without_a_record() {
        let sc = sched(true);
        let mut s = State::new();
        done(&mut s);
        let log = logged(&mut s);
        at_day_start(&mut s, &sc, day_slot(&sc, 3), 3, 120).unwrap().expect("day 3");
        // A second identity file activates: next 0 of a new count.
        let again = IdentityImport { file_hash: [8; 32], count: 50, next: 0, start_ms: 0, done_height: 0 };
        typed::put(&mut s, &keys::identity_import(), &again).unwrap();
        let rec = at_day_start(&mut s, &sc, day_slot(&sc, 4), 4, 180).unwrap().expect("day 4 goes on from day 3");
        assert_eq!(rec, MembershipDay { height: 179, head: log.head, changes: 2, wallets: 2 });
        // After a gap too: each crossed day from the one before it.
        for d in 5..=7u32 {
            assert!(at_day_start(&mut s, &sc, day_slot(&sc, u64::from(d)), d, 240).unwrap().is_some(), "day {d}");
        }
        // No record the day before: none, while the import runs.
        assert_eq!(at_day_start(&mut s, &sc, day_slot(&sc, 10), 10, 300).unwrap(), None);
    }

    #[test]
    fn a_gap_writes_each_day_the_same_and_the_seventh_day_back_goes() {
        let sc = sched(true);
        let mut s = State::new();
        done(&mut s);
        logged(&mut s);
        for d in 3..=12u32 {
            at_day_start(&mut s, &sc, day_slot(&sc, u64::from(d)), d, 200).unwrap();
        }
        for d in 3..=5 {
            assert!(record(&s, d).unwrap().is_none(), "day {d} is more than seven days back");
        }
        for d in 6..=12 {
            assert_eq!(record(&s, d).unwrap().map(|r| r.height), Some(199), "day {d}");
        }
    }
}
