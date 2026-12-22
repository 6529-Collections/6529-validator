//! The slots of key creation.
//!
//! The functions here count every window of key creation in the chain's
//! slots, by the slot clock, so every node that reads them reads the same
//! start and end of every attempt, step and turn, whatever its own clock
//! says. A wait is [`WAIT_SLOTS`] slots and a turn [`TURN_SLOTS`] at every
//! slot length. Nothing here reads the chain's scale, the chain
//! milliseconds per real millisecond: a devnet's faster clock moves its
//! slots, and key creation follows the slots.
//!
//! Every span is half-open: it holds the slots from its start up to its
//! end, not the end itself, so a slot on a boundary belongs to the span it
//! starts.
//!
//! - An attempt starts at A. Round 1 waits from A to A + 60, and the first
//!   list's turns follow.
//! - A step whose wait starts at `w`, A for the first step and B for the
//!   second, has turn k, counted from the step's first turn, from
//!   w + 60 + 30k up to w + 60 + 30(k + 1). Its T turns end at
//!   L = w + 60 + 30T, the first slot after them, so L - 1 is the step's
//!   last slot ([`turn_start`], [`turns_end`], [`turn_at`]).
//! - A list's record of turn k counts from the start of turn k, or the
//!   step's start for the step's first turn, up to the end of turn k + 1
//!   or L, whichever comes first ([`counts_from`], [`counts_before`]).
//! - The first list's record, landing at slot R1, starts round 2 at
//!   B = `next(R1)`. The second list's, landing at R2, starts the results
//!   at C = `next(R2)`, and the attempt ends a wait later, at C + 60
//!   ([`round2_start`], [`results_start`], [`results_end`]). R1 and R2 are
//!   the slots of the records' blocks, read once those are final, the same
//!   at every node.
//! - The next attempt of the same draw starts at C + 60 itself where the
//!   last one ended there, and at `next(X)` where it ended at a slot X: a
//!   record's slot, or L ([`next_attempt`]).
//!
//! The arithmetic is checked, with one rule for no slot: `u64::MAX`, which
//! `next` gives for no start, and any sum that reaches it or passes u64.
//! Where a slot would be one, the function gives `None`, and nothing starts,
//! ends or counts there. The wait and turn indexes alone wrap, by design.

use crate::service::ChainClock;

/// A wait, in slots: round 1's, round 2's and the results'.
pub const WAIT_SLOTS: u64 = 60;

/// A lister's turn, in slots: half a wait.
pub const TURN_SLOTS: u64 = 30;

/// The slots between the copies of a list's record that the listers after
/// the list's own send, each counted from its own slot ([`copy_from`]).
pub const COPY_SLOTS: u64 = 4;

/// The wait index a sender writes on a record and on every message of key
/// creation and signing: the slot it sends in, its current slot by the
/// slot clock, over a wait, rounded down. A message sent again a wait later
/// is new bytes of the same signed message. It comes from the slot, not a
/// count the node keeps, so a restart never sets it back. It wraps after
/// 2^32 waits.
pub fn wait_index(slot: u64) -> u32 {
    (slot / WAIT_SLOTS) as u32
}

/// The turn index a sender writes on a list, an endorsement and an ask for
/// messages by their hashes: the slot it sends in over a turn, rounded
/// down, as [`wait_index`] is over a wait. It wraps after 2^32 turns.
pub fn turn_index(slot: u64) -> u32 {
    (slot / TURN_SLOTS) as u32
}

/// The first slot of turn `k`, counted from the step's first turn, of a
/// step whose wait starts at `w`: w + 60 + 30k. `None` where that is no
/// slot.
pub fn turn_start(w: u64, k: u32) -> Option<u64> {
    w.checked_add(WAIT_SLOTS)?.checked_add(TURN_SLOTS.checked_mul(u64::from(k))?).and_then(some_slot)
}

/// L, the end of the `turns` turns of a step whose wait starts at `w`:
/// w + 60 + 30T, the first slot after them, so L - 1 is the step's last
/// slot. A step with no record before L ends its attempt at L. `None` where
/// that is no slot.
pub fn turns_end(w: u64, turns: u32) -> Option<u64> {
    turn_start(w, turns)
}

/// The turn, counted from the step's first, that `slot` is in, of a step
/// whose wait starts at `w` and keeps `turns` turns: `None` in the step's
/// wait or before it, from L on, and where L is no slot.
pub fn turn_at(w: u64, turns: u32, slot: u64) -> Option<u32> {
    let (first, end) = (turn_start(w, 0)?, turns_end(w, turns)?);
    if !(first..end).contains(&slot) {
        return None;
    }
    u32::try_from(slot.checked_sub(first)? / TURN_SLOTS).ok()
}

/// The first slot in which a list's record of turn `k` counts, of a step
/// whose wait starts at `w`: the start of turn k, or the step's start `w`
/// for the step's first turn, so a first list sent early counts. `None`
/// where that is no slot.
pub fn counts_from(w: u64, k: u32) -> Option<u64> {
    if k == 0 {
        some_slot(w)
    } else {
        turn_start(w, k)
    }
}

/// The slot from which a list's record of turn `k` counts for nothing, of
/// a step whose wait starts at `w` and keeps `turns` turns: the end of turn
/// k + 1, or L where that comes first. So a record in the last slot of turn
/// k + 1 counts, and one in the first slot of turn k + 2, or at L, doesn't.
/// A second list marked short names its step's first turn, so it counts
/// only before B + 120. `None` for a turn the step doesn't keep, and where
/// L is no slot.
pub fn counts_before(w: u64, turns: u32, k: u32) -> Option<u64> {
    if k >= turns {
        return None;
    }
    let end = turns_end(w, turns)?;
    Some(k.checked_add(2).and_then(|after| turn_start(w, after)).map_or(end, |s| s.min(end)))
}

/// Whether a list's record of turn `k` that lands at `slot` counts, by its
/// slot alone, of a step whose wait starts at `w` and keeps `turns` turns
/// ([`counts_from`], [`counts_before`]).
pub fn record_counts(w: u64, turns: u32, k: u32, slot: u64) -> bool {
    match (counts_from(w, k), counts_before(w, turns, k)) {
        (Some(from), Some(before)) => (from..before).contains(&slot),
        _ => false,
    }
}

/// The last slot in which a copy of a list's record of turn `k` that lands
/// still counts ([`counts_before`] less one): the slot a body the service
/// wants on the chain is sent until ([`crate::service::Out::lists_to_send`]).
pub fn last_counting_slot(w: u64, turns: u32, k: u32) -> Option<u64> {
    counts_before(w, turns, k)?.checked_sub(1)
}

/// The slot from which the lister `j` turns after a list's own sends a copy
/// of its record: h + 4j, h the slot in which that lister first holds
/// endorsements reaching the threshold, by its own slot clock. It counts
/// from its own h, not from the turn's start, another node's send or the
/// slot a copy landed in. The list's own lister is j = 0 and sends at h.
/// Each sends while no record of the step that passes the record checks
/// has landed, to the end of turn k + 1 ([`last_counting_slot`]). `None`
/// where that is no slot.
pub fn copy_from(h: u64, j: u32) -> Option<u64> {
    h.checked_add(COPY_SLOTS.checked_mul(u64::from(j))?).and_then(some_slot)
}

/// `s`, unless it is `u64::MAX`: no slot, the one rule here. `next` gives
/// it for no start ([`ChainClock::next`]), and a sum that reaches it or
/// passes u64 is no slot too, so nothing starts, ends or counts there.
fn some_slot(s: u64) -> Option<u64> {
    (s != u64::MAX).then_some(s)
}

/// B, where round 2 starts: `next(R1)`, R1 the slot of the block the first
/// list's record landed in ([`crate::lists::ListRecord::slot`]), read once
/// that block is final, as every node reads it. Round 2 waits from B to
/// B + 60, and the second list's turns follow. `None` where `next` gives no
/// start.
pub fn round2_start(clock: &dyn ChainClock, r1: u64) -> Option<u64> {
    some_slot(clock.next(r1))
}

/// C, where the results are sent from: `next(R2)`, R2 the slot of the
/// block the second list's record landed in
/// ([`crate::lists::ListRecord::slot`]), read once that block is final.
/// `None` where `next` gives no start.
pub fn results_start(clock: &dyn ChainClock, r2: u64) -> Option<u64> {
    some_slot(clock.next(r2))
}

/// The end of an attempt whose results started at `c`: a wait later,
/// C + 60, whether or not a key was taken. `None` where that is no slot.
pub fn results_end(c: u64) -> Option<u64> {
    c.checked_add(WAIT_SLOTS).and_then(some_slot)
}

/// How an attempt ended, for where the next one starts ([`next_attempt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ended {
    /// At C + 60, a wait after the results started at C, which this
    /// holds. That end is fixed once the second list's record is final,
    /// before C.
    AfterResults(u64),
    /// At a slot X: that of a first list's record naming fewer dealers than
    /// the floor, of a second list's record marked short, or L, with no
    /// record of the step before it.
    At(u64),
}

/// The start of the next attempt of the same draw after one that `ended`:
/// C + 60 itself, or `next(X)`, by when every node knows the end. `None`
/// where that is no slot.
pub fn next_attempt(clock: &dyn ChainClock, ended: Ended) -> Option<u64> {
    match ended {
        Ended::AfterResults(c) => results_end(c),
        Ended::At(x) => some_slot(clock.next(x)),
    }
}

/// The chain's time from `began_ms`, when key creation began (the switch
/// window's opening), to the start of an attempt's A, in milliseconds: the
/// floor in force at A is read there ([`crate::floor`]). Both sides are
/// chain milliseconds, so it reads no scale. Zero where A starts first.
/// `None` where A's start is past u64, which `start_ms` gives as
/// `u64::MAX`: no time, so no floor is read, rather than the last.
pub fn floor_elapsed_ms(clock: &dyn ChainClock, began_ms: u64, a: u64) -> Option<u64> {
    let start = clock.start_ms(a);
    (start != u64::MAX).then(|| start.saturating_sub(began_ms))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lists::max_turns;

    /// A chain of 32-slot epochs and 30,000-ms slots from 0, whose next
    /// step starts at the first slot of the third epoch after the slot's,
    /// saturating where that is past u64.
    struct Epochs;

    impl ChainClock for Epochs {
        fn next(&self, slot: u64) -> u64 {
            (slot / 32).checked_add(3).and_then(|e| e.checked_mul(32)).unwrap_or(u64::MAX)
        }

        fn start_ms(&self, slot: u64) -> u64 {
            slot.saturating_mul(30_000)
        }
    }

    /// The wait index moves every 60 slots and the turn index every 30,
    /// each from slot 0, so two turns of one wait carry two turn indexes
    /// and one wait index. Each wraps after 2^32.
    #[test]
    fn the_indexes_are_the_slot_over_a_wait_and_over_a_turn() {
        assert_eq!([0, 59, 60, 119, 120].map(wait_index), [0, 0, 1, 1, 2]);
        assert_eq!([0, 29, 30, 59, 60].map(turn_index), [0, 0, 1, 1, 2]);
        assert_eq!(wait_index(30), wait_index(0));
        assert_ne!(turn_index(30), turn_index(0));
        assert_eq!((wait_index(60 << 32), wait_index((60 << 32) + 60)), (0, 1));
        assert_eq!((turn_index(30 << 32), turn_index((30 << 32) + 30)), (0, 1));
    }

    /// A step's turns start a wait after the step and are 30 slots each,
    /// and they end at L: at 16 seats 32 turns, at 128 seats 64. The slot
    /// on a boundary is the next turn's first, and L is in no turn.
    #[test]
    fn turns_start_a_wait_after_the_step_and_last_thirty_slots() {
        let (t16, t128) = (max_turns(16), max_turns(128));
        assert_eq!((t16, t128), (32, 64));
        assert_eq!([0, 1, 63].map(|k| turn_start(1_000, k)), [Some(1_060), Some(1_090), Some(2_950)]);
        assert_eq!((turns_end(1_000, t16), turns_end(1_000, t128)), (Some(2_020), Some(2_980)));
        let at16: Vec<Option<u32>> = [999, 1_000, 1_059, 1_060, 1_089, 1_090, 2_019, 2_020]
            .into_iter()
            .map(|s| turn_at(1_000, t16, s))
            .collect();
        assert_eq!(at16, [None, None, None, Some(0), Some(0), Some(1), Some(31), None]);
        assert_eq!((turn_at(1_000, t128, 2_979), turn_at(1_000, t128, 2_980)), (Some(63), None));
    }

    /// A record of turn k counts from the start of turn k, or from the
    /// step's start for its first turn, up to the end of turn k + 1, and
    /// never at L or after: in the last slot of turn k + 1 it counts, in
    /// the first of turn k + 2 not. A turn the step doesn't keep has no
    /// record that counts.
    #[test]
    fn a_record_counts_from_its_turn_to_the_end_of_the_next_turn() {
        let (w, t16, t128) = (1_000, max_turns(16), max_turns(128));
        let window = |turns: u32, k: u32| (counts_from(w, k), counts_before(w, turns, k));
        assert_eq!(window(t128, 0), (Some(1_000), Some(1_120)));
        assert_eq!(window(t128, 5), (Some(1_210), Some(1_270)));
        assert_eq!(window(t128, 62), (Some(2_920), Some(2_980)));
        assert_eq!(window(t128, 63), (Some(2_950), Some(2_980)));
        assert_eq!(window(t16, 31), (Some(1_990), Some(2_020)));
        let counts: Vec<bool> = [(0, 999), (0, 1_000), (0, 1_119), (0, 1_120), (5, 1_209), (5, 1_210), (5, 1_269)]
            .into_iter()
            .chain([(5, 1_270), (63, 2_979), (63, 2_980)])
            .map(|(k, s)| record_counts(w, t128, k, s))
            .collect();
        assert_eq!(counts, [false, true, true, false, false, true, true, false, true, false]);
        assert_eq!([0, 5, 63].map(|k| last_counting_slot(w, t128, k)), [Some(1_119), Some(1_269), Some(2_979)]);
        assert_eq!((counts_before(w, t128, 64), last_counting_slot(w, t128, 64)), (None, None));
        assert!(!record_counts(w, t128, 64, 2_960));
    }

    /// A second list marked short names its step's first turn, so its
    /// record counts from B, sent early, and before B + 120 only: an hour
    /// after round 2 starts. At one seat the step's two turns end there too.
    #[test]
    fn a_short_second_list_counts_before_b_plus_120() {
        let b = 5_000;
        for turns in [max_turns(1), max_turns(16), max_turns(128)] {
            assert_eq!(last_counting_slot(b, turns, 0), Some(5_119), "{turns} turns");
            assert!(record_counts(b, turns, 0, 5_000) && record_counts(b, turns, 0, 5_119));
            assert!(!record_counts(b, turns, 0, 5_120) && !record_counts(b, turns, 0, 4_999));
        }
    }

    /// The listers after a list's own send copies of its record 4 slots
    /// apart, each from its own slot h: the list's lister at h, the next at
    /// h + 4, the third after at h + 12.
    #[test]
    fn copies_go_four_slots_apart_from_each_senders_own_slot() {
        assert_eq!([0, 1, 3].map(|j| copy_from(100, j)), [Some(100), Some(104), Some(112)]);
        assert_eq!((copy_from(u64::MAX - 5, 1), copy_from(u64::MAX - 4, 1)), (Some(u64::MAX - 1), None));
    }

    /// Round 2 starts at next(R1) and the results at next(R2), and the
    /// attempt ends at C + 60. The next attempt starts at C + 60 itself
    /// after results, and at next(X) after an end at slot X. A next past
    /// u64 starts nothing.
    #[test]
    fn round_2_the_results_and_the_next_attempt_start_at_next() {
        assert_eq!((round2_start(&Epochs, 70), results_start(&Epochs, 300)), (Some(160), Some(384)));
        assert_eq!(results_end(384), Some(444));
        assert_eq!(next_attempt(&Epochs, Ended::AfterResults(384)), Some(444));
        assert_eq!(next_attempt(&Epochs, Ended::At(2_980)), Some(3_072));
        assert_eq!(next_attempt(&Epochs, Ended::At(70)), Some(160));
        assert_eq!(Epochs.next(u64::MAX), u64::MAX);
        assert_eq!(round2_start(&Epochs, u64::MAX), None);
        assert_eq!(results_start(&Epochs, u64::MAX), None);
        assert_eq!(next_attempt(&Epochs, Ended::At(u64::MAX)), None);
    }

    /// The floor is read at the chain's time at which A starts, less key
    /// creation's start, both in chain milliseconds: slot 100 starts at
    /// 3,000,000 here. Where A's start is past u64, `start_ms` saturates,
    /// and no floor is read: not the last one.
    #[test]
    fn the_floor_is_read_at_the_start_of_a() {
        assert_eq!(floor_elapsed_ms(&Epochs, 1_000_000, 100), Some(2_000_000));
        assert_eq!(floor_elapsed_ms(&Epochs, 1_000_000, 101), Some(2_030_000));
        assert_eq!(floor_elapsed_ms(&Epochs, 5_000_000, 100), Some(0));
        let last = u64::MAX / 30_000;
        assert_eq!(floor_elapsed_ms(&Epochs, 0, last), Some(last * 30_000));
        assert_eq!((Epochs.start_ms(last + 1), floor_elapsed_ms(&Epochs, 0, last + 1)), (u64::MAX, None));
    }

    /// A slot that is u64::MAX, or past u64, is no slot: no turn starts,
    /// none is in force, no record counts, no copy is sent and no attempt
    /// ends or starts there. One short of it is a slot.
    #[test]
    fn slots_past_u64_are_no_slots() {
        assert_eq!((turn_start(u64::MAX - 61, 0), turn_start(u64::MAX - 60, 0)), (Some(u64::MAX - 1), None));
        assert_eq!(turn_start(0, u32::MAX), Some(60 + 30 * u64::from(u32::MAX)));
        let w = u64::MAX - 100;
        assert_eq!(turns_end(w, max_turns(128)), None);
        assert_eq!(turn_at(w, max_turns(128), u64::MAX - 40), None);
        assert_eq!(counts_before(w, max_turns(128), 0), None);
        assert!(!record_counts(w, max_turns(128), 0, w));
        assert_eq!((counts_from(u64::MAX - 1, 0), counts_from(u64::MAX, 0)), (Some(u64::MAX - 1), None));
        assert_eq!((copy_from(u64::MAX - 1, 0), copy_from(u64::MAX, 0)), (Some(u64::MAX - 1), None));
        assert_eq!((results_end(u64::MAX - 61), results_end(u64::MAX - 60)), (Some(u64::MAX - 1), None));
        assert_eq!(next_attempt(&Epochs, Ended::AfterResults(u64::MAX - 60)), None);
    }
}
