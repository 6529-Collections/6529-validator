//! An entry's change and an entry leaving ACTIVE (P61 1.16, "An entry's
//! change", "History retention", "An entry leaving ACTIVE").
//!
//! ```text
//! i = the block's entry-change ordinal (`EntryOrdinal`)
//! if counted(d): prune(e)
//! e.integral += e.total x (t - e.tLast)                  exact, int128
//! if counted(d):
//!     newest record at t (historyNext > historyFirst and tLast == t): overwrite it
//!     else: EntryHistory[(e, historyNext)] = (t, V', integral); historyNext += 1
//! e.tLast = t; e.total = V'; if V' > V: e.lastIncrease = (t, h, i)
//! ```
//!
//! The newest record's time is the old `tLast`, so the overwrite test reads
//! no record. `prune` deletes at most two records the decision's next
//! count no longer reads, each try one read: the oldest goes while the one
//! after it is strictly before `nextResultTime - timeLock`.

use std::sync::atomic::{AtomicU32, Ordering};

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::B32;

use super::{counted, entry_status};
use crate::error::ExecError;
use crate::typed::{self, AuthorEntries, Decision, DecisionEntryAt, Entry, EntryHistory};

const NO_HISTORY: &str = "an entry's retained history record is absent";
const NO_LIST_ENTRY: &str = "a DecisionEntryAt index below activeEntries is absent";

/// The block's entry-change ordinal (1.16): 0 at its first entry change,
/// then +1 for each, in execution order: system work's cuts first, then
/// the transactions in order, each in the order it applies them. The
/// executor holds one for a block (`Env::entry_ordinal`), not state. A
/// transaction that is undone leaves no change, so `tx` puts the ordinal
/// back (`mark`, `reset`) and the next change takes the ordinal it took.
/// An atomic only so that a test's environment can hold one in a static;
/// a block runs on one thread.
#[derive(Debug, Default)]
pub struct EntryOrdinal(AtomicU32);

impl EntryOrdinal {
    /// A block's ordinal, before its first change.
    pub const fn new() -> EntryOrdinal {
        EntryOrdinal(AtomicU32::new(0))
    }

    /// The next change's ordinal, and the one after it.
    pub fn take(&self) -> Result<u32, ExecError> {
        let i = self.0.load(Ordering::Relaxed);
        let next = i.checked_add(1).ok_or(ExecError::Invariant("a block's entry changes past 2^32"))?;
        self.0.store(next, Ordering::Relaxed);
        Ok(i)
    }

    /// Where the ordinal stands, for `reset` when a transaction is undone.
    pub fn mark(&self) -> u32 {
        self.0.load(Ordering::Relaxed)
    }

    pub fn reset(&self, mark: u32) {
        self.0.store(mark, Ordering::Relaxed);
    }
}

/// The block a change happens in: its height, its time and its ordinal.
#[derive(Clone, Copy, Debug)]
pub struct At<'a> {
    pub height: u64,
    pub tau: u64,
    pub ordinal: &'a EntryOrdinal,
}

/// Prune at most two of e's history records the next count no longer reads
/// (1.16 "History retention"). Returns the records it read.
pub fn prune(s: &mut dyn StateWrite, e_id: &B32, e: &mut Entry, d: &Decision) -> Result<u32, ExecError> {
    let r = i128::from(d.next_result_time) - i128::from(d.config.time_lock);
    let mut reads = 0;
    for _ in 0..2 {
        if e.history_next.saturating_sub(e.history_first) < 2 {
            break;
        }
        let next =
            typed::get_present::<EntryHistory, _>(&*s, &keys::entry_history(e_id, e.history_first + 1), NO_HISTORY)?;
        reads += 1;
        if i128::from(next.t) >= r {
            break;
        }
        records::remove(s, &keys::entry_history(e_id, e.history_first))?;
        e.history_first += 1;
    }
    Ok(reads)
}

/// Entry e of decision d changes from its total to `new_total` (a vote, a
/// cut). The caller writes e.
pub fn change(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    e_id: &B32,
    e: &mut Entry,
    d: &Decision,
    new_total: i128,
) -> Result<(), ExecError> {
    const OVER: ExecError = ExecError::Invariant("an entry's integral past int128");
    let t = at.tau;
    let old = e.total;
    let keep = counted(d);
    if keep {
        prune(s, e_id, e, d)?;
    }
    let dt = t.checked_sub(e.t_last).ok_or(ExecError::Invariant("an entry change before its last"))?;
    let grown = old.checked_mul(i128::from(dt)).ok_or(OVER)?;
    e.integral = e.integral.checked_add(grown).ok_or(OVER)?;
    if keep {
        let seq = if e.history_next > e.history_first && e.t_last == t {
            e.history_next - 1
        } else {
            let seq = e.history_next;
            e.history_next = seq.checked_add(1).ok_or(ExecError::Invariant("an entry's history past 2^32"))?;
            seq
        };
        let rec = EntryHistory { t, total_after: new_total, integral_at: e.integral };
        typed::put(s, &keys::entry_history(e_id, seq), &rec)?;
    }
    e.t_last = t;
    e.total = new_total;
    let i = at.ordinal.take()?;
    // A change while the decision is due (only the scan's cuts, R1) leaves
    // the last increase alone, so the count of D ranks ties as they stood
    // at D (P61 draft A; the reference's `entry_change`).
    if new_total > old && !super::due(d, t) {
        e.last_increase_time = t;
        e.last_increase_height = at.height;
        e.last_increase_index = i;
    }
    Ok(())
}

/// Entry e leaves ACTIVE with `status` (1.16): its status and version, out
/// of DecisionEntryAt by swap (the moved entry's `listIndex`),
/// `activeEntries` and the author's AuthorEntries down by one,
/// `leftHeight` the block's. Its votes stay until released, and its
/// history stays. The caller writes e and d; `_entry_id` names e for the
/// callers' symmetry with `change` and is not read.
pub fn leave(
    s: &mut dyn StateWrite,
    height: u64,
    _entry_id: &B32,
    e: &mut Entry,
    d_id: &B32,
    d: &mut Decision,
    status: u8,
) -> Result<(), ExecError> {
    if e.status != entry_status::ACTIVE {
        return Err(ExecError::Invariant("an entry leaves ACTIVE twice"));
    }
    e.status = status;
    e.version = e.version.checked_add(1).ok_or(ExecError::Invariant("an entry's version past 2^32"))?;
    let c = d.active_entries.checked_sub(1).ok_or(ExecError::Invariant("an ACTIVE entry with no list place"))?;
    let i = e.list_index;
    if i < c {
        let moved = typed::get_present::<DecisionEntryAt, _>(&*s, &keys::decision_entry_at(d_id, c), NO_LIST_ENTRY)?;
        typed::put(s, &keys::decision_entry_at(d_id, i), &moved)?;
        let mk = keys::entry(&moved.entry_id);
        let me = typed::get_present::<Entry, _>(&*s, &mk, "a listed entry is absent")?;
        typed::put(s, &mk, &Entry { list_index: i, ..me })?;
    }
    records::remove(s, &keys::decision_entry_at(d_id, c))?;
    d.active_entries = c;
    let ak = keys::author_entries(d_id, &e.author);
    let ae = typed::get::<AuthorEntries, _>(&*s, &ak)?;
    let active = ae.active.checked_sub(1).ok_or(ExecError::Invariant("an author's ACTIVE entries below 0"))?;
    typed::put(s, &ak, &AuthorEntries { active })?;
    d.left_height = height;
    Ok(())
}

/// Entry `e_id` leaves ACTIVE with `status`, reading and writing its Entry
/// and Decision: MODERATION_DECIDE's DISQUALIFY (1.15 calls it).
pub fn leave_by_id(s: &mut dyn StateWrite, height: u64, e_id: &B32, status: u8) -> Result<(), ExecError> {
    let ek = keys::entry(e_id);
    let mut e = typed::get_present::<Entry, _>(&*s, &ek, "a subject entry is absent")?;
    let d_id = e.decision_id;
    let dk = keys::decision(&d_id);
    let mut d = typed::get_present::<Decision, _>(&*s, &dk, "an entry's decision is absent")?;
    leave(s, height, e_id, &mut e, &d_id, &mut d, status)?;
    typed::put(s, &ek, &e)?;
    typed::put(s, &dk, &d)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_ordinal_counts_changes_and_goes_back_for_an_undone_one() {
        let o = EntryOrdinal::new();
        assert_eq!((o.take(), o.take()), (Ok(0), Ok(1)));
        let mark = o.mark();
        assert_eq!(o.take(), Ok(2));
        o.reset(mark);
        assert_eq!(o.take(), Ok(2), "the undone change's ordinal is taken again");
    }
}
