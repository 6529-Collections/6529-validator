//! The StateCommitment after a block (CHAIN-SPEC 2.6, 5.1 step 5), and the
//! list roots the node keeps beside the state: `txHistoryAcc`, one leaf a
//! block from height 1; `tdhExportAcc`, one cycle root an applied TDH day
//! (5.3); and from rule version 13 `ethItemAcc`, one `itemLeaf` a
//! committed Ethereum head (P61 "Ethereum input"); and from rule version 18
//! the outbox's list, one `entryId` an entry (P61 "Outbox"), whose root is
//! `outboxRoot`. None is a state record,
//! so each block carries their frontiers (`chain_tx::hash::ListAcc`) on
//! from its parent's.

use chain_exec::typed::{self, Roster};
use chain_exec::{daily, end, ExecError};
use chain_state::state::StateView;
use chain_state::{keys, records, StateCommitment};
use chain_tx::hash::{ListAcc, B32, ZERO32};
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{schedule_root, Schedule};

/// What a block's StateCommitment reads besides its state and the
/// schedule: the two list roots' frontiers, and `tdhExportHash`, the cycle
/// root of the latest day TDH_DAILY_APPLY applied (zero before the first).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Beside {
    /// `txHistoryAcc` (`end::history_acc`).
    pub history: ListAcc,
    /// `tdhExportAcc` (`daily::export_acc`).
    pub tdh_export: ListAcc,
    pub tdh_export_hash: B32,
    /// `ethItemAcc` (`eth::head::item_acc`): empty until a head commits.
    pub eth_items: ListAcc,
    /// The outbox's list (`chain_tx::outbox::acc`), every `entryId` in
    /// index order: empty until the first entry, `outboxRoot` its root.
    pub outbox: ListAcc,
}

impl Beside {
    /// Reconstruct a finalized block's commitment from its persisted
    /// post-state and lists. The caller checks the block header and root.
    pub fn finalized_commitment(
        &self,
        state: &chain_state::State,
        sched: &Schedule,
        slot: u64,
        height: u64,
    ) -> Result<StateCommitment, ExecError> {
        let roster = roster_fields(state, sched, slot)?;
        let eth = chain_exec::eth::head::input_root(state, &self.eth_items)?;
        commitment(sched, slot, height, state.roots(), &roster, self, eth)
    }

    /// The anchor's: no block and no day applied.
    pub fn new() -> Beside {
        Beside {
            history: end::history_acc(),
            tdh_export: daily::export_acc(),
            tdh_export_hash: ZERO32,
            eth_items: chain_exec::eth::head::item_acc(),
            outbox: chain_tx::outbox::acc(),
        }
    }
}

impl Default for Beside {
    fn default() -> Beside {
        Beside::new()
    }
}

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// The roster fields of the StateCommitment at `slot` (2.6, 8.1), read
/// from the state after the block: `rosterRoot`, the Roster record's root
/// of the slot's day; and once the next day's roster is fixed,
/// `nextRosterRoot`, its root, and `nextRosterHeight`, the next day's first
/// slot. Every day from the anchor's has a roster (a fix that leaves no key
/// keeps the last), so a missing one stops the block.
pub(crate) struct RosterFields {
    pub root: B32,
    pub next_root: B32,
    pub next_height: u64,
}

pub(crate) fn roster_fields<V: StateView + ?Sized>(
    view: &V,
    sched: &Schedule,
    slot: u64,
) -> Result<RosterFields, ExecError> {
    let day = u32::try_from(sched.cycle_day(slot).ok_or_else(gap)?).map_err(|_| gap())?;
    let today = typed::get_present::<Roster, _>(view, &keys::roster(day), "no Roster record for the block's day")?;
    let next_day = day.checked_add(1).ok_or_else(gap)?;
    let next_key = keys::roster(next_day);
    if !records::exists(view, &next_key)? {
        return Ok(RosterFields { root: today.roster_root, next_root: ZERO32, next_height: 0 });
    }
    let next = typed::get::<Roster, _>(view, &next_key)?;
    // An epoch divides a UTC day (3.2), so a slot starts at each day start.
    let start = u64::from(next_day).checked_mul(DAY_MS).ok_or_else(gap)?;
    let next_height = sched.slot_at_ms(start).ok_or_else(gap)?;
    Ok(RosterFields { root: today.roster_root, next_root: next.roster_root, next_height })
}

/// The StateCommitment (2.6) of the state after the block at `slot` and
/// `height`, from its two tree roots, its roster fields, what is kept
/// beside it and `ethInputRoot` over the state after it
/// (`eth::head::input_root`, zero before rule version 13's opening).
/// `ruleScheduleRoot` covers the entries activated at or before the slot:
/// an entry enters at the first block at or after its activation (3.3).
pub(crate) fn commitment(
    sched: &Schedule,
    slot: u64,
    height: u64,
    roots: (B32, B32),
    roster: &RosterFields,
    beside: &Beside,
    eth_input_root: B32,
) -> Result<StateCommitment, ExecError> {
    let rules = sched.rules_at(slot).ok_or_else(gap)?;
    Ok(StateCommitment {
        network_id: rules.network_id,
        rule_version: rules.version,
        height,
        native_time: sched.slot_start_ms(slot).ok_or_else(gap)?,
        epoch: sched.epoch(slot).ok_or_else(gap)?,
        app_state_root: roots.0,
        registration_root: roots.1,
        tdh_accounting_root: ZERO32,
        tdh_export_hash: beside.tdh_export_hash,
        tdh_export_acc: beside.tdh_export.root(),
        eth_input_root,
        roster_root: roster.root,
        next_roster_root: roster.next_root,
        next_roster_height: roster.next_height,
        // Zero until rule version 18; from it, 32 zero bytes while the
        // outbox has no entry, else the outbox's root (P61 "Outbox").
        outbox_root: chain_tx::outbox::root_of(&beside.outbox),
        tx_history_acc: beside.history.root(),
        rule_schedule_root: schedule_root(sched.activated(slot)),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_roster_fields_read_the_days_records() {
        // 2.6 and 8.1 on rule version 1's clock (2,880 slots a day):
        // rosterRoot is the Roster root of the slot's day, and the next
        // day's root and first slot are committed once its roster is
        // fixed, else zero. A day with no roster stops the block.
        use chain_state::State;
        use chain_tx::rules::Rules;
        use chain_tx::schedule::Entry;
        const N0: u32 = 20_769;
        let nid = [7; 32];
        let sched = Schedule::new(vec![Entry::new(1, Rules::v1(nid).params(), 0, u64::from(N0) * DAY_MS)], nid);
        let fields =
            |s: &State, slot: u64| roster_fields(s, &sched, slot).map(|f| (f.root, f.next_root, f.next_height));
        let r = |b: u8| Roster { roster_root: [b; 32], keys: 1, accounts: 1, w: 1, x: 1, ..Roster::default() };
        let mut s = State::new();
        assert!(fields(&s, 5).is_err());
        typed::put(&mut s, &keys::roster(N0), &r(1)).unwrap();
        assert_eq!(fields(&s, 5), Ok(([1; 32], ZERO32, 0)));
        typed::put(&mut s, &keys::roster(N0 + 1), &r(2)).unwrap();
        assert_eq!(fields(&s, 5), Ok(([1; 32], [2; 32], 2_880)));
        assert_eq!(fields(&s, 2_879), Ok(([1; 32], [2; 32], 2_880)));
        assert_eq!(fields(&s, 2_880), Ok(([2; 32], ZERO32, 0)), "the next day's first slot");
    }

    #[test]
    fn outbox_root_is_zero_until_the_outbox_holds_an_entry() {
        // P61 1.25 ("Outbox", outboxRoot): 32 zero bytes while the
        // outbox's list is empty, else its root over every entryId in
        // index order.
        use chain_tx::rules::Rules;
        use chain_tx::schedule::Entry;
        let nid = [7; 32];
        let sched = Schedule::new(vec![Entry::new(1, Rules::v1(nid).params(), 0, 0)], nid);
        let roster = RosterFields { root: [1; 32], next_root: ZERO32, next_height: 0 };
        let root = |b: &Beside| commitment(&sched, 5, 1, ([2; 32], [3; 32]), &roster, b, ZERO32).unwrap().outbox_root;
        let mut beside = Beside::new();
        assert_eq!(root(&beside), ZERO32);
        let mut roots = vec![];
        for i in 0..3u8 {
            beside.outbox.push([0x50 + i; 32]);
            assert_eq!(root(&beside), chain_tx::outbox::root_of(&beside.outbox), "{i}");
            roots.push(root(&beside));
        }
        assert!(!roots.contains(&ZERO32) && roots[0] != roots[1] && roots[1] != roots[2], "{roots:?}");
    }
}
