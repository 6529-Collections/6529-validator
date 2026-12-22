//! Digests for the accepted branch still name the original roster after
//! ordinary roster retention. Keep the list as a side input, never as a
//! replacement for the matching record in the accepted historical state.

use super::{bad_record, missing, Bundle, Held, Point};
use crate::store::{ActiveWeights, Store, StoreError};
use chain_exec::{
    consensus::{roster::verify_list, RosterEntry, RosterStore},
    typed, ExecError,
};
use chain_state::{keys, state::StateView};
use chain_tx::{hash::B32, rules::DAY_MS};
use std::cell::RefCell;

pub(super) fn remember_lists<S: Store>(store: &mut S, h: &Held) -> Result<(), StoreError> {
    remember_days(store, h.applied.fixes.iter().flat_map(|f| f.dropped.iter().copied()))
}

pub(super) fn remember_days<S: Store>(store: &mut S, days: impl Iterator<Item = u32>) -> Result<(), StoreError> {
    for day in days {
        let key = keys::roster(day);
        let state = store.finalized_state();
        // Gap slots can both fix and drop a day before any accepted block
        // referred to it. Only retain a list named by an accepted parent.
        if state.get(&key).map_err(|_| bad_record())?.is_none() {
            continue;
        }
        let record = typed::get::<typed::Roster, _>(state, &key).map_err(|_| bad_record())?;
        let entries = store.roster(day, &record.roster_root).ok_or_else(bad_record)?;
        verify_list(day, &record, entries).map_err(|_| bad_record())?;
        let entries = entries.to_vec();
        store.put_history_roster(day, &record.roster_root, &entries)?;
    }
    Ok(())
}

struct List {
    day: u32,
    root: B32,
    entries: Vec<RosterEntry>,
    index: ActiveWeights,
}

/// Keep the live roster lookup unchanged. Only a historical lookup can
/// use a retired list, and only after its full verification on this branch.
pub struct Rosters<'a, S: Store> {
    store: &'a S,
    points: &'a [Point],
    recovered: RefCell<Option<List>>,
}

impl<'a, S: Store> Rosters<'a, S> {
    pub fn new(store: &'a S, bundle: &'a Bundle<'_>) -> Self {
        Self::prefix(store, &bundle.points)
    }

    pub(super) fn prefix(store: &'a S, points: &'a [Point]) -> Self {
        Self { store, points, recovered: RefCell::new(None) }
    }

    fn list<T>(&self, day: u32, root: &B32, f: impl FnOnce(&[RosterEntry]) -> T) -> Result<Option<T>, ExecError> {
        if let Some(entries) = self.store.roster(day, root) {
            return Ok(Some(f(entries)));
        }
        let mut slot = self.recovered.borrow_mut();
        if let Some(list) = slot.as_ref().filter(|l| l.day == day && l.root == *root) {
            return Ok(Some(f(&list.entries)));
        }
        let i = self.points.partition_point(|p| p.fields.native_time / DAY_MS < u64::from(day));
        let Some(at) = self.points.get(i).or_else(|| self.points.last()) else { return Ok(None) };
        let key = keys::roster(day);
        if at.state.get(&key).map_err(|_| missing())?.is_none() {
            return Ok(None);
        }
        let record = typed::get::<typed::Roster, _>(&at.state, &key)?;
        if record.roster_root != *root {
            return Ok(None);
        }
        let Some(entries) = self.store.history_roster(day, root).map_err(|_| missing())? else { return Ok(None) };
        verify_list(day, &record, &entries).map_err(|_| missing())?;
        let result = f(&entries);
        let index = ActiveWeights::verified(day, root, &record.top, &entries).ok_or_else(missing)?;
        *slot = Some(List { day, root: *root, entries, index });
        Ok(Some(result))
    }
}

impl<S: Store> RosterStore for Rosters<'_, S> {
    fn select_weighted(&self, day: u32, root: &B32, point: u64) -> Result<RosterEntry, ExecError> {
        if self.store.roster(day, root).is_some() {
            return self.store.roster_weighted(day, root, point).ok_or_else(missing);
        }
        // Restore under the selected historical roster record before
        // consulting any cached endpoints for a retired list.
        self.list(day, root, |_| ())?.ok_or_else(missing)?;
        let slot = self.recovered.borrow();
        let held = slot.as_ref().filter(|l| l.day == day && l.root == *root).ok_or_else(missing)?;
        let i = held.index.index(point).ok_or_else(missing)?;
        held.entries.get(i).copied().ok_or_else(missing)
    }

    fn root_at(&self, day: u32, top: &B32) -> Result<Option<B32>, ExecError> {
        Ok(self.store.roster_at(day, top))
    }

    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        self.list(day, root, |rows| u32::try_from(rows.len()))?.transpose().map_err(|_| missing())
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        self.list(day, root, |rows| rows.get(i as usize).copied())?.flatten().ok_or_else(missing)
    }
}
