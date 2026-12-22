//! The roster lists execution reads, from the store (`RosterStore`).
//!
//! The store keeps each list under its day and the `rosterRoot` of the
//! Roster record it was made under, so a node following two forks never
//! reads another fork's list. Two sources fill it: each fix this node ran
//! (`Applied::fixes`), kept as the block is, and a list proved with
//! `roster::verify_list` where it enters from outside a block this node
//! ran (a restart's load, state sync). A lookup reads the store's list as
//! it is and hashes nothing.

use chain_exec::consensus::{RosterEntry, RosterStore};
use chain_exec::ExecError;
use chain_tx::hash::B32;

use crate::store::Store;

/// A store's roster lists, as execution reads them.
pub struct Rosters<'a, S: Store + ?Sized>(pub &'a S);

impl<S: Store + ?Sized> RosterStore for Rosters<'_, S> {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        match self.0.roster(day, root) {
            Some(l) => {
                u32::try_from(l.len()).map(Some).map_err(|_| ExecError::Invariant("a roster list past 2^32 entries"))
            }
            None => Ok(None),
        }
    }

    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let l =
            self.0.roster(day, root).ok_or(ExecError::Invariant("no roster list under the Roster record's root"))?;
        l.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past the list"))
    }

    fn select_weighted(&self, day: u32, root: &B32, point: u64) -> Result<RosterEntry, ExecError> {
        self.0.roster_weighted(day, root, point).ok_or(ExecError::Input("active roster selection"))
    }

    fn root_at(&self, day: u32, top: &B32) -> Result<Option<B32>, ExecError> {
        Ok(self.0.roster_at(day, top))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::mem::MemStore;

    fn entry(n: u8) -> RosterEntry {
        RosterEntry {
            key_id: [n; 32],
            pubkey: [n; 48],
            account: [n + 100; 32],
            weight: u64::from(n),
            first: false,
            active: true,
        }
    }

    #[test]
    fn a_list_is_read_under_its_day_and_root_only() {
        let mut s = MemStore::new();
        s.put_roster(7, &[1; 32], &[entry(1), entry(2)]).unwrap();
        s.put_roster(7, &[2; 32], &[entry(3)]).unwrap();
        let r = Rosters(&s);
        assert_eq!(r.len(7, &[1; 32]).unwrap(), Some(2));
        assert_eq!(r.len(7, &[2; 32]).unwrap(), Some(1), "another fork's list for the same day");
        assert_eq!(r.len(8, &[1; 32]).unwrap(), None);
        assert_eq!(r.entry(7, &[1; 32], 1).unwrap(), entry(2));
        assert_eq!(r.find(7, &[1; 32], &[2; 32]).unwrap(), Some(entry(2)));
        assert!(r.entry(7, &[1; 32], 2).is_err(), "past the list");
        assert!(r.entry(9, &[1; 32], 0).is_err(), "no list");
    }

    #[test]
    fn a_list_is_found_by_its_day_and_top() {
        // Rule version 19: a NETWORK proposal's snapshot list, by the top
        // it keeps; a dropped list, another day or another top is none.
        let mut s = MemStore::new();
        let (a, b) = (vec![entry(1), entry(2)], vec![entry(3)]);
        s.put_roster(7, &[1; 32], &a).unwrap();
        s.put_roster(7, &[2; 32], &b).unwrap();
        let top = |l: &[RosterEntry]| chain_exec::consensus::roster::top_of(l).unwrap();
        let r = Rosters(&s);
        assert_eq!(r.root_at(7, &top(&a)), Ok(Some([1; 32])));
        assert_eq!(r.root_at(7, &top(&b)), Ok(Some([2; 32])));
        assert_eq!(r.root_at(8, &top(&a)), Ok(None), "another day");
        assert_eq!(r.root_at(7, &[9; 32]), Ok(None), "another top");
        s.drop_roster(7, &[1; 32]).unwrap();
        assert_eq!(Rosters(&s).root_at(7, &top(&a)), Ok(None), "dropped");
        assert_eq!(Rosters(&s).root_at(7, &top(&b)), Ok(Some([2; 32])));
    }
}
