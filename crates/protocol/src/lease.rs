//! The lease (P53 §6.2): registration by recent votes.
//!
//! An account is live for cycle N when both hold:
//!
//! - its grant resolved for N keeps at least one key valid after the no-pool
//!   rule (§5.3), which `roster::build_roster_within` checks on the
//!   resolved grants;
//! - one of its keys, valid under the grant resolved for the cycle it voted
//!   in, cast a valid in-window vote (any root, any source class) in at
//!   least one cycle from `N - LEASE_CYCLES` to N: this book.
//!
//! The seven cycles are calendar cycles (VA18).

use keys::provisional::LEASE_CYCLES;
use keys::B32;
use std::collections::{BTreeMap, BTreeSet};

/// The cycles in which each account cast a valid in-window vote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LeaseBook {
    voted: BTreeMap<B32, BTreeSet<u32>>,
}

impl LeaseBook {
    pub fn new() -> Self {
        LeaseBook::default()
    }

    /// Record a valid in-window vote of account `cid` for `cycle`. Callers
    /// record only votes that passed `votes::validate_vote` (so excluded
    /// accounts and void votes never renew the lease).
    pub fn record(&mut self, cid: B32, cycle: u32) {
        self.voted.entry(cid).or_default().insert(cycle);
    }

    /// The lease half of live for cycle N: a recorded vote in
    /// `[N - LEASE_CYCLES, N]`. Live also needs a key valid after the
    /// no-pool rule in cycle N (module documentation).
    pub fn is_live(&self, cid: &B32, n: u32) -> bool {
        self.voted.get(cid).is_some_and(|s| s.range(n.saturating_sub(LEASE_CYCLES)..=n).next().is_some())
    }

    /// The last cycle at or before N in which the account voted.
    pub fn last_vote(&self, cid: &B32, n: u32) -> Option<u32> {
        self.voted.get(cid).and_then(|s| s.range(..=n).next_back().copied())
    }

    /// Forget votes that can no longer make anyone live at cycle `n` or
    /// later.
    pub fn prune(&mut self, n: u32) {
        let floor = n.saturating_sub(LEASE_CYCLES);
        for s in self.voted.values_mut() {
            *s = s.split_off(&floor);
        }
        self.voted.retain(|_, s| !s.is_empty());
    }

    /// Every account with the cycles it voted in, ascending: what a node
    /// writes to disk to keep its lease across restarts.
    pub fn iter(&self) -> impl Iterator<Item = (&B32, &BTreeSet<u32>)> {
        self.voted.iter()
    }

    /// Merge another node's lease view, as anti-entropy sync does after the
    /// votes behind it were verified.
    pub fn merge(&mut self, other: &LeaseBook) {
        for (cid, s) in &other.voted {
            self.voted.entry(*cid).or_default().extend(s.iter().copied());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_calendar_cycles() {
        let mut l = LeaseBook::new();
        let a = [1u8; 32];
        assert!(!l.is_live(&a, 100));
        l.record(a, 100);
        // The first vote counts for the same cycle.
        assert!(l.is_live(&a, 100));
        assert!(!l.is_live(&a, 99));
        for n in 100..=107 {
            assert!(l.is_live(&a, n), "n = {}", n);
        }
        assert!(!l.is_live(&a, 108));
        assert_eq!(l.last_vote(&a, 120), Some(100));
        l.prune(108);
        assert!(!l.is_live(&a, 107));
        l.record(a, 3);
        assert!(l.is_live(&a, 3) && l.is_live(&a, 10) && !l.is_live(&a, 11) && !l.is_live(&a, 2));
        let all: Vec<(B32, Vec<u32>)> = l.iter().map(|(c, s)| (*c, s.iter().copied().collect())).collect();
        assert_eq!(all, vec![(a, vec![3])]);
    }
}
