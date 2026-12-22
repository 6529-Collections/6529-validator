//! The TDH lists a block's own execution reads for the day its SYSTEM item
//! applies.
//!
//! A TDH_DAILY_APPLY sets `Meta.tdhCycleCurrent` to its day before the
//! block's AUTH section runs, so 8.1's check 9 reads an account's weight
//! from that day's wallet list (`weight::account_weight`). The engine's
//! held lists ([`HeldLists`]) take a day only once a block that applies it
//! is kept (`keep_tdh`), after its execution: read from them alone, such a
//! block's execution stops (`ExecError::Input`), a proposer builds no
//! block and an importer can't judge one. So execution reads [`WithDay`]:
//! the held lists, with the applied day's beside them. The proposer gives
//! its own day; import gives the lists the store keeps under the item's key
//! (a kept block's, as a restart replays it, or an old day's fetched
//! lists), else this node's own day when the item is it.

use chain_exec::tdh::{Actor, DayLists, HeldLists, Lists, TdhInputs, TdhLeaf};
use chain_exec::ExecError;
use chain_tx::hash::B32;

/// `base`, with one more day's lists (`day`) read first for that day.
pub struct WithDay<'a> {
    pub base: &'a dyn TdhInputs,
    pub day: &'a HeldLists,
}

impl WithDay<'_> {
    fn of(&self, day: u32) -> &dyn TdhInputs {
        if self.day.roots(day).is_some() {
            self.day
        } else {
            self.base
        }
    }
}

impl TdhInputs for WithDay<'_> {
    fn leaf(&self, d: &DayLists, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.of(d.day).leaf(d, a)
    }

    fn cluster(&self, d: &DayLists, cid: &B32) -> Result<Vec<TdhLeaf>, ExecError> {
        self.of(d.day).cluster(d, cid)
    }

    fn change(&self, d: &DayLists, i: u32) -> Result<[u8; 20], ExecError> {
        self.of(d.day).change(d, i)
    }

    fn paired(&self, d: &DayLists, x: &[u8; 20], y: &[u8; 20]) -> Result<bool, ExecError> {
        self.of(d.day).paired(d, x, y)
    }

    fn actor(&self, d: &DayLists, w: &[u8; 20]) -> Result<Option<Actor>, ExecError> {
        self.of(d.day).actor(d, w)
    }

    fn leaf_under(&self, day: u32, wallet_root: &B32, a: &[u8; 20]) -> Result<Option<TdhLeaf>, ExecError> {
        self.of(day).leaf_under(day, wallet_root, a)
    }
}

/// Day `day`'s `lists` held alone for execution, when they give `want`'s
/// roots and counts; `None` when they don't.
pub fn one_day(day: u32, lists: Lists, want: &DayLists) -> Option<HeldLists> {
    let mut h = HeldLists::new();
    (h.insert_lists(day, lists).ok()? == *want).then_some(h)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(w: u8, tdh: u64) -> TdhLeaf {
        TdhLeaf { wallet: [w; 20], cid: [w; 32], identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
    }

    fn lists(leaves: Vec<TdhLeaf>) -> Lists {
        Lists { leaves, ..Lists::default() }
    }

    /// The day beside is read for its own day alone; every other day from
    /// the base, and a day neither holds is still the base's error.
    #[test]
    fn the_day_beside_is_read_for_its_day_alone() {
        let mut base = HeldLists::new();
        let d1 = base.insert_lists(1, lists(vec![leaf(1, 10)])).unwrap();
        let mut probe = HeldLists::new();
        let d2 = probe.insert_lists(2, lists(vec![leaf(1, 20), leaf(2, 5)])).unwrap();
        let beside = one_day(2, lists(vec![leaf(1, 20), leaf(2, 5)]), &d2).expect("its roots");
        let w = WithDay { base: &base, day: &beside };
        assert_eq!(w.leaf(&d1, &[1; 20]).unwrap().map(|l| l.identity_tdh), Some(10));
        assert_eq!(w.leaf(&d2, &[1; 20]).unwrap().map(|l| l.identity_tdh), Some(20));
        assert!(base.leaf(&d2, &[1; 20]).is_err(), "the base alone doesn't hold day 2");
        let d3 = DayLists { day: 3, ..d2 };
        assert!(w.leaf(&d3, &[1; 20]).is_err());
        assert!(one_day(2, lists(vec![leaf(1, 21)]), &d2).is_none(), "lists that give other roots");
    }
}
