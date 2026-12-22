//! The roster fix's candidates kept warm in memory (CHAIN-SPEC 8.1's fix,
//! read as it is; no rule changes).
//!
//! The daily roster fix reads each candidate's entry, `CandidateAt[i]`,
//! which carries what the fix needs of its account (8.1's entries,
//! draft A), up to about 300,000 of them, and each admitted account's
//! `AccountKeys`. Read from the state's tree, each read hashes its key and
//! walks the tree. [`Warm`] keeps a complete copy of those two families in
//! an ordered map, so the fix reads them from memory with no hashing and
//! no randomness.
//!
//! **What it answers.** [`Warm::view`] gives a [`StateView`] over a state:
//! a key of the two families is answered from the copy, an absent one as
//! absent, only while the copy is of that state, the state's two roots
//! equal to the copy's. Every other key, and every key of a state the copy
//! is not of, reads the state as before. A copy that has fallen behind is
//! only slow, never wrong. The values are the bytes the state holds, so
//! execution, its metering included, can't tell the two apart: work and RU
//! are priced by the records an operation names, never by how a read is
//! served.
//!
//! **Keeping it up.** [`Warm::build`] reads the two families from a state
//! whole, a prefix scan each. [`Warm::follow`] takes a block's diff as the
//! state it is of moves to the block's post-state, in time linear in the
//! diff: so the copy stays complete without being read again. It takes a
//! block only when the roots the block was prepared over are the copy's
//! (`Prepared::over_roots`) and the block was prepared over that very state
//! (`State::is_base_of`), so a sibling's block at a reorg never moves it.
//! The engine keeps one copy, for its head's state; a block on another
//! parent reads its state cold.
//!
//! **Full state only.** A witness is never warm: its absent keys are gaps
//! a proof must fill, which a copy answering "absent" would hide.
//!
//! **What it costs,** at 8.1's candidate bound (chain-exec's cost bench's
//! world: 308,484 candidates, 13,796 admitted), on the lane's build server
//! in release: the copy holds 616,968 records in 119.5 MB, about 194 bytes
//! a record (tests/warm_memory.rs bounds it), and builds in 2.7 s; the fix
//! takes 2,783 ms cold and 1,180 ms warm. A copy of CandidateAt alone holds
//! 50.9 MB, but its fix takes 1,581 ms: the admitted accounts' AccountKeys,
//! read cold, cost 400 ms, so the copy keeps both families.
//!
//! **Its reads are an interface** ([`Base`]), not a `State`, so the head's
//! state can be a fork over a shared parent once the core crates give one.
//! The frame reads a parent warm when it is built with
//! [`crate::frame::Parent::warm`], which takes the view over the parent's
//! own state.

use std::collections::BTreeMap;

use chain_state::keys::{family, family_of};
use chain_state::state::{check_entry, Diff, Entries, StateError, StateScan, StateView};
use chain_state::{Prepared, State};
use chain_tx::hash::B32;

/// The families the copy holds.
pub const FAMILIES: [u16; 2] = [family::CANDIDATE_AT, family::ACCOUNT_KEYS];

/// How many records a prefix scan takes at a time while building.
const SCAN_CHUNK: usize = 4_096;

fn warm_family(key: &[u8]) -> bool {
    family_of(key).is_some_and(|f| FAMILIES.contains(&f))
}

/// A state the copy can be of: it reads keys, scans prefixes, names itself
/// by its two roots, appStateRoot and registrationRoot, knows the blocks
/// prepared over it, and says whether it is a witness.
pub trait Base: StateView + StateScan {
    fn roots(&self) -> (B32, B32);
    /// Whether `p` was prepared over this very state.
    fn is_base_of(&self, p: &Prepared) -> bool;
    fn is_witness(&self) -> bool;
}

impl Base for State {
    fn roots(&self) -> (B32, B32) {
        State::roots(self)
    }

    fn is_base_of(&self, p: &Prepared) -> bool {
        State::is_base_of(self, p)
    }

    fn is_witness(&self) -> bool {
        State::is_witness(self)
    }
}

/// A complete copy of the two families of one state, and that state's
/// roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warm {
    records: BTreeMap<Vec<u8>, Vec<u8>>,
    roots: (B32, B32),
}

impl Warm {
    /// The copy of `state`'s two families.
    pub fn build(state: &dyn Base) -> Result<Warm, StateError> {
        let mut records = BTreeMap::new();
        for f in FAMILIES {
            let prefix = f.to_be_bytes();
            let mut after: Option<Vec<u8>> = None;
            loop {
                let chunk = state.range(&prefix, after.as_deref(), SCAN_CHUNK)?;
                let done = chunk.len() < SCAN_CHUNK;
                after = chunk.last().map(|(k, _)| k.clone());
                records.extend(chunk);
                if done {
                    break;
                }
            }
        }
        Ok(Warm { records, roots: state.roots() })
    }

    /// Whether the copy is of `state`: a full state with the copy's roots.
    pub fn is_of(&self, state: &dyn Base) -> bool {
        !state.is_witness() && self.roots == state.roots()
    }

    /// The roots of the state the copy is of.
    pub fn roots(&self) -> (B32, B32) {
        self.roots
    }

    /// Records held.
    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// The copy follows `parent`, the state it is of, to the block `p`
    /// prepared over that very state, before `p` is committed. A copy of
    /// another state, or a block prepared over another, takes nothing: the
    /// copy stays of the state it was, so a view of the new one reads it
    /// cold until the copy is built again.
    pub fn follow(&mut self, parent: &dyn Base, p: &Prepared) {
        // The roots the block records it was prepared over, then the state
        // itself.
        if self.roots != p.over_roots() || !self.is_of(parent) || !parent.is_base_of(p) {
            return;
        }
        self.take(p.diff());
        self.roots = p.roots();
    }

    /// The two families' writes of `diff`.
    fn take(&mut self, diff: &Diff) {
        for (k, v) in diff {
            if !warm_family(k) {
                continue;
            }
            match v {
                Some(v) => self.records.insert(k.clone(), v.clone()),
                None => self.records.remove(k),
            };
        }
    }

    /// A view of `state` through the copy: from memory while the copy is of
    /// it, else the state's own reads.
    pub fn view<'a>(&'a self, state: &'a dyn Base) -> View<'a> {
        View { state, warm: self.is_of(state).then_some(self) }
    }
}

/// [`Warm::view`]'s reads.
pub struct View<'a> {
    state: &'a dyn Base,
    warm: Option<&'a Warm>,
}

impl View<'_> {
    /// Whether the two families are read from the copy.
    pub fn is_warm(&self) -> bool {
        self.warm.is_some()
    }
}

impl StateView for View<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        match self.warm {
            // The state's own check first, so a key it refuses is refused
            // here the same way.
            Some(w) if warm_family(key) => {
                check_entry(key, None)?;
                Ok(w.records.get(key).cloned())
            }
            _ => self.state.get(key),
        }
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.state.range_counted(prefix, count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::keys;
    use chain_state::state::StateWrite;
    use chain_state::Overlay;
    use proptest::prelude::*;

    /// A record of `key`'s family: its family, a version, then `n`.
    fn value(key: &[u8], n: u8) -> Vec<u8> {
        [&key[..2], &[0, 1, n][..]].concat()
    }

    fn account(i: u8) -> B32 {
        [i; 32]
    }

    /// A key of one of the two families, or of one the copy leaves out.
    fn key(kind: u8, i: u8) -> Vec<u8> {
        match kind % 4 {
            0 => keys::candidate_at(u32::from(i)),
            1 => keys::account_keys(&account(i)),
            2 => keys::validator_auth(&account(i)),
            _ => keys::principal(&account(i)),
        }
    }

    fn state_of(writes: &[(u8, u8, Option<u8>)]) -> State {
        let mut s = State::new();
        apply(&mut s, writes);
        s
    }

    fn apply(s: &mut dyn StateWrite, writes: &[(u8, u8, Option<u8>)]) {
        for &(kind, i, v) in writes {
            let k = key(kind, i);
            match v {
                Some(n) => s.set(&k, value(&k, n)).unwrap(),
                None => s.delete(&k).unwrap(),
            }
        }
    }

    /// Every key the tests use, read through the view and from the state.
    fn same_reads(w: &Warm, s: &State) {
        let v = w.view(s);
        for kind in 0..4 {
            for i in 0..12 {
                let k = key(kind, i);
                assert_eq!(v.get(&k), s.get(&k), "{k:?}");
            }
        }
    }

    #[test]
    fn a_copy_holds_the_two_families_whole() {
        let s = state_of(&[(0, 1, Some(1)), (1, 1, Some(2)), (2, 0, Some(3)), (3, 1, Some(4)), (1, 2, Some(5))]);
        let w = Warm::build(&s).unwrap();
        assert_eq!(w.len(), 3, "the ValidatorAuth and the principal are not copied");
        assert!(w.is_of(&s) && w.view(&s).is_warm());
        same_reads(&w, &s);
    }

    #[test]
    fn a_large_family_is_built_across_scan_chunks() {
        let mut s = State::new();
        for i in 0..(SCAN_CHUNK as u32 * 2 + 3) {
            let k = keys::candidate_at(i);
            s.set(&k, value(&k, 1)).unwrap();
        }
        assert_eq!(Warm::build(&s).unwrap().len(), SCAN_CHUNK * 2 + 3);
    }

    #[test]
    fn a_copy_follows_a_block_to_its_post_state() {
        let s = state_of(&[(0, 1, Some(1)), (1, 1, Some(2)), (2, 0, Some(3))]);
        let mut w = Warm::build(&s).unwrap();
        let mut o = Overlay::new(&s);
        apply(&mut o, &[(0, 1, None), (1, 1, Some(9)), (2, 4, Some(1)), (3, 2, Some(1))]);
        let p = s.prepare(o.into_diff()).unwrap();
        w.follow(&s, &p);
        let mut s = s;
        s.commit(p).unwrap();
        assert!(w.is_of(&s));
        assert_eq!(w, Warm::build(&s).unwrap(), "the same as a fresh copy");
        same_reads(&w, &s);
    }

    #[test]
    fn a_copy_of_another_state_reads_the_state() {
        // A copy that missed a block takes no later one, and its view reads
        // the state: only slow, never wrong.
        let s = state_of(&[(1, 1, Some(2))]);
        let w = Warm::build(&s).unwrap();
        let mut moved = s.fork();
        moved.set(&key(1, 1), value(&key(1, 1), 7)).unwrap();
        let v = w.view(&moved);
        assert!(!v.is_warm());
        assert_eq!(v.get(&key(1, 1)).unwrap(), Some(value(&key(1, 1), 7)));
        let mut stale = w.clone();
        let mut o = Overlay::new(&moved);
        apply(&mut o, &[(1, 1, Some(8))]);
        let p = moved.prepare(o.into_diff()).unwrap();
        stale.follow(&moved, &p);
        assert_eq!(stale, w, "it took nothing");
    }

    #[test]
    fn a_fork_is_its_sources_base_until_one_of_them_writes() {
        // The core's State::fork is O(1) on a persistent index
        // (FORK_IS_COPY false): a fork shares its source's trees, so
        // `is_base_of` answers for both, and both hold the same records.
        // A block prepared over the fork moves a copy of the source to the
        // post-state the source reaches by committing it. Once the source
        // has committed, its trees are new, and a block prepared over the
        // fork, which still holds the old ones, moves a copy of the
        // source's new state not at all.
        const { assert!(!chain_state::FORK_IS_COPY) };
        let mut s = state_of(&[(0, 1, Some(1)), (1, 1, Some(2)), (2, 0, Some(3))]);
        let f = s.fork();
        let mut o = Overlay::new(&f);
        apply(&mut o, &[(0, 2, Some(4)), (1, 1, Some(5))]);
        let p = f.prepare(o.into_diff()).unwrap();
        assert!(s.is_base_of(&p) && f.is_base_of(&p), "a fork shares its source's trees");
        let mut w = Warm::build(&s).unwrap();
        w.follow(&s, &p);
        s.commit(p).unwrap();
        assert!(w.is_of(&s));
        assert_eq!(w, Warm::build(&s).unwrap(), "the source's post-state, as a fresh copy");
        let mut o = Overlay::new(&f);
        apply(&mut o, &[(0, 3, Some(6))]);
        let late = f.prepare(o.into_diff()).unwrap();
        assert!(f.is_base_of(&late) && !s.is_base_of(&late), "the source wrote: its trees are new");
        let before = w.clone();
        w.follow(&s, &late);
        assert_eq!(w, before, "it took nothing");
        same_reads(&w, &s);
    }

    #[test]
    fn a_block_prepared_over_another_state_moves_no_copy() {
        // A copy of A, and a block prepared over B, a sibling at a reorg:
        // followed with A named as its parent, the copy takes nothing, stays
        // a copy of A, and isn't warm on B with the block.
        let a = state_of(&[(0, 1, Some(1)), (1, 1, Some(2))]);
        let w = Warm::build(&a).unwrap();
        let b = state_of(&[(0, 1, Some(3)), (1, 1, Some(2))]);
        let mut o = Overlay::new(&b);
        apply(&mut o, &[(0, 2, Some(4))]);
        let p = b.prepare(o.into_diff()).unwrap();
        let mut copy = w.clone();
        copy.follow(&a, &p);
        assert_eq!(copy, w, "it took nothing");
        assert!(copy.is_of(&a));
        let mut b = b;
        b.commit(p).unwrap();
        assert!(!copy.view(&b).is_warm());
        same_reads(&copy, &b);
    }

    /// A full state that says it is a witness.
    struct Witness(State);

    impl StateView for Witness {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            self.0.get(key)
        }
        fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
            self.0.range_counted(prefix, count)
        }
    }

    impl StateScan for Witness {
        fn range(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Entries, StateError> {
            self.0.range(prefix, after, limit)
        }
    }

    impl Base for Witness {
        fn roots(&self) -> (B32, B32) {
            self.0.roots()
        }
        fn is_base_of(&self, p: &Prepared) -> bool {
            self.0.is_base_of(p)
        }
        fn is_witness(&self) -> bool {
            true
        }
    }

    #[test]
    fn a_witness_is_never_read_warm() {
        // Its absent keys are gaps a proof must fill: the view reads the
        // witness, never the copy, though the roots are the copy's.
        let s = state_of(&[(0, 1, Some(1)), (1, 1, Some(2))]);
        let w = Warm::build(&s).unwrap();
        let witness = Witness(s.fork());
        assert_eq!(witness.roots(), w.roots());
        assert!(!w.is_of(&witness) && !w.view(&witness).is_warm());
    }

    #[test]
    fn a_key_the_state_refuses_is_refused_the_same() {
        let s = state_of(&[(1, 1, Some(2))]);
        let w = Warm::build(&s).unwrap();
        let v = w.view(&s);
        let long = [&keys::account_keys(&account(1))[..], &[0u8; 300][..]].concat();
        for k in [vec![0x0C, 0x21], long] {
            assert_eq!(v.get(&k), s.get(&k), "{k:?}");
        }
    }

    proptest! {
        #[test]
        fn a_copy_that_follows_every_block_is_a_fresh_copy(
            start in proptest::collection::vec((0u8..4, 0u8..12, proptest::option::of(0u8..8)), 0..20),
            blocks in proptest::collection::vec(
                proptest::collection::vec((0u8..4, 0u8..12, proptest::option::of(0u8..8)), 0..12),
                1..6,
            ),
        ) {
            let mut s = state_of(&start);
            let mut w = Warm::build(&s).unwrap();
            for b in blocks {
                let mut o = Overlay::new(&s);
                apply(&mut o, &b);
                let p = s.prepare(o.into_diff()).unwrap();
                w.follow(&s, &p);
                s.commit(p).unwrap();
                prop_assert!(w.is_of(&s));
                prop_assert_eq!(&w, &Warm::build(&s).unwrap());
                same_reads(&w, &s);
            }
        }
    }
}
