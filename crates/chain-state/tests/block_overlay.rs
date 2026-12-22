//! The block overlay (`BlockOverlay`, `State::prepare`, `State::commit`)
//! against a full copy of the state, over random states and blocks: the
//! same roots before the commit, the same records after it, the same on a
//! witness, and a dropped or refused block that leaves its base as it was.

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::state::Diff;
use chain_state::{BlockOverlay, Recorder, State, StateError, StateScan, StateView, StateWrite};
use chain_tx::hash::keccak256;
use proptest::prelude::*;

fn key(i: u16, registration: bool) -> Vec<u8> {
    if registration {
        keys::randao_mix(i as u64)
    } else {
        keys::balance(keys::HolderKind::Principal, &keccak256(&i.to_be_bytes()), &[7; 32])
    }
}

fn val(k: &[u8], v: u8) -> Vec<u8> {
    vec![k[0], k[1], 0, 1, v]
}

/// A write: `(key, registration, Some(value) or a delete)`.
type Write = (u16, bool, Option<u8>);

fn writes(n: usize) -> impl Strategy<Value = Vec<Write>> {
    proptest::collection::vec((0u16..64, any::<bool>(), proptest::option::of(any::<u8>())), 0..n)
}

fn state_of(ws: &[Write]) -> State {
    let mut s = State::new();
    for &(i, r, v) in ws {
        let k = key(i, r);
        match v {
            Some(v) => s.set(&k, val(&k, v)).unwrap(),
            None => s.delete(&k).unwrap(),
        }
    }
    s
}

/// A block's writes through an overlay over `base`, read back as it goes.
fn block_over<'a>(base: &'a State, ws: &[Write]) -> BlockOverlay<'a> {
    let mut o = BlockOverlay::new(base);
    for &(i, r, v) in ws {
        let k = key(i, r);
        match v {
            Some(v) => o.set(&k, val(&k, v)).unwrap(),
            None => o.delete(&k).unwrap(),
        }
        assert_eq!(o.get(&k).unwrap(), v.map(|v| val(&k, v)));
    }
    o
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(300))]

    /// On full state: the overlay's prepared roots are a copy's after the
    /// same writes, and the committed state is that copy, records, index
    /// and trees.
    #[test]
    fn the_overlay_is_a_copy_without_the_copy(start in writes(80), block in writes(40)) {
        let mut base = state_of(&start);
        let mut copy = base.copy_full();
        let diff: Diff = block_over(&base, &block).into_diff();
        copy.apply(&diff).unwrap();
        let p = block_over(&base, &block).prepare().unwrap();
        prop_assert_eq!(p.roots(), copy.roots());
        prop_assert_eq!(p.len(), copy.len());
        prop_assert_eq!(p.diff(), &diff);
        base.commit(p).unwrap();
        prop_assert_eq!(&base, &copy);
        prop_assert_eq!(base.entries().unwrap(), copy.entries().unwrap());
        prop_assert_eq!(base.range(&[0x09, 0x01], None, usize::MAX).unwrap(), copy.range(&[0x09, 0x01], None, usize::MAX).unwrap());
    }

    /// A block dropped before its commit, or prepared and never committed,
    /// leaves its base as it was.
    #[test]
    fn a_dropped_block_changes_nothing(start in writes(80), block in writes(40)) {
        let base = state_of(&start);
        let before = base.copy_full();
        drop(block_over(&base, &block));
        prop_assert_eq!(&base, &before);
        let p = block_over(&base, &block).prepare().unwrap();
        drop(p);
        prop_assert_eq!(&base, &before);
    }

    /// Over a witness of what the block reads and writes: the same roots
    /// and, committed, the same roots and values as full state.
    #[test]
    fn over_a_witness(start in writes(80), block in writes(30)) {
        let mut full = state_of(&start);
        let rec = Recorder::new(&full);
        for &(i, r, _) in &block {
            rec.get(&key(i, r)).unwrap();
        }
        let mut touched: BTreeSet<Vec<u8>> = rec.keys();
        let diff: Diff = block_over(&full, &block).into_diff();
        touched.extend(diff.keys().cloned());
        let (app, reg) = full.roots();
        let mut wit = State::decode_witness(&full.witness(&touched).encode_witness(), &app, &reg).unwrap();
        let on_wit = block_over(&wit, &block).prepare().unwrap();
        let on_full = block_over(&full, &block).prepare().unwrap();
        prop_assert_eq!(on_wit.roots(), on_full.roots());
        wit.commit(on_wit).unwrap();
        full.commit(on_full).unwrap();
        prop_assert_eq!(wit.roots(), full.roots());
        for k in &touched {
            prop_assert_eq!(wit.get(k).unwrap(), full.get(k).unwrap());
        }
    }

    /// On a witness of one record, a block's write either prepares the
    /// roots full state gives or stops the block with a witness gap, the
    /// witness as it was.
    #[test]
    fn a_witness_gives_full_states_roots_or_stops(start in writes(80), w in (0u16..128, any::<bool>(), proptest::option::of(any::<u8>()))) {
        let full = state_of(&start);
        prop_assume!(full.len().0 > 0);
        let some = full.entries().unwrap()[0].0.clone();
        let (app, reg) = full.roots();
        let wit = State::decode_witness(&full.witness(&[some].into()).encode_witness(), &app, &reg).unwrap();
        let before = wit.copy_full();
        let k = key(w.0, w.1);
        let diff: Diff = [(k.clone(), w.2.map(|v| val(&k, v)))].into();
        match wit.prepare(diff.clone()) {
            Ok(p) => prop_assert_eq!(p.roots(), full.prepare(diff).unwrap().roots()),
            Err(e) => prop_assert!(e.stops_block(), "{:?}", e),
        }
        prop_assert_eq!(&wit, &before);
    }
}

/// A record the witness leaves out: writing it stops the block at
/// `prepare`, and the witness is as it was.
#[test]
fn a_witness_gap_prepares_nothing() {
    let full = state_of(&(0..64).map(|i| (i, false, Some(1))).collect::<Vec<_>>());
    let entries = full.entries().unwrap();
    let (app, reg) = full.roots();
    let wit =
        State::decode_witness(&full.witness(&[entries[0].0.clone()].into()).encode_witness(), &app, &reg).unwrap();
    let before = wit.copy_full();
    let mut gaps = 0;
    for (k, _) in &entries[1..] {
        let diff: Diff = [(k.clone(), None)].into();
        if let Err(e) = wit.prepare(diff) {
            assert!(e.stops_block(), "{e:?}");
            gaps += 1;
        }
        assert_eq!(wit, before);
    }
    assert!(gaps > 0, "some record outside the witness");
}

#[test]
fn a_bad_write_prepares_nothing() {
    let base = state_of(&[(1, false, Some(1)), (2, true, Some(2))]);
    let before = base.copy_full();
    let k = key(3, false);
    let mut diff = Diff::new();
    diff.insert(k.clone(), Some(val(&k, 3)));
    diff.insert(key(4, false), Some(vec![9, 9, 0, 1]));
    assert_eq!(base.prepare(diff), Err(StateError::ValueFamily));
    assert_eq!(base, before);
}

/// A block names the roots of the state it was prepared over: its base's
/// before its own writes, each tree's apart, and after the commit the next
/// block names the committed roots. Over a witness they are the full
/// state's, since equal roots name equal contents.
#[test]
fn a_block_names_the_roots_it_was_prepared_over() {
    let mut full = state_of(&(0..64).map(|i| (i, i % 3 == 0, Some(1))).collect::<Vec<_>>());
    let before = full.roots();
    let (k, r) = (key(70, false), key(71, true));
    let write = |base: &State| {
        let mut o = BlockOverlay::new(base);
        o.set(&k, val(&k, 9)).unwrap();
        o.set(&r, val(&r, 9)).unwrap();
        o.prepare().unwrap()
    };
    let p = write(&full);
    assert_eq!(p.over_roots(), before);
    assert_ne!(p.roots().0, before.0, "the block changes the app tree");
    assert_ne!(p.roots().1, before.1, "and the registration tree");
    let wit =
        State::decode_witness(&full.witness(&[k.clone(), r.clone()].into()).encode_witness(), &before.0, &before.1)
            .unwrap();
    assert_eq!(write(&wit).over_roots(), before);
    let after = p.roots();
    full.commit(p).unwrap();
    assert_eq!(full.roots(), after);
    let k2 = key(72, false);
    let mut o = BlockOverlay::new(&full);
    o.set(&k2, val(&k2, 9)).unwrap();
    assert_eq!(o.prepare().unwrap().over_roots(), after);
}

#[test]
fn a_stale_block_is_refused() {
    let mut base = state_of(&[(1, false, Some(1))]);
    let k = key(2, false);
    let mut o = BlockOverlay::new(&base);
    o.set(&k, val(&k, 2)).unwrap();
    let p = o.prepare().unwrap();
    // The base moves on before the commit.
    let k3 = key(3, false);
    base.set(&k3, val(&k3, 3)).unwrap();
    let before = base.copy_full();
    assert_eq!(base.commit(p), Err(StateError::Stale));
    assert_eq!(base, before);
}

/// The commit never copies the key index, since no state shares another's:
/// a block that adds a key changes the one index in place, the same
/// allocation before and after, whether or not a whole copy is alive: a
/// copy (`copy_full`) has its own index from the start and keeps the old
/// keys.
#[test]
fn a_commit_changes_the_index_in_place() {
    let mut base = state_of(&(0..64).map(|i| (i, false, Some(1))).collect::<Vec<_>>());
    let block = |base: &State, i: u16| {
        let k = key(i, false);
        let mut o = BlockOverlay::new(base);
        o.set(&k, val(&k, 7)).unwrap();
        o.prepare().unwrap()
    };
    let before = base.key_index_id();
    let p = block(&base, 100);
    base.commit(p).unwrap();
    assert_eq!(base.key_index_id(), before, "the index is changed in place");
    assert_eq!(base.get(&key(100, false)).unwrap(), Some(val(&key(100, false), 7)));
    // A whole copy has its own index, copied when it is made; the commit
    // after it still changes the base's in place.
    let copy = base.copy_full();
    assert_ne!(copy.key_index_id(), base.key_index_id(), "copy_full copies the index");
    let p = block(&base, 101);
    base.commit(p).unwrap();
    assert_eq!(base.key_index_id(), before, "a copy alive: the index is still changed in place");
    assert_eq!(copy.get(&key(101, false)).unwrap(), None);
    assert_eq!(copy.range(&key(0, false)[..2], None, usize::MAX).unwrap().len(), 65);
    assert_eq!(base.range(&key(0, false)[..2], None, usize::MAX).unwrap().len(), 66);
    // An update of a key the index holds leaves it as it is.
    let p = block(&base, 101);
    base.commit(p).unwrap();
    assert_eq!(base.key_index_id(), before, "no key added or deleted");
}

/// A block prepared on a witness is refused by the full state with the
/// same roots, and one prepared on the full state by the witness: Stale,
/// nothing changed. Equal roots are not enough; committing the witness's
/// pruned trees into the full state would leave it partial.
#[test]
fn a_block_commits_only_to_the_state_it_was_prepared_on() {
    let mut full = state_of(&(0..64).map(|i| (i, i % 3 == 0, Some(1))).collect::<Vec<_>>());
    let k = key(5, false);
    let (app, reg) = full.roots();
    let mut wit = State::decode_witness(&full.witness(&[k.clone()].into()).encode_witness(), &app, &reg).unwrap();
    let write = |base: &State| {
        let mut o = BlockOverlay::new(base);
        o.set(&k, val(&k, 9)).unwrap();
        o.prepare().unwrap()
    };
    let (on_wit, on_full) = (write(&wit), write(&full));
    assert_eq!(on_wit.roots(), on_full.roots());
    let (full_before, wit_before) = (full.copy_full(), wit.copy_full());
    assert_eq!(full.commit(on_wit.clone()), Err(StateError::Stale));
    assert_eq!(full, full_before);
    assert!(!full.is_witness());
    assert_eq!(wit.commit(on_full.clone()), Err(StateError::Stale));
    assert_eq!(wit, wit_before);
    // Another full state with the same records and roots is not the one
    // either.
    let mut twin = state_of(&(0..64).map(|i| (i, i % 3 == 0, Some(1))).collect::<Vec<_>>());
    assert_eq!(twin.roots(), full.roots());
    assert_eq!(twin.commit(on_full.clone()), Err(StateError::Stale));
    // Each commits to its own, and a copy that shares the trees is the same
    // state.
    let mut copy = full.copy_full();
    copy.commit(on_full.clone()).unwrap();
    wit.commit(on_wit).unwrap();
    full.commit(on_full).unwrap();
    assert_eq!(full, copy);
    assert_eq!(wit.roots(), full.roots());
    assert!(wit.is_witness() && !full.is_witness());
}
