//! Properties over random write sequences: the tree equals P31's
//! definition over the final key set, whatever the order; proofs verify
//! for members and absences; a witness executes like the full state; an
//! overlay's diff gives the state its writes would.

use std::collections::{BTreeMap, BTreeSet};

use chain_state::keys;
use chain_state::proof::TreeProof;
use chain_state::tree::{bit, leaf_hash, node_hash, path_of, RootClass, Tree};
use chain_state::{Overlay, State, StateScan, StateView, StateWrite};
use chain_tx::hash::{keccak256, B32, ZERO32};
use proptest::prelude::*;

/// P31 §5.4 by its definition.
fn definition_top(items: &[(B32, B32)], depth: usize) -> B32 {
    match items.len() {
        0 => ZERO32,
        1 => leaf_hash(&items[0].0, &items[0].1),
        _ => {
            let (r, l): (Vec<_>, Vec<_>) = items.iter().partition(|(p, _)| bit(p, depth));
            node_hash(&definition_top(&l, depth + 1), &definition_top(&r, depth + 1))
        }
    }
}

fn key(i: u16, registration: bool) -> Vec<u8> {
    if registration {
        keys::randao_mix(i as u64)
    } else {
        keys::balance(keys::HolderKind::Principal, &keccak256(&i.to_be_bytes()), &[7; 32])
    }
}

/// A value of the key's family, schema version 1 (a member's value
/// carries its key's family, CHAIN-SPEC §4.6 rule 5).
fn val(k: &[u8], v: u8) -> Vec<u8> {
    vec![k[0], k[1], 0, 1, v]
}

#[derive(Clone, Debug)]
enum Op {
    Set(u16, bool, u8),
    Delete(u16, bool),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        3 => (0u16..120, any::<bool>(), any::<u8>()).prop_map(|(k, r, v)| Op::Set(k, r, v)),
        1 => (0u16..120, any::<bool>()).prop_map(|(k, r)| Op::Delete(k, r)),
    ]
}

fn run(s: &mut impl StateWrite, ops: &[Op]) {
    for o in ops {
        match o {
            Op::Set(k, r, v) => s.set(&key(*k, *r), val(&key(*k, *r), *v)).unwrap(),
            Op::Delete(k, r) => s.delete(&key(*k, *r)).unwrap(),
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    #[test]
    fn tree_equals_the_definition(ops in proptest::collection::vec(op(), 0..150)) {
        let mut t = Tree::new();
        let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
        for o in &ops {
            match o {
                Op::Set(k, _, v) => {
                    let added = t.insert(&key(*k, false), val(&key(*k, false), *v)).unwrap();
                    prop_assert_eq!(added, model.insert(key(*k, false), val(&key(*k, false), *v)).is_none());
                }
                Op::Delete(k, _) => {
                    let gone = t.remove(&key(*k, false)).unwrap();
                    prop_assert_eq!(gone, model.remove(&key(*k, false)).is_some());
                }
            }
        }
        let items: Vec<(B32, B32)> = model.iter().map(|(k, v)| (path_of(k), keccak256(v))).collect();
        prop_assert_eq!(t.top_hash(), definition_top(&items, 0));
        prop_assert_eq!(t.len(), model.len() as u64);
        // Every probed key proves, present or absent, with its true value.
        let root = t.root(RootClass::App);
        for k in 0u16..130 {
            let p = t.prove(RootClass::App, &key(k, false)).unwrap();
            prop_assert_eq!(p.verify(&root), Ok(()));
            prop_assert_eq!(p.value.as_ref(), model.get(&key(k, false)));
        }
    }

    #[test]
    fn witness_executes_like_full_state(
        before in proptest::collection::vec(op(), 0..120),
        block in proptest::collection::vec(op(), 1..25),
    ) {
        let mut full = State::new();
        run(&mut full, &before);
        let touched: BTreeSet<Vec<u8>> = block.iter().map(|o| match o {
            Op::Set(k, r, _) | Op::Delete(k, r) => key(*k, *r),
        }).collect();
        let (a, r) = full.roots();
        let bytes = full.witness(&touched).encode_witness();
        let mut w = State::decode_witness(&bytes, &a, &r).unwrap();
        // Reads agree on every touched key.
        for k in &touched {
            prop_assert_eq!(w.get(k).unwrap(), full.get(k).unwrap());
        }
        run(&mut w, &block);
        run(&mut full, &block);
        prop_assert_eq!(w.roots(), full.roots());
        prop_assert_eq!(w.len(), full.len());
    }

    #[test]
    fn an_overlay_diff_is_its_writes(
        before in proptest::collection::vec(op(), 0..100),
        block in proptest::collection::vec(op(), 0..40),
    ) {
        let mut base = State::new();
        run(&mut base, &before);
        let mut direct = base.copy_full();
        run(&mut direct, &block);
        let mut o = Overlay::new(&base);
        run(&mut o, &block);
        let diff = o.into_diff();
        let mut applied = base.copy_full();
        applied.apply(&diff).unwrap();
        prop_assert_eq!(applied.roots(), direct.roots());
        prop_assert_eq!(applied.entries().unwrap(), direct.entries().unwrap());
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(200))]

    /// A prefix range through nested overlays, with their sets, deletions
    /// and limits, equals the range of the state the writes produce.
    #[test]
    fn overlay_ranges_equal_the_written_state(
        before in proptest::collection::vec(op(), 0..100),
        outer in proptest::collection::vec(op(), 0..30),
        inner in proptest::collection::vec(op(), 0..30),
        limit in 0usize..80,
    ) {
        let mut base = State::new();
        run(&mut base, &before);
        let mut direct = base.copy_full();
        run(&mut direct, &outer);
        run(&mut direct, &inner);
        let mut o = Overlay::new(&base);
        run(&mut o, &outer);
        let mut i = Overlay::new(&o);
        run(&mut i, &inner);
        for prefix in [vec![0x09, 0x01], vec![0x0C, 0x0B], vec![0x09], vec![]] {
            prop_assert_eq!(i.range(&prefix, None, limit).unwrap(), direct.range(&prefix, None, limit).unwrap());
        }
    }

    /// Decoders of untrusted bytes never panic: witnesses and proofs, from
    /// random bytes and from one valid witness with edits.
    #[test]
    fn decoders_never_panic(junk in proptest::collection::vec(any::<u8>(), 0..400), at in any::<prop::sample::Index>(), byte in any::<u8>()) {
        let _ = TreeProof::decode(&junk);
        let _ = chain_state::StateProof::decode(&junk);
        let mut headed = vec![0x41, 0x14, 0, 1];
        headed.extend_from_slice(&junk);
        let _ = chain_state::StateProof::decode(&headed);
        let _ = State::decode_witness(&junk, &[0; 32], &[0; 32]);
        let mut s = State::new();
        run(&mut s, &[Op::Set(1, false, 1), Op::Set(2, false, 2), Op::Set(3, true, 3)]);
        let (a, r) = s.roots();
        let mut w = s.witness(&[key(1, false)].into()).encode_witness();
        let i = at.index(w.len());
        w[i] = byte;
        if let Ok(ws) = State::decode_witness(&w, &a, &r) {
            // Whatever decodes against the right roots reads the truth.
            prop_assert_eq!(ws.get(&key(1, false)).ok().flatten(), s.get(&key(1, false)).unwrap());
        }
        let p = s.prove(&key(2, false)).unwrap();
        let mut pb = p.encode();
        let j = at.index(pb.len());
        pb[j] = byte;
        if let Some(q) = TreeProof::decode(&pb) {
            if q.verify(&a).is_ok() {
                prop_assert_eq!(q.value, s.get(&q.state_key).unwrap());
            }
        }
    }
}

fn mixes_prefix() -> Vec<u8> {
    keys::KeyBuilder::new(keys::family::RANDAO_MIX).build()
}

/// One block: two nested overlays of random writes, the inner one failing
/// half the time, then a counted range over the mixes. Returns the diff and
/// what the range saw.
fn block<V: StateView + ?Sized>(
    view: &V,
    outer: &[Op],
    inner: &[Op],
    fail_inner: bool,
    count: u64,
) -> (chain_state::Diff, usize) {
    let mut o = Overlay::new(view);
    run(&mut o, outer);
    {
        let mut i = Overlay::new(&o);
        run(&mut i, inner);
        if !fail_inner {
            let d = i.into_diff();
            o.absorb(d);
        }
    }
    let seen = o.range_counted(&mixes_prefix(), count).unwrap().len();
    (o.into_diff(), seen)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(150))]

    /// A witness made from a recorder's reads and the block's writes runs
    /// the same block, nested overlays, failed handlers and counted range
    /// included, to the same diff and roots.
    #[test]
    fn a_witness_runs_blocks_with_nested_overlays_and_counted_ranges(
        before in proptest::collection::vec(op(), 0..120),
        outer in proptest::collection::vec(op(), 0..20),
        inner in proptest::collection::vec(op(), 0..20),
        fail_inner in any::<bool>(),
    ) {
        let mut full = State::new();
        run(&mut full, &before);
        // The count execution would read from state: the mixes after this
        // block's own writes, as the full state sees them.
        let count = {
            let mut o = Overlay::new(&full);
            run(&mut o, &outer);
            let mut i = Overlay::new(&o);
            run(&mut i, &inner);
            let d = if fail_inner { o.into_diff() } else { let d = i.into_diff(); o.absorb(d); o.into_diff() };
            let mut after = full.copy_full();
            after.apply(&d).unwrap();
            after.range(&mixes_prefix(), None, usize::MAX).unwrap().len() as u64
        };
        let rec = chain_state::Recorder::new(&full);
        let (diff, seen) = block(&rec, &outer, &inner, fail_inner, count);
        prop_assert_eq!(seen as u64, count);
        let mut needed = rec.keys();
        needed.extend(diff.keys().cloned());
        let (a, r) = full.roots();
        let w = State::decode_witness(&full.witness(&needed).encode_witness(), &a, &r).unwrap();
        let (wdiff, wseen) = block(&w, &outer, &inner, fail_inner, count);
        prop_assert_eq!(&wdiff, &diff);
        prop_assert_eq!(wseen, seen);
        let mut w = w;
        w.apply(&wdiff).unwrap();
        full.apply(&diff).unwrap();
        prop_assert_eq!(w.roots(), full.roots());
    }

    /// Paging with a cursor through two overlays lists exactly what one
    /// unbounded range of the written state lists.
    #[test]
    fn cursor_paging_through_overlays(
        before in proptest::collection::vec(op(), 0..100),
        outer in proptest::collection::vec(op(), 0..30),
        inner in proptest::collection::vec(op(), 0..30),
        page in 1usize..9,
    ) {
        let mut base = State::new();
        run(&mut base, &before);
        let mut o = Overlay::new(&base);
        run(&mut o, &outer);
        let mut i = Overlay::new(&o);
        run(&mut i, &inner);
        let mut direct = base.copy_full();
        run(&mut direct, &outer);
        run(&mut direct, &inner);
        for prefix in [vec![0x09, 0x01], mixes_prefix()] {
            let mut paged = Vec::new();
            let mut cursor: Option<Vec<u8>> = None;
            loop {
                let got = i.range(&prefix, cursor.as_deref(), page).unwrap();
                if got.is_empty() {
                    break;
                }
                cursor = Some(got.last().unwrap().0.clone());
                paged.extend(got);
            }
            prop_assert_eq!(paged, direct.range(&prefix, None, usize::MAX).unwrap());
        }
    }
}
