//! `State::fork` against whole copies (`State::copy_full`) that took the
//! same writes: a fork reads what its source reads; a write or a block on
//! a state shows in that state alone, never in its source, its forks or
//! its siblings; a commit on a source, finalization included, leaves every
//! live fork's reads as they were; and the roots match the reference's.
//! At scale, with thousands of keys in each tree and deletes weighted
//! high, every state is checked against its own `BTreeMap`.
//!
//! The states here are built with a key index of node capacity 4 (`CAP`),
//! so a few hundred keys make an index several levels deep, and every
//! check also checks the index's invariants (`State::index_invariants`).
//! The 64-key tests compare against `copy_full` references, which run the
//! same index code, so the index's own correctness rests on references
//! that don't: `forks_at_scale_against_their_own_models` (a `BTreeMap` for
//! each state, an index at least four levels deep), `check_index` in the
//! cost gate (sorted lists), and the index's own tests in `src/index.rs`
//! (a `BTreeSet` for each fork).
//!
//! The `cut_gate_` tests are the rc.16 cut check's (`FORK_IS_COPY`): they
//! are ignored, and fail while `State::fork` is a stand-in, a whole copy.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::{Duration, Instant};

use chain_state::keys;
use chain_state::state::Diff;
use chain_state::store::FileStore;
use chain_state::{BlockOverlay, Prepared, State, StateError, StateScan, StateView, StateWrite, FORK_IS_COPY};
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

/// The keys the tests write: 64 of each tree's.
const KEYS: u16 = 64;

/// The key index's node capacity in these tests: small, so few keys make
/// an index several levels deep, and its splits and merges run often.
const CAP: usize = 4;

/// A write: `(key, registration, Some(value) or a delete)`.
type Write = (u16, bool, Option<u8>);

fn writes(n: usize) -> impl Strategy<Value = Vec<Write>> {
    proptest::collection::vec((0..KEYS, any::<bool>(), proptest::option::of(any::<u8>())), 0..n)
}

/// Writes straight to a state, one by one.
fn write(s: &mut State, ws: &[Write]) {
    for &(i, r, v) in ws {
        let k = key(i, r);
        match v {
            Some(v) => s.set(&k, val(&k, v)).unwrap(),
            None => s.delete(&k).unwrap(),
        }
    }
}

fn state_of(ws: &[Write]) -> State {
    let mut s = State::with_index_capacity(CAP);
    write(&mut s, ws);
    s
}

/// Every key of both trees, each with a value.
fn filled() -> State {
    state_of(&(0..KEYS).flat_map(|i| [(i, false, Some(1)), (i, true, Some(2))]).collect::<Vec<_>>())
}

/// A block's writes through an overlay over `s`, prepared.
fn prepared(s: &State, ws: &[Write]) -> Prepared {
    let mut o = BlockOverlay::new(s);
    for &(i, r, v) in ws {
        let k = key(i, r);
        match v {
            Some(v) => o.set(&k, val(&k, v)).unwrap(),
            None => o.delete(&k).unwrap(),
        }
    }
    o.prepare().unwrap()
}

/// A block on `s`: prepared over it, then committed.
fn block(s: &mut State, ws: &[Write]) {
    let p = prepared(s, ws);
    s.commit(p).unwrap();
}

/// Everything a state answers, against its reference: equality, roots and
/// lengths, every key's value and some keys' proofs, the entries, and each
/// family's ranges and counted range (a witness's refusals included).
fn check(s: &State, reference: &State) {
    s.index_invariants().unwrap();
    assert_eq!(s, reference);
    assert_eq!(s.roots(), reference.roots());
    assert_eq!(s.len(), reference.len());
    assert_eq!(s.is_witness(), reference.is_witness());
    let entries = reference.entries().unwrap();
    assert_eq!(s.entries().unwrap(), entries);
    for i in 0..KEYS {
        for r in [false, true] {
            let k = key(i, r);
            assert_eq!(s.get(&k), reference.get(&k));
            if i % 8 == 0 {
                assert_eq!(s.prove(&k), reference.prove(&k));
            }
        }
    }
    for r in [false, true] {
        let prefix = &key(0, r)[..2];
        let held = entries.iter().filter(|(k, _)| k.starts_with(prefix)).count();
        let after = entries.iter().find(|(k, _)| k.starts_with(prefix)).map(|(k, _)| &k[..]);
        assert_eq!(s.range(prefix, None, usize::MAX), reference.range(prefix, None, usize::MAX));
        assert_eq!(s.range(prefix, after, 5), reference.range(prefix, after, 5));
        assert_eq!(s.range_counted(prefix, held as u64), reference.range_counted(prefix, held as u64));
    }
    if !s.is_witness() {
        let some: BTreeSet<Vec<u8>> = [key(1, false), key(2, true), key(40, false), key(500, true)].into();
        let (w, w_ref) = (s.witness(&some), reference.witness(&some));
        assert_eq!(w, w_ref);
        assert_eq!(w.encode_witness(), w_ref.encode_witness());
    }
}

#[derive(Clone, Debug)]
enum Op {
    Fork(usize),
    Write(usize, Vec<Write>),
    Block(usize, Vec<Write>),
    Drop(usize),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        2 => any::<usize>().prop_map(Op::Fork),
        2 => (any::<usize>(), writes(12)).prop_map(|(i, w)| Op::Write(i, w)),
        3 => (any::<usize>(), writes(12)).prop_map(|(i, w)| Op::Block(i, w)),
        1 => any::<usize>().prop_map(Op::Drop),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(150))]

    /// A fork reads what its source reads, and so does a fork of that
    /// fork: every value, proof, range, count, root and length.
    #[test]
    fn a_fork_reads_what_its_source_reads(start in writes(120)) {
        let s = state_of(&start);
        let f = s.fork();
        check(&f, &s);
        check(&f.fork(), &s);
    }

    /// A source, two sibling forks of it and a fork of one of them, each
    /// written to straight or by blocks in turn: each equals a whole copy
    /// of the source that took its writes alone, after every step.
    #[test]
    fn writes_stay_in_the_state_they_are_made_on(
        start in writes(80),
        steps in proptest::collection::vec((0usize..4, any::<bool>(), writes(16)), 1..12),
    ) {
        let s = state_of(&start);
        let reference = s.copy_full();
        let a = s.fork();
        let b = s.fork();
        let aa = a.fork();
        let mut states = [s, a, b, aa];
        let mut refs: Vec<State> = (0..4).map(|_| reference.copy_full()).collect();
        for (i, as_block, ws) in steps {
            if as_block {
                block(&mut states[i], &ws);
                block(&mut refs[i], &ws);
            } else {
                write(&mut states[i], &ws);
                write(&mut refs[i], &ws);
            }
            for (s, r) in states.iter().zip(&refs) {
                check(s, r);
            }
        }
    }

    /// The engine's run: a finalized state, a head fork that runs ahead
    /// of it, and a side fork off the head with blocks of its own. The
    /// finalized state then commits the head's blocks, as finalization
    /// does, first half and then the rest, the side fork dropped between:
    /// every live fork reads as it did, the finalized state as its
    /// reference, and with every head block it is the head.
    #[test]
    fn finalization_leaves_every_live_fork_as_it_was(
        start in writes(80),
        blocks in proptest::collection::vec(writes(16), 2..10),
        side in proptest::collection::vec(writes(16), 1..4),
        at in any::<prop::sample::Index>(),
    ) {
        let mut fin = state_of(&start);
        let mut fin_ref = fin.copy_full();
        let mut head = fin.fork();
        let mut head_ref = fin.copy_full();
        let at = at.index(blocks.len());
        let mut diffs: Vec<Diff> = Vec::new();
        let mut side_fork = None;
        for (n, ws) in blocks.iter().enumerate() {
            let p = prepared(&head, ws);
            diffs.push(p.diff().clone());
            head.commit(p).unwrap();
            block(&mut head_ref, ws);
            if n == at {
                let (mut s, mut s_ref) = (head.fork(), head_ref.copy_full());
                for ws in &side {
                    block(&mut s, ws);
                    block(&mut s_ref, ws);
                }
                side_fork = Some((s, s_ref));
            }
        }
        let half = diffs.len() / 2;
        for d in &diffs[..half] {
            let p = fin.prepare(d.clone()).unwrap();
            fin.commit(p).unwrap();
            fin_ref.apply(d).unwrap();
            check(&fin, &fin_ref);
            check(&head, &head_ref);
            let (s, s_ref) = side_fork.as_ref().unwrap();
            check(s, s_ref);
        }
        drop(side_fork);
        for d in &diffs[half..] {
            let p = fin.prepare(d.clone()).unwrap();
            fin.commit(p).unwrap();
            fin_ref.apply(d).unwrap();
            check(&fin, &fin_ref);
            check(&head, &head_ref);
        }
        prop_assert_eq!(fin.roots(), head.roots());
        check(&fin, &head);
    }

    /// Random forks, writes, blocks and drops over one to six live states,
    /// each against a whole copy that took the same writes: a fork comes
    /// from any live state, a fork's fork included, and any state may be
    /// dropped before its forks.
    #[test]
    fn forks_writes_blocks_and_drops(start in writes(60), ops in proptest::collection::vec(op(), 1..40)) {
        let s = state_of(&start);
        let mut refs = vec![s.copy_full()];
        let mut states = vec![s];
        for o in ops {
            let n = states.len();
            match o {
                Op::Fork(i) if n < 6 => {
                    let f = states[i % n].fork();
                    refs.push(refs[i % n].copy_full());
                    states.push(f);
                }
                Op::Fork(_) => {}
                Op::Write(i, ws) => {
                    write(&mut states[i % n], &ws);
                    write(&mut refs[i % n], &ws);
                }
                Op::Block(i, ws) => {
                    block(&mut states[i % n], &ws);
                    block(&mut refs[i % n], &ws);
                }
                Op::Drop(i) if n > 1 => {
                    states.remove(i % n);
                    refs.remove(i % n);
                }
                Op::Drop(_) => {}
            }
            for (s, r) in states.iter().zip(&refs) {
                check(s, r);
            }
        }
    }
}

/// The keys of the tests at scale: this many in each tree.
const BIG: u16 = 6000;

/// A run of writes at scale.
#[derive(Clone, Debug)]
enum Run {
    /// Sets `len` keys from `start` in one tree, each to `v`.
    Set { r: bool, start: u16, len: u16, v: u8 },
    /// Deletes `len` keys from `start` in one tree. In the registration
    /// tree (`RandaoMix` by epoch) they sit next to each other in key
    /// order, so a run empties a stretch of the index; in the app tree
    /// they are scattered through it.
    Delete { r: bool, start: u16, len: u16 },
    /// Single sets and deletes, interleaved.
    Mixed(Vec<Write>),
}

#[derive(Clone, Debug)]
enum BigOp {
    Fork(usize),
    Write(usize, Run),
    Block(usize, Run),
    Drop(usize),
}

fn run() -> impl Strategy<Value = Run> {
    prop_oneof![
        2 => (any::<bool>(), 0..BIG, 1u16..400, any::<u8>()).prop_map(|(r, start, len, v)| Run::Set { r, start, len, v }),
        4 => (any::<bool>(), 0..BIG, 1u16..2500).prop_map(|(r, start, len)| Run::Delete { r, start, len }),
        2 => proptest::collection::vec((0..BIG, any::<bool>(), proptest::option::of(any::<u8>())), 1..200)
            .prop_map(Run::Mixed),
    ]
}

fn big_op() -> impl Strategy<Value = BigOp> {
    prop_oneof![
        2 => any::<usize>().prop_map(BigOp::Fork),
        3 => (any::<usize>(), run()).prop_map(|(i, w)| BigOp::Write(i, w)),
        3 => (any::<usize>(), run()).prop_map(|(i, w)| BigOp::Block(i, w)),
        1 => any::<usize>().prop_map(BigOp::Drop),
    ]
}

/// A run's writes, in order.
fn writes_of(run: &Run) -> Vec<Write> {
    match run {
        Run::Set { r, start, len, v } => {
            (*start..start.saturating_add(*len).min(BIG)).map(|i| (i, *r, Some(*v))).collect()
        }
        Run::Delete { r, start, len } => (*start..start.saturating_add(*len).min(BIG)).map(|i| (i, *r, None)).collect(),
        Run::Mixed(ws) => ws.clone(),
    }
}

/// What a state must hold, by key, in key order.
type Model = BTreeMap<Vec<u8>, Vec<u8>>;

fn model_write(m: &mut Model, ws: &[Write]) {
    for &(i, r, v) in ws {
        let k = key(i, r);
        match v {
            Some(v) => m.insert(k.clone(), val(&k, v)),
            None => m.remove(&k),
        };
    }
}

/// A state against its model, for each tree's family: a window of 64 keys
/// of its range after the key at `at` in the model's order; and with
/// `whole`, the whole range, the counted range, a wrong count, the
/// entries and the lengths.
fn check_model(s: &State, m: &Model, at: usize, whole: bool) {
    s.index_invariants().unwrap();
    for r in [false, true] {
        let prefix = &key(0, r)[..2];
        let family: Vec<(Vec<u8>, Vec<u8>)> =
            m.iter().filter(|(k, _)| k.starts_with(prefix)).map(|(k, v)| (k.clone(), v.clone())).collect();
        let (after, from) = match family.len() {
            0 => (None, 0),
            len => (Some(family[at % len].0.clone()), at % len + 1),
        };
        let window: Vec<_> = family.iter().skip(from).take(64).cloned().collect();
        assert_eq!(s.range(prefix, after.as_deref(), 64).unwrap(), window, "a window of the range");
        if whole {
            assert_eq!(s.range(prefix, None, usize::MAX).unwrap(), family, "the whole range");
            assert_eq!(s.range_counted(prefix, family.len() as u64).unwrap(), family, "the counted range");
            let wrong = family.len() as u64 + 1;
            assert_eq!(
                s.range_counted(prefix, wrong),
                Err(StateError::CountMismatch { expected: wrong, found: family.len() as u64 })
            );
        }
    }
    if whole {
        let entries: Vec<(Vec<u8>, Vec<u8>)> = m.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        assert_eq!(s.entries().unwrap(), entries, "the entries");
        let registration = m.keys().filter(|k| k.starts_with(&key(0, true)[..2])).count() as u64;
        assert_eq!(s.len(), (m.len() as u64 - registration, registration));
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(32))]

    /// The index at scale, weighted to deletes: 6,000 keys in each tree to
    /// start, then runs of sets, deletes and mixed writes, straight or as
    /// blocks, on one to six live states, with forks taken and states
    /// dropped at random points. A delete run in the registration tree
    /// empties a stretch of keys next to each other in key order, where a
    /// B-tree merges and rebalances its nodes; one in the app tree deletes
    /// keys scattered through it. Each state is checked against its own
    /// `BTreeMap`, contents and order: a window of each family's range
    /// after every step, and the whole index at the end, its invariants
    /// each time. At node capacity 4 the index starts at least four levels
    /// deep.
    #[test]
    fn forks_at_scale_against_their_own_models(ops in proptest::collection::vec(big_op(), 1..24), at in any::<usize>()) {
        let start: Vec<Write> = (0..BIG).flat_map(|i| [(i, false, Some(1)), (i, true, Some(2))]).collect();
        let mut model = Model::new();
        model_write(&mut model, &start);
        let first = state_of(&start);
        prop_assert!(first.index_depth() >= 4, "depth {}", first.index_depth());
        let mut states = vec![first];
        let mut models = vec![model];
        for (step, o) in ops.into_iter().enumerate() {
            let n = states.len();
            match o {
                BigOp::Fork(i) if n < 6 => {
                    states.push(states[i % n].fork());
                    models.push(models[i % n].clone());
                }
                BigOp::Fork(_) => {}
                BigOp::Write(i, run) => {
                    let ws = writes_of(&run);
                    write(&mut states[i % n], &ws);
                    model_write(&mut models[i % n], &ws);
                }
                BigOp::Block(i, run) => {
                    let ws = writes_of(&run);
                    block(&mut states[i % n], &ws);
                    model_write(&mut models[i % n], &ws);
                }
                BigOp::Drop(i) if n > 1 => {
                    states.remove(i % n);
                    models.remove(i % n);
                }
                BigOp::Drop(_) => {}
            }
            for (s, m) in states.iter().zip(&models) {
                check_model(s, m, at.wrapping_add(step.wrapping_mul(7919)), false);
            }
        }
        for (s, m) in states.iter().zip(&models) {
            check_model(s, m, at, true);
        }
    }
}

/// A commit on a fork takes a block prepared over that fork, and on a
/// fork's fork one prepared over that: each changes the state it commits
/// to alone. A block commits to any state with the very trees it was
/// prepared over, so one prepared over a source commits to a fork of it
/// that nobody has written since, as to the source; once that fork is
/// written, it refuses it (`StateError::Stale`), changing nothing.
#[test]
fn a_block_commits_to_the_fork_it_was_prepared_over() {
    let mut s = filled();
    let s_before = s.copy_full();
    let ws: [Write; 3] = [(1, false, Some(9)), (2, true, None), (100, false, Some(5))];
    let mut f = s.fork();
    let p = prepared(&f, &ws);
    assert!(f.is_base_of(&p));
    f.commit(p).unwrap();
    let mut f_ref = s_before.copy_full();
    block(&mut f_ref, &ws);
    check(&f, &f_ref);
    check(&s, &s_before);

    let mut ff = f.fork();
    let more: [Write; 2] = [(3, false, None), (101, true, Some(4))];
    let p = prepared(&ff, &more);
    assert!(ff.is_base_of(&p));
    ff.commit(p).unwrap();
    let mut ff_ref = f_ref.copy_full();
    block(&mut ff_ref, &more);
    check(&ff, &ff_ref);
    check(&f, &f_ref);
    check(&s, &s_before);

    // Prepared over the source: an unwritten fork holds the same trees.
    let p = prepared(&s, &ws);
    let mut g = s.fork();
    assert!(g.is_base_of(&p));
    g.commit(p.clone()).unwrap();
    check(&g, &f_ref);
    s.commit(p).unwrap();
    check(&s, &f_ref);

    // A fork written since refuses a block prepared over its source.
    let p = prepared(&s, &more);
    let mut h = s.fork();
    write(&mut h, &[(4, false, Some(8))]);
    let h_before = h.copy_full();
    assert!(!h.is_base_of(&p));
    assert_eq!(h.commit(p), Err(StateError::Stale));
    check(&h, &h_before);
}

/// A witness's fork is a witness: the same members, the same refusals (a
/// range, a key it doesn't hold); a block it holds runs on the fork alone,
/// and one it doesn't hold stops on each alike, changing neither.
#[test]
fn a_witness_forks_to_a_witness() {
    let full = filled();
    let touched: BTreeSet<Vec<u8>> = [key(3, false), key(4, true), key(200, false)].into();
    let (app, reg) = full.roots();
    let wit = State::decode_witness(&full.witness(&touched).encode_witness(), &app, &reg).unwrap();
    let wit_before = wit.copy_full();
    let mut f = wit.fork();
    assert!(f.is_witness());
    check(&f, &wit);
    let ws: [Write; 3] = [(3, false, Some(9)), (4, true, None), (200, false, Some(1))];
    block(&mut f, &ws);
    let mut f_ref = wit.copy_full();
    block(&mut f_ref, &ws);
    check(&f, &f_ref);
    check(&wit, &wit_before);
    let outside: Diff = [(key(5, false), Some(val(&key(5, false), 1)))].into();
    let f_before = f.copy_full();
    assert!(f.prepare(outside.clone()).unwrap_err().stops_block());
    assert!(wit.prepare(outside).unwrap_err().stops_block());
    check(&f, &f_before);
    check(&wit, &wit_before);
}

/// A fork owns what it reads: dropping its source, or any fork between,
/// leaves it as it was.
#[test]
fn a_fork_outlives_its_source() {
    let s = filled();
    let reference = s.copy_full();
    let f = s.fork();
    drop(s);
    check(&f, &reference);
    let ff = {
        let mid = f.fork();
        mid.fork()
    };
    drop(f);
    check(&ff, &reference);
}

/// A restart forks the store's state: a fork of it takes blocks of its
/// own and leaves the store's state as it was, and after a reopen a fork
/// reads what the store holds.
#[test]
fn a_restart_forks_the_stored_state() {
    let dir = std::env::temp_dir().join(format!("chain-state-fork-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut store = FileStore::open(&dir).unwrap();
    for h in 1..=4u8 {
        let d: Diff = [(key(h as u16, false), Some(val(&key(h as u16, false), h)))].into();
        store.commit(h as u64, &d).unwrap();
    }
    let stored = store.state().copy_full();
    let mut f = store.state().fork();
    check(&f, &stored);
    block(&mut f, &[(9, false, Some(9)), (1, false, None)]);
    check(store.state(), &stored);
    drop(store);
    let store = FileStore::open(&dir).unwrap();
    check(&store.state().fork(), &stored);
    drop(store);
    std::fs::remove_dir_all(&dir).unwrap();
}

/// A long run: 3,000 blocks on a head fork, a fork of the head every 10
/// blocks (the last six kept, the older dropped) and a finalization every
/// 50, which commits the head's blocks so far to the finalized state. At
/// the end the finalized state is its reference and the head, and each
/// kept fork reads as a whole copy of the head made when it was forked.
/// Whether reads slow down over such a run is the cost gate's to time.
#[test]
fn a_long_run_of_forks_and_finalizations() {
    let mut fin = filled();
    let mut fin_ref = fin.copy_full();
    let mut head = fin.fork();
    let mut pending: Vec<Diff> = Vec::new();
    let mut forks: VecDeque<(State, State)> = VecDeque::new();
    for n in 0..3000u32 {
        let (a, b, c) = ((n * 7 % 64) as u16, (n * 13 % 64) as u16, (n * 29 % 64) as u16);
        let ws: [Write; 3] = [(a, n % 2 == 0, Some(n as u8)), (b, n % 3 == 0, None), (c, n % 5 == 0, Some(7))];
        let p = prepared(&head, &ws);
        pending.push(p.diff().clone());
        head.commit(p).unwrap();
        if n % 10 == 0 {
            forks.push_back((head.fork(), head.copy_full()));
            if forks.len() > 6 {
                forks.pop_front();
            }
        }
        if n % 50 == 49 {
            for d in pending.drain(..) {
                let p = fin.prepare(d.clone()).unwrap();
                fin.commit(p).unwrap();
                fin_ref.apply(&d).unwrap();
            }
        }
    }
    check(&fin, &fin_ref);
    check(&head, &fin_ref);
    for (f, f_ref) in &forks {
        check(f, f_ref);
    }
}

/// Finalization by the head's own blocks: a chain of four blocks prepared
/// over the head and committed to it, then clones of the same Prepareds
/// committed in order to the finalized state, which holds in turn the very
/// trees each was prepared over. Out of order, one is refused (Stale) and
/// changes nothing.
#[test]
fn the_heads_own_blocks_commit_to_the_finalized_state() {
    let mut fin = filled();
    let mut reference = fin.copy_full();
    let mut head = fin.fork();
    let blocks: [[Write; 3]; 4] = [
        [(1, false, Some(9)), (2, true, None), (100, false, Some(5))],
        [(3, false, None), (101, true, Some(4)), (1, false, Some(8))],
        [(100, false, None), (4, true, Some(3)), (5, false, None)],
        [(6, true, None), (102, false, Some(2)), (2, true, Some(1))],
    ];
    let mut chain = Vec::new();
    for ws in &blocks {
        let p = prepared(&head, ws);
        chain.push(p.clone());
        head.commit(p).unwrap();
        block(&mut reference, ws);
    }
    check(&head, &reference);
    let fin_before = fin.copy_full();
    assert!(!fin.is_base_of(&chain[1]));
    assert_eq!(fin.commit(chain[1].clone()), Err(StateError::Stale));
    check(&fin, &fin_before);
    for p in chain {
        assert!(fin.is_base_of(&p));
        fin.commit(p).unwrap();
    }
    check(&fin, &reference);
    check(&head, &reference);
}

/// A state moves to another thread and is read from several: a fork may
/// run on a thread its source doesn't.
#[test]
fn a_state_is_send_and_sync() {
    fn send_sync<T: Send + Sync + 'static>() {}
    send_sync::<State>();
}

/// CUT-GATE(rc.16): `State::fork` must be the real fork, not a stand-in,
/// a whole copy.
#[test]
#[ignore = "the rc.16 cut check: cargo test --workspace --locked -- --ignored cut_gate_"]
#[allow(clippy::assertions_on_constants)]
fn cut_gate_rc16_fork_is_real() {
    assert!(!FORK_IS_COPY, "State::fork is still a stand-in, a whole copy (chain_state::FORK_IS_COPY)");
}

/// The cost gate's key: `Balance` with the holder `keccak256(i)`, so keys
/// in order of `i` land all over the index.
fn big(i: u32) -> Vec<u8> {
    keys::balance(keys::HolderKind::Principal, &keccak256(&i.to_be_bytes()), &[7; 32])
}

/// A state's index checked whole against the keys it must hold, in order:
/// its entries, a range across many of its leaves (every key under a
/// 4-byte prefix, about a 256th of them, then 1,000 after a cursor in
/// their middle), and counted ranges, the right count and a wrong one.
fn check_index(s: &State, mut want: Vec<Vec<u8>>, name: &str) {
    s.index_invariants().unwrap_or_else(|e| panic!("{name}: {e}"));
    want.sort();
    let entries = s.entries().unwrap();
    assert_eq!(entries.len(), want.len(), "{name}: entries");
    assert!(entries.iter().map(|(k, _)| k).eq(want.iter()), "{name}: entries in order");
    let prefix = &want[want.len() / 2][..4];
    let under: Vec<&Vec<u8>> = want.iter().filter(|k| k.starts_with(prefix)).collect();
    let all = s.range(prefix, None, usize::MAX).unwrap();
    assert!(all.iter().map(|(k, _)| k).eq(under.iter().copied()), "{name}: a range across many leaves");
    let mid = under[under.len() / 2];
    let after = s.range(prefix, Some(mid), 1000).unwrap();
    let after_want = under.iter().skip(under.len() / 2 + 1).take(1000).copied();
    assert!(after.iter().map(|(k, _)| k).eq(after_want), "{name}: a range after a cursor");
    assert_eq!(s.range_counted(prefix, under.len() as u64).unwrap(), all, "{name}: a counted range");
    assert_eq!(
        s.range_counted(prefix, under.len() as u64 + 1),
        Err(StateError::CountMismatch { expected: under.len() as u64 + 1, found: under.len() as u64 }),
        "{name}: a wrong count"
    );
}

/// The least of five timed runs.
fn least(mut run: impl FnMut(u32) -> Duration) -> Duration {
    (0..5u32).map(&mut run).min().unwrap()
}

/// The least of five timed runs of each of two reads, taken in turns, so
/// that neither runs on a cache the other's runs alone have warmed.
fn least_of_both(mut a: impl FnMut() -> Duration, mut b: impl FnMut() -> Duration) -> (Duration, Duration) {
    let (mut x, mut y) = (Duration::MAX, Duration::MAX);
    for _ in 0..5 {
        x = x.min(a());
        y = y.min(b());
    }
    (x, y)
}

/// A fork's cost against a whole copy's: under a fiftieth.
fn assert_fork_cost(fork: Duration, copy: Duration, what: &str) {
    assert!(fork * 50 < copy, "{what} took {fork:?}, a whole copy {copy:?}");
}

/// CUT-GATE(rc.16): the fork's costs at about a million keys, against a
/// whole copy at the same size in the same run, so the machine's speed
/// cancels out. Each figure is the least of five runs, a read on a state
/// and on its whole copy taken in turns, and the copy's the middle of
/// three.
/// - A fork, and a write on its source while a fork of it lives unwritten
///   (a fresh fork and a fresh key each run), each take under a fiftieth
///   of a copy. A block of 100 changes on a fresh fork's fork takes under
///   a tenth.
/// - After 200 generations of forks, each the last one's fork with a block
///   of 10 changes, and a finalization every 20 (the source commits those
///   blocks), a count of the index (a wrong count, which reads no values)
///   and a range of 1,000 keys on the last fork each take under twice what
///   they take on a whole copy of it: reads don't slow down with the forks
///   before them.
/// - Each state's index is then checked whole (`check_index`).
/// - The source then takes 2^19 changes while forks of it live. A fork of
///   it and a fork of the tip each still take under a fiftieth of a copy,
///   a write on it beside a fresh fork under a two-hundredth, and a count
///   of its index under twice what it takes on a whole copy of it: changes
///   made while shared make neither the next fork, nor its writes, nor its
///   reads dearer.
///
/// On the persistent index, at this size in a debug build: a copy 276 ms,
/// a fork under a microsecond, a write 52 µs, the block 3.0 ms, a count of
/// the index 9.7 ms on the last of the 200 forks and on its copy alike,
/// and after the 2^19 shared changes 8.9 ms on the source against 7.2 ms
/// on its copy (1.24x).
#[test]
#[ignore = "the rc.16 cut check: cargo test --workspace --locked -- --ignored cut_gate_"]
fn cut_gate_rc16_fork_costs() {
    let n: u32 = 1 << 20;
    let mut s = State::new();
    let p = s.prepare((0..n).map(|i| (big(i), Some(val(&big(i), 1)))).collect()).unwrap();
    s.commit(p).unwrap();
    let mut copies: Vec<Duration> = (0..3)
        .map(|_| {
            let t = Instant::now();
            let c = s.copy_full();
            let took = t.elapsed();
            drop(c);
            took
        })
        .collect();
    copies.sort();
    let copy_cost = copies[1];

    let mut f = State::new();
    let fork_cost = least(|_| {
        let t = Instant::now();
        let g = s.fork();
        let took = t.elapsed();
        f = g;
        took
    });
    assert_fork_cost(fork_cost, copy_cost, "a fork");

    let write_cost = least(|j| {
        let g = s.fork();
        let k = big(n + j);
        let t = Instant::now();
        s.set(&k, val(&k, 2)).unwrap();
        let took = t.elapsed();
        drop(g);
        took
    });
    assert!(write_cost * 50 < copy_cost, "a write beside a fork took {write_cost:?}, a whole copy {copy_cost:?}");

    let d: Diff = (0..100u32)
        .map(|i| if i % 2 == 0 { (big(n + 10 + i), Some(val(&big(n + 10 + i), 3))) } else { (big(i), None) })
        .collect();
    let mut ff = State::new();
    let block_cost = least(|_| {
        let mut g = f.fork();
        let t = Instant::now();
        let p = g.prepare(d.clone()).unwrap();
        g.commit(p).unwrap();
        let took = t.elapsed();
        ff = g;
        took
    });
    assert!(
        block_cost * 10 < copy_cost,
        "a block of 100 on a fork's fork took {block_cost:?}, a whole copy {copy_cost:?}"
    );

    // 200 generations, each forked from the last, with a block of 10
    // changes; every 20, the source commits those 20 blocks.
    let mut tip = s.fork();
    let mut pending: Vec<Diff> = Vec::new();
    for g in 0..200u32 {
        tip = tip.fork();
        let d: Diff = (0..10u32)
            .map(|i| match i % 2 {
                0 => (big(2 * n + g * 10 + i), Some(val(&big(2 * n + g * 10 + i), 4))),
                _ => (big(1000 + g * 10 + i), None),
            })
            .collect();
        let p = tip.prepare(d.clone()).unwrap();
        tip.commit(p).unwrap();
        pending.push(d);
        if g % 20 == 19 {
            for d in pending.drain(..) {
                let p = s.prepare(d).unwrap();
                s.commit(p).unwrap();
            }
        }
    }
    // Reads on the last fork against a whole copy of it. A count against a
    // wrong one reads the index alone (no value is read): every key of the
    // family. A range reads 1,000 keys and their values.
    let flat = tip.copy_full();
    let family = big(0)[..2].to_vec();
    let count = |st: &State| {
        let t = Instant::now();
        let r = st.range_counted(&family, u64::MAX);
        let took = t.elapsed();
        assert!(matches!(r, Err(StateError::CountMismatch { .. })));
        took
    };
    let prefix = big(0)[..4].to_vec();
    let range = |st: &State| {
        let t = Instant::now();
        let r = st.range(&prefix, None, 1000).unwrap();
        let took = t.elapsed();
        assert_eq!(r.len(), 1000);
        took
    };
    assert!(matches!(
        tip.range_counted(&family, u64::MAX),
        Err(StateError::CountMismatch { found, .. }) if found == n as u64 + 5
    ));
    let (on_tip, on_flat) = least_of_both(|| count(&tip), || count(&flat));
    assert!(on_tip < on_flat * 2, "a count of the index after 200 forks took {on_tip:?}, on a whole copy {on_flat:?}");
    let (on_tip, on_flat) = least_of_both(|| range(&tip), || range(&flat));
    assert!(on_tip < on_flat * 2, "a range of 1,000 after 200 forks took {on_tip:?}, on a whole copy {on_flat:?}");
    drop(flat);

    // Every index whole: f as forked; s with its five writes and the 200
    // blocks; ff with its one block; and the tip, which is s.
    let base: Vec<Vec<u8>> = (0..n).map(big).collect();
    let mut on_s: Vec<Vec<u8>> = base.iter().cloned().chain((n..n + 5).map(big)).collect();
    let gone: BTreeSet<Vec<u8>> =
        (0..200u32).flat_map(|g| (0..10u32).filter(|i| i % 2 == 1).map(move |i| big(1000 + g * 10 + i))).collect();
    on_s.retain(|k| !gone.contains(k));
    on_s.extend((0..200u32).flat_map(|g| (0..10u32).filter(|i| i % 2 == 0).map(move |i| big(2 * n + g * 10 + i))));
    let deleted: BTreeSet<Vec<u8>> = (0..100u32).filter(|i| i % 2 == 1).map(big).collect();
    let mut on_ff: Vec<Vec<u8>> = base.iter().filter(|k| !deleted.contains(*k)).cloned().collect();
    on_ff.extend((0..100u32).filter(|i| i % 2 == 0).map(|i| big(n + 10 + i)));
    check_index(&f, base, "the fork");
    check_index(&ff, on_ff, "the fork's fork");
    check_index(&tip, on_s.clone(), "the last of 200 forks");
    check_index(&s, on_s, "the source");
    assert_eq!(s.roots(), tip.roots());

    // The finalized state takes 2^19 changes while forks of it live, as a
    // finalized state always has a live head fork: 128 blocks of 4,096, half
    // new keys and half deletes. A fork of it and a fork of the tip still
    // each take under a fiftieth of a copy, a write on it under a
    // two-hundredth, and a count of its index under twice a copy's: what a
    // state changes while it is shared must make none of them dearer.
    for b in 0..128u32 {
        let d: Diff = (0..4096u32)
            .map(|i| match i % 2 {
                0 => (big(3 * n + b * 4096 + i), Some(val(&big(3 * n + b * 4096 + i), 5))),
                _ => (big(10_000 + b * 4096 + i), None),
            })
            .collect();
        let p = s.prepare(d).unwrap();
        s.commit(p).unwrap();
    }
    let mut g = State::new();
    let fork_cost = least(|_| {
        let t = Instant::now();
        let h = s.fork();
        let took = t.elapsed();
        g = h;
        took
    });
    assert_fork_cost(fork_cost, copy_cost, "a fork after 2^19 changes while shared");
    let fork_cost = least(|_| {
        let t = Instant::now();
        let h = tip.fork();
        let took = t.elapsed();
        g = h;
        took
    });
    assert_fork_cost(fork_cost, copy_cost, "a fork of the tip after 2^19 changes on its source");
    let flat = s.copy_full();
    let (on_s, on_flat) = least_of_both(|| count(&s), || count(&flat));
    assert!(
        on_s < on_flat * 2,
        "a count of the index after 2^19 changes while shared took {on_s:?}, on a whole copy {on_flat:?}"
    );
    drop(flat);
    let write_cost = least(|j| {
        let h = s.fork();
        let k = big(4 * n + j);
        let t = Instant::now();
        s.set(&k, val(&k, 6)).unwrap();
        let took = t.elapsed();
        drop(h);
        took
    });
    assert!(write_cost * 200 < copy_cost, "a write after 2^19 changes took {write_cost:?}, a whole copy {copy_cost:?}");
    assert!(matches!(
        s.range_counted(&family, u64::MAX),
        Err(StateError::CountMismatch { found, .. }) if found == n as u64 + 10
    ));
    assert_eq!(tip.len().0, n as u64 + 5);
    drop(g);
}
