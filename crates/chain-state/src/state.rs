//! State as execution sees it: a view to read, a writer, an overlay that
//! collects a block's writes as a diff, the full state (two trees and an
//! ordered key index), and a witness that carries only what one block
//! touches.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;
use std::sync::Arc;

use chain_tx::hash::{keccak256, B32};
use chain_tx::schema::Reader;

use crate::index::Index;
use crate::keys::class_of;
use crate::tree::{path_of, Hidden, Leaf, Node, RootClass, Tree, TreeError};

/// A block's writes: a new value, or `None` for a deletion, by state key.
pub type Diff = BTreeMap<Vec<u8>, Option<Vec<u8>>>;

/// Keys and their values, ascending by key.
pub type Entries = Vec<(Vec<u8>, Vec<u8>)>;

/// Why a read or write could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StateError {
    /// From the tree: a witness that doesn't hold what this key needs, or a
    /// bound.
    Tree(TreeError),
    /// A state key without its two-byte family.
    BadKey,
    /// A key over 128 bytes or a value over 4,096: the bounds a proof or a
    /// witness can carry (CHAIN-SPEC §4.1).
    TooLarge,
    /// A plain prefix range on a witness, or a counted one where the witness
    /// doesn't hold exactly the stated count: a witness can't otherwise show
    /// it holds every key under a prefix.
    RangeOnWitness,
    /// A counted range found a different number of keys than the stored
    /// count says: a broken protocol invariant.
    CountMismatch { expected: u64, found: u64 },
    /// An empty value: every record has its header (CHAIN-SPEC §4.1), and
    /// a proof can't carry an empty one.
    EmptyValue,
    /// A value under 4 bytes or not beginning with its key's family
    /// (CHAIN-SPEC §4.1): no proof could show it (§4.6 rule 5). The
    /// schema version is the records' to check.
    ValueFamily,
    /// A prepared block committed to a state other than the one it was
    /// prepared over, or one changed since (`State::commit`).
    Stale,
}

/// The largest state key and value.
pub const MAX_STATE_KEY: usize = crate::proof::MAX_STATE_KEY as usize;
pub const MAX_VALUE: usize = crate::proof::MAX_VALUE as usize;

/// The bounds a tree entry meets, which a proof or a witness can carry: a
/// key of 2 to 128 bytes, a value of 1 to 4,096.
pub fn check_bounds(key: &[u8], value: Option<&[u8]>) -> Result<(), StateError> {
    if key.len() < 2 {
        return Err(StateError::BadKey);
    }
    if key.len() > MAX_STATE_KEY || value.is_some_and(|v| v.len() > MAX_VALUE) {
        return Err(StateError::TooLarge);
    }
    if value.is_some_and(|v| v.is_empty()) {
        return Err(StateError::EmptyValue);
    }
    Ok(())
}

/// What every state read and write meets: the bounds, and a value that
/// begins with its key's family (CHAIN-SPEC §4.1), so a proof can show it.
pub fn check_entry(key: &[u8], value: Option<&[u8]>) -> Result<(), StateError> {
    check_bounds(key, value)?;
    if value.is_some_and(|v| v.len() < 4 || v[..2] != key[..2]) {
        return Err(StateError::ValueFamily);
    }
    Ok(())
}

impl StateError {
    /// Whether the error is a witness that lacks what the block needs (a key
    /// under a hidden subtree, a leaf without its value, a prefix it can't
    /// show complete).
    pub fn is_witness_gap(&self) -> bool {
        matches!(
            self,
            StateError::Tree(TreeError::NotInWitness(_) | TreeError::NoValue(_) | TreeError::Count)
                | StateError::RangeOnWitness
        )
    }

    /// Whether execution must stop the block with this error rather than
    /// count it as a failed transaction: a witness gap, or a broken count
    /// (`CountMismatch`). Otherwise a prover could pick which handlers fail
    /// by what it leaves out, and a counter bug would read differently on
    /// full state and on a witness. A witness's completeness under a prefix
    /// rests on the stored count being right.
    pub fn stops_block(&self) -> bool {
        self.is_witness_gap() || matches!(self, StateError::CountMismatch { .. })
    }
}

impl From<TreeError> for StateError {
    fn from(e: TreeError) -> StateError {
        StateError::Tree(e)
    }
}

impl core::fmt::Display for StateError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StateError::Tree(e) => e.fmt(f),
            StateError::BadKey => f.write_str("state key without a family"),
            StateError::TooLarge => f.write_str("state key or value over its bound"),
            StateError::RangeOnWitness => f.write_str("the witness does not hold every key under the prefix"),
            StateError::CountMismatch { expected, found } => {
                write!(f, "{found} keys under a prefix whose stored count is {expected}")
            }
            StateError::EmptyValue => f.write_str("empty state value"),
            StateError::ValueFamily => f.write_str("a state value without its key's family"),
            StateError::Stale => f.write_str("a prepared block over another state than this one"),
        }
    }
}

impl std::error::Error for StateError {}

/// Reading state: what execution may use, on full state or a witness.
pub trait StateView {
    /// A key's value, or `None` when absent.
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError>;

    /// Every key under a prefix whose number a stored count gives, as
    /// CHAIN-SPEC §4.4's counted prefixes: execution walks only prefixes it
    /// keeps a count for. Full state checks the count (`CountMismatch` is a
    /// broken invariant). A witness answers when it holds exactly `count`
    /// keys under the prefix, each a proven member: with the count proven
    /// too, that is all of them; otherwise `RangeOnWitness`.
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError>;
}

/// Scanning full state: prefix ranges with a cursor, for the node's own
/// reads (status pages, snapshots, tests). A witness can't show such a
/// range complete, so consensus code takes a `StateView` and never this.
pub trait StateScan: StateView {
    /// The keys with this prefix and their values, ascending by key, after
    /// the key `after` when given, at most `limit` of them.
    fn range(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Entries, StateError>;
}

/// The entries of a diff under a prefix, after a cursor.
fn diff_range<'d>(diff: &'d Diff, prefix: &[u8], after: Option<&[u8]>) -> Vec<(&'d Vec<u8>, &'d Option<Vec<u8>>)> {
    let lower = match after {
        Some(a) if a >= prefix => Bound::Excluded(a),
        _ => Bound::Included(prefix),
    };
    diff.range::<[u8], _>((lower, Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)).collect()
}

/// Merges a base listing with an overlay's writes.
fn merge(base: Entries, mine: Vec<(&Vec<u8>, &Option<Vec<u8>>)>, limit: usize) -> Entries {
    let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = base.into_iter().collect();
    for (k, v) in mine {
        match v {
            Some(v) => merged.insert(k.clone(), v.clone()),
            None => merged.remove(k),
        };
    }
    merged.into_iter().take(limit).collect()
}

/// Writing state.
pub trait StateWrite: StateView {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError>;
    fn delete(&mut self, key: &[u8]) -> Result<(), StateError>;
}

/// Writes collected over a view, readable through it, kept out of it until
/// someone applies the diff. Overlays nest: a handler's writes go to an
/// overlay over the block's, and are dropped when the handler fails. A
/// witness gap or broken count (`StateError::stops_block`) is not a
/// handler failure: it stops the block.
pub struct Overlay<'a, V: StateView + ?Sized> {
    base: &'a V,
    diff: Diff,
}

impl<'a, V: StateView + ?Sized> Overlay<'a, V> {
    pub fn new(base: &'a V) -> Overlay<'a, V> {
        Overlay { base, diff: Diff::new() }
    }

    pub fn diff(&self) -> &Diff {
        &self.diff
    }

    pub fn into_diff(self) -> Diff {
        self.diff
    }

    /// Takes in a nested overlay's writes.
    pub fn absorb(&mut self, diff: Diff) {
        self.diff.extend(diff);
    }
}

/// A block's overlay: the block's writes over its base state, which is
/// neither copied nor changed. Execution reads and writes through it; the
/// block's roots come from the base and its writes (`prepare`); a block
/// that holds commits them (`State::commit`), and one that fails is
/// dropped, leaving the base as it was. The base may be a witness.
pub type BlockOverlay<'a> = Overlay<'a, State>;

impl Overlay<'_, State> {
    /// The block's writes applied to copies of the base's trees, which
    /// share every node, so the cost is the writes' own: the block's roots,
    /// ready to commit. The base's key index is not touched.
    pub fn prepare(self) -> Result<Prepared, StateError> {
        self.base.prepare(self.diff)
    }
}

/// A block's writes with the trees they give: its roots, before anything
/// is committed. `State::commit` applies it to the state it was prepared
/// over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prepared {
    app: Tree,
    registration: Tree,
    diff: Diff,
    /// The trees of the state it was prepared over, kept so `commit` can
    /// tell that state from another with the same roots, and whether that
    /// state was a witness.
    over_app: Tree,
    over_registration: Tree,
    partial: bool,
}

impl Prepared {
    /// appStateRoot and registrationRoot once the block is committed.
    pub fn roots(&self) -> (B32, B32) {
        (self.app.root(RootClass::App), self.registration.root(RootClass::Registration))
    }

    /// appStateRoot and registrationRoot of the state it was prepared over,
    /// before its writes: for a block, its parent's roots. Each is its
    /// tree's top hash, so this costs no hashing. Equal roots name equal
    /// contents, not that very state: a witness and the full state it was
    /// made from, or two states built alike, have the same roots.
    /// `State::is_base_of` tells the state itself.
    pub fn over_roots(&self) -> (B32, B32) {
        (self.over_app.root(RootClass::App), self.over_registration.root(RootClass::Registration))
    }

    /// A proof against this block's post-state. The proof uses the
    /// prepared trees directly. A witness that lacks the needed path
    /// or value returns an error, as in [`State::prove`].
    pub fn prove(&self, key: &[u8]) -> Result<crate::proof::TreeProof, StateError> {
        check_entry(key, None)?;
        let class = class_of(key);
        let tree = match class {
            RootClass::App => &self.app,
            RootClass::Registration => &self.registration,
        };
        Ok(tree.prove(class, key)?)
    }

    /// The number of keys in each tree once committed.
    pub fn len(&self) -> (u64, u64) {
        (self.app.len(), self.registration.len())
    }

    pub fn diff(&self) -> &Diff {
        &self.diff
    }

    /// A record of the state it was prepared over, before its writes: for a
    /// block, its parent's, as `StateView::get` on that state reads it. A
    /// witness's key it doesn't prove is an error, never absent.
    pub fn over_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        check_entry(key, None)?;
        let path = path_of(key);
        let tree = match class_of(key) {
            RootClass::App => &self.over_app,
            RootClass::Registration => &self.over_registration,
        };
        match tree.leaf(&path)? {
            Some(l) => match &l.entry {
                Some((_, v)) => Ok(Some(v.clone())),
                None => Err(StateError::Tree(TreeError::NoValue(path))),
            },
            None => Ok(None),
        }
    }

    pub fn into_diff(self) -> Diff {
        self.diff
    }
}

impl<V: StateScan + ?Sized> StateScan for Overlay<'_, V> {
    fn range(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Entries, StateError> {
        let mine = diff_range(&self.diff, prefix, after);
        // Enough of the base to fill `limit` after this overlay's deletions.
        let deleted = mine.iter().filter(|(_, v)| v.is_none()).count();
        let base = self.base.range(prefix, after, limit.saturating_add(deleted))?;
        Ok(merge(base, mine, limit))
    }
}

impl<V: StateView + ?Sized> StateView for Overlay<'_, V> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        match self.diff.get(key) {
            Some(v) => Ok(v.clone()),
            None => self.base.get(key),
        }
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        // `count` is after this overlay's writes; the base's is that minus
        // the keys this overlay added and plus those it deleted.
        let mine = diff_range(&self.diff, prefix, None);
        let mut change = 0i128;
        for (k, v) in &mine {
            match (v.is_some(), self.base.get(k)?.is_some()) {
                (true, false) => change += 1,
                (false, true) => change -= 1,
                _ => {}
            }
        }
        // Below zero, the count is wrong whatever the base holds; asking
        // the base for 2^64 - 1 keys, which no state holds, has a full base
        // report its real count (a witness can't, and says so).
        let base_count = u64::try_from(i128::from(count) - change).unwrap_or(u64::MAX);
        match self.base.range_counted(prefix, base_count) {
            Ok(base) => Ok(merge(base, mine, usize::MAX)),
            // The base's real count, plus this overlay's change: the real
            // count under the prefix as this overlay reads it.
            Err(StateError::CountMismatch { found, .. }) => Err(StateError::CountMismatch {
                expected: count,
                found: u64::try_from(i128::from(found) + change).unwrap_or(u64::MAX),
            }),
            Err(e) => Err(e),
        }
    }
}

impl<V: StateView + ?Sized> StateWrite for Overlay<'_, V> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        check_entry(key, Some(&value))?;
        self.diff.insert(key.to_vec(), Some(value));
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        check_entry(key, None)?;
        self.diff.insert(key.to_vec(), None);
        Ok(())
    }
}

/// A view that records every key read through it. A block's witness must
/// hold these keys and every key the block writes (its diff's keys), so
/// the producer passes both to `State::witness`.
pub struct Recorder<'a, V: StateView + ?Sized> {
    base: &'a V,
    read: std::cell::RefCell<BTreeSet<Vec<u8>>>,
}

impl<'a, V: StateView + ?Sized> Recorder<'a, V> {
    pub fn new(base: &'a V) -> Recorder<'a, V> {
        Recorder { base, read: Default::default() }
    }

    /// The keys read so far.
    pub fn keys(&self) -> BTreeSet<Vec<u8>> {
        self.read.borrow().clone()
    }
}

impl<V: StateView + ?Sized> StateView for Recorder<'_, V> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.read.borrow_mut().insert(key.to_vec());
        self.base.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        let out = self.base.range_counted(prefix, count)?;
        self.read.borrow_mut().extend(out.iter().map(|(k, _)| k.clone()));
        Ok(out)
    }
}

/// Whether `State::fork` is still a stand-in, a whole copy
/// (`State::copy_full`, O(keys)), and not the fork its doc describes. It
/// is false: the fork is the key index's own (`index`), O(1).
/// CUT-GATE(rc.16): false at the rc.16 cut, whose check runs
/// `cargo test --workspace --locked -- --ignored cut_gate_`
/// and fails while this is true: chain-state's gates (`tests/fork.rs`) and
/// the node's, which keys its own use of a stand-in to this flag, both
/// trip on it. The check lists every gate by grepping `CUT-GATE(rc.16)`.
pub const FORK_IS_COPY: bool = false;

/// State: the app tree, the registration tree, and an ordered index of the
/// keys, which serves prefix iteration and is not committed (P31 §5.4).
///
/// `State` is not `Clone`. Its trees and its key index are persistent, and
/// a second state for another fork of the chain is `fork`, which shares
/// every node of all three, O(1). A whole copy, `copy_full`, copies the
/// key index whole, O(keys), and is named for its cost. A block runs on a
/// `BlockOverlay` over the state: `prepare` gives its roots from copies of
/// the trees, and `commit` updates the index.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct State {
    app: Tree,
    registration: Tree,
    keys: Index,
    /// A witness: it holds only part of the trees.
    partial: bool,
}

impl State {
    pub fn new() -> State {
        State::default()
    }

    fn tree(&self, class: RootClass) -> &Tree {
        match class {
            RootClass::App => &self.app,
            RootClass::Registration => &self.registration,
        }
    }

    fn tree_mut(&mut self, class: RootClass) -> &mut Tree {
        match class {
            RootClass::App => &mut self.app,
            RootClass::Registration => &mut self.registration,
        }
    }

    /// A whole copy: its own trees, sharing every node, and its own key
    /// index, copied now, every node and key, in the same shape. O(keys):
    /// the index this one replaced, a `BTreeSet`, took 9.15 s for its copy
    /// at 64 million records on the calibrated bench, and this one's copy
    /// takes about 276 ms at a million keys in a debug build. The copy
    /// holds a second index, 112 bytes a key asked of the allocator (about
    /// 7 GiB at 64 million, `tests/index_memory.rs`), until it is dropped,
    /// and dropping it is O(keys) too. Use it rarely and never per block:
    /// for a reference in a test, a bench's fresh start, or a node's start.
    /// A node that follows forks takes `fork` instead.
    pub fn copy_full(&self) -> State {
        State {
            app: self.app.clone(),
            registration: self.registration.clone(),
            keys: self.keys.copy_full(),
            partial: self.partial,
        }
    }

    /// A fork: a second state, equal to this one for every read (`get`,
    /// `range_counted`, `range`, `entries`, `prove`, `witness`, `roots`,
    /// `len`, `is_witness`), for `prepare` and for `commit`, and
    /// independent of it from then on: a write or a commit on either
    /// changes that one alone, never the other or another fork. A fork can
    /// be forked, and a witness's fork is a witness. A block commits to any
    /// state with the very trees it was prepared over (`is_base_of`): the
    /// fork it was prepared over, or a fork of that state that nobody has
    /// written since. A fork owns what it reads and outlives its source.
    ///
    /// Its costs at n keys:
    /// - the fork itself: O(1) in time and memory;
    /// - a fork nobody writes costs nothing more, and the next write on its
    ///   source copies only the O(log n) index nodes on its path;
    /// - a write, or a commit of c changes, on any state (a source, a
    ///   fork, a fork's fork): O(c log n);
    /// - a read: O(log n), and a range of k keys O(log n) per key, since
    ///   each value is read from its tree, however many forks, commits and
    ///   finalizations came before;
    /// - memory: the index once, and, for the changes each live state
    ///   holds alone, the O(c log n) nodes copied on their paths. The keys
    ///   are shared (`Arc<[u8]>`): a copied node copies up to the node
    ///   capacity in key pointers, never a key's bytes. Dropping a state
    ///   frees what it held alone.
    ///
    /// Nothing needs compacting. Finalization is commits on the finalized
    /// state, at their changes' cost, and every live fork reads as it did.
    ///
    /// How: the key index is a persistent B+ tree (`index`) whose nodes
    /// states share, as they share the trees' nodes. A fork copies the
    /// index's root pointer. A write copies only the nodes on its path that
    /// another state shares, and a split or a rebalance the siblings it
    /// changes, so a state's index is always one tree, never a stack of
    /// deltas over a parent's.
    ///
    /// The tree keeps every leaf at one depth and every node but the root
    /// at least half full, so a path is O(log n) nodes. `State` is
    /// `Send + Sync` (shared nodes are `Arc`s), so a fork can run on a
    /// thread its source doesn't. `==` compares what two states hold, key
    /// by key in key order, not the shape of their index or where it lives,
    /// since a tree takes its shape from how it was built: a fork equals its
    /// source until a write changes what one of them holds. `key_index_id`
    /// is the index's root node, which a fork shares with its source until
    /// one of them writes.
    pub fn fork(&self) -> State {
        State {
            app: self.app.clone(),
            registration: self.registration.clone(),
            keys: self.keys.fork(),
            partial: self.partial,
        }
    }

    /// appStateRoot and registrationRoot.
    pub fn roots(&self) -> (B32, B32) {
        (self.app.root(RootClass::App), self.registration.root(RootClass::Registration))
    }

    /// The number of keys in each tree.
    pub fn len(&self) -> (u64, u64) {
        (self.app.len(), self.registration.len())
    }

    /// For tests: the key index's root node. A write or a commit on a state
    /// no other shares keeps it, unless the root splits or gives way to its
    /// one child; a fork shares it until one of them writes.
    #[doc(hidden)]
    pub fn key_index_id(&self) -> usize {
        self.keys.root_id()
    }

    /// For tests: an empty state whose key index's nodes hold up to `cap`
    /// keys or children (at least 3; by default 32), so a test can build a
    /// deep index from few keys. Its forks and copies keep it.
    #[doc(hidden)]
    pub fn with_index_capacity(cap: usize) -> State {
        State { keys: Index::with_capacity(cap), ..State::default() }
    }

    /// For tests: the key index's levels, a lone leaf being one.
    #[doc(hidden)]
    pub fn index_depth(&self) -> usize {
        self.keys.depth()
    }

    /// For tests: the heap bytes the key index asks for, the allocator's
    /// overhead left out, nodes and keys it shares with another state
    /// counted.
    #[doc(hidden)]
    pub fn index_heap_bytes(&self) -> usize {
        self.keys.heap_bytes()
    }

    /// For tests: the key index's invariants (`index`), or what breaks them.
    #[doc(hidden)]
    pub fn index_invariants(&self) -> Result<(), String> {
        self.keys.check()
    }

    pub fn is_witness(&self) -> bool {
        self.partial
    }

    /// Applies a diff, all or nothing: on an error (a bound, a key outside
    /// a witness) the state is as it was. Full state can fail only the
    /// bounds, checked first, so it is changed in place; a witness works on
    /// a copy.
    pub fn apply(&mut self, diff: &Diff) -> Result<(), StateError> {
        for (k, v) in diff {
            check_entry(k, v.as_deref())?;
        }
        let write = |s: &mut State| -> Result<(), StateError> {
            for (k, v) in diff {
                match v {
                    Some(v) => s.set(k, v.clone())?,
                    None => s.delete(k)?,
                }
            }
            Ok(())
        };
        if self.partial {
            // A witness holds only part of the trees and its keys: a copy is
            // small.
            let mut next = self.copy_full();
            write(&mut next)?;
            *self = next;
        } else {
            write(self)?;
        }
        Ok(())
    }

    /// A diff's trees and roots, without changing this state or copying
    /// its key index: the trees are copied, sharing every node, and take
    /// the writes along their paths. All or nothing, as `apply`: on an
    /// error (a bound, a key outside a witness) nothing is prepared and
    /// this state is as it was. `commit` then applies it.
    pub fn prepare(&self, diff: Diff) -> Result<Prepared, StateError> {
        for (k, v) in &diff {
            check_entry(k, v.as_deref())?;
        }
        let (mut app, mut registration) = (self.app.clone(), self.registration.clone());
        for (k, v) in &diff {
            let tree = match class_of(k) {
                RootClass::App => &mut app,
                RootClass::Registration => &mut registration,
            };
            match v {
                Some(v) => tree.insert(k, v.clone())?,
                None => tree.remove(k)?,
            };
        }
        Ok(Prepared {
            app,
            registration,
            diff,
            over_app: self.app.clone(),
            over_registration: self.registration.clone(),
            partial: self.partial,
        })
    }

    /// Commits a prepared block: its trees replace this state's, and the
    /// key index takes the block's new and deleted keys, O(log n) each,
    /// copying only the nodes on their paths that another state shares.
    /// Refused, with nothing
    /// changed, when this state is not the one the block was prepared over
    /// (`StateError::Stale`): its trees are not the very trees prepare read,
    /// or one is a witness and the other is not. Equal roots are not enough:
    /// a block prepared on a witness, committed to the full state with the
    /// same roots, would leave the full state holding the witness's pruned
    /// trees.
    pub fn commit(&mut self, p: Prepared) -> Result<(), StateError> {
        if !self.is_base_of(&p) {
            return Err(StateError::Stale);
        }
        for (k, v) in &p.diff {
            match v {
                Some(_) => self.keys.insert(k),
                None => self.keys.remove(k),
            };
        }
        self.app = p.app;
        self.registration = p.registration;
        Ok(())
    }

    /// Whether `p` was prepared over this very state: its trees are the
    /// trees `prepare` read, and both are witnesses or neither is. `commit`
    /// refuses any other block (`StateError::Stale`).
    pub fn is_base_of(&self, p: &Prepared) -> bool {
        self.partial == p.partial && self.app.same_as(&p.over_app) && self.registration.same_as(&p.over_registration)
    }

    /// A proof for a key, against its tree's root.
    pub fn prove(&self, key: &[u8]) -> Result<crate::proof::TreeProof, StateError> {
        check_entry(key, None)?;
        let class = class_of(key);
        Ok(self.tree(class).prove(class, key)?)
    }

    /// The keys this state holds under a prefix, after a cursor: all of
    /// them on full state, the members a witness carries on a witness.
    fn held(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Entries, StateError> {
        let lower = match after {
            Some(a) if a >= prefix => Bound::Excluded(a),
            _ => Bound::Included(prefix),
        };
        let mut out = Vec::new();
        for k in self.keys.range(lower) {
            if !k.starts_with(prefix) || out.len() == limit {
                break;
            }
            if let Some(v) = self.get(k)? {
                out.push((k.to_vec(), v));
            }
        }
        Ok(out)
    }

    /// How many keys the index holds under a prefix.
    fn count_held(&self, prefix: &[u8]) -> u64 {
        self.keys.count_prefix(prefix) as u64
    }

    /// Every key and value, ascending by key.
    pub fn entries(&self) -> Result<Entries, StateError> {
        let mut out = Vec::with_capacity(self.keys.len());
        for k in self.keys.iter() {
            if let Some(v) = self.get(k)? {
                out.push((k.to_vec(), v));
            }
        }
        Ok(out)
    }

    /// The witness for a set of keys: what a block that reads or writes
    /// only these keys needs, checked against the same roots.
    pub fn witness(&self, keys: &BTreeSet<Vec<u8>>) -> State {
        let mut app = BTreeSet::new();
        let mut reg = BTreeSet::new();
        for k in keys {
            match class_of(k) {
                RootClass::App => app.insert(path_of(k)),
                RootClass::Registration => reg.insert(path_of(k)),
            };
        }
        let mut held = Index::with_capacity(self.keys.capacity());
        for k in keys.iter().filter(|k| self.keys.contains(k)) {
            held.insert(k);
        }
        State { app: self.app.prune(&app), registration: self.registration.prune(&reg), keys: held, partial: true }
    }

    /// The witness's wire form:
    /// `uint8 1 || tree(app) || tree(registration)`, each tree `uint64 n ||
    /// node`, and each node `0x00` EMPTY, `0x01 path valueHash
    /// optional<(bytes key, bytes value)>` a leaf, `0x02 node node` a
    /// branch, `0x03 leftHash rightHash` a hidden branch.
    pub fn encode_witness(&self) -> Vec<u8> {
        let mut out = vec![1u8];
        for t in [&self.app, &self.registration] {
            out.extend_from_slice(&t.len().to_be_bytes());
            encode_node(t.top(), &mut out);
        }
        out
    }

    /// Decodes a witness and checks it against the roots it must match.
    /// Every leaf that carries a value is checked against its path and
    /// value hash.
    pub fn decode_witness(bytes: &[u8], app_root: &B32, registration_root: &B32) -> Result<State, WitnessError> {
        let mut r = Reader::new(bytes);
        if r.u8().map_err(|_| WitnessError::Malformed)? != 1 {
            return Err(WitnessError::Malformed);
        }
        let mut keys = BTreeSet::new();
        let mut trees = Vec::new();
        for _ in 0..2 {
            let n = r.u64().map_err(|_| WitnessError::Malformed)?;
            let top = decode_node(&mut r, 0, &mut keys)?;
            trees.push(Tree::from_parts(top, n));
        }
        r.finish().map_err(|_| WitnessError::Malformed)?;
        let registration = trees.pop().expect("two trees");
        let app = trees.pop().expect("two trees");
        if app.root(RootClass::App) != *app_root || registration.root(RootClass::Registration) != *registration_root {
            return Err(WitnessError::RootMismatch);
        }
        let mut held = Index::default();
        for k in &keys {
            held.insert(k);
        }
        Ok(State { app, registration, keys: held, partial: true })
    }
}

/// Why a witness was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessError {
    Malformed,
    /// A leaf's key or value doesn't match its path or hash.
    BadLeaf,
    /// The witness doesn't rebuild the roots.
    RootMismatch,
}

impl core::fmt::Display for WitnessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            WitnessError::Malformed => "malformed witness",
            WitnessError::BadLeaf => "witness leaf does not match its path or value hash",
            WitnessError::RootMismatch => "witness does not match the state roots",
        })
    }
}

impl std::error::Error for WitnessError {}

fn encode_node(n: &Node, out: &mut Vec<u8>) {
    match n {
        Node::Empty => out.push(0),
        Node::Leaf(l) => {
            out.push(1);
            out.extend_from_slice(&l.path);
            out.extend_from_slice(&l.value_hash);
            match &l.entry {
                None => out.push(0),
                Some((k, v)) => {
                    out.push(1);
                    out.extend_from_slice(&(k.len() as u32).to_be_bytes());
                    out.extend_from_slice(k);
                    out.extend_from_slice(&(v.len() as u32).to_be_bytes());
                    out.extend_from_slice(v);
                }
            }
        }
        Node::Branch(b) => {
            out.push(2);
            encode_node(&b.left, out);
            encode_node(&b.right, out);
        }
        Node::Hidden(h) => {
            out.push(3);
            out.extend_from_slice(&h.left);
            out.extend_from_slice(&h.right);
        }
    }
}

fn decode_node(r: &mut Reader<'_>, depth: usize, keys: &mut BTreeSet<Vec<u8>>) -> Result<Node, WitnessError> {
    let m = |_| WitnessError::Malformed;
    if depth > 256 {
        return Err(WitnessError::Malformed);
    }
    Ok(match r.u8().map_err(m)? {
        0 => Node::Empty,
        1 => {
            let path = r.b32().map_err(m)?;
            let value_hash = r.b32().map_err(m)?;
            let entry = match r.u8().map_err(m)? {
                0 => None,
                1 => {
                    let len = r.len_prefix(crate::proof::MAX_STATE_KEY).map_err(m)?;
                    let k = r.take(len).map_err(m)?.to_vec();
                    let len = r.len_prefix(crate::proof::MAX_VALUE).map_err(m)?;
                    let v = r.take(len).map_err(m)?.to_vec();
                    if path_of(&k) != path || keccak256(&v) != value_hash || k.len() < 2 {
                        return Err(WitnessError::BadLeaf);
                    }
                    keys.insert(k.clone());
                    Some((k, v))
                }
                _ => return Err(WitnessError::Malformed),
            };
            Node::Leaf(Arc::new(Leaf { path, value_hash, entry }))
        }
        2 => {
            let l = decode_node(r, depth + 1, keys)?;
            let rr = decode_node(r, depth + 1, keys)?;
            Node::branch(l, rr)
        }
        3 => {
            let left = r.b32().map_err(m)?;
            let right = r.b32().map_err(m)?;
            Node::Hidden(Arc::new(Hidden::new(left, right)))
        }
        _ => return Err(WitnessError::Malformed),
    })
}

impl StateScan for State {
    fn range(&self, prefix: &[u8], after: Option<&[u8]>, limit: usize) -> Result<Entries, StateError> {
        if self.partial {
            return Err(StateError::RangeOnWitness);
        }
        self.held(prefix, after, limit)
    }
}

impl StateView for State {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        check_entry(key, None)?;
        let path = path_of(key);
        match self.tree(class_of(key)).leaf(&path)? {
            Some(l) => match &l.entry {
                Some((_, v)) => Ok(Some(v.clone())),
                None => Err(StateError::Tree(TreeError::NoValue(path))),
            },
            None => Ok(None),
        }
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        // The index holds every key with a value (a witness's, every key it
        // proves present), so the count comes from it before any value is
        // read, and a mismatch reports the real count.
        let found = self.count_held(prefix);
        if found != count {
            return Err(if self.partial {
                StateError::RangeOnWitness
            } else {
                StateError::CountMismatch { expected: count, found }
            });
        }
        self.held(prefix, None, usize::MAX)
    }
}

impl StateWrite for State {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        check_entry(key, Some(&value))?;
        self.tree_mut(class_of(key)).insert(key, value)?;
        self.keys.insert(key);
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        check_entry(key, None)?;
        self.tree_mut(class_of(key)).remove(key)?;
        self.keys.remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;

    /// A value of the key's family, schema version 1, then `payload`.
    fn val(k: &[u8], payload: &[u8]) -> Vec<u8> {
        [&k[..2], &[0, 1][..], payload].concat()
    }

    fn bal(i: u8) -> Vec<u8> {
        keys::balance(keys::HolderKind::Principal, &[i; 32], &[7; 32])
    }

    fn sample() -> State {
        let mut s = State::new();
        for i in 0..50u8 {
            s.set(&bal(i), val(&bal(i), &[i; 20])).unwrap();
            s.set(&keys::randao_mix(i as u64), val(&keys::randao_mix(0), &[i; 40])).unwrap();
        }
        s
    }

    #[test]
    fn a_count_mismatch_reports_the_real_count() {
        let s = sample();
        let mixes = keys::KeyBuilder::new(keys::family::RANDAO_MIX).build();
        // Full state: 50 mixes, whatever count is asked.
        assert_eq!(s.range_counted(&mixes, 10), Err(StateError::CountMismatch { expected: 10, found: 50 }));
        assert_eq!(s.range_counted(&mixes, 0), Err(StateError::CountMismatch { expected: 0, found: 50 }));
        // An overlay that deletes two and adds one reads 49.
        let mut o = Overlay::new(&s);
        o.delete(&keys::randao_mix(0)).unwrap();
        o.delete(&keys::randao_mix(1)).unwrap();
        o.set(&keys::randao_mix(1000), val(&mixes, &[5])).unwrap();
        assert_eq!(o.range_counted(&mixes, 49).unwrap().len(), 49);
        assert_eq!(o.range_counted(&mixes, 0), Err(StateError::CountMismatch { expected: 0, found: 49 }));
        assert_eq!(o.range_counted(&mixes, 60), Err(StateError::CountMismatch { expected: 60, found: 49 }));
        // One that adds three: a count of 1 leaves the base below zero.
        let mut o = Overlay::new(&s);
        for i in 1000..1003 {
            o.set(&keys::randao_mix(i), val(&mixes, &[5])).unwrap();
        }
        assert_eq!(o.range_counted(&mixes, 1), Err(StateError::CountMismatch { expected: 1, found: 53 }));
        // Overlays over overlays.
        let mut o2 = Overlay::new(&o);
        o2.delete(&keys::randao_mix(1000)).unwrap();
        assert_eq!(o2.range_counted(&mixes, 52).unwrap().len(), 52);
        assert_eq!(o2.range_counted(&mixes, 0), Err(StateError::CountMismatch { expected: 0, found: 52 }));
        // A witness can't know the count: it says so.
        let w = s.witness(&[3, 1000, 1001, 1002].into_iter().map(keys::randao_mix).collect());
        let mut o = Overlay::new(&w);
        for i in 1000..1003 {
            o.set(&keys::randao_mix(i), val(&mixes, &[5])).unwrap();
        }
        assert_eq!(o.range_counted(&mixes, 1), Err(StateError::RangeOnWitness));
    }

    #[test]
    fn a_witness_deeper_than_256_levels_is_malformed() {
        // `levels` branches down the left, each right child empty, the last
        // one's left child empty too; then an empty registration tree.
        let witness = |levels: usize| {
            let mut b = vec![1u8];
            b.extend_from_slice(&0u64.to_be_bytes());
            b.extend(std::iter::repeat_n(2u8, levels));
            b.extend(std::iter::repeat_n(0u8, levels + 1));
            b.extend_from_slice(&0u64.to_be_bytes());
            b.push(0);
            b
        };
        let (app, reg) = State::new().roots();
        // 256 levels of branches put the deepest nodes at depth 256: read.
        assert_ne!(State::decode_witness(&witness(256), &app, &reg).err(), Some(WitnessError::Malformed));
        // One more is past the tree's depth.
        assert_eq!(State::decode_witness(&witness(257), &app, &reg).err(), Some(WitnessError::Malformed));
        // A million levels end there too, without running out of stack.
        assert_eq!(State::decode_witness(&witness(1_000_000), &app, &reg).err(), Some(WitnessError::Malformed));
    }

    #[test]
    fn a_value_carries_its_family() {
        let mut s = State::new();
        let k = bal(1);
        assert_eq!(s.set(&k, vec![1, 2, 3]), Err(StateError::ValueFamily));
        assert_eq!(s.set(&k, val(&keys::randao_mix(1), &[1])), Err(StateError::ValueFamily));
        assert_eq!(s.set(&k, vec![]), Err(StateError::EmptyValue));
        assert!(s.set(&k, val(&k, &[])).is_ok());
    }

    #[test]
    fn two_trees_by_family() {
        let s = sample();
        assert_eq!(s.len(), (50, 50));
        let (a, r) = s.roots();
        assert_ne!(a, r);
        let mut t = s.copy_full();
        t.set(&keys::randao_mix(99), val(&keys::randao_mix(99), &[1])).unwrap();
        assert_eq!(t.roots().0, a, "a registration write leaves appStateRoot");
        assert_ne!(t.roots().1, r);
    }

    #[test]
    fn overlay_reads_through_and_applies() {
        let s = sample();
        let mut o = Overlay::new(&s);
        let k = bal(3);
        assert_eq!(o.get(&k).unwrap(), Some(val(&k, &[3; 20])));
        o.set(&k, val(&k, &[1])).unwrap();
        o.delete(&keys::randao_mix(4)).unwrap();
        o.set(&keys::randao_mix(77), val(&keys::randao_mix(77), &[2])).unwrap();
        assert_eq!(o.get(&k).unwrap(), Some(val(&k, &[1])));
        assert_eq!(o.get(&keys::randao_mix(4)).unwrap(), None);
        assert_eq!(s.get(&k).unwrap(), Some(val(&k, &[3; 20])), "the base is untouched");
        // Nested: a failed handler's writes are dropped.
        {
            let mut inner = Overlay::new(&o);
            inner.set(&k, val(&k, &[9])).unwrap();
            assert_eq!(inner.get(&k).unwrap(), Some(val(&k, &[9])));
        }
        assert_eq!(o.get(&k).unwrap(), Some(val(&k, &[1])));
        let diff = o.into_diff();
        let mut t = s.copy_full();
        t.apply(&diff).unwrap();
        assert_eq!(t.get(&k).unwrap(), Some(val(&k, &[1])));
        assert_eq!(t.len(), (50, 50));
    }

    #[test]
    fn a_recorder_names_the_keys_a_witness_needs() {
        // Execute against full state through a recorder; the reads plus the
        // diff's keys make a witness that runs the same block.
        let s = sample();
        let mixes = keys::KeyBuilder::new(keys::family::RANDAO_MIX).build();
        let a = keys::balance(keys::HolderKind::Principal, &[1; 32], &[7; 32]);
        let b = keys::balance(keys::HolderKind::Principal, &[2; 32], &[7; 32]);
        let block = |view: &dyn StateView| -> Diff {
            let mut o = Overlay::new(view);
            let va = o.get(&a).unwrap().unwrap();
            o.set(&b, va).unwrap();
            o.delete(&a).unwrap();
            let n = o.range_counted(&mixes, 50).unwrap().len() as u8;
            o.set(&keys::randao_mix(500), val(&mixes, &[n])).unwrap();
            o.into_diff()
        };
        let rec = Recorder::new(&s);
        let diff = block(&rec);
        let mut keys_needed = rec.keys();
        keys_needed.extend(diff.keys().cloned());
        assert_eq!(keys_needed.len(), 2 + 50 + 1);
        let mut w = s.witness(&keys_needed);
        assert_eq!(block(&w), diff);
        let mut full = s.copy_full();
        full.apply(&diff).unwrap();
        w.apply(&diff).unwrap();
        assert_eq!(w.roots(), full.roots());
        // Without the range's keys, the counted range is refused.
        let mut fewer = keys_needed.clone();
        fewer.remove(&keys::randao_mix(7));
        let w = s.witness(&fewer);
        let o = Overlay::new(&w);
        assert_eq!(o.range_counted(&mixes, 50), Err(StateError::RangeOnWitness));
    }

    #[test]
    fn ranges_merge_the_overlay() {
        let s = sample();
        let prefix = keys::KeyBuilder::new(keys::family::RANDAO_MIX).build();
        assert_eq!(s.range(&prefix, None, 100).unwrap().len(), 50);
        assert_eq!(s.range(&prefix, None, 3).unwrap().len(), 3);
        // A cursor: after mix 47, two are left.
        assert_eq!(s.range(&prefix, Some(&keys::randao_mix(47)), 100).unwrap().len(), 2);
        assert_eq!(s.range_counted(&prefix, 50).unwrap().len(), 50);
        assert_eq!(s.range_counted(&prefix, 49), Err(StateError::CountMismatch { expected: 49, found: 50 }));
        let mut o = Overlay::new(&s);
        o.delete(&keys::randao_mix(0)).unwrap();
        o.delete(&keys::randao_mix(1)).unwrap();
        o.set(&keys::randao_mix(1000), val(&prefix, &[5])).unwrap();
        let r = o.range(&prefix, None, 3).unwrap();
        assert_eq!(
            r.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
            vec![keys::randao_mix(2), keys::randao_mix(3), keys::randao_mix(4)]
        );
        assert_eq!(o.range(&prefix, None, 100).unwrap().len(), 49);
        assert_eq!(o.range_counted(&prefix, 49).unwrap().len(), 49);
        assert_eq!(
            o.range(&prefix, Some(&keys::randao_mix(48)), 100)
                .unwrap()
                .iter()
                .map(|(k, _)| k.clone())
                .collect::<Vec<_>>(),
            vec![keys::randao_mix(49), keys::randao_mix(1000)]
        );
    }

    #[test]
    fn a_leaf_cannot_pass_for_a_hidden_branch() {
        // Two keys: the witness for one reveals the other as a leaf. Hiding
        // that leaf instead, under any pair of child hashes, changes the
        // top: a hidden subtree is always a branch, so a deletion beside it
        // can't skip the collapse the full tree makes.
        let mut s = State::new();
        // Two keys whose paths part at the first bit, so the top is a
        // branch over their two leaves.
        let a = keys::principal(&[1; 32]);
        let b = (2u8..)
            .map(|i| keys::principal(&[i; 32]))
            .find(|b| crate::tree::bit(&path_of(b), 0) != crate::tree::bit(&path_of(&a), 0))
            .unwrap();
        s.set(&a, val(&a, &[1])).unwrap();
        s.set(&b, val(&b, &[2])).unwrap();
        let (app, reg) = s.roots();
        let w = s.witness(&[a.clone()].into());
        let bytes = w.encode_witness();
        assert!(State::decode_witness(&bytes, &app, &reg).is_ok());
        let Node::Branch(br) = w.app.top() else { panic!("two keys make a branch") };
        // The other key's leaf carries no value in a witness for `a`.
        let other_is_left = matches!(&br.left, Node::Leaf(l) if l.entry.is_none());
        let (other, mine) = if other_is_left { (&br.left, &br.right) } else { (&br.right, &br.left) };
        let Node::Leaf(other) = other else { panic!("the other key is a revealed leaf") };
        assert!(other.entry.is_none() && matches!(mine, Node::Leaf(_)));
        let forged_hidden = Node::Hidden(Arc::new(Hidden::new(other.value_hash, other.path)));
        let forged = if other_is_left {
            Node::branch(forged_hidden, mine.clone())
        } else {
            Node::branch(mine.clone(), forged_hidden)
        };
        let forged = State { app: Tree::from_parts(forged, 2), ..w.copy_full() };
        assert_eq!(State::decode_witness(&forged.encode_witness(), &app, &reg), Err(WitnessError::RootMismatch));
    }

    #[test]
    fn a_witness_executes_like_state_and_round_trips() {
        let s = sample();
        let (a, r) = s.roots();
        let read = keys::balance(keys::HolderKind::Principal, &[1; 32], &[7; 32]);
        let write = keys::balance(keys::HolderKind::Principal, &[2; 32], &[7; 32]);
        let gone = keys::randao_mix(9);
        let new = keys::balance(keys::HolderKind::Address, &[9; 32], &[7; 32]);
        let touched: BTreeSet<Vec<u8>> = [read.clone(), write.clone(), gone.clone(), new.clone()].into();
        let w = s.witness(&touched);
        let bytes = w.encode_witness();
        let mut w = State::decode_witness(&bytes, &a, &r).unwrap();
        assert!(w.is_witness());
        assert_eq!(w.get(&read).unwrap(), Some(val(&read, &[1; 20])));
        assert_eq!(w.get(&new).unwrap(), None);
        let mut full = s.copy_full();
        for st in [&mut w, &mut full] {
            st.set(&write, val(&write, &[42])).unwrap();
            st.delete(&gone).unwrap();
            st.set(&new, val(&new, &[1])).unwrap();
        }
        assert_eq!(w.roots(), full.roots());
        // A key under a hidden subtree is an error, not a guess; a range is
        // refused outright.
        let outside = (0..50u8)
            .map(|i| keys::balance(keys::HolderKind::Principal, &[i; 32], &[7; 32]))
            .find(|k| !touched.contains(k) && w.app.walk(&path_of(k)).is_err())
            .unwrap();
        let gap = w.get(&outside).unwrap_err();
        assert!(matches!(gap, StateError::Tree(TreeError::NotInWitness(_))) && gap.stops_block());
        assert!(!StateError::TooLarge.stops_block());
        assert!(StateError::CountMismatch { expected: 1, found: 2 }.stops_block());
        // A revealed leaf without its value: another gap.
        let valueless = (0..50u8)
            .map(|i| keys::balance(keys::HolderKind::Principal, &[i; 32], &[7; 32]))
            .find(|k| !touched.contains(k) && matches!(w.app.leaf(&path_of(k)), Ok(Some(_))))
            .expect("a sibling leaf is revealed without its value");
        let gap = w.get(&valueless).unwrap_err();
        assert!(matches!(gap, StateError::Tree(TreeError::NoValue(_))) && gap.is_witness_gap());
        assert_eq!(w.range(&[0x09, 0x01], None, 10), Err(StateError::RangeOnWitness));
        // Wrong roots, or a changed value, are refused.
        assert_eq!(State::decode_witness(&bytes, &r, &a), Err(WitnessError::RootMismatch));
        let mut bad = bytes.clone();
        let last = bad.len() - 70;
        bad[last] ^= 1;
        assert!(State::decode_witness(&bad, &a, &r).is_err());
    }
}
