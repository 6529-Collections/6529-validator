//! The blocks above the finalized one (ENGINE.md 3), and the head's
//! state.
//!
//! Each block keeps its header, its execution's outcome (`Applied`: its
//! `Prepared`, its results and what finalization's indexes read), the four
//! checkpoints fork choice reads from its post-state, and when this node
//! first held it. The tree keeps one `State`, the head's.
//!
//! **States share their trees.** Every block above the finalized one was
//! prepared over its parent's post-state, and `State::commit` takes a
//! `Prepared`'s trees as the state's own, hashing nothing again. So the
//! tree keeps the finalized block's post-state in memory beside the
//! store's, and any block's state is that one with each `Prepared` on its
//! branch committed in turn. The store applies diffs, which builds other
//! trees: its state is the base only at a restart, which executes the
//! stored blocks again over it.
//!
//! **The head moves when the caller says** ([`Tree::set_head`]): fork
//! choice drives it. A move along the head's own chain commits the blocks
//! past the old head into its state in place. A move onto another branch,
//! or back, rebuilds the head's state from the finalized one along the new
//! branch.
//!
//! **Every state copy goes through one seam,** [`fork_state`]: the head's
//! state taken from the finalized one at a start and when finalization
//! leaves the head off its chain, the state of a parent that is not the
//! head, a rebuilt head, and a restart's finalized state. It is
//! chain-state's `State::fork`, frozen with a stand-in body for now
//! (`chain_state::FORK_IS_COPY`): a full copy, linear in the state's keys
//! (9.15 s at the design size of 64M keys, on the core lane's bench). The
//! real fork costs each fork its own changes. Until it lands a block whose
//! parent isn't the head, a copy that waited on a block kept before fork
//! choice moved the head to it among them, pays that copy.

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;

use chain_block::codec::SignedBlockHeader;
use chain_block::frame::{Applied, Beside, Parent};
use chain_state::{State, StateError};
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::B32;

use crate::store::BlockRecord;

pub mod store_history;

/// A state equal to `s` that its holder writes on its own: every state
/// copy the engine makes, through chain-state's fork (the module doc).
/// CUT-GATE(rc.16): the ignored test `cut_gate_tree_forks_states` fails
/// while `chain_state::FORK_IS_COPY` says the fork is still a full copy.
pub(crate) fn fork_state(s: &State) -> State {
    s.fork()
}

/// A block's post-state: one the tree holds, or one built for the caller.
#[derive(Debug)]
pub enum StateOf<'a> {
    Held(&'a State),
    Built(State),
}

impl Deref for StateOf<'_> {
    type Target = State;

    fn deref(&self) -> &State {
        match self {
            StateOf::Held(s) => s,
            StateOf::Built(s) => s,
        }
    }
}

/// The checkpoints of a block's post-state that fork choice reads (8.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Checkpoints {
    /// `Finality.currJustified`.
    pub justified: ChainCheckpoint,
    /// `Finality.finalized`.
    pub finalized: ChainCheckpoint,
    /// What 8.4's step 1 would make `currJustified` if the block's epoch
    /// ended at its post-state (`ffg::unrealized`).
    pub unrealized_justified: ChainCheckpoint,
    /// The same for `finalized`.
    pub unrealized_finalized: ChainCheckpoint,
}

/// The finalized block, the tree's root: what a child's `Parent` reads.
#[derive(Debug)]
pub struct Base {
    pub root: B32,
    pub slot: u64,
    pub height: u64,
    pub beside: Beside,
    /// Its post-state.
    pub state: State,
}

/// A block held above the finalized one.
#[derive(Debug)]
pub struct Held {
    /// What the store keeps beside its bytes, its `Beside` lists among it.
    pub record: BlockRecord,
    pub header: SignedBlockHeader,
    /// Its execution on its parent's post-state.
    pub applied: Box<Applied>,
    pub checkpoints: Checkpoints,
    /// When this node first held a copy that passed the copy check.
    pub arrival_ms: u64,
    /// Each kind-1 FAULTS item's two votes, by voteDigest, the lower first
    /// (8.5): the evidence the block proves, which the bundles' holding lets
    /// go of once it is on the head's chain.
    pub proven: Vec<(B32, B32)>,
}

impl Held {
    /// The vote pairs the block's FAULTS proves ([`Held::proven`]).
    pub fn proven(&self) -> &[(B32, B32)] {
        &self.proven
    }
}

/// What the tree refuses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// A root the tree doesn't hold.
    Unknown(B32),
    /// A block the tree holds already.
    Held(B32),
    /// A block's `Prepared` that doesn't commit over its parent's state: a
    /// broken invariant.
    State(StateError),
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TreeError::Unknown(r) => write!(f, "the block tree doesn't hold {}", chain_tx::hash::hex(r)),
            TreeError::Held(r) => write!(f, "the block tree holds {} already", chain_tx::hash::hex(r)),
            TreeError::State(e) => write!(f, "a block's writes don't commit over its parent's state: {e:?}"),
        }
    }
}

/// How the head moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Moved {
    /// It was the head already.
    Stayed,
    /// Along the head's chain: `blocks` committed past the old head.
    Forward { blocks: usize },
    /// Onto another branch, or back: the state rebuilt from the finalized
    /// block, `blocks` committed.
    Rebuilt { blocks: usize },
}

/// The blocks above the finalized one, and the head's state.
#[derive(Debug)]
pub struct Tree {
    head_lifetime: std::sync::Arc<()>,
    /// Verified historical numbering for this tree's last requested branch.
    pub(super) numbers: std::cell::RefCell<super::history::Cache>,
    base: Base,
    blocks: BTreeMap<B32, Held>,
    children: BTreeMap<B32, BTreeSet<B32>>,
    head: B32,
    head_state: State,
    /// States built along a branch from a copy (`rebuild`), counted.
    rebuilds: Cell<u64>,
}

/// An observer cannot keep a selection alive. A second visit to the
/// same root, or a cold restart, always has a distinct lifetime.
#[derive(Clone, Debug)]
pub struct HeadWatch(std::sync::Weak<()>);

impl HeadWatch {
    pub fn current(&self) -> bool {
        self.0.strong_count() != 0
    }
}

impl Tree {
    pub fn watch_head(&self) -> HeadWatch {
        HeadWatch(std::sync::Arc::downgrade(&self.head_lifetime))
    }
    fn changing_head(&mut self) {
        // No work on the import path when nothing is watching. Dissociate
        // existing weak references before the first possible state change.
        std::sync::Arc::make_mut(&mut self.head_lifetime);
    }

    /// A tree of the finalized block alone, the head.
    pub fn new(base: Base) -> Tree {
        Tree {
            head_lifetime: Default::default(),
            head: base.root,
            head_state: fork_state(&base.state),
            base,
            blocks: BTreeMap::new(),
            children: BTreeMap::new(),
            rebuilds: Cell::new(0),
            numbers: Default::default(),
        }
    }

    /// How many states the tree has built along a branch from a copy:
    /// each costs a state copy and a commit a block.
    pub fn rebuilds(&self) -> u64 {
        self.rebuilds.get()
    }

    /// The slot of `root`, held.
    pub fn slot_of(&self, root: &B32) -> Option<u64> {
        if *root == self.base.root {
            return Some(self.base.slot);
        }
        self.blocks.get(root).map(|h| h.record.slot)
    }

    /// The finalized block.
    pub fn base(&self) -> &Base {
        &self.base
    }

    pub fn head(&self) -> B32 {
        self.head
    }

    /// The head's post-state.
    pub fn head_state(&self) -> &State {
        &self.head_state
    }

    /// Whether `root` is the finalized block or a block above it.
    pub fn holds(&self, root: &B32) -> bool {
        *root == self.base.root || self.blocks.contains_key(root)
    }

    /// A block above the finalized one.
    pub fn get(&self, root: &B32) -> Option<&Held> {
        self.blocks.get(root)
    }

    /// The number of blocks above the finalized one.
    pub fn len(&self) -> usize {
        self.blocks.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }

    /// The blocks above the finalized one, by root.
    pub fn blocks(&self) -> impl Iterator<Item = &Held> + '_ {
        self.blocks.values()
    }

    /// The children of a held block, by root.
    pub fn children(&self, root: &B32) -> impl Iterator<Item = &B32> + '_ {
        self.children.get(root).into_iter().flatten()
    }

    /// `root`, held, as the frame reads a parent, with `state` its
    /// post-state ([`Tree::state_of`]).
    pub fn parent<'a>(&'a self, root: &B32, state: &'a State) -> Option<Parent<'a>> {
        if *root == self.base.root {
            let b = &self.base;
            return Some(Parent::new(state, b.root, b.slot, b.height, &b.beside));
        }
        let r = &self.blocks.get(root)?.record;
        Some(Parent::new(state, r.root, r.slot, r.height, &r.beside))
    }

    /// The blocks from the finalized one's child to `root`, in order;
    /// empty for the finalized block.
    pub fn branch(&self, root: &B32) -> Result<Vec<B32>, TreeError> {
        let mut out = Vec::new();
        let mut at = *root;
        while at != self.base.root {
            let h = self.blocks.get(&at).ok_or(TreeError::Unknown(at))?;
            out.push(at);
            at = h.record.parent;
        }
        out.reverse();
        Ok(out)
    }

    /// `root`'s post-state: the head's or the finalized block's as held,
    /// any other built ([`Tree::rebuild`]).
    pub fn state_of(&self, root: &B32) -> Result<StateOf<'_>, TreeError> {
        if *root == self.head {
            return Ok(StateOf::Held(&self.head_state));
        }
        if *root == self.base.root {
            return Ok(StateOf::Held(&self.base.state));
        }
        self.rebuild(root).map(StateOf::Built)
    }

    /// `root`'s post-state, built: from the head's when `root` is above it
    /// on its chain, else from the finalized block's.
    pub fn rebuild(&self, root: &B32) -> Result<State, TreeError> {
        let branch = self.branch(root)?;
        self.rebuilds.set(self.rebuilds.get() + 1);
        match self.past_head(&branch) {
            Some(i) => self.commit_along(fork_state(&self.head_state), &branch[i..]),
            None => self.commit_along(fork_state(&self.base.state), &branch),
        }
    }

    /// Where `branch`, from the finalized block's child, goes past the
    /// head: the index of the head's child on it, `None` when the head is
    /// not on it.
    fn past_head(&self, branch: &[B32]) -> Option<usize> {
        if self.head == self.base.root {
            return Some(0);
        }
        branch.iter().position(|r| *r == self.head).map(|i| i + 1)
    }

    /// `state` with each block of `path` committed in turn.
    fn commit_along(&self, mut state: State, path: &[B32]) -> Result<State, TreeError> {
        for root in path {
            let h = self.blocks.get(root).ok_or(TreeError::Unknown(*root))?;
            state.commit(h.applied.prepared.clone()).map_err(TreeError::State)?;
        }
        Ok(state)
    }

    /// Adds a block whose parent the tree holds. The head stays.
    pub fn insert(&mut self, held: Held) -> Result<(), TreeError> {
        let (root, parent) = (held.record.root, held.record.parent);
        if self.holds(&root) {
            return Err(TreeError::Held(root));
        }
        if !self.holds(&parent) {
            return Err(TreeError::Unknown(parent));
        }
        self.children.entry(parent).or_default().insert(root);
        self.blocks.insert(root, held);
        Ok(())
    }

    /// Moves the head to `root`, held: along the head's chain the blocks
    /// past the old head are committed into its state in place; onto
    /// another branch, or back, the state is rebuilt from the finalized
    /// block. On an error the head and its state stay as they were, or, if
    /// the old head's state can't be built again, both are the finalized
    /// block's.
    pub fn set_head(&mut self, root: &B32) -> Result<Moved, TreeError> {
        if *root == self.head {
            return Ok(Moved::Stayed);
        }
        let branch = self.branch(root)?;
        self.changing_head();
        let (state, moved) = match self.past_head(&branch) {
            Some(i) => {
                // The head's state alone holds its key index, so the
                // commits change it in place rather than copying it.
                let path = &branch[i..];
                let mut state = std::mem::take(&mut self.head_state);
                for r in path {
                    if let Err(e) = state.commit(self.blocks[r].applied.prepared.clone()) {
                        // The old head's state, built again, or the base's.
                        self.rebuilds.set(self.rebuilds.get() + 1);
                        let old = self.branch(&self.head);
                        match old.and_then(|old| self.commit_along(fork_state(&self.base.state), &old)) {
                            Ok(back) => self.head_state = back,
                            Err(_) => {
                                self.head = self.base.root;
                                self.head_state = fork_state(&self.base.state);
                            }
                        }
                        return Err(TreeError::State(e));
                    }
                }
                (state, Moved::Forward { blocks: path.len() })
            }
            None => {
                self.rebuilds.set(self.rebuilds.get() + 1);
                (self.commit_along(fork_state(&self.base.state), &branch)?, Moved::Rebuilt { blocks: branch.len() })
            }
        };
        self.head = *root;
        self.head_state = state;
        Ok(moved)
    }

    /// Moves the head on to `root` when its parent is the head: its diff
    /// committed into the head's state in place, no branch walked. `false`,
    /// and nothing changed, when its parent isn't the head. On an error the
    /// head and its state stay as they were, or, if the old head's state
    /// can't be built again, both are the finalized block's, as
    /// [`Tree::set_head`] leaves them.
    pub fn follow(&mut self, root: &B32) -> Result<bool, TreeError> {
        let h = self.blocks.get(root).ok_or(TreeError::Unknown(*root))?;
        if h.record.parent != self.head {
            return Ok(false);
        }
        let prepared = h.applied.prepared.clone();
        self.changing_head();
        let mut state = std::mem::take(&mut self.head_state);
        if let Err(e) = state.commit(prepared) {
            self.rebuilds.set(self.rebuilds.get() + 1);
            let old = self.branch(&self.head);
            match old.and_then(|old| self.commit_along(fork_state(&self.base.state), &old)) {
                Ok(back) => self.head_state = back,
                Err(_) => {
                    self.head = self.base.root;
                    self.head_state = fork_state(&self.base.state);
                }
            }
            return Err(TreeError::State(e));
        }
        self.head = *root;
        self.head_state = state;
        Ok(true)
    }

    /// The vote pairs each block of the head's chain above the finalized
    /// one proves, in the chain's order.
    pub fn head_proven(&self) -> Vec<(B32, B32)> {
        let branch = self.branch(&self.head).unwrap_or_default();
        branch.iter().filter_map(|r| self.blocks.get(r)).flat_map(|h| h.proven.iter().copied()).collect()
    }

    /// The blocks that descend from `root`, held, `root` left out.
    fn descendants(&self, root: &B32) -> BTreeSet<B32> {
        let mut out = BTreeSet::new();
        let mut queue: Vec<B32> = self.children(root).copied().collect();
        while let Some(r) = queue.pop() {
            queue.extend(self.children(&r).copied());
            out.insert(r);
        }
        out
    }

    /// Makes `root`, held above the finalized block, the finalized one:
    /// its post-state, the old one's with each block of its branch
    /// committed in turn, becomes the base, and every block that doesn't
    /// descend from it leaves the tree, from memory only. Gives the blocks
    /// finalized with it, in order, and the blocks pruned. The head stays
    /// when it descends from `root`, with its state; otherwise `root`
    /// becomes the head. An error is a broken invariant: the base's state
    /// is taken to be committed in place, so the tree is left with no base
    /// state, and the engine must stop (the driver turns it off on any
    /// engine error). The store's state is not the tree's: a restart opens
    /// it whole.
    pub fn finalize(&mut self, root: &B32) -> Result<(Vec<B32>, Vec<B32>), TreeError> {
        if *root == self.base.root {
            return Ok((Vec::new(), Vec::new()));
        }
        let path = self.branch(root)?;
        self.changing_head();
        // The base's state alone holds its key index, so the commits change
        // it in place.
        let mut state = std::mem::take(&mut self.base.state);
        for r in &path {
            state.commit(self.blocks[r].applied.prepared.clone()).map_err(TreeError::State)?;
        }
        let keep = self.descendants(root);
        let pruned: Vec<B32> =
            self.blocks.keys().filter(|r| !keep.contains(*r) && !path.contains(*r)).copied().collect();
        let held = self.blocks.remove(root).ok_or(TreeError::Unknown(*root))?;
        let r = &held.record;
        self.base = Base { root: *root, slot: r.slot, height: r.height, beside: r.beside.clone(), state };
        self.blocks.retain(|r, _| keep.contains(r));
        self.children.retain(|p, _| *p == *root || keep.contains(p));
        if self.head != *root && !keep.contains(&self.head) {
            self.head = *root;
            self.head_state = fork_state(&self.base.state);
        }
        Ok((path, pruned))
    }
}
