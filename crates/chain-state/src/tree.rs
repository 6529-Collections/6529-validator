//! The state tree (the network P31 §5.4): a binary sparse Merkle tree over
//! 256-bit hashed paths, keccak-256, with single-leaf subtrees compacted.
//!
//! ```text
//! path(k)        = keccak256(TAG("6529.StatePath.v1") || stateKey)
//! LEAF(path, v)  = keccak256(TAG("6529.StateLeaf.v1") || path || keccak256(v))
//! NODE(l, r)     = keccak256(TAG("6529.StateNode.v1") || l || r)
//! EMPTY          = 32 zero bytes
//! subtree(prefix) = EMPTY if it holds no key; LEAF if it holds one;
//!                   NODE(subtree(prefix || 0), subtree(prefix || 1)) otherwise
//! root           = H(rootClass, uint64 n, bytes32 top)
//! ```
//!
//! Path bit `i` is bit `i` of the path counted from the most significant (0
//! at the root). The shape is a function of the key set alone, so the root
//! doesn't depend on the order of writes.
//!
//! Nodes are immutable and shared (`Arc`): a write builds new nodes along
//! one path and keeps the rest, so a copy of the tree costs nothing and a
//! fork's state is a copy plus its own writes. A tree may also be a
//! witness: subtrees nobody needs are kept only as their two children's
//! hashes (`Hidden`), so execution runs against the nodes on the paths it
//! uses, about 64 bytes for each hidden sibling, instead of all of state.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock};

use chain_tx::hash::{keccak256, keccak256_parts, tag, Abi, B32, ZERO32};

/// `TAG("6529.StatePath.v1")`.
pub fn tag_path() -> &'static B32 {
    static T: OnceLock<B32> = OnceLock::new();
    T.get_or_init(|| tag("6529.StatePath.v1"))
}

/// `TAG("6529.StateLeaf.v1")`.
pub fn tag_leaf() -> &'static B32 {
    static T: OnceLock<B32> = OnceLock::new();
    T.get_or_init(|| tag("6529.StateLeaf.v1"))
}

/// `TAG("6529.StateNode.v1")`.
pub fn tag_node() -> &'static B32 {
    static T: OnceLock<B32> = OnceLock::new();
    T.get_or_init(|| tag("6529.StateNode.v1"))
}

/// A state key's path.
pub fn path_of(state_key: &[u8]) -> B32 {
    keccak256_parts(&[tag_path(), state_key])
}

/// `LEAF(path, v)` from the value's hash.
pub fn leaf_hash(path: &B32, value_hash: &B32) -> B32 {
    keccak256_parts(&[tag_leaf(), path, value_hash])
}

/// `NODE(l, r)`.
pub fn node_hash(l: &B32, r: &B32) -> B32 {
    keccak256_parts(&[tag_node(), l, r])
}

/// Bit `i` of a path, from the most significant.
pub fn bit(path: &B32, i: usize) -> bool {
    path[i / 8] & (0x80 >> (i % 8)) != 0
}

/// Which tree a root names (P31 §5.5's `root` field).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RootClass {
    /// Every family outside group 0x0C.
    App = 1,
    /// Group 0x0C: the block roster, keys, authorizations, checkpoints and
    /// RANDAO mixes.
    Registration = 2,
}

impl RootClass {
    pub fn tag_name(self) -> &'static str {
        match self {
            RootClass::App => "6529.AppStateRoot.v1",
            RootClass::Registration => "6529.RegistrationRoot.v1",
        }
    }

    pub fn from_u8(v: u8) -> Option<RootClass> {
        match v {
            1 => Some(RootClass::App),
            2 => Some(RootClass::Registration),
            _ => None,
        }
    }

    /// `H(rootClass, uint64 n, bytes32 top)`.
    pub fn root(self, n: u64, top: &B32) -> B32 {
        Abi::tagged(self.tag_name()).uint(n.into()).bytes32(top).hash()
    }
}

/// A leaf: its path and value hash, and, unless it is a witness leaf nobody
/// reads, its state key and value.
#[derive(Debug, PartialEq, Eq)]
pub struct Leaf {
    pub(crate) path: B32,
    pub(crate) value_hash: B32,
    pub(crate) entry: Option<(Vec<u8>, Vec<u8>)>,
}

impl Leaf {
    pub fn path(&self) -> &B32 {
        &self.path
    }

    pub fn value_hash(&self) -> &B32 {
        &self.value_hash
    }

    /// The key and value; `None` on a witness leaf nobody reads.
    pub fn entry(&self) -> Option<&(Vec<u8>, Vec<u8>)> {
        self.entry.as_ref()
    }
}

/// A branch with its hash, computed when it is built.
#[derive(Debug, PartialEq, Eq)]
pub struct Branch {
    pub(crate) left: Node,
    pub(crate) right: Node,
    pub(crate) hash: B32,
}

impl Branch {
    pub fn left(&self) -> &Node {
        &self.left
    }

    pub fn right(&self) -> &Node {
        &self.right
    }
}

/// A witness's subtree of two or more keys, known only by its two
/// children's hashes. Carrying both (not just the hash) shows it is a
/// branch: a single leaf's hash can't pass for one, so deleting next to a
/// hidden subtree can't keep a branch that the full tree would collapse.
#[derive(Debug, PartialEq, Eq)]
pub struct Hidden {
    pub(crate) left: B32,
    pub(crate) right: B32,
    pub(crate) hash: B32,
}

impl Hidden {
    pub(crate) fn new(left: B32, right: B32) -> Hidden {
        Hidden { left, right, hash: node_hash(&left, &right) }
    }
}

/// A subtree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Node {
    Empty,
    Leaf(Arc<Leaf>),
    Branch(Arc<Branch>),
    /// A witness's subtree outside every path it serves.
    Hidden(Arc<Hidden>),
}

impl Node {
    pub fn hash(&self) -> B32 {
        match self {
            Node::Empty => ZERO32,
            Node::Leaf(l) => leaf_hash(&l.path, &l.value_hash),
            Node::Branch(b) => b.hash,
            Node::Hidden(h) => h.hash,
        }
    }

    pub(crate) fn branch(left: Node, right: Node) -> Node {
        let hash = node_hash(&left.hash(), &right.hash());
        Node::Branch(Arc::new(Branch { left, right, hash }))
    }

    fn leaf(path: B32, key: Vec<u8>, value: Vec<u8>) -> Node {
        let value_hash = keccak256(&value);
        Node::Leaf(Arc::new(Leaf { path, value_hash, entry: Some((key, value)) }))
    }
}

/// Why a tree operation could not run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TreeError {
    /// A witness doesn't hold the part of the tree this key needs.
    NotInWitness(B32),
    /// A witness leaf on this path carries no value.
    NoValue(B32),
    /// A key or value outside the bounds a proof can carry.
    Bounds,
    /// The key count would leave its range: a witness whose count doesn't
    /// match its leaves.
    Count,
}

impl core::fmt::Display for TreeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            TreeError::NotInWitness(p) => write!(f, "path {} is outside the witness", chain_tx::hash::hex(p)),
            TreeError::NoValue(p) => write!(f, "the witness has no value for path {}", chain_tx::hash::hex(p)),
            TreeError::Bounds => f.write_str("state key or value outside its bounds"),
            TreeError::Count => f.write_str("state tree key count out of range"),
        }
    }
}

impl std::error::Error for TreeError {}

/// What sits where a path ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Terminal {
    /// The key is present: its leaf.
    Member(Arc<Leaf>),
    /// The key is absent: the subtree at this depth is empty.
    Empty,
    /// The key is absent: another key's leaf holds this depth alone.
    OtherLeaf(Arc<Leaf>),
}

/// A sparse Merkle tree: its top node and its number of keys.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tree {
    top: Node,
    n: u64,
}

impl Default for Tree {
    fn default() -> Tree {
        Tree { top: Node::Empty, n: 0 }
    }
}

impl Tree {
    pub fn new() -> Tree {
        Tree::default()
    }

    /// A tree from its parts (a decoded witness, which the caller checks
    /// against its root).
    pub(crate) fn from_parts(top: Node, n: u64) -> Tree {
        Tree { top, n }
    }

    /// The number of keys.
    pub fn len(&self) -> u64 {
        self.n
    }

    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// The top node's hash: `top` in the root.
    pub fn top_hash(&self) -> B32 {
        self.top.hash()
    }

    pub fn top(&self) -> &Node {
        &self.top
    }

    /// Whether `other` is this very tree, sharing its top node, not just
    /// one with the same root: a witness and the full state it was made
    /// from have equal roots but different nodes.
    pub fn same_as(&self, other: &Tree) -> bool {
        self.n == other.n
            && match (&self.top, &other.top) {
                (Node::Empty, Node::Empty) => true,
                (Node::Leaf(a), Node::Leaf(b)) => Arc::ptr_eq(a, b),
                (Node::Branch(a), Node::Branch(b)) => Arc::ptr_eq(a, b),
                (Node::Hidden(a), Node::Hidden(b)) => Arc::ptr_eq(a, b),
                _ => false,
            }
    }

    /// `H(rootClass, n, top)`.
    pub fn root(&self, class: RootClass) -> B32 {
        class.root(self.n, &self.top_hash())
    }

    /// Where the path ends, the depth there, and the sibling hashes on the
    /// way, root first.
    pub fn walk(&self, path: &B32) -> Result<(Terminal, usize, Vec<B32>), TreeError> {
        let mut node = &self.top;
        let mut siblings = Vec::new();
        let mut depth = 0;
        loop {
            match node {
                Node::Empty => return Ok((Terminal::Empty, depth, siblings)),
                Node::Leaf(l) if l.path == *path => return Ok((Terminal::Member(l.clone()), depth, siblings)),
                Node::Leaf(l) => return Ok((Terminal::OtherLeaf(l.clone()), depth, siblings)),
                Node::Hidden(_) => return Err(TreeError::NotInWitness(*path)),
                Node::Branch(b) => {
                    let (next, sib) = if bit(path, depth) { (&b.right, &b.left) } else { (&b.left, &b.right) };
                    siblings.push(sib.hash());
                    node = next;
                    depth += 1;
                }
            }
        }
    }

    /// The leaf of a path, if the key is present. Unlike `walk`, it keeps
    /// no siblings and hashes nothing.
    pub fn leaf(&self, path: &B32) -> Result<Option<Arc<Leaf>>, TreeError> {
        let mut node = &self.top;
        let mut depth = 0;
        loop {
            match node {
                Node::Empty => return Ok(None),
                Node::Leaf(l) => return Ok((l.path == *path).then(|| l.clone())),
                Node::Hidden(_) => return Err(TreeError::NotInWitness(*path)),
                Node::Branch(b) => {
                    node = if bit(path, depth) { &b.right } else { &b.left };
                    depth += 1;
                }
            }
        }
    }

    /// Sets a key's value. Returns whether the key is new. The key and
    /// value must meet the bounds a proof can carry (`state::check_bounds`).
    /// The tree takes any bytes as a value; that a value carries its key's
    /// family, as a proof needs (§4.6 rule 5), is `State`'s rule.
    pub fn insert(&mut self, key: &[u8], value: Vec<u8>) -> Result<bool, TreeError> {
        if crate::state::check_bounds(key, Some(&value)).is_err() {
            return Err(TreeError::Bounds);
        }
        let path = path_of(key);
        let (top, added) = insert(&self.top, path, key, value, 0)?;
        let n = if added { self.n.checked_add(1).ok_or(TreeError::Count)? } else { self.n };
        self.top = top;
        self.n = n;
        Ok(added)
    }

    /// Deletes a key. Returns whether it was present.
    pub fn remove(&mut self, key: &[u8]) -> Result<bool, TreeError> {
        if crate::state::check_bounds(key, None).is_err() {
            return Err(TreeError::Bounds);
        }
        let path = path_of(key);
        match remove(&self.top, &path, 0)? {
            Some(top) => {
                // A witness's count is checked against its root, but a forged
                // one of zero next to a leaf must fail, not wrap.
                let n = self.n.checked_sub(1).ok_or(TreeError::Count)?;
                self.top = top;
                self.n = n;
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// The pruned copy a witness carries for these paths: every node on
    /// their way down, every leaf it passes (a deletion may move one up),
    /// and every other subtree as its two children's hashes. Only the
    /// leaves of the given paths keep their key and value.
    pub fn prune(&self, paths: &BTreeSet<B32>) -> Tree {
        let wanted: Vec<B32> = paths.iter().copied().collect();
        Tree { top: prune(&self.top, &wanted, 0), n: self.n }
    }

    /// Every leaf, in path order.
    pub fn leaves(&self) -> Vec<Arc<Leaf>> {
        let mut out = Vec::new();
        collect(&self.top, &mut out);
        out
    }
}

fn collect(node: &Node, out: &mut Vec<Arc<Leaf>>) {
    match node {
        Node::Leaf(l) => out.push(l.clone()),
        Node::Branch(b) => {
            collect(&b.left, out);
            collect(&b.right, out);
        }
        Node::Empty | Node::Hidden(_) => {}
    }
}

fn insert(node: &Node, path: B32, key: &[u8], value: Vec<u8>, depth: usize) -> Result<(Node, bool), TreeError> {
    match node {
        Node::Empty => Ok((Node::leaf(path, key.to_vec(), value), true)),
        Node::Leaf(l) if l.path == path => Ok((Node::leaf(path, key.to_vec(), value), false)),
        Node::Leaf(l) => {
            // Two keys share this prefix: branch until their paths part.
            let old = Node::Leaf(l.clone());
            let new = Node::leaf(path, key.to_vec(), value);
            Ok((split(old, &l.path, new, &path, depth), true))
        }
        Node::Hidden(_) => Err(TreeError::NotInWitness(path)),
        Node::Branch(b) => {
            if bit(&path, depth) {
                let (r, added) = insert(&b.right, path, key, value, depth + 1)?;
                Ok((Node::branch(b.left.clone(), r), added))
            } else {
                let (l, added) = insert(&b.left, path, key, value, depth + 1)?;
                Ok((Node::branch(l, b.right.clone()), added))
            }
        }
    }
}

/// Two leaves at `depth` under one prefix: branches down to the first bit
/// where their paths differ. The paths are distinct, so that bit exists.
fn split(a: Node, pa: &B32, b: Node, pb: &B32, depth: usize) -> Node {
    let (ba, bb) = (bit(pa, depth), bit(pb, depth));
    if ba == bb {
        let below = split(a, pa, b, pb, depth + 1);
        if ba {
            Node::branch(Node::Empty, below)
        } else {
            Node::branch(below, Node::Empty)
        }
    } else if ba {
        Node::branch(b, a)
    } else {
        Node::branch(a, b)
    }
}

/// The subtree without the key, or `None` when the key is absent.
fn remove(node: &Node, path: &B32, depth: usize) -> Result<Option<Node>, TreeError> {
    match node {
        Node::Empty => Ok(None),
        Node::Leaf(l) if l.path == *path => Ok(Some(Node::Empty)),
        Node::Leaf(_) => Ok(None),
        Node::Hidden(_) => Err(TreeError::NotInWitness(*path)),
        Node::Branch(b) => {
            let right = bit(path, depth);
            let child = if right { &b.right } else { &b.left };
            let Some(new_child) = remove(child, path, depth + 1)? else { return Ok(None) };
            let (l, r) = if right { (b.left.clone(), new_child) } else { (new_child, b.right.clone()) };
            // A subtree left with one key is that key's leaf. A hidden
            // subtree holds two or more keys, so it stays a branch.
            Ok(Some(match (&l, &r) {
                (Node::Leaf(_), Node::Empty) => l,
                (Node::Empty, Node::Leaf(_)) => r,
                (Node::Empty, Node::Empty) => Node::Empty,
                _ => Node::branch(l, r),
            }))
        }
    }
}

fn prune(node: &Node, wanted: &[B32], depth: usize) -> Node {
    match node {
        Node::Empty => Node::Empty,
        Node::Hidden(h) => Node::Hidden(h.clone()),
        Node::Leaf(l) => {
            if wanted.contains(&l.path) || l.entry.is_none() {
                Node::Leaf(l.clone())
            } else {
                Node::Leaf(Arc::new(Leaf { path: l.path, value_hash: l.value_hash, entry: None }))
            }
        }
        Node::Branch(b) => {
            if wanted.is_empty() {
                return Node::Hidden(Arc::new(Hidden { left: b.left.hash(), right: b.right.hash(), hash: b.hash }));
            }
            let (right, left): (Vec<B32>, Vec<B32>) = wanted.iter().partition(|p| bit(p, depth));
            Node::branch(prune(&b.left, &left, depth + 1), prune(&b.right, &right, depth + 1))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(i: u32) -> Vec<u8> {
        let mut k = vec![0x09, 0x01];
        k.extend_from_slice(&i.to_be_bytes());
        k
    }

    /// The root computed from scratch, by P31's recursive definition.
    fn reference_top(entries: &[(B32, B32)], depth: usize) -> B32 {
        match entries.len() {
            0 => ZERO32,
            1 => leaf_hash(&entries[0].0, &entries[0].1),
            _ => {
                let (r, l): (Vec<_>, Vec<_>) = entries.iter().partition(|(p, _)| bit(p, depth));
                node_hash(&reference_top(&l, depth + 1), &reference_top(&r, depth + 1))
            }
        }
    }

    #[test]
    fn empty_and_one() {
        let mut t = Tree::new();
        assert_eq!(t.top_hash(), ZERO32);
        assert_eq!(t.root(RootClass::App), RootClass::App.root(0, &ZERO32));
        t.insert(&key(1), b"v".to_vec()).unwrap();
        assert_eq!(t.top_hash(), leaf_hash(&path_of(&key(1)), &keccak256(b"v")));
        assert!(t.remove(&key(1)).unwrap());
        assert_eq!(t, Tree::new());
        assert!(!t.remove(&key(1)).unwrap());
    }

    #[test]
    fn matches_the_definition_in_any_order() {
        let mut entries: Vec<(B32, B32)> = Vec::new();
        let mut t = Tree::new();
        for i in 0..200u32 {
            let v = i.to_le_bytes().to_vec();
            t.insert(&key(i), v.clone()).unwrap();
            entries.push((path_of(&key(i)), keccak256(&v)));
        }
        assert_eq!(t.len(), 200);
        assert_eq!(t.top_hash(), reference_top(&entries, 0));
        // Reverse order, the same tree.
        let mut u = Tree::new();
        for i in (0..200u32).rev() {
            u.insert(&key(i), i.to_le_bytes().to_vec()).unwrap();
        }
        assert_eq!(u.top_hash(), t.top_hash());
        // Remove every odd key: as if they were never written.
        for i in (1..200u32).step_by(2) {
            assert!(t.remove(&key(i)).unwrap());
        }
        let even: Vec<_> = entries.iter().step_by(2).copied().collect();
        assert_eq!(t.top_hash(), reference_top(&even, 0));
        let mut fresh = Tree::new();
        for i in (0..200u32).step_by(2) {
            fresh.insert(&key(i), i.to_le_bytes().to_vec()).unwrap();
        }
        assert_eq!(t, fresh, "deletion leaves the shape of the key set");
    }

    #[test]
    fn overwrite_keeps_the_count() {
        let mut t = Tree::new();
        assert!(t.insert(&key(7), vec![1]).unwrap());
        assert!(!t.insert(&key(7), vec![2]).unwrap());
        assert_eq!(t.len(), 1);
        assert_eq!(t.leaf(&path_of(&key(7))).unwrap().unwrap().entry.as_ref().unwrap().1, vec![2]);
    }

    #[test]
    fn copies_are_independent() {
        let mut a = Tree::new();
        for i in 0..20 {
            a.insert(&key(i), vec![i as u8]).unwrap();
        }
        let before = a.clone();
        let mut b = a.clone();
        b.insert(&key(99), vec![9]).unwrap();
        b.remove(&key(3)).unwrap();
        assert_eq!(a, before);
        assert_ne!(a.top_hash(), b.top_hash());
    }

    #[test]
    fn a_witness_runs_like_the_tree() {
        let mut full = Tree::new();
        for i in 0..300u32 {
            full.insert(&key(i), vec![i as u8; 3]).unwrap();
        }
        // Touch: read 5, overwrite 6, delete 7, insert 1000.
        let touched: BTreeSet<B32> = [5u32, 6, 7, 1000].iter().map(|&i| path_of(&key(i))).collect();
        let mut w = full.prune(&touched);
        assert_eq!(w.top_hash(), full.top_hash());
        assert_eq!(w.len(), full.len());
        assert!(w.leaf(&path_of(&key(5))).unwrap().is_some());
        w.insert(&key(6), vec![66]).unwrap();
        w.remove(&key(7)).unwrap();
        w.insert(&key(1000), vec![1]).unwrap();
        full.insert(&key(6), vec![66]).unwrap();
        full.remove(&key(7)).unwrap();
        full.insert(&key(1000), vec![1]).unwrap();
        assert_eq!(w.top_hash(), full.top_hash());
        assert_eq!(w.len(), full.len());
        // A key outside the witness is refused, never guessed.
        let outside = (0..300u32).find(|&i| w.walk(&path_of(&key(i))).is_err()).unwrap();
        assert_eq!(w.insert(&key(outside), vec![0]), Err(TreeError::NotInWitness(path_of(&key(outside)))));
    }
}
