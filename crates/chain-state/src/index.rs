//! The key index: every key a state holds, in key order, for prefix
//! iteration (P31 §5.4). It is a persistent B+ tree whose nodes states
//! share. A fork copies the root pointer. A write copies the nodes on its
//! path that another state also holds (`Arc::make_mut`) and changes the
//! others in place, so each state's index is always one tree, never a
//! stack of deltas over another's.
//!
//! A leaf holds up to the node capacity in keys, and an inner node up to
//! the capacity in children with one separator between each two. Every node
//! but the root is at least half full, and every leaf is at the same depth,
//! so a path is O(log n) nodes. Keys are `Arc<[u8]>`: a copied node copies
//! its keys' pointers, never their bytes, and a separator shares the bytes
//! of the key it was taken from.

use std::fmt;
use std::ops::Bound;
use std::sync::Arc;

type Key = Arc<[u8]>;

/// The default node capacity: the most keys in a leaf, and children in an
/// inner node.
pub(crate) const NODE_CAPACITY: usize = 32;

#[derive(Clone)]
enum Node {
    /// Keys, ascending.
    Leaf(Vec<Key>),
    /// `kids[i]` holds the keys from `seps[i - 1]` (inclusive) to `seps[i]`
    /// (exclusive), so `seps` has one fewer entry than `kids`.
    Inner { seps: Vec<Key>, kids: Vec<Arc<Node>> },
}

impl Node {
    fn size(&self) -> usize {
        match self {
            Node::Leaf(keys) => keys.len(),
            Node::Inner { kids, .. } => kids.len(),
        }
    }
}

/// The child of an inner node that holds or would hold `k`.
fn child(seps: &[Key], k: &[u8]) -> usize {
    seps.partition_point(|s| **s <= *k)
}

/// The fewest keys or children a node but the root holds.
fn min_size(cap: usize) -> usize {
    cap.div_ceil(2)
}

/// A state's key index. `Clone` is the fork: it shares every node.
#[derive(Clone)]
pub(crate) struct Index {
    root: Arc<Node>,
    len: usize,
    cap: usize,
}

impl Default for Index {
    fn default() -> Index {
        Index::with_capacity(NODE_CAPACITY)
    }
}

impl Index {
    /// An empty index whose nodes hold up to `cap` keys or children (at
    /// least 3).
    pub(crate) fn with_capacity(cap: usize) -> Index {
        assert!(cap >= 3, "a node capacity of at least 3");
        Index { root: Arc::new(Node::Leaf(Vec::new())), len: 0, cap }
    }

    pub(crate) fn capacity(&self) -> usize {
        self.cap
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    /// A fork: O(1), every node shared.
    pub(crate) fn fork(&self) -> Index {
        self.clone()
    }

    /// A whole copy, O(keys): every node and every key's bytes copied, in
    /// the same shape, so the copy reads as its source does and shares
    /// nothing with it.
    pub(crate) fn copy_full(&self) -> Index {
        fn deep(n: &Node) -> Node {
            let copy = |k: &Key| -> Key { Arc::from(&**k) };
            match n {
                Node::Leaf(keys) => Node::Leaf(keys.iter().map(copy).collect()),
                Node::Inner { seps, kids } => Node::Inner {
                    seps: seps.iter().map(copy).collect(),
                    kids: kids.iter().map(|c| Arc::new(deep(c))).collect(),
                },
            }
        }
        Index { root: Arc::new(deep(&self.root)), len: self.len, cap: self.cap }
    }

    /// The root node's address, for tests: a fork shares it until one of
    /// them writes.
    pub(crate) fn root_id(&self) -> usize {
        Arc::as_ptr(&self.root) as usize
    }

    /// The number of levels, a lone leaf being one.
    pub(crate) fn depth(&self) -> usize {
        let mut n = &*self.root;
        let mut depth = 1;
        while let Node::Inner { kids, .. } = n {
            n = &kids[0];
            depth += 1;
        }
        depth
    }

    pub(crate) fn contains(&self, k: &[u8]) -> bool {
        let mut n = &*self.root;
        loop {
            match n {
                Node::Leaf(keys) => return keys.binary_search_by(|x| (**x).cmp(k)).is_ok(),
                Node::Inner { seps, kids } => n = &kids[child(seps, k)],
            }
        }
    }

    /// Adds a key; false if it was there already, when nothing is copied.
    pub(crate) fn insert(&mut self, k: &[u8]) -> bool {
        if self.contains(k) {
            return false;
        }
        if let Some((sep, right)) = insert_in(Arc::make_mut(&mut self.root), Arc::from(k), self.cap) {
            let left = std::mem::replace(&mut self.root, Arc::new(Node::Leaf(Vec::new())));
            self.root = Arc::new(Node::Inner { seps: vec![sep], kids: vec![left, right] });
        }
        self.len += 1;
        true
    }

    /// Takes a key out; false if it wasn't there, when nothing is copied.
    pub(crate) fn remove(&mut self, k: &[u8]) -> bool {
        if !self.contains(k) {
            return false;
        }
        remove_in(Arc::make_mut(&mut self.root), k, self.cap);
        // An inner root left with one child gives way to it.
        while let Node::Inner { kids, .. } = &*self.root {
            if kids.len() > 1 {
                break;
            }
            let only = Arc::clone(&kids[0]);
            self.root = only;
        }
        self.len -= 1;
        true
    }

    /// The keys from `lower` on, ascending.
    pub(crate) fn range<'a>(&'a self, lower: Bound<&[u8]>) -> Iter<'a> {
        let mut stack = Vec::new();
        let mut n = &*self.root;
        loop {
            match n {
                Node::Inner { seps, kids } => {
                    let i = match lower {
                        Bound::Unbounded => 0,
                        Bound::Included(k) | Bound::Excluded(k) => child(seps, k),
                    };
                    stack.push((&kids[..], i + 1));
                    n = &kids[i];
                }
                Node::Leaf(keys) => {
                    let pos = match lower {
                        Bound::Unbounded => 0,
                        Bound::Included(k) => keys.partition_point(|x| **x < *k),
                        Bound::Excluded(k) => keys.partition_point(|x| **x <= *k),
                    };
                    return Iter { stack, leaf: keys, pos };
                }
            }
        }
    }

    pub(crate) fn iter(&self) -> Iter<'_> {
        self.range(Bound::Unbounded)
    }

    /// How many keys start with `prefix`. They lie next to each other in
    /// key order, so a leaf whose last key starts with it is counted whole
    /// from where they begin, without reading its other keys: about one key
    /// read a leaf.
    pub(crate) fn count_prefix(&self, prefix: &[u8]) -> usize {
        let mut it = self.range(Bound::Included(prefix));
        let mut count = 0;
        loop {
            let rest = &it.leaf[it.pos..];
            match rest.last() {
                None => {}
                Some(last) if last.starts_with(prefix) => count += rest.len(),
                Some(_) => return count + rest.partition_point(|k| k.starts_with(prefix)),
            }
            if !it.next_leaf() {
                return count;
            }
        }
    }

    /// The heap bytes the index asks for, for tests: each node with the
    /// `Arc` counts before it, its vectors' capacity, and each key's bytes
    /// once (a separator mostly shares a leaf key's). What it shares with
    /// another state is counted too. The allocator's own overhead is not.
    pub(crate) fn heap_bytes(&self) -> usize {
        use std::collections::HashMap;
        use std::mem::size_of;
        let arc = |len: usize| (2 * size_of::<usize>() + len).next_multiple_of(size_of::<usize>());
        let mut total = 0;
        let mut seps: HashMap<*const u8, usize> = HashMap::new();
        // Parents before children, so a separator is seen before the leaf
        // key it may share.
        let mut stack = vec![&self.root];
        while let Some(n) = stack.pop() {
            total += arc(size_of::<Node>());
            match &**n {
                Node::Leaf(keys) => {
                    total += keys.capacity() * size_of::<Key>();
                    for k in keys {
                        total += arc(k.len());
                        seps.remove(&k.as_ptr());
                    }
                }
                Node::Inner { seps: s, kids } => {
                    total += s.capacity() * size_of::<Key>() + kids.capacity() * size_of::<Arc<Node>>();
                    for k in s {
                        seps.insert(k.as_ptr(), k.len());
                    }
                    stack.extend(kids);
                }
            }
        }
        total + seps.values().map(|&len| arc(len)).sum::<usize>()
    }

    /// The tree's invariants, for tests: every leaf at one depth; every
    /// node but the root at least half full, and none over the capacity,
    /// in entries or in the slots its vectors hold;
    /// an inner root with two children or more; keys ascending, each
    /// within its separators; and the count.
    pub(crate) fn check(&self) -> Result<(), String> {
        struct Walk {
            cap: usize,
            leaf_depth: Option<usize>,
            count: usize,
        }
        impl Walk {
            fn node(&mut self, n: &Node, lo: Option<&[u8]>, hi: Option<&[u8]>, depth: usize) -> Result<(), String> {
                let root = depth == 1;
                let (min, size) = (min_size(self.cap), n.size());
                if size > self.cap {
                    return Err(format!("a node of {size} at depth {depth}, over the capacity {}", self.cap));
                }
                let (slots, most) = match n {
                    Node::Leaf(keys) => (keys.capacity(), self.cap + 1),
                    Node::Inner { seps, kids } => (kids.capacity().max(seps.capacity() + 1), self.cap + 1),
                };
                if slots > most {
                    return Err(format!("a node of {slots} slots at depth {depth}, over {most}"));
                }
                let within = |k: &[u8]| lo.is_none_or(|lo| lo <= k) && hi.is_none_or(|hi| k < hi);
                match n {
                    Node::Leaf(keys) => {
                        if !root && size < min {
                            return Err(format!("a leaf of {size} at depth {depth}, under {min}"));
                        }
                        if keys.windows(2).any(|w| w[0] >= w[1]) {
                            return Err(format!("a leaf's keys out of order at depth {depth}"));
                        }
                        if !keys.iter().all(|k| within(k)) {
                            return Err(format!("a leaf's key outside its separators at depth {depth}"));
                        }
                        if *self.leaf_depth.get_or_insert(depth) != depth {
                            return Err(format!("leaves at depths {} and {depth}", self.leaf_depth.unwrap()));
                        }
                        self.count += size;
                    }
                    Node::Inner { seps, kids } => {
                        if kids.len() != seps.len() + 1 {
                            return Err(format!(
                                "{} children and {} separators at depth {depth}",
                                kids.len(),
                                seps.len()
                            ));
                        }
                        if size < if root { 2 } else { min } {
                            return Err(format!("an inner node of {size} at depth {depth}"));
                        }
                        if seps.windows(2).any(|w| w[0] >= w[1]) || !seps.iter().all(|s| within(s)) {
                            return Err(format!("separators out of order at depth {depth}"));
                        }
                        for (i, kid) in kids.iter().enumerate() {
                            let lo = if i == 0 { lo } else { Some(&*seps[i - 1]) };
                            let hi = if i == seps.len() { hi } else { Some(&*seps[i]) };
                            self.node(kid, lo, hi, depth + 1)?;
                        }
                    }
                }
                Ok(())
            }
        }
        let mut w = Walk { cap: self.cap, leaf_depth: None, count: 0 };
        w.node(&self.root, None, None, 1)?;
        if w.count != self.len {
            return Err(format!("{} keys counted, {} recorded", w.count, self.len));
        }
        Ok(())
    }
}

/// Room for one more entry, growing a full vector straight to `most`
/// rather than doubling it: a node copied for a write has no spare room,
/// and doubling would leave it up to twice the slots of a node made by a
/// split. A merge reserves exactly what it adds, for the same reason.
fn room<T>(v: &mut Vec<T>, most: usize) {
    if v.len() == v.capacity() {
        v.reserve_exact(most.max(v.len() + 1) - v.len());
    }
}

/// Inserts a key the subtree doesn't hold. When the node overflows it
/// splits, and the separator and the new right half go up.
fn insert_in(node: &mut Node, k: Key, cap: usize) -> Option<(Key, Arc<Node>)> {
    match node {
        Node::Leaf(keys) => {
            let i = keys.partition_point(|x| **x < *k);
            room(keys, cap + 1);
            keys.insert(i, k);
            if keys.len() <= cap {
                return None;
            }
            let mut right = Vec::with_capacity(cap + 1);
            right.extend(keys.drain(keys.len() / 2..));
            Some((Arc::clone(&right[0]), Arc::new(Node::Leaf(right))))
        }
        Node::Inner { seps, kids } => {
            let i = child(seps, &k);
            let (sep, right) = insert_in(Arc::make_mut(&mut kids[i]), k, cap)?;
            room(seps, cap);
            room(kids, cap + 1);
            seps.insert(i, sep);
            kids.insert(i + 1, right);
            if kids.len() <= cap {
                return None;
            }
            let at = kids.len() / 2;
            let mut right_kids = Vec::with_capacity(cap + 1);
            right_kids.extend(kids.drain(at..));
            let mut right_seps = Vec::with_capacity(cap);
            right_seps.extend(seps.drain(at..));
            let up = seps.pop().expect("a separator before the split");
            Some((up, Arc::new(Node::Inner { seps: right_seps, kids: right_kids })))
        }
    }
}

/// Takes out a key the subtree holds. A child left under half full borrows
/// from a sibling or merges with one.
fn remove_in(node: &mut Node, k: &[u8], cap: usize) {
    match node {
        Node::Leaf(keys) => {
            let i = keys.partition_point(|x| **x < *k);
            keys.remove(i);
        }
        Node::Inner { seps, kids } => {
            let i = child(seps, k);
            remove_in(Arc::make_mut(&mut kids[i]), k, cap);
            if kids[i].size() < min_size(cap) {
                rebalance(seps, kids, i, cap);
            }
        }
    }
}

/// Refills `kids[i]`, under half full: a key or child from a sibling that
/// has one to spare, or else a merge with a sibling. A sibling it changes
/// is copied first if another state shares it.
fn rebalance(seps: &mut Vec<Key>, kids: &mut Vec<Arc<Node>>, i: usize, cap: usize) {
    let min = min_size(cap);
    if i > 0 && kids[i - 1].size() > min {
        let (before, rest) = kids.split_at_mut(i);
        match (Arc::make_mut(&mut before[i - 1]), Arc::make_mut(&mut rest[0])) {
            (Node::Leaf(left), Node::Leaf(this)) => {
                let moved = left.pop().expect("a key to spare");
                seps[i - 1] = Arc::clone(&moved);
                room(this, cap + 1);
                this.insert(0, moved);
            }
            (Node::Inner { seps: ls, kids: lk }, Node::Inner { seps: ts, kids: tk }) => {
                room(tk, cap + 1);
                room(ts, cap);
                tk.insert(0, lk.pop().expect("a child to spare"));
                let up = ls.pop().expect("a separator to spare");
                ts.insert(0, std::mem::replace(&mut seps[i - 1], up));
            }
            _ => unreachable!("siblings are at one depth"),
        }
    } else if i + 1 < kids.len() && kids[i + 1].size() > min {
        let (upto, after) = kids.split_at_mut(i + 1);
        match (Arc::make_mut(&mut upto[i]), Arc::make_mut(&mut after[0])) {
            (Node::Leaf(this), Node::Leaf(right)) => {
                room(this, cap + 1);
                this.push(right.remove(0));
                seps[i] = Arc::clone(&right[0]);
            }
            (Node::Inner { seps: ts, kids: tk }, Node::Inner { seps: rs, kids: rk }) => {
                room(tk, cap + 1);
                room(ts, cap);
                tk.push(rk.remove(0));
                ts.push(std::mem::replace(&mut seps[i], rs.remove(0)));
            }
            _ => unreachable!("siblings are at one depth"),
        }
    } else {
        // Merge kids[at] and kids[at + 1], the separator between them going
        // down into an inner node.
        let at = if i > 0 { i - 1 } else { i };
        let right = kids.remove(at + 1);
        let sep = seps.remove(at);
        let right = Arc::try_unwrap(right).unwrap_or_else(|shared| (*shared).clone());
        match (Arc::make_mut(&mut kids[at]), right) {
            (Node::Leaf(left), Node::Leaf(right)) => {
                left.reserve_exact(right.len());
                left.extend(right);
            }
            (Node::Inner { seps: ls, kids: lk }, Node::Inner { seps: rs, kids: rk }) => {
                ls.reserve_exact(1 + rs.len());
                lk.reserve_exact(rk.len());
                ls.push(sep);
                ls.extend(rs);
                lk.extend(rk);
            }
            _ => unreachable!("siblings are at one depth"),
        }
    }
}

/// The keys of an index in order, from a lower bound.
pub(crate) struct Iter<'a> {
    /// The inner nodes above the current leaf: their children, and the
    /// next child to visit.
    stack: Vec<(&'a [Arc<Node>], usize)>,
    leaf: &'a [Key],
    pos: usize,
}

impl<'a> Iter<'a> {
    /// Moves to the start of the next leaf: up to the nearest node with a
    /// child left, then down that child's first path. False at the end.
    fn next_leaf(&mut self) -> bool {
        let mut n = loop {
            let Some(top) = self.stack.last_mut() else {
                self.leaf = &[];
                self.pos = 0;
                return false;
            };
            let kids: &'a [Arc<Node>] = top.0;
            if top.1 < kids.len() {
                top.1 += 1;
                break &*kids[top.1 - 1];
            }
            self.stack.pop();
        };
        loop {
            match n {
                Node::Leaf(keys) => {
                    self.leaf = keys;
                    self.pos = 0;
                    return true;
                }
                Node::Inner { kids, .. } => {
                    self.stack.push((kids, 1));
                    n = &kids[0];
                }
            }
        }
    }
}

impl<'a> Iterator for Iter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            if let Some(k) = self.leaf.get(self.pos) {
                self.pos += 1;
                return Some(&**k);
            }
            if !self.next_leaf() {
                return None;
            }
        }
    }
}

/// Two indexes are equal when they hold the same keys, whatever their
/// shapes.
impl PartialEq for Index {
    fn eq(&self, other: &Index) -> bool {
        self.len == other.len && (Arc::ptr_eq(&self.root, &other.root) || self.iter().eq(other.iter()))
    }
}

impl Eq for Index {}

impl fmt::Debug for Index {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    /// A key of the tests: sixteen bytes, ascending with `i`, so a run of
    /// `i` is a run of keys next to each other in key order.
    fn key(i: u16) -> Vec<u8> {
        let mut k = vec![0x09, 0x01];
        k.extend_from_slice(&i.to_be_bytes());
        k.extend_from_slice(&[7; 12]);
        k
    }

    /// An index against its model: contents and order, membership, a range
    /// from a key and after it, and the invariants.
    fn check(x: &Index, m: &BTreeSet<Vec<u8>>, probe: u16) {
        x.check().unwrap();
        assert_eq!(x.len(), m.len());
        assert!(x.iter().eq(m.iter().map(|k| &k[..])), "contents and order");
        let k = key(probe);
        assert_eq!(x.contains(&k), m.contains(&k));
        let from: Vec<&[u8]> = x.range(Bound::Included(&k)).take(20).collect();
        let want: Vec<&[u8]> = m.range(k.clone()..).take(20).map(|k| &k[..]).collect();
        assert_eq!(from, want, "a range from a key");
        let after: Vec<&[u8]> = x.range(Bound::Excluded(&k)).take(20).collect();
        let want: Vec<&[u8]> =
            m.range::<Vec<u8>, _>((Bound::Excluded(k.clone()), Bound::Unbounded)).take(20).map(|k| &k[..]).collect();
        assert_eq!(after, want, "a range after a key");
        for len in [0, 1, 2, 3, 4] {
            let prefix = &k[..len];
            let want = m.iter().filter(|x| x.starts_with(prefix)).count();
            assert_eq!(x.count_prefix(prefix), want, "a count under {len} bytes");
        }
    }

    #[derive(Clone, Debug)]
    enum Op {
        /// Inserts `len` keys from `start`.
        Insert(usize, u16, u16),
        /// Removes `len` keys from `start`: a stretch of the key order.
        Remove(usize, u16, u16),
        /// Single inserts and removes, interleaved.
        Mixed(usize, Vec<(u16, bool)>),
        Fork(usize),
        Drop(usize),
    }

    const SPACE: u16 = 3000;

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            2 => (any::<usize>(), 0..SPACE, 1u16..300).prop_map(|(i, s, n)| Op::Insert(i, s, n)),
            4 => (any::<usize>(), 0..SPACE, 1u16..600).prop_map(|(i, s, n)| Op::Remove(i, s, n)),
            3 => (any::<usize>(), proptest::collection::vec((0..SPACE, any::<bool>()), 1..80))
                .prop_map(|(i, w)| Op::Mixed(i, w)),
            2 => any::<usize>().prop_map(Op::Fork),
            1 => any::<usize>().prop_map(Op::Drop),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// Random runs of inserts and removes, weighted to removes, over one
        /// to six live indexes, with forks taken and indexes dropped at
        /// random points, at a node capacity of 3 to 6 so the trees are
        /// deep and rebalance often. Each index is checked against its own
        /// BTreeSet after every step, and its invariants with it.
        #[test]
        fn forks_against_their_own_sets(
            cap in 3usize..7,
            start in 0u16..SPACE,
            ops in proptest::collection::vec(op(), 1..40),
            probe in any::<u16>(),
        ) {
            let mut first = Index::with_capacity(cap);
            let mut model = BTreeSet::new();
            for i in 0..start {
                first.insert(&key(i));
                model.insert(key(i));
            }
            let mut xs = vec![first];
            let mut ms = vec![model];
            for (step, o) in ops.into_iter().enumerate() {
                let n = xs.len();
                match o {
                    Op::Insert(i, s, len) => {
                        for j in s..s.saturating_add(len).min(SPACE) {
                            assert_eq!(xs[i % n].insert(&key(j)), ms[i % n].insert(key(j)));
                        }
                    }
                    Op::Remove(i, s, len) => {
                        for j in s..s.saturating_add(len).min(SPACE) {
                            assert_eq!(xs[i % n].remove(&key(j)), ms[i % n].remove(&key(j)));
                        }
                    }
                    Op::Mixed(i, w) => {
                        for (j, add) in w {
                            let (x, m) = (&mut xs[i % n], &mut ms[i % n]);
                            if add {
                                assert_eq!(x.insert(&key(j)), m.insert(key(j)));
                            } else {
                                assert_eq!(x.remove(&key(j)), m.remove(&key(j)));
                            }
                        }
                    }
                    Op::Fork(i) if n < 6 => {
                        xs.push(xs[i % n].fork());
                        ms.push(ms[i % n].clone());
                    }
                    Op::Drop(i) if n > 1 => {
                        xs.remove(i % n);
                        ms.remove(i % n);
                    }
                    Op::Fork(_) | Op::Drop(_) => {}
                }
                for (x, m) in xs.iter().zip(&ms) {
                    check(x, m, probe.wrapping_add(step as u16 * 97) % SPACE);
                }
            }
        }
    }

    /// The nodes an index holds alone: those no other index shares.
    fn alone(x: &Index) -> usize {
        fn walk(n: &Arc<Node>) -> usize {
            if Arc::strong_count(n) > 1 {
                return 0;
            }
            1 + match &**n {
                Node::Leaf(_) => 0,
                Node::Inner { kids, .. } => kids.iter().map(walk).sum(),
            }
        }
        walk(&x.root)
    }

    /// A fork shares every node. A write on either copies only its own
    /// path, depth nodes, plus the nodes a split or rebalance makes or
    /// touches; a write that changes nothing copies nothing; and each
    /// reads as its own set.
    #[test]
    fn a_write_copies_only_its_path() {
        let mut a = Index::with_capacity(4);
        for i in 0..2000 {
            a.insert(&key(i * 2));
        }
        let depth = a.depth();
        assert!(depth >= 5, "depth {depth}");
        let b = a.fork();
        assert_eq!(a.root_id(), b.root_id());
        assert!(!a.insert(&key(10)), "there already");
        assert!(!a.remove(&key(11)), "not there");
        assert_eq!(a.root_id(), b.root_id(), "a write that changes nothing copies nothing");
        assert!(a.insert(&key(11)));
        assert!(alone(&a) <= 2 * depth + 1, "{} nodes copied at depth {depth}", alone(&a));
        let mut c = b.fork();
        assert!(c.remove(&key(500)));
        assert!(alone(&c) <= 3 * depth, "{} nodes copied at depth {depth}", alone(&c));
        assert!(a.contains(&key(11)) && !b.contains(&key(11)) && !c.contains(&key(11)));
        assert!(a.contains(&key(500)) && b.contains(&key(500)) && !c.contains(&key(500)));
        for x in [&a, &b, &c] {
            x.check().unwrap();
        }
        drop(b);
        assert!(c.insert(&key(501)));
        c.check().unwrap();
    }

    /// The whole copy has the source's shape and its own nodes and keys.
    #[test]
    fn a_whole_copy_shares_nothing() {
        let mut a = Index::with_capacity(5);
        for i in (0..3000).rev() {
            a.insert(&key(i));
        }
        let c = a.copy_full();
        assert_eq!(c, a);
        assert_eq!((c.depth(), c.len()), (a.depth(), a.len()));
        assert_eq!(alone(&c), alone(&a));
        c.check().unwrap();
    }
}
