//! Test only the priority indexes. The initial heap is the complete
//! sequence 1..=size, ordered by both deadline and admission sequence.
//! Generate its rows on demand, retaining only the keys the index writes.
//! Count logical operations before checking every changed position.
//! These counts do not set a fee, work price or scheduling entitlement.
use super::*;
use chain_state::{state::StateView, Entries, StateError};
use std::{cell::Cell, collections::BTreeMap};

const START: u64 = 1_000_000;
const UNITS: u64 = 9_000;
const FULL: u32 = u32::MAX;

fn identity(i: u32) -> B32 {
    let mut digest = ZERO32;
    digest[28..].copy_from_slice(&i.to_be_bytes());
    digest
}

fn suffix(key: &[u8]) -> u32 {
    u32::from_be_bytes(key[key.len() - 4..].try_into().unwrap())
}

fn original(i: u32) -> Ready {
    Ready { digest: identity(i), due: START + u64::from(i), seq: u64::from(i), work: UNITS }
}

// Project only the branches visited by a close followed by a release.
// The genuine action already occupies position 1. Behind it, left
// descendants precede right descendants, with ties in admission order.
// Popping a root therefore sinks the last entry all 31 levels. The first
// hold takes the final free timer slot and rises through all 31 parents.
impl Heap {
    pub(in super::super) fn project_branches(self, s: &mut dyn StateWrite, later: u64, work: u64) {
        let actions = matches!(self, Heap::Decisions);
        assert_eq!(self.count(s).unwrap().0, u32::from(actions));
        let size = if actions { FULL } else { FULL - 1 };
        self.save(s, size, size.into()).unwrap();
        let mut positions = std::collections::BTreeSet::from([1, FULL - 1, FULL]);
        for level in 1..=31 {
            let first = 1u32 << level;
            positions.extend([first, first + 1, FULL >> level]);
            if level < 31 {
                positions.insert((FULL >> level) - 1);
            }
        }
        for i in positions {
            if (i == 1 && actions) || i > size {
                continue;
            }
            let right_subtree = i > 1 && (i >> (i.ilog2() - 1)) == 3;
            let due = later + u64::from(right_subtree);
            self.store(s, i, Ready { due, work, ..original(i) }).unwrap();
        }
    }

    // A renewed timer stays in the final slot. Its old priority could
    // stop one level before the new leaf when the root is removed.
    pub(in super::super) fn renew_last_timer(s: &mut dyn StateWrite, until: u64, work: u64) {
        let id = identity(FULL / 2);
        assert_eq!(locate(s, &id).unwrap().0, FULL);
        reset(s, &id, Some((until, work))).unwrap();
        assert_eq!(locate(s, &id).unwrap().0, FULL);
    }

    pub(in super::super) fn assert_descent(self, s: &dyn StateWrite) {
        assert_eq!(self.count(s).unwrap().0, FULL - 1);
        let (leaf, moved, root) = match self {
            Heap::Decisions => (1 << 31, FULL, 2),
            // The new timer displaced its parent path onto the right.
            // After removal the last surviving child is the left one.
            Heap::Timers => {
                assert_eq!(locate(s, &identity(FULL / 2)).unwrap().0, FULL - 1);
                (FULL - 1, FULL / 2, 1)
            }
        };
        assert_eq!(self.get(s, leaf).unwrap().digest, identity(moved));
        assert_eq!(self.get(s, 1).unwrap().digest, identity(root));
    }
}

struct Complete {
    heap: Heap,
    size: u32,
    reads: Cell<usize>,
    writes: usize,
    changes: BTreeMap<Vec<u8>, Option<Vec<u8>>>,
}

impl Complete {
    fn new(heap: Heap, size: u32) -> Self {
        Self { heap, size, reads: Cell::new(0), writes: 0, changes: BTreeMap::new() }
    }

    fn initial(&self, key: &[u8]) -> Option<Vec<u8>> {
        assert_eq!(key[..2], PENDING.to_be_bytes());
        let mut raw = key[..2].to_vec();
        raw.extend(1u16.to_be_bytes());
        if key == self.heap.root().as_slice() {
            raw.extend(self.size.to_be_bytes());
            raw.extend(u64::from(self.size).to_be_bytes());
        } else {
            let i = suffix(key);
            assert!(i > 0);
            if key.len() == 7 {
                assert_eq!(key, self.heap.item(i).as_slice());
                if i > self.size {
                    return None;
                }
                let row = original(i);
                raw.extend(row.digest);
                raw.extend(row.due.to_be_bytes());
                raw.extend(row.seq.to_be_bytes());
                raw.extend(row.work.to_be_bytes());
            } else {
                assert!(matches!(self.heap, Heap::Timers));
                assert_eq!(key, position(&identity(i)).as_slice());
                if i > self.size {
                    return None;
                }
                raw.extend(i.to_be_bytes());
            }
        }
        Some(raw)
    }

    fn check(&self, width: u32, reads: usize, writes: usize, size: u32, sequence: u64) {
        assert_eq!((self.reads.get(), self.writes), (reads, writes));
        assert_eq!(self.changes.len(), writes);
        let heap = self.heap;
        assert_eq!(heap.count(self).unwrap(), (size, sequence));
        let mut growth = 0;
        for (key, value) in &self.changes {
            if let Some(new) = value {
                if let Some(old) = self.initial(key) {
                    assert_eq!(new.len(), old.len());
                } else {
                    growth += key.len() + new.len() + 64;
                }
            }
            if *key == heap.root() {
                continue;
            }
            let i = suffix(key);
            if key.len() == 35 {
                let who = identity(i);
                assert_eq!(key, &position(&who));
                if value.is_some() {
                    assert_eq!(locate(self, &who).unwrap().1.digest, who);
                } else {
                    assert_eq!(self.get(key).unwrap(), None);
                }
                continue;
            }
            assert_eq!(key, &heap.item(i));
            if i > size {
                assert!(value.is_none());
                continue;
            }
            let row = heap.get(self, i).unwrap();
            if matches!(heap, Heap::Timers) {
                assert_eq!(locate(self, &row.digest).unwrap(), (i, row));
            }
            if i > 1 {
                assert!(heap.get(self, parent(i, width)).unwrap().order() <= row.order());
            }
            for j in children(i, width, size) {
                assert!(row.order() <= heap.get(self, j).unwrap().order());
            }
        }
        // Inserting one more timer adds its item and its reverse link.
        assert_eq!(growth, if size > self.size { 131 + 107 } else { 0 });
    }
}

impl StateView for Complete {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.reads.set(self.reads.get() + 1);
        Ok(self.changes.get(key).cloned().unwrap_or_else(|| self.initial(key)))
    }

    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        panic!("a heap update must never scan the index")
    }
}

impl StateWrite for Complete {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.writes += 1;
        self.changes.insert(key.to_vec(), Some(value));
        Ok(())
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.writes += 1;
        self.changes.insert(key.to_vec(), None);
        Ok(())
    }
}

#[test]
fn action_pop_descends_all_31_levels() {
    let mut s = Complete::new(ACTIONS, FULL);
    assert_eq!(pop(&mut s).unwrap(), original(1));
    s.check(2, 65, 34, FULL - 1, u64::from(FULL));
    assert_eq!(ACTIONS.front(&s).unwrap(), Some(original(2)));
    assert_eq!(ACTIONS.get(&s, 1u32 << 31).unwrap(), original(FULL));
    assert!(s.get(&ACTIONS.item(FULL)).unwrap().is_none());
}

#[test]
fn timer_insert_moves_from_last_slot_to_root() {
    let mut s = Complete::new(TIMERS, FULL - 1);
    TIMERS.push(&mut s, identity(FULL), START, UNITS).unwrap();
    s.check(2, 34, 65, FULL, u64::from(FULL));
    assert_eq!(TIMERS.front(&s).unwrap(), Some(Ready { due: START, ..original(FULL) }));
    assert_eq!(locate(&s, &identity(1)).unwrap(), (3, original(1)));
}

#[test]
fn timer_erasure_updates_all_31_reverse_links() {
    let mut s = Complete::new(TIMERS, FULL);
    reset(&mut s, &identity(1), None).unwrap();
    s.check(2, 68, 67, FULL - 1, u64::from(FULL));
    assert_eq!(locate(&s, &identity(FULL)).unwrap(), (1u32 << 31, original(FULL)));
    assert!(s.get(&position(&identity(1))).unwrap().is_none());
    assert!(s.get(&TIMERS.item(FULL)).unwrap().is_none());
}

#[test]
fn timer_replacement_moves_down_from_root_or_from_a_child() {
    let due = START + u64::from(FULL) + 1;
    let seq = u64::from(FULL) + 1;
    for (i, reads, writes) in [(1, 66, 65), (2, 65, 63)] {
        let mut s = Complete::new(TIMERS, FULL);
        reset(&mut s, &identity(i), Some((due, UNITS))).unwrap();
        s.check(2, reads, writes, FULL, seq);
        let row = Ready { due, seq, ..original(i) };
        assert_eq!(locate(&s, &identity(i)).unwrap(), (1u32 << 31, row));
    }
}

#[test]
fn timer_replacement_moves_up_instead_of_reading_children() {
    let mut s = Complete::new(TIMERS, FULL);
    let seq = u64::from(FULL) + 1;
    reset(&mut s, &identity(FULL), Some((START, UNITS))).unwrap();
    s.check(2, 35, 65, FULL, seq);
    let row = Ready { due: START, seq, ..original(FULL) };
    assert_eq!(locate(&s, &identity(FULL)).unwrap(), (1, row));
}

// Compare wider timer heaps using the very same codecs, keys and
// reverse links. This trial never chooses an arity for the scheduler.
fn parent(i: u32, width: u32) -> u32 {
    assert!(i >= 2 && width >= 2);
    u32::try_from(1 + (u64::from(i) - 2) / u64::from(width)).unwrap()
}

fn children(i: u32, width: u32, n: u32) -> impl Iterator<Item = u32> {
    assert!(i >= 1 && width >= 2);
    let first = u64::from(width) * (u64::from(i) - 1) + 2;
    let last = (first + u64::from(width) - 1).min(u64::from(n));
    (first..=last).map(|p| u32::try_from(p).unwrap())
}

fn place(s: &mut Complete, width: u32, n: u32, mut slot: u32, row: Ready) {
    let start = slot;
    while slot > 1 {
        let next = parent(slot, width);
        let above = TIMERS.get(s, next).unwrap();
        if above.order() <= row.order() {
            break;
        }
        TIMERS.store(s, slot, above).unwrap();
        slot = next;
    }
    if slot == start {
        loop {
            let mut best: Option<(u32, Ready)> = None;
            for child in children(slot, width, n) {
                let candidate = TIMERS.get(s, child).unwrap();
                if best.is_none_or(|(_, b)| candidate.order() < b.order()) {
                    best = Some((child, candidate));
                }
            }
            let Some((next, below)) = best else { break };
            if row.order() <= below.order() {
                break;
            }
            TIMERS.store(s, slot, below).unwrap();
            slot = next;
        }
    }
    TIMERS.store(s, slot, row).unwrap();
}

fn insert(s: &mut Complete, width: u32) {
    assert!(s.get(&position(&identity(FULL))).unwrap().is_none());
    let (n, seq) = TIMERS.count(s).unwrap();
    let n = n.checked_add(1).unwrap();
    assert!(s.get(&TIMERS.item(n)).unwrap().is_none());
    let seq = seq.checked_add(1).unwrap();
    let row = Ready { due: START, seq, ..original(FULL) };
    place(s, width, n, n, row);
    TIMERS.save(s, n, seq).unwrap();
}

fn change(s: &mut Complete, width: u32, i: u32, due: Option<u64>) {
    let (slot, old) = locate(s, &identity(i)).unwrap();
    let (n, seq) = TIMERS.count(s).unwrap();
    if let Some(due) = due {
        let seq = seq.checked_add(1).unwrap();
        place(s, width, n, slot, Ready { due, seq, ..old });
        TIMERS.save(s, n, seq).unwrap();
    } else {
        assert_eq!(TIMERS.get(s, slot).unwrap(), old);
        if slot < n {
            let last = TIMERS.get(s, n).unwrap();
            place(s, width, n - 1, slot, last);
        }
        remove(s, &position(&old.digest)).unwrap();
        remove(s, &TIMERS.item(n)).unwrap();
        TIMERS.save(s, n - 1, seq).unwrap();
    }
}

#[test]
fn trial_binary_matches_native_keys_bytes_and_call_counts() {
    for i in [1, 2, 3, 1 << 30, FULL] {
        for due in [None, Some(START), Some(u64::MAX)] {
            let mut native = Complete::new(TIMERS, FULL);
            let mut model = Complete::new(TIMERS, FULL);
            reset(&mut native, &identity(i), due.map(|d| (d, UNITS))).unwrap();
            change(&mut model, 2, i, due);
            assert_eq!(model.changes, native.changes);
            assert_eq!(model.reads.get(), native.reads.get());
            assert_eq!(model.writes, native.writes);
        }
    }
    let mut native = Complete::new(TIMERS, FULL - 1);
    let mut model = Complete::new(TIMERS, FULL - 1);
    TIMERS.push(&mut native, identity(FULL), START, UNITS).unwrap();
    insert(&mut model, 2);
    assert_eq!(model.changes, native.changes);
    assert_eq!(model.reads.get(), native.reads.get());
    assert_eq!(model.writes, native.writes);
}

#[test]
fn four_and_five_way_full_depth_operation_counts() {
    let max = u64::from(FULL);
    for (a, pr, pw, rr, rw, er, ew, leaf) in
        [(4, 19, 35, 68, 35, 70, 37, 1_431_655_766), (5, 17, 31, 74, 31, 76, 33, 1_525_878_907)]
    {
        let mut s = Complete::new(TIMERS, FULL - 1);
        insert(&mut s, a);
        s.check(a, pr, pw, FULL, max);
        assert_eq!(locate(&s, &identity(FULL)).unwrap().0, 1);
        let mut s = Complete::new(TIMERS, FULL);
        change(&mut s, a, 1, Some(u64::MAX));
        s.check(a, rr, rw, FULL, max + 1);
        assert_eq!(locate(&s, &identity(1)).unwrap().0, leaf);
        let mut s = Complete::new(TIMERS, FULL);
        change(&mut s, a, 1, None);
        s.check(a, er, ew, FULL - 1, max);
        assert_eq!(locate(&s, &identity(FULL)).unwrap().0, leaf);
    }
}

#[test]
fn last_parent_widens_before_clamping_near_u32_max() {
    for (a, p, tail) in [(4, 1_073_741_824, 2), (5, 858_993_459, 4)] {
        assert_eq!(parent(FULL, a), p);
        assert!(children(p + 1, a, FULL).next().is_none());
        assert!(children(FULL, a, FULL).next().is_none());
        for (slot, count) in [(p, tail), (p - 1, a)] {
            let first = FULL - tail + 1 - (p - slot) * a;
            for len in 1..=count {
                let n = first + (len - 1);
                let row: Vec<_> = children(slot, a, n).collect();
                assert_eq!(row, (first..=n).collect::<Vec<_>>());
                assert!(row.iter().all(|&j| parent(j, a) == slot));
                let mut s = Complete::new(TIMERS, n);
                change(&mut s, a, slot, Some(u64::MAX));
                s.check(a, 5 + usize::try_from(len).unwrap(), 5, n, u64::from(n) + 1);
                assert_eq!(locate(&s, &identity(slot)).unwrap().0, first);
            }
        }
    }
}

#[test]
fn arity_preserves_deadline_and_sequence_after_mixed_updates() {
    let n = 511;
    for a in [2, 4, 5] {
        let mut s = Complete::new(TIMERS, n);
        let mut seq = u64::from(n);
        let mut expected = Vec::new();
        let update = |s: &mut Complete, i, due: Option<u64>| {
            if a == 2 {
                reset(s, &identity(i), due.map(|d| (d, UNITS))).unwrap();
            } else {
                change(s, a, i, due);
            }
        };
        for j in 1..=n {
            // 97 permutes all 511 slots. Earlier and later deadlines
            // force both directions, and many ties differ only by seq.
            let i = 1 + j * 97 % n;
            if j % 7 == 0 {
                update(&mut s, i, None);
            } else {
                let due = START + u64::from(j % 13) * 80;
                seq += 1;
                update(&mut s, i, Some(due));
                expected.push((i, Ready { seq, due, ..original(i) }));
            }
        }
        expected.sort_by_key(|(_, row)| row.order());
        for (i, row) in expected {
            assert_eq!(TIMERS.front(&s).unwrap(), Some(row));
            assert_eq!(locate(&s, &identity(i)).unwrap(), (1, row));
            update(&mut s, i, None);
            assert!(s.get(&position(&identity(i))).unwrap().is_none());
        }
        assert_eq!(TIMERS.count(&s).unwrap(), (0, seq));
        assert!(TIMERS.front(&s).unwrap().is_none());
    }
}

#[test]
fn changing_arity_cannot_reinterpret_a_nonempty_binary_index() {
    let due = [1, 100, 2, 101, 102, 3, 4];
    let valid = |width| {
        (2..=7).all(|i| due[usize::try_from(parent(i, width) - 1).unwrap()] < due[usize::try_from(i - 1).unwrap()])
    };
    assert!(valid(2));
    assert!(!valid(4));
    assert!(!valid(5));
}
