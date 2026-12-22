//! The key index's memory against the `BTreeSet` it replaced, counted by
//! a global allocator in this test binary: the bytes it asks for, which
//! leave out the allocator's own overhead, and the number of allocations,
//! which that overhead goes with. At 4 and 16 million keys it gives the
//! index's bytes a key, the set's for the same keys, and the whole state's
//! heap, and fits each to a line to reach 64 million; and the index's bytes
//! when built with a fork held, as a node's finalized state always has one.
//! A debug build stops at once with a line saying so. Run in release:
//!
//! `cargo test -p chain-state --release --locked --test index_memory -- --ignored --nocapture`

use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use chain_state::keys;
use chain_state::state::Diff;
use chain_state::State;
use chain_tx::hash::keccak256;

struct Counting;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCS: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = LIVE.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(l) };
        if !p.is_null() {
            grew(l.size());
            ALLOCS.fetch_add(1, Relaxed);
        }
        p
    }

    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        unsafe { System.dealloc(p, l) };
        LIVE.fetch_sub(l.size(), Relaxed);
        ALLOCS.fetch_sub(1, Relaxed);
    }

    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = unsafe { System.realloc(p, l, new) };
        if !q.is_null() {
            if new >= l.size() {
                grew(new - l.size());
            } else {
                LIVE.fetch_sub(l.size() - new, Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

fn key(i: u32) -> Vec<u8> {
    keys::balance(keys::HolderKind::Principal, &keccak256(&i.to_be_bytes()), &[7; 32])
}

/// Live bytes and allocations now.
fn now() -> (usize, usize) {
    (LIVE.load(Relaxed), ALLOCS.load(Relaxed))
}

/// The figures at `n` keys, a key at a time: the index's bytes as it
/// counts them; a whole copy's (which copies the index and shares the
/// trees) as the allocator saw them and as the copy counts them, and its
/// allocations; the set's bytes and allocations for the same keys; and the
/// state's live heap once built and its peak while being built in blocks
/// of 2^20 keys (those two in bytes, not a key at a time).
fn measure(n: u32) -> [f64; 8] {
    let start = now();
    PEAK.store(start.0, Relaxed);
    let mut s = State::new();
    let block = 1u32 << 20;
    for b in 0..n / block {
        let d: Diff = (b * block..(b + 1) * block).map(|i| (key(i), Some(vec![0x09, 0x01, 0, 1, 1]))).collect();
        let p = s.prepare(d).unwrap();
        s.commit(p).unwrap();
    }
    let built = now();
    let peak = PEAK.load(Relaxed) - start.0;
    let index = s.index_heap_bytes();
    let c = s.copy_full();
    let copied = now();
    let counted = c.index_heap_bytes();
    drop(c);
    let before = now();
    let set: BTreeSet<Vec<u8>> = (0..n).map(key).collect();
    let with_set = now();
    drop(set);
    let n = n as f64;
    [
        index as f64 / n,
        (copied.0 - built.0) as f64 / n,
        counted as f64 / n,
        (copied.1 - built.1) as f64 / n,
        (with_set.0 - before.0) as f64 / n,
        (with_set.1 - before.1) as f64 / n,
        (built.0 - start.0) as f64,
        peak as f64,
    ]
}

/// The index's bytes a key when a fork is held through the build, as a
/// node's finalized state always has a live head fork: a fresh fork before
/// each block of 2^16 keys, so the block's first write to a node copies it,
/// and the index ends up made of copied nodes.
fn forked(n: u32) -> f64 {
    let mut s = State::new();
    let block = 1u32 << 16;
    for b in 0..n / block {
        let held = s.fork();
        let d: Diff = (b * block..(b + 1) * block).map(|i| (key(i), Some(vec![0x09, 0x01, 0, 1, 1]))).collect();
        let p = s.prepare(d).unwrap();
        s.commit(p).unwrap();
        drop(held);
    }
    s.index_heap_bytes() as f64 / n as f64
}

#[test]
#[ignore = "memory figures, in release: cargo test -p chain-state --release --locked --test index_memory -- --ignored --nocapture"]
fn the_index_against_the_set() {
    if cfg!(debug_assertions) {
        println!(
            "index_memory: these figures need a release build (about 20 minutes); \
             a debug build would take far longer, so it stops here. Run it with --release."
        );
        return;
    }
    let sizes = [4u32 << 20, 16u32 << 20];
    let at: Vec<[f64; 8]> = sizes.iter().map(|&n| measure(n)).collect();
    let held: Vec<f64> = sizes.iter().map(|&n| forked(n)).collect();
    let gib = (1u64 << 30) as f64;
    for (n, f) in sizes.iter().zip(&at) {
        println!(
            "{}M keys: index {:.1} B a key; a whole copy of it {:.1} B a key to the allocator, {:.1} counted, \
             in {:.3} allocations a key; set {:.1} B a key in {:.3}; index/set {:.3}; \
             state {:.2} GiB live, {:.2} GiB peak while built",
            n >> 20,
            f[0],
            f[1],
            f[2],
            f[3],
            f[4],
            f[5],
            f[0] / f[4],
            f[6] / gib,
            f[7] / gib
        );
    }
    for (n, h) in sizes.iter().zip(&held) {
        println!("{}M keys, built with a fork held: index {:.1} B a key", n >> 20, h);
    }
    // Each figure as a line through the two sizes, at 64 million keys.
    let (n0, n1, n2) = (sizes[0] as f64, sizes[1] as f64, (64u64 << 20) as f64);
    let line = |y0: f64, y1: f64| y0 + (y1 - y0) / (n1 - n0) * (n2 - n0);
    let (index, set) = (line(at[0][0] * n0, at[1][0] * n1), line(at[0][4] * n0, at[1][4] * n1));
    println!(
        "64M keys, on the line: index {:.2} GiB ({:.1} B a key), set {:.2} GiB ({:.1} B a key), index/set {:.3}; \
         state {:.2} GiB live, {:.2} GiB peak while built",
        index / gib,
        index / n2,
        set / gib,
        set / n2,
        index / set,
        line(at[0][6], at[1][6]) / gib,
        line(at[0][7], at[1][7]) / gib
    );
    let with_fork = line(held[0] * n0, held[1] * n1);
    println!(
        "64M keys, on the line, built with a fork held: index {:.2} GiB ({:.1} B a key), {:.3} of the set",
        with_fork / gib,
        with_fork / n2,
        with_fork / set
    );
}
