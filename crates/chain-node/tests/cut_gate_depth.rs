//! How a node's reads off the head grow while nothing finalizes: a
//! measurement for the operators, not a gate (`#[ignore]`).
//!
//! The chain: the gate's four nodes on real BLS keys. Nodes 0 and 1 hold
//! 224 keys between them (14 accounts of 16) and vote; nodes 2 and 3 hold
//! 28 one-key accounts with 69% of the weight and don't vote, so no target
//! ever reaches 2/3 of the weight (8.4: once they leave X after a day,
//! the floor of half of W - F still needs more than a third, and the
//! voters hold 31%). Every node proposes, but no one in about 30% of
//! slots, by a hash of the slot, as on the live chain. Each block then
//! carries about 28 keys' votes, a slot's committee.
//!
//! At each depth of DEPTHS (default 2000), when node 0 holds that many
//! unfinalized blocks, it measures on a copy of node 0's store
//! (`MemStore::fork`, what a stop leaves):
//! - the restart's replay: `Engine::open`, every unfinalized block run
//!   again with its signatures checked, its time, the bytes it holds after
//!   and its peak above the store;
//! - a rebuild of the latest epoch's checkpoint state, as the vote shell's
//!   target check makes once an epoch for each new target;
//! - fork choice's weights for that checkpoint (`Engine::weights`), as it
//!   asks them for each newly justified checkpoint;
//! - a held block's bytes by part (SPLIT): each part's heap, counted as
//!   a deep copy of it is made, and the state trees' nodes its writes
//!   make, counted as 200 held blocks' writes, each value changed, are
//!   made again over the head's state;
//! - with TRUSTING set, the replay again on another copy with a BLS that
//!   takes every signature as checked ([`Trusting`]): what the signature
//!   work costs of a replay.
//!
//! Bytes are what the allocator handed out, counted here; a process's
//! working set is somewhat more.
//!
//!   DEPTHS=2000,5000,10000 cargo test --release -p chain-node --test cut_gate_depth -- --ignored --nocapture

mod cut_gate_common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::Instant;

use chain_exec::consensus::{Bls, Counted};
use chain_node::bls::KeysBls;
use chain_node::driver::duties::{Duties, Duty, Shared};
use chain_node::driver::inbox::Peer;
use chain_node::driver::ports::Cx;
use chain_node::engine::{Engine, NodeBls};
use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::Store;
use chain_tx::consensus::ChainCheckpoint;
use chain_tx::hash::{keccak256, B32};
use chain_tx::schedule::Schedule;
use cut_gate_common::{real_genesis_of, Eng, Launch, Net, NoDays, RealWallets};

/// The heap bytes each of `parts` holds, together: what deep copies of
/// them allocate, their own places in the copies' list not counted.
fn heap_of<T>(parts: impl Iterator<Item = T>, n: usize) -> usize {
    let mut copies = Vec::with_capacity(n);
    let at = HELD.load(Relaxed);
    copies.extend(parts);
    let bytes = HELD.load(Relaxed).saturating_sub(at);
    drop(copies);
    bytes
}

/// A held block's bytes by part, at `depth`, of the `held` bytes the
/// replay left.
fn split(eng: &Eng, depth: usize, held: usize) {
    let tree = eng.tree();
    let n = tree.len().max(1);
    let diffs = heap_of(tree.blocks().map(|h| h.applied.prepared.diff().clone()), n);
    let votes = heap_of(tree.blocks().map(|h| h.applied.votes.clone()), n);
    let record = heap_of(
        tree.blocks().map(|h| (h.record.clone(), h.header.clone(), h.applied.beside.clone(), h.proven.clone())),
        n,
    );
    let results = heap_of(
        tree.blocks().map(|h| {
            let a = &h.applied;
            (
                a.results.clone(),
                a.field13.clone(),
                a.slot.clone(),
                a.fixes.clone(),
                a.system.clone(),
                a.renewals.clone(),
                a.faults.clone(),
                a.marks.clone(),
                a.credits.clone(),
                a.tdh.clone(),
            )
        }),
        n,
    );
    let structs: usize = tree.blocks().map(|h| std::mem::size_of_val(h) + std::mem::size_of_val(&*h.applied)).sum();
    // The state trees' nodes: 200 held blocks' writes, each value changed
    // so every write is new, prepared again over the head's state, as each
    // block's were over its parent's. Deletes are left out.
    let head = tree.head_state();
    let mut deletes = 0;
    let sample: Vec<std::collections::BTreeMap<Vec<u8>, Option<Vec<u8>>>> = tree
        .blocks()
        .take(200)
        .map(|h| {
            let d = h.applied.prepared.diff();
            deletes += d.values().filter(|v| v.is_none()).count();
            d.iter()
                .filter_map(|(k, v)| {
                    v.as_ref().map(|v| {
                        let mut v = v.clone();
                        v.push(0x5a);
                        (k.clone(), Some(v))
                    })
                })
                .collect()
        })
        .collect();
    let (m, written) = (sample.len().max(1), sample.iter().map(|d| d.len()).sum::<usize>());
    let mut made = Vec::with_capacity(m);
    let at = HELD.load(Relaxed);
    for d in sample {
        made.push(head.prepare(d).expect("the writes prepare over the head's state"));
    }
    // The writes were made before: only the nodes preparing them adds.
    let nodes = HELD.load(Relaxed).saturating_sub(at);
    drop(made);
    let writes_per_block = tree.blocks().map(|h| h.applied.prepared.diff().len()).sum::<usize>() as f64 / n as f64;
    let trees = nodes as f64 / m as f64;
    let kb = |b: f64| b / 1024.0;
    let per = |b: usize| b as f64 / n as f64;
    let placed = trees + per(diffs) + per(votes) + per(record) + per(results) + per(structs);
    println!(
        "SPLIT {depth}: a held block's {:.1} KB: state-tree nodes {:.1} KB ({:.0} writes a block; {:.0} B a write, from \
         {m} blocks' {written} writes made again, {deletes} deletes left out), its writes {:.1}, votes {:.1}, record, \
         header and lists {:.1}, other results {:.1}, the structs {:.1}; not placed {:.1}",
        kb(per(held)),
        kb(trees),
        writes_per_block,
        nodes as f64 / written.max(1) as f64,
        kb(per(diffs)),
        kb(per(votes)),
        kb(per(record)),
        kb(per(results)),
        kb(per(structs)),
        kb(per(held) - placed),
    );
}

/// The allocator, counting the bytes held now and their peak.
struct Counting;

static HELD: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

fn grew(by: usize) {
    let now = HELD.fetch_add(by, Relaxed) + by;
    PEAK.fetch_max(now, Relaxed);
}

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        let p = System.alloc_zeroed(l);
        if !p.is_null() {
            grew(l.size());
        }
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        HELD.fetch_sub(l.size(), Relaxed);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
        let q = System.realloc(p, l, new);
        if !q.is_null() {
            if new >= l.size() {
                grew(new - l.size());
            } else {
                HELD.fetch_sub(l.size() - new, Relaxed);
            }
        }
        q
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

const SLOTS_PER_EPOCH: u64 = 8;

/// The pass step of the long run: the nodes all follow from the start.
const STEP_MS: u64 = 500;

fn mb(bytes: usize) -> f64 {
    bytes as f64 / 1_048_576.0
}

/// The wallets: nodes 0 and 1 seven accounts of 16 keys each, 1,600 TDH an
/// account (100 a key); nodes 2 and 3 fourteen one-key accounts of 1,760.
fn wallets() -> RealWallets {
    let voting = vec![(16, 1_600); 7];
    let silent = vec![(1, 1_760); 14];
    vec![voting.clone(), voting, silent.clone(), silent]
}

/// No block in about 30% of slots.
fn empty(slot: u64) -> bool {
    keccak256(&slot.to_be_bytes())[0] < 77
}

/// A proposer that sits out the slots [`empty`] names.
struct Gaps {
    inner: Box<dyn Duty<Eng>>,
    sched: Schedule,
}

impl Duty<Eng> for Gaps {
    fn due(&self, now_ms: u64) -> bool {
        self.inner.due(now_ms)
    }

    fn run(&mut self, cx: &mut Cx<'_, Eng>, shared: &mut Shared) {
        if self.sched.slot_at_ms(cx.now.ms).is_some_and(empty) {
            return;
        }
        self.inner.run(cx, shared);
    }
}

/// A BLS that takes every key and signature as good, with no work: a
/// replay on it costs what a replay costs without its signature checks.
/// A measurement's only, never a node's.
struct Trusting;

impl Bls for Trusting {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        true
    }
    fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        Counted::Verifies
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        Some([0xc0; 48])
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Verifies
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

impl NodeBls for Trusting {}

/// The checkpoint of the head's epoch on the head's chain: the block at
/// or before the epoch's first slot.
fn checkpoint(eng: &Eng) -> ChainCheckpoint {
    let tree = eng.tree();
    let mut r = tree.head();
    let slot = tree.get(&r).map_or(0, |h| h.record.slot);
    let first = slot / SLOTS_PER_EPOCH * SLOTS_PER_EPOCH;
    while let Some(h) = tree.get(&r) {
        if h.record.slot <= first {
            break;
        }
        r = h.record.parent;
    }
    ChainCheckpoint { epoch: slot / SLOTS_PER_EPOCH, root: r }
}

#[test]
#[ignore]
fn the_cost_of_reads_off_the_head_by_depth() {
    let depths: Vec<usize> = std::env::var("DEPTHS")
        .unwrap_or_else(|_| "2000".into())
        .split(',')
        .map(|d| d.trim().parse().expect("DEPTHS: numbers"))
        .collect();
    let launch = Launch { nid: [0xd5; 32], ..Launch::at_day_start(60_001) };
    let wallets = wallets();
    let genesis = real_genesis_of(&launch, &wallets);
    let sched = genesis.schedule.clone();
    let wrap = |i: usize, d: &mut Duties<Eng>| {
        if i >= 2 {
            d.voter = None;
        }
        if let Some(inner) = d.proposer.take() {
            d.proposer = Some(Box::new(Gaps { inner, sched: genesis.schedule.clone() }));
        }
    };
    let mut net = Net::real_of(launch.clone(), &wallets, &[], &wrap);
    let epoch_ms = net.clock.slot_start(SLOTS_PER_EPOCH) - net.clock.slot_start(0);
    let started = Instant::now();
    let mut said = 0;
    for depth in depths {
        loop {
            let held = net.nodes[0].core.chain().tree().len();
            if held >= depth {
                break;
            }
            if held >= said + 500 {
                said = held / 500 * 500;
                let s = net.snapshot(0);
                println!(
                    "at {held} blocks: slot {}, justified {:?}, finalized {:?}, {:.0} s, {:.0} MB held in all",
                    net.slot(),
                    s.justified.map(|c| c.epoch),
                    s.finalized.map(|c| c.epoch),
                    started.elapsed().as_secs_f64(),
                    mb(HELD.load(Relaxed))
                );
            }
            net.run_to_by(net.now() + epoch_ms, STEP_MS);
        }
        let live = net.nodes[0].core.chain();
        let tree = live.tree();
        let (held, base) = (tree.len(), tree.base().slot);
        let head_slot = tree.get(&tree.head()).map_or(0, |h| h.record.slot);
        let cp = checkpoint(live);
        let s = net.snapshot(0);
        println!(
            "DEPTH {depth}: node 0 holds {held} unfinalized blocks, head {} at slot {head_slot} ({:.0}% of \
             slots filled), finalized block at slot {base}, justified {:?}; built in {:.0} s",
            tree.head()[..8].iter().map(|x| format!("{x:02x}")).collect::<String>(),
            100.0 * held as f64 / head_slot.max(1) as f64,
            s.justified.map(|c| c.epoch),
            started.elapsed().as_secs_f64(),
        );
        // A rebuild on the running engine, its head at the tip.
        let t = Instant::now();
        let state = tree.rebuild(&cp.root).expect("the checkpoint's state");
        let rebuild = t.elapsed();
        drop(state);
        // The restart's replay, on a copy of the store.
        let store = live.store().fork();
        let blocks = store.valid_above(base).len();
        let before = HELD.load(Relaxed);
        PEAK.store(before, Relaxed);
        let t = Instant::now();
        let (mut eng, opened) =
            Engine::open(store, &genesis.anchor, sched.clone(), Arc::new(KeysBls::new()), Arc::new(NoDays), Peer::Own)
                .expect("the restart");
        let replay = t.elapsed();
        let (after, peak) = (HELD.load(Relaxed), PEAK.load(Relaxed));
        let (replayed, built) = (eng.tree().len(), eng.tree().rebuilds());
        assert!(opened.left.is_empty(), "the replay left nothing: {:?}", opened.left.len());
        drop(opened);
        let opened_bytes = after.saturating_sub(before);
        // The engine's bytes by part: each held block's diff (keys and
        // values), and the rest, mostly the state trees' nodes each block's
        // post-state made, which its prepared diff keeps alive.
        let diffs: usize = eng
            .tree()
            .blocks()
            .map(|h| {
                h.applied.prepared.diff().iter().map(|(k, v)| k.len() + v.as_ref().map_or(0, Vec::len)).sum::<usize>()
            })
            .sum();
        let n = eng.tree().len().max(1) as f64;
        println!(
            "PARTS {depth}: the held blocks' diffs {:.1} MB ({:.1} KB a block), the rest {:.1} MB ({:.1} KB a block)",
            mb(diffs),
            diffs as f64 / 1024.0 / n,
            mb(opened_bytes.saturating_sub(diffs)),
            opened_bytes.saturating_sub(diffs) as f64 / 1024.0 / n
        );
        split(&eng, depth, opened_bytes);
        let t = Instant::now();
        let w = eng.weights(&cp).expect("the weights").expect("the tree holds the checkpoint");
        let weights = t.elapsed();
        println!(
            "REPLAY {depth}: {blocks} blocks stored above the finalized one, {replayed} held again in {:.2} s \
             ({:.2} ms a block, {built} states built); the engine then holds {:.1} MB ({:.1} KB a block), peak {:.1} MB above the \
             store",
            replay.as_secs_f64(),
            replay.as_secs_f64() * 1e3 / replayed.max(1) as f64,
            mb(opened_bytes),
            opened_bytes as f64 / 1024.0 / replayed.max(1) as f64,
            mb(peak.saturating_sub(before)),
        );
        println!(
            "REBUILD {depth}: the epoch {} checkpoint's state in {:.1} ms on the running engine; its weights \
             ({} keys) in {:.1} ms on the reopened one",
            cp.epoch,
            rebuild.as_secs_f64() * 1e3,
            w.slices.len(),
            weights.as_secs_f64() * 1e3,
        );
        drop(eng);
        if std::env::var_os("TRUSTING").is_some() {
            let store = live.store().fork();
            let t = Instant::now();
            let (eng, _) =
                Engine::open(store, &genesis.anchor, sched.clone(), Arc::new(Trusting), Arc::new(NoDays), Peer::Own)
                    .expect("the restart, trusting");
            let trusting = t.elapsed();
            println!(
                "TRUSTING {depth}: the replay with no signature checked in {:.2} s ({:.2} ms a block), {:.0}% of the replay's time",
                trusting.as_secs_f64(),
                trusting.as_secs_f64() * 1e3 / eng.tree().len().max(1) as f64,
                100.0 * trusting.as_secs_f64() / replay.as_secs_f64().max(1e-9)
            );
        }
        println!("HELD {depth}: {:.0} MB in the whole test process (four nodes and the mesh)", mb(HELD.load(Relaxed)));
    }
}
