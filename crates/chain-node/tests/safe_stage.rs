//! The safe stage (rc.26; owner, 22 Nov 2026: "4 minutes is material! I
//! would add it as safe"): a block is safe once it is at or below fork
//! choice's justified checkpoint's block on the head's chain
//! (`read::safe_point`), as Ethereum's "safe" tag, and final about an epoch
//! later.
//!
//! - `safe_point`'s cases: the justified checkpoint's block where the
//!   head's chain holds it above the finalized block; where the engine's
//!   head trails fork choice, the highest block of the head's chain the
//!   checkpoint's block is built on; else the finalized block;
//! - fork choice alone (CHAIN-SPEC 8.8): a heavier branch that forks below
//!   the justified checkpoint's block never takes the head, so its blocks
//!   are never safe. The one way a safe block leaves the chain is the
//!   justified checkpoint moving to another branch, which takes a
//!   conflicting checkpoint justified there (more than two thirds of the
//!   active weight, under 8.4's floor as little as just over a third of
//!   W - F, voting off the safe block); fork choice raises
//!   "justified-branch" then;
//! - on the cut gate's devnet (`cut_gate_common`: four nodes, the real
//!   engine, fork choice, duties, votes and the local API's index and read
//!   ports, on one clock), every read each node's read port publishes, pass
//!   by pass, is checked as it is made: a block called safe stays safe
//!   until it is final, a final one stays final. Every block of two epochs
//!   goes from not final to safe to final, safe no sooner than its
//!   checkpoint's epoch ends and final mostly one epoch after safe; and with
//!   a node cut off and reorged back, through its catch-up, every block any
//!   node ever reported safe stays on its chain, and none of the blocks the
//!   reorg took out was ever reported safe.
//!
//! Not here: a justified-branch move on the devnet. Over minutes, neither
//! side of a split can justify alone: X, the weight active in the last day,
//! is all four nodes', and a side needs more than two thirds of it. And no
//! honest node votes off its justified checkpoint, so a move needs keys
//! that vote against fork choice. The fork choice test makes one.
//!
//! Nor does the devnet reach a read whose engine head trails fork choice
//! off the justified block's chain: a branch's votes, in its blocks, move
//! the head onto it before its blocks justify a checkpoint, and on one
//! chain the new checkpoint's block is already below the head. Round 1's
//! fallback to the finalized block passed these two devnet tests too (a
//! probe run, 22 Nov). The walk down to the head's chain is checked by
//! `safe_point`'s cases and by the fork choice test, whose store waits
//! for the weights of a checkpoint on another branch.

mod cut_gate_common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use chain_node::read::{safe_point, ChainRead, Point};
use chain_node::sm::forkchoice::{
    step, Alert, ChainCheckpoint, ChainVote, Effect, Event, FixedClock, Head, NewBlock, Options, Roster, Store, Values,
    Vote,
};
use chain_node::store::{Known, Store as _};
use chain_tx::hash::B32;
use cut_gate_common::{Eng, Launch, Net, ReadWatch, NODES};

// ------------------------------------------------------------ safe_point

fn r(n: u64) -> B32 {
    let mut b = [0; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}

fn pt(root: u64, height: u64) -> Point {
    Point { root: r(root), slot: height + 1, height, time_ms: (height + 1) * 30_000 }
}

fn cp(epoch: u64, root: u64) -> ChainCheckpoint {
    ChainCheckpoint { epoch, root: r(root) }
}

/// The engine's blocks over finalized block 10 (height 10): the head's
/// chain 11 to 14, 14 the head; 15 and 16 on the head, which fork choice
/// holds and the engine's head doesn't take yet (a catch-up's batch); 21
/// and 22 a branch from 12; 31 a branch from the finalized block. Each is
/// (block, height, parent).
fn safe_of(justified: Option<ChainCheckpoint>) -> (Point, u64) {
    let blocks = [(11, 11, 10), (12, 12, 11), (13, 13, 12), (14, 14, 13), (15, 15, 14), (16, 16, 15)]
        .into_iter()
        .chain([(21, 13, 12), (22, 14, 21), (31, 11, 10)]);
    let held: BTreeMap<B32, (Point, B32)> = blocks.map(|(b, h, p)| (r(b), (pt(b, h), r(p)))).collect();
    let above: BTreeSet<B32> = (11..=14).map(r).collect();
    safe_point(justified, pt(10, 10), 1, &above, |x| held.get(x).copied())
}

#[test]
fn the_safe_block_is_the_justified_checkpoints_or_where_it_meets_the_heads_chain() {
    // On the head's chain above the finalized block: that block, its epoch.
    assert_eq!(safe_of(Some(cp(2, 12))), (pt(12, 12), 2));
    assert_eq!(safe_of(Some(cp(3, 14))), (pt(14, 14), 3), "the head itself");
    // The finalized block: it, with the later of the two epochs (a later
    // epoch's checkpoint on the same block, after empty slots).
    assert_eq!(safe_of(Some(cp(2, 10))), (pt(10, 10), 2));
    assert_eq!(safe_of(Some(cp(0, 10))), (pt(10, 10), 1));
    // Above the engine's head (fork choice took a checkpoint whose blocks
    // the engine's head hasn't reached): the head, every block of which the
    // checkpoint's block is built on.
    assert_eq!(safe_of(Some(cp(4, 16))), (pt(14, 14), 4));
    // On a branch (a store that moved to another branch and waits for its
    // weights, the engine still on the old head): where the two part, never
    // a block the head's chain doesn't hold.
    assert_eq!(safe_of(Some(cp(3, 22))), (pt(12, 12), 3));
    assert_eq!(safe_of(Some(cp(3, 31))), (pt(10, 10), 3), "parting at the finalized block");
    // Unheld, or none: the finalized block.
    assert_eq!(safe_of(Some(cp(2, 99))), (pt(10, 10), 1));
    assert_eq!(safe_of(None), (pt(10, 10), 1));
}

// ------------------------------------------------------------ fork choice

/// 8.9's traces' clock: 2 slots of 30 s an epoch.
const CLOCK: FixedClock = FixedClock {
    genesis_ms: 0,
    slot_ms: 30_000,
    slots_per_epoch: 2,
    values: Values {
        vote_deadline_ms: 17_000,
        proposer_boost_window_bps: 10_000,
        proposer_boost_pct: 40,
        restart_age_bound_ms: None,
        backup_delay_ms: 0,
        block_send_ms: 0,
    },
};

/// Keys 101 to 105 weighing 10 to 50, W 150.
fn roster() -> Roster {
    Roster {
        w: 150,
        slots_per_epoch: 2,
        slices: [(101, 10), (102, 20), (103, 30), (104, 40), (105, 50)].iter().map(|(k, s)| (r(*k), *s)).collect(),
    }
}

fn block(root: u64, slot: u64, parent: u64, justified: ChainCheckpoint) -> Event {
    Event::Block(Box::new(NewBlock {
        root: r(root),
        slot,
        parent: r(parent),
        arrival_ms: slot * 30_000 + 500,
        justified,
        ..NewBlock::default()
    }))
}

fn fc(s: Store, e: Event) -> (Store, Vec<Effect>) {
    step(s, e, &CLOCK)
}

/// The head's chain from the store's head down to the anchor, by root.
fn chain(s: &Store) -> Vec<B32> {
    let Head::Block(mut at) = s.head() else { panic!("a head: {:?}", s.head()) };
    let mut out = vec![at];
    while let Some(b) = s.block(&at).filter(|b| b.slot > 0) {
        at = b.parent;
        out.push(at);
    }
    out
}

/// The safe block as a read over `s` would give it, the engine on the
/// store's head, nothing finalized past the anchor (block 1).
fn safe_in(s: &Store) -> B32 {
    let mut above: BTreeSet<B32> = chain(s).into_iter().collect();
    above.remove(&r(1));
    safe_on(s, &above)
}

/// The safe block as a read over `s` would give it, the engine's head's
/// chain holding `above` over the anchor (block 1).
fn safe_on(s: &Store, above: &BTreeSet<B32>) -> B32 {
    let held: BTreeMap<B32, (Point, B32)> = s
        .blocks()
        .map(|(root, b)| (root, (Point { root, slot: b.slot, height: b.slot, time_ms: 0 }, b.parent)))
        .collect();
    safe_point(Some(s.justified()), held[&r(1)].0, 0, above, |x| held.get(x).copied()).0.root
}

/// Branch A, 2 (slot 1) then 3 and 5, justifies epoch 1's checkpoint,
/// block 2; branch B, 4 (slot 2) then 6, forks below it, at the anchor.
/// Every key's latest vote is for B's head: B weighs 150 to A's 0, yet the
/// head walk starts at the justified checkpoint's block, so the head stays
/// on A and no block of B is safe. A's blocks leave the chain only if B's
/// own checkpoint is justified, which takes more than two thirds of the
/// active weight (under 8.4's floor, as little as just over a third of
/// W - F) voting for a target off A: then fork choice moves `justified`,
/// with its "justified-branch" alert, and the safe block back to where A
/// and B part.
#[test]
fn a_heavier_branch_below_the_safe_block_never_takes_the_head() {
    let (s, _) = Store::new(r(1), 0, Options::default(), &CLOCK).expect("anchor");
    let (s, _) = fc(s, Event::Weights { checkpoint: cp(0, 1), roster: roster() });
    let (s, _) = fc(s, Event::Tick { time_ms: 150_500 });
    let (s, _) = fc(s, block(2, 1, 1, cp(0, 1)));
    let (s, _) = fc(s, block(4, 2, 1, cp(0, 1)));
    let (s, fx) = fc(s, block(3, 3, 2, cp(1, 2)));
    assert!(fx.contains(&Effect::Justified { from: cp(0, 1), to: cp(1, 2) }), "{fx:?}");
    let (s, _) = fc(s, Event::Weights { checkpoint: cp(1, 2), roster: roster() });
    let (s, _) = fc(s, block(5, 4, 3, cp(1, 2)));
    let (s, _) = fc(s, block(6, 4, 4, cp(0, 1)));
    assert_eq!(safe_in(&s), r(2), "the justified checkpoint's block");
    // All the weight's latest votes for B's head.
    let all: Vec<B32> = (101..=105).map(r).collect();
    let on_b = Vote { vote: ChainVote { slot: 4, head: r(6), target: cp(2, 6), ..ChainVote::default() }, keys: all };
    let (s, _) = fc(s, Event::Vote(on_b));
    let w = s.weights(&CLOCK).expect("weights");
    assert_eq!((w[&r(6)], w[&r(5)]), (150, 0), "B is the heavier branch");
    assert_eq!(chain(&s), vec![r(5), r(3), r(2), r(1)], "the head stays on A");
    assert_eq!(safe_in(&s), r(2));
    for b in [4, 6] {
        assert!(!chain(&s).contains(&r(b)), "block {b} of B is off the head's chain, so never safe");
    }
    // The way it can go: B's checkpoint justified in a later epoch. Fork
    // choice moves `justified` across, says so, and waits for its weights;
    // until then the engine stays on A's head and the read calls safe the
    // block where A and B part, never a block of B.
    let (s, _) = fc(s, Event::Tick { time_ms: 210_500 });
    let (s, fx) = fc(s, block(7, 6, 6, cp(2, 6)));
    assert!(fx.contains(&Effect::Alert(Alert::JustifiedBranch { from: cp(1, 2), to: cp(2, 6) })), "{fx:?}");
    assert_eq!(s.head(), Head::NoWeights(cp(2, 6)));
    let on_a: BTreeSet<B32> = [2, 3, 5].map(r).into_iter().collect();
    assert_eq!(safe_on(&s, &on_a), r(1), "where A and B part, the anchor");
    let (s, _) = fc(s, Event::Weights { checkpoint: cp(2, 6), roster: roster() });
    assert_eq!(chain(&s), vec![r(7), r(6), r(4), r(1)]);
    assert_eq!(safe_in(&s), r(6));
}

// ------------------------------------------------------------ the devnet

const SLOT_MS: u64 = 30_000;
const SLOTS_PER_EPOCH: u64 = 8;
const EPOCH_MS: u64 = SLOT_MS * SLOTS_PER_EPOCH;
/// How often the checks read each node's latest read: every 10 passes.
const OBSERVE_MS: u64 = 1_000;

/// A block's stage on a node's read, as the local API's routes give it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Stage {
    /// Not on the read's chain.
    Off,
    NotFinal,
    Safe,
    Final,
}

fn read_of(net: &Net, i: usize) -> Arc<ChainRead> {
    net.nodes[i].reads.as_ref().expect("the net wires the reads").latest().expect("a read")
}

/// The block at `height` on the chain down from `from`, by node `i`'s
/// store.
fn at_height(net: &Net, i: usize, from: B32, height: u64) -> Option<B32> {
    let store = net.nodes[i].core.chain().store();
    let mut at = from;
    while let Some(Known::Valid(b)) = store.known(&at) {
        if b.height <= height {
            return (b.height == height).then_some(at);
        }
        at = b.parent;
    }
    None
}

/// Every block on the chain down from `head`, by node `i`'s store, with
/// its slot.
fn chain_of(net: &Net, i: usize, head: B32) -> BTreeMap<B32, u64> {
    let store = net.nodes[i].core.chain().store();
    let (mut at, mut out) = (head, BTreeMap::new());
    while let Some(Known::Valid(b)) = store.known(&at) {
        out.insert(at, b.slot);
        if b.height == 0 {
            break;
        }
        at = b.parent;
    }
    out
}

/// Block `root`'s stage on node `i`'s latest read: above the finalized
/// block, safe or not by the index's `is_safe_on`, as the transfer and
/// transaction routes ask it; at or below, final when the finalized chain
/// holds it, as the explorer's walk finds it.
fn stage(net: &Net, i: usize, root: &B32) -> Stage {
    let read = read_of(net, i);
    if read.above_final.contains(root) {
        let ix = read.index.read().unwrap();
        return if ix.is_safe_on(root, &*read) { Stage::Safe } else { Stage::NotFinal };
    }
    match net.nodes[i].core.chain().store().known(root) {
        Some(Known::Valid(b)) if at_height(net, i, read.finalized.root, b.height) == Some(*root) => Stage::Final,
        _ => Stage::Off,
    }
}

/// What a read must say beside fork choice's own state (the node's last
/// snapshot, of the same pass): the safe block is fork choice's justified
/// checkpoint's block, or one that block is built on, with that
/// checkpoint's epoch; the checkpoint's block itself wherever the head's
/// chain holds it.
fn check(net: &Net, i: usize) {
    let read = read_of(net, i);
    let (f, s) = (read.finalized, read.safe);
    let Some(j) = net.snapshot(i).justified else { return };
    if read.above_final.contains(&j.root) {
        assert_eq!((s.root, read.safe_epoch), (j.root, j.epoch), "node {i}: fork choice's justified checkpoint");
    }
    if matches!(net.nodes[i].core.chain().store().known(&j.root), Some(Known::Valid(_))) {
        assert_eq!(
            at_height(net, i, j.root, s.height),
            Some(s.root),
            "node {i}: the justified block is built on {s:?}"
        );
        let epoch = if s.root == f.root { j.epoch.max(read.finalized_epoch) } else { j.epoch };
        assert_eq!(read.safe_epoch, epoch, "node {i}");
    } else {
        assert_eq!((s.root, read.safe_epoch), (f.root, read.finalized_epoch), "node {i}: an unheld checkpoint");
    }
}

/// Steps the net to `to`, every node checked against fork choice each
/// [`OBSERVE_MS`]; the watch ([`watch`]) checks every read as it is made.
fn step_to(net: &mut Net, to: u64) {
    while net.now() < to {
        net.run_to((net.now() + OBSERVE_MS).min(to));
        for i in 0..NODES {
            check(net, i);
        }
    }
}

/// What the watch keeps of one node's reads.
#[derive(Default)]
struct Seen {
    /// The final chain by height, walked down from each read's finalized
    /// block to where an earlier read's walk reached.
    finals: BTreeMap<u64, B32>,
    /// The highest finalized block a read named.
    final_height: u64,
    /// Each block a read called safe that no read has called final yet,
    /// with its height.
    open: BTreeMap<B32, u64>,
    /// Every block a read ever called safe, the safe block itself included.
    said: BTreeSet<B32>,
    reads: u64,
}

/// Every read of every node, pass by pass, as the read port publishes it.
#[derive(Default)]
struct Watch {
    nodes: Vec<Seen>,
    /// What broke, in words; the first 20.
    faults: Vec<String>,
}

impl Watch {
    fn fault(&mut self, f: String) {
        if self.faults.len() < 20 {
            self.faults.push(f);
        }
    }

    /// Node `i`'s read `r`, its engine `e`: the safe block between the
    /// finalized block and the head, on the head's chain; finality never
    /// goes back; and every block a read called safe is still safe, by the
    /// index's `is_safe_on` as the routes ask it, or final.
    fn saw(&mut self, i: usize, e: &Eng, r: &ChainRead) {
        let (f, s, h) = (r.finalized, r.safe, r.head);
        let mut faults = Vec::new();
        if !(f.height <= s.height && s.height <= h.height) {
            faults.push(format!("node {i}: final {f:?}, safe {s:?}, head {h:?}"));
        }
        if s.root != f.root && !r.above_final.contains(&s.root) {
            faults.push(format!("node {i}: the safe block {s:?} is off the head's chain"));
        }
        let n = &mut self.nodes[i];
        n.reads += 1;
        if f.height < n.final_height {
            faults.push(format!("node {i}: the finalized height went back from {} to {}", n.final_height, f.height));
        }
        n.final_height = n.final_height.max(f.height);
        let store = e.store();
        let mut at = f.root;
        while let Some(Known::Valid(b)) = store.known(&at) {
            match n.finals.insert(b.height, at) {
                Some(was) if was == at => break,
                Some(_) => faults.push(format!("node {i}: the final block at height {} changed", b.height)),
                None => {}
            }
            if b.height == 0 {
                break;
            }
            at = b.parent;
        }
        let ix = r.index.read().unwrap();
        for (root, height) in std::mem::take(&mut n.open) {
            if height <= f.height && n.finals.get(&height) == Some(&root) {
                continue;
            }
            if ix.is_safe_on(&root, r) {
                n.open.insert(root, height);
            } else {
                faults.push(format!("node {i}: the block at height {height} was safe and now isn't: final {f:?}, safe {s:?}, head {h:?}"));
            }
        }
        for root in r.above_final.iter().filter(|x| ix.is_safe_on(x, r)) {
            n.open.insert(*root, e.tree().get(root).map_or(u64::MAX, |b| b.record.height));
            n.said.insert(*root);
        }
        n.said.insert(s.root);
        drop(ix);
        for x in faults {
            self.fault(x);
        }
    }
}

/// The watch on every read `net`'s nodes publish from now on.
fn watch(net: &Net) -> Arc<Mutex<Watch>> {
    let w = Arc::new(Mutex::new(Watch { nodes: (0..NODES).map(|_| Seen::default()).collect(), faults: Vec::new() }));
    let into = Arc::clone(&w);
    let f: ReadWatch = Arc::new(move |i: usize, e: &Eng, r: &ChainRead| into.lock().unwrap().saw(i, e, r));
    *net.mesh.read_watch.lock().unwrap() = Some(f);
    w
}

/// The watch's verdict: no fault, and every node's reads seen.
fn watched(w: &Mutex<Watch>, reads: u64) {
    let w = w.lock().unwrap();
    assert!(w.faults.is_empty(), "{:#?}", w.faults);
    for (i, n) in w.nodes.iter().enumerate() {
        assert!(n.reads >= reads, "node {i}: {} reads watched", n.reads);
    }
}

/// Every block of epochs 4 and 5 on node 0's chain goes from not final to
/// safe to final and never back. It is safe only once the clock has left
/// the epoch of its checkpoint (the first epoch whose first slot is at or
/// after it, which fork choice justifies at the next epoch's start), at
/// most an epoch later, and final an epoch after it was safe, two at most:
/// for most blocks the 4 minutes of the launch values, which the page
/// says (8.4: a checkpoint is final when the next epoch's is justified
/// too).
#[test]
fn every_block_goes_from_not_final_to_safe_to_final_an_epoch_later() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::with_reads(launch.clone(), false);
    let w = watch(&net);
    let at = |slot: u64| launch.t0_ms + slot * SLOT_MS;
    let followed = 4 * SLOTS_PER_EPOCH..6 * SLOTS_PER_EPOCH;
    // each followed block, by root: its slot and each change of its stage
    let mut seen: BTreeMap<B32, (u64, Vec<(Stage, u64)>)> = BTreeMap::new();
    while net.now() < at(9 * SLOTS_PER_EPOCH) {
        let to = net.now() + OBSERVE_MS;
        step_to(&mut net, to);
        let read = read_of(&net, 0);
        for (root, slot) in chain_of(&net, 0, read.head.root).into_iter().filter(|(_, s)| followed.contains(s)) {
            seen.entry(root).or_insert((slot, Vec::new()));
        }
        for (root, (_, changes)) in seen.iter_mut() {
            let s = stage(&net, 0, root);
            if changes.last().map(|c| c.0) != Some(s) {
                changes.push((s, net.now()));
            }
        }
    }
    assert!(seen.len() >= 14, "the two epochs' blocks: {}", seen.len());
    let mut gaps: BTreeMap<u64, usize> = BTreeMap::new();
    for (slot, changes) in seen.values() {
        let stages: Vec<Stage> = changes.iter().map(|c| c.0).collect();
        assert_eq!(stages, [Stage::NotFinal, Stage::Safe, Stage::Final], "slot {slot}: {changes:?}");
        let (safe_at, final_at) = (changes[1].1, changes[2].1);
        // Never before its checkpoint is justified; at most an epoch late,
        // where the epoch's last votes reach the chain only in the next.
        let justified_from = at((slot.div_ceil(SLOTS_PER_EPOCH) + 1) * SLOTS_PER_EPOCH);
        assert!(
            (justified_from..=justified_from + EPOCH_MS + OBSERVE_MS).contains(&safe_at),
            "slot {slot}: safe at {safe_at}, its checkpoint justified from {justified_from}"
        );
        // Final an epoch after safe, two where a justification came late.
        let gap = final_at - safe_at;
        assert!(
            (EPOCH_MS - OBSERVE_MS..=2 * EPOCH_MS + OBSERVE_MS).contains(&gap),
            "slot {slot}: final {gap} ms after safe"
        );
        *gaps.entry((gap + OBSERVE_MS) / EPOCH_MS).or_default() += 1;
        eprintln!(
            "slot {slot}: safe {} s after its slot, final {} s after safe",
            (safe_at - at(*slot)) / 1000,
            gap / 1000
        );
    }
    // The page's "final about 4 minutes later": one epoch, for most blocks.
    let most = gaps.iter().max_by_key(|(_, n)| **n).map(|(k, _)| *k);
    assert_eq!(most, Some(1), "epochs from safe to final, by blocks: {gaps:?}");
    // And on every node, read by read: nothing called safe left it short of
    // final, and nothing final went back.
    watched(&w, 10_000);
}

/// Node 3 is cut off for three epochs: it makes blocks of its own, which
/// its quarter of the weight can't justify, while the three justify and
/// finalize on. Back, it catches up, fork choice's justified checkpoint
/// running ahead of its engine's head in the catch-up's batches, and
/// reorgs onto their chain. Read by read on every node, the watch finds
/// no block called safe that a later read calls less. Every block any
/// node's read ever called safe is on that node's chain at the end, and
/// none of the blocks the reorg took off node 3's chain was ever called
/// safe, by node 3 or any other.
#[test]
fn a_block_reported_safe_is_never_reorged_out() {
    let launch = Launch::at_day_start(1);
    let mut net = Net::with_reads(launch.clone(), true);
    let w = watch(&net);
    step_to(&mut net, launch.start_ms + 5 * EPOCH_MS + 3 * SLOT_MS);
    let cut_at = net.now();
    let safe_then = read_of(&net, 3).safe;
    assert!(safe_then.height > 0, "the four justify before the cut");
    net.cut(3, true);
    step_to(&mut net, cut_at + 3 * EPOCH_MS);
    let after: Vec<(u64, usize)> = net.blocks().iter().filter(|b| b.at_ms > cut_at).map(|b| (b.slot, b.from)).collect();
    let fork: BTreeSet<B32> = net.blocks().iter().filter(|b| b.from == 3 && b.at_ms > cut_at).map(|b| b.root).collect();
    assert!(
        !fork.is_empty(),
        "node 3 made blocks of its own while cut off: published since the cut (slot, node) {after:?}; node 3 {:?}",
        net.snapshot(3).follows
    );
    let (alone, three) = (read_of(&net, 3), read_of(&net, 0));
    assert!(three.safe.height > alone.safe.height, "the three's safe block moved on past node 3's");
    let said3 = w.lock().unwrap().nodes[3].said.clone();
    assert!(fork.iter().all(|r| !said3.contains(r)), "node 3 never called its own blocks safe");
    net.cut(3, false);
    let back = net.now();
    while read_of(&net, 3).head.root != read_of(&net, 0).head.root {
        assert!(net.now() < back + 2 * EPOCH_MS, "node 3 reorged onto the others' chain within two epochs");
        let to = net.now() + OBSERVE_MS;
        step_to(&mut net, to);
    }
    let caught_up = w.lock().unwrap().nodes[3].reads;
    let to = net.now() + EPOCH_MS;
    step_to(&mut net, to);
    // Read by read on every node, through node 3's catch-up and reorg:
    // nothing called safe left it short of final, nothing final went back.
    watched(&w, 10_000);
    let said: Vec<BTreeSet<B32>> = w.lock().unwrap().nodes.iter().map(|n| n.said.clone()).collect();
    assert!(w.lock().unwrap().nodes[3].reads > caught_up, "node 3's reads after it caught up");
    for (i, safe) in said.iter().enumerate() {
        let on = chain_of(&net, i, read_of(&net, i).head.root);
        let gone: Vec<&B32> = safe.iter().filter(|r| !on.contains_key(*r)).collect();
        assert!(gone.is_empty(), "node {i} called {} blocks safe that its chain no longer holds", gone.len());
        assert!(fork.iter().all(|r| !safe.contains(r)), "node {i} called a block of node 3's fork safe");
    }
    let on3 = chain_of(&net, 3, read_of(&net, 3).head.root);
    assert!(fork.iter().all(|r| !on3.contains_key(r)), "the reorg took node 3's own blocks off its chain");
    assert!(on3.contains_key(&safe_then.root), "the safe block before the cut is still on node 3's chain");
}
