//! CUT-GATE(rc.16) check 18 (CUT-LOG.md, "Cut gate checks"): a draw that
//! fails at a day boundary is tried again at the next slot, with no head
//! move needed, on the in-process mesh (`cut_gate_common`): four nodes,
//! each the real engine, its real draw (`EngineDraw`), the proposer, the
//! voter and the vote shell.
//!
//! **Where the day is withheld.** In this engine no TDH day a node lacks
//! makes the draw fail: no block applies a day no node holds, and the day
//! slot processing reads is the last applied, whose lists the engine holds
//! (H4's trace for the lane, 11 Nov). So the day is withheld at the draw:
//! each node's gate fails the plan read for every epoch from the new day's
//! first slot on, and its proposer's run in the new day's slots, as slot
//! processing that can't reach the new day would, until the day reaches
//! that node. The key still reads, as when a roster list is refused at
//! load: the plan's read fails after the key's (draft A's path).
//!
//! **What only the planner's retry gives.** The proposer needs no plan
//! (it runs its own slot step), so blocks would come back with any
//! planner. The voter needs one. With every gate shut there are no blocks
//! from midnight, so no head move; when the day reaches one node whose
//! keys sit in a committee of the next few slots and propose none of
//! them, that node's planner must read again at its next slot on the same
//! head, and its voter vote in them. A planner that recorded the head before the read (the one
//! before draft A) never reads again without a head move, and that node
//! signs nothing: the must-fail.
mod cut_gate_common;

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use chain_node::driver::draw::{Drawn, EngineDraw};
use chain_node::driver::duties::{Duties, Duty, Plan, Shared};
use chain_node::driver::planner::{Draw, Key, Planner};
use chain_node::driver::ports::Cx;
use chain_node::sm::forkchoice::{Head, SlotClock};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use cut_gate_common::{Eng, Launch, Net, Published, NODES};

const SLOTS_PER_EPOCH: u64 = 8;

/// Into a slot, well past its block's send time and before its votes'
/// deadline: when a day reaches a node in these checks.
const INTO_SLOT_MS: u64 = 20_000;

/// The new day, as one node holds it: from `from_slot` on, its draw's plan
/// reads and its proposer's runs fail until it is `held`.
struct DayGate {
    from_slot: u64,
    held: AtomicBool,
    /// Plan reads it failed.
    refused: AtomicU64,
}

impl DayGate {
    fn shut(&self, slot: u64) -> bool {
        slot >= self.from_slot && !self.held.load(Ordering::SeqCst)
    }
}

/// The engine's draw behind a node's gate: the key reads, the plan fails.
struct GatedDraw(Arc<DayGate>);

impl Draw<Eng> for GatedDraw {
    fn key(&self, cx: &Cx<'_, Eng>, head: &B32, epoch: u64) -> Drawn<Key> {
        EngineDraw.key(cx, head, epoch)
    }

    fn plan(&self, cx: &Cx<'_, Eng>, head: &B32, epoch: u64, own: &[B32]) -> Drawn<Plan> {
        if self.0.shut(cx.choice.clock().first_slot(epoch)) {
            self.0.refused.fetch_add(1, Ordering::SeqCst);
            return Err("the day hasn't reached this node".into());
        }
        EngineDraw.plan(cx, head, epoch, own)
    }
}

/// The proposer behind a node's gate: it doesn't run in the new day's
/// slots before the day reaches the node.
struct GatedProposer(Box<dyn Duty<Eng>>, Arc<DayGate>);

impl Duty<Eng> for GatedProposer {
    fn due(&self, now_ms: u64) -> bool {
        self.0.due(now_ms)
    }

    fn run(&mut self, cx: &mut Cx<'_, Eng>, shared: &mut Shared) {
        if !self.1.shut(cx.now.slot) {
            self.0.run(cx, shared);
        }
    }
}

/// The four nodes with their gates shut from `from_slot`, syncing as
/// release nodes do.
fn gated(launch: Launch, from_slot: u64) -> (Net, Vec<Arc<DayGate>>) {
    let gates: Vec<Arc<DayGate>> = (0..NODES)
        .map(|_| Arc::new(DayGate { from_slot, held: AtomicBool::new(false), refused: AtomicU64::new(0) }))
        .collect();
    let wrap = |i: usize, duties: &mut Duties<Eng>| {
        duties.planner = Some(Box::new(Planner::new(Box::new(GatedDraw(gates[i].clone())))));
        let proposer = duties.proposer.take().expect("the node's proposer");
        duties.proposer = Some(Box::new(GatedProposer(proposer, gates[i].clone())));
    };
    let net = Net::with_duties(launch, true, &wrap);
    (net, gates)
}

/// Every slot from `first` to `last` has exactly one block, each on the
/// one before, the first on `parent`.
fn one_chain(blocks: &[Published], first: u64, last: u64, parent: B32) {
    let mut want_parent = parent;
    for slot in first..=last {
        let at: Vec<&Published> = blocks.iter().filter(|b| b.slot == slot).collect();
        assert_eq!(at.len(), 1, "slot {slot} has one block: {at:?}");
        assert_eq!(at[0].parent, want_parent, "slot {slot}'s block is on slot {}'s", slot - 1);
        want_parent = at[0].root;
    }
}

/// CUT-LOG check 18. The four start at 23:52 on day N0, after its 22:00
/// roster fix. From midnight no node holds the new day: every plan read
/// for its first epoch fails, and no block comes. The day reaches one node
/// 20 s into midnight's slot: a node with a seat in the next `k` slots and
/// no proposal in them, the fewest `k` there is one for, as the same chain
/// without the gate shows (an epoch's seats and proposers are drawn
/// before it). From the next slot it holds the epoch's plan and votes in
/// those slots, the head where it was. The day reaches the others 20 s
/// into the last of them: blocks come from the next slot on, each on the
/// one before, the first on the last block before midnight.
#[test]
fn cut_gate_18_a_draw_that_fails_at_the_day_boundary_is_retried_without_a_head_move() {
    let launch = Launch::at_day_start(23 * 3_600_000 + 52 * 60_000 + 1);
    let clock = launch.clock();
    let midnight = launch.t0_ms + DAY_MS;
    let m = clock.slot_at(midnight);
    assert_eq!(clock.slot_start(m), midnight, "midnight starts a slot");
    assert_eq!(m % SLOTS_PER_EPOCH, 0, "and an epoch: the new day's first");
    let epoch = m / SLOTS_PER_EPOCH;

    // The same chain with every node holding the day: who votes in and who
    // proposes each slot of the new day's first epoch.
    let mut free = Net::syncing(launch.clone());
    free.run_to(clock.slot_start(m + SLOTS_PER_EPOCH) + INTO_SLOT_MS);
    let (votes, proposals) = (free.pieces(), free.blocks());
    let (first, k) = (1..SLOTS_PER_EPOCH)
        .find_map(|k| {
            let window = m + 1..=m + k;
            (0..NODES)
                .find(|i| {
                    votes.iter().any(|(f, _, p)| f == i && window.contains(&p.vote.slot))
                        && !proposals.iter().any(|b| b.from == *i && window.contains(&b.slot))
                })
                .map(|i| (i, k))
        })
        .expect("a node voting in, and proposing none of, the first slots after midnight's");

    let (mut net, gates) = gated(launch, m);
    net.run_to(midnight + INTO_SLOT_MS);
    let before = net.blocks().iter().filter(|b| b.slot < m).max_by_key(|b| b.slot).cloned().expect("blocks before");
    assert_eq!(before.slot, m - 1, "every slot before midnight has its block");
    for (i, g) in gates.iter().enumerate() {
        assert!(g.refused.load(Ordering::SeqCst) > 0, "node {i}'s plan read for epoch {epoch} failed");
    }
    assert!(net.blocks().iter().all(|b| b.slot < m), "no block from midnight");

    // The day reaches one node: from the next slot it plans and votes, on
    // the head where it was.
    gates[first].held.store(true, Ordering::SeqCst);
    net.run_to(clock.slot_start(m + k) + INTO_SLOT_MS);
    assert!(net.blocks().iter().all(|b| b.slot < m), "no block yet: the head doesn't move");
    for (i, s) in net.snapshots().iter().enumerate() {
        assert_eq!(s.head, Some(Head::Block(before.root)), "node {i}'s head");
    }
    let voted: Vec<(usize, u64, B32)> = net
        .pieces()
        .iter()
        .filter(|(_, _, p)| p.vote.slot >= m)
        .map(|(from, _, p)| (*from, p.vote.slot, p.vote.head))
        .collect();
    assert!(!voted.is_empty(), "node {first}, holding the day, votes with no head move");
    for (from, slot, head) in &voted {
        assert_eq!(*from, first, "only the node holding the day votes: {voted:?}");
        assert!((m + 1..=m + k).contains(slot), "from the slot after the day came: {voted:?}");
        assert_eq!(*head, before.root, "on the head before midnight");
    }

    // The day reaches the rest: blocks from the next slot on.
    for g in &gates {
        g.held.store(true, Ordering::SeqCst);
    }
    let resumed = m + k + 1;
    let end = resumed + 2 * SLOTS_PER_EPOCH;
    net.run_to(clock.slot_start(end) + INTO_SLOT_MS);
    let blocks = net.blocks();
    assert!(blocks.iter().all(|b| b.slot < m || b.slot >= resumed), "none before the next slot: {blocks:?}");
    one_chain(&blocks, resumed, end, before.root);
    let s = net.snapshots();
    assert!(s.iter().all(|x| x.head == s[0].head), "one head");
    for i in 0..NODES {
        let votes = net.pieces().iter().filter(|(f, _, p)| *f == i && p.vote.slot >= resumed).count();
        assert!(votes > 0, "node {i} votes again");
    }
}
