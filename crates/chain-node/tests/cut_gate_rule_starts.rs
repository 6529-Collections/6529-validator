//! The release list's rule starts on the cut gate's network (`rule_starts`,
//! `chain_node::sync::rules`): four nodes in this one process, each the
//! real driver on the real engine, sync's real shell and the vote shell,
//! stepped on one clock (`cut_gate_common`). Every node holds the same
//! release list, which starts rule version 2 on day N0 + 1.
//!
//! - **The empty first slot, online** (the 30 Nov case): nodes 0 to 2 run
//!   rule version 2 from midnight; their proposer for midnight's slot makes
//!   no block, so the new rules' first slot is empty. Node 3's release
//!   lacks the entry. It stops at that slot, though no block of the new
//!   rules exists yet, and signs nothing from it on: no block, no vote.
//!   Again with the old node the one the chain draws for that slot: its
//!   proposer, due in the slot's first pass, signs nothing there.
//! - **Offline across the switch:** node 3 down before midnight, back an
//!   epoch after it on its own store: it starts stopped and signs nothing.
//! - **The kept stop:** node 3, stopped, restarted with no list held,
//!   stays stopped (the follow-stop file).
//! - **A list undone:** all four lack the entry, so all four stop at
//!   midnight and the chain halts; a newer list that moves the start
//!   lifts the stop and the chain goes on. The same list, or one with no
//!   word on the chain, lifts nothing.
//! - **The control,** in every case: a node that runs rule version 2 never
//!   stops, and the three finalize past midnight.
//!
//! The runs start at 22:01 on day N0, after the day's roster fix, as cut
//! gate check 6 (b) does, so midnight comes after a few minutes of slots.

mod cut_gate_common;

use chain_exec::consensus::committees;
use chain_node::driver::draw::advanced;
use chain_node::driver::duties::{Duties, Duty, Shared};
use chain_node::driver::join::Reads;
use chain_node::driver::ports::{Cx, Follow};
use chain_node::sm::forkchoice::SlotClock;
use chain_node::sync::rules::Listed;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{rule_entry, Schedule};
use cut_gate_common::{Eng, Launch, Net, N0, NODES};

/// One epoch of the launch rules: 8 slots of 30 s.
const EPOCH_MS: u64 = 240_000;
const SLOTS_PER_EPOCH: u64 = 8;

/// The node whose release lacks the entry.
const OLD: usize = 3;

/// The list's sequence.
const SEQ: u64 = 1_796_000_000;

/// The launch's schedule with rule version 2's entry at the start of day
/// N0 + 1, as a release's ScheduleFile gives it (`rule_entry`).
fn with_rule_version_2(launch: &Launch) -> Schedule {
    let s = launch.schedule();
    let rv2 = rule_entry(&s, 2, Some(N0 + 1)).expect("rule version 2's entry");
    let s = Schedule::new(vec![s.entries()[0].clone(), rv2], launch.nid);
    assert!(s.check().is_empty(), "{:?}", s.check());
    s
}

/// The launch after the roster fix: midnight a few minutes on.
fn launch() -> Launch {
    Launch::at_day_start(22 * 3_600_000 + 60_000 + 1)
}

/// The list every node holds: rule version 2 from day `day`, of sequence
/// `sequence`, naming a newer release.
fn list(net: &Net, sequence: u64, day: u32) {
    let listed = Listed { sequence, starts: vec![(1, N0), (2, day)], newer: true };
    *net.mesh.listed.lock().unwrap() = Some((net.launch.nid, listed));
}

/// A proposer that makes no block in slot `.1`: the new rules' first slot
/// left empty, as rule version 6's was.
struct SkipSlot(Box<dyn Duty<Eng>>, u64);

impl Duty<Eng> for SkipSlot {
    fn due(&self, now_ms: u64) -> bool {
        self.0.due(now_ms)
    }

    fn run(&mut self, cx: &mut Cx<'_, Eng>, shared: &mut Shared) {
        if cx.now.slot != self.1 {
            self.0.run(cx, shared);
        }
    }
}

/// Nodes 0 to 2 on rule version 2, their proposers making no block in
/// midnight's slot; node 3 on entry 0 alone; the list held from the start.
fn net_with_an_old_node() -> (Net, u64) {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let a = rv2.entries()[1].activation_slot;
    let skip = move |i: usize, d: &mut Duties<Eng>| {
        if i != OLD {
            let p = d.proposer.take().expect("a proposer");
            d.proposer = Some(Box::new(SkipSlot(p, a)));
        }
    };
    let net = Net::scheduled(launch.clone(), true, &skip, &|i| if i == OLD { old.clone() } else { rv2.clone() });
    list(&net, SEQ, N0 + 1);
    assert_eq!(net.clock.slot_at(launch.t0_ms + DAY_MS), a, "the entry's slot is midnight's");
    (net, a)
}

/// Node `i` signed nothing for slot `a` or later: no block, no vote piece.
fn signed_nothing_from(net: &Net, i: usize, a: u64) {
    let blocks: Vec<u64> = net.blocks().iter().filter(|b| b.from == i && b.slot >= a).map(|b| b.slot).collect();
    assert!(blocks.is_empty(), "node {i} proposed for slots {blocks:?}, from the stop's slot {a}");
    let votes: Vec<u64> =
        net.pieces().iter().filter(|(f, _, p)| *f == i && p.vote.slot >= a).map(|(_, _, p)| p.vote.slot).collect();
    assert!(votes.is_empty(), "node {i} voted for slots {votes:?}, from the stop's slot {a}");
}

/// The three with the entry, all but `old`: one head, following,
/// finalized past `a`'s epoch, and their blocks from `a` on rule version
/// 2's.
fn the_others_go_on(net: &Net, old: usize, a: u64) {
    let s = net.snapshots();
    for i in (0..NODES).filter(|i| *i != old) {
        assert_eq!(s[i].follows, Follow::Following, "node {i}, which runs rule version 2, never stops");
        assert_eq!(s[i].head, s[0].head, "node {i}'s head");
        assert!(s[i].finalized.map_or(0, |c| c.epoch) > a / SLOTS_PER_EPOCH, "node {i} finalized past midnight");
    }
    let from_a: Vec<_> = net.blocks().into_iter().filter(|b| b.from != old && b.slot >= a).collect();
    assert!(!from_a.is_empty() && from_a.iter().all(|b| b.rule_version == 2), "the three's blocks from midnight");
}

/// The 30 Nov case: the new rules' first slot is empty, and node 3, its
/// release without the entry, is online. Before midnight it follows and
/// signs like the others (the list stops no one early). From midnight's
/// slot's first pass it is stopped, saying a newer release is out, with
/// no block at that slot; it signs nothing from that slot on, and its
/// stop is kept in its follow-stop file with the list's sequence. The
/// three with the entry finalize past midnight. Must fail: without the
/// rules' start (the line), node 3 votes at midnight's slot
/// and on its own fork after it, as 8.7's count can't stop it then.
#[test]
fn cut_gate_rule_starts_an_empty_first_slot_stops_an_online_old_node() {
    let (mut net, a) = net_with_an_old_node();
    let midnight = net.launch.t0_ms + DAY_MS;
    net.run_to(midnight - EPOCH_MS);
    assert_eq!(net.snapshot(OLD).follows, Follow::Following, "node {OLD} follows before midnight");
    assert!(net.pieces().iter().any(|(f, at, _)| *f == OLD && *at > midnight - 2 * EPOCH_MS), "and votes");
    net.run_to(midnight - 1);
    assert_eq!(net.snapshot(OLD).follows, Follow::Following, "a millisecond before midnight, still");
    net.run_to(midnight);
    match &net.snapshot(OLD).follows {
        Follow::Stopped(why) => assert_eq!(why, chain_node::sync::STOPPED_UPDATE_OUT),
        f => panic!("node {OLD} at midnight's first pass: {f:?}"),
    }
    net.run_to(midnight + 6 * EPOCH_MS);
    assert!(net.blocks().iter().all(|b| b.slot != a), "midnight's slot is empty");
    assert!(matches!(net.snapshot(OLD).follows, Follow::Stopped(_)), "{:?}", net.snapshot(OLD).follows);
    signed_nothing_from(&net, OLD, a);
    let kept = net.mesh.kept.lock().unwrap().as_ref().map(|d| d.join(format!("follow-stop-{OLD}"))).unwrap();
    let text = std::fs::read_to_string(&kept).expect("the stop kept");
    assert!(text.ends_with(&format!(" rules 2 {a} {SEQ}\n")), "{text}");
    the_others_go_on(&net, OLD, a);
}

/// A draw's context at `(slot, parent slot, parent root)`, as the planner
/// builds it.
fn cx8<'a>(
    at: (u64, u64, chain_tx::hash::B32),
    sched: &'a Schedule,
    bls: &'a dyn chain_exec::consensus::Bls,
    rosters: &'a dyn chain_exec::consensus::RosterLists,
) -> chain_exec::consensus::Cx8<'a> {
    chain_exec::consensus::Cx8 {
        slot: at.0,
        parent_slot: at.1,
        parent_root: at.2,
        sched,
        names: &chain_exec::settle::EveryHolder,
        bls,
        rosters,
    }
}

/// The node whose key the chain draws for `slot`, on node 0's head: the
/// engine's draw on the head advanced to the slot, as the planner draws it.
fn drawn_node(net: &Net, slot: u64) -> usize {
    let key = net.nodes[0]
        .core
        .chain()
        .at_head(|parent, inp| {
            advanced(parent, inp, slot, |view, lists| {
                let at = (slot, parent.slot, parent.root);
                committees::proposer(view, &cx8(at, inp.sched, inp.bls, lists), slot).map(|x| x.key_id)
            })
            .unwrap()
        })
        .unwrap()
        .expect("the slot's proposer");
    net.nodes.iter().position(|n| n.keys.contains(&key)).expect("a node holds the slot's key")
}

/// The 30 Nov case with the old node the one the chain draws for
/// midnight's slot. All four start on rule version 2's schedule, every
/// proposer but the old node's making no block in that slot. An epoch
/// before midnight the drawn node restarts on a release without the entry,
/// over its own store, and follows again: an old release online across the
/// switch. Its proposer is due in midnight's slot's first pass, which runs
/// the duties before sync's call: it signs no block there, so the slot
/// stays empty, and it is stopped from that pass, signing nothing after.
/// Must fail: the stop taken from sync's call alone (no `Cx::stop_from`),
/// when its proposer signs a block for midnight's slot.
#[test]
fn cut_gate_rule_starts_an_old_node_drawn_for_the_first_slot_signs_nothing_there() {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let a = rv2.entries()[1].activation_slot;
    let skip = move |_: usize, d: &mut Duties<Eng>| {
        let p = d.proposer.take().expect("a proposer");
        d.proposer = Some(Box::new(SkipSlot(p, a)));
    };
    let mut net = Net::scheduled(launch.clone(), true, &skip, &|_| rv2.clone());
    list(&net, SEQ, N0 + 1);
    let midnight = launch.t0_ms + DAY_MS;
    net.run_to(midnight - EPOCH_MS);
    let old = drawn_node(&net, a);
    // Its own release's duties, the proposer as the release's.
    net.restart(old, &launch.schedule(), |_| {});
    net.run_to(midnight - 1);
    assert_eq!(drawn_node(&net, a), old, "the draw for midnight's slot was set an epoch before");
    assert_eq!(net.snapshot(old).follows, Follow::Following, "node {old} follows before midnight");
    net.run_to(midnight);
    assert!(matches!(net.snapshot(old).follows, Follow::Stopped(_)), "{:?}", net.snapshot(old).follows);
    net.run_to(midnight + 6 * EPOCH_MS);
    let at_a: Vec<_> = net.blocks().into_iter().filter(|b| b.slot == a).map(|b| b.from).collect();
    assert!(at_a.is_empty(), "midnight's slot is empty; blocks for it from nodes {at_a:?} (node {old} drawn)");
    signed_nothing_from(&net, old, a);
    the_others_go_on(&net, old, a);
}

/// Node 3, offline across the switch: down an epoch before midnight, back
/// an epoch after it over its own store, as a computer turned on again.
/// It never stopped before, so it has no kept stop; the list it holds
/// starts it stopped, and it signs nothing. Must fail: without the rules'
/// start it follows its own head again and signs, long before 8.7's count
/// could stop it, if it ever does (its head is before the switch, and the
/// network's votes are past its lookahead).
#[test]
fn cut_gate_rule_starts_a_node_offline_across_the_switch_starts_stopped() {
    let (mut net, a) = net_with_an_old_node();
    let midnight = net.launch.t0_ms + DAY_MS;
    net.run_to(midnight - EPOCH_MS);
    assert_eq!(net.snapshot(OLD).follows, Follow::Following);
    net.down(OLD, true);
    net.run_to(midnight + EPOCH_MS);
    let kept = net.mesh.kept.lock().unwrap().as_ref().map(|d| d.join(format!("follow-stop-{OLD}"))).unwrap();
    assert!(!kept.exists(), "no stop kept: it was down at midnight");
    let old = net.launch.schedule();
    net.restart(OLD, &old, |_| {});
    net.down(OLD, false);
    let back = net.now();
    // Each step from the restart: never following.
    while net.now() < back + 5 * EPOCH_MS {
        net.run_to(net.now() + 1_000);
        let f = net.snapshot(OLD).follows.clone();
        assert!(f != Follow::Following, "node {OLD} followed at {} after its restart: {f:?}", net.now() - back);
    }
    assert!(matches!(net.snapshot(OLD).follows, Follow::Stopped(_)), "{:?}", net.snapshot(OLD).follows);
    signed_nothing_from(&net, OLD, a);
    assert!(!net.pieces().iter().any(|(f, at, _)| *f == OLD && *at >= back), "node {OLD} voted after its restart");
    the_others_go_on(&net, OLD, a);
}

/// The stop kept across a restart without the list: node 3, stopped at
/// midnight, restarted with no list held (a lost update folder), starts
/// stopped from its follow-stop file and signs nothing. Must fail: a
/// restart that forgets the rules' stop's kind, or writes no file for it.
#[test]
fn cut_gate_rule_starts_a_stopped_node_restarted_without_the_list_stays_stopped() {
    let (mut net, a) = net_with_an_old_node();
    let midnight = net.launch.t0_ms + DAY_MS;
    net.run_to(midnight + EPOCH_MS);
    assert!(matches!(net.snapshot(OLD).follows, Follow::Stopped(_)));
    *net.mesh.listed.lock().unwrap() = None;
    let old = net.launch.schedule();
    net.restart(OLD, &old, |_| {});
    let back = net.now();
    net.run_to(back + 5 * EPOCH_MS);
    assert!(matches!(net.snapshot(OLD).follows, Follow::Stopped(_)), "{:?}", net.snapshot(OLD).follows);
    signed_nothing_from(&net, OLD, a);
    the_others_go_on(&net, OLD, a);
}

/// A mistaken start undone: no node runs rule version 2, so all four stop
/// at midnight and no block comes. The same list again, an older one, or
/// one with no word on the chain lifts nothing; a newer list that moves
/// the start a day on lifts the stop on every node, and the chain goes on
/// and finalizes, the kept stops removed. Must fail: a stop no newer list
/// can lift (the chain stays halted), or one any list lifts.
#[test]
fn cut_gate_rule_starts_a_newer_list_undoes_a_mistaken_start() {
    let launch = launch();
    let old = launch.schedule();
    let mut net = Net::scheduled(launch.clone(), true, &|_, _| {}, &|_| old.clone());
    list(&net, SEQ, N0 + 1);
    let midnight = launch.t0_ms + DAY_MS;
    let a = net.clock.slot_at(midnight);
    net.run_to(midnight + EPOCH_MS);
    for i in 0..NODES {
        assert!(matches!(net.snapshot(i).follows, Follow::Stopped(_)), "node {i}: {:?}", net.snapshot(i).follows);
    }
    let dir = net.mesh.kept.lock().unwrap().clone().expect("the kept stops' folder");
    let kept = |i: usize| dir.join(format!("follow-stop-{i}"));
    list(&net, SEQ, N0 + 1);
    net.run_to(net.now() + EPOCH_MS);
    list(&net, SEQ - 1, N0 + 2);
    net.run_to(net.now() + EPOCH_MS);
    *net.mesh.listed.lock().unwrap() = None;
    net.run_to(net.now() + EPOCH_MS);
    for i in 0..NODES {
        assert!(matches!(net.snapshot(i).follows, Follow::Stopped(_)), "node {i}: lifted by a list no newer");
        assert!(kept(i).exists(), "node {i}'s stop kept");
    }
    assert!(!net.blocks().iter().any(|b| b.slot >= a), "the chain halted at midnight");
    list(&net, SEQ + 1, N0 + 2);
    let lifted = net.now();
    net.run_to(lifted + 6 * EPOCH_MS);
    for i in 0..NODES {
        assert_eq!(net.snapshot(i).follows, Follow::Following, "node {i} follows again");
        assert!(!kept(i).exists(), "node {i}'s kept stop removed");
    }
    assert!(net.blocks().iter().any(|b| b.at_ms > lifted), "blocks again");
    let s = net.snapshots();
    assert!(s.iter().all(|x| x.head == s[0].head), "one head");
    assert!(s.iter().all(|x| x.finalized.map_or(0, |c| c.epoch) > a / SLOTS_PER_EPOCH), "finalized past midnight");
}
