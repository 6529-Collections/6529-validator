//! The release's later schedule entries on the cut gate's network (P61 3.3
//! and 8.7; the core plan's 8.3 and 8.6): four nodes in this one process,
//! each the real driver on the real engine, sync's real shell and the vote
//! shell, stepped on one clock (`cut_gate_common`).
//!
//! - **Activation:** every node runs entry 0 and rule version 2's entry at
//!   the start of day N0 + 1. The blocks before midnight are rule version
//!   1's, every block from midnight on rule version 2's, all on one chain,
//!   and the four finalize past midnight.
//! - **An old release:** node 3 runs entry 0 alone, as a release without the
//!   entry would. From midnight it holds the others' blocks as invalid. Their
//!   votes for those blocks pass 8.7's threshold against its own state, so it
//!   stops following, signs nothing more, and says why; its engine runs on.
//!   The other three finalize without it.
//!
//! The runs start at 22:01 on day N0, after the day's roster fix, as cut
//! gate check 6 (b) does, so midnight comes after a few minutes of slots.

mod cut_gate_common;

use chain_node::driver::ports::Follow;
use chain_node::driver::Run;
use chain_node::engine::NotValid;
use chain_node::sm::forkchoice::SlotClock;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::rule_entry;
use chain_tx::schedule::Schedule;
use cut_gate_common::{Launch, Net, N0, NODES};

/// One epoch of the launch rules: 8 slots of 30 s.
const EPOCH_MS: u64 = 240_000;
const SLOTS_PER_EPOCH: u64 = 8;

/// The node without the entry.
const OLD: usize = 3;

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

/// Every node runs rule version 2 from midnight: the blocks before it are
/// rule version 1's and those from it rule version 2's, one chain the four
/// hold the same head of, and they finalize midnight's epoch and the next.
/// Each engine runs the release's schedule, the API's read included. The
/// mutant "entry ignored", a node that runs entry 0 alone, makes every
/// block from midnight invalid to it and fails here.
#[test]
fn cut_gate_schedule_a_later_entry_activates_on_its_day() {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let mut net = Net::scheduled(launch.clone(), true, &|_, _| {}, &|_| rv2.clone());
    let midnight = launch.t0_ms + DAY_MS;
    let a = net.clock.slot_at(midnight);
    assert_eq!(rv2.entries()[1].activation_slot, a, "the entry's slot is midnight's");
    net.run_to(midnight + 4 * EPOCH_MS);
    let blocks = net.blocks();
    assert!(blocks.iter().any(|b| b.slot < a) && blocks.iter().any(|b| b.slot >= a), "blocks on both sides");
    for b in &blocks {
        assert_eq!(b.rule_version, if b.slot < a { 1 } else { 2 }, "the block of slot {} (A {a})", b.slot);
    }
    let s = net.snapshots();
    assert!(s.iter().all(|x| x.head == s[0].head), "one head: {:?}", s.iter().map(|x| x.head).collect::<Vec<_>>());
    for (i, n) in net.nodes.iter().enumerate() {
        assert_eq!(n.core.chain().sched().rules_at(a).map(|r| r.version), Some(2), "node {i}'s engine");
        assert_eq!(net.snapshot(i).follows, Follow::Following, "node {i} follows");
        assert_eq!(n.core.chain().lineage().len(), 0, "node {i} found no block invalid by its header");
    }
    let epoch = a / SLOTS_PER_EPOCH + 1;
    let fin: Vec<u64> = s.iter().map(|x| x.finalized.map_or(0, |c| c.epoch)).collect();
    assert!(fin.iter().all(|e| *e >= epoch), "the four finalize past midnight's epoch {}: {fin:?}", epoch - 1);
}

/// Node 3's release lacks the entry: from midnight it judges the others'
/// blocks invalid, or knows them invalid by their header. Their votes for
/// those blocks, weighed against its own state, pass 8.7's threshold; it
/// asks for the release list (none comes here), and once the machine's
/// bound runs out it stops: the driver's gate says why, no duty of its
/// signs after, and its engine still runs. The other three keep one chain
/// and finalize. The mutant "stop not taken", a vote shell that never
/// raises the stop, leaves node 3 signing on its fork and fails here.
#[test]
fn cut_gate_schedule_a_release_without_the_entry_stops_by_8_7() {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let mut net =
        Net::scheduled(launch.clone(), true, &|_, _| {}, &|i| if i == OLD { old.clone() } else { rv2.clone() });
    let midnight = launch.t0_ms + DAY_MS;
    let a = net.clock.slot_at(midnight);
    // The stop's bound: the threshold within two epochs of midnight, then
    // the release list's wait (sm::follow's release_ms, 5 minutes).
    let by = midnight + 6 * EPOCH_MS;
    let (mut fired, mut stopped_at) = (None, None);
    while net.now() < by {
        net.run_to(net.now() + 30_000);
        let n = &net.nodes[OLD];
        if fired.is_none() {
            if let Some(t) = n.shell.lock().unwrap().stop_count().fired().next().copied() {
                fired = Some((net.now(), t, n.core.chain().not_valid(&t.root)));
            }
        }
        if stopped_at.is_none() && matches!(net.snapshot(OLD).follows, Follow::Stopped(_)) {
            stopped_at = Some(net.now());
        }
    }
    let (fired_at, target, why) = fired.unwrap_or_else(|| {
        let n = &net.nodes[OLD];
        panic!(
            "node {OLD}'s count passed no threshold by {by}: follows {:?}, {} roots known invalid by their header",
            net.snapshot(OLD).follows,
            n.core.chain().lineage().len()
        )
    });
    // The target it stopped on: one its engine doesn't hold as valid, on
    // the entry's day.
    assert!(fired_at > midnight, "not before the entry's day");
    assert!(target.epoch >= a / SLOTS_PER_EPOCH, "target {target:?}");
    assert!(matches!(why, Some(NotValid::Invalid(_) | NotValid::Header)), "target {target:?}: {why:?}");
    // It asked for the release list; none came within the machine's bound,
    // so it stopped saying it needs an update.
    let stopped_at = stopped_at.unwrap_or_else(|| panic!("node {OLD} fired at {fired_at} and didn't stop by {by}"));
    assert!(stopped_at >= fired_at + 270_000, "it waited for the list: fired {fired_at}, stopped {stopped_at}");
    match &net.snapshot(OLD).follows {
        Follow::Stopped(why) => assert_eq!(why, chain_node::sync::STOPPED, "no list came: it needs an update"),
        f => panic!("{f:?}"),
    }
    assert_eq!(net.snapshot(OLD).run, Run::Running, "its engine runs on");
    // No peer was charged for a block of the other rules, either way: the
    // network may be on rules a release lacks (P61 3.3), and a charge
    // would cut the old node off from the votes that stop it.
    let charged = net.mesh.charged.lock().unwrap().clone();
    assert!(!charged.iter().any(|(_, _, why)| why.contains("invalid")), "{charged:?}");
    // Nothing it signs after the stop: no block, no vote piece, a pass on.
    let after = stopped_at + 1_000;
    assert!(!net.blocks().iter().any(|b| b.from == OLD && b.at_ms > after), "node {OLD} proposed after its stop");
    assert!(!net.pieces().iter().any(|(f, at, _)| *f == OLD && *at > after), "node {OLD} voted after its stop");
    // The three with the entry: one chain at rule version 2, finalized
    // past midnight, and following.
    let s = net.snapshots();
    for i in (0..NODES).filter(|i| *i != OLD) {
        assert_eq!(s[i].head, s[0].head, "node {i}'s head");
        assert_eq!(s[i].follows, Follow::Following, "node {i} follows");
        assert!(s[i].finalized.map_or(0, |c| c.epoch) > a / SLOTS_PER_EPOCH, "node {i} finalized past midnight");
    }
    assert!(
        net.blocks().iter().filter(|b| b.from != OLD && b.slot >= a).all(|b| b.rule_version == 2),
        "the three's blocks from midnight are rule version 2's"
    );
}

/// Runs the net of the stop test until node 3 has stopped by 8.7, then a
/// slot more; gives midnight's slot.
fn until_the_old_node_stops(net: &mut Net, launch: &Launch) -> u64 {
    let midnight = launch.t0_ms + DAY_MS;
    let by = midnight + 6 * EPOCH_MS;
    loop {
        net.run_to(net.now() + 30_000);
        if matches!(net.snapshot(OLD).follows, Follow::Stopped(_)) {
            break;
        }
        assert!(net.now() < by, "node {OLD} didn't stop by {by}");
    }
    net.run_to(net.now() + 30_000);
    net.clock.slot_at(midnight)
}

/// Node 3, stopped by 8.7, restarted on the release with the entry over
/// its own store, as an update after the day restarts it (P61 3.3). Its
/// replay leaves out the blocks it made past midnight under entry 0 alone,
/// whose header's rule version isn't the one in force there now; with
/// `legacy`, its store also holds the network's first block of the day
/// marked invalid for header field 2, as a release before rc.18 wrote it.
/// With `same`, the release keeps its name, so the stop kept from before
/// holds it at the start and ends once it holds the stop's target as
/// valid (8.7: it resumes as soon as it holds the block as valid).
/// Within four epochs it holds the others' head, follows, votes and
/// stores that first block as valid. The mutant "a rule version's verdict
/// written", or a replay that refuses the old blocks, keeps it off the
/// chain and fails here.
fn an_updated_node_follows_again(legacy: bool, same: bool) {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let mut net =
        Net::scheduled(launch.clone(), true, &|_, _| {}, &|i| if i == OLD { old.clone() } else { rv2.clone() });
    let a = until_the_old_node_stops(&mut net, &launch);
    let first = net
        .blocks()
        .into_iter()
        .filter(|b| b.from != OLD && b.slot >= a)
        .min_by_key(|b| b.slot)
        .expect("the network's first block of the day");
    if !same {
        // Another release with more entries: the kept stop doesn't hold it.
        *net.mesh.release.lock().unwrap() = Some("gate, updated".into());
    }
    net.restart(OLD, &rv2, |store| {
        use chain_node::store::{InvalidRecord, Store};
        if legacy {
            let reject = chain_block::validity::Invalid::RuleVersion.reject();
            let day = N0 + 1;
            let mark = InvalidRecord { root: first.root, parent: first.parent, slot: first.slot, day, reject };
            store.put_invalid(&mark).expect("a release before rc.18 marked it");
        }
    });
    let back = net.now();
    let kept = net.mesh.kept.lock().unwrap().as_ref().map(|d| d.join(format!("follow-stop-{OLD}")));
    if same {
        assert!(kept.as_ref().is_some_and(|f| f.exists()), "the stop kept from before the restart");
    }
    net.run_to(back + 4 * EPOCH_MS);
    let s = net.snapshots();
    assert_eq!(s[OLD].follows, Follow::Following, "node {OLD} follows again");
    assert!(!kept.is_some_and(|f| f.exists()), "the kept stop ended");
    assert_eq!(s[OLD].head, s[0].head, "node {OLD} holds the others' head");
    assert!(net.pieces().iter().any(|(f, at, _)| *f == OLD && *at > back), "node {OLD} votes again");
    let store = net.nodes[OLD].core.chain().store();
    assert!(
        matches!(chain_node::store::Store::known(store, &first.root), Some(chain_node::store::Known::Valid(_))),
        "the day's first block, stored valid"
    );
    for (i, x) in s.iter().enumerate() {
        assert!(x.finalized.map_or(0, |c| c.epoch) > a / SLOTS_PER_EPOCH, "node {i} finalized past midnight");
    }
}

#[test]
fn cut_gate_schedule_a_node_updated_after_the_day_follows_again() {
    an_updated_node_follows_again(false, false);
}

#[test]
fn cut_gate_schedule_a_store_an_older_release_marked_follows_again() {
    an_updated_node_follows_again(true, false);
}

#[test]
fn cut_gate_schedule_a_kept_stop_ends_once_the_target_is_held() {
    an_updated_node_follows_again(false, true);
}

/// 8.7's stop kept across a restart on entry 0 alone: node 3, stopped,
/// restarted over its own store on the same release, or on another (a
/// rebuild) whose schedule carries no more entries, starts stopped and
/// signs nothing for four epochs, though the votes that stopped it no
/// longer count against its state. The mutants "the stop forgotten at a
/// restart" and "another release always starts fresh" have it sign on its
/// fork again and fail here.
fn a_stopped_node_restarted_without_the_entry_stays_stopped(release: Option<&str>) {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let mut net =
        Net::scheduled(launch.clone(), true, &|_, _| {}, &|i| if i == OLD { old.clone() } else { rv2.clone() });
    until_the_old_node_stops(&mut net, &launch);
    if let Some(r) = release {
        *net.mesh.release.lock().unwrap() = Some(r.into());
    }
    net.restart(OLD, &old, |_| {});
    let back = net.now();
    net.run_to(back + 4 * EPOCH_MS);
    assert!(matches!(net.snapshot(OLD).follows, Follow::Stopped(_)), "{:?}", net.snapshot(OLD).follows);
    assert!(!net.blocks().iter().any(|b| b.from == OLD && b.at_ms > back), "node {OLD} proposed after its restart");
    assert!(!net.pieces().iter().any(|(f, at, _)| *f == OLD && *at > back), "node {OLD} voted after its restart");
}

#[test]
fn cut_gate_schedule_a_stopped_node_restarted_on_the_same_release_stays_stopped() {
    a_stopped_node_restarted_without_the_entry_stays_stopped(None);
}

#[test]
fn cut_gate_schedule_a_stopped_node_rebuilt_without_the_entry_stays_stopped() {
    a_stopped_node_restarted_without_the_entry_stays_stopped(Some("gate, rebuilt"));
}

/// 8.7's first step answered: node 3's release list fetch names a newer
/// release, so once its count passes the threshold it stops at once,
/// saying a newer release is out, not after the machine's five-minute
/// bound. The mutant "the list never fetched" waits out the bound and fails
/// here.
#[test]
fn cut_gate_schedule_a_list_naming_a_newer_release_stops_it_at_once() {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let pick = |i: usize| if i == OLD { old.clone() } else { rv2.clone() };
    let mut net = Net::scheduled_with(launch.clone(), true, &|_, _| {}, &pick, &[(OLD, true)]);
    let by = launch.t0_ms + DAY_MS + 6 * EPOCH_MS;
    let mut fired_at = None;
    loop {
        net.run_to(net.now() + 30_000);
        let n = &net.nodes[OLD];
        if fired_at.is_none() && n.shell.lock().unwrap().stop_count().fired().next().is_some() {
            fired_at = Some(net.now());
        }
        if let Follow::Stopped(why) = &net.snapshot(OLD).follows {
            assert_eq!(why, chain_node::sync::STOPPED_UPDATE_OUT);
            let fired_at = fired_at.expect("the count fired first");
            assert!(net.now() <= fired_at + 60_000, "stopped within a minute of firing: {fired_at} {}", net.now());
            return;
        }
        assert!(net.now() < by, "node {OLD} didn't stop by {by}");
    }
}

/// No false stop: two nodes run rule version 2 from midnight and two entry
/// 0 alone, so each side holds the other's blocks as invalid, but neither
/// side's votes pass two thirds of W - F. No node stops; they all keep
/// signing. The mutant "any weight stops", a threshold of more than none,
/// stops them and fails here.
#[test]
fn cut_gate_schedule_a_split_without_two_thirds_stops_no_one() {
    let launch = launch();
    let rv2 = with_rule_version_2(&launch);
    let old = launch.schedule();
    let mut net = Net::scheduled(launch.clone(), true, &|_, _| {}, &|i| if i < 2 { rv2.clone() } else { old.clone() });
    let midnight = launch.t0_ms + DAY_MS;
    net.run_to(midnight + 6 * EPOCH_MS);
    for i in 0..NODES {
        assert!(!matches!(net.snapshot(i).follows, Follow::Stopped(_)), "node {i}: {:?}", net.snapshot(i).follows);
        let fired = net.nodes[i].shell.lock().unwrap().stop_count().fired().count();
        assert_eq!(fired, 0, "node {i}'s count passed no threshold");
        assert!(net.pieces().iter().any(|(f, at, _)| *f == i && *at > midnight + 4 * EPOCH_MS), "node {i} votes");
    }
}

/// The launch's schedule with rule version 2 from midnight of N0 + 1 and
/// rule version 3 from midnight of N0 + 2, each the core's entry.
fn with_rule_versions_2_and_3(launch: &Launch) -> Schedule {
    let rv2 = with_rule_version_2(launch);
    let rv3 = rule_entry(&rv2, 3, Some(N0 + 2)).expect("rule version 3's entry");
    let s = Schedule::new(vec![rv2.entries()[0].clone(), rv2.entries()[1].clone(), rv3], launch.nid);
    assert!(s.check().is_empty(), "{:?}", s.check());
    s
}

/// Rule version 3 from midnight of N0 + 2 on every node, a day after rule
/// version 2 (the core's M3 and M4b): the proposer comes from the keys
/// whose votes reached the chain in the window (8.2, D180), and every slot
/// still has one.
/// - The planner predicts the turns the blocks come from: each block from
///   the activation on came from the node whose plan gave it that slot,
///   each slot a plan gave a node has that node's block, no slot is left
///   empty, and each block's rule version is the one in force at its slot.
/// - Once the window is whole, the draw reads it: Finality, the window's
///   Participation records and, in the day's first epochs, the previous
///   day's roster list. The draw is a function of the reads it makes on
///   the view and lists it is handed: run again on the vote shell's kept
///   reads alone (`kept_replay`), it gives the same proposer, so the
///   check's cache could answer it.
/// - A roster slot falls on the first slot of each epoch that is a
///   multiple of 4, and on no other.
/// - The four finalize past the activation.
/// - Across the next midnight, with the window whole, the planner draws
///   the new day's first epochs from a head on the day before, where the
///   window reads the day before's roster list: no slot is left empty
///   there either, and those draws read through the keeping too.
#[test]
fn cut_gate_schedule_rule_version_3_activates_and_its_turns_are_the_planners() {
    use chain_exec::consensus::committees;
    use chain_node::driver::draw::advanced;
    use chain_node::driver::join::Reads;
    use chain_node::driver::vote_shell::kept_replay;
    let launch = launch();
    let s23 = with_rule_versions_2_and_3(&launch);
    let turns: Vec<Turns> = (0..NODES).map(|_| Turns::default()).collect();
    let record = |i: usize, d: &mut chain_node::driver::duties::Duties<cut_gate_common::Eng>| {
        let draw = RecordingDraw(turns[i].clone());
        d.planner = Some(Box::new(chain_node::driver::planner::Planner::new(Box::new(draw))));
    };
    let mut net = Net::scheduled(launch.clone(), true, &record, &|_| s23.clone());
    // Each block of slots `from` to `to` came from the node whose plan gave
    // it the slot, and each such slot a plan gave a node has its block.
    let turned = |net: &Net, from: u64, to: u64| {
        let blocks = net.blocks();
        for b in blocks.iter().filter(|b| b.slot >= from && b.slot < to) {
            let e = b.slot / SLOTS_PER_EPOCH;
            let planned = turns[b.from].lock().unwrap().get(&e).is_some_and(|t| t.contains(&b.slot));
            assert!(planned, "slot {}'s block from node {} wasn't its planner's turn", b.slot, b.from);
        }
        for (i, t) in turns.iter().enumerate() {
            for (e, slots) in t.lock().unwrap().iter() {
                for s in slots.iter().filter(|s| **s >= from && **s < to) {
                    let made = blocks.iter().any(|b| b.slot == *s && b.from == i);
                    assert!(made, "node {i}'s planned slot {s} (epoch {e}) has no block from it");
                }
            }
        }
    };
    let a3 = s23.entries()[2].activation_slot;
    let midnight2 = launch.t0_ms + 2 * DAY_MS;
    assert_eq!(net.clock.slot_at(midnight2), a3, "rule version 3's slot is N0 + 2's midnight");
    net.run_to(midnight2 + 14 * EPOCH_MS);
    let blocks = net.blocks();
    let end = blocks.iter().map(|b| b.slot).max().unwrap();
    for b in &blocks {
        let want = s23.rules_at(b.slot).unwrap().version;
        assert_eq!(b.rule_version, want, "the block of slot {}", b.slot);
    }
    let held: std::collections::BTreeSet<u64> = blocks.iter().map(|b| b.slot).collect();
    let empty: Vec<u64> = (a3..end.saturating_sub(SLOTS_PER_EPOCH)).filter(|s| !held.contains(s)).collect();
    assert!(empty.is_empty(), "slots with no block after rule version 3: {empty:?}");
    turned(&net, a3, end.saturating_sub(SLOTS_PER_EPOCH));
    let s = net.snapshots();
    let fin: Vec<u64> = s.iter().map(|x| x.finalized.map_or(0, |c| c.epoch)).collect();
    assert!(fin.iter().all(|e| *e > a3 / SLOTS_PER_EPOCH + 2), "finalized past the activation: {fin:?}");
    // The draw on node 0's head, for the next few epochs' first slots.
    let eng = net.nodes[0].core.chain();
    let next_epoch = (end / SLOTS_PER_EPOCH) + 1;
    let mut windows = 0;
    for e in next_epoch..next_epoch + 4 {
        let slot = e * SLOTS_PER_EPOCH;
        let (got, roster_slot, window) = eng
            .at_head(|parent, inp| {
                advanced(parent, inp, slot, |view, lists| {
                    let at = (slot, parent.slot, parent.root);
                    let (first, again) = kept_replay(view, lists, |v, l| {
                        committees::proposer(v, &cx8(at, inp.sched, inp.bls, l), slot).map(|x| x.key_id)
                    });
                    let d = committees::draw(view, &cx8(at, inp.sched, inp.bls, lists), slot).unwrap();
                    let w = committees::eligibility(view, &cx8(at, inp.sched, inp.bls, lists), slot).unwrap().window;
                    ((first, again), d.roster_slot, w)
                })
                .unwrap()
            })
            .unwrap();
        let (first, again) = got;
        assert!(first.is_ok(), "epoch {e}: the draw: {first:?}");
        assert_eq!(first, again, "epoch {e}: the draw on the kept reads alone");
        assert_eq!(roster_slot, e % 4 == 0, "epoch {e}'s first slot: a roster slot only every 4th epoch");
        windows += usize::from(window.is_some());
    }
    assert_eq!(windows, 4, "14 epochs on, the window is whole for every epoch drawn");
    // Across the next midnight: drawn from the day before's last epoch.
    let midnight3 = midnight2 + DAY_MS;
    let a4 = net.clock.slot_at(midnight3);
    net.run_to(midnight3 - EPOCH_MS);
    let eng = net.nodes[0].core.chain();
    for e in a4 / SLOTS_PER_EPOCH..a4 / SLOTS_PER_EPOCH + 3 {
        let slot = e * SLOTS_PER_EPOCH;
        let (first, again, window) = eng
            .at_head(|parent, inp| {
                advanced(parent, inp, slot, |view, lists| {
                    let at = (slot, parent.slot, parent.root);
                    let (first, again) = kept_replay(view, lists, |v, l| {
                        committees::proposer(v, &cx8(at, inp.sched, inp.bls, l), slot).map(|x| x.key_id)
                    });
                    let w = committees::eligibility(view, &cx8(at, inp.sched, inp.bls, lists), slot).unwrap().window;
                    (first, again, w)
                })
                .unwrap()
            })
            .unwrap();
        assert!(first.is_ok(), "the new day's epoch {e}: {first:?}");
        assert_eq!(first, again, "the new day's epoch {e}: the draw on the kept reads alone");
        let (w0, _) = window.expect("the window is whole across midnight");
        assert!(w0 * SLOTS_PER_EPOCH < a4, "epoch {e}'s window reaches into the day before");
    }
    net.run_to(midnight3 + 4 * EPOCH_MS);
    let held: std::collections::BTreeSet<u64> = net.blocks().iter().map(|b| b.slot).collect();
    let empty: Vec<u64> = (a4 - SLOTS_PER_EPOCH..a4 + 3 * SLOTS_PER_EPOCH).filter(|s| !held.contains(s)).collect();
    assert!(empty.is_empty(), "slots with no block across the next midnight: {empty:?}");
    turned(&net, a4 - SLOTS_PER_EPOCH, a4 + 3 * SLOTS_PER_EPOCH);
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

/// Each node's planner's own turns, by epoch: the slots its last plan of
/// the epoch gave this node's keys.
type Turns = std::sync::Arc<std::sync::Mutex<std::collections::BTreeMap<u64, Vec<u64>>>>;

/// The engine's draw, each plan's own turns recorded.
struct RecordingDraw(Turns);

impl chain_node::driver::planner::Draw<cut_gate_common::Eng> for RecordingDraw {
    fn key(
        &self,
        cx: &chain_node::driver::ports::Cx<'_, cut_gate_common::Eng>,
        head: &chain_tx::hash::B32,
        epoch: u64,
    ) -> chain_node::driver::draw::Drawn<chain_node::driver::planner::Key> {
        chain_node::driver::draw::EngineDraw.key(cx, head, epoch)
    }

    fn plan(
        &self,
        cx: &chain_node::driver::ports::Cx<'_, cut_gate_common::Eng>,
        head: &chain_tx::hash::B32,
        epoch: u64,
        own: &[chain_tx::hash::B32],
    ) -> chain_node::driver::draw::Drawn<chain_node::driver::duties::Plan> {
        let plan = chain_node::driver::draw::EngineDraw.plan(cx, head, epoch, own)?;
        self.0.lock().unwrap().insert(epoch, plan.own_proposals.iter().map(|(s, _)| *s).collect());
        Ok(plan)
    }
}
