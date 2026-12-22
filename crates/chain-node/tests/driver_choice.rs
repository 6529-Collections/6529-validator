//! Fork choice and the bundles' holding as the driver runs them, against
//! the in-memory store and the schedule's clock: the real machines, never a
//! stand-in.
//!
//! - the first start writes fork choice's `Saved` before anything else;
//! - a block's write is made before the driver keeps it, and a crash
//!   between the two restarts consistent: the block comes again and is
//!   added as new, and its mark counts once;
//! - the holding's file is written before its marks reach fork choice, and
//!   a restart takes the unions' marks from it;
//! - a day leaves the fault window on the clock, with no new head;
//! - network votes that wait are offered again, a bounded number;
//! - a restart too long after the last is refused, and blocks with no
//!   write are damage;
//! - a restart under a release checks that the store's finalized chain,
//!   read from its block records below the blocks fork choice is handed,
//!   passes through the release block, and blocks after a release block
//!   finality passed are added;
//! - a restart from the disk store reads fork choice's marks back as they
//!   were written, a day's union marks among them;
//! - the release fork choice takes is written, and reads back whole from
//!   the disk store after a restart.

mod driver_common;

use chain_node::driver::chain::Moved;
use chain_node::driver::choice::{stored_release, Choice, Opened, Orders, StartError, MAX_WAITING};
use chain_node::sm::bundles::hold::{Status, Variant};
use chain_node::sm::forkchoice::{
    ChainCheckpoint, ChainVote, Head, Mark, NewBlock, Release, Restore, Roster, SlotClock, Vote, VoteOutcome,
};
use chain_node::store::disk::DiskStore;
use chain_node::store::BlockRecord;
use chain_node::store::{Blob, Store};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use driver_common::{clock, named, Logged, Write, DAY0, T0};

fn anchor() -> B32 {
    named("anchor")
}

fn cp0() -> ChainCheckpoint {
    ChainCheckpoint { epoch: 0, root: anchor() }
}

fn slot_ms(slot: u64) -> u64 {
    clock().slot_start(slot)
}

/// The anchor as the engine's open gives it.
fn anchor_block() -> NewBlock {
    NewBlock { root: anchor(), slot: 0, arrival_ms: T0, ..NewBlock::default() }
}

fn block(name: &str, slot: u64, parent: B32, faults: Vec<Vec<B32>>) -> NewBlock {
    NewBlock { root: named(name), slot, parent, arrival_ms: slot_ms(slot), faults, ..NewBlock::default() }
}

fn keys() -> Vec<B32> {
    (0..4).map(|i| named(&format!("key {i}"))).collect()
}

fn roster() -> Roster {
    Roster { w: 4, slots_per_epoch: 8, slices: keys().into_iter().map(|k| (k, 1)).collect() }
}

/// Starts both machines and gives fork choice the anchor's roster, as the
/// driver does with the engine's `weights`.
fn start<S: Store + ?Sized>(store: &mut S, opened: Opened, now_ms: u64) -> (Choice, Orders) {
    let (mut ch, o) = Choice::open(anchor(), opened, None, now_ms, clock(), store).expect("a start");
    let mut all = o.clone();
    for cp in &o.weights {
        let w = ch.weights(*cp, roster(), store).unwrap();
        if let Some(root) = w.head {
            ch.head_moved(root, Moved::default(), store).unwrap();
        }
        all.head = w.head;
    }
    (ch, all)
}

/// A block through fork choice, kept if added: the engine's half the test
/// plays is a list of the roots kept.
fn add(ch: &mut Choice, store: &mut Logged, kept: &mut Vec<NewBlock>, b: NewBlock) -> Orders {
    let o = ch.block(b.clone(), store).unwrap();
    if o.keep.contains(&b.root) {
        kept.push(b);
    }
    if let Some(root) = o.head {
        ch.head_moved(root, Moved::default(), store).unwrap();
    }
    o
}

fn variant(day: u64, marks: &[B32]) -> Variant {
    Variant {
        pair: (named("vote a"), named("vote b")),
        root: named("bundle"),
        weights: marks.iter().map(|k| (*k, 5)).collect(),
        marks: marks.iter().copied().collect(),
        early_slot: 1,
        early_day: day,
        day,
        bytes: 100,
    }
}

fn equivocators(ch: &Choice) -> Vec<B32> {
    ch.fc().equivocators().collect()
}

#[test]
fn the_first_start_writes_before_anything_else() {
    let mut store = Logged::new();
    let (ch, o) = Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut store).unwrap();
    assert_eq!(store.writes, [Write::Saved]);
    assert_eq!(o.weights, [cp0()]);
    assert_eq!(o.head, None, "no head before the anchor's roster");
    assert_eq!(ch.fc().head(), Head::NoWeights(cp0()));
    assert_eq!(store.saved().map(|s| s.time_ms), Some(T0 + 1));

    let (ch, o) = start(&mut Logged::new(), Opened::default(), T0 + 1);
    assert_eq!(o.head, Some(anchor()));
    assert_eq!(ch.head(), Some(anchor()));
}

#[test]
fn a_block_is_written_before_it_is_kept() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(1), &mut store).unwrap();
    let k = keys()[0];
    let before = store.writes.len();
    let o = ch.block(block("b1", 1, anchor(), vec![vec![k]]), &mut store).unwrap();
    // The write holding the block's mark is made; the keep is the
    // driver's next call.
    assert_eq!(o.keep, [named("b1")]);
    assert_eq!(store.writes[before..], [Write::Saved]);
    assert_eq!(store.saved().unwrap().marks, Some(vec![(k, Mark::Block(named("b1")))]));
    assert_eq!(o.head, Some(named("b1")));
    assert_eq!(equivocators(&ch), [k]);
}

#[test]
fn a_crash_between_the_write_and_the_keep_restarts_consistent() {
    let k = keys()[0];
    let b1 = block("b1", 1, anchor(), vec![vec![k]]);
    let b2 = block("b2", 2, named("b1"), Vec::new());
    let now = slot_ms(3);

    // No crash: both blocks kept.
    let mut a_store = Logged::new();
    let (mut a, _) = start(&mut a_store, Opened::default(), T0 + 1);
    a.tick(now, &mut a_store).unwrap();
    let mut a_kept = vec![anchor_block()];
    add(&mut a, &mut a_store, &mut a_kept, b1.clone());
    add(&mut a, &mut a_store, &mut a_kept, b2.clone());
    assert_eq!(a_kept.len(), 3);

    // A crash after b1's write, before its keep: the disk holds the write
    // and not the block.
    let mut b_store = Logged::new();
    let (mut b, _) = start(&mut b_store, Opened::default(), T0 + 1);
    b.tick(now, &mut b_store).unwrap();
    let o = b.block(b1.clone(), &mut b_store).unwrap();
    assert_eq!(o.keep, [b1.root]);
    assert_eq!(b_store.writes.last(), Some(&Write::Saved));
    let mut disk = b_store.crash_after(b_store.writes.len());
    drop(b);

    // The restart: the engine's open gives the anchor alone, and b1's mark
    // becomes a network mark made at the restart.
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (mut b, _) = start(&mut disk, opened, now);
    assert_eq!(equivocators(&b), [k], "marked across the crash");
    let mut b_kept = vec![anchor_block()];
    // The block comes again, from the network or sync, and is added as
    // new; then the next.
    let o = add(&mut b, &mut disk, &mut b_kept, b1.clone());
    assert_eq!(o.keep, [b1.root]);
    add(&mut b, &mut disk, &mut b_kept, b2.clone());

    // The same store as with no crash, the key marked once in effect.
    assert_eq!(b_kept, a_kept);
    assert_eq!(b.fc().head(), a.fc().head());
    assert_eq!(b.fc().head(), Head::Block(b2.root));
    assert_eq!(b.fc().justified(), a.fc().justified());
    assert_eq!(b.fc().finalized(), a.fc().finalized());
    let blocks = |c: &Choice| c.fc().blocks().collect::<Vec<_>>();
    assert_eq!(blocks(&b), blocks(&a));
    assert_eq!(equivocators(&b), equivocators(&a));
    assert_eq!(b.fc().weights(&clock()), a.fc().weights(&clock()));
    // On disk, the restart's network mark beside the block's own: 8.8's
    // rule for a block a restart no longer holds.
    let epoch = clock().epoch(3);
    assert_eq!(a_store.saved().unwrap().marks, Some(vec![(k, Mark::Block(b1.root))]));
    assert_eq!(disk.saved().unwrap().marks, Some(vec![(k, Mark::Block(b1.root)), (k, Mark::Network(epoch))]));
}

#[test]
fn the_holding_is_written_before_its_marks_reach_fork_choice() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let k = keys()[1];
    let before = store.writes.len();
    let o = ch.variant(variant(DAY0, &[k]), &mut store).unwrap();
    assert_eq!(o.statuses, [(named("bundle"), Status::Held)]);
    assert_eq!(store.writes[before..], [Write::Blob(Blob::Holding), Write::Saved]);
    assert_eq!(equivocators(&ch), [k]);

    // A crash after the holding's write and before fork choice's: the
    // restart takes the union's marks from the holding.
    let mut disk = store.crash_after(before + 1);
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (back, o) = start(&mut disk, opened, slot_ms(2));
    assert_eq!(equivocators(&back), [k]);
    // The bundle's bytes were never stored: the restart deletes the entry,
    // keeps the union, and fetches a variant again.
    assert_eq!(o.refetch, [((named("vote a"), named("vote b")), vec![named("bundle")])]);
    assert!(disk.writes.contains(&Write::DeleteBlob(Blob::Bundle(named("bundle")))));
}

#[test]
fn a_day_leaves_the_window_on_the_clock_with_no_new_head() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let k = keys()[3];
    ch.variant(variant(DAY0, &[k]), &mut store).unwrap();
    // Day DAY0 is in the window through day DAY0 + 5 (faultWindowDays 5).
    let out = (DAY0 + 6) * DAY_MS;
    ch.tick(out - 1, &mut store).unwrap();
    assert_eq!(equivocators(&ch), [k]);
    assert_eq!(ch.head(), Some(anchor()), "no new head");
    let before = store.writes.len();
    ch.tick(out, &mut store).unwrap();
    assert_eq!(equivocators(&ch), Vec::<B32>::new(), "the union's mark ended on the clock");
    assert!(!ch.hold().marks().contains_key(&DAY0));
    // The clock's write, then the holding's, then fork choice's without
    // the mark, then the record's bundle let go.
    let bundle = Blob::Bundle(named("bundle"));
    assert_eq!(
        store.writes[before..],
        [Write::Saved, Write::Blob(Blob::Holding), Write::Saved, Write::DeleteBlob(bundle)]
    );
    assert_eq!(store.saved().unwrap().marks, Some(Vec::new()));
    // A restart from there doesn't bring the mark back.
    let mut disk = store.crash_after(store.writes.len());
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (back, _) = start(&mut disk, opened, out);
    assert_eq!(equivocators(&back), Vec::<B32>::new());
}

#[test]
fn a_day_out_of_the_window_at_a_restart_leaves_at_once() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let k = keys()[3];
    ch.variant(variant(DAY0, &[k]), &mut store).unwrap();
    let mut disk = store.crash_after(store.writes.len());
    // Down past the day's window, within 2.7's age bound.
    let later = (DAY0 + 6) * DAY_MS + 1;
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (back, _) = start(&mut disk, opened, later);
    assert_eq!(equivocators(&back), Vec::<B32>::new());
    assert!(back.hold().marks().is_empty());
}

fn vote(slot: u64, head: B32, key: B32) -> Vote {
    let vote = ChainVote { slot, head, source: cp0(), target: cp0(), roster_root: [0; 32] };
    Vote { vote, keys: vec![key] }
}

#[test]
fn votes_that_wait_are_offered_again() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let k = keys()[0];
    // Its head unknown: it waits for a block.
    let o = ch.vote(vote(1, named("b1"), k), &mut store).unwrap();
    assert!(matches!(o.votes[..], [VoteOutcome::Waits(_)]), "{:?}", o.votes);
    assert_eq!(ch.waiting(), 1);
    let mut kept = Vec::new();
    let o = add(&mut ch, &mut store, &mut kept, block("b1", 1, anchor(), Vec::new()));
    assert_eq!(o.votes, [VoteOutcome::Applied]);
    assert_eq!(ch.waiting(), 0);
    assert_eq!(ch.fc().latest().get(&k).map(|l| l.head), Some(named("b1")));

    // Its slot the current one: it waits for the next slot.
    let o = ch.vote(vote(2, named("b1"), keys()[1]), &mut store).unwrap();
    assert!(matches!(o.votes[..], [VoteOutcome::Waits(_)]));
    let o = ch.tick(slot_ms(3), &mut store).unwrap();
    assert_eq!(o.votes, [VoteOutcome::Applied]);
    assert_eq!(ch.waiting(), 0);
}

#[test]
fn the_votes_held_are_bounded() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let mut dropped = 0;
    for i in 0..=MAX_WAITING {
        let o = ch.vote(vote(1, named(&format!("unknown {i}")), keys()[0]), &mut store).unwrap();
        dropped += o.waits_dropped;
    }
    assert_eq!((ch.waiting(), dropped), (MAX_WAITING, 1));
}

#[test]
fn a_restart_too_long_after_the_last_is_refused() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut store).unwrap();
    let mut disk = store.crash_after(store.writes.len());
    // Version 1's bound: leaseMs less activeWindowMs, 6 days.
    let later = slot_ms(2) + 6 * DAY_MS;
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    match Choice::open(anchor(), opened, None, later, clock(), &mut disk) {
        Err(StartError::Restore(Restore::TooOld { bound_ms, .. })) => assert_eq!(bound_ms, 6 * DAY_MS),
        other => panic!("{:?}", other.map(|(_, o)| o)),
    }
    // A day less starts.
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    assert!(Choice::open(anchor(), opened, None, later - DAY_MS, clock(), &mut disk).is_ok());
}

/// 8.8's restart under a release (CHAIN-SPEC 2.7), through the driver. The
/// chain: a (slot 1) and b (slot 2) on the anchor, then x (8), y (9),
/// w (16) and v (24), v finalizing (1, x); z (slot 1) is another branch on
/// the anchor that the store holds as valid. The engine hands fork choice
/// x and the blocks above it; the driver reads the chain below x from the
/// store's records for the release check.
/// - While the store lacks b's record, a gap in its finalized chain, a
///   release at a is refused at b: the store is damaged, and the chain is
///   fetched again.
/// - A release at a, two blocks below finalized's: the restart starts, and
///   a new block on v is added. Before the fix to reason 6 it was refused:
///   the walk from it ends at b, finalized's parent, never at a.
/// - A release at z: the store's finalized chain leaves it, and the restart
///   is refused, `OffRelease`, at a.
/// - A release at w, after finalized's block, finalized on its chain: the
///   restart starts, and reason 6 checks the blocks to come.
/// - A release at slot 16 on z's branch, after finalized's block, finalized
///   off its chain: refused at x, finalized's own block, since no block of
///   the release chain could be added.
#[test]
fn a_restart_under_a_release_checks_the_finalized_chain_on_disk() {
    let mut store = Logged::new();
    let (mut ch, _) = Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut store).unwrap();
    let cp = |epoch: u64, name: &str| ChainCheckpoint { epoch, root: named(name) };
    let with = |b: NewBlock, j: ChainCheckpoint, f: ChainCheckpoint| NewBlock {
        justified: j,
        finalized: f,
        unrealized_justified: j,
        unrealized_finalized: f,
        ..b
    };
    let record = |b: &NewBlock, height: u64| BlockRecord {
        root: b.root,
        parent: b.parent,
        slot: b.slot,
        height,
        day: 0,
        beside: Default::default(),
    };
    let mut kept = Vec::new();
    for (height, (b, j, f)) in [
        (block("a", 1, anchor(), vec![]), cp0(), cp0()),
        (block("b", 2, named("a"), vec![]), cp0(), cp0()),
        (block("x", 8, named("b"), vec![]), cp0(), cp0()),
        (block("y", 9, named("x"), vec![]), cp(1, "x"), cp0()),
        (block("w", 16, named("y"), vec![]), cp(1, "x"), cp0()),
        (block("v", 24, named("w"), vec![]), cp(2, "w"), cp(1, "x")),
    ]
    .into_iter()
    .enumerate()
    {
        ch.tick(b.arrival_ms, &mut store).unwrap();
        let b = with(b, j, f);
        if b.root != named("b") {
            store.put_block(&record(&b, height as u64 + 1), &[height as u8]).unwrap();
        }
        add(&mut ch, &mut store, &mut kept, b);
    }
    store.put_block(&record(&block("z", 1, anchor(), vec![]), 1), &[9]).unwrap();
    assert_eq!(ch.fc().finalized(), cp(1, "x"));
    let above: Vec<NewBlock> = kept.iter().filter(|b| b.slot >= 8).cloned().collect();
    // The release chain's roots with their slots: the blocks' above, the
    // release block's its own.
    let slot_of = |n: &str| match n {
        "a" | "z" => 1,
        "b" => 2,
        "x" => 8,
        "y" => 9,
        _ => 16,
    };
    let release_on = |name: &str, slot: u64, epoch: u64, chain: &[&str]| Release {
        epoch,
        root: named(name),
        slot,
        chain: chain.iter().map(|n| (named(n), if *n == name { slot } else { slot_of(n) })).collect(),
    };
    let release = |name: &str, slot: u64, epoch: u64| release_on(name, slot, epoch, &[name]);
    let now = slot_ms(25);
    let open = |store: &mut Logged, r: Release| {
        let opened = Opened { saved: store.saved(), blocks: above.clone() };
        Choice::open(anchor(), opened, Some(r), now, clock(), store)
    };

    // A gap: b's record missing, the walk ends at b.
    match open(&mut store, release("a", 1, 0)) {
        Err(StartError::Restore(Restore::OffRelease { at, held, .. })) => assert_eq!((at, held), (named("b"), false)),
        other => panic!("{:?}", other.map(|(_, o)| o)),
    }
    store.put_block(&record(&block("b", 2, named("a"), vec![]), 2), &[1]).unwrap();

    // On the chain: it starts, and a block on v is added.
    let (mut ch, _) = open(&mut store, release("a", 1, 0)).expect("a release on the finalized chain");
    let mut kept = Vec::new();
    ch.tick(slot_ms(25), &mut store).unwrap();
    let o = add(&mut ch, &mut store, &mut kept, with(block("u", 25, named("v"), vec![]), cp(2, "w"), cp(1, "x")));
    assert!(o.keep.contains(&named("u")), "a block after the release block finality passed: {o:?}");

    // Off the chain: refused at a, the finalized chain's block at slot 1.
    match open(&mut store, release("z", 1, 0)) {
        Err(StartError::Restore(Restore::OffRelease { finalized_epoch, release_epoch, release_slot, at, held })) => {
            assert_eq!((finalized_epoch, release_epoch, release_slot, at, held), (1, 0, 1, named("a"), true));
        }
        other => panic!("{:?}", other.map(|(_, o)| o)),
    }

    // After finalized's block, finalized on its chain: it starts, and
    // reason 6 still checks the blocks to come.
    assert!(open(&mut store, release_on("w", 16, 2, &["a", "b", "x", "y", "w"])).is_ok());
    // After finalized's block, finalized off its chain: refused at x.
    match open(&mut store, release_on("q", 16, 2, &["z", "q"])) {
        Err(StartError::Restore(Restore::OffRelease { at, held, .. })) => assert_eq!((at, held), (named("x"), true)),
        other => panic!("{:?}", other.map(|(_, o)| o)),
    }
}

/// 8.8's restart drop, through the driver: a restart under a newer release
/// whose block is after finalized's slot drops the held blocks at or after
/// that slot whose ancestor there isn't the release block. Blocks a (slot 1)
/// and b (slot 2) on it, b marking key 0, nothing finalized past the anchor;
/// the release's block is c, at slot 2 on the anchor. b goes, a stays, and
/// b's mark becomes a network mark, so the key stays marked.
#[test]
fn a_restart_under_a_newer_release_drops_the_held_blocks_off_its_chain() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    let k = keys()[0];
    let mut kept = Vec::new();
    ch.tick(slot_ms(2), &mut store).unwrap();
    add(&mut ch, &mut store, &mut kept, block("a", 1, anchor(), vec![]));
    add(&mut ch, &mut store, &mut kept, block("b", 2, named("a"), vec![vec![k]]));
    assert_eq!(equivocators(&ch), [k]);
    let release = Release { epoch: 0, root: named("c"), slot: 2, chain: [(named("c"), 2)].into_iter().collect() };
    let opened = Opened { saved: store.saved(), blocks: [vec![anchor_block()], kept.clone()].concat() };
    let (back, _) = Choice::open(anchor(), opened, Some(release), slot_ms(3), clock(), &mut store).expect("a start");
    let held: Vec<B32> = back.fc().blocks().map(|(r, _)| r).collect();
    assert!(held.contains(&named("a")) && !held.contains(&named("b")), "{held:?}");
    assert_eq!(equivocators(&back), [k]);
    let marks = store.saved().and_then(|s| s.marks).unwrap_or_default();
    assert!(matches!(marks[..], [(key, Mark::Network(_))] if key == k), "{marks:?}");
}

#[test]
fn blocks_or_unions_with_no_write_are_damage() {
    let mut store = Logged::new();
    let opened = Opened { saved: None, blocks: vec![anchor_block(), block("b1", 1, anchor(), Vec::new())] };
    assert!(matches!(Choice::open(anchor(), opened, None, T0 + 1, clock(), &mut store), Err(StartError::Unwritten)));

    // A holding with marks and no fork choice write.
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    ch.variant(variant(DAY0, &[keys()[0]]), &mut store).unwrap();
    let mut disk = store.crash_after(store.writes.len());
    let mut bare = Logged::new();
    bare.put_blob(Blob::Holding, &disk.blob(Blob::Holding).unwrap().unwrap()).unwrap();
    assert!(matches!(
        Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut bare),
        Err(StartError::Unwritten)
    ));
    // With its write, it starts.
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    assert!(Choice::open(anchor(), opened, None, T0 + 1, clock(), &mut disk).is_ok());
}

#[test]
fn a_damaged_holding_refuses_the_start() {
    let mut store = Logged::new();
    let (_, _) = start(&mut store, Opened::default(), T0 + 1);
    store.put_blob(Blob::Holding, b"not a holding").unwrap();
    let opened = Opened { saved: store.saved(), blocks: vec![anchor_block()] };
    assert!(matches!(Choice::open(anchor(), opened, None, T0 + 1, clock(), &mut store), Err(StartError::Holding(_))));
}

#[test]
fn a_restart_from_the_disk_store_keeps_fork_choices_union_marks() {
    // Fork choice on the disk store: a day's union marks two keys (U1's
    // Mark::Union), and fork choice writes its file. The store is closed
    // and opened again, as a node restarts: its file holds the same marks,
    // the union's among them, and fork choice opened from it counts the
    // same equivocators. Dropping the union marks on the way through the
    // disk loses both keys.
    let d = std::env::temp_dir().join(format!("chain-node-union-marks-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let mut disk = DiskStore::open(&d).unwrap();
    let (mut ch, _) = start(&mut disk, Opened::default(), T0 + 1);
    ch.tick(slot_ms(2), &mut disk).unwrap();
    let (k1, k2) = (keys()[1], keys()[2]);
    ch.variant(variant(DAY0, &[k1, k2]), &mut disk).unwrap();
    let mut both = vec![k1, k2];
    both.sort();
    assert_eq!(equivocators(&ch), both);
    let before = disk.saved().unwrap();
    let marks = before.marks.clone().expect("fork choice's marks");
    assert!(marks.contains(&(k1, Mark::Union(DAY0))) && marks.contains(&(k2, Mark::Union(DAY0))), "{marks:?}");
    drop((ch, disk));
    let mut disk = DiskStore::open(&d).unwrap();
    assert_eq!(disk.saved().unwrap(), before, "the same file, marks and all");
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (back, _) = start(&mut disk, opened, slot_ms(2));
    assert_eq!(equivocators(&back), both);
    drop((back, disk));
    let _ = std::fs::remove_dir_all(&d);
}

/// Fork choice finalizes past the head before it has the weights to pick a
/// new one (Head::NoWeights): the head the driver last gave the engine
/// would be below the finalized checkpoint, while the engine's finalize
/// has already moved the engine's own head to the finalized block
/// (`Tree::finalize`). `Choice` orders that block as the head with the
/// finalization, so `head()`, which the chain-status answer reads beside
/// the finalized checkpoint, never names a block below it; once the
/// weights come, fork choice's head takes over. Without the order the
/// head stays on x, at slot 8, while w (16) and then v (24) finalize: a
/// devnet node catching up across a day answered a peer's status so and
/// was charged for it.
#[test]
fn a_finalization_past_the_head_without_weights_moves_the_head_to_it() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    let mut kept = Vec::new();
    let cp = |epoch: u64, name: &str| ChainCheckpoint { epoch, root: named(name) };
    let with = |b: NewBlock, j: ChainCheckpoint, f: ChainCheckpoint| NewBlock {
        justified: j,
        finalized: f,
        unrealized_justified: j,
        unrealized_finalized: f,
        ..b
    };
    let mut step = |ch: &mut Choice, store: &mut Logged, b: NewBlock| {
        let t = ch.tick(b.arrival_ms, store).unwrap();
        assert!(t.illegal.is_empty() && t.head.is_none(), "{t:?}");
        add(ch, store, &mut kept, b)
    };
    step(&mut ch, &mut store, with(block("a", 1, anchor(), vec![]), cp0(), cp0()));
    step(&mut ch, &mut store, with(block("x", 8, named("a"), vec![]), cp0(), cp0()));
    assert_eq!(ch.head(), Some(named("x")));
    // Epoch 1's checkpoint justified: its roster isn't given, so no head.
    let o = step(&mut ch, &mut store, with(block("y", 9, named("x"), vec![]), cp(1, "x"), cp0()));
    assert_eq!((o.head, ch.fc().head()), (None, Head::NoWeights(cp(1, "x"))));
    step(&mut ch, &mut store, with(block("w", 16, named("y"), vec![]), cp(1, "x"), cp0()));
    // x finalizes: the head on it stays.
    let o = step(&mut ch, &mut store, with(block("v", 24, named("w"), vec![]), cp(2, "w"), cp(1, "x")));
    assert_eq!((o.finalize, o.head, ch.head()), (Some(cp(1, "x")), None, Some(named("x"))));
    // w finalizes past the head on x: w is ordered as the head.
    let o = step(&mut ch, &mut store, with(block("u", 32, named("v"), vec![]), cp(3, "v"), cp(2, "w")));
    assert_eq!((o.finalize, o.head, ch.head()), (Some(cp(2, "w")), Some(named("w")), Some(named("w"))));
    assert!(matches!(ch.fc().head(), Head::NoWeights(_)));
    let o = step(&mut ch, &mut store, with(block("t", 40, named("u"), vec![]), cp(4, "u"), cp(3, "v")));
    assert_eq!((o.head, ch.head()), (Some(named("v")), Some(named("v"))));
    // The weights come: fork choice's head takes over, above the finalized v.
    let w = ch.weights(cp(4, "u"), roster(), &mut store).unwrap();
    let head = w.head.expect("a head once the weights come");
    ch.head_moved(head, Moved::default(), &mut store).unwrap();
    assert_eq!(ch.head(), Some(named("t")));
}

/// The same with the head on a side branch off x, which the finalization
/// at w prunes: a head that isn't the finalized block's ancestor goes to
/// the finalized block too. A choice with no head
/// given yet, as after a restart, orders none: the engine's head is its
/// own, and the status answer gives the finalized block.
#[test]
fn a_finalization_that_prunes_the_heads_branch_moves_the_head_to_it() {
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    let mut kept = Vec::new();
    let cp = |epoch: u64, name: &str| ChainCheckpoint { epoch, root: named(name) };
    let with = |b: NewBlock, j: ChainCheckpoint, f: ChainCheckpoint| NewBlock {
        justified: j,
        finalized: f,
        unrealized_justified: j,
        unrealized_finalized: f,
        ..b
    };
    let mut now = T0 + 1;
    let mut step = |ch: &mut Choice, store: &mut Logged, b: NewBlock| {
        now = now.max(b.arrival_ms);
        let t = ch.tick(now, store).unwrap();
        assert!(t.illegal.is_empty(), "{t:?}");
        add(ch, store, &mut kept, b)
    };
    step(&mut ch, &mut store, with(block("a", 1, anchor(), vec![]), cp0(), cp0()));
    step(&mut ch, &mut store, with(block("x", 8, named("a"), vec![]), cp0(), cp0()));
    // The side branch: s at slot 20 on x, the head while epoch 0's roster
    // weighs.
    step(&mut ch, &mut store, with(block("s", 20, named("x"), vec![]), cp0(), cp0()));
    assert_eq!(ch.head(), Some(named("s")));
    // The main branch from x justifies epoch 1 without its roster given.
    step(&mut ch, &mut store, with(block("y", 21, named("x"), vec![]), cp(1, "x"), cp0()));
    step(&mut ch, &mut store, with(block("w", 24, named("y"), vec![]), cp(1, "x"), cp0()));
    step(&mut ch, &mut store, with(block("v", 32, named("w"), vec![]), cp(3, "w"), cp(1, "x")));
    assert_eq!(ch.head(), Some(named("s")), "x finalized: s descends from it");
    let o = step(&mut ch, &mut store, with(block("u", 40, named("v"), vec![]), cp(4, "v"), cp(3, "w")));
    assert_eq!(o.finalize, Some(cp(3, "w")));
    assert_eq!((o.head, ch.head()), (Some(named("w")), Some(named("w"))), "s, on a pruned branch, gives way");

    // No head given yet: nothing is ordered with a finalization.
    let mut fresh = Logged::new();
    let (mut ch, _) = Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut fresh).unwrap();
    let mut kept = Vec::new();
    for (b, j, f) in [
        (block("a", 1, anchor(), vec![]), cp0(), cp0()),
        (block("x", 8, named("a"), vec![]), cp0(), cp0()),
        (block("y", 9, named("x"), vec![]), cp(1, "x"), cp0()),
        (block("w", 16, named("y"), vec![]), cp(1, "x"), cp0()),
        (block("v", 24, named("w"), vec![]), cp(2, "w"), cp(1, "x")),
    ] {
        ch.tick(b.arrival_ms, &mut fresh).unwrap();
        let o = add(&mut ch, &mut fresh, &mut kept, with(b, j, f));
        assert_eq!(o.head, None, "no weights given, no head");
    }
    assert_eq!(ch.head(), None);
}

/// The release fork choice takes (2.7, hook 9) is written (`Blob::Release`):
/// at a first start given one, and when sync's walk ends after it. It reads
/// back whole (`stored_release`), from the disk store after it is closed
/// and opened again too, so a restart while the walked chain comes in takes
/// it again. A late release, fork choice holding a block, is refused and
/// not written; bytes that don't read are no release.
#[test]
fn the_release_fork_choice_takes_is_written_and_read_back() {
    let r = Release {
        epoch: 2,
        root: named("r"),
        slot: 16,
        chain: [(named("a"), 1), (named("r"), 16)].into_iter().collect(),
    };
    let mut store = Logged::new();
    let (ch, _) = Choice::open(anchor(), Opened::default(), Some(r.clone()), T0 + 1, clock(), &mut store).unwrap();
    assert_eq!(ch.fc().release(), Some(&r));
    assert_eq!(stored_release(&store), Some(r.clone()), "a first start given it");
    let mut store = Logged::new();
    let (mut ch, _) = Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut store).unwrap();
    assert_eq!(stored_release(&store), None);
    ch.release(r.clone(), &mut store).unwrap();
    assert_eq!(stored_release(&store), Some(r.clone()), "the walk's end");
    store.put_blob(Blob::Release, &[2, 0]).unwrap();
    assert_eq!(stored_release(&store), None, "bytes that don't read");
    // Version 1, roots without their slots, never shipped: refused.
    let mut v1 = chain_node::driver::choice::release_bytes(&r);
    v1[0] = 1;
    v1.truncate(49);
    v1.extend_from_slice(&named("a"));
    store.put_blob(Blob::Release, &v1).unwrap();
    assert_eq!(stored_release(&store), None, "version 1");
    let mut store = Logged::new();
    let (mut ch, _) = start(&mut store, Opened::default(), T0 + 1);
    let b = block("a", 1, anchor(), vec![]);
    ch.tick(b.arrival_ms, &mut store).unwrap();
    add(&mut ch, &mut store, &mut Vec::new(), b);
    ch.release(r.clone(), &mut store).unwrap();
    assert_eq!((ch.fc().release(), stored_release(&store)), (None, None), "a late release");
    let d = std::env::temp_dir().join(format!("chain-node-release-blob-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let mut disk = DiskStore::open(&d).unwrap();
    let (mut ch, _) = Choice::open(anchor(), Opened::default(), None, T0 + 1, clock(), &mut disk).unwrap();
    ch.release(r.clone(), &mut disk).unwrap();
    drop((ch, disk));
    let disk = DiskStore::open(&d).unwrap();
    assert_eq!(stored_release(&disk), Some(r), "from the disk store, opened again");
    drop(disk);
    let _ = std::fs::remove_dir_all(&d);
}
