//! A gossip copy that comes before its slot began, on the engine itself:
//! the engine holds it for its slot (P61 2.8's buffer, the engine's own,
//! unchanged), and the network still waits for the copy's verdict (P53
//! 8.2: gossipsub keeps the message until then, within its verdict time).
//! The driver holds back the engine's Ignore for holding it and offers the
//! copy to the engine again once the slot began and the engine judged it,
//! so the verdict that goes out is the engine's on the copy at its slot's
//! start, and an Accept forwards the block then. Before, the Ignore went
//! out at once, no relay forwarded a block that came early, and the
//! validators behind the relays took it by sync, after their backup's
//! block (mainnet, 26 to 28 November 2026).
//!
//! The test chain's logs clock, with rule versions 2, 3 and 4 from slots
//! 4, 8 and 12 and rule version 4's backupDelayMs 15,000 (blockSendMs 500,
//! so the backup's floor is 14,500 ms into its slot), as in
//! `driver_backup.rs`. The network stand-in waits 2,000 ms for each
//! verdict, as a node's hosts do for a block; the driver leaves a quarter
//! of that for the pass and the copy check, so a copy is held for a slot
//! that begins up to 1,500 ms after it came.
//!
//! These tests don't build on draft A, which has none of the interfaces
//! they use. Their must-fail runs are two mutations of this driver, kept as
//! local commits: (a) no verdict held (`HELD_VERDICTS_MAX` 0, and
//! `hold_early` always giving Ignore), draft A's behaviour, and (b) the
//! floor's wait for a backup's copy held for its slot dropped.
//!
//! (a) fails 13: `an_early_copy_keeps_its_verdict_for_its_slot_and_is_accepted_there`,
//! `an_early_copy_waiting_for_its_parent_is_ignored_at_its_slots_start`,
//! `an_early_copy_found_invalid_is_ignored_at_its_slots_start`,
//! `early_copies_of_one_root_get_accept_and_reject_at_its_slots_start`,
//! `an_early_copy_the_engine_lets_go_is_ignored_at_once`,
//! `a_held_verdict_whose_time_runs_out_before_its_slot_is_ignored`,
//! `at_most_four_verdicts_wait_for_a_peer_and_sixteen_in_all`,
//! `an_early_backup_copy_keeps_its_verdict_for_its_floor`,
//! `an_early_backup_copy_is_not_forwarded_before_its_floor`,
//! `the_engine_letting_a_forged_copy_go_leaves_the_genuine_ones_verdict`,
//! `the_slots_proposer_copy_on_the_head_goes_first_for_a_place`,
//! `an_early_copy_waiting_for_a_tdh_day_past_its_check_is_ignored_at_its_slots_start`
//! and `a_lone_forged_copy_is_rejected_at_its_slots_start`. It passes the
//! four whose behaviour draft A shares:
//! `a_copy_too_early_for_its_verdict_time_is_ignored_at_once`,
//! `a_copy_two_slots_ahead_is_ignored_at_once`,
//! `a_copy_late_in_its_own_slot_has_its_verdict_at_once` and
//! `a_copys_header_gives_its_slot_root_and_key`.
//!
//! (b) fails 1: `an_early_backup_copy_is_not_forwarded_before_its_floor`,
//! whose relay then accepts and forwards the backup's copy at the slot's
//! start.

mod driver_common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chain_block::testing::{
    authorization, genesis, holder_of, sched, tdh_day_with, tdh_lists_of, validator, validator_wallets, Body,
    Chain as TestChain, Keyed, Owned, N0,
};
use chain_exec::consensus::RosterEntry;
use chain_node::driver::chain::Gossip;
use chain_node::driver::clock::Time;
use chain_node::driver::inbox::{Caps, Peer, Received, Ticket};
use chain_node::driver::ports::NetPort;
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::{Head, SlotClock};
use chain_node::store::{Known, Store};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{Entry, Schedule};
use driver_common::{Logged, SetTime};

type Eng = Engine<Logged, Peer>;

/// How long the network stand-in waits for a verdict.
const WAIT_MS: u64 = 2_000;

fn backup_schedule() -> Schedule {
    schedule_with_backup_delay(15_000)
}

/// The test chain's schedule with rule version 4's backupDelayMs `ms`.
fn schedule_with_backup_delay(ms: u32) -> Schedule {
    let e = |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| {
        Entry::new(version, params, 4 * day, chain_block::testing::T0 + day * DAY_MS)
    };
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, ms.to_be_bytes().to_vec())];
    sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)])
}

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// This node's own TDH day, one day alone.
struct DayOnly(Arc<OwnDay>);

impl Daily for DayOnly {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        (day == self.0.item.cycle_day).then(|| self.0.clone())
    }
}

/// The network as the driver sees it: each ticket waits [`WAIT_MS`] from
/// its copy's receipt; a verdict in time is the one the hosts act on, and
/// one after it changes nothing (the bridge's `Tickets`).
#[derive(Default)]
struct Book {
    due: BTreeMap<Ticket, u64>,
    /// Each verdict given: its ticket, the verdict, when, and whether the
    /// network still waited for it.
    verdicts: Vec<(Ticket, Gossip, u64, bool)>,
}

#[derive(Clone)]
struct Net {
    book: Arc<Mutex<Book>>,
    time: Arc<SetTime>,
}

impl NetPort for Net {
    fn verdict(&mut self, ticket: Ticket, verdict: Gossip) {
        let now = self.time.now_ms();
        let mut b = self.book.lock().unwrap();
        let live = b.due.remove(&ticket).is_some_and(|d| now < d);
        b.verdicts.push((ticket, verdict, now, live));
    }

    fn verdict_due_ms(&mut self, ticket: Ticket) -> Option<u64> {
        let now = self.time.now_ms();
        self.book.lock().unwrap().due.get(&ticket).copied().filter(|d| now < *d)
    }

    fn penalize(&mut self, _: &Peer, _: &str) {}

    fn refetch(&mut self, _: Pair, _: Vec<B32>) {}

    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
}

struct Rig {
    core: Core<Eng>,
    clock: ScheduleClock,
    time: Arc<SetTime>,
    book: Arc<Mutex<Book>>,
    /// Block 12, the head.
    b12: Owned,
}

impl Rig {
    /// The driver on the engine with the network stand-in, at slot 12's
    /// start, block 12 its head.
    fn new(s: &Schedule, c: &mut TestChain) -> Rig {
        let b12 = c.build(12, Body::default());
        c.apply(&b12);
        let mut r = Rig::with(s, Arc::new(NoDays), 12, b12.clone());
        r.push(&b12, 0, "peer");
        r.core.pass();
        assert_eq!(r.head(), Some(Head::Block(b12.root())), "block 12 is the head");
        r.book.lock().unwrap().verdicts.clear();
        r
    }

    /// The driver on the engine with this node's own TDH days `days`, at
    /// slot `slot`'s start, fork choice started; `first` the block the test
    /// gives first.
    fn with(s: &Schedule, days: Arc<dyn Daily + Send + Sync>, slot: u64, first: Owned) -> Rig {
        let engine = Engine::from_anchor(Logged::new(), &genesis(s), s.clone(), Arc::new(Keyed), days)
            .expect("the engine opens");
        let clock = ScheduleClock::new(Arc::new(s.clone())).expect("the schedule checks");
        let time = SetTime::at(clock.slot_start(slot) + 1, true);
        let book = Arc::new(Mutex::new(Book::default()));
        let net = Net { book: book.clone(), time: time.clone() };
        let ports = Ports { net: Some(Box::new(net)), ..Ports::default() };
        let core =
            Core::new(engine, genesis(s).root, Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        core.inboxes().floor_loaded();
        let mut r = Rig { core, clock, time, book, b12: first };
        r.core.pass();
        r
    }

    /// The clock at `ms` from slot `slot`'s start, before it when negative.
    fn at(&mut self, slot: u64, ms: i64) {
        let start = self.clock.slot_start(slot);
        let t = if ms < 0 { start - ms.unsigned_abs() } else { start + ms.unsigned_abs() };
        self.time.set(t);
    }

    /// Pushes `b` from `peer` as a gossip copy under `ticket`, received now;
    /// the network waits [`WAIT_MS`] for its verdict.
    fn push(&self, b: &Owned, ticket: Ticket, peer: &str) {
        let now = self.time.now_ms();
        self.book.lock().unwrap().due.insert(ticket, now + WAIT_MS);
        let r = Received { bytes: b.block.encode(), received_ms: now, ticket: Some(ticket) };
        self.core.inboxes().blocks.push(Peer::Net(peer.into()), r);
    }

    fn head(&mut self) -> Option<Head> {
        self.core.pass().snapshot.head
    }

    /// The verdicts given so far: ticket, verdict and whether in time.
    fn verdicts(&self) -> Vec<(Ticket, Gossip, bool)> {
        self.book.lock().unwrap().verdicts.iter().map(|(t, g, _, live)| (*t, *g, *live)).collect()
    }

    /// The arrival log's line for block `b`, the one line it has.
    fn line(&self, b: &Owned) -> String {
        let code: String = b.root()[..4].iter().map(|x| format!("{x:02x}")).collect();
        let lines: Vec<String> =
            self.core.arrival_lines().into_iter().filter(|l| l.starts_with(&format!("chain: block {code} "))).collect();
        assert_eq!(lines.len(), 1, "one line for block {code}: {lines:?}");
        lines[0].clone()
    }

    /// When `ticket`'s verdict went out, from slot `slot`'s start.
    fn given_at(&self, ticket: Ticket, slot: u64) -> Option<i64> {
        let start = self.clock.slot_start(slot) as i64;
        self.book.lock().unwrap().verdicts.iter().find(|v| v.0 == ticket).map(|v| v.2 as i64 - start)
    }
}

/// The test chain with block 12 on the anchor, and the rig holding it.
fn setup() -> (TestChain, Rig) {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let r = Rig::new(&s, &mut c);
    (c, r)
}

/// The proposer's valid block of slot 13 comes 900 ms before the slot
/// begins: the engine holds it, and no verdict goes out. At the slot's
/// start the engine judges it valid, it becomes the head, and its Accept
/// goes out in the network's time, so the relays forward it then. Its
/// arrival is its receipt, so fork choice counts it from the slot's
/// start (8.8), as before.
#[test]
fn an_early_copy_keeps_its_verdict_for_its_slot_and_is_accepted_there() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    r.at(13, -900);
    r.push(&p13, 1, "proposer");
    r.core.pass();
    assert!(r.verdicts().is_empty(), "no verdict before the slot: {:?}", r.verdicts());
    assert!(r.core.chain().pool().holds(&p13.root()), "the engine holds the copy for its slot");
    r.at(13, -1);
    r.core.pass();
    assert!(r.verdicts().is_empty(), "none a millisecond before the slot either");
    r.at(13, 5);
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "judged valid at the slot's start");
    assert_eq!(r.verdicts(), [(1, Gossip::Accept, true)], "Accept, in the network's time: forwarded");
    assert_eq!(r.given_at(1, 13), Some(5));
    let held = r.core.chain().tree().get(&p13.root()).expect("kept");
    assert_eq!(held.arrival_ms, r.clock.slot_start(13) - 900, "its arrival is its receipt");
    r.core.pass();
    assert_eq!(r.verdicts().len(), 1, "one verdict, once");
    let l = r.line(&p13);
    assert!(l.contains(", key "), "{l}");
    assert!(
        l.ends_with(
            "first copy by gossip from proposer, came at -900 ms; held for its slot; valid: accepted at +5 ms, \
             forwarded at +5 ms"
        ),
        "{l}"
    );
    assert!(r.line(&r.b12.clone()).ends_with("came at +1 ms; valid: accepted at +1 ms, forwarded at +1 ms"));
}

/// A copy whose slot begins later than its verdict time allows (1,600 ms
/// after it came, past the 1,500 the driver leaves) has its Ignore at
/// once, as before; the engine still holds it and judges it at the slot's
/// start, with no verdict. The control: this passes on draft A too.
#[test]
fn a_copy_too_early_for_its_verdict_time_is_ignored_at_once() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    r.at(13, -1_600);
    r.push(&p13, 1, "proposer");
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, true)]);
    assert!(r.core.chain().pool().holds(&p13.root()));
    r.at(13, 5);
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "the engine judged it at the slot's start");
    assert_eq!(r.verdicts().len(), 1, "and gave no other verdict");
    let l = r.line(&p13);
    assert!(l.ends_with("came at -1600 ms; held for its slot: ignored at -1600 ms, not forwarded"), "{l}");
}

/// A copy on a parent this node doesn't hold: at the slot's start the
/// engine judges it and holds it for its parent, so the copy offered again
/// is one it holds with no copy check yet: Ignore.
#[test]
fn an_early_copy_waiting_for_its_parent_is_ignored_at_its_slots_start() {
    let (c, mut r) = setup();
    let o13 = c.build(13, Body::default()).with(|b| b.header().parent_root = [5; 32]);
    r.at(13, -900);
    r.push(&o13, 1, "proposer");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    r.at(13, 5);
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, true)]);
    assert!(r.core.chain().pool().holds(&o13.root()), "it waits for its parent");
    let l = r.line(&o13);
    assert!(l.ends_with("held for its slot; waits for its parent: ignored at +5 ms, not forwarded"), "{l}");
}

/// A copy the engine finds invalid at the slot's start (its state
/// commitment wrong, past the copy check): the block is marked invalid,
/// and the copy offered again is a copy of a root it holds invalid:
/// Ignore. It is never forwarded.
#[test]
fn an_early_copy_found_invalid_is_ignored_at_its_slots_start() {
    let (c, mut r) = setup();
    let bad = c.build(13, Body::default()).with(|b| b.header().state_commitment = [9; 32]);
    r.at(13, -900);
    r.push(&bad, 1, "proposer");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    r.at(13, 5);
    r.core.pass();
    assert!(matches!(r.core.chain().store().known(&bad.root()), Some(Known::Invalid(_))), "marked invalid");
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, true)]);
    let l = r.line(&bad);
    assert!(l.contains("; held for its slot; invalid ("), "{l}");
    assert!(l.ends_with(": ignored at +5 ms, not forwarded"), "{l}");
}

/// Two copies of one root that came early from two peers: the block as
/// its proposer signed it, and the same header with another field 14, which
/// the root doesn't bind. At the slot's start the engine keeps the first
/// and refuses the second; offered again, the first is Accept and the
/// second, other bytes under a root it holds, Reject.
#[test]
fn early_copies_of_one_root_get_accept_and_reject_at_its_slots_start() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    let mut forged = p13.clone();
    forged.header().signature = [9; 96];
    assert_eq!(forged.root(), p13.root(), "field 14 is outside the root");
    r.at(13, -900);
    r.push(&p13, 1, "proposer");
    r.push(&forged, 2, "forger");
    r.core.pass();
    assert!(r.verdicts().is_empty(), "{:?}", r.verdicts());
    r.at(13, 5);
    assert_eq!(r.head(), Some(Head::Block(p13.root())));
    let mut got = r.verdicts();
    got.sort_by_key(|v| v.0);
    assert_eq!(got, [(1, Gossip::Accept, true), (2, Gossip::Reject, true)]);
    let l = r.line(&p13);
    assert!(
        l.ends_with("from proposer, came at -900 ms; held for its slot; valid: accepted at +5 ms, forwarded at +5 ms")
    );
}

/// The engine's buffer is full for the copy's peer (8 copies, 2.8) and lets
/// the early copy go for a later one: no verdict waits for a copy the node
/// doesn't hold, so its Ignore goes out at once, not at the slot's start.
#[test]
fn an_early_copy_the_engine_lets_go_is_ignored_at_once() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    let b12 = r.b12.clone();
    r.at(13, -900);
    r.push(&p13, 1, "proposer");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    // Seven copies of slot 12 on parents nobody holds, from the same peer:
    // the engine holds each for its parent, and its peer's share is full.
    for i in 0..7u8 {
        let orphan = b12.with(|b| b.header().parent_root = [100 + i; 32]);
        r.push(&orphan, 10 + u64::from(i), "proposer");
    }
    r.core.pass();
    assert!(r.core.chain().pool().holds(&p13.root()), "eight copies: none let go yet");
    assert!(!r.verdicts().iter().any(|v| v.0 == 1));
    let eighth = b12.with(|b| b.header().parent_root = [99; 32]);
    r.push(&eighth, 20, "proposer");
    r.core.pass();
    assert!(!r.core.chain().pool().holds(&p13.root()), "the latest slot's copy goes first (2.8)");
    assert!(r.verdicts().contains(&(1, Gossip::Ignore, true)), "Ignore once let go: {:?}", r.verdicts());
    r.at(13, 5);
    r.core.pass();
    assert_eq!(r.verdicts().iter().filter(|v| v.0 == 1).count(), 1, "nothing more at the slot's start");
    let l = r.line(&p13);
    assert!(
        l.ends_with(
            "came at -900 ms; held for its slot; let go for the buffer's bound: ignored at -900 ms, not forwarded"
        ),
        "{l}"
    );
}

/// The clock stops being trusted, so fork choice's slot doesn't move and
/// the slot doesn't begin for the driver: once the copy's verdict time is
/// up its Ignore goes out. When the clock is trusted again the engine
/// judges the copy at the slot's start, with no other verdict.
#[test]
fn a_held_verdict_whose_time_runs_out_before_its_slot_is_ignored() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    r.at(13, -900);
    r.push(&p13, 1, "proposer");
    r.core.pass();
    r.time.trust(false);
    r.at(13, 500);
    r.core.pass();
    assert!(r.verdicts().is_empty(), "its time isn't up yet");
    r.at(13, 1_101);
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, false)], "Ignore when the time is up");
    let l = r.line(&p13);
    assert!(
        l.ends_with(
            "held for its slot; its verdict time ran out before its slot began: ignored at +1101 ms, not forwarded"
        ),
        "{l}"
    );
    r.time.trust(true);
    assert_eq!(r.head(), Some(Head::Block(p13.root())));
    assert_eq!(r.verdicts().len(), 1);
}

/// At most four verdicts wait for one peer's copies, and sixteen in all;
/// past either, a copy's Ignore goes out at once, as before. The copies
/// are slot 13's block with other state commitments: other roots, each
/// held by the engine for its slot before any check.
#[test]
fn at_most_four_verdicts_wait_for_a_peer_and_sixteen_in_all() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    let copy = |i: u8| p13.with(|b| b.header().state_commitment = [i; 32]);
    r.at(13, -900);
    for i in 0..5u8 {
        r.push(&copy(i), u64::from(i), "a");
    }
    r.core.pass();
    assert_eq!(r.verdicts(), [(4, Gossip::Ignore, true)], "the fifth from one peer");
    for p in 0..4u8 {
        for i in 0..4u8 {
            let t = 100 + u64::from(p) * 10 + u64::from(i);
            r.push(&copy(50 + p * 10 + i), t, &format!("peer {p}"));
        }
    }
    r.core.pass();
    let ignored: Vec<Ticket> = r.verdicts().iter().filter(|v| v.1 == Gossip::Ignore).map(|v| v.0).collect();
    assert_eq!(ignored.len(), 1 + 4, "sixteen wait: the four of peer a and twelve more: {ignored:?}");
    assert!(ignored.contains(&4), "{ignored:?}");
    assert_eq!(r.verdicts().len(), 5, "no other verdict before the slot");
    r.at(13, 5);
    r.core.pass();
    assert_eq!(r.verdicts().len(), 1 + 4 + 16, "each waiting verdict given at the slot's start");
}

/// A backup's copy of slot 13 that comes 1,500 ms before its floor (14,500
/// ms into the slot) is held to the floor as before, and keeps its ticket,
/// since the floor comes in its verdict time. At the floor, with no valid
/// block of the slot by its proposer, it is judged valid and Accept goes
/// out, so the relays forward it; with the proposer's valid block held it
/// is dropped, Ignore. One that comes at 1 ms has its Ignore at once, as
/// before.
#[test]
fn an_early_backup_copy_keeps_its_verdict_for_its_floor() {
    for proposer_block in [false, true] {
        let (c, mut r) = setup();
        let backup: RosterEntry = c.backup(13).expect("slot 13 has a backup");
        let bk = c.build_by(13, Body::default(), backup);
        r.at(13, 1);
        r.core.pass();
        r.push(&bk.with(|b| b.header().state_commitment = [8; 32]), 7, "early");
        r.core.pass();
        assert_eq!(r.verdicts(), [(7, Gossip::Ignore, true)], "its floor is past its verdict time");
        r.at(13, 13_000);
        r.push(&bk, 1, "backup");
        r.core.pass();
        assert_eq!(r.verdicts().len(), 1, "held to its floor with its ticket");
        if proposer_block {
            let p13 = c.build(13, Body::default());
            r.push(&p13, 2, "proposer");
            r.core.pass();
            assert_eq!(r.head(), Some(Head::Block(p13.root())));
        }
        r.at(13, 14_499);
        r.core.pass();
        assert!(!r.verdicts().iter().any(|v| v.0 == 1), "still held just before the floor");
        r.at(13, 14_600);
        r.core.pass();
        r.core.pass();
        let got: Vec<(Ticket, Gossip, bool)> = r.verdicts().into_iter().filter(|v| v.0 == 1).collect();
        if proposer_block {
            assert_eq!(got, [(1, Gossip::Ignore, true)], "dropped for the proposer's block");
            let l = r.line(&bk);
            assert!(
                l.ends_with(
                    "first copy by gossip from backup, came at +13000 ms; held to its floor; dropped at its floor for \
                     the slot's proposer's valid block: ignored at +14600 ms, not forwarded"
                ),
                "{l}"
            );
        } else {
            assert_eq!(got, [(1, Gossip::Accept, true)], "judged valid at its floor: forwarded");
            let l = r.line(&bk);
            assert!(
                l.ends_with(
                    "first copy by gossip from backup, came at +13000 ms; held to its floor; valid: accepted at \
                     +14600 ms, forwarded at +14600 ms"
                ),
                "{l}"
            );
            assert_eq!(r.head(), Some(Head::Block(bk.root())));
        }
    }
}

/// A backup's copy that comes before its slot began is never forwarded
/// before its floor (8.2: "unjudged and unforwarded, until the floor"),
/// though the engine judges it when the slot begins. With the floor 14,500
/// ms into the slot, past the copy's verdict time, its Ignore goes out at
/// the slot's start. With a floor 500 ms in (backupDelayMs 1,000), its
/// verdict waits for the floor: Accept there, so it is forwarded then, or
/// Ignore when the slot's proposer's valid block is held by then. Without
/// the floor's wait the relay would forward the backup's block at the
/// slot's start.
#[test]
fn an_early_backup_copy_is_not_forwarded_before_its_floor() {
    let (c, mut r) = setup();
    let bk = c.build_by(13, Body::default(), c.backup(13).expect("slot 13 has a backup"));
    r.at(13, -900);
    r.push(&bk, 1, "backup");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    r.at(13, 5);
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, true)], "not forwarded before its floor");
    let l = r.line(&bk);
    assert!(
        l.ends_with(
            "held for its slot; a backup's copy, its floor past its verdict time: ignored at +5 ms, not forwarded"
        ),
        "{l}"
    );
    for proposer_block in [false, true] {
        let s = schedule_with_backup_delay(1_000);
        let mut c = TestChain::anchored(s.clone(), genesis(&s));
        let mut r = Rig::new(&s, &mut c);
        let bk = c.build_by(13, Body::default(), c.backup(13).expect("slot 13 has a backup"));
        r.at(13, -300);
        r.push(&bk, 1, "backup");
        r.core.pass();
        r.at(13, 100);
        r.core.pass();
        if proposer_block {
            let p13 = c.build(13, Body::default());
            r.push(&p13, 2, "proposer");
            r.core.pass();
            assert_eq!(r.head(), Some(Head::Block(p13.root())), "the proposer's block takes the boost");
        }
        assert!(!r.verdicts().iter().any(|v| v.0 == 1), "the backup's copy waits for its floor");
        r.at(13, 499);
        r.core.pass();
        assert!(!r.verdicts().iter().any(|v| v.0 == 1), "still before its floor");
        r.at(13, 600);
        r.core.pass();
        let got: Vec<(Ticket, Gossip, bool)> = r.verdicts().into_iter().filter(|v| v.0 == 1).collect();
        let want = if proposer_block { Gossip::Ignore } else { Gossip::Accept };
        assert_eq!(got, [(1, want, true)], "proposer block {proposer_block}");
        let l = r.line(&bk);
        if proposer_block {
            assert!(
                l.ends_with(
                    "came at -300 ms; held for its slot; dropped at its floor for the slot's proposer's valid block: \
                     ignored at +600 ms, not forwarded"
                ),
                "{l}"
            );
        } else {
            assert!(
                l.ends_with("came at -300 ms; held for its slot; valid: accepted at +600 ms, forwarded at +600 ms"),
                "{l}"
            );
        }
    }
}

/// Two copies of one root came early from two peers, the block as its
/// proposer signed it and the same header with another field 14. The
/// engine lets the forged one go for its peer's bound (2.8: a root's copies
/// with other bytes wait apart, each in its own peer's share): only its
/// verdict is Ignore then, and the genuine one's waits for the slot, where
/// it is Accept. Matched on the root alone, both were Ignore.
#[test]
fn the_engine_letting_a_forged_copy_go_leaves_the_genuine_ones_verdict() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    let mut forged = p13.clone();
    forged.header().signature = [9; 96];
    let b12 = r.b12.clone();
    r.at(13, -900);
    r.push(&p13, 1, "proposer");
    r.push(&forged, 2, "forger");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    for i in 0..8u8 {
        let orphan = b12.with(|b| b.header().parent_root = [100 + i; 32]);
        r.push(&orphan, 10 + u64::from(i), "forger");
        r.core.pass();
    }
    assert!(r.verdicts().contains(&(2, Gossip::Ignore, true)), "the forged copy let go: {:?}", r.verdicts());
    assert!(!r.verdicts().iter().any(|v| v.0 == 1), "the genuine copy's verdict still waits");
    assert!(r.core.chain().pool().holds_bytes(&p13.root(), &p13.block.encode()));
    r.at(13, 5);
    assert_eq!(r.head(), Some(Head::Block(p13.root())));
    assert!(r.verdicts().contains(&(1, Gossip::Accept, true)), "{:?}", r.verdicts());
}

/// The sixteen places are full with copies of slot 13 on parents nobody
/// holds, four from each of four peers. The slot's proposer's copy on the
/// head still gets a place: the newest of the others gives its place up,
/// Ignore, and the proposer's copy is accepted at the slot's start. First
/// come, first served, its Ignore went out at once.
#[test]
fn the_slots_proposer_copy_on_the_head_goes_first_for_a_place() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    r.at(13, -900);
    for p in 0..4u8 {
        for i in 0..4u8 {
            let junk = p13.with(|b| b.header().parent_root = [50 + p * 10 + i; 32]);
            r.push(&junk, 100 + u64::from(p) * 10 + u64::from(i), &format!("peer {p}"));
        }
    }
    r.core.pass();
    assert!(r.verdicts().is_empty(), "sixteen wait: {:?}", r.verdicts());
    r.push(&p13, 1, "proposer");
    r.core.pass();
    assert_eq!(r.verdicts(), [(133, Gossip::Ignore, true)], "the newest of the others gave its place up");
    let junk = p13.with(|b| b.header().parent_root = [99; 32]);
    r.push(&junk, 200, "peer 9");
    r.core.pass();
    assert!(r.verdicts().contains(&(200, Gossip::Ignore, true)), "no place for another copy off the head");
    r.at(13, 5);
    assert_eq!(r.head(), Some(Head::Block(p13.root())));
    assert!(r.verdicts().contains(&(1, Gossip::Accept, true)), "{:?}", r.verdicts());
    let l = r.line(&p13);
    assert!(l.ends_with("held for its slot; valid: accepted at +5 ms, forwarded at +5 ms"), "{l}");
}

/// A gap `offer_held` names: a copy that passes its copy check at its
/// slot's start and then waits in the pool for a TDH day this node hasn't
/// worked out (2.8 step 7's unjudged hold) had Accept at its check on the
/// normal path; offered again it is a copy the pool holds, Ignore. The
/// block still waits for its day here, past its copy check. The test
/// chain's logs clock with no later rule version: day N0 applied by block
/// 1, and block 5 applying day N0 + 1, which this node lacks, with its
/// proposer's AUTH item, whose check reads that day.
#[test]
fn an_early_copy_waiting_for_a_tdh_day_past_its_check_is_ignored_at_its_slots_start() {
    let s = sched(vec![]);
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let lists = tdh_lists_of(&validator_wallets(), 100);
    let item = tdh_day_with(&mut c, N0, lists.clone());
    let b1 = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    c.apply(&b1);
    let days = Arc::new(DayOnly(Arc::new(OwnDay { item, lists: lists.clone() })));
    let mut r = Rig::with(&s, days, 1, b1.clone());
    r.push(&b1, 0, "peer");
    assert_eq!(r.head(), Some(Head::Block(b1.root())));
    let later = tdh_day_with(&mut c, N0 + 1, lists);
    let p = c.proposer(5);
    let w = holder_of(&p);
    let i = (0..6u8).find(|&i| validator(i).address() == w.address()).expect("the proposer's wallet");
    let auth = authorization(&w, 2, &[[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]]);
    let b5 = c.build(5, Body { system: vec![later.system_item()], auth: vec![auth], ..Body::default() });
    r.book.lock().unwrap().verdicts.clear();
    r.at(5, -900);
    r.push(&b5, 7, "proposer");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    r.at(5, 5);
    r.core.pass();
    assert!(r.core.chain().waits_maker(5, &p.key_id), "past its copy check, waiting for day N0 + 1");
    assert_eq!(r.verdicts(), [(7, Gossip::Ignore, true)], "the gap: not forwarded");
}

/// A copy of the slot in progress that comes in its last 1.5 s, while the
/// next slot could begin within its verdict time: its verdict goes out at
/// once, Accept for the proposer's valid block, Ignore for a copy on a
/// parent nobody holds. Nothing waits.
#[test]
fn a_copy_late_in_its_own_slot_has_its_verdict_at_once() {
    let (c, mut r) = setup();
    let p13 = c.build(13, Body::default());
    let orphan = p13.with(|b| b.header().parent_root = [5; 32]);
    let slot_ms = (r.clock.slot_start(14) - r.clock.slot_start(13)) as i64;
    r.at(13, slot_ms - 1_000);
    r.push(&p13, 1, "proposer");
    r.push(&orphan, 2, "peer");
    r.core.pass();
    let mut got = r.verdicts();
    got.sort_by_key(|v| v.0);
    assert_eq!(got, [(1, Gossip::Accept, true), (2, Gossip::Ignore, true)]);
    assert_eq!(r.head(), Some(Head::Block(p13.root())));
}

/// A copy two slots ahead, whose slot begins long past its verdict time:
/// its Ignore goes out at once, and the engine holds it for its slot.
#[test]
fn a_copy_two_slots_ahead_is_ignored_at_once() {
    let (c, mut r) = setup();
    let p14 = c.build(14, Body::default());
    r.at(13, -900);
    r.push(&p14, 1, "proposer");
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Ignore, true)]);
    assert!(r.core.chain().pool().holds(&p14.root()));
}

/// A forged copy alone, field 14 changed: the engine finds it a bad copy
/// at the slot's start, and offered again it is judged afresh, Reject, and
/// never forwarded.
#[test]
fn a_lone_forged_copy_is_rejected_at_its_slots_start() {
    let (c, mut r) = setup();
    let mut forged = c.build(13, Body::default());
    forged.header().signature = [9; 96];
    r.at(13, -900);
    r.push(&forged, 1, "forger");
    r.core.pass();
    assert!(r.verdicts().is_empty());
    r.at(13, 5);
    r.core.pass();
    assert_eq!(r.verdicts(), [(1, Gossip::Reject, true)]);
    let l = r.line(&forged);
    assert!(l.ends_with("held for its slot; a bad copy: rejected at +5 ms, not forwarded"), "{l}");
}

/// The driver reads a copy's slot, root and field 6's key from its header
/// alone, with no check, and nothing from bytes that aren't a block.
#[test]
fn a_copys_header_gives_its_slot_root_and_key() {
    use chain_node::driver::chain::{Chain, CopyHeader};
    let (c, r) = setup();
    let p13 = c.build(13, Body::default());
    let h = r.core.chain().copy_header(&p13.block.encode());
    assert_eq!(
        h,
        Some(CopyHeader {
            slot: 13,
            root: p13.root(),
            parent: p13.block.header.parent_root,
            key: p13.block.header.proposer_key_id
        }),
        "its header's slot, root and key"
    );
    assert_eq!(r.core.chain().copy_header(&[1, 2, 3]), None);
    let mut bytes = p13.block.encode();
    bytes[1] ^= 1;
    assert_eq!(r.core.chain().copy_header(&bytes), None, "another schema");
}
