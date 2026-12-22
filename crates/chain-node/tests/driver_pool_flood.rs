//! A node under a flood of blocks on parents no node serves, as on 1 Dec
//! 2026: validators on older releases (a rule version behind, on their own
//! branches) sent a block at nearly every slot. Two restarted sentries
//! held those copies in the engine's pool (P61 2.8's buffer, the engine's
//! own) while each waited for its parent, the pool stayed full, and the
//! head's next block, which came about 2 s before its slot began on the
//! node's clock, had the latest slot and was refused. The network kept the
//! Ignore and answered the block's later copies with it, every later block
//! waited on the refused one and was refused too, a refused copy asked no
//! peer for its parent, and the sentries stalled for about nine minutes.
//!
//! Here the real driver runs on the real engine, as in
//! `driver_early_forward.rs`, with a network stand-in that keeps each
//! verdict for later copies of the same bytes as the node-net bridge does
//! (`Tickets`, two minutes, `NetPort::unkeep` forgetting an Ignore), and a
//! sync stand-in that serves a wanted root at the next pass when the honest
//! chain has it. Each slot: ten peers send eight blocks each on parents
//! nobody has, of the slot that began; the slot's proposer sends the
//! honest block 1,800 ms before the slot begins; three relays send it
//! again 200, 400 and 600 ms into the slot. The node must never be more
//! than a slot behind the honest chain, and must end on its tip.
//!
//! - `stragglers_a_rule_version_behind_never_stall_the_node`: the flood's
//!   headers name rule version 3 where 4 is in force;
//! - `copies_on_unknown_parents_never_stall_the_node`: they name rule
//!   version 4, so only the pool's order and the fetches decide;
//! - `forged_copies_of_the_heads_block_never_stall_the_node`: besides, four
//!   peers send 16 forged copies of each honest block before it, which
//!   take the pool's head-chain places, so the honest copy is refused and
//!   only its later copies and the fetches bring the block in.
//!
//! Each fails on draft A (the 0.31.0 line before these changes): the
//! head stays at block 12.

mod driver_common;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, Owned};
use chain_node::driver::chain::{BlockCopy, Gossip};
use chain_node::driver::clock::Time;
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer, Ticket};
use chain_node::driver::ports::{Cx, Follow, NetPort, SyncPort};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::{Head, SlotClock};
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{Entry, Schedule};
use driver_common::{Logged, SetTime};

type Eng = Engine<Logged, Peer>;

/// How long the network waits for a verdict, as a node's hosts do for a
/// block.
const WAIT_MS: u64 = 2_000;
/// How long the network keeps a verdict for later copies (the bridge's
/// `VERDICT_KEPT`).
const KEPT_MS: u64 = 120_000;
/// The peers that flood, and the copies each sends a slot.
const FLOODERS: u8 = 10;
const EACH: u8 = 8;

/// The test chain's logs clock with rule versions 2, 3 and 4 from slots 4,
/// 8 and 12, as in `driver_early_forward.rs`.
fn schedule() -> Schedule {
    let e = |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| {
        Entry::new(version, params, 4 * day, chain_block::testing::T0 + day * DAY_MS)
    };
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)])
}

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// The network as the bridge keeps it: a ticket a message, its verdict
/// due [`WAIT_MS`] after its receipt; a judged message's verdict answers
/// its later copies for [`KEPT_MS`] without the driver, unless the driver
/// unkept an Ignore; a copy of a message whose ticket waits joins it.
#[derive(Default)]
struct Book {
    next: Ticket,
    ids: BTreeMap<Ticket, B32>,
    due: BTreeMap<Ticket, u64>,
    pending: BTreeMap<B32, Ticket>,
    kept: BTreeMap<B32, (Gossip, u64)>,
    /// Later copies answered with a kept verdict, without the driver.
    answered: u64,
    unkept: u64,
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
        b.due.remove(&ticket);
        if let Some(id) = b.ids.get(&ticket).copied() {
            b.pending.remove(&id);
            b.kept.insert(id, (verdict, now + KEPT_MS));
        }
    }

    fn verdict_due_ms(&mut self, ticket: Ticket) -> Option<u64> {
        let now = self.time.now_ms();
        self.book.lock().unwrap().due.get(&ticket).copied().filter(|d| now < *d)
    }

    fn unkeep(&mut self, ticket: Ticket) {
        let mut b = self.book.lock().unwrap();
        if let Some(id) = b.ids.get(&ticket).copied() {
            if matches!(b.kept.get(&id), Some((Gossip::Ignore, _))) {
                b.kept.remove(&id);
                b.unkept += 1;
            }
        }
    }

    fn penalize(&mut self, _: &Peer, _: &str) {}

    fn refetch(&mut self, _: Pair, _: Vec<B32>) {}

    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
}

/// Sync as far as a parent fetch goes: a wanted root the honest chain has
/// comes at the next pass, from the peer asked; any other is never served.
struct Serve {
    honest: Arc<Mutex<BTreeMap<B32, Vec<u8>>>>,
    wants: Vec<(B32, Option<Peer>)>,
    time: Arc<SetTime>,
    asked: Arc<Mutex<u64>>,
    /// The peers whose blocks said this node may be behind.
    behind: Arc<Mutex<Vec<Peer>>>,
}

impl SyncPort<Eng> for Serve {
    fn want(&mut self, root: B32, from: Option<Peer>) {
        *self.asked.lock().unwrap() += 1;
        self.wants.push((root, from));
    }

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn behind(&mut self, from: Peer) {
        self.behind.lock().unwrap().push(from);
    }

    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(Follow::Following);
        let honest = self.honest.lock().unwrap();
        for (root, from) in std::mem::take(&mut self.wants) {
            if let Some(bytes) = honest.get(&root) {
                let from = from.unwrap_or(Peer::Net("sync".into()));
                cx.import(BlockCopy { bytes: bytes.clone(), from, received_ms: self.time.now_ms() });
            }
        }
    }
}

struct Rig {
    core: Core<Eng>,
    clock: ScheduleClock,
    time: Arc<SetTime>,
    book: Arc<Mutex<Book>>,
    honest: Arc<Mutex<BTreeMap<B32, Vec<u8>>>>,
}

impl Rig {
    /// The driver on the engine with the two stand-ins, at slot 12's start,
    /// block 12 its head.
    fn new(s: &Schedule, b12: &Owned) -> Rig {
        let engine = Engine::from_anchor(Logged::new(), &genesis(s), s.clone(), Arc::new(Keyed), Arc::new(NoDays))
            .expect("the engine opens");
        let clock = ScheduleClock::new(Arc::new(s.clone())).expect("the schedule checks");
        let time = SetTime::at(clock.slot_start(12) + 1, true);
        let book = Arc::new(Mutex::new(Book::default()));
        let honest = Arc::new(Mutex::new(BTreeMap::new()));
        let net = Net { book: book.clone(), time: time.clone() };
        let sync = Serve {
            honest: honest.clone(),
            wants: Vec::new(),
            time: time.clone(),
            asked: Arc::new(Mutex::new(0)),
            behind: Arc::default(),
        };
        let ports = Ports { net: Some(Box::new(net)), sync: Some(Box::new(sync)), ..Ports::default() };
        let core =
            Core::new(engine, genesis(s).root, Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        core.inboxes().floor_loaded();
        let mut r = Rig { core, clock, time, book, honest };
        r.core.pass();
        r.publish(b12);
        r.gossip(b12, "proposer");
        r.core.pass();
        assert_eq!(r.head(), Some(Head::Block(b12.root())), "block 12 is the head");
        r
    }

    /// The clock at `ms` from slot `slot`'s start, before it when negative.
    fn at(&mut self, slot: u64, ms: i64) {
        let start = self.clock.slot_start(slot);
        let t = if ms < 0 { start - ms.unsigned_abs() } else { start + ms.unsigned_abs() };
        self.time.set(t);
    }

    /// An honest block, from now on served by root.
    fn publish(&self, b: &Owned) {
        self.honest.lock().unwrap().insert(b.root(), b.block.encode());
    }

    /// A gossip copy of `b` from `peer`, received now, as the bridge hands
    /// it on: a later copy of a judged message is answered with its kept
    /// verdict, and one of a message still waiting for its verdict joins
    /// it; neither reaches the driver.
    fn gossip(&self, b: &Owned, peer: &str) {
        let bytes = b.block.encode();
        let id = keccak256(&bytes);
        let now = self.time.now_ms();
        let ticket = {
            let mut book = self.book.lock().unwrap();
            if book.kept.get(&id).is_some_and(|(_, until)| now < *until) {
                book.answered += 1;
                return;
            }
            if let Some(t) = book.pending.get(&id).copied() {
                if book.due.get(&t).is_some_and(|d| now < *d) {
                    return;
                }
            }
            let t = book.next;
            book.next += 1;
            book.ids.insert(t, id);
            book.due.insert(t, now + WAIT_MS);
            book.pending.insert(id, t);
            t
        };
        let r = Received { bytes, received_ms: now, ticket: Some(ticket) };
        self.core.inboxes().blocks.push(Peer::Net(peer.into()), r);
    }

    fn head(&mut self) -> Option<Head> {
        self.core.pass().snapshot.head
    }
}

/// How the flood's copies differ from the honest block they are made from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Flood {
    /// Rule version 3, a rule version behind.
    Behind,
    /// Rule version 4, the one in force.
    InForce,
}

/// Runs slots 13 to `last` under the flood, with `forged` forged copies of
/// each honest block sent before it, and no copy at all of the honest
/// block of slot `missed`, if any (sync still serves it by root); fails as
/// soon as the node's head is more than a slot behind the honest chain.
/// Gives the rig.
fn run(flood: Flood, forged: u8, last: u64, missed: Option<u64>) -> Rig {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = c.build(12, Body::default());
    c.apply(&b12);
    let mut r = Rig::new(&s, &b12);
    let mut honest = vec![(12u64, b12.clone())];
    let mut slot_block = b12.clone();
    for slot in 13..=last {
        // The flood, of the slot that began: on parents nobody has.
        r.at(slot - 1, 100);
        for p in 0..FLOODERS {
            for k in 0..EACH {
                let copy = slot_block.with(|b| {
                    let mut parent = [0xA5; 32];
                    parent[0] = p;
                    parent[1] = k;
                    parent[2..10].copy_from_slice(&slot.to_be_bytes());
                    b.header().parent_root = parent;
                    b.header().results_root = parent;
                    if flood == Flood::Behind {
                        b.header().rule_version = 3;
                    }
                });
                r.gossip(&copy, &format!("straggler-{p}"));
            }
            r.core.pass();
        }
        let block = c.build(slot, Body::default());
        c.apply(&block);
        r.publish(&block);
        // Forged copies of it, which name the head as their parent.
        r.at(slot, -1_900);
        for f in 0..forged {
            let copy = block.with(|b| b.signer = [0x60 + f; 48]);
            r.gossip(&copy, &format!("forger-{}", f % 4));
        }
        r.core.pass();
        // The honest block, before its slot on this node's clock.
        let gone = missed == Some(slot);
        r.at(slot, -1_800);
        if !gone {
            r.gossip(&block, "proposer");
        }
        r.core.pass();
        r.at(slot, 5);
        r.core.pass();
        for (i, ms) in [200, 400, 600].into_iter().enumerate() {
            r.at(slot, ms);
            if !gone {
                r.gossip(&block, &format!("relay-{i}"));
            }
            r.core.pass();
        }
        r.at(slot, 1_000);
        r.core.pass();
        honest.push((slot, block.clone()));
        let head = match r.head() {
            Some(Head::Block(h)) => h,
            other => panic!("slot {slot}: no head block: {other:?}"),
        };
        let at = honest.iter().find(|(_, b)| b.root() == head).map(|(s, _)| *s);
        let pool = r.core.chain().pool().len();
        let book = r.book.lock().unwrap();
        assert!(
            at.is_some_and(|a| a + 1 >= slot),
            "slot {slot}: the head is block {at:?}, more than a slot behind (pool {pool}, {} copies answered with a \
             kept verdict)",
            book.answered
        );
        drop(book);
        slot_block = block;
    }
    let tip = honest.last().unwrap().1.root();
    assert_eq!(r.head(), Some(Head::Block(tip)), "the node ends on the honest chain's tip");
    r
}

/// The driver holds back the Ignore of a copy that came before its slot;
/// when the engine lets that copy go for room, the Ignore goes out and the
/// network keeps it for no later copy (`NetPort::unkeep`, from the
/// driver's `let_go_held`), so a relay's copy at the slot's start reaches
/// the engine and the block is kept.
#[test]
fn an_early_copy_let_go_for_room_is_kept_for_no_later_copy() {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = c.build(12, Body::default());
    c.apply(&b12);
    let mut r = Rig::new(&s, &b12);
    let p13 = c.build(13, Body::default());
    r.publish(&p13);
    r.at(13, -900);
    r.gossip(&p13, "proposer");
    r.core.pass();
    assert!(r.core.chain().pool().holds(&p13.root()), "held for its slot");
    // Eight copies of slot 12 on parents nobody has, from the same peer:
    // its share is full, and its own latest slot's copy goes.
    for i in 0..8u8 {
        let o = b12.with(|b| b.header().parent_root = [100 + i; 32]);
        r.gossip(&o, "proposer");
    }
    r.core.pass();
    assert!(!r.core.chain().pool().holds(&p13.root()), "let go for the peer's share");
    assert_eq!(r.book.lock().unwrap().unkept, 1);
    assert_eq!(r.core.pass().snapshot.counts.unkept, 1);
    r.at(13, 200);
    r.gossip(&p13, "relay");
    r.core.pass();
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "the relay's copy is judged and kept");
    assert_eq!(r.book.lock().unwrap().answered, 0, "no copy answered with a kept verdict");
}

/// No copy of the honest block of slot 15 ever reaches the node, while the
/// flood keeps the pool full. Block 16, refused for room, names the height
/// after the missed one: the node asks its sender for block 15, sync brings
/// it, and block 16's later copies are judged on it. Before, the refused
/// copy asked for nothing and the node stalled until the flood stopped or
/// its head lagged the clock by `lagSlots`.
#[test]
fn a_block_missed_under_the_flood_is_fetched_from_the_next_ones_sender() {
    let r = run(Flood::InForce, 0, 19, Some(15));
    assert!(r.core.chain().pool().len() >= 48, "pool {}", r.core.chain().pool().len());
}

#[test]
fn stragglers_a_rule_version_behind_never_stall_the_node() {
    let r = run(Flood::Behind, 0, 19, None);
    // Each copy was dropped by its header: none waits, and on parents
    // nobody has none is marked.
    assert_eq!(r.core.chain().pool().len(), 0);
    assert_eq!(r.core.chain().lineage().len(), 0);
}

#[test]
fn copies_on_unknown_parents_never_stall_the_node() {
    let r = run(Flood::InForce, 0, 19, None);
    // The flood kept the pool full the whole time.
    assert!(r.core.chain().pool().len() >= 48, "pool {}", r.core.chain().pool().len());
}

#[test]
fn forged_copies_of_the_heads_block_never_stall_the_node() {
    let r = run(Flood::InForce, 16, 19, None);
    // The honest copy was refused for room each slot: its Ignore was kept
    // for no later copy.
    assert!(r.book.lock().unwrap().unkept >= 6, "unkept {}", r.book.lock().unwrap().unkept);
}
