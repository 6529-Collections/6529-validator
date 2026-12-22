//! Sync's shell (`chain_node::sync`) on the engine itself: chain-block's
//! test chain served by test peers through a [`SyncNet`] that answers into
//! the driver's sync inbox, the blocks through the real import, fork choice
//! and the in-memory store.
//!
//! - a node 50 blocks behind catches up by range, and follows once level;
//! - a block whose parent the node lacks has its parent fetched by root
//!   from its sender, with no range;
//! - a peer that serves ranges that don't link is charged, and another
//!   peer's ranges bring the chain; a peer that goes away gives its open
//!   range to another at once;
//! - a head behind the clock asks every peer's status again, and signing
//!   goes on;
//! - the release chain is fetched back to the anchor and handed to fork
//!   choice with its first block;
//! - a block the engine executes and finds invalid is charged once: by the
//!   driver through its network port when one is wired, else by the shell;
//! - a restart resumes from the finalized block: the blocks the store kept
//!   come back held, the rest are added;
//! - an old day's lists the engine wants are fetched chunk by chunk, each
//!   chunk checked, and stored under the item's key; a bad chunk charges
//!   its peer and a peer without the day charges nothing.
//!
//! The test chain's blocks carry no votes, so its finalized block stays the
//! anchor and a restart resumes from slot 1.

mod driver_common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chain_block::testing::{genesis, sched, tdh_day_of, tdh_lists, Body, Chain as TestChain, Keyed, Owned, N0};
use chain_exec::daily::TdhDailyApply;
use chain_exec::tdh::{self, Actor, Lists, TdhLeaf};
use chain_node::driver::chain::Gossip;
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer, SyncFailure, SyncResult, Ticket};
use chain_node::driver::ports::{Follow, NetPort};
use chain_node::driver::run::{Pass, Passed};
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::chunks::{self, Request};
use chain_node::engine::daily::{lists_key, Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::bundles::hold::Pair;
use chain_node::sm::forkchoice::{Head, SlotClock};
use chain_node::sm::sync::Release;
use chain_node::store::Store;
use chain_node::sync::{Cfg, ListsFetch, SyncNet, SyncPeer, SyncShell};
use chain_node::wire;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use chain_tx::testing::Wallet;
use driver_common::{Logged, SetTime};

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

type Eng = Engine<Logged, Peer>;

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

fn engine(store: Logged) -> Eng {
    let s = schedule();
    Engine::from_anchor(store, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap()
}

fn anchor() -> B32 {
    genesis(&schedule()).root
}

/// The test chain's blocks at slots 1 to `n`, each on the last.
fn blocks(n: u64) -> (TestChain, Vec<Owned>) {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut out = Vec::new();
    for slot in 1..=n {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        out.push(b);
    }
    (c, out)
}

// ---------------------------------------------------------------- the net

/// A request the shell sent.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Sent {
    Status(u64, String),
    Range(u64, String, u64, u16),
    Roots(u64, String, Vec<B32>),
    Chunk(u64, String, [u8; chunks::REQUEST_LEN]),
}

/// The test network: what was sent and charged, and the peers up.
#[derive(Default)]
struct Wire {
    next: AtomicU64,
    sent: Mutex<Vec<Sent>>,
    log: Mutex<Vec<Sent>>,
    charged: Mutex<Vec<(String, String)>>,
    peers: Mutex<Vec<SyncPeer>>,
    /// What the log was told: each rest (peer, minutes, why), and each
    /// peer asked again after one.
    rests: Mutex<Vec<(String, u64, String)>>,
    again: Mutex<Vec<String>>,
}

fn name(p: &Peer) -> String {
    match p {
        Peer::Net(n) => n.clone(),
        Peer::Own => "own".into(),
    }
}

impl Wire {
    fn send(&self, s: impl FnOnce(u64) -> Sent) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let s = s(id);
        self.log.lock().unwrap().push(s.clone());
        self.sent.lock().unwrap().push(s);
        id
    }

    fn take(&self) -> Vec<Sent> {
        std::mem::take(&mut *self.sent.lock().unwrap())
    }

    fn up(&self, peer: &str, outbound: bool, rack: bool) {
        self.peers.lock().unwrap().push(SyncPeer { peer: Peer::Net(peer.into()), outbound, rack });
    }

    fn down(&self, peer: &str) {
        self.peers.lock().unwrap().retain(|p| p.peer != Peer::Net(peer.into()));
    }

    fn statuses(&self) -> usize {
        self.log.lock().unwrap().iter().filter(|s| matches!(s, Sent::Status(..))).count()
    }

    fn charged(&self) -> Vec<(String, String)> {
        self.charged.lock().unwrap().clone()
    }

    fn rests(&self) -> Vec<(String, u64, String)> {
        self.rests.lock().unwrap().clone()
    }

    fn again(&self) -> Vec<String> {
        self.again.lock().unwrap().clone()
    }

    fn ranges(&self) -> Vec<(String, u64, u16)> {
        let log = self.log.lock().unwrap();
        log.iter()
            .filter_map(|s| match s {
                Sent::Range(_, p, from, count) => Some((p.clone(), *from, *count)),
                _ => None,
            })
            .collect()
    }

    fn by_root(&self) -> Vec<(String, Vec<B32>)> {
        let log = self.log.lock().unwrap();
        log.iter()
            .filter_map(|s| match s {
                Sent::Roots(_, p, roots) => Some((p.clone(), roots.clone())),
                _ => None,
            })
            .collect()
    }
}

impl SyncNet for Wire {
    fn status(&self, peer: &Peer) -> u64 {
        self.send(|id| Sent::Status(id, name(peer)))
    }

    fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64 {
        self.send(|id| Sent::Range(id, name(peer), from_slot, count))
    }

    fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64 {
        self.send(|id| Sent::Roots(id, name(peer), roots))
    }

    fn tdh_chunk(&self, peer: &Peer, request: [u8; chunks::REQUEST_LEN]) -> u64 {
        self.send(|id| Sent::Chunk(id, name(peer), request))
    }

    fn penalize(&self, peer: &Peer, why: &str) {
        self.charged.lock().unwrap().push((name(peer), why.to_string()));
    }

    fn rested(&self, peer: &Peer, minutes: u64, why: &str) {
        self.rests.lock().unwrap().push((name(peer), minutes, why.to_string()));
    }

    fn asked_again(&self, peer: &Peer) {
        self.again.lock().unwrap().push(name(peer));
    }

    fn peers(&self) -> Vec<SyncPeer> {
        self.peers.lock().unwrap().clone()
    }
}

/// How a test peer serves ranges.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ranges {
    Whole,
    /// Each range with a block left out of its middle: they don't link.
    Gapped,
    /// No answer to a range, ever.
    Never,
    /// Bytes that are no block.
    Garbage,
    /// An answer over this release's caps (a later release's bigger
    /// blocks, say): the bridge says BadAnswer.
    OverCap,
    /// No block in any range.
    Empty,
}

/// A test peer: its chain, served from the anchor up, and an old day's
/// lists.
struct Server {
    chain: Vec<Owned>,
    ranges: Ranges,
    lists: Option<(TdhDailyApply, Lists)>,
    /// The finalized checkpoint its status claims (epoch, root, slot), in
    /// place of the anchor.
    claim: Option<(u64, B32, u64)>,
    /// The only blocks it gives by root; `None`, its chain's.
    by_root: Option<Vec<Owned>>,
    /// It answers statuses, and no blocks request.
    talker: bool,
    /// The head slot its status claims, in place of its chain's.
    head: Option<u64>,
    /// It serves its chain only up to this slot.
    reveal: Option<u64>,
    /// Its range answers come this much later.
    delay_ms: u64,
    /// A range with no block it serves is never answered.
    withhold: bool,
    /// It refuses every request, as a node whose chain is still opening
    /// does (node-net's bridge until its engine runs).
    refusing: bool,
}

impl Server {
    fn new(chain: &[Owned]) -> Server {
        Server {
            chain: chain.to_vec(),
            ranges: Ranges::Whole,
            lists: None,
            claim: None,
            by_root: None,
            talker: false,
            head: None,
            reveal: None,
            delay_ms: 0,
            withhold: false,
            refusing: false,
        }
    }

    fn status(&self) -> wire::Status {
        let (head_root, head_slot) = self.chain.last().map_or((anchor(), 0), |b| (b.root(), b.block.header.slot));
        let head_slot = self.head.unwrap_or(head_slot);
        let (finalized_epoch, finalized_root, finalized_slot) = self.claim.unwrap_or((0, anchor(), 0));
        wire::Status { finalized_epoch, finalized_root, finalized_slot, head_root, head_slot, oldest_body_slot: 0 }
    }

    fn range(&self, from: u64, count: u16) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self
            .chain
            .iter()
            .filter(|b| (from..from + u64::from(count)).contains(&b.block.header.slot))
            .filter(|b| self.reveal.is_none_or(|r| b.block.header.slot <= r))
            .map(|b| b.block.encode())
            .collect();
        if self.ranges == Ranges::Garbage {
            return vec![vec![0xFF; 10]];
        }
        if self.ranges == Ranges::Empty {
            return Vec::new();
        }
        if self.ranges == Ranges::Gapped && out.len() > 2 {
            out.remove(out.len() / 2);
        }
        out
    }

    fn roots(&self, roots: &[B32]) -> Vec<Vec<u8>> {
        let from = self.by_root.as_ref().unwrap_or(&self.chain);
        roots.iter().filter_map(|r| from.iter().find(|b| b.root() == *r)).map(|b| b.block.encode()).collect()
    }
}

/// The bridge ends a chain request after this long, as node-net's does.
const BRIDGE_CUT_MS: u64 = 65_000;

/// The node: the driver on the engine, sync's shell its sync port.
struct Node {
    core: Core<Eng>,
    wire: Arc<Wire>,
    time: Arc<SetTime>,
    servers: BTreeMap<String, Server>,
    /// Answers on their way: when each comes, its peer, request and result.
    later: Vec<(u64, String, u64, SyncResult)>,
}

/// The driver's network port, its charges kept.
struct Charges(Arc<Mutex<Vec<(String, String)>>>);

impl NetPort for Charges {
    fn verdict(&mut self, _: Ticket, _: Gossip) {}

    fn penalize(&mut self, peer: &Peer, why: &str) {
        self.0.lock().unwrap().push((name(peer), why.to_string()));
    }

    fn refetch(&mut self, _: Pair, _: Vec<B32>) {}

    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
}

impl Node {
    fn new(e: Eng, open: Open, now_ms: u64, wire: Arc<Wire>) -> Node {
        Node::with_net(e, open, now_ms, wire, None)
    }

    fn with_net(e: Eng, open: Open, now_ms: u64, wire: Arc<Wire>, net: Option<Box<dyn NetPort>>) -> Node {
        let shell = SyncShell::new(wire.clone(), Cfg::default(), None);
        Node::with_shell(e, open, now_ms, wire, shell, net)
    }

    fn with_shell(
        e: Eng,
        open: Open,
        now_ms: u64,
        wire: Arc<Wire>,
        shell: SyncShell,
        net: Option<Box<dyn NetPort>>,
    ) -> Node {
        let ports = Ports { sync: Some(Box::new(shell)), net, ..Ports::default() };
        let time = SetTime::at(now_ms, true);
        let core = Core::new(e, anchor(), open, clock(), time.clone(), ports, Caps::default());
        Node { core, wire, time, servers: BTreeMap::new(), later: Vec::new() }
    }

    fn serve(&mut self, peer: &str, s: Server, outbound: bool) {
        self.servers.insert(peer.into(), s);
        self.wire.up(peer, outbound, false);
    }

    /// Passes, each answered at once by the test peers, until two passes in
    /// a row send nothing; the last pass's result. (A pass's imports settle
    /// in the next, which may ask more.)
    fn settle(&mut self) -> Passed {
        let mut quiet = 0;
        for _ in 0..200 {
            let now = self.time.ms.load(Ordering::SeqCst);
            let (due, wait): (Vec<_>, Vec<_>) = std::mem::take(&mut self.later).into_iter().partition(|l| l.0 <= now);
            self.later = wait;
            for (_, peer, id, result) in due {
                self.core.inboxes().sync.push(Peer::Net(peer), SyncAnswer { id, result });
            }
            let p = self.core.pass();
            let sent = self.wire.take();
            quiet = if sent.is_empty() && !p.again { quiet + 1 } else { 0 };
            if quiet == 2 {
                return p;
            }
            for s in sent {
                let refused = |p: &str| self.servers.get(p).is_some_and(|s| s.refusing);
                let (peer, id, result) = match s {
                    Sent::Status(id, p) | Sent::Range(id, p, ..) | Sent::Roots(id, p, _) if refused(&p) => {
                        (p, id, Some(SyncResult::Failed(SyncFailure::Refused)))
                    }
                    Sent::Status(id, p) => {
                        let r = self.servers.get(&p).map(|s| SyncResult::Status(s.status().encode()));
                        (p, id, r)
                    }
                    Sent::Range(id, p, ..) if self.servers.get(&p).is_some_and(|s| s.ranges == Ranges::OverCap) => {
                        (p, id, Some(SyncResult::Failed(SyncFailure::BadAnswer)))
                    }
                    // The bridge refuses a range over 64 slots at once.
                    Sent::Range(id, p, _, count) if count > 64 => {
                        (p, id, Some(SyncResult::Failed(SyncFailure::Refused)))
                    }
                    Sent::Range(id, p, from, count) => {
                        let now = self.time.ms.load(Ordering::SeqCst);
                        // No answer: the bridge ends the request at 65 s.
                        if self.servers.get(&p).is_some_and(|s| {
                            s.ranges == Ranges::Never || s.talker || (s.withhold && s.range(from, count).is_empty())
                        }) {
                            self.later.push((now + BRIDGE_CUT_MS, p, id, SyncResult::Failed(SyncFailure::Timeout)));
                            continue;
                        }
                        let r = self.servers.get(&p).map(|s| SyncResult::Blocks(s.range(from, count)));
                        let delay = self.servers.get(&p).map_or(0, |s| s.delay_ms);
                        if delay > BRIDGE_CUT_MS {
                            self.later.push((now + BRIDGE_CUT_MS, p, id, SyncResult::Failed(SyncFailure::Timeout)));
                            continue;
                        }
                        if delay > 0 {
                            self.later.push((
                                now + delay,
                                p,
                                id,
                                r.unwrap_or(SyncResult::Failed(SyncFailure::Dropped)),
                            ));
                            continue;
                        }
                        (p, id, r)
                    }
                    Sent::Roots(id, p, roots) => {
                        if self.servers.get(&p).is_some_and(|s| s.talker) {
                            let now = self.time.ms.load(Ordering::SeqCst);
                            self.later.push((now + BRIDGE_CUT_MS, p, id, SyncResult::Failed(SyncFailure::Timeout)));
                            continue;
                        }
                        let r = self.servers.get(&p).map(|s| SyncResult::Blocks(s.roots(&roots)));
                        (p, id, r)
                    }
                    Sent::Chunk(id, p, req) => {
                        let req = Request::decode(&req).expect("the shell's request");
                        let day = self.servers.get(&p).and_then(|s| s.lists.as_ref()).map(|(i, l)| (i, l));
                        (p, id, Some(SyncResult::Chunk(chunks::answer(day, None, &req))))
                    }
                };
                let result = result.unwrap_or(SyncResult::Failed(SyncFailure::Dropped));
                self.core.inboxes().sync.push(Peer::Net(peer), SyncAnswer { id, result });
            }
        }
        panic!("sync didn't settle in 200 passes");
    }

    fn gossip(&self, from: &str, b: &Owned) {
        let r =
            Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
        self.core.inboxes().blocks.push(Peer::Net(from.into()), r);
    }

    fn head(&self) -> B32 {
        self.core.chain().tree().head()
    }
}

// ---------------------------------------------------------- the engine's

/// ENGINE.md 7: a node 50 blocks behind its peer catches up by range from
/// its finalized block, signs nothing meanwhile, and follows once level.
#[test]
fn a_node_50_behind_catches_up() {
    let (chain, bs) = blocks(50);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(51) + 1, wire.clone());
    n.serve("a", Server::new(&bs), true);
    let first = n.core.pass();
    assert_eq!(first.snapshot.follows, Follow::CatchingUp, "not compared yet");
    let p = n.settle();
    assert_eq!(n.head(), bs[49].root());
    assert_eq!(n.core.chain().tree().head_state().entries().unwrap(), chain.state.entries().unwrap());
    assert_eq!(p.snapshot.counts.kept, 50);
    assert_eq!(wire.ranges(), vec![("a".to_string(), 1, 50)], "one range from the finalized block up");
    assert!(wire.charged().is_empty());
    assert_eq!(p.snapshot.follows, Follow::Following);
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[49].root())));
}

/// A peer restarting refuses every request while its chain opens (its
/// replay, node-net's bridge until its engine runs). That is no failure:
/// the peer is skipped for one status interval, never rested for
/// `rest_ms`. A validator whose only peers are its two sentries, both
/// refusing for 100 s, follows within one status interval of their
/// serving. (Rested, as before, it waited 10 minutes.)
#[test]
fn sentries_that_refuse_while_they_open_are_followed_within_a_status_interval_of_serving() {
    let (_, bs) = blocks(20);
    let wire = Arc::new(Wire::default());
    let start = clock().slot_start(21) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), start, wire.clone());
    for p in ["sentry-1", "sentry-2"] {
        n.serve(p, Server { refusing: true, ..Server::new(&bs) }, true);
    }
    let mut t = start;
    while t < start + 100_000 {
        n.time.ms.store(t, Ordering::SeqCst);
        n.settle();
        t += 1_000;
    }
    assert_eq!(n.head(), anchor(), "nothing came while they refused");
    assert!(wire.statuses() >= 6, "each asked again every status interval: {}", wire.statuses());
    for p in ["sentry-1", "sentry-2"] {
        n.servers.get_mut(p).unwrap().refusing = false;
    }
    let serving = t;
    while n.head() != bs[19].root() {
        assert!(
            t <= serving + Cfg::default().sync.status_ms,
            "followed within one status interval of serving: at {} s, head {:?}",
            (t - serving) / 1_000,
            n.head()
        );
        n.time.ms.store(t, Ordering::SeqCst);
        n.settle();
        t += 1_000;
    }
    assert!(wire.charged().is_empty(), "a refusal charges no one: {:?}", wire.charged());
    assert!(wire.rests().is_empty(), "nor rests anyone: {:?}", wire.rests());
}

/// A peer whose requests of one kind go unanswered three times in a row
/// rests for 10 minutes, and the node's log is told so, with why; once the
/// rest is over, that the peer is asked again.
#[test]
fn a_rest_and_its_end_are_told_to_the_log_with_why() {
    let (_, bs) = blocks(20);
    let wire = Arc::new(Wire::default());
    let start = clock().slot_start(21) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), start, wire.clone());
    n.serve("mute", Server { ranges: Ranges::Never, ..Server::new(&bs) }, true);
    let mut t = start;
    while wire.rests().is_empty() && t < start + 600_000 {
        n.time.ms.store(t, Ordering::SeqCst);
        n.settle();
        t += 5_000;
    }
    let why = "its last requests of one kind got no answer it could use".to_string();
    assert_eq!(wire.rests(), [("mute".to_string(), 10, why)]);
    assert!(wire.again().is_empty());
    let rested_at = t;
    while wire.again().is_empty() && t < rested_at + 700_000 {
        n.time.ms.store(t, Ordering::SeqCst);
        n.settle();
        t += 5_000;
    }
    assert_eq!(wire.again(), ["mute"], "asked again once its rest is over");
    assert!(t >= rested_at + 590_000, "not before: at {} s", (t - rested_at) / 1_000);
    assert_eq!(wire.rests().len(), 1, "the one rest, told once");
}

/// 2.8: a block whose parent the node lacks is held by the engine, and its
/// parent asked by root of its sender first; no range is asked when the
/// node is level with its peers.
#[test]
fn a_missing_parent_is_fetched_by_root() {
    let (_, bs) = blocks(11);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(11) + 1, wire.clone());
    // A sender's share of the blocks inbox is 8 a pass.
    for b in &bs[..9] {
        n.gossip("g", b);
        n.core.pass();
    }
    assert_eq!(n.head(), bs[8].root());
    n.serve("a", Server::new(&bs), true);
    n.gossip("a", &bs[10]);
    let p = n.settle();
    assert_eq!(n.head(), bs[10].root(), "the parent came, and its child with it");
    assert_eq!(wire.by_root(), vec![("a".to_string(), vec![bs[9].root()])], "of the sender");
    assert!(wire.ranges().is_empty(), "level with its peer: no range");
    assert_eq!(p.snapshot.follows, Follow::Following);
    assert!(wire.charged().is_empty());
}

/// 3.5: ranges whose blocks don't link charge the peer that served them,
/// which rests; the range goes to another peer, and the chain comes.
#[test]
fn a_peer_serving_wrong_ranges_is_charged_and_dropped() {
    let (_, bs) = blocks(50);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(51) + 1, wire.clone());
    n.serve("liar", Server { chain: bs.clone(), ranges: Ranges::Gapped, ..Server::new(&[]) }, true);
    n.settle();
    assert_eq!(n.head(), anchor(), "nothing from the liar");
    assert_eq!(wire.charged(), vec![("liar".to_string(), "blocks that don't link".to_string())]);
    assert_eq!(wire.ranges(), vec![("liar".to_string(), 1, 50)]);
    n.serve("good", Server::new(&bs), false);
    n.settle();
    assert_eq!(n.head(), bs[49].root());
    assert_eq!(wire.charged().len(), 1, "charged once");
    assert_eq!(wire.ranges()[1..], [("good".to_string(), 1, 50)], "the liar rests");
}

/// ENGINE.md 4: a block of a range that the engine executes and finds
/// invalid costs its peer one charge, the driver's when a network port is
/// wired, the shell's when none is; the range goes to no one else here.
#[test]
fn an_invalid_block_is_charged_once() {
    let (_, bs) = blocks(5);
    // Field 8 not the state commitment: validity step 6.
    let bad = bs[4].with(|b| b.header().state_commitment = [9; 32]);
    let mut served = bs[..4].to_vec();
    served.push(bad);
    for wired in [false, true] {
        let wire = Arc::new(Wire::default());
        let driver = Arc::new(Mutex::new(Vec::new()));
        let net: Option<Box<dyn NetPort>> = wired.then(|| Box::new(Charges(driver.clone())) as Box<dyn NetPort>);
        let mut n =
            Node::with_net(engine(Logged::new()), Open::default(), clock().slot_start(6) + 1, wire.clone(), net);
        n.serve("bad", Server::new(&served), true);
        let p = n.settle();
        assert_eq!(n.head(), bs[3].root(), "wired {wired}: the valid blocks kept");
        assert_eq!(p.snapshot.counts.invalid, 1);
        let shell = wire.charged();
        let by_driver = driver.lock().unwrap().clone();
        if wired {
            assert!(shell.is_empty(), "{shell:?}");
            assert_eq!(by_driver.len(), 1, "{by_driver:?}");
            assert_eq!(by_driver[0].0, "bad");
        } else {
            assert_eq!(shell, vec![("bad".to_string(), "an invalid block".to_string())]);
        }
    }
}

/// Review M1, end to end with the driver's word (`Outcome::charged`): the
/// outbound peer serves the invalid block first, which the engine executes;
/// the driver charges it through the network port, and the shell doesn't
/// again. The range goes to the inbound peer, which serves the same block:
/// a copy of a root judged invalid, which the driver doesn't charge, so the
/// shell does, once.
#[test]
fn a_copy_of_an_invalid_root_is_charged_by_the_shell() {
    let (_, bs) = blocks(5);
    let bad = bs[4].with(|b| b.header().state_commitment = [9; 32]);
    // A child of it at slot 9 keeps the peers' heads ahead, so the range
    // goes on to the second peer.
    let s = schedule();
    let mut on_bad = TestChain::anchored(s.clone(), genesis(&s));
    for b in &bs[..4] {
        on_bad.apply(b);
    }
    on_bad.root = bad.root();
    let child = on_bad.build(9, Body::default());
    let mut served = bs[..4].to_vec();
    served.extend([bad, child]);
    let wire = Arc::new(Wire::default());
    let driver = Arc::new(Mutex::new(Vec::new()));
    let net: Option<Box<dyn NetPort>> = Some(Box::new(Charges(driver.clone())));
    let mut n = Node::with_net(engine(Logged::new()), Open::default(), clock().slot_start(10) + 1, wire.clone(), net);
    n.serve("first", Server::new(&served), true);
    n.settle();
    n.serve("second", Server::new(&served), false);
    let p = n.settle();
    assert_eq!(n.head(), bs[3].root());
    assert_eq!(p.snapshot.counts.invalid, 1, "executed once");
    let by_driver: Vec<String> = driver.lock().unwrap().iter().map(|(p, _)| p.clone()).collect();
    assert_eq!(by_driver, vec!["first".to_string()]);
    assert_eq!(wire.charged(), vec![("second".to_string(), "an invalid block".to_string())]);
}

/// A peer that goes away gives its open range to another at once, with no
/// charge and no wait for the request's deadline.
#[test]
fn a_peer_that_goes_away_gives_its_range_to_another() {
    let (_, bs) = blocks(50);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(51) + 1, wire.clone());
    n.serve("slow", Server { chain: bs.clone(), ranges: Ranges::Never, ..Server::new(&[]) }, true);
    n.settle();
    assert_eq!(n.head(), anchor());
    wire.down("slow");
    n.serve("b", Server::new(&bs), true);
    n.settle();
    assert_eq!(n.head(), bs[49].root());
    assert_eq!(wire.ranges(), vec![("slow".to_string(), 1, 50), ("b".to_string(), 1, 50)]);
    assert!(wire.charged().is_empty());
}

/// follow's lag: a head more than an epoch behind the clock asks every
/// peer's status again once `ask_ms` has passed, long before
/// `status_idle_ms`; signing goes on, since no peer has newer blocks.
#[test]
fn a_head_behind_the_clock_asks_every_status_again() {
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(40) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("a", Server::new(&[]), true);
    n.settle();
    assert_eq!(wire.statuses(), 1);
    n.time.set(now + Cfg::default().follow.ask_ms);
    let p = n.settle();
    assert_eq!(wire.statuses(), 2, "asked again at the lag");
    assert_eq!(p.snapshot.follows, Follow::Following);
}

/// 2.7, hook 9: the release checkpoint's block is fetched by root, then its
/// chain back to the anchor; fork choice gets the release chain in the
/// call that hands over its first block, and the walk's blocks are kept.
#[test]
fn the_release_chain_is_walked_back_to_the_anchor() {
    let (_, bs) = blocks(30);
    let wire = Arc::new(Wire::default());
    // Its epoch one whose first slot is at or after its block's, slot 20,
    // as a checkpoint's is: fork choice leaves out one its block comes after.
    let epoch = (0..).find(|e| clock().first_slot(*e) >= 20).unwrap();
    let release = Release { epoch, root: bs[19].root(), known: None };
    let shell = SyncShell::new(wire.clone(), Cfg::default(), Some(release));
    let now = clock().slot_start(31) + 1;
    let mut n = Node::with_shell(engine(Logged::new()), Open::default(), now, wire.clone(), shell, None);
    // A peer whose finalized checkpoint is the release's, as the network's
    // is when a release is cut: the walk asks one at that epoch or later.
    n.serve("a", Server { claim: Some((epoch, bs[19].root(), 20)), ..Server::new(&bs) }, true);
    let p = n.settle();
    assert_eq!(wire.by_root().first(), Some(&("a".to_string(), vec![bs[19].root()])), "the release block first");
    let r = n.core.choice().and_then(|c| c.fc().release().cloned()).expect("fork choice has the release");
    assert_eq!((r.slot, r.root), (20, bs[19].root()));
    // Block i at slot i + 1, the release block at 20.
    assert_eq!(r.chain, bs[..20].iter().zip(1u64..).map(|(b, slot)| (b.root(), slot)).collect());
    // Every block is held; the head stays on the release block, justified
    // and finalized at the release's epoch, which this test chain's later
    // blocks don't carry.
    assert!(n.core.choice().unwrap().fc().blocks().any(|(root, _)| root == bs[29].root()), "the last block held");
    assert_eq!(wire.ranges(), vec![("a".to_string(), 1, 19), ("a".to_string(), 21, 10)], "the walk's, then past it");
    assert_eq!(p.snapshot.last_illegal, None, "the release came before any block");
}

/// A range answer whose bytes are no block is a wrong answer: the peer is
/// charged, and nothing goes to the engine.
#[test]
fn a_range_that_doesnt_decode_is_charged() {
    let (_, bs) = blocks(10);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(11) + 1, wire.clone());
    n.serve("bad", Server { chain: bs, ranges: Ranges::Garbage, ..Server::new(&[]) }, true);
    let p = n.settle();
    assert_eq!(wire.charged(), vec![("bad".to_string(), "an answer that doesn't decode".to_string())]);
    assert_eq!(p.snapshot.counts.received, 0);
    assert_eq!(n.head(), anchor());
}

/// Range answers over this release's caps, as a later release's bigger
/// blocks would be, are failures: the peer is charged nothing, and rests
/// only after three in a row, as rc.17 had it.
#[test]
fn answers_over_this_releases_caps_rest_their_peer_after_three_uncharged() {
    let (_, bs) = blocks(10);
    let wire = Arc::new(Wire::default());
    let start = clock().slot_start(11) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), start, wire.clone());
    n.serve("newer", Server { chain: bs, ranges: Ranges::OverCap, ..Server::new(&[]) }, true);
    let mut t = start;
    while wire.rests().is_empty() && t < start + 600_000 {
        n.time.ms.store(t, Ordering::SeqCst);
        n.settle();
        t += 5_000;
    }
    let why = "its last requests of one kind got no answer it could use".to_string();
    assert_eq!(wire.rests(), [("newer".to_string(), 10, why)]);
    assert!(wire.charged().is_empty(), "no charge: {:?}", wire.charged());
    assert_eq!(n.head(), anchor());
}

/// A restart resumes from the finalized block: the blocks the store kept
/// come back held, and only the rest are added.
#[test]
fn a_restart_resumes_from_finality() {
    let (chain, bs) = blocks(50);
    let now = clock().slot_start(51) + 1;
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire);
    n.serve("a", Server::new(&bs[..30]), true);
    n.settle();
    assert_eq!(n.head(), bs[29].root());

    let disk = n.core.into_chain().into_store();
    let s = schedule();
    let (e, opened) =
        Engine::open(disk, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays), Peer::Own).expect("an open");
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(e, opened.into(), now, wire.clone());
    n.core.pass();
    assert_eq!(n.head(), bs[29].root(), "the store kept the head");
    n.serve("b", Server::new(&bs), true);
    let p = n.settle();
    assert_eq!(n.head(), bs[49].root());
    assert_eq!(n.core.chain().tree().head_state().entries().unwrap(), chain.state.entries().unwrap());
    assert_eq!(wire.ranges().first(), Some(&("b".to_string(), 1, 50)), "from the finalized block, the anchor");
    assert_eq!(p.snapshot.counts.kept, 20, "the 30 held come back held");
    assert_eq!(p.snapshot.follows, Follow::Following);
}

// ------------------------------------------------------------ the lists'

fn w(i: u32) -> [u8; 20] {
    Wallet::from_seed(format!("h12-lists-{i}").as_bytes()).address()
}

/// A day of 300 wallets, 5 changes, 3 pairs and 40 actors, each list
/// ascending, the item's roots and counts its.
fn day() -> (TdhDailyApply, Lists) {
    let mut addrs: Vec<[u8; 20]> = (0..300).map(w).collect();
    addrs.sort_unstable();
    let leaves: Vec<TdhLeaf> = addrs
        .iter()
        .enumerate()
        .map(|(i, a)| TdhLeaf {
            wallet: *a,
            cid: [i as u8; 32],
            identity_tdh: 1_000 + i as u64,
            wallet_tdh: 500 + i as u64,
            wallet_count: 1,
        })
        .collect();
    let changes = addrs[..5].to_vec();
    let pairs: Vec<([u8; 20], [u8; 20])> = (0..3).map(|i| (addrs[i], addrs[i + 1])).collect();
    let actors: Vec<Actor> = addrs[..40].iter().map(|a| Actor::new(*a, &[w(1_000)], &[])).collect();
    let item = TdhDailyApply {
        cycle_day: 20_771,
        wallet_root: tdh::wallet_root(&leaves),
        wallet_count: 300,
        changes_root: tdh::changes_root(&changes),
        changes_count: 5,
        pairs_root: tdh::pairs_root(&pairs),
        pairs_count: 3,
        actors_root: tdh::actors_root(&actors),
        actors_count: 40,
        ..TdhDailyApply::default()
    };
    (item, Lists { leaves, changes, pairs, actors })
}

/// How a test peer answers chunks.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Chunks {
    Serve,
    /// A chunk with one byte of its first entry changed.
    Flip,
    NotHeld,
}

/// Answers every chunk request sent, until none is left; what the fetch
/// put together.
fn fetch(
    f: &mut ListsFetch,
    wire: &Wire,
    item: &TdhDailyApply,
    lists: &Lists,
    peers: &[(&str, Chunks)],
) -> Vec<(u32, B32, Lists)> {
    fetch_days(f, wire, 1_000, &[(item, lists)], peers)
}

/// As [`fetch`], each peer holding every day of `days`.
fn fetch_days(
    f: &mut ListsFetch,
    wire: &Wire,
    from_ms: u64,
    days: &[(&TdhDailyApply, &Lists)],
    peers: &[(&str, Chunks)],
) -> Vec<(u32, B32, Lists)> {
    let mut done = Vec::new();
    let mut now = from_ms;
    for _ in 0..100 {
        let sent = wire.take();
        if sent.is_empty() {
            now += 61_000;
            f.tick(now, wire, &mut done);
            if wire.sent.lock().unwrap().is_empty() {
                break;
            }
            continue;
        }
        for s in sent {
            let Sent::Chunk(id, p, req) = s else { panic!("only chunks: {s:?}") };
            let how = peers.iter().find(|(q, _)| *q == p).map(|(_, h)| *h).unwrap();
            let req = Request::decode(&req).unwrap();
            let day = days.iter().find(|(i, _)| i.cycle_day == req.cycle_day).copied();
            let mut bytes = chunks::answer(day, None, &req);
            match how {
                Chunks::Serve => {}
                Chunks::Flip => bytes[2] ^= 1,
                Chunks::NotHeld => bytes = vec![chunks::NOT_HELD],
            }
            f.answer(now, &p, id, &SyncResult::Chunk(bytes), wire, &mut done);
        }
    }
    done
}

fn lists_fetch(wire: &Wire, peers: &[(&str, bool)]) -> ListsFetch {
    lists_fetch_with(Cfg::default().lists, wire, peers)
}

fn lists_fetch_with(cfg: chain_node::sm::lists::Cfg, wire: &Wire, peers: &[(&str, bool)]) -> ListsFetch {
    let mut f = ListsFetch::new(cfg);
    let mut done = Vec::new();
    for (p, rack) in peers {
        f.up(0, p, *rack, wire, &mut done);
        f.status(0, p, 0, wire, &mut done);
    }
    assert!(done.is_empty());
    f
}

/// 3.5's chain-tdh-lists: every chunk of every list asked, checked against
/// its root, and the day put together whole under the item's key.
#[test]
fn an_old_days_lists_are_fetched_chunk_by_chunk() {
    let (item, lists) = day();
    let wire = Wire::default();
    let mut f = lists_fetch(&wire, &[("rack", true), ("home", false)]);
    let mut done = Vec::new();
    f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    let done = fetch(&mut f, &wire, &item, &lists, &[("rack", Chunks::Serve), ("home", Chunks::Serve)]);
    assert_eq!(done, vec![(item.cycle_day, lists_key(&item), lists)]);
    // Two chunks of wallets, one of changes, one of pairs, two of actors.
    let asked = wire.log.lock().unwrap().len();
    assert_eq!(asked, 6);
    assert!(wire.charged().is_empty());
    assert!(f.days().is_empty());
}

/// A chunk that doesn't prove its root charges its peer once, which rests;
/// another peer serves the day.
#[test]
fn a_bad_chunk_charges_its_peer() {
    let (item, lists) = day();
    let wire = Wire::default();
    let mut f = lists_fetch(&wire, &[("bad", true), ("home", false)]);
    let mut done = Vec::new();
    f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    let done = fetch(&mut f, &wire, &item, &lists, &[("bad", Chunks::Flip), ("home", Chunks::Serve)]);
    assert_eq!(done, vec![(item.cycle_day, lists_key(&item), lists)]);
    let charged = wire.charged();
    assert_eq!(charged.len(), 1, "{charged:?}");
    assert_eq!(charged[0].0, "bad");
}

/// 0x00: a peer that doesn't hold the day charges nothing, and another
/// peer is asked.
#[test]
fn a_peer_without_the_day_charges_nothing() {
    let (item, lists) = day();
    let wire = Wire::default();
    let mut f = lists_fetch(&wire, &[("none", true), ("home", false)]);
    let mut done = Vec::new();
    f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    let done = fetch(&mut f, &wire, &item, &lists, &[("none", Chunks::NotHeld), ("home", Chunks::Serve)]);
    assert_eq!(done, vec![(item.cycle_day, lists_key(&item), lists)]);
    assert!(wire.charged().is_empty());
    assert!(f.counts().not_held >= 1);
}

/// An answer that isn't a chunk, to a chunk request, is a bad answer.
#[test]
fn blocks_for_a_chunk_request_charge_the_peer() {
    let (item, _) = day();
    let wire = Wire::default();
    let mut f = lists_fetch(&wire, &[("odd", true)]);
    let mut done = Vec::new();
    f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    let Some(Sent::Chunk(id, p, _)) = wire.take().into_iter().next() else { panic!("a chunk asked") };
    assert!(f.answer(2_000, &p, id, &SyncResult::Blocks(vec![]), &wire, &mut done));
    assert_eq!(wire.charged(), vec![("odd".to_string(), "an answer that isn't a chunk".to_string())]);
    assert!(!f.answer(2_000, &p, id, &SyncResult::Blocks(vec![]), &wire, &mut done), "answered once");
}

/// Review M2, end to end: an old day's block (2.8 step 7) at or below the
/// release's slot applies TDH day N0, whose lists the store lacks. The walk
/// brings the release chain, fork choice and the engine take the release,
/// and the engine asks for the day (Out::WantLists). The shell fetches every
/// chunk from a peer whose status serves the block, checks each, and the
/// driver stores the lists under the item's key; the waiting blocks go in.
#[test]
fn an_old_days_lists_the_engine_asks_for_come_and_its_blocks_go_in() {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    let b1 = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    c.apply(&b1);
    let b2 = c.build(2, Body::default());
    c.apply(&b2);
    let wire = Arc::new(Wire::default());
    let release = Release { epoch: 0, root: b2.root(), known: None };
    let shell = SyncShell::new(wire.clone(), Cfg::default(), Some(release));
    let now = clock().slot_start(3) + 1;
    let mut n = Node::with_shell(engine(Logged::new()), Open::default(), now, wire.clone(), shell, None);
    let server = Server { lists: Some((item, tdh_lists())), ..Server::new(&[b1.clone(), b2.clone()]) };
    n.serve("rack", server, true);
    n.settle();
    assert!(wire.log.lock().unwrap().iter().any(|x| matches!(x, Sent::Chunk(..))), "the day was asked for");
    let key = lists_key(&item);
    assert_eq!(n.core.chain().store().tdh(N0, &key), Some(&tdh_lists()), "stored under the item's key");
    assert_eq!(n.head(), b2.root(), "the old day's blocks went in");
    assert_eq!(n.core.chain().tree().head_state().entries().unwrap(), c.state.entries().unwrap());
    assert!(wire.charged().is_empty());
}

/// The shell's peer tables when full: with room for one peer in sync's
/// table and in the lists', peers that come while another holds the place
/// are taken by neither; once the first goes, the next pass names one of
/// them to both, a peer this node dialed before an inbound one whose ID
/// sorts first, and the release chain and the old day's lists come from
/// it. In rc.16 the shell noted each peer as named and never named it
/// again, so a rack whose 256 places had filled heard of no new peer while
/// the old ones left. (Must-fail on rc.16, and with either machine's
/// naming again, or the dialed peers' turn first, taken out.)
#[test]
fn a_peer_past_a_full_table_is_taken_once_a_place_frees() {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut c, N0);
    let b1 = c.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    c.apply(&b1);
    let b2 = c.build(2, Body::default());
    c.apply(&b2);
    let wire = Arc::new(Wire::default());
    let release = Release { epoch: 0, root: b2.root(), known: None };
    let mut cfg = Cfg::default();
    cfg.sync.max_peers = 1;
    cfg.lists.max_peers = 1;
    let shell = SyncShell::new(wire.clone(), cfg, Some(release));
    let now = clock().slot_start(3) + 1;
    let mut n = Node::with_shell(engine(Logged::new()), Open::default(), now, wire.clone(), shell, None);
    n.serve("first", Server { talker: true, ..Server::new(&[]) }, true);
    n.settle();
    let server = Server { lists: Some((item, tdh_lists())), ..Server::new(&[b1.clone(), b2.clone()]) };
    n.serve("rack", server, true);
    n.serve("early", Server { talker: true, ..Server::new(&[]) }, false);
    n.settle();
    let asked = |wire: &Wire, peer: &str| {
        wire.log.lock().unwrap().iter().any(|x| match x {
            Sent::Status(_, p) | Sent::Roots(_, p, _) | Sent::Range(_, p, ..) | Sent::Chunk(_, p, _) => p == peer,
        })
    };
    assert!(!asked(&wire, "rack") && !asked(&wire, "early"), "the tables are full: nothing is asked of the others");
    assert_eq!(n.head(), anchor());
    n.wire.down("first");
    n.settle();
    assert!(asked(&wire, "rack"));
    assert!(!asked(&wire, "early"), "the dialed peer took the place");
    assert!(wire.log.lock().unwrap().iter().any(|x| matches!(x, Sent::Chunk(_, p, _) if p == "rack")), "the day");
    assert_eq!(n.core.chain().store().tdh(N0, &lists_key(&item)), Some(&tdh_lists()));
    assert_eq!(n.head(), b2.root(), "the release chain came");
}

/// A day refused for want of room (`NoRoom`) waits in the shell, since the
/// engine asks for a day once: when the day before it is in, it is
/// offered again, with no second ask, and fetched.
#[test]
fn a_day_refused_for_room_is_offered_again_when_room_frees() {
    let (first, first_lists) = day();
    let mut second = first;
    second.cycle_day += 1;
    let cfg = chain_node::sm::lists::Cfg { max_days: 1, ..Cfg::default().lists };
    let wire = Wire::default();
    let mut f = lists_fetch_with(cfg, &wire, &[("rack", true)]);
    let mut done = Vec::new();
    f.need(1_000, first.cycle_day, first, 40, &wire, &mut done);
    f.need(1_000, second.cycle_day, second, 40, &wire, &mut done);
    let (k1, k2) = (lists_key(&first), lists_key(&second));
    assert_eq!(
        (f.days(), f.kept(), f.counts().refused),
        (vec![(first.cycle_day, k1)], vec![(second.cycle_day, k2)], 1)
    );
    let both = [(&first, &first_lists), (&second, &first_lists)];
    let done = fetch_days(&mut f, &wire, 1_000, &both, &[("rack", Chunks::Serve)]);
    let days: Vec<(u32, B32)> = done.iter().map(|(d, k, _)| (*d, *k)).collect();
    assert_eq!(days, vec![(first.cycle_day, k1), (second.cycle_day, k2)], "offered again once the first ended");
    assert!(f.kept().is_empty() && f.days().is_empty());
}

/// Shell M3: a fetch no peer holds ends after three rounds of 0x00, its
/// item parked; `PARK_MS` later it is offered again, with no second ask
/// from the engine, and a peer that now holds the day gives it.
#[test]
fn a_fetch_no_peer_holds_is_parked_and_offered_again() {
    let (item, lists) = day();
    let wire = Wire::default();
    let mut f = lists_fetch(&wire, &[("rack", true)]);
    let mut done = Vec::new();
    f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    let done = fetch(&mut f, &wire, &item, &lists, &[("rack", Chunks::NotHeld)]);
    assert!(done.is_empty());
    assert_eq!((f.days(), f.kept(), f.counts().parked), (vec![], vec![(item.cycle_day, lists_key(&item))], 1));
    let mut done = Vec::new();
    let later = 1_000 + chain_node::sync::lists::PARK_MS + 400_000;
    f.tick(later, &wire, &mut done);
    assert_eq!(f.days(), vec![(item.cycle_day, lists_key(&item))], "offered again");
    let done = fetch_days(&mut f, &wire, later, &[(&item, &lists)], &[("rack", Chunks::Serve)]);
    assert_eq!(done, vec![(item.cycle_day, lists_key(&item), lists)]);
}

// ---- review draft A on draft B: the stuck cases over the real SyncShell
// (CUT-LOG check 15), and the shell's half of the claims rule. The ones
// marked RED fail and name the finding
// (REVIEW-H12-sync-draft B.md).

/// The first slot of epoch `e` on the test chain's clock.
fn first_slot(e: u64) -> u64 {
    let c = clock();
    (0..).find(|s| c.epoch(*s) >= e).expect("an epoch's first slot")
}

/// `ticks` ticks of 30 s after `now`, `each` before each: how many of them
/// left the driver's follow gate off Following, so the duties not signing.
fn not_following_for(n: &mut Node, now: u64, ticks: u64, mut each: impl FnMut(&mut Node, u64)) -> u64 {
    let mut count = 0;
    for i in 1..=ticks {
        each(n, i);
        n.time.set(now + i * 30_000);
        if n.settle().snapshot.follows != Follow::Following {
            count += 1;
        }
    }
    count
}

/// Kills SH1 (the shell's `held`): a peer that answers statuses alone and
/// claims a later finalized epoch at a block this node holds starts
/// nothing. Bound: nothing but statuses asked of it, no one charged, and
/// the duties signing throughout an hour.
#[test]
fn shell_a_status_only_peer_claiming_a_held_block_starts_nothing() {
    let (_, bs) = blocks(30);
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(first_slot(4).max(31)) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("a", Server::new(&bs), true);
    let p = n.settle();
    assert_eq!(
        n.head(),
        bs[29].root(),
        "ranges {:?}; charged {:?}; follows {:?}",
        wire.ranges(),
        wire.charged(),
        p.snapshot.follows
    );
    let liar = Server { claim: Some((1, bs[19].root(), 20)), talker: true, ..Server::new(&bs) };
    n.serve("i-liar", liar, false);
    let not_following = not_following_for(&mut n, now, 120, |_, _| {});
    assert_eq!(not_following, 0);
    let asked: Vec<Sent> = wire
        .log
        .lock()
        .unwrap()
        .iter()
        .filter(|s| matches!(s, Sent::Range(_, p, ..) | Sent::Roots(_, p, _) if p == "i-liar"))
        .cloned()
        .collect();
    assert!(asked.is_empty(), "{asked:?}");
    assert!(wire.charged().is_empty(), "{:?}", wire.charged());
}

/// The hidden gap over the real shell: an outbound liar whose ranges are
/// empty hides blocks 31 to 120, more than orphan_reach past this node's
/// head, and claims its own finalized block; an inbound honest peer claims
/// another. Bound: the chain comes within 20 minutes; the honest peer never
/// charged.
#[test]
fn shell_a_hidden_gap_wider_than_orphan_reach_still_comes() {
    let (_, bs) = blocks(120);
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(first_slot(4).max(121)) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("seed", Server::new(&bs[..30]), true);
    n.settle();
    assert_eq!(n.head(), bs[29].root());
    wire.down("seed");
    let liar = Server {
        ranges: Ranges::Empty,
        claim: Some((1, bs[59].root(), 60)),
        by_root: Some(Vec::new()),
        ..Server::new(&bs)
    };
    n.serve("a-liar", liar, true);
    n.serve("h-honest", Server { claim: Some((1, bs[89].root(), 90)), ..Server::new(&bs) }, false);
    let mut came = None;
    for i in 1..=40u64 {
        n.time.set(now + i * 30_000);
        n.settle();
        if n.head() == bs[119].root() {
            came = Some(i);
            break;
        }
    }
    assert!(came.is_some(), "the chain never came; charged {:?}; ranges {:?}", wire.charged(), wire.ranges());
    assert!(wire.charged().iter().all(|(p, _)| p != "h-honest"), "{:?}", wire.charged());
}

/// RED (review High, W5) over the real shell: an inbound liar
/// claims a later finalized epoch at a fork block this node lacks (96, on a
/// fork from 93), gives it by root, withholds its parent, and never answers
/// a range. Every 90 s a block whose parent no peer has is gossiped, so the
/// engine wants a root, and the liar's empty by-root answers reset its
/// failed count. Bound: the duties not signing for at most 16 of 240
/// half-minutes (two hours); the honest peer never charged.
#[test]
fn shell_w5_a_claim_with_no_parent_given_doesnt_stop_the_duties() {
    let (_, bs) = blocks(100);
    let f1 = bs[94].with(|b| b.header().parent_root = bs[92].root());
    let f2 = bs[95].with(|b| b.header().parent_root = f1.root());
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(first_slot(3).max(101)) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("h-honest", Server::new(&bs), true);
    n.settle();
    assert_eq!(n.head(), bs[99].root());
    let liar = Server {
        ranges: Ranges::Never,
        claim: Some((1, f2.root(), 96)),
        by_root: Some(vec![f2.clone()]),
        ..Server::new(&bs)
    };
    n.serve("i-liar", liar, false);
    let not_following = not_following_for(&mut n, now, 240, |n, i| {
        if i % 3 == 0 {
            let mut parent = [0x90u8; 32];
            parent[24..].copy_from_slice(&i.to_be_bytes());
            let orphan = bs[(i % 90) as usize].with(|b| b.header().parent_root = parent);
            n.gossip("g", &orphan);
        }
    });
    assert!(
        not_following <= 16,
        "not signing in {not_following} of 240 half-minutes; charged {:?}; ranges to the liar {}",
        wire.charged(),
        wire.ranges().iter().filter(|r| r.0 == "i-liar").count()
    );
    assert!(wire.charged().iter().all(|(p, _)| p != "h-honest"), "{:?}", wire.charged());
}

/// Kills SH5 (the shell's slot of slack): at the last slot of an epoch e,
/// past the peer's head, a peer whose clock is a moment ahead, in e + 1,
/// has e - 1 finalized. Bound: its status taken, no one charged.
#[test]
fn shell_a_peer_a_slot_ahead_at_an_epoch_boundary_isnt_charged() {
    let (_, bs) = blocks(30);
    let wire = Arc::new(Wire::default());
    let e = clock().epoch(40);
    let now = clock().slot_start(first_slot(e + 1) - 1) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("o1", Server { claim: Some((e - 1, bs[19].root(), 20)), ..Server::new(&bs) }, true);
    let p = n.settle();
    assert!(wire.charged().is_empty(), "{:?}", wire.charged());
    assert_eq!(n.head(), bs[29].root(), "ranges {:?}; follows {:?}", wire.ranges(), p.snapshot.follows);
}

/// Kills M10: at most 16 days refused for room wait to be offered again.
#[test]
fn at_most_16_refused_days_wait() {
    let (first, _) = day();
    let cfg = chain_node::sm::lists::Cfg { max_days: 1, ..Cfg::default().lists };
    let wire = Wire::default();
    let mut f = lists_fetch_with(cfg, &wire, &[("rack", true)]);
    let mut done = Vec::new();
    for d in 0..21u32 {
        let mut item = first;
        item.cycle_day += d;
        f.need(1_000, item.cycle_day, item, 40, &wire, &mut done);
    }
    assert_eq!(f.counts().refused, 20);
    assert_eq!(f.kept().len(), 16);
    assert_eq!(f.counts().dropped, 4);
}

// -------------------------------- DESIGN-sync-claims 5 over the real shell

/// Two hours of half-minutes.
const PROBE_TICKS: u64 = 240;

/// The half-minutes, of `ticks` after `now`, that left the duties not
/// signing, by their index.
fn paused_ticks(n: &mut Node, now: u64, ticks: u64, mut each: impl FnMut(&mut Node, u64)) -> Vec<u64> {
    let mut paused = Vec::new();
    for i in 1..=ticks {
        each(n, i);
        n.time.set(now + i * 30_000);
        if n.settle().snapshot.follows != Follow::Following {
            paused.push(i);
        }
    }
    paused
}

/// `peer` goes, a pass sees it gone, and it comes back.
fn reconnect(n: &mut Node, peer: &str, outbound: bool) {
    n.wire.down(peer);
    n.settle();
    n.wire.up(peer, outbound, false);
}

/// L1 over the real shell: finality-only claims never stop the duties.
/// An inbound liar claims a later finalized epoch at a fork block (96, on
/// a fork from 93), gives it by root, withholds its parent and never
/// answers a range. W4 as is; W5 with a gossiped block whose parent no one
/// has every 90 s; W8 with a new fork root every 5 minutes; W8b, W8 with
/// the liar reconnecting every minute. Bound: following in every
/// half-minute of two hours; the honest peer never charged. Must-fail:
/// finality claims on the gate.
#[test]
fn shell_l1_finality_only_claims_never_stop_the_duties() {
    let (_, bs) = blocks(100);
    let fork = |k: u64| {
        let f1 = bs[94].with(|b| b.header().parent_root = bs[92 - (k % 40) as usize].root());
        bs[95].with(|b| b.header().parent_root = f1.root())
    };
    for case in ["w4", "w5", "w8", "w8b"] {
        let wire = Arc::new(Wire::default());
        let now = clock().slot_start(first_slot(3).max(101)) + 1;
        let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
        n.serve("h-honest", Server::new(&bs), true);
        n.settle();
        assert_eq!(n.head(), bs[99].root());
        let f2 = fork(0);
        let liar = Server {
            ranges: Ranges::Never,
            claim: Some((1, f2.root(), 96)),
            by_root: Some(vec![f2]),
            ..Server::new(&bs)
        };
        n.serve("i-liar", liar, false);
        let paused = paused_ticks(&mut n, now, PROBE_TICKS, |n, i| {
            if case == "w5" && i % 3 == 0 {
                let mut parent = [0x90u8; 32];
                parent[24..].copy_from_slice(&i.to_be_bytes());
                let orphan = bs[(i % 90) as usize].with(|b| b.header().parent_root = parent);
                n.gossip("g", &orphan);
            }
            if (case == "w8" || case == "w8b") && i % 10 == 0 {
                let f2 = fork(i / 10);
                let s = n.servers.get_mut("i-liar").unwrap();
                s.claim = Some((1, f2.root(), 96));
                s.by_root = Some(vec![f2]);
            }
            if case == "w8b" && i % 2 == 0 {
                reconnect(n, "i-liar", false);
            }
        });
        assert!(paused.is_empty(), "{case}: not following at {paused:?}; charged {:?}", wire.charged());
        assert!(wire.by_root().iter().any(|(p, _)| p == "i-liar"), "{case}: the claim was fetched");
        assert!(wire.charged().iter().all(|(p, _)| p != "h-honest"), "{case}: {:?}", wire.charged());
    }
}

/// L2 and L3's network over the real shell: a node at block 100, the clock
/// at slot 600, and k liars each claiming a head at 600 and answering every
/// range empty, never, or after 50 s, reconnecting every minute, for
/// `ticks` half-minutes. The half-minutes not following.
fn shell_head_liars(k: usize, outbound: bool, ranges: Ranges, delay_ms: u64, ticks: u64) -> (Vec<u64>, Arc<Wire>) {
    let (_, bs) = blocks(100);
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(600) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("seed", Server::new(&bs), true);
    n.settle();
    assert_eq!(n.head(), bs[99].root());
    wire.down("seed");
    n.settle();
    let names: Vec<String> = (0..k).map(|i| format!("liar{i:02}")).collect();
    for name in &names {
        n.serve(name, Server { ranges, head: Some(600), delay_ms, ..Server::new(&bs) }, outbound);
    }
    let paused = paused_ticks(&mut n, now, ticks, |n, i| {
        if i % 2 == 0 {
            for name in &names {
                n.wire.down(name);
            }
            n.settle();
            for name in &names {
                n.wire.up(name, outbound, false);
            }
        }
    });
    (paused, wire)
}

/// The ways a head liar answers a range: empty, never, after 50 s.
const HOW: [(&str, Ranges, u64); 3] =
    [("empty", Ranges::Empty, 0), ("never", Ranges::Never, 0), ("slow", Ranges::Empty, 50_000)];

/// L2 over the real shell: 1 and 4 inbound head liars, each way of
/// answering, for two hours. Bound: not following in at most 6
/// half-minutes (180 s), all in the first 6. Must-fail: draft C's head
/// rule.
#[test]
fn shell_l2_inbound_head_liars_stop_the_duties_only_at_the_start() {
    for k in [1, 4] {
        for (how, ranges, delay) in HOW {
            let (paused, wire) = shell_head_liars(k, false, ranges, delay, PROBE_TICKS);
            assert!(paused.iter().all(|i| *i <= 6), "k {k}, {how}: not following at {paused:?}");
            assert!(!wire.ranges().is_empty(), "k {k}, {how}: the claims were fetched");
        }
    }
}

/// L2 over the real shell with 32 inbound head liars, each way of
/// answering, for 30 minutes each. What the shorter run asserts: the
/// start's pause ends within its 180 s, no later half-minute pauses, and
/// the liars' claims were fetched, through 30 reconnect cycles. A rest or
/// an unproven head lasts 10 minutes, so each can be taken and end within
/// the run, but the test doesn't assert that it did. The full two hours
/// with 32 liars are sync_rules' L2; over the real shell they take about
/// 6 minutes a way.
#[test]
fn shell_l2_32_inbound_head_liars_stop_the_duties_only_at_the_start() {
    for (how, ranges, delay) in HOW {
        let (paused, wire) = shell_head_liars(32, false, ranges, delay, 60);
        assert!(paused.iter().all(|i| *i <= 6), "{how}: not following at {paused:?}");
        assert!(!wire.ranges().is_empty(), "{how}: the claims were fetched");
    }
}

/// L3 over the real shell: one outbound head liar, each way of answering.
/// Bound as L2.
#[test]
fn shell_l3_an_outbound_head_liar_stops_the_duties_only_at_the_start() {
    for (how, ranges, delay) in HOW {
        let (paused, _) = shell_head_liars(1, true, ranges, delay, PROBE_TICKS);
        assert!(paused.iter().all(|i| *i <= 6), "{how}: not following at {paused:?}");
    }
}

/// L4 over the real shell: a lone peer whose statuses are refused (a head
/// from the future) is charged and counts as no peer: following from the
/// third half-minute (60 s). Then with a trusted peer beside it that goes
/// after ten minutes: following on, at most two half-minutes after it went.
/// Must-fail: refused peers counted for `alone`.
#[test]
fn shell_l4_a_lone_refused_liar_keeps_no_node_from_following() {
    let (_, bs) = blocks(20);
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(40) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("i-liar", Server { head: Some(10_000), ..Server::new(&bs) }, false);
    let paused = paused_ticks(&mut n, now, 20, |_, _| {});
    assert!(paused.iter().all(|i| *i <= 2), "not following at {paused:?}");
    assert!(wire.charged().iter().any(|(p, _)| p == "i-liar"), "refused and charged");
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("h-honest", Server::new(&bs), true);
    n.serve("i-liar", Server { head: Some(10_000), ..Server::new(&bs) }, false);
    let paused = paused_ticks(&mut n, now, 40, |n, i| {
        if i == 20 {
            n.wire.down("h-honest");
        }
    });
    assert!(paused.iter().all(|i| *i <= 2 || (20..=22).contains(i)), "not following at {paused:?}");
}

/// L5 over the real shell: a faulty proposer drip-feeds valid blocks past
/// this node's head, one each 10 slots, slower than the chain, claiming a
/// head at slot 600, and never answers a range with no block it revealed.
/// Each moves the head; the duties stop at most `grace_slots` for each,
/// beyond the start's `grace_slots`. The test chain's slots are 6 hours, so
/// the samples are hourly: not following in at most 25 samples for the
/// start and 25 for each block that moved the head (four slots span at most
/// 25 samples). Must-fail: a head move pausing with no time bound.
#[test]
fn shell_l5_a_drip_fed_chain_stops_the_duties_at_most_grace_slots_a_block() {
    let (_, bs) = blocks(112);
    let wire = Arc::new(Wire::default());
    let now = clock().slot_start(600) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), now, wire.clone());
    n.serve("seed", Server::new(&bs[..100]), true);
    n.settle();
    assert_eq!(n.head(), bs[99].root());
    wire.down("seed");
    n.settle();
    n.serve("i-proposer", Server { head: Some(600), reveal: Some(100), withhold: true, ..Server::new(&bs) }, false);
    let (hour, per_slot) = (3_600_000, clock().slot_start(601) - clock().slot_start(600));
    let samples_a_slot = per_slot / hour;
    assert_eq!(samples_a_slot, 6, "6-hour slots");
    let mut paused = Vec::new();
    for i in 1..=10 * samples_a_slot * 8 {
        if i % (10 * samples_a_slot) == 0 {
            n.servers.get_mut("i-proposer").unwrap().reveal = Some(100 + i / (10 * samples_a_slot));
        }
        n.time.set(now + i * hour);
        if n.settle().snapshot.follows != Follow::Following {
            paused.push(i);
        }
    }
    let moved = bs[100..].iter().filter(|b| n.core.chain().store().known(&b.root()).is_some()).count() as u64;
    let grace = chain_node::sm::sync::Cfg::default().grace_slots * samples_a_slot + 1;
    assert!(moved >= 5, "the drip came: {moved} blocks");
    assert!(
        paused.len() as u64 <= grace + grace * moved,
        "not following in {} hours for {moved} blocks: {paused:?}",
        paused.len()
    );
}

/// Gate (3) on the real shell, a lower bound: once the first ranges are in
/// (which ends the start's pause), duties stay paused while each import
/// moves the head toward a peer still far ahead. A node 600 blocks behind
/// fetches its ranges, each answer 20 s after its request; at every 5 s
/// sample from the first ranges in until it is level, the driver doesn't
/// follow; once level it does. In the real shell the head's Local comes before the
/// import's outcomes, so the move is credited through `head_waits` when
/// the outcome comes. Must-fail: G11 (that credit removed) and G3 (gate (3)
/// removed): the node follows at 25 s, mid catch-up.
#[test]
fn g11_real_catch_up_pauses_duties_while_imports_move_the_head() {
    let (_, bs) = blocks(600);
    let wire = Arc::new(Wire::default());
    let start = clock().slot_start(601) + 1;
    let mut n = Node::new(engine(Logged::new()), Open::default(), start, wire.clone());
    let mut s = Server::new(&bs);
    s.delay_ms = 20_000;
    n.serve("a", s, true);
    n.settle();
    let slot_of = |n: &Node| n.core.chain().tree().slot_of(&n.head()).unwrap_or(0);
    let mut mid = Vec::new();
    for t in (5_000..=900_000).step_by(5_000) {
        n.time.set(start + t);
        let p = n.settle();
        let slot = slot_of(&n);
        if (64..600).contains(&slot) {
            mid.push((t, slot, p.snapshot.follows.clone()));
        }
        if slot == 600 {
            assert_eq!(p.snapshot.follows, Follow::Following, "level at {t} ms");
            break;
        }
    }
    assert!(!mid.is_empty(), "samples mid catch-up");
    assert!(mid.iter().all(|(_, _, f)| *f == Follow::CatchingUp), "paused while the head moves: {mid:?}");
    assert_eq!(slot_of(&n), 600);
    assert!(wire.charged().is_empty());
}

// ---- rc.27: a peer's head that comes by gossip

/// rc.27, the homes' bulk downloads over Tor (about 35-40 MB an hour, with
/// the racks' matching upload): a peer's status names a head this node
/// doesn't hold yet, its block a slot ahead; that block comes by gossip,
/// then the next slot's, so the head moves past the peer's. The peer's
/// head is this node's own chain, held: no range or root is asked of it,
/// and no status before `status_idle_ms`, as while following. Must-fail:
/// only a status or an outcome of sync's own imports told the machine a
/// peer's head was held, so the head gossip brought read as a level head
/// on another branch, a range of blocks already held came down, and
/// statuses went every `status_ms` while it was fetched.
#[test]
fn a_peers_head_that_comes_by_gossip_is_held_and_fetches_nothing() {
    let (_, bs) = blocks(22);
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(21) + 1, wire.clone());
    // Slots 1 to 20 by gossip; a sender's share of the blocks inbox is 8 a
    // pass.
    for b in &bs[..20] {
        n.gossip("g", b);
        n.core.pass();
    }
    assert_eq!(n.head(), bs[19].root());
    // The peer's status names slot 21's block, not here yet.
    n.serve("a", Server::new(&bs[..21]), true);
    n.settle();
    assert_eq!(wire.statuses(), 1);
    // Slot 21's block by gossip: the peer's head is this node's.
    n.gossip("g", &bs[20]);
    n.settle();
    assert_eq!(n.head(), bs[20].root());
    // Slot 22's by gossip, at its slot: the head moves past the peer's.
    let t22 = clock().slot_start(22) + 1;
    n.time.set(t22);
    n.gossip("g", &bs[21]);
    n.settle();
    assert_eq!(n.head(), bs[21].root());
    // Two statuses so far: the first, and the ordinary idle one at t22, as
    // the test clock's slot is 6 hours (SLOT_MS 21,600,000), so slot 22's
    // start is past `status_idle_ms` from the first.
    let past = wire.statuses();
    assert_eq!(past, 2, "the first status and the idle one at t22: {:?}", wire.log.lock().unwrap());
    // Two minutes on, a pass every 30 s: no status at `status_ms`, as while
    // fetching.
    let mut phases = vec![past];
    for i in 1..=4 {
        n.time.set(t22 + i * 30_000);
        let p = n.settle();
        assert_eq!(p.snapshot.follows, Follow::Following);
        phases.push(wire.statuses());
    }
    assert!(wire.ranges().is_empty(), "no range of blocks held here: {:?}", wire.ranges());
    assert!(wire.by_root().is_empty(), "no root asked: {:?}", wire.by_root());
    assert_eq!(
        wire.statuses(),
        past,
        "no status before status_idle_ms: statuses each 30 s {phases:?}, sent {:?}",
        wire.log.lock().unwrap()
    );
    assert!(wire.charged().is_empty());
}

/// rc.27: the shell says `Held` only of the peers' heads its store holds
/// (`holds`). A second peer on another branch, its head at the same slot
/// and not held here, is still fetched after the head's change, and its
/// branch comes down; the peer whose head is held gets no range.
#[test]
fn a_peers_head_on_another_branch_not_held_is_still_fetched_after_a_head_change() {
    let (_, bs) = blocks(21);
    // Another branch: slot 21's block on slot 19's, slot 20 empty.
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    for b in &bs[..19] {
        c.apply(b);
    }
    let other = c.build(21, Body::default());
    assert_ne!(other.root(), bs[20].root());
    let mut branch = bs[..19].to_vec();
    branch.push(other.clone());
    let wire = Arc::new(Wire::default());
    let mut n = Node::new(engine(Logged::new()), Open::default(), clock().slot_start(21) + 1, wire.clone());
    for b in &bs[..20] {
        n.gossip("g", b);
        n.core.pass();
    }
    assert_eq!(n.head(), bs[19].root());
    // Two peers, each with a head at slot 21 not here yet: one on this
    // node's chain, one on the other branch.
    n.serve("a", Server::new(&bs[..21]), true);
    n.serve("b", Server::new(&branch), true);
    n.settle();
    assert!(wire.ranges().is_empty(), "both heads a slot ahead: {:?}", wire.ranges());
    // Slot 21's block of this node's chain by gossip: "a"'s head is held.
    n.gossip("g", &bs[20]);
    n.settle();
    let asked = wire.ranges();
    assert!(!asked.is_empty() && asked.iter().all(|r| r.0 == "b"), "the other branch's peer alone: {asked:?}");
    assert!(n.core.chain().store().known(&other.root()).is_some(), "its head came down");
    assert!(wire.charged().is_empty(), "{:?}", wire.charged());
}
