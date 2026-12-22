//! The engine's pass (ENGINE.md 2) around a stub of the engine's tree and
//! import, with the real fork choice, the real holding and the in-memory
//! store: the driver's order and isolation, which don't depend on what the
//! engine executes. The engine's own import runs through the same driver in
//! `driver_join`.
//!
//! - fork choice starts only on a trusted clock;
//! - a block's write comes before its keep, and a crash between the two
//!   (a panic in the keep) turns the engine off with the store consistent
//!   for a restart;
//! - a halt from execution turns it off with INVARIANT, for good, the store
//!   as before the block;
//! - each port's imports come back as outcomes in its next call;
//! - an inbox nothing reads is closed;
//! - a restart too long after the last stops the engine.

mod driver_common;

use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

use chain_node::driver::chain::{
    BlockCopy, Chain, ChainError, DoubleProposal, DropWhy, Gossip, Moved, Open, Out, WaitFor,
};
use chain_node::driver::choice::{Choice, Opened};
use chain_node::driver::inbox::{Caps, Peer, Pushed, Received, TxList, VotePiece};
use chain_node::driver::ports::{
    Cx, DutyPort, HeadMove, Imported, IndexPort, Now, Outcome, Pool, Ports, SyncPort, TxPort, VotePort,
};
use chain_node::driver::run::Pass;
use chain_node::driver::snapshot::{self, Cause, Refusal, Run, TdhHeld};
use chain_node::driver::{Core, Driver};
use chain_node::shell::{Added, OwnEvent, OwnTx, Picked, Refused, Room};
use chain_node::sm::forkchoice::{ChainCheckpoint, Head, Mark, NewBlock, Roster, SlotClock};
use chain_node::store::Store;
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use driver_common::{clock, named, Logged, SetTime, Write, T0};

fn anchor() -> B32 {
    named("anchor")
}

fn anchor_block() -> NewBlock {
    NewBlock { root: anchor(), slot: 0, arrival_ms: T0, ..NewBlock::default() }
}

fn key() -> B32 {
    named("key 0")
}

/// Block `tag` at slot `tag` on the anchor, its FAULTS item marking
/// `key()`.
fn block(tag: u8) -> NewBlock {
    let slot = u64::from(tag);
    NewBlock {
        root: named(&format!("block {tag}")),
        slot,
        parent: anchor(),
        arrival_ms: clock().slot_start(slot),
        faults: vec![vec![key()]],
        ..NewBlock::default()
    }
}

/// The stub's finalization: the block finalized.
struct Fin(B32);

/// A copy whose execution makes it invalid.
const INVALID: u8 = 0x99;
/// A copy whose block waits for an old day's lists, day 1's.
const WANT: u8 = 0x77;
/// A copy whose Outs lead with a lists wish before its own.
const LEAD: u8 = 0x4C;
/// A copy waiting for a parent the engine holds on its way: no fetch.
const HELD_PARENT: u8 = 0x48;
/// A copy of a root the store holds invalid.
const DUP_INVALID: u8 = 0x44;
/// A copy whose Outs lead with stored lists the engine dropped.
const AFTER_DROP: u8 = 0x52;

const HALT: u8 = 0xEE;
/// A copy of the proposer's block of the slot `Makers::at` names, past its
/// copy check with no verdict: `waits_maker` gives true from its receipt.
const PROPOSER_COPY: u8 = 0x63;
/// A copy whose parent the engine lacks: it waits, and the parent is
/// fetched.
const ORPHAN: u8 = 0x55;
const BAD: u8 = 0xBB;
/// A copy dropped because a bound is full ([`DropWhy::Full`]).
const FULL: u8 = 0xF0;

/// Each keep, with the store's last write then.
type Keeps = Arc<Mutex<Vec<(B32, Option<Write>)>>>;

/// The engine's tree and import, as a stub: a copy's first byte names the
/// block it checks as; `HALT` is execution's error, `BAD` a bad copy.
struct Stub {
    store: Logged,
    held: Vec<B32>,
    /// The blocks finalized, in order.
    finalized: Vec<B32>,
    panic_on_keep: Option<B32>,
    /// At each keep, the store's last write then.
    keeps: Keeps,
    /// The store as the engine left it, sent when the stub drops.
    on_drop: Option<mpsc::Sender<Logged>>,
    /// tdh_ready calls, with the store's writes then.
    tdh_ready: Arc<Mutex<Vec<usize>>>,
    /// A clock set to this time as a copy is received.
    on_receive: Option<(Arc<SetTime>, u64)>,
    /// Blocks of their own by tag, in place of `block(tag)`.
    extra: std::collections::BTreeMap<u8, NewBlock>,
    /// trust_through's slots.
    trusted: Arc<Mutex<Vec<u64>>>,
    /// trust_roots's roots, a call each.
    trusted_roots: Arc<Mutex<Vec<Vec<B32>>>>,
    /// trusted_release's (epoch, root), a call each.
    trusted_releases: Arc<Mutex<Vec<(u64, B32)>>>,
    /// What `tdh_waiting` gives.
    tdh_waiting: Vec<TdhHeld>,
    /// What `waits_maker` and `maker_blocks` give, for the slot and key
    /// a test sets alone ([`Makers`]).
    makers: Arc<Mutex<Makers>>,
    /// What `rank_of` gives, by root.
    ranks: std::collections::BTreeMap<B32, u8>,
    /// What `lists_wait` gives.
    lists_wait: Option<chain_node::engine::agree::ListsWait>,
}

/// The stub's answers to the maker reads (8.2, 8.3): for `at`'s slot and
/// key, whether a copy waits for its verdict and the valid blocks; for any
/// other slot or key, none.
#[derive(Default)]
struct Makers {
    at: Option<(u64, B32)>,
    waits: bool,
    valid: Vec<B32>,
}

impl Stub {
    fn new(store: Logged) -> Stub {
        Stub {
            store,
            held: vec![anchor()],
            finalized: Vec::new(),
            panic_on_keep: None,
            keeps: Default::default(),
            on_drop: None,
            tdh_ready: Default::default(),
            on_receive: None,
            extra: Default::default(),
            trusted: Default::default(),
            trusted_roots: Default::default(),
            trusted_releases: Default::default(),
            tdh_waiting: Vec::new(),
            makers: Default::default(),
            ranks: Default::default(),
            lists_wait: None,
        }
    }
}

impl Drop for Stub {
    fn drop(&mut self) {
        if let Some(tx) = self.on_drop.take() {
            let _ = tx.send(self.store.clone());
        }
    }
}

impl Chain for Stub {
    type Store = Logged;
    type Finalization = Fin;

    fn receive(&mut self, copy: BlockCopy, _: u64, verdict: &mut dyn FnMut(Gossip)) -> Result<Vec<Out>, ChainError> {
        if let Some((t, ms)) = &self.on_receive {
            t.set(*ms);
        }
        match copy.bytes[0] {
            HALT => Err(ChainError::Halt {
                code: chain_tx::codes::INVARIANT,
                why: "execution failed where it can't".into(),
            }),
            HELD_PARENT => Ok(vec![Out::Waiting { root: named("waits"), wait: WaitFor::Parent }]),
            PROPOSER_COPY => {
                // A copy of the set slot's proposer's block past its copy
                // check, waiting for its TDH day: no verdict yet.
                self.makers.lock().unwrap().waits = true;
                Ok(vec![Out::Waiting { root: named("the proposer's copy"), wait: WaitFor::Tdh(1) }])
            }
            DUP_INVALID => Ok(vec![Out::Dropped { root: named("invalid"), why: DropWhy::Duplicate }]),
            INVALID => {
                Ok(vec![Out::Invalid { root: named("invalid"), why: "a bad state root".into(), from: copy.from }])
            }
            WANT => {
                let apply = Box::new(chain_exec::daily::TdhDailyApply { cycle_day: 1, ..Default::default() });
                Ok(vec![Out::WantLists { day: 1, apply, apply_slot: 1 }])
            }
            AFTER_DROP => {
                let b = self.extra[&AFTER_DROP].clone();
                Ok(vec![
                    Out::ListsRefused { day: 1, key: named("lists of day 1") },
                    Out::Checked { root: b.root, block: Box::new(b) },
                ])
            }
            LEAD => {
                let b = self.extra[&LEAD].clone();
                let apply = Box::new(chain_exec::daily::TdhDailyApply { cycle_day: 9, ..Default::default() });
                Ok(vec![
                    Out::WantLists { day: 9, apply, apply_slot: 2 },
                    Out::Checked { root: b.root, block: Box::new(b) },
                ])
            }
            tag if self.extra.contains_key(&tag) => {
                let b = self.extra[&tag].clone();
                verdict(Gossip::Accept);
                Ok(vec![Out::Checked { root: b.root, block: Box::new(b) }])
            }
            ORPHAN => {
                verdict(Gossip::Ignore);
                let root = named("orphan");
                let from = Some(copy.from.clone());
                Ok(vec![Out::Waiting { root, wait: WaitFor::Parent }, Out::Fetch { root: named("its parent"), from }])
            }
            BAD => {
                verdict(Gossip::Reject);
                Ok(vec![Out::BadCopy { root: None, from: copy.from }])
            }
            FULL => {
                verdict(Gossip::Ignore);
                Ok(vec![Out::Dropped { root: named("full"), why: DropWhy::Full }])
            }
            tag => {
                let b = block(tag);
                if self.held.contains(&b.root) {
                    verdict(Gossip::Ignore);
                    return Ok(vec![Out::Dropped { root: b.root, why: DropWhy::Duplicate }]);
                }
                verdict(Gossip::Accept);
                Ok(vec![Out::Checked { root: b.root, block: Box::new(b) }])
            }
        }
    }

    fn keep(&mut self, root: &B32, _: u64) -> Result<Vec<Out>, ChainError> {
        if self.panic_on_keep == Some(*root) {
            panic!("a crash between the block's write and its keep");
        }
        self.keeps.lock().unwrap().push((*root, self.store.writes.last().cloned()));
        self.held.push(*root);
        Ok(vec![Out::Kept { root: *root }])
    }

    fn discard(&mut self, _: &B32) -> Vec<Out> {
        Vec::new()
    }

    fn slot_began(&mut self, _: u64) -> Result<Vec<Out>, ChainError> {
        Ok(Vec::new())
    }

    fn tdh_waiting(&self) -> Vec<TdhHeld> {
        self.tdh_waiting.clone()
    }

    fn waits_maker(&self, slot: u64, key: &B32) -> bool {
        let m = self.makers.lock().unwrap();
        m.at == Some((slot, *key)) && m.waits
    }

    fn maker_blocks(&self, slot: u64, key: &B32) -> Vec<B32> {
        let m = self.makers.lock().unwrap();
        if m.at == Some((slot, *key)) {
            m.valid.clone()
        } else {
            Vec::new()
        }
    }

    /// The wait set, until the stub finalizes: a copy on a block the
    /// finalize lets go.
    fn lists_wait(&self) -> Option<chain_node::engine::agree::ListsWait> {
        self.lists_wait.clone().filter(|_| self.finalized.is_empty())
    }

    fn rank_of(&self, root: &B32) -> Option<u8> {
        self.ranks.get(root).copied()
    }

    fn trust_through(&mut self, slot: u64) {
        self.trusted.lock().unwrap().push(slot);
    }

    fn trust_roots(&mut self, _: (u64, B32), roots: Vec<B32>) {
        self.trusted_roots.lock().unwrap().push(roots);
    }

    fn trusted_release(&mut self, epoch: u64, root: B32) {
        self.trusted_releases.lock().unwrap().push((epoch, root));
    }

    fn lists_key(&self, item: &chain_exec::daily::TdhDailyApply) -> B32 {
        named(&format!("lists of day {}", item.cycle_day))
    }

    fn lists_match(&self, item: &chain_exec::daily::TdhDailyApply, lists: &chain_exec::tdh::Lists) -> bool {
        lists.changes.len() == item.changes_count as usize
    }

    fn tdh_ready(&mut self) -> Result<Vec<Out>, ChainError> {
        self.tdh_ready.lock().unwrap().push(self.store.writes.len());
        Ok(Vec::new())
    }

    fn set_head(&mut self, root: &B32) -> Result<Moved, ChainError> {
        assert!(self.held.contains(root), "the head is a block the engine holds");
        Ok(Moved::default())
    }

    fn finalize(&mut self, root: &B32) -> Result<Fin, ChainError> {
        self.finalized.push(*root);
        Ok(Fin(*root))
    }

    fn weights(&mut self, _: ChainCheckpoint) -> Result<Option<Roster>, ChainError> {
        Ok(Some(Roster { w: 4, slots_per_epoch: 8, slices: [(key(), 1), (named("key 1"), 3)].into() }))
    }

    fn store(&self) -> &Logged {
        &self.store
    }

    fn store_mut(&mut self) -> &mut Logged {
        &mut self.store
    }
}

/// Slot 3 of day DAY0.
fn now() -> u64 {
    clock().slot_start(3) + 1
}

fn core(stub: Stub, open: Open, time: Arc<SetTime>, ports: Ports<Stub>) -> Core<Stub> {
    Core::new(stub, anchor(), open, clock(), time, ports, Caps::default())
}

fn copy(tag: u8) -> Received {
    Received { bytes: vec![tag], received_ms: now(), ticket: None }
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let t = Instant::now();
    while !f() {
        assert!(t.elapsed() < Duration::from_secs(30), "waited 30 s for {what}");
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn fork_choice_starts_only_on_a_trusted_clock() {
    let time = SetTime::at(now(), false);
    let mut c = core(Stub::new(Logged::new()), Open::default(), time.clone(), Ports::default());
    let p = c.pass();
    assert_eq!(p.snapshot.run, Run::Starting);
    assert!(c.chain().store().writes.is_empty(), "nothing written before a trusted clock");
    time.trust(true);
    let p = c.pass();
    assert_eq!(p.snapshot.run, Run::Running);
    assert_eq!(c.chain().store().writes.first(), Some(&Write::Saved));
    assert_eq!(p.snapshot.head, Some(Head::Block(anchor())));
}

#[test]
fn a_blocks_write_comes_before_its_keep() {
    let stub = Stub::new(Logged::new());
    let keeps = stub.keeps.clone();
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), Ports::default());
    c.pass();
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    let p = c.pass();
    // The block's mark is in fork choice's write, made before the keep.
    assert_eq!(*keeps.lock().unwrap(), [(block(1).root, Some(Write::Saved))]);
    let saved = c.chain().store().saved().unwrap();
    assert_eq!(saved.marks, Some(vec![(key(), Mark::Block(block(1).root))]));
    assert_eq!(p.snapshot.head, Some(Head::Block(block(1).root)));
    assert_eq!((p.snapshot.counts.checked, p.snapshot.counts.kept), (1, 1));
}

#[test]
fn a_crash_between_the_write_and_the_keep_leaves_the_store_consistent() {
    let (tx, rx) = mpsc::channel();
    let mut stub = Stub::new(Logged::new());
    stub.panic_on_keep = Some(block(1).root);
    stub.on_drop = Some(tx);
    let d = Driver::spawn(core(stub, Open::default(), SetTime::at(now(), true), Ports::default())).unwrap();
    wait_until("the start", || d.snapshot().run == Run::Running);
    d.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    wait_until("the engine to end", || d.is_finished());
    let s = d.snapshot();
    let Run::Off(off) = &s.run else { panic!("{:?}", s.run) };
    assert_eq!((off.cause, off.code), (Cause::Panic, Some(0xF001)));
    assert_eq!(d.inboxes().blocks.push(Peer::Net("p".into()), copy(2)), Pushed::Closed, "never runs again");

    // The store as the crash left it: the block's write, not the block.
    let mut disk = rx.recv_timeout(Duration::from_secs(5)).expect("the engine dropped its store");
    assert_eq!(disk.writes.last(), Some(&Write::Saved));
    assert!(!disk.writes.iter().any(|w| matches!(w, Write::Block(_))));
    // A restart from it is consistent: the block's mark kept, and the
    // block, sent again, added as new.
    let opened = Opened { saved: disk.saved(), blocks: vec![anchor_block()] };
    let (mut ch, _) = Choice::open(anchor(), opened, None, now(), clock(), &mut disk).expect("a restart");
    assert_eq!(ch.fc().equivocators().collect::<Vec<_>>(), [key()]);
    let o = ch.block(block(1), &mut disk).unwrap();
    assert_eq!(o.keep, [block(1).root]);
}

#[test]
fn a_halt_turns_the_engine_off_with_invariant_and_writes_nothing() {
    let (tx, rx) = mpsc::channel();
    let mut stub = Stub::new(Logged::new());
    stub.on_drop = Some(tx);
    let d = Driver::spawn(core(stub, Open::default(), SetTime::at(now(), true), Ports::default())).unwrap();
    wait_until("the start", || d.snapshot().run == Run::Running);
    // The clock doesn't move, so the passes after the start write nothing.
    std::thread::sleep(Duration::from_millis(250));
    assert!(d.snapshot().passes > 1);
    d.inboxes().blocks.push(Peer::Net("p".into()), copy(HALT));
    wait_until("the engine to end", || d.is_finished());
    let s = d.snapshot();
    let Run::Off(off) = &s.run else { panic!("{:?}", s.run) };
    assert_eq!((off.cause, off.code), (Cause::Halt, Some(chain_tx::codes::INVARIANT)));
    assert!(off.detail.contains("execution failed"), "{}", off.detail);
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(d.snapshot().passes, s.passes, "no pass after the halt");
    let disk = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    // Only the start's write: the halted block wrote nothing.
    assert_eq!(disk.writes, [Write::Saved]);
}

/// A duty that imports the copies it's given once, and records the
/// outcomes it reads after.
struct Importer {
    copies: Vec<u8>,
    seen: Arc<Mutex<Vec<Outcome>>>,
    ids: Arc<Mutex<Vec<u64>>>,
}

impl DutyPort<Stub> for Importer {
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>) {
        self.seen.lock().unwrap().extend_from_slice(cx.outcomes());
        for tag in std::mem::take(&mut self.copies) {
            let id = cx.import(BlockCopy { bytes: vec![tag], from: Peer::Own, received_ms: now() });
            self.ids.lock().unwrap().push(id);
        }
    }
}

/// A duty that finds the node's own bug, a tree without its head, and
/// asks for an import in the same call.
struct Halts;

impl DutyPort<Stub> for Halts {
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>) {
        cx.import(BlockCopy { bytes: vec![1], from: Peer::Own, received_ms: now() });
        let why = "the tree doesn't hold its head".to_string();
        cx.halt(chain_node::driver::chain::ChainError::Halt { code: chain_tx::codes::INVARIANT, why });
        cx.halt(chain_node::driver::chain::ChainError::Engine("a second one".into()));
    }
}

#[test]
fn a_dutys_halt_turns_the_engine_off_with_its_code() {
    // A duty's halt (Cx::halt) stops the chain after the duty returns, as
    // the engine's own does: Off, cause Halt, its code and words, the
    // first halt asked kept. The import it asked for in the same call
    // isn't made, and no pass runs after.
    let (tx, rx) = mpsc::channel();
    let mut stub = Stub::new(Logged::new());
    stub.on_drop = Some(tx);
    let ports = Ports { duties: Some(Box::new(Halts)), ..Ports::default() };
    let d = Driver::spawn(core(stub, Open::default(), SetTime::at(now(), true), ports)).unwrap();
    wait_until("the engine to end", || d.is_finished());
    let s = d.snapshot();
    let Run::Off(off) = &s.run else { panic!("{:?}", s.run) };
    assert_eq!((off.cause, off.code), (Cause::Halt, Some(chain_tx::codes::INVARIANT)));
    assert!(off.detail.contains("the tree doesn't hold its head"), "{}", off.detail);
    std::thread::sleep(Duration::from_millis(250));
    assert_eq!(d.snapshot().passes, s.passes, "no pass after the halt");
    let disk = rx.recv_timeout(Duration::from_secs(5)).unwrap();
    assert!(!disk.writes.iter().any(|w| matches!(w, Write::Block(_))), "the import wasn't made");
}

#[test]
fn a_ports_imports_come_back_as_outcomes() {
    let (seen, ids) = (Arc::new(Mutex::new(Vec::new())), Arc::new(Mutex::new(Vec::new())));
    let duty = Importer { copies: vec![1, BAD, 1], seen: seen.clone(), ids: ids.clone() };
    let ports = Ports { duties: Some(Box::new(duty)), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    assert!(seen.lock().unwrap().is_empty(), "outcomes come in the next call");
    c.pass();
    let ids = ids.lock().unwrap().clone();
    assert_eq!(ids.len(), 3);
    // In the order they settled: the first added once kept, the bad copy,
    // the second copy of a block already held.
    let want = [
        Outcome { id: ids[0], root: Some(block(1).root), imported: Imported::Added, charged: false },
        Outcome { id: ids[1], root: None, imported: Imported::BadCopy, charged: false },
        Outcome { id: ids[2], root: Some(block(1).root), imported: Imported::AlreadyHeld, charged: false },
    ];
    assert_eq!(*seen.lock().unwrap(), want);
    c.pass();
    assert_eq!(seen.lock().unwrap().len(), 3, "each outcome once");
}

/// A release fork choice takes at a start (a restart whose store holds its
/// chain, Core::set_release): its slot's blocks are old days, as after a
/// first start's walk (trust_through).
#[test]
fn a_release_set_at_the_start_trusts_its_slot() {
    let stub = Stub::new(Logged::new());
    let (trusted, releases) = (stub.trusted.clone(), stub.trusted_releases.clone());
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), Ports::default());
    let release = chain_node::sm::forkchoice::Release {
        epoch: 0,
        root: anchor(),
        slot: 0,
        chain: std::collections::BTreeMap::new(),
    };
    c.set_release(release);
    c.pass();
    assert_eq!(*trusted.lock().unwrap(), vec![0]);
    assert_eq!(*releases.lock().unwrap(), [(0, anchor())], "the daily side hears which release");
    assert!(c.choice().and_then(|ch| ch.fc().release()).is_some(), "fork choice took it");
}

/// A release whose line names an epoch its block comes after (its slot
/// past the epoch's first slot) isn't fork choice's: it would take a
/// checkpoint the network never had. Its chain is still trusted, by root
/// alone: fork choice then checks no block against it, so another block
/// at or below its slot is no old day.
#[test]
fn a_release_whose_epoch_its_block_comes_after_is_left_out_of_fork_choice() {
    let stub = Stub::new(Logged::new());
    let (trusted, roots) = (stub.trusted.clone(), stub.trusted_roots.clone());
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), Ports::default());
    let release = chain_node::sm::forkchoice::Release {
        epoch: 0,
        root: named("release 1"),
        slot: 1,
        chain: [(named("release 1"), 1)].into_iter().collect(),
    };
    c.set_release(release);
    c.pass();
    assert!(trusted.lock().unwrap().is_empty(), "no slot trusted");
    assert_eq!(*roots.lock().unwrap(), [vec![named("release 1")]]);
    assert!(c.choice().is_some_and(|ch| ch.fc().release().is_none()), "fork choice took none");
}

/// The snapshot keeps the blocks refused for the log, numbered: an invalid
/// one with its reason and sender, a copy that failed its check, one
/// dropped for a full bound. A duplicate, which every node sees all the
/// time, isn't one. Every block waiting for a TDH day is the chain's; the
/// one that holds the chain back is the lowest built on by others, else
/// the lowest on the head, never a side block below it.
#[test]
fn the_snapshot_keeps_refused_blocks_and_the_block_held_for_a_tdh_day() {
    let held = TdhHeld {
        slot: 24,
        root: named("waits for its day"),
        parent: named("the head"),
        proposer: named("its proposer"),
        day: 20_746,
        head: named("the head"),
        on_head: true,
        built_on: false,
        differs: false,
        old: false,
    };
    let side =
        TdhHeld { slot: 23, root: named("a side block"), parent: named("an older block"), on_head: false, ..held };
    let mut stub = Stub::new(Logged::new());
    stub.tdh_waiting = vec![side, held];
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), Ports::default());
    let p = || Peer::Net("p".into());
    for tag in [INVALID, DUP_INVALID, BAD, 1, 1, FULL] {
        c.inboxes().blocks.push(p(), copy(tag));
    }
    let s = c.pass().snapshot;
    let want = vec![
        Refusal {
            seq: 1,
            root: Some(named("invalid")),
            why: snapshot::Refused::Invalid { why: "a bad state root".into(), from: p() },
        },
        Refusal { seq: 2, root: None, why: snapshot::Refused::BadCopy { from: p() } },
        Refusal { seq: 3, root: Some(named("full")), why: snapshot::Refused::Dropped(DropWhy::Full) },
    ];
    assert_eq!(s.refusals, want);
    assert_eq!(s.tdh_held, Some(held));
    assert_eq!(s.tdh_waiting, vec![side, held]);
    // A block other validators built on holds the chain back before a
    // lower one on the head: this node's own blocks moving its head must
    // not hide it.
    let built = TdhHeld { slot: 30, root: named("built on"), on_head: false, built_on: true, ..held };
    assert_eq!(snapshot::holding(&[side, held, built]), Some(built));
    assert_eq!(snapshot::holding(&[side]), None, "a side block alone holds nothing");
    // A block whose item differs from a day this node worked out again is
    // held, but holds the chain back for no missing day.
    let differs = TdhHeld { differs: true, ..built };
    assert_eq!(snapshot::holding(&[differs, held]), Some(held));
    assert!(!differs.counts());
    // The ring keeps the latest, numbered on.
    let mut s = s;
    for _ in 0..20 {
        c.inboxes().blocks.push(p(), copy(FULL));
        s = c.pass().snapshot;
    }
    let seqs: Vec<u64> = s.refusals.iter().map(|r| r.seq).collect();
    assert_eq!(seqs, (8..=23).collect::<Vec<_>>());
}

#[test]
fn an_inbox_nothing_reads_is_closed() {
    let c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), Ports::default());
    let ib = c.inboxes();
    let p = || Peer::Net("p".into());
    assert_eq!(ib.votes.push(p(), VotePiece { bytes: vec![], ticket: None }), Pushed::Closed);
    assert_eq!(
        ib.sync.push(
            p(),
            chain_node::driver::inbox::SyncAnswer {
                id: 1,
                result: chain_node::driver::inbox::SyncResult::Blocks(vec![]),
            }
        ),
        Pushed::Closed
    );
    assert_eq!(ib.blocks.push(p(), copy(1)), Pushed::Queued);
    assert_eq!(ib.api.push(Peer::Own, Box::new(|_: &mut Cx<'_, Stub>| {})), Pushed::Queued);
}

#[test]
fn a_restart_too_long_after_the_last_stops_the_engine() {
    let mut store = Logged::new();
    let mut c = core(Stub::new(store.clone()), Open::default(), SetTime::at(now(), true), Ports::default());
    c.pass();
    store = c.chain().store().clone();
    let open = Open { saved: store.saved(), blocks: vec![anchor_block()], ..Open::default() };
    let later = now() + 7 * DAY_MS;
    let mut c = core(Stub::new(store), open, SetTime::at(later, true), Ports::default());
    let p = c.pass();
    assert!(matches!(p.snapshot.run, Run::TooOld { bound_ms, .. } if bound_ms == 6 * DAY_MS), "{:?}", p.snapshot.run);
}

/// What the mempool port saw, in order.
type TxLog = Arc<Mutex<Vec<String>>>;

/// The pools as a stub: `add_own` takes any item and logs it.
struct Pools(TxLog);

impl Pool<Stub> for Pools {
    fn add_own(&mut self, _: &Stub, _: Now, item: Vec<u8>) -> Result<Added, Refused> {
        self.0.lock().unwrap().push(format!("add_own {item:?}"));
        Err(Refused { reject: chain_tx::codes::Reject { code: 0, detail: 0 }, words: "the stub keeps nothing" })
    }

    fn pick(&mut self, _: &Stub, _: Now, slot: u64, _: &Room) -> Picked {
        self.0.lock().unwrap().push(format!("pick {slot}"));
        Picked::default()
    }

    fn own_events(&mut self) -> Vec<OwnEvent> {
        Vec::new()
    }

    fn own(&self, _: &B32) -> Option<OwnTx> {
        None
    }
}

struct Mempool {
    log: TxLog,
    pools: Pools,
}

impl TxPort<Stub> for Mempool {
    fn pool(&mut self) -> &mut dyn Pool<Stub> {
        &mut self.pools
    }

    fn head(&mut self, _: &mut Cx<'_, Stub>, m: &HeadMove) {
        self.log.lock().unwrap().push(format!(
            "head {:?} -> {:?} left {} joined {:?}",
            m.from.map(|r| r[0]),
            m.to[0],
            m.left.len(),
            m.joined.iter().map(|r| r[0]).collect::<Vec<_>>()
        ));
    }

    fn double_proposals(&mut self, _: &mut Cx<'_, Stub>, found: Vec<DoubleProposal>) {
        self.log.lock().unwrap().push(format!("doubles {}", found.len()));
    }

    fn tick(&mut self, cx: &mut Cx<'_, Stub>) {
        self.log.lock().unwrap().push(format!("tick {}", cx.now.slot));
    }

    fn lists(&mut self, cx: &mut Cx<'_, Stub>, lists: Vec<(Peer, TxList)>) {
        assert!(cx.pool().is_none(), "the pool is lent to duties and commands");
        self.log.lock().unwrap().push(format!("lists {}", lists.len()));
    }
}

/// A duty that submits one own item through the pool.
struct Submits(bool);

impl DutyPort<Stub> for Submits {
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>) {
        if std::mem::take(&mut self.0) {
            assert!(cx.add_own(vec![7]).is_some(), "the duty reaches the pool");
        }
    }
}

#[test]
fn the_mempool_port_sees_the_clock_the_head_and_its_lists() {
    let log: TxLog = Arc::default();
    let txs = Mempool { log: log.clone(), pools: Pools(log.clone()) };
    let ports = Ports { txs: Some(Box::new(txs)), duties: Some(Box::new(Submits(true))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    let anchor0 = anchor()[0];
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    c.inboxes().txs.push(Peer::Net("p".into()), TxList { chosen: true, ticket: Some(9), bytes: vec![1] });
    let seen = Arc::new(Mutex::new(false));
    let s2 = seen.clone();
    c.inboxes().api.push(
        Peer::Own,
        Box::new(move |cx: &mut Cx<'_, Stub>| {
            *s2.lock().unwrap() = cx.pool().is_some();
        }),
    );
    c.pass();
    assert!(*seen.lock().unwrap(), "a command reaches the pool");
    let b1 = block(1).root[0];
    assert_eq!(
        *log.lock().unwrap(),
        [
            "add_own [7]".to_string(),
            format!("head None -> {anchor0} left 0 joined [{anchor0}]"),
            "tick 3".into(),
            format!("head Some({anchor0}) -> {b1} left 0 joined [{b1}]"),
            "lists 1".into(),
        ]
    );
}

/// Each root sync was asked for, with the peer to ask first.
type Asked = Arc<Mutex<Vec<(B32, Option<Peer>)>>>;

/// Sync as a stub: what it was asked for.
struct Wants(Asked);

impl SyncPort<Stub> for Wants {
    fn want(&mut self, root: B32, from: Option<Peer>) {
        self.0.lock().unwrap().push((root, from));
    }

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn answers(&mut self, cx: &mut Cx<'_, Stub>, answers: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
        // An answer's lists, checked: stored by the driver, not the port.
        for (_, a) in answers {
            cx.store_lists(1, named("lists of day 1"), chain_exec::tdh::Lists::default());
            let _ = a;
        }
    }
}

/// What sync's answers were, as the port got them: the id, and whether
/// the blocks came or the inbox had no room.
type Answers = Arc<Mutex<Vec<(u64, &'static str)>>>;

/// Sync as a stub that keeps what each answer was.
struct Hears(Answers);

impl SyncPort<Stub> for Hears {
    fn want(&mut self, _: B32, _: Option<Peer>) {}

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn answers(&mut self, _: &mut Cx<'_, Stub>, answers: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
        use chain_node::driver::inbox::{SyncFailure, SyncResult};
        let kinds = answers.into_iter().map(|(_, a)| {
            let kind = match a.result {
                SyncResult::Blocks(_) => "blocks",
                SyncResult::Failed(SyncFailure::NoRoom) => "no room",
                _ => "other",
            };
            (a.id, kind)
        });
        self.0.lock().unwrap().extend(kinds);
    }
}

/// If an import spans slots, a current status could look like a head
/// from the future to the clock sampled before the import.
#[test]
fn after_a_slow_block_sync_sees_the_new_slot_before_it_takes_answers() {
    use chain_node::driver::inbox::{SyncAnswer, SyncResult};
    struct HeardAt(Arc<Mutex<Vec<(u64, u64)>>>);
    impl SyncPort<Stub> for HeardAt {
        fn want(&mut self, _: B32, _: Option<Peer>) {}
        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}
        fn answers(&mut self, cx: &mut Cx<'_, Stub>, answers: Vec<(Peer, SyncAnswer)>) {
            self.0.lock().unwrap().extend(answers.into_iter().map(|(_, a)| (cx.now.slot, a.id)));
        }
    }

    let time = SetTime::at(now(), true);
    let heard = Arc::new(Mutex::new(Vec::new()));
    let ports = Ports { sync: Some(Box::new(HeardAt(heard.clone()))), ..Ports::default() };
    let mut stub = Stub::new(Logged::new());
    stub.on_receive = Some((time.clone(), clock().slot_start(6)));
    let mut c = core(stub, Open::default(), time, ports);
    assert!(!c.pass().again);
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    for id in 1..=3 {
        c.inboxes().sync.push(Peer::Net(format!("p{id}")), SyncAnswer { id, result: SyncResult::Status(vec![]) });
    }
    let first = c.pass();
    assert_eq!(*heard.lock().unwrap(), [], "old slot used for sync after a slow import");
    assert!(first.again, "slot 3 ended while processing the block");
    assert_eq!(first.snapshot.queues.sync.queued, 3);
    assert!(!c.pass().again);
    assert_eq!(*heard.lock().unwrap(), [(6, 1), (6, 2), (6, 3)]);
    assert!(c.inboxes().sync.is_empty());
}

#[test]
fn sync_gets_a_no_room_answer_for_one_past_the_byte_bound() {
    use chain_node::driver::inbox::{SyncAnswer, SyncResult, LARGEST_ANSWER_BYTES, SYNC_BYTES};
    let heard = Arc::new(Mutex::new(Vec::new()));
    let ports = Ports { sync: Some(Box::new(Hears(heard.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    let fits = (SYNC_BYTES / LARGEST_ANSWER_BYTES) as u64;
    for id in 0..=fits {
        let blocks = (0..64).map(|_| vec![0; 16_384]).collect();
        c.inboxes().sync.push(Peer::Net(format!("p{id}")), SyncAnswer { id, result: SyncResult::Blocks(blocks) });
    }
    let p = c.pass();
    let mut want: Vec<(u64, &str)> = (0..fits).map(|id| (id, "blocks")).collect();
    want.push((fits, "no room"));
    assert_eq!(*heard.lock().unwrap(), want);
    assert_eq!(c.inboxes().sync.bytes(), 0, "the pass took them");
    assert_eq!((p.snapshot.queues.sync.queued, p.snapshot.queues.sync.dropped), (0, 1));
}

#[test]
fn a_missing_parent_is_asked_of_the_copys_sender_first() {
    let wants = Arc::new(Mutex::new(Vec::new()));
    let ports = Ports { sync: Some(Box::new(Wants(wants.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    c.inboxes().blocks.push(Peer::Net("sender".into()), copy(ORPHAN));
    let p = c.pass();
    assert_eq!(*wants.lock().unwrap(), [(named("its parent"), Some(Peer::Net("sender".into())))]);
    assert_eq!((p.snapshot.counts.waited, p.snapshot.counts.fetches), (1, 1));
}

#[test]
fn a_ports_lists_are_stored_by_the_driver_then_judged() {
    let ports = Ports { sync: Some(Box::new(Wants(Arc::default()))), ..Ports::default() };
    let stub = Stub::new(Logged::new());
    let ready = stub.tdh_ready.clone();
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    let answer =
        chain_node::driver::inbox::SyncAnswer { id: 1, result: chain_node::driver::inbox::SyncResult::Status(vec![]) };
    // The block that waits for day 1's lists, then sync's answer.
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(WANT));
    c.inboxes().sync.push(Peer::Net("p".into()), answer);
    c.pass();
    let writes = &c.chain().store().writes;
    assert_eq!(writes.last(), Some(&Write::Tdh(1, named("lists of day 1"))));
    // The engine judged what waited once the lists were durable.
    assert_eq!(*ready.lock().unwrap(), [writes.len()]);
}

/// A duty due from `at` on, its runs logged.
struct DueAt {
    at: u64,
    log: TxLog,
}

impl DutyPort<Stub> for DueAt {
    fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.at
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>) {
        if self.due(cx.now.ms) {
            self.log.lock().unwrap().push("duty".into());
        }
    }
}

/// The vote check as a stub: each call logged.
struct VoteLog(TxLog);

impl VotePort<Stub> for VoteLog {
    fn pieces(&mut self, _: &mut Cx<'_, Stub>, _: Vec<(Peer, VotePiece)>) -> Vec<chain_node::sm::forkchoice::Vote> {
        self.0.lock().unwrap().push("votes".into());
        Vec::new()
    }
}

#[test]
fn a_duty_that_becomes_due_in_a_pass_takes_the_next_once() {
    let log: TxLog = Arc::default();
    let time = SetTime::at(now(), true);
    let mut stub = Stub::new(Logged::new());
    stub.on_receive = Some((time.clone(), now() + 10));
    let duty = DueAt { at: now() + 10, log: log.clone() };
    let ports = Ports { duties: Some(Box::new(duty)), votes: Some(Box::new(VoteLog(log.clone()))), ..Ports::default() };
    let mut c = core(stub, Open::default(), time, ports);
    assert!(!c.pass().again);
    log.lock().unwrap().clear();
    // The block step moves the clock: the duty became due, so the pass
    // yields before votes, and the next starts at once with the duty.
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    assert!(c.pass().again);
    assert!(log.lock().unwrap().is_empty(), "no vote step in the yielding pass");
    // Due from its start, it runs first and the pass yields no more.
    assert!(!c.pass().again);
    assert_eq!(*log.lock().unwrap(), ["duty", "votes"]);
}

#[test]
fn a_duty_that_stays_due_starves_no_step() {
    let log: TxLog = Arc::default();
    let duty = DueAt { at: 0, log: log.clone() };
    let ports = Ports { duties: Some(Box::new(duty)), votes: Some(Box::new(VoteLog(log.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    for _ in 0..3 {
        assert!(!c.pass().again, "no yield to a duty due from the pass's start");
    }
    assert_eq!(*log.lock().unwrap(), ["duty", "votes", "duty", "votes", "duty", "votes"]);
}

/// A duty that flaps: never due when a pass asks at its start, due when
/// asked again after a step (each other call to `due`).
struct Flaps {
    calls: std::sync::atomic::AtomicU64,
    log: TxLog,
}

impl DutyPort<Stub> for Flaps {
    fn due(&self, _: u64) -> bool {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) % 2 == 1
    }

    fn run(&mut self, _: &mut Cx<'_, Stub>) {
        self.log.lock().unwrap().push("duty".into());
    }
}

#[test]
fn a_flapping_duty_takes_at_most_every_other_pass() {
    let log: TxLog = Arc::default();
    let duty = Flaps { calls: Default::default(), log: log.clone() };
    let ports = Ports { duties: Some(Box::new(duty)), votes: Some(Box::new(VoteLog(log.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    let mut again = Vec::new();
    for _ in 0..8 {
        again.push(c.pass().again);
    }
    // Due after every step, it gets a yield only in every other pass, so
    // the later steps still run every other pass.
    assert_eq!(again, [true, false, true, false, true, false, true, false]);
    let log = log.lock().unwrap();
    assert_eq!(log.iter().filter(|e| *e == "votes").count(), 4);
    assert_eq!(log[..6], ["duty", "duty", "votes", "duty", "duty", "votes"]);
}

#[test]
fn a_duty_due_between_api_commands_takes_the_next_pass_first() {
    let log: TxLog = Arc::default();
    let time = SetTime::at(now(), true);
    let duty = DueAt { at: now() + 250, log: log.clone() };
    let mut c = core(
        Stub::new(Logged::new()),
        Open::default(),
        time.clone(),
        Ports { duties: Some(Box::new(duty)), ..Ports::default() },
    );
    assert!(!c.pass().again);
    // Eight commands of 100 ms each, a flood of peers' requests, say: the
    // duty becomes due after the third.
    for i in 0..8 {
        let (t, l) = (time.clone(), log.clone());
        let cmd = move |_: &mut Cx<'_, Stub>| {
            l.lock().unwrap().push(format!("command {i}"));
            t.set(now() + 100 * (i + 1));
        };
        assert_eq!(c.inboxes().api.push(Peer::Own, Box::new(cmd)), Pushed::Queued);
    }
    let p = c.pass();
    assert!(p.again, "the pass yields to the duty");
    assert_eq!(*log.lock().unwrap(), ["command 0", "command 1", "command 2"]);
    assert_eq!(p.snapshot.queues.api.queued, 5, "the rest wait, and count as queued");
    // A command that comes meanwhile waits behind them: the next pass runs
    // the duty first, then the rest in order, then the new one.
    let l = log.clone();
    let new = move |_: &mut Cx<'_, Stub>| l.lock().unwrap().push("new".into());
    assert_eq!(c.inboxes().api.push(Peer::Own, Box::new(new)), Pushed::Queued);
    let p = c.pass();
    assert!(!p.again);
    let want = ["duty", "command 3", "command 4", "command 5", "command 6", "command 7", "new"];
    assert_eq!(log.lock().unwrap()[3..], want);
    assert_eq!(p.snapshot.queues.api.queued, 0);
}

/// Sync that imports one block at its first call, and logs the outcomes
/// it reads after.
struct SyncImports {
    first: bool,
    seen: Arc<Mutex<Vec<Outcome>>>,
}

impl SyncPort<Stub> for SyncImports {
    fn want(&mut self, _: B32, _: Option<Peer>) {}

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
        self.seen.lock().unwrap().extend_from_slice(cx.outcomes());
        if std::mem::take(&mut self.first) {
            cx.import(BlockCopy { bytes: vec![1], from: Peer::Net("server".into()), received_ms: now() });
        }
    }
}

#[test]
fn sync_reads_its_imports_outcomes() {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ports = Ports { sync: Some(Box::new(SyncImports { first: true, seen: seen.clone() })), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    c.pass();
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].root, got[0].imported), (Some(block(1).root), Imported::Added));
}

#[test]
fn fork_choice_holds_its_clock_while_the_clock_is_untrusted() {
    let time = SetTime::at(now(), true);
    let mut c = core(Stub::new(Logged::new()), Open::default(), time.clone(), Ports::default());
    let slot = c.pass().snapshot.now.slot;
    let writes = c.chain().store().writes.len();
    time.trust(false);
    time.set(now() + DAY_MS);
    let p = c.pass();
    assert_eq!(p.snapshot.now.slot, slot, "no tick on an untrusted clock");
    assert_eq!(c.chain().store().writes.len(), writes, "nothing written");
    time.trust(true);
    assert!(c.pass().snapshot.now.slot > slot);
}

#[test]
fn a_fetch_with_no_sync_is_counted() {
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), Ports::default());
    c.pass();
    c.inboxes().blocks.push(Peer::Net("p".into()), Received { ticket: Some(4), ..copy(ORPHAN) });
    let p = c.pass();
    assert_eq!((p.snapshot.counts.fetches, p.snapshot.counts.unfetched), (0, 1));
    // With no network wired, the copy's verdict had nowhere to go.
    assert_eq!(p.snapshot.counts.lost_verdicts, 1);
}

#[test]
fn transactions_come_before_api_commands() {
    let log: TxLog = Arc::default();
    let txs = Mempool { log: log.clone(), pools: Pools(log.clone()) };
    let ports = Ports { txs: Some(Box::new(txs)), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    log.lock().unwrap().clear();
    let l2 = log.clone();
    c.inboxes().api.push(Peer::Own, Box::new(move |_: &mut Cx<'_, Stub>| l2.lock().unwrap().push("api".into())));
    c.inboxes().txs.push(Peer::Net("p".into()), TxList { chosen: false, ticket: None, bytes: vec![] });
    c.pass();
    assert_eq!(*log.lock().unwrap(), ["lists 1", "api"]);
}

/// The index as a stub: the blocks it was told of, and the passes.
struct IndexLog(TxLog);

impl IndexPort<Stub> for IndexLog {
    fn kept(&mut self, _: &Stub, root: &B32) {
        self.0.lock().unwrap().push(format!("kept {}", root[0]));
    }

    fn finalized(&mut self, _: &Stub, f: &Fin) {
        self.0.lock().unwrap().push(format!("finalized {}", f.0[0]));
    }

    fn ran(&mut self, from_ms: u64, to_ms: u64) {
        assert!(from_ms <= to_ms);
        self.0.lock().unwrap().push("ran".into());
    }
}

#[test]
fn the_index_is_told_of_each_kept_block_and_each_pass() {
    let log: TxLog = Arc::default();
    let ports = Ports { index: Some(Box::new(IndexLog(log.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    c.pass();
    assert_eq!(*log.lock().unwrap(), ["ran".to_string(), format!("kept {}", block(1).root[0]), "ran".into()]);
}

/// The index as a stub that hears finalizations before they happen too:
/// each call, with whether the engine holds the block when the
/// finalization to it is coming, and whether it finalized it yet.
struct FinalLog(TxLog);

impl IndexPort<Stub> for FinalLog {
    fn kept(&mut self, _: &Stub, root: &B32) {
        self.0.lock().unwrap().push(format!("kept {}", root[0]));
    }

    fn finalizing(&mut self, chain: &Stub, to: &B32) {
        let (held, done) = (chain.held.contains(to), chain.finalized.contains(to));
        self.0.lock().unwrap().push(format!("finalizing {} held {held} finalized {done}", to[0]));
    }

    fn finalized(&mut self, _: &Stub, f: &Fin) {
        self.0.lock().unwrap().push(format!("finalized {}", f.0[0]));
    }

    fn ran(&mut self, _: u64, _: u64) {}
}

/// A release checkpoint's block: fork choice finalizes it in the step that
/// adds it, so its Kept is still queued when the driver finalizes. The
/// index hears `finalizing` first, while the engine holds the block and
/// before it finalizes it, then `finalized`, then `kept`.
#[test]
fn the_index_hears_of_a_finalization_before_it_even_for_a_block_kept_in_the_same_step() {
    let log: TxLog = Arc::default();
    let ports = Ports { index: Some(Box::new(FinalLog(log.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    let b = block(1);
    c.set_release(chain_node::sm::forkchoice::Release {
        epoch: 1,
        root: b.root,
        slot: b.slot,
        chain: [(b.root, b.slot)].into_iter().collect(),
    });
    c.pass();
    assert!(c.choice().and_then(|ch| ch.fc().release()).is_some(), "fork choice took the release");
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    c.pass();
    let r = b.root[0];
    assert_eq!(
        *log.lock().unwrap(),
        [format!("finalizing {r} held true finalized false"), format!("finalized {r}"), format!("kept {r}")]
    );
}

/// What a duty saw at its run: the blocks the engine had finalized, and
/// whether a block waited for a TDH day's lists on the head.
type Seen = (Vec<B32>, bool);

/// A duty that notes, at each run, what it saw ([`Seen`]).
struct SeesFinalized(Arc<Mutex<Vec<Seen>>>);

impl DutyPort<Stub> for SeesFinalized {
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>) {
        self.0.lock().unwrap().push((cx.chain.finalized.clone(), cx.chain.lists_wait().is_some()));
    }
}

/// Block b8 at epoch 1's first slot, on the anchor, and y on it, whose
/// unrealized pair justifies and finalizes epoch 1's checkpoint, b8, both
/// in by slot 9; then the pass at epoch 2's first slot, where fork choice's
/// tick takes the pair and orders the finalize in step 0. With `waits`, a
/// block waits for a TDH day's lists on the head (`Chain::lists_wait`)
/// until the engine finalizes: a copy on a block the finalize lets go.
/// What the duty saw in that pass, and what the engine finalized by its
/// end.
fn epoch_2s_pass(waits: bool) -> (Vec<Seen>, Vec<B32>) {
    let (e1, e2) = (clock().first_slot(1), clock().first_slot(2));
    let cp = ChainCheckpoint { epoch: 1, root: named("b8") };
    let at = |slot: u64| clock().slot_start(slot);
    let mut stub = Stub::new(Logged::new());
    let b8 = NewBlock { root: named("b8"), slot: e1, parent: anchor(), arrival_ms: at(e1), ..NewBlock::default() };
    stub.extra.insert(1, b8);
    let y = NewBlock {
        root: named("y"),
        slot: e1 + 1,
        parent: named("b8"),
        arrival_ms: at(e1 + 1),
        unrealized_justified: cp,
        unrealized_finalized: cp,
        ..NewBlock::default()
    };
    stub.extra.insert(2, y);
    if waits {
        let item = chain_exec::daily::TdhDailyApply::default();
        stub.lists_wait = Some(chain_node::engine::agree::ListsWait { day: 1, item, since_ms: at(e1), blocks: 1 });
    }
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let ports = Ports { duties: Some(Box::new(SeesFinalized(seen.clone()))), ..Ports::default() };
    let time = SetTime::at(at(e1 + 1) + 1, true);
    let mut c = core(stub, Open::default(), time.clone(), ports);
    c.pass();
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
    c.inboxes().blocks.push(Peer::Net("p".into()), copy(2));
    c.pass();
    assert_eq!(c.choice().unwrap().fc().finalized().epoch, 0, "nothing finalized in epoch 1");
    assert!(c.chain().finalized.is_empty());
    seen.lock().unwrap().clear();
    time.set(at(e2) + 1);
    c.pass();
    assert_eq!(c.choice().unwrap().fc().finalized(), cp, "the tick finalized epoch 1");
    let seen = seen.lock().unwrap().clone();
    (seen, c.chain().finalized.clone())
}

#[test]
fn the_ticks_finalize_waits_for_the_duties() {
    // The finalize fork choice orders at the tick, in step 0, runs after
    // step 1: the duties run on the engine as it was, and by the pass's end
    // it finalized b8, once. Must-fail: the finalize at once (0.27.1's
    // order), when the duty sees b8 finalized.
    let (seen, finalized) = epoch_2s_pass(false);
    assert_eq!(seen, [(Vec::<B32>::new(), false)], "the duty ran before the finalize");
    assert_eq!(finalized, [named("b8")]);
}

#[test]
fn a_block_waiting_for_lists_on_the_head_has_the_finalize_run_before_the_duties() {
    // The lists-wait guard: a block waits for a TDH day's lists on the head
    // as step 1 starts, a copy on a block the finalize lets go, so the held
    // finalize runs first, in the order of before. The duty sees b8
    // finalized and no wait: the finalize cleared it, so the pass may sign.
    // The engine finalizes b8 once. Must-fail: no guard, when the duty sees
    // nothing finalized and the wait still there.
    let (seen, finalized) = epoch_2s_pass(true);
    assert_eq!(seen, [(vec![named("b8")], false)], "the finalize ran before the duties and cleared the wait");
    assert_eq!(finalized, [named("b8")]);
}

/// A duty that logs its runs and what it saw of the other's.
struct Logs {
    name: &'static str,
    due: bool,
    log: TxLog,
}

impl chain_node::driver::duties::Duty<Stub> for Logs {
    fn due(&self, _: u64) -> bool {
        self.due
    }

    fn run(&mut self, cx: &mut Cx<'_, Stub>, shared: &mut chain_node::driver::duties::Shared) {
        self.log.lock().unwrap().push(format!("{} sees {:?}", self.name, shared.proposed.map(|(s, _)| s)));
        if self.name == "proposer" {
            shared.proposed = Some((cx.now.slot, named("own block")));
        }
        if self.name == "halting proposer" {
            let why = "the tree doesn't hold its head".to_string();
            cx.halt(chain_node::driver::chain::ChainError::Halt { code: chain_tx::codes::INVARIANT, why });
        }
    }
}

#[test]
fn a_halt_ends_the_passs_duties() {
    // draft A's L2: the proposer halts the chain (a tree without its
    // head); the voter, after it in the pass, doesn't run, so it signs and
    // publishes nothing before the driver stops. The run ends Off with the
    // halt's code.
    use chain_node::driver::duties::{Duties, Shared};
    let log: TxLog = Arc::default();
    let mut d = Duties::new(Shared::default());
    d.proposer = Some(Box::new(Logs { name: "halting proposer", due: true, log: log.clone() }));
    d.voter = Some(Box::new(Logs { name: "voter", due: true, log: log.clone() }));
    let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.inboxes().floor_loaded();
    let p = c.pass();
    assert_eq!(*log.lock().unwrap(), ["halting proposer sees None"]);
    let Run::Off(off) = &p.snapshot.run else { panic!("{:?}", p.snapshot.run) };
    assert_eq!((off.cause, off.code), (Cause::Halt, Some(chain_tx::codes::INVARIANT)));
}

#[test]
fn the_proposer_runs_before_the_voter_and_tells_it_its_block() {
    use chain_node::driver::duties::{Duties, Shared};
    let log: TxLog = Arc::default();
    let mut d = Duties::new(Shared::default());
    d.proposer = Some(Box::new(Logs { name: "proposer", due: false, log: log.clone() }));
    d.voter = Some(Box::new(Logs { name: "voter", due: true, log: log.clone() }));
    assert!(DutyPort::<Stub>::due(&d, 0), "due when either duty is");
    let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
    c.inboxes().floor_loaded();
    c.pass();
    assert_eq!(*log.lock().unwrap(), ["proposer sees None", "voter sees Some(3)"]);
}

mod voting {
    use super::*;
    use chain_node::driver::duties::{Duties, KeySigner, Plan, Seat, Shared, SignRefused, Signature, Signer};
    use chain_node::driver::ports::Follow;
    use chain_node::driver::voter::{SigSum, VoteOut, Voter};
    use chain_tx::consensus::CommitteeAggregate;

    /// A key whose signature is its id's first byte, repeated.
    struct Key(B32);

    impl KeySigner for Key {
        fn key_id(&self) -> B32 {
            self.0
        }

        fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
            Err(SignRefused("not a proposer".into()))
        }

        fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
            Err(SignRefused("not a proposer".into()))
        }

        fn sign_vote(&self, _: &chain_node::sm::forkchoice::ChainVote) -> Result<Signature, SignRefused> {
            Ok([self.0[0]; 96])
        }
    }

    /// Signatures summed bytewise by XOR: enough to see which keys signed.
    struct Xor;

    impl SigSum for Xor {
        fn sum(&self, sigs: &[Signature]) -> Option<Signature> {
            let mut out = [0u8; 96];
            for s in sigs {
                for (o, b) in out.iter_mut().zip(s) {
                    *o ^= b;
                }
            }
            Some(out)
        }
    }

    struct Pieces(Arc<Mutex<Vec<CommitteeAggregate>>>);

    impl VoteOut for Pieces {
        fn publish(&mut self, piece: CommitteeAggregate) {
            self.0.lock().unwrap().push(piece);
        }
    }

    /// Sync as a stub that says the node follows, or doesn't.
    struct Follows(Follow);

    impl SyncPort<Stub> for Follows {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
            cx.set_following(self.0.clone());
        }
    }

    fn k(i: u8) -> B32 {
        [i; 32]
    }

    /// Three own keys in slot 3: two in committee 0 of 3 members, one in
    /// committee 1 of 2.
    fn voter_core(follow: Follow, at: u64) -> (Core<Stub>, Arc<Mutex<Vec<CommitteeAggregate>>>, Arc<SetTime>) {
        voter_core_on(Box::new(Follows(follow)), at)
    }

    /// [`voter_core`] with `sync` as its sync port.
    fn voter_core_on(
        sync: Box<dyn SyncPort<Stub>>,
        at: u64,
    ) -> (Core<Stub>, Arc<Mutex<Vec<CommitteeAggregate>>>, Arc<SetTime>) {
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let seats = vec![
            Seat { slot: 3, committee: 0, position: 1, size: 3, key_id: k(1) },
            Seat { slot: 3, committee: 0, position: 2, size: 3, key_id: k(2) },
            Seat { slot: 3, committee: 1, position: 0, size: 2, key_id: k(4) },
        ];
        let source = ChainCheckpoint { epoch: 0, root: named("the state's justified") };
        let plan = Plan { epoch: 0, roster_root: named("roster"), source, own_seats: seats, ..Plan::default() };
        let keys: Vec<Box<dyn KeySigner>> = vec![Box::new(Key(k(1))), Box::new(Key(k(2))), Box::new(Key(k(4)))];
        let shared =
            Shared { signer: Signer::new(keys), plans: [(0, plan)].into(), proposed: None, ..Shared::default() };
        let mut d = Duties::new(shared);
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let ports = Ports { duties: Some(Box::new(d)), sync: Some(sync), ..Ports::default() };
        let time = SetTime::at(at, true);
        let c = core(Stub::new(Logged::new()), Open::default(), time.clone(), ports);
        c.inboxes().floor_loaded();
        (c, pieces, time)
    }

    #[test]
    fn no_duty_signs_before_the_signers_floor_is_written() {
        let start = clock().slot_start(3);
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let seats = vec![Seat { slot: 3, committee: 0, position: 0, size: 1, key_id: k(1) }];
        let plan = Plan { epoch: 0, own_seats: seats, ..Plan::default() };
        let shared = Shared {
            signer: Signer::new(vec![Box::new(Key(k(1))) as Box<dyn KeySigner>]),
            plans: [(0, plan)].into(),
            proposed: None,
            ..Shared::default()
        };
        let mut d = Duties::new(shared);
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let ports =
            Ports { duties: Some(Box::new(d)), sync: Some(Box::new(Follows(Follow::Following))), ..Ports::default() };
        let time = SetTime::at(start + 17_000, true);
        let mut c = core(Stub::new(Logged::new()), Open::default(), time, ports);
        for _ in 0..3 {
            c.pass();
        }
        assert!(pieces.lock().unwrap().is_empty(), "past the deadline, following, and nothing signed");
        assert!(!c.pass().snapshot.signer_floor);
        c.inboxes().floor_loaded();
        let p = c.pass();
        assert!(p.snapshot.signer_floor);
        assert_eq!(pieces.lock().unwrap().len(), 1, "signed once the floor is written");
    }

    /// A clock with rule versions 2, 3 and 4 from DAY0 + 1, + 2 and + 3,
    /// each its release's entry (`rule_entry`): rule version 4's backup
    /// rules, the late vote among them (P61 8.3), from its first epoch.
    fn backup_clock() -> chain_node::driver::ScheduleClock {
        backup_clock_with(None)
    }

    /// `backup_clock`, rule version 4's entry also setting
    /// voteInclusionEpochs to `inclusion` where given.
    fn backup_clock_with(inclusion: Option<u16>) -> chain_node::driver::ScheduleClock {
        use chain_tx::schedule::{rule_entry, Entry, Schedule};
        let nid = crate::driver_common::NID;
        let r1 = chain_tx::rules::Rules::v1(nid);
        let n0 = r1.issuance_start_day;
        let mut es = vec![Entry::new(1, r1.params(), 0, T0)];
        for (rv, d) in [(2, 1), (3, 2), (4, 3)] {
            let mut e = rule_entry(&Schedule::new(es.clone(), nid), rv, Some(n0 + d)).unwrap();
            if let (4, Some(i)) = (rv, inclusion) {
                let mut params = e.params.clone();
                params.push((0x0404, i.to_be_bytes().to_vec()));
                params.sort_by_key(|p| p.0);
                e = Entry::new(4, params, e.activation_slot, e.activation_time_ms);
            }
            es.push(e);
        }
        chain_node::driver::ScheduleClock::new(Arc::new(Schedule::new(es, nid))).expect("a checked schedule")
    }

    /// Each epoch's plan with one own seat, `k(1)`'s, at the epoch's last
    /// slot, on any head.
    struct LastSlot;

    impl chain_node::driver::planner::Draw<Stub> for LastSlot {
        fn key(
            &self,
            _: &Cx<'_, Stub>,
            _: &B32,
            _: u64,
        ) -> chain_node::driver::draw::Drawn<chain_node::driver::planner::Key> {
            Ok(chain_node::driver::planner::Key {
                seed: named("seed"),
                roster_root: named("roster"),
                ..Default::default()
            })
        }

        fn plan(&self, cx: &Cx<'_, Stub>, _: &B32, epoch: u64, _: &[B32]) -> chain_node::driver::draw::Drawn<Plan> {
            let last = cx.choice.clock().first_slot(epoch + 1) - 1;
            let own_seats = vec![Seat { slot: last, committee: 0, position: 0, size: 1, key_id: k(1) }];
            Ok(Plan { own_seats, ..Plan::default() })
        }
    }

    /// From rule version 4 (P61 8.3), an own seat in
    /// an epoch's last slot left undecided, no pass from before its
    /// deadline to its end, is voted at the first pass of the next epoch:
    /// one aggregate, its head the head's latest block at or before the
    /// slot. The planner keeps the epoch's plan for it (voteInclusionEpochs
    /// 2). Must fail: the planner letting the epoch's plan go at the
    /// boundary, so the slot is never voted.
    #[test]
    fn an_epochs_last_slot_left_undecided_is_voted_at_the_next_epochs_first_pass() {
        let clock = backup_clock();
        let e = clock.epoch(clock.schedule().entries()[3].activation_slot) + 1;
        assert!(clock.backup_rules(clock.first_slot(e)));
        let last = clock.first_slot(e + 1) - 1;
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let keys = vec![Box::new(Key(k(1))) as Box<dyn KeySigner>];
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(chain_node::driver::planner::Planner::new(Box::new(LastSlot))));
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let ports =
            Ports { duties: Some(Box::new(d)), sync: Some(Box::new(Follows(Follow::Following))), ..Ports::default() };
        let time = SetTime::at(clock.slot_start(last) + 1_000, true);
        let mut c = Core::new(
            Stub::new(Logged::new()),
            anchor(),
            Open::default(),
            clock.clone(),
            time.clone(),
            ports,
            Caps::default(),
        );
        c.inboxes().floor_loaded();
        c.pass();
        c.pass();
        assert!(pieces.lock().unwrap().is_empty(), "before the deadline with no block: no vote yet");
        time.set(clock.slot_start(last + 1) + 1);
        c.pass();
        let got = pieces.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "one aggregate, the late vote");
        assert_eq!((got[0].vote.slot, got[0].vote.head), (last, anchor()));
        c.pass();
        assert_eq!(pieces.lock().unwrap().len(), 1, "voted once");
    }

    /// The Lean reviewers' round 5 (R5): with voteInclusionEpochs 9 and 8
    /// slots an epoch, a slot stays includable 72 slots, past the 64 the
    /// voter once kept its voted slots for. A slot voted at its deadline,
    /// then a pass 64 slots on, still within its inclusion bound with its
    /// plan kept: the slot is voted once, never again late. The control
    /// (round 6, V2): the next epoch's seat, planned at the first passes
    /// and never voted, is voted late at that pass, so the plans of both
    /// epochs are still held there and the first slot's silence is the
    /// voted set's. Must fail: the voted slots kept for 64 slots alone, so
    /// the late vote repeats; or the old plans let go, so the control
    /// slot is never voted.
    #[test]
    fn a_slot_voted_is_not_voted_again_late_past_64_slots() {
        let clock = backup_clock_with(Some(9));
        let e = clock.epoch(clock.schedule().entries()[3].activation_slot) + 1;
        let last = clock.first_slot(e + 1) - 1;
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let keys = vec![Box::new(Key(k(1))) as Box<dyn KeySigner>];
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(chain_node::driver::planner::Planner::new(Box::new(LastSlot))));
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let ports =
            Ports { duties: Some(Box::new(d)), sync: Some(Box::new(Follows(Follow::Following))), ..Ports::default() };
        let deadline = clock.slot_start(last) + u64::from(clock.values(last).vote_deadline_ms);
        let time = SetTime::at(deadline + 1, true);
        let mut c = Core::new(
            Stub::new(Logged::new()),
            anchor(),
            Open::default(),
            clock.clone(),
            time.clone(),
            ports,
            Caps::default(),
        );
        c.inboxes().floor_loaded();
        for _ in 0..3 {
            c.pass();
        }
        let of = |s: u64| pieces.lock().unwrap().iter().filter(|p| p.vote.slot == s).count();
        assert_eq!(of(last), 1, "voted at its deadline");
        assert_eq!(of(last + 8), 0, "the next epoch's seat, not ended");
        time.set(clock.slot_start(last + 64) + 1);
        assert!(clock.epoch(last + 64) < e + 9, "still within its inclusion bound");
        c.pass();
        c.pass();
        assert_eq!(of(last), 1, "never voted again late");
        assert_eq!(of(last + 8), 1, "the control: the next epoch's seat, voted late, its plan held");
    }

    /// Sync as a stub whose follow state the test sets.
    struct FollowsNow(Arc<Mutex<Follow>>);

    impl SyncPort<Stub> for FollowsNow {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
            cx.set_following(self.0.lock().unwrap().clone());
        }
    }

    /// The Lean reviewers' round 6 (V1, R6): the voter keeps the slot it
    /// waited at until the slot is decided, voted or past its inclusion
    /// bound. At slot s's deadline the head's block of s is a backup's
    /// (rank 1) and the proposer's copy is past its copy check with no
    /// verdict: the voter waits. The slot ends with the node not following,
    /// so its late vote doesn't go out; then the proposer's block is found
    /// valid, and once the node follows again the late vote names it, not
    /// the head's block, which stays the backup's. The stub answers the
    /// maker reads for slot s and its proposer's key alone (the plan's
    /// `proposers[1]`), and gives the proposer's copy no verdict only from
    /// its receipt, in the inbox at the deadline: the voter waits only
    /// after a pass judged the inbox from then. Must fail: the waited slot
    /// let go at the slot's end, so the late vote names the backup's block;
    /// the voter reading another slot's proposer or the backup's key, so it
    /// never waits; the voter taking the inbox as judged, so it votes the
    /// backup's block before the copy reaches the chain; or the voter
    /// reading the backup's rank from fork choice's boost in place of the
    /// chain's `rank_of`: the backup's block came at 14 s, before its
    /// 14.5 s floor, as an early copy held to its floor keeps its receipt
    /// time, so it has no boost, and such a voter votes it at the
    /// deadline.
    #[test]
    fn a_waited_slot_not_voted_while_not_following_still_names_the_valid_proposer_block() {
        const BK: u8 = 0x61;
        const PR: u8 = 0x62;
        let clock = backup_clock();
        let e = clock.epoch(clock.schedule().entries()[3].activation_slot) + 1;
        // An epoch's second slot, which has a backup.
        let s = clock.first_slot(e) + 1;
        assert!(clock.backup_rules(s));
        let deadline = clock.slot_start(s) + u64::from(clock.values(s).vote_deadline_ms);
        // Two blocks of slot s on the anchor; the backup's root the larger,
        // so fork choice's tie (no votes, no boost after the slot) keeps
        // the backup's block the head once both are held. The backup's
        // came at 14 s, before backupDelayMs - blockSendMs: no boost.
        let (x, y) = (named("slot s, one"), named("slot s, two"));
        let (backup, proposer_block) = (x.max(y), x.min(y));
        let at = |root: B32, rank: u8, arrival_ms: u64| NewBlock {
            root,
            slot: s,
            parent: anchor(),
            arrival_ms,
            rank,
            ..NewBlock::default()
        };
        let mut stub = Stub::new(Logged::new());
        stub.extra.insert(BK, at(backup, 1, clock.slot_start(s) + 14_000));
        stub.extra.insert(PR, at(proposer_block, 0, clock.slot_start(s + 1) + 1));
        stub.ranks = [(backup, 1), (proposer_block, 0)].into();
        let makers = stub.makers.clone();
        let proposer = named("slot s's proposer");
        makers.lock().unwrap().at = Some((s, proposer));
        let seats = vec![Seat { slot: s, committee: 0, position: 0, size: 1, key_id: k(1) }];
        let plan = Plan {
            epoch: e,
            proposers: vec![named("slot 0's proposer"), proposer],
            own_seats: seats,
            ..Plan::default()
        };
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let keys = vec![Box::new(Key(k(1))) as Box<dyn KeySigner>];
        let mut d = Duties::new(Shared {
            signer: Signer::new(keys),
            plans: [(e, plan)].into(),
            proposed: None,
            ..Shared::default()
        });
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let follow = Arc::new(Mutex::new(Follow::Following));
        let ports =
            Ports { duties: Some(Box::new(d)), sync: Some(Box::new(FollowsNow(follow.clone()))), ..Ports::default() };
        let time = SetTime::at(clock.slot_start(s) + 14_000, true);
        let mut c = Core::new(stub, anchor(), Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        c.inboxes().floor_loaded();
        let push = |c: &Core<Stub>, tag: u8, ms: u64| {
            c.inboxes()
                .blocks
                .push(Peer::Net("p".into()), Received { bytes: vec![tag], received_ms: ms, ticket: None });
        };
        push(&c, BK, clock.slot_start(s) + 14_000);
        c.pass();
        let p = c.pass();
        assert_eq!(p.snapshot.head, Some(Head::Block(backup)), "the backup's block is the head");
        assert_eq!(c.choice().unwrap().fc().boost_root(), [0; 32], "no boost: it came before its floor");
        // The proposer's copy reaches the inbox at the deadline; the pass
        // that takes it leaves it past its copy check with no verdict.
        time.set(deadline + 1);
        push(&c, PROPOSER_COPY, deadline + 1);
        for _ in 0..3 {
            c.pass();
        }
        assert!(pieces.lock().unwrap().is_empty(), "at the deadline it waits for the proposer's verdict");
        // The slot ends with the node not following: no late vote goes out.
        *follow.lock().unwrap() = Follow::CatchingUp;
        c.pass();
        time.set(clock.slot_start(s + 1) + 1);
        c.pass();
        c.pass();
        assert!(pieces.lock().unwrap().is_empty(), "not following: nothing signed");
        // The proposer's block is found valid, and the head stays the
        // backup's.
        push(&c, PR, clock.slot_start(s + 1) + 1);
        {
            let mut m = makers.lock().unwrap();
            (m.waits, m.valid) = (false, vec![proposer_block]);
        }
        assert_eq!(c.pass().snapshot.head, Some(Head::Block(backup)));
        // Following again: the late vote names the proposer's valid block.
        *follow.lock().unwrap() = Follow::Following;
        c.pass();
        c.pass();
        let got = pieces.lock().unwrap().clone();
        assert_eq!(got.len(), 1, "one late vote");
        assert_eq!(
            (got[0].vote.slot, got[0].vote.head),
            (s, proposer_block),
            "the proposer's valid block it waited for"
        );
        assert_eq!(c.pass().snapshot.head, Some(Head::Block(backup)), "the head still the backup's block");
    }

    #[test]
    fn the_voter_votes_the_slots_block_once_it_is_held() {
        let (mut c, pieces, _) = voter_core(Follow::Following, now());
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(3));
        c.pass();
        assert!(pieces.lock().unwrap().is_empty(), "the block came after the duties' step");
        c.pass();
        let got = pieces.lock().unwrap().clone();
        assert_eq!(got.len(), 2, "one piece a committee");
        let v = got[0].vote;
        assert_eq!((v.slot, v.head, v.roster_root), (3, block(3).root, named("roster")));
        // The plan's, the state's, not fork choice's (0, anchor).
        assert_eq!(v.source, ChainCheckpoint { epoch: 0, root: named("the state's justified") });
        assert_eq!(v.target, ChainCheckpoint { epoch: 0, root: anchor() }, "the head's checkpoint block");
        assert_eq!((got[0].committee, got[0].counts.clone(), got[0].signature[0]), (0, vec![0, 1, 1], 1 ^ 2));
        assert_eq!((got[1].committee, got[1].counts.clone(), got[1].signature[0]), (1, vec![1, 0], 4));
        c.pass();
        assert_eq!(pieces.lock().unwrap().len(), 2, "a slot is voted once");
    }

    /// A proposer that says it built a block for slot 3 and imports a copy
    /// that fails its check.
    struct BadProposer;

    impl chain_node::driver::duties::Duty<Stub> for BadProposer {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>, shared: &mut Shared) {
            if shared.proposed.is_none() {
                shared.proposed = Some((3, named("own, unchecked")));
                cx.import(BlockCopy { bytes: vec![BAD], from: Peer::Own, received_ms: cx.now.ms });
            }
        }
    }

    #[test]
    fn the_voter_waits_for_its_own_block_to_be_added() {
        let start = clock().slot_start(3);
        // The proposer stands beside the voter: its block fails import.
        let (mut c2, pieces2, time2) = {
            let pieces = Arc::new(Mutex::new(Vec::new()));
            let seats = vec![Seat { slot: 3, committee: 0, position: 0, size: 1, key_id: k(1) }];
            let plan = Plan { epoch: 0, own_seats: seats, ..Plan::default() };
            let shared = Shared {
                signer: Signer::new(vec![Box::new(Key(k(1))) as Box<dyn KeySigner>]),
                plans: [(0, plan)].into(),
                proposed: None,
                ..Shared::default()
            };
            let mut d = Duties::new(shared);
            d.proposer = Some(Box::new(BadProposer));
            d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
            let ports = Ports {
                duties: Some(Box::new(d)),
                sync: Some(Box::new(Follows(Follow::Following))),
                ..Ports::default()
            };
            let time = SetTime::at(start + 1, true);
            let c = core(Stub::new(Logged::new()), Open::default(), time.clone(), ports);
            c.inboxes().floor_loaded();
            (c, pieces, time)
        };
        for _ in 0..3 {
            c2.pass();
        }
        assert!(pieces2.lock().unwrap().is_empty(), "no vote for an own block that wasn't added");
        time2.set(start + 17_000);
        c2.pass();
        let got = pieces2.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].vote.head, anchor(), "at the deadline, fork choice's head");
    }

    #[test]
    fn with_no_block_the_voter_votes_the_head_at_the_deadline() {
        let start = clock().slot_start(3);
        let (mut c, pieces, time) = voter_core(Follow::Following, start + 1);
        c.pass();
        c.pass();
        assert!(pieces.lock().unwrap().is_empty(), "before the deadline, it waits for a block");
        time.set(start + 17_000);
        c.pass();
        let got = pieces.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].vote.head, anchor(), "fork choice's head");
    }

    #[test]
    fn the_voter_signs_nothing_unless_the_node_follows() {
        let (mut c, pieces, time) = voter_core(Follow::CatchingUp, now());
        c.pass();
        time.set(clock().slot_start(3) + 17_000);
        c.pass();
        c.pass();
        assert!(pieces.lock().unwrap().is_empty());
    }

    /// Sync as its shell is before a start of rules this release can't
    /// run at slot `.0` (`chain_node::sync::rules`): following, with the
    /// stop from that slot given (`Cx::stop_from`) while `.1`; once the
    /// clock is there, stopped.
    struct StopsFrom(u64, bool);

    impl SyncPort<Stub> for StopsFrom {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
            let stopped = Follow::Stopped("the rules' start".into());
            if cx.now.slot >= self.0 {
                cx.set_following(stopped);
            } else {
                cx.set_following(Follow::Following);
                if self.1 {
                    cx.stop_from(self.0, stopped);
                }
            }
        }
    }

    /// Sync's stop from a slot holds from that slot's first pass, before
    /// its duties, which run before sync's call in a pass: following in
    /// slot 2, the voter signs nothing for its seat in slot 3, its first
    /// pass past the deadline included. The control: the same sync without
    /// the stop given votes in that first pass, before sync's call says
    /// stopped. Must fail: the stop taken from sync's call alone, a pass
    /// late, so the first pass of slot 3 votes.
    #[test]
    fn a_stop_from_a_slot_holds_before_that_slots_first_duties() {
        let start = clock().slot_start(3);
        for given in [true, false] {
            let (mut c, pieces, time) = voter_core_on(Box::new(StopsFrom(3, given)), clock().slot_start(2) + 1);
            c.pass();
            c.pass();
            assert_eq!(c.pass().snapshot.follows, Follow::Following, "following in slot 2");
            time.set(start + 17_000);
            let p = c.pass();
            let voted = pieces.lock().unwrap().len();
            if given {
                assert_eq!(voted, 0, "the first pass of slot 3 signs nothing");
                assert!(matches!(p.snapshot.follows, Follow::Stopped(_)));
                c.pass();
                c.pass();
                assert!(pieces.lock().unwrap().is_empty(), "nor any after it");
            } else {
                assert_eq!(voted, 2, "the control: the first pass of slot 3 votes, before sync's call");
            }
        }
    }

    // The start floor on the driver (chain_node::driver::start_floor): a key
    // whose records and floor writes the test sets, a scripted read of the
    // chain, and the voter.

    use chain_node::driver::duties::Records;
    use chain_node::driver::start_floor::{
        AttestWhy, ChainWhy, Evidence, FloorView, StartFloor, Unchecked, Wait, Witness, READS, READ_AGAIN_MS,
        WRITE_AGAIN_MS,
    };
    use keys::chain_signer::{ChainFloor, ChainRecord, TdhAttestation, VoteRecord};
    use std::sync::atomic::{AtomicU32, Ordering};

    /// What the key signed and the floors it wrote, in order.
    type Did = Arc<Mutex<Vec<String>>>;

    /// A key whose records the test sets; its first `fail` floor writes
    /// fail.
    struct Floorable {
        id: B32,
        records: Records,
        fail: AtomicU32,
        did: Did,
    }

    impl KeySigner for Floorable {
        fn key_id(&self) -> B32 {
            self.id
        }
        fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
            Err(SignRefused("not a proposer".into()))
        }
        fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
            Err(SignRefused("not a proposer".into()))
        }
        fn sign_vote(&self, v: &chain_node::sm::forkchoice::ChainVote) -> Result<Signature, SignRefused> {
            self.did.lock().unwrap().push(format!("vote {}", v.slot));
            Ok([self.id[0]; 96])
        }
        fn records(&self) -> Records {
            self.records.clone()
        }
        fn start_floor(&self, chain: Option<ChainFloor>, round: Option<u32>) -> Result<(), SignRefused> {
            if self.fail.load(Ordering::SeqCst) > 0 {
                self.fail.fetch_sub(1, Ordering::SeqCst);
                return Err(SignRefused("the disk is full".into()));
            }
            let chain = chain.map(|c| (c.slot, c.epoch, c.source));
            self.did.lock().unwrap().push(format!("floor {chain:?} {round:?}"));
            Ok(())
        }
    }

    /// The chain's read: `answers` in turn, the last one again and again,
    /// each call's time kept.
    struct Scripted {
        answers: Vec<Result<Evidence, String>>,
        calls: Arc<Mutex<Vec<u64>>>,
    }

    impl Witness<Stub> for Scripted {
        fn read(&self, cx: &Cx<'_, Stub>, _: &B32, _: (u32, u32)) -> Result<Evidence, String> {
            let mut calls = self.calls.lock().unwrap();
            let answer = self.answers[calls.len().min(self.answers.len() - 1)].clone();
            calls.push(cx.now.ms);
            answer
        }
    }

    /// Sync as a stub whose follow state and word on a trusted peer's
    /// status the test sets.
    struct Heard(Arc<Mutex<Follow>>, Arc<Mutex<bool>>);

    impl SyncPort<Stub> for Heard {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
            cx.set_following(self.0.lock().unwrap().clone());
            cx.set_heard(*self.1.lock().unwrap());
        }
    }

    struct Floored {
        core: Core<Stub>,
        time: Arc<SetTime>,
        follow: Arc<Mutex<Follow>>,
        heard: Arc<Mutex<bool>>,
        pieces: Arc<Mutex<Vec<CommitteeAggregate>>>,
        did: Did,
        view: Arc<Mutex<FloorView>>,
        calls: Arc<Mutex<Vec<u64>>>,
    }

    /// Key k(1) with `records`, its first `fail` floor writes failing, a seat
    /// in slot 3 (epoch 0) and slot 11 (epoch 1); the voter, and the start
    /// floor with `answer` for the chain's read and a 120 s margin; the
    /// clock at `at`, trusted or not; sync catching up until the test says.
    fn floored(records: Records, answer: Result<Evidence, String>, fail: u32, at: u64, trusted: bool) -> Floored {
        floored_with(records, vec![answer], fail, at, trusted)
    }

    /// [`floored`] with the chain's reads giving `answers` in turn.
    fn floored_with(
        records: Records,
        answers: Vec<Result<Evidence, String>>,
        fail: u32,
        at: u64,
        trusted: bool,
    ) -> Floored {
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let did = Did::default();
        let seat = |slot| Seat { slot, committee: 0, position: 0, size: 1, key_id: k(1) };
        let source = ChainCheckpoint { epoch: 0, root: named("the state's justified") };
        let plan = |epoch, slot| Plan {
            epoch,
            roster_root: named("roster"),
            source,
            own_seats: vec![seat(slot)],
            ..Plan::default()
        };
        let key = Floorable { id: k(1), records, fail: AtomicU32::new(fail), did: did.clone() };
        let plans = [(0, plan(0, 3)), (1, plan(1, 11))].into();
        let shared =
            Shared { signer: Signer::new(vec![Box::new(key) as Box<dyn KeySigner>]), plans, ..Shared::default() };
        let mut d = Duties::new(shared);
        d.voter = Some(Box::new(Voter::new(Box::new(Xor), Box::new(Pieces(pieces.clone())))));
        let (view, calls) = (Arc::new(Mutex::new(FloorView::default())), Arc::new(Mutex::new(Vec::new())));
        let witness = Scripted { answers, calls: calls.clone() };
        d.with_start_floor(Box::new(StartFloor::new(Box::new(witness), 120_000, view.clone())));
        let (follow, heard) = (Arc::new(Mutex::new(Follow::CatchingUp)), Arc::new(Mutex::new(false)));
        let sync = Heard(follow.clone(), heard.clone());
        let ports = Ports { duties: Some(Box::new(d)), sync: Some(Box::new(sync)), ..Ports::default() };
        let time = SetTime::at(at, trusted);
        let core = core(Stub::new(Logged::new()), Open::default(), time.clone(), ports);
        core.inboxes().floor_loaded();
        Floored { core, time, follow, heard, pieces, did, view, calls }
    }

    fn no_records() -> Records {
        Records { chain: Ok(None), attest: Ok(None) }
    }

    /// A chain record of k(1) that voted target 0.
    fn record() -> Records {
        let vote = Some(VoteRecord { source: 0, target: 0, digest: Some([9; 32]) });
        let rec = ChainRecord { key_id: k(1), network_id: crate::driver_common::NID, proposal: None, vote };
        Records { chain: Ok(Some(rec)), attest: Ok(None) }
    }

    /// Plan test 13: no floor is written, and the key signs nothing, before
    /// a pass with a trusted clock while following; the voter, which reads
    /// no clock, has its vote refused meanwhile. In the first such pass the
    /// floor is written, at the clock plus the margin, before anything
    /// signs; the key votes again from its next seat. With a missing record
    /// no read of the chain is made. Must fail: the step skipped (no floor,
    /// the vote at slot 3 signed), or run before the clock is trusted.
    #[test]
    fn no_key_signs_before_its_start_floor_which_waits_for_a_trusted_clock_and_following() {
        let at = clock().slot_start(3) + 17_000;
        let mut f = floored(no_records(), Err("never read".into()), 0, at, true);
        f.core.pass();
        f.core.pass();
        assert!(f.did.lock().unwrap().is_empty(), "catching up: no floor, nothing signed");
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)]);
        // Following, the clock no longer trusted: still nothing.
        *f.follow.lock().unwrap() = Follow::Following;
        f.time.trust(false);
        for _ in 0..3 {
            f.core.pass();
        }
        assert!(f.did.lock().unwrap().is_empty(), "no floor without a trusted clock, no vote by a held key");
        assert!(f.pieces.lock().unwrap().is_empty());
        // Trusted and following: the floor at slot 7 (the clock plus 120
        // s), epoch 0, today's round.
        f.time.trust(true);
        f.core.pass();
        let round = (at / DAY_MS) as u32;
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor Some((7, 0, 0)) Some({round})")]);
        let v = f.view.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.unchecked.is_empty(), "{v:?}");
        assert_eq!(v.floored.len(), 1);
        assert_eq!(v.floored[0].decided.chain, Some(ChainWhy::Missing));
        assert_eq!(v.floored[0].decided.attest, Some(AttestWhy::Missing));
        assert!(f.calls.lock().unwrap().is_empty(), "a missing record needs no read");
        // Its next seat, in epoch 1, signs.
        f.time.set(clock().slot_start(11) + 17_000);
        f.core.pass();
        assert_eq!(f.did.lock().unwrap().last().map(String::as_str), Some("vote 11"));
        assert_eq!(f.pieces.lock().unwrap().len(), 1);
    }

    /// The coordinator's fallback: a key with a record whose read of the
    /// chain fails is held while the read is tried READS (3) times,
    /// READ_AGAIN_MS (15 s) apart; then it signs with its saved record, no
    /// floor written, and the view names it for CHAIN_RECORD_UNCHECKED. A
    /// new run whose read works clears it. Must fail: a read error that
    /// floors the record, or one that releases the key after the first
    /// failure.
    #[test]
    fn a_failed_read_is_tried_three_times_over_30_s_then_the_saved_record_signs() {
        assert_eq!((READS, READ_AGAIN_MS), (3, 15_000));
        let start = clock().slot_start(3) + 17_000;
        let why = "the roster list of day 20769 isn't held";
        let mut f = floored(record(), Err(why.into()), 0, start, true);
        *f.follow.lock().unwrap() = Follow::Following;
        f.core.pass();
        f.core.pass();
        assert_eq!(*f.calls.lock().unwrap(), vec![start], "the first read");
        for dt in [5_000, 14_999] {
            f.time.set(start + dt);
            f.core.pass();
        }
        assert_eq!(f.calls.lock().unwrap().len(), 1, "not again before 15 s");
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)], "held while it tries");
        f.time.set(start + READ_AGAIN_MS);
        f.core.pass();
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)], "held after the second failure");
        f.time.set(start + 2 * READ_AGAIN_MS);
        f.core.pass();
        assert_eq!(*f.calls.lock().unwrap(), vec![start, start + 15_000, start + 30_000], "three reads over 30 s");
        let v = f.view.lock().unwrap().clone();
        assert_eq!(v.failed_reads, 3);
        assert!(v.held.is_empty() && v.floored.is_empty(), "released, nothing floored: {v:?}");
        assert_eq!(v.unchecked, vec![Unchecked { key: k(1), why: why.to_string(), attest_only: false }]);
        assert!(f.did.lock().unwrap().is_empty(), "no floor, and no vote while held (slot 3)");
        f.time.set(clock().slot_start(11) + 17_000);
        f.core.pass();
        assert_eq!(*f.did.lock().unwrap(), vec!["vote 11".to_string()], "it signs with the saved record");
        // The next start, its read working: nothing unchecked, nothing
        // floored for a record level with the chain.
        let level = Evidence { vote_target: Some(0), ..Evidence::default() };
        let mut g = floored(record(), Ok(level), 0, start, true);
        *g.follow.lock().unwrap() = Follow::Following;
        g.core.pass();
        g.core.pass();
        let v = g.view.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.unchecked.is_empty() && v.floored.is_empty(), "{v:?}");
        assert_eq!(g.calls.lock().unwrap().len(), 1);
    }

    /// A floor that fails to write keeps the key held, signing nothing, and
    /// is tried again WRITE_AGAIN_MS (10 s) on, at the time then. Must
    /// fail: a key released when its floor didn't write.
    #[test]
    fn a_floor_that_fails_to_write_is_tried_again_and_the_key_waits() {
        assert_eq!(WRITE_AGAIN_MS, 10_000);
        let start = clock().slot_start(3) + 17_000;
        let mut f = floored(no_records(), Err("never read".into()), 1, start, true);
        *f.follow.lock().unwrap() = Follow::Following;
        f.core.pass();
        f.core.pass();
        f.time.set(start + 9_999);
        f.core.pass();
        assert!(f.did.lock().unwrap().is_empty(), "no floor yet, and no vote");
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)]);
        f.time.set(start + WRITE_AGAIN_MS);
        f.core.pass();
        let round = (start / DAY_MS) as u32;
        // At the time then: slot 3 still, plus 120 s, slot 7.
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor Some((7, 0, 0)) Some({round})")]);
        assert!(f.view.lock().unwrap().held.is_empty());
        assert_eq!(f.view.lock().unwrap().floored.len(), 1);
    }

    /// The coordinator's condition on the source cap: on a chain that has
    /// justified nothing past genesis (the stub's fork choice), with the
    /// floor's epoch 2 or more, a key with no record waits while the node
    /// catches up, and while it follows alone with no trusted peer heard:
    /// its head may be genesis only because it is behind. Once a peer is
    /// heard, the floor is written with source 0, the target and slot as
    /// ever. Must fail: the cap read while syncing or alone, or a floor
    /// with source epoch - 1 here (no key could ever vote source 0).
    #[test]
    fn on_a_chain_with_nothing_justified_the_floor_waits_for_a_peer_then_keeps_source_zero() {
        let start = clock().slot_start(26) + 17_000;
        let mut f = floored(no_records(), Err("never read".into()), 0, start, true);
        for _ in 0..3 {
            f.core.pass();
        }
        assert!(f.did.lock().unwrap().is_empty(), "catching up: no floor");
        assert!(f.view.lock().unwrap().waiting.is_empty(), "catching up is not waiting for a peer");
        *f.follow.lock().unwrap() = Follow::Following;
        for dt in [0, 1_000, 2_000] {
            f.time.set(start + dt);
            f.core.pass();
        }
        assert!(f.did.lock().unwrap().is_empty(), "following alone: no floor, nothing signed");
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)], "held");
        assert_eq!(f.view.lock().unwrap().waiting, vec![k(1)], "waiting for a peer: CHAIN_KEY_WAITING");
        assert_eq!(f.view.lock().unwrap().waiting_for, Some(Wait::Peer));
        *f.heard.lock().unwrap() = true;
        f.time.set(start + 3_000);
        f.core.pass();
        f.core.pass();
        // 20 s into slot 26, plus 120 s: slot 30, epoch 3; source 0.
        let round = (start / DAY_MS) as u32;
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor Some((30, 3, 0)) Some({round})")]);
        let v = f.view.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.waiting.is_empty(), "released, no longer waiting: {v:?}");
        assert_eq!((v.floored[0].at.epoch, v.floored[0].source), (3, 0));
    }

    /// The judge's MUST on the back-off: a key with an older record waits
    /// for a peer (its read found it older); once the peer is heard it
    /// waits no more (the view's waiting list empties), and its next reads,
    /// which fail, keep the read back-off: at the peer, then 15 s and 30 s
    /// on, the key held throughout. Then it floors with what its first read
    /// found, never released with its saved record. Must fail: the wait's
    /// bypass reaching the read back-off (three failed reads in one
    /// moment), or a released key signing with a record found older.
    #[test]
    fn a_key_that_waited_for_a_peer_keeps_its_read_back_off_and_what_it_found() {
        let start = clock().slot_start(26) + 17_000;
        let older = Evidence { vote_target: Some(5), ..Evidence::default() };
        let mut f = floored_with(record(), vec![Ok(older), Err("the head didn't read".into())], 0, start, true);
        *f.follow.lock().unwrap() = Follow::Following;
        f.core.pass();
        f.core.pass();
        assert_eq!(*f.calls.lock().unwrap(), vec![start], "its first read");
        let v = f.view.lock().unwrap().clone();
        assert_eq!((v.waiting, v.waiting_for), (vec![k(1)], Some(Wait::Peer)), "waiting for a peer");
        *f.heard.lock().unwrap() = true;
        let t = start + 1_000;
        f.time.set(t);
        f.core.pass();
        f.core.pass();
        assert_eq!(*f.calls.lock().unwrap(), vec![start, t], "read once the peer is heard");
        let v = f.view.lock().unwrap().clone();
        assert!(v.waiting.is_empty() && v.waiting_for.is_none(), "no longer waiting for a peer: {v:?}");
        assert_eq!(v.held, vec![k(1)]);
        for dt in [1_000, 14_999] {
            f.time.set(t + dt);
            f.core.pass();
        }
        assert_eq!(f.calls.lock().unwrap().len(), 2, "the read back-off holds");
        f.time.set(t + READ_AGAIN_MS);
        f.core.pass();
        assert_eq!(f.view.lock().unwrap().held, vec![k(1)], "held after its second failure");
        f.time.set(t + 2 * READ_AGAIN_MS);
        f.core.pass();
        assert_eq!(*f.calls.lock().unwrap(), vec![start, t, t + 15_000, t + 30_000], "reads 15 s apart");
        let v = f.view.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.unchecked.is_empty(), "floored with what it found, not unchecked: {v:?}");
        assert!(matches!(v.floored[0].decided.chain, Some(ChainWhy::Older { .. })), "{v:?}");
        let round = (start / DAY_MS) as u32;
        // 31 s after the first pass, plus 120 s: slot 31, epoch 3, source 0.
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor Some((31, 3, 0)) Some({round})")]);
    }

    /// The judge's S1: a record once found older stays older for the key
    /// across retries. Its floor's write fails, its next reads fail too;
    /// at the last read the floor is written from what the first found,
    /// never released unchecked with its saved record. Must fail: a
    /// decision made afresh from a failed read.
    #[test]
    fn a_record_once_found_older_is_floored_after_its_write_and_reads_fail() {
        let start = clock().slot_start(3) + 17_000;
        let older = Evidence { vote_target: Some(5), ..Evidence::default() };
        let mut f = floored_with(record(), vec![Ok(older), Err("the head didn't read".into())], 1, start, true);
        *f.follow.lock().unwrap() = Follow::Following;
        f.core.pass();
        f.core.pass();
        assert!(f.did.lock().unwrap().is_empty(), "the first write failed");
        for at in [start + WRITE_AGAIN_MS, start + WRITE_AGAIN_MS + READ_AGAIN_MS] {
            f.time.set(at);
            f.core.pass();
            assert_eq!(f.view.lock().unwrap().held, vec![k(1)], "held");
        }
        let last = start + WRITE_AGAIN_MS + 2 * READ_AGAIN_MS;
        f.time.set(last);
        f.core.pass();
        let calls = f.calls.lock().unwrap().clone();
        assert_eq!(calls, vec![start, start + 10_000, start + 25_000, last], "the write's back-off, then the reads'");
        let v = f.view.lock().unwrap().clone();
        assert!(v.held.is_empty() && v.unchecked.is_empty(), "{v:?}");
        assert!(matches!(v.floored[0].decided.chain, Some(ChainWhy::Older { .. })), "{v:?}");
        let round = (start / DAY_MS) as u32;
        // 40 s after the first pass, plus 120 s: slot 8, epoch 1, source 0.
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor Some((8, 1, 0)) Some({round})")]);
    }

    /// The coordinator's S7: past a new chain's first two UTC days (the
    /// floor's round, the clock plus the margin, at or past T0's day plus
    /// two), a key with no record on a chain with nothing justified waits
    /// for a justified checkpoint, caught up or not, and says so
    /// (CHAIN_KEY_WAITING's view); within them, it floors with source 0.
    /// The boundary: 2 s before the margin reaches the third day the floor
    /// is written with source 0, 1 s after it the key waits. Must fail: the
    /// cap with no window.
    #[test]
    fn past_the_launch_window_a_key_on_a_chain_with_nothing_justified_waits() {
        let day3 = (DAY_MS * (crate::driver_common::DAY0 + 2)) as i64;
        for (offset, floors) in [(-122_000i64, true), (-119_000, false), (3_600_000, false)] {
            let at = (day3 + offset) as u64;
            let mut f = floored(no_records(), Err("never read".into()), 0, at, true);
            *f.follow.lock().unwrap() = Follow::Following;
            *f.heard.lock().unwrap() = true;
            f.core.pass();
            f.core.pass();
            let v = f.view.lock().unwrap().clone();
            if floors {
                assert_eq!(v.floored.len(), 1, "{offset}: within the window: {v:?}");
                assert_eq!(v.floored[0].source, 0, "{offset}: source 0");
                assert_eq!(v.floored[0].at.round as u64, crate::driver_common::DAY0 + 1, "the window's last day");
                assert!(v.held.is_empty() && v.waiting.is_empty(), "{offset}: {v:?}");
            } else {
                assert!(v.floored.is_empty() && f.did.lock().unwrap().is_empty(), "{offset}: nothing written: {v:?}");
                assert_eq!((v.held.clone(), v.waiting.clone()), (vec![k(1)], vec![k(1)]), "{offset}: held, waiting");
                assert_eq!(v.waiting_for, Some(Wait::Justified), "{offset}: for a justified checkpoint");
            }
        }
    }

    /// Plan test 11 on the driver: a chain record level with the chain, no
    /// attest file, and the head recording an attestation of the key this
    /// round: the attest record alone is closed through the round (case D),
    /// the chain record left as it is.
    #[test]
    fn an_attestation_the_chain_holds_and_the_record_lacks_closes_the_round_alone() {
        let start = clock().slot_start(3) + 17_000;
        let round = (start / DAY_MS) as u32;
        let shown = TdhAttestation { day: round - 1, round, agree_root: [5; 32], source_class: 1 };
        let ev = Evidence { vote_target: Some(0), attests: vec![shown], ..Evidence::default() };
        let mut f = floored(record(), Ok(ev), 0, start, true);
        *f.follow.lock().unwrap() = Follow::Following;
        f.core.pass();
        f.core.pass();
        // The floor, then in the same pass the vote of slot 3: the chain
        // record was left as it is.
        assert_eq!(*f.did.lock().unwrap(), vec![format!("floor None Some({round})"), "vote 3".to_string()]);
        let v = f.view.lock().unwrap().clone();
        assert_eq!(v.floored[0].decided.chain, None);
        assert_eq!(v.floored[0].decided.attest, Some(AttestWhy::Older { day: round - 1, round }));
    }

    // Keys that join or leave the duties while the node runs
    // (chain_node::keyring::Reconcile): the ring's keys read each slot, the
    // planner, the start floor and the voter.

    use chain_node::driver::duties::Duty;
    use chain_node::driver::start_floor::{Idle, IdleWhy};
    use chain_node::keyring::{DutyKeys, KeyRingError, Reconcile, RetiredKeys, RingRead, KEY_IDLE_MS};
    use std::collections::BTreeMap;

    /// A key whose floor holds as the chain signer's does: after a floor at
    /// epoch E it refuses a vote with its target at or below E. Its floors,
    /// votes and blocks go into the run's log, after its id's first byte;
    /// its first `fail` floor writes fail. Its records are `records` (none
    /// by default).
    struct Fresh {
        id: B32,
        floor: Mutex<Option<u64>>,
        fail: AtomicU32,
        records: Records,
        log: Did,
    }

    impl KeySigner for Fresh {
        fn key_id(&self) -> B32 {
            self.id
        }
        fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
            Err(SignRefused("not a proposer".into()))
        }
        fn sign_proposal(&self, slot: u64, _: &B32) -> Result<Signature, SignRefused> {
            self.log.lock().unwrap().push(format!("{} propose {slot}", self.id[0]));
            Ok([self.id[0]; 96])
        }
        fn sign_vote(&self, v: &chain_node::sm::forkchoice::ChainVote) -> Result<Signature, SignRefused> {
            if self.floor.lock().unwrap().is_some_and(|e| v.target.epoch <= e) {
                return Err(SignRefused("at or below the floor".into()));
            }
            self.log.lock().unwrap().push(format!("{} vote {}", self.id[0], v.slot));
            Ok([self.id[0]; 96])
        }
        fn records(&self) -> Records {
            self.records.clone()
        }
        fn start_floor(&self, chain: Option<ChainFloor>, _: Option<u32>) -> Result<(), SignRefused> {
            if self.fail.load(Ordering::SeqCst) > 0 {
                self.fail.fetch_sub(1, Ordering::SeqCst);
                return Err(SignRefused("the disk is full".into()));
            }
            let epoch = chain.map(|c| c.epoch);
            *self.floor.lock().unwrap() = epoch;
            self.log.lock().unwrap().push(format!("{} floor {}", self.id[0], epoch.unwrap_or(u64::MAX)));
            Ok(())
        }
    }

    /// The own keys of each draw, by their ids' first byte, with its epoch.
    type Draws = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

    /// Each own key a seat in its epoch's slot 3, all in one committee, or
    /// with `spread` key i of the own keys (from 0) alone in its epoch's slot
    /// 1 + 2 x i; each draw kept.
    struct Seats(Draws, bool);

    impl chain_node::driver::planner::Draw<Stub> for Seats {
        fn key(
            &self,
            _: &Cx<'_, Stub>,
            _: &B32,
            _: u64,
        ) -> chain_node::driver::draw::Drawn<chain_node::driver::planner::Key> {
            Ok(chain_node::driver::planner::Key {
                seed: named("seed"),
                roster_root: named("roster"),
                source: ChainCheckpoint { epoch: 0, root: named("the state's justified") },
            })
        }

        fn plan(&self, cx: &Cx<'_, Stub>, _: &B32, epoch: u64, own: &[B32]) -> chain_node::driver::draw::Drawn<Plan> {
            self.0.lock().unwrap().push((epoch, own.iter().map(|k| k[0]).collect()));
            let first = cx.choice.clock().first_slot(epoch);
            let size = own.len() as u32;
            let own_seats = own
                .iter()
                .enumerate()
                .map(|(i, k)| match self.1 {
                    false => Seat { slot: first + 3, committee: 0, position: i as u32, size, key_id: *k },
                    true => Seat { slot: first + 1 + 2 * i as u64, committee: 0, position: 0, size: 1, key_id: *k },
                })
                .collect();
            Ok(Plan { own_seats, ..Plan::default() })
        }
    }

    /// The voter, its counts copied out after each run.
    struct CountedVoter(Voter, Arc<Mutex<chain_node::driver::voter::VoterCounts>>);

    impl Duty<Stub> for CountedVoter {
        fn due(&self, now_ms: u64) -> bool {
            Duty::<Stub>::due(&self.0, now_ms)
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>, shared: &mut Shared) {
            self.0.run(cx, shared);
            *self.1.lock().unwrap() = self.0.counts;
        }
    }

    /// Each epoch's plan after the pass's duties, as its own seats' keys
    /// (their ids' first byte), and the own keys.
    type PlanKeys = Arc<Mutex<(BTreeMap<u64, Vec<u8>>, Vec<u8>)>>;

    /// A duty that, once a slot, asks each own key for a block of the slot,
    /// as the proposer would: what signs goes into the keys' log.
    struct TriesBlocks(Option<u64>);

    impl Duty<Stub> for TriesBlocks {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>, shared: &mut Shared) {
            if self.0 == Some(cx.now.slot) {
                return;
            }
            self.0 = Some(cx.now.slot);
            for k in shared.signer.key_ids() {
                if let Some(s) = shared.signer.key(k) {
                    let _ = s.sign_proposal(cx.now.slot, &[0; 32]);
                }
            }
        }
    }

    /// A duty last in the pass that keeps [`PlanKeys`].
    struct SeesPlans(PlanKeys);

    impl Duty<Stub> for SeesPlans {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, _: &mut Cx<'_, Stub>, shared: &mut Shared) {
            let plans = shared.plans.iter().map(|(e, p)| (*e, p.own_seats.iter().map(|s| s.key_id[0]).collect()));
            *self.0.lock().unwrap() = (plans.collect(), shared.signer.key_ids().map(|k| k[0]).collect());
        }
    }

    struct Ringed {
        core: Core<Stub>,
        time: Arc<SetTime>,
        clock: chain_node::driver::ScheduleClock,
        /// The ring's keys, by their ids' first byte.
        ring: Arc<Mutex<Vec<u8>>>,
        /// The ring's errors.
        errors: Arc<Mutex<Vec<KeyRingError>>>,
        /// The keys the holder retired, by their ids' first byte: out of
        /// the ring's keys, and named retired.
        retired: Arc<Mutex<Vec<u8>>>,
        /// Whether the ring knows which keys are retired (true by default).
        retired_known: Arc<Mutex<bool>>,
        /// Whether sync says a trusted peer's status was heard.
        heard: Arc<Mutex<bool>>,
        log: Did,
        draws: Draws,
        view: Arc<Mutex<FloorView>>,
        /// The times of the chain's reads ([`Scripted`]).
        calls: Arc<Mutex<Vec<u64>>>,
        counts: Arc<Mutex<chain_node::driver::voter::VoterCounts>>,
        plans: PlanKeys,
    }

    impl Ringed {
        /// What key `i` did, in order.
        fn did(&self, i: u8) -> Vec<String> {
            let me = format!("{i} ");
            self.log.lock().unwrap().iter().filter(|l| l.starts_with(&me)).cloned().collect()
        }

        /// The draws since the last call.
        fn drawn(&self) -> Vec<(u64, Vec<u8>)> {
            std::mem::take(&mut *self.draws.lock().unwrap())
        }

        fn at(&mut self, ms: u64) {
            self.time.set(ms);
            self.core.pass();
        }

        /// The first two passes: in the first sync says the node follows,
        /// in the second the keys present at start are floored.
        fn start(&mut self) {
            self.core.pass();
            self.core.pass();
        }

        /// The voter's counts after the last pass.
        fn counts(&self) -> chain_node::driver::voter::VoterCounts {
            *self.counts.lock().unwrap()
        }
    }

    /// What a [`ringed_with`] node differs by.
    #[derive(Default)]
    struct Setup {
        /// Key i's first n floor writes fail, for each (i, n).
        fails: Vec<(u8, u32)>,
        /// Key i's records, for each (i, records); the others have none.
        records: Vec<(u8, Records)>,
        /// The chain's reads in turn, the last one again ([`Scripted`]);
        /// by default, one that fails.
        answers: Vec<Result<Evidence, String>>,
        /// The clock and the stub, [`clock`] and an empty stub by default.
        clock: Option<chain_node::driver::ScheduleClock>,
        stub: Option<Stub>,
        /// [`Seats`]'s `spread`.
        spread: bool,
        /// A duty that asks each own key for a block once a slot
        /// ([`TriesBlocks`]).
        blocks: bool,
    }

    /// A chain record of key `i` that voted target `target`.
    fn record_of(i: u8, target: u64) -> Records {
        let vote = Some(VoteRecord { source: 0, target, digest: Some([9; 32]) });
        let rec = ChainRecord { key_id: k(i), network_id: crate::driver_common::NID, proposal: None, vote };
        Records { chain: Ok(Some(rec)), attest: Ok(None) }
    }

    /// The node at `at`, following on a trusted clock with a peer heard,
    /// its signer holding the keys of `start` and its ring the same; the
    /// key ring's step when `ring_step`, naming the keys that aren't
    /// signing in the start floor's view; the planner with [`Seats`], the
    /// start floor with a 120 s margin and the voter. Key `i`'s first `n`
    /// floor writes fail for each `(i, n)` of `fails`.
    fn ringed(start: &[u8], fails: &[(u8, u32)], at: u64, ring_step: bool) -> Ringed {
        ringed_with(start, at, ring_step, Setup { fails: fails.to_vec(), ..Setup::default() })
    }

    /// [`ringed`] with what `setup` sets; the voter's counts and each
    /// pass's plans kept.
    fn ringed_with(start: &[u8], at: u64, ring_step: bool, setup: Setup) -> Ringed {
        let log = Did::default();
        let fails: BTreeMap<u8, u32> = setup.fails.iter().copied().collect();
        let records: BTreeMap<u8, Records> = setup.records.into_iter().collect();
        let make = {
            let log = log.clone();
            move |i: u8| -> Box<dyn KeySigner> {
                Box::new(Fresh {
                    id: k(i),
                    floor: Mutex::new(None),
                    fail: AtomicU32::new(fails.get(&i).copied().unwrap_or(0)),
                    records: records.get(&i).cloned().unwrap_or_else(no_records),
                    log: log.clone(),
                })
            }
        };
        let ring = Arc::new(Mutex::new(start.to_vec()));
        let errors: Arc<Mutex<Vec<KeyRingError>>> = Arc::default();
        let retired: Arc<Mutex<Vec<u8>>> = Arc::default();
        let retired_known = Arc::new(Mutex::new(true));
        let signer = Signer::new(start.iter().map(|i| make(*i)));
        let mut d = Duties::new(Shared { signer, ..Shared::default() });
        let draws = Draws::default();
        let seats = Seats(draws.clone(), setup.spread);
        d.planner = Some(Box::new(chain_node::driver::planner::Planner::new(Box::new(seats))));
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let counts = Arc::default();
        let voter = Voter::new(Box::new(Xor), Box::new(Pieces(pieces)));
        d.voter = Some(Box::new(CountedVoter(voter, Arc::clone(&counts))));
        let plans = PlanKeys::default();
        d.attester = Some(Box::new(SeesPlans(plans.clone())));
        if setup.blocks {
            d.joiner = Some(Box::new(TriesBlocks(None)));
        }
        let view = Arc::new(Mutex::new(FloorView::default()));
        let answers = if setup.answers.is_empty() { vec![Err("never read".into())] } else { setup.answers };
        let calls: Arc<Mutex<Vec<u64>>> = Arc::default();
        let witness = Scripted { answers, calls: calls.clone() };
        d.with_start_floor(Box::new(StartFloor::new(Box::new(witness), 120_000, view.clone())));
        if ring_step {
            let keys: DutyKeys = {
                let (ring, errors, retired, known) =
                    (ring.clone(), errors.clone(), retired.clone(), retired_known.clone());
                Box::new(move || {
                    let out = retired.lock().unwrap().clone();
                    let held = ring.lock().unwrap().iter().filter(|i| !out.contains(i)).map(|i| make(*i)).collect();
                    let retired = out.iter().map(|i| k(*i)).collect();
                    let retired_known = *known.lock().unwrap();
                    RingRead { keys: held, errors: errors.lock().unwrap().clone(), retired, retired_known }
                })
            };
            let each_pass: RetiredKeys = {
                let (retired, known) = (retired.clone(), retired_known.clone());
                Box::new(move || {
                    let out = retired.lock().unwrap().iter().map(|i| k(*i)).collect();
                    (*known.lock().unwrap()).then_some(out)
                })
            };
            d.with_key_ring(Box::new(Reconcile::new(keys).with_retired(each_pass).with_view(view.clone())));
        }
        // Following, with a trusted peer's status heard until a test says
        // otherwise.
        let heard = Arc::new(Mutex::new(true));
        let sync = Heard(Arc::new(Mutex::new(Follow::Following)), heard.clone());
        let ports = Ports { duties: Some(Box::new(d)), sync: Some(Box::new(sync)), ..Ports::default() };
        let time = SetTime::at(at, true);
        let clock = setup.clock.unwrap_or_else(clock);
        let stub = setup.stub.unwrap_or_else(|| Stub::new(Logged::new()));
        let core = Core::new(stub, anchor(), Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        core.inboxes().floor_loaded();
        Ringed {
            core,
            time,
            clock,
            ring,
            errors,
            retired,
            retired_known,
            heard,
            log,
            draws,
            view,
            calls,
            counts,
            plans,
        }
    }

    /// The deadline of slot `slot`: with no block, the voter votes the head
    /// then.
    fn deadline(slot: u64) -> u64 {
        clock().slot_start(slot) + 17_000
    }

    /// A key added to the ring while the node runs, in slot 9 (epoch 1):
    /// at the next slot's pass it joins the duties held, the planner draws
    /// epochs 1 and 2 again with it, and its start floor is written, at the
    /// clock plus the margin (slot 14, epoch 1), before anything signs
    /// with it. Its seat in epoch 1, the epoch its floor covers, signs
    /// nothing; its seat in epoch 2 votes, with no restart. The key present
    /// from the start votes as before. Must fail: no key ring step (the key
    /// never signs: today's behaviour), or the key joining unheld (no
    /// floor, and its epoch 1 seat voted).
    #[test]
    fn a_key_added_while_running_is_floored_before_it_signs_and_votes_its_next_seat() {
        let mut r = ringed(&[1], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        assert_eq!(r.did(1), ["1 floor 0"], "the key present at start, floored at start");
        assert_eq!(r.drawn(), [(0, vec![1]), (1, vec![1])]);
        r.at(deadline(3));
        r.at(clock().slot_start(9) + 1_000);
        assert_eq!(r.drawn(), [(2, vec![1])], "epoch 2 drawn as epoch 1 begins");
        r.ring.lock().unwrap().push(2);
        // Still slot 9: the ring is read once a slot.
        r.core.pass();
        assert!(r.did(2).is_empty() && r.drawn().is_empty());
        r.at(clock().slot_start(10) + 1_000);
        assert_eq!(r.drawn(), [(1, vec![1, 2]), (2, vec![1, 2])], "both epochs drawn again with the new key");
        assert_eq!(r.did(2), ["2 floor 1"], "floored in epoch 1 before anything signs");
        let v = r.view.lock().unwrap().clone();
        assert!(v.held.is_empty(), "{v:?}");
        let floors: Vec<(B32, u64, u64)> = v.floored.iter().map(|f| (f.key, f.at.slot, f.at.epoch)).collect();
        assert_eq!(floors, [(k(1), 5, 0), (k(2), 14, 1)]);
        // Its seat in epoch 1, slot 11, is within the floor: only key 1
        // votes there.
        r.at(deadline(11));
        assert_eq!(r.did(1).last().map(String::as_str), Some("1 vote 11"));
        assert_eq!(r.did(2), ["2 floor 1"], "no vote at or below the floor");
        // Its seat in epoch 2 votes.
        r.at(deadline(19));
        assert_eq!(r.did(2), ["2 floor 1", "2 vote 19"]);
        assert_eq!(r.did(1).last().map(String::as_str), Some("1 vote 19"));
        r.core.pass();
        assert_eq!(r.did(2).len(), 2, "voted once");
    }

    /// A key added while running whose start floor can't be written stays
    /// held, signing nothing, as a key at start does, while the key present
    /// from the start votes on.
    #[test]
    fn a_key_added_while_running_whose_floor_cant_be_written_stays_held() {
        let mut r = ringed(&[1], &[(2, 1_000)], clock().slot_start(1) + 1_000, true);
        r.start();
        r.ring.lock().unwrap().push(2);
        r.at(clock().slot_start(9) + 1_000);
        r.at(clock().slot_start(10) + 1_000);
        for slot in [11, 19, 27] {
            r.at(deadline(slot));
        }
        assert!(r.did(2).is_empty(), "no floor written, nothing signed");
        assert_eq!(r.view.lock().unwrap().held, vec![k(2)]);
        assert_eq!(r.did(1), ["1 floor 0", "1 vote 11", "1 vote 19", "1 vote 27"], "key 1 votes on");
    }

    /// Keys present at start: the key ring's step changes nothing. The
    /// same run with and without it floors, draws and votes the same.
    #[test]
    fn the_key_ring_step_changes_nothing_for_keys_present_at_start() {
        let run = |step: bool| {
            let mut r = ringed(&[1, 2], &[], clock().slot_start(1) + 1_000, step);
            r.start();
            let mut draws = r.drawn();
            for ms in [deadline(3), clock().slot_start(9) + 1_000, deadline(11), deadline(19)] {
                r.at(ms);
                draws.extend(r.drawn());
            }
            let log = r.log.lock().unwrap().clone();
            let view = r.view.lock().unwrap().clone();
            (log, draws, view)
        };
        let (with, without) = (run(true), run(false));
        assert_eq!(with, without);
        assert_eq!(with.0, ["1 floor 0", "2 floor 0", "1 vote 11", "2 vote 11", "1 vote 19", "2 vote 19"]);
    }

    /// A key gone from the ring leaves the duties at the next slot: the
    /// plans of this epoch and the next are drawn again without it, and it
    /// signs nothing more. (The node's ring drops no key while it runs
    /// today; the step keeps the duties to the ring all the same.) Must
    /// fail: no key ring step, the key voting slot 11.
    #[test]
    fn a_key_gone_from_the_ring_leaves_the_duties() {
        let mut r = ringed(&[1, 2], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        r.at(clock().slot_start(9) + 1_000);
        r.drawn();
        r.ring.lock().unwrap().retain(|i| *i != 2);
        r.at(clock().slot_start(10) + 1_000);
        assert_eq!(r.drawn(), [(1, vec![1]), (2, vec![1])], "both epochs drawn again without it");
        r.at(deadline(11));
        r.at(deadline(19));
        assert_eq!(r.did(1), ["1 floor 0", "1 vote 11", "1 vote 19"]);
        assert_eq!(r.did(2), ["2 floor 0"], "it signs nothing once gone");
    }

    /// A key its holder retires while the node runs, within a slot, before
    /// its seat's deadline there: at the very next pass, in that slot, it
    /// leaves the duties before any duty of the pass signs; the plans are
    /// drawn again without it, the signer holds no signer for it, so no
    /// duty signs a vote, a block or a TDH attestation with it, and it votes
    /// nothing more, that slot's vote included; the other key votes on, with
    /// no restart. Must fail: the retired keys read only at the slot's
    /// read (the retired key votes slot 11), or no key ring step.
    #[test]
    fn a_key_retired_while_running_signs_nothing_from_the_next_pass() {
        let mut r = ringed(&[1, 2], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        r.at(clock().slot_start(11) + 1_000);
        r.drawn();
        r.retired.lock().unwrap().push(2);
        // The same slot, at its deadline: key 2 gone before the voter.
        r.at(deadline(11));
        assert_eq!(r.plans.lock().unwrap().1, [1], "out of the own keys: no signer for it");
        assert_eq!(r.drawn(), [(1, vec![1]), (2, vec![1])], "both epochs drawn again without it");
        assert_eq!(r.did(1).last().map(String::as_str), Some("1 vote 11"));
        assert_eq!(r.did(2), ["2 floor 0"], "no vote of slot 11, nor anything after");
        let before = r.counts();
        r.at(deadline(19));
        assert_eq!(r.did(1).last().map(String::as_str), Some("1 vote 19"));
        assert_eq!(r.did(2), ["2 floor 0"], "nothing signed once retired");
        assert_eq!(r.counts().refused, before.refused, "never asked to sign: no seat");
    }

    /// While the node can't tell which keys its holder retired (its saved
    /// settings unread, and signing not resumed since), the duties' signer
    /// is paused from the first pass on: the keys' start floors are written,
    /// but no vote and no block signs, every key giving a held key's
    /// stand-in. Once the node knows again, the keys sign again, a key
    /// retired meanwhile gone. Must fail: no pause, the keys voting slots 11
    /// and 19 and signing blocks while the retired keys are unknown.
    #[test]
    fn while_the_retired_keys_are_unknown_no_chain_key_signs() {
        let setup = Setup { blocks: true, ..Setup::default() };
        let mut r = ringed_with(&[1, 2], clock().slot_start(1) + 1_000, true, setup);
        *r.retired_known.lock().unwrap() = false;
        r.start();
        for slot in [11, 19] {
            r.at(deadline(slot));
        }
        assert_eq!(r.did(1), ["1 floor 0"], "floored, nothing signed");
        assert_eq!(r.did(2), ["2 floor 0"], "floored, nothing signed");
        assert_eq!(r.counts().refused, 4, "both keys' votes of slots 11 and 19, refused at the stand-in");
        assert!(r.view.lock().unwrap().idle.is_empty(), "not held by the start floor: SETTINGS speaks for it");
        // Known again, key 2 retired meanwhile.
        *r.retired_known.lock().unwrap() = true;
        r.retired.lock().unwrap().push(2);
        r.at(clock().slot_start(20) + 1_000);
        r.at(deadline(27));
        assert_eq!(r.did(1), ["1 floor 0", "1 propose 20", "1 vote 27", "1 propose 27"], "the voter, then the block");
        assert_eq!(r.did(2), ["2 floor 0"], "retired meanwhile: never signs");
    }

    /// A key the holder retired before the start never enters the duties:
    /// the ring holds no such key when the signer is made, and the key ring
    /// step's reads leave it out.
    #[test]
    fn a_key_retired_before_the_start_never_enters_the_duties() {
        let mut r = ringed(&[1], &[], clock().slot_start(1) + 1_000, true);
        // The keystore holds key 2 too; retired, the ring leaves it out.
        r.ring.lock().unwrap().push(2);
        r.retired.lock().unwrap().push(2);
        r.start();
        for slot in [11, 19] {
            r.at(deadline(slot));
        }
        assert_eq!(r.plans.lock().unwrap().1, [1]);
        assert!(r.did(2).is_empty(), "never floored, never signed");
        assert_eq!(r.did(1), ["1 floor 0", "1 vote 11", "1 vote 19"]);
    }

    /// A key that leaves the duties while its reads of the chain fail, and
    /// comes back: the start floor's step forgot its reads, back-offs and
    /// findings when it left, so it starts afresh, as at a start, with its
    /// READS (3) reads 15 s apart before it signs with its saved record.
    /// Must fail: the step keeping a gone key's failed reads, so the key
    /// back signs unchecked at its first read.
    #[test]
    fn a_key_removed_and_added_again_starts_its_floor_afresh() {
        let setup = Setup { records: vec![(2, record_of(2, 0))], ..Setup::default() };
        let mut r = ringed_with(&[1], clock().slot_start(1) + 1_000, true, setup);
        r.start();
        r.ring.lock().unwrap().push(2);
        let t1 = r.clock.slot_start(2) + 1_000;
        r.at(t1);
        r.at(t1 + READ_AGAIN_MS);
        assert_eq!(r.calls.lock().unwrap().len(), 2, "two failed reads");
        assert_eq!(r.view.lock().unwrap().held, vec![k(2)]);
        assert_eq!(r.plans.lock().unwrap().1, [1, 2], "an own key, held");
        // It leaves, then comes back.
        r.ring.lock().unwrap().retain(|i| *i != 2);
        r.at(r.clock.slot_start(3) + 1_000);
        assert!(r.view.lock().unwrap().held.is_empty(), "gone");
        assert_eq!(r.plans.lock().unwrap().1, [1]);
        r.ring.lock().unwrap().push(2);
        let t2 = r.clock.slot_start(4) + 1_000;
        r.at(t2);
        let v = r.view.lock().unwrap().clone();
        assert_eq!((v.held, v.unchecked.len()), (vec![k(2)], 0), "afresh: one failed read, held");
        assert_eq!(r.calls.lock().unwrap().len(), 3);
        r.at(t2 + READ_AGAIN_MS);
        assert!(r.view.lock().unwrap().unchecked.is_empty(), "two");
        r.at(t2 + 2 * READ_AGAIN_MS);
        let v = r.view.lock().unwrap().clone();
        assert!(v.held.is_empty(), "the third failed read: it signs with its saved record");
        assert_eq!(v.unchecked.iter().map(|u| u.key).collect::<Vec<_>>(), [k(2)]);
        assert_eq!(r.calls.lock().unwrap().len(), 5);
        assert_eq!(r.counts().refused, 0, "no seat came up meanwhile");
    }

    /// A key added in the pass at its seat's deadline: in that one pass it
    /// joins held, the plans are drawn again with its seat in the slot, its
    /// floor is written (the deadline plus the margin: slot 15, epoch 1)
    /// and only then is the slot's vote decided, once: the key present from
    /// the start votes it, the new key's signature is refused at its floor.
    /// It votes its next seat. Must fail: the key joining unheld (it votes
    /// slot 11 with no floor), or the floor step after the voter.
    #[test]
    fn a_key_added_in_the_pass_at_its_seats_deadline_is_floored_before_the_vote() {
        let mut r = ringed(&[1], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        r.at(clock().slot_start(9) + 1_000);
        r.drawn();
        r.ring.lock().unwrap().push(2);
        r.at(deadline(11));
        assert_eq!(r.drawn(), [(1, vec![1, 2]), (2, vec![1, 2])]);
        assert_eq!(r.did(2), ["2 floor 1"], "floored before the vote");
        assert_eq!(r.did(1).last().map(String::as_str), Some("1 vote 11"));
        let c = r.counts();
        assert_eq!((c.slots_voted, c.refused), (1, 1), "slot 11 decided once, the new key's signature refused");
        r.core.pass();
        assert_eq!(r.counts().slots_voted, 1, "not decided again");
        r.at(deadline(19));
        assert_eq!(r.did(2), ["2 floor 1", "2 vote 19"]);
    }

    /// A key added while running with a chain record the chain shows is
    /// older (its vote for target 1 counted, the record's last at 0): the
    /// start floor's step reads the chain for it, once, and floors it, as
    /// at a start; it votes its next seat past the floor.
    #[test]
    fn a_key_added_with_a_record_older_than_the_chain_is_floored() {
        let older = Evidence { vote_target: Some(1), ..Evidence::default() };
        let setup = Setup { records: vec![(2, record_of(2, 0))], answers: vec![Ok(older)], ..Setup::default() };
        let mut r = ringed_with(&[1], clock().slot_start(1) + 1_000, true, setup);
        r.start();
        r.ring.lock().unwrap().push(2);
        r.at(clock().slot_start(10) + 1_000);
        assert_eq!(r.calls.lock().unwrap().len(), 1, "one read of the chain, the new key's");
        assert_eq!(r.did(2), ["2 floor 1"]);
        let v = r.view.lock().unwrap().clone();
        let f = v.floored.iter().find(|f| f.key == k(2)).expect("floored");
        assert!(matches!(f.decided.chain, Some(ChainWhy::Older { .. })), "{f:?}");
        r.at(deadline(11));
        r.at(deadline(19));
        assert_eq!(r.did(2), ["2 floor 1", "2 vote 19"]);
    }

    /// A key added while running with a chain record the chain can't be
    /// read against: held while the read is tried READS (3) times,
    /// READ_AGAIN_MS (15 s) apart, then it signs with its saved record and
    /// the view names it for CHAIN_RECORD_UNCHECKED, as a key at start does.
    #[test]
    fn a_key_added_with_a_record_the_chain_cant_be_read_against_signs_unchecked() {
        let setup = Setup { records: vec![(2, record_of(2, 0))], ..Setup::default() };
        let mut r = ringed_with(&[1], clock().slot_start(1) + 1_000, true, setup);
        r.start();
        r.ring.lock().unwrap().push(2);
        let t = clock().slot_start(9) + 1_000;
        r.at(t);
        r.at(t + READ_AGAIN_MS);
        let v = r.view.lock().unwrap().clone();
        assert_eq!((v.held, v.unchecked.len()), (vec![k(2)], 0), "held while it tries");
        r.at(t + 2 * READ_AGAIN_MS);
        let v = r.view.lock().unwrap().clone();
        assert!(v.held.is_empty(), "{v:?}");
        assert_eq!(v.unchecked, [Unchecked { key: k(2), why: "never read".into(), attest_only: false }]);
        assert_eq!(r.calls.lock().unwrap().len(), 3);
        r.at(deadline(11));
        assert!(r.did(2).contains(&"2 vote 11".to_string()), "it signs with its saved record: {:?}", r.did(2));
    }

    /// Rule version 4's clock, its epoch J (the first whole one of rule
    /// version 4), and a stub whose blocks A, at J's first slot, and B,
    /// after it, justify (J, A). Past the launch window a key with no
    /// record waits for a justified checkpoint; with this one known its
    /// floor's source part reads.
    fn v4_justified() -> (chain_node::driver::ScheduleClock, u64, Stub) {
        let clock = backup_clock();
        let j = clock.epoch(clock.schedule().entries()[3].activation_slot) + 1;
        let (sa, sb) = (clock.first_slot(j), clock.first_slot(j) + 1);
        let cp = ChainCheckpoint { epoch: j, root: named("v4 a") };
        let mut stub = Stub::new(Logged::new());
        let a = NewBlock {
            root: named("v4 a"),
            slot: sa,
            parent: anchor(),
            arrival_ms: clock.slot_start(sa) + 1_000,
            ..NewBlock::default()
        };
        let b = NewBlock {
            root: named("v4 b"),
            slot: sb,
            parent: named("v4 a"),
            arrival_ms: clock.slot_start(sb) + 1_000,
            justified: cp,
            unrealized_justified: cp,
            ..NewBlock::default()
        };
        stub.extra.insert(0xA1, a);
        stub.extra.insert(0xA2, b);
        (clock, j, stub)
    }

    /// The node on [`v4_justified`]'s clock and stub at J's third slot, its
    /// key 1 floored in J, A and B taken in; seats spread, key 1's in each
    /// epoch's slot 1, key 2's in slot 3.
    fn v4_ringed() -> (Ringed, u64) {
        let (clock, j, stub) = v4_justified();
        let t0 = clock.slot_start(clock.first_slot(j) + 2) + 1_000;
        let setup = Setup { clock: Some(clock.clone()), stub: Some(stub), spread: true, ..Setup::default() };
        let mut r = ringed_with(&[1], t0, true, setup);
        for (tag, slot) in [(0xA1u8, clock.first_slot(j)), (0xA2, clock.first_slot(j) + 1)] {
            let copy = Received { bytes: vec![tag], received_ms: clock.slot_start(slot) + 1_000, ticket: None };
            r.core.inboxes().blocks.push(Peer::Net("p".into()), copy);
        }
        // In the first pass sync says the node follows and the blocks are
        // taken in; a key that found nothing justified yet reads again 5 s
        // on (WAIT_AGAIN_MS).
        for _ in 0..3 {
            r.core.pass();
        }
        r.at(t0 + 6_000);
        assert_eq!(r.core.choice().unwrap().head(), Some(named("v4 b")));
        assert_eq!(r.did(1), [format!("1 floor {j}")], "key 1 floored in J, its source part read");
        (r, j)
    }

    /// From rule version 4 the planner keeps the plans of the epochs whose
    /// votes a block may still include (voteInclusionEpochs - 1 before the
    /// current one, here one). A key added in epoch E: E's plan and the
    /// next's are drawn again with it, and the plan kept of E - 1, drawn
    /// with key 1 alone, stays as it was. Must fail: a redraw that drops
    /// or draws again the kept plans.
    #[test]
    fn under_rule_version_4_a_redraw_keeps_the_earlier_epochs_plans() {
        let (mut r, j) = v4_ringed();
        let (e, big_e) = (j + 1, j + 2);
        let first = |x: u64| r.clock.first_slot(x);
        let (fe, fbig) = (first(e), first(big_e));
        // No pass in e's slot 1: key 1's seat there ends unvoted, and the
        // first pass of E votes it late from e's kept plan.
        let te = r.clock.slot_start(fbig) + 1_000;
        r.at(te);
        assert!(r.did(1).contains(&format!("1 vote {}", fe + 1)), "{:?}", r.did(1));
        r.drawn();
        r.ring.lock().unwrap().push(2);
        r.at(r.clock.slot_start(fbig + 1) + 1_000);
        assert_eq!(r.drawn(), [(big_e, vec![1, 2]), (big_e + 1, vec![1, 2])], "E and E + 1 drawn again, e not");
        let (plans, own) = r.plans.lock().unwrap().clone();
        assert_eq!(own, [1, 2]);
        assert_eq!(
            plans,
            [(e, vec![1]), (big_e, vec![1, 2]), (big_e + 1, vec![1, 2])].into(),
            "e's plan kept as it was"
        );
    }

    /// From rule version 4 an own seat slot that ended unvoted is voted
    /// late (P61 8.3). A key added after its seat slot in the current epoch
    /// E: the redraw gives it that seat, already ended, and the voter takes
    /// it late in the same pass. The key's floor, written in that pass
    /// before the voter, refuses the signature; the slot is decided once and
    /// not again. The key votes from its first seat past its floor. Must
    /// fail: the key joining unheld (it signs the late vote), or a slot
    /// decided twice.
    #[test]
    fn under_rule_version_4_a_key_added_after_its_seat_is_refused_its_late_vote_by_its_floor() {
        let (mut r, j) = v4_ringed();
        let big_e = j + 2;
        let fbig = r.clock.first_slot(big_e);
        r.at(r.clock.slot_start(fbig) + 1_000);
        let before = r.counts();
        r.ring.lock().unwrap().push(2);
        let t = r.clock.slot_start(fbig + 5) + 1_000;
        r.at(t);
        let floor = r.clock.epoch(r.clock.slot_at(t + 120_000));
        assert_eq!(floor, big_e + 1, "the margin crosses into E + 1");
        assert_eq!(r.did(2), [format!("2 floor {floor}")], "floored, nothing signed");
        assert!(r.did(1).contains(&format!("1 vote {}", fbig + 1)), "key 1's own late vote: {:?}", r.did(1));
        let after = r.counts();
        assert_eq!(after.slots_voted - before.slots_voted, 2, "E's slots 1 and 3, decided late");
        assert_eq!(after.refused - before.refused, 1, "the new key's late signature, refused at its floor");
        r.core.pass();
        assert_eq!(r.counts(), after, "not decided again");
        let f2 = r.clock.first_slot(big_e + 2);
        r.at(r.clock.slot_start(f2 + 4) + 1_000);
        assert_eq!(r.did(2), [format!("2 floor {floor}"), format!("2 vote {}", f2 + 3)]);
    }

    impl Ringed {
        /// The keys the start floor's view names as not signing.
        fn idle(&self) -> Vec<Idle> {
            self.view.lock().unwrap().idle.clone()
        }
    }

    /// CHAIN_KEY_IDLE's view: a key added while running whose start floor
    /// can't be written is named once it has signed nothing for
    /// KEY_IDLE_MS (two minutes) with the gate open, counted from the pass
    /// it joined, with the write's error; not before. Once the write works
    /// and the key is released, the view no longer names it.
    #[test]
    fn a_key_whose_floor_cant_be_written_is_named_after_two_minutes() {
        assert_eq!(KEY_IDLE_MS, 120_000);
        let mut r = ringed(&[1], &[(2, 3)], clock().slot_start(1) + 1_000, true);
        r.start();
        r.ring.lock().unwrap().push(2);
        let t0 = clock().slot_start(9) + 1_000;
        r.at(t0);
        assert_eq!(r.view.lock().unwrap().unwritten, vec![(k(2), "the disk is full".to_string())]);
        for dt in [60_000, 119_000] {
            r.at(t0 + dt);
            assert!(r.idle().is_empty(), "not yet at {dt} ms");
        }
        r.at(t0 + 120_000);
        assert_eq!(r.idle(), [Idle { key: k(2), why: IdleWhy::Unwritten("the disk is full".into()) }]);
        // The fourth write, 10 s after the third, works: the key is
        // released, and the next pass names it no more.
        r.at(t0 + 129_000);
        assert_eq!(r.did(2), ["2 floor 2"], "floored in epoch 2, its clock past epoch 1");
        assert!(r.view.lock().unwrap().unwritten.is_empty());
        r.at(t0 + 130_000);
        assert!(r.idle().is_empty(), "signing: no longer named");
    }

    /// A key present at start whose floor can't be written is named the
    /// same way, and a key that signs is never named.
    #[test]
    fn a_key_present_at_start_whose_floor_cant_be_written_is_named_too() {
        let t0 = clock().slot_start(1) + 1_000;
        let mut r = ringed(&[1, 2], &[(1, u32::MAX)], t0, true);
        r.start();
        for dt in [60_000, 150_000] {
            r.at(t0 + dt);
        }
        assert_eq!(r.idle(), [Idle { key: k(1), why: IdleWhy::Unwritten("the disk is full".into()) }]);
        assert_eq!(r.did(2), ["2 floor 0"]);
    }

    /// The time counts only while the gate is open: ten minutes on an
    /// untrusted clock add nothing, and the count goes on from where it
    /// was once the clock is trusted again.
    #[test]
    fn a_key_isnt_counted_while_the_clock_isnt_trusted() {
        let mut r = ringed(&[1], &[(2, u32::MAX)], clock().slot_start(1) + 1_000, true);
        r.start();
        r.ring.lock().unwrap().push(2);
        let t0 = clock().slot_start(9) + 1_000;
        r.at(t0);
        r.at(t0 + 60_000);
        r.time.trust(false);
        for dt in [61_000, 300_000, 660_000] {
            r.at(t0 + dt);
        }
        assert!(r.idle().is_empty(), "60 s counted, none untrusted");
        r.time.trust(true);
        r.at(t0 + 670_000);
        r.at(t0 + 729_000);
        assert!(r.idle().is_empty(), "119 s counted");
        r.at(t0 + 730_000);
        assert_eq!(r.idle().len(), 1, "120 s counted");
    }

    /// A key waiting for its floor's source part (a chain with nothing
    /// justified, no peer heard) is left to CHAIN_KEY_WAITING: never named
    /// as not signing, however long it waits.
    #[test]
    fn a_key_waiting_for_its_floors_source_is_left_to_chain_key_waiting() {
        let mut r = ringed(&[1], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        // Sync says no peer was heard; the pass after it, the driver reads
        // it so.
        *r.heard.lock().unwrap() = false;
        r.core.pass();
        r.ring.lock().unwrap().push(2);
        // In epoch 2 the floor's source part is epoch 1, which nothing
        // justified, and no peer is heard: the key waits for one.
        let t0 = clock().slot_start(17) + 1_000;
        for dt in [0, 60_000, 300_000, 900_000] {
            r.at(t0 + dt);
        }
        let v = r.view.lock().unwrap().clone();
        assert_eq!((v.waiting, v.waiting_for), (vec![k(2)], Some(Wait::Peer)));
        assert!(v.idle.is_empty(), "{:?}", v.idle);
        assert!(r.did(2).is_empty());
    }

    /// A key the ring holds whose signer doesn't open is named after two
    /// minutes with the ring's error, and no longer once it opens and
    /// joins the duties.
    #[test]
    fn a_key_whose_signer_doesnt_open_is_named_after_two_minutes() {
        let mut r = ringed(&[1], &[], clock().slot_start(1) + 1_000, true);
        r.start();
        let why = "the signer folder can't be read".to_string();
        r.errors.lock().unwrap().push(KeyRingError { key_id: Some(k(3)), why: why.clone() });
        let t0 = clock().slot_start(9) + 1_000;
        r.at(t0);
        r.at(t0 + 100_000);
        assert!(r.idle().is_empty());
        r.at(t0 + 130_000);
        assert_eq!(r.idle(), [Idle { key: k(3), why: IdleWhy::Unopened(why) }]);
        // It opens: it joins held, is floored and released in that pass,
        // and the next pass names it no more.
        r.errors.lock().unwrap().clear();
        r.ring.lock().unwrap().push(3);
        r.at(clock().slot_start(15) + 1_000);
        assert_eq!(r.did(3), ["3 floor 2"]);
        r.at(clock().slot_start(15) + 2_000);
        assert!(r.idle().is_empty());
    }
}

mod planning {
    use std::collections::BTreeMap;

    use super::*;
    use chain_node::driver::duties::{Duties, Duty, KeySigner, Plan, Seat, Shared, SignRefused, Signature, Signer};
    use chain_node::driver::planner::{Draw, Planner, PlannerCounts};

    struct Key(B32);

    impl KeySigner for Key {
        fn key_id(&self) -> B32 {
            self.0
        }

        fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
            Err(SignRefused("unused".into()))
        }

        fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
            Err(SignRefused("unused".into()))
        }

        fn sign_vote(&self, _: &chain_node::sm::forkchoice::ChainVote) -> Result<Signature, SignRefused> {
            Err(SignRefused("unused".into()))
        }
    }

    /// A draw over fork choice's tree: epoch e's seed is the head chain's
    /// latest block in an epoch before e (the anchor for epoch 0), once
    /// the head's chain reaches epoch e - 1; each own key a seat in turn
    /// from the epoch's first slot.
    #[derive(Clone, Default)]
    struct ChainDraw {
        /// A head on whose chain no key can be read.
        blind: Option<B32>,
        /// Every read fails while set: slot processing waiting for a TDH
        /// day this node doesn't hold yet.
        fails: Arc<std::sync::atomic::AtomicBool>,
        /// Keys read, each a run of slot processing on the engine.
        key_reads: Arc<std::sync::atomic::AtomicU64>,
        /// Plans fail while set, keys still read: a roster list refused at
        /// load, which the key doesn't read and the plan does.
        plans_fail: Arc<std::sync::atomic::AtomicBool>,
    }

    fn latest_before(cx: &Cx<'_, Stub>, head: &B32, epoch: u64) -> Option<(B32, u64)> {
        let clock = cx.choice.clock();
        let parents: BTreeMap<B32, (u64, B32)> =
            cx.choice.fc().blocks().map(|(r, b)| (r, (b.slot, b.parent))).collect();
        let mut r = *head;
        loop {
            let (slot, parent) = *parents.get(&r)?;
            if epoch == 0 || clock.epoch(slot) < epoch {
                return Some((r, slot));
            }
            r = parent;
        }
    }

    impl Draw<Stub> for ChainDraw {
        fn key(
            &self,
            cx: &Cx<'_, Stub>,
            head: &B32,
            epoch: u64,
        ) -> chain_node::driver::draw::Drawn<chain_node::driver::planner::Key> {
            self.key_reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            if self.fails.load(std::sync::atomic::Ordering::SeqCst) || self.blind == Some(*head) {
                return Err("no key".into());
            }
            let clock = cx.choice.clock();
            let head_slot = cx.choice.fc().block(head).ok_or("no head")?.slot;
            if epoch > 0 && clock.epoch(head_slot) + 1 < epoch {
                return Err("too far ahead".into());
            }
            let (seed, _) = latest_before(cx, head, epoch).ok_or("no seed")?;
            Ok(chain_node::driver::planner::Key { seed, roster_root: named("roster"), ..Default::default() })
        }

        fn plan(&self, cx: &Cx<'_, Stub>, _: &B32, epoch: u64, own: &[B32]) -> chain_node::driver::draw::Drawn<Plan> {
            if self.plans_fail.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("plans fail".into());
            }
            let first = cx.choice.clock().first_slot(epoch);
            let own_seats = own
                .iter()
                .enumerate()
                .map(|(i, k)| Seat { slot: first + i as u64, committee: 0, position: i as u32, size: 8, key_id: *k })
                .collect();
            Ok(Plan { own_seats, ..Plan::default() })
        }
    }

    type Seen = Arc<Mutex<Vec<BTreeMap<u64, (B32, usize)>>>>;

    /// A duty that records the plans it sees, after the planner's.
    struct Sees(Seen);

    impl Duty<Stub> for Sees {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, _: &mut Cx<'_, Stub>, shared: &mut Shared) {
            let plans = shared.plans.iter().map(|(e, p)| (*e, (p.seed, p.own_seats.len()))).collect();
            self.0.lock().unwrap().push(plans);
        }
    }

    fn planner_core(at: u64) -> (Core<Stub>, Seen, Arc<SetTime>) {
        planner_with(at, ChainDraw::default())
    }

    /// The planner, its counts copied out after each run.
    struct Counted(Planner<Stub>, Arc<Mutex<PlannerCounts>>);

    impl Duty<Stub> for Counted {
        fn due(&self, now_ms: u64) -> bool {
            self.0.due(now_ms)
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>, shared: &mut Shared) {
            self.0.run(cx, shared);
            *self.1.lock().unwrap() = self.0.counts;
        }
    }

    fn planner_with(at: u64, draw: ChainDraw) -> (Core<Stub>, Seen, Arc<SetTime>) {
        let (c, seen, time, _) = planner_counted(at, draw);
        (c, seen, time)
    }

    fn planner_counted(at: u64, draw: ChainDraw) -> (Core<Stub>, Seen, Arc<SetTime>, Arc<Mutex<PlannerCounts>>) {
        let seen: Seen = Arc::default();
        let counts: Arc<Mutex<PlannerCounts>> = Arc::default();
        let keys: Vec<Box<dyn KeySigner>> = vec![Box::new(Key([1; 32])), Box::new(Key([2; 32]))];
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(Counted(Planner::new(Box::new(draw)), counts.clone())));
        d.voter = Some(Box::new(Sees(seen.clone())));
        let time = SetTime::at(at, true);
        let c = core(
            Stub::new(Logged::new()),
            Open::default(),
            time.clone(),
            Ports { duties: Some(Box::new(d)), ..Ports::default() },
        );
        c.inboxes().floor_loaded();
        (c, seen, time, counts)
    }

    fn last(seen: &Seen) -> BTreeMap<u64, (B32, usize)> {
        seen.lock().unwrap().last().cloned().unwrap_or_default()
    }

    #[test]
    fn the_plan_holds_the_own_keys_seats_this_epoch_and_the_next() {
        let (mut c, seen, _) = planner_core(now());
        c.pass();
        // At epoch 0 with the anchor the head: epoch 0 and, its seed fixed
        // by epoch 0's block, epoch 1; each own key a seat.
        assert_eq!(last(&seen), [(0, (anchor(), 2)), (1, (anchor(), 2))].into());
    }

    #[test]
    fn crossing_an_epoch_draws_the_next_and_lets_old_plans_go() {
        let e1 = clock().first_slot(1);
        let a = (e1 + 1) as u8;
        let (mut c, seen, time) = planner_core(now());
        c.pass();
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [0, 1]);
        // In epoch 1, epoch 0's plan goes, and epoch 2 waits for a block of
        // epoch 1 on the head's chain, which fixes its seed.
        time.set(clock().slot_start(u64::from(a)) + 1);
        c.pass();
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [1], "epoch 0 is over");
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        c.pass();
        c.pass();
        let plans = last(&seen);
        assert_eq!(plans.keys().copied().collect::<Vec<_>>(), [1, 2]);
        assert_eq!(plans[&2].0, block(a).root);
        // In epoch 2, epoch 1's plan goes, and epoch 3 waits for a block of
        // epoch 2.
        time.set(clock().slot_start(clock().first_slot(2)) + 1);
        c.pass();
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [2], "epoch 1 is over");
    }

    #[test]
    fn a_reorg_across_the_boundary_draws_the_next_epoch_again() {
        let e1 = clock().first_slot(1);
        let (a, b) = ((e1 + 1) as u8, (e1 + 2) as u8);
        let (mut c, seen, time) = planner_core(clock().slot_start(u64::from(a)) + 1);
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        c.pass();
        c.pass();
        assert_eq!(last(&seen)[&2].0, block(a).root);
        // Another branch from the anchor, its block in its own slot and so
        // boosted, takes the head: epoch 2's seed is that branch's now.
        time.set(clock().slot_start(u64::from(b)) + 1);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(b));
        c.pass();
        c.pass();
        let plans = last(&seen);
        assert_eq!(plans[&2].0, block(b).root, "drawn again on the new branch");
        assert_eq!(plans[&1].0, anchor(), "epoch 1's seed is the same on both branches");
    }

    #[test]
    fn a_head_moved_to_a_branch_with_no_key_drops_the_plan() {
        let e1 = clock().first_slot(1);
        let (a, b) = ((e1 + 1) as u8, (e1 + 2) as u8);
        let draw = ChainDraw { blind: Some(block(b).root), ..ChainDraw::default() };
        let (mut c, seen, time) = planner_with(clock().slot_start(u64::from(a)) + 1, draw);
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        c.pass();
        c.pass();
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [1, 2]);
        // The other branch takes the head, and no key reads on it: the
        // plans drawn on the first branch go.
        time.set(clock().slot_start(u64::from(b)) + 1);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(b));
        c.pass();
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(block(b).root));
        assert!(last(&seen).is_empty(), "{:?}", last(&seen).keys().collect::<Vec<_>>());
    }

    #[test]
    fn a_failed_read_is_tried_again_at_the_next_slot_with_no_head_move() {
        let draw = ChainDraw::default();
        draw.fails.store(true, std::sync::atomic::Ordering::SeqCst);
        let fails = draw.fails.clone();
        let (mut c, seen, time) = planner_with(now(), draw);
        c.pass();
        assert!(last(&seen).is_empty());
        // The lists come back; within the slot nothing is read again.
        fails.store(false, std::sync::atomic::Ordering::SeqCst);
        c.pass();
        assert!(last(&seen).is_empty());
        // The next slot, the head where it was: the plans are there.
        time.set(clock().slot_start(4) + 1);
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(anchor()));
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [0, 1]);
    }

    #[test]
    fn a_key_that_still_matches_is_read_once_a_head_move() {
        let e1 = clock().first_slot(1);
        let a = (e1 + 1) as u8;
        let draw = ChainDraw::default();
        let reads = draw.key_reads.clone();
        let (mut c, seen, _) = planner_with(clock().slot_start(u64::from(a)) + 1, draw);
        c.pass();
        // Epoch 1 drawn on the anchor, epoch 2 with no key yet: two reads.
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 2);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        for _ in 0..6 {
            c.pass();
        }
        // The head moved to block a once: epoch 1's key, the same there,
        // and epoch 2's, drawn now, each read once, and no more after.
        assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 4);
        assert_eq!(c.choice().unwrap().head(), Some(block(a).root));
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [1, 2]);
    }

    #[test]
    fn a_plan_that_failed_after_its_key_read_is_tried_again_at_the_next_slot() {
        let draw = ChainDraw::default();
        draw.plans_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        let plans_fail = draw.plans_fail.clone();
        let (mut c, seen, time, counts) = planner_counted(now(), draw);
        c.pass();
        assert!(last(&seen).is_empty());
        assert_eq!(counts.lock().unwrap().failed, 2, "both epochs' plans, counted");
        // The list comes back; within the slot nothing is read again.
        plans_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        c.pass();
        assert!(last(&seen).is_empty());
        // The next slot, the head where it was: the plans are there.
        time.set(clock().slot_start(4) + 1);
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(anchor()));
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [0, 1]);
        let n = *counts.lock().unwrap();
        assert_eq!((n.drawn, n.failed), (2, 2));
    }

    #[test]
    fn a_redraw_whose_plan_fails_lets_the_old_plan_go() {
        let e1 = clock().first_slot(1);
        let (a, b) = ((e1 + 1) as u8, (e1 + 2) as u8);
        let draw = ChainDraw::default();
        let plans_fail = draw.plans_fail.clone();
        let (mut c, seen, time) = planner_with(clock().slot_start(u64::from(a)) + 1, draw);
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        c.pass();
        c.pass();
        assert_eq!(last(&seen)[&2].0, block(a).root);
        // The head moves to a branch whose epoch 2 key differs, and its plan
        // fails: epoch 2's plan from the first branch goes, epoch 1's, the
        // same key on both, stays.
        plans_fail.store(true, std::sync::atomic::Ordering::SeqCst);
        time.set(clock().slot_start(u64::from(b)) + 1);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(b));
        c.pass();
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(block(b).root));
        assert_eq!(last(&seen).keys().copied().collect::<Vec<_>>(), [1]);
        // Once plans read again, the next slot draws it on the new branch.
        plans_fail.store(false, std::sync::atomic::Ordering::SeqCst);
        time.set(clock().slot_start(u64::from(b) + 1) + 1);
        c.pass();
        assert_eq!(last(&seen)[&2].0, block(b).root);
    }

    /// The own keys change (a key added while the node runs,
    /// chain_node::keyring::Reconcile) while the draw's reads fail, the head
    /// where the plans held were drawn: the plans held stay, for the keys
    /// they have, rather than leave every key without seats, and the draw
    /// with the new keys stays owed, made at the first slot whose reads
    /// work, the key's or the plan's. Must fail: a failed owed read that
    /// lets the plan held go, or an owed draw forgotten after a failure.
    #[test]
    fn a_failed_read_after_the_own_keys_change_keeps_the_plans_held() {
        use chain_node::keyring::{DutyKeys, Reconcile, RingRead};
        use std::sync::atomic::Ordering::SeqCst;
        let draw = ChainDraw::default();
        let (fails, plans_fail) = (draw.fails.clone(), draw.plans_fail.clone());
        let ring = Arc::new(Mutex::new(vec![1u8, 2]));
        let seen: Seen = Arc::default();
        let counts: Arc<Mutex<PlannerCounts>> = Arc::default();
        let keys: Vec<Box<dyn KeySigner>> = vec![Box::new(Key([1; 32])), Box::new(Key([2; 32]))];
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        let from_ring: DutyKeys = {
            let ring = ring.clone();
            Box::new(move || {
                let keys = ring.lock().unwrap().iter().map(|i| Box::new(Key([*i; 32])) as Box<dyn KeySigner>).collect();
                RingRead { keys, errors: vec![], retired: vec![], retired_known: true }
            })
        };
        d.with_key_ring(Box::new(Reconcile::new(from_ring)));
        d.planner = Some(Box::new(Counted(Planner::new(Box::new(draw)), counts.clone())));
        d.voter = Some(Box::new(Sees(seen.clone())));
        let time = SetTime::at(now(), true);
        let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
        let mut c = core(Stub::new(Logged::new()), Open::default(), time.clone(), ports);
        c.inboxes().floor_loaded();
        c.pass();
        assert_eq!(last(&seen), [(0, (anchor(), 2)), (1, (anchor(), 2))].into());
        // A key joins while the key reads fail: the plans held stay.
        fails.store(true, SeqCst);
        ring.lock().unwrap().push(3);
        time.set(clock().slot_start(4) + 1);
        c.pass();
        assert_eq!(last(&seen), [(0, (anchor(), 2)), (1, (anchor(), 2))].into(), "kept, two seats each");
        assert_eq!(counts.lock().unwrap().failed, 2);
        // The key reads work and the plans don't: still kept, still owed.
        fails.store(false, SeqCst);
        plans_fail.store(true, SeqCst);
        time.set(clock().slot_start(5) + 1);
        c.pass();
        assert_eq!(last(&seen), [(0, (anchor(), 2)), (1, (anchor(), 2))].into(), "kept again");
        assert_eq!(counts.lock().unwrap().failed, 4);
        // Within the slot nothing is read again; at the next, both work and
        // the owed draws are made, the new key's seats in them.
        plans_fail.store(false, SeqCst);
        c.pass();
        assert_eq!(counts.lock().unwrap().failed, 4, "not read again within the slot");
        time.set(clock().slot_start(6) + 1);
        c.pass();
        assert_eq!(last(&seen), [(0, (anchor(), 3)), (1, (anchor(), 3))].into());
        let n = *counts.lock().unwrap();
        assert_eq!((n.drawn, n.redrawn, n.failed), (4, 2, 4));
        // Owed no more: the next slot reads nothing.
        time.set(clock().slot_start(7) + 1);
        c.pass();
        assert_eq!(counts.lock().unwrap().drawn, 4);
    }

    /// An owed draw (a key joined) whose plan reads fail on a head that
    /// moved since the plans held were drawn: a plan held whose key the new
    /// head gives too (the same seed and roster) is that head's plan still,
    /// and stays for the keys it has, the draw still owed; one whose key the
    /// new head changes goes, as before. Must fail: the plan held let go on
    /// the moved head though its key is the same.
    #[test]
    fn an_owed_draw_on_a_moved_head_keeps_a_plan_whose_key_holds() {
        use chain_node::keyring::{DutyKeys, Reconcile, RingRead};
        use std::sync::atomic::Ordering::SeqCst;
        let e1 = clock().first_slot(1);
        let (a, b) = ((e1 + 1) as u8, (e1 + 2) as u8);
        let draw = ChainDraw::default();
        let plans_fail = draw.plans_fail.clone();
        let ring = Arc::new(Mutex::new(vec![1u8, 2]));
        let seen: Seen = Arc::default();
        let keys: Vec<Box<dyn KeySigner>> = vec![Box::new(Key([1; 32])), Box::new(Key([2; 32]))];
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        let from_ring: DutyKeys = {
            let ring = ring.clone();
            Box::new(move || {
                let keys = ring.lock().unwrap().iter().map(|i| Box::new(Key([*i; 32])) as Box<dyn KeySigner>).collect();
                RingRead { keys, errors: vec![], retired: vec![], retired_known: true }
            })
        };
        d.with_key_ring(Box::new(Reconcile::new(from_ring)));
        d.planner = Some(Box::new(Planner::new(Box::new(draw))));
        d.voter = Some(Box::new(Sees(seen.clone())));
        let time = SetTime::at(clock().slot_start(u64::from(a)) + 1, true);
        let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
        let mut c = core(Stub::new(Logged::new()), Open::default(), time.clone(), ports);
        c.inboxes().floor_loaded();
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(a));
        c.pass();
        c.pass();
        assert_eq!(last(&seen), [(1, (anchor(), 2)), (2, (block(a).root, 2))].into());
        // A key joins, the head moves to b, and the plan reads fail.
        plans_fail.store(true, SeqCst);
        ring.lock().unwrap().push(3);
        time.set(clock().slot_start(u64::from(b)) + 1);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(b));
        c.pass();
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(block(b).root));
        // Epoch 1's key is the anchor's on both branches: its plan stays,
        // two seats; epoch 2's key changed with the head: it goes.
        assert_eq!(last(&seen), [(1, (anchor(), 2))].into());
        // The reads work: the owed draws are made on b, the third key in.
        plans_fail.store(false, SeqCst);
        time.set(clock().slot_start(u64::from(b) + 1) + 1);
        c.pass();
        assert_eq!(last(&seen), [(1, (anchor(), 3)), (2, (block(b).root, 3))].into());
    }
}

mod requests {
    use super::*;
    use chain_node::driver::inbox::{SyncAnswer, SyncResult};
    use chain_node::sm::forkchoice::Release;

    /// A release at `slot`, its epoch one whose first slot is at or after
    /// it, as a checkpoint's is.
    fn release(slot: u64) -> Release {
        Release { epoch: slot.min(1_000), root: anchor(), slot, chain: Default::default() }
    }

    /// Sync as a stub that gives one release a call, then lists.
    struct Gives {
        releases: Vec<Release>,
        lists: Vec<(u32, B32, chain_exec::tdh::Lists)>,
    }

    impl SyncPort<Stub> for Gives {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Stub>, _: Vec<(Peer, SyncAnswer)>) {
            if !self.releases.is_empty() {
                cx.release(self.releases.remove(0));
            }
            for (day, key, lists) in std::mem::take(&mut self.lists) {
                cx.store_lists(day, key, lists);
            }
        }
    }

    #[test]
    fn only_sync_releases_and_never_past_the_clock_or_twice() {
        let gives = Gives { releases: vec![release(u64::MAX), release(1), release(2)], lists: Vec::new() };
        let stub = Stub::new(Logged::new());
        let trusted = stub.trusted.clone();
        let ports = Ports { sync: Some(Box::new(gives)), ..Ports::default() };
        let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
        // An API command can't release: refused, and nothing trusted.
        c.inboxes().api.push(Peer::Own, Box::new(|cx: &mut Cx<'_, Stub>| cx.release(release(0))));
        let p = c.pass();
        assert_eq!(p.snapshot.counts.refused_requests, 2, "the command's, and sync's past the clock");
        assert!(trusted.lock().unwrap().is_empty());
        // Sync's at slot 1: fork choice takes it, and the engine trusts it.
        c.pass();
        assert_eq!(*trusted.lock().unwrap(), [1]);
        // A second: fork choice refuses it, and the engine trusts nothing
        // more.
        let p = c.pass();
        assert_eq!(*trusted.lock().unwrap(), [1]);
        assert_eq!(p.snapshot.counts.refused_requests, 3);
    }

    /// The lines at warn `f` logs on this thread. One subscriber for the
    /// whole test binary, set once, keeps them for a thread that asks: a
    /// subscriber scoped to one thread can miss a callsite another test's
    /// thread met first with none, whose interest is then cached as never.
    fn warned(f: impl FnOnce()) -> Vec<String> {
        use std::cell::RefCell;
        use tracing::field::{Field, Visit};
        use tracing::span::{Attributes, Id, Record};
        use tracing::{Event, Level, Metadata};

        thread_local! {
            static CAUGHT: RefCell<Option<Vec<String>>> = const { RefCell::new(None) };
        }
        struct Message(String);
        impl Visit for Message {
            fn record_debug(&mut self, field: &Field, value: &dyn core::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        struct Catch;
        impl tracing::Subscriber for Catch {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, e: &Event<'_>) {
                if *e.metadata().level() == Level::WARN {
                    let mut m = Message(String::new());
                    e.record(&mut m);
                    CAUGHT.with(|c| {
                        if let Some(v) = c.borrow_mut().as_mut() {
                            v.push(m.0);
                        }
                    });
                }
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let _ = tracing::subscriber::set_global_default(Catch);
        });
        CAUGHT.with(|c| *c.borrow_mut() = Some(Vec::new()));
        f();
        CAUGHT.with(|c| c.borrow_mut().take().unwrap_or_default())
    }

    /// A release fork choice doesn't take is said once at warn, with why:
    /// its block past this computer's clock, or fork choice holding one
    /// already. The daily side's follows stays not known.
    #[test]
    fn a_release_not_taken_says_why_at_warn() {
        let gives = Gives { releases: vec![release(u64::MAX), release(1), release(2)], lists: Vec::new() };
        let stub = Stub::new(Logged::new());
        let ports = Ports { sync: Some(Box::new(gives)), ..Ports::default() };
        let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
        let past = warned(|| {
            c.pass();
        });
        assert_eq!(past.len(), 1, "{past:?}");
        assert!(past[0].contains("doesn't take the release's chain checkpoint"), "{}", past[0]);
        assert!(past[0].contains("past this computer's slot"), "{}", past[0]);
        assert!(warned(|| {
            c.pass();
        })
        .is_empty());
        let second = warned(|| {
            c.pass();
        });
        assert_eq!(second.len(), 1, "{second:?}");
        assert!(second[0].contains("fork choice doesn't take the release's chain checkpoint"), "{}", second[0]);
        assert!(second[0].contains("a release checkpoint after blocks were added"), "{}", second[0]);
    }

    /// A store behind the release (8.8): fork choice held a block before
    /// sync's walk ended, so it can't take the release now. The release
    /// isn't refused: it is written for the next restart, whose fork choice
    /// takes it from the store, and the engine trusts the walked chain by
    /// root, not by slot.
    #[test]
    fn a_store_behind_the_release_keeps_it_and_trusts_its_chain_by_root() {
        let mut walked = release(2);
        walked.root = named("walked 2");
        walked.chain = [(named("walked 1"), 1), (walked.root, 2)].into_iter().collect();
        let past = release(u64::MAX);
        let gives = Gives { releases: vec![past.clone(), past, walked.clone()], lists: Vec::new() };
        let stub = Stub::new(Logged::new());
        let (trusted, roots, releases) =
            (stub.trusted.clone(), stub.trusted_roots.clone(), stub.trusted_releases.clone());
        let ports = Ports { sync: Some(Box::new(gives)), ..Ports::default() };
        let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
        let p = c.pass();
        assert_eq!(p.snapshot.counts.refused_requests, 2, "sync's two past the clock");
        assert!(c.choice().is_some_and(|ch| ch.fc().block(&block(1).root).is_some()), "fork choice holds block 1");
        let p = c.pass();
        assert_eq!(p.snapshot.counts.refused_requests, 2, "the walked release isn't refused");
        assert!(trusted.lock().unwrap().is_empty(), "no slot is trusted");
        assert_eq!(*roots.lock().unwrap(), [walked.chain.keys().copied().collect::<Vec<_>>()]);
        assert_eq!(*releases.lock().unwrap(), [(walked.epoch, walked.root)], "and the daily side hears which");
        assert!(c.choice().is_some_and(|ch| ch.fc().release().is_none()), "fork choice takes it at a restart only");
        assert_eq!(chain_node::driver::choice::stored_release(c.chain().store()), Some(walked));
    }

    fn lists(changes: usize) -> chain_exec::tdh::Lists {
        chain_exec::tdh::Lists { changes: (0..changes).map(|i| [i as u8; 20]).collect(), ..Default::default() }
    }

    #[test]
    fn lists_are_stored_only_as_asked_and_only_when_they_match() {
        let key = named("lists of day 1");
        let unasked = Gives { releases: Vec::new(), lists: vec![(1, key, lists(0))] };
        let ports = Ports { sync: Some(Box::new(unasked)), ..Ports::default() };
        let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
        c.inboxes().api.push(Peer::Own, Box::new(move |cx: &mut Cx<'_, Stub>| cx.store_lists(1, key, lists(0))));
        let p = c.pass();
        assert_eq!((p.snapshot.counts.refused_requests, p.snapshot.counts.lists_refused), (1, 1));
        assert!(!c.chain().store().writes.iter().any(|w| matches!(w, Write::Tdh(..))));

        // Asked for: lists that don't match the item are refused; those
        // that do are stored.
        let given = Gives { releases: Vec::new(), lists: vec![(1, key, lists(1)), (1, key, lists(0))] };
        let ports = Ports { sync: Some(Box::new(given)), ..Ports::default() };
        let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), ports);
        // The wish comes in step 2 and the lists in step 4 of one pass.
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(WANT));
        let answer = SyncAnswer { id: 1, result: SyncResult::Status(vec![]) };
        c.inboxes().sync.push(Peer::Net("p".into()), answer);
        let p = c.pass();
        assert_eq!(p.snapshot.counts.lists_refused, 1);
        let tdh: Vec<&Write> = c.chain().store().writes.iter().filter(|w| matches!(w, Write::Tdh(..))).collect();
        assert_eq!(tdh, [&Write::Tdh(1, key)]);
        assert_eq!(c.chain().store().tdh(1, &key), Some(&lists(0)), "the matching lists, not the other");
    }

    #[test]
    fn a_penalty_with_no_network_is_counted() {
        let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), Ports::default());
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(INVALID));
        let p = c.pass();
        assert_eq!((p.snapshot.counts.invalid, p.snapshot.counts.lost_penalties), (1, 1));
    }

    /// A duty that imports one copy and records its outcomes.
    pub(super) struct ImportsOnce(pub(super) Option<u8>, pub(super) Arc<Mutex<Vec<Outcome>>>);

    impl DutyPort<Stub> for ImportsOnce {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>) {
            self.1.lock().unwrap().extend_from_slice(cx.outcomes());
            if let Some(tag) = self.0.take() {
                cx.import(BlockCopy { bytes: vec![tag], from: Peer::Own, received_ms: now() });
            }
        }
    }

    #[test]
    fn an_imports_outcome_is_its_own_outs_not_a_leading_wish() {
        let mut stub = Stub::new(Logged::new());
        stub.extra.insert(
            LEAD,
            NewBlock {
                root: named("lead"),
                slot: 2,
                parent: anchor(),
                arrival_ms: clock().slot_start(2),
                ..NewBlock::default()
            },
        );
        let seen = Arc::new(Mutex::new(Vec::new()));
        let ports = Ports { duties: Some(Box::new(ImportsOnce(Some(LEAD), seen.clone()))), ..Ports::default() };
        let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
        c.pass();
        c.pass();
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].root, got[0].imported), (Some(named("lead")), Imported::Added));
    }

    #[test]
    fn a_pruned_old_head_leaves_nothing_in_left() {
        // b8 and x on the anchor; y on b8 finalizing it, which prunes x.
        let e1 = clock().first_slot(1);
        let cp = ChainCheckpoint { epoch: 1, root: named("b8") };
        let at = |slot: u64| clock().slot_start(slot);
        let mut stub = Stub::new(Logged::new());
        stub.extra.insert(
            1,
            NewBlock { root: named("b8"), slot: e1, parent: anchor(), arrival_ms: at(e1), ..NewBlock::default() },
        );
        stub.extra.insert(
            2,
            NewBlock {
                root: named("x"),
                slot: e1 + 1,
                parent: anchor(),
                arrival_ms: at(e1 + 1),
                ..NewBlock::default()
            },
        );
        let y_slot = clock().first_slot(2) + 1;
        stub.extra.insert(
            3,
            NewBlock {
                root: named("y"),
                slot: y_slot,
                parent: named("b8"),
                arrival_ms: at(y_slot),
                justified: cp,
                finalized: cp,
                unrealized_justified: cp,
                unrealized_finalized: cp,
                ..NewBlock::default()
            },
        );
        let log: TxLog = Arc::default();
        let txs = Mempool { log: log.clone(), pools: Pools(log.clone()) };
        let time = SetTime::at(at(e1 + 1) + 1, true);
        let mut c = core(stub, Open::default(), time.clone(), Ports { txs: Some(Box::new(txs)), ..Ports::default() });
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(2));
        c.pass();
        c.pass();
        assert_eq!(c.choice().unwrap().head(), Some(named("x")), "x, timely, is boosted");
        time.set(at(y_slot) + 1);
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(3));
        c.pass();
        c.pass();
        assert_eq!(c.choice().unwrap().fc().finalized(), cp);
        let heads: Vec<String> = log.lock().unwrap().iter().filter(|l| l.starts_with("head")).cloned().collect();
        let last = heads.last().unwrap();
        assert!(last.contains(&format!("-> {}", named("y")[0])) && last.contains("left 0"), "{heads:?}");
    }
}

mod sync_points {
    use super::*;
    use chain_node::sm::forkchoice::Release;
    use chain_node::store::InvalidRecord;

    pub(super) struct ImportsAll(pub(super) Vec<u8>, pub(super) Arc<Mutex<Vec<Outcome>>>);

    impl DutyPort<Stub> for ImportsAll {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, cx: &mut Cx<'_, Stub>) {
            self.1.lock().unwrap().extend_from_slice(cx.outcomes());
            for tag in std::mem::take(&mut self.0) {
                cx.import(BlockCopy { bytes: vec![tag], from: Peer::Net("p".into()), received_ms: now() });
            }
        }
    }

    #[test]
    fn a_parent_on_its_way_waits_and_an_invalid_duplicate_is_invalid() {
        let mut store = Logged::new();
        let record = InvalidRecord { root: named("invalid"), parent: anchor(), slot: 1, day: 20_769, reject: None };
        store.put_invalid(&record).unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let duty = ImportsAll(vec![ORPHAN, HELD_PARENT, DUP_INVALID, 1, 1], seen.clone());
        let ports = Ports { duties: Some(Box::new(duty)), ..Ports::default() };
        let mut c = core(Stub::new(store), Open::default(), SetTime::at(now(), true), ports);
        c.inboxes().floor_loaded();
        c.pass();
        c.pass();
        let got: Vec<Imported> = seen.lock().unwrap().iter().map(|o| o.imported).collect();
        let want =
            [Imported::UnknownParent, Imported::Waiting, Imported::Invalid, Imported::Added, Imported::AlreadyHeld];
        assert_eq!(got, want);
    }

    #[test]
    fn a_restarts_known_release_reaches_fork_choice() {
        let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), Ports::default());
        c.pass();
        c.inboxes().blocks.push(Peer::Net("p".into()), copy(1));
        c.pass();
        let store = c.chain().store().clone();
        let blocks = vec![NewBlock { root: anchor(), slot: 0, arrival_ms: T0, ..NewBlock::default() }, block(1)];
        let open = Open { saved: store.saved(), blocks, ..Open::default() };
        // The engine's open holds block 1 again, as the stub now does.
        let mut stub = Stub::new(store);
        stub.held.push(block(1).root);
        let mut back = core(stub, open, SetTime::at(now(), true), Ports::default());
        let release = Release { epoch: 0, root: anchor(), slot: 0, chain: Default::default() };
        back.set_release(release.clone());
        assert_eq!(back.pass().snapshot.run, Run::Running);
        assert_eq!(back.choice().unwrap().fc().release(), Some(&release));
    }
}

#[test]
fn an_imports_outcome_follows_lists_the_engine_dropped() {
    let mut stub = Stub::new(Logged::new());
    let b = NewBlock {
        root: named("after"),
        slot: 2,
        parent: anchor(),
        arrival_ms: clock().slot_start(2),
        ..NewBlock::default()
    };
    stub.extra.insert(AFTER_DROP, b);
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ports =
        Ports { duties: Some(Box::new(requests::ImportsOnce(Some(AFTER_DROP), seen.clone()))), ..Ports::default() };
    let mut c = core(stub, Open::default(), SetTime::at(now(), true), ports);
    c.pass();
    let p = c.pass();
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!((got[0].root, got[0].imported), (Some(named("after")), Imported::Added));
    assert_eq!(p.snapshot.counts.lists_dropped, 1);
    assert_eq!(p.snapshot.last_lists_dropped, Some((1, named("lists of day 1"))));
}

#[test]
fn only_sync_says_whether_the_node_follows() {
    use chain_node::driver::ports::Follow;
    let mut c = core(Stub::new(Logged::new()), Open::default(), SetTime::at(now(), true), Ports::default());
    c.inboxes().api.push(Peer::Own, Box::new(|cx: &mut Cx<'_, Stub>| cx.set_following(Follow::Following)));
    let p = c.pass();
    assert_eq!(p.snapshot.counts.refused_requests, 1);
    assert_eq!(c.pass().snapshot.follows, Follow::CatchingUp, "an API command can't make the duties sign");
}

/// The network side as a stub: the penalties given.
struct Penalties(Arc<Mutex<Vec<String>>>);

impl chain_node::driver::ports::NetPort for Penalties {
    fn verdict(&mut self, _: chain_node::driver::inbox::Ticket, _: Gossip) {}

    fn penalize(&mut self, peer: &Peer, _: &str) {
        self.0.lock().unwrap().push(format!("{peer:?}"));
    }

    fn refetch(&mut self, _: chain_node::sm::bundles::hold::Pair, _: Vec<B32>) {}

    fn publish_pool(&mut self, _: Vec<Vec<u8>>) {}
}

#[test]
fn an_invalid_import_says_whether_the_driver_charged_it() {
    let mut store = Logged::new();
    let record = chain_node::store::InvalidRecord {
        root: named("invalid"),
        parent: anchor(),
        slot: 1,
        day: 20_769,
        reject: None,
    };
    store.put_invalid(&record).unwrap();
    let penalties = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let duty = sync_points::ImportsAll(vec![INVALID, DUP_INVALID], seen.clone());
    let ports =
        Ports { duties: Some(Box::new(duty)), net: Some(Box::new(Penalties(penalties.clone()))), ..Ports::default() };
    let mut c = core(Stub::new(store), Open::default(), SetTime::at(now(), true), ports);
    c.inboxes().floor_loaded();
    c.pass();
    c.pass();
    let got: Vec<(Imported, bool)> = seen.lock().unwrap().iter().map(|o| (o.imported, o.charged)).collect();
    assert_eq!(got, [(Imported::Invalid, true), (Imported::Invalid, false)], "executed and charged; a duplicate, not");
    assert_eq!(penalties.lock().unwrap().len(), 1);
}
