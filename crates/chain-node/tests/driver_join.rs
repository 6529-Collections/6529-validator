//! The driver on the engine itself (`driver::join`): chain-block's test
//! chain's blocks through the real import, fork choice and the in-memory
//! store.
//!
//! - blocks from the network are kept, fork choice's head is the engine's,
//!   and the head's state is the chain's;
//! - a crash as a block is written, inside the engine's keep after fork
//!   choice's write, restarts through `Engine::open` consistent: the block
//!   comes again and the head and state are as with no crash;
//! - a crash after any write of a run across a day boundary, its roster
//!   fixes among them, restarts through `Engine::open` on a prefix of the
//!   chain, with that block's state, and the run then ends as with no
//!   crash.

mod driver_common;

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Arc;

use chain_block::testing::{genesis, sched, tdh_day_of, tdh_lists, Body, Chain as TestChain, Keyed, Owned, N0};
use chain_node::driver::inbox::{Caps, Peer, Received};
use chain_node::driver::join::Reads;
use chain_node::driver::run::Pass;
use chain_node::driver::snapshot::Run;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::days::OwnDays;
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::{Head, SlotClock};
use chain_node::store::Store;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime, Write};

/// No TDH day computed: the test chain's blocks apply none.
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

fn core(e: Eng, open: Open, now_ms: u64) -> Core<Eng> {
    let anchor = genesis(&schedule()).root;
    Core::new(e, anchor, open, clock(), SetTime::at(now_ms, true), Ports::default(), Caps::default())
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

fn push(c: &Core<Eng>, b: &Owned) {
    let r = Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
}

#[test]
fn blocks_through_the_driver_are_kept_and_the_head_is_the_chains() {
    let (chain, bs) = blocks(4);
    let now = clock().slot_start(5) + 1;
    let mut c = core(engine(Logged::new()), Open::default(), now);
    assert_eq!(c.pass().snapshot.run, Run::Running);
    for b in &bs {
        push(&c, b);
    }
    let p = c.pass();
    assert_eq!(p.snapshot.run, Run::Running);
    let last = bs.last().unwrap().root();
    assert_eq!(p.snapshot.head, Some(Head::Block(last)));
    assert_eq!((p.snapshot.counts.checked, p.snapshot.counts.kept), (4, 4));
    assert_eq!(c.chain().tree().head(), last, "the engine's head is fork choice's");
    assert_eq!(c.chain().tree().head_state().entries().unwrap(), chain.state.entries().unwrap());
}

#[test]
fn a_port_reads_the_head_and_a_held_block_through_reads() {
    // join::Reads on the engine the driver runs: the head as a parent,
    // with the inputs a block on it runs with (a slot step on it names the
    // slot's proposer, as the test chain's does); a block below the head
    // as a parent, its state rebuilt; a root the tree doesn't hold, none.
    let (chain, bs) = blocks(4);
    let now = clock().slot_start(5) + 1;
    let mut c = core(engine(Logged::new()), Open::default(), now);
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let e = c.chain();
    let last = bs.last().unwrap().root();
    let (root, slot, height) = e.at_head(|p, _| (p.root, p.slot, p.height)).unwrap();
    assert_eq!((root, slot, height), (last, 4, 4));
    let proposer = e.at_head(|p, inp| *chain_block::frame::slot_step(p, 5, inp).unwrap().proposer()).unwrap();
    assert_eq!(proposer, chain.proposer(5));
    let second = bs[1].root();
    assert_eq!(e.at(&second, |p, _| (p.root, p.slot)).unwrap(), Some((second, 2)));
    let entries = e.at(&second, |p, _| p.state.entries().unwrap().len()).unwrap().unwrap();
    assert!(entries > 0);
    assert_eq!(e.at(&[9; 32], |p, _| p.slot).unwrap(), None);
}

#[test]
fn a_crash_as_a_block_is_written_restarts_through_the_engines_open() {
    let (chain, bs) = blocks(3);
    let now = clock().slot_start(4) + 1;
    let mut store = Logged::new();
    store.panic_on_block = Some(bs[2].root());
    let mut c = core(engine(store), Open::default(), now);
    c.pass();
    for b in &bs {
        push(&c, b);
    }
    // The pass panics in the third block's keep, as the thread would catch.
    assert!(catch_unwind(AssertUnwindSafe(|| c.pass())).is_err());
    let mut disk = c.into_chain().into_store();
    disk.panic_on_block = None;
    assert!(disk.known(&bs[1].root()).is_some());
    assert!(disk.known(&bs[2].root()).is_none(), "the third block wasn't written");

    // The restart: the engine's open replays what it holds, fork choice
    // restores from its write, and the block comes again.
    let s = schedule();
    let (e, opened) =
        Engine::open(disk, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays), Peer::Own).expect("an open");
    let mut c = core(e, opened.into(), now);
    let p = c.pass();
    assert_eq!(p.snapshot.run, Run::Running);
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[1].root())));
    push(&c, &bs[2]);
    let p = c.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[2].root())));
    assert_eq!(p.snapshot.counts.kept, 1);
    assert_eq!(c.chain().tree().head_state().entries().unwrap(), chain.state.entries().unwrap());
}

#[test]
fn a_crash_after_any_write_restarts_on_a_prefix() {
    // Six 6-hour slots from the anchor: day N0's fix at 12:00 (slot 2), the
    // day boundary (slot 4) and day N0 + 1's fix (slot 6).
    let s = schedule();
    let anchor = genesis(&s);
    let mut tc = TestChain::anchored(s.clone(), genesis(&s));
    let mut states = vec![(anchor.root, tc.state.entries().unwrap())];
    let mut bs = Vec::new();
    for slot in 1..=6 {
        let b = tc.build(slot, Body::default());
        tc.apply(&b);
        states.push((b.root(), tc.state.entries().unwrap()));
        bs.push(b);
    }
    let now = clock().slot_start(7) + 1;

    // The run with no crash, every write logged.
    let e = engine(Logged::new());
    let n0 = e.store().writes.len();
    let mut c = core(e, Open::default(), now);
    c.pass();
    for b in &bs {
        push(&c, b);
    }
    let p = c.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[5].root())));
    let log = c.into_chain().into_store();
    // The fixes' roster lists go to the store before their blocks.
    let fixes: Vec<usize> = log
        .writes
        .iter()
        .enumerate()
        .filter(|(i, w)| *i >= n0 && matches!(w, Write::Roster(..)))
        .map(|(i, _)| i)
        .collect();
    assert!(fixes.len() >= 2, "a fix on each day: {:?}", log.writes);
    // Each fix's roster list goes to the store before its own block: the
    // next block written after it is the one whose slot ran the fix, 12:00
    // of each day (slots 2 and 6).
    let next_block = |i: usize| {
        log.writes[i..].iter().find_map(|w| match w {
            Write::Block(r) => Some(*r),
            _ => None,
        })
    };
    let fixing: std::collections::BTreeSet<B32> = fixes.iter().filter_map(|i| next_block(*i)).collect();
    assert_eq!(fixing, [bs[1].root(), bs[5].root()].into());

    // A crash after each write the driver's run made: six blocks, their
    // fixes' lists and fork choice's writes.
    assert!(log.writes.len() - n0 >= 9, "{:?}", &log.writes[n0..]);
    for n in n0..=log.writes.len() {
        let disk = log.crash_after(n);
        let (e, opened) = Engine::open(disk, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays), Peer::Own)
            .unwrap_or_else(|e| panic!("the open after write {n}: {e}"));
        let mut c = core(e, opened.into(), now);
        assert_eq!(c.pass().snapshot.run, Run::Running, "after write {n}");
        let head = c.chain().tree().head();
        let i = states
            .iter()
            .position(|(r, _)| *r == head)
            .unwrap_or_else(|| panic!("after write {n}: a head off the chain"));
        assert_eq!(
            c.chain().tree().head_state().entries().unwrap(),
            states[i].1,
            "after write {n}: the state at the head"
        );
        for b in &bs {
            push(&c, b);
        }
        let p = c.pass();
        assert_eq!(p.snapshot.head, Some(Head::Block(bs[5].root())), "after write {n}: the run's end");
        assert_eq!(c.chain().tree().head_state().entries().unwrap(), states[6].1, "after write {n}");
    }
}

mod drawing {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use chain_exec::consensus::committees;
    use chain_node::driver::draw::EngineDraw;
    use chain_node::driver::duties::{Duties, Duty, KeySigner, Plan, Shared, SignRefused, Signature, Signer};
    use chain_node::driver::join::Reads;
    use chain_node::driver::planner::Planner;
    use chain_node::driver::ports::Cx;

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

    type Seen = Arc<Mutex<BTreeMap<u64, Plan>>>;

    /// A duty that keeps the plans it sees, after the planner's.
    struct Sees(Seen);

    impl Duty<Eng> for Sees {
        fn due(&self, _: u64) -> bool {
            false
        }

        fn run(&mut self, _: &mut Cx<'_, Eng>, shared: &mut Shared) {
            *self.0.lock().unwrap() = shared.plans.clone();
        }
    }

    #[test]
    fn the_engine_draws_each_epochs_seats_on_the_head() {
        let e = engine(Logged::new());
        let (day, root) = e.store().rosters()[0];
        let own: Vec<B32> = e.store().roster(day, &root).unwrap().iter().take(2).map(|r| r.key_id).collect();
        let keys: Vec<Box<dyn KeySigner>> = own.iter().map(|k| Box::new(Key(*k)) as Box<dyn KeySigner>).collect();
        let seen: Seen = Arc::default();
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(Planner::new(Box::new(EngineDraw))));
        d.voter = Some(Box::new(Sees(seen.clone())));
        let anchor = genesis(&schedule()).root;
        let time = SetTime::at(clock().slot_start(1) + 1, true);
        let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
        let mut c = Core::new(e, anchor, Open::default(), clock(), time.clone(), ports, Caps::default());
        c.inboxes().floor_loaded();
        c.pass();
        c.pass();

        // Epoch 0, and epoch 1, whose seed the anchor's epoch fixes: each
        // own key in one committee of one slot, and a proposer a slot.
        let plans = seen.lock().unwrap().clone();
        assert_eq!(plans.keys().copied().collect::<Vec<_>>(), [0, 1]);
        let spe = clock().first_slot(1);
        for (epoch, plan) in &plans {
            assert_eq!(plan.proposers.len() as u64, spe, "epoch {epoch}");
            for k in &own {
                assert_eq!(plan.own_seats.iter().filter(|s| s.key_id == *k).count(), 1, "epoch {epoch}");
            }
            for s in &plan.own_seats {
                assert!(s.position < s.size && clock().epoch(s.slot) == *epoch);
            }
            let mix = c.chain().at_head(|p, _| committees::seed_mix(p.state, *epoch).unwrap()).unwrap();
            assert_eq!(plan.seed, mix, "the seed is the head's seedMix");
        }
        assert!(!plans.contains_key(&2), "epoch 2 waits for a block of epoch 1");

        // A block of epoch 1 on the head fixes epoch 2's seed.
        let (_, bs) = blocks(2);
        time.set(clock().slot_start(2) + 1);
        for b in &bs {
            push(&c, b);
        }
        c.pass();
        c.pass();
        assert!(seen.lock().unwrap().contains_key(&2), "{:?}", seen.lock().unwrap().keys().collect::<Vec<_>>());
    }

    #[test]
    fn a_head_behind_the_clock_still_gives_the_epochs_plan() {
        let e = engine(Logged::new());
        let (day, root) = e.store().rosters()[0];
        let own: Vec<B32> = e.store().roster(day, &root).unwrap().iter().map(|r| r.key_id).collect();
        let keys: Vec<Box<dyn KeySigner>> = own.iter().map(|k| Box::new(Key(*k)) as Box<dyn KeySigner>).collect();
        let seen: Seen = Arc::default();
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(Planner::new(Box::new(EngineDraw))));
        d.voter = Some(Box::new(Sees(seen.clone())));
        let anchor = genesis(&schedule()).root;
        let time = SetTime::at(clock().slot_start(1) + 1, true);
        let ports = Ports { duties: Some(Box::new(d)), ..Ports::default() };
        let mut c = Core::new(e, anchor, Open::default(), clock(), time.clone(), ports, Caps::default());
        c.inboxes().floor_loaded();
        c.pass();
        let (chain, bs) = blocks(1);
        push(&c, &bs[0]);
        c.pass();
        // Two empty epochs on: the clock at slot 6, epoch 3, day N0 + 1,
        // its roster made by the fix the head never ran.
        time.set(clock().slot_start(6) + 1);
        c.pass();
        c.pass();
        let plans = seen.lock().unwrap().clone();
        let plan = plans.get(&3).expect("the current epoch's plan, the head two epochs behind");
        for (i, slot) in [6u64, 7].into_iter().enumerate() {
            assert_eq!(plan.proposers[i], chain.proposer(slot).key_id, "slot {slot}: the slot step's proposer");
        }
        for k in &own {
            assert_eq!(plan.own_seats.iter().filter(|s| s.key_id == *k).count(), 1);
        }
        assert!(plans.contains_key(&4), "and the next epoch's");
    }

    /// The voter's pieces, kept.
    struct Out(Arc<Mutex<Vec<chain_tx::consensus::CommitteeAggregate>>>);

    impl chain_node::driver::voter::VoteOut for Out {
        fn publish(&mut self, piece: chain_tx::consensus::CommitteeAggregate) {
            self.0.lock().unwrap().push(piece);
        }
    }

    struct FirstSig;

    impl chain_node::driver::voter::SigSum for FirstSig {
        fn sum(&self, sigs: &[Signature]) -> Option<Signature> {
            sigs.first().copied()
        }
    }

    /// Sync as a stub that says the node follows.
    struct Follows;

    impl chain_node::driver::ports::SyncPort<Eng> for Follows {
        fn want(&mut self, _: B32, _: Option<Peer>) {}

        fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

        fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, chain_node::driver::inbox::SyncAnswer)>) {
            cx.set_following(chain_node::driver::ports::Follow::Following);
        }
    }

    /// A key that signs every vote with the same bytes.
    struct Signs(B32);

    impl KeySigner for Signs {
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
            Ok([1; 96])
        }
    }

    #[test]
    fn a_vote_carries_the_head_states_source_and_target_not_fork_choices() {
        use chain_exec::consensus::ffg::{ChainCheckpoint, Finality};
        let e = engine(Logged::new());
        let (day, root) = e.store().rosters()[0];
        let own: Vec<B32> = e.store().roster(day, &root).unwrap().iter().map(|r| r.key_id).collect();
        let keys: Vec<Box<dyn KeySigner>> = own.iter().map(|k| Box::new(Signs(*k)) as Box<dyn KeySigner>).collect();
        let pieces = Arc::new(Mutex::new(Vec::new()));
        let mut d = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
        d.planner = Some(Box::new(Planner::new(Box::new(EngineDraw))));
        d.voter =
            Some(Box::new(chain_node::driver::voter::Voter::new(Box::new(FirstSig), Box::new(Out(pieces.clone())))));
        let anchor = genesis(&schedule()).root;
        let time = SetTime::at(clock().slot_start(2) + 1, true);
        let ports = Ports { duties: Some(Box::new(d)), sync: Some(Box::new(Follows)), ..Ports::default() };
        let _ = &time;
        let mut c = Core::new(e, anchor, Open::default(), clock(), time.clone(), ports, Caps::default());
        c.inboxes().floor_loaded();
        let (_, bs) = blocks(2);
        for b in &bs {
            push(&c, b);
        }
        c.pass();
        c.pass();
        // Slot 2's block held in slot 2: the voter votes it, in epoch 1.
        let got = pieces.lock().unwrap().clone();
        assert!(!got.is_empty(), "the voter voted slot 2");
        let v = got[0].vote;
        assert_eq!((v.slot, v.head), (2, bs[1].root()));
        // Fork choice reads (0, zero) as (0, anchor); the state keeps zero.
        let store_justified = c.choice().unwrap().fc().justified();
        assert_ne!(v.source, store_justified, "not fork choice's justified");
        // 8.3's source rule as a block of epoch 1 checks it, on the test
        // chain's state at slot 3: the source is its currJustified and the
        // target its epoch-1 Checkpoint record.
        let (mut chain, _) = blocks(2);
        let b3 = chain.build(3, Body::default());
        chain.apply(&b3);
        let fin: Finality = chain_exec::typed::get(&chain.state, &chain_state::keys::finality()).unwrap();
        let cp: chain_exec::typed::Checkpoint =
            chain_exec::typed::get(&chain.state, &chain_state::keys::checkpoint(1)).unwrap();
        assert_eq!(v.source, fin.curr_justified, "the source the block counts w against");
        assert_eq!(v.target, ChainCheckpoint { epoch: 1, root: cp.root }, "the target on the block's chain");
    }

    #[test]
    fn reads_at_a_block_give_its_state() {
        let (_, bs) = blocks(3);
        let mut c = core(engine(Logged::new()), Open::default(), clock().slot_start(4) + 1);
        c.pass();
        for b in &bs {
            push(&c, b);
        }
        c.pass();
        // Each held block's state as Reads::at rebuilds it: the test
        // chain's after that block, the head and the others alike.
        let s = schedule();
        let mut tc = TestChain::anchored(s.clone(), genesis(&s));
        for b in &bs {
            tc.apply(b);
            let at = c.chain().at(&b.root(), |p, _| (p.root, p.slot, p.state.entries().unwrap())).unwrap();
            let (root, slot, entries) = at.expect("a held block");
            assert_eq!((root, slot), (b.root(), b.block.header.slot));
            assert_eq!(entries, tc.state.entries().unwrap(), "block {}'s state", b.block.header.slot);
        }
        assert!(c.chain().at(&[0xEE; 32], |_, _| ()).unwrap().is_none(), "a root the tree doesn't hold");
    }
}

/// A block that came before this node's own TDH day waits for it (2.8
/// step 7), and the block after it waits on it. Once OwnDays writes the
/// day, its hook (`Inboxes::tdh_waker`, as the node wires it) wakes the
/// driver, and the next pass judges the block: both go in. Before the hook
/// only a restart let them in. Must-fail: no hook set.
#[test]
fn a_block_waiting_for_its_day_goes_in_once_the_day_is_written() {
    let s = schedule();
    let dir = std::env::temp_dir().join(format!("driver-join-day-wake-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let days = Arc::new(OwnDays::open(dir.clone(), N0).unwrap());
    let e = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut chain, N0);
    let b1 = chain.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    chain.apply(&b1);
    let b2 = chain.build(2, Body::default());
    chain.apply(&b2);
    let mut c = core(e, Open::default(), clock().slot_start(3) + 1);
    c.pass();
    days.set_on_written(c.inboxes().tdh_waker());
    push(&c, &b1);
    push(&c, &b2);
    let anchor = genesis(&s).root;
    assert_eq!(c.pass().snapshot.head, Some(Head::Block(anchor)), "both wait: the day isn't written");
    assert!(c.chain().tdh_wait().holds(&b1.root()));
    assert_eq!(c.pass().snapshot.head, Some(Head::Block(anchor)), "a pass without the day changes nothing");
    days.put(OwnDay { item, lists: tdh_lists() }).unwrap();
    let p = c.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(b2.root())), "the day written: both go in");
    assert_eq!(c.chain().tree().head_state().entries().unwrap(), chain.state.entries().unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// `Chain::waits_maker` on the engine (P61 8.3's voter in
/// draft A): a copy of the slot's proposer's block past the copy check
/// with no verdict, waiting for this node's TDH day, is waited for; one in
/// the pool waiting for its parent, never checked, isn't, and nor is an
/// executed block, which has its verdict. A copy in the driver's inbox
/// never reached the engine. Must fail: the pool's copies counted, so a
/// header naming the proposer without its signature holds the voter.
#[test]
fn the_voter_waits_only_on_a_checked_copy_with_no_verdict() {
    use chain_node::driver::chain::Chain;
    use chain_node::engine::import::Copy;
    let s = schedule();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut chain, N0);
    let b1 = chain.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    chain.apply(&b1);
    let b2 = chain.build(2, Body::default());
    chain.apply(&b2);
    let key = |b: &Owned| (b.block.header.slot, b.block.header.proposer_key_id);
    let copy = |b: &Owned| Copy { bytes: b.block.encode(), from: Peer::Net("peer".into()), received_ms: 1_000 };
    // b2 alone waits in the pool for its parent: not waited for.
    let mut e = engine(Logged::new());
    e.receive(copy(&b2), 2, &mut |_| {}).unwrap();
    let (slot, k) = key(&b2);
    assert!(!Chain::waits_maker(&e, slot, &k), "the pool, waiting for its parent");
    // b1 in the TDH wait (NoDays gives no day): waited for.
    e.receive(copy(&b1), 2, &mut |_| {}).unwrap();
    assert!(e.tdh_wait().holds(&b1.root()));
    let (slot, k) = key(&b1);
    assert!(Chain::waits_maker(&e, slot, &k), "the TDH wait");
    // An executed block has its verdict.
    let mut e = engine(Logged::new());
    let (_, bs) = blocks(1);
    for o in e.receive(copy(&bs[0]), 1, &mut |_| {}).unwrap() {
        if let chain_node::engine::Out::Checked { root, .. } = o {
            e.keep(&root, 1).unwrap();
        }
    }
    let (slot, k) = key(&bs[0]);
    assert!(Chain::holds_maker(&e, slot, &k) && !Chain::waits_maker(&e, slot, &k), "executed");
}

/// The read behind 2.8's floor from rule version 4, on the engine: a held
/// early backup copy is dropped at its floor only when the node holds a
/// valid block of the slot by its proposer, `Chain::maker_blocks`, the
/// tree's blocks on any branch. A proposer copy with no verdict yet, in the
/// TDH wait, is past its copy check (`holds_maker`) but gives no block
/// here: it may still prove invalid, and the slot keeps its backup's copy.
/// This checks the read alone; driver_backup.rs's
/// `an_early_backup_copy_is_dropped_at_its_floor_only_for_a_valid_proposer_block`
/// drives a held copy through the floor, with the must-fail.
#[test]
fn an_early_backup_copy_is_dropped_only_for_a_valid_proposer_block() {
    use chain_node::driver::chain::Chain;
    use chain_node::engine::import::Copy;
    let s = schedule();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let item = tdh_day_of(&mut chain, N0);
    let b1 = chain.build(1, Body { system: vec![item.system_item()], ..Body::default() });
    let key = |b: &Owned| (b.block.header.slot, b.block.header.proposer_key_id);
    let copy = |b: &Owned| Copy { bytes: b.block.encode(), from: Peer::Net("peer".into()), received_ms: 1_000 };
    // In the TDH wait (NoDays gives no day): held, not valid yet.
    let mut e = engine(Logged::new());
    e.receive(copy(&b1), 1, &mut |_| {}).unwrap();
    assert!(e.tdh_wait().holds(&b1.root()));
    let (slot, k) = key(&b1);
    assert!(Chain::holds_maker(&e, slot, &k), "held past its copy check");
    assert!(
        Chain::maker_blocks(&e, slot, &k).is_empty(),
        "no valid block: the backup's copy stays, and the backup duty isn't silenced"
    );
    // Kept in the tree: valid, and the backup's copy goes.
    let mut e = engine(Logged::new());
    let (_, bs) = blocks(1);
    for o in e.receive(copy(&bs[0]), 1, &mut |_| {}).unwrap() {
        if let chain_node::engine::Out::Checked { root, .. } = o {
            e.keep(&root, 1).unwrap();
        }
    }
    let (slot, k) = key(&bs[0]);
    assert_eq!(Chain::maker_blocks(&e, slot, &k), vec![bs[0].root()], "a valid block: the backup's copy goes");
}
