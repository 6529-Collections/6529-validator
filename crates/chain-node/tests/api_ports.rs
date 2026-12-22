//! The API's two driver ports on the engine (`read::ports`): chain-block's
//! test chain through the real import and fork choice, with the index and
//! read ports wired as a node wires them.
//!
//! - each kept block's rows reach the index, its proposer among them;
//! - each pass publishes a read whose head is the engine's, with the own
//!   account as the head's state holds it;
//! - the running time goes to the uptime log once a minute, one run while
//!   passes follow on.

mod driver_common;

use std::sync::Arc;

use chain_block::testing::{genesis, sched, Body, Chain as TestChain, Keyed, Owned};
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::KeyAuth;
use chain_node::driver::inbox::{Caps, Peer, Pushed, Received};
use chain_node::driver::ports::IndexPort;
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::read::ports::{
    add_own_command, command, own_states_command, ports, query_panics, reconcile, EngineIndex, OwnReply, OwnStates,
    Query, Reads, UPTIME_EVERY_MS,
};
use chain_node::read::{OwnAccount, OwnKey};
use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::index::Index;
use chain_tx::schedule::Schedule;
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

fn day0() -> u32 {
    u32::try_from(schedule().cycle_day(0).unwrap()).unwrap()
}

/// The test chain's blocks at slots 1 to `n`, each on the last, with
/// each slot's proposer.
fn blocks(n: u64) -> (TestChain, Vec<Owned>, Vec<RosterEntry>) {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let (mut out, mut proposers) = (Vec::new(), Vec::new());
    for slot in 1..=n {
        proposers.push(c.proposer(slot));
        let b = c.build(slot, Body::default());
        c.apply(&b);
        out.push(b);
    }
    (c, out, proposers)
}

/// A driver on the engine with the API's ports, this computer signing for
/// the account of the first roster entry.
fn core(chain: &TestChain, now_ms: u64) -> (Core<Eng>, Reads, RosterEntry) {
    core_with(chain, now_ms, Index::in_memory())
}

/// [`core`] over `index`.
fn core_with(chain: &TestChain, now_ms: u64, index: Index) -> (Core<Eng>, Reads, RosterEntry) {
    let s = schedule();
    let e = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let me = chain.list(day0())[0];
    let own = vec![OwnAccount {
        account: me.account,
        address: None,
        keys: vec![OwnKey { key_id: me.key_id, name: Some("this computer".into()) }],
    }];
    let (ix, rd, reads) = ports(index, Arc::new(s), own);
    let ports = Ports { index: Some(Box::new(ix)), read: Some(Box::new(rd)), ..Ports::default() };
    let anchor = genesis(&schedule()).root;
    let c = Core::new(e, anchor, Open::default(), clock(), SetTime::at(now_ms, true), ports, Caps::default());
    (c, reads, me)
}

/// Each kept block's turn reaches its day's log on disk: its proposer, and
/// the votes it first included (`Applied.votes.first`), placed on the
/// store's roster lists and read back exactly, across the day's turn (the
/// test clock's slot 4 starts the second day, so slot 4's block carries a
/// vote for the first day's slot 3).
#[test]
fn each_kept_blocks_turn_reaches_its_days_log() {
    let s = schedule();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let mut bs = Vec::new();
    for slot in 1..=5u64 {
        let votes = if slot > 1 { vec![chain.vote(slot - 1, 0, chain.root)] } else { Vec::new() };
        let b = chain.build(slot, Body { votes, ..Body::default() });
        let applied = chain.apply(&b);
        bs.push((b, applied.votes.first.clone(), applied.proposer.key_id));
    }
    let dir = std::env::temp_dir().join(format!("chain-node-api-ports-days-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let (index, _) = Index::open(&dir).unwrap();
    let (mut c, reads, _) = core_with(&chain, clock().slot_start(6) + 1, index);
    for (b, ..) in &bs {
        push(&c, b);
    }
    c.pass();
    let r = reads.latest().expect("a read");
    assert_eq!(r.head.root, bs[4].0.root());
    let ix = r.index.read().unwrap();
    let day = |slot: u64| u32::try_from(schedule().cycle_day(slot).unwrap()).unwrap();
    let mut seen = 0;
    for (b, first, proposer) in &bs {
        let d = day(b.block.header.slot);
        let log = ix.day_log(d).load().unwrap();
        let t = log.turns.iter().find(|t| t.root == b.root()).expect("each kept block's turn");
        assert_eq!((t.proposer, t.height, t.slot), (*proposer, b.block.header.slot, b.block.header.slot));
        let mut copies = log.rosters.clone();
        copies.extend(ix.day_log(d - 1).load().unwrap().rosters);
        let (votes, unplaced) = t.votes(&copies);
        assert_eq!((unplaced, t.loose.len()), (0, 0), "every vote placed on a roster copy");
        let mut got: Vec<_> = votes.iter().map(|v| (v.slot, v.key_id, v.account, v.w)).collect();
        let mut want: Vec<_> = first.iter().map(|v| (v.slot, v.key_id, v.account, v.w)).collect();
        got.sort_unstable();
        want.sort_unstable();
        assert_eq!(got, want, "the block's votes as execution listed them");
        assert!(votes.iter().all(|v| v.code.is_some()), "each with its key code");
        seen += want.len();
    }
    assert!(seen > 0, "the blocks carried votes");
    assert!(bs.iter().any(|(b, f, _)| f.iter().any(|v| day(v.slot) < day(b.block.header.slot))), "one across midnight");
    drop(ix);
    drop(r);
    let _ = std::fs::remove_dir_all(&dir);
}

fn push(c: &Core<Eng>, b: &Owned) {
    let r = Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
}

#[test]
fn kept_blocks_reach_the_index_and_each_pass_publishes_a_read() {
    let (chain, bs, proposers) = blocks(4);
    let now = clock().slot_start(5) + 1;
    let (mut c, reads, me) = core(&chain, now);
    c.pass();
    let first = reads.latest().expect("a read after the first pass");
    assert_eq!(first.head.height, 0, "the anchor, before any block");
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let r = reads.latest().expect("a read");
    let last = bs.last().unwrap().root();
    assert_eq!((r.head.root, r.head.height), (last, 4), "the engine's head");
    let ix = r.index.read().unwrap();
    assert_eq!(ix.len(), 4);
    for (i, b) in bs.iter().enumerate() {
        let row = ix.block(&b.root()).expect("each kept block's rows");
        assert!(row.executed);
        assert_eq!(row.height, i as u64 + 1);
        let p = proposers[i];
        assert_eq!((row.proposer_key, row.proposer_account), (p.key_id, p.account));
        assert!(ix.on_chain(&b.root(), &*r), "on the read's chain");
    }
    // The test clock's slot 4 starts day N0 + 1: today is the head's day.
    let today = u32::try_from(schedule().cycle_day(4).unwrap()).unwrap();
    let day_of = |slot: u64| u32::try_from(schedule().cycle_day(slot).unwrap()).unwrap();
    let mine = (1..=4u64).filter(|s| day_of(*s) == today && proposers[*s as usize - 1].key_id == me.key_id).count();
    drop(ix);
    let acc = r.accounts.first().expect("the own account, read whole");
    let key = acc.keys.iter().find(|k| k.key_id == me.key_id).expect("its key");
    assert!(key.own && key.named);
    assert_eq!(key.slice, me.weight);
    assert_eq!(key.blocks as usize, mine, "today's blocks are the KeyDay's");
    assert_eq!(acc.on(day0()), Some(true), "on the first day's roster");
    assert_eq!(r.day.map(|d| d.day), Some(today));
    assert_eq!(acc.day, today);
}

/// A query pushed as the driver's API command runs in the next pass over
/// the engine as it stands, and reads its head's state.
#[test]
fn a_query_runs_in_the_pass_over_the_engine() {
    let (chain, bs, _) = blocks(2);
    let now = clock().slot_start(3) + 1;
    let (mut c, _reads, me) = core(&chain, now);
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let (tx, rx) = std::sync::mpsc::channel();
    let key = me.key_id;
    let q: Query = Box::new(move |r| {
        let ka: KeyAuth = chain_exec::typed::get(r.head, &chain_state::keys::key_auth(&key)).unwrap();
        let _ = tx.send((r.head_root, ka.account, r.schedule.rules_at(0).is_some()));
    });
    assert!(matches!(c.inboxes().api.push(Peer::Own, command::<Logged>(q)), Pushed::Queued));
    c.pass();
    let (root, account, rules) = rx.try_recv().expect("the query ran in the pass");
    assert_eq!((root, account, rules), (bs[1].root(), me.account, true));
}

/// Crash point (b): blocks kept after the index's last write. The engine's
/// open replays them with no Kept, so the reconcile feeds each block the
/// engine holds above the finalized one, with its execution.
#[test]
fn a_reconcile_feeds_the_blocks_the_engine_holds_that_the_index_lacks() {
    let (chain, bs, proposers) = blocks(3);
    let now = clock().slot_start(4) + 1;
    let (mut c, _reads, _) = core(&chain, now);
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let mut lost = Index::in_memory();
    let done = reconcile(&mut lost, c.chain()).unwrap();
    assert_eq!((done.added, done.finalized, done.pruned), (3, 0, 0));
    for (i, b) in bs.iter().enumerate() {
        let row = lost.block(&b.root()).expect("each held block");
        assert!(row.executed, "with the tree's execution");
        assert_eq!(row.proposer_key, proposers[i].key_id);
    }
    assert_eq!(lost.complete_from(), None, "all from execution, since the anchor");
    assert_eq!(reconcile(&mut lost, c.chain()).unwrap().added, 0, "nothing more");
}

/// Every start catches the index up: after a restart whose index lost the
/// rows of blocks the store kept (crash point (b)), the read port's first
/// publish reconciles over the engine as its open left it, before any read.
#[test]
fn the_first_pass_of_each_start_reconciles_the_index() {
    let (chain, bs, _) = blocks(3);
    let now = clock().slot_start(4) + 1;
    let (mut c, _reads, me) = core(&chain, now);
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let disk = c.into_chain().into_store();
    let s = schedule();
    let (e, opened) =
        Engine::open(disk, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays), Peer::Own).expect("an open");
    let own = vec![OwnAccount { account: me.account, address: None, keys: vec![] }];
    let (ix, rd, reads) = ports(Index::in_memory(), Arc::new(s), own);
    let ports = Ports { index: Some(Box::new(ix)), read: Some(Box::new(rd)), ..Ports::default() };
    let anchor = genesis(&schedule()).root;
    let mut c = Core::new(e, anchor, opened.into(), clock(), SetTime::at(now, true), ports, Caps::default());
    assert!(reads.reconciled().is_none(), "not before the first pass");
    c.pass();
    let done = reads.reconciled().expect("ran at the first pass").expect("without error");
    assert_eq!(done.added, 3, "the three blocks the engine holds, the index had lost");
    let r = reads.latest().expect("a read");
    let ix = r.index.read().unwrap();
    assert!(bs.iter().all(|b| ix.block(&b.root()).is_some_and(|row| row.executed)));
    drop(ix);
    c.pass();
    assert_eq!(reads.reconciled().unwrap().unwrap().added, 3, "once a run");
}

/// A submission pushed as the driver's API command reaches the pool in
/// the next pass; with no pool wired here its asker hears None (the
/// route's 503), and the engine runs on.
#[test]
fn a_submission_with_no_pool_answers_none() {
    let (chain, bs, _) = blocks(1);
    let now = clock().slot_start(2) + 1;
    let (mut c, _reads, _) = core(&chain, now);
    push(&c, &bs[0]);
    c.pass();
    let (tx, rx) = std::sync::mpsc::channel();
    let reply: OwnReply = Box::new(move |v| {
        let _ = tx.send(v.is_none());
    });
    assert!(matches!(c.inboxes().api.push(Peer::Own, add_own_command::<Logged>(vec![1, 2, 3], reply)), Pushed::Queued));
    c.pass();
    assert_eq!(rx.try_recv().ok(), Some(true), "no pool: None");
}

/// The pool's own records asked through the driver: with no pool wired
/// here, one None for each txId asked.
#[test]
fn own_records_with_no_pool_are_none() {
    let (chain, bs, _) = blocks(1);
    let now = clock().slot_start(2) + 1;
    let (mut c, _reads, _) = core(&chain, now);
    push(&c, &bs[0]);
    c.pass();
    let (tx, rx) = std::sync::mpsc::channel();
    let reply: OwnStates = Box::new(move |got| {
        let _ = tx.send(got.len() * 10 + got.iter().filter(|o| o.is_none()).count());
    });
    let ask = own_states_command::<Logged>(vec![[1; 32], [2; 32]], reply);
    assert!(matches!(c.inboxes().api.push(Peer::Own, ask), Pushed::Queued));
    c.pass();
    assert_eq!(rx.try_recv().ok(), Some(22), "two asked, two None");
}

/// One run while passes follow on, written once a minute; a pass that
/// doesn't follow on starts another; the driver stopping writes the last.
#[test]
fn running_time_goes_to_the_uptime_log_once_a_minute() {
    let (mut ix, _rd, reads) = ports(Index::in_memory(), Arc::new(schedule()), Vec::new());
    let ran = |ix: &mut EngineIndex, a: u64, b: u64| <EngineIndex as IndexPort<Eng>>::ran(ix, a, b);
    let log = |reads: &Reads| reads.index().read().unwrap().uptime().to_vec();
    ran(&mut ix, 1_000, 2_000);
    ran(&mut ix, 2_000, 30_000);
    assert!(log(&reads).is_empty(), "under a minute: not yet written");
    ran(&mut ix, 30_000, 1_000 + UPTIME_EVERY_MS);
    assert_eq!(log(&reads), vec![(1_000, 1_000 + UPTIME_EVERY_MS)]);
    ran(&mut ix, 200_000, 210_000);
    assert_eq!(log(&reads), vec![(1_000, 1_000 + UPTIME_EVERY_MS)], "a new run, not yet written");
    drop(ix);
    assert_eq!(log(&reads), vec![(1_000, 1_000 + UPTIME_EVERY_MS), (200_000, 210_000)], "written as the driver stops");
}

/// Demo B: a query that panics is caught and counted, its asker gets no
/// answer, and the engine runs on: the next pass runs the next query.
#[test]
fn a_query_that_panics_never_stops_the_engine() {
    let (chain, bs, _) = blocks(1);
    let now = clock().slot_start(2) + 1;
    let (mut c, _reads, _) = core(&chain, now);
    push(&c, &bs[0]);
    c.pass();
    let before = query_panics();
    let (tx, rx) = std::sync::mpsc::channel::<u64>();
    let bad: Query = Box::new(move |_| {
        let _keep = tx;
        panic!("a query's bug");
    });
    assert!(matches!(c.inboxes().api.push(Peer::Own, command::<Logged>(bad)), Pushed::Queued));
    c.pass();
    assert!(query_panics() > before, "counted");
    assert!(rx.recv().is_err(), "its asker hears nothing: the route's 503");
    let (tx, rx) = std::sync::mpsc::channel();
    let good: Query = Box::new(move |r| {
        let _ = tx.send(r.head_root);
    });
    assert!(matches!(c.inboxes().api.push(Peer::Own, command::<Logged>(good)), Pushed::Queued));
    c.pass();
    assert_eq!(rx.try_recv().ok(), Some(bs[0].root()), "the engine ran on");
}

/// Mutant E, and the review's M3: a finalization is stamped with the
/// chain's time, the slot start of the engine's head that made it, never 0
/// and never this node's later clock.
#[test]
fn a_finalization_is_stamped_with_the_chains_time() {
    use chain_node::engine::finalize::Finalization;
    use chain_node::store::index::IndexBlock;
    let (chain, bs, _) = blocks(2);
    let now = clock().slot_start(3) + 1;
    let (mut c, _reads, _) = core(&chain, now);
    for b in &bs {
        push(&c, b);
    }
    c.pass();
    let (mut ix, _rd, reads) = ports(Index::in_memory(), Arc::new(schedule()), Vec::new());
    // A block of the chain with a row, so its final time is kept.
    let root = bs[0].root();
    let info = chain_node::store::BlockInfo { root, parent: [0; 32], slot: 1, height: 1, day: day0() };
    let mut row = IndexBlock::from_body(&info, &Default::default(), 0);
    row.credits = vec![([1; 32], 1)];
    row.executed = true;
    reads.index().write().unwrap().kept(row).unwrap();
    let f = Finalization {
        finalized: vec![root],
        pruned: vec![],
        sealed: vec![],
        dropped: vec![],
        let_go: Default::default(),
        synced: None,
    };
    <EngineIndex as IndexPort<Eng>>::finalized(&mut ix, c.chain(), &f);
    let head_time = clock().slot_start(2);
    assert_eq!(chain_node::read::ports::final_time(c.chain()), head_time, "the head's slot start");
    assert_eq!(reads.index().read().unwrap().final_ms(&root), Some(head_time));
    assert!(head_time > 0 && head_time < now, "the chain's time, not this node's clock");
}

/// The read's next payout over the real driver and read port is
/// chain-exec's over the same block's state, at every head of the test
/// chain's 24 blocks across its day boundaries; and each payout predicted
/// while something vests is paid on the predicted day by the predicted
/// amount.
#[test]
fn the_reads_next_payout_is_chain_execs_and_its_day_pays() {
    use chain_tx::rules::DAY_MS;
    let s = schedule();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let me = chain.list(day0())[0];
    let n = 24u64;
    let (mut bs, mut states) = (Vec::new(), Vec::new());
    for slot in 1..=n {
        let b = chain.build(slot, Body::default());
        chain.apply(&b);
        states.push(chain.state.fork());
        bs.push(b);
    }
    let (mut c, reads, _) = core(&chain, clock().slot_start(n + 1) + 1);
    let mut predictions: Vec<(u64, u32, u32, u128)> = Vec::new();
    let (mut prev_fin, mut prev_spendable, mut paid_checked, mut some) = (None, 0u128, 0, 0);
    for (i, b) in bs.iter().enumerate() {
        let slot = i as u64 + 1;
        push(&c, b);
        c.pass();
        let read = reads.latest().unwrap();
        assert_eq!(read.head.slot, slot);
        let acc = read.accounts.first().unwrap();
        let rules = s.rules_at(slot).unwrap();
        let want = chain_exec::awards::next_payout(&states[i], rules, &me.account).unwrap();
        let got = acc.next_payout.map(|p| (p.day, p.first_day, p.last_day, p.expected));
        assert_eq!(got, want.map(|p| (p.day, p.first_day, p.last_day, p.expected)), "slot {slot}");
        some += usize::from(got.is_some());
        // The block whose walk finishes a predicted last day pays it: on
        // the predicted day, by the predicted amount.
        let cur = chain_exec::awards::settle_cursor(&states[i]).unwrap();
        let block_day = u32::try_from(read.head.time_ms / DAY_MS).unwrap();
        if prev_fin.is_some_and(|f| f != cur.finished_day) {
            for (at, day, last, amount) in predictions.iter().filter(|p| p.2 <= cur.finished_day) {
                assert_eq!(block_day, *day, "slot {slot}: predicted at slot {at} to pay {last} on day {day}");
                assert_eq!(acc.spendable - prev_spendable, *amount, "slot {slot}: the amount predicted at slot {at}");
                paid_checked += 1;
            }
            predictions.retain(|p| p.2 > cur.finished_day);
        }
        prev_fin = Some(cur.finished_day);
        prev_spendable = acc.spendable;
        if let (Some(p), true) = (acc.next_payout, acc.vesting > 0) {
            let v = chain_econ::vesting::Vesting::new(rules.vest_divisor, rules.vest_dust).unwrap();
            let amount = chain_node::read::payout::payout_amount(&acc.buckets, p.first_day, p.last_day, &v);
            predictions.retain(|q| q.0 != slot);
            predictions.push((slot, p.day, p.last_day, amount));
        }
    }
    assert!(some > 0 && paid_checked > 0, "the chain reached a next payout ({some}) and paid one ({paid_checked})");
}
