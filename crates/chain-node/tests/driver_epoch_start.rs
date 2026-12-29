//! The proposer's turn at an epoch's first slot, where fork choice's tick
//! pulls up the unrealized checkpoints and the engine finalizes: the engine
//! on chain-block's test chain, through the real fork choice, its store's
//! commit of each finalized block made to cost time on the test's clock
//! (`driver_common::Logged::on_commit`), as a slow disk's syncs do.
//!
//! The test chain has two slots an epoch and four a day, and its first block
//! is at slot 5. From slot 8 on, each block carries every committee's vote
//! of the slot before it, so epochs 6, 7 and 8 are justified in turn (a
//! day's votes count for FFG from the next day's roster on, whose fix marks
//! the accounts that voted active) and, at epoch 10's first slot, slot 20,
//! the tick finalizes epoch 6's checkpoint, block 12: blocks 5 to 12 commit
//! at once.
//!
//! - The finalize waits for the turn: the block goes out first, and by the
//!   pass's end the engine's base is fork choice's finalized block.
//! - A turn late for its own build says so in its times.
//! - A crash after any write of that pass, inside the held finalize too:
//!   the restart finalizes to fork choice's written checkpoint, and the
//!   node goes on.
//! - A head moved to another branch on the old base stays, with its state,
//!   through the finalize that prunes the old head's branch.
//! - A block on a branch the tick pruned, judged before the held finalize,
//!   is refused and let go, and the finalize still runs.

mod driver_common;

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use chain_block::roots::proposal_digest;
use chain_block::testing::{genesis, sched, sign, Body, Chain as TestChain, Keyed, Owned, NID};
use chain_block::votes::SigSum;
use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::{committees, randao, RosterEntry};
use chain_node::driver::clock::Time;
use chain_node::driver::duties::{Duties, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::{Caps, Peer, Pushed, Received, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, SyncPort};
use chain_node::driver::proposer::{HeldPieces, Note, Proposer, Publish, StepTime};
use chain_node::driver::run::Pass;
use chain_node::driver::snapshot::Run;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::{ChainCheckpoint, ChainVote, SlotClock};
use chain_node::store::Store;
use chain_tx::consensus::{CommitteeAggregate, VoteItem};
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, OnCommit, SetTime, Write};

type Eng = Engine<Logged, Peer>;

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// The stand-in's group law (`testing::sign`): signatures over one digest
/// add their key sums.
struct KeyedSum;

impl SigSum for KeyedSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        let first = sigs.first()?;
        let mut total = 0u128;
        for s in sigs {
            if s[..32] != first[..32] || s[48..] != [0u8; 48] {
                return None;
            }
            total = total.wrapping_add(u128::from_be_bytes(s[32..48].try_into().unwrap()));
        }
        (total != 0).then(|| {
            let mut out = [0u8; 96];
            out[..32].copy_from_slice(&first[..32]);
            out[32..48].copy_from_slice(&total.to_be_bytes());
            out
        })
    }
}

/// A roster key's signer under the stand-in BLS.
struct TestKey(RosterEntry);

impl KeySigner for TestKey {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        Ok(sign(&randao::digest(&NID, epoch), &[(&self.0.pubkey, 1)]))
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        Ok(sign(&proposal_digest(&NID, slot, root), &[(&self.0.pubkey, 1)]))
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        Ok(sign(&vote.digest(&NID), &[(&self.0.pubkey, 1)]))
    }
}

/// Sync as a stub whose follow state the test sets.
struct Follows(Arc<Mutex<Follow>>);

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(self.0.lock().unwrap().clone());
    }
}

/// The vote pieces the node holds: none, their read in a build costing
/// `ms` on the test's clock, as a build's VOTES work does.
struct SlowPieces(Arc<SetTime>, u64);

impl HeldPieces for SlowPieces {
    fn pieces(&self) -> Vec<CommitteeAggregate> {
        self.0.ms.fetch_add(self.1, Ordering::SeqCst);
        Vec::new()
    }
}

/// The network's block topic, as the order of what happened: each own
/// block published, among the store's commits.
/// What happened, in order ([`Rig::events`]).
type Events = Arc<Mutex<Vec<&'static str>>>;

struct Sent(Events);

impl Publish for Sent {
    fn publish(&mut self, _: &[u8]) {
        self.0.lock().unwrap().push("publish");
    }
}

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

/// Slot 20's `blockSendMs`.
fn send_20() -> u64 {
    u64::from(schedule().rules_at(20).unwrap().block_send_ms)
}

/// Every committee's vote of `slot` for the chain's head, as `vote_all`
/// makes it, with the source the next block counts it under (8.3, 8.4):
/// the head state's `currJustified`. That is `currJustified` for a block of
/// the vote's own epoch, and `prevJustified` after the epoch processing of
/// the next epoch's first block, which is the same checkpoint.
fn votes_of(c: &TestChain, slot: u64) -> VoteItem {
    let mut v = c.vote_all(slot, c.root);
    let fin: Finality = chain_exec::typed::get(&c.state, &chain_state::keys::finality()).unwrap();
    v.vote.source = fin.curr_justified;
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    let members = committees::of_slot(&c.state, &cx, slot).unwrap().members;
    let list = c.list((c.sched.slot_start_ms(slot).unwrap() / DAY_MS) as u32);
    let counted: Vec<(&[u8; 48], u16)> = members.iter().flatten().map(|&i| (&list[i as usize].pubkey, 1)).collect();
    v.signature = sign(&v.vote.digest(&NID), &counted);
    v
}

/// The test chain's blocks at slots 5 to 19, the first on the anchor, each
/// other on the last, each from slot 9 on carrying every committee's vote
/// of the slot before. The votes of the chain's third day (slots 8 to 11)
/// add no FFG weight: that day's roster, fixed at 12:00 the day before,
/// holds every account inactive, none having voted. They make the accounts
/// active from the fourth day's roster on. Each state's Finality, as 8.4's
/// epoch processing makes it:
/// - block 16 (epoch 8's first) justifies epoch 6 (block 12) from the votes
///   of slots 12 and 13, source epoch 0;
/// - block 18 (epoch 9's first) justifies epoch 7 (block 14), source epoch
///   0, nothing finalized yet;
/// - block 18's unrealized pair, epoch 9 ended at its post-state, justifies
///   epoch 8 (block 16) from slots 16's and 17's votes, source epoch 6, and
///   finalizes epoch 6 by the first rule (epochs 6 to 8 justified, epoch 6
///   the previous justified, 3 epochs back); block 19's pair is the same.
///
/// Fork choice takes that pair at epoch 10's first slot, 20.
fn chain_to_19() -> (TestChain, Vec<Owned>) {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut out = Vec::new();
    for slot in 5..=19 {
        let votes = if slot > 8 { vec![votes_of(&c, slot - 1)] } else { Vec::new() };
        let b = c.build(slot, Body { votes, ..Body::default() });
        c.apply(&b);
        out.push(b);
    }
    (c, out)
}

struct Rig {
    core: Core<Eng>,
    time: Arc<SetTime>,
    follow: Arc<Mutex<Follow>>,
    notes: Arc<Mutex<Vec<Note>>>,
    /// What happened, in order: "publish" for each own block sent,
    /// "commit" for each finalized block's commit.
    events: Events,
}

/// What the rig's stand-ins cost on the test's clock: each finalized
/// block's commit, and a build's read of the vote pieces.
#[derive(Clone, Copy, Default)]
struct Costs {
    commit_ms: u64,
    pieces_ms: u64,
}

/// A driver on a new engine with the proposer duty for `keys`, reading the
/// clock after its build, its clock at `now_ms`, trusted, and sync saying
/// it catches up.
fn rig(keys: Vec<RosterEntry>, now_ms: u64, costs: Costs) -> Rig {
    let s = schedule();
    let time = SetTime::at(now_ms, true);
    let events = Events::default();
    let mut engine = Engine::from_anchor(Logged::new(), &genesis(&s), s, Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    // The hook goes on after the anchor's own commit: only the finalized
    // blocks' commits cost time.
    let (t, e, ms) = (time.clone(), events.clone(), costs.commit_ms);
    engine.store_mut().on_commit = OnCommit(Some(Arc::new(move |_: &B32| {
        t.ms.fetch_add(ms, Ordering::SeqCst);
        e.lock().unwrap().push("commit");
    })));
    rig_on(engine, Open::default(), keys, time, events, costs.pieces_ms)
}

/// The rig around `engine`, as its open left it (`open`).
fn rig_on(engine: Eng, open: Open, keys: Vec<RosterEntry>, time: Arc<SetTime>, events: Events, pieces_ms: u64) -> Rig {
    let s = schedule();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        Arc::new(NoDays),
        Arc::new(KeyedSum),
        Arc::new(SlowPieces(time.clone(), pieces_ms)),
        Box::new(Sent(events.clone())),
        notes.clone(),
    )
    .with_clock(time.clone() as Arc<dyn Time>);
    let signer = Signer::new(keys.into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect::<Vec<_>>());
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports =
        Ports { duties: Some(Box::new(duties)), sync: Some(Box::new(Follows(follow.clone()))), ..Ports::default() };
    let core = Core::new(engine, genesis(&s).root, open, clock(), time.clone(), ports, Caps::default());
    // The node has written the chain signers' resume floor: duties may sign.
    core.inboxes().floor_loaded();
    Rig { core, time, follow, notes, events }
}

/// Block `b` from a peer of its own, received at `at_ms`: the inbox holds
/// at most 8 copies a peer at a time.
fn push_at(c: &Core<Eng>, b: &Owned, at_ms: u64) {
    let slot = b.block.header.slot;
    let r = Received { bytes: b.block.encode(), received_ms: at_ms, ticket: None };
    let pushed = c.inboxes().blocks.push(Peer::Net(format!("peer {slot} {:02x}", b.root()[0])), r);
    assert!(matches!(pushed, Pushed::Queued), "slot {slot}");
}

/// The rig before its turn at slot 20, the chain's blocks, and the keys.
struct At20 {
    r: Rig,
    bs: Vec<Owned>,
    keys: Vec<RosterEntry>,
}

/// The node holds every key, so slot 20's proposer key among them. The
/// chain to block 19 comes in while it catches up, in slot 19, and the
/// blocks `early`, sent ahead of their slot; it follows; 1 s before slot 20
/// its step is computed ahead on block 19. The clock is then 1 ms into slot
/// 20, before that pass: fork choice's tick in it finalizes epoch 6's
/// checkpoint, block 12, and the turn's proposer is the node.
fn at_slot_20(costs: Costs, early: &[Owned]) -> At20 {
    let (chain, bs) = chain_to_19();
    let day = (chain.sched.slot_start_ms(20).unwrap() / DAY_MS) as u32;
    let keys = chain.list(day).to_vec();
    let mut r = rig(keys.clone(), clock().slot_start(19) + 1, costs);
    // The first pass starts fork choice; then the blocks, and the rosters
    // fork choice asks for.
    r.core.pass();
    for b in &bs {
        push_at(&r.core, b, clock().slot_start(b.block.header.slot));
    }
    for b in early {
        push_at(&r.core, b, clock().slot_start(19) + 2);
    }
    r.core.pass();
    r.core.pass();
    *r.follow.lock().unwrap() = Follow::Following;
    let p = r.core.pass();
    let ch = r.core.choice().unwrap();
    // The block a root is, by its slot, for the messages.
    let slot_of = |root: Option<B32>| root.and_then(|x| bs.iter().position(|b| b.root() == x)).map(|i| i + 5);
    let s = &p.snapshot;
    let seen = format!(
        "head at slot {:?}; fork choice: justified {:?}, finalized {:?}, unrealized ({:?}, {:?}); counts {:?}; \
         refusals {:?}",
        slot_of(ch.head()),
        ch.fc().justified(),
        ch.fc().finalized(),
        ch.fc().unrealized_justified(),
        ch.fc().unrealized_finalized(),
        s.counts,
        s.refusals
    );
    assert_eq!(ch.head(), Some(bs[14].root()), "block 19 is the head: {seen}");
    let (fin, uf) = (ch.fc().finalized(), ch.fc().unrealized_finalized());
    assert_eq!(fin.epoch, 0, "nothing finalized before slot 20: {seen}");
    assert_eq!(uf, epoch_6(&bs), "block 19's unrealized finalized checkpoint: {seen}");
    r.time.set(clock().slot_start(20) - 1_000);
    r.core.pass();
    assert!(r.notes.lock().unwrap().contains(&Note::Ahead { slot: 20 }), "{:?}", r.notes.lock().unwrap());
    assert!(r.events.lock().unwrap().is_empty(), "{:?}", r.events.lock().unwrap());
    r.notes.lock().unwrap().clear();
    r.time.set(clock().slot_start(20) + 1);
    At20 { r, bs, keys }
}

/// The turn's note at `slot`.
fn turn(notes: &[Note], slot: u64) -> Note {
    notes
        .iter()
        .find(|n| matches!(n, Note::Late { slot: s, .. } | Note::Proposed { slot: s, .. } if *s == slot))
        .cloned()
        .unwrap_or_else(|| panic!("no turn noted at slot {slot}: {notes:?}"))
}

/// Epoch 6's checkpoint, block 12.
fn epoch_6(bs: &[Owned]) -> ChainCheckpoint {
    ChainCheckpoint { epoch: 6, root: bs[7].root() }
}

fn read_record(core: &mut Core<Eng>) -> Option<Vec<u8>> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let command = chain_node::read::ports::finalized_record_command(Box::new(move |v| {
        tx.try_send(v).unwrap();
    }));
    assert!(matches!(core.inboxes().api.push(Peer::Own, command), Pushed::Queued));
    core.pass();
    rx.try_recv().unwrap()
}

fn snapshot(engine: &Eng) -> chain_node::read::ChainRead {
    let mut index = chain_node::store::index::Index::in_memory();
    chain_node::read::ports::reconcile(&mut index, engine).unwrap();
    chain_node::read::ChainRead::build(
        engine,
        Arc::new(schedule()),
        Arc::new(vec![]),
        Arc::new(std::sync::RwLock::new(index)),
        None,
        None,
        clock().slot_start(20),
    )
    .unwrap()
}

fn evidence(
    core: &mut Core<Eng>,
    read: chain_node::read::ChainRead,
    from: u64,
    limit: u64,
) -> Option<chain_node::read::evidence::Page> {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let command = chain_node::read::ports::evidence_command(
        Arc::new(read),
        from,
        limit,
        Box::new(move |v| {
            assert!(tx.try_send(v).is_ok());
        }),
    );
    assert!(matches!(core.inboxes().api.push(Peer::Own, command), Pushed::Queued));
    core.pass();
    rx.try_recv().unwrap()
}

#[test]
fn evidence_blocks_follow_one_head_across_the_finalized_boundary() {
    let At20 { mut r, bs, .. } = at_slot_20(Costs::default(), &[]);
    let stale = snapshot(r.core.chain());
    r.core.pass();
    assert!(evidence(&mut r.core, stale, 1, 1).is_none());
    let engine = r.core.chain();
    let record = engine.finalized_record().unwrap().unwrap();
    let height = record.header.height;
    let head = engine.tree().head();
    let tip = snapshot(engine).head.height;
    let mut read = |from, limit| {
        let s = snapshot(r.core.chain());
        evidence(&mut r.core, s, from, limit)
    };
    assert!(read(height, 17).is_none());
    assert!(read(0, 1).is_none());
    let early = read(height - 1, 1).unwrap();
    assert_eq!(early.blocks, [bs[6].block.encode()]);
    assert_eq!(early.checked(height - 1, 1), Some(record.clone()));
    let page = read(height - 1, 16).unwrap();
    assert_eq!(page.tip_root, head);
    assert_eq!(page.tip_height, tip);
    assert_eq!(page.blocks[0], bs[6].block.encode());
    assert_eq!(page.blocks[1], bs[7].block.encode());
    assert_eq!(page.blocks[2], bs[8].block.encode());
    assert_eq!(page.checked(height - 1, 16), Some(record.clone()));
    let empty = read(tip + 1, 1).unwrap();
    assert!(empty.blocks.is_empty());
    assert_eq!(empty.checked(tip + 1, 1), Some(record));
}

#[test]
fn state_exports_follow_the_realized_checkpoint_and_its_selected_descendants() {
    use chain_node::read::evidence::{SnapshotError, SnapshotRequest};
    use chain_state::{keys, StateProof};

    let At20 { mut r, bs, .. } = at_slot_20(Costs::default(), &[]);
    let stale = snapshot(r.core.chain());
    r.core.pass();
    let record = r.core.chain().finalized_record().unwrap().unwrap();
    let key = keys::finality();
    let read = |core: &mut Core<Eng>, view, i: usize| {
        let h = &bs[i].block.header;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let command = chain_node::read::ports::snapshot_command(
            Arc::new(view),
            SnapshotRequest { height: h.height, root: h.block_root(), keys: vec![key.clone()], day: None },
            Box::new(move |v| assert!(tx.try_send(v).is_ok())),
        );
        assert!(matches!(core.inboxes().api.push(Peer::Own, command), Pushed::Queued));
        core.pass();
        rx.recv_timeout(std::time::Duration::from_secs(3)).unwrap()
    };
    assert_eq!(read(&mut r.core, stale, 7), Err(SnapshotError::Unavailable));
    let mut open = |i| {
        let view = snapshot(r.core.chain());
        read(&mut r.core, view, i)
    };
    // This early rule has no undo journal below the durable checkpoint.
    assert_eq!(open(6), Err(SnapshotError::Pruned));
    let durable = open(7).unwrap();
    assert_eq!(durable.block, bs[7].block.encode());
    assert_eq!(record.membership(&key, &durable.proofs[0]), Some(true));
    let held = open(8).unwrap();
    assert_eq!(held.block, bs[8].block.encode());
    let proof = StateProof::decode(&held.proofs[0]).unwrap();
    proof.verify(&bs[8].block.header.block_root()).unwrap();
    assert!(proof.verify(&record.root).is_err());
}

#[test]
fn finalized_record_requires_the_store_and_the_heads_realized_checkpoint() {
    let At20 { mut r, bs, .. } = at_slot_20(Costs::default(), &[]);
    // Slot 19 has only the unrealized pair. Slot 20 commits the checkpoint
    // and its new block processes the epoch.
    assert!(r.core.chain().finalized_record().unwrap().is_none());
    r.core.pass();
    let engine = r.core.chain();
    let record = engine.finalized_record().unwrap().unwrap();
    assert_eq!(record.epoch, 6);
    assert_eq!(record.root, epoch_6(&bs).root);
    assert_eq!(record.time_ms, clock().slot_start(12));
    assert_eq!(record.header, bs[7].block.header);
    assert_eq!(record.commitment.hash(), record.header.state_commitment);
    assert_eq!(record.commitment.app_state_root, engine.store().finalized_state().roots().0);
    let bytes = record.encode();
    assert_eq!(&bytes[..8], &6u64.to_be_bytes());
    assert_eq!(&bytes[8..16], &clock().slot_start(12).to_be_bytes());
    assert_eq!(&bytes[16..48], &epoch_6(&bs).root);
    assert_eq!(bytes[48..bytes.len() - 576], bs[7].block.header.encode());
    assert_eq!(bytes[bytes.len() - 576..], record.commitment.words().concat());
    assert_eq!(engine.finalized_record().unwrap().unwrap().encode(), bytes);

    let head = engine.tree().head_state();
    let read = |header, fields| chain_block::finalized::record(head, engine.sched(), header, fields);
    assert!(read(&bs[8].block.header, &record.commitment).is_none());
    let mut wrong = record.commitment.clone();
    wrong.app_state_root[0] ^= 1;
    assert!(read(&record.header, &wrong).is_none());
    assert_eq!(read_record(&mut r.core), Some(bytes));
}

#[test]
fn the_epochs_finalize_waits_for_the_turn() {
    // Each of the 8 commits costs a quarter of the send time, twice the
    // send time in all. The finalize the tick orders waits for the duties:
    // the build ends 1 ms into the slot, the block goes out before the
    // first commit, and by the pass's end the engine's base is fork
    // choice's finalized block, block 12, and its block the head.
    // Must-fail: at the times-only commit before this one (0.27.1's order),
    // the turn is Late, its times finalizing 8 blocks before the duties.
    let At20 { mut r, bs, .. } = at_slot_20(Costs { commit_ms: send_20() / 4, pieces_ms: 0 }, &[]);
    let p = r.core.pass();
    assert_eq!(p.snapshot.run, Run::Running);
    let notes = r.notes.lock().unwrap().clone();
    let Note::Proposed { root, times, .. } = turn(&notes, 20) else { panic!("{notes:?}") };
    assert_eq!((times.began_ms, times.checked_ms, times.sent_ms), (1, Some(1), Some(1)), "{times:?}");
    assert_eq!((times.pass.finalized, times.step), (0, Some(StepTime::Ahead)), "nothing finalized first: {times:?}");
    let mut order = vec!["publish"];
    order.extend(["commit"; 8]);
    assert_eq!(*r.events.lock().unwrap(), order, "the block went out before the finalize");
    let fin = r.core.choice().unwrap().fc().finalized();
    assert_eq!(fin, epoch_6(&bs));
    let tree = r.core.chain().tree();
    assert_eq!(tree.base().root, fin.root, "the engine's base is fork choice's finalized block");
    assert_eq!(tree.head(), root, "its block is the head");
    assert_eq!(r.core.chain().store().finalized().map(|f| f.root), Some(fin.root));
}

#[test]
fn a_turn_late_for_its_build_says_so_in_its_times() {
    // A build whose read of the vote pieces takes the send time: Late,
    // nothing signed, its times saying the step was ready ahead, nothing
    // finalized before the duties, and the check 1 + send ms into the slot.
    // The held finalize still runs after the duties.
    let send = send_20();
    let At20 { mut r, bs, .. } = at_slot_20(Costs { commit_ms: 1, pieces_ms: send }, &[]);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let Note::Late { times, .. } = turn(&notes, 20) else { panic!("{notes:?}") };
    assert_eq!((times.send_ms, times.began_ms, times.step), (send, 1, Some(StepTime::Ahead)), "{times:?}");
    assert!(times.build.is_some() && times.pass.plan.is_none() && times.pass.finalized == 0, "{times:?}");
    assert_eq!((times.checked_ms, times.sent_ms), (Some(1 + send), None), "{times:?}");
    assert_eq!(*r.events.lock().unwrap(), ["commit"; 8], "nothing published; the finalize ran");
    assert_eq!(r.core.chain().tree().base().root, bs[7].root());
    // Fork choice has committed the block but no new head processed epoch 10.
    assert!(r.core.chain().finalized_record().unwrap().is_none());
    assert!(read_record(&mut r.core).is_none());
    let current = snapshot(r.core.chain());
    assert!(evidence(&mut r.core, current, 1, 2).is_none());
}

#[test]
fn a_crash_after_any_write_of_the_held_pass_restarts_finalized() {
    // (iii), after every write the slot-20 pass made: fork choice's write
    // at the tick, the own block's, and each of the held finalize's commits
    // and writes after them. The own block is kept before the first commit.
    // A crash after the tick's write and before the finalize ends leaves
    // fork choice's write ahead of the store's finalized block, as a crash
    // inside a finalize does: the restart's open replays the blocks above
    // the store's finalized one, fork choice restores epoch 6 finalized,
    // and the engine's catch-up at the start finalizes to it. A crash
    // before the tick's write restarts with fork choice as it was written,
    // nothing finalized: its restore sets its clock to the restart's time
    // and pulls up nothing. After each restart's first pass the engine's
    // base is fork choice's finalized block, as is the store's finalized
    // block. The node then follows and makes its block at slot 21 on the
    // head, block 20 when its write was made, else block 19; after the
    // crash before the tick's write, that block's own checkpoints finalize
    // epoch 6. By slot 21 every restart has fork choice and the engine
    // finalized at block 12. Must-fail: no finalize at the start, when the
    // base stays behind after a crash inside the finalize or after the own
    // block.
    let At20 { mut r, bs, keys } = at_slot_20(Costs::default(), &[]);
    let n0 = r.core.chain().store().writes.len();
    r.core.pass();
    let export = r.core.chain().finalized_record().unwrap().unwrap().encode();
    let notes = r.notes.lock().unwrap().clone();
    let Note::Proposed { root: own, .. } = turn(&notes, 20) else { panic!("{notes:?}") };
    let log = r.core.chain().store().clone();
    let writes = &log.writes[n0..];
    let block = writes.iter().position(|w| *w == Write::Block(own)).expect("the own block's write");
    let commit = writes.iter().position(|w| matches!(w, Write::Commit(_))).expect("the finalize's commits");
    assert!(block < commit, "the own block is kept before the finalize: {writes:?}");
    assert_eq!(writes.iter().filter(|w| matches!(w, Write::Commit(_))).count(), 8, "{writes:?}");
    let s = schedule();
    let anchor = genesis(&s).root;
    for n in n0..=log.writes.len() {
        let disk = log.crash_after(n);
        let ahead = disk.saved().is_some_and(|x| x.finalized == epoch_6(&bs));
        let behind = disk.finalized().map(|f| f.root) != Some(bs[7].root());
        let last = n.checked_sub(1).and_then(|i| log.writes.get(i));
        let at = format!("after write {n}, {last:?}: fork choice's write ahead {ahead}, the store behind {behind}");
        let (e, opened) = Engine::open(disk, &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays), Peer::Own)
            .unwrap_or_else(|e| panic!("the open {at}: {e}"));
        let time = SetTime::at(clock().slot_start(20) + 2, true);
        let mut back = rig_on(e, opened.into(), keys.clone(), time, Events::default(), 0);
        let p = back.core.pass();
        assert_eq!(p.snapshot.run, Run::Running, "{at}");
        let fin = back.core.choice().unwrap().fc().finalized();
        let fin_root = if fin.root == [0; 32] { anchor } else { fin.root };
        if ahead {
            assert_eq!(fin, epoch_6(&bs), "{at}");
        } else {
            assert!(!log.writes[n0..n].contains(&Write::Saved), "behind only before the tick's write: {at}");
            assert_eq!(fin.epoch, 0, "{at}");
        }
        let tree = back.core.chain().tree();
        assert_eq!(tree.base().root, fin_root, "the engine's base is fork choice's finalized block {at}");
        assert_eq!(back.core.chain().store().finalized().map(|f| f.root), Some(fin_root), "{at}");
        let head = if n > n0 + block { own } else { bs[14].root() };
        assert_eq!(tree.head(), head, "the head {at}");
        *back.follow.lock().unwrap() = Follow::Following;
        back.core.pass();
        back.time.set(clock().slot_start(21) + 1);
        back.core.pass();
        // After a crash before the tick's write, the block's own
        // checkpoints finalize epoch 6 (its slot processing ran epoch 9's),
        // and fork choice asks the roster of its new justified checkpoint:
        // the next pass gives it, and the head. Either way the engine
        // finalizes with fork choice.
        back.core.pass();
        let notes = back.notes.lock().unwrap().clone();
        let Note::Proposed { root: next, .. } = turn(&notes, 21) else { panic!("{at}: {notes:?}") };
        let tree = back.core.chain().tree();
        assert_eq!((tree.head(), tree.get(&next).map(|h| h.record.parent)), (next, Some(head)), "it goes on {at}");
        assert_eq!(back.core.choice().unwrap().fc().finalized(), epoch_6(&bs), "{at}");
        assert_eq!(tree.base().root, bs[7].root(), "the engine's base at slot 21 {at}");
        assert_eq!(back.core.chain().finalized_record().unwrap().unwrap().encode(), export, "{at}");
        assert_eq!(read_record(&mut back.core).as_deref(), Some(export.as_slice()), "{at}");
        let current = snapshot(back.core.chain());
        let page = evidence(&mut back.core, current, bs[7].block.header.height, 2).unwrap();
        assert_eq!(page.record, export, "{at}");
        assert_eq!(page.blocks, [bs[7].block.encode(), bs[8].block.encode()], "{at}");
    }
}

#[test]
fn a_head_moved_on_the_old_base_stays_through_the_held_finalize() {
    // SHOULD-FIX 3's order, as the held pass makes it on the engine: a head
    // move to another branch while the base is the old one, then the
    // finalize, which prunes the old head's branch. The head moves from
    // block a (slot 13, on block 11, off block 12's chain) to block 19:
    // `set_head` builds block 19's state from the old base, the anchor.
    // The finalize to block 12 lets a go and keeps the head where it is,
    // its state block 19's as the test chain has it.
    //
    // Through fork choice's tick this order has a pruned old head only on
    // two conflicting justified checkpoints: the head always descends from
    // fork choice's justified checkpoint, and a finalized checkpoint the
    // tick pulls up is an ancestor of every justified checkpoint of its
    // own history, so a head pruned by it needs another justified
    // checkpoint off that history (a third of the weight voting twice).
    let (chain, bs) = chain_to_19();
    let s = schedule();
    let mut fork = TestChain::anchored(s.clone(), genesis(&s));
    for b in &bs[..7] {
        fork.apply(b);
    }
    let a = fork.build(13, Body::default());
    let At20 { r, bs, .. } = at_slot_20(Costs::default(), std::slice::from_ref(&a));
    let mut e = r.core.into_chain();
    assert!(e.tree().holds(&a.root()), "a is held");
    e.set_head(&a.root()).expect("the head on a");
    assert_eq!(e.tree().head(), a.root());
    e.set_head(&bs[14].root()).expect("the head moved to block 19 on the old base");
    assert_eq!(e.tree().base().root, genesis(&s).root, "the old base");
    let f = e.finalize(&bs[7].root()).expect("the held finalize");
    assert_eq!(f.finalized.len(), 8, "blocks 5 to 12");
    assert!(f.pruned.contains(&a.root()), "a pruned: {:?}", f.pruned);
    let tree = e.tree();
    assert_eq!((tree.base().root, tree.head()), (bs[7].root(), bs[14].root()), "the head stays");
    assert!(!tree.holds(&a.root()));
    assert_eq!(tree.head_state().entries().unwrap(), chain.state.entries().unwrap(), "block 19's state");
}

#[test]
fn a_block_on_a_branch_the_tick_pruned_is_refused_and_the_finalize_still_runs() {
    // (iv): block x, slot 20's on block 11, comes early, in slot 19, and is
    // held for its slot. At slot 20 the tick finalizes block 12, pruning
    // block 11 from fork choice; slot_began judges x before the held
    // finalize, on block 11, which the engine still holds. Fork choice
    // refuses it and the engine lets it go; the turn makes its block, and
    // the held finalize runs.
    let (_, bs) = chain_to_19();
    let s = schedule();
    let mut fork = TestChain::anchored(s.clone(), genesis(&s));
    for b in &bs[..7] {
        fork.apply(b);
    }
    let x = fork.build(20, Body::default());
    let At20 { mut r, bs, .. } = at_slot_20(Costs::default(), std::slice::from_ref(&x));
    let p = r.core.pass();
    assert_eq!(p.snapshot.run, Run::Running);
    assert_eq!(p.snapshot.counts.refused, 1, "fork choice refused x: {:?}", p.snapshot.counts);
    let notes = r.notes.lock().unwrap().clone();
    assert!(matches!(turn(&notes, 20), Note::Proposed { .. }), "{notes:?}");
    let tree = r.core.chain().tree();
    assert!(tree.get(&x.root()).is_none(), "x let go");
    assert_eq!(tree.base().root, bs[7].root(), "the held finalize ran");
    assert_eq!(r.core.choice().unwrap().fc().finalized(), epoch_6(&bs));
}
