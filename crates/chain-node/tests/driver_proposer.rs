//! The proposer duty on the engine itself (`driver::proposer`): chain-block's
//! test chain's blocks through the real import and fork choice, and the
//! node's own block at its slot.
//!
//! - at a slot whose proposer is one of the node's keys, the node builds on
//!   the head, signs, publishes and imports its block, which fork choice
//!   takes as the head, and a peer judging its bytes finds it valid;
//! - the vote pieces it holds go into the block's VOTES;
//! - a slot of another key, and an untrusted clock, build nothing.

mod driver_common;

use std::sync::{Arc, Mutex};

use chain_block::codec::Block;
use chain_block::roots::{block_root, proposal_digest};
use chain_block::testing::{genesis, sched, sign, Body, Chain as TestChain, Keyed, Owned, NID};
use chain_block::votes::SigSum;
use chain_exec::consensus::{committees, randao, RosterEntry};
use chain_node::driver::chain::DoubleProposal;
use chain_node::driver::duties::{Duties, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::TxList;
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer};
use chain_node::driver::ports::{Cx, Follow, HeadMove, Now, Pool, SyncPort, TxPort};
use chain_node::driver::proposer::{HeldPieces, Note, Proposer, Publish, StepTime};
use chain_node::driver::run::Pass;
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::shell::{Added, OwnEvent, OwnTx, Picked, Refused, Room};
use chain_node::sm::forkchoice::{ChainVote, Head, SlotClock};
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};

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

/// A roster key's signer under the stand-in BLS, which signs with the
/// public key alone.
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

struct Pieces(Vec<CommitteeAggregate>);

impl HeldPieces for Pieces {
    fn pieces(&self) -> Vec<CommitteeAggregate> {
        self.0.clone()
    }
}

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<Vec<u8>>>>);

impl Publish for Sent {
    fn publish(&mut self, bytes: &[u8]) {
        self.0.lock().unwrap().push(bytes.to_vec());
    }
}

type Eng = Engine<Logged, Peer>;

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

/// The test chain's blocks at slots 1 to `n`, each on the last.
fn blocks(n: u64) -> (TestChain, Vec<Owned>) {
    blocks_on(schedule(), n)
}

/// `blocks` on schedule `s`.
fn blocks_on(s: Schedule, n: u64) -> (TestChain, Vec<Owned>) {
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut out = Vec::new();
    for slot in 1..=n {
        let b = c.build(slot, Body::default());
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
    sent: Sent,
}

/// A pool that picks the same FAULTS items for every block, whatever the
/// room: the proposer must hold FAULTS' own cap itself.
struct FaultsPool(Vec<Vec<u8>>);

impl Pool<Eng> for FaultsPool {
    fn add_own(&mut self, _: &Eng, _: Now, _: Vec<u8>) -> Result<Added, Refused> {
        Err(Refused::new(chain_tx::codes::Reject::new(chain_tx::codes::PENDING_CAP)))
    }

    fn pick(&mut self, _: &Eng, _: Now, _: u64, _: &Room) -> Picked {
        Picked { faults: self.0.clone(), ..Picked::default() }
    }

    fn own_events(&mut self) -> Vec<OwnEvent> {
        Vec::new()
    }

    fn own(&self, _: &B32) -> Option<OwnTx> {
        None
    }
}

impl TxPort<Eng> for FaultsPool {
    fn pool(&mut self) -> &mut dyn Pool<Eng> {
        self
    }
    fn head(&mut self, _: &mut Cx<'_, Eng>, _: &HeadMove) {}
    fn tick(&mut self, _: &mut Cx<'_, Eng>) {}
    fn double_proposals(&mut self, _: &mut Cx<'_, Eng>, _: Vec<DoubleProposal>) {}
    fn lists(&mut self, _: &mut Cx<'_, Eng>, _: Vec<(Peer, TxList)>) {}
}

/// A driver on the engine with the proposer duty for `keys`, holding
/// `pieces`, its clock at `now_ms`, trusted, and sync saying it catches
/// up.
fn rig(keys: Vec<RosterEntry>, pieces: Vec<CommitteeAggregate>, now_ms: u64) -> Rig {
    rig_with(keys.into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect(), pieces, now_ms)
}

/// `rig` with these signers.
fn rig_with(signers: Vec<Box<dyn KeySigner>>, pieces: Vec<CommitteeAggregate>, now_ms: u64) -> Rig {
    rig_full(signers, pieces, now_ms, None)
}

/// `rig_with`, with `txs` as its pools when given.
fn rig_full(
    signers: Vec<Box<dyn KeySigner>>,
    pieces: Vec<CommitteeAggregate>,
    now_ms: u64,
    txs: Option<Box<dyn TxPort<Eng>>>,
) -> Rig {
    rig_all(schedule(), signers, pieces, now_ms, Arc::new(NoDays), txs, None)
}

/// `rig_with` on schedule `s`, whose clock is the logs'.
fn rig_on(s: Schedule, signers: Vec<Box<dyn KeySigner>>, pieces: Vec<CommitteeAggregate>, now_ms: u64) -> Rig {
    rig_days(s, signers, pieces, now_ms, Arc::new(NoDays))
}

/// `rig_on`, the proposer's own TDH days from `days`.
fn rig_days(
    s: Schedule,
    signers: Vec<Box<dyn KeySigner>>,
    pieces: Vec<CommitteeAggregate>,
    now_ms: u64,
    days: Arc<dyn Daily + Send + Sync>,
) -> Rig {
    rig_all(s, signers, pieces, now_ms, days, None, None)
}

/// The rig on schedule `s`: the proposer's own TDH days from `days`,
/// `txs` as its pools and `votes_ms` as its VOTES work's time when given.
fn rig_all(
    s: Schedule,
    signers: Vec<Box<dyn KeySigner>>,
    pieces: Vec<CommitteeAggregate>,
    now_ms: u64,
    days: Arc<dyn Daily + Send + Sync>,
    txs: Option<Box<dyn TxPort<Eng>>>,
    votes_ms: Option<u64>,
) -> Rig {
    let engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sent = Sent::default();
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        days,
        Arc::new(KeyedSum),
        Arc::new(Pieces(pieces)),
        Box::new(sent.clone()),
        notes.clone(),
    );
    let proposer = match votes_ms {
        Some(ms) => proposer.with_votes_time(ms),
        None => proposer,
    };
    let signer = Signer::new(signers);
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        txs,
        ..Ports::default()
    };
    let time = SetTime::at(now_ms, true);
    let anchor = genesis(&s).root;
    let core = Core::new(engine, anchor, Open::default(), clock(), time.clone(), ports, Caps::default());
    // The node has written the chain signers' resume floor: duties may sign.
    core.inboxes().floor_loaded();
    Rig { core, time, follow, notes, sent }
}

fn push(c: &Core<Eng>, b: &Owned) {
    let r = Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
    c.inboxes().blocks.push(Peer::Net("peer".into()), r);
}

/// Every key of the day's roster list.
fn every_key(c: &TestChain, slot: u64) -> Vec<RosterEntry> {
    let day = (c.sched.slot_start_ms(slot).unwrap() / chain_tx::rules::DAY_MS) as u32;
    c.list(day).to_vec()
}

/// The chain to block 4 through the driver, the clock in slot 5, while
/// sync says the node catches up, so the proposer has built nothing.
fn at_slot_5(
    keys: impl Fn(&TestChain) -> Vec<RosterEntry>,
    pieces: impl Fn(&TestChain) -> Vec<CommitteeAggregate>,
) -> (Rig, TestChain, Vec<Owned>) {
    at_ms(clock().slot_start(5) + 1, keys, pieces)
}

/// As `at_slot_5`, with these signers.
fn at_with(signers: Vec<Box<dyn KeySigner>>, pieces: Vec<CommitteeAggregate>) -> (Rig, TestChain, Vec<Owned>) {
    let (chain, bs) = blocks(4);
    let mut r = rig_with(signers, pieces, clock().slot_start(5) + 1);
    r.core.pass();
    for b in &bs {
        push(&r.core, b);
    }
    r.core.pass();
    (r, chain, bs)
}

/// As `at_slot_5`, with the pools `txs` gives over the chain.
fn at_slot_5_with(
    keys: impl Fn(&TestChain) -> Vec<RosterEntry>,
    pieces: impl Fn(&TestChain) -> Vec<CommitteeAggregate>,
    txs: impl Fn(&TestChain) -> Option<Box<dyn TxPort<Eng>>>,
) -> (Rig, TestChain, Vec<Owned>) {
    let (chain, bs) = blocks(4);
    let signers = keys(&chain).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect();
    let mut r = rig_full(signers, pieces(&chain), clock().slot_start(5) + 1, txs(&chain));
    r.core.pass();
    for b in &bs {
        push(&r.core, b);
    }
    let p = r.core.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[3].root())));
    (r, chain, bs)
}

/// As `at_slot_5`, the clock at `now_ms`.
fn at_ms(
    now_ms: u64,
    keys: impl Fn(&TestChain) -> Vec<RosterEntry>,
    pieces: impl Fn(&TestChain) -> Vec<CommitteeAggregate>,
) -> (Rig, TestChain, Vec<Owned>) {
    let (chain, bs) = blocks(4);
    let mut r = rig(keys(&chain), pieces(&chain), now_ms);
    // The first pass starts fork choice.
    r.core.pass();
    for b in &bs {
        push(&r.core, b);
    }
    let p = r.core.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[3].root())));
    assert!(r.notes.lock().unwrap().is_empty());
    (r, chain, bs)
}

/// Slot 4's vote for block 4, its committee 0's members all counting 1.
fn slot_4_piece(c: &TestChain) -> CommitteeAggregate {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    let members = committees::of_slot(&c.state, &cx, 4).unwrap().members;
    let vote = c.vote(4, 0, c.root).vote;
    let list = c.list((c.sched.slot_start_ms(4).unwrap() / chain_tx::rules::DAY_MS) as u32);
    let counted: Vec<(&[u8; 48], u16)> = members[0].iter().map(|&i| (&list[i as usize].pubkey, 1)).collect();
    CommitteeAggregate {
        vote,
        committee: 0,
        counts: vec![1; members[0].len()],
        signature: sign(&vote.digest(&NID), &counted),
    }
}

/// Sync says the node follows; the duties read it from the next pass.
fn follow(r: &mut Rig) {
    *r.follow.lock().unwrap() = Follow::Following;
    r.core.pass();
}

#[test]
fn the_node_proposes_at_its_slot_and_its_block_becomes_the_head() {
    let (mut r, chain, _) = at_slot_5(|c| every_key(c, 5), |_| vec![]);
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    // The build checks the reveal once and is answered from its verdicts
    // the second time its block's start asks.
    let Some(Note::Proposed { slot: 5, root, repairs: 0, bls_checks: 1, bls_checks_kept: 1, .. }) =
        notes.first().cloned()
    else {
        panic!("{notes:?}");
    };
    // Its bytes went out once, and they are the block whose root it signed.
    let sent = r.sent.0.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    let block = Block::decode(&sent[0]).unwrap();
    assert_eq!(block_root(&block.header), root);
    assert_eq!(block.header.proposer_key_id, chain.proposer(5).key_id);
    // Fork choice took it as the head, and a peer finds it valid.
    let p = r.core.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(root)));
    assert_eq!(r.core.chain().tree().head(), root);
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)));
    // Once a slot: later passes in slot 5 build nothing more.
    r.core.pass();
    assert_eq!(r.sent.0.lock().unwrap().len(), 1);
}

#[test]
fn a_build_whose_votes_time_is_up_carries_no_vote_and_is_valid() {
    // The VOTES work's wall-clock bound (`Proposer::with_votes_time`): at
    // 0 ms the time is up at the merge's first step, so the merge checks
    // nothing and the block goes without the piece the node holds, valid.
    // At the default time it carries it (the test below).
    let (chain, bs) = blocks(4);
    let signers = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect();
    let pieces = vec![slot_4_piece(&chain)];
    let mut r = rig_all(schedule(), signers, pieces, clock().slot_start(5) + 1, Arc::new(NoDays), None, Some(0));
    r.core.pass();
    for b in &bs {
        push(&r.core, b);
    }
    r.core.pass();
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    assert!(matches!(notes.first(), Some(Note::Proposed { slot: 5, votes: 0, .. })), "{notes:?}");
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)), "a valid block");
}

#[test]
fn the_pieces_it_holds_go_into_its_blocks_votes() {
    let (mut r, chain, _) = at_slot_5(|c| every_key(c, 5), |c| vec![slot_4_piece(c)]);
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    assert!(matches!(notes.first(), Some(Note::Proposed { slot: 5, votes: 1, .. })), "{notes:?}");
    // Past the reveal (the test above), the merge checks the vote once; the
    // FAULTS section's view and the block's run, which apply VOTES again,
    // ask the same and are answered from the build's verdicts: 2 checks
    // made of 5 asked.
    let Some(Note::Proposed { bls_checks, bls_checks_kept, .. }) = notes.first().cloned() else { unreachable!() };
    assert_eq!((bls_checks, bls_checks_kept), (2, 3), "{notes:?}");
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    let chain_block::frame::Verdict::Valid(a) = chain.judge(&owned) else { panic!("invalid") };
    assert!(!a.votes.first.is_empty());
}

#[test]
fn a_slot_of_another_key_and_an_untrusted_clock_build_nothing() {
    // The node holds every key but slot 5's proposer. It built nothing
    // while it caught up (at_slot_5); nor does it on an untrusted clock;
    // then the slot is another key's.
    let (mut r, _, _) = at_slot_5(
        |c| {
            let p = c.proposer(5).key_id;
            every_key(c, 5).into_iter().filter(|k| k.key_id != p).collect()
        },
        |_| vec![],
    );
    r.time.trust(false);
    follow(&mut r);
    r.core.pass();
    assert!(r.notes.lock().unwrap().is_empty(), "an untrusted clock signs nothing");
    r.time.trust(true);
    r.core.pass();
    assert_eq!(r.notes.lock().unwrap().clone(), [Note::NotOurs { slot: 5 }]);
    assert!(r.sent.0.lock().unwrap().is_empty());
}

/// Slot 5's `blockSendMs` on the test chain.
fn send_by_5() -> u64 {
    clock().slot_start(5) + u64::from(schedule().rules_at(5).unwrap().block_send_ms)
}

#[test]
fn a_slot_whose_pass_starts_past_its_send_time_gets_no_block() {
    // Late is worse than empty: past slot 5's blockSendMs the duty skips
    // the slot and signs nothing. Its note carries the turn's times: the
    // send time, the pass's start 1 ms past it, and no step, build or
    // check after it, since it was checked at the pass's start; nothing
    // finalized in the pass.
    let (mut r, _, _) = at_ms(send_by_5() + 1, |c| every_key(c, 5), |_| vec![]);
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let [Note::Late { slot: 5, times }] = notes.as_slice() else { panic!("{notes:?}") };
    let send = u64::from(schedule().rules_at(5).unwrap().block_send_ms);
    assert_eq!((times.send_ms, times.began_ms), (send, send + 1), "{times:?}");
    assert_eq!((times.step, times.build, times.checked_ms, times.sent_ms), (None, None, None, None), "{times:?}");
    assert_eq!(times.pass.finalized, 0, "{times:?}");
    assert!(r.sent.0.lock().unwrap().is_empty());
}

#[test]
fn the_step_is_computed_ahead_and_the_block_built_on_it_at_the_slot() {
    // LEAD_MS before slot 5 the duty computes its step on block 4; at the
    // slot it builds on it, and the block is the one it builds without the
    // step ahead.
    let lead = chain_node::driver::proposer::LEAD_MS;
    let (mut r, chain, _) = at_ms(clock().slot_start(5) - lead / 2, |c| every_key(c, 5), |_| vec![]);
    follow(&mut r);
    r.core.pass();
    // Slot 4's block is the head already.
    assert_eq!(r.notes.lock().unwrap().clone(), [Note::HeadPast { slot: 4 }, Note::Ahead { slot: 5 }]);
    r.time.set(clock().slot_start(5) + 1);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 5, root, times, .. }) = notes.get(2).cloned() else { panic!("{notes:?}") };
    // Its times say the step was ready ahead. With no clock to read after
    // the build, the check and the send take the pass's start, 1 ms into
    // the slot.
    assert_eq!(times.step, Some(StepTime::Ahead), "{times:?}");
    assert!(times.build.is_some(), "{times:?}");
    assert_eq!((times.began_ms, times.checked_ms, times.sent_ms), (1, Some(1), Some(1)), "{times:?}");
    let (mut fresh, _, _) = at_slot_5(|c| every_key(c, 5), |_| vec![]);
    follow(&mut fresh);
    fresh.core.pass();
    let again = fresh.notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 5, root: r2, times, .. }) = again.first() else { panic!("{again:?}") };
    assert_eq!(*r2, root);
    assert!(matches!(times.step, Some(StepTime::Now(_))), "computed in the turn: {times:?}");
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)));
}

/// A roster key's signer that keeps one proposal record a slot, shared
/// across restarts: another root for a slot it signed is refused, the same
/// root signs again (a resend), as keys::ChainSigner's record does.
struct Recorded(RosterEntry, Arc<Mutex<std::collections::BTreeMap<u64, B32>>>);

impl KeySigner for Recorded {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_randao(epoch)
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        let mut rec = self.1.lock().unwrap();
        match rec.get(&slot) {
            Some(r) if r != root => return Err(SignRefused("another block for this slot".into())),
            _ => {
                rec.insert(slot, *root);
            }
        }
        TestKey(self.0).sign_proposal(slot, root)
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        TestKey(self.0).sign_vote(vote)
    }
}

#[test]
fn a_key_never_signs_two_blocks_for_a_slot_across_a_restart() {
    // The node proposes at slot 5, then restarts in the same slot holding a
    // vote piece, so its block would be another: the key's record refuses
    // it, and nothing goes out. Restarted with the same contents, the same
    // block is signed again, the record allowing that resend.
    let record = Arc::new(Mutex::new(std::collections::BTreeMap::new()));
    let signer = |c: &TestChain| {
        let p = c.proposer(5);
        vec![Box::new(Recorded(p, record.clone())) as Box<dyn KeySigner>]
    };
    let (chain, _) = blocks(4);
    let run = |pieces: Vec<CommitteeAggregate>| {
        let (mut r, _, _) = at_with(signer(&chain), pieces);
        follow(&mut r);
        r.core.pass();
        let notes = r.notes.lock().unwrap().clone();
        let sent = r.sent.0.lock().unwrap().len();
        (notes, sent)
    };
    let (first, sent) = run(vec![]);
    let Some(Note::Proposed { slot: 5, root, .. }) = first.first().cloned() else { panic!("{first:?}") };
    assert_eq!(sent, 1);
    let (other, sent) = run(vec![slot_4_piece(&chain)]);
    assert!(matches!(other.first(), Some(Note::SignRefused { slot: 5, .. })), "{other:?}");
    assert_eq!(sent, 0);
    let (again, sent) = run(vec![]);
    assert!(matches!(again.first(), Some(Note::Proposed { slot: 5, root: r2, .. }) if *r2 == root));
    assert_eq!(sent, 1);
    assert_eq!(record.lock().unwrap().clone(), [(5, root)].into_iter().collect());
}

#[test]
fn the_proposer_takes_only_the_faults_items_that_fit() {
    // FAULTS' cap at the build (2.4's container rule): the pool picks six
    // double votes, past FAULTS' 4 items. The proposer asks
    // FaultsBlock::fits before each try_item and skips what doesn't fit,
    // so its block holds the items that fit and is valid, where
    // try_item on a passing item past the cap stops with an invariant.
    let faults = |c: &TestChain| {
        let list = c.list(chain_block::testing::N0);
        (0..6u32).map(|i| chain_block::testing::double_vote(i, &list[i as usize], list.len())).collect::<Vec<_>>()
    };
    let (mut r, chain, _) = at_slot_5_with(
        |c| every_key(c, 5),
        |_| vec![],
        |c| Some(Box::new(FaultsPool(faults(c))) as Box<dyn TxPort<Eng>>),
    );
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 5, faults: taken, .. }) = notes.first().cloned() else { panic!("{notes:?}") };
    let cap = chain.sched.rules_at(5).unwrap().section_cap(chain_tx::rules::SECTION_FAULTS);
    assert!(taken >= 1 && taken <= usize::from(cap.max_items) && taken < 6, "{taken} of 6 taken");
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    let in_block = block.body.section(chain_tx::rules::SECTION_FAULTS).map_or(0, |s| s.items.len());
    assert_eq!(in_block, taken);
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)), "a valid block");
}

#[test]
fn with_no_plan_the_node_proposes_from_the_step_across_a_day_boundary() {
    // No plan held (the planner holds none once the head is two epochs
    // behind the clock): the duty takes the slot's proposer from the slot
    // step on the head, the head's state advanced to the slot. Blocks to
    // slot 1 (day N0), the clock at slot 6 (day N0 + 1, the day's roster
    // fix in the step): the node holding every key proposes slot 6 for the
    // key the step names, and a peer finds the block valid.
    let (chain, bs) = blocks(1);
    // Day N0's list: the same keys hold on N0 + 1, whose list the step fixes.
    let mut r = rig(every_key(&chain, 1), vec![], clock().slot_start(6) + 1);
    r.core.pass();
    push(&r.core, &bs[0]);
    r.core.pass();
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 6, root, .. }) = notes.first().cloned() else { panic!("{notes:?}") };
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    assert_eq!(block_root(&block.header), root);
    let p = chain.proposer(6);
    assert_eq!(block.header.proposer_key_id, p.key_id);
    assert_eq!(block.header.parent_root, bs[0].root());
    let owned = Owned { block, signer: p.pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)));
}

/// Committee `committee` of `vote`'s slot on `c`, every member counting 1.
fn whole(c: &TestChain, vote: ChainVote, committee: usize) -> CommitteeAggregate {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    let members = committees::of_slot(&c.state, &cx, vote.slot).unwrap().members;
    let list = c.list((c.sched.slot_start_ms(vote.slot).unwrap() / chain_tx::rules::DAY_MS) as u32);
    let counted: Vec<(&[u8; 48], u16)> = members[committee].iter().map(|&i| (&list[i as usize].pubkey, 1)).collect();
    CommitteeAggregate {
        vote,
        committee: committee as u16,
        counts: vec![1; members[committee].len()],
        signature: sign(&vote.digest(&NID), &counted),
    }
}

#[test]
fn votes_the_reserve_leaves_out_take_the_room_transactions_leave() {
    // 2.4: consensus items past the reserve may take any room transactions
    // leave. With consensusReserveBytes 100 the reserve is two VOTES items
    // over a slot's committees (2 x 270 bytes); the node holds whole votes
    // of slots 2, 3 and 4, three items, and no transaction: the third,
    // left out of the reserve for room, goes in the block on the second
    // merge, and the block is valid.
    let mut r = chain_block::testing::rules();
    r.consensus_reserve_bytes = 100;
    let s = Schedule::new(vec![chain_tx::schedule::Entry::new(1, r.params(), 0, chain_block::testing::T0)], NID);
    let (chain, bs) = blocks_on(s.clone(), 4);
    let mut pieces = Vec::new();
    for slot in 2..=4u64 {
        let v = chain.vote(slot, 0, bs[slot as usize - 1].root()).vote;
        pieces.extend([whole(&chain, v, 0), whole(&chain, v, 1)]);
    }
    let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect();
    let mut rig = rig_on(s, keys, pieces, clock().slot_start(5) + 1);
    rig.core.pass();
    for b in &bs {
        push(&rig.core, b);
    }
    rig.core.pass();
    follow(&mut rig);
    rig.core.pass();
    let notes = rig.notes.lock().unwrap().clone();
    assert!(matches!(notes.first(), Some(Note::Proposed { slot: 5, votes: 3, .. })), "{notes:?}");
    let block = Block::decode(&rig.sent.0.lock().unwrap()[0]).unwrap();
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)));
}

/// What the pool was handed back: the slot, the section, the item and the
/// refusal's code.
type Handed = Arc<Mutex<Vec<(u64, u16, Vec<u8>, u16)>>>;

/// A pool whose pick hands the proposer fixed transactions and FAULTS
/// items, keeping what the proposer hands back.
struct FixedPool {
    txs: Vec<Vec<u8>>,
    faults: Vec<Vec<u8>>,
    auth: Vec<Vec<u8>>,
    refused: Handed,
}

impl chain_node::driver::ports::Pool<Eng> for FixedPool {
    fn add_own(
        &mut self,
        _: &Eng,
        _: chain_node::driver::ports::Now,
        _: Vec<u8>,
    ) -> Result<chain_node::shell::Added, chain_node::shell::Refused> {
        unreachable!("the proposer adds nothing")
    }
    fn pick(
        &mut self,
        _: &Eng,
        _: chain_node::driver::ports::Now,
        _: u64,
        _: &chain_node::shell::Room,
    ) -> chain_node::shell::Picked {
        chain_node::shell::Picked { txs: self.txs.clone(), faults: self.faults.clone(), auth: self.auth.clone() }
    }
    fn own_events(&mut self) -> Vec<chain_node::shell::OwnEvent> {
        vec![]
    }
    fn own(&self, _: &B32) -> Option<chain_node::shell::OwnTx> {
        None
    }
    fn refused(
        &mut self,
        _: &Eng,
        _: chain_node::driver::ports::Now,
        slot: u64,
        section: u16,
        item: &[u8],
        reject: chain_tx::codes::Reject,
    ) {
        self.refused.lock().unwrap().push((slot, section, item.to_vec(), reject.code));
    }
}

struct FixedTxs(FixedPool);

impl chain_node::driver::ports::TxPort<Eng> for FixedTxs {
    fn pool(&mut self) -> &mut dyn chain_node::driver::ports::Pool<Eng> {
        &mut self.0
    }
    fn head(&mut self, _: &mut Cx<'_, Eng>, _: &chain_node::driver::ports::HeadMove) {}
    fn tick(&mut self, _: &mut Cx<'_, Eng>) {}
    fn double_proposals(&mut self, _: &mut Cx<'_, Eng>, _: Vec<chain_node::driver::chain::DoubleProposal>) {}
    fn lists(&mut self, _: &mut Cx<'_, Eng>, _: Vec<(Peer, chain_node::driver::inbox::TxList)>) {}
}

#[test]
fn a_picked_item_its_block_refuses_goes_back_to_the_pool() {
    // The pool's pick hands the proposer bytes that are no SignedTx: the
    // block's run refuses TXS item 0 (1.5's step 1), the proposer leaves it
    // out, builds the block without it, and hands it back to the pool with
    // its section and refusal, so the pool holds it back at this slot.
    let (chain, bs) = blocks(4);
    let junk = vec![1, 2, 3];
    let refused: Handed = Arc::new(Mutex::new(Vec::new()));
    let pool = FixedPool { txs: vec![junk.clone()], faults: vec![], auth: vec![], refused: refused.clone() };
    let s = schedule();
    let engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sent = Sent::default();
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        Arc::new(NoDays),
        Arc::new(KeyedSum),
        Arc::new(Pieces(vec![])),
        Box::new(sent.clone()),
        notes.clone(),
    );
    let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>);
    let mut duties = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        txs: Some(Box::new(FixedTxs(pool))),
        ..Ports::default()
    };
    let time = SetTime::at(clock().slot_start(5) + 1, true);
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock(), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    core.pass();
    for b in &bs {
        push(&core, b);
    }
    core.pass();
    *follow.lock().unwrap() = Follow::Following;
    core.pass();
    core.pass();
    let notes = notes.lock().unwrap().clone();
    assert!(notes.iter().any(|n| matches!(n, Note::Proposed { slot: 5, txs: 0, repairs: 1, .. })), "{notes:?}");
    let got = refused.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!((got[0].0, got[0].1, &got[0].2), (5, chain_tx::rules::SECTION_TXS, &junk));
}

#[test]
fn a_faults_item_its_block_refuses_goes_back_to_the_pool() {
    // FAULTS' second rule at the build: an item the block's state refuses
    // goes back to the pool. The pool picks one double vote twice. The
    // block takes the first, which marks the key's FaultDay bit, and its
    // state refuses the second with 0x2C03 FAULT_RECORDED. The proposer
    // builds the block with the first alone and hands the second back to
    // the pool with FAULTS' section and the refusal, so the pool holds it
    // back at this slot. Mutant MF2, the hand-back removed, fails here.
    let refused: Handed = Arc::new(Mutex::new(Vec::new()));
    let item = |c: &TestChain| {
        let list = c.list(chain_block::testing::N0);
        chain_block::testing::double_vote(0, &list[0], list.len())
    };
    let (mut r, chain, _) = at_slot_5_with(
        |c| every_key(c, 5),
        |_| vec![],
        |c| {
            let pool =
                FixedPool { txs: vec![], faults: vec![item(c), item(c)], auth: vec![], refused: refused.clone() };
            Some(Box::new(FixedTxs(pool)) as Box<dyn TxPort<Eng>>)
        },
    );
    follow(&mut r);
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    assert!(matches!(notes.first(), Some(Note::Proposed { slot: 5, faults: 1, .. })), "{notes:?}");
    let block = Block::decode(&r.sent.0.lock().unwrap()[0]).unwrap();
    let section = block.body.section(chain_tx::rules::SECTION_FAULTS).expect("a FAULTS section");
    assert_eq!(section.items, vec![item(&chain)]);
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)), "a valid block");
    let got = refused.lock().unwrap().clone();
    assert_eq!(got, vec![(5, chain_tx::rules::SECTION_FAULTS, item(&chain), chain_tx::codes::FAULT_RECORDED)]);
}

/// The same TDH day for every day asked.
struct OneDay(Arc<OwnDay>);

impl Daily for OneDay {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        Some(self.0.clone())
    }
}

#[test]
fn a_tdh_item_past_systems_cap_is_noted_and_the_block_goes_without_it() {
    // draft A's L-c: SYSTEM's maxBytes at 10, below any TDH item. The
    // node's own day N0, due from its apply time, is past the cap, so no
    // block of this rule version can carry it: the proposer notes it
    // (SystemPastCap, its bytes and the cap) and proposes slot 5's block
    // without it, which is valid.
    let mut r = chain_block::testing::rules();
    r.section_caps[usize::from(chain_block::codec::SEC_SYSTEM) - 1].max_bytes = 10;
    let s = Schedule::new(vec![chain_tx::schedule::Entry::new(1, r.params(), 0, chain_block::testing::T0)], NID);
    let (mut chain, bs) = blocks_on(s.clone(), 4);
    let day = (chain_block::testing::T0 / chain_tx::rules::DAY_MS) as u32;
    let item = chain_block::testing::tdh_day_of(&mut chain, day);
    let own = OwnDay { item, lists: chain_block::testing::tdh_lists() };
    let bytes = own.item.system_item().len() as u64;
    assert!(bytes > 10);
    let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect();
    let mut rig = rig_days(s, keys, Vec::new(), clock().slot_start(5) + 1, Arc::new(OneDay(Arc::new(own))));
    rig.core.pass();
    for b in &bs {
        push(&rig.core, b);
    }
    rig.core.pass();
    follow(&mut rig);
    rig.core.pass();
    let notes = rig.notes.lock().unwrap().clone();
    assert!(notes.contains(&Note::SystemPastCap { slot: 5, bytes, cap: 10 }), "{notes:?}");
    assert!(notes.iter().any(|n| matches!(n, Note::Proposed { slot: 5, .. })), "{notes:?}");
    let block = Block::decode(&rig.sent.0.lock().unwrap()[0]).unwrap();
    let owned = Owned { block, signer: chain.proposer(5).pubkey };
    assert!(matches!(chain.judge(&owned), chain_block::frame::Verdict::Valid(_)));
}

/// A day this node worked out again from its stored Ethereum data, that a
/// block's item differed from and none has matched (`Daily::proposable`
/// false), goes in no block of this node's own; once proposable, it does.
#[test]
fn a_day_worked_out_again_and_differed_from_goes_in_no_own_block() {
    struct Gated(Arc<OwnDay>, bool);
    impl Daily for Gated {
        fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
            Some(self.0.clone())
        }
        fn proposable(&self, _: u32) -> bool {
            self.1
        }
    }
    for proposable in [false, true] {
        let s = schedule();
        let (mut chain, bs) = blocks_on(s.clone(), 4);
        let day = (chain_block::testing::T0 / chain_tx::rules::DAY_MS) as u32;
        let item = chain_block::testing::tdh_day_of(&mut chain, day);
        let own = Arc::new(OwnDay { item, lists: chain_block::testing::tdh_lists() });
        let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>).collect();
        let mut rig =
            rig_days(s, keys, Vec::new(), clock().slot_start(5) + 1, Arc::new(Gated(own.clone(), proposable)));
        rig.core.pass();
        for b in &bs {
            push(&rig.core, b);
        }
        rig.core.pass();
        follow(&mut rig);
        rig.core.pass();
        let block = Block::decode(&rig.sent.0.lock().unwrap()[0]).unwrap();
        let carried = block
            .body
            .sections
            .iter()
            .any(|sec| sec.id == chain_block::codec::SEC_SYSTEM && sec.items.contains(&own.item.system_item()));
        assert_eq!(carried, proposable, "proposable {proposable}");
    }
}

/// This node's own TDH day, that day alone.
struct DayOnly(Arc<OwnDay>);

impl Daily for DayOnly {
    fn day(&self, day: u32) -> Option<Arc<OwnDay>> {
        (day == self.0.item.cycle_day).then(|| self.0.clone())
    }
}

#[test]
fn a_block_applying_the_nodes_day_leaves_the_auth_items_for_the_next_block() {
    // exec-halt (rc.20): a block that applies a TDH day carries no AUTH
    // item, since check 9 reads the weight on the day the block applies,
    // whose lists other nodes' execution may not hold yet. The node's own
    // day is due at slot 5 and the pool picks an AUTH item for every
    // block: slot 5's block carries the day and no AUTH section, the item
    // isn't handed back as refused, and slot 6's block, with no day due,
    // carries it. Both are valid where the day is held. With the AUTH
    // items kept beside the day, the build at slot 5 stops and the slot
    // gets no block.
    let (mut chain, bs) = blocks(4);
    let day = (chain_block::testing::T0 / chain_tx::rules::DAY_MS) as u32;
    let lists = chain_block::testing::tdh_lists_of(&chain_block::testing::validator_wallets(), 100);
    let item = chain_block::testing::tdh_day_with(&mut chain, day, lists.clone());
    let days = Arc::new(DayOnly(Arc::new(OwnDay { item, lists })));
    let w = chain_block::testing::validator(0);
    let auth = chain_block::testing::authorization(&w, 2, &[[0x10; 48], [0x11; 48]]);
    let auth = chain_tx::consensus::encode_auth_item(&auth).unwrap();
    let refused: Handed = Arc::new(Mutex::new(Vec::new()));
    let pool = FixedPool { txs: vec![], faults: vec![], auth: vec![auth.clone()], refused: refused.clone() };
    let s = schedule();
    let engine = Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sent = Sent::default();
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        days,
        Arc::new(KeyedSum),
        Arc::new(Pieces(vec![])),
        Box::new(sent.clone()),
        notes.clone(),
    );
    let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>);
    let mut duties = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        txs: Some(Box::new(FixedTxs(pool))),
        ..Ports::default()
    };
    let time = SetTime::at(clock().slot_start(5) + 1, true);
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock(), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    core.pass();
    for b in &bs {
        push(&core, b);
    }
    core.pass();
    *follow.lock().unwrap() = Follow::Following;
    core.pass();
    core.pass();
    let five = notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 5, root: root5, auth: 0, .. }) = five.first().cloned() else { panic!("{five:?}") };
    let block5 = Block::decode(&sent.0.lock().unwrap()[0]).unwrap();
    let system = block5.body.section(chain_block::codec::SEC_SYSTEM).expect("a SYSTEM section");
    assert_eq!(system.items, vec![item.system_item()]);
    assert!(block5.body.section(chain_block::codec::SEC_AUTH).is_none(), "no AUTH section");
    assert_eq!(core.chain().tree().head(), root5, "kept: the engine holds the day");
    let owned5 = Owned { block: block5, signer: chain.proposer(5).pubkey };
    chain.apply(&owned5);
    time.set(clock().slot_start(6) + 1);
    core.pass();
    core.pass();
    let six = notes.lock().unwrap().clone();
    assert!(six.iter().any(|n| matches!(n, Note::Proposed { slot: 6, auth: 1, .. })), "{six:?}");
    let block6 = Block::decode(&sent.0.lock().unwrap()[1]).unwrap();
    assert!(block6.body.section(chain_block::codec::SEC_SYSTEM).is_none());
    let section = block6.body.section(chain_block::codec::SEC_AUTH).expect("an AUTH section");
    assert_eq!(section.items, vec![auth]);
    let owned6 = Owned { block: block6, signer: chain.proposer(6).pubkey };
    assert!(matches!(chain.judge(&owned6), chain_block::frame::Verdict::Valid(_)), "a valid block");
    assert_eq!(refused.lock().unwrap().clone(), vec![], "nothing handed back");
}

#[test]
fn below_the_switch_slot_the_nodes_blocks_carry_no_tdh_day() {
    // The switch slot (rc.21's X, crate::tdh_from): below it this node's
    // blocks carry no TDH day, due or not; from it the day goes in. X at
    // slot 6 here.
    let (mut chain, bs) = blocks(4);
    let day = (chain_block::testing::T0 / chain_tx::rules::DAY_MS) as u32;
    let lists = chain_block::testing::tdh_lists_of(&chain_block::testing::validator_wallets(), 100);
    let item = chain_block::testing::tdh_day_with(&mut chain, day, lists.clone());
    let days = Arc::new(DayOnly(Arc::new(OwnDay { item, lists })));
    let refused: Handed = Arc::new(Mutex::new(Vec::new()));
    let pool = FixedPool { txs: vec![], faults: vec![], auth: vec![], refused: refused.clone() };
    let s = schedule();
    let mut engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
    engine.set_tdh_from(6);
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sent = Sent::default();
    let proposer = Proposer::new(
        Arc::new(s.clone()),
        days,
        Arc::new(KeyedSum),
        Arc::new(Pieces(vec![])),
        Box::new(sent.clone()),
        notes.clone(),
    );
    let keys = every_key(&chain, 5).into_iter().map(|k| Box::new(TestKey(k)) as Box<dyn KeySigner>);
    let mut duties = Duties::new(Shared { signer: Signer::new(keys), ..Shared::default() });
    duties.proposer = Some(Box::new(proposer));
    let follow = Arc::new(Mutex::new(Follow::CatchingUp));
    let ports = Ports {
        duties: Some(Box::new(duties)),
        sync: Some(Box::new(Follows(follow.clone()))),
        txs: Some(Box::new(FixedTxs(pool))),
        ..Ports::default()
    };
    let time = SetTime::at(clock().slot_start(5) + 1, true);
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock(), time.clone(), ports, Caps::default());
    core.inboxes().floor_loaded();
    core.pass();
    for b in &bs {
        push(&core, b);
    }
    core.pass();
    *follow.lock().unwrap() = Follow::Following;
    core.pass();
    core.pass();
    let five = notes.lock().unwrap().clone();
    let Some(Note::Proposed { slot: 5, root: root5, .. }) = five.first().cloned() else { panic!("{five:?}") };
    let block5 = Block::decode(&sent.0.lock().unwrap()[0]).unwrap();
    assert!(block5.body.section(chain_block::codec::SEC_SYSTEM).is_none(), "no TDH day below X");
    assert_eq!(core.chain().tree().head(), root5);
    let owned5 = Owned { block: block5, signer: chain.proposer(5).pubkey };
    chain.apply(&owned5);
    time.set(clock().slot_start(6) + 1);
    core.pass();
    core.pass();
    let block6 = Block::decode(&sent.0.lock().unwrap()[1]).unwrap();
    let system = block6.body.section(chain_block::codec::SEC_SYSTEM).expect("the day from X");
    assert_eq!(system.items, vec![item.system_item()]);
    assert!(refused.lock().unwrap().is_empty());
}
