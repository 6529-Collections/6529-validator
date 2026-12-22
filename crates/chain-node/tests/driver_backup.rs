//! The backup block maker end to end on the engine (P61 8.2 in
//! draft A, the design lane's scenario G9): the test chain's logs clock
//! with rule versions 2, 3 and 4 from N0 + 1, N0 + 2 and N0 + 3 (slots 4,
//! 8 and 12), rule version 4's backupDelayMs 15,000. Epoch 6 is slots 12
//! and 13, so slot 13, its second, has a backup. The driver runs the
//! engine with the proposer duty holding the backup's key of slot 13
//! alone.
//!
//! - A proposer's block of slot 13 that this node holds in the TDH wait
//!   (2.8 step 7: it applies a TDH day this node doesn't hold yet) has no
//!   verdict, so it doesn't silence the backup: at backupDelayMs the duty
//!   makes the backup's block, which becomes the head, and slot 14's
//!   block builds on it. The slot is filled.
//! - The control: with the proposer's block valid in the tree by 15 s,
//!   the duty makes nothing, and slot 14's block builds on the proposer's.
//! - A valid proposer block off the head's chain (built on a stale parent,
//!   the anchor, while slot 12's votes keep block 12 the head) silences
//!   the duty too: it notes `ProposerCopy` and makes nothing.
//! - 2.8's floor: a backup's copy that came early is held to
//!   backupDelayMs - blockSendMs, then dropped for a valid proposer block
//!   and judged otherwise.
//! - The duty decides only after a pass judged the blocks inbox from
//!   backupDelayMs on: a proposer's block that came at 14,999 ms, with no
//!   pass until 15,001 ms, goes in before the duty acts, and no backup is
//!   made.

mod driver_common;

use std::sync::{Arc, Mutex};

use chain_block::codec::Block;
use chain_block::roots::{block_root, proposal_digest};
use chain_block::testing::{
    genesis, sched, sign, tdh_day_of, tdh_day_with, tdh_lists_of, validator_wallets, Body, Chain as TestChain, Keyed,
    Owned, N0, NID, T0,
};
use chain_block::votes::SigSum;
use chain_exec::consensus::{committees, randao, RosterEntry};
use chain_node::driver::chain::{Chain, Gossip};
use chain_node::driver::duties::{Duties, KeySigner, Plan, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer, Ticket, VotePiece};
use chain_node::driver::ports::{Cx, Follow, SyncPort};
use chain_node::driver::proposer::{BackupDid, BackupSkip, HeldPieces, Note, Proposer, Publish};
use chain_node::driver::run::Pass;
use chain_node::driver::vote_port::{SharedSums, VoteShell};
use chain_node::driver::vote_shell::{Forward, Sums, VoteHost};
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::{ChainVote, Head, SlotClock};
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::hash::B32;
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::{Entry, Schedule};
use driver_common::{Logged, SetTime};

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

struct NoPieces;

impl HeldPieces for NoPieces {
    fn pieces(&self) -> Vec<CommitteeAggregate> {
        Vec::new()
    }
}

#[derive(Clone, Default)]
struct Sent(Arc<Mutex<Vec<Vec<u8>>>>);

impl Publish for Sent {
    fn publish(&mut self, bytes: &[u8]) {
        self.0.lock().unwrap().push(bytes.to_vec());
    }
}

/// The network's side of the vote shell, as a stub that keeps nothing.
struct NoNet;

impl VoteHost for NoNet {
    fn vote_verdict(&mut self, _: Ticket, _: Gossip, _: Forward) {}
}

type Eng = Engine<Logged, Peer>;

/// The logs' clock with rule versions 2, 3 and 4 from N0 + 1, N0 + 2 and
/// N0 + 3, rule version 3's entry with voteInclusionEpochs 1 (its window
/// rule on 12-hour epochs) and rule version 4's backupDelayMs 15,000.
fn backup_schedule() -> Schedule {
    let e =
        |version: u32, day: u64, params: Vec<(u16, Vec<u8>)>| Entry::new(version, params, 4 * day, T0 + day * DAY_MS);
    let v3 = vec![(0x0404, vec![0, 1]), (0x040C, vec![0, 0]), (0x090C, vec![0, 1])];
    let v4 = vec![(0x0105, 15_000u32.to_be_bytes().to_vec())];
    sched(vec![e(2, 1, vec![]), e(3, 2, v3), e(4, 3, v4)])
}

struct Rig {
    core: Core<Eng>,
    clock: ScheduleClock,
    time: Arc<SetTime>,
    now: u64,
    follow: Arc<Mutex<Follow>>,
    notes: Arc<Mutex<Vec<Note>>>,
    sent: Sent,
}

impl Rig {
    /// The driver on the engine with the proposer duty for `key` alone,
    /// the clock at slot 12's start, fork choice started.
    fn new(s: &Schedule, key: RosterEntry) -> Rig {
        Rig::with_days(s, key, Arc::new(NoDays), 0)
    }

    /// `new` with this node's own TDH days `days` and the switch slot `x`
    /// (rc.21's X, `Engine::tdh_from`).
    fn with_days(s: &Schedule, key: RosterEntry, days: Arc<dyn Daily + Send + Sync>, x: u64) -> Rig {
        let mut engine =
            Engine::from_anchor(Logged::new(), &genesis(s), s.clone(), Arc::new(Keyed), days.clone()).unwrap();
        engine.set_tdh_from(x);
        let notes = Arc::new(Mutex::new(Vec::new()));
        let sent = Sent::default();
        let proposer = Proposer::new(
            Arc::new(s.clone()),
            days,
            Arc::new(KeyedSum),
            Arc::new(NoPieces),
            Box::new(sent.clone()),
            notes.clone(),
        );
        let signer = Signer::new(vec![Box::new(TestKey(key)) as Box<dyn KeySigner>]);
        // Epoch 6's plan names the key slot 13's backup, so the duty's
        // notes name it whatever the head (the planner's own_backups).
        let e = s.epoch(13).unwrap();
        let plan = Plan { epoch: e, own_backups: vec![(13, key.key_id)], ..Plan::default() };
        let mut duties = Duties::new(Shared { signer, plans: [(e, plan)].into(), ..Shared::default() });
        duties.proposer = Some(Box::new(proposer));
        let follow = Arc::new(Mutex::new(Follow::CatchingUp));
        let votes = VoteShell::new(Box::new(NoNet), SharedSums::new(Sums::new(NID)), Box::new(KeyedSum));
        let ports = Ports {
            duties: Some(Box::new(duties)),
            sync: Some(Box::new(Follows(follow.clone()))),
            votes: Some(Box::new(votes)),
            ..Ports::default()
        };
        let clock = ScheduleClock::new(Arc::new(s.clone())).expect("the backup schedule checks");
        let now = clock.slot_start(12) + 1;
        let time = SetTime::at(now, true);
        let anchor = genesis(s).root;
        let core = Core::new(engine, anchor, Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        core.inboxes().floor_loaded();
        let mut r = Rig { core, clock, time, now, follow, notes, sent };
        r.core.pass();
        r
    }

    fn at(&mut self, slot: u64, ms: u64) {
        self.now = self.clock.slot_start(slot) + ms;
        self.time.set(self.now);
    }

    fn push(&self, b: &Owned) {
        let r = Received { bytes: b.block.encode(), received_ms: self.now, ticket: None };
        self.core.inboxes().blocks.push(Peer::Net("peer".into()), r);
    }

    fn head(&mut self) -> Option<Head> {
        self.core.pass().snapshot.head
    }

    /// Pushes vote pieces, each from its own peer, and runs a pass.
    fn votes(&mut self, pieces: &[CommitteeAggregate]) {
        for (i, p) in pieces.iter().enumerate() {
            let piece = VotePiece { bytes: p.encode().unwrap(), ticket: Some(i as u64) };
            self.core.inboxes().votes.push(Peer::Net(format!("voter {i}")), piece);
        }
        self.core.pass();
    }

    /// What the backup duty noted at slot 13.
    fn backup_notes(&self) -> Vec<BackupDid> {
        let notes = self.notes.lock().unwrap();
        notes
            .iter()
            .filter_map(|n| match n {
                Note::Backup { slot: 13, did, .. } => Some(did.clone()),
                _ => None,
            })
            .collect()
    }
}

/// Every committee of `slot` voting `head`, each member counted once, as
/// `c` holds its state.
fn slot_votes(c: &TestChain, slot: u64, head: B32) -> Vec<CommitteeAggregate> {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    let n = committees::of_slot(&c.state, &cx, slot).unwrap().members.len();
    (0..n)
        .map(|i| {
            let v = c.vote(slot, i, head);
            let counts = v.counts.iter().map(|&k| u8::try_from(k).unwrap()).collect();
            CommitteeAggregate { vote: v.vote, committee: u16::try_from(i).unwrap(), counts, signature: v.signature }
        })
        .collect()
}

/// Block 12 on the anchor, built and applied on `c`.
fn block_12(c: &mut TestChain) -> Owned {
    let b12 = c.build(12, Body::default());
    c.apply(&b12);
    b12
}

/// The rig at slot 12 holding block 12 as its head, and following since
/// before slot 13.
fn to_slot_12(b12: &Owned, r: &mut Rig) {
    r.push(b12);
    assert_eq!(r.head(), Some(Head::Block(b12.root())));
    // Sync says the node follows; the duties read it from the next pass,
    // still in slot 12, so the node has followed since before slot 13.
    *r.follow.lock().unwrap() = Follow::Following;
    r.core.pass();
    r.core.pass();
}

/// Slot 14's block: the node's own when its key makes it, else `c`'s,
/// pushed; then the head's block at slot 14 and its parent.
fn slot_14(c: &mut TestChain, r: &mut Rig, key: &RosterEntry) -> (B32, B32) {
    r.at(14, 1);
    r.core.pass();
    if c.proposer(14).key_id != key.key_id {
        let b14 = c.build(14, Body::default());
        r.push(&b14);
    }
    r.core.pass();
    let Some(Head::Block(head)) = r.head() else { panic!("no head") };
    let held = r.core.chain().tree().get(&head).expect("the head held");
    assert_eq!(held.record.slot, 14, "slot 14's block is the head");
    (head, held.record.parent)
}

#[test]
fn a_proposer_block_in_the_tdh_wait_leaves_the_slot_to_its_backup() {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = block_12(&mut c);
    // Slot 13's backup, drawn on block 12, as the test chain draws it.
    let backup = c.backup(13).expect("slot 13 has a backup");
    let mut r = Rig::new(&s, backup);
    to_slot_12(&b12, &mut r);
    // The proposer's block of slot 13 applies TDH day N0, which this node
    // doesn't hold: it waits in step 7's TDH wait, executed, no verdict.
    let item = tdh_day_of(&mut c, N0);
    let p13 = c.build(13, Body { system: vec![item.system_item()], ..Body::default() });
    assert_ne!(p13.block.header.proposer_key_id, backup.key_id);
    r.at(13, 1);
    r.core.pass();
    r.push(&p13);
    r.core.pass();
    assert!(r.core.chain().tdh_wait().holds(&p13.root()), "the proposer's block waits for its TDH day");
    assert!(r.core.chain().maker_blocks(13, &p13.block.header.proposer_key_id).is_empty(), "no valid block");
    assert!(r.sent.0.lock().unwrap().is_empty(), "nothing before backupDelayMs");
    // At backupDelayMs, after a pass that judged the inbox from then: the
    // backup's block.
    r.at(13, 15_001);
    r.core.pass();
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let made = notes.iter().find_map(|n| match n {
        Note::Backup { slot: 13, did: BackupDid::Made { root }, .. } => Some(*root),
        _ => None,
    });
    let Some(made) = made else { panic!("no backup block: {notes:?}") };
    let sent = r.sent.0.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "the backup's block went out once");
    let block = Block::decode(&sent[0]).unwrap();
    assert_eq!((block_root(&block.header), block.header.proposer_key_id), (made, backup.key_id));
    assert_eq!(r.head(), Some(Head::Block(made)), "the backup's block is the head");
    // Its rank as the engine gives it to the voter (8.3's wait at a
    // backup's block): 1, the backup's.
    assert_eq!(Chain::rank_of(r.core.chain(), &made), Some(1), "the backup's block, rank 1");
    // maker_blocks reads the slot and the key: the backup's block, valid
    // in the tree at slot 13, is no block of the proposer's.
    let proposer = p13.block.header.proposer_key_id;
    assert_eq!(r.core.chain().maker_blocks(13, &backup.key_id), vec![made]);
    assert!(r.core.chain().maker_blocks(13, &proposer).is_empty(), "the backup's block is not the proposer's");
    // Slot 14 builds on it: the slot is filled.
    c.apply(&Owned { block, signer: backup.pubkey });
    let (_, parent) = slot_14(&mut c, &mut r, &backup);
    assert_eq!(parent, made, "slot 14's block is the backup's child");
}

#[test]
fn a_valid_proposer_block_by_backup_time_keeps_the_backup_silent() {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = block_12(&mut c);
    let backup = c.backup(13).expect("slot 13 has a backup");
    let mut r = Rig::new(&s, backup);
    to_slot_12(&b12, &mut r);
    let p13 = c.build(13, Body::default());
    c.apply(&p13);
    r.at(13, 1);
    r.core.pass();
    r.push(&p13);
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "the proposer's block, valid, is the head");
    assert_eq!(Chain::rank_of(r.core.chain(), &p13.root()), Some(0), "the proposer's block, rank 0");
    r.at(13, 15_001);
    r.core.pass();
    r.core.pass();
    assert!(r.sent.0.lock().unwrap().is_empty(), "the backup made nothing");
    // The head's chain holds the slot's block: none needed, ahead of the
    // proposer's copy's silence.
    let notes = r.backup_notes();
    assert!(matches!(notes.as_slice(), [BackupDid::NotNeeded { block, .. }] if *block == p13.root()), "{notes:?}");
    let (_, parent) = slot_14(&mut c, &mut r, &backup);
    assert_eq!(parent, p13.root(), "slot 14's block is the proposer's child");
}

/// 8.2 (the Lean reviewers' round 6, D1): a valid
/// block of the slot by its proposer silences the backup on any branch,
/// not only on the head's chain. Slot 12's committees vote block 12, so
/// it stays the head through slot 13; the proposer's block of slot 13,
/// valid, is built on the anchor (a stale parent), off the head's chain.
/// At backupDelayMs the duty notes `ProposerCopy` and makes nothing. Must
/// fail: `maker_blocks` reading the head's chain alone, so the backup
/// fires beside a valid proposer block.
#[test]
fn a_valid_proposer_block_off_the_heads_chain_keeps_the_backup_silent() {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = block_12(&mut c);
    let backup = c.backup(13).expect("slot 13 has a backup");
    let mut r = Rig::new(&s, backup);
    to_slot_12(&b12, &mut r);
    // Slot 12's votes for block 12, every member of every committee: they
    // count from slot 13 on, more than the boost of slot 13's block.
    r.votes(&slot_votes(&c, 12, b12.root()));
    // The proposer's block of slot 13 on the anchor, by the same draw.
    let p13 = TestChain::anchored(s.clone(), genesis(&s)).build(13, Body::default());
    let proposer = p13.block.header.proposer_key_id;
    assert_eq!(proposer, c.proposer(13).key_id, "slot 13's proposer on both branches");
    r.at(13, 1);
    r.core.pass();
    r.push(&p13);
    r.core.pass();
    assert_eq!(r.head(), Some(Head::Block(b12.root())), "block 12 stays the head");
    assert!(r.core.chain().tree().holds(&p13.root()), "the proposer's block, valid, off the head's chain");
    assert_eq!(r.core.chain().maker_blocks(13, &proposer), vec![p13.root()]);
    r.at(13, 15_001);
    r.core.pass();
    r.core.pass();
    assert!(r.sent.0.lock().unwrap().is_empty(), "the backup made nothing");
    assert_eq!(r.backup_notes(), vec![BackupDid::Skipped(BackupSkip::ProposerCopy)]);
    assert_eq!(r.head(), Some(Head::Block(b12.root())));
}

/// 2.8 from rule version 4 through the driver's floor (the Lean
/// reviewers' round 6, D2): a backup's copy of slot 13 on the head that
/// came before backupDelayMs - blockSendMs (14.5 s) is held unjudged; at
/// the floor it is dropped when this node holds a valid block of the slot
/// by its proposer (`Chain::maker_blocks`), and judged otherwise. With the
/// proposer's block valid, the backup's copy never reaches the tree; with
/// the proposer's block in the TDH wait, past its copy check with no
/// verdict, it is judged at the floor and kept. Must fail: the floor
/// reading a copy past its copy check (`holds_maker`), so an unjudged
/// proposer copy drops the backup's.
#[test]
fn an_early_backup_copy_is_dropped_at_its_floor_only_for_a_valid_proposer_block() {
    let s = backup_schedule();
    for valid in [true, false] {
        let mut c = TestChain::anchored(s.clone(), genesis(&s));
        let b12 = block_12(&mut c);
        let backup = c.backup(13).expect("slot 13 has a backup");
        let mut r = Rig::new(&s, backup);
        to_slot_12(&b12, &mut r);
        let bk = c.build_by(13, Body::default(), backup);
        let body = if valid {
            Body::default()
        } else {
            // A TDH day this node doesn't hold: step 7's wait, no verdict.
            Body { system: vec![tdh_day_of(&mut c, N0).system_item()], ..Body::default() }
        };
        let p13 = c.build(13, body);
        r.at(13, 1);
        r.core.pass();
        r.push(&bk);
        r.core.pass();
        assert!(!r.core.chain().tree().holds(&bk.root()), "valid {valid}: the backup's copy held before its floor");
        r.push(&p13);
        r.core.pass();
        if valid {
            assert_eq!(r.head(), Some(Head::Block(p13.root())));
        } else {
            assert!(r.core.chain().tdh_wait().holds(&p13.root()), "the proposer's block waits for its TDH day");
        }
        r.at(13, 14_499);
        r.core.pass();
        assert!(!r.core.chain().tree().holds(&bk.root()), "valid {valid}: still held just before the floor");
        r.at(13, 14_600);
        r.core.pass();
        r.core.pass();
        assert_eq!(
            r.core.chain().tree().holds(&bk.root()),
            !valid,
            "valid {valid}: dropped for a valid proposer block, else judged and kept"
        );
        if !valid {
            assert_eq!(r.head(), Some(Head::Block(bk.root())), "the backup's block, the slot's only valid one");
            // By key: the backup's block kept is no block of the proposer's.
            assert_eq!(r.core.chain().maker_blocks(13, &backup.key_id), vec![bk.root()]);
            assert!(r.core.chain().maker_blocks(13, &p13.block.header.proposer_key_id).is_empty());
        }
    }
}

/// 8.2's duty decides only after a pass that judged the blocks inbox from
/// backupDelayMs on (the Lean reviewers' round 8): the proposer's valid
/// block of slot 13 comes at 14,999 ms and waits in the inbox, no pass
/// running until 15,001 ms. That pass runs the duties before it judges the
/// inbox, so the duty waits; the inbox's block then goes in as the head,
/// and the next pass needs no backup. Must fail: the duty taking the inbox
/// as judged (`blocks_judged` true, or read from the slot's start), so
/// it makes the backup's block beside the proposer's still in the inbox.
#[test]
fn the_duty_decides_only_after_a_pass_judged_the_inbox_from_backup_time() {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = block_12(&mut c);
    let backup = c.backup(13).expect("slot 13 has a backup");
    let mut r = Rig::new(&s, backup);
    to_slot_12(&b12, &mut r);
    let p13 = c.build(13, Body::default());
    r.at(13, 1);
    r.core.pass();
    r.at(13, 14_999);
    r.push(&p13);
    r.at(13, 15_001);
    r.core.pass();
    assert!(r.sent.0.lock().unwrap().is_empty(), "the duty waits for a pass that judged the inbox from 15 s");
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "the inbox's block, the proposer's, is the head");
    r.core.pass();
    assert!(r.sent.0.lock().unwrap().is_empty(), "the backup made nothing");
    assert!(!r.backup_notes().iter().any(|d| matches!(d, BackupDid::Made { .. })));
}

/// The switch slot (rc.21's X, `Engine::tdh_from`) holds for the backup's
/// block as for the proposer's: below it this node's blocks carry no TDH
/// day, due or not; from it the day goes in. This node holds its own TDH
/// day N0, due at slot 13, and no proposer's block of slot 13 comes, so at
/// backupDelayMs the backup's block is made: with X at 14 it carries no
/// SYSTEM item, and with X at 13 it carries the day. Must fail: the
/// backup's build taking another switch slot than the proposer's (0, or
/// none), so a backup's block below X carries the day.
#[test]
fn a_backup_block_below_the_switch_slot_carries_no_tdh_day() {
    let s = backup_schedule();
    for (x, carries) in [(14, false), (13, true)] {
        let mut c = TestChain::anchored(s.clone(), genesis(&s));
        let b12 = block_12(&mut c);
        let backup = c.backup(13).expect("slot 13 has a backup");
        let lists = tdh_lists_of(&validator_wallets(), 100);
        let item = tdh_day_with(&mut c, N0, lists.clone());
        let days = Arc::new(DayOnly(Arc::new(OwnDay { item, lists })));
        let mut r = Rig::with_days(&s, backup, days, x);
        to_slot_12(&b12, &mut r);
        r.at(13, 1);
        r.core.pass();
        r.at(13, 15_001);
        r.core.pass();
        r.core.pass();
        let sent = r.sent.0.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "X {x}: the backup's block went out: {:?}", r.backup_notes());
        let block = Block::decode(&sent[0]).unwrap();
        assert_eq!(block.header.proposer_key_id, backup.key_id, "X {x}: the backup's");
        let system = block.body.section(chain_block::codec::SEC_SYSTEM).map(|sec| sec.items.clone());
        if carries {
            assert_eq!(system, Some(vec![item.system_item()]), "X {x}: from X the day goes in");
        } else {
            assert_eq!(system, None, "X {x}: below X no TDH day");
        }
        let root = block_root(&block.header);
        assert_eq!(r.head(), Some(Head::Block(root)), "X {x}: the backup's block, valid, is the head");
    }
}

/// The voter's sum over the stand-in BLS (`testing::sign`): signatures
/// over one digest add their key sums.
struct VoterSum;

impl chain_node::driver::voter::SigSum for VoterSum {
    fn sum(&self, sigs: &[Signature]) -> Option<Signature> {
        let refs: Vec<&[u8; 96]> = sigs.iter().collect();
        KeyedSum.sum(&refs)
    }
}

/// Own vote pieces go nowhere but this node's own vote shell.
struct NoVoteNet;

impl chain_node::driver::voter::VoteOut for NoVoteNet {
    fn publish(&mut self, _: CommitteeAggregate) {}
}

impl Rig {
    /// The driver on the engine with the duties as a node wires them for
    /// `keys`: the planner on the engine's draws, the proposer (and the
    /// backup duty) and the voter, whose own pieces reach this node's vote
    /// shell as a peer's would (`VoteShell::own_out`).
    fn voting(s: &Schedule, keys: &[RosterEntry]) -> Rig {
        let engine =
            Engine::from_anchor(Logged::new(), &genesis(s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
        let notes = Arc::new(Mutex::new(Vec::new()));
        let sent = Sent::default();
        // The vote shell's sums, which the proposer reads for its VOTES
        // items, as the node wires them.
        let sums = SharedSums::new(Sums::new(NID));
        let proposer = Proposer::new(
            Arc::new(s.clone()),
            Arc::new(NoDays),
            Arc::new(KeyedSum),
            Arc::new(sums.clone()),
            Box::new(sent.clone()),
            notes.clone(),
        );
        let signer = Signer::new(keys.iter().map(|k| Box::new(TestKey(*k)) as Box<dyn KeySigner>));
        let mut duties = Duties::new(Shared { signer, ..Shared::default() });
        duties.planner =
            Some(Box::new(chain_node::driver::planner::Planner::new(Box::new(chain_node::driver::draw::EngineDraw))));
        duties.proposer = Some(Box::new(proposer));
        let follow = Arc::new(Mutex::new(Follow::CatchingUp));
        let shell = VoteShell::new(Box::new(NoNet), sums, Box::new(KeyedSum));
        let out = shell.own_out(Box::new(NoVoteNet));
        duties.voter = Some(Box::new(chain_node::driver::voter::Voter::new(Box::new(VoterSum), Box::new(out))));
        let ports = Ports {
            duties: Some(Box::new(duties)),
            sync: Some(Box::new(Follows(follow.clone()))),
            votes: Some(Box::new(shell)),
            ..Ports::default()
        };
        let clock = ScheduleClock::new(Arc::new(s.clone())).expect("the backup schedule checks");
        let now = clock.slot_start(12) + 1;
        let time = SetTime::at(now, true);
        let anchor = genesis(s).root;
        let core = Core::new(engine, anchor, Open::default(), clock.clone(), time.clone(), ports, Caps::default());
        core.inboxes().floor_loaded();
        let mut r = Rig { core, clock, time, now, follow, notes, sent };
        r.core.pass();
        r
    }
}

/// The race at slot 13 on a chain of blocks at `before` and 12: P, the
/// proposer's block, comes at 15,540 ms (0.518 of the slot), B, the
/// backup's, at 15,600; both are valid children of block 12. This node
/// holds every roster key but slot 13's proposer's and backup's, with the
/// duties as a node wires them. Returns whether P's root is the larger,
/// slot 14's block, which this node makes, and P's root; `None` where
/// slot 14's proposer is slot 13's proposer or backup, whose keys this
/// node doesn't hold.
fn race(before: &[u64]) -> Option<(bool, Block, B32)> {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut chain = Vec::new();
    for &slot in before.iter().chain(&[12]) {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        chain.push(b);
    }
    let backup = c.backup(13).expect("slot 13 has a backup");
    let proposer = c.proposer(13);
    let p13 = c.build(13, Body::default());
    let bk = c.build_by(13, Body::default(), backup);
    let day = (s.slot_start_ms(13).unwrap() / DAY_MS) as u32;
    let keys: Vec<RosterEntry> =
        c.list(day).iter().filter(|k| k.key_id != proposer.key_id && k.key_id != backup.key_id).copied().collect();
    c.apply(&p13);
    if !keys.iter().any(|k| k.key_id == c.proposer(14).key_id) {
        return None;
    }
    let mut r = Rig::voting(&s, &keys);
    for b in &chain {
        r.push(b);
    }
    let b12 = chain.last().unwrap();
    assert_eq!(r.head(), Some(Head::Block(b12.root())));
    *r.follow.lock().unwrap() = Follow::Following;
    r.core.pass();
    r.core.pass();
    r.at(13, 1);
    r.core.pass();
    r.at(13, 15_540);
    r.push(&p13);
    r.core.pass();
    r.at(13, 15_600);
    r.push(&bk);
    r.core.pass();
    assert_eq!(r.head(), Some(Head::Block(p13.root())), "P, boosted, is the head in slot 13");
    // To the deadline and the slot's end; slot 14's step LEAD_MS ahead.
    for ms in [17_001, 28_001, 29_999] {
        r.at(13, ms);
        r.core.pass();
        r.core.pass();
    }
    r.at(14, 1);
    r.core.pass();
    r.core.pass();
    let sent = r.sent.0.lock().unwrap().clone();
    let block = sent.iter().map(|b| Block::decode(b).unwrap()).find(|b| b.header.slot == 14).expect("slot 14's block");
    Some((p13.root() > bk.root(), block, p13.root()))
}

/// The real-clock devnet's race (rc.22, seen in a CI run): a timely
/// proposer's block P that comes just past the backup's time, and the
/// backup's block B just after it. P holds the boost (rank 0) and the
/// slot's committee votes it; at slot 14's start the boost is gone, and
/// slot 13's votes, which the vote shell held for their slot's end, count
/// before the duties run, so slot 14's maker builds on P, whichever of P
/// and B has the larger root. Run on two chains, one where P's root is
/// the smaller and one where it is the larger. (Slot 13's votes aren't in
/// slot 14's block here: this schedule's voteInclusionEpochs 1 with 2-slot
/// epochs leaves an epoch's last slot's votes out of the next epoch's
/// blocks, VOTES' check 1.) Must fail: the shell's votes of slot 13
/// reaching fork choice only in the pass's votes step, after the duties
/// (the order before this fix), so the maker builds on the larger root.
#[test]
fn a_timely_proposer_block_holds_its_slot_against_a_later_backup_block() {
    let mut seen = [false; 2];
    // Chains of blocks at a subset of slots 4 to 11 below block 12, until
    // P's root has been on each side of B's.
    for mask in 0u32..256 {
        let before: Vec<u64> = (4..12).filter(|s| mask & (1 << (s - 4)) != 0).collect();
        let Some((larger, block, p)) = race(&before) else { continue };
        if seen[usize::from(larger)] {
            continue;
        }
        seen[usize::from(larger)] = true;
        assert_eq!(block.header.parent_root, p, "before {before:?}, P larger {larger}: slot 14 builds on P");
        if seen == [true, true] {
            return;
        }
    }
    panic!("no chain with P's root on each side of B's: {seen:?}");
}

/// 8.2's liveness with votes and no blocks (rc.22, seen in a devnet run on
/// draft B): block 12 is the last block; slots 13 and 14 carry their
/// committees' vote pieces, from the network, and no block; slot 15's
/// proposer is silent. Each piece is of its own slot, so the vote shell
/// answers it at once and holds its vote for the slot's end (`due`). At
/// slot 15's backupDelayMs, 105 s after block 12 but within two slot
/// lengths of the last checked piece, the backup duty makes its block.
/// Must fail: the vote time taken only from the votes the votes step gives
/// fork choice (draft B, where `due` gives them before the duties), so
/// the duty reads 105 s of quiet and notes `Quiet`.
#[test]
fn a_backup_after_slots_with_votes_and_no_block_still_makes_its_block() {
    let s = backup_schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let b12 = block_12(&mut c);
    let backup = c.backup(15).expect("slot 15 has a backup");
    let mut r = Rig::new(&s, backup);
    to_slot_12(&b12, &mut r);
    for slot in [13, 14] {
        r.at(slot, 17_001);
        r.votes(&slot_votes(&c, slot, b12.root()));
        r.core.pass();
    }
    r.at(15, 1);
    r.core.pass();
    r.at(15, 15_001);
    r.core.pass();
    r.core.pass();
    let notes = r.notes.lock().unwrap().clone();
    let made = notes.iter().any(|n| matches!(n, Note::Backup { slot: 15, did: BackupDid::Made { .. }, .. }));
    assert!(made, "the backup's block of slot 15: {notes:?}");
    let sent = r.sent.0.lock().unwrap().clone();
    let block = Block::decode(&sent[0]).unwrap();
    assert_eq!((block.header.slot, block.header.proposer_key_id), (15, backup.key_id));
}
