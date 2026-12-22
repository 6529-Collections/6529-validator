//! The vote shell's check and running sums (`driver::vote_shell`) on the
//! engine itself: chain-block's test chain's blocks through the driver,
//! then pieces of their votes as the network delivers them, in 8.8's
//! order; on target checkpoint states slot processing makes, among them
//! 8.9's targetState case on the test chain, whose clock and roster fix
//! are the logs'.
//!
//! targetState's test and the vote after an empty epoch run on the core's
//! `votes::check_piece_at_target` (the reference: no lookahead on a
//! checkpoint state), and make slot processing count (mutant MA, no slot
//! processing, fails them). A mutant that advances the target's state to
//! one slot short of the epoch's first (MS) is equivalent on the logs'
//! clock: an epoch never crosses a day there, and the next day's roster
//! is fixed at 12:00, 12 hours before the day, so no read 8.3's check
//! makes differs between the epoch's first slot and the slot before it.
//! Only a clock whose epochs cross a day could tell them apart.

mod driver_common;

use std::sync::Arc;

use chain_block::testing::{genesis, sched, sign, Body, Chain as TestChain, Keyed, Owned, NID};
use chain_block::votes::SigSum;
use chain_exec::consensus::committees;
use chain_exec::consensus::votes::{check_piece_at_target, NotCounted};
use chain_node::driver::inbox::{Caps, Peer, Received};
use chain_node::driver::ports::Now;
use chain_node::driver::run::Pass;
use chain_node::driver::vote_shell::{check, Bad, Checked, Checker, Forward, Sums};
use chain_node::driver::{Core, Open, Ports, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::sm::forkchoice::{ChainCheckpoint, Head, SlotClock};
use chain_tx::consensus::{ChainVote, CommitteeAggregate};
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use driver_common::{Logged, SetTime};

struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// The stand-in's group law (`testing::sign`).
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

type Eng = Engine<Logged, Peer>;

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

/// The test chain to block `n`, and the engine under the driver holding
/// the same blocks, its clock in slot `n + 1`.
fn to(n: u64) -> (TestChain, Vec<Owned>, Core<Eng>) {
    let s = schedule();
    let mut chain = TestChain::anchored(s.clone(), genesis(&s));
    let mut bs = Vec::new();
    for slot in 1..=n {
        let b = chain.build(slot, Body::default());
        chain.apply(&b);
        bs.push(b);
    }
    let engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let time = SetTime::at(clock().slot_start(n + 1) + 1, true);
    let anchor = genesis(&s).root;
    let mut core = Core::new(engine, anchor, Open::default(), clock(), time, Ports::default(), Caps::default());
    core.pass();
    for b in &bs {
        let r =
            Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
        core.inboxes().blocks.push(Peer::Net("peer".into()), r);
    }
    let p = core.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[n as usize - 1].root())));
    (chain, bs, core)
}

fn now(slot: u64) -> Now {
    Now { ms: clock().slot_start(slot) + 1, may_sign: true, slot }
}

/// Committee `committee` of `vote`'s slot on `c`, with `counts`, signed by
/// the stand-in over the counted keys.
fn piece(c: &TestChain, vote: ChainVote, committee: u16, counts: Vec<u8>) -> CommitteeAggregate {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    let members = committees::of_slot(&c.state, &cx, vote.slot).unwrap().members;
    let m = &members[usize::from(committee)];
    let day = (c.sched.slot_start_ms(vote.slot).unwrap() / chain_tx::rules::DAY_MS) as u32;
    let list = c.list(day);
    let counted: Vec<(&[u8; 48], u16)> =
        m.iter().zip(&counts).filter(|x| *x.1 > 0).map(|(&i, &n)| (&list[i as usize].pubkey, u16::from(n))).collect();
    CommitteeAggregate { vote, committee, counts, signature: sign(&vote.digest(&NID), &counted) }
}

fn bytes(p: &CommitteeAggregate) -> Vec<u8> {
    p.encode().unwrap()
}

#[test]
fn an_honest_piece_counts_with_its_keys() {
    // Slot 3's vote for block 3 at slot 5, its target block 2 (epoch 1's
    // checkpoint): every check passes, and the keys are committee 0's
    // members' keyIds.
    let (chain, bs, core) = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    assert_eq!(v.target.root, bs[1].root());
    let p = piece(&chain, v, 0, vec![1, 1, 0]);
    let Checked::Counted { piece: got, signers, keys, .. } = check(core.chain(), now(5), &bytes(&p)) else {
        panic!("not counted");
    };
    assert_eq!(*got, p);
    assert_eq!(signers.iter().map(|s| s.1).collect::<Vec<_>>(), [1, 1, 0]);
    let committed = chain.committed();
    let cx = chain.cx(5, &committed);
    let members = committees::of_slot(&chain.state, &cx, 3).unwrap().members;
    let day = (chain.sched.slot_start_ms(3).unwrap() / chain_tx::rules::DAY_MS) as u32;
    let want: Vec<_> = members[0][..2].iter().map(|&i| chain.list(day)[i as usize].key_id).collect();
    assert_eq!(keys, want);
}

#[test]
fn each_check_fails_in_8_8s_order() {
    let (chain, bs, core) = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    let e = core.chain();
    // Bytes that don't decode.
    assert!(matches!(check(e, now(5), &[1, 2, 3]), Checked::Refused(Bad::Decode(_))));
    // Check 1: at slot 7 (epoch 3) a vote of epoch 1 is two epochs back.
    assert_eq!(check(e, now(7), &bytes(&piece(&chain, v, 0, vec![1, 0, 0]))), Checked::Outside);
    // Check 2: a head the engine doesn't hold.
    let unknown = ChainVote { head: [9; 32], ..v };
    assert_eq!(check(e, now(5), &bytes(&piece(&chain, unknown, 0, vec![1, 0, 0]))), Checked::Unknown { root: [9; 32] });
    // Check 3: a vote of slot 2 whose head is block 3.
    let late_head = ChainVote { slot: 2, ..v };
    let p = CommitteeAggregate { vote: late_head, ..piece(&chain, v, 0, vec![1, 0, 0]) };
    assert_eq!(check(e, now(5), &bytes(&p)), Checked::Refused(Bad::HeadAfterVote));
    // Check 4: block 1 is not epoch 1's checkpoint block on block 3's chain.
    let off = ChainVote { target: ChainCheckpoint { root: bs[0].root(), ..v.target }, ..v };
    let p = CommitteeAggregate { vote: off, ..piece(&chain, v, 0, vec![1, 0, 0]) };
    assert_eq!(check(e, now(5), &bytes(&p)), Checked::Refused(Bad::OffTarget));
    // Check 5: the vote's own slot isn't over.
    // It is checked at once all the same, and its effect waits (P53 8.8).
    assert!(matches!(check(e, now(3), &bytes(&piece(&chain, v, 0, vec![1, 0, 0]))), Checked::Ahead { slot: 3, .. }));
    // 8.3: a signature by the wrong keys.
    let mut bad = piece(&chain, v, 0, vec![1, 0, 0]);
    bad.signature = piece(&chain, v, 0, vec![0, 1, 0]).signature;
    assert!(matches!(check(e, now(5), &bytes(&bad)), Checked::Refused(Bad::Check(_))));
}

#[test]
fn the_sums_forward_new_signers_only_and_feed_the_merge() {
    // A first piece is its own sum; a copy forwards nothing; a piece with
    // a new signer forwards the sum, as one 8-bit piece while every count
    // is at most 255. The parts are what the merge reads. Past the
    // inclusion window the sum goes.
    let (chain, bs, _) = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    let (a, ab) = (piece(&chain, v, 0, vec![1, 0, 0]), piece(&chain, v, 0, vec![1, 1, 0]));
    let mut sums = Sums::new(NID);
    assert_eq!(sums.offer(&a, &KeyedSum), Forward::Sum(vec![bytes(&a)]));
    assert_eq!(sums.offer(&a, &KeyedSum), Forward::Nothing);
    let Forward::Sum(sent) = sums.offer(&ab, &KeyedSum) else { panic!("no sum") };
    assert_eq!(sent.len(), 1);
    let sum = CommitteeAggregate::decode(&sent[0]).unwrap();
    assert_eq!(sum.counts, vec![2, 1, 0]);
    assert_eq!(sums.pieces(), [sum]);
    // The logs' window is 2 epochs: slot 3 (epoch 1) is out at epoch 3.
    let s = schedule();
    sums.prune(&s, 5);
    assert_eq!(sums.len(), 1);
    sums.prune(&s, 6);
    assert!(sums.is_empty());
}

/// A test chain from the anchor with blocks at `slots`.
fn branch(slots: &[u64]) -> (TestChain, Vec<Owned>) {
    let s = schedule();
    let mut c = TestChain::anchored(s.clone(), genesis(&s));
    let mut bs = Vec::new();
    for &slot in slots {
        let b = c.build(slot, Body::default());
        c.apply(&b);
        bs.push(b);
    }
    (c, bs)
}

/// Slot `slot`'s committees on `c` (its head's view, a slot of its next
/// epoch at most).
fn members(c: &TestChain, slot: u64) -> Vec<Vec<u32>> {
    let committed = c.committed();
    let cx = c.cx(c.slot + 1, &committed);
    committees::of_slot(&c.state, &cx, slot).unwrap().members
}

#[test]
fn a_vote_is_checked_on_its_targets_state_not_the_heads() {
    // 8.8: a piece's 8.3 checks run on its target's checkpoint state. Two
    // branches from block 1: A with blocks at slots 2, 4 and 6, B at 4 and
    // 6. A's slot-2 reveal is in its epoch-1 mix and B has none, so
    // RandaoMix[1], epoch 3's seed, differs, and so do slot 7's committees.
    // The engine holds both. A vote of slot 7 for the branch that isn't
    // the head, its target that branch's block 6, counts on its target's
    // state, though the head's committees would refuse it.
    let (a, ba) = branch(&[1, 2, 4, 6]);
    let (b, bb) = branch(&[1, 4, 6]);
    assert_eq!(ba[0].root(), bb[0].root());
    assert_ne!(members(&a, 7), members(&b, 7), "the branches' epoch-3 committees differ");
    let s = schedule();
    let engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let time = SetTime::at(clock().slot_start(8) + 1, true);
    let mut core =
        Core::new(engine, genesis(&s).root, Open::default(), clock(), time, Ports::default(), Caps::default());
    core.pass();
    for x in ba.iter().chain(&bb[1..]) {
        let r =
            Received { bytes: x.block.encode(), received_ms: clock().slot_start(x.block.header.slot), ticket: None };
        core.inboxes().blocks.push(Peer::Net("peer".into()), r);
    }
    core.pass();
    let head = core.chain().tree().head();
    assert!(head == ba[3].root() || head == bb[2].root(), "the head is one branch's block 6");
    // The other branch.
    let (x, x6) = if head == ba[3].root() { (&b, bb[2].root()) } else { (&a, ba[3].root()) };
    let (h, h_state) = if head == ba[3].root() { (&a, &a.state) } else { (&b, &b.state) };
    let day = (x.sched.slot_start_ms(7).unwrap() / chain_tx::rules::DAY_MS) as u32;
    let vote = ChainVote {
        slot: 7,
        head: x6,
        source: ChainCheckpoint::default(),
        target: ChainCheckpoint { epoch: 3, root: x6 },
        roster_root: x.roster_root(day),
    };
    let m = &members(x, 7)[0];
    let counted: Vec<(&[u8; 48], u16)> = m.iter().map(|&i| (&x.list(day)[i as usize].pubkey, 1)).collect();
    let p = CommitteeAggregate {
        vote,
        committee: 0,
        counts: vec![1; m.len()],
        signature: sign(&vote.digest(&NID), &counted),
    };
    let mut checker = Checker::default();
    let got = checker.check(core.chain(), now(8), &bytes(&p));
    assert!(matches!(got, Checked::Counted { .. }), "{got:?}");
    assert_eq!(checker.kept(), 1);
    // The head's view refuses it: its committees are the other branch's.
    let committed = h.committed();
    let cx = h.cx(8, &committed);
    assert!(chain_exec::consensus::votes::check_piece(h_state, &cx, &p).unwrap().is_err());
    // Checked again from the kept reads, the same, with no rebuild.
    let rebuilds = core.chain().tree().rebuilds();
    assert_eq!(checker.check(core.chain(), now(8), &bytes(&p)), got);
    assert_eq!(core.chain().tree().rebuilds(), rebuilds);
}

/// An engine under the driver holding `blocks`, its clock in slot `at`.
fn engine_with(blocks: &[&Owned], at: u64) -> Core<Eng> {
    let s = schedule();
    let engine =
        Engine::from_anchor(Logged::new(), &genesis(&s), s.clone(), Arc::new(Keyed), Arc::new(NoDays)).unwrap();
    let time = SetTime::at(clock().slot_start(at) + 1, true);
    let mut core =
        Core::new(engine, genesis(&s).root, Open::default(), clock(), time, Ports::default(), Caps::default());
    core.pass();
    for x in blocks {
        let r =
            Received { bytes: x.block.encode(), received_ms: clock().slot_start(x.block.header.slot), ticket: None };
        core.inboxes().blocks.push(Peer::Net("peer".into()), r);
    }
    core.pass();
    core
}

/// A vote of `slot` with `head` and target `(epoch, root)`, naming the
/// roster `c` holds for the slot's day.
fn vote_on(c: &TestChain, slot: u64, head: B32, epoch: u64, root: B32) -> ChainVote {
    let day = (c.sched.slot_start_ms(slot).unwrap() / chain_tx::rules::DAY_MS) as u32;
    ChainVote {
        slot,
        head,
        source: ChainCheckpoint::default(),
        target: ChainCheckpoint { epoch, root },
        roster_root: c.roster_root(day),
    }
}

#[test]
fn a_target_is_rebuilt_once_however_its_pieces_signers_vary() {
    // The branch that isn't the head, as above: its block 6's state is a
    // rebuild away. Pieces of committee 0 signed by one member, the same
    // again, another, and all: the first check rebuilds it and reads every
    // roster entry of the vote's day, and the others are answered from the
    // kept reads, whatever their signers.
    let (a, ba) = branch(&[1, 2, 4, 6]);
    let (b, bb) = branch(&[1, 4, 6]);
    let blocks: Vec<&Owned> = ba.iter().chain(&bb[1..]).collect();
    let core = engine_with(&blocks, 8);
    let head = core.chain().tree().head();
    let (x, x6) = if head == ba[3].root() { (&b, bb[2].root()) } else { (&a, ba[3].root()) };
    let v = vote_on(x, 7, x6, 3, x6);
    let n = members(x, 7)[0].len();
    assert!(n >= 2);
    let only = |i: usize| (0..n).map(|j| u8::from(j == i)).collect::<Vec<u8>>();
    let pieces =
        [piece(x, v, 0, only(0)), piece(x, v, 0, only(0)), piece(x, v, 0, only(1)), piece(x, v, 0, vec![1; n])];
    let mut checker = Checker::default();
    let mut rebuilt = Vec::new();
    for p in pieces.iter().chain([&pieces[3]]) {
        let before = core.chain().tree().rebuilds();
        let got = checker.check(core.chain(), now(8), &bytes(p));
        assert!(matches!(got, Checked::Counted { .. }), "{got:?}");
        rebuilt.push(core.chain().tree().rebuilds() - before);
    }
    assert_eq!(rebuilt, [1, 0, 0, 0, 0]);
}

/// The chain-node copy of the spec's section 8 vectors.
fn spec8() -> serde_json::Value {
    let v: serde_json::Value =
        serde_json::from_str(include_str!("../vectors/forkchoice/chain-spec-vectors.json")).expect("JSON");
    v["8"].clone()
}

#[test]
fn the_target_state_vector_on_the_test_chain() {
    // 8.9's targetState: block 1, at 06:00 on day N0, is epoch 2's
    // checkpoint on a chain with no block at slots 2 to 4. Its post-state
    // holds no roster of day N0 + 1, which the 12:00 fix at slot 2
    // writes; the checkpoint state, block 1's post-state advanced through
    // slot processing to slot 4, epoch 2's first slot, holds it. Slot 4's
    // vote, naming N0 + 1's roster, counts there, every member a signer,
    // and fails 8.3's roster check on block 1's own post-state, as the
    // vector's blockState. The committees and roster of slot 4 are those
    // a block at slot 4 reads on this chain.
    let x = spec8()["targetState"].clone();
    let (own, b1) = branch(&[1]);
    let (four, _) = branch(&[1, 4]);
    assert_eq!(x["targetBlock"]["slot"], b1[0].block.header.slot);
    let core = engine_with(&[&b1[0]], 5);
    let r1 = b1[0].root();
    let slot = x["vote"]["slot"].as_u64().unwrap();
    let epoch = x["vote"]["target"]["epoch"].as_u64().unwrap();
    assert_eq!((slot, epoch), (4, 2));
    let n = members(&four, slot)[0].len();
    let p = piece(&four, vote_on(&four, slot, r1, epoch, r1), 0, vec![1; n]);
    let mut checker = Checker::default();
    let got = checker.check(core.chain(), now(5), &bytes(&p));
    let Checked::Counted { signers, .. } = &got else { panic!("{got:?}") };
    assert_eq!(x["checkpointState"]["accepted"], true);
    assert_eq!(signers.len(), n);
    assert!(signers.iter().all(|s| s.1 == 1));
    assert_eq!(check(core.chain(), now(5), &bytes(&p)), got);
    // Block 1's own post-state, which holds no roster of N0 + 1, refuses
    // the vote with the vector's blockState, code and detail.
    let committed = own.committed();
    let cx = own.cx(own.slot + 1, &committed);
    let Err(NotCounted::Refused(r)) = check_piece_at_target(&own.state, &cx, &p).unwrap() else {
        panic!("block 1's own state takes the vote")
    };
    assert_eq!(
        (u64::from(r.code), u64::from(r.detail)),
        (x["blockState"]["code"].as_u64().unwrap(), x["blockState"]["detail"].as_u64().unwrap())
    );
    assert_eq!((r.code, r.detail), (chain_tx::codes::VOTE_ROSTER, 65_536));
}

#[test]
fn a_vote_after_an_empty_epoch_counts_on_its_targets_state() {
    // 8.8 has no lookahead on a checkpoint state (the reference, on
    // the reference). Block 5, of epoch 2, is epoch 4's checkpoint, epoch 3 (slots 6
    // and 7) empty. Block 5's lastEpoch is 2, so a one-epoch lookahead
    // would hold epoch 4's vote back for good; on the checkpoint state
    // seedMix(4) is RandaoMix[2], the seed every block of epoch 4 on this
    // chain draws from, and slot 8's vote counts. Its committee is the one
    // a block at slot 8 reads.
    let (_, ba) = branch(&[1, 2, 4, 5]);
    let (c8, _) = branch(&[1, 2, 4, 5, 8]);
    let core = engine_with(&ba.iter().collect::<Vec<_>>(), 9);
    let b5 = ba[3].root();
    assert_eq!(core.chain().tree().head(), b5);
    let n = members(&c8, 8)[0].len();
    let p = piece(&c8, vote_on(&c8, 8, b5, 4, b5), 0, vec![1; n]);
    let mut checker = Checker::default();
    let got = checker.check(core.chain(), now(9), &bytes(&p));
    assert!(matches!(got, Checked::Counted { .. }), "{got:?}");
    // And from the kept reads, which have no lookahead either.
    assert_eq!(checker.check(core.chain(), now(9), &bytes(&p)), got);
}
