//! The vote shell's port in the driver, on the test chain: the port holds
//! one checker for its life, so the pieces of one target rebuild its
//! checkpoint state once, refused pieces included, and a later pass's
//! pieces of that target, whatever their signers, not at all. A piece of
//! its own slot or the next is answered at once and counts after its slot;
//! a later one is neither forwarded nor held; a key's double vote goes to
//! the real pool (`shell::port`, which judges an own item for a block at
//! the current slot or the head's next) as a kind-1 item it takes, once
//! both votes' slots are over.

mod driver_common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use chain_block::frame::judge::NextSlot;
use chain_block::frame::slot_step;
use chain_block::testing::{genesis, sched, sign, Body, Chain as TestChain, Keyed, Owned, NID};
use chain_block::votes::SigSum;
use chain_exec::consensus::committees;
use chain_node::driver::chain::{DoubleProposal, Gossip};
use chain_node::driver::inbox::{Caps, Peer, Received, Ticket, TxList, VotePiece};
use chain_node::driver::ports::{Cx, HeadMove, Now, Pool, Ports, TxPort};
use chain_node::driver::run::Pass;
use chain_node::driver::vote_port::{SharedSums, VoteShell};
use chain_node::driver::vote_shell::{Forward, Sums, VoteHost};
use chain_node::driver::{Core, Open, ScheduleClock};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::shell::{Added, OwnEvent, OwnTx, Picked, Refused, Room};
use chain_node::sm::forkchoice::{ChainCheckpoint, Head, SlotClock};
use chain_node::sm::mempool::{Cfg, Rules as MRules};
use chain_tx::consensus::{decode_fault_item, ChainVote, CommitteeAggregate, Evidence};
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

/// Each verdict the network got, and whether anything was forwarded.
type Verdicts = Arc<Mutex<Vec<(Ticket, Gossip, bool)>>>;

/// The network's side, as a stub that keeps every verdict.
struct Host(Verdicts);

impl VoteHost for Host {
    fn vote_verdict(&mut self, ticket: Ticket, verdict: Gossip, forward: Forward) {
        self.0.lock().unwrap().push((ticket, verdict, forward != Forward::Nothing));
    }
}

type Eng = Engine<Logged, Peer>;

/// Each own item the pool was offered: the slot, the item, and its
/// refusal's code if it was refused.
type Pooled = Arc<Mutex<Vec<(u64, Vec<u8>, Option<u16>)>>>;

/// A folder in the temporary directory, removed when dropped.
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The real pool, the mempool shell's port on its own own.log, keeping
/// what it answered each own item.
struct Pools {
    port: ShellPort,
    seen: Pooled,
    /// The own.log's folder: last, so the pool is dropped, its file
    /// closed, before the folder goes.
    _dir: TempDir,
}

impl Pools {
    fn new(seen: Pooled) -> Pools {
        static N: AtomicUsize = AtomicUsize::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let d = std::env::temp_dir().join(format!("vport-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let rules = MRules { nonce_window: 16, hold_ms: 2_000, hold_random_wait_ms: 0 };
        let shell = Shell::open(&d.join("mempool").join("own.log"), Cfg::new([3; 32]), rules, 1, 1).unwrap().0;
        Pools { port: ShellPort::new(shell), seen, _dir: TempDir(d) }
    }
}

impl Pool<Eng> for Pools {
    fn add_own(&mut self, e: &Eng, now: Now, item: Vec<u8>) -> Result<Added, Refused> {
        let r = Pool::<Eng>::add_own(&mut self.port, e, now, item.clone());
        self.seen.lock().unwrap().push((now.slot, item, r.as_ref().err().map(|x| x.reject.code)));
        r
    }
    fn pick(&mut self, e: &Eng, now: Now, slot: u64, room: &Room) -> Picked {
        Pool::<Eng>::pick(&mut self.port, e, now, slot, room)
    }
    fn own_events(&mut self) -> Vec<OwnEvent> {
        Pool::<Eng>::own_events(&mut self.port)
    }
    fn own(&self, id: &B32) -> Option<OwnTx> {
        Pool::<Eng>::own(&self.port, id)
    }
}

impl TxPort<Eng> for Pools {
    fn pool(&mut self) -> &mut dyn Pool<Eng> {
        self
    }
    fn head(&mut self, cx: &mut Cx<'_, Eng>, m: &HeadMove) {
        self.port.head(cx, m)
    }
    fn tick(&mut self, cx: &mut Cx<'_, Eng>) {
        self.port.tick(cx)
    }
    fn double_proposals(&mut self, cx: &mut Cx<'_, Eng>, found: Vec<DoubleProposal>) {
        self.port.double_proposals(cx, found)
    }
    fn lists(&mut self, cx: &mut Cx<'_, Eng>, lists: Vec<(Peer, TxList)>) {
        self.port.lists(cx, lists)
    }
}

/// The test chain and the node under the driver.
struct Node {
    chain: TestChain,
    bs: Vec<Owned>,
    core: Core<Eng>,
    time: Arc<SetTime>,
    verdicts: Verdicts,
    pooled: Pooled,
    /// The vote shell's sums, which the proposer reads.
    sums: SharedSums,
}

fn schedule() -> Schedule {
    sched(vec![])
}

fn clock() -> ScheduleClock {
    ScheduleClock::new(Arc::new(schedule())).expect("the test chain's schedule checks")
}

/// The test chain to block `n`, and the engine under the driver with the
/// vote shell's port and the mempool's, holding the same blocks, its
/// clock in slot `n + 1`; the clock, the verdicts the port gives and the
/// own items the pool is offered.
fn to(n: u64) -> Node {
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
    let verdicts: Verdicts = Arc::default();
    let sums = SharedSums::new(Sums::new(NID));
    let shell = VoteShell::new(Box::new(Host(verdicts.clone())), sums.clone(), Box::new(KeyedSum));
    let pooled: Pooled = Arc::default();
    let ports =
        Ports { votes: Some(Box::new(shell)), txs: Some(Box::new(Pools::new(pooled.clone()))), ..Ports::default() };
    let mut core = Core::new(engine, genesis(&s).root, Open::default(), clock(), time.clone(), ports, Caps::default());
    core.pass();
    for b in &bs {
        let r =
            Received { bytes: b.block.encode(), received_ms: clock().slot_start(b.block.header.slot), ticket: None };
        core.inboxes().blocks.push(Peer::Net("peer".into()), r);
    }
    let p = core.pass();
    assert_eq!(p.snapshot.head, Some(Head::Block(bs[n as usize - 1].root())));
    Node { chain, bs, core, time, verdicts, pooled, sums }
}

/// Pushes `pieces` into the votes inbox, piece i from peer i with ticket
/// i, and runs a pass: fork choice's votes checked so far.
fn send(core: &mut Core<Eng>, pieces: &[CommitteeAggregate]) -> u64 {
    for (i, p) in pieces.iter().enumerate() {
        let piece = VotePiece { bytes: p.encode().unwrap(), ticket: Some(i as u64) };
        core.inboxes().votes.push(Peer::Net(format!("peer {i}")), piece);
    }
    core.pass().snapshot.counts.votes_checked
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

/// `p` with its signature's byte `at` changed: its 8.3 check refuses it
/// after the same reads.
fn tampered(p: &CommitteeAggregate, at: usize) -> CommitteeAggregate {
    let mut x = p.clone();
    x.signature[at] ^= 1;
    x
}

/// Pushes `pieces` into the votes inbox, each from its own peer, and runs
/// a pass: the tree's rebuilds in it.
fn pass(core: &mut Core<Eng>, pieces: &[CommitteeAggregate], from: u64) -> u64 {
    for (i, p) in pieces.iter().enumerate() {
        let piece = VotePiece { bytes: p.encode().unwrap(), ticket: Some(from + i as u64) };
        core.inboxes().votes.push(Peer::Net(format!("peer {}", from + i as u64)), piece);
    }
    let before = core.chain().tree().rebuilds();
    core.pass();
    core.chain().tree().rebuilds() - before
}

#[test]
fn the_pieces_of_one_target_rebuild_its_state_once() {
    // Slot 3's vote for block 3, its target block 2: one honest piece and
    // four whose signatures are wrong, each a state rebuild with a check
    // of its own and one in all with the port's checker; the next pass's
    // pieces of the same target, none.
    let Node { chain, bs, mut core, .. } = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    assert_eq!(v.target.root, bs[1].root());
    let good = piece(&chain, v, 0, vec![1, 1, 0]);
    let mut first = vec![good.clone()];
    first.extend((40..44).map(|at| tampered(&good, at)));
    assert_eq!(pass(&mut core, &first, 0), 1, "one rebuild for five pieces of one target");
    let later: Vec<CommitteeAggregate> = (44..47).map(|at| tampered(&good, at)).collect();
    assert_eq!(pass(&mut core, &later, 10), 0, "the target's reads kept across passes");
    // Pieces of the same target with other signers: the first check read
    // every entry of the vote's day, so they need none.
    let others: Vec<CommitteeAggregate> =
        [[1, 0, 0], [0, 1, 0], [0, 0, 1], [1, 1, 1]].iter().map(|c| piece(&chain, v, 0, c.to_vec())).collect();
    assert_eq!(pass(&mut core, &others, 20), 0, "one rebuild a target and day, whatever the signers");
}

#[test]
fn a_piece_of_its_own_slot_is_answered_at_once_and_counts_from_the_next() {
    // P53 8.8: check 5 delays a vote's effect on fork choice to the next
    // slot and never delays its forward. Slot 5's vote in slot 5: the
    // honest piece gets Accept with its sum forwarded, a bad one Reject, in
    // the same pass; fork choice takes the vote in slot 6.
    let Node { chain, bs, mut core, time, verdicts, .. } = to(4);
    // The test chain names no target past its own head's slot: block 4
    // opens epoch 2, the target of slot 5's vote.
    let epoch = schedule().epoch(5).unwrap();
    let v = ChainVote { target: ChainCheckpoint { epoch, root: bs[3].root() }, ..chain.vote(5, 0, bs[3].root()).vote };
    let good = piece(&chain, v, 0, vec![1, 1, 0]);
    let bad = tampered(&good, 40);
    let checked = |core: &mut Core<Eng>| core.pass().snapshot.counts.votes_checked;
    let before = checked(&mut core);
    for (i, p) in [good, bad].iter().enumerate() {
        core.inboxes()
            .votes
            .push(Peer::Net(format!("peer {i}")), VotePiece { bytes: p.encode().unwrap(), ticket: Some(i as u64) });
    }
    assert_eq!(checked(&mut core), before, "no effect on fork choice in its own slot");
    assert_eq!(*verdicts.lock().unwrap(), [(0, Gossip::Accept, true), (1, Gossip::Reject, false)]);
    time.set(clock().slot_start(6) + 1);
    assert_eq!(checked(&mut core), before + 1, "counted from the next slot");
    assert_eq!(verdicts.lock().unwrap().len(), 2, "one verdict a piece");
}

#[test]
fn a_piece_of_the_next_slot_is_answered_at_once_and_counts_after_its_slot() {
    // One slot of clock disparity (8.8, the spec lane's ruling of 12 Nov
    // 2026): slot 5's vote in slot 4 is checked, answered Accept and its
    // sum forwarded at once; fork choice takes it in slot 6, not 5.
    let Node { chain, bs, mut core, time, verdicts, .. } = to(3);
    let epoch = schedule().epoch(5).unwrap();
    assert_eq!(schedule().epoch(4), Some(epoch));
    let v = ChainVote { target: ChainCheckpoint { epoch, root: bs[2].root() }, ..chain.vote(5, 0, bs[2].root()).vote };
    let before = core.pass().snapshot.counts.votes_checked;
    assert_eq!(send(&mut core, &[piece(&chain, v, 0, vec![1, 1, 0])]), before);
    assert_eq!(*verdicts.lock().unwrap(), [(0, Gossip::Accept, true)]);
    time.set(clock().slot_start(5) + 1);
    assert_eq!(core.pass().snapshot.counts.votes_checked, before, "not in its own slot");
    time.set(clock().slot_start(6) + 1);
    assert_eq!(core.pass().snapshot.counts.votes_checked, before + 1, "from the slot after it");
}

#[test]
fn a_piece_two_slots_ahead_is_neither_forwarded_nor_held() {
    // In slot 5, slot 7's vote: past one slot of clock disparity, Ignore at
    // once and nothing forwarded, whether its head is held (else 8.3 would
    // refuse it, its target not its slot's epoch) or not (else it would be
    // held for its head, with no verdict yet).
    let Node { bs, mut core, verdicts, .. } = to(4);
    let target = ChainCheckpoint { epoch: schedule().epoch(5).unwrap(), root: bs[3].root() };
    let known = ChainVote { slot: 7, head: bs[3].root(), target, ..ChainVote::default() };
    let unknown = ChainVote { head: [9; 32], ..known };
    let p = |vote| CommitteeAggregate { vote, committee: 0, counts: vec![1, 1, 0], signature: [0; 96] };
    send(&mut core, &[p(known), p(unknown)]);
    assert_eq!(*verdicts.lock().unwrap(), [(0, Gossip::Ignore, false), (1, Gossip::Ignore, false)]);
}

/// A FAULTS item's verdict at the slot after `c`'s head, as a block there
/// would judge it (8.5).
fn judged(c: &TestChain, item: &[u8]) -> Result<(), chain_tx::codes::Reject> {
    let ev = decode_fault_item(item)?;
    let p = c.parent();
    let step = slot_step(&p, c.slot + 1, &c.inputs()).unwrap();
    let n = NextSlot::new(&p, &step, &c.inputs()).unwrap().unwrap();
    let mut o = n.state(&p).unwrap();
    let mut b = n.faults_block(&p, &c.inputs()).unwrap();
    n.fault(&mut o, &p, &c.inputs(), &mut b, &ev).unwrap()
}

#[test]
fn a_double_vote_goes_to_the_pool_as_a_kind_1_item() {
    // Member 0 of slot 3's committee votes v, then a piece of v with another
    // source root carries members 0 and 1: it is forwarded for member 1,
    // and member 0's two votes reach the pool as this node's own FAULTS
    // item, which a block at the next slot takes.
    let Node { chain, bs, mut core, verdicts, pooled, .. } = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    let w = ChainVote { source: ChainCheckpoint { root: [7; 32], ..v.source }, ..v };
    send(&mut core, &[piece(&chain, v, 0, vec![1, 0, 0]), piece(&chain, w, 0, vec![1, 1, 0])]);
    assert_eq!(*verdicts.lock().unwrap(), [(0, Gossip::Accept, true), (1, Gossip::Accept, true)]);
    let seen = pooled.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "one item for member 0");
    assert_eq!((seen[0].0, seen[0].2), (5, None), "the pool took it");
    // A FaultPoolItem: its schema and version, then the FAULTS item.
    let item = &seen[0].1[4..];
    let committed = chain.committed();
    let cx = chain.cx(5, &committed);
    let member = committees::of_slot(&chain.state, &cx, 3).unwrap().members[0][0];
    let day = (chain.sched.slot_start_ms(3).unwrap() / chain_tx::rules::DAY_MS) as u32;
    match decode_fault_item(item).unwrap() {
        Evidence::Votes { key_id, .. } => assert_eq!(key_id, chain.list(day)[member as usize].key_id),
        e => panic!("{e:?}"),
    }
    assert_eq!(judged(&chain, item), Ok(()));
}

/// Slot `slot`'s vote of the test chain whose head and target are `head`,
/// and the same with another source root: a double vote.
fn double(chain: &TestChain, slot: u64, head: B32) -> (ChainVote, ChainVote) {
    let epoch = schedule().epoch(slot).unwrap();
    let v = ChainVote { target: ChainCheckpoint { epoch, root: head }, ..chain.vote(slot, 0, head).vote };
    (v, ChainVote { source: ChainCheckpoint { root: [7; 32], ..v.source }, ..v })
}

#[test]
fn a_double_vote_of_the_current_slot_goes_to_the_pool_once_its_slot_is_over() {
    // Block 5 hasn't come: the pool judges an own item for a block at slot
    // 5, which 8.5's check 1 takes no slot-5 vote in (0x2C04). The pair
    // waits, and at slot 6 the pool takes it: offered once, then.
    let Node { chain, bs, mut core, time, verdicts, pooled, .. } = to(4);
    let (v, w) = double(&chain, 5, bs[3].root());
    send(&mut core, &[piece(&chain, v, 0, vec![1, 0, 0]), piece(&chain, w, 0, vec![1, 0, 0])]);
    assert_eq!(*verdicts.lock().unwrap(), [(0, Gossip::Accept, true), (1, Gossip::Ignore, false)]);
    time.set(clock().slot_start(6) + 1);
    core.pass();
    let seen = pooled.lock().unwrap().clone();
    assert_eq!(seen.iter().map(|x| (x.0, x.2)).collect::<Vec<_>>(), [(6, None)], "offered at slot 6 and taken");
}

#[test]
fn a_double_vote_of_the_next_slot_goes_to_the_pool_after_that_slot() {
    // In slot 4, slot 5's double vote: the pool judges for a block at slot
    // 4, then 5, and refuses both (0x2C04); the pair waits for slot 6.
    let Node { chain, bs, mut core, time, pooled, .. } = to(3);
    let (v, w) = double(&chain, 5, bs[2].root());
    send(&mut core, &[piece(&chain, v, 0, vec![1, 0, 0]), piece(&chain, w, 0, vec![1, 0, 0])]);
    time.set(clock().slot_start(5) + 1);
    core.pass();
    time.set(clock().slot_start(6) + 1);
    core.pass();
    let seen = pooled.lock().unwrap().clone();
    assert_eq!(seen.iter().map(|x| (x.0, x.2)).collect::<Vec<_>>(), [(6, None)], "offered at slot 6 and taken");
}

#[test]
fn a_flood_of_one_actors_double_votes_leaves_the_sums_one_message() {
    // The merge review's P6 on the test chain: slot 3's committee members 0
    // and 1, the actor's keys, sign 4,096 valid votes, each with its own
    // source root; then member 2 signs the chain's vote alone. The sums the
    // proposer reads hold the actor's first message and the honest one,
    // and the pool gets one kind-1 item for each actor key.
    let Node { chain, bs, mut core, verdicts, pooled, sums, .. } = to(4);
    let v = chain.vote(3, 0, bs[2].root()).vote;
    let flood: Vec<CommitteeAggregate> = (0..4_096u16)
        .map(|i| {
            let mut root = [7; 32];
            root[..2].copy_from_slice(&i.to_be_bytes());
            piece(&chain, ChainVote { source: ChainCheckpoint { root, ..v.source }, ..v }, 0, vec![1, 1, 0])
        })
        .chain([piece(&chain, v, 0, vec![0, 0, 1])])
        .collect();
    // The votes inbox takes 1,024 a pass.
    for (n, chunk) in flood.chunks(1_000).enumerate() {
        for (i, p) in chunk.iter().enumerate() {
            let ticket = (n * 1_000 + i) as u64;
            let piece = VotePiece { bytes: p.encode().unwrap(), ticket: Some(ticket) };
            core.inboxes().votes.push(Peer::Net(format!("peer {ticket}")), piece);
        }
        core.pass();
    }
    let held = sums.0.lock().unwrap().pieces();
    let mut sources: Vec<B32> = held.iter().map(|p| p.vote.source.root).collect();
    sources.sort();
    let mut want = vec![[7; 32], v.source.root];
    want[0][..2].copy_from_slice(&[0, 0]);
    want.sort();
    assert_eq!(sources, want, "the actor's first message and the honest one");
    let forwarded: Vec<u64> = verdicts.lock().unwrap().iter().filter(|v| v.2).map(|v| v.0).collect();
    assert_eq!(forwarded, [0, 4_096]);
    let taken = pooled.lock().unwrap().iter().filter(|x| x.2.is_none()).count();
    assert_eq!(taken, 2, "one kind-1 item for each actor key");
}
