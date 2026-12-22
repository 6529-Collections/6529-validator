//! The cut gate's network: four nodes in one test process, each the real
//! driver on the real engine, joined by an in-memory mesh and stepped on
//! one clock the test sets. No thread, no process, no socket: the same run
//! gives the same blocks every time.
//!
//! - [`Launch`]: the chain under test, its genesis (chain-block's test
//!   roster, on the launch rules), its T0 and its NETWORK_ID, and when the
//!   nodes first start;
//! - [`Net`]: the four nodes, the roster's keys shared among them, and the
//!   mesh. [`Net::run_to`] steps the clock and passes every node, and the
//!   mesh hands each block a node publishes to the other three;
//! - what the checks read: every block published ([`Sent`]), and each
//!   node's snapshot;
//! - [`Net::real`]: the same four on real BLS keys, each signing through a
//!   chain signer of its own (`keys::chain_signer`, its records durable in
//!   the node's folder), as a node's key ring signs, every signature and
//!   refusal kept ([`Signed`]);
//! - sync: each node runs sync's real shell (`chain_node::sync::SyncShell`)
//!   over [`MeshSync`], whose requests the mesh answers from the asked
//!   node's engine and store, as a node's chain-status and chain-blocks
//!   answer them; a node can be cut off ([`Net::cut`]), taken down
//!   ([`Net::down`]), muted ([`Net::mute`]), and can answer chain-status
//!   with a claim of its own ([`Net::claim`]).
//!
//! What a node runs is what a release runs, the transport and the clock
//! aside: the engine's import and fork choice, the duties as the node
//! wires them (`node::chain_engine::run`: the planner on the engine's
//! draw, the proposer and the voter), and the vote shell
//! (`driver::vote_port::VoteShell`): each piece checked against the
//! engine, the running sums the proposer merges into VOTES, and the
//! voter's own pieces through it too (`own_out`), as a node's own votes
//! never come back from the network. The signatures
//! are chain-block's stand-in BLS (`testing::sign`, `Keyed`), as every
//! chain-node test uses; the real BLS run is the gate's main test.
#![allow(dead_code)]

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chain_block::anchor::Anchor;
use chain_block::anchor::GenesisFiles;
use chain_block::codec::Block;
use chain_block::genesis::{entry0, roster, WalletList};
use chain_block::roots::{block_root, proposal_digest};
use chain_block::testing::{genesis, sign, Chain as TestChain, Keyed};
use chain_exec::consensus::{randao, RosterEntry};
use chain_exec::tdh::TdhLeaf;
use chain_node::bls::{KeysBls, KeysSigSum};
use chain_node::driver::chain::Gossip;
use chain_node::driver::draw::EngineDraw;
use chain_node::driver::duties::{Duties, KeySigner, Shared, SignRefused, Signature, Signer};
use chain_node::driver::inbox::Ticket;
use chain_node::driver::inbox::{Caps, Peer, Received, SyncAnswer, SyncFailure, SyncResult, VotePiece};
use chain_node::driver::planner::Planner;
use chain_node::driver::ports::{Cx, Follow, Now, ReadPort, SyncPort, VotePort};
use chain_node::driver::proposer::{Note, Proposer, Publish};
use chain_node::driver::run::Pass;
use chain_node::driver::snapshot::Snapshot;
use chain_node::driver::vote_port::{SharedSums, VoteShell};
use chain_node::driver::vote_shell::{Forward, Sums, VoteHost};
use chain_node::driver::voter::{self, VoteOut, Voter};
use chain_node::driver::{Core, Open, Ports, ScheduleClock, Time};
use chain_node::engine::daily::{Daily, OwnDay};
use chain_node::engine::Engine;
use chain_node::keyring::{OwnKey, RingSigner};
use chain_node::read::ports::{ports as read_ports, EngineRead, Reads};
use chain_node::sm::forkchoice::{ChainVote, SlotClock, Vote};
use chain_node::store::index::Index;
use chain_node::store::mem::MemStore;
use chain_node::store::{Known, Store};
use chain_node::sync::{Cfg as SyncCfg, SyncNet, SyncPeer, SyncShell};
use chain_node::wire::Status;
use chain_tx::consensus::CommitteeAggregate;
use chain_tx::consensus::{AuthKey, Authorization};
use chain_tx::hash::keccak256;
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::testing::Wallet;
use keys::bls::SecretKey;
use keys::chain_signer::ChainSigner;

/// The engine each node runs.
pub type Eng = Engine<MemStore, Peer>;

/// How many nodes the gate runs.
pub const NODES: usize = 4;

/// Entry 0's day in chain-block's test roster (its RosterFile names day
/// N0 - 1), as `testing::N0`.
pub const N0: u32 = chain_block::testing::N0;

/// The time between passes, in each step of [`Net::run_to`]: the
/// driver's own cadence (`run::PASS_EVERY`). A coarser step would make a
/// node that starts following in a pass's sync step, after its duties ran,
/// wait past the slot's blockSendMs for its next pass.
pub const STEP_MS: u64 = chain_node::driver::run::PASS_EVERY.as_millis() as u64;

/// The chain a gate run launches.
#[derive(Clone, Debug)]
pub struct Launch {
    /// The chain's NETWORK_ID, which every chain signature binds.
    pub nid: B32,
    /// Entry 0's activation: T0.
    pub t0_ms: u64,
    /// When the nodes first start, at or after T0.
    pub start_ms: u64,
}

impl Launch {
    /// The chain launched at day N0's start, with chain-block's test
    /// network ID, the nodes starting `after_ms` later.
    pub fn at_day_start(after_ms: u64) -> Launch {
        let t0_ms = u64::from(N0) * DAY_MS;
        Launch { nid: chain_block::testing::NID, t0_ms, start_ms: t0_ms + after_ms }
    }

    /// Version 1's launch rules (30 s slots, 8 a epoch, the roster fixed
    /// at 22:00) from T0, one entry.
    pub fn schedule(&self) -> Schedule {
        let s = Schedule::new(vec![Entry::new(1, Rules::v1(self.nid).params(), 0, self.t0_ms)], self.nid);
        assert!(s.check().is_empty(), "the launch schedule checks: {:?}", s.check());
        s
    }

    pub fn clock(&self) -> ScheduleClock {
        ScheduleClock::new(Arc::new(self.schedule())).expect("the launch schedule checks")
    }

    /// The anchor every node starts from: chain-block's test genesis files
    /// on this launch's schedule.
    pub fn anchor(&self) -> Anchor {
        assert_eq!(self.nid, chain_block::testing::NID, "the test genesis files are signed for testing::NID");
        genesis(&self.schedule())
    }
}

/// No TDH day of this node's own: the gate's chain carries the genesis
/// roster forward.
pub struct NoDays;

impl Daily for NoDays {
    fn day(&self, _: u32) -> Option<Arc<OwnDay>> {
        None
    }
}

/// The stand-in BLS's sum (`testing::sign`): signatures over one digest
/// add their key sums.
fn stand_in_sum(sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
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

/// The proposer's sum, over the stand-in.
pub struct BlockSum;

impl chain_block::votes::SigSum for BlockSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        stand_in_sum(sigs)
    }
}

/// The voter's sum, over the stand-in.
pub struct VoterSum;

impl voter::SigSum for VoterSum {
    fn sum(&self, sigs: &[Signature]) -> Option<Signature> {
        let refs: Vec<&[u8; 96]> = sigs.iter().collect();
        stand_in_sum(&refs)
    }
}

/// A roster key's signer under the stand-in BLS, for network `nid`.
pub struct TestKey {
    pub entry: RosterEntry,
    pub nid: B32,
}

impl KeySigner for TestKey {
    fn key_id(&self) -> B32 {
        self.entry.key_id
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        Ok(sign(&randao::digest(&self.nid, epoch), &[(&self.entry.pubkey, 1)]))
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        Ok(sign(&proposal_digest(&self.nid, slot, root), &[(&self.entry.pubkey, 1)]))
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        Ok(sign(&vote.digest(&self.nid), &[(&self.entry.pubkey, 1)]))
    }
}

/// Sync's stand-in for the runs that test no sync: every node follows
/// from its first pass. All four start together from the anchor, so
/// nothing is behind.
pub struct Follows;

impl SyncPort<Eng> for Follows {
    fn want(&mut self, _: B32, _: Option<Peer>) {}

    fn want_lists(&mut self, _: u32, _: chain_exec::daily::TdhDailyApply, _: u64) {}

    fn answers(&mut self, cx: &mut Cx<'_, Eng>, _: Vec<(Peer, SyncAnswer)>) {
        cx.set_following(Follow::Following);
    }
}

/// The mesh's side of the vote shell: it hands every piece to every other
/// node, so verdicts and forwards go nowhere.
pub struct NoHost;

impl VoteHost for NoHost {
    fn vote_verdict(&mut self, _: Ticket, _: Gossip, _: Forward) {}
}

/// A node's vote shell, shared with the checks so they read its counts.
pub struct Shell(pub Arc<Mutex<VoteShell>>);

impl VotePort<Eng> for Shell {
    fn pieces(&mut self, cx: &mut Cx<'_, Eng>, pieces: Vec<(Peer, VotePiece)>) -> Vec<Vote> {
        self.0.lock().unwrap().pieces(cx, pieces)
    }

    fn due(&mut self, now: chain_node::driver::ports::Now) -> Vec<Vote> {
        VotePort::<Eng>::due(&mut *self.0.lock().unwrap(), now)
    }

    fn heard(&mut self) -> bool {
        VotePort::<Eng>::heard(&mut *self.0.lock().unwrap())
    }
}

/// One message on the mesh.
#[derive(Clone, Debug)]
pub enum Msg {
    Block(Vec<u8>),
    Piece(Box<CommitteeAggregate>),
}

/// A message a node sent, when.
#[derive(Clone, Debug)]
pub struct Sent {
    pub from: usize,
    pub at_ms: u64,
    pub msg: Msg,
}

/// The in-memory mesh: what each node sent, to hand to the others, and
/// every message ever sent, for the checks.
#[derive(Default)]
pub struct Mesh {
    pub queue: Mutex<Vec<Sent>>,
    pub log: Mutex<Vec<Sent>>,
    pub time: Mutex<u64>,
    /// Sync's requests not yet answered.
    pub asks: Mutex<Vec<Ask>>,
    /// Every request sync made, answered or not, with the mesh's time then,
    /// for a test to read.
    pub asked_log: Mutex<Vec<(u64, Ask)>>,
    next_id: AtomicU64,
    /// The nodes cut off: nothing reaches them or leaves them.
    pub cut: Mutex<BTreeSet<usize>>,
    /// The nodes whose gossip is cut (blocks and pieces), their sync open.
    pub gossip_cut: Mutex<BTreeSet<usize>>,
    /// What a node answers chain-status with in place of its own status,
    /// if anything, and what else it serves.
    pub claims: Mutex<Vec<(usize, Option<Claim>, Serves)>>,
    /// Every charge sync made: (by, of, why).
    pub charged: Mutex<Vec<(usize, String, String)>>,
    /// Steps that ended with the mesh still talking after 8 rounds.
    pub busy: Mutex<u64>,
    /// Where each syncing node keeps 8.7's stop across a restart
    /// (`SyncShell::with_kept_stop`), `follow-stop-<i>` in it; none unless
    /// a net sets it ([`Net::scheduled`]).
    pub kept: Mutex<Option<PathBuf>>,
    /// The release each node's kept stop names (`SyncShell::
    /// with_kept_stop`): "gate" until a test sets another, as an update.
    pub release: Mutex<Option<String>>,
    /// What each syncing node's release list fetch for 8.7 answers, by
    /// node, where set: whether the list names a newer release
    /// (`SyncShell::with_releases`). None: no fetch, the machine's bound.
    pub releases: Mutex<Vec<(usize, bool)>>,
    /// The release list every syncing node holds, for its rule starts
    /// (`SyncShell::with_rule_starts`): the chain it names and what it
    /// gives that chain. A node reads it at its passes, so a test may
    /// change it as a newer list comes. None until a test sets it: no word.
    pub listed: Mutex<Option<(B32, chain_node::sync::rules::Listed)>>,
    /// Every sync request answered: (from, to, a word for what).
    pub asked: Mutex<Vec<(usize, usize, &'static str)>>,
    /// The peers each node opened the connection to, where set
    /// ([`Net::outbound`]); else every node of a lower index.
    pub outbound: Mutex<Vec<(usize, Vec<usize>)>>,
    /// The only peers a node's sync may ask, where set
    /// ([`Net::sync_peers`]); gossip still reaches every node.
    pub sync_only: Mutex<Vec<(usize, Vec<usize>)>>,
    /// Each node's release chain checkpoint, given to its sync shell when
    /// it is made ([`Net::rejoin_fresh`]).
    pub chain_release: Mutex<Vec<(usize, chain_node::sm::sync::Release)>>,
    /// Where set, every range answer holds only the blocks before this
    /// slot: a chain that comes in part way, by-root answers whole.
    pub ranges_below: Mutex<Option<u64>>,
    /// Where set, the walk's kept bytes (`sync::Cfg::walk_keep_bytes`) of
    /// the sync shells made from now on: the walked chain comes in through
    /// catch-up's ranges.
    pub walk_keep_bytes: Mutex<Option<usize>>,
    /// Each node made while set wires the local API's index and read ports
    /// (`read::ports`), as the node does, its reads in [`Node::reads`]
    /// ([`Net::with_reads`]).
    pub reads: Mutex<bool>,
    /// Where set, handed each read a node's read port publishes, in the
    /// pass that publishes it, with the node's index and engine
    /// ([`Net::with_reads`]'s nodes only).
    pub read_watch: Mutex<Option<ReadWatch>>,
}

/// A test's look at each read a node publishes: the node's index, its
/// engine, the read.
pub type ReadWatch = Arc<dyn Fn(usize, &Eng, &chain_node::read::ChainRead) + Send + Sync>;

/// A node's read port as the node wires it, then the net's watch, if set,
/// on the read it just published.
struct Watched {
    i: usize,
    inner: EngineRead,
    reads: Reads,
    mesh: Arc<Mesh>,
}

impl ReadPort<Eng> for Watched {
    fn publish(&mut self, chain: &Eng, choice: &chain_node::driver::choice::Choice, now: Now) {
        self.inner.publish(chain, choice, now);
        let watch = self.mesh.read_watch.lock().unwrap().clone();
        if let (Some(w), Some(r)) = (watch, self.reads.latest()) {
            w(self.i, chain, &r);
        }
    }
}

impl Mesh {
    fn send(&self, from: usize, msg: Msg) {
        let at_ms = *self.time.lock().unwrap();
        let s = Sent { from, at_ms, msg };
        self.log.lock().unwrap().push(s.clone());
        self.queue.lock().unwrap().push(s);
    }

    fn is_cut(&self, i: usize) -> bool {
        self.cut.lock().unwrap().contains(&i)
    }
}

/// A node's false chain-status.
#[derive(Clone, Copy, Debug)]
pub enum Claim {
    /// This status, every time.
    Fixed(Status),
    /// This finalized checkpoint, with the head node `level_with` holds
    /// when asked: its head level with the network's.
    LevelHead { finalized_epoch: u64, finalized_root: B32, finalized_slot: u64, level_with: usize },
    /// The claimant's own status, but its finalized checkpoint its own
    /// first block at or after `slot`, claimed at `epoch`: a checkpoint of
    /// a fork of its own, served on request.
    Forked { slot: u64, epoch: u64 },
    /// Node `level_with`'s own status until `from_ms`; from then, its
    /// first block at or after `slot` claimed finalized at that block's
    /// epoch, the head still level with that node's.
    HeldAt { slot: u64, level_with: usize, from_ms: u64 },
    /// Node `level_with`'s own status, but its finalized checkpoint's root
    /// and slot those of its first block at or after `slot` (the epoch
    /// kept): a claim of its own about a real block.
    FinalizedAt { slot: u64, level_with: usize },
}

/// What a node serves sync besides chain-status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Serves {
    /// Every request, from its engine and store.
    All,
    /// Nothing: every other request goes unanswered, and times out at
    /// sync's own bound.
    StatusesOnly,
    /// No blocks: every range and every by-root answer is empty.
    EmptyBlocks,
}

/// A sync request on the mesh.
#[derive(Clone, Debug)]
pub struct Ask {
    pub id: u64,
    pub from: usize,
    pub to: usize,
    pub what: Asked,
}

#[derive(Clone, Debug)]
pub enum Asked {
    Status,
    Range { from_slot: u64, count: u16 },
    Roots(Vec<B32>),
    Chunk,
}

/// A node's name on the mesh, as its peers see it.
pub fn peer(i: usize) -> Peer {
    Peer::Net(format!("n{i}"))
}

fn index_of(p: &Peer) -> usize {
    match p {
        Peer::Net(n) => n[1..].parse().expect("a mesh peer"),
        Peer::Own => panic!("sync asked its own node"),
    }
}

/// Node `me`'s side of sync's network: each request queued on the mesh,
/// answered in the next settle round.
pub struct MeshSync {
    pub me: usize,
    pub mesh: Arc<Mesh>,
}

impl MeshSync {
    fn ask(&self, peer: &Peer, what: Asked) -> u64 {
        let id = self.mesh.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let ask = Ask { id, from: self.me, to: index_of(peer), what };
        let at = *self.mesh.time.lock().unwrap();
        self.mesh.asked_log.lock().unwrap().push((at, ask.clone()));
        self.mesh.asks.lock().unwrap().push(ask);
        id
    }
}

impl SyncNet for MeshSync {
    fn status(&self, peer: &Peer) -> u64 {
        self.ask(peer, Asked::Status)
    }

    fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64 {
        self.ask(peer, Asked::Range { from_slot, count })
    }

    fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64 {
        self.ask(peer, Asked::Roots(roots))
    }

    fn tdh_chunk(&self, peer: &Peer, _: [u8; chain_node::engine::daily::chunks::REQUEST_LEN]) -> u64 {
        self.ask(peer, Asked::Chunk)
    }

    fn penalize(&self, peer: &Peer, why: &str) {
        let of = match peer {
            Peer::Net(n) => n.clone(),
            Peer::Own => "own".into(),
        };
        self.mesh.charged.lock().unwrap().push((self.me, of, why.to_string()));
    }

    fn peers(&self) -> Vec<SyncPeer> {
        if self.mesh.is_cut(self.me) {
            return Vec::new();
        }
        let only = self.mesh.sync_only.lock().unwrap().iter().find(|(i, _)| *i == self.me).map(|(_, o)| o.clone());
        (0..NODES)
            .filter(|j| *j != self.me && !self.mesh.is_cut(*j))
            .filter(|j| only.as_ref().is_none_or(|o| o.contains(j)))
            .map(|j| {
                let set = self.mesh.outbound.lock().unwrap();
                let outbound = set.iter().find(|(i, _)| *i == self.me).map_or(j < self.me, |(_, o)| o.contains(&j));
                SyncPeer { peer: peer(j), outbound, rack: true }
            })
            .collect()
    }
}

/// Node `node`'s chain-status: fork choice's finalized checkpoint and head,
/// their slots from the store, and the anchor's slot, as a node answers.
fn status_of(node: &Node) -> Option<Status> {
    let fc = node.core.choice()?.fc();
    let store = node.core.chain().store();
    let fin = fc.finalized();
    let head = match fc.head() {
        chain_node::sm::forkchoice::Head::Block(r) => r,
        _ => fin.root,
    };
    let slot = |r: &B32| match store.known(r) {
        Some(Known::Valid(i)) => Some(i.slot),
        _ => None,
    };
    let anchor = store.anchor()?;
    Some(Status {
        finalized_epoch: fin.epoch,
        finalized_root: fin.root,
        finalized_slot: slot(&fin.root)?,
        head_root: head,
        head_slot: slot(&head)?,
        oldest_body_slot: slot(&anchor.root)?,
    })
}

/// Node `node`'s blocks of slots `from..from + count` on its head's chain,
/// ascending, at most 64.
fn range_of(node: &Node, from: u64, count: u16) -> Vec<Vec<u8>> {
    let Some(st) = status_of(node) else { return Vec::new() };
    let store = node.core.chain().store();
    let end = from.saturating_add(u64::from(count.min(64)));
    let mut out = Vec::new();
    let mut at = st.head_root;
    while let Some(Known::Valid(info)) = store.known(&at) {
        if info.slot < from || info.parent == at {
            break;
        }
        if info.slot < end {
            if let Ok(Some(b)) = store.block_bytes(&at) {
                out.push(b);
            }
        }
        at = info.parent;
    }
    out.reverse();
    out
}

/// The blocks of `roots` node `node` holds, in the order asked.
fn roots_of(node: &Node, roots: &[B32]) -> Vec<Vec<u8>> {
    let store = node.core.chain().store();
    roots.iter().filter_map(|r| store.block_bytes(r).ok().flatten()).collect()
}

/// A node's block publish, onto the mesh.
pub struct MeshPublish {
    pub from: usize,
    pub mesh: Arc<Mesh>,
}

impl Publish for MeshPublish {
    fn publish(&mut self, bytes: &[u8]) {
        self.mesh.send(self.from, Msg::Block(bytes.to_vec()));
    }
}

/// A node's vote pieces, onto the mesh.
pub struct MeshVoteOut {
    pub from: usize,
    pub mesh: Arc<Mesh>,
}

impl VoteOut for MeshVoteOut {
    fn publish(&mut self, piece: CommitteeAggregate) {
        self.mesh.send(self.from, Msg::Piece(Box::new(piece)));
    }
}

/// The clock every node reads: protocol time, set by the test, trusted.
#[derive(Debug)]
pub struct NetTime(pub Mutex<u64>);

impl Time for NetTime {
    fn now_ms(&self) -> u64 {
        *self.0.lock().unwrap()
    }
    fn may_sign(&self) -> bool {
        true
    }
}

/// One node.
pub struct Node {
    /// Its sync runs over the mesh ([`MeshSync`]); else it follows from
    /// its first pass ([`Follows`]).
    pub syncs: bool,
    /// Taken down ([`Net::down`]): it doesn't pass.
    pub down: bool,
    pub core: Core<Eng>,
    pub keys: Vec<B32>,
    pub notes: Arc<Mutex<Vec<Note>>>,
    pub shell: Arc<Mutex<VoteShell>>,
    /// What its keys' chain signers gave (real keys only).
    pub signed: Arc<Mutex<Vec<Signed>>>,
    pub last: Option<Arc<Snapshot>>,
    /// What the local API's routes read, each pass's [`ChainRead`] and the
    /// index ([`Net::with_reads`] only).
    ///
    /// [`ChainRead`]: chain_node::read::ChainRead
    pub reads: Option<Reads>,
}

/// The four nodes, the mesh and the clock.
pub struct Net {
    pub launch: Launch,
    pub clock: ScheduleClock,
    pub anchor: B32,
    pub time: Arc<NetTime>,
    pub mesh: Arc<Mesh>,
    pub nodes: Vec<Node>,
    /// The test chain on the same genesis, for what the checks expect
    /// (the stand-in genesis only).
    pub view: Option<TestChain>,
    /// The nodes' folders (real keys only), removed when the net is.
    pub dirs: Vec<PathBuf>,
    /// Each node's wallets (real keys only), for [`Net::restart_real`].
    pub wallets: Option<RealWallets>,
}

impl Drop for Net {
    fn drop(&mut self) {
        for d in &self.dirs {
            let _ = std::fs::remove_dir_all(d);
        }
    }
}

/// What one key's chain signer gave a request.
#[derive(Clone, Debug)]
pub enum Signed {
    Proposal {
        key: B32,
        slot: u64,
        root: B32,
    },
    Vote {
        key: B32,
        vote: ChainVote,
    },
    /// A request it refused, and why.
    Refused {
        key: B32,
        what: String,
        why: String,
    },
}

/// A key of a node with real BLS, through its own chain signer, keeping
/// every answer.
struct Logged {
    inner: RingSigner,
    log: Arc<Mutex<Vec<Signed>>>,
}

impl KeySigner for Logged {
    fn key_id(&self) -> B32 {
        self.inner.key_id()
    }
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        self.inner.sign_randao(epoch)
    }
    fn sign_proposal(&self, slot: u64, root: &B32) -> Result<Signature, SignRefused> {
        let r = self.inner.sign_proposal(slot, root);
        let key = self.key_id();
        self.log.lock().unwrap().push(match &r {
            Ok(_) => Signed::Proposal { key, slot, root: *root },
            Err(e) => Signed::Refused { key, what: format!("proposal of slot {slot}"), why: e.0.clone() },
        });
        r
    }
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        let r = self.inner.sign_vote(vote);
        let key = self.key_id();
        self.log.lock().unwrap().push(match &r {
            Ok(_) => Signed::Vote { key, vote: *vote },
            Err(e) => Signed::Refused {
                key,
                what: format!("vote of slot {} target {}", vote.slot, vote.target.epoch),
                why: e.0.clone(),
            },
        });
        r
    }
    fn records(&self) -> chain_node::driver::duties::Records {
        self.inner.records()
    }
    fn start_floor(
        &self,
        chain: Option<keys::chain_signer::ChainFloor>,
        round: Option<u32>,
    ) -> Result<(), SignRefused> {
        self.inner.start_floor(chain, round)
    }
}

/// A generated BLS key of wallet `w`, its `k`th.
pub fn real_key(w: usize, k: usize) -> SecretKey {
    SecretKey::from_ikm(&keccak256(format!("cut gate mesh, wallet {w}, key {k}").as_bytes())).unwrap()
}

fn real_wallet(w: usize) -> Wallet {
    Wallet::from_seed(format!("cut gate mesh, wallet {w}").as_bytes())
}

/// Each node's wallets on real keys: per wallet, how many keys it
/// authorizes and its TDH. Node `i`'s `j`th wallet is wallet
/// `i + NODES * j` ([`real_key`]), so one wallet a node is wallet `i`.
pub type RealWallets = Vec<Vec<(usize, u64)>>;

/// One wallet a node, of `per` keys and an equal TDH.
fn one_wallet_each(per: usize) -> RealWallets {
    vec![vec![(per, 10)]; NODES]
}

/// The wallets of `nodes` by wallet number, each with its key count and
/// TDH.
fn wallets_of(nodes: &RealWallets) -> Vec<(usize, usize, u64)> {
    let mut out = Vec::new();
    for (i, ws) in nodes.iter().enumerate() {
        for (j, &(keys, tdh)) in ws.iter().enumerate() {
            out.push((i + NODES * j, keys, tdh));
        }
    }
    out
}

/// Node `i`'s keys under `nodes`, its wallets' in order.
pub fn real_keys_of(nodes: &RealWallets, i: usize) -> Vec<SecretKey> {
    let mut keys = Vec::new();
    for (j, &(n, _)) in nodes[i].iter().enumerate() {
        keys.extend((0..n).map(|k| real_key(i + NODES * j, k)));
    }
    keys
}

/// The genesis of `launch` on real keys: entry 0 at T0 on the launch
/// rules, and a first roster of each node's wallets as `nodes` gives them
/// ([`RealWallets`]), each authorizing its keys under the launch's
/// NETWORK_ID, by the release tooling's library (`chain_block::genesis`).
pub fn real_genesis_of(launch: &Launch, nodes: &RealWallets) -> chain_node::genesis::Genesis {
    let nid = launch.nid;
    let mut r = Rules::v1(nid);
    r.issuance_start_day = N0;
    let schedule = entry0(&r, launch.t0_ms).expect("entry 0");
    let wallets = wallets_of(nodes);
    let auths: Vec<Authorization> = wallets
        .iter()
        .map(|&(w, per, _)| {
            let wallet = real_wallet(w);
            let address = keys::Address(wallet.address());
            let mut a = Authorization {
                wallet: wallet.address(),
                principal: [0; 32],
                auth_version: 1,
                ref_block_number: 24_000_000,
                ref_block_hash: [7; 32],
                machine_group: [0; 32],
                keys: (0..per)
                    .map(|k| {
                        let sk = real_key(w, k);
                        AuthKey {
                            pubkey: sk.public_key().to_bytes(),
                            share: 1,
                            pop: sk.sign_chain_pop(&nid, &address).to_bytes(),
                        }
                    })
                    .collect(),
                limited_key: None,
                wallet_signature: [0; 65],
            };
            a.wallet_signature = wallet.sign(&a.digest(&nid, &chain_tx::consensus::registry_domain()));
            a
        })
        .collect();
    let mut leaves: Vec<TdhLeaf> = wallets
        .iter()
        .map(|&(w, _, tdh)| {
            let a = real_wallet(w).address();
            TdhLeaf { wallet: a, cid: keccak256(&a), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let bls = KeysBls::new();
    let main = chain_tx::consensus::registry_domain();
    let roster = roster(&nid, &main, &schedule, &auths, &WalletList { day: N0 - 1, leaves }, &bls).expect("roster");
    let files = GenesisFiles { reservations: None, roster: &roster.bytes, schedule: &schedule };
    chain_node::genesis::from_files(&nid, &chain_tx::consensus::registry_domain(), &files, &bls).expect("the genesis")
}

impl Net {
    /// Four nodes on `launch`, each starting from the anchor with an empty
    /// store, the roster's keys dealt round-robin, the clock at the start.
    pub fn new(launch: Launch) -> Net {
        Net::with(launch, false)
    }

    /// Four nodes as [`Net::new`], each syncing over the mesh with sync's
    /// real shell.
    pub fn syncing(launch: Launch) -> Net {
        Net::with(launch, true)
    }

    fn with(launch: Launch, syncs: bool) -> Net {
        Net::with_duties(launch, syncs, &|_, _| {})
    }

    /// Four nodes as [`Net::new`] (`syncs` false) or [`Net::syncing`],
    /// each node's duties handed to `wrap` with its index once the
    /// planner, proposer and voter are set, before its core is built: a
    /// test can put its own gates around them.
    pub fn with_duties(launch: Launch, syncs: bool, wrap: WrapDuties<'_>) -> Net {
        let sched = launch.schedule();
        Net::scheduled(launch, syncs, wrap, &|_| sched.clone())
    }

    /// Four nodes as [`Net::with_duties`], node `i` running the schedule
    /// `schedule_of(i)`, entry 0 the launch's: a release's later entries,
    /// which one node's release may lack (P61 3.3). Each node's clock is its
    /// own schedule's; the net's, the launch's.
    pub fn scheduled(
        launch: Launch,
        syncs: bool,
        wrap: WrapDuties<'_>,
        schedule_of: &dyn Fn(usize) -> Schedule,
    ) -> Net {
        Net::scheduled_with(launch, syncs, wrap, schedule_of, &[])
    }

    /// [`Net::scheduled`], each node of `releases` given a release list
    /// fetch for 8.7 that answers whether a newer release is named.
    pub fn scheduled_with(
        launch: Launch,
        syncs: bool,
        wrap: WrapDuties<'_>,
        schedule_of: &dyn Fn(usize) -> Schedule,
        releases: &[(usize, bool)],
    ) -> Net {
        Net::built(launch, syncs, wrap, schedule_of, releases, false)
    }

    /// Four nodes as [`Net::new`] (`syncs` false) or [`Net::syncing`], each
    /// with the local API's index and read ports wired as the node wires
    /// them, its reads in [`Node::reads`].
    pub fn with_reads(launch: Launch, syncs: bool) -> Net {
        let sched = launch.schedule();
        Net::built(launch, syncs, &|_, _| {}, &|_| sched.clone(), &[], true)
    }

    fn built(
        launch: Launch,
        syncs: bool,
        wrap: WrapDuties<'_>,
        schedule_of: &dyn Fn(usize) -> Schedule,
        releases: &[(usize, bool)],
        reads: bool,
    ) -> Net {
        let sched = launch.schedule();
        let anchor = launch.anchor();
        let view = TestChain::anchored(sched.clone(), launch.anchor());
        let keys: Vec<RosterEntry> = view.list(N0).to_vec();
        let time = Arc::new(NetTime(Mutex::new(launch.start_ms)));
        let mesh = Arc::new(Mesh::default());
        *mesh.time.lock().unwrap() = launch.start_ms;
        *mesh.reads.lock().unwrap() = reads;
        static RUN: AtomicU64 = AtomicU64::new(0);
        let kept = std::env::temp_dir().join(format!(
            "chain-node-cut-gate-kept-{}-{}",
            std::process::id(),
            RUN.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&kept);
        std::fs::create_dir_all(&kept).unwrap();
        *mesh.kept.lock().unwrap() = Some(kept.clone());
        *mesh.releases.lock().unwrap() = releases.to_vec();
        let clock = launch.clock();
        let nodes = (0..NODES)
            .map(|i| {
                let own: Vec<RosterEntry> = keys.iter().skip(i).step_by(NODES).cloned().collect();
                let s = schedule_of(i);
                assert_eq!(s.entries()[0], sched.entries()[0], "node {i}'s entry 0 is the launch's");
                let c = ScheduleClock::new(Arc::new(s.clone())).expect("node's schedule checks");
                node(i, &launch, &anchor, &s, &c, &time, &mesh, Keys::StandIn(own), syncs, wrap)
            })
            .collect();
        Net { clock, anchor: anchor.root, time, mesh, nodes, view: Some(view), launch, dirs: vec![kept], wallets: None }
    }

    /// Four nodes as [`Net::syncing`], on real BLS keys: `per` keys a
    /// node, its wallet's, each signing through its own chain signer with
    /// its records in the node's own folder.
    pub fn real(launch: Launch, per: usize) -> Net {
        Net::real_with(launch, per, &[])
    }

    /// [`Net::real`], the voters of `forgetful` nodes forgetting the slots
    /// they voted whenever their head moves off the chain it was on (a
    /// reorg), as a restart then would: they ask their signers again.
    pub fn real_with(launch: Launch, per: usize, forgetful: &[usize]) -> Net {
        Net::real_of(launch, &one_wallet_each(per), forgetful, &|_, _| {})
    }

    /// [`Net::real_with`], each node's wallets as `wallets` gives them
    /// ([`RealWallets`]), its duties handed to `wrap` as
    /// [`Net::with_duties`] does.
    pub fn real_of(launch: Launch, wallets: &RealWallets, forgetful: &[usize], wrap: WrapDuties<'_>) -> Net {
        let g = real_genesis_of(&launch, wallets);
        let sched = g.schedule.clone();
        let time = Arc::new(NetTime(Mutex::new(launch.start_ms)));
        let mesh = Arc::new(Mesh::default());
        *mesh.time.lock().unwrap() = launch.start_ms;
        let clock = ScheduleClock::new(Arc::new(sched.clone())).expect("the schedule checks");
        static RUN: AtomicU64 = AtomicU64::new(0);
        let run = RUN.fetch_add(1, Ordering::Relaxed);
        let mut dirs = Vec::new();
        let nodes = (0..NODES)
            .map(|i| {
                let dir =
                    std::env::temp_dir().join(format!("chain-node-cut-gate-real-{}-{run}-{i}", std::process::id()));
                let _ = std::fs::remove_dir_all(&dir);
                std::fs::create_dir_all(&dir).unwrap();
                dirs.push(dir.clone());
                let keys = real_keys_of(wallets, i);
                let forgets = forgetful.contains(&i);
                node(i, &launch, &g.anchor, &sched, &clock, &time, &mesh, Keys::Real { keys, dir, forgets }, true, wrap)
            })
            .collect();
        let wallets = Some(wallets.clone());
        Net { clock, anchor: g.anchor.root, time, mesh, nodes, view: None, launch, dirs, wallets }
    }

    /// Node `i` of a net on real keys restarted over its own store, as a
    /// validator restarts: its engine opens on the store, its duties, vote
    /// shell and sync anew, its duties handed to `wrap`. Its keys, `extra`
    /// beside them, sign through chain signers in `dir`: its own folder, or
    /// another, as a key folder copied to another computer. `dir` is
    /// removed with the net.
    pub fn restart_real(&mut self, i: usize, dir: PathBuf, extra: Vec<SecretKey>, wrap: WrapDuties<'_>) {
        let wallets = self.wallets.clone().expect("a net on real keys");
        let g = real_genesis_of(&self.launch, &wallets);
        assert_eq!(g.anchor.root, self.anchor, "the same genesis");
        let old = self.nodes.remove(i);
        let store = old.core.into_chain().into_store();
        let mut keys = real_keys_of(&wallets, i);
        keys.extend(extra);
        if !self.dirs.contains(&dir) {
            self.dirs.push(dir.clone());
        }
        let (time, mesh, clock) = (self.time.clone(), self.mesh.clone(), self.clock.clone());
        let own = Keys::Real { keys, dir, forgets: false };
        let n = node_on(i, &self.launch, &g.anchor, &g.schedule, &clock, &time, &mesh, own, true, wrap, Some(store));
        self.nodes.insert(i, n);
    }

    /// Node `i` restarted on `sched` over its own store, as an update to a
    /// release with another schedule restarts it: its engine opens on the
    /// store (a restart's replay), its duties, vote shell and sync anew, its
    /// keys the same. `before` may change the store first. Stand-in keys
    /// only.
    pub fn restart(&mut self, i: usize, sched: &Schedule, before: impl FnOnce(&mut MemStore)) {
        let view = self.view.as_ref().expect("a net on stand-in keys");
        let own: Vec<RosterEntry> = view.list(N0).iter().skip(i).step_by(NODES).cloned().collect();
        let anchor = self.launch.anchor();
        let clock = ScheduleClock::new(Arc::new(sched.clone())).expect("the schedule checks");
        let old = self.nodes.remove(i);
        let syncs = old.syncs;
        let mut store = old.core.into_chain().into_store();
        before(&mut store);
        let (time, mesh) = (self.time.clone(), self.mesh.clone());
        let n = node_on(
            i,
            &self.launch,
            &anchor,
            sched,
            &clock,
            &time,
            &mesh,
            Keys::StandIn(own),
            syncs,
            &|_, _| {},
            Some(store),
        );
        self.nodes.insert(i, n);
    }

    /// Node `i` made again on an empty store, as a new validator's first
    /// start, its sync given `release`, the release's chain checkpoint, to
    /// walk down from (CHAIN-SPEC 2.7). Stand-in keys only.
    pub fn rejoin_fresh(&mut self, i: usize, release: chain_node::sm::sync::Release) {
        let view = self.view.as_ref().expect("a net on stand-in keys");
        let own: Vec<RosterEntry> = view.list(N0).iter().skip(i).step_by(NODES).cloned().collect();
        let anchor = self.launch.anchor();
        let sched = self.launch.schedule();
        let clock = ScheduleClock::new(Arc::new(sched.clone())).expect("the schedule checks");
        self.mesh.chain_release.lock().unwrap().push((i, release));
        let old = self.nodes.remove(i);
        let syncs = old.syncs;
        let (time, mesh) = (self.time.clone(), self.mesh.clone());
        let n = node_on(
            i,
            &self.launch,
            &anchor,
            &sched,
            &clock,
            &time,
            &mesh,
            Keys::StandIn(own),
            syncs,
            &|_, _| {},
            None,
        );
        self.nodes.insert(i, n);
    }

    /// Cuts node `i` off, or joins it again: while cut nothing it sends
    /// reaches the others, nothing reaches it, and sync's requests to or
    /// from it time out.
    pub fn cut(&self, i: usize, cut: bool) {
        let mut c = self.mesh.cut.lock().unwrap();
        if cut {
            c.insert(i);
        } else {
            c.remove(&i);
        }
    }

    /// Cuts node `i`'s gossip off, or joins it again: no block or piece
    /// reaches it or leaves it, while its sync asks and answers as ever.
    pub fn gossip_cut(&self, i: usize, cut: bool) {
        let mut c = self.mesh.gossip_cut.lock().unwrap();
        if cut {
            c.insert(i);
        } else {
            c.remove(&i);
        }
    }

    /// Takes node `i` down, or brings it back: while down it is cut off
    /// ([`Net::cut`]) and never passes, as a stopped computer.
    pub fn down(&mut self, i: usize, down: bool) {
        self.cut(i, down);
        self.nodes[i].down = down;
    }

    /// The peers node `i` opened the connection to, from now on; the
    /// others are inbound.
    pub fn outbound(&self, i: usize, to: &[usize]) {
        let mut o = self.mesh.outbound.lock().unwrap();
        o.retain(|(j, _)| *j != i);
        o.push((i, to.to_vec()));
    }

    /// The only peers node `i`'s sync may ask, from now on: a deciding
    /// peer, as a node with one connection has. Gossip is unchanged.
    pub fn sync_peers(&self, i: usize, only: &[usize]) {
        let mut o = self.mesh.sync_only.lock().unwrap();
        o.retain(|(j, _)| *j != i);
        o.push((i, only.to_vec()));
    }

    /// Every charge node `by`'s sync made of node `of`, with its reason.
    pub fn charges(&self, by: usize, of: usize) -> Vec<String> {
        let name = format!("n{of}");
        self.mesh
            .charged
            .lock()
            .unwrap()
            .iter()
            .filter(|(b, o, _)| *b == by && *o == name)
            .map(|c| c.2.clone())
            .collect()
    }

    /// Unmutes node `i`: it passes again.
    pub fn unmute(&mut self, i: usize) {
        self.nodes[i].down = false;
    }

    /// Mutes node `i`: it never passes, so it sends nothing, but it still
    /// answers sync's requests (its claim, its store's blocks): a peer that
    /// only talks.
    pub fn mute(&mut self, i: usize) {
        self.nodes[i].down = true;
    }

    /// Node `i` answers chain-status with `claim` (its own status when
    /// `None`) from now on, and serves the rest as `serves` says.
    pub fn claim(&self, i: usize, claim: Option<Claim>, serves: Serves) {
        let mut c = self.mesh.claims.lock().unwrap();
        c.retain(|(j, _, _)| *j != i);
        c.push((i, claim, serves));
    }

    /// Whether node `i` holds the block `root`, valid.
    pub fn holds(&self, i: usize, root: &B32) -> bool {
        matches!(self.nodes[i].core.chain().store().known(root), Some(Known::Valid(_)))
    }

    /// Node `i`'s own chain-status now, as it answers it.
    pub fn status(&self, i: usize) -> Option<Status> {
        status_of(&self.nodes[i])
    }

    /// The clock now.
    pub fn now(&self) -> u64 {
        *self.time.0.lock().unwrap()
    }

    fn set(&self, ms: u64) {
        *self.time.0.lock().unwrap() = ms;
        *self.mesh.time.lock().unwrap() = ms;
    }

    /// Every node's passes at the clock now, until none yields to a duty,
    /// then the mesh's messages handed on, until the mesh is quiet.
    fn settle(&mut self) {
        for _round in 0..8 {
            for n in self.nodes.iter_mut().filter(|n| !n.down) {
                for _ in 0..8 {
                    let p = n.core.pass();
                    let again = p.again;
                    n.last = Some(Arc::new(p.snapshot));
                    if !again {
                        break;
                    }
                }
            }
            let sent: Vec<Sent> = std::mem::take(&mut *self.mesh.queue.lock().unwrap());
            let asks: Vec<Ask> = std::mem::take(&mut *self.mesh.asks.lock().unwrap());
            if sent.is_empty() && asks.is_empty() {
                return;
            }
            self.answer(asks);
            let now = self.now();
            for s in sent {
                for (i, n) in self.nodes.iter().enumerate() {
                    if i == s.from || self.mesh.is_cut(i) || self.mesh.is_cut(s.from) {
                        continue;
                    }
                    let gossip_cut = self.mesh.gossip_cut.lock().unwrap();
                    if gossip_cut.contains(&i) || gossip_cut.contains(&s.from) {
                        continue;
                    }
                    drop(gossip_cut);
                    let from = Peer::Net(format!("n{}", s.from));
                    match &s.msg {
                        Msg::Block(bytes) => {
                            n.core
                                .inboxes()
                                .blocks
                                .push(from, Received { bytes: bytes.clone(), received_ms: now, ticket: None });
                        }
                        Msg::Piece(piece) => {
                            let bytes = piece.encode().expect("a piece within its bound");
                            n.core.inboxes().votes.push(from, VotePiece { bytes, ticket: None });
                        }
                    }
                }
            }
        }
        // Still talking after 8 rounds at one instant: what is left goes at
        // the next step, as a network's latency would carry it.
        *self.mesh.busy.lock().unwrap() += 1;
    }

    /// Node `node`'s first block at or after `slot` on its head's chain,
    /// with its slot, if it holds one.
    fn at_or_after(&self, node: &Node, slot: u64) -> Option<(B32, u64)> {
        let store = node.core.chain().store();
        let mut at = status_of(node)?.head_root;
        let mut found = None;
        while let Some(Known::Valid(info)) = store.known(&at) {
            if info.slot < slot || info.parent == at {
                break;
            }
            found = Some((at, info.slot));
            at = info.parent;
        }
        found
    }

    /// Sync's requests answered into each asker's sync inbox: from the
    /// asked node's engine and store, or its claim; a timeout across a cut.
    fn answer(&self, asks: Vec<Ask>) {
        let claims = self.mesh.claims.lock().unwrap().clone();
        for a in asks {
            let word = match a.what {
                Asked::Status => "status",
                Asked::Range { .. } => "range",
                Asked::Roots(_) => "roots",
                Asked::Chunk => "chunk",
            };
            self.mesh.asked.lock().unwrap().push((a.from, a.to, word));
            let (claim, serves) =
                claims.iter().find(|(i, _, _)| *i == a.to).map_or((None, Serves::All), |(_, c, s)| (*c, *s));
            let status = matches!(a.what, Asked::Status);
            if serves == Serves::StatusesOnly && !status {
                continue;
            }
            let result = if self.mesh.is_cut(a.from) || self.mesh.is_cut(a.to) {
                SyncResult::Failed(SyncFailure::Timeout)
            } else if serves == Serves::EmptyBlocks && !status && !matches!(a.what, Asked::Chunk) {
                SyncResult::Blocks(Vec::new())
            } else {
                let to = &self.nodes[a.to];
                match &a.what {
                    Asked::Status => {
                        let st = match claim {
                            Some(Claim::Fixed(s)) => Some(s),
                            Some(Claim::LevelHead { finalized_epoch, finalized_root, finalized_slot, level_with }) => {
                                status_of(&self.nodes[level_with]).map(|s| Status {
                                    finalized_epoch,
                                    finalized_root,
                                    finalized_slot,
                                    ..s
                                })
                            }
                            Some(Claim::HeldAt { slot, level_with, from_ms }) => {
                                let level = &self.nodes[level_with];
                                status_of(level).map(|s| match self.at_or_after(level, slot) {
                                    Some((root, at)) if self.now() >= from_ms => Status {
                                        finalized_epoch: self.clock.epoch(at),
                                        finalized_root: root,
                                        finalized_slot: at,
                                        ..s
                                    },
                                    _ => s,
                                })
                            }
                            Some(Claim::Forked { slot, epoch }) => {
                                status_of(to).map(|s| match self.at_or_after(to, slot) {
                                    Some((root, at)) => {
                                        Status { finalized_epoch: epoch, finalized_root: root, finalized_slot: at, ..s }
                                    }
                                    None => s,
                                })
                            }
                            Some(Claim::FinalizedAt { slot, level_with }) => {
                                let level = &self.nodes[level_with];
                                status_of(level).map(|s| match self.at_or_after(level, slot) {
                                    Some((root, at)) => Status { finalized_root: root, finalized_slot: at, ..s },
                                    None => s,
                                })
                            }
                            None => status_of(to),
                        };
                        match st {
                            Some(st) => SyncResult::Status(st.encode()),
                            None => SyncResult::Failed(SyncFailure::Refused),
                        }
                    }
                    Asked::Range { from_slot, count } => {
                        let below = *self.mesh.ranges_below.lock().unwrap();
                        let count = match below {
                            Some(b) => u16::try_from(b.saturating_sub(*from_slot)).unwrap_or(u16::MAX).min(*count),
                            None => *count,
                        };
                        SyncResult::Blocks(range_of(to, *from_slot, count))
                    }
                    Asked::Roots(roots) => SyncResult::Blocks(roots_of(to, roots)),
                    Asked::Chunk => SyncResult::Failed(SyncFailure::Refused),
                }
            };
            self.nodes[a.from].core.inboxes().sync.push(peer(a.to), SyncAnswer { id: a.id, result });
        }
    }

    /// Steps the clock from now to `to_ms`, [`STEP_MS`] at a time, every
    /// node passing at each step and the mesh handing on what they sent.
    pub fn run_to(&mut self, to_ms: u64) {
        self.run_to_by(to_ms, STEP_MS);
    }

    /// [`Net::run_to`] at `step_ms` a step: coarser, for a long run of a
    /// net whose nodes all follow already.
    pub fn run_to_by(&mut self, to_ms: u64, step_ms: u64) {
        let mut t = self.now();
        loop {
            self.set(t);
            self.settle();
            if t >= to_ms {
                return;
            }
            t = (t + step_ms.max(1)).min(to_ms);
        }
    }

    /// Every block the nodes published, in order: its slot, its root, its
    /// parent, its sender and when.
    pub fn blocks(&self) -> Vec<Published> {
        self.mesh
            .log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match &s.msg {
                Msg::Block(bytes) => {
                    let b = Block::decode(bytes).expect("a published block decodes");
                    Some(Published {
                        slot: b.header.slot,
                        root: block_root(&b.header),
                        parent: b.header.parent_root,
                        rule_version: b.header.rule_version,
                        from: s.from,
                        at_ms: s.at_ms,
                    })
                }
                Msg::Piece(_) => None,
            })
            .collect()
    }

    /// Every vote piece the nodes sent, with its sender and when.
    pub fn pieces(&self) -> Vec<(usize, u64, CommitteeAggregate)> {
        self.mesh
            .log
            .lock()
            .unwrap()
            .iter()
            .filter_map(|s| match &s.msg {
                Msg::Piece(p) => Some((s.from, s.at_ms, (**p).clone())),
                Msg::Block(_) => None,
            })
            .collect()
    }

    /// Each node's last snapshot: every node must have passed.
    pub fn snapshots(&self) -> Vec<Arc<Snapshot>> {
        (0..NODES).map(|i| self.snapshot(i)).collect()
    }

    /// Node `i`'s last snapshot.
    pub fn snapshot(&self, i: usize) -> Arc<Snapshot> {
        self.nodes[i].last.clone().unwrap_or_else(|| panic!("node {i} never passed"))
    }

    /// The slot in progress now.
    pub fn slot(&self) -> u64 {
        self.clock.slot_at(self.now())
    }
}

/// A block a node published.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Published {
    pub slot: u64,
    pub root: B32,
    pub parent: B32,
    /// Header field 2: the rule version its proposer ran.
    pub rule_version: u32,
    pub from: usize,
    pub at_ms: u64,
}

/// A test's hook on each node's duties, by node index ([`Net::with_duties`]).
pub type WrapDuties<'a> = &'a dyn Fn(usize, &mut Duties<Eng>);

/// How a node's keys sign.
pub enum Keys {
    /// chain-block's stand-in BLS, the test genesis's roster entries.
    StandIn(Vec<RosterEntry>),
    /// Real BLS keys, each through its own chain signer in `dir`; with
    /// `forgets`, a voter that forgets its voted slots on a reorg.
    Real { keys: Vec<SecretKey>, dir: PathBuf, forgets: bool },
}

/// A voter that starts afresh (no slot voted) whenever the head moves off
/// the chain it was on: what a restart in the switch epoch does.
struct Forgetful {
    voter: Voter,
    make: Box<dyn Fn() -> Voter + Send>,
    last: Option<B32>,
}

impl chain_node::driver::duties::Duty<Eng> for Forgetful {
    fn due(&self, now_ms: u64) -> bool {
        <Voter as chain_node::driver::duties::Duty<Eng>>::due(&self.voter, now_ms)
    }

    fn run(&mut self, cx: &mut Cx<'_, Eng>, shared: &mut Shared) {
        let fc = cx.choice.fc();
        if let chain_node::sm::forkchoice::Head::Block(head) = fc.head() {
            let parents: std::collections::BTreeMap<B32, B32> = fc.blocks().map(|(r, b)| (r, b.parent)).collect();
            if let Some(last) = self.last.filter(|l| *l != head) {
                let mut at = Some(head);
                let mut on = false;
                while let Some(r) = at {
                    if r == last {
                        on = true;
                        break;
                    }
                    at = parents.get(&r).copied().filter(|p| *p != r);
                }
                if !on {
                    self.voter = (self.make)();
                }
            }
            self.last = Some(head);
        }
        <Voter as chain_node::driver::duties::Duty<Eng>>::run(&mut self.voter, cx, shared)
    }
}

/// Node `i`: the engine on an empty store from the anchor, the duties for
/// the keys `own` as the node wires them, the vote shell, sync's shell
/// (or following from the start), the chain signer's floor loaded.
#[allow(clippy::too_many_arguments)]
fn node(
    i: usize,
    launch: &Launch,
    anchor: &Anchor,
    sched: &Schedule,
    clock: &ScheduleClock,
    time: &Arc<NetTime>,
    mesh: &Arc<Mesh>,
    own: Keys,
    syncs: bool,
    wrap: WrapDuties<'_>,
) -> Node {
    node_on(i, launch, anchor, sched, clock, time, mesh, own, syncs, wrap, None)
}

/// [`node`], on `store` when given: the engine opens on it as a restart
/// does (`Engine::open`, its replay), else from the anchor on a new one.
#[allow(clippy::too_many_arguments)]
fn node_on(
    i: usize,
    launch: &Launch,
    anchor: &Anchor,
    sched: &Schedule,
    clock: &ScheduleClock,
    time: &Arc<NetTime>,
    mesh: &Arc<Mesh>,
    own: Keys,
    syncs: bool,
    wrap: WrapDuties<'_>,
    store: Option<MemStore>,
) -> Node {
    let real = matches!(own, Keys::Real { .. });
    let forgets = matches!(own, Keys::Real { forgets: true, .. });
    let bls: Arc<dyn chain_node::engine::NodeBls + Send + Sync> =
        if real { Arc::new(KeysBls::new()) } else { Arc::new(Keyed) };
    let block_sum = || -> Arc<dyn chain_block::votes::SigSum + Send + Sync> {
        if real {
            Arc::new(KeysSigSum)
        } else {
            Arc::new(BlockSum)
        }
    };
    // A restart over a store whose fork choice took the release from sync's
    // walk and wrote it, the checkpoint's block not held yet: both take it
    // again, the walk done, as the node does (node's
    // `chain_engine::run::releases_of`).
    let given = mesh.chain_release.lock().unwrap().iter().find(|(j, _)| *j == i).map(|(_, r)| r.clone());
    let taken = store.as_ref().and_then(|s| {
        use chain_node::store::Store;
        let r = chain_node::driver::choice::stored_release(s)?;
        let ours = given.as_ref().is_some_and(|g| g.root == r.root && g.epoch == r.epoch);
        (ours && s.known(&r.root).is_none()).then_some(r)
    });
    let (engine, open) = match store {
        None => (
            Engine::from_anchor(MemStore::default(), anchor, sched.clone(), bls, Arc::new(NoDays)).unwrap(),
            Open::default(),
        ),
        Some(s) => {
            let (e, opened) = Engine::open(s, anchor, sched.clone(), bls, Arc::new(NoDays), Peer::Own).unwrap();
            (e, opened.into())
        }
    };
    let notes = Arc::new(Mutex::new(Vec::new()));
    let sums = SharedSums::new(Sums::new(launch.nid));
    let shell_sum: Box<dyn chain_block::votes::SigSum + Send> =
        if real { Box::new(KeysSigSum) } else { Box::new(BlockSum) };
    // Sync's real shell, and 8.7's stop from the vote shell's count to
    // its follow machine, as the node wires them (node::chain_engine::run).
    let sync = syncs.then(|| {
        let net: Arc<dyn SyncNet> = Arc::new(MeshSync { me: i, mesh: mesh.clone() });
        let release = match &taken {
            Some(r) => Some(chain_node::sm::sync::Release {
                epoch: r.epoch,
                root: r.root,
                known: Some((r.slot, r.chain.keys().copied().collect())),
            }),
            None => given.clone(),
        };
        let cfg = match *mesh.walk_keep_bytes.lock().unwrap() {
            Some(walk_keep_bytes) => {
                let mut cfg = SyncCfg::default();
                cfg.sync.walk_keep_bytes = walk_keep_bytes;
                cfg
            }
            None => SyncCfg::default(),
        };
        let shell = SyncShell::new(net, cfg, release);
        let shell = match mesh.kept.lock().unwrap().as_ref() {
            Some(d) => {
                let release = mesh.release.lock().unwrap().clone().unwrap_or_else(|| "gate".into());
                shell.with_kept_stop(d.join(format!("follow-stop-{i}")), &release, sched.entries().len())
            }
            None => shell,
        };
        // The release list held, for the rules' start: read through the
        // mesh, so a test's newer list reaches the node at its next read.
        let held = mesh.clone();
        let shell = shell.with_rule_starts(Arc::new(move |chain: &B32| {
            let (named, listed) = held.listed.lock().unwrap().clone()?;
            (named == *chain).then_some(listed)
        }));
        match mesh.releases.lock().unwrap().iter().find(|(j, _)| *j == i) {
            Some(&(_, newer)) => shell.with_releases(Arc::new(move || newer)),
            None => shell,
        }
    });
    let mut shell = VoteShell::new(Box::new(NoHost), sums.clone(), shell_sum);
    if let Some(h) = sync.as_ref().map(SyncShell::handle) {
        shell = shell.with_stop(Box::new(move |target| h.unfollowable(target)));
    }
    let proposer = Proposer::new(
        Arc::new(sched.clone()),
        Arc::new(NoDays),
        block_sum(),
        Arc::new(sums),
        Box::new(MeshPublish { from: i, mesh: mesh.clone() }),
        notes.clone(),
    );
    let out = shell.own_out(Box::new(MeshVoteOut { from: i, mesh: mesh.clone() }));
    let voter_sum: Box<dyn voter::SigSum> = if real { Box::new(KeysSigSum) } else { Box::new(VoterSum) };
    let voter = Voter::new(voter_sum, Box::new(out));
    let shell = Arc::new(Mutex::new(shell));
    let voter: Box<dyn chain_node::driver::duties::Duty<Eng>> = if forgets {
        let (sh, m) = (shell.clone(), mesh.clone());
        let make = move || {
            let out = sh.lock().unwrap().own_out(Box::new(MeshVoteOut { from: i, mesh: m.clone() }));
            Voter::new(Box::new(KeysSigSum), Box::new(out))
        };
        Box::new(Forgetful { voter, make: Box::new(make), last: None })
    } else {
        Box::new(voter)
    };
    let signed = Arc::new(Mutex::new(Vec::new()));
    let (keys, signers): (Vec<B32>, Vec<Box<dyn KeySigner>>) = match own {
        Keys::StandIn(own) => (
            own.iter().map(|k| k.key_id).collect(),
            own.into_iter().map(|entry| Box::new(TestKey { entry, nid: launch.nid }) as Box<dyn KeySigner>).collect(),
        ),
        Keys::Real { keys, dir, .. } => {
            let ids = keys.iter().map(|k| k.public_key().key_id()).collect();
            let signers = keys
                .into_iter()
                .map(|sk| {
                    let pubkey = sk.public_key().to_bytes();
                    let key_id = sk.public_key().key_id();
                    let cs = ChainSigner::open(&dir, sk, launch.nid).expect("a chain signer");
                    let inner = RingSigner(OwnKey { key_id, pubkey, signer: Arc::new(cs) });
                    Box::new(Logged { inner, log: signed.clone() }) as Box<dyn KeySigner>
                })
                .collect();
            (ids, signers)
        }
    };
    let signer = Signer::new(signers);
    let mut duties = Duties::new(Shared { signer, ..Shared::default() });
    duties.planner = Some(Box::new(Planner::new(Box::new(EngineDraw))));
    duties.proposer = Some(Box::new(proposer));
    duties.voter = Some(voter);
    wrap(i, &mut duties);
    // The local API's ports, as the node wires them, where the net asks.
    let api =
        (*mesh.reads.lock().unwrap()).then(|| read_ports(Index::in_memory(), Arc::new(sched.clone()), Vec::new()));
    let (index, read, reads) = match api {
        Some((ix, rd, reads)) => (
            Some(Box::new(ix) as Box<dyn chain_node::driver::ports::IndexPort<Eng>>),
            Some(Box::new(Watched { i, inner: rd, reads: reads.clone(), mesh: mesh.clone() }) as Box<dyn ReadPort<Eng>>),
            Some(reads),
        ),
        None => (None, None, None),
    };
    let ports = Ports {
        duties: Some(Box::new(duties)),
        votes: Some(Box::new(Shell(shell.clone()))),
        sync: Some(match sync {
            Some(s) => Box::new(s),
            None => Box::new(Follows),
        }),
        index,
        read,
        ..Ports::default()
    };
    let mut core = Core::new(engine, anchor.root, open, clock.clone(), time.clone(), ports, Caps::default());
    if let Some(r) = taken {
        core.set_release(r);
    }
    core.inboxes().floor_loaded();
    Node { syncs, down: false, core, keys, notes, shell, signed, last: None, reads }
}
