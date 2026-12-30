//! The vote protocol (P61 3.5 and 8.3): committee aggregates, the vote
//! pieces, on a stream of their own beside the chain's gossip.
//!
//! **Wire** (`/6529/validator/1/<c>/chain-votes`). A sender opens one
//! stream on a connection with its first frame and keeps it: no request,
//! no answer. Each frame is a 2-byte big-endian length, then that many
//! bytes of payload, at most [`MAX_VOTE_PAYLOAD`]. The payload is a 2-byte
//! big-endian piece length, the piece (a CE `CommitteeAggregate`), then
//! zeros:
//! - a host that pads its own (`ChainConfig::pads_own_votes`: a
//!   publish-only host, or a home's session host over Tor, D164(a)) pads
//!   each of its own payloads to `paddedVoteBytes` (0x0203, 466 bytes at
//!   rule version 1). A dummy is a piece length of 0 and zeros;
//! - every other payload, a padding host's forwards among them, is the
//!   piece with no zeros after it.
//!
//! A nonzero byte after the piece, a frame over the cap, or a piece that
//! doesn't decode costs the sender as a rejected chain message does.
//!
//! **When a host that pads sends.** Every slot, at `voteDeadlineMs`
//! (0x0104, 17,000 ms at rule version 1) into it, it sends k padded payloads
//! to each of its session peers, at most [`super::PUBLISH_FANOUT`], where k
//! is the slot's committees (one for each 1,600 roster keys, 1 at launch:
//! [`VoteSchedule::committees`]). They hold the pieces the engine handed
//! over for that slot, one a committee its keys are in, and dummies for the
//! rest (D164(a)). A piece handed over after its slot's deadline waits for
//! the next deadline and takes a dummy's place there: the current slot's
//! pieces go first, then late ones, oldest first, never more than k, so a
//! late piece is never an extra frame. It goes as a frame of the slot it
//! is sent in, so it takes the overdraft as a dummy in its place would and
//! leaves when the dummy would. (In a slot with no block the voter
//! signs at the deadline itself, so a home holding a key in that committee
//! would otherwise send k + 1 frames and show it.) With fewer session peers
//! up, it sends to those there are, and the next slot's send goes to the
//! peers up then. So a session peer sees exactly k frames of one size every
//! slot, whichever committees the home's keys are in, and learns a
//! committee's member count from a piece's counts, never the home's keys. On the wire, through Tor, each frame is the same number of
//! cells: one at a padded payload of 466 bytes (rule version 1), two at
//! 498.
//!
//! **Racks and the onion host.** A rack sends its own pieces at the same
//! deadline without padding, to every rack it is connected to first, then
//! to its chain-block mesh (racks are each other's direct peers, never in
//! each other's mesh): it doesn't hide, and a late piece goes at once.
//! Forwards go the same way, never back to their sender. A
//! host that forwards (a rack, a home's onion host, a home's session host)
//! hands each piece it
//! receives to the engine, which checks it and says what to forward: the
//! piece as it is, its running sum for the piece's vote message and
//! committee in place of the parts, or nothing (the host's side is in
//! `host/chain_votes.rs`). The running sum's counts are 16-bit, as in a
//! VOTES item; the engine sends it as more than one 8-bit piece only when
//! a count passes 255, and a piece that brings no signer the sum lacks is
//! neither added nor forwarded (the coordinator's ruling on the P53
//! review's Medium 3).
//!
//! **Sends to a peer.** Every frame waits for the chain's send budget
//! ([`super::ChainBudget`]), in its place: the node's own pieces right
//! after its own block, forwarded pieces after forwarded blocks and blocks
//! sent in reply to an IWANT (`chain/budget.rs`). k frames of the current
//! slot may go to each peer a slot while the budget owes, k being the
//! slot's committees: the overdraft, each frame at most
//! [`VOTE_OVERDRAFT_BYTES`]. Within a peer's queue its
//! own frames go first, then forwards of the current slot, by the slot
//! clock, then those of earlier slots, each in order. Besides the budget, three
//! rules keep what a peer gets within what it takes from this host (P61
//! 3.2's per-peer limits), so the engine's latest sums aren't dropped
//! there:
//! - a forwarded sum replaces every piece of the earlier sum for the same
//!   vote message and committee still waiting for that peer: a running sum
//!   holds every earlier one;
//! - each peer gets at most half of `voteMsgsPerVoteMessage` (0x0303, 24)
//!   forwards for one vote message a slot, after a burst of
//!   [`VOTE_TURN_BURST`]: the other half leaves room for Tor's jitter,
//!   which can bunch frames at the peer, and for the node's own frames;
//! - each peer gets at most `voteMessagesPerCommittee` (0x0304, 4)
//!   distinct vote messages for one committee a slot.
//!
//! A forward that would break one, or that waits more than a slot, is not
//! sent and is counted (`VoteStats::unsent`).
//!
//! The vote protocol never holds a connection open by itself.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use chain_tx::consensus::CommitteeAggregate;
use futures::{AsyncRead, AsyncWrite, FutureExt};
use futures_timer::Delay;
use libp2p::core::transport::PortUse;
use libp2p::core::upgrade::ReadyUpgrade;
use libp2p::core::Endpoint;
use libp2p::swarm::handler::{
    ConnectionEvent, ConnectionHandlerEvent, DialUpgradeError, FullyNegotiatedInbound, FullyNegotiatedOutbound,
};
use libp2p::swarm::{
    ConnectionDenied, ConnectionHandler, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, Stream,
    StreamUpgradeError, SubstreamProtocol, THandler, THandlerInEvent, THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId, StreamProtocol};

use super::budget::Class;
use super::ChainBudget;

/// The bytes a frame adds to its payload: its 2-byte length.
pub const VOTE_FRAME_PREFIX: usize = 2;
/// The largest payload a vote frame carries: its piece length, the piece
/// and any zeros. With the frame's length it is at most the overdraft's
/// [`VOTE_OVERDRAFT_BYTES`], so every frame may take the overdraft.
pub const MAX_VOTE_PAYLOAD: usize = 1_022;
/// The largest piece a frame carries: a payload less its piece length. A
/// piece at `committeeCap` (200 members) is 454 bytes.
pub const MAX_VOTE_PIECE_BYTES: usize = MAX_VOTE_PAYLOAD - 2;
/// The overdraft's bound: a vote frame of at most this many bytes, of the
/// current slot, may go to a peer once a slot while the budget owes
/// (`chain/budget.rs`).
pub const VOTE_OVERDRAFT_BYTES: usize = 1_024;
const _: () = assert!(VOTE_FRAME_PREFIX + MAX_VOTE_PAYLOAD <= VOTE_OVERDRAFT_BYTES);
/// Forwards for one vote message a peer may get at once, before the rate
/// of half its limit a slot: one for each of a few committees.
pub const VOTE_TURN_BURST: f64 = 4.0;
/// Forwards waiting for one peer at most; past it a new one is not queued.
pub const VOTES_QUEUED_PER_PEER: usize = 64;
/// Own pieces held for their deadline at most.
pub const VOTES_HELD: usize = 64;
/// A slot's committees at most: k = min(max(ceil(roster keys / 1,600), 1),
/// 16) (P61 8.2).
pub const VOTE_MAX_COMMITTEES: u32 = 16;

/// The vote protocol's name for the chain tagged `tag`.
pub fn votes_protocol(tag: &super::ChainTag) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/6529/validator/1/{tag}/chain-votes")).expect("a protocol name")
}

/// What the vote protocol reads from the rule schedule in force, and the
/// slot clock. The engine sets it from the schedule
/// ([`crate::HostHandle::set_vote_schedule`]) and again when an entry
/// changes a value: the host keeps none of them as constants. Until it is
/// set the host sends no vote and takes none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteSchedule {
    /// When slot 0 starts: milliseconds since 1970 on the system clock.
    pub genesis_ms: u64,
    /// A slot's length in milliseconds (30,000 at rule version 1).
    pub slot_ms: u64,
    /// `voteDeadlineMs` (0x0104): when, into its slot, a vote is due and the
    /// padded vote message goes.
    pub deadline_ms: u64,
    /// `paddedVoteBytes` (0x0203): the padded vote message's payload.
    pub padded_bytes: usize,
    /// `voteMsgsPerVoteMessage` (0x0303): vote-protocol messages a peer may
    /// send this host for one vote message a slot; past them they are
    /// dropped without lowering its score.
    pub msgs_per_vote_message: u32,
    /// `voteMessagesPerCommittee` (0x0304): distinct vote messages a peer may
    /// send for one committee a slot, the same way.
    pub messages_per_committee: u32,
    /// `aggregateForwardBound` (0x0302): the pieces this host keeps and
    /// forwards for one vote message and committee a slot
    /// (`host/chain_votes.rs`).
    pub forward_bound: u32,
    /// The slot's committees, k = min(max(ceil(roster keys / 1,600), 1),
    /// 16): the padded frames a home's session host sends each session peer
    /// a slot (D164(a)), and the overdrafts each peer gets a slot. 1 at
    /// launch, [`VOTE_MAX_COMMITTEES`] at most.
    pub committees: u32,
    /// `blockSendMs` (0x0103, 500 ms at rule version 1): when, into its
    /// slot, a block is due. The padded block message goes then, with
    /// [`super::HOME_BLOCK_GRACE_MS`] (`chain/home_block.rs`).
    pub block_send_ms: u64,
    /// `blockMaxHomeBytes` (0x0202, 16,384 at rule version 1): what the
    /// padded block message pads its block to, and the largest block it
    /// carries. Over the release's block cap the host can't pad, and a
    /// home's block goes as it is.
    pub padded_block_bytes: usize,
}

impl VoteSchedule {
    /// Why it can't be used, if it can't: a slot of 0 ms, a deadline
    /// outside the slot or not after a block's send time, a padded payload
    /// too small for its piece length or over [`MAX_VOTE_PAYLOAD`], or a
    /// limit of 0.
    pub fn check(&self) -> Result<(), String> {
        if self.slot_ms == 0 || self.deadline_ms >= self.slot_ms {
            return Err(format!("a vote deadline of {} ms in a slot of {} ms", self.deadline_ms, self.slot_ms));
        }
        if self.block_send_ms >= self.deadline_ms {
            return Err(format!(
                "a block send time of {} ms not before the vote deadline of {} ms",
                self.block_send_ms, self.deadline_ms
            ));
        }
        if self.padded_bytes < 2 || self.padded_bytes > MAX_VOTE_PAYLOAD {
            return Err(format!(
                "a padded vote payload of {} bytes, outside 2 to {MAX_VOTE_PAYLOAD}",
                self.padded_bytes
            ));
        }
        if self.msgs_per_vote_message == 0
            || self.messages_per_committee == 0
            || self.forward_bound == 0
            || self.committees == 0
            || self.committees > VOTE_MAX_COMMITTEES
        {
            return Err(format!("a vote limit of 0, or {} committees a slot", self.committees));
        }
        Ok(())
    }

    /// The slot at `unix_ms`, by the slot clock: 0 before genesis.
    pub fn slot_at(&self, unix_ms: u64) -> u64 {
        unix_ms.saturating_sub(self.genesis_ms) / self.slot_ms.max(1)
    }

    /// When `slot`'s vote deadline falls: milliseconds since 1970.
    pub fn deadline_of(&self, slot: u64) -> u64 {
        self.start_of(slot).saturating_add(self.deadline_ms)
    }

    /// When `slot` starts: milliseconds since 1970.
    pub fn start_of(&self, slot: u64) -> u64 {
        self.genesis_ms.saturating_add(slot.saturating_mul(self.slot_ms))
    }

    /// When `slot`'s padded block message goes, milliseconds since 1970: its
    /// `blockSendMs` and the grace into it, [`super::HOME_BLOCK_GRACE_MS`] or
    /// half the time from `blockSendMs` to the vote deadline if that is less
    /// (a devnet's faster slots), so the message always goes well before the
    /// deadline, in its own slot.
    pub fn block_message_of(&self, slot: u64) -> u64 {
        let grace = super::HOME_BLOCK_GRACE_MS.min(self.deadline_ms.saturating_sub(self.block_send_ms) / 2);
        self.start_of(slot).saturating_add(self.block_send_ms).saturating_add(grace)
    }

    /// The slot as a duration.
    pub fn slot(&self) -> Duration {
        Duration::from_millis(self.slot_ms)
    }
}

/// The host's handle for a vote piece's verdict
/// ([`crate::HostHandle::vote_verdict`]).
pub type VoteTicket = u64;

/// A vote piece the host received and holds for the engine's verdict.
/// Until the verdict, or [`super::ChainConfig::vote_verdict_slots`] slots,
/// the host forwards nothing of it.
#[derive(Clone, Debug)]
pub struct VotePiece {
    /// What the verdict names it by.
    pub ticket: VoteTicket,
    /// The peer that sent it (not its signers).
    pub from: PeerId,
    /// Whether this host dialed `from`.
    pub outbound: bool,
    /// When it came: milliseconds since 1970 on the system clock.
    pub received_ms: u64,
    /// When its verdict is due. Past it the piece counts as Ignore and a
    /// verdict changes nothing.
    pub due: Instant,
    /// The piece: a CE `CommitteeAggregate` (P61 8.3).
    pub piece: Vec<u8>,
}

/// What a forwarding host sends on for a piece the engine accepted
/// ([`crate::HostHandle::vote_verdict`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VoteForward {
    /// The piece as it came.
    AsIs,
    /// The engine's running sum for the piece's vote message and committee,
    /// in place of the parts: one or more CE `CommitteeAggregate`s of the
    /// same vote and committee, each with its own valid signature, more than
    /// one only when a 16-bit count of the sum passes 255. It holds every
    /// earlier sum, so it replaces the pieces of one still waiting for a
    /// peer, and takes one place in the forward bound. A piece that brings
    /// no signer the sum lacks gets `Nothing`.
    Sum(Vec<Vec<u8>>),
    /// Nothing.
    Nothing,
}

/// What the vote protocol did with one peer's frames.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VoteStats {
    /// Frames from the peer.
    pub received: u64,
    /// Of them, dummies, dropped first.
    pub dummies: u64,
    /// Pieces past the per-peer limits (`voteMsgsPerVoteMessage`,
    /// `voteMessagesPerCommittee`, and [`VOTE_COMMITTEES_PER_PEER`]),
    /// dropped without lowering its score.
    pub limited: u64,
    /// Copies of a piece already held, judged or waiting.
    pub duplicates: u64,
    /// Pieces dropped for want of room or a schedule, or by a host that
    /// takes none (a home's session host).
    pub dropped: u64,
    /// Its pieces the engine accepted.
    pub accepted: u64,
    /// Its pieces the engine rejected, and its frames that are no piece:
    /// each cost it on the chain's score.
    pub rejected: u64,
    /// Its pieces the engine ignored.
    pub ignored: u64,
    /// Its pieces with no verdict in time: they count as ignored.
    pub expired: u64,
    /// Frames sent to the peer.
    pub sent: u64,
    /// Their bytes, each frame's length included.
    pub sent_bytes: u64,
    /// Of them, the frames that took the overdraft (`chain/budget.rs`).
    pub overdrafts: u64,
    /// Frames for the peer not sent (`chain/votes.rs`'s send rules).
    pub unsent: u64,
}

/// Committees a peer may send pieces for a slot, at most: past them its
/// pieces are dropped without lowering its score. It bounds what a peer's
/// counts take; a slot has one committee for each 1,600 keys.
pub const VOTE_COMMITTEES_PER_PEER: usize = 64;

/// The system clock now, in milliseconds since 1970.
pub(crate) fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// A vote message: the hash of a piece's `ChainVote`, its first 20 bytes.
pub(crate) type VoteKey = [u8; 20];
/// A committee: the vote's slot and the committee's index in it.
pub(crate) type CommitteeKey = (u64, u16);

/// What the host reads of a piece: its vote's slot, its vote message and
/// its committee.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PieceInfo {
    pub(crate) slot: u64,
    pub(crate) message: VoteKey,
    pub(crate) committee: CommitteeKey,
}

/// A piece's [`PieceInfo`], if it decodes as a `CommitteeAggregate` within
/// [`MAX_VOTE_PIECE_BYTES`]. Nothing else is checked: the engine judges it.
pub(crate) fn piece_info(piece: &[u8]) -> Option<PieceInfo> {
    if piece.is_empty() || piece.len() > MAX_VOTE_PIECE_BYTES {
        return None;
    }
    let a = CommitteeAggregate::decode(piece).ok()?;
    let v = a.vote;
    let mut pre = Vec::with_capacity(8 * 3 + 32 * 4);
    pre.extend_from_slice(&v.slot.to_be_bytes());
    pre.extend_from_slice(&v.head);
    pre.extend_from_slice(&v.source.epoch.to_be_bytes());
    pre.extend_from_slice(&v.source.root);
    pre.extend_from_slice(&v.target.epoch.to_be_bytes());
    pre.extend_from_slice(&v.target.root);
    pre.extend_from_slice(&v.roster_root);
    let mut message = [0u8; 20];
    message.copy_from_slice(&commit::keccak256(&pre)[..20]);
    Some(PieceInfo { slot: v.slot, message, committee: (v.slot, a.committee) })
}

/// The payload of `piece`, padded with zeros to `padded` bytes if given
/// (and never cut). The piece is at most [`MAX_VOTE_PIECE_BYTES`].
pub(crate) fn vote_payload(piece: &[u8], padded: Option<usize>) -> Vec<u8> {
    let len = u16::try_from(piece.len()).expect("a piece of at most MAX_VOTE_PIECE_BYTES");
    let mut out = Vec::with_capacity(padded.unwrap_or(0).max(2 + piece.len()));
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(piece);
    if let Some(n) = padded {
        out.resize(n.max(out.len()), 0);
    }
    out
}

/// A dummy of `padded` bytes: a piece length of 0, then zeros.
pub(crate) fn dummy_payload(padded: usize) -> Vec<u8> {
    vec![0u8; padded.max(2)]
}

/// What a payload holds.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Payload<'a> {
    /// A session host's dummy.
    Dummy,
    /// A piece.
    Piece(&'a [u8]),
}

/// Read a payload: its piece length, the piece, and zeros after it.
pub(crate) fn read_payload(payload: &[u8]) -> Result<Payload<'_>, &'static str> {
    let [a, b, rest @ ..] = payload else { return Err("a payload shorter than its piece length") };
    let len = usize::from(u16::from_be_bytes([*a, *b]));
    if len > rest.len() {
        return Err("a piece longer than its payload");
    }
    let (piece, pad) = rest.split_at(len);
    if pad.iter().any(|b| *b != 0) {
        return Err("a nonzero byte after the piece");
    }
    Ok(if len == 0 { Payload::Dummy } else { Payload::Piece(piece) })
}

/// What the vote protocol reports to the host.
#[derive(Debug)]
pub(crate) enum VotesEvent {
    /// A frame's payload from `peer`.
    Frame { peer: PeerId, payload: Vec<u8> },
    /// `peer` sent a frame over the cap: its stream was closed.
    Fault { peer: PeerId },
    /// A slot's vote deadline came: the own pieces held for it, or none (a
    /// home's session host's dummy).
    Due { slot: u64, pieces: Vec<(Vec<u8>, PieceInfo)> },
    /// A frame went to `peer`: its bytes, its length included, and whether
    /// it took the overdraft.
    Sent { peer: PeerId, bytes: usize, overdraft: bool },
    /// Frames for `peer` that were not sent: past a send rule, past their
    /// wait, or no connection of its speaks the protocol.
    Unsent { peer: PeerId, frames: u64 },
}

/// A frame waiting for its peer.
#[derive(Debug)]
struct Queued {
    payload: Bytes,
    own: bool,
    /// The vote's slot, for the overdraft: only a frame of the current
    /// slot may take it. A dummy's is the slot it is sent in.
    slot: u64,
    /// Its vote message and committee; `None` for a dummy.
    key: Option<(VoteKey, CommitteeKey)>,
    sum: bool,
    queued: Instant,
}

/// A peer's turns for one vote message: half its limit a slot, after a
/// burst.
#[derive(Clone, Copy, Debug)]
struct Turns {
    tokens: f64,
    at: Instant,
}

#[derive(Debug)]
struct Link {
    /// Its connections, oldest first, and whether each was found not to
    /// speak the protocol.
    connections: Vec<(ConnectionId, bool)>,
    since: Instant,
    queue: VecDeque<Queued>,
    /// The slot `committees` counts in.
    slot: u64,
    /// The vote messages sent or queued to it this slot, by committee.
    committees: HashMap<CommitteeKey, Vec<VoteKey>>,
    turns: HashMap<VoteKey, Turns>,
    /// When to look at its queue again.
    next: Option<Instant>,
    /// A rack: its frames are asked for first.
    rack: bool,
}

impl Link {
    fn speaks(&self) -> Option<ConnectionId> {
        self.connections.iter().find(|(_, no)| !no).map(|(c, _)| *c)
    }
}

/// The vote protocol's behaviour: each connection's stream, each peer's
/// queue paced by the chain's budget, and the slot's deadline.
pub(crate) struct ChainVotes {
    protocol: StreamProtocol,
    budget: ChainBudget,
    /// A home's session host: pads, and sends a dummy when it has no piece.
    padded: bool,
    schedule: Option<VoteSchedule>,
    links: HashMap<PeerId, Link>,
    /// Peers with frames queued.
    busy: HashSet<PeerId>,
    /// Own pieces waiting for their slot's deadline, by slot.
    held: BTreeMap<u64, Vec<(Vec<u8>, PieceInfo)>>,
    /// The last slot whose deadline was handled.
    deadline_done: Option<u64>,
    events: VecDeque<ToSwarm<VotesEvent, HandlerIn>>,
    timer: Delay,
    waker: Option<Waker>,
}

impl ChainVotes {
    pub(crate) fn new(protocol: StreamProtocol, budget: ChainBudget, padded: bool) -> Self {
        Self {
            protocol,
            budget,
            padded,
            schedule: None,
            links: HashMap::new(),
            busy: HashSet::new(),
            held: BTreeMap::new(),
            deadline_done: None,
            events: VecDeque::new(),
            timer: Delay::new(Duration::from_secs(3_600)),
            waker: None,
        }
    }

    fn wake(&mut self) {
        if let Some(w) = self.waker.take() {
            w.wake();
        }
    }

    /// Take `schedule` from now on. A deadline already past in the current
    /// slot is not sent late: the first send is at the next one.
    pub(crate) fn set_schedule(&mut self, schedule: VoteSchedule) {
        let now = unix_ms();
        let slot = schedule.slot_at(now);
        let done = if now >= schedule.deadline_of(slot) { Some(slot) } else { slot.checked_sub(1) };
        if self.schedule.is_none() || self.deadline_done.is_none() {
            self.deadline_done = done;
        }
        self.schedule = Some(schedule);
        self.wake();
    }

    /// Hold an own piece for its slot's deadline. Past it, on a home's
    /// session host it waits for the next deadline, where it takes a
    /// dummy's place; on any other host it is due at once. `Err` when
    /// [`VOTES_HELD`] are held already.
    pub(crate) fn hold(&mut self, piece: Vec<u8>, info: PieceInfo) -> Result<(), ()> {
        if self.held.values().map(Vec::len).sum::<usize>() >= VOTES_HELD {
            return Err(());
        }
        if !self.padded && self.deadline_done.is_some_and(|d| info.slot <= d) {
            let pieces = vec![(piece, info)];
            self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Due { slot: info.slot, pieces }));
        } else {
            self.held.entry(info.slot).or_default().push((piece, info));
        }
        self.wake();
        Ok(())
    }

    /// The peers that speak the protocol, by what is known: every connected
    /// peer with a connection not found to lack it.
    pub(crate) fn speaks(&self, peer: &PeerId) -> bool {
        self.links.get(peer).is_some_and(|l| l.speaks().is_some())
    }

    /// Up to `n` peers that speak the protocol, connected longest first: a
    /// home's session host's session peers.
    pub(crate) fn session_peers(&self, n: usize) -> Vec<PeerId> {
        let mut peers: Vec<(Instant, PeerId)> =
            self.links.iter().filter(|(_, l)| l.speaks().is_some()).map(|(p, l)| (l.since, *p)).collect();
        peers.sort();
        peers.into_iter().take(n).map(|(_, p)| p).collect()
    }

    /// Queue an own frame for `peer`: never refused but for a peer gone.
    pub(crate) fn send_own(&mut self, peer: PeerId, payload: Vec<u8>, slot: u64, key: Option<(VoteKey, CommitteeKey)>) {
        let now = Instant::now();
        let Some(clock) = self.clock_slot() else { return };
        let Some(link) = self.links.get_mut(&peer) else { return };
        roll(link, clock);
        if let Some((message, committee)) = key {
            let msgs = link.committees.entry(committee).or_default();
            if !msgs.contains(&message) {
                msgs.push(message);
            }
        }
        let at = link.queue.iter().position(|q| !q.own).unwrap_or(link.queue.len());
        link.queue.insert(at, Queued { payload: payload.into(), own: true, slot, key, sum: false, queued: now });
        link.next = None;
        self.busy.insert(peer);
        self.wake();
    }

    /// Queue a forward for `peer`, by the module documentation's rules: one
    /// piece as it came, or the pieces of a running sum (`sum`), which take
    /// the place of the earlier sum's pieces still queued. Whether it was
    /// queued.
    pub(crate) fn forward(&mut self, peer: PeerId, payloads: Vec<Vec<u8>>, info: PieceInfo, sum: bool) -> bool {
        let now = Instant::now();
        let (Some(clock), Some(s)) = (self.clock_slot(), self.schedule) else { return false };
        let Some(link) = self.links.get_mut(&peer) else { return false };
        roll(link, clock);
        let key = (info.message, info.committee);
        let frames = payloads.len() as u64;
        // An earlier sum's pieces still queued: the new ones take their
        // place, and their vote message is counted already.
        let replaces = |q: &Queued| sum && q.sum && q.key == Some(key);
        let earlier = link.queue.iter().position(replaces);
        let forwards = link.queue.iter().filter(|q| !q.own && !replaces(q)).count();
        let msgs = link.committees.entry(info.committee).or_default();
        let fresh = !msgs.contains(&info.message);
        if (fresh && msgs.len() >= s.messages_per_committee as usize)
            || forwards + payloads.len() > VOTES_QUEUED_PER_PEER
        {
            self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Unsent { peer, frames }));
            self.wake();
            return false;
        }
        if fresh {
            msgs.push(info.message);
        }
        link.queue.retain(|q| !replaces(q));
        let at = earlier.unwrap_or(link.queue.len()).min(link.queue.len());
        for (i, payload) in payloads.into_iter().enumerate() {
            let q = Queued { payload: payload.into(), own: false, slot: info.slot, key: Some(key), sum, queued: now };
            link.queue.insert(at + i, q);
        }
        link.next = None;
        self.busy.insert(peer);
        self.wake();
        true
    }

    fn clock_slot(&self) -> Option<u64> {
        self.schedule.map(|s| s.slot_at(unix_ms()))
    }

    /// The deadline of the current slot, if it came and is not handled.
    fn deadlines(&mut self) {
        let Some(s) = self.schedule else { return };
        let now = unix_ms();
        let slot = s.slot_at(now);
        if now < s.deadline_of(slot) || self.deadline_done.is_some_and(|d| d >= slot) {
            return;
        }
        self.deadline_done = Some(slot);
        let later = self.held.split_off(&(slot + 1));
        let mut due = std::mem::replace(&mut self.held, later);
        let pieces: Vec<_> = if self.padded {
            // At most k frames: this slot's pieces, then late ones, oldest
            // first; the rest wait for the next deadline.
            let k = s.committees as usize;
            let mut order: Vec<u64> = due.keys().copied().collect();
            order.sort_by_key(|x| (*x != slot, *x));
            let mut out = Vec::new();
            for x in order {
                let Some(list) = due.get_mut(&x) else { continue };
                while out.len() < k && !list.is_empty() {
                    out.push(list.remove(0));
                }
            }
            for (x, list) in due.into_iter().filter(|(_, l)| !l.is_empty()) {
                self.held.entry(x).or_default().extend(list);
            }
            out
        } else {
            due.into_values().flatten().collect()
        };
        if self.padded || !pieces.is_empty() {
            self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Due { slot, pieces }));
        }
    }

    /// Send what the budget lets go, from each busy peer's queue; the next
    /// time to look again.
    fn pump(&mut self, now: Instant) -> Option<Instant> {
        let s = self.schedule?;
        let clock = s.slot_at(unix_ms());
        let max_wait = s.slot();
        let rate = f64::from(s.msgs_per_vote_message) / 2.0 / s.slot().as_secs_f64().max(1e-3);
        let mut next: Option<Instant> = None;
        // Racks first, as a block's rack copies go first (P53 8.7).
        let mut peers: Vec<PeerId> = self.busy.iter().copied().collect();
        peers.sort_by_key(|p| !self.links.get(p).is_some_and(|l| l.rack));
        for peer in peers {
            let Some(link) = self.links.get_mut(&peer) else {
                self.busy.remove(&peer);
                continue;
            };
            let before = link.queue.len();
            link.queue.retain(|q| now.saturating_duration_since(q.queued) <= max_wait);
            let expired = (before - link.queue.len()) as u64;
            if expired > 0 {
                self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Unsent { peer, frames: expired }));
            }
            loop {
                if link.queue.is_empty() {
                    self.busy.remove(&peer);
                    link.next = None;
                    break;
                }
                if link.next.is_some_and(|t| t > now) {
                    break;
                }
                let Some(conn) = link.speaks() else { break };
                // Own frames first; then the first forward of the current
                // slot with a turn, then the first of an earlier slot.
                let mut pick = link.queue.iter().position(|q| q.own);
                let mut turn_at: Option<Instant> = None;
                for current in [true, false] {
                    if pick.is_some() {
                        break;
                    }
                    for (i, q) in link.queue.iter().enumerate().filter(|(_, q)| (q.slot == clock) == current) {
                        let message = q.key.map(|k| k.0).unwrap_or_default();
                        let t = link.turns.entry(message).or_insert(Turns { tokens: VOTE_TURN_BURST, at: now });
                        let gained = now.saturating_duration_since(t.at).as_secs_f64() * rate;
                        t.tokens = (t.tokens + gained).min(VOTE_TURN_BURST);
                        t.at = now;
                        if t.tokens >= 1.0 {
                            pick = Some(i);
                            break;
                        }
                        let at = now + Duration::from_secs_f64((1.0 - t.tokens) / rate.max(1e-9));
                        turn_at = Some(turn_at.map_or(at, |a| a.min(at)));
                    }
                }
                let Some(i) = pick else {
                    link.next = turn_at;
                    break;
                };
                let q = &link.queue[i];
                let bytes = VOTE_FRAME_PREFIX + q.payload.len();
                let class = if q.own { Class::OwnVote } else { Class::ForwardVote };
                let current = (q.slot == clock).then_some((clock, s.committees));
                let (wait, overdraft) = self.budget.ask_vote(&peer, bytes, class, current, now);
                if !wait.is_zero() {
                    link.next = Some(now + wait);
                    break;
                }
                let q = link.queue.remove(i).expect("picked");
                if !q.own {
                    if let Some(t) = q.key.and_then(|k| link.turns.get_mut(&k.0)) {
                        t.tokens -= 1.0;
                    }
                }
                self.events.push_back(ToSwarm::NotifyHandler {
                    peer_id: peer,
                    handler: NotifyHandler::One(conn),
                    event: HandlerIn::Send(q.payload),
                });
                self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Sent { peer, bytes, overdraft }));
            }
            if let Some(t) = link.next {
                next = Some(next.map_or(t, |n| n.min(t)));
            }
        }
        next
    }

    /// Mark `peer` as a rack: its frames are asked for first (P53 8.7, rack
    /// copies first).
    pub(crate) fn mark_rack(&mut self, peer: &PeerId) {
        if let Some(link) = self.links.get_mut(peer) {
            link.rack = true;
        }
    }

    /// When the next slot's deadline falls, on the monotonic clock.
    fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let s = self.schedule?;
        if !self.padded && self.held.is_empty() {
            return None;
        }
        let ms = unix_ms();
        let slot = s.slot_at(ms);
        let at = if self.deadline_done.is_some_and(|d| d >= slot) || ms >= s.deadline_of(slot) {
            s.deadline_of(slot + 1)
        } else {
            s.deadline_of(slot)
        };
        Some(now + Duration::from_millis(at.saturating_sub(ms)))
    }

    /// Drop a peer's queue: its frames are counted unsent.
    fn drop_queue(&mut self, peer: PeerId) {
        if let Some(link) = self.links.get_mut(&peer) {
            let frames = link.queue.len() as u64;
            link.queue.clear();
            if frames > 0 {
                self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Unsent { peer, frames }));
            }
        }
        self.busy.remove(&peer);
    }
}

/// A new slot by the clock: the vote messages counted per committee start
/// again, and full turns are forgotten.
fn roll(link: &mut Link, clock: u64) {
    if link.slot != clock {
        link.slot = clock;
        link.committees.clear();
        link.turns.retain(|_, t| t.tokens < VOTE_TURN_BURST);
    }
}

impl NetworkBehaviour for ChainVotes {
    type ConnectionHandler = VoteHandler;
    type ToSwarm = VotesEvent;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(VoteHandler::new(self.protocol.clone(), MAX_VOTE_PAYLOAD))
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(VoteHandler::new(self.protocol.clone(), MAX_VOTE_PAYLOAD))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(e) => {
                let now = Instant::now();
                let link = self.links.entry(e.peer_id).or_insert_with(|| Link {
                    connections: Vec::new(),
                    since: now,
                    queue: VecDeque::new(),
                    slot: 0,
                    committees: HashMap::new(),
                    turns: HashMap::new(),
                    next: None,
                    rack: false,
                });
                link.connections.push((e.connection_id, false));
            }
            FromSwarm::ConnectionClosed(e) => {
                let gone = match self.links.get_mut(&e.peer_id) {
                    Some(link) => {
                        link.connections.retain(|(c, _)| *c != e.connection_id);
                        link.connections.is_empty()
                    }
                    None => false,
                };
                if gone {
                    self.drop_queue(e.peer_id);
                    self.links.remove(&e.peer_id);
                } else if self.links.get(&e.peer_id).is_some_and(|l| l.speaks().is_none()) {
                    self.drop_queue(e.peer_id);
                }
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, conn: ConnectionId, event: THandlerOutEvent<Self>) {
        match event {
            HandlerOut::Frame(payload) => {
                self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Frame { peer, payload }))
            }
            HandlerOut::Fault => self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Fault { peer })),
            HandlerOut::Unsupported(frames) => {
                if let Some(link) = self.links.get_mut(&peer) {
                    for c in link.connections.iter_mut().filter(|(c, _)| *c == conn) {
                        c.1 = true;
                    }
                }
                if frames > 0 {
                    self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Unsent { peer, frames }));
                }
                if self.links.get(&peer).is_some_and(|l| l.speaks().is_none()) {
                    self.drop_queue(peer);
                }
            }
            HandlerOut::Lost(frames) => {
                self.events.push_back(ToSwarm::GenerateEvent(VotesEvent::Unsent { peer, frames }));
            }
        }
        self.wake();
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.waker = Some(cx.waker().clone());
        if let Some(e) = self.events.pop_front() {
            return Poll::Ready(e);
        }
        let now = Instant::now();
        self.deadlines();
        let next_send = self.pump(now);
        if let Some(e) = self.events.pop_front() {
            return Poll::Ready(e);
        }
        let next = match (next_send, self.next_deadline(now)) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        if let Some(at) = next {
            self.timer.reset(at.saturating_duration_since(now).max(Duration::from_millis(1)));
            if self.timer.poll_unpin(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
}

/// What the behaviour tells a connection's handler.
#[derive(Debug)]
pub(crate) enum HandlerIn {
    /// Write this payload in a frame.
    Send(Bytes),
}

/// What a connection's handler tells the behaviour.
#[derive(Debug)]
pub(crate) enum HandlerOut {
    /// A frame's payload came.
    Frame(Vec<u8>),
    /// A frame over the cap came: the inbound stream was closed.
    Fault,
    /// The peer doesn't speak the protocol on this connection: the frames
    /// waiting for its stream were dropped.
    Unsupported(u64),
    /// The outbound stream failed: the frames waiting on it were dropped.
    Lost(u64),
}

enum Outbound {
    /// No stream, none asked for.
    None,
    /// Asked for.
    Opening,
    /// Open: the frame being written, if any, how far, and whether it
    /// waits for its flush.
    Open { stream: Stream, frame: Option<(Vec<u8>, usize)>, flushing: bool },
    /// The peer doesn't speak the protocol on this connection.
    Unsupported,
}

struct Inbound<S> {
    stream: S,
    buf: Vec<u8>,
}

/// One connection's vote streams: one outbound stream, opened with the
/// first frame and kept, and the latest inbound stream the peer opened.
/// The padded block message (`chain/home_block.rs`) frames its stream the
/// same way, with a cap of its own.
pub(crate) struct VoteHandler {
    protocol: StreamProtocol,
    /// The largest payload a frame that comes may carry: past it the
    /// inbound stream is closed as a fault.
    max_payload: usize,
    outbound: Outbound,
    /// Frames waiting for the outbound stream.
    waiting: VecDeque<Bytes>,
    inbound: Option<Inbound<Stream>>,
    /// Outbound notices carry counts, so they need no per-frame queue.
    lost: u64,
    /// Even a negotiation failure with no waiting frames must be reported.
    unsupported: Option<u64>,
}

/// The most frames a handler holds for its stream: the behaviour hands one
/// over when the budget lets it go, so a few at most wait here.
const HANDLER_WAITING: usize = 64;

impl VoteHandler {
    /// A handler for `protocol`, whose frames carry at most `max_payload`
    /// bytes each way (at most `u16::MAX`: a frame's length is 2 bytes).
    pub(crate) fn new(protocol: StreamProtocol, max_payload: usize) -> Self {
        debug_assert!(max_payload <= usize::from(u16::MAX));
        Self {
            protocol,
            max_payload,
            outbound: Outbound::None,
            waiting: VecDeque::new(),
            inbound: None,
            lost: 0,
            unsupported: None,
        }
    }

    /// Write and flush what waits, one frame at a time; `Err` when the
    /// stream failed.
    fn poll_write(&mut self, cx: &mut Context<'_>) -> Result<(), ()> {
        let Outbound::Open { stream, frame, flushing } = &mut self.outbound else { return Ok(()) };
        loop {
            if *flushing {
                match Pin::new(&mut *stream).poll_flush(cx) {
                    Poll::Ready(Ok(())) => *flushing = false,
                    Poll::Ready(Err(_)) => return Err(()),
                    Poll::Pending => return Ok(()),
                }
            }
            if frame.is_none() {
                let Some(payload) = self.waiting.pop_front() else { return Ok(()) };
                let len = u16::try_from(payload.len()).expect("a payload of at most its protocol's cap");
                let mut f = Vec::with_capacity(VOTE_FRAME_PREFIX + payload.len());
                f.extend_from_slice(&len.to_be_bytes());
                f.extend_from_slice(&payload);
                *frame = Some((f, 0));
            }
            let (f, at) = frame.as_mut().expect("a frame");
            match Pin::new(&mut *stream).poll_write(cx, &f[*at..]) {
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Err(()),
                Poll::Ready(Ok(n)) => {
                    *at += n;
                    if *at == f.len() {
                        *frame = None;
                        *flushing = true;
                    }
                }
                Poll::Pending => return Ok(()),
            }
        }
    }
}

impl<S: AsyncRead + Unpin> Inbound<S> {
    /// Read only until one frame is ready for delivery. Any remaining
    /// bytes in the chunk wait for the next poll. An error ends the
    /// stream, with a fault only when the frame exceeds the cap.
    fn poll_frame(&mut self, cx: &mut Context<'_>, max_payload: usize) -> Poll<Result<Vec<u8>, bool>> {
        let mut chunk = [0u8; 2048];
        loop {
            if self.buf.len() >= VOTE_FRAME_PREFIX {
                let len = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
                if len > max_payload {
                    return Poll::Ready(Err(true));
                }
                let end = VOTE_FRAME_PREFIX + len;
                if self.buf.len() >= end {
                    let payload = self.buf[VOTE_FRAME_PREFIX..end].to_vec();
                    self.buf.drain(..end);
                    return Poll::Ready(Ok(payload));
                }
            }
            match Pin::new(&mut self.stream).poll_read(cx, &mut chunk) {
                Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => return Poll::Ready(Err(false)),
                Poll::Ready(Ok(n)) => self.buf.extend_from_slice(&chunk[..n]),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl ConnectionHandler for VoteHandler {
    type FromBehaviour = HandlerIn;
    type ToBehaviour = HandlerOut;
    type InboundProtocol = ReadyUpgrade<StreamProtocol>;
    type OutboundProtocol = ReadyUpgrade<StreamProtocol>;
    type InboundOpenInfo = ();
    type OutboundOpenInfo = ();

    fn listen_protocol(&self) -> SubstreamProtocol<Self::InboundProtocol> {
        SubstreamProtocol::new(ReadyUpgrade::new(self.protocol.clone()), ())
    }

    fn on_behaviour_event(&mut self, event: HandlerIn) {
        match event {
            HandlerIn::Send(payload) => {
                if matches!(self.outbound, Outbound::Unsupported) {
                    self.unsupported = Some(self.unsupported.unwrap_or(0).saturating_add(1));
                } else if self.waiting.len() >= HANDLER_WAITING {
                    self.lost = self.lost.saturating_add(1);
                } else {
                    self.waiting.push_back(payload);
                }
            }
        }
    }

    fn connection_keep_alive(&self) -> bool {
        false
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ConnectionHandlerEvent<Self::OutboundProtocol, (), HandlerOut>> {
        if matches!(self.outbound, Outbound::None) && !self.waiting.is_empty() {
            self.outbound = Outbound::Opening;
            let protocol = SubstreamProtocol::new(ReadyUpgrade::new(self.protocol.clone()), ());
            return Poll::Ready(ConnectionHandlerEvent::OutboundSubstreamRequest { protocol });
        }
        if self.poll_write(cx).is_err() {
            let lost =
                self.waiting.len() as u64 + u64::from(matches!(&self.outbound, Outbound::Open { frame: Some(_), .. }));
            self.waiting.clear();
            self.outbound = Outbound::None;
            self.lost = self.lost.saturating_add(lost);
        }
        let event = if self.lost > 0 {
            HandlerOut::Lost(std::mem::take(&mut self.lost))
        } else if let Some(frames) = self.unsupported.take() {
            HandlerOut::Unsupported(frames)
        } else {
            let Some(inbound) = &mut self.inbound else { return Poll::Pending };
            match std::task::ready!(inbound.poll_frame(cx, self.max_payload)) {
                Ok(payload) => HandlerOut::Frame(payload),
                Err(fault) => {
                    self.inbound = None;
                    if !fault {
                        return Poll::Pending;
                    }
                    HandlerOut::Fault
                }
            }
        };
        Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(event))
    }

    fn on_connection_event(&mut self, event: ConnectionEvent<Self::InboundProtocol, Self::OutboundProtocol>) {
        match event {
            ConnectionEvent::FullyNegotiatedInbound(FullyNegotiatedInbound { protocol: mut stream, .. }) => {
                stream.ignore_for_keep_alive();
                self.inbound = Some(Inbound { stream, buf: Vec::new() });
            }
            ConnectionEvent::FullyNegotiatedOutbound(FullyNegotiatedOutbound { protocol: mut stream, .. }) => {
                stream.ignore_for_keep_alive();
                self.outbound = Outbound::Open { stream, frame: None, flushing: false };
            }
            ConnectionEvent::DialUpgradeError(DialUpgradeError { error, .. }) => {
                let frames = self.waiting.len() as u64;
                self.waiting.clear();
                if matches!(error, StreamUpgradeError::NegotiationFailed) {
                    self.outbound = Outbound::Unsupported;
                    self.unsupported = Some(frames);
                } else {
                    self.outbound = Outbound::None;
                    self.lost = self.lost.saturating_add(frames);
                }
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::consensus::{ChainCheckpoint, ChainVote};
    use futures::io::Cursor;

    fn frame(payload: &[u8]) -> Vec<u8> {
        let mut bytes = u16::try_from(payload.len()).unwrap().to_be_bytes().to_vec();
        bytes.extend_from_slice(payload);
        bytes
    }

    #[test]
    fn inbound_delivers_one_frame_per_poll_before_reading_more() {
        let first = vote_payload(&piece(1, 0, 3, 1), Some(466));
        let second = dummy_payload(466);
        let third = vote_payload(&piece(2, 0, 3, 2), None);
        let mut buf = frame(&first);
        buf.extend(frame(&second));
        let mut inbound = Inbound { stream: Cursor::new(frame(&third)), buf };
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(inbound.poll_frame(&mut cx, MAX_VOTE_PAYLOAD), Poll::Ready(Ok(first)));
        assert_eq!(inbound.buf, frame(&second));
        assert_eq!(inbound.stream.position(), 0);
        assert_eq!(inbound.poll_frame(&mut cx, MAX_VOTE_PAYLOAD), Poll::Ready(Ok(second)));
        assert_eq!(inbound.stream.position(), 0);
        assert_eq!(inbound.poll_frame(&mut cx, MAX_VOTE_PAYLOAD), Poll::Ready(Ok(third)));
        assert_eq!(inbound.poll_frame(&mut cx, MAX_VOTE_PAYLOAD), Poll::Ready(Err(false)));
    }

    #[test]
    fn inbound_keeps_a_split_prefix_and_uses_the_protocol_cap() {
        let cap = super::super::MAX_HOME_BLOCK_PAYLOAD;
        let payload = dummy_payload(cap);
        let bytes = frame(&payload);
        let mut inbound = Inbound { stream: Cursor::new(&bytes[1..]), buf: bytes[..1].to_vec() };
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(inbound.poll_frame(&mut cx, cap), Poll::Ready(Ok(payload)));
        assert!(inbound.buf.is_empty());
        let (prefix, body) = bytes.split_at(VOTE_FRAME_PREFIX);
        let mut vote = Inbound { stream: Cursor::new(body), buf: prefix.to_vec() };
        assert_eq!(vote.poll_frame(&mut cx, MAX_VOTE_PAYLOAD), Poll::Ready(Err(true)));
        assert_eq!(vote.stream.position(), 0);
    }

    #[test]
    fn handler_reports_outbound_counts_once() {
        let mut handler = VoteHandler::new(StreamProtocol::new("/test"), MAX_VOTE_PAYLOAD);
        let mut cx = Context::from_waker(Waker::noop());
        handler.outbound = Outbound::Opening;
        for _ in 0..HANDLER_WAITING + 2 {
            handler.on_behaviour_event(HandlerIn::Send(dummy_payload(466).into()));
        }
        assert!(matches!(
            handler.poll(&mut cx),
            Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(HandlerOut::Lost(2)))
        ));
        assert!(handler.poll(&mut cx).is_pending());
        handler.waiting.clear();
        handler.outbound = Outbound::Unsupported;
        handler.unsupported = Some(0);
        assert!(matches!(
            handler.poll(&mut cx),
            Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(HandlerOut::Unsupported(0)))
        ));
        for _ in 0..2 {
            handler.on_behaviour_event(HandlerIn::Send(dummy_payload(466).into()));
        }
        assert!(matches!(
            handler.poll(&mut cx),
            Poll::Ready(ConnectionHandlerEvent::NotifyBehaviour(HandlerOut::Unsupported(2)))
        ));
        assert!(handler.poll(&mut cx).is_pending());
    }

    pub(super) fn piece(slot: u64, committee: u16, members: usize, head: u8) -> Vec<u8> {
        let vote = ChainVote {
            slot,
            head: [head; 32],
            source: ChainCheckpoint { epoch: 1, root: [1; 32] },
            target: ChainCheckpoint { epoch: 2, root: [2; 32] },
            roster_root: [3; 32],
        };
        CommitteeAggregate { vote, committee, counts: vec![1; members], signature: [7; 96] }.encode().unwrap()
    }

    /// A piece at `committeeCap` (200 members) fits a padded payload of
    /// rule version 1 (466 bytes) with its piece length, and well within
    /// the cap.
    #[test]
    fn a_full_piece_fits_the_padded_payload() {
        let p = piece(9, 3, 200, 4);
        assert_eq!(p.len(), 454, "the CE size of a 200-member piece");
        assert!(2 + p.len() <= 466 && p.len() <= MAX_VOTE_PIECE_BYTES);
        let info = piece_info(&p).unwrap();
        assert_eq!((info.slot, info.committee), (9, (9, 3)));
        // The vote message is the vote's alone: the committee and the
        // counts don't change it, another head does.
        assert_eq!(piece_info(&piece(9, 4, 10, 4)).unwrap().message, info.message);
        assert_ne!(piece_info(&piece(9, 3, 200, 5)).unwrap().message, info.message);
    }

    /// The payload: the piece length, the piece, zeros to the padded size;
    /// a dummy is all zeros; anything after the piece but zeros is a fault.
    #[test]
    fn payloads_pad_with_zeros_and_a_dummy_is_empty() {
        let p = piece(1, 0, 50, 1);
        let padded = vote_payload(&p, Some(498));
        assert_eq!(padded.len(), 498);
        assert_eq!(read_payload(&padded), Ok(Payload::Piece(&p[..])));
        let bare = vote_payload(&p, None);
        assert_eq!(bare.len(), 2 + p.len());
        assert_eq!(read_payload(&bare), Ok(Payload::Piece(&p[..])));
        let dummy = dummy_payload(498);
        assert_eq!(dummy.len(), 498);
        assert_eq!(read_payload(&dummy), Ok(Payload::Dummy));
        let mut bad = padded.clone();
        *bad.last_mut().unwrap() = 1;
        assert!(read_payload(&bad).is_err());
        let mut bad = dummy;
        bad[100] = 9;
        assert!(read_payload(&bad).is_err());
        assert!(read_payload(&[0]).is_err());
        assert!(read_payload(&[0, 9, 1]).is_err());
    }

    /// Bytes that are not a piece give no info, and never panic.
    #[test]
    fn junk_is_no_piece() {
        assert!(piece_info(&[]).is_none());
        assert!(piece_info(&[0u8; 300]).is_none());
        let mut p = piece(1, 0, 10, 1);
        p.push(0);
        assert!(piece_info(&p).is_none(), "a trailing byte");
        let mut x: u64 = 0x6529;
        for len in [1usize, 50, 200, 454, 1_020] {
            for _ in 0..200 {
                let junk: Vec<u8> = (0..len)
                    .map(|_| {
                        x ^= x << 13;
                        x ^= x >> 7;
                        x ^= x << 17;
                        x as u8
                    })
                    .collect();
                let _ = piece_info(&junk);
            }
        }
        assert!(piece_info(&vec![0u8; MAX_VOTE_PIECE_BYTES + 1]).is_none());
    }

    /// The slot clock: slot 0 from genesis, each slot's deadline inside it.
    #[test]
    fn the_slot_clock() {
        let s = VoteSchedule {
            genesis_ms: 1_000_000,
            slot_ms: 30_000,
            deadline_ms: 17_000,
            padded_bytes: 498,
            msgs_per_vote_message: 24,
            messages_per_committee: 4,
            forward_bound: 32,
            committees: 1,
            block_send_ms: 500,
            padded_block_bytes: 16_384,
        };
        assert!(s.check().is_ok());
        assert_eq!(s.slot_at(0), 0);
        assert_eq!(s.slot_at(1_000_000 + 29_999), 0);
        assert_eq!(s.slot_at(1_000_000 + 30_000), 1);
        assert_eq!(s.deadline_of(2), 1_000_000 + 60_000 + 17_000);
        assert!(VoteSchedule { deadline_ms: 30_000, ..s }.check().is_err());
        assert!(VoteSchedule { padded_bytes: 1_023, ..s }.check().is_err());
        assert!(VoteSchedule { forward_bound: 0, ..s }.check().is_err());
        assert!(VoteSchedule { committees: 0, ..s }.check().is_err());
        assert!(VoteSchedule { committees: 16, ..s }.check().is_ok());
        assert!(VoteSchedule { committees: 17, ..s }.check().is_err(), "k is 16 at most");
        // The padded block message goes at blockSendMs and the grace into
        // its slot; a send time at or past the vote deadline is refused.
        assert_eq!(s.start_of(2), 1_000_000 + 60_000);
        assert_eq!(s.block_message_of(2), 1_000_000 + 60_000 + 500 + super::super::HOME_BLOCK_GRACE_MS);
        // A devnet's slots 30 times as fast: the grace is half the way from
        // blockSendMs (16 ms) to the deadline (566 ms), 275 ms, in the slot.
        let fast = VoteSchedule { slot_ms: 1_000, deadline_ms: 566, block_send_ms: 16, ..s };
        assert_eq!(fast.block_message_of(0), 1_000_000 + 16 + 275);
        assert!(VoteSchedule { block_send_ms: 17_000, ..s }.check().is_err());
        assert!(VoteSchedule { block_send_ms: 16_999, ..s }.check().is_ok());
    }
}

/// What a vote frame puts into the stream below noise: on a Tor host that
/// is Arti's stream, which packs what it is given into relay cells of 498
/// bytes of data and sends a part-filled cell at each flush.
#[cfg(test)]
mod wire {
    use std::io;
    use std::sync::{Arc, Mutex};

    use futures::StreamExt;
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    use super::*;

    /// Data bytes in one Tor relay cell (relay cell format 0).
    const CELL_DATA: usize = 498;

    /// The writes and flushes a socket saw, in order.
    #[derive(Clone, Debug, PartialEq, Eq)]
    enum Io {
        Write(usize),
        Flush,
    }

    type Log = Arc<Mutex<Vec<Io>>>;

    /// A socket that notes each write and flush.
    struct Counted<S> {
        inner: S,
        log: Log,
    }

    impl<S: AsyncRead + Unpin> AsyncRead for Counted<S> {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for Counted<S> {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
            let r = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &r {
                self.log.lock().unwrap().push(Io::Write(*n));
            }
            r
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let r = Pin::new(&mut self.inner).poll_flush(cx);
            if let Poll::Ready(Ok(())) = &r {
                let mut log = self.log.lock().unwrap();
                if log.last() != Some(&Io::Flush) {
                    log.push(Io::Flush);
                }
            }
            r
        }
        fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_close(cx)
        }
    }

    /// A swarm with the vote protocol only, on the memory transport with
    /// the host's stack (noise, then yamux), its socket's writes noted.
    fn swarm(padded: bool) -> (Swarm<ChainVotes>, Log) {
        let key = libp2p::identity::Keypair::generate_ed25519();
        let log = Log::default();
        let l = log.clone();
        let transport = MemoryTransport::default()
            .map(move |s, _| Counted { inner: s, log: l.clone() })
            .upgrade(Version::V1Lazy)
            .authenticate(noise::Config::new(&key).unwrap())
            .multiplex(yamux::Config::default())
            .boxed();
        let tag = super::super::ChainTag([0x65; 8]);
        let b = ChainVotes::new(votes_protocol(&tag), ChainBudget::new(1 << 30), padded);
        let cfg = swarm::Config::with_tokio_executor().with_idle_connection_timeout(Duration::from_secs(60));
        (Swarm::new(transport, b, key.public().to_peer_id(), cfg), log)
    }

    /// The bytes of each send in `log`: the writes between two flushes.
    fn sends(log: &[Io]) -> Vec<usize> {
        let mut out = Vec::new();
        let mut n = 0;
        for io in log {
            match io {
                Io::Write(w) => n += w,
                Io::Flush if n > 0 => {
                    out.push(n);
                    n = 0;
                }
                Io::Flush => {}
            }
        }
        if n > 0 {
            out.push(n);
        }
        out
    }

    /// A padded vote frame of `paddedVoteBytes` puts its 2-byte length and
    /// payload, yamux's 12-byte header and noise's 2-byte length and 16-byte
    /// tag into the stream below noise, with one flush: 32 bytes more than
    /// the payload. At rule version 1's 466 bytes that is 498 bytes, one
    /// Tor relay cell; at 498 (the value before the coordinator's ruling of
    /// 11 November) it was 530, two cells; 467 already takes two.
    /// The first frame on a connection opens the stream as well: 98 bytes
    /// more, in a send of their own. A rack's bare piece of 200 members (454
    /// bytes) is 488 bytes, one cell.
    #[tokio::test]
    async fn a_padded_frame_is_one_cell_through_tor() {
        let (mut a, a_log) = swarm(true);
        let (mut b, _) = swarm(false);
        let addr: Multiaddr = "/memory/6529".parse().unwrap();
        b.listen_on(addr.clone()).unwrap();
        let b_id = *b.local_peer_id();
        a.dial(addr.with_p2p(b_id).unwrap()).unwrap();
        let s = VoteSchedule {
            genesis_ms: 0,
            slot_ms: 30_000,
            deadline_ms: 17_000,
            padded_bytes: 466,
            msgs_per_vote_message: 24,
            messages_per_committee: 4,
            forward_bound: 32,
            committees: 1,
            block_send_ms: 500,
            padded_block_bytes: 16_384,
        };
        a.behaviour_mut().set_schedule(s);
        b.behaviour_mut().set_schedule(s);
        let mut connected = false;
        while !connected {
            tokio::select! {
                e = a.select_next_some() => connected = matches!(e, SwarmEvent::ConnectionEstablished { .. }),
                _ = b.select_next_some() => {}
            }
        }
        let full = super::tests::piece(1, 0, 200, 1);
        let small = super::tests::piece(1, 1, 3, 1);
        let mut per_send = Vec::new();
        let pad = s.padded_bytes;
        for (i, payload) in [
            vote_payload(&small, Some(pad)),
            vote_payload(&small, Some(pad)),
            dummy_payload(pad),
            vote_payload(&full, Some(pad)),
            vote_payload(&full, None),
            vote_payload(&small, Some(pad + 1)),
        ]
        .into_iter()
        .enumerate()
        {
            // Let the handshake's and the last frame's writes settle.
            let settle = tokio::time::sleep(Duration::from_millis(100));
            tokio::pin!(settle);
            loop {
                tokio::select! {
                    _ = &mut settle => break,
                    _ = a.select_next_some() => {}
                    _ = b.select_next_some() => {}
                }
            }
            a_log.lock().unwrap().clear();
            let slot = s.slot_at(unix_ms());
            a.behaviour_mut().send_own(b_id, payload.clone(), slot, None);
            loop {
                tokio::select! {
                    _ = a.select_next_some() => {}
                    e = b.select_next_some() => {
                        if let SwarmEvent::Behaviour(VotesEvent::Frame { payload: got, .. }) = e {
                            assert_eq!(got, payload, "frame {i}");
                            break;
                        }
                    }
                }
            }
            // The writes the frame made, and any flush after them.
            let settle = tokio::time::sleep(Duration::from_millis(20));
            tokio::pin!(settle);
            loop {
                tokio::select! {
                    _ = &mut settle => break,
                    _ = a.select_next_some() => {}
                    _ = b.select_next_some() => {}
                }
            }
            per_send.push(sends(&a_log.lock().unwrap()));
        }
        let cells = |n: usize| n.div_ceil(CELL_DATA);
        println!("bytes per send below noise, each frame: {per_send:?}");
        let framed = |payload: usize| 2 + payload + 12 + 2 + 16;
        // The first opens the stream (yamux and the protocol's name) first.
        assert_eq!(per_send[0].len(), 2, "{:?}", per_send[0]);
        assert_eq!(per_send[0][1], framed(pad), "{:?}", per_send[0]);
        // The next ones: one send each.
        for f in &per_send[1..4] {
            assert_eq!(f, &vec![framed(pad)], "a padded frame");
        }
        assert_eq!((framed(pad), cells(framed(pad))), (498, 1), "rule version 1's padded frame: one cell");
        assert_eq!(per_send[4], vec![framed(2 + 454)], "a bare piece of 200 members");
        assert_eq!(cells(per_send[4][0]), 1);
        assert_eq!(per_send[5], vec![framed(pad + 1)]);
        assert_eq!(cells(per_send[5][0]), 2, "a byte more takes two cells");
        assert_eq!(cells(framed(498)), 2, "the 498 bytes before the ruling");
    }
}
