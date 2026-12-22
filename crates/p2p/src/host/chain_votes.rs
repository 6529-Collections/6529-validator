//! The host's side of the vote protocol (`chain/votes.rs`): what it does
//! with a piece that comes, the engine's verdict, and its own pieces.
//!
//! **A piece that comes**, in this order:
//! 1. A publish-only host takes none (by the network design a home's
//!    session host, which the engine then hears through the home's onion
//!    host; node-net runs a home's session host Forwarding, and it takes
//!    pieces). Nor does a host take any before the engine set the schedule.
//!    Both are dropped, uncounted against the peer.
//! 2. A dummy is dropped. A payload that isn't a piece length, a piece and
//!    zeros, or a piece that doesn't decode, costs the sender as a rejected
//!    chain message does.
//! 3. The per-peer limits (P61 3.2), counted by the slot clock and started
//!    again each slot: at most `voteMsgsPerVoteMessage` (24) pieces from a
//!    peer for one vote message, at most `voteMessagesPerCommittee` (4)
//!    distinct vote messages from it for one committee, and pieces for at
//!    most [`crate::chain::VOTE_COMMITTEES_PER_PEER`] committees. Past them
//!    a piece is dropped without lowering its score. They count every
//!    piece, copies too.
//! 4. A copy of a piece the host holds, judged or waiting, is dropped; a
//!    copy of one the engine rejected costs its sender again, without the
//!    engine. Pieces are known by their bytes, for two slots.
//! 5. The piece goes to the engine on the chain's vote queue, with a ticket
//!    and [`crate::ChainConfig::vote_verdict_slots`] slots (2) for its
//!    verdict: the engine holds a piece whose head or target it doesn't know
//!    yet and tries it again when a block arrives (P53 8.8), and a piece it
//!    accepts then is still forwarded. At most
//!    [`crate::ChainConfig::vote_buffer`] wait for one (about 1.2 MB), and
//!    [`crate::ChainConfig::votes_pending_per_peer`] of one peer's; past the
//!    peer's bound a piece is dropped. When all of them wait, only a peer
//!    that dialed this host gives way: the inbound peer holding most gives
//!    its oldest piece's place to a piece from a peer this host dialed while
//!    inbound pieces fill more than a quarter of the window, and to one from
//!    an inbound peer holding fewer by more than one; it counts as dropped.
//!    So inbound identities, however many, never take the place of a peer
//!    this host dialed (a rack, say), and among themselves each keeps an
//!    even share: 16 of them holding 64 pieces each can't keep other peers'
//!    pieces out for the two slots. Dialed peers in turn never take the last
//!    quarter: on a rack running Kademlia a dialed peer need not be one it
//!    chose.
//!
//! **The verdict** (as on the chain topics): Accept counts toward the
//! sender's chain score and forwards as the engine says; Reject costs the
//! sender; Ignore and no verdict in time change neither. A forward goes to
//! the host's chain-block mesh peers, to every rack it is connected to
//! (P53 8.7: racks are each other's direct peers, never in each other's
//! mesh), and to its direct peers on chain-block (a validator's sentries, a
//! sentry's validators: gossipsub never grafts them), each that speaks the
//! protocol, never back to the sender. The engine's running sum may come as
//! more than one piece (a 16-bit count past 255); each must be of the
//! piece's vote message and committee.
//!
//! **The forward bound** (`aggregateForwardBound`, 32 at rule version 1, as
//! the chain-node lane proposed it for P53's vote section): for each vote
//! message and committee, a host keeps and forwards at most that many
//! pieces a slot, by the slot clock. The engine's running sum takes one of
//! them however many pieces it adds or is sent as, and each new sum
//! replaces the last. Past the bound a piece the engine forwards as it is
//! goes nowhere, uncounted against anyone. Anyone can scale a valid piece
//! (counts and signature times m), so valid pieces cost nothing to mint:
//! the bound and the per-peer limits are what hold them. Honest pieces
//! travel in the sum, and since a scaled copy brings no signer the sum
//! lacks, the engine neither adds nor forwards it (the coordinator's ruling
//! on the P53 review's Medium 3): it can't take the bound's places or keep
//! a later honest signer out of the sum.
//!
//! **Own pieces** ([`crate::HostHandle::publish_vote_piece`]) wait for
//! their slot's vote deadline. A host that pads its own
//! ([`crate::ChainConfig::pads_own_votes`]: a publish-only host, or a home's
//! session host over Tor, which still forwards) then sends each, padded, to
//! its session peers, with dummies to make the slot's k frames
//! (`VoteSchedule::committees`), D164(a); any other host sends each as it
//! is to its chain-block mesh peers, its connected racks and its direct
//! peers on chain-block that speak the protocol.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::time::{Duration, Instant};

use libp2p::gossipsub::TopicHash;
use libp2p::PeerId;
use tokio::sync::mpsc;

use super::{Final, Host, HostError, Reply, MAX_STATS_ENTRIES};
use crate::chain::votes::{self, CommitteeKey, Payload, PieceInfo, VoteKey, VotesEvent};
use crate::chain::{
    ChainRole, ChainTopic, ChainTopics, VoteForward, VotePiece, VoteSchedule, VoteStats, VoteTicket, PUBLISH_FANOUT,
    VOTE_COMMITTEES_PER_PEER,
};
use crate::validation::Validation;

/// Pieces whose bytes the host remembers at most, for copies.
const MAX_SEEN: usize = 1 << 16;

/// An own frame: its payload, its vote's slot, and its vote message and
/// committee (none for a dummy).
type OwnFrame = (Vec<u8>, u64, Option<(VoteKey, CommitteeKey)>);

/// The vote protocol's commands.
pub(super) enum VoteCommand {
    Schedule { schedule: VoteSchedule, reply: Reply<()> },
    Publish { piece: Vec<u8>, reply: Reply<()> },
    Verdict { ticket: VoteTicket, verdict: Validation, forward: VoteForward, reply: Reply<bool> },
    Stats { peer: PeerId, reply: Reply<Option<VoteStats>> },
}

/// A piece with the engine.
struct Waiting {
    from: PeerId,
    /// Whether this host dialed `from`.
    outbound: bool,
    piece: Vec<u8>,
    info: PieceInfo,
    key: [u8; 20],
    due: Instant,
}

/// Pieces by their bytes, for two slots: waiting, accepted or rejected.
#[derive(Default)]
struct Seen {
    map: HashMap<[u8; 20], (Instant, Option<Final>)>,
    order: VecDeque<(Instant, [u8; 20])>,
}

impl Seen {
    fn purge(&mut self, now: Instant) {
        while let Some((until, key)) = self.order.front().copied() {
            if until > now && self.map.len() < MAX_SEEN {
                break;
            }
            self.order.pop_front();
            if self.map.get(&key).is_some_and(|(u, _)| *u == until) {
                self.map.remove(&key);
            }
        }
    }

    fn get(&mut self, key: &[u8; 20], now: Instant) -> Option<Option<Final>> {
        self.purge(now);
        self.map.get(key).map(|(_, f)| *f)
    }

    fn insert(&mut self, key: [u8; 20], verdict: Option<Final>, ttl: Duration, now: Instant) {
        self.purge(now);
        let until = now + ttl;
        self.map.insert(key, (until, verdict));
        self.order.push_back((until, key));
    }
}

/// What a slot's pieces counted, by the slot clock.
#[derive(Default)]
struct Window {
    slot: u64,
    /// Pieces from each peer for each vote message.
    per_message: HashMap<(PeerId, VoteKey), u32>,
    /// The distinct vote messages from each peer for each committee.
    per_committee: HashMap<(PeerId, CommitteeKey), Vec<VoteKey>>,
    /// The committees each peer sent pieces for.
    committees: HashMap<PeerId, usize>,
    /// For each vote message and committee: the pieces forwarded as they
    /// came, and whether the engine's sum was.
    forwarded: HashMap<(VoteKey, CommitteeKey), (u32, bool)>,
}

impl Window {
    fn roll(&mut self, slot: u64) {
        if slot != self.slot {
            *self = Window { slot, ..Window::default() };
        }
    }

    /// Whether `peer`'s piece is within the per-peer limits; if so it is
    /// counted.
    fn admit(&mut self, peer: PeerId, info: &PieceInfo, s: &VoteSchedule) -> bool {
        let msgs = self.per_committee.get(&(peer, info.committee));
        let new_committee = msgs.is_none();
        if new_committee && self.committees.get(&peer).copied().unwrap_or(0) >= VOTE_COMMITTEES_PER_PEER {
            return false;
        }
        let new_message = !msgs.is_some_and(|m| m.contains(&info.message));
        if new_message && msgs.map_or(0, Vec::len) >= s.messages_per_committee as usize {
            return false;
        }
        let n = self.per_message.get(&(peer, info.message)).copied().unwrap_or(0);
        if n >= s.msgs_per_vote_message {
            return false;
        }
        if new_committee {
            *self.committees.entry(peer).or_default() += 1;
        }
        if new_message {
            self.per_committee.entry((peer, info.committee)).or_default().push(info.message);
        }
        self.per_message.insert((peer, info.message), n + 1);
        true
    }

    /// Whether a forward is within the bound; if so it is counted.
    fn forward(&mut self, info: &PieceInfo, sum: bool, bound: u32) -> bool {
        let (as_is, summed) = self.forwarded.entry((info.message, info.committee)).or_default();
        let kept = *as_is + u32::from(*summed);
        if sum {
            if !*summed {
                if kept >= bound {
                    return false;
                }
                *summed = true;
            }
            return true;
        }
        if kept >= bound {
            return false;
        }
        *as_is += 1;
        true
    }
}

/// What the host keeps of the vote protocol.
pub(super) struct VoteHost {
    queue: mpsc::Sender<VotePiece>,
    /// A publish-only host (the network design's home session host; the
    /// node runs its session host forwarding): it takes no piece.
    publish_only: bool,
    /// It pads its own pieces, k frames every slot to its session peers
    /// ([`crate::ChainConfig::pads_own_votes`]): a publish-only host, or a
    /// Forwarding one told to, which still takes and forwards others'
    /// pieces.
    padded: bool,
    /// Chain-block's topic: forwards and a rack's own pieces go to its
    /// mesh.
    block: TopicHash,
    schedule: Option<VoteSchedule>,
    pending: HashMap<VoteTicket, Waiting>,
    due: BTreeSet<(Instant, VoteTicket)>,
    per_peer: HashMap<PeerId, usize>,
    next_ticket: VoteTicket,
    seen: Seen,
    window: Window,
    stats: HashMap<PeerId, VoteStats>,
    verdict_slots: u32,
    max_pending: usize,
    max_pending_per_peer: usize,
}

impl VoteHost {
    pub(super) fn new(queue: mpsc::Sender<VotePiece>, cfg: &crate::ChainConfig) -> Self {
        Self {
            queue,
            publish_only: cfg.role == ChainRole::PublishOnly,
            padded: cfg.pads_own_votes(),
            block: ChainTopics::new(&cfg.tag).hash(ChainTopic::Block),
            schedule: None,
            pending: HashMap::new(),
            due: BTreeSet::new(),
            per_peer: HashMap::new(),
            next_ticket: 0,
            seen: Seen::default(),
            window: Window::default(),
            stats: HashMap::new(),
            verdict_slots: cfg.vote_verdict_slots.max(1),
            max_pending: cfg.vote_buffer.max(1),
            max_pending_per_peer: cfg.votes_pending_per_peer.max(1),
        }
    }

    pub(super) fn next_due(&self) -> Option<Instant> {
        self.due.first().map(|(due, _)| *due)
    }

    /// The schedule the engine set, if it did: the padded block message
    /// reads its slot clock and sizes too (`host/chain_home_block.rs`).
    pub(super) fn schedule(&self) -> Option<VoteSchedule> {
        self.schedule
    }

    fn stats(&mut self, peer: PeerId) -> &mut VoteStats {
        self.stats.entry(peer).or_default()
    }

    /// How long a piece's bytes are remembered: two slots.
    fn seen_time(&self) -> Duration {
        self.schedule.map_or(Duration::from_secs(60), |s| 2 * s.slot())
    }

    fn release(&mut self, peer: &PeerId) {
        if let Some(n) = self.per_peer.get_mut(peer) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                self.per_peer.remove(peer);
            }
        }
    }

    /// With every place for a piece taken, free one for a peer holding
    /// `mine`, `outbound` if this host dialed it. Only a peer that dialed
    /// this host gives way, as the chain's other limits keep the peers this
    /// host chose apart: the inbound peer holding most gives up its oldest
    /// piece to an outbound peer while inbound pieces fill more than a
    /// quarter of the window, and to an inbound peer if it holds more than
    /// `mine` and one. So inbound identities, however many, never take an
    /// outbound peer's place, and among themselves each keeps an even share;
    /// and dialed peers, which on a rack running Kademlia need not be ones
    /// it chose, never take the last quarter from the inbound. The piece
    /// taken out counts as dropped against its peer. Whether a place is
    /// free.
    fn make_room(&mut self, mine: usize, outbound: bool, now: Instant) -> bool {
        let mut inbound: HashMap<PeerId, usize> = HashMap::new();
        for w in self.pending.values().filter(|w| !w.outbound) {
            *inbound.entry(w.from).or_default() += 1;
        }
        let held_inbound: usize = inbound.values().sum();
        let Some((top, held)) = inbound.into_iter().max_by_key(|(_, n)| *n) else { return false };
        let gives_way = if outbound { held_inbound * 4 > self.max_pending } else { held > mine + 1 };
        if !gives_way {
            return false;
        }
        let Some(&(due, ticket)) =
            self.due.iter().find(|(_, t)| self.pending.get(t).is_some_and(|w| w.from == top && !w.outbound))
        else {
            return false;
        };
        self.due.remove(&(due, ticket));
        if let Some(w) = self.pending.remove(&ticket) {
            self.release(&w.from);
            self.stats(w.from).dropped += 1;
            self.seen.purge(now);
            self.seen.map.remove(&w.key);
        }
        true
    }

    /// Drop the statistics of peers not in `keep` once there are too many.
    pub(super) fn prune(&mut self, keep: &[PeerId]) {
        if self.stats.len() > MAX_STATS_ENTRIES {
            self.stats.retain(|p, _| keep.contains(p));
        }
    }
}

/// A piece's key among the pieces seen: its bytes' hash.
fn piece_key(piece: &[u8]) -> [u8; 20] {
    let mut k = [0u8; 20];
    k.copy_from_slice(&commit::keccak256(piece)[..20]);
    k
}

impl Host {
    fn votes(&mut self) -> Option<&mut VoteHost> {
        self.chain.as_mut().map(|c| &mut c.votes)
    }

    fn votes_behaviour(&mut self) -> Option<&mut votes::ChainVotes> {
        self.swarm.behaviour_mut().chain_votes.as_mut()
    }

    pub(super) fn on_vote_command(&mut self, cmd: VoteCommand) {
        match cmd {
            VoteCommand::Schedule { schedule, reply } => {
                let _ = reply.send(self.set_vote_schedule(schedule));
            }
            VoteCommand::Publish { piece, reply } => {
                let _ = reply.send(self.publish_vote_piece(piece));
            }
            VoteCommand::Verdict { ticket, verdict, forward, reply } => {
                let _ = reply.send(self.on_vote_verdict(ticket, verdict, forward));
            }
            VoteCommand::Stats { peer, reply } => {
                let r = self.votes().map(|v| v.stats.get(&peer).copied()).ok_or(HostError::NoChain);
                let _ = reply.send(r);
            }
        }
    }

    fn set_vote_schedule(&mut self, schedule: VoteSchedule) -> Result<(), HostError> {
        schedule.check().map_err(HostError::Config)?;
        let v = self.votes().ok_or(HostError::NoChain)?;
        v.schedule = Some(schedule);
        self.votes_behaviour().ok_or(HostError::NoChain)?.set_schedule(schedule);
        let mut stopped = false;
        if let Some(b) = self.swarm.behaviour_mut().chain_home_block.as_mut() {
            b.set_schedule(schedule);
            stopped = !b.sends();
        }
        // A host that pads its own blocks names the peers no block is
        // forwarded to at each slot's message; with none going (a padded
        // size past the cap), every peer gets forwards again.
        if let Some(c) = self.chain.as_ref().filter(|c| stopped && c.cfg.pad_own_blocks) {
            let topic = c.topics.hash(ChainTopic::Block);
            self.chain_gossip().gossipsub_mut().set_quiet(topic, Vec::new());
        }
        Ok(())
    }

    /// Hold the node's own piece for its slot's vote deadline.
    fn publish_vote_piece(&mut self, piece: Vec<u8>) -> Result<(), HostError> {
        let v = self.votes().ok_or(HostError::NoChain)?;
        if v.schedule.is_none() {
            return Err(HostError::Config("no vote schedule yet".into()));
        }
        let Some(info) = votes::piece_info(&piece) else {
            return Err(HostError::Malformed("not a vote piece".into()));
        };
        let (key, ttl, now) = (piece_key(&piece), v.seen_time(), Instant::now());
        v.seen.insert(key, Some(Final::Accepted), ttl, now);
        let b = self.votes_behaviour().ok_or(HostError::NoChain)?;
        b.hold(piece, info).map_err(|()| HostError::Publish(libp2p::gossipsub::PublishError::AllQueuesFull(0)))
    }

    /// An event of the vote protocol.
    pub(super) fn on_votes_event(&mut self, e: VotesEvent) {
        match e {
            VotesEvent::Frame { peer, payload } => self.on_vote_frame(peer, payload),
            VotesEvent::Fault { peer } => {
                if let Some(v) = self.votes() {
                    v.stats(peer).received += 1;
                }
                self.vote_reject(peer);
            }
            VotesEvent::Due { slot, pieces } => self.on_vote_due(slot, pieces),
            VotesEvent::Sent { peer, bytes, overdraft } => {
                if let Some(v) = self.votes() {
                    let s = v.stats(peer);
                    s.sent += 1;
                    s.sent_bytes += bytes as u64;
                    s.overdrafts += u64::from(overdraft);
                }
            }
            VotesEvent::Unsent { peer, frames } => {
                if let Some(v) = self.votes() {
                    v.stats(peer).unsent += frames;
                }
            }
        }
    }

    /// A rejected piece, or a frame no piece: it costs `peer` on the chain's
    /// score.
    fn vote_reject(&mut self, peer: PeerId) {
        let Some(v) = self.votes() else { return };
        v.stats(peer).rejected += 1;
        self.chain_stats(peer).record(Validation::Reject);
        self.update_chain_score(peer);
    }

    fn on_vote_frame(&mut self, peer: PeerId, payload: Vec<u8>) {
        let now = Instant::now();
        let outbound = self.swarm.behaviour().chain_gossip.as_ref().is_some_and(|g| g.dialed(&peer));
        let Some(v) = self.votes() else { return };
        v.stats(peer).received += 1;
        let Some(schedule) = v.schedule.filter(|_| !v.publish_only) else {
            v.stats(peer).dropped += 1;
            return;
        };
        let piece = match votes::read_payload(&payload) {
            Ok(Payload::Dummy) => {
                v.stats(peer).dummies += 1;
                return;
            }
            Ok(Payload::Piece(p)) => p.to_vec(),
            Err(_) => return self.vote_reject(peer),
        };
        let Some(info) = votes::piece_info(&piece) else { return self.vote_reject(peer) };
        v.window.roll(schedule.slot_at(votes::unix_ms()));
        if !v.window.admit(peer, &info, &schedule) {
            v.stats(peer).limited += 1;
            return;
        }
        let key = piece_key(&piece);
        match v.seen.get(&key, now) {
            Some(Some(Final::Rejected)) => return self.vote_reject(peer),
            Some(_) => {
                v.stats(peer).duplicates += 1;
                return;
            }
            None => {}
        }
        let mine = v.per_peer.get(&peer).copied().unwrap_or(0);
        if mine >= v.max_pending_per_peer || (v.pending.len() >= v.max_pending && !v.make_room(mine, outbound, now)) {
            v.stats(peer).dropped += 1;
            return;
        }
        let ticket = v.next_ticket;
        let due = now + schedule.slot() * v.verdict_slots;
        let Some(v) = self.votes() else { return };
        let event =
            VotePiece { ticket, from: peer, outbound, received_ms: votes::unix_ms(), due, piece: piece.clone() };
        if v.queue.try_send(event).is_err() {
            v.stats(peer).dropped += 1;
            return;
        }
        v.next_ticket += 1;
        v.pending.insert(ticket, Waiting { from: peer, outbound, piece, info, key, due });
        v.due.insert((due, ticket));
        *v.per_peer.entry(peer).or_default() += 1;
        let ttl = v.seen_time();
        v.seen.insert(key, None, ttl, now);
    }

    /// The engine's verdict on `ticket`: `true` if the piece still waited
    /// for it.
    fn on_vote_verdict(
        &mut self,
        ticket: VoteTicket,
        verdict: Validation,
        forward: VoteForward,
    ) -> Result<bool, HostError> {
        let now = Instant::now();
        let v = self.votes().ok_or(HostError::NoChain)?;
        if let VoteForward::Sum(pieces) = &forward {
            if pieces.is_empty() {
                return Err(HostError::Malformed("a sum of no piece".into()));
            }
            for bytes in pieces {
                let Some(i) = votes::piece_info(bytes) else {
                    return Err(HostError::Malformed("a piece of the sum is not a vote piece".into()));
                };
                if let Some(w) = v.pending.get(&ticket) {
                    if (i.message, i.committee) != (w.info.message, w.info.committee) {
                        return Err(HostError::Malformed("the sum is for another vote message or committee".into()));
                    }
                }
            }
        }
        let Some(w) = v.pending.remove(&ticket) else { return Ok(false) };
        v.due.remove(&(w.due, ticket));
        v.release(&w.from);
        let ttl = v.seen_time();
        match verdict {
            Validation::Accept => {
                v.stats(w.from).accepted += 1;
                v.seen.insert(w.key, Some(Final::Accepted), ttl, now);
                if let VoteForward::Sum(pieces) = &forward {
                    for bytes in pieces {
                        v.seen.insert(piece_key(bytes), Some(Final::Accepted), ttl, now);
                    }
                }
                self.chain_stats(w.from).record(Validation::Accept);
                self.update_chain_score(w.from);
                let out = match forward {
                    VoteForward::AsIs => Some((vec![w.piece], false)),
                    VoteForward::Sum(pieces) => Some((pieces, true)),
                    VoteForward::Nothing => None,
                };
                if let Some((pieces, sum)) = out {
                    self.vote_forward(w.from, pieces, w.info, sum);
                }
            }
            Validation::Reject => {
                v.seen.insert(w.key, Some(Final::Rejected), ttl, now);
                self.vote_reject(w.from);
            }
            Validation::Ignore => {
                v.stats(w.from).ignored += 1;
                v.seen.map.remove(&w.key);
            }
        }
        Ok(true)
    }

    /// Where a forward, or a forwarding host's own piece, goes: every
    /// connected rack first, then the chain-block mesh peers (P53 8.7: racks
    /// are each other's direct peers on chain-block, never in each other's
    /// mesh, so a mesh alone would leave the rack-to-racks leg without a
    /// path, and rack copies go first), then the direct peers
    /// ([`crate::HostConfig::direct_peers`]) subscribed to chain-block, but
    /// `except`. Gossipsub never grafts a direct peer, so a validator that
    /// lists its sentries has none in its mesh: without them its pieces, and
    /// its sentries' forwards to it, would go nowhere. With how many of them,
    /// from the first, are racks.
    fn vote_targets(&self, except: Option<PeerId>) -> (Vec<PeerId>, usize) {
        let (Some(c), Some(g)) = (&self.chain, self.swarm.behaviour().chain_gossip.as_ref()) else {
            return (Vec::new(), 0);
        };
        let mut targets: Vec<PeerId> =
            g.listed_racks().filter(|r| g.is_rack(r) && Some(**r) != except).copied().collect();
        let racks = targets.len();
        let mut add = |p: &PeerId| {
            if !targets.contains(p) && Some(*p) != except {
                targets.push(*p);
            }
        };
        g.gossipsub().mesh_peers(&c.votes.block).for_each(&mut add);
        if !self.direct_peers.is_empty() {
            for (p, topics) in g.gossipsub().all_peers() {
                if self.direct_peers.contains(p) && topics.contains(&&c.votes.block) {
                    add(p);
                }
            }
        }
        (targets, racks)
    }

    /// Forward an accepted piece, or the engine's sum's pieces, within the
    /// bound.
    fn vote_forward(&mut self, from: PeerId, pieces: Vec<Vec<u8>>, info: PieceInfo, sum: bool) {
        let Some(v) = self.votes() else { return };
        let Some(schedule) = v.schedule else { return };
        v.window.roll(schedule.slot_at(votes::unix_ms()));
        if !v.window.forward(&info, sum, schedule.forward_bound) {
            return;
        }
        let (targets, racks) = self.vote_targets(Some(from));
        let payloads: Vec<Vec<u8>> = pieces.iter().map(|p| votes::vote_payload(p, None)).collect();
        let Some(b) = self.votes_behaviour() else { return };
        for rack in &targets[..racks] {
            b.mark_rack(rack);
        }
        let targets: Vec<PeerId> = targets.into_iter().filter(|p| b.speaks(p)).collect();
        for peer in targets {
            b.forward(peer, payloads.clone(), info, sum);
        }
    }

    /// A slot's vote deadline: the own pieces held for it go out; on a host
    /// that pads its own, padded, with dummies to make the slot's k frames.
    fn on_vote_due(&mut self, slot: u64, pieces: Vec<(Vec<u8>, PieceInfo)>) {
        let Some(v) = self.votes() else { return };
        let padded = v.padded;
        let Some(schedule) = v.schedule else { return };
        let targets: Vec<PeerId> = if padded {
            match self.swarm.behaviour().chain_votes.as_ref() {
                Some(b) => b.session_peers(PUBLISH_FANOUT),
                None => return,
            }
        } else {
            let (targets, racks) = self.vote_targets(None);
            if let Some(b) = self.votes_behaviour() {
                for rack in &targets[..racks] {
                    b.mark_rack(rack);
                }
            }
            targets
        };
        let pad = padded.then_some(schedule.padded_bytes);
        let mut frames: Vec<OwnFrame> =
            pieces.iter().map(|(p, i)| (votes::vote_payload(p, pad), i.slot, Some((i.message, i.committee)))).collect();
        if padded {
            // D164(a): k frames a slot whichever committees the keys are in.
            let k = schedule.committees as usize;
            while frames.len() < k {
                frames.push((votes::dummy_payload(schedule.padded_bytes), slot, None));
            }
        }
        let Some(b) = self.votes_behaviour() else { return };
        let targets: Vec<PeerId> = targets.into_iter().filter(|p| b.speaks(p)).collect();
        for peer in targets {
            for (payload, s, key) in &frames {
                // On a home's session host every frame of the set goes as a
                // frame of this slot: a late piece in a dummy's place takes
                // the overdraft as the dummy would, so when it leaves shows
                // nothing either.
                let s = if padded { slot } else { *s };
                b.send_own(peer, payload.clone(), s, *key);
            }
        }
    }

    /// Pieces whose verdict time is up: each counts as Ignore.
    pub(super) fn vote_expire(&mut self, now: Instant) {
        let Some(v) = self.votes() else { return };
        while let Some(&(due, ticket)) = v.due.first() {
            if due > now {
                break;
            }
            v.due.pop_first();
            if let Some(w) = v.pending.remove(&ticket) {
                v.release(&w.from);
                v.stats(w.from).expired += 1;
                v.seen.map.remove(&w.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schedule() -> VoteSchedule {
        VoteSchedule {
            genesis_ms: 0,
            slot_ms: 30_000,
            deadline_ms: 17_000,
            padded_bytes: 498,
            msgs_per_vote_message: 24,
            messages_per_committee: 4,
            forward_bound: 32,
            committees: 1,
            block_send_ms: 500,
            padded_block_bytes: 16_384,
        }
    }

    fn info(message: u8, committee: u16) -> PieceInfo {
        PieceInfo { slot: 5, message: [message; 20], committee: (5, committee) }
    }

    /// voteMsgsPerVoteMessage: 24 pieces from a peer for one vote message a
    /// slot, the 25th dropped; another peer, or the next slot, counts
    /// apart.
    #[test]
    fn a_peer_sends_24_pieces_of_one_vote_message_a_slot() {
        let (s, p, q) = (schedule(), PeerId::random(), PeerId::random());
        let mut w = Window::default();
        w.roll(7);
        for i in 0..24 {
            assert!(w.admit(p, &info(1, i % 2), &s), "piece {i}");
        }
        assert!(!w.admit(p, &info(1, 0), &s), "the 25th");
        assert!(!w.admit(p, &info(1, 9), &s), "the 25th, in another committee");
        assert!(w.admit(q, &info(1, 0), &s), "another peer");
        assert!(w.admit(p, &info(2, 0), &s), "another vote message");
        w.roll(8);
        assert!(w.admit(p, &info(1, 0), &s), "the next slot");
    }

    /// voteMessagesPerCommittee: 4 distinct vote messages from a peer for
    /// one committee a slot, a 5th dropped; more pieces of the 4 still
    /// count in.
    #[test]
    fn a_peer_sends_4_vote_messages_for_one_committee_a_slot() {
        let (s, p) = (schedule(), PeerId::random());
        let mut w = Window::default();
        for m in 1..=4 {
            assert!(w.admit(p, &info(m, 3), &s));
        }
        assert!(!w.admit(p, &info(5, 3), &s), "a 5th vote message");
        assert!(w.admit(p, &info(2, 3), &s), "one of the 4 again");
        assert!(w.admit(p, &info(5, 4), &s), "another committee");
        // The refused one counted nothing.
        assert_eq!(w.per_message.get(&(p, [5; 20])), Some(&1));
    }

    /// The committees a peer may open a slot.
    #[test]
    fn a_peer_sends_pieces_for_64_committees_a_slot() {
        let (s, p) = (schedule(), PeerId::random());
        let mut w = Window::default();
        for c in 0..VOTE_COMMITTEES_PER_PEER as u16 {
            assert!(w.admit(p, &info(c as u8 + 1, c), &s), "committee {c}");
        }
        assert!(!w.admit(p, &info(200, 999), &s));
        assert!(w.admit(p, &info(2, 0), &s), "a committee it has");
    }

    /// The forward bound: 32 pieces for one vote message and committee a
    /// slot; the running sum takes one place, however many sums replace it;
    /// past the bound a piece as it is goes nowhere, but a sum still does
    /// once it holds its place.
    #[test]
    fn the_forward_bound_keeps_32_pieces_and_one_sum() {
        let mut w = Window::default();
        let (a, b) = (info(1, 0), info(1, 1));
        assert!(w.forward(&a, true, 32), "the first sum");
        for _ in 0..100 {
            assert!(w.forward(&a, true, 32), "a later sum replaces it");
        }
        for i in 0..31 {
            assert!(w.forward(&a, false, 32), "piece {i}");
        }
        assert!(!w.forward(&a, false, 32), "a 33rd place");
        assert!(w.forward(&a, true, 32), "the sum keeps its place");
        assert!(w.forward(&b, false, 32), "another committee");
        for _ in 0..31 {
            assert!(w.forward(&b, false, 32));
        }
        assert!(!w.forward(&b, true, 32), "no place left for a sum");
        w.roll(1);
        assert!(w.forward(&b, false, 32), "the next slot");
    }
}
