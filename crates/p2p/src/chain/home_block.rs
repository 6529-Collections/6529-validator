//! The padded block message (W10; the owner, 13 Nov 2026: optional, off by
//! default): a home over Tor that hides which blocks are its own sends one
//! message of the same size every slot, its block in its turn and a dummy
//! in every other slot, on a stream of its own beside the chain's gossip.
//! Someone watching the home's line (its internet provider, its network,
//! its Tor guard) then sees the same bytes at the same moment in every
//! slot, whichever slots are its turns. Votes are padded the same way
//! (`chain/votes.rs`, D164(a)).
//!
//! **Wire** (`/6529/validator/1/<c>/chain-home-block`). As the vote
//! protocol's: a sender opens one stream on a connection with its first
//! frame and keeps it; no request, no answer. Each frame is a 2-byte
//! big-endian length, then that many bytes of payload, at most
//! [`MAX_HOME_BLOCK_PAYLOAD`]. The payload is a 2-byte big-endian block
//! length, the block (a Block v1), then zeros: a sender pads every payload
//! to 2 + `blockMaxHomeBytes` (0x0202, 16,384 at rule version 1), so its
//! frames are all 16,388 bytes. A dummy is a block length of 0 and zeros.
//! The vote protocol's frames are capped at 1,022 bytes, so blocks don't go
//! there. A frame of any other shape, a nonzero byte after the block, or a
//! frame over the cap, costs the sender as a rejected chain message does.
//!
//! **When a home sends** ([`super::ChainConfig::pad_own_blocks`]: a home's
//! session host over Tor with `[tor] hide_block_turns` on, node-net). Every
//! slot, at `blockSendMs` (0x0103, 500 ms at rule version 1) and the grace
//! into it ([`super::VoteSchedule::block_message_of`]:
//! [`HOME_BLOCK_GRACE_MS`], at most half the time to the vote deadline), by
//! the slot clock, it sends one frame to each of [`HOME_BLOCK_COPIES`] peers
//! whose identify info lists the protocol, racks first, each side connected
//! longest first, so the same two while they stay: the node's own block if
//! the engine handed one over in that slot, a dummy otherwise. The proposer
//! hands its block over by `blockSendMs` or signs none, and the grace covers
//! the hand-over (its signer's record written, the bridge, the host's
//! queue), the same in every slot. The block goes no other way: the host
//! doesn't gossip it, its two peers do. With the padded votes a home then
//! sends one block-sized message at 1.5 s and its padded vote frames at 17 s
//! in every slot, whichever are its turns and its committees'.
//! [`crate::HostHandle::publish_chain`] answers once the block went in a
//! frame, or failed to go, so node-net's bridge knows of an own block no
//! peer got.
//!
//! The host keeps no verdict for its own block: its two peers send it back,
//! with an IDONTWANT, as a mesh peer does on any block's first copy, and the
//! home judges it and reacts as it does to any slot's block. It forwards no
//! block to its two peers in any slot, so they get its frames alone, and it
//! sends no IDONTWANT at all (`chain/gossip.rs`): one sent on a block's
//! first copy would be timed off its own message in its turn. So it takes in
//! more copies of each block: up to about 100 MB a day more at full 16 KB
//! blocks from a mesh of three (in Tor cells, as the upload figure is), a
//! few MB at today's sizes.
//!
//! Cases that show a turn, each counted once the block went
//! (`ChainConfig::turns_shown`) and logged:
//! - a block handed over after its slot's message went (past the grace)
//!   goes at once, in a frame of its own to the same peers, so the block
//!   isn't lost ([`HomeBlockStats::late`]);
//! - a block the host can't pad (larger than the padded size, or before the
//!   engine set the schedule), or one handed over while no peer speaks the
//!   protocol, is gossiped as any node's own block is.
//!
//! A schedule whose `blockMaxHomeBytes` is past the release's block cap
//! can't be padded to: the host then sends no message at all, not even a
//! dummy, and gossips its blocks as they are.
//!
//! What it doesn't hide: when the home takes a block in. In its turn its own
//! block comes back a round trip after its message, and a block a data
//! center makes comes in earlier in its slot. What it forwards to its other
//! peers, and announces, follows when a block came in, as what it downloads
//! does. And the home is one of the few that turn the option on.
//!
//! **Sends.** Each frame goes at once, past every send waiting for the
//! chain's send budget, and its bytes are owed afterwards by the budget as
//! a whole, as a vote frame's overdraft is (`chain/budget.rs`): when it goes
//! never depends on what else the host sent, and the host's other chain
//! sends wait for the bytes. At the session host's 6,250 B/s the two frames
//! are owed for about 5.2 s of each slot, at 20,000 B/s for about 1.6 s. On
//! the line they are about 35 KB at once: under 0.3 s of a 1 Mbit/s uplink,
//! a message or two ahead of a daily vote.
//!
//! **On the wire through Tor** ([`home_block_wire_bytes`]): yamux cuts a
//! write at 16 KiB and sends each piece as a frame with a flush after it,
//! so a frame of 16,388 bytes goes as 16,384 and 4: 16,414 bytes below
//! noise in 33 cells and 34 in one more, 34 cells of 514 bytes, 17,476
//! bytes a copy. A day of 2,880 slots, two copies: 100,661,760 bytes, about
//! 100 MB.
//!
//! **A peer that receives a frame** (`host/chain_home_block.rs`) drops a
//! dummy at no cost. It lets a block in as a gossip copy from the sender
//! is let in (the chain-block topic's limits) and hands it to its chain
//! gossipsub as a message received from the sender: from there it goes to
//! the engine and on to the peer's mesh as any block, and the sender gets
//! what a mesh peer gets for a block it lacks (an IDONTWANT, the forward),
//! with the scores a first copy brings. A peer gets
//! [`HOME_BLOCK_FRAMES_PER_SLOT`] frames a slot; past them a frame is
//! dropped without being looked into, and counts towards the sender's
//! ignore load, as a message over its rate does.
//!
//! The protocol never holds a connection open by itself.

use std::collections::{HashMap, VecDeque};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use futures::FutureExt;
use futures_timer::Delay;
use libp2p::core::transport::PortUse;
use libp2p::core::Endpoint;
use libp2p::swarm::{
    ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, NotifyHandler, THandler, THandlerInEvent,
    THandlerOutEvent, ToSwarm,
};
use libp2p::{Multiaddr, PeerId, StreamProtocol};

use super::votes::{unix_ms, HandlerIn, HandlerOut, Payload, VoteHandler, VoteSchedule};
use super::{ChainBudget, MAX_BLOCK_BYTES};

/// The bytes a frame adds to its payload: its 2-byte length.
pub const HOME_BLOCK_FRAME_PREFIX: usize = 2;
/// The largest payload a frame carries: a block length and a block at the
/// release's block cap. A schedule whose `blockMaxHomeBytes` is over the
/// cap can't be padded to: the host then sends its block as it is.
pub const MAX_HOME_BLOCK_PAYLOAD: usize = 2 + MAX_BLOCK_BYTES;
const _: () = assert!(HOME_BLOCK_FRAME_PREFIX + MAX_HOME_BLOCK_PAYLOAD <= u16::MAX as usize);
/// The peers a home sends each slot's message to: two independent paths
/// (each connection its own Tor circuit), as D164 sent each vote. Three
/// would cost half as much again (146.5 MB a day at rule version 1).
pub const HOME_BLOCK_COPIES: usize = 2;
/// How long after `blockSendMs` a slot's message goes, at most: room for
/// the proposer's hand-over, which comes by `blockSendMs` on the engine's
/// clock, to reach the host: its signer writing its record, the bridge and
/// the host's command queue, on a slow home computer too. The same in every
/// slot, so it shows nothing; a second of a block's 16.5 s to its vote
/// deadline. A schedule with less room (a devnet's faster slots) takes half
/// the time from `blockSendMs` to the vote deadline.
pub const HOME_BLOCK_GRACE_MS: u64 = 1_000;
/// Frames a peer may send a slot, by the slot clock: one, one more for a
/// block that missed its slot's message, and one for two clocks a little
/// apart at a slot's edge. Past them a frame is dropped without being looked
/// into, and counted against the peer. The count is the peer's while it is
/// connected.
pub const HOME_BLOCK_FRAMES_PER_SLOT: u32 = 3;
/// A yamux stream's largest frame body, yamux's split send size (16 KiB,
/// `yamux::Config`'s default): a longer write goes as more frames, each
/// flushed on its own.
const YAMUX_SPLIT: usize = 16 * 1024;
/// What yamux adds to each frame: its 12-byte header.
const YAMUX_HEADER: usize = 12;
/// What noise adds to each flush of a frame: its 2-byte length and 16-byte
/// tag.
const NOISE_FRAMING: usize = 2 + 16;

/// The padded block message's protocol for the chain tagged `tag`.
pub fn home_block_protocol(tag: &super::ChainTag) -> StreamProtocol {
    StreamProtocol::try_from_owned(format!("/6529/validator/1/{tag}/chain-home-block")).expect("a protocol name")
}

/// The bytes one copy of a padded block message takes on a Tor stream's
/// wire, a block padded to `padded_block_bytes` (`blockMaxHomeBytes`): its
/// frame cut into yamux frames of at most 16 KiB, each flushed in a noise
/// frame of its own, each flush sent as whole cells of
/// [`crate::transport::CELL_DATA`] data bytes, each cell
/// [`crate::transport::CELL`] bytes on the wire (Arti's, as
/// `transport::MemoryUplink::arti` models it). 17,476 bytes, 34 cells, at
/// rule version 1. A stream's first frame also opens it, once a
/// connection.
pub fn home_block_wire_bytes(padded_block_bytes: usize) -> usize {
    let mut rest = HOME_BLOCK_FRAME_PREFIX + 2 + padded_block_bytes;
    let mut cells = 0;
    while rest > 0 {
        let piece = rest.min(YAMUX_SPLIT);
        cells += (piece + YAMUX_HEADER + NOISE_FRAMING).div_ceil(crate::transport::CELL_DATA);
        rest -= piece;
    }
    cells * crate::transport::CELL
}

/// Whether a schedule's padded size can be sent: 1 byte up to the
/// release's block cap, so every frame is within every peer's cap.
pub(crate) fn pads_to(padded_block_bytes: usize) -> bool {
    (1..=MAX_BLOCK_BYTES).contains(&padded_block_bytes)
}

/// Whether a block of `block` bytes can go padded to `padded_block_bytes`.
pub(crate) fn can_pad(block: usize, padded_block_bytes: usize) -> bool {
    pads_to(padded_block_bytes) && (1..=padded_block_bytes).contains(&block)
}

/// The payload of `block`, padded with zeros to a block of
/// `padded_block_bytes` ([`can_pad`] holds).
pub(crate) fn block_payload(block: &[u8], padded_block_bytes: usize) -> Vec<u8> {
    let len = u16::try_from(block.len()).expect("a block within the cap");
    let mut out = Vec::with_capacity(2 + padded_block_bytes);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(block);
    out.resize(2 + padded_block_bytes.max(block.len()), 0);
    out
}

/// A dummy of the same size: a block length of 0, then zeros.
pub(crate) fn dummy_payload(padded_block_bytes: usize) -> Vec<u8> {
    vec![0u8; 2 + padded_block_bytes]
}

/// What a payload holds: a dummy (`None`) or a block. Its block length,
/// the block and zeros after it, as a vote payload is read.
pub(crate) fn read_payload(payload: &[u8]) -> Result<Option<&[u8]>, &'static str> {
    Ok(match super::votes::read_payload(payload)? {
        Payload::Dummy => None,
        Payload::Piece(block) => Some(block),
    })
}

/// What the padded block message did with one peer's frames, and sent it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HomeBlockStats {
    /// Frames from the peer.
    pub received: u64,
    /// Of them, dummies, dropped at no cost.
    pub dummies: u64,
    /// Blocks from it handed to the chain's gossip as its messages, for
    /// the engine's verdict (counted with the chain's other messages,
    /// `HostHandle::chain_stats`).
    pub blocks: u64,
    /// Copies of a block the host held already (judged, with the engine,
    /// or in the chain gossip's cache): dropped.
    pub duplicates: u64,
    /// Frames past [`HOME_BLOCK_FRAMES_PER_SLOT`], and blocks past the
    /// chain-block topic's limits: dropped, each counted towards the peer's
    /// chain ignore load.
    pub limited: u64,
    /// Frames dropped for want of a schedule or room, or by a host that
    /// takes no chain gossip.
    pub dropped: u64,
    /// Its frames that are neither a block nor a dummy, its blocks over the
    /// cap, and copies of blocks the engine rejected: each cost it on the
    /// chain's score. The engine's verdicts on its blocks count with its
    /// other chain messages.
    pub rejected: u64,
    /// Frames sent to the peer.
    pub sent: u64,
    /// Their bytes, each frame's length included.
    pub sent_bytes: u64,
    /// Of them, own blocks that came after their slot's message and went in
    /// a frame of their own: each showed a turn.
    pub late: u64,
    /// Frames for the peer that were not sent: its connection doesn't speak
    /// the protocol, or the stream failed.
    pub unsent: u64,
}

/// What the protocol reports to the host.
#[derive(Debug)]
pub(crate) enum HomeBlockEvent {
    /// A frame's payload from `peer`, within its frames a slot.
    Frame { peer: PeerId, payload: Vec<u8> },
    /// A frame from `peer` past [`HOME_BLOCK_FRAMES_PER_SLOT`] this slot.
    Limited { peer: PeerId },
    /// `peer` sent a frame over the cap: its stream was closed.
    Fault { peer: PeerId },
    /// A slot's message is due: the node's own block for it, if the engine
    /// handed one over. `late`: the slot's message went already, and this
    /// is a block handed over after it.
    Due { slot: u64, block: Option<Vec<u8>>, late: bool },
    /// An own block that will go nowhere: held for a slot whose message
    /// never went (the host stalled through it), or put aside by a later
    /// one in its slot.
    Dropped { block: Vec<u8> },
    /// An own block held when a schedule came whose padded size the host
    /// can't send: it goes as it is.
    AsIs { block: Vec<u8> },
    /// A frame went to `peer`: its bytes, its length included.
    Sent { peer: PeerId, bytes: usize },
    /// Frames for `peer` that were not sent.
    Unsent { peer: PeerId, frames: u64 },
}

#[derive(Debug)]
struct Link {
    /// Its connections, oldest first, and whether each was found not to
    /// speak the protocol.
    connections: Vec<(ConnectionId, bool)>,
    since: Instant,
    /// The slot `frames` counts in, and the frames from the peer in it.
    frames: (u64, u32),
    /// Its identify info lists the protocol: an own message goes only to
    /// such a peer, so none goes to one of an older release.
    listed: bool,
}

impl Link {
    fn speaks(&self) -> Option<ConnectionId> {
        self.connections.iter().find(|(_, no)| !no).map(|(c, _)| *c)
    }
}

/// The padded block message's behaviour: each connection's stream, the
/// node's own block held for its slot's message, and the message's time.
pub(crate) struct ChainHomeBlock {
    protocol: StreamProtocol,
    budget: ChainBudget,
    /// A home that hides its turns: it sends a message every slot.
    padded: bool,
    schedule: Option<VoteSchedule>,
    links: HashMap<PeerId, Link>,
    /// The node's own block, and the slot it was handed over in.
    held: Option<(u64, Vec<u8>)>,
    /// The last slot whose message was handled.
    sent_slot: Option<u64>,
    events: VecDeque<ToSwarm<HomeBlockEvent, HandlerIn>>,
    timer: Delay,
    waker: Option<Waker>,
}

impl ChainHomeBlock {
    pub(crate) fn new(protocol: StreamProtocol, budget: ChainBudget, padded: bool) -> Self {
        Self {
            protocol,
            budget,
            padded,
            schedule: None,
            links: HashMap::new(),
            held: None,
            sent_slot: None,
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

    /// Take `schedule` from now on. A message time already past in the
    /// current slot is not sent late: the first message is the next slot's.
    /// A padded size the host can't send stops the messages, dummies too.
    pub(crate) fn set_schedule(&mut self, schedule: VoteSchedule) {
        if self.padded && !pads_to(schedule.padded_block_bytes) {
            tracing::warn!(
                bytes = schedule.padded_block_bytes,
                "blockMaxHomeBytes is past this release's block cap: no padded block message goes, and own \
                 blocks go as they are"
            );
            if let Some((_, block)) = self.held.take() {
                self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::AsIs { block }));
            }
        }
        let now = unix_ms();
        let slot = schedule.slot_at(now);
        let done = if now >= schedule.block_message_of(slot) { Some(slot) } else { slot.checked_sub(1) };
        if self.schedule.is_none() || self.sent_slot.is_none() {
            self.sent_slot = done;
        }
        self.schedule = Some(schedule);
        self.wake();
    }

    /// Hold the node's own block for this slot's message, by the slot
    /// clock; past the message's time it is due at once, as a late block.
    /// A second block in a slot takes the first's place (a proposer signs
    /// one a slot). Without a schedule nothing is held: the host sends the
    /// block as it is.
    pub(crate) fn hold(&mut self, block: Vec<u8>) {
        let Some(s) = self.schedule else { return };
        let slot = s.slot_at(unix_ms());
        if self.sent_slot.is_some_and(|d| d >= slot) {
            self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Due { slot, block: Some(block), late: true }));
        } else if let Some((_, old)) = self.held.replace((slot, block)) {
            self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Dropped { block: old }));
        }
        self.wake();
    }

    /// The peers whose identify info lists the protocol and whose
    /// connection speaks it, by what is known, connected longest first.
    pub(crate) fn peers_by_age(&self) -> Vec<PeerId> {
        let mut peers: Vec<(Instant, PeerId)> =
            self.links.iter().filter(|(_, l)| l.listed && l.speaks().is_some()).map(|(p, l)| (l.since, *p)).collect();
        peers.sort();
        peers.into_iter().map(|(_, p)| p).collect()
    }

    /// `peer`'s identify info lists the protocol (`listed`), or doesn't.
    pub(crate) fn set_listed(&mut self, peer: &PeerId, listed: bool) {
        if let Some(link) = self.links.get_mut(peer) {
            link.listed = listed;
        }
    }

    /// Send `payload` to `peer` now, past the budget, its bytes owed
    /// afterwards (the module documentation); whether a connection took it.
    pub(crate) fn send(&mut self, peer: PeerId, payload: Vec<u8>) -> bool {
        let Some(conn) = self.links.get(&peer).and_then(Link::speaks) else {
            self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Unsent { peer, frames: 1 }));
            self.wake();
            return false;
        };
        let bytes = HOME_BLOCK_FRAME_PREFIX + payload.len();
        self.budget.take_home_block(&peer, bytes, Instant::now());
        self.events.push_back(ToSwarm::NotifyHandler {
            peer_id: peer,
            handler: NotifyHandler::One(conn),
            event: HandlerIn::Send(payload.into()),
        });
        self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Sent { peer, bytes }));
        self.wake();
        true
    }

    /// The schedule, if the host sends messages under it: it pads its own
    /// blocks, and to a size it can send.
    fn sending(&self) -> Option<VoteSchedule> {
        self.schedule.filter(|s| self.padded && pads_to(s.padded_block_bytes))
    }

    /// Whether the host sends a message every slot ([`Self::sending`]).
    pub(crate) fn sends(&self) -> bool {
        self.sending().is_some()
    }

    /// The current slot's message, if its time came and it is not handled:
    /// due with the block held for the slot, if any. A block held for an
    /// earlier slot whose message never went (the host stalled through it)
    /// is past its slot's vote deadline: it goes nowhere.
    fn due(&mut self) {
        let Some(s) = self.sending() else { return };
        let now = unix_ms();
        let slot = s.slot_at(now);
        if now < s.block_message_of(slot) || self.sent_slot.is_some_and(|d| d >= slot) {
            return;
        }
        self.sent_slot = Some(slot);
        let block = match self.held.take() {
            Some((x, b)) if x == slot => Some(b),
            Some((x, b)) => {
                tracing::warn!(slot = x, "an own block whose slot's padded message never went is dropped");
                self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Dropped { block: b }));
                None
            }
            None => None,
        };
        self.events.push_back(ToSwarm::GenerateEvent(HomeBlockEvent::Due { slot, block, late: false }));
    }

    /// When the next slot's message goes, on the monotonic clock.
    fn next_due(&self, now: Instant) -> Option<Instant> {
        let s = self.sending()?;
        let ms = unix_ms();
        let slot = s.slot_at(ms);
        let at = if self.sent_slot.is_some_and(|d| d >= slot) || ms >= s.block_message_of(slot) {
            s.block_message_of(slot + 1)
        } else {
            s.block_message_of(slot)
        };
        Some(now + Duration::from_millis(at.saturating_sub(ms)))
    }

    /// A frame came from `peer`: within its frames this slot, or not.
    fn admit_frame(&mut self, peer: PeerId) -> bool {
        let Some(s) = self.schedule else { return true };
        let slot = s.slot_at(unix_ms());
        let Some(link) = self.links.get_mut(&peer) else { return true };
        if link.frames.0 != slot {
            link.frames = (slot, 0);
        }
        link.frames.1 = link.frames.1.saturating_add(1);
        link.frames.1 <= HOME_BLOCK_FRAMES_PER_SLOT
    }
}

impl NetworkBehaviour for ChainHomeBlock {
    type ConnectionHandler = VoteHandler;
    type ToSwarm = HomeBlockEvent;

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(VoteHandler::new(self.protocol.clone(), MAX_HOME_BLOCK_PAYLOAD))
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        _: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        Ok(VoteHandler::new(self.protocol.clone(), MAX_HOME_BLOCK_PAYLOAD))
    }

    fn on_swarm_event(&mut self, event: FromSwarm) {
        match event {
            FromSwarm::ConnectionEstablished(e) => {
                let now = Instant::now();
                let link = self.links.entry(e.peer_id).or_insert_with(|| Link {
                    connections: Vec::new(),
                    since: now,
                    frames: (0, 0),
                    listed: false,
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
                    self.links.remove(&e.peer_id);
                }
            }
            _ => {}
        }
    }

    fn on_connection_handler_event(&mut self, peer: PeerId, conn: ConnectionId, event: THandlerOutEvent<Self>) {
        let e = match event {
            HandlerOut::Frame(payload) => {
                if self.admit_frame(peer) {
                    Some(HomeBlockEvent::Frame { peer, payload })
                } else {
                    Some(HomeBlockEvent::Limited { peer })
                }
            }
            HandlerOut::Fault => Some(HomeBlockEvent::Fault { peer }),
            HandlerOut::Unsupported(frames) => {
                if let Some(link) = self.links.get_mut(&peer) {
                    for c in link.connections.iter_mut().filter(|(c, _)| *c == conn) {
                        c.1 = true;
                    }
                }
                (frames > 0).then_some(HomeBlockEvent::Unsent { peer, frames })
            }
            HandlerOut::Lost(frames) => Some(HomeBlockEvent::Unsent { peer, frames }),
        };
        if let Some(e) = e {
            self.events.push_back(ToSwarm::GenerateEvent(e));
        }
        self.wake();
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        self.waker = Some(cx.waker().clone());
        if let Some(e) = self.events.pop_front() {
            return Poll::Ready(e);
        }
        let now = Instant::now();
        self.due();
        if let Some(e) = self.events.pop_front() {
            return Poll::Ready(e);
        }
        if let Some(at) = self.next_due(now) {
            self.timer.reset(at.saturating_duration_since(now).max(Duration::from_millis(1)));
            if self.timer.poll_unpin(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The payload: a block length, the block, zeros to the padded size; a
    /// dummy is all zeros and the same size; anything after the block but
    /// zeros is no payload.
    #[test]
    fn payloads_pad_to_one_size_and_a_dummy_is_empty() {
        let block = vec![0xAB; 1_556];
        let p = block_payload(&block, 16_384);
        assert_eq!(p.len(), 2 + 16_384);
        assert_eq!(read_payload(&p), Ok(Some(&block[..])));
        let d = dummy_payload(16_384);
        assert_eq!(d.len(), p.len(), "a dummy and a block, one size");
        assert_eq!(read_payload(&d), Ok(None));
        let full = vec![0xCD; 16_384];
        let f = block_payload(&full, 16_384);
        assert_eq!((f.len(), read_payload(&f)), (2 + 16_384, Ok(Some(&full[..]))));
        let mut bad = p.clone();
        *bad.last_mut().unwrap() = 1;
        assert!(read_payload(&bad).is_err(), "a nonzero byte after the block");
        let mut bad = d;
        bad[9_000] = 7;
        assert!(read_payload(&bad).is_err(), "a dummy with a byte in it");
        assert!(read_payload(&[0x40, 0x01, 0]).is_err(), "a block longer than its payload");
        assert!(read_payload(&[0]).is_err());
        assert!(MAX_HOME_BLOCK_PAYLOAD >= f.len());
    }

    /// What can go padded: a block of 1 byte up to the padded size, a size
    /// up to the release's block cap.
    #[test]
    fn a_block_goes_padded_within_the_size_and_the_cap() {
        assert!(can_pad(1, 16_384) && can_pad(16_384, 16_384) && can_pad(100, 200));
        assert!(!can_pad(0, 16_384), "no block");
        assert!(!can_pad(16_385, 16_384), "over the padded size");
        assert!(!can_pad(100, 0) && !can_pad(100, MAX_BLOCK_BYTES + 1), "a size the frame can't carry");
        assert!(pads_to(MAX_BLOCK_BYTES) && !pads_to(MAX_BLOCK_BYTES + 1) && !pads_to(0));
    }

    fn schedule(padded_block_bytes: usize) -> VoteSchedule {
        VoteSchedule {
            genesis_ms: unix_ms() + 60_000,
            slot_ms: 30_000,
            deadline_ms: 17_000,
            padded_bytes: 466,
            msgs_per_vote_message: 24,
            messages_per_committee: 4,
            forward_bound: 32,
            committees: 1,
            block_send_ms: 500,
            padded_block_bytes,
        }
    }

    /// A host that pads its own blocks sends a message every slot under a
    /// schedule it can pad to, and none at all, dummies neither, under one
    /// whose padded size is past the release's cap: every peer would take
    /// its frames for a fault. A host that doesn't pad sends none.
    #[test]
    fn no_message_goes_under_a_padded_size_past_the_cap() {
        let tag = super::super::ChainTag([1; 8]);
        let new = |padded| ChainHomeBlock::new(home_block_protocol(&tag), ChainBudget::new(1 << 20), padded);
        let now = Instant::now();
        let mut b = new(true);
        b.set_schedule(schedule(16_384));
        assert!(b.next_due(now).is_some());
        b.set_schedule(schedule(MAX_BLOCK_BYTES + 1));
        assert!(b.next_due(now).is_none(), "past the cap");
        let mut quiet = new(false);
        quiet.set_schedule(schedule(16_384));
        assert!(quiet.next_due(now).is_none(), "a host that doesn't pad");
    }

    /// A second own block held for a slot puts the first aside, and the
    /// host hears of it: it went nowhere.
    #[test]
    fn a_block_put_aside_is_reported() {
        let tag = super::super::ChainTag([1; 8]);
        let mut b = ChainHomeBlock::new(home_block_protocol(&tag), ChainBudget::new(1 << 20), true);
        b.set_schedule(schedule(16_384));
        b.hold(vec![1; 10]);
        b.hold(vec![2; 10]);
        let dropped: Vec<_> = b
            .events
            .iter()
            .filter_map(|e| match e {
                ToSwarm::GenerateEvent(HomeBlockEvent::Dropped { block }) => Some(block.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(dropped, vec![vec![1; 10]]);
        assert_eq!(b.held.as_ref().map(|(_, x)| x.clone()), Some(vec![2; 10]));
    }

    /// The figure behind "about 100 MB a day" (SCOPE.md section 7): rule
    /// version 1's 16,384 bytes go as a 16,388-byte frame, which yamux cuts
    /// at 16 KiB into 16,384 and 4 bytes, each with its 12-byte header and
    /// a noise frame of its own: 16,414 bytes in 33 cells and 34 in one, 34
    /// cells of 514 bytes. Two copies a slot, 2,880 slots a day. The scope
    /// counted one noise frame, 33 cells (97.7 MB): yamux's split costs a
    /// cell more. The wire test below measures the sends.
    #[test]
    fn a_full_padded_message_is_34_cells_and_about_100_mb_a_day() {
        assert_eq!(home_block_wire_bytes(16_384), 34 * 514);
        assert_eq!(2 * 2_880 * home_block_wire_bytes(16_384), 100_661_760);
        // Below yamux's split, one frame: 16,380 bytes of block make a
        // 16,384-byte frame, 16,414 bytes below noise, 33 cells.
        assert_eq!(home_block_wire_bytes(16_380), 33 * 514);
        // A small size, one cell: 2 + 2 + 400 + 12 + 18 = 434 bytes.
        assert_eq!(home_block_wire_bytes(400), 514);
        assert_eq!(
            home_block_protocol(&super::super::ChainTag([0xAB; 8])).as_ref(),
            "/6529/validator/1/abababababababab/chain-home-block"
        );
    }
}

/// What a padded block frame puts into the stream below noise, measured:
/// on a Tor host that is Arti's stream, which sends every flush as whole
/// cells of 498 data bytes. As `votes.rs`'s wire test, for this protocol.
#[cfg(test)]
mod wire {
    use std::io;
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    use futures::{AsyncRead, AsyncWrite, StreamExt};
    use libp2p::core::transport::MemoryTransport;
    use libp2p::core::upgrade::Version;
    use libp2p::swarm::{self, SwarmEvent};
    use libp2p::{noise, yamux, Swarm, Transport};

    use super::*;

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

    /// A swarm with the padded block message only, on the memory transport
    /// with the host's stack (noise, then yamux), its socket's writes noted.
    fn swarm() -> (Swarm<ChainHomeBlock>, Log) {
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
        let b = ChainHomeBlock::new(home_block_protocol(&tag), ChainBudget::new(1 << 30), false);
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

    /// A padded block frame of rule version 1's size, a dummy or a block,
    /// puts the same sends into the stream below noise, each flushed: the
    /// 16,384 bytes yamux takes first with its header and noise's framing,
    /// 16,414, then the last 4 with theirs, 34. In Arti's cells that is 33
    /// and 1, 34 cells, as [`home_block_wire_bytes`] counts. The first
    /// frame on a connection opens the stream as well, in sends of their
    /// own before it.
    #[tokio::test]
    async fn a_padded_block_frame_is_34_cells_through_tor_whatever_it_holds() {
        let (mut a, a_log) = swarm();
        let (mut b, _) = swarm();
        let addr: Multiaddr = "/memory/6530".parse().unwrap();
        b.listen_on(addr.clone()).unwrap();
        let b_id = *b.local_peer_id();
        a.dial(addr.with_p2p(b_id).unwrap()).unwrap();
        let mut connected = false;
        while !connected {
            tokio::select! {
                e = a.select_next_some() => connected = matches!(e, SwarmEvent::ConnectionEstablished { .. }),
                _ = b.select_next_some() => {}
            }
        }
        let small = vec![0xAB; 1_556];
        let full = vec![0xCD; 16_384];
        let mut per_send = Vec::new();
        for (i, payload) in [
            dummy_payload(16_384),
            dummy_payload(16_384),
            block_payload(&small, 16_384),
            block_payload(&full, 16_384),
            dummy_payload(16_384),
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
            a.behaviour_mut().send(b_id, payload.clone());
            loop {
                tokio::select! {
                    _ = a.select_next_some() => {}
                    e = b.select_next_some() => {
                        if let SwarmEvent::Behaviour(HomeBlockEvent::Frame { payload: got, .. }) = e {
                            assert_eq!(got, payload, "frame {i}");
                            break;
                        }
                    }
                }
            }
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
        let cells = |n: &usize| n.div_ceil(crate::transport::CELL_DATA);
        println!("bytes per send below noise, each frame: {per_send:?}");
        // The first opens the stream (yamux and the protocol's name) first.
        assert!(per_send[0].ends_with(&[16_414, 34]), "{:?}", per_send[0]);
        for (i, f) in per_send[1..].iter().enumerate() {
            assert_eq!(f, &vec![16_414, 34], "frame {}: a dummy, a small block and a full one alike", i + 1);
        }
        let wire: usize = per_send[1].iter().map(cells).sum::<usize>() * crate::transport::CELL;
        assert_eq!(wire, home_block_wire_bytes(16_384), "the model's count is the measured one");
    }
}
