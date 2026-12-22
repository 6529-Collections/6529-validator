//! The host's side of the padded block message (`chain/home_block.rs`,
//! W10): the node's own block held for its slot's message and sent to two
//! peers, and what a peer does with a frame that comes.
//!
//! **A frame that comes**, in this order:
//! 1. Before the engine set the schedule, and on a host that takes no chain
//!    gossip (publish-only), it is dropped, uncounted against the peer.
//! 2. Past [`crate::chain::HOME_BLOCK_FRAMES_PER_SLOT`] from a peer in a
//!    slot it is dropped without being looked into, and counts towards the
//!    peer's chain ignore load, as a gossip message over its rate does.
//! 3. A dummy is dropped, at no cost. A payload that isn't a block length,
//!    a block and zeros, or a block over the chain-block cap, costs the
//!    sender as a rejected chain message does.
//! 4. A copy of a block the host has judged, or is judging, is dropped; a
//!    copy of one the engine rejected costs the sender again.
//! 5. Otherwise the chain's gate lets it in as it lets in a gossip copy
//!    from the sender, within the chain-block topic's limits, and hands it
//!    to the chain's gossipsub as a message received from the sender
//!    (`ChainGossip::receive_padded`). From there it is a gossip message
//!    like any: it goes to the engine, the verdict is gossipsub's to act on,
//!    and an accepted block goes on to the peer's racks and mesh, and back
//!    to the sender as a mesh peer's copy would reach it. A gossip copy that
//!    comes meanwhile is a duplicate to gossipsub; a padded copy of a block
//!    the host ignored is judged afresh, as a later gossip copy is.
//!
//! **Own blocks.** On a host that pads its own
//! ([`crate::ChainConfig::pad_own_blocks`]), [`crate::HostHandle::publish_chain`]
//! on chain-block holds the block for its slot's message and answers once
//! it went in a frame to a peer, or failed to go: no peer took it, or the
//! slot's message went without it (a later block in its slot, or a host
//! stalled through the slot). The host keeps no verdict for it, so a
//! peer's copy of it is judged as anyone's block is. The host forwards no
//! block to the peers of its messages, in any slot. The same block handed
//! over again is a duplicate, until it went nowhere. A block that can't be
//! padded (before the engine set the schedule, larger than
//! `blockMaxHomeBytes`, or a padded size past the release's cap) is
//! gossiped as any own block, and so is one whose slot's message no peer
//! took.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::Ordering;
use std::time::Instant;

use libp2p::gossipsub::{MessageId, PublishError};
use libp2p::PeerId;

use super::{Final, Host, HostError, Reply, MAX_STATS_ENTRIES};
use crate::chain::{
    self, home_block, ChainHomeBlock, ChainRole, ChainTopic, HomeBlockEvent, HomeBlockStats, Padded, HOME_BLOCK_COPIES,
};
use crate::gate::key_of;
use crate::validation::Validation;

/// Own blocks remembered as handed over, so the same block again is a
/// duplicate: a few slots' worth.
const HANDED_OVER: usize = 8;

/// What the host keeps of the padded block message: each peer's counts,
/// and its own blocks.
#[derive(Default)]
pub(super) struct HomeBlockHost {
    stats: HashMap<PeerId, HomeBlockStats>,
    /// Who waits to hear whether each held own block went, by its ID.
    waiting: Vec<(MessageId, Reply<MessageId>)>,
    /// The last own blocks handed over, oldest first.
    handed: VecDeque<MessageId>,
}

impl HomeBlockHost {
    fn stats(&mut self, peer: PeerId) -> &mut HomeBlockStats {
        self.stats.entry(peer).or_default()
    }

    /// `peer`'s counts, if any.
    pub(super) fn stats_of(&self, peer: &PeerId) -> Option<HomeBlockStats> {
        self.stats.get(peer).copied()
    }

    /// Drop the counts of peers not in `keep` once there are too many.
    pub(super) fn prune(&mut self, keep: &[PeerId]) {
        if self.stats.len() > MAX_STATS_ENTRIES {
            self.stats.retain(|p, _| keep.contains(p));
        }
    }

    /// Whether the own block `id` was handed over lately.
    pub(super) fn handed_over(&self, id: &MessageId) -> bool {
        self.handed.contains(id)
    }

    /// The own block `id` is held: `reply` hears whether it went.
    pub(super) fn answer_later(&mut self, id: MessageId, reply: Reply<MessageId>) {
        self.waiting.retain(|(_, r)| !r.is_closed());
        self.waiting.push((id, reply));
    }

    /// The own block `id` went in a frame to a peer, or as it is (`Ok`), or
    /// went nowhere: its caller hears. One that went nowhere may be handed
    /// over again.
    fn answer(&mut self, id: &MessageId, r: Result<(), HostError>) {
        if r.is_err() {
            self.handed.retain(|h| h != id);
        }
        if let Some(at) = self.waiting.iter().position(|(w, _)| w == id) {
            let (id, reply) = self.waiting.swap_remove(at);
            let _ = reply.send(r.map(|()| id));
        }
    }
}

/// What an own block that went nowhere is answered with.
fn went_nowhere() -> HostError {
    HostError::Publish(PublishError::NoPeersSubscribedToTopic)
}

impl Host {
    fn home_blocks(&mut self) -> Option<&mut HomeBlockHost> {
        self.chain.as_mut().map(|c| &mut c.home_block)
    }

    fn home_block_behaviour(&mut self) -> Option<&mut ChainHomeBlock> {
        self.swarm.behaviour_mut().chain_home_block.as_mut()
    }

    /// Hold the node's own block `data`, of ID `id`, for its slot's padded
    /// message, if this host pads its own and the block can go padded;
    /// `false` when it must go as it is.
    pub(super) fn hold_own_block(&mut self, id: &MessageId, data: &[u8]) -> bool {
        let Some(c) = &mut self.chain else { return false };
        if !c.cfg.pad_own_blocks {
            return false;
        }
        let padded = c.votes.schedule().map(|s| s.padded_block_bytes);
        if !padded.is_some_and(|p| home_block::can_pad(data.len(), p)) {
            tracing::warn!(
                bytes = data.len(),
                padded = ?padded,
                "an own block can't go in the padded block message: it goes as it is, and shows"
            );
            return false;
        }
        let h = &mut c.home_block;
        if h.handed.len() >= HANDED_OVER {
            h.handed.pop_front();
        }
        h.handed.push_back(id.clone());
        match self.home_block_behaviour() {
            Some(b) => {
                b.hold(data.to_vec());
                true
            }
            None => false,
        }
    }

    /// The peers a slot's message goes to: those whose identify info lists
    /// the protocol, racks first, each side connected longest first; at
    /// most [`HOME_BLOCK_COPIES`].
    fn home_block_targets(&self) -> Vec<PeerId> {
        let Some(b) = self.swarm.behaviour().chain_home_block.as_ref() else { return Vec::new() };
        let g = self.swarm.behaviour().chain_gossip.as_ref();
        let mut peers = b.peers_by_age();
        // A stable sort: the racks, then the rest, each in age order.
        peers.sort_by_key(|p| !g.is_some_and(|gossip| gossip.is_rack(p)));
        peers.truncate(HOME_BLOCK_COPIES);
        peers
    }

    /// An event of the padded block message.
    pub(super) fn on_home_block_event(&mut self, e: HomeBlockEvent) {
        match e {
            HomeBlockEvent::Frame { peer, payload } => self.on_home_block_frame(peer, payload),
            HomeBlockEvent::Limited { peer } => {
                if let Some(h) = self.home_blocks() {
                    let s = h.stats(peer);
                    s.received += 1;
                    s.limited += 1;
                }
                self.home_block_limited(peer);
            }
            HomeBlockEvent::Fault { peer } => {
                if let Some(h) = self.home_blocks() {
                    h.stats(peer).received += 1;
                }
                self.home_block_reject(peer);
            }
            HomeBlockEvent::Due { slot, block, late } => self.on_home_block_due(slot, block, late),
            HomeBlockEvent::Dropped { block } => {
                let Some(c) = &mut self.chain else { return };
                let id = c.topics.message_id(ChainTopic::Block, &block);
                c.home_block.answer(&id, Err(went_nowhere()));
            }
            HomeBlockEvent::AsIs { block } => self.own_block_as_is(block),
            HomeBlockEvent::Sent { peer, bytes } => {
                if let Some(h) = self.home_blocks() {
                    let s = h.stats(peer);
                    s.sent += 1;
                    s.sent_bytes += bytes as u64;
                }
            }
            HomeBlockEvent::Unsent { peer, frames } => {
                if let Some(h) = self.home_blocks() {
                    h.stats(peer).unsent += frames;
                }
            }
        }
    }

    /// The node's own block `block`, held, goes as it is: gossiped as any
    /// own block, and its caller hears how that went. Once it went, its
    /// turn showed.
    fn own_block_as_is(&mut self, block: Vec<u8>) {
        let Some(c) = &self.chain else { return };
        let id = c.topics.message_id(ChainTopic::Block, &block);
        let r = self.chain_publish_now(ChainTopic::Block, block).map(|_| ());
        if r.is_ok() {
            self.own_block_shown();
        }
        if let Some(h) = self.home_blocks() {
            h.answer(&id, r);
        }
    }

    /// An own block went out as it is on a host that pads its own, or where
    /// the holder turned the setting on though it doesn't
    /// ([`crate::ChainConfig::count_turns`]): its turn showed
    /// ([`crate::ChainConfig::turns_shown`]). Counted once gossip took it,
    /// so a block that went nowhere isn't.
    pub(super) fn own_block_shown(&self) {
        if let Some(c) = self.chain.as_ref().filter(|c| c.cfg.pad_own_blocks || c.cfg.count_turns) {
            c.cfg.turns_shown.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// A slot's message is due: the node's own block for it, or a dummy, to
    /// each of its peers; a late block alone, at once. When no peer takes a
    /// frame, a block goes as it is.
    fn on_home_block_due(&mut self, slot: u64, block: Option<Vec<u8>>, late: bool) {
        let Some(c) = &self.chain else { return };
        let Some(padded) = c.votes.schedule().map(|s| s.padded_block_bytes) else { return };
        let id = block.as_ref().map(|b| c.topics.message_id(ChainTopic::Block, b));
        let targets = self.home_block_targets();
        // The two peers get the frames alone: no forward of any block, in any
        // slot, so its own turn's echo and another slot's block are alike.
        // Peers that are no longer its two get forwards again.
        if let Some(c) = &self.chain {
            let topic = c.topics.hash(ChainTopic::Block);
            self.chain_gossip().gossipsub_mut().set_quiet(topic, targets.clone());
        }
        if targets.is_empty() {
            if let Some(b) = block {
                tracing::warn!(slot, "no peer takes the padded block message: this slot's own block goes as it is");
                self.own_block_as_is(b);
            }
            return;
        }
        let payload = match &block {
            Some(b) => home_block::block_payload(b, padded),
            None => home_block::dummy_payload(padded),
        };
        if late {
            tracing::warn!(slot, "an own block came after its slot's padded message: it went in one of its own");
        }
        let mut went = Vec::new();
        if let Some(b) = self.home_block_behaviour() {
            for peer in targets {
                if b.send(peer, payload.clone()) {
                    went.push(peer);
                }
            }
        }
        if went.is_empty() {
            if let Some(b) = block {
                tracing::warn!(slot, "no peer took the padded block message: this slot's own block goes as it is");
                self.own_block_as_is(b);
            }
            return;
        }
        let Some(c) = &mut self.chain else { return };
        if late {
            c.cfg.turns_shown.fetch_add(1, Ordering::Relaxed);
        }
        let h = &mut c.home_block;
        if late {
            for peer in &went {
                h.stats(*peer).late += 1;
            }
        }
        if let Some(id) = id {
            h.answer(&id, Ok(()));
        }
    }

    /// `peer`'s identify info came: whether it lists the padded block
    /// message's protocol, so own messages go to it.
    pub(super) fn home_block_identified(&mut self, peer: &PeerId, protocols: &[libp2p::StreamProtocol]) {
        let Some(c) = &self.chain else { return };
        let protocol = c.cfg.home_block_protocol();
        let listed = protocols.contains(&protocol);
        if let Some(b) = self.home_block_behaviour() {
            b.set_listed(peer, listed);
        }
    }

    /// A frame's payload from `peer` (the module documentation's order).
    fn on_home_block_frame(&mut self, peer: PeerId, payload: Vec<u8>) {
        let now = Instant::now();
        let Some(c) = &mut self.chain else { return };
        c.home_block.stats(peer).received += 1;
        if c.votes.schedule().is_none() || c.cfg.role == ChainRole::PublishOnly {
            c.home_block.stats(peer).dropped += 1;
            return;
        }
        let block = match home_block::read_payload(&payload) {
            Ok(None) => {
                c.home_block.stats(peer).dummies += 1;
                return;
            }
            Ok(Some(b)) => b.to_vec(),
            Err(_) => return self.home_block_reject(peer),
        };
        if chain::precheck(&c.cfg, ChainTopic::Block, &block).is_some() {
            return self.home_block_reject(peer);
        }
        let id = c.topics.message_id(ChainTopic::Block, &block);
        match c.verdicts.get(&id, now) {
            Some(Final::Rejected) => return self.home_block_reject(peer),
            Some(Final::Accepted) => {
                c.home_block.stats(peer).duplicates += 1;
                return;
            }
            None => {}
        }
        if c.waits(&key_of(&id)) {
            c.home_block.stats(peer).duplicates += 1;
            return;
        }
        let refused = match self.chain_gossip().receive_padded(peer, block, now) {
            Ok(()) => {
                if let Some(h) = self.home_blocks() {
                    h.stats(peer).blocks += 1;
                }
                return;
            }
            Err(refused) => refused,
        };
        let peers_doing = matches!(refused, Padded::Refused(r) if r.is_peers_doing());
        if let Some(h) = self.home_blocks() {
            let s = h.stats(peer);
            match refused {
                Padded::Copy => s.duplicates += 1,
                _ if peers_doing => s.limited += 1,
                _ => s.dropped += 1,
            }
        }
        if peers_doing {
            self.home_block_limited(peer);
        }
    }

    /// A frame of `peer`'s that is no payload, a block over the cap, or a
    /// copy of a rejected block: it costs `peer` on the chain's score, as a
    /// vote piece's reject does.
    fn home_block_reject(&mut self, peer: PeerId) {
        let Some(h) = self.home_blocks() else { return };
        h.stats(peer).rejected += 1;
        self.chain_stats(peer).record(Validation::Reject);
        self.update_chain_score(peer);
    }

    /// A frame or block of `peer`'s past the limits: it counts towards its
    /// chain ignore load, as a gossip message over its rate does.
    fn home_block_limited(&mut self, peer: PeerId) {
        if self.chain.is_none() {
            return;
        }
        self.chain_stats(peer).rate_limited += 1;
        self.chain_gossip().limiter.ignored(peer, ChainTopic::Block, Instant::now());
        self.update_chain_score(peer);
    }

    /// What the padded block message did with `peer`'s frames, and sent it.
    pub(super) fn home_block_stats(&self, peer: PeerId) -> Result<Option<HomeBlockStats>, HostError> {
        self.chain.as_ref().map(|c| c.home_block.stats_of(&peer)).ok_or(HostError::NoChain)
    }
}
