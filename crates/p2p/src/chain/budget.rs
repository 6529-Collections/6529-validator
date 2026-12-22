//! The chain's send budget ([`ChainBudget`]): the bytes a second the chain
//! may send from this node, each peer's fair share of them, and the order
//! in which waiting sends get them.
//!
//! What bounds a daily vote's wait. The chain's gossip runs on its own
//! gossipsub and stream, so no chain message shares a send queue with a
//! daily one. But under yamux every stream of a connection shares the noise
//! session's buffers (about 190 KiB, first in first out) and, below them,
//! TCP's or the Tor stream's: a daily frame waits behind the chain bytes
//! already handed down. So the chain must never hand down more than the
//! uplink carries, nor much at once. Every byte the chain sends from a host,
//! gossip (forwards, IWANT replies, its own publishes) and answers alike,
//! is paced by one budget:
//! - all peers together, at most the budget's rate, in bursts of a quarter
//!   of a second and at least one message: at home, one message at a time;
//! - each peer at most a quarter of that (a rack's, 128 KiB/s), one
//!   message at a time at any rate, so no single connection, one Tor
//!   circuit at home or a home's circuit to a rack, holds more
//!   than a message of chain data ahead of a vote (and a block, below), and
//!   one greedy peer can't take the whole rate from the others.
//!
//! A send asks the budget, and goes once nothing is owed; only then are its
//! bytes counted, so a send that waits and is then dropped, a forward past
//! its time in the queue or an answer given up, has cost nothing. At most a
//! burst goes at once (a level holds a message less than its burst, and a
//! send may leave it a message owed).
//!
//! **No saved-up burst.** A level, all peers' or one peer's, that has
//! filled to its cap with nothing sent starts again from empty. So after a
//! hold or an idle span the first send goes at once, at most one message,
//! and the sends after it go at the rate: the end of a span never lets a
//! saved-up burst out ahead of a daily vote. A level that hasn't filled
//! keeps what it gathered, so bursts within a busy span stay within the
//! cap. (A level fills in cap / rate: about 0.25 s on a rack, at once at
//! home.)
//!
//! The order. A rack proposes blocks, so its own block must not wait behind
//! what it forwards. Waiting sends get the budget in this order, first to
//! last:
//! 1. the node's own block;
//! 2. its own vote frames (`chain/votes.rs`);
//! 3. its other own publishes: its lists;
//! 4. on a rack, a block from a peer that is no rack, forwarded to the other
//!    racks (P53 8.7): ahead of its other copies of that block;
//! 5. forwarded blocks;
//! 6. on a rack, blocks sent in reply to an IWANT from a home that keeps it
//!    (P53 8.7's keep protocol, `chain/keep.rs`): ahead of strangers'
//!    replies;
//! 7. other blocks sent in reply to an IWANT: a mesh peer's copy of a block
//!    goes before the copies peers outside the mesh ask for;
//! 8. forwarded vote pieces;
//! 9. the answer that has the floor (below);
//! 10. short answers, a chain status (below);
//! 11. forwarded lists, and lists sent in reply to an IWANT;
//! 12. the other answers.
//!
//! The evidence bundles' places, when their topic comes, are right after
//! the vote frames' own, own and forwarded: a vote has a deadline and a
//! bundle doesn't.
//!
//! **The reply cap.** A block's IWANT replies to peers other than kept
//! homes get at most the bytes the budget sends in 4 s
//! ([`super::keep::KEPT_SEND_TIME`]), counted when they are queued, from
//! the block's first reply for as long as the chain's message cache holds
//! the block ([`crate::provisional::MCACHE_WINDOW`], 30 s), so a fresh
//! identity asking late gets no second cap; past it a reply is refused,
//! never queued, and counted
//! (`PeerStats::replies_refused`). A reply queued past the cap would go
//! after 4 s at the earliest and hold one of its peer's waiting places; the
//! asker has used its one retransmission and asks elsewhere. So strangers
//! asking for every block take at most 4 s of the budget a block, and the
//! homes that keep a rack are served ahead of them and outside the cap.
//! The cap is kept for the last [`REPLY_CAP_BLOCKS`] blocks replied to,
//! oldest out first.
//!
//! Control messages (IHAVE and IWANT among them) and subscriptions are not
//! paced and go before all of them. A send waits while one ahead of it in
//! the order waits, all peers together or at its own peer, and holds back
//! those behind it at a level only while it waits there: a send that waits
//! for its peer's share leaves the budget as a whole to the others. In each
//! peer's gossip queue the node's own publishes, and forwarded blocks, have
//! lanes of their own ahead of forwarded lists (the vendored gossipsub's
//! `SendClass`), so an own block waits for no queued forward, and a message
//! that waits for the budget steps back when one ahead of it in the order
//! comes. An own publish or a forwarded block is never dropped for its
//! time in the queue (a mesh peer gets no IHAVE for a block, so a dropped
//! copy would never reach it); a forwarded list is, 5 s after it was
//! queued: the lists give way. Every send
//! waits for its peer's share but a block, own or forwarded, which waits
//! for the budget as a whole only and still counts against the share: a
//! hop's copies of a block then take the whole's time, not a peer's
//! quarter as well. Own publishes are few (a block a slot, the node's own
//! lists), so forwards can always wait for them.
//!
//! Vote pieces wait for their peer's share as lists do. Forwarded pieces
//! go after blocks because a vote has about 13.5 s of slack to the next
//! proposer, while a block carries the per-hop time and the delivery
//! margin, already short. One vote frame a peer a slot may go at once
//! all the same: **the overdraft.** A vote frame of at most
//! [`super::VOTE_OVERDRAFT_BYTES`] (1 KB) whose vote is of the current slot,
//! by the slot clock, goes to a peer at once, while the budget owes and
//! ahead of every send waiting, k times a peer a slot, k being the slot's
//! committees (`VoteSchedule::committees`, 1 at launch). Its bytes are
//! counted at both levels, so they are owed afterwards and every later
//! send pays for them. A home's session host's dummy goes the same way as
//! its piece, so a home's k padded frames all go at once. So each vote
//! message, one a committee, reaches each peer at once, even behind a
//! just-sent full list at the session host's least (it would wait about
//! 52 s for its peer's share) or behind a block at the onion host's least
//! (about 6.6 s). A vote of an earlier slot takes no overdraft: pieces for
//! 16 slots behind a block take k at most. What the overdraft costs a
//! block: the bytes of the overdrafts that went before it, at most k
//! frames a peer a slot, and nothing more, as every other vote piece waits
//! behind a waiting block. The uplink bound grows by k vote frames a peer:
//! at a home's session host at launch, 3 frames of 468 bytes.
//!
//! Answers. A peer's answers are written one at a time, in the order they
//! started; the rest wait their turn with nothing counted. The answers
//! whose turn at their peer has come line up for the floor, a quarter of
//! the budget (a peer's share where that is less, as on a rack, since an
//! answer goes to one peer), in that order: the first has it, ahead of forwarded lists,
//! until it is written or given up, then the next. So under a flood of
//! lists peers get answers in turn, each at the floor's rate; without one,
//! answers take what the budget has left. An answer gets
//! [`super::CHAIN_ANSWER_TIME`] from when the engine hands it over, and
//! one that could not be written in the time left at the floor's rate is
//! given up before its first byte, so no requester waits out
//! [`super::CHAIN_REQUEST_TIMEOUT`] for half an answer. The line has room
//! for about CHAIN_ANSWER_TIME / (time per answer) + 1 requesters at once.
//! At the floor alone a 32 KB answer takes 6.6 s, but under a flood at the
//! onion host's share (a floor of 5,000 B/s) blocks go ahead of the floor
//! and each answer's slot measured 7.5-8.5 s: about 5 requesters. A
//! requester past that waits for a later turn. So an engine keeps a home's
//! answers small, and never larger than [`ChainBudget::answer_bytes_limit`].
//!
//! A short answer, one chunk of at most [`SHORT_ANSWER_BYTES`] (a chain
//! status, 255 bytes), takes no turn at its peer: a turn keeps a peer's
//! open requests from splitting its share, and one chunk can't be split.
//! The floor is split between it and the answer that has the floor.
//! Short answers draw on half the floor at most, a level of their own, and
//! count against the floor and their peer's share without waiting for
//! either, so behind another answer to its peer a short answer waits for
//! no chunk of it. They take that half in turn: one a peer at a time, the
//! oldest first, so a peer with many open gets one place in the line and
//! waits behind the others' as theirs wait behind it. They go after the answer with the floor and ahead of
//! forwarded lists, and hold back neither that answer nor the floor while
//! they wait. So the answer with the floor keeps at least half the floor
//! however many short answers come, short answers get their half when
//! they want it, and all answers together go ahead of forwarded lists no
//! faster than the floor.
//!
//! A home's chain budget assumes a slow Tor uplink of 1 Mbit/s and stays
//! within a quarter of it, in two fixed shares, never one pool: the session
//! host's [`HOME_SESSION_BYTES_PER_SEC`] for the home's own items, and the
//! onion host's [`HOME_ONION_BYTES_PER_SEC`] for what it forwards and
//! answers (see there for how it was chosen). A shared pool would be a
//! timing channel: a session-host send would delay the onion host's
//! forwards, which the onion host's peers see, by about 0.54 s per full
//! message, linking the two hosts. A rack takes one budget,
//! [`ChainBudget::rack_for_uplink`]: two-thirds of its measured uplink,
//! never below [`RACK_FLOOR_BYTES_PER_SEC`], with at most
//! [`RACK_PER_PEER_BYTES_PER_SEC`] to a peer (P53 8.7). The chain may fall
//! behind under these budgets and catch up later; it never delays a daily
//! vote by more than the transmission of a message or two.
//!
//! The residual channel, stated plainly: the two hosts still share the
//! home's physical uplink, so heavy traffic on one can still delay the
//! other at the home's router. Keeping the shares' sum under the uplink
//! keeps that small (a test on one 1 Mbit/s uplink sees the session host's
//! full lists move the onion host's forwards by well under 0.3 s), and
//! Tor's own jitter, hundreds of milliseconds, is far larger than what is
//! left.
//!
//! Which peers reach this node over Tor, a home's slow circuit among them,
//! the p2p crate cannot tell reliably: a home's connection through a Tor
//! exit looks like any other. So every peer gets the same share, and a
//! rack answers a home catching up at its full per-peer share (128 KiB/s,
//! about 1 Mbit/s), above a slow circuit. The engine keeps the ranges it asks of
//! racks small when it is a home.
//!
//! The Tor ceiling. On a Tor host the host measures what its uplink
//! carries and gives the chain its share of that
//! ([`ChainBudget::set_ceiling`]). The budget then runs at the lower of its
//! rate and the ceiling, never below its least: 2,500 B/s at the onion
//! host, 1,250 at the session host. All peers together, each peer's
//! quarter, the answers' floor, the largest answer and the give-up of an
//! answer that would not fit its time follow the running rate. At the
//! onion host's least the floor is 625 B/s and an answer at most 28,125
//! bytes, one block per request, about 26 s; the largest answer is never
//! less than one block ([`ONE_BLOCK_ANSWER_BYTES`]), so the session host at
//! its least can answer one too. An engine sizes each answer by
//! [`ChainBudget::answer_bytes_limit`] when it answers. A ceiling that falls
//! while an answer is written can leave it past its time; it is then cut
//! off, and the asker counts a failure of transport.
//!
//! Under a ceiling an own item still waits for the message already sent
//! (the budget as a whole owed) and for its peer's quarter: only blocks
//! skip the per-peer wait. At 2,500 B/s a 16 KB send already going costs it
//! about 6.6 s, harmless for a home's own transactions.
//!
//! The mesh's top stays where the configured rate put it, on purpose: a
//! top that fell with the rate would fight gossipsub's own mesh floor and
//! churn grafts, and homes forward as a courtesy while racks carry a
//! block's propagation (P53 8.7). So at the least, under a load of lists,
//! a home's forwarded block reaches about two mesh peers by its vote
//! deadline: the first copy within one message's time (6.8 s), each next
//! 6.6 s later, and a copy past [`super::BLOCK_FORWARD_WAIT`] is dropped,
//! never sent late.
//!
//! The host counts what the chain carried through the send hook
//! ([`ChainBudget::set_on_send`]), which hears every gossip copy and answer
//! chunk as it goes.

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libp2p::PeerId;

/// A home's assumed uplink: a slow Tor circuit, 1 Mbit/s, in bytes a second.
pub const HOME_UPLINK: u64 = 125_000;
/// The session host's share of a home's chain budget beside an onion host:
/// the home's own block and lists, and what it forwards for others (its
/// padded votes go on the vote protocol's own stream). Fixed: nothing the
/// onion host sends moves it.
pub const HOME_SESSION_BYTES_PER_SEC: u64 = 6_250;
/// The onion host's share of a home's chain budget: everything it forwards
/// and answers. Fixed: nothing the session host sends moves it.
///
/// Chosen by the daily-vote line at its hardest: 20 runs at 0.5 Mbit/s with
/// twelve peers under full chain load (`tests/chain_send_side.rs`), cut in
/// steps of 2,500 B/s from 25,000 until no run's slowest vote passed 0.8 s
/// and no run's median 60 ms. At 25,000, 2 of 20 runs passed 0.8 s (0.81,
/// 0.83 s); at 22,500, 1 (0.92 s); at 20,000 none (the slowest 0.77 s, the
/// medians 10-32 ms, the uplink 68-69% used). The mesh follows: 4.
pub const HOME_ONION_BYTES_PER_SEC: u64 = 20_000;
/// A home's whole chain budget, the two shares together: a quarter of
/// [`HOME_UPLINK`].
pub const HOME_BYTES_PER_SEC: u64 = HOME_SESSION_BYTES_PER_SEC + HOME_ONION_BYTES_PER_SEC;
const _: () = assert!(HOME_BYTES_PER_SEC <= HOME_UPLINK / 4);
/// The least the Tor ceiling takes a home's onion host's budget to: an
/// eighth of [`HOME_ONION_BYTES_PER_SEC`]. At it the answers' floor is 625
/// B/s, so a home answers one block per request
/// ([`ChainBudget::answer_bytes_limit`]: 28,125 bytes), in about 26 s.
pub const HOME_ONION_LEAST_BYTES_PER_SEC: u64 = 2_500;
/// The least the Tor ceiling takes a home's session host's budget to: a
/// fifth of [`HOME_SESSION_BYTES_PER_SEC`]. At it a session peer's share
/// is 312 B/s, so a full own list to one peer takes about 53 s.
pub const HOME_SESSION_LEAST_BYTES_PER_SEC: u64 = 1_250;
/// The least chain budget a rack gets, whatever its measured uplink: 16
/// MiB/s (P53 8.7, the coordinator's call of 11 November). Each home keeps
/// two racks and both deliver every block, so a rack sends a copy to about
/// twice the homes; at this floor the busiest rack's copies drain in about
/// the time they took at 8 MiB/s with one rack a home. Two-thirds of a 200
/// Mbit/s uplink is a little below it (16,666,666 B/s).
pub const RACK_FLOOR_BYTES_PER_SEC: u64 = 16 * 1024 * 1024;
/// The most a rack's chain sends to any one peer: 128 KiB/s (P53 8.7, an
/// estimate). At that share a Tor circuit of at least 128 KiB/s holds at
/// most about 0.13 s of chain bytes ahead of a daily vote.
pub const RACK_PER_PEER_BYTES_PER_SEC: u64 = 128 * 1024;
/// The largest single chain send: a full transaction list with its frame,
/// the gossip envelope included, or an answer's chunk. A peer's burst holds
/// one.
const LARGEST_MESSAGE: f64 = 17_000.0;
/// Peers whose share is tracked at most until the host sizes it
/// ([`ChainBudget::set_max_peers`], which a host's chain calls with the
/// host's bound when it is built): the idle ones go first, then those not
/// connected, then the least recently used. A budget no host was given,
/// as in a test, keeps this bound.
const MAX_PEERS: usize = crate::provisional::MAX_LIMITER_PEERS;
/// How long past its expected wait a waiting send still holds back those
/// behind it: its timer may fire late. A send that never asks again holds
/// them back no longer than that.
const WAIT_SLACK: Duration = Duration::from_millis(50);
/// The shortest wait handed out.
const MIN_WAIT: Duration = Duration::from_millis(1);
/// Answers written to one peer at once: the rest wait their turn with
/// nothing counted, so a peer's open requests can't split its share into
/// answers none of which arrives in time.
const ANSWERS_AT_ONCE: usize = 1;
/// How often an answer waiting for its turn asks again.
const TURN_POLL: Duration = Duration::from_millis(50);

/// What a chain send is, for its place in the budget's order (see the
/// module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    /// The node's own block.
    OwnBlock,
    /// The node's own vote frame (`chain/votes.rs`): a piece, or a home's
    /// session host's dummy.
    OwnVote,
    /// The node's other own publishes: its lists and attestations.
    OwnItem,
    /// On a rack, a block from a peer that is no rack, forwarded to another
    /// rack.
    RackBlock,
    /// A forwarded block.
    ForwardBlock,
    /// On a rack, a block sent in reply to an IWANT from a home that keeps
    /// it.
    KeptBlock,
    /// A block sent in reply to an IWANT.
    AskedBlock,
    /// A forwarded vote piece.
    ForwardVote,
    /// Any other forward or IWANT reply: a list or an attestation.
    Forward,
    /// A chunk of a chain answer.
    Answer,
    /// A short answer: one chunk of at most [`SHORT_ANSWER_BYTES`], a
    /// chain status.
    ShortAnswer,
}

/// Places in the order, first to last: the answer at the head of the
/// floor's line, then a short answer, go ahead of forwarded lists, any
/// other answer after them.
const OWN_BLOCK: usize = 0;
const OWN_VOTE: usize = 1;
const OWN_ITEM: usize = 2;
const RACK_BLOCK: usize = 3;
const FORWARD_BLOCK: usize = 4;
const KEPT_BLOCK: usize = 5;
const ASKED_BLOCK: usize = 6;
const FORWARD_VOTE: usize = 7;
const FLOOR_ANSWER: usize = 8;
const SHORT_ANSWER: usize = 9;
const FORWARD: usize = 10;
const ANSWER: usize = 11;
const PLACES: usize = 12;
/// The blocks a budget keeps the reply cap for, at most.
pub const REPLY_CAP_BLOCKS: usize = 64;

/// The reply cap's count for one block: when its first reply was queued,
/// and the bytes queued since.
#[derive(Debug)]
struct Replied {
    id: Vec<u8>,
    first: Instant,
    bytes: f64,
}

/// The least [`ChainBudget::answer_bytes_limit`] is: one block at the block
/// cap in a chain-blocks answer's list.
pub const ONE_BLOCK_ANSWER_BYTES: usize = super::MAX_BLOCK_BYTES + super::list_frame_bytes(1);

/// The largest short answer: one that is written as one chunk and takes no
/// turn at its peer ([`ChainBudget::ask_short_answer`]). A chain status
/// (255 bytes) is one.
pub(crate) const SHORT_ANSWER_BYTES: usize = 512;

#[derive(Debug)]
struct Level {
    /// Bytes that may go before any is owed (below zero: owed), and when
    /// that was counted.
    tokens: f64,
    at: Instant,
    /// Until when a send of each place is known to wait here.
    waiting: [Option<Instant>; PLACES],
}

impl Level {
    fn new(cap: f64, now: Instant) -> Self {
        Self { tokens: cap, at: now, waiting: [None; PLACES] }
    }

    fn refill(&mut self, rate: f64, cap: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        let refilled = self.tokens + elapsed * rate;
        // No saved-up burst: a level that filled to its cap with nothing
        // sent starts again from empty.
        self.tokens = if refilled >= cap { 0.0 } else { refilled };
        self.at = self.at.max(now);
    }

    /// [`Self::refill`] for a level that only splits bytes the budget as a
    /// whole already paces: it keeps what it gathers, up to `cap`.
    fn refill_kept(&mut self, rate: f64, cap: f64, now: Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens = (self.tokens + elapsed * rate).min(cap);
        self.at = self.at.max(now);
    }

    /// The latest time a send ahead of `place` waits here until, if one
    /// does.
    fn ahead(&self, place: usize, now: Instant) -> Option<Instant> {
        self.waiting[..place].iter().flatten().copied().filter(|t| *t > now).max()
    }

    fn wait_until(&mut self, place: usize, until: Instant) {
        let w = &mut self.waiting[place];
        *w = Some(w.map_or(until, |t| t.max(until)));
    }

    /// Full, with nothing waiting: a peer that may be forgotten.
    fn idle(&self, rate: f64, cap: f64, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens + elapsed * rate >= cap && self.waiting.iter().flatten().all(|t| *t <= now)
    }
}

#[derive(Debug)]
struct State {
    /// All peers together.
    all: Level,
    /// Each peer.
    peers: HashMap<PeerId, Level>,
    /// The answers' floor (its tokens only).
    floor: Level,
    /// The short answers' half of the floor (its tokens only). It keeps up
    /// to a second of its rate: short answers often wait for the budget as
    /// a whole, and a level emptied while they wait there would leave them
    /// far below their half. The budget as a whole still paces every byte,
    /// and they count against the floor.
    shorts: Level,
    /// Each peer's answers being written, in the order they started.
    answers: HashMap<PeerId, VecDeque<u64>>,
    /// The answers whose turn at their peer has come, in that order: the
    /// first has the floor.
    floor_line: VecDeque<u64>,
    /// Each peer's short answers, in the order they started: the first is
    /// the peer's one in the short answers' line.
    short_answers: HashMap<PeerId, VecDeque<u64>>,
    /// The short answers whose turn at their peer has come, in the order
    /// they first asked: only the first asks for the short answers' level.
    short_line: VecDeque<u64>,
    /// Each short answer in the line, and when it joined: its place is how
    /// many joined between the line's first and it.
    short_joined: HashMap<u64, u64>,
    next_joined: u64,
    next_answer: u64,
    /// The rate it was given.
    configured: u64,
    /// Each peer's share of the running rate: a quarter, or less on a rack
    /// (its configured per-peer rate over its rate).
    peer_share: f64,
    /// The least a ceiling takes it to ([`ChainBudget::with_least`]).
    least: u64,
    /// The rates it runs at, from the running rate.
    rates: Rates,
    /// What is told of each send as it goes ([`ChainBudget::set_on_send`]).
    on_send: Option<SendHook>,
    /// The reply cap's blocks, oldest first.
    replied: VecDeque<Replied>,
    /// Replies refused at the cap since they were last taken, by peer.
    replies_refused: HashMap<PeerId, u64>,
    /// How long a block's count is kept: as long as the chain's message
    /// cache can answer for it.
    reply_window: Duration,
    /// The slot each peer last took the overdraft in and how many times it
    /// did in it, for at most [`MAX_PEERS`] peers.
    overdrafts: HashMap<PeerId, (u64, u32)>,
    /// Peers whose share is tracked at most.
    max_peers: usize,
    /// The peers connected, whose shares go last at the bound.
    connected: HashSet<PeerId>,
}

/// What a budget is told of each send as it goes: the peer and the bytes.
#[derive(Clone)]
struct SendHook(Arc<SendFn>);
type SendFn = dyn Fn(&PeerId, usize) + Send + Sync;

impl fmt::Debug for SendHook {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SendHook")
    }
}

/// A budget's rates, from the rate it runs at and each peer's share of it
/// (a quarter, less on a rack): each peer's rate and the answers' floor,
/// half the floor for short answers; its bursts (see [`ChainBudget::new`]).
#[derive(Clone, Copy, Debug)]
struct Rates {
    rate: f64,
    cap: f64,
    peer_rate: f64,
    peer_cap: f64,
    floor_rate: f64,
    short_rate: f64,
}

impl Rates {
    fn at(rate: f64, peer_share: f64) -> Self {
        // A send goes while nothing is owed, so a level holds a message
        // less than its burst: a peer's holds none, so each connection gets
        // one message at a time. The answers' floor is a peer's share: an
        // answer goes to one peer and never gets more than that.
        let cap = (rate / 4.0).max(LARGEST_MESSAGE) - LARGEST_MESSAGE;
        let peer_rate = rate * peer_share;
        Self { rate, cap, peer_rate, peer_cap: 0.0, floor_rate: peer_rate, short_rate: peer_rate / 2.0 }
    }
}

/// Drop one share at the budget's bound, its idle ones already gone: the
/// least recently used of a peer not connected, else the least recently
/// used of all. A share holds only a peer's spent send tokens: losing a
/// connected peer's refills its burst, a loss of fairness and not of a
/// bound, since the budget as a whole still bounds every byte.
fn evict_one(peers: &mut HashMap<PeerId, Level>, connected: &HashSet<PeerId>) {
    let oldest = peers
        .iter()
        .filter(|(p, _)| !connected.contains(p))
        .min_by_key(|(_, l)| l.at)
        .or_else(|| peers.iter().min_by_key(|(_, l)| l.at))
        .map(|(p, _)| *p);
    if let Some(p) = oldest {
        peers.remove(&p);
    }
}

/// An answer's place in its peer's line ([`ChainBudget::answer_turn`]), or
/// a short answer's ([`ChainBudget::short_turn`]): it leaves the line when
/// dropped.
pub(crate) struct AnswerTurn {
    state: Arc<Mutex<State>>,
    peer: PeerId,
    id: u64,
    short: bool,
}

impl Drop for AnswerTurn {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let State { answers, floor_line, short_answers, short_line, short_joined, .. } = &mut *s;
        if self.short {
            short_joined.remove(&self.id);
        }
        let (peers, line) = if self.short { (short_answers, short_line) } else { (answers, floor_line) };
        if let Some(mine) = peers.get_mut(&self.peer) {
            mine.retain(|id| *id != self.id);
            if mine.is_empty() {
                peers.remove(&self.peer);
            }
        }
        line.retain(|id| *id != self.id);
    }
}

/// The chain's send budget of one host, shared by every connection of that
/// host (a clone shares it). Give each host its own: the peers it counts
/// connected, and the bound on the shares it tracks, are one host's, so two
/// hosts sharing a budget would tell it of each other's peers. A home's two
/// hosts get fixed shares, never one budget ([`Self::same_as`] lets a node
/// check). See the module documentation.
#[derive(Clone)]
pub struct ChainBudget {
    state: Arc<Mutex<State>>,
}

impl fmt::Debug for ChainBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ChainBudget")
            .field("bytes_per_sec", &self.bytes_per_sec())
            .field("running", &self.running_bytes_per_sec())
            .finish_non_exhaustive()
    }
}

impl ChainBudget {
    /// A budget of `bytes_per_sec` for all peers together, a quarter of it
    /// per peer, a quarter of it the answers' floor, half the floor at most
    /// for short answers. Its bursts: a quarter
    /// of a second for all peers, and at least one message (at home, one
    /// message at a time); one message for each peer, at any rate. No
    /// ceiling lowers it until [`Self::with_least`] says how far one may.
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec.max(1);
        Self::with_peer_rate(rate, rate as f64 / 4.0)
    }

    /// A budget of `rate` bytes a second for all peers together and
    /// `peer_rate` for each peer, at most a quarter of `rate`. The answers'
    /// floor is the peer's share, a quarter of `rate` at most: an answer
    /// goes to one peer and never gets more than that peer's share, and the
    /// floor is what an answer gets once its turn comes. Under a ceiling
    /// each keeps its share of the running rate.
    fn with_peer_rate(rate: u64, peer_rate: f64) -> Self {
        let configured = rate.max(1);
        let peer_share = (peer_rate / configured as f64).min(0.25);
        debug_assert!(peer_rate <= configured as f64 / 4.0, "a peer's share is at most a quarter of the budget");
        let rates = Rates::at(configured as f64, peer_share);
        let now = Instant::now();
        let state = State {
            all: Level::new(rates.cap, now),
            peers: HashMap::new(),
            floor: Level::new(0.0, now),
            shorts: Level::new(0.0, now),
            answers: HashMap::new(),
            floor_line: VecDeque::new(),
            short_answers: HashMap::new(),
            short_line: VecDeque::new(),
            short_joined: HashMap::new(),
            next_joined: 0,
            next_answer: 0,
            configured,
            peer_share,
            least: configured,
            rates,
            on_send: None,
            replied: VecDeque::new(),
            replies_refused: HashMap::new(),
            reply_window: crate::provisional::MCACHE_WINDOW,
            overdrafts: HashMap::new(),
            max_peers: MAX_PEERS,
            connected: HashSet::new(),
        };
        Self { state: Arc::new(Mutex::new(state)) }
    }

    /// The same budget, which a ceiling ([`Self::set_ceiling`]) may take as
    /// low as `bytes_per_sec`, and no lower; at most its rate. This is the
    /// floor of its share of a Tor host's ceiling. Every clone has it, as
    /// they share one budget. It also sizes the largest answer
    /// ([`Self::answer_bytes_limit`]).
    pub fn with_least(self, bytes_per_sec: u64) -> Self {
        {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            s.least = bytes_per_sec.clamp(1, s.configured);
        }
        self
    }

    /// Run at most at `ceiling` bytes a second from now on, and never below
    /// the budget's least ([`Self::with_least`]) nor above its rate; `None`
    /// lifts the ceiling. On a Tor host this is the chain's share of the
    /// uplink the host measured. Every clone runs at the new rate at once:
    /// all peers together, each peer's quarter, the answers' floor, and so
    /// the give-up of an answer that would not fit its time at the floor.
    /// The time before the change is paid at the rates before it; what is
    /// still owed then is paid at the new ones. The mesh's top stays where
    /// the configured rate put it ([`super::ChainMesh::for_budget`]), and
    /// so does the largest answer ([`Self::answer_bytes_limit`]).
    pub fn set_ceiling(&self, ceiling: Option<u64>) {
        self.set_ceiling_at(ceiling, Instant::now());
    }

    /// [`Self::set_ceiling`] at `now`.
    pub(crate) fn set_ceiling_at(&self, ceiling: Option<u64>, now: Instant) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let (configured, least, r) = (s.configured, s.least, s.rates);
        let running = ceiling.map_or(configured, |c| c.min(configured)).max(least);
        s.all.refill(r.rate, r.cap, now);
        s.floor.refill(r.floor_rate, 0.0, now);
        s.shorts.refill_kept(r.short_rate, r.short_rate.max(SHORT_ANSWER_BYTES as f64), now);
        for one in s.peers.values_mut() {
            one.refill(r.peer_rate, r.peer_cap, now);
        }
        s.rates = Rates::at(running as f64, s.peer_share);
    }

    /// Call `hook` with the peer and the bytes of each chain send as it
    /// goes: every gossip copy (own publishes, forwards, IWANT replies) and
    /// every answer chunk, once each, when its bytes are counted; never for
    /// a send that waits or is dropped. An answer's bytes include its 4-byte
    /// length prefix; a gossip copy's are the encoded message, without the
    /// RPC's framing. Unpaced control messages, and yamux's and noise's
    /// framing, are not counted. On a Tor host it feeds the host's two counts
    /// of what the chain carried: the probe's `carried` for the peer, and
    /// the lower-ranked bytes the ceiling takes from what the transport
    /// carried. It is called with no lock held; a later call replaces it.
    pub fn set_on_send(&self, hook: impl Fn(&PeerId, usize) + Send + Sync + 'static) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.on_send = Some(SendHook(Arc::new(hook)));
    }

    /// A home's session host's budget: [`HOME_SESSION_BYTES_PER_SEC`], at
    /// least [`HOME_SESSION_LEAST_BYTES_PER_SEC`] under a ceiling. A home's
    /// two hosts get fixed shares, never one pool: a shared pool would be a
    /// timing channel, a session-host send delaying the onion host's
    /// forwards, which the onion host's peers see, by about 0.54 s per full
    /// message at home rates.
    pub fn home_session() -> Self {
        Self::new(HOME_SESSION_BYTES_PER_SEC).with_least(HOME_SESSION_LEAST_BYTES_PER_SEC)
    }

    /// A home's onion host's budget: [`HOME_ONION_BYTES_PER_SEC`], at
    /// least [`HOME_ONION_LEAST_BYTES_PER_SEC`] under a ceiling (see
    /// [`Self::home_session`] for why the shares are apart).
    pub fn home_onion() -> Self {
        Self::new(HOME_ONION_BYTES_PER_SEC).with_least(HOME_ONION_LEAST_BYTES_PER_SEC)
    }

    /// A rack's budget from its measured uplink in bytes a second (P53 8.7):
    /// two-thirds of the uplink and never below [`RACK_FLOOR_BYTES_PER_SEC`],
    /// with at most [`RACK_PER_PEER_BYTES_PER_SEC`] to any one peer. `None`,
    /// no measurement, gives the floor. The uplink is the operator's or the
    /// release tooling's measurement over clearnet (node-api's `[p2p]
    /// rack_uplink_bytes_per_sec`). The rack's chain mesh follows the
    /// budget ([`super::ChainMesh::for_budget`]): its top of 12 from the
    /// floor up. A rack has no Tor ceiling.
    pub fn rack_for_uplink(uplink_bytes_per_sec: Option<u64>) -> Self {
        // Two-thirds, rounded down; at most the uplink, so it fits a u64.
        let two_thirds = uplink_bytes_per_sec.map_or(0, |u| (u128::from(u) * 2 / 3) as u64);
        let rate = two_thirds.max(RACK_FLOOR_BYTES_PER_SEC);
        Self::with_peer_rate(rate, RACK_PER_PEER_BYTES_PER_SEC as f64)
    }

    /// A rack's budget with no measured uplink: the floor,
    /// [`RACK_FLOOR_BYTES_PER_SEC`], 128 KiB/s a peer
    /// ([`Self::rack_for_uplink`]).
    pub fn rack() -> Self {
        Self::rack_for_uplink(None)
    }

    /// The bytes a second it was given for all peers together: what the
    /// mesh's top follows, and the share a ceiling is split from.
    pub fn bytes_per_sec(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).configured
    }

    /// The least a ceiling takes it to.
    pub fn least_bytes_per_sec(&self) -> u64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).least
    }

    /// The bytes a second it runs at now, all peers together: its rate, or
    /// a ceiling's below it ([`Self::set_ceiling`]).
    pub fn running_bytes_per_sec(&self) -> u64 {
        self.rates().rate as u64
    }

    /// The bytes a second one peer gets at most, at the running rate.
    pub fn per_peer_bytes_per_sec(&self) -> u64 {
        self.rates().peer_rate as u64
    }

    fn rates(&self) -> Rates {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).rates
    }

    /// The largest chain answer to hand over now: what the answers' floor
    /// writes within [`super::CHAIN_ANSWER_TIME`] at the running rate, so
    /// it follows the ceiling, and never less than one full block with its
    /// list's frame ([`ONE_BLOCK_ANSWER_BYTES`]): every host can answer a
    /// block, the session host at its least too. A larger one could be
    /// given up unsent under a load of lists; an engine sizes each answer by
    /// this when it answers. A home's onion host: 225,000 bytes at its
    /// share, 28,125 at the Tor ceiling's least (one block per answer). A
    /// rack's floor is its per-peer share, 128 KiB/s, as an answer goes to
    /// one peer: about 5.9 MB in the 45 s, whatever its budget.
    pub fn answer_bytes_limit(&self) -> usize {
        let at_floor = (self.rates().floor_rate * super::CHAIN_ANSWER_TIME.as_secs_f64()) as usize;
        at_floor.max(ONE_BLOCK_ANSWER_BYTES)
    }

    /// The answers' floor, in bytes a second at the running rate: what the
    /// answer at the head of the floor's line gets ahead of forwarded
    /// lists, so the least an answer gets once its turn comes, under any
    /// load of lists.
    pub fn floor_bytes_per_sec(&self) -> u64 {
        self.rates().floor_rate as u64
    }

    /// Whether `self` and `other` are one budget (clones of one another):
    /// what a node checks of its hosts' chain configurations.
    pub fn same_as(&self, other: &ChainBudget) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    /// Track at most `max_peers` peers' shares
    /// ([`crate::HostConfig::limiter_peers`]), for every clone.
    pub(crate) fn set_max_peers(&self, max_peers: usize) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).max_peers = max_peers.max(1);
    }

    /// `peer` connected: at the bound its share goes after every share of
    /// a peer not connected.
    pub(crate) fn connected(&self, peer: PeerId) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).connected.insert(peer);
    }

    /// `peer`'s last connection closed: its share goes first at the bound.
    pub(crate) fn disconnected(&self, peer: &PeerId) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).connected.remove(peer);
    }

    /// Whether the budget was told `peer` is connected (tests).
    #[cfg(test)]
    pub(crate) fn is_connected(&self, peer: &PeerId) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).connected.contains(peer)
    }

    /// The peers whose shares are tracked at most (tests).
    #[cfg(test)]
    pub(crate) fn max_peers(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).max_peers
    }

    /// A place for an answer to `peer` in that peer's line: its chunks go
    /// once the answers before it are written or given up.
    pub(crate) fn answer_turn(&self, peer: &PeerId) -> AnswerTurn {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = s.next_answer;
        s.next_answer += 1;
        s.answers.entry(*peer).or_default().push_back(id);
        AnswerTurn { state: self.state.clone(), peer: *peer, id, short: false }
    }

    /// A place for a short answer to `peer`, of at most
    /// [`SHORT_ANSWER_BYTES`], in the short answers' line: it asks through
    /// [`Self::ask_answer`] once the peer's earlier short answers are
    /// written or given up, and takes the short answers' level when it is
    /// the line's oldest. It waits behind no other kind of answer.
    pub(crate) fn short_turn(&self, peer: &PeerId) -> AnswerTurn {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let id = s.next_answer;
        s.next_answer += 1;
        s.short_answers.entry(*peer).or_default().push_back(id);
        AnswerTurn { state: self.state.clone(), peer: *peer, id, short: true }
    }

    /// [`Self::ask`] for the short answer holding `turn`: one chunk, so it
    /// takes no turn behind its peer's other answers (a turn keeps a peer's
    /// answers from splitting its share, and one chunk can't be split).
    /// It waits for its peer's earlier short answers, then for its place in
    /// the short answers' line, nothing counted; then, the line's oldest,
    /// for the short answers' half of the floor and the budget as a whole,
    /// after blocks and the answer with the floor. It counts against the
    /// floor and its peer's share but waits for neither, and holds nothing
    /// back while it waits but later short answers and forwarded lists. So
    /// behind an answer to the same peer it waits for no chunk of it, the
    /// answer with the floor keeps at least half the floor, and a peer
    /// waits behind at most one short answer of each other peer's.
    fn ask_short_answer(s: &mut State, turn: &AnswerTurn, bytes: usize, now: Instant) -> Duration {
        debug_assert!(bytes <= SHORT_ANSWER_BYTES + 4);
        // A short answer that waits for its turn asks again about when the
        // ones ahead of it have had theirs, one short answer's time at the
        // short answers' rate each, and at least every TURN_POLL: so the
        // line moves on as fast as the level lets it, and a long line costs
        // its waiters a poll each now and then, not every millisecond.
        let one = bytes as f64 / s.rates.short_rate;
        // The one right behind the first asks again at once (MIN_WAIT), so
        // the line loses no time when the first goes.
        let poll =
            |ahead: usize| Duration::from_secs_f64(ahead.saturating_sub(1) as f64 * one).clamp(MIN_WAIT, TURN_POLL);
        if s.short_answers.get(&turn.peer).and_then(|mine| mine.front()) != Some(&turn.id) {
            // Behind its peer's earlier one, itself somewhere in the line.
            return poll(s.short_line.len());
        }
        let joined = match s.short_joined.get(&turn.id) {
            Some(joined) => *joined,
            None => {
                let joined = s.next_joined;
                s.next_joined += 1;
                s.short_joined.insert(turn.id, joined);
                s.short_line.push_back(turn.id);
                joined
            }
        };
        let first = s.short_line.front().and_then(|id| s.short_joined.get(id)).copied().unwrap_or(joined);
        if first != joined {
            return poll((joined - first) as usize);
        }
        Self::ask_in(s, &turn.peer, bytes, Class::ShortAnswer, false, None, now)
    }

    /// Ask with the state held through `ask`, then, if the send goes, tell
    /// the hook with the lock let go.
    fn ask_told(&self, peer: &PeerId, bytes: usize, ask: impl FnOnce(&mut State) -> Duration) -> Duration {
        let (wait, hook) = {
            let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
            let wait = ask(&mut s);
            (wait, if wait.is_zero() { s.on_send.clone() } else { None })
        };
        if let Some(SendHook(hook)) = hook {
            hook(peer, bytes);
        }
        wait
    }

    /// [`Self::ask`] for a chunk of the answer holding `turn`: it waits
    /// for its turn at its peer first, with nothing counted. Then it joins
    /// the floor's line, and while it is the line's first it has the floor.
    /// A short answer's turn asks as [`Self::short_turn`] says.
    pub(crate) fn ask_answer(&self, turn: &AnswerTurn, bytes: usize, now: Instant) -> Duration {
        self.ask_told(&turn.peer, bytes, |s| {
            if turn.short {
                return Self::ask_short_answer(s, turn, bytes, now);
            }
            let line = s.answers.get(&turn.peer);
            if !line.is_some_and(|l| l.iter().take(ANSWERS_AT_ONCE).any(|id| *id == turn.id)) {
                return TURN_POLL;
            }
            if !s.floor_line.contains(&turn.id) {
                s.floor_line.push_back(turn.id);
            }
            let head = s.floor_line.front() == Some(&turn.id);
            Self::ask_in(s, &turn.peer, bytes, Class::Answer, head, None, now)
        })
    }

    /// May `bytes` of `class` go to `peer` at `now`? Zero if so: they are
    /// then owed. Otherwise how long to wait before asking again; nothing
    /// is owed, and the send holds back those behind it in the order until
    /// then. An answer asks through [`Self::ask_answer`].
    #[cfg(test)]
    pub(crate) fn ask(&self, peer: &PeerId, bytes: usize, class: Class, now: Instant) -> Duration {
        self.ask_told(peer, bytes, |s| Self::ask_in(s, peer, bytes, class, true, None, now))
    }

    /// Test only: may `bytes` go to `peer` at `now` as a block sent in reply
    /// to an IWANT (see [`Self::ask`])? A delivery test models homes past
    /// those the memory transport carries by their replies' place in a
    /// rack's budget, where the real homes' replies wait too.
    #[doc(hidden)]
    pub fn ask_as_asked_block(&self, peer: &PeerId, bytes: usize, now: Instant) -> Duration {
        self.ask_gossip(peer, bytes, Class::AskedBlock, now)
    }

    /// Test only: may `bytes` go to `peer` at `now` as a block sent in reply
    /// to an IWANT from a home that keeps this rack (see [`Self::ask`])? As
    /// [`Self::ask_as_asked_block`], for kept homes.
    #[doc(hidden)]
    pub fn ask_as_kept_block(&self, peer: &PeerId, bytes: usize, now: Instant) -> Duration {
        self.ask_gossip(peer, bytes, Class::KeptBlock, now)
    }

    /// The bytes of a block's IWANT replies to peers other than kept homes,
    /// at most (the module documentation's reply cap): what the budget
    /// sends in [`super::keep::KEPT_SEND_TIME`].
    pub fn reply_cap_bytes(&self) -> u64 {
        (self.bytes_per_sec() as f64 * super::keep::KEPT_SEND_TIME.as_secs_f64()) as u64
    }

    /// May an IWANT reply of `bytes` for the block `id` be queued for
    /// `peer`, no kept home, at `now`? If so its bytes count toward the
    /// block's reply cap; if not it is refused and counted against `peer`
    /// ([`Self::take_reply_refusals`]). A delivery test asks it for the
    /// homes it models too.
    pub fn admit_reply(&self, peer: &PeerId, id: &[u8], bytes: usize, now: Instant) -> bool {
        let cap = self.reply_cap_bytes() as f64;
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let window = s.reply_window;
        while s.replied.front().is_some_and(|r| now.saturating_duration_since(r.first) >= window) {
            s.replied.pop_front();
        }
        let at = match s.replied.iter().position(|r| r.id == id) {
            Some(at) => at,
            None => {
                if s.replied.len() >= REPLY_CAP_BLOCKS {
                    s.replied.pop_front();
                }
                s.replied.push_back(Replied { id: id.to_vec(), first: now, bytes: 0.0 });
                s.replied.len() - 1
            }
        };
        let r = &mut s.replied[at];
        if r.bytes + bytes as f64 > cap {
            *s.replies_refused.entry(*peer).or_default() += 1;
            return false;
        }
        r.bytes += bytes as f64;
        true
    }

    /// How long a block's reply count is kept: the chain gossip's message
    /// cache, from which IWANTs are answered (default
    /// [`crate::provisional::MCACHE_WINDOW`]).
    pub(crate) fn set_reply_window(&self, window: Duration) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).reply_window = window;
    }

    /// The replies refused at the cap since the last call, by peer.
    pub(crate) fn take_reply_refusals(&self) -> Vec<(PeerId, u64)> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.replies_refused.drain().collect()
    }

    /// May `bytes` of `class` go to `peer` at `now` (see [`Self::ask`])? A
    /// gossip send, through the chain gossipsub's pace.
    pub(crate) fn ask_gossip(&self, peer: &PeerId, bytes: usize, class: Class, now: Instant) -> Duration {
        debug_assert!(!matches!(class, Class::Answer | Class::ShortAnswer));
        self.ask_told(peer, bytes, |s| Self::ask_in(s, peer, bytes, class, false, None, now))
    }

    /// May a vote frame of `bytes` go to `peer` at `now` (see
    /// [`Self::ask`])? `slot` is the current slot and the slot's committees,
    /// k, when the frame's vote is of it: then the frame may take the
    /// overdraft (the module documentation), if `peer` has taken it fewer
    /// than k times in that slot. With the wait, whether it took the
    /// overdraft.
    pub(crate) fn ask_vote(
        &self,
        peer: &PeerId,
        bytes: usize,
        class: Class,
        slot: Option<(u64, u32)>,
        now: Instant,
    ) -> (Duration, bool) {
        debug_assert!(matches!(class, Class::OwnVote | Class::ForwardVote));
        let mut took = false;
        let wait = self.ask_told(peer, bytes, |s| {
            let before = s.overdrafts.get(peer).copied();
            let wait = Self::ask_in(s, peer, bytes, class, false, slot, now);
            took = wait.is_zero() && slot.is_some() && s.overdrafts.get(peer).copied() != before;
            wait
        });
        (wait, took)
    }

    /// A frame of the padded block message of `bytes` to `peer`
    /// (`chain/home_block.rs`): it goes at once, ahead of every send
    /// waiting and whatever the budget owes, and its bytes are owed
    /// afterwards by the budget as a whole, as a vote frame's overdraft is.
    /// A home that hides its turns sends one to each of two peers a slot,
    /// so when the frame goes never depends on what else the host sent,
    /// and the host's other chain sends wait for its bytes. Its peer's share
    /// isn't charged: the frame is on the line at once, and at a home's
    /// quarter share 16 KB would hold every other send to its two best
    /// peers for 10 s of each slot.
    pub(crate) fn take_home_block(&self, peer: &PeerId, bytes: usize, now: Instant) {
        let _ = self.ask_told(peer, bytes, |s| {
            let r = s.rates;
            s.all.refill(r.rate, r.cap, now);
            s.all.tokens -= bytes as f64;
            Duration::ZERO
        });
    }

    /// [`Self::ask`] with the state held; `floor` says whether an answer may
    /// take the floor, and `overdraft` is the current slot and its k when a
    /// vote frame may take the overdraft.
    fn ask_in(
        s: &mut State,
        peer: &PeerId,
        bytes: usize,
        class: Class,
        floor_turn: bool,
        overdraft: Option<(u64, u32)>,
        now: Instant,
    ) -> Duration {
        let r = s.rates;
        let State { all, peers, floor, shorts, overdrafts, max_peers, connected, .. } = s;
        all.refill(r.rate, r.cap, now);
        floor.refill(r.floor_rate, 0.0, now);
        shorts.refill_kept(r.short_rate, r.short_rate.max(SHORT_ANSWER_BYTES as f64), now);
        if !peers.contains_key(peer) && peers.len() >= *max_peers {
            let (rate, cap) = (r.peer_rate, r.peer_cap);
            peers.retain(|_, l| !l.idle(rate, cap, now));
            if peers.len() >= *max_peers {
                evict_one(peers, connected);
            }
        }
        let one = peers.entry(*peer).or_insert_with(|| Level::new(r.peer_cap, now));
        one.refill(r.peer_rate, r.peer_cap, now);
        let place = match class {
            Class::OwnBlock => OWN_BLOCK,
            Class::OwnVote => OWN_VOTE,
            Class::OwnItem => OWN_ITEM,
            Class::RackBlock => RACK_BLOCK,
            Class::ForwardBlock => FORWARD_BLOCK,
            Class::KeptBlock => KEPT_BLOCK,
            Class::AskedBlock => ASKED_BLOCK,
            Class::ForwardVote => FORWARD_VOTE,
            Class::Forward => FORWARD,
            Class::Answer if floor_turn => FLOOR_ANSWER,
            Class::Answer => ANSWER,
            Class::ShortAnswer => SHORT_ANSWER,
        };
        // The overdraft: a vote frame of the current slot, k times a peer a
        // slot, goes at once, owed afterwards at both levels.
        if let Some((slot, k)) = overdraft.filter(|_| matches!(place, OWN_VOTE | FORWARD_VOTE)) {
            let used = overdrafts.get(peer).filter(|(s, _)| *s == slot).map_or(0, |(_, n)| *n);
            if bytes <= super::VOTE_OVERDRAFT_BYTES && used < k {
                if !overdrafts.contains_key(peer) && overdrafts.len() >= MAX_PEERS {
                    overdrafts.retain(|_, (s, _)| *s >= slot);
                }
                if overdrafts.contains_key(peer) || overdrafts.len() < MAX_PEERS {
                    overdrafts.insert(*peer, (slot, used + 1));
                    let n = bytes as f64;
                    all.tokens -= n;
                    one.tokens -= n;
                    return Duration::ZERO;
                }
            }
        }
        // Every send but a block or a short answer waits for its peer's
        // share, so each connection carries one chain message at a time,
        // and a block, and a short answer. A block, own or forwarded, waits
        // for the budget as a whole only (it still counts against its
        // peer's share): a hop's copies then take the whole's time, not a
        // peer's quarter of it as well. The answer with the floor keeps its
        // place while the floor refills, and waits for it. A short answer
        // waits for the whole and the short answers' half of the floor
        // only; it counts against its peer's share and the floor too, so
        // the answer with the floor keeps the other half.
        let short = place == SHORT_ANSWER;
        let all_owed = all.tokens < 0.0;
        let one_owed =
            !matches!(place, OWN_BLOCK | RACK_BLOCK | FORWARD_BLOCK | KEPT_BLOCK | ASKED_BLOCK | SHORT_ANSWER)
                && one.tokens < 0.0;
        let floor_owed = place == FLOOR_ANSWER && floor.tokens < 0.0;
        let shorts_owed = short && shorts.tokens < 0.0;
        let all_ahead = all.ahead(place, now);
        let one_ahead = if short { None } else { one.ahead(place, now) };
        if !all_owed && !one_owed && !floor_owed && !shorts_owed && all_ahead.is_none() && one_ahead.is_none() {
            let n = bytes as f64;
            all.tokens -= n;
            one.tokens -= n;
            if matches!(place, FLOOR_ANSWER | SHORT_ANSWER) {
                floor.tokens -= n;
            }
            if short {
                shorts.tokens -= n;
            }
            return Duration::ZERO;
        }
        // What it waits for at each level. It holds back those behind it at
        // a level only as long as it waits there: a send that waits for its
        // peer's share leaves the budget as a whole to the others.
        let level_wait = |owed: bool, tokens: f64, rate: f64, ahead: Option<Instant>| {
            let mut wait = Duration::ZERO;
            if owed {
                wait = wait.max(Duration::from_secs_f64(-tokens / rate));
            }
            if let Some(t) = ahead {
                wait = wait.max(t.saturating_duration_since(now));
            }
            wait
        };
        let all_wait = level_wait(all_owed, all.tokens, r.rate, all_ahead);
        // The floor refilling holds back the sends to the answer's own peer
        // only. A short answer waiting for its half holds nothing back.
        let one_wait = level_wait(one_owed, one.tokens, r.peer_rate, one_ahead).max(level_wait(
            floor_owed,
            floor.tokens,
            r.floor_rate,
            None,
        ));
        let shorts_wait = level_wait(shorts_owed, shorts.tokens, r.short_rate, None);
        if all_owed || all_ahead.is_some() {
            all.wait_until(place, now + all_wait + WAIT_SLACK);
        }
        if one_owed || floor_owed || one_ahead.is_some() {
            one.wait_until(place, now + one_wait + WAIT_SLACK);
        }
        all_wait.max(one_wait).max(shorts_wait).max(MIN_WAIT)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MS: Duration = Duration::from_millis(1);

    fn secs(d: Duration) -> f64 {
        d.as_secs_f64()
    }

    /// Sends that each ask again when they are told to, from `t` on: the
    /// order they go in, by index (on a tie the lower index asks first).
    fn order_of(b: &ChainBudget, t: Instant, sends: &[(PeerId, usize, Class)]) -> Vec<usize> {
        let mut next: Vec<Option<Instant>> = vec![Some(t); sends.len()];
        let mut went = Vec::new();
        while let Some((i, at)) = next.iter().enumerate().filter_map(|(i, n)| n.map(|n| (i, n))).min_by_key(|(_, n)| *n)
        {
            let (peer, bytes, class) = &sends[i];
            let wait = b.ask(peer, *bytes, *class, at);
            next[i] = if wait.is_zero() {
                went.push(i);
                None
            } else {
                Some(at + wait)
            };
        }
        went
    }

    /// All peers together get the rate; each peer a quarter; clones share
    /// one budget.
    #[test]
    fn the_rate_is_shared_by_every_peer_and_each_gets_a_quarter() {
        // 200,000 B/s, 50,000 a peer; a fresh budget starts from empty.
        let b = ChainBudget::new(200_000);
        let t = Instant::now();
        let (p, q) = (PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        // p owes 17,000 of its share and of the whole: 0.34 s at its rate.
        let w = b.ask(&p, 25_000, Class::Forward, t);
        assert!((secs(w) - 0.34).abs() < 1e-6, "{w:?}");
        // Another peer isn't held up by p's share, only by the whole's
        // 0.085 s; a clone is the same budget.
        let w = b.clone().ask(&q, 1_000, Class::Forward, t);
        assert!((secs(w) - 0.085).abs() < 1e-6, "{w:?}");
        assert_eq!(b.ask(&q, 1_000, Class::Forward, t + w + MS), Duration::ZERO);
        assert!(b.same_as(&b.clone()) && !b.same_as(&ChainBudget::new(200_000)));
        assert_eq!((b.bytes_per_sec(), b.per_peer_bytes_per_sec()), (200_000, 50_000));
    }

    /// No saved-up burst, at a home's rate and a rack's: after an idle span one
    /// message goes at once and the next waits its bytes at the rate, all
    /// peers together and at one peer. At a rack's rate, a level that hasn't
    /// filled keeps what it gathered.
    #[test]
    fn no_saved_up_burst_after_an_idle_span() {
        const M: usize = 17_000;
        for rate in [31_250u64, 1_048_576] {
            let b = ChainBudget::new(rate);
            let r = rate as f64;
            let (p, q) = (PeerId::random(), PeerId::random());
            let t = Instant::now() + Duration::from_secs(10);
            assert_eq!(b.ask(&p, M, Class::Forward, t), Duration::ZERO, "{rate}: one message at once");
            let w = b.ask(&q, M, Class::Forward, t);
            assert!((secs(w) - M as f64 / r).abs() < 1e-6, "{rate}: all peers, at the rate: {w:?}");
            let t = t + Duration::from_secs(10);
            assert_eq!(b.ask(&p, M, Class::Forward, t), Duration::ZERO, "{rate}: after a second idle span");
            let w = b.ask(&p, M, Class::Forward, t);
            assert!((secs(w) - 4.0 * M as f64 / r).abs() < 1e-6, "{rate}: one peer, at its quarter: {w:?}");
        }
        // A busy span: 0.1 s after a send, the level gathered 87,858 bytes
        // (under its cap of 245,144) and keeps them, so the next sends go at
        // once until it owes.
        let b = ChainBudget::new(1_048_576);
        let t = Instant::now() + Duration::from_secs(10);
        assert_eq!(b.ask(&PeerId::random(), M, Class::Forward, t), Duration::ZERO);
        let t = t + Duration::from_millis(100);
        let went = (0..10).filter(|_| b.ask(&PeerId::random(), M, Class::Forward, t).is_zero()).count();
        assert_eq!(went, 6, "87,858 gathered: six of 17,000 go, the last leaving one message owed");
    }

    /// With bytes owed all peers together, the waiting sends go in order:
    /// the own block, the other own publish, the forwarded block, the
    /// forwarded list, the answer (its floor spent), though they ask in the
    /// reverse order.
    #[test]
    fn waiting_sends_go_in_order() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..6).map(|_| PeerId::random()).collect();
        // An answer takes the floor (1.36 s to refill) and leaves 34,000
        // owed.
        assert_eq!(b.ask(&p[5], 34_000, Class::Answer, t), Duration::ZERO);
        let sends = [
            (p[0], 1_000, Class::Answer),
            (p[1], 1_000, Class::Forward),
            (p[2], 1_000, Class::ForwardBlock),
            (p[3], 1_000, Class::OwnItem),
            (p[4], 16_384, Class::OwnBlock),
        ];
        assert_eq!(order_of(&b, t, &sends), [4, 3, 2, 1, 0]);
    }

    /// The vote places (the coordinator's ruling of 11 November, 13:10):
    /// with bytes owed all peers together, waiting sends go own block, own
    /// vote, own list, a rack's block to the racks, forwarded block, a kept
    /// home's block, asked block, forwarded vote, the answer with the
    /// floor, forwarded list, though they ask in the reverse order: a
    /// forwarded vote after every block, ahead of lists and answers.
    #[test]
    fn vote_frames_take_their_places() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..11).map(|_| PeerId::random()).collect();
        assert_eq!(b.ask(&p[10], 34_000, Class::Forward, t), Duration::ZERO);
        let sends = [
            (p[0], 1_000, Class::Forward),
            (p[1], 1_000, Class::Answer),
            (p[2], 500, Class::ForwardVote),
            (p[3], 1_000, Class::AskedBlock),
            (p[4], 1_000, Class::KeptBlock),
            (p[5], 1_000, Class::ForwardBlock),
            (p[6], 1_000, Class::RackBlock),
            (p[7], 1_000, Class::OwnItem),
            (p[8], 500, Class::OwnVote),
            (p[9], 16_384, Class::OwnBlock),
        ];
        assert_eq!(order_of(&b, t, &sends), [9, 8, 7, 6, 5, 4, 3, 2, 1, 0]);
    }

    /// The overdraft at the session host's least (1,250 B/s, a peer's share
    /// 312.5 B/s): right behind a full own list to a peer, a vote frame of
    /// the current slot goes to it at once, and with one committee a slot
    /// the next waits for the list and the frame at the share, about 54 s.
    /// Each peer has its own; the next slot brings another; a frame of an
    /// earlier slot, or over 1 KB, takes none. With 3 committees a slot,
    /// three frames go at once and a fourth waits.
    #[test]
    fn a_vote_frame_overdraws_once_a_peer_a_slot() {
        let b = ChainBudget::home_session();
        b.set_ceiling(Some(0));
        assert_eq!(b.running_bytes_per_sec(), 1_250);
        let t = Instant::now();
        let (p, q, r) = (PeerId::random(), PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 16_400, Class::OwnItem, t), Duration::ZERO);
        assert_eq!(b.ask_vote(&p, 500, Class::OwnVote, Some((7, 1)), t), (Duration::ZERO, true));
        let (w, took) = b.ask_vote(&p, 500, Class::OwnVote, Some((7, 1)), t);
        assert!(!took && (secs(w) - 16_900.0 / 312.5).abs() < 1e-3, "{w:?}");
        assert_eq!(b.ask_vote(&q, 500, Class::OwnVote, Some((7, 1)), t), (Duration::ZERO, true));
        assert!(!b.ask_vote(&r, 500, Class::ForwardVote, None, t).0.is_zero(), "an earlier slot's");
        assert!(!b.ask_vote(&r, 1_025, Class::ForwardVote, Some((7, 1)), t).0.is_zero(), "over 1 KB");
        assert_eq!(b.ask_vote(&p, 500, Class::OwnVote, Some((8, 1)), t), (Duration::ZERO, true));
        // What went is owed: p's next send waits for all of it.
        let w = b.ask(&p, 1, Class::OwnItem, t);
        assert!((secs(w) - 17_400.0 / 312.5).abs() < 1e-3, "{w:?}");
        // Three committees a slot: three frames at once, the fourth waits.
        let h = PeerId::random();
        for _ in 0..3 {
            assert_eq!(b.ask_vote(&h, 468, Class::OwnVote, Some((9, 3)), t), (Duration::ZERO, true));
        }
        assert!(!b.ask_vote(&h, 468, Class::OwnVote, Some((9, 3)), t).1, "a fourth");
    }

    /// The padded block message's frames (`chain/home_block.rs`) go at
    /// once, owed or not, ahead of everything waiting, and every later send
    /// pays for them: at the session host's 6,250 B/s, right behind a
    /// forwarded block, both copies go at once, and the next block waits
    /// for all three, 49,276 bytes, about 7.9 s. The send hook hears each;
    /// the frames' peers' shares aren't charged.
    #[test]
    fn a_padded_block_frame_goes_at_once_and_is_owed() {
        let b = ChainBudget::home_session();
        assert_eq!(b.running_bytes_per_sec(), 6_250);
        let heard = Arc::new(Mutex::new(0usize));
        let h = heard.clone();
        b.set_on_send(move |_, n| *h.lock().unwrap() += n);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        assert_eq!(b.ask(&p[0], 16_500, Class::ForwardBlock, t), Duration::ZERO);
        b.take_home_block(&p[1], 16_388, t);
        b.take_home_block(&p[2], 16_388, t);
        assert_eq!(*heard.lock().unwrap(), 16_500 + 2 * 16_388);
        let w = b.ask(&p[0], 1_000, Class::ForwardBlock, t);
        assert!((secs(w) - 49_276.0 / 6_250.0).abs() < 1e-3, "{w:?}");
        // Its peers' shares owe nothing for it: once the budget as a whole
        // has paid, a list to one of them goes.
        let later = t + Duration::from_secs_f64(49_276.0 / 6_250.0 + 0.01);
        assert_eq!(b.ask(&p[1], 100, Class::OwnItem, later), Duration::ZERO);
    }

    /// What vote frames cost a block: the overdrafts that went before it,
    /// and nothing more. At the onion host's least (2,500 B/s), with a
    /// forwarded block just sent, a frame to each of 3 peers takes the
    /// overdraft; no second one does in the slot; a block then waits for
    /// the first and the 3 frames, 18,000 bytes at the rate, and goes ahead
    /// of the vote frames that wait without one.
    #[test]
    fn a_block_waits_for_the_overdrafts_only() {
        let b = ChainBudget::home_onion();
        b.set_ceiling(Some(0));
        assert_eq!(b.running_bytes_per_sec(), 2_500);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        assert_eq!(b.ask(&p[3], 16_500, Class::ForwardBlock, t), Duration::ZERO);
        for q in &p[..3] {
            assert_eq!(b.ask_vote(q, 500, Class::ForwardVote, Some((1, 1)), t), (Duration::ZERO, true));
        }
        assert!(!b.ask_vote(&p[0], 500, Class::ForwardVote, Some((1, 1)), t).1, "a second overdraft");
        let w = b.ask(&p[0], 16_500, Class::ForwardBlock, t);
        assert!((secs(w) - 18_000.0 / 2_500.0).abs() < 1e-3, "{w:?}");
        let sends =
            [(p[1], 500, Class::ForwardVote), (p[2], 500, Class::ForwardVote), (p[0], 16_500, Class::ForwardBlock)];
        assert_eq!(order_of(&b, t, &sends), [2, 0, 1]);
    }

    /// A block sent in reply to an IWANT goes after forwarded blocks and
    /// ahead of the answer with the floor and of forwarded lists, and, as a
    /// block, waits for the budget as a whole only, not for its peer's
    /// share: here its peer owes 0.68 s of its share, and it goes at once
    /// after the forwarded block.
    #[test]
    fn an_asked_block_goes_after_forwarded_blocks_and_ahead_of_the_floor() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        // A list to p[4] leaves 17,000 owed in all and at p[4], and the
        // floor untouched.
        assert_eq!(b.ask(&p[4], 17_000, Class::Forward, t), Duration::ZERO);
        let sends = [
            (p[0], 1_000, Class::Forward),
            (p[1], 1_000, Class::Answer),
            (p[4], 1_000, Class::AskedBlock),
            (p[3], 1_000, Class::ForwardBlock),
        ];
        assert_eq!(order_of(&b, t, &sends), [3, 2, 1, 0]);
    }

    /// P53 8.7's keep protocol: a block sent in reply to a kept home's
    /// IWANT goes after forwarded blocks and ahead of other peers' replies,
    /// and, as a block, waits for the budget as a whole only.
    #[test]
    fn a_kept_homes_reply_goes_after_forwarded_blocks_and_ahead_of_other_replies() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let p: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        assert_eq!(b.ask(&p[4], 17_000, Class::Forward, t), Duration::ZERO);
        let sends = [
            (p[0], 1_000, Class::AskedBlock),
            (p[1], 1_000, Class::AskedBlock),
            (p[4], 1_000, Class::KeptBlock),
            (p[3], 1_000, Class::ForwardBlock),
        ];
        assert_eq!(order_of(&b, t, &sends), [3, 2, 0, 1]);
    }

    /// The reply cap: a block's IWANT replies to peers other than kept
    /// homes get the bytes the budget sends in 4 s, counted as they are
    /// admitted; past it each is refused and counted against its peer. The
    /// cap is a block's own, and holds for the 30 s the message cache keeps
    /// the block (MCACHE_WINDOW): a fresh identity asking at 20 s, past the
    /// 17 s a reply may wait, is refused once the cap is spent. At most 64
    /// blocks are kept, oldest out.
    #[test]
    fn a_blocks_replies_stay_within_four_seconds_of_the_budget() {
        let b = ChainBudget::new(41_500);
        assert_eq!(b.reply_cap_bytes(), 166_000);
        let t = Instant::now();
        let (one, two) = (PeerId::random(), PeerId::random());
        for _ in 0..10 {
            assert!(b.admit_reply(&one, b"block a", 16_600, t));
        }
        assert!(!b.admit_reply(&one, b"block a", 16_600, t));
        assert!(!b.admit_reply(&two, b"block a", 1, t));
        assert!(b.admit_reply(&two, b"block b", 16_600, t), "another block has its own cap");
        let mut refused = b.take_reply_refusals();
        refused.sort_by_key(|(_, n)| *n);
        assert_eq!(refused.len(), 2);
        assert!(refused.iter().all(|(_, n)| *n == 1));
        assert!(b.take_reply_refusals().is_empty());
        // At 17 s (BLOCK_FORWARD_WAIT) and at 20 s the block is still in
        // the message cache: a fresh identity is refused, the cap spent.
        let fresh = PeerId::random();
        assert!(!b.admit_reply(&fresh, b"block a", 16_600, t + super::super::BLOCK_FORWARD_WAIT));
        assert!(!b.admit_reply(&fresh, b"block a", 16_600, t + Duration::from_secs(20)));
        // The count goes with the block, when the cache lets it go.
        let gone = t + crate::provisional::MCACHE_WINDOW;
        assert!(!b.admit_reply(&fresh, b"block a", 16_600, gone - Duration::from_millis(1)));
        assert!(b.admit_reply(&fresh, b"block a", 16_600, gone));
        // The 64 newest blocks are kept: the oldest goes for a 65th.
        let c = ChainBudget::new(41_500);
        for _ in 0..10 {
            assert!(c.admit_reply(&one, &[0], 16_600, t));
        }
        for n in 1..=REPLY_CAP_BLOCKS as u8 {
            assert!(c.admit_reply(&one, &[n], 16_600, t));
        }
        assert!(c.admit_reply(&one, &[0], 16_600, t), "the oldest block was forgotten");
    }

    /// At one peer too: an answer without the floor waits for a forward
    /// waiting at its peer, and an own list waits for its peer's share,
    /// ahead of the forwards to that peer: one message at a time on each
    /// connection. A block waits for the whole only.
    #[test]
    fn at_a_peer_own_publishes_wait_for_its_share_and_answers_for_forwards() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let (p, q) = (PeerId::random(), PeerId::random());
        // q's answer has the floor, and leaves 34,000 owed in all; once
        // nothing is, a forward leaves p owing 17,000, 0.68 s of its share.
        let (has_floor, without) = (b.answer_turn(&q), b.answer_turn(&p));
        assert_eq!(b.ask_answer(&has_floor, 34_000, t), Duration::ZERO);
        let t = t + Duration::from_millis(340);
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        assert!(!b.ask(&p, 1, Class::Forward, t).is_zero());
        // p's answer, second in the floor's line, goes after the forward.
        let (mut answer, mut forward) = (Some(t), Some(t));
        let mut went = Vec::new();
        while let Some(at) = [answer, forward].into_iter().flatten().min() {
            if answer == Some(at) {
                let w = b.ask_answer(&without, 1_000, at);
                answer = if w.is_zero() {
                    went.push("answer");
                    None
                } else {
                    Some(at + w)
                };
            } else {
                let w = b.ask(&p, 1_000, Class::Forward, at);
                forward = if w.is_zero() {
                    went.push("forward");
                    None
                } else {
                    Some(at + w)
                };
            }
        }
        assert_eq!(went, ["forward", "answer"]);
        // p owes a message again; once nothing is owed in all, an own list
        // to p waits for p's share too, and holds back the forward to p; a
        // block to p waits for the whole only.
        let t = t + Duration::from_secs(2);
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        let t = t + Duration::from_millis(200);
        let w = b.ask(&p, 16_384, Class::OwnItem, t);
        assert!((secs(w) - 0.48).abs() < 1e-6, "{w:?}");
        assert!(!b.ask(&p, 1_000, Class::Forward, t + w + MS).is_zero());
        assert_eq!(b.ask(&p, 16_384, Class::OwnItem, t + w + MS), Duration::ZERO);
        let t = t + Duration::from_secs(2);
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        // 0.4 s on: nothing owed in all, 7,000 still at p.
        let t = t + Duration::from_millis(400);
        assert!(!b.ask(&p, 1_000, Class::Forward, t).is_zero());
        assert_eq!(b.ask(&p, 16_384, Class::ForwardBlock, t), Duration::ZERO);
    }

    /// Answers keep a floor ahead of forwards: with forwards always waiting,
    /// a quarter of the budget goes to answers, no more though two peers
    /// ask for them.
    #[test]
    fn answers_keep_a_floor_while_forwards_wait() {
        let rate = 100_000.0;
        let b = ChainBudget::new(rate as u64);
        let t = Instant::now();
        let forwarders: Vec<PeerId> = (0..8).map(|_| PeerId::random()).collect();
        let askers = [PeerId::random(), PeerId::random()];
        let (mut forwarded, mut answered) = (0usize, 0usize);
        // 20 s in steps of 5 ms: each forwarder and asker asks every step.
        for step in 0..4_000u32 {
            let now = t + 5 * MS * step;
            for f in &forwarders {
                if b.ask(f, 4_000, Class::Forward, now).is_zero() {
                    forwarded += 4_000;
                }
            }
            for a in &askers {
                if b.ask(a, 4_000, Class::Answer, now).is_zero() {
                    answered += 4_000;
                }
            }
        }
        let (forwarded, answered) = (forwarded as f64 / 20.0, answered as f64 / 20.0);
        assert!((0.2 * rate..=0.3 * rate).contains(&answered), "answers {answered:.0} B/s");
        assert!(forwarded + answered <= 1.05 * rate, "{forwarded:.0} + {answered:.0} B/s");
    }

    /// A peer's answers are written one at a time, in the order they
    /// started; another peer's wait for no turn of p's.
    #[test]
    fn a_peers_answers_take_turns() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let (p, q) = (PeerId::random(), PeerId::random());
        let first = b.answer_turn(&p);
        let second = b.answer_turn(&p);
        let other = b.answer_turn(&q);
        assert_eq!(b.ask_answer(&second, 1_000, t), TURN_POLL);
        assert_eq!(b.ask_answer(&first, 1_000, t), Duration::ZERO);
        assert_ne!(b.ask_answer(&other, 1_000, t), TURN_POLL);
        // Once the first is done, the second goes when p's share allows.
        drop(first);
        assert_eq!(b.ask_answer(&second, 1_000, t + 50 * MS), Duration::ZERO);
        drop((second, other));
        let s = b.state.lock().unwrap();
        assert!(s.answers.is_empty() && s.floor_line.is_empty());
    }

    /// A short answer waits for no share of its peer: behind a chunk of an
    /// answer to the same peer, which leaves that peer 16,384 bytes owed
    /// (0.66 s of its share), it waits only for the budget as a whole
    /// (the same bytes, 0.16 s: a level full at the start begins empty),
    /// and its bytes count against the peer.
    #[test]
    fn a_short_answer_waits_for_no_share_of_its_peer() {
        // 100,000 B/s: a peer's share and the floor 25,000 B/s.
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let p = PeerId::random();
        assert_eq!(b.ask(&p, 16_384, Class::Answer, t), Duration::ZERO);
        let short = b.short_turn(&p);
        let w = b.ask_answer(&short, 255, t);
        assert!((secs(w) - 0.16384).abs() < 1e-6, "{w:?}");
        assert_eq!(b.ask_answer(&short, 255, t + w), Duration::ZERO);
        // p owes the chunk and the short answer, less 0.16 s of its share.
        let w = b.ask(&p, 1_000, Class::OwnItem, t + w);
        assert!((secs(w) - (16_384.0 + 255.0 - 4_096.0) / 25_000.0).abs() < 1e-6, "{w:?}");
    }

    /// What the answer with the floor, short answers and forwarded lists
    /// each get, event by event, every send asking again when it is told:
    /// bytes a second over a run of 60 s at 100,000 B/s, 120 s at 20,000 and
    /// 1,200 s at 2,500, where one chunk takes 26 s at the floor. The
    /// head's first chunk goes before anything waits, so it isn't counted. `askers` peers each want a short answer of 255
    /// bytes `per_sec` times a second (the head's own peer, if
    /// `from_head`); with `lists`, eight peers' forwards always wait.
    fn floor_split(rate: u64, lists: bool, askers: usize, per_sec: f64, from_head: bool) -> (f64, f64, f64) {
        // At the onion host's least, through the Tor ceiling.
        let b = if rate == HOME_ONION_LEAST_BYTES_PER_SEC {
            let b = ChainBudget::home_onion();
            b.set_ceiling(Some(rate));
            b
        } else {
            ChainBudget::new(rate)
        };
        let t0 = Instant::now();
        let run = Duration::from_secs(match rate {
            100_000.. => 60,
            20_000.. => 120,
            _ => 1_200,
        });
        let end = t0 + run;
        let forwarders: Vec<PeerId> = if lists { (0..8).map(|_| PeerId::random()).collect() } else { Vec::new() };
        let head_peer = PeerId::random();
        let head = b.answer_turn(&head_peer);
        let shorts: Vec<PeerId> = (0..askers).map(|_| if from_head { head_peer } else { PeerId::random() }).collect();
        let f = forwarders.len();
        let mut next: Vec<Instant> = vec![t0; f + 1 + askers];
        // Each asker's short answer in flight, a new one each time.
        let mut turns: Vec<Option<AnswerTurn>> = (0..askers).map(|_| None).collect();
        let (mut listed, mut headed, mut shorted) = (0usize, 0usize, 0usize);
        loop {
            let (i, at) = next.iter().copied().enumerate().min_by_key(|(_, t)| *t).unwrap();
            if at >= end {
                break;
            }
            next[i] = if i < f {
                let w = b.ask(&forwarders[i], 4_000, Class::Forward, at);
                listed += if w.is_zero() { 4_000 } else { 0 };
                at + w.max(Duration::from_micros(1))
            } else if i == f {
                let w = b.ask_answer(&head, 16_384, at);
                headed += if w.is_zero() { 16_384 } else { 0 };
                at + w.max(Duration::from_micros(1))
            } else {
                let k = i - f - 1;
                let turn = turns[k].get_or_insert_with(|| b.short_turn(&shorts[k]));
                let w = b.ask_answer(turn, 255, at);
                if w.is_zero() {
                    shorted += 255;
                    turns[k] = None;
                    at + Duration::from_secs_f64(1.0 / per_sec)
                } else {
                    at + w
                }
            };
        }
        let s = run.as_secs_f64();
        (headed.saturating_sub(16_384) as f64 / s, shorted as f64 / s, listed as f64 / s)
    }

    /// The floor is split: the answer with the floor keeps at least half of
    /// it however many short answers come, from other peers or its own;
    /// short answers from many peers asking far more than half get half,
    /// and none starve;
    /// the two together stay within the floor; and lists still flow. At a
    /// home's 20,000 B/s two peers asking ten times a second took the whole
    /// floor from the head, and at 2,500 B/s, the Tor ceiling's least for
    /// an onion host, one peer asking twice a second.
    #[test]
    fn the_floor_is_split_between_its_answer_and_short_answers() {
        // (rate, lists flooding, askers, each asking a second, from the
        // head's own peer, asking far more than half the floor)
        let cases: [(u64, bool, usize, f64, bool, bool); 11] = [
            (100_000, true, 0, 0.0, false, false),
            (100_000, false, 4, 10.0, false, false),
            (100_000, true, 4, 10.0, false, false),
            (100_000, true, 16, 10.0, false, true),
            (100_000, true, 1, 98.0, false, true),
            // One peer's short answers go one at a time: it asks far more,
            // and gets what one at a time under a flood of lists carries.
            (100_000, true, 4, 98.0, true, false),
            (20_000, true, 1, 10.0, false, false),
            (20_000, true, 2, 10.0, false, false),
            (20_000, false, 2, 10.0, false, false),
            (2_500, true, 1, 2.0, false, false),
            (2_500, true, 1, 2.0, true, false),
        ];
        // Every case is run and every miss told, so a starved head shows at
        // the least as well as at 100,000 B/s.
        let mut missed = Vec::new();
        for (rate, lists, askers, per_sec, from_head, far_over) in cases {
            let (head, shorts, listed) = floor_split(rate, lists, askers, per_sec, from_head);
            let (floor, half) = (rate as f64 / 4.0, rate as f64 / 8.0);
            let case = format!("{rate} B/s, lists {lists}, {askers} x {per_sec}/s, from the head's peer {from_head}");
            let case = format!("{case}: head {head:.0}, shorts {shorts:.0}, lists {listed:.0}");
            // Each asker waits at most a list and a chunk of the head's
            // answer at the budget's rate, the messages ahead of it.
            let each = 1.0 / per_sec.max(1e-9) + (4_000.0 + 16_384.0) / rate as f64;
            let checks = [
                ("the head keeps half", head >= 0.95 * half),
                ("the head alone keeps the floor", askers > 0 || head >= 0.93 * floor),
                ("shorts within half", shorts <= 1.01 * half + 255.0),
                ("within the floor", head + shorts <= 1.01 * floor + 255.0),
                ("shorts asking far more get half", !far_over || shorts >= 0.95 * half),
                ("shorts never starve", askers == 0 || shorts >= 0.8 * askers as f64 * 255.0 / each),
                ("lists flow", !lists || listed >= 0.5 * rate as f64),
            ];
            for (what, held) in checks {
                if !held {
                    missed.push(format!("{what}: {case}"));
                }
            }
        }
        assert!(missed.is_empty(), "{missed:#?}");
    }

    /// Short answers take the short answers' level in turn, one a peer at a
    /// time: greedy peers that each keep five short answers waiting, a new
    /// one 10 ms after each is written, take no more than their turns from
    /// an honest peer that asks once a second and loses every tie. Its
    /// wait stays within about one short answer's time a peer, at the short
    /// answers' rate (half the floor: an eighth of the budget at home).
    /// Without the line it got
    /// nothing in 300 s.
    #[test]
    fn short_answers_take_turns_so_a_greedy_peer_starves_no_one() {
        for (rate, greedy) in [(100_000u64, 4usize), (20_000, 4), (2_500, 2)] {
            let b = ChainBudget::new(rate);
            let t0 = Instant::now();
            let end = t0 + Duration::from_secs(300);
            let peers: Vec<PeerId> = (0..greedy).map(|_| PeerId::random()).collect();
            // Each greedy peer's five, and when each next asks.
            let mut held: Vec<Vec<(AnswerTurn, Instant)>> =
                peers.iter().map(|p| (0..5).map(|_| (b.short_turn(p), t0)).collect()).collect();
            let honest = PeerId::random();
            let (mut mine, mut asked, mut longest, mut answered) = (None, t0, Duration::ZERO, 0u32);
            let mut next_honest = t0;
            loop {
                // The earliest ask; on a tie the greedy go first.
                let greedy_next = held.iter().flatten().map(|(_, at)| *at).min().unwrap();
                let at = greedy_next.min(next_honest);
                if at >= end {
                    break;
                }
                if greedy_next <= next_honest {
                    let (g, k) = held
                        .iter()
                        .enumerate()
                        .flat_map(|(g, v)| v.iter().enumerate().map(move |(k, (_, a))| (g, k, *a)))
                        .filter(|(_, _, a)| *a == at)
                        .map(|(g, k, _)| (g, k))
                        .next()
                        .unwrap();
                    let w = b.ask_answer(&held[g][k].0, 255, at);
                    if w.is_zero() {
                        held[g][k] = (b.short_turn(&peers[g]), at + Duration::from_millis(10));
                    } else {
                        held[g][k].1 = at + w;
                    }
                } else {
                    let turn = mine.get_or_insert_with(|| {
                        asked = at;
                        b.short_turn(&honest)
                    });
                    let w = b.ask_answer(turn, 255, at);
                    if w.is_zero() {
                        longest = longest.max(at - asked);
                        answered += 1;
                        mine = None;
                        next_honest = at + Duration::from_secs(1);
                    } else {
                        next_honest = at + w;
                    }
                }
            }
            // One short answer's time at the short answers' rate a peer,
            // the greedy and the honest one, with room for the polls.
            let one = 255.0 / (rate as f64 / 8.0);
            let bound = Duration::from_secs_f64((greedy + 1) as f64 * one * 1.5) + TURN_POLL;
            let fair = 0.9 * 300.0 / (1.0 + bound.as_secs_f64());
            assert!(f64::from(answered) >= fair, "{rate} B/s: the honest peer got {answered} answers in 300 s");
            assert!(longest <= bound, "{rate} B/s: the honest peer waited {longest:?}, past {bound:?}");
        }
    }

    /// A short answer that waits in the line asks again about when its turn
    /// comes, one short answer's time at the short rate for each one ahead
    /// of the one before it, at most every TURN_POLL: the one right behind
    /// the first asks again at once, the ones far back seldom.
    #[test]
    fn a_short_answer_far_back_in_the_line_asks_again_less_often() {
        // 100,000 B/s: the short answers' rate 12,500 B/s, 20.4 ms for 255.
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let turns: Vec<AnswerTurn> = (0..5).map(|_| b.short_turn(&PeerId::random())).collect();
        // The first goes and, still held, stays the line's first.
        assert_eq!(b.ask_answer(&turns[0], 255, t), Duration::ZERO);
        let waits: Vec<Duration> = turns[1..].iter().map(|turn| b.ask_answer(turn, 255, t)).collect();
        let one = 255.0 / 12_500.0;
        assert_eq!(waits[0], MIN_WAIT, "{waits:?}");
        assert!((secs(waits[1]) - one).abs() < 1e-6, "{waits:?}");
        assert!((secs(waits[2]) - 2.0 * one).abs() < 1e-6, "{waits:?}");
        assert_eq!(waits[3], TURN_POLL, "{waits:?}");
        // A second short answer of a peer in the line waits behind the
        // whole line.
        let behind = b.short_turn(&turns[1].peer);
        assert_eq!(b.ask_answer(&behind, 255, t), TURN_POLL);
    }

    /// The floor goes to one answer at a time, in the order their turns
    /// came, while forwards always wait: the first gets the floor's rate,
    /// the second nothing until the first is done, then the floor.
    #[test]
    fn the_floor_goes_to_answers_in_turn() {
        let rate = 100_000.0;
        let b = ChainBudget::new(rate as u64);
        let t = Instant::now();
        let forwarders: Vec<PeerId> = (0..8).map(|_| PeerId::random()).collect();
        let (p, q) = (PeerId::random(), PeerId::random());
        let mut first = Some(b.answer_turn(&p));
        let second = b.answer_turn(&q);
        let (mut sent_first, mut sent_second, mut second_before) = (0usize, 0usize, 0usize);
        // 20 s in steps of 5 ms; the first answer is 100,000 bytes.
        for step in 0..4_000u32 {
            let now = t + 5 * MS * step;
            for f in &forwarders {
                let _ = b.ask(f, 4_000, Class::Forward, now);
            }
            if let Some(turn) = &first {
                if b.ask_answer(turn, 4_000, now).is_zero() {
                    sent_first += 4_000;
                    if sent_first >= 100_000 {
                        first = None;
                        second_before = sent_second;
                    }
                }
            }
            if b.ask_answer(&second, 4_000, now).is_zero() {
                sent_second += 4_000;
            }
        }
        assert!(first.is_none(), "the first answer got {sent_first} bytes in 20 s");
        assert_eq!(second_before, 0, "the second got {second_before} bytes while the first had the floor");
        // 100,000 at a quarter of the rate: 4 s; then the second, at it.
        assert!(sent_second as f64 >= 0.25 * rate * 14.0, "the second got {sent_second} bytes");
    }

    /// A send that waits for its peer's share holds back the sends behind it
    /// at its peer only, not all peers together for as long: once nothing
    /// is owed in all, a list to another peer goes though an own list to p
    /// still waits for p's share.
    #[test]
    fn a_send_waiting_for_its_peer_leaves_the_budget_to_others() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let (p, q) = (PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        // 0.1 s on, 7,000 owed in all (0.07 s) and 14,500 at p (0.58 s).
        let t = t + Duration::from_millis(100);
        let w = b.ask(&p, 1_000, Class::OwnItem, t);
        assert!((secs(w) - 0.58).abs() < 1e-6, "{w:?}");
        // It holds back the whole only for its 0.07 s and the slack.
        let later = t + Duration::from_millis(70) + WAIT_SLACK + MS;
        assert_eq!(b.ask(&q, 1_000, Class::Forward, later), Duration::ZERO);
    }

    /// Each connection gets one message at a time, at any rate: after a
    /// pause just short of a peer level's fill time on a rack, one message
    /// to the peer goes at once and the next waits its bytes at the peer's
    /// quarter.
    #[test]
    fn one_message_at_a_time_to_a_peer_at_any_rate() {
        const M: usize = 17_000;
        let b = ChainBudget::new(1_048_576);
        let p = PeerId::random();
        let t = Instant::now() + Duration::from_secs(10);
        assert_eq!(b.ask(&p, M, Class::Forward, t), Duration::ZERO);
        let t = t + Duration::from_millis(180);
        assert_eq!(b.ask(&p, M, Class::Forward, t), Duration::ZERO);
        let w = b.ask(&p, M, Class::Forward, t);
        assert!((secs(w) - 4.0 * M as f64 / 1_048_576.0).abs() < 1e-6, "{w:?}");
    }

    /// A waiting send that never asks again holds those behind it back for
    /// its wait and the slack only.
    #[test]
    fn a_send_that_never_comes_back_holds_no_one_back_for_long() {
        let b = ChainBudget::new(100_000);
        let t = Instant::now();
        let (p, q, r) = (PeerId::random(), PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 34_000, Class::Forward, t), Duration::ZERO);
        // An own block to r waits 0.34 s for the whole, and never asks again.
        let w = b.ask(&r, 16_384, Class::OwnBlock, t);
        assert!((secs(w) - 0.34).abs() < 1e-6, "{w:?}");
        assert!(!b.ask(&q, 1_000, Class::Forward, t + w + MS).is_zero());
        assert_eq!(b.ask(&q, 1_000, Class::Forward, t + w + WAIT_SLACK + MS), Duration::ZERO);
    }

    /// A ceiling takes the running rate down at once, for every clone: all
    /// peers together and each peer's quarter. Lifting it gives the rate
    /// back.
    #[test]
    fn a_ceiling_lowers_the_rate_at_once_and_lifting_it_restores_it() {
        // A list to p leaves 17,000 owed in all and at p: how long q waits
        // for the whole, and p for its share.
        let waits = |b: &ChainBudget, t: Instant| {
            let (p, q) = (PeerId::random(), PeerId::random());
            assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
            (secs(b.ask(&q, 1_000, Class::Forward, t)), secs(b.ask(&p, 1_000, Class::OwnItem, t)))
        };
        let close = |(w0, w1): (f64, f64), (x, y): (f64, f64)| (w0 - x).abs() < 1e-6 && (w1 - y).abs() < 1e-6;
        let b = ChainBudget::home_onion();
        let clone = b.clone();
        b.set_ceiling(Some(10_000));
        assert_eq!((clone.running_bytes_per_sec(), clone.per_peer_bytes_per_sec()), (10_000, 2_500));
        assert_eq!(clone.bytes_per_sec(), HOME_ONION_BYTES_PER_SEC);
        let t = Instant::now();
        // 1.7 s at 10,000 B/s, 6.8 s at 2,500.
        let w = waits(&clone, t);
        assert!(close(w, (1.7, 6.8)), "{w:?}");
        // Lifted: 0.85 s at 20,000 B/s, 3.4 s at 5,000.
        clone.set_ceiling(None);
        assert_eq!((b.running_bytes_per_sec(), b.per_peer_bytes_per_sec()), (20_000, 5_000));
        let w = waits(&b, t + Duration::from_secs(10));
        assert!(close(w, (0.85, 3.4)), "{w:?}");
    }

    /// A ceiling never takes a budget below its least nor above its rate. A
    /// home's two shares have their least; a budget given none keeps its
    /// rate under any ceiling.
    #[test]
    fn a_ceiling_stays_between_the_least_and_the_rate() {
        let onion = ChainBudget::home_onion();
        assert_eq!(onion.least_bytes_per_sec(), HOME_ONION_LEAST_BYTES_PER_SEC);
        for (ceiling, running) in [(100, 2_500), (2_500, 2_500), (12_345, 12_345), (1_000_000, 20_000)] {
            onion.set_ceiling(Some(ceiling));
            assert_eq!(onion.running_bytes_per_sec(), running, "a ceiling of {ceiling}");
        }
        let session = ChainBudget::home_session();
        session.set_ceiling(Some(0));
        assert_eq!(session.running_bytes_per_sec(), HOME_SESSION_LEAST_BYTES_PER_SEC);
        let plain = ChainBudget::new(80_000);
        plain.set_ceiling(Some(1));
        assert_eq!((plain.least_bytes_per_sec(), plain.running_bytes_per_sec()), (80_000, 80_000));
        assert_eq!(ChainBudget::new(80_000).with_least(1_000_000).least_bytes_per_sec(), 80_000);
    }

    /// The answers' floor and the largest answer follow the running rate,
    /// and the largest answer is never less than one block: at the onion
    /// host's least, 2,500 B/s, the floor is 625 B/s and an answer at most
    /// 28,125 bytes, so a list of one block goes and a list of two does not;
    /// at the session host's least, 1,250 B/s, the floor writes 14,062
    /// bytes in the time, and the limit is still one block.
    #[test]
    fn the_largest_answer_follows_the_running_rate_and_holds_a_block() {
        let b = ChainBudget::home_onion();
        assert_eq!((b.floor_bytes_per_sec(), b.answer_bytes_limit()), (5_000, 225_000));
        b.set_ceiling(Some(10_000));
        assert_eq!((b.floor_bytes_per_sec(), b.answer_bytes_limit()), (2_500, 112_500));
        b.set_ceiling(Some(HOME_ONION_LEAST_BYTES_PER_SEC));
        assert_eq!((b.floor_bytes_per_sec(), b.answer_bytes_limit()), (625, 28_125));
        let block = vec![0u8; super::super::MAX_BLOCK_BYTES];
        let one = super::super::encode_list(std::slice::from_ref(&block)).len();
        assert_eq!(one, ONE_BLOCK_ANSWER_BYTES);
        assert!(one <= b.answer_bytes_limit());
        assert!(super::super::encode_list(&[block.clone(), block]).len() > b.answer_bytes_limit());
        let session = ChainBudget::home_session();
        session.set_ceiling(Some(HOME_SESSION_LEAST_BYTES_PER_SEC));
        assert_eq!(session.answer_bytes_limit(), ONE_BLOCK_ANSWER_BYTES);
        assert_eq!(ChainBudget::new(80_000).answer_bytes_limit(), 900_000);
    }

    /// Under a ceiling at its least, a one-host home (both shares as one
    /// budget) still sends its own item first: an own list asked last,
    /// behind forwarded lists and answers all waiting, goes before them.
    #[test]
    fn under_a_ceiling_an_own_item_goes_ahead_of_forwards_and_answers() {
        let least = HOME_ONION_LEAST_BYTES_PER_SEC + HOME_SESSION_LEAST_BYTES_PER_SEC;
        let b = ChainBudget::new(HOME_BYTES_PER_SEC).with_least(least);
        b.set_ceiling(Some(least));
        let t = Instant::now();
        let p: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        // A list to p[4] leaves 4,000 owed in all.
        assert_eq!(b.ask(&p[4], 4_000, Class::Forward, t), Duration::ZERO);
        let sends = [
            (p[0], 1_000, Class::Forward),
            (p[1], 1_000, Class::Answer),
            (p[2], 1_000, Class::Forward),
            (p[3], 1_000, Class::OwnItem),
        ];
        assert_eq!(order_of(&b, t, &sends)[0], 3);
    }

    /// A ceiling that changes pays the time before it at the rates before
    /// it: 17,000 owed at 2,500 B/s, lifted 0.1 s later (250 paid), leaves
    /// 16,750 at 20,000 B/s, so a send 0.85 s after the list still waits
    /// about 0.0875 s.
    #[test]
    fn a_ceiling_change_pays_the_time_before_it_at_the_old_rate() {
        let b = ChainBudget::home_onion();
        let t = Instant::now() + Duration::from_secs(10);
        b.set_ceiling_at(Some(2_500), t);
        let (p, q) = (PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 17_000, Class::Forward, t), Duration::ZERO);
        b.set_ceiling_at(None, t + Duration::from_millis(100));
        let w = b.ask(&q, 1_000, Class::Forward, t + Duration::from_millis(850));
        assert!((secs(w) - 0.0875).abs() < 1e-6, "{w:?}");
        // At p's share too: 16,750 left at 625 B/s became 16,975 at 5,000.
        let w = b.ask(&p, 1_000, Class::OwnItem, t + Duration::from_millis(850));
        assert!((secs(w) - (17_000.0 - 62.5 - 3_750.0) / 5_000.0).abs() < 1e-6, "{w:?}");
    }

    /// A budget's least is the budget's, not a handle's: a clone taken
    /// before it was set keeps the budget above it under any ceiling.
    #[test]
    fn a_clone_taken_before_the_least_keeps_it() {
        let b = ChainBudget::new(20_000);
        let early = b.clone();
        let b = b.with_least(2_500);
        early.set_ceiling(Some(100));
        assert_eq!((early.least_bytes_per_sec(), b.running_bytes_per_sec()), (2_500, 2_500));
        assert_eq!(early.answer_bytes_limit(), b.answer_bytes_limit());
    }

    /// The send hook hears of every send as it goes, gossip and answers
    /// alike, once, with its peer and bytes; never of one that waits.
    #[test]
    fn the_send_hook_hears_each_send_that_goes() {
        let b = ChainBudget::new(100_000);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let h = heard.clone();
        b.clone().set_on_send(move |peer, bytes| h.lock().unwrap().push((*peer, bytes)));
        let t = Instant::now();
        let (p, q, r) = (PeerId::random(), PeerId::random(), PeerId::random());
        assert_eq!(b.ask_gossip(&p, 17_000, Class::Forward, t), Duration::ZERO);
        // Waits, all of them: nothing heard.
        assert!(!b.ask_gossip(&p, 1_000, Class::OwnItem, t).is_zero());
        let turn = b.answer_turn(&q);
        assert!(!b.ask_answer(&turn, 1_000, t).is_zero());
        let short = b.short_turn(&r);
        assert!(!b.ask_answer(&short, 200, t).is_zero());
        assert_eq!(heard.lock().unwrap().len(), 1);
        assert_eq!(b.ask_answer(&turn, 1_000, t + Duration::from_secs(10)), Duration::ZERO);
        assert_eq!(b.ask_answer(&short, 200, t + Duration::from_secs(20)), Duration::ZERO);
        assert_eq!(*heard.lock().unwrap(), [(p, 17_000), (q, 1_000), (r, 200)]);
    }

    /// At its bound, with the idle shares gone, the budget drops the least
    /// recently used share of a peer not connected, and only when every
    /// peer is connected the least recently used of all.
    #[test]
    fn at_its_bound_the_budget_drops_a_disconnected_peers_share_first() {
        let t = Instant::now();
        let (old, mid, new) = (PeerId::random(), PeerId::random(), PeerId::random());
        let shares = || {
            let mut peers = HashMap::new();
            for (i, p) in [old, mid, new].into_iter().enumerate() {
                peers.insert(p, Level::new(0.0, t + Duration::from_secs(i as u64)));
            }
            peers
        };
        let mut peers = shares();
        evict_one(&mut peers, &HashSet::from([old, new]));
        assert!(!peers.contains_key(&mid) && peers.len() == 2, "the one not connected goes first");
        let mut peers = shares();
        evict_one(&mut peers, &HashSet::from([old, mid, new]));
        assert!(!peers.contains_key(&old) && peers.len() == 2, "all connected: the least recently used");
        let mut peers = shares();
        evict_one(&mut peers, &HashSet::new());
        assert!(!peers.contains_key(&old), "none told: the least recently used");
    }

    /// A home's budget is a quarter of a 1 Mbit/s uplink, in two shares
    /// that a rack's budget leaves as they were: each gives a quarter to a
    /// peer and a quarter to the answers' floor. A rack's is larger.
    #[test]
    fn the_home_budget_fits_a_slow_tor_uplink() {
        let (session, onion) = (ChainBudget::home_session(), ChainBudget::home_onion());
        assert_eq!(session.bytes_per_sec() + onion.bytes_per_sec(), HOME_BYTES_PER_SEC);
        const { assert!(HOME_BYTES_PER_SEC <= HOME_UPLINK / 4) };
        // Two budgets, never one pool.
        assert!(!session.same_as(&onion) && !ChainBudget::home_onion().same_as(&onion));
        assert!(ChainBudget::rack().bytes_per_sec() > 30 * onion.bytes_per_sec());
        let shares = |b: &ChainBudget| (b.bytes_per_sec(), b.per_peer_bytes_per_sec(), b.floor_bytes_per_sec());
        assert_eq!(shares(&onion), (20_000, 5_000, 5_000));
        assert_eq!(shares(&session), (6_250, 1_562, 1_562));
        assert_eq!(shares(&ChainBudget::new(100_000)), (100_000, 25_000, 25_000));
        // The largest answer: what the floor writes in the answer time.
        assert_eq!(onion.answer_bytes_limit(), 225_000);
    }

    /// P53 8.7: a rack's chain budget R is two-thirds of its measured
    /// uplink and never below 16 MiB/s, with at most 128 KiB/s to any one
    /// peer; no measurement gives the floor. P53 has no vectors for this:
    /// the cases are written from 8.7's text, at the floor's edge and at 1
    /// and 10 Gbit/s.
    #[test]
    fn p53_8_7_a_racks_budget_is_two_thirds_of_its_uplink_never_below_the_floor() {
        const FLOOR: u64 = 16 * 1024 * 1024;
        assert_eq!((RACK_FLOOR_BYTES_PER_SEC, RACK_PER_PEER_BYTES_PER_SEC), (FLOOR, 128 * 1024));
        for (uplink, rate) in [
            (None, FLOOR),
            (Some(1), FLOOR),
            // 200 Mbit/s, the least a rack on the list should have:
            // two-thirds is 16,666,666, under the floor.
            (Some(25_000_000), FLOOR),
            // The uplink whose two-thirds is the floor, then 3 bytes more.
            (Some(25_165_824), FLOOR),
            (Some(25_165_827), FLOOR + 2),
            // 1 Gbit/s and 10 Gbit/s.
            (Some(125_000_000), 83_333_333),
            (Some(1_250_000_000), 833_333_333),
        ] {
            let b = ChainBudget::rack_for_uplink(uplink);
            assert_eq!(b.bytes_per_sec(), rate, "{uplink:?}");
            // 128 KiB/s a peer at every uplink, and the answers' floor no
            // more than that: an answer goes to one peer. So the largest
            // answer is 128 KiB/s for 45 s, about 5.9 MB, at any uplink, and
            // the short answers get half the floor, 64 KiB/s.
            assert_eq!(b.per_peer_bytes_per_sec(), 131_072, "{uplink:?}");
            assert_eq!(b.floor_bytes_per_sec(), 131_072, "{uplink:?}");
            assert_eq!(b.answer_bytes_limit(), 131_072 * 45, "{uplink:?}");
            // And the budget paces at them: after a message, the next to
            // another peer waits its bytes at R, the next to the same peer
            // at 128 KiB/s.
            let t = Instant::now() + Duration::from_secs(10);
            let (p, q) = (PeerId::random(), PeerId::random());
            const BIG: usize = 4_000_000;
            assert_eq!(b.ask(&p, BIG, Class::Forward, t), Duration::ZERO);
            let w = b.ask(&q, 1, Class::Forward, t);
            assert!((secs(w) - BIG as f64 / rate as f64).abs() < 1e-6, "{uplink:?}: {w:?}");
            let w = b.ask(&p, 1, Class::Forward, t + Duration::from_secs(1));
            assert!((secs(w) - (BIG as f64 / 131_072.0 - 1.0)).abs() < 1e-6, "{uplink:?}: {w:?}");
        }
        assert_eq!(ChainBudget::rack().bytes_per_sec(), FLOOR);
        // No overflow at the largest uplink a u64 holds.
        assert!(ChainBudget::rack_for_uplink(Some(u64::MAX)).bytes_per_sec() > 1 << 62);
    }
}
