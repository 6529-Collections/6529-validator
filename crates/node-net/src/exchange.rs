//! Peer exchange (the peer-to-peer release, step 2): a host's own signed
//! record, its `/6529/validator/1/peers` answers, and its asks. The records
//! themselves are [`crate::records`]; the own record's machine is
//! [`crate::sm::own_record`].
//!
//! A home's onion host, a rack and a devnet node take part. A home's
//! session host never does: it refuses every `/peers` request, asks none,
//! and has no record. A home Bootstrap takes no part in this step. The node
//! is never involved: node-net answers from its own state, and nothing here
//! reaches the node.
//!
//! **Roles.** A rack or a devnet node with the relay service on
//! (`p2p.relay_service`) has the relay role: it introduces new validators.
//! A home's onion host and any other rack have none.
//!
//! **Who is answered** ([`may_answer`]):
//! - by a host with the relay role: any peer connected on this network;
//! - by any other: a peer this host dialed (its redial plan's targets, not
//!   those carried from the chain before), or a peer that came in and made
//!   a useful delivery while connected for [`USEFUL_AFTER`]. A useful
//!   delivery is a gossip message this host accepted with that peer as the
//!   first to relay it here (gossipsub hands a host each message once, from
//!   the first peer that relays it). It is counted per host, so it says
//!   nothing of the other host at a home.
//!
//! Everyone else gets [`Answer::Refused`], as does anyone past the limits
//! ([`AnswerLimit`]). A peer is fresh while it came in less than
//! [`USEFUL_AFTER`] ago and this host didn't dial it. Peer IDs cost
//! nothing, so throwaway ones can take only the fresh half, and to reach
//! the kept half they must hold connections, which the host's admission
//! limit prices.
//! - With the relay role (design 4.2, 10 November): one answer to each
//!   asking peer in [`ASKER_ANSWERED_FOR`] (50 minutes, under a home's
//!   shortest hourly ask of 54), so one identity gets about 1.2 answers an
//!   hour; and at most [`RELAY_ANSWER_BYTES_PER_SEC`] of answers, half of
//!   it kept for peers that aren't fresh.
//! - An answer held back and dropped ([`crate::below_votes`]) spends none
//!   of its asker's turns: the turn is given back ([`Exchange::refund`]).
//!   Its bytes are not: the cap refilled while it was held, so giving them
//!   back would count them twice.
//! - Without it: [`ANSWERS_PER_HOUR`] answers an hour, half of them kept
//!   for peers that aren't fresh, and for each peer a bucket of
//!   [`ANSWERS_PER_PEER_BURST`] answers refilled at
//!   [`ANSWERS_PER_PEER_PER_HOUR`] an hour, so a relay's one retry within
//!   [`ASK_SOON`] gets through.
//!
//! **What an answer holds.** Without the relay role, the host's own record
//! only ([`ANSWER`]; step 3, N-L9): nothing of whom it talks to leaves it.
//! With it: its own record, then the hour's sample ([`draw_sample`]):
//! records of peers this host dialed and reached within the hour, drawn
//! once an hour and served to every asker less the asker
//! ([`serve_sample`]), up to [`RELAY_ANSWER`] in all. So neither asking
//! again nor asking from many identities draws more of the book.
//! The own record goes in whatever state, so an `unreachable` or `full`
//! one replaces the `open` copy its holders have. A record from a peer
//! that came in is never handed on. Answers go out below the host's daily
//! votes ([`crate::below_votes`]).
//!
//! **Asking** ([`ask_peers`]): each peer this host dialed, about every
//! [`ASK_EVERY`], [`DIALED_ASKS_AT_ONCE`] asks under way at a time; and
//! with the relay role each peer that came in, as often, [`ASKS_AT_ONCE`]
//! under way at a time, from a random point in their order
//! ([`ask_order`]). A round of asks starts at each check ([`Timings`]) and
//! when an ask ends and frees its slot, at most one round each [`ASK_GAP`].
//! A peer is asked by its ID, so reconnecting doesn't make it due. An ask
//! goes only over a connection open when it is sent, and never dials: a
//! relay that asks a home just as the home lets it go fails at once and
//! doesn't open a connection the home closed again. With
//! the relay role, a peer that came in (a home) whose answer held no record
//! of itself, or whose ask timed out or failed on the way, is asked again
//! within [`ASK_SOON`] (not one that doesn't speak `/peers`: an older
//! release, and not a peer the relay dialed). Without it, never
//! sooner than its hour: a relay holds answers behind its daily votes and
//! drops one held too long, and a home never takes a slow or missing
//! answer as a fault (design 4.2). A home answers the relays it dialed, so
//! its own record reaches them. Each record of an
//! answer goes through [`crate::records::verify`]: one that passes is kept
//! ([`crate::records::RecordStore::take`]: from a peer that came in, only
//! its own record, in a bucket of 16, or a newer copy of a record held
//! from a peer this host dialed), one that doesn't is refused and counted
//! against the sender, as is an answer that isn't one.
//!
//! **The own record** ([`keep_record`]): each look is stepped at once and
//! the signature runs apart, so a withdrawal never waits on a disk write
//! or a signature (design 4.4).

use crate::records::{self, Answer, PeerRecord, RecordStore, Refusal, Roles, Source, Taken, Unsigned};
use crate::sm::own_record::{self as own, Effect, Event, Look, Made, OwnRecord, Reach};
use p2p::{HostHandle, Keypair, Multiaddr, PeerId, SyncProtocol};
use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a peer that came in must be connected, with a useful delivery,
/// before a host without the relay role answers it.
pub const USEFUL_AFTER: Duration = Duration::from_secs(10 * 60);
/// A peer's record is handed on while this host reached it this recently.
pub const REACHED_WITHIN: Duration = Duration::from_secs(3600);
/// Answers a host without the relay role gives in an hour, at most.
pub const ANSWERS_PER_HOUR: usize = 30;
/// Without the relay role, answers one peer gets at once, at most: its token
/// bucket's size.
pub const ANSWERS_PER_PEER_BURST: u64 = 2;
/// Without the relay role, how fast a peer's token bucket refills, answers
/// an hour: one peer can't take the whole hour's.
pub const ANSWERS_PER_PEER_PER_HOUR: u64 = 2;
/// With the relay role, how long after an answer its asker is refused:
/// 50 minutes, under the 54 a home's hourly ask may come after (an hour
/// less up to a tenth), so an honest home's asks are never refused. One
/// identity gets at most one answer every 50 minutes, about 1.2 an hour,
/// so a flood from one identity costs the relay nothing.
pub const ASKER_ANSWERED_FOR: Duration = Duration::from_secs(50 * 60);
/// With the relay role, how often the sample handed out is drawn again:
/// every asker in the hour gets the same one, less itself. The hour is the
/// exchange's own monotonic one, so no step of the protocol clock, forward
/// or back, draws a second sample or freezes the first.
pub const SAMPLE_EVERY: Duration = Duration::from_secs(3600);
/// With the relay role, the stale entries of the askers' order (turns
/// given back) are dropped once they number this many past twice the live
/// ones.
pub const ORDER_SLACK: usize = 1024;
/// With the relay role, the bytes a second of answers, at most: about 10.7
/// full answers a second, 38,000 an hour. Half of it is kept for peers
/// that aren't fresh, and the second it holds can go at once.
pub const RELAY_ANSWER_BYTES_PER_SEC: u64 = 100_000;
/// With the relay role, the askers answered within the hour that are kept,
/// at most: past it a new asker is refused. The bytes and the host's
/// admission limit (a rack's: 21,600 new identities an hour, bursts of 256)
/// keep it from filling.
pub const ASKERS_KEPT: usize = 65_536;
/// Records in an answer without the relay role: the host's own only.
pub const ANSWER: usize = 1;
/// Records in an answer, at most, with the relay role.
pub const RELAY_ANSWER: usize = records::ANSWER_MAX_RECORDS;
/// How often a peer is asked again, spread by up to a tenth.
pub const ASK_EVERY: Duration = Duration::from_secs(3600);
/// How soon a peer whose answer held no record of itself is asked again:
/// a home's onion host has none until its service is reached, a few
/// minutes after it starts and dials the relays.
pub const ASK_SOON: Duration = Duration::from_secs(10 * 60);
/// How long an ask waits for its answer: an answer is at most 16 KiB, over
/// a connection already up.
pub const ASK_WITHIN: Duration = Duration::from_secs(20);
/// Asks of peers that came in under way at once, at most.
pub const ASKS_AT_ONCE: usize = 8;
/// Asks of peers this host dialed under way at once, at most: slots of
/// their own, so peers that came in can't hold them.
pub const DIALED_ASKS_AT_ONCE: usize = 4;
/// The least time between two rounds of asks: an ask that ends frees its
/// slot for the next round at once, but rounds never follow one another
/// faster than this. So a relay starts at most 12 asks a second.
pub const ASK_GAP: Duration = Duration::from_secs(1);
/// Peers no longer connected whose contact is kept, at most.
pub const CONTACTS_GONE_KEPT: usize = 1024;

/// The exchange's timings ([`Timings::default`] in production; tests
/// shorten them).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Timings {
    /// [`USEFUL_AFTER`].
    pub useful_after: Duration,
    /// [`REACHED_WITHIN`].
    pub reached_within: Duration,
    /// [`ASK_EVERY`].
    pub ask_every: Duration,
    /// How often the own record is looked at ([`own::LOOK_EVERY`]).
    pub look_every: Duration,
    /// How often the connected peers are checked for an ask due.
    pub ask_check: Duration,
    /// [`ASK_SOON`].
    pub ask_soon: Duration,
    /// [`ASK_GAP`].
    pub ask_gap: Duration,
    /// [`ASK_WITHIN`].
    pub ask_within: Duration,
    /// How long signing waits before it starts: zero, but for tests that
    /// show a look doesn't wait for a signature.
    pub sign_delay: Duration,
    /// How long an answer is held behind daily votes at most
    /// ([`crate::below_votes::HELD_AT_MOST`]).
    pub held_at_most: Duration,
    /// [`ASKER_ANSWERED_FOR`].
    pub asker_answered_for: Duration,
    /// Without the relay role, the hour of the answer limits: at most
    /// [`ANSWERS_PER_HOUR`] answers in it, each peer's bucket refilled at
    /// [`ANSWERS_PER_PEER_PER_HOUR`] in it. An hour; tests whose relays ask
    /// every second shorten it, so a home answers each ask as a relay's
    /// hourly ask is answered.
    pub answer_hour: Duration,
    /// The address book's tick ([`crate::sm::address_book::TICK_EVERY`]).
    pub book_tick: Duration,
    /// How often the book rotates one outbound peer out.
    pub book_rotate: Duration,
    /// How often the book is asked for another outbound peer.
    pub book_need: Duration,
    /// A home's relay connection's times ([`crate::book::Keeping`]).
    pub book_keeping: crate::book::Keeping,
}

impl Default for Timings {
    fn default() -> Self {
        Timings {
            useful_after: USEFUL_AFTER,
            reached_within: REACHED_WITHIN,
            ask_every: ASK_EVERY,
            look_every: own::LOOK_EVERY,
            ask_check: Duration::from_secs(30),
            ask_soon: ASK_SOON,
            ask_gap: ASK_GAP,
            ask_within: ASK_WITHIN,
            sign_delay: Duration::ZERO,
            held_at_most: crate::below_votes::HELD_AT_MOST,
            asker_answered_for: ASKER_ANSWERED_FOR,
            answer_hour: Duration::from_secs(3600),
            book_tick: Duration::from_secs(crate::sm::address_book::TICK_EVERY),
            book_rotate: Duration::from_secs(3600),
            book_need: Duration::from_secs(30),
            book_keeping: crate::book::Keeping::default(),
        }
    }
}

// ------------------------------------------------------------------- pure

/// A peer's contact with this host, in ms since the exchange began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Contact {
    /// While connected: the host table's count from when it came up (a new
    /// one is a new connection). `None` once it left.
    pub up_seq: Option<u64>,
    /// When the current connection came up.
    pub since_ms: u64,
    /// When it was last seen connected.
    pub last_up_ms: u64,
    /// It made a useful delivery on the current connection.
    pub useful: bool,
}

/// Whether `peer` is answered: this host dialed it; or it is connected and
/// this host has the relay role; or it is connected and has been for
/// `useful_after_ms` with a useful delivery. Pure.
pub fn may_answer(relay: bool, dialed: bool, contact: Option<&Contact>, now_ms: u64, useful_after_ms: u64) -> bool {
    dialed
        || contact.is_some_and(|c| {
            c.up_seq.is_some() && (relay || (c.useful && now_ms.saturating_sub(c.since_ms) >= useful_after_ms))
        })
}

/// Whether a peer was reached within `within_ms`: connected now, or seen
/// connected that recently. Pure.
pub fn reached(contact: Option<&Contact>, now_ms: u64, within_ms: u64) -> bool {
    contact.is_some_and(|c| c.up_seq.is_some() || now_ms.saturating_sub(c.last_up_ms) <= within_ms)
}

/// The answers given.
/// - Without the relay role: those of the last hour, each marked fresh or
///   not, for the hour's limit and its half kept for peers that aren't
///   fresh; and each peer's token bucket ([`ANSWERS_PER_PEER_BURST`],
///   refilled at [`ANSWERS_PER_PEER_PER_HOUR`] an hour). A full bucket
///   isn't kept, so at most the last hour's answerers have one.
/// - With it: the askers answered within the hour, and the bytes left of
///   [`RELAY_ANSWER_BYTES_PER_SEC`], all askers' and the fresh ones'.
#[derive(Clone, Debug, Default)]
pub struct AnswerLimit {
    given: VecDeque<(u64, bool)>,
    /// Thousandths of an answer left, and when last taken from.
    buckets: HashMap<PeerId, (u64, u64)>,
    /// When each asker was last answered, and the same in time order.
    answered: HashMap<PeerId, u64>,
    answered_order: VecDeque<(u64, PeerId)>,
    /// Thousandths of a byte left, all askers' and the fresh ones', and
    /// when that was counted; `None` before the first answer (both full).
    bytes: Option<(u64, u64, u64)>,
    /// How long an asker answered waits for the next answer, in place of
    /// [`ASKER_ANSWERED_FOR`] (tests: [`Timings::asker_answered_for`]).
    answered_for: Option<Duration>,
    /// The hour of [`AnswerLimit::allow`], in place of an hour
    /// ([`Timings::answer_hour`]).
    hour: Option<Duration>,
}

impl AnswerLimit {
    /// With the relay role: whether `peer` is due an answer at `now_ms`, no
    /// answer having gone to it within [`ASKER_ANSWERED_FOR`].
    pub fn asker_due(&mut self, peer: &PeerId, now_ms: u64) -> bool {
        self.forget_askers(now_ms);
        !self.answered.contains_key(peer)
    }

    /// With the relay role: whether an answer of `bytes` to `peer` fits at
    /// `now_ms`, within [`RELAY_ANSWER_BYTES_PER_SEC`] for all askers and
    /// half of it for `fresh` ones (a second of each can go at once). If
    /// so it counts, and `peer` is answered for the hour. Refused while
    /// [`ASKERS_KEPT`] other askers hold a live turn.
    pub fn take_bytes(&mut self, peer: PeerId, now_ms: u64, bytes: usize, fresh: bool) -> bool {
        self.forget_askers(now_ms);
        // The bound is on the live turns: turns given back don't count, so
        // a few identities cycling through dropped answers can't fill it.
        if self.answered.len() >= ASKERS_KEPT && !self.answered.contains_key(&peer) {
            return false;
        }
        // Bytes a second times milliseconds: thousandths of a byte.
        let (rate, fresh_rate) = (RELAY_ANSWER_BYTES_PER_SEC, RELAY_ANSWER_BYTES_PER_SEC / 2);
        let (full, fresh_full) = (rate * 1000, fresh_rate * 1000);
        let (all, kept_fresh, at) = self.bytes.unwrap_or((full, fresh_full, now_ms));
        let dt = now_ms.saturating_sub(at);
        let all = all.saturating_add(dt.saturating_mul(rate)).min(full);
        let left_fresh = kept_fresh.saturating_add(dt.saturating_mul(fresh_rate)).min(fresh_full);
        let need = (bytes as u64).saturating_mul(1000);
        let fits = all >= need && (!fresh || left_fresh >= need);
        let (all, left_fresh) =
            if fits { (all - need, if fresh { left_fresh - need } else { left_fresh }) } else { (all, left_fresh) };
        self.bytes = Some((all, left_fresh, at.max(now_ms)));
        if fits {
            self.answered.insert(peer, now_ms);
            self.answered_order.push_back((now_ms, peer));
        }
        fits
    }

    /// With the relay role: gives back the turn [`AnswerLimit::take_bytes`]
    /// took for an answer that never went (held back and dropped), so its
    /// asker is due again. Never the bytes: the cap went on refilling while
    /// the answer was held, and giving them back would count them twice,
    /// so that askers re-asking through long holds would be bound by how
    /// many are due, not by the cap.
    ///
    /// The turn's entry in the order stays until the order holds
    /// [`ORDER_SLACK`] more than twice the live turns; then the stale ones
    /// go, so the order stays bounded by the live turns.
    pub fn give_back_turn(&mut self, peer: &PeerId, at_ms: u64) {
        if self.answered.get(peer) == Some(&at_ms) {
            self.answered.remove(peer);
        }
        if self.answered_order.len() > 2 * self.answered.len() + ORDER_SLACK {
            let answered = &self.answered;
            self.answered_order.retain(|(t, p)| answered.get(p) == Some(t));
        }
    }

    /// Without the relay role: gives back what [`AnswerLimit::allow`] took
    /// for an answer that never went: the hour's count and the peer's
    /// token.
    pub fn give_back(&mut self, peer: &PeerId, at_ms: u64, fresh: bool) {
        if let Some(i) = self.given.iter().position(|g| *g == (at_ms, fresh)) {
            self.given.remove(i);
        }
        if let Some((left, _)) = self.buckets.get_mut(peer) {
            *left = (*left + 1000).min(ANSWERS_PER_PEER_BURST * 1000);
        }
    }

    /// The limit with an asker waiting `d` between answers in place of
    /// [`ASKER_ANSWERED_FOR`].
    pub fn answering_every(d: Duration) -> Self {
        AnswerLimit { answered_for: Some(d), ..AnswerLimit::default() }
    }

    /// Askers answered [`ASKER_ANSWERED_FOR`] ago or more are forgotten.
    fn forget_askers(&mut self, now_ms: u64) {
        let hour = self.answered_for.unwrap_or(ASKER_ANSWERED_FOR).as_millis() as u64;
        while let Some(&(t, p)) = self.answered_order.front() {
            if now_ms.saturating_sub(t) < hour {
                break;
            }
            self.answered_order.pop_front();
            if self.answered.get(&p) == Some(&t) {
                self.answered.remove(&p);
            }
        }
    }

    /// Whether `peer` may be given an answer at `now_ms`, with at most
    /// `per_hour` in all and at most half of them to `fresh` peers (peers
    /// that came in less than [`USEFUL_AFTER`] ago, not dialed); if so, it
    /// counts.
    pub fn allow(&mut self, peer: PeerId, now_ms: u64, per_hour: usize, fresh: bool) -> bool {
        const ONE: u64 = 1000;
        let hour = self.hour.map_or(3_600_000, |h| (h.as_millis() as u64).max(1));
        let full = ANSWERS_PER_PEER_BURST * ONE;
        while self.given.front().is_some_and(|(t, _)| now_ms.saturating_sub(*t) >= hour) {
            self.given.pop_front();
        }
        if self.given.len() >= per_hour {
            return false;
        }
        if fresh && self.given.iter().filter(|(_, f)| *f).count() >= per_hour / 2 {
            return false;
        }
        let refilled = |(left, at): (u64, u64)| {
            left.saturating_add(now_ms.saturating_sub(at).saturating_mul(ANSWERS_PER_PEER_PER_HOUR * ONE) / hour)
                .min(full)
        };
        self.buckets.retain(|_, b| refilled(*b) < full);
        let left = self.buckets.get(&peer).map_or(full, |b| refilled(*b));
        if left < ONE {
            return false;
        }
        self.buckets.insert(peer, (left - ONE, now_ms));
        self.given.push_back((now_ms, fresh));
        true
    }
}

/// The hour's sample: at random by `seed`, `n` of the peers whose records
/// this host keeps from peers it dialed, that `eligible` allows (dialed and
/// reached within the hour) and that haven't expired at `now`. A record
/// kept from a peer that came in is never among them. Pure.
pub fn draw_sample(
    store: &RecordStore,
    eligible: &dyn Fn(&PeerId) -> bool,
    now: u64,
    n: usize,
    seed: u64,
) -> Vec<PeerId> {
    let mut pool: Vec<PeerId> =
        store.iter().filter(|(p, s)| s.record.expires > now && eligible(p)).map(|(p, _)| *p).collect();
    // Fisher-Yates on a splitmix64 stream: a sample, not the store's order.
    let mut x = seed;
    let mut next = || {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    for i in (1..pool.len()).rev() {
        let j = (next() % (i as u64 + 1)) as usize;
        pool.swap(i, j);
    }
    pool.truncate(n);
    pool
}

/// An answer's records: `own` first (the host's own record), then the
/// newest record kept of each peer of `sample` in its order, less the
/// asker, ones `eligible` no longer allows and ones expired at `now`; `max`
/// in all. Pure.
pub fn serve_sample(
    own: Option<&[u8]>,
    store: &RecordStore,
    sample: &[PeerId],
    eligible: &dyn Fn(&PeerId) -> bool,
    asker: &PeerId,
    now: u64,
    max: usize,
) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = own.map(<[u8]>::to_vec).into_iter().take(max).collect();
    for p in sample.iter().filter(|p| *p != asker && eligible(p)) {
        if out.len() >= max {
            break;
        }
        if let Some(s) = store.get(p).filter(|s| s.record.expires > now) {
            out.push(s.bytes.clone());
        }
    }
    out
}

/// An answer's records drawn afresh: [`draw_sample`] then [`serve_sample`],
/// the asker left out of the draw. Pure.
pub fn compose(
    own: Option<&[u8]>,
    store: &RecordStore,
    eligible: &dyn Fn(&PeerId) -> bool,
    asker: &PeerId,
    now: u64,
    max: usize,
    seed: u64,
) -> Vec<Vec<u8>> {
    let sample = draw_sample(store, &|p| p != asker && eligible(p), now, max, seed);
    serve_sample(own, store, &sample, eligible, asker, now, max)
}

/// What an answer took from its host's limits ([`Exchange::answer_charged`]),
/// the turn of which is given back if it never goes ([`Exchange::refund`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Charge {
    asker: PeerId,
    at_ms: u64,
    fresh: bool,
    relay: bool,
}

/// Which host takes part in peer exchange, by the host plan and whether a
/// home runs two hosts (step 2). Pure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot {
    /// A home's onion host (two hosts). Its session host never takes part.
    OnionHost,
    /// A rack's or a devnet node's only host.
    OnlyHost,
}

/// The host that takes part in peer exchange: a home's onion host, or a
/// rack's or a devnet node's only host. None for anything else: a home
/// without Tor, one through the relays, a home Bootstrap (one host; its
/// own privacy review comes before any introducer role), a rack behind
/// sentries. Pure.
pub fn slot(plan: crate::hosts::HostPlan, two: bool) -> Option<Slot> {
    use crate::hosts::HostPlan;
    if two {
        return Some(Slot::OnionHost);
    }
    match plan {
        HostPlan::Rack | HostPlan::Devnet => Some(Slot::OnlyHost),
        HostPlan::HomeTor | HostPlan::HomeViaRelays | HostPlan::HomeWithoutTor | HostPlan::RackBehindSentries => None,
    }
}

/// What an answer to an ask was ([`Exchange::take_answer`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Took {
    /// Records kept.
    pub kept: usize,
    /// Records refused and counted, or 1 for an answer that isn't one.
    pub refused: usize,
    /// The peer refused to answer.
    pub refused_us: bool,
    /// The answer held a record of the peer that gave it.
    pub has_self: bool,
}

/// The order connected peers `up` are looked at for an ask: each peer
/// this host dialed first; then, with the relay role, the others from the
/// point `r` picks, so no peer comes first by its ID. Pure.
pub fn ask_order(up: Vec<PeerId>, dialed: &dyn Fn(&PeerId) -> bool, relay: bool, r: u64) -> Vec<(PeerId, Source)> {
    let (mine, mut others): (Vec<PeerId>, Vec<PeerId>) = up.into_iter().partition(|p| dialed(p));
    if !relay {
        others.clear();
    }
    if !others.is_empty() {
        let at = (r % others.len() as u64) as usize;
        others.rotate_left(at);
    }
    mine.into_iter().map(|p| (p, Source::Dialed)).chain(others.into_iter().map(|p| (p, Source::Inbound))).collect()
}

/// A kept record as the address book takes it: its peer, numbers, state and
/// addresses, and the signed bytes it hands on as they came.
fn book_rec(r: &PeerRecord, bytes: Vec<u8>) -> Option<crate::sm::address_book::Rec> {
    Some(crate::sm::address_book::Rec {
        peer: crate::sm::address_book::Peer(r.peer_id()?),
        seq: r.seq,
        expires: r.expires,
        state: r.state,
        addrs: r.addrs.iter().map(ToString::to_string).collect(),
        bytes,
    })
}

/// Reports the machine's `Illegal` effects.
fn report(fx: Vec<Effect>) {
    for f in fx {
        if let Effect::Illegal { from, event } = f {
            node_api::sm::illegal("own_record", &from, &event);
        }
    }
}

// ------------------------------------------------------------------ shell

/// The exchange of one host slot: a home's onion host, or a rack's or a
/// devnet node's only host. It lives across the host's stops and starts.
pub struct Exchange {
    network_id: [u8; 32],
    /// The host's address book (piece B): every record kept goes to it as
    /// learned, and a relay answers from its sample. None in tests that
    /// run the exchange alone.
    book: Option<Arc<crate::book::BookShell>>,
    /// A home's onion host: never a public address.
    home: bool,
    /// The relay role ([`Roles::relay`]): set from `p2p.relay_service`.
    relay: bool,
    seq_path: PathBuf,
    timings: Timings,
    epoch: Instant,
    /// Milliseconds added to the time since `epoch` (tests that skip time).
    skipped: std::sync::atomic::AtomicU64,
    inner: Mutex<Inner>,
}

struct Inner {
    /// The running host's identity, which signs its record.
    key: Option<Keypair>,
    me: Option<PeerId>,
    machine: OwnRecord,
    /// The current record as signed.
    own: Option<(Made, Vec<u8>)>,
    store: RecordStore,
    contacts: HashMap<PeerId, Contact>,
    limit: AnswerLimit,
    /// When each peer is asked next, in ms since the exchange began: by
    /// peer, not by connection, so reconnecting doesn't make a peer due.
    /// Kept while its contact is.
    /// With it: whether the one ask brought forward since the peer's last
    /// good answer ([`Exchange::ask_soon`]) was spent.
    asks: HashMap<PeerId, (u64, bool)>,
    seed: u64,
    /// The host's starts so far: a record signed for an earlier start is
    /// never kept.
    starts: u64,
    /// With the relay role: the hour's sample ([`SAMPLE_EVERY`]) and the
    /// hour it is of, on the exchange's monotonic clock.
    sample: Option<(u64, Vec<PeerId>)>,
}

impl Exchange {
    /// The exchange of a slot on network `network_id`: `home` for a home's
    /// onion host, `relay` for the relay role. The record's last sequence
    /// number is kept at `seq_path`.
    pub fn new(network_id: [u8; 32], home: bool, relay: bool, seq_path: PathBuf, timings: Timings) -> Arc<Self> {
        let mut seed = [0u8; 8];
        let _ = getrandom::fill(&mut seed);
        Arc::new(Exchange {
            network_id,
            book: None,
            home,
            relay: relay && !home,
            seq_path,
            timings,
            epoch: Instant::now(),
            skipped: std::sync::atomic::AtomicU64::new(0),
            inner: Mutex::new(Inner {
                key: None,
                me: None,
                machine: OwnRecord::default(),
                own: None,
                store: RecordStore::default(),
                contacts: HashMap::new(),
                limit: AnswerLimit {
                    hour: Some(timings.answer_hour),
                    ..AnswerLimit::answering_every(timings.asker_answered_for)
                },
                asks: HashMap::new(),
                seed: u64::from_le_bytes(seed),
                starts: 0,
                sample: None,
            }),
        })
    }

    /// The exchange of [`Exchange::new`], with the host's address book.
    pub fn with_book(
        network_id: [u8; 32],
        home: bool,
        relay: bool,
        seq_path: PathBuf,
        timings: Timings,
        book: Arc<crate::book::BookShell>,
    ) -> Arc<Self> {
        let ex = Self::new(network_id, home, relay, seq_path, timings);
        let mut ex = Arc::try_unwrap(ex).unwrap_or_else(|_| unreachable!("a new exchange has one owner"));
        ex.book = Some(book);
        Arc::new(ex)
    }

    /// The host's address book, if it has one.
    pub fn book(&self) -> Option<&Arc<crate::book::BookShell>> {
        self.book.as_ref()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64 + self.skipped.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Moves this exchange's monotonic time on by `d` (tests).
    #[doc(hidden)]
    pub fn skip(&self, d: Duration) {
        self.skipped.fetch_add(d.as_millis() as u64, std::sync::atomic::Ordering::Relaxed);
    }

    /// The timings.
    pub fn timings(&self) -> Timings {
        self.timings
    }

    /// A home's onion host.
    pub fn home(&self) -> bool {
        self.home
    }

    /// The relay role.
    pub fn relay(&self) -> bool {
        self.relay
    }

    /// The host started with `key`, its identity, at protocol time `now`.
    /// The machine starts again ([`Event::Restarted`]) from the number on
    /// disk; a file that can't be read is warned about, and the numbers go
    /// on from the time rounded down to 10 minutes, plus 10 minutes.
    pub fn started(&self, key: Option<Keypair>, now: u64) {
        let last_seq = match read_seq(&self.seq_path) {
            Ok(n) => n.unwrap_or(0),
            Err(e) => {
                tracing::warn!(
                    "{e}: this validator's peer record number can't be read, so its next records start 10 minutes \
                     ahead of the time"
                );
                records::on_grid(now) + records::GRID - 1
            }
        };
        node_api::sm::config_line("own_record", own::VERSION, &own::Cfg::default());
        remove_stale_temporaries(&self.seq_path);
        let me = key.as_ref().map(|k| k.public().to_peer_id());
        let mut i = self.lock();
        let same_identity = me.is_some() && me == i.me;
        i.me = me;
        i.key = key;
        // Under the one lock with `Restarted`: a signature of the start
        // before that finishes now is neither kept nor reported.
        i.starts += 1;
        i.contacts.clear();
        i.asks.clear();
        let fx = self.step_locked(&mut i, Event::Restarted { last_seq, same_identity }, now);
        // The bytes kept are the machine's current record's, or none.
        if i.own.as_ref().map(|(m, _)| m) != i.machine.current.as_ref() {
            i.own = None;
        }
        drop(i);
        report(fx);
    }

    /// The host's table of connections changed: who is connected now, each
    /// with its count.
    pub fn connected(&self, up: &std::collections::BTreeMap<PeerId, u64>) {
        let now = self.now_ms();
        let within = self.timings.reached_within.as_millis() as u64;
        let mut i = self.lock();
        for (p, c) in i.contacts.iter_mut() {
            if c.up_seq.is_some() {
                c.last_up_ms = now;
            }
            if !up.contains_key(p) {
                c.up_seq = None;
            }
        }
        for (p, seq) in up {
            let c =
                i.contacts.entry(*p).or_insert(Contact { up_seq: None, since_ms: now, last_up_ms: now, useful: false });
            if c.up_seq != Some(*seq) {
                *c = Contact { up_seq: Some(*seq), since_ms: now, last_up_ms: now, useful: false };
            }
        }
        i.contacts.retain(|_, c| c.up_seq.is_some() || now.saturating_sub(c.last_up_ms) <= within);
        // Peers that came and went with fresh identities are kept an hour
        // each: past the bound, the longest gone are forgotten first.
        let gone = i.contacts.len().saturating_sub(up.len());
        if gone > CONTACTS_GONE_KEPT {
            let mut by_age: Vec<(u64, PeerId)> =
                i.contacts.iter().filter(|(_, c)| c.up_seq.is_none()).map(|(p, c)| (c.last_up_ms, *p)).collect();
            by_age.sort_unstable();
            for (_, p) in by_age.into_iter().take(gone - CONTACTS_GONE_KEPT) {
                i.contacts.remove(&p);
            }
        }
        // A peer's next ask is kept while its contact is: an hour after it
        // left, or until the bound above, not for every peer ever asked.
        let Inner { asks, contacts, .. } = &mut *i;
        asks.retain(|p, _| contacts.contains_key(p));
    }

    /// This host accepted a gossip message `peer` relayed to it first.
    pub fn delivered(&self, peer: &PeerId) {
        if let Some(c) = self.lock().contacts.get_mut(peer) {
            if c.up_seq.is_some() {
                c.useful = true;
            }
        }
    }

    /// The answer to `request` from `asker` at protocol time `now`;
    /// `dialed` says which peers this host dialed ([`Exchange::answer_bytes`],
    /// decoded).
    pub fn answer(&self, asker: PeerId, request: &[u8], dialed: &dyn Fn(&PeerId) -> bool, now: u64) -> Answer {
        records::decode_answer(&self.answer_bytes(asker, request, dialed, now)).unwrap_or(Answer::Refused)
    }

    /// The answer to `request` from `asker` at protocol time `now`, as it
    /// goes out: `dialed` says which peers this host dialed. With the relay
    /// role its bytes count against [`RELAY_ANSWER_BYTES_PER_SEC`]; without
    /// it, it holds the host's own record only.
    pub fn answer_bytes(&self, asker: PeerId, request: &[u8], dialed: &dyn Fn(&PeerId) -> bool, now: u64) -> Vec<u8> {
        self.answer_charged(asker, request, dialed, now).0
    }

    /// [`Exchange::answer_bytes`], and what the answer took from the
    /// limits: `None` for a refusal, which takes nothing.
    pub fn answer_charged(
        &self,
        asker: PeerId,
        request: &[u8],
        dialed: &dyn Fn(&PeerId) -> bool,
        now: u64,
    ) -> (Vec<u8>, Option<Charge>) {
        let refused = || (records::encode_answer(&Answer::Refused).unwrap_or_default(), None);
        if !records::is_request(request) {
            return refused();
        }
        let now_ms = self.now_ms();
        let useful_after = self.timings.useful_after.as_millis() as u64;
        let within = self.timings.reached_within.as_millis() as u64;
        let asker_dialed = dialed(&asker);
        let mut i = self.lock();
        if !may_answer(self.relay, asker_dialed, i.contacts.get(&asker), now_ms, useful_after) {
            return refused();
        }
        let fresh =
            !asker_dialed && i.contacts.get(&asker).is_none_or(|c| now_ms.saturating_sub(c.since_ms) < useful_after);
        let due = if self.relay {
            i.limit.asker_due(&asker, now_ms)
        } else {
            i.limit.allow(asker, now_ms, ANSWERS_PER_HOUR, fresh)
        };
        if !due {
            return refused();
        }
        i.store.prune(now);
        if let (true, Some(book)) = (self.relay, &self.book) {
            // From the book's sample (piece B): its window is the book's own.
            let Inner { own: ref own_bytes, ref machine, .. } = *i;
            let own = own_bytes
                .as_ref()
                .filter(|(m, _)| own::given(machine) == Some(m) && m.expires > now)
                .map(|(_, b)| b.clone());
            let from_book =
                book.answer(&crate::sm::address_book::Peer(asker), crate::sm::address_book::Asker::Home, now);
            let rs: Vec<Vec<u8>> =
                own.into_iter().chain(from_book.into_iter().map(|r| r.bytes)).take(RELAY_ANSWER).collect();
            let Ok(bytes) = records::encode_answer(&Answer::Records(rs)) else { return refused() };
            if !i.limit.take_bytes(asker, now_ms, bytes.len(), fresh) {
                return refused();
            }
            return (bytes, Some(Charge { asker, at_ms: now_ms, fresh, relay: true }));
        }
        // The exchange's own hour, monotonic: no step of the protocol clock
        // draws a second sample or freezes the first.
        let hour = now_ms / SAMPLE_EVERY.as_millis() as u64;
        let short = i.sample.as_ref().is_none_or(|(h, s)| hour > *h || (hour == *h && s.len() < RELAY_ANSWER));
        if self.relay && short {
            // The hour's sample, drawn once for every asker: as many peers
            // as an answer holds besides the own record, and one more, so
            // an answer less its asker is still full. A sample drawn short
            // (a relay just started) is topped up from peers reached since,
            // never past that size, so the hour still gives no more of the
            // book.
            i.seed = i.seed.wrapping_add(1);
            let Inner { ref store, ref contacts, ref sample, seed, .. } = *i;
            let kept: Vec<PeerId> =
                sample.as_ref().filter(|(h, _)| *h == hour).map(|(_, s)| s.clone()).unwrap_or_default();
            let eligible = |p: &PeerId| dialed(p) && reached(contacts.get(p), now_ms, within) && !kept.contains(p);
            let more = draw_sample(store, &eligible, now, RELAY_ANSWER - kept.len(), seed);
            let mut all = kept;
            all.extend(more);
            i.sample = Some((hour, all));
        }
        let rs = {
            let Inner { own: ref own_bytes, ref machine, ref store, ref contacts, ref sample, .. } = *i;
            let own = own_bytes
                .as_ref()
                .filter(|(m, _)| own::given(machine) == Some(m) && m.expires > now)
                .map(|(_, b)| b.as_slice());
            if self.relay {
                let eligible = |p: &PeerId| dialed(p) && reached(contacts.get(p), now_ms, within);
                let sample = sample.as_ref().map_or(&[][..], |(_, s)| s.as_slice());
                serve_sample(own, store, sample, &eligible, &asker, now, RELAY_ANSWER)
            } else {
                own.map(<[u8]>::to_vec).into_iter().take(ANSWER).collect()
            }
        };
        let Ok(bytes) = records::encode_answer(&Answer::Records(rs)) else {
            // Nothing went: what `allow` took goes back.
            if !self.relay {
                i.limit.give_back(&asker, now_ms, fresh);
            }
            return refused();
        };
        if self.relay && !i.limit.take_bytes(asker, now_ms, bytes.len(), fresh) {
            return refused();
        }
        let charge = Charge { asker, at_ms: now_ms, fresh, relay: self.relay };
        (bytes, Some(charge))
    }

    /// An answer charged at `c` never went (held back and dropped): its
    /// asker's turn is given back (at a home, the token and the hour's
    /// count too), so a dropped answer costs its asker no turn. The bytes
    /// stay spent: the cap refilled while the answer was held.
    pub fn refund(&self, c: Charge) {
        let mut i = self.lock();
        if c.relay {
            i.limit.give_back_turn(&c.asker, c.at_ms);
        } else {
            i.limit.give_back(&c.asker, c.at_ms, c.fresh);
        }
    }

    /// One look at protocol time `now`: steps the machine, and signs and
    /// keeps a new record when it asks for one, before returning.
    pub async fn look(&self, look: Look, now: u64) {
        if let Some((m, start)) = self.look_now(look, now) {
            self.sign_and_save(m, now, start).await;
        }
    }

    /// One look at protocol time `now`, without waiting for a signature:
    /// steps the machine at once (so what is handed out follows the look
    /// even while a record is being signed), and returns the record to
    /// sign, if the machine asks for one, with the start it belongs to.
    pub fn look_now(&self, look: Look, now: u64) -> Option<(Made, u64)> {
        let mut i = self.lock();
        let fx = self.step_locked(&mut i, Event::Look(look), now);
        let start = i.starts;
        drop(i);
        let mut sign = None;
        for f in fx {
            match f {
                Effect::Sign(m) => sign = Some((m, start)),
                f @ Effect::Illegal { .. } => report(vec![f]),
            }
        }
        sign
    }

    /// Signs `m`, which the machine asked for at a look of `start`, and
    /// steps its save. Kept and reported under one lock, and only if no
    /// start came meanwhile (`Restarted` dropped it, and its number is
    /// burned).
    pub async fn sign_and_save(&self, m: Made, now: u64, start: u64) {
        if !self.timings.sign_delay.is_zero() {
            tokio::time::sleep(self.timings.sign_delay).await;
        }
        let signed = self.sign(&m, now).await;
        let mut i = self.lock();
        if i.starts != start {
            return;
        }
        let ok = signed.is_some();
        if let Some(bytes) = signed {
            i.own = Some((m, bytes));
        }
        let fx = self.step_locked(&mut i, Event::Saved { ok }, now);
        drop(i);
        report(fx);
    }

    fn step_locked(&self, i: &mut Inner, event: Event, now: u64) -> Vec<Effect> {
        let before = std::mem::take(&mut i.machine);
        let (after, fx) = own::step(&own::Cfg::default(), before.clone(), event.clone(), now);
        node_api::sm::transition("own_record", own::VERSION, now, &before, &event, &after, &fx);
        i.machine = after;
        fx
    }

    /// Keeps `m`'s sequence number on disk, then signs it with the host's
    /// identity and checks it as a receiver would: its bytes, if that all
    /// worked.
    async fn sign(&self, m: &Made, now: u64) -> Option<Vec<u8>> {
        let key = self.lock().key.clone()?;
        let roles = Roles { relay: self.relay, archive: false };
        let addrs: Result<Vec<Multiaddr>, _> = m.addrs.iter().map(|a| a.parse::<Multiaddr>()).collect();
        let addrs = addrs.ok()?;
        let u = Unsigned { network_id: self.network_id, state: m.state, roles, seq: m.seq, expires: m.expires, addrs };
        let path = self.seq_path.clone();
        let seq = m.seq;
        let nid = self.network_id;
        let signed = tokio::task::spawn_blocking(move || -> Result<Vec<u8>, String> {
            write_seq(&path, seq)?;
            let (_, bytes) = PeerRecord::sign(&u, &key)?;
            records::verify(&bytes, &nid, now, None).map_err(|r| format!("the record would be refused: {r:?}"))?;
            Ok(bytes)
        })
        .await;
        match signed {
            Ok(Ok(bytes)) => Some(bytes),
            Ok(Err(e)) => {
                tracing::warn!("This validator's peer record was not made: {e}. It tries again within a minute.");
                None
            }
            Err(_) => None,
        }
    }

    /// Takes an answer `from` gave at protocol time `now`, into `source`'s
    /// bucket: the records kept and refused. An answer that isn't one
    /// counts as one refusal.
    pub fn take(&self, from: PeerId, source: Source, answer: &[u8], now: u64) -> (usize, usize) {
        let t = self.take_answer(from, source, answer, now);
        (t.kept, t.refused)
    }

    /// [`Exchange::take`], and what the answer was.
    pub fn take_answer(&self, from: PeerId, source: Source, answer: &[u8], now: u64) -> Took {
        let mut i = self.lock();
        let rs = match records::decode_answer(answer) {
            Ok(Answer::Records(rs)) => rs,
            Ok(Answer::Refused) => return Took { refused_us: true, ..Took::default() },
            Err(_) => {
                i.store.refuse(from, now);
                return Took { refused: 1, ..Took::default() };
            }
        };
        let me: Vec<PeerId> = i.me.into_iter().collect();
        let mut t = Took::default();
        // The sender's own record says whether it is a relay: what it hands
        // on is then a relay's sample to the book.
        let from_relay =
            rs.iter().filter_map(|r| PeerRecord::decode(r).ok()).any(|r| r.peer_id() == Some(from) && r.roles.relay);
        let mut learned = Vec::new();
        for r in rs {
            let decoded = PeerRecord::decode(&r).ok();
            if decoded.as_ref().and_then(PeerRecord::peer_id) == Some(from) {
                t.has_self = true;
            }
            match i.store.take(from, source, &r, &self.network_id, now, &me) {
                Taken::Stored(_) => {
                    t.kept += 1;
                    if let Some(rec) = decoded.and_then(|d| book_rec(&d, r)) {
                        learned.push(rec);
                    }
                }
                // The record held already, its bytes again: the book hears
                // it too, from this sender. A relay's book keeps a peer's
                // own record only from that peer, so a copy another relay
                // handed on first, which the book dropped, must not keep
                // the peer's own copy from it.
                Taken::Refused(Refusal::Same) => {
                    if let Some(rec) = decoded.and_then(|d| book_rec(&d, r)) {
                        learned.push(rec);
                    }
                }
                Taken::Refused(why) if why.counts() => t.refused += 1,
                _ => {}
            }
        }
        drop(i);
        if let Some(book) = &self.book {
            use crate::sm::address_book::{Peer as BookPeer, Via};
            let via = match source {
                Source::Inbound => Via::Inbound,
                Source::Dialed if from_relay => Via::Relay,
                Source::Dialed => Via::Dialed,
            };
            for record in learned {
                book.learned(record, BookPeer(from), via, now);
            }
        }
        t
    }

    /// Whether `peer` is due an ask now: its contact is known (the host's
    /// table brought it), and it wasn't asked while its contact was kept, or
    /// its time came. If so, its next ask is set about
    /// [`Timings::ask_every`] on, less up to a tenth at random.
    /// Reconnecting doesn't make a peer due.
    pub fn ask_due(&self, peer: PeerId) -> bool {
        let now = self.now_ms();
        let every = self.timings.ask_every.as_millis() as u64;
        let spread = if every >= 10 { self.random() % (every / 10) } else { 0 };
        let mut i = self.lock();
        if !i.contacts.contains_key(&peer) {
            return false;
        }
        let (due, spent) = i.asks.get(&peer).map_or((true, false), |(next, spent)| (now >= *next, *spent));
        if due {
            i.asks.insert(peer, (now + every - spread, spent));
        }
        due
    }

    /// With the relay role, `peer`, a peer that came in (`source`
    /// [`Source::Inbound`]: a home), is asked again within
    /// [`Timings::ask_soon`]: its answer held no record of itself (a home
    /// whose onion service isn't reached yet), or its ask timed out or
    /// failed on the way. Once only, until it answers well
    /// ([`Exchange::answered_well`]): a peer that keeps failing, or keeps
    /// answering without its own record, waits its hour from the second
    /// time on, so it costs a relay no more than an hourly ask and one
    /// retry. Otherwise nothing: a home asks a relay on its schedule only,
    /// as a relay holds answers behind its daily votes and may drop one
    /// (design 4.2), and a relay asks a relay it dialed on its schedule.
    pub fn ask_soon(&self, peer: PeerId, source: Source) {
        if !self.relay || source != Source::Inbound {
            return;
        }
        let soon = self.now_ms() + self.timings.ask_soon.as_millis() as u64;
        if let Some((next, spent)) = self.lock().asks.get_mut(&peer) {
            if !*spent {
                *next = (*next).min(soon);
                *spent = true;
            }
        }
    }

    /// `peer` answered with its own record, or refused: its next trouble
    /// may bring an ask forward again.
    pub fn answered_well(&self, peer: PeerId) {
        if let Some((_, spent)) = self.lock().asks.get_mut(&peer) {
            *spent = false;
        }
    }

    /// Peers whose next ask is kept.
    pub fn asks_kept(&self) -> usize {
        self.lock().asks.len()
    }

    /// A number for spreading choices, different each call.
    fn random(&self) -> u64 {
        let mut i = self.lock();
        i.seed = i.seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = i.seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Records kept, both buckets.
    pub fn held(&self) -> usize {
        self.lock().store.len()
    }

    /// The record kept of `peer`, and which bucket holds it.
    pub fn held_record(&self, peer: &PeerId) -> Option<(Vec<u8>, Source)> {
        let i = self.lock();
        i.store
            .get(peer)
            .map(|s| (s.bytes.clone(), Source::Dialed))
            .or_else(|| i.store.get_inbound(peer).map(|s| (s.bytes.clone(), Source::Inbound)))
    }

    /// The own record's bytes while it is handed out.
    pub fn own_record(&self) -> Option<Vec<u8>> {
        let i = self.lock();
        i.own.as_ref().filter(|(m, _)| own::given(&i.machine) == Some(m)).map(|(_, b)| b.clone())
    }

    /// Refusals counted against `from`.
    pub fn refused_from(&self, from: &PeerId) -> u32 {
        self.lock().store.refused_from(from)
    }
}

/// The highest sequence number a file may hold: one nearer the top of
/// `u64` would leave no room for the numbers after it, and only a damaged
/// or edited file holds one.
const SEQ_MAX: u64 = u64::MAX - (1 << 32);

/// The last sequence number kept at `path`: `None` when there is no file
/// (the next record then takes the time rounded down to 10 minutes).
///
/// # Errors
///
/// A file that can't be read, doesn't hold a number, or holds one above
/// [`SEQ_MAX`].
fn read_seq(path: &Path) -> Result<Option<u64>, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => match s.trim().parse::<u64>() {
            Ok(n) if n > SEQ_MAX => Err(format!("{}: {n} leaves no room for the numbers after it", path.display())),
            Ok(n) => Ok(Some(n)),
            Err(e) => Err(format!("{}: {e}", path.display())),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// The lock of the sequence number file at `path`: one writer of a file at
/// a time in this process, and a cleanup of its folder never meets a write
/// of another exchange's file.
fn seq_lock(path: &Path) -> Arc<Mutex<()>> {
    static LOCKS: Mutex<std::collections::BTreeMap<PathBuf, Arc<Mutex<()>>>> =
        Mutex::new(std::collections::BTreeMap::new());
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    locks.entry(path.to_path_buf()).or_default().clone()
}

/// Keeps `seq` at `path`: written to a temporary file, synced, renamed, and
/// on Unix the folder synced, so a power loss can't bring back a number
/// that a record already went out above. One writer at a time; a number
/// not above the one the file holds is refused, so two starts' signatures
/// can't leave the lower number behind. A file [`read_seq`] can't read
/// (damaged, or too near the top) is written over.
fn write_seq(path: &Path, seq: u64) -> Result<(), String> {
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};
    static TMP: AtomicU64 = AtomicU64::new(0);
    let lock = seq_lock(path);
    let _one = lock.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(Some(held)) = read_seq(path) {
        if held >= seq {
            return Err(format!("{}: holds {held}, not below {seq}", path.display()));
        }
    }
    let io = |e: std::io::Error| format!("{}: {e}", path.display());
    let dir = path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    std::fs::create_dir_all(&dir).map_err(io)?;
    let n = TMP.fetch_add(1, Ordering::Relaxed);
    let tmp = dir.join(format!("{TMP_PREFIX}{}.{n}.tmp", std::process::id()));
    let mut f = std::fs::File::create(&tmp).map_err(io)?;
    f.write_all(format!("{seq}\n").as_bytes()).map_err(io)?;
    f.sync_all().map_err(io)?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(io)?;
    #[cfg(unix)]
    std::fs::File::open(&dir).and_then(|d| d.sync_all()).map_err(io)?;
    Ok(())
}

/// How the sequence number's temporary files are named.
const TMP_PREFIX: &str = ".record-seq.";

/// Removes temporary files a crash left beside `path`, unless a write is
/// under way: a disk that hangs must not hold up a host's start, and the
/// next start cleans up.
fn remove_stale_temporaries(path: &Path) {
    let lock = seq_lock(path);
    let _one = match lock.try_lock() {
        Ok(g) => g,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return,
    };
    let Some(dir) = path.parent() else { return };
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(TMP_PREFIX) && name.ends_with(".tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Where a host keeps its record's last sequence number: beside its stable
/// identity, `<data>/p2p/record-seq`.
pub fn seq_path(identity: &Path) -> PathBuf {
    identity.with_file_name("record-seq")
}

/// The onion watcher's reach as the machine reads it.
pub fn reach_of(r: &crate::network::OnionReach) -> Reach {
    match r {
        crate::network::OnionReach::Unknown => Reach::Unknown,
        crate::network::OnionReach::Up { addr } => Reach::Up { addr: addr.to_string() },
        crate::network::OnionReach::Down { .. } => Reach::Down,
    }
}

/// The public address a relay's record holds: the first it announces that a
/// record may hold, TCP before QUIC, without its `/p2p` part.
pub fn public_addr(announced: &[Multiaddr]) -> Option<Multiaddr> {
    let mut found: Vec<Multiaddr> = announced
        .iter()
        .map(|a| {
            let mut a = a.clone();
            if matches!(a.iter().last(), Some(p2p::multiaddr::Protocol::P2p(_))) {
                a.pop();
            }
            a
        })
        .filter(|a| records::addr_kind(a) == Some(records::AddrKind::Public))
        .collect();
    found.sort_by_key(|a| !a.iter().any(|p| matches!(p, p2p::multiaddr::Protocol::Tcp(_))));
    found.into_iter().next()
}

/// Keeps the host's own record: looks every [`Timings::look_every`] and at
/// once when the onion service's reach changes, with the inbound count
/// against `cap`. Ends when `alive` says the host is gone.
pub async fn keep_record(
    ex: Arc<Exchange>,
    mut reach: tokio::sync::watch::Receiver<crate::network::OnionReach>,
    handle: HostHandle,
    cap: u32,
    clock: Arc<dyn node_api::Clock>,
    alive: impl Fn() -> bool,
) {
    let mut first = true;
    loop {
        if !std::mem::take(&mut first) {
            tokio::select! {
                () = tokio::time::sleep(ex.timings.look_every) => {}
                r = reach.changed() => if r.is_err() { return },
            }
        }
        if !alive() {
            return;
        }
        // A public address only with the relay role: the check takes one
        // only into a record with a role, and never at home.
        let public = if ex.relay {
            match handle.external_addrs().await {
                Ok(a) => public_addr(&a).map(|a| a.to_string()),
                Err(_) => return,
            }
        } else {
            None
        };
        let look =
            Look { reach: reach_of(&reach.borrow_and_update()), public, inbound: handle.peers().borrow().inbound, cap };
        // Stepped now, signed apart: a withdrawal never waits on a disk
        // write or a signature (design 4.4). The machine signs one record
        // at a time.
        let now = clock.now();
        if let Some((m, start)) = ex.look_now(look, now) {
            let ex = ex.clone();
            tokio::spawn(async move { ex.sign_and_save(m, now, start).await });
        }
    }
}

/// Who is connected now, for the asks: the host's table.
pub type Connected = Arc<dyn Fn() -> Vec<PeerId> + Send + Sync>;
/// Asks one peer for its records: the answer's bytes.
pub type AskFn =
    Arc<dyn Fn(PeerId) -> futures::future::BoxFuture<'static, Result<Vec<u8>, p2p::HostError>> + Send + Sync>;

/// Asks the host's connected peers for records ([`ask_loop`]).
pub async fn ask_peers(
    ex: Arc<Exchange>,
    handle: HostHandle,
    dialed: Arc<dyn Fn(&PeerId) -> bool + Send + Sync>,
    clock: Arc<dyn node_api::Clock>,
    alive: impl Fn() -> bool,
) {
    let table = handle.clone();
    let connected: Connected = Arc::new(move || table.peers().borrow().up_seq.keys().copied().collect());
    ask_loop(ex, connected, peers_ask(handle), dialed, clock, alive).await;
}

/// Asks a peer for its records through `handle`, over a connection open
/// when the ask goes out: p2p never dials for `/peers`
/// ([`SyncProtocol::connected_only`]). A peer that closed its connection
/// after the round took its list fails at once and isn't dialed back.
fn peers_ask(handle: HostHandle) -> AskFn {
    Arc::new(move |peer| {
        let handle = handle.clone();
        Box::pin(async move { handle.request(peer, SyncProtocol::Peers, records::encode_request()).await })
    })
}

/// Asks the `connected` peers for records with `ask`, about every
/// [`Timings::ask_every`] each (by peer, so reconnecting doesn't make a
/// peer due): first each peer this host dialed, with
/// [`DIALED_ASKS_AT_ONCE`] slots of their own; then, with the relay role,
/// the peers that came in, from a random point in their order,
/// [`ASKS_AT_ONCE`] at a time. A round starts at once, then at each
/// [`Timings::ask_check`] and whenever an ask ends, never sooner than
/// [`Timings::ask_gap`] after the last. An ask waits
/// [`Timings::ask_within`] for its answer. A peer gone since its round
/// took the list fails at once, with no dial
/// ([`SyncProtocol::connected_only`]), as an ask whose connection closed
/// does. With the relay role, a peer
/// whose answer held no record of itself, or whose ask timed out or failed
/// on the way, is asked again within [`Timings::ask_soon`]
/// ([`Exchange::ask_soon`]); one that doesn't speak `/peers` (an older
/// release) waits its hour. Ends when `alive` says the host is gone.
pub async fn ask_loop(
    ex: Arc<Exchange>,
    connected: Connected,
    ask: AskFn,
    dialed: Arc<dyn Fn(&PeerId) -> bool + Send + Sync>,
    clock: Arc<dyn node_api::Clock>,
    alive: impl Fn() -> bool,
) {
    let mine_slots = Arc::new(tokio::sync::Semaphore::new(DIALED_ASKS_AT_ONCE));
    let other_slots = Arc::new(tokio::sync::Semaphore::new(ASKS_AT_ONCE));
    // An ask that ends frees a slot: it starts the next round. A signal
    // sent while no round waits is kept for the next wait, never lost.
    let freed = Arc::new(tokio::sync::Notify::new());
    freed.notify_one();
    loop {
        tokio::time::sleep(ex.timings.ask_gap).await;
        tokio::select! {
            () = tokio::time::sleep(ex.timings.ask_check.saturating_sub(ex.timings.ask_gap)) => {}
            () = freed.notified() => {}
        }
        if !alive() {
            return;
        }
        for (peer, source) in ask_order(connected(), &*dialed, ex.relay, ex.random()) {
            let slots = if source == Source::Dialed { &mine_slots } else { &other_slots };
            let Ok(slot) = slots.clone().try_acquire_owned() else { continue };
            if !ex.ask_due(peer) {
                continue;
            }
            let (ex, ask, clock, freed) = (ex.clone(), ask.clone(), clock.clone(), freed.clone());
            tokio::spawn(async move {
                match tokio::time::timeout(ex.timings.ask_within, ask(peer)).await {
                    Ok(Ok(answer)) => {
                        let t = ex.take_answer(peer, source, &answer, clock.now());
                        if t.refused > 0 {
                            tracing::debug!(%peer, kept = t.kept, refused = t.refused, "peer records refused");
                        }
                        if !t.refused_us && !t.has_self {
                            ex.ask_soon(peer, source);
                        } else {
                            ex.answered_well(peer);
                        }
                    }
                    Ok(Err(e)) => {
                        tracing::debug!(%peer, "no peer records: {e}");
                        if !e.is_unsupported() {
                            ex.ask_soon(peer, source);
                        }
                    }
                    Err(_) => {
                        tracing::debug!(%peer, "no peer records within {} s", ex.timings.ask_within.as_secs());
                        ex.ask_soon(peer, source);
                    }
                }
                drop(slot);
                freed.notify_one();
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::records::{on_grid, RecordState};
    use std::collections::{BTreeMap, HashSet};

    const NID: [u8; 32] = [0x30; 32];
    const NOW: u64 = 1_794_000_000 + 420;
    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";
    const MIN: u64 = 60_000;

    fn key(seed: u8) -> Keypair {
        Keypair::ed25519_from_bytes([seed; 32]).unwrap()
    }

    /// A key of its own for each `n`.
    fn key_n(n: u32) -> Keypair {
        let mut b = [9u8; 32];
        b[..4].copy_from_slice(&n.to_be_bytes());
        Keypair::ed25519_from_bytes(b).unwrap()
    }

    fn record_of(k: &Keypair, expires: u64) -> Vec<u8> {
        let u = Unsigned {
            network_id: NID,
            state: RecordState::Open,
            roles: Roles::default(),
            seq: 1,
            expires,
            addrs: vec![ONION.parse().unwrap()],
        };
        PeerRecord::sign(&u, k).unwrap().1
    }

    fn record(seed: u8, expires: u64) -> Vec<u8> {
        record_of(&key(seed), expires)
    }

    fn contact(up: bool, since_min: u64, useful: bool) -> Contact {
        Contact { up_seq: up.then_some(1), since_ms: since_min * MIN, last_up_ms: since_min * MIN, useful }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-net-exchange-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn exchange(name: &str, home: bool, relay: bool) -> Arc<Exchange> {
        Exchange::new(NID, home, relay, dir(name).join("p2p").join("record-seq"), Timings::default())
    }

    fn up_look() -> Look {
        Look { reach: Reach::Up { addr: ONION.into() }, public: None, inbound: 0, cap: 40 }
    }

    /// Who is answered: a peer this host dialed, at once; by a host with
    /// the relay role, any connected peer; by any other, a peer that came
    /// in, only with a useful delivery and after ten minutes connected; a
    /// peer not connected, never.
    #[test]
    fn a_peer_is_answered_if_dialed_or_useful_for_ten_minutes_or_by_a_relay() {
        let ten = 10 * MIN;
        for relay in [false, true] {
            assert!(may_answer(relay, true, None, 0, ten), "dialed, at once");
            assert!(!may_answer(relay, false, None, 60 * MIN, ten), "not connected");
            assert!(!may_answer(relay, false, Some(&contact(false, 0, true)), 60 * MIN, ten), "gone");
            assert!(may_answer(relay, false, Some(&contact(true, 0, true)), 10 * MIN, ten));
        }
        assert!(!may_answer(false, false, Some(&contact(true, 0, true)), 10 * MIN - 1, ten), "useful, too soon");
        assert!(!may_answer(false, false, Some(&contact(true, 0, false)), 60 * MIN, ten), "nothing useful");
        assert!(may_answer(true, false, Some(&contact(true, 0, false)), 0, ten), "a relay answers any peer");
    }

    /// `compose` gives its own record first, then a sample of eligible
    /// records, never the asker's own and never an expired one.
    #[test]
    fn an_answer_is_its_own_record_then_a_sample() {
        let mut store = RecordStore::default();
        let exp = on_grid(NOW) + 3 * 3600;
        for seed in 10..60u8 {
            let from = PeerId::random();
            assert!(matches!(store.take(from, Source::Dialed, &record(seed, exp), &NID, NOW, &[]), Taken::Stored(_)));
        }
        let own = record(1, exp);
        let all = |_: &PeerId| true;
        let asker = key(10).public().to_peer_id();
        let got = compose(Some(&own), &store, &all, &asker, NOW, 8, 7);
        assert_eq!(got.len(), 8);
        assert_eq!(got[0], own, "its own first");
        assert!(!got.contains(&record(10, exp)), "never the asker's own record");
        let other = |s| compose(None, &store, &all, &asker, NOW, 8, s);
        assert_ne!(other(8), other(9), "a sample: another seed, another set");
        assert!(compose(None, &store, &all, &asker, exp, 8, 1).is_empty(), "none expired");
    }

    /// An exchange whose store holds 40 records of peers it dialed and
    /// reached, from five senders of 8, all connected now.
    fn filled(name: &str, home: bool, relay: bool) -> (Arc<Exchange>, Vec<PeerId>) {
        let ex = exchange(name, home, relay);
        ex.started(Some(key(1)), NOW);
        let exp = on_grid(NOW) + 3 * 3600;
        let mut peers = Vec::new();
        for src in 0..5u32 {
            let rs: Vec<Vec<u8>> = (0..8).map(|i| record_of(&key_n(src * 8 + i), exp)).collect();
            peers.extend((0..8).map(|i| key_n(src * 8 + i).public().to_peer_id()));
            let answer = records::encode_answer(&Answer::Records(rs)).unwrap();
            assert_eq!(ex.take(PeerId::random(), Source::Dialed, &answer, NOW), (8, 0));
        }
        ex.connected(&peers.iter().map(|p| (*p, 1)).collect());
        (ex, peers)
    }

    fn records_of(a: Answer) -> Vec<Vec<u8>> {
        match a {
            Answer::Records(r) => r,
            Answer::Refused => panic!("refused"),
        }
    }

    /// Through `answer`: a relay's answer holds 32 of the 40 records it
    /// holds, and never one of a peer it didn't dial.
    #[test]
    fn a_relays_answer_holds_thirty_two_records_of_peers_it_dialed() {
        let (ex, peers) = filled("ans-relay", false, true);
        let all: HashSet<PeerId> = peers.iter().copied().collect();
        let asker = PeerId::random();
        let dialed = |p: &PeerId| *p == asker || all.contains(p);
        assert_eq!(records_of(ex.answer(asker, &records::encode_request(), &dialed, NOW)).len(), 32);
        // Only three of the stored records' peers were dialed (the next
        // hour, so the sample is drawn again).
        let three: HashSet<PeerId> = peers[..3].iter().copied().collect();
        let asker = PeerId::random();
        let some = |p: &PeerId| *p == asker || three.contains(p);
        ex.skip(SAMPLE_EVERY);
        let got = records_of(ex.answer(asker, &records::encode_request(), &some, NOW));
        let named: HashSet<PeerId> = got.iter().map(|b| PeerRecord::decode(b).unwrap().peer_id().unwrap()).collect();
        assert_eq!(named, three, "only records of peers it dialed");
    }

    /// Without the relay role (a home's onion host, a plain rack), an
    /// answer holds the host's own record only, whoever asks (step 3,
    /// N-L9): a relay asking a home gets one record, the home's own, while
    /// the home holds 40 records of peers it dialed and reaches. Before it
    /// has a record, the answer is empty. Without the rule, the relay gets
    /// 8.
    #[tokio::test]
    async fn a_home_answers_with_its_own_record_only() {
        for (name, home) in [("own-home", true), ("own-rack", false)] {
            let (ex, peers) = filled(name, home, false);
            let relay = PeerId::random();
            let all: HashSet<PeerId> = peers.iter().copied().collect();
            let dialed = |p: &PeerId| *p == relay || all.contains(p);
            let req = records::encode_request();
            assert_eq!(
                records_of(ex.answer(relay, &req, &dialed, NOW)),
                Vec::<Vec<u8>>::new(),
                "{name}: no record yet"
            );
            ex.look(up_look(), NOW).await;
            let own = ex.own_record().expect("signed");
            let relay = PeerId::random();
            let dialed = |p: &PeerId| *p == relay || all.contains(p);
            assert_eq!(records_of(ex.answer(relay, &req, &dialed, NOW)), vec![own], "{name}");
        }
    }

    /// Through `answer`, without the relay role: 30 answers an hour, 2 to
    /// one peer; refused past them. A relay answers each asker once an
    /// hour, however many ask.
    #[test]
    fn answers_are_limited_per_hour_and_per_peer() {
        let req = records::encode_request();
        let anyone = |_: &PeerId| true;
        let ex = exchange("limit-rack", false, false);
        ex.started(Some(key(1)), NOW);
        let given = (0..31).filter(|_| matches!(ex.answer(PeerId::random(), &req, &anyone, NOW), Answer::Records(_)));
        assert_eq!(given.count(), 30);
        let ex = exchange("limit-peer", true, false);
        ex.started(Some(key(1)), NOW);
        let p = PeerId::random();
        assert!(matches!(ex.answer(p, &req, &anyone, NOW), Answer::Records(_)));
        assert!(matches!(ex.answer(p, &req, &anyone, NOW), Answer::Records(_)));
        assert_eq!(ex.answer(p, &req, &anyone, NOW), Answer::Refused, "a peer's third in an hour");
        // A relay: each of 601 peers it never dialed, connected long
        // enough, gets one answer (empty ones: no record yet) and no
        // second.
        let t = Timings { useful_after: Duration::from_millis(100), ..Timings::default() };
        let ex = Exchange::new(NID, false, true, dir("limit-relay").join("p2p").join("record-seq"), t);
        ex.started(Some(key(1)), NOW);
        let askers: Vec<PeerId> = (0..601).map(|_| PeerId::random()).collect();
        ex.connected(&askers.iter().map(|p| (*p, 1)).collect::<BTreeMap<_, _>>());
        std::thread::sleep(Duration::from_millis(150));
        let none = |_: &PeerId| false;
        let given = askers.iter().filter(|p| matches!(ex.answer(**p, &req, &none, NOW), Answer::Records(_)));
        assert_eq!(given.count(), 601, "no cap on answers by count");
        let again = askers.iter().filter(|p| matches!(ex.answer(**p, &req, &none, NOW), Answer::Records(_)));
        assert_eq!(again.count(), 0, "one answer per asker an hour");
    }

    /// A relay's askers: one answer each in 50 minutes. An asker answered
    /// is refused until they are up, then answered again, so a home asking
    /// again 54 minutes on, the soonest its hourly ask comes, is answered;
    /// a refusal for bytes doesn't spend the asker's turn.
    #[test]
    fn a_relay_answers_each_asker_once_in_fifty_minutes() {
        let mut l = AnswerLimit::default();
        let (p, q) = (PeerId::random(), PeerId::random());
        assert!(l.asker_due(&p, 0));
        assert!(l.take_bytes(p, 0, 9_300, false));
        assert!(!l.asker_due(&p, 0), "the second ask at once");
        assert!(!l.asker_due(&p, 50 * MIN - 1), "the second ask within 50 minutes");
        assert!(l.asker_due(&q, 50 * MIN - 1), "another asker");
        assert!(l.asker_due(&p, 50 * MIN), "50 minutes on");
        assert!(l.answered.is_empty() && l.answered_order.is_empty(), "only 50 minutes' askers are kept");
        // 100,000 bytes go at once: an answer over them is refused, and
        // its asker is still due.
        assert!(!l.take_bytes(q, 50 * MIN, 100_001, false));
        assert!(l.asker_due(&q, 50 * MIN));
    }

    /// A held answer is dropped before its asker gives up: the longest
    /// hold, with time on the wire, is under the 20 s an ask waits (and
    /// libp2p's 60 s on the stream). Held past it, an answer would be sent
    /// and thrown away, and its limits spent.
    #[test]
    fn a_held_answer_is_dropped_before_its_asker_gives_up() {
        let held = crate::below_votes::HELD_AT_MOST;
        assert!(held + Duration::from_secs(5) <= ASK_WITHIN, "{held:?} against {ASK_WITHIN:?}");
        assert_eq!(Timings::default().held_at_most, held);
        assert!(held < p2p::provisional::REQUEST_TIMEOUT);
    }

    /// A home's hourly ask comes 54 to 60 minutes after its last (an hour
    /// less up to a tenth): through `answer`, the relay answers it at 54
    /// minutes, every time. With the window an hour, it would be refused.
    #[test]
    fn a_home_asking_again_at_54_minutes_is_answered() {
        let mut l = AnswerLimit::default();
        let p = PeerId::random();
        let mut at = 0;
        for n in 0..5 {
            assert!(l.asker_due(&p, at) && l.take_bytes(p, at, 9_300, false), "ask {n} at {at} ms");
            at += 54 * MIN;
        }
        assert!(Duration::from_millis(54 * MIN) > ASKER_ANSWERED_FOR);
        assert!(ASK_EVERY - ASK_EVERY / 10 > ASKER_ANSWERED_FOR, "a home's soonest hourly ask is due");
    }

    /// A dropped answer costs its asker no turn: the relay's asker is due
    /// again, but the bytes stay spent (the cap refilled while it was held);
    /// a home's peer gets its token back and the hour its count. Without the
    /// give-back, p and the third ask are refused.
    #[test]
    fn a_dropped_answer_gives_the_askers_turn_back_not_the_bytes() {
        let mut l = AnswerLimit::default();
        let (p, q) = (PeerId::random(), PeerId::random());
        assert!(l.take_bytes(p, 0, 60_000, false));
        assert!(!l.take_bytes(q, 0, 50_000, false), "40,000 left");
        l.give_back_turn(&p, 0);
        assert!(l.asker_due(&p, 0), "p's turn back");
        assert!(!l.take_bytes(q, 0, 50_000, false), "the bytes stay spent");
        assert!(l.take_bytes(q, 100, 50_000, false), "refilled at the rate");
        // A home: a bucket of 2 for p, 30 an hour in all.
        let mut l = AnswerLimit::default();
        assert!(l.allow(p, 0, 30, false) && l.allow(p, 0, 30, false));
        assert!(!l.allow(p, 0, 30, false), "p's bucket is empty");
        l.give_back(&p, 0, false);
        assert!(l.allow(p, 0, 30, false), "p's token back");
        let mut l = AnswerLimit::default();
        for _ in 0..30 {
            assert!(l.allow(PeerId::random(), 0, 30, false));
        }
        assert!(!l.allow(q, 0, 30, false), "the hour's 30 given");
        let r = PeerId::random();
        assert!(!l.allow(r, 0, 30, false));
        // Give back one of the 30.
        l.give_back(&p, 0, false);
        assert!(l.allow(r, 0, 30, false), "the hour's count back");
    }

    /// The review's case (N1): every answer dropped at its 15 s, and each of
    /// 2,000 identities asking again as soon as it is due. Over 5 minutes
    /// the bytes admitted stay within the cap (100,000 a second and a
    /// second's burst), and the askers kept within their bound. With the
    /// bytes given back too, about nine times the cap was admitted.
    #[test]
    fn askers_reasking_through_dropped_answers_stay_within_the_cap() {
        const ANSWER_BYTES: usize = 9_300;
        let mut l = AnswerLimit::default();
        let ids: Vec<PeerId> = (0..2000).map(|_| PeerId::random()).collect();
        let mut ready: VecDeque<PeerId> = ids.iter().copied().collect();
        let mut drops: VecDeque<(u64, PeerId, u64)> = VecDeque::new();
        let mut admitted = 0u64;
        let held = crate::below_votes::HELD_AT_MOST.as_millis() as u64;
        for ms in (0..300_000u64).step_by(10) {
            while drops.front().is_some_and(|d| d.0 <= ms) {
                let (_, p, at) = drops.pop_front().unwrap();
                l.give_back_turn(&p, at);
                ready.push_back(p);
            }
            while let Some(&p) = ready.front() {
                if !l.asker_due(&p, ms) || !l.take_bytes(p, ms, ANSWER_BYTES, false) {
                    break;
                }
                ready.pop_front();
                admitted += ANSWER_BYTES as u64;
                drops.push_back((ms + held, p, ms));
            }
            assert!(l.answered_order.len() <= ASKERS_KEPT);
        }
        let cap = RELAY_ANSWER_BYTES_PER_SEC * 300 + RELAY_ANSWER_BYTES_PER_SEC;
        assert!(admitted <= cap, "{admitted} bytes admitted, the cap {cap}");
        assert!(admitted >= cap - cap / 10, "the cap is used: {admitted}");
    }

    /// Turns given back never fill the askers' bound (the third review's
    /// N4), and the order stays bounded by the live turns. The review's
    /// case: 300-byte answers, 2,000 identities each asking again as soon
    /// as its answer is dropped at 15 s, through a hold that never lifts,
    /// for 50 minutes. A fresh asker once a second is never refused, and the
    /// order never holds more than twice the live turns and its slack. With
    /// the bound on the order, it filled at 483 s and refused everyone new.
    #[test]
    fn turns_given_back_never_fill_the_askers_bound() {
        const ANSWER_BYTES: usize = 300;
        let mut l = AnswerLimit::default();
        let ids: Vec<PeerId> = (0..2000).map(|_| PeerId::random()).collect();
        let mut ready: VecDeque<PeerId> = ids.iter().copied().collect();
        let mut drops: VecDeque<(u64, PeerId, u64)> = VecDeque::new();
        let held = crate::below_votes::HELD_AT_MOST.as_millis() as u64;
        let mut fresh = 0;
        for ms in (0..50 * MIN).step_by(100) {
            while drops.front().is_some_and(|d| d.0 <= ms) {
                let (_, p, at) = drops.pop_front().unwrap();
                l.give_back_turn(&p, at);
                ready.push_back(p);
            }
            while let Some(&p) = ready.front() {
                if !l.asker_due(&p, ms) || !l.take_bytes(p, ms, ANSWER_BYTES, false) {
                    break;
                }
                ready.pop_front();
                drops.push_back((ms + held, p, ms));
            }
            if ms % 1000 == 0 {
                assert!(l.take_bytes(PeerId::random(), ms, 1, false), "a fresh asker refused at {ms} ms");
                fresh += 1;
            }
            assert!(l.answered.len() <= ASKERS_KEPT);
            assert!(l.answered_order.len() <= 2 * l.answered.len() + ORDER_SLACK + 1, "the order at {ms} ms");
        }
        assert_eq!(fresh, 3000);
    }

    /// Through `answer_charged` and `refund`: a relay's asker whose answer
    /// was dropped is answered when it asks again.
    #[test]
    fn a_refunded_asker_is_answered_again() {
        let (ex, peers) = filled("refund", false, true);
        let asker = PeerId::random();
        let all: HashSet<PeerId> = peers.iter().copied().collect();
        let dialed = |p: &PeerId| *p == asker || all.contains(p);
        let req = records::encode_request();
        let (_, charge) = ex.answer_charged(asker, &req, &dialed, NOW);
        assert_eq!(ex.answer(asker, &req, &dialed, NOW), Answer::Refused, "within its 50 minutes");
        ex.refund(charge.expect("an answer, not a refusal"));
        assert_eq!(records_of(ex.answer(asker, &req, &dialed, NOW)).len(), 32);
        assert!(ex.answer_charged(asker, &req, &dialed, NOW).1.is_none(), "a refusal takes nothing");
    }

    /// One sample an hour at a relay (design 4.2): every asker in the hour
    /// gets the same records, less itself, so asking from many identities
    /// draws no more of the book; the next hour draws again. Drawn short
    /// (a relay just started), the sample is topped up from peers reached
    /// since. Drawn per answer, two askers would get two samples.
    #[test]
    fn a_relays_askers_in_one_hour_get_the_same_sample() {
        let (ex, peers) = filled("one-sample", false, true);
        let all: HashSet<PeerId> = peers.iter().copied().collect();
        let names = |a: Answer| {
            records_of(a).iter().map(|b| PeerRecord::decode(b).unwrap().peer_id().unwrap()).collect::<Vec<_>>()
        };
        let req = records::encode_request();
        let ask = |asker: PeerId, now: u64| {
            let dialed = |p: &PeerId| *p == asker || all.contains(p);
            names(ex.answer(asker, &req, &dialed, now))
        };
        let (a, b) = (ask(PeerId::random(), NOW), ask(PeerId::random(), NOW + 100));
        assert_eq!(a.len(), 32);
        assert_eq!(a, b, "the same sample in the hour");
        // A stored peer that asks gets the sample less itself.
        let inside = a[0];
        let c = ask(inside, NOW + 200);
        assert!(!c.contains(&inside) && c.iter().all(|p| a.contains(p)), "less the asker");
        // The protocol clock stepping forward two hours (inside the
        // records' life), then back an hour, changes nothing (the reviews'
        // L2 and N5): the hour is the exchange's monotonic one.
        assert_eq!(ask(PeerId::random(), NOW + 7200), a, "the protocol clock two hours ahead");
        assert_eq!(ask(PeerId::random(), NOW - 3600), a, "and then an hour behind");
        ex.skip(SAMPLE_EVERY);
        let next = ask(PeerId::random(), NOW);
        assert_eq!(next.len(), 32);
        assert_ne!(next, a, "drawn again the next hour");
        // A relay with nothing reached yet tops its sample up.
        let ex = exchange("one-sample-short", false, true);
        ex.started(Some(key(1)), NOW);
        let asker = PeerId::random();
        assert_eq!(records_of(ex.answer(asker, &req, &|_| true, NOW)), Vec::<Vec<u8>>::new());
        let exp = on_grid(NOW) + 3 * 3600;
        let p = key_n(500).public().to_peer_id();
        let answer = records::encode_answer(&Answer::Records(vec![record_of(&key_n(500), exp)])).unwrap();
        assert_eq!(ex.take(PeerId::random(), Source::Dialed, &answer, NOW), (1, 0));
        ex.connected(&[(p, 1)].into_iter().collect());
        let got = names(ex.answer(PeerId::random(), &req, &|_| true, NOW + 10));
        assert_eq!(got, vec![p], "topped up");
    }

    /// A relay gives at most 100,000 bytes of answers a second, a second of
    /// them at once, and fresh askers at most half: 10 answers of 10,000
    /// bytes at once, then one every 100 ms; fresh askers 5 at once, then
    /// one every 200 ms, while settled ones still get the rest.
    #[test]
    fn a_relays_answers_are_capped_by_bytes_with_half_for_settled_askers() {
        let mut l = AnswerLimit::default();
        let n = |l: &mut AnswerLimit, at: u64, fresh: bool, k: usize| {
            (0..k).filter(|_| l.take_bytes(PeerId::random(), at, 10_000, fresh)).count()
        };
        assert_eq!(n(&mut l, 0, false, 12), 10, "a second's bytes at once");
        assert_eq!(n(&mut l, 99, false, 2), 0, "not yet");
        assert_eq!(n(&mut l, 100, false, 2), 1, "one more each 100 ms");
        let mut l = AnswerLimit::default();
        assert_eq!(n(&mut l, 0, true, 12), 5, "fresh askers: half");
        assert_eq!(n(&mut l, 0, false, 12), 5, "settled askers: the rest");
        assert_eq!(n(&mut l, 100, true, 2), 0, "fresh: not yet");
        assert_eq!(n(&mut l, 200, true, 2), 1, "fresh: one each 200 ms");
        assert_eq!(n(&mut l, 1_200, false, 12), 10, "settled: a full second's bytes again");
        // Over an hour at full load: 100,000 bytes a second, 50,000 of
        // them fresh at most.
        let mut l = AnswerLimit::default();
        let (mut fresh, mut settled) = (0u64, 0u64);
        for ms in (0..3_600_000u64).step_by(50) {
            fresh += n(&mut l, ms, true, 1) as u64 * 10_000;
            settled += n(&mut l, ms, false, 1) as u64 * 10_000;
        }
        assert!(fresh <= 50_000 * 3600 + 50_000, "fresh {fresh}");
        assert!(fresh + settled <= 100_000 * 3600 + 100_000, "all {}", fresh + settled);
        assert!(settled >= 50_000 * 3600 - 20_000, "settled {settled}: the other half, less rounding");
    }

    /// Past [`ASKERS_KEPT`] askers in the hour, a new asker is refused
    /// until the oldest are an hour old.
    #[test]
    fn a_relay_keeps_at_most_an_hours_askers() {
        let mut l = AnswerLimit::default();
        for i in 0..ASKERS_KEPT as u64 {
            // Spread so the bytes never run out: one 100-byte answer a ms.
            assert!(l.take_bytes(PeerId::random(), i, 100, false), "asker {i}");
        }
        let late = ASKERS_KEPT as u64;
        assert!(!l.take_bytes(PeerId::random(), late, 100, false), "past the bound");
        assert!(l.take_bytes(PeerId::random(), 50 * MIN, 100, false), "the first are 50 minutes old");
        assert!(l.answered.len() <= ASKERS_KEPT);
    }

    /// Throwaway peer IDs can't take a relay's kept half (the second
    /// review's N-L6, by bytes since 10 November): 300 peers just
    /// connected get at most 50,000 bytes of full answers between them, and
    /// peers connected 10 minutes (shortened here) still get the other
    /// half. A refused asker is refused whole, never sent part.
    #[test]
    fn fresh_peer_ids_cant_take_the_half_kept_for_settled_peers() {
        let req = records::encode_request();
        // Fresh for 5 s: the fresh peers stay fresh however slowly the test
        // runs, and the settled ones settle by the exchange's clock.
        let t = Timings { useful_after: Duration::from_secs(5), ..Timings::default() };
        let ex = Exchange::new(NID, false, true, dir("limit-kept").join("p2p").join("record-seq"), t);
        ex.started(Some(key(1)), NOW);
        let exp = on_grid(NOW) + 3 * 3600;
        let stored: Vec<PeerId> = (0..40u32).map(|i| key_n(i).public().to_peer_id()).collect();
        for src in 0..5u32 {
            let rs: Vec<Vec<u8>> = (0..8).map(|i| record_of(&key_n(src * 8 + i), exp)).collect();
            let answer = records::encode_answer(&Answer::Records(rs)).unwrap();
            assert_eq!(ex.take(PeerId::random(), Source::Dialed, &answer, NOW), (8, 0));
        }
        let settled: Vec<PeerId> = (0..300).map(|_| PeerId::random()).collect();
        let mut up: BTreeMap<PeerId, u64> = settled.iter().chain(&stored).map(|p| (*p, 1)).collect();
        ex.connected(&up);
        ex.skip(Duration::from_millis(5_100));
        let fresh: Vec<PeerId> = (0..300).map(|_| PeerId::random()).collect();
        up.extend(fresh.iter().map(|p| (*p, 1)));
        ex.connected(&up);
        let dialed = |p: &PeerId| stored.contains(p);
        let started = std::time::Instant::now();
        let answered = |ps: &[PeerId]| {
            let mut bytes = 0;
            for p in ps {
                let b = ex.answer_bytes(*p, &req, &dialed, NOW);
                if matches!(records::decode_answer(&b).unwrap(), Answer::Records(ref rs) if rs.len() == 32) {
                    bytes += b.len() as u64;
                }
            }
            bytes
        };
        let (fresh_bytes, settled_bytes) = (answered(&fresh), answered(&settled));
        // What refilled while the test ran.
        let refill = started.elapsed().as_millis() as u64 * 100 + 1;
        assert!(fresh_bytes > 40_000 && fresh_bytes <= 50_000 + refill / 2, "fresh IDs: {fresh_bytes} bytes");
        assert!(settled_bytes > 40_000 && fresh_bytes + settled_bytes <= 100_000 + refill, "settled: {settled_bytes}");
    }

    /// A peer's token bucket: 2 at once, then one more each half hour.
    #[test]
    fn a_peers_bucket_refills_at_two_an_hour() {
        let p = PeerId::random();
        let mut l = AnswerLimit::default();
        const MIN: u64 = 60_000;
        assert!(l.allow(p, 0, 600, false));
        assert!(l.allow(p, 0, 600, false));
        assert!(!l.allow(p, 29 * MIN, 600, false), "nothing back yet");
        assert!(l.allow(p, 30 * MIN, 600, false), "one back after half an hour");
        assert!(!l.allow(p, 31 * MIN, 600, false));
        assert!(l.allow(p, 130 * MIN, 600, false));
        assert!(l.allow(p, 130 * MIN, 600, false), "full again, 2 at once");
        assert!(!l.allow(p, 130 * MIN, 600, false));
        assert!(l.buckets.len() <= 1);
    }

    /// A rack without the relay role refuses a stranger; with it, it
    /// answers. A peer not connected is refused by both.
    #[test]
    fn a_rack_without_the_relay_role_refuses_a_stranger() {
        let req = records::encode_request();
        let none = |_: &PeerId| false;
        for (relay, answered) in [(false, false), (true, true)] {
            let ex = exchange(&format!("stranger-{relay}"), false, relay);
            ex.started(Some(key(1)), NOW);
            let stranger = PeerId::random();
            assert_eq!(ex.answer(stranger, &req, &none, NOW), Answer::Refused, "not connected");
            ex.connected(&[(stranger, 1)].into_iter().collect());
            assert_eq!(matches!(ex.answer(stranger, &req, &none, NOW), Answer::Records(_)), answered, "{relay}");
        }
    }

    /// A peer's own record, given when it came in, is never handed on,
    /// even once this host dialed and reaches it: that bucket is never
    /// answered from. A record a peer that came in gives of a third peer
    /// is not kept. A newer record from a peer it dialed is handed on.
    #[test]
    fn a_record_from_a_peer_that_came_in_is_never_handed_on() {
        let ex = exchange("inbound-bucket", false, true);
        ex.started(Some(key(1)), NOW);
        let p = key_n(77).public().to_peer_id();
        let exp = on_grid(NOW) + 3 * 3600;
        let answer = records::encode_answer(&Answer::Records(vec![record_of(&key_n(77), exp)])).unwrap();
        assert_eq!(ex.take(PeerId::random(), Source::Inbound, &answer, NOW), (0, 0), "a third peer's");
        assert_eq!(ex.held(), 0);
        assert_eq!(ex.take(p, Source::Inbound, &answer, NOW), (1, 0), "its own");
        ex.connected(&[(p, 1)].into_iter().collect());
        let req = records::encode_request();
        let asker = PeerId::random();
        let dialed = |q: &PeerId| *q == p || *q == asker;
        assert_eq!(records_of(ex.answer(asker, &req, &dialed, NOW)), Vec::<Vec<u8>>::new());
        let newer = Unsigned {
            network_id: NID,
            state: RecordState::Open,
            roles: Roles::default(),
            seq: 2,
            expires: exp,
            addrs: vec![ONION.parse().unwrap()],
        };
        let newer = PeerRecord::sign(&newer, &key_n(77)).unwrap().1;
        let answer = records::encode_answer(&Answer::Records(vec![newer.clone()])).unwrap();
        assert_eq!(ex.take(PeerId::random(), Source::Dialed, &answer, NOW), (1, 0));
        // Another asker (a relay answers each once in 50 minutes), the next
        // hour (the sample is drawn once an hour).
        let asker = PeerId::random();
        let dialed = |q: &PeerId| *q == p || *q == asker;
        ex.skip(SAMPLE_EVERY);
        ex.connected(&[(p, 1)].into_iter().collect());
        assert_eq!(records_of(ex.answer(asker, &req, &dialed, NOW)), vec![newer]);
    }

    /// An answer that isn't one counts against its sender, as a refused
    /// record does; a refusal doesn't.
    #[test]
    fn a_malformed_answer_counts_against_its_sender() {
        let ex = exchange("malformed", true, false);
        let from = PeerId::random();
        assert_eq!(ex.take(from, Source::Dialed, b"not an answer", NOW), (0, 1));
        assert_eq!(ex.refused_from(&from), 1);
        let refused = records::encode_answer(&Answer::Refused).unwrap();
        assert_eq!(ex.take(from, Source::Dialed, &refused, NOW), (0, 0));
        assert_eq!(ex.refused_from(&from), 1);
    }

    /// A contact follows the host's table: a new connection (a new count)
    /// starts its wait and its deliveries afresh; a peer that left is kept
    /// as reached for the hour, and peers gone are kept up to the bound.
    #[test]
    fn contacts_follow_the_hosts_table() {
        let ex = exchange("contacts", true, false);
        let p = PeerId::random();
        ex.connected(&[(p, 1)].into_iter().collect());
        ex.delivered(&p);
        assert!(ex.lock().contacts[&p].useful);
        ex.connected(&[(p, 2)].into_iter().collect());
        assert!(!ex.lock().contacts[&p].useful, "a new connection starts afresh");
        ex.connected(&Default::default());
        let c = ex.lock().contacts[&p];
        assert!(c.up_seq.is_none() && reached(Some(&c), ex.now_ms(), 3_600_000));
        ex.delivered(&p);
        assert!(!ex.lock().contacts[&p].useful, "no delivery counts once it left");
        for _ in 0..CONTACTS_GONE_KEPT + 50 {
            ex.connected(&[(PeerId::random(), 1)].into_iter().collect());
        }
        ex.connected(&Default::default());
        assert_eq!(ex.lock().contacts.len(), 1024);
    }

    #[test]
    fn a_relays_public_address_is_its_first_public_tcp_one() {
        let id = PeerId::random();
        let addrs: Vec<Multiaddr> = [
            "/ip4/10.0.0.2/tcp/4001".to_string(),
            "/ip4/198.51.100.7/udp/4001/quic-v1".to_string(),
            format!("/ip4/198.51.100.7/tcp/4001/p2p/{id}"),
            ONION.to_string(),
        ]
        .iter()
        .map(|a| a.parse().unwrap())
        .collect();
        assert_eq!(public_addr(&addrs), Some("/ip4/198.51.100.7/tcp/4001".parse().unwrap()));
        assert_eq!(public_addr(&addrs[..1]), None);
        assert_eq!(public_addr(&["/ip4/127.0.0.1/tcp/4001".parse().unwrap()]), None, "a devnet's loopback");
    }

    /// The sequence number is kept on disk before the record goes out, and
    /// a restart in the same 10 minutes goes on from it: without the file
    /// it would take the time's floor again, and peers holding the last
    /// record would refuse the next.
    #[tokio::test]
    async fn the_sequence_number_rises_across_a_restart() {
        let path = dir("seq").join("p2p").join("record-seq");
        let ex = Exchange::new(NID, true, false, path.clone(), Timings::default());
        ex.started(Some(key(1)), NOW);
        ex.look(up_look(), NOW).await;
        let first = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(first.seq, on_grid(NOW));
        assert_eq!(read_seq(&path), Ok(Some(first.seq)));
        // A restart a minute later.
        let ex = Exchange::new(NID, true, false, path.clone(), Timings::default());
        ex.started(Some(key(1)), NOW + 60);
        ex.look(up_look(), NOW + 60).await;
        let second = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(second.seq, first.seq + 1);
    }

    /// A file that doesn't hold a number: a warning, and the next record's
    /// number is the time rounded down to 10 minutes, plus 10 minutes.
    #[tokio::test]
    async fn a_seq_file_that_cant_be_read_starts_ten_minutes_ahead() {
        let path = dir("seq-bad").join("p2p").join("record-seq");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, "not a number").unwrap();
        let ex = Exchange::new(NID, true, false, path.clone(), Timings::default());
        ex.started(Some(key(1)), NOW);
        ex.look(up_look(), NOW).await;
        let r = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(r.seq, on_grid(NOW) + 600);
        assert_eq!(read_seq(&path), Ok(Some(r.seq)), "written over");
    }

    /// No record carries a time finer than 10 minutes, in its bytes: three
    /// records signed through `look`, by three starts a second and nine
    /// minutes apart in one window, differ only in `seq` (by one each) and
    /// the signature.
    #[tokio::test]
    async fn signed_records_a_second_and_nine_minutes_apart_differ_only_in_seq_and_signature() {
        let path = dir("bytes").join("p2p").join("record-seq");
        let w = on_grid(NOW);
        let mut out = Vec::new();
        for t in [w + 5, w + 6, w + 545] {
            let ex = Exchange::new(NID, true, false, path.clone(), Timings::default());
            ex.started(Some(key(2)), t);
            ex.look(up_look(), t).await;
            out.push(ex.own_record().unwrap());
        }
        let seq_at = 4 + 32 + 32 + 2;
        for pair in out.windows(2) {
            let (a, b) = (&pair[0], &pair[1]);
            assert_eq!(a.len(), b.len());
            let differ: Vec<usize> = (0..a.len()).filter(|i| a[*i] != b[*i]).collect();
            assert!(differ.iter().all(|i| (seq_at..seq_at + 8).contains(i) || *i >= a.len() - 64), "{differ:?}");
            let seq = |r: &[u8]| u64::from_be_bytes(r[seq_at..seq_at + 8].try_into().unwrap());
            assert_eq!(seq(b), seq(a) + 1);
        }
    }

    /// A home's own record holds its onion address alone, no role, and is
    /// signed by the identity the host started with. A record no receiver
    /// would take (a home's with an IP address) is never made. Down
    /// withdraws it at the look, and the `unreachable` record then goes
    /// out in its place.
    #[tokio::test]
    async fn a_homes_record_is_its_onion_address_signed_by_its_host() {
        let ex = exchange("home", true, false);
        ex.started(Some(key(3)), NOW);
        ex.look(Look { public: Some("/ip4/198.51.100.7/tcp/4001".into()), ..up_look() }, NOW).await;
        assert!(ex.own_record().is_none(), "a home's record with an IP address is never made");
        ex.look(up_look(), NOW + 30).await;
        let r = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(r.peer_id(), Some(key(3).public().to_peer_id()));
        assert!(r.roles.none());
        assert_eq!(r.addrs, vec![ONION.parse::<Multiaddr>().unwrap()]);
        ex.look(Look { reach: Reach::Down, ..up_look() }, NOW + 60).await;
        let gone = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!((gone.state, gone.seq), (RecordState::Unreachable, r.seq + 1));
    }

    /// A start drops the record being signed and gives nothing until its
    /// first look; a new identity starts with no record.
    #[tokio::test]
    async fn a_start_gives_nothing_until_its_first_look() {
        let ex = exchange("start", false, true);
        ex.started(Some(key(4)), NOW);
        ex.look(up_look(), NOW).await;
        assert!(ex.own_record().is_some());
        ex.started(Some(key(4)), NOW + 1);
        assert!(ex.own_record().is_none(), "nothing before the first look");
        ex.look(up_look(), NOW + 2).await;
        let same = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(same.peer_id(), Some(key(4).public().to_peer_id()));
        assert!(same.roles.relay);
        ex.started(Some(key(5)), NOW + 3);
        ex.look(up_look(), NOW + 4).await;
        let new = PeerRecord::decode(&ex.own_record().unwrap()).unwrap();
        assert_eq!(new.peer_id(), Some(key(5).public().to_peer_id()));
        assert!(new.seq > same.seq);
    }

    /// A relay's book, first-hand only, drops a home's record another peer
    /// handed on, and learns it once the home gives it itself, though the
    /// exchange holds those very bytes already: the book hears a record
    /// held already again too. Without that, whichever came first decided.
    #[test]
    fn a_first_hand_book_learns_a_record_held_already_from_its_own_peer() {
        use crate::sm::address_book::{Cfg, Peer as BookPeer, Rule};
        let d = dir("first-hand-again");
        let book =
            Arc::new(crate::book::BookShell::open(Cfg::relay_first_hand(Rule::Teller), d.join("book.json"), NOW));
        let ex =
            Exchange::with_book(NID, false, true, d.join("p2p").join("record-seq"), Timings::default(), book.clone());
        let home = key(2);
        let home_id = home.public().to_peer_id();
        let answer = records::encode_answer(&Answer::Records(vec![record_of(&home, on_grid(NOW) + 3 * 3600)])).unwrap();
        // Another peer hands the home's record on: held, and dropped by the
        // book (first-hand only).
        assert_eq!(ex.take(PeerId::random(), Source::Dialed, &answer, NOW), (1, 0));
        assert!(!book.snapshot().entries.contains_key(&BookPeer(home_id)), "not first-hand");
        // The home gives the same bytes itself: the book learns it.
        assert_eq!(ex.take(home_id, Source::Inbound, &answer, NOW), (0, 0), "held already");
        assert!(book.snapshot().entries.contains_key(&BookPeer(home_id)), "first-hand, from the home");
    }

    /// A relay keeps the next ask of a peer only while it keeps the peer's
    /// contact: after 5,000 peers came, were asked and went, it keeps at
    /// most the contacts' bound (the second review's N-M1).
    #[test]
    fn a_relay_forgets_the_asks_of_peers_long_gone() {
        let ex = exchange("asks-bound", false, true);
        ex.started(Some(key(1)), NOW);
        for _ in 0..5000 {
            let p = PeerId::random();
            ex.connected(&[(p, 1)].into_iter().collect());
            assert!(ex.ask_due(p));
        }
        ex.connected(&Default::default());
        assert!(ex.asks_kept() <= CONTACTS_GONE_KEPT, "{} kept", ex.asks_kept());
    }

    /// A peer is asked once, then not again until its time, even if it
    /// reconnects; then again; and sooner if its answer held no record of
    /// itself (the second review's N-M2 and N-L4).
    #[test]
    fn a_peer_is_asked_once_an_hour_whatever_its_connections() {
        // A minute and 15 s, stepped on the exchange's clock: the checks
        // between the steps can't outrun them however slowly they run.
        let t = Timings { ask_every: Duration::from_secs(60), ask_soon: Duration::from_secs(15), ..Timings::default() };
        let ex = Exchange::new(NID, false, true, dir("ask-due").join("p2p").join("record-seq"), t);
        ex.started(Some(key(1)), NOW);
        let p = PeerId::random();
        ex.connected(&[(p, 1)].into_iter().collect());
        assert!(ex.ask_due(p), "due at first");
        assert!(!ex.ask_due(p), "not again at once");
        ex.connected(&Default::default());
        ex.connected(&[(p, 2)].into_iter().collect());
        assert!(!ex.ask_due(p), "a reconnect doesn't make it due");
        // Its time is the minute less a tenth at most, drawn at random.
        ex.skip(Duration::from_secs(50));
        assert!(!ex.ask_due(p), "not before its time");
        ex.skip(Duration::from_secs(11));
        assert!(ex.ask_due(p), "due again after its time");
        assert!(!ex.ask_due(p));
        ex.ask_soon(p, Source::Inbound);
        ex.skip(Duration::from_secs(16));
        assert!(ex.ask_due(p), "sooner when its answer held no record of itself");
    }

    /// A record is handed on only while this host reached its peer within
    /// [`Timings::reached_within`] (the second review's N-M3, R1).
    #[test]
    fn a_record_goes_out_only_while_its_peer_was_reached_lately() {
        // A minute, stepped on the exchange's clock.
        let t = Timings { reached_within: Duration::from_secs(60), ..Timings::default() };
        let ex = Exchange::new(NID, false, true, dir("reached").join("p2p").join("record-seq"), t);
        ex.started(Some(key(1)), NOW);
        let k = key_n(41);
        let p = k.public().to_peer_id();
        let r = record_of(&k, on_grid(NOW) + 3 * 3600);
        let answer = records::encode_answer(&Answer::Records(vec![r.clone()])).unwrap();
        assert_eq!(ex.take(p, Source::Dialed, &answer, NOW), (1, 0));
        let dialed = |q: &PeerId| *q == p;
        let req = records::encode_request();
        ex.connected(&[(p, 1)].into_iter().collect());
        ex.connected(&Default::default());
        let ask = |asker: PeerId| {
            ex.connected(&[(asker, 1)].into_iter().collect());
            records_of(ex.answer(asker, &req, &dialed, NOW))
        };
        assert_eq!(ask(PeerId::random()), vec![r.clone()], "reached just now");
        ex.skip(Duration::from_secs(59));
        assert_eq!(ask(PeerId::random()), vec![r.clone()], "reached within the time");
        ex.skip(Duration::from_secs(2));
        assert_eq!(ask(PeerId::random()), Vec::<Vec<u8>>::new(), "not reached within the time");
    }

    /// Who takes part, plan by plan (the second review's N-M3, R5): a
    /// home's onion host, a rack's or a devnet node's only host, and no
    /// other: not a home without Tor, through the relays, a home Bootstrap
    /// (one host at home with Tor) or a rack behind sentries.
    #[test]
    fn only_an_onion_host_a_rack_or_a_devnet_node_takes_part() {
        use crate::hosts::HostPlan::*;
        assert_eq!(slot(HomeTor, true), Some(Slot::OnionHost));
        assert_eq!(slot(HomeTor, false), None, "a home Bootstrap");
        assert_eq!(slot(HomeViaRelays, false), None);
        assert_eq!(slot(HomeWithoutTor, false), None);
        assert_eq!(slot(RackBehindSentries, false), None);
        assert_eq!(slot(Rack, false), Some(Slot::OnlyHost));
        assert_eq!(slot(Devnet, false), Some(Slot::OnlyHost));
    }

    /// A look is stepped at once while a record is being signed: what is
    /// handed out follows it, so a withdrawal never waits on a signature
    /// (the second review's N-L2). Here the renewal of the open record is
    /// being signed when the service goes down.
    #[tokio::test]
    async fn a_look_while_signing_withdraws_at_once() {
        let t = Timings { sign_delay: Duration::from_millis(500), ..Timings::default() };
        let ex = Exchange::new(NID, true, false, dir("withdraw-now").join("p2p").join("record-seq"), t);
        ex.started(Some(key(1)), NOW);
        ex.look(up_look(), NOW).await;
        let open = ex.own_record().expect("open");
        let expires = PeerRecord::decode(&open).unwrap().expires;
        let late = expires - 1800;
        let (m, start) = ex.look_now(up_look(), late).expect("a renewal");
        assert_eq!(ex.own_record(), Some(open), "still handed out while renewing");
        let signing = tokio::spawn({
            let ex = ex.clone();
            async move { ex.sign_and_save(m, late, start).await }
        });
        assert_eq!(ex.look_now(Look { reach: Reach::Down, ..up_look() }, late + 1), None);
        assert_eq!(ex.own_record(), None, "withdrawn before the signature is done");
        signing.await.unwrap();
        assert_eq!(ex.own_record(), None, "the renewed open record isn't handed out either");
    }

    /// Two starts' signatures can't leave a lower number on disk: a number
    /// not above the file's is refused (the second review's N-L3).
    #[test]
    fn the_number_on_disk_never_goes_down() {
        let path = dir("seq-down").join("p2p").join("record-seq");
        write_seq(&path, 100).unwrap();
        assert!(write_seq(&path, 100).is_err());
        assert!(write_seq(&path, 99).is_err());
        assert_eq!(read_seq(&path).unwrap(), Some(100));
        write_seq(&path, 101).unwrap();
        assert_eq!(read_seq(&path).unwrap(), Some(101));
        let stale = path.with_file_name(".record-seq.1.0.tmp");
        std::fs::write(&stale, "7\n").unwrap();
        remove_stale_temporaries(&path);
        assert!(!stale.exists(), "a crash's leftover is removed at start");
    }

    /// Through the exchange, the second review's N-H1 sequence: relay R1
    /// holds R2's record from R2, which it dialed, and hands it out. A peer
    /// that came in gives R1 R2's next record; R2 then gives it too. R2 is
    /// in R1's answers throughout, with its newest record.
    #[test]
    fn a_peer_that_came_in_cant_take_a_relay_out_of_the_answers() {
        let ex = exchange("n-h1", false, true);
        ex.started(Some(key(1)), NOW);
        let k2 = key_n(202);
        let r2 = k2.public().to_peer_id();
        let home = PeerId::random();
        let make = |seq: u64| {
            let u = Unsigned {
                network_id: NID,
                state: RecordState::Open,
                roles: Roles::default(),
                seq,
                expires: on_grid(NOW) + 3 * 3600,
                addrs: vec![ONION.parse().unwrap()],
            };
            records::encode_answer(&Answer::Records(vec![PeerRecord::sign(&u, &k2).unwrap().1])).unwrap()
        };
        ex.connected(&[(r2, 1), (home, 1)].into_iter().collect());
        let dialed = |q: &PeerId| *q == r2;
        let req = records::encode_request();
        let seqs_in_answer = || {
            let asker = PeerId::random();
            ex.connected(&[(r2, 1), (home, 1), (asker, 1)].into_iter().collect());
            records_of(ex.answer(asker, &req, &dialed, NOW))
                .iter()
                .map(|b| PeerRecord::decode(b).unwrap())
                .filter(|r| r.peer_id() == Some(r2))
                .map(|r| r.seq)
                .collect::<Vec<_>>()
        };
        assert_eq!(ex.take(r2, Source::Dialed, &make(100), NOW), (1, 0));
        assert_eq!(seqs_in_answer(), vec![100]);
        assert_eq!(ex.take(home, Source::Inbound, &make(101), NOW), (1, 0));
        assert_eq!(seqs_in_answer(), vec![101], "carried in, still handed out");
        assert_eq!(ex.take(r2, Source::Dialed, &make(101), NOW), (0, 0), "the same again");
        assert_eq!(seqs_in_answer(), vec![101]);
    }

    /// Peers this host dialed are looked at first for an ask, then, with
    /// the relay role, the others from a point chosen at random (the
    /// second review's N-M2): no peer that came in goes first by its ID.
    #[test]
    fn dialed_peers_are_asked_first_and_the_others_from_a_random_point() {
        let mut up: Vec<PeerId> = (0..6).map(|_| PeerId::random()).collect();
        up.sort();
        let mine = [up[4], up[5]];
        let dialed = |p: &PeerId| mine.contains(p);
        let order = |relay, r| ask_order(up.clone(), &dialed, relay, r);
        let first: Vec<(PeerId, Source)> = order(true, 0);
        assert_eq!(&first[..2], &[(up[4], Source::Dialed), (up[5], Source::Dialed)]);
        assert_eq!(first[2..].iter().map(|(p, _)| *p).collect::<Vec<_>>(), up[..4].to_vec());
        let from_two = order(true, 2);
        assert_eq!(from_two[2..].iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![up[2], up[3], up[0], up[1]]);
        assert!(from_two[2..].iter().all(|(_, s)| *s == Source::Inbound));
        assert_eq!(order(false, 2), first[..2].to_vec(), "without the relay role, only the peers it dialed");
    }

    /// How a fake host answers one ask in the loop tests.
    enum Reply {
        Answer(Vec<u8>),
        Fail(p2p::HostError),
        Stall,
        After(Duration, Vec<u8>),
    }

    /// Runs [`ask_loop`] over a fake host: `up` is who is connected,
    /// `reply` how each ask is answered. Every peer in `up` and in `later`
    /// has a contact. The asks made, in order, and the loop's task.
    fn fake_loop(
        ex: &Arc<Exchange>,
        up: Arc<Mutex<Vec<PeerId>>>,
        later: &[PeerId],
        dialed: HashSet<PeerId>,
        reply: impl Fn(PeerId) -> Reply + Send + Sync + 'static,
    ) -> (Arc<Mutex<Vec<PeerId>>>, tokio::task::JoinHandle<()>) {
        let all: BTreeMap<PeerId, u64> = up.lock().unwrap().iter().chain(later).map(|p| (*p, 1)).collect();
        ex.connected(&all);
        let asked: Arc<Mutex<Vec<PeerId>>> = Arc::default();
        let reply = Arc::new(reply);
        let log = asked.clone();
        let ask: AskFn = Arc::new(move |peer| {
            log.lock().unwrap().push(peer);
            let r = reply(peer);
            Box::pin(async move {
                match r {
                    Reply::Answer(b) => Ok(b),
                    Reply::Fail(e) => Err(e),
                    Reply::Stall => futures::future::pending().await,
                    Reply::After(d, b) => {
                        tokio::time::sleep(d).await;
                        Ok(b)
                    }
                }
            })
        });
        let connected: Connected = Arc::new(move || up.lock().unwrap().clone());
        let dialed: Arc<dyn Fn(&PeerId) -> bool + Send + Sync> = Arc::new(move |p| dialed.contains(p));
        let clock: Arc<dyn node_api::Clock> = Arc::new(node_api::ManualClock::at(NOW));
        let task = tokio::spawn(ask_loop(ex.clone(), connected, ask, dialed, clock, || true));
        (asked, task)
    }

    fn times(asked: &Mutex<Vec<PeerId>>, p: &PeerId) -> usize {
        asked.lock().unwrap().iter().filter(|q| *q == p).count()
    }

    fn loop_timings() -> Timings {
        Timings {
            ask_check: Duration::from_millis(50),
            ask_gap: Duration::from_millis(10),
            ask_soon: Duration::from_millis(200),
            ask_within: Duration::from_secs(10),
            ..Timings::default()
        }
    }

    fn empty_answer() -> Vec<u8> {
        records::encode_answer(&Answer::Records(vec![])).unwrap()
    }

    fn own_answer(k: &Keypair) -> Vec<u8> {
        records::encode_answer(&Answer::Records(vec![record_of(k, on_grid(NOW) + 3 * 3600)])).unwrap()
    }

    /// The loop's wiring of [`Exchange::ask_soon`]: a relay asks a peer
    /// that came in (a home) whose answer holds no record of itself again
    /// within the short wait, not an hour later (the third review's M-g).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_peer_whose_answer_holds_no_record_of_itself_is_asked_again_soon() {
        let ex = Exchange::new(NID, false, true, dir("loop-soon").join("record-seq"), loop_timings());
        let p = PeerId::random();
        let (asked, task) =
            fake_loop(&ex, Arc::new(Mutex::new(vec![p])), &[], HashSet::new(), |_| Reply::Answer(empty_answer()));
        tokio::time::sleep(Duration::from_millis(1000)).await;
        task.abort();
        assert_eq!(times(&asked, &p), 2, "asked again soon once, then its hour");
    }

    /// Dialed peers have ask slots of their own: 8 asks of peers that came
    /// in, stalled, don't delay a dialed peer's ask (the third review's
    /// M-h).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn stalled_asks_of_peers_that_came_in_never_hold_up_a_dialed_peer() {
        let ex = Exchange::new(NID, false, true, dir("loop-slots").join("record-seq"), loop_timings());
        let inbound: Vec<PeerId> = (0..ASKS_AT_ONCE).map(|_| PeerId::random()).collect();
        let k = key(40);
        let d = k.public().to_peer_id();
        let up = Arc::new(Mutex::new(inbound.clone()));
        let answer = own_answer(&k);
        let (asked, task) = fake_loop(&ex, up.clone(), &[d], [d].into(), move |p| {
            if p == d {
                Reply::Answer(answer.clone())
            } else {
                Reply::Stall
            }
        });
        let started = Instant::now();
        while asked.lock().unwrap().len() < ASKS_AT_ONCE {
            assert!(started.elapsed() < Duration::from_secs(5), "the 8 asks never started");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        up.lock().unwrap().push(d);
        tokio::time::sleep(Duration::from_millis(500)).await;
        task.abort();
        assert_eq!(times(&asked, &d), 1, "the dialed peer was asked");
    }

    /// An ask that ends frees its slot for a new round at once: the ninth
    /// peer that came in is asked as soon as one of the first eight
    /// answers, not at the next check, 30 s on (the third review's N3-L3).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_freed_slot_starts_the_next_round() {
        let t = Timings { ask_check: Duration::from_secs(30), ..loop_timings() };
        let ex = Exchange::new(NID, false, true, dir("loop-freed").join("record-seq"), t);
        let peers: Vec<Keypair> = (0..9).map(|i| key_n(700 + i)).collect();
        let ids: Vec<PeerId> = peers.iter().map(|k| k.public().to_peer_id()).collect();
        let answers: HashMap<PeerId, Vec<u8>> =
            peers.iter().map(|k| (k.public().to_peer_id(), own_answer(k))).collect();
        let (asked, task) = fake_loop(&ex, Arc::new(Mutex::new(ids)), &[], HashSet::new(), move |p| {
            Reply::After(Duration::from_millis(100), answers[&p].clone())
        });
        tokio::time::sleep(Duration::from_millis(1500)).await;
        task.abort();
        assert_eq!(asked.lock().unwrap().len(), 9, "the ninth waited for the check");
    }

    /// Rounds never follow one another faster than the gap, however fast
    /// asks end and however soon a peer is due again: no busy loop.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rounds_of_asks_never_follow_faster_than_the_gap() {
        let t = Timings {
            ask_check: Duration::from_secs(30),
            ask_gap: Duration::from_millis(100),
            ask_every: Duration::ZERO,
            ..loop_timings()
        };
        let ex = Exchange::new(NID, true, false, dir("loop-gap").join("record-seq"), t);
        let p = PeerId::random();
        let (asked, task) =
            fake_loop(&ex, Arc::new(Mutex::new(vec![p])), &[], [p].into(), |_| Reply::Answer(empty_answer()));
        tokio::time::sleep(Duration::from_millis(1000)).await;
        task.abort();
        let n = times(&asked, &p);
        assert!((3..=15).contains(&n), "asked {n} times in a second");
    }

    /// A relay's ask of a home that timed out or failed on the way is tried
    /// again within the short wait; one the peer can't take because it
    /// doesn't speak `/peers` (an older release) waits its hour (the third
    /// review's N3-L4).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_or_timed_out_ask_is_tried_again_soon_but_not_an_older_release() {
        let t = Timings { ask_within: Duration::from_millis(100), ..loop_timings() };
        let ex = Exchange::new(NID, false, true, dir("loop-fail").join("record-seq"), t);
        let (failed, older, slow) = (PeerId::random(), PeerId::random(), PeerId::random());
        let up = Arc::new(Mutex::new(vec![failed, older, slow]));
        let (asked, task) = fake_loop(&ex, up, &[], HashSet::new(), move |p| {
            if p == failed {
                Reply::Fail(p2p::HostError::Request(p2p::RequestError {
                    kind: p2p::RequestFailure::Refused,
                    why: "stream reset".into(),
                }))
            } else if p == older {
                Reply::Fail(p2p::HostError::Unsupported("no /peers".into()))
            } else {
                Reply::Stall
            }
        });
        tokio::time::sleep(Duration::from_millis(1200)).await;
        task.abort();
        assert_eq!(times(&asked, &failed), 2, "a failed ask, tried again soon once");
        assert_eq!(times(&asked, &slow), 2, "a timed out ask, tried again soon once");
        assert_eq!(times(&asked, &older), 1, "an older release waits its hour");
    }

    /// A relay whose chosen home has just let it go: the round took its
    /// list while the home was connected, and the ask goes out once the
    /// home has closed the connection. The ask fails at once: no `/peers`
    /// request reaches the home and the relay doesn't dial it, though
    /// Kademlia holds the home's address and a sync request does dial it.
    /// Request-response dials a peer that isn't connected: without p2p's
    /// rule for `/peers`, the ask connects the two again and the home is
    /// asked.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_relay_never_dials_back_a_home_that_just_let_it_go() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let deadline = Instant::now() + Duration::from_secs(30);
        let host = |port: u64| {
            let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
            let c = p2p::HostConfig::memory(p2p::Identity::FreshPerSession, vec![addr.clone()]);
            let (host, handle, events) =
                p2p::Host::new(c, |_: p2p::Topic, _: &PeerId, _: &[u8]| p2p::Validation::Accept).unwrap();
            let id = host.local_peer_id();
            host.spawn();
            (handle, events, addr.with_p2p(id).unwrap(), id)
        };
        let (relay, mut relay_events, relay_addr, relay_id) = host(7_053_101);
        tokio::spawn(async move { while relay_events.recv().await.is_some() {} });
        let (home, mut home_events, _, home_id) = host(7_053_102);
        // What reaches the home: `/peers` requests (dropped, so refused),
        // and the relay's connections.
        let (peers_asks, relay_conns) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (asks_in, conns_in) = (peers_asks.clone(), relay_conns.clone());
        tokio::spawn(async move {
            while let Some(e) = home_events.recv().await {
                match e {
                    p2p::Event::SyncRequest(r) if r.protocol == SyncProtocol::Peers => {
                        asks_in.fetch_add(1, Ordering::SeqCst);
                    }
                    p2p::Event::PeerConnected(p) if p == relay_id => {
                        conns_in.fetch_add(1, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
        });
        home.dial(relay_addr).await.unwrap();
        while !relay.connected_peers().await.unwrap().contains(&home_id)
            || relay.routing_addrs(home_id).await.unwrap().is_empty()
        {
            assert!(Instant::now() < deadline, "the relay never held the home's address");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // Kademlia's first lookups, which dial the peers they name, are over.
        tokio::time::sleep(Duration::from_secs(2)).await;
        home.disconnect(relay_id).await.unwrap();
        while relay.connected_peers().await.unwrap().contains(&home_id) {
            assert!(Instant::now() < deadline, "the home never let the relay go");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // The round's list, taken while the home was connected.
        let ex = Exchange::new(NID, false, true, dir("loop-let-go").join("record-seq"), loop_timings());
        ex.connected(&BTreeMap::from([(home_id, 1)]));
        let connected: Connected = Arc::new(move || vec![home_id]);
        let (asks, at_once) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (asks_out, at_once_out, inner) = (asks.clone(), at_once.clone(), peers_ask(relay.clone()));
        let ask: AskFn = Arc::new(move |peer| {
            asks_out.fetch_add(1, Ordering::SeqCst);
            let (asked, at_once) = (inner(peer), at_once_out.clone());
            Box::pin(async move {
                let t = Instant::now();
                let r = asked.await;
                if r.is_err() && t.elapsed() < Duration::from_secs(1) {
                    at_once.fetch_add(1, Ordering::SeqCst);
                }
                r
            })
        });
        let dialed: Arc<dyn Fn(&PeerId) -> bool + Send + Sync> = Arc::new(|_| false);
        let clock: Arc<dyn node_api::Clock> = Arc::new(node_api::ManualClock::at(NOW));
        let task = tokio::spawn(ask_loop(ex.clone(), connected, ask, dialed, clock, || true));
        tokio::time::sleep(Duration::from_millis(1500)).await;
        task.abort();
        let n = asks.load(Ordering::SeqCst);
        assert!(n >= 1, "the relay never asked the home");
        assert_eq!(at_once.load(Ordering::SeqCst), n, "each ask failed at once");
        assert_eq!(peers_asks.load(Ordering::SeqCst), 0, "a /peers request reached the home");
        assert!(!relay.connected_peers().await.unwrap().contains(&home_id), "the relay dialed the home");
        assert_eq!(relay_conns.load(Ordering::SeqCst), 1, "the relay connected to the home again");

        // The home can be reached: a sync request dials it.
        let _ = relay.request(home_id, SyncProtocol::Objects, b"x".to_vec()).await;
        while relay_conns.load(Ordering::SeqCst) < 2 {
            assert!(Instant::now() < deadline, "a sync request never reached the home");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A home never asks a relay again sooner than its schedule (design
    /// 4.2): an ask that failed, one that timed out (a relay holding its
    /// answer behind daily votes) and an answer without the relay's own
    /// record each wait the hour. Without the rule, each is asked twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_home_asks_a_relay_on_its_schedule_only() {
        let t = Timings { ask_within: Duration::from_millis(100), ..loop_timings() };
        let ex = Exchange::new(NID, true, false, dir("loop-home").join("record-seq"), t);
        let (failed, slow, empty) = (PeerId::random(), PeerId::random(), PeerId::random());
        let up = Arc::new(Mutex::new(vec![failed, slow, empty]));
        let (asked, task) = fake_loop(&ex, up, &[], [failed, slow, empty].into(), move |p| {
            if p == failed {
                Reply::Fail(p2p::HostError::Request(p2p::RequestError {
                    kind: p2p::RequestFailure::Refused,
                    why: "stream reset".into(),
                }))
            } else if p == slow {
                Reply::Stall
            } else {
                Reply::Answer(empty_answer())
            }
        });
        tokio::time::sleep(Duration::from_millis(1200)).await;
        task.abort();
        for (p, what) in [(failed, "a failed ask"), (slow, "a timed out ask"), (empty, "an answer without its record")]
        {
            assert_eq!(times(&asked, &p), 1, "{what}: the hour, not sooner");
        }
    }

    /// A relay asks a relay it dialed on that relay's schedule: an ask that
    /// failed or timed out, or an answer without its own record, waits the
    /// hour. Only a peer that came in (a home) is asked again soon. Without
    /// the rule, each is asked twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_relay_asks_a_relay_it_dialed_on_its_schedule_only() {
        let t = Timings { ask_within: Duration::from_millis(100), ..loop_timings() };
        let ex = Exchange::new(NID, false, true, dir("loop-relay-relay").join("record-seq"), t);
        let (failed, slow, empty) = (PeerId::random(), PeerId::random(), PeerId::random());
        let up = Arc::new(Mutex::new(vec![failed, slow, empty]));
        let (asked, task) = fake_loop(&ex, up, &[], [failed, slow, empty].into(), move |p| {
            if p == failed {
                Reply::Fail(p2p::HostError::Request(p2p::RequestError {
                    kind: p2p::RequestFailure::Refused,
                    why: "stream reset".into(),
                }))
            } else if p == slow {
                Reply::Stall
            } else {
                Reply::Answer(empty_answer())
            }
        });
        tokio::time::sleep(Duration::from_millis(1200)).await;
        task.abort();
        for (p, what) in [(failed, "a failed ask"), (slow, "a timed out ask"), (empty, "an answer without its record")]
        {
            assert_eq!(times(&asked, &p), 1, "{what}: the hour, not sooner");
        }
    }

    /// A peer that fails twice in a row waits its hour after the second
    /// failure; a good answer between failures lets the next one bring an
    /// ask forward again (the fourth review's N4-L2).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_the_first_failure_since_a_good_answer_is_tried_again_soon() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let ex = Exchange::new(NID, false, true, dir("loop-once").join("record-seq"), loop_timings());
        let k = key_n(901);
        let p = k.public().to_peer_id();
        let good = own_answer(&k);
        let n = Arc::new(AtomicUsize::new(0));
        let seen = n.clone();
        // Fails, answers well, fails, fails: the fourth ask is the last
        // within the second.
        let (asked, task) = fake_loop(&ex, Arc::new(Mutex::new(vec![p])), &[], HashSet::new(), move |_| {
            match seen.fetch_add(1, Ordering::SeqCst) {
                1 => Reply::Answer(good.clone()),
                _ => Reply::Fail(p2p::HostError::Request(p2p::RequestError {
                    kind: p2p::RequestFailure::Refused,
                    why: "stream reset".into(),
                })),
            }
        });
        tokio::time::sleep(Duration::from_millis(400)).await;
        // After the good answer the peer waits its hour: bring it forward
        // as a new connection's first trouble would.
        assert_eq!(times(&asked, &p), 2);
        {
            let mut i = ex.lock();
            i.asks.get_mut(&p).unwrap().0 = 0;
        }
        tokio::time::sleep(Duration::from_millis(1000)).await;
        task.abort();
        assert_eq!(times(&asked, &p), 4, "after a good answer, one more soon ask, then the hour");
    }

    /// A signature asked for before a start is never kept or saved after
    /// it: the machine and the record handed out stay as the start left
    /// them (the third review's M-j).
    #[tokio::test]
    async fn a_signature_from_before_a_start_is_never_kept() {
        let ex = exchange("stale-start", true, false);
        ex.started(Some(key(1)), NOW);
        let (m, start) = ex.look_now(up_look(), NOW).expect("a record to sign");
        ex.started(Some(key(1)), NOW + 1);
        let before = {
            let i = ex.lock();
            (i.machine.clone(), i.own.clone())
        };
        ex.sign_and_save(m, NOW, start).await;
        let after = {
            let i = ex.lock();
            (i.machine.clone(), i.own.clone())
        };
        assert_eq!(after, before);
        assert!(ex.own_record().is_none());
    }

    /// A seq file holding a number with no room after it (only a damaged or
    /// edited file does) is read as unreadable: the warning, the numbers 10
    /// minutes ahead of the time, and the file written over.
    #[tokio::test]
    async fn a_seq_file_at_the_top_counts_as_unreadable() {
        let path = dir("seq-top").join("p2p").join("record-seq");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("{}\n", u64::MAX)).unwrap();
        assert!(read_seq(&path).is_err());
        let ex = Exchange::new(NID, true, false, path.clone(), Timings::default());
        ex.started(Some(key(1)), NOW);
        ex.look(up_look(), NOW).await;
        let r = PeerRecord::decode(&ex.own_record().expect("a record is made")).unwrap();
        assert_eq!(r.seq, on_grid(NOW) + 600);
        assert_eq!(read_seq(&path), Ok(Some(r.seq)));
        std::fs::write(&path, format!("{SEQ_MAX}\n")).unwrap();
        assert_eq!(read_seq(&path), Ok(Some(SEQ_MAX)), "the highest number a file may hold");
    }

    /// The cleanup at a start never waits on a write under way (a hung
    /// disk); it leaves the files for the next start.
    #[test]
    fn the_cleanup_never_waits_on_a_write_under_way() {
        let path = dir("cleanup").join("p2p").join("record-seq");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let stale = path.with_file_name(format!("{TMP_PREFIX}1.0.tmp"));
        std::fs::write(&stale, "1").unwrap();
        let lock = seq_lock(&path);
        let writing = lock.lock().unwrap_or_else(|e| e.into_inner());
        let (tx, rx) = std::sync::mpsc::channel();
        let p = path.clone();
        let t = std::thread::spawn(move || {
            remove_stale_temporaries(&p);
            let _ = tx.send(());
        });
        let returned = rx.recv_timeout(Duration::from_secs(2)).is_ok();
        drop(writing);
        t.join().unwrap();
        assert!(returned, "the cleanup waited on a write under way");
        assert!(stale.exists(), "left for the next start");
        remove_stale_temporaries(&path);
        assert!(!stale.exists());
    }

    /// A peer is due an ask only once the host's table brought its
    /// contact, so its next ask is kept from the start.
    #[test]
    fn a_peer_is_due_only_once_its_contact_is_known() {
        let ex = exchange("due-contact", false, true);
        ex.started(Some(key(1)), NOW);
        let p = PeerId::random();
        assert!(!ex.ask_due(p), "no contact yet");
        assert_eq!(ex.asks_kept(), 0);
        ex.connected(&[(p, 1)].into_iter().collect());
        assert!(ex.ask_due(p));
        assert!(!ex.ask_due(p));
    }
}
