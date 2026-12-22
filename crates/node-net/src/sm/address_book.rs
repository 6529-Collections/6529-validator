//! The address book as a machine (the peer-to-peer release, step 3, piece
//! 1; plan 2.7, design 4.3 and 4.5): which peer records a host keeps, which
//! it dials to test, which it keeps connections to, and which it hands out.
//!
//! It runs on the onion host and on a rack or devnet node, never on the
//! session host. It is pure: the shell gives it every random number as an
//! input, so a run replays exactly. Times are protocol seconds.
//!
//! **New and Tried.** A record comes in from a source ([`Event::Learned`]):
//! a relay, a peer this host dialed, or a peer that came in (only that
//! peer's own record, into one inbound bucket). New holds records not yet
//! reached; Tried holds peers a dial reached, under the address reached. A
//! source maps to [`Cfg::new_per_source`] of the New buckets and
//! [`Cfg::tried_per_source`] of the Tried buckets, by a hash keyed with the
//! book's own random key, so whatever a source sends, it fills only its
//! own buckets. What "a source" is follows [`Cfg::rule`]: the peer that
//! told the record ([`Rule::Teller`]), or the root of the chain of
//! introductions ([`Rule::ChainRoot`]: each relay its own group, every
//! record from a peer that came in one group, and a record a dialed peer
//! told the group of that peer).
//!
//! **Dials.** Every 2 minutes a tick: even ticks a feeler (a New entry, by
//! a random non-empty bucket and then a random entry in it), odd ticks a
//! check (the Tried entry checked longest ago). A reached New entry moves
//! to Tried. If its Tried slot is held by an unprotected incumbent, a coin
//! flip keyed with the book's key settles it: the newcomer takes the slot
//! half the time, so an always-up peer gains nothing over one that is
//! sometimes down. A protected incumbent is never taken. (Version 1's
//! Bitcoin-style test-before-evict is gone: a newcomer re-learned while its
//! test waited could reach Tried with a stale address and no success.)
//! Outbound connections ([`Event::NeedOutbound`]) are drawn from Tried at
//! random, at most [`Cfg::outbound_per_source`] per source; one is replaced
//! each hour ([`Event::Rotate`]). Only outbound dials ask the peer for
//! records ([`Effect::Dial`]'s `asks`); feelers and checks never do.
//!
//! **Answers.** [`answer_sample`] gives what a `/peers` answer holds from
//! the book: one sample drawn per hour for every asker, less the asker and
//! the peers this host is connected to.

use crate::records::RecordState;
use p2p::PeerId;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

/// The version of this machine in the transition log and the vectors.
/// The saved book's file has its own (`book::BOOK_FILE_VERSION`).
pub const VERSION: u32 = 4;

/// A day, in seconds.
pub const DAY: u64 = 86_400;

/// The time of a step ([`step`], version 3). `protocol` is protocol time,
/// for what is compared with a record's own times: its expiry. `mono` is
/// the shell's monotonic time, for every wait, window and age the machine
/// keeps itself: backoffs, dials under way, checks, successes, the days of
/// uptime, the anchors' draw, the coin and the answer sample's window. The
/// shell keeps `mono` from going back, across restarts too, so no step of
/// the protocol clock, forward or back, moves any of them. Both in
/// seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Now {
    /// Protocol time.
    pub protocol: u64,
    /// The shell's monotonic time.
    pub mono: u64,
}

impl Now {
    /// Both clocks at `t` (tests and the simulation).
    pub fn both(t: u64) -> Self {
        Now { protocol: t, mono: t }
    }
}

/// How often the shell sends [`Event::Tick`].
pub const TICK_EVERY: u64 = 120;

/// A peer, by its ID (base58 in the vectors).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Peer(pub PeerId);

impl Serialize for Peer {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0.to_base58())
    }
}

impl<'de> Deserialize<'de> for Peer {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let t = String::deserialize(d)?;
        PeerId::from_str(&t).map(Peer).map_err(|_| serde::de::Error::custom(format!("not a peer ID: {t}")))
    }
}

/// What counts as a record's source for its buckets and for the outbound
/// limit.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rule {
    /// (a) The peer that told the record.
    Teller,
    /// (b) The root of the chain of introductions: a relay is its own
    /// group, every record from a peer that came in is one group, and a
    /// record told by a peer this host dialed takes that peer's group.
    ChainRoot,
}

/// When the anchors are drawn again from the outbound peers. In every rule
/// an anchor that fails a dial goes, and the next rotation fills its place.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorRule {
    /// Kept while they answer (the coordinator, 10 November).
    UntilFail,
    /// Drawn again once a day, at the first rotation after it.
    Daily,
    /// Drawn again at every rotation.
    Hourly,
}

/// The machine's settings, in seconds where they are times.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// What a source is.
    pub rule: Rule,
    /// This host is a relay: it answers any peer, with up to
    /// [`Cfg::relay_answer`] records reached within [`Cfg::relay_fresh`].
    pub relay: bool,
    /// New's source buckets: 22.
    pub new_buckets: u32,
    /// Slots in each: 8.
    pub new_slots: u32,
    /// Slots in New's one inbound bucket: 16.
    pub inbound_slots: u32,
    /// Tried's buckets: 16.
    pub tried_buckets: u32,
    /// Slots in each: 4.
    pub tried_slots: u32,
    /// New buckets a source maps to: 2.
    pub new_per_source: u32,
    /// Tried buckets a source maps to: 2.
    pub tried_per_source: u32,
    /// Outbound connections kept: 8 and 2 spares, 10.
    pub outbound: u32,
    /// Outbound connections per source at most: 2.
    pub outbound_per_source: u32,
    /// Anchors: 2.
    pub anchors: u32,
    /// Tried entries dialed at a start besides the anchors: 6.
    pub restart_recent: u32,
    /// An outbound dial not reported within this is forgotten: 60 s.
    pub dial_timeout: u64,
    /// A Tried entry with no success for this long goes back to New: 30
    /// days.
    pub dialable_for: u64,
    /// Failures in a row that make an entry with no recent success
    /// terrible: 3.
    pub terrible_fails: u32,
    /// The window of uptime, of "recent success" and of a home's answers:
    /// 7 days.
    pub week: u64,
    /// The wait after `OnionNotFound`: 2 minutes.
    pub not_found_wait: u64,
    /// The first wait after another failure, doubling: 10 s.
    pub retry_first: u64,
    /// The longest: 5 minutes.
    pub retry_max: u64,
    /// The answer window: an hour.
    pub window: u64,
    /// Records a home gives another home from the book: 7.
    pub home_answer: u32,
    /// Records a relay gives from the book: 31.
    pub relay_answer: u32,
    /// A relay gives entries reached within this: 6 hours.
    pub relay_fresh: u64,
    /// Fallback homes need this uptime over the week, in per cent: 95.
    pub fallback_pct: u32,
    /// And at least this many checks in it: 10.
    pub fallback_checks: u32,
    /// Peers the holder adds by hand, at most: 8.
    pub added: u32,
    /// "First-hand only", a relay's rule on trial in the eclipse
    /// simulation (the coordinator, 9 November): it keeps each peer's own
    /// record, from that peer, and nothing a peer tells of another. Every
    /// announcer is its own source, and all of New takes them
    /// ([`Cfg::relay_first_hand`]: 24 buckets of 8, no inbound bucket).
    pub first_hand: bool,
    /// "Relay-sourced only" at a home, on trial in the eclipse simulation
    /// (the coordinator, 10 November): it keeps nothing from what an
    /// outbound peer answers unless the holder added that peer. Its records
    /// come from relays' answers, from the peers the holder added, and from
    /// an inbound peer its own record.
    pub relay_sourced: bool,
    /// Answers draw on the book: a relay's do; a home's don't, so a home
    /// answers every asker with its own record only (the coordinator, 10
    /// November).
    pub answer_from_book: bool,
    /// When anchors are drawn again: [`AnchorRule::UntilFail`].
    pub anchor_rule: AnchorRule,
    /// At most one anchor per source (with relay-sourced homes, per relay).
    pub anchor_per_source: bool,
}

impl Cfg {
    /// A home's onion host, under `rule`.
    pub fn home(rule: Rule) -> Self {
        Cfg {
            rule,
            relay: false,
            new_buckets: 22,
            new_slots: 8,
            inbound_slots: 16,
            tried_buckets: 16,
            tried_slots: 4,
            new_per_source: 2,
            tried_per_source: 2,
            outbound: 10,
            outbound_per_source: 2,
            anchors: 2,
            restart_recent: 6,
            dial_timeout: 60,
            dialable_for: 30 * DAY,
            terrible_fails: 3,
            week: 7 * DAY,
            not_found_wait: 120,
            retry_first: 10,
            retry_max: 300,
            window: 3600,
            home_answer: 7,
            relay_answer: 31,
            relay_fresh: 6 * 3600,
            fallback_pct: 95,
            fallback_checks: 10,
            added: 8,
            first_hand: false,
            relay_sourced: false,
            answer_from_book: false,
            anchor_rule: AnchorRule::UntilFail,
            anchor_per_source: false,
        }
    }

    /// A relay, under `rule`.
    pub fn relay(rule: Rule) -> Self {
        Cfg { relay: true, answer_from_book: true, ..Cfg::home(rule) }
    }

    /// A relay under "first-hand only": all of New, 192 slots, in 24
    /// buckets of 8 by each announcer's own ID.
    pub fn relay_first_hand(rule: Rule) -> Self {
        Cfg { first_hand: true, new_buckets: 24, inbound_slots: 0, ..Cfg::relay(rule) }
    }

    fn new_len(&self) -> usize {
        (self.new_buckets * self.new_slots + self.inbound_slots) as usize
    }

    fn tried_len(&self) -> usize {
        (self.tried_buckets * self.tried_slots) as usize
    }

    /// The most a sample holds: one more than an answer, so an answer
    /// without the asker is still full.
    fn sample_len(&self) -> usize {
        (if self.relay { self.relay_answer } else { self.home_answer }) as usize + 1
    }
}

/// A verified record, as the shell gives it (`records::verify` first, with
/// the seq check).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rec {
    /// Whose.
    pub peer: Peer,
    /// Its sequence number.
    pub seq: u64,
    /// When it expires: it is handed out only before, and dialed after too.
    pub expires: u64,
    /// What it says.
    pub state: RecordState,
    /// Its addresses, `/onion3` first.
    pub addrs: Vec<String>,
    /// The signed bytes, handed on as they came.
    pub bytes: Vec<u8>,
}

/// How a record came.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Via {
    /// In the answer of a peer this host dialed (an outbound mesh peer).
    Dialed,
    /// In a relay's answer.
    Relay,
    /// From a peer that came in: only its own record is taken.
    Inbound,
}

/// A source: a peer, or (under [`Rule::ChainRoot`]) every peer that came
/// in, as one group.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Source {
    /// A peer, or the group it roots.
    Peer(Peer),
    /// The group of records from peers that came in.
    Inbound,
}

/// Where an entry is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum At {
    /// New's slot: the source buckets' slots first, then the inbound
    /// bucket's.
    New(u16),
    /// Tried's slot.
    Tried(u16),
}

/// One day's checks of an entry: feelers and checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Day {
    /// The day: monotonic time ([`Now::mono`]) / [`DAY`].
    pub day: u64,
    /// Dials.
    pub checks: u32,
    /// Of them, answered.
    pub answered: u32,
}

/// A peer in the book.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    /// Its newest verified record.
    pub rec: Rec,
    /// The source it was first learned from, under the book's rule.
    pub source: Source,
    /// How it was first learned.
    pub via: Via,
    /// Where it is.
    pub at: At,
    /// The address a dial reached it at (in Tried).
    pub reached: Option<String>,
    /// The first dial that reached it (monotonic, as every time an entry
    /// keeps but its record's).
    pub first_success: Option<u64>,
    /// The latest.
    pub last_success: Option<u64>,
    /// Failed dials in a row.
    pub fails: u32,
    /// Not dialed again before this.
    pub retry_at: u64,
    /// The latest feeler or check, or when it came into Tried.
    pub last_check: u64,
    /// The last 7 days' checks, by day.
    pub days: Vec<Day>,
}

/// A peer the holder added by hand: kept outside the buckets, dialed before
/// any pick while the host keeps outbound connections (a relay with no
/// outbound set dials none), never rotated out.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Added {
    /// Whom.
    pub peer: Peer,
    /// Where, as the holder gave it.
    pub addr: String,
    /// Failed dials in a row.
    pub fails: u32,
    /// Not dialed again before this.
    pub retry_at: u64,
}

/// The answer sample of a window.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sample {
    /// The window: monotonic time / [`Cfg::window`].
    pub window: u64,
    /// The peers drawn.
    pub peers: Vec<Peer>,
}

/// The machine's state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Book {
    /// The install's random key for every bucket hash.
    pub key: [u8; 32],
    /// Ticks so far: an even one is a feeler, an odd one a test or check.
    pub ticks: u64,
    /// The peers in the book.
    pub entries: BTreeMap<Peer, Entry>,
    /// New's slots.
    pub new: Vec<Option<Peer>>,
    /// Tried's slots.
    pub tried: Vec<Option<Peer>>,
    /// The outbound mesh peers connected.
    pub outbound: BTreeSet<Peer>,
    /// The relay connection kept.
    pub relay_link: Option<Peer>,
    /// Outbound dials under way, since when (monotonic).
    pub dialing: BTreeMap<Peer, u64>,
    /// The anchors.
    pub anchors: Vec<Peer>,
    /// This window's answer sample.
    pub sample: Option<Sample>,
    /// The peers the holder added.
    pub added: Vec<Added>,
    /// When the anchors were last drawn afresh (monotonic).
    #[serde(default)]
    pub anchors_drawn: u64,
}

impl Book {
    /// An empty book with `key`.
    pub fn new(cfg: &Cfg, key: [u8; 32]) -> Self {
        Book {
            key,
            ticks: 0,
            entries: BTreeMap::new(),
            new: vec![None; cfg.new_len()],
            tried: vec![None; cfg.tried_len()],
            outbound: BTreeSet::new(),
            relay_link: None,
            dialing: BTreeMap::new(),
            anchors: Vec::new(),
            sample: None,
            added: Vec::new(),
            anchors_drawn: 0,
        }
    }

    /// The Tried entries.
    pub fn tried_entries(&self) -> impl Iterator<Item = &Entry> {
        self.tried.iter().flatten().filter_map(|p| self.entries.get(p))
    }

    /// The New entries.
    pub fn new_entries(&self) -> impl Iterator<Item = &Entry> {
        self.new.iter().flatten().filter_map(|p| self.entries.get(p))
    }

    fn connected(&self, p: &Peer) -> bool {
        self.outbound.contains(p) || self.dialing.contains_key(p) || self.relay_link == Some(*p)
    }

    /// A peer the holder added.
    pub fn is_added(&self, p: &Peer) -> bool {
        self.added.iter().any(|a| a.peer == *p)
    }

    /// Never evicted from Tried and never rotated out: the relay
    /// connection kept, the anchors and the peers the holder added.
    pub fn protected(&self, p: &Peer) -> bool {
        self.relay_link == Some(*p) || self.anchors.contains(p) || self.is_added(p)
    }
}

/// Why a dial failed (`p2p::DialFailure`, by what it means here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Fail {
    /// This host's Tor can't build circuits: never counted.
    TorNotReady,
    /// No descriptor out: counted, and not tried again for 2 minutes.
    OnionNotFound,
    /// Anything else: counted, with the usual backoff.
    Other,
}

impl From<p2p::DialFailure> for Fail {
    fn from(f: p2p::DialFailure) -> Self {
        match f {
            p2p::DialFailure::TorNotReady => Fail::TorNotReady,
            p2p::DialFailure::OnionNotFound => Fail::OnionNotFound,
            _ => Fail::Other,
        }
    }
}

/// A dial's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    /// It reached the peer.
    Reached,
    /// It failed.
    Failed(Fail),
}

/// What a dial is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Purpose {
    /// A New entry, to move it to Tried.
    Feeler,
    /// A Tried entry, for its uptime.
    Check,
    /// An outbound mesh connection: it asks the peer for records.
    Outbound,
}

/// A connection the shell reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Link {
    /// An outbound mesh peer.
    Mesh,
    /// The relay connection kept.
    Relay,
}

/// Who asks for records.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Asker {
    /// A home or a rack.
    Home,
    /// A relay.
    Relay,
}

/// What happens.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A verified record, told by `source`.
    Learned {
        /// The record.
        record: Rec,
        /// Who told it.
        source: Peer,
        /// How.
        via: Via,
    },
    /// Every 2 minutes.
    Tick {
        /// For the feeler's pick and the window's sample.
        rand: u64,
    },
    /// A dial's outcome.
    Dialed {
        /// Whom.
        peer: Peer,
        /// At what address.
        addr: String,
        /// How it went.
        outcome: Outcome,
        /// What for.
        purpose: Purpose,
    },
    /// An outbound connection is up.
    Connected {
        /// Whom.
        peer: Peer,
        /// Which.
        link: Link,
    },
    /// A connection closed.
    Disconnected {
        /// Whom.
        peer: Peer,
    },
    /// The shell wants another outbound peer.
    NeedOutbound {
        /// For the pick.
        rand: u64,
    },
    /// Hourly: one outbound peer is replaced, and the anchors drawn again.
    Rotate {
        /// For the picks.
        rand: u64,
    },
    /// The host started (again).
    Started {
        /// For ties among the most recent.
        rand: u64,
    },
    /// The holder added a peer by hand.
    Added {
        /// Whom.
        peer: Peer,
        /// Where.
        addr: String,
    },
    /// The holder removed a peer added by hand.
    Removed {
        /// Whom.
        peer: Peer,
    },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Dial `peer` at `addr`, then send [`Event::Dialed`]. Only when `asks`
    /// may the connection ask the peer for records.
    Dial {
        /// Whom.
        peer: Peer,
        /// Where.
        addr: String,
        /// What for.
        purpose: Purpose,
        /// The dial is an outbound mesh connection, so it may ask
        /// `/peers`.
        asks: bool,
    },
    /// Close the outbound connection to the peer.
    Close(Peer),
}

/// `H(key, tag, a, b)`: the first 8 bytes of SHA-256 over them.
fn h(key: &[u8; 32], tag: &[u8], a: &[u8], b: &[u8]) -> u64 {
    let mut d = Sha256::new();
    d.update(key);
    d.update([tag.len() as u8]);
    d.update(tag);
    d.update((a.len() as u16).to_be_bytes());
    d.update(a);
    d.update(b);
    let out = d.finalize();
    u64::from_be_bytes(out[..8].try_into().expect("8 bytes"))
}

fn source_bytes(s: &Source) -> Vec<u8> {
    match s {
        Source::Peer(p) => {
            let mut v = vec![1];
            v.extend(p.0.to_bytes());
            v
        }
        Source::Inbound => vec![0],
    }
}

/// The `k`-th number drawn from `rand`, below `n` (splitmix64).
fn draw(rand: u64, k: u64, n: usize) -> usize {
    if n == 0 {
        return 0;
    }
    let mut z = rand.wrapping_add(k.wrapping_add(1).wrapping_mul(0x9E37_79B9_7F4A_7C15));
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^= z >> 31;
    (z % n as u64) as usize
}

/// `v` shuffled from `rand` (its first `k` places drawn at random).
fn shuffled<T>(mut v: Vec<T>, rand: u64, salt: u64, k: usize) -> Vec<T> {
    let k = k.min(v.len());
    for i in 0..k {
        let j = i + draw(rand, salt + i as u64, v.len() - i);
        v.swap(i, j);
    }
    v.truncate(k);
    v
}

/// Whether the record goes to New's inbound bucket.
fn to_inbound(cfg: &Cfg, source: &Source, via: Via) -> bool {
    match cfg.rule {
        _ if cfg.first_hand => false,
        Rule::Teller => via == Via::Inbound,
        Rule::ChainRoot => *source == Source::Inbound,
    }
}

/// The New slot of `peer` from `source`.
fn new_slot(cfg: &Cfg, key: &[u8; 32], source: &Source, via: Via, peer: &Peer) -> usize {
    let pb = peer.0.to_bytes();
    if to_inbound(cfg, source, via) {
        let base = (cfg.new_buckets * cfg.new_slots) as usize;
        return base + (h(key, b"slot-in", &pb, &[]) % u64::from(cfg.inbound_slots)) as usize;
    }
    let sb = source_bytes(source);
    let i = h(key, b"new-pick", &sb, &pb) % u64::from(cfg.new_per_source.max(1));
    let bucket = h(key, b"new", &sb, &i.to_be_bytes()) % u64::from(cfg.new_buckets);
    let slot = h(key, b"slot", &bucket.to_be_bytes(), &pb) % u64::from(cfg.new_slots);
    (bucket * u64::from(cfg.new_slots) + slot) as usize
}

/// The Tried slot of `peer` from `source`.
fn tried_slot(cfg: &Cfg, key: &[u8; 32], source: &Source, peer: &Peer) -> usize {
    let pb = peer.0.to_bytes();
    let sb = source_bytes(source);
    let i = h(key, b"tried-pick", &sb, &pb) % u64::from(cfg.tried_per_source.max(1));
    let bucket = h(key, b"tried", &sb, &i.to_be_bytes()) % u64::from(cfg.tried_buckets);
    let slot = h(key, b"tried-slot", &bucket.to_be_bytes(), &pb) % u64::from(cfg.tried_slots);
    (bucket * u64::from(cfg.tried_slots) + slot) as usize
}

/// New's bucket of slot `i`: the source buckets, then the inbound one.
pub fn new_bucket(cfg: &Cfg, i: usize) -> usize {
    (i / cfg.new_slots as usize).min(cfg.new_buckets as usize)
}

/// Tried's bucket of slot `i`.
pub fn tried_bucket(cfg: &Cfg, i: usize) -> usize {
    i / cfg.tried_slots as usize
}

/// The address to dial a record at: its onion, else its first.
fn dial_addr(r: &Rec) -> Option<String> {
    r.addrs.iter().find(|a| a.starts_with("/onion3/")).or(r.addrs.first()).cloned()
}

/// An entry that may give way to a newcomer in New: its record expired
/// (protocol time), or it failed [`Cfg::terrible_fails`] times in a row
/// with no success in a week (monotonic time).
pub fn terrible(cfg: &Cfg, e: &Entry, now: Now) -> bool {
    now.protocol >= e.rec.expires
        || (e.fails >= cfg.terrible_fails && e.last_success.is_none_or(|t| now.mono.saturating_sub(t) > cfg.week))
}

/// An entry's checks and answers over the last week, at monotonic time
/// `now`.
pub fn uptime(cfg: &Cfg, e: &Entry, now: u64) -> (u32, u32) {
    let today = now / DAY;
    let days = cfg.week / DAY;
    e.days.iter().filter(|d| d.day + days > today).fold((0, 0), |(c, a), d| (c + d.checks, a + d.answered))
}

fn count_day(cfg: &Cfg, e: &mut Entry, now: u64, answered: bool) {
    let today = now / DAY;
    let days = cfg.week / DAY;
    e.days.retain(|d| d.day + days > today);
    match e.days.iter_mut().find(|d| d.day == today) {
        Some(d) => {
            d.checks += 1;
            d.answered += u32::from(answered);
        }
        None => e.days.push(Day { day: today, checks: 1, answered: u32::from(answered) }),
    }
}

/// The wait after the `n`-th failure in a row (1 for the first).
fn retry_wait(cfg: &Cfg, fail: Fail, n: u32) -> u64 {
    match fail {
        Fail::OnionNotFound => cfg.not_found_wait,
        _ => cfg.retry_first.saturating_mul(1u64 << n.saturating_sub(1).min(20)).min(cfg.retry_max),
    }
}

/// Removes `p` from the book and from the anchors.
fn remove(b: &mut Book, p: &Peer) {
    if let Some(e) = b.entries.remove(p) {
        match e.at {
            At::New(i) => b.new[i as usize] = None,
            At::Tried(i) => b.tried[i as usize] = None,
        }
    }
    b.anchors.retain(|a| a != p);
}

/// Moves Tried entry `p` back to New, or drops it if its New slot is
/// taken.
fn demote(cfg: &Cfg, b: &mut Book, p: &Peer) {
    let Some(e) = b.entries.get(p) else { return };
    let At::Tried(i) = e.at else { return };
    let slot = new_slot(cfg, &b.key, &e.source, e.via, p);
    if b.new[slot].is_some() {
        remove(b, p);
        return;
    }
    b.tried[i as usize] = None;
    b.new[slot] = Some(*p);
    b.anchors.retain(|a| a != p);
    if let Some(e) = b.entries.get_mut(p) {
        e.at = At::New(slot as u16);
    }
}

/// Moves New entry `p`, reached at `addr`, into Tried slot `slot` (empty).
fn into_tried(b: &mut Book, p: &Peer, slot: usize, addr: String, now: u64) {
    let Some(e) = b.entries.get_mut(p) else { return };
    let At::New(i) = e.at else { return };
    b.new[i as usize] = None;
    b.tried[slot] = Some(*p);
    e.at = At::Tried(slot as u16);
    e.reached = Some(addr);
    e.last_check = now;
}

/// A New entry `p` was reached at `addr`: into Tried. If its slot is held,
/// a coin flip keyed with the book's key, so no peer can tell it: the
/// newcomer takes an unprotected incumbent's slot half the time. A
/// protected incumbent is never taken.
fn promote(cfg: &Cfg, b: &mut Book, p: &Peer, addr: String, now: u64) {
    let Some(e) = b.entries.get(p) else { return };
    let slot = tried_slot(cfg, &b.key, &e.source, p);
    match b.tried[slot] {
        None => into_tried(b, p, slot, addr, now),
        Some(incumbent) => {
            if !b.protected(&incumbent) && h(&b.key, b"coin", &p.0.to_bytes(), &now.to_be_bytes()) & 1 == 1 {
                evict(cfg, b, &incumbent, slot, p, addr, now);
            }
        }
    }
}

/// `newcomer`, reached at `addr`, takes Tried slot `slot` from `incumbent`,
/// which goes back to New, or out if its New slot is held.
fn evict(cfg: &Cfg, b: &mut Book, incumbent: &Peer, slot: usize, newcomer: &Peer, addr: String, now: u64) {
    b.tried[slot] = None;
    let (source, via) = (b.entries[incumbent].source, b.entries[incumbent].via);
    into_tried(b, newcomer, slot, addr, now);
    b.anchors.retain(|a| a != incumbent);
    let back = new_slot(cfg, &b.key, &source, via, incumbent);
    if b.new[back].is_some() {
        b.entries.remove(incumbent);
    } else {
        b.new[back] = Some(*incumbent);
        if let Some(e) = b.entries.get_mut(incumbent) {
            e.at = At::New(back as u16);
        }
    }
}

/// The sources of the outbound peers and dials under way, counted.
fn source_counts(b: &Book) -> BTreeMap<Source, u32> {
    let mut c = BTreeMap::new();
    for p in b.outbound.iter().chain(b.dialing.keys()).filter(|p| !b.is_added(p)) {
        if let Some(e) = b.entries.get(p) {
            *c.entry(e.source).or_insert(0) += 1;
        }
    }
    c
}

/// An outbound pick: a Tried entry at random (in the order of peer IDs), at
/// most [`Cfg::outbound_per_source`] per source among the outbound, never
/// one connected or `but`; New only when no Tried entry may be picked.
fn pick_outbound(
    cfg: &Cfg,
    b: &Book,
    rand: u64,
    now: u64,
    but: Option<&Peer>,
    tried_only: bool,
) -> Option<(Peer, String)> {
    let counts = source_counts(b);
    let ok = |e: &Entry| {
        !b.connected(&e.rec.peer)
            && Some(&e.rec.peer) != but
            && e.retry_at <= now
            && counts.get(&e.source).copied().unwrap_or(0) < cfg.outbound_per_source
    };
    let tried: Vec<&Entry> = b.entries.values().filter(|e| matches!(e.at, At::Tried(_)) && ok(e)).collect();
    if !tried.is_empty() {
        let e = tried[draw(rand, 0, tried.len())];
        return Some((e.rec.peer, e.reached.clone().or_else(|| dial_addr(&e.rec))?));
    }
    if tried_only {
        return None;
    }
    let new: Vec<&Entry> = b.entries.values().filter(|e| matches!(e.at, At::New(_)) && ok(e)).collect();
    let e = *new.get(draw(rand, 1, new.len()))?;
    Some((e.rec.peer, dial_addr(&e.rec)?))
}

fn dial(peer: Peer, addr: String, purpose: Purpose) -> Effect {
    Effect::Dial { peer, addr, purpose, asks: purpose == Purpose::Outbound }
}

fn learned(cfg: &Cfg, b: &mut Book, record: Rec, source: Peer, via: Via, now: Now) {
    // First-hand only: nothing a peer tells of another.
    if cfg.first_hand && record.peer != source {
        return;
    }
    // Relay-sourced only: nothing from an outbound peer's answer, unless
    // the holder added it.
    if cfg.relay_sourced && via == Via::Dialed && !b.is_added(&source) {
        return;
    }
    if let Some(e) = b.entries.get_mut(&record.peer) {
        // The same peer: a newer record replaces the bytes where it sits.
        // From a peer that came in, only its own, or a copy it carries of
        // one first learned from a relay or a peer this host dialed (step
        // 2's rule).
        let carried = via == Via::Inbound && record.peer != source;
        if record.seq > e.rec.seq && !(carried && e.via == Via::Inbound) {
            e.rec = record;
        }
        return;
    }
    // From a peer that came in, only its own record.
    if via == Via::Inbound && record.peer != source {
        return;
    }
    // A record that withdraws, or has run out, adds nothing.
    if record.state == RecordState::Unreachable || now.protocol >= record.expires || dial_addr(&record).is_none() {
        return;
    }
    let group = match (cfg.rule, via) {
        // First-hand only: every announcer is its own source.
        _ if cfg.first_hand => Source::Peer(source),
        (Rule::Teller, _) | (Rule::ChainRoot, Via::Relay) => Source::Peer(source),
        (Rule::ChainRoot, Via::Inbound) => Source::Inbound,
        // The teller's own group; a teller not in the book roots nothing.
        (Rule::ChainRoot, Via::Dialed) => match b.entries.get(&source) {
            Some(t) => t.source,
            None => return,
        },
    };
    let slot = new_slot(cfg, &b.key, &group, via, &record.peer);
    if let Some(occupant) = b.new[slot] {
        let gives_way = b.entries.get(&occupant).is_none_or(|e| terrible(cfg, e, now));
        if !gives_way {
            return;
        }
        remove(b, &occupant);
    }
    let peer = record.peer;
    b.new[slot] = Some(peer);
    b.entries.insert(
        peer,
        Entry {
            rec: record,
            source: group,
            via,
            at: At::New(slot as u16),
            reached: None,
            first_success: None,
            last_success: None,
            fails: 0,
            retry_at: 0,
            last_check: 0,
            days: Vec::new(),
        },
    );
}

/// The Tried entries a sample may hold: reached within a week (a relay: 6
/// hours), with unexpired records, not connected, not anchors, not in
/// `but`; in slot order.
fn sample_pool(cfg: &Cfg, b: &Book, now: Now, but: &[Peer]) -> Vec<Peer> {
    let fresh = if cfg.relay { cfg.relay_fresh } else { cfg.week };
    b.tried_entries()
        .filter(|e| e.last_success.is_some_and(|t| now.mono.saturating_sub(t) <= fresh))
        .filter(|e| now.protocol < e.rec.expires && !b.connected(&e.rec.peer) && !b.anchors.contains(&e.rec.peer))
        .filter(|e| !but.contains(&e.rec.peer))
        .map(|e| e.rec.peer)
        .collect()
}

/// The window's sample: [`sample_pool`] at random, the window by monotonic
/// time.
fn draw_sample(cfg: &Cfg, b: &Book, rand: u64, now: Now) -> Sample {
    let eligible = sample_pool(cfg, b, now, &[]);
    Sample { window: now.mono / cfg.window, peers: shuffled(eligible, rand, 1000, cfg.sample_len()) }
}

fn tick(cfg: &Cfg, b: &mut Book, rand: u64, t: Now, fx: &mut Vec<Effect>) {
    let odd = b.ticks % 2 == 1;
    b.ticks += 1;
    match &b.sample {
        Some(s) if s.window == t.mono / cfg.window => {
            // Drawn short (a book just started): topped up from entries
            // reached since, never past its size, so the window still gives
            // no more of the book.
            if s.peers.len() < cfg.sample_len() {
                let more = sample_pool(cfg, b, t, &s.peers);
                let more = shuffled(more, rand, 1000, cfg.sample_len() - s.peers.len());
                if let Some(s) = b.sample.as_mut() {
                    s.peers.extend(more);
                }
            }
        }
        _ => b.sample = Some(draw_sample(cfg, b, rand, t)),
    }
    let now = t.mono;
    if !odd {
        // A feeler: a random bucket with an entry to dial (the first such
        // in an order drawn at random, so a full bucket counts no more than
        // a sparse one), then a random entry in it.
        let buckets = cfg.new_buckets as usize + 1;
        let slots = cfg.new_slots as usize;
        for bucket in shuffled((0..buckets).collect(), rand, 0, buckets) {
            let range = if bucket < cfg.new_buckets as usize {
                bucket * slots..(bucket + 1) * slots
            } else {
                cfg.new_buckets as usize * slots..b.new.len()
            };
            let due: Vec<&Entry> = b.new[range]
                .iter()
                .flatten()
                .filter_map(|p| b.entries.get(p))
                .filter(|e| e.retry_at <= now && !b.connected(&e.rec.peer))
                .collect();
            if !due.is_empty() {
                let e = due[draw(rand, 100, due.len())];
                if let Some(addr) = dial_addr(&e.rec) {
                    fx.push(dial(e.rec.peer, addr, Purpose::Feeler));
                }
                return;
            }
        }
        return;
    }
    // A check: the Tried entry checked longest ago (the lower peer ID on a
    // tie).
    let mut best: Option<&Entry> = None;
    for e in b.entries.values() {
        if !matches!(e.at, At::Tried(_)) || e.retry_at > now || e.reached.is_none() {
            continue;
        }
        if best.is_some_and(|x| (x.last_check, x.rec.peer) <= (e.last_check, e.rec.peer)) {
            continue;
        }
        if !b.connected(&e.rec.peer) {
            best = Some(e);
        }
    }
    if let Some(e) = best {
        let (p, addr) = (e.rec.peer, e.reached.clone().unwrap_or_default());
        fx.push(dial(p, addr, Purpose::Check));
    }
}

/// A dial's outcome, at monotonic time `now`.
fn dialed(cfg: &Cfg, b: &mut Book, peer: Peer, addr: String, outcome: Outcome, purpose: Purpose, now: u64) {
    b.dialing.remove(&peer);
    if let Some(a) = b.added.iter_mut().find(|a| a.peer == peer) {
        match outcome {
            Outcome::Reached => (a.fails, a.retry_at) = (0, 0),
            Outcome::Failed(Fail::TorNotReady) => {}
            Outcome::Failed(f) => {
                a.fails += 1;
                a.retry_at = now + retry_wait(cfg, f, a.fails);
            }
        }
    }
    let checked = purpose != Purpose::Outbound;
    let Some(e) = b.entries.get_mut(&peer) else { return };
    let fail = match outcome {
        Outcome::Reached => None,
        Outcome::Failed(Fail::TorNotReady) => return,
        Outcome::Failed(f) => Some(f),
    };
    if checked {
        count_day(cfg, e, now, fail.is_none());
        e.last_check = now;
    }
    let in_new = matches!(e.at, At::New(_));
    let Some(fail) = fail else {
        e.fails = 0;
        e.retry_at = 0;
        e.last_success = Some(now);
        e.first_success.get_or_insert(now);
        if in_new {
            promote(cfg, b, &peer, addr, now);
        } else {
            e.reached = Some(addr);
        }
        return;
    };
    e.fails += 1;
    e.retry_at = now + retry_wait(cfg, fail, e.fails);
    let stale = e.last_success.is_none_or(|t| now.saturating_sub(t) > cfg.dialable_for);
    // Protection as it stood before this failure: it keeps the entry
    // through it.
    let protected = b.protected(&peer);
    // An anchor that fails a dial is an anchor no more; the next rotation
    // draws its replacement.
    b.anchors.retain(|a| *a != peer);
    if !in_new && stale && !protected {
        demote(cfg, b, &peer);
    }
}

/// The anchors: those kept (still in Tried), then outbound Tried peers at
/// random to fill up to [`Cfg::anchors`], at most one per Tried bucket. An
/// anchor stays one while it answers: it goes only when a dial of it fails
/// (or it leaves Tried, which its protection forbids).
///
/// Under [`AnchorRule::Daily`] and [`AnchorRule::Hourly`], when a fresh draw
/// is due (`afresh`), the kept anchors don't come first: the draw is from
/// the outbound peers alone, the earlier anchors filling what it leaves.
fn draw_anchors(cfg: &Cfg, b: &Book, rand: u64, afresh: bool) -> Vec<Peer> {
    let tried = |p: &Peer| match b.entries.get(p).map(|e| e.at) {
        Some(At::Tried(i)) => Some(tried_bucket(cfg, i as usize)),
        _ => None,
    };
    let kept: Vec<Peer> = b.anchors.iter().copied().filter(|p| tried(p).is_some()).collect();
    let mut out: Vec<Peer> = if afresh { Vec::new() } else { kept.clone() };
    let mut buckets: BTreeSet<usize> = out.iter().filter_map(tried).collect();
    let source = |p: &Peer| b.entries.get(p).map(|e| e.source);
    let mut sources: BTreeSet<Source> = out.iter().filter_map(source).collect();
    let outbound: Vec<Peer> = b.outbound.iter().copied().collect();
    let n = outbound.len();
    let fill = if afresh { kept } else { Vec::new() };
    for p in shuffled(outbound, rand, 2000, n).into_iter().chain(fill) {
        if out.len() >= cfg.anchors as usize {
            break;
        }
        if out.contains(&p) {
            continue;
        }
        let Some(bucket) = tried(&p) else { continue };
        if buckets.contains(&bucket) {
            continue;
        }
        if cfg.anchor_per_source && source(&p).is_some_and(|x| sources.contains(&x)) {
            continue;
        }
        buckets.insert(bucket);
        sources.extend(source(&p));
        out.push(p);
    }
    out
}

/// One step of the machine: `event` at `now` ([`Now`]: protocol and
/// monotonic seconds).
pub fn step(cfg: &Cfg, mut b: Book, event: Event, now: Now) -> (Book, Vec<Effect>) {
    let mut fx = Vec::new();
    match event {
        Event::Learned { record, source, via } => learned(cfg, &mut b, record, source, via, now),
        Event::Tick { rand } => tick(cfg, &mut b, rand, now, &mut fx),
        Event::Dialed { peer, addr, outcome, purpose } => dialed(cfg, &mut b, peer, addr, outcome, purpose, now.mono),
        Event::Connected { peer, link: Link::Mesh } => {
            b.dialing.remove(&peer);
            if b.relay_link != Some(peer) && !b.outbound.contains(&peer) {
                if b.outbound.len() < cfg.outbound as usize {
                    b.outbound.insert(peer);
                } else {
                    fx.push(Effect::Close(peer));
                }
            }
        }
        Event::Connected { peer, link: Link::Relay } => {
            b.outbound.remove(&peer);
            b.relay_link = Some(peer);
        }
        Event::Disconnected { peer } => {
            b.outbound.remove(&peer);
            b.dialing.remove(&peer);
            if b.relay_link == Some(peer) {
                b.relay_link = None;
            }
        }
        Event::NeedOutbound { rand } => {
            b.dialing.retain(|_, since| now.mono.saturating_sub(*since) < cfg.dial_timeout);
            if b.outbound.len() + b.dialing.len() < cfg.outbound as usize {
                let added = b
                    .added
                    .iter()
                    .find(|a| a.retry_at <= now.mono && !b.connected(&a.peer))
                    .map(|a| (a.peer, a.addr.clone()));
                if let Some((p, addr)) = added.or_else(|| pick_outbound(cfg, &b, rand, now.mono, None, false)) {
                    b.dialing.insert(p, now.mono);
                    fx.push(dial(p, addr, Purpose::Outbound));
                }
            }
        }
        Event::Rotate { rand } => {
            let afresh = match cfg.anchor_rule {
                AnchorRule::UntilFail => false,
                AnchorRule::Daily => now.mono >= b.anchors_drawn + DAY,
                AnchorRule::Hourly => true,
            };
            b.anchors = draw_anchors(cfg, &b, rand, afresh);
            if afresh {
                b.anchors_drawn = now.mono;
            }
            let closable: Vec<Peer> = b.outbound.iter().filter(|p| !b.protected(p)).copied().collect();
            if let Some(&out) = closable.get(draw(rand, 1, closable.len())) {
                b.outbound.remove(&out);
                fx.push(Effect::Close(out));
                if let Some((p, addr)) = pick_outbound(cfg, &b, rand ^ 0x5249, now.mono, Some(&out), true) {
                    b.dialing.insert(p, now.mono);
                    fx.push(dial(p, addr, Purpose::Outbound));
                }
            }
        }
        Event::Started { rand } => {
            b.outbound.clear();
            b.relay_link = None;
            b.dialing.clear();
            b.sample = None;
            let entries = &b.entries;
            let anchors: Vec<Peer> = b
                .anchors
                .iter()
                .filter(|p| entries.get(p).is_some_and(|e| matches!(e.at, At::Tried(_))))
                .copied()
                .collect();
            b.anchors = anchors;
            let mut recent: Vec<(u64, usize, Peer)> = b
                .tried_entries()
                .filter(|e| !b.anchors.contains(&e.rec.peer))
                .map(|e| (e.last_success.unwrap_or(0), draw(rand, e.rec.seq, 1 << 16), e.rec.peer))
                .collect();
            recent.sort_by(|a, b| b.cmp(a));
            let wanted: Vec<Peer> = b
                .anchors
                .clone()
                .into_iter()
                .chain(recent.into_iter().map(|(_, _, p)| p))
                .filter(|p| !b.is_added(p))
                .collect();
            for a in b.added.clone() {
                b.dialing.insert(a.peer, now.mono);
                fx.push(dial(a.peer, a.addr, Purpose::Outbound));
            }
            let mut picked = 0;
            for p in wanted {
                let full = b.dialing.len() >= cfg.outbound as usize;
                if full || picked >= cfg.anchors as usize + cfg.restart_recent as usize {
                    break;
                }
                let counts = source_counts(&b);
                let e = &b.entries[&p];
                if counts.get(&e.source).copied().unwrap_or(0) >= cfg.outbound_per_source {
                    continue;
                }
                let Some(addr) = e.reached.clone() else { continue };
                b.dialing.insert(p, now.mono);
                fx.push(dial(p, addr, Purpose::Outbound));
                picked += 1;
            }
        }
        Event::Added { peer, addr } => {
            if !b.is_added(&peer) && b.added.len() < cfg.added as usize {
                b.added.push(Added { peer, addr, fails: 0, retry_at: 0 });
            }
        }
        Event::Removed { peer } => b.added.retain(|a| a.peer != peer),
    }
    (b, fx)
}

/// Whether the connection to `peer` may ask it for records: an outbound
/// mesh peer or the relay connection.
pub fn may_ask(b: &Book, peer: &Peer) -> bool {
    b.outbound.contains(peer) || b.relay_link == Some(*peer)
}

/// What an answer to `asker` holds from the book: the window's sample less
/// the asker, the outbound peers and the relay connection, the anchors,
/// `exclude` (the fallback and session peers), entries no longer in Tried
/// and records expired since. A relay gives anyone up to
/// [`Cfg::relay_answer`]. A home gives nothing from the book, so it answers
/// with its own record only (which the exchange adds), unless
/// [`Cfg::answer_from_book`] is set: then up to [`Cfg::home_answer`] to a
/// home and still nothing to a relay.
pub fn answer_sample<'a>(
    cfg: &Cfg,
    b: &'a Book,
    asker: &Peer,
    kind: Asker,
    now: Now,
    exclude: &BTreeSet<Peer>,
) -> Vec<&'a Rec> {
    if !cfg.answer_from_book || (!cfg.relay && kind == Asker::Relay) {
        return Vec::new();
    }
    let n = if cfg.relay { cfg.relay_answer } else { cfg.home_answer } as usize;
    let Some(s) = &b.sample else { return Vec::new() };
    s.peers
        .iter()
        .filter(|p| *p != asker && !b.connected(p) && !b.anchors.contains(p) && !b.is_added(p) && !exclude.contains(p))
        .filter_map(|p| b.entries.get(p))
        .filter(|e| matches!(e.at, At::Tried(_)) && now.protocol < e.rec.expires)
        .take(n)
        .map(|e| &e.rec)
        .collect()
}

/// `n` fallback homes, none in `exclude`. With `prefer`, the peers the
/// holder added come first, then the anchors. The rest are Tried entries
/// at random with [`Cfg::fallback_pct`] uptime or more over the week and
/// at least [`Cfg::fallback_checks`] checks in it, at most one per Tried
/// bucket (an anchor's bucket counts as taken).
pub fn fallback_sample(
    cfg: &Cfg,
    b: &Book,
    n: usize,
    now: Now,
    rand: u64,
    exclude: &BTreeSet<Peer>,
    prefer: bool,
) -> Vec<Peer> {
    let mut out: Vec<Peer> = Vec::new();
    let mut buckets = BTreeSet::new();
    if prefer {
        for p in b.added.iter().map(|a| a.peer).chain(b.anchors.iter().copied()) {
            if out.len() < n && !exclude.contains(&p) && !out.contains(&p) {
                if let Some(At::Tried(i)) = b.entries.get(&p).map(|e| e.at) {
                    buckets.insert(tried_bucket(cfg, i as usize));
                }
                out.push(p);
            }
        }
    }
    let eligible: Vec<(Peer, usize)> = b
        .tried
        .iter()
        .enumerate()
        .filter_map(|(i, p)| Some((b.entries.get(&(*p)?)?, i)))
        .filter(|(e, _)| !exclude.contains(&e.rec.peer) && !out.contains(&e.rec.peer))
        .filter(|(e, _)| {
            let (checks, answered) = uptime(cfg, e, now.mono);
            checks >= cfg.fallback_checks && answered * 100 >= cfg.fallback_pct * checks
        })
        .map(|(e, i)| (e.rec.peer, tried_bucket(cfg, i)))
        .collect();
    let len = eligible.len();
    for (p, bucket) in shuffled(eligible, rand, 3000, len) {
        if out.len() < n && buckets.insert(bucket) {
            out.push(p);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p2p::identity::Keypair;
    use std::sync::OnceLock;

    /// A protocol time on the grid.
    const T: u64 = 1_794_000_000;
    const KEY: [u8; 32] = [7; 32];

    /// The `i`-th of a fixed list of peers.
    fn peer(i: usize) -> Peer {
        static PEERS: OnceLock<Vec<Peer>> = OnceLock::new();
        PEERS.get_or_init(|| {
            (0..3000u64)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[..8].copy_from_slice(&(i + 1).to_be_bytes());
                    b[31] = 0xab;
                    Peer(Keypair::ed25519_from_bytes(b).unwrap().public().to_peer_id())
                })
                .collect()
        })[i]
    }

    fn addr(p: &Peer) -> String {
        format!("/onion3/{}:6529", p.0.to_base58().to_lowercase())
    }

    fn rec(p: Peer, seq: u64, now: u64) -> Rec {
        Rec {
            peer: p,
            seq,
            expires: now + 5 * 3600,
            state: RecordState::Open,
            addrs: vec![addr(&p)],
            bytes: vec![seq as u8],
        }
    }

    fn home() -> Cfg {
        Cfg::home(Rule::Teller)
    }

    fn book(cfg: &Cfg) -> Book {
        Book::new(cfg, KEY)
    }

    fn go(cfg: &Cfg, b: Book, e: Event, now: u64) -> (Book, Vec<Effect>) {
        step(cfg, b, e, Now::both(now))
    }

    fn learn(cfg: &Cfg, b: Book, r: Rec, source: Peer, via: Via, now: u64) -> Book {
        go(cfg, b, Event::Learned { record: r, source, via }, now).0
    }

    fn dialed(cfg: &Cfg, b: Book, p: Peer, outcome: Outcome, purpose: Purpose, now: u64) -> Book {
        go(cfg, b, Event::Dialed { peer: p, addr: addr(&p), outcome, purpose }, now).0
    }

    fn reach(cfg: &Cfg, b: Book, p: Peer, now: u64) -> Book {
        dialed(cfg, b, p, Outcome::Reached, Purpose::Feeler, now)
    }

    fn at(b: &Book, p: &Peer) -> Option<At> {
        b.entries.get(p).map(|e| e.at)
    }

    fn in_tried(b: &Book, p: &Peer) -> bool {
        matches!(at(b, p), Some(At::Tried(_)))
    }

    fn in_new(b: &Book, p: &Peer) -> bool {
        matches!(at(b, p), Some(At::New(_)))
    }

    fn dials(fx: &[Effect]) -> Vec<(Peer, Purpose, bool)> {
        fx.iter()
            .filter_map(|f| match f {
                Effect::Dial { peer, purpose, asks, .. } => Some((*peer, *purpose, *asks)),
                Effect::Close(_) => None,
            })
            .collect()
    }

    fn tried_bucket_of(cfg: &Cfg, b: &Book, p: &Peer) -> usize {
        match b.entries[p].at {
            At::Tried(i) => tried_bucket(cfg, i as usize),
            At::New(_) => panic!("{p:?} in New"),
        }
    }

    /// Peers from `from` on whose New slot from `source` meets `pred`.
    fn find(cfg: &Cfg, from: usize, n: usize, source: Source, via: Via, pred: impl Fn(usize) -> bool) -> Vec<Peer> {
        (from..3000).map(peer).filter(|p| pred(new_slot(cfg, &KEY, &source, via, p))).take(n).collect()
    }

    /// Peers learned from `source` (a relay) and reached: the book.
    fn with_tried(cfg: &Cfg, mut b: Book, source: Peer, ps: &[Peer], now: u64) -> Book {
        for p in ps {
            b = learn(cfg, b, rec(*p, 1, now), source, Via::Relay, now);
            b = reach(cfg, b, *p, now);
        }
        b
    }

    fn new_buckets_of(cfg: &Cfg, b: &Book, s: &Source) -> BTreeSet<usize> {
        b.new_entries()
            .filter(|e| e.source == *s)
            .map(|e| match e.at {
                At::New(i) => new_bucket(cfg, i as usize),
                At::Tried(_) => unreachable!(),
            })
            .collect()
    }

    /// Plan 2.7, property 2: whatever a source sends, it fills at most its
    /// New buckets: 2 (16 slots), or 4 with 4 buckets per source.
    #[test]
    fn a_source_fills_at_most_its_new_buckets_whatever_it_sends() {
        for per in [2, 4] {
            for rule in [Rule::Teller, Rule::ChainRoot] {
                let cfg = Cfg { new_per_source: per, ..Cfg::home(rule) };
                let s = peer(0);
                let mut b = book(&cfg);
                for i in 1..600 {
                    b = learn(&cfg, b, rec(peer(i), 1, T), s, Via::Relay, T);
                }
                let buckets = new_buckets_of(&cfg, &b, &Source::Peer(s));
                assert!(!buckets.is_empty() && buckets.len() <= per as usize, "{rule:?} {per}: {buckets:?}");
                assert!(b.entries.len() <= 8 * per as usize);
                assert!(b.entries.len() > 8 * (per as usize - 1), "{per}: its buckets fill");
            }
        }
    }

    /// Plan 2.7, property 2: a source holds at most 2 Tried buckets (8
    /// slots), however many of its records are reached.
    #[test]
    fn a_source_holds_at_most_two_tried_buckets() {
        let cfg = home();
        let s = peer(0);
        let mut b = book(&cfg);
        for i in 1..600 {
            b = learn(&cfg, b, rec(peer(i), 1, T), s, Via::Relay, T);
        }
        let all: Vec<Peer> = b.entries.keys().copied().collect();
        assert!(all.len() > 8);
        for p in &all {
            b = reach(&cfg, b, *p, T + 1);
        }
        let tried: BTreeSet<usize> = b.tried_entries().map(|e| tried_bucket_of(&cfg, &b, &e.rec.peer)).collect();
        assert!(!tried.is_empty() && tried.len() <= 2, "{tried:?}");
        assert!(b.tried_entries().count() <= 8);
    }

    /// From a peer that came in, only its own record is taken, into the one
    /// inbound bucket of 16, under either rule.
    #[test]
    fn from_a_peer_that_came_in_only_its_own_record_into_the_inbound_bucket() {
        for rule in [Rule::Teller, Rule::ChainRoot] {
            let cfg = Cfg::home(rule);
            let b = learn(&cfg, book(&cfg), rec(peer(2), 1, T), peer(1), Via::Inbound, T);
            assert!(b.entries.is_empty(), "{rule:?}: a record it carried");
            let mut b = b;
            for i in 1..300 {
                b = learn(&cfg, b, rec(peer(i), 1, T), peer(i), Via::Inbound, T);
            }
            let base = (cfg.new_buckets * cfg.new_slots) as usize;
            assert!(b.entries.len() <= 16 && b.entries.len() > 8, "{rule:?}: {}", b.entries.len());
            for e in b.entries.values() {
                assert!(matches!(e.at, At::New(i) if i as usize >= base), "{rule:?}: {:?}", e.at);
                assert_eq!(e.via, Via::Inbound);
            }
        }
    }

    /// A peer already in the book: a newer record replaces the bytes where
    /// it sits, from any source, even one that came in carrying it; an
    /// older one or the same one never does.
    #[test]
    fn a_newer_record_replaces_the_bytes_where_the_entry_sits() {
        let cfg = home();
        let (p, r1, r2, carrier) = (peer(10), peer(1), peer(2), peer(3));
        let b = learn(&cfg, book(&cfg), rec(p, 5, T), r1, Via::Relay, T);
        let where_ = at(&b, &p).unwrap();
        let b = learn(&cfg, b, rec(p, 4, T + 1), r2, Via::Relay, T + 1);
        assert_eq!(b.entries[&p].rec.seq, 5);
        let mut same = rec(p, 5, T + 2);
        same.bytes = vec![99];
        let b = learn(&cfg, b, same, r2, Via::Dialed, T + 2);
        assert_eq!(b.entries[&p].rec.bytes, vec![5], "the same seq changes nothing");
        let b = learn(&cfg, b, rec(p, 6, T + 3), carrier, Via::Inbound, T + 3);
        assert_eq!(b.entries[&p].rec.seq, 6, "a newer copy, carried by a peer that came in");
        assert_eq!(at(&b, &p), Some(where_), "never moved");
        assert_eq!(b.entries[&p].source, Source::Peer(r1), "nor its source");
        let mut down = rec(p, 7, T + 4);
        down.state = RecordState::Unreachable;
        let b = learn(&cfg, b, down, r2, Via::Relay, T + 4);
        assert_eq!(b.entries[&p].rec.state, RecordState::Unreachable, "a withdrawal replaces the open copy");
    }

    /// A held New slot gives way only to a terrible occupant: its record
    /// expired, or 3 failures in a row with no success in a week.
    #[test]
    fn a_held_new_slot_gives_way_only_to_a_terrible_occupant() {
        let cfg = home();
        let s = peer(0);
        let src = Source::Peer(s);
        let first = new_slot(&cfg, &KEY, &src, Via::Relay, &peer(1));
        let same = find(&cfg, 2, 2, src, Via::Relay, |i| i == first);
        assert_eq!(same.len(), 2);
        let (p, q, r) = (peer(1), same[0], same[1]);
        let b = learn(&cfg, book(&cfg), rec(p, 1, T), s, Via::Relay, T);
        let b = learn(&cfg, b, rec(q, 1, T + 10), s, Via::Relay, T + 10);
        assert!(b.entries.contains_key(&p) && !b.entries.contains_key(&q), "a sound occupant stays");
        // Expired.
        let expires = b.entries[&p].rec.expires;
        let b = learn(&cfg, b, rec(q, 1, expires), s, Via::Relay, expires);
        assert!(!b.entries.contains_key(&p) && b.entries.contains_key(&q), "an expired one gives way");
        // Three failures in a row, never reached: terrible.
        let now = expires + 10;
        let mut b = b;
        for n in 0..3 {
            let tried = learn(&cfg, b.clone(), rec(r, 1, now + n), s, Via::Relay, now + n);
            assert!(tried.entries.contains_key(&q), "after {n} failures it stays");
            b = dialed(&cfg, b, q, Outcome::Failed(Fail::Other), Purpose::Feeler, now + n);
        }
        let gone = learn(&cfg, b.clone(), rec(r, 1, now + 5), s, Via::Relay, now + 5);
        assert!(gone.entries.contains_key(&r) && !gone.entries.contains_key(&q), "3 failures, never reached");
        // Reached within the week, then 3 failures: it stays.
        let mut b = learn(&cfg, book(&cfg), rec(q, 1, now), s, Via::Relay, now);
        for n in 0..3 {
            b = dialed(&cfg, b, q, Outcome::Failed(Fail::Other), Purpose::Feeler, now + n);
        }
        b.entries.get_mut(&q).unwrap().last_success = Some(now + 5 - cfg.week);
        let kept = learn(&cfg, b.clone(), rec(r, 1, now + 5), s, Via::Relay, now + 5);
        assert!(kept.entries.contains_key(&q), "reached within the week");
        b.entries.get_mut(&q).unwrap().last_success = Some(now + 5 - cfg.week - 1);
        let gone = learn(&cfg, b, rec(r, 1, now + 5), s, Via::Relay, now + 5);
        assert!(gone.entries.contains_key(&r), "last reached more than a week ago");
    }

    /// A new peer's record that withdraws, or that ran out, adds nothing.
    #[test]
    fn a_record_that_withdraws_or_ran_out_adds_no_peer() {
        let cfg = home();
        let mut down = rec(peer(1), 1, T);
        down.state = RecordState::Unreachable;
        let b = learn(&cfg, book(&cfg), down, peer(0), Via::Relay, T);
        assert!(b.entries.is_empty());
        let old = rec(peer(1), 1, T);
        let b = learn(&cfg, b, old.clone(), peer(0), Via::Relay, old.expires);
        assert!(b.entries.is_empty());
        let b = learn(&cfg, b, old.clone(), peer(0), Via::Relay, old.expires - 1);
        assert_eq!(b.entries.len(), 1);
    }

    /// Rule (b): a relay is its own group, every record from a peer that
    /// came in is one group, a record a dialed peer told takes that peer's
    /// group, and a dialed teller not in the book roots nothing. Rule (a):
    /// the teller.
    #[test]
    fn chain_root_groups_follow_the_root_of_the_introductions() {
        let (relay, d, x, y, z) = (peer(1), peer(2), peer(3), peer(4), peer(5));
        for rule in [Rule::ChainRoot, Rule::Teller] {
            let cfg = Cfg::home(rule);
            let b = learn(&cfg, book(&cfg), rec(d, 1, T), relay, Via::Relay, T);
            assert_eq!(b.entries[&d].source, Source::Peer(relay));
            let b = learn(&cfg, b, rec(x, 1, T), d, Via::Dialed, T);
            let b = learn(&cfg, b, rec(y, 1, T), y, Via::Inbound, T);
            let b = learn(&cfg, b, rec(z, 1, T), peer(9), Via::Dialed, T);
            if rule == Rule::ChainRoot {
                assert_eq!(b.entries[&x].source, Source::Peer(relay), "the dialed teller's group");
                assert_eq!(b.entries[&y].source, Source::Inbound);
                assert!(!b.entries.contains_key(&z), "a teller not in the book");
            } else {
                assert_eq!(b.entries[&x].source, Source::Peer(d));
                assert_eq!(b.entries[&y].source, Source::Peer(y));
                assert_eq!(b.entries[&z].source, Source::Peer(peer(9)));
            }
        }
        // The whole subtree of a relay stays in its 2 buckets: the homes it
        // introduced, each telling 20 records, fill no more than 16 slots.
        let cfg = Cfg::home(Rule::ChainRoot);
        let mut b = book(&cfg);
        for h in (100..140).map(peer) {
            b = learn(&cfg, b, rec(h, 1, T), relay, Via::Relay, T);
        }
        let held: Vec<Peer> = b.entries.keys().copied().collect();
        for (n, h) in held.iter().enumerate() {
            for i in 0..20 {
                b = learn(&cfg, b, rec(peer(1000 + n * 20 + i), 1, T), *h, Via::Dialed, T);
            }
        }
        assert!(b.entries.len() <= 16, "{}", b.entries.len());
        assert!(new_buckets_of(&cfg, &b, &Source::Peer(relay)).len() <= 2);
    }

    /// Even ticks are feelers, odd ticks checks; a feeler picks a random
    /// bucket with an entry to dial and then an entry in it, so a full
    /// bucket counts no more than a sparse one.
    #[test]
    fn a_feeler_picks_a_bucket_first_so_a_full_bucket_counts_no_more_than_a_sparse_one() {
        let cfg = Cfg { new_per_source: 1, ..home() };
        let (s1, s2) = (peer(0), peer(1));
        let full = new_bucket(&cfg, new_slot(&cfg, &KEY, &Source::Peer(s1), Via::Relay, &peer(2)));
        let sparse = new_bucket(&cfg, new_slot(&cfg, &KEY, &Source::Peer(s2), Via::Relay, &peer(2000)));
        assert_ne!(full, sparse);
        let mut b = book(&cfg);
        for i in 2..400 {
            b = learn(&cfg, b, rec(peer(i), 1, T), s1, Via::Relay, T);
        }
        assert_eq!(b.entries.len(), 8, "a full bucket");
        let lone = peer(2000);
        b = learn(&cfg, b, rec(lone, 1, T), s2, Via::Relay, T);
        assert_eq!(b.entries.len(), 9);
        let mut lone_picked = 0;
        for n in 0..2000u64 {
            let (_, fx) = go(&cfg, b.clone(), Event::Tick { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 1);
            let d = dials(&fx);
            assert_eq!(d.len(), 1);
            assert_eq!((d[0].1, d[0].2), (Purpose::Feeler, false), "a feeler never asks");
            lone_picked += usize::from(d[0].0 == lone);
        }
        assert!((800..1200).contains(&lone_picked), "the sparse bucket's entry: {lone_picked} of 2000");
        // The next tick is odd: a check, none with an empty Tried.
        let (b, _) = go(&cfg, b, Event::Tick { rand: 1 }, T + 1);
        let (_, fx) = go(&cfg, b, Event::Tick { rand: 2 }, T + 1);
        assert!(fx.is_empty(), "an odd tick never feels: {fx:?}");
    }

    /// An odd tick checks the Tried entry checked longest ago; it never
    /// asks.
    #[test]
    fn an_odd_tick_checks_the_entry_checked_longest_ago() {
        let cfg = home();
        let mut b = book(&cfg);
        for n in 0..30 {
            b = learn(&cfg, b, rec(peer(1 + n), 1, T), peer(100 + n), Via::Relay, T);
            b = reach(&cfg, b, peer(1 + n), T + 100 - n as u64);
        }
        let mut tried: Vec<(u64, Peer)> = b.tried_entries().map(|e| (e.last_check, e.rec.peer)).collect();
        tried.sort();
        assert!(tried.len() >= 3);
        b.ticks = 1;
        let (b2, fx) = go(&cfg, b.clone(), Event::Tick { rand: 5 }, T + 200);
        assert_eq!(dials(&fx), vec![(tried[0].1, Purpose::Check, false)]);
        let b2 = dialed(&cfg, b2, tried[0].1, Outcome::Reached, Purpose::Check, T + 201);
        let b2 = go(&cfg, b2, Event::Tick { rand: 6 }, T + 202).0;
        let (_, fx) = go(&cfg, b2, Event::Tick { rand: 7 }, T + 203);
        assert_eq!(dials(&fx), vec![(tried[1].1, Purpose::Check, false)]);
    }

    /// Plan 2.7, property 3: an entry is in Tried only after a dial reached
    /// it, under the address that dial used.
    #[test]
    fn a_reached_new_entry_moves_to_tried_under_the_address_dialed() {
        let cfg = home();
        let p = peer(1);
        let b = learn(&cfg, book(&cfg), rec(p, 1, T), peer(0), Via::Relay, T);
        assert!(in_new(&b, &p));
        let b = dialed(&cfg, b, p, Outcome::Failed(Fail::Other), Purpose::Feeler, T + 1);
        assert!(in_new(&b, &p), "a failed dial");
        let e = Event::Dialed {
            peer: p,
            addr: "/onion3/reached:1".into(),
            outcome: Outcome::Reached,
            purpose: Purpose::Feeler,
        };
        let (b, _) = go(&cfg, b, e, T + 400);
        assert!(in_tried(&b, &p));
        assert_eq!(b.entries[&p].reached.as_deref(), Some("/onion3/reached:1"));
        assert_eq!(b.entries[&p].first_success, Some(T + 400));
        // An outbound dial that reached a New entry moves it too (one
        // whose Tried slot is free).
        let src = Source::Peer(peer(0));
        let q = (2..)
            .map(peer)
            .find(|q| {
                tried_slot(&cfg, &KEY, &src, q) != tried_slot(&cfg, &KEY, &src, &p)
                    && new_slot(&cfg, &KEY, &src, Via::Relay, q) != new_slot(&cfg, &KEY, &src, Via::Relay, &p)
            })
            .unwrap();
        let b = learn(&cfg, b, rec(q, 1, T), peer(0), Via::Relay, T);
        let b = dialed(&cfg, b, q, Outcome::Reached, Purpose::Outbound, T + 500);
        assert!(in_tried(&b, &q));
        assert_eq!(b.entries[&q].last_success, Some(T + 500));
    }

    /// Two peers whose Tried slots are one: the incumbent in Tried, and a
    /// newcomer from the same source in New.
    fn collision(cfg: &Cfg) -> (Book, Peer, Peer, Peer) {
        let s = peer(0);
        let src = Source::Peer(s);
        let incumbent = peer(1);
        let slot = tried_slot(cfg, &KEY, &src, &incumbent);
        let in_new = new_slot(cfg, &KEY, &src, Via::Relay, &incumbent);
        let newcomer = (2..3000)
            .map(peer)
            .find(|p| tried_slot(cfg, &KEY, &src, p) == slot && new_slot(cfg, &KEY, &src, Via::Relay, p) != in_new)
            .unwrap();
        let b = with_tried(cfg, book(cfg), s, &[incumbent], T);
        let b = learn(cfg, b, rec(newcomer, 1, T), s, Via::Relay, T + 1);
        (b, s, incumbent, newcomer)
    }

    /// Plan 2.7, property 8: `TorNotReady` changes nothing of an entry.
    #[test]
    fn tor_not_ready_never_counts() {
        let cfg = home();
        let (b, _, incumbent, newcomer) = collision(&cfg);
        for (p, purpose) in [(incumbent, Purpose::Check), (newcomer, Purpose::Feeler), (newcomer, Purpose::Outbound)] {
            let after = dialed(&cfg, b.clone(), p, Outcome::Failed(Fail::TorNotReady), purpose, T + 9);
            assert_eq!(after, b, "{purpose:?}");
        }
    }

    /// `OnionNotFound` waits 2 minutes; other failures back off from 10 s,
    /// doubling, to 5 minutes; a success clears both.
    #[test]
    fn a_failure_waits_by_its_kind() {
        let cfg = home();
        let p = peer(1);
        let mut b = learn(&cfg, book(&cfg), rec(p, 1, T), peer(0), Via::Relay, T);
        b = dialed(&cfg, b, p, Outcome::Failed(Fail::OnionNotFound), Purpose::Feeler, T);
        assert_eq!((b.entries[&p].fails, b.entries[&p].retry_at), (1, T + 120));
        let mut waits = Vec::new();
        for _ in 0..8 {
            b = dialed(&cfg, b, p, Outcome::Failed(Fail::Other), Purpose::Feeler, T);
            waits.push(b.entries[&p].retry_at - T);
        }
        assert_eq!(waits, vec![20, 40, 80, 160, 300, 300, 300, 300]);
        b = dialed(&cfg, b, p, Outcome::Reached, Purpose::Feeler, T + 1);
        assert_eq!((b.entries[&p].fails, b.entries[&p].retry_at), (0, 0));
        // An entry waiting is not a feeler's pick.
        let b = learn(&cfg, book(&cfg), rec(p, 1, T), peer(0), Via::Relay, T);
        let b = dialed(&cfg, b, p, Outcome::Failed(Fail::OnionNotFound), Purpose::Feeler, T);
        assert!(go(&cfg, b.clone(), Event::Tick { rand: 3 }, T + 119).1.is_empty());
        assert_eq!(dials(&go(&cfg, b, Event::Tick { rand: 3 }, T + 120).1).len(), 1);
    }

    /// A Tried entry with no success in 30 days goes back to New at its
    /// next failure, or out if its New slot is held.
    #[test]
    fn a_tried_entry_unreached_for_thirty_days_goes_back_to_new() {
        let cfg = home();
        let (s, p) = (peer(0), peer(1));
        let b = with_tried(&cfg, book(&cfg), s, &[p], T);
        let b30 = dialed(&cfg, b.clone(), p, Outcome::Failed(Fail::Other), Purpose::Check, T + 30 * DAY);
        assert!(in_tried(&b30, &p), "30 days to the second");
        let b31 = dialed(&cfg, b.clone(), p, Outcome::Failed(Fail::Other), Purpose::Check, T + 30 * DAY + 1);
        assert!(in_new(&b31, &p));
        // Its New slot held: out.
        let slot = new_slot(&cfg, &KEY, &Source::Peer(s), Via::Relay, &p);
        let q = find(&cfg, 2, 1, Source::Peer(s), Via::Relay, |i| i == slot)[0];
        let b = learn(&cfg, b, rec(q, 1, T + 10), s, Via::Relay, T + 10);
        assert!(b.entries.contains_key(&q));
        let b = dialed(&cfg, b, p, Outcome::Failed(Fail::Other), Purpose::Check, T + 30 * DAY + 1);
        assert!(!b.entries.contains_key(&p));
    }

    /// Feelers and checks count in the 7-day ring; outbound dials don't;
    /// days older than the week drop out.
    #[test]
    fn checks_count_toward_uptime_and_outbound_dials_never() {
        let cfg = home();
        let (s, p) = (peer(0), peer(1));
        let b = with_tried(&cfg, book(&cfg), s, &[p], T);
        assert_eq!(uptime(&cfg, &b.entries[&p], T), (1, 1), "the feeler");
        let b = dialed(&cfg, b, p, Outcome::Failed(Fail::Other), Purpose::Check, T + 10);
        let b = dialed(&cfg, b, p, Outcome::Reached, Purpose::Check, T + 20);
        let b = dialed(&cfg, b, p, Outcome::Reached, Purpose::Outbound, T + 30);
        let b = dialed(&cfg, b, p, Outcome::Failed(Fail::Other), Purpose::Outbound, T + 40);
        assert_eq!(uptime(&cfg, &b.entries[&p], T + 50), (3, 2));
        let day = T - T % DAY;
        assert_eq!(uptime(&cfg, &b.entries[&p], day + 7 * DAY - 1), (3, 2));
        assert_eq!(uptime(&cfg, &b.entries[&p], day + 7 * DAY), (0, 0), "a week on");
    }

    /// Fills the outbound set through the machine: each pick dialed,
    /// reached and connected.
    fn fill_outbound(cfg: &Cfg, mut b: Book, now: u64) -> (Book, Vec<(Peer, Purpose, bool)>) {
        let mut all = Vec::new();
        for n in 0..20u64 {
            let (next, fx) = go(cfg, b, Event::NeedOutbound { rand: n * 7919 }, now);
            b = next;
            let d = dials(&fx);
            if d.is_empty() {
                break;
            }
            for (p, purpose, asks) in d {
                b = dialed(cfg, b, p, Outcome::Reached, purpose, now);
                b = go(cfg, b, Event::Connected { peer: p, link: Link::Mesh }, now).0;
                all.push((p, purpose, asks));
            }
        }
        (b, all)
    }

    /// Outbound picks: from Tried, at most 2 per source, never a peer
    /// connected; New only when no Tried entry may be picked; each such dial
    /// asks; the set stops at 10.
    #[test]
    fn outbound_picks_hold_at_most_two_per_source_and_tried_first() {
        let cfg = home();
        let mut b = book(&cfg);
        for s in 0..3 {
            let ps: Vec<Peer> = (10 + 6 * s..16 + 6 * s).map(peer).collect();
            b = with_tried(&cfg, b, peer(s), &ps, T);
        }
        assert!(b.tried_entries().count() >= 12);
        let new_one = peer(500);
        b = learn(&cfg, b, rec(new_one, 1, T), peer(400), Via::Relay, T);
        let (b, picks) = fill_outbound(&cfg, b, T + 10);
        assert!(picks.iter().all(|(_, purpose, asks)| *purpose == Purpose::Outbound && *asks));
        let mut per: BTreeMap<Source, usize> = BTreeMap::new();
        for p in &b.outbound {
            *per.entry(b.entries[p].source).or_insert(0) += 1;
        }
        assert!(per.values().all(|c| *c <= 2), "{per:?}");
        let sources: Vec<Source> = (0..3).map(|s| Source::Peer(peer(s))).collect();
        assert_eq!(
            b.outbound.iter().filter(|p| sources.contains(&b.entries[p].source)).count(),
            6,
            "2 from each source"
        );
        assert_eq!(picks.len(), 7);
        assert!(picks[..6].iter().all(|(p, _, _)| *p != new_one));
        assert_eq!(picks[6].0, new_one, "New once Tried had no pick");
        assert_eq!(b.outbound.len(), 7);
        let picked: BTreeSet<Peer> = picks.iter().map(|x| x.0).collect();
        assert_eq!(picked.len(), picks.len(), "never one connected");
        // At 10, no more.
        let mut b = book(&cfg);
        for i in 0..12 {
            b = with_tried(&cfg, b, peer(1000 + i), &[peer(1100 + i)], T);
        }
        let (b, _) = fill_outbound(&cfg, b, T);
        assert_eq!(b.outbound.len(), 10);
        assert!(go(&cfg, b, Event::NeedOutbound { rand: 1 }, T).1.is_empty());
    }

    /// An outbound dial the shell never reports holds its place for a
    /// minute, then no longer.
    #[test]
    fn an_outbound_dial_never_reported_is_forgotten_after_a_minute() {
        let cfg = home();
        let mut b = book(&cfg);
        for i in 0..12 {
            b = with_tried(&cfg, b, peer(1000 + i), &[peer(1100 + i)], T);
        }
        for n in 0..10u64 {
            let (next, fx) = go(&cfg, b, Event::NeedOutbound { rand: n }, T);
            assert_eq!(dials(&fx).len(), 1);
            b = next;
        }
        assert_eq!(b.dialing.len(), 10);
        assert!(go(&cfg, b.clone(), Event::NeedOutbound { rand: 99 }, T + 59).1.is_empty(), "held for a minute");
        let (b, fx) = go(&cfg, b, Event::NeedOutbound { rand: 99 }, T + 60);
        assert_eq!(dials(&fx).len(), 1);
        assert_eq!(b.dialing.len(), 1);
    }

    /// The outbound set: a mesh connection beyond 10 is closed; the relay
    /// connection is apart; a disconnect clears either.
    #[test]
    fn connections_keep_the_outbound_set() {
        let cfg = home();
        let mut b = book(&cfg);
        for i in 0..10 {
            b = go(&cfg, b, Event::Connected { peer: peer(i), link: Link::Mesh }, T).0;
        }
        let (b, fx) = go(&cfg, b, Event::Connected { peer: peer(10), link: Link::Mesh }, T);
        assert_eq!(fx, vec![Effect::Close(peer(10))]);
        assert_eq!(b.outbound.len(), 10);
        let b = go(&cfg, b, Event::Connected { peer: peer(20), link: Link::Relay }, T).0;
        assert_eq!(b.relay_link, Some(peer(20)));
        assert!(may_ask(&b, &peer(20)) && may_ask(&b, &peer(3)) && !may_ask(&b, &peer(10)));
        let b = go(&cfg, b, Event::Disconnected { peer: peer(20) }, T).0;
        let b = go(&cfg, b, Event::Disconnected { peer: peer(3) }, T).0;
        assert_eq!((b.relay_link, b.outbound.len()), (None, 9));
        assert!(!may_ask(&b, &peer(3)));
    }

    /// Plan 2.7, property 7: a rotation closes one outbound peer drawn at
    /// random, never an anchor or the relay connection, and dials a Tried
    /// pick in its place; anchors are outbound peers, at most one per
    /// Tried bucket.
    #[test]
    fn a_rotation_never_closes_an_anchor_or_the_relay_connection() {
        let cfg = home();
        let mut b = book(&cfg);
        for s in 0..8 {
            b = with_tried(&cfg, b, peer(s), &[peer(100 + 2 * s), peer(101 + 2 * s)], T);
        }
        let (b, _) = fill_outbound(&cfg, b, T);
        let b = go(&cfg, b, Event::Connected { peer: peer(50), link: Link::Relay }, T).0;
        assert_eq!(b.outbound.len(), 10);
        let mut closed = BTreeSet::new();
        for n in 0..300u64 {
            let (after, fx) =
                go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x2545_F491_4F6C_DD1D) }, T + 3600);
            assert_eq!(after.anchors.len(), 2);
            let buckets: BTreeSet<usize> = after.anchors.iter().map(|a| tried_bucket_of(&cfg, &after, a)).collect();
            assert_eq!(buckets.len(), 2, "one anchor per Tried bucket");
            assert!(after.anchors.iter().all(|a| b.outbound.contains(a)));
            let closes: Vec<Peer> =
                fx.iter().filter_map(|f| if let Effect::Close(p) = f { Some(*p) } else { None }).collect();
            assert_eq!(closes.len(), 1);
            assert!(!after.anchors.contains(&closes[0]) && closes[0] != peer(50));
            closed.insert(closes[0]);
            for (p, purpose, asks) in dials(&fx) {
                assert!(in_tried(&after, &p) && p != closes[0] && !b.outbound.contains(&p));
                assert_eq!((purpose, asks), (Purpose::Outbound, true));
            }
        }
        assert!(closed.len() > 4, "drawn at random: {closed:?}");
    }

    /// A start dials the anchors and the 6 Tried entries reached most
    /// recently (at most 2 per source), and forgets the connections.
    #[test]
    fn a_start_dials_the_anchors_and_the_most_recent() {
        let cfg = home();
        let mut b = book(&cfg);
        // 8 sources of 3 Tried entries each, every one in a slot of its own.
        let (mut used_t, mut used_n, mut next) = (BTreeSet::new(), BTreeSet::new(), 100);
        let mut chosen: Vec<Vec<Peer>> = Vec::new();
        for s in 0..8 {
            let src = Source::Peer(peer(s));
            let mut trio = Vec::new();
            while trio.len() < 3 {
                let p = peer(next);
                next += 1;
                let (t, n) = (tried_slot(&cfg, &KEY, &src, &p), new_slot(&cfg, &KEY, &src, Via::Relay, &p));
                if !used_t.contains(&t) && !used_n.contains(&n) {
                    used_t.insert(t);
                    used_n.insert(n);
                    trio.push(p);
                }
            }
            b = with_tried(&cfg, b, peer(s), &trio, T);
            chosen.push(trio);
        }
        assert!(chosen.iter().flatten().all(|p| in_tried(&b, p)));
        let ps: Vec<Peer> = b.entries.keys().copied().collect();
        for (n, p) in ps.iter().enumerate() {
            b.entries.get_mut(p).unwrap().last_success = Some(T + 1000 + n as u64);
        }
        // Sources 6 and 7's entries are the most recent: a start takes only
        // 2 of each.
        for (n, p) in chosen[6].iter().chain(&chosen[7]).enumerate() {
            b.entries.get_mut(p).unwrap().last_success = Some(T + 5000 + n as u64);
        }
        let anchors: Vec<Peer> = vec![chosen[0][0], chosen[1][0]];
        b.anchors = anchors.clone();
        b = go(&cfg, b, Event::Connected { peer: peer(50), link: Link::Relay }, T).0;
        let (after, fx) = go(&cfg, b.clone(), Event::Started { rand: 9 }, T + 5000);
        let d = dials(&fx);
        assert_eq!(d.len(), 8);
        assert_eq!(d[..2].iter().map(|x| x.0).collect::<Vec<_>>(), anchors);
        assert!(d.iter().all(|x| x.1 == Purpose::Outbound && x.2));
        let mut recent: Vec<(u64, Peer)> = b
            .tried_entries()
            .filter(|e| !anchors.contains(&e.rec.peer))
            .map(|e| (e.last_success.unwrap(), e.rec.peer))
            .collect();
        recent.sort_by(|x, y| y.cmp(x));
        let mut per: BTreeMap<Source, u32> = BTreeMap::new();
        for a in &anchors {
            *per.entry(b.entries[a].source).or_insert(0) += 1;
        }
        let mut want = Vec::new();
        for (_, p) in recent {
            let c = per.entry(b.entries[&p].source).or_insert(0);
            if *c < 2 && want.len() < 6 {
                *c += 1;
                want.push(p);
            }
        }
        assert_eq!(d[2..].iter().map(|x| x.0).collect::<Vec<_>>(), want);
        let mut per_source: BTreeMap<Source, u32> = BTreeMap::new();
        for x in &d {
            *per_source.entry(b.entries[&x.0].source).or_insert(0) += 1;
        }
        assert!(per_source.values().all(|c| *c <= 2), "{per_source:?}");
        assert!(after.outbound.is_empty() && after.relay_link.is_none() && after.sample.is_none());
        assert_eq!(after.dialing.len(), 8);
    }

    /// A book whose `n` Tried entries (each its own source) were reached at
    /// `when`, with the window's sample drawn at `now`.
    fn answering(cfg: &Cfg, n: usize, when: u64, now: u64) -> Book {
        let mut b = book(cfg);
        for i in 0..n {
            b = learn(cfg, b, rec(peer(200 + i), 1, now), peer(1000 + i), Via::Relay, when.min(now));
            b = reach(cfg, b, peer(200 + i), when);
        }
        b.ticks = 0;
        go(cfg, b, Event::Tick { rand: 77 }, now).0
    }

    /// `answer_sample` (plan 2.7, property 6; condition 4): a home gives a
    /// relay nothing from the book, another home up to 7; a relay gives up
    /// to 31; never the asker, a connected peer, an anchor, an excluded
    /// peer or an expired record; one sample per window for every asker.
    #[test]
    fn an_answer_is_the_windows_one_sample_less_the_exclusions() {
        let home_cfg = Cfg { answer_from_book: true, ..home() };
        // By default a home gives nothing from the book to anyone.
        let plain = answering(&home(), 40, T, T + 60);
        for kind in [Asker::Home, Asker::Relay] {
            assert!(
                answer_sample(&home(), &plain, &peer(1), kind, Now::both(T + 60), &BTreeSet::new()).is_empty(),
                "{kind:?}"
            );
        }
        let relay_cfg = Cfg::relay(Rule::Teller);
        let none = BTreeSet::new();
        let b = answering(&home_cfg, 40, T, T + 60);
        assert!(
            answer_sample(&home_cfg, &b, &peer(1), Asker::Relay, Now::both(T + 60), &none).is_empty(),
            "a home gives a relay nothing"
        );
        let a1 = answer_sample(&home_cfg, &b, &peer(1), Asker::Home, Now::both(T + 60), &none);
        let a2 = answer_sample(&home_cfg, &b, &peer(2), Asker::Home, Now::both(T + 60), &none);
        assert_eq!(a1.len(), 7);
        assert_eq!(a1, a2, "one sample for every asker");
        let r = go(&home_cfg, b.clone(), Event::Tick { rand: 999 }, T + 120).0;
        assert_eq!(
            answer_sample(&home_cfg, &r, &peer(1), Asker::Home, Now::both(T + 120), &none),
            a1,
            "the same within the window"
        );
        let next = go(&home_cfg, b.clone(), Event::Tick { rand: 999 }, T + 3600).0;
        assert_ne!(
            answer_sample(&home_cfg, &next, &peer(1), Asker::Home, Now::both(T + 3600), &none),
            a1,
            "drawn again the next window"
        );
        // Less the asker and the exclusions.
        let first = a1[0].peer;
        let less = answer_sample(&home_cfg, &b, &first, Asker::Home, Now::both(T + 60), &none);
        assert!(!less.iter().any(|r| r.peer == first) && less.len() == 7);
        let mut b2 = b.clone();
        b2.outbound.insert(a1[1].peer);
        b2.anchors.push(a1[2].peer);
        let ex: BTreeSet<Peer> = [a1[3].peer].into();
        let less = answer_sample(&home_cfg, &b2, &peer(1), Asker::Home, Now::both(T + 60), &ex);
        assert!(less.iter().all(|r| ![a1[1].peer, a1[2].peer, a1[3].peer].contains(&r.peer)));
        assert_eq!(less.len(), 5);
        // Back in New since the draw: not answered.
        let mut back = b.clone();
        let moved = a1
            .iter()
            .map(|r| r.peer)
            .find(|p| {
                let e = &back.entries[p];
                back.new[new_slot(&home_cfg, &KEY, &e.source, e.via, p)].is_none()
            })
            .expect("a sampled entry whose New slot is free");
        demote(&home_cfg, &mut back, &moved);
        assert!(in_new(&back, &moved));
        assert!(back.sample.as_ref().is_some_and(|s| s.peers.contains(&moved)));
        assert!(!answer_sample(&home_cfg, &back, &peer(1), Asker::Home, Now::both(T + 60), &none)
            .iter()
            .any(|r| r.peer == moved));
        // Expired since.
        let late = a1[4].expires;
        assert!(!answer_sample(&home_cfg, &b, &peer(1), Asker::Home, Now::both(late), &none)
            .iter()
            .any(|r| r.peer == a1[4].peer));
        // A home's are reached within a week; a relay's within 6 hours, up
        // to 31.
        let old = answering(&home_cfg, 40, T, T + 7 * DAY + 1);
        assert!(answer_sample(&home_cfg, &old, &peer(1), Asker::Home, Now::both(T + 7 * DAY + 1), &none).is_empty());
        let relay = answering(&relay_cfg, 50, T, T + 60);
        assert_eq!(answer_sample(&relay_cfg, &relay, &peer(1), Asker::Relay, Now::both(T + 60), &none).len(), 31);
        assert_eq!(answer_sample(&relay_cfg, &relay, &peer(1), Asker::Home, Now::both(T + 60), &none).len(), 31);
        let stale = answering(&relay_cfg, 50, T, T + 6 * 3600 + 1);
        assert!(answer_sample(&relay_cfg, &stale, &peer(1), Asker::Home, Now::both(T + 6 * 3600 + 1), &none).is_empty());
    }

    /// Plan 2.7, property 5: an entry from a peer that came in is never in
    /// an answer until a dial reached it.
    #[test]
    fn a_record_from_a_peer_that_came_in_is_handed_out_only_once_reached() {
        let cfg = Cfg::relay(Rule::Teller);
        let mut b = book(&cfg);
        for i in 0..40 {
            b = learn(&cfg, b, rec(peer(i), 1, T), peer(i), Via::Inbound, T);
        }
        let b = go(&cfg, b, Event::Tick { rand: 1 }, T + 1).0;
        assert!(answer_sample(&cfg, &b, &peer(999), Asker::Home, Now::both(T + 1), &BTreeSet::new()).is_empty());
        let p = *b.entries.keys().next().unwrap();
        let mut b = reach(&cfg, b, p, T + 2);
        b.sample = None;
        let b = go(&cfg, b, Event::Tick { rand: 1 }, T + 3).0;
        let a = answer_sample(&cfg, &b, &peer(999), Asker::Home, Now::both(T + 3), &BTreeSet::new());
        assert_eq!(a.iter().map(|r| r.peer).collect::<Vec<_>>(), vec![p]);
    }

    /// Fallback homes: 95% uptime or more over the week, 10 checks or more,
    /// at most one per Tried bucket.
    #[test]
    fn fallback_picks_need_the_uptime_and_the_checks_one_per_bucket() {
        let cfg = home();
        let mut b = book(&cfg);
        for i in 0..40 {
            b = with_tried(&cfg, b, peer(1000 + i), &[peer(200 + i)], T);
        }
        let tried: Vec<Peer> = b.tried_entries().map(|e| e.rec.peer).collect();
        // A week of checks: 20 with 20, 19 or 18 answered, or only 9.
        for (n, p) in tried.iter().enumerate() {
            let (checks, answered) = [(20, 20), (20, 19), (20, 18), (9, 9)][n % 4];
            b.entries.get_mut(p).unwrap().days = vec![Day { day: T / DAY, checks, answered }];
        }
        let ok = |p: &Peer| tried.iter().position(|q| q == p).unwrap() % 4 < 2;
        let mut seen = BTreeSet::new();
        for rand in 0..200u64 {
            let picks = fallback_sample(
                &cfg,
                &b,
                3,
                Now::both(T + 10),
                rand.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                &BTreeSet::new(),
                false,
            );
            assert_eq!(picks.len(), 3);
            assert!(picks.iter().all(ok), "{picks:?}");
            let buckets: BTreeSet<usize> = picks.iter().map(|p| tried_bucket_of(&cfg, &b, p)).collect();
            assert_eq!(buckets.len(), 3, "one per bucket");
            seen.extend(picks);
        }
        assert!(seen.len() > 6, "drawn at random");
        let ex: BTreeSet<Peer> = tried.iter().copied().filter(|p| ok(p)).skip(1).collect();
        let picks = fallback_sample(&cfg, &b, 3, Now::both(T + 10), 5, &ex, false);
        assert!(picks.len() <= 1 && picks.iter().all(|p| !ex.contains(p)));
    }

    /// The relay connection kept, the anchors and the peers the holder
    /// added are protected (plan 2.7, property 4): a newcomer never takes
    /// their Tried slot, whatever the coin says, and 30 days without a
    /// success never demotes them.
    #[test]
    fn protected_peers_are_never_flipped_out_or_demoted() {
        let cfg = home();
        for how in 0..3 {
            for n in 0..40u64 {
                let (b, _, incumbent, newcomer) = collision(&cfg);
                let b = match how {
                    0 => Book { anchors: vec![incumbent], ..b },
                    1 => go(&cfg, b, Event::Connected { peer: incumbent, link: Link::Relay }, T).0,
                    _ => go(&cfg, b, Event::Added { peer: incumbent, addr: addr(&incumbent) }, T).0,
                };
                let b = reach(&cfg, b, newcomer, T + 2 + n);
                assert!(in_tried(&b, &incumbent) && in_new(&b, &newcomer), "{how}, {n}: never flipped out");
                if n == 0 {
                    let late = dialed(&cfg, b, incumbent, Outcome::Failed(Fail::Other), Purpose::Check, T + 31 * DAY);
                    assert!(in_tried(&late, &incumbent), "{how}: never demoted");
                }
            }
        }
    }

    /// A peer the holder added is dialed before any pick, asks, isn't
    /// counted against a source, backs off on failure, is dialed first at a
    /// start, is never rotated out and is never in an answer.
    #[test]
    fn a_peer_the_holder_added_is_dialed_first_and_kept() {
        let cfg = home();
        // Three Tried entries of source 0, the third the friend, whose 2
        // outbound places it doesn't take; and 3 sources of 2 more.
        let src0 = Source::Peer(peer(0));
        let mut three: Vec<Peer> = Vec::new();
        for p in (100..3000).map(peer) {
            let (t, n) = (tried_slot(&cfg, &KEY, &src0, &p), new_slot(&cfg, &KEY, &src0, Via::Relay, &p));
            if three
                .iter()
                .all(|q| tried_slot(&cfg, &KEY, &src0, q) != t && new_slot(&cfg, &KEY, &src0, Via::Relay, q) != n)
            {
                three.push(p);
            }
            if three.len() == 3 {
                break;
            }
        }
        let friend = three[2];
        let mut b = with_tried(&cfg, book(&cfg), peer(0), &three, T);
        assert!(three.iter().all(|p| in_tried(&b, p)));
        for s in 1..4 {
            b = with_tried(&cfg, b, peer(s), &[peer(300 + 2 * s), peer(301 + 2 * s)], T);
        }
        b = go(&cfg, b, Event::Added { peer: friend, addr: "/onion3/friend:6529".into() }, T).0;
        let (after, fx) = go(&cfg, b.clone(), Event::NeedOutbound { rand: 3 }, T + 1);
        assert_eq!(
            fx,
            vec![Effect::Dial {
                peer: friend,
                addr: "/onion3/friend:6529".into(),
                purpose: Purpose::Outbound,
                asks: true
            }]
        );
        // Down: it backs off.
        let failed = dialed(&cfg, after, friend, Outcome::Failed(Fail::Other), Purpose::Outbound, T + 1);
        assert_eq!(failed.added[0].retry_at, T + 1 + 10);
        let (_, fx) = go(&cfg, failed.clone(), Event::NeedOutbound { rand: 3 }, T + 2);
        assert!(dials(&fx).iter().all(|d| d.0 != friend), "waiting");
        let (_, fx) = go(&cfg, failed, Event::NeedOutbound { rand: 3 }, T + 11);
        assert_eq!(dials(&fx)[0].0, friend);
        // Connected, it counts against no source.
        let (b, _) = fill_outbound(&cfg, b, T + 20);
        assert!(b.outbound.contains(&friend));
        let from0 =
            b.outbound.iter().filter(|p| **p != friend && b.entries[*p].source == Source::Peer(peer(0))).count();
        assert_eq!(from0, 2, "source 0 still has its 2");
        // Never rotated out, never in an answer.
        for n in 0..200u64 {
            let (_, fx) = go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 3600);
            assert!(!fx.contains(&Effect::Close(friend)));
        }
        let mut quiet = b.clone();
        quiet.outbound.clear();
        quiet.sample = Some(Sample { window: (T + 30) / 3600, peers: vec![friend, three[0]] });
        let answering = Cfg { answer_from_book: true, ..cfg };
        let a = answer_sample(&answering, &quiet, &peer(999), Asker::Home, Now::both(T + 30), &BTreeSet::new());
        assert_eq!(a.iter().map(|r| r.peer).collect::<Vec<_>>(), vec![three[0]], "the friend never");
        // A start dials it first; removed, it is gone.
        let (_, fx) = go(&cfg, b.clone(), Event::Started { rand: 1 }, T + 4000);
        assert_eq!(dials(&fx)[0].0, friend);
        assert!(dials(&fx).len() <= 10);
        let b = go(&cfg, b, Event::Removed { peer: friend }, T + 4001).0;
        assert!(b.added.is_empty() && !b.protected(&friend));
        // Once each, at most 8, and a start dials no more than 10.
        let mut b = go(&cfg, book(&cfg), Event::Added { peer: peer(1500), addr: addr(&peer(1500)) }, T).0;
        b = go(&cfg, b, Event::Added { peer: peer(1500), addr: addr(&peer(1500)) }, T).0;
        assert_eq!(b.added.len(), 1);
        for i in 0..12 {
            b = go(&cfg, b, Event::Added { peer: peer(1500 + i), addr: addr(&peer(1500 + i)) }, T).0;
        }
        assert_eq!(b.added.len(), 8);
        for s in 0..6 {
            b = with_tried(&cfg, b, peer(s), &[peer(600 + s)], T);
        }
        b.anchors = b.tried_entries().take(2).map(|e| e.rec.peer).collect();
        let (_, fx) = go(&cfg, b, Event::Started { rand: 2 }, T + 10);
        assert_eq!(dials(&fx).len(), 10);
    }

    /// Fallback homes with the preference: the peers the holder added,
    /// then the anchors, then the uptime rule; without it, the uptime rule
    /// only.
    #[test]
    fn fallback_with_the_preference_takes_added_peers_and_anchors_first() {
        let cfg = home();
        let mut b = book(&cfg);
        for i in 0..20 {
            b = with_tried(&cfg, b, peer(1000 + i), &[peer(200 + i)], T);
        }
        let tried: Vec<Peer> = b.tried_entries().map(|e| e.rec.peer).collect();
        // The first is up all week; the anchor answered half its checks.
        for (n, p) in tried.iter().enumerate() {
            let answered = if n == 1 { 10 } else { 20 };
            b.entries.get_mut(p).unwrap().days = vec![Day { day: T / DAY, checks: 20, answered }];
        }
        let anchor = tried[1];
        b.anchors = vec![anchor];
        let friend = peer(901);
        b = go(&cfg, b, Event::Added { peer: friend, addr: addr(&friend) }, T).0;
        let none = BTreeSet::new();
        for rand in 0..50u64 {
            let with = fallback_sample(&cfg, &b, 3, Now::both(T + 10), rand, &none, true);
            assert_eq!(with[..2], [friend, anchor], "the friend, then the anchor");
            assert_eq!(with.len(), 3);
            assert_ne!(tried_bucket_of(&cfg, &b, &with[2]), tried_bucket_of(&cfg, &b, &anchor));
            let without = fallback_sample(&cfg, &b, 3, Now::both(T + 10), rand, &none, false);
            assert!(!without.contains(&friend) && !without.contains(&anchor), "{without:?}");
        }
        let ex: BTreeSet<Peer> = [friend].into();
        assert_eq!(fallback_sample(&cfg, &b, 3, Now::both(T + 10), 1, &ex, true)[0], anchor);
    }

    /// A copy a peer that came in carries replaces only a record first
    /// learned from a relay or a dialed peer (step 2's rule), so peers that
    /// came in can't refresh each other's announcements; a peer's own newer
    /// record always does.
    #[test]
    fn a_carried_copy_never_refreshes_an_announcement_of_another_peer() {
        let cfg = Cfg::relay(Rule::Teller);
        let (a, carrier) = (peer(1), peer(2));
        let b = learn(&cfg, book(&cfg), rec(a, 1, T), a, Via::Inbound, T);
        let b = learn(&cfg, b, rec(a, 2, T + 1), carrier, Via::Inbound, T + 1);
        assert_eq!(b.entries[&a].rec.seq, 1, "carried by another peer that came in");
        let b = learn(&cfg, b, rec(a, 3, T + 2), a, Via::Inbound, T + 2);
        assert_eq!(b.entries[&a].rec.seq, 3, "its own");
        let b = learn(&cfg, b, rec(a, 4, T + 3), peer(9), Via::Relay, T + 3);
        assert_eq!(b.entries[&a].rec.seq, 4, "from a relay");
    }

    /// "First-hand only" at a relay: a peer's own record, by whatever way
    /// it came, is kept in the source buckets under the peer itself, all of
    /// New takes them, and nothing a peer tells of another is kept, not
    /// even a newer copy of a record held.
    #[test]
    fn a_first_hand_relay_keeps_only_each_peers_own_record() {
        for rule in [Rule::Teller, Rule::ChainRoot] {
            let cfg = Cfg::relay_first_hand(rule);
            let mut b = book(&cfg);
            assert_eq!(b.new.len(), 192);
            for via in [Via::Relay, Via::Dialed, Via::Inbound] {
                b = learn(&cfg, b, rec(peer(2900), 1, T), peer(1), via, T);
            }
            assert!(b.entries.is_empty(), "{rule:?}: told of another");
            for i in 0..1200 {
                let via = [Via::Relay, Via::Dialed, Via::Inbound][i % 3];
                b = learn(&cfg, b, rec(peer(i), 1, T), peer(i), via, T);
            }
            assert!(b.entries.len() > 176, "{rule:?}: all of New, {}", b.entries.len());
            for (p, e) in &b.entries {
                assert_eq!(e.source, Source::Peer(*p), "{rule:?}: its own source");
            }
            let p = *b.entries.keys().next().unwrap();
            let b = learn(&cfg, b, rec(p, 5, T + 1), peer(2999), Via::Relay, T + 1);
            assert_eq!(b.entries[&p].rec.seq, 1, "{rule:?}: a newer copy told by another");
            let b = learn(&cfg, b, rec(p, 5, T + 1), p, Via::Inbound, T + 1);
            assert_eq!(b.entries[&p].rec.seq, 5);
        }
    }

    /// The coin flip: a reached newcomer for a held Tried slot takes it
    /// about half the time, with no test, the incumbent going back to New;
    /// a protected incumbent is never taken.
    #[test]
    fn a_coin_flip_settles_a_tried_collision() {
        let cfg = home();
        let mut took = 0;
        for n in 0..200u64 {
            let (b, _, incumbent, newcomer) = collision(&cfg);
            let b = reach(&cfg, b, newcomer, T + 2 + n);
            let heads = h(&KEY, b"coin", &newcomer.0.to_bytes(), &(T + 2 + n).to_be_bytes()) & 1 == 1;
            assert_eq!(in_tried(&b, &newcomer), heads, "the coin decides, at {n}");
            if in_tried(&b, &newcomer) {
                took += 1;
                assert!(in_new(&b, &incumbent) || !b.entries.contains_key(&incumbent));
                assert!(!in_tried(&b, &incumbent));
            } else {
                assert!(in_tried(&b, &incumbent) && in_new(&b, &newcomer));
            }
            // Protected: never taken.
            let (b, _, incumbent, newcomer) = collision(&cfg);
            let b = Book { anchors: vec![incumbent], ..b };
            let b = reach(&cfg, b, newcomer, T + 2 + n);
            assert!(in_tried(&b, &incumbent) && in_new(&b, &newcomer));
        }
        assert!((70..130).contains(&took), "about half: {took} of 200");
    }

    /// "Relay-sourced only" at a home: what an outbound peer answers is
    /// never kept, its own record included; relays' answers and those of a
    /// peer the holder added are.
    #[test]
    fn a_relay_sourced_home_keeps_nothing_from_outbound_peers() {
        let cfg = Cfg { relay_sourced: true, ..home() };
        let (relay, outbound, friend) = (peer(1), peer(2), peer(3));
        let b = learn(&cfg, book(&cfg), rec(outbound, 1, T), relay, Via::Relay, T);
        assert!(b.entries.contains_key(&outbound), "from a relay");
        let b = learn(&cfg, b, rec(peer(10), 1, T), outbound, Via::Dialed, T);
        let b = learn(&cfg, b, rec(outbound, 2, T), outbound, Via::Dialed, T);
        assert!(!b.entries.contains_key(&peer(10)), "a record it told");
        assert_eq!(b.entries[&outbound].rec.seq, 1, "not even its own");
        let b = go(&cfg, b, Event::Added { peer: friend, addr: addr(&friend) }, T).0;
        let b = learn(&cfg, b, rec(peer(11), 1, T), friend, Via::Dialed, T);
        assert!(b.entries.contains_key(&peer(11)), "from a peer the holder added");
    }

    /// Anchors are kept while they answer: a rotation keeps them and only
    /// fills a missing one, from the outbound peers, one per Tried bucket;
    /// an anchor that fails a dial is dropped and replaced at the next
    /// rotation; `TorNotReady` doesn't count.
    #[test]
    fn anchors_are_kept_until_they_fail() {
        let cfg = home();
        let mut b = book(&cfg);
        for s in 0..8 {
            b = with_tried(&cfg, b, peer(s), &[peer(100 + 2 * s), peer(101 + 2 * s)], T);
        }
        let (mut b, _) = fill_outbound(&cfg, b, T);
        b = go(&cfg, b, Event::Rotate { rand: 1 }, T + 3600).0;
        let first = b.anchors.clone();
        assert_eq!(first.len(), 2);
        for n in 2..60u64 {
            let (after, _) =
                go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 3600 * n);
            assert_eq!(after.anchors, first, "kept while they answer");
        }
        let kept = dialed(&cfg, b.clone(), first[0], Outcome::Failed(Fail::TorNotReady), Purpose::Outbound, T + 7200);
        assert_eq!(kept.anchors, first, "TorNotReady doesn't count");
        let b = dialed(&cfg, b, first[0], Outcome::Failed(Fail::Other), Purpose::Outbound, T + 7200);
        assert_eq!(b.anchors, vec![first[1]], "a failed dial drops it");
        for n in 0..100u64 {
            let (after, _) =
                go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x2545_F491_4F6C_DD1D) }, T + 10_800);
            assert_eq!(after.anchors.len(), 2);
            assert_eq!(after.anchors[0], first[1], "the other stays");
            let new = after.anchors[1];
            assert!(after.outbound.contains(&new) && new != first[1]);
            assert_ne!(tried_bucket_of(&cfg, &after, &new), tried_bucket_of(&cfg, &after, &first[1]), "one per bucket");
        }
    }

    /// The other anchor rules: daily, the anchors stay through a day of
    /// rotations and are drawn afresh after it; hourly, at every rotation.
    #[test]
    fn anchors_are_drawn_again_daily_or_hourly_by_the_rule() {
        for rule in [AnchorRule::Daily, AnchorRule::Hourly] {
            let cfg = Cfg { anchor_rule: rule, ..home() };
            let mut b = book(&cfg);
            for s in 0..8 {
                b = with_tried(&cfg, b, peer(s), &[peer(100 + 2 * s), peer(101 + 2 * s)], T);
            }
            let (b, _) = fill_outbound(&cfg, b, T);
            let b = go(&cfg, b, Event::Rotate { rand: 1 }, T + DAY).0;
            let first = b.anchors.clone();
            let mut changed_within = false;
            let mut changed_after = false;
            for n in 2..40u64 {
                let rand = n.wrapping_mul(0x9E37_79B9_7F4A_7C15);
                let within = go(&cfg, b.clone(), Event::Rotate { rand }, T + DAY + 3600 * (n % 20)).0;
                changed_within |= within.anchors != first;
                let after = go(&cfg, b.clone(), Event::Rotate { rand }, T + 2 * DAY + n).0;
                changed_after |= after.anchors != first;
            }
            assert!(changed_after, "{rule:?}: drawn again");
            assert_eq!(changed_within, rule == AnchorRule::Hourly, "{rule:?}: within the day");
        }
    }

    /// With one anchor per source, the two anchors never share a source.
    #[test]
    fn anchors_one_per_source_never_share_one() {
        let cfg = Cfg { anchor_per_source: true, anchor_rule: AnchorRule::Hourly, ..home() };
        let mut b = book(&cfg);
        for s in 0..3 {
            let ps: Vec<Peer> = (10 + 6 * s..16 + 6 * s).map(peer).collect();
            b = with_tried(&cfg, b, peer(s), &ps, T);
        }
        let (b, _) = fill_outbound(&cfg, b, T);
        let mut shared = 0;
        for n in 0..200u64 {
            let after = go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 3600).0;
            assert_eq!(after.anchors.len(), 2);
            let sources: BTreeSet<Source> = after.anchors.iter().map(|a| after.entries[a].source).collect();
            shared += usize::from(sources.len() < 2);
        }
        assert_eq!(shared, 0);
        // Without the rule, two from one source happen.
        let cfg = Cfg { anchor_per_source: false, ..cfg };
        let shared = (0..200u64)
            .filter(|n| {
                let after =
                    go(&cfg, b.clone(), Event::Rotate { rand: n.wrapping_mul(0x9E37_79B9_7F4A_7C15) }, T + 3600).0;
                after.anchors.iter().map(|a| after.entries[a].source).collect::<BTreeSet<_>>().len() < 2
            })
            .count();
        assert!(shared > 0);
    }

    /// Any order of events, under either rule, at a home or a relay: the
    /// bounds hold (property 1); the slots and the entries agree; Tried
    /// holds only entries a dial reached (3); a Tried entry leaves its slot
    /// only at a failure of its own dial, so no test that answered evicts
    /// (4); no answer holds an entry not reached, the asker, a connected
    /// peer, an anchor or an expired record (5, 6); a rotation never closes
    /// an anchor or the relay connection (7); `TorNotReady` changes no
    /// entry (8); and only outbound dials ask.
    /// Version 3: the protocol clock moves only what is compared with a
    /// record's times. A step of it forward a day and back draws no sample
    /// and ends no wait; the records' expiry follows it. The monotonic
    /// clock moves the rest: the sample's window, a failure's wait, the
    /// time of a check. With either on the other clock, this fails.
    #[test]
    fn the_protocol_clock_moves_only_record_expiry() {
        let cfg = Cfg::relay_first_hand(Rule::Teller);
        let at = |mono: u64, protocol: u64| Now { protocol, mono };
        let mut b = book(&cfg);
        for i in 1..=10 {
            let learned = Event::Learned { record: rec(peer(i), 1, T), source: peer(i), via: Via::Inbound };
            b = step(&cfg, b, learned, at(100, T)).0;
            let reached = Event::Dialed {
                peer: peer(i),
                addr: addr(&peer(i)),
                outcome: Outcome::Reached,
                purpose: Purpose::Feeler,
            };
            b = step(&cfg, b, reached, at(110, T)).0;
        }
        b.ticks = 0;
        let b = step(&cfg, b, Event::Tick { rand: 7 }, at(200, T)).0;
        let drawn = b.sample.clone().unwrap();
        assert_eq!(drawn.window, 200 / cfg.window);
        // Forward a day, then back: the same sample.
        let b = step(&cfg, b, Event::Tick { rand: 8 }, at(320, T + DAY)).0;
        let b = step(&cfg, b, Event::Tick { rand: 9 }, at(440, T)).0;
        assert_eq!(b.sample.as_ref(), Some(&drawn), "no draw for a step of the protocol clock");
        let later = step(&cfg, b.clone(), Event::Tick { rand: 10 }, at(200 + cfg.window, T)).0;
        assert_ne!(later.sample.map(|s| s.window), Some(drawn.window), "an hour on the monotonic clock draws again");
        // A failure's wait runs on the monotonic clock.
        let p = peer(3);
        let failed =
            Event::Dialed { peer: p, addr: addr(&p), outcome: Outcome::Failed(Fail::Other), purpose: Purpose::Check };
        let f = step(&cfg, b.clone(), failed, at(500, T)).0;
        assert_eq!((f.entries[&p].retry_at, f.entries[&p].last_check), (500 + cfg.retry_first, 500));
        assert_eq!(f.ticks % 2, 1, "the next tick is a check");
        let (_, fx) = step(&cfg, f, Event::Tick { rand: 11 }, at(501, T + DAY));
        assert!(!dials(&fx).iter().any(|d| d.0 == p), "a day ahead on the protocol clock ends no wait");
        // Records expire by protocol time.
        let none = BTreeSet::new();
        assert_eq!(answer_sample(&cfg, &b, &peer(99), Asker::Home, at(500, T), &none).len(), 10);
        assert_eq!(answer_sample(&cfg, &b, &peer(99), Asker::Home, at(500 + 30 * DAY, T), &none).len(), 10);
        assert!(answer_sample(&cfg, &b, &peer(99), Asker::Home, at(500, T + 5 * 3600), &none).is_empty());
        let e = &b.entries[&p];
        assert!(terrible(&cfg, e, at(500, T + 5 * 3600)) && !terrible(&cfg, e, at(500 + 30 * DAY, T)));
        // A record learned after its expiry, by protocol time, adds nothing;
        // however long the monotonic clock has run, one still in time does.
        let q = peer(20);
        let late = Event::Learned { record: rec(q, 1, T), source: q, via: Via::Inbound };
        assert!(!step(&cfg, b.clone(), late.clone(), at(600, T + 5 * 3600)).0.entries.contains_key(&q));
        assert!(step(&cfg, b, late, at(600 + 30 * DAY, T)).0.entries.contains_key(&q));
    }

    /// Version 3: a sample drawn short (a book just started) is topped up
    /// at the next ticks of its window from entries reached since, never
    /// past its size; the next window draws afresh. Without the top-up, the
    /// window keeps the one entry.
    #[test]
    fn a_short_sample_is_topped_up_within_its_window() {
        let cfg = Cfg::relay_first_hand(Rule::Teller);
        let mut b = book(&cfg);
        b = learn(&cfg, b, rec(peer(1), 1, T), peer(1), Via::Inbound, T);
        b = reach(&cfg, b, peer(1), T + 1);
        b = go(&cfg, b, Event::Tick { rand: 3 }, T + 2).0;
        assert_eq!(b.sample.as_ref().unwrap().peers, vec![peer(1)]);
        for i in 2..60 {
            b = learn(&cfg, b, rec(peer(i), 1, T), peer(i), Via::Inbound, T + 3);
            b = reach(&cfg, b, peer(i), T + 3);
        }
        let tried = b.tried_entries().count();
        assert!(tried > cfg.sample_len(), "{tried} in Tried");
        b = go(&cfg, b, Event::Tick { rand: 4 }, T + 4).0;
        let s = b.sample.clone().unwrap();
        assert_eq!((s.window, s.peers[0], s.peers.len()), ((T + 2) / cfg.window, peer(1), cfg.sample_len()));
        let next = go(&cfg, b, Event::Tick { rand: 5 }, T + 2 + cfg.window).0;
        assert_ne!(next.sample.unwrap().window, s.window);
    }

    #[test]
    fn property_bounds_and_rules_hold_in_any_order() {
        let mut seed = 0x6529_0003_u64;
        let mut next = || {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            seed >> 11
        };
        for run in 0..24 {
            let rule = if run % 2 == 0 { Rule::Teller } else { Rule::ChainRoot };
            let cfg = if run % 3 == 0 { Cfg::relay(rule) } else { Cfg::home(rule) };
            let cfg = Cfg { answer_from_book: cfg.answer_from_book || run % 2 == 1, ..cfg };
            let mut b = book(&cfg);
            let mut now = T;
            for _ in 0..1500 {
                now += next() % 200;
                let p = peer((next() % 400) as usize);
                let q = peer((next() % 400) as usize);
                let rand = next();
                let e = match next() % 12 {
                    0..=3 => {
                        let via = [Via::Dialed, Via::Relay, Via::Inbound][(next() % 3) as usize];
                        let mut r = rec(p, next() % 5, now);
                        if next() % 8 == 0 {
                            r.state = RecordState::Unreachable;
                        }
                        let source = if via == Via::Inbound && next() % 2 == 0 { p } else { q };
                        Event::Learned { record: r, source, via }
                    }
                    4 | 5 => Event::Tick { rand },
                    6 | 7 => {
                        let outcome = match next() % 4 {
                            0 => Outcome::Failed(Fail::TorNotReady),
                            1 => Outcome::Failed(Fail::OnionNotFound),
                            2 => Outcome::Failed(Fail::Other),
                            _ => Outcome::Reached,
                        };
                        let purpose = [Purpose::Feeler, Purpose::Check, Purpose::Outbound][(next() % 3) as usize];
                        Event::Dialed { peer: p, addr: addr(&p), outcome, purpose }
                    }
                    8 => Event::Connected { peer: p, link: if next() % 5 == 0 { Link::Relay } else { Link::Mesh } },
                    9 => Event::Disconnected { peer: p },
                    10 => Event::NeedOutbound { rand },
                    _ => match next() % 6 {
                        0 | 1 => Event::Started { rand },
                        2 => Event::Added { peer: p, addr: addr(&p) },
                        3 => Event::Removed { peer: p },
                        _ => Event::Rotate { rand },
                    },
                };
                let before = b.clone();
                let (after, fx) = step(&cfg, b, e.clone(), Now::both(now));
                assert!(after.entries.len() <= 256 && after.new.len() == 192 && after.tried.len() == 64);
                assert!(after.anchors.len() <= 2 && after.outbound.len() <= 10 && after.added.len() <= 8);
                assert!(after.sample.as_ref().is_none_or(|s| s.peers.len() <= 32));
                let in_slots = after.new.iter().chain(after.tried.iter()).flatten().count();
                assert_eq!(in_slots, after.entries.len());
                for (p, en) in &after.entries {
                    match en.at {
                        At::New(i) => assert_eq!(after.new[i as usize], Some(*p)),
                        At::Tried(i) => {
                            assert_eq!(after.tried[i as usize], Some(*p));
                            assert!(en.reached.is_some() && en.last_success.is_some(), "property 3");
                        }
                    }
                }
                let own_failure = |x: &Peer| matches!(&e, Event::Dialed { peer, outcome: Outcome::Failed(f), .. } if peer == x && *f != Fail::TorNotReady);
                for (slot, held) in before.tried.iter().enumerate() {
                    if let Some(x) = held {
                        if after.tried[slot] != Some(*x) {
                            // A newcomer reached may take it on the coin.
                            let coin = matches!(&e, Event::Dialed { outcome: Outcome::Reached, .. });
                            assert!(own_failure(x) || coin, "{x:?} left Tried slot {slot} at {e:?}");
                            assert!(
                                !(before.protected(x) && after.protected(x)),
                                "a protected peer left Tried at {e:?}"
                            );
                        }
                    }
                }
                if let Event::Rotate { .. } = e {
                    for f in &fx {
                        if let Effect::Close(c) = f {
                            assert!(!after.protected(c), "property 7");
                        }
                    }
                }
                if let Event::Dialed { peer, outcome: Outcome::Failed(Fail::TorNotReady), .. } = &e {
                    assert_eq!(before.entries.get(peer), after.entries.get(peer), "property 8");
                }
                for f in &fx {
                    if let Effect::Dial { purpose, asks, .. } = f {
                        assert_eq!(*asks, *purpose == Purpose::Outbound);
                    }
                }
                let asker = peer((next() % 400) as usize);
                for kind in [Asker::Home, Asker::Relay] {
                    for r in answer_sample(&cfg, &after, &asker, kind, Now::both(now), &BTreeSet::new()) {
                        assert!(matches!(after.entries[&r.peer].at, At::Tried(_)), "property 5");
                        assert!(
                            r.peer != asker && !after.outbound.contains(&r.peer) && !after.anchors.contains(&r.peer)
                        );
                        assert!(
                            after.relay_link != Some(r.peer) && !after.is_added(&r.peer) && now < r.expires,
                            "property 6"
                        );
                    }
                }
                b = after;
            }
        }
    }
}
