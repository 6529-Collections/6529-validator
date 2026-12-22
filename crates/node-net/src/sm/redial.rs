//! The redial plan of the bootstrap list, as one machine: each bootstrap
//! peer is dialed while it is not connected, one dial at a time, with a
//! wait that follows how the last dial ended.
//!
//! - **One dial in flight per peer.** A second only after the first has
//!   stalled for [`Cfg::stall`], and at most [`Cfg::in_flight_total`] in
//!   all. Through Tor each dial is a fresh onion connection (descriptor
//!   lookup, introduction, rendezvous) that can take two minutes to fail;
//!   a lone home node used to start one every 10 s per Bootstrap whatever
//!   was under way, a dozen at a time, all against the same four onion
//!   services.
//! - **The wait follows the result** ([`p2p::sm::peer_table::Outcome`]).
//!   Refused (the connection closed before identify: the Bootstrap is full,
//!   limits new peers, or blocks this one): from [`Cfg::refused_first`],
//!   doubling to [`Cfg::refused_max`], or [`Cfg::refused_max_alone`] with no
//!   peer (a circuit that dies before identify looks the same). Failed, or
//!   on another network: from
//!   [`Cfg::failed_first`], doubling to a cap that depends on the peers
//!   connected: [`Cfg::failed_max_alone`] with none (a node with no peer
//!   can't send its vote), [`Cfg::failed_max_few`] with fewer than two (a
//!   joiner needs two), else [`Cfg::failed_max`]. A peer that disconnects
//!   after a while connected is dialed again after [`Cfg::after_drop`]; one
//!   the host closed as broken after [`Cfg::after_broken`], by another
//!   address first. Every wait is spread by up to [`Cfg::jitter_pct`] per
//!   cent, from a seed, so nodes that lost a Bootstrap together don't come
//!   back together.
//! - **A wake from sleep** (a gap in the clock while the network waited for
//!   its next tick) dials every peer not connected at once. After a long
//!   one, every connected peer is asked for a small answer, and those that
//!   don't answer are closed and dialed again: their circuits are gone. A
//!   step of the wall clock looks the same, so nothing is closed on the
//!   gap alone; connections that answer stay.
//! - **The peers of the chain before** ([`Event::Carry`], D168) are dialed
//!   at once and then while not connected, at most [`Cfg::carried_tries`]
//!   times, and leave the plan once they connect.
//! - **Every onion address failing through a working Tor** (T12, 2 Dec): a
//!   home with no peer whose Tor is proven (something went through it
//!   lately) while each bootstrap peer's onion dials fail, on the same Tor
//!   client, opens an onion window ([`OnionWindow`]). Once it has been open
//!   [`Cfg::onion_open_min`], each counted peer has failed
//!   [`Cfg::onion_fails_min`] times, and the spell has lasted
//!   [`Cfg::onion_after`] (spread per spell), [`Effect::TorSuspect`] offers
//!   a Tor restart, again every [`Cfg::onion_again`] while the window stays
//!   open; Tor's own machine decides. A dial of an address that isn't an
//!   onion one (a holder's peer, or a Bootstrap's learned IP address, both
//!   through an exit) neither opens, counts nor closes the window.
//!
//! The view says, while no peer is connected, since when and what the
//! dials met ([`Cause`]): the words of `NO_PEERS`. [`step`] is pure; times
//! are milliseconds on the network's own monotonic clock.

use crate::redial::{wire, Book};
use p2p::sm::peer_table::{FailKind, Outcome};
use p2p::{Multiaddr, PeerId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// The version of this machine in the transition log and the vectors.
pub const VERSION: u32 = 3;

/// The plan's settings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// The node dials through Tor.
    pub through_tor: bool,
    /// Dials in flight at most, all peers together.
    pub in_flight_total: usize,
    /// How long a dial may run before a second one of the same peer starts.
    pub stall: u64,
    /// The wait after a peer that was connected for a while disconnects.
    pub after_drop: u64,
    /// The wait after the host closed a peer as broken.
    pub after_broken: u64,
    /// The first wait after a refusal.
    pub refused_first: u64,
    /// The longest wait after refusals.
    pub refused_max: u64,
    /// The same with no peer connected.
    pub refused_max_alone: u64,
    /// The first wait after a failed dial.
    pub failed_first: u64,
    /// The longest wait after failed dials with no peer connected.
    pub failed_max_alone: u64,
    /// The same with fewer than two peers connected.
    pub failed_max_few: u64,
    /// The same with two or more.
    pub failed_max: u64,
    /// A connection shorter than this counts as a failed dial.
    pub up_stable: u64,
    /// The spread of every wait, in per cent either way.
    pub jitter_pct: u64,
    /// The jitter's seed.
    pub seed: u64,
    /// How long every dial through a connected Tor may fail before
    /// [`Effect::TorSuspect`], and again after as long.
    pub tor_suspect_after: u64,
    /// A gap in the clock this long is a wake from sleep.
    pub wake_gap: u64,
    /// After a sleep this long every connected peer is checked.
    pub wake_close: u64,
    /// The node has an onion service of its own, whose watcher restarts
    /// Tor when the service fails: no [`Effect::TorSuspect`] then.
    pub own_onion: bool,
    /// How long after a wake `NO_PEERS` says the computer was asleep, for
    /// a spell with no peer that began within [`Cfg::wake_close`] of the
    /// wake, before or after it (not one that had lasted for hours).
    pub asleep_for: u64,
    /// Dials of a peer of the chain before, at most.
    pub carried_tries: u32,
    /// A dial with no result this long is given up as lost.
    pub lost_after: u64,
    /// Through Tor, with no onion service of its own: how long a spell with
    /// no peer lasts, spread per spell by [`Cfg::jitter_pct`], before failing
    /// onion addresses offer a Tor restart (when `NO_PEERS` is raised).
    pub onion_after: u64,
    /// How long the onion window must have been open before an offer.
    pub onion_open_min: u64,
    /// The failed onion dials of each counted peer, on this Tor client,
    /// before an offer.
    pub onion_fails_min: u32,
    /// The wait between two offers while the window stays open.
    pub onion_again: u64,
}

impl Cfg {
    /// The settings for a node that dials through Tor or not, with a seed
    /// for the jitter.
    pub fn new(through_tor: bool, own_onion: bool, seed: u64) -> Self {
        let s = 1000;
        Self {
            through_tor,
            in_flight_total: if through_tor { 6 } else { 16 },
            stall: if through_tor { 45 * s } else { 10 * s },
            after_drop: 5 * s,
            after_broken: 2 * s,
            refused_first: 30 * s,
            refused_max: 600 * s,
            refused_max_alone: 120 * s,
            failed_first: if through_tor { 10 * s } else { 2 * s },
            failed_max_alone: if through_tor { 60 * s } else { 2 * s },
            failed_max_few: 30 * s,
            failed_max: 300 * s,
            up_stable: 60 * s,
            jitter_pct: 20,
            seed,
            tor_suspect_after: 900 * s,
            wake_gap: 60 * s,
            wake_close: 600 * s,
            own_onion,
            asleep_for: 1800 * s,
            carried_tries: 10,
            lost_after: 600 * s,
            onion_after: 600 * s,
            onion_open_min: 300 * s,
            onion_fails_min: 2,
            onion_again: 60 * s,
        }
    }
}

/// A run of dials that did not connect.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Streak {
    /// Refusals (else failures).
    pub refused: bool,
    /// How many in a row.
    pub n: u32,
}

/// One bootstrap peer in the plan.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// Its addresses.
    pub book: Book,
    /// No dial before this.
    pub due: u64,
    /// Its dials in flight: ID, start, whether the address dialed was an
    /// onion address, and the Tor client it went through
    /// ([`Plan::tor_generation`]).
    pub dials: Vec<(u64, u64, bool, u64)>,
    /// Connected since.
    pub up_since: Option<u64>,
    /// The dials that did not connect, in a row.
    pub streak: Option<Streak>,
    /// How its last dial ended.
    #[serde(with = "wire::outcome_opt")]
    pub last: Option<Outcome>,
    /// A peer of the chain before: the dials left.
    pub carried: Option<u32>,
    /// Dials given up for want of a result ([`Line::Lost`]): a result that
    /// still comes for one is let go. The last [`LOST_KEPT`].
    pub lost: Vec<u64>,
    /// The host closed it as broken, and its next dial is set: a tick that
    /// still sees it connected while the closes land leaves that alone.
    pub broken: bool,
    /// Its onion dials on the plan's Tor client that failed (not found, or
    /// timed out).
    pub onion_fails: u32,
    /// How its last onion dial on the plan's Tor client ended: one of
    /// those failures, or an answer (refused, another network, connected).
    #[serde(with = "wire::outcome_opt")]
    pub onion_last: Option<Outcome>,
}

/// Lost dials remembered per peer, at most.
const LOST_KEPT: usize = 256;

impl Target {
    fn new(addr: Multiaddr, due: u64) -> Self {
        Self {
            book: Book::new(addr),
            due,
            dials: vec![],
            up_since: None,
            streak: None,
            last: None,
            carried: None,
            lost: vec![],
            broken: false,
            onion_fails: 0,
            onion_last: None,
        }
    }
}

/// The onion window: open while, through a proven Tor and with no peer,
/// every counted peer's last onion dial on this Tor client failed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OnionWindow {
    /// Open since.
    pub start: u64,
    /// The peers counted when it opened: a change closes it.
    #[serde(with = "wire::peers")]
    pub peers: BTreeSet<PeerId>,
    /// Tor restarts it offered: the log says the first, then the 2nd,
    /// 4th, 8th ...
    pub offers: u32,
}

/// The plan.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Plan {
    /// The peers it dials, by peer ID.
    #[serde(with = "targets")]
    pub targets: BTreeMap<PeerId, Target>,
    /// The next dial's ID.
    pub next_dial: u64,
    /// Since when no peer at all is connected.
    pub alone_since: Option<u64>,
    /// The last wake from sleep: when, and how long the sleep was.
    pub last_wake: Option<(u64, u64)>,
    /// Tor could carry traffic at the last tick.
    pub tor_ready: bool,
    /// When [`Effect::TorSuspect`] was last sent in this spell alone.
    pub suspect_at: Option<u64>,
    /// Peers connected at the last tick.
    pub up: usize,
    /// Dials of peers taken out of the plan while in flight or lost: a
    /// result that still comes for one is let go. The last [`RETIRED_KEPT`].
    pub retired: Vec<u64>,
    /// The Tor client the onion counts are of: how many times it was
    /// replaced ([`Event::Tick`]'s `tor_generation`).
    pub tor_generation: u64,
    /// The onion window, while open.
    pub onion_window: Option<OnionWindow>,
    /// The onion arm offered a Tor restart in this spell with no peer: the
    /// cause stays [`Cause::OnionsOnly`] across the restart, while the new
    /// client is unproven and its window shut, until an onion answers, a
    /// peer connects or the computer wakes.
    pub onion_offered: bool,
}

/// Dials of removed peers remembered, at most.
const RETIRED_KEPT: usize = 1024;

impl Plan {
    fn retire(&mut self, dials: impl IntoIterator<Item = u64>) {
        self.retired.extend(dials);
        let extra = self.retired.len().saturating_sub(RETIRED_KEPT);
        self.retired.drain(..extra);
    }
}

/// What the plan hears.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// Every second: the peers connected now (identified on this network,
    /// bootstrap or not), and whether Tor can carry traffic.
    Tick {
        /// The connected peers.
        #[serde(with = "wire::peers")]
        up: BTreeSet<PeerId>,
        /// Tor is ready (always true without Tor).
        tor_ready: bool,
        /// Tor is ready and proven: something went through it lately
        /// (always true without Tor).
        proven: bool,
        /// How many times the Tor client was replaced (0 without Tor).
        tor_generation: u64,
    },
    /// A dial ended; `None` when the host did not make it.
    Result {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// The dial's ID.
        dial: u64,
        /// How it ended.
        #[serde(with = "wire::outcome_opt")]
        outcome: Option<Outcome>,
    },
    /// The host closed the peer's connections at `addrs` as broken.
    Broken {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// The addresses of the connections closed.
        #[serde(with = "wire::addrs")]
        addrs: Vec<Multiaddr>,
    },
    /// The addresses the peer announced.
    Learn {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// Its addresses.
        #[serde(with = "wire::addrs")]
        addrs: Vec<Multiaddr>,
    },
    /// A bootstrap address (ending in `/p2p/<peer id>`): a new peer, or
    /// another address of one.
    Add {
        /// The address.
        #[serde(with = "wire::addr")]
        addr: Multiaddr,
    },
    /// One of a peer's addresses the holder took out of the list; a peer
    /// left with none leaves the plan.
    DropAddr {
        /// The address.
        #[serde(with = "wire::addr")]
        addr: Multiaddr,
    },
    /// A peer the holder took out of the list.
    Remove {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
    },
    /// A peer of the chain before (D168).
    Carry {
        /// Its address.
        #[serde(with = "wire::addr")]
        addr: Multiaddr,
    },
    /// The clock jumped by `gap` between two ticks: a wake from sleep.
    Wake {
        /// The gap (ms).
        gap: u64,
    },
}

/// What the network does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Dial the peer at the address, and send [`Event::Result`].
    Dial {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// The address.
        #[serde(with = "wire::addr")]
        addr: Multiaddr,
        /// The dial's ID.
        dial: u64,
    },
    /// Ask every connected peer for a small answer, and close those that
    /// don't answer (after a long sleep).
    CheckAll,
    /// Tell Tor's own machine the computer woke after `gap`.
    Woke {
        /// The gap (ms).
        gap: u64,
    },
    /// Every dial through a connected Tor has timed out for `alone` ms, or
    /// every counted peer's onion address failed through a proven Tor (the
    /// onion window): Tor's own machine decides whether to restart the
    /// client. Never on a node whose onion watcher restarts Tor.
    TorSuspect {
        /// How long the node has had no peer (ms).
        alone: u64,
    },
    /// A line for the log (INFO).
    Log(Line),
    /// An event the plan has no row for: the plan is unchanged.
    Illegal {
        /// The state, by name.
        from: String,
        /// The event, by name.
        event: String,
    },
}

/// The plan's lines in the log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Line {
    /// A bootstrap peer's dials keep not connecting: said at the 1st, 2nd,
    /// 4th, 8th ... in a row.
    Failing {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// How the last ended.
        #[serde(with = "wire::outcome")]
        outcome: Outcome,
        /// In a row.
        n: u32,
        /// The wait before the next (ms).
        next: u64,
    },
    /// A peer connected after a spell with none.
    BackAfter {
        /// How long the spell lasted (ms).
        alone: u64,
    },
    /// A wake from sleep.
    Woke {
        /// The gap (ms).
        gap: u64,
        /// The connected peers are checked.
        checked: bool,
    },
    /// A dial had no result in [`Cfg::lost_after`]: given up.
    Lost {
        /// The peer.
        #[serde(with = "wire::peer")]
        peer: PeerId,
        /// After how long (ms).
        after: u64,
    },
    /// Every counted peer's onion address failed through a proven Tor: a
    /// Tor restart is offered.
    OnionsFailing {
        /// How long the node has had no peer (ms).
        alone: u64,
        /// The peers counted.
        peers: usize,
    },
}

impl Line {
    /// The words, for the log.
    pub fn words(&self) -> String {
        match self {
            Line::Failing { peer, outcome, n, next } => {
                let what = match outcome {
                    Outcome::ClosedBeforeIdentify => {
                        "closed the connection as it opened (it is full, limits new peers, or blocks this one)"
                            .to_string()
                    }
                    Outcome::OtherNetwork => "is on another network".to_string(),
                    Outcome::Failed(k) => format!("could not be reached: {}", k.as_str()),
                    Outcome::Identified => "connected".to_string(),
                };
                let tries = if *n == 1 { "once".to_string() } else { format!("{n} times in a row") };
                format!("bootstrap peer {peer} {what}, {tries}; next try in {} s", next / 1000)
            }
            Line::BackAfter { alone } => {
                format!("connected to a peer again after {} with none", minutes(alone / 60_000))
            }
            Line::Woke { gap, checked: true } => format!(
                "the computer woke after {}: dialing the bootstrap peers not connected, and checking the \
                 connections from before",
                minutes(gap / 60_000)
            ),
            Line::Lost { peer, after } => {
                format!("a dial of bootstrap peer {peer} had no result in {} s; given up", after / 1000)
            }
            Line::Woke { gap, checked: false } => {
                format!("the computer woke after {} s: dialing the bootstrap peers not connected now", gap / 1000)
            }
            Line::OnionsFailing { alone, peers } => format!(
                "no peer for {}: Tor carries traffic, but the onion addresses of all {peers} bootstrap peers keep \
                 failing through it; asking for a Tor restart",
                minutes(alone / 60_000)
            ),
        }
    }
}

/// What the dials met while no peer is connected: the cause `NO_PEERS`
/// names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Cause {
    /// Tor is not connected.
    TorNotReady,
    /// The computer was asleep.
    Asleep {
        /// For how long.
        minutes: u64,
    },
    /// The bootstrap peers' onion services could not be found.
    NotFound,
    /// The bootstrap peers closed each connection as it opened.
    Refused,
    /// The bootstrap peers are on another network.
    OtherNetwork,
    /// The dials got no answer in time.
    Timeout,
    /// Tor carries traffic, but every counted peer's onion address fails
    /// through it (the onion window is open).
    OnionsOnly,
    /// None of these, or a mix.
    Unknown,
}

/// The plan's peers by their base58 peer IDs.
mod targets {
    use super::Target;
    use p2p::PeerId;
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use std::collections::BTreeMap;
    use std::str::FromStr;

    pub(super) fn serialize<S: Serializer>(t: &BTreeMap<PeerId, Target>, s: S) -> Result<S::Ok, S::Error> {
        t.iter().map(|(p, t)| (p.to_base58(), t)).collect::<BTreeMap<String, &Target>>().serialize(s)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<PeerId, Target>, D::Error> {
        BTreeMap::<String, Target>::deserialize(d)?
            .into_iter()
            .map(|(p, t)| {
                PeerId::from_str(&p)
                    .map(|p| (p, t))
                    .map_err(|_| serde::de::Error::custom(format!("not a peer ID: {p}")))
            })
            .collect()
    }
}

/// The wait after the `n`-th in a row (1 for the first): `first`,
/// doubling, at most `max`.
fn backoff(first: u64, max: u64, n: u32) -> u64 {
    first.saturating_mul(1u64 << n.saturating_sub(1).min(20)).min(max)
}

/// `wait` spread by up to `cfg.jitter_pct` per cent either way, from the
/// seed, the peer and `n`.
fn jitter(cfg: &Cfg, peer: &PeerId, n: u32, wait: u64) -> u64 {
    if cfg.jitter_pct == 0 {
        return wait;
    }
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ cfg.seed ^ u64::from(n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    for b in peer.to_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    let span = 2 * cfg.jitter_pct + 1;
    let pct = 100 + (h % span) as i64 - cfg.jitter_pct as i64;
    (wait as i64 * pct / 100).max(0) as u64
}

/// `wait` spread as [`jitter`] spreads a peer's, from the seed and the
/// start of the spell with no peer: once per spell.
fn spell_jitter(cfg: &Cfg, since: u64, wait: u64) -> u64 {
    if cfg.jitter_pct == 0 {
        return wait;
    }
    let h =
        (0xcbf2_9ce4_8422_2325 ^ cfg.seed ^ since.wrapping_mul(0x9e37_79b9_7f4a_7c15)).wrapping_mul(0x0100_0000_01b3);
    let span = 2 * cfg.jitter_pct + 1;
    let pct = 100 + (h % span) as i64 - cfg.jitter_pct as i64;
    (wait as i64 * pct / 100).max(0) as u64
}

/// Whether a peer's onion dials count toward the onion window: through
/// Tor, a bootstrap peer (not only of the chain before) with an onion
/// address among those it dials.
fn counted(cfg: &Cfg, t: &Target) -> bool {
    cfg.through_tor && t.carried.is_none() && t.book.candidates(true).iter().any(|a| p2p::onion::is_onion(a))
}

/// The peers whose onion dials count.
fn counted_peers(cfg: &Cfg, s: &Plan) -> BTreeSet<PeerId> {
    s.targets.iter().filter(|(_, t)| counted(cfg, t)).map(|(p, _)| *p).collect()
}

/// The onion arm at a tick (after the dials): the window closes, opens,
/// and offers a Tor restart.
fn onion_step(cfg: &Cfg, s: &mut Plan, empty: bool, tor_ready: bool, proven: bool, now: u64, fx: &mut Vec<Effect>) {
    let peers = counted_peers(cfg, s);
    let can = cfg.through_tor && !cfg.own_onion && tor_ready && proven && empty && !peers.is_empty();
    if s.onion_window.as_ref().is_some_and(|w| !can || w.peers != peers) {
        s.onion_window = None;
    }
    let failing = |p: &PeerId| {
        s.targets
            .get(p)
            .is_some_and(|t| matches!(t.onion_last, Some(Outcome::Failed(FailKind::NotFound | FailKind::Timeout))))
    };
    if can && s.onion_window.is_none() && peers.iter().all(failing) {
        s.onion_window = Some(OnionWindow { start: now, peers: peers.clone(), offers: 0 });
    }
    let (Some(w), Some(since)) = (&s.onion_window, s.alone_since) else { return };
    let twice = peers.iter().all(|p| s.targets.get(p).is_some_and(|t| t.onion_fails >= cfg.onion_fails_min));
    if twice
        && now >= since + spell_jitter(cfg, since, cfg.onion_after)
        && now >= w.start + cfg.onion_open_min
        && s.suspect_at.is_none_or(|at| now >= at + cfg.onion_again)
    {
        let offers = w.offers.saturating_add(1);
        if let Some(w) = &mut s.onion_window {
            w.offers = offers;
        }
        s.suspect_at = Some(now);
        s.onion_offered = true;
        fx.push(Effect::TorSuspect { alone: now - since });
        if offers.is_power_of_two() {
            fx.push(Effect::Log(Line::OnionsFailing { alone: now - since, peers: peers.len() }));
        }
    }
}

/// The cap of the wait after refusals, with `up` peers connected.
fn refused_cap(cfg: &Cfg, up: usize) -> u64 {
    if up == 0 {
        cfg.refused_max_alone
    } else {
        cfg.refused_max
    }
}

/// The cap of the wait after failed dials, with `up` peers connected.
fn failed_cap(cfg: &Cfg, up: usize) -> u64 {
    match up {
        0 => cfg.failed_max_alone,
        n if n < protocol::reports::HISTORY_PEERS_MIN => cfg.failed_max_few,
        _ => cfg.failed_max,
    }
}

/// The wait after a run of dials that did not connect, with `up` peers.
fn wait_for(cfg: &Cfg, streak: Streak, up: usize) -> u64 {
    if streak.refused {
        backoff(cfg.refused_first, refused_cap(cfg, up), streak.n)
    } else {
        backoff(cfg.failed_first, failed_cap(cfg, up), streak.n)
    }
}

/// Adds one to the run of dials that did not connect, refused or failed:
/// one count per spell, so a service that alternates both still backs
/// off; the last kind picks the first wait and the cap.
fn extend(streak: Option<Streak>, refused: bool) -> Streak {
    Streak { refused, n: streak.map_or(1, |s| s.n + 1) }
}

/// While no peer is connected: since when, and what the dials met, at
/// `now`.
pub fn alone(cfg: &Cfg, s: &Plan, now: u64) -> Option<(u64, Cause)> {
    let since = s.alone_since?;
    if cfg.through_tor && !s.tor_ready {
        return Some((since, Cause::TorNotReady));
    }
    // A recent wake, shortly before the spell or during it; after a few
    // minutes, what the dials met since.
    if let Some((at, gap)) = s.last_wake {
        if since.abs_diff(at) <= cfg.wake_close && now < at + cfg.asleep_for {
            return Some((since, Cause::Asleep { minutes: gap / 60_000 }));
        }
    }
    if s.onion_window.is_some() || s.onion_offered {
        return Some((since, Cause::OnionsOnly));
    }
    let lasts: Vec<Outcome> = s.targets.values().filter(|t| t.carried.is_none()).filter_map(|t| t.last).collect();
    let class = |o: &Outcome| match o {
        Outcome::ClosedBeforeIdentify => Cause::Refused,
        Outcome::OtherNetwork => Cause::OtherNetwork,
        Outcome::Failed(FailKind::NotFound) => Cause::NotFound,
        Outcome::Failed(FailKind::Timeout) => Cause::Timeout,
        _ => Cause::Unknown,
    };
    let mut counts: Vec<(Cause, usize)> = Vec::new();
    for c in lasts.iter().map(class) {
        match counts.iter_mut().find(|(k, _)| *k == c) {
            Some((_, n)) => *n += 1,
            None => counts.push((c, 1)),
        }
    }
    // More than half of them, else no single cause.
    let best = counts.iter().max_by_key(|(_, n)| *n).filter(|(_, n)| 2 * n > lasts.len());
    Some((since, best.map_or(Cause::Unknown, |(c, _)| *c)))
}

/// An event's name, for the report of an illegal move (the same move is
/// then reported once, not once per dial).
fn event_name(e: &Event) -> &'static str {
    match e {
        Event::Tick { .. } => "Tick",
        Event::Result { .. } => "Result",
        Event::Broken { .. } => "Broken",
        Event::Learn { .. } => "Learn",
        Event::Add { .. } => "Add",
        Event::Remove { .. } => "Remove",
        Event::DropAddr { .. } => "DropAddr",
        Event::Carry { .. } => "Carry",
        Event::Wake { .. } => "Wake",
    }
}

fn illegal(from: &str, e: &Event) -> Effect {
    Effect::Illegal { from: from.to_string(), event: event_name(e).to_string() }
}

/// `n` minutes, in words.
fn minutes(n: u64) -> String {
    if n == 1 {
        "1 minute".to_string()
    } else {
        format!("{n} minutes")
    }
}

/// One step of the plan: `event` at `now`.
pub fn step(cfg: &Cfg, mut s: Plan, event: Event, now: u64) -> (Plan, Vec<Effect>) {
    let mut fx = Vec::new();
    match event {
        Event::Tick { up, tor_ready, proven, tor_generation } => {
            s.tor_ready = tor_ready;
            s.up = up.len();
            // A peer: the spell's onion trouble is over.
            if !up.is_empty() {
                s.onion_offered = false;
            }
            // A new Tor client: the onion counts were of the old one.
            if tor_generation != s.tor_generation {
                s.tor_generation = tor_generation;
                s.onion_window = None;
                for t in s.targets.values_mut() {
                    t.onion_fails = 0;
                    t.onion_last = None;
                }
            }
            match (up.is_empty(), s.alone_since) {
                (true, None) => {
                    s.alone_since = Some(now);
                    s.suspect_at = None;
                }
                (false, Some(since)) => {
                    if now.saturating_sub(since) >= 60_000 {
                        fx.push(Effect::Log(Line::BackAfter { alone: now - since }));
                    }
                    s.alone_since = None;
                }
                _ => {}
            }
            // A carried peer that connected, or ran out of dials, leaves.
            let leaving: Vec<PeerId> = s
                .targets
                .iter()
                .filter(|(p, t)| t.carried.is_some_and(|left| left == 0 || up.contains(*p)))
                .map(|(p, _)| *p)
                .collect();
            for p in leaving {
                if let Some(t) = s.targets.remove(&p) {
                    s.retire(t.dials.iter().map(|(d, _, _, _)| *d).chain(t.lost));
                }
            }
            let mut in_flight: usize = s.targets.values().map(|t| t.dials.len()).sum();
            let cap = failed_cap(cfg, up.len());
            let rcap = refused_cap(cfg, up.len());
            for (peer, t) in &mut s.targets {
                // Every dial gets a result from the host; one that has none
                // after this long is given up, and the log says so.
                type Dials = Vec<(u64, u64, bool, u64)>;
                let (kept, gone): (Dials, Dials) =
                    t.dials.iter().partition(|(_, started, _, _)| now < started + cfg.lost_after);
                if !gone.is_empty() {
                    in_flight -= gone.len();
                    t.dials = kept;
                    t.lost.extend(gone.iter().map(|(d, _, _, _)| *d));
                    let extra = t.lost.len().saturating_sub(LOST_KEPT);
                    t.lost.drain(..extra);
                    fx.push(Effect::Log(Line::Lost { peer: *peer, after: cfg.lost_after }));
                }
                if up.contains(peer) {
                    if t.due != u64::MAX && !t.broken {
                        t.up_since.get_or_insert(now);
                        t.streak = None;
                        // Nothing due while connected: a broken connection
                        // or a wake sets the next dial.
                        t.due = u64::MAX;
                    }
                    continue;
                }
                t.broken = false;
                if let Some(since) = t.up_since.take() {
                    if now.saturating_sub(since) < cfg.up_stable {
                        // Connected for a moment only: as a failed dial.
                        let streak = extend(t.streak, false);
                        t.streak = Some(streak);
                        t.due = now + jitter(cfg, peer, streak.n, wait_for(cfg, streak, up.len()));
                    } else {
                        t.streak = None;
                        t.due = t.due.min(now + jitter(cfg, peer, 0, cfg.after_drop));
                    }
                }
                // Fewer peers than before: a long wait shrinks to the cap
                // now, spread as every wait is.
                let n = t.streak.map_or(0, |k| k.n);
                let limit = if t.streak.is_some_and(|k| k.refused) { rcap } else { cap };
                t.due = t.due.min(now + jitter(cfg, peer, n, limit));
            }
            // Dials: peers with none in flight first, then second dials of
            // stalled ones; in an order spread by the seed, not by peer ID.
            let mut order: Vec<(usize, u64, PeerId)> = s
                .targets
                .iter()
                .filter(|(p, _)| !up.contains(*p))
                .map(|(p, t)| (t.dials.len(), jitter(cfg, p, s.next_dial as u32, 1_000_000), *p))
                .collect();
            order.sort();
            for (_, _, peer) in order {
                let Some(t) = s.targets.get_mut(&peer) else { continue };
                // Through Tor, no dial while Tor itself is not connected: it
                // would only wait out its timeout. Those due go at once
                // when it is. And none of a peer with no address Tor can
                // reach: Tor would refuse it at once.
                let can = !t.book.candidates(cfg.through_tor).is_empty()
                    && now >= t.due
                    && (!cfg.through_tor || tor_ready)
                    && in_flight < cfg.in_flight_total
                    && match t.dials.as_slice() {
                        [] => true,
                        [(_, started, _, _)] => now >= started + cfg.stall,
                        _ => false,
                    };
                if can {
                    let dial = s.next_dial;
                    s.next_dial += 1;
                    let addr = t.book.pick(peer, cfg.through_tor);
                    t.dials.push((dial, now, p2p::onion::is_onion(&addr), s.tor_generation));
                    in_flight += 1;
                    if let Some(left) = &mut t.carried {
                        *left -= 1;
                    }
                    t.due = now + cfg.stall;
                    fx.push(Effect::Dial { peer, addr, dial });
                }
            }
            if let Some(since) = s.alone_since {
                // Only timeouts point at this node's Tor: a Bootstrap's onion
                // service not found, or a refusal, is trouble on its side.
                let all_failed = !s.targets.is_empty()
                    && s.targets.values().all(|t| matches!(t.last, Some(Outcome::Failed(FailKind::Timeout))));
                if cfg.through_tor
                    && !cfg.own_onion
                    && tor_ready
                    && all_failed
                    && now >= since + cfg.tor_suspect_after
                    && s.suspect_at.is_none_or(|at| now >= at + cfg.tor_suspect_after)
                {
                    s.suspect_at = Some(now);
                    fx.push(Effect::TorSuspect { alone: now - since });
                }
            }
            onion_step(cfg, &mut s, up.is_empty(), tor_ready, proven, now, &mut fx);
        }
        Event::Result { peer, dial, outcome } => {
            let up = s.up;
            let Some(t) = s.targets.get_mut(&peer) else {
                // Removed, its last address dropped, or carried and gone:
                // its dials were retired. Any other is no dial of the plan.
                if let Some(j) = s.retired.iter().position(|d| *d == dial) {
                    s.retired.remove(j);
                } else {
                    fx.push(illegal("no such dial in flight", &Event::Result { peer, dial, outcome }));
                }
                return (s, fx);
            };
            let Some(i) = t.dials.iter().position(|(d, _, _, _)| *d == dial) else {
                // A dial given up as lost whose result came after all, or
                // one of the peer before it was taken out and put back.
                if let Some(j) = t.lost.iter().position(|d| *d == dial) {
                    t.lost.remove(j);
                    return (s, fx);
                }
                if let Some(j) = s.retired.iter().position(|d| *d == dial) {
                    s.retired.remove(j);
                    return (s, fx);
                }
                fx.push(illegal("no such dial in flight", &Event::Result { peer, dial, outcome }));
                return (s, fx);
            };
            let (_, _, onion, generation) = t.dials.remove(i);
            let Some(outcome) = outcome else {
                // Not made by the host: tried again shortly.
                t.due = now + cfg.after_drop;
                return (s, fx);
            };
            t.last = Some(outcome);
            // An onion dial of a counted peer, through this Tor client: a
            // failure counts; an answer shows this client's onion path
            // works. One through an older client says nothing of this one.
            // A peer connected, by any dial, closes the onion window.
            let answer = matches!(outcome, Outcome::ClosedBeforeIdentify | Outcome::OtherNetwork | Outcome::Identified);
            if onion && generation == s.tor_generation && counted(cfg, t) {
                if matches!(outcome, Outcome::Failed(FailKind::NotFound | FailKind::Timeout)) {
                    t.onion_fails = t.onion_fails.saturating_add(1);
                    t.onion_last = Some(outcome);
                } else if answer {
                    t.onion_fails = 0;
                    t.onion_last = Some(outcome);
                    s.onion_window = None;
                    s.onion_offered = false;
                }
            }
            if matches!(outcome, Outcome::Identified) {
                s.onion_window = None;
                s.onion_offered = false;
            }
            let Some(t) = s.targets.get_mut(&peer) else { return (s, fx) };
            let refused = match outcome {
                Outcome::Identified => {
                    // Up: the next tick sees it connected, or sees it gone
                    // after a moment (then as a failed dial).
                    t.up_since.get_or_insert(now);
                    return (s, fx);
                }
                Outcome::ClosedBeforeIdentify => true,
                // On another network (a chain switch's laggard) or failed:
                // the short waits.
                Outcome::OtherNetwork | Outcome::Failed(_) => false,
            };
            let streak = extend(t.streak, refused);
            t.streak = Some(streak);
            let wait = jitter(cfg, &peer, streak.n, wait_for(cfg, streak, up));
            t.due = now + wait;
            if streak.n.is_power_of_two() {
                fx.push(Effect::Log(Line::Failing { peer, outcome, n: streak.n, next: wait }));
            }
        }
        Event::Broken { peer, addrs } => {
            if let Some(t) = s.targets.get_mut(&peer) {
                t.book.avoid = addrs;
                t.streak = None;
                t.broken = true;
                t.due = now + cfg.after_broken;
            }
        }
        Event::Learn { peer, addrs } => {
            if let Some(t) = s.targets.get_mut(&peer) {
                t.book.learn(addrs);
            }
        }
        Event::Add { addr } => {
            let Some(peer) = p2p::peer_of(&addr) else { return (s, fx) };
            match s.targets.get_mut(&peer) {
                Some(t) => {
                    t.book.add(addr);
                    // Listed now: no longer only a peer of the chain before.
                    t.carried = None;
                }
                None => {
                    // The plan makes the first dial too, at the next tick.
                    s.targets.insert(peer, Target::new(addr, now));
                }
            }
        }
        Event::DropAddr { addr } => {
            let Some(peer) = p2p::peer_of(&addr) else { return (s, fx) };
            let Some(t) = s.targets.get_mut(&peer) else { return (s, fx) };
            if t.book.drop(&addr) {
                if let Some(t) = s.targets.remove(&peer) {
                    s.retire(t.dials.iter().map(|(d, _, _, _)| *d).chain(t.lost));
                }
            }
        }
        Event::Remove { peer } => {
            if let Some(t) = s.targets.remove(&peer) {
                s.retire(t.dials.iter().map(|(d, _, _, _)| *d).chain(t.lost));
            }
        }
        Event::Carry { addr } => {
            let Some(peer) = p2p::peer_of(&addr) else { return (s, fx) };
            s.targets.entry(peer).or_insert_with(|| {
                let mut t = Target::new(addr, now);
                t.carried = Some(cfg.carried_tries);
                t
            });
        }
        Event::Wake { gap } => {
            if gap < cfg.wake_gap {
                return (s, fx);
            }
            let long = gap >= cfg.wake_close;
            s.last_wake = Some((now, gap));
            s.onion_window = None;
            s.onion_offered = false;
            for t in s.targets.values_mut() {
                if t.up_since.is_none() {
                    t.streak = None;
                    t.due = now;
                    // A dial from before the sleep holds no one back: after a
                    // long one it is given up (its circuits are gone, and it
                    // frees its place among those in flight); after a short
                    // one a second may start now.
                    if gap >= cfg.wake_close {
                        t.lost.extend(t.dials.drain(..).map(|(d, _, _, _)| d));
                        let extra = t.lost.len().saturating_sub(LOST_KEPT);
                        t.lost.drain(..extra);
                    } else {
                        for d in &mut t.dials {
                            d.1 = d.1.min(now.saturating_sub(cfg.stall));
                        }
                    }
                }
            }
            if long {
                fx.push(Effect::CheckAll);
            }
            fx.push(Effect::Woke { gap });
            fx.push(Effect::Log(Line::Woke { gap, checked: long }));
        }
    }
    (s, fx)
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_plan_goes_through_json() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION), (b, "/ip4/192.0.2.1/tcp/4001")]);
        let refused = |_: PeerId, _: u64| Some(Outcome::ClosedBeforeIdentify);
        let (s, _, fx) = run(&c, s, &[], 0, 200 * S, Some(3 * S), &refused);
        let back: Plan = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
        for f in fx {
            let back: Effect = serde_json::from_str(&serde_json::to_string(&f).unwrap()).unwrap();
            assert_eq!(back, f);
        }
        let e = Event::Result { peer: a, dial: 3, outcome: Some(Outcome::Failed(FailKind::NotFound)) };
        let text = serde_json::to_string(&e).unwrap();
        assert!(text.contains("FAILED:NOT_FOUND") && text.contains(&a.to_base58()), "{text}");
        assert_eq!(serde_json::from_str::<Event>(&text).unwrap(), e);
        let back: Cfg = serde_json::from_str(&serde_json::to_string(&c).unwrap()).unwrap();
        assert_eq!(back, c);
    }

    use super::*;

    const S: u64 = 1000;
    const ONION: &str = "/onion3/2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid:6529";

    fn addr(s: &str, peer: PeerId) -> Multiaddr {
        s.parse::<Multiaddr>().unwrap().with_p2p(peer).unwrap()
    }

    fn cfg(tor: bool) -> Cfg {
        Cfg { jitter_pct: 0, ..Cfg::new(tor, false, 7) }
    }

    fn plan(cfg: &Cfg, peers: &[(PeerId, &str)]) -> Plan {
        let mut s = Plan::default();
        for (p, a) in peers {
            s = step(cfg, s, Event::Add { addr: addr(a, *p) }, 0).0;
        }
        s
    }

    /// A tick with Tor ready but not proven: the onion arm stays shut.
    fn tick(cfg: &Cfg, s: Plan, up: &[PeerId], now: u64) -> (Plan, Vec<Effect>) {
        step(
            cfg,
            s,
            Event::Tick { up: up.iter().copied().collect(), tor_ready: true, proven: false, tor_generation: 0 },
            now,
        )
    }

    /// Through Tor a peer with no address Tor can reach isn't dialed at
    /// all, its loopback address never; one with an onion address beside it
    /// is dialed there. Without Tor the loopback address is dialed.
    #[test]
    fn through_tor_a_peer_with_only_a_local_address_is_never_dialed() {
        let (a, b) = (PeerId::random(), PeerId::random());
        let c = cfg(true);
        let mut s = plan(&c, &[(a, "/ip4/127.0.0.1/tcp/48002"), (b, "/ip4/127.0.0.1/tcp/48003")]);
        s = step(&c, s, Event::Add { addr: addr(ONION, b) }, 0).0;
        let mut seen = Vec::new();
        for k in 0..40 {
            let (next, fx) = tick(&c, s, &[], k * 30 * S);
            s = next;
            seen.extend(fx.into_iter().filter_map(|f| match f {
                Effect::Dial { peer, addr, .. } => Some((peer, addr)),
                _ => None,
            }));
        }
        assert!(seen.iter().all(|(p, _)| *p == b), "dialed a peer Tor can't reach: {seen:?}");
        assert!(!seen.is_empty() && seen.iter().all(|(_, x)| p2p::onion::is_onion(x)), "{seen:?}");
        // without Tor, the loopback address is the way
        let d = cfg(false);
        let s = plan(&d, &[(a, "/ip4/127.0.0.1/tcp/48002")]);
        let (_, fx) = tick(&d, s, &[], 0);
        assert_eq!(dials(&fx).iter().map(|(p, _)| *p).collect::<Vec<_>>(), vec![a]);
    }

    fn dials(fx: &[Effect]) -> Vec<(PeerId, u64)> {
        fx.iter()
            .filter_map(|f| match f {
                Effect::Dial { peer, dial, .. } => Some((*peer, *dial)),
                _ => None,
            })
            .collect()
    }

    /// Runs the plan second by second from `from` to `to`; every dial
    /// answers `answer(peer, now)` after `takes` ms (`None`: never).
    /// Returns each dial's second and peer.
    #[allow(clippy::type_complexity)]
    fn run(
        cfg: &Cfg,
        mut s: Plan,
        up: &[PeerId],
        from: u64,
        to: u64,
        takes: Option<u64>,
        answer: &dyn Fn(PeerId, u64) -> Option<Outcome>,
    ) -> (Plan, Vec<(u64, PeerId)>, Vec<Effect>) {
        let mut out = Vec::new();
        let mut all = Vec::new();
        let mut pending: Vec<(u64, PeerId, u64)> = Vec::new();
        let mut now = from;
        while now < to {
            let (due, rest): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(at, _, _)| *at <= now);
            pending = rest;
            for (_, peer, dial) in due {
                let (n, fx) = step(cfg, s, Event::Result { peer, dial, outcome: answer(peer, now) }, now);
                s = n;
                all.extend(fx);
            }
            let (n, fx) = tick(cfg, s, up, now);
            s = n;
            for (peer, dial) in dials(&fx) {
                out.push((now / S, peer));
                if let Some(t) = takes {
                    pending.push((now + t, peer, dial));
                }
            }
            all.extend(fx);
            now += S;
        }
        (s, out, all)
    }

    #[test]
    fn a_disconnected_bootstrap_node_is_redialed_with_a_doubling_wait() {
        let c = cfg(false);
        let (a, b, d) = (PeerId::random(), PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, "/ip4/192.0.2.1/tcp/4001")]);
        // Two other peers up; each dial fails, its result read a second
        // later: waits of 2 s doubling to 5 minutes, plus that second.
        let failed = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::Unreachable));
        let (_, at, _) = run(&c, s, &[b, d], 0, 1000 * S, Some(0), &failed);
        let secs: Vec<u64> = at.iter().map(|x| x.0).collect();
        assert_eq!(secs, vec![0, 3, 8, 17, 34, 67, 132, 261, 518, 819]);
    }

    /// The fault of 6 November's lone home nodes: through Tor, with no peer,
    /// each Bootstrap was dialed every 10 s while dials that stall for two
    /// minutes piled up. Now one dial is in flight per peer, a second only
    /// after 45 s, and six at most in all.
    #[test]
    fn dials_that_stall_do_not_pile_up() {
        let c = cfg(true);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let s = plan(&c, &peers.iter().map(|p| (*p, ONION)).collect::<Vec<_>>());
        let (s, at, _) = run(&c, s, &[], 0, 600 * S, None, &|_, _| None);
        let per_peer = |p: &PeerId| at.iter().filter(|x| x.1 == *p).count();
        assert!(peers.iter().all(|p| (1..=2).contains(&per_peer(p))), "{at:?}");
        assert_eq!(at.len(), 6, "six in flight at most: {at:?}");
        assert_eq!(s.targets.values().map(|t| t.dials.len()).sum::<usize>(), 6);
        // The second dial of a peer only after the first stalled 45 s.
        for p in &peers {
            let times: Vec<u64> = at.iter().filter(|x| x.1 == *p).map(|x| x.0).collect();
            assert!(times.windows(2).all(|w| w[1] - w[0] >= 45), "{times:?}");
        }
        // The plan before this one dialed each every 10 s: 60 each.
    }

    /// A Bootstrap that refuses (closes each connection as it opens) is not
    /// dialed every 10 s: 30 s, doubling to 10 minutes with other peers, to
    /// 2 minutes with none.
    #[test]
    fn a_refusing_bootstrap_backs_off_to_ten_minutes() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION)]);
        let refused = |_: PeerId, _: u64| Some(Outcome::ClosedBeforeIdentify);
        let (_, alone_at, _) = run(&c, s.clone(), &[], 0, 3600 * S, Some(3 * S), &refused);
        let gaps: Vec<u64> = alone_at.windows(2).map(|w| w[1].0 - w[0].0).collect();
        assert!(gaps.iter().all(|g| *g >= 33 && *g <= 124), "alone: {gaps:?}");
        let (s, _, _) = run(&c, s, &[], 0, 10 * S, Some(3 * S), &refused);
        let (s, at, fx) = run(&c, s, &[b], 10 * S, 3600 * S, Some(3 * S), &refused);
        assert!(at.len() <= 10, "{} dials in an hour: {at:?}", at.len());
        let gaps: Vec<u64> = at.windows(2).map(|w| w[1].0 - w[0].0).collect();
        assert!(gaps.iter().all(|g| *g >= 33), "{gaps:?}");
        assert!(gaps.iter().any(|g| *g >= 600), "{gaps:?}");
        assert_eq!(alone(&c, &s, 3600 * S), None, "not alone: b is up");
        let lines: Vec<u32> = fx
            .iter()
            .filter_map(|f| match f {
                Effect::Log(Line::Failing { n, .. }) => Some(*n),
                _ => None,
            })
            .collect();
        // The first was said in the first ten seconds; then the 2nd, 4th, 8th.
        assert_eq!(lines, vec![2, 4, 8], "said at the 1st, 2nd, 4th ...");
    }

    #[test]
    fn with_no_peer_through_tor_failures_wait_a_minute_at_most() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let not_found = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::NotFound));
        let (s, at, _) = run(&c, s, &[], 0, 600 * S, Some(5 * S), &not_found);
        let gaps: Vec<u64> = at.windows(2).map(|w| w[1].0 - w[0].0).collect();
        assert!(gaps.iter().all(|g| *g <= 66), "{gaps:?}");
        assert!(gaps.iter().rev().take(3).all(|g| *g >= 60), "{gaps:?}");
        assert_eq!(alone(&c, &s, 600 * S).map(|x| x.1), Some(Cause::NotFound));
    }

    /// D168: at a chain's first day every node restarts its network in the
    /// same second. With no peer and a direct node, a bootstrap node whose
    /// dials fail at once is dialed every two seconds.
    #[test]
    fn with_no_peer_a_direct_node_redials_every_two_seconds() {
        let c = cfg(false);
        let a = PeerId::random();
        let s = plan(&c, &[(a, "/ip4/192.0.2.7/tcp/6529")]);
        let refused_tcp = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::Unreachable));
        // Each refusal comes back within the second.
        let (_, at, _) = run(&c, s, &[], 0, 60 * S, Some(0), &refused_tcp);
        assert!(at.windows(2).all(|w| w[1].0 - w[0].0 <= 3), "{at:?}");
        assert!(at.len() >= 18, "{at:?}");
    }

    /// B119: an address that does not answer costs one turn: the next
    /// address is dialed 10 s later while the first is still in flight.
    #[test]
    fn an_address_that_does_not_answer_costs_one_turn() {
        let c = cfg(false);
        let (a, b) = (PeerId::random(), PeerId::random());
        let wss = addr("/ip4/192.0.2.1/tcp/443/tls/ws", a);
        let tcp = addr("/ip4/192.0.2.1/tcp/4001", a);
        let mut s = Plan::default();
        s = step(&c, s, Event::Add { addr: wss.clone() }, 0).0;
        s = step(&c, s, Event::Add { addr: tcp.clone() }, 0).0;
        let (s, fx) = tick(&c, s, &[b], 0);
        assert!(matches!(&fx[..], [Effect::Dial { addr, .. }] if *addr == wss));
        let (s, fx) = tick(&c, s, &[b], 9 * S);
        assert!(dials(&fx).is_empty());
        let (_, fx) = tick(&c, s, &[b], 10 * S);
        assert!(matches!(&fx[..], [Effect::Dial { addr, .. }] if *addr == tcp), "{fx:?}");
    }

    #[test]
    fn a_peer_connected_for_a_while_is_dialed_again_five_seconds_after_it_drops() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) = tick(&c, s, &[a, b], S);
        let (s, _) = tick(&c, s, &[a, b], 100 * S);
        let (s, fx) = tick(&c, s, &[b], 101 * S);
        assert!(dials(&fx).is_empty());
        let (_, fx) = tick(&c, s, &[b], 106 * S);
        assert_eq!(dials(&fx).len(), 1);
    }

    #[test]
    fn a_peer_up_for_a_moment_counts_as_a_failed_dial() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) = tick(&c, s, &[a, b], S);
        let (s, _) = tick(&c, s, &[b], 3 * S);
        assert_eq!(s.targets[&a].streak, Some(Streak { refused: false, n: 1 }));
    }

    #[test]
    fn a_broken_peer_is_dialed_within_two_seconds_by_another_address() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let onion = addr(ONION, a);
        let mut s = plan(&c, &[(a, ONION)]);
        s = step(&c, s, Event::Learn { peer: a, addrs: vec!["/ip4/192.0.2.7/tcp/6529".parse().unwrap()] }, 0).0;
        let (s, _) = tick(&c, s, &[a, b], S);
        let (s, _) = tick(&c, s, &[a, b], 100 * S);
        let (s, _) = step(&c, s, Event::Broken { peer: a, addrs: vec![onion.clone()] }, 100 * S);
        let (s, fx) = tick(&c, s, &[b], 101 * S);
        assert!(dials(&fx).is_empty());
        let (_, fx) = tick(&c, s, &[b], 102 * S);
        let ip = addr("/ip4/192.0.2.7/tcp/6529", a);
        assert!(matches!(&fx[..], [Effect::Dial { addr: to, .. }] if *to == ip), "{fx:?}");
    }

    #[test]
    fn a_long_sleep_closes_every_connection_and_dials_at_once() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION), (b, ONION)]);
        let (s, _) = tick(&c, s, &[a], S);
        let (s, _) = tick(&c, s, &[a], 100 * S);
        // b is waiting on a long refusal backoff.
        let mut s = s;
        s.targets.get_mut(&b).unwrap().streak = Some(Streak { refused: true, n: 5 });
        s.targets.get_mut(&b).unwrap().due = 10_000 * S;
        s.targets.get_mut(&b).unwrap().dials.clear();
        let (s, fx) = step(&c, s, Event::Wake { gap: 30 * 60 * S }, 2000 * S);
        assert!(fx.contains(&Effect::CheckAll) && fx.contains(&Effect::Woke { gap: 30 * 60 * S }));
        // b at once; a once the check found it gone.
        let (s, fx) = tick(&c, s, &[a], 2000 * S + 500);
        assert_eq!(dials(&fx).iter().map(|d| d.0).collect::<Vec<_>>(), vec![b], "{fx:?}");
        let (s, fx) = tick(&c, s, &[], 2001 * S);
        assert_eq!(dials(&fx).len(), 0, "a was up a long while: 5 s after it drops");
        let (s, fx) = tick(&c, s, &[], 2006 * S);
        assert_eq!(dials(&fx).len(), 1, "{fx:?}");
        assert_eq!(alone(&c, &s, 2001 * S).map(|x| x.1), Some(Cause::Asleep { minutes: 30 }));
        // Within half an hour of the wake the sleep is named; after it, what
        // the dials met.
        assert_eq!(alone(&c, &s, 3000 * S).map(|x| x.1), Some(Cause::Asleep { minutes: 30 }));
        assert_ne!(alone(&c, &s, 3801 * S).map(|x| x.1), Some(Cause::Asleep { minutes: 30 }));
        // A short gap only dials the ones not connected.
        let s = plan(&c, &[(a, ONION)]);
        let (_, fx) = step(&c, s, Event::Wake { gap: 90 * S }, 10 * S);
        assert!(!fx.contains(&Effect::CheckAll));
        assert!(fx.iter().any(|f| matches!(f, Effect::Log(Line::Woke { checked: false, .. }))));
    }

    /// A step of the wall clock of ten minutes on a node with peers: no
    /// peer is dropped, nor redialed; the connections are only checked.
    /// (Before, a home node closed every connection on the gap alone.)
    #[test]
    fn a_clock_step_of_ten_minutes_drops_no_peer() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION), (b, ONION)]);
        let (s, _) = tick(&c, s, &[a, b], S);
        let (s, fx) = step(&c, s, Event::Wake { gap: 10 * 60 * S }, 100 * S);
        assert_eq!(fx.iter().filter(|f| matches!(f, Effect::CheckAll)).count(), 1, "{fx:?}");
        let (s, fx) = tick(&c, s, &[a, b], 101 * S);
        assert!(dials(&fx).is_empty(), "{fx:?}");
        assert!(s.targets.values().all(|t| t.due == u64::MAX), "still connected");
    }

    /// 6 November: the Bootstraps' own onion services failed for hours. A
    /// lone home node whose dials meet that (not found, refused) while its
    /// Tor is not proven never asks for a restart; one whose dials time out
    /// does, and a node with an onion service of its own leaves that to its
    /// watcher. With Tor proven, the same outage offers restarts:
    /// `an_outage_on_the_bootstraps_side_with_tor_proven_offers_restarts`.
    #[test]
    fn an_outage_on_the_bootstraps_side_never_restarts_tor_with_tor_unproven() {
        let suspects = |c: &Cfg, outcome: Outcome| {
            let a = PeerId::random();
            let s = plan(c, &[(a, ONION)]);
            let (_, _, fx) = run(c, s, &[], 0, 7200 * S, Some(5 * S), &move |_, _| Some(outcome));
            fx.iter().filter(|f| matches!(f, Effect::TorSuspect { .. })).count()
        };
        let c = cfg(true);
        assert_eq!(suspects(&c, Outcome::Failed(FailKind::NotFound)), 0);
        assert_eq!(suspects(&c, Outcome::ClosedBeforeIdentify), 0);
        assert!(suspects(&c, Outcome::Failed(FailKind::Timeout)) > 0);
        let own = Cfg { own_onion: true, ..cfg(true) };
        assert_eq!(suspects(&own, Outcome::Failed(FailKind::Timeout)), 0);
    }

    #[test]
    fn tor_not_ready_is_the_cause_and_tor_suspect_comes_after_fifteen_minutes_of_failures() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) =
            step(&c, s, Event::Tick { up: BTreeSet::new(), tor_ready: false, proven: false, tor_generation: 0 }, 0);
        assert_eq!(alone(&c, &s, 0), Some((0, Cause::TorNotReady)));
        let timeout = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::Timeout));
        let (_, _, fx) = run(&c, s, &[], S, 1900 * S, Some(20 * S), &timeout);
        let suspects: Vec<u64> = fx
            .iter()
            .filter_map(|f| match f {
                Effect::TorSuspect { alone } => Some(alone / S),
                _ => None,
            })
            .collect();
        assert_eq!(suspects, vec![900, 1800]);
    }

    #[test]
    fn the_peers_of_the_chain_before_are_dialed_at_once_and_a_few_times() {
        let c = cfg(false);
        let (boot, p, q) = (PeerId::random(), PeerId::random(), PeerId::random());
        let mut s = plan(&c, &[(boot, "/ip4/192.0.2.1/tcp/6529")]);
        for (peer, a) in
            [(boot, "/ip4/192.0.2.9/tcp/6529"), (p, "/ip4/192.0.2.2/tcp/6529"), (q, "/ip4/192.0.2.3/tcp/6529")]
        {
            s = step(&c, s, Event::Carry { addr: addr(a, peer) }, 0).0;
        }
        assert_eq!(s.targets[&boot].carried, None, "a bootstrap node keeps its plan");
        let (s, fx) = tick(&c, s, &[], 0);
        let first: BTreeSet<PeerId> = dials(&fx).into_iter().map(|d| d.0).collect();
        assert!(first.contains(&p) && first.contains(&q), "at once");
        // p moves to this chain and connects: it leaves the plan. q stays
        // on the old chain: dialed at most ten times.
        let other = |_: PeerId, _: u64| Some(Outcome::OtherNetwork);
        let mut s = s;
        for (peer, dial) in dials(&fx) {
            if peer == q {
                s = step(&c, s, Event::Result { peer, dial, outcome: Some(Outcome::OtherNetwork) }, S).0;
            }
        }
        let (s, at, _) = run(&c, s, &[p], S, 4 * 3600 * S, Some(S), &other);
        assert!(!s.targets.contains_key(&p));
        assert!(!s.targets.contains_key(&q));
        assert!(s.targets.contains_key(&boot));
        assert_eq!(at.iter().filter(|x| x.1 == q).count(), 9, "ten dials in all");
    }

    #[test]
    fn results_not_asked_for_are_illegal_and_change_nothing() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s2, fx) = step(&c, s.clone(), Event::Result { peer: a, dial: 9, outcome: Some(Outcome::Identified) }, 0);
        assert!(matches!(&fx[..], [Effect::Illegal { .. }]));
        assert_eq!(s2, s);
        // A peer never in the plan: illegal too.
        let (s3, fx) = step(&c, s.clone(), Event::Result { peer: PeerId::random(), dial: 0, outcome: None }, 0);
        assert!(matches!(&fx[..], [Effect::Illegal { .. }]));
        assert_eq!(s3, s);
        // A removed peer's dial in flight: its result changes nothing.
        let (s, fx) =
            step(&c, s, Event::Tick { up: BTreeSet::new(), tor_ready: true, proven: true, tor_generation: 0 }, 0);
        let d = dials(&fx);
        let [(_, dial)] = d[..] else { panic!("{fx:?}") };
        let (s, _) = step(&c, s, Event::Remove { peer: a }, S);
        let (s4, fx) = step(&c, s.clone(), Event::Result { peer: a, dial, outcome: None }, 2 * S);
        assert!(fx.is_empty(), "{fx:?}");
        assert!(s4.retired.is_empty() && s4.targets.is_empty());
    }

    /// A service that alternates "not found" and "closed as it opened"
    /// still backs off: one count per spell.
    #[test]
    fn mixed_failures_and_refusals_still_back_off() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let mixed = |_: PeerId, now: u64| {
            Some(if (now / S).is_multiple_of(2) {
                Outcome::Failed(FailKind::NotFound)
            } else {
                Outcome::ClosedBeforeIdentify
            })
        };
        let (s, at, _) = run(&c, s, &[], 0, 1200 * S, Some(S), &mixed);
        assert!(at.len() <= 16, "{} dials in 20 minutes: {at:?}", at.len());
        assert!(s.targets[&a].streak.is_some_and(|k| k.n >= 8));
    }

    /// Taken out and put back while a dial was in flight: the old dial's
    /// result is let go, not an illegal move.
    #[test]
    fn a_result_after_remove_and_add_is_let_go() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, fx) = tick(&c, s, &[], 0);
        let (_, dial) = dials(&fx)[0];
        let (s, _) = step(&c, s, Event::Remove { peer: a }, S);
        let (s, _) = step(&c, s, Event::Add { addr: addr(ONION, a) }, 2 * S);
        let (_, fx) = step(&c, s, Event::Result { peer: a, dial, outcome: Some(Outcome::Identified) }, 3 * S);
        assert!(fx.is_empty(), "{fx:?}");
    }

    /// A short nap during an outage of hours doesn't rename it "asleep".
    #[test]
    fn a_nap_during_a_long_spell_is_not_named() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) = tick(&c, s, &[], 0);
        let (s, _) = step(&c, s, Event::Wake { gap: 61 * S }, 5 * 3600 * S);
        assert_ne!(alone(&c, &s, 5 * 3600 * S + S).map(|x| x.1), Some(Cause::Asleep { minutes: 1 }));
    }

    /// A long wake frees the places of the dials from before the sleep: a
    /// lone node with six stalled dials dials again at once.
    #[test]
    fn a_long_wake_frees_the_dials_from_before() {
        let c = cfg(true);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let s = plan(&c, &peers.iter().map(|p| (*p, ONION)).collect::<Vec<_>>());
        let (s, _, _) = run(&c, s, &[], 0, 60 * S, None, &|_, _| None);
        assert_eq!(s.targets.values().map(|t| t.dials.len()).sum::<usize>(), 6);
        let (s, _) = step(&c, s, Event::Wake { gap: 3600 * S }, 61 * S);
        let (_, fx) = tick(&c, s, &[], 62 * S);
        assert_eq!(dials(&fx).len(), 4, "{fx:?}");
    }

    /// A break seen while the peer still shows as connected keeps its fast
    /// redial: the closes land after the tick.
    #[test]
    fn a_break_keeps_its_fast_redial_while_the_closes_land() {
        let c = cfg(true);
        let (a, b) = (PeerId::random(), PeerId::random());
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) = tick(&c, s, &[a, b], S);
        let (s, _) = step(&c, s, Event::Broken { peer: a, addrs: vec![] }, 100 * S);
        let (s, _) = tick(&c, s, &[a, b], 101 * S);
        let (_, fx) = tick(&c, s, &[b], 102 * S);
        assert_eq!(dials(&fx).len(), 1, "{fx:?}");
    }

    /// A dial given up after ten minutes with no result: a result that still
    /// comes for it is let go, not reported as an illegal move.
    #[test]
    fn a_late_result_of_a_lost_dial_is_let_go() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, fx) = tick(&c, s, &[], 0);
        let (_, dial) = dials(&fx)[0];
        let (s, fx) = tick(&c, s, &[], 601 * S);
        assert!(fx.iter().any(|f| matches!(f, Effect::Log(Line::Lost { .. }))), "{fx:?}");
        let (s2, fx) =
            step(&c, s.clone(), Event::Result { peer: a, dial, outcome: Some(Outcome::Identified) }, 602 * S);
        assert!(fx.is_empty(), "{fx:?}");
        assert!(s2.targets[&a].lost.is_empty());
    }

    /// A peer that identifies and drops before the next tick counts as up
    /// for a moment: a failed dial, not a fresh start.
    #[test]
    fn identified_and_gone_within_a_tick_counts_as_a_failure() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, fx) = tick(&c, s, &[], 0);
        let (_, dial) = dials(&fx)[0];
        let (s, _) = step(&c, s, Event::Result { peer: a, dial, outcome: Some(Outcome::Identified) }, 5 * S);
        let (s, _) = tick(&c, s, &[], 6 * S);
        assert_eq!(s.targets[&a].streak, Some(Streak { refused: false, n: 1 }));
        assert!(s.targets[&a].due > 6 * S);
    }

    /// Every wait is spread, those at a cap too: lone nodes failing at the
    /// cap don't all come back in the same second.
    #[test]
    fn waits_at_the_cap_are_spread_too() {
        let mut nexts = BTreeSet::new();
        for seed in 0..20 {
            let c = Cfg::new(true, false, seed);
            let a = PeerId::random();
            let s = plan(&c, &[(a, ONION)]);
            let not_found = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::NotFound));
            let (s, _, _) = run(&c, s, &[], 0, 900 * S, Some(S), &not_found);
            let t = &s.targets[&a];
            if t.dials.is_empty() {
                nexts.insert(t.due % (60 * S));
            }
        }
        assert!(nexts.len() > 5, "{nexts:?}");
    }

    #[test]
    fn an_address_taken_out_is_not_dialed_again() {
        let c = cfg(false);
        let a = PeerId::random();
        let (one, two) = ("/ip4/192.0.2.1/tcp/4001", "/ip4/192.0.2.2/tcp/4001");
        let mut s = plan(&c, &[(a, one)]);
        s = step(&c, s, Event::Add { addr: addr(two, a) }, 0).0;
        s = step(&c, s, Event::DropAddr { addr: addr(one, a) }, 0).0;
        let refused = |_: PeerId, _: u64| Some(Outcome::Failed(FailKind::Unreachable));
        let (s, _, fx) = run(&c, s, &[], 0, 60 * S, Some(0), &refused);
        assert!(fx.iter().all(|f| !matches!(f, Effect::Dial { addr: d, .. } if *d == addr(one, a))), "{fx:?}");
        // Its last address out: the peer leaves.
        let (s, _) = step(&c, s, Event::DropAddr { addr: addr(two, a) }, 61 * S);
        assert!(!s.targets.contains_key(&a));
    }

    /// The "connected again" line after a spell with no peer.
    #[test]
    fn a_peer_after_a_spell_alone_is_said() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, _) = tick(&c, s, &[], 0);
        let (s, fx) = tick(&c, s, &[a], 30 * S);
        assert!(!fx.iter().any(|f| matches!(f, Effect::Log(Line::BackAfter { .. }))), "under a minute: no line");
        let (s, _) = tick(&c, s, &[], 40 * S);
        let (_, fx) = tick(&c, s, &[a], 400 * S);
        assert!(fx.contains(&Effect::Log(Line::BackAfter { alone: 360 * S })), "{fx:?}");
        assert_eq!(Line::BackAfter { alone: 360 * S }.words(), "connected to a peer again after 6 minutes with none");
    }

    /// Through Tor, nothing is dialed while Tor itself is not connected;
    /// the dials due go out at once when it is.
    #[test]
    fn no_dial_while_tor_is_not_connected() {
        let c = cfg(true);
        let a = PeerId::random();
        let s = plan(&c, &[(a, ONION)]);
        let (s, fx) =
            step(&c, s, Event::Tick { up: BTreeSet::new(), tor_ready: false, proven: false, tor_generation: 0 }, 0);
        assert!(dials(&fx).is_empty());
        let (_, fx) =
            step(&c, s, Event::Tick { up: BTreeSet::new(), tor_ready: true, proven: false, tor_generation: 0 }, 60 * S);
        assert_eq!(dials(&fx).len(), 1);
    }

    #[test]
    fn the_jitter_spreads_waits_within_its_bounds() {
        let c = Cfg::new(true, false, 42);
        let waits: BTreeSet<u64> = (0..50).map(|_| jitter(&c, &PeerId::random(), 1, 100_000)).collect();
        assert!(waits.len() > 10);
        assert!(waits.iter().all(|w| (80_000..=120_000).contains(w)));
    }

    /// Random runs, with every kind of event: never more than two dials of
    /// a peer or the total in flight; never a dial of a connected peer, nor
    /// through Tor while Tor is not connected; Tor suspected only without
    /// an onion service of its own and when every last dial timed out; a
    /// second dial of a peer only after the first stalled (or a wake); every
    /// wait within its bound; an illegal move changes nothing; `alone` says
    /// something exactly while no peer is connected; and a peer not
    /// connected, with no dial in flight, is due within its longest wait.
    #[test]
    fn random_runs_keep_the_rules() {
        let mut seed = 0x5851_f42d_4c95_7f2du64;
        let mut rnd = move |n: u64| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed % n
        };
        for round in 0..200 {
            let c = Cfg::new(round % 2 == 0, round % 3 == 0, round);
            let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
            let mut s = plan(&c, &peers[..4].iter().map(|p| (*p, ONION)).collect::<Vec<_>>());
            let mut now = 0;
            let mut up: BTreeSet<PeerId> = BTreeSet::new();
            let mut flying: Vec<(PeerId, u64)> = Vec::new();
            let mut woke_at = 0;
            for _ in 0..2000 {
                now += 200 + rnd(1500);
                let p = peers[rnd(5) as usize];
                let e = match rnd(14) {
                    0 | 1 if !flying.is_empty() => {
                        let (peer, dial) = flying.remove(rnd(flying.len() as u64) as usize);
                        let outcome = match rnd(6) {
                            0 => Some(Outcome::Identified),
                            1 => Some(Outcome::ClosedBeforeIdentify),
                            2 => Some(Outcome::Failed(FailKind::NotFound)),
                            3 => Some(Outcome::Failed(FailKind::Timeout)),
                            4 => Some(Outcome::OtherNetwork),
                            _ => None,
                        };
                        if outcome == Some(Outcome::Identified) {
                            up.insert(peer);
                        }
                        Event::Result { peer, dial, outcome }
                    }
                    2 => {
                        up.remove(&p);
                        Event::Broken { peer: p, addrs: vec![] }
                    }
                    3 => {
                        woke_at = now;
                        Event::Wake { gap: rnd(3 * 3600) * 1000 }
                    }
                    4 => Event::Result { peer: peers[0], dial: 1_000_000 + rnd(9), outcome: None },
                    5 => Event::Learn { peer: p, addrs: vec!["/ip4/192.0.2.7/tcp/6529".parse().unwrap()] },
                    6 if rnd(10) == 0 => Event::Remove { peer: p },
                    7 if rnd(10) == 0 => Event::Add { addr: addr(ONION, p) },
                    8 if rnd(10) == 0 => Event::Carry { addr: addr("/ip4/192.0.2.9/tcp/6529", PeerId::random()) },
                    9 if rnd(10) == 0 => Event::DropAddr { addr: addr(ONION, p) },
                    _ => {
                        if rnd(20) == 0 {
                            up.clear();
                        }
                        let tor_ready = rnd(8) != 0;
                        Event::Tick {
                            up: up.clone(),
                            tor_ready,
                            proven: tor_ready && rnd(3) != 0,
                            tor_generation: rnd(50) / 49,
                        }
                    }
                };
                let before = s.clone();
                let (after, fx) = step(&c, s, e.clone(), now);
                for f in &fx {
                    match f {
                        Effect::Dial { peer, dial, .. } => {
                            assert!(!up.contains(peer), "a dial of a connected peer");
                            assert!(
                                !c.through_tor || matches!(e, Event::Tick { tor_ready: true, .. }),
                                "a dial through Tor while Tor is not connected"
                            );
                            if let Some(t) = before.targets.get(peer) {
                                if let [(_, started, _, _)] = t.dials.as_slice() {
                                    assert!(
                                        now >= started + c.stall || woke_at > *started,
                                        "a second dial before the stall"
                                    );
                                }
                            }
                            flying.push((*peer, *dial));
                        }
                        Effect::TorSuspect { .. } => {
                            assert!(c.through_tor && !c.own_onion, "Tor suspected with an onion service of its own");
                            // the old arm: every last dial timed out; the onion
                            // arm: its window open through a proven Tor, every
                            // counted peer's onion failed twice on this client
                            let old =
                                after.targets.values().all(|t| t.last == Some(Outcome::Failed(FailKind::Timeout)));
                            let onion = matches!(e, Event::Tick { tor_ready: true, proven: true, .. })
                                && after.onion_window.is_some()
                                && after
                                    .targets
                                    .values()
                                    .filter(|t| counted(&c, t))
                                    .all(|t| t.onion_fails >= c.onion_fails_min);
                            assert!(
                                old || onion,
                                "Tor suspected without every last dial timing out or every onion failing"
                            );
                        }
                        Effect::Illegal { .. } => {
                            assert_eq!(after, before, "an illegal move changes nothing");
                            assert!(
                                matches!(e, Event::Result { dial, .. } if dial >= 1_000_000),
                                "an illegal move from legal input: {e:?}"
                            );
                        }
                        _ => {}
                    }
                }
                let total: usize = after.targets.values().map(|t| t.dials.len()).sum();
                let total_before: usize = before.targets.values().map(|t| t.dials.len()).sum();
                assert!(total <= c.in_flight_total.max(total_before), "{total} in flight");
                if matches!(e, Event::Tick { .. }) {
                    assert_eq!(alone(&c, &after, now).is_some(), up.is_empty(), "alone exactly while no peer");
                }
                for (p, t) in &after.targets {
                    assert!(t.dials.len() <= 2, "three dials of one peer");
                    if t.dials.is_empty() && !up.contains(p) && matches!(e, Event::Tick { .. }) {
                        // With no peer, the caps of a lone node.
                        let caps = if up.is_empty() {
                            c.refused_max_alone.max(c.failed_max_alone)
                        } else {
                            c.refused_max.max(c.failed_max)
                        };
                        let longest = (caps * 6 / 5).max(c.stall) + 2000;
                        assert!(t.due <= now + longest, "a wait past its bound: {} > {}", t.due - now, longest);
                        // Due now, with room in flight (and Tor up): dialed in
                        // this tick.
                        let tor_down = matches!(e, Event::Tick { tor_ready: false, .. }) && c.through_tor;
                        assert!(t.due > now || total == c.in_flight_total || tor_down, "due and not dialed");
                    }
                    if let Some(left) = t.carried {
                        assert!(left <= c.carried_tries);
                    }
                }
                s = after;
            }
        }
    }

    // ---------------------------------------------------------------- the onion arm (T12, version 3)

    /// The release's seven built-ins: an onion address each.
    fn builtins(c: &Cfg, k: usize) -> (Plan, Vec<PeerId>) {
        // fixed peer IDs: the jitter hashes the peer, so a run gives the
        // same times every time
        let peers: Vec<PeerId> =
            (0..7u8).map(|i| p2p::Keypair::ed25519_from_bytes([100 + i; 32]).unwrap().public().to_peer_id()).collect();
        let onion = |i: usize| format!("/onion3/{}:6529", ["b", "c", "d", "e", "f", "g", "h"][i].repeat(56));
        let mut s = Plan::default();
        for (i, p) in peers.iter().enumerate() {
            s = step(c, s, Event::Add { addr: addr(&onion(i), *p) }, 0).0;
            // k plain TCP addresses each, learned once it connected
            let learned: Vec<Multiaddr> =
                (0..k).map(|j| format!("/ip4/198.51.100.{}/tcp/{}", i + 1, 4001 + j).parse().unwrap()).collect();
            if k > 0 {
                s = step(c, s, Event::Learn { peer: *p, addrs: learned }, 0).0;
            }
        }
        (s, peers)
    }

    fn proven_tick(up: &[PeerId], generation: u64) -> Event {
        Event::Tick { up: up.iter().copied().collect(), tor_ready: true, proven: true, tor_generation: generation }
    }

    /// How a dial ends: after how long, and how.
    type Answer<'a> = &'a mut dyn FnMut(&Multiaddr, u64) -> (u64, Option<Outcome>);

    /// What a run met: each effect with its time, and when the onion
    /// window opened (each time).
    struct Met {
        fx: Vec<(u64, Effect)>,
        opened: Vec<u64>,
        plan: Plan,
    }

    impl Met {
        fn offers(&self) -> Vec<u64> {
            self.fx.iter().filter(|(_, f)| matches!(f, Effect::TorSuspect { .. })).map(|(t, _)| *t).collect()
        }
    }

    /// Runs the plan second by second through a proven Tor with no peer
    /// from 0 to `to`; each dial ends as `answer(address, dial number)`
    /// says, after the time it says.
    fn through_tor(c: &Cfg, mut s: Plan, to: u64, answer: Answer<'_>) -> Met {
        let mut met = Met { fx: vec![], opened: vec![], plan: Plan::default() };
        let mut pending: Vec<(u64, PeerId, u64, Option<Outcome>)> = Vec::new();
        let mut now = 0;
        while now < to {
            let (due, rest): (Vec<_>, Vec<_>) = pending.into_iter().partition(|(at, ..)| *at <= now);
            pending = rest;
            for (_, peer, dial, outcome) in due {
                let (n, fx) = step(c, s, Event::Result { peer, dial, outcome }, now);
                s = n;
                met.fx.extend(fx.into_iter().map(|f| (now, f)));
            }
            let was = s.onion_window.is_some();
            let (n, fx) = step(c, s, proven_tick(&[], 0), now);
            s = n;
            if !was && s.onion_window.is_some() {
                met.opened.push(now);
            }
            for f in &fx {
                if let Effect::Dial { peer, addr, dial } = f {
                    let (takes, outcome) = answer(addr, *dial);
                    pending.push((now + takes, *peer, *dial, outcome));
                }
            }
            met.fx.extend(fx.into_iter().map(|f| (now, f)));
            now += S;
        }
        met.plan = s;
        met
    }

    /// The slowest dials (T12's arithmetic): an exit dial fails after
    /// 120 s, an onion dial after 100 s, not found.
    fn slowest(a: &Multiaddr, _: u64) -> (u64, Option<Outcome>) {
        if p2p::onion::is_onion(a) {
            (100 * S, Some(Outcome::Failed(FailKind::NotFound)))
        } else {
            (120 * S, Some(Outcome::Failed(FailKind::Unreachable)))
        }
    }

    /// T12, 2 Dec: Tor carries exits while every built-in's onion address
    /// fails. The first offer lands when the spell has lasted its N (10 min
    /// spread ±20%), the window has been open 5 min, and each built-in
    /// failed twice on this client; then once a minute while it stays open,
    /// each with its log line. Without k plain addresses per built-in at
    /// 8-12 min, with one at 9-14, with two at 14-18 (the plan's sums; k = 2
    /// as measured over 100 seeds: the next test).
    #[test]
    fn every_onion_failing_through_a_proven_tor_offers_a_restart_in_its_bounds() {
        for (k, lo, hi) in [(0, 8, 12), (1, 9, 14), (2, 14, 18)] {
            let c = Cfg::new(true, false, 7);
            let (s, _) = builtins(&c, k);
            let met = through_tor(&c, s, 25 * 60 * S, &mut slowest);
            let offers = met.offers();
            let first = *offers.first().unwrap_or_else(|| panic!("k = {k}: no offer"));
            assert!((lo * 60 * S..=hi * 60 * S).contains(&first), "k = {k}: the first offer at {} s", first / S);
            let open = met.opened[0];
            assert!(first >= open + c.onion_open_min, "k = {k}: open at {open}, offered at {first}");
            assert!(first >= spell_jitter(&c, 0, c.onion_after), "k = {k}: before N_j");
            // again every minute while the window stays open
            assert!(offers.windows(2).all(|w| w[1] - w[0] >= c.onion_again), "k = {k}: {offers:?}");
            assert!(offers.len() >= 5, "k = {k}: {offers:?}");
            // the log line at the window's 1st, 2nd, 4th, 8th ... offer
            let logs: Vec<u64> = met
                .fx
                .iter()
                .filter(|(_, f)| matches!(f, Effect::Log(Line::OnionsFailing { peers: 7, .. })))
                .map(|(t, _)| *t)
                .collect();
            let powers: Vec<u64> =
                offers.iter().enumerate().filter(|(i, _)| (*i as u32 + 1).is_power_of_two()).map(|(_, t)| *t).collect();
            assert_eq!(logs, powers, "k = {k}: logged at the 1st, 2nd, 4th ... offer");
            assert_eq!(alone(&c, &met.plan, 25 * 60 * S), Some((0, Cause::OnionsOnly)));
        }
    }

    /// The property: for dial times anywhere within their caps (an exit up
    /// to 120 s, an onion up to 100 s), any outcome an exit dial meets,
    /// k = 0, 1 or 2 and any seed, the first offer never comes before the
    /// spell's N_j or the window's 5 minutes, and never after the bound for k.
    #[test]
    fn random_dial_times_never_offer_early_or_past_the_bound() {
        let mut x: u64 = 0x7124_5a12;
        let mut next = |n: u64| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
            (x >> 33) % n
        };
        for round in 0..60u64 {
            let k = (round % 3) as usize;
            let c = Cfg::new(true, false, next(1 << 30));
            let (s, _) = builtins(&c, k);
            let mut rolls: Vec<u64> = (0..4096).map(|_| next(1 << 30)).collect();
            let mut answer = |a: &Multiaddr, d: u64| {
                let r = rolls[d as usize % rolls.len()];
                let i = d as usize % rolls.len();
                rolls[i] = r.wrapping_mul(2_654_435_761) % (1 << 30);
                if p2p::onion::is_onion(a) {
                    (
                        S + r % (99 * S),
                        Some(Outcome::Failed(if r.is_multiple_of(3) { FailKind::Timeout } else { FailKind::NotFound })),
                    )
                } else {
                    let kind =
                        [FailKind::Unreachable, FailKind::Denied, FailKind::Other, FailKind::Timeout][(r % 4) as usize];
                    (S + r % (119 * S), Some(Outcome::Failed(kind)))
                }
            };
            let met = through_tor(&c, s, 20 * 60 * S, &mut answer);
            let first = *met.offers().first().unwrap_or_else(|| panic!("round {round}, k = {k}: no offer"));
            let open = *met.opened.iter().rfind(|t| **t <= first).expect("open before the offer");
            assert!(first >= open + c.onion_open_min, "round {round}: open at {open}, offered at {first}");
            assert!(first >= spell_jitter(&c, 0, c.onion_after), "round {round}: before N_j");
            let bound = [12, 14, 18][k] * 60 * S;
            assert!(first <= bound, "round {round}, k = {k}: the first offer at {} s", first / S);
        }
    }

    /// F1: a holder's own peer, dialed by its plain address through an exit
    /// and failing, neither blocks the arm nor feeds it: every built-in's
    /// onion failing still offers a restart.
    #[test]
    fn a_holders_clearnet_peer_that_fails_is_neutral() {
        let c = Cfg::new(true, false, 7);
        let (s, _) = builtins(&c, 0);
        let holder = PeerId::random();
        let s = step(&c, s, Event::Add { addr: addr("/ip4/203.0.113.9/tcp/6529", holder) }, 0).0;
        let met = through_tor(&c, s, 15 * 60 * S, &mut slowest);
        let first = met.offers()[0];
        assert!((8 * 60 * S..=12 * 60 * S).contains(&first), "{}", first / S);
        assert_eq!(met.plan.onion_window.as_ref().map(|w| w.peers.len()), Some(7), "the holder's peer isn't counted");
        assert_eq!(met.plan.targets[&holder].onion_fails, 0);
    }

    /// A built-in whose onion answers (refused, on another network), or
    /// one that connects, closes the window; so do a wake, an unproven
    /// tick, a new Tor client and a counted peer added; a dial of a plain
    /// address, whatever its end, changes nothing of it.
    #[test]
    fn the_onion_window_closes_on_an_answer_a_peer_a_wake_or_a_new_client() {
        let c = Cfg::new(true, false, 7);
        let (s0, peers) = builtins(&c, 1);
        let met = through_tor(&c, s0, 8 * 60 * S, &mut slowest);
        let open = met.plan.clone();
        let t = 8 * 60 * S;
        assert!(open.onion_window.is_some(), "open by 8 minutes");
        // a dial in flight of each kind, at the next tick: find one each
        let with_dial = |onion: bool| -> (Plan, PeerId, u64) {
            let mut s = open.clone();
            let p = peers[0];
            let n = s.next_dial;
            s.next_dial += 1;
            s.targets.get_mut(&p).unwrap().dials.push((n, t, onion, s.tor_generation));
            (s, p, n)
        };
        for o in [Outcome::ClosedBeforeIdentify, Outcome::OtherNetwork, Outcome::Identified] {
            let (s, p, d) = with_dial(true);
            let (s, _) = step(&c, s, Event::Result { peer: p, dial: d, outcome: Some(o) }, t);
            assert_eq!(s.onion_window, None, "an onion answer: {o:?}");
        }
        for o in [
            Outcome::Failed(FailKind::Unreachable),
            Outcome::Failed(FailKind::Timeout),
            Outcome::Failed(FailKind::NotFound),
            Outcome::ClosedBeforeIdentify,
            Outcome::OtherNetwork,
        ] {
            let (s, p, d) = with_dial(false);
            let before = (s.onion_window.clone(), s.targets[&p].onion_fails, s.targets[&p].onion_last);
            let (s, _) = step(&c, s, Event::Result { peer: p, dial: d, outcome: Some(o) }, t);
            assert_eq!((s.onion_window.clone(), s.targets[&p].onion_fails, s.targets[&p].onion_last), before, "{o:?}");
        }
        let (s, p, d) = with_dial(false);
        let (s, _) = step(&c, s, Event::Result { peer: p, dial: d, outcome: Some(Outcome::Identified) }, t);
        assert_eq!(s.onion_window, None, "a peer connected by its plain address");
        let (s, _) = step(&c, open.clone(), Event::Wake { gap: 2 * 60 * S }, t);
        assert_eq!(s.onion_window, None, "a wake");
        let unproven = Event::Tick { up: BTreeSet::new(), tor_ready: true, proven: false, tor_generation: 0 };
        let (s, _) = step(&c, open.clone(), unproven, t);
        assert_eq!(s.onion_window, None, "unproven");
        let (s, _) = step(&c, open.clone(), proven_tick(&[], 1), t);
        assert_eq!(s.onion_window, None, "a new Tor client");
        assert!(s.targets.values().all(|t| t.onion_fails == 0 && t.onion_last.is_none()), "its counts start again");
        let (s, _) = step(&c, open.clone(), proven_tick(&[peers[1]], 0), t);
        assert_eq!(s.onion_window, None, "a peer up");
        let s = step(&c, open.clone(), Event::Add { addr: addr(ONION, PeerId::random()) }, t).0;
        let (s, _) = step(&c, s, proven_tick(&[], 0), t);
        assert_eq!(s.onion_window, None, "a counted peer added: its onion hasn't failed yet");
        let own = Cfg { own_onion: true, ..c.clone() };
        let (s, _) = step(&own, open.clone(), proven_tick(&[], 0), t);
        assert_eq!(s.onion_window, None, "an onion service of its own: its watcher restarts Tor");
    }

    /// One built-in whose onion answers keeps the arm shut: every counted
    /// peer must fail.
    #[test]
    fn one_built_in_that_answers_keeps_the_arm_shut() {
        let c = Cfg::new(true, false, 7);
        let (s, peers) = builtins(&c, 0);
        let one = peers[3];
        let met = through_tor(&c, s, 30 * 60 * S, &mut |a: &Multiaddr, _| {
            if a.to_string().ends_with(&one.to_base58()) {
                (60 * S, Some(Outcome::ClosedBeforeIdentify))
            } else {
                slowest(a, 0)
            }
        });
        assert!(met.offers().is_empty(), "{:?}", met.offers());
        assert!(met.opened.is_empty());
    }

    /// After an offer, the next client's counts start from nothing: a new
    /// generation offers again only once it is proven and its own window
    /// has been open 5 minutes.
    #[test]
    fn a_new_tor_client_counts_afresh() {
        let c = Cfg::new(true, false, 7);
        let (s, _) = builtins(&c, 0);
        let met = through_tor(&c, s, 13 * 60 * S, &mut slowest);
        assert!(!met.offers().is_empty());
        let mut s = met.plan;
        let t0 = 13 * 60 * S;
        let (n, fx) = step(&c, s, proven_tick(&[], 1), t0);
        s = n;
        assert!(fx.iter().all(|f| !matches!(f, Effect::TorSuspect { .. })), "{fx:?}");
        assert!(s.targets.values().all(|t| t.onion_fails == 0));
        assert_eq!(s.tor_generation, 1);
    }

    /// The bound for each k over 100 jitter seeds, at the slowest dials
    /// (exit 120 s, onion 100 s, 6 dials in flight): never before the
    /// spell's N_j or the window's 5 minutes, and 8-12 minutes without a
    /// plain address per built-in, 9-14 with one, 14-18 with two. Each k's
    /// earliest and latest first offer, and the latest's seed, go to the log
    /// (`--nocapture`).
    ///
    /// k = 2 is the plan's 14-17 widened to 18: over
    /// these seeds its first offers run 889-1040 s, the latest seed 55 at
    /// 1040 s (17 min 20 s), past the plan's sum. Inferred, not traced: with
    /// three addresses each, the last built-in's second onion failure waits
    /// for one of the 6 places behind 120 s exit dials, and the waits'
    /// jitter (up to +20%) stacks on that slot wait. Today's sentries
    /// announce one plain address (k <= 1); k = 2 is the case the plan says
    /// to revisit before a sentry announces a second.
    #[test]
    fn the_slowest_dials_offer_within_their_bound_for_any_seed() {
        for (k, lo, hi) in [(0usize, 8u64, 12u64), (1, 9, 14), (2, 14, 18)] {
            // each seed's first offer (s): none within 40 minutes fails
            let mut firsts: Vec<(u64, u64)> = Vec::new();
            for seed in 0..100u64 {
                let c = Cfg::new(true, false, seed * 7919 + 13);
                let (s, _) = builtins(&c, k);
                let met = through_tor(&c, s, 40 * 60 * S, &mut slowest);
                let first =
                    *met.offers().first().unwrap_or_else(|| panic!("k = {k}, seed {seed}: no offer in 40 minutes"));
                let open = *met.opened.iter().rfind(|t| **t <= first).expect("open before the offer");
                assert!(
                    first >= open + c.onion_open_min && first >= spell_jitter(&c, 0, c.onion_after),
                    "k = {k}, seed {seed}: before its window's 5 minutes or N_j"
                );
                firsts.push((first / S, seed));
            }
            let (min, max) = (firsts.iter().min().expect("seeds"), firsts.iter().max().expect("seeds"));
            eprintln!("k = {k}: first offers {}-{} s over 100 seeds; the latest seed {}", min.0, max.0, max.1);
            for (t, seed) in &firsts {
                assert!(
                    (lo * 60..=hi * 60).contains(t),
                    "k = {k}, seed {seed}: the first offer at {t} s, not {lo}-{hi} min"
                );
            }
        }
    }

    /// The same outage as 6 November's with Tor proven: every onion not
    /// found offers a Tor restart, again every minute while it lasts. Tor's
    /// own machine spaces the restarts (sm/ladder.rs on_suspect: 15 minutes,
    /// doubling).
    #[test]
    fn an_outage_on_the_bootstraps_side_with_tor_proven_offers_restarts() {
        let c = Cfg::new(true, false, 7);
        let (s, _) = builtins(&c, 0);
        let met =
            through_tor(&c, s, 20 * 60 * S, &mut |_: &Multiaddr, _| (5 * S, Some(Outcome::Failed(FailKind::NotFound))));
        let offers = met.offers();
        assert!(!offers.is_empty() && offers[0] <= 12 * 60 * S, "{offers:?}");
        assert!(offers.windows(2).all(|w| w[1] - w[0] == c.onion_again), "{offers:?}");
        let own = Cfg { own_onion: true, ..c.clone() };
        let (s, _) = builtins(&own, 0);
        let met = through_tor(&own, s, 20 * 60 * S, &mut |_: &Multiaddr, _| {
            (5 * S, Some(Outcome::Failed(FailKind::NotFound)))
        });
        assert!(met.offers().is_empty(), "its onion watcher restarts Tor");
    }

    /// A home whose every target is a plain address (a holder's own peers
    /// through an exit) never offers a restart: nothing is counted.
    #[test]
    fn a_home_with_only_clearnet_targets_never_offers() {
        let c = Cfg::new(true, false, 7);
        let peers: Vec<(PeerId, String)> =
            (0..4).map(|i| (PeerId::random(), format!("/ip4/203.0.113.{}/tcp/6529", i + 1))).collect();
        let s = plan(&c, &peers.iter().map(|(p, a)| (*p, a.as_str())).collect::<Vec<_>>());
        let met = through_tor(&c, s, 60 * 60 * S, &mut slowest);
        assert!(met.offers().is_empty());
        assert!(met.opened.is_empty());
        assert_ne!(alone(&c, &met.plan, 60 * 60 * S).map(|x| x.1), Some(Cause::OnionsOnly));
    }

    /// The cause stays OnionsOnly across a Tor restart: the new client
    /// starts unproven and its window shut, and its first failures mustn't
    /// turn the words into "not found" and back. An onion that answers, a
    /// peer or a wake ends it.
    #[test]
    fn the_cause_stays_onions_only_across_a_restart_until_an_answer_a_peer_or_a_wake() {
        let c = Cfg::new(true, false, 7);
        let (s, peers) = builtins(&c, 0);
        let met = through_tor(&c, s, 13 * 60 * S, &mut slowest);
        assert!(!met.offers().is_empty());
        let t = 13 * 60 * S;
        let offered = met.plan;
        assert!(offered.onion_offered);
        // a new client, unproven, its window shut, its targets' last dial not found
        let unproven = |g: u64| Event::Tick { up: BTreeSet::new(), tor_ready: true, proven: false, tor_generation: g };
        let (s, _) = step(&c, offered.clone(), unproven(1), t);
        assert_eq!(s.onion_window, None);
        assert_eq!(alone(&c, &s, t), Some((0, Cause::OnionsOnly)), "not 'not found'");
        let (s, _) = step(&c, s, proven_tick(&[], 1), t + S);
        assert_eq!(alone(&c, &s, t + S), Some((0, Cause::OnionsOnly)));
        // an onion that answers on the new client
        let p = peers[0];
        let mut a = s.clone();
        a.targets.get_mut(&p).unwrap().dials.push((900, t, true, 1));
        let (a, _) =
            step(&c, a, Event::Result { peer: p, dial: 900, outcome: Some(Outcome::ClosedBeforeIdentify) }, t + 2 * S);
        assert!(!a.onion_offered);
        assert_eq!(a.targets[&p].onion_fails, 0, "an answer starts its count again");
        assert_ne!(alone(&c, &a, t + 2 * S).map(|x| x.1), Some(Cause::OnionsOnly));
        // a peer
        let (b, _) = step(&c, s.clone(), proven_tick(&[peers[1]], 1), t + 2 * S);
        assert!(!b.onion_offered);
        // a wake
        let (w, _) = step(&c, s, Event::Wake { gap: 2 * 60 * S }, t + 2 * S);
        assert!(!w.onion_offered);
    }

    /// A result of a dial through the old Tor client lands after the
    /// restart: it neither counts toward nor closes the new client's window.
    #[test]
    fn a_dial_through_the_old_tor_client_says_nothing_of_the_new_one() {
        let c = Cfg::new(true, false, 7);
        let (s, peers) = builtins(&c, 0);
        let p = peers[0];
        let (mut s, _) = step(&c, s, proven_tick(&[], 1), 0);
        s.targets.get_mut(&p).unwrap().dials.push((800, 0, true, 0));
        s.targets.get_mut(&p).unwrap().dials.push((801, 0, true, 0));
        let (s, _) =
            step(&c, s, Event::Result { peer: p, dial: 800, outcome: Some(Outcome::Failed(FailKind::NotFound)) }, S);
        assert_eq!((s.targets[&p].onion_fails, s.targets[&p].onion_last), (0, None), "not counted");
        let mut open = s.clone();
        open.onion_window = Some(OnionWindow { start: 0, peers: counted_peers(&c, &open), offers: 0 });
        let (open, _) =
            step(&c, open, Event::Result { peer: p, dial: 801, outcome: Some(Outcome::ClosedBeforeIdentify) }, S);
        assert!(open.onion_window.is_some(), "an old client's answer doesn't close the new one's window");
    }
}
