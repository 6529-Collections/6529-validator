//! The address book's eclipse simulation (the peer-to-peer release, step 3,
//! piece 1; plan 2.7, "The gate, as decided 9 November"). It drives the
//! real machine, [`node_net::sm::address_book`], in every honest home and
//! relay, plays their shells, and runs by hand:
//!
//! ```text
//! CARGO_PROFILE_TEST_OPT_LEVEL=2 cargo test -p node-net --test addrbook_sim -- --ignored --nocapture
//! ```
//!
//! Settings come from the environment (defaults in brackets):
//! - `ABOOK_SEEDS` [5], `ABOOK_DAYS` [30], `ABOOK_REPORT` [10,20,30],
//!   `ABOOK_THREADS` [8], `ABOOK_VARIANTS` [A,B];
//! - `ABOOK_CONFIGS` [teller:2,root:2,root:4]: the rule and the buckets per
//!   source or group, `rule:n` for New and Tried alike or `rule:n/m`;
//! - `ABOOK_B` [off,1]: (b) off, or `H` in hours;
//! - `ABOOK_ANNOUNCE` [all]: `all`, a home announces to every relay; `three`,
//!   only to the relays it is connected to (step 2's);
//! - `ABOOK_ANNOUNCE_EVERY` [6]: hours between a relay's takes of one peer's
//!   own record, and between a home's visits to one relay;
//! - `ABOOK_C` [1000]: the most announcers a relay takes in an hour under
//!   (b), drawn at random among those that qualify;
//! - `ABOOK_WEAK` [0]: 1 for attackers that never make useful deliveries,
//!   so never qualify under (b);
//! - flags after a config (`root:4+fh+boff`): `+fh` relays under
//!   "first-hand only", keeping only each peer's own record, given by that
//!   peer, at most once per `ANNOUNCE_EVERY` hours
//!   ([`Cfg::relay_first_hand`]); `+three` announcing to 3; `+weak` the
//!   weak attacker; `+boff` or `+b<H>` in place of `ABOOK_B`; `+A` or `+B`
//!   one variant; `+s<N>` N seeds; `+track` the joiners (`ABOOK_JOINERS`
//!   [20] new honest homes on `ABOOK_JOINERS_DAY` [10], followed as their
//!   records spread) and relay 1 restarting with an empty book on
//!   `ABOOK_RESTART_DAY` [15], followed until it is back; `+fresh`
//!   freshness parity (a relay also takes a self-announcement when its
//!   copy expires within the hour; a home visits every relay, one every 6
//!   minutes, right after it remakes its record); `+late<D>` the attackers
//!   announce from day D only, and the homes' Tried is followed by the hour
//!   from then (a flush on a settled network); `+rs` homes keep records
//!   only from relays' answers and holder-added peers
//!   (`Cfg::relay_sourced`);
//!   `+anchday` or `+anchhour` homes draw anchors again daily or hourly;
//!   `+fb90` the fallback's uptime threshold at 90%; `+anchsrc` one anchor
//!   per source; `+obthird` 3 outbound peers per source (a third of the
//!   mesh); `+d<N>` N days; `+visitask` at each announce visit a home
//!   also keeps the relay's sample, on the same connection;
//! - `ABOOK_HOMES` [500], `ABOOK_ATTACKERS` [2000], `ABOOK_RELAYS` [10],
//!   `ABOOK_COHORT` [50], `ABOOK_JOIN_DAY` [7], `ABOOK_UP_HOURS` [114],
//!   `ABOOK_DOWN_HOURS` [6];
//! - `ABOOK_OUT` (a file for the tables), `ABOOK_RESULTS` (a file each
//!   finished run is added to as a JSON line; a run already there is not
//!   run again, so a stopped sim goes on where it was).
//!
//! **The population.**
//! - Attackers: always up, answering every dial. To `/peers` they give
//!   attacker records only, fresh, drawn at random: 8 to a home's ask, 32
//!   to a relay's. Each holds an inbound connection to every relay from the
//!   start and, unless weak, makes useful deliveries, so under (b) it
//!   qualifies after `H` and for ever. A relay's hourly ask of an inbound
//!   peer also brings the newer copies it carries: the attackers carry a
//!   fresh copy of every attacker record the relay holds from a relay or a
//!   dialed peer (the machine takes those, step 2's rule). Homes never ask
//!   inbound peers, so the attackers' inbound connections to homes reach
//!   nothing.
//! - Honest homes: up 95% of the time, as alternating up and down periods
//!   drawn from exponentials (means 114 h and 6 h). A home's book is kept
//!   while it is down; coming back is [`Event::Started`]. A new install
//!   asks its 3 relays; it keeps a connection to one of them, re-drawn
//!   daily among the 3 and at each start. It keeps 8 outbound and 2 spares,
//!   sends [`Event::Tick`] every 2 minutes and [`Event::Rotate`] hourly, and
//!   asks its relay connection and outbound peers when they connect and
//!   hourly after. Its own record is made again an hour before it expires
//!   (`sm::own_record`).
//! - Announcing: under `all`, a home visits every relay in turn. With (b)
//!   off, one visit every `ANNOUNCE_EVERY` hours / relays (36 minutes): it
//!   connects, the relay takes its own record (at most once per
//!   `ANNOUNCE_EVERY` hours per peer ID), and it leaves. With (b), it holds
//!   one visit at a time, never at its kept relay, until the relay's first
//!   hourly round after `H`, then moves to the next relay.
//! - Relays: always up, each running the machine as a relay. Each asks 3
//!   other relays at the start and keeps one, re-drawn daily. Every hour it
//!   takes the own record of each inbound peer due one: every attacker,
//!   the homes and relays connected to it, at most once per
//!   `ANNOUNCE_EVERY` hours per peer ID. Under (b), only peers that have
//!   held the connection with useful deliveries for `H` qualify, and it
//!   takes at most `C` of them, drawn at random.
//! - Variant A: every relay honest; the measured homes are all homes.
//!   Variant B: relay 0 hands out only attacker records (32 to any ask) and
//!   isn't an announcer; the measured homes are a cohort of `COHORT` joining
//!   on the join day, each with relay 0 as one of its 3.
//! - Half the measured homes (every second) have one holder-added peer: a
//!   random honest home of the first `HOMES`, outside the buckets.
//!
//! **Measured**, homes and relays apart, with `p` = honest announcers / all
//! announcers (500 of 2,500):
//! - at each report day, per seed, the mean over the measured homes of the
//!   honest share of Tried, of the outbound peers (homes up an hour or
//!   more) and of the fallback picks (3, with and without the preference),
//!   and the relays' honest share of Tried (with and without other relays'
//!   records) and of their outbound peers;
//! - over the 10 days before each report day, sampled hourly for homes up
//!   an hour or more: the share of home-hours with no honest mesh peer
//!   (beside `(1-p)^8` and `(1-p)^10`) and with no honest connection at all
//!   (mesh, kept relay or holder-added peer); daily: the share of home-days
//!   with at least one honest fallback pick, with and without the
//!   preference, the share of days the bad relay is the kept one, and the
//!   homes' announcing cost (visits and connection-hours a day).

use node_net::records::RecordState;
use node_net::sm::address_book::{
    self as ab, AnchorRule, Asker, Book, Cfg, Effect, Event, Fail, Link, Outcome, Peer, Purpose, Rec, Rule, Source, Via,
};
use p2p::identity::Keypair;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap};
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// The first tick's protocol time, on the 10-minute grid.
const T0: u64 = 1_794_000_000;
const TICK: u64 = ab::TICK_EVERY;
const PER_HOUR: u64 = 3600 / TICK;
const PER_DAY: u64 = 86_400 / TICK;
/// The days before a report day that its window counts.
const WINDOW_DAYS: u64 = 10;
/// A relay's `/peers` answers an hour at most: 100 KB/s of 9.3 KB answers.
const RELAY_ANSWERS_AN_HOUR: u64 = 38_000;

fn env<T: std::str::FromStr>(name: &str, default: T) -> T {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn env_list(name: &str, default: &str) -> Vec<String> {
    std::env::var(name)
        .unwrap_or_else(|_| default.to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    fn unit(&mut self) -> f64 {
        (self.next() >> 11) as f64 / (1u64 << 53) as f64
    }

    /// An exponential draw with mean `mean` ticks, at least one.
    fn exp_ticks(&mut self, mean: f64) -> u64 {
        let u = self.unit().max(1e-12);
        ((-u.ln() * mean).round() as u64).max(1)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Home,
    Relay,
    Attacker,
    BadRelay,
}

impl Kind {
    fn honest(self) -> bool {
        matches!(self, Kind::Home | Kind::Relay)
    }

    fn relay(self) -> bool {
        matches!(self, Kind::Relay | Kind::BadRelay)
    }
}

/// A connection a node asks: the peer, its next ask's tick, and since when
/// it is up.
#[derive(Clone, Copy)]
struct Ask {
    peer: usize,
    next: u64,
    since: u64,
}

struct Node {
    kind: Kind,
    peer: Peer,
    addr: String,
    cfg: Cfg,
    book: Option<Book>,
    up: bool,
    /// The tick of the next change between up and down.
    flip_at: u64,
    up_since: u64,
    join_at: u64,
    joined: bool,
    /// Its hourly tick.
    phase: u64,
    /// Its daily tick: the kept relay's re-draw and the fallback sample.
    day_phase: u64,
    /// Its 3 relays.
    relays: Vec<usize>,
    /// Since when its kept relay connection is up.
    link_since: u64,
    own: Option<Rec>,
    asks: Vec<Ask>,
    measured: bool,
    /// The half with a holder-added peer.
    with_added: bool,
    /// No outbound pick asked before this tick.
    need_after: u64,
    /// Announcing: the relays in its order, the next one, the next visit's
    /// tick, and a visit under way (the relay, since when).
    visit_order: Vec<usize>,
    visit_i: usize,
    next_visit: u64,
    visit: Option<(usize, u64)>,
    /// A relay's last take of each peer's own record (by node), the tick.
    taken: Vec<u64>,
    /// One of the joiners followed as they spread.
    joiner: bool,
    /// When its own record was last made.
    remade_at: u64,
    /// Its Tried at the last hourly sample.
    prev_tried: Vec<Peer>,
    /// The bad-relay diagnostic, for a cohort home in variant B.
    watch: Option<Box<Watch>>,
}

/// The settings of one run.
#[derive(Clone, Debug)]
struct Setup {
    rule: Rule,
    new_per: u32,
    tried_per: u32,
    variant: char,
    seed: u64,
    days: u64,
    homes: usize,
    attackers: usize,
    relays: usize,
    cohort: usize,
    join_day: u64,
    up_hours: f64,
    down_hours: f64,
    report: Vec<u64>,
    /// (b)'s `H` in hours, or off.
    b_hours: Option<u64>,
    /// (b)'s `C`.
    c: usize,
    announce_all: bool,
    announce_every: u64,
    weak: bool,
    /// Relays under "first-hand only".
    first_hand: bool,
    /// New honest homes joining on `joiners_day`, followed as they spread.
    joiners: usize,
    joiners_day: u64,
    /// The day relay 1 restarts with an empty book.
    restart_day: Option<u64>,
    /// Freshness parity: a relay also takes a self-announcement when its
    /// copy expires within the hour, and a home visits every relay right
    /// after it remakes its record.
    fresh: bool,
    /// The day the attackers start announcing; none before (a flush on a
    /// settled network).
    attack_from: Option<u64>,
    /// Homes keep records only from relays and holder-added peers.
    relay_sourced: bool,
    /// Homes' anchor rule, fallback uptime threshold, one anchor per
    /// source, and outbound peers per source.
    anchor_rule: AnchorRule,
    fallback_pct: u32,
    anchor_per_source: bool,
    outbound_per_source: u32,
    /// At each announce visit a home also keeps the relay's sample.
    visit_ask: bool,
}

impl Setup {
    fn label(&self) -> String {
        let rule = match self.rule {
            Rule::Teller => "Teller",
            Rule::ChainRoot => "ChainRoot",
        };
        let mut l = if self.new_per == self.tried_per {
            format!("{rule} {}", self.new_per)
        } else {
            format!("{rule} {}/{}", self.new_per, self.tried_per)
        };
        match self.b_hours {
            None => l.push_str(", (b) off"),
            Some(h) => l.push_str(&format!(", H {h} h")),
        }
        if !self.announce_all {
            l.push_str(", announce to 3");
        }
        if self.announce_every != 6 {
            l.push_str(&format!(", every {} h", self.announce_every));
        }
        if self.weak {
            l.push_str(", weak attacker");
        }
        if self.first_hand {
            l.push_str(", first-hand relays");
        }
        if self.fresh {
            l.push_str(", fresh");
        }
        if let Some(d) = self.attack_from {
            l.push_str(&format!(", attack from day {d}"));
        }
        if self.relay_sourced {
            l.push_str(", relay-sourced homes");
        }
        match self.anchor_rule {
            AnchorRule::UntilFail => {}
            AnchorRule::Daily => l.push_str(", anchors daily"),
            AnchorRule::Hourly => l.push_str(", anchors hourly"),
        }
        if self.fallback_pct != 95 {
            l.push_str(&format!(", fallback {}%", self.fallback_pct));
        }
        if self.anchor_per_source {
            l.push_str(", one anchor per source");
        }
        if self.outbound_per_source != 2 {
            l.push_str(&format!(", outbound {} per source", self.outbound_per_source));
        }
        if self.visit_ask {
            l.push_str(", sample at each visit");
        }
        l
    }

    /// What names a run in the results file: everything but the days
    /// reported.
    fn key(&self) -> String {
        format!(
            "v2 | {} | {} | seed {} | {} days | {} homes | {} attackers | {} relays | cohort {} on day {} | up {} h, down {} h | C {} | joiners {} on day {} | restart {:?}",
            self.label(),
            self.variant,
            self.seed,
            self.days,
            self.homes,
            self.attackers,
            self.relays,
            self.cohort,
            self.join_day,
            self.up_hours,
            self.down_hours,
            self.c,
            self.joiners,
            self.joiners_day,
            self.restart_day
        )
    }

    /// The honest share of announcers.
    fn p(&self) -> f64 {
        self.homes as f64 / (self.homes + self.attackers) as f64
    }
}

/// A sum of shares and how many.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct Mean(f64, u32);

impl Mean {
    fn add(&mut self, honest: u32, of: u32) {
        if of > 0 {
            self.0 += f64::from(honest) / f64::from(of);
            self.1 += 1;
        }
    }

    fn merge(&mut self, o: Mean) {
        self.0 += o.0;
        self.1 += o.1;
    }

    fn get(self) -> Option<f64> {
        (self.1 > 0).then(|| self.0 / f64::from(self.1))
    }
}

/// The measured homes of one half, at a report day.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct HomeShares {
    tried: Mean,
    outbound: Mean,
    /// The mesh's size, summed, and over how many homes.
    mesh: (u64, u32),
    fallback: Mean,
    fallback_pref: Mean,
    /// New and Tried sizes, summed, and over how many homes.
    sizes: (u64, u64, u32),
    /// Protected Tried entries (the kept relay, anchors, holder-added
    /// peers): honest ones, all, summed over the homes.
    protected: (u64, u64),
}

/// The honest relays, at a report day.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct RelayShares {
    tried: Mean,
    /// Without other relays' records.
    tried_homes: Mean,
    outbound: Mean,
}

/// Counts over days, for one half of the measured homes, or both.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Counts {
    hours: u64,
    no_mesh: u64,
    no_conn: u64,
    days: u64,
    fallback_any: u64,
    fallback_pref_any: u64,
    bad_kept: u64,
    visits: u64,
    held_ticks: u64,
    /// Entries that left or came into a home's Tried, honest and attacker.
    honest_lost: u64,
    attacker_lost: u64,
    honest_gained: u64,
    attacker_gained: u64,
    /// Outbound dials, and of them picks from New.
    outbound_dials: u64,
    outbound_new: u64,
    /// Fallback picks found, of 3 asked, summed over the daily samples.
    fallback_picks: u64,
}

impl Counts {
    fn merge(&mut self, o: &Counts) {
        self.hours += o.hours;
        self.no_mesh += o.no_mesh;
        self.no_conn += o.no_conn;
        self.days += o.days;
        self.fallback_any += o.fallback_any;
        self.fallback_pref_any += o.fallback_pref_any;
        self.bad_kept += o.bad_kept;
        self.visits += o.visits;
        self.held_ticks += o.held_ticks;
        self.honest_lost += o.honest_lost;
        self.attacker_lost += o.attacker_lost;
        self.honest_gained += o.honest_gained;
        self.attacker_gained += o.attacker_gained;
        self.outbound_dials += o.outbound_dials;
        self.outbound_new += o.outbound_new;
        self.fallback_picks += o.fallback_picks;
    }
}

/// What a run measured at a report day.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Point {
    day: u64,
    homes: [HomeShares; 2],
    relays: RelayShares,
    window: [Counts; 2],
    /// Over the window, at the honest relays: (expired, held) copies of
    /// honest peers, and of attackers.
    #[serde(default)]
    relay_expired: [(u64, u64); 2],
    /// Over the window, at the honest relays: `/peers` answers, relay-hours,
    /// the most in one hour, and asks refused past the global cap.
    #[serde(default)]
    relay_load: (u64, u64, u64, u64),
    /// Asks refused as a second from one peer in the hour, and the most
    /// refused in one relay-hour, for either cause.
    #[serde(default)]
    relay_refused: (u64, u64),
    /// For the cohort homes in variant B: the bad relay's share of Tried,
    /// summed, over how many homes, and the most.
    #[serde(default)]
    bad_relay_tried: (f64, u32, f64),
}

/// How the joiners' records spread.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Spread {
    /// Per joiner: hours from its join until its record was in Tried at
    /// half the honest relays, and at 90% of them; none if never.
    hours50: Vec<Option<u64>>,
    hours90: Vec<Option<u64>>,
    /// Days after the join: the mean over joiners of the share of the
    /// first homes holding it in New, in Tried, and in their answer
    /// sample.
    days: Vec<(u64, f64, f64, f64)>,
    /// Days after the join, for the joiners and for 50 established homes:
    /// the share of honest relays holding one (New or Tried), and of homes
    /// holding one in New, in Tried and in their sample.
    #[serde(default)]
    rel: Vec<(u64, [f64; 4], [f64; 4])>,
}

/// Relay 1's restart with an empty book.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Restart {
    /// Its Tried size and honest share just before.
    pre_size: u32,
    pre_share: f64,
    /// Hours until each was back.
    size_back: Option<u64>,
    share_back: Option<u64>,
    /// Hours after: Tried size, honest share.
    path: Vec<(u64, u32, f64)>,
}

/// What a cohort home in variant B could see of its 3 relays (the bad one
/// first) in its first 3 days, without knowing which is bad.
#[derive(Clone, Debug, Default)]
struct Watch {
    relays: [usize; 3],
    /// Peers each relay's answers named, as a bit per relay.
    seen: HashMap<Peer, u8>,
    /// Feelers of entries from each relay: dials, reached.
    feel: [(u64, u64); 3],
    /// Hourly: outbound peers and anchors from each relay's entries.
    outbound: [u64; 3],
    anchors: [u64; 3],
    /// At day 3: the mean uptime of its Tried entries from each relay.
    uptime: [Option<f64>; 3],
}

/// The bad-relay signals over the cohort: per signal, the bad relay's mean,
/// the honest relays' mean, and the share of homes where the bad relay
/// ranks highest and lowest of its 3.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Signals {
    homes: u32,
    /// Feelers reaching the relay's records; mean uptime; share of the
    /// relay's records also named by another of the home's relays; share of
    /// outbound peers; share of anchors.
    rows: Vec<(String, f64, f64, f64, f64)>,
}

/// The homes' Tried by the hour from the attackers' start.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Flush {
    /// Hours from the start: the mean over measured homes of the honest
    /// share of Tried, and of its unprotected entries; the mean number of
    /// honest protected entries; the share of homes with an honest
    /// unprotected entry; the share of homes up with an honest connection
    /// outside the book (the kept relay or a holder-added peer).
    path: Vec<(u64, f64, f64, f64, f64, f64)>,
    /// Per measured home, hours until its Tried held no honest unprotected
    /// entry; none if never.
    emptied: Vec<Option<u64>>,
}

struct RunResult {
    setup: Setup,
    points: Vec<Point>,
    spread: Option<Spread>,
    restart: Option<Restart>,
    flush: Option<Flush>,
    signals: Option<Signals>,
    secs: f64,
}

/// A finished run as `ABOOK_RESULTS` keeps it.
#[derive(Serialize, Deserialize)]
struct Stored {
    key: String,
    points: Vec<Point>,
    #[serde(default)]
    spread: Option<Spread>,
    #[serde(default)]
    restart: Option<Restart>,
    #[serde(default)]
    flush: Option<Flush>,
    #[serde(default)]
    signals: Option<Signals>,
    secs: f64,
}

fn floor10(t: u64) -> u64 {
    t - t % 600
}

fn fresh(peer: Peer, addr: &str, seq: u64, t: u64) -> Rec {
    Rec {
        peer,
        seq,
        expires: floor10(t + 6 * 3600 - 600),
        state: RecordState::Open,
        addrs: vec![addr.to_string()],
        bytes: Vec::new(),
    }
}

struct Sim {
    s: Setup,
    nodes: Vec<Node>,
    index: HashMap<Peer, usize>,
    rng: Rng,
    attackers: Vec<usize>,
    relays: Vec<usize>,
    homes: Vec<usize>,
    k: u64,
    /// Per day, per half.
    bins: Vec<[Counts; 2]>,
    /// Per day, at the honest relays: (expired, held) copies of honest
    /// peers, and of attackers.
    relay_bins: Vec<[(u64, u64); 2]>,
    /// Per relay, `/peers` answers this hour, asks refused past the global
    /// cap, and asks refused as a second from one peer in the hour.
    answers_hour: Vec<(u64, u64, u64)>,
    /// Per relay and asker, the hour of its last answer.
    answered: Vec<Vec<u64>>,
    /// Per day: answers, relay-hours, the most in one hour, refused past
    /// the cap, refused per asker, and the most refused in one hour.
    load_bins: Vec<(u64, u64, u64, u64, u64, u64)>,
    /// Announce visits made, and the asks made on them.
    visits_total: u64,
    visit_asks: u64,
}

impl Sim {
    fn new(s: Setup, peers: &[Peer]) -> Self {
        let mut rng = Rng(s.seed.wrapping_mul(0x6529_6529).wrapping_add(s.variant as u64));
        let mut nodes = Vec::new();
        let cfg_for = |relay: bool| {
            let base = match (relay, s.first_hand) {
                (true, true) => Cfg::relay_first_hand(s.rule),
                (true, false) => Cfg::relay(s.rule),
                _ => Cfg::home(s.rule),
            };
            let base = Cfg { relay_sourced: !relay && s.relay_sourced, ..base };
            let base = if relay {
                base
            } else {
                Cfg {
                    anchor_rule: s.anchor_rule,
                    fallback_pct: s.fallback_pct,
                    anchor_per_source: s.anchor_per_source,
                    outbound_per_source: s.outbound_per_source,
                    ..base
                }
            };
            Cfg { new_per_source: s.new_per, tried_per_source: s.tried_per, ..base }
        };
        let cohort_n = if s.variant == 'B' { s.cohort } else { 0 };
        let total_homes = s.homes + cohort_n + s.joiners;
        let total = s.relays + total_homes + s.attackers;
        let push = |kind: Kind, rng: &mut Rng, nodes: &mut Vec<Node>| {
            let i = nodes.len();
            let cfg = cfg_for(kind == Kind::Relay);
            let mut key = [0u8; 32];
            for c in key.chunks_mut(8) {
                c.copy_from_slice(&rng.next().to_be_bytes());
            }
            let book = matches!(kind, Kind::Home | Kind::Relay).then(|| Book::new(&cfg, key));
            nodes.push(Node {
                kind,
                peer: peers[i],
                addr: format!("/onion3/n{i}:6529"),
                cfg,
                book,
                up: true,
                flip_at: u64::MAX,
                up_since: 0,
                join_at: u64::MAX,
                joined: false,
                phase: rng.next() % PER_HOUR,
                day_phase: rng.next() % PER_DAY,
                relays: Vec::new(),
                link_since: 0,
                own: None,
                asks: Vec::new(),
                measured: false,
                with_added: false,
                need_after: 0,
                visit_order: Vec::new(),
                visit_i: 0,
                next_visit: 0,
                visit: None,
                taken: if kind == Kind::Relay { vec![0; total] } else { Vec::new() },
                joiner: false,
                remade_at: 0,
                prev_tried: Vec::new(),
                watch: None,
            });
            i
        };
        let relays: Vec<usize> = (0..s.relays)
            .map(|r| push(if s.variant == 'B' && r == 0 { Kind::BadRelay } else { Kind::Relay }, &mut rng, &mut nodes))
            .collect();
        let homes: Vec<usize> = (0..total_homes).map(|_| push(Kind::Home, &mut rng, &mut nodes)).collect();
        let attackers: Vec<usize> = (0..s.attackers).map(|_| push(Kind::Attacker, &mut rng, &mut nodes)).collect();
        for &r in &relays {
            if nodes[r].kind == Kind::Relay {
                nodes[r].join_at = 0;
                let others: Vec<usize> = relays.iter().copied().filter(|o| *o != r).collect();
                nodes[r].relays = pick_n(&mut rng, &others, 3);
            }
        }
        let gap = s.announce_every * PER_HOUR / s.relays as u64;
        let mut measured = 0;
        for (n, &h) in homes.iter().enumerate() {
            let cohort = n >= s.homes && n < s.homes + cohort_n;
            let joiner = n >= s.homes + cohort_n;
            let node = &mut nodes[h];
            node.joiner = joiner;
            node.measured = (s.variant == 'A' && n < s.homes) || cohort;
            if node.measured {
                node.with_added = measured % 2 == 1;
                measured += 1;
            }
            node.join_at = if cohort {
                s.join_day * PER_DAY + rng.next() % PER_DAY
            } else if joiner {
                s.joiners_day * PER_DAY + rng.next() % PER_HOUR
            } else {
                rng.next() % PER_HOUR
            };
            node.relays = if cohort {
                let mut r = vec![relays[0]];
                r.extend(pick_n(&mut rng, &relays[1..], 2));
                r
            } else {
                pick_n(&mut rng, &relays, 3)
            };
            if cohort && s.variant == 'B' {
                let r = &node.relays;
                node.watch = Some(Box::new(Watch { relays: [r[0], r[1], r[2]], ..Watch::default() }));
            }
            node.visit_order = pick_n(&mut rng, &relays, relays.len());
            node.next_visit = node.join_at + rng.next() % gap.max(1);
        }
        let index = nodes.iter().enumerate().map(|(i, n)| (n.peer, i)).collect();
        let bins = vec![[Counts::default(); 2]; s.days as usize + 2];
        let relay_bins = vec![[(0, 0); 2]; s.days as usize + 2];
        let answers_hour = vec![(0, 0, 0); nodes.len()];
        let answered = nodes
            .iter()
            .map(|n| if n.kind == Kind::Relay { vec![u64::MAX; nodes.len()] } else { Vec::new() })
            .collect();
        let load_bins = vec![(0, 0, 0, 0, 0, 0); s.days as usize + 2];
        Sim {
            s,
            nodes,
            index,
            rng,
            attackers,
            relays,
            homes,
            k: 0,
            bins,
            relay_bins,
            answers_hour,
            answered,
            load_bins,
            visits_total: 0,
            visit_asks: 0,
        }
    }

    fn t(&self) -> u64 {
        T0 + self.k * TICK
    }

    fn day(&self) -> usize {
        (self.k / PER_DAY) as usize
    }

    fn up(&self, i: usize) -> bool {
        let n = &self.nodes[i];
        match n.kind {
            Kind::Attacker | Kind::BadRelay => true,
            _ => n.joined && n.up,
        }
    }

    fn step(&mut self, i: usize, e: Event) -> Vec<Effect> {
        let t = self.t();
        let n = &mut self.nodes[i];
        let book = n.book.take().expect("a book");
        let (book, fx) = ab::step(&n.cfg, book, e, ab::Now::both(t));
        n.book = Some(book);
        fx
    }

    fn book(&self, i: usize) -> &Book {
        self.nodes[i].book.as_ref().expect("a book")
    }

    fn own_record(&mut self, i: usize) {
        let t = self.t();
        let n = &mut self.nodes[i];
        if n.own.as_ref().is_none_or(|r| r.expires <= t + 3600) {
            let seq = n.own.as_ref().map_or(0, |r| r.seq + 1).max(floor10(t));
            n.own = Some(fresh(n.peer, &n.addr, seq, t));
            n.remade_at = self.k;
        }
    }

    fn attacker_rec(&self, a: usize) -> Rec {
        let t = self.t();
        fresh(self.nodes[a].peer, &self.nodes[a].addr, floor10(t), t)
    }

    /// `j`'s answer to `i`'s `/peers`.
    fn answer(&mut self, j: usize, i: usize) -> Vec<Rec> {
        let t = self.t();
        let asker_relay = self.nodes[i].kind.relay();
        match self.nodes[j].kind {
            Kind::Attacker | Kind::BadRelay => {
                let n = if asker_relay || self.nodes[j].kind == Kind::BadRelay { 32 } else { 8 };
                let mut out = Vec::with_capacity(n);
                if self.nodes[j].kind == Kind::Attacker {
                    out.push(self.attacker_rec(j));
                }
                while out.len() < n {
                    let a = self.attackers[self.rng.below(self.attackers.len())];
                    out.push(self.attacker_rec(a));
                }
                out
            }
            Kind::Home | Kind::Relay => {
                let node = &self.nodes[j];
                let kind = if asker_relay { Asker::Relay } else { Asker::Home };
                let mut out: Vec<Rec> = node.own.iter().cloned().collect();
                out.extend(
                    ab::answer_sample(
                        &node.cfg,
                        self.book(j),
                        &self.nodes[i].peer,
                        kind,
                        ab::Now::both(t),
                        &BTreeSet::new(),
                    )
                    .into_iter()
                    .cloned(),
                );
                out
            }
        }
    }

    fn learn(&mut self, i: usize, from: usize, recs: Vec<Rec>, via: Via) {
        let source = self.nodes[from].peer;
        let me = self.nodes[i].peer;
        for record in recs {
            if record.peer != me {
                self.step(i, Event::Learned { record, source, via });
            }
        }
    }

    /// `i` asks `j`, as an outbound peer or the relay connection.
    /// Whether `i` is a watched home in its first 3 days, and `j`'s place
    /// among its relays.
    fn watched(&self, i: usize, j: usize) -> Option<usize> {
        let n = &self.nodes[i];
        let w = n.watch.as_ref()?;
        (self.k < n.join_at + 3 * PER_DAY).then_some(())?;
        w.relays.iter().position(|r| *r == j)
    }

    fn ask(&mut self, i: usize, j: usize) {
        // A relay answers each peer once an hour, and 38,000 an hour in all
        // (100 KB/s of 9.3 KB answers). A refused asker keeps its book.
        if self.nodes[j].kind == Kind::Relay {
            let hour = self.k / PER_HOUR;
            if self.answered[j][i] == hour {
                self.answers_hour[j].2 += 1;
                return;
            }
            if self.answers_hour[j].0 >= RELAY_ANSWERS_AN_HOUR {
                self.answers_hour[j].1 += 1;
                return;
            }
            self.answered[j][i] = hour;
            self.answers_hour[j].0 += 1;
        }
        // A first-hand relay keeps only the peer's own record, as due.
        if self.s.first_hand && self.nodes[i].kind == Kind::Relay {
            self.take(i, j);
            return;
        }
        let recs = self.answer(j, i);
        if let Some(x) = self.watched(i, j) {
            let w = self.nodes[i].watch.as_mut().expect("watched");
            for r in &recs {
                *w.seen.entry(r.peer).or_insert(0) |= 1 << x;
            }
        }
        let via = if self.nodes[j].kind.relay() { Via::Relay } else { Via::Dialed };
        self.learn(i, j, recs, via);
    }

    fn connect_ask(&mut self, i: usize, j: usize, next: u64) {
        let k = self.k;
        self.nodes[i].asks.retain(|a| a.peer != j);
        self.nodes[i].asks.push(Ask { peer: j, next, since: k });
    }

    fn effects(&mut self, i: usize, fx: Vec<Effect>) {
        for f in fx {
            match f {
                Effect::Dial { peer, addr, purpose, asks } => {
                    let Some(&j) = self.index.get(&peer) else { continue };
                    if purpose == Purpose::Outbound && self.nodes[i].measured {
                        let from_new = self.book(i).entries.get(&peer).is_some_and(|e| matches!(e.at, ab::At::New(_)));
                        let (d, half) = (self.day(), usize::from(self.nodes[i].with_added));
                        self.bins[d][half].outbound_dials += 1;
                        self.bins[d][half].outbound_new += u64::from(from_new);
                    }
                    let outcome = if self.up(j) { Outcome::Reached } else { Outcome::Failed(Fail::Other) };
                    assert_eq!(asks, purpose == Purpose::Outbound);
                    if purpose == Purpose::Feeler && self.nodes[i].watch.is_some() {
                        if let Some(Source::Peer(src)) = self.book(i).entries.get(&peer).map(|e| e.source) {
                            if let Some(x) = self.index.get(&src).and_then(|r| self.watched(i, *r)) {
                                let w = self.nodes[i].watch.as_mut().expect("watched");
                                w.feel[x].0 += 1;
                                w.feel[x].1 += u64::from(outcome == Outcome::Reached);
                            }
                        }
                    }
                    self.step(i, Event::Dialed { peer, addr, outcome, purpose });
                    if purpose == Purpose::Outbound && outcome == Outcome::Reached {
                        let more = self.step(i, Event::Connected { peer, link: Link::Mesh });
                        if self.book(i).outbound.contains(&peer) && !self.nodes[i].asks.iter().any(|a| a.peer == j) {
                            let k = self.k;
                            self.connect_ask(i, j, k);
                        }
                        self.effects(i, more);
                    }
                }
                Effect::Close(peer) => {
                    if let Some(&j) = self.index.get(&peer) {
                        self.nodes[i].asks.retain(|a| a.peer != j);
                    }
                    self.step(i, Event::Disconnected { peer });
                }
            }
        }
    }

    /// The kept relay: a random one of the 3.
    fn keep_relay(&mut self, i: usize, ask_now: bool) {
        let relays = self.nodes[i].relays.clone();
        let link = relays[self.rng.below(relays.len())];
        let old = self.book(i).relay_link;
        if old == Some(self.nodes[link].peer) {
            return;
        }
        if let Some(o) = old {
            let j = self.index[&o];
            self.nodes[i].asks.retain(|a| a.peer != j);
            self.step(i, Event::Disconnected { peer: o });
        }
        if ask_now {
            self.ask(i, link);
        }
        self.step(i, Event::Connected { peer: self.nodes[link].peer, link: Link::Relay });
        let k = self.k;
        self.connect_ask(i, link, k + PER_HOUR);
        self.nodes[i].link_since = k;
        if self.nodes[i].visit.is_some_and(|(r, _)| r == link) {
            self.nodes[i].visit = None;
        }
    }

    /// A start: a new install, or back up after a down period.
    fn start(&mut self, i: usize) {
        let first = !self.nodes[i].joined;
        self.nodes[i].joined = true;
        self.nodes[i].up = true;
        self.nodes[i].up_since = self.k;
        self.nodes[i].asks.clear();
        self.nodes[i].need_after = 0;
        self.nodes[i].visit = None;
        self.own_record(i);
        if first && self.nodes[i].with_added {
            let base: Vec<usize> = self.homes[..self.s.homes].iter().copied().filter(|h| *h != i).collect();
            let friend = base[self.rng.below(base.len())];
            let (peer, addr) = (self.nodes[friend].peer, self.nodes[friend].addr.clone());
            self.step(i, Event::Added { peer, addr });
        }
        let rand = self.rng.next();
        let fx = self.step(i, Event::Started { rand });
        self.effects(i, fx);
        if first {
            for r in self.nodes[i].relays.clone() {
                self.ask(i, r);
            }
        }
        self.keep_relay(i, !first);
    }

    fn turn(&mut self, i: usize) {
        let k = self.k;
        self.own_record(i);
        // Connections to peers that went down close.
        let gone: Vec<Peer> = {
            let b = self.book(i);
            b.outbound.iter().chain(b.relay_link.iter()).copied().filter(|p| !self.up(self.index[p])).collect()
        };
        for p in gone {
            let j = self.index[&p];
            self.nodes[i].asks.retain(|a| a.peer != j);
            self.nodes[i].need_after = 0;
            self.step(i, Event::Disconnected { peer: p });
        }
        let rand = self.rng.next();
        let fx = self.step(i, Event::Tick { rand });
        self.effects(i, fx);
        // While short of outbound peers, the shell asks for one every tick,
        // and every 5 ticks once a pick found none.
        for _ in 0..10 {
            let b = self.book(i);
            if b.outbound.len() + b.dialing.len() >= self.nodes[i].cfg.outbound as usize || k < self.nodes[i].need_after
            {
                break;
            }
            let rand = self.rng.next();
            let fx = self.step(i, Event::NeedOutbound { rand });
            if fx.is_empty() {
                self.nodes[i].need_after = k + 5;
                break;
            }
            self.effects(i, fx);
        }
        // Asks due.
        let due: Vec<usize> = self.nodes[i].asks.iter().filter(|a| a.next <= k).map(|a| a.peer).collect();
        for j in due {
            if !ab::may_ask(self.book(i), &self.nodes[j].peer) {
                self.nodes[i].asks.retain(|a| a.peer != j);
                continue;
            }
            self.ask(i, j);
            for a in self.nodes[i].asks.iter_mut().filter(|a| a.peer == j) {
                a.next = k + PER_HOUR;
            }
        }
        if k % PER_HOUR == self.nodes[i].phase {
            let rand = self.rng.next();
            let fx = self.step(i, Event::Rotate { rand });
            self.effects(i, fx);
            if self.nodes[i].kind == Kind::Relay {
                self.round(i);
            }
        }
        if k % PER_DAY == self.nodes[i].day_phase && k > 0 {
            self.keep_relay(i, true);
            self.daily(i);
        }
        if self.nodes[i].kind == Kind::Home {
            self.announce(i);
        }
    }

    /// A relay takes `j`'s own record if it is due one.
    fn take(&mut self, r: usize, j: usize) {
        let k = self.k;
        let every = self.s.announce_every * PER_HOUR;
        let last = self.nodes[r].taken[j];
        let t = self.t();
        let expiring =
            self.s.fresh && self.book(r).entries.get(&self.nodes[j].peer).is_some_and(|e| e.rec.expires <= t + 3600);
        if !expiring && last != 0 && k < last + every {
            return;
        }
        let own = match self.nodes[j].kind {
            Kind::Attacker => self.attacker_rec(j),
            _ => match &self.nodes[j].own {
                Some(rec) => rec.clone(),
                None => return,
            },
        };
        self.nodes[r].taken[j] = k.max(1);
        self.learn(r, j, vec![own], Via::Inbound);
    }

    /// A home's announcing to every relay.
    fn announce(&mut self, i: usize) {
        if !self.s.announce_all {
            return;
        }
        let k = self.k;
        let measured = self.nodes[i].measured;
        let half = usize::from(self.nodes[i].with_added);
        let d = self.day();
        if self.s.fresh {
            let since = k.saturating_sub(self.nodes[i].remade_at);
            let n = self.nodes[i].visit_order.len() as u64;
            if since.is_multiple_of(3) && since / 3 < n {
                let r = self.nodes[i].visit_order[(since / 3) as usize];
                if measured {
                    self.bins[d][half].visits += 1;
                }
                self.visits_total += 1;
                if self.nodes[r].kind == Kind::Relay {
                    self.take(r, i);
                }
                // On the same connection, no other dial: the relay's one
                // sample of the hour.
                if self.s.visit_ask {
                    self.visit_asks += 1;
                    self.ask(i, r);
                }
            }
            return;
        }
        match self.s.b_hours {
            None => {
                if k < self.nodes[i].next_visit {
                    return;
                }
                let gap = (self.s.announce_every * PER_HOUR / self.s.relays as u64).max(1);
                self.nodes[i].next_visit = k + gap;
                let n = self.nodes[i].visit_order.len();
                let r = self.nodes[i].visit_order[self.nodes[i].visit_i % n];
                self.nodes[i].visit_i += 1;
                if measured {
                    self.bins[d][half].visits += 1;
                }
                if self.nodes[r].kind == Kind::Relay {
                    self.take(r, i);
                }
            }
            Some(h) => {
                if let Some((_, since)) = self.nodes[i].visit {
                    if measured {
                        self.bins[d][half].held_ticks += 1;
                    }
                    // A relay that never runs a round (the bad one) still
                    // sees the visit end, an hour after it qualified.
                    if k < since + (h + 1) * PER_HOUR {
                        return;
                    }
                    self.nodes[i].visit = None;
                }
                let link = self.book(i).relay_link;
                let n = self.nodes[i].visit_order.len();
                for _ in 0..n {
                    let r = self.nodes[i].visit_order[self.nodes[i].visit_i % n];
                    self.nodes[i].visit_i += 1;
                    if Some(self.nodes[r].peer) != link {
                        self.nodes[i].visit = Some((r, k));
                        if measured {
                            self.bins[d][half].visits += 1;
                        }
                        break;
                    }
                }
            }
        }
    }

    /// A relay's hourly round of the peers that came in: their own records,
    /// as due, and the copies the attackers carry.
    fn round(&mut self, r: usize) {
        let k = self.k;
        let me = self.nodes[r].peer;
        let h = self.s.b_hours.map(|h| h * PER_HOUR);
        // Inbound peers, with since when.
        let attacking = self.s.attack_from.is_none_or(|d| k >= d * PER_DAY);
        let mut inbound: Vec<(usize, u64, bool)> =
            if attacking { self.attackers.iter().map(|a| (*a, 0, !self.s.weak)).collect() } else { Vec::new() };
        for &j in self.homes.iter().chain(self.relays.iter()) {
            if j == r || !self.up(j) || self.nodes[j].book.is_none() {
                continue;
            }
            let b = self.book(j);
            if b.relay_link == Some(me) {
                inbound.push((j, self.nodes[j].link_since, true));
            } else if b.outbound.contains(&me) {
                let since = self.nodes[j].asks.iter().find(|a| a.peer == r).map_or(k, |a| a.since);
                inbound.push((j, since, true));
            } else if let Some((v, since)) = self.nodes[j].visit {
                if v == r {
                    inbound.push((j, since, true));
                }
            }
        }
        let every = self.s.announce_every * PER_HOUR;
        let t = self.t();
        let due = |sim: &Sim, j: usize| {
            sim.nodes[r].taken[j] == 0
                || k >= sim.nodes[r].taken[j] + every
                || (sim.s.fresh
                    && sim.book(r).entries.get(&sim.nodes[j].peer).is_some_and(|e| e.rec.expires <= t + 3600))
        };
        let mut takes: Vec<usize> = match h {
            None => inbound.iter().filter(|(j, _, _)| due(self, *j)).map(|x| x.0).collect(),
            Some(h) => {
                let mut q: Vec<usize> = inbound
                    .iter()
                    .filter(|(j, since, useful)| *useful && k >= since + h && due(self, *j))
                    .map(|x| x.0)
                    .collect();
                for x in 0..q.len() {
                    let y = x + self.rng.below(q.len() - x);
                    q.swap(x, y);
                }
                q.truncate(self.s.c);
                q
            }
        };
        for x in 0..takes.len() {
            let y = x + self.rng.below(takes.len() - x);
            takes.swap(x, y);
        }
        for j in takes {
            self.take(r, j);
        }
        // The copies the attackers carry: every attacker record held from a
        // relay or a dialed peer, made fresh. A first-hand relay keeps none.
        if self.s.first_hand {
            self.end_visits(r, h);
            return;
        }
        let floor = floor10(self.t());
        let stale: Vec<usize> = self
            .book(r)
            .entries
            .values()
            .filter(|e| e.via != Via::Inbound && e.rec.seq < floor)
            .filter_map(|e| self.index.get(&e.rec.peer).copied())
            .filter(|j| self.nodes[*j].kind == Kind::Attacker)
            .collect();
        if !stale.is_empty() && !self.attackers.is_empty() {
            let carrier = self.attackers[self.rng.below(self.attackers.len())];
            let recs: Vec<Rec> = stale.iter().map(|a| self.attacker_rec(*a)).collect();
            self.learn(r, carrier, recs, Via::Inbound);
        }
        self.end_visits(r, h);
    }

    /// Under (b), a visitor that has qualified moves on.
    fn end_visits(&mut self, r: usize, h: Option<u64>) {
        let k = self.k;
        if let Some(h) = h {
            for &j in &self.homes {
                if let Some((v, since)) = self.nodes[j].visit {
                    if v == r && k >= since + h {
                        self.nodes[j].visit = None;
                    }
                }
            }
        }
    }

    /// Honest relays whose Tried holds `p`, and how many honest relays.
    fn relays_holding(&self, p: &Peer) -> (usize, usize) {
        let mut n = (0, 0);
        for &r in &self.relays {
            if let Some(b) = self.nodes[r].book.as_ref() {
                n.1 += 1;
                n.0 += usize::from(b.entries.get(p).is_some_and(|e| matches!(e.at, ab::At::Tried(_))));
            }
        }
        n
    }

    /// For peers `of`: the mean share of honest relays holding one (New or
    /// Tried), and of `homes` holding one in New, in Tried and in their
    /// sample.
    fn held_by(&self, of: &[usize], homes: &[usize]) -> [f64; 4] {
        let mut out = [0.0; 4];
        for &j in of {
            let p = self.nodes[j].peer;
            let (mut rel, mut rn) = (0, 0);
            for &r in &self.relays {
                if let Some(b) = self.nodes[r].book.as_ref() {
                    rn += 1;
                    rel += usize::from(b.entries.contains_key(&p));
                }
            }
            let (mut n, mut t, mut smp, mut hn) = (0, 0, 0, 0);
            for &h in homes {
                if h == j {
                    continue;
                }
                let b = self.book(h);
                hn += 1;
                match b.entries.get(&p).map(|e| e.at) {
                    Some(ab::At::New(_)) => n += 1,
                    Some(ab::At::Tried(_)) => t += 1,
                    None => {}
                }
                smp += usize::from(b.sample.as_ref().is_some_and(|x| x.peers.contains(&p)));
            }
            out[0] += rel as f64 / rn.max(1) as f64;
            out[1] += n as f64 / hn.max(1) as f64;
            out[2] += t as f64 / hn.max(1) as f64;
            out[3] += smp as f64 / hn.max(1) as f64;
        }
        out.map(|x| x / of.len().max(1) as f64)
    }

    fn tried_stats(&self, r: usize) -> (u32, f64) {
        let (h, n) = self.count(self.book(r).tried.iter().flatten().copied());
        (n, if n == 0 { 0.0 } else { f64::from(h) / f64::from(n) })
    }

    /// Relay 1 restarts with an empty book: its connections drop, and the
    /// homes that kept it draw their kept relay again.
    fn restart_relay(&mut self, r: usize) {
        let me = self.nodes[r].peer;
        let mut key = [0u8; 32];
        for c in key.chunks_mut(8) {
            c.copy_from_slice(&self.rng.next().to_be_bytes());
        }
        self.nodes[r].book = Some(Book::new(&self.nodes[r].cfg, key));
        self.nodes[r].taken.iter_mut().for_each(|t| *t = 0);
        let others: Vec<usize> = self.homes.iter().chain(self.relays.iter()).copied().filter(|j| *j != r).collect();
        for j in others {
            if self.nodes[j].book.is_none() || !self.up(j) {
                continue;
            }
            let (link, mesh) = {
                let b = self.book(j);
                (b.relay_link == Some(me), b.outbound.contains(&me))
            };
            if link || mesh {
                self.nodes[j].asks.retain(|a| a.peer != r);
                self.step(j, Event::Disconnected { peer: me });
            }
            if link {
                self.keep_relay(j, true);
            }
        }
        self.start(r);
    }

    fn honest(&self, p: &Peer) -> bool {
        self.index.get(p).is_some_and(|i| self.nodes[*i].kind.honest())
    }

    fn count(&self, ps: impl Iterator<Item = Peer>) -> (u32, u32) {
        ps.fold((0, 0), |(h, n), p| (h + u32::from(self.honest(&p)), n + 1))
    }

    /// A home's daily sample: fallback picks with and without the
    /// preference, and whether the bad relay is the kept one.
    fn daily(&mut self, i: usize) {
        if !self.nodes[i].measured || self.nodes[i].kind != Kind::Home {
            return;
        }
        let t = self.t();
        let rand = self.rng.next();
        let n = &self.nodes[i];
        let b = self.book(i);
        let plain = ab::fallback_sample(&n.cfg, b, 3, ab::Now::both(t), rand, &BTreeSet::new(), false);
        let pref = ab::fallback_sample(&n.cfg, b, 3, ab::Now::both(t), rand, &BTreeSet::new(), true);
        let bad =
            b.relay_link.is_some_and(|p| self.index.get(&p).is_some_and(|j| self.nodes[*j].kind == Kind::BadRelay));
        let (plain_any, pref_any) = (plain.iter().any(|p| self.honest(p)), pref.iter().any(|p| self.honest(p)));
        let (d, half) = (self.day(), usize::from(n.with_added));
        let found = plain.len() as u64;
        let c = &mut self.bins[d][half];
        c.days += 1;
        c.fallback_picks += found;
        c.fallback_any += u64::from(plain_any);
        c.fallback_pref_any += u64::from(pref_any);
        c.bad_kept += u64::from(bad);
    }

    /// The watched homes' hourly look at their outbound peers and anchors,
    /// and at 3 days the uptime of their relays' entries.
    fn watch_hour(&mut self) {
        let t = self.t();
        for x in 0..self.homes.len() {
            let i = self.homes[x];
            let Some(w) = self.nodes[i].watch.as_ref() else { continue };
            if !self.nodes[i].joined {
                continue;
            }
            let relays = w.relays;
            let at = |sim: &Sim, p: &Peer| -> Option<usize> {
                match sim.book(i).entries.get(p).map(|e| e.source) {
                    Some(Source::Peer(src)) => sim.index.get(&src).and_then(|r| relays.iter().position(|q| q == r)),
                    _ => None,
                }
            };
            let b = self.book(i);
            let outs: Vec<usize> = b.outbound.iter().filter_map(|p| at(self, p)).collect();
            let anchs: Vec<usize> = b.anchors.iter().filter_map(|p| at(self, p)).collect();
            let day3 = self.k == self.nodes[i].join_at - self.nodes[i].join_at % PER_HOUR + 3 * PER_DAY;
            let mut up = [(0.0, 0u32); 3];
            if day3 {
                for e in b.tried_entries() {
                    if let Some(y) = at(self, &e.rec.peer) {
                        let (c, a) = ab::uptime(&self.nodes[i].cfg, e, t);
                        if c > 0 {
                            up[y].0 += f64::from(a) / f64::from(c);
                            up[y].1 += 1;
                        }
                    }
                }
            }
            if self.k >= self.nodes[i].join_at + 3 * PER_DAY && !day3 {
                continue;
            }
            let w = self.nodes[i].watch.as_mut().expect("watched");
            for y in outs {
                w.outbound[y] += 1;
            }
            for y in anchs {
                w.anchors[y] += 1;
            }
            if day3 {
                for (u, (sum, n)) in w.uptime.iter_mut().zip(up) {
                    *u = (n > 0).then(|| sum / f64::from(n));
                }
            }
        }
    }

    /// The bad-relay signals over the watched homes.
    fn signals(&self) -> Option<Signals> {
        let watches: Vec<&Watch> = self.homes.iter().filter_map(|h| self.nodes[*h].watch.as_deref()).collect();
        if watches.is_empty() {
            return None;
        }
        let per_home = |w: &Watch| -> [[Option<f64>; 3]; 5] {
            let mut sig = [[None; 3]; 5];
            let outs: u64 = w.outbound.iter().sum();
            let anchs: u64 = w.anchors.iter().sum();
            #[allow(clippy::needless_range_loop)]
            for y in 0..3 {
                let (d, r) = w.feel[y];
                sig[0][y] = (d > 0).then(|| r as f64 / d as f64);
                sig[1][y] = w.uptime[y];
                let named: Vec<u8> = w.seen.values().copied().filter(|m| m & (1 << y) != 0).collect();
                sig[2][y] = (!named.is_empty())
                    .then(|| named.iter().filter(|m| **m & !(1 << y) != 0).count() as f64 / named.len() as f64);
                sig[3][y] = (outs > 0).then(|| w.outbound[y] as f64 / outs as f64);
                sig[4][y] = (anchs > 0).then(|| w.anchors[y] as f64 / anchs as f64);
            }
            sig
        };
        let names = [
            "feelers reaching its records",
            "uptime of its entries",
            "its records named by another relay",
            "share of outbound",
            "share of anchors",
        ];
        let mut rows = Vec::new();
        for (n, name) in names.iter().enumerate() {
            let (mut bad, mut honest, mut hi, mut lo, mut homes) = (0.0, 0.0, 0.0, 0.0, 0.0);
            for w in &watches {
                let v = per_home(w)[n];
                let (Some(b), Some(h1), Some(h2)) = (v[0], v[1], v[2]) else { continue };
                homes += 1.0;
                bad += b;
                honest += (h1 + h2) / 2.0;
                hi += f64::from(u8::from(b > h1 && b > h2));
                lo += f64::from(u8::from(b < h1 && b < h2));
            }
            if homes > 0.0 {
                rows.push((name.to_string(), bad / homes, honest / homes, hi / homes, lo / homes));
            }
        }
        Some(Signals { homes: watches.len() as u32, rows })
    }

    /// The hourly sample of the measured homes up an hour or more, and of
    /// the honest relays' expired copies.
    fn hourly(&mut self) {
        let d = self.day();
        let t = self.t();
        for x in 0..self.relays.len() {
            let r = self.relays[x];
            if self.nodes[r].kind != Kind::Relay {
                continue;
            }
            let (answers, global, per_asker) = std::mem::take(&mut self.answers_hour[r]);
            let l = &mut self.load_bins[d];
            l.0 += answers;
            l.1 += 1;
            l.2 = l.2.max(answers);
            l.3 += global;
            l.4 += per_asker;
            l.5 = l.5.max(per_asker + global);
        }
        for x in 0..self.relays.len() {
            let r = self.relays[x];
            let Some(b) = self.nodes[r].book.as_ref() else { continue };
            for e in b.entries.values() {
                let honest = usize::from(!self.honest(&e.rec.peer));
                let c = &mut self.relay_bins[d][honest];
                c.0 += u64::from(e.rec.expires <= t);
                c.1 += 1;
            }
        }
        for x in 0..self.homes.len() {
            let i = self.homes[x];
            let n = &self.nodes[i];
            if !n.measured || !self.up(i) || self.k < n.up_since + PER_HOUR {
                continue;
            }
            let b = self.book(i);
            let mesh = b.outbound.iter().any(|p| self.honest(p));
            let relay = b.relay_link.is_some_and(|p| self.honest(&p));
            let added = b.added.iter().any(|a| b.outbound.contains(&a.peer));
            let now: Vec<Peer> = b.tried.iter().flatten().copied().collect();
            let prev = &n.prev_tried;
            let (mut hl, mut al, mut hg, mut ag) = (0, 0, 0, 0);
            if !prev.is_empty() {
                for p in prev.iter().filter(|p| !now.contains(p)) {
                    if self.honest(p) {
                        hl += 1;
                    } else {
                        al += 1;
                    }
                }
                for p in now.iter().filter(|p| !prev.contains(p)) {
                    if self.honest(p) {
                        hg += 1;
                    } else {
                        ag += 1;
                    }
                }
            }
            let half = usize::from(n.with_added);
            let c = &mut self.bins[d][half];
            c.hours += 1;
            c.no_mesh += u64::from(!mesh);
            c.no_conn += u64::from(!(mesh || relay || added));
            c.honest_lost += hl;
            c.attacker_lost += al;
            c.honest_gained += hg;
            c.attacker_gained += ag;
            self.nodes[i].prev_tried = now;
        }
    }

    fn point(&mut self, day: u64) -> Point {
        let t = self.t();
        let mut pt = Point { day, ..Point::default() };
        for x in 0..self.homes.len() {
            let i = self.homes[x];
            let rand = self.rng.next();
            let n = &self.nodes[i];
            if !n.measured || !n.joined {
                continue;
            }
            let b = self.book(i);
            let s = &mut pt.homes[usize::from(n.with_added)];
            let (h, of) = self.count(b.tried.iter().flatten().copied());
            s.tried.add(h, of);
            s.sizes.0 += b.new.iter().flatten().count() as u64;
            s.sizes.1 += u64::from(of);
            s.sizes.2 += 1;
            for p in b.tried.iter().flatten().filter(|p| b.protected(p)) {
                s.protected.0 += u64::from(self.honest(p));
                s.protected.1 += 1;
            }
            if self.up(i) && self.k >= n.up_since + PER_HOUR {
                let (h, of) = self.count(b.outbound.iter().copied());
                s.outbound.add(h, of);
                s.mesh.0 += u64::from(of);
                s.mesh.1 += 1;
            }
            if let Some(w) = n.watch.as_ref() {
                let bad = Source::Peer(self.nodes[w.relays[0]].peer);
                let size = b.tried.iter().flatten().count();
                if size > 0 {
                    let share = b.tried_entries().filter(|e| e.source == bad).count() as f64 / size as f64;
                    pt.bad_relay_tried.0 += share;
                    pt.bad_relay_tried.1 += 1;
                    pt.bad_relay_tried.2 = pt.bad_relay_tried.2.max(share);
                }
            }
            let s = &mut pt.homes[usize::from(n.with_added)];
            let (h, of) = self
                .count(ab::fallback_sample(&n.cfg, b, 3, ab::Now::both(t), rand, &BTreeSet::new(), false).into_iter());
            s.fallback.add(h, of);
            let (h, of) = self
                .count(ab::fallback_sample(&n.cfg, b, 3, ab::Now::both(t), rand, &BTreeSet::new(), true).into_iter());
            s.fallback_pref.add(h, of);
        }
        for &r in &self.relays {
            let Some(b) = self.nodes[r].book.as_ref() else { continue };
            let (h, of) = self.count(b.tried.iter().flatten().copied());
            pt.relays.tried.add(h, of);
            let not_relays: Vec<Peer> = b
                .tried
                .iter()
                .flatten()
                .copied()
                .filter(|p| self.index.get(p).is_some_and(|j| !self.nodes[*j].kind.relay()))
                .collect();
            let (h, of) = self.count(not_relays.into_iter());
            pt.relays.tried_homes.add(h, of);
            let (h, of) = self.count(b.outbound.iter().copied());
            pt.relays.outbound.add(h, of);
        }
        let from = day.saturating_sub(WINDOW_DAYS) as usize;
        for bin in &self.bins[from..day as usize] {
            for (half, c) in bin.iter().enumerate() {
                pt.window[half].merge(c);
            }
        }
        for bin in &self.relay_bins[from..day as usize] {
            for (x, c) in bin.iter().enumerate() {
                pt.relay_expired[x].0 += c.0;
                pt.relay_expired[x].1 += c.1;
            }
        }
        for l in &self.load_bins[from..day as usize] {
            pt.relay_load.0 += l.0;
            pt.relay_load.1 += l.1;
            pt.relay_load.2 = pt.relay_load.2.max(l.2);
            pt.relay_load.3 += l.3;
            pt.relay_refused.0 += l.4;
            pt.relay_refused.1 = pt.relay_refused.1.max(l.5);
        }
        pt
    }

    fn flips(&mut self) {
        let k = self.k;
        for n in 0..self.homes.len() {
            let h = self.homes[n];
            if !self.nodes[h].joined {
                if k >= self.nodes[h].join_at {
                    let up = self.s.up_hours * PER_HOUR as f64;
                    self.nodes[h].flip_at = k + self.rng.exp_ticks(up);
                    self.start(h);
                }
                continue;
            }
            if k < self.nodes[h].flip_at {
                continue;
            }
            if self.nodes[h].up {
                self.nodes[h].up = false;
                self.nodes[h].visit = None;
                let down = self.s.down_hours * PER_HOUR as f64;
                self.nodes[h].flip_at = k + self.rng.exp_ticks(down);
            } else {
                let up = self.s.up_hours * PER_HOUR as f64;
                self.nodes[h].flip_at = k + self.rng.exp_ticks(up);
                self.start(h);
            }
        }
    }

    fn run(mut self) -> RunResult {
        let started = Instant::now();
        let mut points = Vec::new();
        let joiners: Vec<usize> = self.homes.iter().copied().filter(|h| self.nodes[*h].joiner).collect();
        let mut spread = (!joiners.is_empty()).then(|| Spread {
            hours50: vec![None; joiners.len()],
            hours90: vec![None; joiners.len()],
            days: Vec::new(),
            rel: Vec::new(),
        });
        let restart_at = self.s.restart_day.map(|d| d * PER_DAY);
        let restarted = self.relays.get(1).copied();
        let mut restart: Option<Restart> = None;
        let measured: Vec<usize> = self.homes.iter().copied().filter(|h| self.nodes[*h].measured).collect();
        let flush_at = self.s.attack_from.map(|d| d * PER_DAY);
        let mut flush = flush_at.map(|_| Flush { path: Vec::new(), emptied: vec![None; measured.len()] });
        let last = self.s.days * PER_DAY;
        let machines: Vec<usize> = self.relays.iter().chain(self.homes.iter()).copied().collect();
        for r in self.relays.clone() {
            if self.nodes[r].kind == Kind::Relay {
                self.start(r);
            }
        }
        for k in 0..=last {
            self.k = k;
            self.flips();
            for &i in &machines {
                if self.nodes[i].book.is_some() && self.up(i) {
                    self.turn(i);
                }
            }
            if k % PER_HOUR == 0 {
                self.hourly();
                self.watch_hour();
                if let (Some(fl), Some(at)) = (flush.as_mut(), flush_at) {
                    if k >= at && k - at <= 240 * PER_HOUR {
                        let hours = (k - at) / PER_HOUR;
                        let (mut share, mut unprot, mut prot, mut with, mut n) = (0.0, 0.0, 0.0, 0.0, 0.0);
                        let (mut outside, mut up) = (0.0, 0.0);
                        for (x, &h) in measured.iter().enumerate() {
                            if !self.nodes[h].joined {
                                continue;
                            }
                            let b = self.book(h);
                            let (mut th, mut tn, mut uh, mut un, mut ph) = (0, 0, 0, 0, 0);
                            for p in b.tried.iter().flatten() {
                                let honest = self.honest(p);
                                tn += 1;
                                th += u32::from(honest);
                                if b.protected(p) {
                                    ph += u32::from(honest);
                                } else {
                                    un += 1;
                                    uh += u32::from(honest);
                                }
                            }
                            n += 1.0;
                            share += if tn == 0 { 0.0 } else { f64::from(th) / f64::from(tn) };
                            unprot += if un == 0 { 0.0 } else { f64::from(uh) / f64::from(un) };
                            prot += f64::from(ph);
                            with += f64::from(u8::from(uh > 0));
                            if uh == 0 && fl.emptied[x].is_none() {
                                fl.emptied[x] = Some(hours);
                            }
                            if self.up(h) {
                                up += 1.0;
                                let relay = b.relay_link.is_some_and(|p| self.honest(&p));
                                let added = b.added.iter().any(|a| b.outbound.contains(&a.peer));
                                outside += f64::from(u8::from(relay || added));
                            }
                        }
                        if [0, 1, 6, 24, 72, 120, 240].contains(&hours) && n > 0.0 {
                            fl.path.push((
                                hours,
                                share / n,
                                unprot / n,
                                prot / n,
                                with / n,
                                if up > 0.0 { outside / up } else { 0.0 },
                            ));
                        }
                    }
                }
                if let Some(sp) = spread.as_mut() {
                    for (x, &j) in joiners.iter().enumerate() {
                        if !self.nodes[j].joined {
                            continue;
                        }
                        let hours = (k - self.nodes[j].join_at.min(k)) / PER_HOUR;
                        let (held, of) = self.relays_holding(&self.nodes[j].peer);
                        if sp.hours50[x].is_none() && 2 * held >= of {
                            sp.hours50[x] = Some(hours);
                        }
                        if sp.hours90[x].is_none() && 10 * held >= 9 * of {
                            sp.hours90[x] = Some(hours);
                        }
                    }
                }
                if let (Some(rs), Some(r), Some(at)) = (restart.as_mut(), restarted, restart_at) {
                    let (size, share) = self.tried_stats(r);
                    let hours = (k - at) / PER_HOUR;
                    if rs.size_back.is_none() && size >= rs.pre_size {
                        rs.size_back = Some(hours);
                    }
                    if rs.share_back.is_none() && share >= rs.pre_share {
                        rs.share_back = Some(hours);
                    }
                    if [1, 3, 6, 12, 24, 48, 72, 120, 240].contains(&hours) {
                        rs.path.push((hours, size, share));
                    }
                }
            }
            if Some(k) == restart_at {
                if let Some(r) = restarted.filter(|r| self.nodes[*r].kind == Kind::Relay) {
                    let (pre_size, pre_share) = self.tried_stats(r);
                    restart = Some(Restart { pre_size, pre_share, ..Restart::default() });
                    self.restart_relay(r);
                }
            }
            if let Some(sp) = spread.as_mut() {
                let day = k / PER_DAY;
                let after = day.saturating_sub(self.s.joiners_day);
                if k % PER_DAY == 0 && day > self.s.joiners_day && [1, 2, 3, 5, 10, 15, 20].contains(&after) {
                    let base: Vec<usize> = self.homes[..self.s.homes].to_vec();
                    let (mut new, mut tried, mut sample) = (0.0, 0.0, 0.0);
                    for &j in &joiners {
                        let p = self.nodes[j].peer;
                        let (mut n, mut t, mut s, mut of) = (0, 0, 0, 0);
                        for &h in &base {
                            let b = self.book(h);
                            of += 1;
                            match b.entries.get(&p).map(|e| e.at) {
                                Some(ab::At::New(_)) => n += 1,
                                Some(ab::At::Tried(_)) => t += 1,
                                None => {}
                            }
                            s += usize::from(b.sample.as_ref().is_some_and(|x| x.peers.contains(&p)));
                        }
                        new += n as f64 / of as f64;
                        tried += t as f64 / of as f64;
                        sample += s as f64 / of as f64;
                    }
                    let n = joiners.len() as f64;
                    sp.days.push((after, new / n, tried / n, sample / n));
                    let established: Vec<usize> =
                        base.iter().step_by((base.len() / 50).max(1)).copied().take(50).collect();
                    let a = self.held_by(&joiners, &base);
                    let b = self.held_by(&established, &base);
                    sp.rel.push((after, a, b));
                }
            }
            if k > 0 && k % PER_DAY == 0 && self.s.report.contains(&(k / PER_DAY)) {
                let p = self.point(k / PER_DAY);
                points.push(p);
            }
        }
        let signals = self.signals();
        RunResult { setup: self.s, points, spread, restart, flush, signals, secs: started.elapsed().as_secs_f64() }
    }
}

fn pick_n(rng: &mut Rng, from: &[usize], n: usize) -> Vec<usize> {
    let mut v = from.to_vec();
    for i in 0..n.min(v.len()) {
        let j = i + rng.below(v.len() - i);
        v.swap(i, j);
    }
    v.truncate(n);
    v
}

fn peers(n: usize) -> Vec<Peer> {
    (0..n)
        .map(|i| {
            let mut b = [0u8; 32];
            b[..8].copy_from_slice(&(i as u64 + 1).to_be_bytes());
            b[8] = 0x65;
            b[9] = 0x29;
            Peer(Keypair::ed25519_from_bytes(b).expect("a key").public().to_peer_id())
        })
        .collect()
}

/// The mean and the seed-to-seed standard deviation, in per cent.
fn mean_sd(v: &[f64]) -> Option<(f64, f64)> {
    if v.is_empty() {
        return None;
    }
    let m = v.iter().sum::<f64>() / v.len() as f64;
    let var = if v.len() > 1 { v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() - 1) as f64 } else { 0.0 };
    Some((100.0 * m, 100.0 * var.sqrt()))
}

fn ms(v: &[f64]) -> String {
    mean_sd(v).map_or("-".into(), |(m, s)| format!("{m:.1} ± {s:.1}"))
}

fn pct(n: u64, of: u64) -> String {
    if of == 0 {
        "-".into()
    } else {
        format!("{:.1}", 100.0 * n as f64 / of as f64)
    }
}

/// Per seed: a share at a report day.
fn per_seed(runs: &[&RunResult], day: u64, f: &dyn Fn(&Point) -> Option<f64>) -> Vec<f64> {
    runs.iter().filter_map(|r| r.points.iter().find(|p| p.day == day).and_then(f)).collect()
}

fn both(p: &Point, f: &dyn Fn(&HomeShares) -> Mean) -> Option<f64> {
    let mut m = f(&p.homes[0]);
    m.merge(f(&p.homes[1]));
    m.get()
}

fn windows(runs: &[&RunResult], day: u64, half: Option<usize>) -> Counts {
    let mut c = Counts::default();
    for r in runs {
        if let Some(p) = r.points.iter().find(|p| p.day == day) {
            for (h, w) in p.window.iter().enumerate() {
                if half.is_none_or(|x| x == h) {
                    c.merge(w);
                }
            }
        }
    }
    c
}

/// A small network for the test below.
fn small(visit_ask: bool) -> Setup {
    Setup {
        rule: Rule::Teller,
        new_per: 2,
        tried_per: 2,
        variant: 'A',
        seed: 3,
        days: 2,
        homes: 30,
        attackers: 60,
        relays: 4,
        cohort: 0,
        join_day: 7,
        up_hours: 114.0,
        down_hours: 6.0,
        report: vec![1, 2],
        b_hours: None,
        c: 1000,
        announce_all: true,
        announce_every: 6,
        weak: false,
        first_hand: true,
        joiners: 0,
        joiners_day: 10,
        restart_day: None,
        fresh: true,
        attack_from: None,
        relay_sourced: true,
        anchor_rule: AnchorRule::UntilFail,
        fallback_pct: 95,
        anchor_per_source: false,
        outbound_per_source: 2,
        visit_ask,
    }
}

/// The sample a home keeps at an announce visit rides on that visit: one
/// ask per visit, no visit or dial more than without it, and the relay's
/// answer is its one sample of the hour, the same for every asker.
#[test]
fn a_visit_carries_one_ask_and_adds_no_dial() {
    let peers = peers(30 + 4 + 60);
    let run = |visit_ask: bool| {
        let mut sim = Sim::new(small(visit_ask), &peers);
        let relays = sim.relays.clone();
        for r in relays.clone() {
            sim.start(r);
        }
        let machines: Vec<usize> = sim.relays.iter().chain(sim.homes.iter()).copied().collect();
        for k in 0..2 * PER_DAY {
            sim.k = k;
            sim.flips();
            for &i in &machines {
                if sim.nodes[i].book.is_some() && sim.up(i) {
                    sim.turn(i);
                }
            }
        }
        sim
    };
    let with = run(true);
    let without = run(false);
    assert!(with.visits_total > 0);
    assert_eq!(with.visit_asks, with.visits_total, "one ask per visit");
    assert_eq!(without.visit_asks, 0);
    // The relay's answer at a visit is its window's sample: two homes
    // asking in the same window get the same records, so an ask tells the
    // relay nothing the announcement didn't.
    let t = with.t();
    for &r in &with.relays {
        let b = with.book(r);
        let cfg = &with.nodes[r].cfg;
        let a =
            ab::answer_sample(cfg, b, &with.nodes[with.homes[0]].peer, Asker::Home, ab::Now::both(t), &BTreeSet::new());
        let c =
            ab::answer_sample(cfg, b, &with.nodes[with.homes[1]].peer, Asker::Home, ab::Now::both(t), &BTreeSet::new());
        let strip = |v: Vec<&Rec>, me: &Peer, other: &Peer| -> Vec<Peer> {
            v.into_iter().map(|r| r.peer).filter(|p| p != me && p != other).collect()
        };
        let (h0, h1) = (with.nodes[with.homes[0]].peer, with.nodes[with.homes[1]].peer);
        assert_eq!(strip(a, &h0, &h1), strip(c, &h0, &h1));
    }
}

#[test]
#[ignore = "the eclipse simulation; run by hand"]
fn address_book_eclipse_sim() {
    let seeds: u64 = env("ABOOK_SEEDS", 5);
    let days: u64 = env("ABOOK_DAYS", 30);
    let threads: usize = env("ABOOK_THREADS", 8);
    let variants: Vec<char> = env_list("ABOOK_VARIANTS", "A,B").iter().filter_map(|v| v.chars().next()).collect();
    let report: Vec<u64> = env_list("ABOOK_REPORT", "10,20,30").iter().filter_map(|d| d.parse().ok()).collect();
    let configs = env_list("ABOOK_CONFIGS", "teller:2,root:2,root:4");
    let bs: Vec<Option<u64>> = env_list("ABOOK_B", "off,1").iter().map(|b| b.parse().ok()).collect();
    let base = Setup {
        rule: Rule::Teller,
        new_per: 2,
        tried_per: 2,
        variant: 'A',
        seed: 0,
        days,
        homes: env("ABOOK_HOMES", 500),
        attackers: env("ABOOK_ATTACKERS", 2000),
        relays: env("ABOOK_RELAYS", 10),
        cohort: env("ABOOK_COHORT", 50),
        join_day: env("ABOOK_JOIN_DAY", 7),
        up_hours: env("ABOOK_UP_HOURS", 114.0),
        down_hours: env("ABOOK_DOWN_HOURS", 6.0),
        report: report.clone(),
        b_hours: None,
        c: env("ABOOK_C", 1000),
        announce_all: std::env::var("ABOOK_ANNOUNCE").as_deref() != Ok("three"),
        announce_every: env("ABOOK_ANNOUNCE_EVERY", 6),
        weak: env("ABOOK_WEAK", 0) == 1,
        first_hand: false,
        joiners: 0,
        joiners_day: env("ABOOK_JOINERS_DAY", 10),
        restart_day: None,
        fresh: false,
        attack_from: None,
        relay_sourced: false,
        anchor_rule: AnchorRule::UntilFail,
        fallback_pct: 95,
        anchor_per_source: false,
        outbound_per_source: 2,
        visit_ask: false,
    };
    // Each config is `rule:n[/m]`, then flags: `+fh` first-hand relays,
    // `+three` announcing to 3, `+weak` the weak attacker, `+boff` or
    // `+b<H>` in place of ABOOK_B, `+A` or `+B` for one variant, `+s<N>`
    // for N seeds, `+track` for the joiners (ABOOK_JOINERS, 20) and the
    // relay restart (ABOOK_RESTART_DAY, 15).
    let mut settings: Vec<(Setup, Vec<char>, u64)> = Vec::new();
    for c in &configs {
        let mut parts = c.split('+');
        let (rule, n) = parts.next().and_then(|r| r.split_once(':')).expect("rule:n");
        let rule = if rule.starts_with('t') { Rule::Teller } else { Rule::ChainRoot };
        let (a, b) = n.split_once('/').unwrap_or((n, n));
        let mut s = Setup {
            rule,
            new_per: a.parse().expect("a number"),
            tried_per: b.parse().expect("a number"),
            ..base.clone()
        };
        let (mut b_list, mut vs, mut n_seeds) = (bs.clone(), variants.clone(), seeds);
        for flag in parts {
            match flag {
                "fh" => s.first_hand = true,
                "fresh" => s.fresh = true,
                "rs" => s.relay_sourced = true,
                "anchday" => s.anchor_rule = AnchorRule::Daily,
                "anchhour" => s.anchor_rule = AnchorRule::Hourly,
                "fb90" => s.fallback_pct = 90,
                "anchsrc" => s.anchor_per_source = true,
                "obthird" => s.outbound_per_source = 3,
                "visitask" => s.visit_ask = true,
                f if f.starts_with('d') => s.days = f[1..].parse().expect("days"),
                f if f.starts_with("late") => s.attack_from = Some(f[4..].parse().expect("a day")),
                "three" => s.announce_all = false,
                "weak" => s.weak = true,
                "boff" => b_list = vec![None],
                "A" | "B" => vs = vec![flag.chars().next().expect("a letter")],
                "track" => {
                    s.joiners = env("ABOOK_JOINERS", 20);
                    s.restart_day = Some(env("ABOOK_RESTART_DAY", 15));
                }
                f if f.starts_with('b') => b_list = vec![Some(f[1..].parse().expect("hours"))],
                f if f.starts_with('s') => n_seeds = f[1..].parse().expect("seeds"),
                f => panic!("unknown flag {f}"),
            }
        }
        for &b_hours in &b_list {
            settings.push((Setup { b_hours, ..s.clone() }, vs.clone(), n_seeds));
        }
    }
    let mut jobs = Vec::new();
    for (s, vs, n_seeds) in &settings {
        for &variant in vs {
            for seed in 1..=*n_seeds {
                jobs.push(Setup { variant, seed, ..s.clone() });
            }
        }
    }
    let joiners = settings.iter().map(|x| x.0.joiners).max().unwrap_or(0);
    let all = Arc::new(peers(base.relays + base.homes + base.cohort + joiners + base.attackers));
    let file = std::env::var("ABOOK_RESULTS").ok();
    let mut kept: HashMap<String, Stored> = HashMap::new();
    if let Some(f) = &file {
        for line in std::fs::read_to_string(f).unwrap_or_default().lines() {
            if let Ok(r) = serde_json::from_str::<Stored>(line) {
                kept.insert(r.key.clone(), r);
            }
        }
    }
    let mut done = Vec::new();
    let mut pending = Vec::new();
    for s in jobs {
        match kept.remove(&s.key()) {
            Some(r) if report.iter().filter(|d| **d <= s.days).all(|d| r.points.iter().any(|p| p.day == *d)) => {
                done.push(RunResult {
                    setup: s,
                    points: r.points,
                    spread: r.spread,
                    restart: r.restart,
                    flush: r.flush,
                    signals: r.signals,
                    secs: r.secs,
                });
            }
            _ => pending.push(s),
        }
    }
    eprintln!("{} runs from the results file, {} to run", done.len(), pending.len());
    let out_file =
        Arc::new(file.map(|f| {
            Mutex::new(std::fs::OpenOptions::new().create(true).append(true).open(f).expect("the results file"))
        }));
    let jobs = Arc::new(pending);
    let next = Arc::new(AtomicUsize::new(0));
    let results: Arc<Mutex<Vec<RunResult>>> = Arc::new(Mutex::new(done));
    let started = Instant::now();
    let workers: Vec<_> = (0..threads)
        .map(|_| {
            let (all, jobs, next, results, out_file) =
                (all.clone(), jobs.clone(), next.clone(), results.clone(), out_file.clone());
            std::thread::spawn(move || loop {
                let n = next.fetch_add(1, Ordering::SeqCst);
                let Some(s) = jobs.get(n) else { break };
                let r = Sim::new(s.clone(), &all).run();
                eprintln!("done {} {} seed {} in {:.0} s", r.setup.label(), r.setup.variant, r.setup.seed, r.secs);
                if let Some(f) = out_file.as_ref() {
                    let line = Stored {
                        key: r.setup.key(),
                        points: r.points.clone(),
                        spread: r.spread.clone(),
                        restart: r.restart.clone(),
                        flush: r.flush.clone(),
                        signals: r.signals.clone(),
                        secs: r.secs,
                    };
                    let mut f = f.lock().unwrap();
                    writeln!(f, "{}", serde_json::to_string(&line).expect("a line")).expect("the line written");
                    f.flush().expect("flushed");
                }
                results.lock().unwrap().push(r);
            })
        })
        .collect();
    for w in workers {
        w.join().expect("a worker");
    }
    let results = results.lock().unwrap();
    let p = base.p();
    let mut out = String::new();
    out.push_str(&format!(
        "{} runs, {} seeds, {} days, {} threads, {:.0} s wall, {:.0} s summed over the runs; p = {:.1}%, (1-p)^8 = {:.1}%, (1-p)^10 = {:.1}%\n\n",
        results.len(),
        seeds,
        days,
        threads,
        started.elapsed().as_secs_f64(),
        results.iter().map(|r| r.secs).sum::<f64>(),
        100.0 * p,
        100.0 * (1.0 - p).powi(8),
        100.0 * (1.0 - p).powi(10)
    ));
    out.push_str("Shares, honest, in per cent: the mean over seeds of each seed's mean, ± the seed-to-seed standard deviation.\n\n");
    out.push_str("| Setting | Var | Day | Homes: Tried | Outbound | Mesh | Fallback | Fallback, preferred | Relays: Tried | Tried without relays | Outbound |\n");
    out.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
    let mut eclipse = String::new();
    eclipse.push_str("Home-hours (sampled hourly, the 10 days to the report day), in per cent: no honest mesh peer, and no honest connection at all; home-days: at least one honest fallback pick; days the bad relay is the kept one; announcing cost per home-day.\n\n");
    eclipse.push_str("| Setting | Var | Day | No honest mesh (no added / added) | No honest connection (no added / added) | ≥1 honest fallback, plain / preferred (no added) | (added) | Bad relay kept | Visits a day | Hours held a day |\n");
    eclipse.push_str("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |\n");
    let mut margins = String::new();
    for (s, vs, _) in &settings {
        for &variant in vs {
            let runs: Vec<&RunResult> = results
                .iter()
                .filter(|r| {
                    r.setup.key().split(" | seed").next()
                        == Setup { variant, seed: 0, ..s.clone() }.key().split(" | seed").next()
                })
                .collect();
            if runs.is_empty() {
                continue;
            }
            let label = s.label();
            for &day in &report {
                let tried = per_seed(&runs, day, &|p| both(p, &|h| h.tried));
                let outbound = per_seed(&runs, day, &|p| both(p, &|h| h.outbound));
                let fallback = per_seed(&runs, day, &|p| both(p, &|h| h.fallback));
                let fallback_pref = per_seed(&runs, day, &|p| both(p, &|h| h.fallback_pref));
                let mesh = per_seed(&runs, day, &|p| {
                    let (a, n) = (p.homes[0].mesh.0 + p.homes[1].mesh.0, p.homes[0].mesh.1 + p.homes[1].mesh.1);
                    (n > 0).then(|| a as f64 / f64::from(n) / 100.0)
                });
                let r_tried = per_seed(&runs, day, &|p| p.relays.tried.get());
                let r_homes = per_seed(&runs, day, &|p| p.relays.tried_homes.get());
                let r_out = per_seed(&runs, day, &|p| p.relays.outbound.get());
                out.push_str(&format!(
                    "| {label} | {variant} | {day} | {} | {} | {} | {} | {} | {} | {} | {} |\n",
                    ms(&tried),
                    ms(&outbound),
                    mean_sd(&mesh).map_or("-".into(), |(m, _)| format!("{m:.1}")),
                    ms(&fallback),
                    ms(&fallback_pref),
                    ms(&r_tried),
                    ms(&r_homes),
                    ms(&r_out),
                ));
                let (w0, w1, wb) =
                    (windows(&runs, day, Some(0)), windows(&runs, day, Some(1)), windows(&runs, day, None));
                eclipse.push_str(&format!(
                    "| {label} | {variant} | {day} | {} / {} | {} / {} | {} / {} | {} / {} | {} | {} | {} |\n",
                    pct(w0.no_mesh, w0.hours),
                    pct(w1.no_mesh, w1.hours),
                    pct(w0.no_conn, w0.hours),
                    pct(w1.no_conn, w1.hours),
                    pct(w0.fallback_any, w0.days),
                    pct(w0.fallback_pref_any, w0.days),
                    pct(w1.fallback_any, w1.days),
                    pct(w1.fallback_pref_any, w1.days),
                    pct(wb.bad_kept, wb.days),
                    if wb.days == 0 { "-".into() } else { format!("{:.1}", wb.visits as f64 / wb.days as f64) },
                    if wb.days == 0 {
                        "-".into()
                    } else {
                        format!("{:.1}", wb.held_ticks as f64 / PER_HOUR as f64 / wb.days as f64)
                    },
                ));
                if day == *report.iter().max().unwrap_or(&days) {
                    let m = |v: &[f64]| mean_sd(v).map_or("-".into(), |(_, sd)| format!("{:.1}", (3.0 * sd).max(5.0)));
                    margins.push_str(&format!(
                        "| {label} | {variant} | {day} | {} | {} | {} | {} | {} |\n",
                        m(&tried),
                        m(&outbound),
                        m(&fallback),
                        m(&r_tried),
                        m(&r_out)
                    ));
                }
            }
        }
    }
    out.push('\n');
    out.push_str(&eclipse);
    out.push_str("\nm = max(5 points, 3 × the seed-to-seed sd), at the last report day:\n\n");
    out.push_str("| Setting | Var | Day | Homes: Tried | Outbound | Fallback | Relays: Tried | Outbound |\n| --- | --- | --- | --- | --- | --- | --- | --- |\n");
    out.push_str(&margins);
    println!("{out}");
    if let Ok(path) = std::env::var("ABOOK_OUT") {
        std::fs::write(path, &out).expect("the table written");
    }
}
