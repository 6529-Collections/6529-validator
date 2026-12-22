//! The host's delay probe (the throttled test's fix, piece A): how long a
//! byte written now waits on the host's uplink, read from pings
//! ([`crate::pinger`]) that wait where a daily vote waits. On clearnet as
//! below; on a host whose every connection rides Tor, as in "Over Tor"
//! further down. An onion connection of a host that also has clearnet ones
//! (a rack's) is never probed.
//!
//! - **A connection's delay** is its latest round trip less its base, the
//!   least round trip of the last [`ProbeConfig::base_window`], kept in
//!   buckets of [`ProbeConfig::bucket`].
//! - **What is probed**, while the host sent lower-ranked bytes within
//!   [`ProbeConfig::active_for`]: its clearnet connections to its
//!   daily-vote mesh peers, at most [`ProbeConfig::connections`] (12, the
//!   mesh's most). First each one that carried lower-ranked bytes within
//!   that second: a vote to it waits behind them, so it needs its own gate.
//!   The [`ProbeConfig::fast`] of them with the highest delay are pinged
//!   every [`ProbeConfig::every`] (250 ms), the rest every
//!   [`ProbeConfig::slow_every`] (1 s). Then up to [`ProbeConfig::others`]
//!   other mesh connections, drawn at random and kept for
//!   [`ProbeConfig::redraw_every`], every second, for the host's reading.
//!   No asker outside the mesh is probed, so askers don't choose the set.
//! - **Young readings:** with fewer than 2 probed connections older than
//!   [`ProbeConfig::old_after`] (the base window), the reading is young: a
//!   connection opened during a standing queue took it into its base, so a
//!   young reading may only push a budget down.
//! - **The host's delay** is the least of the probed connections' fresh
//!   readings, those of the last [`ProbeConfig::fresh_for`]: only a queue
//!   on the host's own uplink, one they all share, delays them all. Each
//!   probed peer's own delay goes with it, for its gate.
//! - **A probe in flight is a reading:** while one is out, its connection
//!   reads at least the probe's age less its base. A probe waits behind the
//!   queue it measures, so a queue that grows reads as growing before the
//!   probe comes back, and a reading never goes stale while its probe is
//!   stuck.
//! - **A connection over the target stays probed** ([`ProbeConfig::keep_over`]),
//!   carrying or not, until it reads under: a gated connection carries
//!   nothing new, and its gate needs a reading to lift.
//! - **The probe's bytes** are counted ([`DelayView::probe_bytes`]), about
//!   [`PROBE_WIRE_BYTES`] a ping each way, for the host's budget to charge.
//!   Worst case 4 at 250 ms and 8 at 1 s: 2,760 B/s, 4.4% of a 0.5 Mbit/s
//!   link.
//!
//! **Over Tor** ([`Probe::over_tor`], [`TorProbe`]): a probe's reply takes a
//! Tor round trip (a link's least was 0.59 to 2.56 s, 0.85 s at the median,
//! on 8 November), and an idle circuit's own jitter is hundreds of
//! milliseconds, so the probe reads more slowly and filters more, and what
//! it finds sets the host's ceiling ([`crate::ceiling`]) instead of a gate
//! and a halving.
//! - **What is probed**, while the host sent lower-ranked bytes within
//!   [`TorProbe::active_for`]: [`TorProbe::connections`] (4) of its
//!   daily-vote mesh connections, one per peer, drawn at random: those
//!   older than the base window first, and of them those that carried
//!   lower-ranked bytes within the second (on a link that queues each
//!   connection apart, the queue shows on those). Kept until one closes or
//!   leaves the mesh. Each is pinged every [`TorProbe::every`] (2 s), one
//!   probe out at a time as the pinger sends them. One silent for
//!   [`TOR_SILENT`] or with 2 probes lost in a row is left out for
//!   [`TOR_SHUNNED_FOR`] and another drawn; a peer that doesn't speak ping
//!   is never drawn.
//! - **When the probe runs over Tor** (rc.27): only once the host's
//!   lower-ranked bytes of the last [`TorProbe::active_for`] also reach
//!   what its budgets' floors together send in [`TorProbe::busy_for`], and
//!   then until they fall below half of that (a home's `busy_for`: 5 s,
//!   `provisional::HOME_TOR_PROBE_BUSY_FOR`, on the onion host of a home
//!   with two hosts and on the one host of a home with one; zero, any
//!   send, as until rc.26, by default). What it measures is unchanged: the
//!   queue the host's own lower-ranked bytes stand on the uplink, read on
//!   pings that wait where a daily vote waits, which sets the ceiling. The
//!   ceiling only ever cuts the budgets, and never below their floors: a
//!   host that sends about its floors' rate or less sends nothing a cut
//!   could hold back, and the probe's pings would buy no change. The half:
//!   a ceiling holding the budgets at their floors leaves about the floors'
//!   10 s in each 10 s, and the probe keeps reading it there. In steady
//!   running a home's onion host forwards a block and the vote pieces each
//!   30 s slot, about 10 to 20 KB a slot (the rc.25 traffic model),
//!   against the 14,500 bytes its floors (2,900 B/s) carry in 5 s: it
//!   rests through most slots, and a slot over that runs it for about
//!   10 s. Running, the 4 pings every 2 s and their echoes, a cell each,
//!   cost about 3.7 MB an hour each way, and as much again in the echoes
//!   it sends the homes probing it. Under the load the ceiling is for (the
//!   H6 cells, a full chain budget, a catch-up served) it runs as before,
//!   every 2 s, from the first round the bytes pass the floors' share.
//!   Resting counts as idle: a standing spell ends and the ceiling's clock
//!   steps on, as when no lower-ranked byte went at all.
//!
//!   **The first spell's bound** (node-net's `tor_ceiling_link`): the
//!   probe starts once the floors' share went. Its window starts empty, as
//!   a connection's does when first probed, and reads a standing queue no
//!   later: one reading over the target and the next probe out late fill
//!   it (as "A probe in flight" below). The bound allows the first probe to
//!   go one probe interval after the queue passed the target, so it holds
//!   as before, 3.03 s at 1.5 times the link and a 0.85 s round trip, while
//!   the probe starts within that interval: by 2.8 s there, where the queue
//!   passes the target at 0.8 s. The cell's chain, asked in 2 KB answers,
//!   sends the 14,500 bytes in its first 2.4 s, and the probe starts
//!   2.5 to 2.6 s in. Later, the bound grows: the first probe reads more
//!   queue, and the next waits for it to come back (one probe out at a
//!   time). With a 10 s share the probe started 3.5 to 3.6 s in, and the
//!   first spell's slowest vote was 3.8 to 4.0 s, against 3.0 to 3.3 s at
//!   5 s and 3.4 to 3.7 s probing on any send.
//! - **Fewer base samples:** every ping feeds a connection's base (the
//!   least round trip of its 1-minute buckets over 10 minutes), the
//!   probe's and the interval's alike. A home's onion host pings every
//!   minute and its probe mostly rests, so a connection's base there rests
//!   on about one ping a minute, 10 in the window, where until rc.26 it had
//!   4 a minute and the probe's every 2 s while anything went. A base read
//!   from fewer pings sits higher, if anything, by the circuit's jitter
//!   (hundreds of milliseconds), and a delay read against it lower: the
//!   cut errs late, never early.
//! - **A connection's delay** is the least of its last
//!   [`TorProbe::window`] (2) readings, each its round trip less its base,
//!   as on clearnet: the least round trip of its 1-minute buckets over the
//!   last 10 minutes, kept per connection and so new with each connection.
//!   The host's is the least over the probed connections with a full
//!   window, once [`TOR_READ_FROM`] (3) have one: no peer can hold the
//!   reading back. Over [`TorProbe::target`] (400 ms) it is a standing
//!   queue. On the onion evidence of 8 and 11 November, links idle, that
//!   reading was over 400 ms in 0.5% of readings from the full-vanguard
//!   runs' pings and none of the lite runs' (from the request round trips,
//!   3.7% and 0.3%); those readings came 15 s apart, not 2 s.
//! - **Sent before** (H6's rule): a reading counts as queueing only if the
//!   host sent lower-ranked bytes, to any peer, within its own round trip
//!   before its probe went out; otherwise it reads as no delay. A rise with
//!   nothing handed down before it is the circuit's own, not this host's
//!   queue. To any peer: a home's circuits all leave through its guard, so
//!   the probed connections need not be the ones carrying.
//! - **A probe in flight** longer than its base and the target, with bytes
//!   sent before it, reads as that late in place of the window's oldest
//!   reading, as on clearnet: a deep queue is read before its probes come
//!   back.
//! - **The rate delivered,** while a queue stands: on each probed
//!   connection the bytes the host handed to its transport between the
//!   first and the latest reading of the run over the target, divided by
//!   the time between them plus the delay's growth
//!   ([`crate::ceiling::Delivered`]); the median over the connections; a
//!   probe that ran out of time ends a run (no growth to read). And
//!   what the host's bytes outside its budgets took over the same span, at
//!   what a lower-ranked byte cost on the wire then.
//! - **The ceiling's clock** ([`crate::ceiling::Ceiling::tick`]): its step
//!   comes each minute, readings or none; a reading never adds one. A
//!   young reading, or one with a queue under it (a quarter of the target
//!   or more), holds the next step a minute. When the probe stops (no
//!   lower-ranked byte within [`TorProbe::active_for`]) a standing spell
//!   ends and the clock steps on while the host is idle.
//! - **The probe's bytes:** [`TOR_PROBE_WIRE_BYTES`] a ping, one Tor cell:
//!   4 every 2 s is 1,028 B/s, 4.1% of a 0.2 Mbit/s link.
//! - [`DelayView::host`] and [`DelayView::peers`] stay empty over Tor, so
//!   no clearnet gate or halving reads Tor's jitter; [`DelayView::caps`]
//!   and [`DelayView::tor`] carry what the probe found.
//!
//! One per host: a home's two hosts never read each other's (H1), and each
//! has its own ceiling.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

use libp2p::swarm::ConnectionId;
use libp2p::PeerId;

use crate::ceiling::{Caps, Ceiling, CeilingConfig, CeilingView, Delivered, Rates, Under};
use crate::transport::{CELL, CELL_DATA};

/// About what one ping costs each way on clearnet: its 32 bytes, yamux's
/// 12-byte header, noise's 18 bytes and TCP/IP's 52.
pub const PROBE_WIRE_BYTES: u64 = 115;
/// What one ping costs each way over Tor: one 514-byte cell.
pub const TOR_PROBE_WIRE_BYTES: u64 = 514;

/// The probe's settings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeConfig {
    /// How often the fast connections are pinged: 250 ms.
    pub every: Duration,
    /// How often every other probed connection is pinged: 1 s.
    pub slow_every: Duration,
    /// How many answer-carrying connections are pinged fast at most: 4.
    pub fast: usize,
    /// How many connections are probed at most: 12.
    pub connections: usize,
    /// How many mesh connections that carried nothing are probed for the
    /// host's reading: 4.
    pub others: usize,
    /// How long a connection's base is the least round trip of: 10
    /// minutes.
    pub base_window: Duration,
    /// A connection younger than this reads as young: the base window
    /// (tests shorten it apart).
    pub old_after: Duration,
    /// The base's buckets: 1 minute.
    pub bucket: Duration,
    /// Probes run while lower-ranked bytes went within this, and a
    /// connection carried them if they went to its peer within it: 1 s.
    pub active_for: Duration,
    /// A reading counts as fresh this long: 1.5 s, past the slow interval.
    pub fresh_for: Duration,
    /// A connection whose latest delay is over this stays probed until it
    /// reads under, and keeps the probe running: 100 ms, the answers' delay
    /// target (node-net's `below_votes::DELAY_TARGET`).
    pub keep_over: Duration,
    /// The other connections are drawn again this often, and when one of
    /// them closes: 1 minute.
    pub redraw_every: Duration,
    /// Over Tor ([`Probe::over_tor`]).
    pub tor: TorProbe,
}

impl Default for ProbeConfig {
    fn default() -> Self {
        ProbeConfig {
            every: Duration::from_millis(250),
            slow_every: Duration::from_secs(1),
            fast: 4,
            connections: 12,
            others: 4,
            base_window: Duration::from_secs(600),
            old_after: Duration::from_secs(600),
            bucket: Duration::from_secs(60),
            active_for: Duration::from_secs(1),
            fresh_for: Duration::from_millis(1500),
            keep_over: Duration::from_millis(100),
            redraw_every: Duration::from_secs(60),
            tor: TorProbe::default(),
        }
    }
}

/// The probe's settings over Tor (the module's "Over Tor").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TorProbe {
    /// How many daily-vote mesh connections are probed: 4.
    pub connections: usize,
    /// How often each is pinged: 2 s.
    pub every: Duration,
    /// How many of a connection's latest readings its delay is the least
    /// of: 2.
    pub window: usize,
    /// The host's delay over which a queue stands: 400 ms.
    pub target: Duration,
    /// Probes run while lower-ranked bytes went within this: 10 s.
    pub active_for: Duration,
    /// And once those of the last [`TorProbe::active_for`] reach what the
    /// budgets' floors together send in this long, until they fall below
    /// half of it (the module's "When the probe runs over Tor"). Zero, the
    /// default: any send, as until rc.26. A home's hosts take
    /// [`crate::provisional::HOME_TOR_PROBE_BUSY_FOR`] (5 s) from
    /// `HostConfig::home`.
    pub busy_for: Duration,
    /// The ceiling's settings.
    pub ceiling: CeilingConfig,
    /// The sent-before rule is on (tests turn it off).
    #[doc(hidden)]
    pub sent_before: bool,
}

impl Default for TorProbe {
    fn default() -> Self {
        TorProbe {
            connections: 4,
            every: Duration::from_secs(2),
            window: 2,
            target: Duration::from_millis(400),
            active_for: Duration::from_secs(10),
            busy_for: Duration::ZERO,
            ceiling: CeilingConfig::default(),
            sent_before: true,
        }
    }
}

/// What the probe reads over Tor ([`DelayView::tor`]).
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct TorView {
    /// The host's delay: the least over the probed connections of each
    /// one's least of its window. `None` until each has a full window.
    pub delay: Option<Duration>,
    /// The connections probed now.
    pub probed: usize,
    /// The ceiling.
    pub ceiling: CeilingView,
}

/// What the probe reads ([`crate::HostHandle::lower_ranked_delay`]).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct DelayView {
    /// The host's queueing delay: the least of the probed connections'
    /// fresh delays. `None` while no probed connection has one.
    pub host: Option<Duration>,
    /// Fewer than 2 probed connections are older than the base window: the
    /// reading may only push a budget down.
    pub young: bool,
    /// Each probed peer's own fresh delay.
    pub peers: BTreeMap<PeerId, Duration>,
    /// The peers pinged fast now.
    pub fast: BTreeSet<PeerId>,
    /// Connections moved from the slow pings to the fast ones so far.
    pub promotions: u64,
    /// The probe's bytes sent so far, about [`PROBE_WIRE_BYTES`] a ping
    /// ([`TOR_PROBE_WIRE_BYTES`] over Tor).
    pub probe_bytes: u64,
    /// A count of the probe's readings, one more with each.
    pub seq: u64,
    /// Over Tor, each lower-ranked budget's cap from the host's ceiling
    /// ([`crate::ceiling`]): the answers' for node-net's sender, the
    /// chain's for `ChainBudget`. `None` on clearnet, and while the
    /// ceiling caps nothing.
    pub caps: Option<Caps>,
    /// Over Tor, what the probe and the ceiling read; `None` on clearnet.
    pub tor: Option<TorView>,
}

/// One probe reading over Tor.
#[derive(Clone, Copy, Debug)]
struct TorReading {
    /// When its ping went out.
    sent: Instant,
    /// Its round trip less the base.
    delay: Duration,
    /// The host sent lower-ranked bytes within its round trip before it.
    counted: bool,
    /// The probe ran out of time: a delay at least this long, but no
    /// measure of the queue's growth.
    timed_out: bool,
}

/// The readings a Tor connection keeps: enough for the window and a rate
/// over a few probes.
const TOR_READINGS_KEPT: usize = 8;
/// A probed Tor connection with no reading this long, or with 2 probes lost
/// in a row, leaves the probe and isn't drawn again for [`TOR_SHUNNED_FOR`]:
/// a peer that doesn't answer pings can't keep the host from reading its
/// queue. Past a probe's 5 s time limit, with a round trip and the 2 s.
pub const TOR_SILENT: Duration = Duration::from_secs(15);
/// How long a connection left out for silence isn't drawn again.
pub const TOR_SHUNNED_FOR: Duration = Duration::from_secs(600);
/// The fewest probed connections with a full window that give the host a
/// reading (or all of them, if fewer are probed).
pub const TOR_READ_FROM: usize = 3;
/// Lower-ranked sends this close together are one span.
const SEND_GAP: Duration = Duration::from_millis(300);
/// How long the sends and the byte counts are kept, at least.
const HISTORY: Duration = Duration::from_secs(60);

struct Conn {
    peer: PeerId,
    opened: Instant,
    clearnet: bool,
    /// The least round trip of each bucket, oldest first, and when the
    /// bucket began.
    buckets: VecDeque<(Instant, Duration)>,
    /// The latest delay, and when it was read.
    last: Option<(Instant, Duration)>,
    /// The base at the latest reading.
    base: Option<Duration>,
    /// When the probe now out was asked for, if one is.
    asked: Option<Instant>,
    /// When it is pinged next, while probed.
    next: Option<Instant>,
    /// Over Tor: its latest readings, oldest first; when the probe out was
    /// asked for, if one is (the pinger sends one at a time); when it was
    /// last heard from, or drawn; its probes lost in a row; and until when
    /// it isn't drawn.
    tor: VecDeque<TorReading>,
    tor_asked: Option<Instant>,
    tor_heard: Option<Instant>,
    tor_lost: u32,
    tor_shunned: Option<Instant>,
}

/// A host's byte counts at a time: its transport's and its lower-ranked
/// bytes' in wire bytes, and its lower-ranked bytes as data.
type Counts = (Instant, u64, u64, u64);

/// The probe's state over Tor.
struct Tor {
    cfg: TorProbe,
    ceiling: Ceiling,
    /// The spans the host sent lower-ranked bytes in, oldest first.
    sends: VecDeque<(Instant, Instant)>,
    /// The bytes the host handed its transport and its lower-ranked bytes,
    /// both in wire bytes (whole cells over Tor), and its lower-ranked bytes
    /// as data, in all, as counted at each time, oldest first.
    counts: VecDeque<Counts>,
    /// The connections probed.
    probed: Vec<ConnectionId>,
    /// The lower-ranked bytes passed the floors' share ([`past_floors`])
    /// at the last round, and haven't fallen below half of it since.
    busy: bool,
}

/// The probe's state; pure but for the times it is given.
pub struct Probe {
    cfg: ProbeConfig,
    conns: HashMap<ConnectionId, Conn>,
    /// When lower-ranked bytes last went to each peer.
    carried: HashMap<PeerId, Instant>,
    active: Option<Instant>,
    /// The probed connections now, and which are fast.
    probed: Vec<ConnectionId>,
    fast: HashSet<ConnectionId>,
    /// The other connections drawn, and when.
    others: Vec<ConnectionId>,
    drawn_at: Option<Instant>,
    young: bool,
    promotions: u64,
    probe_bytes: u64,
    rand: u64,
    seq: u64,
    /// Over Tor, its state ([`Probe::over_tor`]).
    tor: Option<Tor>,
}

impl Probe {
    /// A probe with `cfg`, its draws from `seed`.
    pub fn new(cfg: ProbeConfig, seed: u64) -> Self {
        Probe {
            cfg,
            conns: HashMap::new(),
            carried: HashMap::new(),
            active: None,
            probed: Vec::new(),
            fast: HashSet::new(),
            others: Vec::new(),
            drawn_at: None,
            young: false,
            promotions: 0,
            probe_bytes: 0,
            rand: seed | 1,
            seq: 0,
            tor: None,
        }
    }

    /// The probe of a host whose every connection rides Tor (the module's
    /// "Over Tor"), with a ceiling over the budgets `rates`, from `now`.
    pub fn over_tor(mut self, rates: Rates, now: Instant) -> Self {
        let cfg = self.cfg.tor;
        self.tor = Some(Tor {
            cfg,
            ceiling: Ceiling::new(cfg.ceiling, rates, now),
            sends: VecDeque::new(),
            counts: VecDeque::new(),
            probed: Vec::new(),
            busy: false,
        });
        self
    }

    /// A connection opened at `now`; `clearnet` unless it rides Tor.
    pub fn opened(&mut self, conn: ConnectionId, peer: PeerId, clearnet: bool, now: Instant) {
        self.conns.insert(
            conn,
            Conn {
                peer,
                opened: now,
                clearnet,
                buckets: VecDeque::new(),
                last: None,
                base: None,
                asked: None,
                next: None,
                tor: VecDeque::new(),
                tor_asked: None,
                tor_heard: None,
                tor_lost: 0,
                tor_shunned: None,
            },
        );
    }

    /// A connection closed: out of the probe; the others are drawn again
    /// if it was one.
    pub fn closed(&mut self, conn: ConnectionId) {
        self.conns.remove(&conn);
        self.probed.retain(|c| *c != conn);
        self.fast.remove(&conn);
        if self.others.contains(&conn) {
            self.others.retain(|c| *c != conn);
            self.drawn_at = None;
        }
        if let Some(tor) = &mut self.tor {
            tor.probed.retain(|c| *c != conn);
        }
    }

    /// The host sent lower-ranked bytes to `peer` at `now`.
    pub fn carried(&mut self, peer: PeerId, now: Instant) {
        self.active = self.active.max(Some(now));
        self.carried.insert(peer, now);
        if let Some(tor) = &mut self.tor {
            // Sends noted by another task may come a little out of order.
            match tor.sends.back().copied() {
                Some((start, end)) if now <= end + SEND_GAP && now + SEND_GAP >= start => {
                    if let Some(last) = tor.sends.back_mut() {
                        *last = (start.min(now), end.max(now));
                    }
                }
                Some((start, _)) if now < start => {
                    let i = tor.sends.partition_point(|(s, _)| *s <= now);
                    tor.sends.insert(i, (now, now));
                }
                _ => tor.sends.push_back((now, now)),
            }
            while tor.sends.front().is_some_and(|(_, end)| now.saturating_duration_since(*end) > HISTORY) {
                tor.sends.pop_front();
            }
        }
    }

    /// Over Tor: the bytes the host has handed its transport in all
    /// (`wire`), and its lower-ranked bytes in all (`lower`), at `now`, in
    /// one measure ([`Probe::counted_wire`]). Nothing on clearnet.
    pub fn counted(&mut self, wire: u64, lower: u64, now: Instant) {
        self.counted_wire(wire, lower, lower, now);
    }

    /// Over Tor: the wire bytes the host has handed its transport in all
    /// (`wire`, whole cells over Tor), its lower-ranked bytes' wire bytes
    /// (`lower_wire`, each send's cells) and their data (`lower`), at
    /// `now`. The rate delivered and the other bytes are measured in wire
    /// bytes, then put in the budgets' bytes at what a byte of theirs cost
    /// on the wire. Nothing on clearnet.
    pub fn counted_wire(&mut self, wire: u64, lower_wire: u64, lower: u64, now: Instant) {
        let Some(tor) = &mut self.tor else { return };
        if tor.counts.back().is_some_and(|(t, ..)| *t >= now) {
            return;
        }
        tor.counts.push_back((now, wire, lower_wire, lower));
        let keep = HISTORY.max(tor.cfg.ceiling.others_over);
        while tor.counts.len() > 2 && tor.counts.get(1).is_some_and(|(t, ..)| now.saturating_duration_since(*t) > keep)
        {
            tor.counts.pop_front();
        }
    }

    /// A round trip `rtt` read on `conn` at `now`: its base and its delay.
    /// Whether the connection is probed. Every ping is a probe's here, as
    /// on clearnet; [`Probe::ping`] tells the two apart.
    pub fn rtt(&mut self, conn: ConnectionId, rtt: Duration, now: Instant) -> bool {
        self.ping(conn, rtt, true, now)
    }

    /// A ping's round trip `rtt` read on `conn` at `now`, `probe` if it was
    /// one of the probe's: its base and its delay. Whether the connection is
    /// probed (a reading to publish). On clearnet every ping is a reading,
    /// as stage 1 had it; over Tor every ping feeds the base and only a
    /// probe's is a reading.
    pub fn ping(&mut self, conn: ConnectionId, rtt: Duration, probe: bool, now: Instant) -> bool {
        self.reading(conn, rtt, probe, false, now)
    }

    /// A probe on `conn` ran out of time `timeout` after it was written, at
    /// `now`: on clearnet a reading of that round trip, as stage 1 had it;
    /// over Tor a reading at least that late, which no rate is measured
    /// from (a run of them shows no growth).
    pub fn timed_out(&mut self, conn: ConnectionId, timeout: Duration, now: Instant) -> bool {
        self.reading(conn, timeout, true, true, now)
    }

    fn reading(&mut self, conn: ConnectionId, rtt: Duration, probe: bool, timed_out: bool, now: Instant) -> bool {
        let (window, bucket) = (self.cfg.base_window, self.cfg.bucket);
        let Some(c) = self.conns.get_mut(&conn) else { return false };
        match c.buckets.back_mut() {
            Some((start, least)) if now.saturating_duration_since(*start) < bucket => *least = (*least).min(rtt),
            _ => c.buckets.push_back((now, rtt)),
        }
        while c.buckets.front().is_some_and(|(start, _)| now.saturating_duration_since(*start) >= window + bucket) {
            c.buckets.pop_front();
        }
        let base = c.buckets.iter().map(|(_, least)| *least).min().unwrap_or(rtt);
        c.base = Some(base);
        let Some(tor) = &mut self.tor else {
            c.last = Some((now, rtt.saturating_sub(base)));
            c.asked = None;
            if self.probed.contains(&conn) {
                self.seq += 1;
                return true;
            }
            return false;
        };
        if !probe {
            // A probe asked while this ping was out goes after it (the
            // pinger sends one at a time): its age counts from now.
            if c.tor_asked.is_some_and(|asked| asked < now) {
                c.tor_asked = Some(now);
            }
            return false;
        }
        if c.tor_asked.take().is_none() {
            return false;
        }
        c.tor_heard = Some(now);
        c.tor_lost = 0;
        let sent = now.checked_sub(rtt).unwrap_or(now);
        let counted = !tor.cfg.sent_before || sent_within(&tor.sends, sent.checked_sub(rtt).unwrap_or(sent), sent);
        c.tor.push_back(TorReading { sent, delay: rtt.saturating_sub(base), counted, timed_out });
        while c.tor.len() > TOR_READINGS_KEPT {
            c.tor.pop_front();
        }
        if !tor.probed.contains(&conn) {
            return false;
        }
        self.seq += 1;
        self.tor_step(true, now);
        true
    }

    /// A probe on `conn` failed with no reading (its stream failed): over
    /// Tor, it is no longer out, and a second in a row takes the connection
    /// out of the probe.
    pub fn lost(&mut self, conn: ConnectionId) {
        if self.tor.is_some() {
            if let Some(c) = self.conns.get_mut(&conn) {
                c.tor_asked = None;
                c.tor_lost += 1;
            }
        }
    }

    /// `conn`'s peer doesn't speak the ping protocol: over Tor, it is never
    /// probed.
    pub fn unsupported(&mut self, conn: ConnectionId, now: Instant) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.tor_shunned = Some(now + Duration::from_secs(10 * 365 * 24 * 3600));
        }
    }

    fn next(&mut self) -> u64 {
        // xorshift64*: draws, not secrets.
        self.rand ^= self.rand >> 12;
        self.rand ^= self.rand << 25;
        self.rand ^= self.rand >> 27;
        self.rand.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    fn recent(&self, peer: &PeerId, now: Instant) -> bool {
        self.carried.get(peer).is_some_and(|t| now.saturating_duration_since(*t) <= self.cfg.active_for)
    }

    /// What a probe out on `c` says at `now`: its age less the base.
    fn in_flight(c: &Conn, now: Instant) -> Option<Duration> {
        Some(now.saturating_duration_since(c.asked?).saturating_sub(c.base?))
    }

    /// `c`'s delay at `now`: its latest reading, fresh or not, or more if a
    /// probe out says so.
    fn latest(c: &Conn, now: Instant) -> Option<Duration> {
        c.last.map(|(_, d)| d).max(Self::in_flight(c, now))
    }

    /// Whether `c` reads over [`ProbeConfig::keep_over`] at `now`.
    fn over(&self, c: &Conn, now: Instant) -> bool {
        Self::latest(c, now).is_some_and(|d| d > self.cfg.keep_over)
    }

    /// The connections to ping now, the host's daily-vote mesh being
    /// `mesh`: none unless lower-ranked bytes went within
    /// [`ProbeConfig::active_for`]. Each probed connection is pinged when
    /// its interval is up; its bytes are counted.
    pub fn due(&mut self, now: Instant, mesh: &HashSet<PeerId>) -> Vec<(PeerId, ConnectionId)> {
        if self.tor.is_some() {
            return self.tor_due(now, mesh);
        }
        // A probed connection over the target keeps the probe running.
        let held = self.probed.iter().filter_map(|id| self.conns.get(id)).any(|c| self.over(c, now));
        if !held && self.active.is_none_or(|a| now.saturating_duration_since(a) > self.cfg.active_for) {
            self.probed.clear();
            self.fast.clear();
            return Vec::new();
        }
        let delay = |c: &Conn| Self::latest(c, now).unwrap_or(Duration::ZERO);
        let mut pool: Vec<(ConnectionId, &Conn)> =
            self.conns.iter().filter(|(_, c)| c.clearnet && mesh.contains(&c.peer)).map(|(id, c)| (*id, c)).collect();
        pool.sort_by_key(|(id, _)| format!("{id:?}"));
        // The connections that carried lower-ranked bytes, and those still
        // over the target, the most delayed first.
        let mut carrying: Vec<(ConnectionId, Duration)> = pool
            .iter()
            .filter(|(_, c)| self.recent(&c.peer, now) || self.over(c, now))
            .map(|(id, c)| (*id, delay(c)))
            .collect();
        carrying.sort_by_key(|(_, d)| std::cmp::Reverse(*d));
        carrying.truncate(self.cfg.connections);
        let fast: HashSet<ConnectionId> = carrying.iter().take(self.cfg.fast).map(|(id, _)| *id).collect();
        self.promotions += fast.iter().filter(|c| !self.fast.contains(c) && self.probed.contains(c)).count() as u64;
        // The others, for the host's reading: drawn again when due.
        let idle: Vec<ConnectionId> =
            pool.iter().filter(|(id, _)| !carrying.iter().any(|(c, _)| c == id)).map(|(id, _)| *id).collect();
        let stale = self.drawn_at.is_none_or(|d| now.saturating_duration_since(d) >= self.cfg.redraw_every);
        if stale || self.others.iter().any(|c| !idle.contains(c)) {
            let mut from = idle;
            self.others.clear();
            while self.others.len() < self.cfg.others && !from.is_empty() {
                let i = (self.next() % from.len() as u64) as usize;
                self.others.push(from.swap_remove(i));
            }
            self.drawn_at = Some(now);
        }
        let room = self.cfg.connections.saturating_sub(carrying.len());
        let mut probed: Vec<ConnectionId> = carrying.iter().map(|(id, _)| *id).collect();
        probed.extend(self.others.iter().take(room).copied());
        self.young = probed
            .iter()
            .filter(|c| {
                self.conns.get(c).is_some_and(|x| now.saturating_duration_since(x.opened) >= self.cfg.old_after)
            })
            .count()
            < 2;
        let mut due = Vec::new();
        for id in &probed {
            let interval = if fast.contains(id) { self.cfg.every } else { self.cfg.slow_every };
            let Some(c) = self.conns.get_mut(id) else { continue };
            // A connection newly fast goes at once.
            let next = c.next.filter(|_| self.fast.contains(id) || !fast.contains(id));
            if next.is_none_or(|t| t <= now) {
                c.next = Some(now + interval);
                c.asked = c.asked.or(Some(now));
                due.push((c.peer, *id));
                self.probe_bytes += PROBE_WIRE_BYTES;
            }
        }
        for id in self.probed.iter().filter(|c| !probed.contains(c)) {
            if let Some(c) = self.conns.get_mut(id) {
                c.next = None;
            }
        }
        self.probed = probed;
        self.fast = fast;
        due
    }

    /// [`Probe::due`] over Tor: while lower-ranked bytes went within
    /// [`TorProbe::active_for`], as many as [`TorProbe::busy_for`] asks,
    /// [`TorProbe::connections`] mesh
    /// connections, one per peer, those older than the base window first,
    /// each every [`TorProbe::every`], one probe out at a time as the pinger
    /// sends them; then the ceiling's step. A probed connection silent for
    /// [`TOR_SILENT`], or with 2 probes lost in a row, is left out for
    /// [`TOR_SHUNNED_FOR`] and another drawn.
    fn tor_due(&mut self, now: Instant, mesh: &HashSet<PeerId>) -> Vec<(PeerId, ConnectionId)> {
        let Some(tor) = self.tor.as_mut() else { return Vec::new() };
        let cfg = tor.cfg;
        let busy = past_floors(tor, now);
        tor.busy = busy;
        let mut probed = std::mem::take(&mut tor.probed);
        let active = busy && self.active.is_some_and(|a| now.saturating_duration_since(a) <= cfg.active_for);
        let silent =
            |c: &Conn| c.tor_lost >= 2 || c.tor_heard.is_some_and(|h| now.saturating_duration_since(h) > TOR_SILENT);
        // Out of the probe: all of it while idle, else those out of the mesh
        // and those gone silent.
        let (keep, gone): (Vec<ConnectionId>, Vec<ConnectionId>) = probed
            .drain(..)
            .partition(|id| active && self.conns.get(id).is_some_and(|c| mesh.contains(&c.peer) && !silent(c)));
        for id in gone {
            if let Some(c) = self.conns.get_mut(&id) {
                if active && silent(c) {
                    c.tor_shunned = c.tor_shunned.max(Some(now + TOR_SHUNNED_FOR));
                }
                c.tor.clear();
                c.tor_asked = None;
                c.tor_heard = None;
                c.tor_lost = 0;
                c.next = None;
            }
        }
        if !active {
            // Idle: a standing spell ends, its queue drained with its bytes,
            // and the ceiling's clock steps on (`Ceiling::idle`).
            if let Some(tor) = self.tor.as_mut() {
                tor.ceiling.idle(now);
            }
            return Vec::new();
        }
        // Active: the clock each round too, readings or none, so a stretch
        // with no reading (no probed connection) steps a minute at a time.
        if let Some(tor) = self.tor.as_mut() {
            tor.ceiling.tick(now);
        }
        probed = keep;
        let old_after = self.cfg.old_after;
        let old = move |c: &Conn| now.saturating_duration_since(c.opened) >= old_after;
        if probed.len() < cfg.connections {
            let taken: HashSet<PeerId> = probed.iter().filter_map(|id| self.conns.get(id)).map(|c| c.peer).collect();
            // Those older than the base window first, and of them those that
            // carried lower-ranked bytes within the second: on a link that
            // queues each connection apart, the queue shows on those.
            let mut pool: Vec<(ConnectionId, PeerId, u8)> = self
                .conns
                .iter()
                .filter(|(id, c)| {
                    mesh.contains(&c.peer)
                        && !taken.contains(&c.peer)
                        && !probed.contains(id)
                        && c.tor_shunned.is_none_or(|until| now >= until)
                })
                .map(|(id, c)| (*id, c.peer, 2 * u8::from(old(c)) + u8::from(self.recent(&c.peer, now))))
                .collect();
            pool.sort_by_key(|(id, ..)| format!("{id:?}"));
            while probed.len() < cfg.connections && !pool.is_empty() {
                let best = pool.iter().map(|(.., rank)| *rank).max().unwrap_or(0);
                let from: Vec<usize> = (0..pool.len()).filter(|i| pool[*i].2 == best).collect();
                let i = from[(self.next() % from.len() as u64) as usize];
                let (id, peer, _) = pool.swap_remove(i);
                probed.push(id);
                pool.retain(|(_, p, _)| *p != peer);
                if let Some(c) = self.conns.get_mut(&id) {
                    c.tor_heard = Some(now);
                }
            }
        }
        self.young = probed.iter().filter(|id| self.conns.get(id).is_some_and(old)).count() < 2;
        let mut due = Vec::new();
        for id in &probed {
            let Some(c) = self.conns.get_mut(id) else { continue };
            // One out at a time: the pinger sends one ping at a time on a
            // connection and folds asks made meanwhile into one.
            if c.tor_asked.is_none() && c.next.is_none_or(|t| t <= now) {
                c.next = Some(now + cfg.every);
                c.tor_asked = Some(now);
                due.push((c.peer, *id));
                self.probe_bytes += TOR_PROBE_WIRE_BYTES;
            }
        }
        if let Some(tor) = self.tor.as_mut() {
            tor.probed = probed;
        }
        self.tor_step(false, now);
        due
    }

    /// Over Tor: `c`'s delay at `now`, the least of its window, a reading
    /// with no lower-ranked bytes sent before it reading as none; a probe
    /// out longer than its base and the target, with bytes sent before it,
    /// in place of the window's oldest. `None` until the window is full.
    fn tor_window(tor: &Tor, c: &Conn, now: Instant) -> Option<Duration> {
        let k = tor.cfg.window.max(1);
        let mut window: Vec<Duration> =
            c.tor.iter().rev().take(k).map(|r| if r.counted { r.delay } else { Duration::ZERO }).collect();
        if let (Some(asked), Some(base)) = (c.tor_asked, c.base) {
            let age = now.saturating_duration_since(asked);
            let late = age.saturating_sub(base);
            let sent = !tor.cfg.sent_before || sent_within(&tor.sends, asked.checked_sub(age).unwrap_or(asked), asked);
            if late > tor.cfg.target && sent {
                window.truncate(k - 1);
                window.push(late);
            }
        }
        (window.len() == k).then(|| window.into_iter().min().unwrap_or_default())
    }

    /// Over Tor: the host's delay at `now`, the least of the probed
    /// connections' windows; `None` until [`TOR_READ_FROM`] of them (or
    /// all, if fewer are probed) have a full one. A connection without one
    /// yet, just drawn, holds no reading back.
    fn tor_delay(&self, now: Instant) -> Option<Duration> {
        let tor = self.tor.as_ref()?;
        let windows: Vec<Duration> =
            tor.probed.iter().filter_map(|id| Self::tor_window(tor, self.conns.get(id)?, now)).collect();
        let need = TOR_READ_FROM.min(tor.probed.len()).max(1);
        (windows.len() >= need).then(|| windows.into_iter().min().unwrap_or_default())
    }

    /// Over Tor, while a queue stands: the rate the uplink delivered. On
    /// each probed connection, over its latest run of counted readings over
    /// the target, the bytes the host handed its transport between the
    /// run's first probe and its last, over the time between them plus the
    /// delay's growth (the bytes handed down less the queue's growth); the
    /// median over the connections. With what the host's bytes outside its
    /// budgets took over the span the median was read over, both in the
    /// budgets' bytes at what a lower-ranked byte cost on the wire then.
    fn tor_delivered(&self, now: Instant) -> Option<Delivered> {
        let tor = self.tor.as_ref()?;
        // Each connection's rate, and the span it was read over.
        let mut rates: Vec<(f64, Instant, Instant)> = Vec::new();
        for c in tor.probed.iter().filter_map(|id| self.conns.get(id)) {
            // The run: the latest readings in a row with a queue under them
            // (a quarter of the target), the latest over the target, so the
            // queue never emptied between its first and its last.
            let run: Vec<&TorReading> =
                c.tor.iter().rev().take_while(|r| r.counted && !r.timed_out && r.delay >= tor.cfg.target / 4).collect();
            let (Some(last), Some(first)) = (run.first(), run.last()) else { continue };
            if last.delay <= tor.cfg.target {
                continue;
            }
            let span = last.sent.saturating_duration_since(first.sent).as_secs_f64();
            if span < tor.cfg.every.as_secs_f64() / 2.0 {
                continue;
            }
            let (Some(w1), Some(w0)) = (count_at(&tor.counts, last.sent, 1), count_at(&tor.counts, first.sent, 1))
            else {
                continue;
            };
            let time = span + last.delay.as_secs_f64() - first.delay.as_secs_f64();
            // Nothing handed down, or a queue that shrank by most of the
            // span: no rate to read.
            if w1 <= w0 || time < span / 4.0 {
                continue;
            }
            rates.push(((w1 - w0) / time, first.sent, last.sent));
        }
        rates.sort_by(|a, b| a.0.total_cmp(&b.0));
        let n = rates.len();
        if n == 0 {
            return None;
        }
        let rate = if n.is_multiple_of(2) { (rates[n / 2 - 1].0 + rates[n / 2].0) / 2.0 } else { rates[n / 2].0 };
        // The other bytes and what a lower-ranked byte cost on the wire,
        // over the span the (upper) median rate was read over: what the host
        // sends while the queue stands, not a quiet past's average (a burst
        // of votes after a quiet hour would read low over 30 s, and the cut
        // land too high). In the budgets' bytes at that cost.
        let (_, from, to) = rates[n / 2];
        let per = wire_per_byte(&tor.counts, from, to);
        let _ = now;
        Some(Delivered { rate: rate / per, others: others(&tor.counts, from, to) / per, wire: rate })
    }

    /// Over Tor, the ceiling's step at `now` (`completed`: a probe reading
    /// came back): a host delay over the target is a standing queue, its
    /// rate measured on each reading that comes back; one under it, newly
    /// read, a prompt reading.
    fn tor_step(&mut self, completed: bool, now: Instant) {
        let Some(delay) = self.tor_delay(now) else { return };
        let Some(target) = self.tor.as_ref().map(|t| t.cfg.target) else { return };
        if delay > target {
            let delivered = if completed { self.tor_delivered(now) } else { None };
            if let Some(tor) = self.tor.as_mut() {
                tor.ceiling.standing(delivered, now);
            }
        } else if completed {
            // Quiet: no queue under the reading, as for the rate's run.
            let under = Under { young: self.young, clean: self.clean_under(target, now), quiet: delay < target / 4 };
            if let Some(tor) = self.tor.as_mut() {
                tor.ceiling.prompt(under, now);
            }
        }
    }

    /// Over Tor: at least 2 probed connections opened before the standing
    /// spell's first reading read under `target` at `now`. Their bases
    /// predate the spell's queue, so a young host's reading may end it.
    fn clean_under(&self, target: Duration, now: Instant) -> bool {
        let Some(tor) = self.tor.as_ref() else { return false };
        let Some(since) = tor.ceiling.spell_since() else { return false };
        tor.probed
            .iter()
            .filter_map(|id| self.conns.get(id))
            .filter(|c| c.opened < since && Self::tor_window(tor, c, now).is_some_and(|d| d <= target))
            .count()
            >= 2
    }

    /// What the probe reads at `now`: readings within
    /// [`ProbeConfig::fresh_for`] count, and each probe out reads at least
    /// its age less the base. Over Tor, the host's delay, the ceiling and
    /// its caps, and no clearnet reading.
    pub fn view(&self, now: Instant) -> DelayView {
        if let Some(tor) = &self.tor {
            return DelayView {
                host: None,
                young: self.young,
                peers: BTreeMap::new(),
                fast: BTreeSet::new(),
                promotions: 0,
                probe_bytes: self.probe_bytes,
                seq: self.seq,
                caps: tor.ceiling.caps(),
                tor: Some(TorView {
                    delay: self.tor_delay(now),
                    probed: tor.probed.len(),
                    ceiling: tor.ceiling.view(),
                }),
            };
        }
        let fresh = |c: &Conn| {
            let read = c.last.filter(|(at, _)| now.saturating_duration_since(*at) <= self.cfg.fresh_for);
            read.map(|(_, d)| d).max(Self::in_flight(c, now))
        };
        let mut peers = BTreeMap::new();
        let mut host: Option<Duration> = None;
        for c in self.probed.iter().filter_map(|id| self.conns.get(id)) {
            if let Some(d) = fresh(c) {
                host = Some(host.map_or(d, |h| h.min(d)));
                peers.insert(c.peer, d);
            }
        }
        let fast = self.fast.iter().filter_map(|id| self.conns.get(id)).map(|c| c.peer).collect();
        DelayView {
            host,
            young: self.young,
            peers,
            fast,
            promotions: self.promotions,
            probe_bytes: self.probe_bytes,
            seq: self.seq,
            caps: None,
            tor: None,
        }
    }
}

/// Whether a span of `sends` meets the time from `from` to `to`.
fn sent_within(sends: &VecDeque<(Instant, Instant)>, from: Instant, to: Instant) -> bool {
    sends.iter().any(|(start, end)| *end >= from && *start <= to)
}

/// Over Tor, at `now`: whether the host's lower-ranked bytes, as data, of
/// the last [`TorProbe::active_for`] reach what its budgets' floors
/// together send in [`TorProbe::busy_for`] (the module's "When the probe
/// runs over Tor"); once they have, until they fall below half of it.
/// Always with a `busy_for` of zero, or no floors. Counted from the host's
/// first count while it has none from that far back.
///
/// The half: a ceiling that holds the budgets at their floors leaves the
/// bytes of the last 10 s at about the floors' share, just over or under
/// it. Stopping the probe there would end the standing spell and step the
/// ceiling up (`Ceiling::idle`), and the next burst would start it again;
/// under half, the host sends less than its floors and nothing a cut holds
/// back.
fn past_floors(tor: &Tor, now: Instant) -> bool {
    let cfg = tor.cfg;
    let floors = tor.ceiling.rates().floors();
    if cfg.busy_for.is_zero() || floors <= 0.0 {
        return true;
    }
    let Some(latest) = tor.counts.back() else { return false };
    let since = now.checked_sub(cfg.active_for).and_then(|t| count_at(&tor.counts, t, 3));
    let first = since.or_else(|| tor.counts.front().map(|c| c.3 as f64)).unwrap_or(0.0);
    let share = floors * cfg.busy_for.as_secs_f64();
    latest.3 as f64 - first >= if tor.busy { share / 2.0 } else { share }
}

/// A count (`field` 1 the transport's and 2 the lower-ranked, in wire
/// bytes; 3 the lower-ranked as data) at `t`, read
/// between the two counts around it; for a `t` after the latest count,
/// that one. At a run's end that errs low by at most one count's span
/// (250 ms of bytes), so the rate reads low and the cut errs safe.
fn count_at(counts: &VecDeque<Counts>, t: Instant, field: usize) -> Option<f64> {
    let get = |c: &Counts| match field {
        1 => c.1 as f64,
        2 => c.2 as f64,
        _ => c.3 as f64,
    };
    let after = counts.iter().position(|c| c.0 >= t);
    match after {
        None => counts.back().map(get),
        Some(0) => (counts.front()?.0 == t).then(|| get(&counts[0])),
        Some(i) => {
            let (a, b) = (&counts[i - 1], &counts[i]);
            let span = b.0.saturating_duration_since(a.0).as_secs_f64();
            let part = if span > 0.0 { t.saturating_duration_since(a.0).as_secs_f64() / span } else { 1.0 };
            Some(get(a) + (get(b) - get(a)) * part)
        }
    }
}

/// What a lower-ranked byte cost on the wire between `from` and `to`:
/// their wire bytes over their data. With none sent then, the latest cost
/// the counts kept show (their whole span); with none in that either, a
/// full cell's, [`CELL`] over [`CELL_DATA`], the least a byte costs over
/// Tor. At least 1.
fn wire_per_byte(counts: &VecDeque<Counts>, from: Instant, to: Instant) -> f64 {
    let between = |from: Instant, to: Instant| {
        let (w0, w1) = (count_at(counts, from, 2)?, count_at(counts, to, 2)?);
        let (d0, d1) = (count_at(counts, from, 3)?, count_at(counts, to, 3)?);
        (d1 > d0).then(|| ((w1 - w0) / (d1 - d0)).max(1.0))
    };
    let kept = || between(counts.front()?.0, counts.back()?.0);
    between(from, to).or_else(kept).unwrap_or(CELL as f64 / CELL_DATA as f64)
}

/// What the host's bytes outside its lower-ranked budgets took a second
/// between `from` and `to`, in wire bytes: the transport's bytes less the
/// lower-ranked ones.
fn others(counts: &VecDeque<Counts>, from: Instant, to: Instant) -> f64 {
    let span = to.saturating_duration_since(from).as_secs_f64();
    let (Some(a0), Some(a1), Some(l0), Some(l1)) =
        (count_at(counts, from, 1), count_at(counts, to, 1), count_at(counts, from, 2), count_at(counts, to, 2))
    else {
        return 0.0;
    };
    if span <= 0.0 {
        return 0.0;
    }
    (((a1 - a0) - (l1 - l0)) / span).max(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(i: usize) -> ConnectionId {
        ConnectionId::new_unchecked(i)
    }

    fn cfg() -> ProbeConfig {
        ProbeConfig {
            base_window: Duration::from_secs(10),
            old_after: Duration::from_secs(10),
            bucket: Duration::from_secs(1),
            ..ProbeConfig::default()
        }
    }

    const MS: Duration = Duration::from_millis(1);

    /// A connection's delay is its round trip less the least of the base
    /// window, bucket by bucket: a higher round trip later reads as delay,
    /// an old low one ages out.
    #[test]
    fn a_connection_reads_its_round_trip_less_its_base() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 1);
        p.opened(conn(1), PeerId::random(), true, t0);
        p.rtt(conn(1), 50 * MS, t0);
        p.rtt(conn(1), 250 * MS, t0 + Duration::from_secs(2));
        assert_eq!(p.conns[&conn(1)].last.unwrap().1, 200 * MS);
        p.rtt(conn(1), 260 * MS, t0 + Duration::from_secs(12));
        assert_eq!(p.conns[&conn(1)].last.unwrap().1, 10 * MS, "the 50 ms bucket aged out");
    }

    /// Only clearnet connections of the votes mesh are probed, and only
    /// while lower-ranked bytes went within the second. Askers outside the
    /// mesh, however many, are never probed, so they can't choose the set.
    #[test]
    fn only_mesh_connections_on_clearnet_are_probed() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 7);
        let mesh_peers: Vec<PeerId> = (0..3).map(|_| PeerId::random()).collect();
        p.opened(conn(0), mesh_peers[0], false, t0);
        p.opened(conn(1), mesh_peers[1], true, t0);
        p.opened(conn(2), mesh_peers[2], true, t0);
        let mesh: HashSet<PeerId> = mesh_peers.iter().copied().collect();
        for i in 3..40 {
            let asker = PeerId::random();
            p.opened(conn(i), asker, true, t0);
            p.carried(asker, t0);
        }
        assert!(Probe::new(cfg(), 1).due(t0, &mesh).is_empty(), "no lower-ranked bytes");
        let due = p.due(t0, &mesh);
        let ids: HashSet<ConnectionId> = due.iter().map(|(_, c)| *c).collect();
        assert_eq!(ids, [conn(1), conn(2)].into_iter().collect(), "the mesh's clearnet ones, as others");
        assert!(p.view(t0).young, "all younger than the base window");
        assert!(p.due(t0 + Duration::from_secs(2), &mesh).is_empty(), "idle for 2 s");
    }

    /// Mesh connections that carried lower-ranked bytes come first: the 4
    /// most delayed fast, every 250 ms, the rest every second, 12 at most
    /// with the others; one that becomes one of the 4 most delayed is
    /// promoted and pinged at once.
    #[test]
    fn the_most_delayed_carriers_are_pinged_fast() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 9);
        let peers: Vec<PeerId> = (0..16).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            p.opened(conn(i), *peer, true, t0);
        }
        let mesh: HashSet<PeerId> = peers.iter().copied().collect();
        // 8 carry answers, with delays rising by index.
        for (i, peer) in peers.iter().enumerate().take(8) {
            p.carried(*peer, t0);
            p.rtt(conn(i), MS, t0);
            p.rtt(conn(i), MS + (i as u32 * 20) * MS, t0 + 10 * MS);
        }
        let due = p.due(t0 + 20 * MS, &mesh);
        assert_eq!(due.len(), 12, "8 carriers and 4 others");
        let fast = p.view(t0 + 20 * MS).fast;
        assert_eq!(fast, peers[4..8].iter().copied().collect(), "the 4 most delayed");
        // Their echoes come back at the same delays.
        for i in 0..8 {
            p.rtt(conn(i), MS + (i as u32 * 20) * MS, t0 + 30 * MS);
        }
        // 250 ms on: only the fast are due again.
        let t1 = t0 + 270 * MS;
        for peer in &peers[..8] {
            p.carried(*peer, t1);
        }
        let again: BTreeSet<PeerId> = p.due(t1, &mesh).into_iter().map(|(peer, _)| peer).collect();
        assert_eq!(again, fast);
        // Peer 0 now the most delayed: promoted, pinged at once.
        p.rtt(conn(0), Duration::from_secs(1), t1 + 10 * MS);
        let t2 = t1 + 20 * MS;
        let due: Vec<PeerId> = p.due(t2, &mesh).into_iter().map(|(peer, _)| peer).collect();
        assert!(due.contains(&peers[0]), "{due:?}");
        assert_eq!(p.view(t2).promotions, 1);
        assert_eq!(p.view(t2).probe_bytes, (12 + 4 + 1) * PROBE_WIRE_BYTES);
        // A second after the first round the slow carriers are due again.
        let t3 = t0 + 1_030 * MS;
        for peer in &peers[..8] {
            p.carried(*peer, t3);
        }
        let slow: BTreeSet<PeerId> = p.due(t3, &mesh).into_iter().map(|(peer, _)| peer).collect();
        assert!(peers[1..4].iter().all(|peer| slow.contains(peer)), "the slow carriers every second: {slow:?}");
    }

    /// The host's delay is the least of the probed connections' fresh
    /// readings; each probed peer's own goes with it; a stale one doesn't
    /// count.
    #[test]
    fn the_hosts_delay_is_the_least_of_the_probed() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 5);
        let (a, b) = (PeerId::random(), PeerId::random());
        p.opened(conn(1), a, true, t0);
        p.opened(conn(2), b, true, t0);
        p.carried(a, t0);
        p.due(t0, &[a, b].into_iter().collect());
        p.rtt(conn(1), 20 * MS, t0);
        p.rtt(conn(2), 20 * MS, t0);
        let t = t0 + 500 * MS;
        assert!(p.rtt(conn(1), 320 * MS, t));
        p.rtt(conn(2), 120 * MS, t);
        let v = p.view(t);
        assert_eq!(v.host, Some(100 * MS));
        assert_eq!(v.peers[&a], 300 * MS);
        assert_eq!(p.view(t + Duration::from_secs(2)).host, None, "stale");
    }

    /// A probe out reads at least its age less the base, before it comes
    /// back and after its connection's last reading goes stale; its
    /// reading replaces that.
    #[test]
    fn a_probe_in_flight_reads_at_least_its_age() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 6);
        let a = PeerId::random();
        p.opened(conn(1), a, true, t0);
        let mesh: HashSet<PeerId> = [a].into_iter().collect();
        p.carried(a, t0);
        assert_eq!(p.due(t0, &mesh).len(), 1);
        p.rtt(conn(1), 10 * MS, t0 + 10 * MS);
        let t1 = t0 + 260 * MS;
        p.carried(a, t1);
        assert_eq!(p.due(t1, &mesh).len(), 1, "asked again");
        assert_eq!(p.view(t1 + 600 * MS).peers[&a], 590 * MS, "its age less the base");
        assert_eq!(p.view(t1 + Duration::from_secs(3)).peers[&a], 2_990 * MS, "never stale while out");
        assert_eq!(p.view(t1 + Duration::from_secs(3)).host, Some(2_990 * MS));
        p.rtt(conn(1), 3_010 * MS, t1 + 3_010 * MS);
        assert_eq!(p.view(t1 + 3_100 * MS).peers[&a], 3_000 * MS, "the reading, once back");
    }

    /// A connection over the target stays probed after it stops carrying,
    /// and keeps the probe running, until it reads under.
    #[test]
    fn a_connection_over_the_target_stays_probed() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 7);
        let a = PeerId::random();
        p.opened(conn(1), a, true, t0);
        let mesh: HashSet<PeerId> = [a].into_iter().collect();
        p.carried(a, t0);
        p.due(t0, &mesh);
        p.rtt(conn(1), 10 * MS, t0 + 10 * MS);
        p.due(t0 + 300 * MS, &mesh);
        p.rtt(conn(1), 410 * MS, t0 + 700 * MS);
        // No carrying since t0: still probed, pinged fast.
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(p.due(t1, &mesh).len(), 1, "probed while over the target");
        assert!(p.view(t1).fast.contains(&a));
        p.rtt(conn(1), 20 * MS, t1 + 10 * MS);
        assert!(p.due(t1 + 300 * MS, &mesh).is_empty(), "under the target and not carrying: out");
    }

    /// Fewer than 2 probed connections older than `old_after`: young.
    #[test]
    fn a_reading_is_young_until_two_are_old() {
        let t0 = Instant::now();
        let mut p = Probe::new(cfg(), 2);
        let (a, b) = (PeerId::random(), PeerId::random());
        p.opened(conn(1), a, true, t0);
        p.opened(conn(2), b, true, t0 + Duration::from_secs(5));
        let mesh: HashSet<PeerId> = [a, b].into_iter().collect();
        p.carried(a, t0 + Duration::from_secs(11));
        p.due(t0 + Duration::from_secs(11), &mesh);
        assert!(p.view(t0 + Duration::from_secs(11)).young, "one old");
        p.carried(a, t0 + Duration::from_secs(16));
        p.due(t0 + Duration::from_secs(16), &mesh);
        assert!(!p.view(t0 + Duration::from_secs(16)).young, "two old");
    }

    // Over Tor.

    const S: Duration = Duration::from_secs(1);

    /// An onion host's budgets: the answers' 31,250 B/s (floor 9,300) and
    /// the chain's 20,000 (floor 2,500).
    fn onion() -> Rates {
        Rates {
            answers: Some(crate::ceiling::Share { configured: 31_250.0, floor: 9_300.0 }),
            chain: Some(crate::ceiling::Share { configured: 20_000.0, floor: 2_500.0 }),
            measured_upload: None,
        }
    }

    /// The default probe, connections old after 10 s.
    fn tor_cfg() -> ProbeConfig {
        ProbeConfig { old_after: Duration::from_secs(10), ..ProbeConfig::default() }
    }

    /// A Tor host's probe with 4 mesh peers, connections 1 to 4, opened at
    /// `t0` and each with a base of 500 ms from a ping that wasn't a probe.
    fn tor_host(t0: Instant) -> (Probe, Vec<PeerId>, HashSet<PeerId>) {
        let mut p = Probe::new(tor_cfg(), 11).over_tor(onion(), t0);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            p.opened(conn(i + 1), *peer, false, t0);
            p.ping(conn(i + 1), 500 * MS, false, t0 + S);
        }
        let mesh = peers.iter().copied().collect();
        (p, peers, mesh)
    }

    /// One probe round at `at` on every probed connection, each back after
    /// `rtt`, the host's transport having written `wire` bytes and its
    /// lower-ranked senders `lower` by `at` (and as much again a second
    /// later, the rate continuing).
    fn round(p: &mut Probe, mesh: &HashSet<PeerId>, at: Instant, rtt: Duration, wire: (u64, u64), lower: (u64, u64)) {
        p.counted(wire.0, lower.0, at);
        let due = p.due(at, mesh);
        assert_eq!(due.len(), 4, "every probed connection is due");
        let back = at + rtt;
        let part = rtt.as_secs_f64();
        p.counted(wire.0 + (wire.1 as f64 * part) as u64, lower.0 + (lower.1 as f64 * part) as u64, back);
        for (_, c) in due {
            p.ping(c, rtt, true, back);
        }
    }

    /// Over Tor, 4 of the daily-vote mesh's connections are probed, one per
    /// peer, those older than the base window first, each every 2 s, while
    /// lower-ranked bytes went within 10 s; a Tor cell's bytes each. No
    /// connection outside the mesh, and no clearnet reading.
    #[test]
    fn over_tor_four_mesh_connections_are_probed_every_two_seconds() {
        let t0 = Instant::now();
        let mut p = Probe::new(tor_cfg(), 3).over_tor(onion(), t0);
        let peers: Vec<PeerId> = (0..6).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            // Peers 4 and 5 connect 15 s in: young at 20 s.
            p.opened(conn(i), *peer, false, if i < 4 { t0 } else { t0 + 15 * S });
        }
        // A second connection to peer 0, and an asker outside the mesh.
        p.opened(conn(10), peers[0], false, t0);
        let asker = PeerId::random();
        p.opened(conn(11), asker, false, t0);
        let mesh: HashSet<PeerId> = peers.iter().copied().collect();
        let t1 = t0 + 20 * S;
        assert!(p.due(t1, &mesh).is_empty(), "no lower-ranked bytes yet");
        p.carried(asker, t1);
        let due = p.due(t1, &mesh);
        let probed: HashSet<PeerId> = due.iter().map(|(peer, _)| *peer).collect();
        assert_eq!(due.len(), 4);
        assert_eq!(probed, peers[..4].iter().copied().collect(), "the old ones, one connection each");
        assert!(!p.view(t1).young);
        for (_, c) in &due {
            p.ping(*c, 500 * MS, true, t1 + 500 * MS);
        }
        assert!(p.due(t1 + S, &mesh).is_empty(), "every 2 s");
        let again = p.due(t1 + 2 * S, &mesh);
        assert_eq!(again.len(), 4);
        for (_, c) in &again {
            p.ping(*c, 500 * MS, true, t1 + 2_500 * MS);
        }
        let v = p.view(t1 + 2 * S);
        assert_eq!(v.probe_bytes, 8 * TOR_PROBE_WIRE_BYTES);
        assert!(v.host.is_none() && v.peers.is_empty() && v.fast.is_empty(), "no clearnet reading over Tor");
        assert_eq!(v.tor.map(|t| t.probed), Some(4));
        // A probed connection closes: a young one takes its place.
        let gone = due.iter().find(|(peer, _)| *peer == peers[1]).unwrap().1;
        p.closed(gone);
        let again: HashSet<PeerId> = p.due(t1 + 4 * S, &mesh).into_iter().map(|(peer, _)| peer).collect();
        assert_eq!(again.len(), 4);
        assert!(again.contains(&peers[4]) || again.contains(&peers[5]), "{again:?}");
        // 10 s with no lower-ranked bytes: no probe.
        assert!(p.due(t1 + 11 * S, &mesh).is_empty());
        assert_eq!(p.view(t1 + 11 * S).tor.map(|t| t.probed), Some(0));
        // Of 8 old mesh connections, the 2 that carried lower-ranked bytes
        // within the second are among the 4 drawn, whatever the draw.
        for seed in 0..20 {
            let mut p = Probe::new(tor_cfg(), seed).over_tor(onion(), t0);
            let peers: Vec<PeerId> = (0..8).map(|_| PeerId::random()).collect();
            for (i, peer) in peers.iter().enumerate() {
                p.opened(conn(i), *peer, false, t0);
            }
            p.carried(peers[6], t1);
            p.carried(peers[7], t1);
            let mesh8: HashSet<PeerId> = peers.iter().copied().collect();
            let drawn: HashSet<PeerId> = p.due(t1, &mesh8).into_iter().map(|(x, _)| x).collect();
            assert_eq!(drawn.len(), 4);
            assert!(drawn.contains(&peers[6]) && drawn.contains(&peers[7]), "{seed}");
        }
    }

    /// A home's onion host's budgets: the answers' 1,600 B/s (floor 400,
    /// node-net's `HOME_ANSWERS`) and the chain's 20,000 (floor 2,500).
    fn home_onion() -> Rates {
        Rates {
            answers: Some(crate::ceiling::Share { configured: 1_600.0, floor: 400.0 }),
            chain: Some(crate::ceiling::Share { configured: 20_000.0, floor: 2_500.0 }),
            measured_upload: None,
        }
    }

    /// rc.27: a home's probe (`busy_for`, 5 s) starts only once its
    /// lower-ranked bytes of the last 10 s reach what its floors (2,900
    /// B/s) send in 5 s, 14,500 bytes, and then runs until they fall below
    /// half of that: below, it rests, as when no byte went; past it, it
    /// probes 4 connections every 2 s as before. With `busy_for` zero
    /// (until rc.26) any send starts it.
    #[test]
    fn over_tor_a_home_probes_only_past_its_floors_share() {
        assert_eq!(crate::provisional::HOME_TOR_PROBE_BUSY_FOR, 5 * S);
        assert_eq!(TorProbe::default().busy_for, Duration::ZERO, "the default: any send");
        let t0 = Instant::now();
        let t1 = t0 + 20 * S;
        let busy = TorProbe { busy_for: crate::provisional::HOME_TOR_PROBE_BUSY_FOR, ..TorProbe::default() };
        let start = |tor: TorProbe| {
            let mut p = Probe::new(ProbeConfig { tor, ..tor_cfg() }, 5).over_tor(home_onion(), t0);
            let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
            for (i, peer) in peers.iter().enumerate() {
                p.opened(conn(i), *peer, false, t0);
            }
            // Steady running: a block and the vote pieces, 10,000 bytes in
            // the last 10 s.
            p.counted(0, 0, t1 - 10 * S);
            p.carried(peers[0], t1);
            p.counted(12_500, 10_000, t1);
            let mesh: HashSet<PeerId> = peers.iter().copied().collect();
            (p, peers, mesh)
        };
        // Until rc.26: probed.
        let (mut old, _, mesh) = start(TorProbe::default());
        assert_eq!(old.due(t1, &mesh).len(), 4, "any send");
        // A home: under the floors' 14,500 bytes, it rests.
        let (mut p, peers, mesh) = start(busy);
        assert!(p.due(t1, &mesh).is_empty(), "10,000 bytes in 10 s: the probe rests");
        assert_eq!(p.view(t1).tor.map(|t| t.probed), Some(0));
        assert_eq!(p.view(t1).probe_bytes, 0);
        // A burst: 15,000 more within the second, 24,000 in the last 10 s.
        p.carried(peers[0], t1 + S);
        p.counted(30_000, 25_000, t1 + S);
        let due = p.due(t1 + S, &mesh);
        assert_eq!(due.len(), 4, "past the floors' share: 4 connections");
        for (_, c) in &due {
            p.ping(*c, 500 * MS, true, t1 + 1_500 * MS);
        }
        assert!(p.due(t1 + 2 * S, &mesh).is_empty(), "every 2 s");
        p.counted(30_000, 25_000, t1 + 3 * S);
        let again = p.due(t1 + 3 * S, &mesh);
        assert_eq!(again.len(), 4, "every 2 s, as before");
        for (_, c) in &again {
            p.ping(*c, 500 * MS, true, t1 + 3_500 * MS);
        }
        // Held at its floors after: 1,000 bytes a second, 10,000 in 10 s,
        // under the floors' share but over half of it. Once probing, it goes
        // on (a ceiling that holds the budgets at their floors keeps its
        // readings), where from rest 10,000 bytes didn't start it.
        let mut lower = 25_000;
        for k in 4..=15u32 {
            let at = t1 + k * S;
            lower += 1_000;
            p.carried(peers[0], at);
            p.counted(lower + 5_000, lower, at);
            let due = p.due(at, &mesh);
            if k % 2 == 1 {
                assert_eq!(due.len(), 4, "held at the floors, {k} s on: still probed");
                for (_, c) in &due {
                    p.ping(*c, 500 * MS, true, at + 500 * MS);
                }
            } else {
                assert!(due.is_empty(), "every 2 s");
            }
        }
        // A trickle after: 50 bytes 5 s on. Sent within 10 s, but 6 s on the
        // last 10 s hold 4,050 bytes, under half the share: it rests.
        p.carried(peers[0], t1 + 20 * S);
        p.counted(lower + 5_050, lower + 50, t1 + 20 * S);
        assert!(p.due(t1 + 21 * S, &mesh).is_empty(), "4,050 bytes in 10 s");
        assert_eq!(p.view(t1 + 21 * S).tor.map(|t| t.probed), Some(0));
        // And starts again only past the whole share: 10,000 more bytes, then
        // 15,000.
        p.carried(peers[0], t1 + 22 * S);
        p.counted(lower + 15_050, lower + 10_050, t1 + 22 * S);
        assert!(p.due(t1 + 22 * S, &mesh).is_empty(), "13,050 bytes in 10 s");
        p.counted(lower + 20_050, lower + 15_050, t1 + 23 * S);
        assert_eq!(p.due(t1 + 23 * S, &mesh).len(), 4, "17,050 bytes in 10 s");
    }

    /// Sent before (H6's rule): a reading over the target counts as
    /// queueing only if lower-ranked bytes went within its round trip
    /// before its probe went out; one with nothing sent before it reads as
    /// no delay, and the ceiling never moves. With bytes sent before each,
    /// two rounds over the target on every connection are a standing queue,
    /// and with no rate measured (no bytes counted here) the ceiling drops
    /// to the floors at once.
    #[test]
    fn a_rise_counts_only_after_lower_ranked_bytes() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        // Bytes 7 s before, keeping the probe on, but outside every round
        // trip: the rises read as nothing.
        let t = t0 + 20 * S;
        p.carried(asker, t - 7 * S);
        round(&mut p, &mesh, t, 1_500 * MS, (0, 0), (0, 0));
        round(&mut p, &mesh, t + 2 * S, 1_500 * MS, (0, 0), (0, 0));
        let v = p.view(t + 4 * S);
        assert_eq!(v.tor.unwrap().delay, Some(Duration::ZERO), "{v:?}");
        assert_eq!(v.caps, None);
        // Bytes within each round trip: 1 s over the base on every
        // connection, twice: a standing queue.
        p.carried(asker, t + 4 * S - 500 * MS);
        round(&mut p, &mesh, t + 4 * S, 1_500 * MS, (0, 0), (0, 0));
        assert_eq!(p.view(t + 6 * S).caps, None, "one round: the window isn't over yet");
        p.carried(asker, t + 6 * S - 500 * MS);
        round(&mut p, &mesh, t + 6 * S, 1_500 * MS, (0, 0), (0, 0));
        let v = p.view(t + 8 * S);
        assert_eq!(v.tor.unwrap().delay, Some(Duration::from_secs(1)));
        assert_eq!(v.caps.map(|c| c.ceiling), Some(11_800.0), "the floors, no rate measured: {v:?}");
        // Without the rule the first two rounds would have done it.
        let mut cfg = tor_cfg();
        cfg.tor.sent_before = false;
        let mut q = Probe::new(cfg, 11).over_tor(onion(), t0);
        for (i, peer) in mesh.iter().enumerate() {
            q.opened(conn(i + 1), *peer, false, t0);
            q.ping(conn(i + 1), 500 * MS, false, t0 + S);
        }
        q.carried(asker, t - 7 * S);
        round(&mut q, &mesh, t, 1_500 * MS, (0, 0), (0, 0));
        round(&mut q, &mesh, t + 2 * S, 1_500 * MS, (0, 0), (0, 0));
        assert!(q.view(t + 4 * S).caps.is_some(), "without the rule, a cut");
    }

    /// The host's delay is the least over the probed connections of each
    /// one's least of its last 2 readings: one connection under the target,
    /// or one round under it, and no queue stands.
    #[test]
    fn the_hosts_delay_is_the_least_of_the_windows() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        for i in 0..3u32 {
            p.carried(asker, t + i * 2 * S);
        }
        // Round 1 at 1 s over, round 2 at 0.2 s over, round 3 at 1 s over.
        round(&mut p, &mesh, t, 1_500 * MS, (0, 0), (0, 0));
        round(&mut p, &mesh, t + 2 * S, 700 * MS, (0, 0), (0, 0));
        assert_eq!(p.view(t + 3 * S).tor.unwrap().delay, Some(200 * MS));
        round(&mut p, &mesh, t + 4 * S, 1_500 * MS, (0, 0), (0, 0));
        assert_eq!(p.view(t + 6 * S).tor.unwrap().delay, Some(200 * MS), "the least of the last 2");
        assert_eq!(p.view(t + 6 * S).caps, None);
        // One connection reads under the target: the host reads its 0.1 s.
        p.carried(asker, t + 6 * S);
        p.counted(0, 0, t + 6 * S);
        let due = p.due(t + 6 * S, &mesh);
        for (i, (_, c)) in due.iter().enumerate() {
            let rtt = if i == 0 { 600 * MS } else { 1_500 * MS };
            p.ping(*c, rtt, true, t + 6 * S + rtt);
        }
        assert_eq!(p.view(t + 8 * S).tor.unwrap().delay, Some(100 * MS), "one connection under the target");
        assert_eq!(p.view(t + 8 * S).caps, None);
    }

    /// A probe out longer than its base and the target, with bytes sent
    /// before it, reads that late in place of the window's oldest reading:
    /// a deep queue is read before its probes come back.
    #[test]
    fn a_probe_out_reads_late_in_place_of_the_oldest() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        p.carried(asker, t);
        round(&mut p, &mesh, t, 1_500 * MS, (0, 0), (0, 0));
        p.carried(asker, t + 2 * S);
        round(&mut p, &mesh, t + 2 * S, 600 * MS, (0, 0), (0, 0));
        p.carried(asker, t + 4 * S);
        p.counted(0, 0, t + 4 * S);
        assert_eq!(p.due(t + 4 * S, &mesh).len(), 4);
        // 0.8 s out: 0.3 s past its base, under the target: the window.
        assert_eq!(p.view(t + 4 * S + 800 * MS).tor.unwrap().delay, Some(100 * MS));
        // 1.4 s out: 0.9 s past its base: in place of the 1 s reading.
        assert_eq!(p.view(t + 4 * S + 1_400 * MS).tor.unwrap().delay, Some(100 * MS), "least with the 0.1 s");
        // Those probes back at 1.5 s over; the next ones out long.
        let probed = p.tor.as_ref().unwrap().probed.clone();
        for c in probed {
            p.ping(c, 2_000 * MS, true, t + 6 * S);
        }
        p.carried(asker, t + 6 * S);
        p.counted(0, 0, t + 6 * S);
        assert_eq!(p.due(t + 6 * S, &mesh).len(), 4);
        let v = p.view(t + 8 * S);
        assert_eq!(v.tor.unwrap().delay, Some(1_500 * MS), "the 1.5 s reading and the probe 2 s out");
        p.counted(0, 0, t + 8 * S);
        p.due(t + 8 * S, &mesh);
        assert!(p.view(t + 8 * S).caps.is_some(), "a standing queue read with no probe back");
    }

    /// The rate delivered while a queue stands: the bytes the host handed
    /// down between a run's first and last probes, over the time between
    /// them plus the delay's growth. A queue growing by 0.5 s in 2 s while
    /// 50,000 bytes went down: 20,000 B/s delivered. Its other bytes, 2,000
    /// B/s, come off 0.8 of it: a ceiling of 14,000, within the floors.
    #[test]
    fn the_rate_delivered_is_the_bytes_less_the_queues_growth() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        // 25,000 B/s handed down, 23,000 of them lower-ranked.
        let (rate, lower) = (25_000u64, 23_000u64);
        for i in 0..3u64 {
            p.carried(asker, t + Duration::from_secs(2 * i));
        }
        // 30 s of counts before, for the others' rate.
        for s in 0..30u64 {
            p.counted(s * rate, s * lower, t - Duration::from_secs(30 - s));
        }
        let base = 30 * rate;
        let lbase = 30 * lower;
        round(&mut p, &mesh, t, 1_500 * MS, (base, rate), (lbase, lower));
        round(&mut p, &mesh, t + 2 * S, 2_000 * MS, (base + 2 * rate, rate), (lbase + 2 * lower, lower));
        let d = p.tor_delivered(t + 4 * S).expect("a rate");
        assert!((d.rate - 2.0 * rate as f64 / 2.5).abs() < 1.0, "{d:?}");
        assert!((d.others - 2_000.0).abs() < 50.0, "{d:?}");
        let ceiling = p.view(t + 4 * S).caps.unwrap().ceiling;
        assert!((ceiling - (0.8 * 20_000.0 - 2_000.0)).abs() < 50.0, "{ceiling}");
    }

    /// A measured cut on a probe whose 4 mesh peers' connections are
    /// probed with a base of 500 ms: 25,000 B/s handed down, 23,000 of them
    /// lower-ranked, two rounds 1 and 1.5 s over the base from `t`. The cut
    /// and the counts reached.
    fn measured_cut(p: &mut Probe, mesh: &HashSet<PeerId>, asker: PeerId, t: Instant) -> (f64, u64, u64) {
        let (rate, lower) = (25_000u64, 23_000u64);
        for i in 0..3u64 {
            p.carried(asker, t + Duration::from_secs(2 * i));
        }
        for s in 0..30u64 {
            p.counted(s * rate, s * lower, t - Duration::from_secs(30 - s));
        }
        let (base, lbase) = (30 * rate, 30 * lower);
        round(p, mesh, t, 1_500 * MS, (base, rate), (lbase, lower));
        round(p, mesh, t + 2 * S, 2_000 * MS, (base + 2 * rate, rate), (lbase + 2 * lower, lower));
        let cut = p.view(t + 4 * S).caps.expect("a cut").ceiling;
        (cut, base + 4 * rate, lbase + 4 * lower)
    }

    /// A probe over Tor with the default 10-minute base window: 4 mesh
    /// peers, connection i+1 opened at `opened[i]`, each with a base of
    /// 500 ms from a ping at `based`.
    fn tor_host_opened(opened: [Instant; 4], based: Instant) -> (Probe, HashSet<PeerId>) {
        let mut p = Probe::new(ProbeConfig::default(), 11).over_tor(onion(), opened[0]);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            p.opened(conn(i + 1), *peer, false, opened[i]);
            p.ping(conn(i + 1), 500 * MS, false, based);
        }
        (p, peers.into_iter().collect())
    }

    /// The probe's readings hold the ceiling's clock, never step it: after
    /// a measured cut, two minutes of readings 0.2 s over the base (under
    /// the target, a queue under them, bytes sent before each) leave it
    /// where it was; then quiet rounds, 0.05 s over, and it grows by its
    /// step a minute after the last reading with a queue under it, not at
    /// the first quiet one.
    #[test]
    fn the_probe_relaxes_the_ceiling_a_minute_after_its_last_queue() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        let (cut, w, l) = measured_cut(&mut p, &mesh, asker, t);
        let mut at = t + 4 * S;
        for _ in 0..60 {
            p.carried(asker, at);
            round(&mut p, &mesh, at, 700 * MS, (w, 0), (l, 0));
            at += 2 * S;
        }
        let last = at - 2 * S + 700 * MS;
        let v = p.view(at);
        assert_eq!(v.caps.map(|c| c.ceiling), Some(cut), "never on a queue under the target: {v:?}");
        let step = 1.0 + 1.0 / f64::from(CeilingConfig::default().relax_step);
        while at < last + 60 * S {
            p.carried(asker, at);
            round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
            let c = p.view(at).caps.expect("still capped").ceiling;
            assert_eq!(c, cut, "the quiet readings add nothing, {:?} after the queue", at - last);
            at += 2 * S;
        }
        p.carried(asker, at);
        round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
        let grown = p.view(at).caps.expect("still capped").ceiling;
        assert!((grown - cut * step).abs() < 1.0, "a step a minute after the queue: {cut} to {grown}");
    }

    /// An idle host's ceiling climbs on the clock: after a measured cut no
    /// lower-ranked byte goes for 31 minutes, the probe stops 10 s after
    /// the last, and its rounds (every 250 ms) step the ceiling each
    /// minute, 30 steps at the least. So when the bytes stop while the
    /// queue still stands, its probes unanswered: the spell ends as the
    /// probe stops, the queue drained with the bytes.
    #[test]
    fn over_tor_an_idle_hosts_ceiling_climbs_on_the_clock() {
        for quiet_first in [true, false] {
            let t0 = Instant::now();
            let (mut p, _, mesh) = tor_host(t0);
            let asker = PeerId::random();
            let t = t0 + 20 * S;
            let (cut, w, l) = measured_cut(&mut p, &mesh, asker, t);
            let mut at = t + 4 * S;
            if quiet_first {
                // Quiet rounds until the probe stops, 10 s after the last
                // send: the spell ends on them.
                while at <= t + 14 * S {
                    round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
                    at += 2 * S;
                }
            }
            while at < t + 31 * 60 * S {
                p.due(at, &mesh);
                at += 250 * MS;
            }
            let v = p.view(at);
            let tor = v.tor.expect("over Tor");
            assert_eq!(tor.probed, 0, "{quiet_first}: the probe stopped: {v:?}");
            assert!(!tor.ceiling.standing, "{quiet_first}: no spell stands: {v:?}");
            assert!(tor.ceiling.relaxings >= 30, "{quiet_first}: a step a minute while idle: {v:?}");
            let want = cut * (33.0f64 / 32.0).powi(30);
            assert!(v.caps.is_none_or(|c| c.ceiling >= want - 1.0), "{cut} x (33/32)^30 or the budgets: {v:?}");
            assert_eq!(tor.delay, None, "no readings while idle: {v:?}");
        }
    }

    /// An active host with no readings steps its ceiling on the clock, a
    /// minute at a time: after a measured cut and quiet readings that end
    /// the spell, lower-ranked bytes keep going but no connection is probed
    /// (none in the vote mesh) for 10 minutes; the rounds step the ceiling
    /// each minute, and the first reading after adds at most one (review 5,
    /// L1: none came in the gap and ten at its first reading).
    #[test]
    fn over_tor_an_active_host_without_readings_steps_on_the_clock() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        let (_, w, l) = measured_cut(&mut p, &mesh, asker, t);
        let mut at = t + 4 * S;
        for _ in 0..3 {
            p.carried(asker, at);
            round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
            at += 2 * S;
        }
        let v = p.view(at);
        assert!(!v.tor.expect("over Tor").ceiling.standing, "the spell ended: {v:?}");
        let before = v.tor.map(|t| t.ceiling.relaxings).unwrap_or(0);
        let none = HashSet::new();
        let until = at + 600 * S;
        while at < until {
            p.carried(asker, at);
            assert!(p.due(at, &none).is_empty(), "nothing probed");
            at += 250 * MS;
        }
        let v = p.view(at);
        let tor = v.tor.expect("over Tor");
        assert_eq!(tor.probed, 0, "{v:?}");
        let gap = tor.ceiling.relaxings - before;
        assert!((9..=10).contains(&gap), "a step a minute with no readings: {gap}, {v:?}");
        p.carried(asker, at);
        round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
        let after = p.view(at).tor.map(|t| t.ceiling.relaxings).unwrap_or(0);
        assert!(after - before - gap <= 1, "the first reading adds at most one: {gap} then {after}");
    }

    /// Over Tor a host with fewer than 2 probed connections older than the
    /// base window (10 minutes) reads young, and a young reading never
    /// relaxes the ceiling: one connection 10 minutes old and three new,
    /// 72 s of quiet readings after a measured cut, and the cut stands.
    /// With two old, the same readings relax it.
    #[test]
    fn over_tor_a_young_host_never_relaxes_the_ceiling() {
        for old in [1usize, 2] {
            let t0 = Instant::now();
            let late = t0 + 600 * S;
            let opened = [0, 1, 2, 3].map(|i| if i < old { t0 } else { late });
            let (mut p, mesh) = tor_host_opened(opened, late + S);
            let asker = PeerId::random();
            let t = late + 20 * S;
            let (cut, w, l) = measured_cut(&mut p, &mesh, asker, t);
            let mut at = t + 4 * S;
            for _ in 0..36 {
                p.carried(asker, at);
                round(&mut p, &mesh, at, 550 * MS, (w, 0), (l, 0));
                at += 2 * S;
            }
            let ceiling = p.view(at).caps.map(|c| c.ceiling);
            if old == 1 {
                assert_eq!(ceiling, Some(cut), "young: never relaxed");
            } else {
                assert!(ceiling.is_some_and(|c| c > cut), "two old: relaxed, {cut} to {ceiling:?}");
            }
        }
    }

    /// A spell that begins while every connection is young (all opened at
    /// t0, the default 10-minute base window) ends on readings under the
    /// target from connections opened before it: a blip at t0 + 60 s cuts
    /// to the floors with no rate measured, and the readings under the
    /// target 4 s on give the cut back then, not 10 minutes on.
    #[test]
    fn a_young_hosts_blip_is_given_back_on_connections_older_than_it() {
        let t0 = Instant::now();
        let (mut p, mesh) = tor_host_opened([t0; 4], t0 + S);
        let asker = PeerId::random();
        let t = t0 + 60 * S;
        for i in 0..4u32 {
            p.carried(asker, t + i * 2 * S);
        }
        round(&mut p, &mesh, t, 1_500 * MS, (0, 0), (0, 0));
        round(&mut p, &mesh, t + 2 * S, 1_500 * MS, (0, 0), (0, 0));
        assert_eq!(p.view(t + 4 * S).caps.map(|c| c.ceiling), Some(11_800.0), "the floors");
        round(&mut p, &mesh, t + 4 * S, 550 * MS, (0, 0), (0, 0));
        let v = p.view(t + 6 * S);
        assert_eq!(v.caps, None, "given back on connections older than the spell: {v:?}");
    }

    /// A probe asked while another ping is out goes after it, so its age
    /// counts from when that ping came back: asked at t behind keep-alive
    /// pings that end at t + 1.2 s, at t + 2 s it has been out 0.8 s, under
    /// its base and the target, and reads nothing late. Counted from the
    /// ask it would read 1.5 s late beside a reading of 0.6 s: a queue.
    #[test]
    fn a_probe_behind_another_ping_counts_its_age_from_that_ping() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        for i in 0..3u32 {
            p.carried(asker, t + i * 2 * S);
        }
        round(&mut p, &mesh, t, 550 * MS, (0, 0), (0, 0));
        round(&mut p, &mesh, t + 2 * S, 1_100 * MS, (0, 0), (0, 0));
        let at = t + 4 * S;
        let due = p.due(at, &mesh);
        assert_eq!(due.len(), 4);
        for (_, c) in &due {
            p.ping(*c, 1_200 * MS, false, at + 1_200 * MS);
        }
        let v = p.view(at + 2 * S);
        assert_eq!(v.tor.unwrap().delay, Some(50 * MS), "the probes not late yet: {v:?}");
        assert_eq!(v.caps, None, "{v:?}");
    }

    /// A send told late, before the latest span, still counts at its time:
    /// within the gap it opens the span earlier, and further back it goes
    /// in its place.
    #[test]
    fn a_send_told_out_of_order_counts_at_its_time() {
        let t0 = Instant::now();
        let (mut p, _, _) = tor_host(t0);
        let peer = PeerId::random();
        let t = t0 + 20 * S;
        p.carried(peer, t + S);
        p.carried(peer, t + 800 * MS);
        p.carried(peer, t + 5 * S);
        p.carried(peer, t + 3 * S);
        let sends = &p.tor.as_ref().unwrap().sends;
        assert!(sent_within(sends, t + 700 * MS, t + 850 * MS), "{sends:?}");
        assert!(sent_within(sends, t + 2_900 * MS, t + 3_100 * MS), "{sends:?}");
        assert!(!sent_within(sends, t + 3_500 * MS, t + 4_500 * MS), "{sends:?}");
        let starts: Vec<Instant> = sends.iter().map(|(s, _)| *s).collect();
        assert!(starts.windows(2).all(|w| w[0] <= w[1]), "in order: {sends:?}");
    }

    /// Over Tor the rate and the other bytes are measured in wire bytes and
    /// put in the budgets' bytes at what theirs cost on the wire: 100,000
    /// wire bytes a second handed down, the lower-ranked ones 60,000 of
    /// them as 48,000 bytes of data (1.25 a byte), the queue grown 0.5 s
    /// over 2 s: delivered 80,000 wire bytes a second, 64,000 in the
    /// budgets' bytes, the others 40,000 and 32,000. The cut, 0.8 of that
    /// less the others, 19,200: on the wire 24,000 and the others' 40,000,
    /// 0.8 of the 80,000 delivered.
    #[test]
    fn over_tor_the_rate_is_read_on_the_wire_and_cut_in_the_budgets_bytes() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 20 * S;
        let (rate, lower_wire, lower) = (100_000u64, 60_000u64, 48_000u64);
        for i in 0..3u64 {
            p.carried(asker, t + Duration::from_secs(2 * i));
        }
        let at = |s: u64| t - Duration::from_secs(30 - s);
        for s in 0..30u64 {
            p.counted_wire(s * rate, s * lower_wire, s * lower, at(s));
        }
        let (b, bw, bl) = (30 * rate, 30 * lower_wire, 30 * lower);
        let step = |p: &mut Probe, when: Instant, rtt: Duration, k: u64| {
            p.counted_wire(b + k * rate, bw + k * lower_wire, bl + k * lower, when);
            let due = p.due(when, &mesh);
            let back = when + rtt;
            let part = rtt.as_secs_f64();
            let f = |x: u64| (x as f64 * part) as u64;
            p.counted_wire(
                b + k * rate + f(rate),
                bw + k * lower_wire + f(lower_wire),
                bl + k * lower + f(lower),
                back,
            );
            for (_, c) in due {
                p.ping(c, rtt, true, back);
            }
        };
        step(&mut p, t, 1_500 * MS, 0);
        step(&mut p, t + 2 * S, 2_000 * MS, 2);
        let d = p.tor_delivered(t + 4 * S).expect("a rate");
        assert!((d.rate - 64_000.0).abs() < 50.0, "{d:?}");
        assert!((d.others - 32_000.0).abs() < 150.0, "{d:?}");
        let ceiling = p.view(t + 4 * S).caps.unwrap().ceiling;
        assert!((ceiling - 19_200.0).abs() < 200.0, "{ceiling}");
    }

    /// The other bytes are read over the span the rate was, not a quiet
    /// past's: after 30 s of nothing, a queue built by 100,000 wire bytes a
    /// second, 40,000 of them the other bytes, reads others of 40,000 (32,000
    /// in the budgets' bytes at 1.25 wire bytes a byte), not the 30 s
    /// average's fifth of that, which would set the cut far too high.
    #[test]
    fn over_tor_the_other_bytes_are_read_while_the_queue_stands() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        let asker = PeerId::random();
        let t = t0 + 40 * S;
        for i in 0..3u64 {
            p.carried(asker, t + Duration::from_secs(2 * i));
        }
        for s in 0..30u64 {
            p.counted_wire(0, 0, 0, t - Duration::from_secs(30 - s));
        }
        let (rate, lower_wire, lower) = (100_000u64, 60_000u64, 48_000u64);
        let mut step = |when: Instant, rtt: Duration, k: u64| {
            p.counted_wire(k * rate, k * lower_wire, k * lower, when);
            let due = p.due(when, &mesh);
            let back = when + rtt;
            let f = |x: u64| (x as f64 * rtt.as_secs_f64()) as u64;
            p.counted_wire(k * rate + f(rate), k * lower_wire + f(lower_wire), k * lower + f(lower), back);
            for (_, c) in due {
                p.ping(c, rtt, true, back);
            }
        };
        step(t, 1_500 * MS, 0);
        step(t + 2 * S, 2_000 * MS, 2);
        let d = p.tor_delivered(t + 4 * S).expect("a rate");
        assert!((d.others - 32_000.0).abs() < 200.0, "{d:?}");
        assert!((d.rate - 64_000.0).abs() < 100.0, "{d:?}");
    }

    /// One probe out at a time on a connection, as the pinger sends them
    /// (one ping at a time, asks made meanwhile folded into one): asked
    /// every 250 ms while round trips run 2.6 s, the probe asks no faster
    /// than the replies come. After that slow minute no stale probe reads
    /// as out: back at 0.8 s round trips, one reading over the target with
    /// the one before it under is no standing queue.
    #[test]
    fn over_tor_one_probe_is_out_at_a_time() {
        let t0 = Instant::now();
        let (mut p, _, mesh) = tor_host(t0);
        // The pinger: each connection's probes one after another; asks and
        // replies counted.
        struct Pinger {
            out: Vec<(Instant, ConnectionId, Duration)>,
            asks: usize,
            replies: usize,
        }
        fn run(p: &mut Probe, pinger: &mut Pinger, mesh: &HashSet<PeerId>, from: Instant, to: Instant, rtt: Duration) {
            let asker = PeerId::random();
            let mut t = from;
            while t < to {
                p.carried(asker, t);
                p.counted(0, 0, t);
                pinger.out.sort_by_key(|(at, ..)| *at);
                while pinger.out.first().is_some_and(|(at, ..)| *at <= t) {
                    let (at, c, rtt) = pinger.out.remove(0);
                    p.ping(c, rtt, true, at);
                    pinger.replies += 1;
                }
                for (_, c) in p.due(t, mesh) {
                    pinger.asks += 1;
                    let free = pinger.out.iter().filter(|(_, x, _)| *x == c).map(|(at, ..)| *at).max().unwrap_or(t);
                    pinger.out.push((free + rtt, c, rtt));
                }
                t += 250 * MS;
            }
        }
        let mut pinger = Pinger { out: Vec::new(), asks: 0, replies: 0 };
        run(&mut p, &mut pinger, &mesh, t0 + 20 * S, t0 + 80 * S, 2_600 * MS);
        assert!(pinger.asks <= pinger.replies + 4, "asks {}, replies {}", pinger.asks, pinger.replies);
        run(&mut p, &mut pinger, &mesh, t0 + 80 * S, t0 + 90 * S, 800 * MS);
        run(&mut p, &mut pinger, &mesh, t0 + 90 * S, t0 + 92 * S, 1_600 * MS);
        let v = p.view(t0 + 93 * S);
        assert_eq!(v.tor.unwrap().delay, Some(300 * MS), "0.3 s and 1.1 s: the least: {v:?}");
    }

    /// A probed peer that never answers its probes is left out after 15 s
    /// and another drawn, and while it is out the other 3 still give the
    /// host its reading: a peer can't keep the host from reading its queue.
    #[test]
    fn a_silent_probed_peer_is_left_out() {
        let t0 = Instant::now();
        let mut p = Probe::new(tor_cfg(), 13).over_tor(onion(), t0);
        let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        for (i, peer) in peers.iter().enumerate() {
            p.opened(conn(i), *peer, false, t0);
            p.ping(conn(i), 500 * MS, false, t0 + S);
        }
        let mesh: HashSet<PeerId> = peers[..4].iter().copied().collect();
        let asker = PeerId::random();
        let mut t = t0 + 20 * S;
        // conn(0) never answers; the others read a queue of 1 s.
        for _ in 0..3 {
            p.carried(asker, t);
            p.counted(0, 0, t);
            for (_, c) in p.due(t, &mesh) {
                if c != conn(0) {
                    p.ping(c, 1_500 * MS, true, t + 1_500 * MS);
                }
            }
            t += 2 * S;
        }
        assert_eq!(p.view(t).tor.unwrap().delay, Some(Duration::from_secs(1)), "3 full windows read");
        assert!(p.view(t).caps.is_some(), "a standing queue, read without the silent one");
        // 15 s on with no answer, it is left out and peer 4 drawn.
        let mesh: HashSet<PeerId> = peers.iter().copied().collect();
        while t < t0 + 40 * S {
            p.carried(asker, t);
            p.counted(0, 0, t);
            for (_, c) in p.due(t, &mesh) {
                if c != conn(0) {
                    p.ping(c, 600 * MS, true, t + 600 * MS);
                }
            }
            t += 2 * S;
        }
        let probed = p.tor.as_ref().unwrap().probed.clone();
        assert!(!probed.contains(&conn(0)), "{probed:?}");
        assert!(probed.contains(&conn(4)), "{probed:?}");
    }

    /// A peer that doesn't speak ping is never drawn, whatever the draw.
    #[test]
    fn a_peer_without_ping_is_never_probed() {
        let t0 = Instant::now();
        for seed in 0..20 {
            let mut p = Probe::new(tor_cfg(), seed).over_tor(onion(), t0);
            let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
            for (i, peer) in peers.iter().enumerate() {
                p.opened(conn(i), *peer, false, t0);
            }
            p.unsupported(conn(2), t0);
            let t = t0 + 20 * S;
            p.carried(peers[2], t);
            let drawn: Vec<ConnectionId> =
                p.due(t, &peers.iter().copied().collect()).into_iter().map(|(_, c)| c).collect();
            assert_eq!(drawn.len(), 4);
            assert!(!drawn.contains(&conn(2)), "{seed}: {drawn:?}");
        }
    }

    /// What a lower-ranked byte cost on the wire: over the span asked; with
    /// none sent then, over the counts kept, the latest cost there is; with
    /// none at all, a full cell's, 514 over 498, never 1.
    #[test]
    fn a_bytes_wire_cost_falls_back_to_the_latest_then_a_cells() {
        let t = Instant::now();
        // 1,028 wire bytes for 300 of data each second for 5 s, none after.
        let counts: VecDeque<Counts> =
            (0..=10u64).map(|i| (t + S * i as u32, i * 2_000, i.min(5) * 1_028, i.min(5) * 300)).collect();
        let cost = 1_028.0 / 300.0;
        assert!((wire_per_byte(&counts, t, t + 5 * S) - cost).abs() < 1e-9);
        assert!((wire_per_byte(&counts, t + 6 * S, t + 10 * S) - cost).abs() < 1e-9, "the latest");
        let none: VecDeque<Counts> = (0..=10u64).map(|i| (t + S * i as u32, i * 2_000, 0, 0)).collect();
        assert_eq!(wire_per_byte(&none, t, t + 10 * S), 514.0 / 498.0, "a full cell's");
    }
}
