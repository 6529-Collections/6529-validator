//! The Tor ceiling on the memory link (`p2p::ceiling`; `p2p::probe`'s
//! "Over Tor"; NOTE-delay-probe.md section 2). A home's onion host whose
//! connections ride Tor sends its chain's bytes and its `/peers` answers
//! below its daily votes. When its uplink falls below what it sends, its
//! probe reads the queue, measures the rate the uplink delivers, and caps
//! its lower-ranked bytes at about 0.8 of it less its other bytes. Every
//! vote is then within 0.8 s, except in the first spell after the link
//! degrades: the queue builds before the probe can read it, which takes a
//! Tor round trip and two probes 2 s apart. That spell's bound
//! ([`first_spell_bound`]) at 1.5 times the link and a 0.85 s round trip:
//! 0.4 + 0.5 x (2 x 2 + 0.85 + 0.4) = 3.03 s. Its votes are held to the
//! bound and a derived extra ([`extra_of`]). The home's probe starts once
//! its lower-ranked bytes of the last 10 s pass what its floors send in 5 s
//! (rc.27, `Setup::busy_for`): at 1.5 times the link 2.5 to 2.6 s in,
//! within a probe interval of the queue passing the target, which the bound
//! allows, so it stays as it was. Later, it grows ([`first_spell_bound`]):
//! with 10 s the probe started 3.5 s in and the first spell's slowest vote
//! came to 3.8 to 4.0 s.
//!
//! **Tor's queues** ([`Link::Arti`], `p2p::transport::MemoryUplink::arti`),
//! as Arti 0.47 has them (NOTE-delay-probe.md, "Where Tor's queue sits"):
//! a connection's writes fill 498-byte cells, each flush closing one
//! however little it holds, and its stream queue of 128 cells sits above
//! one line under every circuit, which the connections with a backlog
//! enter in turn, a cell at a time; every cell is 514 wire bytes. That line
//! is the guard channel's queue of 128 cells and its 32 KB writer, 98,560
//! wire bytes at the least ([`ARTI_LINE`]), before TLS's and the kernel's
//! buffers: 3.9 s at 0.2 Mbit/s. Every cell here
//! runs on it at that depth, the Tor cells with a 0.85 s round trip (each
//! host reads 0.425 s late). `cell_by_hand` sweeps the depth: below the
//! target's worth of bytes (about 10 KB at 0.2 Mbit/s) the probe can't
//! read the queue, which is the memory link's bucket's case.
//!
//! **H6's cells** (the chain-node lane's degraded-uplink note, at validator
//! draft A): its twelve-peer full-load run of `chain_send_side.rs`, the
//! home at 0.25 and 0.2 Mbit/s, the onion host's chain at 20,000 B/s, or
//! both hosts' shares, 26,250, on one host. 11 sinks and a feeder dial the
//! home; sink 0 observes. The feeder sends a daily vote every 100 ms, which
//! the home forwards; the home floods its own every 500 ms; the observer
//! sends a daily sync request every 250 ms. Heartbeats every 100 ms. H6 ran
//! them on the memory link's bucket, where each connection waits apart and
//! the probe can't read the queue.
//!
//! **The chain's stand-in** ([`ChainStandIn`]): this branch has no
//! `ChainBudget` yet, so the chain's bytes are blocks answers to the sinks,
//! each keeping 4 requests open, written in 2 KB pieces as the chain node's
//! paced answer write sends them, each piece paced as `ChainBudget` paces
//! (node-net's `below_votes::Budget` has its levels: all peers at the rate,
//! each a quarter, one message at a time, no saved-up burst), capped by the
//! chain's share of the ceiling and told to the host (`note_lower_ranked`).
//! It carries the whole of the chain's rate as answers. What H6's run sends
//! beside the chain's budget, the chain gossip's control, has a stand-in of
//! its own ([`CONTROL`]); in data bytes the home's other bytes came to
//! H6's measured 21-23 KB/s, and on Tor's wire they are [`h6_others`]. The
//! feeder's votes are 201 bytes, a daily vote's size, at 10 a second as in
//! H6's run or at the rate a cell names. The runs are longer than H6's 8
//! s, so the votes after the
//! first spell are held to 0.8 s. The joint cell with the real
//! `ChainBudget` goes on the merge branch.
//!
//! **What runs where.** CI runs one cell, the onion host's at 0.25 Mbit/s
//! with and without the ceiling (about 2 minutes). The rest, the other
//! H6 cells, the first spell at 1.5 times the link, the settle, recovery
//! and two-host cells (about 22 minutes), and `cell_by_hand`'s seeds and
//! depth sweep, are ignored: run by hand (`-- --ignored`) or on a box.
//!
//! The vote's wait is its arrival less its publish less the path's own
//! delay (each hop's read latency). The observer is the home's direct
//! peer, so every vote goes to it at once: one that reached it by gossip's
//! IHAVE and IWANT would be a heartbeat and a round trip late, which isn't
//! the uplink's queue.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::future::BoxFuture;
use node_net::below_votes::{AnswerSender, Budget, Reply, VoteClock, HOME_ANSWERS};
use node_net::exchange::AnswerLimit;
use p2p::ceiling::{Rates, Share};
use p2p::probe::DelayView;
use p2p::transport::{MemoryUplink, ARTI_LINE};
use p2p::{
    AcceptAll, Event, Host, HostConfig, HostHandle, Identity, Multiaddr, PeerId, SyncProtocol, SyncResponder, Topic,
};

static NEXT_PORT: AtomicU64 = AtomicU64::new(54_000);
/// The home's sinks; the first observes.
const SINKS: usize = 11;
/// A piece of a chain blocks answer, as the chain node's paced answer write
/// sends them.
const CHAIN_ANSWER: usize = 2_048;
/// Blocks requests each sink keeps open.
const OPEN_PER_SINK: usize = 4;
/// What the home's traffic costs on Tor's wire, where nothing queues (the
/// Arti link at 1 MB/s, `cell_by_hand`, 11 November). Every flush is a
/// whole 514-byte cell, so small messages cost far more than their bytes.
/// - The chain's stand-in: 2.0 wire bytes for each byte of its configured
///   rate. Each 2 KB piece is its own request and answer, whose stream's
///   frames are flushed apart.
/// - H6's other bytes, in wire bytes a second: 41,700 with no votes (the
///   control's stand-in, heartbeats every 100 ms, the home's own votes),
///   and 5,790 for each feeder's vote a second the home forwards, 11.3
///   cells (each 201-byte vote alone in a cell to each peer of its mesh);
///   the control's stand-in alone 24,700.
/// - The Tor cells' other bytes 9,900 (a vote every 1.5 s, heartbeats every
///   second).
/// - The askers' answers: 20,000 wire bytes a second for 2,400 bytes of
///   answers, about 8.6 wire bytes each.
const CHAIN_WIRE: f64 = 2.0;
const H6_NO_VOTES: f64 = 41_700.0;
const WIRE_A_VOTE: f64 = 5_790.0;
const CONTROL_WIRE: f64 = 24_700.0;
const TOR_OTHERS: f64 = 9_900.0;
const ASKERS_WIRE: f64 = 20_000.0;
/// A home's `/peers` answer: its own record and the framing.
const PEERS_ANSWER: usize = 300;
/// The askers, and how often each asks.
const ASKERS: usize = 4;
const ASK_EVERY: Duration = Duration::from_millis(500);
/// The bar for every vote outside the first spell.
const BAR: Duration = Duration::from_millis(800);
const FIFTH_MEGABIT: u64 = 25_000;
/// A degraded home link for the settle, recovery and two-host runs: 0.46
/// Mbit/s, 0.83 of what the home sends there with both budgets loaded
/// (69,900 wire bytes a second). Tor's line holds the first spell's queue
/// (1.5 s), and the floors and the other bytes take a third of the link.
const DEGRADED: u64 = 58_000;
/// The onion host's chain share and floor, and both hosts' on one.
const ONION_CHAIN: Share = Share { configured: 20_000.0, floor: 2_500.0 };
const BOTH_CHAIN: Share = Share { configured: 26_250.0, floor: 3_750.0 };
/// Tor's round trip at the median of the 8 November links, half each way.
const TOR_ONE_WAY: Duration = Duration::from_millis(425);

/// The first spell's bound (the module's): a queue growing at `excess`
/// seconds a second (the bytes sent over the link's, less one) is read
/// once it passes the target on two probes 2 s apart, the second out for
/// its round trip `rtt` plus the target. By then it holds the target and
/// `excess` times that time; worst case, the first of the two probes went
/// just before the queue passed the target, a probe interval more.
///
/// A home's probe starts only `gate` into the burst, once its floors'
/// share went (`p2p::probe`'s "When the probe runs over Tor"). While that
/// is within a probe interval of the queue passing the target
/// (`target / excess` in), its first probe over the target goes no later
/// than the worst case above has it, and the bound is the same. Later, that
/// first probe goes at `gate` and reads the queue grown since; the next goes
/// a probe interval on, or once the first is back if that is later (the
/// pinger has one probe out at a time), and reads late after its round
/// trip and the target.
fn first_spell_bound(excess: f64, rtt: Duration, gate: Duration) -> Duration {
    let tor = p2p::probe::TorProbe::default();
    let (target, every, rtt) = (tor.target.as_secs_f64(), tor.every.as_secs_f64(), rtt.as_secs_f64());
    let passes = if excess > 0.0 { target / excess } else { f64::INFINITY };
    let gate = gate.as_secs_f64();
    let span = if gate <= passes + every {
        tor.window as f64 * every
    } else {
        let queue = target + excess * (gate - passes);
        gate - passes + every.max(queue + rtt)
    };
    Duration::from_secs_f64(target + excess * (span + rtt + target))
}

#[derive(Clone, Copy, Debug)]
enum Link {
    /// The memory link's bucket: each connection waits apart, in small
    /// turns (H6's).
    Bucket,
    /// Tor's queues as Arti 0.47 has them (`MemoryUplink::arti`): each
    /// connection's stream queue of 128 cells, taking turns a cell at a time
    /// into one line under every circuit this many bytes deep.
    Arti(usize),
}

#[derive(Clone, Copy, Debug)]
struct Setup {
    uplink: u64,
    link: Link,
    /// Each host reads this late: a round trip of twice it.
    one_way: Duration,
    /// The chain's share and floor.
    chain: Share,
    /// This many askers ask `/peers` too (both budgets loaded), each every
    /// `ask_every`, or, with `None`, keeping [`OPEN_PER_SINK`] requests open
    /// each, the next once one is answered.
    askers: usize,
    ask_every: Option<Duration>,
    /// The ceiling's answers' share (`HOME_ANSWERS`, a home's).
    answers: Share,
    /// The sinks ask the chain's stand-in for blocks.
    chain_load: bool,
    /// The lower-ranked load (blocks requests and askers) pauses this far
    /// in, for this long; votes go on.
    pause: Option<(Duration, Duration)>,
    /// The home counts each answer's stream (`HostConfig::answer_streams`).
    answer_streams: bool,
    /// The home's answers wait behind its daily votes (node-net's hold, a
    /// second after each).
    hold_answers: bool,
    /// The home's budgets follow the ceiling.
    ceiling: bool,
    /// The observer's daily sync request every, if it asks.
    sync_every: Option<Duration>,
    /// The feeder's vote every, and the home's own every.
    feeder_every: Duration,
    own_every: Duration,
    heartbeat: Duration,
    run: Duration,
    /// The ceiling's clock: a step this often with no standing-queue
    /// reading, by one part in `relax_step` of itself; with `idle_steps`
    /// false, only at a quiet reading (the rule before 11 November).
    relax_every: Duration,
    relax_step: u32,
    idle_steps: bool,
    /// The link changes to this rate this far in.
    recover: Option<(Duration, u64)>,
    /// The home's other bytes in wire bytes a second (votes, gossip control,
    /// requests), measured where nothing queues: with the budgets' wire
    /// cost at their configured rates, the excess the first spell's bound
    /// is taken at.
    others: f64,
    /// The home also sends [`CONTROL`]'s stand-in for the chain gossip's
    /// control.
    control: bool,
    /// The clocks' phases ([`phase`]); 0 for none.
    seed: u64,
    /// A home's session host beside the home on the same uplink, sending
    /// its chain's fixed share to sinks of its own: `Some(ceiling)`, the
    /// host's `HostConfig::ceiling`.
    session: Option<bool>,
    /// What-ifs, in the model only: the home's gossipsub mesh at this
    /// degree, and its connections holding a flush this long.
    mesh: Option<usize>,
    hold: Duration,
    /// The home's identify interval (`None`: libp2p's 5 minutes). The cells
    /// open every connection at once, so every push lands together, a burst
    /// of cells every 5 minutes; an hour keeps the home's own out of the
    /// runs. The peers' requests still draw its answers every 5 minutes.
    identify: Option<Duration>,
    /// The peers' identify: spread at 300 s + 7 s x k for the `k`th, in
    /// place of libp2p's 5 minutes for all, which the cells' simultaneous
    /// dials line up into one burst every 5 minutes.
    identify_spread: bool,
    /// A peer's own identify interval (set per peer from `identify_spread`).
    peer_identify: Option<Duration>,
    /// The sinks' connections to the home ride Tor, as a home's askers'
    /// do; `false` (`clearsinks` by hand) is the must-fail, their slow
    /// answers then counting toward a broken peer.
    sinks_tor: bool,
    /// The home's probe starts once its lower-ranked bytes of the last 10 s
    /// pass what its floors send in this long (`TorProbe::busy_for`): a
    /// home's, `HOME_TOR_PROBE_BUSY_FOR` (5 s), or zero (`anysend` by
    /// hand), any send, as until rc.26 (`busy=<secs>` by hand for others).
    busy_for: Duration,
}

/// The session host's chain share: its fixed 6,250 B/s, floor 1,250.
const SESSION_CHAIN: Share = Share { configured: 6_250.0, floor: 1_250.0 };
/// The session host's sinks: enough that the per-peer quarter of its budget
/// never holds its rate below the whole.
const SESSION_SINKS: usize = 6;

/// The stand-in for what H6's run sends beside the chain's budget and this
/// branch can't (the chain gossip's control): the home publishes this many
/// bytes on another daily topic this often, to every peer, so that its
/// other bytes came to H6's 21-23 KB/s in data bytes.
const CONTROL: (usize, Duration) = (160, Duration::from_millis(250));

/// Seed `seed`'s phase for the `k`th clock, which ticks `every`: none for
/// seed 0, else a fraction of `every` drawn from the seed. The peers' keys
/// are fresh in every run, so their meshes differ too.
fn phase(seed: u64, k: u64, every: Duration) -> Duration {
    if seed == 0 {
        return Duration::ZERO;
    }
    let x = (seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ k.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        .rotate_left(17)
        .wrapping_mul(0x94D0_49BB_1331_11EB);
    every.mul_f64((x >> 11) as f64 / (1u64 << 53) as f64)
}

/// H6's other bytes in wire bytes a second with the feeder's vote every
/// `every`, the control's stand-in or not.
fn h6_others(every: Duration, control: bool) -> f64 {
    H6_NO_VOTES + WIRE_A_VOTE / every.as_secs_f64() - if control { 0.0 } else { CONTROL_WIRE }
}

/// H6's cell with the feeder's votes `per_sec` a second.
fn h6_at(per_sec: f64, uplink: u64, chain: Share) -> Setup {
    let every = Duration::from_secs_f64(1.0 / per_sec);
    Setup { feeder_every: every, others: h6_others(every, true), ..h6(uplink, chain) }
}

/// H6's cell: the home at `uplink` on Tor's queues, its chain at `chain`,
/// its other bytes H6's.
fn h6(uplink: u64, chain: Share) -> Setup {
    Setup {
        uplink,
        link: Link::Arti(ARTI_LINE),
        one_way: Duration::ZERO,
        chain,
        askers: 0,
        ask_every: Some(ASK_EVERY),
        answers: HOME_ANSWERS,
        chain_load: true,
        pause: None,
        answer_streams: true,
        hold_answers: true,
        ceiling: true,
        // H6's run had the observer ask a daily sync every 250 ms; a home
        // gets no such stream, so the cells leave it out.
        sync_every: None,
        feeder_every: Duration::from_millis(100),
        own_every: Duration::from_millis(500),
        heartbeat: Duration::from_millis(100),
        run: Duration::from_secs(30),
        relax_every: Duration::from_secs(60),
        relax_step: p2p::ceiling::RELAX_STEP,
        idle_steps: true,
        recover: None,
        others: h6_others(Duration::from_millis(100), true),
        control: true,
        seed: 0,
        session: None,
        mesh: None,
        hold: Duration::ZERO,
        identify: Some(Duration::from_secs(3_600)),
        identify_spread: false,
        peer_identify: None,
        sinks_tor: true,
        busy_for: p2p::provisional::HOME_TOR_PROBE_BUSY_FOR,
    }
}

/// Tor's own: the home at `uplink` on Tor's queues with a 0.85 s round
/// trip, a vote every 1.5 s, production's heartbeat.
fn tor(uplink: u64, chain: Share) -> Setup {
    Setup {
        one_way: TOR_ONE_WAY,
        sync_every: None,
        // Gaps of 1.5 s: answers go between the holds.
        feeder_every: Duration::from_millis(1_500),
        own_every: Duration::from_millis(3_000),
        heartbeat: Duration::from_secs(1),
        others: TOR_OTHERS,
        control: false,
        ..h6(uplink, chain)
    }
}

#[derive(Debug, Default)]
struct Outcome {
    votes: usize,
    missing: usize,
    /// The slowest wait of a vote sent before the first spell ended, and
    /// of one sent after, and when that one was sent (seconds from the
    /// load's start); the medians of each.
    slowest_first: Duration,
    slowest_after: Duration,
    slowest_after_at: f64,
    median_first: Duration,
    median_after: Duration,
    /// The most the host's probe read over Tor.
    most_read: Option<Duration>,
    /// The first spell, seconds from the load's start: from its first
    /// standing reading to its first reading under the target.
    spell: Option<(f64, f64)>,
    spells: u64,
    /// The ceiling every second, and the lowest.
    path: Vec<(u32, Option<u32>)>,
    /// Every second: the host's delay over Tor in ms, and the slowest wait
    /// in ms of a vote sent in that second.
    delays: Vec<(u32, Option<u32>)>,
    waits: Vec<(u32, u32)>,
    lowest: Option<f64>,
    /// What the home measured at the first cut: the rate delivered and its
    /// other bytes.
    delivered: Option<(f64, f64)>,
    /// The spells (from the path, as [`spells_of`]) and the times of the
    /// samples (every 100 ms) at which a reading had held the ceiling's
    /// clock since the sample before (`CeilingView::holds`).
    spell_spans: Vec<(f64, f64)>,
    holds_at: Vec<f64>,
    /// The ceiling at the run's end, and at the end of the first spell that
    /// measured a rate.
    end_ceiling: Option<f64>,
    first_cut: Option<f64>,
    /// After a pause: the ceiling as the load came back and just before
    /// the pause; the burst's first spell that measured a rate (seconds
    /// from the load's start), the ceiling at its end, and its slowest
    /// vote.
    resumed_at: Option<f64>,
    before_pause: Option<f64>,
    burst_spell: Option<(f64, f64)>,
    burst_cut: Option<f64>,
    slowest_burst: Duration,
    /// Bytes a second over the run: the link's, the chain's, the answers'.
    link_rate: f64,
    chain_rate: f64,
    answers_rate: f64,
    /// The probe's bytes as a share of the link.
    probe_share: f64,
    /// The session host's, if it ran: its chain's bytes a second, and the
    /// lowest cap its view gave its chain (`None`: never capped).
    session_rate: f64,
    session_lowest: Option<f64>,
    /// The sinks' drops of the home (`Event::PeerBroken`): the sink, the
    /// second from the load's start (negative before it), the reason. The
    /// cells never redial: a dropped sink stays dropped.
    drops: Vec<(usize, f64, String)>,
    /// The blocks requests that failed, by what the asker saw, and the
    /// stand-in's refusals (at once, or at its wait limit).
    request_errors: std::collections::BTreeMap<String, u64>,
    refused: u64,
    /// When (seconds from the load's start) the stand-in refused, and when
    /// a sink asked again after waiting out a backoff.
    refused_at: Vec<f64>,
    reasked_at: Vec<f64>,
    /// When (seconds from the load's start) the home's chain and answers
    /// had sent, in data, its floors' share of `busy_for` within 10 s
    /// (`None` with `busy_for` zero, or never), and when its probe first
    /// went.
    share_at: Option<f64>,
    probe_at: Option<f64>,
}

/// The terms of a first-spell vote's wait beyond the queue's bound
/// ([`extra_of`]): the host publishes its view every 250 ms, so the cut
/// reaches the budgets up to that much after it is read; a vote may follow
/// a chain piece's cells on its own connection, 5 cells; its copies to the
/// home's other peers, a cell each, may go before the observer's; and its
/// own way through the hosts, 50 ms (the slowest vote where nothing queued
/// took 36 ms).
const VIEW_EVERY: Duration = Duration::from_millis(250);
const PIECE_WIRE: usize = 5 * p2p::transport::CELL;
const OWN_WAY: Duration = Duration::from_millis(50);

impl Outcome {
    /// The vote line: none missing, the first spell within `first`, every
    /// later vote within the bar.
    fn holds(&self, first: Duration) -> bool {
        self.holds_after() && self.slowest_first <= first
    }

    /// The vote line after the first spell: none missing, every later vote
    /// within the bar, and no sink dropped the home.
    fn holds_after(&self) -> bool {
        self.missing == 0 && self.slowest_after <= BAR && self.drops.is_empty()
    }
}

/// The chain's stand-in (the module's): blocks answers paced as
/// `ChainBudget` paces, capped by the chain's share of the ceiling.
struct ChainStandIn {
    budget: Budget,
    configured: f64,
    cap: Mutex<Option<f64>>,
    ceiling: bool,
    handle: HostHandle,
    sent: AtomicU64,
    /// Answers waiting for the budget, and those refused at once.
    waiting: AtomicU64,
    refused: AtomicU64,
    /// When each refusal came.
    refused_at: Mutex<Vec<Instant>>,
}

/// What an answer may wait for the budget before its asker's timeout:
/// p2p's request timeout less its I/O base time (the margin, a Tor round
/// trip and the line's) less the answer's own write deadline. Past it the
/// stand-in refuses at once, as `ChainBudget` does at the merge.
fn answer_wait_limit() -> Duration {
    p2p::provisional::REQUEST_TIMEOUT
        .saturating_sub(p2p::provisional::SYNC_IO_BASE_TIME)
        .saturating_sub(p2p::codec::io_deadline(CHAIN_ANSWER))
}

impl ChainStandIn {
    fn new(chain: Share, ceiling: bool, handle: HostHandle) -> Self {
        ChainStandIn {
            budget: Budget::new(chain.configured as u64),
            configured: chain.configured,
            cap: Mutex::new(None),
            ceiling,
            handle,
            sent: AtomicU64::new(0),
            waiting: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            refused_at: Mutex::new(Vec::new()),
        }
    }

    /// The budget's wait for one more answer, estimated: the answers
    /// waiting ahead of it and itself, at the chain's rate now (its cap, the
    /// ceiling's share, or its configured rate). The budget's race between
    /// them isn't first come first served, so a wait can run past the
    /// estimate: answering too late costs the asker a backoff; refusing too
    /// early, a retry elsewhere.
    fn wait_estimate(&self) -> Duration {
        let rate = self.cap.lock().unwrap().unwrap_or(self.configured).max(1.0);
        let ahead = self.waiting.load(Ordering::Relaxed) + 1;
        Duration::from_secs_f64(ahead as f64 * CHAIN_ANSWER as f64 / rate)
    }

    /// Follows the home's caps until it is gone.
    async fn follow(self: Arc<Self>, mut delays: tokio::sync::watch::Receiver<DelayView>) {
        loop {
            let cap = delays.borrow_and_update().caps.and_then(|c| c.chain);
            *self.cap.lock().unwrap() = cap.filter(|_| self.ceiling);
            if delays.changed().await.is_err() {
                return;
            }
        }
    }

    fn charged(&self, bytes: usize) -> usize {
        match *self.cap.lock().unwrap() {
            Some(c) if c < self.configured && c > 0.0 => (bytes as f64 * self.configured / c).ceil() as usize,
            _ => bytes,
        }
    }

    /// Answers a blocks request once the budget lets it.
    async fn send(&self, peer: PeerId, responder: SyncResponder) {
        // Refused at once when it can't be answered before the asker's
        // timeout: dropping the request refuses it (an end of file to the
        // asker, which over Tor backs off).
        let limit = answer_wait_limit();
        if self.wait_estimate() > limit {
            self.refused.fetch_add(1, Ordering::Relaxed);
            self.refused_at.lock().unwrap().push(Instant::now());
            return;
        }
        self.waiting.fetch_add(1, Ordering::Relaxed);
        let asked = Instant::now();
        let answered = loop {
            if !responder.is_open() || asked.elapsed() > limit {
                break false;
            }
            let wait = self.budget.ask(&peer, self.charged(CHAIN_ANSWER), Instant::now());
            if wait.is_zero() {
                break true;
            }
            tokio::time::sleep(wait).await;
        };
        self.waiting.fetch_sub(1, Ordering::Relaxed);
        if !answered {
            self.refused.fetch_add(1, Ordering::Relaxed);
            self.refused_at.lock().unwrap().push(Instant::now());
            return;
        }
        self.handle.note_lower_ranked(peer, CHAIN_ANSWER);
        self.sent.fetch_add(CHAIN_ANSWER as u64, Ordering::Relaxed);
        let _ = self.handle.respond(responder, vec![9; CHAIN_ANSWER]).await;
    }
}

/// An answer's way out, as node-net's.
struct LinkReply {
    handle: HostHandle,
    responder: SyncResponder,
}

impl Reply for LinkReply {
    fn is_open(&self) -> bool {
        self.responder.is_open()
    }

    fn send(self, bytes: Vec<u8>) -> BoxFuture<'static, ()> {
        Box::pin(async move {
            if let Ok(written) = self.handle.respond_written(self.responder, bytes).await {
                written.await;
            }
        })
    }
}

/// A memory host reading `one_way` late, on `uplink` if given, with `key`
/// if given; the home (`home` set) rides Tor, its probe and ceiling over
/// `rates`, the observer its direct peer.
fn memory_host(
    s: &Setup,
    uplink: Option<MemoryUplink>,
    home: Option<(Rates, p2p::codec::PaceRef, PeerId)>,
    key: Option<p2p::Keypair>,
) -> (Host, HostHandle, p2p::Events, PeerId, Multiaddr) {
    let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
    let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
    let identity = key.map_or(Identity::FreshPerSession, |k| Identity::Stable(Box::new(k)));
    let mut cfg = HostConfig::memory(identity, vec![addr.clone()]);
    cfg.gossip_heartbeat = s.heartbeat;
    cfg.kademlia = false;
    cfg.memory_uplink = uplink;
    cfg.memory_latency = s.one_way;
    cfg.identify_interval = s.peer_identify;
    // A home's askers reach its onion host over Tor: their requests' slow
    // answers back off (`HostConfig::sync_backoff`), as on an onion address.
    cfg.memory_rides_tor = s.sinks_tor;
    if let Some((rates, pace, observer)) = home {
        // The home's own pushes. The peers keep libp2p's 5 minutes: with an
        // hour on every host, 2 of 6 twenty-minute runs lost the observer's
        // votes for good part way through (not understood yet).
        cfg.identify_interval = s.identify;
        cfg.memory_rides_tor = true;
        cfg.lower_ranked = rates;
        cfg.peers_pace = Some(pace);
        cfg.gossip_mesh = s.mesh.map(|d| (d.saturating_sub(1).max(1), d, d));
        // Every vote straight to the observer, whatever the mesh: one that
        // reaches it by gossip's IHAVE and IWANT is a heartbeat and a round
        // trip late, which isn't the uplink's queue.
        cfg.direct_peers = vec![observer];
        // A base of the whole run (its idle start); connections old enough
        // to relax after 2 s.
        cfg.probe.base_window = Duration::from_secs(600);
        cfg.probe.bucket = Duration::from_secs(1);
        cfg.probe.old_after = Duration::from_secs(2);
        cfg.probe.tor.ceiling.relax_every = s.relax_every;
        cfg.probe.tor.ceiling.relax_step = s.relax_step;
        cfg.probe.tor.ceiling.idle_steps = s.idle_steps;
        cfg.probe.tor.busy_for = s.busy_for;
        cfg.answer_streams = s.answer_streams;
        // The chain's stand-in answers blocks requests on the history
        // protocol: each answer's stream counts with the budgets' bytes.
        cfg.lower_ranked_answers = vec![SyncProtocol::History];
    }
    let (host, handle, events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    (host, handle, events, id, addr)
}

/// A daily vote's size: P53 section 7.2's 197-byte body and its 4-byte
/// header, as below_votes_link's.
const VOTE_BYTES: usize = 201;

/// A vote: [`VOTE_BYTES`], its source and number first.
fn vote(src: u8, i: u32) -> Vec<u8> {
    let mut v = vec![0xD0, src];
    v.extend_from_slice(&i.to_be_bytes());
    v.resize(VOTE_BYTES, 0x5A);
    v
}

/// One run at a time, on a runtime of its own: the runs measure time.
fn one_at_a_time<F: std::future::Future>(f: F) -> F::Output {
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap().block_on(f)
}

async fn run(s: Setup) -> Outcome {
    let uplink = match s.link {
        Link::Bucket => MemoryUplink::new(s.uplink),
        Link::Arti(depth) => MemoryUplink::arti(s.uplink, depth).holding_flushes(s.hold),
    };
    // The home: its answers' sender and the chain's stand-in.
    let votes = VoteClock::default();
    let answers = AnswerSender::new(Arc::new(Budget::home()), votes.clone());
    let answers = Arc::new(if s.ceiling { answers } else { answers.without_ceiling() });
    let rates = Rates { answers: Some(s.answers), chain: Some(s.chain), measured_upload: None };
    let observer_key = p2p::Keypair::generate_ed25519();
    let observer_id = observer_key.public().to_peer_id();
    let (home, hh, mut hevents, hid, haddr) =
        memory_host(&s, Some(uplink.clone()), Some((rates, answers.pieces(), observer_id)), None);
    home.spawn();
    if s.hold_answers {
        tokio::spawn(votes.clone().follow(hh.daily_votes_sent()));
    }
    tokio::spawn(answers.clone().follow_delay(hh.lower_ranked_delay()));
    let chain = Arc::new(ChainStandIn::new(s.chain, s.ceiling, hh.clone()));
    tokio::spawn(chain.clone().follow(hh.lower_ranked_delay()));
    let answered = Arc::new(AtomicU64::new(0));
    {
        let (h, chain, answers, answered) = (hh.clone(), chain.clone(), answers.clone(), answered.clone());
        tokio::spawn(async move {
            let limit = Mutex::new(AnswerLimit::default());
            let epoch = Instant::now();
            while let Some(ev) = hevents.recv().await {
                let Event::SyncRequest(r) = ev else { continue };
                let (h, peer) = (h.clone(), r.peer);
                match r.protocol {
                    SyncProtocol::History => {
                        let chain = chain.clone();
                        tokio::spawn(async move { chain.send(peer, r.responder).await });
                    }
                    SyncProtocol::Peers => {
                        let now_ms = epoch.elapsed().as_millis() as u64;
                        if !limit.lock().unwrap().take_bytes(peer, now_ms, PEERS_ANSWER, false) {
                            tokio::spawn(async move {
                                let _ = h.respond(r.responder, b"refused".to_vec()).await;
                            });
                            continue;
                        }
                        let (answers, answered) = (answers.clone(), answered.clone());
                        tokio::spawn(async move {
                            let reply = LinkReply { handle: h, responder: r.responder };
                            if answers.send(peer, vec![7; PEERS_ANSWER], reply).await
                                == node_net::below_votes::Sent::Written
                            {
                                answered.fetch_add(PEERS_ANSWER as u64, Ordering::Relaxed);
                            }
                        });
                    }
                    _ => {
                        tokio::spawn(async move {
                            let _ = h.respond(r.responder, b"ok".to_vec()).await;
                        });
                    }
                }
            }
        });
    }
    // The sinks and the feeder, all dialing the home; sink 0 observes.
    let arrivals: Arc<Mutex<HashMap<(u8, u32), Instant>>> = Arc::default();
    let drops: Arc<Mutex<Vec<(usize, Instant, String)>>> = Arc::default();
    let reasked: Arc<Mutex<Vec<Instant>>> = Arc::default();
    let errors: Arc<Mutex<std::collections::BTreeMap<String, u64>>> = Arc::default();
    let mut peers = Vec::new();
    let mut observer_key = Some(observer_key);
    for k in 0..=SINKS {
        let spread = Duration::from_secs(300 + 7 * k as u64);
        let ps = Setup { peer_identify: s.identify_spread.then_some(spread).or(s.peer_identify), ..s };
        let (host, h, mut events, _, _) = memory_host(&ps, None, None, observer_key.take());
        host.spawn();
        let (arrivals, drops) = (arrivals.clone(), drops.clone());
        tokio::spawn(async move {
            while let Some(ev) = events.recv().await {
                if let Event::PeerBroken { reason, .. } = &ev {
                    drops.lock().unwrap().push((k, Instant::now(), reason.clone()));
                }
                let Event::Message(m) = ev else { continue };
                if k == 0 && m.topic == Topic::Votes && m.data.len() == VOTE_BYTES && m.data[0] == 0xD0 {
                    let i = u32::from_be_bytes(m.data[2..6].try_into().unwrap());
                    arrivals.lock().unwrap().entry((m.data[1], i)).or_insert_with(Instant::now);
                }
            }
        });
        h.dial(haddr.clone().with_p2p(hid).unwrap()).await.unwrap();
        peers.push(h);
    }
    let feeder = peers[SINKS].clone();
    let observer = peers[0].clone();
    // Each peer meshed with the home, and the home with the feeder (the
    // observer is the home's direct peer).
    let deadline = Instant::now() + Duration::from_secs(60);
    let feeder_id = peers[SINKS].local_peer_id();
    assert_eq!(peers[0].local_peer_id(), observer_id);
    loop {
        let mut all = true;
        for h in &peers {
            all &= h.mesh_peers(Topic::Votes).await.unwrap().contains(&hid);
        }
        let mesh = hh.mesh_peers(Topic::Votes).await.unwrap();
        let meshed = match s.mesh {
            // The what-if's smaller mesh: the home prunes the rest, and the
            // feeder's votes reach it by its flood publish.
            Some(d) => mesh.len() >= d,
            None => all && mesh.len() >= 6 && mesh.contains(&feeder_id),
        };
        if meshed {
            break;
        }
        assert!(Instant::now() < deadline, "no votes mesh");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Every connection's base taken idle, as on a host whose connections
    // are older than any degrade: taken in a queue already growing, a base
    // masks it. With the probe on any send (`busy_for` zero) from idle
    // probes, which run while the host is told of lower-ranked bytes, none
    // here. A home's probe waits for its floors' share, so there its base
    // comes from the pings every 15 s, as in production: one after the
    // dials' own bytes (identify, the meshes) have gone.
    let idle_for = if s.busy_for.is_zero() {
        Duration::from_secs(6)
    } else {
        p2p::provisional::PING_INTERVAL + Duration::from_secs(2)
    };
    let idle_until = Instant::now() + idle_for;
    let mesh_now = hh.mesh_peers(Topic::Votes).await.unwrap();
    while Instant::now() < idle_until {
        for p in &mesh_now {
            hh.note_lower_ranked(*p, 0);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }

    // A home's session host on the same uplink, with sinks of its own.
    let session = match s.session {
        None => None,
        Some(ceiling) => {
            let port = NEXT_PORT.fetch_add(1, Ordering::Relaxed);
            let addr: Multiaddr = format!("/memory/{port}").parse().unwrap();
            let mut cfg = HostConfig::memory(Identity::FreshPerSession, vec![addr.clone()]);
            cfg.gossip_heartbeat = s.heartbeat;
            cfg.kademlia = false;
            cfg.memory_uplink = Some(uplink.clone());
            cfg.memory_latency = s.one_way;
            cfg.memory_rides_tor = true;
            cfg.identify_interval = s.identify;
            cfg.ceiling = ceiling;
            cfg.lower_ranked = Rates { answers: None, chain: Some(SESSION_CHAIN), measured_upload: None };
            cfg.lower_ranked_answers = vec![SyncProtocol::History];
            cfg.probe.base_window = Duration::from_secs(600);
            cfg.probe.bucket = Duration::from_secs(1);
            cfg.probe.old_after = Duration::from_secs(2);
            cfg.probe.tor.busy_for = s.busy_for;
            let (host, sh, mut sevents) = Host::new(cfg, AcceptAll).expect("session host");
            let sid = host.local_peer_id();
            host.spawn();
            let stand_in = Arc::new(ChainStandIn::new(SESSION_CHAIN, true, sh.clone()));
            tokio::spawn(stand_in.clone().follow(sh.lower_ranked_delay()));
            {
                let stand_in = stand_in.clone();
                tokio::spawn(async move {
                    while let Some(ev) = sevents.recv().await {
                        if let Event::SyncRequest(r) = ev {
                            let stand_in = stand_in.clone();
                            tokio::spawn(async move { stand_in.send(r.peer, r.responder).await });
                        }
                    }
                });
            }
            let mut sinks = Vec::new();
            for _ in 0..SESSION_SINKS {
                let (host, h, mut events, _, _) = memory_host(&s, None, None, None);
                host.spawn();
                tokio::spawn(async move { while events.recv().await.is_some() {} });
                h.dial(addr.clone().with_p2p(sid).unwrap()).await.unwrap();
                sinks.push(h);
            }
            // Every connection's base from idle probes, as the home's.
            let until = Instant::now() + Duration::from_secs(6);
            let ids: Vec<PeerId> = sinks.iter().map(|h| h.local_peer_id()).collect();
            while Instant::now() < until {
                for p in &ids {
                    sh.note_lower_ranked(*p, 0);
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
            Some((sh, sid, stand_in, sinks))
        }
    };

    // The load.
    let start = Instant::now();
    let end = start + s.run;
    if let Some((_, sid, _, sinks)) = &session {
        for h in sinks {
            for _ in 0..OPEN_PER_SINK {
                let (h, sid) = (h.clone(), *sid);
                tokio::spawn(async move {
                    while Instant::now() < end {
                        let _ = tokio::time::timeout(
                            Duration::from_secs(60),
                            h.request(sid, SyncProtocol::History, b"blocks".to_vec()),
                        )
                        .await;
                    }
                });
            }
        }
    }
    let session_lowest: Arc<Mutex<Option<f64>>> = Arc::default();
    if let Some((sh, _, _, _)) = &session {
        let (lowest, mut view) = (session_lowest.clone(), sh.lower_ranked_delay());
        tokio::spawn(async move {
            while Instant::now() < end {
                if let Some(c) = view.borrow_and_update().caps.and_then(|c| c.chain) {
                    let mut l = lowest.lock().unwrap();
                    *l = Some(l.map_or(c, |x: f64| x.min(c)));
                }
                if tokio::time::timeout(Duration::from_millis(500), view.changed()).await.is_ok_and(|r| r.is_err()) {
                    return;
                }
            }
        });
    }
    let written_from = uplink.written();
    let probe_from = hh.lower_ranked_delay().borrow().probe_bytes;
    // The lower-ranked load waits out a pause.
    let pause = s.pause.map(|(at, len)| (start + at, start + at + len));
    let paused = move || async move {
        if let Some((from, to)) = pause {
            let now = Instant::now();
            if now >= from && now < to {
                tokio::time::sleep_until(tokio::time::Instant::from_std(to)).await;
            }
        }
    };
    for (k, h) in peers[..SINKS].iter().enumerate().filter(|_| s.chain_load) {
        for j in 0..OPEN_PER_SINK {
            let (h, errors, reasked) = (h.clone(), errors.clone(), reasked.clone());
            let lag = phase(s.seed, (10 + k * OPEN_PER_SINK + j) as u64, Duration::from_secs(1));
            tokio::spawn(async move {
                tokio::time::sleep(lag).await;
                while Instant::now() < end {
                    paused().await;
                    let got = tokio::time::timeout(
                        Duration::from_secs(60),
                        h.request(hid, SyncProtocol::History, b"blocks".to_vec()),
                    )
                    .await;
                    if let Ok(Err(p2p::HostError::Backoff { left, .. })) = &got {
                        // Over Tor this asker backs off the home's blocks:
                        // it waits the backoff out, as node-net's port does.
                        *errors.lock().unwrap().entry("backed off".to_string()).or_default() += 1;
                        tokio::time::sleep(*left).await;
                        reasked.lock().unwrap().push(Instant::now());
                        continue;
                    }
                    let failed = match got {
                        Ok(Ok(_)) => None,
                        Ok(Err(e)) => Some(e.to_string().chars().take(80).collect::<String>()),
                        Err(_) => Some("no answer in 60 s".to_string()),
                    };
                    if let Some(e) = failed {
                        *errors.lock().unwrap().entry(e).or_default() += 1;
                        // A host that dropped the home fails at once: not
                        // in a tight loop.
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                }
            });
        }
    }
    for h in &peers[1..=s.askers] {
        match s.ask_every {
            Some(every) => {
                let h = h.clone();
                tokio::spawn(async move {
                    let mut next = tokio::time::Instant::now();
                    while Instant::now() < end {
                        paused().await;
                        let h = h.clone();
                        tokio::spawn(async move {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(20),
                                h.request(hid, SyncProtocol::Peers, b"peers".to_vec()),
                            )
                            .await;
                        });
                        next = (next + every).max(tokio::time::Instant::now());
                        tokio::time::sleep_until(next).await;
                    }
                });
            }
            None => {
                for _ in 0..OPEN_PER_SINK {
                    let h = h.clone();
                    tokio::spawn(async move {
                        while Instant::now() < end {
                            paused().await;
                            let got = tokio::time::timeout(
                                Duration::from_secs(20),
                                h.request(hid, SyncProtocol::Peers, b"peers".to_vec()),
                            )
                            .await;
                            let dropped = matches!(
                                &got,
                                Ok(Err(p2p::HostError::Request(e))) if e.kind == p2p::RequestFailure::Dropped
                            );
                            if dropped {
                                // A `/peers` request to a home that dropped
                                // this asker fails at once, with no dial:
                                // not in a tight loop.
                                tokio::time::sleep(Duration::from_millis(250)).await;
                            }
                        }
                    });
                }
            }
        }
    }
    if s.control {
        let (h, (bytes, every)) = (hh.clone(), CONTROL);
        let first = tokio::time::Instant::now() + phase(s.seed, 3, every);
        tokio::spawn(async move {
            let (mut next, mut n) = (first, 0u32);
            while Instant::now() < end {
                tokio::time::sleep_until(next).await;
                // Numbered: gossipsub drops a copy of a message it has.
                let mut data = vec![0xC0; bytes];
                data[..4].copy_from_slice(&n.to_be_bytes());
                let _ = h.publish(Topic::Reports, data).await;
                (next, n) = (next + every, n + 1);
            }
        });
    }
    if let Some(every) = s.sync_every {
        let h = observer.clone();
        let lag = phase(s.seed, 2, every);
        tokio::spawn(async move {
            tokio::time::sleep(lag).await;
            while Instant::now() < end {
                let h = h.clone();
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(10),
                        h.request(hid, SyncProtocol::Votes, b"sync".to_vec()),
                    )
                    .await;
                });
                tokio::time::sleep(every).await;
            }
        });
    }
    // The ceiling every 100 ms, and the lower-ranked data sent by then.
    let path: Arc<Mutex<Vec<(Duration, DelayView)>>> = Arc::default();
    let lower_sent: Arc<Mutex<Vec<(f64, u64)>>> = Arc::default();
    {
        let (path, delays, lower_sent) = (path.clone(), hh.lower_ranked_delay(), lower_sent.clone());
        let (chain, answered) = (chain.clone(), answered.clone());
        tokio::spawn(async move {
            while Instant::now() < end + Duration::from_secs(3) {
                path.lock().unwrap().push((start.elapsed(), delays.borrow().clone()));
                let sent = chain.sent.load(Ordering::Relaxed) + answered.load(Ordering::Relaxed);
                lower_sent.lock().unwrap().push((start.elapsed().as_secs_f64(), sent));
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
    }
    if let Some((at, rate)) = s.recover {
        let uplink = uplink.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(tokio::time::Instant::from_std(start + at)).await;
            uplink.set_rate(rate);
        });
    }
    // The votes: the feeder's (source 1, two hops) and the home's own
    // (source 0, one hop).
    let sent: Arc<Mutex<Vec<(u8, u32, Instant)>>> = Arc::default();
    let mut tasks = Vec::new();
    for (src, by, every) in [(0u8, hh.clone(), s.own_every), (1u8, feeder.clone(), s.feeder_every)] {
        let sent = sent.clone();
        let first = tokio::time::Instant::now() + phase(s.seed, u64::from(src), every);
        tasks.push(tokio::spawn(async move {
            tokio::time::sleep_until(first.min(tokio::time::Instant::from_std(end))).await;
            let mut i = 0u32;
            while Instant::now() < end {
                let at = Instant::now();
                if by.publish(Topic::Votes, vote(src, i)).await.is_ok() {
                    sent.lock().unwrap().push((src, i, at));
                }
                i += 1;
                // Not past the load's end: a home's own vote may come once.
                tokio::time::sleep_until((first + every * i).min(tokio::time::Instant::from_std(end))).await;
            }
        }));
    }
    for t in tasks {
        t.await.unwrap();
    }
    let link_rate = (uplink.written() - written_from) as f64 / start.elapsed().as_secs_f64();
    let probe_bytes = hh.lower_ranked_delay().borrow().probe_bytes - probe_from;
    let elapsed = start.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_secs(3)).await;

    // The spells, from the path: a spell that measured a rate changed the
    // view's latest rate. The first spell is the first that measured one
    // (a blip read and gone before a rate is not a degrade's queue).
    let path = path.lock().unwrap().clone();
    let spells = spells_of(&path);
    let spell = spells.iter().find(|x| x.2).map(|x| (x.0, x.1));
    let holds = |v: &DelayView| v.tor.map_or(0, |t| t.ceiling.holds);
    let holds_at: Vec<f64> =
        path.windows(2).filter(|w| holds(&w[1].1) > holds(&w[0].1)).map(|w| w[1].0.as_secs_f64()).collect();
    let spell_end = spell.map(|(_, e)| e);
    let ceiling_at = |t: f64| {
        path.iter().find(|(at, _)| at.as_secs_f64() >= t).and_then(|(_, v)| v.tor.and_then(|t| t.ceiling.ceiling))
    };
    let resumed = s.pause.map(|(at, len)| (at + len).as_secs_f64());
    let burst = resumed.and_then(|r| spells.iter().find(|x| x.2 && x.0 >= r)).map(|x| (x.0, x.1));
    let got = arrivals.lock().unwrap().clone();
    let mut out = Outcome { votes: sent.lock().unwrap().len(), spell, burst_spell: burst, ..Outcome::default() };
    out.first_cut = spell_end.and_then(ceiling_at);
    out.spell_spans = spells.iter().map(|x| (x.0, x.1)).collect();
    out.holds_at = holds_at;
    out.resumed_at = resumed.and_then(|r| ceiling_at(r - 0.15));
    out.before_pause = s.pause.and_then(|(at, _)| ceiling_at(at.as_secs_f64() - 0.15));
    out.burst_cut = burst.and_then(|(_, e)| ceiling_at(e));
    let (mut during, mut after) = (Vec::new(), Vec::new());
    for (src, i, at) in sent.lock().unwrap().iter() {
        let Some(t) = got.get(&(*src, *i)) else {
            out.missing += 1;
            continue;
        };
        let hops = if *src == 0 { 1 } else { 2 };
        let wait = t.saturating_duration_since(*at).saturating_sub(s.one_way * hops);
        let when = at.saturating_duration_since(start).as_secs_f64();
        if spell_end.is_some_and(|e| when < e) {
            out.slowest_first = out.slowest_first.max(wait);
            during.push(wait);
        } else if resumed.is_some_and(|r| when >= r && burst.is_none_or(|(_, e)| when < e)) {
            // The burst after a pause opens a first spell of its own.
            out.slowest_burst = out.slowest_burst.max(wait);
        } else {
            if wait > out.slowest_after {
                (out.slowest_after, out.slowest_after_at) = (wait, when);
            }
            after.push(wait);
        }
    }
    during.sort();
    after.sort();
    out.median_first = during.get(during.len() / 2).copied().unwrap_or_default();
    out.median_after = after.get(after.len() / 2).copied().unwrap_or_default();
    out.most_read = path.iter().filter_map(|(_, v)| v.tor.and_then(|t| t.delay)).max();
    let last = path.last().map(|(_, v)| v.clone()).unwrap_or_default();
    let ceiling_view = last.tor.map(|t| t.ceiling).unwrap_or_default();
    out.spells = ceiling_view.spells;
    out.lowest = ceiling_view.lowest;
    out.end_ceiling = ceiling_view.ceiling;
    out.delivered = path.iter().find_map(|(_, v)| v.tor.and_then(|t| t.ceiling.delivered)).map(|d| (d.rate, d.others));
    out.path = path
        .iter()
        .filter(|(t, _)| t.as_millis() % 1_000 < 100)
        .map(|(t, v)| (t.as_secs() as u32, v.tor.and_then(|t| t.ceiling.ceiling).map(|c| c as u32)))
        .collect();
    out.delays = path
        .iter()
        .filter(|(t, _)| t.as_millis() % 1_000 < 100)
        .map(|(t, v)| (t.as_secs() as u32, v.tor.and_then(|t| t.delay).map(|d| d.as_millis() as u32)))
        .collect();
    let mut waits: std::collections::BTreeMap<u32, u32> = Default::default();
    for (src, i, at) in sent.lock().unwrap().iter() {
        let hops = if *src == 0 { 1 } else { 2 };
        let wait = got
            .get(&(*src, *i))
            .map_or(u32::MAX, |t| t.saturating_duration_since(*at).saturating_sub(s.one_way * hops).as_millis() as u32);
        let second = at.saturating_duration_since(start).as_secs() as u32;
        let w = waits.entry(second).or_default();
        *w = (*w).max(wait);
    }
    out.waits = waits.into_iter().collect();
    out.link_rate = link_rate;
    let since = |t: Instant| {
        if t >= start {
            t.duration_since(start).as_secs_f64()
        } else {
            -start.duration_since(t).as_secs_f64()
        }
    };
    out.drops = drops.lock().unwrap().iter().map(|(k, t, r)| (*k, since(*t), r.clone())).collect();
    out.request_errors = errors.lock().unwrap().clone();
    out.chain_rate = chain.sent.load(Ordering::Relaxed) as f64 / elapsed;
    out.refused = chain.refused.load(Ordering::Relaxed);
    out.refused_at = chain.refused_at.lock().unwrap().iter().map(|t| since(*t)).collect();
    out.reasked_at = reasked.lock().unwrap().iter().map(|t| since(*t)).collect();
    out.answers_rate = answered.load(Ordering::Relaxed) as f64 / elapsed;
    out.probe_share = probe_bytes as f64 / (elapsed * s.uplink as f64);
    let share = (s.chain.floor + s.answers.floor) * s.busy_for.as_secs_f64();
    let lower_sent = lower_sent.lock().unwrap().clone();
    out.share_at = if share > 0.0 {
        lower_sent.iter().find_map(|&(t, sent)| {
            let before = lower_sent.iter().rev().find(|(u, _)| *u <= t - 10.0).map_or(0, |(_, b)| *b);
            (sent.saturating_sub(before) as f64 >= share).then_some(t)
        })
    } else {
        None
    };
    out.probe_at = path.iter().find(|(_, v)| v.probe_bytes > probe_from).map(|(t, _)| t.as_secs_f64());
    if let Some((sh, _, stand_in, sinks)) = session {
        out.session_rate = stand_in.sent.load(Ordering::Relaxed) as f64 / elapsed;
        out.session_lowest = *session_lowest.lock().unwrap();
        for h in sinks.iter().chain([&sh]) {
            h.shutdown().await;
        }
    }
    for h in peers.iter().chain([&hh]) {
        h.shutdown().await;
    }
    out
}

/// The settle's clock asserts (the ruled rule's own terms), on the run's
/// path (steps and cuts every second) and its holds (every 100 ms):
/// 1. never faster than the clock: each step at least 58 s after the step
///    or cut before it (59 s, less the second's sampling of each);
/// 2. the climb alive: at least 5 steps in the 10 minutes after the first
///    spell's end;
/// 3. no unexplained stall: every gap of more than 61 s before a step (or
///    before the run's end, while capped) has a reading that held the
///    clock in it, at least 58 s before the gap's end.
fn clock_holds(out: &Outcome) {
    let Some((_, first_end)) = out.spell else { panic!("no first spell: {out:?}") };
    let in_spell = |t: f64| out.spell_spans.iter().any(|(b, e)| t >= *b && t <= e + 1.5);
    let mut events: Vec<(f64, bool)> = Vec::new();
    for w in out.path.windows(2) {
        let (t, (a, b)) = (f64::from(w[1].0), (w[0].1, w[1].1));
        let (Some(a), Some(b)) = (a, b) else { continue };
        if t <= first_end + 1.5 || in_spell(t) && b > a {
            continue;
        }
        if b != a {
            events.push((t, b > a));
        }
    }
    let held = |from: f64, to: f64| out.holds_at.iter().any(|h| *h > from && *h <= to);
    let mut prev = first_end;
    for (t, step) in &events {
        if *step {
            assert!(t - prev >= 58.0, "a step {:.0} s after the last step or cut, at {t}: {events:?}", t - prev);
            assert!(t - prev <= 61.0 || held(prev, t - 58.0), "a stall from {prev:.0} to {t} with no hold: {events:?}");
        }
        prev = *t;
    }
    let end = f64::from(out.path.last().map_or(0, |p| p.0));
    if out.end_ceiling.is_some() && end - prev > 61.0 {
        assert!(held(prev, end - 58.0), "a stall from {prev:.0} to the end with no hold: {events:?}");
    }
    let early = events.iter().filter(|(t, step)| *step && *t > first_end && *t <= first_end + 600.0).count();
    assert!(early >= 5, "{early} steps in the 10 minutes after the first spell: {events:?}");
}

/// The spells of a run's path: each one's first standing view and its
/// first view after (seconds from the load's start), and whether it
/// measured a rate (the view's latest rate changed in it).
fn spells_of(path: &[(Duration, DelayView)]) -> Vec<(f64, f64, bool)> {
    let standing = |v: &DelayView| v.tor.is_some_and(|t| t.ceiling.standing);
    let rate = |v: &DelayView| v.tor.and_then(|t| t.ceiling.delivered);
    let mut out = Vec::new();
    let mut i = 0;
    while i < path.len() {
        if !standing(&path[i].1) {
            i += 1;
            continue;
        }
        let before = if i > 0 { rate(&path[i - 1].1) } else { None };
        let mut j = i;
        while j < path.len() && standing(&path[j].1) {
            j += 1;
        }
        let end = path.get(j).map_or(f64::INFINITY, |(t, _)| t.as_secs_f64());
        let measured = rate(&path[j.min(path.len() - 1)].1) != before;
        out.push((path[i].0.as_secs_f64(), end, measured));
        i = j;
    }
    out
}

/// The excess a run of `s` starts with, seconds a second: what the home
/// offers on the wire over the link's rate, less one. The chain at its
/// configured rate, the answers asked for, its other bytes and, on a
/// shared uplink, the session host's chain at its fixed rate, each at its
/// wire cost (measured where nothing queues).
fn excess_of(s: &Setup) -> f64 {
    let askers = s.askers as f64 / ASKERS as f64;
    let answers = match s.ask_every {
        Some(every) => ASKERS_WIRE * askers * ASK_EVERY.as_secs_f64() / every.as_secs_f64(),
        // Kept open: as fast as a home's answer budget lets, uncapped.
        None if s.askers > 0 => node_net::below_votes::HOME_BYTES_PER_SEC as f64 * peers_wire_per_byte(),
        None => 0.0,
    };
    let chain = if s.chain_load { CHAIN_WIRE * s.chain.configured } else { 0.0 };
    let session = if s.session.is_some() { CHAIN_WIRE * SESSION_CHAIN.configured } else { 0.0 };
    ((chain + answers + s.others + session) / s.uplink as f64 - 1.0).max(0.0)
}

/// When the home's probe starts in a burst of `s`: once its lower-ranked
/// bytes, in data, pass its floors' share of `busy_for` (the chain's and the
/// answers' floors), at the chain's configured rate and the answers asked
/// for. Zero with `busy_for` zero; an hour, past any run, with no
/// lower-ranked load. An estimate, early: the chain's stand-in comes up to
/// its rate over the first seconds, its sinks asking afresh as answers
/// come, so the share goes later (at 1.5 times the link 2.4 s in, against
/// this 1.05 s). The first-spell cell takes its bound from when the probe
/// started (`Outcome::probe_at`).
fn gate_of(s: &Setup) -> Duration {
    let share = (s.chain.floor + s.answers.floor) * s.busy_for.as_secs_f64();
    let chain = if s.chain_load { s.chain.configured } else { 0.0 };
    let answers = match s.ask_every {
        Some(every) => (s.askers * PEERS_ANSWER) as f64 / every.as_secs_f64(),
        None if s.askers > 0 => (node_net::below_votes::HOME_BYTES_PER_SEC as f64).min(s.answers.configured),
        None => 0.0,
    };
    let rate = chain + answers;
    let secs = if share <= 0.0 {
        0.0
    } else if rate > 0.0 {
        (share / rate).min(3_600.0)
    } else {
        3_600.0
    };
    Duration::from_secs_f64(secs)
}

/// The first spell's bound for `s`, at its excess, round trip and when its
/// probe starts.
fn bound_of(s: &Setup) -> Duration {
    first_spell_bound(excess_of(s), s.one_way * 2, gate_of(s))
}

/// What a first-spell vote of `s` waits beyond the queue's bound, derived
/// ([`VIEW_EVERY`]): the queue grows at its excess until the budgets see
/// the cut, the vote follows a piece's cells, and its own way. It holds
/// while Tor's line holds the spell's queue ([`line_holds`]).
fn extra_of(s: &Setup) -> Duration {
    let copies = (SINKS * p2p::transport::CELL) as f64;
    Duration::from_secs_f64(
        excess_of(s) * VIEW_EVERY.as_secs_f64()
            + (PIECE_WIRE as f64 + copies) / s.uplink as f64
            + OWN_WAY.as_secs_f64(),
    )
}

/// The first spell's votes are held to the bound and the derived extra.
fn limit_of(s: &Setup) -> Duration {
    bound_of(s) + extra_of(s)
}

/// Tor's line holds the first spell's queue: the bound at the link's rate
/// is within its depth. Past that the queue spills into the stream queues
/// above the line, the bytes counted run ahead of those delivered, and the
/// spell's votes wait their connections' turns too: the bound doesn't hold,
/// only the bar after the spell.
fn line_holds(s: &Setup) -> bool {
    match s.link {
        Link::Arti(depth) => bound_of(s).as_secs_f64() * s.uplink as f64 <= depth as f64,
        Link::Bucket => false,
    }
}

/// The first spell ended, with at least 5 s of votes after it, each held
/// to the 0.8 s bar.
fn spell_ends(s: &Setup, out: &Outcome) -> bool {
    out.spell.is_some_and(|(_, end)| end + 5.0 < s.run.as_secs_f64())
}

fn report(name: &str, s: &Setup, out: &Outcome) {
    eprintln!(
        "{name}: first spell slowest {:?} median {:?} (bound {:?}), after slowest {:?} median {:?}, missing {} of {}; \
         spell {:?}, spells {}, the most read {:?}, delivered {:?}, lowest {:?}, end {:?}; link {:.0} B/s, chain {:.0}, \
         answers {:.0} ({:.0}% of the link), probe {:.1}%; the slowest after sent at {:.2} s",
        out.slowest_first,
        out.median_first,
        bound_of(s),
        out.slowest_after,
        out.median_after,
        out.missing,
        out.votes,
        out.spell,
        out.spells,
        out.most_read,
        out.delivered,
        out.lowest,
        out.end_ceiling,
        out.link_rate,
        out.chain_rate,
        out.answers_rate,
        100.0 * out.answers_rate / s.uplink as f64,
        100.0 * out.probe_share,
        out.slowest_after_at
    );
    eprintln!(
        "{name}: the floors' share of {:?} sent by {:?} s, the probe from {:?} s (the gate's estimate {:?})",
        s.busy_for,
        out.share_at,
        out.probe_at,
        gate_of(s)
    );
    if !out.drops.is_empty() {
        eprintln!("{name}: drops of the home {:?}; failed blocks requests {:?}", out.drops, out.request_errors);
    }
}

/// H6's cells on Tor's queues at Arti's least depth, in cells, at 3 of the
/// feeder's votes a second: with the ceiling each holds the vote line
/// after its first spell (none missing, the spell over with time to spare,
/// every later vote within 0.8 s, the probe under 5% of the link), the
/// first spell reported against its bound and the derived extra; without
/// it each builds a queue and fails. H6's other bytes there are 59,000
/// wire bytes a second, so the cells run where they and the floors
/// leave room and Tor's line holds the first spell's queue: the onion
/// host's share at 0.70 Mbit/s, both hosts' at 0.82, 1.14 and 1.11 times
/// the link. The vote-rate and lever table, 0.5 to 23 votes
/// a second, is by hand (`cell_by_hand`; NOTE-delay-probe.md). 60 s with
/// the ceiling, 40 s without.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn h6s_cells_hold_the_vote_line_with_the_ceiling_and_fail_without() {
    for (name, uplink, chain) in
        [("onion at 0.70 Mbit/s", 88_000, ONION_CHAIN), ("both at 0.82 Mbit/s", 102_000, BOTH_CHAIN)]
    {
        h6_cell(name, Setup { run: Duration::from_secs(60), ..h6_at(3.0, uplink, chain) });
    }
}

/// The CI's subset of H6's cells: the onion host at 0.70 Mbit/s with 3 of
/// the feeder's votes a second, one seed, holds the vote line after its
/// first spell with the ceiling and fails without it. The rest of the cells are by hand or on a
/// box.
#[test]
fn h6s_onion_cell_holds_with_the_ceiling_and_fails_without() {
    h6_cell("onion at 0.70 Mbit/s", Setup { run: Duration::from_secs(60), seed: 1, ..h6_at(3.0, 88_000, ONION_CHAIN) });
}

/// One of H6's cells, `s`, with the ceiling (it holds the vote line after
/// its first spell, the first spell within its bound and the derived extra
/// where Tor's line holds it, the spell ends with time to spare, the probe
/// under 5% of the link) and 40 s without it (a queue builds and the line
/// fails).
fn h6_cell(name: &str, s: Setup) {
    let with = one_at_a_time(run(s));
    report(&format!("{name}, the ceiling"), &s, &with);
    eprintln!("{name}: the slowest vote by the second it was sent (ms): {:?}", with.waits);
    // The first spell's bound is asserted on Tor's own cell at 1.5 times
    // the link. Here it is reported, not held: 11 sinks each keep 4 blocks
    // requests open, so up to 11 connections hold a backlog, and a vote's
    // cell waits its connection's turn behind the cells of a piece on its
    // own connection, each of them a round of the others' turns. That
    // worst case, 5 x 11 cells, is 0.32 s at 0.70 Mbit/s past the bound and
    // the extra; the cells come up to 0.07 s past them at 3 votes a second.
    // The line after the spell is held.
    eprintln!(
        "{name}: the first spell's slowest vote {:?} against its bound and extra {:?}{}",
        with.slowest_first,
        limit_of(&s),
        if line_holds(&s) { "" } else { " (the spell's queue passes Tor's line)" }
    );
    assert!(with.holds_after(), "{name}: {with:?}");
    assert!(spell_ends(&s, &with), "{name}: the spell ends: {with:?}");
    assert!(with.probe_share <= 0.05, "{name}: the probe's bytes: {with:?}");
    let s = Setup { ceiling: false, run: Duration::from_secs(40), ..s };
    let without = one_at_a_time(run(s));
    report(&format!("{name}, no ceiling"), &s, &without);
    assert!(without.spells >= 1, "{name} without the ceiling: a queue built: {without:?}");
    assert!(!without.holds(limit_of(&s)), "{name} without the ceiling: {without:?}");
}

/// The first spell on Tor's own link: the home sending 1.5 times a 0.2
/// Mbit/s link (its chain and its other bytes), a 0.85 s round trip. The
/// slowest vote of the first spell is within its bound, 3.03 s, and the
/// line's jitter; every vote after it within 0.8 s. The home's probe
/// waits for its floors' share (rc.27), 2.5 to 2.6 s in, and the bound
/// taken from then is the same.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn the_first_spell_at_one_and_a_half_times_the_link_is_within_its_bound() {
    // What the home sends in all, on the wire: 1.5 times the link, its other
    // bytes in it.
    let chain = (1.5 * FIFTH_MEGABIT as f64 - TOR_OTHERS) / CHAIN_WIRE;
    let s = tor(FIFTH_MEGABIT, Share { configured: chain, floor: 2_500.0 });
    let out = one_at_a_time(run(s));
    report("first spell at 1.5 times", &s, &out);
    let excess = excess_of(&s);
    eprintln!("excess {excess:.2}: the chain and the home's other bytes at 1.5 times the link");
    assert!((excess - 0.5).abs() < 0.01, "1.5 times the link: {excess}");
    assert!(bound_of(&s) < Duration::from_millis(3_050), "about 3 s: {:?}", bound_of(&s));
    // The home's probe starts once its floors' share went, 14,500 bytes:
    // within two of the host's probe rounds of the chain sending it (2.4 s
    // in, the stand-in's 2 KB answers coming up to speed), and so within a
    // probe interval of the queue passing the target (0.8 s): by 2.8 s. The
    // bound, taken from when the probe started, is then the one above.
    assert_eq!(s.busy_for, p2p::provisional::HOME_TOR_PROBE_BUSY_FOR);
    let (Some(share_at), Some(probe_at)) = (out.share_at, out.probe_at) else { panic!("the probe ran: {out:?}") };
    assert!(probe_at <= share_at + 0.5, "the probe started {probe_at} s in, the share went {share_at} s in");
    let tor = p2p::probe::TorProbe::default();
    let by = tor.target.as_secs_f64() / excess + tor.every.as_secs_f64();
    assert!(probe_at <= by, "the probe started {probe_at} s in, past a probe interval after the target, {by} s");
    let bound = first_spell_bound(excess, s.one_way * 2, Duration::from_secs_f64(probe_at));
    eprintln!("the probe started {probe_at:.2} s in, the share went {share_at:.2} s in: the bound {bound:?}");
    assert_eq!(bound, bound_of(&s), "the bound as before");
    assert!(line_holds(&s) && out.holds(bound + extra_of(&s)) && spell_ends(&s, &out), "{out:?}");
}

/// The settle run: twenty minutes of a steady degraded link on Tor's
/// queues, both budgets loaded (the chain's stand-in and `/peers` askers),
/// the ceiling relaxing a 32nd a minute as in production. No vote over its
/// bar at any point: the first spell's within its bound and the derived
/// extra, every later one within 0.8 s, any relax spell's too; the ceiling
/// steps up every minute. The answers' and the stand-in chain's own stream
/// frames read as other bytes, so the cut lands near the floors and the
/// steps, a 32nd a minute, may not reach the link in twenty minutes: a
/// relax spell is measured by hand with `every=10` (NOTE-delay-probe.md).
/// The rate's path and the answers' share of the link are printed.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn the_ceiling_settles_on_a_steady_degraded_link() {
    let s = Setup { askers: ASKERS, run: Duration::from_secs(1_200), ..tor(DEGRADED, ONION_CHAIN) };
    let out = one_at_a_time(run(s));
    report("settle", &s, &out);
    eprintln!("the ceiling every second: {:?}", out.path);
    assert!(line_holds(&s) && out.holds(limit_of(&s)) && spell_ends(&s, &out), "{out:?}");
    // The clock, by what the ruled rule promises. Not a count of steps: a
    // count (15 once) rests on how long the ceiling sits held at the link
    // and on identify's bursts, and partly on the catch-up review 5 (L1)
    // removed, which paid out two steps for a hold of 75-107 s.
    clock_holds(&out);
    assert!(out.probe_share <= 0.05, "the probe's bytes: {out:?}");
    assert!(out.answers_rate > 0.0 && out.chain_rate > 0.0, "both budgets kept going: {out:?}");
    // With the cut above the floors the chain answers its sinks within
    // their timeout: none drops the home (at the floors, H6's cells, they
    // do: the answer path's follow-up).
    assert!(out.drops.is_empty(), "no sink dropped the home: {:?}", out.drops);
}

/// A link that recovers: degraded to 0.46 Mbit/s, the ceiling cuts; at 25 s
/// the link is 1 Mbit/s again, and the ceiling climbs back by a 32nd at
/// each relaxing (one a reading here, not a minute) until it caps nothing.
/// Without the relaxing it stays where it was cut.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn the_ceiling_climbs_back_when_the_link_recovers() {
    let s = Setup {
        askers: ASKERS,
        run: Duration::from_secs(160),
        relax_every: Duration::from_secs(1),
        recover: Some((Duration::from_secs(25), 125_000)),
        ..tor(DEGRADED, ONION_CHAIN)
    };
    let out = one_at_a_time(run(s));
    report("recovers", &s, &out);
    eprintln!("the ceiling every second: {:?}", out.path);
    assert!(out.lowest.is_some(), "it cut: {out:?}");
    assert!(out.holds_after(), "every vote after the first spell within the bar: {out:?}");
    assert_eq!(out.end_ceiling, None, "back to the budgets: {out:?}");
    let s = Setup { relax_every: Duration::from_secs(3_600), ..s };
    let out = one_at_a_time(run(s));
    report("recovers, no relaxing", &s, &out);
    eprintln!("the ceiling every second: {:?}", out.path);
    let at_recovery = out.path.iter().find(|(t, _)| *t >= 25).and_then(|(_, c)| *c);
    assert!(at_recovery.is_some(), "capped when the link recovered: {out:?}");
    assert!(
        out.end_ceiling.is_some_and(|e| e as u32 <= at_recovery.unwrap_or(0)),
        "stays capped, no higher than when the link recovered: {out:?}"
    );
}

/// A `/peers` answer's cost on Tor's wire, per byte: a 300-byte answer's
/// cell and its stream's (`p2p::host::ANSWER_STREAM_CELLS`, measured in
/// p2p's `an_answers_stream_costs_four_cells_over_tor`).
fn peers_wire_per_byte() -> f64 {
    let cell = p2p::transport::CELL as f64;
    let data = PEERS_ANSWER.div_ceil(p2p::transport::CELL_DATA) as f64 * cell;
    (data + p2p::host::ANSWER_STREAM_CELLS as f64 * cell) / PEERS_ANSWER as f64
}

/// The fill cell's answers' share, larger than a home's so that the room
/// on its link is well above the floors, and an idle chain's.
const FILL_ANSWERS: Share = Share { configured: 8_000.0, floor: 400.0 };
const FILL_CHAIN: Share = Share { configured: 1_000.0, floor: 500.0 };
/// 0.4 Mbit/s.
const FILL_LINK: u64 = 50_000;

/// `/peers` answers alone fill the link (0.4 Mbit/s, 10 askers keeping 4
/// requests open each, no chain load, the answers unheld behind votes):
/// the cut lands within 15% of the real room, (0.8 of the link less the
/// home's other bytes) over what an answer's byte costs on the wire, its
/// stream's cells in it. The other
/// bytes are a run's with no askers on the same link, and the probe's. The
/// byte's cost read off the run (the link's bytes less the other bytes,
/// over the answers' data) is within 8% of the one built from the cells.
/// Every vote after the first spell within 0.8 s. Without the answers'
/// streams counted (`HostConfig::answer_streams` false) the cut lands near
/// the floors, under 0.85 of the room.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn the_answers_alone_fill_the_link_and_the_cut_lands_at_the_room() {
    let s = Setup {
        askers: 10,
        ask_every: None,
        answers: FILL_ANSWERS,
        chain_load: false,
        // node-net's hold behind votes, a second after each, empties the
        // line every vote, and the probe's least of two readings 2 s apart
        // then reads the empty line: unheld, the answers fill it.
        hold_answers: false,
        run: Duration::from_secs(60),
        ..tor(FILL_LINK, FILL_CHAIN)
    };
    let quiet = one_at_a_time(run(Setup { askers: 0, run: Duration::from_secs(30), ..s }));
    report("no askers", &s, &quiet);
    let out = one_at_a_time(run(s));
    report("the answers fill the link", &s, &out);
    let others = quiet.link_rate + out.probe_share * s.uplink as f64;
    let room = (p2p::ceiling::OF_DELIVERED * s.uplink as f64 - others) / peers_wire_per_byte();
    let floors = FILL_ANSWERS.floor + FILL_CHAIN.floor;
    eprintln!(
        "the room {room:.0} B/s (others {others:.0}, {:.2} wire bytes an answer byte), the cut {:?}, the floors {floors}",
        peers_wire_per_byte(),
        out.first_cut
    );
    assert!(room > 2.0 * floors, "the room well above the floors: {room}");
    // An answer byte's wire cost read off the run itself, not from
    // `ANSWER_STREAM_CELLS`: the link's bytes less the other bytes, over the
    // answers' data (8.26 in `fill9`, against 8.57).
    let read = (out.link_rate - others) / out.answers_rate;
    eprintln!(
        "an answer byte's wire cost: {read:.2} read off the run, {:.2} built from the cells",
        peers_wire_per_byte()
    );
    assert!((read / peers_wire_per_byte() - 1.0).abs() <= 0.08, "the cost the room rests on: {read}");
    let cut = out.first_cut.expect("a cut");
    assert!((cut - room).abs() <= 0.15 * room, "the cut {cut} within 15% of the room {room}: {out:?}");
    assert!(out.holds_after() && spell_ends(&s, &out), "{out:?}");
    let s = Setup { answer_streams: false, ..s };
    let without = one_at_a_time(run(s));
    report("the answers fill the link, their streams not counted", &s, &without);
    let cut = without.first_cut.expect("a cut");
    eprintln!("without the streams: the cut {cut:.0} B/s against the room {room:.0}");
    assert!(cut < 0.85 * room, "without the streams the cut lands low: {cut} against {room}: {without:?}");
}

/// The idle climb on production's clock: the settle's load on the degraded
/// link cuts the ceiling; at 30 s the load pauses for 31 minutes (votes go
/// on), the probe stops 10 s later, and the clock's steps, a minute each,
/// bring the next burst in at least 30 steps above where the pause began,
/// or at the budgets. The link still poor, the burst's first spell cuts it
/// back within 15% of the first cut, its votes within that spell's bound
/// and the derived extra. Every other vote after the first spell within
/// 0.8 s. With the rule before 11 November (`idle_steps` false, a step
/// only at a quiet reading), run beside it on a link of its own, the burst
/// comes in under 30 steps above. 33 minutes.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn after_an_idle_spell_the_ceiling_has_climbed_and_a_poor_link_cuts_it_back() {
    let s = Setup {
        askers: ASKERS,
        run: Duration::from_secs(1_950),
        pause: Some((Duration::from_secs(30), Duration::from_secs(1_860))),
        ..tor(DEGRADED, ONION_CHAIN)
    };
    let old_rule = Setup { idle_steps: false, ..s };
    let (out, old) = one_at_a_time(async { tokio::join!(run(s), run(old_rule)) });
    let budgets = HOME_ANSWERS.configured + ONION_CHAIN.configured;
    let steps30 = (33.0f64 / 32.0).powi(30);
    report("idle", &s, &out);
    report("idle, the old rule", &old_rule, &old);
    for (name, o) in [("idle", &out), ("idle, the old rule", &old)] {
        eprintln!(
            "{name}: before the pause {:?}, as the load came back {:?}, the burst's first spell {:?} cut to {:?}              (the first cut {:?}), its slowest vote {:?} against {:?}",
            o.before_pause,
            o.resumed_at,
            o.burst_spell,
            o.burst_cut,
            o.first_cut,
            o.slowest_burst,
            limit_of(&s)
        );
    }
    let before = out.before_pause.unwrap_or(budgets);
    let back = out.resumed_at.unwrap_or(budgets);
    assert!(back >= (before * steps30).min(budgets) - 1.0, "30 steps while idle: {before} to {back}");
    let (first, burst) = (out.first_cut.expect("a first cut"), out.burst_cut.expect("the burst's cut"));
    assert!(burst <= 1.15 * first, "the poor link cut it back: {burst} against {first}");
    assert!(line_holds(&s) && out.slowest_burst <= limit_of(&s), "the burst's first spell: {out:?}");
    assert!(out.holds(limit_of(&s)) && spell_ends(&s, &out), "{out:?}");
    let before = old.before_pause.unwrap_or(budgets);
    let back = old.resumed_at.unwrap_or(budgets);
    assert!(back < (before * steps30).min(budgets) - 1.0, "the old rule climbs no 30 steps idle: {before} to {back}");
}

/// Per host: each host has its own probe and ceiling, and nothing of one
/// moves the other's. Two hosts in one process, as a home's two are, each
/// on its own line so that only shared state could carry a queue across:
/// the first's link at 0.46 Mbit/s with both budgets loaded, and its ceiling
/// cuts; the second's at 1 MB/s with the same load, and its ceiling never
/// moves.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn one_hosts_queue_never_moves_the_other_hosts_ceiling() {
    let slow = Setup { askers: ASKERS, ..tor(DEGRADED, ONION_CHAIN) };
    let fast = Setup { uplink: 1_000_000, ..slow };
    let (a, b) = one_at_a_time(async { tokio::join!(run(slow), run(fast)) });
    report("the slow host", &slow, &a);
    report("the host beside it", &fast, &b);
    assert!(a.spells >= 1 && a.lowest.is_some(), "the slow host's ceiling cut: {a:?}");
    assert!(a.holds_after() && spell_ends(&slow, &a), "the slow host's votes after its first spell: {a:?}");
    assert!(b.holds_after(), "the other host's votes: {b:?}");
    assert_eq!((b.spells, b.lowest), (0, None), "the other host's never moved: {b:?}");
}

/// A home's two hosts on one uplink, Tor's queues at 0.46 Mbit/s: the
/// onion host with its ceiling and both budgets loaded past the link, and
/// the session host without a ceiling (`HostConfig::ceiling` false), its
/// chain at its fixed 6,250 B/s to sinks of its own. The onion host's queue
/// cuts the onion host's ceiling; the session host's rate stays where it
/// was, nothing ever capping it. With a ceiling, the session host reads the
/// onion host's queue too and cuts: the timing channel the rule closes.
#[test]
#[ignore = "a long cell; run by hand or on a box"]
fn the_onion_hosts_queue_leaves_the_session_hosts_rate_unchanged() {
    let s = Setup { askers: ASKERS, run: Duration::from_secs(60), session: Some(false), ..tor(DEGRADED, ONION_CHAIN) };
    let out = one_at_a_time(run(s));
    report("the onion host beside a session host without a ceiling", &s, &out);
    eprintln!("the session host: {:.0} B/s, lowest cap {:?}", out.session_rate, out.session_lowest);
    // The first spell's bound takes the session host's bytes on the shared
    // uplink in its excess; past Tor's line the spell is reported only.
    eprintln!(
        "the onion host's first spell: slowest {:?} against its bound and extra {:?}{}",
        out.slowest_first,
        limit_of(&s),
        if line_holds(&s) { "" } else { " (the spell's queue passes Tor's line)" }
    );
    assert!(out.spells >= 1 && out.lowest.is_some(), "the onion host's ceiling cut: {out:?}");
    assert!(out.holds_after() && spell_ends(&s, &out), "the onion host's votes after its first spell: {out:?}");
    assert!(!line_holds(&s) || out.slowest_first <= limit_of(&s), "its first spell: {out:?}");
    assert_eq!(out.session_lowest, None, "nothing capped the session host: {out:?}");
    assert!(
        (out.session_rate - SESSION_CHAIN.configured).abs() <= 0.1 * SESSION_CHAIN.configured,
        "the session host kept its rate: {out:?}"
    );
    let s = Setup { session: Some(true), ..s };
    let out = one_at_a_time(run(s));
    report("the onion host beside a session host with a ceiling", &s, &out);
    assert!(out.holds_after(), "the onion host's votes after its first spell: {out:?}");
    eprintln!("the session host: {:.0} B/s, lowest cap {:?}", out.session_rate, out.session_lowest);
    assert!(
        out.session_lowest.is_some_and(|c| c < SESSION_CHAIN.configured),
        "with a ceiling the session host reads the onion host's queue and cuts: {out:?}"
    );
}

/// The home's other bytes where nothing queues (the link's wire rate less
/// the chain's and the answers' data), at 1 MB/s: H6's cell and a Tor cell
/// with askers. The wire constants above come from `cell_by_hand` runs at
/// two chain rates and five vote rates (NOTE-delay-probe.md). Run by hand.
#[test]
#[ignore = "measures the stand-in's other bytes; run by hand"]
fn others_by_hand() {
    for (name, s) in [
        ("H6", h6(1_000_000, ONION_CHAIN)),
        ("H6 without the control's stand-in", Setup { control: false, ..h6(1_000_000, ONION_CHAIN) }),
        ("H6 on the bucket", Setup { link: Link::Bucket, ..h6(1_000_000, ONION_CHAIN) }),
        ("Tor", Setup { askers: ASKERS, ..tor(1_000_000, ONION_CHAIN) }),
    ] {
        let out = one_at_a_time(run(s));
        report(name, &s, &out);
        eprintln!(
            "{name}: others {:.0} B/s (link {:.0}, chain {:.0}, answers {:.0})",
            out.link_rate - out.chain_rate - out.answers_rate,
            out.link_rate,
            out.chain_rate,
            out.answers_rate
        );
    }
}

/// One cell by hand: `TOR_CEILING_CELL` names it, `h6|tor <uplink> <chain
/// configured> <chain floor> <secs>` and any of `askers`, `nocap` (no
/// ceiling), `nocontrol` (no control stand-in), `bucket` (the bucket's
/// link), `arti=<bytes>` (Tor's line this deep), `seed=<n>`, `step=<n>`
/// (relax by one part in n), `every=<secs>` (relax that often), `hb=<ms>`
/// (gossip's heartbeat), `feed=<ms>` (the feeder's vote every), `own=<ms>`
/// (the home's own vote every), and the
/// what-ifs `mesh=<degree>` (the home's gossip mesh) and `hold=<ms>` (each
/// connection holds a flush that long), `nosync` (no observer's sync
/// requests), `identify` (identify's own 5-minute push, not an hour's),
/// `idspread` (the peers' identify at 300 s + 7 s x k, not all at 5 minutes),
/// `clearsinks` (the sinks' connections clearnet: their slow answers count
/// toward a broken peer, the must-fail of the backoff), `idall` (every
/// peer's identify hourly too, settle-f's setup), `anysend` (the home's
/// probe on any send, as until rc.26, not past its floors' share),
/// `busy=<secs>` (past what its floors send in that long),
/// `path` (its path second by second). For the depth sweep, the seeds, and looking at
/// a cell's dynamics.
#[test]
#[ignore = "one cell, by hand with TOR_CEILING_CELL"]
fn cell_by_hand() {
    let Ok(cell) = std::env::var("TOR_CEILING_CELL") else { return };
    let f: Vec<&str> = cell.split_whitespace().collect();
    let chain = Share { configured: f[2].parse().unwrap(), floor: f[3].parse().unwrap() };
    let base = if f[0] == "h6" { h6(f[1].parse().unwrap(), chain) } else { tor(f[1].parse().unwrap(), chain) };
    let value = |key: &str| f.iter().find_map(|o| o.strip_prefix(key)).map(|v| v.parse::<u64>().unwrap());
    let s = Setup {
        run: Duration::from_secs(f[4].parse().unwrap()),
        askers: if f.contains(&"askers") { ASKERS } else { 0 },
        ceiling: !f.contains(&"nocap"),
        control: base.control && !f.contains(&"nocontrol"),
        others: if f[0] == "h6" {
            h6_others(value("feed=").map_or(base.feeder_every, Duration::from_millis), !f.contains(&"nocontrol"))
        } else {
            base.others
        },
        link: if f.contains(&"bucket") {
            Link::Bucket
        } else {
            value("arti=").map_or(base.link, |d| Link::Arti(d as usize))
        },
        seed: value("seed=").unwrap_or(0),
        relax_step: value("step=").map_or(base.relax_step, |n| n as u32),
        relax_every: value("every=").map_or(base.relax_every, Duration::from_secs),
        heartbeat: value("hb=").map_or(base.heartbeat, Duration::from_millis),
        feeder_every: value("feed=").map_or(base.feeder_every, Duration::from_millis),
        own_every: value("own=").map_or(base.own_every, Duration::from_millis),
        mesh: value("mesh=").map(|d| d as usize),
        hold: value("hold=").map_or(Duration::ZERO, Duration::from_millis),
        sync_every: if f.contains(&"nosync") { None } else { base.sync_every },
        identify: if f.contains(&"identify") { None } else { base.identify },
        identify_spread: f.contains(&"idspread"),
        sinks_tor: !f.contains(&"clearsinks"),
        peer_identify: f.contains(&"idall").then_some(Duration::from_secs(3_600)),
        busy_for: if f.contains(&"anysend") {
            Duration::ZERO
        } else {
            value("busy=").map_or(base.busy_for, Duration::from_secs)
        },
        ..base
    };
    let out = one_at_a_time(run(s));
    report(&cell, &s, &out);
    eprintln!(
        "drops of the home: {:?}; failed blocks requests: {:?}; the chain refused {}",
        out.drops, out.request_errors, out.refused
    );
    if f.contains(&"path") {
        for ((t, c), (_, d)) in out.path.iter().zip(&out.delays) {
            eprintln!("t {t}: ceiling {c:?}, delay {d:?} ms");
        }
        eprintln!("the slowest vote by the second it was sent (ms): {:?}", out.waits);
        let secs = |v: &[f64]| v.iter().map(|t| format!("{t:.2}")).collect::<Vec<_>>().join(" ");
        eprintln!("the stand-in refused at (s): {}", secs(&out.refused_at));
        eprintln!("sinks asked again after a backoff at (s): {}", secs(&out.reasked_at));
    }
}
