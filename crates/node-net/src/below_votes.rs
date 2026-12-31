//! What a host sends below its daily votes (design 4.2, plan 2.8): its
//! `/peers` answers now, and the chain's bytes once the chain node's p2p
//! change is on this branch. A daily vote never waits behind them.
//!
//! **What bounds a vote's wait.** Under yamux every stream of a connection
//! shares the noise session's buffers (about 190 KiB, first in first out)
//! and, below them, TCP's or the Tor stream's. A daily vote's frame waits
//! behind every byte already handed down, and an answer counts as written
//! once the multiplexer has taken it, long before it has left the uplink.
//! So lower-ranked bytes must never be handed down faster than the uplink
//! carries them, nor much at once on one connection:
//! - **Pacing** ([`SendBudget`]): every lower-ranked byte waits for one
//!   budget, all peers together at most its rate and each peer at most a
//!   quarter of it, in bursts of about one message. A rack's is 1 MiB/s,
//!   under the 20 Mbit/s a relay needs; a home's is a quarter of a slow
//!   1 Mbit/s Tor uplink. Daily votes are never in it.
//! - **No saved-up burst** (the coordinator, 10 November; [`Budget`]): a
//!   level that filled to its cap with nothing sent starts again from
//!   empty, so the end of a hold lets out one message, then the rest at
//!   the rate.
//! - **One answer at a time** ([`AnswerSender`]): at most one answer being
//!   written to each peer, and [`ANSWERS_WRITING`] on the host, each until
//!   its last piece is written. With pieces at a peer's share each (a
//!   quarter of the budget), the two slots hold the answers to half the
//!   budget, and only two connections take answers at once.
//! - **The hold**: no answer goes out while a daily vote is on its way
//!   out, which is until [`HOLD_AFTER_VOTE`] after each vote the host
//!   published or forwarded ([`VoteClock`], from the host's
//!   `daily_votes_sent`). A vote still queued a second after it was handed
//!   over is already late, so the second covers its wait. Each host holds
//!   behind its own votes only, a home's two hosts too (the coordinator,
//!   10 November): one clock for both let any peer time the onion host's
//!   answers against the session host's votes, linking the onion host's
//!   identity to the session host and the validator's keys. Votes a host
//!   sends in IWANT replies aren't marked: on a relay paced under its link
//!   they cost a vote at most one answer's transmission.
//! - **The drop**: an answer held [`HELD_AT_MOST`] is dropped when its
//!   request times out, and the asker gets nothing; so is one whose asker
//!   stopped waiting. On a busy relay in a cycle's vote window, votes come
//!   less than a second apart for most of the window, so an answer can
//!   wait that long. A dropped answer costs its asker no turn
//!   (`exchange::Exchange::refund`), and a home never treats a slow or
//!   missing answer as a fault.
//! - **Refusals** go out at once, outside the sender: they are a few bytes,
//!   and held they would show the hold to anyone who asks.
//! - **The back-off** ([`BackOff`], clearnet): on a link slower than the
//!   budget, answers pile up below the sender before any vote comes, and
//!   no rule above sees it. The host's delay probe (`p2p::probe`, pings
//!   that wait where a vote waits) reads the queue. A delay over
//!   [`DELAY_TARGET`] halves the answers' rate, at most once per
//!   [`HALVE_AT_MOST_EVERY`], never below [`ANSWER_FLOOR`]; after
//!   [`GROW_AFTER`] readings under it the rate grows by a sixteenth of the
//!   budget's, up to it. A young reading (connections too new to trust
//!   their base) only halves. At 1.5 times a 0.5 Mbit/s link the rate is
//!   below the link within 2 s of the queue reaching the target, and the
//!   backlog drains.
//! - **The ceiling** (Tor; `p2p::ceiling`): on a host whose connections
//!   ride Tor the probe sets a ceiling on the host's lower-ranked bytes,
//!   about 0.8 times what its uplink delivers less its other bytes, split
//!   between the answers and the chain. The answers' rate is never above
//!   their share ([`lower_ranked`] tells the host their configured rate
//!   and floor). Over Tor neither the halving nor the gate acts: the probe
//!   gives them no reading.
//! - **The probe's bytes** are charged to the budget as they go, so
//!   answers and probes together stay within it. Over Tor the host's
//!   ceiling counts them among its other bytes instead: a home's two hosts
//!   share this budget, and one host's probe must not slow the other's
//!   answers.
//! - **Pieces** ([`PIECE_BYTES`], 2 KB): the host writes an answer in
//!   pieces (`p2p::codec::AnswerPace`), each after the hold, the gate and
//!   the budget. On a link shared fairly among N backed-up connections each
//!   drains at a 1/N share, so whatever a connection holds beyond its gate's
//!   last reading costs a vote behind it that share's time: a whole answer,
//!   9,300 bytes, is 1.2 s at 0.5 Mbit/s with 8 carriers; a piece is
//!   0.26 s.
//! - **The per-connection gate**: no answer goes to a peer whose own
//!   connection reads over [`DELAY_TARGET`], until it reads under: a
//!   backlog in one connection's own buffers waits there, and a peer that
//!   delays its pings slows only its own answers. A probe still out reads
//!   its age, so a queue that grows shuts the gate before the probe comes
//!   back; the gate reads every view the host publishes, the back-off only
//!   those with a new reading.
//!
//! **The merge** (plan 2.8): [`Budget`] has the shape of the chain node's
//! `p2p::chain::ChainBudget`. Once that is on this branch, node-net hands
//! one `ChainBudget` to the chain and, through [`SendBudget`], to the
//! answers, so chain bytes and answers stay under the uplink together;
//! [`Budget`] goes.

use futures::future::BoxFuture;
use p2p::PeerId;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// How long after each daily vote it published or forwarded a host holds
/// its lower-ranked bytes.
pub const HOLD_AFTER_VOTE: Duration = Duration::from_secs(1);
/// How long an answer is held at most: its request's time-out as the
/// asker sees it. An asker waits 20 s (`exchange::ASK_WITHIN`), and the
/// answer needs time on the wire, so one not sent within 15 s is dropped
/// and the asker gets nothing.
pub const HELD_AT_MOST: Duration = Duration::from_secs(15);
/// Answers being written at once on a host, at most.
pub const ANSWERS_WRITING: usize = 2;
/// How often a gated peer's answer looks at its connection's reading again.
const GATE_RECHECK: Duration = Duration::from_millis(250);
/// The pieces an answer is written in.
pub const PIECE_BYTES: usize = 2048;
/// How long a piece after an answer's first waits at most: the asker's
/// wait for the answer (`exchange::ASK_WITHIN`); past it nobody reads it.
const PIECE_WAIT: Duration = Duration::from_secs(20);

/// A home's assumed uplink: a slow Tor circuit, 1 Mbit/s, in bytes a
/// second (as the chain node's `HOME_UPLINK`).
pub const HOME_UPLINK: u64 = 125_000;
/// The lower-ranked budget at home: a quarter of [`HOME_UPLINK`].
pub const HOME_BYTES_PER_SEC: u64 = HOME_UPLINK / 4;
/// The lower-ranked budget on a rack: 1 MiB/s, under the 20 Mbit/s of
/// upload a relay needs (design 4.2).
pub const RACK_BYTES_PER_SEC: u64 = 1024 * 1024;
/// The largest single lower-ranked send, as the chain node's: a full chain
/// transaction list with its frame, larger than any `/peers` answer. A
/// burst holds one.
const LARGEST_MESSAGE: f64 = 17_000.0;
/// Peers whose share is tracked at most; the idle ones go first.
const MAX_PEERS: usize = 4096;
/// The shortest wait handed out.
const MIN_WAIT: Duration = Duration::from_millis(1);

/// The bytes a second lower-ranked traffic can send from a host, and each
/// peer's share: the one budget that both the chain's bytes and the
/// `/peers` answers draw on after the merge.
pub trait SendBudget: Send + Sync {
    /// May `bytes` go to `peer` now? Zero if so: they are then counted.
    /// Otherwise how long to wait before asking again, with nothing
    /// counted.
    fn wait(&self, peer: &PeerId, bytes: usize) -> Duration;

    /// Its configured bytes a second, which a back-off scales down from
    /// ([`BackOff`]); `None` for one that has none (tests).
    fn bytes_per_sec(&self) -> Option<f64> {
        None
    }

    /// `bytes` the host sent that never asked: the delay probe's. They are
    /// counted against all peers' level, so they shrink what answers may
    /// use and never go on top of the rate.
    fn charge(&self, _bytes: u64) {}
}

/// The queueing delay over which the back-off halves the answers' rate:
/// 100 ms, a fifth of the time a vote has inside the 0.8 s bar after a
/// half-second of jitter and its own transmission.
pub const DELAY_TARGET: Duration = Duration::from_millis(100);
/// The back-off halves at most once in this: a burst of readings over the
/// target from one queue halves once, not on every probe.
pub const HALVE_AT_MOST_EVERY: Duration = Duration::from_secs(2);
/// Readings under the target in a row after which the rate grows by a
/// sixteenth of the budget's.
pub const GROW_AFTER: u32 = 10;
/// The answers' floor: one full answer (31 records, about 9,300 bytes) a
/// second, so answers never stop.
pub const ANSWER_FLOOR: f64 = 9_300.0;

/// The answers' rate under a host's delay probe (the module's back-off):
/// halved over [`DELAY_TARGET`] at most once per [`HALVE_AT_MOST_EVERY`],
/// never below the floor; grown by a sixteenth of the configured rate after
/// [`GROW_AFTER`] readings under it, never above the configured rate; a
/// young reading only halves. Pure.
#[derive(Clone, Debug, PartialEq)]
pub struct BackOff {
    configured: f64,
    floor: f64,
    rate: f64,
    last_halving: Option<Instant>,
    prompt: u32,
}

impl BackOff {
    /// At the configured `bytes_per_sec`, floored at [`ANSWER_FLOOR`] (or
    /// the configured rate, if lower).
    pub fn new(bytes_per_sec: f64) -> Self {
        BackOff {
            configured: bytes_per_sec,
            floor: ANSWER_FLOOR.min(bytes_per_sec),
            rate: bytes_per_sec,
            last_halving: None,
            prompt: 0,
        }
    }

    /// The rate now.
    pub fn rate(&self) -> f64 {
        self.rate
    }

    /// The configured rate.
    pub fn configured(&self) -> f64 {
        self.configured
    }

    /// One reading of the host's delay at `now`, `young` if its connections
    /// are too new to trust their bases: the rate after it.
    pub fn reading(&mut self, delay: Duration, young: bool, now: Instant) -> f64 {
        if delay > DELAY_TARGET {
            self.prompt = 0;
            if self.last_halving.is_none_or(|t| now.saturating_duration_since(t) >= HALVE_AT_MOST_EVERY) {
                self.rate = (self.rate / 2.0).max(self.floor);
                self.last_halving = Some(now);
            }
        } else if !young {
            self.prompt += 1;
            if self.prompt >= GROW_AFTER {
                self.prompt = 0;
                self.rate = (self.rate + self.configured / 16.0).min(self.configured);
            }
        }
        self.rate
    }
}

/// Whether `peer`'s own connection reads over [`DELAY_TARGET`] in `view`:
/// no lower-ranked bytes go to it until it reads under. Pure.
pub fn gated(view: &p2p::probe::DelayView, peer: &PeerId) -> bool {
    view.peers.get(peer).is_some_and(|d| *d > DELAY_TARGET)
}

/// A home's onion host's answers, as its ceiling splits them: a home
/// answers with its own record only (one record of at most 287 bytes and
/// its framing, about 300 bytes), at most 30 answers an hour. The floor
/// lets one whole answer go each second, as [`ANSWER_FLOOR`] does a relay's
/// full one; the rate, four, so a backlog held behind votes clears in a
/// second. Without these, a relay's floor of 9,300 B/s held most of a slow
/// home's ceiling for answers it never sends (the coordinator, 11
/// November). Only the ceiling's split uses these; the answers' budget
/// itself stays the home's shared 31,250 B/s, which a home's few answers
/// never near.
pub const HOME_ANSWERS: p2p::ceiling::Share = p2p::ceiling::Share { configured: 1_600.0, floor: 400.0 };

/// The lower-ranked budgets a host's ceiling caps
/// (`p2p::HostConfig::lower_ranked`). `answering` is `None` for a host that
/// answers no `/peers` (a home's session host, a home Bootstrap), else
/// whether it is a home's: a home's onion host's answers take
/// [`HOME_ANSWERS`], any other's its budget `answers`' configured rate and
/// [`ANSWER_FLOOR`]. The chain's share joins at the merge with the chain
/// node's p2p change.
pub fn lower_ranked(answers: &dyn SendBudget, answering: Option<bool>) -> p2p::ceiling::Rates {
    let answers = match answering {
        None => None,
        Some(true) => Some(HOME_ANSWERS),
        Some(false) => {
            answers.bytes_per_sec().map(|r| p2p::ceiling::Share { configured: r, floor: ANSWER_FLOOR.min(r) })
        }
    };
    p2p::ceiling::Rates { answers, chain: None, measured_upload: None }
}

/// One level of a [`Budget`]: all peers', or one peer's.
#[derive(Debug)]
struct Level {
    /// Bytes that may go before any is owed (below zero: owed), and when
    /// that was counted.
    tokens: f64,
    at: std::time::Instant,
}

impl Level {
    fn new(cap: f64, now: std::time::Instant) -> Self {
        Self { tokens: cap, at: now }
    }

    /// Refills at `rate` up to `cap`. No saved-up burst: a level that
    /// filled to its cap with nothing sent starts again from empty.
    fn refill(&mut self, rate: f64, cap: f64, now: std::time::Instant) {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        let refilled = self.tokens + elapsed * rate;
        self.tokens = if refilled >= cap { 0.0 } else { refilled };
        self.at = self.at.max(now);
    }

    /// Full: a peer that may be forgotten.
    fn idle(&self, rate: f64, cap: f64, now: std::time::Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.at).as_secs_f64();
        self.tokens + elapsed * rate >= cap
    }
}

#[derive(Debug)]
struct State {
    all: Level,
    peers: HashMap<PeerId, Level>,
}

/// A send budget with the chain node's `ChainBudget` levels (at its
/// draft A and H6's round 5), until the merge puts one `ChainBudget` here:
/// all peers together at most its rate, each peer at most a quarter of
/// it. A send goes while nothing is owed, and only then are its bytes
/// counted, so it may leave a message owed. All peers' level holds a
/// message less than a quarter of a second's bytes, at least one message
/// (at home, one message at a time). Each peer's level holds nothing at
/// every rate, so each connection gets one message at a time: a pause just
/// short of a level's fill time can't let a peer's burst out at once.
///
/// **No saved-up burst.** A level, all peers' or one peer's, that has
/// filled to its cap with nothing sent starts again from empty. Filling
/// takes a span of its cap over its rate, about 0.23 s on a rack and none
/// at home, so every hold, a second at least, ends in a reset. So after a
/// hold or an idle span the first send goes at once, at most one message,
/// and the sends after it go at the rate: the end of a span never lets a
/// saved-up burst out ahead of a daily vote. A level that hasn't filled
/// keeps what it gathered, so bursts within a busy span stay within the
/// cap.
///
/// A clone shares it.
#[derive(Clone)]
pub struct Budget {
    rate: f64,
    cap: f64,
    peer_rate: f64,
    peer_cap: f64,
    state: Arc<Mutex<State>>,
}

impl fmt::Debug for Budget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Budget").field("bytes_per_sec", &self.rate).finish_non_exhaustive()
    }
}

impl Budget {
    /// A budget of `bytes_per_sec` for all peers together, a quarter of it
    /// per peer.
    pub fn new(bytes_per_sec: u64) -> Self {
        let rate = bytes_per_sec.max(1) as f64;
        let peer_rate = rate / 4.0;
        // A send goes while nothing is owed, so a level holds a message
        // less than its burst.
        let cap = (rate / 4.0).max(LARGEST_MESSAGE) - LARGEST_MESSAGE;
        // One message at a time to each peer, at every rate.
        let peer_cap = 0.0;
        let state = State { all: Level::new(cap, std::time::Instant::now()), peers: HashMap::new() };
        Self { rate, cap, peer_rate, peer_cap, state: Arc::new(Mutex::new(state)) }
    }

    /// A home's budget: [`HOME_BYTES_PER_SEC`]. Both of a home's hosts get
    /// clones of one.
    pub fn home() -> Self {
        Self::new(HOME_BYTES_PER_SEC)
    }

    /// A rack's budget: [`RACK_BYTES_PER_SEC`].
    pub fn rack() -> Self {
        Self::new(RACK_BYTES_PER_SEC)
    }

    /// The bytes a second for all peers together.
    pub fn bytes_per_sec(&self) -> u64 {
        self.rate as u64
    }

    /// The bytes a second one peer gets at most.
    pub fn per_peer_bytes_per_sec(&self) -> u64 {
        self.peer_rate as u64
    }

    /// [`SendBudget::wait`] at `now`.
    pub fn ask(&self, peer: &PeerId, bytes: usize, now: std::time::Instant) -> Duration {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let State { all, peers } = &mut *s;
        all.refill(self.rate, self.cap, now);
        if !peers.contains_key(peer) && peers.len() >= MAX_PEERS {
            let (rate, cap) = (self.peer_rate, self.peer_cap);
            peers.retain(|_, l| !l.idle(rate, cap, now));
            if peers.len() >= MAX_PEERS {
                let oldest = peers.iter().min_by_key(|(_, l)| l.at).map(|(p, _)| *p);
                if let Some(p) = oldest {
                    peers.remove(&p);
                }
            }
        }
        let one = peers.entry(*peer).or_insert_with(|| Level::new(self.peer_cap, now));
        one.refill(self.peer_rate, self.peer_cap, now);
        if all.tokens >= 0.0 && one.tokens >= 0.0 {
            let n = bytes as f64;
            all.tokens -= n;
            one.tokens -= n;
            return Duration::ZERO;
        }
        let owed = (-all.tokens / self.rate).max(-one.tokens / self.peer_rate);
        MIN_WAIT.max(Duration::from_secs_f64(owed))
    }
}

impl SendBudget for Budget {
    fn wait(&self, peer: &PeerId, bytes: usize) -> Duration {
        self.ask(peer, bytes, std::time::Instant::now())
    }

    fn bytes_per_sec(&self) -> Option<f64> {
        Some(self.rate)
    }

    fn charge(&self, bytes: u64) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.all.refill(self.rate, self.cap, std::time::Instant::now());
        s.all.tokens -= bytes as f64;
    }
}

/// When a host last handed a daily vote to gossipsub to send, from its
/// `daily_votes_sent` ([`VoteClock::follow`]). Each host has its own, a
/// home's two hosts too, so neither host's answers show the other's votes.
/// A clone shares it.
#[derive(Clone, Debug, Default)]
pub struct VoteClock(Arc<Mutex<Option<Instant>>>);

impl VoteClock {
    /// A vote went out at `at`; an earlier time changes nothing.
    pub fn mark(&self, at: Instant) {
        let mut last = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if last.is_none_or(|t| t < at) {
            *last = Some(at);
        }
    }

    /// When the last vote went out.
    pub fn last(&self) -> Option<Instant> {
        *self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Marks each vote a host sends, from its `daily_votes_sent`, until the
    /// host is gone.
    pub async fn follow(self, mut sent: tokio::sync::watch::Receiver<Option<std::time::Instant>>) {
        loop {
            if let Some(t) = *sent.borrow_and_update() {
                self.mark(Instant::from_std(t));
            }
            if sent.changed().await.is_err() {
                return;
            }
        }
    }
}

/// Until when lower-ranked bytes wait at `now`, the last vote having gone
/// out at `last`: [`HOLD_AFTER_VOTE`] after it, if that is still ahead.
/// Pure.
pub fn held_until(last: Option<Instant>, now: Instant) -> Option<Instant> {
    last.map(|t| t + HOLD_AFTER_VOTE).filter(|until| now < *until)
}

/// Where an answer goes: the open request it answers.
pub trait Reply: Send {
    /// Whether the asker still waits for it.
    fn is_open(&self) -> bool;
    /// Hands `bytes` over; ends once they are written, or never will be.
    fn send(self, bytes: Vec<u8>) -> BoxFuture<'static, ()>;
}

/// What became of an answer ([`AnswerSender::send`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sent {
    /// Handed over and written.
    Written,
    /// Held [`HELD_AT_MOST`] and dropped: the asker gets nothing.
    HeldTooLong,
    /// The asker stopped waiting first.
    Closed,
}

/// Sends a host's `/peers` answers below its daily votes (the module's
/// rules): one being written to each peer and [`ANSWERS_WRITING`] on the
/// host, paced by the budget, held behind each daily vote, dropped after
/// [`HELD_AT_MOST`].
pub struct AnswerSender {
    budget: Arc<dyn SendBudget>,
    votes: VoteClock,
    writing: Arc<tokio::sync::Semaphore>,
    turns: Mutex<HashMap<PeerId, Arc<tokio::sync::Mutex<()>>>>,
    held_at_most: Duration,
    /// The back-off, once [`AnswerSender::follow_delay`] runs, and the
    /// host's latest delay reading.
    backoff: Mutex<Option<BackOff>>,
    delay: Mutex<p2p::probe::DelayView>,
    /// The per-connection gate is on (tests turn it off).
    gate: bool,
    /// The back-off runs (tests turn it off).
    halve: bool,
    /// The answers' share of the host's ceiling, over Tor, if it caps them.
    cap: Mutex<Option<f64>>,
    /// The ceiling's share is followed (tests turn it off).
    ceiling: bool,
}

/// Forget an idle turn even when the send is cancelled. The map lock
/// keeps a new sender from taking a reference during the check.
struct TurnCleanup<'a> {
    sender: &'a AnswerSender,
    peer: PeerId,
}

impl Drop for TurnCleanup<'_> {
    fn drop(&mut self) {
        let mut turns = self.sender.turns.lock().unwrap_or_else(|e| e.into_inner());
        if turns.get(&self.peer).is_some_and(|t| Arc::strong_count(t) == 1) {
            turns.remove(&self.peer);
        }
    }
}

impl AnswerSender {
    /// A host's sender, drawing on `budget`, held behind `votes`.
    pub fn new(budget: Arc<dyn SendBudget>, votes: VoteClock) -> Self {
        Self::with_held_at_most(budget, votes, HELD_AT_MOST)
    }

    /// [`AnswerSender::new`] with another longest hold (tests).
    #[doc(hidden)]
    pub fn with_held_at_most(budget: Arc<dyn SendBudget>, votes: VoteClock, held_at_most: Duration) -> Self {
        AnswerSender {
            budget,
            votes,
            writing: Arc::new(tokio::sync::Semaphore::new(ANSWERS_WRITING)),
            turns: Mutex::new(HashMap::new()),
            held_at_most,
            backoff: Mutex::new(None),
            delay: Mutex::default(),
            gate: true,
            halve: true,
            cap: Mutex::new(None),
            ceiling: true,
        }
    }

    /// The sender without the ceiling's share: over Tor its rate stays the
    /// budget's (tests).
    #[doc(hidden)]
    pub fn without_ceiling(mut self) -> Self {
        self.ceiling = false;
        self
    }

    /// The sender without the per-connection gate (tests).
    #[doc(hidden)]
    pub fn without_gate(mut self) -> Self {
        self.gate = false;
        self
    }

    /// The sender without the back-off: the rate stays the budget's, the
    /// gate and the probe's charge as ever (tests).
    #[doc(hidden)]
    pub fn without_backoff(mut self) -> Self {
        self.halve = false;
        self
    }

    fn gated(&self, peer: &PeerId) -> bool {
        self.gate && gated(&self.delay.lock().unwrap_or_else(|e| e.into_inner()), peer)
    }

    /// Backs the answers' rate off by the host's delay probe (its
    /// `lower_ranked_delay`) and gates each peer by its own, until the host
    /// is gone: the host's own probe, never another host's. With a budget
    /// that has no configured rate, only the gate.
    pub async fn follow_delay(self: Arc<Self>, mut delays: tokio::sync::watch::Receiver<p2p::probe::DelayView>) {
        if let Some(rate) = self.budget.bytes_per_sec().filter(|_| self.halve) {
            *self.backoff.lock().unwrap_or_else(|e| e.into_inner()) = Some(BackOff::new(rate));
        }
        let (mut seen, mut charged) = (0, 0);
        loop {
            let view = delays.borrow_and_update().clone();
            // The probe's bytes come out of the answers' budget on clearnet.
            // Over Tor the host's ceiling counts them among its other bytes;
            // charged here they would cross between a home's two hosts,
            // which share one answers' budget.
            if view.probe_bytes > charged {
                if view.tor.is_none() {
                    self.budget.charge(view.probe_bytes - charged);
                }
                charged = view.probe_bytes;
            }
            // The back-off steps on new readings; the gate reads every
            // view, probes out and stale readings included.
            if view.seq != seen {
                seen = view.seq;
                if let (Some(b), Some(d)) = (self.backoff.lock().unwrap_or_else(|e| e.into_inner()).as_mut(), view.host)
                {
                    b.reading(d, view.young, Instant::now());
                }
            }
            // Over Tor, the answers' share of the host's ceiling.
            *self.cap.lock().unwrap_or_else(|e| e.into_inner()) =
                view.caps.and_then(|c| c.answers).filter(|_| self.ceiling);
            *self.delay.lock().unwrap_or_else(|e| e.into_inner()) = view;
            if delays.changed().await.is_err() {
                return;
            }
        }
    }

    /// The answers' rate now, if a back-off runs or the ceiling caps it
    /// (tests and the status): the lower of the two.
    pub fn rate(&self) -> Option<f64> {
        let backoff = self.backoff.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(BackOff::rate);
        let cap = *self.cap.lock().unwrap_or_else(|e| e.into_inner());
        match (backoff, cap) {
            (Some(b), Some(c)) => Some(b.min(c)),
            (b, c) => b.or(c),
        }
    }

    /// The bytes an answer of `bytes` is charged to the budget: scaled up
    /// as the back-off or the ceiling scales the rate down, so the budget's
    /// own levels pace it at that rate.
    fn charged(&self, bytes: usize) -> usize {
        let Some(configured) = self.budget.bytes_per_sec() else { return bytes };
        match self.rate() {
            Some(r) if r < configured && r > 0.0 => (bytes as f64 * configured / r).ceil() as usize,
            _ => bytes,
        }
    }

    /// Sends `bytes` to `peer` through `reply` once the rules let it: its
    /// turn with that peer, a writing slot, no vote on its way out, and its
    /// bytes paced. Gives up when the asker stops waiting or the answer was
    /// held [`HELD_AT_MOST`].
    pub async fn send(&self, peer: PeerId, bytes: Vec<u8>, reply: impl Reply) -> Sent {
        let deadline = Instant::now() + self.held_at_most;
        // Declare this first so the inner future releases its turn before cleanup.
        let _cleanup = TurnCleanup { sender: self, peer };
        let turn = self.turns.lock().unwrap_or_else(|e| e.into_inner()).entry(peer).or_default().clone();
        self.send_in_turn(turn, peer, bytes, reply, deadline).await
    }

    async fn send_in_turn(
        &self,
        turn: Arc<tokio::sync::Mutex<()>>,
        peer: PeerId,
        bytes: Vec<u8>,
        reply: impl Reply,
        deadline: Instant,
    ) -> Sent {
        let Ok(_turn) = tokio::time::timeout_at(deadline, turn.lock_owned()).await else {
            return Sent::HeldTooLong;
        };
        // A gated peer waits before it takes a writing slot, so it holds up
        // no other peer's answer.
        while self.gated(&peer) {
            if !reply.is_open() {
                return Sent::Closed;
            }
            if Instant::now() >= deadline {
                return Sent::HeldTooLong;
            }
            tokio::time::sleep_until((Instant::now() + GATE_RECHECK).min(deadline)).await;
        }
        let Ok(Ok(slot)) = tokio::time::timeout_at(deadline, self.writing.clone().acquire_owned()).await else {
            return Sent::HeldTooLong;
        };
        loop {
            if !reply.is_open() {
                return Sent::Closed;
            }
            let now = Instant::now();
            if now >= deadline {
                return Sent::HeldTooLong;
            }
            if let Some(until) = held_until(self.votes.last(), now) {
                tokio::time::sleep_until(until.min(deadline)).await;
                continue;
            }
            // A peer whose own connection reads over the target waits for
            // a reading under it (the probe reads every 250 ms).
            if self.gated(&peer) {
                tokio::time::sleep_until((now + GATE_RECHECK).min(deadline)).await;
                continue;
            }
            // Counted only once it may go: a wait, then the hold again. The
            // first piece only: the host's codec paces the rest.
            let wait = self.budget.wait(&peer, self.charged(bytes.len().min(PIECE_BYTES)));
            if !wait.is_zero() {
                tokio::time::sleep_until((now + wait).min(deadline)).await;
                continue;
            }
            break;
        }
        // The slot is held until the last piece is written: with answers in
        // pieces at a peer's share each, two slots hold the answers to half
        // the budget, and few connections back up at once.
        reply.send(bytes).await;
        drop(slot);
        Sent::Written
    }

    /// Waits until a piece of `bytes` of an answer to `peer`, after its
    /// first, may go: no vote on its way out, `peer` not gated, the budget
    /// letting it. Gives up waiting after [`PIECE_WAIT`].
    async fn piece_wait(&self, peer: PeerId, bytes: usize) {
        let deadline = Instant::now() + PIECE_WAIT;
        loop {
            let now = Instant::now();
            if now >= deadline {
                return;
            }
            if let Some(until) = held_until(self.votes.last(), now) {
                tokio::time::sleep_until(until.min(deadline)).await;
                continue;
            }
            if self.gated(&peer) {
                tokio::time::sleep_until((now + GATE_RECHECK).min(deadline)).await;
                continue;
            }
            let wait = self.budget.wait(&peer, self.charged(bytes));
            if wait.is_zero() {
                return;
            }
            tokio::time::sleep_until((now + wait).min(deadline)).await;
        }
    }

    /// The host's pace for this sender's answers, piece by piece
    /// (`HostConfig::peers_pace`).
    pub fn pieces(self: &Arc<Self>) -> p2p::codec::PaceRef {
        p2p::codec::PaceRef(Arc::new(Pieces(self.clone())))
    }

    /// Peers with an answer waiting or being written (tests).
    #[doc(hidden)]
    pub fn turns_kept(&self) -> usize {
        self.turns.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// An [`AnswerSender`] as the host's pace for an answer's pieces: the first
/// was paced before the answer was handed over, each later one waits for
/// the sender's rules.
struct Pieces(Arc<AnswerSender>);

impl p2p::codec::AnswerPace for Pieces {
    fn piece(&self) -> usize {
        PIECE_BYTES
    }

    fn ready(&self, peer: PeerId, bytes: usize, first: bool) -> BoxFuture<'static, ()> {
        if first {
            return Box::pin(async {});
        }
        let sender = self.0.clone();
        Box::pin(async move { sender.piece_wait(peer, bytes).await })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// An answer's later pieces wait for the hold and the budget; its first
    /// is ready at once (paced before the answer was handed over).
    #[tokio::test(start_paused = true)]
    async fn an_answers_later_pieces_wait_for_the_hold() {
        let votes = VoteClock::default();
        let sender = Arc::new(AnswerSender::new(Arc::new(Budget::new(1_000_000)), votes.clone()));
        let pace = sender.pieces();
        let peer = PeerId::random();
        let t = Instant::now();
        pace.0.ready(peer, PIECE_BYTES, true).await;
        assert_eq!(Instant::now(), t, "the first at once");
        votes.mark(Instant::now());
        pace.0.ready(peer, PIECE_BYTES, false).await;
        assert!(Instant::now() >= t + HOLD_AFTER_VOTE, "a later piece waits out the hold");
        assert_eq!(pace.0.piece(), PIECE_BYTES);
    }

    const MS: Duration = Duration::from_millis(1);

    /// A reply that counts what it wrote.
    struct Counted(Arc<AtomicUsize>, Arc<AtomicBool>);

    impl Reply for Counted {
        fn is_open(&self) -> bool {
            self.1.load(Ordering::SeqCst)
        }

        fn send(self, _: Vec<u8>) -> BoxFuture<'static, ()> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async {})
        }
    }

    /// A delay over the target halves the rate once per 2 s whatever the
    /// readings in between, never below the floor; a burst of readings over
    /// it from one queue halves once.
    #[test]
    fn the_back_off_halves_at_most_once_in_two_seconds() {
        let t = Instant::now();
        let mut b = BackOff::new(93_750.0);
        assert_eq!(b.reading(150 * MS, false, t), 46_875.0);
        for i in 1..8 {
            assert_eq!(b.reading(400 * MS, false, t + i * 250 * MS), 46_875.0, "within 2 s");
        }
        assert_eq!(b.reading(400 * MS, false, t + 2_000 * MS), 23_437.5);
        let mut at = t + 2_000 * MS;
        for _ in 0..10 {
            at += 2_000 * MS;
            b.reading(Duration::from_secs(3), false, at);
        }
        assert_eq!(b.rate(), ANSWER_FLOOR, "never below the floor");
        assert_eq!(
            BackOff::new(5_000.0).reading(Duration::from_secs(1), false, t),
            5_000.0,
            "a floor no higher than the rate"
        );
    }

    /// After 10 readings under the target the rate grows by a sixteenth of
    /// the configured rate, never above it; one over the target starts the
    /// count again.
    #[test]
    fn the_back_off_grows_by_a_sixteenth_after_ten_prompt_readings() {
        let t = Instant::now();
        let mut b = BackOff::new(160_000.0);
        b.reading(Duration::from_secs(1), false, t);
        assert_eq!(b.rate(), 80_000.0);
        for i in 0..9 {
            assert_eq!(b.reading(10 * MS, false, t + i * 250 * MS), 80_000.0);
        }
        assert_eq!(b.reading(10 * MS, false, t + 9 * 250 * MS), 90_000.0);
        for i in 0..9 {
            b.reading(10 * MS, false, t + (10 + i) * 250 * MS);
        }
        b.reading(150 * MS, false, t + 1_000 * 250 * MS);
        assert_eq!(b.rate(), 45_000.0, "halved, the count started again");
        let mut at = t + 1_000 * 250 * MS;
        for _ in 0..400 {
            at += 250 * MS;
            b.reading(10 * MS, false, at);
        }
        assert_eq!(b.rate(), 160_000.0, "never above the configured rate");
    }

    /// A young reading (connections too new to trust their bases) halves
    /// but never grows: a queue taken into a new base can't lift the rate.
    #[test]
    fn a_young_reading_only_halves() {
        let t = Instant::now();
        let mut b = BackOff::new(100_000.0);
        assert_eq!(b.reading(200 * MS, true, t), 50_000.0);
        for i in 0..50 {
            b.reading(Duration::ZERO, true, t + i * 250 * MS);
        }
        assert_eq!(b.rate(), 50_000.0, "held");
    }

    /// The probe's bytes come out of all peers' level: over a second at
    /// 100,000 B/s, eight askers asking far more than it, 3,300 bytes of
    /// probes charged leave the answers at least 3,000 bytes fewer than
    /// with none, and answers and probes together come to the second's
    /// rate and a message or two (a level that sat full starts from empty,
    /// so the first second brings no saved-up burst).
    #[test]
    fn the_probes_bytes_come_out_of_the_budget() {
        let answered = |charge: bool| {
            let b = Budget::new(100_000);
            let t0 = std::time::Instant::now();
            // Eight askers, so all peers' level is what binds, not one's share.
            let peers: Vec<PeerId> = (0..8).map(|_| PeerId::random()).collect();
            let mut answered = 0u64;
            for i in 0..=1_000u32 {
                if charge && i % 100 == 0 {
                    b.charge(300);
                }
                if b.ask(&peers[i as usize % 8], 1_000, t0 + i * MS).is_zero() {
                    answered += 1_000;
                }
            }
            answered
        };
        let (charged, free) = (answered(true), answered(false));
        assert!(charged + 3_300 <= 102_000, "answers {charged} and probes 3,300");
        assert!(free >= charged + 3_000, "the charge took its bytes: {free} without, {charged} with");
        assert!(charged >= 90_000, "the rest still goes: {charged}");
    }

    /// A peer whose own connection reads over the target is gated; one
    /// under it, or one not probed, is not.
    #[test]
    fn a_peer_over_the_target_is_gated() {
        let (slow, fine, unprobed) = (PeerId::random(), PeerId::random(), PeerId::random());
        let view = p2p::probe::DelayView {
            host: Some(20 * MS),
            peers: [(slow, 300 * MS), (fine, 50 * MS)].into_iter().collect(),
            ..Default::default()
        };
        assert!(gated(&view, &slow));
        assert!(!gated(&view, &fine));
        assert!(!gated(&view, &unprobed));
    }

    /// The sender follows its host's readings: a delay over the target
    /// halves its rate and charges each answer twice its bytes; a gated
    /// peer's answer waits while its connection reads over the target and
    /// goes once it reads under, other peers' go meanwhile.
    #[tokio::test(start_paused = true)]
    async fn the_sender_follows_its_hosts_probe() {
        let budget = Arc::new(Budget::new(100_000));
        let sender = Arc::new(AnswerSender::new(budget.clone(), VoteClock::default()));
        let (tx, rx) = tokio::sync::watch::channel(p2p::probe::DelayView::default());
        tokio::spawn(sender.clone().follow_delay(rx));
        tokio::task::yield_now().await;
        assert_eq!(sender.rate(), Some(100_000.0));
        let (slow, fine) = (PeerId::random(), PeerId::random());
        tx.send_replace(p2p::probe::DelayView {
            host: Some(150 * MS),
            peers: [(slow, 400 * MS), (fine, 50 * MS)].into_iter().collect(),
            seq: 1,
            ..Default::default()
        });
        tokio::task::yield_now().await;
        assert_eq!(sender.rate(), Some(50_000.0));
        assert_eq!(sender.charged(1_000), 2_000);
        let written = Arc::new(AtomicUsize::new(0));
        let slow_send = {
            let (s, w) = (sender.clone(), written.clone());
            tokio::spawn(async move { s.send(slow, vec![1; 10], Counted(w, Arc::new(AtomicBool::new(true)))).await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(written.load(Ordering::SeqCst), 0, "gated");
        let fine_sent = sender.send(fine, vec![1; 10], Counted(written.clone(), Arc::new(AtomicBool::new(true)))).await;
        assert_eq!(fine_sent, Sent::Written);
        tx.send_replace(p2p::probe::DelayView {
            host: Some(10 * MS),
            peers: [(slow, 10 * MS)].into_iter().collect(),
            seq: 2,
            ..Default::default()
        });
        assert_eq!(slow_send.await.unwrap(), Sent::Written, "released once under the target");
        // A probe out reads over the target before any new reading comes
        // back: the gate follows it.
        tx.send_replace(p2p::probe::DelayView {
            host: Some(10 * MS),
            peers: [(slow, 600 * MS)].into_iter().collect(),
            seq: 2,
            ..Default::default()
        });
        tokio::task::yield_now().await;
        assert!(sender.gated(&slow), "gated by a probe out, with no new reading");
        // The probe's bytes, counted by the host, come out of the budget:
        // a second's worth leaves the next answer waiting.
        tx.send_replace(p2p::probe::DelayView { probe_bytes: 100_000, seq: 3, ..Default::default() });
        tokio::task::yield_now().await;
        assert!(!budget.ask(&PeerId::random(), 10, std::time::Instant::now()).is_zero(), "the probe's bytes charged");
    }

    /// Over Tor the sender takes the answers' share of its host's ceiling:
    /// at a share of 25,000 of a 100,000 B/s budget each answer is charged
    /// four times its bytes; with no share it goes at the budget's rate; a
    /// sender without the ceiling ignores the share. The host's ceiling
    /// splits within the floors ([`lower_ranked`]: a relay's answers at
    /// their budget's rate and [`ANSWER_FLOOR`], a home onion host's at
    /// [`HOME_ANSWERS`], none for a host that answers no `/peers`).
    #[tokio::test(start_paused = true)]
    async fn the_sender_takes_its_share_of_the_ceiling() {
        let rates = lower_ranked(&Budget::new(100_000), Some(false));
        assert_eq!(rates.answers, Some(p2p::ceiling::Share { configured: 100_000.0, floor: ANSWER_FLOOR }));
        assert_eq!(rates.chain, None);
        assert_eq!(lower_ranked(&Budget::home(), Some(true)).answers, Some(HOME_ANSWERS), "a home's onion host");
        assert_eq!(lower_ranked(&Budget::home(), None).answers, None, "a host that answers no /peers");
        let capped = |answers: Option<f64>, seq: u64| p2p::probe::DelayView {
            caps: answers.map(|a| p2p::ceiling::Caps { ceiling: a, answers: Some(a), chain: None }),
            seq,
            ..Default::default()
        };
        for ceiling in [true, false] {
            let sender = AnswerSender::new(Arc::new(Budget::new(100_000)), VoteClock::default());
            let sender = Arc::new(if ceiling { sender } else { sender.without_ceiling() });
            let (tx, rx) = tokio::sync::watch::channel(p2p::probe::DelayView::default());
            tokio::spawn(sender.clone().follow_delay(rx));
            tokio::task::yield_now().await;
            tx.send_replace(capped(Some(25_000.0), 1));
            tokio::task::yield_now().await;
            if ceiling {
                assert_eq!(sender.rate(), Some(25_000.0));
                assert_eq!(sender.charged(1_000), 4_000);
            } else {
                assert_eq!(sender.rate(), Some(100_000.0), "the budget's");
                assert_eq!(sender.charged(1_000), 1_000);
            }
            tx.send_replace(capped(None, 2));
            tokio::task::yield_now().await;
            assert_eq!(sender.rate(), Some(100_000.0));
            assert_eq!(sender.charged(1_000), 1_000);
        }
        // Over Tor the probe's bytes aren't charged to the answers' budget
        // (one budget for a home's two hosts): the ceiling counts them.
        let budget = Arc::new(Budget::new(100_000));
        let sender = Arc::new(AnswerSender::new(budget.clone(), VoteClock::default()));
        let (tx, rx) = tokio::sync::watch::channel(p2p::probe::DelayView::default());
        tokio::spawn(sender.clone().follow_delay(rx));
        tokio::task::yield_now().await;
        tx.send_replace(p2p::probe::DelayView {
            probe_bytes: 100_000,
            seq: 1,
            tor: Some(p2p::probe::TorView::default()),
            ..Default::default()
        });
        tokio::task::yield_now().await;
        assert!(budget.ask(&PeerId::random(), 10, std::time::Instant::now()).is_zero(), "not charged over Tor");
    }

    fn secs(w: Duration) -> f64 {
        w.as_secs_f64()
    }

    /// All peers together get the rate; each peer a quarter; clones share
    /// one budget (the chain node's `ChainBudget` test, from
    /// empty: a new budget counts as one that sat full).
    #[test]
    fn the_rate_is_shared_by_every_peer_and_each_gets_a_quarter() {
        // 200,000 B/s: 33,000 may go before any is owed, all peers
        // together, once gathered; a peer, one message.
        let b = Budget::new(200_000);
        let t = std::time::Instant::now();
        let (p, q, r, x) = (PeerId::random(), PeerId::random(), PeerId::random(), PeerId::random());
        assert_eq!(b.ask(&p, 17_000, t), Duration::ZERO);
        // p owes 17,000 at 50,000 B/s, and all peers 17,000 at 200,000.
        let w = b.ask(&p, 25_000, t);
        assert!((secs(w) - 0.34).abs() < 1e-6, "{w:?}");
        // Others wait for the total only; a clone is the same budget.
        let w = b.clone().ask(&q, 1_000, t);
        assert!((secs(w) - 0.085).abs() < 1e-6, "{w:?}");
        // 0.1 s on, 3,000 gathered: q and r go, r leaving 15,000 owed.
        let t = t + Duration::from_millis(100);
        assert_eq!(b.ask(&q, 1_000, t), Duration::ZERO);
        assert_eq!(b.ask(&r, 17_000, t), Duration::ZERO);
        let w = b.ask(&x, 1_000, t);
        assert!((secs(w) - 0.075).abs() < 1e-6, "{w:?}");
        assert_eq!(b.ask(&x, 1_000, t + w), Duration::ZERO, "paid off at the rate");
        assert_eq!((b.bytes_per_sec(), b.per_peer_bytes_per_sec()), (200_000, 50_000));
        // A peer's share holds it back while all peers' bytes are there:
        // 0.2 s after p's 17,000, all peers gathered 23,000 (under their
        // cap of 33,000), and p still owes 7,000 at 50,000 B/s.
        let b = Budget::new(200_000);
        let t = std::time::Instant::now() + Duration::from_secs(10);
        assert_eq!(b.ask(&p, 17_000, t), Duration::ZERO);
        let t = t + Duration::from_millis(200);
        let w = b.ask(&p, 1_000, t);
        assert!((secs(w) - 0.14).abs() < 1e-6, "{w:?}: p waits for its share");
        assert_eq!(b.ask(&q, 1_000, t), Duration::ZERO, "another peer goes");
    }

    /// One message at a time to each peer, at every rate (H6's round 5): at
    /// a rack's rate, after a pause just under what a peer's level of a
    /// sixteenth of a second would take to fill, one message to that peer
    /// goes at once and the next waits. With that level, three went at
    /// once (51 KB ahead of a vote on one connection).
    #[test]
    fn one_message_at_a_time_goes_to_each_peer() {
        const M: usize = 17_000;
        let b = Budget::new(1_048_576);
        let p = PeerId::random();
        let t = std::time::Instant::now() + Duration::from_secs(10);
        assert_eq!(b.ask(&p, M, t), Duration::ZERO);
        // A sixteenth's level (48,536 bytes) would fill in 0.25 s.
        let t = t + Duration::from_millis(240);
        let went = (0..5).take_while(|_| b.ask(&p, M, t).is_zero()).count();
        assert_eq!(went, 1, "one message to the peer at once");
        // Others still go while all peers' level holds bytes.
        assert!((0..3).all(|_| b.ask(&PeerId::random(), M, t).is_zero()));
    }

    /// No saved-up burst, at a home's rate and a rack's: after an idle span
    /// one message goes at once and the next waits its bytes at the rate,
    /// all peers together and at one peer. At a rack's rate, a level that
    /// hasn't filled keeps what it gathered. With the burst saved, a rack's
    /// second send after an idle span would go at once (245,144 bytes
    /// saved for all peers).
    #[test]
    fn no_saved_up_burst_after_an_idle_span() {
        const M: usize = 17_000;
        for rate in [31_250u64, 1_048_576] {
            let b = Budget::new(rate);
            let r = rate as f64;
            let (p, q) = (PeerId::random(), PeerId::random());
            // Idle since it was made.
            let t = std::time::Instant::now() + Duration::from_secs(10);
            assert_eq!(b.ask(&p, M, t), Duration::ZERO, "{rate}: one message at once");
            let w = b.ask(&q, M, t);
            assert!((secs(w) - M as f64 / r).abs() < 1e-6, "{rate}: all peers, at the rate: {w:?}");
            // Idle again: at one peer, the second waits at its quarter.
            let t = t + Duration::from_secs(10);
            assert_eq!(b.ask(&p, M, t), Duration::ZERO, "{rate}: after a second idle span");
            let w = b.ask(&p, M, t);
            assert!((secs(w) - 4.0 * M as f64 / r).abs() < 1e-6, "{rate}: one peer, at its quarter: {w:?}");
        }
        // A busy span: 0.1 s after a send, the level gathered 87,858 bytes
        // (under its cap) and keeps them: six sends of 17,000 go, the last
        // leaving 14,142 owed.
        let b = Budget::new(1_048_576);
        let t = std::time::Instant::now() + Duration::from_secs(10);
        assert_eq!(b.ask(&PeerId::random(), M, t), Duration::ZERO);
        let t = t + Duration::from_millis(100);
        let went = (0..10).filter(|_| b.ask(&PeerId::random(), M, t).is_zero()).count();
        assert_eq!(went, 6);
    }

    /// A home's budget is a quarter of a 1 Mbit/s uplink; a rack's, 1 MiB/s,
    /// is under the 20 Mbit/s a relay needs.
    #[test]
    fn the_budgets_fit_their_uplinks() {
        assert_eq!(Budget::home().bytes_per_sec(), 31_250);
        assert_eq!(Budget::rack().bytes_per_sec(), 1_048_576);
        assert!(Budget::rack().bytes_per_sec() * 8 < 20_000_000);
    }

    /// The hold lasts a second after the last vote, and a vote marked out
    /// of order never moves the clock back.
    #[test]
    fn the_hold_is_a_second_after_the_last_vote() {
        let t = Instant::now();
        assert_eq!(held_until(None, t), None);
        assert_eq!(held_until(Some(t), t), Some(t + HOLD_AFTER_VOTE));
        assert_eq!(held_until(Some(t), t + Duration::from_millis(999)), Some(t + HOLD_AFTER_VOTE));
        assert_eq!(held_until(Some(t), t + HOLD_AFTER_VOTE), None);
        let c = VoteClock::default();
        c.mark(t + Duration::from_secs(2));
        c.clone().mark(t);
        assert_eq!(c.last(), Some(t + Duration::from_secs(2)));
    }

    /// A budget that has each send wait `wait` at its first ask, then lets
    /// it go, counting the bytes that went.
    struct Fixed {
        wait: Duration,
        asked: AtomicUsize,
        taken: AtomicUsize,
    }

    impl SendBudget for Fixed {
        fn wait(&self, _: &PeerId, bytes: usize) -> Duration {
            if self.asked.fetch_add(1, Ordering::SeqCst).is_multiple_of(2) && !self.wait.is_zero() {
                return self.wait;
            }
            self.taken.fetch_add(bytes, Ordering::SeqCst);
            Duration::ZERO
        }
    }

    fn fixed(wait: Duration) -> Arc<Fixed> {
        Arc::new(Fixed { wait, asked: AtomicUsize::new(0), taken: AtomicUsize::new(0) })
    }

    /// A reply that records when it was sent and stays in writing for
    /// `writing`; `open` says whether the asker still waits.
    #[derive(Clone)]
    struct Fake {
        log: Arc<Mutex<Vec<(u8, Instant, Instant)>>>,
        open: Arc<AtomicBool>,
        writing: Duration,
        tag: u8,
    }

    impl Fake {
        fn new(writing: Duration) -> Self {
            Fake { log: Arc::default(), open: Arc::new(AtomicBool::new(true)), writing, tag: 0 }
        }

        fn tagged(&self, tag: u8) -> Self {
            Fake { tag, ..self.clone() }
        }

        fn sent(&self) -> Vec<(u8, Instant, Instant)> {
            self.log.lock().unwrap().clone()
        }
    }

    impl Reply for Fake {
        fn is_open(&self) -> bool {
            self.open.load(Ordering::SeqCst)
        }

        fn send(self, _: Vec<u8>) -> BoxFuture<'static, ()> {
            Box::pin(async move {
                let start = Instant::now();
                tokio::time::sleep(self.writing).await;
                self.log.lock().unwrap().push((self.tag, start, Instant::now()));
            })
        }
    }

    /// The answers' time limit against a home's floor: held at most
    /// [`HELD_AT_MOST`], then [`HOME_ANSWERS`]' floor puts a home's whole
    /// answer (its own record, at most `RECORD_MAX_BYTES` and the
    /// framing) on the wire within a second, so it reaches the asker within
    /// its wait (`exchange::ASK_WITHIN`, 20 s), a second to spare.
    #[test]
    fn the_time_limit_holds_at_a_homes_floor() {
        let answer = crate::records::encode_answer(&crate::records::Answer::Records(vec![
            vec![0; crate::records::RECORD_MAX_BYTES],
        ]))
        .unwrap();
        let wire = Duration::from_secs_f64(answer.len() as f64 / HOME_ANSWERS.floor);
        assert!(wire <= Duration::from_secs(1), "{} bytes: {wire:?}", answer.len());
        assert!(HELD_AT_MOST + wire + Duration::from_secs(1) <= crate::exchange::ASK_WITHIN, "{wire:?}");
        const { assert!(HOME_ANSWERS.floor <= HOME_ANSWERS.configured) };
    }

    /// A home's answer at its floor, held as long as an answer can be: votes
    /// every half second until 1.5 s before [`HELD_AT_MOST`], then the
    /// answer paced by a budget at [`HOME_ANSWERS`]' floor and written at
    /// that rate. It reaches the asker within 20 s.
    #[tokio::test(start_paused = true)]
    async fn a_homes_answer_goes_within_the_askers_wait_at_its_floor() {
        let answer = crate::records::encode_answer(&crate::records::Answer::Records(vec![
            vec![0; crate::records::RECORD_MAX_BYTES],
        ]))
        .unwrap();
        let wire = Duration::from_secs_f64(answer.len() as f64 / HOME_ANSWERS.floor);
        let votes = VoteClock::default();
        let s = Arc::new(AnswerSender::new(Arc::new(Budget::new(HOME_ANSWERS.floor as u64)), votes.clone()));
        let fake = Fake::new(wire);
        let t0 = Instant::now();
        let task = tokio::spawn({
            let (s, f) = (s.clone(), fake.clone());
            async move { s.send(PeerId::random(), answer, f).await }
        });
        while Instant::now() + Duration::from_millis(1_500) < t0 + HELD_AT_MOST {
            votes.mark(Instant::now());
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert_eq!(task.await.unwrap(), Sent::Written);
        let (_, start, end) = fake.sent()[0];
        assert!(start - t0 < HELD_AT_MOST, "{:?}", start - t0);
        assert!(end - t0 <= crate::exchange::ASK_WITHIN, "{:?}", end - t0);
    }

    /// An answer waits while a vote is on its way out, and goes a second
    /// after the last one; votes a half second apart hold it all along.
    /// Without the hold it goes at once.
    #[tokio::test(start_paused = true)]
    async fn an_answer_waits_a_second_after_each_vote() {
        let votes = VoteClock::default();
        let s = Arc::new(AnswerSender::new(fixed(Duration::ZERO), votes.clone()));
        let fake = Fake::new(Duration::ZERO);
        let t0 = Instant::now();
        votes.mark(t0);
        let task = tokio::spawn({
            let (s, f) = (s.clone(), fake.clone());
            async move { s.send(PeerId::random(), vec![0; 300], f).await }
        });
        for i in 1..=6u64 {
            tokio::time::sleep_until(t0 + Duration::from_millis(500 * i)).await;
            votes.mark(Instant::now());
            assert!(fake.sent().is_empty(), "sent while votes go out, at {} ms", 500 * i);
        }
        assert_eq!(task.await.unwrap(), Sent::Written);
        let (_, at, _) = fake.sent()[0];
        assert_eq!(at, t0 + Duration::from_millis(3000) + HOLD_AFTER_VOTE, "a second after the last vote");
    }

    /// The answer's first piece is paced: it waits what the budget says,
    /// asks again, and the budget counts its bytes once, when it goes. The
    /// host's codec paces the later pieces, each through
    /// [`AnswerSender::pieces`]: a piece too waits for the budget and is
    /// counted once.
    #[tokio::test(start_paused = true)]
    async fn an_answer_waits_for_its_budget() {
        let budget = fixed(Duration::from_millis(700));
        let s = Arc::new(AnswerSender::new(budget.clone(), VoteClock::default()));
        let fake = Fake::new(Duration::ZERO);
        let t0 = Instant::now();
        assert_eq!(s.send(PeerId::random(), vec![0; 9_300], fake.clone()).await, Sent::Written);
        assert_eq!(fake.sent()[0].1, t0 + Duration::from_millis(700));
        assert_eq!(budget.taken.load(Ordering::SeqCst), PIECE_BYTES, "the first piece, charged once");
        let t1 = Instant::now();
        s.pieces().0.ready(PeerId::random(), 1_000, false).await;
        assert_eq!(Instant::now(), t1 + Duration::from_millis(700));
        assert_eq!(budget.taken.load(Ordering::SeqCst), PIECE_BYTES + 1_000, "a later piece, charged once");
    }

    /// One answer being written to a peer at a time, and two on the host:
    /// a peer's second answer waits for its first to be written; a third
    /// peer waits for a writing slot.
    #[tokio::test(start_paused = true)]
    async fn one_answer_a_peer_and_two_a_host_are_written_at_once() {
        let s = Arc::new(AnswerSender::new(fixed(Duration::ZERO), VoteClock::default()));
        let fake = Fake::new(Duration::from_secs(1));
        let (p, q, r) = (PeerId::random(), PeerId::random(), PeerId::random());
        let t0 = Instant::now();
        let mut tasks = Vec::new();
        for (tag, peer) in [(1, p), (2, p), (3, q), (4, r)] {
            let (s, f) = (s.clone(), fake.tagged(tag));
            tasks.push(tokio::spawn(async move { s.send(peer, vec![0; 300], f).await }));
            tokio::task::yield_now().await;
        }
        for t in tasks {
            assert_eq!(t.await.unwrap(), Sent::Written);
        }
        let start = |tag: u8| fake.sent().iter().find(|e| e.0 == tag).unwrap().1 - t0;
        assert_eq!(start(1), Duration::ZERO);
        assert_eq!(start(3), Duration::ZERO, "another peer in the second slot");
        assert_eq!(start(2), Duration::from_secs(1), "p's second after its first");
        assert_eq!(start(4), Duration::from_secs(1), "r waited for a slot");
        assert_eq!(s.turns_kept(), 0, "no turn kept once sent");
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_writer_releases_its_turn_and_slot() {
        let s = AnswerSender::new(fixed(Duration::ZERO), VoteClock::default());
        let fake = Fake::new(Duration::from_secs(1));
        let mut writer = Box::pin(s.send(PeerId::random(), vec![0; 300], fake.clone()));
        assert!(futures::poll!(&mut writer).is_pending());
        assert_eq!(s.turns_kept(), 1);
        assert_eq!(s.writing.available_permits(), ANSWERS_WRITING - 1);
        drop(writer);
        assert_eq!(s.turns_kept(), 0);
        assert_eq!(s.writing.available_permits(), ANSWERS_WRITING);
        assert!(fake.sent().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_the_last_waiter_forgets_the_turn_before_it_resumes() {
        let s = AnswerSender::new(fixed(Duration::ZERO), VoteClock::default());
        let fake = Fake::new(Duration::from_secs(1));
        let peer = PeerId::random();
        let mut writer = Box::pin(s.send(peer, vec![0; 300], fake.clone()));
        let mut waiting = Box::pin(s.send(peer, vec![0; 300], fake));
        assert!(futures::poll!(&mut writer).is_pending());
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(writer);
        assert_eq!(s.turns_kept(), 1);
        drop(waiting);
        assert_eq!(s.turns_kept(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn cancelling_a_waiter_keeps_the_peers_writes_in_order() {
        let s = AnswerSender::new(fixed(Duration::ZERO), VoteClock::default());
        let fake = Fake::new(Duration::from_secs(1));
        let peer = PeerId::random();
        let mut first = Box::pin(s.send(peer, vec![0; 300], fake.tagged(1)));
        let mut waiting = Box::pin(s.send(peer, vec![0; 300], fake.tagged(2)));
        assert!(futures::poll!(&mut first).is_pending());
        assert!(futures::poll!(&mut waiting).is_pending());
        drop(waiting);
        assert_eq!(s.turns_kept(), 1);
        let mut next = Box::pin(s.send(peer, vec![0; 300], fake.tagged(3)));
        assert!(futures::poll!(&mut next).is_pending());
        assert_eq!(s.writing.available_permits(), ANSWERS_WRITING - 1);
        assert_eq!(first.await, Sent::Written);
        assert_eq!(s.turns_kept(), 1);
        assert_eq!(next.await, Sent::Written);
        let sent = fake.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!((sent[0].0, sent[1].0), (1, 3));
        assert!(sent[0].2 <= sent[1].1);
        assert_eq!(s.turns_kept(), 0);
    }

    /// An answer held past the longest hold is dropped, the asker getting
    /// nothing; one whose asker stopped waiting goes too, at its next look.
    #[tokio::test(start_paused = true)]
    async fn an_answer_held_too_long_or_no_longer_awaited_is_dropped() {
        let votes = VoteClock::default();
        let s = Arc::new(AnswerSender::new(fixed(Duration::ZERO), votes.clone()));
        let fake = Fake::new(Duration::ZERO);
        let t0 = Instant::now();
        let task = tokio::spawn({
            let (s, f) = (s.clone(), fake.clone());
            async move { s.send(PeerId::random(), vec![0; 300], f).await }
        });
        // Votes every half second for twice the longest hold: a vote window
        // that never pauses.
        while Instant::now() < t0 + 2 * HELD_AT_MOST {
            votes.mark(Instant::now());
            tokio::time::sleep(Duration::from_millis(500)).await;
            if task.is_finished() {
                break;
            }
        }
        assert_eq!(task.await.unwrap(), Sent::HeldTooLong);
        assert!(Instant::now() - t0 <= HELD_AT_MOST + Duration::from_millis(500));
        assert!(fake.sent().is_empty(), "the asker gets nothing");

        let gone = Fake::new(Duration::ZERO);
        let task = tokio::spawn({
            let (s, f) = (s.clone(), gone.clone());
            async move { s.send(PeerId::random(), vec![0; 300], f).await }
        });
        votes.mark(Instant::now());
        tokio::time::sleep(Duration::from_millis(500)).await;
        gone.open.store(false, Ordering::SeqCst);
        assert_eq!(task.await.unwrap(), Sent::Closed);
        assert!(gone.sent().is_empty());
    }

    /// The clock follows a host's watch of votes sent.
    #[tokio::test]
    async fn the_clock_follows_the_hosts_votes() {
        let (tx, rx) = tokio::sync::watch::channel(None);
        let c = VoteClock::default();
        let task = tokio::spawn(c.clone().follow(rx));
        let t = std::time::Instant::now();
        tx.send_replace(Some(t));
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while c.last().is_none() {
            assert!(std::time::Instant::now() < end, "never marked");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(c.last(), Some(Instant::from_std(t)));
        drop(tx);
        task.await.unwrap();
    }
}
