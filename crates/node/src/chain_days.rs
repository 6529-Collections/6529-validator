//! The node's side of the 6529 chain's TDH day bridge: each day the daily
//! path computes goes to the chain once, off the daily path.
//!
//! The daily path signs real validators' daily votes, so nothing here
//! fails, delays or changes one:
//! - The driver calls [`hand_over`] in `on_computed`, after the day is
//!   computed and checked, inside `catch_unwind`. A panic is logged and the
//!   driver goes on.
//! - [`Feed`], the [`ChainDays`] the chain wires in, only queues the day's
//!   `Arc`s for its own thread, at most [`QUEUE`] day, with `try_send`. A
//!   full queue drops the day and logs it; it never waits, and takes no lock
//!   the daily path waits on.
//! - Its thread runs in two steps, each inside `catch_unwind`, logging
//!   every failure. First the handler derives the day from its records
//!   ([`Made`]); then the records (some 220-290 MB) are dropped; then the
//!   derived day is written ([`Write`]), and on a disk error written again
//!   with backoff. A slow or stalled write so holds no day's records: the
//!   one day queued behind it is all the feed holds of them.
//! - A day whose day before this node doesn't hold yet (a new validator's
//!   first days, computed before its chain has applied the day before them)
//!   is kept pending, its change list to come ([`OwnDays::derive_pending`]).
//!   The feed's thread finishes pending days every [`TICK_EVERY`] once the
//!   day before is at hand ([`OwnDays::finish_pending`]), and each day
//!   written wakes the engine. That recovers a day whose day before comes
//!   later, by this node's own write or by the chain applying it. The same
//!   tick writes again the chain's old days a disk error kept back
//!   ([`OwnDays::retry_chain_days`]).
//! - A day lost any of these ways is never given out: the chain holds the
//!   block that applies it (2.8 step 7) until the day reaches it another
//!   way. The backfill ([`crate::backfill`]) works such a day out again
//!   from this node's own stored Ethereum data and writes it through
//!   [`ChainDays::computed_again`], built by the same [`Job::of`] as the
//!   hand-over, on the node's compute lane.
//! - A day whose input the chain never takes (an unchecked input, the
//!   agreed bundle alone, a dual-run mismatch) carries no delegation events
//!   in its records, and is not queued.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::{sync_channel, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use chain_node::engine::daily::days::{BridgeError, ComputedInput, OwnDays};
use chain_node::engine::daily::DayFacts;

use crate::chain_engine::start::OnThread;
use commit::tdh::{CycleHeader, Sinks};
use node_api::ports::{AgainError, ChainDays};
use node_api::types::{ComputedCycle, ComputedRecords};
use tdh_core::consolidation::DelegationEvent;

/// Days waiting for the feed's thread, at most: with the one it works on,
/// a stalled write leaves at most this many days' records held.
pub const QUEUE: usize = 1;

/// Hands `cycle` to `days`, catching a panic: the daily path goes on
/// whatever the chain side does.
pub fn hand_over(days: &dyn ChainDays, cycle: &ComputedCycle, sinks: Sinks) {
    if catch_unwind(AssertUnwindSafe(|| days.computed(cycle, sinks))).is_err() {
        tracing::warn!(
            cycle = cycle.day,
            "chain: handing the computed day to the chain panicked; the daily path goes on"
        );
    }
}

/// The log's lines for what [`OwnDays::finish_pending`] did.
fn say_finished(f: &chain_node::engine::daily::days::Finished) {
    for day in &f.written {
        tracing::info!(cycle = day, "chain: the pending day's change list is made, and the day is written");
    }
    for (day, why) in &f.dropped {
        tracing::warn!(cycle = day, "chain: the pending day was let go: {why}");
    }
}

/// What an attestation of computed day `cycle` signs beside its item
/// under rule version 5: the history pair and the source class it was
/// computed from (`OwnDays::note_facts`).
pub fn facts_of(cycle: &ComputedCycle) -> DayFacts {
    DayFacts {
        history_root: cycle.history.root,
        history_count: cycle.history.count,
        source_class: cycle.source.class.code(),
    }
}

/// One computed day, as the feed's thread gets it.
pub struct Job {
    pub header: CycleHeader,
    pub records: Arc<ComputedRecords>,
    pub events: Arc<Vec<DelegationEvent>>,
    pub prev_cutoff: u64,
    pub sinks: Sinks,
}

impl Job {
    /// The job of computed day `cycle` under `sinks`, for the hand-over and
    /// the backfill alike, so both derive a day from the same fields: `None`
    /// for a day that keeps no delegation events (one the chain never takes
    /// from this node).
    pub fn of(cycle: &ComputedCycle, sinks: Sinks) -> Option<Job> {
        Some(Job {
            header: cycle.header.clone(),
            records: cycle.records.clone(),
            events: cycle.records.delegation_events.clone()?,
            prev_cutoff: cycle.diagnostics.prev_cutoff_number,
            sinks,
        })
    }

    /// The bridge's view of the day.
    pub fn input(&self) -> ComputedInput<'_> {
        ComputedInput {
            header: &self.header,
            output: &self.records.output,
            registry: &self.records.registry,
            sinks: self.sinks,
            events: &self.events,
            prev_cutoff: self.prev_cutoff,
        }
    }
}

/// A day's write, run after the day's records are dropped: it holds the
/// derived day alone. `Err` is a failure for now, with why; the feed runs
/// it again with backoff.
pub type Write = Box<dyn FnMut() -> Result<(), String> + Send>;

/// A feed's work between days ([`Feed::start_ticking`]): run on its
/// thread every [`TICK_EVERY`], or the wait a test gives.
pub type Tick = Box<dyn FnMut() + Send>;

/// How often the feed's thread finishes pending days.
pub const TICK_EVERY: Duration = Duration::from_secs(10);

/// What the handler made of a day while its records were at hand.
pub enum Made {
    /// The derived day's write.
    Write(Write),
    /// The write of a day kept pending, counted apart: it gives nothing out
    /// until its change list is made.
    Pending(Write),
    /// Nothing to write, and no failure: the day is held already, or the
    /// chain never applies it (before the genesis day). Logged at debug.
    Nothing(String),
    /// For good: the same day would fail again (a derivation the day's data
    /// refuses, a day whose day before isn't held).
    Refused(String),
}

/// The first wait before a write is tried again; each later one doubles, up
/// to [`RETRY_MAX`].
pub const RETRY_FIRST: Duration = Duration::from_secs(2);
pub const RETRY_MAX: Duration = Duration::from_secs(300);
/// Tries of one day's write in all before the feed lets it go: about an
/// hour and a half of waits.
pub const TRIES: u32 = 20;

/// What the feed did, for status and tests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Days written whole.
    pub written: u64,
    /// Days kept pending, their change list to come
    /// ([`OwnDays::derive_pending`]).
    pub pending: u64,
    /// Days refused, that panicked, or whose write failed [`TRIES`] times.
    pub failed: u64,
    /// Tries again of a kept-back day's write.
    pub retries: u64,
    /// Days dropped because the queue was full or the thread gone.
    pub dropped: u64,
    /// Days with nothing to write: no delegation events (a day the chain
    /// never takes from this node), held already, or before the genesis day.
    pub skipped: u64,
}

#[derive(Default)]
struct Counters {
    written: AtomicU64,
    pending: AtomicU64,
    failed: AtomicU64,
    retries: AtomicU64,
    dropped: AtomicU64,
    skipped: AtomicU64,
}

/// The [`ChainDays`] the chain wires into the node's ports.
pub struct Feed {
    tx: SyncSender<Job>,
    counts: Arc<Counters>,
    /// The chain's own days, for the backfill ([`ChainDays::wanted`],
    /// [`ChainDays::computed_again`]); set by [`Feed::to_own_days_every`].
    own: OnceLock<Arc<OwnDays>>,
    /// Whether this computer follows the chain's TDH days, as the backfill
    /// last found it: 0 not known, 1 yes, 2 no ([`Feed::follows`]).
    follows: AtomicU8,
    /// While it doesn't follow: the first day it can't work out again, and
    /// why ([`Feed::missing`]).
    missing: std::sync::Mutex<Option<String>>,
}

/// A day whose write failed for now: kept back, one at most.
struct Back {
    day: u32,
    write: Write,
    /// A pending day's write ([`Made::Pending`]).
    pending: bool,
    tries: u32,
    wait: Duration,
    at: Instant,
}

impl Feed {
    /// Whether this computer follows the chain's TDH days, as the backfill
    /// last found it ([`ChainDays::set_follows`]); `None` before it looked.
    pub fn follows(&self) -> Option<bool> {
        match self.follows.load(Ordering::Relaxed) {
            1 => Some(true),
            2 => Some(false),
            _ => None,
        }
    }

    /// The first day this computer can't work out again, and why, while it
    /// doesn't follow ([`ChainDays::set_follows`]).
    pub fn missing(&self) -> Option<String> {
        self.missing.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// A feed whose thread hands each day to `handler`, then drops the
    /// day's records, then runs the write the handler made. A write that
    /// fails for now is kept back and tried again with backoff, one day at
    /// most: a second such day while one is kept back is let go, since the
    /// chain applies days in order.
    pub fn start<F>(handler: F) -> std::io::Result<Arc<Feed>>
    where
        F: FnMut(&Job) -> Made + Send + 'static,
    {
        Feed::start_with(handler, RETRY_FIRST, RETRY_MAX)
    }

    /// [`Feed::start`] with the first and the longest retry wait given
    /// (tests).
    pub fn start_with<F>(handler: F, first_wait: Duration, max_wait: Duration) -> std::io::Result<Arc<Feed>>
    where
        F: FnMut(&Job) -> Made + Send + 'static,
    {
        Feed::start_on(handler, first_wait, max_wait, None)
    }

    /// [`Feed::start_with`] whose thread runs `on_thread` first: the
    /// validator lowers its priority below normal with it (ENGINE.md 1).
    /// A panic in it is caught, and the feed runs as it would without it.
    pub fn start_on<F>(
        handler: F,
        first_wait: Duration,
        max_wait: Duration,
        on_thread: Option<OnThread>,
    ) -> std::io::Result<Arc<Feed>>
    where
        F: FnMut(&Job) -> Made + Send + 'static,
    {
        Feed::start_ticking(handler, first_wait, max_wait, on_thread, None)
    }

    /// [`Feed::start_on`] whose thread also runs `tick` every `.0`, between
    /// days, inside `catch_unwind` (a panic is logged, and the feed goes
    /// on): [`Feed::to_own_days_on`] finishes pending days with it.
    pub fn start_ticking<F>(
        handler: F,
        first_wait: Duration,
        max_wait: Duration,
        on_thread: Option<OnThread>,
        tick: Option<(Duration, Tick)>,
    ) -> std::io::Result<Arc<Feed>>
    where
        F: FnMut(&Job) -> Made + Send + 'static,
    {
        let (tx, rx) = sync_channel::<Job>(QUEUE);
        let counts = Arc::new(Counters::default());
        let c = counts.clone();
        let mut handler = handler;
        std::thread::Builder::new().name("chain-days".into()).spawn(move || {
            if let Some(f) = on_thread {
                let _ = catch_unwind(AssertUnwindSafe(|| f()));
            }
            let mut back: Option<Back> = None;
            let mut tick = tick.map(|(every, f)| (every, f, Instant::now() + every));
            loop {
                let wake = back.as_ref().map(|b| b.at).into_iter().chain(tick.as_ref().map(|t| t.2)).min();
                let next = match wake {
                    None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
                    Some(at) => rx.recv_timeout(at.saturating_duration_since(Instant::now())),
                };
                if let Some((every, f, at)) = tick.as_mut() {
                    if Instant::now() >= *at {
                        if catch_unwind(AssertUnwindSafe(&mut *f)).is_err() {
                            tracing::warn!("chain: the feed's tick (pending days, the chain's days kept back) panicked; it goes on");
                        }
                        *at = Instant::now() + *every;
                    }
                }
                match next {
                    Ok(job) => {
                        let day = job.header.cycle_day;
                        let made = catch_unwind(AssertUnwindSafe(|| handler(&job)));
                        // The records go before the write, whatever it does.
                        drop(job);
                        let (mut write, pending) = match made {
                            Ok(Made::Write(w)) => (w, false),
                            Ok(Made::Pending(w)) => (w, true),
                            Ok(Made::Nothing(why)) => {
                                c.skipped.fetch_add(1, Ordering::Relaxed);
                                tracing::debug!(cycle = day, "chain: nothing to keep of the computed day: {why}");
                                continue;
                            }
                            Ok(Made::Refused(why)) => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(cycle = day, "chain: the computed day wasn't kept: {why}");
                                continue;
                            }
                            Err(_) => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(cycle = day, "chain: making the computed day panicked");
                                continue;
                            }
                        };
                        match catch_unwind(AssertUnwindSafe(&mut write)) {
                            Ok(Ok(())) => {
                                let n = if pending { &c.pending } else { &c.written };
                                n.fetch_add(1, Ordering::Relaxed);
                            }
                            Ok(Err(why)) if back.is_some() => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    cycle = day,
                                    "chain: the computed day wasn't written ({why}), and an earlier day is still \
                                     kept back for a retry; this one is let go"
                                );
                            }
                            Ok(Err(why)) => {
                                tracing::warn!(
                                    cycle = day,
                                    "chain: the computed day wasn't written ({why}); trying again in {first_wait:?}"
                                );
                                let at = Instant::now() + first_wait;
                                back = Some(Back { day, write, pending, tries: 1, wait: first_wait, at });
                            }
                            Err(_) => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(cycle = day, "chain: writing the computed day panicked");
                            }
                        }
                    }
                    Err(RecvTimeoutError::Timeout) => {
                        if back.as_ref().is_none_or(|b| Instant::now() < b.at) {
                            continue;
                        }
                        let Some(mut b) = back.take() else { continue };
                        c.retries.fetch_add(1, Ordering::Relaxed);
                        let tries = b.tries + 1;
                        match catch_unwind(AssertUnwindSafe(|| (b.write)())) {
                            Ok(Ok(())) => {
                                let n = if b.pending { &c.pending } else { &c.written };
                                n.fetch_add(1, Ordering::Relaxed);
                                tracing::info!(cycle = b.day, "chain: the computed day was written on try {tries}");
                            }
                            Ok(Err(why)) if tries < TRIES => {
                                let wait = (b.wait * 2).min(max_wait);
                                tracing::warn!(
                                    cycle = b.day,
                                    "chain: try {tries} of the computed day's write failed ({why}); trying again in \
                                     {wait:?}"
                                );
                                back = Some(Back { tries, wait, at: Instant::now() + wait, ..b });
                            }
                            Ok(Err(why)) => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    cycle = b.day,
                                    "chain: the computed day wasn't written in {TRIES} tries ({why}); it is let go"
                                );
                            }
                            Err(_) => {
                                c.failed.fetch_add(1, Ordering::Relaxed);
                                tracing::warn!(
                                    cycle = b.day,
                                    "chain: a try of the computed day's write panicked; it is let go"
                                );
                            }
                        }
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                }
            }
        })?;
        Ok(Arc::new(Feed {
            tx,
            counts,
            own: OnceLock::new(),
            follows: AtomicU8::new(0),
            missing: std::sync::Mutex::new(None),
        }))
    }

    /// A feed into the chain's [`OwnDays`]: the day is derived with its
    /// records, which then go; the write, and any retry of it, holds the
    /// derived day alone. `applied` is the chain's latest applied TDH day
    /// (`Meta.tdhCycleCurrent` at the engine's head), which OwnDays keeps
    /// every later day's file for ([`OwnDays::set_applied`]); taken here so
    /// no wiring can leave it out.
    pub fn to_own_days(
        days: Arc<OwnDays>,
        applied: impl Fn() -> Option<u32> + Send + Sync + 'static,
    ) -> std::io::Result<Arc<Feed>> {
        Feed::to_own_days_on(days, applied, None)
    }

    /// [`Feed::to_own_days`] whose thread runs `on_thread` first.
    pub fn to_own_days_on(
        days: Arc<OwnDays>,
        applied: impl Fn() -> Option<u32> + Send + Sync + 'static,
        on_thread: Option<OnThread>,
    ) -> std::io::Result<Arc<Feed>> {
        Feed::to_own_days_every(days, applied, on_thread, TICK_EVERY)
    }

    /// [`Feed::to_own_days_on`] finishing pending days every `every`
    /// (tests; the node's is [`TICK_EVERY`]).
    pub fn to_own_days_every(
        days: Arc<OwnDays>,
        applied: impl Fn() -> Option<u32> + Send + Sync + 'static,
        on_thread: Option<OnThread>,
        every: Duration,
    ) -> std::io::Result<Arc<Feed>> {
        days.set_applied(applied);
        let finishing = days.clone();
        let own = days.clone();
        let handler = move |job: &Job| match days.derive(&job.input()) {
            Ok(Some(own)) => {
                let (days, own) = (days.clone(), Arc::new(own));
                Made::Write(Box::new(move || days.put_shared(own.clone()).map(|_| ()).map_err(|e| e.to_string())))
            }
            Ok(None) => Made::Nothing("the day is held already".into()),
            Err(e @ BridgeError::BeforeGenesis) => Made::Nothing(e.to_string()),
            // A new validator's first days: kept pending, finished once the
            // day before is at hand.
            Err(BridgeError::NoPrevDay(prev)) => match days.derive_pending(&job.input()) {
                Ok(Some(own)) => {
                    let day = job.header.cycle_day;
                    tracing::info!(
                        cycle = day,
                        "chain: the computed day is kept pending: day {prev} isn't held yet, so its change list \
                         waits for it"
                    );
                    // The tick finishes it once the day before is at hand.
                    let (days, own) = (days.clone(), Arc::new(own));
                    Made::Pending(Box::new(move || days.put_pending(&own).map_err(|e| e.to_string())))
                }
                Ok(None) => Made::Nothing("the day is held already".into()),
                Err(e) => Made::Refused(e.to_string()),
            },
            Err(e) => Made::Refused(e.to_string()),
        };
        let tick: Tick = Box::new(move || {
            // The chain's days a disk error kept back, written again
            // (chain_node's RETRY_EVERY_S is this tick).
            if !finishing.unwritten().is_empty() {
                finishing.retry_chain_days();
            }
            // The days under another TDH rule than the switch's whose file
            // couldn't be set aside yet (OwnDays::set_rule_from).
            if !finishing.old_rule_waiting().is_empty() {
                finishing.retry_old_rule();
            }
            if !finishing.pending().is_empty() {
                say_finished(&finishing.finish_pending());
            }
        });
        let feed = Feed::start_ticking(handler, RETRY_FIRST, RETRY_MAX, on_thread, Some((every, tick)))?;
        let _ = feed.own.set(own);
        Ok(feed)
    }

    pub fn counts(&self) -> Counts {
        let c = &self.counts;
        Counts {
            written: c.written.load(Ordering::Relaxed),
            pending: c.pending.load(Ordering::Relaxed),
            failed: c.failed.load(Ordering::Relaxed),
            retries: c.retries.load(Ordering::Relaxed),
            dropped: c.dropped.load(Ordering::Relaxed),
            skipped: c.skipped.load(Ordering::Relaxed),
        }
    }

    /// Queues `job` for the feed's thread with `try_send`: a full queue, or
    /// a thread gone, drops it and logs it. Never waits.
    pub fn queue(&self, job: Job) {
        let day = job.header.cycle_day;
        match self.tx.try_send(job) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(cycle = day, "chain: the computed day was dropped, the chain's queue is full");
            }
            Err(TrySendError::Disconnected(_)) => {
                self.counts.dropped.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(cycle = day, "chain: the computed day was dropped, the chain's feed has stopped");
            }
        }
    }
}

impl ChainDays for Feed {
    fn set_follows(&self, follows: Option<bool>, missing: Option<String>) {
        *self.missing.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = missing;
        self.follows.store(
            match follows {
                None => 0,
                Some(true) => 1,
                Some(false) => 2,
            },
            Ordering::Relaxed,
        );
    }

    fn read_yet(&self) -> bool {
        self.own.get().is_some_and(|o| o.read_yet())
    }

    fn wanted(&self, through: u32, max: usize) -> Vec<u32> {
        self.own.get().map_or_else(Vec::new, |o| o.wanted(through, max))
    }

    /// On the caller's thread (the compute lane): the engine's applied lists
    /// are read through the engine.
    fn day_before_held(&self, day: u32) -> bool {
        self.own.get().is_none_or(|o| o.day_before_held(day))
    }

    fn old_days(&self) -> Option<(u32, bool)> {
        self.own.get().and_then(|o| o.old_days())
    }

    /// On the caller's thread (the node's compute lane), not the feed's: the
    /// backfill works one day at a time and the next day's change list reads
    /// this one's wallet list, so it waits for the write. The same derive as
    /// the hand-over's ([`Job::input`]'s fields), so the file is byte for byte
    /// the one the hand-over writes.
    fn computed_again(&self, cycle: &ComputedCycle, sinks: Sinks) -> Result<bool, AgainError> {
        let own = self.own.get().ok_or_else(|| AgainError::Refused("the chain's days aren't open".into()))?;
        let job =
            Job::of(cycle, sinks).ok_or_else(|| AgainError::Refused("the day keeps no delegation events".into()))?;
        own.note_facts(cycle.day, facts_of(cycle));
        match own.computed_again(&job.input()) {
            Ok(written) => Ok(written.is_some()),
            Err(e @ (BridgeError::NoPrevDay(_) | BridgeError::Gone(_) | BridgeError::Io(_))) => {
                Err(AgainError::Wait(e.to_string()))
            }
            Err(e) => Err(AgainError::Refused(e.to_string())),
        }
    }

    fn to_verify(&self, through: u32, max: usize) -> Vec<u32> {
        self.own.get().map_or_else(Vec::new, |o| o.to_verify(through, max))
    }

    /// On the caller's thread, as [`Self::computed_again`], from the same
    /// fields.
    fn verified_again(&self, cycle: &ComputedCycle, sinks: Sinks) -> Result<Option<bool>, AgainError> {
        let own = self.own.get().ok_or_else(|| AgainError::Refused("the chain's days aren't open".into()))?;
        let job =
            Job::of(cycle, sinks).ok_or_else(|| AgainError::Refused("the day keeps no delegation events".into()))?;
        match own.verified_again(&job.input()) {
            Ok(v) => Ok(v),
            Err(e @ (BridgeError::NoPrevDay(_) | BridgeError::Gone(_) | BridgeError::Io(_))) => {
                Err(AgainError::Wait(e.to_string()))
            }
            Err(e) => Err(AgainError::Refused(e.to_string())),
        }
    }

    fn computed(&self, cycle: &ComputedCycle, sinks: Sinks) {
        // In memory only, on the daily path's thread: to disk with the day.
        if let Some(own) = self.own.get() {
            own.note_facts(cycle.day, facts_of(cycle));
        }
        match Job::of(cycle, sinks) {
            Some(job) => self.queue(job),
            None => {
                self.counts.skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}
