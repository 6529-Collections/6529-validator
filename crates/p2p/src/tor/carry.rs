//! Whether Tor carries anything (rc.15, from the owner's office network on
//! 9 November).
//!
//! Arti calls itself ready for traffic once any connection to a relay has
//! ever worked and its directory is still usable (tor-chanmgr's
//! `conn_status_at` keeps "online" for good): a computer that moves to a
//! network blocking Tor's relays keeps a "ready" Tor for hours while every
//! channel fails, and the bridge ladder, which trusts that readiness, never
//! starts. Arti also stays at 100% across a reconfigure, and a new client
//! is ready after one handshake with a cached directory, no circuit built.
//!
//! So Arti's readiness counts only once something has gone through on the
//! way Tor is on now (proven): a probe's circuit, a stream opened either
//! way, bytes read on a Tor stream ([`CarriedStream`]). Each new client,
//! new way into Tor (bridges given, relays again), network change, wake and
//! end of a sleep starts unproven. The probe ([`probe_with`]):
//!
//! 1. a circuit through an exit to a name that can't exist ([`probe_name`]:
//!    a random label in the reserved `.invalid` domain). The exit's answer
//!    that the name doesn't exist proves a 3-hop circuit was built, and
//!    nothing is contacted beyond the exit's resolver. It needs none of
//!    6529's machines, and it runs whatever the node is doing: one small
//!    circuit.
//! 2. only if that circuit failed past Tor's first hop ([`Exit::NotBuilt`]),
//!    not while the node's own vote is due nor the client sleeps, and at
//!    most every [`ONIONS_EVERY`] or so, up to [`ONIONS_TRIED`] known onions
//!    (the bootstrap list's), at once, in a random order.
//!
//! Tor carries when either works ([`Carrying`]); it doesn't once probes have
//! failed for [`STALE_AFTER`]. A probe comes at once after a change, every
//! [`PROBE_SOON`] while unproven or failing, every [`PROBE_EVERY`] once
//! stale, and otherwise once nothing went through for [`PROBE_AFTER`]. A
//! probe's result counts only for the way it started on.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::time::Instant;

use super::{Current, Tor};

/// provisional: crate choice. Probes that failed for this long: Tor carries
/// nothing.
pub const STALE_AFTER: Duration = Duration::from_secs(5 * 60);
/// provisional: crate choice. Nothing carried for this long while Arti
/// says ready: a probe.
pub const PROBE_AFTER: Duration = Duration::from_secs(60);
/// provisional: crate choice. The shortest wait between two probes while
/// all is well, and once stale.
pub const PROBE_EVERY: Duration = Duration::from_secs(60);
/// provisional: crate choice. The shortest wait between two probes while a
/// way is unproven or the probes fail (not yet stale).
pub const PROBE_SOON: Duration = Duration::from_secs(15);
/// provisional: crate choice. How long one circuit of a probe may take:
/// Arti's own circuit timeout (60 s), so a slow way (Snowflake) is not
/// called dead for being slow.
pub const PROBE_WITHIN: Duration = Duration::from_secs(60);
/// provisional: crate choice. On a way still unproven, the probe's
/// circuits through an exit: this many, one every [`EXIT_STAGGER`], each
/// given [`PROBE_WITHIN`]; the first built proves the way. A slow way gets
/// its full minute, and a first try that fails at once is tried again
/// within the ladder's 45 s for a bridge line.
pub const EXIT_TRIES: usize = 3;
/// provisional: crate choice. See [`EXIT_TRIES`].
pub const EXIT_STAGGER: Duration = Duration::from_secs(12);
/// How often the watch looks (it also looks at once after a change, and
/// when Arti first says ready).
pub const LOOK_EVERY: Duration = Duration::from_secs(5);
/// provisional: crate choice. Known onions tried when the circuit through
/// an exit failed past the first hop.
pub const ONIONS_TRIED: usize = 2;
/// provisional: crate choice. The onions are tried at most this often, give
/// or take a fifth at random: when Tor as a whole degrades, every node does
/// this, and the bootstrap onions limit their introductions.
pub const ONIONS_EVERY: Duration = Duration::from_secs(10 * 60);
/// A stream's reads note that Tor carried at most this often.
pub const NOTE_EVERY: Duration = Duration::from_secs(10);

/// The name the exit is asked for: a random label in `.invalid`, reserved
/// (RFC 2606), so it never exists, the exit's resolver says so, and no two
/// probes ask for the same name.
pub fn probe_name() -> String {
    format!("{:016x}.invalid", random())
}

/// Whether Tor carries, as far as can be told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrying {
    /// Something went through on this way since it began, lately; or
    /// nothing says otherwise (Arti not ready: its own state speaks; no
    /// watch runs: nothing could tell).
    Yes,
    /// Arti says ready, and nothing has gone through on this way yet (a new
    /// client, way, network, wake or end of a sleep); `failed` once a probe
    /// on it failed.
    Unproven {
        /// A probe on it failed.
        failed: bool,
    },
    /// Probes have failed for [`STALE_AFTER`].
    Stale,
}

/// What the client has carried.
#[derive(Clone, Debug, Default)]
pub struct CarryState {
    /// When Arti started saying ready (on this client and way), if it does.
    ready_since: Option<Instant>,
    /// The last time something went through.
    last_carried: Option<Instant>,
    /// The first probe that failed since something last went through.
    first_failed: Option<Instant>,
    /// Something went through on this way since it began.
    proven: bool,
    /// The probes' number: a probe counts only if no change (way, network,
    /// wake, end of a sleep, client) came after its start.
    epoch: u64,
    /// The way into Tor's number, moved by the same changes: what a stream
    /// opened before carries proves nothing of this one.
    way: u64,
    /// When the last probe started, and when the last one ended.
    last_probe: Option<Instant>,
    last_end: Option<Instant>,
    /// A probe is under way.
    probing: bool,
    /// Probe at the next look, however soon after the last.
    probe_now: bool,
    /// The client's generation the state is about.
    generation: u64,
}

impl CarryState {
    /// Arti says ready (`ready`) at `now`, on the client of `generation`. A
    /// later client starts afresh, unproven; a reading of an earlier one
    /// (taken just before the change) counts for nothing. Whether this was
    /// a later client.
    pub fn look(&mut self, ready: bool, generation: u64, now: Instant) -> bool {
        if generation < self.generation {
            return false;
        }
        let fresh = generation > self.generation;
        if fresh {
            let (epoch, way) = (self.epoch + 1, self.way + 1);
            *self = CarryState { generation, epoch, way, ..CarryState::default() };
        }
        if ready {
            self.ready_since.get_or_insert(now);
        } else {
            self.ready_since = None;
            self.first_failed = None;
        }
        fresh
    }

    /// Something went through at `now`: a probe's circuit, a stream opened.
    pub fn carried(&mut self, now: Instant) {
        self.last_carried = Some(now);
        self.first_failed = None;
        self.proven = true;
    }

    /// Something went through at `now` on a stream opened on `way`: on this
    /// way, it proves it; on one before, it counts as traffic only once
    /// this way is proven (connections that outlived a change still carry,
    /// and a busy node needs no probe).
    pub fn carried_on(&mut self, way: u64, now: Instant) {
        if way == self.way || self.proven {
            self.carried(now);
        }
    }

    /// The way into Tor now ([`CarryState::carried_on`]).
    pub fn way(&self) -> u64 {
        self.way
    }

    /// The probe started on `epoch` ended at `now`: whether it carried, or
    /// `None` when it couldn't tell (stopped, lost, the client asleep). One
    /// started before a change counts for nothing.
    pub fn probed(&mut self, epoch: u64, ok: Option<bool>, now: Instant) {
        if epoch != self.epoch {
            return;
        }
        self.probing = false;
        self.last_end = Some(now);
        match ok {
            Some(true) => self.carried(now),
            Some(false) => {
                self.first_failed.get_or_insert(now);
            }
            None => {}
        }
    }

    /// One try of the probe started on `epoch` failed at `now`, the probe
    /// still under way: on a way not yet proven, the failures' clock starts
    /// (the ladder's try of it runs on a clock). On a proven way only the
    /// probe's verdict counts: one that gives none (its onions kept quiet)
    /// leaves it as it was.
    pub fn try_failed(&mut self, epoch: u64, now: Instant) {
        if epoch == self.epoch && !self.proven {
            self.first_failed.get_or_insert(now);
        }
    }

    /// A new way into Tor, a network change, a wake or the end of a sleep
    /// at `now`: unproven, what went through before and the streams open
    /// before say nothing of it, and a probe comes at the next look; one
    /// under way counts for nothing.
    pub fn unproven(&mut self, now: Instant) {
        self.epoch += 1;
        self.way += 1;
        self.proven = false;
        self.probing = false;
        self.probe_now = true;
        self.first_failed = None;
        self.last_carried = None;
        if self.ready_since.is_some() {
            self.ready_since = Some(now);
        }
    }

    fn stale(&self, now: Instant) -> bool {
        self.first_failed.is_some_and(|f| now >= f + STALE_AFTER)
    }

    /// Whether a probe is due at `now`, while Arti says ready and none is
    /// under way: at once after a change, or when a client or way first
    /// reads ready; every [`PROBE_SOON`] while unproven or failing; once
    /// stale, [`PROBE_EVERY`] after the last one ended; and otherwise once
    /// nothing went through for [`PROBE_AFTER`], at most every
    /// [`PROBE_EVERY`].
    pub fn wants_probe(&self, now: Instant) -> bool {
        let Some(since) = self.ready_since else { return false };
        if self.probing {
            return false;
        }
        if self.probe_now {
            return true;
        }
        let quiet_since = self.last_carried.map_or(since, |c| c.max(since));
        let soon = !self.proven || self.first_failed.is_some();
        let spaced = if self.stale(now) {
            self.last_end.is_none_or(|e| now >= e + PROBE_EVERY)
        } else {
            let gap = if soon { PROBE_SOON } else { PROBE_EVERY };
            self.last_probe.is_none_or(|p| now >= p + gap)
        };
        spaced && (soon || now >= quiet_since + PROBE_AFTER)
    }

    /// Whether something has gone through on this way since it began.
    pub fn proven(&self) -> bool {
        self.proven
    }

    /// A probe starts at `now`: the epoch it is for.
    pub fn probing(&mut self, now: Instant) -> u64 {
        self.last_probe = Some(now);
        self.probing = true;
        self.probe_now = false;
        self.epoch
    }

    /// Whether Tor carries at `now`.
    pub fn carrying(&self, now: Instant) -> Carrying {
        if self.ready_since.is_none() {
            Carrying::Yes
        } else if self.stale(now) {
            Carrying::Stale
        } else if !self.proven {
            Carrying::Unproven { failed: self.first_failed.is_some() }
        } else {
            Carrying::Yes
        }
    }
}

/// A client's carry state, the watch's wake-up and its probe under way:
/// shared by the client ([`Tor`]) and its watch ([`watch`]).
#[derive(Debug, Default)]
pub struct Carry {
    state: Mutex<CarryState>,
    wake: tokio::sync::Notify,
    /// A watch runs: until one does, nothing could prove a way.
    watched: AtomicBool,
    /// The probe under way, stopped when a change makes it say nothing.
    probe: Mutex<Option<tokio::task::AbortHandle>>,
    /// When the onions may next be tried ([`Carry::onions_due`]).
    onions_at: Mutex<Option<Instant>>,
}

impl Carry {
    /// The state now.
    pub fn state(&self) -> MutexGuard<'_, CarryState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Something went through now on a stream opened on `way`.
    pub fn carried_on(&self, way: u64) {
        self.state().carried_on(way, Instant::now());
    }

    /// The way into Tor now.
    pub fn way(&self) -> u64 {
        self.state().way()
    }

    /// Stops the probe under way: a change made it meaningless, or the
    /// client went to sleep. It ends without a verdict.
    pub fn stop_probe(&self) {
        if let Some(p) = self.probe.lock().unwrap_or_else(|e| e.into_inner()).take() {
            p.abort();
        }
    }

    /// A new way, network change, wake or end of a sleep now
    /// ([`CarryState::unproven`]): the probe under way stops, and the watch
    /// looks at once.
    pub fn unproven(&self) {
        self.state().unproven(Instant::now());
        self.stop_probe();
        self.wake.notify_one();
    }

    /// Arti says ready (`ready`) on the client of `generation`, now: the
    /// state looks ([`CarryState::look`]); a later client stops the probe of
    /// the one before, and Arti's first "ready" on a client or way wakes
    /// the watch (the ladder's try of a way runs on a clock).
    fn look(&self, ready: bool, generation: u64, now: Instant) -> MutexGuard<'_, CarryState> {
        let mut s = self.state();
        let was_ready = s.ready_since.is_some();
        let fresh = s.look(ready, generation, now);
        if (fresh || !was_ready) && s.ready_since.is_some() {
            self.wake.notify_one();
        }
        if fresh {
            drop(s);
            self.stop_probe();
            s = self.state();
        }
        s
    }

    /// Whether Tor carries now, Arti saying ready (`ready`) on the client
    /// of `generation`. Without a watch, nothing could prove a way: yes.
    pub fn carrying(&self, ready: bool, generation: u64) -> Carrying {
        if !self.watched.load(Ordering::SeqCst) {
            return Carrying::Yes;
        }
        let now = Instant::now();
        self.look(ready, generation, now).carrying(now)
    }

    /// One try of the probe started on `epoch` failed now.
    pub fn try_failed(&self, epoch: u64) {
        self.state().try_failed(epoch, Instant::now());
    }

    /// Whether the onions may be tried now; if so, the next time is set,
    /// [`ONIONS_EVERY`] on, give or take a fifth.
    pub fn onions_due(&self) -> bool {
        let now = Instant::now();
        let mut at = self.onions_at.lock().unwrap_or_else(|e| e.into_inner());
        if at.is_some_and(|t| now < t) {
            return false;
        }
        let fifth = ONIONS_EVERY.as_millis() as u64 / 5;
        let jitter = random() % (2 * fifth + 1);
        *at = Some(now + ONIONS_EVERY - Duration::from_millis(fifth) + Duration::from_millis(jitter));
        true
    }
}

/// What the watch finds when it looks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen {
    /// The client is gone: the watch ends.
    Gone,
    /// The client sleeps: nothing to probe.
    Asleep,
    /// Arti says ready (`ready`), on the client of `generation`.
    Awake {
        /// Arti says ready.
        ready: bool,
        /// The client's generation.
        generation: u64,
    },
}

/// A probe under way: ended without a verdict (stopped, or its task lost),
/// it leaves the next one free to start.
struct Underway {
    carry: Arc<Carry>,
    epoch: u64,
    done: bool,
}

impl Drop for Underway {
    fn drop(&mut self) {
        if !self.done {
            self.carry.state().probed(self.epoch, None, Instant::now());
        }
    }
}

/// The carry watch over any client, from now on (the returned future runs
/// it): it looks every [`LOOK_EVERY`], or at once on [`Carry::unproven`],
/// and starts `probe` (given the epoch, for [`Carry::try_failed`]) when
/// [`CarryState::wants_probe`], one at a time; each result counts for the
/// epoch it started on. [`Tor::watch_carrying`]
/// runs it over the Tor client; a test, over its own.
pub fn watch<L, P, F>(carry: Arc<Carry>, look: L, probe: P) -> impl Future<Output = ()> + Send
where
    L: Fn() -> Seen + Send,
    P: Fn(u64) -> F + Send,
    F: Future<Output = Option<bool>> + Send + 'static,
{
    carry.watched.store(true, Ordering::SeqCst);
    async move {
        loop {
            tokio::select! {
                () = tokio::time::sleep(LOOK_EVERY) => {}
                () = carry.wake.notified() => {}
            }
            let (ready, generation) = match look() {
                Seen::Gone => return,
                Seen::Asleep => continue,
                Seen::Awake { ready, generation } => (ready, generation),
            };
            let now = Instant::now();
            let epoch = {
                let mut s = carry.look(ready, generation, now);
                if !s.wants_probe(now) {
                    continue;
                }
                s.probing(now)
            };
            let job = probe(epoch);
            let mut underway = Underway { carry: carry.clone(), epoch, done: false };
            let task = tokio::spawn(async move {
                let ok = job.await;
                underway.done = true;
                underway.carry.state().probed(underway.epoch, ok, Instant::now());
                if ok == Some(false) {
                    tracing::debug!("Tor carry check: nothing went through");
                }
            });
            // Stopped by a change that came meanwhile, or by the next one.
            let mut slot = carry.probe.lock().unwrap_or_else(|e| e.into_inner());
            if carry.state().epoch == epoch {
                *slot = Some(task.abort_handle());
            } else {
                task.abort();
            }
        }
    }
}

/// How the probe's circuit through an exit went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exit {
    /// Built: the exit answered.
    Built,
    /// Tor's first hop failed (no usable guard, the network, the clock,
    /// the directory), or nothing within [`PROBE_WITHIN`]: an onion needs
    /// the same, so none is tried.
    NoChannel,
    /// It failed past the first hop (no exit for it, a circuit refused or
    /// collapsed): the known onions may tell.
    NotBuilt,
}

/// What Arti's error kind on the probe's exit stream says of the circuit.
/// The exit answered (no such name, refused, busy, its policy): built.
/// Arti's own wait for the answer (`RemoteNetworkTimeout`) proves nothing.
pub fn exit_of(kind: arti_client::ErrorKind) -> Exit {
    use arti_client::ErrorKind as K;
    match kind {
        K::RemoteHostNotFound
        | K::RemoteHostResolutionFailed
        | K::RemoteConnectionRefused
        | K::RemoteNetworkFailed
        | K::RemoteStreamClosed
        | K::RemoteStreamReset
        | K::RemoteStreamError
        | K::RemoteProtocolViolation
        | K::ExitPolicyRejected
        | K::ExitTimeout
        | K::RelayTooBusy => Exit::Built,
        K::TorAccessFailed
        | K::TorNetworkTimeout
        | K::LocalNetworkError
        | K::BootstrapRequired
        | K::TorDirectoryUnusable
        | K::DirectoryExpired
        | K::ClockSkew => Exit::NoChannel,
        _ => Exit::NotBuilt,
    }
}

/// Whether Arti's error kind on the probe's exit stream is this side's
/// own fault (the probe's target or Arti's use of it): never seen, and
/// worth a warning, since every probe would then fail.
pub fn local_fault(kind: arti_client::ErrorKind) -> bool {
    use arti_client::ErrorKind as K;
    matches!(kind, K::InvalidStreamTarget | K::ForbiddenStreamTarget | K::BadApiUsage | K::Internal)
}

/// The probe's circuits through an exit: `tries` of `attempt`, one every
/// [`EXIT_STAGGER`] (each starts on time whatever the others do), until one
/// is built; `failed` is told at once of each that wasn't (the ladder's try
/// of a way runs on a clock, and the first failure is already a sign).
/// Built if any was; otherwise NotBuilt if any failed past the first hop;
/// otherwise NoChannel.
pub async fn exit_tries<A, AF>(tries: usize, attempt: A, failed: impl Fn()) -> Exit
where
    A: Fn() -> AF,
    AF: Future<Output = Exit>,
{
    use futures::stream::{FuturesUnordered, StreamExt};
    let tries = tries.max(1);
    let mut running = FuturesUnordered::new();
    let (mut started, mut worst, mut next_at) = (0, Exit::NoChannel, Instant::now());
    loop {
        while started < tries && Instant::now() >= next_at {
            running.push(attempt());
            started += 1;
            next_at += EXIT_STAGGER;
        }
        let more = started < tries;
        tokio::select! {
            x = running.next(), if !running.is_empty() => match x {
                Some(Exit::Built) => return Exit::Built,
                Some(Exit::NotBuilt) => {
                    worst = Exit::NotBuilt;
                    failed();
                }
                Some(Exit::NoChannel) => failed(),
                None => {}
            },
            () = tokio::time::sleep_until(next_at), if more => {}
            else => return worst,
        }
    }
}

/// One probe over any client: `exit` first; only if it says
/// [`Exit::NotBuilt`] and `onions_quiet` (asked then) doesn't hold, up to
/// [`ONIONS_TRIED`] of `onions` (chosen at random) at once through `onion`,
/// until one connects. Whether anything carried; `None` when the exit said
/// nothing and the onions were kept quiet (no verdict: a vote due, the
/// client asleep, or tried a few minutes ago).
pub async fn probe_with<O, OF>(
    exit: impl Future<Output = Exit>,
    onions: &[(String, u16)],
    onions_quiet: impl FnOnce() -> bool,
    onion: O,
) -> Option<bool>
where
    O: Fn(String, u16) -> OF,
    OF: Future<Output = bool>,
{
    match exit.await {
        Exit::Built => return Some(true),
        Exit::NoChannel => return Some(false),
        Exit::NotBuilt => {}
    }
    if onions.is_empty() {
        return Some(false);
    }
    if onions_quiet() {
        return None;
    }
    let mut chosen = onions.to_vec();
    shuffle(&mut chosen);
    chosen.truncate(ONIONS_TRIED);
    let mut left: Vec<_> = chosen.into_iter().map(|(h, p)| Box::pin(onion(h, p))).collect();
    while !left.is_empty() {
        let (ok, _, rest) = futures::future::select_all(left).await;
        if ok {
            return Some(true);
        }
        left = rest;
    }
    Some(false)
}

/// What the carry watch probes besides the exit circuit, and when it keeps
/// the onion probes quiet.
pub struct CarryCheck {
    /// Known onion addresses, `host` (with `.onion`) and port.
    pub onions: Vec<(String, u16)>,
    /// Keep the onion probes quiet now (the node's own vote is due); the
    /// exit probe runs whatever this says.
    pub quiet: Arc<dyn Fn() -> bool + Send + Sync>,
}

impl Tor {
    /// One probe ([`probe_with`]) over this client: `tries` circuits
    /// through an exit to a name that can't exist ([`exit_tries`], telling
    /// `failed` of each that wasn't built), then,
    /// if they say nothing, some of `onions`, unless `onions_quiet` holds
    /// then, the client sleeps, or they were tried less than
    /// [`ONIONS_EVERY`] ago.
    pub async fn probe_carrying(
        &self,
        tries: usize,
        failed: impl Fn(),
        onions: &[(String, u16)],
        onions_quiet: impl FnOnce() -> bool,
    ) -> Option<bool> {
        let client = self.client();
        let attempt = || {
            let client = client.clone();
            async move {
                let prefs = super::transport::fresh_circuit();
                let name = probe_name();
                let exit = client.connect_with_prefs((name.as_str(), 80), &prefs);
                match tokio::time::timeout(PROBE_WITHIN, exit).await {
                    Ok(Ok(_)) => Exit::Built,
                    Ok(Err(e)) => {
                        let kind = arti_client::HasKind::kind(&e);
                        if local_fault(kind) {
                            tracing::warn!("Tor carry check: Arti refused the probe itself: {e}");
                        } else if exit_of(kind) != Exit::Built {
                            tracing::debug!("Tor carry check: no circuit through an exit: {e}");
                        }
                        exit_of(kind)
                    }
                    Err(_) => Exit::NoChannel,
                }
            }
        };
        let exit = exit_tries(tries, attempt, failed);
        let onion = |host: String, port: u16| {
            let client = client.clone();
            async move {
                let prefs = super::transport::fresh_circuit();
                let onion = client.connect_with_prefs((host.as_str(), port), &prefs);
                matches!(tokio::time::timeout(PROBE_WITHIN, onion).await, Ok(Ok(_)))
            }
        };
        let quiet = || onions_quiet() || self.is_dormant() || !self.current.carry.onions_due();
        probe_with(exit, onions, quiet, onion).await
    }

    /// Starts the carry watch ([`watch`]) on the current tokio runtime
    /// (once; a later call changes what it probes). It ends once the
    /// client is dropped, and probes nothing while the client sleeps.
    pub fn watch_carrying(&self, check: CarryCheck) {
        let first = {
            let mut c = self.current.carry_check.lock().unwrap_or_else(|e| e.into_inner());
            let first = c.is_none();
            *c = Some(Arc::new(check));
            first
        };
        if !first {
            return;
        }
        let tor_of = |w: &Weak<Current>| w.upgrade().map(|current| Tor { current, isolated: None });
        let (for_look, for_probe) = (Arc::downgrade(&self.current), Arc::downgrade(&self.current));
        let look = move || match tor_of(&for_look) {
            None => Seen::Gone,
            Some(t) if t.is_dormant() => Seen::Asleep,
            Some(t) => {
                let (ready, generation) = t.ready_now();
                Seen::Awake { ready, generation }
            }
        };
        let probe = move |epoch: u64| {
            let tor = tor_of(&for_probe);
            async move {
                let tor = tor?;
                let check = tor.current.carry_check.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
                // Asleep since the look: a probe would wake it.
                if tor.is_dormant() {
                    return None;
                }
                let tries = if tor.current.carry.state().proven() { 1 } else { EXIT_TRIES };
                let carry = tor.current.carry.clone();
                let failed = move || carry.try_failed(epoch);
                let ok = tor.probe_carrying(tries, failed, &check.onions, || (check.quiet)()).await;
                // Put to sleep meanwhile: the probe woke Arti.
                tor.resleep_if_dormant();
                ok
            }
        };
        tokio::spawn(watch(self.current.carry.clone(), look, probe));
    }

    /// Something went through now on a stream opened on `way`
    /// ([`Tor::carry_way`]).
    pub(crate) fn note_carried_on(&self, way: u64) {
        self.current.carry.carried_on(way);
    }

    /// The way into Tor now: a stream opened now carries for it.
    pub(crate) fn carry_way(&self) -> u64 {
        self.current.carry.way()
    }

    /// Whether Tor carries anything, as far as can be told now.
    pub fn carry_now(&self) -> Carrying {
        let (ready, generation) = self.ready_now();
        self.current.carry.carrying(ready, generation)
    }

    /// Whether Tor carries anything now, Arti having just said `ready`
    /// (one reading for both: [`Tor::carry_now`] reads its own).
    pub fn carry_given(&self, ready: bool) -> Carrying {
        self.current.carry.carrying(ready, self.restarts())
    }

    /// Arti's readiness and the client's generation, read together.
    fn ready_now(&self) -> (bool, u64) {
        let (generation, client) = self.base();
        (client.bootstrap_status().ready_for_traffic(), generation)
    }

    /// Ready as the onion watcher reads it: Arti says ready and the way
    /// isn't still unproven (the service's failures then are Tor's). A
    /// stale Tor counts, so the watcher's restart of Tor still comes.
    pub fn ready_for_restarts(&self) -> bool {
        self.is_ready() && !matches!(self.carry_now(), Carrying::Unproven { .. })
    }

    /// A new way into Tor ([`Tor::reconfigure`]), a network change, a wake
    /// or the end of a sleep: Arti's readiness says nothing until something
    /// carries, and the watch probes at once.
    pub fn carry_unproven(&self) {
        self.current.carry.unproven();
    }

    /// The client goes to sleep: the probe under way stops.
    pub(crate) fn carry_sleeps(&self) {
        self.current.carry.stop_probe();
    }

    /// A ready Tor that carries nothing ([`Carrying::Stale`]) gets a new
    /// client on the same settings ([`Tor::replace`]): Arti's readiness
    /// would keep the old one as it is, and its bootstrap returns at once.
    /// The new one, too, counts only once something goes through it.
    /// Whether it got one.
    pub fn fresh_if_stale(&self) -> bool {
        if self.carry_now() != Carrying::Stale {
            return false;
        }
        match self.replace(&self.settings()) {
            Ok(()) => {
                tracing::info!("Tor carried nothing for minutes: a new Tor client");
                true
            }
            Err(e) => {
                tracing::warn!("Tor carried nothing, and a new Tor client couldn't be made: {e}");
                false
            }
        }
    }
}

/// 64 random bits (no randomness crate here: the standard library's
/// randomly keyed hasher).
fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new().build_hasher().finish()
}

/// Shuffles `v`.
fn shuffle<T>(v: &mut [T]) {
    for i in (1..v.len()).rev() {
        let r = usize::try_from(random() % (i as u64 + 1)).unwrap_or(0);
        v.swap(i, r);
    }
}

/// A Tor stream whose reads tell the client it carries, for the way it was
/// opened on ([`Tor::note_carried_on`], at most every [`NOTE_EVERY`]): a
/// node whose connections carry traffic needs no probe.
pub struct CarriedStream {
    inner: arti_client::DataStream,
    tor: Tor,
    noted: Option<Instant>,
    /// The way it was opened on.
    way: u64,
}

impl CarriedStream {
    /// `inner`, a stream of `tor`'s client opened on `way`
    /// ([`Tor::carry_way`]).
    pub(crate) fn new(inner: arti_client::DataStream, tor: Tor, way: u64) -> Self {
        Self { inner, tor, noted: None, way }
    }
}

impl futures::AsyncRead for CarriedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, std::task::Poll::Ready(Ok(n)) if n > 0) && self.noted.is_none_or(|t| t.elapsed() >= NOTE_EVERY) {
            self.noted = Some(Instant::now());
            self.tor.note_carried_on(self.way);
        }
        r
    }
}

impl futures::AsyncWrite for CarriedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_close(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const S: Duration = Duration::from_secs(1);

    /// A state at `t0` whose client reads ready and has carried.
    fn proven(t0: Instant) -> CarryState {
        let mut s = CarryState::default();
        s.look(true, 0, t0);
        let e = s.probing(t0);
        s.probed(e, Some(true), t0);
        s
    }

    /// The owner's office: Arti says ready on its cached directory, every
    /// channel fails. Nothing goes through and the probes fail: after
    /// STALE_AFTER of failing, Tor carries nothing, and the probes slow to
    /// every PROBE_EVERY.
    #[test]
    fn a_ready_tor_that_carries_nothing_is_found_out() {
        let t0 = Instant::now();
        let mut s = proven(t0);
        assert_eq!(s.carrying(t0), Carrying::Yes);
        assert!(!s.wants_probe(t0 + 30 * S));
        assert!(s.wants_probe(t0 + PROBE_AFTER));
        let e = s.probing(t0 + PROBE_AFTER);
        assert!(!s.wants_probe(t0 + PROBE_AFTER + 20 * S), "one at a time");
        let failed_at = t0 + PROBE_AFTER + 60 * S;
        s.probed(e, Some(false), failed_at);
        assert!(s.wants_probe(failed_at), "failing: again soon");
        assert_eq!(s.carrying(failed_at + 4 * 60 * S), Carrying::Yes, "not before STALE_AFTER of failing");
        let stale_at = failed_at + STALE_AFTER;
        assert_eq!(s.carrying(stale_at), Carrying::Stale);
        let e = s.probing(stale_at);
        s.probed(e, Some(false), stale_at + 50 * S);
        let ended = stale_at + 50 * S;
        assert!(!s.wants_probe(ended + PROBE_EVERY - S), "stale: a minute after the last one ended");
        assert!(s.wants_probe(ended + PROBE_EVERY));
        let e = s.probing(ended + PROBE_EVERY);
        s.probed(e, Some(true), ended + PROBE_EVERY + 3 * S);
        assert_eq!(s.carrying(ended + PROBE_EVERY + 3 * S), Carrying::Yes, "a probe that works: at once");
    }

    /// Traffic keeps it carrying with no probe. One failure after a long
    /// quiet is no verdict yet: the 5 minutes run from the first failure.
    /// A probe that couldn't tell changes nothing but lets the next start.
    #[test]
    fn traffic_keeps_it_carrying_and_one_failure_is_no_verdict() {
        let t0 = Instant::now();
        let mut s = proven(t0);
        for m in 1..20u32 {
            s.carried_on(s.way(), t0 + 30 * m * S);
            assert!(!s.wants_probe(t0 + 30 * m * S + 30 * S));
        }
        let mut q = proven(t0);
        let e = q.probing(t0 + 3600 * S);
        q.probed(e, Some(false), t0 + 3600 * S);
        assert_eq!(q.carrying(t0 + 3600 * S + 60 * S), Carrying::Yes, "a first failure after an hour's quiet");
        let e = q.probing(t0 + 3700 * S);
        q.probed(e, None, t0 + 3701 * S);
        assert!(q.wants_probe(t0 + 3716 * S), "no verdict: the next one may start");
    }

    /// A proven way whose exit circuits fail past the first hop while the
    /// onions are kept quiet (a vote due, or tried minutes ago): no verdict,
    /// and six minutes of it leave a working Tor as it was. On a way not
    /// yet proven, the first failed try starts the clock.
    #[test]
    fn no_verdict_on_a_proven_way_is_no_failure() {
        let t0 = Instant::now();
        let mut s = proven(t0);
        let mut t = t0 + PROBE_AFTER;
        while t < t0 + PROBE_AFTER + 6 * 60 * S {
            if s.wants_probe(t) {
                let e = s.probing(t);
                s.try_failed(e, t + 20 * S);
                s.probed(e, None, t + 60 * S);
            }
            assert_eq!(s.carrying(t), Carrying::Yes, "at {:?}", t - t0);
            t += LOOK_EVERY;
        }
        s.unproven(t);
        let e = s.probing(t);
        s.try_failed(e, t + 5 * S);
        assert_eq!(s.carrying(t + 5 * S), Carrying::Unproven { failed: true });
    }

    /// A client is ready on Arti's word after one handshake: it counts only
    /// once something goes through it, from the first client on. A probe
    /// comes as soon as it reads ready.
    #[test]
    fn a_client_counts_once_something_goes_through_it() {
        let t0 = Instant::now();
        let mut s = CarryState::default();
        s.look(false, 0, t0);
        assert_eq!(s.carrying(t0), Carrying::Yes, "not ready: Arti's own state speaks");
        assert!(!s.wants_probe(t0));
        s.look(true, 0, t0 + 10 * S);
        assert_eq!(s.carrying(t0 + 10 * S), Carrying::Unproven { failed: false });
        assert!(s.wants_probe(t0 + 10 * S), "a probe at once");
        let e = s.probing(t0 + 10 * S);
        s.probed(e, Some(true), t0 + 13 * S);
        assert_eq!(s.carrying(t0 + 13 * S), Carrying::Yes);
        // A dial that connects proves it as well.
        let mut d = CarryState::default();
        d.look(true, 0, t0);
        d.carried_on(d.way(), t0 + S);
        assert_eq!(d.carrying(t0 + S), Carrying::Yes);
    }

    /// A change while Arti says ready (it stays at 100% across a
    /// reconfigure, a network change and a wake): unproven, probed at once
    /// and every 15 s until something carries on it. A probe started
    /// before, and a stream opened before, count for nothing; once the way
    /// is proven, streams that outlived the change count as traffic again.
    #[test]
    fn a_change_is_unproven_until_something_carries_after_it() {
        let t0 = Instant::now();
        let mut s = proven(t0);
        let old = s.probing(t0 + PROBE_AFTER);
        let old_way = s.way();
        s.unproven(t0 + 70 * S);
        assert_eq!(s.carrying(t0 + 70 * S), Carrying::Unproven { failed: false });
        assert!(s.wants_probe(t0 + 70 * S), "a probe at once");
        s.probed(old, Some(true), t0 + 75 * S);
        s.carried_on(old_way, t0 + 75 * S);
        assert_eq!(s.carrying(t0 + 75 * S), Carrying::Unproven { failed: false }, "what was under way before");
        let e = s.probing(t0 + 75 * S);
        s.probed(e, Some(false), t0 + 80 * S);
        assert_eq!(s.carrying(t0 + 80 * S), Carrying::Unproven { failed: true });
        assert!(!s.wants_probe(t0 + 85 * S) && s.wants_probe(t0 + 90 * S), "every 15 s");
        assert_eq!(s.carrying(t0 + 80 * S + STALE_AFTER), Carrying::Stale);
        let e = s.probing(t0 + 90 * S);
        s.probed(e, Some(true), t0 + 100 * S);
        assert_eq!(s.carrying(t0 + 100 * S), Carrying::Yes, "proven by a probe");
        s.carried_on(old_way, t0 + 150 * S);
        assert_eq!(s.last_carried, Some(t0 + 150 * S), "an old connection's traffic, once proven");
        // Or by a stream opened after the change.
        s.unproven(t0 + 200 * S);
        s.carried_on(s.way(), t0 + 201 * S);
        assert_eq!(s.carrying(t0 + 201 * S), Carrying::Yes);
        // Unproven across a time Arti says not ready: its readiness back
        // from a cached directory proves nothing.
        s.unproven(t0 + 400 * S);
        s.look(false, 0, t0 + 401 * S);
        assert_eq!(s.carrying(t0 + 401 * S), Carrying::Yes, "not ready: Arti's own state speaks");
        s.look(true, 0, t0 + 402 * S);
        assert_eq!(s.carrying(t0 + 402 * S), Carrying::Unproven { failed: false });
        assert!(s.wants_probe(t0 + 402 * S), "a probe as soon as Arti is ready");
    }

    /// A new client starts afresh and unproven; while Arti is not ready, its
    /// own state speaks. A reading of the client before (taken just before
    /// the change) counts for nothing.
    #[test]
    fn a_new_client_starts_afresh() {
        let t0 = Instant::now();
        let mut s = proven(t0);
        let e = s.probing(t0 + PROBE_AFTER);
        s.probed(e, Some(false), t0 + PROBE_AFTER);
        assert_eq!(s.carrying(t0 + PROBE_AFTER + STALE_AFTER), Carrying::Stale);
        let t = t0 + 10 * 60 * S;
        assert!(s.look(false, 1, t), "a later client");
        assert_eq!(s.carrying(t), Carrying::Yes, "not ready: not this check's to say");
        s.look(true, 1, t);
        assert_eq!(s.carrying(t), Carrying::Unproven { failed: false });
        assert!(s.wants_probe(t));
        let (epoch, way) = (s.epoch, s.way());
        assert!(!s.look(false, 0, t), "a late reading of the client before");
        assert_eq!((s.epoch, s.way(), s.carrying(t)), (epoch, way, Carrying::Unproven { failed: false }));
        s.probed(e, Some(false), t);
        assert_eq!(s.carrying(t), Carrying::Unproven { failed: false }, "the client before's probe");
    }

    /// Arti's error kinds on the probe's exit stream: the exit's answers
    /// prove a circuit; first-hop failures skip the onions; others try them.
    #[test]
    fn what_the_exit_said() {
        use arti_client::ErrorKind as K;
        for k in [K::RemoteHostResolutionFailed, K::RemoteHostNotFound, K::ExitPolicyRejected, K::RelayTooBusy] {
            assert_eq!(exit_of(k), Exit::Built, "{k:?}");
        }
        for k in [K::TorAccessFailed, K::TorNetworkTimeout, K::LocalNetworkError, K::ClockSkew] {
            assert_eq!(exit_of(k), Exit::NoChannel, "{k:?}");
        }
        for k in [K::RemoteNetworkTimeout, K::NoExit, K::CircuitCollapse, K::TransientFailure] {
            assert_eq!(exit_of(k), Exit::NotBuilt, "{k:?}");
        }
    }

    /// Request 5: every bootstrap onion unreachable (6529's machines down),
    /// but circuits build: Tor carries. The onions are tried only when the
    /// exit's circuit failed past the first hop, never while they are
    /// quiet (asked then), at most ONIONS_TRIED of them, chosen at random,
    /// at once.
    #[tokio::test(start_paused = true)]
    async fn circuits_that_build_carry_whatever_the_onions_say() {
        use std::sync::atomic::AtomicU32;
        let onions: Vec<(String, u16)> = (0..6u16).map(|i| (format!("o{i}.onion"), 4001 + i)).collect();
        let tried = Arc::new(Mutex::new(Vec::<String>::new()));
        let at_once = Arc::new(AtomicU32::new(0));
        let onion = |up: bool| {
            let (tried, at_once) = (tried.clone(), at_once.clone());
            move |host: String, _port: u16| {
                let (tried, at_once) = (tried.clone(), at_once.clone());
                async move {
                    tried.lock().unwrap().push(host);
                    at_once.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(PROBE_WITHIN).await;
                    up
                }
            }
        };
        let take = |t: &Arc<Mutex<Vec<String>>>| std::mem::take(&mut *t.lock().unwrap());
        let exit = |x: Exit| async move { x };
        let asked = Arc::new(AtomicU32::new(0));
        let quiet = |q: bool| {
            let asked = asked.clone();
            move || {
                asked.fetch_add(1, Ordering::SeqCst);
                q
            }
        };
        assert_eq!(probe_with(exit(Exit::Built), &onions, quiet(false), onion(false)).await, Some(true));
        assert!(take(&tried).is_empty(), "the onions untried when a circuit was built");
        assert_eq!(probe_with(exit(Exit::NoChannel), &onions, quiet(false), onion(true)).await, Some(false));
        assert!(take(&tried).is_empty(), "no first hop: no onion either");
        assert_eq!(asked.load(Ordering::SeqCst), 0, "quiet asked only when the onions would go");
        let _ = &asked;
        assert_eq!(probe_with(exit(Exit::NotBuilt), &onions, quiet(true), onion(true)).await, None);
        assert!(take(&tried).is_empty(), "quiet while a vote is due: no verdict");
        assert_eq!(probe_with(exit(Exit::NotBuilt), &[], quiet(false), onion(true)).await, Some(false));
        let started = Instant::now();
        assert_eq!(probe_with(exit(Exit::NotBuilt), &onions, quiet(false), onion(false)).await, Some(false));
        assert!(started.elapsed() < 2 * PROBE_WITHIN, "the onions at once");
        assert_eq!(at_once.load(Ordering::SeqCst), ONIONS_TRIED as u32);
        assert_eq!(take(&tried).len(), ONIONS_TRIED);
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..40 {
            assert_eq!(probe_with(exit(Exit::NotBuilt), &onions, quiet(false), onion(true)).await, Some(true));
            let t = take(&tried);
            assert_eq!(t.len(), ONIONS_TRIED);
            seen.extend(t);
        }
        assert!(seen.len() > ONIONS_TRIED, "chosen at random: {seen:?}");
    }

    /// While a way is unproven: up to EXIT_TRIES circuits, EXIT_STAGGER
    /// apart, each on its own clock; the first built ends it, a failure
    /// past the first hop is kept over one at it.
    #[tokio::test(start_paused = true)]
    async fn exit_tries_are_staggered_and_the_first_built_ends_them() {
        use std::sync::atomic::AtomicU32;
        let n = Arc::new(AtomicU32::new(0));
        let play = |outcomes: Vec<(u64, Exit)>| {
            let n = n.clone();
            n.store(0, Ordering::SeqCst);
            move || {
                let i = n.fetch_add(1, Ordering::SeqCst) as usize;
                let (secs, x) = outcomes[i.min(outcomes.len() - 1)];
                async move {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                    x
                }
            }
        };
        // The first times out, the second builds at 12 + 3 s.
        let t = Instant::now();
        let x = exit_tries(3, play(vec![(60, Exit::NoChannel), (3, Exit::Built)]), || {}).await;
        assert_eq!((x, t.elapsed()), (Exit::Built, EXIT_STAGGER + 3 * S));
        assert_eq!(n.load(Ordering::SeqCst), 2, "the third never started");
        // A slow way: the first is built at 40 s, the others still out.
        let t = Instant::now();
        assert_eq!(exit_tries(3, play(vec![(40, Exit::Built), (60, Exit::NoChannel)]), || {}).await, Exit::Built);
        assert_eq!(t.elapsed(), 40 * S);
        // None built: all three ran; one past the first hop says NotBuilt.
        let t = Instant::now();
        let x = exit_tries(3, play(vec![(5, Exit::NoChannel), (5, Exit::NotBuilt), (5, Exit::NoChannel)]), || {}).await;
        assert_eq!((x, t.elapsed()), (Exit::NotBuilt, 2 * EXIT_STAGGER + 5 * S));
        assert_eq!(exit_tries(1, play(vec![(5, Exit::NoChannel)]), || {}).await, Exit::NoChannel);
    }

    /// The probe's name is one Arti takes as a stream target.
    #[test]
    fn arti_takes_the_probe_name() {
        use arti_client::IntoTorAddr;
        let name = probe_name();
        assert!((name.as_str(), 80).into_tor_addr().is_ok(), "{name}");
    }

    /// The onions go at most every ONIONS_EVERY, give or take a fifth.
    #[tokio::test(start_paused = true)]
    async fn the_onions_go_at_most_every_ten_minutes() {
        let c = Carry::default();
        assert!(c.onions_due());
        assert!(!c.onions_due());
        tokio::time::sleep(ONIONS_EVERY * 4 / 5 - S).await;
        assert!(!c.onions_due());
        tokio::time::sleep(ONIONS_EVERY * 2 / 5 + 2 * S).await;
        assert!(c.onions_due());
    }

    /// The watch over a played client: its circuits build (an hour:
    /// carrying throughout, a probe at most every PROBE_EVERY), then they
    /// stop building (stale within PROBE_AFTER, a probe's time and
    /// STALE_AFTER), then a change to a way that works while a failing
    /// probe is under way (proven within seconds, the failing probe
    /// stopped), and one that doesn't; a new client stops the probe of the
    /// one before. Without the watch, nothing could prove a way: carrying.
    #[tokio::test(start_paused = true)]
    async fn the_watch_over_a_played_client() {
        use std::sync::atomic::{AtomicU32, AtomicU64};
        let unwatched = Carry::default();
        unwatched.carrying(true, 0);
        unwatched.unproven();
        assert_eq!(unwatched.carrying(true, 0), Carrying::Yes, "no watch");
        let carry = Arc::new(Carry::default());
        let builds = Arc::new(AtomicBool::new(true));
        let generation = Arc::new(AtomicU64::new(0));
        // Probes started, ended, and ended failing.
        let (started, ended) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)));
        let failed = Arc::new(AtomicU32::new(0));
        let (b, p, d, g, f) = (builds.clone(), started.clone(), ended.clone(), generation.clone(), failed.clone());
        tokio::spawn(watch(
            carry.clone(),
            move || Seen::Awake { ready: true, generation: g.load(Ordering::SeqCst) },
            move |_epoch| {
                p.fetch_add(1, Ordering::SeqCst);
                let ok = b.load(Ordering::SeqCst);
                let (d, f) = (d.clone(), f.clone());
                async move {
                    // A circuit that builds answers in seconds; one that
                    // doesn't takes the whole wait.
                    tokio::time::sleep(if ok { 3 * S } else { PROBE_WITHIN }).await;
                    d.fetch_add(1, Ordering::SeqCst);
                    if !ok {
                        f.fetch_add(1, Ordering::SeqCst);
                    }
                    Some(ok)
                }
            },
        ));
        let gen = |g: &AtomicU64| g.load(Ordering::SeqCst);
        let state = |c: &Carry| c.carrying(true, gen(&generation));
        tokio::time::sleep(LOOK_EVERY + 4 * S).await;
        for _ in 0..720 {
            assert_eq!(state(&carry), Carrying::Yes);
            tokio::time::sleep(LOOK_EVERY).await;
        }
        let n = started.load(Ordering::SeqCst);
        assert!((50..=62).contains(&n), "{n} probes in an hour");
        builds.store(false, Ordering::SeqCst);
        let stopped = Instant::now();
        while state(&carry) != Carrying::Stale {
            tokio::time::sleep(S).await;
        }
        let took = stopped.elapsed();
        assert!(took <= PROBE_AFTER + 2 * LOOK_EVERY + PROBE_WITHIN + STALE_AFTER, "stale after {took:?}");
        let underway = || started.load(Ordering::SeqCst) > ended.load(Ordering::SeqCst);
        while !underway() {
            tokio::time::sleep(S).await;
        }
        tokio::time::sleep(S).await;
        builds.store(true, Ordering::SeqCst);
        let before = failed.load(Ordering::SeqCst);
        carry.unproven();
        tokio::time::sleep(S).await;
        assert_eq!(state(&carry), Carrying::Unproven { failed: false });
        tokio::time::sleep(5 * S).await;
        assert_eq!(state(&carry), Carrying::Yes, "a new way that works: proven at once");
        tokio::time::sleep(PROBE_WITHIN).await;
        assert_eq!(failed.load(Ordering::SeqCst), before, "the failing probe was stopped");
        builds.store(false, Ordering::SeqCst);
        carry.unproven();
        tokio::time::sleep(PROBE_WITHIN + 2 * S).await;
        assert_eq!(state(&carry), Carrying::Unproven { failed: true });
        // A failing probe under way, then a new client (that works).
        while !underway() {
            tokio::time::sleep(S).await;
        }
        builds.store(true, Ordering::SeqCst);
        let before = failed.load(Ordering::SeqCst);
        generation.store(1, Ordering::SeqCst);
        assert_eq!(state(&carry), Carrying::Unproven { failed: false }, "a new client: unproven");
        tokio::time::sleep(LOOK_EVERY + 4 * S).await;
        assert_eq!(state(&carry), Carrying::Yes, "proven by its own probe");
        tokio::time::sleep(PROBE_WITHIN).await;
        assert_eq!(failed.load(Ordering::SeqCst), before, "the client before's probe was stopped");
    }

    #[test]
    fn probe_names_are_reserved_and_differ() {
        let (a, b) = (probe_name(), probe_name());
        assert!(a.ends_with(".invalid") && b.ends_with(".invalid"));
        assert_ne!(a, b);
        let mut v: Vec<u32> = (0..10).collect();
        shuffle(&mut v);
        v.sort_unstable();
        assert_eq!(v, (0..10).collect::<Vec<_>>());
    }
}
