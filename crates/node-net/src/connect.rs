//! The connect machine's shell ([`crate::sm::connect`]): one task that
//! turns the clock, Arti's readings, the network the computer is on, the
//! answers to its requests and the holder's commands into events, steps
//! the machine under one lock, and performs its effects in order. It
//! decides nothing: every decision is the machine's.
//!
//! What it performs, and with what:
//! - Arti and the bridge program through a [`Door`] (the bridge ladder's,
//!   [`crate::bridges::TorDoor`]; [`PlainDoor`] without a ladder);
//! - `ways.json` through [`Memory`], the holder's book and the switch every
//!   outbound call reads through [`WithoutTorHere`];
//! - the host's rebuilds through the [`HostPort`] the network attaches once
//!   it has built its first host.
//!
//! The network reads the status from [`ConnectHandle::view`] and sends the
//! holder's commands through [`ConnectHandle::choose`] and
//! [`ConnectHandle::set_proxy`].

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use p2p::tor::{AttemptState, NetState, Tor, WayAttempt, WaysReport};
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::bridges::ladder::{Door, Fut};
use crate::bridges::memory::{network_identity, unix_of, Memory};
use crate::sm::connect::{step, tor_ref, Arti, Blockage, Cfg, Connect, Effect, Event, Host, NetFail, Reading, Stuck};
use crate::sm::ladder::{Phase, RowState};
use crate::sm::view::{view, View};
use crate::without_tor::WithoutTorHere;

/// How the network rebuilds its host for the machine.
pub trait HostPort: Send + Sync {
    /// Rebuilds the host as `host`, request `seq`; resolves when done.
    /// A request older than one asked since is dropped (answered `Ok`), and
    /// one whose host already runs answers `Ok` at once.
    fn rebuild(&self, seq: u64, host: Host) -> Fut<'static, Result<(), String>>;
}

/// What the shell needs.
pub struct Setup {
    /// The machine's configuration.
    pub cfg: Cfg,
    /// Arti and the bridge program.
    pub door: Arc<dyn Door>,
    /// `ways.json`; `None` without a ladder.
    pub memory: Option<Memory>,
    /// The holder's book and the switch; `None` where the choice does not
    /// apply.
    pub book: Option<Arc<WithoutTorHere>>,
    /// Protocol seconds now (the node's clock).
    pub unix_now: u64,
    /// How often Arti is read (1 s).
    pub tick: Duration,
    /// How often the network is read while using Tor (15 s).
    pub reading_every: Duration,
    /// How often while connecting without Tor (2 s).
    pub direct_every: Duration,
}

impl Setup {
    /// The release's timings for `cfg`.
    pub fn new(cfg: Cfg, door: Arc<dyn Door>, unix_now: u64) -> Self {
        Setup {
            cfg,
            door,
            memory: None,
            book: None,
            unix_now,
            tick: Duration::from_secs(1),
            reading_every: Duration::from_secs(15),
            direct_every: Duration::from_secs(2),
        }
    }
}

/// What the shell keeps under its one lock.
struct Core {
    c: Connect,
    port: Option<Arc<dyn HostPort>>,
    /// Commands waiting for their reply.
    waiting: BTreeMap<u64, std::sync::mpsc::Sender<Result<(), String>>>,
    /// The ladder's requests under way, by ticket ([`Effect::CancelAll`]).
    tasks: BTreeMap<u64, tokio::task::JoinHandle<()>>,
    /// The last report left on the Tor handle.
    report: Option<WaysReport>,
    next_cmd: u64,
}

struct Inner {
    cfg: Cfg,
    door: Arc<dyn Door>,
    memory: Option<Arc<Memory>>,
    book: Option<Arc<WithoutTorHere>>,
    core: Mutex<Core>,
    input: mpsc::UnboundedSender<Event>,
    epoch: Instant,
    /// The wall clock at `epoch`: the report's times are counted from it.
    wall_epoch: SystemTime,
    rt: tokio::runtime::Handle,
    /// The network's identity as last confirmed, and another read once
    /// since ([`Inner::read_network`]).
    last_network: Mutex<NetworkSeen>,
    /// The holder's own bridges: new Tor clients for a stale Tor
    /// ([`Inner::fresh_if_blocked`]).
    fresh: Mutex<FreshPlan>,
    /// Whether the node's own vote is due now ([`ConnectHandle::set_vote_due`]).
    vote_due: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
}

/// Without a ladder (the holder's own bridges), Tor `BLOCKED` while Arti
/// says ready and nothing has gone through it: a wedged client, which
/// Arti's own retries never mend. The shell starts a new client on the same
/// bridges, as the relays' try does with a ladder: 5 minutes into it (at
/// once when the spell begins with Tor stale, 5 minutes of nothing going
/// through already), then 10, 20 and every 30 minutes after, never while
/// the node's own vote is due; from scratch once Tor connects.
#[derive(Default)]
struct FreshPlan {
    /// When this spell began.
    since: Option<Instant>,
    /// New clients made in it.
    made: u32,
    /// When the next one may be made.
    next: Option<Instant>,
}

/// The waits of [`FreshPlan`]: before the first new client, and after
/// each.
pub const FRESH_WAITS: [Duration; 4] = [
    Duration::from_secs(5 * 60),
    Duration::from_secs(10 * 60),
    Duration::from_secs(20 * 60),
    Duration::from_secs(30 * 60),
];

/// The network's identity as the shell last confirmed it (`None` before
/// the first reading; `Some(None)`: a network that can't be read), and
/// another identity read once since.
#[derive(Default)]
struct NetworkSeen {
    confirmed: Option<Option<String>>,
    other: Option<Option<String>>,
}

/// The connect machine running: what the network and the status use.
#[derive(Clone)]
pub struct ConnectHandle {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ConnectHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectHandle").finish_non_exhaustive()
    }
}

/// How long the holder's command waits for its reply.
pub const CHOOSE_WAIT: Duration = Duration::from_secs(60);

/// A command's reply after [`CHOOSE_WAIT`]: the change goes on by itself.
pub const STILL_GOING: &str =
    "The validator did not finish the change in time. It goes on by itself; look again in a minute.";

/// Starts the machine on `rt`: its `Start` is applied before this returns,
/// so the switch and the Tor client's sleep are set before anything reads
/// them.
pub fn spawn(setup: Setup, rt: &tokio::runtime::Handle) -> ConnectHandle {
    let (tx, rx) = mpsc::unbounded_channel();
    let _enter = rt.enter();
    let inner = Arc::new(Inner {
        cfg: setup.cfg,
        door: setup.door,
        memory: setup.memory.map(Arc::new),
        book: setup.book,
        core: Mutex::new(Core {
            c: Connect::default(),
            port: None,
            waiting: BTreeMap::new(),
            tasks: BTreeMap::new(),
            report: None,
            next_cmd: 0,
        }),
        input: tx,
        epoch: Instant::now(),
        wall_epoch: SystemTime::now(),
        last_network: Mutex::new(NetworkSeen::default()),
        fresh: Mutex::new(FreshPlan::default()),
        vote_due: Mutex::new(None),
        rt: rt.clone(),
    });
    node_api::sm::config_line("connect", 1, &inner.cfg);
    let h = ConnectHandle { inner };
    let reading = h.inner.read_network();
    let book = h.inner.book.as_ref().map(|b| b.keys()).unwrap_or_default();
    let wall = unix_of(SystemTime::now());
    h.inner.feed(Event::Start { wall, unix: setup.unix_now, book, reading });
    rt.spawn(run(Arc::downgrade(&h.inner), rx, setup.tick, setup.reading_every, setup.direct_every));
    h
}

impl ConnectHandle {
    /// The status now.
    pub fn view(&self) -> View {
        let core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
        view(&self.inner.cfg, &core.c, self.inner.now())
    }

    /// The machine's state now (tests, the Tor report).
    pub fn state(&self) -> Connect {
        self.inner.core.lock().unwrap_or_else(|e| e.into_inner()).c.clone()
    }

    /// The holder's command: connect without Tor on this network (`true`)
    /// or use Tor here again. Waits for the machine's answer, up to
    /// [`CHOOSE_WAIT`]. Call it from a plain thread, not the runtime.
    ///
    /// # Errors
    ///
    /// The machine's refusal, in words for the holder.
    pub fn choose(&self, without_tor: bool) -> Result<(), String> {
        let reading = self.inner.read_network();
        self.command(|ticket| Event::Choose { ticket, without_tor, reading })
    }

    /// The holder's proxy for Tor (`[tor] proxy`, saved already; `None`
    /// removes it): Tor goes through it from now on. Waits for the
    /// machine's answer, up to [`CHOOSE_WAIT`]. Call it from a plain
    /// thread, not the runtime.
    ///
    /// # Errors
    ///
    /// [`crate::sm::connect::NEXT_START`] when it takes effect at the next
    /// start; why Tor could not take it.
    pub fn set_proxy(&self, proxy: Option<String>) -> Result<(), String> {
        self.command(|ticket| Event::SetProxy { ticket, proxy })
    }

    /// Feeds the command `make` builds with its ticket, and waits for the
    /// reply.
    fn command(&self, make: impl FnOnce(u64) -> Event) -> Result<(), String> {
        let (tx, rx) = std::sync::mpsc::channel();
        let ticket = {
            let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
            core.next_cmd += 1;
            let ticket = 1_000_000_000 + core.next_cmd;
            core.waiting.insert(ticket, tx);
            ticket
        };
        self.inner.feed(make(ticket));
        rx.recv_timeout(CHOOSE_WAIT).unwrap_or_else(|_| {
            self.inner.core.lock().unwrap_or_else(|e| e.into_inner()).waiting.remove(&ticket);
            Err(STILL_GOING.into())
        })
    }

    /// The network built its first host, and rebuilds go to `port` from
    /// now on: the host it must build (none with Tor off).
    pub fn attach(&self, port: Arc<dyn HostPort>) -> Option<Host> {
        let mut core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
        core.port = Some(port);
        self.inner.step_locked(&mut core, Event::Attached);
        crate::sm::connect::host_of(&core.c.mode)
    }

    /// The host the machine wants now.
    pub fn host(&self) -> Option<Host> {
        crate::sm::connect::host_of(&self.inner.core.lock().unwrap_or_else(|e| e.into_inner()).c.mode)
    }

    /// The network waits up to `within` for Tor before it runs through its
    /// relays (`p2p.relays`): returns the host to build, once Tor connected,
    /// the time ran out, or the holder chose to connect without Tor.
    pub fn wait_fallback(&self, within: Duration) -> Option<Host> {
        self.inner.feed(Event::FallbackAsked { within: within.as_secs() });
        let give_up = std::time::Instant::now() + within + Duration::from_secs(30);
        loop {
            let (pending, host) = {
                let core = self.inner.core.lock().unwrap_or_else(|e| e.into_inner());
                (core.c.fallback.is_some(), crate::sm::connect::host_of(&core.c.mode))
            };
            if !pending || std::time::Instant::now() >= give_up {
                return host;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// The redial plan suspects the Tor client: every dial through a ready
    /// Tor has timed out for 15 minutes, or every known validator's onion
    /// address fails through a working Tor.
    pub fn tor_suspect(&self) {
        let _ = self.inner.input.send(Event::TorSuspect);
    }

    /// Whether [`ConnectHandle::tor_suspect`] can restart the Tor client
    /// here: not where an onion service's watcher owns Tor restarts (the
    /// machine's `Cfg::onion`, where `on_suspect` returns at once).
    pub fn restarts_on_suspicion(&self) -> bool {
        !self.inner.cfg.onion
    }

    /// The peers lane: the computer slept `gap` seconds. Arti's readiness
    /// from before says nothing of the network it woke on.
    pub fn wake(&self, gap: u64) {
        self.inner.door.unproven();
        let _ = self.inner.input.send(Event::Wake { gap });
        // The network at once: whether it is usable again counts from the
        // first reading that says so (the machine's `TorS::woke`).
        let inner = self.inner.clone();
        self.inner.rt.spawn(async move {
            let i = inner.clone();
            if let Ok(reading) = tokio::task::spawn_blocking(move || i.read_network()).await {
                let _ = inner.input.send(Event::Network { reading });
            }
        });
    }

    /// How the shell knows the node's own vote is due: no new Tor client
    /// then ([`FreshPlan`]). Without it, never.
    pub fn set_vote_due(&self, due: Arc<dyn Fn() -> bool + Send + Sync>) {
        *self.inner.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = Some(due);
    }

    /// Forgets [`ConnectHandle::set_vote_due`]'s answer (at the end of a
    /// run: it reads the node).
    pub fn clear_vote_due(&self) {
        *self.inner.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

impl Inner {
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// The network the computer is on: both keys of one reading, and
    /// `ways.json`'s record. Reads the routing tables: off the runtime.
    /// Another network than the last (or one that can no longer be read),
    /// read twice in a row as the machine confirms a change: Arti's
    /// readiness says nothing of it until something carries there
    /// ([`Door::unproven`]). One odd reading (a gateway's address missing
    /// from the neighbour table a moment) changes nothing, and nor does a
    /// network that couldn't be read becoming readable (the machine takes
    /// it as the same network).
    fn read_network(&self) -> Reading {
        let id = self.door.network();
        {
            let mut seen = self.last_network.lock().unwrap_or_else(|e| e.into_inner());
            let NetworkSeen { confirmed, other } = &mut *seen;
            match confirmed {
                None => *confirmed = Some(id.clone()),
                Some(c) if *c == id => *other = None,
                Some(c) if other.as_ref() == Some(&id) => {
                    let was_read = c.is_some();
                    *confirmed = Some(id.clone());
                    *other = None;
                    if was_read {
                        self.door.unproven();
                    }
                }
                Some(_) => *other = Some(id.clone()),
            }
        }
        reading_of(&self.memory, id, &self.book)
    }

    /// [`FreshPlan`]: at `now`, Tor's state as the machine has it, and a new
    /// client when it is due.
    fn fresh_if_blocked(&self, now: Instant) {
        if self.cfg.ladder.is_some() {
            return;
        }
        let (blocked, connected) = {
            let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
            match tor_ref(&core.c.mode).map(|t| &t.round) {
                Some(r) => (
                    matches!(r.phase, Phase::Plain { .. })
                        && r.rows.first().is_some_and(|row| row.state == RowState::Failed),
                    matches!(r.phase, Phase::Ready { .. }),
                ),
                None => (false, false),
            }
        };
        let mut plan = self.fresh.lock().unwrap_or_else(|e| e.into_inner());
        if connected {
            *plan = FreshPlan::default();
            return;
        }
        let wedged = blocked && self.door.ready() && self.door.carrying() != p2p::tor::carry::Carrying::Yes;
        if !wedged {
            // Between spells: the next one's 5 minutes from its own start.
            if plan.made == 0 {
                plan.since = None;
            }
            return;
        }
        if plan.since.is_none() && plan.made == 0 && self.door.carrying() == p2p::tor::carry::Carrying::Stale {
            // Stale is already 5 minutes of nothing going through: no
            // further wait for the first new client.
            plan.next = Some(now);
        }
        let since = *plan.since.get_or_insert(now);
        let due = plan.next.unwrap_or(since + FRESH_WAITS[0]);
        if now < due {
            return;
        }
        let vote_due = self.vote_due.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|f| f());
        if vote_due {
            return;
        }
        plan.made += 1;
        let wait = FRESH_WAITS[(plan.made as usize).min(FRESH_WAITS.len() - 1)];
        plan.next = Some(now + wait);
        drop(plan);
        match self.door.fresh() {
            Ok(()) => tracing::info!("Tor carried nothing through your bridges: a new Tor client on them"),
            Err(e) => {
                tracing::warn!("Tor carried nothing through your bridges, and a new Tor client couldn't be made: {e}")
            }
        }
    }

    /// The proxy and its address, while Tor goes through one and is not
    /// ready (the view's rule for `tor.proxy_answers`).
    fn proxy_to_check(&self) -> Option<(std::net::SocketAddr, String)> {
        let core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        let unready = match &core.c.mode {
            crate::sm::connect::Mode::Tor(t) | crate::sm::connect::Mode::Relays { tor: t, .. } => {
                !matches!(t.round.phase, Phase::Ready { .. })
            }
            _ => false,
        };
        let proxy = core.c.proxy.clone().filter(|_| unready)?;
        node_api::proxy::socket_addr(&proxy).map(|a| (a, proxy))
    }

    fn feed(&self, e: Event) {
        let mut core = self.core.lock().unwrap_or_else(|e| e.into_inner());
        self.step_locked(&mut core, e);
    }

    /// Steps `e`, performs the effects in order, and the events they give
    /// at once.
    fn step_locked(&self, core: &mut Core, e: Event) {
        let _enter = self.rt.enter();
        let mut queue = vec![e];
        while !queue.is_empty() {
            let e = queue.remove(0);
            let now = self.now();
            let logged = tracing::enabled!(target: node_api::sm::TARGET, tracing::Level::DEBUG);
            let from = logged.then(|| core.c.clone());
            let (c, fx) = step(&self.cfg, std::mem::take(&mut core.c), e.clone(), now);
            core.c = c;
            if let Some(from) = from {
                let quiet = matches!(e, Event::Tick { .. }) && fx.is_empty() && same_shape(&from, &core.c);
                if !quiet {
                    node_api::sm::transition("connect", 1, now, &from, &e, &core.c, &fx);
                }
            }
            for f in fx {
                self.perform(core, f, &mut queue);
            }
        }
        self.publish(core);
    }

    fn perform(&self, core: &mut Core, f: Effect, queue: &mut Vec<Event>) {
        core.tasks.retain(|_, h| !h.is_finished());
        let door = self.door.clone();
        let tx = self.input.clone();
        match f {
            Effect::UseRelays => {
                if let Err(e) = door.use_relays() {
                    tracing::warn!("Tor: {e}");
                }
            }
            Effect::UseBridge { ticket, line } => {
                if let Err(words) = door.use_bridge(&line) {
                    queue.push(Event::UseRefused { ticket, words });
                }
            }
            Effect::Kick => door.kick(),
            Effect::SetDormant(d) => door.set_dormant(d),
            Effect::StartLyrebird { ticket } => {
                // lyrebird may take its time to start: off the shell's lock,
                // so the status never waits for it.
                let h = self.rt.spawn(async move {
                    let ok = tokio::task::spawn_blocking(move || door.has_bridges()).await.unwrap_or(false);
                    let _ = tx.send(Event::LyrebirdStarted { ticket, ok });
                });
                core.tasks.insert(ticket, h);
            }
            Effect::Probe { ticket, line, within } => {
                let h = self.rt.spawn(async move {
                    let r = door.probe(&line, Duration::from_secs(within)).await;
                    let result = r.map(|d| d.as_millis() as u64).map_err(|f| (f.reason().to_string(), f.words()));
                    let _ = tx.send(Event::Probed { ticket, line, result });
                });
                core.tasks.insert(ticket, h);
            }
            Effect::NetCheck { ticket, within } => {
                let h = self.rt.spawn(async move {
                    let result = match tokio::time::timeout(Duration::from_secs(within), door.netcheck()).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(NetState::Offline)) => Err(NetFail::Offline),
                        Ok(Err(NetState::Portal)) => Err(NetFail::Portal),
                        Err(_) => Err(NetFail::TimedOut),
                    };
                    let _ = tx.send(Event::NetChecked { ticket, result });
                });
                core.tasks.insert(ticket, h);
            }
            Effect::AskMoat { ticket } => {
                let h = self.rt.spawn(async move {
                    let result = door.moat().await;
                    let _ = tx.send(Event::MoatAnswered { ticket, result });
                });
                core.tasks.insert(ticket, h);
            }
            Effect::CancelAll => {
                for (_, h) in std::mem::take(&mut core.tasks) {
                    h.abort();
                }
            }
            Effect::RestartTor { ticket, within } => {
                // Not the ladder's: CancelAll leaves it alone.
                self.rt.spawn(async move {
                    let result = door.restart(Duration::from_secs(within)).await;
                    let _ = tx.send(Event::TorRestarted { ticket, result });
                });
            }
            Effect::UseProxy { ticket, proxy } => {
                // A new client at once (no connection made); then the
                // network read after it, whose ways.json key names the
                // proxy.
                let result = door.use_proxy(proxy.as_deref());
                queue.push(Event::ProxyUsed { ticket, result, reading: self.read_network() });
            }
            Effect::Remember { key, record } => {
                if let Some(m) = &self.memory {
                    m.put(&key, record);
                }
            }
            Effect::SaveChoice { ticket, net, add } => {
                // A small file, written at once; then the network read after
                // it, so the machine sees where the computer is now.
                let result = match &self.book {
                    Some(b) => b.choose_key(&net, add),
                    None => Err(crate::sm::connect::NOT_HERE.to_string()),
                };
                queue.push(Event::Saved { ticket, result, reading: self.read_network() });
            }
            Effect::SetDirect(on) => {
                if let Some(b) = &self.book {
                    b.set_on(on);
                }
            }
            // The machine asks only once attached.
            Effect::Rebuild { seq, host } => {
                if let Some(port) = core.port.clone() {
                    // Asked now (the port knows it is the newest at once);
                    // its answer comes back as an event.
                    let job = port.rebuild(seq, host);
                    self.rt.spawn(async move {
                        let result = job.await;
                        let _ = tx.send(Event::Rebuilt { seq, result });
                    });
                }
            }
            Effect::Reply { ticket, result } => {
                if let Some(w) = core.waiting.remove(&ticket) {
                    let _ = w.send(result);
                }
            }
            Effect::Log(n) => {
                if n.warn() {
                    tracing::warn!("{}", n.words());
                } else {
                    tracing::info!("{}", n.words());
                }
            }
            Effect::Illegal { from, event } => node_api::sm::illegal("connect", &from, &event),
        }
    }

    /// Leaves the ladder's account on the Tor handle when it changed (the
    /// start screen reads it).
    fn publish(&self, core: &mut Core) {
        let r = ways_report(&self.cfg, &core.c, self.wall_epoch);
        if core.report.as_ref() != Some(&r) {
            self.door.report(&r);
            core.report = Some(r);
        }
    }
}

/// The reading of the network whose identity is `id`.
fn reading_of(memory: &Option<Arc<Memory>>, id: Option<String>, book: &Option<Arc<WithoutTorHere>>) -> Reading {
    let ladder = memory.as_ref().and_then(|m| id.and_then(|id| m.key(&id)));
    let remembered = match (memory, &ladder) {
        (Some(m), Some(k)) => m.get(k),
        _ => None,
    };
    let choice = book.as_ref().and_then(|b| b.current_key());
    Reading { ladder, choice, remembered }
}

/// Whether two states differ only in Arti's reading and the like: a tick
/// left out of the transition log.
fn same_shape(a: &Connect, b: &Connect) -> bool {
    let shape = |c: &Connect| {
        let phase = tor_ref(&c.mode).map(|t| std::mem::discriminant(&t.round.phase));
        (std::mem::discriminant(&c.mode), phase, tor_ref(&c.mode).map(|t| (t.round.n, t.failed_here, t.lost)))
    };
    shape(a) == shape(b)
}

/// The shell's loop: Arti every `tick`, the network every `every` (or
/// `direct_every` while connecting without Tor), and the events the
/// effects' tasks and the handle send. It ends once no handle is left.
async fn run(
    weak: std::sync::Weak<Inner>,
    mut rx: mpsc::UnboundedReceiver<Event>,
    tick: Duration,
    every: Duration,
    direct_every: Duration,
) {
    let mut ticker = tokio::time::interval(tick.min(every).min(direct_every));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut next_reading = Instant::now() + every;
    loop {
        let Some(inner) = weak.upgrade() else { return };
        tokio::select! {
            _ = ticker.tick() => {
                let arti = arti_of(&*inner.door);
                let e = Event::Tick { arti, transport_alive: inner.door.transport_alive(), restarts: inner.door.generation() };
                inner.feed(e);
                inner.fresh_if_blocked(Instant::now());
                let direct = matches!(
                    inner.core.lock().unwrap_or_else(|e| e.into_inner()).c.mode,
                    crate::sm::connect::Mode::Direct { .. }
                );
                let now = Instant::now();
                // While connecting without Tor, read at least every
                // `direct_every`: leaving the chosen network turns the
                // switch off at the first reading.
                if direct && next_reading > now + direct_every {
                    next_reading = now + direct_every;
                }
                if now >= next_reading {
                    next_reading = now + if direct { direct_every } else { every };
                    let i = inner.clone();
                    if let Ok(reading) = tokio::task::spawn_blocking(move || i.read_network()).await {
                        inner.feed(Event::Network { reading });
                    }
                    if let Some((addr, proxy)) = inner.proxy_to_check() {
                        let tx = inner.input.clone();
                        tokio::spawn(async move {
                            let answers = proxy_answers(addr, Duration::from_secs(5)).await;
                            let _ = tx.send(Event::ProxyChecked { proxy, answers });
                        });
                    }
                }
            }
            e = rx.recv() => {
                let Some(e) = e else { return };
                inner.feed(e);
            }
        }
    }
}

/// Whether the proxy at `addr` takes a connection within `within`.
async fn proxy_answers(addr: std::net::SocketAddr, within: Duration) -> bool {
    matches!(tokio::time::timeout(within, tokio::net::TcpStream::connect(addr)).await, Ok(Ok(_)))
}

/// What holds Tor up when Arti says ready but nothing has got through
/// for [`p2p::tor::carry::STALE_AFTER`].
pub fn stale_words() -> String {
    let minutes = p2p::tor::carry::STALE_AFTER.as_secs() / 60;
    format!("Tor says it is connected, but nothing has gone through it for {minutes} minutes")
}

/// What holds Tor up when Arti says ready on a new way, network or wake,
/// and a try through it failed.
pub const UNPROVEN_WORDS: &str = "Tor says it is connected, but nothing has gone through it here yet";

/// What Tor is doing while Arti says ready on a new way, network or wake,
/// and nothing has gone through it yet.
pub const CHECKING_WORDS: &str = "Checking that Tor carries traffic here";

/// Arti now, as the machine reads it: ready only while it carries. Arti's
/// own readiness never expires once a channel has ever worked (a computer
/// that moved to a network blocking Tor's relays kept a "ready" Tor for
/// hours, the owner's office, 9 November) and stays across a new way. A
/// ready Tor that carries nothing is held up as a network that lets no
/// connection to a relay through, at 0% (nothing got through here): the
/// relays' row says it timed out, and it may be a sighting of a block
/// (B141). A way not yet tried is still starting, at Arti's percentage but
/// never 100% before something went through it.
fn arti_of(door: &dyn Door) -> Arti {
    use p2p::tor::carry::Carrying;
    let arti_ready = door.ready();
    let carrying = if arti_ready { door.carrying() } else { Carrying::Yes };
    let ready = arti_ready && carrying == Carrying::Yes;
    let blockage = match carrying {
        _ if !arti_ready => door.blockage(),
        Carrying::Yes | Carrying::Unproven { failed: false } => None,
        Carrying::Unproven { failed: true } => Some((p2p::tor::Blockage::Offline, UNPROVEN_WORDS.to_string())),
        Carrying::Stale => Some((p2p::tor::Blockage::Offline, stale_words())),
    };
    let (pct, progress) = match (&blockage, carrying) {
        (_, Carrying::Yes) => (door.percent(), door.progress()),
        (Some((_, words)), _) => (0, words.clone()),
        (None, _) => (door.percent().min(99), CHECKING_WORDS.to_string()),
    };
    Arti {
        stale: arti_ready && carrying == Carrying::Stale,
        pct,
        ready,
        blockage: blockage.map(|(k, words)| Blockage {
            kind: match k {
                p2p::tor::Blockage::Offline => Stuck::Offline,
                p2p::tor::Blockage::Filtering => Stuck::Filtering,
                p2p::tor::Blockage::ClockSkewed => Stuck::Clock,
                p2p::tor::Blockage::Other => Stuck::Other,
            },
            words,
        }),
        progress,
    }
}

/// The ladder's account for the Tor handle (`Tor::ways`): the start screen
/// and the old ladder's tests read it.
pub fn ways_report(cfg: &Cfg, c: &Connect, epoch: SystemTime) -> WaysReport {
    let Some(t) = tor_ref(&c.mode).filter(|_| cfg.ladder.is_some()) else { return WaysReport::default() };
    if matches!(c.mode, crate::sm::connect::Mode::Direct { .. } | crate::sm::connect::Mode::Off) {
        return WaysReport::default();
    }
    let at = |s: u64| epoch + Duration::from_secs(s);
    WaysReport {
        attempts: t
            .round
            .rows
            .iter()
            .map(|r| WayAttempt {
                way: r.way.clone(),
                state: match r.state {
                    RowState::Waiting => AttemptState::Waiting,
                    RowState::Trying => AttemptState::Trying,
                    RowState::Failed => AttemptState::Failed,
                    RowState::Connected => AttemptState::Connected,
                },
                reason: r.reason.clone(),
                detail: r.detail.clone(),
                since: r.since.map(at),
                ended: r.ended.map(at),
                remembered: r.remembered,
                tried: r.tried,
                answered: r.answered,
                percent: r.percent,
                stuck: r.stuck.map(|s| match s {
                    Stuck::Offline => p2p::tor::Blockage::Offline,
                    Stuck::Filtering => p2p::tor::Blockage::Filtering,
                    Stuck::Clock => p2p::tor::Blockage::ClockSkewed,
                    Stuck::Other => p2p::tor::Blockage::Other,
                }),
            })
            .collect(),
        via: match &t.round.phase {
            Phase::Ready { via, .. } => Some(via.clone()),
            _ => None,
        },
        network: t.round.network.and_then(|n| match n {
            NetFail::Offline => Some(NetState::Offline),
            NetFail::Portal => Some(NetState::Portal),
            NetFail::TimedOut => None,
        }),
        next_try: t.round.next_try.map(at),
        blocked: t.failed_here,
    }
}

/// The Tor client alone, as the machine uses it without a ladder (the
/// holder's own bridges, or a network given its Tor client by a test):
/// Arti tries by itself; there is no bridge program, no internet check and
/// no bridge service.
pub struct PlainDoor {
    tor: Tor,
    kicked: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl PlainDoor {
    /// A door over `tor`.
    pub fn new(tor: Tor) -> Self {
        PlainDoor { tor, kicked: Mutex::new(None) }
    }
}

impl Door for PlainDoor {
    fn use_relays(&self) -> Result<(), String> {
        Ok(())
    }
    fn use_bridge(&self, _line: &str) -> Result<(), String> {
        Err("no bridge ladder here".into())
    }
    fn kick(&self) {
        // A ready Tor that carries nothing: a new client tries for real.
        self.tor.fresh_if_stale();
        let mut k = self.kicked.lock().unwrap_or_else(|e| e.into_inner());
        if k.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let t = self.tor.clone();
        *k = Some(tokio::spawn(async move {
            if let Err(e) = t.bootstrap().await {
                tracing::warn!("Tor bootstrap: {e}");
            }
        }));
    }
    fn percent(&self) -> u8 {
        self.tor.percent()
    }
    fn ready(&self) -> bool {
        self.tor.is_ready()
    }
    fn carrying(&self) -> p2p::tor::carry::Carrying {
        self.tor.carry_given(true)
    }
    fn unproven(&self) {
        self.tor.carry_unproven();
    }
    fn fresh(&self) -> Result<(), String> {
        self.tor.replace(&self.tor.settings()).map_err(|e| e.to_string())?;
        // The old client's bootstrap, if it still runs, says nothing of
        // the new one: the new one's starts now.
        if let Some(h) = self.kicked.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
        self.kick();
        Ok(())
    }
    fn blockage(&self) -> Option<(p2p::tor::Blockage, String)> {
        self.tor.blockage()
    }
    fn has_bridges(&self) -> bool {
        false
    }
    fn probe<'a>(
        &'a self,
        _line: &'a str,
        _within: Duration,
    ) -> Fut<'a, Result<Duration, p2p::tor::lyrebird::ProbeFail>> {
        Box::pin(async { Err(p2p::tor::lyrebird::ProbeFail::Other("no bridge ladder here".into())) })
    }
    fn netcheck(&self) -> Fut<'_, Result<(), NetState>> {
        Box::pin(async { Ok(()) })
    }
    fn moat(&self) -> Fut<'_, Result<Vec<String>, String>> {
        Box::pin(async { Err("no bridge ladder here".to_string()) })
    }
    fn network(&self) -> Option<String> {
        network_identity()
    }
    fn report(&self, r: &WaysReport) {
        // Without a ladder the status's one row comes from the machine;
        // the Tor handle has no ways to show.
        let _ = r;
    }
    fn generation(&self) -> u64 {
        self.tor.restarts()
    }
    fn progress(&self) -> String {
        self.tor.progress()
    }
    fn set_dormant(&self, dormant: bool) {
        self.tor.set_dormant(dormant);
    }
    fn restart(&self, within: Duration) -> Fut<'_, Result<(), String>> {
        Box::pin(async move { self.tor.restart(within).await.map_err(|e| e.to_string()) })
    }
    fn use_proxy(&self, proxy: Option<&str>) -> Result<(), String> {
        // The holder's own bridges stay: Arti starts their transport with
        // the proxy itself.
        crate::bridges::replace_for_proxy(&self.tor, &self.kicked, proxy, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::without_tor::NetworkSense;

    /// The network the computer is on, as the test sets it.
    #[derive(Clone, Default)]
    struct Sense(Arc<Mutex<Option<String>>>);

    impl NetworkSense for Sense {
        fn facts(&self) -> Option<String> {
            self.0.lock().unwrap().clone()
        }
    }

    /// A Tor client that never connects, and no bridge program.
    struct Blocked;

    impl Door for Blocked {
        fn use_relays(&self) -> Result<(), String> {
            Ok(())
        }
        fn use_bridge(&self, _line: &str) -> Result<(), String> {
            Ok(())
        }
        fn kick(&self) {}
        fn percent(&self) -> u8 {
            0
        }
        fn ready(&self) -> bool {
            false
        }
        fn blockage(&self) -> Option<(p2p::tor::Blockage, String)> {
            None
        }
        fn has_bridges(&self) -> bool {
            false
        }
        fn probe<'a>(&'a self, _l: &'a str, _w: Duration) -> Fut<'a, Result<Duration, p2p::tor::lyrebird::ProbeFail>> {
            Box::pin(async { Err(p2p::tor::lyrebird::ProbeFail::Timeout) })
        }
        fn netcheck(&self) -> Fut<'_, Result<(), NetState>> {
            Box::pin(async { Ok(()) })
        }
        fn moat(&self) -> Fut<'_, Result<Vec<String>, String>> {
            Box::pin(async { Err("timed out".to_string()) })
        }
        fn network(&self) -> Option<String> {
            None
        }
        fn report(&self, _r: &WaysReport) {}
    }

    /// C4 through the shell: on the chosen network the validator connects
    /// without Tor at once; leaving it, the switch every outbound call reads
    /// is off within one 2 s reading (it was 15 to 30 s), though the network
    /// is read every 15 s while using Tor; and it comes back only after two
    /// readings of the chosen network.
    #[tokio::test(start_paused = true)]
    async fn leaving_the_chosen_network_turns_the_switch_off_within_two_seconds() {
        let dir = std::env::temp_dir().join(format!("connect-shell-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let sense = Sense::default();
        *sense.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:0a".into());
        let book = Arc::new(WithoutTorHere::at(&dir.join("without-tor.json"), Box::new(sense.clone()), Arc::default()));
        let key = book.current_key().unwrap();
        book.choose_key(&key, true).unwrap();
        let mut setup = Setup::new(Cfg::default(), Arc::new(Blocked), 0);
        setup.book = Some(book.clone());
        let h = spawn(setup, &tokio::runtime::Handle::current());
        assert!(book.is_on(), "on the chosen network: without Tor at once");
        tokio::time::sleep(Duration::from_secs(7)).await;
        assert!(book.is_on());
        // Another network.
        *sense.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:0b".into());
        let left = Instant::now();
        while book.is_on() {
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(left.elapsed() <= Duration::from_secs(3), "still direct {:?} after leaving", left.elapsed());
        }
        assert!(left.elapsed() <= Duration::from_secs(2), "{:?}", left.elapsed());
        assert_eq!(h.view().without_tor_here, Some(false));
        // Back on the chosen network: direct again only after two readings
        // 15 s apart.
        *sense.0.lock().unwrap() = Some("gateway-mac 02:00:00:00:00:0a".into());
        let back = Instant::now();
        while !book.is_on() {
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(back.elapsed() <= Duration::from_secs(40));
        }
        assert!(back.elapsed() >= Duration::from_secs(15), "{:?}", back.elapsed());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Tor client that never connects, which records what it is asked
    /// and names the proxy in its network's identity, as `TorDoor` does.
    #[derive(Default)]
    struct Recorder {
        calls: Mutex<Vec<String>>,
        proxy: Mutex<Option<String>>,
        refuse: std::sync::atomic::AtomicBool,
    }

    impl Recorder {
        fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn note(&self, c: &str) {
            self.calls.lock().unwrap().push(c.to_string());
        }
    }

    impl Door for Recorder {
        fn use_relays(&self) -> Result<(), String> {
            self.note("use_relays");
            Ok(())
        }
        fn use_bridge(&self, _line: &str) -> Result<(), String> {
            self.note("use_bridge");
            Ok(())
        }
        fn kick(&self) {
            self.note("kick");
        }
        fn percent(&self) -> u8 {
            0
        }
        fn ready(&self) -> bool {
            false
        }
        fn blockage(&self) -> Option<(p2p::tor::Blockage, String)> {
            None
        }
        fn has_bridges(&self) -> bool {
            false
        }
        fn probe<'a>(&'a self, _l: &'a str, _w: Duration) -> Fut<'a, Result<Duration, p2p::tor::lyrebird::ProbeFail>> {
            Box::pin(async { Err(p2p::tor::lyrebird::ProbeFail::Timeout) })
        }
        fn netcheck(&self) -> Fut<'_, Result<(), NetState>> {
            self.note("netcheck");
            Box::pin(async { Ok(()) })
        }
        fn moat(&self) -> Fut<'_, Result<Vec<String>, String>> {
            Box::pin(async { Err("timed out".to_string()) })
        }
        fn network(&self) -> Option<String> {
            Some(match self.proxy.lock().unwrap().clone() {
                Some(p) => format!("gateway-mac 02:00:00:00:00:0a\nproxy {p}"),
                None => "gateway-mac 02:00:00:00:00:0a".into(),
            })
        }
        fn report(&self, _r: &WaysReport) {}
        fn use_proxy(&self, proxy: Option<&str>) -> Result<(), String> {
            if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
                return Err("Tor refused the proxy".into());
            }
            self.note(&format!("use_proxy {}", proxy.unwrap_or("none")));
            *self.proxy.lock().unwrap() = proxy.map(str::to_string);
            Ok(())
        }
    }

    /// rc.13 through the shell: the holder's proxy replaces Tor's client
    /// before the fresh round asks anything of it, the round runs under the
    /// proxy's own key in ways.json, the reply waits for both, and a proxy
    /// that takes no connection is said while Tor is not ready.
    #[test]
    fn a_proxy_from_the_holder_is_in_place_before_the_round_that_uses_it() {
        let dir = std::env::temp_dir().join(format!("connect-proxy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let rt = tokio::runtime::Runtime::new().unwrap();
        // A port that takes connections, and one that refuses them.
        let listening = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let open = format!("http://{}", listening.local_addr().unwrap());
        let closed = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            format!("socks5://{}", l.local_addr().unwrap())
        };
        let door = Arc::new(Recorder::default());
        let ladder = crate::sm::connect::LadderCfg {
            steps: vec![vec!["obfs4".into()]],
            lines: [("obfs4".to_string(), vec![])].into_iter().collect(),
            ..crate::sm::connect::LadderCfg::default()
        };
        let cfg = Cfg { book: false, ladder: Some(ladder), ..Cfg::default() };
        let mut setup = Setup::new(cfg, door.clone(), 0);
        setup.memory = Some(Memory::at(dir.join("ways.json")));
        setup.reading_every = Duration::from_millis(300);
        let h = {
            let _enter = rt.enter();
            spawn(setup, rt.handle())
        };
        let memory = Memory::at(dir.join("ways.json"));
        let key = |id: &str| memory.key(id);
        let net = |h: &ConnectHandle| tor_ref(&h.state().mode).and_then(|t| t.net.clone());
        assert_eq!(net(&h), key("gateway-mac 02:00:00:00:00:0a"));

        let before = door.calls().len();
        assert_eq!(h.set_proxy(Some(open.clone())), Ok(()));
        let calls = door.calls()[before..].to_vec();
        assert_eq!(calls.first().map(String::as_str), Some(format!("use_proxy {open}").as_str()), "{calls:?}");
        assert!(calls.iter().skip(1).any(|c| c == "use_relays"), "a fresh round after it: {calls:?}");
        assert!(!calls.iter().any(|c| c == "netcheck"), "no check outside the proxy: {calls:?}");
        assert_eq!(h.state().proxy.as_deref(), Some(open.as_str()));
        assert_eq!(net(&h), key(&format!("gateway-mac 02:00:00:00:00:0a\nproxy {open}")));
        assert_eq!(h.view().proxy.as_deref(), Some(open.as_str()));
        let wait_for = |want: Option<bool>| {
            let t0 = std::time::Instant::now();
            while h.view().proxy_answers != want {
                assert!(t0.elapsed() < Duration::from_secs(10), "{:?}", h.view().proxy_answers);
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        wait_for(Some(true));
        assert_eq!(h.set_proxy(Some(closed.clone())), Ok(()));
        wait_for(Some(false));

        // Refused: nothing changes, and the holder hears why.
        door.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(h.set_proxy(None), Err("Tor refused the proxy".to_string()));
        assert_eq!(h.state().proxy.as_deref(), Some(closed.as_str()));
        door.refuse.store(false, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(h.set_proxy(None), Ok(()));
        assert_eq!((h.view().proxy, h.view().proxy_answers), (None, None));
        assert_eq!(net(&h), key("gateway-mac 02:00:00:00:00:0a"));
        drop(listening);
        drop(h);
        rt.shutdown_timeout(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
