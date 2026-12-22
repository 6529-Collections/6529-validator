//! The Tor speed test's measurement (rc.13, "Test Tor speed"): how long a
//! message takes from one onion service to another through Tor, one hop and
//! four in a row, on this computer's own way into Tor.
//!
//! Four short-lived onion services are launched and this process dials each
//! of them, the first for the sender and each next one for the service
//! before it, so a message sent into the first is passed on by each in turn.
//! Every hop is a Tor connection of its own (a circuit to a rendezvous point
//! from each side, through this computer's guard or bridge), as between
//! validators. One clock times every arrival. Messages are a vote's size, a
//! small block's and a large block's.
//!
//! The services' nicknames start with [`SERVICE_PREFIX`]; their keys and
//! state go once the test ends ([`remove_test_services`]), and again at the
//! next test or start if a crash left them. Nothing here holds an address:
//! the result is milliseconds.
//!
//! Passes, one after the other ([`Pass`], rc.15): Tor as the node runs it
//! (its own client, the dials on an isolated handle), then each way the
//! caller names (Snowflake, an obfs4 bridge), each on a short-lived client
//! of its own: its own state folder, so it holds its own state lock, learns
//! its own circuit timeouts and keeps its own guards (its bridges), and
//! leaves the node's way into Tor as it is. It reads the node's directory
//! cache, which Arti opens read only beside the client that holds it, so it
//! downloads no directory through a slow bridge. It runs on a runtime of its
//! own, shut down when the pass ends, so Arti's loads of the directory
//! (which never yield) never hold the caller's threads, and no task of the
//! client outlives the pass. (rc.13's second half ran full
//! vanguards on a client sharing the node's state without the lock, which
//! Arti lets read the node's circuit timeouts but not learn its own: in 30
//! of 64 runs on 9 November a test service wasn't reached in 2 minutes. In
//! a reproduction such a client failed on lite vanguards too, while full
//! vanguards on a client of their own did as well as the node's way.) The
//! caller's `go_on` is asked before
//! every pass, launch, dial and message, and while a pass's client
//! connects: a use of a sleeping Arti client wakes it, so the test stops
//! before it would touch one. A message's time is kept past
//! [`ARRIVE_WITHIN`] (it counts as lost), and each one over [`SLOW_OVER`]
//! names its slowest hop ([`Slow`]).

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arti_client::DataStream;
use futures::{AsyncReadExt, AsyncWriteExt, StreamExt};
use safelog::DisplayRedacted;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tor_cell::relaycell::msg::{Connected, End, EndReason};
use tor_hsservice::RunningOnionService;
use tor_proto::stream::IncomingStreamRequest;

use super::lyrebird::{BridgeLine, Lyrebird};
use super::transport::{fresh_circuit, service_config};
use super::{Client, OnionListen, Tor, TorSettings};

/// The message sizes: a vote's, a small block's, a large block's.
pub const SIZES: [usize; 3] = [200, 2 * 1024, 16 * 1024];
/// Messages per size and pass.
pub const SAMPLES: u32 = 10;
/// The most passes a test makes: the node's own way, Snowflake, obfs4.
pub const PASSES: u32 = 3;
/// A message slower than this through the four is noted with its slowest
/// hop ([`Measured::slow`]).
pub const SLOW_OVER: Duration = Duration::from_secs(5);
/// Services in the chain, and so hops.
pub const HOPS: usize = 4;
/// The start of every test service's nickname: what
/// [`remove_test_services`] removes, and nothing else.
pub const SERVICE_PREFIX: &str = "speedtest-";
/// Messages in one pass.
pub const PER_PASS: u32 = SIZES.len() as u32 * SAMPLES;

/// The services' virtual port.
const PORT: u16 = 1;
/// One dial's time.
const DIAL_WITHIN: Duration = Duration::from_secs(60);
/// Between a failed dial and the next.
const DIAL_PAUSE: Duration = Duration::from_secs(3);
/// How long a message may take through the four hops before it counts as
/// lost.
const ARRIVE_WITHIN: Duration = Duration::from_secs(30);
/// Between two messages' sends at least: one at a time, as votes go.
const GAP: Duration = Duration::from_millis(700);
/// Messages lost in a row that end a pass: a hop's connection is gone.
const LOST_IN_A_ROW: u32 = 3;
/// How long each pass's services may take to be reachable.
pub const REACHABLE_WITHIN: Duration = Duration::from_secs(120);
/// How long a pass's own client may take to connect through its way.
pub const CONNECT_WITHIN: Duration = Duration::from_secs(180);
/// rc.13's name for [`CONNECT_WITHIN`] (the live experiments use it).
pub const SIBLING_WITHIN: Duration = CONNECT_WITHIN;
/// How often `go_on` is asked while nothing else asks it.
const GO_ON_EVERY: Duration = Duration::from_millis(250);

/// What a pass measured, in milliseconds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Measured {
    /// Per size ([`SIZES`]): each hop of each message.
    pub one_hop: [Vec<u32>; 3],
    /// Per size: each message through all four.
    pub four_hops: [Vec<u32>; 3],
    /// Per service: its launch to the first connection that reached it.
    pub self_test: Vec<u32>,
    /// Per service: how long that first connection took.
    pub first_connection: Vec<u32>,
    /// Per size: messages that didn't come through the four within
    /// [`ARRIVE_WITHIN`] (left out of the times).
    pub lost: [u32; 3],
    /// Messages over [`SLOW_OVER`] through the four, lost ones included
    /// with their real times.
    pub slow: Vec<Slow>,
}

/// A slow message ([`Measured::slow`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Slow {
    /// Its size, an index into [`SIZES`].
    pub size: usize,
    /// Its time through the four, in milliseconds: to its arrival at the
    /// last, or, if it never arrived, to the pass's end (at least that).
    pub ms: u32,
    /// The hop, 1 to [`HOPS`], that took longest; for one that never
    /// arrived, the hop it never came through.
    pub hop: u8,
    /// It came through the four (perhaps after [`ARRIVE_WITHIN`]).
    pub arrived: bool,
}

/// Why a pass ended without its measurements.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Stopped {
    /// A test service was not reachable within [`REACHABLE_WITHIN`].
    NoService,
    /// A test connection's write failed, or [`LOST_IN_A_ROW`] messages in
    /// a row didn't come through the four within [`ARRIVE_WITHIN`]; the
    /// slow messages until then ([`Measured::slow`]), the lost ones with the
    /// hop they never came through.
    LinkLost(Vec<Slow>),
    /// The pass's own client could not be made, or didn't connect through
    /// its way within [`CONNECT_WITHIN`].
    NotConnected(String),
    /// Arti refused a service.
    Tor(String),
    /// The caller's `go_on` said stop, and why (the caller's own code).
    Halted(&'static str),
    /// Not run: the test ended before this pass.
    NotRun,
    /// No line of the pass's bridges answered lyrebird's probe: nothing
    /// was tried in Tor.
    NoBridge,
    /// The caller said not to run it, and why (its own code).
    Skipped(&'static str),
}

/// One pass of the test.
#[derive(Clone, Debug)]
pub enum Pass {
    /// The node's own client, as it runs (services on it, dials on an
    /// isolated handle).
    Node,
    /// Through a bridge, on a short-lived client of its own: up to
    /// [`LINES_PROBED`] of `lines` (one transport's) are probed at once
    /// through a lyrebird of the test's own (`lyrebird`, started for the
    /// first bridge pass), and the client gets the first [`LINES_USED`] to
    /// answer, so one slow or dead bridge doesn't sink the pass. The
    /// client's state folder (`client-<tag>`, removed when the pass ends)
    /// and lyrebird's (`pt-state`, kept until the test's own folder goes,
    /// [`remove_test_folder`]) are under `folder`; the rest of its
    /// settings are the node's ([`own_settings`]).
    Bridge {
        /// The transport: `snowflake` or `obfs4`.
        transport: String,
        /// Its built-in lines (the first [`LINES_PROBED`] are probed).
        lines: Vec<String>,
        /// The lyrebird program.
        lyrebird: PathBuf,
        /// The pass's folder.
        folder: PathBuf,
    },
    /// Not run, and why (the caller's own code).
    Skip(&'static str),
}

/// A bridge pass's lines probed, at once.
pub const LINES_PROBED: usize = 4;
/// The lines a bridge pass's client gets: the first to answer.
pub const LINES_USED: usize = 3;
/// The probes' time (a Snowflake line's goes through its broker).
pub const PROBE_WITHIN: Duration = Duration::from_secs(45);

/// How far a test is, for the view.
#[derive(Debug, Default)]
pub struct Progress {
    /// Messages sent in all, [`PER_PASS`] per pass.
    pub done: AtomicU32,
    /// The pass under way, from 0.
    pub pass: AtomicU8,
    /// The passes' outcomes as each ends: kept when the test is stopped.
    ended: Mutex<Vec<Result<Measured, Stopped>>>,
    /// Per pass: how long a bridge pass's own client took to get a circuit
    /// through its bridges, in milliseconds (`None`: the node's pass, or
    /// not connected).
    connected: Mutex<Vec<Option<u32>>>,
}

impl Progress {
    /// Per pass, how long its own client took to get a circuit through
    /// (`None` for the node's pass and a pass that never connected).
    pub fn connected(&self) -> Vec<Option<u32>> {
        self.connected.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The pass under way's own client got a circuit through after `ms`.
    fn note_connected(&self, ms: u32) {
        let pass = usize::from(self.pass.load(Ordering::Relaxed));
        let mut c = self.connected.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() <= pass {
            c.resize(pass + 1, None);
        }
        c[pass] = Some(ms);
    }

    /// The outcomes of the passes that ended, in order.
    pub fn take_ended(&self) -> Vec<Result<Measured, Stopped>> {
        std::mem::take(&mut *self.ended.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn push(&self, r: Result<Measured, Stopped>) {
        self.ended.lock().unwrap_or_else(|e| e.into_inner()).push(r);
    }
}

/// Each pass's outcome, in the order given.
#[derive(Debug)]
pub struct Report {
    /// Per pass.
    pub passes: Vec<Result<Measured, Stopped>>,
}

/// Why the test must stop now, if it must (the caller's own code): asked
/// before every launch, dial and message. `None` while it may go on.
pub type GoOn = dyn Fn() -> Option<&'static str> + Send + Sync;

/// Runs `passes` on `tor`, one after the other, while `go_on` says so. The
/// caller bounds the time and cancels by dropping the future; either way
/// it then calls [`remove_test_services`] and [`remove_test_folder`] on the
/// node's state folder (a bridge pass that ends takes its own client's
/// state with it; one cut short leaves it to that sweep).
pub async fn run(tor: &Tor, passes: &[Pass], progress: &Arc<Progress>, go_on: &Arc<GoOn>) -> Report {
    let tag = format!("{:08x}", std::collections::hash_map::RandomState::new().build_hasher().finish() as u32);
    // The test's own lyrebird, for its bridge passes: started once, gone
    // with the test.
    let lyrebird: tokio::sync::Mutex<Option<Lyrebird>> = tokio::sync::Mutex::new(None);
    let lyrebird = &lyrebird;
    run_with(passes, progress, &**go_on, |i, pass| {
        let tag = format!("{tag}-{i}");
        async move { one_pass(tor, pass, tag, lyrebird, progress, go_on).await }
    })
    .await
}

/// [`run`]'s order over any `exec` of a pass (a test's stand-in): `go_on`
/// before each, the messages counted from each pass's start, each outcome
/// kept as it ends, and the passes after a stop not run.
pub async fn run_with<'a, E, F>(passes: &'a [Pass], progress: &'a Progress, go_on: &'a GoOn, exec: E) -> Report
where
    E: Fn(usize, &'a Pass) -> F,
    F: std::future::Future<Output = Result<Measured, Stopped>> + 'a,
{
    let mut out = Vec::new();
    for (i, pass) in passes.iter().enumerate() {
        progress.pass.store(u8::try_from(i).unwrap_or(u8::MAX), Ordering::Relaxed);
        progress.done.store(PER_PASS * i as u32, Ordering::Relaxed);
        let r = match go_on() {
            Some(why) => Err(Stopped::Halted(why)),
            None => exec(i, pass).await,
        };
        progress.push(r.clone());
        let halted = matches!(r, Err(Stopped::Halted(_)));
        out.push(r);
        if halted {
            break;
        }
    }
    while out.len() < passes.len() {
        out.push(Err(Stopped::NotRun));
    }
    Report { passes: out }
}

/// One pass: on the node's client, or through a bridge on a client of its
/// own, made, run and taken down with its state.
async fn one_pass(
    tor: &Tor,
    pass: &Pass,
    tag: String,
    lyrebird: &tokio::sync::Mutex<Option<Lyrebird>>,
    progress: &Arc<Progress>,
    go_on: &Arc<GoOn>,
) -> Result<Measured, Stopped> {
    match pass {
        Pass::Node => measure(&tor.client(), &tor.isolated().client(), &tag, progress, &**go_on).await,
        Pass::Skip(why) => Err(Stopped::Skipped(why)),
        Pass::Bridge { transport, lines, lyrebird: program, folder } => {
            let node = tor.settings();
            let mut lb = lyrebird.lock().await;
            if lb.is_none() {
                let started = {
                    let (program, state, proxy) =
                        (program.clone(), folder.join("pt-state"), node.outbound_proxy.clone());
                    tokio::task::spawn_blocking(move || {
                        Lyrebird::start(&program, &state, &lyrebird_transports(proxy.as_deref()), proxy.as_deref())
                    })
                    .await
                    .map_err(|e| e.to_string())
                    .and_then(|r| r)
                };
                *lb = Some(started.map_err(Stopped::NotConnected)?);
            }
            let Some(lb) = lb.as_ref() else { return Err(Stopped::NotConnected("no lyrebird".into())) };
            if let Some(why) = go_on() {
                return Err(Stopped::Halted(why));
            }
            // In a random order, so validators don't all try the same
            // public bridges.
            let mut candidates: Vec<(&String, BridgeLine)> = lines
                .iter()
                .filter_map(|l| BridgeLine::parse(l).ok().map(|p| (l, p)))
                .filter(|(_, p)| p.transport.as_deref() == Some(transport.as_str()))
                .collect();
            shuffle(&mut candidates);
            candidates.truncate(LINES_PROBED);
            let t0 = Instant::now();
            let probes =
                candidates.iter().map(|(line, p)| async move { ((*line).clone(), lb.probe(p, PROBE_WITHIN).await) });
            let chosen = tokio::select! {
                chosen = first_answers(probes, LINES_USED) => chosen,
                why = halted(&**go_on) => return Err(Stopped::Halted(why)),
            };
            tracing::info!(
                "Tor speed test: {transport}: {} of {} lines probed answered first, in {:.1} s",
                chosen.len(),
                candidates.len(),
                t0.elapsed().as_secs_f64()
            );
            if chosen.is_empty() {
                return Err(Stopped::NoBridge);
            }
            // Named for this test and pass: a client a stopped test left
            // holding its state can't hold this one's.
            let settings = own_settings(&node, &folder.join(format!("client-{tag}")), chosen, lb.proxied());
            let (state_dir, progress, go_on) = (settings.state_dir.clone(), progress.clone(), go_on.clone());
            let r = on_own_runtime(async move { own_pass(&settings, &tag, &progress, &*go_on).await })
                .await
                .unwrap_or_else(|e| Err(Stopped::Tor(e)));
            remove_own_state(state_dir).await;
            r
        }
    }
}

/// The transports the test's lyrebird runs: obfs4 and Snowflake, but
/// behind the holder's proxy obfs4 only. Snowflake needs a proxy that
/// carries UDP, and lyrebird refuses to start at all with one that doesn't,
/// which would sink the obfs4 pass too (as node-net's bridges do).
fn lyrebird_transports(proxy: Option<&str>) -> Vec<&'static str> {
    ["obfs4", "snowflake"].into_iter().filter(|t| proxy.is_none() || *t != "snowflake").collect()
}

/// `items` in a random order.
fn shuffle<T>(items: &mut [T]) {
    let mut seed = std::collections::hash_map::RandomState::new().build_hasher().finish() | 1;
    for i in (1..items.len()).rev() {
        // xorshift64: enough to spread validators over the lines.
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        items.swap(i, (seed % (i as u64 + 1)) as usize);
    }
}

/// How long a pass's runtime is given to end its client's tasks.
const PASS_ENDS_WITHIN: Duration = Duration::from_secs(10);

/// A bridge pass's runtime: its client's tasks, and Arti's loads of a
/// directory that never yield (a minute and more on a busy computer), run
/// there, never on the caller's (the network's, two threads). Shut down,
/// every task of the client ends with it: no client outlives its pass.
struct PassRuntime(Option<tokio::runtime::Runtime>);

impl Drop for PassRuntime {
    fn drop(&mut self) {
        // A pass cut short: its tasks end at their next yield.
        if let Some(rt) = self.0.take() {
            rt.shutdown_background();
        }
    }
}

/// Runs `f` on a runtime of its own (three threads), then shuts that
/// runtime down, off the caller's threads, so every task `f` left (an Arti
/// client's) ends. Dropped first, the runtime goes with it.
async fn on_own_runtime<T: Send + 'static>(
    f: impl std::future::Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .thread_name("tor-speed-pass")
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let pass = PassRuntime(Some(rt));
    let task = pass.0.as_ref().map(|rt| rt.spawn(f)).ok_or_else(|| "no runtime".to_string())?;
    let r = task.await.map_err(|e| e.to_string());
    // Shut down on a blocking thread; a closure that never runs (the
    // caller's runtime shutting down) drops it through shutdown_background,
    // never as a Runtime dropped on an async thread.
    let _ = tokio::task::spawn_blocking(move || {
        let mut pass = pass;
        if let Some(rt) = pass.0.take() {
            rt.shutdown_timeout(PASS_ENDS_WITHIN);
        }
    })
    .await;
    r
}

/// How a [`bounded`] task ended.
#[derive(Debug, PartialEq, Eq)]
enum Bounded<T> {
    /// Its outcome.
    Done(T),
    /// Not within its time.
    TimedOut,
    /// It panicked.
    Failed(String),
    /// `go_on` said stop, and why.
    Stopped(&'static str),
}

/// Aborts a task when dropped: a [`bounded`] cut short leaves none.
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// `f` as a task of its own, within `within` or until `go_on` says stop:
/// a bootstrap that loads a cached directory without yielding still ends
/// the pass at its time or at a stop. The task is aborted then, or when
/// this is dropped; one in a load that never yields ends at its next
/// yield, and its runtime's shutdown ends it in any case.
async fn bounded<T: Send + 'static>(
    f: impl std::future::Future<Output = T> + Send + 'static,
    within: Duration,
    go_on: &GoOn,
) -> Bounded<T> {
    let task = tokio::spawn(f);
    let _abort = AbortOnDrop(task.abort_handle());
    tokio::select! {
        r = tokio::time::timeout(within, task) => match r {
            Ok(Ok(t)) => Bounded::Done(t),
            Ok(Err(e)) => Bounded::Failed(e.to_string()),
            Err(_) => Bounded::TimedOut,
        },
        why = halted(go_on) => Bounded::Stopped(why),
    }
}

/// Between a carry probe that got nothing through and the next.
const CARRY_AGAIN: Duration = Duration::from_secs(2);
/// The exit circuits a carry probe tries ([`super::carry::exit_tries`]).
const CARRY_TRIES: usize = 3;

/// `attempt` until one says it got through, within `within` whatever an
/// attempt takes, or until `go_on` says stop.
async fn until_ok<A, AF>(attempt: A, within: Duration, go_on: &GoOn) -> Bounded<()>
where
    A: Fn() -> AF,
    AF: std::future::Future<Output = bool>,
{
    let by = tokio::time::Instant::now() + within;
    loop {
        // A stop first, then the time; the pause between tries too.
        tokio::select! {
            biased;
            why = halted(go_on) => return Bounded::Stopped(why),
            () = tokio::time::sleep_until(by) => return Bounded::TimedOut,
            ok = attempt() => if ok {
                return Bounded::Done(());
            },
        }
        tokio::select! {
            biased;
            why = halted(go_on) => return Bounded::Stopped(why),
            () = tokio::time::sleep_until(by) => return Bounded::TimedOut,
            () = tokio::time::sleep(CARRY_AGAIN) => {}
        }
    }
}

/// The first `n` lines of `probes` to answer, in the order they answered,
/// without waiting for the rest (a dead line's connection can take 21 s to
/// fail).
async fn first_answers<E, F>(probes: impl IntoIterator<Item = F>, n: usize) -> Vec<String>
where
    F: std::future::Future<Output = (String, Result<Duration, E>)>,
{
    let mut pending: futures::stream::FuturesUnordered<F> = probes.into_iter().collect();
    let mut out = Vec::new();
    while out.len() < n {
        match pending.next().await {
            Some((line, Ok(_))) => out.push(line),
            Some((_, Err(_))) => {}
            None => break,
        }
    }
    out
}

/// A pass on a client of its own made from `settings`, on the pass's own
/// runtime ([`on_own_runtime`]): connected within [`CONNECT_WITHIN`], then
/// measured. Connected means Arti's bootstrap returned (with the node's
/// directory in the cache, it does before any bridge has answered) and
/// then a circuit got through the pass's own bridges to a Tor exit: the
/// carry check's probe ([`Tor::probe_carrying`], a name that can't exist).
/// Arti's own readiness takes one link handshake, which a bridge that
/// links but carries nothing gives too. A bridge that never answers, one
/// that links but carries nothing, or a Snowflake whose broker is blocked
/// is so `NOT_CONNECTED` ("it couldn't connect to Tor through that
/// bridge"), not a test service unreached two minutes later.
async fn own_pass(settings: &TorSettings, tag: &str, progress: &Progress, go_on: &GoOn) -> Result<Measured, Stopped> {
    let own = Tor::new(settings).map_err(|e| Stopped::NotConnected(e.to_string()))?;
    let t0 = Instant::now();
    // Arti's own bootstrap: p2p's would set an unreadable state aside with a
    // spare cache beside the node's.
    let booting = {
        let client = own.client();
        async move { client.bootstrap().await }
    };
    let not_within = || Stopped::NotConnected(format!("not connected within {} s", CONNECT_WITHIN.as_secs()));
    let mut connected = match bounded(booting, CONNECT_WITHIN, go_on).await {
        Bounded::Done(Ok(())) => Ok(()),
        Bounded::Done(Err(e)) => Err(Stopped::NotConnected(e.to_string())),
        Bounded::TimedOut => Err(not_within()),
        Bounded::Failed(e) => Err(Stopped::Tor(e)),
        Bounded::Stopped(why) => Err(Stopped::Halted(why)),
    };
    if connected.is_ok() {
        let carries = || async { own.probe_carrying(CARRY_TRIES, || {}, &[], || true).await == Some(true) };
        connected = match until_ok(carries, CONNECT_WITHIN.saturating_sub(t0.elapsed()), go_on).await {
            Bounded::Done(()) => Ok(()),
            Bounded::Stopped(why) => Err(Stopped::Halted(why)),
            Bounded::TimedOut | Bounded::Failed(_) => Err(not_within()),
        };
    }
    match &connected {
        Ok(()) => {
            progress.note_connected(ms(t0.elapsed()));
            tracing::info!("Tor speed test: a pass's own client connected in {:.1} s", t0.elapsed().as_secs_f64())
        }
        Err(e) => tracing::info!("Tor speed test: a pass's own client: {e:?}"),
    }
    match connected {
        Ok(()) => measure(&own.client(), &own.isolated().client(), tag, progress, go_on).await,
        Err(e) => Err(e),
    }
}

/// The test's folder of its own under Arti's state folder's parent (`tor/`
/// beside `state/`): each bridge pass's client and lyrebird state go in it,
/// and it goes once the test ends ([`remove_test_folder`]).
pub fn test_folder(state_dir: &Path) -> PathBuf {
    state_dir.parent().unwrap_or(state_dir).join("speedtest")
}

/// Removes [`test_folder`] and everything in it (a crash may have left
/// one); whether it is gone.
pub fn remove_test_folder(state_dir: &Path) -> bool {
    let f = test_folder(state_dir);
    let _ = std::fs::remove_dir_all(&f);
    !f.exists()
}

/// A pass's own client's state folder, removed once no client holds its
/// lock (tried for 30 s; the test's sweep removes it later otherwise), and
/// then the pass's `client-<tag>` folder it was in, if that is empty. The
/// directory cache is the node's: never removed here.
async fn remove_own_state(state_dir: PathBuf) {
    let _ = tokio::task::spawn_blocking(move || {
        let mut why = String::from("its lock is still held");
        for _ in 0..30 {
            if super::state_lock_free(&state_dir) {
                match std::fs::remove_dir_all(&state_dir) {
                    Err(e) if state_dir.exists() => why = format!("a delete failed: {e}"),
                    _ => {
                        if let Some(client) = state_dir
                            .parent()
                            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("client-")))
                        {
                            // Only an empty folder goes.
                            match std::fs::remove_dir(client) {
                                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                                    tracing::info!("Tor speed test: a pass's folder stays for the test's sweep: {e}")
                                }
                                _ => {}
                            }
                        }
                        return;
                    }
                }
            } else {
                why = String::from("its lock is still held");
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        tracing::info!("Tor speed test: a pass's state stays for the test's sweep: {why}");
    })
    .await;
}

/// The settings of a pass's own client: the node's (`node`), with its own
/// state folder under `folder` and its way into Tor: the `bridges` lines
/// through `transports` (none: Tor's relays). Never the node's state: a
/// client without the state lock would take the node's circuit timeouts
/// read only. The directory cache is the node's: Arti opens it read only
/// beside the client that holds it, loads the node's directory and reloads
/// it as the node keeps it fresh, so the pass downloads none.
pub fn own_settings(
    node: &TorSettings,
    folder: &Path,
    bridges: Vec<String>,
    transports: Vec<super::ProxiedTransport>,
) -> TorSettings {
    TorSettings {
        state_dir: folder.join("state"),
        bridges,
        pluggable_transports: Vec::new(),
        proxied_transports: transports,
        ..node.clone()
    }
}

/// Ends once `go_on` says stop, with why.
async fn halted(go_on: &GoOn) -> &'static str {
    loop {
        if let Some(why) = go_on() {
            return why;
        }
        tokio::time::sleep(GO_ON_EVERY).await;
    }
}

/// Removes the keys and state of every test service under Arti's state
/// folder `state_dir`: `keystore/hss/speedtest-*` (the keys),
/// `hss/speedtest-*` (the state) and `hss/speedtest-*.lock` (its lock
/// file, beside it), and nothing else, whatever else is there. How many it
/// removed; one still in use is left for a later call.
pub fn remove_test_services(state_dir: &Path) -> usize {
    let mut removed = 0;
    for parent in [state_dir.join("keystore").join("hss"), state_dir.join("hss")] {
        let Ok(entries) = std::fs::read_dir(&parent) else { continue };
        for entry in entries.flatten() {
            if !is_test_service(&entry.file_name().to_string_lossy()) {
                continue;
            }
            let gone = match entry.file_type() {
                Ok(t) if t.is_dir() => std::fs::remove_dir_all(entry.path()).is_ok(),
                Ok(_) => std::fs::remove_file(entry.path()).is_ok(),
                Err(_) => false,
            };
            removed += usize::from(gone);
        }
    }
    removed
}

/// Whether a test service's keys or state are still under `state_dir`.
pub fn test_services_left(state_dir: &Path) -> bool {
    [state_dir.join("keystore").join("hss"), state_dir.join("hss")].iter().any(|p| {
        std::fs::read_dir(p).is_ok_and(|rd| rd.flatten().any(|e| is_test_service(&e.file_name().to_string_lossy())))
    })
}

/// Whether `nickname` is a test service's.
fn is_test_service(nickname: &str) -> bool {
    nickname.len() > SERVICE_PREFIX.len() && nickname.starts_with(SERVICE_PREFIX)
}

/// A message: its number, its length, then that many bytes.
fn frame(id: u32, size: usize) -> Vec<u8> {
    let mut f = Vec::with_capacity(8 + size);
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(&(size as u32).to_be_bytes());
    f.resize(8 + size, 0);
    f
}

/// The number of the message `size_index`, `k`.
fn message_id(size_index: usize, k: u32) -> u32 {
    ((size_index as u32) << 16) | k
}

/// Reads one message: its number and its bytes, the header included.
async fn read_frame(stream: &mut (impl futures::AsyncRead + Unpin)) -> std::io::Result<(u32, Vec<u8>)> {
    let mut head = [0u8; 8];
    stream.read_exact(&mut head).await?;
    let id = u32::from_be_bytes([head[0], head[1], head[2], head[3]]);
    let len = u32::from_be_bytes([head[4], head[5], head[6], head[7]]) as usize;
    if len > SIZES[SIZES.len() - 1] {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "message too long"));
    }
    let mut f = head.to_vec();
    f.resize(8 + len, 0);
    stream.read_exact(&mut f[8..]).await?;
    Ok((id, f))
}

/// When each message reached each place: index 0 its send, `i` service `i`.
type Arrivals = Arc<Mutex<HashMap<u32, [Option<Instant>; HOPS + 1]>>>;

/// The tasks of one pass, aborted when it ends however it ends: its own,
/// and the readers its services spawn for each stream.
#[derive(Default)]
struct Tasks {
    own: Vec<JoinHandle<()>>,
    readers: Arc<Mutex<Vec<tokio::task::AbortHandle>>>,
}

impl Drop for Tasks {
    fn drop(&mut self) {
        for t in &self.own {
            t.abort();
        }
        for r in self.readers.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            r.abort();
        }
    }
}

/// One pass on any clients, for the live experiments
/// (tests/tor_speed_arms.rs): [`measure`].
#[doc(hidden)]
pub async fn measure_on(
    services_on: &Client,
    dial_on: &Client,
    tag: &str,
    progress: &Progress,
    go_on: &GoOn,
) -> Result<Measured, Stopped> {
    measure(services_on, dial_on, tag, progress, go_on).await
}

/// One pass: four services on `services_on`, dialed through `dial_on`.
async fn measure(
    services_on: &Client,
    dial_on: &Client,
    tag: &str,
    progress: &Progress,
    go_on: &GoOn,
) -> Result<Measured, Stopped> {
    let mut tasks = Tasks::default();
    let arrivals: Arrivals = Arc::new(Mutex::new(HashMap::new()));
    let link_lost = Arc::new(AtomicBool::new(false));
    // Messages each service received, to the router.
    let (received_tx, mut received_rx) = mpsc::unbounded_channel::<(usize, u32, Vec<u8>)>();
    let mut services: Vec<(Arc<RunningOnionService>, String, Instant)> = Vec::new();
    for i in 1..=HOPS {
        if let Some(why) = go_on() {
            return Err(Stopped::Halted(why));
        }
        let nickname = format!("{SERVICE_PREFIX}{tag}-{i}");
        let config = service_config(&OnionListen::open(nickname, PORT)).map_err(|e| Stopped::Tor(e.to_string()))?;
        let (running, rend) = services_on
            .launch_onion_service(config)
            .map_err(|e| Stopped::Tor(e.to_string()))?
            .ok_or_else(|| Stopped::Tor("the service is disabled".into()))?;
        let host = running
            .onion_address()
            .ok_or_else(|| Stopped::Tor("no onion address".into()))?
            .display_unredacted()
            .to_string();
        let launched = Instant::now();
        let (tx, lost, readers) = (received_tx.clone(), link_lost.clone(), tasks.readers.clone());
        tasks.own.push(tokio::spawn(async move {
            let mut requests = tor_hsservice::handle_rend_requests(rend).boxed();
            while let Some(req) = requests.next().await {
                let ours = matches!(req.request(), IncomingStreamRequest::Begin(b) if b.port().get() == PORT);
                if !ours {
                    let _ = req.reject(End::new_with_reason(EndReason::DONE)).await;
                    continue;
                }
                let Ok(mut stream) = req.accept(Connected::new_empty()).await else { continue };
                let (tx, lost) = (tx.clone(), lost.clone());
                // A dial whose attempt timed out may still land here: each
                // stream is read, and only the chain's carries messages.
                let reader = tokio::spawn(async move {
                    loop {
                        match read_frame(&mut stream).await {
                            Ok((id, f)) => {
                                if tx.send((i, id, f)).is_err() {
                                    return;
                                }
                            }
                            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                                lost.store(true, Ordering::Relaxed);
                                return;
                            }
                            Err(_) => return,
                        }
                    }
                });
                readers.lock().unwrap_or_else(|e| e.into_inner()).push(reader.abort_handle());
            }
        }));
        services.push((running, host, launched));
    }
    drop(received_tx);

    // The chain: this process dials service 1, and each service's side the
    // next, all at once.
    let ready_by = Instant::now() + REACHABLE_WITHIN;
    let dials = services.iter().map(|(_, host, launched)| dial(dial_on, host.clone(), *launched, ready_by, go_on));
    let mut writers = Vec::new();
    let mut measured = Measured::default();
    for d in futures::future::join_all(dials).await {
        let (stream, reached_ms, took_ms) = d?;
        measured.self_test.push(reached_ms);
        measured.first_connection.push(took_ms);
        let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let lost = link_lost.clone();
        tasks.own.push(tokio::spawn(async move {
            let mut stream: DataStream = stream;
            while let Some(f) = rx.recv().await {
                if stream.write_all(&f).await.is_err() || stream.flush().await.is_err() {
                    lost.store(true, Ordering::Relaxed);
                    return;
                }
            }
        }));
        writers.push(tx);
    }

    // The router: each arrival noted, and passed on to the next service.
    {
        let (arrivals, writers) = (arrivals.clone(), writers.clone());
        tasks.own.push(tokio::spawn(async move {
            while let Some((i, id, f)) = received_rx.recv().await {
                if let Some(times) = arrivals.lock().unwrap_or_else(|e| e.into_inner()).get_mut(&id) {
                    times[i].get_or_insert_with(Instant::now);
                }
                if i < HOPS {
                    let _ = writers[i].send(f);
                }
            }
        }));
    }

    // The messages, one at a time.
    let mut lost_in_a_row = 0;
    let mut lost_ids = std::collections::HashSet::new();
    for (si, size) in SIZES.iter().enumerate() {
        for k in 0..SAMPLES {
            if let Some(why) = go_on() {
                return Err(Stopped::Halted(why));
            }
            if link_lost.load(Ordering::Relaxed) || lost_in_a_row >= LOST_IN_A_ROW {
                return Err(Stopped::LinkLost(slow_so_far(&arrivals, Instant::now())));
            }
            let id = message_id(si, k);
            let sent = Instant::now();
            arrivals.lock().unwrap_or_else(|e| e.into_inner()).insert(id, {
                let mut t = [None; HOPS + 1];
                t[0] = Some(sent);
                t
            });
            if writers[0].send(frame(id, *size)).is_err() {
                return Err(Stopped::LinkLost(slow_so_far(&arrivals, Instant::now())));
            }
            loop {
                let arrived =
                    arrivals.lock().unwrap_or_else(|e| e.into_inner()).get(&id).is_some_and(|t| t[HOPS].is_some());
                if arrived {
                    lost_in_a_row = 0;
                    break;
                }
                if sent.elapsed() >= ARRIVE_WITHIN {
                    lost_in_a_row += 1;
                    measured.lost[si] += 1;
                    lost_ids.insert(id);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            progress.done.fetch_add(1, Ordering::Relaxed);
            if let Some(rest) = GAP.checked_sub(sent.elapsed()) {
                tokio::time::sleep(rest).await;
            }
        }
    }

    measured.slow = slow_so_far(&arrivals, Instant::now());
    let arrivals = arrivals.lock().unwrap_or_else(|e| e.into_inner()).clone();
    for (si, _) in SIZES.iter().enumerate() {
        for k in 0..SAMPLES {
            // A message counted lost stays out, if it came through later.
            if lost_ids.contains(&message_id(si, k)) {
                continue;
            }
            let Some(t) = arrivals.get(&message_id(si, k)) else { continue };
            for h in 0..HOPS {
                if let (Some(a), Some(b)) = (t[h], t[h + 1]) {
                    measured.one_hop[si].push(ms(b.saturating_duration_since(a)));
                }
            }
            if let (Some(a), Some(b)) = (t[0], t[HOPS]) {
                measured.four_hops[si].push(ms(b.saturating_duration_since(a)));
            }
        }
    }
    drop(tasks);
    drop(services);
    Ok(measured)
}

/// Dials `host` until a connection is made or `ready_by`: the stream, the
/// time from the service's launch to it, and that attempt's time.
async fn dial(
    client: &Client,
    host: String,
    launched: Instant,
    ready_by: Instant,
    go_on: &GoOn,
) -> Result<(DataStream, u32, u32), Stopped> {
    loop {
        if let Some(why) = go_on() {
            return Err(Stopped::Halted(why));
        }
        let attempt = Instant::now();
        let prefs = fresh_circuit();
        let connect = tokio::time::timeout(DIAL_WITHIN, client.connect_with_prefs((host.as_str(), PORT), &prefs));
        let connected = tokio::select! {
            r = connect => r,
            why = halted(go_on) => return Err(Stopped::Halted(why)),
        };
        if let Ok(Ok(stream)) = connected {
            let now = Instant::now();
            return Ok((stream, ms(now - launched), ms(now - attempt)));
        }
        if Instant::now() + DIAL_PAUSE >= ready_by {
            return Err(Stopped::NoService);
        }
        tokio::time::sleep(DIAL_PAUSE).await;
    }
}

fn ms(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// The slow messages among those sent so far, in the order of [`SIZES`]
/// and their sending; `end` for those that haven't arrived.
fn slow_so_far(arrivals: &Arrivals, end: Instant) -> Vec<Slow> {
    let arrivals = arrivals.lock().unwrap_or_else(|e| e.into_inner());
    let mut out = Vec::new();
    for (si, _) in SIZES.iter().enumerate() {
        for k in 0..SAMPLES {
            if let Some(slow) = arrivals.get(&message_id(si, k)).and_then(|t| slow_of(si, t, end)) {
                out.push(slow);
            }
        }
    }
    out
}

/// A message's [`Slow`], if it was: its times at each service (`t[0]` its
/// send), the pass's `end` for one that never arrived.
fn slow_of(size: usize, t: &[Option<Instant>; HOPS + 1], end: Instant) -> Option<Slow> {
    let sent = t[0]?;
    let arrived = t[HOPS].is_some();
    let took = t[HOPS].unwrap_or(end).saturating_duration_since(sent);
    if took < SLOW_OVER {
        return None;
    }
    let hop = if arrived {
        (0..HOPS)
            .max_by_key(|&h| match (t[h], t[h + 1]) {
                (Some(a), Some(b)) => b.saturating_duration_since(a),
                _ => Duration::ZERO,
            })
            .unwrap_or(0)
    } else {
        (0..HOPS).find(|&h| t[h + 1].is_none()).unwrap_or(HOPS - 1)
    };
    Some(Slow { size, ms: ms(took), hop: u8::try_from(hop + 1).unwrap_or(u8::MAX), arrived })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_reads_back() {
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        rt.block_on(async {
            for (si, size) in SIZES.iter().enumerate() {
                let f = frame(message_id(si, 7), *size);
                let mut r = futures::io::Cursor::new(f.clone());
                let (id, back) = read_frame(&mut r).await.unwrap();
                assert_eq!((id, back), (message_id(si, 7), f));
            }
            let mut long = frame(1, 8);
            long[4..8].copy_from_slice(&(1u32 << 20).to_be_bytes());
            let e = read_frame(&mut futures::io::Cursor::new(long)).await.unwrap_err();
            assert_eq!(e.kind(), std::io::ErrorKind::InvalidData);
        });
    }

    #[test]
    fn message_ids_are_apart_per_size() {
        let mut ids: Vec<u32> = (0..SIZES.len()).flat_map(|si| (0..SAMPLES).map(move |k| message_id(si, k))).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), SIZES.len() * SAMPLES as usize);
    }

    /// Only the test services' folders go; the node's own service and
    /// anything else stay.
    #[test]
    fn only_test_services_are_removed() {
        let dir = std::env::temp_dir().join(format!("speed-sweep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let keep = ["validator-p2p", "speedtest-", "speedtest", "Speedtest-1", "x-speedtest-1"];
        let gone = ["speedtest-0a1b2c3d-p-1", "speedtest-0a1b2c3d-v-4"];
        for parent in [dir.join("keystore").join("hss"), dir.join("hss")] {
            for n in keep.iter().chain(gone.iter()) {
                std::fs::create_dir_all(parent.join(n)).unwrap();
                std::fs::write(parent.join(n).join("k"), "key").unwrap();
            }
        }
        // Arti's lock file beside a service's state folder goes too; the
        // node's own stays.
        std::fs::write(dir.join("hss").join("speedtest-0a1b2c3d-p-1.lock"), "").unwrap();
        std::fs::write(dir.join("hss").join("validator-p2p.lock"), "").unwrap();
        assert!(test_services_left(&dir));
        assert_eq!(remove_test_services(&dir), 5);
        assert!(!test_services_left(&dir));
        for parent in [dir.join("keystore").join("hss"), dir.join("hss")] {
            for n in keep {
                assert!(parent.join(n).join("k").exists(), "{n} stays");
            }
            for n in gone {
                assert!(!parent.join(n).exists(), "{n} goes");
            }
        }
        assert!(!dir.join("hss").join("speedtest-0a1b2c3d-p-1.lock").exists());
        assert!(dir.join("hss").join("validator-p2p.lock").exists());
        assert_eq!(remove_test_services(&dir.join("absent")), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `go_on` is asked before every pass: a stop during the first leaves
    /// the first's outcome, the rest not run and saying why, and no later
    /// pass begun. (Fails without the check between passes.)
    #[test]
    fn a_stop_between_passes_runs_no_later_pass() {
        use std::sync::atomic::AtomicBool;
        let rt = tokio::runtime::Builder::new_current_thread().build().unwrap();
        let passes = vec![Pass::Node, Pass::Skip("x"), Pass::Node];
        let stop = Arc::new(AtomicBool::new(false));
        let asked = stop.clone();
        let go_on = move || asked.load(Ordering::SeqCst).then_some("SIGNING");
        let progress = Progress::default();
        let ran = AtomicU32::new(0);
        let report = rt.block_on(run_with(&passes, &progress, &go_on, |_, _| {
            ran.fetch_add(1, Ordering::SeqCst);
            // The vote comes due while the first pass runs.
            stop.store(true, Ordering::SeqCst);
            async { Ok(Measured::default()) }
        }));
        assert_eq!(ran.load(Ordering::SeqCst), 1, "no pass begun after the stop");
        assert!(report.passes[0].is_ok());
        assert_eq!(report.passes[1], Err(Stopped::Halted("SIGNING")));
        assert_eq!(report.passes[2], Err(Stopped::NotRun));
        assert_eq!(progress.take_ended().len(), 2, "the outcomes as they ended");
        // Each pass's messages count from its start.
        let progress = Progress::default();
        let none = || None;
        rt.block_on(run_with(&passes, &progress, &none, |_, _| async { Ok(Measured::default()) }));
        assert_eq!(progress.pass.load(Ordering::Relaxed), 2);
        assert_eq!(progress.done.load(Ordering::Relaxed), 2 * PER_PASS);
    }

    /// A bridge pass's client has a state folder of its own, never the
    /// node's (a client without the node's lock would take its circuit
    /// timeouts read only): it holds its own lock while it lives, and its
    /// folder goes when it ends. It reads the node's directory cache, which
    /// the node keeps holding, and which stays. (Fails when the state is the
    /// node's.)
    #[test]
    fn a_pass_s_client_uses_its_own_state_folder() {
        let dir = std::env::temp_dir().join(format!("speed-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = TorSettings::in_dir(dir.join("tor"));
        node.trust_all_file_permissions = true;
        node.full_vanguards = true;
        let folder = test_folder(&node.state_dir).join("client");
        let line = "obfs4 192.0.2.10:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=a iat-mode=0";
        // A lyrebird that never answers: nothing here connects.
        let lyrebird =
            super::super::ProxiedTransport { protocols: vec!["obfs4".into()], addr: "127.0.0.1:9".parse().unwrap() };
        let own = own_settings(&node, &folder, vec![line.into()], vec![lyrebird]);
        assert!(own.state_dir.starts_with(&folder));
        assert_ne!(own.state_dir, node.state_dir);
        assert_eq!(own.cache_dir, node.cache_dir, "the node's directory, read only");
        assert!(own.full_vanguards, "the node's vanguards");
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let node_tor = Tor::new(&node).unwrap();
            assert!(!super::super::state_lock_free(&node.state_dir));
            assert!(!super::super::cache_free(&node.cache_dir));
            let settings = own.clone();
            let held = on_own_runtime(async move {
                let _pass = Tor::new(&settings).unwrap();
                !super::super::state_lock_free(&settings.state_dir)
            })
            .await;
            assert_eq!(held, Ok(true), "the pass's client held its own lock");
            remove_own_state(own.state_dir.clone()).await;
            assert!(!own.state_dir.exists(), "its state goes");
            assert!(!super::super::state_lock_free(&node.state_dir), "the node keeps its own");
            assert!(!super::super::cache_free(&node.cache_dir), "and its directory");
            drop(node_tor);
        });
        drop(rt);
        assert!(remove_test_folder(&node.state_dir));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bootstrap that holds its thread, as Arti's load of a cached
    /// directory can, still ends at its time, and at a stop; one that
    /// panics says so. (Fails when the bootstrap is awaited in the pass's
    /// own task.)
    #[test]
    fn a_bootstrap_that_holds_its_thread_ends_on_time() {
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
        rt.block_on(async {
            let holds = || async {
                std::thread::sleep(Duration::from_secs(3));
                1
            };
            let t0 = Instant::now();
            assert_eq!(bounded(holds(), Duration::from_millis(300), &|| None).await, Bounded::TimedOut);
            assert!(t0.elapsed() < Duration::from_secs(2), "ended at its time: {:?}", t0.elapsed());
            let t0 = Instant::now();
            assert_eq!(
                bounded(holds(), Duration::from_secs(60), &|| Some("SIGNING")).await,
                Bounded::Stopped("SIGNING")
            );
            assert!(t0.elapsed() < Duration::from_secs(2), "ended at the stop: {:?}", t0.elapsed());
            assert_eq!(bounded(async { 7 }, Duration::from_secs(5), &|| None).await, Bounded::Done(7));
            let panics = bounded(async { panic!("a bootstrap that panics") }, Duration::from_secs(5), &|| None);
            assert!(matches!(panics.await, Bounded::<()>::Failed(_)));
        });
    }

    /// A [`bounded`] dropped part way (the test cancelled, stopped or out of
    /// time) aborts its task: nothing of the pass's bootstrap runs on.
    /// (Fails without the abort on drop.)
    #[test]
    fn a_bounded_task_dropped_part_way_is_aborted() {
        struct Flag(Arc<AtomicBool>);
        impl Drop for Flag {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let dropped = Arc::new(AtomicBool::new(false));
            let flag = Flag(dropped.clone());
            let waits = async move {
                let _flag = flag;
                tokio::time::sleep(Duration::from_secs(60)).await;
            };
            let cut =
                tokio::time::timeout(Duration::from_millis(200), bounded(waits, Duration::from_secs(60), &|| None));
            assert!(cut.await.is_err());
            tokio::time::sleep(Duration::from_millis(300)).await;
            assert!(dropped.load(Ordering::SeqCst), "the task was aborted");
        });
    }

    /// A bridge pass's work runs on a runtime of its own: a load that
    /// never yields there leaves the caller's runtime (the network's) free.
    /// (Fails when the pass runs on the caller's runtime.)
    #[test]
    fn a_pass_s_blocking_work_leaves_the_caller_s_runtime_free() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let t0 = Instant::now();
            let tick = async {
                tokio::time::sleep(Duration::from_millis(100)).await;
                t0.elapsed()
            };
            let pass = on_own_runtime(async {
                std::thread::sleep(Duration::from_secs(2));
                5
            });
            let (ticked, r) = tokio::join!(tick, pass);
            assert_eq!(r, Ok(5));
            assert!(ticked < Duration::from_secs(1), "the caller's timer fired at {ticked:?}");
        });
    }

    /// No client outlives its pass: what the pass's client left running
    /// (Arti's tasks hold it) ends with the pass's runtime, so its state
    /// lock is free and its state can go. (Fails when the pass runs on the
    /// caller's runtime.)
    #[test]
    fn no_client_outlives_its_pass() {
        let dir = std::env::temp_dir().join(format!("speed-outlives-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut node = TorSettings::in_dir(dir.join("tor"));
        node.trust_all_file_permissions = true;
        let client = test_folder(&node.state_dir).join("obfs4").join("client-0a1b2c3d-2");
        let own = own_settings(&node, &client, vec![], vec![]);
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        rt.block_on(async {
            let settings = own.clone();
            let held = on_own_runtime(async move {
                let pass = Tor::new(&settings).unwrap();
                // As Arti's own tasks do: one holds the client past the pass.
                tokio::spawn(async move {
                    let _pass = pass;
                    futures::future::pending::<()>().await;
                });
                !super::super::state_lock_free(&settings.state_dir)
            })
            .await;
            assert_eq!(held, Ok(true));
            assert!(super::super::state_lock_free(&own.state_dir), "the client ended with its pass");
            remove_own_state(own.state_dir.clone()).await;
            assert!(!own.state_dir.exists() && !client.exists(), "its state and its folder go");
            assert!(test_folder(&node.state_dir).join("obfs4").exists(), "never more than the pass's own");
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Behind the holder's proxy the test's lyrebird runs obfs4 only: with
    /// Snowflake asked for and a proxy that can't carry UDP it would not
    /// start, and the obfs4 pass would fail with it. (Fails when Snowflake
    /// is always asked for.)
    #[test]
    fn behind_a_proxy_lyrebird_runs_obfs4_only() {
        assert_eq!(lyrebird_transports(None), ["obfs4", "snowflake"]);
        assert_eq!(lyrebird_transports(Some("http://127.0.0.1:7890")), ["obfs4"]);
        assert_eq!(lyrebird_transports(Some("socks5://127.0.0.1:7890")), ["obfs4"]);
    }

    /// A circuit through the pass's bridges is tried until one gets
    /// through, within its time even when a try hangs, and a stop ends it.
    #[test]
    fn a_circuit_is_tried_until_one_gets_through_within_its_time() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let asked = AtomicU32::new(0);
            let third = || {
                let n = asked.fetch_add(1, Ordering::SeqCst);
                async move { n >= 2 }
            };
            assert_eq!(until_ok(third, Duration::from_secs(30), &|| None).await, Bounded::Done(()));
            assert_eq!(asked.load(Ordering::SeqCst), 3);
            let t0 = Instant::now();
            let hangs = || async {
                tokio::time::sleep(Duration::from_secs(60)).await;
                true
            };
            assert_eq!(until_ok(hangs, Duration::from_millis(600), &|| None).await, Bounded::TimedOut);
            assert!(t0.elapsed() < Duration::from_secs(2), "{:?}", t0.elapsed());
            assert_eq!(
                until_ok(|| async { false }, Duration::from_secs(60), &|| Some("SIGNING")).await,
                Bounded::Stopped("SIGNING")
            );
        });
    }

    /// The bridge pass's wiring, which only a live run exercises: the pass
    /// on a runtime of its own, the lines that answer first, the bootstrap
    /// bounded and Arti's own, a circuit through before it counts, lyrebird's transports
    /// by the proxy, its state named for the pass and removed. (Fails when
    /// any of them is taken out of `one_pass` or `own_pass`.)
    #[test]
    fn the_bridge_pass_keeps_its_wiring() {
        let src = include_str!("speed.rs");
        let body = |name: &str| {
            let at = src.find(&format!("async fn {name}(")).unwrap_or_else(|| panic!("{name}"));
            let end = src[at..]
                .find(
                    "
}
",
                )
                .map(|e| at + e)
                .unwrap_or(src.len());
            &src[at..end]
        };
        let one = body("one_pass");
        for wired in [
            "on_own_runtime(",
            "first_answers(",
            "lyrebird_transports(",
            "shuffle(",
            "remove_own_state(",
            "client-{tag}",
        ] {
            assert!(one.contains(wired), "one_pass: {wired}");
        }
        let own = body("own_pass");
        for wired in ["bounded(", "client.bootstrap()", "until_ok(", "probe_carrying("] {
            assert!(own.contains(wired), "own_pass: {wired}");
        }
        assert!(!own.contains("own.bootstrap()"), "Arti's bootstrap, not p2p's");
    }

    /// A bridge pass's client gets the first [`LINES_USED`] lines to
    /// answer, in that order, without waiting for a line that doesn't.
    /// (Fails when the probes are all awaited.)
    #[test]
    fn the_first_lines_to_answer_are_used_without_waiting_for_the_rest() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap();
        rt.block_on(async {
            let probe = |line: &'static str, ms: u64, ok: bool| async move {
                tokio::time::sleep(Duration::from_millis(ms)).await;
                (line.to_string(), if ok { Ok(Duration::from_millis(ms)) } else { Err(()) })
            };
            let t0 = Instant::now();
            let lines = vec![
                probe("a", 300, true),
                probe("b", 50, false),
                probe("c", 100, true),
                probe("d", 10_000, true),
                probe("e", 200, true),
            ];
            assert_eq!(first_answers(lines, LINES_USED).await, ["c", "e", "a"]);
            assert!(t0.elapsed() < Duration::from_secs(2), "not waiting for the slowest: {:?}", t0.elapsed());
            assert!(first_answers(vec![probe("a", 10, false)], LINES_USED).await.is_empty());
            assert_eq!(first_answers(vec![probe("a", 10, true), probe("b", 20, false)], LINES_USED).await, ["a"]);
        });
    }

    /// A pass's own client's time through is kept for that pass.
    #[test]
    fn a_pass_s_connection_is_kept_for_that_pass() {
        let p = Progress::default();
        assert!(p.connected().is_empty());
        p.pass.store(2, Ordering::Relaxed);
        p.note_connected(3_800);
        assert_eq!(p.connected(), [None, None, Some(3_800)]);
        p.pass.store(1, Ordering::Relaxed);
        p.note_connected(28_000);
        assert_eq!(p.connected(), [None, Some(28_000), Some(3_800)]);
    }

    /// A slow message names its slowest hop; one that never arrived, the
    /// hop it never came through, with its time to the pass's end.
    #[test]
    fn a_slow_message_names_its_hop() {
        let t0 = Instant::now();
        let at = |s: u64| Some(t0 + Duration::from_millis(s));
        let fast = [at(0), at(500), at(1000), at(1500), at(2000)];
        assert_eq!(slow_of(0, &fast, t0 + Duration::from_secs(60)), None);
        let late = [at(0), at(500), at(1000), at(40_000), at(41_200)];
        assert_eq!(slow_of(1, &late, t0), Some(Slow { size: 1, ms: 41_200, hop: 3, arrived: true }));
        let never = [at(0), at(500), None, None, None];
        assert_eq!(
            slow_of(2, &never, t0 + Duration::from_secs(50)),
            Some(Slow { size: 2, ms: 50_000, hop: 2, arrived: false })
        );
    }

    #[test]
    fn the_node_s_own_service_is_never_a_test_service() {
        assert!(!is_test_service("validator-p2p"));
        assert!(is_test_service("speedtest-0a1b2c3d-p-1"));
    }
}
