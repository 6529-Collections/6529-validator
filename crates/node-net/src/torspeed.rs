//! The Tor speed test's runner ([`node_api::torspeed`], rc.13; three ways
//! from rc.15): one test at a time on the network's runtime, cancellable,
//! at most [`CAP`] long, and stopped by itself when it must: a vote due
//! (the node's stop hook), or Tor no longer ready, asleep (the holder chose
//! to connect without Tor) or replaced. It measures every way of
//! [`node_api::torspeed::WAYS`] in turn ([`p2p::tor::speed`]): as the node
//! runs Tor, then through Snowflake and through one built-in obfs4 bridge,
//! each of those on a short-lived client of its own; a way the node goes
//! already, or one this release has no bridge for, is not run, and says
//! why. Its onion services' keys and its own folder go when it ends,
//! however it ends.
//!
//! "Low priority": the test sends one message at a time with a pause
//! between them, its four services are small, and it gives way at once to
//! signing and to the holder's choices for Tor (asked every [`WATCH_EVERY`],
//! and by the engine before every pass, launch, dial and message).

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use std::panic::AssertUnwindSafe;

use futures::future::BoxFuture;
use futures::FutureExt;
use node_api::ports::TorSpeedHooks;
use node_api::torspeed::{
    Pct, TorSpeedCircuitRate, TorSpeedResult, TorSpeedSet, TorSpeedSlow, TorSpeedTiming, TorSpeedView, TorSpeedWay,
    ALREADY_RUNNING, CANCELLED, DONE, FAILED, MIN_CIRCUIT_RATE_BPS, RUNNING, STOP_CANCELLED, STOP_ERROR,
    STOP_LINK_LOST, STOP_NOT_CONNECTED, STOP_NO_BRIDGE, STOP_NO_SERVICE, STOP_TIME_UP, STOP_TOR_LOST, WAY_NODE,
};
use p2p::tor::speed::{self, GoOn, Measured, Progress, Report, Stopped, PER_PASS, SIZES};

/// The longest a test runs.
pub const CAP: Duration = Duration::from_secs(900);
/// How often the runner asks whether the test must stop.
pub const WATCH_EVERY: Duration = Duration::from_millis(500);
/// How long the test's services' keys are tried for removal after it ends
/// (Arti lets go of a service's files as its tasks end).
const SWEEP_FOR: Duration = Duration::from_secs(60);
/// About how long a pass on the node's own client takes.
const NODE_SECS: u32 = 120;
/// About how long a bridge pass takes: its probe, its client's bootstrap,
/// its services and messages.
const BRIDGE_SECS: u32 = 210;

/// The measurement a run makes: [`p2p::tor::speed::run`] on the node's Tor
/// client over [`RunParts::ways`]' passes, or a stand-in in tests.
pub type Measure = Box<dyn FnOnce(Arc<Progress>, Arc<GoOn>) -> BoxFuture<'static, Report> + Send>;

/// One way of a test, as its result says it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WayPlan {
    /// [`node_api::torspeed::WAYS`]' code.
    pub way: &'static str,
    /// How it reaches Tor (reach, bridge kind, proxy); `None`: the node's
    /// own way, read as the test ends.
    pub path: Option<Path>,
    /// [`node_api::torspeed::VANGUARDS_FULL`] or `VANGUARDS_LITE`.
    pub vanguards: &'static str,
    /// Not run, and why ([`node_api::torspeed::SAME_AS_NODE`],
    /// `STOP_NO_LINE`); its pass is then a [`speed::Pass::Skip`].
    pub skip: Option<&'static str>,
}

/// What a run needs besides its measurement.
pub struct RunParts {
    /// The node's hooks: its stop rule, its clock, the way into Tor.
    pub hooks: TorSpeedHooks,
    /// Whether the node's Tor client still serves the test: ready, awake,
    /// not replaced since it started. `false` stops it ([`STOP_TOR_LOST`]).
    pub tor_ok: Arc<dyn Fn() -> bool + Send + Sync>,
    /// Arti's state folder, where the test services' keys are swept (and
    /// beside it the test's own folder, [`speed::test_folder`]).
    pub state_dir: PathBuf,
    /// Called once it ended, however it ended: the node puts its Tor client
    /// back to sleep if the holder chose that meanwhile.
    pub on_end: Box<dyn FnOnce() + Send>,
    /// The ways, in [`node_api::torspeed::WAYS`]' order, one pass each.
    pub ways: Vec<WayPlan>,
}

/// Where a test is.
#[derive(Default)]
struct Inner {
    view: TorSpeedView,
    progress: Option<Arc<Progress>>,
    started: Option<Instant>,
    /// The running test's ways.
    ways: Vec<WayPlan>,
    cancel: Option<tokio::sync::oneshot::Sender<()>>,
    /// Bumped by each start: a finished task updates only its own test.
    run: u64,
}

/// The Tor speed test of one node.
#[derive(Default)]
pub struct SpeedRunner {
    inner: Arc<Mutex<Inner>>,
}

/// How the test ended.
enum Ended {
    Done(Report),
    /// Cancelled: the passes that ended before.
    Cancelled(Vec<Result<Measured, Stopped>>),
    /// Stopped by itself, why, and the passes that ended before.
    Stopped(&'static str, Vec<Result<Measured, Stopped>>),
}

/// Marks its run failed if the run's task ends without saying how (a
/// panic, a runtime shutting down): never `RUNNING` for good.
struct Unfinished {
    inner: Arc<Mutex<Inner>>,
    run: u64,
    armed: bool,
}

impl Drop for Unfinished {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if i.run == self.run && i.view.state == RUNNING {
            tracing::warn!("Tor speed test: it ended without a result");
            i.view.state = FAILED.into();
            i.view.failed_why = Some(STOP_ERROR.into());
            i.view.step = None;
            i.view.eta_secs = None;
            i.cancel = None;
            i.progress = None;
        }
    }
}

impl SpeedRunner {
    /// Starts a test on `rt`: `measure` with `parts`.
    ///
    /// # Errors
    ///
    /// [`ALREADY_RUNNING`] while one runs.
    pub fn start(&self, rt: &tokio::runtime::Handle, parts: RunParts, measure: Measure) -> Result<(), &'static str> {
        let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
        let progress = Arc::new(Progress::default());
        let RunParts { hooks, tor_ok, state_dir, on_end, ways } = parts;
        let total = planned(&ways);
        let run = {
            let mut i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if i.view.state == RUNNING {
                return Err(ALREADY_RUNNING);
            }
            i.run += 1;
            i.view = TorSpeedView {
                state: RUNNING.into(),
                started_unix: Some((hooks.now)()),
                step: ways.first().map(|w| w.way.to_string()),
                done: 0,
                total,
                eta_secs: Some(eta(0, 0, Duration::ZERO, &ways)),
                failed_why: None,
                result: i.view.result.take(),
            };
            i.progress = Some(progress.clone());
            i.started = Some(Instant::now());
            i.ways = ways.clone();
            i.cancel = Some(cancel_tx);
            i.run
        };
        let inner = self.inner.clone();
        rt.spawn(async move {
            let mut unfinished = Unfinished { inner: inner.clone(), run, armed: true };
            // Why it must stop now, if it must: Tor first.
            let stop_now = {
                let (tor_ok, stop) = (tor_ok.clone(), hooks.stop.clone());
                move || if tor_ok() { stop() } else { Some(STOP_TOR_LOST) }
            };
            let go_on: Arc<GoOn> = Arc::new(stop_now.clone());
            // A crash in an earlier test may have left its services' keys,
            // or its own folder.
            sweep(state_dir.clone(), Duration::ZERO).await;
            let ended = {
                // A panic in the measurement ends it as an error, through
                // the same end as any other (Tor asleep again, the sweep).
                let test = AssertUnwindSafe(measure(progress.clone(), go_on)).catch_unwind();
                let watch = async {
                    loop {
                        tokio::time::sleep(WATCH_EVERY).await;
                        if let Some(why) = stop_now() {
                            return why;
                        }
                    }
                };
                tokio::select! {
                    report = test => match report {
                        Ok(report) => Ended::Done(report),
                        Err(_) => Ended::Stopped(STOP_ERROR, progress.take_ended()),
                    },
                    _ = cancel_rx => Ended::Cancelled(progress.take_ended()),
                    why = watch => Ended::Stopped(why, progress.take_ended()),
                    () = tokio::time::sleep(CAP) => Ended::Stopped(STOP_TIME_UP, progress.take_ended()),
                }
            };
            on_end();
            sweep(state_dir, SWEEP_FOR).await;
            let now = (hooks.now)();
            let node_path = (hooks.path)();
            let mut i = inner.lock().unwrap_or_else(|e| e.into_inner());
            unfinished.armed = false;
            if i.run != run {
                return;
            }
            i.cancel = None;
            i.progress = None;
            i.view.step = None;
            i.view.eta_secs = None;
            i.view.done = progress.done.load(Ordering::Relaxed).min(total);
            let (state, failed_why, new) = ended_as(ended, &i.ways, now, &node_path, &progress.connected());
            tracing::info!(
                state,
                why = failed_why.unwrap_or("-"),
                ways = new
                    .as_ref()
                    .map(|r| r
                        .ways
                        .iter()
                        .map(|w| format!("{}:{}", w.way, w.why.as_deref().unwrap_or("ok")))
                        .collect::<Vec<_>>()
                        .join(" "))
                    .unwrap_or_default(),
                "Tor speed test ended"
            );
            i.view.state = state.into();
            i.view.failed_why = failed_why.map(str::to_string);
            if new.is_some() {
                i.view.result = new;
            }
        });
        Ok(())
    }

    /// Stops the test that runs; nothing when none does.
    pub fn cancel(&self) {
        let tx = self.inner.lock().unwrap_or_else(|e| e.into_inner()).cancel.take();
        if let Some(tx) = tx {
            let _ = tx.send(());
        }
    }

    /// The test as it stands.
    pub fn view(&self) -> TorSpeedView {
        let i = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut v = i.view.clone();
        if let (Some(p), Some(started)) = (&i.progress, i.started) {
            let done = p.done.load(Ordering::Relaxed).min(planned(&i.ways));
            let pass = usize::from(p.pass.load(Ordering::Relaxed));
            v.done = done;
            v.step = i.ways.get(pass).map(|w| w.way.to_string());
            v.eta_secs = Some(eta(done, pass, started.elapsed(), &i.ways));
        }
        v
    }
}

/// The messages a test of `ways` sends ([`PER_PASS`] a way; a way not run
/// counts as done once passed).
fn planned(ways: &[WayPlan]) -> u32 {
    PER_PASS * ways.len() as u32
}

/// A way's code for a pass that didn't measure; `rest` for one the test
/// never reached (its end's reason).
fn why_of(e: &Stopped, rest: &'static str) -> &'static str {
    match e {
        Stopped::NoService => STOP_NO_SERVICE,
        Stopped::LinkLost(_) => STOP_LINK_LOST,
        Stopped::NotConnected(_) => STOP_NOT_CONNECTED,
        Stopped::NoBridge => STOP_NO_BRIDGE,
        Stopped::Tor(_) => STOP_ERROR,
        Stopped::Halted(why) | Stopped::Skipped(why) => why,
        Stopped::NotRun => rest,
    }
}

/// The view's state, why it stopped, and the new result, from how it
/// ended. The ways that measured stand, whatever stopped the rest; with
/// none measured, there is no result.
fn ended_as(
    ended: Ended,
    ways: &[WayPlan],
    now: u64,
    node_path: &Path,
    connected: &[Option<u32>],
) -> (&'static str, Option<&'static str>, Option<TorSpeedResult>) {
    let (state, outcomes, rest) = match ended {
        Ended::Done(report) => {
            // Passes after a stop the engine saw: that stop's reason.
            let rest = report
                .passes
                .iter()
                .find_map(|p| match p {
                    Err(Stopped::Halted(why)) => Some(*why),
                    _ => None,
                })
                .unwrap_or(STOP_ERROR);
            (DONE, report.passes, rest)
        }
        Ended::Cancelled(v) => (CANCELLED, v, STOP_CANCELLED),
        Ended::Stopped(why, v) => (DONE, v, why),
    };
    let mut out = Vec::new();
    for (i, w) in ways.iter().enumerate() {
        let outcome = outcomes.get(i).cloned().unwrap_or(Err(Stopped::NotRun));
        if let Err(e) = &outcome {
            tracing::info!("Tor speed test: {} not measured: {e:?}", w.way);
        }
        out.push(way_result(w, node_path, outcome, rest, connected.get(i).copied().flatten()));
    }
    let measured = out.iter().any(|w| w.set.is_some());
    if !measured {
        // Nothing measured: the reason the first way gives (the node's),
        // or the stop's.
        return match state {
            CANCELLED => (CANCELLED, None, None),
            _ => (FAILED, Some(out.first().and_then(|w| why_code(w.why.as_deref())).unwrap_or(rest)), None),
        };
    }
    let result = TorSpeedResult {
        finished_unix: now,
        vote_bytes: SIZES[0] as u32,
        block_bytes: SIZES[1] as u32,
        large_bytes: SIZES[2] as u32,
        ways: out,
    };
    (state, None, Some(result))
}

/// One of the node-api codes, as the `&'static str` it is.
fn why_code(why: Option<&str>) -> Option<&'static str> {
    use node_api::torspeed as ts;
    let all = [
        ts::STOP_NO_SERVICE,
        ts::STOP_LINK_LOST,
        ts::STOP_NOT_CONNECTED,
        ts::STOP_NO_BRIDGE,
        ts::STOP_NO_LINE,
        ts::STOP_PROXY,
        ts::STOP_SIGNING,
        ts::STOP_TOR_LOST,
        ts::STOP_TIME_UP,
        ts::STOP_CANCELLED,
        ts::SAME_AS_NODE,
        ts::STOP_ERROR,
    ];
    let why = why?;
    all.into_iter().find(|c| *c == why)
}

/// A way's part of the result.
fn way_result(
    w: &WayPlan,
    node_path: &Path,
    outcome: Result<Measured, Stopped>,
    rest: &'static str,
    connected_ms: Option<u32>,
) -> TorSpeedWay {
    let (reach, bridge, proxy) = w.path.clone().unwrap_or_else(|| node_path.clone());
    let (set, why, slow) = match outcome {
        Ok(m) => (Some(set(&m)), None, slow(&m.slow)),
        // The messages that broke the link, and where.
        Err(Stopped::LinkLost(s)) => (None, Some(STOP_LINK_LOST.to_string()), slow(&s)),
        Err(e) => (None, Some(why_of(&e, rest).to_string()), Vec::new()),
    };
    // Only a bridge way's own client connects; the node's is the node's.
    let connected_ms = connected_ms.filter(|_| w.path.is_some());
    // One Tor circuit's rate on this way's own path, from its one-hop times;
    // the minimum only on the validator's own way.
    let min = way_minimum(w.way, MIN_CIRCUIT_RATE_BPS);
    let circuit_rate =
        set.as_ref().map(|s| TorSpeedCircuitRate::held_to(SIZES[0] as u32, SIZES[2] as u32, &s.one_hop, min));
    TorSpeedWay {
        way: w.way.into(),
        reach,
        bridge,
        proxy,
        vanguards: w.vanguards.into(),
        set,
        why,
        slow,
        connected_ms,
        circuit_rate,
    }
}

/// The minimum a way's circuit rate is held to: `min` on [`WAY_NODE`], the
/// path the validator votes on; none on a bridge way, whose path is the
/// test's own.
fn way_minimum(way: &str, min: Option<u64>) -> Option<u64> {
    (way == WAY_NODE).then_some(min).flatten()
}

/// About how many seconds are left: each way's budget ([`NODE_SECS`],
/// [`BRIDGE_SECS`], none for a way not run), the current one's by its
/// messages done, never past [`CAP`].
fn eta(done: u32, pass: usize, elapsed: Duration, ways: &[WayPlan]) -> u32 {
    let budget = |w: &WayPlan| {
        if w.skip.is_some() {
            0
        } else if w.path.is_none() {
            NODE_SECS
        } else {
            BRIDGE_SECS
        }
    };
    let later: u32 = ways.iter().skip(pass + 1).map(budget).sum();
    let current = ways.get(pass).map_or(0, |w| {
        let into = done.saturating_sub(PER_PASS * pass as u32).min(PER_PASS);
        budget(w) * (PER_PASS - into) / PER_PASS.max(1)
    });
    let cap_left = CAP.saturating_sub(elapsed).as_secs() as u32;
    (later + current).min(cap_left)
}

/// Removes the test services' keys and state, and the test's own folder,
/// trying for `for_` while Arti still holds them.
async fn sweep(state_dir: PathBuf, for_: Duration) {
    let _ = tokio::task::spawn_blocking(move || {
        let until = Instant::now() + for_;
        loop {
            speed::remove_test_services(&state_dir);
            let folder_gone = speed::remove_test_folder(&state_dir);
            if (!speed::test_services_left(&state_dir) && folder_gone) || Instant::now() >= until {
                return;
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    })
    .await;
}

/// The path into Tor, as the node reports it: reach, bridge kind, proxy.
pub type Path = (String, Option<String>, bool);

fn set(m: &Measured) -> TorSpeedSet {
    let pct = |v: &[u32], lost: u32| Pct { lost, ..Pct::of(v.to_vec()) };
    let timing = |v: &[Vec<u32>; 3]| TorSpeedTiming {
        vote: pct(&v[0], m.lost[0]),
        block: pct(&v[1], m.lost[1]),
        large: pct(&v[2], m.lost[2]),
    };
    let median = |v: &[u32]| (!v.is_empty()).then(|| Pct::of(v.to_vec()).p50_ms);
    TorSpeedSet {
        one_hop: timing(&m.one_hop),
        four_hops: timing(&m.four_hops),
        self_test_ms: median(&m.self_test),
        first_connection_ms: median(&m.first_connection),
    }
}

/// The size's name for [`TorSpeedSlow::size`].
const SIZE_NAMES: [&str; 3] = ["vote", "block", "large"];

fn slow(s: &[speed::Slow]) -> Vec<TorSpeedSlow> {
    s.iter()
        .map(|s| TorSpeedSlow {
            size: SIZE_NAMES.get(s.size).copied().unwrap_or("vote").into(),
            ms: s.ms,
            hop: s.hop,
            arrived: s.arrived,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::torspeed::{
        RATE_MEASURED, RATE_NOT_MEASURED, SAME_AS_NODE, STOP_NO_LINE, VANGUARDS_FULL, WAYS, WAY_OBFS4, WAY_SNOWFLAKE,
    };
    use std::sync::atomic::{AtomicBool, AtomicU32};

    fn measured() -> Measured {
        Measured {
            one_hop: [vec![300, 260, 900], vec![400], vec![]],
            four_hops: [vec![1200], vec![1500], vec![]],
            self_test: vec![8000, 6000, 45000, 9000],
            first_connection: vec![5000, 4000, 30000, 6000],
            lost: [0, 1, 0],
            slow: vec![speed::Slow { size: 1, ms: 41_200, hop: 3, arrived: true }],
        }
    }

    fn ways() -> Vec<WayPlan> {
        vec![
            WayPlan { way: WAY_NODE, path: None, vanguards: VANGUARDS_FULL, skip: None },
            WayPlan {
                way: WAY_SNOWFLAKE,
                path: Some(("BRIDGE".into(), Some("snowflake".into()), false)),
                vanguards: VANGUARDS_FULL,
                skip: None,
            },
            WayPlan {
                way: WAY_OBFS4,
                path: Some(("BRIDGE".into(), Some("obfs4".into()), false)),
                vanguards: VANGUARDS_FULL,
                skip: None,
            },
        ]
    }

    #[test]
    fn a_way_reads_as_percentiles_medians_and_slow_messages() {
        let s = set(&measured());
        assert_eq!((s.one_hop.vote.p50_ms, s.one_hop.vote.p99_ms, s.one_hop.vote.samples), (300, 900, 3));
        assert_eq!(s.one_hop.large.samples, 0);
        assert_eq!((s.four_hops.block.samples, s.four_hops.block.lost), (1, 1));
        assert_eq!(s.self_test_ms, Some(8000));
        assert_eq!(s.first_connection_ms, Some(5000));
        assert_eq!(set(&Measured::default()).self_test_ms, None);
        let sl = slow(&measured().slow);
        assert_eq!(
            (sl[0].size.as_str(), sl[0].ms, sl[0].hop, sl[0].arrived),
            ("block", 41_200, 3, true),
            "a lost message keeps its real time"
        );
    }

    /// Every result lists the three ways, in order, each with its own path
    /// and vanguards; a way that didn't measure says why.
    #[test]
    fn a_result_lists_every_way_in_order_with_its_reason() {
        let node: Path = ("DIRECT".into(), None, true);
        let report =
            Report { passes: vec![Ok(measured()), Err(Stopped::NotConnected("x".into())), Err(Stopped::NoBridge)] };
        let (state, why, r) = ended_as(Ended::Done(report), &ways(), 77, &node, &[]);
        assert_eq!((state, why), (DONE, None));
        // A way whose link broke keeps the messages that broke it.
        let lost = speed::Slow { size: 0, ms: 31_000, hop: 2, arrived: false };
        let broke = Report { passes: vec![Ok(measured()), Err(Stopped::LinkLost(vec![lost])), Err(Stopped::NoBridge)] };
        let (_, _, b) = ended_as(Ended::Done(broke), &ways(), 77, &node, &[]);
        let w = &b.unwrap().ways[1];
        assert_eq!((w.why.as_deref(), w.set.is_none()), (Some(STOP_LINK_LOST), true));
        assert_eq!(
            w.slow,
            [TorSpeedSlow { size: "vote".into(), ms: 31_000, hop: 2, arrived: false }],
            "the hop it never came through"
        );
        let r = r.unwrap();
        assert_eq!(r.ways.iter().map(|w| w.way.as_str()).collect::<Vec<_>>(), WAYS);
        assert_eq!((r.ways[0].reach.as_str(), r.ways[0].proxy), ("DIRECT", true));
        assert_eq!(r.ways[1].bridge.as_deref(), Some("snowflake"));
        assert_eq!(r.ways[1].why.as_deref(), Some(STOP_NOT_CONNECTED));
        assert_eq!(r.ways[2].why.as_deref(), Some(STOP_NO_BRIDGE));
        assert!(r.ways[0].set.is_some() && r.ways[1].set.is_none());
        assert_eq!((r.vote_bytes, r.block_bytes, r.large_bytes), (200, 2048, 16384));
        // Nothing measured: no result, the first way's reason.
        let report = Report { passes: vec![Err(Stopped::NoService), Err(Stopped::NoBridge), Err(Stopped::NoBridge)] };
        let (state, why, r) = ended_as(Ended::Done(report), &ways(), 77, &node, &[]);
        assert_eq!((state, why, r), (FAILED, Some(STOP_NO_SERVICE), None));
        // A bridge way's own client's time through, measured or not; never
        // the node's way's.
        let report = Report { passes: vec![Ok(measured()), Ok(measured()), Err(Stopped::NoService)] };
        let (_, _, c) = ended_as(Ended::Done(report), &ways(), 77, &node, &[Some(1), Some(3_800), Some(28_000)]);
        let c = c.unwrap();
        assert_eq!(c.ways.iter().map(|w| w.connected_ms).collect::<Vec<_>>(), [None, Some(3_800), Some(28_000)]);
        assert_eq!(c.ways[2].why.as_deref(), Some(STOP_NO_SERVICE), "no new code");
    }

    /// A way's times: 40 one-hop times of a vote and of a large block, as
    /// a way plans.
    fn timed(vote_ms: u32, large_ms: u32) -> Measured {
        Measured { one_hop: [vec![vote_ms; 40], vec![], vec![large_ms; 40]], ..Measured::default() }
    }

    /// Each way's circuit rate comes from its own one-hop times, so a
    /// bridge's is its own path's, not the node's; a way too short of times
    /// says it wasn't measured, and a way that didn't measure has none.
    #[test]
    fn each_way_estimates_the_circuit_rate_of_its_own_path() {
        let node: Path = ("DIRECT".into(), None, false);
        let report = Report { passes: vec![Ok(timed(400, 600)), Ok(timed(400, 900)), Err(Stopped::NoBridge)] };
        let r = ended_as(Ended::Done(report), &ways(), 77, &node, &[]).2.unwrap();
        let rate = |i: usize| r.ways[i].circuit_rate.as_ref().map(|c| (c.state.as_str(), c.bps, c.min_bps));
        // 16,184 bytes more in 200 ms more, and in 500 ms more.
        assert_eq!(rate(0), Some((RATE_MEASURED, Some(647_360), MIN_CIRCUIT_RATE_BPS)));
        assert_eq!(rate(1), Some((RATE_MEASURED, Some(258_944), MIN_CIRCUIT_RATE_BPS)));
        assert_eq!(rate(2), None, "a way that didn't measure has no rate");
        // No large block measured on the way: not measured.
        let report = Report { passes: vec![Ok(measured()), Err(Stopped::NoBridge), Err(Stopped::NoBridge)] };
        let r = ended_as(Ended::Done(report), &ways(), 77, &node, &[]).2.unwrap();
        let c = r.ways[0].circuit_rate.as_ref().unwrap();
        assert_eq!((c.state.as_str(), c.bps), (RATE_NOT_MEASURED, None));
    }

    /// Only the validator's own way is held to the minimum: a bridge way's
    /// path is the test's own, so it never says the validator may vote late.
    #[test]
    fn only_the_node_way_is_held_to_the_minimum() {
        let min = Some(250_000);
        assert_eq!(way_minimum(WAY_NODE, min), min);
        assert_eq!((way_minimum(WAY_SNOWFLAKE, min), way_minimum(WAY_OBFS4, min)), (None, None));
        assert_eq!(way_minimum(WAY_NODE, MIN_CIRCUIT_RATE_BPS), MIN_CIRCUIT_RATE_BPS);
    }

    /// The rate's rule follows the test's plan: a size needs
    /// RATE_MIN_SAMPLES one-hop times, half the SAMPLES messages over HOPS
    /// hops that a way plans for it (10 over 4: 40). A change to either
    /// constant fails here, not silently in the rule.
    #[test]
    fn the_rates_sample_rule_is_half_the_planned_one_hop_times() {
        assert_eq!(2 * node_api::torspeed::RATE_MIN_SAMPLES, speed::HOPS as u32 * speed::SAMPLES);
    }

    #[test]
    fn the_eta_shrinks_and_stays_under_the_cap() {
        let w = ways();
        let first = eta(0, 0, Duration::ZERO, &w);
        assert_eq!(first, NODE_SECS + 2 * BRIDGE_SECS);
        assert!(first <= CAP.as_secs() as u32);
        assert!(eta(PER_PASS, 1, Duration::from_secs(200), &w) < first);
        assert_eq!(eta(3 * PER_PASS, 2, Duration::from_secs(300), &w), 0);
        assert_eq!(eta(0, 0, CAP, &w), 0);
        let mut skipped = ways();
        skipped[1].skip = Some(SAME_AS_NODE);
        assert_eq!(eta(0, 0, Duration::ZERO, &skipped), NODE_SECS + BRIDGE_SECS, "a way not run takes no time");
    }

    /// What a stand-in measurement does.
    #[derive(Clone, Copy)]
    enum Fake {
        /// Every way measures.
        All,
        /// The first way measures, then it waits for ever.
        FirstThenWait,
        /// It waits for ever in the first way.
        Wait,
        /// The first way: no service reachable; the others measure.
        NoServiceFirst,
        /// It panics.
        Panic,
        /// The engine's order over stand-in passes: `go_on` before each.
        Engine,
    }

    fn fake(how: Fake, passes: Vec<speed::Pass>) -> Measure {
        Box::new(move |progress: Arc<Progress>, go_on: Arc<GoOn>| {
            Box::pin(async move {
                match how {
                    Fake::All => Report { passes: vec![Ok(measured()), Ok(measured()), Ok(measured())] },
                    Fake::NoServiceFirst => {
                        Report { passes: vec![Err(Stopped::NoService), Ok(measured()), Ok(measured())] }
                    }
                    Fake::Panic => panic!("a stand-in that panics"),
                    Fake::Engine => {
                        speed::run_with(&passes, &progress, &*go_on, |_, p| async move {
                            match p {
                                speed::Pass::Skip(why) => Err(Stopped::Skipped(why)),
                                _ => {
                                    tokio::time::sleep(Duration::from_secs(30)).await;
                                    Ok(measured())
                                }
                            }
                        })
                        .await
                    }
                    Fake::FirstThenWait | Fake::Wait => {
                        if matches!(how, Fake::FirstThenWait) {
                            speed::run_with(&passes[..1], &progress, &*go_on, |_, _| async { Ok(measured()) }).await;
                            progress.pass.store(1, Ordering::Relaxed);
                        }
                        futures::future::pending::<Report>().await
                    }
                }
            })
        })
    }

    struct Rig {
        runner: SpeedRunner,
        dir: PathBuf,
        stop: Arc<Mutex<Option<&'static str>>>,
        tor_ok: Arc<AtomicBool>,
        ended: Arc<AtomicU32>,
        ways: Vec<WayPlan>,
    }

    impl Rig {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("speed-runner-{name}-{}", std::process::id())).join("state");
            let _ = std::fs::remove_dir_all(dir.parent().unwrap());
            Self {
                runner: SpeedRunner::default(),
                dir,
                stop: Arc::new(Mutex::new(None)),
                tor_ok: Arc::new(AtomicBool::new(true)),
                ended: Arc::new(AtomicU32::new(0)),
                ways: ways(),
            }
        }

        fn parts(&self) -> RunParts {
            // A test service's keys, and the test's own folder, as a crash
            // would leave them.
            std::fs::create_dir_all(self.dir.join("keystore").join("hss").join("speedtest-0a1b2c3d-p-1")).unwrap();
            std::fs::create_dir_all(self.dir.join("keystore").join("hss").join("validator-p2p")).unwrap();
            std::fs::create_dir_all(speed::test_folder(&self.dir).join("client")).unwrap();
            let (stop, tor_ok, ended) = (self.stop.clone(), self.tor_ok.clone(), self.ended.clone());
            RunParts {
                hooks: TorSpeedHooks {
                    stop: Arc::new(move || *stop.lock().unwrap()),
                    now: Arc::new(|| 1_794_141_000),
                    path: Arc::new(|| ("DIRECT".to_string(), None, false)),
                },
                tor_ok: Arc::new(move || tor_ok.load(Ordering::Relaxed)),
                state_dir: self.dir.clone(),
                on_end: Box::new(move || {
                    ended.fetch_add(1, Ordering::Relaxed);
                }),
                ways: self.ways.clone(),
            }
        }

        fn passes(&self) -> Vec<speed::Pass> {
            self.ways.iter().map(|w| w.skip.map_or(speed::Pass::Node, speed::Pass::Skip)).collect()
        }

        /// Runs `how` until it ends, doing `meanwhile` once it runs.
        fn run(&self, how: Fake, meanwhile: impl FnOnce(&Self)) -> TorSpeedView {
            let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
            rt.block_on(async {
                self.runner.start(&tokio::runtime::Handle::current(), self.parts(), fake(how, self.passes())).unwrap();
                assert_eq!(self.runner.view().state, RUNNING);
                tokio::time::sleep(Duration::from_secs(1)).await;
                meanwhile(self);
                for _ in 0..2000 {
                    if self.runner.view().state != RUNNING {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            });
            let v = self.runner.view();
            assert_ne!(v.state, RUNNING);
            assert_eq!(self.ended.load(Ordering::Relaxed), 1, "on_end, once");
            let keys = self.dir.join("keystore").join("hss");
            assert!(!keys.join("speedtest-0a1b2c3d-p-1").exists(), "the test services' keys are swept");
            assert!(keys.join("validator-p2p").exists(), "the node's own stays");
            assert!(!speed::test_folder(&self.dir).exists(), "the test's own folder goes");
            let _ = std::fs::remove_dir_all(self.dir.parent().unwrap());
            v
        }
    }

    #[test]
    fn every_way_makes_a_result() {
        let v = Rig::new("all").run(Fake::All, |_| {});
        assert_eq!((v.state.as_str(), v.failed_why), (DONE, None));
        let r = v.result.unwrap();
        assert!(r.ways.iter().all(|w| w.set.is_some() && w.why.is_none()));
        assert_eq!(r.finished_unix, 1_794_141_000);
        assert_eq!(v.total, 3 * PER_PASS);
    }

    /// The way the node goes already, and one this release has no bridge
    /// for, are not run, and say why.
    #[test]
    fn ways_not_run_say_why() {
        let mut rig = Rig::new("skip");
        rig.ways[1].skip = Some(SAME_AS_NODE);
        rig.ways[2].skip = Some(STOP_NO_LINE);
        let v = rig.run(Fake::Engine, |_| {});
        assert_eq!(v.state, DONE);
        let r = v.result.unwrap();
        assert!(r.ways[0].set.is_some());
        assert_eq!((r.ways[1].why.as_deref(), r.ways[2].why.as_deref()), (Some(SAME_AS_NODE), Some(STOP_NO_LINE)));
    }

    #[test]
    fn a_vote_due_in_the_first_way_stops_it_with_no_result() {
        let v = Rig::new("sign1").run(Fake::Wait, |r| *r.stop.lock().unwrap() = Some("SIGNING"));
        assert_eq!((v.state.as_str(), v.failed_why.as_deref(), v.result), (FAILED, Some("SIGNING"), None));
    }

    #[test]
    fn a_stop_after_the_first_way_keeps_it() {
        let v = Rig::new("sign2").run(Fake::FirstThenWait, |r| *r.stop.lock().unwrap() = Some("SIGNING"));
        assert_eq!(v.state, DONE);
        let r = v.result.unwrap();
        assert_eq!(r.ways[0].set.as_ref().unwrap().one_hop.vote.samples, 3);
        assert_eq!((r.ways[1].why.as_deref(), r.ways[2].why.as_deref()), (Some("SIGNING"), Some("SIGNING")));
    }

    #[test]
    fn tor_no_longer_serving_stops_it() {
        let v = Rig::new("tor").run(Fake::Wait, |r| r.tor_ok.store(false, Ordering::Relaxed));
        assert_eq!((v.state.as_str(), v.failed_why.as_deref()), (FAILED, Some(STOP_TOR_LOST)));
    }

    #[test]
    fn a_cancel_stops_it_and_keeps_a_measured_way() {
        let v = Rig::new("cancel1").run(Fake::Wait, |r| r.runner.cancel());
        assert_eq!((v.state.as_str(), v.result), (CANCELLED, None));
        let v = Rig::new("cancel2").run(Fake::FirstThenWait, |r| r.runner.cancel());
        assert_eq!(v.state, CANCELLED);
        let r = v.result.unwrap();
        assert!(r.ways[0].set.is_some());
        assert_eq!(r.ways[1].why.as_deref(), Some(STOP_CANCELLED));
    }

    #[test]
    fn the_cap_ends_it() {
        let v = Rig::new("cap").run(Fake::Wait, |_| {});
        assert_eq!((v.state.as_str(), v.failed_why.as_deref()), (FAILED, Some(STOP_TIME_UP)));
    }

    #[test]
    fn a_first_way_with_no_service_keeps_the_others() {
        let v = Rig::new("noservice").run(Fake::NoServiceFirst, |_| {});
        assert_eq!(v.state, DONE);
        let r = v.result.unwrap();
        assert_eq!(r.ways[0].why.as_deref(), Some(STOP_NO_SERVICE));
        assert!(r.ways[1].set.is_some());
    }

    /// A panic in the measurement ends it as an error, through the same
    /// end as any other: Tor asleep again (on_end) and the sweep.
    #[test]
    fn a_panic_ends_it_as_an_error() {
        let v = Rig::new("panic").run(Fake::Panic, |_| {});
        assert_eq!((v.state.as_str(), v.failed_why.as_deref()), (FAILED, Some(STOP_ERROR)));
    }

    #[test]
    fn one_test_at_a_time() {
        let rig = Rig::new("one");
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap();
        rt.block_on(async {
            let h = tokio::runtime::Handle::current();
            rig.runner.start(&h, rig.parts(), fake(Fake::Wait, rig.passes())).unwrap();
            assert_eq!(rig.runner.start(&h, rig.parts(), fake(Fake::All, rig.passes())), Err(ALREADY_RUNNING));
            rig.runner.cancel();
            for _ in 0..100 {
                if rig.runner.view().state != RUNNING {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            assert_eq!(rig.runner.view().state, CANCELLED);
            rig.runner.cancel();
            assert_eq!(rig.runner.view().state, CANCELLED);
        });
        let _ = std::fs::remove_dir_all(rig.dir.parent().unwrap());
    }
}
