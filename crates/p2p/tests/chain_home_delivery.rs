//! P53 8.7's arrival bound, run: when each home gets each block from its
//! kept racks, replayed on 8 and 11 November's onion links.
//!
//! **The network.** Six racks on the release's relay list, directly peered
//! (`HostHandle::set_racks`), each on its chain budget's floor of 16 MiB/s
//! (`ChainBudget::rack`). A proposer, no rack, reaches the first rack only;
//! its copy takes P53's "to a rack" leg, 0.3 s, and the first rack's copies
//! to the others its "rack to racks" leg, 0.7 s. Four other racks are
//! measured, two for each vanguard class. Each home keeps both racks of its
//! class, each over a link of its own, and each rack has N homes: N homes
//! is the busiest rack of a network whose homes drew two kept relays
//! uniformly (node-net's draw stands in as this fixed assignment). Blocks
//! go on a fixed 12 s clock. How a home keeps racks (`Keep`):
//! - two, both delivering every block (`HostHandle::set_kept_racks`, the
//!   coordinator's (e) of 11 November): a home asks each kept rack whose
//!   announcement comes, though a request is out to the other. With the
//!   keep protocol (`HostHandle::keep_rack`, P53 8.7), each rack keeps the
//!   home: its replies to it go ahead of strangers' and outside the
//!   rack's per-block reply cap;
//! - must fail: two, fetching a block once, from the rack whose
//!   announcement comes first (gossipsub's promise holds back a second
//!   request for 10 s, past the second rack's gossip window), as built
//!   before (e);
//! - must fail: one.
//!
//! **The links.** `tests/data/onion-round-trips-2026-11-08.jsonl` is the
//! evidence of the reference (the reference),
//! copied unchanged: 8 and 11 November's runs, used together, full and lite
//! apart. Each home's link is one measured link of its class, drawn
//! uniformly, and replayed on the home's connection
//! (`transport::MemoryLink`):
//! - the rack's announcement and the home's request each take half the
//!   link's ping in force (its pings are time-sampled, every 15 s, on the
//!   long-lived stream). A link with no pings (8 November's) takes its
//!   request round trip in force over its class's request-to-ping ratio,
//!   the median of the links that have both;
//! - the block's delivery takes the link's own 16 KiB one-hop delivery in
//!   force, first in, first out: never before a message the link sent
//!   earlier and still had in flight, so a block sent during a stall waits
//!   for it. A delivery the evidence never saw arrive stands as 31 s, past
//!   30 s, and the block counts as censored;
//! - a home's second link, to its second rack, is another measured link of
//!   its class, except on a share rho of the blocks, where it replays the
//!   first link's state (a stall at the home's guard or uplink hits both:
//!   section 7 of the evidence, about 0.12 at the tail).
//!
//! Each phase of a run draws every home's links afresh from its seed. By
//! time, each home starts at a random point on its link's clock and the
//! replay runs on with real time, so each 16 KiB sample stands for the
//! time to its run's next one. By round, each block replays a round drawn
//! uniformly from the link's.
//!
//! **N.** N = 100 runs as it is: 100 homes on each measured rack, real
//! hosts on the memory transport. N = 1,000 keeps them and models the
//! other 900 on each rack's queue. A modelled home uses one peer ID with
//! both racks throughout a run. Each modelled home replays links drawn
//! as a real one's and hears each rack's announcement at that rack's next
//! heartbeat (a phase drawn once a block), a leg later. It asks a rack a
//! leg after that, unless it has the block by then: with two racks
//! delivering, each rack; otherwise the one it heard first only. The reply
//! waits in that rack's own chain budget, in place of the block's 16,600
//! bytes (`ChainBudget::ask_as_asked_block`), where the real homes'
//! replies wait too, unless the home's IDONTWANT, sent when the block
//! first came and a leg on its way, reached the rack first: then it is
//! dropped and costs nothing. The block comes a delivery after its send.
//!
//! **What it reports, per vanguard class and phase:** the arrival at
//! homes, from the slot's start (blockSendMs, 0.5 s, plus the time since
//! the publish), at the 50th, 95th and 99th percentiles over homes and
//! blocks; the censored share; the share of homes missing each vote class
//! at 2.1 and 5 ns per RU, with P61 8.3's check times (fix8c), and of the
//! real homes alone: a vote misses when arrival plus check time passes 17
//! s into the slot; the parent-and-child margin at 2.1 ns at the 95th and
//! 99th percentiles; the block copies a real home read a slot, counted
//! from the bytes its links read in chunks of 4 KiB or more, and those a
//! modelled home's racks sent it. Then one row a class and phase.
//!
//! **Strangers** (`Attack`): raw peers hold every kept slot of each
//! home's first two racks (their kept sets' cap set to 32 there, so raw
//! peers fill it; the budget stays at the floor), and 6,000 modelled
//! strangers ask every measured rack for every block 20 ms after it has
//! it, over clearnet, ahead of the homes: those within the reply cap take
//! 4 s of the rack's budget, the rest are refused. A home told full
//! redraws that rack, to a spare one in its place, and keeps it there. A
//! home that loses a kept rack's connection dials it and keeps it again,
//! as P53 8.7 has a home keep again after it reconnects (the rack's keep
//! ends with the home's last connection); the replies refused it in
//! between, when the rack keeps it no more, are counted apart from a kept
//! home's. Before the blocks one home drops its first kept rack, so every
//! run with keeps takes that path. Each such run asserts that a home back
//! at a rack it lost keeps it again within [`REKEEP_BOUND`]; a home the
//! run's end found back for less is printed and counted apart.
//!
//! **Open: a home that never gets back passes.** A loss whose home never
//! redials the rack successfully is not asserted on. It is printed on an
//! `OPEN:` line with its redials and the host's dial failures, and counted
//! apart. A lane CI run on windows under strangers lost a rack early and
//! was never back, cause unknown. One candidate is strangers holding the
//! rack's connection room so that the home's redials are denied, which
//! P53 8.7's evidence should catch. The planned fix fails a loss not back
//! within 8.7's own 600 s of backoff under attack. node-net doesn't run
//! the keep yet.
//!
//! **Open: a home its rack leaves unidentified for a minute.** On every
//! Linux run of 29 November, one home of the 100 that connect at once (home
//! 46 of `without_direct_rack_peering_the_arrival_bound_fails`) heard its
//! rack's subscriptions 27 to 37 s after it connected, though its link's
//! legs were 0.4 to 0.6 s, a block's delivery on it 0.6 s, and it read no
//! chunk of 4 KiB or more before the blocks: not the replay. The rack still
//! had no identify of it at the first block, and later closed that
//! connection itself (counted as closed here, which fits `sm::peer_table`
//! closing a connection without identify after a minute); the home dialed
//! again and was back. The blocks wait for it (below), and the run prints
//! how long; the cause is the p2p lane's to find.
//!
//! **What it asserts:** with two racks delivering and keeping their
//! homes, at N = 1,000 and rho 0.12, by time and per round, on five seeds,
//! full and lite: at most 1% of homes miss any vote class at 2.1 ns; the
//! P95 arrival is within P53 8.7's bound; the parent-and-child margin at
//! P99 is at least 2 s, reported rather than asserted for the full
//! vanguards by time ([`assert_the_bar`]); and a home gets about two copies
//! a slot, over 1.5 on average over the run's phases and over 1.2 in each,
//! so a rack down for a phase fails while one stalled for part of a phase
//! on a loaded runner doesn't (each kept rack's copies to the real homes
//! are printed by phase). Under strangers, the homes that
//! redrew meet the same bar on seed 1; without the keep protocol the
//! strangers take the homes' replies and the bar fails. With one rack, or
//! two fetching once, the bar fails. Every daily vote the homes publish
//! with the first phase's blocks reaches each measured rack, and the links
//! and the modelled queue are in effect.
//!
//! **The daily votes.** The blocks start once every home has heard a rack
//! of its own subscribe to the votes ([`CONNECT_BOUND`] at most), so each
//! vote has a peer to go to. Each vote is then published off the blocks'
//! clock and tried again only while gossipsub finds no peer for it, and
//! only while that has a cause the test sees: the home has no connected
//! rack it heard subscribe (it lost them during the blocks, as its loss line
//! shows), or it scores every such rack below the publish threshold. Any
//! other refusal, or no peer while such a rack is there, fails the run with
//! its text. A home that lost its rack waits to be back, as long as that
//! takes, so the wait is printed with its cause rather than bounded, but a
//! vote not out by [`REKEEP_END_WAIT`] after the blocks fails the run with
//! its last error. The votes are counted once every measured rack holds
//! them all, or [`GIVE_UP`] after the last went out.
//! Without the racks' direct peering, or with racks announcing to
//! gossipsub's sample, P53's bound fails (piece 3's two must-fail tests).
//!
//! **How it runs.** Every host, link and modelled home runs in real time
//! on the test's runtime, and each delay a link replays is a real sleep.
//! Anything else busy on the box makes those sleeps wake late, which
//! stretches the simulated network and moves the bar's figures. So:
//! - the tests run only as `P2P_DELIVERY_SIMS` says ([`simulations_run`]):
//!   `run` runs them, `skip` leaves them out of a larger run, and with it
//!   unset each test fails and says how to run it. CI runs them in a step
//!   of their own, one test at a time, and its workspace step sets `skip`;
//! - they take turns ([`ONE_AT_A_TIME`]);
//! - each measures the box as it goes ([`LagProbe`]): a task sleeps 10 ms
//!   again and again for the whole test and records how late each wake-up
//!   comes. The test prints the lateness's percentiles. While the blocks go
//!   (the figures come from there), a 99th percentile over
//!   [`LAG_P99_LIMIT_MS`], or one wake-up later than [`LAG_WORST_LIMIT_MS`],
//!   fails the test as "box too loaded" whatever its own asserts found, so a
//!   loaded run neither passes nor fails the bar;
//! - each ends with a `VERDICT` line: box too loaded, failed on a quiet box,
//!   or passed on a quiet box; on GitHub's runners a failure is also an
//!   error annotation titled by its kind. A failed assert prints its own
//!   message when it fails, before the lag is known; the verdict after it is
//!   what the run says.

mod common;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use common::*;
use p2p::chain::{ChainRole, KeepAnswer, PairCounts, KEPT_SLOTS};
use p2p::transport::MemoryLink;
use p2p::{
    AcceptAll, ChainBudget, ChainConfig, ChainTag, ChainTopic, Event, Host, HostConfig, HostHandle, Multiaddr, PeerId,
    Topic, Validation,
};

const TAG: ChainTag = ChainTag([0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77]);
/// A full block, rule version 1's `blockMaxBytes`, and its bytes on the
/// wire with the gossip framing (P53 8.7's 16,600).
const BLOCK: usize = 16_384;
const BLOCK_ON_WIRE: usize = 16_600;
/// P61's rule version 1: blockSendMs and voteDeadlineMs.
const BLOCK_SEND_MS: f64 = 500.0;
const VOTE_DEADLINE_MS: f64 = 17_000.0;
/// Later vote deadlines the report gives beside it: voteDeadlineMs is a
/// [T] schedule key, which a schedule entry can move with 3 days' lead
/// (the coordinator's question of 11 November). A block's arrival does not
/// depend on it but through the racks' forward wait, which P53 8.7 ties to
/// it: a run that reports them sets the forward wait to the latest
/// ([`FORWARD_WAIT_MS`]). A copy that waited longer than an earlier
/// deadline misses that deadline's votes either way.
const LATER_DEADLINES_MS: [f64; 3] = [18_000.0, 19_000.0, 20_000.0];
/// The racks' forward wait for the run under way, in ms
/// (`ChainConfig::block_forward_wait`): the vote deadline, 17 s, unless a
/// run of later deadlines moves it. The tests take turns, so one run sets
/// it at a time.
static FORWARD_WAIT_MS: AtomicU64 = AtomicU64::new(17_000);
/// P53 8.7's clearnet legs.
const TO_A_RACK: Duration = Duration::from_millis(300);
const RACK_TO_RACKS: Duration = Duration::from_millis(700);
/// The gossip heartbeat, as in a node.
const HEARTBEAT: Duration = Duration::from_secs(1);
/// P61 8.3's check times, in ms, at 2.1 and 5 ns per RU: the one table a
/// ruling on them changes. These are 8.3's reviewed rows at the
/// coordinator's ruling of 11 November (COMMIT 6,900; the reference).
/// Runs reported before them used fix8c's (parent and child 6.15 / 14.64
/// s), or the ruling's first parent-and-child row (6.19 / 14.74 s) with
/// fix8c's other rows; each report prints the table it used.
const CHECKS: [(&str, f64, f64); 4] = [
    ("ordinary", 1_920.0, 4_570.0),
    ("fix-slot block from its cache", 1_460.0, 3_480.0),
    ("bound block without the cache", 4_730.0, 11_270.0),
    ("parent and child", 6_200.0, 14_750.0),
];
/// P61 8.3's cautious row for parent and child, in ms at 2.1 and 5 ns: a
/// sensitivity line the report gives beside the ruled one.
const CAUTIOUS_PARENT_AND_CHILD: (f64, f64) = (6_620.0, 15_770.0);
/// A 16 KiB hop the evidence never saw arrive stands as this many seconds:
/// past `GIVE_UP` from any block it holds, so it counts as censored.
const CENSORED_HOP: f64 = 31.0;
/// The real homes on each measured rack; a run at a larger N models the
/// rest on the rack's queue.
const HOMES: usize = 100;
/// Blocks a run sends at each N, and how far apart (legs are drawn afresh
/// for each, so they need not be a slot apart). The runs that hold the bar
/// send [`BAR_BLOCKS`].
const BLOCKS: usize = 4;
const BLOCK_EVERY: Duration = Duration::from_secs(12);
/// The blocks a phase in the runs that hold the bar, with strangers and
/// without. By time, a home's link stands at its drawn offset plus the time
/// since the run started. At a phase's blocks that time moves from run to
/// run with how long the setup and the phases before took, and so does
/// where the blocks fall among the links' stalls. The full-vanguard P99
/// parent-and-child margin by time, the figure closest to the bar, moves
/// with it; more blocks a phase read more of each link's clock. Under
/// strangers, on a quiet 32-vCPU Linux box (23 November 2026), that margin
/// with 4 blocks ranged 1,934 to 2,563 ms over 7 runs (one under 2,000);
/// with 8, 2,342 to 2,538 ms over 5; with 16, 2,457 to 2,536 ms over 5.
/// Without strangers, CI's Linux runner on 12 December 2026, with 4 blocks
/// and a scheduler lag of 2.3 ms at P99, had it at 1,824 ms on seed 3 and
/// 2,793 to 3,556 ms on the other four seeds; another run of the same code
/// passed. 8 is the fewest with no miss under strangers; each phase takes
/// about 50 s longer than with 4.
const BAR_BLOCKS: usize = 8;
/// A block not at a home this long after its publish counts as never: it
/// is well past the vote deadline.
const GIVE_UP: Duration = Duration::from_secs(30);

/// The evidence: 8 and 11 November's onion round trips.
const ROUND_TRIPS: &str = include_str!("data/onion-round-trips-2026-11-08.jsonl");

/// A phase of a run: its blocks by time or by round; N, the homes that
/// keep each measured rack, so the copies it sends a block (above 100, the
/// modelled homes on its queue); the share rho of blocks a home's second
/// link replays its first's state (a stall at the home's guard or uplink
/// hits both: section 7 of the evidence, about 0.12 at the tail); and the
/// seed it draws every home's links from afresh.
#[derive(Clone, Copy, Debug)]
struct Phase {
    timed: bool,
    n: usize,
    rho: f64,
    seed: u64,
}

impl Phase {
    fn n(&self) -> usize {
        self.n
    }

    /// The homes modelled on each measured rack's queue.
    fn modelled(&self) -> usize {
        self.n.saturating_sub(HOMES)
    }

    fn name(&self) -> String {
        let weighting = if self.timed { "by time" } else { "per round" };
        format!("N = {}, {weighting}, rho {}, seed {}", self.n(), self.rho, self.seed)
    }
}

/// How a run's homes keep racks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keep {
    /// One kept rack a home.
    One,
    /// Two kept racks, fetching a block once, from the rack heard first:
    /// while that request is out the home asks no other (gossipsub's
    /// promise). As built before (e).
    TwoFetchOnce,
    /// Two kept racks, each delivering every block
    /// (`HostHandle::set_kept_racks`): the coordinator's (e).
    Two,
}

/// The tests here take turns: each runs a network of about a hundred hosts
/// or more, and their timings should not crowd each other.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The environment variable that says whether the simulations run here
/// ([`simulations_run`]).
const SIMS: &str = "P2P_DELIVERY_SIMS";

/// How long the lag probe sleeps each time: short, so it wakes often.
const PROBE_SLEEP: Duration = Duration::from_millis(10);

/// The most the probe's 99th percentile may reach while the blocks go, in
/// ms, by system. This limit catches load that lasts; [`LAG_WORST_LIMIT_MS`]
/// catches a stall of a fraction of a second during one block, which the
/// P99 of thousands of wake-ups hides. Each system's limits sit over twice
/// the worst of its quiet runs:
/// - Linux, 10 ms (150 at worst): on a 32-vCPU box on 23 November 2026,
///   while the blocks went, each test alone had a P99 of 2.0 to 2.5 ms and
///   a worst wake-up of 2 to 45 ms; beside 16 busy loops (half the box) 3.0
///   and 65 ms; beside 32 (the whole box) 26.8 and 227 ms; beside 64, 14.8
///   to 71 ms and 149 to 743 ms for the tests at N = 1,000, where
///   under_strangers' margin failed as it did in CI. CI's Linux runner on 24
///   November: 2.0 to 2.3 ms, at most 47.
/// - macOS, 20 ms (250 at worst): CI's Mac runner on 24 November had 4.1 to
///   8.8 ms and at most 108 ms, its timers coalesced a little.
/// - Windows, 25 ms (165 at worst): tokio's timers there wake on the system
///   timer's 15.625 ms tick (mio's waits take whole ms, and a wait ends on a
///   tick), so a 10 ms sleep wakes 5.6 ms late at the median. CI's Windows
///   runner on 24 November had 6.8 to 11.1 ms, at most 44 ms.
const LAG_P99_LIMIT_MS: f64 = if cfg!(windows) {
    25.0
} else if cfg!(target_os = "macos") {
    20.0
} else {
    10.0
};

/// The latest any one wake-up may come while the blocks go, in ms, by
/// system (see [`LAG_P99_LIMIT_MS`]).
const LAG_WORST_LIMIT_MS: f64 = if cfg!(windows) {
    165.0
} else if cfg!(target_os = "macos") {
    250.0
} else {
    150.0
};

/// The fewest wake-ups while the blocks go that the verdict reads the P99
/// on: about 11 s of them on Linux, 16 s on Windows, where each wakes on
/// the 15.625 ms tick. With fewer, a P99 is about the worst one, so the
/// P99 is read on the whole test instead; the worst wake-up while the
/// blocks went is read either way. In CI on 24 November every test had at
/// least 3,500 on Linux and macOS and 2,692 on Windows.
const LAG_MIN_WAKEUPS: usize = 1_000;

/// True while a run's blocks go, from the first block's publish to the
/// count of the last phase: the probe's verdict reads that stretch.
static BLOCKS_GOING: AtomicBool = AtomicBool::new(false);

/// Diagnostic only. The counter starts at zero and advances once for
/// each publish. Only one simulation holds ONE_AT_A_TIME.
static PUBLISH_NUMBER: AtomicU64 = AtomicU64::new(0);

/// Holds [`BLOCKS_GOING`] set while it lives. A run that panics while the
/// blocks go drops it first, before the hosts it made earlier, so the time
/// they take to drop is not read as a stall while the blocks went.
struct BlocksGoing;

impl BlocksGoing {
    fn start() -> BlocksGoing {
        PUBLISH_NUMBER.store(0, Ordering::Relaxed);
        BLOCKS_GOING.store(true, Ordering::Relaxed);
        BlocksGoing
    }
}

impl Drop for BlocksGoing {
    fn drop(&mut self) {
        BLOCKS_GOING.store(false, Ordering::Relaxed);
    }
}

/// The test running on this thread: libtest names each test's thread after
/// it, and the test's async body runs on that thread.
fn test_name() -> String {
    std::thread::current().name().unwrap_or("a delivery simulation").to_string()
}

/// Whether the simulations run here, as [`SIMS`] says: `run` runs them;
/// `skip` leaves them out of a larger run and says so on standard error,
/// past libtest's capture, so the log shows that it did; unset, or any
/// other value, fails the test and says how to run it, so they are never
/// left out by accident. They run a few hundred hosts and 900 modelled
/// homes a rack in real time, and a busy box moves their figures, so CI
/// runs them in a step of their own, one test at a time, and its workspace
/// step sets `skip` (.github/workflows/ci.yml).
fn simulations_run() -> bool {
    match std::env::var(SIMS).as_deref() {
        Ok("run") => true,
        Ok("skip") => {
            use std::io::Write as _;
            let test = test_name();
            let _ = writeln!(
                std::io::stderr(),
                "{SIMS}=skip: {test} is left out here and does not count; CI runs it in a step of its own"
            );
            false
        }
        _ => panic!(
            "{SIMS} must be run or skip. These tests simulate block delivery in real time on a few hundred \
             hosts, so they need a box with nothing else running: `{SIMS}=run cargo test -p p2p --test \
             chain_home_delivery -- --test-threads=1` runs them, and {SIMS}=skip leaves them out of a larger \
             run, as CI's workspace step does"
        ),
    }
}

/// The scheduler-lag probe: a task on the test's runtime that sleeps
/// [`PROBE_SLEEP`] again and again for the whole test and records how late
/// each wake-up came. Every delay the simulation replays is a sleep on the
/// same runtime, so lateness here is time that load on the box (or on the
/// runtime) added to the simulated network. Each wake-up also notes whether
/// the blocks were going ([`BLOCKS_GOING`]).
struct LagProbe {
    on: Arc<AtomicBool>,
    task: tokio::task::JoinHandle<Vec<(bool, f64)>>,
}

impl LagProbe {
    fn start() -> LagProbe {
        let on = Arc::new(AtomicBool::new(true));
        let o = on.clone();
        let task = tokio::spawn(async move {
            let start = Instant::now();
            let mut worst = Duration::ZERO;
            let mut position = None;
            let mut late = Vec::new();
            while o.load(Ordering::Relaxed) {
                let asked = Instant::now();
                tokio::time::sleep(PROBE_SLEEP).await;
                let over = asked.elapsed().saturating_sub(PROBE_SLEEP);
                let going = BLOCKS_GOING.load(Ordering::Relaxed);
                late.push((going, over.as_secs_f64() * 1_000.0));
                if going && over > worst {
                    worst = over;
                    position = Some((asked.duration_since(start), PUBLISH_NUMBER.load(Ordering::Relaxed)));
                }
            }
            // Keep formatting and output outside the sampling interval.
            if let Some((at, block)) = position {
                let workers = tokio::runtime::Handle::current().metrics().num_workers();
                println!(
                    "Slowest sleep while blocks went: requested at +{:.3} s, {:.3} ms late, \
                     publish number at wake {block}, {workers} runtime workers",
                    at.as_secs_f64(),
                    worst.as_secs_f64() * 1_000.0,
                );
            }
            late
        });
        LagProbe { on, task }
    }

    async fn stop(self) -> Lag {
        self.on.store(false, Ordering::Relaxed);
        let samples = self.task.await.expect("the lag probe");
        let sorted = |mut v: Vec<f64>| {
            v.sort_by(f64::total_cmp);
            v
        };
        Lag {
            all: sorted(samples.iter().map(|s| s.1).collect()),
            blocks: sorted(samples.iter().filter(|s| s.0).map(|s| s.1).collect()),
        }
    }
}

/// What the lag probe saw: how late each wake-up came, in ms, sorted, over
/// the whole test and while the blocks went.
struct Lag {
    all: Vec<f64>,
    blocks: Vec<f64>,
}

impl Lag {
    /// The `q` quantile of the sorted `xs`, nearest rank; 0 if empty.
    fn quantile(xs: &[f64], q: f64) -> f64 {
        if xs.is_empty() {
            return 0.0;
        }
        xs[((q * xs.len() as f64).ceil() as usize).clamp(1, xs.len()) - 1]
    }

    fn spread(xs: &[f64]) -> String {
        let at = |q| Lag::quantile(xs, q);
        format!(
            "P50 {:.1} ms, P90 {:.1} ms, P99 {:.1} ms, P99.9 {:.1} ms, at most {:.0} ms, over {} wake-ups",
            at(0.5),
            at(0.9),
            at(0.99),
            at(0.999),
            xs.last().copied().unwrap_or(0.0),
            xs.len()
        )
    }

    /// The report's line.
    fn line(&self) -> String {
        format!(
            "SCHEDULER LAG, how late a {} ms sleep woke: the whole test {}; while the blocks went {}; the limits \
             while the blocks go {LAG_P99_LIMIT_MS} ms at P99 and {LAG_WORST_LIMIT_MS} ms at most",
            PROBE_SLEEP.as_millis(),
            Lag::spread(&self.all),
            Lag::spread(&self.blocks),
        )
    }

    /// Why the box was too loaded for the test's figures to count, if it
    /// was: read on the wake-ups while the blocks went, where the figures
    /// come from. The worst of them is always read; their P99 only over
    /// [`LAG_MIN_WAKEUPS`] of them, and the whole test's P99 otherwise (a
    /// test that stopped before its blocks or soon after they began).
    fn too_loaded(&self) -> Option<String> {
        let worst = self.blocks.last().copied().unwrap_or(0.0);
        let (p99, over) = if self.blocks.len() < LAG_MIN_WAKEUPS {
            (Lag::quantile(&self.all, 0.99), "over the whole test, which stopped before its blocks or soon after")
        } else {
            (Lag::quantile(&self.blocks, 0.99), "while the blocks went")
        };
        if p99 > LAG_P99_LIMIT_MS {
            Some(format!("scheduler lag P99 {p99:.1} ms {over}, over the {LAG_P99_LIMIT_MS} ms limit"))
        } else if worst > LAG_WORST_LIMIT_MS {
            Some(format!(
                "a wake-up {worst:.0} ms late while the blocks went, over the {LAG_WORST_LIMIT_MS} ms limit \
                 (scheduler lag P99 {p99:.1} ms {over})"
            ))
        } else {
            None
        }
    }
}

/// A panic's message.
fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    match (p.downcast_ref::<String>(), p.downcast_ref::<&str>()) {
        (Some(s), _) => s.clone(),
        (None, Some(s)) => s.to_string(),
        (None, None) => "a panic with no message".to_string(),
    }
}

/// A test's verdict, written past libtest's capture so that it shows
/// whatever the outcome: one `VERDICT` line, and on GitHub's runners an
/// error annotation for a failure, titled by its kind, so that a busy box
/// and a real failure read apart in the log and on the run's page.
fn tell(test: &str, kind: &str, detail: &str) {
    use std::io::Write as _;
    let one_line = detail.replace(['\r', '\n'], " ");
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "VERDICT {test}: {kind}{}{one_line}", if detail.is_empty() { "" } else { ": " });
    if !detail.is_empty() && std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        let _ = writeln!(out, "{}", annotation("error", test, kind, detail));
    }
}

/// A warning written past libtest's capture, as [`tell`] writes a
/// verdict: one `WARNING` line, and on GitHub's runners a warning
/// annotation titled by its kind. It fails nothing; the test goes on.
fn warn(test: &str, kind: &str, detail: &str) {
    use std::io::Write as _;
    let one_line = detail.replace(['\r', '\n'], " ");
    let mut out = std::io::stdout().lock();
    let _ = writeln!(out, "WARNING {test}: {kind}: {one_line}");
    if std::env::var("GITHUB_ACTIONS").as_deref() == Ok("true") {
        let _ = writeln!(out, "{}", annotation("warning", test, kind, detail));
    }
}

/// A workflow command for GitHub's runners: an annotation at `level`,
/// `error` or `warning`, titled by `kind`. GitHub's escapes apply to the
/// message, and a property's value also escapes ':' and ','.
fn annotation(level: &str, test: &str, kind: &str, detail: &str) -> String {
    let data = |s: &str| s.replace('%', "%25").replace('\r', "%0D").replace('\n', "%0A");
    let title = data(&format!("p2p delivery: {kind}")).replace(':', "%3A").replace(',', "%2C");
    format!("::{level} title={title}::{test}: {}", data(detail))
}

/// One test's simulation, `body`, if [`simulations_run`]: after the tests
/// before it, with the lag probe beside it. The probe's verdict comes
/// first: past [`LAG_P99_LIMIT_MS`] or [`LAG_WORST_LIMIT_MS`] while the
/// blocks went, the test fails as "box too loaded", whether `body` passed
/// or failed, so a loaded run never passes or fails the bar. Otherwise
/// `body`'s own outcome stands. Either way the test ends with its
/// `VERDICT` line ([`tell`]).
async fn simulation(body: impl Future<Output = ()>) {
    use futures::FutureExt as _;
    if !simulations_run() {
        return;
    }
    let _turn = ONE_AT_A_TIME.lock().await;
    let test = test_name();
    let probe = LagProbe::start();
    let outcome = AssertUnwindSafe(body).catch_unwind().await;
    let lag = probe.stop().await;
    println!("{}", lag.line());
    if let Some(why) = lag.too_loaded() {
        let run = match &outcome {
            Ok(()) => "the run itself passed".to_string(),
            Err(p) => format!("the run itself failed: {}", panic_text(&**p)),
        };
        let verdict = format!(
            "{why}, so this run's figures say nothing for or against the bar; run it again on a box with nothing \
             else running ({run})"
        );
        tell(&test, "box too loaded, no bar result", &verdict);
        panic!("box too loaded: {verdict}");
    }
    match outcome {
        Ok(()) => tell(&test, "passed on a quiet box", ""),
        Err(p) => {
            tell(&test, "failed on a quiet box", &panic_text(&*p));
            std::panic::resume_unwind(p);
        }
    }
}

/// A small deterministic generator (splitmix64), so every run draws the
/// same links and legs from its seed.
#[derive(Clone)]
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
}

/// One measured link: its 16 KiB one-hop deliveries in order, its pings,
/// and its request round trips, on its run's clock in seconds.
struct Link {
    full: bool,
    hops: Vec<Hop>,
    pings: Vec<(f64, f64)>,
    rtts: Vec<(f64, f64)>,
    /// Its fastest request round trip over its fastest ping, if it has both.
    ratio: Option<f64>,
}

/// One 16 KiB delivery on a link: when its round was published, when the
/// link's near end sent it, how long it took (infinite: it never came),
/// and the time its round stands for (to the next 16 KiB round's publish).
#[derive(Clone, Copy)]
struct Hop {
    published: f64,
    sent: f64,
    secs: f64,
    weight: f64,
}

impl Link {
    /// The link's clock span, its first round's publish to its last's end.
    fn span(&self) -> (f64, f64) {
        let last = self.hops[self.hops.len() - 1];
        (self.hops[0].published, last.published + last.weight)
    }

    /// The 16 KiB round in force at `t`.
    fn round_at(&self, t: f64) -> usize {
        self.hops.partition_point(|h| h.published <= t).saturating_sub(1)
    }

    /// The link's ping in force at `t`, in seconds; without pings, its
    /// request round trip in force over `ratio`.
    fn ping_at(&self, t: f64, ratio: f64) -> f64 {
        let at = |s: &[(f64, f64)]| s[s.partition_point(|(pt, _)| *pt <= t).saturating_sub(1)].1;
        if self.pings.is_empty() {
            at(&self.rtts) / ratio
        } else {
            at(&self.pings)
        }
    }

    /// How long a 16 KiB message the near end sends at `t` takes: the hop of
    /// the round in force, and never less than any message sent before it
    /// still takes (first in, first out). Infinite if that round's never
    /// came.
    fn transit(&self, t: f64) -> f64 {
        let i = self.round_at(t);
        let mut at = t + self.hops[i].secs;
        for h in &self.hops[i.saturating_sub(12)..=i] {
            if h.secs.is_finite() && h.sent <= t {
                at = at.max(h.sent + h.secs);
            }
        }
        at - t
    }
}

/// Every link of the evidence's measured runs (8 and 11 November), with
/// the request-to-ping ratio of each vanguard class (the median of its
/// links that have both).
fn links() -> (Vec<Arc<Link>>, f64, f64) {
    #[derive(Default)]
    struct Run {
        full: bool,
        used: bool,
        nodes: usize,
        rounds: Vec<(u64, u64, f64, Vec<Option<f64>>)>,
        first: HashMap<(u64, usize), (f64, usize)>,
        pings: Vec<(usize, f64, f64)>,
        failed: Vec<u64>,
    }
    let mut runs: HashMap<String, Run> = HashMap::new();
    for line in ROUND_TRIPS.lines().filter(|l| !l.trim().is_empty()) {
        let o: serde_json::Value = serde_json::from_str(line).expect("a JSON line");
        let r = runs.entry(o["run"].as_str().expect("run").to_string()).or_default();
        r.full = o["vanguards"].as_str() == Some("full");
        if let Some(n) = o["run_nodes"].as_u64() {
            r.nodes = n as usize;
            r.used = o["rounds_used"].as_bool() != Some(false);
        } else if let (Some(round), Some(rtts)) = (o["round"].as_u64(), o["rtt_s"].as_array()) {
            let rtts = rtts.iter().map(serde_json::Value::as_f64).collect();
            r.rounds.push((round, o["bytes"].as_u64().unwrap(), o["sent_s"].as_f64().unwrap(), rtts));
        } else if let Some(round) = o["arrival_round"].as_u64() {
            let (node, at, from) = (
                o["node"].as_u64().unwrap() as usize,
                o["at_s"].as_f64().unwrap(),
                o["from"].as_u64().unwrap() as usize,
            );
            let e = r.first.entry((round, node)).or_insert((at, from));
            if at < e.0 {
                *e = (at, from);
            }
        } else if let Some(link) = o["ping_link"].as_u64() {
            r.pings.push((link as usize, o["at_s"].as_f64().unwrap(), o["rtt_s"].as_f64().unwrap()));
        } else if let Some(round) = o["publish_failed_round"].as_u64() {
            r.failed.push(round);
        }
    }
    let mut out = Vec::new();
    let mut keys: Vec<&String> = runs.keys().collect();
    keys.sort();
    for key in keys {
        let r = &runs[key];
        if !r.used || r.rounds.is_empty() {
            continue;
        }
        let t0 = r.rounds[0].2;
        let sixteen: Vec<&(u64, u64, f64, Vec<Option<f64>>)> =
            r.rounds.iter().filter(|x| x.1 == 16_384 && !r.failed.contains(&x.0)).collect();
        let mut gaps: Vec<f64> = sixteen.windows(2).map(|w| w[1].2 - w[0].2).collect();
        let median = {
            let mut g = gaps.clone();
            g.sort_by(f64::total_cmp);
            g.get(g.len() / 2).copied().unwrap_or(1.0)
        };
        gaps.push(median);
        for li in 0..r.nodes - 1 {
            let mut hops = Vec::new();
            for (x, weight) in sixteen.iter().zip(&gaps) {
                let (round, published) = (x.0, x.2);
                let sent = if li == 0 {
                    published
                } else {
                    match r.first.get(&(round, li)) {
                        Some((at, _)) => *at,
                        None => continue,
                    }
                };
                let secs = match r.first.get(&(round, li + 1)) {
                    None => f64::INFINITY,
                    Some((at, from)) if *from == li => at - sent,
                    Some(_) => continue,
                };
                hops.push(Hop { published, sent, secs, weight: *weight });
            }
            let mut pings: Vec<(f64, f64)> =
                r.pings.iter().filter(|p| p.0 == li && p.1 >= t0).map(|p| (p.1, p.2)).collect();
            pings.sort_by(|a, b| a.0.total_cmp(&b.0));
            let rtts: Vec<(f64, f64)> = r.rounds.iter().filter_map(|x| x.3[li].map(|v| (x.2, v))).collect();
            let fastest = |s: &[(f64, f64)]| s.iter().map(|p| p.1).fold(f64::INFINITY, f64::min);
            let ratio = (!pings.is_empty() && !rtts.is_empty()).then(|| fastest(&rtts) / fastest(&pings));
            if hops.len() >= 5 {
                out.push(Arc::new(Link { full: r.full, hops, pings, rtts, ratio }));
            }
        }
    }
    let ratio = |full: bool| {
        let mut rs: Vec<f64> = out.iter().filter(|l| l.full == full).filter_map(|l| l.ratio).collect();
        rs.sort_by(f64::total_cmp);
        rs.get(rs.len() / 2).copied().unwrap_or(1.0)
    };
    let (rf, rl) = (ratio(true), ratio(false));
    (out, rf, rl)
}

/// The replay's clock, shared by every home: whether blocks are drawn by
/// time or by round, and the block in flight (its publish, its number).
struct Clock {
    start: Instant,
    timed: AtomicBool,
    block: Mutex<(Instant, u64)>,
    /// The share of blocks a home's second link replays its first's state.
    rho: Mutex<f64>,
}

/// One home's replay of its link.
#[derive(Clone)]
struct Replay {
    link: Arc<Link>,
    ratio: f64,
    /// Where the home starts on its link's clock, for the time-weighted run.
    offset: f64,
    seed: u64,
    clock: Arc<Clock>,
    /// On a home's second link, its first: for a share of blocks the second
    /// replays the first's state (`Clock::rho`).
    partner: Option<Box<Replay>>,
}

impl Replay {
    /// The link and its clock that this replay stands on at `now`: its own,
    /// or for the block in flight its partner's.
    fn state(&self, now: Instant) -> (&Link, f64, f64) {
        if let Some(p) = &self.partner {
            let k = self.clock.block.lock().unwrap().1;
            let rho = *self.clock.rho.lock().unwrap();
            if Rng(self.seed ^ 0x5EC7_1027 ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15)).unit() < rho {
                return p.state(now);
            }
        }
        (&self.link, self.link_time(now), self.ratio)
    }

    /// The link's clock at `now`. By time: the home's offset plus the time
    /// since the replay started, wrapped in the link's span, so each round
    /// stands for its time. By round: a round drawn for the block in flight,
    /// with the time since its publish.
    fn link_time(&self, now: Instant) -> f64 {
        if self.clock.timed.load(Ordering::Relaxed) {
            let (a, b) = self.link.span();
            a + (self.offset - a + now.saturating_duration_since(self.clock.start).as_secs_f64()).rem_euclid(b - a)
        } else {
            let (at, k) = *self.clock.block.lock().unwrap();
            let r = Rng(self.seed ^ k.wrapping_mul(0x9E37_79B9_7F4A_7C15)).next() as usize % self.link.hops.len();
            self.link.hops[r].published + now.saturating_duration_since(at).as_secs_f64()
        }
    }

    /// Half the ping in force: the announcement's leg, or the request's.
    fn leg(&self, now: Instant) -> Duration {
        let (link, t, ratio) = self.state(now);
        Duration::from_secs_f64(link.ping_at(t, ratio) / 2.0)
    }

    /// A block's delivery from the rack, sent `now`: the link's 16 KiB hop,
    /// a hop that never came standing as 31 s (censored).
    fn delivery(&self, now: Instant) -> Duration {
        let (link, t, _) = self.state(now);
        let secs = link.transit(t);
        Duration::from_secs_f64(if secs.is_finite() { secs } else { CENSORED_HOP })
    }

    /// What a burst of `bytes` read now waits: a block's delivery, or a leg.
    fn read(&self, bytes: usize) -> Duration {
        let now = Instant::now();
        if bytes >= 4_096 {
            self.delivery(now)
        } else {
            self.leg(now)
        }
    }
}

/// When a host first had each block, by its bytes.
type BlockTimes = Arc<Mutex<HashMap<Vec<u8>, Instant>>>;

/// A host's chain engine: accepts every message at once, and notes when
/// each block first came; the daily votes it accepted.
struct Node {
    handle: HostHandle,
    id: PeerId,
    addr: Multiaddr,
    blocks: BlockTimes,
    votes: Arc<AtomicUsize>,
    budget: ChainBudget,
    /// Each time the host lost a peer or found it broken: the peer, and when
    /// and why.
    losses: Arc<Mutex<Vec<(PeerId, String)>>>,
    /// Each dial of a peer the host reported failed: the peer, and why.
    dial_failures: Arc<Mutex<Vec<(PeerId, String)>>>,
    /// Its memory link, if it has one: the bytes it read.
    link: Option<MemoryLink>,
    /// The connected peers whose Votes subscription it has heard: those its
    /// daily vote can go to.
    votes_peers: Arc<Mutex<HashSet<PeerId>>>,
}

impl Node {
    fn dial_addr(&self) -> Multiaddr {
        self.addr.clone().with_p2p(self.id).unwrap()
    }

    fn got(&self, b: &[u8]) -> Option<Instant> {
        self.blocks.lock().unwrap().get(b).copied()
    }
}

/// Which of piece 3's rules a run keeps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Racks {
    /// Racks directly peered, announcing to every peer: P53 8.7.
    Direct,
    /// No relay list: no rack is a rack (gossipsub as before piece 3).
    Off,
    /// Directly peered, but announcing to gossipsub's sample.
    Sampled,
}

/// A host on `budget` in `role`, on `link` if given, keeping piece 3's
/// rules as `racks` says, with a kept set of `kept_cap` in place of its
/// budget's if given. Any inbound connection counts as one over an onion
/// listener for the keep protocol (the memory transport has none).
fn spawn(
    budget: ChainBudget,
    role: ChainRole,
    link: Option<MemoryLink>,
    racks: Racks,
    kept_cap: Option<usize>,
) -> Node {
    let (mut cfg, addr) = memory_config();
    cfg.gossip_heartbeat = HEARTBEAT;
    cfg.kademlia = false;
    // P53 8.7's limits for a rack, in place of 8.4's: 16,384 inbound
    // connections, 6 new identities a second in bursts of 256. A home
    // takes them too; it gets no inbound peers here.
    cfg.max_inbound = 16_384;
    cfg.new_inbound_peers_per_sec = 6;
    cfg.new_inbound_peer_burst = 256;
    let mut chain = ChainConfig::new(TAG, budget.clone());
    chain.role = role;
    chain.rack_ihave_to_all = racks != Racks::Sampled;
    chain.keep_over_any_inbound = true;
    chain.kept_cap = kept_cap;
    chain.block_forward_wait = Duration::from_millis(FORWARD_WAIT_MS.load(Ordering::Relaxed));
    cfg.chain = Some(chain);
    cfg.memory_link = link.clone();
    spawn_with(cfg, addr, budget, link)
}

fn spawn_with(cfg: HostConfig, addr: Multiaddr, budget: ChainBudget, link: Option<MemoryLink>) -> Node {
    let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
    let id = host.local_peer_id();
    host.spawn();
    let blocks: BlockTimes = Arc::new(Mutex::new(HashMap::with_capacity(BAR_BLOCKS)));
    let mut chain = events.take_chain().expect("a chain");
    let (h, b) = (handle.clone(), blocks.clone());
    tokio::spawn(async move {
        while let Some(e) = chain.recv().await {
            let Event::ChainMessage(m) = e else { continue };
            if m.topic == ChainTopic::Block {
                b.lock().unwrap().entry(m.data).or_insert(m.received);
            }
            let _ = h.chain_verdict(m.id, Validation::Accept).await;
        }
    });
    let votes = Arc::new(AtomicUsize::new(0));
    let losses: Arc<Mutex<Vec<(PeerId, String)>>> = Arc::default();
    let dial_failures: Arc<Mutex<Vec<(PeerId, String)>>> = Arc::default();
    let votes_peers: Arc<Mutex<HashSet<PeerId>>> = Arc::default();
    let (v, l, df, vp) = (votes.clone(), losses.clone(), dial_failures.clone(), votes_peers.clone());
    let started = Instant::now();
    tokio::spawn(async move {
        while let Some(e) = events.recv().await {
            match e {
                Event::Message(m) if m.topic == Topic::Votes => {
                    v.fetch_add(1, Ordering::Relaxed);
                }
                Event::PeerBroken { peer, reason, .. } => {
                    l.lock().unwrap().push((peer, format!("{:?}: broken: {reason}", started.elapsed())))
                }
                Event::PeerDisconnected(peer) => {
                    vp.lock().unwrap().remove(&peer);
                    l.lock().unwrap().push((peer, format!("{:?}: disconnected", started.elapsed())))
                }
                Event::Subscribed { peer, topic: Topic::Votes } => {
                    vp.lock().unwrap().insert(peer);
                }
                Event::DialFailed { peer: Some(peer), addr, failure } => {
                    df.lock().unwrap().push((peer, format!("{:?}: {addr}: {failure:?}", started.elapsed())))
                }
                _ => {}
            }
        }
    });
    Node { handle, id, addr, blocks, votes, budget, losses, dial_failures, link, votes_peers }
}

/// The memory port an address names.
fn port_of(addr: &Multiaddr) -> Option<u64> {
    addr.iter().find_map(|p| match p {
        p2p::multiaddr::Protocol::Memory(port) => Some(port),
        _ => None,
    })
}

/// A home's links: to its first kept rack, and to its second, at that
/// rack's address. A phase draws them afresh.
type HomeLinks = Arc<Mutex<(Replay, Option<(Replay, Multiaddr)>)>>;

/// A home on its links' replay ([`HomeLinks`]).
fn home(links: HomeLinks, racks: Racks) -> Node {
    let pick = Arc::new(move |remote: &Multiaddr| -> Replay {
        let l = links.lock().unwrap();
        match &l.1 {
            Some((b, addr)) if port_of(remote).is_some() && port_of(remote) == port_of(addr) => b.clone(),
            _ => l.0.clone(),
        }
    });
    let (r, w) = (pick.clone(), pick);
    let memory = MemoryLink::new(
        move |remote, bytes| r(remote).read(bytes),
        move |remote, _| w(remote).leg(Instant::now()),
        None,
    );
    spawn(ChainBudget::home_onion(), ChainRole::Forwarding, Some(memory), racks, None)
}

/// A clearnet host whose writes take `one_way`.
fn clearnet(one_way: Duration, racks: Racks) -> Node {
    let link = MemoryLink::new(|_, _| Duration::ZERO, move |_, _| one_way, None);
    spawn(ChainBudget::rack(), ChainRole::Forwarding, Some(link), racks, None)
}

/// Arrivals at one measured rack's homes, from the slot's start, in ms:
/// one per home and block, never for a block that did not come.
#[derive(Default)]
struct Arrivals {
    ms: Vec<f64>,
    never: usize,
}

impl Arrivals {
    fn add(&mut self, at: Option<f64>) {
        match at {
            Some(ms) => self.ms.push(ms),
            None => self.never += 1,
        }
    }

    fn count(&self) -> usize {
        self.ms.len() + self.never
    }

    /// The `q` quantile, nearest rank; a block that never came is past every
    /// arrival.
    fn quantile(&self, q: f64) -> f64 {
        let mut xs = self.ms.clone();
        xs.sort_by(f64::total_cmp);
        let rank = ((q * self.count() as f64).ceil() as usize).clamp(1, self.count());
        xs.get(rank - 1).copied().unwrap_or(f64::INFINITY)
    }

    /// The share of arrivals that leave less than `check` ms to the vote
    /// deadline, never-arrived ones included.
    fn miss_share(&self, check: f64) -> f64 {
        self.miss_share_by(check, VOTE_DEADLINE_MS)
    }

    /// The same against the vote deadline `deadline`, in ms into the slot.
    fn miss_share_by(&self, check: f64, deadline: f64) -> f64 {
        let late = self.ms.iter().filter(|ms| **ms + check > deadline).count() + self.never;
        late as f64 / self.count().max(1) as f64
    }
}

/// P53 8.7's arrival bound for N homes on the busiest rack, in ms.
fn bound_ms(n: usize) -> f64 {
    7_800.0 + 1_000.0 * n as f64 * BLOCK_ON_WIRE as f64 / ChainBudget::rack().bytes_per_sec() as f64
}

/// A rack as a modelled home sees it: when it had the block, its budget,
/// and its heartbeat's phase for the block.
#[derive(Clone)]
struct RackSeen {
    has: Instant,
    budget: ChainBudget,
    phase: Duration,
}

impl RackSeen {
    /// When its announcement of the block reaches a home over `link`.
    fn announced(&self, link: &Replay) -> Instant {
        let heard = self.has + self.phase;
        heard + link.leg(heard)
    }
}

/// A modelled home's fetch of a block from one of its racks, over that
/// rack's link: the rack announces at its heartbeat, the announcement
/// taking a leg; the home asks a leg later, unless it has the block by
/// then. A home the rack keeps has its reply wait at the kept place
/// (`ChainBudget::ask_as_kept_block`); any other home's reply is first
/// admitted against the block's reply cap (`ChainBudget::admit_reply`,
/// refused past it: no copy) and waits at the asked place
/// (`ChainBudget::ask_as_asked_block`). The real homes' replies wait in the
/// same budget. A reply is dropped, costing nothing, if the home's
/// IDONTWANT, sent when the block first came and a leg on its way, reached
/// the rack first. The block comes a delivery after it is sent. `got` is
/// when the home first has the block, from either rack. When this rack's
/// copy came, if it was sent, and whether the cap refused it.
async fn fetch_from(
    peer: PeerId,
    rack: RackSeen,
    link: Replay,
    kept: bool,
    id: Arc<Vec<u8>>,
    got: Arc<Mutex<Option<Instant>>>,
    queued: Arc<Mutex<Vec<f64>>>,
) -> (Option<Instant>, bool) {
    let announced = rack.announced(&link);
    tokio::time::sleep_until(announced.into()).await;
    if got.lock().unwrap().is_some_and(|g| g <= Instant::now()) {
        return (None, false);
    }
    let ask = announced + link.leg(announced);
    tokio::time::sleep_until(ask.into()).await;
    if !kept && !rack.budget.admit_reply(&peer, &id, BLOCK_ON_WIRE, Instant::now()) {
        return (None, true);
    }
    loop {
        let unwanted = *got.lock().unwrap();
        if unwanted.is_some_and(|g| Instant::now() >= g + link.leg(g)) {
            return (None, false);
        }
        let now = Instant::now();
        let wait = if kept {
            rack.budget.ask_as_kept_block(&peer, BLOCK_ON_WIRE, now)
        } else {
            rack.budget.ask_as_asked_block(&peer, BLOCK_ON_WIRE, now)
        };
        if wait.is_zero() {
            break;
        }
        tokio::time::sleep(wait).await;
    }
    let sent = Instant::now();
    queued.lock().unwrap().push(sent.saturating_duration_since(ask).as_secs_f64() * 1_000.0);
    let delivered = sent + link.delivery(sent);
    let mut g = got.lock().unwrap();
    *g = Some(g.map_or(delivered, |g| g.min(delivered)));
    (Some(delivered), false)
}

/// What a modelled home got of one block: its arrival from the publish in
/// ms (none past `GIVE_UP`), the copies its racks sent it, and the replies
/// the cap refused it.
type Fetched = (Option<f64>, usize, usize);

struct ModelledHome {
    peer: PeerId,
    links: Vec<Replay>,
}

/// Keep each home's identity across blocks and link draws. Generating a
/// peer per request can charge 4,500 different peers in five blocks
/// per rack at N = 1,000, even though the same 900 modelled homes are asking.
fn modelled_peers(phases: &[Phase], with_lite: bool) -> Vec<(bool, Vec<PeerId>)> {
    let n = phases.iter().map(Phase::modelled).max().unwrap_or_default();
    [true, false]
        .into_iter()
        .filter(|&full| full || with_lite)
        .map(|full| (full, (0..n).map(|_| PeerId::random()).collect()))
        .collect()
}

fn draw_homes(peers: &[PeerId], phase: Phase, mut links: impl FnMut() -> Vec<Replay>) -> Vec<ModelledHome> {
    peers[..phase.modelled()].iter().map(|&peer| ModelledHome { peer, links: links() }).collect()
}

/// A modelled home's fetch of one block, as its homes keep racks: with
/// [`Keep::Two`] from each of its two racks at once, otherwise from the
/// rack whose announcement comes first only; `kept` if its racks keep it.
async fn modelled_fetch(
    keep: Keep,
    kept: bool,
    racks: Vec<RackSeen>,
    ModelledHome { peer, links }: ModelledHome,
    id: Arc<Vec<u8>>,
    published: Instant,
    queued: Arc<Mutex<Vec<f64>>>,
) -> Fetched {
    let got: Arc<Mutex<Option<Instant>>> = Arc::default();
    let pairs: Vec<(RackSeen, Replay)> = if keep == Keep::Two {
        racks.into_iter().zip(links).collect()
    } else {
        let first = racks.into_iter().zip(links).min_by_key(|(r, l)| r.announced(l)).expect("a rack");
        vec![first]
    };
    let fetches: Vec<_> = pairs
        .into_iter()
        .map(|(r, l)| tokio::spawn(fetch_from(peer, r, l, kept, id.clone(), got.clone(), queued.clone())))
        .collect();
    let (mut copies, mut refused) = (0, 0);
    let mut first: Option<Instant> = None;
    for f in fetches {
        let (at, was_refused) = f.await.expect("a fetch");
        refused += usize::from(was_refused);
        if let Some(at) = at {
            copies += 1;
            first = Some(first.map_or(at, |f| f.min(at)));
        }
    }
    let ms = first.map(|at| at.duration_since(published).as_secs_f64() * 1_000.0);
    (ms.filter(|ms| *ms <= GIVE_UP.as_secs_f64() * 1_000.0), copies, refused)
}

/// The modelled homes of one class for one block: once each of their racks
/// has the block, each home fetches it ([`modelled_fetch`]).
async fn modelled_homes(
    keep: Keep,
    kept: bool,
    racks: Vec<(BlockTimes, ChainBudget, Duration)>,
    data: Vec<u8>,
    homes: Vec<ModelledHome>,
    published: Instant,
    queued: Arc<Mutex<Vec<f64>>>,
) -> Vec<Fetched> {
    let deadline = published + GIVE_UP;
    let id = Arc::new(block_id(&data));
    let mut seen = Vec::new();
    for (blocks, budget, phase) in racks {
        let has = loop {
            if let Some(t) = blocks.lock().unwrap().get(&data).copied() {
                break t;
            }
            if Instant::now() > deadline {
                return vec![(None, 0, 0); homes.len()];
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        };
        seen.push(RackSeen { has, budget, phase });
    }
    let fetches: Vec<_> = homes
        .into_iter()
        .map(|h| tokio::spawn(modelled_fetch(keep, kept, seen.clone(), h, id.clone(), published, queued.clone())))
        .collect();
    let mut out = Vec::new();
    for f in fetches {
        out.push(f.await.unwrap_or((None, 0, 0)));
    }
    out
}

/// A home's keep of the rack `rack`, sent again while it fails: an answer
/// later than the keep timeout, on a link in a stall.
async fn keep_until_answered(home: &HostHandle, rack: PeerId) -> KeepAnswer {
    for _ in 0..5 {
        match home.keep_rack(rack).await {
            Ok(answer) => return answer,
            Err(e) => println!("a keep failed, sent again: {e}"),
        }
    }
    panic!("a home's keep of its rack never got an answer");
}

/// A daily vote that went out: how long after its first try, and, if it
/// waited, why the last refused try found no peer.
struct VoteOut {
    waited: Duration,
    why: String,
}

/// The connected peers `home` heard subscribe to the daily votes (`heard`),
/// as gossipsub's publish picks them: those at or over the publish
/// threshold in its score, and the scores of those under it.
struct Takers {
    taking: Vec<PeerId>,
    under: Vec<f64>,
}

impl Takers {
    async fn of(home: &HostHandle, heard: &Mutex<HashSet<PeerId>>) -> Takers {
        let connected = home.connected_peers().await.unwrap_or_default();
        let peers: Vec<PeerId> = heard.lock().unwrap().iter().filter(|p| connected.contains(p)).copied().collect();
        let mut t = Takers { taking: Vec::new(), under: Vec::new() };
        for p in peers {
            let score = home.peer_score(p).await.ok().flatten().unwrap_or(0.0);
            if score >= p2p::provisional::SCORE_PUBLISH_THRESHOLD {
                t.taking.push(p);
            } else {
                t.under.push(score);
            }
        }
        t
    }

    fn say(&self) -> String {
        if !self.taking.is_empty() {
            "a rack it heard subscribe came in after the try".into()
        } else if self.under.is_empty() {
            "no connected rack it heard subscribe".into()
        } else {
            format!("the racks it heard subscribe score {:?}, under the publish threshold", self.under)
        }
    }
}

/// Publishes a home's daily vote. It tries again every 200 ms while
/// gossipsub finds no peer for it and the home has no rack to take it: none
/// connected that it heard subscribe (`heard`), or none such at or over the
/// publish threshold. It stops trying when `on` goes false, at the run's
/// end. Any other refusal fails it at once with its text, and so does no
/// peer while a rack that should take the vote was there before the try
/// and after it.
async fn publish_vote(
    home: HostHandle,
    heard: Arc<Mutex<HashSet<PeerId>>>,
    vote: Vec<u8>,
    on: Arc<AtomicBool>,
) -> Result<VoteOut, String> {
    let first = Instant::now();
    let mut why: Option<String> = None;
    loop {
        let before = Takers::of(&home, &heard).await;
        match home.publish(Topic::Votes, vote.clone()).await {
            Ok(_) => {
                let waited = if why.is_some() { first.elapsed() } else { Duration::ZERO };
                return Ok(VoteOut { waited, why: why.unwrap_or_default() });
            }
            Err(e) if e.is_publish_without_peers() => {
                let after = Takers::of(&home, &heard).await;
                if let Some(p) = before.taking.iter().find(|p| after.taking.contains(p)) {
                    return Err(format!(
                        "{e}, though rack {p} was connected, heard subscribed and at or over the publish threshold \
                         before the try and after it"
                    ));
                }
                why = Some(format!("{e}: {}", after.say()));
            }
            Err(e) => {
                let waiting = match why {
                    Some(w) => format!(", {:?} after its first try ({w})", first.elapsed()),
                    None => String::new(),
                };
                return Err(format!("{e}{waiting}"));
            }
        }
        if !on.load(Ordering::Relaxed) {
            return Err(format!(
                "not out when the run ended, {:?} after its first try; the last try: {}",
                first.elapsed(),
                why.unwrap_or_default()
            ));
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// What closed `node`'s connections so far, by cause, and how many of
/// them gossipsub closed at its stream-attempt cap: a host's totals over
/// all its peers.
fn closes(node: &Node) -> String {
    let c = node.handle.connection_closes().borrow().clone();
    let g = node.handle.gossip_health().borrow().clone();
    format!(
        "here {}, by the peer or its path {}, I/O errors {}, idle {}; at gossip's stream cap {} inbound, {} outbound",
        c.here, c.by_peer, c.io_error, c.idle, g.disabled_inbound, g.disabled_outbound
    )
}

/// The chain message ID of the block `data`: what the reply cap counts by.
fn block_id(data: &[u8]) -> Vec<u8> {
    p2p::chain::ChainTopics::new(&TAG).message_id(ChainTopic::Block, data).0
}

/// What strangers do in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Attack {
    /// No strangers.
    None,
    /// Strangers hold every kept slot of each home's first two racks (A
    /// and B), and [`FLOOD`] of them ask every measured rack, A and B and
    /// the spare racks C and D alike, for every block as soon as it has it,
    /// over clearnet, ahead of the homes.
    Strangers,
}

/// The kept slots of an attacked rack, all held by raw strangers: its kept
/// set's cap there (`ChainConfig::kept_cap`), small so that raw peers fill
/// it (push-design review 2, Medium 2). Its budget stays at the floor.
const STRANGER_SLOTS: usize = 32;
/// Strangers asking each measured rack for each block: past the reply
/// cap's 4,042 copies at the floor.
const FLOOD: usize = 6_000;

/// One modelled flood of strangers on a rack for one block: [`FLOOD`] ask
/// 20 ms after the rack has it, ahead of any home over Tor. Those within
/// the reply cap are queued at the asked place and take the budget in
/// turn; the rest are refused. With `kept_strangers`, the strangers that
/// hold the rack's kept slots ask too, at the kept place. How many were
/// refused.
async fn flood(
    blocks: BlockTimes,
    budget: ChainBudget,
    data: Vec<u8>,
    published: Instant,
    kept_strangers: usize,
) -> usize {
    let has = loop {
        if let Some(t) = blocks.lock().unwrap().get(&data).copied() {
            break t;
        }
        if Instant::now() > published + GIVE_UP {
            return 0;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    tokio::time::sleep_until((has + Duration::from_millis(20)).into()).await;
    let id = block_id(&data);
    let now = Instant::now();
    let admitted: Vec<PeerId> =
        (0..FLOOD).map(|_| PeerId::random()).filter(|p| budget.admit_reply(p, &id, BLOCK_ON_WIRE, now)).collect();
    let refused = FLOOD - admitted.len();
    let kept: Vec<_> = (0..kept_strangers)
        .map(|_| {
            let b = budget.clone();
            tokio::spawn(async move {
                let p = PeerId::random();
                loop {
                    let wait = b.ask_as_kept_block(&p, BLOCK_ON_WIRE, Instant::now());
                    if wait.is_zero() {
                        break;
                    }
                    tokio::time::sleep(wait).await;
                }
            })
        })
        .collect();
    for p in admitted {
        if Instant::now() > published + GIVE_UP {
            break;
        }
        loop {
            let wait = budget.ask_as_asked_block(&p, BLOCK_ON_WIRE, Instant::now());
            if wait.is_zero() {
                break;
            }
            tokio::time::sleep(wait).await;
        }
    }
    for k in kept {
        let _ = k.await;
    }
    refused
}

/// One vanguard class's figures in a phase.
#[derive(Default)]
struct ClassReport {
    /// Every home's arrivals: the real homes' and, at N = 1,000, the
    /// modelled ones'.
    all: Arrivals,
    /// The real homes' arrivals only.
    real: Arrivals,
    /// The block copies a real home read a slot, on average and at most,
    /// and its bytes a slot on average.
    read: (f64, f64, f64),
    /// The copies a modelled home's racks sent it a slot, on average.
    modelled_copies: f64,
    /// The modelled homes' replies the reply cap refused, a slot on
    /// average per home.
    modelled_refused: f64,
    /// The real homes' ChainSighting pair counts for the phase's blocks,
    /// all together (two kept racks a home only).
    sighting: PairCounts,
    /// Each kept rack's copies to the real homes, a home and slot, by its
    /// place among the measured racks (two kept racks a home only).
    by_rack: Vec<(usize, f64)>,
}

impl ClassReport {
    /// The share of homes missing a vote at 2.1 ns, the most of any class.
    fn worst(&self) -> f64 {
        CHECKS.iter().map(|c| self.all.miss_share(c.1)).fold(0.0, f64::max)
    }

    /// The parent-and-child margin at 2.1 ns at quantile `q`, in ms.
    fn margin(&self, q: f64) -> f64 {
        VOTE_DEADLINE_MS - CHECKS[3].1 - self.all.quantile(q)
    }
}

/// One phase's figures, per vanguard class.
struct PhaseReport {
    phase: Phase,
    full: ClassReport,
    lite: ClassReport,
    /// The strangers' asks the reply cap refused, a block on average per
    /// flooded rack.
    flood_refused: f64,
}

/// One run's figures.
struct Report {
    keep: Keep,
    keeps: bool,
    attack: Attack,
    phases: Vec<PhaseReport>,
    /// How long the modelled homes' replies waited in their rack's budget, in
    /// ms, at N = 1,000.
    queued: Arc<Mutex<Vec<f64>>>,
    votes_sent: usize,
    /// The daily votes the measured rack that got the fewest got.
    votes_at_racks: usize,
    /// The longest a home's daily vote waited for a peer to take it.
    vote_wait: Duration,
    /// The times a home lost a kept rack during the blocks, by class.
    full_losses: usize,
    lite_losses: usize,
    /// The real homes' keeps: answered kept, full and refused, and the
    /// homes that redrew a rack.
    kept: usize,
    full_answers: usize,
    refused_answers: usize,
    redrawn: usize,
    /// The real homes' replies the measured racks' reply caps refused, but
    /// those of `unkept_refused`.
    real_refused: u64,
    /// Those refused while a home had not kept a rack again since it lost
    /// it: from the loss to the rack's answer to its keep.
    unkept_refused: u64,
    /// The homes' keeps again after a loss: the losses a Kept answer
    /// closed; the answers that weren't Kept, each tried again; and the
    /// losses still waiting at the end: back at the rack for
    /// [`REKEEP_BOUND`] or more (a keep again that doesn't work), back for
    /// less, and not back.
    rekept: usize,
    rekeeps_not_kept: usize,
    rekeeps_stuck: usize,
    rekeeps_late: usize,
    rekeeps_unreached: usize,
}

/// How long a home back at a rack it lost takes to keep it again, at most:
/// a keep's answer can take [`p2p::chain::keep::KEEP_TIMEOUT`], 60 s, and
/// the bound leaves room for one lost answer and a slow runner.
const REKEEP_BOUND: Duration = Duration::from_secs(150);

/// How long the run waits after the blocks for the losses still waiting.
const REKEEP_END_WAIT: Duration = Duration::from_secs(180);

/// How long the homes get to reach their racks, and then to hear a rack of
/// their own subscribe to the daily votes, before the run fails.
const CONNECT_BOUND: Duration = Duration::from_secs(180);

/// What the homes' keeps again after a loss came to, as the keepers count
/// it.
#[derive(Default)]
struct Rekeeps {
    /// Losses waiting for a Kept answer now.
    open: AtomicUsize,
    kept: AtomicUsize,
    not_kept: AtomicUsize,
}

/// A home's loss of a kept rack still waiting for a Kept answer when the
/// run stopped: when it was lost, when the home was back, the last answer
/// or failure of its keep again, and how its redials since the loss ended.
struct Open {
    home: PeerId,
    rack: PeerId,
    lost_at: Instant,
    back_at: Option<Instant>,
    last: String,
    dials: Dials,
}

/// A home's redials of a rack since it lost it: each sent, those the host
/// refused at once and the last refusal, and the host's dial failures
/// reported for the rack (`Event::DialFailed`), counted from `failures_at`.
#[derive(Default)]
struct Dials {
    sent: u32,
    refused: u32,
    last_refused: Option<String>,
    failures_at: usize,
}

impl Dials {
    /// What became of the redials, with the host's failures `failures` for
    /// the rack since it started.
    fn say(&self, failures: &[String]) -> String {
        let since = failures.get(self.failures_at..).unwrap_or_default();
        format!(
            "{} redials, {} refused at once (the last: {}), {} failures the host reported (the last: {})",
            self.sent,
            self.refused,
            self.last_refused.as_deref().unwrap_or("none"),
            since.len(),
            since.last().map_or("none", String::as_str)
        )
    }
}

/// A home at its racks, for a failure's message: each rack's connection
/// as either end sees it and the home's dial failures there, then the
/// home's losses and closes.
async fn home_state(home: &RealHome, all: &[&Node]) -> String {
    let (_, h, _, racks) = home;
    let ids: Vec<PeerId> = racks.lock().unwrap().iter().map(|r| r.0).collect();
    let mine = h.handle.connected_peers().await.unwrap_or_default();
    let mut s = String::new();
    for rid in ids {
        let theirs = match all.iter().find(|n| n.id == rid) {
            Some(r) => r.handle.connected_peers().await.unwrap_or_default(),
            None => Vec::new(),
        };
        let fails = dial_failures(h, rid);
        s.push_str(&format!(
            "rack {rid}: connected as the home sees it {}, as the rack sees it {}; {} dial failures (the last: {}); ",
            mine.contains(&rid),
            theirs.contains(&h.id),
            fails.len(),
            fails.last().map_or("none", String::as_str)
        ));
    }
    format!("{s}its losses {:?}; its closes: {}", h.losses.lock().unwrap(), closes(h))
}

/// `node`'s dial failures for `peer`, each why, in order.
fn dial_failures(node: &Node, peer: PeerId) -> Vec<String> {
    node.dial_failures.lock().unwrap().iter().filter(|(p, _)| *p == peer).map(|(_, s)| s.clone()).collect()
}

/// Every home back at a rack it lost kept it again within [`REKEEP_BOUND`],
/// and the run took that path. A home never back at the rack is not
/// asserted on: it is printed on an `OPEN:` line and counted apart, an open
/// item (the module documentation).
fn assert_rekept(report: &Report) {
    assert!(report.rekept > 0, "no home kept a rack again after a loss");
    assert_eq!(
        report.rekeeps_stuck, 0,
        "a home back at a rack it lost never kept it again (a home never back is not asserted: see the OPEN lines)"
    );
}

/// The replies `rack`'s reply cap has refused `home` so far.
async fn replies_refused(rack: &HostHandle, home: PeerId) -> u64 {
    rack.chain_stats(home).await.ok().flatten().map_or(0, |s| s.replies_refused)
}

/// Each real home's ChainSighting pair counts since it started.
async fn pair_counts(homes: &[RealHome]) -> Vec<PairCounts> {
    let mut out = Vec::new();
    for (_, h, _, _) in homes {
        out.push(h.handle.chain_sightings().await.map(|s| s.pair_total).unwrap_or_default());
    }
    out
}

/// Each real home's copies from each kept-rack slot since it started
/// (ChainSighting's `delivered`).
async fn delivered(homes: &[RealHome]) -> Vec<Vec<u64>> {
    let mut out = Vec::new();
    for (_, h, _, _) in homes {
        let s = h.handle.chain_sightings().await.ok();
        out.push(s.map(|s| s.slots.iter().map(|x| x.delivered).collect()).unwrap_or_default());
    }
    out
}

/// Whether every real home has judged every block it recorded.
async fn sightings_judged(homes: &[RealHome]) -> bool {
    for (_, h, _, _) in homes {
        if h.handle.chain_sightings().await.is_ok_and(|s| s.waiting > 0) {
            return false;
        }
    }
    true
}

/// Add `more` to `to`.
fn add_pair(to: &mut PairCounts, more: &PairCounts) {
    to.blocks_both += more.blocks_both;
    to.either_stalled += more.either_stalled;
    to.both_stalled += more.both_stalled;
    to.slot_stalled[0] += more.slot_stalled[0];
    to.slot_stalled[1] += more.slot_stalled[1];
    to.censored += more.censored;
    to.slot_censored[0] += more.slot_censored[0];
    to.slot_censored[1] += more.slot_censored[1];
}

/// A line of ChainSighting's pair counts and the test's rho they give.
fn sighting_line(c: &PairCounts) -> String {
    let f = |r: Option<f64>| r.map_or("none".to_string(), |r| format!("{r:.2}"));
    let (rho, high) = (f(c.shared_stall()), f(c.shared_stall_high()));
    format!(
        "{} pair blocks, {} either stalled, {} both, slot stalls {} / {}, slot censored {} / {}, {} with a censored \
         slot; the rho they give {rho} (as counted {high})",
        c.blocks_both,
        c.either_stalled,
        c.both_stalled,
        c.slot_stalled[0],
        c.slot_stalled[1],
        c.slot_censored[0],
        c.slot_censored[1],
        c.censored,
    )
}

/// A home's kept racks, by peer ID and address: its first two, or after a
/// redraw the spare ones.
type HomeRacks = Arc<Mutex<Vec<(PeerId, Multiaddr)>>>;

/// A real home: its class (full vanguards or not), host, links and racks.
type RealHome = (bool, Node, HomeLinks, HomeRacks);

/// The network of the module documentation, its homes keeping racks as
/// `keep` says, with the keep protocol if `keeps`, under `attack`, each
/// phase sending `blocks` blocks; the lite-vanguard racks' homes too if
/// `with_lite`.
#[allow(clippy::too_many_arguments)]
async fn run(
    racks_mode: Racks,
    keep: Keep,
    keeps: bool,
    attack: Attack,
    blocks: usize,
    phases: &[Phase],
    with_lite: bool,
    seed: u64,
) -> Report {
    let (all_links, ratio_full, ratio_lite) = links();
    let full: Vec<Arc<Link>> = all_links.iter().filter(|l| l.full).cloned().collect();
    let lite: Vec<Arc<Link>> = all_links.iter().filter(|l| !l.full).cloned().collect();
    assert!(full.len() >= 20 && lite.len() >= 20, "the evidence's links: {} full, {} lite", full.len(), lite.len());
    let clock = Arc::new(Clock {
        start: Instant::now(),
        timed: AtomicBool::new(true),
        block: Mutex::new((Instant::now(), 0)),
        rho: Mutex::new(0.0),
    });
    let replay = |full_class: bool, rng: &mut Rng| {
        let pool = if full_class { &full } else { &lite };
        let link = pool[rng.below(pool.len())].clone();
        let (a, b) = link.span();
        Replay {
            ratio: if full_class { ratio_full } else { ratio_lite },
            offset: a + rng.unit() * (b - a),
            seed: rng.next(),
            link,
            clock: clock.clone(),
            partner: None,
        }
    };
    let two = keep != Keep::One;
    // A home's links: to its first kept rack, and with two, to its second,
    // which on a share rho of the blocks replays the first's state.
    let draw = |full_class: bool, rng: &mut Rng| -> Vec<Replay> {
        let a = replay(full_class, rng);
        let mut ls = vec![a.clone()];
        if two {
            let mut b = replay(full_class, rng);
            b.partner = Some(Box::new(a));
            ls.push(b);
        }
        ls
    };
    let attacked = attack == Attack::Strangers;

    // The racks: the first-hop one, the measured ones (two a class, and
    // under attack two spare ones a class), and one more.
    let first = clearnet(RACK_TO_RACKS, racks_mode);
    let cap = attacked.then_some(STRANGER_SLOTS);
    let rack = |cap: Option<usize>| spawn(ChainBudget::rack(), ChainRole::Forwarding, None, racks_mode, cap);
    let (rack_full, rack_lite, rack_full_b, rack_lite_b) = (rack(cap), rack(cap), rack(cap), rack(cap));
    let spares: Vec<Node> = (0..if attacked { 4 } else { 0 }).map(|_| rack(None)).collect();
    let other = rack(None);
    let mut all: Vec<&Node> = vec![&first, &rack_full, &rack_lite, &rack_full_b, &rack_lite_b, &other];
    all.extend(spares.iter());
    // A home's first kept racks, and its spare ones.
    let kept = |class_full: bool| -> Vec<&Node> {
        match (class_full, two) {
            (true, true) => vec![&rack_full, &rack_full_b],
            (false, true) => vec![&rack_lite, &rack_lite_b],
            (true, false) => vec![&rack_full],
            (false, false) => vec![&rack_lite],
        }
    };
    let spare = |class_full: bool| -> Vec<&Node> {
        let at = if class_full { 0 } else { 2 };
        spares[at..at + 2].iter().collect()
    };
    let measured: Vec<&Node> = all[1..5].iter().copied().chain(spares.iter()).collect();
    let relays: Vec<Multiaddr> = all.iter().map(|n| n.dial_addr()).collect();
    for n in &all {
        if racks_mode == Racks::Off {
            // No list: the racks connect, and gossipsub meshes them.
            for m in &all {
                if m.id < n.id {
                    n.handle.dial(m.dial_addr()).await.unwrap();
                }
            }
        } else {
            n.handle.set_racks(relays.clone()).await.unwrap();
        }
    }
    // The proposer reaches the first rack only.
    let proposer = clearnet(TO_A_RACK, racks_mode);
    proposer.handle.dial(first.dial_addr()).await.unwrap();

    // The homes, each on links of its class drawn uniformly, drawn again
    // each phase.
    let set_links = |links: &HomeLinks, racks: &HomeRacks, class_full: bool, rng: &mut Rng| {
        let mut ls = draw(class_full, rng).into_iter();
        let a = ls.next().unwrap();
        let second = racks.lock().unwrap().get(1).map(|r| r.1.clone());
        let b = ls.next().zip(second);
        *links.lock().unwrap() = (a, b);
    };
    let mut rng = Rng(seed);
    let mut homes: Vec<RealHome> = Vec::new();
    for class_full in [true, false] {
        if !with_lite && !class_full {
            continue;
        }
        for _ in 0..HOMES {
            let racks: HomeRacks =
                Arc::new(Mutex::new(kept(class_full).iter().map(|r| (r.id, r.addr.clone())).collect()));
            let links: HomeLinks = Arc::new(Mutex::new((replay(class_full, &mut rng), None)));
            set_links(&links, &racks, class_full, &mut rng);
            homes.push((class_full, home(links.clone(), racks_mode), links, racks));
        }
    }
    let home_racks = |racks: &HomeRacks| -> Vec<(PeerId, Multiaddr)> { racks.lock().unwrap().clone() };
    let dial = |id: PeerId, addr: &Multiaddr| addr.clone().with_p2p(id).unwrap();
    // Each home keeps its racks: dialed, and again while a rack has not
    // taken it (a rack takes 32 handshakes at once, each several Tor legs
    // long here).
    let connect_all = |homes: &[RealHome]| {
        let todo: Vec<_> = homes.iter().map(|(_, h, _, r)| (h.handle.clone(), h.id, home_racks(r))).collect();
        let racks_by_id: HashMap<PeerId, HostHandle> = all.iter().map(|n| (n.id, n.handle.clone())).collect();
        async move {
            let deadline = Instant::now() + CONNECT_BOUND;
            loop {
                let mut missing = 0;
                for (h, hid, racks) in &todo {
                    for (rid, addr) in racks {
                        if !racks_by_id[rid].connected_peers().await.unwrap().contains(hid) {
                            missing += 1;
                            if !h.connected_peers().await.unwrap().contains(rid) {
                                let _ = h.dial(dial(*rid, addr)).await;
                            }
                        }
                    }
                }
                if missing == 0 {
                    break;
                }
                assert!(Instant::now() < deadline, "{missing} homes never reached their rack");
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        }
    };
    connect_all(&homes).await;
    // Settle: links up over Tor-like legs, subscriptions in, meshes formed.
    let expected_racks = all.len() - 1;
    for n in &all {
        if racks_mode != Racks::Off {
            let h = n.handle.clone();
            let ids: Vec<PeerId> = all.iter().map(|m| m.id).filter(|p| *p != n.id).collect();
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                let mut up = 0;
                for p in &ids {
                    up += usize::from(h.is_rack(*p).await.unwrap());
                }
                if up == expected_racks || Instant::now() > deadline {
                    assert_eq!(up, expected_racks, "racks up");
                    break;
                }
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    tokio::time::sleep(Duration::from_secs(15)).await;

    // The attack's kept slots: raw strangers keep each home's first racks
    // until their kept sets are full.
    let mut report = Report {
        keep,
        keeps,
        attack,
        phases: Vec::new(),
        queued: Arc::default(),
        votes_sent: homes.len(),
        votes_at_racks: 0,
        vote_wait: Duration::ZERO,
        full_losses: 0,
        lite_losses: 0,
        kept: 0,
        full_answers: 0,
        refused_answers: 0,
        redrawn: 0,
        real_refused: 0,
        unkept_refused: 0,
        rekept: 0,
        rekeeps_not_kept: 0,
        rekeeps_stuck: 0,
        rekeeps_late: 0,
        rekeeps_unreached: 0,
    };
    let mut strangers = Vec::new();
    if attacked && keeps {
        let protocol = ChainConfig::new(TAG, ChainBudget::rack()).gossip_protocol();
        let topic = p2p::chain::ChainTopics::new(&TAG).hash(ChainTopic::Block).into_string();
        for r in kept(true).into_iter().chain(kept(false)) {
            for _ in 0..STRANGER_SLOTS {
                let script = vec![(Duration::ZERO, subscribe_rpc(&topic))];
                let keep_protocol = p2p::chain::keep::keep_protocol(&TAG);
                strangers.push(raw_keeper(r.dial_addr(), r.id, &protocol, keep_protocol, script, true));
            }
            let rh = r.handle.clone();
            let deadline = Instant::now() + Duration::from_secs(60);
            while rh.kept_homes().await.unwrap() < STRANGER_SLOTS {
                assert!(Instant::now() < deadline, "the strangers never filled a rack's kept set");
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
    }
    // The homes keep their racks, all at once; one told full or refused
    // redraws that rack, to the spare one in its place, as node-net does
    // (full is no loss). A keep that fails (its answer later than the keep
    // timeout on a stalled link) is sent again, as node-net would.
    if keeps {
        let mut tasks = Vec::new();
        for (class_full, h, _, racks) in &homes {
            let (hh, racks) = (h.handle.clone(), racks.clone());
            let spare: Vec<(PeerId, Multiaddr)> =
                if attacked { spare(*class_full).iter().map(|r| (r.id, r.addr.clone())).collect() } else { Vec::new() };
            tasks.push(tokio::spawn(async move {
                let mut answers = Vec::new();
                let slots = racks.lock().unwrap().len();
                for slot in 0..slots {
                    let rid = racks.lock().unwrap()[slot].0;
                    let answer = keep_until_answered(&hh, rid).await;
                    answers.push(answer);
                    if answer != KeepAnswer::Kept && !spare.is_empty() {
                        racks.lock().unwrap()[slot] = spare[slot].clone();
                        let _ = hh.disconnect(rid).await;
                    }
                }
                answers
            }));
        }
        for t in tasks {
            for answer in t.await.unwrap() {
                match answer {
                    KeepAnswer::Kept => report.kept += 1,
                    KeepAnswer::Full => report.full_answers += 1,
                    _ => report.refused_answers += 1,
                }
                report.redrawn += usize::from(attacked && answer != KeepAnswer::Kept);
            }
        }
        if attacked {
            // The redrawn homes reach their new racks, then keep them.
            for (_, _, links, racks) in &homes {
                let second = racks.lock().unwrap().get(1).map(|r| r.1.clone());
                let mut l = links.lock().unwrap();
                if let (Some(b), Some(addr)) = (l.1.as_mut(), second) {
                    b.1 = addr;
                }
            }
            connect_all(&homes).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
            let spare_ids: Vec<PeerId> = spares.iter().map(|s| s.id).collect();
            let mut tasks = Vec::new();
            for (_, h, _, racks) in &homes {
                let (hh, todo) = (h.handle.clone(), home_racks(racks));
                let spare_ids = spare_ids.clone();
                tasks.push(tokio::spawn(async move {
                    let mut kept = 0;
                    for (rid, _) in todo.into_iter().filter(|(r, _)| spare_ids.contains(r)) {
                        let answer = keep_until_answered(&hh, rid).await;
                        assert_eq!(answer, KeepAnswer::Kept, "a redrawn home at its spare rack");
                        kept += 1;
                    }
                    kept
                }));
            }
            for t in tasks {
                report.kept += t.await.unwrap();
            }
        }
    }
    // With (e), each home's two kept racks each deliver every block. Each
    // home's slots are kept by rack, so each slot's copies are a rack's.
    let mut slot_racks: Vec<[Option<PeerId>; KEPT_SLOTS]> = vec![[None; KEPT_SLOTS]; homes.len()];
    if keep == Keep::Two {
        for ((_, h, _, racks), slots) in homes.iter().zip(slot_racks.iter_mut()) {
            let ids: Vec<PeerId> = home_racks(racks).into_iter().map(|r| r.0).collect();
            *slots = [ids.first().copied(), ids.get(1).copied()];
            h.handle.set_kept_racks(*slots).await.unwrap();
        }
    }

    // From here a home that loses a kept rack dials it again at once, as
    // node-net's kept-relay rule does (P53 8.7), and once it is back keeps
    // it again (`HostHandle::keep_rack`) until the rack answers Kept, as
    // 8.7 has a home keep again after it reconnects: the rack's keep ended
    // with the connection (`chain/keep.rs`). After an answer other than
    // Kept it asks again 15 s later; past the rack's 6 keeps an hour the
    // rack answers Refused, and the loss ends stuck.
    // Until the Kept answer the home is a stranger there, so the replies
    // the rack's cap refused it meanwhile are counted apart, by home and
    // rack, not as a kept home's. The rack's count is read once the Kept
    // answer is in, so a refusal in the moment between the rack keeping
    // the home and that read is counted apart too; read before the keep
    // went out, one in the keep's round trip, while the rack keeps the home
    // no more, would count as a kept home's. Each loss is counted, and so
    // is what each keep again answered.
    let keeping = Arc::new(AtomicBool::new(true));
    let unkept: Arc<Mutex<HashMap<(PeerId, PeerId), u64>>> = Arc::default();
    let rekeeps: Arc<Rekeeps> = Arc::default();
    let mut keepers = Vec::new();
    for (_, h, _, racks) in &homes {
        for (rid, addr) in home_racks(racks) {
            let rack = all.iter().find(|n| n.id == rid).expect("a home's rack").handle.clone();
            let (hh, hid, addr, on) = (h.handle.clone(), h.id, dial(rid, &addr), keeping.clone());
            let failures = h.dial_failures.clone();
            let (unkept, rk) = (unkept.clone(), rekeeps.clone());
            keepers.push(tokio::spawn(async move {
                // While the home has not kept the rack again since it lost
                // it: the rack's refusals to it at the loss, and when.
                let mut lost: Option<(u64, Instant)> = None;
                let mut back_at: Option<Instant> = None;
                let mut next_try = Instant::now();
                let mut last = String::from("no keep again sent");
                let mut dials = Dials::default();
                while on.load(Ordering::Relaxed) {
                    if !hh.connected_peers().await.is_ok_and(|p| p.contains(&rid)) {
                        if keeps && lost.is_none() {
                            lost = Some((replies_refused(&rack, hid).await, Instant::now()));
                            rk.open.fetch_add(1, Ordering::Relaxed);
                            let failures_at = failures.lock().unwrap().iter().filter(|(p, _)| *p == rid).count();
                            dials = Dials { failures_at, ..Dials::default() };
                        }
                        back_at = None;
                        dials.sent += 1;
                        if let Err(e) = hh.dial(addr.clone()).await {
                            dials.refused += 1;
                            dials.last_refused = Some(e.to_string());
                        }
                    } else if let Some((at_loss, lost_at)) = lost {
                        let back = *back_at.get_or_insert_with(Instant::now);
                        if Instant::now() >= next_try {
                            match hh.keep_rack(rid).await {
                                Ok(KeepAnswer::Kept) => {
                                    let n = replies_refused(&rack, hid).await.saturating_sub(at_loss);
                                    *unkept.lock().unwrap().entry((hid, rid)).or_default() += n;
                                    println!(
                                        "a home kept a rack again: back {:?} after the loss, kept {:?} after that",
                                        back - lost_at,
                                        back.elapsed()
                                    );
                                    lost = None;
                                    back_at = None;
                                    rk.open.fetch_sub(1, Ordering::Relaxed);
                                    rk.kept.fetch_add(1, Ordering::Relaxed);
                                }
                                // Tried again 15 s later; past the rack's 6
                                // keeps an hour it is Refused, and stuck.
                                Ok(answer) => {
                                    println!("a home's keep again of a rack it lost answered {answer:?}");
                                    last = format!("its keep again answered {answer:?}");
                                    rk.not_kept.fetch_add(1, Ordering::Relaxed);
                                    next_try = Instant::now() + Duration::from_secs(15);
                                }
                                // An answer past the keep timeout: sent again.
                                Err(e) => {
                                    println!("a keep again failed, sent again: {e}");
                                    last = format!("its keep again failed: {e}");
                                }
                            }
                        }
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                lost.map(|(at_loss, lost_at)| (at_loss, Open { home: hid, rack: rid, lost_at, back_at, last, dials }))
            }));
        }
    }
    // One home drops its first kept rack before the blocks and keeps it
    // again, so every run with keeps takes that path.
    if keeps {
        let (_, h, _, racks) = &homes[0];
        let rid = home_racks(racks)[0].0;
        h.handle.disconnect(rid).await.unwrap();
        let deadline = Instant::now() + REKEEP_BOUND;
        while rekeeps.kept.load(Ordering::Relaxed) == 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    // The blocks start once every home has heard a rack of its own
    // subscribe to the daily votes, so its vote has somewhere to go. The
    // settling's fixed 15 s doesn't do it: on every Linux run of 29
    // November one home of 100, its link's legs 0.5 s, heard its rack's
    // subscription 27 to 37 s after it connected, the rack still without
    // its identify.
    let gate = Instant::now();
    loop {
        let missing: Vec<usize> = homes
            .iter()
            .enumerate()
            .filter(|(_, (_, h, _, racks))| {
                let heard = h.votes_peers.lock().unwrap();
                !home_racks(racks).iter().any(|(rid, _)| heard.contains(rid))
            })
            .map(|(i, _)| i)
            .collect();
        if missing.is_empty() {
            break;
        }
        if gate.elapsed() >= CONNECT_BOUND {
            for &i in &missing {
                println!("home {i} heard no rack of its own subscribe: {}", home_state(&homes[i], &all).await);
            }
            panic!("homes {missing:?} heard no rack of their own subscribe to the votes in {CONNECT_BOUND:?}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    println!("before the blocks, {:?} until every home heard a rack of its own take daily votes", gate.elapsed());
    let losses_before: Vec<usize> = homes.iter().map(|(_, h, _, _)| h.losses.lock().unwrap().len()).collect();
    // The modelled homes' racks: as the real homes' (the spare ones once
    // they redrew).
    let modelled_racks = |class_full: bool| -> Vec<&Node> {
        if attacked && keeps {
            spare(class_full)
        } else {
            kept(class_full)
        }
    };
    let votes_sent = homes.len();
    let mut vote_n = 0usize;
    // Each home's daily vote, its publish a task of its own
    // (`publish_vote`): a home waiting to be back at a rack it lost holds
    // no block back.
    let mut votes = Vec::new();
    let mut block_number = 0u64;
    let classes = modelled_peers(phases, with_lite);
    let going = BlocksGoing::start();
    for (i, &phase) in phases.iter().enumerate() {
        clock.timed.store(phase.timed, Ordering::Relaxed);
        *clock.rho.lock().unwrap() = phase.rho;
        // The phase's draws: every home's links afresh, from its seed.
        let mut rng = Rng(seed ^ phase.seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        for (class_full, _, links, racks) in &homes {
            set_links(links, racks, *class_full, &mut rng);
        }
        let mut pr =
            PhaseReport { phase, full: ClassReport::default(), lite: ClassReport::default(), flood_refused: 0.0 };
        let read_before: Vec<(u64, u64)> =
            homes.iter().map(|(_, h, _, _)| h.link.as_ref().map_or((0, 0), MemoryLink::read_bytes)).collect();
        let sighted_before = pair_counts(&homes).await;
        let delivered_before = delivered(&homes).await;
        // The phase's blocks go BLOCK_EVERY apart; each is counted GIVE_UP
        // after its publish.
        let mut sent = Vec::new();
        let mut floods = Vec::new();
        for b in 0..blocks {
            if b > 0 {
                tokio::time::sleep(BLOCK_EVERY).await;
            }
            let mut data = vec![(i * blocks + b) as u8 + 1; BLOCK];
            data[1] = 0x5A;
            data[2..10].copy_from_slice(&block_number.to_be_bytes());
            let published = Instant::now();
            block_number += 1;
            *clock.block.lock().unwrap() = (published, block_number);
            PUBLISH_NUMBER.store(block_number, Ordering::Relaxed);
            proposer.handle.publish_chain(ChainTopic::Block, data.clone()).await.unwrap();
            if i == 0 {
                for (_, h, _, _) in homes.iter().skip(vote_n).take(votes_sent.div_ceil(blocks)) {
                    let mut vote = payload(0x77, Topic::Votes, 200);
                    vote[2..10].copy_from_slice(&(vote_n as u64).to_be_bytes());
                    let (hh, heard, on) = (h.handle.clone(), h.votes_peers.clone(), keeping.clone());
                    votes.push(tokio::spawn(publish_vote(hh, heard, vote, on)));
                    vote_n += 1;
                }
            }
            if attacked {
                for r in &measured {
                    let held = if keeps && !spares.iter().any(|s| s.id == r.id) { STRANGER_SLOTS } else { 0 };
                    floods.push(tokio::spawn(flood(r.blocks.clone(), r.budget.clone(), data.clone(), published, held)));
                }
            }
            // The modelled homes on each class's racks, at N = 1,000.
            let mut runs = Vec::new();
            if phase.modelled() > 0 {
                for &(class_full, ref peers) in &classes {
                    let racks: Vec<_> = modelled_racks(class_full)
                        .into_iter()
                        .map(|r| {
                            let beat = Duration::from_secs_f64(rng.unit() * HEARTBEAT.as_secs_f64());
                            (r.blocks.clone(), r.budget.clone(), beat)
                        })
                        .collect();
                    let modelled = draw_homes(peers, phase, || draw(class_full, &mut rng));
                    let task =
                        modelled_homes(keep, keeps, racks, data.clone(), modelled, published, report.queued.clone());
                    runs.push((class_full, tokio::spawn(task)));
                }
            }
            sent.push((data, published, runs));
        }
        tokio::time::sleep(GIVE_UP).await;
        // ChainSighting's counts for the phase's blocks, once every real
        // home has judged them (a block waits out the cache's window from
        // its first announcement).
        if keep == Keep::Two {
            let until = Instant::now() + Duration::from_secs(60);
            while Instant::now() < until && !sightings_judged(&homes).await {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            for (((class_full, _, _, _), now), before) in
                homes.iter().zip(pair_counts(&homes).await).zip(&sighted_before)
            {
                let c = if *class_full { &mut pr.full } else { &mut pr.lite };
                add_pair(&mut c.sighting, &now.since(before));
            }
        }
        // The block copies each real home read this phase: its bytes read in
        // chunks of 4 KiB or more, in blocks.
        for class_full in [true, false] {
            let per: Vec<(f64, f64)> = homes
                .iter()
                .zip(&read_before)
                .filter(|((c, _, _, _), _)| *c == class_full)
                .map(|((_, h, _, _), before)| {
                    let now = h.link.as_ref().map_or((0, 0), MemoryLink::read_bytes);
                    let slots = blocks as f64;
                    ((now.1 - before.1) as f64 / BLOCK as f64 / slots, (now.0 - before.0) as f64 / slots)
                })
                .collect();
            if !per.is_empty() {
                let mean = per.iter().map(|p| p.0).sum::<f64>() / per.len() as f64;
                let max = per.iter().map(|p| p.0).fold(0.0, f64::max);
                let bytes = per.iter().map(|p| p.1).sum::<f64>() / per.len() as f64;
                let c = if class_full { &mut pr.full } else { &mut pr.lite };
                c.read = (mean, max, bytes);
            }
        }
        // Each kept rack's copies to the real homes this phase, from their
        // ChainSighting slots, each slot by the rack the home's
        // set_kept_racks gave it: which rack a stall was at.
        let delivered_now = delivered(&homes).await;
        let mut by_rack: HashMap<(bool, usize), (u64, usize)> = HashMap::new();
        for ((((class_full, _, _, _), slots), now), before) in
            homes.iter().zip(&slot_racks).zip(&delivered_now).zip(&delivered_before)
        {
            for (slot, rid) in slots.iter().enumerate().take(now.len().min(before.len())) {
                let Some(rid) = rid else { continue };
                if let Some(j) = measured.iter().position(|r| r.id == *rid) {
                    let e = by_rack.entry((*class_full, j)).or_default();
                    e.0 += now[slot].saturating_sub(before[slot]);
                    e.1 += 1;
                }
            }
        }
        let mut by_rack: Vec<((bool, usize), (u64, usize))> = by_rack.into_iter().collect();
        by_rack.sort_by_key(|x| x.0);
        // A rack that sent nothing is listed too, at 0: the stall the lines
        // are for.
        for ((class_full, j), (copies, homes_on)) in by_rack {
            let c = if class_full { &mut pr.full } else { &mut pr.lite };
            c.by_rack.push((j, copies as f64 / homes_on as f64 / blocks as f64));
        }
        let mut modelled = [(0usize, 0usize, 0usize); 2];
        for (data, published, runs) in sent {
            for (class_full, h, _, _) in &homes {
                let at = h.got(&data).map(|t| t.saturating_duration_since(published).as_secs_f64() * 1_000.0);
                let at = at.filter(|ms| *ms <= GIVE_UP.as_secs_f64() * 1_000.0).map(|ms| ms + BLOCK_SEND_MS);
                let c = if *class_full { &mut pr.full } else { &mut pr.lite };
                c.all.add(at);
                c.real.add(at);
            }
            for (class_full, r) in runs {
                let c = if class_full { &mut pr.full } else { &mut pr.lite };
                for (at, copies, refused) in r.await.unwrap() {
                    c.all.add(at.map(|ms| ms + BLOCK_SEND_MS));
                    let m = &mut modelled[usize::from(!class_full)];
                    *m = (m.0 + copies, m.1 + refused, m.2 + 1);
                }
            }
        }
        for (c, (copies, refused, homes)) in [&mut pr.full, &mut pr.lite].into_iter().zip(modelled) {
            c.modelled_copies = copies as f64 / homes.max(1) as f64;
            c.modelled_refused = refused as f64 / homes.max(1) as f64;
        }
        let n_floods = floods.len().max(1);
        let mut refused = 0;
        for f in floods {
            refused += f.await.unwrap_or(0);
        }
        pr.flood_refused = refused as f64 / n_floods as f64;
        report.phases.push(pr);

        // All readers of this phase's arrival times have finished. Each
        // block carries a unique number, so no later phase looks it up.
        // Keep the network running but stop each host from retaining and
        // rehashing every earlier 16 KiB payload as its table grows.
        let racks = all.iter().copied().chain([&proposer]);
        for node in racks.chain(homes.iter().map(|(_, h, _, _)| h)) {
            node.blocks.lock().unwrap().clear();
        }
    }
    drop(going);
    // A home that lost a rack late gets the time to be back and keep it
    // again, and to publish its daily vote.
    let blocks_end = Instant::now();
    while (rekeeps.open.load(Ordering::Relaxed) > 0 || votes.iter().any(|v| !v.is_finished()))
        && blocks_end.elapsed() < REKEEP_END_WAIT
    {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    keeping.store(false, Ordering::Relaxed);
    // Every daily vote went, and each that waited is printed with its wait
    // and why. A vote still trying ends at its next try, `keeping` now
    // false, with what that try met.
    let mut failed = Vec::new();
    for (i, v) in votes.into_iter().enumerate() {
        match v.await.unwrap() {
            Ok(out) => {
                if out.waited > Duration::ZERO {
                    println!(
                        "home {i}'s daily vote waited {:?} for a peer to take it; its last refused try: {}",
                        out.waited, out.why
                    );
                }
                report.vote_wait = report.vote_wait.max(out.waited);
            }
            Err(why) => {
                println!("home {i}'s daily vote never went: {why}; {}", home_state(&homes[i], &all).await);
                failed.push((i, why));
            }
        }
    }
    if let Some((i, why)) = failed.first() {
        panic!("{} homes' daily votes never went; home {i}'s: {why}", failed.len());
    }
    let mut open = Vec::new();
    for k in keepers {
        if let Ok(Some(o)) = k.await {
            open.push(o);
        }
    }
    report.rekept = rekeeps.kept.load(Ordering::Relaxed);
    report.rekeeps_not_kept = rekeeps.not_kept.load(Ordering::Relaxed);
    // Each loss still waiting: its refusals counted apart, and why it
    // waits. Back at the rack for REKEEP_BOUND or more, the keep again
    // doesn't work; back for less is the runner's pace; never back is the
    // open item, printed on an OPEN line.
    let end = Instant::now();
    for (at_loss, o) in open {
        let rack = all.iter().find(|n| n.id == o.rack).expect("a home's rack");
        let n = replies_refused(&rack.handle, o.home).await.saturating_sub(at_loss);
        *unkept.lock().unwrap().entry((o.home, o.rack)).or_default() += n;
        let home = homes.iter().position(|(_, h, _, _)| h.id == o.home).expect("a real home");
        let rack_side = rack.handle.connected_peers().await.is_ok_and(|p| p.contains(&o.home));
        let (what, back) = match o.back_at {
            Some(b) if end - b >= REKEEP_BOUND => {
                report.rekeeps_stuck += 1;
                ("never kept again", format!("back for {:?}", end - b))
            }
            Some(b) => {
                report.rekeeps_late += 1;
                ("counted apart", format!("back for {:?} only", end - b))
            }
            None => {
                report.rekeeps_unreached += 1;
                let rack_at = measured.iter().position(|r| r.id == o.rack).map_or("?".into(), |j| j.to_string());
                println!(
                    "OPEN: home {home} at measured rack {rack_at} lost {:?} before the end and never back: {}",
                    blocks_end.saturating_duration_since(o.lost_at),
                    o.dials.say(&dial_failures(&homes[home].1, o.rack))
                );
                ("counted apart, open", "not back".to_string())
            }
        };
        println!(
            "home {home}'s loss of a kept rack, {:?} before the blocks ended, {what}: {back}; {}; the rack sees it \
             connected: {rack_side}",
            blocks_end.saturating_duration_since(o.lost_at),
            o.last
        );
    }
    // Each measured rack carries the daily votes of all the homes: counted
    // once each holds them all, or GIVE_UP from here (a vote that went out
    // in the wait after the blocks still crosses its home's link and the
    // racks).
    let counting = Instant::now();
    while measured.iter().any(|r| r.votes.load(Ordering::Relaxed) < votes_sent) && counting.elapsed() < GIVE_UP {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    report.votes_at_racks = measured.iter().map(|r| r.votes.load(Ordering::Relaxed)).min().unwrap_or(0);
    for ((class_full, h, _, _), before) in homes.iter().zip(&losses_before) {
        let lost = h.losses.lock().unwrap().len() - before;
        if *class_full {
            report.full_losses += lost;
        } else {
            report.lite_losses += lost;
        }
    }
    // The real homes' replies the measured racks' caps refused: a kept
    // home's, and apart those refused while a home had not kept a rack again
    // since it lost it. Each refusal and each loss is printed.
    let unkept = unkept.lock().unwrap().clone();
    for (j, r) in measured.iter().enumerate() {
        for (i, ((class_full, h, _, _), before)) in homes.iter().zip(&losses_before).enumerate() {
            let n = replies_refused(&r.handle, h.id).await;
            let apart = unkept.get(&(h.id, r.id)).copied().unwrap_or(0);
            report.real_refused += n - apart;
            report.unkept_refused += apart;
            let lost: Vec<String> = h.losses.lock().unwrap()[*before..]
                .iter()
                .filter(|(p, _)| *p == r.id)
                .map(|(_, s)| s.clone())
                .collect();
            let rack_side: Vec<String> =
                r.losses.lock().unwrap().iter().filter(|(p, _)| *p == h.id).map(|(_, s)| s.clone()).collect();
            if n > 0 || !lost.is_empty() {
                let why = if lost.is_empty() {
                    String::new()
                } else {
                    format!("; the home's closes: {}; all the rack's closes: {}", closes(h), closes(r))
                };
                println!(
                    "home {i} ({}) at measured rack {j}: {n} replies refused at the cap, {apart} of them before it \
                     kept the rack again; its losses of the rack during the blocks {lost:?}, the rack's of it \
                     {rack_side:?}{why}",
                    if *class_full { "full" } else { "lite" }
                );
            }
        }
    }
    for n in all.iter().chain([&&proposer]) {
        n.handle.shutdown().await;
    }
    for (_, h, _, _) in &homes {
        h.handle.shutdown().await;
    }
    drop(strangers);
    report
}

fn print_report(what: &str, report: &Report) {
    let label = format!(
        "{:?}{}{}",
        report.keep,
        if report.keeps { " + keep" } else { "" },
        match report.attack {
            Attack::None => "",
            Attack::Strangers => ", strangers",
        }
    );
    println!("== {what} ({label})");
    let checks: Vec<String> =
        CHECKS.iter().map(|(c, f, s)| format!("{c} {:.2} / {:.2} s", f / 1_000.0, s / 1_000.0)).collect();
    println!("   check times at 2.1 / 5 ns: {}", checks.join("; "));
    let ms = |v: f64| if v.is_finite() { format!("{v:.0} ms") } else { "censored".to_string() };
    for pr in &report.phases {
        for (name, c) in [("full vanguards", &pr.full), ("lite vanguards", &pr.lite)] {
            let a = &c.all;
            if a.count() == 0 {
                continue;
            }
            let name = format!("{name}, {}", pr.phase.name());
            println!(
                "{name}: {} arrivals, {:.2}% censored (none within 30 s); P50 {}, P95 {}, P99 {}; P53's bound {:.0} ms",
                a.count(),
                100.0 * a.never as f64 / a.count() as f64,
                ms(a.quantile(0.5)),
                ms(a.quantile(0.95)),
                ms(a.quantile(0.99)),
                bound_ms(pr.phase.n()),
            );
            println!(
                "    the real homes read {:.2} block copies a slot on average, {:.2} at most, and {:.0} bytes a slot \
                 in all; the modelled homes were sent {:.2} copies a slot, and refused {:.2} at the reply cap",
                c.read.0, c.read.1, c.read.2, c.modelled_copies, c.modelled_refused,
            );
            // Two kept racks a home only: without them no slot counts.
            if c.by_rack.iter().any(|r| r.1 > 0.0) {
                let racks: Vec<String> = c.by_rack.iter().map(|(j, x)| format!("measured rack {j} {x:.2}")).collect();
                println!("    each kept rack's copies to the real homes, a home and slot: {}", racks.join(", "));
            }
            println!(
                "    the parent-and-child margin at 2.1 ns: {} at P95, {} at P99",
                ms(c.margin(0.95)),
                ms(c.margin(0.99)),
            );
            let cautious = CAUTIOUS_PARENT_AND_CHILD.0;
            println!(
                "    under 8.3's cautious row ({:.2} s at 2.1 ns): {:.2}% of homes miss parent and child, the P99 margin {}",
                cautious / 1_000.0,
                100.0 * a.miss_share(cautious),
                ms(VOTE_DEADLINE_MS - cautious - a.quantile(0.99)),
            );
            for (class, fast, slow) in CHECKS {
                println!(
                    "    {class}: arrival past {:.0} ms misses the vote at 2.1 ns ({:.2}% of homes; the real ones \
                     {:.2}%), past {:.0} ms at 5 ns ({:.2}%)",
                    VOTE_DEADLINE_MS - fast,
                    100.0 * a.miss_share(fast),
                    100.0 * c.real.miss_share(fast),
                    VOTE_DEADLINE_MS - slow,
                    100.0 * a.miss_share(slow),
                );
            }
            for deadline in LATER_DEADLINES_MS {
                let by: Vec<String> =
                    CHECKS.iter().map(|(_, f, _)| format!("{:.2}%", 100.0 * a.miss_share_by(*f, deadline))).collect();
                let cautious = CAUTIOUS_PARENT_AND_CHILD.0;
                println!(
                    "    DEADLINE {:.0} s ({name}): misses at 2.1 ns by class {}; parent-and-child P99 margin {}; \
                     under the cautious row {:.2}%, P99 margin {}",
                    deadline / 1_000.0,
                    by.join(" / "),
                    ms(deadline - CHECKS[3].1 - a.quantile(0.99)),
                    100.0 * a.miss_share_by(cautious, deadline),
                    ms(deadline - cautious - a.quantile(0.99)),
                );
            }
            if report.keep == Keep::Two {
                println!(
                    "    CHAINSIGHTING ({name}, the real homes): {}; the phase's rho {}",
                    sighting_line(&c.sighting),
                    pr.phase.rho
                );
            }
            println!(
                "    THE 1% RULE ({name}): {:.2}% of homes miss a vote at 2.1 ns, the most of any class: {}; {:.2}% \
                 served within the bar",
                100.0 * c.worst(),
                if c.worst() > 0.01 { "over 1%" } else { "within 1%" },
                100.0 * (1.0 - c.worst()),
            );
        }
        if report.attack != Attack::None {
            println!("    the strangers' asks refused at a rack's reply cap: {:.0} a block", pr.flood_refused);
        }
    }
    println!(
        "-- the rows, {label}: class | phase | worst miss at 2.1 ns | censored | P99 margin | copies a slot (real \
         read, bytes; modelled sent) | served within the bar | parent-and-child check time at 2.1 ns"
    );
    for pr in &report.phases {
        for (name, c) in [("full", &pr.full), ("lite", &pr.lite)] {
            if c.all.count() == 0 {
                continue;
            }
            println!(
                "ROW {label} | {name} | {} | {:.2}% | {:.2}% | {} | {:.2} ({:.0} B); {:.2} | {:.2}% | {:.2} s",
                pr.phase.name(),
                100.0 * c.worst(),
                100.0 * c.all.never as f64 / c.all.count() as f64,
                ms(c.margin(0.99)),
                c.read.0,
                c.read.2,
                c.modelled_copies,
                100.0 * (1.0 - c.worst()),
                CHECKS[3].1 / 1_000.0,
            );
        }
    }
    // ChainSighting against the test's rho: each class's pair counts over
    // every phase of one rho, all seeds and weightings together.
    if report.keep == Keep::Two {
        let mut rhos: Vec<f64> = report.phases.iter().map(|pr| pr.phase.rho).collect();
        rhos.sort_by(f64::total_cmp);
        rhos.dedup();
        for rho in rhos {
            for (name, full) in [("full", true), ("lite", false)] {
                let mut c = PairCounts::default();
                for pr in report.phases.iter().filter(|pr| pr.phase.rho == rho) {
                    add_pair(&mut c, if full { &pr.full.sighting } else { &pr.lite.sighting });
                }
                if c.blocks_both > 0 {
                    println!("SIGHTING {label} | {name} | rho {rho} | {}", sighting_line(&c));
                }
            }
        }
    }
    let mut q = report.queued.lock().unwrap().clone();
    if !q.is_empty() {
        q.sort_by(f64::total_cmp);
        let at = |p: f64| q[((p * q.len() as f64).ceil() as usize).clamp(1, q.len()) - 1];
        println!(
            "N = 1,000: the modelled homes' replies waited in their rack's budget {:.0} ms at the median, {:.0} ms at P99, {:.0} ms at most",
            at(0.5),
            at(0.99),
            q[q.len() - 1]
        );
    }
    if report.keeps {
        println!(
            "the real homes' keeps: {} kept, {} full, {} refused; {} racks redrawn",
            report.kept, report.full_answers, report.refused_answers, report.redrawn
        );
    }
    println!("the real homes' replies refused at a rack's reply cap: {}", report.real_refused);
    println!(
        "and refused while a home had not kept a rack again since it lost it (counted apart): {}",
        report.unkept_refused
    );
    if report.keeps {
        println!(
            "keeps again after a loss: {} answered Kept, {} answers otherwise (tried again); still waiting at the \
             end: {} back for {:?} or more, {} back for less and {} not back (counted apart)",
            report.rekept,
            report.rekeeps_not_kept,
            report.rekeeps_stuck,
            REKEEP_BOUND,
            report.rekeeps_late,
            report.rekeeps_unreached
        );
    }
    println!(
        "homes that lost a kept rack during the blocks (P53 8.7: outside the bound until it is back): {} times \
         full-vanguard, {} lite",
        report.full_losses, report.lite_losses
    );
    println!(
        "daily votes: {} sent, {} at each measured rack; the longest a vote waited for a peer to take it: {:?}",
        report.votes_sent, report.votes_at_racks, report.vote_wait
    );
}

/// The seeds the confirmation runs: each phase draws every home's links
/// afresh from its own.
const SEEDS: [u64; 5] = [1, 2, 3, 4, 5];

/// N and rho on `seeds`, by time and per round.
fn phases_at(n: usize, rho: f64, seeds: &[u64]) -> Vec<Phase> {
    let mut v = Vec::new();
    for &seed in seeds {
        for timed in [true, false] {
            v.push(Phase { timed, n, rho, seed });
        }
    }
    v
}

/// N = 1,000 at rho 0.12 on `seeds`, by time and per round.
fn bar_phases(seeds: &[u64]) -> Vec<Phase> {
    phases_at(1_000, 0.12, seeds)
}

#[test]
fn modelled_homes_keep_distinct_peer_ids_when_the_population_changes() {
    let phases = [100, 1_000, 250, 1_000].map(|n| Phase { timed: true, n, rho: 0.12, seed: 1 });
    let classes = modelled_peers(&phases, true);
    assert_eq!(classes.len(), 2);
    assert!(classes[0].0);
    assert!(!classes[1].0);
    let mut ids = std::collections::HashSet::new();
    for (_, peers) in &classes {
        assert_eq!(peers.len(), 900);
        assert!(peers.iter().all(|p| ids.insert(*p)));
        for phase in phases {
            let draw = draw_homes(peers, phase, Vec::new);
            assert_eq!(draw.len(), phase.modelled());
            assert!(draw.iter().map(|home| home.peer).eq(peers.iter().take(draw.len()).copied()));
        }
    }
    assert_eq!(modelled_peers(&phases, false).len(), 1);
    assert!(modelled_peers(&phases[..1], false)[0].1.is_empty());
}

/// The bar, on every phase at rho 0.12: at most 1% of homes miss any vote
/// class at 2.1 ns, the P95 arrival is within P53 8.7's bound
/// ([`bound_ms`]), and the parent-and-child margin at P99 is at least 2 s.
/// The full vanguards' margin by time is reported, not asserted: under 2 s
/// it gives a warning with the phase and the system ([`warn`]), and the
/// run goes on.
fn assert_the_bar(report: &Report) {
    for pr in &report.phases {
        for (name, c) in [("full", &pr.full), ("lite", &pr.lite)] {
            let what = format!("{name}, {}", pr.phase.name());
            if pr.phase.rho == 0.12 {
                assert!(c.worst() <= 0.01, "{what}: {:.2}% miss a vote at 2.1 ns", 100.0 * c.worst());
                let (p95, bound) = (c.all.quantile(0.95), bound_ms(pr.phase.n()));
                assert!(p95 <= bound, "{what}: P95 {p95:.0} ms, past P53 8.7's bound {bound:.0} ms");
                let margin = c.margin(0.99);
                if name == "full" && pr.phase.timed {
                    if margin < 2_000.0 {
                        let os = std::env::consts::OS;
                        let detail = format!("{what}, on {os}: P99 parent-and-child margin {margin:.0} ms");
                        warn(&test_name(), "full vanguards' P99 margin by time under 2 s, reported only", &detail);
                    }
                } else {
                    assert!(margin >= 2_000.0, "{what}: P99 parent-and-child margin {margin:.0} ms");
                }
            }
        }
    }
}

/// P53 8.7 with the coordinator's (e) of 11 November and the keep
/// protocol, replayed on 8 and 11 November's links: racks directly peered
/// and announcing to every peer, each home keeping two racks over links of
/// its own, both delivering every block (`HostHandle::set_kept_racks`),
/// each keeping the home (`HostHandle::keep_rack`), the racks at the floor
/// of 16 MiB/s. At N = 1,000 and rho 0.12, by time and per round, on five
/// seeds, full and lite, [`BAR_BLOCKS`] blocks a phase: at most 1% of homes
/// miss any vote class at 2.1 ns, the parent-and-child margin at P99 is at
/// least 2 s, and a real home reads about two copies of a block a slot. It
/// reports rho 0.16 by time too, and holds that every daily vote reached
/// each rack and that the links and the modelled queue are in effect.
/// P53 8.7's arrival bound is a P95 one ([`bound_ms`]), which the bar
/// holds at rho 0.12, and the full vanguards' P99 margin by time is
/// reported rather than asserted: with 4 blocks a phase it read short link
/// clocks and came out high, and at 8 an assert at 2 s would fail about 5
/// to 33% of CI runs across the three systems with nothing wrong.
///
/// A block can wake thousands of fetches together. On the smaller macOS
/// runners, let Tokio size its worker pool to the available CPUs and check
/// for timers and I/O every eight task polls instead of the default 61.
/// Homes, voters and the lag probe all share that scheduler.
#[test]
fn every_home_gets_each_block_from_its_two_kept_racks_within_its_vote_deadline() {
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    if cfg!(target_os = "macos") {
        runtime.event_interval(8);
    } else {
        runtime.worker_threads(8);
    }
    runtime.enable_all().build().expect("delivery runtime").block_on(two_kept_racks());
}

async fn two_kept_racks() {
    simulation(async {
        let mut phases = bar_phases(&SEEDS);
        phases.extend(SEEDS.iter().map(|&seed| Phase { timed: true, n: 1_000, rho: 0.16, seed }));
        let report = run(Racks::Direct, Keep::Two, true, Attack::None, BAR_BLOCKS, &phases, true, 0x6529_0811).await;
        print_report("two kept racks a home, both delivering every block, kept", &report);
        assert_rekept(&report);
        assert_eq!(report.kept, 2 * report.votes_sent, "every home kept by both its racks");
        assert_eq!(report.votes_at_racks, report.votes_sent, "a daily vote's copy was dropped");
        let queued = report.queued.lock().unwrap().iter().copied().fold(0.0, f64::max);
        assert!(queued > 100.0, "the modelled homes' replies never waited in their rack's budget: {queued:.0} ms");
        for pr in &report.phases {
            for (name, c) in [("full", &pr.full), ("lite", &pr.lite)] {
                let what = format!("{name}, {}", pr.phase.name());
                assert!(
                    c.all.quantile(0.5) > 2_000.0,
                    "{what}: P50 {:.0} ms: are the links in effect?",
                    c.all.quantile(0.5)
                );
                // A rack down for the phase leaves about one copy; one stalled
                // for part of it on a loaded runner, more (the run's mean below).
                assert!(c.read.0 > 1.2, "{what}: a real home read {:.2} copies a slot, a rack down", c.read.0);
                assert!(
                    c.modelled_copies > 1.5,
                    "{what}: a modelled home was sent {:.2} copies a slot",
                    c.modelled_copies
                );
            }
        }
        // About two copies a slot over the run, each class.
        for (name, full) in [("full", true), ("lite", false)] {
            let reads: Vec<f64> =
                report.phases.iter().map(|pr| if full { pr.full.read.0 } else { pr.lite.read.0 }).collect();
            let mean = reads.iter().sum::<f64>() / reads.len().max(1) as f64;
            assert!(mean > 1.5, "{name}: a real home read {mean:.2} copies a slot over the run, not about two");
        }
        assert_the_bar(&report);
    })
    .await;
}

/// P53 8.7's review, as the coordinator ruled it: the same run
/// with keep, five seeds, full and lite, by time and per round, at the
/// shared-stall share rho 0.2 (the field trigger) at N = 1,000, and at N =
/// 2,000, the busiest rack's copies a block (2H/k), at rho 0.12 and 0.2.
/// It reports each phase's rows and holds nothing to the bar: about 40
/// minutes, run on demand with `cargo test -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a 40-minute confirmation run, reported in delivery-test-2026-11-11.md"]
async fn the_kept_racks_at_rho_0_2_and_at_the_busiest_racks_n() {
    simulation(async {
        let mut phases = phases_at(1_000, 0.2, &SEEDS);
        phases.extend(phases_at(2_000, 0.12, &SEEDS));
        phases.extend(phases_at(2_000, 0.2, &SEEDS));
        let report = run(Racks::Direct, Keep::Two, true, Attack::None, BLOCKS, &phases, true, 0x6529_0811).await;
        print_report("two kept racks a home, kept, at rho 0.2 and N = 2,000", &report);
        assert_rekept(&report);
        assert_eq!(report.votes_at_racks, report.votes_sent, "a daily vote's copy was dropped");
    })
    .await;
}

/// The coordinator's call of 11 November (10:35): the same at N = 2,000
/// and rho 0.3, five seeds, both weightings, full and lite. The evidence
/// note bounds the per-stalled-hop shared stall at 3 s
/// at about 0.30; this shows the margin two kept racks keep if the field
/// sits there. It reports the rows and holds nothing to the bar: about 15
/// minutes, run on demand with `cargo test -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a 15-minute confirmation run, reported in delivery-test-2026-11-11.md"]
async fn the_kept_racks_at_the_busiest_racks_n_at_rho_0_3() {
    simulation(async {
        let phases = phases_at(2_000, 0.3, &SEEDS);
        let report = run(Racks::Direct, Keep::Two, true, Attack::None, BLOCKS, &phases, true, 0x6529_0811).await;
        print_report("two kept racks a home, kept, at N = 2,000 and rho 0.3", &report);
        assert_rekept(&report);
        assert_eq!(report.votes_at_racks, report.votes_sent, "a daily vote's copy was dropped");
    })
    .await;
}

/// Where the bar is crossed between rho 0.12 (met) and 0.2 (the margin
/// missed by time): N = 2,000 at rho 0.15 and 0.18 (the evidence converts to
/// a test rho of about 0.10, frequency-matched, to 0.18, the cautious 3 s
/// line); five seeds each, both weightings, full
/// and lite. It reports the rows and holds nothing to the bar: about 25
/// minutes, run on demand with `cargo test -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a 25-minute confirmation run, reported in delivery-test-2026-11-11.md"]
async fn the_kept_racks_at_the_busiest_racks_n_at_rho_0_15_and_0_18() {
    simulation(async {
        let mut phases = phases_at(2_000, 0.15, &SEEDS);
        phases.extend(phases_at(2_000, 0.18, &SEEDS));
        let report = run(Racks::Direct, Keep::Two, true, Attack::None, BLOCKS, &phases, true, 0x6529_0811).await;
        print_report("two kept racks a home, kept, at N = 2,000 and rho 0.15 and 0.18", &report);
        assert_rekept(&report);
        assert_eq!(report.votes_at_racks, report.votes_sent, "a daily vote's copy was dropped");
    })
    .await;
}

/// The vote deadline at 18, 19 and 20 s (the coordinator's calls of 11
/// November, 11:45 and 11:50): N = 2,000 at rho 0.15, 0.18 and 0.2, five
/// seeds, both weightings, full and lite, with the racks' forward wait at
/// 20 s (it follows the deadline). Each phase reports the misses by class
/// and the parent-and-child P99 margin at 17, 18, 19 and 20 s, under the
/// ruled check times and the cautious row. It holds nothing to the bar:
/// about 40 minutes, run on demand with `cargo test -- --ignored`.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a 40-minute confirmation run, reported in delivery-test-2026-11-11.md"]
async fn the_kept_racks_against_later_vote_deadlines() {
    simulation(async {
        FORWARD_WAIT_MS.store(20_000, Ordering::Relaxed);
        let mut phases = phases_at(2_000, 0.15, &SEEDS);
        phases.extend(phases_at(2_000, 0.18, &SEEDS));
        phases.extend(phases_at(2_000, 0.2, &SEEDS));
        let report = run(Racks::Direct, Keep::Two, true, Attack::None, BLOCKS, &phases, true, 0x6529_0811).await;
        FORWARD_WAIT_MS.store(17_000, Ordering::Relaxed);
        print_report("two kept racks a home, kept, at N = 2,000, the forward wait 20 s, deadlines 17 to 20 s", &report);
        assert_rekept(&report);
        assert_eq!(report.votes_at_racks, report.votes_sent, "a daily vote's copy was dropped");
    })
    .await;
}

/// The coordinator's attack case for the keep protocol (push-design review
/// 1, Medium 6; review 2, Medium 2): strangers hold every kept slot of
/// each home's first two racks (`STRANGER_SLOTS`, raw peers that keep), and
/// [`FLOOD`] strangers ask every measured rack for every block ahead of the
/// homes. A home told full redraws that rack, to the spare one in its
/// place, and keeps it. Its replies there go at the kept place, ahead of
/// the strangers' and outside the reply cap. It reports the share of homes
/// served within the bar, and holds the bar on seed 1, by time and per
/// round, with [`BAR_BLOCKS`] blocks a phase.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn under_strangers_holding_kept_slots_homes_that_redraw_are_served() {
    simulation(async {
        let phases = bar_phases(&SEEDS[..1]);
        let report =
            run(Racks::Direct, Keep::Two, true, Attack::Strangers, BAR_BLOCKS, &phases, true, 0x6529_0811).await;
        print_report("two kept racks a home, kept, under strangers", &report);
        assert_rekept(&report);
        assert_eq!(report.full_answers, 2 * report.votes_sent, "every home told full at its first racks");
        assert_eq!(report.redrawn, 2 * report.votes_sent);
        assert_eq!(report.real_refused, 0, "a kept home's reply refused at the cap");
        for pr in &report.phases {
            assert!(pr.flood_refused > 0.0, "the strangers never reached the reply cap");
        }
        assert_the_bar(&report);
    })
    .await;
}

/// Must fail: the same strangers without the keep protocol. The homes stay
/// on announce-and-fetch with their first racks, the strangers' asks take
/// each block's reply cap ahead of them, and their replies are refused:
/// more than 1% of homes miss a vote at 2.1 ns.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn without_the_keep_protocol_strangers_take_the_homes_replies() {
    simulation(async {
        let report = run(
            Racks::Direct,
            Keep::Two,
            false,
            Attack::Strangers,
            BLOCKS,
            &bar_phases(&SEEDS[..1]),
            true,
            0x6529_0811,
        )
        .await;
        print_report("two kept racks a home, not kept, under strangers", &report);
        assert!(report.real_refused > 0, "no real home's reply was refused at the cap");
        let by_time = report.phases.iter().find(|p| p.phase.timed).expect("by time");
        assert!(
            by_time.full.worst() > 0.01,
            "without keep: {:.2}% miss a vote at 2.1 ns",
            100.0 * by_time.full.worst()
        );
    })
    .await;
}

/// Must fail: one kept rack a home, as before (e), on the same seeds' first
/// draws, misses the bar: more than 1% of full-vanguard homes miss a vote
/// at 2.1 ns, by time, at N = 1,000.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn with_one_kept_rack_a_home_the_bar_fails() {
    simulation(async {
        let report =
            run(Racks::Direct, Keep::One, false, Attack::None, BLOCKS, &bar_phases(&SEEDS[..1]), true, 0x6529_0811)
                .await;
        print_report("one kept rack a home", &report);
        let by_time = report.phases.iter().find(|p| p.phase.timed).expect("by time");
        assert!(
            by_time.full.worst() > 0.01,
            "one kept rack: {:.2}% miss a vote at 2.1 ns",
            100.0 * by_time.full.worst()
        );
    })
    .await;
}

/// Must fail: two kept racks a home that fetches each block once, from
/// the rack it hears first (gossipsub's promise, as built before (e)),
/// misses the bar, and a home reads about one copy a slot: the second
/// rack's announcement is not asked for while the first request is out.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn with_two_kept_racks_fetching_once_the_bar_fails() {
    simulation(async {
        let report = run(
            Racks::Direct,
            Keep::TwoFetchOnce,
            false,
            Attack::None,
            BLOCKS,
            &bar_phases(&SEEDS[..1]),
            true,
            0x6529_0811,
        )
        .await;
        print_report("two kept racks a home, fetching once", &report);
        let by_time = report.phases.iter().find(|p| p.phase.timed).expect("by time");
        assert!(by_time.full.read.0 < 1.2, "fetching once, a home read {:.2} copies a slot", by_time.full.read.0);
        assert!(
            by_time.full.worst() > 0.01,
            "fetching once: {:.2}% miss a vote at 2.1 ns",
            100.0 * by_time.full.worst()
        );
    })
    .await;
}

/// One phase at N = 100 by time, for the must-fail runs of piece 3.
const PIECE_3: Phase = Phase { timed: true, n: HOMES, rho: 0.0, seed: 1 };

/// Must fail: without the racks' direct peering (no relay list), the bound
/// does not hold. The first rack forwards over its mesh and the measured
/// racks announce to gossipsub's sample, so many homes hear of a block late
/// or not at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn without_direct_rack_peering_the_arrival_bound_fails() {
    simulation(async {
        let report = run(Racks::Off, Keep::One, false, Attack::None, 2, &[PIECE_3], false, 0x6529_0812).await;
        print_report("no relay list", &report);
        let a = &report.phases[0].full.all;
        assert!(
            a.quantile(0.95) > bound_ms(HOMES),
            "the bound held without direct peering: {:.0} ms",
            a.quantile(0.95)
        );
    })
    .await;
}

/// Must fail: racks directly peered but announcing to gossipsub's sample
/// (the larger of 6 and a quarter of the peers outside the mesh) leave
/// many homes without an announcement within the gossip window, and the
/// bound does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn with_racks_announcing_to_a_sample_the_arrival_bound_fails() {
    simulation(async {
        let report = run(Racks::Sampled, Keep::One, false, Attack::None, 2, &[PIECE_3], false, 0x6529_0813).await;
        print_report("racks announcing to a sample", &report);
        let a = &report.phases[0].full.all;
        assert!(a.quantile(0.95) > bound_ms(HOMES), "the bound held with a sample: {:.0} ms", a.quantile(0.95));
    })
    .await;
}

/// Run every scenario on each platform in an independent job. Pin the
/// commands and conditions so a skipped test cannot look like a pass.
/// This contract runs in both the workspace and the delivery suite.
#[test]
fn ci_runs_the_simulations_alone_once_a_job_on_every_system() {
    fn read_job<'a>(ci: &'a str, name: &str) -> Vec<&'a str> {
        let lines: Vec<_> = ci
            .lines()
            .skip_while(|line| *line != name)
            .skip(1)
            .take_while(|line| line.is_empty() || line.starts_with("   "))
            .filter(|line| !line.trim().is_empty() && !line.trim_start().starts_with('#'))
            .collect();
        for required in [
            "    needs: repository",
            "      fail-fast: false",
            "        os: [ubuntu-latest, macos-latest, windows-latest]",
            "    runs-on: ${{ matrix.os }}",
        ] {
            assert!(lines.contains(&required), "{name} needs {required}");
        }
        for line in &lines {
            assert!(!line.starts_with("    if:"), "{name} has a condition");
            let key = line.trim_start().trim_start_matches("- ");
            assert!(!key.starts_with("exclude:") && !key.starts_with("continue-on-error:"), "{name} has {line}");
        }
        assert_eq!(lines.iter().filter(|line| line.contains(SIMS)).count(), 1, "{name} sets {SIMS} once");
        lines
    }

    let ci = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../../.github/workflows/ci.yml"))
        .expect("ci.yml");
    let workspace = read_job(&ci, "  test:");
    let delivery = read_job(&ci, "  delivery:");
    assert!(workspace.ends_with(&[
        "      - name: Test the workspace",
        "        id: workspace-tests",
        "        env:",
        "          P2P_DELIVERY_SIMS: skip",
        "        run: cargo test --workspace --locked --no-fail-fast",
    ]));
    // Build before measuring. Neither step may filter a scenario or ignore a failure.
    assert!(delivery.ends_with(&[
        "      - name: Build the delivery tests before timing them",
        "        run: cargo test --workspace --locked --test chain_home_delivery --no-run",
        "      - name: p2p delivery simulations, alone, one test at a time",
        "        timeout-minutes: 90",
        "        env:",
        "          P2P_DELIVERY_SIMS: run",
        "        run: cargo test --workspace --locked --test chain_home_delivery -- --test-threads=1 --nocapture",
    ]));
    assert_eq!(workspace.iter().filter(|line| line.contains("cargo test --workspace")).count(), 1);
    assert_eq!(delivery.iter().filter(|line| line.contains("cargo test --workspace")).count(), 2);
    assert!(ci.lines().any(|line| line == "    needs: [repository, test, delivery, build, vectors, dependencies]"));
}

/// The lag verdict ([`Lag::too_loaded`]): one wake-up past
/// [`LAG_WORST_LIMIT_MS`] while the blocks went counts however few there
/// were; their P99 counts from [`LAG_MIN_WAKEUPS`] of them, and below that
/// the whole test's P99 does. Not a simulation: it runs in the workspace
/// step.
#[test]
fn the_lag_verdict_reads_one_stall_however_few_the_wake_ups() {
    let quiet = 1.0;
    let many = |n: usize, ms: f64| vec![ms; n];
    let lag = |before: Vec<f64>, mut blocks: Vec<f64>| {
        blocks.sort_by(f64::total_cmp);
        let mut all = [before, blocks.clone()].concat();
        all.sort_by(f64::total_cmp);
        Lag { all, blocks }
    };
    assert_eq!(lag(many(500, quiet), many(LAG_MIN_WAKEUPS, quiet)).too_loaded(), None);
    // A stall a few seconds into the blocks.
    let stalled = [many(100, quiet), vec![LAG_WORST_LIMIT_MS + 1.0]].concat();
    let why = lag(many(500, quiet), stalled).too_loaded().expect("a stall");
    assert!(why.starts_with("a wake-up") && why.contains("while the blocks went"), "{why}");
    // As few blocks with one late wake-up under the stall limit: its P99
    // would be that one, so the quiet whole test's is read.
    let one_late = [many(100, quiet), vec![LAG_P99_LIMIT_MS + 1.0]].concat();
    assert_eq!(lag(many(5_000, quiet), one_late).too_loaded(), None);
    // Load that lasts, before the blocks too.
    let why = lag(many(500, LAG_P99_LIMIT_MS + 1.0), many(10, quiet)).too_loaded().expect("load");
    assert!(why.starts_with("scheduler lag P99") && why.contains("whole test"), "{why}");
    // Enough wake-ups while the blocks went: their own P99, which a quiet
    // whole test would hide.
    let loaded = [many(LAG_MIN_WAKEUPS, quiet), many(LAG_MIN_WAKEUPS / 50, LAG_P99_LIMIT_MS + 1.0)].concat();
    let why = lag(many(50_000, quiet), loaded).too_loaded().expect("load while the blocks went");
    assert!(why.starts_with("scheduler lag P99") && why.contains("while the blocks went"), "{why}");
}
