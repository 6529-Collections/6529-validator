//! The Tor speed test's full-vanguards half, live, in four arms (rc.15, the
//! 9 November runs: 30 of 64 vanguards halves failed, the direct
//! half never). Is it the test or Arti's full vanguards?
//!
//! - A: rc.13's half: a full-vanguards client beside a lite node's own,
//!   sharing its state folder without the lock (`Tor::sibling(true)`).
//! - B: the same, lite (`Tor::sibling(false)`).
//! - C: a full-vanguards client with a state folder of its own.
//! - D: an rc.15 home: the node's own client on full vanguards (the test's
//!   one half), measured once it has run a while.
//!
//! In A, B and C the node's own lite client first runs the direct half, as
//! the test does, so its circuit timeouts are learned; in D it runs a
//! warm-up half first. Each run starts a node of its own (its own guards,
//! as the many validators of those runs had), and the arms take turns, run
//! by run, so a bad spell on the network falls on all of them alike. A run
//! that can't start says so and the next goes on. One ordinary client at a
//! time beside the node, nothing like a flood. Opt in with `tor-live-test`;
//! the arms and the runs come from `ARMS` (default "ABCD") and `RUNS`
//! (default 3):
//!
//! ```text
//! cargo test --release -p p2p --features tor-live-test --test tor_speed_arms -- --nocapture --test-threads 1
//! ```
//!
//! On one server, 9 and 10 November (rc.14's measurement): A failed 1 of 5,
//! B 1 of 3, C 1 of 3 (in a spell that failed its direct half too), D none
//! of 6, the direct half 2 of 12 (both in such spells). So the test's
//! shared-state client, not full vanguards; rc.15's passes each have a
//! client of their own.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use p2p::tor::speed::{self, Measured, Stopped, SIZES};
use p2p::tor::{Tor, TorSettings};

fn settings(name: &str, full_vanguards: bool) -> (TorSettings, PathBuf) {
    let dir = std::env::temp_dir().join(format!("p2p-tor-arms-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = TorSettings::in_dir(&dir);
    s.trust_all_file_permissions = true;
    s.full_vanguards = full_vanguards;
    (s, dir)
}

/// Arti's logs to stderr when `RUST_LOG` is set.
fn logs() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
}

/// The time of day, UTC, for matching a line with Arti's log.
fn now() -> String {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
    format!("{:02}:{:02}:{:02}", t / 3600 % 24, t / 60 % 60, t % 60)
}

/// A client of `s`, bootstrapped within the test's connect time, or why not.
async fn bootstrapped(s: &TorSettings) -> Result<Tor, String> {
    let tor = Tor::new(s).map_err(|e| format!("no client: {e}"))?;
    match tokio::time::timeout(speed::SIBLING_WITHIN, tor.bootstrap()).await {
        Ok(Ok(())) => Ok(tor),
        Ok(Err(e)) => Err(format!("no bootstrap: {e}")),
        Err(_) => Err(format!("no bootstrap in {} s: {}", speed::SIBLING_WITHIN.as_secs(), tor.progress())),
    }
}

/// One line for a half's outcome.
fn line(arm: &str, run: u32, half: &str, r: &Result<Measured, Stopped>, took: Duration) -> String {
    let secs = took.as_secs();
    match r {
        Ok(m) => {
            let mut v = m.four_hops[0].clone();
            v.sort_unstable();
            let at = |q: f64| v.get(((q * v.len() as f64).ceil() as usize).clamp(1, v.len().max(1)) - 1).copied();
            let lost: u32 = m.lost.iter().sum();
            format!(
                "ARM {arm} run {run} {half} [{}]: OK in {secs} s; reachable {:?} ms; vote 4 hops p50 {:?} p90 {:?} max {:?} ms; lost {lost}",
                now(),
                m.self_test,
                at(0.5),
                at(0.9),
                v.last()
            )
        }
        Err(e) => format!("ARM {arm} run {run} {half} [{}]: FAILED in {secs} s: {e:?}", now()),
    }
}

/// A line for a client that never got going.
fn not_started(arm: &str, run: u32, half: &str, why: &str, took: Duration) -> String {
    format!("ARM {arm} run {run} {half} [{}]: FAILED in {} s: {why}", now(), took.as_secs())
}

/// One run of A, B or C: a node of its own on lite vanguards runs the
/// direct half, then the arm's second client the other.
async fn sibling_run(arm: &str, run: u32) {
    let (s, dir) = settings(&format!("node-{arm}{run}"), false);
    let t0 = Instant::now();
    let tor = match bootstrapped(&s).await {
        Ok(tor) => tor,
        Err(why) => {
            println!("{}", not_started(arm, run, "node", &why, t0.elapsed()));
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
    };
    let progress = speed::Progress::default();
    let t0 = Instant::now();
    let direct = speed::measure_on(
        &tor.client(),
        &tor.isolated().client(),
        &format!("{}{run}d", arm.to_lowercase()),
        &progress,
        &|| None,
    )
    .await;
    println!("{}", line(arm, run, "direct (lite, own client)", &direct, t0.elapsed()));
    let t0 = Instant::now();
    let label = match arm {
        "A" => "full, shared state",
        "B" => "lite, shared state",
        _ => "full, own state",
    };
    let second = match arm {
        "A" | "B" => {
            let sib = tor.sibling(arm == "A").expect("sibling");
            match tokio::time::timeout(speed::SIBLING_WITHIN, sib.client().bootstrap()).await {
                Ok(Ok(())) => Ok(speed::measure_on(
                    sib.client(),
                    sib.client(),
                    &format!("{}{run}s", arm.to_lowercase()),
                    &progress,
                    &|| None,
                )
                .await),
                Ok(Err(e)) => Err(format!("no bootstrap: {e}")),
                Err(_) => Err(format!("no bootstrap in {} s", speed::SIBLING_WITHIN.as_secs())),
            }
        }
        _ => {
            let (own, own_dir) = settings(&format!("own-{arm}{run}"), true);
            let r = match bootstrapped(&own).await {
                Ok(other) => {
                    let r = speed::measure_on(
                        &other.client(),
                        &other.isolated().client(),
                        &format!("{}{run}o", arm.to_lowercase()),
                        &progress,
                        &|| None,
                    )
                    .await;
                    drop(other);
                    Ok(r)
                }
                Err(why) => Err(why),
            };
            let _ = std::fs::remove_dir_all(own_dir);
            r
        }
    };
    match second {
        Ok(r) => println!("{}", line(arm, run, label, &r, t0.elapsed())),
        Err(why) => println!("{}", not_started(arm, run, label, &why, t0.elapsed())),
    }
    speed::remove_test_services(&s.state_dir);
    drop(tor);
    let _ = std::fs::remove_dir_all(dir);
}

/// One run of D: an rc.15 home, a node of its own on full vanguards, warmed
/// by a first half, then the measured half.
async fn home_run(run: u32) {
    let (s, dir) = settings(&format!("node-D{run}"), true);
    let t0 = Instant::now();
    let tor = match bootstrapped(&s).await {
        Ok(tor) => tor,
        Err(why) => {
            println!("{}", not_started("D", run, "node", &why, t0.elapsed()));
            let _ = std::fs::remove_dir_all(dir);
            return;
        }
    };
    let progress = speed::Progress::default();
    let t0 = Instant::now();
    let warm =
        speed::measure_on(&tor.client(), &tor.isolated().client(), &format!("d{run}w"), &progress, &|| None).await;
    println!("{}", line("D", run, "warm-up (full, own client)", &warm, t0.elapsed()));
    let t0 = Instant::now();
    let r = speed::measure_on(&tor.client(), &tor.isolated().client(), &format!("d{run}m"), &progress, &|| None).await;
    println!("{}", line("D", run, "full, own client", &r, t0.elapsed()));
    speed::remove_test_services(&s.state_dir);
    drop(tor);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_vanguards_half_in_four_arms() {
    logs();
    let arms = std::env::var("ARMS").unwrap_or_else(|_| "ABCD".into());
    let runs: u32 = std::env::var("RUNS").ok().and_then(|r| r.parse().ok()).unwrap_or(3);
    println!("sizes {SIZES:?}; arms {arms}; runs {runs}; taking turns run by run");
    for run in 1..=runs {
        for arm in arms.chars() {
            match arm {
                'A' | 'B' | 'C' => sibling_run(&arm.to_string(), run).await,
                'D' => home_run(run).await,
                _ => panic!("arm {arm}"),
            }
        }
    }
}
