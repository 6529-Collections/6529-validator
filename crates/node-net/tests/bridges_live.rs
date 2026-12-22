//! Live Tor on a network that blocks Tor's link handshake (B119), played by
//! a middlebox on this machine (`tools/devnet/middlebox.py`): a SOCKS5
//! proxy every Tor connection of the home node goes through, which resets
//! a connection whose first bytes are a TLS ClientHello as Tor's clients
//! send it and passes every other connection untouched.
//!
//! For each transport (`BRIDGE_WAYS`, default `relays,obfs4,snowflake`;
//! `relays` is the baseline: Tor directly, no middlebox; `moat`, the Tor
//! Project's bridge service alone):
//! 1. a rack node with an onion service, on Tor directly;
//! 2. a home node whose Tor goes through the middlebox, with the bridge
//!    ladder over the built-in bridges of that transport only;
//! 3. Tor's relays must fail (the status: `BLOCKED`, the relays row failed
//!    with what the validator saw), the middlebox must have reset Tor's
//!    handshake, and a bridge of the transport must reach 100%;
//! 4. the home node joins the rack onion to onion through the bridge;
//! 5. `SAMPLES` small sync requests (default 300, one every half second):
//!    round trips p50, p95, p99 and max, and how many failed mid-use.
//!
//! A line of JSON per transport goes to stdout and, with `BRIDGES_REPORT`,
//! to that file.
//!
//! ```text
//! python3 -I packaging/scripts/transports.py build --out target/release
//! set LYREBIRD=target\release\lyrebird.exe
//! cargo test --release -p node-net --features tor-live-test --test bridges_live -- --nocapture
//! ```
//!
//! Snowflake's WebRTC is UDP and goes around the middlebox, as around any
//! TCP firewall; its broker request (TLS, fronted) goes through it. obfs4
//! goes through it whole.

mod common;

use common::*;
use node_api::config::Mode;
use node_api::ports::Network;
use node_api::sync::{SyncAnswer, SyncRequest};
use node_net::bridges::{self, Plan, Steps, Timers};
use node_net::P2pNetwork;
use p2p::tor::{AttemptState, WaysReport};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const LIVE: Duration = Duration::from_secs(1200);

struct Middlebox {
    child: Child,
    port: u16,
    stats: PathBuf,
}

impl Middlebox {
    fn start(dir: &Path, mode: &str) -> Self {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let stats = dir.join("middlebox.json");
        let python = if cfg!(windows) { "python" } else { "python3" };
        let mut child = Command::new(python)
            .arg("-I")
            .arg(root.join("tools/devnet/middlebox.py"))
            .args(["--listen", "127.0.0.1:0", "--mode", mode, "--stats"])
            .arg(&stats)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("python and tools/devnet/middlebox.py");
        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap()).read_line(&mut line).unwrap();
        let port = line
            .split("127.0.0.1:")
            .nth(1)
            .and_then(|r| r.split_whitespace().next())
            .and_then(|p| p.parse().ok())
            .unwrap_or_else(|| panic!("middlebox: {line}"));
        println!("{}", line.trim());
        Self { child, port, stats }
    }

    fn url(&self) -> String {
        format!("socks5://127.0.0.1:{}", self.port)
    }

    fn stats(&self) -> serde_json::Value {
        std::fs::read(&self.stats).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }
}

impl Drop for Middlebox {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tor(rt: &tokio::runtime::Runtime, dir: &Path, proxy: Option<String>) -> p2p::tor::Tor {
    rt.block_on(async {
        let mut s = p2p::tor::TorSettings::in_dir(dir.join("tor"));
        s.trust_all_file_permissions = true;
        s.outbound_proxy = proxy;
        p2p::tor::Tor::new(&s)
    })
    .expect("tor client")
}

fn until(what: &str, limit: Duration, mut cond: impl FnMut() -> bool) -> Duration {
    until_showing(what, limit, &mut cond, || None)
}

/// [`until`], printing `show` every 30 s while it waits.
fn until_showing(
    what: &str,
    limit: Duration,
    mut cond: impl FnMut() -> bool,
    show: impl Fn() -> Option<String>,
) -> Duration {
    let t0 = Instant::now();
    let mut said = Instant::now();
    while !cond() {
        assert!(t0.elapsed() < limit, "timed out waiting for {what}: {}", show().unwrap_or_default());
        std::thread::sleep(Duration::from_millis(500));
        if said.elapsed() >= Duration::from_secs(30) {
            said = Instant::now();
            if let Some(s) = show() {
                println!("  {:.0} s: {s}", t0.elapsed().as_secs_f64());
            }
        }
    }
    println!("{what}: {:.1} s", t0.elapsed().as_secs_f64());
    t0.elapsed()
}

fn rows(w: &WaysReport) -> String {
    w.attempts
        .iter()
        .map(|a| {
            format!(
                "{} {}{}",
                a.way,
                a.state.as_str(),
                a.detail.as_ref().map(|d| format!(" ({d})")).unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let i = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[i.min(sorted.len() - 1)]
}

#[test]
fn plain_tor_is_blocked_and_each_bridge_gets_the_node_in() {
    let lyrebird = PathBuf::from(std::env::var("LYREBIRD").expect(
        "LYREBIRD: the lyrebird to use (python3 -I packaging/scripts/transports.py build --out target/release)",
    ));
    assert!(lyrebird.is_file(), "LYREBIRD {}: no such file", lyrebird.display());
    let ways: Vec<String> = std::env::var("BRIDGE_WAYS")
        .unwrap_or_else(|_| "relays,obfs4,snowflake".into())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    let samples: usize = std::env::var("SAMPLES").ok().and_then(|s| s.parse().ok()).unwrap_or(300);
    let mode = std::env::var("MIDDLEBOX_MODE").unwrap_or_else(|_| "reset".into());
    // MIDDLEBOX_MODE=off: no middlebox at all, and Always use a bridge, to
    // tell what the middlebox costs from what the bridge does.
    let off = mode == "off";
    let filter = std::env::var("RUST_LOG").unwrap_or_else(|_| "info,arti_client=warn,tor_guardmgr=warn".into());
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
        .with_ansi(false)
        .with_test_writer()
        .try_init();
    let rt = tokio::runtime::Runtime::new().unwrap();

    // The rack: Tor on directly, an onion service.
    let rack_dir = tmp("bridges-rack");
    let mut rc = config(Mode::Rack);
    rc.tor.enabled = Some(true);
    rc.p2p.onion = true;
    let mut rp = params(rc, &rack_dir);
    rp.tor = Some(tor(&rt, &rack_dir, None));
    let rack = P2pNetwork::new(rp).unwrap();
    let rack_fake = Arc::new(FakeNode::default());
    rack.start(rack_fake.clone(), rack_fake).unwrap();
    let rack_id = rack.local_peer().unwrap();
    let mut onion = None;
    until("the rack's onion address", LIVE, || {
        onion = rack.status().announced.into_iter().find(|a| a.contains("/onion3/"));
        onion.is_some()
    });
    let onion = onion.unwrap();

    for way in &ways {
        println!("--- {way}");
        let home_dir = tmp(&format!("bridges-home-{way}"));
        let baseline = way == "relays";
        let mb = Middlebox::start(&home_dir, if off { "reset" } else { &mode });
        let home_tor = tor(&rt, &home_dir, (!baseline && !off).then(|| mb.url()));
        let b = bridges::built_in();
        let plan = Plan {
            lyrebird: Some(lyrebird.clone()),
            pt_state: home_dir.join("tor").join("pt-state"),
            memory: home_dir.join("tor").join("ways.json"),
            // One way at a time; `moat`: none of the built-in lines, the
            // bridge service alone.
            steps: Steps {
                ladder: if way == "moat" || baseline { vec![] } else { vec![vec![way.clone()]] },
                lines: b.bridges.clone(),
                always_bridge: off && !baseline,
                moat: way == "moat",
                stall_secs: b.stall_secs.clone(),
                marks_blocks: false,
            },
            timers: Timers::default(),
            netcheck: Some(p2p::tor::netcheck::system_probe()),
            // Snowflake's WebRTC is UDP, which a SOCKS5 CONNECT proxy does
            // not carry: its lyrebird goes direct.
            proxy: (way != "snowflake" && !off).then(|| mb.url()),
            network: Some(format!("middlebox-{way}")),
            moat: b.moat.clone().filter(|_| way == "moat"),
            country: std::env::var("MOAT_COUNTRY").ok(),
        };
        let started = Instant::now();
        {
            let _g = rt.enter();
            bridges::spawn(home_tor.clone(), plan);
        }
        let (failed, relays) = if baseline || off {
            (Duration::ZERO, p2p::tor::WayAttempt::default())
        } else {
            let failed = until("Tor's relays given up (BLOCKED)", LIVE, || {
                home_tor
                    .ways()
                    .is_some_and(|w| w.blocked && w.attempts.first().is_some_and(|a| a.state == AttemptState::Failed))
            });
            let w = home_tor.ways().unwrap();
            let relays = w.attempts[0].clone();
            assert_eq!(relays.way, "relays");
            println!(
                "relays: {} ({})",
                relays.reason.clone().unwrap_or_default(),
                relays.detail.clone().unwrap_or_default()
            );
            let s = mb.stats();
            assert!(s["tor_blocked"].as_u64().unwrap_or(0) >= 1, "the middlebox stopped Tor's handshake: {s}");
            (failed, relays)
        };
        let by = |w: &WaysReport| {
            if way == "moat" {
                w.via.is_some() && w.attempts.iter().any(|a| a.way == "moat" && a.state == AttemptState::Connected)
            } else {
                w.via.as_deref() == Some(way.as_str())
            }
        };
        let connected = until_showing(
            &format!("connected by {way}"),
            LIVE,
            || home_tor.ways().is_some_and(|w| by(&w)) && home_tor.is_ready(),
            || home_tor.ways().map(|w| format!("{} [{}%] {}", rows(&w), home_tor.percent(), mb.stats())),
        );
        let connected_at = started.elapsed();
        let w = home_tor.ways().unwrap();
        println!("ways: {}", rows(&w));
        let s = mb.stats();
        println!("middlebox: {s}");
        assert!(by(&w), "{}", rows(&w));
        let via = w.via.clone().unwrap_or_default();

        // The home node joins the rack through the bridge.
        let mut hc = config(Mode::Home);
        hc.tor.enabled = Some(true);
        hc.p2p.bootstrap = vec![format!("live-test={onion}/p2p/{}", rack_id.0)];
        let mut hp = params(hc, &home_dir);
        hp.tor = Some(home_tor.clone());
        let home = P2pNetwork::new(hp).unwrap();
        let home_fake = Arc::new(FakeNode::default());
        home.start(home_fake.clone(), home_fake).unwrap();
        let joined = until("the home node reaches the rack's onion through the bridge", LIVE, || {
            home.peers().contains(&rack_id)
        });
        let st = home.status();
        assert_eq!(st.tor_state, "READY");
        assert_eq!(st.tor_via.as_deref(), Some(via.as_str()));
        assert!(baseline || off || st.tor_attempts.iter().any(|a| a.way == "relays" && a.state == "failed"));

        // Small messages, one every half second.
        let mut rtts = Vec::with_capacity(samples);
        let mut failures = 0usize;
        let mut kinds: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        // At most `SAMPLE_SECS` (default 600) of it: a broken circuit makes
        // each request wait its whole timeout.
        let sample_for =
            Duration::from_secs(std::env::var("SAMPLE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(600));
        let sampling = Instant::now();
        for _ in 0..samples {
            if sampling.elapsed() > sample_for {
                break;
            }
            let t0 = Instant::now();
            match home.request(&rack_id, &SyncRequest::Proofs { from: DAY, to: DAY }, Duration::from_secs(30)) {
                Ok(SyncAnswer::Proofs(_)) => rtts.push(t0.elapsed().as_secs_f64() * 1000.0),
                other => {
                    failures += 1;
                    let kind = match other {
                        Ok(a) => format!("answer {a:?}"),
                        Err(e) => {
                            let e = e.to_string();
                            e.split(':').next().unwrap_or(&e).chars().take(60).collect()
                        }
                    };
                    *kinds.entry(kind).or_default() += 1;
                }
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());
        let report = serde_json::json!({
            "way": way,
            "via": via,
            "middlebox": mode,
            "relays_failed_after_s": failed.as_secs(),
            "relays_reason": relays.reason,
            "relays_detail": relays.detail,
            "connected_after_s": connected_at.as_secs(),
            "bridge_took_s": connected.as_secs(),
            "joined_rack_after_s": joined.as_secs(),
            "samples": rtts.len() + failures,
            "sampled_s": sampling.elapsed().as_secs(),
            "ok": rtts.len(),
            "failed_mid_use": failures,
            "failures_by_kind": kinds,
            "rtt_ms": {
                "p50": pct(&rtts, 0.50).round(),
                "p95": pct(&rtts, 0.95).round(),
                "p99": pct(&rtts, 0.99).round(),
                "max": rtts.last().copied().unwrap_or(f64::NAN).round(),
            },
            "middlebox_stats": mb.stats(),
        });
        println!("BRIDGES {report}");
        if let Ok(p) = std::env::var("BRIDGES_REPORT") {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new().create(true).append(true).open(p).unwrap();
            writeln!(f, "{report}").unwrap();
        }
        // The latency is the measurement; whether a bridge carries the
        // node is asserted above. A loaded public bridge loses requests.
        if failures * 2 > samples {
            println!("note: {failures} of {samples} small requests failed over {via}");
        }
        home.shutdown();
    }
    rack.shutdown();
    drop(rt);
}
