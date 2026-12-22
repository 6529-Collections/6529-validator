//! The Tor probe's idle false alarms at its own cadence, live on the Tor
//! network (the Tor ceiling; the coordinator, 11 November). One home host
//! dials 4 peers' onion services, each peer with its own Tor client and
//! service, and its delay probe runs as built (`p2p::probe`, "Over Tor"):
//! 4 vote-mesh connections pinged every 2 s, a connection's delay the least
//! of its last 2 readings, the host's the least over the 4, a standing
//! queue over 400 ms. Nothing is sent but the pings and gossipsub's upkeep.
//! The home tells its host of lower-ranked bytes every 250 ms, with none
//! (`note_lower_ranked(peer, 0)`), so the probe runs and every reading counts,
//! as on a host sending below its votes all along over a link with room:
//! every standing reading is a false alarm, and every spell a false cut.
//!
//! Each mode (`MODES`, default `full,lite`: the Tor clients' vanguards) is
//! one setup and `MINUTES` (default 9) of probing; the whole run stays
//! within 30 minutes, the measuring shortened if the setup was slow. JSON
//! lines go to `OUT` (default `tor-probe-idle.jsonl` in the temporary
//! folder), a summary to stdout.
//!
//! ```text
//! cargo test -p p2p --features tor-live-test --test tor_probe_idle -- --ignored --nocapture
//! ```

use std::io::Write as _;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use p2p::ceiling::{Rates, Share};
use p2p::onion::is_onion;
use p2p::tor::{OnionListen, Tor, TorSettings};
use p2p::{AcceptAll, Event, Host, HostConfig, HostHandle, Topic};

/// The whole run's most.
const RUN_AT_MOST: Duration = Duration::from_secs(29 * 60);
/// Peers the home dials: the probe's 4 connections.
const PEERS: usize = 4;

fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn at(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64()
}

async fn bootstrapped(name: String, full: bool) -> (Tor, PathBuf) {
    let dir = std::env::temp_dir().join(format!("p2p-tor-probe-idle-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = TorSettings::in_dir(&dir);
    s.trust_all_file_permissions = true;
    s.full_vanguards = full;
    let tor = Tor::new(&s).expect("tor client");
    tokio::time::timeout(Duration::from_secs(600), tor.bootstrap())
        .await
        .unwrap_or_else(|_| panic!("[{name}] no bootstrap in 10 minutes: {}", tor.progress()))
        .expect("bootstrap");
    (tor, dir)
}

#[derive(Debug, Default)]
struct Summary {
    minutes: f64,
    readings: u64,
    over: u64,
    spells: u64,
    lowest: Option<f64>,
}

/// One mode: set up, then probe until `until` (at most `minutes` of it).
async fn one_mode(full: bool, minutes: u64, until: Instant, out: &mut std::fs::File, t0: Instant) -> Summary {
    let mode = if full { "full" } else { "lite" };
    let tors = futures::future::join_all((0..=PEERS).map(|i| bootstrapped(format!("{mode}{i}"), full))).await;
    println!("[idle] {:.1} s: {mode}: {} Tor clients bootstrapped", at(t0), tors.len());
    let mut dirs = Vec::new();
    // The peers, each with its own onion service.
    let mut peers: Vec<(PeerId, HostHandle)> = Vec::new();
    let mut services = Vec::new();
    let mut addrs = Vec::new();
    let mut home_tor = None;
    for (i, (tor, dir)) in tors.into_iter().enumerate() {
        dirs.push(dir);
        if i == 0 {
            home_tor = Some(tor);
            continue;
        }
        let cfg = HostConfig::home(tor.clone()).with_onion(tor, OnionListen::open(format!("idle{i}"), 4001));
        let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
        services.push(host.onion_services()[0].clone());
        peers.push((host.local_peer_id(), handle));
        host.spawn();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let mut tx = Some(tx);
            while let Some(ev) = events.recv().await {
                if let Event::ListenAddr(a) = ev {
                    if is_onion(&a) {
                        if let Some(tx) = tx.take() {
                            let _ = tx.send(a);
                        }
                    }
                }
            }
        });
        addrs.push(rx.await.expect("an onion address"));
    }
    // Each service reachable from outside.
    futures::future::join_all(services.iter().enumerate().map(|(i, s)| async move {
        let started = Instant::now();
        while s.probe(Duration::from_secs(120)).await.is_err() {
            assert!(started.elapsed() < Duration::from_secs(600), "peer {i}: not reachable in 10 minutes");
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }))
    .await;
    println!("[idle] {:.1} s: {mode}: every peer's service reachable", at(t0));
    // The home, its probe over Tor as built, its ceiling over an onion
    // host's budgets (the chain's and a home's answers').
    let mut cfg = HostConfig::home(home_tor.expect("the home's Tor"));
    // The probe on any send, as until rc.26: this test tells it of none
    // and measures what it reads idle (a home's rests below its floors'
    // share since rc.27, `TorProbe::busy_for`).
    cfg.probe.tor.busy_for = Duration::ZERO;
    cfg.lower_ranked = Rates {
        answers: Some(Share { configured: 1_600.0, floor: 400.0 }),
        chain: Some(Share { configured: 20_000.0, floor: 2_500.0 }),
        measured_upload: None,
    };
    let (home, hh, mut hevents) = Host::new(cfg, AcceptAll).expect("home");
    home.spawn();
    tokio::spawn(async move { while hevents.recv().await.is_some() {} });
    futures::future::join_all(peers.iter().zip(&addrs).map(|((id, _), addr)| {
        let (hh, target, id) = (hh.clone(), addr.clone().with_p2p(*id).unwrap(), *id);
        async move {
            let started = Instant::now();
            loop {
                assert!(started.elapsed() < Duration::from_secs(600), "no connection in 10 minutes");
                let _ = hh.dial(target.clone()).await;
                let attempt = Instant::now();
                while attempt.elapsed() < Duration::from_secs(30) {
                    if hh.connected_peers().await.unwrap().contains(&id) {
                        return;
                    }
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
            }
        }
    }))
    .await;
    let ids: Vec<PeerId> = peers.iter().map(|(id, _)| *id).collect();
    let mesh_by = Instant::now() + Duration::from_secs(300);
    loop {
        let mesh = hh.mesh_peers(Topic::Votes).await.unwrap_or_default();
        if ids.iter().all(|p| mesh.contains(p)) {
            break;
        }
        assert!(Instant::now() < mesh_by, "the home's votes mesh never held its 4 peers");
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    println!("[idle] {:.1} s: {mode}: connected and meshed; probing", at(t0));
    writeln!(out, "{{\"mode\":\"{mode}\",\"phase\":\"probing\",\"at\":{:.3}}}", at(t0)).unwrap();

    // Probing: the host told of lower-ranked bytes, none, every 250 ms.
    let start = Instant::now();
    let end = (start + Duration::from_secs(60 * minutes)).min(until);
    let mut delays = hh.lower_ranked_delay();
    let mut seen = delays.borrow().seq;
    let mut summary = Summary::default();
    let mut tick = tokio::time::interval(Duration::from_millis(250));
    while Instant::now() < end {
        tokio::select! {
            _ = tick.tick() => {
                for id in &ids {
                    hh.note_lower_ranked(*id, 0);
                }
            }
            changed = delays.changed() => {
                if changed.is_err() {
                    break;
                }
                let v = delays.borrow_and_update().clone();
                if v.seq == seen {
                    continue;
                }
                seen = v.seq;
                let Some(tor) = v.tor else { continue };
                let Some(d) = tor.delay else { continue };
                summary.readings += 1;
                let over = d > p2p::probe::TorProbe::default().target;
                summary.over += u64::from(over);
                writeln!(
                    out,
                    "{{\"mode\":\"{mode}\",\"at\":{:.3},\"delay\":{:.4},\"standing\":{},\"spells\":{},\"ceiling\":{}}}",
                    at(t0),
                    d.as_secs_f64(),
                    tor.ceiling.standing,
                    tor.ceiling.spells,
                    tor.ceiling.ceiling.map_or("null".into(), |c| format!("{c:.0}"))
                )
                .unwrap();
            }
        }
    }
    let v = hh.lower_ranked_delay().borrow().clone();
    let ceiling = v.tor.map(|t| t.ceiling).unwrap_or_default();
    summary.minutes = start.elapsed().as_secs_f64() / 60.0;
    summary.spells = ceiling.spells;
    summary.lowest = ceiling.lowest;
    for (_, h) in &peers {
        h.shutdown().await;
    }
    hh.shutdown().await;
    for dir in dirs {
        let _ = std::fs::remove_dir_all(dir);
    }
    summary
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a live measurement over the Tor network, run by hand"]
async fn the_probe_reads_idle_tor_at_its_own_cadence() {
    let minutes = env_or("MINUTES", 9);
    let modes = std::env::var("MODES").unwrap_or_else(|_| "full,lite".into());
    let out_path =
        std::env::var("OUT").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir().join("tor-probe-idle.jsonl"));
    let mut out = std::fs::File::create(&out_path).expect("output file");
    let t0 = Instant::now();
    let deadline = t0 + RUN_AT_MOST;
    let modes: Vec<&str> = modes.split(',').collect();
    for (k, mode) in modes.iter().enumerate() {
        // Leave the later modes their share of what's left.
        let left = deadline.saturating_duration_since(Instant::now());
        let until = Instant::now() + left / (modes.len() - k) as u32;
        let s = one_mode(*mode == "full", minutes, until, &mut out, t0).await;
        let over = 100.0 * s.over as f64 / s.readings.max(1) as f64;
        println!(
            "[idle] {mode}: {:.1} minutes probing, {} host readings, {} over 400 ms ({over:.2}%), {} spells ({:.1} an \
             hour), lowest ceiling {:?}",
            s.minutes,
            s.readings,
            s.over,
            s.spells,
            s.spells as f64 * 60.0 / s.minutes.max(1e-9),
            s.lowest
        );
        writeln!(
            out,
            "{{\"mode\":\"{mode}\",\"minutes\":{:.2},\"readings\":{},\"over\":{},\"spells\":{}}}",
            s.minutes, s.readings, s.over, s.spells
        )
        .unwrap();
    }
    println!("[idle] {:.1} s: done; data in {}", at(t0), out_path.display());
}
