//! Live Tor tests: they bootstrap Arti against the real Tor network and dial
//! over it. Opt in with the `tor-live-test` feature; they need network access.
//! Optimized, both take about a minute (a cold bootstrap was 6-8 s on
//! 2026-10-15; unoptimized, about 23 s). Set `RUST_LOG` to see Arti's logs.
//!
//! ```text
//! cargo test --release -p p2p --features tor-live-test --test tor_live -- --nocapture --test-threads 1
//! ```
//!
//! Arti's state and cache go to a fresh temporary directory per test, so
//! each run measures a cold bootstrap.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use futures::{AsyncReadExt, AsyncWriteExt};
use libp2p::core::transport::{DialOpts, PortUse};
use libp2p::core::{Endpoint, Transport};
use p2p::onion::is_onion;
use p2p::tor::{DialPolicy, OnionListen, Tor, TorSettings, TorTransport};
use p2p::{AcceptAll, DialFailure, Event, Host, HostConfig, Keypair, SyncProtocol, Topic};
use safelog::DisplayRedacted;

fn settings(name: &str) -> (TorSettings, PathBuf) {
    let dir = std::env::temp_dir().join(format!("p2p-tor-live-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = TorSettings::in_dir(&dir);
    s.trust_all_file_permissions = true;
    (s, dir)
}

/// Logs to stderr when `RUST_LOG` is set, for example `RUST_LOG=tor_dirmgr=debug`.
fn logs() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
}

async fn bootstrapped(name: &str) -> (Tor, PathBuf) {
    logs();
    let (s, dir) = settings(name);
    let tor = Tor::new(&s).expect("tor client");
    let t0 = Instant::now();
    let progress = {
        let (tor, name) = (tor.clone(), name.to_string());
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                println!("[{name}] {:.0} s: {}", t0.elapsed().as_secs_f64(), tor.progress());
            }
        })
    };
    tokio::time::timeout(Duration::from_secs(900), tor.bootstrap())
        .await
        .unwrap_or_else(|_| panic!("[{name}] no bootstrap in 15 minutes: {}", tor.progress()))
        .expect("bootstrap");
    progress.abort();
    println!("[{name}] cold bootstrap: {:.1} s", t0.elapsed().as_secs_f64());
    assert!(tor.is_ready());
    (tor, dir)
}

/// A pass's times, for the log.
fn show(name: &str, m: &p2p::tor::speed::Measured) {
    use p2p::tor::speed::SIZES;
    let pct = |v: &[u32]| {
        if v.is_empty() {
            return "none".to_string();
        }
        let mut v = v.to_vec();
        v.sort_unstable();
        let at = |q: f64| v[((q * v.len() as f64).ceil() as usize).clamp(1, v.len()) - 1];
        format!("p50 {} p95 {} p99 {} ms (n {})", at(0.5), at(0.95), at(0.99), v.len())
    };
    for (i, size) in SIZES.iter().enumerate() {
        println!("[speed] {name} {size} B: one hop {}; four hops {}", pct(&m.one_hop[i]), pct(&m.four_hops[i]));
    }
    println!("[speed] {name}: reachable after {:?} ms; first connection {:?} ms", m.self_test, m.first_connection);
    println!("[speed] {name}: lost {:?}; slow {:?}", m.lost, m.slow);
}

/// The Tor speed test's measurement (rc.13, "Test Tor speed"), live: a pass
/// on the node's own client finishes within the time a test may take, with
/// every size measured; the test services' keys and state are where the
/// sweep looks, and none is left after it. (The bridge passes:
/// [`the_speed_test_measures_three_ways`].)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_speed_test_measures_the_node_s_way_and_leaves_no_keys() {
    use p2p::tor::speed::{self, SAMPLES, SIZES};
    let (tor, dir) = bootstrapped("speed").await;
    let progress = std::sync::Arc::new(speed::Progress::default());
    let go_on: std::sync::Arc<speed::GoOn> = std::sync::Arc::new(|| None);
    let t0 = Instant::now();
    let passes = [speed::Pass::Node];
    let report = tokio::time::timeout(Duration::from_secs(900), speed::run(&tor, &passes, &progress, &go_on))
        .await
        .expect("a pass within 15 minutes");
    println!("[speed] the node's pass in {:.0} s", t0.elapsed().as_secs_f64());
    let plain = report.passes.into_iter().next().expect("a pass").expect("the node's pass");
    show("plain", &plain);
    for m in [&plain] {
        for i in 0..SIZES.len() {
            assert!(m.four_hops[i].len() + 2 >= SAMPLES as usize, "size {i}: {} of {SAMPLES}", m.four_hops[i].len());
        }
        assert_eq!(m.self_test.len(), speed::HOPS);
    }
    // Where the sweep looks is where Arti put them: 4 services a pass.
    let state = tor.settings().state_dir;
    let ours = |p: &std::path::Path| {
        std::fs::read_dir(p)
            .map(|rd| {
                rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with(speed::SERVICE_PREFIX)).count()
            })
            .unwrap_or(0)
    };
    let keys = state.join("keystore").join("hss");
    assert_eq!(ours(&keys), speed::HOPS, "the test services' keys, in {}", keys.display());
    let t1 = Instant::now();
    while speed::test_services_left(&state) {
        assert!(t1.elapsed() < Duration::from_secs(60), "test services left after 60 s");
        speed::remove_test_services(&state);
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    println!("[speed] the test services' keys removed in {:.1} s", t1.elapsed().as_secs_f64());
    drop(tor);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// The speed test's three ways, live, as rc.15 runs them: a home's own
/// client (full vanguards), then Snowflake and an obfs4 bridge, each on a
/// client of its own through a lyrebird the test starts, with the release's
/// built-in lines (`crates/node-net/bridges.json`). Needs `LYREBIRD`, the
/// program's path; without it, it says so and passes. With `PROXY` (a
/// SOCKS5 or HTTP proxy URL), the node and the test's lyrebird go through
/// it and the Snowflake way is not run (`PROXY`), as node-net plans it. All
/// three within the
/// 15 minutes a test may take; each bridge pass ran (measured, or said why)
/// and its client's state went with it; the test's folder can go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_speed_test_measures_three_ways() {
    use p2p::tor::speed::{self, Pass, Progress};
    use std::sync::atomic::Ordering;
    use std::sync::Arc;
    let Some(lyrebird) = std::env::var_os("LYREBIRD").map(PathBuf::from) else {
        println!("[ways] LYREBIRD not set: skipped");
        return;
    };
    logs();
    let json: serde_json::Value =
        serde_json::from_str(include_str!("../../node-net/bridges.json")).expect("bridges.json");
    let lines = |t: &str| -> Vec<String> {
        json["bridges"][t].as_array().expect(t).iter().filter_map(|l| l.as_str().map(str::to_string)).collect()
    };
    let (mut s, dir) = settings("ways");
    s.full_vanguards = true;
    s.outbound_proxy = std::env::var("PROXY").ok();
    println!("[ways] proxy {:?}", s.outbound_proxy);
    let tor = Tor::new(&s).expect("tor client");
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(600), tor.bootstrap())
        .await
        .expect("bootstrap in 10 minutes")
        .expect("bootstrap");
    println!("[ways] bootstrap {:.1} s", t0.elapsed().as_secs_f64());
    let folder = speed::test_folder(&s.state_dir);
    let passes = [
        Pass::Node,
        if s.outbound_proxy.is_some() {
            Pass::Skip("PROXY")
        } else {
            Pass::Bridge {
                transport: "snowflake".into(),
                lines: lines("snowflake"),
                lyrebird: lyrebird.clone(),
                folder: folder.join("snowflake"),
            }
        },
        Pass::Bridge { transport: "obfs4".into(), lines: lines("obfs4"), lyrebird, folder: folder.join("obfs4") },
    ];
    let progress = Arc::new(Progress::default());
    let t0 = Instant::now();
    let watch = {
        let progress = progress.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(30)).await;
                println!(
                    "[ways] {:.0} s: pass {}, {} messages",
                    t0.elapsed().as_secs_f64(),
                    progress.pass.load(Ordering::Relaxed),
                    progress.done.load(Ordering::Relaxed)
                );
            }
        })
    };
    let go_on: Arc<speed::GoOn> = Arc::new(|| None);
    let report = tokio::time::timeout(Duration::from_secs(900), speed::run(&tor, &passes, &progress, &go_on))
        .await
        .expect("three ways within 15 minutes");
    watch.abort();
    println!("[ways] three ways in {:.0} s", t0.elapsed().as_secs_f64());
    for (name, r) in ["node", "snowflake", "obfs4"].iter().zip(&report.passes) {
        match r {
            Ok(m) => show(name, m),
            Err(e) => println!("[ways] {name}: not measured: {e:?}"),
        }
    }
    assert!(report.passes[0].is_ok(), "the node's way: {:?}", report.passes[0]);
    for r in &report.passes[1..] {
        assert!(!matches!(r, Err(speed::Stopped::NotRun | speed::Stopped::Halted(_))), "a bridge pass not run: {r:?}");
    }
    for kind in ["snowflake", "obfs4"] {
        let left: Vec<_> = std::fs::read_dir(folder.join(kind))
            .map(|rd| {
                rd.flatten().map(|e| e.file_name()).filter(|n| n.to_string_lossy().starts_with("client-")).collect()
            })
            .unwrap_or_default();
        assert!(left.is_empty(), "{kind}: its client's state went: {left:?}");
    }
    assert!(s.cache_dir.join("dir.lock").exists(), "the node's directory stays");
    speed::remove_test_services(&s.state_dir);
    assert!(speed::remove_test_folder(&s.state_dir), "the test's folder goes");
    drop(tor);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A dial to an onion address no service ever published says so: Arti's
/// "not found" comes out of the host as [`DialFailure::OnionNotFound`], for
/// a redialer to try again in minutes rather than at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dial_to_an_unpublished_onion_says_not_found() {
    let (tor, dir) = bootstrapped("notfound").await;
    let (home, handle, mut events) = Host::new(HostConfig::home(tor), AcceptAll).expect("home host");
    home.spawn();
    // A fresh key's address: no descriptor for it on any directory.
    let key = Keypair::generate_ed25519();
    let public = key.public().try_into_ed25519().expect("ed25519").to_bytes();
    let host = tor_hscrypto::pk::HsId::from(public).display_unredacted().to_string();
    let target = p2p::onion::onion3_multiaddr(&host, 4001).expect("onion address").with_p2p(key.public().to_peer_id());
    let target = target.expect("peer id");
    let t0 = Instant::now();
    handle.dial(target.clone()).await.expect("dial");
    let (addr, failure) = tokio::time::timeout(Duration::from_secs(300), async {
        loop {
            if let Some(Event::DialFailed { addr, failure, .. }) = events.recv().await {
                return (addr, failure);
            }
        }
    })
    .await
    .expect("no dial failure in 5 minutes");
    println!("[notfound] {} after {:.1} s", failure.as_str(), t0.elapsed().as_secs_f64());
    assert_eq!(failure, DialFailure::OnionNotFound);
    assert!(target.to_string().starts_with(&addr.to_string()), "{addr} is the address dialed");
    handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transport_dials_a_clearnet_host_through_an_exit() {
    let (tor, dir) = bootstrapped("exit").await;
    let mut transport = TorTransport::new(&tor, DialPolicy::AllTcp);
    let opts = DialOpts { role: Endpoint::Dialer, port_use: PortUse::New };
    let t0 = Instant::now();
    // The name is resolved by the exit relay, never locally.
    let mut stream = transport.dial("/dns/example.com/tcp/80".parse().unwrap(), opts).unwrap().await.expect("dial");
    stream.write_all(b"HEAD / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();
    let mut head = [0u8; 12];
    stream.read_exact(&mut head).await.unwrap();
    println!("[exit] stream and first response: {:.1} s", t0.elapsed().as_secs_f64());
    assert!(head.starts_with(b"HTTP/1."), "not an HTTP response");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn home_host_reaches_a_rack_host_onion_to_onion() {
    let ((rack_tor, rack_dir), (home_tor, home_dir)) = tokio::join!(bootstrapped("rack"), bootstrapped("home"));

    // The rack host: no clearnet listener, only an onion address.
    let rack_cfg = HostConfig::rack(Keypair::generate_ed25519(), Vec::new())
        .with_onion(rack_tor, OnionListen::open("p2p-live-test", 4001));
    let (rack, rack_handle, mut rack_events) = Host::new(rack_cfg, AcceptAll).expect("rack host");
    let rack_id = rack.local_peer_id();
    rack.spawn();
    let onion = loop {
        match rack_events.recv().await.expect("rack events") {
            Event::ListenAddr(a) if is_onion(&a) => break a,
            _ => {}
        }
    };
    println!("[onion] rack listens on an onion address");
    let (rack_seen_tx, mut rack_seen) = tokio::sync::mpsc::unbounded_channel();
    let responder = rack_handle.clone();
    tokio::spawn(async move {
        while let Some(ev) = rack_events.recv().await {
            match ev {
                Event::SyncRequest(r) => {
                    let mut answer = b"from the rack: ".to_vec();
                    answer.extend_from_slice(&r.request);
                    responder.respond(r.responder, answer).await.unwrap();
                }
                Event::Subscribed { peer, topic: Topic::Votes } => {
                    let _ = rack_seen_tx.send(Some(peer));
                }
                Event::Message(m) => {
                    let _ = rack_seen_tx.send(None);
                    assert_eq!(m.data, b"vote from home");
                }
                _ => {}
            }
        }
    });

    // The home host: Tor for everything, fresh identity, no listener.
    let (home, home_handle, mut home_events) = Host::new(HostConfig::home(home_tor), AcceptAll).expect("home host");
    assert!(home.warnings().is_empty());
    let home_id = home.local_peer_id();
    home.spawn();

    // The descriptor takes a while to publish: retry the dial.
    let target = onion.with_p2p(rack_id).unwrap();
    let t0 = Instant::now();
    let deadline = t0 + Duration::from_secs(600);
    'connect: loop {
        assert!(Instant::now() < deadline, "no onion connection in 10 minutes");
        home_handle.dial(target.clone()).await.expect("dial");
        let attempt = Instant::now();
        while attempt.elapsed() < Duration::from_secs(30) {
            if home_handle.connected_peers().await.unwrap().contains(&rack_id) {
                break 'connect;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    println!("[onion] connected onion to onion after {:.1} s", t0.elapsed().as_secs_f64());

    // A sync request over Tor.
    let t1 = Instant::now();
    let answer = home_handle.request(rack_id, SyncProtocol::Votes, b"cycle 20737".to_vec()).await.expect("sync");
    assert_eq!(answer, b"from the rack: cycle 20737");
    println!("[onion] sync round trip {:.2} s", t1.elapsed().as_secs_f64());

    // Gossip both ways once the subscriptions crossed.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        let r = tokio::time::timeout(Duration::from_secs(120), rack_seen.recv()).await.expect("subscription");
        if r == Some(Some(home_id)) {
            break;
        }
        assert!(Instant::now() < deadline);
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        match home_handle.publish(Topic::Votes, b"vote from home".to_vec()).await {
            Ok(_) => break,
            Err(e) => {
                assert!(Instant::now() < deadline, "publish: {e}");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    }
    let got = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if rack_seen.recv().await == Some(None) {
                return;
            }
        }
    })
    .await;
    assert!(got.is_ok(), "the rack never received the vote");
    rack_handle.publish(Topic::Votes, b"vote from rack".to_vec()).await.expect("rack publish");
    let got = tokio::time::timeout(Duration::from_secs(120), async {
        loop {
            if let Some(Event::Message(m)) = home_events.recv().await {
                return m.data;
            }
        }
    })
    .await
    .expect("the home host never received the vote");
    assert_eq!(got, b"vote from rack");
    println!("[onion] gossip crossed both ways");

    home_handle.shutdown().await;
    rack_handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(rack_dir);
    let _ = std::fs::remove_dir_all(home_dir);
}

/// A rack's onion service, live: its own probe connects once the descriptor
/// is out; a rebuild in place keeps the address and the probe connects
/// again; so does a Tor client restart with the service rebuilt on it. A
/// peer still reaches the rack over its onion address after both (the rc.1
/// sentry's degraded service, fixed without a process restart).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_onion_service_probes_itself_and_comes_back_after_a_rebuild_and_a_tor_restart() {
    let (tor, dir) = bootstrapped("rebuild").await;
    let cfg = HostConfig::rack(Keypair::generate_ed25519(), Vec::new())
        .with_onion(tor.clone(), OnionListen::open("p2p-live-rebuild", 4001));
    let (rack, handle, mut events) = Host::new(cfg, AcceptAll).expect("rack host");
    let service = rack.onion_services()[0].clone();
    rack.spawn();
    tokio::spawn(async move { while events.recv().await.is_some() {} });
    let addr = service.address().clone();

    async fn probe_until_it_connects(service: &p2p::tor::OnionService, what: &str) {
        let t0 = Instant::now();
        loop {
            match service.probe(Duration::from_secs(120)).await {
                Ok(took) => {
                    println!(
                        "[rebuild] {what}: the probe connected in {:.1} s ({:.0} s after the start), {}",
                        took.as_secs_f64(),
                        t0.elapsed().as_secs_f64(),
                        service.status().state.as_str()
                    );
                    return;
                }
                Err(e) => {
                    assert!(t0.elapsed() < Duration::from_secs(900), "{what}: no probe connected in 15 minutes: {e}");
                    println!("[rebuild] {what}: probe failed ({e}), {}", service.status().state.as_str());
                    tokio::time::sleep(Duration::from_secs(15)).await;
                }
            }
        }
    }

    probe_until_it_connects(&service, "launched").await;
    let t = Instant::now();
    service.rebuild().await.expect("rebuilt");
    println!("[rebuild] rebuilt in {:.1} s", t.elapsed().as_secs_f64());
    assert_eq!(service.address(), &addr);
    probe_until_it_connects(&service, "rebuilt").await;

    // The time a node gives a restart (node-net's TOR_RESTART_BOOTSTRAP).
    let t = Instant::now();
    tor.restart(Duration::from_secs(180)).await.expect("Tor restarted within 180 s");
    println!("[rebuild] the new Tor client connected in {:.1} s", t.elapsed().as_secs_f64());
    assert_eq!(tor.restarts(), 1);
    service.rebuild().await.expect("rebuilt on the new client");
    println!("[rebuild] Tor restarted and the service rebuilt in {:.1} s", t.elapsed().as_secs_f64());
    assert_eq!(service.address(), &addr);
    probe_until_it_connects(&service, "after the Tor restart").await;
    assert_eq!(service.rebuilds(), 2);
    handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(dir);
}

/// A client whose first onion connection attempt stalls (the service drops
/// its rendezvous, as an rc.2 sentry's could not build its rendezvous
/// circuit) reaches the service on a later redial, without a restart: each
/// dial is a fresh attempt. A control on the same client shows why: a
/// second request in the first attempt's isolation group waits on it, while
/// one in a group of its own connects.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redial_reaches_an_onion_service_whose_first_rendezvous_failed() {
    let ((rack_tor, rack_dir), (home_tor, home_dir)) =
        tokio::join!(bootstrapped("rend-rack"), bootstrapped("rend-home"));
    let cfg = HostConfig::rack(Keypair::generate_ed25519(), Vec::new())
        .with_onion(rack_tor, OnionListen::open("p2p-live-rend", 4001));
    let (rack, rack_handle, mut rack_events) = Host::new(cfg, AcceptAll).expect("rack host");
    let rack_id = rack.local_peer_id();
    let service = rack.onion_services()[0].clone();
    rack.spawn();
    tokio::spawn(async move { while rack_events.recv().await.is_some() {} });
    // The descriptor out: the service's own probe connects.
    let t0 = Instant::now();
    while let Err(e) = service.probe(Duration::from_secs(120)).await {
        assert!(t0.elapsed() < Duration::from_secs(900), "the service never answered its probe: {e}");
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    println!("[rend] service reachable after {:.0} s", t0.elapsed().as_secs_f64());

    // The client's first attempt gets no rendezvous; it redials as the node
    // does (sooner than its own dial times out), and connects.
    service.drop_next_rendezvous(1);
    let (home, home_handle, mut home_events) = Host::new(HostConfig::home(home_tor.clone()), AcceptAll).expect("home");
    home.spawn();
    tokio::spawn(async move { while home_events.recv().await.is_some() {} });
    let target = service.address().clone().with_p2p(rack_id).unwrap();
    let t1 = Instant::now();
    let mut dials = 0;
    let mut next_dial = Instant::now();
    loop {
        if home_handle.connected_peers().await.unwrap().contains(&rack_id) {
            break;
        }
        assert!(t1.elapsed() < Duration::from_secs(300), "no connection in 5 minutes after {dials} dials");
        if Instant::now() >= next_dial {
            if home_handle.dial_peer(rack_id, vec![target.clone()]).await.expect("dial") {
                dials += 1;
            }
            next_dial = Instant::now() + Duration::from_secs(10);
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    println!(
        "[rend] connected after {:.1} s and {dials} dials, the first rendezvous dropped",
        t1.elapsed().as_secs_f64()
    );
    assert!(dials >= 2, "the first attempt, whose rendezvous was dropped, cannot have connected");

    // The control, on the client's Arti client: one request in a group, a
    // second in the same group 10 s later, a third in a group of its own.
    service.drop_next_rendezvous(1);
    let client = home_tor.client();
    let host = p2p::onion::onion3_host(&match service.address().iter().next() {
        Some(libp2p::multiaddr::Protocol::Onion3(o)) => o,
        _ => unreachable!("an onion address"),
    });
    let mut shared = arti_client::StreamPrefs::new();
    shared.new_isolation_group();
    let first = {
        let (client, host, prefs) = (client.clone(), host.clone(), shared.clone());
        tokio::spawn(async move { client.connect_with_prefs((host.as_str(), 4001), &prefs).await.map(|_| ()) })
    };
    tokio::time::sleep(Duration::from_secs(10)).await;
    let second = {
        let (client, host, prefs) = (client.clone(), host.clone(), shared.clone());
        tokio::spawn(async move { client.connect_with_prefs((host.as_str(), 4001), &prefs).await.map(|_| ()) })
    };
    let mut own = arti_client::StreamPrefs::new();
    own.new_isolation_group();
    let t2 = Instant::now();
    tokio::time::timeout(Duration::from_secs(180), client.connect_with_prefs((host.as_str(), 4001), &own))
        .await
        .expect("a request in a group of its own connects")
        .expect("connected");
    println!("[rend] own group: connected in {:.1} s", t2.elapsed().as_secs_f64());
    assert!(!second.is_finished(), "the second request in the stalled group waits on the first");
    println!("[rend] same group: still waiting on the stalled attempt when the other connected");
    first.abort();
    second.abort();
    home_handle.shutdown().await;
    rack_handle.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let _ = std::fs::remove_dir_all(rack_dir);
    let _ = std::fs::remove_dir_all(home_dir);
}
