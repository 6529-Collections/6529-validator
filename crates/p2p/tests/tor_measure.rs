//! Gossip over onion-to-onion connections, measured live on the real Tor
//! network: how long one gossip hop takes between home validators that each
//! run their own onion service (the rc.14 design: home validators reach each
//! other through their onion services, 12-second blocks).
//!
//! `NODES` home hosts (default 5), each with its own Arti client, guards and
//! onion service, dial in a chain: node i dials node i+1's onion address.
//! Node 0 publishes `ROUNDS` messages (default 150), one every `GAP_MS`
//! (default 2000), cycling a vote's size (200 B, on the votes topic) and
//! 16 KiB and 60 KiB (the certificates topic, up to 64 KiB). Every host is in
//! this process, so one clock times every arrival; a hop is the time from
//! the relaying peer's own arrival (or node 0's publish) to this node's.
//! After each round a sync request on every link gives its round trip.
//! JSON lines go to `OUT` (default `onion-hops.jsonl` in the temporary
//! folder), a summary to stdout.
//!
//! ```text
//! cargo test --release -p p2p --features tor-live-test --test tor_measure -- --ignored --nocapture
//! ```

use std::collections::HashMap;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use p2p::onion::is_onion;
use p2p::tor::{OnionListen, Tor, TorSettings};
use p2p::{AcceptAll, Event, Host, HostConfig, SyncProtocol, Topic};

fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// Arti's logs to stderr when `RUST_LOG` is set, for example
/// `RUST_LOG=tor_dirmgr=info`.
fn logs() {
    if std::env::var_os("RUST_LOG").is_some() {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .try_init();
    }
}

async fn bootstrapped(name: String) -> (Tor, PathBuf, f64) {
    let dir = std::env::temp_dir().join(format!("p2p-tor-measure-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut s = TorSettings::in_dir(&dir);
    s.trust_all_file_permissions = true;
    s.full_vanguards = env_or("FULL_VANGUARDS", 0) == 1;
    let tor = Tor::new(&s).expect("tor client");
    let t0 = Instant::now();
    tokio::time::timeout(Duration::from_secs(900), tor.bootstrap())
        .await
        .unwrap_or_else(|_| panic!("[{name}] no bootstrap in 15 minutes: {}", tor.progress()))
        .expect("bootstrap");
    (tor, dir, t0.elapsed().as_secs_f64())
}

/// Unix seconds now, to line phases up with an outside sampler.
fn unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Seconds since the start of the run.
fn at(t0: Instant) -> f64 {
    t0.elapsed().as_secs_f64()
}

fn percentiles(mut v: Vec<f64>) -> String {
    if v.is_empty() {
        return "no samples".into();
    }
    v.sort_by(|a, b| a.total_cmp(b));
    let p = |q: f64| v[((v.len() as f64 - 1.0) * q).round() as usize];
    format!(
        "n {} | min {:.2} | p50 {:.2} | p90 {:.2} | p95 {:.2} | p99 {:.2} | max {:.2} s",
        v.len(),
        v[0],
        p(0.5),
        p(0.9),
        p(0.95),
        p(0.99),
        v[v.len() - 1]
    )
}

/// A node, what happened to one of its links, and when.
type LinkChange = (usize, &'static str, f64);

/// One arrival: the node, the round, when, and from which node.
#[derive(Clone, Copy, Debug)]
struct Arrival {
    node: usize,
    round: u64,
    at: f64,
    from: Option<usize>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore = "a live measurement over the Tor network, run by hand"]
async fn measure_onion_gossip_hops() {
    logs();
    let nodes = env_or("NODES", 5).max(2) as usize;
    let rounds = env_or("ROUNDS", 150);
    let gap = Duration::from_millis(env_or("GAP_MS", 2000));
    let out_path =
        std::env::var("OUT").map(PathBuf::from).unwrap_or_else(|_| std::env::temp_dir().join("onion-hops.jsonl"));
    let mut out = std::fs::File::create(&out_path).expect("output file");
    let t0 = Instant::now();
    println!(
        "[measure] pid {} nodes {nodes} rounds {rounds} gap {} ms full vanguards {}",
        std::process::id(),
        gap.as_millis(),
        env_or("FULL_VANGUARDS", 0) == 1
    );

    // Every Tor client, at once.
    let tors = futures::future::join_all((0..nodes).map(|i| bootstrapped(format!("n{i}")))).await;
    for (i, (_, _, secs)) in tors.iter().enumerate() {
        println!("[measure] {:.1} s: node {i} bootstrapped in {secs:.1} s", at(t0));
    }
    writeln!(out, "{{\"phase\":\"bootstrapped\",\"at\":{:.3}}}", at(t0)).unwrap();
    // Tor clients alone, for the memory and CPU an outside sampler reads
    // (the process ID above): `BASELINE_S` seconds before any host or
    // service exists.
    let baseline = env_or("BASELINE_S", 60);
    println!("[measure] {:.1} s: unix {}: Tor clients only, for {baseline} s", at(t0), unix());
    tokio::time::sleep(Duration::from_secs(baseline)).await;
    println!("[measure] {:.1} s: unix {}: launching hosts and services", at(t0), unix());

    // Every host, each with its own onion service.
    let arrivals: Arc<Mutex<Vec<Arrival>>> = Arc::new(Mutex::new(Vec::new()));
    let ids: Arc<Mutex<HashMap<PeerId, usize>>> = Arc::new(Mutex::new(HashMap::new()));
    // Each node's peers connecting and disconnecting, with when.
    let links_log: Arc<Mutex<Vec<LinkChange>>> = Arc::new(Mutex::new(Vec::new()));
    let mut handles = Vec::new();
    let mut services = Vec::new();
    let mut onions = Vec::new();
    let mut subscribed = Vec::new();
    let mut dirs = Vec::new();
    for (i, (tor, dir, _)) in tors.into_iter().enumerate() {
        dirs.push(dir);
        let cfg = HostConfig::home(tor.clone()).with_onion(tor, OnionListen::open(format!("measure{i}"), 4001));
        let (host, handle, mut events) = Host::new(cfg, AcceptAll).expect("host");
        let id = host.local_peer_id();
        ids.lock().unwrap().insert(id, i);
        services.push(host.onion_services()[0].clone());
        host.spawn();
        let (onion_tx, onion_rx) = tokio::sync::oneshot::channel();
        let (sub_tx, sub_rx) = tokio::sync::mpsc::unbounded_channel();
        let (arrivals, ids, responder, links_log) = (arrivals.clone(), ids.clone(), handle.clone(), links_log.clone());
        tokio::spawn(async move {
            let mut onion_tx = Some(onion_tx);
            while let Some(ev) = events.recv().await {
                match ev {
                    Event::ListenAddr(a) if is_onion(&a) => {
                        if let Some(tx) = onion_tx.take() {
                            let _ = tx.send(a);
                        }
                    }
                    Event::Message(m) => {
                        let now = at(t0);
                        let round = u64::from_be_bytes(m.data[..8].try_into().unwrap());
                        let from = ids.lock().unwrap().get(&m.propagation_source).copied();
                        arrivals.lock().unwrap().push(Arrival { node: i, round, at: now, from });
                    }
                    Event::Subscribed { peer, topic: Topic::Certs } => {
                        let _ = sub_tx.send(peer);
                    }
                    Event::SyncRequest(r) => {
                        let _ = responder.respond(r.responder, r.request).await;
                    }
                    Event::PeerConnected(_) => links_log.lock().unwrap().push((i, "connected", at(t0))),
                    Event::PeerDisconnected(_) => links_log.lock().unwrap().push((i, "disconnected", at(t0))),
                    Event::PeerBroken { reason, .. } => {
                        println!("[measure] node {i}: a peer broken: {reason}");
                        links_log.lock().unwrap().push((i, "broken", at(t0)));
                    }
                    _ => {}
                }
            }
        });
        handles.push((id, handle));
        onions.push(onion_rx);
        subscribed.push(sub_rx);
    }
    let mut addrs = Vec::new();
    for rx in onions {
        addrs.push(rx.await.expect("an onion address"));
    }
    println!("[measure] {:.1} s: {nodes} onion services launched", at(t0));
    writeln!(out, "{{\"phase\":\"launched\",\"at\":{:.3}}}", at(t0)).unwrap();

    // Each service reachable: its own probe connects (descriptor out).
    let probes = futures::future::join_all(services.iter().enumerate().map(|(i, s)| async move {
        let started = Instant::now();
        loop {
            match s.probe(Duration::from_secs(120)).await {
                Ok(took) => return (i, started.elapsed().as_secs_f64(), took.as_secs_f64()),
                Err(e) => {
                    assert!(started.elapsed() < Duration::from_secs(900), "node {i}: no probe in 15 minutes: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
        }
    }))
    .await;
    for (i, waited, took) in &probes {
        println!("[measure] node {i}: reachable after {waited:.1} s (the probe that connected took {took:.1} s)");
        writeln!(out, "{{\"phase\":\"reachable\",\"node\":{i},\"waited\":{waited:.3},\"probe\":{took:.3}}}").unwrap();
    }
    println!("[measure] {:.1} s: every service reachable", at(t0));

    // The chain: node i dials node i+1, every link at once.
    let links = futures::future::join_all((0..nodes - 1).map(|i| {
        let (from, (to_id, _)) = (handles[i].1.clone(), handles[i + 1].clone());
        let target = addrs[i + 1].clone().with_p2p(to_id).unwrap();
        async move {
            let started = Instant::now();
            let mut dials = 0;
            loop {
                assert!(started.elapsed() < Duration::from_secs(900), "link {i}: no connection in 15 minutes");
                from.dial(target.clone()).await.expect("dial");
                dials += 1;
                let attempt = Instant::now();
                while attempt.elapsed() < Duration::from_secs(30) {
                    if from.connected_peers().await.unwrap().contains(&to_id) {
                        return (i, started.elapsed().as_secs_f64(), dials);
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }))
    .await;
    for (i, secs, dials) in &links {
        println!("[measure] link {i}->{}: connected in {secs:.1} s, {dials} dial(s)", i + 1);
        writeln!(out, "{{\"phase\":\"connected\",\"link\":{i},\"secs\":{secs:.3},\"dials\":{dials}}}").unwrap();
    }

    // Each link watched and dialed again when it drops, as a node would:
    // the measurement goes on, and the time to reconnect is printed.
    let stop = Arc::new(AtomicBool::new(false));
    for i in 0..nodes - 1 {
        let (from, (to_id, _)) = (handles[i].1.clone(), handles[i + 1].clone());
        let target = addrs[i + 1].clone().with_p2p(to_id).unwrap();
        let stop = stop.clone();
        tokio::spawn(async move {
            let mut down_since: Option<Instant> = None;
            let mut last_dial: Option<Instant> = None;
            while !stop.load(Ordering::Relaxed) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                let up = from.connected_peers().await.map(|p| p.contains(&to_id)).unwrap_or(false);
                if stop.load(Ordering::Relaxed) {
                    break;
                }
                match (up, down_since) {
                    (true, Some(since)) => {
                        let secs = since.elapsed().as_secs_f64();
                        println!("[measure] {:.1} s: link {i}->{}: up again after {secs:.1} s", at(t0), i + 1);
                        down_since = None;
                    }
                    (false, None) => {
                        println!("[measure] {:.1} s: link {i}->{}: down; dialing again", at(t0), i + 1);
                        down_since = Some(Instant::now());
                    }
                    _ => {}
                }
                if !up && last_dial.is_none_or(|t| t.elapsed() >= Duration::from_secs(30)) {
                    let _ = from.dial(target.clone()).await;
                    last_dial = Some(Instant::now());
                }
            }
        });
    }

    // Subscriptions crossed on every link, then gossip until the last node
    // hears node 0 (the mesh grafted).
    for (i, rx) in subscribed.iter_mut().enumerate() {
        let want: Vec<PeerId> =
            [i.checked_sub(1), (i + 1 < nodes).then_some(i + 1)].into_iter().flatten().map(|j| handles[j].0).collect();
        let mut seen = Vec::new();
        while !want.iter().all(|w| seen.contains(w)) {
            let peer = tokio::time::timeout(Duration::from_secs(300), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("node {i}: no subscription from a neighbour in 5 minutes"))
                .expect("subscriptions");
            seen.push(peer);
        }
    }
    println!("[measure] {:.1} s: subscriptions crossed on every link", at(t0));
    let publisher = handles[0].1.clone();
    let warm = Instant::now();
    let mut warm_round = u64::MAX - 1_000_000;
    loop {
        assert!(warm.elapsed() < Duration::from_secs(300), "the mesh never carried a message end to end");
        let mut data = warm_round.to_be_bytes().to_vec();
        data.extend_from_slice(&[0u8; 100]);
        let _ = publisher.publish(Topic::Votes, data).await;
        tokio::time::sleep(Duration::from_secs(3)).await;
        let reached = arrivals.lock().unwrap().iter().any(|a| a.round == warm_round && a.node == nodes - 1);
        if reached {
            break;
        }
        warm_round += 1;
    }
    arrivals.lock().unwrap().clear();
    println!("[measure] {:.1} s: unix {}: the mesh carries end to end; measuring", at(t0), unix());
    writeln!(out, "{{\"phase\":\"measuring\",\"at\":{:.3}}}", at(t0)).unwrap();

    // The rounds.
    const SIZES: [usize; 3] = [200, 16 * 1024, 60 * 1024];
    let mut published = Vec::new();
    let mut rtts: Vec<Vec<f64>> = vec![Vec::new(); nodes - 1];
    let mut rtt_failures = 0;
    for round in 0..rounds {
        let size = SIZES[(round % 3) as usize];
        let topic = if size <= 256 { Topic::Votes } else { Topic::Certs };
        let mut data = round.to_be_bytes().to_vec();
        data.extend_from_slice(&(at(t0).to_bits()).to_be_bytes());
        data.resize(size, (round % 251) as u8);
        let sent = at(t0);
        if let Err(e) = publisher.publish(topic, data).await {
            println!("[measure] round {round}: publish failed: {e}");
            continue;
        }
        published.push((round, size, sent));
        // Until the last node has it, or 30 s.
        let wait = Instant::now();
        while wait.elapsed() < Duration::from_secs(30) {
            if arrivals.lock().unwrap().iter().any(|a| a.round == round && a.node == nodes - 1) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // A round trip on every link, at once.
        let trips = futures::future::join_all((0..nodes - 1).map(|i| {
            let (from, (to, _)) = (handles[i].1.clone(), handles[i + 1].clone());
            async move {
                let started = Instant::now();
                let r = tokio::time::timeout(
                    Duration::from_secs(30),
                    from.request(to, SyncProtocol::Votes, round.to_be_bytes().to_vec()),
                )
                .await;
                match r {
                    Ok(Ok(_)) => Some(started.elapsed().as_secs_f64()),
                    _ => None,
                }
            }
        }))
        .await;
        let mut line = format!("{{\"round\":{round},\"bytes\":{size},\"sent\":{sent:.4},\"rtt\":[");
        for (i, t) in trips.iter().enumerate() {
            match t {
                Some(t) => {
                    rtts[i].push(*t);
                    line.push_str(&format!("{t:.4}"));
                }
                None => {
                    rtt_failures += 1;
                    line.push_str("null");
                }
            }
            if i + 1 < trips.len() {
                line.push(',');
            }
        }
        line.push_str("]}");
        writeln!(out, "{line}").unwrap();
        let spent = wait.elapsed();
        if spent < gap {
            tokio::time::sleep(gap - spent).await;
        }
        if round % 25 == 24 {
            println!("[measure] {:.1} s: {} rounds", at(t0), round + 1);
        }
    }
    tokio::time::sleep(Duration::from_secs(30)).await;

    // The arrivals, and the hops.
    let seen = arrivals.lock().unwrap().clone();
    for a in &seen {
        writeln!(
            out,
            "{{\"arrival\":{},\"node\":{},\"at\":{:.4},\"from\":{}}}",
            a.round,
            a.node,
            a.at,
            a.from.map_or("null".to_string(), |f| f.to_string())
        )
        .unwrap();
    }
    let mut first: HashMap<(u64, usize), Arrival> = HashMap::new();
    for a in &seen {
        first
            .entry((a.round, a.node))
            .and_modify(|e| {
                if a.at < e.at {
                    *e = *a
                }
            })
            .or_insert(*a);
    }
    let mut hops_by_size: HashMap<usize, Vec<f64>> = HashMap::new();
    let mut hops_by_link: Vec<Vec<f64>> = vec![Vec::new(); nodes - 1];
    let mut end_to_end: HashMap<usize, Vec<f64>> = HashMap::new();
    let mut missing = 0;
    let mut off_chain = 0;
    for (round, size, sent) in &published {
        for node in 1..nodes {
            let Some(a) = first.get(&(*round, node)) else {
                missing += 1;
                continue;
            };
            let from_at = match a.from {
                Some(0) => Some(*sent),
                Some(f) => first.get(&(*round, f)).map(|x| x.at),
                None => None,
            };
            if a.from != Some(node - 1) {
                off_chain += 1;
            }
            if let Some(from_at) = from_at {
                let hop = a.at - from_at;
                hops_by_size.entry(*size).or_default().push(hop);
                if a.from == Some(node - 1) {
                    hops_by_link[node - 1].push(hop);
                }
            }
            if node == nodes - 1 {
                end_to_end.entry(*size).or_default().push(a.at - sent);
            }
        }
    }
    println!();
    println!(
        "[measure] {} rounds published; {missing} arrivals missing; {off_chain} not from the chain neighbour",
        published.len()
    );
    for size in SIZES {
        println!("[measure] one hop, {size} B: {}", percentiles(hops_by_size.remove(&size).unwrap_or_default()));
    }
    for (i, v) in hops_by_link.into_iter().enumerate() {
        println!("[measure] one hop on link {i}->{}: {}", i + 1, percentiles(v));
    }
    for size in SIZES {
        println!(
            "[measure] node 0 to node {}, {} hops, {size} B: {}",
            nodes - 1,
            nodes - 1,
            percentiles(end_to_end.remove(&size).unwrap_or_default())
        );
    }
    for (i, v) in rtts.into_iter().enumerate() {
        println!("[measure] sync round trip on link {i}->{}: {}", i + 1, percentiles(v));
    }
    println!("[measure] sync round trips failed: {rtt_failures}");
    println!("[measure] {:.1} s: done; lines in {}", at(t0), out_path.display());

    // `CHURN=1`: node 2's onion service rebuilt in place, then its Tor client
    // restarted and the service rebuilt on the new one, with gossip through
    // node 2 after each: whether its links stay up, and the hops through it.
    if env_or("CHURN", 0) == 1 && nodes >= 4 {
        // Idle first, for the sampler: the CPU and memory before the
        // restart, to compare with the idle after it.
        let before = env_or("IDLE_BEFORE_CHURN_S", 0);
        if before > 0 {
            println!("[measure] {:.1} s: unix {}: idle before the churn, for {before} s", at(t0), unix());
            tokio::time::sleep(Duration::from_secs(before)).await;
            println!("[measure] {:.1} s: unix {}: churn", at(t0), unix());
        }
        let mid = 2;
        for (step, base) in [("rebuild", 1_000_000u64), ("restart", 2_000_000u64)] {
            let since = at(t0);
            let started = Instant::now();
            let done = if step == "rebuild" {
                services[mid].rebuild().await.map_err(|e| e.to_string())
            } else {
                match services[mid].tor().restart(Duration::from_secs(180)).await {
                    Ok(()) => services[mid].rebuild().await.map_err(|e| e.to_string()),
                    Err(e) => Err(e.to_string()),
                }
            };
            println!("[measure] {step} of node {mid}: {done:?} in {:.1} s", started.elapsed().as_secs_f64());
            let mut sent_at = Vec::new();
            for k in 0..30u64 {
                let round = base + k;
                let mut data = round.to_be_bytes().to_vec();
                data.resize(200, 7);
                let sent = at(t0);
                if publisher.publish(Topic::Votes, data).await.is_ok() {
                    sent_at.push((round, sent));
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            tokio::time::sleep(Duration::from_secs(10)).await;
            let got = arrivals.lock().unwrap().clone();
            let first_at = |r: u64, n: usize| {
                got.iter().filter(|a| a.round == r && a.node == n).map(|a| a.at).fold(f64::INFINITY, f64::min)
            };
            let reached = sent_at.iter().filter(|(r, _)| first_at(*r, nodes - 1).is_finite()).count();
            let (mut into, mut out_of) = (Vec::new(), Vec::new());
            for (r, _) in &sent_at {
                let (a, b, c) = (first_at(*r, mid - 1), first_at(*r, mid), first_at(*r, mid + 1));
                if a.is_finite() && b.is_finite() {
                    into.push(b - a);
                }
                if b.is_finite() && c.is_finite() {
                    out_of.push(c - b);
                }
            }
            let changes: Vec<String> = links_log
                .lock()
                .unwrap()
                .iter()
                .filter(|(n, _, t)| *t >= since && (*n == mid || *n == mid - 1 || *n == mid + 1))
                .map(|(n, what, t)| format!("node {n} {what} at +{:.1} s", t - since))
                .collect();
            println!(
                "[measure] after the {step}: {reached}/{} messages reached node {}; link changes around node {mid}: {}",
                sent_at.len(),
                nodes - 1,
                if changes.is_empty() { "none".to_string() } else { changes.join(", ") }
            );
            println!(
                "[measure] after the {step}: hop {}->{mid} (inbound to its service): {}",
                mid - 1,
                percentiles(into)
            );
            println!("[measure] after the {step}: hop {mid}->{} (its own dial): {}", mid + 1, percentiles(out_of));
            let probe = services[mid].probe(Duration::from_secs(120)).await;
            println!("[measure] node {mid}'s self-test after the {step}: {:?}", probe.map(|d| d.as_secs_f64()));
        }
    }

    // Services up and links connected, no traffic: `IDLE_S` seconds for the
    // sampler.
    let idle = env_or("IDLE_S", 120);
    println!("[measure] {:.1} s: unix {}: services and links idle, for {idle} s", at(t0), unix());
    tokio::time::sleep(Duration::from_secs(idle)).await;
    println!("[measure] {:.1} s: unix {}: shutting down", at(t0), unix());

    stop.store(true, Ordering::Relaxed);
    for (_, h) in &handles {
        h.shutdown().await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // `KEEP=1`: Arti's folders stay, for a look afterwards.
    if env_or("KEEP", 0) == 0 {
        // Arti lets go of its files as its tasks end: on Windows a folder
        // still open can't be removed, so a few tries.
        for d in dirs {
            for _ in 0..20 {
                if std::fs::remove_dir_all(&d).is_ok() || !d.exists() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }
    } else {
        for d in &dirs {
            println!("[measure] kept {}", d.display());
        }
    }
}
