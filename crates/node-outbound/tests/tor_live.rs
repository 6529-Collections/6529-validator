//! Live: the node's Ethereum reads through the real Tor network, and a leak
//! test of home mode. Opt in with the `tor-live-test` feature; it needs
//! network access and makes only read-only calls to public servers.
//!
//! ```text
//! cargo test --release -p node-outbound --features tor-live-test --test tor_live -- --nocapture --test-threads 1
//! ```
//!
//! One test, in phases, because the leak check watches the whole process:
//!
//! 1. Bootstrap Arti (cold, in a fresh temporary directory).
//! 2. With a sampler recording every TCP connection this process holds
//!    (`netstat` on Windows, `/proc` on Linux, `lsof` on macOS, several
//!    times a second), make home mode's calls through `OutboundTransport`
//!    and `OutboundFetcher`: each public default execution, archive and
//!    beacon server; the light client from a checkpoint to finality; a
//!    checked scan of blocks below the finalized anchor; an onion service;
//!    the Arweave gateways.
//! 3. Every remote endpoint the process held must be the ORPort of a relay
//!    in Arti's consensus or of one of Arti's built-in fallback directories:
//!    no clearnet socket opened. (DNS goes through the exit by
//!    construction: the agents' resolver never looks a name up, which the
//!    crate's unit and offline tests show.)
//! 4. Control: one deliberate direct call, which the sampler must catch,
//!    so the check above could have failed.
//!
//! Output: a table of each server's result over Tor (the README's
//! measurement), counts of endpoints, never an IP address.

use eth::anchor::{check_checkpoint, now_unix, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{CheckpointConfig, Endpoint, MemorySink, RetryPolicy, RpcClient, ScanConfig, Scanner, Transport};
use node_api::config::{ServerRole, ServerSpec};
use node_outbound::{OutboundFetcher, OutboundTransport, Route, RoutePolicy, TorHttp, TorHttpSettings};
use p2p::tor::{Tor, TorSettings};
use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The Tor Project's own onion service (a well-known, read-only page).
const ONION: &str = "http://2gzyxa5ihm7nsggfxnu52rck2vv4rvmdlkiu3zzui5du4xyclen53wid.onion/";

// ------------------------------------------------------------- sampler

/// Remote endpoints of this process's TCP connections, sampled.
struct Sampler {
    stop: Arc<AtomicBool>,
    seen: Arc<Mutex<BTreeSet<SocketAddr>>>,
    rounds: Arc<Mutex<u64>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Sampler {
    fn start() -> Sampler {
        let stop = Arc::new(AtomicBool::new(false));
        let seen = Arc::new(Mutex::new(BTreeSet::new()));
        let rounds = Arc::new(Mutex::new(0));
        let (s, v, r) = (stop.clone(), seen.clone(), rounds.clone());
        let thread = std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let now = remote_endpoints();
                v.lock().unwrap().extend(now);
                *r.lock().unwrap() += 1;
                std::thread::sleep(Duration::from_millis(100));
            }
        });
        Sampler { stop, seen, rounds, thread: Some(thread) }
    }

    /// Stops and returns what was seen and the number of samples.
    fn finish(mut self) -> (BTreeSet<SocketAddr>, u64) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            t.join().unwrap();
        }
        let seen = std::mem::take(&mut *self.seen.lock().unwrap());
        let rounds = *self.rounds.lock().unwrap();
        (seen, rounds)
    }
}

/// The remote endpoints of this process's TCP connections now (not
/// listening sockets).
fn remote_endpoints() -> BTreeSet<SocketAddr> {
    #[cfg(windows)]
    {
        windows_endpoints()
    }
    #[cfg(target_os = "linux")]
    {
        linux_endpoints()
    }
    #[cfg(target_os = "macos")]
    {
        macos_endpoints()
    }
    // Elsewhere the table is not read, and the test says so.
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    {
        BTreeSet::new()
    }
}

#[cfg(windows)]
fn windows_endpoints() -> BTreeSet<SocketAddr> {
    let pid = std::process::id().to_string();
    let mut out = BTreeSet::new();
    for proto in ["TCP", "TCPv6"] {
        let Ok(o) = std::process::Command::new("netstat").args(["-ano", "-p", proto]).output() else { continue };
        for line in String::from_utf8_lossy(&o.stdout).lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() != 5 || !cols[0].starts_with("TCP") || cols[4] != pid || cols[3] == "LISTENING" {
                continue;
            }
            if let Ok(sa) = cols[2].parse::<SocketAddr>() {
                if !sa.ip().is_unspecified() && sa.port() != 0 {
                    out.insert(sa);
                }
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
fn linux_endpoints() -> BTreeSet<SocketAddr> {
    // This process's socket inodes, then their rows in /proc/net/tcp{,6}.
    let mut inodes = BTreeSet::new();
    if let Ok(fds) = std::fs::read_dir("/proc/self/fd") {
        for fd in fds.flatten() {
            if let Ok(link) = std::fs::read_link(fd.path()) {
                let l = link.to_string_lossy();
                if let Some(i) = l.strip_prefix("socket:[").and_then(|r| r.strip_suffix(']')) {
                    inodes.insert(i.to_string());
                }
            }
        }
    }
    let mut out = BTreeSet::new();
    for (file, v6) in [("/proc/self/net/tcp", false), ("/proc/self/net/tcp6", true)] {
        let Ok(text) = std::fs::read_to_string(file) else { continue };
        for line in text.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 || !inodes.contains(cols[9]) || cols[3] == "0A" {
                continue;
            }
            let Some((ip, port)) = cols[2].split_once(':') else { continue };
            let Ok(port) = u16::from_str_radix(port, 16) else { continue };
            let ip = if v6 {
                let mut b = [0u8; 16];
                for w in 0..4 {
                    let word = u32::from_str_radix(&ip[w * 8..w * 8 + 8], 16).unwrap_or(0);
                    b[w * 4..w * 4 + 4].copy_from_slice(&word.to_le_bytes());
                }
                IpAddr::from(b)
            } else {
                IpAddr::from(u32::from_str_radix(ip, 16).unwrap_or(0).to_le_bytes())
            };
            if !ip.is_unspecified() && port != 0 {
                out.insert(SocketAddr::new(ip, port));
            }
        }
    }
    out
}

#[cfg(target_os = "macos")]
fn macos_endpoints() -> BTreeSet<SocketAddr> {
    let pid = std::process::id().to_string();
    let mut out = BTreeSet::new();
    let Ok(o) = std::process::Command::new("lsof").args(["-nP", "-a", "-iTCP", "-p", &pid, "-Fn"]).output() else {
        return out;
    };
    for line in String::from_utf8_lossy(&o.stdout).lines() {
        let Some(remote) = line.strip_prefix('n').and_then(|l| l.split_once("->")).map(|(_, r)| r) else { continue };
        let remote = remote.trim();
        if let Ok(sa) = remote.parse::<SocketAddr>() {
            out.insert(sa);
        }
    }
    out
}

// ------------------------------------------------------------- the test

struct Row {
    role: &'static str,
    name: String,
    ok: bool,
    secs: f64,
    note: String,
}

fn timed<T>(f: impl FnOnce() -> Result<T, String>) -> (Result<T, String>, f64) {
    let t0 = Instant::now();
    let r = f();
    (r, t0.elapsed().as_secs_f64())
}

/// Errors in the table: the first line, without anything that looks like
/// an IP address (Arti's messages are redacted already; this is a second
/// fence).
fn short(e: &str) -> String {
    let first = e.lines().next().unwrap_or("");
    let words: Vec<String> = first
        .split_whitespace()
        .map(|w| {
            let bare = w.trim_matches(|c: char| !c.is_ascii_alphanumeric() && c != ':' && c != '.');
            if bare.parse::<IpAddr>().is_ok() || bare.parse::<SocketAddr>().is_ok() {
                "[addr]".to_string()
            } else {
                w.to_string()
            }
        })
        .collect();
    let s = words.join(" ");
    s.chars().take(140).collect()
}

#[test]
fn home_mode_reads_ethereum_through_tor_and_opens_no_clearnet_socket() {
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().unwrap();
    let dir = std::env::temp_dir().join(format!("node-outbound-tor-live-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut ts = TorSettings::in_dir(&dir);
    ts.trust_all_file_permissions = true;

    // 1. Bootstrap.
    let tor = {
        let _g = rt.enter();
        Tor::new(&ts).expect("tor client")
    };
    let t0 = Instant::now();
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(900), tor.bootstrap()).await })
        .expect("bootstrap within 15 minutes")
        .expect("bootstrap");
    println!("cold bootstrap: {:.1} s", t0.elapsed().as_secs_f64());

    // 2. Home mode, sampled.
    let baseline = remote_endpoints();
    let sampler = Sampler::start();
    let settings = TorHttpSettings {
        connect_timeout: Duration::from_secs(60),
        request_timeout: Duration::from_secs(180),
        ..TorHttpSettings::default()
    };
    let http = TorHttp::new(tor.clone(), settings);
    let policy = RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
    let transport = Arc::new(OutboundTransport::new(policy.clone(), Some(http.clone())));
    let mut rows: Vec<Row> = Vec::new();

    let fast = RetryPolicy { attempts: 2, ..RetryPolicy::default() };
    let mut execution_ok: Vec<ServerSpec> = Vec::new();
    for (role, list) in [
        ("execution", ServerSpec::public_defaults(ServerRole::Execution)),
        ("archive", ServerSpec::public_defaults(ServerRole::Archive)),
        ("logs", ServerSpec::public_defaults(ServerRole::Logs)),
    ] {
        for s in list {
            assert_eq!(transport.route(&s.url), Route::Tor, "{}", s.name);
            let ep = Endpoint::new(s.name.clone(), s.url.clone()).with_timeout(Duration::from_secs(90));
            let rpc = RpcClient::new(transport.clone(), vec![ep], fast).unwrap();
            let (r, secs) = timed(|| {
                let id = rpc.call("eth_chainId", serde_json::json!([])).map_err(|e| e.to_string())?;
                if id != serde_json::json!("0x1") {
                    return Err(format!("chain id {id}"));
                }
                let n = rpc.call("eth_blockNumber", serde_json::json!([])).map_err(|e| e.to_string())?;
                Ok(n.as_str().and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok()).unwrap_or(0))
            });
            let ok = r.as_ref().is_ok_and(|n| *n > 20_000_000);
            if ok && role == "execution" {
                execution_ok.push(s.clone());
            }
            let note = match &r {
                Ok(n) => format!("eth_chainId 0x1, eth_blockNumber {n}"),
                Err(e) => short(e),
            };
            rows.push(Row { role, name: s.name.clone(), ok, secs, note });
        }
    }

    let mut beacon_ok: Vec<ServerSpec> = Vec::new();
    for s in ServerSpec::public_defaults(ServerRole::Beacon) {
        assert_eq!(transport.route(&s.url), Route::Tor, "{}", s.name);
        let beacon =
            BeaconClient::new(transport.clone(), vec![BeaconEndpoint::new(s.name.clone(), s.url.clone())]).unwrap();
        let (r, secs) = timed(|| {
            beacon.get(0, "/eth/v1/node/version").map_err(|e| e.to_string())?;
            let text = beacon.finality_update(0).map_err(|e| format!("light-client route: {e}"))?;
            let u = lightclient::json::parse_finality_update(&text, &lightclient::ForkSchedule::mainnet())
                .map_err(|e| format!("finality update: {e:?}"))?;
            Ok(u.finalized_header.beacon.slot)
        });
        let ok = r.is_ok();
        if ok {
            beacon_ok.push(s.clone());
        }
        let note = match &r {
            Ok(slot) => format!("node/version, light-client finality update (finalized slot {slot})"),
            Err(e) => short(e),
        };
        rows.push(Row { role: "beacon", name: s.name.clone(), ok, secs, note });
    }

    // The checked path end to end: the light client to finality, then a
    // scan with every check of blocks below the finalized anchor.
    assert!(!beacon_ok.is_empty(), "no beacon server answered over Tor");
    assert!(!execution_ok.is_empty(), "no execution server answered over Tor");
    let beacon = BeaconClient::new(
        transport.clone(),
        beacon_ok.iter().map(|s| BeaconEndpoint::new(s.name.clone(), s.url.clone())).collect(),
    )
    .unwrap();
    let (anchor, secs) = timed(|| {
        let text = beacon.finality_update(0).map_err(|e| e.to_string())?;
        let u = lightclient::json::parse_finality_update(&text, &lightclient::ForkSchedule::mainnet())
            .map_err(|e| format!("{e:?}"))?;
        // Development only (as the eth crate's examples): the finalized root
        // the first server names, confirmed by the others.
        let cfg = CheckpointConfig {
            root: u.finalized_header.beacon.hash_tree_root(),
            min_confirmations: beacon_ok.len().min(2),
        };
        check_checkpoint(&beacon, &cfg).map_err(|e| e.to_string())?;
        let now = now_unix();
        let mut lc = LightClientAnchor::bootstrap(&beacon, &cfg, now).map_err(|e| e.to_string())?;
        lc.sync(&beacon, now).map_err(|e| e.to_string())
    });
    let anchor = anchor.expect("the light client reached finality over Tor");
    rows.push(Row {
        role: "checked",
        name: "light client".into(),
        ok: true,
        secs,
        note: format!(
            "checkpoint confirmed by {} server(s); finalized block {}",
            beacon_ok.len().min(2),
            anchor.number()
        ),
    });
    let rpc = RpcClient::new(
        transport.clone(),
        // The node's default per-server rate (`ethereum.rpc_rate`, 15).
        execution_ok
            .iter()
            .map(|s| {
                Endpoint::new(s.name.clone(), s.url.clone())
                    .with_timeout(Duration::from_secs(90))
                    .with_rate(15.0)
                    .with_batch(10)
            })
            .collect(),
        RetryPolicy::default(),
    )
    .unwrap();
    // NODE_OUTBOUND_SCAN_BLOCKS measures the checked scan's rate over Tor
    // (P53 §11.2); the default only shows it works.
    let blocks: u64 = std::env::var("NODE_OUTBOUND_SCAN_BLOCKS").ok().and_then(|b| b.parse().ok()).unwrap_or(5).max(1);
    let mut cfg = ScanConfig::mainnet();
    cfg.workers = 4;
    cfg.segment_blocks = blocks.min(250);
    let (scan, secs) = timed(|| {
        let scanner = Scanner::new(&rpc, cfg).map_err(|e| e.to_string())?;
        let mut sink = MemorySink::default();
        scanner.scan(&mut sink, &anchor, anchor.number() + 1 - blocks, anchor.number()).map_err(|e| e.to_string())
    });
    let scan = scan.expect("a checked scan over Tor");
    assert_eq!(scan.stats.blocks, blocks);
    rows.push(Row {
        role: "checked",
        name: "scan".into(),
        ok: true,
        secs,
        note: format!(
            "{} blocks below the anchor, every check ({:.2} blocks/s; {} bloom-skipped, {} receipts checked)",
            scan.stats.blocks,
            scan.blocks_per_second(),
            scan.stats.bloom_skipped,
            scan.stats.receipt_blocks
        ),
    });

    // An onion service. Any HTTP reply shows the stream reached it (the
    // page answers the transport's `Accept: application/json` with 406).
    let (r, secs) = timed(|| http.get_json(ONION, Duration::from_secs(120), 4 << 20));
    let onion_ok = r.as_ref().is_ok_and(|a| (200..500).contains(&a.status) && !a.body.is_empty());
    rows.push(Row {
        role: "onion",
        name: "torproject.org onion".into(),
        ok: onion_ok,
        secs,
        note: match &r {
            Ok(a) => format!("HTTP {}, {} bytes", a.status, a.body.len()),
            Err(e) => short(e),
        },
    });

    // Arweave gateways, through the fetcher (tor.fetches).
    let fetcher = OutboundFetcher::new(policy.clone()).with_tor(http.clone()).with_timeout(Duration::from_secs(120));
    for gw in compare::fetch::DEFAULT_GATEWAYS {
        let req = compare::fetch::Request {
            method: compare::fetch::Method::Get,
            url: format!("{gw}/info"),
            user_agent: compare::fetch::GENERIC_USER_AGENT.into(),
            max_bytes: 1 << 20,
        };
        assert_eq!(fetcher.route(&req.url), Route::Tor);
        let (r, secs) = timed(|| compare::Fetcher::fetch(&fetcher, &req).map_err(|e| e.to_string()));
        let ok = r.as_ref().is_ok_and(|b| serde_json::from_slice::<serde_json::Value>(b).is_ok());
        rows.push(Row {
            role: "arweave",
            name: gw.trim_start_matches("https://").into(),
            ok,
            secs,
            note: match &r {
                Ok(b) => format!("/info, {} bytes of JSON", b.len()),
                Err(e) => short(e),
            },
        });
    }

    std::thread::sleep(Duration::from_secs(1));
    let (seen, samples) = sampler.finish();

    // 3. Every endpoint must be a relay: one in the consensus, or one of the
    // fallback directories Arti is built with (directory caches it may ask
    // before or besides the consensus's own).
    let (relays, listed, usable, fallbacks) = {
        use tor_linkspec::HasAddrs;
        let dm = tor.client().dirmgr().expect("the directory manager");
        let nd = dm.timely_netdir().expect("a timely consensus");
        let relays: BTreeSet<SocketAddr> = nd.relays().flat_map(|r| r.addrs().collect::<Vec<_>>()).collect();
        let config = arti_client::TorClientConfig::default();
        let fallbacks: BTreeSet<SocketAddr> = AsRef::<tor_dircommon::fallback::FallbackList>::as_ref(&config)
            .iter()
            .flat_map(|f| f.addrs().collect::<Vec<_>>())
            .collect();
        (relays, nd.all_relays().count(), nd.relays().count(), fallbacks)
    };
    let allowed = |a: &SocketAddr| a.ip().is_loopback() || relays.contains(a) || fallbacks.contains(a);
    let non_relay: Vec<&SocketAddr> = seen.iter().filter(|a| !allowed(a)).collect();
    let new_endpoints = seen.difference(&baseline).count();
    let via_fallback = seen.iter().filter(|a| !relays.contains(a) && fallbacks.contains(a)).count();

    println!();
    println!("| Role | Server | Over Tor | Time | Result |");
    println!("| --- | --- | --- | --- | --- |");
    for r in &rows {
        println!("| {} | {} | {} | {:.1} s | {} |", r.role, r.name, if r.ok { "yes" } else { "no" }, r.secs, r.note);
    }
    let st = http.stats();
    println!();
    println!(
        "TorHttp: {} calls, {} exchanges, {} retries on new circuits, {} rotations, {} redirects, {} failures, {} bytes",
        st.calls, st.attempts, st.retries, st.rotations, st.redirects, st.failures, st.bytes
    );
    println!(
        "leak check: {samples} samples; {} remote endpoints held ({new_endpoints} new during the calls); \
         {usable} usable relays of {listed} in the consensus, {} fallback directories; \
         {via_fallback} endpoint(s) only a fallback directory; {} neither",
        seen.len(),
        fallbacks.len(),
        non_relay.len()
    );
    for a in &non_relay {
        // Never the address: its port, family, and when it was first held.
        println!(
            "  neither relay nor fallback: port {} ({}, {})",
            a.port(),
            if a.is_ipv4() { "IPv4" } else { "IPv6" },
            if baseline.contains(a) { "held since the bootstrap" } else { "opened during the calls" }
        );
    }
    assert!(samples >= 10, "too few samples to judge");
    assert!(!seen.is_empty(), "the sampler saw no connection at all: it cannot read this platform's table");
    assert!(non_relay.is_empty(), "{} connection(s) to something other than a Tor relay", non_relay.len());

    // 4. Control: a direct call must show up as a non-relay endpoint.
    let control = Sampler::start();
    let direct = eth::HttpTransport::new();
    let body = br#"{"jsonrpc":"2.0","id":1,"method":"eth_chainId","params":[]}"#;
    let reply = direct.post_json(&execution_ok[0].url, body, Duration::from_secs(30), 1 << 16);
    std::thread::sleep(Duration::from_millis(800));
    let (seen, _) = control.finish();
    let caught = seen.iter().filter(|a| !allowed(a)).count();
    println!(
        "control: a direct call ({}) showed {caught} non-relay endpoint(s)",
        if reply.is_ok() { "answered" } else { "failed" }
    );
    assert!(reply.is_err() || caught > 0, "the sampler missed a direct connection: the leak check proves nothing");

    let _ = std::fs::remove_dir_all(dir);
    assert!(onion_ok, "the onion service did not answer over Tor");
}
