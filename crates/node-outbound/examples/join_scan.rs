//! How long a joining validator's Ethereum scan takes through Tor (rc.8,
//! home join speed): after the network's history bundle, a joiner checks
//! every block from the agreed cycle's cutoff to the light client's
//! finalized block, first linking the headers down from the anchor, then
//! the blocks (bloom, receipts, transactions). This runs that scan over the
//! `--blocks` blocks below the finalized block, with the node's default
//! servers and clients, through the built-in Tor client (or directly), and
//! prints the two phases' times and the traffic per method.
//!
//! ```text
//! cargo run --release -p node-outbound --example join_scan -- --route tor --blocks 10000
//!     [--workers 16] [--header-batch 100] [--receipts-batch 4] [--header-method] [--only NAME] [--log] [--trace FILE] [--probe]
//! ```
//!
//! `--probe` asks each default execution server, through the same
//! route, whether it answers `eth_getHeaderByNumber` and how large one
//! header is by each method, then exits. `--only NAME` reads from that
//! default server alone; `--log` prints every exchange that is not a plain
//! result (the error, the HTTP status and the body's start); `--trace FILE`
//! writes one CSV line per exchange (start, end, host, what, status,
//! bytes). Public data only; nothing else is written.

use eth::anchor::{now_unix, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{CheckpointConfig, Endpoint, MemorySink, Progress, RetryPolicy, RpcClient, ScanConfig, Scanner, Transport};
use node_api::config::{ServerRole, ServerSpec};
use node_outbound::{OutboundTransport, RoutePolicy, TorHttp, TorHttpSettings};
use p2p::tor::{Tor, TorSettings};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Args {
    route: String,
    blocks: u64,
    workers: usize,
    header_batch: usize,
    receipts_batch: usize,
    header_method: bool,
    probe: bool,
    /// Only the execution server of this name.
    only: Option<String>,
    /// Log every call that does not come back as a JSON-RPC result.
    log: bool,
    /// Write one CSV line per exchange to this file: start and end (s),
    /// host, what, status, bytes.
    trace: Option<String>,
    tor_dir: String,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        route: "tor".into(),
        blocks: 10_000,
        workers: 16,
        header_batch: 100,
        receipts_batch: 4,
        header_method: false,
        probe: false,
        only: None,
        log: false,
        trace: None,
        tor_dir: std::env::temp_dir().join("join-scan-arti").display().to_string(),
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or_else(|| format!("{k} needs a value"));
        let n = |s: String| s.parse::<usize>().map_err(|_| format!("{k} takes a number"));
        match k.as_str() {
            "--route" => a.route = v()?,
            "--blocks" => a.blocks = n(v()?)? as u64,
            "--workers" => a.workers = n(v()?)?,
            "--header-batch" => a.header_batch = n(v()?)?,
            "--receipts-batch" => a.receipts_batch = n(v()?)?,
            "--header-method" => a.header_method = true,
            "--probe" => a.probe = true,
            "--only" => a.only = Some(v()?),
            "--log" => a.log = true,
            "--trace" => a.trace = Some(v()?),
            "--tor-dir" => a.tor_dir = v()?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if a.route != "direct" && a.route != "tor" {
        return Err("--route direct or tor".into());
    }
    Ok(a)
}

fn main() {
    if let Err(e) = run() {
        eprintln!("join_scan: {e}");
        std::process::exit(2);
    }
}

fn mins(d: Duration) -> String {
    format!("{:.1} min", d.as_secs_f64() / 60.0)
}

fn run() -> Result<(), String> {
    let a = args()?;
    let tor_on = a.route == "tor";
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let http = if tor_on {
        let mut ts = TorSettings::in_dir(&a.tor_dir);
        ts.trust_all_file_permissions = true;
        let tor = {
            let _g = rt.enter();
            Tor::new(&ts).map_err(|e| e.to_string())?
        };
        let t0 = Instant::now();
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(900), tor.bootstrap()).await })
            .map_err(|_| "Tor did not bootstrap within 15 minutes".to_string())?
            .map_err(|e| e.to_string())?;
        eprintln!("Tor bootstrapped in {:.1} s", t0.elapsed().as_secs_f64());
        Some(TorHttp::new(tor, TorHttpSettings::default()))
    } else {
        None
    };
    let policy = RoutePolicy { tor_ethereum: tor_on, tor_fetches: tor_on, direct: vec![] };
    let outbound: Arc<dyn Transport> = Arc::new(OutboundTransport::new(policy, http.clone()));
    let transport: Arc<dyn Transport> = if a.log || a.trace.is_some() {
        let trace = a.trace.as_ref().map(|p| Mutex::new(std::fs::File::create(p).expect("the trace file")));
        Arc::new(Logged { inner: outbound, started: Instant::now(), trace, errors: a.log })
    } else {
        outbound
    };
    let defaults: Vec<ServerSpec> = ServerSpec::public_defaults(ServerRole::Execution)
        .into_iter()
        .filter(|s| a.only.as_ref().is_none_or(|o| &s.name == o))
        .collect();
    if defaults.is_empty() {
        return Err("--only names no default execution server".into());
    }
    let endpoint = |s: &ServerSpec| {
        let e = Endpoint::new(&s.name, &s.url).with_rate(15.0).with_batch(25).with_timeout(Duration::from_secs(90));
        if a.header_method {
            e.with_header_method()
        } else {
            e
        }
    };
    let rpc = RpcClient::new(transport.clone(), defaults.iter().map(endpoint).collect(), RetryPolicy::default())
        .map_err(|e| e.to_string())?;

    if a.probe {
        return probe(&rpc);
    }

    let beacon_eps =
        ServerSpec::public_defaults(ServerRole::Beacon).iter().map(|s| BeaconEndpoint::new(&s.name, &s.url)).collect();
    let beacon = BeaconClient::new(transport, beacon_eps).map_err(|e| e.to_string())?;
    let cp = node_api::release::RELEASE_CHECKPOINT.ok_or("this release has no checkpoint")?;
    let root = lightclient::json::hex_bytes::<32>(cp.root).map_err(|e| format!("the release checkpoint: {e:?}"))?;
    let t0 = Instant::now();
    let mut lc = LightClientAnchor::bootstrap(&beacon, &CheckpointConfig { root, min_confirmations: 1 }, now_unix())
        .map_err(|e| e.to_string())?;
    let anchor = lc.sync(&beacon, now_unix()).map_err(|e| e.to_string())?;
    eprintln!("light client: anchor {} in {:.1} s", anchor.number(), t0.elapsed().as_secs_f64());

    let mut cfg = ScanConfig::mainnet();
    cfg.workers = a.workers;
    cfg.header_batch = a.header_batch;
    cfg.receipts_batch = a.receipts_batch;
    let started = Instant::now();
    let linked_at: Mutex<Option<Instant>> = Mutex::new(None);
    let first_commit: Mutex<Option<Instant>> = Mutex::new(None);
    let headers = AtomicU64::new(0);
    let progress = |p: Progress| match p {
        Progress::Linked { headers: n, .. } => {
            headers.store(n, Ordering::Relaxed);
            *linked_at.lock().unwrap() = Some(Instant::now());
        }
        Progress::Committed { .. } => {
            first_commit.lock().unwrap().get_or_insert_with(Instant::now);
        }
        Progress::Resumed { .. } | Progress::Fetched { .. } | Progress::Checked { .. } => {}
    };
    let scanner = Scanner::new(&rpc, cfg).map_err(|e| e.to_string())?.with_progress(&progress);
    let from = anchor.number() + 1 - a.blocks;
    let report = scanner.scan(&mut MemorySink::default(), &anchor, from, anchor.number()).map_err(|e| e.to_string())?;
    let total = started.elapsed();
    let walk_end = first_commit.lock().unwrap().or(*linked_at.lock().unwrap()).unwrap_or_else(Instant::now);
    let walk = walk_end.saturating_duration_since(started);

    let s = report.stats;
    println!(
        "route {}, {} blocks, workers {}, header batch {}, receipts batch {}{}: total {}, headers {} ({} \
         linked), blocks {}",
        a.route,
        a.blocks,
        a.workers,
        a.header_batch,
        a.receipts_batch,
        if a.header_method { ", header method" } else { "" },
        mins(total),
        mins(walk),
        headers.load(Ordering::Relaxed),
        mins(total.saturating_sub(walk)),
    );
    println!(
        "blocks: {} skipped by bloom, {} receipt lists, {} with logs, {} logs",
        s.bloom_skipped, s.receipt_blocks, s.tx_blocks, s.logs
    );
    let st = rpc.stats();
    println!(
        "traffic: {} requests, {} calls, {} retries, {:.1} MB",
        st.requests,
        st.calls,
        st.retries,
        st.bytes as f64 / 1e6
    );
    for (m, (calls, bytes)) in &st.per_method {
        println!(
            "  {m}: {calls} calls, {:.1} MB, {:.1} KB a call",
            *bytes as f64 / 1e6,
            *bytes as f64 / 1e3 / (*calls).max(1) as f64
        );
    }
    for i in 0..rpc.len() {
        let sh = rpc.share(i);
        println!(
            "  {}: {} requests, {} accepted calls, {} failures, batch {}",
            rpc.endpoint(i).name,
            sh.requests,
            sh.accepted,
            sh.failures,
            sh.batch
        );
    }
    if let Some(t) = &http {
        println!("tor: {:?}", t.stats());
    }
    Ok(())
}

/// Which default servers answer the header-only method, and one header's
/// size by each method.
fn probe(rpc: &RpcClient) -> Result<(), String> {
    let latest = rpc.call("eth_blockNumber", serde_json::json!([])).map_err(|e| e.to_string())?;
    let n = latest.as_str().unwrap_or("0x0").to_string();
    for i in 0..rpc.len() {
        let name = &rpc.endpoint(i).name;
        let size = |m: &str, p: serde_json::Value| match rpc.call_on(i, m, p) {
            Ok(v) => format!("{} bytes", v.to_string().len()),
            Err(e) => format!("no ({})", e.to_string().chars().take(80).collect::<String>()),
        };
        println!(
            "{name}: eth_getBlockByNumber {}; eth_getHeaderByNumber {}",
            size("eth_getBlockByNumber", serde_json::json!([n, false])),
            size("eth_getHeaderByNumber", serde_json::json!([n])),
        );
    }
    Ok(())
}

/// A transport that prints, for every exchange that is not a plain JSON-RPC
/// result, the time, the server's host, how long it took, and what came
/// back: the transport's error, or the HTTP status and the body's start, or
/// the JSON-RPC errors in it. Answers are counted, never printed whole.
struct Logged {
    inner: Arc<dyn Transport>,
    started: Instant,
    trace: Option<Mutex<std::fs::File>>,
    errors: bool,
}

impl Logged {
    fn note(&self, url: &str, what: &str, t0: Instant, r: &Result<eth::HttpReply, String>) {
        let host = url.split("://").nth(1).and_then(|r| r.split('/').next()).unwrap_or("?");
        let at = self.started.elapsed().as_secs_f64();
        let took = t0.elapsed().as_secs_f64();
        if let Some(f) = &self.trace {
            use std::io::Write;
            let (status, bytes) = match r {
                Ok(reply) => (reply.status.to_string(), reply.body.len()),
                Err(_) => ("error".to_string(), 0),
            };
            let _ = writeln!(f.lock().unwrap(), "{:.3},{at:.3},{host},{what},{status},{bytes}", at - took);
        }
        if !self.errors {
            return;
        }
        let line = match r {
            Err(e) => Some(format!("transport error: {e}")),
            Ok(reply) if reply.status != 200 => Some(format!(
                "HTTP {}: {}",
                reply.status,
                String::from_utf8_lossy(&reply.body[..reply.body.len().min(300)]).replace(['\n', '\r'], " ")
            )),
            Ok(reply) => {
                let v: serde_json::Value = serde_json::from_slice(&reply.body).unwrap_or(serde_json::Value::Null);
                let errors: Vec<String> = match &v {
                    serde_json::Value::Array(a) => {
                        a.iter().filter_map(|x| x.get("error")).map(|e| e.to_string()).collect()
                    }
                    other => other.get("error").map(|e| e.to_string()).into_iter().collect(),
                };
                (!errors.is_empty()).then(|| {
                    let mut uniq = errors.clone();
                    uniq.dedup();
                    format!(
                        "HTTP 200 with {} JSON-RPC errors of {}: {}",
                        errors.len(),
                        what,
                        uniq.join(" | ").chars().take(400).collect::<String>()
                    )
                })
            }
        };
        if let Some(l) = line {
            eprintln!("[{at:8.1} s] {host} {what} after {took:.1} s: {l}");
        }
    }
}

impl Transport for Logged {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or(serde_json::Value::Null);
        let what = match &v {
            serde_json::Value::Array(a) => {
                format!("a batch of {} {}", a.len(), a.first().and_then(|c| c["method"].as_str()).unwrap_or("?"))
            }
            other => other["method"].as_str().unwrap_or("?").to_string(),
        };
        let t0 = Instant::now();
        let r = self.inner.post_json(url, body, timeout, max_body);
        self.note(url, &what, t0, &r);
        r
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<eth::HttpReply, String> {
        let t0 = Instant::now();
        let r = self.inner.get_json(url, timeout, max_body);
        self.note(url, "GET", t0, &r);
        r
    }
}
