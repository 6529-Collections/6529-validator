//! The full check of the history (P53 §11.2, §11.4; docs/node/ARCHITECTURE.md
//! §11 step 1) against an own execution node that keeps receipts from
//! genesis, and the canonical input of one day from it.
//!
//! ```text
//! # Check every block from A_N's history start to the latest finalized one
//! # (resumes; run it again later to catch up):
//! cargo run --release -p node-compute --example full_check -- scan --store DIR \
//!     --rpc http://127.0.0.1:18545 [--rpc-ports 18545-18608] \
//!     --beacon http://127.0.0.1:15052,https://beacon.example [--workers 96]
//!
//! # Day N through the node's own EthSource (its store at DATA/eth/store:
//! # start, poll, cycle_input with OWN_NODE's cross-check and the floors)
//! # and DualCompute; the input written in the daily job's format and
//! # compared with a recorded one:
//! cargo run --release -p node-compute --example full_check -- day --data DATA --day N \
//!     --rpc http://127.0.0.1:18545 [--rpc-ports A-B] --beacon OWN,OTHER[,...] \
//!     [--archive URL,...] --out DIR [--compare canonical-input.jsonl.gz]
//! ```
//!
//! `--rpc-ports A-B` spreads the calls over local ports A..=B of the same
//! host, round robin: one port per SSM port forward to the node, each of
//! which carries well under a megabyte a second. A port that refuses a
//! connection is skipped for a minute. The transport carries bytes only;
//! every answer is checked above it (the eth crate).
//!
//! Nothing here is read from configuration that could make a check pass:
//! the checkpoint is confirmed by at least two beacon servers, the light
//! client follows it to finality, and every header is linked to that.

#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

use eth::anchor::{check_checkpoint, now_unix, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::contracts::HISTORY_START;
use eth::{CheckpointConfig, Endpoint, FinalizedAnchor, HttpReply, HttpTransport, RetryPolicy, RpcClient, Transport};
use eth::{Progress, ScanConfig, Scanner, SegmentSink, Store};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn args() -> Vec<String> {
    std::env::args().collect()
}

fn opt(name: &str) -> Option<String> {
    let a = args();
    a.iter().position(|x| x == name).and_then(|i| a.get(i + 1)).cloned()
}

fn num(name: &str, default: u64) -> u64 {
    opt(name).map_or(default, |v| v.parse().unwrap_or_else(|_| panic!("{name} takes a number")))
}

fn stamp() -> String {
    let s = now_unix();
    let (h, m, sec) = ((s / 3600) % 24, (s / 60) % 60, s % 60);
    format!("{h:02}:{m:02}:{sec:02}Z")
}

macro_rules! say {
    ($($t:tt)*) => {{
        eprintln!("[{}] {}", stamp(), format!($($t)*));
    }};
}

/// POSTs to `base` go to `base`'s host on one of `ports`, round robin; a
/// port that fails to connect is skipped for a minute and the call moves to
/// the next. They ask for zstd (about 15% below gzip on receipts, and cheap
/// for the server) and decode it here, at most `max_body` bytes. Everything
/// else passes through to the eth crate's transport.
struct Spread {
    inner: HttpTransport,
    agent: ureq::Agent,
    base: String,
    urls: Vec<String>,
    next: AtomicUsize,
    dead_until: Mutex<Vec<Option<Instant>>>,
    failures: AtomicU64,
    wire_bytes: AtomicU64,
}

impl Spread {
    fn new(base: &str, ports: &[u16]) -> Self {
        let host = base.trim_end_matches('/').rsplit_once(':').map_or(base, |(h, _)| h).to_string();
        let urls: Vec<String> = ports.iter().map(|p| format!("{host}:{p}")).collect();
        let n = urls.len();
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_idle_connections_per_host(64)
            .timeout_connect(Some(Duration::from_secs(15)))
            .build();
        Spread {
            inner: HttpTransport::new(),
            agent: ureq::Agent::new_with_config(config),
            base: base.trim_end_matches('/').to_string(),
            urls,
            next: AtomicUsize::new(0),
            dead_until: Mutex::new(vec![None; n]),
            failures: AtomicU64::new(0),
            wire_bytes: AtomicU64::new(0),
        }
    }

    fn post_zstd(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        let mut reply = self
            .agent
            .post(url)
            .config()
            .timeout_global(Some(timeout))
            .build()
            .header("Content-Type", "application/json")
            .header("Accept", "application/json")
            .header("Accept-Encoding", "zstd, gzip")
            .send(body)
            .map_err(|e| e.to_string())?;
        let status = reply.status().as_u16();
        let encoding =
            reply.headers().get("content-encoding").and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        let raw = reply
            .body_mut()
            .with_config()
            .limit(max_body)
            .read_to_vec()
            .map_err(|e| format!("reading the body (at most {max_body} bytes): {e}"))?;
        self.wire_bytes.fetch_add(raw.len() as u64, Ordering::Relaxed);
        if encoding != "zstd" {
            return Ok(HttpReply { status, body: raw, retry_after: None });
        }
        use std::io::Read;
        let mut out = Vec::new();
        zstd::stream::read::Decoder::new(raw.as_slice())
            .map_err(|e| format!("zstd: {e}"))?
            .take(max_body.saturating_add(1))
            .read_to_end(&mut out)
            .map_err(|e| format!("zstd: {e}"))?;
        if out.len() as u64 > max_body {
            return Err(format!("a body over {max_body} bytes"));
        }
        Ok(HttpReply { status, body: out, retry_after: None })
    }

    fn pick(&self) -> usize {
        let n = self.urls.len();
        let now = Instant::now();
        let dead = self.dead_until.lock().map(|d| d.clone()).unwrap_or_default();
        for _ in 0..n {
            let i = self.next.fetch_add(1, Ordering::Relaxed) % n;
            if dead.get(i).copied().flatten().is_none_or(|t| t <= now) {
                return i;
            }
        }
        self.next.fetch_add(1, Ordering::Relaxed) % n
    }
}

impl Transport for Spread {
    fn post_json(&self, url: &str, body: &[u8], timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        if url.trim_end_matches('/') != self.base || self.urls.is_empty() {
            return self.inner.post_json(url, body, timeout, max_body);
        }
        let mut last = String::new();
        for _ in 0..self.urls.len().min(8) {
            let i = self.pick();
            match self.post_zstd(&self.urls[i], body, timeout, max_body) {
                Ok(r) => return Ok(r),
                Err(e) => {
                    self.failures.fetch_add(1, Ordering::Relaxed);
                    if let Ok(mut d) = self.dead_until.lock() {
                        d[i] = Some(Instant::now() + Duration::from_secs(60));
                    }
                    last = format!("{}: {e}", self.urls[i]);
                }
            }
        }
        Err(last)
    }

    fn get_json(&self, url: &str, timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.inner.get_json(url, timeout, max_body)
    }
}

fn ports(spec: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in spec.split(',').filter(|p| !p.is_empty()) {
        match part.split_once('-') {
            Some((a, b)) => {
                let (a, b): (u16, u16) = (a.parse().expect("a port"), b.parse().expect("a port"));
                out.extend(a..=b);
            }
            None => out.push(part.parse().expect("a port")),
        }
    }
    out
}

fn beacon_client(transport: Arc<dyn Transport>) -> BeaconClient {
    let list = opt("--beacon").expect("--beacon URL[,URL...]: the own consensus client first, then others to confirm");
    let eps = list
        .split(',')
        .filter(|u| !u.is_empty())
        .enumerate()
        .map(|(i, u)| BeaconEndpoint::new(if i == 0 { "own-beacon".to_string() } else { format!("beacon{i}") }, u))
        .collect();
    BeaconClient::new(transport, eps).expect("beacon endpoints")
}

/// The light client from a checkpoint the beacon servers confirm (two at
/// least) to the latest finality.
fn anchor(beacon: &BeaconClient) -> FinalizedAnchor {
    let root = match opt("--checkpoint") {
        Some(hex) => lightclient::json::hex_bytes::<32>(hex.trim()).expect("--checkpoint is a 32-byte hex root"),
        None => {
            let text = beacon.finality_update(0).expect("a finality update from the first beacon server");
            let u = lightclient::json::parse_finality_update(&text, &lightclient::ForkSchedule::mainnet())
                .expect("a finality update that decodes");
            u.finalized_header.beacon.hash_tree_root()
        }
    };
    let cfg = CheckpointConfig { root, min_confirmations: 2 };
    let check = check_checkpoint(beacon, &cfg).expect("the checkpoint is confirmed by two beacon servers");
    say!("checkpoint 0x{} confirmed by {} beacon servers", eth::beacon::hex(&cfg.root), check.confirmed);
    for c in &check.conflicts {
        say!("  CONFLICT: {c}");
    }
    let now = now_unix();
    let mut lc = LightClientAnchor::bootstrap(beacon, &cfg, now).expect("bootstrap");
    let a = lc.sync(beacon, now).expect("light-client sync");
    if let eth::AnchorSource::LightClient { beacon_slot, .. } = a.source() {
        say!("anchor: block {} {} (finalized beacon slot {beacon_slot})", a.number(), a.hash());
    }
    a
}

fn rpc_client(transport: Arc<dyn Transport>, base: &str, rate: f64, batch: usize) -> RpcClient {
    RpcClient::new(
        transport,
        vec![Endpoint::new("own-node", base)
            .with_rate(rate)
            .with_batch(batch)
            .with_timeout(Duration::from_secs(num("--timeout", 60)))
            .with_header_method()],
        RetryPolicy { attempts: 6, ..RetryPolicy::default() },
    )
    .expect("an endpoint")
}

fn scan() {
    let store_dir = PathBuf::from(opt("--store").expect("--store DIR"));
    let base = opt("--rpc").expect("--rpc URL");
    let spread = Arc::new(Spread::new(&base, &opt("--rpc-ports").map(|p| ports(&p)).unwrap_or_default()));
    let transport: Arc<dyn Transport> = spread.clone();
    let beacon = beacon_client(transport.clone());
    let rpc = rpc_client(transport, &base, 1_000_000.0, num("--batch", 500) as usize);
    let started = Instant::now();
    let anchor = anchor(&beacon);
    let mut store = Store::open(&store_dir).expect("the store");
    let from = opt("--from")
        .map(|v| v.parse::<u64>().expect("--from N"))
        .unwrap_or_else(|| store.last_commit().map_or(HISTORY_START, |c| c.to() + 1));
    let to = opt("--to").map_or(anchor.number(), |v| v.parse::<u64>().expect("--to N").min(anchor.number()));
    if from > to {
        say!("nothing to scan: the store ends at {}, the anchor is {}", from - 1, anchor.number());
        return;
    }
    let mut cfg = ScanConfig::mainnet();
    cfg.workers = num("--workers", 64) as usize;
    cfg.header_batch = num("--header-batch", 500) as usize;
    cfg.receipts_batch = num("--receipts-batch", 4) as usize;
    cfg.segment_blocks = num("--segment", 10_000);
    cfg.keep_headers = num("--keep-headers", 50_000);
    cfg.link_checkpoint_every = num("--link-every", 500_000);
    say!(
        "scan {from}-{to} ({} blocks) into {}: {} workers, {} ports, headers by {}, receipts by {}, segments of {}",
        to - from + 1,
        store_dir.display(),
        cfg.workers,
        spread.urls.len().max(1),
        cfg.header_batch,
        cfg.receipts_batch,
        cfg.segment_blocks
    );
    let total = (to - from + 1) as f64;
    let scan_started = Instant::now();
    let done = AtomicU64::new(0);
    let last_link = AtomicU64::new(0);
    let link_done_at = Mutex::new(None::<Instant>);
    let rpc_ref = &rpc;
    let spread_ref = &spread;
    let progress = |p: Progress| match p {
        Progress::Linked { headers, down_to } => {
            if headers - last_link.load(Ordering::Relaxed) >= 250_000 || down_to <= from {
                last_link.store(headers, Ordering::Relaxed);
                let s = rpc_ref.stats();
                say!(
                    "linked {headers} headers, down to {down_to} ({:.0} s, {:.0} headers/s, {:.2} GB received)",
                    scan_started.elapsed().as_secs_f64(),
                    headers as f64 / scan_started.elapsed().as_secs_f64().max(1e-9),
                    s.bytes as f64 / 1e9
                );
            }
        }
        Progress::Fetched { .. } | Progress::Checked { .. } => {}
        Progress::Resumed { low } => say!("the walk resumed from its checkpoint: linked down to {low} before"),
        Progress::Committed { to: seg_to, stats, .. } => {
            let mut t0 = link_done_at.lock().expect("lock");
            let since = *t0.get_or_insert_with(Instant::now);
            let n = done.fetch_add(stats.blocks, Ordering::Relaxed) + stats.blocks;
            let el = since.elapsed().as_secs_f64().max(1e-9);
            let rate = n as f64 / el;
            let s = rpc_ref.stats();
            say!(
                "checked through {seg_to}: {n} of {total:.0} blocks ({:.2}%), {rate:.0} blocks/s, ETA {:.1} h; segment: {} skipped by bloom, {} receipts, {} with logs, {} logs; {:.1} GB decoded, {:.1} GB on the wire, {} requests, {} retries",
                100.0 * n as f64 / total,
                (total - n as f64) / rate / 3600.0,
                stats.bloom_skipped,
                stats.receipt_blocks,
                stats.tx_blocks,
                stats.logs,
                s.bytes as f64 / 1e9,
                spread_ref.wire_bytes.load(Ordering::Relaxed) as f64 / 1e9,
                s.requests,
                s.retries
            );
        }
    };
    let scanner = Scanner::new(&rpc, cfg).expect("scanner").with_progress(&progress);
    match scanner.scan(&mut store, &anchor, from, to) {
        Ok(report) => {
            let s = report.stats;
            let r = rpc.stats();
            say!(
                "DONE {from}-{to}: {} blocks in {:.0} s ({:.1} blocks/s), {} skipped by bloom ({:.1}%), {} receipt lists, {} blocks with logs, {} logs, {} headers fetched, resumed {}",
                s.blocks,
                report.elapsed.as_secs_f64(),
                report.blocks_per_second(),
                s.bloom_skipped,
                100.0 * report.bloom_skip_rate(),
                s.receipt_blocks,
                s.tx_blocks,
                s.logs,
                report.headers_fetched,
                report.resumed
            );
            say!(
                "traffic: {} requests, {} calls, {:.2} GB decoded JSON, {:.2} GB on the wire, {} retries, {} port failures; receipts {:.2} GB JSON, {:.2} GB RLP",
                r.requests,
                r.calls,
                r.bytes as f64 / 1e9,
                spread.wire_bytes.load(Ordering::Relaxed) as f64 / 1e9,
                r.retries,
                spread.failures.load(Ordering::Relaxed),
                s.receipt_json_bytes as f64 / 1e9,
                s.receipt_rlp_bytes as f64 / 1e9
            );
            for (m, (calls, bytes)) in &r.per_method {
                say!("  {m}: {calls} calls, {:.2} GB", *bytes as f64 / 1e9);
            }
            say!(
                "store: {} commits, {} logs, blocks {:?}-{}, total {:.0} s",
                store.commits().len(),
                store.log_count(),
                store.first_block(),
                store.last_commit().map_or(0, |c| c.to()),
                started.elapsed().as_secs_f64()
            );
        }
        Err(e) => {
            say!("FAILED: {e}");
            std::process::exit(1);
        }
    }
}

/// Day N through the node's own data source and compute: `EthSource` on a
/// data directory whose `eth/store` the scan filled (start: the light
/// client; poll: the blocks since the scan, checked, and the own node's
/// cross-check; cycle_input: the FullCheck input with its floors), then
/// `DualCompute` under mainnet's NETWORK_ID and the gate.
fn day() {
    use node_api::ports::{Compute, ComputeContext, ComputeOutcome, DataSource};
    let data = PathBuf::from(opt("--data").expect("--data DIR (the scan's store at DIR/eth/store)"));
    let day = num("--day", 0) as u32;
    let out = PathBuf::from(opt("--out").expect("--out DIR"));
    std::fs::create_dir_all(&out).expect("--out");
    let base = opt("--rpc").expect("--rpc URL: the own execution client");
    let spread = Arc::new(Spread::new(&base, &opt("--rpc-ports").map(|p| ports(&p)).unwrap_or_default()));
    let beacons = opt("--beacon").expect("--beacon URL[,URL...]: the own consensus client first");
    let mut beacons = beacons.split(',').filter(|u| !u.is_empty());
    let own_beacon = beacons.next().expect("the own consensus client");
    let others: Vec<String> = beacons.enumerate().map(|(i, u)| format!("\"beacon{i}={u}\"")).collect();
    let archive: Vec<String> = opt("--archive")
        .unwrap_or_default()
        .split(',')
        .filter(|u| !u.is_empty())
        .enumerate()
        .map(|(i, u)| format!("\"archive{i}={u}\""))
        .collect();
    let toml = format!(
        "[ethereum]\nbeacon = [{}]\narchive = [{}]\nworkers = {}\n[ethereum.own_node]\nexecution = \"{base}\"\nbeacon = \"{own_beacon}\"\n[ethereum.history]\nmode = \"full\"\n",
        others.join(", "),
        archive.join(", "),
        num("--workers", 64)
    );
    let config = node_api::Config::parse(&toml).expect("config").validate().expect("a valid config");
    let source = node_compute::EthSource::new(node_compute::EthParams {
        config,
        data: node_api::DataDir::new(&data),
        clock: Arc::new(node_api::SystemClock::new()),
        transport: spread,
    });
    let started = Instant::now();
    let t = Instant::now();
    source.start().expect("start");
    let start_s = t.elapsed().as_secs_f64();
    let t = Instant::now();
    let status = source.poll(now_unix()).expect("poll");
    let poll_s = t.elapsed().as_secs_f64();
    say!(
        "EthSource: started in {start_s:.1} s, polled in {poll_s:.1} s: anchor {:?}, history {:?}, class {:?}",
        status.anchor.map(|a| a.0),
        status.history,
        status.class
    );
    for s in &status.servers {
        if let Some(e) = &s.last_error {
            say!("  {} ({}): {e}", s.name, s.role);
        }
    }
    let t = Instant::now();
    let prepared = source.cycle_input(day).expect("the cycle's input");
    let input_s = t.elapsed().as_secs_f64();
    say!(
        "cycle {day}: {:?}, class {:?} \"{}\", B_N {} (B_(N-1) {:?}), finalized here at {}, in {input_s:.1} s",
        prepared.kind,
        prepared.source.class,
        prepared.source.source_text,
        prepared.cutoff.number,
        prepared.previous_cutoff.map(|c| c.number),
        prepared.finalized_unix
    );
    let node_compute::CycleData::FullCheck(input) = prepared.input.as_ref() else {
        panic!("a full check gives a FullCheck input, not {}", prepared.input.label());
    };
    let mode = node_compute::recorded::mode_label(input.mode());
    let header = node_compute::recorded::header_of(input, mode);
    let path = out.join("canonical-input.jsonl.gz");
    let written = node_compute::recorded::write(&path, &header, input.raw_logs()).expect("written");
    say!(
        "wrote {} ({mode}, {} logs): content sha256 {}, {} bytes",
        path.display(),
        input.raw_logs().len(),
        written.content_sha256,
        written.content_bytes
    );
    let mut report = serde_json::json!({
        "day": day,
        "mode": mode,
        "kind": format!("{:?}", prepared.kind),
        "class": format!("{:?}", prepared.source.class),
        "source_text": prepared.source.source_text,
        "anchor": prepared.source.anchor_number,
        "cutoff": prepared.cutoff.number,
        "floors": format!("{:?}", input.floors().entries()),
        "logs": input.raw_logs().len(),
        "history": {"root": format!("{:#x}", input.history().root), "count": input.history().count},
        "canonical_input": {"content_sha256": written.content_sha256, "content_bytes": written.content_bytes, "sha256": written.file_sha256},
        "timings_s": {"start": start_s, "poll": poll_s, "cycle_input": input_s},
    });
    if let Some(other) = opt("--compare") {
        let rec = node_compute::recorded::read(&PathBuf::from(&other)).expect("the recorded canonical input");
        let c = node_compute::recorded::compare((&header, input.raw_logs()), (&rec.header, &rec.logs));
        println!("compared with {other} ({:?}):\n{c}", rec.header.get("mode"));
        println!("byte-identical apart from the mode label: {}", c.equal_but_mode());
        report["comparison"] = serde_json::json!({
            "with_mode": rec.header.get("mode"),
            "with_content_sha256": rec.content_sha256,
            "logs": [c.logs.0, c.logs.1],
            "log_lines_identical": c.logs_identical,
            "first_difference": c.first_difference,
            "log_lines_sha256": [c.logs_sha256.0, c.logs_sha256.1],
            "header_keys_differing": c.header_differences,
            "equal_but_mode": c.equal_but_mode(),
        });
    }
    let ctx = ComputeContext {
        network: node_api::NetworkParams::mainnet(),
        faults: node_api::DevnetFaults::default(),
        python: None,
    };
    let t = Instant::now();
    match node_compute::DualCompute.compute(&prepared, &ctx) {
        ComputeOutcome::Computed(c) => {
            let hex = |b: &[u8; 32]| format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
            let signable = match &c.signable {
                Ok(r) => format!("SIGNABLE ({:?}): vote digest {}", r.source_class(), hex(&r.vote_digest())),
                Err(e) => format!("not signable: {e:?}"),
            };
            say!(
                "dual run {:?} in {:?} ms (core, B, Python); cycleRoot {}; {signable}",
                c.cycle.dual_run.outcome,
                c.cycle.dual_run.millis,
                hex(&c.cycle.cycle_root)
            );
            report["dual_run"] = serde_json::json!({
                "outcome": format!("{:?}", c.cycle.dual_run.outcome),
                "millis": c.cycle.dual_run.millis,
                "differences": c.cycle.dual_run.differences,
                "cycleRoot": hex(&c.cycle.cycle_root),
                "walletRoot": hex(&c.cycle.header.wallet_root),
                "tokenRoot": hex(&c.cycle.header.token_root),
                "totalTDH": c.cycle.header.total_tdh,
                "walletCount": c.cycle.header.wallet_count,
                "identityCount": c.cycle.header.identity_count,
                "signable": c.signable.is_ok(),
                "vote_class": c.signable.as_ref().ok().map(|r| format!("{:?}", r.source_class())),
                "compute_s": t.elapsed().as_secs_f64(),
            });
        }
        ComputeOutcome::NoResult(r, why) => {
            say!("no result: {r:?} {why}");
            report["dual_run"] = serde_json::json!({"no_result": why});
        }
    }
    report["timings_s"]["total"] = serde_json::json!(started.elapsed().as_secs_f64());
    let text = serde_json::to_string_pretty(&report).expect("json") + "\n";
    std::fs::write(out.join("full-check-day.json"), text).expect("the report");
    say!("wrote {}", out.join("full-check-day.json").display());
}

fn main() {
    match args().get(1).map(String::as_str) {
        Some("scan") => scan(),
        Some("day") => day(),
        _ => {
            eprintln!("usage: full_check scan|day ... (see the source's documentation)");
            std::process::exit(2);
        }
    }
}
