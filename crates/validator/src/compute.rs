//! `validator compute`: one cycle's TDH v1.4 from Ethereum, with its roots,
//! in the development mode (P53 M2, VA21).
//!
//! 1. The node's own Altair light client runs from a checkpoint to the
//!    latest finalized execution block (the anchor).
//! 2. B_(N-1) and B_N are found and linked to the anchor: every header from
//!    B_(N-1) up is hash-linked, so the cutoff and stateRoot(B_N) are
//!    authenticated.
//! 3. At the same time, the history of A_N from its first deployment
//!    through B_N comes from `eth_getLogs` on trust into a store that
//!    resumes the next day. This is the UNCHECKED part: until a node of our
//!    own serves receipts from genesis (P54), no public server makes the
//!    full check affordable (the eth crate's README).
//! 4. The floors of the read set are proven at B_N against stateRoot(B_N).
//! 5. tdh-core computes the cycle; `commit` builds the export, the cycle
//!    root, `walletRoot` and `tokenRoot`; the canonical input gives
//!    `historyRoot`, `logsRoot` and `floorsHash`.
//!
//! The input's type is `CanonicalInput<UncheckedHistory>`, which has no way
//! to a signature. Every file the run writes says `"mode":"UNCHECKED"`.

use crate::config::{ServerSpec, Servers};
use crate::output::{self, Level};
use eth::anchor::{check_checkpoint, now_unix, BeaconNetwork, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::canonical::prepare_unchecked;
use eth::contracts::{address_set, HISTORY_START};
use eth::floors::read_floors_at;
use eth::history::{ingest_unchecked, UncheckedReport};
use eth::store::{Boundary, FloorEntry};
use eth::{CheckpointConfig, Endpoint, FinalizedAnchor, HistoryMode, HttpTransport, RetryPolicy, RpcClient};
use eth::{ScanConfig, Scanner, SegmentSink, Store};
use ethverify::Schedule;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tdh_core::snapshot::CycleOutput;

/// Whether tdh-core nets each token's transfers within one transaction
/// (the network D131, P26 §7.1): a token that leaves a wallet and comes back
/// in one transaction keeps its age. tdh-core nets since the uniform
/// netting of draft A; the test
/// `transaction_netting_is_what_tdh_core_does` fails if this ever disagrees
/// with it, so the summary's `transaction_netting` never claims the wrong
/// rule. The daily comparison reads it: DEV-2's same-transaction cases were
/// known differences from 6529.io only while neither implementation netted.
pub const TRANSACTION_NETTING: bool = true;

/// Why a run stopped.
#[derive(Debug)]
pub enum RunError {
    /// Ethereum has not got there yet: B_N + 1 is not finalized. Try later.
    Waiting(String),
    /// Anything else: a server, a check, the disk.
    Failed(String),
}

impl From<eth::Error> for RunError {
    fn from(e: eth::Error) -> Self {
        match e {
            eth::Error::Waiting(m) => RunError::Waiting(m),
            other => RunError::Failed(other.to_string()),
        }
    }
}

impl From<String> for RunError {
    fn from(e: String) -> Self {
        RunError::Failed(e)
    }
}

impl From<std::io::Error> for RunError {
    fn from(e: std::io::Error) -> Self {
        RunError::Failed(format!("I/O: {e}"))
    }
}

/// What `validator compute` was asked to do.
#[derive(Clone, Debug)]
pub struct ComputeArgs {
    /// The cycle day N (t_N = 86,400 N).
    pub day: u64,
    /// Where the day's files go.
    pub out: PathBuf,
    /// The history store, kept between days.
    pub store: PathBuf,
    pub servers: Servers,
    /// A trusted beacon block root; without one, the development mode takes
    /// the first beacon server's finalized root, confirmed by the others.
    pub checkpoint: Option<[u8; 32]>,
    /// Header-walk workers.
    pub workers: usize,
    /// Calls a second to each execution server.
    pub rpc_rate: f64,
    /// The code commit the binary was built from, for provenance.
    pub code_commit: String,
    /// Overwrite an existing run in `out`.
    pub force: bool,
    /// Every remote server through the built-in Tor client (`--tor on`);
    /// loopback and private addresses stay direct. Tor's state lives in
    /// `tor/` beside the store.
    pub tor: bool,
    /// Also write the day's TDH wallet list, its leaves with the day's
    /// cutoff block, here: chain_block::genesis::forms's wallet list file,
    /// which `chain-schedule genesis-release` reads. Written after every
    /// day file, from the export as computed; it changes no day file.
    pub wallet_list: Option<PathBuf>,
}

/// The transport of a run: direct, or every remote call through Tor
/// (node-outbound's route policy and `TorHttp`, as `validator run` uses
/// at home). With Tor, the runtime that drives it is returned too; it
/// must live as long as the transport.
fn transport(args: &ComputeArgs) -> Result<(Arc<dyn eth::Transport>, Option<tokio::runtime::Runtime>), RunError> {
    if !args.tor {
        return Ok((Arc::new(HttpTransport::new()), None));
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .thread_name("compute-tor")
        .build()
        .map_err(|e| format!("the Tor runtime: {e}"))?;
    let dir = args.store.parent().map_or_else(|| PathBuf::from("tor"), |p| p.join("tor"));
    let mut settings = p2p::tor::TorSettings::in_dir(&dir);
    if let Some(data) = args.store.parent().filter(|p| !p.as_os_str().is_empty()) {
        settings = settings.checked_from(data);
    }
    let tor = {
        let _g = rt.enter();
        p2p::tor::Tor::new(&settings).map_err(|e| crate::run::tor_failed(&e))?
    };
    let t = Instant::now();
    rt.block_on(async { tokio::time::timeout(Duration::from_secs(600), tor.bootstrap()).await })
        .map_err(|_| "Tor did not connect within 10 minutes".to_string())?
        .map_err(|e| format!("Tor did not connect: {e}"))?;
    eprintln!(
        "[UNCHECKED] Tor connected in {:.1} s; every remote server is reached through it",
        t.elapsed().as_secs_f64()
    );
    let http = node_outbound::TorHttp::new(tor, node_outbound::TorHttpSettings::default());
    let policy = node_outbound::RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
    Ok((Arc::new(node_outbound::OutboundTransport::new(policy, Some(http))), Some(rt)))
}

/// The history mode as every output labels it.
pub fn mode_label(m: HistoryMode) -> &'static str {
    match m {
        HistoryMode::UncheckedHistory => "UNCHECKED",
        HistoryMode::FullCheck => "CHECKED",
        HistoryMode::ProofAnchored => "PROOF_ANCHORED",
    }
}

fn endpoints(list: &[ServerSpec], rate: f64, batch: usize, timeout_s: u64) -> Vec<Endpoint> {
    list.iter()
        .map(|s| {
            Endpoint::new(&s.name, &s.url)
                .with_rate(rate)
                .with_batch(batch)
                .with_timeout(Duration::from_secs(timeout_s))
        })
        .collect()
}

/// Step timings, in order.
#[derive(Default)]
struct Timings(Vec<(&'static str, f64)>);

impl Timings {
    fn add(&mut self, step: &'static str, since: Instant) -> f64 {
        let s = since.elapsed().as_secs_f64();
        self.0.push((step, (s * 1000.0).round() / 1000.0));
        eprintln!("[UNCHECKED] {step}: {s:.1} s");
        s
    }

    fn json(&self) -> Value {
        Value::Object(self.0.iter().map(|(k, v)| (k.to_string(), json!(v))).collect())
    }
}

/// The light client from the checkpoint to the latest finality, on
/// mainnet's forks up to the fork horizon `horizon`.
fn light_client_anchor(
    beacon: &BeaconClient,
    configured: Option<[u8; 32]>,
    horizon: u64,
) -> Result<(FinalizedAnchor, Value), RunError> {
    let net = BeaconNetwork::mainnet_until(horizon);
    let (root, source) = match configured {
        Some(r) => (r, "configured"),
        None => {
            let text = beacon.finality_update(0)?;
            let u = lightclient::json::parse_finality_update(&text, &net.forks)
                .map_err(|e| format!("the first beacon server's finality update: {e:?}"))?;
            eprintln!("[UNCHECKED] checkpoint: none configured; the first beacon server's finalized root, which the others must confirm (development only)");
            (
                u.finalized_header.beacon.hash_tree_root(),
                "first beacon server, confirmed by the others (development only)",
            )
        }
    };
    let cfg = CheckpointConfig { root, min_confirmations: 2 };
    let check = check_checkpoint(beacon, &cfg)?;
    for c in &check.conflicts {
        eprintln!("[UNCHECKED] checkpoint CONFLICT: {c}");
    }
    let now = now_unix();
    let mut lc = LightClientAnchor::bootstrap_on(&net, beacon, &cfg, now)?;
    let anchor = lc.sync(beacon, now)?;
    let (slot, beacon_root) = match anchor.source() {
        eth::AnchorSource::LightClient { beacon_slot, beacon_root } => (Some(beacon_slot), Some(beacon_root)),
        _ => (None, None),
    };
    eprintln!("[UNCHECKED] anchor: block {} {} (finalized beacon slot {slot:?})", anchor.number(), anchor.hash());
    let info = json!({
        "checkpoint": output::hex0x(&root),
        "checkpoint_source": source,
        "checkpoint_confirmations": check.confirmed,
        "checkpoint_conflicts": check.conflicts.len(),
        "block": anchor.number(),
        "hash": output::hex0x(&anchor.hash().0),
        "beacon_slot": slot,
        "beacon_root": beacon_root.map(|r| output::hex0x(&r)),
    });
    Ok((anchor, info))
}

/// Takes the history into `store` through `to`, resuming after its last
/// commit.
fn ingest(history: &RpcClient, store: &mut Store, to: u64) -> Result<Option<UncheckedReport>, eth::Error> {
    let from = store.last_commit().map_or(HISTORY_START, |c| c.to() + 1);
    if from > to {
        return Ok(None);
    }
    let mut last = Instant::now();
    let report =
        ingest_unchecked(history, store, &Schedule::mainnet(), &address_set(), from, to, 250_000, |block, logs| {
            if last.elapsed() > Duration::from_secs(30) {
                eprintln!("[UNCHECKED]   eth_getLogs through block {block}: {logs} logs in the open segment");
                last = Instant::now();
            }
        })?;
    eprintln!(
        "[UNCHECKED] history {from}-{to} from eth_getLogs: {} logs, {} requests, {} splits, {:.0} s",
        report.logs,
        report.requests,
        report.splits,
        report.elapsed.as_secs_f64()
    );
    Ok(Some(report))
}

fn boundary_json(b: &Boundary) -> Value {
    json!({
        "day": b.day(),
        "block": b.number(),
        "hash": output::hex0x(&b.hash().0),
        "timestamp": b.timestamp(),
        "next_hash": output::hex0x(&b.next_hash().0),
        "next_timestamp": b.next_timestamp(),
    })
}

fn sha256_hex(data: &[u8]) -> String {
    output::hex0x(&Sha256::digest(data)).trim_start_matches("0x").to_string()
}

/// Writes `bytes` to `dir/name` through a temporary file and a rename.
fn write_atomic(dir: &Path, name: &str, bytes: &[u8]) -> Result<(), RunError> {
    let tmp = dir.join(format!("{name}.tmp"));
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, dir.join(name))?;
    Ok(())
}

/// A writer that hashes what passes through it.
struct Hashing<W: Write> {
    inner: W,
    hash: Sha256,
    bytes: u64,
}

impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.hash.update(&buf[..n]);
        self.bytes += n as u64;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

/// Writes the canonical input; returns the SHA-256 and length of the
/// uncompressed text and the SHA-256 of the file.
pub fn write_canonical_input(
    dir: &Path,
    name: &str,
    header: &Value,
    logs: &[eth::IngestedLog],
) -> Result<Value, RunError> {
    let tmp = dir.join(format!("{name}.tmp"));
    let file = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
    let gz = flate2::GzBuilder::new().mtime(0).write(file, flate2::Compression::new(6));
    // Whole lines into a large buffer: the encoder pays per write call.
    let mut w = Hashing { inner: std::io::BufWriter::with_capacity(1 << 20, gz), hash: Sha256::new(), bytes: 0 };
    let mut line = serde_json::to_string(header).map_err(|e| e.to_string())?;
    line.push('\n');
    w.write_all(line.as_bytes())?;
    for l in logs {
        let mut line = output::log_line(l);
        line.push('\n');
        w.write_all(line.as_bytes())?;
    }
    let content_sha256 = output::hex0x(&w.hash.finalize_reset()).trim_start_matches("0x").to_string();
    let content_bytes = w.bytes;
    let gz = w.inner.into_inner().map_err(|e| RunError::Failed(format!("I/O: {}", e.error())))?;
    let mut file = gz.finish()?;
    file.flush()?;
    drop(file);
    std::fs::rename(&tmp, dir.join(name))?;
    let file_sha256 = sha256_hex(&std::fs::read(dir.join(name))?);
    Ok(json!({
        "content_sha256": content_sha256,
        "content_bytes": content_bytes,
        "sha256": file_sha256,
        "logs": logs.len(),
    }))
}

/// Writes a record file; returns its SHA-256 and record count.
fn write_records(dir: &Path, name: &str, header: String, lines: Vec<String>) -> Result<Value, RunError> {
    let mut text = String::with_capacity(lines.iter().map(|l| l.len() + 1).sum::<usize>() + header.len() + 1);
    text.push_str(&header);
    text.push('\n');
    for l in &lines {
        text.push_str(l);
        text.push('\n');
    }
    write_atomic(dir, name, text.as_bytes())?;
    Ok(json!({"sha256": sha256_hex(text.as_bytes()), "records": lines.len()}))
}

/// The canonical input's header line: the cycle, the mode, the cutoffs
/// (`block`, `hash`, `timestamp`, `next_hash`, `next_timestamp`), the
/// floors read at B_N and the history commitment.
pub fn input_header(
    day: u64,
    mode: &str,
    cutoff: Value,
    previous_cutoff: Value,
    floors: &[FloorEntry],
    history: Value,
    logs: usize,
) -> Value {
    let floors: Vec<Value> = floors
        .iter()
        .map(|e| {
            json!({"meme_id": e.meme_id, "has_claim": e.has_claim, "total_max": e.total_max,
                   "instance_id": output::hex0x(&e.instance_id.0)})
        })
        .collect();
    json!({
        "format": output::INPUT_FORMAT,
        "day": day,
        "date": output::date_of_day(day),
        "mode": mode,
        "rule_version": tdh_core::RULE_VERSION,
        "registry_hash": output::hex0x(&tdh_core::registry::Registry::v1_0().registry_hash()),
        "cutoff": cutoff,
        "previous_cutoff": previous_cutoff,
        "floors": floors,
        "history": history,
        "logs": logs,
        "history_start": HISTORY_START,
    })
}

/// Writes `identities.jsonl` and `wallets.jsonl` of a computed cycle;
/// returns each file's SHA-256 and record count.
pub fn write_record_files(dir: &Path, day: u64, mode: &str, out: &CycleOutput) -> Result<(Value, Value), RunError> {
    let rates = &out.eligibility.rates;
    let identity_lines = out
        .identities
        .iter()
        .map(|(k, r)| output::record_line(Level::Identity, k, r, rates))
        .collect::<Result<Vec<_>, _>>()?;
    let wallet_lines = out
        .wallets
        .iter()
        .map(|(a, r)| output::record_line(Level::Wallet, &a.to_string(), r, rates))
        .collect::<Result<Vec<_>, _>>()?;
    let identities = write_records(
        dir,
        "identities.jsonl",
        output::records_header(Level::Identity, day, mode, identity_lines.len()),
        identity_lines,
    )?;
    let wallets = write_records(
        dir,
        "wallets.jsonl",
        output::records_header(Level::Wallet, day, mode, wallet_lines.len()),
        wallet_lines,
    )?;
    Ok((identities, wallets))
}

/// Runs the cycle and writes `summary.json`, `identities.jsonl`,
/// `wallets.jsonl` and `canonical-input.jsonl.gz` into `args.out`. Returns
/// the summary.
///
/// # Errors
///
/// [`RunError::Waiting`] while B_N + 1 is not finalized; [`RunError::Failed`]
/// otherwise.
pub fn run(args: &ComputeArgs) -> Result<Value, RunError> {
    let started = Instant::now();
    let started_at = now_unix();
    let day = args.day;
    if day == 0 {
        return Err(RunError::Failed("day 0 has no previous cutoff".into()));
    }
    std::fs::create_dir_all(&args.out)?;
    if args.out.join("summary.json").exists() && !args.force {
        return Err(RunError::Failed(format!(
            "{} already holds a run; pass --force to replace it",
            args.out.display()
        )));
    }
    let mut timings = Timings::default();
    let t = Instant::now();
    let (transport, _tor_runtime) = transport(args)?;
    if args.tor {
        timings.add("tor", t);
    }
    let beacon = BeaconClient::new(
        transport.clone(),
        args.servers.beacon.iter().map(|s| BeaconEndpoint::new(&s.name, &s.url)).collect(),
    )?;
    let rpc =
        RpcClient::new(transport.clone(), endpoints(&args.servers.rpc, args.rpc_rate, 10, 90), RetryPolicy::default())?;
    let history = RpcClient::new(
        transport.clone(),
        endpoints(&args.servers.history, 4.0, 10, 120),
        RetryPolicy { attempts: 3, ..RetryPolicy::default() },
    )?;
    let archive = RpcClient::new(transport, endpoints(&args.servers.archive, 5.0, 10, 120), RetryPolicy::default())?;
    let schedule = Schedule::mainnet();
    // The fork horizon in force on this release's schedule: the light
    // client's and the scan's.
    let horizon = node::eth_horizon::of_release(now_unix());

    // 1. The anchor.
    let t = Instant::now();
    let (anchor, anchor_info) = light_client_anchor(&beacon, args.checkpoint, horizon)?;
    timings.add("anchor", t);

    // 2 and 3 at once: B_(N-1) and B_N linked to the anchor on one thread
    // (the execution servers), the history from eth_getLogs on this one (the
    // history servers), up to the B_N candidate of a search.
    let mut cfg = ScanConfig::mainnet_until(horizon);
    cfg.workers = args.workers.max(1);
    let scanner = Scanner::new(&rpc, cfg)?;
    let t = Instant::now();
    let candidate = eth::cutoff::cutoff_candidate(&rpc, &schedule, &anchor, day)?;
    timings.add("cutoff_search", t);
    eprintln!("[UNCHECKED] B_N candidate from the search (a hint until linked): {candidate}");
    let mut store = Store::open(&args.store)?;
    let history_start = Instant::now();
    let (linked, first_ingest) = std::thread::scope(|s| {
        let link = s.spawn(|| -> Result<(Boundary, Boundary, ethverify::Header, u64, f64), eth::Error> {
            let t = Instant::now();
            let prev_candidate = eth::cutoff::cutoff_candidate(&rpc, &schedule, &anchor, day - 1)?;
            let found = scanner.link_boundaries(&anchor, prev_candidate)?;
            let n = found.iter().find(|l| l.boundary().day() == day).ok_or_else(|| eth::Error::Unavailable {
                what: format!("day {day}'s boundary under the anchor"),
                attempts: vec![],
            })?;
            let p = found.iter().find(|l| l.boundary().day() == day - 1).ok_or_else(|| eth::Error::Unavailable {
                what: format!("day {}'s boundary under the anchor", day - 1),
                attempts: vec![],
            })?;
            Ok((
                *n.boundary(),
                *p.boundary(),
                n.b_n().clone(),
                anchor.number() - prev_candidate + 1,
                t.elapsed().as_secs_f64(),
            ))
        });
        let h = ingest(&history, &mut store, candidate);
        (link.join(), h)
    });
    let first_ingest = first_ingest?;
    let (cutoff, prev, b_n, headers_linked, link_s) =
        linked.map_err(|_| RunError::Failed("the linking thread panicked".into()))??;
    timings.0.push(("link_headers", (link_s * 1000.0).round() / 1000.0));
    eprintln!(
        "[UNCHECKED] linked {headers_linked} headers from B_(N-1) = {} to the anchor {} in {link_s:.0} s",
        prev.number(),
        anchor.number()
    );
    eprintln!(
        "[UNCHECKED] B_N = {} {} stamped {}; B_N + 1 stamped {}",
        cutoff.number(),
        cutoff.hash(),
        cutoff.timestamp(),
        cutoff.next_timestamp()
    );
    // The search's candidate was a hint: take any blocks it fell short of.
    let second_ingest = ingest(&history, &mut store, cutoff.number())?;
    let logs = store.logs(HISTORY_START, cutoff.number())?;
    timings.add("history_and_link", history_start);
    let mut ingested = UncheckedReport::default();
    for r in [&first_ingest, &second_ingest].into_iter().flatten() {
        ingested.requests += r.requests;
        ingested.splits += r.splits;
        ingested.logs += r.logs;
        ingested.headers += r.headers;
        ingested.elapsed += r.elapsed;
    }
    eprintln!("[UNCHECKED] {} logs of A_N in blocks {HISTORY_START}-{}", logs.len(), cutoff.number());

    // 4. The input and the floors, proven at B_N.
    let t = Instant::now();
    let prepared = prepare_unchecked(logs.clone(), cutoff, Some(prev))?;
    timings.add("decode", t);
    let t = Instant::now();
    let floors = read_floors_at(&archive, &b_n, &prepared)?;
    for e in floors.entries() {
        eprintln!("  floor: Meme {} claim {} totalMax {}", e.meme_id, e.has_claim, e.total_max);
    }
    store.put_floors(&floors)?;
    let input = prepared.finish(floors)?;
    timings.add("floors", t);
    let mode = mode_label(input.mode());

    // 5. TDH v1.4 and the roots.
    let t = Instant::now();
    let out = input.compute()?;
    timings.add("tdh_compute", t);
    let t = Instant::now();
    let reg = input.registry();
    let day32 = u32::try_from(day).map_err(|_| format!("day {day} does not fit uint32"))?;
    // The mainnet chain of the day (D168): chain 1 through cycle 20764,
    // chain 2, with the burn addresses in the export, from 20765.
    let chain = node_api::NetworkParams::mainnet().current(u64::from(day32) * 86_400, false);
    let export = commit::tdh::build_export(&out, reg, chain.sinks())?;
    let rule = commit::tdh::rule_id(tdh_core::RULE_VERSION, &reg.registry_hash());
    let header =
        commit::tdh::CycleHeader::new(day32, rule, (cutoff.number(), cutoff.hash().0, cutoff.timestamp()), &export)?;
    let root = header.root(&chain.network_id);
    let c = input.commitments();
    timings.add("roots", t);

    // The files.
    let t = Instant::now();
    let input_header = input_header(
        day,
        mode,
        boundary_json(&cutoff),
        boundary_json(&prev),
        input.floors().entries(),
        json!({"root": output::hex0x(&c.history.root.0), "count": c.history.count}),
        logs.len(),
    );
    let input_file = write_canonical_input(&args.out, "canonical-input.jsonl.gz", &input_header, &logs)?;
    let (identities_file, wallets_file) = write_record_files(&args.out, day, mode, &out)?;
    timings.add("write", t);
    let (log_count, ignored) = input.log_counts();
    let binary_sha256 = std::env::current_exe().ok().and_then(|p| std::fs::read(p).ok()).map(|b| sha256_hex(&b));
    let finished_at = now_unix();
    timings.0.push(("total", (started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0));
    let rpc_stats = |r: &RpcClient| {
        let s = r.stats();
        json!({"requests": s.requests, "calls": s.calls, "bytes": s.bytes, "retries": s.retries})
    };
    let summary = json!({
        "format": output::SUMMARY_FORMAT,
        "implementation": "rust-tdh-core",
        "day": day,
        "date": output::date_of_day(day),
        "t_n": day * 86_400,
        "mode": mode,
        "signable": false,
        "mode_note": "UNCHECKED: the history of A_N came from eth_getLogs on trust (development mode); the cutoff and the floors were checked against the node's own light client",
        "rule_version": tdh_core::RULE_VERSION,
        "registry_hash": output::hex0x(&reg.registry_hash()),
        "transaction_netting": TRANSACTION_NETTING,
        "cutoff": boundary_json(&cutoff),
        "previous_cutoff": boundary_json(&prev),
        "counts": {
            "identities": out.identities.len(),
            "wallets": out.wallets.len(),
            "logs": log_count,
            "ignored_logs": ignored,
            "transfers": input.input().transfers.len(),
            "eligible_memes": out.eligibility.eligible_memes.len(),
            "eligible_gradients": out.eligibility.eligible.iter().filter(|k| k.0 == tdh_core::types::Collection::Gradients).count(),
            "nextgen_tokens": out.eligibility.eligible.iter().filter(|k| k.0 == tdh_core::types::Collection::NextGen).count(),
            "H": out.eligibility.h.to_string(),
            "floor_read_set": input.floors().entries().len(),
        },
        "totals": {
            "boosted_tdh": out.totals.final_tdh.to_string(),
            "boosted_tdh_excluding_sinks": out.totals.final_excluding_sinks.to_string(),
            "tdh": out.totals.base.to_string(),
            "tdh__raw": out.totals.raw.to_string(),
        },
        "commitments": {
            "cycleRoot": commit::hex32(&root),
            "networkId": commit::hex32(&chain.network_id),
            "tdhRuleId": commit::hex32(&rule),
            "walletRoot": commit::hex32(&header.wallet_root),
            "walletCount": header.wallet_count,
            "identityCount": header.identity_count,
            "totalTDH": header.total_tdh,
            "tokenRoot": commit::hex32(&header.token_root),
            "tokenCount": header.token_count,
            "historyRoot": output::hex0x(&c.history.root.0),
            "historyCount": c.history.count,
            "prevHistoryRoot": c.prev_history.map(|h| output::hex0x(&h.root.0)),
            "prevHistoryCount": c.prev_history.map(|h| h.count),
            "logsRoot": c.logs.map(|l| output::hex0x(&l.root.0)),
            "logCount": c.logs.map(|l| l.count),
            "floorsHash": output::hex0x(&c.floors_hash.0),
        },
        "files": {
            "identities.jsonl": identities_file,
            "wallets.jsonl": wallets_file,
            "canonical-input.jsonl.gz": input_file,
        },
        "provenance": {
            "code_commit": args.code_commit,
            "binary_sha256": binary_sha256,
            "crate_version": env!("CARGO_PKG_VERSION"),
            "mode": mode,
            "anchor": anchor_info,
            "servers": if args.tor {
                let mut p = args.servers.provenance();
                p["through"] = json!("tor");
                p
            } else {
                args.servers.provenance()
            },
            "history_ingest": {
                "store": "kept between days; resumed after its last commit",
                "eth_getLogs_requests": ingested.requests,
                "splits": ingested.splits,
                "new_logs": ingested.logs,
                "headers": ingested.headers,
            },
            "headers_linked": headers_linked,
            "rpc_stats": {"rpc": rpc_stats(&rpc), "history": rpc_stats(&history), "archive": rpc_stats(&archive)},
            "started_at_unix": started_at,
            "finished_at_unix": finished_at,
        },
        "timings_s": timings.json(),
    });
    let text = serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())? + "\n";
    write_atomic(&args.out, "summary.json", text.as_bytes())?;
    // The wallet list last, from the export the day's files came from: no
    // day file and no signed byte depends on it.
    if let Some(path) = &args.wallet_list {
        let list = wallet_list_json(day32, cutoff.number(), &export)?;
        let text = serde_json::to_string_pretty(&list).map_err(|e| e.to_string())? + "\n";
        std::fs::write(path, text.as_bytes()).map_err(|e| format!("{}: {e}", path.display()))?;
        eprintln!(
            "wallet list: {} (day {day32}, cutoff block {}, walletRoot {}); compare the root with the day's certificate",
            path.display(),
            cutoff.number(),
            output::hex0x(&export.wallet_root)
        );
    }
    Ok(summary)
}

/// The day's TDH wallet list in chain_block::genesis::forms's form: the
/// export's wallet leaves (P28 §4.3), ascending by wallet, with the day's
/// cutoff block and the list's root. The root is the export's
/// `walletRoot`, which the day's certificate signs; a list whose leaves
/// give another root is refused, never written.
pub fn wallet_list_json(day: u32, cutoff_block: u64, export: &commit::tdh::Export) -> Result<Value, String> {
    let leaves: Vec<chain_exec::tdh::TdhLeaf> = export
        .wallet_leaves
        .iter()
        .map(|l| chain_exec::tdh::TdhLeaf {
            wallet: l.wallet.0,
            cid: l.cid,
            identity_tdh: l.identity_tdh,
            wallet_tdh: l.wallet_tdh,
            wallet_count: l.wallet_count,
        })
        .collect();
    let list = chain_block::genesis::WalletList { day, leaves };
    if chain_exec::tdh::wallet_root(&list.leaves) != export.wallet_root {
        return Err("the wallet list's leaves don't give the export's walletRoot".into());
    }
    Ok(chain_block::genesis::forms::wallet_day_json(&list, cutoff_block))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn the_canonical_input_hashes_its_uncompressed_text() {
        let dir = std::env::temp_dir().join(format!("validator-ci-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let header = json!({"format": output::INPUT_FORMAT, "day": 1});
        let info = write_canonical_input(&dir, "ci.jsonl.gz", &header, &[]).unwrap();
        let mut text = String::new();
        flate2::read::GzDecoder::new(std::fs::File::open(dir.join("ci.jsonl.gz")).unwrap())
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "{\"day\":1,\"format\":\"6529validator.canonical-input.v1\"}\n");
        assert_eq!(info["content_sha256"], sha256_hex(text.as_bytes()));
        assert_eq!(info["content_bytes"], text.len());
        // The same input gives the same file: no timestamp in the gzip header.
        let again = write_canonical_input(&dir, "ci2.jsonl.gz", &header, &[]).unwrap();
        assert_eq!(again["sha256"], info["sha256"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Meme minted to `a` on day 10 that goes to `b` and back to `a` in
    /// one transaction on day 50: without netting `a` holds it from day 50,
    /// with D131's netting from day 10, as if it never moved.
    #[test]
    fn transaction_netting_is_what_tdh_core_does() {
        use std::collections::BTreeMap;
        use tdh_core::registry::Registry;
        use tdh_core::snapshot::{compute, CycleInput};
        use tdh_core::types::{Address, Collection, Transfer, ZERO};
        let day = 86_400;
        let (a, b) = (Address([1; 20]), Address([2; 20]));
        let t = |block: u64, log_index: u64, timestamp: u64, from: Address, to: Address| Transfer {
            block,
            tx_index: 0,
            log_index,
            batch_pos: 0,
            timestamp,
            tx_hash: [block as u8; 32],
            collection: Collection::Memes,
            token: tdh_core::bignum::U256::from_u128(1),
            from,
            to,
            amount: 1,
        };
        let raw_of_a = |transfers: Vec<Transfer>| {
            let input = CycleInput {
                cutoff_block: 50,
                cutoff_timestamp: 100 * day,
                transfers,
                delegation_events: vec![],
                claim_total_max: BTreeMap::new(),
                ignored_logs: BTreeMap::new(),
                consolidation: Default::default(),
            };
            compute(&input, &Registry::v1_0()).unwrap().wallets[&a].raw
        };
        let held = raw_of_a(vec![t(1, 0, 10 * day, ZERO, a)]);
        let round_trip = raw_of_a(vec![t(1, 0, 10 * day, ZERO, a), t(2, 0, 50 * day, a, b), t(2, 1, 50 * day, b, a)]);
        assert!(round_trip <= held);
        assert_eq!(TRANSACTION_NETTING, round_trip == held, "set TRANSACTION_NETTING to what tdh-core does (D131)");
    }

    #[test]
    fn modes_are_labelled() {
        assert_eq!(mode_label(HistoryMode::UncheckedHistory), "UNCHECKED");
        assert_eq!(mode_label(HistoryMode::FullCheck), "CHECKED");
    }

    /// The wallet list is the export's leaves as read back by the release
    /// tooling, with the export's root and the day's cutoff block, and it
    /// leaves the export as it was: the flag only reads what the day's files
    /// came from. A list whose leaves don't give the export's root is
    /// refused.
    #[test]
    fn the_wallet_list_is_the_exports_leaves() {
        let leaf = |w: u8, cid: u8, i: u64, own: u64, n: u8| commit::tdh::WalletLeaf {
            wallet: tdh_core::types::Address([w; 20]),
            cid: [cid; 32],
            identity_tdh: i,
            wallet_tdh: own,
            wallet_count: n,
        };
        let leaves = vec![leaf(1, 0xA, 200, 150, 2), leaf(2, 0xA, 200, 50, 2), leaf(3, 0xB, 7, 7, 1)];
        let as_chain: Vec<chain_exec::tdh::TdhLeaf> = leaves
            .iter()
            .map(|l| chain_exec::tdh::TdhLeaf {
                wallet: l.wallet.0,
                cid: l.cid,
                identity_tdh: l.identity_tdh,
                wallet_tdh: l.wallet_tdh,
                wallet_count: l.wallet_count,
            })
            .collect();
        let export = commit::tdh::Export {
            wallet_leaves: leaves,
            token_leaves: vec![],
            wallet_root: chain_exec::tdh::wallet_root(&as_chain),
            token_root: [0; 32],
            identity_count: 2,
            total_tdh: 207,
            identity_tdh: Default::default(),
            identity_wallets: Default::default(),
        };
        let before = format!("{export:?}");
        let v = wallet_list_json(20_768, 24_000_123, &export).unwrap();
        assert_eq!(format!("{export:?}"), before, "the export is unchanged");
        let d = chain_block::genesis::forms::read_wallet_day(v.to_string().as_bytes()).unwrap();
        assert_eq!((d.list.day, d.cutoff_block, d.root), (20_768, Some(24_000_123), Some(export.wallet_root)));
        assert_eq!(d.list.leaves, as_chain);
        let mut wrong = export.clone();
        wrong.wallet_root = [9; 32];
        assert!(wallet_list_json(20_768, 1, &wrong).is_err());
    }
}
