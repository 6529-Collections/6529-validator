//! Qualifies public Ethereum servers for the validator's defaults
//! (`ServerSpec::public_defaults`): every call each role makes, read and
//! checked the way the validator reads and checks it, directly and through
//! the built-in Tor client, in rounds over tens of minutes. It writes one
//! JSON line per check; `tools/servers/qualify.py` runs it and turns the lines
//! into the table and the verdicts.
//!
//! ```text
//! cargo run --release -p node-outbound --example qualify_servers -- \
//!     --candidates tools/servers/candidates.json --minutes 45 --out samples.jsonl
//! ```
//!
//! **What counts as a pass.** Headers must hash-link to this run's own light
//! client's finalized block; receipts and transactions must rebuild their
//! header's roots; a proof must verify against stateRoot; light-client data
//! must verify from the release checkpoint, under the sync committee's
//! signatures. Older blocks are named by light-client bootstraps at older
//! epoch boundaries (1, 3, 7 and 14 days), and the 30-day block by the
//! agreement of at least three execution servers.
//!
//! **Politeness.** One server's checks run one after another, a round starts
//! every `--interval` seconds, and every request names this qualification in
//! its User-Agent. The validator itself sends a generic one; one last round
//! goes through the validator's own transport (`OutboundTransport`) with it,
//! so that path is measured exactly too (its checks are prefixed `vt:`).
//!
//! **Tor.** Each round makes a fresh `TorHttp`, whose isolation per server
//! gives each server a new circuit, so the rounds sample many exits. Errors
//! are written without IP addresses.

use compare::transport::{FetchError, Fetcher, Method, Request};
use eth::anchor::{now_unix, slot_at, LightClientAnchor};
use eth::api::{self, BlockRef};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::{Endpoint, HttpReply, RetryPolicy, RpcClient, Transport};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Header, Schedule, B256};
use lightclient::config::compute_sync_committee_period_at_slot;
use lightclient::json::{hex_bytes, parse_bootstrap, parse_finality_update, parse_updates};
use lightclient::{ForkSchedule, Store, MAINNET_GENESIS_VALIDATORS_ROOT};
use node_outbound::{OutboundFetcher, OutboundTransport, RoutePolicy, TorHttp, TorHttpSettings};
use p2p::tor::{Tor, TorSettings};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The default User-Agent: this qualification, not the validator.
const USER_AGENT: &str =
    "6529-validator-server-qualification/1.0 (read-only checks of public Ethereum servers; https://6529.io)";

/// One HTTP exchange's time limit.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The validator's default calls a second to an execution server
/// (`ethereum.rpc_rate`).
const VALIDATOR_RATE: f64 = 15.0;

/// Blocks a day, at 12 s.
const BLOCKS_PER_DAY: u64 = 7_200;

// ------------------------------------------------------------- arguments

struct Args {
    candidates: String,
    out: String,
    minutes: f64,
    interval: u64,
    routes: Vec<String>,
    tor_dir: String,
    user_agent: String,
    final_round: bool,
    sustained: bool,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        candidates: String::new(),
        out: String::new(),
        minutes: 45.0,
        interval: 90,
        routes: vec!["direct".into(), "tor".into()],
        tor_dir: std::env::temp_dir().join("qualify-servers-arti").display().to_string(),
        user_agent: USER_AGENT.into(),
        final_round: true,
        sustained: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        let mut v = || it.next().ok_or_else(|| format!("{k} needs a value"));
        match k.as_str() {
            "--candidates" => a.candidates = v()?,
            "--out" => a.out = v()?,
            "--minutes" => a.minutes = v()?.parse().map_err(|_| "--minutes N".to_string())?,
            "--interval" => a.interval = v()?.parse().map_err(|_| "--interval SECONDS".to_string())?,
            "--routes" => a.routes = v()?.split(',').map(str::to_string).collect(),
            "--tor-dir" => a.tor_dir = v()?,
            "--user-agent" => a.user_agent = v()?,
            "--no-final-round" => a.final_round = false,
            "--sustained" => a.sustained = true,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if a.candidates.is_empty() || a.out.is_empty() {
        return Err("usage: qualify_servers --candidates FILE --out FILE [--minutes 45] [--interval 90] \
                    [--routes direct,tor] [--tor-dir DIR] [--user-agent UA] [--no-final-round] [--sustained]"
            .into());
    }
    if a.routes.iter().any(|r| r != "direct" && r != "tor") {
        return Err("--routes: direct, tor or both".into());
    }
    Ok(a)
}

#[derive(Clone, Debug)]
struct Candidate {
    name: String,
    url: String,
    roles: Vec<String>,
}

impl Candidate {
    fn has(&self, role: &str) -> bool {
        self.roles.iter().any(|r| r == role)
    }
}

fn candidates(path: &str) -> Result<Vec<Candidate>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
    let list = v.get("candidates").and_then(Value::as_array).ok_or("no \"candidates\" array")?;
    let mut out = Vec::new();
    for c in list {
        let s =
            |k: &str| c.get(k).and_then(Value::as_str).map(str::to_string).ok_or(format!("a candidate without {k}"));
        let roles = c
            .get("roles")
            .and_then(Value::as_array)
            .ok_or("a candidate without roles")?
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        let url = s("url")?;
        if !url.starts_with("https://") {
            return Err(format!("{url}: only https:// servers qualify"));
        }
        out.push(Candidate { name: s("name")?, url: url.trim_end_matches('/').to_string(), roles });
    }
    Ok(out)
}

// ------------------------------------------------------------- transports

/// Direct HTTP with this qualification's User-Agent: ureq over rustls, like
/// `eth::HttpTransport`, with no redirects followed (the validator follows
/// them only on the same host; none of the candidates should need one).
struct DirectUa {
    agent: ureq::Agent,
}

impl DirectUa {
    fn new(user_agent: &str) -> Self {
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .max_idle_connections_per_host(4)
            .timeout_connect(Some(Duration::from_secs(15)))
            .timeout_global(Some(TIMEOUT))
            .user_agent(user_agent)
            .build();
        DirectUa { agent: ureq::Agent::new_with_config(config) }
    }

    fn send(&self, url: &str, post: Option<&[u8]>, max_body: u64) -> Result<HttpReply, String> {
        let reply = match post {
            Some(body) => self
                .agent
                .post(url)
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .send(body),
            None => self.agent.get(url).header("Accept", "application/json").call(),
        };
        let mut reply = reply.map_err(|e| e.to_string())?;
        let status = reply.status().as_u16();
        let retry_after = reply
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let body = eth::read_capped(reply.body_mut(), max_body).map_err(|e| format!("reading the body: {e}"))?;
        Ok(HttpReply { status, body, retry_after })
    }
}

impl Transport for DirectUa {
    fn post_json(&self, url: &str, body: &[u8], _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.send(url, Some(body), max_body)
    }

    fn get_json(&self, url: &str, _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.send(url, None, max_body)
    }
}

/// Through Tor with this qualification's User-Agent: the node's
/// `OutboundFetcher` over a `TorHttp`, the path the validator's Arweave and
/// 6529.io fetches take. A reply other than 2xx keeps its status, not its
/// body.
struct TorUa {
    fetcher: OutboundFetcher,
    user_agent: String,
}

impl TorUa {
    fn new(tor: TorHttp, user_agent: &str) -> Self {
        let policy = RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] };
        let fetcher = OutboundFetcher::new(policy).with_tor(tor).with_timeout(TIMEOUT);
        TorUa { fetcher, user_agent: user_agent.into() }
    }

    fn send(&self, url: &str, method: Method, max_body: u64) -> Result<HttpReply, String> {
        let request = Request { method, url: url.into(), user_agent: self.user_agent.clone(), max_bytes: max_body };
        match self.fetcher.fetch(&request) {
            Ok(body) => Ok(HttpReply { status: 200, body, retry_after: None }),
            Err(FetchError::Status(status)) => Ok(HttpReply { status, body: Vec::new(), retry_after: None }),
            Err(e) => Err(e.to_string()),
        }
    }
}

impl Transport for TorUa {
    fn post_json(&self, url: &str, body: &[u8], _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.send(url, Method::Post { content_type: "application/json".into(), body: body.to_vec() }, max_body)
    }

    fn get_json(&self, url: &str, _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.send(url, Method::Get, max_body)
    }
}

// ------------------------------------------------------------- records

struct Sink(Mutex<std::fs::File>);

impl Sink {
    fn put(&self, v: &Value) {
        let mut f = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let _ = writeln!(f, "{v}");
        let _ = f.flush();
    }
}

/// An error as written: its first line, anything that looks like an IP
/// address replaced, at most 320 characters.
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
    words.join(" ").chars().take(320).collect()
}

fn es(e: impl std::fmt::Display) -> String {
    e.to_string()
}

/// Where a check's lines go.
struct Ctx<'a> {
    sink: &'a Sink,
    round: u64,
    server: &'a str,
    route: &'a str,
    prefix: &'a str,
}

impl Ctx<'_> {
    /// Runs `f`, timed, and writes its line; `value` describes a success.
    fn check<T>(
        &self,
        role: &str,
        check: &str,
        value: impl FnOnce(&T) -> Value,
        f: impl FnOnce() -> Result<T, String>,
    ) -> Option<T> {
        let t0 = Instant::now();
        let r = f();
        let ms = t0.elapsed().as_millis() as u64;
        let (ok, err, v) = match &r {
            Ok(x) => (true, Value::Null, value(x)),
            Err(e) => (false, json!(short(e)), Value::Null),
        };
        self.sink.put(&json!({
            "t": now_unix(), "round": self.round, "server": self.server, "route": self.route,
            "role": role, "check": format!("{}{check}", self.prefix), "ok": ok, "ms": ms, "err": err, "v": v,
        }));
        r.ok()
    }

    fn note(&self, role: &str, check: &str, v: Value) {
        self.sink.put(&json!({
            "t": now_unix(), "round": self.round, "server": self.server, "route": self.route,
            "role": role, "check": format!("{}{check}", self.prefix), "ok": true, "ms": 0, "err": null, "v": v,
        }));
    }
}

// ------------------------------------------------------------- references

/// An authenticated execution block, older than the anchor.
#[derive(Clone, Debug)]
struct OldBlock {
    label: String,
    number: u64,
    hash: B256,
    /// Its header, from a server whose header hashes to `hash`.
    header: Option<Header>,
}

/// An older finalized beacon block root, for the light client's range.
#[derive(Clone, Debug)]
struct OldRoot {
    label: String,
    root: [u8; 32],
}

/// What every server's answers are checked against, per round.
#[derive(Clone)]
struct Refs {
    checkpoint: [u8; 32],
    /// The light client right after its bootstrap at the checkpoint.
    checkpoint_store: Store,
    anchor_number: u64,
    anchor_hash: B256,
    anchor_header: Option<Header>,
    old_blocks: Vec<OldBlock>,
    old_roots: Vec<OldRoot>,
    /// Run the sustained walk this round.
    sustained: bool,
}

fn beacon_of(t: Arc<dyn Transport>, list: &[Candidate]) -> Option<BeaconClient> {
    let eps: Vec<BeaconEndpoint> =
        list.iter().filter(|c| c.has("beacon")).map(|c| BeaconEndpoint::new(&c.name, &c.url)).collect();
    BeaconClient::new(t, eps).ok()
}

fn rpc_of(t: Arc<dyn Transport>, c: &Candidate, batch: usize, rate: f64) -> RpcClient {
    let ep = Endpoint::new(&c.name, &c.url).with_rate(rate).with_batch(batch).with_timeout(TIMEOUT);
    RpcClient::new(t, vec![ep], RetryPolicy { attempts: 1, ..RetryPolicy::default() }).expect("one endpoint")
}

/// The finalized beacon block root at the first epoch boundary at or after
/// `slot` that holds a block, from the first server that knows it.
fn root_near(beacon: &BeaconClient, slot: u64) -> Option<([u8; 32], u64)> {
    let first = slot.div_ceil(32) * 32;
    for s in (first..first + 8 * 32).step_by(32) {
        for ep in 0..beacon.len() {
            let Ok(text) = beacon.get(ep, &format!("/eth/v1/beacon/headers/{s}")) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else { continue };
            let root = v.pointer("/data/root").and_then(Value::as_str).and_then(|r| hex_bytes::<32>(r).ok());
            let at = v.pointer("/data/header/message/slot").and_then(Value::as_str).and_then(|x| x.parse::<u64>().ok());
            if let (Some(r), Some(at)) = (root, at) {
                if at == s {
                    return Some((r, s));
                }
            }
            break;
        }
    }
    None
}

/// A store bootstrapped at `root` by any server whose bootstrap verifies.
fn bootstrap_any(beacon: &BeaconClient, root: &[u8; 32]) -> Option<Store> {
    let schedule = ForkSchedule::mainnet();
    (0..beacon.len()).find_map(|ep| {
        let text = beacon.bootstrap(ep, root).ok()?;
        let data = parse_bootstrap(&text, &schedule).ok()?;
        lightclient::bootstrap_with_schedule(schedule, root, &data).ok()
    })
}

/// The header at `number` from the first execution candidate whose header
/// hashes to `hash`.
fn header_from_any(t: &Arc<dyn Transport>, list: &[Candidate], number: u64, hash: B256) -> Option<Header> {
    let schedule = Schedule::mainnet();
    list.iter().filter(|c| c.has("execution")).find_map(|c| {
        let rpc = rpc_of(t.clone(), c, 1, 1_000.0);
        api::headers(&rpc, 0, &[number], &schedule).ok()?.pop().filter(|h| h.hash() == hash)
    })
}

/// The references fixed at the start: the release checkpoint's store, and
/// older blocks named by bootstraps at older epoch boundaries.
fn start_refs(t: &Arc<dyn Transport>, list: &[Candidate], beacon: &BeaconClient) -> Result<Refs, String> {
    let cp = node_api::release::RELEASE_CHECKPOINT.ok_or("this release has no checkpoint")?;
    let checkpoint = hex_bytes::<32>(cp.root).map_err(|e| format!("the release checkpoint: {e:?}"))?;
    let checkpoint_store =
        bootstrap_any(beacon, &checkpoint).ok_or("no server's bootstrap at the checkpoint verifies")?;
    let wall = slot_at(now_unix());
    let mut old_blocks = Vec::new();
    let mut old_roots = Vec::new();
    for (label, days) in [("1d", 1u64), ("3d", 3), ("7d", 7), ("14d", 14)] {
        let Some((root, slot)) = root_near(beacon, wall.saturating_sub(days * BLOCKS_PER_DAY)) else {
            eprintln!("no beacon root about {label} old");
            continue;
        };
        old_roots.push(OldRoot { label: label.into(), root });
        match bootstrap_any(beacon, &root).map(|s| lightclient::finalized_execution(&s)) {
            Some(Ok((number, hash))) => {
                let hash = B256::from(hash);
                let header = header_from_any(t, list, number, hash);
                eprintln!("{label}: beacon slot {slot}, block {number}, header {}", header.is_some());
                old_blocks.push(OldBlock { label: label.into(), number, hash, header });
            }
            _ => eprintln!("{label}: no server's bootstrap at slot {slot} verifies"),
        }
    }
    // 30 days: beyond the weak-subjectivity period, so named by agreement.
    let schedule = Schedule::mainnet();
    let base = old_blocks.first().map_or(0, |b| b.number + BLOCKS_PER_DAY);
    if base > 0 {
        let number = base - 30 * BLOCKS_PER_DAY;
        let mut votes: BTreeMap<B256, (usize, Header)> = BTreeMap::new();
        for c in list.iter().filter(|c| c.has("execution")) {
            let rpc = rpc_of(t.clone(), c, 1, 1_000.0);
            if let Some(h) = api::headers(&rpc, 0, &[number], &schedule).ok().and_then(|mut v| v.pop()) {
                votes.entry(h.hash()).or_insert((0, h)).0 += 1;
            }
        }
        if let Some((hash, (n, h))) = votes.into_iter().max_by_key(|(_, (n, _))| *n) {
            eprintln!("30d: block {number}, {n} servers agree");
            if n >= 3 {
                old_blocks.push(OldBlock { label: "30d".into(), number, hash, header: Some(h) });
            }
        }
    }
    Ok(Refs {
        checkpoint,
        checkpoint_store,
        anchor_number: 0,
        anchor_hash: B256::ZERO,
        anchor_header: None,
        old_blocks,
        old_roots,
        sustained: false,
    })
}

// ------------------------------------------------------------- suites

fn execution_suite(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    let role = "execution";
    let schedule = Schedule::mainnet();
    let rpc = rpc_of(t.clone(), c, 25, 1_000.0);
    ctx.check(
        role,
        "eth_chainId",
        |_| Value::Null,
        || match rpc.call_on(0, "eth_chainId", json!([])).map_err(es)? {
            v if v == json!("0x1") => Ok(()),
            v => Err(format!("chain id {v}")),
        },
    );
    ctx.check(
        role,
        "eth_blockNumber",
        |n| json!(n),
        || {
            let v = rpc.call_on(0, "eth_blockNumber", json!([])).map_err(es)?;
            v.as_str()
                .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok())
                .ok_or(format!("not a quantity: {v}"))
        },
    );
    ctx.check(
        role,
        "finalized_tag",
        |n| json!(n),
        || {
            let h = api::header_by_tag(&rpc, 0, "finalized", &schedule).map_err(es)?;
            Ok(refs.anchor_number as i64 - h.number() as i64)
        },
    );
    if refs.anchor_number == 0 {
        return;
    }
    // The validator's header batch: 25 headers, hash-linked to the anchor.
    let numbers: Vec<u64> = (refs.anchor_number - 24..=refs.anchor_number).collect();
    let linked = ctx.check(
        role,
        "headers_25",
        |_| Value::Null,
        || {
            let hs = api::headers(&rpc, 0, &numbers, &schedule).map_err(es)?;
            ethverify::verify_chain(&hs, &schedule, refs.anchor_hash).map_err(es)?;
            Ok(hs)
        },
    );
    let mut picked: Vec<Header> = match (&linked, &refs.anchor_header) {
        (Some(hs), _) => hs.clone(),
        (None, Some(h)) => vec![h.clone()],
        (None, None) => vec![],
    };
    picked.sort_by_key(Header::gas_used);
    picked.truncate(4);
    if !picked.is_empty() {
        // The scan's receipts batch: four blocks by hash, each against its
        // receiptsRoot (the four with the least gas, to spare bandwidth).
        let blocks: Vec<BlockRef> = picked.iter().map(|h| BlockRef { number: h.number(), hash: h.hash() }).collect();
        ctx.check(
            role,
            "receipts_4",
            |n| json!(n),
            || {
                let answers = api::block_receipts(&rpc, 0, &blocks).map_err(es)?;
                let mut n = 0;
                for (a, h) in answers.into_iter().zip(&picked) {
                    let r = a.map_err(es)?;
                    if ethverify::receipts_root(&r.receipts) != h.receipts_root() {
                        return Err(format!("block {}: the receipts do not rebuild receiptsRoot", h.number()));
                    }
                    n += r.receipts.len();
                }
                Ok(n)
            },
        );
        let h = &picked[0];
        ctx.check(
            role,
            "block_txs",
            |n| json!(n),
            || {
                let txs =
                    api::block_transactions(&rpc, 0, BlockRef { number: h.number(), hash: h.hash() }).map_err(es)?;
                if ethverify::transactions_root(&txs) != h.transactions_root() {
                    return Err("the transactions do not rebuild transactionsRoot".into());
                }
                Ok(txs.len())
            },
        );
    }
    // An older block each round, in turn: its header, then its receipts.
    if !refs.old_blocks.is_empty() {
        let old = &refs.old_blocks[(ctx.round as usize) % refs.old_blocks.len()];
        ctx.check(
            role,
            &format!("header_{}", old.label),
            |_| Value::Null,
            || {
                let h = api::headers(&rpc, 0, &[old.number], &schedule).map_err(es)?.pop().ok_or("no header")?;
                if h.hash() != old.hash {
                    return Err(format!("block {}: another hash", old.number));
                }
                Ok(())
            },
        );
        if let Some(h) = &old.header {
            ctx.check(
                role,
                &format!("receipts_{}", old.label),
                |n| json!(n),
                || {
                    let r = api::block_receipts(&rpc, 0, &[BlockRef { number: old.number, hash: old.hash }])
                        .map_err(es)?
                        .pop()
                        .ok_or("no answer")?
                        .map_err(es)?;
                    if ethverify::receipts_root(&r.receipts) != h.receipts_root() {
                        return Err(format!("block {}: the receipts do not rebuild receiptsRoot", old.number));
                    }
                    Ok(r.receipts.len())
                },
            );
        }
    }
    // Every sixth round, the walk's pace: 100 headers in batches of 25 at the
    // validator's default rate, linked to the anchor.
    if ctx.round.is_multiple_of(6) {
        let paced = rpc_of(t, c, 25, VALIDATOR_RATE);
        let numbers: Vec<u64> = (refs.anchor_number - 99..=refs.anchor_number).collect();
        ctx.check(
            role,
            "headers_100_paced",
            |_| Value::Null,
            || {
                let hs = api::headers(&paced, 0, &numbers, &schedule).map_err(es)?;
                ethverify::verify_chain(&hs, &schedule, refs.anchor_hash).map_err(es)
            },
        );
    }
}

/// A minute of the header walk at the validator's default rate, with its
/// retry policy: the most a validator asks of one server, at its
/// per-server rate (the walk itself is spread across the servers).
fn sustained_walk(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    let schedule = Schedule::mainnet();
    let ep = Endpoint::new(&c.name, &c.url).with_rate(VALIDATOR_RATE).with_batch(25).with_timeout(TIMEOUT);
    let Ok(rpc) = RpcClient::new(t, vec![ep], RetryPolicy::default()) else { return };
    let top = refs.anchor_number;
    let numbers: Vec<u64> = (top - 899..=top).collect();
    let done = ctx.check(
        "execution",
        "walk_900_at_15",
        |n| json!(n),
        || {
            // A server that throttles this far below the validator's rate
            // fails here rather than holding the round for many minutes.
            let started = Instant::now();
            let mut hs = Vec::with_capacity(numbers.len());
            for chunk in numbers.chunks(100) {
                if started.elapsed() > Duration::from_secs(180) {
                    return Err(format!("{} of 900 headers in 180 s: throttled", hs.len()));
                }
                hs.extend(api::headers(&rpc, 0, chunk, &schedule).map_err(es)?);
            }
            ethverify::verify_chain(&hs, &schedule, refs.anchor_hash).map_err(es)?;
            Ok(hs.len())
        },
    );
    let s = rpc.stats();
    ctx.note(
        "execution",
        "walk_900_at_15_stats",
        json!({"ok": done.is_some(), "requests": s.requests, "retries": s.retries, "cooled": s.cooled}),
    );
}

fn archive_suite(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    let role = "archive";
    let schedule = Schedule::mainnet();
    let rpc = rpc_of(t, c, 10, 1_000.0);
    // The block in turn: the anchor (minutes old), then 1, 3 and 7 days old.
    let mut targets: Vec<(String, u64, B256, Option<Header>)> =
        vec![("anchor".into(), refs.anchor_number, refs.anchor_hash, refs.anchor_header.clone())];
    targets.extend(
        refs.old_blocks
            .iter()
            .filter(|b| ["1d", "3d", "7d"].contains(&b.label.as_str()))
            .map(|b| (b.label.clone(), b.number, b.hash, b.header.clone())),
    );
    let (label, number, hash, header) = targets[(ctx.round as usize) % targets.len()].clone();
    if number == 0 {
        return;
    }
    ctx.check(
        role,
        &format!("archive_header_{label}"),
        |_| Value::Null,
        || {
            let h = api::headers(&rpc, 0, &[number], &schedule).map_err(es)?.pop().ok_or("no header")?;
            if h.hash() != hash {
                return Err(format!("block {number}: another hash"));
            }
            Ok(())
        },
    );
    let Some(header) = header else { return };
    // The floor read's account: Manifold's claim contract, by block hash.
    let address = eth::contracts::MANIFOLD_LAZY_CLAIM;
    ctx.check(
        role,
        &format!("proof_{label}"),
        |_| Value::Null,
        || {
            let proof = api::get_proof(&rpc, 0, address, &[B256::ZERO], hash).map_err(es)?;
            ethverify::verify_account_proof(header.state_root(), address, eth::contracts::MANIFOLD_CODE_HASH, &proof)
                .map_err(es)?;
            Ok(())
        },
    );
}

fn logs_suite(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    let role = "logs";
    let schedule = Schedule::mainnet();
    let rpc = rpc_of(t, c, 10, 1_000.0);
    // The unchecked mode starts at 10,000 blocks and doubles while quiet,
    // up to 500,000: each span in turn, over four windows of history.
    let spans = [10_000u64, 50_000, 250_000, 500_000];
    let windows = [14_000_000u64, 17_000_000, 20_000_000, 23_000_000];
    let r = ctx.round as usize;
    let span = spans[r % spans.len()];
    let from = windows[(r / spans.len()) % windows.len()];
    let to = from + span - 1;
    let addresses = eth::contracts::address_set();
    ctx.check(
        role,
        &format!("getLogs_{}k", span / 1_000),
        |(n, digest)| json!({"from": from, "to": to, "count": n, "digest": digest}),
        || {
            let items = api::get_logs(&rpc, 0, from, to, &addresses).map_err(es)?;
            let mut keys = Vec::with_capacity(items.len());
            for v in &items {
                let q = |k: &str| {
                    v.get(k)
                        .and_then(Value::as_str)
                        .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok())
                };
                let (Some(block), Some(index)) = (q("blockNumber"), q("logIndex")) else {
                    return Err("a log without blockNumber or logIndex".into());
                };
                if block < from || block > to {
                    return Err(format!("a log of block {block}, outside the range"));
                }
                let tx = v.get("transactionHash").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
                keys.push(format!("{block}:{index}:{tx}"));
            }
            keys.sort();
            let digest = format!("{:x}", keccak256(keys.join(",").as_bytes()));
            Ok((items.len(), digest[..16].to_string()))
        },
    );
    if refs.anchor_number > 0 {
        // Timestamps the server leaves out come from headers, ten a batch.
        let numbers: Vec<u64> = (refs.anchor_number - 9..=refs.anchor_number).collect();
        ctx.check(
            role,
            "headers_10",
            |_| Value::Null,
            || {
                let hs = api::headers(&rpc, 0, &numbers, &schedule).map_err(es)?;
                ethverify::verify_chain(&hs, &schedule, refs.anchor_hash).map_err(es)
            },
        );
        // And one alone (the header before the history's first block, or
        // the last of a chunk): a batch of one, which must still be an array.
        ctx.check(
            role,
            "header_1",
            |_| Value::Null,
            || {
                let h =
                    api::headers(&rpc, 0, &[refs.anchor_number], &schedule).map_err(es)?.pop().ok_or("no header")?;
                if h.hash() != refs.anchor_hash {
                    return Err(format!("block {}: another hash", refs.anchor_number));
                }
                Ok(())
            },
        );
    }
}

/// Moves `store` to the current period with one server's updates, as the
/// anchor's sync does; the number of updates applied.
fn sync_periods(beacon: &BeaconClient, store: &mut Store, now: u64) -> Result<usize, String> {
    let schedule = *store.schedule();
    let current_slot = slot_at(now);
    let current = compute_sync_committee_period_at_slot(current_slot);
    let mut applied = 0;
    loop {
        let period = store.finalized_period();
        if period >= current && store.next_sync_committee().is_some() {
            return Ok(applied);
        }
        let count = (current.saturating_sub(period) + 1).min(eth::anchor::MAX_UPDATES_PER_REQUEST);
        let before = (period, store.next_sync_committee().is_some());
        let text = beacon.updates(0, period, count).map_err(es)?;
        let updates = parse_updates(&text, &schedule).map_err(|e| format!("updates: {e:?}"))?;
        if updates.is_empty() {
            return Err(format!("no updates from period {period}"));
        }
        for u in &updates {
            let now_slot = slot_at(now_unix()).max(current_slot);
            match lightclient::process_update(store, u, now_slot, &MAINNET_GENESIS_VALIDATORS_ROOT) {
                Ok(_) => applied += 1,
                Err(lightclient::Error::NotRelevant) => {}
                Err(e) => return Err(format!("an update from period {period}: {e:?}")),
            }
        }
        if (store.finalized_period(), store.next_sync_committee().is_some()) == before {
            if store.finalized_period() >= current {
                return Ok(applied);
            }
            return Err(format!("the updates from period {period} moved nothing"));
        }
    }
}

fn beacon_suite(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    let role = "beacon";
    let schedule = ForkSchedule::mainnet();
    let Ok(beacon) = BeaconClient::new(t, vec![BeaconEndpoint::new(&c.name, &c.url)]) else { return };
    let now = now_unix();
    let wall = slot_at(now);
    ctx.check(
        role,
        "genesis",
        |_| Value::Null,
        || match beacon.genesis_validators_root(0).map_err(es)? {
            r if r == MAINNET_GENESIS_VALIDATORS_ROOT => Ok(()),
            _ => Err("another genesis validators root".into()),
        },
    );
    // The clock feed: the head slot against this machine's clock.
    ctx.check(
        role,
        "head",
        |lag| json!(lag),
        || {
            let text = beacon.get(0, "/eth/v1/beacon/headers/head").map_err(es)?;
            let v: Value = serde_json::from_str(&text).map_err(es)?;
            let slot = v
                .pointer("/data/header/message/slot")
                .and_then(Value::as_str)
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("no head slot")?;
            let lag = wall as i64 - slot as i64;
            if lag > 16 {
                return Err(format!("the head is {lag} slots behind"));
            }
            Ok(lag)
        },
    );
    ctx.check(
        role,
        "checkpoint_status",
        |_| Value::Null,
        || match beacon.header_status(0, &refs.checkpoint).map_err(es)? {
            (true, Some(true)) => Ok(()),
            s => Err(format!("the checkpoint is (canonical, finalized) = {s:?}")),
        },
    );
    let own = ctx.check(
        role,
        "bootstrap",
        |_| Value::Null,
        || {
            let text = beacon.bootstrap(0, &refs.checkpoint).map_err(es)?;
            let data = parse_bootstrap(&text, &schedule).map_err(|e| format!("bootstrap: {e:?}"))?;
            lightclient::bootstrap_with_schedule(schedule, &refs.checkpoint, &data).map_err(|e| format!("{e:?}"))
        },
    );
    let mut store = own.unwrap_or_else(|| refs.checkpoint_store.clone());
    ctx.check(role, "updates", |n| json!(n), || sync_periods(&beacon, &mut store, now));
    ctx.check(
        role,
        "finality_update",
        |lag| json!(lag),
        || {
            let text = beacon.finality_update(0).map_err(es)?;
            let u = parse_finality_update(&text, &schedule).map_err(|e| format!("finality update: {e:?}"))?;
            let slot = u.finalized_header.beacon.slot;
            // The clock when the answer is processed, as the spec's
            // get_current_slot(): an update signed in a slot that began
            // after this suite started is not from the future.
            let current = slot_at(now_unix());
            match lightclient::process_finality_update(&mut store, &u, current, &MAINNET_GENESIS_VALIDATORS_ROOT) {
                Ok(_) | Err(lightclient::Error::NotRelevant) => Ok(current as i64 - slot as i64),
                Err(e) => Err(format!("finality update: {e:?}")),
            }
        },
    );
    ctx.check(
        role,
        "optimistic_update",
        |_| Value::Null,
        || {
            let text = beacon.optimistic_update(0).map_err(es)?;
            let v: Value = serde_json::from_str(&text).map_err(es)?;
            v.pointer("/data/attested_header/beacon/slot").map(|_| ()).ok_or("no attested header".into())
        },
    );
    // Every other round, an older root in turn: a node that was off for
    // days, or a checkpoint near the end of its weak-subjectivity period.
    if ctx.round % 2 == 1 && !refs.old_roots.is_empty() {
        let old = &refs.old_roots[(ctx.round as usize / 2) % refs.old_roots.len()];
        ctx.check(
            role,
            &format!("status_{}", old.label),
            |_| Value::Null,
            || match beacon.header_status(0, &old.root).map_err(es)? {
                (true, Some(true)) => Ok(()),
                s => Err(format!("(canonical, finalized) = {s:?}")),
            },
        );
        let st = ctx.check(
            role,
            &format!("bootstrap_{}", old.label),
            |_| Value::Null,
            || {
                let text = beacon.bootstrap(0, &old.root).map_err(es)?;
                let data = parse_bootstrap(&text, &schedule).map_err(|e| format!("bootstrap: {e:?}"))?;
                lightclient::bootstrap_with_schedule(schedule, &old.root, &data).map_err(|e| format!("{e:?}"))
            },
        );
        if let Some(mut st) = st {
            ctx.check(role, &format!("updates_{}", old.label), |n| json!(n), || sync_periods(&beacon, &mut st, now));
        }
    }
}

fn run_suites(ctx: &Ctx, t: Arc<dyn Transport>, c: &Candidate, refs: &Refs) {
    if c.has("execution") {
        execution_suite(ctx, t.clone(), c, refs);
        if refs.sustained && ctx.prefix.is_empty() {
            sustained_walk(ctx, t.clone(), c, refs);
        }
    }
    if c.has("archive") {
        archive_suite(ctx, t.clone(), c, refs);
    }
    if c.has("logs") {
        logs_suite(ctx, t.clone(), c, refs);
    }
    if c.has("beacon") {
        beacon_suite(ctx, t, c, refs);
    }
}

// ------------------------------------------------------------- main

fn main() {
    if let Err(e) = run() {
        eprintln!("qualify_servers: {e}");
        std::process::exit(2);
    }
}

fn run() -> Result<(), String> {
    let a = args()?;
    let list = candidates(&a.candidates)?;
    let file =
        std::fs::OpenOptions::new().create(true).append(true).open(&a.out).map_err(|e| format!("{}: {e}", a.out))?;
    let sink = Sink(Mutex::new(file));
    let direct: Arc<dyn Transport> = Arc::new(DirectUa::new(&a.user_agent));

    // Tor: one client for the run, as a validator has; a fresh isolation
    // each round.
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build().map_err(es)?;
    let tor = if a.routes.iter().any(|r| r == "tor") {
        let mut ts = TorSettings::in_dir(&a.tor_dir);
        ts.trust_all_file_permissions = true;
        let tor = {
            let _g = rt.enter();
            Tor::new(&ts).map_err(es)?
        };
        let t0 = Instant::now();
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(900), tor.bootstrap()).await })
            .map_err(|_| "Tor did not bootstrap within 15 minutes".to_string())?
            .map_err(es)?;
        eprintln!("Tor bootstrapped in {:.1} s", t0.elapsed().as_secs_f64());
        Some(tor)
    } else {
        None
    };
    let settings = TorHttpSettings {
        connect_timeout: Duration::from_secs(60),
        request_timeout: TIMEOUT,
        ..TorHttpSettings::default()
    };

    let beacon = beacon_of(direct.clone(), &list).ok_or("no beacon candidate")?;
    let mut refs = start_refs(&direct, &list, &beacon)?;
    let mut anchor = LightClientAnchor::bootstrap_unchecked(&beacon, &refs.checkpoint, now_unix()).map_err(es)?;
    sink.put(&json!({"t": now_unix(), "check": "start", "user_agent": a.user_agent,
        "old_blocks": refs.old_blocks.iter().map(|b| json!({"label": b.label, "number": b.number})).collect::<Vec<_>>(),
        "old_roots": refs.old_roots.iter().map(|r| r.label.clone()).collect::<Vec<_>>()}));

    let deadline = Instant::now() + Duration::from_secs_f64(a.minutes * 60.0);
    let mut round = 0u64;
    loop {
        // After the deadline, one round through the validator's own transport.
        let last = Instant::now() >= deadline;
        if last && !a.final_round {
            break;
        }
        let started = Instant::now();
        // The round's anchor: the light client, synced with every beacon
        // candidate (the freshest finality that verifies wins).
        match anchor.sync(&beacon, now_unix()) {
            Ok(f) => {
                refs.anchor_number = f.number();
                refs.anchor_hash = f.hash();
                refs.anchor_header = header_from_any(&direct, &list, f.number(), f.hash());
            }
            Err(e) => eprintln!("round {round}: the light client did not sync: {}", short(&e.to_string())),
        }
        sink.put(&json!({"t": now_unix(), "round": round, "check": "anchor", "number": refs.anchor_number,
            "final": last}));
        eprintln!("round {round}{}: anchor {}", if last { " (validator transport)" } else { "" }, refs.anchor_number);
        let prefix = if last { "vt:" } else { "" };
        refs.sustained = a.sustained && round == 2;
        std::thread::scope(|scope| {
            for c in &list {
                let (sink, refs, direct, tor, settings, routes) = (&sink, &refs, &direct, &tor, &settings, &a.routes);
                let ua = a.user_agent.as_str();
                scope.spawn(move || {
                    for route in routes {
                        let ctx = Ctx { sink, round, server: &c.name, route, prefix };
                        if route == "direct" {
                            let t: Arc<dyn Transport> = if last {
                                Arc::new(OutboundTransport::new(
                                    RoutePolicy { tor_ethereum: false, tor_fetches: false, direct: vec![] },
                                    None,
                                ))
                            } else {
                                direct.clone()
                            };
                            run_suites(&ctx, t, c, refs);
                        } else if let Some(tor) = tor {
                            let http = TorHttp::new(tor.clone(), settings.clone());
                            let t: Arc<dyn Transport> = if last {
                                Arc::new(OutboundTransport::new(
                                    RoutePolicy { tor_ethereum: true, tor_fetches: true, direct: vec![] },
                                    Some(http.clone()),
                                ))
                            } else {
                                Arc::new(TorUa::new(http.clone(), ua))
                            };
                            run_suites(&ctx, t, c, refs);
                            let s = http.stats();
                            ctx.note(
                                "tor",
                                "tor_stats",
                                json!({"calls": s.calls, "attempts": s.attempts, "retries": s.retries,
                                    "rotations": s.rotations, "failures": s.failures, "bytes": s.bytes}),
                            );
                        }
                    }
                });
            }
        });
        eprintln!("round {round} took {:.0} s", started.elapsed().as_secs_f64());
        if last {
            break;
        }
        round += 1;
        let next = started + Duration::from_secs(a.interval);
        let now = Instant::now();
        if next > now {
            std::thread::sleep((next - now).min(deadline.saturating_duration_since(now)));
        }
    }
    sink.put(&json!({"t": now_unix(), "check": "end", "rounds": round + 1}));
    Ok(())
}
