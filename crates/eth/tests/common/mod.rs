//! Offline servers for the tests: a mock transport that answers JSON-RPC
//! and beacon requests from recorded mainnet data (see
//! `tests/fixtures/README.md`) or from synthetic header chains, with hooks
//! to make a server lie, stall or ask for a long Retry-After.
#![allow(dead_code)] // each test binary uses part of this module

use eth::rpc::{Endpoint, RetryPolicy, RpcClient};
use eth::transport::{HttpReply, Transport};
use ethverify::{Header, Schema, B256};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures");
pub const ETHVERIFY_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../ethverify/tests/fixtures");
pub const LIGHTCLIENT_FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../lightclient/tests/fixtures");

pub fn read_json(path: &str) -> Value {
    let text = std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("{path}: {e}"))
}

/// A fresh temporary directory for one test.
pub fn tmp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("eth-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// One recorded block: the header answer, the receipts (absent when the
/// bloom proves absence) and the full block (only with logs of A_N).
#[derive(Clone, Debug)]
pub struct FixtureBlock {
    pub number: u64,
    pub hash: String,
    pub header: Value,
    pub receipts: Option<Vec<Value>>,
    pub block: Option<Value>,
}

/// `tests/fixtures/block-<n>.json`.
pub fn fixture_block(n: u64) -> FixtureBlock {
    let v = read_json(&format!("{FIXTURES}/block-{n}.json"));
    FixtureBlock {
        number: n,
        hash: v["hash"].as_str().unwrap().to_string(),
        header: v["header"].clone(),
        receipts: v["receipts"].as_array().cloned(),
        block: if v["block"].is_null() { None } else { Some(v["block"].clone()) },
    }
}

/// The blocks around the 2026-10-11 cutoff, from ethverify's fixtures
/// (26,165,479-26,165,482; B_N = 26,165,481), in the same shape.
pub fn cutoff_block(n: u64) -> FixtureBlock {
    let doc = read_json(&format!("{ETHVERIFY_FIXTURES}/block-{n}.json"));
    let full = read_json(&format!("{ETHVERIFY_FIXTURES}/transactions-{n}.json"));
    let mut header = doc["header"].clone();
    header.as_object_mut().unwrap().remove("transactions");
    FixtureBlock {
        number: n,
        hash: header["hash"].as_str().unwrap().to_string(),
        header,
        receipts: doc["receipts"].as_array().cloned(),
        block: Some(full["block"].clone()),
    }
}

/// Answers one call: `Ok(result)` or `Err(error object)`.
pub type Handler = Arc<dyn Fn(&str, &Value) -> Result<Value, Value> + Send + Sync>;

fn block_number(params: &Value) -> u64 {
    u64::from_str_radix(params[0].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// A JSON-RPC server answering from `blocks`.
pub fn chain_handler(blocks: Vec<FixtureBlock>) -> Handler {
    let by_number: BTreeMap<u64, FixtureBlock> = blocks.into_iter().map(|b| (b.number, b)).collect();
    Arc::new(move |method, params| {
        let not_found = || Err(json!({"code": -32000, "message": "not in the fixture"}));
        match method {
            "eth_getBlockByNumber" => {
                let Some(b) = by_number.get(&block_number(params)) else { return not_found() };
                if params[1].as_bool() == Some(true) {
                    b.block.clone().map_or_else(not_found, Ok)
                } else {
                    Ok(b.header.clone())
                }
            }
            "eth_getBlockReceipts" => {
                let h = params[0].as_str().unwrap().to_ascii_lowercase();
                match by_number.values().find(|b| b.hash == h) {
                    Some(b) => b.receipts.clone().map(Value::Array).map_or_else(not_found, Ok),
                    None => not_found(),
                }
            }
            _ => Err(json!({"code": -32601, "message": format!("the method {method} does not exist")})),
        }
    })
}

fn q(v: u64) -> Value {
    json!(format!("0x{v:x}"))
}

fn h32(v: B256) -> Value {
    json!(format!("{v:#x}"))
}

/// The `eth_getBlockByNumber(n, false)` answer of a header (Osaka fields).
pub fn header_json(h: &Header) -> Value {
    let f = h.fields();
    let mut m = json!({
        "parentHash": h32(f.parent_hash),
        "sha3Uncles": h32(f.ommers_hash),
        "miner": json!(format!("{:#x}", f.beneficiary)),
        "stateRoot": h32(f.state_root),
        "transactionsRoot": h32(f.transactions_root),
        "receiptsRoot": h32(f.receipts_root),
        "logsBloom": json!(format!("0x{}", ethverify::alloy_primitives::hex::encode(f.logs_bloom.as_slice()))),
        "difficulty": json!(format!("{:#x}", f.difficulty)),
        "number": q(f.number),
        "gasLimit": q(f.gas_limit),
        "gasUsed": q(f.gas_used),
        "timestamp": q(f.timestamp),
        "extraData": json!(format!("0x{}", ethverify::alloy_primitives::hex::encode(&f.extra_data))),
        "mixHash": h32(f.mix_hash),
        "nonce": json!(format!("0x{}", ethverify::alloy_primitives::hex::encode(f.nonce.as_slice()))),
        "hash": h32(h.hash()),
    });
    let o = m.as_object_mut().unwrap();
    if let Some(v) = f.base_fee_per_gas {
        o.insert("baseFeePerGas".into(), q(v));
    }
    if let Some(v) = f.withdrawals_root {
        o.insert("withdrawalsRoot".into(), h32(v));
    }
    if let Some(v) = f.blob_gas_used {
        o.insert("blobGasUsed".into(), q(v));
    }
    if let Some(v) = f.excess_blob_gas {
        o.insert("excessBlobGas".into(), q(v));
    }
    if let Some(v) = f.parent_beacon_block_root {
        o.insert("parentBeaconBlockRoot".into(), h32(v));
    }
    if let Some(v) = f.requests_hash {
        o.insert("requestsHash".into(), h32(v));
    }
    m
}

/// A bloom of one unrelated item: not zero, and excluding every address of
/// A_N, so it proves the block holds no log of the set.
pub fn unrelated_bloom() -> ethverify::Bloom {
    let mut b = [0u8; 256];
    ethverify::bloom_accrue(&mut b, b"a synthetic block without logs of A_N");
    let bloom = ethverify::Bloom::from(b);
    for a in eth::contracts::address_set() {
        assert!(!ethverify::bloom_has(&b, a.as_slice()), "the synthetic bloom must exclude {a}");
    }
    bloom
}

/// `n` linked Osaka headers numbered from `first`, the first stamped
/// `first_ts` and each 12 seconds after its parent, with a bloom that
/// proves absence: a chain the scan links and checks without receipts.
pub fn synthetic_chain(first: u64, n: u64, first_ts: u64) -> Vec<Header> {
    let bloom = unrelated_bloom();
    let mut out: Vec<Header> = Vec::new();
    for i in 0..n {
        let inner = ethverify::alloy_consensus::Header {
            parent_hash: out.last().map_or(B256::repeat_byte(0x65), Header::hash),
            number: first + i,
            timestamp: first_ts + 12 * i,
            gas_limit: 60_000_000,
            logs_bloom: bloom,
            base_fee_per_gas: Some(7),
            withdrawals_root: Some(B256::repeat_byte(1)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(2)),
            requests_hash: Some(B256::repeat_byte(3)),
            ..Default::default()
        };
        out.push(Header::from_fields(inner, Schema::Osaka).unwrap());
    }
    out
}

/// A server answering the headers of a synthetic chain.
pub fn synthetic_handler(headers: &[Header]) -> Handler {
    let by_number: BTreeMap<u64, Value> = headers.iter().map(|h| (h.number(), header_json(h))).collect();
    Arc::new(move |method, params| match method {
        "eth_getBlockByNumber" => match by_number.get(&block_number(params)) {
            Some(v) => Ok(v.clone()),
            None => Err(json!({"code": -32000, "message": "header not found"})),
        },
        _ => Err(json!({"code": -32601, "message": format!("the method {method} does not exist")})),
    })
}

/// A handler that answers like `inner` for its first `n` calls and then
/// fails every call, as a server that went away.
pub fn dying(inner: Handler, n: u64) -> Handler {
    let count = Arc::new(AtomicU64::new(0));
    Arc::new(move |method, params| {
        if count.fetch_add(1, Ordering::Relaxed) >= n {
            return Err(json!({"code": -32000, "message": "gone"}));
        }
        inner(method, params)
    })
}

/// Per URL, the statuses (and Retry-After seconds) of the next exchanges.
pub type StatusQueue = BTreeMap<String, Vec<(u16, Option<u64>)>>;

/// A mock transport: each URL has a JSON-RPC handler or a set of beacon
/// GET answers. It counts requests per URL, records the body limit of each
/// exchange, and, like a real transport, fails an answer over its limit.
#[derive(Default)]
pub struct Mock {
    pub rpc: Mutex<BTreeMap<String, Handler>>,
    pub get: Mutex<BTreeMap<String, (u16, String)>>,
    pub status: Mutex<StatusQueue>,
    pub requests: Mutex<BTreeMap<String, u64>>,
    pub limits: Mutex<Vec<(String, u64)>>,
    pub calls: AtomicU64,
    pub methods: Mutex<BTreeMap<String, u64>>,
    /// When each POST to a URL arrived.
    pub times: Mutex<BTreeMap<String, Vec<Instant>>>,
}

impl Mock {
    pub fn new() -> Arc<Mock> {
        Arc::new(Mock::default())
    }

    pub fn serve(&self, url: &str, h: Handler) {
        self.rpc.lock().unwrap().insert(url.to_string(), h);
    }

    /// Answers a GET of `url` (full URL) with a status and body.
    pub fn serve_get(&self, url: &str, status: u16, body: impl Into<String>) {
        self.get.lock().unwrap().insert(url.to_string(), (status, body.into()));
    }

    /// The next exchanges with `url` get these HTTP statuses first.
    pub fn fail_next(&self, url: &str, statuses: &[u16]) {
        self.status.lock().unwrap().entry(url.to_string()).or_default().extend(statuses.iter().map(|&s| (s, None)));
    }

    /// The next exchange with `url` gets `status` with `Retry-After: secs`.
    pub fn fail_next_with_retry_after(&self, url: &str, status: u16, secs: u64) {
        self.status.lock().unwrap().entry(url.to_string()).or_default().push((status, Some(secs)));
    }

    pub fn requests(&self, url: &str) -> u64 {
        self.requests.lock().unwrap().get(url).copied().unwrap_or(0)
    }

    /// Calls of `method` answered by any server.
    pub fn method_calls(&self, method: &str) -> u64 {
        self.methods.lock().unwrap().get(method).copied().unwrap_or(0)
    }

    fn count(&self, call: &Value) {
        let m = call["method"].as_str().unwrap_or_default().to_string();
        *self.methods.lock().unwrap().entry(m).or_default() += 1;
    }
}

fn answer(h: &Handler, call: &Value) -> Value {
    let id = call["id"].clone();
    match h(call["method"].as_str().unwrap(), &call["params"]) {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => json!({"jsonrpc": "2.0", "id": id, "error": error}),
    }
}

impl Transport for Mock {
    fn post_json(&self, url: &str, body: &[u8], _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        self.times.lock().unwrap().entry(url.to_string()).or_default().push(Instant::now());
        *self.requests.lock().unwrap().entry(url.to_string()).or_default() += 1;
        let request: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let label = match &request {
            Value::Array(calls) => calls.first().map_or("", |c| c["method"].as_str().unwrap_or("")).to_string(),
            call => call["method"].as_str().unwrap_or("").to_string(),
        };
        self.limits.lock().unwrap().push((label, max_body));
        if let Some(statuses) = self.status.lock().unwrap().get_mut(url) {
            if !statuses.is_empty() {
                let (status, retry_after) = statuses.remove(0);
                return Ok(HttpReply {
                    status,
                    body: b"busy".to_vec(),
                    retry_after: retry_after.map(Duration::from_secs),
                });
            }
        }
        let h = self.rpc.lock().unwrap().get(url).cloned().ok_or_else(|| format!("no server at {url}"))?;
        let reply = match &request {
            Value::Array(calls) => {
                self.calls.fetch_add(calls.len() as u64, Ordering::Relaxed);
                calls.iter().for_each(|c| self.count(c));
                // Answer in reverse order: clients must match ids.
                Value::Array(calls.iter().rev().map(|c| answer(&h, c)).collect())
            }
            call => {
                self.calls.fetch_add(1, Ordering::Relaxed);
                self.count(call);
                answer(&h, call)
            }
        };
        let body = serde_json::to_vec(&reply).unwrap();
        if body.len() as u64 > max_body {
            return Err(format!("reading the body: more than {max_body} bytes"));
        }
        Ok(HttpReply { status: 200, body, retry_after: None })
    }

    fn get_json(&self, url: &str, _timeout: Duration, max_body: u64) -> Result<HttpReply, String> {
        *self.requests.lock().unwrap().entry(url.to_string()).or_default() += 1;
        match self.get.lock().unwrap().get(url) {
            Some((_, body)) if body.len() as u64 > max_body => Err(format!("more than {max_body} bytes")),
            Some((status, body)) => {
                Ok(HttpReply { status: *status, body: body.clone().into_bytes(), retry_after: None })
            }
            None => Ok(HttpReply { status: 404, body: b"not found".to_vec(), retry_after: None }),
        }
    }
}

/// Fast retries for tests.
pub fn quick_retry() -> RetryPolicy {
    RetryPolicy {
        attempts: 3,
        base_delay: Duration::from_millis(1),
        max_delay: Duration::from_millis(2),
        ..RetryPolicy::default()
    }
}

/// A client over the mock servers at `urls`, mixed at random.
pub fn client(mock: &Arc<Mock>, urls: &[&str]) -> RpcClient {
    let endpoints = urls.iter().map(|u| Endpoint::new(*u, *u).with_rate(1_000_000.0).with_batch(7)).collect::<Vec<_>>();
    RpcClient::new(mock.clone(), endpoints, quick_retry()).unwrap()
}

/// A handler that answers from `inner` and then lets `tamper` change the
/// result of each call.
pub fn tampered(inner: Handler, tamper: impl Fn(&str, &Value, &mut Value) + Send + Sync + 'static) -> Handler {
    Arc::new(move |method, params| {
        let mut r = inner(method, params)?;
        tamper(method, params, &mut r);
        Ok(r)
    })
}
