//! A store in the mainnet format for the tests of serving the history
//! (D130's `sync/history`): what a node's full check writes, made offline.
//!
//! - An unchecked segment from A_N's history start (block 13,360,863, its
//!   parent the chain start's hash) through block 26,165,479 (ending at its
//!   real hash and time), holding `leaves` synthetic logs of Memes below it,
//!   one per block, each shaped as an ERC-1155 `TransferSingle` (four
//!   topics, 64 bytes of data: the size of most real leaves, so 417,143 of
//!   them make a bundle of about 132 MB, the size of mainnet's). Their topics
//!   and data are test values: no wallet.
//! - The checked scan of the real blocks after it (26,165,480-26,165,482,
//!   ethverify's fixtures of the cutoff of 2026-10-11), linked to the
//!   segment by hash, which records that day's boundary (cycle 20,737, B_N
//!   = 26,165,481) as a mainnet node's scan does. The scan reads block
//!   26,165,479's header to link to the segment's end. These blocks hold no
//!   log of A_N.
//!
//! Shared by node-compute's unit tests (`src/source.rs`) and the node's
//! integration tests (`crates/node/tests/history_serve.rs`), with `#[path]`.

#![allow(dead_code)] // each user takes part of it

use eth::store::Segment;
use eth::{Endpoint, FinalizedAnchor, HttpReply, IngestedLog, RetryPolicy, RpcClient, ScanConfig, Scanner, Store};
use eth::{SegmentSink, Transport};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Bytes, B256};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// The fixtures' first block.
pub const FIRST: u64 = 26_165_479;
/// B_N of 2026-10-11, stamped 23:59:59.
pub const B_N: u64 = 26_165_481;
/// B_N + 1, the last block scanned.
pub const LAST: u64 = 26_165_482;
/// The cycle of 2026-10-11.
pub const DAY: u32 = 20_737;
/// The live history's leaves on 2026-11-02 (cycle 20,759).
pub const MAINNET_LEAVES: u64 = 417_143;

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../ethverify/tests/fixtures")
}

fn read(path: PathBuf) -> Value {
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    serde_json::from_str(&text).unwrap()
}

/// One fixture block: its header answer, its receipts, its full block.
struct Block {
    hash: String,
    header: Value,
    receipts: Value,
    full: Value,
}

fn block(n: u64) -> Block {
    let doc = read(fixtures().join(format!("block-{n}.json")));
    let full = read(fixtures().join(format!("transactions-{n}.json")));
    let mut header = doc["header"].clone();
    header.as_object_mut().unwrap().remove("transactions");
    Block {
        hash: header["hash"].as_str().unwrap().to_ascii_lowercase(),
        header,
        receipts: doc["receipts"].clone(),
        full: full["block"].clone(),
    }
}

/// A JSON-RPC server answering from the four fixture blocks.
pub struct FixtureChain {
    blocks: BTreeMap<u64, Block>,
}

impl FixtureChain {
    pub fn new() -> Self {
        FixtureChain { blocks: (FIRST..=LAST).map(|n| (n, block(n))).collect() }
    }

    fn answer(&self, call: &Value) -> Value {
        let id = call["id"].clone();
        let params = &call["params"];
        let found = match call["method"].as_str().unwrap_or_default() {
            "eth_getBlockByNumber" => {
                let n = u64::from_str_radix(params[0].as_str().unwrap_or("").trim_start_matches("0x"), 16).ok();
                n.and_then(|n| self.blocks.get(&n)).map(|b| {
                    if params[1].as_bool() == Some(true) {
                        b.full.clone()
                    } else {
                        b.header.clone()
                    }
                })
            }
            "eth_getBlockReceipts" => {
                let h = params[0].as_str().unwrap_or("").to_ascii_lowercase();
                self.blocks.values().find(|b| b.hash == h).map(|b| b.receipts.clone())
            }
            _ => None,
        };
        match found {
            Some(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
            None => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": "not in the fixture"}}),
        }
    }

    /// The hash of block `n` (one of the four).
    pub fn hash(&self, n: u64) -> B256 {
        self.blocks[&n].hash.parse().unwrap()
    }

    fn field(&self, n: u64, k: &str) -> String {
        self.blocks[&n].header[k].as_str().unwrap().to_string()
    }
}

impl Transport for FixtureChain {
    fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<HttpReply, String> {
        let request: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
        let reply = match &request {
            Value::Array(calls) => Value::Array(calls.iter().map(|c| self.answer(c)).collect()),
            c => self.answer(c),
        };
        Ok(HttpReply { status: 200, body: serde_json::to_vec(&reply).unwrap(), retry_after: None })
    }
    fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<HttpReply, String> {
        Err("no beacon server here".into())
    }
}

/// The timestamp the synthetic chain gives block `n` below the fixtures:
/// twelve seconds a block back from block 26,165,479's.
fn stamp(first_ts: u64, n: u64) -> u64 {
    first_ts - 12 * (FIRST - n)
}

/// `leaves` synthetic logs of Memes from A_N's history start to block
/// 26,165,478, one per block.
pub fn logs(leaves: u64, first_ts: u64) -> Vec<IngestedLog> {
    let start = eth::contracts::HISTORY_START;
    let span = FIRST - 1 - start;
    let stride = (span / leaves.max(1)).max(1);
    (0..leaves)
        .map(|i| {
            let n = start + i * stride;
            IngestedLog {
                block_number: n,
                block_hash: keccak256([b"test block".as_slice(), &n.to_be_bytes()].concat()),
                block_timestamp: stamp(first_ts, n),
                tx_index: i % 7,
                tx_hash: keccak256([b"test tx".as_slice(), &n.to_be_bytes()].concat()),
                log_index: i % 5,
                address: eth::contracts::MEMES.address,
                topics: vec![
                    B256::repeat_byte(0xc3),
                    keccak256([b"operator".as_slice(), &i.to_be_bytes()].concat()),
                    keccak256([b"from".as_slice(), &i.to_be_bytes()].concat()),
                    keccak256([b"to".as_slice(), &i.to_be_bytes()].concat()),
                ],
                data: Bytes::from([i.to_be_bytes().repeat(4), 1u64.to_be_bytes().repeat(4)].concat()),
            }
        })
        .collect()
}

/// Writes the store of `leaves` synthetic logs and the scanned fixture
/// blocks into `dir` (a node's `eth/store`), and closes it. With
/// `through_b_n`, the scan stops at B_N, so the boundary is not recorded
/// yet (a seed archive's store, which the node scans on from).
pub fn write(dir: &Path, leaves: u64, through_b_n: bool) {
    let chain = Arc::new(FixtureChain::new());
    let first_ts = u64::from_str_radix(chain.field(FIRST, "timestamp").trim_start_matches("0x"), 16).unwrap();
    let mut store = Store::open(dir).unwrap();
    let segment = Segment::unchecked(
        (eth::contracts::HISTORY_START, FIRST),
        eth::contracts::CHAIN_START.1,
        (chain.hash(FIRST), first_ts),
        &eth::contracts::address_set(),
        logs(leaves, first_ts),
    )
    .unwrap();
    store.commit(segment).unwrap();
    let to = if through_b_n { B_N } else { LAST };
    scan(&chain, &mut store, FIRST + 1, to);
}

/// The checked scan of fixture blocks `from..=to` into `store`.
pub fn scan(chain: &Arc<FixtureChain>, store: &mut Store, from: u64, to: u64) {
    let rpc = RpcClient::new(
        chain.clone(),
        vec![Endpoint::new("fixtures", "https://fixtures.invalid").with_rate(1_000_000.0).with_batch(4)],
        RetryPolicy { attempts: 1, ..RetryPolicy::default() },
    )
    .unwrap();
    let mut cfg = ScanConfig::mainnet();
    cfg.segment_blocks = 2;
    cfg.workers = 1;
    let anchor = FinalizedAnchor::assumed(to, chain.hash(to));
    Scanner::new(&rpc, cfg).unwrap().scan(store, &anchor, from, to).unwrap();
}

/// Scans the rest of the fixture blocks into the store at `dir`: what a
/// node seeded with a store through B_N does once it runs.
pub fn scan_on(dir: &Path) {
    let chain = Arc::new(FixtureChain::new());
    let mut store = Store::open(dir).unwrap();
    let from = store.last_commit().unwrap().to() + 1;
    scan(&chain, &mut store, from, LAST);
}

/// Copies the files a seed archive holds (`ingest.log`, `ingest.commit`)
/// from one store directory to another, as the infrastructure seeded its
/// nodes.
pub fn seed(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for f in ["ingest.log", "ingest.commit"] {
        std::fs::copy(from.join(f), to.join(f)).unwrap();
    }
}
