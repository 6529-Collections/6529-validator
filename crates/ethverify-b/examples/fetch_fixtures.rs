//! Fetches this crate's test fixtures.
//!
//! ```text
//! cargo run -p ethverify-b --features fetch --example fetch-fixtures [MODE]
//! ```
//!
//! Network access is confined to this tool: it calls the system's `curl`, so
//! the crate needs no HTTP dependency, and the tests read only the saved files.
//! It is polite: batches of at most 25 requests and about 8 requests a second.
//!
//! Modes (default `all`; `mainnet` is the first four):
//!
//! - `cutoff` (mainnet, PublicNode; the recorded files came from 6529's
//!   JSON-RPC server):
//!   blocks 26,165,479-26,165,482 (the P27 appendix-A cutoff pair B_N,
//!   B_N+1 with two parents), each with its full transaction list
//!   (`eth_getBlockByNumber(n, true)`) and every receipt, fetched one
//!   transaction at a time (`eth_getTransactionReceipt`; the endpoint has no
//!   `eth_getBlockReceipts`).
//! - `recent` (mainnet): one recent finalized block holding type-3 and
//!   type-4 transactions, with its transactions and receipts, and at that
//!   block `eth_getProof` of the Manifold lazy-claim contract with storage
//!   slots 0-3 and of an address that holds no account, as the endpoint
//!   serves an absence proof.
//! - `history` (mainnet): blocks 1,150,000 (Homestead's first) and
//!   4,369,999 (the last before Byzantium), with transactions and receipts:
//!   state-root receipts, legacy transactions with and without EIP-155, and
//!   a contract creation; and block 16,059,814, which holds the FirstGM burn
//!   transaction of P26 §3.4.
//! - `forks` (mainnet): for every registry fork, the first block under it
//!   and the block before (the genesis block alone for Frontier), headers
//!   only.
//! - `sepolia` (a public Sepolia endpoint): Glamsterdam's transition pair on
//!   Sepolia, P27 §2.5's first vector source: the last block before the
//!   Amsterdam activation (timestamp 1,791,294,816) and the first at or
//!   after it, and a recent Amsterdam block with its transactions and
//!   receipts. `sepolia-block N` refetches such a block by number.
//!
//! The data is trimmed to what verification reads: block JSON without the
//! withdrawal and uncle lists, transactions without their sender and block
//! fields, and receipts without per-receipt blooms (the receipt trie check
//! recomputes them from the logs). The fixtures README is maintained by hand.

#[path = "../tests/support/json.rs"]
mod json;

use json::Json;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAINNET_RPC: &str = "https://ethereum-rpc.publicnode.com";
const SEPOLIA_RPC: &str = "https://ethereum-sepolia-rpc.publicnode.com";
/// Glamsterdam (Amsterdam) activation on Sepolia, from P27 §2.5.
const SEPOLIA_AMSTERDAM: u64 = 1_791_294_816;
const BATCH: usize = 25;
const PER_REQUEST: Duration = Duration::from_millis(125);
const CUTOFF_BLOCKS: std::ops::RangeInclusive<u64> = 26_165_479..=26_165_482;
const CLAIM_CONTRACT: &str = "0x26bbea7803dcac346d5f5f135b57cf2c752a02be";
const SLOTS: [&str; 4] = ["0x0", "0x1", "0x2", "0x3"];
/// An address that holds no account on mainnet, for the absence proof.
const ABSENT_ACCOUNT: &str = "0x6529652965296529652965296529652965296529";
/// Historical blocks fetched whole: state-root receipts, legacy
/// transactions with and without EIP-155, a contract creation, and the
/// FirstGM burn.
const HISTORY: [(u64, &str); 3] = [
    (1_150_000, "Homestead's first block: state-root receipts, pre-EIP-155 transactions, a contract creation"),
    (4_369_999, "The last block before Byzantium: state-root receipts; legacy transactions with and without EIP-155"),
    (
        16_059_814,
        "P26 §3.4: the block of the FirstGM burn transaction (registry firstgm_burn_tx \
         0xa6c27335d3c4f87064a938e987e36525885cc3d136ebb726f4c5d374c0d2d854)",
    ),
];

/// Mainnet forks and their activations, as the execution specifications
/// list them; the crate's registry is checked against these blocks.
enum Act {
    Block(u64),
    Timestamp(u64),
}

const FORKS: [(&str, Act); 20] = [
    ("Frontier", Act::Block(0)),
    ("Homestead", Act::Block(1_150_000)),
    ("DaoFork", Act::Block(1_920_000)),
    ("TangerineWhistle", Act::Block(2_463_000)),
    ("SpuriousDragon", Act::Block(2_675_000)),
    ("Byzantium", Act::Block(4_370_000)),
    ("Constantinople", Act::Block(7_280_000)),
    ("Istanbul", Act::Block(9_069_000)),
    ("MuirGlacier", Act::Block(9_200_000)),
    ("Berlin", Act::Block(12_244_000)),
    ("London", Act::Block(12_965_000)),
    ("ArrowGlacier", Act::Block(13_773_000)),
    ("GrayGlacier", Act::Block(15_050_000)),
    ("Paris", Act::Block(15_537_394)),
    ("Shanghai", Act::Timestamp(1_681_338_455)),
    ("Cancun", Act::Timestamp(1_710_338_135)),
    ("Prague", Act::Timestamp(1_746_612_311)),
    ("Osaka", Act::Timestamp(1_764_798_551)),
    ("Bpo1", Act::Timestamp(1_765_290_071)),
    ("Bpo2", Act::Timestamp(1_767_747_671)),
];

struct Client {
    url: &'static str,
    next_id: u64,
    scratch: PathBuf,
    requests: usize,
}

impl Client {
    fn new(url: &'static str) -> Client {
        let scratch = std::env::temp_dir().join(format!("ethverify-b-fetch-{}", std::process::id()));
        std::fs::create_dir_all(&scratch).expect("create scratch directory");
        Client { url, next_id: 1, scratch, requests: 0 }
    }

    /// Sends calls in batches of at most 25 and returns their results in order.
    fn batch(&mut self, calls: &[(&str, String)]) -> Vec<Json> {
        let mut results = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(BATCH) {
            let started = Instant::now();
            results.extend(self.send(chunk));
            let budget = PER_REQUEST * chunk.len() as u32;
            if let Some(rest) = budget.checked_sub(started.elapsed()) {
                std::thread::sleep(rest);
            }
        }
        results
    }

    fn call(&mut self, method: &str, params: String) -> Json {
        self.batch(&[(method, params)]).pop().expect("one result")
    }

    fn send(&mut self, chunk: &[(&str, String)]) -> Vec<Json> {
        let first_id = self.next_id;
        self.next_id += chunk.len() as u64;
        let body: Vec<String> = chunk
            .iter()
            .enumerate()
            .map(|(i, (method, params))| {
                format!(r#"{{"jsonrpc":"2.0","id":{},"method":"{}","params":{}}}"#, first_id + i as u64, method, params)
            })
            .collect();
        let body = format!("[{}]", body.join(","));
        let file = self.scratch.join("request.json");
        std::fs::write(&file, body).expect("write request body");
        for attempt in 0..4 {
            if attempt > 0 {
                std::thread::sleep(Duration::from_secs(2 * attempt));
            }
            self.requests += chunk.len();
            let out = Command::new("curl")
                .args(["-sS", "--fail", "-m", "120", "-X", "POST", "-H", "Content-Type: application/json"])
                .arg("--data-binary")
                .arg(format!("@{}", file.display()))
                .arg(self.url)
                .output()
                .expect("run curl");
            if !out.status.success() {
                eprintln!("curl failed (attempt {attempt}): {}", String::from_utf8_lossy(&out.stderr));
                continue;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let parsed = match Json::parse(&text) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("bad JSON (attempt {attempt}): {e}");
                    continue;
                }
            };
            let Some(items) = parsed.as_arr() else {
                eprintln!("batch answer is not an array (attempt {attempt}): {}", parsed.to_compact());
                continue;
            };
            let mut by_id: Vec<Option<Json>> = vec![None; chunk.len()];
            let mut failed = false;
            for item in items {
                let id: u64 = match item.get("id") {
                    Some(Json::Num(n)) => n.parse().unwrap_or(0),
                    _ => 0,
                };
                if let Some(err) = item.get("error") {
                    eprintln!("RPC error for id {id}: {}", err.to_compact());
                    failed = true;
                    continue;
                }
                if id >= first_id && id < first_id + chunk.len() as u64 {
                    by_id[(id - first_id) as usize] = item.get("result").cloned();
                }
            }
            if failed || by_id.iter().any(|r| r.is_none()) {
                continue;
            }
            return by_id.into_iter().map(|r| r.expect("checked above")).collect();
        }
        panic!("giving up after 4 attempts");
    }

    fn block(&mut self, number: u64, full: bool) -> Json {
        self.call("eth_getBlockByNumber", format!(r#"["{}",{full}]"#, hex_u64(number)))
    }
}

fn hex_u64(v: u64) -> String {
    format!("0x{v:x}")
}

fn quantity(v: &Json) -> u64 {
    let s = v.str().strip_prefix("0x").expect("0x quantity");
    u64::from_str_radix(s, 16).expect("hex quantity")
}

fn str_json(s: &str) -> Json {
    Json::Str(s.to_string())
}

/// The block's header JSON without transaction, withdrawal and uncle lists,
/// plus the transaction count.
fn trim_block(block: &Json) -> Json {
    let Json::Obj(members) = block else { panic!("block is not an object") };
    let mut out: Vec<(String, Json)> = Vec::new();
    for (k, v) in members {
        if matches!(k.as_str(), "transactions" | "withdrawals" | "uncles") {
            continue;
        }
        out.push((k.clone(), v.clone()));
    }
    let count = block.at("transactions").arr().len();
    out.push(("transactionCount".into(), Json::Num(count.to_string())));
    Json::Obj(out)
}

/// A transaction's fields that its canonical encoding holds, plus its
/// reported hash and index. The sender and block fields are dropped, and
/// for types 2-4 the effective `gasPrice` the endpoint adds.
fn trim_transaction(t: &Json, block_hash: &str, index: usize) -> Json {
    assert_eq!(t.at("blockHash").str(), block_hash, "transaction from another block");
    assert_eq!(quantity(t.at("transactionIndex")), index as u64, "transaction out of position");
    let ty = quantity(t.at("type"));
    const KEYS: [&str; 20] = [
        "hash",
        "transactionIndex",
        "type",
        "chainId",
        "nonce",
        "gasPrice",
        "maxPriorityFeePerGas",
        "maxFeePerGas",
        "gas",
        "to",
        "value",
        "input",
        "accessList",
        "maxFeePerBlobGas",
        "blobVersionedHashes",
        "authorizationList",
        "v",
        "yParity",
        "r",
        "s",
    ];
    let out = KEYS
        .iter()
        .filter(|&&k| !(k == "gasPrice" && ty >= 2))
        .filter_map(|&k| t.get(k).map(|v| (k.to_string(), v.clone())))
        .collect();
    Json::Obj(out)
}

/// The receipt fields that the receipt trie commits to, plus identifiers.
fn trim_receipt(r: &Json, block_hash: &str, index: usize) -> Json {
    assert_eq!(r.at("blockHash").str(), block_hash, "receipt from another block");
    assert_eq!(quantity(r.at("transactionIndex")), index as u64, "receipt out of position");
    let mut out: Vec<(String, Json)> = vec![
        ("transactionHash".into(), r.at("transactionHash").clone()),
        ("transactionIndex".into(), r.at("transactionIndex").clone()),
        ("type".into(), r.get("type").cloned().unwrap_or(str_json("0x0"))),
    ];
    if let Some(status) = r.get("status") {
        out.push(("status".into(), status.clone()));
    } else {
        out.push(("root".into(), r.at("root").clone()));
    }
    out.push(("cumulativeGasUsed".into(), r.at("cumulativeGasUsed").clone()));
    let logs: Vec<Json> = r
        .at("logs")
        .arr()
        .iter()
        .map(|l| {
            Json::Obj(vec![
                ("address".into(), l.at("address").clone()),
                ("topics".into(), l.at("topics").clone()),
                ("data".into(), l.at("data").clone()),
                ("logIndex".into(), l.at("logIndex").clone()),
            ])
        })
        .collect();
    out.push(("logs".into(), Json::Arr(logs)));
    Json::Obj(out)
}

/// What a block fixture holds besides the header.
#[derive(Clone, Copy)]
struct Parts {
    transactions: bool,
    receipts: bool,
}

fn fetch_block(c: &mut Client, number: u64, date: &str, note: &str, parts: Parts) -> Json {
    let block = c.block(number, parts.transactions);
    let hash = block.at("hash").str().to_string();
    let txs = block.at("transactions").arr();
    let tx_hashes: Vec<String> =
        txs.iter().map(|t| if parts.transactions { t.at("hash").str() } else { t.str() }.to_string()).collect();
    eprintln!("block {number}: {} transactions", tx_hashes.len());
    let mut methods = vec![format!("eth_getBlockByNumber(number, {})", parts.transactions)];
    if parts.receipts {
        methods.push("eth_getTransactionReceipt per transaction".into());
    }
    let mut fixture = vec![
        ("source".into(), str_json(c.url)),
        ("fetched".into(), str_json(date)),
        ("methods".into(), str_json(&methods.join("; "))),
        ("note".into(), str_json(note)),
        ("block".into(), trim_block(&block)),
    ];
    if parts.transactions {
        let trimmed: Vec<Json> = txs.iter().enumerate().map(|(i, t)| trim_transaction(t, &hash, i)).collect();
        fixture.push(("transactions".into(), Json::Arr(trimmed)));
    }
    if parts.receipts {
        let calls: Vec<(&str, String)> =
            tx_hashes.iter().map(|h| ("eth_getTransactionReceipt", format!(r#"["{h}"]"#))).collect();
        let receipts = c.batch(&calls);
        let receipts: Vec<Json> = receipts.iter().enumerate().map(|(i, r)| trim_receipt(r, &hash, i)).collect();
        fixture.push(("receipts".into(), Json::Arr(receipts)));
    }
    Json::Obj(fixture)
}

fn tx_types(block: &Json) -> Vec<String> {
    block.at("transactions").arr().iter().map(|t| t.at("type").str().to_string()).collect()
}

fn write(dir: &Path, name: &str, value: &Json) {
    let path = dir.join(name);
    std::fs::write(&path, value.to_pretty()).expect("write fixture");
    eprintln!("wrote {}", path.display());
}

/// Civil date (UTC) of the current time, from days since 1970-01-01.
fn today_utc() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock after 1970").as_secs();
    let z = (secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

const FULL: Parts = Parts { transactions: true, receipts: true };

fn cutoff(c: &mut Client, dir: &Path, date: &str) {
    for n in CUTOFF_BLOCKS {
        let note = "P27 appendix A: B_N = 26,165,481 for t_N = 2026-10-11T00:00:00Z (cycle day 20,737)";
        let fixture = fetch_block(c, n, date, note, FULL);
        write(dir, &format!("block-{n}.json"), &fixture);
    }
}

fn proof_fixture(c: &mut Client, address: &str, slots: &[&str], block: u64, date: &str) -> Json {
    let slots: Vec<String> = slots.iter().map(|s| format!("\"{s}\"")).collect();
    let proof = c.call("eth_getProof", format!(r#"["{address}",[{}],"{}"]"#, slots.join(","), hex_u64(block)));
    Json::Obj(vec![
        ("source".into(), str_json(MAINNET_RPC)),
        ("fetched".into(), str_json(date)),
        ("methods".into(), str_json("eth_getProof(address, slots, blockNumber)")),
        ("blockNumber".into(), str_json(&hex_u64(block))),
        ("proof".into(), proof),
    ])
}

fn recent(c: &mut Client, dir: &Path, date: &str) {
    // Scan back from the finalized head and keep the smallest block with
    // type-3 and type-4 transactions.
    let finalized = quantity(c.call("eth_getBlockByNumber", r#"["finalized",false]"#.into()).at("number"));
    eprintln!("finalized head: {finalized}");
    let mut best: Option<(u64, usize)> = None;
    let mut scanned = 0u64;
    while scanned < 40 && (best.is_none() || scanned < 12) {
        let calls: Vec<(&str, String)> = (scanned..scanned + 4)
            .map(|k| ("eth_getBlockByNumber", format!(r#"["{}",true]"#, hex_u64(finalized - k))))
            .collect();
        for block in c.batch(&calls) {
            let types = tx_types(&block);
            let n = quantity(block.at("number"));
            let has3 = types.iter().any(|t| t == "0x3");
            let has4 = types.iter().any(|t| t == "0x4");
            eprintln!("block {n}: {} txs, type 3: {has3}, type 4: {has4}", types.len());
            if has3 && has4 && best.is_none_or(|(_, len)| types.len() < len) {
                best = Some((n, types.len()));
            }
        }
        scanned += 4;
    }
    let (recent, _) = best.expect("no finalized block with type-3 and type-4 transactions in the last 40");

    // The proofs first, while the block is still inside the proof window.
    write(dir, &format!("proof-{recent}.json"), &proof_fixture(c, CLAIM_CONTRACT, &SLOTS, recent, date));
    write(dir, &format!("proof-absent-{recent}.json"), &proof_fixture(c, ABSENT_ACCOUNT, &["0x0"], recent, date));

    let note = "A recent finalized block holding type-3 (EIP-4844) and type-4 (EIP-7702) transactions";
    write(dir, &format!("block-{recent}.json"), &fetch_block(c, recent, date, note, FULL));
}

fn history(c: &mut Client, dir: &Path, date: &str) {
    for (n, note) in HISTORY {
        write(dir, &format!("block-{n}.json"), &fetch_block(c, n, date, note, FULL));
    }
}

/// The first block stamped at or after `t`, by bisection over block numbers
/// (timestamps increase along the chain).
fn first_at(c: &mut Client, t: u64, mut lo: u64, mut hi: u64) -> u64 {
    // Invariant: ts(lo) < t <= ts(hi).
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if quantity(c.block(mid, false).at("timestamp")) >= t {
            hi = mid;
        } else {
            lo = mid;
        }
    }
    hi
}

fn forks(c: &mut Client, dir: &Path, date: &str) {
    let head = quantity(c.call("eth_getBlockByNumber", r#"["finalized",false]"#.into()).at("number"));
    let mut entries = Vec::new();
    let mut lo = 15_537_394; // Paris: every timestamp fork is later
    for (name, act) in FORKS {
        let (activation, first) = match act {
            Act::Block(n) => (("activationBlock".to_string(), str_json(&hex_u64(n))), n),
            Act::Timestamp(t) => {
                let first = first_at(c, t, lo, head);
                lo = first;
                (("activationTimestamp".to_string(), str_json(&hex_u64(t))), first)
            }
        };
        eprintln!("{name}: first block {first}");
        let header = |c: &mut Client, n: u64| trim_block(&c.block(n, false));
        let previous = if first == 0 { Json::Null } else { header(c, first - 1) };
        entries.push(Json::Obj(vec![
            ("fork".into(), str_json(name)),
            activation,
            ("previous".into(), previous),
            ("first".into(), header(c, first)),
        ]));
    }
    let fixture = Json::Obj(vec![
        ("source".into(), str_json(MAINNET_RPC)),
        ("fetched".into(), str_json(date)),
        ("methods".into(), str_json("eth_getBlockByNumber(number, false)")),
        (
            "note".into(),
            str_json("Each mainnet fork's first block and the block before it (the genesis block alone for Frontier)"),
        ),
        ("forks".into(), Json::Arr(entries)),
    ]);
    write(dir, "forks.json", &fixture);
}

fn sepolia(dir: &Path, date: &str) {
    fn timestamp(c: &mut Client, n: u64) -> u64 {
        quantity(c.block(n, false).at("timestamp"))
    }
    let mut c = Client::new(SEPOLIA_RPC);
    let head = c.call("eth_getBlockByNumber", r#"["finalized",false]"#.into());
    let (hi_n, hi_ts) = (quantity(head.at("number")), quantity(head.at("timestamp")));
    assert!(hi_ts >= SEPOLIA_AMSTERDAM, "finalized head is before the activation");
    // Blocks never outnumber 12-second slots, so this start is at or below
    // the first block at the activation; step back until it is before it.
    let mut lo = hi_n - (hi_ts - SEPOLIA_AMSTERDAM) / 12;
    while timestamp(&mut c, lo) >= SEPOLIA_AMSTERDAM {
        lo -= 64;
    }
    let hi = first_at(&mut c, SEPOLIA_AMSTERDAM, lo, hi_n);
    let lo = hi - 1;
    eprintln!("Sepolia transition: {lo} before, {hi} at or after {SEPOLIA_AMSTERDAM}");
    // Headers only: the endpoint no longer serves receipts that old.
    let headers = Parts { transactions: false, receipts: false };
    let note = "Sepolia: last block before the Glamsterdam (Amsterdam) activation at 1,791,294,816";
    write(dir, &format!("sepolia-block-{lo}.json"), &fetch_block(&mut c, lo, date, note, headers));
    let note = "Sepolia: first block at or after the Glamsterdam (Amsterdam) activation";
    write(dir, &format!("sepolia-block-{hi}.json"), &fetch_block(&mut c, hi, date, note, headers));

    // A recent finalized Amsterdam block with receipts, for the receipt trie
    // and EIP-7708 transfer logs: the smallest of the last twelve blocks that
    // moves ETH in some transaction.
    let calls: Vec<(&str, String)> =
        (0..12).map(|k| ("eth_getBlockByNumber", format!(r#"["{}",true]"#, hex_u64(hi_n - k)))).collect();
    let mut best: Option<(u64, usize)> = None;
    for block in c.batch(&calls) {
        let txs = block.at("transactions").arr();
        let moves_eth = txs.iter().any(|t| t.at("value").str() != "0x0");
        let n = quantity(block.at("number"));
        if moves_eth && best.is_none_or(|(_, len)| txs.len() < len) {
            best = Some((n, txs.len()));
        }
    }
    let (recent, _) = best.expect("a recent Sepolia block that moves ETH");
    sepolia_recent(&mut c, dir, date, recent);
    let _ = std::fs::remove_dir_all(&c.scratch);
    eprintln!("sepolia: {} requests", c.requests);
}

/// A recent Sepolia Amsterdam block with transactions and receipts.
fn sepolia_recent(c: &mut Client, dir: &Path, date: &str, number: u64) {
    let note = "Sepolia: a recent finalized Amsterdam block with transactions and receipts (EIP-7708 transfer logs)";
    write(dir, &format!("sepolia-block-{number}.json"), &fetch_block(c, number, date, note, FULL));
}

fn main() {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures");
    std::fs::create_dir_all(&dir).expect("create fixtures directory");
    let date = today_utc();
    let which = std::env::args().nth(1).unwrap_or_else(|| "all".into());
    let mainnet = ["all", "mainnet"].contains(&which.as_str());
    let mut tasks: Vec<fn(&mut Client, &Path, &str)> = Vec::new();
    for (mode, task) in
        [("cutoff", cutoff as fn(&mut Client, &Path, &str)), ("recent", recent), ("history", history), ("forks", forks)]
    {
        if mainnet || which == mode {
            tasks.push(task);
        }
    }
    if !tasks.is_empty() {
        let mut c = Client::new(MAINNET_RPC);
        for task in tasks {
            task(&mut c, &dir, &date);
        }
        let _ = std::fs::remove_dir_all(&c.scratch);
        eprintln!("mainnet: {} requests", c.requests);
    }
    if which == "all" || which == "sepolia" {
        sepolia(&dir, &date);
    }
    if which == "sepolia-block" {
        // Refetch one Sepolia Amsterdam block whole, by number.
        let number: u64 = std::env::args().nth(2).and_then(|n| n.parse().ok()).expect("sepolia-block NUMBER");
        let mut c = Client::new(SEPOLIA_RPC);
        sepolia_recent(&mut c, &dir, &date, number);
        let _ = std::fs::remove_dir_all(&c.scratch);
    }
}
