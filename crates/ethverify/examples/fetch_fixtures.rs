//! Fetches the real Ethereum data that `tests/` verifies, and saves it as
//! JSON under `tests/fixtures/`.
//!
//! This is the only code in the crate that touches the network, and it is
//! not part of the library: it builds only with `--features fetch`. It
//! shells out to `curl` so that the crate needs no HTTP or TLS dependency.
//!
//! ```text
//! cargo run -p ethverify --features fetch --example fetch_fixtures -- <out_dir> <what>...
//!   what: cutoff | typed | proof | transactions | transitions | sepolia
//! ```
//!
//! Mainnet data comes from 6529's public JSON-RPC, which needs no key. It
//! has no `eth_getBlockReceipts`, so every receipt is fetched by
//! transaction hash. Sepolia data comes from PublicNode's public endpoint,
//! which serves `eth_getBlockReceipts`. Transition-pair hashes are checked
//! against a second, unrelated endpoint (dRPC). Requests are paced at about
//! ten calls a second, in batches of at most 25.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use alloy_primitives::{keccak256, Address, Bloom, Bytes, B256, B64, U256};
use ethverify::alloy_consensus::Header as AlloyHeader;
use ethverify::json::HEADER_JSON_FIELDS;
use serde_json::{json, Value};

/// The mainnet endpoint. The recorded fixtures came from 6529's JSON-RPC server
/// (Geth); any full node gives the same data.
const URL: &str = "https://ethereum-rpc.publicnode.com";
/// A second mainnet endpoint, for cross-checking hashes only.
const MAINNET_CHECK: &str = "https://eth.drpc.org";
/// PublicNode's Sepolia endpoint.
const SEPOLIA: &str = "https://ethereum-sepolia-rpc.publicnode.com";
/// A second Sepolia endpoint, for cross-checking hashes only.
const SEPOLIA_CHECK: &str = "https://sepolia.drpc.org";
const MAX_BATCH: usize = 25;
const CALLS_PER_SECOND: f64 = 10.0;

/// The P26 cutoff of 2026-10-11 (P27 §2.2): B_N = 26,165,481, with one
/// block either side of the boundary pair.
const CUTOFF_BLOCKS: std::ops::RangeInclusive<u64> = 26_165_479..=26_165_482;
/// The block with type-3 and type-4 transactions that `typed` chose.
const TYPED_BLOCK: u64 = 26_193_563;
/// Manifold's lazy-claim extension (P27 §5), the floor-read source.
const MANIFOLD_CLAIM: &str = "0x26bbea7803dcac346d5f5f135b57cf2c752a02be";
/// The Memes, ERC-1155.
const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
/// Meme 559, whose floor bound at the 2026-10-11 cutoff (P52 §3.2).
const FLOOR_MEME: u64 = 559;
/// How many finalized blocks to scan for one with type-3 and type-4 transactions.
const TYPED_SCAN: u64 = 40;
/// How many finalized Sepolia blocks to scan for one with EIP-7708 logs.
const SEPOLIA_SCAN: u64 = 60;
/// Glamsterdam (Amsterdam) on Sepolia: 2026-10-06 13:53:36 UTC (P27 §2.5).
const SEPOLIA_AMSTERDAM_TIME: u64 = 1_791_294_816;
/// The sender of EIP-7708's ETH-transfer logs.
const SYSTEM_ADDRESS: &str = "0xfffffffffffffffffffffffffffffffffffffffe";

/// The mainnet fork boundaries of the crate's schedule: name, activation,
/// and the first block at or after it.
const MAINNET_FORKS: [(&str, Activation, u64); 6] = [
    ("London", Activation::Block(12_965_000), 12_965_000),
    ("Paris", Activation::Block(15_537_394), 15_537_394),
    ("Shanghai", Activation::Timestamp(1_681_338_455), 17_034_870),
    ("Cancun", Activation::Timestamp(1_710_338_135), 19_426_587),
    ("Prague", Activation::Timestamp(1_746_612_311), 22_431_084),
    ("Osaka", Activation::Timestamp(1_764_798_551), 23_935_694),
];

#[derive(Clone, Copy)]
enum Activation {
    Block(u64),
    Timestamp(u64),
}

struct Rpc {
    url: &'static str,
    next_id: u64,
    calls: u64,
    started: Instant,
}

impl Rpc {
    fn new(url: &'static str) -> Self {
        Rpc { url, next_id: 1, calls: 0, started: Instant::now() }
    }

    /// Sleeps until the next `n` calls keep the average under CALLS_PER_SECOND.
    fn pace(&mut self, n: usize) {
        self.calls += n as u64;
        let due = Duration::from_secs_f64(self.calls as f64 / CALLS_PER_SECOND);
        let elapsed = self.started.elapsed();
        if due > elapsed {
            std::thread::sleep(due - elapsed);
        }
    }

    fn post(&self, body: &Value) -> Result<Value, String> {
        let mut child = Command::new("curl")
            .args([
                "-sS",
                "--fail-with-body",
                "-m",
                "120",
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                self.url,
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("cannot run curl: {e}"))?;
        child
            .stdin
            .take()
            .ok_or("no stdin")?
            .write_all(body.to_string().as_bytes())
            .map_err(|e| format!("writing the request: {e}"))?;
        let out = child.wait_with_output().map_err(|e| format!("curl: {e}"))?;
        if !out.status.success() {
            return Err(format!(
                "curl failed ({}): {} {}",
                out.status,
                String::from_utf8_lossy(&out.stderr),
                String::from_utf8_lossy(&out.stdout)
            ));
        }
        serde_json::from_slice(&out.stdout).map_err(|e| format!("response is not JSON: {e}"))
    }

    /// One JSON-RPC call; an error object is an error.
    fn call(&mut self, method: &str, params: Value) -> Result<Value, String> {
        let mut results = self.batch(&[(method.to_string(), params)])?;
        Ok(results.remove(0))
    }

    /// A batch of calls, answered in request order whatever order the server used.
    fn batch(&mut self, calls: &[(String, Value)]) -> Result<Vec<Value>, String> {
        let mut out = Vec::with_capacity(calls.len());
        for chunk in calls.chunks(MAX_BATCH) {
            self.pace(chunk.len());
            let first = self.next_id;
            let body: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, (m, p))| json!({"jsonrpc": "2.0", "id": first + i as u64, "method": m, "params": p}))
                .collect();
            self.next_id += chunk.len() as u64;
            let response = self.post(&Value::Array(body))?;
            let items = response.as_array().ok_or_else(|| format!("batch answer is not an array: {response}"))?;
            let mut slots: Vec<Option<Value>> = vec![None; chunk.len()];
            for item in items {
                let id = item.get("id").and_then(Value::as_u64).ok_or("answer without a numeric id")?;
                let index = id.checked_sub(first).filter(|i| (*i as usize) < chunk.len()).ok_or("unexpected id")?;
                if let Some(err) = item.get("error") {
                    return Err(format!("{} failed: {err}", chunk[index as usize].0));
                }
                let result = item.get("result").cloned().ok_or("answer without a result")?;
                slots[index as usize] = Some(result);
            }
            for (i, slot) in slots.into_iter().enumerate() {
                out.push(slot.ok_or_else(|| format!("no answer for {}", chunk[i].0))?);
            }
        }
        Ok(out)
    }

    /// `eth_getBlockByNumber`, refusing a missing block.
    fn block(&mut self, number_or_tag: &str, full: bool) -> Result<Value, String> {
        let block = self.call("eth_getBlockByNumber", json!([number_or_tag, full]))?;
        if block.is_null() {
            return Err(format!("{}: no block {number_or_tag}", self.url));
        }
        Ok(block)
    }
}

fn hex_u64(n: u64) -> String {
    format!("0x{n:x}")
}

fn parse_hex_u64(v: &Value) -> Result<u64, String> {
    let s = v.as_str().ok_or("not a string")?;
    u64::from_str_radix(s.trim_start_matches("0x"), 16).map_err(|e| format!("{s}: {e}"))
}

fn member_u64(v: &Value, key: &str) -> Result<u64, String> {
    parse_hex_u64(v.get(key).ok_or_else(|| format!("no {key}"))?)
}

fn member_str<'a>(v: &'a Value, key: &str) -> Result<&'a str, String> {
    v.get(key).and_then(Value::as_str).ok_or_else(|| format!("no {key}"))
}

/// Today's UTC date as YYYY-MM-DD, from the system clock (civil-from-days).
fn today() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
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

/// Writes a top-level object one member a line, and each array element on a
/// line of its own: compact, yet each receipt diffs as one line.
fn write_json(path: &Path, value: &Value) -> Result<(), String> {
    let object = value.as_object().ok_or("fixture is not an object")?;
    let compact = |v: &Value| serde_json::to_string(v).map_err(|e| e.to_string());
    let mut members = Vec::new();
    for (key, v) in object {
        let body = match v {
            Value::Array(items) if !items.is_empty() => {
                let lines: Result<Vec<String>, String> =
                    items.iter().map(|i| compact(i).map(|s| format!("  {s}"))).collect();
                format!("[\n{}\n ]", lines?.join(",\n"))
            }
            other => compact(other)?,
        };
        members.push(format!(" {}: {body}", compact(&Value::String(key.clone()))?));
    }
    let text = format!("{{\n{}\n}}\n", members.join(",\n"));
    std::fs::write(path, text).map_err(|e| format!("{}: {e}", path.display()))?;
    eprintln!("wrote {}", path.display());
    Ok(())
}

/// A block's header (transactions as hashes) and every transaction's receipt, in order.
fn fetch_block(rpc: &mut Rpc, number_or_tag: &str) -> Result<(Value, Vec<Value>), String> {
    let header = rpc.block(number_or_tag, false)?;
    let hashes = header.get("transactions").and_then(Value::as_array).ok_or("header has no transactions list")?;
    let calls: Vec<(String, Value)> =
        hashes.iter().map(|h| ("eth_getTransactionReceipt".to_string(), json!([h]))).collect();
    let receipts = rpc.batch(&calls)?;
    check_receipts(&header, &receipts, number_or_tag)?;
    Ok((header, receipts))
}

/// A receipt from another block (a reorg between calls) would make the
/// fixture inconsistent: refuse it rather than save it.
fn check_receipts(block: &Value, receipts: &[Value], what: &str) -> Result<(), String> {
    let block_hash = block.get("hash").cloned().unwrap_or(Value::Null);
    let txs = block.get("transactions").and_then(Value::as_array).ok_or("block has no transactions list")?;
    if txs.len() != receipts.len() {
        return Err(format!("block {what}: {} transactions but {} receipts", txs.len(), receipts.len()));
    }
    for (i, r) in receipts.iter().enumerate() {
        if r.get("blockHash") != Some(&block_hash) {
            return Err(format!("receipt {i} of block {what} is from another block"));
        }
        if r.get("transactionIndex").map(parse_hex_u64) != Some(Ok(i as u64)) {
            return Err(format!("receipt {i} of block {what} has another transactionIndex"));
        }
    }
    Ok(())
}

/// Full transactions must be the block's, in order.
fn check_transactions(block: &Value, what: &str) -> Result<(), String> {
    let block_hash = block.get("hash").cloned().unwrap_or(Value::Null);
    let txs = block.get("transactions").and_then(Value::as_array).ok_or("block has no transactions list")?;
    for (i, tx) in txs.iter().enumerate() {
        if !tx.is_object() {
            return Err(format!("transaction {i} of block {what} is not a full transaction"));
        }
        if tx.get("blockHash") != Some(&block_hash) {
            return Err(format!("transaction {i} of block {what} is from another block"));
        }
        if tx.get("transactionIndex").map(parse_hex_u64) != Some(Ok(i as u64)) {
            return Err(format!("transaction {i} of block {what} has another transactionIndex"));
        }
    }
    Ok(())
}

fn save_block(out: &Path, header: Value, receipts: Vec<Value>, note: &str) -> Result<(), String> {
    let number = parse_hex_u64(header.get("number").ok_or("no number")?)?;
    let doc = json!({
        "source": URL,
        "fetched": today(),
        "note": note,
        "header": header,
        "receipts": receipts,
    });
    write_json(&out.join(format!("block-{number}.json")), &doc)
}

fn cutoff(rpc: &mut Rpc, out: &Path) -> Result<(), String> {
    for n in CUTOFF_BLOCKS {
        let (header, receipts) = fetch_block(rpc, &hex_u64(n))?;
        let note = "eth_getBlockByNumber(n, false), then eth_getTransactionReceipt for each transaction in order";
        save_block(out, header, receipts, note)?;
    }
    Ok(())
}

/// Scans back from the finalized block for one holding both a type-3 (EIP-4844)
/// and a type-4 (EIP-7702) transaction; of those seen, keeps the smallest.
fn typed(rpc: &mut Rpc, out: &Path) -> Result<(), String> {
    let finalized = rpc.block("finalized", false)?;
    let top = parse_hex_u64(finalized.get("number").ok_or("no number")?)?;
    let mut best: Option<(usize, u64)> = None;
    for n in (top.saturating_sub(TYPED_SCAN)..=top).rev() {
        let block = rpc.block(&hex_u64(n), true)?;
        let txs = block.get("transactions").and_then(Value::as_array).ok_or("no transactions")?;
        let has = |t: &str| txs.iter().any(|tx| tx.get("type").and_then(Value::as_str) == Some(t));
        if has("0x3") && has("0x4") {
            eprintln!("block {n}: {} transactions, types 3 and 4 present", txs.len());
            if best.is_none_or(|(len, _)| txs.len() < len) {
                best = Some((txs.len(), n));
            }
        }
    }
    let (_, n) = best.ok_or("no block in the scanned range holds both a type-3 and a type-4 transaction")?;
    let (header, receipts) = fetch_block(rpc, &hex_u64(n))?;
    let note = "a finalized block with type-3 (EIP-4844) and type-4 (EIP-7702) transactions; \
                eth_getBlockByNumber(n, false), then eth_getTransactionReceipt for each transaction in order";
    save_block(out, header, receipts, note)
}

fn word(n: u64) -> String {
    format!("{n:064x}")
}

/// eth_getProof of Manifold's claim extension at the finalized block, with
/// slot 0 and the slots `getClaimForToken(MEMES, FLOOR_MEME)` reads.
fn proof(rpc: &mut Rpc, out: &Path) -> Result<(), String> {
    let header = rpc.block("finalized", false)?;
    let number = parse_hex_u64(header.get("number").ok_or("no number")?)?;
    let block = hex_u64(number);
    let selector = &keccak256("getClaimForToken(address,uint256)")[..4];
    let memes: Address = MEMES.parse().map_err(|e| format!("{e}"))?;
    let data = format!(
        "0x{}{:0>64}{}",
        alloy_primitives::hex::encode(selector),
        alloy_primitives::hex::encode(memes),
        word(FLOOR_MEME)
    );
    let call = json!({"to": MANIFOLD_CLAIM, "data": data});
    let mut slots = vec![format!("0x{}", word(0))];
    match rpc.call("eth_createAccessList", json!([call, block])) {
        Ok(list) => {
            for entry in list.get("accessList").and_then(Value::as_array).into_iter().flatten() {
                if entry.get("address").and_then(Value::as_str).map(str::to_lowercase).as_deref()
                    == Some(MANIFOLD_CLAIM)
                {
                    for key in entry.get("storageKeys").and_then(Value::as_array).into_iter().flatten() {
                        if let Some(k) = key.as_str() {
                            if !slots.iter().any(|s| s.eq_ignore_ascii_case(k)) {
                                slots.push(k.to_string());
                            }
                        }
                    }
                }
            }
        }
        Err(e) => eprintln!("eth_createAccessList unavailable ({e}); proving slot 0 only"),
    }
    let claim = rpc.call("eth_call", json!([call, block]))?;
    let proof = rpc.call("eth_getProof", json!([MANIFOLD_CLAIM, slots, block]))?;
    let doc = json!({
        "source": URL,
        "fetched": today(),
        "note": format!("eth_getProof at a finalized block; slot 0 plus the slots that getClaimForToken({MEMES}, {FLOOR_MEME}) reads (eth_createAccessList). claimCall is the eth_call result, for reference only: it is not evidence"),
        "header": header,
        "request": {"address": MANIFOLD_CLAIM, "storageKeys": slots, "block": block},
        "claimCall": claim,
        "proof": proof,
    });
    write_json(&out.join(format!("proof-{number}.json")), &doc)
}

/// The full transactions of every block whose receipts are a fixture,
/// from `eth_getBlockByNumber(n, true)`. The answer's hash must be the hash
/// of the block fixture already saved.
fn transactions(rpc: &mut Rpc, out: &Path) -> Result<(), String> {
    for n in CUTOFF_BLOCKS.chain([TYPED_BLOCK]) {
        let saved_path = out.join(format!("block-{n}.json"));
        let saved: Value = serde_json::from_str(
            &std::fs::read_to_string(&saved_path).map_err(|e| format!("{}: {e}", saved_path.display()))?,
        )
        .map_err(|e| format!("{}: {e}", saved_path.display()))?;
        let block = rpc.block(&hex_u64(n), true)?;
        if block.get("hash") != saved["header"].get("hash") {
            return Err(format!("block {n}: the full answer has another hash than block-{n}.json"));
        }
        check_transactions(&block, &n.to_string())?;
        let doc = json!({
            "source": URL,
            "fetched": today(),
            "note": "eth_getBlockByNumber(n, true): the block with its full transactions, in block order",
            "block": block,
        });
        write_json(&out.join(format!("transactions-{n}.json")), &doc)?;
    }
    Ok(())
}

/// A JSON header encoded as RLP with exactly the fields it has, in RLP order:
/// any fork's header, including pre-London ones no schema of the crate
/// decodes. The caller checks the result against the answer's hash.
fn header_rlp(v: &Value) -> Result<Vec<u8>, String> {
    let get = |i: usize| v.get(HEADER_JSON_FIELDS[i]);
    let req = |i: usize| get(i).ok_or_else(|| format!("no {}", HEADER_JSON_FIELDS[i]));
    let bytes = |i: usize| -> Result<Vec<u8>, String> {
        let s = req(i)?.as_str().ok_or("not a string")?;
        alloy_primitives::hex::decode(s.trim_start_matches("0x")).map_err(|e| format!("{s}: {e}"))
    };
    let b256 = |i: usize| -> Result<B256, String> {
        B256::try_from(bytes(i)?.as_slice()).map_err(|e| format!("{}: {e}", HEADER_JSON_FIELDS[i]))
    };
    let int = |i: usize| parse_hex_u64(req(i)?);
    let opt_b256 = |i: usize| get(i).map(|_| b256(i)).transpose();
    let opt_int = |i: usize| get(i).map(|_| int(i)).transpose();
    let difficulty = req(7)?.as_str().ok_or("difficulty is not a string")?;
    let header = AlloyHeader {
        parent_hash: b256(0)?,
        ommers_hash: b256(1)?,
        beneficiary: Address::try_from(bytes(2)?.as_slice()).map_err(|e| format!("miner: {e}"))?,
        state_root: b256(3)?,
        transactions_root: b256(4)?,
        receipts_root: b256(5)?,
        logs_bloom: Bloom::try_from(bytes(6)?.as_slice()).map_err(|e| format!("logsBloom: {e}"))?,
        difficulty: U256::from_str_radix(difficulty.trim_start_matches("0x"), 16).map_err(|e| e.to_string())?,
        number: int(8)?,
        gas_limit: int(9)?,
        gas_used: int(10)?,
        timestamp: int(11)?,
        extra_data: Bytes::from(bytes(12)?),
        mix_hash: b256(13)?,
        nonce: B64::try_from(bytes(14)?.as_slice()).map_err(|e| format!("nonce: {e}"))?,
        base_fee_per_gas: opt_int(15)?,
        withdrawals_root: opt_b256(16)?,
        blob_gas_used: opt_int(17)?,
        excess_blob_gas: opt_int(18)?,
        parent_beacon_block_root: opt_b256(19)?,
        requests_hash: opt_b256(20)?,
        block_access_list_hash: opt_b256(21)?,
        slot_number: opt_int(22)?,
    };
    let rlp = ethverify::alloy_rlp::encode(&header);
    let claimed = member_str(v, "hash")?;
    let computed = keccak256(&rlp);
    if claimed != computed.to_string() {
        return Err(format!("header RLP hashes to {computed}, the answer says {claimed}"));
    }
    Ok(rlp)
}

/// The headers of a pair, with their RLP, after checking the parent link,
/// that the pair straddles the activation, and each hash against a second
/// endpoint.
fn transition_pair(
    rpc: &mut Rpc,
    check: &mut Rpc,
    fork: &str,
    activation: Activation,
    first: u64,
) -> Result<Value, String> {
    let before = rpc.block(&hex_u64(first - 1), false)?;
    let after = rpc.block(&hex_u64(first), false)?;
    if after.get("parentHash") != before.get("hash") {
        return Err(format!("{fork}: block {first} is not the child of block {}", first - 1));
    }
    let straddles = match activation {
        Activation::Block(n) => n == first,
        Activation::Timestamp(t) => member_u64(&before, "timestamp")? < t && t <= member_u64(&after, "timestamp")?,
    };
    if !straddles {
        return Err(format!("{fork}: blocks {} and {first} do not straddle the activation", first - 1));
    }
    let mut side = Vec::new();
    for block in [before, after] {
        let number = member_u64(&block, "number")?;
        let other = check.block(&hex_u64(number), false)?;
        if other.get("hash") != block.get("hash") {
            return Err(format!("{fork}: {} and {} disagree on block {number}", rpc.url, check.url));
        }
        let rlp = header_rlp(&block)?;
        side.push(json!({"rlp": format!("0x{}", alloy_primitives::hex::encode(rlp)), "block": block}));
    }
    let activation = match activation {
        Activation::Block(n) => json!({"block": n}),
        Activation::Timestamp(t) => json!({"timestamp": t}),
    };
    let after = side.pop().ok_or("no after")?;
    let before = side.pop().ok_or("no before")?;
    Ok(json!({"fork": fork, "activation": activation, "before": before, "after": after}))
}

/// The last header before each mainnet fork boundary and the first at or
/// after it (P27 §2.5, "Transition pair").
fn transitions(rpc: &mut Rpc, out: &Path) -> Result<(), String> {
    let mut check = Rpc::new(MAINNET_CHECK);
    let mut pairs = Vec::new();
    for (fork, activation, first) in MAINNET_FORKS {
        pairs.push(transition_pair(rpc, &mut check, fork, activation, first)?);
    }
    let doc = json!({
        "source": URL,
        "crossCheck": MAINNET_CHECK,
        "fetched": today(),
        "note": "Transition pairs (P27 §2.5): eth_getBlockByNumber(n, false) of the last block before each mainnet fork boundary and the first at or after it. No endpoint serves raw headers, so rlp is the answer re-encoded with exactly the fields it has; it hashes to the answer's hash, and crossCheck reported the same hash for every block",
        "pairs": pairs,
    });
    write_json(&out.join("transitions-mainnet.json"), &doc)
}

/// The first Sepolia block stamped at or after `t`, by binary search below
/// the finalized block.
fn first_at_or_after(rpc: &mut Rpc, t: u64) -> Result<u64, String> {
    let top = member_u64(&rpc.block("finalized", false)?, "number")?;
    let (mut lo, mut hi) = (top.saturating_sub(200_000), top);
    if member_u64(&rpc.block(&hex_u64(lo), false)?, "timestamp")? >= t {
        return Err(format!("block {lo} is already at or after {t}"));
    }
    // Invariant: ts(lo) < t <= ts(hi).
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if member_u64(&rpc.block(&hex_u64(mid), false)?, "timestamp")? < t {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    Ok(hi)
}

/// Sepolia under Glamsterdam: the Amsterdam transition pair, and the
/// smallest of the recent finalized blocks that holds EIP-7708 logs in a
/// transaction that also emits another log, with its receipts and full
/// transactions.
fn sepolia(out: &Path) -> Result<(), String> {
    let mut rpc = Rpc::new(SEPOLIA);
    let mut check = Rpc::new(SEPOLIA_CHECK);
    let first = first_at_or_after(&mut rpc, SEPOLIA_AMSTERDAM_TIME)?;
    eprintln!("Sepolia: first Amsterdam block {first}");
    let pair =
        transition_pair(&mut rpc, &mut check, "Amsterdam", Activation::Timestamp(SEPOLIA_AMSTERDAM_TIME), first)?;
    let doc = json!({
        "source": SEPOLIA,
        "crossCheck": SEPOLIA_CHECK,
        "fetched": today(),
        "note": "The Sepolia transition pair of Glamsterdam (Amsterdam, timestamp 1,791,294,816; P27 §2.5): eth_getBlockByNumber(n, false) of the last block before it and the first at or after it. rlp is the answer re-encoded with exactly the fields it has; it hashes to the answer's hash, and crossCheck reported the same hash for both blocks",
        "pairs": [pair],
    });
    write_json(&out.join("transitions-sepolia.json"), &doc)?;

    let top = member_u64(&rpc.block("finalized", false)?, "number")?;
    let mut best: Option<(usize, u64)> = None;
    for n in (top.saturating_sub(SEPOLIA_SCAN)..=top).rev() {
        let receipts = rpc.call("eth_getBlockReceipts", json!([hex_u64(n)]))?;
        let receipts = receipts.as_array().ok_or("receipts are not an array")?;
        let is_system = |l: &Value| l.get("address").and_then(Value::as_str) == Some(SYSTEM_ADDRESS);
        let shifts = receipts.iter().any(|r| {
            let logs = r.get("logs").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]);
            logs.iter().any(is_system) && logs.iter().any(|l| !is_system(l))
        });
        if shifts {
            eprintln!(
                "Sepolia block {n}: {} transactions, EIP-7708 logs and other logs in one transaction",
                receipts.len()
            );
            if best.is_none_or(|(len, _)| receipts.len() < len) {
                best = Some((receipts.len(), n));
            }
        }
    }
    let (_, n) = best.ok_or("no scanned Sepolia block has a transaction with EIP-7708 and other logs")?;
    let block = rpc.block(&hex_u64(n), true)?;
    check_transactions(&block, &n.to_string())?;
    let receipts = rpc.call("eth_getBlockReceipts", json!([hex_u64(n)]))?;
    let receipts = receipts.as_array().ok_or("receipts are not an array")?.clone();
    check_receipts(&block, &receipts, &n.to_string())?;
    let other = check.block(&hex_u64(n), false)?;
    if other.get("hash") != block.get("hash") {
        return Err(format!("{SEPOLIA} and {SEPOLIA_CHECK} disagree on Sepolia block {n}"));
    }
    let doc = json!({
        "source": SEPOLIA,
        "crossCheck": SEPOLIA_CHECK,
        "fetched": today(),
        "note": "A finalized Sepolia block under Glamsterdam holding a transaction that emits both EIP-7708 ETH-transfer logs (system address 0xff...fe) and other logs: the smallest such block among the scanned ones. block is eth_getBlockByNumber(n, true); receipts is eth_getBlockReceipts(n); crossCheck reported the same block hash",
        "block": block,
        "receipts": receipts,
    });
    write_json(&out.join(format!("sepolia-block-{n}.json")), &doc)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((dir, what)) = args.split_first() else {
        eprintln!("usage: fetch_fixtures <out_dir> cutoff|typed|proof|transactions|transitions|sepolia...");
        std::process::exit(2);
    };
    let out = PathBuf::from(dir);
    let mut rpc = Rpc::new(URL);
    for w in what {
        let result = match w.as_str() {
            "cutoff" => cutoff(&mut rpc, &out),
            "typed" => typed(&mut rpc, &out),
            "proof" => proof(&mut rpc, &out),
            "transactions" => transactions(&mut rpc, &out),
            "transitions" => transitions(&mut rpc, &out),
            "sepolia" => sepolia(&out),
            other => Err(format!("unknown fixture set {other}")),
        };
        if let Err(e) = result {
            eprintln!("{w}: {e}");
            std::process::exit(1);
        }
    }
}
