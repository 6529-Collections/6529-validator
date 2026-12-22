//! Records the real mainnet data that `tests/` replays offline, and checks
//! it with the crate's own verifiers before writing it.
//!
//! ```text
//! cargo run -p eth --example fetch_fixtures -- <out_dir> blocks <n>...
//! cargo run -p eth --example fetch_fixtures -- <out_dir> floors <block> <meme id>...
//! ```
//!
//! `blocks` writes `block-<n>.json` for each block: the header answer of
//! `eth_getBlockByNumber(n, false)` (its list of transaction hashes
//! dropped), the `eth_getBlockReceipts` answer unless the header's bloom
//! proves the block holds no log of A_N, and the `eth_getBlockByNumber(n,
//! true)` answer when the receipts hold such a log. Each block's hash is
//! confirmed by a second, unrelated server.
//!
//! `floors` writes `floors-<block>.json`: the block's header, the two
//! `eth_getProof` answers of the Manifold adapter (the instance slots, then
//! the claim slots) by block hash, the `eth_call` answer of
//! `getClaimForToken` for each id at the same block, as a cross-check, and
//! the account proof of each contract of A_N (The Memes with its EIP-1967
//! slot) and of The Memes' implementation, each checked against its pinned
//! code hash.
//!
//! Each request tries the execution servers in turn. Set `ETH_RPC` to use
//! your own list. Older blocks may need an archive server. The file names
//! the server for each part. `ETH_CHECK_RPC` (default Tenderly's public
//! gateway) confirms the block hash. The JSON keeps one receipt or
//! transaction per line.

mod common;

use eth::api::{self, BlockRef};
use eth::contracts::{address_set, MANIFOLD_LAZY_CLAIM};
use eth::floors::{claim_slot, decode_claim_word, get_claim_for_token_call, instance_id_slot, verify_proof_answer};
use eth::rpc::quantity;
use eth::{Endpoint, RetryPolicy, RpcClient};
use ethverify::json::{account_proof_from_json, header_from_json_scheduled};
use ethverify::{bloom_proves_absence, verify_receipts, Header, Schedule, B256, U256};
use serde_json::{json, Value};
use std::path::Path;

fn today() -> String {
    // Days since 1970 to a civil date (H. Hinnant).
    let days = (eth::anchor::now_unix() / 86_400) as i64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Compact JSON, with the elements of the top-level `receipts` array and
/// of `block.transactions` one to a line.
fn render(doc: &Value) -> String {
    let lines = |items: &Vec<Value>| -> String {
        if items.is_empty() {
            return "[]".into();
        }
        let rows: Vec<String> = items.iter().map(Value::to_string).collect();
        format!("[\n{}\n]", rows.join(",\n"))
    };
    let mut out = Vec::new();
    for (k, v) in doc.as_object().expect("an object") {
        let text = match (k.as_str(), v) {
            ("receipts", Value::Array(items)) => lines(items),
            ("block", Value::Object(m)) => {
                let mut parts = Vec::new();
                for (bk, bv) in m {
                    match (bk.as_str(), bv) {
                        ("transactions", Value::Array(items)) => {
                            parts.push(format!("\"transactions\": {}", lines(items)))
                        }
                        _ => parts.push(format!("{}: {}", Value::String(bk.clone()), bv)),
                    }
                }
                format!("{{\n{}\n}}", parts.join(",\n"))
            }
            _ => v.to_string(),
        };
        out.push(format!("{}: {text}", Value::String(k.clone())));
    }
    format!("{{\n{}\n}}\n", out.join(",\n"))
}

fn write(dir: &Path, name: &str, v: &Value) {
    let path = dir.join(name);
    let text = render(v);
    let check: Value = serde_json::from_str(&text).expect("rendered JSON parses");
    assert_eq!(&check, v, "rendering kept every value");
    std::fs::write(&path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    eprintln!("wrote {} ({} bytes)", path.display(), std::fs::metadata(&path).map_or(0, |m| m.len()));
}

fn check_rpc() -> RpcClient {
    let url = std::env::var("ETH_CHECK_RPC").unwrap_or_else(|_| "https://gateway.tenderly.co/public/mainnet".into());
    RpcClient::new(common::transport(), vec![Endpoint::new("check", url).with_rate(5.0)], RetryPolicy::default())
        .expect("check endpoint")
}

/// The first server's answer that `accept` takes, and that server's URL.
fn any<T>(rpc: &RpcClient, what: &str, method: &str, mut f: impl FnMut(usize) -> eth::Result<T>) -> (T, String) {
    let mut url = String::new();
    let v = rpc
        .first_ok(what, method, |ep| {
            let v = f(ep)?;
            url = rpc.endpoint(ep).url.clone();
            Ok(v)
        })
        .unwrap_or_else(|e| panic!("{what}: {e}"));
    (v, url)
}

/// The header answer of block `n`, its transaction list dropped, decoded
/// and confirmed by the check server.
fn header(rpc: &RpcClient, check: &RpcClient, n: u64) -> (Value, Header, String) {
    let schedule = Schedule::mainnet();
    let ((json, h), url) = any(rpc, &format!("header {n}"), "eth_getBlockByNumber", |ep| {
        let mut v = rpc.call_on(ep, "eth_getBlockByNumber", json!([quantity(n), false]))?;
        v.as_object_mut().ok_or_else(|| eth::Error::Config("no block".into()))?.remove("transactions");
        let h = header_from_json_scheduled(&v, &schedule).map_err(|e| eth::Error::Config(e.to_string()))?;
        Ok((v, h))
    });
    let other = check.call_on(0, "eth_getBlockByNumber", json!([quantity(n), false])).expect("check header");
    assert_eq!(other["hash"].as_str(), Some(format!("{:#x}", h.hash()).as_str()), "the second server disagrees");
    (json, h, url)
}

fn block(rpc: &RpcClient, check: &RpcClient, n: u64, dir: &Path) {
    let (header_json, h, header_url) = header(rpc, check, n);
    let addresses = address_set();
    let mut doc = json!({
        "header_source": header_url,
        "receipts_source": Value::Null,
        "block_source": Value::Null,
        "hash_confirmed_by": check.endpoint(0).url,
        "fetched": today(),
        "number": n,
        "hash": format!("{:#x}", h.hash()),
        "header": header_json,
        "receipts": Value::Null,
        "block": Value::Null,
    });
    if bloom_proves_absence(&h, &addresses) {
        eprintln!("block {n}: bloom proves absence");
        write(dir, &format!("block-{n}.json"), &doc);
        return;
    }
    let r = BlockRef { number: n, hash: h.hash() };
    let ((receipts, verified), url) = any(rpc, &format!("receipts {n}"), "eth_getBlockReceipts", |ep| {
        let raw = rpc.call_on(ep, "eth_getBlockReceipts", json!([format!("{:#x}", h.hash())]))?;
        let served = api::block_receipts(rpc, ep, &[r])?.remove(0)?;
        let v = verify_receipts(&h, &served.receipts, &addresses).map_err(|e| eth::Error::Config(e.to_string()))?;
        Ok((raw, v))
    });
    eprintln!("block {n}: {} receipts from {url}, {} logs of A_N", verified.receipt_count(), verified.matched_logs());
    doc["receipts_source"] = json!(url);
    doc["receipts"] = receipts;
    if verified.needs_transactions() {
        let ((full, logs, types), url) = any(rpc, &format!("block {n}"), "eth_getBlockByNumber", |ep| {
            let full = rpc.call_on(ep, "eth_getBlockByNumber", json!([quantity(n), true]))?;
            let txs = ethverify::json::transactions_from_json(full["transactions"].as_array().unwrap_or(&vec![]))
                .map_err(|e| eth::Error::Config(e.to_string()))?;
            let logs = verified.clone().into_logs(Some(&txs)).map_err(|e| eth::Error::Config(e.to_string()))?;
            let types: std::collections::BTreeSet<u8> =
                txs.iter().map(|t| if t[0] >= 0xc0 { 0 } else { t[0] }).collect();
            Ok((full, logs, types))
        });
        eprintln!(
            "block {n}: transactions from {url}, types {types:?}; logs at {:?}",
            logs.iter().map(|l| (l.tx_index, l.log_index)).collect::<Vec<_>>()
        );
        doc["block_source"] = json!(url);
        doc["block"] = full;
    }
    write(dir, &format!("block-{n}.json"), &doc);
}

fn proof(rpc: &RpcClient, h: &Header, keys: &[B256]) -> (Value, ethverify::VerifiedAccount, String) {
    let by_hash = json!({ "blockHash": format!("{:#x}", h.hash()) });
    let ((raw, account), url) = any(rpc, "eth_getProof", "eth_getProof", |ep| {
        let keys: Vec<String> = keys.iter().map(|k| format!("{k:#x}")).collect();
        let raw = rpc.call_on(ep, "eth_getProof", json!([format!("{MANIFOLD_LAZY_CLAIM:#x}"), keys, by_hash]))?;
        let p = account_proof_from_json(&raw).map_err(|e| eth::Error::Config(e.to_string()))?;
        Ok((raw, p))
    });
    let verified = verify_proof_answer(h, &account, keys).expect("the proof verifies");
    (raw, verified, url)
}

fn floors(rpc: &RpcClient, check: &RpcClient, n: u64, ids: &[u64], dir: &Path) {
    let (header_json, h, header_url) = header(rpc, check, n);
    let memes = eth::contracts::MEMES.address;
    let keys1: Vec<B256> = ids.iter().map(|&id| instance_id_slot(memes, U256::from(id))).collect();
    let (p1, a1, url1) = proof(rpc, &h, &keys1);
    let mut keys2: Vec<B256> = Vec::new();
    for k in &keys1 {
        let slot = claim_slot(memes, a1.slot(*k).expect("asked").value);
        if !keys2.contains(&slot) {
            keys2.push(slot);
        }
    }
    let (p2, a2, url2) = proof(rpc, &h, &keys2);
    let by_hash = json!({ "blockHash": format!("{:#x}", h.hash()) });
    let mut calls = serde_json::Map::new();
    let mut call_url = String::new();
    for (&id, k) in ids.iter().zip(&keys1) {
        let data = format!("0x{}", eth::beacon::hex(&get_claim_for_token_call(id)));
        let call = json!({"to": format!("{MANIFOLD_LAZY_CLAIM:#x}"), "data": data});
        // A revert is an answer here ("Claim not initialized"); another
        // failure moves to the next server.
        let answer = rpc
            .first_ok("eth_call", "eth_call", |ep| match rpc.call_on(ep, "eth_call", json!([call, by_hash])) {
                Ok(v) => {
                    call_url = rpc.endpoint(ep).url.clone();
                    Ok(json!({ "result": v }))
                }
                Err(eth::Error::Rpc { message, .. }) if message.contains("revert") => {
                    call_url = rpc.endpoint(ep).url.clone();
                    Ok(json!({ "reverted": message }))
                }
                Err(e) => Err(e),
            })
            .expect("eth_call");
        let inst = a1.slot(*k).expect("asked").value;
        let w = decode_claim_word(a2.slot(claim_slot(memes, inst)).expect("asked").value);
        eprintln!(
            "meme {id}: instance {inst}, totalMax {}, protocol {}; eth_call {answer}",
            w.total_max, w.storage_protocol
        );
        calls.insert(id.to_string(), answer);
    }
    // The code of A_N at the same block (P27 §4.4): each contract's account
    // proof, the Memes' EIP-1967 slot, and its implementation's account.
    let mut accounts = serde_json::Map::new();
    let mut account_url = String::new();
    for source in eth::contracts::LOG_SOURCES {
        let keys: Vec<String> = source
            .implementation
            .map(|_| format!("{:#x}", eth::contracts::EIP1967_IMPLEMENTATION_SLOT))
            .into_iter()
            .collect();
        let (raw, url) = any(rpc, "eth_getProof", "eth_getProof", |ep| {
            let raw = rpc.call_on(ep, "eth_getProof", json!([format!("{:#x}", source.address), keys, by_hash]))?;
            let p = account_proof_from_json(&raw).map_err(|e| eth::Error::Config(e.to_string()))?;
            eth::floors::verify_code_answer(&h, &source, &p)?;
            Ok(raw)
        });
        account_url = url;
        accounts.insert(format!("{:#x}", source.address), raw);
        if let Some((implementation, code_hash)) = source.implementation {
            let (raw, _) = any(rpc, "eth_getProof", "eth_getProof", |ep| {
                let raw = rpc.call_on(ep, "eth_getProof", json!([format!("{implementation:#x}"), [], by_hash]))?;
                let p = account_proof_from_json(&raw).map_err(|e| eth::Error::Config(e.to_string()))?;
                ethverify::verify_account_proof(h.state_root(), implementation, code_hash, &p)
                    .map_err(|e| eth::Error::Config(e.to_string()))?;
                Ok(raw)
            });
            accounts.insert(format!("{implementation:#x}"), raw);
        }
        eprintln!("{}: code hash {} proven", source.name, source.code_hash);
    }
    let doc = json!({
        "header_source": header_url,
        "proof_source": [url1, url2],
        "call_source": call_url,
        "account_source": account_url,
        "hash_confirmed_by": check.endpoint(0).url,
        "fetched": today(),
        "number": n,
        "hash": format!("{:#x}", h.hash()),
        "header": header_json,
        "ids": ids,
        "instance_proof": p1,
        "claim_proof": p2,
        "account_proofs": accounts,
        "calls": calls,
    });
    write(dir, &format!("floors-{n}.json"), &doc);
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let dir = Path::new(args.first().expect("out_dir"));
    std::fs::create_dir_all(dir).expect("out_dir");
    let rpc = common::rpc(common::transport());
    let check = check_rpc();
    let numbers: Vec<u64> = args.iter().skip(2).map(|a| a.parse().expect("a number")).collect();
    match args.get(1).map(String::as_str) {
        Some("blocks") => {
            for n in numbers {
                block(&rpc, &check, n, dir);
            }
        }
        Some("floors") => floors(&rpc, &check, numbers[0], &numbers[1..], dir),
        _ => panic!("usage: fetch_fixtures <out_dir> blocks <n>... | floors <block> <id>..."),
    }
}
