//! The checked scan on recorded mainnet blocks (`tests/fixtures`, see its
//! README): a Memes TransferSingle in a block with blob (type-3)
//! transactions, a TransferBatch in a block with every transaction type
//! 0-4, a NextGen mint under the Shanghai schema, a delegation (use case
//! 999) registration, and a block whose bloom proves absence. Then the
//! failure modes: a server that omits a log, reorders receipts, gives a
//! wrong transaction hash or another block's transactions, or puts a header
//! off the chain; each is refused, and the honest server is used.

mod common;

use common::{chain_handler, client, fixture_block, tampered, FixtureBlock, Mock};
use eth::canonical::decode_logs;
use eth::history::ingest_unchecked;
use eth::store::SegmentMode;
use eth::{Error, FinalizedAnchor, IngestedLog, MemorySink, ScanConfig, Scanner, SegmentSink};
use serde_json::{json, Value};
use tdh_core::registry::Registry;
use tdh_core::types::{Collection, ZERO};

const SINGLE: u64 = 26_193_736;
const BATCH: u64 = 26_192_078;
const NEXTGEN_MINT: u64 = 19_185_167;
const DELEGATION: u64 = 26_066_231;
const SKIPPED: u64 = 26_193_786;

fn config() -> ScanConfig {
    let mut cfg = ScanConfig::mainnet();
    cfg.workers = 2;
    cfg
}

fn anchor_at(b: &FixtureBlock) -> FinalizedAnchor {
    FinalizedAnchor::assumed(b.number, b.hash.parse().unwrap())
}

/// Scans one recorded block, anchored at its own hash, from the servers
/// `urls` of `mock`.
fn scan_one(mock: &std::sync::Arc<Mock>, urls: &[&str], b: &FixtureBlock) -> eth::Result<MemorySink> {
    let rpc = client(mock, urls);
    let scanner = Scanner::new(&rpc, config())?;
    let mut sink = MemorySink::default();
    scanner.scan(&mut sink, &anchor_at(b), b.number, b.number)?;
    Ok(sink)
}

fn honest(n: u64) -> (std::sync::Arc<Mock>, FixtureBlock) {
    let b = fixture_block(n);
    let mock = Mock::new();
    mock.serve("good", chain_handler(vec![b.clone()]));
    (mock, b)
}

fn only_log(sink: &MemorySink) -> IngestedLog {
    let logs = sink.logs();
    assert_eq!(logs.len(), 1, "{logs:?}");
    logs[0].clone()
}

#[test]
fn memes_transfer_single_in_a_blob_block() {
    let (mock, b) = honest(SINGLE);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let l = only_log(&sink);
    assert_eq!((l.tx_index, l.log_index), (9, 22));
    let tx = &b.block.as_ref().unwrap()["transactions"][9];
    assert_eq!(format!("{:#x}", l.tx_hash), tx["hash"].as_str().unwrap());
    assert_eq!(
        l.block_timestamp,
        u64::from_str_radix(b.header["timestamp"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
    );
    let d = decode_logs(std::slice::from_ref(&l), (l.block_number, l.block_timestamp), &Registry::v1_0()).unwrap();
    assert_eq!(d.transfers.len(), 1);
    assert_eq!(d.transfers[0].collection, Collection::Memes);
    let s = sink.stats();
    assert_eq!((s.blocks, s.receipt_blocks, s.tx_blocks, s.logs), (1, 1, 1, 1));
    assert!(s.receipt_rlp_bytes > 0 && s.receipt_json_bytes > s.receipt_rlp_bytes);
    // The scan never asks eth_getLogs: it is not evidence.
    assert_eq!(mock.method_calls("eth_getLogs"), 0);
}

/// rc.25: a scanned segment whose blocks all come before 0.1.0-rc.24's
/// horizon (2026-12-01) is stored with that horizon, so rc.24, which the
/// updater can go back to, still accepts it.
#[test]
fn a_segment_before_the_previous_horizon_is_stored_with_it() {
    let (mock, b) = honest(SINGLE);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let c = sink.segments()[0].commit();
    assert!(c.to_timestamp() < eth::scan::PREVIOUS_HORIZON);
    assert_eq!(c.schedule().horizon(), Some(1_796_083_200));
    assert_eq!(c.schedule().entries(), config().schedule.entries());
    // rc.24's horizon test as it shipped accepts it; this build's schedule
    // unstamped it would refuse.
    let rc24 = |h: Option<u64>| matches!(h, Some(h) if h <= 20_788 * 86_400);
    assert!(rc24(c.schedule().horizon()));
    assert!(!rc24(config().schedule.horizon()));
}

/// B145: the blocks checked are reported as each batch of receipts is in,
/// before the segment is committed.
#[test]
fn the_blocks_checked_are_reported_before_the_commit() {
    let (mock, b) = honest(SINGLE);
    let rpc = client(&mock, &["good"]);
    let seen = std::sync::Mutex::new(Vec::new());
    let on = |p: eth::Progress| match p {
        eth::Progress::Checked { blocks } => seen.lock().unwrap().push(("checked", blocks)),
        eth::Progress::Committed { stats, .. } => seen.lock().unwrap().push(("committed", stats.blocks)),
        _ => {}
    };
    let scanner = Scanner::new(&rpc, config()).unwrap().with_progress(&on);
    let mut sink = MemorySink::default();
    scanner.scan(&mut sink, &anchor_at(&b), b.number, b.number).unwrap();
    assert_eq!(*seen.lock().unwrap(), vec![("checked", 1), ("committed", 1)]);
}

#[test]
fn memes_transfer_batch_in_a_block_of_every_type() {
    let (mock, b) = honest(BATCH);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let l = only_log(&sink);
    assert_eq!((l.tx_index, l.log_index), (51, 197));
    assert_eq!(format!("{:#x}", l.topics[0]), tdh_core::decode::TOPIC_TRANSFER_BATCH, "a TransferBatch");
    let d = decode_logs(std::slice::from_ref(&l), (l.block_number, l.block_timestamp), &Registry::v1_0()).unwrap();
    assert!(!d.transfers.is_empty());
    for (k, t) in d.transfers.iter().enumerate() {
        assert_eq!((t.batch_pos, t.log_index), (k as u64, 197));
    }
}

#[test]
fn nextgen_mint_under_shanghai() {
    let (mock, b) = honest(NEXTGEN_MINT);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let l = only_log(&sink);
    let d = decode_logs(std::slice::from_ref(&l), (l.block_number, l.block_timestamp), &Registry::v1_0()).unwrap();
    assert_eq!(d.transfers.len(), 1);
    let t = &d.transfers[0];
    assert_eq!((t.collection, t.from, t.amount), (Collection::NextGen, ZERO, 1));
}

#[test]
fn delegation_registration_for_consolidation() {
    let (mock, b) = honest(DELEGATION);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let l = only_log(&sink);
    let d = decode_logs(std::slice::from_ref(&l), (l.block_number, l.block_timestamp), &Registry::v1_0()).unwrap();
    assert!(d.transfers.is_empty());
    assert_eq!(d.delegation_events.len(), 1);
    assert_eq!(d.delegation_events[0].use_case, tdh_core::bignum::U256::from_u128(999));
    // The registration's time, its block's header timestamp (P26 §6.2, D136).
    assert_eq!(d.delegation_events[0].timestamp, Some(l.block_timestamp));
}

#[test]
fn a_bloom_that_proves_absence_skips_the_receipts() {
    let (mock, b) = honest(SKIPPED);
    assert!(b.receipts.is_none());
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    assert_eq!(sink.stats().bloom_skipped, 1);
    assert!(sink.logs().is_empty());
    assert_eq!(mock.method_calls("eth_getBlockReceipts"), 0);
}

/// Serves `n` honestly at "good" and through `tamper` at "bad", then
/// checks that "bad" alone is refused and "bad" then "good" gives the
/// honest result.
fn refused_then_recovered(n: u64, tamper: impl Fn(&str, &Value, &mut Value) + Send + Sync + 'static) -> Error {
    let (mock, b) = honest(n);
    mock.serve("bad", tampered(chain_handler(vec![b.clone()]), tamper));
    let err = scan_one(&mock, &["bad"], &b).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    let expected = scan_one(&mock, &["good"], &b).unwrap().logs();
    assert_eq!(scan_one(&mock, &["bad", "good"], &b).unwrap().logs(), expected);
    err
}

/// B113 (Codex ETH-02): in a scan with a server that answers only errors
/// and one that serves the chain, the data accepted is all the honest
/// server's; the busy one has traffic and nothing accepted. A server whose
/// receipts fail their check is not credited with them.
#[test]
fn only_checked_answers_count_as_a_servers_data() {
    let (mock, b) = honest(SINGLE);
    mock.serve("busy", std::sync::Arc::new(|_, _| Err(json!({"code": -32005, "message": "busy"}))));
    let rpc = client(&mock, &["busy", "good"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    scanner.scan(&mut MemorySink::default(), &anchor_at(&b), b.number, b.number).unwrap();
    let (busy, good) = (rpc.share(0), rpc.share(1));
    assert_eq!(busy.accepted, 0, "{busy:?}");
    assert!(good.accepted >= 3, "a header, its receipts and its transactions: {good:?}");

    let (mock, b) = honest(SINGLE);
    mock.serve(
        "bad",
        tampered(chain_handler(vec![b.clone()]), |method, _, r| {
            if method == "eth_getBlockReceipts" {
                r[9]["logs"].as_array_mut().unwrap().clear();
            }
        }),
    );
    let endpoints = vec![
        eth::rpc::Endpoint::new("bad", "bad").with_rate(1_000_000.0).as_primary(),
        eth::rpc::Endpoint::new("good", "good").with_rate(1_000_000.0),
    ];
    let rpc = eth::rpc::RpcClient::new(mock.clone(), endpoints, common::quick_retry()).unwrap();
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let mut sink = MemorySink::default();
    scanner.scan(&mut sink, &anchor_at(&b), b.number, b.number).unwrap();
    assert_eq!(only_log(&sink).block_number, b.number);
    let (bad, good) = (rpc.share(0), rpc.share(1));
    assert!(mock.method_calls("eth_getBlockReceipts") >= 2, "the receipts, then again elsewhere");
    assert!(bad.accepted < bad.calls, "its receipts were refused: {bad:?}");
    assert!(good.accepted >= 1, "the receipts it served after: {good:?}");
}

#[test]
fn a_server_omitting_a_log_is_refused() {
    let err = refused_then_recovered(SINGLE, |method, _, r| {
        if method == "eth_getBlockReceipts" {
            let logs = r[9]["logs"].as_array_mut().unwrap();
            let before = logs.len();
            logs.retain(|l| l["address"] != json!("0x33fd426905f149f8376e227d0c9d3340aad17af1"));
            assert_eq!(logs.len() + 1, before);
            r[9].as_object_mut().unwrap().remove("logsBloom");
        }
    });
    assert!(err.to_string().contains("receipts rebuild to"), "{err}");
}

#[test]
fn a_server_reordering_receipts_is_refused() {
    let err = refused_then_recovered(BATCH, |method, _, r| {
        if method == "eth_getBlockReceipts" {
            let rs = r.as_array_mut().unwrap();
            rs.swap(50, 51);
            // Keep the indexes consistent with the new places.
            rs[50]["transactionIndex"] = json!("0x32");
            rs[51]["transactionIndex"] = json!("0x33");
        }
    });
    assert!(err.to_string().contains("receipts rebuild to"), "{err}");
}

#[test]
fn a_server_reordering_logs_in_a_receipt_is_refused() {
    refused_then_recovered(BATCH, |method, _, r| {
        if method == "eth_getBlockReceipts" {
            let logs = r[51]["logs"].as_array_mut().unwrap();
            if logs.len() > 1 {
                logs.swap(0, 1);
            } else {
                // A single log: move it into the receipt before.
                let l = logs.remove(0);
                r[50]["logs"].as_array_mut().unwrap().push(l);
            }
        }
    });
}

#[test]
fn a_wrong_transaction_hash_is_refused() {
    // The claimed hash of the log's transaction is not its encoding's.
    refused_then_recovered(SINGLE, |method, params, r| {
        if method == "eth_getBlockByNumber" && params[1] == json!(true) {
            r["transactions"][9]["hash"] = json!(format!("0x{}", "ab".repeat(32)));
        }
    });
    // A transaction altered, with no hash to contradict: the
    // transactionsRoot no longer matches, so no hash is attached.
    let err = refused_then_recovered(SINGLE, |method, params, r| {
        if method == "eth_getBlockByNumber" && params[1] == json!(true) {
            let tx = r["transactions"][9].as_object_mut().unwrap();
            tx.remove("hash");
            tx.insert("nonce".into(), json!("0x7777777"));
        }
    });
    assert!(err.to_string().contains("transactions rebuild to"), "{err}");
}

#[test]
fn another_blocks_transactions_are_refused() {
    let other = fixture_block(BATCH).block.unwrap();
    refused_then_recovered(SINGLE, move |method, params, r| {
        if method == "eth_getBlockByNumber" && params[1] == json!(true) {
            *r = other.clone();
        }
    });
}

#[test]
fn a_header_off_the_chain_is_refused() {
    // The anchor names the real hash; the server's header is altered.
    refused_then_recovered(SINGLE, |method, params, r| {
        if method == "eth_getBlockByNumber" && params[1] == json!(false) {
            r["gasUsed"] = json!("0x1");
            r.as_object_mut().unwrap().remove("hash");
        }
    });
}

/// `eth_getLogs` answers built from the recorded receipts: the shape a
/// server returns, with block timestamps.
fn logs_server(blocks: Vec<FixtureBlock>, drop_one: bool) -> common::Handler {
    let addresses: Vec<String> = eth::contracts::address_set().iter().map(|a| format!("{a:#x}")).collect();
    let mut all = Vec::new();
    for b in &blocks {
        let Some(receipts) = &b.receipts else { continue };
        let mut index = 0u64;
        for (i, r) in receipts.iter().enumerate() {
            for l in r["logs"].as_array().unwrap() {
                if addresses.contains(&l["address"].as_str().unwrap().to_ascii_lowercase()) {
                    let tx = &b.block.as_ref().unwrap()["transactions"][i];
                    all.push((
                        b.number,
                        json!({
                            "address": l["address"], "topics": l["topics"], "data": l["data"],
                            "blockNumber": format!("0x{:x}", b.number), "blockHash": b.hash,
                            "blockTimestamp": b.header["timestamp"], "transactionHash": tx["hash"],
                            "transactionIndex": format!("0x{i:x}"), "logIndex": format!("0x{index:x}"),
                            "removed": false
                        }),
                    ));
                }
                index += 1;
            }
        }
    }
    let headers: Vec<FixtureBlock> = blocks.clone();
    let chain = chain_handler(blocks);
    std::sync::Arc::new(move |method, params| match method {
        "eth_getLogs" => {
            let q = |k: &str| u64::from_str_radix(params[0][k].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            let (lo, hi) = (q("fromBlock"), q("toBlock"));
            if hi - lo > 200_000 {
                return Err(json!({"code": -32005, "message": "query returned more than 10000 results"}));
            }
            let mut out: Vec<Value> =
                all.iter().filter(|(n, _)| *n >= lo && *n <= hi).map(|(_, v)| v.clone()).collect();
            if drop_one && !out.is_empty() {
                out.pop();
            }
            Ok(Value::Array(out))
        }
        "eth_getBlockByNumber" => {
            // Any block's header: the recorded one, or a stand-in whose hash
            // is all the unchecked mode reads.
            let n = u64::from_str_radix(params[0].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            match headers.iter().find(|b| b.number == n) {
                Some(_) => chain(method, params),
                None => {
                    let mut h = headers[0].header.clone();
                    h["number"] = json!(format!("0x{n:x}"));
                    h.as_object_mut().unwrap().remove("hash");
                    Ok(h)
                }
            }
        }
        _ => chain(method, params),
    })
}

#[test]
fn the_unchecked_mode_takes_eth_get_logs_on_trust_and_says_so() {
    let blocks: Vec<FixtureBlock> = [NEXTGEN_MINT, DELEGATION, BATCH, SINGLE].into_iter().map(fixture_block).collect();
    let mock = Mock::new();
    mock.serve("logs", logs_server(blocks.clone(), false));
    let rpc = client(&mock, &["logs"]);
    let mut sink = MemorySink::default();
    let schedule = ethverify::Schedule::mainnet();
    let report = ingest_unchecked(
        &rpc,
        &mut sink,
        &schedule,
        &eth::contracts::address_set(),
        NEXTGEN_MINT - 10,
        SINGLE,
        2_500_000,
        |_, _| {},
    )
    .unwrap();
    assert!(report.splits > 0, "large ranges are split");
    assert!(sink.segments().iter().all(|s| s.commit().mode() == SegmentMode::UncheckedHistory));
    assert!(sink.segments().iter().all(|s| !s.commit().anchored_by_light_client()));
    // The same logs as the checked scan of each block, positions and
    // transaction hashes included.
    let mut checked = Vec::new();
    for b in &blocks {
        let (m, _) = honest(b.number);
        checked.extend(scan_one(&m, &["good"], b).unwrap().logs());
    }
    assert_eq!(sink.logs(), checked);
    assert_eq!(sink.last_commit().unwrap().to(), SINGLE);

    // A server that drops a log is not caught in this mode: that is why it
    // is never signable.
    let lying = Mock::new();
    lying.serve("logs", logs_server(blocks, true));
    let rpc = client(&lying, &["logs"]);
    let mut sink = MemorySink::default();
    ingest_unchecked(
        &rpc,
        &mut sink,
        &schedule,
        &eth::contracts::address_set(),
        NEXTGEN_MINT - 10,
        SINGLE,
        2_500_000,
        |_, _| {},
    )
    .unwrap();
    assert!(sink.logs().len() < checked.len());
}

/// Finding 10: a block's receipts may take at most what its authenticated
/// gas use allows, and their size is counted from the bodies received.
#[test]
fn receipt_answers_are_capped_by_the_blocks_gas() {
    let (mock, b) = honest(SINGLE);
    let sink = scan_one(&mock, &["good"], &b).unwrap();
    let gas = u64::from_str_radix(b.header["gasUsed"].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
    let limits: Vec<u64> =
        mock.limits.lock().unwrap().iter().filter(|(m, _)| m == "eth_getBlockReceipts").map(|l| l.1).collect();
    assert_eq!(limits, vec![eth::api::receipts_cap(gas) + 2 * 256]);
    assert!(limits[0] < eth::transport::MAX_BODY_BYTES / 4);
    // The JSON bytes counted are the response body's.
    let s = sink.stats();
    assert!(s.receipt_json_bytes > s.receipt_rlp_bytes);
    // A server whose answer exceeds the cap is not read past it, and the
    // honest one is used.
    let fat = Mock::new();
    let pad = "0".repeat(eth::api::receipts_cap(gas) as usize);
    fat.serve(
        "fat",
        tampered(chain_handler(vec![b.clone()]), move |method, _, r| {
            if method == "eth_getBlockReceipts" {
                r[0]["padding"] = json!(pad.clone());
            }
        }),
    );
    fat.serve("good", chain_handler(vec![b.clone()]));
    let err = scan_one(&fat, &["fat"], &b).unwrap_err();
    assert!(err.to_string().contains("more than"), "{err}");
    assert_eq!(scan_one(&fat, &["fat", "good"], &b).unwrap().logs(), sink.logs());
}

/// Finding 13: the development mode can start at block 0, whose parent is
/// the zero hash, instead of underflowing `from - 1`.
#[test]
fn the_unchecked_mode_starts_at_genesis_without_underflow() {
    let mock = Mock::new();
    mock.serve("logs", logs_server(vec![fixture_block(SINGLE)], false));
    let rpc = client(&mock, &["logs"]);
    let schedule = ethverify::Schedule::new(vec![(ethverify::Activation::Block(0), ethverify::Schema::Osaka)]).unwrap();
    let mut sink = MemorySink::default();
    ingest_unchecked(&rpc, &mut sink, &schedule, &eth::contracts::address_set(), 0, 2, 10, |_, _| {}).unwrap();
    assert_eq!(sink.segments()[0].commit().from_parent_hash(), ethverify::B256::ZERO);
    assert_eq!(sink.last_commit().unwrap().to(), 2);
}
