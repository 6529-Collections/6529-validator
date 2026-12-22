//! The checked scan over four real consecutive blocks around the cutoff of
//! 2026-10-11 (26,165,479-26,165,482; B_N = 26,165,481, stamped 23:59:59;
//! B_N + 1 stamped 00:00:11), served offline by mock servers from
//! ethverify's fixtures: linking, segments, the boundary, resumption from
//! the store, failover from a server whose header is off the chain, and the
//! day whose cutoff is at a fork horizon (rc.25 gate 3a).

mod common;

use common::{chain_handler, client, cutoff_block, tampered, FixtureBlock, Mock};
use eth::cutoff::cutoff_from_store;
use eth::scan::{check_block, BlockOutcome};
use eth::store::{SegmentMode, Store};
use eth::{Error, FinalizedAnchor, MemorySink, ScanConfig, Scanner, SegmentSink};
use ethverify::json::{header_from_json_scheduled, receipts_from_json, transactions_from_json};
use ethverify::{Schedule, B256};
use serde_json::json;

const B_N: u64 = 26_165_481;
const DAY: u64 = 20_737;

fn blocks() -> Vec<FixtureBlock> {
    (26_165_479..=26_165_482).map(cutoff_block).collect()
}

fn anchor(blocks: &[FixtureBlock]) -> FinalizedAnchor {
    let top = blocks.last().unwrap();
    FinalizedAnchor::assumed(top.number, top.hash.parse().unwrap())
}

fn config() -> ScanConfig {
    let mut cfg = ScanConfig::mainnet();
    cfg.segment_blocks = 2;
    cfg.header_batch = 3;
    cfg.workers = 2;
    cfg.receipts_batch = 2;
    cfg
}

/// The outcome of each block, checked offline without the scanner.
fn offline_logs(blocks: &[FixtureBlock]) -> Vec<eth::IngestedLog> {
    let schedule = Schedule::mainnet();
    let mut out = Vec::new();
    for b in blocks {
        let h = header_from_json_scheduled(&b.header, &schedule).unwrap();
        let receipts = receipts_from_json(b.receipts.as_ref().unwrap()).unwrap();
        let txs = transactions_from_json(b.block.as_ref().unwrap()["transactions"].as_array().unwrap()).unwrap();
        match check_block(&h, Some(&receipts), Some(&txs), &eth::contracts::address_set()).unwrap() {
            BlockOutcome::Logs(l) => out.extend(l),
            BlockOutcome::NoLogs | BlockOutcome::BloomSkipped => {}
        }
    }
    out
}

#[test]
fn scan_links_checks_and_finds_the_boundary() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let mut sink = MemorySink::default();
    let report = scanner.scan(&mut sink, &anchor(&blocks), 26_165_479, 26_165_482).unwrap();
    assert_eq!(report.stats.blocks, 4);
    assert_eq!(sink.segments().len(), 2);
    assert_eq!(report.stats.bloom_skipped + report.stats.receipt_blocks, 4);
    assert_eq!(sink.logs(), offline_logs(&blocks));
    let b = report.boundaries;
    assert_eq!(b.len(), 1);
    assert_eq!((b[0].day(), b[0].number(), b[0].timestamp()), (DAY, B_N, 1_791_676_799));
    assert_eq!(b[0].next_timestamp(), 1_791_676_811);
    assert_eq!(format!("{:#x}", b[0].hash()), blocks[2].hash);
    assert_eq!(format!("{:#x}", b[0].next_hash()), blocks[3].hash);
    // Each commit links to the previous one and names the anchor.
    let c = sink.segments()[1].commit();
    assert_eq!(c.from_parent_hash(), sink.segments()[0].commit().to_hash());
    assert_eq!(c.mode(), SegmentMode::Checked);
    assert_eq!(c.anchor_kind(), eth::AnchorKind::Assumed, "an assumed anchor is labelled");
    assert!(!c.anchored_by_light_client());
}

#[test]
fn a_restart_resumes_from_the_store_and_finds_the_boundary_across_commits() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let dir = std::env::temp_dir().join(format!("eth-cutoff-chain-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    {
        let mut store = Store::open(&dir).unwrap();
        // The first run stops at B_N: no boundary yet, the cycle waits.
        let head = FinalizedAnchor::assumed(B_N, blocks[2].hash.parse().unwrap());
        scanner.scan(&mut store, &head, 26_165_479, B_N).unwrap();
        assert!(matches!(cutoff_from_store(&store, DAY), Err(Error::Waiting(_))));
    }
    // A restart: the store's cursor and last header carry over.
    let mut store = Store::open(&dir).unwrap();
    assert_eq!(store.last_commit().unwrap().to(), B_N);
    // The next scan must start right after the cursor.
    assert!(matches!(scanner.scan(&mut store, &anchor(&blocks), 26_165_479, 26_165_482), Err(Error::Config(_))));
    scanner.scan(&mut store, &anchor(&blocks), B_N + 1, 26_165_482).unwrap();
    let b = cutoff_from_store(&store, DAY).unwrap();
    assert_eq!((b.number(), format!("{:#x}", b.hash())), (B_N, blocks[2].hash.clone()));
    assert!(matches!(cutoff_from_store(&store, DAY + 1), Err(Error::Waiting(_))));
    assert!(matches!(cutoff_from_store(&store, DAY - 1), Err(Error::Store(_))));
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Blocks checked ahead of a history that ends at B_N, into an empty sink:
/// `scan` finds no boundary at the range's start (it has no header before
/// it), `scan_after` reads B_N's header, checked against B_N + 1's parent,
/// and finds the boundary the store's scan after that history finds.
#[test]
fn a_scan_after_a_history_still_on_its_way_finds_the_boundary_at_its_start() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let mut plain = MemorySink::default();
    assert!(scanner.scan(&mut plain, &anchor(&blocks), B_N + 1, 26_165_482).unwrap().boundaries.is_empty());
    let mut after = MemorySink::default();
    let report = scanner.scan_after(&mut after, &anchor(&blocks), B_N + 1, 26_165_482).unwrap();
    let b = &report.boundaries;
    assert_eq!((b.len(), b[0].day(), b[0].number()), (1, DAY, B_N));
    assert_eq!(after.segments()[0].boundaries(), b.as_slice());
    assert_eq!(after.segments()[0].commit().from_parent_hash(), blocks[2].hash.parse::<B256>().unwrap());
    // A sink that holds commits already: as `scan`.
    let mut on = MemorySink::default();
    scanner.scan(&mut on, &anchor(&blocks), 26_165_479, 26_165_480).unwrap();
    assert!(scanner.scan_after(&mut on, &anchor(&blocks), 26_165_481, 26_165_482).is_ok());
    assert_eq!(on.boundaries().len(), 1);
}

#[test]
fn nothing_above_the_anchor_is_scanned() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let head = FinalizedAnchor::assumed(B_N, blocks[2].hash.parse().unwrap());
    let err = scanner.scan(&mut MemorySink::default(), &head, 26_165_479, B_N + 1).unwrap_err();
    assert!(err.is_waiting(), "{err}");
}

#[test]
fn an_anchor_the_chain_does_not_reach_is_refused() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, config()).unwrap();
    let wrong = FinalizedAnchor::assumed(26_165_482, B256::repeat_byte(0x42));
    let err = scanner.scan(&mut MemorySink::default(), &wrong, 26_165_479, 26_165_482).unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
}

/// A server whose header of block 26,165,480 is not the chain's (its
/// extraData altered, so it hashes to something no child names).
fn off_chain_server(blocks: Vec<FixtureBlock>) -> common::Handler {
    tampered(chain_handler(blocks), |method, params, result| {
        if method == "eth_getBlockByNumber"
            && params[0] == json!(format!("0x{:x}", 26_165_480u64))
            && params[1] == json!(false)
        {
            result["extraData"] = json!("0x6f6666636861696e");
            result.as_object_mut().unwrap().remove("hash");
        }
    })
}

#[test]
fn a_header_off_the_chain_is_refused_and_another_server_used() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("bad", off_chain_server(blocks.clone()));
    mock.serve("good", chain_handler(blocks.clone()));
    let only_bad = client(&mock, &["bad"]);
    let err = Scanner::new(&only_bad, config())
        .unwrap()
        .scan(&mut MemorySink::default(), &anchor(&blocks), 26_165_479, 26_165_482)
        .unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    let both = client(&mock, &["bad", "good"]);
    let mut sink = MemorySink::default();
    Scanner::new(&both, config()).unwrap().scan(&mut sink, &anchor(&blocks), 26_165_479, 26_165_482).unwrap();
    assert_eq!(sink.stats().blocks, 4);
    assert!(mock.requests("good") > 0);
}

#[test]
fn altered_receipts_are_refused_and_another_server_used() {
    let blocks = blocks();
    let mock = Mock::new();
    // Drop the last log of the last receipt that has one, in every block.
    mock.serve(
        "bad",
        tampered(chain_handler(blocks.clone()), |method, _, result| {
            if method == "eth_getBlockReceipts" {
                if let Some(r) = result
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .rev()
                    .find(|r| r["logs"].as_array().is_some_and(|l| !l.is_empty()))
                {
                    r["logs"].as_array_mut().unwrap().pop();
                    r.as_object_mut().unwrap().remove("logsBloom");
                }
            }
        }),
    );
    mock.serve("good", chain_handler(blocks.clone()));
    let only_bad = client(&mock, &["bad"]);
    let err = Scanner::new(&only_bad, config())
        .unwrap()
        .scan(&mut MemorySink::default(), &anchor(&blocks), 26_165_479, 26_165_482)
        .unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    assert!(err.to_string().contains("receipts rebuild to"), "{err}");
    let both = client(&mock, &["bad", "good"]);
    let mut sink = MemorySink::default();
    Scanner::new(&both, config()).unwrap().scan(&mut sink, &anchor(&blocks), 26_165_479, 26_165_482).unwrap();
    assert_eq!(sink.logs(), offline_logs(&blocks));
}

/// Finding 9: the search for B_N stays within what the anchor's
/// authenticated timestamp allows (12 seconds a block after the merge), and
/// linking the candidate keeps one wave of headers, not the whole range.
#[test]
fn locate_cutoff_is_bounded_by_the_anchors_timestamp() {
    // Blocks 900-1,039, t_N between 1,010 and 1,011; the anchor at 1,039.
    let headers = common::synthetic_chain(900, 140, DAY * 86_400 - 1 - 12 * 110);
    let top = headers.last().unwrap();
    let anchor = FinalizedAnchor::assumed(top.number(), top.hash());
    let mut cfg = config();
    cfg.keep_headers = 5;
    let mock = Mock::new();
    mock.serve("a", common::synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, cfg.clone()).unwrap();
    let found = eth::cutoff::locate_cutoff(&rpc, &scanner, &anchor, DAY).unwrap();
    assert_eq!((found.boundary().number(), found.b_n().number(), found.next().number()), (1_010, 1_010, 1_011));
    assert_eq!(found.headers_linked(), 30);
    // 29 blocks above B_N with keep_headers 5: link_range would refuse.
    assert!(scanner.link_range(&anchor, 1_010).is_err());

    // A server whose headers put B_N far below: blocks 950-1,030 claimed
    // stamped after t_N. The plausible bound (block 1,010 here) is checked
    // first, and the search stops there.
    let liar = Mock::new();
    liar.serve(
        "liar",
        tampered(common::synthetic_handler(&headers), |_, params, r| {
            let n = u64::from_str_radix(params[0].as_str().unwrap().trim_start_matches("0x"), 16).unwrap();
            if (950..=1_030).contains(&n) {
                r["timestamp"] = json!(format!("0x{:x}", DAY * 86_400 + 5_000 + n));
                r.as_object_mut().unwrap().remove("hash");
            }
        }),
    );
    let rpc = client(&liar, &["liar"]);
    let scanner = Scanner::new(&rpc, cfg).unwrap();
    let err = eth::cutoff::locate_cutoff(&rpc, &scanner, &anchor, DAY).unwrap_err();
    assert!(err.to_string().contains("below what the anchor's timestamp allows"), "{err}");
    assert!(liar.method_calls("eth_getBlockByNumber") <= 3, "{}", liar.method_calls("eth_getBlockByNumber"));
}

/// rc.25 gate 3a: the TDH day whose cutoff is the last block before the
/// fork horizon. Here the horizon is set at t_N = 2026-10-11 00:00:00 UTC,
/// the midnight of these four recorded blocks, so day 20,737 is that day:
/// B_N (26,165,481) is stamped 23:59:59, before the horizon, and B_N + 1
/// (26,165,482) 00:00:11, past it. The same holds for any horizon at a
/// midnight: under rc.24's horizon, 2026-12-01 00:00 UTC, it was day 20,788,
/// whose B_N is the last block of 30 November; under this release's
/// (`MAINNET_HORIZON`) it is the day whose t_N is that horizon.
///
/// This pins the scan's own check, the second line of defence. On mainnet
/// the light client stops first: it takes no update from the next fork's
/// first slot on (lightclient's `tests/fork_boundary.rs`,
/// `mainnet_default_horizon_refuses_the_next_forks_earliest_slot`), so the
/// finalized anchor stays a few minutes before the horizon and the day
/// waits for finality. Were an anchor past the horizon, the scan stops the
/// day as below.
///
/// Today's behaviour, pinned here: the day does NOT complete. Its cutoff
/// witness is the pair (B_N, B_N + 1) (`Boundary::between`,
/// `ethverify::verify_cutoff`), and B_N + 1 is stamped at or after t_N, so
/// it is past the horizon: once linked it is UNKNOWN_FORMAT and nothing in
/// it is read. So:
/// - the node's scan (`node_compute::EthSource::scan_to`, blocks from the
///   store's end up to the finalized anchor) commits blocks through B_N
///   while the anchor is there, finds no witness of the day, and
///   `cutoff_from_store` waits;
/// - the next scan, the anchor past the horizon, is a schema pause at
///   `verify_chain` of the kept headers (`Scanner::scan_inner`, under the
///   schedule with the horizon) and commits nothing, so the store never
///   holds a block stamped at or after t_N and the day waits for good;
/// - a node whose first scan already reaches past the horizon commits
///   nothing at all, and the walk that finds witnesses
///   (`Scanner::link_boundaries`, which `validator compute` uses) is a
///   schema pause too. So a node that was off across the horizon, whose
///   next scan's range crosses it, commits nothing from that scan and can
///   stop at a day earlier than N - 1.
///
/// The rule is B_N + 1's stamp: the day completes only with a horizon
/// after it (one second after it here, or a day later), so the last day a
/// build computes is the one before the day whose cutoff is the horizon.
#[test]
fn the_day_whose_cutoff_is_at_the_horizon_does_not_complete() {
    let blocks = blocks();
    let mock = Mock::new();
    mock.serve("a", chain_handler(blocks.clone()));
    let rpc = client(&mock, &["a"]);
    let t_n = DAY * 86_400;
    let next_stamp = 1_791_676_811;
    let with_horizon = |h: u64| {
        let mut cfg = config();
        cfg.schedule = Schedule::mainnet().with_horizon(h);
        cfg
    };
    let at_b_n = FinalizedAnchor::assumed(B_N, blocks[2].hash.parse().unwrap());

    // The node's two scans, as its polls make them: the anchor at B_N, then
    // at B_N + 1. The day's cutoff from the store after them, or why not.
    let two_scans = |h: u64| -> Result<eth::Boundary, Error> {
        let scanner = Scanner::new(&rpc, with_horizon(h)).unwrap();
        let dir = std::env::temp_dir().join(format!("eth-horizon-day-{}-{h}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut store = Store::open(&dir).unwrap();
        let first = scanner.scan(&mut store, &at_b_n, 26_165_479, B_N).unwrap();
        assert!(first.boundaries.is_empty(), "horizon {h}: no witness while the anchor is B_N");
        assert!(matches!(cutoff_from_store(&store, DAY), Err(Error::Waiting(_))), "horizon {h}");
        let second = scanner.scan(&mut store, &anchor(&blocks), B_N + 1, 26_165_482);
        let got = match second {
            Ok(_) => cutoff_from_store(&store, DAY),
            Err(e) => {
                assert!(e.is_schema_pause(), "horizon {h}: {e}");
                assert_eq!(store.last_commit().unwrap().to(), B_N, "horizon {h}: nothing committed past B_N");
                assert!(store.boundary(DAY).is_none(), "horizon {h}");
                let waits = cutoff_from_store(&store, DAY);
                assert!(matches!(waits, Err(Error::Waiting(_))), "horizon {h}: {waits:?}");
                Err(e)
            }
        };
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
        got
    };

    // At t_N, and at B_N + 1's own stamp: the day stops before its cutoff.
    for h in [t_n, next_stamp] {
        let e = two_scans(h).unwrap_err();
        assert!(e.to_string().contains("past the horizon"), "horizon {h}: {e}");
    }
    // A second after B_N + 1's stamp, and a day later: it completes.
    for h in [next_stamp + 1, t_n + 86_400] {
        let b = two_scans(h).unwrap_or_else(|e| panic!("horizon {h}: {e}"));
        assert_eq!((b.day(), b.number(), b.next_timestamp()), (DAY, B_N, next_stamp), "horizon {h}");
    }

    // The horizon at t_N, the anchor already past it at the first scan:
    // nothing is committed, not even the blocks before the horizon, which
    // are checked in one chain with B_N + 1.
    let scanner = Scanner::new(&rpc, with_horizon(t_n)).unwrap();
    let mut sink = MemorySink::default();
    let err = scanner.scan(&mut sink, &anchor(&blocks), 26_165_479, 26_165_482).unwrap_err();
    assert!(err.is_schema_pause(), "{err}");
    assert!(sink.segments().is_empty() && sink.boundaries().is_empty());
    // The walk that finds witnesses reads both headers of each: a pause.
    let err = scanner.link_boundaries(&anchor(&blocks), 26_165_479).unwrap_err();
    assert!(err.is_schema_pause(), "{err}");
    // Below the horizon the walk reads as before: blocks 26,165,479-481
    // cross no midnight, so no witness and no pause.
    assert!(scanner.link_boundaries(&at_b_n, 26_165_479).unwrap().is_empty());
}
