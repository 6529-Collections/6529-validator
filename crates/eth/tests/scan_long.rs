//! The scan over long ranges, on synthetic header chains whose blooms prove
//! absence (so only linking is exercised): segments kept in memory and
//! segments fetched again, waves of batches, failover while refetching,
//! a walk that resumes from its checkpoint after a failure, the fork
//! horizon, and the cutoff witness where unchecked history meets the first
//! checked block.

mod common;

use common::{client, dying, synthetic_chain, synthetic_handler, tampered, Mock};
use eth::store::{Segment, SegmentMode};
use eth::{AnchorKind, Error, FinalizedAnchor, MemorySink, Progress, ScanConfig, Scanner, SegmentSink, Store};
use ethverify::{Header, DAY};
use serde_json::json;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// 2026-10-11 00:00:00 UTC, day 20,737.
const T_N: u64 = 20_737 * DAY;
const FIRST: u64 = 1_000;

/// A chain of `n` blocks from block 1,000, stamped so that midnight t_N
/// falls between block 1,000 + `midnight_after` and the next.
fn chain(n: u64, midnight_after: u64) -> Vec<Header> {
    let first_ts = T_N - 1 - 12 * midnight_after;
    synthetic_chain(FIRST, n, first_ts)
}

fn anchor_of(h: &Header) -> FinalizedAnchor {
    FinalizedAnchor::assumed(h.number(), h.hash())
}

/// Small batches and waves, and a keep window that does not fall on a
/// segment start.
fn small() -> ScanConfig {
    let mut cfg = ScanConfig::mainnet();
    cfg.header_batch = 3;
    cfg.workers = 2;
    // Waves of 4 ranges: the walk records its progress several times.
    cfg.wave_per_worker = 2;
    cfg.segment_blocks = 4;
    cfg.keep_headers = 7;
    cfg.link_checkpoint_every = 10;
    cfg
}

/// rc.25: a scan across 1 Dec 2026 in segments of four blocks. The
/// segment wholly before 0.1.0-rc.24's horizon is stored with it, so a
/// go-back to rc.24 reads it; the one that reaches it, and the ones after,
/// keep this build's.
#[test]
fn only_segments_wholly_before_rc24s_horizon_carry_it() {
    let ph = eth::scan::PREVIOUS_HORIZON;
    // Blocks 1,000-1,005 before 1 Dec 00:00 UTC, 1,006 at it, 1,007 on after.
    let headers = synthetic_chain(FIRST, 14, ph - 12 * 6);
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let top = headers.last().unwrap();
    let mut sink = MemorySink::default();
    Scanner::new(&rpc, small()).unwrap().scan(&mut sink, &anchor_of(top), FIRST, top.number()).unwrap();
    let got: Vec<_> = sink
        .segments()
        .iter()
        .map(|s| (s.commit().from(), s.commit().to(), s.commit().to_timestamp() < ph, s.commit().schedule().horizon()))
        .collect();
    let ours = Some(eth::scan::MAINNET_HORIZON);
    assert_eq!(
        got,
        vec![
            (1_000, 1_003, true, Some(ph)),
            (1_004, 1_007, false, ours),
            (1_008, 1_011, false, ours),
            (1_012, 1_013, false, ours),
        ]
    );
    // The schedule is otherwise the build's own.
    assert!(sink
        .segments()
        .iter()
        .all(|s| s.commit().schedule().entries() == ScanConfig::mainnet().schedule.entries()));
}

/// Finding 1: a range longer than `keep_headers`, with `to + 1 -
/// keep_headers` inside a segment, used to panic on the top of the segment
/// that straddles it. Now the kept window starts on a segment start, every
/// other segment is fetched again and linked to its recorded top, and the
/// result equals that of a scan that keeps everything.
#[test]
fn a_long_range_with_an_unaligned_keep_window_scans_without_panicking() {
    let headers = chain(41, 20);
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let top = headers.last().unwrap();
    let linked = AtomicU64::new(0);
    // B101: the headers read, range by range, as they come.
    let read = std::sync::Mutex::new(Vec::new());
    let on = |p: Progress| match p {
        Progress::Linked { .. } => {
            linked.fetch_add(1, Ordering::Relaxed);
        }
        Progress::Fetched { headers } => read.lock().unwrap().push(headers),
        _ => {}
    };
    let scanner = Scanner::new(&rpc, small()).unwrap().with_progress(&on);
    let mut sink = MemorySink::default();
    let report = scanner.scan(&mut sink, &anchor_of(top), FIRST, top.number()).unwrap();
    assert_eq!(report.stats.blocks, 41);
    assert_eq!(report.stats.bloom_skipped, 41);
    // 41 blocks in segments of 4: 10 whole and one of 1.
    assert_eq!(sink.segments().len(), 11);
    // Linked once (41 headers); the kept window is the last 7 blocks moved
    // up to a segment start: block 1,036, so 1,036-1,040 (5 headers) are
    // kept and the 36 below are fetched again.
    assert_eq!(report.headers_fetched, 41 + 36);
    // Waves of two workers times two batches of three headers.
    assert_eq!(linked.load(Ordering::Relaxed), 41usize.div_ceil(12) as u64);
    // Read in ranges of three headers, more than once a wave, up to the 41
    // the walk links (the segments fetched again are not the walk's).
    let read = read.into_inner().unwrap();
    assert!(read.len() > 41usize.div_ceil(12), "{read:?}");
    let mut sorted = read.clone();
    sorted.sort_unstable();
    assert_eq!(sorted.last(), Some(&41), "{read:?}");
    assert!(sorted.windows(2).all(|w| w[0] < w[1]), "each report counts one more range: {read:?}");
    // The boundary of t_N, found across a segment edge.
    let b = sink.boundaries();
    assert_eq!(b.len(), 1);
    assert_eq!((b[0].day(), b[0].number()), (20_737, FIRST + 20));
    // Every commit links to the one before and records what it was
    // checked against (finding 6).
    for w in sink.segments().windows(2) {
        assert_eq!(w[1].commit().from_parent_hash(), w[0].commit().to_hash());
    }
    for s in sink.segments() {
        let c = s.commit();
        assert_eq!(c.addresses(), eth::contracts::address_set().as_slice());
        // Blocks of 2026-10-11: stored with 0.1.0-rc.24's horizon, which
        // decodes them the same, so a go-back to rc.24 reads them.
        assert!(c.to_timestamp() < eth::scan::PREVIOUS_HORIZON);
        assert_eq!(c.schedule(), &ScanConfig::mainnet().schedule.with_horizon(eth::scan::PREVIOUS_HORIZON));
        assert_eq!((c.mode(), c.anchor_kind()), (SegmentMode::Checked, AnchorKind::Assumed));
    }
    // The same as a scan that keeps every header.
    let mut keep_all = small();
    keep_all.keep_headers = 1_000;
    let mut all = MemorySink::default();
    Scanner::new(&rpc, keep_all).unwrap().scan(&mut all, &anchor_of(top), FIRST, top.number()).unwrap();
    let commits = |s: &MemorySink| s.segments().iter().map(|s| s.commit().clone()).collect::<Vec<_>>();
    assert_eq!(commits(&all), commits(&sink));
    assert_eq!(all.boundaries(), sink.boundaries());
}

/// A server whose headers are honest the first time each is asked for and
/// altered afterwards: the walk links from it, the refetch must not.
fn honest_once(headers: &[Header]) -> common::Handler {
    let seen = Arc::new(std::sync::Mutex::new(std::collections::BTreeSet::new()));
    tampered(synthetic_handler(headers), move |_, params, r| {
        let n = params[0].as_str().unwrap().to_string();
        if !seen.lock().unwrap().insert(n) {
            r["extraData"] = json!("0x6261642068656164657273");
            r.as_object_mut().unwrap().remove("hash");
        }
    })
}

#[test]
fn a_refetch_that_does_not_link_fails_over_to_the_next_server() {
    let headers = chain(30, 25);
    let top = headers.last().unwrap();
    let mock = Mock::new();
    mock.serve("bad", honest_once(&headers));
    mock.serve("good", synthetic_handler(&headers));
    // Only the bad server: the walk links, the refetched segments do not.
    let only_bad = client(&mock, &["bad"]);
    let err = Scanner::new(&only_bad, small())
        .unwrap()
        .scan(&mut MemorySink::default(), &anchor_of(top), FIRST, top.number())
        .unwrap_err();
    assert!(matches!(err, Error::Unavailable { .. }), "{err}");
    // Both: the refetch moves to the good server, and the result is whole.
    let mock = Mock::new();
    mock.serve("bad", honest_once(&headers));
    mock.serve("good", synthetic_handler(&headers));
    let both = client(&mock, &["bad", "good"]);
    let mut sink = MemorySink::default();
    let report = Scanner::new(&both, small()).unwrap().scan(&mut sink, &anchor_of(top), FIRST, top.number()).unwrap();
    assert_eq!(report.stats.blocks, 30);
    assert!(mock.requests("good") > 0);
    assert_eq!(sink.boundaries()[0].number(), FIRST + 25);
}

/// Finding 7: the walk records its progress, so a scan that fails half way
/// down resumes, from a newer anchor, below where the first one stopped.
#[test]
fn a_walk_resumes_from_its_checkpoint() {
    let headers = chain(60, 10);
    let dir = common::tmp("scan-resume");
    let mut cfg = small();
    cfg.keep_headers = 1_000;
    cfg.segment_blocks = 10;
    // The first run: the anchor at block 1,049, a server that dies after
    // 30 calls: two waves of 12 headers link (down to block 1,026), the
    // third fails.
    let first_anchor = &headers[49];
    {
        let mock = Mock::new();
        mock.serve("a", dying(synthetic_handler(&headers[..50]), 30));
        let rpc = client(&mock, &["a"]);
        let mut cfg1 = cfg.clone();
        cfg1.link_checkpoint_every = 6;
        let mut store = Store::open(&dir).unwrap();
        let err = Scanner::new(&rpc, cfg1).unwrap().scan(&mut store, &anchor_of(first_anchor), FIRST, 1_049);
        assert!(err.is_err());
        let cp = store.link_checkpoint().expect("the walk recorded its progress");
        assert_eq!(cp.anchor(), (1_049, first_anchor.hash()));
        assert!(cp.low() < 1_049 && cp.low() > FIRST, "{}", cp.low());
    }
    // The restart: a newer anchor at block 1,059. It walks down to 1,049,
    // finds the recorded hash, and continues below the recorded low.
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let low = Store::open(&dir).unwrap().link_checkpoint().unwrap().low();
    let mut store = Store::open(&dir).unwrap();
    let top = headers.last().unwrap();
    let report =
        Scanner::new(&rpc, cfg.clone()).unwrap().scan(&mut store, &anchor_of(top), FIRST, top.number()).unwrap();
    assert!(report.resumed);
    assert_eq!(report.stats.blocks, 60);
    // Walked: 1,059 down to 1,049 (11), then below the recorded low; the
    // segments above the low are fetched again (no kept headers there).
    let walked = 11 + (low - FIRST);
    assert!(report.headers_fetched >= walked && report.headers_fetched < walked + 60, "{}", report.headers_fetched);
    // Same commits as a fresh scan.
    let mut fresh = MemorySink::default();
    Scanner::new(&rpc, cfg).unwrap().scan(&mut fresh, &anchor_of(top), FIRST, top.number()).unwrap();
    let c: Vec<_> = store.commits().iter().map(|c| (c.from(), c.to(), c.to_hash())).collect();
    let f: Vec<_> =
        fresh.segments().iter().map(|s| (s.commit().from(), s.commit().to(), s.commit().to_hash())).collect();
    assert_eq!(c, f);
    assert_eq!(store.boundary(20_737).unwrap().number(), FIRST + 10);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_checkpoint_off_the_anchors_chain_is_refused() {
    let headers = chain(30, 10);
    let other = synthetic_chain(FIRST, 30, T_N + 500);
    let dir = common::tmp("scan-fork");
    {
        // A walk recorded on another chain at the same heights, which
        // stopped after one wave.
        let mock = Mock::new();
        mock.serve("a", dying(synthetic_handler(&other), 12));
        let rpc = client(&mock, &["a"]);
        let mut store = Store::open(&dir).unwrap();
        assert!(Scanner::new(&rpc, small()).unwrap().scan(&mut store, &anchor_of(&other[29]), FIRST, 1_029).is_err());
        assert_eq!(store.link_checkpoint().unwrap().anchor(), (1_029, other[29].hash()));
    }
    let mut store = Store::open(&dir).unwrap();
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let err =
        Scanner::new(&rpc, small()).unwrap().scan(&mut store, &anchor_of(&headers[29]), FIRST, 1_029).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err}");
    assert!(err.to_string().contains("checkpoint"), "{err}");
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Finding 11: past the horizon nothing is read. The walk may hash headers
/// past it on the way to the anchor; a block past it in the scanned range
/// is UNKNOWN_FORMAT, a schema pause.
#[test]
fn blocks_past_the_horizon_are_refused() {
    let headers = chain(20, 5);
    let top = headers.last().unwrap();
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let mut cfg = small();
    cfg.schedule = ethverify::Schedule::mainnet().with_horizon(headers[10].timestamp());
    let scanner = Scanner::new(&rpc, cfg).unwrap();
    // Blocks 1,000-1,009 are before the horizon; the anchor is past it.
    let mut sink = MemorySink::default();
    scanner.scan(&mut sink, &anchor_of(top), FIRST, FIRST + 9).unwrap();
    assert_eq!(sink.stats().blocks, 10);
    // Block 1,010 is at the horizon.
    let err = scanner.scan(&mut sink, &anchor_of(top), FIRST + 10, FIRST + 12).unwrap_err();
    assert!(err.is_schema_pause(), "{err}");
    // So is a witness read from headers past it.
    assert!(scanner.link_boundaries(&anchor_of(top), FIRST + 15).unwrap().is_empty());
    let mut late = small();
    late.schedule = ethverify::Schedule::mainnet().with_horizon(headers[3].timestamp());
    let err = Scanner::new(&rpc, late).unwrap().link_boundaries(&anchor_of(top), FIRST).unwrap_err();
    assert!(err.is_schema_pause(), "{err}");
}

/// Finding 16: where unchecked history ends and the checked scan starts,
/// the header before the scan is fetched, checked against the first
/// block's parentHash, and the cutoff witness across the junction is
/// recorded.
#[test]
fn the_witness_where_unchecked_history_meets_the_checked_scan_is_recorded() {
    let headers = chain(12, 5);
    let top = headers.last().unwrap();
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let mut sink = MemorySink::default();
    // History through block 1,005 (just before t_N) taken on trust.
    let h5 = &headers[5];
    sink.commit(
        Segment::unchecked(
            (FIRST, FIRST + 5),
            headers[0].parent_hash(),
            (h5.hash(), h5.timestamp()),
            &eth::contracts::address_set(),
            vec![],
        )
        .unwrap(),
    )
    .unwrap();
    let report =
        Scanner::new(&rpc, small()).unwrap().scan(&mut sink, &anchor_of(top), FIRST + 6, top.number()).unwrap();
    let b = report.boundaries;
    assert_eq!(b.len(), 1, "the witness of day 20,737 across the junction");
    assert_eq!((b[0].day(), b[0].number(), b[0].hash()), (20_737, FIRST + 5, h5.hash()));
    assert_eq!(sink.segments()[1].commit().from(), FIRST + 6);

    // A store records where the checked run begins.
    let dir = common::tmp("scan-junction");
    let mut store = Store::open(&dir).unwrap();
    for s in sink.segments() {
        store.commit(s.clone()).unwrap();
    }
    assert_eq!(store.checked_from(), Some(FIRST + 6));
    assert_eq!(store.boundary(20_737).unwrap().number(), FIRST + 5);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);

    // A junction header that does not hash to the first block's parent is
    // refused: the unchecked segment claimed another hash.
    let mut wrong = MemorySink::default();
    wrong
        .commit(
            Segment::unchecked(
                (FIRST, FIRST + 5),
                headers[0].parent_hash(),
                (headers[4].hash(), h5.timestamp()),
                &eth::contracts::address_set(),
                vec![],
            )
            .unwrap(),
        )
        .unwrap();
    let err =
        Scanner::new(&rpc, small()).unwrap().scan(&mut wrong, &anchor_of(top), FIRST + 6, top.number()).unwrap_err();
    assert!(matches!(err, Error::Store(_)), "{err}");
}

#[test]
fn link_range_keeps_at_most_keep_headers() {
    let headers = chain(20, 5);
    let top = headers.last().unwrap();
    let mock = Mock::new();
    mock.serve("a", synthetic_handler(&headers));
    let rpc = client(&mock, &["a"]);
    let scanner = Scanner::new(&rpc, small()).unwrap();
    assert_eq!(scanner.link_range(&anchor_of(top), FIRST + 13).unwrap().len(), 7);
    assert!(matches!(scanner.link_range(&anchor_of(top), FIRST + 12), Err(Error::Config(_))));
    // link_boundaries walks any distance and keeps only the witnesses.
    let found = scanner.link_boundaries(&anchor_of(top), FIRST).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(
        (found[0].boundary().number(), found[0].b_n().number(), found[0].next().number()),
        (1_005, 1_005, 1_006)
    );
}

/// rc.8 join speed: each server pulls the next header range when it is
/// free, so a slow server takes fewer ranges and the walk does not wait
/// on its backlog; a server that fails stops pulling and its range is read
/// from another. The headers link as before.
#[test]
fn servers_pull_header_ranges_so_a_slow_or_failing_one_takes_fewer() {
    let headers = chain(400, 200);
    let slow = synthetic_handler(&headers);
    let mock = Mock::new();
    mock.serve("fast", synthetic_handler(&headers));
    mock.serve(
        "slow",
        Arc::new(move |m, p| {
            std::thread::sleep(std::time::Duration::from_millis(40));
            slow(m, p)
        }),
    );
    mock.serve("dead", Arc::new(|_, _| Err(json!({"code": -32000, "message": "gone"}))));
    let rpc = client(&mock, &["fast", "slow", "dead"]);
    let mut cfg = ScanConfig::mainnet();
    cfg.header_batch = 10;
    cfg.workers = 3;
    let top = headers.last().unwrap();
    let scanner = Scanner::new(&rpc, cfg).unwrap();
    let mut sink = MemorySink::default();
    let report = scanner.scan(&mut sink, &anchor_of(top), FIRST, top.number()).unwrap();
    assert_eq!(report.stats.blocks, 400);
    let (fast, slow, dead) = (rpc.share(0).accepted, rpc.share(1).accepted, rpc.share(2).accepted);
    assert_eq!(fast + slow, 400, "every header from a server that answered");
    assert!(fast > 2 * slow, "the fast server took most: {fast} against {slow}");
    assert_eq!(dead, 0);
    assert!(mock.requests("dead") <= 3, "a failing server stops pulling: {}", mock.requests("dead"));
}
