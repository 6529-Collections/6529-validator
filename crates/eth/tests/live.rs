//! Live mainnet, end to end, opt-in: `ETH_LIVE=1 cargo test -p eth --test
//! live -- --nocapture`. Without `ETH_LIVE` every test returns at once.
//!
//! Set `ETH_CHECKPOINT` to a trusted finalized beacon block root. Two
//! beacon servers must confirm it. The light client follows finality from
//! that root and checks the last `ETH_LIVE_BLOCKS` blocks (default 500).
//! The floor adapter is then read at the anchor and compared with `eth_call`.
//!
//! Comma-separated `ETH_RPC` and `ETH_BEACON` lists replace the defaults.
#![cfg(feature = "http")]

#[path = "../examples/common/mod.rs"]
mod common;

use eth::anchor::{now_unix, LightClientAnchor};
use eth::contracts::{MANIFOLD_LAZY_CLAIM, MEMES};
use eth::floors::{decode_get_claim_for_token, get_claim_for_token_call, read_floor_entries};
use eth::{MemorySink, ScanConfig, Scanner};
use std::collections::BTreeSet;

fn live() -> bool {
    if std::env::var("ETH_LIVE").is_err() {
        eprintln!("ETH_LIVE is not set: skipping the live test");
        return false;
    }
    true
}

#[test]
fn last_finalized_blocks_end_to_end() {
    if !live() {
        return;
    }
    let cfg = common::checkpoint();
    let t = common::transport();
    let beacon = common::beacon(t.clone());
    let rpc = common::rpc(t);
    let now = now_unix();
    let mut lc = LightClientAnchor::bootstrap(&beacon, &cfg, now).unwrap();
    let anchor = lc.sync(&beacon, now).unwrap();
    assert!(anchor.is_light_client());
    println!("anchor: block {} {}", anchor.number(), anchor.hash());

    let blocks: u64 = std::env::var("ETH_LIVE_BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(500);
    let mut scan_cfg = ScanConfig::mainnet();
    scan_cfg.segment_blocks = 250;
    let scanner = Scanner::new(&rpc, scan_cfg).unwrap();
    let mut sink = MemorySink::default();
    let from = anchor.number() + 1 - blocks;
    let report = scanner.scan(&mut sink, &anchor, from, anchor.number()).unwrap();
    let s = report.stats;
    assert_eq!(s.blocks, blocks);
    assert!(sink.segments().iter().all(|c| c.commit().anchored_by_light_client()));
    println!(
        "{} blocks in {:.1} s: {:.2} blocks/s; bloom skipped {:.1}%; {:.1} KiB receipt JSON and {:.1} KiB receipt RLP per block; {} logs of A_N in {} blocks",
        s.blocks,
        report.elapsed.as_secs_f64(),
        report.blocks_per_second(),
        100.0 * report.bloom_skip_rate(),
        s.receipt_json_bytes as f64 / 1024.0 / s.blocks as f64,
        s.receipt_rlp_bytes as f64 / 1024.0 / s.blocks as f64,
        s.logs,
        s.tx_blocks
    );
    println!("one day of 7,200 blocks at this rate: {:.1} min", 7_200.0 / report.blocks_per_second() / 60.0);

    // Floors at the anchor block, against eth_call at the same block.
    let header = scanner.link_range(&anchor, anchor.number()).unwrap().remove(0);
    let ids = BTreeSet::from([1, 4, 206, 559]);
    let entries = read_floor_entries(&rpc, &header, &ids).unwrap();
    // The code of A_N at the same block, against the pinned hashes.
    for a in eth::floors::prove_code(&rpc, &header).unwrap() {
        println!("code of {}: {} (implementation {:?})", a.address, a.code_hash, a.implementation);
    }
    for e in &entries {
        let call = rpc.first_ok("eth_call", "eth_call", |ep| {
            eth::api::eth_call(&rpc, ep, MANIFOLD_LAZY_CLAIM, &get_claim_for_token_call(e.meme_id), header.hash())
        });
        match call {
            Ok(bytes) => {
                let (inst, _, total_max, _) = decode_get_claim_for_token(&bytes).unwrap();
                assert!(e.has_claim);
                assert_eq!(
                    (inst, u64::from(total_max)),
                    (ethverify::U256::from_be_bytes(e.instance_id.0), e.total_max)
                );
            }
            Err(err) => {
                // A revert: the token has no claim on this contract.
                assert!(!e.has_claim && e.total_max == 0, "Meme {}: {err}", e.meme_id);
            }
        }
        println!("Meme {}: claim {}, totalMax {}", e.meme_id, e.has_claim, e.total_max);
    }
    let _ = MEMES;
}
