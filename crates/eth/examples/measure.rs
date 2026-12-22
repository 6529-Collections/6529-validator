//! Measures checked reads on recent mainnet (P53 §11.2): runs the light
//! client to a finalized execution block, scans the last `--blocks`
//! blocks below it with every check, and prints blocks per second, bytes
//! of receipts per block, the bloom skip rate and the time one day would
//! take at that rate.
//!
//! ```text
//! cargo run --release -p eth --example measure -- [--blocks 500] [--workers 4] [--receipts-batch 4]
//! ```
//!
//! Servers: `ETH_RPC` and `ETH_BEACON` (comma-separated URLs) override the
//! public defaults. Set `ETH_CHECKPOINT` to a trusted finalized beacon block root.

mod common;

use eth::{MemorySink, Progress, ScanConfig, Scanner};

fn arg(name: &str, default: u64) -> u64 {
    let args: Vec<String> = std::env::args().collect();
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn main() {
    let blocks = arg("--blocks", 500);
    let transport = common::transport();
    let beacon = common::beacon(transport.clone());
    let rpc = common::rpc(transport);
    let anchor = common::anchor(&beacon);

    let mut cfg = ScanConfig::mainnet();
    cfg.workers = arg("--workers", 4) as usize;
    cfg.receipts_batch = arg("--receipts-batch", 4) as usize;
    cfg.segment_blocks = arg("--segment", 250);
    let started = std::time::Instant::now();
    let progress = move |p: Progress| {
        if let Progress::Committed { to, stats, .. } = p {
            eprintln!(
                "  checked through {to} ({:.0} s): {} blocks, {} bloom-skipped",
                started.elapsed().as_secs_f64(),
                stats.blocks,
                stats.bloom_skipped
            );
        }
    };
    let scanner = Scanner::new(&rpc, cfg).expect("scanner").with_progress(&progress);
    let from = anchor.number() + 1 - blocks;
    let mut sink = MemorySink::default();
    let report = scanner.scan(&mut sink, &anchor, from, anchor.number()).expect("checked scan");
    let s = report.stats;
    let rpc_stats = rpc.stats();
    println!("blocks {}-{} ({} blocks), anchor {} {}", from, anchor.number(), s.blocks, anchor.number(), anchor.hash());
    println!("elapsed {:.1} s, {:.2} blocks/s", report.elapsed.as_secs_f64(), report.blocks_per_second());
    println!(
        "bloom skipped {} of {} ({:.1}%); receipts checked {}; transactions checked {}; logs of A_N {}",
        s.bloom_skipped,
        s.blocks,
        100.0 * report.bloom_skip_rate(),
        s.receipt_blocks,
        s.tx_blocks,
        s.logs
    );
    let per = |b: u64, n: u64| b as f64 / n.max(1) as f64 / 1024.0;
    println!(
        "receipts: {:.1} KiB JSON and {:.1} KiB RLP per checked block; {:.1} KiB JSON and {:.1} KiB RLP per block",
        per(s.receipt_json_bytes, s.receipt_blocks),
        per(s.receipt_rlp_bytes, s.receipt_blocks),
        per(s.receipt_json_bytes, s.blocks),
        per(s.receipt_rlp_bytes, s.blocks)
    );
    println!(
        "all JSON-RPC traffic: {} requests, {} calls, {:.1} MiB ({:.1} KiB per block), {} retries",
        rpc_stats.requests,
        rpc_stats.calls,
        rpc_stats.bytes as f64 / 1048576.0,
        rpc_stats.bytes as f64 / 1024.0 / s.blocks.max(1) as f64,
        rpc_stats.retries
    );
    for (m, (calls, bytes)) in &rpc_stats.per_method {
        println!("  {m}: {calls} calls, {:.1} MiB", *bytes as f64 / 1048576.0);
    }
    let day = 7_200.0 / report.blocks_per_second();
    println!("one day of 7,200 blocks at this rate: {:.0} s ({:.1} min)", day, day / 60.0);
    for b in &report.boundaries {
        println!("boundary: day {} B_N {} {} T {}", b.day(), b.number(), b.hash(), b.timestamp());
    }
}
