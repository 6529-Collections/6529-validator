//! Checks a whole era1 epoch against the pre-merge accumulator, scans it,
//! and writes the trimmed fixture that `tests/era1.rs` replays.
//!
//! ```text
//! cargo run --release -p eth --example era1_fixture -- <mainnet-EEEEE-xxxxxxxx.era1> [<out_dir> <from> <to>]
//! ```
//!
//! With only the file, it verifies the epoch, scans every block from A_N's
//! history start (or the epoch's start) for logs of A_N, and prints the
//! time each step took and the blocks with a log. With `out_dir`, `from`
//! and `to`, it also writes `era1-<from>-<to>.era1` (blocks `[from, to]`
//! with the original accumulator entry) and `era1-<from>-<to>-proofs.json`
//! (each block's record and its proof to the epoch root).

use eth::contracts::HISTORY_START;
use eth::era1::{record_proof, scan_file, Era1File, PreMergeAccumulator, VerifiedEra1, EPOCH_SIZE};
use eth::{MemorySink, ScanConfig};
use serde_json::json;
use std::path::Path;
use std::time::Instant;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = Path::new(args.first().expect("an era1 file"));
    let acc = PreMergeAccumulator::mainnet();
    let t = Instant::now();
    let file = Era1File::open(path).expect("a well-formed era1 file");
    eprintln!("read {} ({}-{}) in {:.1} s", path.display(), file.start(), file.end(), t.elapsed().as_secs_f64());
    let t = Instant::now();
    let records = file.records();
    let era = VerifiedEra1::verify(file, &acc).expect("the epoch verifies");
    eprintln!("epoch {} verified against EIP-7643 in {:.2} s", era.file().epoch(), t.elapsed().as_secs_f64());

    let mut cfg = ScanConfig::mainnet();
    cfg.segment_blocks = EPOCH_SIZE;
    let from = era.file().start().max(HISTORY_START);
    if from <= era.file().end() {
        let t = Instant::now();
        let mut sink = MemorySink::default();
        let report = scan_file(&mut sink, &era, &cfg, from, era.file().end()).expect("the scan");
        let s = report.stats;
        eprintln!(
            "scanned {}-{}: {} blocks in {:.1} s, {} bloom-skipped, {} receipts checked ({:.1} MiB compressed, {:.1} MiB RLP), {} with logs of A_N, {} logs",
            from,
            era.file().end(),
            s.blocks,
            t.elapsed().as_secs_f64(),
            s.bloom_skipped,
            s.receipt_blocks,
            s.receipt_json_bytes as f64 / 1048576.0,
            s.receipt_rlp_bytes as f64 / 1048576.0,
            s.tx_blocks,
            s.logs
        );
        let mut by_block = std::collections::BTreeMap::<u64, usize>::new();
        for l in sink.logs() {
            *by_block.entry(l.block_number).or_default() += 1;
        }
        eprintln!("blocks with logs of A_N: {by_block:?}");
    }

    if let [_, out, a, b] = args.as_slice() {
        let (a, b): (u64, u64) = (a.parse().expect("from"), b.parse().expect("to"));
        let out = Path::new(out);
        let trimmed = out.join(format!("era1-{a}-{b}.era1"));
        era.file().write_trimmed(a, b, &trimmed).expect("the trimmed file");
        let start = era.file().start();
        let blocks: Vec<_> = (a..=b)
            .map(|n| {
                let i = (n - start) as usize;
                let r = records[i];
                json!({
                    "number": n,
                    "hash": format!("{:#x}", r.block_hash),
                    "total_difficulty": r.total_difficulty.to_string(),
                    "proof": record_proof(&records, i).iter().map(|h| format!("{h:#x}")).collect::<Vec<_>>(),
                })
            })
            .collect();
        let doc = json!({
            "source": path.file_name().map(|n| n.to_string_lossy().into_owned()),
            "epoch": era.file().epoch(),
            "epoch_root": format!("{:#x}", acc.epoch_root(era.file().epoch()).expect("pre-merge")),
            "blocks": blocks,
        });
        let proofs = out.join(format!("era1-{a}-{b}-proofs.json"));
        std::fs::write(&proofs, serde_json::to_string_pretty(&doc).expect("JSON") + "\n").expect("the proofs");
        eprintln!("wrote {} and {}", trimmed.display(), proofs.display());
    }
}
