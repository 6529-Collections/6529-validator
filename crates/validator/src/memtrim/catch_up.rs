//! What the real computation leaves resident when days are worked out back
//! to back, as a new validator does after its history (rc.26; a 3.8 GB
//! machine was killed for want of memory on its eighth day in a row).
//!
//! A synthetic chain at a fraction of mainnet's size (thousands of wallets
//! holding Memes, tens of thousands of transfers) goes through
//! `node_compute::DualCompute`, both programs, ten days in a row, twice in
//! one process: first as rc.26 does it (the records of the two newest days
//! kept for the comparison, the heap trimmed after each computation), then
//! as rc.25 did (every day's records kept, no trim in between). Each day's
//! resident size, peak and heap are printed. Run alone, on a quiet machine:
//!
//! `cargo test -p validator --bin validator memtrim::catch_up -- --ignored --nocapture`

use super::{resident, sys};
use eth::canonical::prepare_recorded;
use eth::contracts::{HISTORY_START, MEMES};
use eth::{CanonicalInput, IngestedLog, RecordedCutoff, UncheckedHistory};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Address, Bytes, B256};
use node_api::ports::{Compute, ComputeContext, ComputeOutcome, Prepared};
use node_api::types::{ComputedRecords, Cutoff, HistoryKind, SourceEvidence};
use node_compute::{CycleData, DualCompute};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

const WALLETS: usize = 4_000;
/// Memes minted, ids from 1, Meme 8 (FirstGM, whose edition the registry
/// adjusts) left out; each to 300 to 700 wallets, one copy each, so no
/// floor read is needed.
const MEMES_MINTED: u64 = 60;
/// Transfers of a held copy between wallets, a day, from the sixth day on.
const TRANSFERS_A_DAY: usize = 1_500;
/// Days of history before the first day worked out.
const LEAD_DAYS: u32 = 30;
/// Days worked out back to back.
const DAYS: u32 = 10;
const FIRST: u32 = 20_800;
const FIRST_BLOCK: u64 = HISTORY_START + 1_000;
const MB: u64 = 1_000_000;

const TRANSFER_SINGLE: [u8; 32] = [
    0xc3, 0xd5, 0x81, 0x68, 0xc5, 0xae, 0x73, 0x97, 0x73, 0x1d, 0x06, 0x3d, 0x5b, 0xbf, 0x3d, 0x65, 0x78, 0x54, 0x42,
    0x73, 0x43, 0xf4, 0xc0, 0x83, 0x24, 0x0f, 0x7a, 0xac, 0xaa, 0x2d, 0x0f, 0x62,
];

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

fn word_of(a: &Address) -> B256 {
    let mut b = [0u8; 32];
    b[12..].copy_from_slice(a.as_slice());
    B256::from(b)
}

fn u256(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

/// The chain: one log a block, a block every 12 seconds.
struct Chain {
    start_day: u32,
    logs: Vec<IngestedLog>,
}

impl Chain {
    fn hash(n: u64) -> B256 {
        keccak256([b"memtrim-catch-up".as_slice(), &n.to_be_bytes()].concat())
    }

    fn block_at(&self, ts: u64) -> u64 {
        FIRST_BLOCK + (ts - u64::from(self.start_day) * 86_400) / 12
    }

    fn timestamp(&self, n: u64) -> u64 {
        u64::from(self.start_day) * 86_400 + 12 * (n - FIRST_BLOCK)
    }

    fn cutoff(&self, day: u32) -> RecordedCutoff {
        let b = self.block_at(u64::from(day) * 86_400) - 1;
        RecordedCutoff {
            day: u64::from(day),
            number: b,
            hash: Self::hash(b),
            timestamp: self.timestamp(b),
            next_hash: Self::hash(b + 1),
            next_timestamp: self.timestamp(b + 1),
        }
    }

    fn new() -> Chain {
        let start_day = FIRST - LEAD_DAYS;
        let mut c = Chain { start_day, logs: Vec::new() };
        let wallets: Vec<Address> = (0..WALLETS)
            .map(|i| Address::from_slice(&keccak256(format!("memtrim wallet {i}").as_bytes())[12..]))
            .collect();
        let mut rng = Rng(6529);
        let mut held: BTreeMap<(usize, u64), u64> = BTreeMap::new();
        let ids: Vec<u64> = (1..=MEMES_MINTED + 1).filter(|id| *id != 8).collect();
        for day in start_day..FIRST + DAYS {
            let t = u64::from(day) * 86_400;
            let mut slot = 0u64;
            let mut push = |c: &mut Chain, from: Address, to: Address, id: u64| {
                let ts = t + 600 + 12 * slot;
                slot += 1;
                let block = c.block_at(ts);
                let topics = vec![B256::from(TRANSFER_SINGLE), word_of(&to), word_of(&from), word_of(&to)];
                c.logs.push(IngestedLog {
                    block_number: block,
                    block_hash: Self::hash(block),
                    block_timestamp: ts,
                    tx_index: 0,
                    tx_hash: keccak256([b"memtrim tx".as_slice(), &block.to_be_bytes()].concat()),
                    log_index: 0,
                    address: MEMES.address,
                    topics,
                    data: Bytes::from([u256(id), u256(1)].concat()),
                });
            };
            // Three Memes a day for the first twenty days, to 300-700 wallets.
            let k = (day - start_day) as usize;
            for id in ids.iter().skip(3 * k).take(3) {
                for _ in 0..300 + rng.below(400) {
                    let to = rng.below(WALLETS as u64) as usize;
                    push(&mut c, Address::ZERO, wallets[to], *id);
                    *held.entry((to, *id)).or_default() += 1;
                }
            }
            if k >= 5 {
                let copies: Vec<(usize, u64)> = held.iter().filter(|(_, n)| **n > 0).map(|(k, _)| *k).collect();
                for _ in 0..TRANSFERS_A_DAY {
                    let (from, id) = copies[rng.below(copies.len() as u64) as usize];
                    if held.get(&(from, id)).copied().unwrap_or(0) == 0 {
                        continue;
                    }
                    let to = rng.below(WALLETS as u64) as usize;
                    push(&mut c, wallets[from], wallets[to], id);
                    *held.entry((from, id)).or_default() -= 1;
                    *held.entry((to, id)).or_default() += 1;
                }
            }
        }
        c
    }

    fn input(&self, day: u32) -> CanonicalInput<UncheckedHistory> {
        let cut = self.cutoff(day);
        let logs: Vec<IngestedLog> = self.logs.iter().filter(|l| l.block_number <= cut.number).cloned().collect();
        prepare_recorded(logs, cut, Some(self.cutoff(day - 1)), Vec::new()).expect("the synthetic day's input")
    }
}

fn cutoff_of(c: &RecordedCutoff) -> Cutoff {
    Cutoff {
        day: c.day as u32,
        number: c.number,
        hash: c.hash.0,
        timestamp: c.timestamp,
        next_hash: c.next_hash.0,
        next_timestamp: c.next_timestamp,
    }
}

/// The process's peak resident bytes since the last reset (`VmHWM`).
fn peak() -> u64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb: u64 = s
        .lines()
        .find_map(|l| l.strip_prefix("VmHWM:"))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    kb * 1024
}

/// Starts `VmHWM` again from the resident size now (Linux 4.0 and later).
fn reset_peak() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// One day worked out: its records.
fn compute(chain: &Chain, day: u32, ctx: &ComputeContext) -> Arc<ComputedRecords> {
    let cut = chain.cutoff(day);
    let prepared = Prepared {
        day,
        input: Arc::new(CycleData::Replay(chain.input(day))),
        kind: HistoryKind::Replay,
        cutoff: cutoff_of(&cut),
        previous_cutoff: Some(cutoff_of(&chain.cutoff(day - 1))),
        source: SourceEvidence {
            class: keys::digests::SourceClass::Verified,
            source_text: "replay".into(),
            anchor_number: cut.number + 1,
            anchor_hash: cut.next_hash.0,
            servers: vec![],
        },
        finalized_unix: 0,
        finality_raw: false,
        // A replayed pre-switch day: the events up to B_N (tdh-v1.4).
        consolidation: tdh_core::consolidation::Source::Events,
    };
    match DualCompute.compute(&prepared, ctx) {
        ComputeOutcome::Computed(c) => c.cycle.records.clone(),
        ComputeOutcome::NoResult(r, m) => panic!("day {day}: no result ({r:?}): {m}"),
    }
}

/// Days worked out back to back, `held` days' records kept (the newest),
/// with a trim after each when `trim`: each day's resident size after it,
/// and the peak over the run.
fn run(chain: &Chain, ctx: &ComputeContext, held: usize, trim: bool, what: &str) -> (Vec<u64>, u64) {
    let _ = sys::trim();
    reset_peak();
    let start = resident().unwrap_or(0);
    let mut kept: VecDeque<Arc<ComputedRecords>> = VecDeque::new();
    let mut after = Vec::new();
    println!("{what}: resident {} MB at the start", start / MB);
    for day in FIRST..FIRST + DAYS {
        let t = std::time::Instant::now();
        kept.push_back(compute(chain, day, ctx));
        while kept.len() > held {
            kept.pop_front();
        }
        if trim {
            let _ = sys::trim();
        }
        let r = resident().unwrap_or(0);
        let heap = sys::heap();
        println!(
            "{what}: day {day} in {:.1} s: resident {} MB, peak {} MB, heap {} MB in use and {} MB free",
            t.elapsed().as_secs_f64(),
            r / MB,
            peak() / MB,
            heap.in_use / MB,
            heap.free / MB
        );
        after.push(r);
    }
    let p = peak();
    drop(kept);
    (after, p)
}

#[test]
#[ignore = "a measurement: run alone, on a quiet machine, with --ignored --nocapture"]
fn days_worked_out_back_to_back() {
    let chain = Chain::new();
    println!("the chain: {} logs over {} days", chain.logs.len(), LEAD_DAYS + DAYS);
    let ctx = ComputeContext {
        network: node_api::NetworkParams::devnet("memtrim").unwrap(),
        faults: node_api::devnet::DevnetFaults::default(),
        python: None,
    };
    // One day's records, by the heap.
    let _ = sys::trim();
    let before = sys::heap().in_use;
    let one = compute(&chain, FIRST + DAYS - 1, &ctx);
    let _ = sys::trim();
    let records = sys::heap().in_use.saturating_sub(before);
    drop(one);
    println!("one day's records: {} MB on the heap ({} transfers)", records / MB, chain.logs.len());
    let (rc26, rc26_peak) = run(&chain, &ctx, 2, true, "rc.26");
    let (rc25, rc25_peak) = run(&chain, &ctx, DAYS as usize, false, "rc.25");
    println!(
        "peak: rc.26 {} MB, rc.25 {} MB; after the last day: rc.26 {} MB, rc.25 {} MB",
        rc26_peak / MB,
        rc25_peak / MB,
        rc26.last().unwrap() / MB,
        rc25.last().unwrap() / MB
    );
    // Near one day's: after the second day, rc.26's resident size after each
    // day stays within one day's records of the second day's.
    let second = rc26[1];
    for (i, r) in rc26.iter().enumerate().skip(2) {
        assert!(*r <= second + records + 32 * MB, "day {i}: {} MB, the second {} MB", r / MB, second / MB);
    }
}
