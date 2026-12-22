//! The daily settle (section 7, chain-econ): chain-exec does not drive it
//! yet (`system::settle` uses no budget), so this times chain-econ's
//! `settle_due` and `settle_chunk` directly at the largest counts: every
//! key of P53's roster limit, 13,796, with a bucket of its own, and one
//! account bucket per key, 27,592 buckets in all, in 7.5's walk: each
//! account's key bucket, then its own bucket. Every key earned weight on
//! the day, so no key bucket folds. The arithmetic alone: the state reads
//! and writes a chunk would make per bucket are not here.

use chain_econ::settle::{settle_chunk, settle_due, Bucket, Day, Key};
use chain_econ::vesting::Vesting;
use chain_tx::hash::{keccak256, B32};
use serde_json::{json, Value as Json};

use crate::harness::{ms, time, Stats};

pub const KEYS: usize = 13_796;
/// systemChunkItems: buckets a chunk settles.
pub const CHUNK: usize = 1_024;

pub struct SettleResult {
    pub name: String,
    pub items: usize,
    pub stats: Stats,
}

impl SettleResult {
    pub fn json(&self) -> Json {
        json!({
            "name": self.name,
            "items": self.items,
            "time": self.stats.json(),
            "nsPerItemMedian": self.stats.median() as f64 / self.items.max(1) as f64,
        })
    }

    pub fn print(&self) {
        println!(
            "settle: {:<52} {:>6} items | {:>8.2} ms (worst {:>8.2}) | {:>7.1} ns an item",
            self.name,
            self.items,
            ms(self.stats.median()),
            ms(self.stats.worst()),
            self.stats.median() as f64 / self.items.max(1) as f64
        );
    }
}

fn id(tag: &str, i: usize) -> B32 {
    keccak256(format!("cost_bench settle {tag} {i}").as_bytes())
}

pub fn run_all(reps: usize) -> Vec<SettleResult> {
    let cycle = 20_797;
    let mut buckets: Vec<Bucket<B32>> = Vec::with_capacity(2 * KEYS);
    let mut keys: Vec<Key<B32, B32>> = Vec::with_capacity(KEYS);
    for i in 0..KEYS {
        let account = id("account", i);
        let kb = id("key bucket", i);
        let u = 1_000_000_000_000_000_000_000u128 + i as u128;
        let key_id = Some(id("key", i));
        let (kf, of) = (11 + i as u128, 7 + i as u128);
        buckets.push(Bucket {
            id: kb,
            account,
            key_id,
            last_day: cycle,
            unvested: u / 3,
            fees: kf,
            incident: None,
            fold_to: None,
            reaches: None,
        });
        buckets.push(Bucket {
            id: account,
            account,
            key_id: None,
            last_day: 0,
            unvested: u,
            fees: of,
            incident: None,
            fold_to: None,
            reaches: None,
        });
        keys.push(Key {
            id: id("key", i),
            bucket: kb,
            proposer_weight: 1 + (i % 7) as u128,
            voter_weight: 1_000 + i as u128,
        });
    }
    // The walk: by account, its key buckets, then its own bucket last.
    buckets.sort_by_key(|b| (b.account, b.key_id.is_none(), b.key_id));
    keys.sort_by_key(|k| k.id);
    let proposer_total: u128 = keys.iter().map(|k| k.proposer_weight).sum::<u128>() + 100;
    let voter_total: u128 = keys.iter().map(|k| k.voter_weight).sum::<u128>() + 100;
    let day = Day {
        cycle,
        issuance: 50_000_000_000_000_000_000_000,
        issued_total: 1_000_000_000_000_000_000_000_000,
        forfeit_pool: 3_000_000_000_000_000_000_000,
        proposer_share_bps: 5_000,
        proposer_total,
        voter_total,
        buckets: &buckets,
        keys: &keys,
        vesting: Vesting::V1,
    };
    let mut out = Vec::new();
    let (due, run) = time(reps, || settle_due(&day).expect("the settle becomes due"));
    out.push(SettleResult {
        name: format!("settle_due: {KEYS} keys, {} buckets", buckets.len()),
        items: buckets.len(),
        stats: due,
    });
    let found: Vec<(u128, u128)> = buckets[..CHUNK].iter().map(|b| (b.unvested, b.fees)).collect();
    let (chunk, _) =
        time(reps, || settle_chunk(&run, CHUNK, &found, day.forfeit_pool, day.issued_total).expect("a chunk"));
    out.push(SettleResult {
        name: format!("settle_chunk: {CHUNK} buckets (systemChunkItems)"),
        items: CHUNK,
        stats: chunk,
    });
    out
}
