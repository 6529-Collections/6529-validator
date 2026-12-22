//! Synthetic cycles for a devnet (docs/node/ARCHITECTURE.md §9.3, `kind =
//! "synthetic"`): a chain generated from a seed, with test addresses only,
//! whose logs decode under every input rule of TDH v1.4, so CI can run the
//! devnet scenarios without real data.
//!
//! The chain has one block every 12 seconds from the history's first day,
//! 40 days before the devnet's first cycle, so that tokens have aged and
//! identities hold real-looking TDH. Each block's hash is
//! `keccak256("6529-devnet-synthetic" || seed || number)`. Every day it
//! mints a new Meme (300 to 699 copies, so no floor read is needed; never
//! Meme 8, FirstGM, whose edition the registry adjusts) for the first ten
//! days, five Gradients a day for the first five, and then moves
//! copies and Gradients between twelve test wallets, never more than a
//! wallet holds. Each event is one log in its own block and transaction.
//!
//! Every node of a devnet derives the same chain from the same seed.

use eth::canonical::prepare_recorded;
use eth::contracts::{GRADIENTS, HISTORY_START, MEMES};
use eth::{CanonicalInput, IngestedLog, RecordedCutoff, UncheckedHistory};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Address, Bytes, B256};
use std::collections::BTreeMap;

/// Days of history before the first replayed cycle.
pub const LEAD_DAYS: u32 = 40;
/// Test wallets.
pub const WALLETS: usize = 12;
/// The first block of the synthetic chain.
pub const FIRST_BLOCK: u64 = HISTORY_START + 1_000;

const TRANSFER_SINGLE: &str = "c3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
const TRANSFER: &str = "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

fn word(hex: &str) -> B256 {
    let mut b = [0u8; 32];
    for (i, chunk) in hex.as_bytes().chunks(2).enumerate() {
        b[i] = u8::from_str_radix(std::str::from_utf8(chunk).unwrap_or("00"), 16).unwrap_or(0);
    }
    B256::from(b)
}

fn address_word(a: &Address) -> B256 {
    let mut b = [0u8; 32];
    b[12..].copy_from_slice(a.as_slice());
    B256::from(b)
}

fn u256_word(v: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[24..].copy_from_slice(&v.to_be_bytes());
    b
}

/// splitmix64: a small deterministic generator.
#[derive(Clone, Debug)]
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
        if n == 0 {
            0
        } else {
            self.next() % n
        }
    }
}

/// A synthetic chain: its logs and the cutoff of every day.
#[derive(Clone, Debug)]
pub struct SyntheticChain {
    seed: u64,
    start_day: u32,
    last_day: u32,
    /// The test wallets.
    pub wallets: Vec<Address>,
    /// Every log, in `(block, logIndex)` order.
    pub logs: Vec<IngestedLog>,
}

impl SyntheticChain {
    /// The chain of `seed` for a devnet replaying `first_day..=last_day`.
    ///
    /// # Errors
    ///
    /// When the days do not fit.
    pub fn new(seed: u64, first_day: u32, last_day: u32) -> Result<Self, String> {
        if first_day <= LEAD_DAYS + 1 || last_day < first_day {
            return Err(format!("synthetic days {first_day}-{last_day}"));
        }
        let start_day = first_day - LEAD_DAYS;
        let wallets: Vec<Address> = (0..WALLETS)
            .map(|i| {
                let h =
                    keccak256([b"6529-devnet-synthetic-wallet".as_slice(), &seed.to_be_bytes(), &[i as u8]].concat());
                Address::from_slice(&h[12..])
            })
            .collect();
        let mut chain = SyntheticChain { seed, start_day, last_day, wallets, logs: Vec::new() };
        chain.generate();
        Ok(chain)
    }

    /// The block stamped `ts`, which must be a multiple of 12 seconds after the
    /// chain's start.
    fn block_at(&self, ts: u64) -> u64 {
        FIRST_BLOCK + (ts - u64::from(self.start_day) * 86_400) / 12
    }

    /// The timestamp of block `n`.
    pub fn timestamp(&self, n: u64) -> u64 {
        u64::from(self.start_day) * 86_400 + 12 * (n - FIRST_BLOCK)
    }

    /// The hash of block `n`.
    pub fn hash(&self, n: u64) -> B256 {
        keccak256([b"6529-devnet-synthetic".as_slice(), &self.seed.to_be_bytes(), &n.to_be_bytes()].concat())
    }

    /// The cutoff of `day`: B_N is stamped 12 seconds before t_N, B_N + 1 at t_N.
    pub fn cutoff(&self, day: u32) -> RecordedCutoff {
        let t_n = u64::from(day) * 86_400;
        let b = self.block_at(t_n) - 1;
        RecordedCutoff {
            day: u64::from(day),
            number: b,
            hash: self.hash(b),
            timestamp: self.timestamp(b),
            next_hash: self.hash(b + 1),
            next_timestamp: self.timestamp(b + 1),
        }
    }

    fn push(&mut self, ts: u64, address: Address, topics: Vec<B256>, data: Vec<u8>) {
        let block = self.block_at(ts);
        self.logs.push(IngestedLog {
            block_number: block,
            block_hash: self.hash(block),
            block_timestamp: ts,
            tx_index: 0,
            tx_hash: keccak256(
                [b"6529-devnet-synthetic-tx".as_slice(), &self.seed.to_be_bytes(), &block.to_be_bytes()].concat(),
            ),
            log_index: 0,
            address,
            topics,
            data: Bytes::from(data),
        });
    }

    fn meme(&mut self, ts: u64, from: Address, to: Address, id: u64, amount: u64) {
        let topics = vec![word(TRANSFER_SINGLE), address_word(&to), address_word(&from), address_word(&to)];
        let data = [u256_word(id), u256_word(amount)].concat();
        self.push(ts, MEMES.address, topics, data);
    }

    fn gradient(&mut self, ts: u64, from: Address, to: Address, id: u64) {
        let topics = vec![word(TRANSFER), address_word(&from), address_word(&to), B256::from(u256_word(id))];
        self.push(ts, GRADIENTS.address, topics, Vec::new());
    }

    fn generate(&mut self) {
        let zero = Address::ZERO;
        let mut memes: BTreeMap<(usize, u64), u64> = BTreeMap::new();
        let mut gradients: BTreeMap<u64, usize> = BTreeMap::new();
        for day in self.start_day..=self.last_day {
            let mut rng = Rng(self.seed ^ (u64::from(day) << 20));
            let t = u64::from(day) * 86_400;
            // Events at 01:00 and every ten minutes after, one block each.
            let mut slot = 0u64;
            let next_ts = |slot: &mut u64| {
                let ts = t + 3_600 + 600 * *slot;
                *slot += 1;
                ts
            };
            let k = day - self.start_day;
            if k < 10 {
                // Meme 8 is FirstGM, whose edition the registry adjusts
                // below 300: it would need a floor read.
                let id = if k < 7 { 1 + u64::from(k) } else { 2 + u64::from(k) };
                let to = rng.below(WALLETS as u64) as usize;
                let copies = 300 + rng.below(400);
                let ts = next_ts(&mut slot);
                self.meme(ts, zero, self.wallets[to], id, copies);
                *memes.entry((to, id)).or_default() += copies;
            }
            if k < 5 {
                for j in 0..5 {
                    let id = 5 * u64::from(k) + j;
                    let to = rng.below(WALLETS as u64) as usize;
                    let ts = next_ts(&mut slot);
                    self.gradient(ts, zero, self.wallets[to], id);
                    gradients.insert(id, to);
                }
            }
            for _ in 0..8 {
                let held: Vec<((usize, u64), u64)> =
                    memes.iter().filter(|(_, n)| **n > 0).map(|(k, n)| (*k, *n)).collect();
                if held.is_empty() {
                    break;
                }
                let ((from, id), n) = held[rng.below(held.len() as u64) as usize];
                let to = (from + 1 + rng.below(WALLETS as u64 - 1) as usize) % WALLETS;
                let amount = 1 + rng.below(n / 2 + 1).min(n - 1);
                let ts = next_ts(&mut slot);
                self.meme(ts, self.wallets[from], self.wallets[to], id, amount);
                *memes.entry((from, id)).or_default() -= amount;
                *memes.entry((to, id)).or_default() += amount;
            }
            if !gradients.is_empty() {
                let ids: Vec<u64> = gradients.keys().copied().collect();
                let id = ids[rng.below(ids.len() as u64) as usize];
                let from = gradients[&id];
                let to = (from + 1 + rng.below(WALLETS as u64 - 1) as usize) % WALLETS;
                let ts = next_ts(&mut slot);
                self.gradient(ts, self.wallets[from], self.wallets[to], id);
                gradients.insert(id, to);
            }
        }
    }

    /// Cycle `day`'s input: every log through B_N, the cutoffs, no floors
    /// (every Meme was minted in 300 copies or more). Never signable.
    ///
    /// # Errors
    ///
    /// A day outside the chain, or an input the rules refuse.
    pub fn input(&self, day: u32) -> Result<CanonicalInput<UncheckedHistory>, String> {
        if day <= self.start_day || day > self.last_day {
            return Err(format!("the synthetic chain covers days {}-{}", self.start_day + 1, self.last_day));
        }
        let cut = self.cutoff(day);
        let logs: Vec<IngestedLog> = self.logs.iter().filter(|l| l.block_number <= cut.number).cloned().collect();
        prepare_recorded(logs, cut, Some(self.cutoff(day - 1)), Vec::new()).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_seed_gives_one_chain_whose_days_all_compute() {
        let a = SyntheticChain::new(6529, 20_745, 20_748).unwrap();
        let b = SyntheticChain::new(6529, 20_745, 20_748).unwrap();
        assert_eq!(a.logs, b.logs);
        assert_ne!(a.logs, SyntheticChain::new(6530, 20_745, 20_748).unwrap().logs);
        let mut previous_history = 0;
        for day in 20_744..=20_748 {
            let input = a.input(day).unwrap();
            let out = input.compute().unwrap();
            assert!(out.totals.final_tdh > 0, "day {day} has TDH");
            assert!(out.identities.len() >= 6, "day {day} has identities");
            assert!(input.history().count > previous_history);
            previous_history = input.history().count;
            let c = input.cutoff();
            assert!(c.timestamp() < u64::from(day) * 86_400 && c.next_timestamp() == u64::from(day) * 86_400);
        }
        assert!(a.input(20_749).is_err());
        assert!(a.input(20_745 - LEAD_DAYS).is_err());
    }
}
