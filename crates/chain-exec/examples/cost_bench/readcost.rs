//! What a state read costs, one thing varied at a time (fix8c move 1's
//! question: 8.1 prices a read at 500 RU, the same for every record). Each
//! case reads 1,000 keys spread over the tree, `reps` timed runs of all
//! 1,000 after a warm-up:
//!
//! - `readcost: size`: one tree of `n` filler records of 64 bytes, and
//!   1,000 records of each of 32, 128, 512, 2,048 and 4,096 bytes among
//!   them;
//! - `readcost: tree`: the app tree against the registration tree (the
//!   0x0C families), `n` records in each, with the proof depth of the keys
//!   read;
//! - `readcost: state size`: present and absent reads at each of the
//!   `--read-sizes` sizes, with the proof depth;
//! - `readcost: overlay`: a plain read against one through a block's
//!   Overlay holding 0, 1,000, 10,000 and 100,000 pending writes.
//!
//! The families the roster fix reads, each with its record size, are
//! roster.rs's `state reads on the fix's state`.
//!
//! The cold cases (`readcold`, run apart): each rep reads N distinct keys
//! once, a fresh random set in a fresh order, drawn from the whole tree,
//! so no key is read twice in a rep and the working set is far beyond the
//! caches; the key list is made before each rep's clock starts. Beside
//! each, the warm control above in the same state: 1,000 keys read again
//! every rep.
//! - `readcold: state size`: present and absent reads at each of
//!   `--read-sizes`, N = 1,000,000 (all of a 1M state, in a fresh order);
//! - `readcold: size`: `n` 64-byte fillers plus 200,000 records of each of
//!   32, 128, 512, 2,048 and 4,096 bytes, N = 200,000 of one size a rep.

use std::hint::black_box;

use chain_state::keys::{self, family};
use chain_state::state::{StateView, StateWrite};
use chain_state::{Overlay, State};
use chain_tx::hash::{keccak256, B32};
use serde_json::{json, Value as Json};

use crate::harness::{time, Stats};

pub struct ReadCase {
    pub name: String,
    /// Of `per_run` reads.
    pub stats: Stats,
    pub per_run: u64,
    pub value_bytes: Option<usize>,
    pub records: u64,
    pub depth: Option<(f64, u64)>,
}

impl ReadCase {
    fn per(&self, ns: u64) -> f64 {
        ns as f64 / self.per_run as f64
    }

    pub fn json(&self) -> Json {
        json!({
            "name": self.name,
            "readsPerRun": self.per_run,
            "usPerReadMedian": self.per(self.stats.median()) / 1_000.0,
            "usPerReadWorst": self.per(self.stats.worst()) / 1_000.0,
            "usPerReadBest": self.per(self.stats.best()) / 1_000.0,
            "ruPerReadAt2.1ns": self.per(self.stats.median()) / 2.1,
            "valueBytes": self.value_bytes,
            "records": self.records,
            "depthMean": self.depth.map(|d| d.0),
            "depthMax": self.depth.map(|d| d.1),
            "time": self.stats.json(),
        })
    }

    pub fn print(&self) {
        println!(
            "readcost: {:<58} | {:>7.3} us a read (worst {:>7.3}) | {:>6.0} RU at 2.1 ns | {:>9} records{}{}",
            self.name,
            self.per(self.stats.median()) / 1_000.0,
            self.per(self.stats.worst()) / 1_000.0,
            self.per(self.stats.median()) / 2.1,
            self.records,
            self.value_bytes.map_or(String::new(), |b| format!(" | {b} B")),
            self.depth.map_or(String::new(), |d| format!(" | depth {:.1} mean, {} max", d.0, d.1)),
        );
    }
}

fn h(tag: &str, i: u64) -> B32 {
    keccak256(format!("cost_bench readcost {tag} {i}").as_bytes())
}

/// A value of `n` bytes for a key of family `f`: the family first (4.1).
fn value(f: u16, n: usize, seed: u64) -> Vec<u8> {
    let mut v = vec![0u8; n.max(4)];
    v[..2].copy_from_slice(&f.to_be_bytes());
    for (i, b) in v.iter_mut().enumerate().skip(2) {
        *b = (seed as u8).wrapping_add(i as u8);
    }
    v
}

/// `n` filler records of family `f` keyed by `key`, 64 bytes each.
fn fill(s: &mut State, n: u64, tag: &str, key: impl Fn(&B32) -> Vec<u8>, f: u16) {
    for i in 0..n {
        s.set(&key(&h(tag, i)), value(f, 64, i)).unwrap();
    }
}

fn depth(s: &State, ks: &[Vec<u8>]) -> (f64, u64) {
    let ds: Vec<u64> = ks.iter().filter_map(|k| s.prove(k).ok()).map(|p| u64::from(p.depth)).collect();
    (ds.iter().sum::<u64>() as f64 / ds.len().max(1) as f64, ds.iter().copied().max().unwrap_or(0))
}

fn reads(s: &dyn StateView, ks: &[Vec<u8>], reps: usize) -> Stats {
    time(reps, || {
        for k in ks {
            black_box(s.get(k).unwrap());
        }
    })
    .0
}

fn records(s: &State) -> u64 {
    let (a, b) = s.len();
    a + b
}

/// Record size: 1,000 records of each size among `n` fillers, one tree.
fn by_size(n: u64, reps: usize) -> Vec<ReadCase> {
    let mut s = State::new();
    fill(&mut s, n, "size filler", keys::principal, family::PRINCIPAL);
    let sizes = [32usize, 128, 512, 2_048, 4_096];
    let mut groups = Vec::new();
    for b in sizes {
        let ks: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::principal(&h(&format!("size {b}"), i))).collect();
        for (i, k) in ks.iter().enumerate() {
            s.set(k, value(family::PRINCIPAL, b, i as u64)).unwrap();
        }
        groups.push((b, ks));
    }
    let total = records(&s);
    groups
        .iter()
        .map(|(b, ks)| ReadCase {
            per_run: 1_000,
            name: format!("size: a present record of {b} B, app tree"),
            stats: reads(&s, ks, reps),
            value_bytes: Some(*b),
            records: total,
            depth: Some(depth(&s, ks)),
        })
        .collect()
}

/// The app tree against the registration tree, `n` records in each.
fn by_tree(n: u64, reps: usize) -> Vec<ReadCase> {
    let mut s = State::new();
    fill(&mut s, n, "tree app", keys::principal, family::PRINCIPAL);
    fill(&mut s, n, "tree reg", keys::validator_auth, family::VALIDATOR_AUTH);
    let app: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::principal(&h("tree app", (i * 7_919) % n))).collect();
    let reg: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::validator_auth(&h("tree reg", (i * 7_919) % n))).collect();
    let total = records(&s);
    vec![
        ReadCase {
            per_run: 1_000,
            name: "tree: a present record, app tree".into(),
            stats: reads(&s, &app, reps),
            value_bytes: Some(64),
            records: total,
            depth: Some(depth(&s, &app)),
        },
        ReadCase {
            per_run: 1_000,
            name: "tree: a present record, registration tree".into(),
            stats: reads(&s, &reg, reps),
            value_bytes: Some(64),
            records: total,
            depth: Some(depth(&s, &reg)),
        },
    ]
}

/// Present and absent reads at each state size; the same state's overlay
/// reads at the first size.
fn by_state_size(sizes: &[u64], reps: usize) -> Vec<ReadCase> {
    let mut out = Vec::new();
    for (j, &n) in sizes.iter().enumerate() {
        let mut s = State::new();
        fill(&mut s, n, "state filler", keys::principal, family::PRINCIPAL);
        let present: Vec<Vec<u8>> =
            (0..1_000u64).map(|i| keys::principal(&h("state filler", (i * 7_919) % n))).collect();
        let absent: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::principal(&h("state absent", i))).collect();
        let total = records(&s);
        let d = depth(&s, &present);
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("state size {n}: a present record"),
            stats: reads(&s, &present, reps),
            value_bytes: Some(64),
            records: total,
            depth: Some(d),
        });
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("state size {n}: an absent record"),
            stats: reads(&s, &absent, reps),
            value_bytes: None,
            records: total,
            depth: Some(d),
        });
        if j == 0 {
            out.extend(by_overlay(&s, &present, reps, total, d));
        }
    }
    out
}

/// Reads through a block's Overlay holding `k` pending writes, none of
/// them to the keys read.
fn by_overlay(s: &State, present: &[Vec<u8>], reps: usize, total: u64, d: (f64, u64)) -> Vec<ReadCase> {
    let mut out = Vec::new();
    for k in [0u64, 1_000, 10_000, 100_000] {
        let mut o = Overlay::new(s);
        for i in 0..k {
            o.set(&keys::principal(&h("overlay write", i)), value(family::PRINCIPAL, 64, i)).unwrap();
        }
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("overlay: a present record through an overlay of {k} writes"),
            stats: reads(&o, present, reps),
            value_bytes: Some(64),
            records: total,
            depth: Some(d),
        });
    }
    out
}

pub fn run_all(reps: usize, sizes: &[u64]) -> Vec<ReadCase> {
    let n = sizes.first().copied().unwrap_or(1_000_000);
    let mut out = by_size(n, reps);
    out.extend(by_tree(n, reps));
    out.extend(by_state_size(sizes, reps));
    out
}

/// A small deterministic generator for the cold cases' draws.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// `k` distinct indices of `0..n` in a random order (Floyd's sample,
    /// then a shuffle).
    fn sample(&mut self, n: u64, k: u64) -> Vec<u64> {
        if k >= n {
            let mut all: Vec<u64> = (0..n).collect();
            self.shuffle(&mut all);
            return all;
        }
        let mut seen = std::collections::HashSet::with_capacity(k as usize);
        let mut out = Vec::with_capacity(k as usize);
        for j in n - k..n {
            let t = self.next() % (j + 1);
            let pick = if seen.insert(t) { t } else { j };
            if pick == j {
                seen.insert(j);
            }
            out.push(pick);
        }
        self.shuffle(&mut out);
        out
    }

    fn shuffle(&mut self, v: &mut [u64]) {
        for i in (1..v.len()).rev() {
            let j = (self.next() % (i as u64 + 1)) as usize;
            v.swap(i, j);
        }
    }
}

/// `reps` timed reps after one untimed, each reading the keys `keys(rep)`
/// gives once; the list is made before the rep's clock starts.
fn cold(s: &dyn StateView, reps: usize, mut keys: impl FnMut(usize) -> Vec<Vec<u8>>) -> (Stats, u64) {
    let mut st = Stats::default();
    let mut per = 0u64;
    for rep in 0..=reps {
        let ks = keys(rep);
        per = ks.len() as u64;
        let t = std::time::Instant::now();
        for k in &ks {
            black_box(s.get(k).unwrap());
        }
        let ns = t.elapsed().as_nanos() as u64;
        if rep > 0 {
            st.ns.push(ns);
        }
    }
    (st, per)
}

/// Cold and warm present and absent reads at each state size.
fn cold_by_state_size(sizes: &[u64], reps: usize) -> Vec<ReadCase> {
    let mut out = Vec::new();
    for &n in sizes {
        let mut s = State::new();
        fill(&mut s, n, "state filler", keys::principal, family::PRINCIPAL);
        let total = records(&s);
        let sample: Vec<Vec<u8>> =
            (0..1_000u64).map(|i| keys::principal(&h("state filler", (i * 7_919) % n))).collect();
        let d = depth(&s, &sample);
        let big = n.min(1_000_000);
        let mut rng = Rng(n ^ 0x5eed);
        let (st, per) = cold(&s, reps, |_| {
            rng.sample(n, big).into_iter().map(|i| keys::principal(&h("state filler", i))).collect()
        });
        out.push(ReadCase {
            per_run: per,
            name: format!("cold, state size {n}: a present record, {per} distinct keys a rep"),
            stats: st,
            value_bytes: Some(64),
            records: total,
            depth: Some(d),
        });
        let (st, per) =
            cold(&s, reps, |rep| (0..big).map(|i| keys::principal(&h(&format!("cold absent {rep}"), i))).collect());
        out.push(ReadCase {
            per_run: per,
            name: format!("cold, state size {n}: an absent record, {per} distinct keys a rep"),
            stats: st,
            value_bytes: None,
            records: total,
            depth: Some(d),
        });
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("warm, state size {n}: a present record, 1,000 keys again"),
            stats: reads(&s, &sample, reps),
            value_bytes: Some(64),
            records: total,
            depth: Some(d),
        });
        let absent: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::principal(&h("state absent", i))).collect();
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("warm, state size {n}: an absent record, 1,000 keys again"),
            stats: reads(&s, &absent, reps),
            value_bytes: None,
            records: total,
            depth: Some(d),
        });
    }
    out
}

/// The record-size sweep, cold and warm, in one state of `n` fillers and
/// 200,000 records of each size.
fn cold_by_size(n: u64, reps: usize) -> Vec<ReadCase> {
    const EACH: u64 = 200_000;
    let mut s = State::new();
    fill(&mut s, n, "size filler", keys::principal, family::PRINCIPAL);
    let sizes = [32usize, 128, 512, 2_048, 4_096];
    for b in sizes {
        for i in 0..EACH {
            s.set(&keys::principal(&h(&format!("cold size {b}"), i)), value(family::PRINCIPAL, b, i)).unwrap();
        }
    }
    let total = records(&s);
    let mut out = Vec::new();
    for b in sizes {
        let tag = format!("cold size {b}");
        let sample: Vec<Vec<u8>> = (0..1_000u64).map(|i| keys::principal(&h(&tag, (i * 197) % EACH))).collect();
        let d = depth(&s, &sample);
        let mut rng = Rng(b as u64);
        let (st, per) =
            cold(&s, reps, |_| rng.sample(EACH, EACH).into_iter().map(|i| keys::principal(&h(&tag, i))).collect());
        out.push(ReadCase {
            per_run: per,
            name: format!("cold, size: a present record of {b} B, {per} distinct keys a rep"),
            stats: st,
            value_bytes: Some(b),
            records: total,
            depth: Some(d),
        });
        out.push(ReadCase {
            per_run: 1_000,
            name: format!("warm, size: a present record of {b} B, 1,000 keys again"),
            stats: reads(&s, &sample, reps),
            value_bytes: Some(b),
            records: total,
            depth: Some(d),
        });
    }
    out
}

/// The cold cases, apart from `run_all`: the state sizes, then the size
/// sweep at the largest size up to 2,000,000.
pub fn cold_all(reps: usize, sizes: &[u64]) -> Vec<ReadCase> {
    let mut out = cold_by_state_size(sizes, reps);
    let n = sizes.iter().copied().filter(|n| *n <= 2_000_000).max().unwrap_or(1_000_000);
    out.extend(cold_by_size(n, reps));
    out
}
