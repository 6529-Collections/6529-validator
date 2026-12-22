//! Held evidence on disk, and its restore (6.5's holding, 8.8's restart).
//!
//! The node writes the day unions, the records and the held roots to one
//! file, `evidence/holding.bin`, whenever they change: atomically, a
//! temporary file then a rename, no later than the block of the event that
//! changed them. Each held bundle's bytes go to their own file,
//! `evidence/bundles/<chunkRoot hex>`. Those writes are the shell's; this
//! module gives the file's bytes and reads them back.
//!
//! **The file.** `"6529hold"`, `uint16` version 2, then the unions of
//! proven keys, the marked sets and the records in ascending order, each
//! set ascending, every count a `uint32` and every number big-endian, and
//! last keccak256 of everything before it. A file that is torn, damaged,
//! out of order or with bytes past its end is refused whole ([`Corrupt`]).
//! Version 1 had no marked sets: a restart from it would mark the proven
//! keys alone, not their accounts', so it is refused too. No release or
//! devnet wrote it: it lived only in the chain-node lane, from draft A
//! until version 2.
//!
//! **Restore** (8.8), before the node takes part in fork choice:
//! 1. read the file;
//! 2. every day's marked set comes back at once, as written: fork choice's
//!    marks ([`Restored::unions`]);
//! 3. the shell recomputes each held bundle's chunkRoot from its stored
//!    bytes. One whose bytes are missing or give another root is damage:
//!    its bytes go and its record is fetched again, and its keys stay in
//!    the union and the marked set (6.5);
//! 4. each intact held bundle's full recheck is queued at the head of the
//!    inbound queue, the earlier vote first, then the lower pair;
//! 5. the records without bundles are fetched again, the heaviest first,
//!    as room allows.

use std::collections::{BTreeMap, BTreeSet};

use chain_tx::hash::{keccak256, B32};

use super::hold::{Bundle, Cfg, Days, Hold, Pair, Record};

/// The file's first bytes.
pub const MAGIC: &[u8; 8] = b"6529hold";

/// The file's version.
pub const VERSION: u16 = 2;

/// Why a file is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Corrupt {
    /// Not this file, or another version.
    Header,
    /// Its checksum differs: torn or damaged.
    Checksum,
    /// It ends inside a value.
    Truncated,
    /// A set or map out of ascending order, or an entry twice.
    Order,
    /// Bytes past its end.
    Trailing,
}

/// The file's bytes for `h`.
pub fn encode(h: &Hold) -> Vec<u8> {
    let mut w = MAGIC.to_vec();
    w.extend_from_slice(&VERSION.to_be_bytes());
    for days in [h.days(), h.marks()] {
        put_u32(&mut w, days.len());
        for (day, keys) in days {
            w.extend_from_slice(&day.to_be_bytes());
            put_keys(&mut w, keys);
        }
    }
    let records: Vec<(&Pair, &Record)> = h.records().collect();
    put_u32(&mut w, records.len());
    for (pair, r) in records {
        w.extend_from_slice(&pair.0);
        w.extend_from_slice(&pair.1);
        for n in [r.day, r.early_slot, r.early_day] {
            w.extend_from_slice(&n.to_be_bytes());
        }
        put_u32(&mut w, r.weights.len());
        for (k, x) in &r.weights {
            w.extend_from_slice(k);
            w.extend_from_slice(&x.to_be_bytes());
        }
        put_keys(&mut w, &r.union);
        put_u32(&mut w, r.roots.len());
        for root in &r.roots {
            w.extend_from_slice(root);
        }
        put_u32(&mut w, r.held.len());
        for (root, b) in &r.held {
            w.extend_from_slice(root);
            w.extend_from_slice(&b.bytes.to_be_bytes());
            put_keys(&mut w, &b.keys);
        }
    }
    let sum = keccak256(&w);
    w.extend_from_slice(&sum);
    w
}

fn put_u32(w: &mut Vec<u8>, n: usize) {
    // Every count is of a set the node holds in memory, far below 2^32.
    w.extend_from_slice(&u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes());
}

fn put_keys(w: &mut Vec<u8>, keys: &BTreeSet<B32>) {
    put_u32(w, keys.len());
    for k in keys {
        w.extend_from_slice(k);
    }
}

/// A reader over the file's body.
struct Reader<'a> {
    b: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Corrupt> {
        if self.b.len() < n {
            return Err(Corrupt::Truncated);
        }
        let (x, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(x)
    }

    fn u64(&mut self) -> Result<u64, Corrupt> {
        let x = self.take(8)?;
        Ok(u64::from_be_bytes(x.try_into().map_err(|_| Corrupt::Truncated)?))
    }

    fn b32(&mut self) -> Result<B32, Corrupt> {
        self.take(32)?.try_into().map_err(|_| Corrupt::Truncated)
    }

    /// A count of entries of at least `each` bytes, no more than what is
    /// left can hold.
    fn count(&mut self, each: usize) -> Result<usize, Corrupt> {
        let x = self.take(4)?;
        let n = u32::from_be_bytes(x.try_into().map_err(|_| Corrupt::Truncated)?) as usize;
        if n.saturating_mul(each) > self.b.len() {
            return Err(Corrupt::Truncated);
        }
        Ok(n)
    }

    /// Each day's set, the days ascending.
    fn days(&mut self) -> Result<Days, Corrupt> {
        let mut days = BTreeMap::new();
        let mut last_day: Option<u64> = None;
        for _ in 0..self.count(12)? {
            let day = self.u64()?;
            if last_day.is_some_and(|l| l >= day) {
                return Err(Corrupt::Order);
            }
            last_day = Some(day);
            days.insert(day, self.keys()?);
        }
        Ok(days)
    }

    fn keys(&mut self) -> Result<BTreeSet<B32>, Corrupt> {
        let n = self.count(32)?;
        let mut out = BTreeSet::new();
        let mut last: Option<B32> = None;
        for _ in 0..n {
            let k = self.b32()?;
            if last.is_some_and(|l| l >= k) {
                return Err(Corrupt::Order);
            }
            last = Some(k);
            out.insert(k);
        }
        Ok(out)
    }
}

/// Reads the file back. The bounds are the node's, not the file's.
pub fn decode(cfg: Cfg, file: &[u8]) -> Result<Hold, Corrupt> {
    if file.len() < MAGIC.len() + 2 {
        return Err(Corrupt::Truncated);
    }
    if &file[..8] != MAGIC || file[8..10] != VERSION.to_be_bytes() {
        return Err(Corrupt::Header);
    }
    if file.len() < MAGIC.len() + 2 + 32 {
        return Err(Corrupt::Truncated);
    }
    let (body, sum) = file.split_at(file.len() - 32);
    if keccak256(body) != *sum {
        return Err(Corrupt::Checksum);
    }
    let mut r = Reader { b: &body[10..] };
    let days = r.days()?;
    let marked = r.days()?;
    let mut records = BTreeMap::new();
    let mut last_pair: Option<Pair> = None;
    for _ in 0..r.count(64 + 24 + 16)? {
        let pair = (r.b32()?, r.b32()?);
        if last_pair.is_some_and(|l| l >= pair) {
            return Err(Corrupt::Order);
        }
        last_pair = Some(pair);
        let (day, early_slot, early_day) = (r.u64()?, r.u64()?, r.u64()?);
        let mut weights = BTreeMap::new();
        let mut last: Option<B32> = None;
        for _ in 0..r.count(40)? {
            let k = r.b32()?;
            if last.is_some_and(|l| l >= k) {
                return Err(Corrupt::Order);
            }
            last = Some(k);
            weights.insert(k, r.u64()?);
        }
        let union = r.keys()?;
        let mut roots = Vec::new();
        for _ in 0..r.count(32)? {
            let root = r.b32()?;
            if roots.contains(&root) {
                return Err(Corrupt::Order);
            }
            roots.push(root);
        }
        let mut held = BTreeMap::new();
        let mut last: Option<B32> = None;
        for _ in 0..r.count(44)? {
            let root = r.b32()?;
            if last.is_some_and(|l| l >= root) {
                return Err(Corrupt::Order);
            }
            last = Some(root);
            let bytes = r.u64()?;
            held.insert(root, Bundle { keys: r.keys()?, bytes });
        }
        records.insert(pair, Record { day, early_slot, early_day, weights, union, roots, held });
    }
    if !r.b.is_empty() {
        return Err(Corrupt::Trailing);
    }
    Ok(Hold::from_parts(cfg, days, marked, records))
}

/// What a restore gives the shell.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Restored {
    /// Held roots whose stored bytes were missing or gave another root:
    /// their files to delete.
    pub damaged: Vec<B32>,
    /// Every day's marked set, as written: fork choice's marks, before it
    /// runs (`Disk::unions`).
    pub unions: BTreeMap<u64, BTreeSet<B32>>,
    /// The intact held bundles' full rechecks, in order: the queue
    /// machine's `Recheck`.
    pub rechecks: Vec<B32>,
    /// The records without bundles to fetch again, the heaviest first, as
    /// many as there is room for, each with its roots.
    pub refetch: Vec<(Pair, Vec<B32>)>,
}

/// Restores held evidence from its file. `intact` holds the held roots
/// whose stored bytes the shell found and whose recomputed chunkRoot is
/// the root they are stored under.
pub fn restore(cfg: Cfg, file: &[u8], intact: &BTreeSet<B32>) -> Result<(Hold, Restored), Corrupt> {
    let mut h = decode(cfg, file)?;
    let unions = h.marks().clone();
    let held: Vec<B32> = h.records().flat_map(|(_, r)| r.held.keys().copied()).collect();
    let damaged: Vec<B32> = held.into_iter().filter(|r| !intact.contains(r)).collect();
    for root in &damaged {
        h.damaged(root);
    }
    let room = if h.bytes() < cfg.max_bytes { cfg.max_bundles.saturating_sub(h.bundles()) } else { 0 };
    let refetch = h.refetch_order().into_iter().take(room).collect();
    let out = Restored { damaged, unions, rechecks: h.restore_order(), refetch };
    Ok((h, out))
}
