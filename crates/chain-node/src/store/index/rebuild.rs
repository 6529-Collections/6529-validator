//! The index again from the store's blocks, after its files were lost or
//! damaged, and the index made to agree with the store after a crash
//! (ENGINE.md 8).
//!
//! The rebuild walks the finalized chain back from the store's finalized
//! block through each block's parent, then reads each block's bytes in
//! height order. The bytes give each transaction's sender, recipient and
//! amount; its result and the block's settle units come only from
//! execution, so a rebuilt block's rows carry none (`executed: false`), and
//! [`Index::complete_from`] starts above them. The day logs (`days/`),
//! which execution wrote, are moved into the new folder as they are, and
//! so are each block's extra rows from `extra.log` (held credits, who paid
//! a sponsored fee), read by root as open reads them: the bytes can't give
//! them, and the Claim page's pendingIds come only from them. Blocks above the finalized
//! one come again from the driver as the engine keeps them, with their
//! execution. The old uptime log is kept when it reads clean.
//!
//! A block whose bytes are damaged on a sealed day, or missing, is left out
//! and counted: the rebuild never indexes what it couldn't read, and the
//! ledger's start moves above it all the same.

use std::path::Path;

use chain_block::codec::Block;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::{days, disk, Index, IndexBlock, IndexError};
use crate::store::{BlockInfo, Known, Store};

/// How many blocks a rebuild finalizes at once, so a long chain's rows
/// never sit in memory together.
const FINAL_BATCH: usize = 4_096;

/// What a rebuild did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Rebuilt {
    /// Blocks indexed from their bytes.
    pub blocks: u64,
    /// Blocks left out: damaged or missing bytes, or bytes that don't
    /// decode, by root.
    pub left_out: Vec<B32>,
    /// Why the old files were set aside, when they were.
    pub because: Option<String>,
    /// Whether the old uptime log was kept.
    pub uptime_kept: bool,
}

/// What a reconcile did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Blocks the store had finalized that the index held as pending.
    pub finalized: u64,
    /// Finalized blocks the index lacked, added from their bytes.
    pub added: u64,
    /// Pending blocks at or below the new final tip, off the finalized
    /// chain, dropped.
    pub pruned: u64,
}

/// The finalized chain the store holds above height `above`, up to the
/// finalized block, in height order, by walking parents back.
fn finalized_chain<S: Store + ?Sized>(store: &S, above: u64) -> Vec<(B32, BlockInfo)> {
    let Some(fin) = store.finalized() else { return Vec::new() };
    let mut out = Vec::new();
    let mut at = fin.root;
    // The anchor, at height 0, carries no transactions or units.
    while let Some(Known::Valid(info)) = store.known(&at) {
        if info.height == 0 || info.height <= above {
            break;
        }
        out.push((at, info));
        at = info.parent;
    }
    out.reverse();
    out
}

/// When a block a rebuild or a reconcile finalizes became final: unknown,
/// so its transfers read `final_time` null. The store's finalized block
/// says only that it was final by then, and last month's block stamped
/// with today's time would read as just final (the C2 review's L-a1).
const UNKNOWN_FINAL_MS: u64 = 0;

/// A block's rows from its bytes alone; with bytes that can't be read, a
/// block with no rows, which still moves the ledger's start above it.
fn from_bytes<S: Store + ?Sized>(store: &S, sched: &Schedule, root: &B32, info: &BlockInfo) -> (IndexBlock, bool) {
    let time_ms = sched.slot_start_ms(info.slot).unwrap_or(0);
    let block = store.block_bytes(root).ok().flatten().and_then(|b| Block::decode(&b).ok());
    match block {
        Some(b) => {
            let mut index = IndexBlock::from_body(info, &b.body, time_ms);
            let _ = index.recovered_custody(root, &b, sched);
            let _ = super::mixed::capture(&mut index, &b, sched, None);
            (index, true)
        }
        None => (IndexBlock::from_body(info, &Default::default(), time_ms), false),
    }
}

/// A fresh index of the store's finalized chain, from its blocks' bytes,
/// in `dir` (or in memory with `None`). The old files there are moved
/// aside first, to `index.damaged-<now_ms>` beside it, so the damage can be
/// looked at; their uptime log comes along when it reads clean.
pub fn rebuild<S: Store + ?Sized>(
    store: &S,
    sched: &Schedule,
    dir: Option<&Path>,
    because: Option<String>,
    now_ms: u64,
) -> Result<(Index, Rebuilt), IndexError> {
    let mut uptime = None;
    let mut extras = std::collections::BTreeMap::new();
    let mut index = match dir {
        Some(d) => {
            if d.exists() {
                uptime = disk::uptime_of(d).ok();
                // A damaged frame is passed over, as open passes it over.
                extras = disk::read_extra(&d.join(disk::EXTRA)).map(|r| r.by_root).unwrap_or_default();
                let aside = d.with_file_name(format!("index.damaged-{now_ms}"));
                std::fs::rename(d, &aside)?;
                // The day logs come back: execution wrote them, a rebuild
                // can't, and nothing in them depends on the logs it
                // replaces (days.rs). A damaged frame there is passed over
                // when read.
                // Best effort: a move that fails leaves them aside, and
                // never fails the rebuild.
                let days_aside = aside.join(days::DIR);
                if days_aside.is_dir() && std::fs::create_dir_all(d).is_ok() {
                    let _ = std::fs::rename(&days_aside, d.join(days::DIR));
                }
            }
            Index::open(d)?.0
        }
        None => Index::in_memory(),
    };
    let mut done = Rebuilt { because, uptime_kept: uptime.is_some(), ..Rebuilt::default() };
    for (from, to) in uptime.unwrap_or_default() {
        index.ran(from, to)?;
    }
    let at_ms = UNKNOWN_FINAL_MS;
    let mut finals = Vec::with_capacity(FINAL_BATCH);
    for (root, info) in finalized_chain(store, 0) {
        let (mut rows, read) = from_bytes(store, sched, &root, &info);
        // Only a block whose bytes it read: an unread one has no
        // transactions for the rows to name, so a page would come up a
        // row short.
        // Its old record's execution-only rows, with the accounts its
        // bodies name as this release reads them from the bytes.
        if let Some(x) = extras.remove(&root).filter(|_| read) {
            rows.extra = super::extra::BlockExtra::rebuilt(&rows.extra, x).into();
        }
        if read {
            done.blocks += 1;
        } else {
            done.left_out.push(root);
        }
        index.kept(rows)?;
        finals.push(root);
        if finals.len() == FINAL_BATCH {
            index.finalized_at(&finals, &[], at_ms)?;
            finals.clear();
        }
    }
    index.finalized_at(&finals, &[], at_ms)?;
    Ok((index, done))
}

/// What a refill did (`refill_named`): the blocks it read again, the
/// transactions it set, and the blocks it left for the next open, which the
/// store doesn't hold or whose bytes don't decode.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refilled {
    pub blocks: u64,
    pub txs: u64,
    pub skipped: u64,
}

/// The accounts bodies name, read again from the store's blocks for each
/// block open read with no extra.log record that has a transaction of
/// [`super::extra::NAMED_OPS`] (`Index::named_missing`): what damage or a
/// torn tail in that log, or a release before it, left out. Each block's
/// record is appended whole (`Index::refill_named`), so the next open
/// reads it, also when its bodies name nobody, and extra.log is synced once
/// at the end: a crash before then leaves a torn tail, which the next open
/// cuts and whose blocks it reads again. Then the blocks with a rating get
/// their ratings.log records, synced once (`Index::sync_extra`), and the
/// height below which ratings received may be missing comes down for them
/// at once. A block the store no longer holds,
/// or whose bytes don't decode, is counted and tried again at the next
/// open.
pub fn refill_named<S: Store + ?Sized>(index: &mut Index, store: &S) -> Result<Refilled, IndexError> {
    refill_with_schedule(index, store, None)
}

fn refill_with_schedule<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    schedule: Option<&Schedule>,
) -> Result<Refilled, IndexError> {
    let mut done = Refilled::default();
    for root in index.named_missing() {
        let Some(block) = store.block_bytes(&root).ok().flatten().and_then(|b| Block::decode(&b).ok()) else {
            done.skipped += 1;
            continue;
        };
        let Some(names) = index.block(&root).and_then(|b| super::mixed::recovered_names(b, &block, schedule)) else {
            done.skipped += 1;
            continue;
        };
        let set = index.refill_named(&root, &names)?;
        done.blocks += 1;
        done.txs += set as u64;
    }
    if done.blocks > 0 {
        index.sync_extra()?;
    }
    Ok(done)
}

/// What the node says as its index opens, for its log, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenSaid {
    /// extra.log had a damaged record (`Opened::extra_damaged`).
    ExtraDamaged,
    /// A torn last record of `bytes` bytes was cut from extra.log.
    ExtraCut { bytes: u64 },
    /// Before the refill: how many blocks it reads again.
    Refilling { blocks: usize },
    /// After it: what it did.
    Refilled(Refilled),
    /// Before the ratings backfill (backfill.rs): how many blocks it reads
    /// at most, and how many it leaves for a later open at least (the
    /// open's time can stop it sooner).
    Backfilling { blocks: usize, left: usize },
    /// After it: what it did.
    Backfilled(super::backfill::Backfilled),
}

impl OpenSaid {
    /// Whether the line is a warning: a repair, or a step that left
    /// something it should have done. A refill that left nothing, the
    /// backfill's count, and a backfill that read and wrote all it could
    /// are not.
    pub fn warns(&self) -> bool {
        match self {
            OpenSaid::Refilled(r) => r.skipped > 0,
            OpenSaid::Backfilling { .. } => false,
            OpenSaid::Backfilled(b) => b.skipped > 0 || b.failed.is_some(),
            _ => true,
        }
    }

    /// The line's words.
    pub fn words(&self) -> String {
        let lost = "its block's held credits and sponsors' payers read as unknown, and the accounts its \
                    transactions name are read again from the store";
        let count = |k: u64, one: &str| if k == 1 { format!("1 {one}") } else { format!("{k} {one}s") };
        match self {
            OpenSaid::ExtraDamaged => format!("the chain's index had a damaged record in extra.log; {lost}"),
            OpenSaid::ExtraCut { bytes } => {
                format!("the chain's index cut a torn last record of {bytes} bytes from extra.log; {lost}")
            }
            OpenSaid::Refilling { blocks } => format!(
                "the chain's index reads again from the store the accounts named in {} that extra.log has no \
                 record of",
                count(*blocks as u64, "block")
            ),
            OpenSaid::Refilled(r) => {
                let mut did = Vec::new();
                if r.blocks > 0 || r.skipped == 0 {
                    did.push(format!(
                        "read again from the store the accounts named in {}: {} set",
                        count(r.blocks, "block"),
                        count(r.txs, "transaction")
                    ));
                }
                if r.skipped > 0 {
                    did.push(format!(
                        "couldn't read {} from the store, which it tries again at the next open",
                        count(r.skipped, "block")
                    ));
                }
                format!("the chain's index {}", did.join("; it "))
            }
            OpenSaid::Backfilling { blocks, left } => {
                let mut s = format!(
                    "the chain's index reads from the store whom the ratings rate in up to {} an earlier release \
                     kept without naming them",
                    count(*blocks as u64, "block")
                );
                if *left > 0 {
                    s.push_str(&format!("; at least {} wait for the next opens", count(*left as u64, "more block")));
                }
                s
            }
            OpenSaid::Backfilled(b) => {
                let named = format!(
                    "named whom the ratings rate in {}: {} named",
                    count(b.blocks, "block"),
                    count(b.ratings, "rating")
                );
                let mut did = vec![named];
                if let Some(why) = &b.failed {
                    did.push(format!(
                        "couldn't write extra.log again ({why}), so it recorded none of them and reads them again \
                         at the next open"
                    ));
                }
                if b.skipped > 0 {
                    did.push(format!(
                        "couldn't read {} from the store, which it tries again at the next open",
                        count(b.skipped, "block")
                    ));
                }
                if b.left > 0 {
                    did.push(format!("left {} for the next open", count(b.left, "block")));
                }
                format!("the chain's index {}", did.join("; it "))
            }
        }
    }
}

/// extra.log's part of an index's open, after `Index::open` (`opened`
/// what it repaired): says damage in extra.log and a torn tail cut from it,
/// then, when open noted blocks with no record (`Index::named_missing`),
/// how many it reads again, reads them (`refill_named`) and says what it
/// did. Lines go to `say` as they happen, the refill's count before it
/// starts.
pub fn refill_after_open<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    opened: &disk::Opened,
    say: impl FnMut(OpenSaid),
) -> Result<Refilled, IndexError> {
    refill_after_open_at(index, store, opened, None, say)
}

/// As [`refill_after_open`], with original slot rules for a mixed request.
pub fn refill_after_open_at<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    opened: &disk::Opened,
    schedule: Option<&Schedule>,
    mut say: impl FnMut(OpenSaid),
) -> Result<Refilled, IndexError> {
    if opened.extra_damaged {
        say(OpenSaid::ExtraDamaged);
    }
    if let Some((_, bytes)) = opened.cut.iter().find(|(log, _)| *log == disk::EXTRA) {
        say(OpenSaid::ExtraCut { bytes: *bytes });
    }
    let blocks = index.named_missing().len();
    if blocks == 0 {
        return Ok(Refilled::default());
    }
    say(OpenSaid::Refilling { blocks });
    let done = refill_with_schedule(index, store, schedule)?;
    say(OpenSaid::Refilled(done));
    Ok(done)
}

/// The index made to agree with the store after a restart. The driver
/// writes the index after the store (a kept block's rows after its keep,
/// a finalization after the store's), so a crash between the two leaves
/// the index behind:
/// - each block the store finalized above the index's final tip becomes
///   final; one the index lacks comes from its bytes, unexecuted, so the
///   ledger's start moves above it;
/// - each pending block at or below the new tip, off that chain, goes.
///
/// The blocks above the finalized one that the engine holds again after
/// its open are the caller's to feed (`read::ports::reconcile`).
pub fn reconcile<S: Store + ?Sized>(index: &mut Index, store: &S, sched: &Schedule) -> Result<Reconciled, IndexError> {
    let tip = index.final_tip().map_or(0, |(h, _)| h);
    let chain = finalized_chain(store, tip);
    let mut done = Reconciled::default();
    let mut roots = Vec::with_capacity(chain.len());
    for (root, info) in &chain {
        if index.block(root).is_some() {
            done.finalized += 1;
        } else {
            index.kept(from_bytes(store, sched, root, info).0)?;
            done.added += 1;
        }
        roots.push(*root);
    }
    let new_tip = chain.last().map_or(tip, |(_, info)| info.height);
    let on: std::collections::BTreeSet<B32> = roots.iter().copied().collect();
    let stale: Vec<B32> =
        index.pending().into_iter().filter(|(h, r)| *h <= new_tip && !on.contains(r)).map(|(_, r)| r).collect();
    done.pruned = stale.len() as u64;
    index.finalized_at(&roots, &stale, UNKNOWN_FINAL_MS)?;
    Ok(done)
}
