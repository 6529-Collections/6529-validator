//! The ratings a release before ratings named their targets kept, named
//! from the store's blocks: the received-ratings gap
//! (`Index::ratings_received_from`) closed at open.
//!
//! Such a release wrote each block's extra.log record without the identity
//! a rating rates, and no ratings.log record (disk.rs). Open finds those
//! blocks (`ratings_unrecorded`); a block it noted with no extra.log record
//! at all is the refill's (`rebuild::refill_named`), whose appended record
//! is the block's first. The rest have a record already, which open reads
//! first, so an appended one would be lost: the backfill names them in
//! memory and writes extra.log again whole.
//!
//! **At open**, after the refill, before the engine starts, so nothing else
//! writes the logs:
//!
//! 1. The due blocks ([`Index::ratings_due`]), highest first, within the
//!    open's budget ([`Budget::OPEN`]): the gap falls as far as it can each
//!    open, and a list's newest pages are whole soonest. The rest wait for
//!    the next open.
//! 2. Each block's bytes read once and its ratings' targets set in memory
//!    where they name nobody yet (`BlockExtra::fill_named`), each listed
//!    under its target (`by_signer`). A block the store doesn't hold, or
//!    whose bytes don't decode, is counted and tried again at the next open.
//! 3. When a target was set, extra.log written again with every handle on
//!    the logs closed: later releases' records read again from it first and
//!    kept as they came; this release's records from memory, filtered as
//!    open's compaction filters them; the new file synced and moved over
//!    the old so the move is on disk (`disk::replace_extra`). The logs open
//!    again whether the move went through or not; an index that can't open
//!    them fails the open, as any write the node can't make does.
//! 4. Only once the move is on disk, each block read is recorded in
//!    ratings.log, one sync for all: a wave rating's block too, which names
//!    nobody, so it isn't read again. A move that failed records nothing,
//!    and the gap stays as it was. When no target was set (a crash after an
//!    earlier move, before its records), the records go down without a
//!    rewrite.
//! 5. The gap set again from the blocks still without a record.
//!
//! A crash anywhere leaves the old extra.log or the new one whole, and a
//! record stands only for a block whose names are on disk: never a list
//! said whole that isn't.

use std::path::Path;
use std::time::{Duration, Instant};

use chain_block::codec::Block;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::rebuild::OpenSaid;
use super::{disk, extra, Index, IndexError};
use crate::store::Store;

/// How much one open reads: at most `blocks` blocks, and none once `time`
/// has passed since it started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub blocks: usize,
    pub time: Duration,
}

impl Budget {
    /// An open's: 4,096 blocks or 5 s, whichever comes first.
    pub const OPEN: Budget = Budget { blocks: 4_096, time: Duration::from_secs(5) };
}

/// What a backfill did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Backfilled {
    /// The blocks it read.
    pub blocks: u64,
    /// The ratings whose target it named.
    pub ratings: u64,
    /// The blocks the store doesn't hold or whose bytes don't decode,
    /// tried again at the next open.
    pub skipped: u64,
    /// The blocks the budget left for a later open.
    pub left: u64,
    /// Whether extra.log was written again.
    pub rewritten: bool,
    /// Why extra.log couldn't be written again; nothing was recorded then.
    pub failed: Option<String>,
}

/// A step the backfill's tests refuse.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fault {
    /// The move of the new extra.log over the old.
    Move,
    /// The logs' open after the rewrite.
    Reopen,
}

impl Index {
    /// The blocks a backfill reads, highest first: held blocks with a rating
    /// that ratings.log doesn't record and that have an extra.log record
    /// (open noted none of them: those are the refill's).
    pub fn ratings_due(&self) -> Vec<B32> {
        let mut due: Vec<(u64, B32)> = self
            .ratings_unrecorded
            .iter()
            .filter(|r| !self.named_unread.contains(*r))
            .filter_map(|r| self.blocks.get(r).map(|b| (b.height, *r)))
            .collect();
        due.sort_unstable();
        due.into_iter().rev().map(|(_, r)| r).collect()
    }

    /// Sets the targets `root`'s ratings rate from `body`, as
    /// `BlockExtra::from_body` reads them from the block's bytes, where a
    /// rating names none yet, and lists each rating under its target. Only
    /// memory changes. Returns how many it set.
    fn fill_rated(&mut self, root: &B32, body: &extra::BlockExtra) -> usize {
        let Some(b) = self.blocks.get(root) else { return 0 };
        let height = b.height;
        let mut x = extra::BlockExtra::clone(&b.extra);
        let set =
            x.fill_named(body, |p| b.txs.iter().any(|t| t.position == p && extra::RATED_OPS.contains(&t.op_type)));
        for p in &set {
            for k in x.tx(*p).map(|t| t.named.as_slice()).unwrap_or_default() {
                self.by_signer.insert((*k, height, *p, *root));
            }
        }
        if !set.is_empty() {
            if let Some(b) = self.blocks.get_mut(root) {
                b.extra = x.into();
            }
        }
        set.len()
    }

    /// extra.log written again from memory (step 3 of the module's doc):
    /// every handle on the logs closed first and the logs opened again
    /// after. `Ok(Err(why))` when the log wasn't written again, the logs
    /// open; `Err` when they couldn't be opened again, the index then
    /// poisoned.
    fn rewrite_extra(&mut self) -> Result<Result<(), String>, IndexError> {
        let Some(files) = self.files.take() else { return Ok(Ok(())) };
        let dir = files.dir().to_path_buf();
        drop(files);
        let written = self.replace_extra(&dir);
        #[cfg(test)]
        {
            if written.is_ok() {
                self.extra_rewrites += 1;
            }
        }
        #[cfg(test)]
        let reopened = match self.backfill_fault {
            Some(Fault::Reopen) => Err(IndexError::Io(std::io::Error::other("a refused open"))),
            _ => disk::Files::open(&dir),
        };
        #[cfg(not(test))]
        let reopened = disk::Files::open(&dir);
        match reopened {
            Ok(f) => self.files = Some(f),
            Err(e) => {
                self.poisoned = true;
                return Err(e);
            }
        }
        Ok(written)
    }

    /// The new extra.log moved over the old (`disk::replace_extra`), with
    /// the records of a later release that the old one holds, read again
    /// here: memory doesn't keep them. Damage or a torn tail found now,
    /// after open cut its tail, means the log changed under the backfill,
    /// which then writes nothing.
    fn replace_extra(&self, dir: &Path) -> Result<(), String> {
        let read = disk::read_extra(&dir.join(disk::EXTRA)).map_err(|e| e.to_string())?;
        if read.damaged || read.cut > 0 {
            return Err("extra.log changed after it was opened".into());
        }
        #[cfg(test)]
        {
            if self.backfill_fault == Some(Fault::Move) {
                return Err("a refused move".into());
            }
        }
        disk::replace_extra(dir, &self.extra_records(), &read.others).map_err(|e| e.to_string())
    }

    /// How long the backfill has taken since `started`, with `read` blocks
    /// read: the clock's time, or on its tests' clock a set time a block.
    fn backfill_elapsed(&self, started: Instant, read: usize) -> Duration {
        #[cfg(test)]
        {
            if let Some(per) = self.backfill_per_block {
                return per * u32::try_from(read).unwrap_or(u32::MAX);
            }
        }
        #[cfg(not(test))]
        let _ = read;
        started.elapsed()
    }
}

/// The ratings' targets named in the due blocks within `budget`, extra.log
/// written again with them and the blocks recorded in ratings.log (the
/// module's doc). An index with no files has nothing due.
pub fn backfill_ratings<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    budget: Budget,
) -> Result<Backfilled, IndexError> {
    backfill_with_schedule(index, store, budget, None)
}

fn backfill_with_schedule<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    budget: Budget,
    schedule: Option<&Schedule>,
) -> Result<Backfilled, IndexError> {
    if index.poisoned {
        return Err(IndexError::Poisoned);
    }
    let mut done = Backfilled::default();
    let due = index.ratings_due();
    if due.is_empty() || index.files.is_none() {
        return Ok(done);
    }
    let started = Instant::now();
    let mut read = Vec::new();
    for (i, root) in due.iter().enumerate() {
        if i == budget.blocks || index.backfill_elapsed(started, i) >= budget.time {
            done.left = (due.len() - i) as u64;
            break;
        }
        let Some(block) = store.block_bytes(root).ok().flatten().and_then(|b| Block::decode(&b).ok()) else {
            done.skipped += 1;
            continue;
        };
        let Some(names) = index.block(root).and_then(|b| super::mixed::recovered_names(b, &block, schedule)) else {
            done.skipped += 1;
            continue;
        };
        done.ratings += index.fill_rated(root, &names) as u64;
        read.push(*root);
    }
    done.blocks = read.len() as u64;
    if done.ratings > 0 {
        match index.rewrite_extra()? {
            Ok(()) => done.rewritten = true,
            Err(why) => done.failed = Some(why),
        }
    }
    if done.failed.is_none() && !read.is_empty() {
        index.write(|f| f.rated(&read))?;
        for root in &read {
            index.ratings_unrecorded.remove(root);
        }
        index.ratings_from = index.unrecorded_from();
    }
    Ok(done)
}

/// The backfill as the index opens, after the refill
/// (`rebuild::refill_after_open`): when blocks are due, says how many it
/// reads at most and how many it leaves for a later open at least, reads them
/// ([`backfill_ratings`]), and says what it did.
pub fn backfill_after_open<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    budget: Budget,
    say: impl FnMut(OpenSaid),
) -> Result<Backfilled, IndexError> {
    backfill_after_open_at(index, store, budget, None, say)
}

/// As [`backfill_after_open`], with original slot rules for a mixed request.
pub fn backfill_after_open_at<S: Store + ?Sized>(
    index: &mut Index,
    store: &S,
    budget: Budget,
    schedule: Option<&Schedule>,
    mut say: impl FnMut(OpenSaid),
) -> Result<Backfilled, IndexError> {
    let due = index.ratings_due().len();
    if due == 0 || index.files.is_none() {
        return Ok(Backfilled::default());
    }
    let blocks = due.min(budget.blocks);
    say(OpenSaid::Backfilling { blocks, left: due - blocks });
    let done = backfill_with_schedule(index, store, budget, schedule)?;
    say(OpenSaid::Backfilled(done.clone()));
    Ok(done)
}
