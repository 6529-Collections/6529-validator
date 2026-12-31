//! What the driver's tests share: the real in-memory store wrapped to log
//! each write and keep the store as each write left it, so a test can
//! check the order of writes and restart from after any one of them, as a
//! crash there would leave the disk; a schedule; and a clock to set.
#![allow(dead_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::Lists;
use chain_node::driver::clock::{ScheduleClock, Time};
use chain_node::sm::forkchoice::Saved;
use chain_node::store::mem::MemStore;
use chain_node::store::{
    AnchorRecord, Blob, BlockInfo, BlockRecord, Finalized, InvalidRecord, Known, Log, LogRead, OpenReport, Store,
    StoreError, TdhChunk, TdhList,
};
use chain_state::state::Diff;
use chain_state::State;
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};

pub const NID: [u8; 32] = [7; 32];
/// Entry 0's day: version 1's issuanceStartDay.
pub const DAY0: u64 = 20_769;
pub const T0: u64 = DAY0 * DAY_MS;

/// A root from a name.
pub fn named(s: &str) -> B32 {
    keccak256(s.as_bytes())
}

/// Version 1's rules from day DAY0, one entry.
pub fn clock() -> ScheduleClock {
    let sched = Schedule::new(vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)], NID);
    ScheduleClock::new(Arc::new(sched)).expect("a checked schedule")
}

/// A write, as the log keeps it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Write {
    Anchor,
    Block(B32),
    Invalid(B32),
    Commit(B32),
    Seal(u32),
    Roster(u32, B32),
    DropRoster(u32, B32),
    Tdh(u32, B32),
    DropTdh(u32, B32),
    RetireTdh(u32, B32),
    Cert(u64),
    Saved,
    Blob(Blob),
    DeleteBlob(Blob),
    Append(Log),
    DeleteLog(Log),
}

/// The in-memory store, each write that returned logged, with the store
/// as it left it.
#[derive(Debug, Default)]
pub struct Logged {
    pub inner: MemStore,
    pub writes: Vec<Write>,
    /// The store after each write in `writes`.
    pub after: Vec<MemStore>,
    /// A block whose write panics, before it writes: a crash at that point.
    pub panic_on_block: Option<B32>,
    /// Called with each finalized block's root before its commit: a test's
    /// stand-in for what a commit costs, or its record of when it ran.
    pub on_commit: OnCommit,
}

/// A call with a finalized block's root.
pub type CommitCall = Arc<dyn Fn(&B32) + Send + Sync>;

/// [`Logged::on_commit`]'s call, if any.
#[derive(Clone, Default)]
pub struct OnCommit(pub Option<CommitCall>);

impl std::fmt::Debug for OnCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "OnCommit(set)" } else { "OnCommit(none)" })
    }
}

impl Clone for Logged {
    fn clone(&self) -> Logged {
        Logged {
            inner: self.inner.fork(),
            writes: self.writes.clone(),
            after: self.after.iter().map(MemStore::fork).collect(),
            panic_on_block: self.panic_on_block,
            on_commit: self.on_commit.clone(),
        }
    }
}

impl Logged {
    pub fn new() -> Logged {
        Logged::default()
    }

    /// A store from a crash after `n` writes: what the disk then holds.
    pub fn crash_after(&self, n: usize) -> Logged {
        let inner = if n == 0 { MemStore::new() } else { self.after[n - 1].fork() };
        Logged { inner, ..Logged::default() }
    }

    fn did<T>(&mut self, r: Result<T, StoreError>, w: Write) -> Result<T, StoreError> {
        if r.is_ok() {
            self.writes.push(w);
            self.after.push(self.inner.fork());
        }
        r
    }
}

impl Store for Logged {
    fn retained(
        &self,
        path: &[BlockInfo],
        day: Option<u32>,
        until: std::time::Instant,
    ) -> Option<Box<dyn chain_node::store::Retained>> {
        self.inner.retained(path, day, until)
    }
    fn opened(&self) -> &OpenReport {
        self.inner.opened()
    }
    fn anchor(&self) -> Option<AnchorRecord> {
        self.inner.anchor()
    }
    fn put_anchor(&mut self, anchor: AnchorRecord) -> Result<(), StoreError> {
        let r = self.inner.put_anchor(anchor);
        self.did(r, Write::Anchor)
    }
    fn put_block(&mut self, record: &BlockRecord, bytes: &[u8]) -> Result<(), StoreError> {
        if self.panic_on_block == Some(record.root) {
            panic!("a crash as the block is written");
        }
        let r = self.inner.put_block(record, bytes);
        self.did(r, Write::Block(record.root))
    }
    fn put_invalid(&mut self, record: &InvalidRecord) -> Result<(), StoreError> {
        let r = self.inner.put_invalid(record);
        self.did(r, Write::Invalid(record.root))
    }
    fn known(&self, root: &B32) -> Option<Known> {
        self.inner.known(root)
    }
    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.block_bytes(root)
    }
    fn bounded_block(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.bounded_block(root, budget)
    }
    fn roots_at(&self, slot: u64) -> Vec<B32> {
        self.inner.roots_at(slot)
    }
    fn roots_of_day(&self, day: u32) -> Vec<B32> {
        self.inner.roots_of_day(day)
    }
    fn valid_above(&self, slot: u64) -> Vec<BlockInfo> {
        self.inner.valid_above(slot)
    }
    fn beside(&self, root: &B32) -> Result<Option<chain_block::frame::Beside>, StoreError> {
        self.inner.beside(root)
    }
    fn finalized(&self) -> Option<Finalized> {
        self.inner.finalized()
    }
    fn finalized_state(&self) -> &State {
        self.inner.finalized_state()
    }
    fn commit_finalized(&mut self, root: &B32, height: u64, diff: &Diff) -> Result<(), StoreError> {
        if let Some(f) = &self.on_commit.0 {
            f(root);
        }
        let r = self.inner.commit_finalized(root, height, diff);
        self.did(r, Write::Commit(*root))
    }
    fn seal(&mut self, day: u32) -> Result<(), StoreError> {
        let r = self.inner.seal(day);
        self.did(r, Write::Seal(day))
    }
    fn is_sealed(&self, day: u32) -> bool {
        self.inner.is_sealed(day)
    }
    fn scrub(&self, day: u32) -> Result<(), StoreError> {
        self.inner.scrub(day)
    }
    fn put_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError> {
        let r = self.inner.put_roster(day, root, entries);
        self.did(r, Write::Roster(day, *root))
    }
    fn roster(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.inner.roster(day, root)
    }
    fn drop_roster(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        let r = self.inner.drop_roster(day, root);
        self.did(r, Write::DropRoster(day, *root))
    }
    fn rosters(&self) -> Vec<(u32, B32)> {
        self.inner.rosters()
    }
    fn roster_at(&self, day: u32, top: &B32) -> Option<B32> {
        self.inner.roster_at(day, top)
    }
    fn put_tdh(&mut self, day: u32, root: &B32, lists: &Lists) -> Result<(), StoreError> {
        let r = self.inner.put_tdh(day, root, lists);
        self.did(r, Write::Tdh(day, *root))
    }
    fn tdh(&self, day: u32, root: &B32) -> Option<&Lists> {
        self.inner.tdh(day, root)
    }
    fn drop_tdh(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        let r = self.inner.drop_tdh(day, root);
        self.did(r, Write::DropTdh(day, *root))
    }
    fn tdh_days(&self) -> Vec<(u32, B32)> {
        self.inner.tdh_days()
    }
    fn retire_tdh(&mut self, day: u32, root: &B32) -> Result<bool, StoreError> {
        let r = self.inner.retire_tdh(day, root);
        self.did(r, Write::RetireTdh(day, *root))
    }
    fn tdh_lens(&self, day: u32, root: &B32) -> Result<Option<[u32; 4]>, StoreError> {
        self.inner.tdh_lens(day, root)
    }
    fn tdh_chunk(&self, day: u32, root: &B32, list: TdhList, i: u32) -> Result<Option<TdhChunk>, StoreError> {
        self.inner.tdh_chunk(day, root, list, i)
    }
    fn tdh_read(&self, day: u32, root: &B32) -> Result<Option<Lists>, StoreError> {
        self.inner.tdh_read(day, root)
    }
    fn tdh_kept(&self) -> Vec<(u32, B32)> {
        self.inner.tdh_kept()
    }
    fn put_cert(&mut self, epoch: u64, bytes: &[u8]) -> Result<(), StoreError> {
        let r = self.inner.put_cert(epoch, bytes);
        self.did(r, Write::Cert(epoch))
    }
    fn cert(&self, epoch: u64) -> Option<Vec<u8>> {
        self.inner.cert(epoch)
    }
    fn certs(&self) -> Vec<u64> {
        self.inner.certs()
    }
    fn put_saved(&mut self, saved: &Saved) -> Result<(), StoreError> {
        let r = self.inner.put_saved(saved);
        self.did(r, Write::Saved)
    }
    fn saved(&self) -> Option<Saved> {
        self.inner.saved()
    }
    fn put_blob(&mut self, blob: Blob, bytes: &[u8]) -> Result<(), StoreError> {
        let r = self.inner.put_blob(blob, bytes);
        self.did(r, Write::Blob(blob))
    }
    fn blob(&self, blob: Blob) -> Result<Option<Vec<u8>>, StoreError> {
        self.inner.blob(blob)
    }
    fn delete_blob(&mut self, blob: Blob) -> Result<(), StoreError> {
        let r = self.inner.delete_blob(blob);
        self.did(r, Write::DeleteBlob(blob))
    }
    fn blobs(&self) -> Vec<Blob> {
        self.inner.blobs()
    }
    fn append(&mut self, log: Log, record: &[u8]) -> Result<(), StoreError> {
        let r = self.inner.append(log, record);
        self.did(r, Write::Append(log))
    }
    fn read_log(&self, log: Log) -> Result<LogRead, StoreError> {
        self.inner.read_log(log)
    }
    fn delete_log(&mut self, log: Log) -> Result<(), StoreError> {
        let r = self.inner.delete_log(log);
        self.did(r, Write::DeleteLog(log))
    }
    fn logs(&self) -> Vec<Log> {
        self.inner.logs()
    }
}

/// A clock the test sets: protocol time, and whether it is trusted.
#[derive(Debug, Default)]
pub struct SetTime {
    pub ms: AtomicU64,
    pub trusted: AtomicBool,
}

impl SetTime {
    pub fn at(ms: u64, trusted: bool) -> Arc<SetTime> {
        Arc::new(SetTime { ms: AtomicU64::new(ms), trusted: AtomicBool::new(trusted) })
    }

    pub fn set(&self, ms: u64) {
        self.ms.store(ms, Ordering::SeqCst);
    }

    pub fn trust(&self, trusted: bool) {
        self.trusted.store(trusted, Ordering::SeqCst);
    }
}

impl Time for SetTime {
    fn now_ms(&self) -> u64 {
        self.ms.load(Ordering::SeqCst)
    }

    fn may_sign(&self) -> bool {
        self.trusted.load(Ordering::SeqCst)
    }
}
