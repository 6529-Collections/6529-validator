//! The store on disk, under `<data>/chain/<tag>/`: [`DiskStore`].
//!
//! Each file keeps the module doc's promises in one of `file`'s forms:
//! - **Logs** of checksummed records: each UTC day's block segment,
//!   `blocks/<day>.seg`; the index, `blocks/index.log`; each vote day log,
//!   `evidence/votes/<day>.log`. A log append is synced before it returns.
//!   Each TDH day's lists, `lists/tdh/<day>-<root>.log`, are a log written
//!   whole to a temporary file and moved into place.
//! - **Checked files**, replaced whole: `anchor.bin`, `finalized.bin`, each
//!   roster list under `lists/roster/`, each retired TDH day's marker,
//!   `lists/tdh/<day>-<root>.retired`, each certificate under `certs/`,
//!   fork choice's `forkchoice/saved.bin` and `forkchoice/marks-<hash>.bin`,
//!   and each blob under `evidence/`.
//! - Deletes are durable moves to a temporary name, then removal.
//!
//! **Blocks.** A segment holds each record of its day: a valid block's
//! record, its Beside with it, then its bytes; an invalid root's record;
//! and, once the day is sealed, the seal, last: the segment's length before
//! it and keccak-256 of those bytes. The segment append is each block
//! write's commit point: the index is a cache of the segments' records
//! less the bytes and the Beside, with where each sits. An index append
//! that fails is cut back and the write still returns `Ok`, its record
//! durable in its segment.
//!
//! **Open** checks the whole folder first and changes nothing, then makes
//! the repairs the check found (`open.rs`), so a failed open leaves the
//! files as it found them. It streams the index, holding each entry as it
//! is decoded, then:
//! - reads each segment of a day the index doesn't hold sealed in full.
//!   Every record the index names must be there, else the open fails; a
//!   torn tail the index doesn't name is cut once the folder passes, and
//!   each record the index lacks (a crash between the two appends) goes
//!   into the index. A seal found last is the day's, written by a crash
//!   before its index entry;
//! - checks each sealed day by its seal alone: the segment's last record
//!   must be a good seal with the index's length and hash, and the file
//!   no longer. A day that fails is listed in `damaged_days` and serves
//!   none of its blocks. A sealed day whose index entries don't reach its
//!   seal (an index append lost) is read again in full, its damage listed
//!   the same way, not fatal;
//! - rebuilds a lost or damaged index from every segment, the same way,
//!   into a temporary file moved over the index once the folder passes.
//!   A day whose segment ends in a good seal is a sealed day, its damage
//!   listed. With the index lost, a sealed day whose seal is damaged too
//!   can't be told from an unsealed one, and fails the open, as does one
//!   whose damage takes the finalized block's record, the only place its
//!   slot and parent are kept.
//!
//! **The finalized state.** `finalized.bin` holds an intent, `(height,
//! root, parent)` and both blocks' Besides, written before each commit to
//! chain-state's FileStore, which keeps heights but not roots. Open takes
//! the root by the state's height: the intent's height gives its root, one
//! below gives its parent. The finalized block's Beside, which a restart's
//! replay reads, comes from the intent too, so damage to its segment
//! record in a sealed day, which open doesn't read, can't stop the replay.
//! The state is compacted every 1,024 commits, after a commit has
//! returned, so a restart replays at most that many diffs of its log, plus
//! the commits of runs too short to reach one.
//!
//! **Fork choice's file** holds the checkpoints and the time, and names its
//! marks file by the hash of its payload: a write that carries marks
//! writes the marks file first, then `saved.bin`, then removes the marks
//! file before, so a crash leaves the old pair or the new. A write without
//! marks rewrites `saved.bin` alone, a few hundred bytes a slot.
//!
//! **TDH lists.** A day log's first record gives each list's chunk size
//! (`chain_block::tdh_chunks`) and length, and where each chunk's record
//! starts; each later record is one chunk. So a retired day's chunk is
//! two checked reads, the first record and the chunk's, and nothing is
//! scanned. Retiring writes the day's marker, its commit point; open reads
//! no retired day's log, not even its header, and loads every other day's
//! whole, checked. Dropping a day removes its log, then its marker: a
//! crash between leaves a marker naming no log, which open removes. A log
//! laid out at other chunk sizes than this build's is read whole and cut
//! at this build's.
//!
//! **Memory.** The store keeps every block's info in memory, so `known`
//! and the reads by slot and day can't fail, and a block's Beside only
//! while it is at or above the finalized height in a day not sealed, and
//! the finalized block's: any other block's is read from its record.
//! tests/store_memory.rs measures it a year into the chain, a million
//! blocks high: 234 bytes a block for life, about 0.7 MB a day at 2,880
//! blocks and 250 MB a year, and 1,240 bytes a block at or above the
//! finalized height, most of it the list frontiers (rule version 13's
//! `ethItemAcc` among them, empty until a head is committed, and rule
//! version 18's outbox list, empty until an entry is written). Open peaks near
//! what it keeps, since it streams the index and each unsealed day's
//! segment, one record at a time (tests/store_open_memory.rs). The store also keeps every
//! list it holds but the retired TDH lists, every certificate and fork
//! choice's last write. Blobs and logs are read from disk on each read.

mod codec;
mod open;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chain_exec::consensus::RosterEntry;
use chain_exec::tdh::Lists;
use chain_state::state::{check_entry, Diff};
use chain_state::store::FileStore;
use chain_state::State;
use chain_tx::hash::{keccak256, B32};

use self::codec::TdhMeta;
use self::codec::{Entry, Intent, Seg, SEAL_PAYLOAD};
use super::file::{self, FileError, Lock, Log as FileLog, LogWriter, Record, LOG_HEADER};
use super::{
    AnchorRecord, Blob, BlockInfo, BlockRecord, Finalized, InvalidRecord, Known, Log, LogRead, OpenReport, Store,
    StoreError, TdhChunk, TdhList, Tops,
};
use crate::sm::forkchoice::Saved;
use chain_block::frame::Beside;

const ANCHOR: &[u8; 8] = b"6529ANCH";
const FINAL: &[u8; 8] = b"6529FINL";
const SEGMENT: &[u8; 8] = b"6529SEGM";
const INDEX: &[u8; 8] = b"6529INDX";
const ROSTER: &[u8; 8] = b"6529ROST";
const TDH: &[u8; 8] = b"6529TDHL";
const RETIRED: &[u8; 8] = b"6529RTRD";
const CERT: &[u8; 8] = b"6529CERT";
const SAVED: &[u8; 8] = b"6529SAVE";
const MARKS: &[u8; 8] = b"6529MARK";
const BLOB: &[u8; 8] = b"6529BLOB";
const VOTES: &[u8; 8] = b"6529VLOG";
/// Every checked file's version.
const VERSION: u16 = 1;

/// The largest segment record: far above any block (P61's blocks are 16 KiB
/// at launch).
const SEGMENT_MAX: usize = 16 << 20;
/// The largest index entry: an invalid root's record, about 100 bytes;
/// anything larger is damage.
const INDEX_MAX: usize = 1 << 10;
/// The largest vote log record.
const VOTES_MAX: usize = 16 << 20;
/// A TDH day log's largest record: its first, 8 bytes a chunk, holds a
/// million wallets' chunks in under 64 KiB; a chunk is under 24 KiB.
const TDH_MAX: usize = 16 << 20;
/// Commits of the finalized state between compactions.
const COMPACT_EVERY: u32 = 1_024;

/// The folders under the store's, each made at open and swept of
/// temporary files.
const FOLDERS: [&str; 8] =
    ["blocks", "lists/roster", "lists/tdh", "certs", "forkchoice", "evidence", "evidence/bundles", "evidence/votes"];

/// A day's seal: the segment's length before it, and keccak-256 of those
/// bytes.
type Seal = (u64, B32);

/// What the store holds of a root for the chain's life: a valid block's
/// info, less the root that keys it, and where its record sits; or an
/// invalid root's record, boxed, since invalid roots are few and a valid
/// block's entry is kept small.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Held {
    Valid(Slim),
    Invalid(Box<InvalidRecord>),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Slim {
    parent: B32,
    slot: u64,
    height: u64,
    offset: u64,
    day: u32,
}

impl Slim {
    fn info(&self, root: &B32) -> BlockInfo {
        BlockInfo { root: *root, parent: self.parent, slot: self.slot, height: self.height, day: self.day }
    }
}

/// A UTC day's segment.
#[derive(Debug)]
struct Day {
    /// The segment: open for appends until the day is sealed; `None` for a
    /// sealed day whose file is missing.
    seg: Option<FileLog>,
    seal: Option<Seal>,
    /// A sealed day that failed its check at open.
    damaged: bool,
}

/// A vote day log.
#[derive(Debug)]
struct DayLog {
    log: Option<FileLog>,
    cut: u64,
    /// Damaged before its end at open: refused whole.
    damaged: bool,
}

/// A point the tests kill a write at, as a crash there would.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Crash {
    /// A segment append writes this many bytes of its record.
    SegmentTorn(usize),
    /// A segment record is whole, and its index entry is never written.
    BeforeIndex,
    /// An index append writes this many bytes of its entry.
    IndexTorn(usize),
    /// A commit's intent is written, and the state store's commit never.
    AfterIntent,
    /// A checked file's temporary file gets this many bytes.
    CheckedTorn(usize),
    /// A write of fork choice's file writes its marks file, and stops.
    AfterMarks,
    /// A delete moves its file to the temporary name, and stops.
    DeleteMoved,
    /// A vote log append writes this many bytes of its record.
    LogTorn(usize),
}

#[cfg(test)]
fn died() -> StoreError {
    StoreError::Io(io::Error::other("the tests killed this write here"))
}

/// The store in a folder. Dropping it closes every file and the lock.
pub struct DiskStore {
    dir: PathBuf,
    _lock: Lock,
    opened: OpenReport,
    poisoned: bool,
    anchor: Option<AnchorRecord>,
    /// `None` once an index append failed and could not be cut back: the
    /// next open repairs the index from the segments.
    index: Option<FileLog>,
    days: BTreeMap<u32, Day>,
    held: BTreeMap<B32, Held>,
    by_slot: BTreeSet<(u64, B32)>,
    /// Each day's first and last slot holding a valid block: a day's
    /// blocks are the ones `by_slot` holds between them.
    day_slots: BTreeMap<u32, (u64, u64)>,
    /// The Beside of each valid block at or above the finalized height, by
    /// (height, root); an older block's is read from its record.
    besides: BTreeMap<(u64, B32), Beside>,
    state: FileStore,
    finalized: Option<Finalized>,
    commits: u32,
    rosters: BTreeMap<(u32, B32), Vec<RosterEntry>>,
    tops: Tops,
    tdh: BTreeMap<(u32, B32), Lists>,
    /// TDH days retired: on disk only.
    retired: BTreeSet<(u32, B32)>,
    certs: BTreeMap<u64, Vec<u8>>,
    saved: Option<Saved>,
    marks_hash: Option<B32>,
    blobs: BTreeSet<Blob>,
    logs: BTreeMap<Log, DayLog>,
    #[cfg(test)]
    pub(crate) crash: Option<Crash>,
}

fn hex(b: &B32) -> String {
    chain_tx::hash::hex(b)[2..].to_string()
}

fn unhex(s: &str) -> Option<B32> {
    (s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
        .then(|| chain_tx::hash::unhex32(s))
        .flatten()
}

/// `<day>-<root>` names of the lists.
fn list_name(day: u32, root: &B32) -> String {
    format!("{day}-{}", hex(root))
}

fn parse_list_name(name: &str) -> Option<(u32, B32)> {
    let (day, root) = name.split_once('-')?;
    Some((day.parse().ok()?, unhex(root)?))
}

impl DiskStore {
    /// A store of nothing yet, over its lock and state store: what open
    /// fills.
    fn empty(dir: &Path, lock: Lock, state: FileStore) -> DiskStore {
        DiskStore {
            dir: dir.to_path_buf(),
            _lock: lock,
            opened: OpenReport::default(),
            poisoned: false,
            anchor: None,
            index: None,
            days: BTreeMap::new(),
            held: BTreeMap::new(),
            by_slot: BTreeSet::new(),
            day_slots: BTreeMap::new(),
            besides: BTreeMap::new(),
            state,
            finalized: None,
            commits: 0,
            rosters: BTreeMap::new(),
            tops: Tops::default(),
            tdh: BTreeMap::new(),
            retired: BTreeSet::new(),
            certs: BTreeMap::new(),
            saved: None,
            marks_hash: None,
            blobs: BTreeSet::new(),
            logs: BTreeMap::new(),
            #[cfg(test)]
            crash: None,
        }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.join(rel)
    }

    fn seg_path(&self, day: u32) -> PathBuf {
        self.dir.join("blocks").join(format!("{day}.seg"))
    }

    fn damaged(&self, p: &Path, offset: u64) -> StoreError {
        damaged(&self.dir, p, offset)
    }

    /// Takes one entry into memory: the same entry again is nothing new,
    /// another under its root is damage.
    fn hold(&mut self, e: Entry) -> Result<(), StoreError> {
        let (root, held) = match e {
            Entry::Valid { offset, info, .. } => {
                let slim = Slim { parent: info.parent, slot: info.slot, height: info.height, offset, day: info.day };
                (info.root, Held::Valid(slim))
            }
            Entry::Invalid { record, .. } => (record.root, Held::Invalid(Box::new(record))),
            Entry::Seal { .. } => return Ok(()),
        };
        if let Some(h) = self.held.get(&root) {
            // A valid record after an older release's verdict for the rule
            // version alone takes its place (Store::put_block); every
            // other second record of a root is damage.
            let replaces = matches!((h, &held), (Held::Invalid(r), Held::Valid(_)) if r.judged_again());
            // That verdict met again after the valid record, as a reopen
            // reads a day's segment over its index: the valid one stands.
            if matches!((h, &held), (Held::Valid(_), Held::Invalid(r)) if r.judged_again()) {
                return Ok(());
            }
            if !replaces {
                if *h != held {
                    return Err(StoreError::Damaged { file: "blocks/index.log".into(), offset: 0 });
                }
                return Ok(());
            }
        }
        if let Held::Valid(info) = &held {
            self.by_slot.insert((info.slot, root));
            let span = self.day_slots.entry(info.day).or_insert((info.slot, info.slot));
            *span = (span.0.min(info.slot), span.1.max(info.slot));
        }
        self.held.insert(root, held);
        Ok(())
    }

    /// Appends an entry to the index, as a cache: a failure is cut back,
    /// and one that can't be stops the index's appends until the next open
    /// repairs it from the segments.
    fn index_append(&mut self, e: &Entry) {
        #[cfg(test)]
        match self.crash {
            Some(Crash::BeforeIndex) => {
                self.crash = None;
                return;
            }
            Some(Crash::IndexTorn(n)) => {
                self.crash = None;
                if let Some(ix) = self.index.as_mut() {
                    let _ = ix.append_torn(&e.encode(), n);
                }
                self.index = None;
                return;
            }
            _ => {}
        }
        if let Some(ix) = self.index.as_mut() {
            if ix.append(&e.encode()).is_err() && ix.is_poisoned() {
                self.index = None;
            }
        }
    }

    fn marks_path(&self, h: &B32) -> PathBuf {
        self.path("forkchoice").join(format!("marks-{}.bin", hex(h)))
    }

    // ----------------------------------------------------------- writes

    fn ready(&self) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        Ok(())
    }

    /// A failed file write's error; one that left a file unknown poisons
    /// the store: an append that could not be cut back, or a move that
    /// went through but could not be made durable.
    fn failed(&mut self, e: FileError) -> StoreError {
        match e {
            FileError::Poisoned => {
                self.poisoned = true;
                StoreError::Poisoned
            }
            FileError::Unsure(e) => {
                self.poisoned = true;
                StoreError::Io(e)
            }
            e => file_error(&self.dir, e),
        }
    }

    /// Writes a checked file.
    fn write_file(&mut self, path: &Path, magic: &[u8; 8], payload: &[u8]) -> Result<(), StoreError> {
        #[cfg(test)]
        if let Some(Crash::CheckedTorn(n)) = self.crash {
            self.crash = None;
            file::replace_torn(path, &file::checked_bytes(magic, VERSION, payload), n)?;
            return Err(died());
        }
        file::write_checked(path, magic, VERSION, payload).map_err(|e| self.failed(e))
    }

    /// Removes a file durably; a delete that may have half happened poisons
    /// the store.
    fn remove_file(&mut self, path: &Path) -> Result<(), StoreError> {
        #[cfg(test)]
        if self.crash == Some(Crash::DeleteMoved) && path.exists() {
            self.crash = None;
            file::remove_torn(path)?;
            return Err(died());
        }
        file::remove_durably(path).map(|_| ()).map_err(|e| self.failed(e))
    }

    /// Appends a record to `day`'s segment, made if new: the offset and end
    /// of its framing.
    fn seg_append(&mut self, day: u32, payload: &[u8]) -> Result<(u64, u64), StoreError> {
        if !self.days.contains_key(&day) {
            let seg = FileLog::create(&self.seg_path(day), SEGMENT, SEGMENT_MAX).map_err(|e| self.failed(e))?;
            self.days.insert(day, Day { seg: Some(seg), seal: None, damaged: false });
        }
        let d = self.days.get_mut(&day).expect("made above");
        let seg = d.seg.as_mut().ok_or(StoreError::Sealed(day))?;
        #[cfg(test)]
        if let Some(Crash::SegmentTorn(n)) = self.crash {
            self.crash = None;
            seg.append_torn(payload, n)?;
            return Err(died());
        }
        match seg.append(payload) {
            Ok(at) => Ok((at, at + FileLog::framed_len(payload.len()))),
            Err(e) => Err(self.failed(e)),
        }
    }

    /// A held block's record and bytes, read from its segment and checked.
    fn read_block(&self, root: &B32, day: u32, offset: u64) -> Result<(BlockRecord, Vec<u8>), StoreError> {
        self.read_block_with_budget(root, day, offset, usize::MAX)?.ok_or(StoreError::Refused("block above budget"))
    }

    fn read_block_with_budget(
        &self,
        root: &B32,
        day: u32,
        offset: u64,
        budget: usize,
    ) -> Result<Option<(BlockRecord, Vec<u8>)>, StoreError> {
        let path = self.seg_path(day);
        // A day whose seal failed at open serves none of its blocks.
        let seg = self
            .days
            .get(&day)
            .filter(|d| !d.damaged)
            .and_then(|d| d.seg.as_ref())
            .ok_or_else(|| self.damaged(&path, offset))?;
        // Allow at most 16 KiB of segment metadata in addition to the
        // remaining block budget. Check the exact CE length after decoding.
        let Some(payload) = seg.read_at_bounded(offset, budget.saturating_add(16 * 1024)).map_err(|e| match e {
            FileError::Io(e) if e.kind() == io::ErrorKind::NotFound => self.damaged(&path, offset),
            e => file_error(&self.dir, e),
        })?
        else {
            return Ok(None);
        };
        match Seg::decode(&payload) {
            Some(Seg::Valid { record, bytes }) if record.root == *root => {
                Ok((bytes.len() <= budget).then_some((record, bytes)))
            }
            _ => Err(self.damaged(&path, offset)),
        }
    }

    fn sealed(&self, day: u32) -> bool {
        self.days.get(&day).is_some_and(|d| d.seal.is_some())
    }

    fn tdh_path(&self, day: u32, root: &B32) -> PathBuf {
        self.path("lists/tdh").join(format!("{}.log", list_name(day, root)))
    }

    fn retired_path(&self, day: u32, root: &B32) -> PathBuf {
        self.path("lists/tdh").join(format!("{}.retired", list_name(day, root)))
    }

    /// Writes TDH lists as their day log at `path`, each list in chunks of
    /// its size in `sizes`.
    fn write_tdh(&mut self, path: &Path, lists: &Lists, sizes: [u32; 4]) -> Result<(), StoreError> {
        let lens = TdhList::lens(lists).ok_or(StoreError::Refused("a TDH list above a day's uint32 count"))?;
        let mut spans = Vec::new();
        for (l, list) in TdhList::ALL.into_iter().enumerate() {
            let (len, size) = (lens[l] as usize, sizes[l] as usize);
            for (i, from) in (0..len).step_by(size).enumerate() {
                spans.push((list, i as u32, from, (from + size).min(len)));
            }
        }
        let mut at = LOG_HEADER as u64 + FileLog::framed_len(TdhMeta::len_for(spans.len()));
        let mut offsets = Vec::with_capacity(spans.len());
        for &(list, _, from, to) in &spans {
            offsets.push(at);
            at += FileLog::framed_len(codec::tdh_chunk_len(lists, list, from, to));
        }
        let mut w = LogWriter::new(path, TDH, TDH_MAX).map_err(|e| self.failed(e))?;
        w.push(&TdhMeta { sizes, lens, offsets }.encode()).map_err(|e| self.failed(e))?;
        for &(list, i, from, to) in &spans {
            w.push(&codec::tdh_chunk_bytes(lists, list, i, from, to)).map_err(|e| self.failed(e))?;
        }
        #[cfg(test)]
        if let Some(Crash::CheckedTorn(n)) = self.crash {
            self.crash = None;
            w.abandon(n as u64)?;
            return Err(died());
        }
        w.finish().map_err(|e| self.failed(e))?;
        Ok(())
    }

    /// A file error of a retired TDH day's read: its log missing is damage.
    fn tdh_error(&self, path: &Path, e: FileError) -> StoreError {
        match e {
            FileError::Io(e) if e.kind() == io::ErrorKind::NotFound => self.damaged(path, 0),
            e => file_error(&self.dir, e),
        }
    }

    /// A retired day's log, by its header, and its first record.
    fn retired_meta(&self, day: u32, root: &B32) -> Result<(FileLog, TdhMeta, PathBuf), StoreError> {
        let path = self.tdh_path(day, root);
        let log = FileLog::open_header(&path, TDH, TDH_MAX).map_err(|e| self.tdh_error(&path, e))?;
        let first = log.read_at(LOG_HEADER as u64).map_err(|e| self.tdh_error(&path, e))?;
        let meta = TdhMeta::decode(&first).ok_or_else(|| self.damaged(&path, LOG_HEADER as u64))?;
        Ok((log, meta, path))
    }

    /// A retired day's lists, read whole and checked.
    fn retired_lists(&self, day: u32, root: &B32) -> Result<Lists, StoreError> {
        let path = self.tdh_path(day, root);
        tdh_log_lists(&self.dir, &path)
    }
}

/// The lists of the TDH day log at `path`, every record checked and in its
/// place.
fn tdh_log_lists(dir: &Path, path: &Path) -> Result<Lists, StoreError> {
    let read = FileLog::read(path, TDH, TDH_MAX).map_err(|e| match e {
        FileError::Io(e) if e.kind() == io::ErrorKind::NotFound => damaged(dir, path, 0),
        e => file_error(dir, e),
    })?;
    // The log is written whole and moved into place: a short one, or one
    // with a torn tail, is damage.
    if read.salt.is_none() || read.damage.is_some() || read.torn() > 0 {
        return Err(damaged(dir, path, read.damage.unwrap_or(read.end)));
    }
    tdh_lists_of(&read.records).map_err(|at| damaged(dir, path, at))
}

/// The lists a TDH day log's records hold, or the offset of the first
/// record out of place: the first is the meta, and each chunk follows in
/// order at the offset it gives, of its list and index, with its entries.
fn tdh_lists_of(records: &[Record]) -> Result<Lists, u64> {
    let first = records.first().ok_or(LOG_HEADER as u64)?;
    let meta = TdhMeta::decode(&first.payload).ok_or(first.offset)?;
    let mut lists = Lists::default();
    let mut rest = records[1..].iter();
    for (l, list) in TdhList::ALL.into_iter().enumerate() {
        for i in 0..meta.chunks(l) as u32 {
            let (k, entries) = meta.place(l, i).expect("below its chunks");
            let rec = rest.next().ok_or(first.offset)?;
            match codec::tdh_chunk_of(&rec.payload) {
                Some((got, j, c)) if got == list && j == i && c.len() == entries && meta.offsets[k] == rec.offset => {
                    match c {
                        TdhChunk::Wallets(v) => lists.leaves.extend(v),
                        TdhChunk::Changes(v) => lists.changes.extend(v),
                        TdhChunk::Pairs(v) => lists.pairs.extend(v),
                        TdhChunk::Actors(v) => lists.actors.extend(v),
                    }
                }
                _ => return Err(rec.offset),
            }
        }
    }
    match rest.next() {
        Some(extra) => Err(extra.offset),
        None => Ok(lists),
    }
}

/// This build's chunk sizes, in `TdhList::ALL`'s order.
fn chunk_sizes() -> [u32; 4] {
    TdhList::ALL.map(TdhList::chunk)
}

/// A file error as the store reports it, paths under the store's folder.
fn file_error(dir: &Path, e: FileError) -> StoreError {
    match e {
        FileError::Io(e) => StoreError::Io(e),
        FileError::Header { path } => damaged(dir, &path, 0),
        FileError::Damaged { path, offset } => damaged(dir, &path, offset),
        FileError::TooLarge => StoreError::Refused("a record above the store's largest"),
        FileError::Poisoned => StoreError::Poisoned,
        FileError::Unsure(e) => StoreError::Io(e),
        FileError::Locked => StoreError::Locked,
    }
}

fn rel(dir: &Path, p: &Path) -> String {
    p.strip_prefix(dir).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

fn damaged(dir: &Path, p: &Path, offset: u64) -> StoreError {
    StoreError::Damaged { file: rel(dir, p), offset }
}

fn read_checked(dir: &Path, p: &Path, magic: &[u8; 8]) -> Result<Option<Vec<u8>>, StoreError> {
    match file::read_checked(p, magic).map_err(|e| file_error(dir, e))? {
        None => Ok(None),
        Some((VERSION, b)) => Ok(Some(b)),
        Some(_) => Err(damaged(dir, p, 8)),
    }
}

/// The index entry of a block or invalid record framed from `offset` to
/// `end`; a seal's entry names its day, which the caller gives.
fn entry_of(s: &Seg, offset: u64, end: u64) -> Option<Entry> {
    match s {
        Seg::Valid { record, .. } => Some(Entry::Valid { offset, end, info: record.info() }),
        Seg::Invalid(record) => Some(Entry::Invalid { offset, end, record: *record }),
        Seg::Seal { .. } => None,
    }
}

fn entry_end(e: &Entry) -> u64 {
    match e {
        Entry::Valid { end, .. } | Entry::Invalid { end, .. } => *end,
        Entry::Seal { len, .. } => *len,
    }
}

/// The framed length of a seal record.
fn seal_framed() -> u64 {
    FileLog::framed_len(SEAL_PAYLOAD)
}

/// Whether a sealed segment ends in its seal: a good seal record at the
/// sealed length, with the index's hash, and nothing after it.
fn seal_holds(seg: &FileLog, (len, hash): (u64, B32)) -> bool {
    seg.len() == len + seal_framed()
        && seg.read_at(len).ok().and_then(|p| Seg::decode(&p)) == Some(Seg::Seal { len, hash })
}

/// The seal a segment ends in, when it ends in one, over the bytes before
/// it.
fn tail_seal(path: &Path) -> Option<(u64, B32)> {
    let seg = FileLog::open_header(path, SEGMENT, SEGMENT_MAX).ok()?;
    let len = seg.len().checked_sub(seal_framed())?;
    match Seg::decode(&seg.read_at(len).ok()?)? {
        Seg::Seal { len: l, hash } if l == len => Some((l, hash)),
        _ => None,
    }
}

const HISTORY: &[u8; 8] = b"6529HIST";

struct ArchiveRead {
    dir: PathBuf,
    offsets: BTreeMap<B32, u64>,
}

impl ArchiveRead {
    fn file(&self, path: &Path, magic: &[u8; 8], budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        match file::read_bounded(path, magic, budget).map_err(|e| file_error(&self.dir, e))? {
            None => Ok(None),
            Some((VERSION, bytes)) => Ok(Some(bytes)),
            Some(_) => Err(damaged(&self.dir, path, 8)),
        }
    }
}

impl super::Retained for ArchiveRead {
    fn block(&self, info: &BlockInfo, budget: usize) -> Result<Option<(BlockRecord, Vec<u8>)>, StoreError> {
        let Some(&offset) = self.offsets.get(&info.root) else { return Ok(None) };
        let path = self.dir.join("blocks").join(format!("{}.seg", info.day));
        let seg = FileLog::open_header(&path, SEGMENT, SEGMENT_MAX).map_err(|e| file_error(&self.dir, e))?;
        let payload =
            seg.read_at_bounded(offset, budget.saturating_add(16 * 1024)).map_err(|e| file_error(&self.dir, e))?;
        match payload.as_deref().and_then(Seg::decode) {
            Some(Seg::Valid { record, bytes }) if record.info() == *info && bytes.len() <= budget => {
                Ok(Some((record, bytes)))
            }
            _ => Err(StoreError::Refused("the retained block exceeds its limit or differs from its index")),
        }
    }

    fn journal(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        self.file(&self.dir.join("history").join(hex(root)), HISTORY, budget)
    }

    fn list(&self, day: u32, root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError> {
        let name = list_name(day, root);
        for folder in ["lists/roster", "history-rosters"] {
            let path = self.dir.join(folder).join(&name);
            if let Some(bytes) = self.file(&path, ROSTER, 4 * 1024 * 1024)? {
                return codec::roster_of(&bytes).map(Some).ok_or_else(|| damaged(&self.dir, &path, 0));
            }
        }
        Ok(None)
    }
}

impl Store for DiskStore {
    fn retained(
        &self,
        path: &[BlockInfo],
        _: Option<u32>,
        until: std::time::Instant,
    ) -> Option<Box<dyn super::Retained>> {
        let mut offsets = BTreeMap::new();
        for info in path {
            if std::time::Instant::now() >= until {
                return None;
            }
            let Held::Valid(slim) = self.held.get(&info.root)? else { return None };
            let day = self.days.get(&info.day)?;
            if slim.info(&info.root) != *info || day.damaged || day.seg.is_none() {
                return None;
            }
            offsets.insert(info.root, slim.offset);
        }
        Some(Box::new(ArchiveRead { dir: self.dir.clone(), offsets }))
    }

    fn put_history_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError> {
        self.ready()?;
        let dir = self.path("history-rosters");
        file::make_dir(&dir)?;
        self.write_file(&dir.join(list_name(day, root)), ROSTER, &codec::roster_bytes(entries))
    }

    fn history_roster(&self, day: u32, root: &B32) -> Result<Option<Vec<RosterEntry>>, StoreError> {
        let p = self.path("history-rosters").join(list_name(day, root));
        let bytes = read_checked(&self.dir, &p, ROSTER)?;
        bytes.map(|b| codec::roster_of(&b).ok_or_else(|| damaged(&self.dir, &p, 0))).transpose()
    }

    fn put_history(&mut self, root: &B32, bytes: &[u8]) -> Result<(), StoreError> {
        self.ready()?;
        let dir = self.path("history");
        file::make_dir(&dir)?;
        self.write_file(&dir.join(hex(root)), HISTORY, bytes)
    }

    fn history(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        read_checked(&self.dir, &self.path("history").join(hex(root)), HISTORY)
    }

    fn opened(&self) -> &OpenReport {
        &self.opened
    }

    fn anchor(&self) -> Option<AnchorRecord> {
        self.anchor
    }

    fn put_anchor(&mut self, anchor: AnchorRecord) -> Result<(), StoreError> {
        self.ready()?;
        match self.anchor {
            Some(held) if held == anchor => Ok(()),
            Some(_) => Err(StoreError::Refused("another anchor than the store's")),
            None => {
                self.write_file(&self.path("anchor.bin"), ANCHOR, &codec::anchor_bytes(&anchor))?;
                self.anchor = Some(anchor);
                Ok(())
            }
        }
    }

    fn put_block(&mut self, record: &BlockRecord, bytes: &[u8]) -> Result<(), StoreError> {
        self.ready()?;
        if self.sealed(record.day) {
            return Err(StoreError::Sealed(record.day));
        }
        match self.held.get(&record.root) {
            // An older release's verdict for the rule version alone: the
            // valid record goes in after it, and takes its place.
            Some(Held::Invalid(r)) if r.judged_again() => {}
            Some(Held::Invalid(_)) => return Err(StoreError::Refused("a block the store holds as invalid")),
            Some(Held::Valid(slim)) => {
                let slim = *slim;
                if slim.info(&record.root) != record.info()
                    || self.read_block(&record.root, slim.day, slim.offset)? != (record.clone(), bytes.to_vec())
                {
                    return Err(StoreError::Refused("other bytes or another record under a held root"));
                }
                return Ok(());
            }
            None => {}
        }
        let payload = Seg::Valid { record: record.clone(), bytes: bytes.to_vec() }.encode();
        let (offset, end) = self.seg_append(record.day, &payload)?;
        let e = Entry::Valid { offset, end, info: record.info() };
        self.index_append(&e);
        self.hold(e)?;
        if record.height >= self.finalized.map_or(0, |f| f.height) {
            self.besides.insert((record.height, record.root), record.beside.clone());
        }
        Ok(())
    }

    fn put_invalid(&mut self, record: &InvalidRecord) -> Result<(), StoreError> {
        self.ready()?;
        if self.sealed(record.day) {
            return Err(StoreError::Sealed(record.day));
        }
        match self.held.get(&record.root) {
            Some(Held::Valid { .. }) => return Err(StoreError::Refused("a block the store holds as valid")),
            Some(Held::Invalid(held)) if **held == *record => return Ok(()),
            Some(Held::Invalid(_)) => return Err(StoreError::Refused("another invalid record under a held root")),
            None => {}
        }
        let (offset, end) = self.seg_append(record.day, &Seg::Invalid(*record).encode())?;
        let e = Entry::Invalid { offset, end, record: *record };
        self.index_append(&e);
        self.hold(e)
    }

    fn known(&self, root: &B32) -> Option<Known> {
        Some(match self.held.get(root)? {
            Held::Valid(slim) => Known::Valid(slim.info(root)),
            Held::Invalid(r) => Known::Invalid(**r),
        })
    }

    fn block_bytes(&self, root: &B32) -> Result<Option<Vec<u8>>, StoreError> {
        match self.held.get(root) {
            Some(Held::Valid(slim)) => self.read_block(root, slim.day, slim.offset).map(|(_, b)| Some(b)),
            _ => Ok(None),
        }
    }

    fn bounded_block(&self, root: &B32, budget: usize) -> Result<Option<Vec<u8>>, StoreError> {
        let Some(Held::Valid(slim)) = self.held.get(root) else { return Ok(None) };
        Ok(self.read_block_with_budget(root, slim.day, slim.offset, budget)?.map(|(_, bytes)| bytes))
    }

    fn beside(&self, root: &B32) -> Result<Option<Beside>, StoreError> {
        let Some(Held::Valid(slim)) = self.held.get(root) else { return Ok(None) };
        if let Some(b) = self.besides.get(&(slim.height, *root)) {
            return Ok(Some(b.clone()));
        }
        self.read_block(root, slim.day, slim.offset).map(|(r, _)| Some(r.beside))
    }

    fn roots_at(&self, slot: u64) -> Vec<B32> {
        self.by_slot.range((slot, [0; 32])..=(slot, [0xff; 32])).map(|(_, r)| *r).collect()
    }

    fn roots_of_day(&self, day: u32) -> Vec<B32> {
        let Some(&(first, last)) = self.day_slots.get(&day) else { return Vec::new() };
        self.by_slot.range((first, [0; 32])..=(last, [0xff; 32])).map(|(_, r)| *r).collect()
    }

    fn valid_above(&self, slot: u64) -> Vec<BlockInfo> {
        let Some(from) = slot.checked_add(1) else { return Vec::new() };
        self.by_slot
            .range((from, [0; 32])..)
            .filter_map(|(_, r)| match self.held.get(r) {
                Some(Held::Valid(slim)) => Some(slim.info(r)),
                _ => None,
            })
            .collect()
    }

    fn finalized(&self) -> Option<Finalized> {
        self.finalized
    }

    fn finalized_state(&self) -> &State {
        self.state.state()
    }

    fn commit_finalized(&mut self, root: &B32, height: u64, diff: &Diff) -> Result<(), StoreError> {
        self.ready()?;
        let Some(Held::Valid(record)) = self.held.get(root) else {
            return Err(StoreError::Refused("a commit of a block the store doesn't hold as valid"));
        };
        if record.height != height {
            return Err(StoreError::Refused("a commit at another height than its block's"));
        }
        match self.finalized {
            None if height != 0 => return Err(StoreError::Refused("a first commit that isn't the anchor's")),
            Some(f) if (record.parent, height) != (f.root, f.height + 1) => {
                return Err(StoreError::Refused("a commit of a block that isn't the finalized block's child"));
            }
            _ => {}
        }
        // The state store checks the same before writing; checking first
        // keeps a refused commit from writing its intent.
        for (k, v) in diff {
            check_entry(k, v.as_deref()).map_err(|e| StoreError::State(chain_state::store::StoreError::State(e)))?;
        }
        // The block's Beside and the finalized block's, which the intent
        // keeps so a restart reads them without their segment records.
        let parent = record.parent;
        let beside = self.beside(root)?.ok_or(StoreError::Refused("a commit of a block with no Beside"))?;
        let parent_beside = match self.finalized {
            Some(f) => Some(self.beside(&f.root)?.ok_or(StoreError::Refused("a finalized block with no Beside"))?),
            None => None,
        };
        let intent = Intent { height, root: *root, parent, beside, parent_beside };
        self.write_file(&self.path("finalized.bin"), FINAL, &codec::intent_bytes(&intent))?;
        #[cfg(test)]
        if self.crash == Some(Crash::AfterIntent) {
            self.crash = None;
            return Err(died());
        }
        // A failed commit leaves the state at the parent's, which the
        // intent reads back as the parent.
        self.state.commit(height, diff)?;
        self.finalized = Some(Finalized { height, root: *root });
        // Below the finalized height no Beside is read but from disk.
        self.besides = self.besides.split_off(&(height, [0; 32]));
        self.commits += 1;
        if self.commits >= COMPACT_EVERY {
            self.commits = 0;
            // The commit is durable; a failed compaction keeps the state as
            // it was, or stops the state store's next commit.
            let _ = self.state.compact();
        }
        Ok(())
    }

    fn seal(&mut self, day: u32) -> Result<(), StoreError> {
        self.ready()?;
        if self.sealed(day) {
            return Ok(());
        }
        if !self.days.contains_key(&day) {
            let seg = FileLog::create(&self.seg_path(day), SEGMENT, SEGMENT_MAX).map_err(|e| self.failed(e))?;
            self.days.insert(day, Day { seg: Some(seg), seal: None, damaged: false });
        }
        let path = self.seg_path(day);
        let len = self.days[&day].seg.as_ref().map(FileLog::len).ok_or(StoreError::Sealed(day))?;
        let bytes = fs::read(&path)?;
        if (bytes.len() as u64) < len {
            return Err(self.damaged(&path, bytes.len() as u64));
        }
        let hash = keccak256(&bytes[..len as usize]);
        self.seg_append(day, &Seg::Seal { len, hash }.encode())?;
        self.index_append(&Entry::Seal { day, len, hash });
        let d = self.days.get_mut(&day).expect("made above");
        d.seal = Some((len, hash));
        if let Some(seg) = d.seg.as_mut() {
            seg.close_appends();
        }
        Ok(())
    }

    fn is_sealed(&self, day: u32) -> bool {
        self.sealed(day)
    }

    fn scrub(&self, day: u32) -> Result<(), StoreError> {
        let path = self.seg_path(day);
        let Some(d) = self.days.get(&day).filter(|d| d.seal.is_some()) else {
            return Err(StoreError::Refused("a scrub of a day not sealed"));
        };
        let (len, hash) = d.seal.expect("sealed");
        let seg = d.seg.as_ref().ok_or_else(|| self.damaged(&path, 0))?;
        let fresh = FileLog::open_header(&path, SEGMENT, SEGMENT_MAX).map_err(|e| file_error(&self.dir, e))?;
        if d.damaged || fresh.len() != seg.len() {
            return Err(self.damaged(&path, len.min(fresh.len())));
        }
        let recs = fresh.read_all(SEGMENT).map_err(|e| file_error(&self.dir, e))?;
        let last = recs.last().ok_or_else(|| self.damaged(&path, LOG_HEADER as u64))?;
        if last.offset != len || Seg::decode(&last.payload) != Some(Seg::Seal { len, hash }) {
            return Err(self.damaged(&path, last.offset));
        }
        for r in &recs[..recs.len() - 1] {
            if Seg::decode(&r.payload).is_none_or(|s| matches!(s, Seg::Seal { .. })) {
                return Err(self.damaged(&path, r.offset));
            }
        }
        if keccak256(&fs::read(&path)?[..len as usize]) != hash {
            return Err(self.damaged(&path, LOG_HEADER as u64));
        }
        Ok(())
    }

    fn put_roster(&mut self, day: u32, root: &B32, entries: &[RosterEntry]) -> Result<(), StoreError> {
        self.ready()?;
        match self.rosters.get(&(day, *root)) {
            Some(held) if held == entries => return Ok(()),
            Some(_) => return Err(StoreError::Refused("another roster list under a held (day, root)")),
            None => {}
        }
        let p = self.path("lists/roster").join(list_name(day, root));
        self.write_file(&p, ROSTER, &codec::roster_bytes(entries))?;
        self.rosters.insert((day, *root), entries.to_vec());
        self.tops.note(day, root, entries);
        Ok(())
    }

    fn roster(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.rosters.get(&(day, *root)).map(Vec::as_slice)
    }

    fn drop_roster(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        self.ready()?;
        if !self.rosters.contains_key(&(day, *root)) {
            return Ok(());
        }
        self.remove_file(&self.path("lists/roster").join(list_name(day, root)))?;
        self.rosters.remove(&(day, *root));
        self.tops.forget(day, root);
        Ok(())
    }

    fn rosters(&self) -> Vec<(u32, B32)> {
        self.rosters.keys().copied().collect()
    }

    fn roster_weighted(&self, day: u32, root: &B32, point: u64) -> Option<RosterEntry> {
        let i = self.tops.weighted(day, root, point)?;
        self.roster(day, root)?.get(i).copied()
    }

    fn roster_at(&self, day: u32, top: &B32) -> Option<B32> {
        self.tops.root(day, top)
    }

    fn put_tdh(&mut self, day: u32, root: &B32, lists: &Lists) -> Result<(), StoreError> {
        const WHY: &str = "other TDH lists under a kept (day, root)";
        self.ready()?;
        if TdhList::lens(lists).is_none() {
            return Err(StoreError::Refused("a TDH list above a day's uint32 count"));
        }
        if let Some(held) = self.tdh.get(&(day, *root)) {
            return if held == lists { Ok(()) } else { Err(StoreError::Refused(WHY)) };
        }
        if self.retired.contains(&(day, *root)) {
            return if self.retired_lists(day, root)? == *lists { Ok(()) } else { Err(StoreError::Refused(WHY)) };
        }
        let p = self.tdh_path(day, root);
        self.write_tdh(&p, lists, chunk_sizes())?;
        self.tdh.insert((day, *root), lists.clone());
        Ok(())
    }

    fn tdh(&self, day: u32, root: &B32) -> Option<&Lists> {
        self.tdh.get(&(day, *root))
    }

    fn drop_tdh(&mut self, day: u32, root: &B32) -> Result<(), StoreError> {
        self.ready()?;
        let key = (day, *root);
        let retired = self.retired.contains(&key);
        if !retired && !self.tdh.contains_key(&key) {
            return Ok(());
        }
        // The log is the commit point. A marker left by a failed removal
        // names no log, and the next open removes it; one that may come
        // back poisons the store, in remove_file.
        self.remove_file(&self.tdh_path(day, root))?;
        self.tdh.remove(&key);
        if self.retired.remove(&key) {
            let _ = self.remove_file(&self.retired_path(day, root));
        }
        Ok(())
    }

    fn tdh_days(&self) -> Vec<(u32, B32)> {
        self.tdh.keys().copied().collect()
    }

    fn retire_tdh(&mut self, day: u32, root: &B32) -> Result<bool, StoreError> {
        self.ready()?;
        if !self.tdh.contains_key(&(day, *root)) {
            return Ok(self.retired.contains(&(day, *root)));
        }
        let p = self.retired_path(day, root);
        self.write_file(&p, RETIRED, &[])?;
        self.tdh.remove(&(day, *root));
        self.retired.insert((day, *root));
        Ok(true)
    }

    fn tdh_lens(&self, day: u32, root: &B32) -> Result<Option<[u32; 4]>, StoreError> {
        if let Some(l) = self.tdh.get(&(day, *root)) {
            return Ok(TdhList::lens(l));
        }
        if !self.retired.contains(&(day, *root)) {
            return Ok(None);
        }
        Ok(Some(self.retired_meta(day, root)?.1.lens))
    }

    fn tdh_chunk(&self, day: u32, root: &B32, list: TdhList, i: u32) -> Result<Option<TdhChunk>, StoreError> {
        if let Some(l) = self.tdh.get(&(day, *root)) {
            return Ok(TdhChunk::of(l, list, i));
        }
        if !self.retired.contains(&(day, *root)) {
            return Ok(None);
        }
        let (log, meta, path) = self.retired_meta(day, root)?;
        if meta.sizes != chunk_sizes() {
            return Ok(TdhChunk::of(&self.retired_lists(day, root)?, list, i));
        }
        let l = list as usize - 1;
        let Some((k, entries)) = meta.place(l, i) else {
            return Ok(None);
        };
        let at = meta.offsets[k];
        let b = log.read_at(at).map_err(|e| self.tdh_error(&path, e))?;
        match codec::tdh_chunk_of(&b) {
            Some((got, j, c)) if got == list && j == i && c.len() == entries => Ok(Some(c)),
            _ => Err(self.damaged(&path, at)),
        }
    }

    fn tdh_read(&self, day: u32, root: &B32) -> Result<Option<Lists>, StoreError> {
        if let Some(l) = self.tdh.get(&(day, *root)) {
            return Ok(Some(l.clone()));
        }
        if !self.retired.contains(&(day, *root)) {
            return Ok(None);
        }
        self.retired_lists(day, root).map(Some)
    }

    fn tdh_kept(&self) -> Vec<(u32, B32)> {
        let mut kept: Vec<(u32, B32)> = self.tdh.keys().chain(&self.retired).copied().collect();
        kept.sort_unstable();
        kept
    }

    fn put_cert(&mut self, epoch: u64, bytes: &[u8]) -> Result<(), StoreError> {
        self.ready()?;
        match self.certs.get(&epoch) {
            Some(held) if held == bytes => return Ok(()),
            Some(_) => return Err(StoreError::Refused("another certificate for a held epoch")),
            None => {}
        }
        self.write_file(&self.path("certs").join(format!("{epoch}.ce")), CERT, bytes)?;
        self.certs.insert(epoch, bytes.to_vec());
        Ok(())
    }

    fn cert(&self, epoch: u64) -> Option<Vec<u8>> {
        self.certs.get(&epoch).cloned()
    }

    fn certs(&self) -> Vec<u64> {
        self.certs.keys().copied().collect()
    }

    fn put_saved(&mut self, saved: &Saved) -> Result<(), StoreError> {
        self.ready()?;
        let old = self.marks_hash;
        let (marks, hash) = match &saved.marks {
            Some(m) => {
                let payload = codec::marks_bytes(m);
                let h = keccak256(&payload);
                if old != Some(h) {
                    self.write_file(&self.marks_path(&h), MARKS, &payload)?;
                }
                (Some(m.clone()), Some(h))
            }
            None => (self.saved.as_ref().and_then(|s| s.marks.clone()), old),
        };
        #[cfg(test)]
        if self.crash == Some(Crash::AfterMarks) {
            self.crash = None;
            return Err(died());
        }
        self.write_file(&self.path("forkchoice/saved.bin"), SAVED, &codec::saved_bytes(saved, hash.as_ref()))?;
        self.saved = Some(Saved { marks, ..saved.clone() });
        self.marks_hash = hash;
        if let Some(o) = old.filter(|o| Some(*o) != hash) {
            // saved.bin no longer names it; one a failure leaves goes at the
            // next open.
            let _ = file::remove_durably(&self.marks_path(&o));
        }
        Ok(())
    }

    fn saved(&self) -> Option<Saved> {
        self.saved.clone()
    }

    fn put_blob(&mut self, blob: Blob, bytes: &[u8]) -> Result<(), StoreError> {
        self.ready()?;
        self.write_file(&self.blob_path(blob), BLOB, bytes)?;
        self.blobs.insert(blob);
        Ok(())
    }

    fn blob(&self, blob: Blob) -> Result<Option<Vec<u8>>, StoreError> {
        if !self.blobs.contains(&blob) {
            return Ok(None);
        }
        let p = self.blob_path(blob);
        read_checked(&self.dir, &p, BLOB)?.map(Some).ok_or_else(|| self.damaged(&p, 0))
    }

    fn delete_blob(&mut self, blob: Blob) -> Result<(), StoreError> {
        self.ready()?;
        if !self.blobs.contains(&blob) {
            return Ok(());
        }
        self.remove_file(&self.blob_path(blob))?;
        self.blobs.remove(&blob);
        Ok(())
    }

    fn blobs(&self) -> Vec<Blob> {
        self.blobs.iter().copied().collect()
    }

    fn append(&mut self, log: Log, record: &[u8]) -> Result<(), StoreError> {
        self.ready()?;
        let p = self.log_path(log);
        if !self.logs.contains_key(&log) {
            let l = FileLog::create(&p, VOTES, VOTES_MAX).map_err(|e| self.failed(e))?;
            self.logs.insert(log, DayLog { log: Some(l), cut: 0, damaged: false });
        }
        let entry = self.logs.get_mut(&log).expect("made above");
        let Some(l) = entry.log.as_mut().filter(|_| !entry.damaged) else {
            return Err(damaged(&self.dir, &p, 0));
        };
        #[cfg(test)]
        if let Some(Crash::LogTorn(n)) = self.crash {
            self.crash = None;
            l.append_torn(record, n)?;
            return Err(died());
        }
        match l.append(record) {
            Ok(_) => Ok(()),
            Err(e) => Err(self.failed(e)),
        }
    }

    fn read_log(&self, log: Log) -> Result<LogRead, StoreError> {
        let Some(entry) = self.logs.get(&log) else { return Ok(LogRead::default()) };
        let p = self.log_path(log);
        let l = entry.log.as_ref().filter(|_| !entry.damaged).ok_or_else(|| self.damaged(&p, 0))?;
        let records = l.read_all(VOTES).map_err(|e| file_error(&self.dir, e))?;
        Ok(LogRead { records: records.into_iter().map(|r| r.payload).collect(), cut_bytes: entry.cut })
    }

    fn delete_log(&mut self, log: Log) -> Result<(), StoreError> {
        self.ready()?;
        if !self.logs.contains_key(&log) {
            return Ok(());
        }
        self.remove_file(&self.log_path(log))?;
        self.logs.remove(&log);
        Ok(())
    }

    fn logs(&self) -> Vec<Log> {
        self.logs.keys().copied().collect()
    }
}

impl DiskStore {
    fn blob_path(&self, blob: Blob) -> PathBuf {
        match blob {
            Blob::Holding => self.path("evidence/holding.bin"),
            Blob::Bundle(r) => self.path("evidence/bundles").join(hex(&r)),
            Blob::Release => self.path("forkchoice/release.bin"),
        }
    }

    fn log_path(&self, log: Log) -> PathBuf {
        match log {
            Log::Votes(day) => self.path("evidence/votes").join(format!("{day}.log")),
        }
    }
}
