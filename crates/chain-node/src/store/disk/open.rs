//! Open, in two passes. The check reads the folder and changes nothing: it
//! takes the index into memory as it streams it, checks each day's segment
//! by the module doc's rules, reads the lists, certificates and fork
//! choice's files, and notes each repair a crash calls for. Only once the
//! whole folder has passed does open make those repairs: folders made, the
//! temporary files of unfinished writes removed, torn tails cut, the
//! index's missing entries appended or a rebuilt index moved into place,
//! and marks files no write names removed. So a failed open leaves the
//! folder as it found it, the damage it reports still there to see.
//! chain-state's FileStore, opened first since the finalized block comes
//! from its height, cuts its own torn tail as its doc says, and only that.
//!
//! Memory: the index is read a record at a time and each entry is held as
//! it is decoded, so open holds what the store keeps after, plus one
//! unsealed day's segment at a time. A rebuild writes its index to a
//! temporary file as it goes.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use chain_block::frame::Beside;
use chain_state::store::FileStore;
use chain_tx::hash::{keccak256, B32};

use super::codec::{self, Entry, Seg};
use super::{
    entry_end, entry_of, file_error, read_checked, rel, seal_holds, tail_seal, unhex, DayLog, DiskStore, Held, Seal,
    CERT, FINAL, FOLDERS, INDEX, INDEX_MAX, MARKS, ROSTER, SAVED, SEGMENT, SEGMENT_MAX, VOTES, VOTES_MAX,
};
use crate::store::file::{self, FileError, Lock, Log as FileLog, LogWriter, Tail, LOG_HEADER};
use crate::store::{Blob, Finalized, Log, StoreError};

/// The repairs the check found, made once the whole folder has passed.
#[derive(Default)]
struct Repairs {
    /// Folders to make.
    folders: Vec<PathBuf>,
    /// Temporary files of unfinished writes and deletes.
    tmp: Vec<PathBuf>,
    /// Each day's segment that takes appends, its torn tail cut: what the
    /// resume needs, no record.
    segments: Vec<(u32, PathBuf, Tail)>,
    /// Each vote log, its torn tail cut.
    votes: Vec<(Log, PathBuf, Tail)>,
    index: Option<IndexRepair>,
    /// Files a crash left that nothing names: marks files fork choice's
    /// file doesn't name, and retired markers of TDH days with no log.
    stale: Vec<PathBuf>,
}

enum IndexRepair {
    /// The index as read, its torn tail cut, then the entries it lacks.
    Keep { read: Tail, append: Vec<Entry> },
    /// A new index, written to a temporary file as the segments were read.
    Rebuilt(LogWriter),
}

/// What the index holds of one day.
#[derive(Default)]
struct IndexDay {
    seal: Option<Seal>,
    /// Where its last entry's record ends.
    reach: u64,
    /// Its entries' offsets and roots.
    entries: Vec<(u64, B32)>,
}

/// The names in `dir` that `parse` reads, with what it read; none for a
/// folder that isn't there.
fn names<T>(dir: &Path, parse: impl Fn(&str) -> Option<T>) -> io::Result<Vec<(T, PathBuf)>> {
    match fs::read_dir(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
        Ok(rd) => {
            let mut out = Vec::new();
            for e in rd {
                let p = e?.path();
                if let Some(t) = p.file_name().and_then(|n| n.to_str()).and_then(&parse) {
                    out.push((t, p));
                }
            }
            Ok(out)
        }
    }
}

impl DiskStore {
    /// Opens the store in `dir`, making it when new: takes `node.lock`, then
    /// checks the folder and, once it passes, repairs it, as the module doc
    /// of `open` says.
    pub fn open(dir: &Path) -> Result<DiskStore, StoreError> {
        file::make_dir(dir)?;
        let lock = Lock::take(&dir.join("node.lock")).map_err(|e| file_error(dir, e))?;
        let state = FileStore::open(&dir.join("state"))?;
        let mut s = DiskStore::empty(dir, lock, state);
        if s.state.cut_bytes() > 0 {
            s.opened.cut.push(("state".into(), s.state.cut_bytes()));
        }
        let mut repairs = Repairs::default();
        s.check(&mut repairs)?;
        s.repair(repairs)?;
        Ok(s)
    }

    // ------------------------------------------------------------ check

    /// The first pass: everything read and checked, nothing changed.
    fn check(&mut self, r: &mut Repairs) -> Result<(), StoreError> {
        for sub in std::iter::once("").chain(FOLDERS) {
            let d = self.dir.join(sub);
            if !d.is_dir() {
                r.folders.push(d);
                continue;
            }
            for e in fs::read_dir(&d)? {
                let p = e?.path();
                if p.is_file() && p.extension().and_then(|x| x.to_str()) == Some(file::TMP_EXTENSION) {
                    r.tmp.push(p);
                }
            }
        }
        let ap = self.path("anchor.bin");
        self.anchor = read_checked(&self.dir, &ap, super::ANCHOR)?
            .map(|b| codec::anchor_of(&b).ok_or_else(|| self.damaged(&ap, 0)))
            .transpose()?;
        let finalized_beside = self.check_finalized_intent()?;
        let besides = self.check_blocks(r)?;
        self.check_finalized_held()?;
        self.keep_besides(besides, finalized_beside);
        self.check_lists(r)?;
        self.check_certs()?;
        self.check_saved(r)?;
        self.check_evidence(r)?;
        Ok(())
    }

    /// `finalized.bin` against the state store's height: the finalized
    /// block, and its Beside.
    fn check_finalized_intent(&mut self) -> Result<Option<Beside>, StoreError> {
        let p = self.path("finalized.bin");
        let intent = read_checked(&self.dir, &p, FINAL)?
            .map(|b| codec::intent_of(&b).ok_or_else(|| self.damaged(&p, 0)))
            .transpose()?;
        let (finalized, beside) = match (intent, self.state.height()) {
            (None, None) => (None, None),
            (Some(i), None) if i.height == 0 => (None, None),
            (Some(i), Some(h)) if h == i.height => (Some(Finalized { height: h, root: i.root }), Some(i.beside)),
            (Some(i), Some(h)) if i.height.checked_sub(1) == Some(h) && i.parent_beside.is_some() => {
                (Some(Finalized { height: h, root: i.parent }), i.parent_beside)
            }
            _ => return Err(self.damaged(&p, 0)),
        };
        self.finalized = finalized;
        Ok(beside)
    }

    /// The finalized block is a valid block the store holds, at its height.
    fn check_finalized_held(&self) -> Result<(), StoreError> {
        if let Some(f) = self.finalized {
            match self.held.get(&f.root) {
                Some(Held::Valid(slim)) if slim.height == f.height => {}
                _ => return Err(self.damaged(&self.path("finalized.bin"), 0)),
            }
        }
        Ok(())
    }

    /// The index, streamed into memory, then each day's segment. Returns the
    /// Besides of the records an unsealed day's full read gave.
    fn check_blocks(&mut self, r: &mut Repairs) -> Result<BTreeMap<(u64, B32), Beside>, StoreError> {
        let mut seg_days = BTreeSet::new();
        for (day, _) in names(&self.path("blocks"), |n| n.strip_suffix(".seg")?.parse::<u32>().ok())? {
            seg_days.insert(day);
        }
        let index_path = self.path("blocks/index.log");
        // An index lost, or cut inside its header, beside segments: every
        // entry is gone, so it is rebuilt from them.
        let lost = fs::metadata(&index_path).map_or(true, |m| m.len() < LOG_HEADER as u64);
        if lost && !seg_days.is_empty() {
            return self.check_rebuild(r, &seg_days);
        }
        let mut days: BTreeMap<u32, IndexDay> = BTreeMap::new();
        let mut bad = false;
        let read = match FileLog::stream(&index_path, INDEX, INDEX_MAX, |_, payload| {
            let Some(e) = Entry::decode(payload) else {
                bad = true;
                return false;
            };
            let d = days.entry(e.day()).or_default();
            match e {
                Entry::Seal { len, hash, .. } => d.seal = Some((len, hash)),
                Entry::Valid { offset, info, .. } => d.entries.push((offset, info.root)),
                Entry::Invalid { offset, record, .. } => d.entries.push((offset, record.root)),
            }
            if !matches!(e, Entry::Seal { .. }) {
                d.reach = d.reach.max(entry_end(&e));
            }
            if self.hold(e).is_err() {
                bad = true;
                return false;
            }
            true
        }) {
            Ok(read) => read,
            Err(FileError::Header { .. }) => return self.check_rebuild(r, &seg_days),
            Err(e) => return Err(file_error(&self.dir, e)),
        };
        if bad || read.damage.is_some() {
            return self.check_rebuild(r, &seg_days);
        }
        let mut besides = BTreeMap::new();
        let mut append = Vec::new();
        let all: BTreeSet<u32> = seg_days.iter().copied().chain(days.keys().copied()).collect();
        for day in all {
            let ix = days.remove(&day).unwrap_or_default();
            let path = self.seg_path(day);
            match ix.seal {
                Some(seal) => self.check_sealed(day, &path, seal, &ix, seg_days.contains(&day), &mut append)?,
                // The index names blocks of a day with no segment: they
                // are lost, and the day is not sealed.
                None if !seg_days.contains(&day) => return Err(self.damaged(&path, 0)),
                None => self.check_unsealed(day, &path, &ix, r, &mut append, &mut besides)?,
            }
        }
        r.index = Some(IndexRepair::Keep { read: read.tail(), append });
        Ok(besides)
    }

    /// A day the index holds sealed: checked by its seal.
    fn check_sealed(
        &mut self,
        day: u32,
        path: &Path,
        seal: Seal,
        ix: &IndexDay,
        exists: bool,
        append: &mut Vec<Entry>,
    ) -> Result<(), StoreError> {
        let seg = if exists { FileLog::open_header(path, SEGMENT, SEGMENT_MAX).ok() } else { None };
        let holds = seg.as_ref().is_some_and(|s| seal_holds(s, seal));
        // The entries' records end where the seal starts: the header's end
        // for a day with no block.
        if holds && ix.reach.max(LOG_HEADER as u64) == seal.0 {
            self.days.insert(day, super::Day { seg, seal: Some(seal), damaged: false });
            return Ok(());
        }
        if !holds {
            // The seal doesn't hold: the day's file was cut, grown or lost
            // after it was sealed. Its entries stay for `known`, and none of
            // its blocks is served.
            self.opened.damaged_days.push(day);
            self.days.insert(day, super::Day { seg, seal: Some(seal), damaged: true });
            return Ok(());
        }
        // The index lost appends of this day: read the segment again, its
        // damage listed, not fatal, as for any sealed day.
        let (seg, recs, damage) =
            FileLog::open_lenient(path, SEGMENT, SEGMENT_MAX).map_err(|e| file_error(&self.dir, e))?;
        let mut damaged = damage.is_some();
        for (i, rec) in recs.iter().enumerate() {
            match Seg::decode(&rec.payload) {
                Some(Seg::Seal { .. }) if i + 1 == recs.len() => {}
                Some(s @ (Seg::Valid { .. } | Seg::Invalid(_))) => {
                    let e = entry_of(&s, rec.offset, rec.end()).expect("not a seal");
                    if e.day() != day {
                        damaged = true;
                        break;
                    }
                    if !ix.entries.contains(&(rec.offset, entry_root(&e))) {
                        append.push(e.clone());
                    }
                    self.hold(e)?;
                }
                // A record that doesn't decode, or a seal before others.
                _ => {
                    damaged = true;
                    break;
                }
            }
        }
        if damaged {
            self.opened.damaged_days.push(day);
        }
        self.days.insert(day, super::Day { seg: Some(seg), seal: Some(seal), damaged });
        Ok(())
    }

    /// A day not sealed by the index: read in full, nothing cut yet. Every
    /// entry the index holds of it must be a record of the segment, since an
    /// index entry is written after its record: one there isn't, a torn tail
    /// included, is damage, and the open fails with the bytes as they are.
    fn check_unsealed(
        &mut self,
        day: u32,
        path: &Path,
        ix: &IndexDay,
        r: &mut Repairs,
        append: &mut Vec<Entry>,
        besides: &mut BTreeMap<(u64, B32), Beside>,
    ) -> Result<(), StoreError> {
        // Streamed, one record at a time: a stall's unsealed days are
        // never in memory whole.
        let floor = self.finalized.map_or(0, |f| f.height);
        let mut seal: Option<(u64, B32, u64)> = None;
        let mut found = BTreeMap::new();
        let mut bad = None;
        let read = FileLog::stream(path, SEGMENT, SEGMENT_MAX, |offset, payload| {
            let s = match Seg::decode(payload) {
                // A record after a seal: the seal was not the last.
                Some(s) if seal.is_none() => s,
                _ => {
                    bad = Some(seal.map_or(offset, |(_, _, at)| at));
                    return false;
                }
            };
            if let Seg::Seal { len, hash } = s {
                seal = Some((len, hash, offset));
                return true;
            }
            let e = entry_of(&s, offset, offset + FileLog::framed_len(payload.len())).expect("not a seal");
            if e.day() != day {
                bad = Some(offset);
                return false;
            }
            if let Seg::Valid { record, .. } = s {
                if record.height >= floor {
                    besides.insert((record.height, record.root), record.beside);
                }
            }
            found.insert(offset, e);
            true
        })
        .map_err(|e| file_error(&self.dir, e))?;
        if let Some(at) = bad.or(read.damage) {
            return Err(self.damaged(path, at));
        }
        // A seal written by a crash before its index entry: the last
        // record, over the bytes before it.
        let seal = match seal {
            Some((len, hash, at)) => {
                if len != at || keccak256(&fs::read(path)?[..len as usize]) != hash {
                    return Err(self.damaged(path, at));
                }
                Some((len, hash))
            }
            None => None,
        };
        for &(offset, root) in &ix.entries {
            match found.get(&offset) {
                Some(e) if entry_root(e) == root => {}
                _ => return Err(self.damaged(path, offset)),
            }
        }
        for e in found.into_values() {
            if !ix.entries.contains(&(entry_offset(&e), entry_root(&e))) {
                append.push(e.clone());
            }
            self.hold(e)?;
        }
        if read.torn() > 0 {
            self.opened.cut.push((rel(&self.dir, path), read.torn()));
        }
        match seal {
            Some((len, hash)) => {
                append.push(Entry::Seal { day, len, hash });
                let seg = FileLog::open_header(path, SEGMENT, SEGMENT_MAX).map_err(|e| file_error(&self.dir, e))?;
                self.days.insert(day, super::Day { seg: Some(seg), seal, damaged: false });
            }
            None => {
                self.days.insert(day, super::Day { seg: None, seal: None, damaged: false });
                r.segments.push((day, path.to_path_buf(), read.tail()));
            }
        }
        Ok(())
    }

    /// A new index from every segment, for one lost or damaged, written to a
    /// temporary file as each day is read. The index's entries already
    /// held are dropped first.
    fn check_rebuild(
        &mut self,
        r: &mut Repairs,
        seg_days: &BTreeSet<u32>,
    ) -> Result<BTreeMap<(u64, B32), Beside>, StoreError> {
        self.held.clear();
        self.by_slot.clear();
        self.day_slots.clear();
        let mut w =
            LogWriter::new(&self.path("blocks/index.log"), INDEX, INDEX_MAX).map_err(|e| file_error(&self.dir, e))?;
        let mut besides = BTreeMap::new();
        for &day in seg_days {
            let path = self.seg_path(day);
            let tail = tail_seal(&path);
            let read = FileLog::read(&path, SEGMENT, SEGMENT_MAX).map_err(|e| file_error(&self.dir, e))?;
            // A day without a good seal last is checked as an unsealed day,
            // its damage fatal. One with its seal and damage elsewhere is a
            // sealed day's fault, listed. A lost index beside a sealed day
            // whose seal is damaged too can't tell the two apart, and fails.
            if tail.is_none() {
                if let Some(at) = read.damage {
                    return Err(self.damaged(&path, at));
                }
            }
            let mut damaged = read.damage.is_some();
            let mut seal = None;
            for (i, rec) in read.records.iter().enumerate() {
                match Seg::decode(&rec.payload) {
                    Some(Seg::Seal { len, hash }) if i + 1 == read.records.len() => seal = Some((len, hash)),
                    Some(s @ (Seg::Valid { .. } | Seg::Invalid(_))) => {
                        let e = entry_of(&s, rec.offset, rec.end()).expect("not a seal");
                        if e.day() != day && tail.is_none() {
                            return Err(self.damaged(&path, rec.offset));
                        }
                        if e.day() != day {
                            damaged = true;
                            break;
                        }
                        if let Seg::Valid { record, .. } = s {
                            if tail.is_none() {
                                besides.insert((record.height, record.root), record.beside);
                            }
                        }
                        w.push(&e.encode()).map_err(|e| file_error(&self.dir, e))?;
                        self.hold(e)?;
                    }
                    _ if tail.is_some() => {
                        damaged = true;
                        break;
                    }
                    _ => return Err(self.damaged(&path, rec.offset)),
                }
            }
            let seal = seal.or(tail);
            if let Some((len, hash)) = seal {
                w.push(&Entry::Seal { day, len, hash }.encode()).map_err(|e| file_error(&self.dir, e))?;
            }
            if damaged {
                self.opened.damaged_days.push(day);
            }
            if seal.is_some() {
                let seg = FileLog::open_header(&path, SEGMENT, SEGMENT_MAX).ok();
                self.days.insert(day, super::Day { seg, seal, damaged });
            } else {
                if read.torn() > 0 {
                    self.opened.cut.push((rel(&self.dir, &path), read.torn()));
                }
                self.days.insert(day, super::Day { seg: None, seal: None, damaged: false });
                r.segments.push((day, path, read.tail()));
            }
        }
        r.index = Some(IndexRepair::Rebuilt(w));
        Ok(besides)
    }

    /// Beside in memory for the finalized block and every block at or above
    /// its height: those an unsealed day's read gave, and the finalized
    /// block's own read from its record when its day is sealed.
    fn keep_besides(&mut self, mut besides: BTreeMap<(u64, B32), Beside>, finalized: Option<Beside>) {
        let floor = self.finalized.map_or(0, |f| f.height);
        self.besides = besides.split_off(&(floor, [0; 32]));
        // The finalized block's from the intent, whatever its record holds.
        if let (Some(f), Some(b)) = (self.finalized, finalized) {
            self.besides.insert((f.height, f.root), b);
        }
    }

    fn check_lists(&mut self, r: &mut Repairs) -> Result<(), StoreError> {
        for ((day, root), p) in names(&self.path("lists/roster"), super::parse_list_name)? {
            let b = read_checked(&self.dir, &p, ROSTER)?.ok_or_else(|| self.damaged(&p, 0))?;
            let list = codec::roster_of(&b).ok_or_else(|| self.damaged(&p, 0))?;
            self.tops.note(day, &root, &list);
            self.rosters.insert((day, root), list);
        }
        // A retired day's log is never read here; every other day's is
        // read whole.
        let dir = self.path("lists/tdh");
        let mut markers: BTreeMap<(u32, B32), PathBuf> =
            names(&dir, |n| super::parse_list_name(n.strip_suffix(".retired")?))?.into_iter().collect();
        for (key, p) in names(&dir, |n| super::parse_list_name(n.strip_suffix(".log")?))? {
            if markers.remove(&key).is_some() {
                self.retired.insert(key);
            } else {
                let lists = super::tdh_log_lists(&self.dir, &p)?;
                self.tdh.insert(key, lists);
            }
        }
        r.stale.extend(markers.into_values());
        // Anything else but a temporary file is a file the store doesn't
        // name: said, not read.
        let other = |n: &str| {
            let known = [".log", ".retired", ".tmp"].iter().any(|x| n.ends_with(x));
            (!known).then_some(())
        };
        for (_, p) in names(&dir, other)? {
            self.opened.ignored.push(rel(&self.dir, &p));
        }
        Ok(())
    }

    fn check_certs(&mut self) -> Result<(), StoreError> {
        for (epoch, p) in names(&self.path("certs"), |n| n.strip_suffix(".ce")?.parse::<u64>().ok())? {
            let b = read_checked(&self.dir, &p, CERT)?.ok_or_else(|| self.damaged(&p, 0))?;
            self.certs.insert(epoch, b);
        }
        Ok(())
    }

    fn check_saved(&mut self, r: &mut Repairs) -> Result<(), StoreError> {
        let p = self.path("forkchoice/saved.bin");
        if let Some(b) = read_checked(&self.dir, &p, SAVED)? {
            let (mut saved, hash) = codec::saved_of(&b).ok_or_else(|| self.damaged(&p, 0))?;
            if let Some(h) = hash {
                let mp = self.marks_path(&h);
                let mb = read_checked(&self.dir, &mp, MARKS)?.ok_or_else(|| self.damaged(&mp, 0))?;
                if keccak256(&mb) != h {
                    return Err(self.damaged(&mp, 0));
                }
                saved.marks = Some(codec::marks_of(&mb).ok_or_else(|| self.damaged(&mp, 0))?);
            }
            self.saved = Some(saved);
            self.marks_hash = hash;
        }
        // A marks file that saved.bin doesn't name is one a crash left
        // before its saved.bin, or one a write superseded.
        let keep = self.marks_hash.map(|h| self.marks_path(&h));
        for (_, p) in names(&self.path("forkchoice"), |n| n.strip_prefix("marks-")?.strip_suffix(".bin").map(|_| ()))? {
            if Some(&p) != keep.as_ref() {
                r.stale.push(p);
            }
        }
        Ok(())
    }

    fn check_evidence(&mut self, r: &mut Repairs) -> Result<(), StoreError> {
        if self.path("evidence/holding.bin").is_file() {
            self.blobs.insert(Blob::Holding);
        }
        if self.path("forkchoice/release.bin").is_file() {
            self.blobs.insert(Blob::Release);
        }
        for (root, _) in names(&self.path("evidence/bundles"), unhex)? {
            self.blobs.insert(Blob::Bundle(root));
        }
        for (day, p) in names(&self.path("evidence/votes"), |n| n.strip_suffix(".log")?.parse::<u32>().ok())? {
            let log = Log::Votes(day);
            // Streamed: open keeps none of a log's records.
            match FileLog::stream(&p, VOTES, VOTES_MAX, |_, _| true) {
                Ok(read) if read.damage.is_none() => {
                    if read.torn() > 0 {
                        self.opened.cut.push((rel(&self.dir, &p), read.torn()));
                    }
                    self.logs.insert(log, DayLog { log: None, cut: read.torn(), damaged: false });
                    r.votes.push((log, p, read.tail()));
                }
                Ok(_) | Err(FileError::Header { .. }) => {
                    self.opened.damaged_logs.push(log);
                    self.logs.insert(log, DayLog { log: None, cut: 0, damaged: true });
                }
                Err(e) => return Err(file_error(&self.dir, e)),
            }
        }
        Ok(())
    }

    // ----------------------------------------------------------- repair

    /// The second pass: the repairs the check found.
    fn repair(&mut self, r: Repairs) -> Result<(), StoreError> {
        for d in r.folders {
            file::make_dir(&d)?;
        }
        for p in r.tmp {
            fs::remove_file(&p)?;
            self.opened.removed.push(rel(&self.dir, &p));
        }
        for p in r.stale {
            fs::remove_file(&p)?;
            self.opened.removed.push(rel(&self.dir, &p));
        }
        for (day, path, read) in r.segments {
            let seg = FileLog::resume(&path, SEGMENT, SEGMENT_MAX, &read).map_err(|e| file_error(&self.dir, e))?;
            if let Some(d) = self.days.get_mut(&day) {
                d.seg = Some(seg);
            }
        }
        for (log, path, read) in r.votes {
            let l = FileLog::resume(&path, VOTES, VOTES_MAX, &read).map_err(|e| file_error(&self.dir, e))?;
            if let Some(d) = self.logs.get_mut(&log) {
                d.log = Some(l);
            }
        }
        match r.index {
            Some(IndexRepair::Keep { read, append }) => {
                let path = self.path("blocks/index.log");
                if read.end < read.len {
                    self.opened.cut.push(("blocks/index.log".into(), read.len - read.end));
                }
                self.index =
                    Some(FileLog::resume(&path, INDEX, INDEX_MAX, &read).map_err(|e| file_error(&self.dir, e))?);
                for e in append {
                    self.index_append(&e);
                }
            }
            Some(IndexRepair::Rebuilt(w)) => {
                self.index = Some(w.finish().map_err(|e| file_error(&self.dir, e))?);
                self.opened.index_rebuilt = true;
            }
            None => {}
        }
        Ok(())
    }
}

fn entry_root(e: &Entry) -> B32 {
    match e {
        Entry::Valid { info, .. } => info.root,
        Entry::Invalid { record, .. } => record.root,
        Entry::Seal { .. } => [0; 32],
    }
}

fn entry_offset(e: &Entry) -> u64 {
    match e {
        Entry::Valid { offset, .. } | Entry::Invalid { offset, .. } => *offset,
        Entry::Seal { len, .. } => *len,
    }
}
