//! The index's files under `index/`: `blocks.log`, `final.log`,
//! `uptime.log`, `firsts.log` and `extra.log`, each a run of framed
//! records. `firsts.log` holds each settle row's first day
//! (`Settled::first`) apart from its block's record, so `blocks.log` stays
//! as rc.17 wrote and reads it: an index moves between those releases
//! either way without a rebuild, and a block whose rows have no first days
//! (an older release kept it) reads them as unknown. `extra.log` holds the
//! rows a block's record leaves out (`super::extra`: held credits and the
//! wallets bodies name) the same way: a block with no Extra record reads
//! its held rows as unknown, and a release before it reads the index
//! without a rebuild. Open notes such a block when its transactions name
//! accounts (`Index::named_missing`), for the node to read them again
//! from the store (`rebuild::refill_named`).
//!
//! `ratings.log` holds the root of each block this release kept, or read
//! again from the store, that has a rating (`extra::RATED_OPS`), each
//! synced after the block's own record (a refill's, after its extra.log
//! records): those blocks list a rating under the identity it rates
//! (extra.rs). A release before it kept its blocks without such a record,
//! so open finds the highest block with a rating and none, or with no
//! extra.log record left ([`Index::ratings_received_from`]): below it, a
//! rated identity's list can lack ratings it received, until the ratings
//! backfill names them from the store's blocks (backfill.rs). A record stands
//! only for a block already held with its targets named; a crash before
//! one goes down, or a frame that doesn't read, which cuts the log there,
//! leaves blocks read as kept without a record: never a list said whole
//! that isn't.
//!
//! A frame is the record's length (4 bytes, big-endian), the record, then
//! a checksum: the first 8 bytes of keccak256 over the length and the
//! record. Each append writes one frame and syncs it before it returns, so
//! a write that returned survives a crash, and the logs grow in the order
//! the driver writes them: a block's record is durable before the
//! finalization that names it.
//!
//! The per-day turn logs under `days/` are [`super::days`]'s; open makes
//! their folder and reads only the lowest that holds a turn, for where the
//! turns start.
//!
//! **Open** reads each log from the start. A torn last frame, from a crash
//! during its append, is cut away. A frame that fails its checksum or
//! doesn't decode, with a good frame after it, is damage, not a crash: the
//! open fails with [`IndexError::Damaged`] and the caller rebuilds.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use chain_tx::hash::{keccak256_parts, B32};

use super::codec::{self, Record};
use super::{days, Index, IndexBlock, IndexError};

pub const BLOCKS: &str = "blocks.log";
pub const FINAL: &str = "final.log";
pub const UPTIME: &str = "uptime.log";
pub const FIRSTS: &str = "firsts.log";
pub const EXTRA: &str = "extra.log";
pub const RATINGS: &str = "ratings.log";

/// A `ratings.log` record: its kind and version, then the block's root.
/// Its own layout, not a [`Record`]: no release before it reads the log.
const RATED_KIND: u8 = 0x52;
const RATED_VERSION: u8 = 1;

/// `extra.log` is written again from the blocks the index holds once this
/// many of its records belong to none (an Extra a crash left without its
/// block's record, a pruned block's): its compaction at open.
pub const EXTRA_COMPACT_AT: usize = 64;

/// A frame's length prefix and checksum, in bytes.
const LEN: usize = 4;
const CHECK: usize = 8;

/// The most a record may claim to be: well above a block's record, so a
/// damaged length can't ask for memory it doesn't have.
const MOST_RECORD: u32 = 64 << 20;

/// What open repaired.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// Bytes cut from the end of each log, `(log, bytes)`, where a crash
    /// tore its last frame.
    pub cut: Vec<(&'static str, u64)>,
    /// Whether the folder was new.
    pub created: bool,
    /// Whether `firsts.log` had a damaged record (only its first days then
    /// read as unknown), and whether it was written again from every record
    /// that reads, the old file kept as `firsts.log.damaged`. Neither ever
    /// fails the open.
    pub firsts_damaged: bool,
    pub firsts_rewritten: bool,
    /// The same for `extra.log`, and whether open compacted it
    /// ([`EXTRA_COMPACT_AT`]). None ever fails the open.
    pub extra_damaged: bool,
    pub extra_rewritten: bool,
    pub extra_compacted: bool,
}

/// The logs, open for appending.
#[derive(Debug)]
pub struct Files {
    dir: PathBuf,
    blocks: File,
    final_: File,
    uptime: File,
    firsts: File,
    extra: File,
    ratings: File,
    /// How often `sync_extra` made extra.log's appends durable.
    #[cfg(test)]
    pub(super) extra_syncs: u32,
    /// How often `rated` made ratings.log's appends durable.
    #[cfg(test)]
    pub(super) rated_syncs: u32,
    /// A crash in `block` right before its block's record: what each log
    /// holds then.
    #[cfg(test)]
    pub(super) crash_before_block: bool,
}

pub(super) fn frame(record: &[u8]) -> Vec<u8> {
    let len = u32::try_from(record.len()).unwrap_or(u32::MAX).to_be_bytes();
    let check = keccak256_parts(&[&len, record]);
    let mut out = Vec::with_capacity(LEN + record.len() + CHECK);
    out.extend_from_slice(&len);
    out.extend_from_slice(record);
    out.extend_from_slice(&check[..CHECK]);
    out
}

fn check_of(len: &[u8], record: &[u8]) -> B32 {
    keccak256_parts(&[len, record])
}

/// One frame read at `at`: `Ok(Some((record, next)))`, `Ok(None)` when the
/// bytes end there, or the reason the frame is bad.
pub(super) fn read_frame(bytes: &[u8], at: usize) -> Result<Option<(&[u8], usize)>, &'static str> {
    if at == bytes.len() {
        return Ok(None);
    }
    let len_b = bytes.get(at..at + LEN).ok_or("a frame's length cut short")?;
    let len = u32::from_be_bytes([len_b[0], len_b[1], len_b[2], len_b[3]]);
    if len > MOST_RECORD {
        return Err("a frame longer than any record");
    }
    let n = usize::try_from(len).map_err(|_| "a frame longer than this computer can hold")?;
    let rec_end = at + LEN + n;
    let record = bytes.get(at + LEN..rec_end).ok_or("a frame cut short")?;
    let check = bytes.get(rec_end..rec_end + CHECK).ok_or("a frame's checksum cut short")?;
    if check != &check_of(len_b, record)[..CHECK] {
        return Err("a frame that fails its checksum");
    }
    Ok(Some((record, rec_end + CHECK)))
}

/// Whether a good frame starts anywhere after `from`: a bad frame with a
/// good one after it is damage, not a torn tail.
fn good_frame_after(bytes: &[u8], from: usize) -> bool {
    (from + 1..bytes.len()).any(|at| matches!(read_frame(bytes, at), Ok(Some((r, _))) if codec::decode(r).is_ok()))
}

/// A log's records, each handed to `each` in order as it decodes, so a
/// long log never sits in memory as rows. A torn tail is cut away when
/// `repair`, and only passed over otherwise; the bytes cut are returned.
fn replay(
    path: &Path,
    log: &'static str,
    repair: bool,
    mut each: impl FnMut(Record) -> Result<(), IndexError>,
) -> Result<u64, IndexError> {
    let mut bytes = Vec::new();
    match File::open(path) {
        Ok(mut f) => {
            f.read_to_end(&mut bytes)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    }
    let mut at = 0usize;
    loop {
        match read_frame(&bytes, at) {
            Ok(None) => return Ok(0),
            Ok(Some((record, next))) => match codec::decode(record) {
                Ok(r) => {
                    each(r)?;
                    at = next;
                }
                Err(_) => {
                    return Err(IndexError::Damaged { log, offset: at as u64, why: "a record that doesn't decode" })
                }
            },
            Err(why) => {
                if good_frame_after(&bytes, at) {
                    return Err(IndexError::Damaged { log, offset: at as u64, why });
                }
                let cut = (bytes.len() - at) as u64;
                if repair {
                    let f = OpenOptions::new().write(true).open(path)?;
                    f.set_len(at as u64)?;
                    f.sync_all()?;
                }
                return Ok(cut);
            }
        }
    }
}

/// What `read_side` gives: each block's record from a side log
/// (`firsts.log`, `extra.log`), the records of a kind or version this
/// release skips (as their bytes, kept through a rewrite), the bytes of a
/// torn tail to cut, and whether a damaged record was passed over.
pub(super) struct SideRead<T> {
    pub(super) by_root: BTreeMap<B32, T>,
    pub(super) others: Vec<Vec<u8>>,
    pub(super) cut: u64,
    pub(super) damaged: bool,
}

/// What `read_firsts` gives: each block's first days.
pub(super) type FirstsRead = SideRead<Vec<u32>>;

/// The most a `Firsts` record can claim to be: its kind, version, root and
/// count, and a first day for each row a block's record can hold.
const MOST_FIRSTS: usize = 2 + 32 + 4 + 4 * (1 << 20);

/// The least an `Extra` record is: its kind, version, root and part
/// count, a record with no part: the refill's for a block whose
/// transactions name nobody (`Index::refill_named`).
const LEAST_EXTRA: usize = 2 + 32 + 4;

/// A side log's records by block, read whole, for open. It holds rows apart
/// from the blocks' records, so nothing in it fails the open (which would
/// rebuild and lose the rows): a record of a kind or version this release
/// doesn't read is skipped, as a later release's would be; a bad frame or
/// record with a good one after it is passed over to it (`damaged`); a
/// torn tail is its end, and its length is returned for the caller to cut.
/// `kind` is the log's record kind, `size` the lengths one can claim, and
/// `pick` its root and rows.
fn read_side<T>(
    path: &Path,
    kind: u8,
    size: std::ops::RangeInclusive<usize>,
    pick: impl Fn(Record) -> Option<(B32, T)>,
) -> Result<SideRead<T>, IndexError> {
    let mut out = SideRead { by_root: BTreeMap::new(), others: Vec::new(), cut: 0, damaged: false };
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    // A record's rows; `Ok(None)` for a kind or version to skip.
    let rows_of = |r: &[u8]| -> Result<Option<(B32, T)>, codec::Bad> {
        if r.get(..2) != Some(&[kind, codec::VERSION][..]) {
            return if r.len() >= 2 { Ok(None) } else { Err(codec::Bad("a record cut short")) };
        }
        pick(codec::decode(r)?).map(Some).ok_or(codec::Bad("not this log's kind"))
    };
    // Past damage, the next good frame is one of this release's records:
    // its claimed length and its kind and version are checked before its
    // checksum, so the search never hashes a length read from mid-record.
    let starts_one = |at: usize| {
        let Some(h) = bytes.get(at..at + 6) else { return false };
        let len = u32::from_be_bytes([h[0], h[1], h[2], h[3]]);
        usize::try_from(len).is_ok_and(|n| size.contains(&n)) && h[4..6] == [kind, codec::VERSION]
    };
    let good_after = |from: usize| {
        (from + 1..bytes.len()).find(|&at| {
            starts_one(at) && matches!(read_frame(&bytes, at), Ok(Some((r, _))) if matches!(rows_of(r), Ok(Some(_))))
        })
    };
    let mut at = 0usize;
    loop {
        let bad = match read_frame(&bytes, at) {
            Ok(None) => return Ok(out),
            Ok(Some((r, next))) => match rows_of(r) {
                Ok(f) => {
                    match f {
                        Some((root, f)) => {
                            out.by_root.entry(root).or_insert(f);
                        }
                        None => out.others.push(r.to_vec()),
                    }
                    at = next;
                    continue;
                }
                Err(_) => at,
            },
            Err(_) => at,
        };
        match good_after(bad) {
            Some(next) => {
                out.damaged = true;
                at = next;
            }
            None => {
                out.cut = (bytes.len() - bad) as u64;
                return Ok(out);
            }
        }
    }
}

/// `firsts.log`'s first days by block, read whole, for open ([`read_side`]).
pub(super) fn read_firsts(path: &Path) -> Result<FirstsRead, IndexError> {
    read_side(path, codec::KIND_FIRSTS, 2 + 32 + 4..=MOST_FIRSTS, |r| match r {
        Record::Firsts { root, firsts } => Some((root, firsts)),
        _ => None,
    })
}

/// `extra.log`'s rows by block, read whole, for open ([`read_side`]).
pub(super) fn read_extra(path: &Path) -> Result<SideRead<super::extra::BlockExtra>, IndexError> {
    read_side(path, codec::KIND_EXTRA, LEAST_EXTRA..=MOST_RECORD as usize, |r| match r {
        Record::Extra { root, extra } => Some((root, extra)),
        _ => None,
    })
}

fn rated_record(root: &B32) -> Vec<u8> {
    let mut r = Vec::with_capacity(2 + 32);
    r.extend_from_slice(&[RATED_KIND, RATED_VERSION]);
    r.extend_from_slice(root);
    r
}

/// The roots `ratings.log` at `path` records, none when it isn't there,
/// and the bytes after its first frame that doesn't read, for the caller
/// to cut: a torn tail or damage alike, since a block whose record is cut
/// away reads as kept without one, which only says less is listed. A
/// record of another kind or version, a later release's, is passed over.
pub(super) fn read_rated(path: &Path) -> Result<(BTreeSet<B32>, u64), IndexError> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok((BTreeSet::new(), 0)),
        Err(e) => return Err(e.into()),
    };
    let mut roots = BTreeSet::new();
    let mut at = 0;
    while let Ok(Some((r, next))) = read_frame(&bytes, at) {
        if let [RATED_KIND, RATED_VERSION, root @ ..] = r {
            if let Ok(root) = B32::try_from(root) {
                roots.insert(root);
            }
        }
        at = next;
    }
    Ok((roots, (bytes.len() - at) as u64))
}

/// A side log written again from `records` and a later release's records
/// (`others`, unchanged): a new file, synced, then moved over the old one,
/// so a crash leaves one or the other whole. The old file is kept beside it
/// when `keep_old`, as `<name>.damaged`, or the first free
/// `<name>.damaged.<n>` ([`damaged_path`]).
fn rewrite_side(
    dir: &Path,
    name: &str,
    records: impl Iterator<Item = Record>,
    others: &[Vec<u8>],
    keep_old: bool,
) -> std::io::Result<()> {
    let path = dir.join(name);
    let fresh = dir.join(format!("{name}.new"));
    {
        let mut f = File::create(&fresh)?;
        for r in records {
            f.write_all(&frame(&codec::encode(&r)))?;
        }
        for r in others {
            f.write_all(&frame(r))?;
        }
        f.sync_all()?;
    }
    if keep_old {
        std::fs::copy(&path, damaged_path(dir, name))?;
    }
    std::fs::rename(&fresh, &path)?;
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Where a damaged side log's old bytes go: `<name>.damaged`, or, when an
/// earlier damage's copy is there, the first free `<name>.damaged.<n>`, so
/// a second damage never overwrites the first's.
fn damaged_path(dir: &Path, name: &str) -> PathBuf {
    let first = dir.join(format!("{name}.damaged"));
    if !first.exists() {
        return first;
    }
    (1u32..10_000).map(|n| dir.join(format!("{name}.damaged.{n}"))).find(|p| !p.exists()).unwrap_or(first)
}

/// `firsts.log` written again from what read, the old file kept beside it
/// as `firsts.log.damaged` ([`rewrite_side`]).
fn rewrite_firsts(dir: &Path, read: &FirstsRead) -> std::io::Result<()> {
    let records = read.by_root.iter().map(|(root, days)| Record::Firsts { root: *root, firsts: days.clone() });
    rewrite_side(dir, FIRSTS, records, &read.others, true)
}

fn file_len(path: &Path) -> Result<u64, IndexError> {
    Ok(std::fs::metadata(path)?.len())
}

fn other_kind(log: &'static str) -> IndexError {
    IndexError::Damaged { log, offset: 0, why: "a record of another log's kind" }
}

/// The running intervals `dir`'s uptime log holds, read without repairing
/// it, when it replays clean: what a rebuild keeps of the old index.
pub fn uptime_of(dir: &Path) -> Result<Vec<(u64, u64)>, IndexError> {
    let mut runs = Vec::new();
    replay(&dir.join(UPTIME), UPTIME, false, |r| match r {
        Record::Ran { from_ms, to_ms } => {
            runs.push((from_ms, to_ms));
            Ok(())
        }
        _ => Err(other_kind(UPTIME)),
    })?;
    Ok(runs)
}

fn append_file(dir: &Path, name: &str) -> Result<File, IndexError> {
    let mut f = OpenOptions::new().create(true).append(true).read(true).open(dir.join(name))?;
    f.seek(SeekFrom::End(0))?;
    Ok(f)
}

/// Makes the folder durable: a new file's name survives a crash only once
/// its folder is synced, which Windows can't open for syncing.
fn sync_dir(dir: &Path) -> Result<(), IndexError> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

impl Files {
    /// The logs under `dir`, each open for appending at its end, made if
    /// missing.
    pub(super) fn open(dir: &Path) -> Result<Files, IndexError> {
        Ok(Files {
            dir: dir.to_path_buf(),
            blocks: append_file(dir, BLOCKS)?,
            final_: append_file(dir, FINAL)?,
            uptime: append_file(dir, UPTIME)?,
            firsts: append_file(dir, FIRSTS)?,
            extra: append_file(dir, EXTRA)?,
            ratings: append_file(dir, RATINGS)?,
            #[cfg(test)]
            extra_syncs: 0,
            #[cfg(test)]
            rated_syncs: 0,
            #[cfg(test)]
            crash_before_block: false,
        })
    }

    fn append(file: &mut File, record: &Record) -> Result<(), IndexError> {
        file.write_all(&frame(&codec::encode(record)))?;
        file.sync_data()?;
        Ok(())
    }

    /// A block's record, after its settle rows' first days when it has
    /// rows and its extra rows when it has any: a crash between them leaves
    /// rows of a block the index doesn't hold, which open passes over. Then
    /// its root in ratings.log when it has a rating, so a record stands
    /// only for a block the index holds with its ratings' targets named: a
    /// crash before it leaves a held block with a rating and no record,
    /// which says only that more may be missing than is.
    pub(super) fn block(&mut self, b: &IndexBlock) -> Result<(), IndexError> {
        if !b.settled.is_empty() {
            // A row from execution always has its first day.
            let firsts = b.settled.iter().map(|s| s.first.unwrap_or(s.cycle)).collect();
            Files::append(&mut self.firsts, &Record::Firsts { root: b.root, firsts })?;
        }
        if !b.extra.is_empty() {
            Files::append(
                &mut self.extra,
                &Record::Extra { root: b.root, extra: super::extra::BlockExtra::clone(&b.extra) },
            )?;
        }
        #[cfg(test)]
        {
            if self.crash_before_block {
                return Err(std::io::Error::other("a crash before the block's record").into());
            }
        }
        Files::append(&mut self.blocks, &Record::Block(Box::new(b.clone())))?;
        if super::holds_rating(b) {
            self.rated(&[b.root])?;
        }
        Ok(())
    }

    /// A block's extra rows written again whole, after its block's record:
    /// the accounts its bodies name read again from the store
    /// (`Index::refill_named`). Written also when it has no rows, so the
    /// next open finds the block's record and doesn't read it again. Not
    /// synced: the refill syncs once at its end (`sync_extra`), and a crash
    /// before that leaves a torn tail, which the next open cuts and whose
    /// block it reads again.
    pub(super) fn extra(&mut self, root: &B32, x: &super::extra::BlockExtra) -> Result<(), IndexError> {
        let r = Record::Extra { root: *root, extra: x.clone() };
        self.extra.write_all(&frame(&codec::encode(&r)))?;
        Ok(())
    }

    /// That blocks `roots`, each with a rating, name the identity each of
    /// their ratings rates: their ratings.log records, one sync for all.
    pub(super) fn rated(&mut self, roots: &[B32]) -> Result<(), IndexError> {
        for root in roots {
            self.ratings.write_all(&frame(&rated_record(root)))?;
        }
        self.ratings.sync_data()?;
        #[cfg(test)]
        {
            self.rated_syncs += 1;
        }
        Ok(())
    }

    /// Makes extra.log's appends durable: once, at a refill's end.
    pub(super) fn sync_extra(&mut self) -> Result<(), IndexError> {
        self.extra.sync_data()?;
        #[cfg(test)]
        {
            self.extra_syncs += 1;
        }
        Ok(())
    }

    pub(super) fn finalized(&mut self, finalized: &[B32], pruned: &[B32], at_ms: u64) -> Result<(), IndexError> {
        let r = Record::Final { finalized: finalized.to_vec(), pruned: pruned.to_vec(), at_ms };
        Files::append(&mut self.final_, &r)
    }

    pub(super) fn ran(&mut self, from_ms: u64, to_ms: u64) -> Result<(), IndexError> {
        Files::append(&mut self.uptime, &Record::Ran { from_ms, to_ms })
    }

    /// The folder the logs are in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

impl Index {
    /// Opens the index under `dir`, made if missing: replays the logs and
    /// cuts a torn last frame. A damaged log fails the open
    /// ([`IndexError::Damaged`]); the caller rebuilds.
    pub fn open(dir: &Path) -> Result<(Index, Opened), IndexError> {
        let created = !dir.exists();
        std::fs::create_dir_all(dir)?;
        if created {
            if let Some(parent) = dir.parent() {
                sync_dir(parent)?;
            }
        }
        let mut opened = Opened { created, ..Opened::default() };
        let mut index = Index::in_memory();
        // The finalizations first, so each block streams in and a final
        // one with no rows leaves memory at once.
        let (mut fin, mut gone) = (BTreeMap::new(), BTreeSet::new());
        let cut = replay(&dir.join(FINAL), FINAL, true, |r| match r {
            Record::Final { finalized, pruned, at_ms } => {
                fin.extend(finalized.into_iter().map(|r| (r, at_ms)));
                gone.extend(pruned);
                Ok(())
            }
            _ => Err(other_kind(FINAL)),
        })?;
        if cut > 0 {
            opened.cut.push((FINAL, cut));
        }
        // The settle rows' first days, before the blocks they belong to.
        // A list that doesn't match its block's rows is passed over: the
        // rows read as first day unknown, never with another's days.
        let firsts_path = dir.join(FIRSTS);
        let read = read_firsts(&firsts_path)?;
        if read.damaged {
            // A rewrite that fails (a full disk) leaves the damaged log as
            // it is: the first days read stay for this run, and the next
            // open passes over the damage again. It never fails the open.
            opened.firsts_rewritten = rewrite_firsts(dir, &read).is_ok();
            opened.firsts_damaged = true;
        } else if read.cut > 0 {
            OpenOptions::new().write(true).open(&firsts_path)?.set_len(file_len(&firsts_path)? - read.cut)?;
            opened.cut.push((FIRSTS, read.cut));
        }
        let mut firsts = read.by_root;
        // The extra rows, the same way: damage passed over and rewritten,
        // a torn tail cut, never a failed open.
        let extra_path = dir.join(EXTRA);
        let extra_read = read_extra(&extra_path)?;
        if extra_read.damaged {
            let records = extra_read.by_root.iter().map(|(root, x)| Record::Extra { root: *root, extra: x.clone() });
            opened.extra_rewritten = rewrite_side(dir, EXTRA, records, &extra_read.others, true).is_ok();
            opened.extra_damaged = true;
        } else if extra_read.cut > 0 {
            OpenOptions::new().write(true).open(&extra_path)?.set_len(file_len(&extra_path)? - extra_read.cut)?;
            opened.cut.push((EXTRA, extra_read.cut));
        }
        let mut extras = extra_read.by_root;
        let mut seen = BTreeSet::new();
        let cut = replay(&dir.join(BLOCKS), BLOCKS, true, |r| match r {
            Record::Block(mut b) => {
                let root = b.root;
                if !gone.contains(&root) && seen.insert(root) {
                    if let Some(f) = firsts.remove(&root).filter(|f| f.len() == b.settled.len()) {
                        for (s, first) in b.settled.iter_mut().zip(f) {
                            s.first = Some(first);
                        }
                    }
                    match extras.remove(&root) {
                        Some(x) => b.extra = x.into(),
                        // No record, so no accounts its bodies name: noted
                        // for the store's bytes (rebuild::refill_named).
                        None if b.txs.iter().any(|t| super::extra::NAMED_OPS.contains(&t.op_type)) => {
                            index.named_unread.insert(root);
                        }
                        None => {}
                    }
                    index.insert(*b);
                    if let Some(at_ms) = fin.get(&root) {
                        index.apply_final(&[root], &[], *at_ms);
                    }
                }
                Ok(())
            }
            _ => Err(other_kind(BLOCKS)),
        })?;
        if cut > 0 {
            opened.cut.push((BLOCKS, cut));
        }
        // What's left of extra.log belongs to no block the index holds: a
        // pruned block's, or one a crash left before its block's record.
        // Past EXTRA_COMPACT_AT of them, the log is written again from the
        // blocks the index holds (a final block without rows has no reads,
        // so its extra goes too). A block with a transaction of NAMED_OPS
        // keeps its record, an empty one too, so open doesn't note it again,
        // but a block this open noted (no record: Index::named_missing) gets
        // none: its refill appends its record after the compacted ones, and
        // open reads a block's first record, so an empty one here would hide
        // the refill's.
        if extras.len() >= EXTRA_COMPACT_AT {
            let records = index.extra_records();
            opened.extra_compacted = rewrite_side(dir, EXTRA, records.into_iter(), &extra_read.others, false).is_ok();
        }
        // Where a rated identity's list is whole from: above the highest
        // block with a rating that ratings.log doesn't record, which a
        // release before it kept (the module's doc), or whose extra.log
        // record is gone (noted for the refill), whatever ratings.log
        // says. The rows open just read give it; no block's bytes are
        // read. The refill sets it again for the blocks it fills.
        let ratings_path = dir.join(RATINGS);
        let (rated, cut) = read_rated(&ratings_path)?;
        if cut > 0 {
            OpenOptions::new().write(true).open(&ratings_path)?.set_len(file_len(&ratings_path)? - cut)?;
            opened.cut.push((RATINGS, cut));
        }
        index.ratings_unrecorded = index
            .blocks
            .values()
            .filter(|b| super::holds_rating(b))
            .filter(|b| !rated.contains(&b.root) || index.named_unread.contains(&b.root))
            .map(|b| b.root)
            .collect();
        index.ratings_from = index.unrecorded_from();
        let cut = replay(&dir.join(UPTIME), UPTIME, true, |r| match r {
            Record::Ran { from_ms, to_ms } => {
                index.add_run(from_ms, to_ms);
                Ok(())
            }
            _ => Err(other_kind(UPTIME)),
        })?;
        if cut > 0 {
            opened.cut.push((UPTIME, cut));
        }
        index.files = Some(Files::open(dir)?);
        index.days = days::Logs::open(&dir.join(days::DIR))?;
        // Where the turns start: the lowest day whose log holds one, read
        // once here; open reads no other day log.
        for d in index.days.days() {
            let log = index.days.source(d).load().unwrap_or_default();
            if let Some(h) = log.turns.iter().map(|t| t.height).min() {
                index.turns_from = Some((d, h));
                break;
            }
        }
        sync_dir(dir)?;
        Ok((index, opened))
    }

    /// extra.log's records as the blocks the index holds give them, for a
    /// rewrite of the log (open's compaction, the ratings backfill): each
    /// block with extra rows, and each with a transaction of `NAMED_OPS`,
    /// an empty record too, so open doesn't note it again. A block open
    /// noted with no record (`named_unread`) gets none: its refill appends
    /// its record after these, and open reads a block's first record, so an
    /// empty one here would hide the refill's.
    pub(super) fn extra_records(&self) -> Vec<Record> {
        let names = |b: &&IndexBlock| b.txs.iter().any(|t| super::extra::NAMED_OPS.contains(&t.op_type));
        let noted = |b: &&IndexBlock| self.named_unread.contains(&b.root);
        self.blocks
            .values()
            .filter(|b| !b.extra.is_empty() || (names(b) && !noted(b)))
            .map(|b| Record::Extra { root: b.root, extra: super::extra::BlockExtra::clone(&b.extra) })
            .collect()
    }
}

/// extra.log written again from `records`, then a later release's records
/// (`others`, unchanged, as they came): `extra.log.new` written and
/// synced, then moved over extra.log so that the move is on disk when this
/// returns (`keys::replace_file_durably`). A crash leaves one file or the
/// other whole. The caller has closed every handle on extra.log: one left
/// open would go on writing the old file, and Windows may refuse the move.
pub(super) fn replace_extra(dir: &Path, records: &[Record], others: &[Vec<u8>]) -> std::io::Result<()> {
    let fresh = dir.join(format!("{EXTRA}.new"));
    {
        let mut f = File::create(&fresh)?;
        for r in records {
            f.write_all(&frame(&codec::encode(r)))?;
        }
        for r in others {
            f.write_all(&frame(r))?;
        }
        f.sync_all()?;
    }
    keys::replace_file_durably(&fresh, &dir.join(EXTRA), dir)
}

#[cfg(test)]
pub(super) fn frame_for_test(record: &[u8]) -> Vec<u8> {
    frame(record)
}
