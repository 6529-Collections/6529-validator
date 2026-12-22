//! State on disk: a snapshot and a log of block diffs, in one directory.
//!
//! The store keeps one state, normally the last finalized one. A block not
//! yet final keeps its diff, not a copy of the state: it runs on a
//! `BlockOverlay` over the stored state, as `state` describes, and once
//! final goes in with `commit_prepared`, its trees already built by
//! `prepare`, or with `commit` from its diff alone.
//!
//! Files come in generations `g`:
//! - `state-g.snap`: the state at one height, every key and value in key
//!   order, then keccak-256 of everything before it. Generation 0 has no
//!   snapshot: its state starts empty.
//! - `state-g.log`: block diffs after that height. A header, `6529LOG1 ||
//!   salt || keccak256(6529LOG1 || salt)`, then records appended one at a
//!   time: `marker || uint32 length || record || keccak256(salt ||
//!   record)`, the record being `uint64 height || uint32 count || (bytes
//!   key, optional<bytes> value) ...` and at most 64 MiB. The salt is
//!   random per log, so bytes a transaction carries can never pass for a
//!   record; the marker, 8 bytes derived from it, lets open find record
//!   starts in a damaged log without hashing at every byte.
//!
//! A commit appends its record and syncs the file before it returns; if the
//! append fails, the log is cut back to where it was, and if even that
//! fails the store refuses further commits. On open, a log that ends in a
//! record cut short, failing its hash, or zeros (a crash in the middle of
//! an append) is cut back to its last good record, and `cut_bytes` says how
//! much went. A bad record with a good one anywhere after it is damage:
//! open fails rather than drop records.
//!
//! `compact` writes generation `g + 1`'s snapshot under its own name, syncs
//! it, creates its log, syncs the directory where the system allows it,
//! and only then deletes generation `g`. If any step fails, generation
//! `g + 1` is removed again (or, failing that, the store refuses further
//! commits), so later commits never go to a log open would pass over. Open
//! uses the newest snapshot that passes its hash and removes every other
//! generation's files. A newest snapshot that fails its hash is a
//! compaction cut short only while its log holds no record; with records,
//! it is damage, and open fails. Nothing is renamed.
//!
//! One process holds the directory at a time: `LOCK` is locked while the
//! store is open.

use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use chain_tx::hash::{keccak256, keccak256_parts, B32};
use chain_tx::schema::Reader;

use crate::state::{check_entry, Diff, Prepared, State, StateError, StateWrite};

const SNAP_MAGIC: &[u8; 10] = b"6529STATE1";
const LOG_MAGIC: &[u8; 8] = b"6529LOG1";
/// Magic, salt and the header's own hash.
const LOG_HEADER: usize = 8 + 32 + 32;
/// The largest record: far above any block's diff (a 1 MiB block of
/// 4,096-byte values writes a few MiB).
const MAX_RECORD: usize = 64 << 20;

/// The 8 bytes before each record: derived from the log's salt.
fn marker(salt: &B32) -> [u8; 8] {
    keccak256_parts(&[salt, b"6529.StateLogRecord"])[..8].try_into().expect("8 bytes")
}

/// Why the store could not open or write.
#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// The newest snapshot fails its hash, and either its log holds
    /// records or no older generation passes.
    BadSnapshot,
    /// The log's header, or a record with good ones after it, fails its
    /// hash or doesn't decode.
    DamagedLog {
        offset: u64,
    },
    /// A commit's height is not above the last one.
    HeightOrder {
        last: u64,
        got: u64,
    },
    /// An earlier write failed and could not be undone.
    Poisoned,
    /// Another process has the directory open.
    Locked,
    State(StateError),
}

impl From<io::Error> for StoreError {
    fn from(e: io::Error) -> StoreError {
        StoreError::Io(e)
    }
}

impl core::fmt::Display for StoreError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            StoreError::Io(e) => write!(f, "state store: {e}"),
            StoreError::BadSnapshot => f.write_str("state snapshot fails its check"),
            StoreError::DamagedLog { offset } => write!(f, "state log damaged at byte {offset}"),
            StoreError::HeightOrder { last, got } => write!(f, "state commit at height {got} after {last}"),
            StoreError::Poisoned => f.write_str("state log could not be repaired after a failed write"),
            StoreError::Locked => f.write_str("state store is open in another process"),
            StoreError::State(e) => write!(f, "state store: {e}"),
        }
    }
}

impl std::error::Error for StoreError {}

/// A state kept in a directory.
pub struct FileStore {
    dir: PathBuf,
    generation: u64,
    state: State,
    /// The height of the last state applied, when there is one.
    height: Option<u64>,
    log: File,
    salt: B32,
    log_len: u64,
    cut: u64,
    poisoned: bool,
    _lock: File,
    #[cfg(test)]
    fault: Option<Fault>,
}

/// A failure the tests inject at a named step; outside tests `check` never
/// fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))]
enum Fault {
    /// The append writes half its record, then fails.
    Append,
    /// The append fails and so does cutting the log back.
    AppendAndUndo,
    /// Compaction fails after the next snapshot is written.
    CompactLog,
    /// Compaction fails, and so does removing the next generation.
    CompactAndUndo,
}

fn snap_name(g: u64) -> String {
    format!("state-{g:016}.snap")
}

fn log_name(g: u64) -> String {
    format!("state-{g:016}.log")
}

/// The generations that have a snapshot, newest first.
fn generations(dir: &Path) -> io::Result<Vec<u64>> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let name = e?.file_name();
        let Some(name) = name.to_str() else { continue };
        if let Some(g) = name.strip_prefix("state-").and_then(|r| r.strip_suffix(".snap")) {
            if let Ok(g) = g.parse::<u64>() {
                out.push(g);
            }
        }
    }
    out.sort_unstable_by(|a, b| b.cmp(a));
    Ok(out)
}

/// Makes a directory's entries durable where the system allows it.
fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    {
        // NTFS journals directory changes in order; the standard library
        // can't open a directory handle to flush on Windows.
        let _ = dir;
    }
    Ok(())
}

/// A fresh log salt: 256 bits from the standard library's randomly keyed
/// hasher (OS randomness), mixed with the time and the process.
fn new_salt() -> B32 {
    let mut seed = Vec::with_capacity(64);
    for i in 0..4u64 {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(i);
        seed.extend_from_slice(&h.finish().to_be_bytes());
    }
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    seed.extend_from_slice(&nanos.to_be_bytes());
    seed.extend_from_slice(&std::process::id().to_be_bytes());
    keccak256(&seed)
}

fn log_header(salt: &B32) -> Vec<u8> {
    let mut h = Vec::with_capacity(LOG_HEADER);
    h.extend_from_slice(LOG_MAGIC);
    h.extend_from_slice(salt);
    h.extend_from_slice(&keccak256_parts(&[LOG_MAGIC, salt]));
    h
}

/// Creates (or replaces) a log holding only a fresh header, durably, and
/// opens it for appending.
fn create_log(path: &Path) -> io::Result<(File, B32)> {
    let salt = new_salt();
    let mut f = OpenOptions::new().create(true).write(true).truncate(true).open(path)?;
    f.write_all(&log_header(&salt))?;
    f.sync_all()?;
    drop(f);
    Ok((OpenOptions::new().append(true).open(path)?, salt))
}

/// A log's salt, or why its header doesn't pass; `Ok(None)` for a header
/// cut short, which no record can follow.
fn read_header(log: &[u8]) -> Result<Option<B32>, StoreError> {
    if log.len() < LOG_HEADER {
        return Ok(None);
    }
    let salt: B32 = log[8..40].try_into().expect("32 bytes");
    if &log[..8] != LOG_MAGIC || keccak256_parts(&[LOG_MAGIC, &salt]) != log[40..72] {
        return Err(StoreError::DamagedLog { offset: 0 });
    }
    Ok(Some(salt))
}

impl FileStore {
    /// Opens the store in `dir`, creating it empty if new.
    pub fn open(dir: &Path) -> Result<FileStore, StoreError> {
        fs::create_dir_all(dir)?;
        let lock = OpenOptions::new().create(true).truncate(false).write(true).open(dir.join("LOCK"))?;
        lock.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => StoreError::Locked,
            fs::TryLockError::Error(e) => StoreError::Io(e),
        })?;
        let gens = generations(dir)?;
        let mut start = None;
        for &g in &gens {
            // One that can't be read is a problem to report, not to step
            // over. One that fails its hash is a compaction cut short only
            // while its log holds no record yet.
            let bytes = fs::read(dir.join(snap_name(g)))?;
            if let Ok((s, h)) = decode_snapshot(&bytes) {
                start = Some((g, s, Some(h)));
                break;
            }
            let log_len = fs::metadata(dir.join(log_name(g))).map(|m| m.len()).unwrap_or(0);
            if log_len > LOG_HEADER as u64 {
                return Err(StoreError::BadSnapshot);
            }
        }
        // With no snapshot that passes, generation 0 is the start if its log
        // is still there (a crash in the first compaction) or nothing was
        // ever compacted.
        let (generation, mut state, mut height) = match start {
            Some(x) => x,
            None if gens.is_empty() || dir.join(log_name(0)).exists() => (0, State::new(), None),
            None => return Err(StoreError::BadSnapshot),
        };
        let log_path = dir.join(log_name(generation));
        let mut bytes = Vec::new();
        match File::open(&log_path) {
            Ok(mut f) => {
                f.read_to_end(&mut bytes)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let (log, salt, at, cut) = match read_header(&bytes)? {
            // No log, or its header cut short: a new one.
            None => {
                let (log, salt) = create_log(&log_path)?;
                (log, salt, LOG_HEADER, bytes.len() as u64)
            }
            Some(salt) => {
                let mut at = LOG_HEADER;
                while at < bytes.len() {
                    match next_record(&bytes, at, &salt) {
                        Some((record, next)) => {
                            let (h, diff) =
                                decode_record(record).ok_or(StoreError::DamagedLog { offset: at as u64 })?;
                            // Heights only rise inside one generation's log:
                            // anything else is damage.
                            if height.is_some_and(|last| h <= last) {
                                return Err(StoreError::DamagedLog { offset: at as u64 });
                            }
                            state.apply(&diff).map_err(StoreError::State)?;
                            height = Some(h);
                            at = next;
                        }
                        // A tail with no good record in it is an append the
                        // crash interrupted, which never returned success:
                        // cut it. A good record anywhere after it means
                        // damage, which cutting would turn into lost commits.
                        None if is_torn_tail(&bytes, at, &salt) => break,
                        None => return Err(StoreError::DamagedLog { offset: at as u64 }),
                    }
                }
                if at < bytes.len() {
                    // An append-only handle can't change the length on
                    // Windows; a write handle can.
                    let f = OpenOptions::new().write(true).open(&log_path)?;
                    f.set_len(at as u64)?;
                    f.sync_all()?;
                }
                let log = OpenOptions::new().append(true).open(&log_path)?;
                (log, salt, at, (bytes.len() - at) as u64)
            }
        };
        // Every other generation's files: older ones a crash left before
        // their deletion, newer ones a cut-short compaction left. A file
        // that can't go now (another program holds it) goes next time.
        for e in fs::read_dir(dir)? {
            let name = e?.file_name();
            let Some(name) = name.to_str() else { continue };
            let mine = name == snap_name(generation) || name == log_name(generation);
            if name.starts_with("state-") && !mine && (name.ends_with(".snap") || name.ends_with(".log")) {
                let _ = fs::remove_file(dir.join(name));
            }
        }
        sync_dir(dir)?;
        Ok(FileStore {
            dir: dir.to_path_buf(),
            generation,
            state,
            height,
            log,
            salt,
            log_len: at as u64,
            cut,
            poisoned: false,
            _lock: lock,
            #[cfg(test)]
            fault: None,
        })
    }

    pub fn state(&self) -> &State {
        &self.state
    }

    /// The height of the stored state; `None` before the first commit.
    pub fn height(&self) -> Option<u64> {
        self.height
    }

    /// Bytes of a torn last record that open cut off: a block whose commit
    /// never returned success, which the caller may want to log.
    pub fn cut_bytes(&self) -> u64 {
        self.cut
    }

    /// Applies a block's diff at `height`, writing it to the log first.
    pub fn commit(&mut self, height: u64, diff: &Diff) -> Result<(), StoreError> {
        self.ready(height)?;
        // Applying to a full state can fail only on a key or value these
        // checks refuse; check them all before anything is written.
        for (k, v) in diff {
            check_entry(k, v.as_deref()).map_err(StoreError::State)?;
        }
        self.append_record(height, diff)?;
        self.state.apply(diff).map_err(StoreError::State)?;
        self.height = Some(height);
        Ok(())
    }

    /// Commits a block prepared over the stored state (`BlockOverlay::
    /// prepare`) at `height`, writing its diff to the log first: its trees
    /// replace the state's, so nothing is hashed again, and the key index
    /// takes its keys in place. A block prepared over any other state,
    /// even one with the same roots, is refused (`StateError::Stale`)
    /// before anything is written.
    pub fn commit_prepared(&mut self, height: u64, p: Prepared) -> Result<(), StoreError> {
        self.ready(height)?;
        if !self.state.is_base_of(&p) {
            return Err(StoreError::State(StateError::Stale));
        }
        // `prepare` checked every key and value.
        self.append_record(height, p.diff())?;
        self.state.commit(p).map_err(StoreError::State)?;
        self.height = Some(height);
        Ok(())
    }

    /// Whether a commit at `height` may go ahead: the store is not
    /// stopped, and heights rise.
    fn ready(&self, height: u64) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        if let Some(last) = self.height.filter(|&last| height <= last) {
            return Err(StoreError::HeightOrder { last, got: height });
        }
        Ok(())
    }

    /// Appends a block's record to the log and syncs it; on a failure the
    /// log is cut back, or the store stops.
    fn append_record(&mut self, height: u64, diff: &Diff) -> Result<(), StoreError> {
        let record = encode_record(height, diff);
        if record.len() > MAX_RECORD {
            return Err(StoreError::State(StateError::TooLarge));
        }
        let mut framed = Vec::with_capacity(record.len() + 44);
        framed.extend_from_slice(&marker(&self.salt));
        framed.extend_from_slice(&(record.len() as u32).to_be_bytes());
        framed.extend_from_slice(&record);
        framed.extend_from_slice(&keccak256_parts(&[&self.salt, &record]));
        if let Err(e) = self.append(&framed) {
            // Cut the log back, so the next record doesn't follow a broken
            // one; if that fails too, refuse to go on.
            let undone = self.check(Fault::AppendAndUndo).and_then(|_| {
                OpenOptions::new()
                    .write(true)
                    .open(self.dir.join(log_name(self.generation)))
                    .and_then(|f| f.set_len(self.log_len).and_then(|_| f.sync_all()))
            });
            if undone.is_err() {
                self.poisoned = true;
            }
            return Err(e.into());
        }
        self.log_len += framed.len() as u64;
        Ok(())
    }

    /// Writes the whole state as the next generation's snapshot, starts its
    /// log, and deletes the previous generation.
    pub fn compact(&mut self) -> Result<(), StoreError> {
        if self.poisoned {
            return Err(StoreError::Poisoned);
        }
        let Some(height) = self.height else { return Ok(()) };
        let next = self.generation + 1;
        let bytes = encode_snapshot(&self.state, height)?;
        let (log, salt) = match self.start_generation(next, &bytes) {
            Ok(x) => x,
            Err(e) => {
                // Remove generation `next`, or open would prefer it and pass
                // over every later commit in the current log.
                let undone = self.check(Fault::CompactAndUndo).and_then(|_| {
                    for name in [snap_name(next), log_name(next)] {
                        match fs::remove_file(self.dir.join(name)) {
                            Ok(()) => {}
                            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                            Err(e) => return Err(e),
                        }
                    }
                    sync_dir(&self.dir)
                });
                if undone.is_err() {
                    self.poisoned = true;
                }
                return Err(e.into());
            }
        };
        let old = self.generation;
        self.generation = next;
        self.log = log;
        self.salt = salt;
        self.log_len = LOG_HEADER as u64;
        // The old generation is superseded; a file that can't go now goes
        // at the next open.
        for name in [snap_name(old), log_name(old)] {
            let _ = fs::remove_file(self.dir.join(name));
        }
        let _ = sync_dir(&self.dir);
        Ok(())
    }

    /// Writes generation `g`'s snapshot and log, durably, and opens the log
    /// for appending.
    fn start_generation(&self, g: u64, snapshot: &[u8]) -> io::Result<(File, B32)> {
        {
            let mut f = OpenOptions::new().write(true).create(true).truncate(true).open(self.dir.join(snap_name(g)))?;
            f.write_all(snapshot)?;
            f.sync_all()?;
        }
        self.check(Fault::CompactLog)?;
        self.check(Fault::CompactAndUndo)?;
        let log = create_log(&self.dir.join(log_name(g)))?;
        sync_dir(&self.dir)?;
        Ok(log)
    }

    /// Appends one framed record and syncs it.
    fn append(&mut self, framed: &[u8]) -> io::Result<()> {
        #[cfg(test)]
        if matches!(self.fault, Some(Fault::Append | Fault::AppendAndUndo)) {
            self.log.write_all(&framed[..framed.len() / 2])?;
            return Err(io::Error::other("injected"));
        }
        self.log.write_all(framed)?;
        self.log.sync_all()
    }

    /// Fails when the tests injected `f`.
    #[allow(unused_variables)]
    fn check(&self, f: Fault) -> io::Result<()> {
        #[cfg(test)]
        if self.fault == Some(f) {
            return Err(io::Error::other("injected"));
        }
        Ok(())
    }
}

fn put_bytes(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

fn encode_record(height: u64, diff: &Diff) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&(diff.len() as u32).to_be_bytes());
    for (k, v) in diff {
        put_bytes(&mut out, k);
        match v {
            None => out.push(0),
            Some(v) => {
                out.push(1);
                put_bytes(&mut out, v);
            }
        }
    }
    out
}

fn decode_record(b: &[u8]) -> Option<(u64, Diff)> {
    let mut r = Reader::new(b);
    let height = r.u64().ok()?;
    let n = r.u32().ok()?;
    let mut diff = Diff::new();
    for _ in 0..n {
        let len = r.u32().ok()? as usize;
        let k = r.take(len).ok()?.to_vec();
        let v = match r.u8().ok()? {
            0 => None,
            1 => {
                let len = r.u32().ok()? as usize;
                Some(r.take(len).ok()?.to_vec())
            }
            _ => return None,
        };
        diff.insert(k, v);
    }
    r.finish().ok()?;
    Some((height, diff))
}

/// The checked record framed at `at`, and where the next starts.
fn next_record<'a>(log: &'a [u8], at: usize, salt: &B32) -> Option<(&'a [u8], usize)> {
    if log.get(at..at.checked_add(8)?)? != marker(salt) {
        return None;
    }
    let len = u32::from_be_bytes(log.get(at + 8..at + 12)?.try_into().ok()?) as usize;
    if len > MAX_RECORD {
        return None;
    }
    let end = at.checked_add(12)?.checked_add(len)?.checked_add(32)?;
    let body = log.get(at + 12..at + 12 + len)?;
    let sum = log.get(at + 12 + len..end)?;
    (keccak256_parts(&[salt, body]) == sum).then_some((body, end))
}

/// Whether the bytes from `at` hold no good record: all zeros, or no
/// record that checks starting at any later marker. Only offsets holding
/// the marker are hashed, so this costs one pass over the tail.
fn is_torn_tail(log: &[u8], at: usize, salt: &B32) -> bool {
    if log[at..].iter().all(|&b| b == 0) {
        return true;
    }
    let m = marker(salt);
    !log[at + 1..].windows(8).enumerate().any(|(i, w)| w == m && next_record(log, at + 1 + i, salt).is_some())
}

fn encode_snapshot(state: &State, height: u64) -> Result<Vec<u8>, StoreError> {
    let entries = state.entries().map_err(StoreError::State)?;
    let mut out = Vec::new();
    out.extend_from_slice(SNAP_MAGIC);
    out.extend_from_slice(&height.to_be_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_be_bytes());
    for (k, v) in &entries {
        put_bytes(&mut out, k);
        put_bytes(&mut out, v);
    }
    let sum = keccak256(&out);
    out.extend_from_slice(&sum);
    Ok(out)
}

fn decode_snapshot(bytes: &[u8]) -> Result<(State, u64), StoreError> {
    if bytes.len() < SNAP_MAGIC.len() + 16 + 32 {
        return Err(StoreError::BadSnapshot);
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    if keccak256(body) != sum || &body[..SNAP_MAGIC.len()] != SNAP_MAGIC {
        return Err(StoreError::BadSnapshot);
    }
    let mut r = Reader::new(&body[SNAP_MAGIC.len()..]);
    let bad = |_| StoreError::BadSnapshot;
    let height = r.u64().map_err(bad)?;
    let n = r.u64().map_err(bad)?;
    let mut state = State::new();
    for _ in 0..n {
        let len = r.u32().map_err(bad)? as usize;
        let k = r.take(len).map_err(bad)?.to_vec();
        let len = r.u32().map_err(bad)? as usize;
        let v = r.take(len).map_err(bad)?.to_vec();
        state.set(&k, v).map_err(StoreError::State)?;
    }
    r.finish().map_err(bad)?;
    Ok((state, height))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;
    use crate::state::StateView;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chain-state-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    fn diff(i: u8) -> Diff {
        let mut d = Diff::new();
        d.insert(keys::randao_mix(i as u64), Some([&[0x0C, 0x11, 0, 1][..], &[i; 8]].concat()));
        d.insert(keys::principal(&[i; 32]), Some([&[0x01, 0x01, 0, 1][..], &[i; 4]].concat()));
        if i > 0 {
            d.insert(keys::principal(&[i - 1; 32]), None);
        }
        d
    }

    fn log_of(d: &Path, g: u64) -> PathBuf {
        d.join(log_name(g))
    }

    #[test]
    fn reopen_replays_and_compacts() {
        let d = dir("replay");
        let mut s = FileStore::open(&d).unwrap();
        for i in 1..=5u8 {
            s.commit(i as u64, &diff(i)).unwrap();
        }
        let roots = s.state().roots();
        drop(s);
        let mut s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots(), s.cut_bytes()), (Some(5), roots, 0));
        s.compact().unwrap();
        assert!(!log_of(&d, 0).exists() && d.join(snap_name(1)).exists());
        s.commit(6, &diff(6)).unwrap();
        let roots6 = s.state().roots();
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(6), roots6));
        assert_eq!(s.state().get(&keys::principal(&[6; 32])).unwrap(), Some(vec![0x01, 0x01, 0, 1, 6, 6, 6, 6]));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_failed_append_is_undone_and_later_commits_survive() {
        let d = dir("append-undo");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        s.fault = Some(Fault::Append);
        assert!(matches!(s.commit(2, &diff(2)), Err(StoreError::Io(_))));
        s.fault = None;
        assert_eq!(s.height(), Some(1), "a failed commit changes nothing");
        s.commit(2, &diff(2)).unwrap();
        s.commit(3, &diff(3)).unwrap();
        let roots = s.state().roots();
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(3), roots));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn an_append_that_cannot_be_undone_stops_the_store() {
        let d = dir("poisoned");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        s.fault = Some(Fault::AppendAndUndo);
        assert!(s.commit(2, &diff(2)).is_err());
        s.fault = None;
        assert!(matches!(s.commit(2, &diff(2)), Err(StoreError::Poisoned)));
        assert!(matches!(s.compact(), Err(StoreError::Poisoned)));
        drop(s);
        // Reopening sees the half record as a torn tail, cuts it, goes on.
        let mut s = FileStore::open(&d).unwrap();
        assert_eq!(s.height(), Some(1));
        assert!(s.cut_bytes() > 0);
        s.commit(2, &diff(2)).unwrap();
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_failed_compaction_leaves_later_commits_reachable() {
        let d = dir("compact-fail");
        let mut s = FileStore::open(&d).unwrap();
        for i in 1..=3u8 {
            s.commit(i as u64, &diff(i)).unwrap();
        }
        s.fault = Some(Fault::CompactLog);
        assert!(s.compact().is_err());
        s.fault = None;
        assert!(!d.join(snap_name(1)).exists(), "the next generation is removed");
        s.commit(4, &diff(4)).unwrap();
        s.commit(5, &diff(5)).unwrap();
        let roots = s.state().roots();
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(5), roots));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_compaction_that_cannot_be_undone_stops_the_store() {
        let d = dir("compact-poisoned");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        s.fault = Some(Fault::CompactAndUndo);
        assert!(s.compact().is_err());
        s.fault = None;
        assert!(matches!(s.commit(2, &diff(2)), Err(StoreError::Poisoned)));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_crash_inside_compaction_keeps_a_whole_generation() {
        // The next snapshot was written but cut short before its hash, with
        // no log yet: open falls back to the current generation.
        let d = dir("compact-crash");
        let mut s = FileStore::open(&d).unwrap();
        for i in 1..=3u8 {
            s.commit(i as u64, &diff(i)).unwrap();
        }
        s.compact().unwrap();
        s.commit(4, &diff(4)).unwrap();
        let roots4 = s.state().roots();
        let bytes = encode_snapshot(s.state(), 4).unwrap();
        drop(s);
        fs::write(d.join(snap_name(2)), &bytes[..bytes.len() - 5]).unwrap();
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(4), roots4));
        drop(s);
        assert!(!d.join(snap_name(2)).exists(), "open removes the cut-short generation");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_crash_after_compaction_before_the_old_generation_went() {
        // Both generations complete on disk: the newer one wins and the
        // older one is removed.
        let d = dir("both");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        let old_log = fs::read(log_of(&d, 0)).unwrap();
        s.compact().unwrap();
        s.commit(2, &diff(2)).unwrap();
        let roots2 = s.state().roots();
        drop(s);
        fs::write(log_of(&d, 0), &old_log).unwrap();
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(2), roots2));
        drop(s);
        assert!(!log_of(&d, 0).exists());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_damaged_snapshot_whose_log_has_commits_is_refused() {
        let d = dir("damaged-snap");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        let old_log = fs::read(log_of(&d, 0)).unwrap();
        s.compact().unwrap();
        s.commit(2, &diff(2)).unwrap();
        drop(s);
        // An older generation is still there; the newer snapshot is damaged
        // after commits went to its log. Falling back would lose height 2.
        fs::write(log_of(&d, 0), &old_log).unwrap();
        let snap = d.join(snap_name(1));
        let mut b = fs::read(&snap).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        fs::write(&snap, &b).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::BadSnapshot)));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_torn_last_record_is_cut_off() {
        let d = dir("torn");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        s.commit(2, &diff(2)).unwrap();
        let roots2 = s.state().roots();
        s.commit(3, &diff(3)).unwrap();
        drop(s);
        let log = log_of(&d, 0);
        let len = fs::metadata(&log).unwrap().len();
        OpenOptions::new().write(true).open(&log).unwrap().set_len(len - 10).unwrap();
        let mut s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(2), roots2));
        s.commit(3, &diff(3)).unwrap();
        drop(s);
        assert_eq!(FileStore::open(&d).unwrap().height(), Some(3));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn bytes_inside_a_value_never_pass_for_a_record() {
        // A value carries what an unsalted log would take for a record of
        // length zero: four zero bytes and keccak of nothing. A crash cuts
        // that block's append; open must still see a torn tail.
        let d = dir("embedded");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        let roots1 = s.state().roots();
        let mut fake = vec![0u8; 4];
        fake.extend_from_slice(&keccak256(b""));
        let mut d2 = Diff::new();
        d2.insert(keys::principal(&[77; 32]), Some([&[0x01, 0x01, 0, 1][..], &fake.repeat(3)].concat()));
        s.commit(2, &d2).unwrap();
        drop(s);
        let log = log_of(&d, 0);
        let len = fs::metadata(&log).unwrap().len();
        OpenOptions::new().write(true).open(&log).unwrap().set_len(len - 33).unwrap();
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(1), roots1));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn damage_before_good_records_is_refused_not_cut() {
        let d = dir("damage");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        s.commit(2, &diff(2)).unwrap();
        drop(s);
        let log = log_of(&d, 0);
        let mut b = fs::read(&log).unwrap();
        b[LOG_HEADER + 10] ^= 1; // inside the first record
        fs::write(&log, &b).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::DamagedLog { offset }) if offset == LOG_HEADER as u64));
        assert_eq!(fs::read(&log).unwrap(), b, "nothing was cut");
        // The header's salt damaged: refused too, never read as all torn.
        let mut h = fs::read(&log).unwrap();
        h[LOG_HEADER + 10] ^= 1;
        h[20] ^= 1;
        fs::write(&log, &h).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::DamagedLog { offset: 0 })));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_zero_filled_tail_is_torn_and_a_bad_length_with_records_after_is_damage() {
        let d = dir("tails");
        let mut s = FileStore::open(&d).unwrap();
        for i in 1..=4u8 {
            s.commit(i as u64, &diff(i)).unwrap();
        }
        let roots = s.state().roots();
        drop(s);
        let log = log_of(&d, 0);
        let good = fs::read(&log).unwrap();
        // The system extended the file but never wrote the data.
        let mut zeros = good.clone();
        zeros.extend([0u8; 120]);
        fs::write(&log, &zeros).unwrap();
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots(), s.cut_bytes()), (Some(4), roots, 120));
        drop(s);
        assert_eq!(fs::read(&log).unwrap(), good, "the zeros are cut");
        // The first record's length damaged: three good records follow it.
        let mut bad_len = good.clone();
        bad_len[LOG_HEADER + 8] ^= 0x80;
        fs::write(&log, &bad_len).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::DamagedLog { offset }) if offset == LOG_HEADER as u64));
        assert_eq!(fs::read(&log).unwrap(), bad_len, "nothing is cut");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_prepared_block_commits_as_its_diff_and_survives_a_reopen() {
        use crate::state::{BlockOverlay, StateWrite};
        let d = dir("prepared");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        // The same block two ways: from its diff, and prepared.
        let mut plain = s.state().copy_full();
        plain.apply(&diff(2)).unwrap();
        let mut o = BlockOverlay::new(s.state());
        for (k, v) in diff(2) {
            match v {
                Some(v) => o.set(&k, v).unwrap(),
                None => o.delete(&k).unwrap(),
            }
        }
        let p = o.prepare().unwrap();
        assert_eq!(p.roots(), plain.roots());
        s.commit_prepared(2, p).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(2), plain.roots()));
        assert_eq!(s.state().entries().unwrap(), plain.entries().unwrap(), "the index took the block's keys");
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(2), plain.roots()));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_block_prepared_over_another_state_is_refused_before_the_log() {
        use crate::state::BlockOverlay;
        let d = dir("prepared-stale");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        // Prepared over the stored state, then a commit moves the state on.
        let p = BlockOverlay::new(s.state()).prepare().unwrap();
        s.commit(2, &diff(2)).unwrap();
        let len = fs::metadata(log_of(&d, 0)).unwrap().len();
        assert!(matches!(s.commit_prepared(3, p), Err(StoreError::State(StateError::Stale))));
        // Prepared over a copy with the same roots but other trees.
        let mut copy = State::new();
        copy.apply(&s.state().entries().unwrap().into_iter().map(|(k, v)| (k, Some(v))).collect()).unwrap();
        assert_eq!(copy.roots(), s.state().roots());
        let p = BlockOverlay::new(&copy).prepare().unwrap();
        assert!(matches!(s.commit_prepared(3, p), Err(StoreError::State(StateError::Stale))));
        // Heights still rise.
        let p = BlockOverlay::new(s.state()).prepare().unwrap();
        assert!(matches!(s.commit_prepared(2, p), Err(StoreError::HeightOrder { last: 2, got: 2 })));
        assert_eq!(fs::metadata(log_of(&d, 0)).unwrap().len(), len, "nothing written");
        assert_eq!(s.height(), Some(2));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_anchor_at_height_zero_survives_a_reopen() {
        let d = dir("anchor");
        let mut s = FileStore::open(&d).unwrap();
        assert_eq!(s.height(), None);
        s.commit(0, &diff(0)).unwrap();
        let roots = s.state().roots();
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert_eq!((s.height(), s.state().roots()), (Some(0), roots));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn heights_rise_entries_are_checked_and_snapshots_too() {
        let d = dir("order");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(4, &diff(1)).unwrap();
        assert!(matches!(s.commit(4, &diff(2)), Err(StoreError::HeightOrder { last: 4, got: 4 })));
        let mut too_big = Diff::new();
        too_big.insert(keys::principal(&[9; 32]), Some(vec![0; 4097]));
        let len = fs::metadata(log_of(&d, 0)).unwrap().len();
        assert!(matches!(s.commit(5, &too_big), Err(StoreError::State(StateError::TooLarge))));
        assert_eq!(fs::metadata(log_of(&d, 0)).unwrap().len(), len, "nothing written");
        s.compact().unwrap();
        drop(s);
        let snap = d.join(snap_name(1));
        let mut b = fs::read(&snap).unwrap();
        let mid = b.len() / 2;
        b[mid] ^= 1;
        fs::write(&snap, &b).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::BadSnapshot)));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_large_torn_tail_opens_quickly() {
        // A 40,000-entry block cut short: one pass over the tail, not a hash
        // at every byte.
        let d = dir("large-tail");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(1, &diff(1)).unwrap();
        let mut big = Diff::new();
        for i in 0..40_000u32 {
            big.insert(keys::randao_mix(1_000 + i as u64), Some(vec![0x0C, 0x11, 0, 1, 0, 16, 0, 0]));
        }
        s.commit(2, &big).unwrap();
        drop(s);
        let log = log_of(&d, 0);
        let len = fs::metadata(&log).unwrap().len();
        OpenOptions::new().write(true).open(&log).unwrap().set_len(len - 40).unwrap();
        let t = std::time::Instant::now();
        let s = FileStore::open(&d).unwrap();
        assert_eq!(s.height(), Some(1));
        assert!(t.elapsed() < std::time::Duration::from_secs(5), "{:?}", t.elapsed());
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn heights_out_of_order_in_a_log_are_damage() {
        let d = dir("order-in-log");
        let mut s = FileStore::open(&d).unwrap();
        s.commit(2, &diff(2)).unwrap();
        // A properly salted and marked record for height 1, after height 2.
        let record = encode_record(1, &diff(1));
        let mut framed = marker(&s.salt).to_vec();
        framed.extend_from_slice(&(record.len() as u32).to_be_bytes());
        framed.extend_from_slice(&record);
        framed.extend_from_slice(&keccak256_parts(&[&s.salt, &record]));
        s.log.write_all(&framed).unwrap();
        drop(s);
        assert!(matches!(FileStore::open(&d), Err(StoreError::DamagedLog { .. })));
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn one_process_at_a_time() {
        let d = dir("lock");
        let s = FileStore::open(&d).unwrap();
        assert!(matches!(FileStore::open(&d), Err(StoreError::Locked)));
        drop(s);
        assert!(FileStore::open(&d).is_ok());
        fs::remove_dir_all(&d).unwrap();
    }
}
