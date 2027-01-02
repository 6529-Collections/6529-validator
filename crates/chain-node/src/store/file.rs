//! The disk store's file forms: a log of checksummed records appended one
//! at a time, a whole file replaced durably, a durable delete, and the
//! folder's lock.
//!
//! **A log** starts with a header, `magic || salt || keccak256(magic ||
//! salt)`, then its records, each `marker || uint32 length || payload ||
//! keccak256(salt || payload)`. The magic names what the log holds. The
//! salt is random per file, so bytes a peer sent inside a payload can never
//! pass for a record of their own; the marker, 8 bytes derived from it,
//! lets open find record starts in a damaged tail without hashing at every
//! byte. chain-state's FileStore frames its log the same way.
//!
//! An append writes its record and syncs the file before it returns. If the
//! write fails, the file is cut back to where it was; if even that fails,
//! the log refuses every later append. On open, a log that ends in a record
//! cut short, failing its hash, or zeros (a crash in the middle of an
//! append) is cut back to its last good record. A bad record with a good
//! one anywhere after it is damage, and open fails rather than drop
//! records.
//!
//! **A checked file** is `magic || uint16 version || payload ||
//! keccak256(everything before)`, written to a temporary file of its own,
//! synced, and moved over the old one, so a reader finds the old file or
//! the new one whole. The move is made durable as keys' signer records make
//! theirs: on Unix an fsync of the folder, elsewhere a flush of the moved
//! file, which on NTFS writes the rename out with it. A checked file that
//! fails its hash was damaged after it was written.
//!
//! **A durable delete** moves the file to a temporary name the same way,
//! then removes it, so the name is gone after any crash; Windows gives no
//! way to flush a folder, and a plain delete there can come back after a
//! power loss. The temporary files that a crash leaves, of a write or a
//! delete, are removed at the next open of their folder.
//!
//! **The lock** is an exclusive operating-system lock on one file, held
//! while its owner lives. The file is never deleted.

use std::fs::{self, File, OpenOptions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use chain_tx::hash::{keccak256, keccak256_parts, B32};

/// A log header's length: magic, salt and the header's own hash.
pub const LOG_HEADER: usize = 8 + 32 + 32;
/// A record's framing around its payload: marker, length and hash.
pub const RECORD_FRAMING: usize = 8 + 4 + 32;
/// A temporary file's extension.
pub const TMP_EXTENSION: &str = "tmp";

/// Why a file could not be read or written.
#[derive(Debug)]
pub enum FileError {
    Io(io::Error),
    /// A log's header or a checked file's first bytes are not this file's.
    Header {
        path: PathBuf,
    },
    /// A bad record with a good one after it, a record at a known offset
    /// that fails, or a checked file that fails its hash.
    Damaged {
        path: PathBuf,
        offset: u64,
    },
    /// A payload above the log's maximum.
    TooLarge,
    /// An earlier append failed and could not be undone.
    Poisoned,
    /// A move went through but could not be made durable: after a power
    /// loss the old file may be back.
    Unsure(io::Error),
    /// Another process holds the lock.
    Locked,
}

impl From<io::Error> for FileError {
    fn from(e: io::Error) -> FileError {
        FileError::Io(e)
    }
}

/// The 8 bytes before each record of a log with this salt.
fn marker(salt: &B32) -> [u8; 8] {
    keccak256_parts(&[salt, b"6529.ChainNodeLogRecord"])[..8].try_into().expect("8 bytes")
}

/// 256 random bits: the standard library's randomly keyed hasher (operating
/// system randomness), mixed with the time and the process.
pub fn random32() -> B32 {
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

fn log_header(magic: &[u8; 8], salt: &B32) -> Vec<u8> {
    let mut h = Vec::with_capacity(LOG_HEADER);
    h.extend_from_slice(magic);
    h.extend_from_slice(salt);
    h.extend_from_slice(&keccak256_parts(&[magic, salt]));
    h
}

/// One record read back: where its framing starts and its payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub offset: u64,
    pub payload: Vec<u8>,
}

impl Record {
    /// Where the record after it starts.
    pub fn end(&self) -> u64 {
        self.offset + (RECORD_FRAMING + self.payload.len()) as u64
    }
}

/// An append-only log of checksummed records: open for appends, or read
/// only.
#[derive(Debug)]
pub struct Log {
    path: PathBuf,
    salt: B32,
    max: usize,
    len: u64,
    file: Option<File>,
    poisoned: bool,
}

/// A log as a full open found it: the log, its records in order, and how
/// many bytes of a torn tail it cut.
#[cfg(test)]
#[derive(Debug)]
pub struct Opened {
    pub log: Log,
    pub records: Vec<Record>,
    pub cut: u64,
}

/// A log as a read found it, with nothing on disk changed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogRead {
    /// The log's salt; `None` when the file is missing or ends inside its
    /// header, a log a crash left as it was made, before any record.
    pub salt: Option<B32>,
    /// Its good records in order; a streamed read keeps none.
    pub records: Vec<Record>,
    /// Where the good records end.
    pub end: u64,
    /// The file's length.
    pub len: u64,
    /// The first bad record with a good one after it: damage, which no
    /// repair cuts.
    pub damage: Option<u64>,
}

impl LogRead {
    /// The torn tail's bytes, which a resume cuts.
    pub fn torn(&self) -> u64 {
        self.len - self.end
    }

    /// What a resume needs of the read, its records left out.
    pub fn tail(&self) -> Tail {
        Tail { salt: self.salt, end: self.end, len: self.len }
    }
}

/// What a resume needs of a log's read: its salt, where its good records
/// end and the file's length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tail {
    pub salt: Option<B32>,
    pub end: u64,
    pub len: u64,
}

/// The header's salt, or `Header` for a file of another kind.
fn salt_of(path: &Path, head: &[u8], magic: &[u8; 8]) -> Result<B32, FileError> {
    let salt: B32 = head[8..40].try_into().expect("32 bytes");
    if &head[..8] != magic || keccak256_parts(&[magic, &salt]) != head[40..LOG_HEADER] {
        return Err(FileError::Header { path: path.to_path_buf() });
    }
    Ok(salt)
}

impl Log {
    /// Reads the log at `path` whole, changing nothing: every record checked,
    /// a torn tail found but not cut.
    pub fn read(path: &Path, magic: &[u8; 8], max: usize) -> Result<LogRead, FileError> {
        let bytes = read_or_empty(path)?;
        let len = bytes.len() as u64;
        if bytes.len() < LOG_HEADER {
            return Ok(LogRead { salt: None, records: Vec::new(), end: 0, len, damage: None });
        }
        let salt = salt_of(path, &bytes, magic)?;
        let mut records = Vec::new();
        let mut at = LOG_HEADER;
        while at < bytes.len() {
            match next_record(&bytes, at, &salt, max) {
                Some((payload, next)) => {
                    records.push(Record { offset: at as u64, payload: payload.to_vec() });
                    at = next;
                }
                // A tail holding no good record is an append a crash cut
                // short, which never returned. A good record after it means
                // damage, which cutting would turn into lost records.
                None if is_torn_tail(&bytes[at..], &salt, max) => break,
                None => {
                    let end = at as u64;
                    return Ok(LogRead { salt: Some(salt), records, end, len, damage: Some(end) });
                }
            }
        }
        Ok(LogRead { salt: Some(salt), records, end: at as u64, len, damage: None })
    }

    /// Reads the log at `path` record by record, changing nothing, giving
    /// each good record's offset and payload to `each` as it is read; `each`
    /// returns false to stop the read there. Only one record and the file's
    /// buffer are in memory at a time, and the tail after a bad record,
    /// read to tell a torn tail from damage. The read keeps no records.
    pub fn stream(
        path: &Path,
        magic: &[u8; 8],
        max: usize,
        mut each: impl FnMut(u64, &[u8]) -> bool,
    ) -> Result<LogRead, FileError> {
        let f = match File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Ok(LogRead { salt: None, records: Vec::new(), end: 0, len: 0, damage: None })
            }
            Err(e) => return Err(e.into()),
        };
        let len = f.metadata()?.len();
        if len < LOG_HEADER as u64 {
            return Ok(LogRead { salt: None, records: Vec::new(), end: 0, len, damage: None });
        }
        let mut r = BufReader::with_capacity(1 << 16, f);
        let mut head = [0u8; LOG_HEADER];
        r.read_exact(&mut head)?;
        let salt = salt_of(path, &head, magic)?;
        let m = marker(&salt);
        let mut at = LOG_HEADER as u64;
        let mut payload = Vec::new();
        while at < len {
            let framed = |r: &mut BufReader<File>, payload: &mut Vec<u8>| -> io::Result<Option<u64>> {
                let mut h = [0u8; 12];
                r.read_exact(&mut h)?;
                let n = u32::from_be_bytes(h[8..12].try_into().expect("4 bytes")) as usize;
                if h[..8] != m || n > max || at + Log::framed_len(n) > len {
                    return Ok(None);
                }
                payload.resize(n + 32, 0);
                r.read_exact(payload)?;
                let ok = keccak256_parts(&[&salt, &payload[..n]]) == payload[n..];
                payload.truncate(n);
                Ok(ok.then_some(Log::framed_len(n)))
            };
            match framed(&mut r, &mut payload) {
                Ok(Some(step)) => {
                    if !each(at, &payload) {
                        return Ok(LogRead { salt: Some(salt), records: Vec::new(), end: at, len, damage: None });
                    }
                    at += step;
                }
                // A record that doesn't check, or bytes that end inside one:
                // the rest of the file tells a torn tail from damage.
                Ok(None) | Err(_) => {
                    let mut f = File::open(path)?;
                    f.seek(SeekFrom::Start(at))?;
                    let mut tail = Vec::new();
                    f.read_to_end(&mut tail)?;
                    let damage = (!is_torn_tail(&tail, &salt, max)).then_some(at);
                    return Ok(LogRead { salt: Some(salt), records: Vec::new(), end: at, len, damage });
                }
            }
        }
        Ok(LogRead { salt: Some(salt), records: Vec::new(), end: at, len, damage: None })
    }

    /// The log a read found, ready for appends: a torn tail cut, or, for a
    /// log with no header, made anew. Damage is the caller's to refuse
    /// first; this cuts only what the read called torn.
    pub fn resume(path: &Path, magic: &[u8; 8], max: usize, read: &Tail) -> Result<Log, FileError> {
        let Some(salt) = read.salt else { return Log::create(path, magic, max) };
        if read.end < read.len {
            // An append-only handle can't change the length on Windows; a
            // write handle can.
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(read.end)?;
            f.sync_all()?;
        }
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Log { path: path.to_path_buf(), salt, max, len: read.end, file: Some(file), poisoned: false })
    }

    /// Tests only: opens the log at `path` for appends, creating it when
    /// absent or when its header was cut short. Every record is read and
    /// checked, a torn tail is cut, and damage fails the open before
    /// anything is cut. The store's open reads first (`read`) and resumes
    /// once its whole folder has passed (`resume`).
    #[cfg(test)]
    pub fn open(path: &Path, magic: &[u8; 8], max: usize) -> Result<Opened, FileError> {
        let read = Log::read(path, magic, max)?;
        if let Some(at) = read.damage {
            return Err(FileError::Damaged { path: path.to_path_buf(), offset: at });
        }
        let log = Log::resume(path, magic, max, &read.tail())?;
        Ok(Opened { log, cut: read.torn(), records: read.records })
    }

    /// The records of a log that may be damaged, read only, as far as they
    /// check: the log, the good records before any damage, and where the
    /// damage starts. A torn tail is left on disk, not cut.
    pub fn open_lenient(
        path: &Path,
        magic: &[u8; 8],
        max: usize,
    ) -> Result<(Log, Vec<Record>, Option<u64>), FileError> {
        let read = Log::read(path, magic, max)?;
        let Some(salt) = read.salt else { return Err(FileError::Header { path: path.to_path_buf() }) };
        let log = Log { path: path.to_path_buf(), salt, max, len: read.len, file: None, poisoned: false };
        Ok((log, read.records, read.damage))
    }

    /// The log at `path`, read only, from its header alone: no record is
    /// read, so each read checks its own (`read_at`).
    pub fn open_header(path: &Path, magic: &[u8; 8], max: usize) -> Result<Log, FileError> {
        let mut f = File::open(path)?;
        let len = f.metadata()?.len();
        let mut head = [0u8; LOG_HEADER];
        f.read_exact(&mut head).map_err(|_| FileError::Header { path: path.to_path_buf() })?;
        let salt = salt_of(path, &head, magic)?;
        Ok(Log { path: path.to_path_buf(), salt, max, len, file: None, poisoned: false })
    }

    /// A new log holding only its header, written and made durable.
    pub fn create(path: &Path, magic: &[u8; 8], max: usize) -> Result<Log, FileError> {
        LogWriter::new(path, magic, max)?.finish()
    }

    /// The log's length in bytes: where the next record goes.
    pub fn len(&self) -> u64 {
        self.len
    }

    /// Whether a failed append could not be cut back: the log takes no more.
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Takes no more appends; reads go on.
    pub fn close_appends(&mut self) {
        self.file = None;
    }

    /// Appends one record and syncs the file; returns the offset its framing
    /// starts at. On a failure the file is cut back to where it was, or, if
    /// that fails too, the log refuses every later append.
    pub fn append(&mut self, payload: &[u8]) -> Result<u64, FileError> {
        if self.poisoned {
            return Err(FileError::Poisoned);
        }
        if payload.len() > self.max {
            return Err(FileError::TooLarge);
        }
        let at = self.len;
        let framed = frame(&self.salt, payload);
        let file = self.file.as_mut().ok_or_else(|| io::Error::other("a log closed to appends"))?;
        if let Err(e) = file.write_all(&framed).and_then(|_| file.sync_all()) {
            let undone =
                OpenOptions::new().write(true).open(&self.path).and_then(|f| f.set_len(at).and_then(|_| f.sync_all()));
            if undone.is_err() {
                self.poisoned = true;
            }
            return Err(e.into());
        }
        self.len += framed.len() as u64;
        Ok(at)
    }

    /// Tests only: the first `n` bytes of `payload`'s framed record are
    /// written, as when the process dies in the middle of an append.
    #[cfg(test)]
    pub fn append_torn(&mut self, payload: &[u8], n: usize) -> io::Result<()> {
        let framed = frame(&self.salt, payload);
        let file = self.file.as_mut().ok_or_else(|| io::Error::other("a log closed to appends"))?;
        file.write_all(&framed[..n.min(framed.len())])?;
        file.sync_all()
    }

    /// The framed length of a record of `payload_len` bytes.
    pub fn framed_len(payload_len: usize) -> u64 {
        (RECORD_FRAMING + payload_len) as u64
    }

    /// Reads and checks the record whose framing starts at `offset`.
    pub fn read_at(&self, offset: u64) -> Result<Vec<u8>, FileError> {
        self.read_at_bounded(offset, usize::MAX)?.ok_or_else(|| FileError::Damaged { path: self.path.clone(), offset })
    }

    /// A smaller caller budget is checked before allocating, reading or
    /// hashing the payload. Exceeding that budget is not log damage.
    pub(super) fn read_at_bounded(&self, offset: u64, budget: usize) -> Result<Option<Vec<u8>>, FileError> {
        let damaged = || FileError::Damaged { path: self.path.clone(), offset };
        if offset < LOG_HEADER as u64 || offset >= self.len {
            return Err(damaged());
        }
        let mut f = File::open(&self.path)?;
        f.seek(SeekFrom::Start(offset))?;
        let mut head = [0u8; 12];
        f.read_exact(&mut head).map_err(|_| damaged())?;
        let len = u32::from_be_bytes(head[8..12].try_into().expect("4 bytes")) as usize;
        if head[..8] != marker(&self.salt) || len > self.max || offset + Log::framed_len(len) > self.len {
            return Err(damaged());
        }
        if len > budget {
            return Ok(None);
        }
        let mut rest = vec![0u8; len + 32];
        f.read_exact(&mut rest).map_err(|_| damaged())?;
        if keccak256_parts(&[&self.salt, &rest[..len]]) != rest[len..] {
            return Err(damaged());
        }
        rest.truncate(len);
        Ok(Some(rest))
    }

    /// Every record, each checked, with nothing after the last: a log that
    /// open already cut, read again.
    pub fn read_all(&self, magic: &[u8; 8]) -> Result<Vec<Record>, FileError> {
        let bytes = fs::read(&self.path)?;
        if (bytes.len() as u64) < self.len || bytes.len() < LOG_HEADER {
            return Err(FileError::Damaged { path: self.path.clone(), offset: bytes.len() as u64 });
        }
        let bytes = &bytes[..self.len as usize];
        let mut at = LOG_HEADER;
        let mut records = Vec::new();
        if &bytes[..8] != magic || bytes[8..40] != self.salt {
            return Err(FileError::Header { path: self.path.clone() });
        }
        while at < bytes.len() {
            let Some((payload, next)) = next_record(bytes, at, &self.salt, self.max) else {
                return Err(FileError::Damaged { path: self.path.clone(), offset: at as u64 });
            };
            records.push(Record { offset: at as u64, payload: payload.to_vec() });
            at = next;
        }
        Ok(records)
    }
}

/// A whole log written to a temporary file beside its path, one record at a
/// time, then moved over the path durably (`finish`): a crash before the
/// move leaves the old file and a temporary file the next open removes.
/// Dropped unfinished, it removes its temporary file.
pub struct LogWriter {
    path: PathBuf,
    tmp: PathBuf,
    w: Option<BufWriter<File>>,
    salt: B32,
    max: usize,
    len: u64,
}

impl LogWriter {
    pub fn new(path: &Path, magic: &[u8; 8], max: usize) -> Result<LogWriter, FileError> {
        let tmp = tmp_beside(path)?;
        let f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let salt = random32();
        let mut w = LogWriter { path: path.to_path_buf(), tmp, w: Some(BufWriter::new(f)), salt, max, len: 0 };
        let header = log_header(magic, &salt);
        w.write(&header)?;
        Ok(w)
    }

    fn write(&mut self, b: &[u8]) -> Result<(), FileError> {
        self.w.as_mut().expect("unfinished").write_all(b)?;
        self.len += b.len() as u64;
        Ok(())
    }

    /// Adds one record.
    pub fn push(&mut self, payload: &[u8]) -> Result<(), FileError> {
        if payload.len() > self.max {
            return Err(FileError::TooLarge);
        }
        let framed = frame(&self.salt, payload);
        self.write(&framed)
    }

    /// Syncs the log, moves it over its path and makes the move durable;
    /// the log is then open for appends.
    pub fn finish(mut self) -> Result<Log, FileError> {
        let w = self.w.take().expect("unfinished");
        let f = w.into_inner().map_err(|e| FileError::Io(e.into_error()))?;
        f.sync_all()?;
        drop(f);
        if let Err(e) = fs::rename(&self.tmp, &self.path) {
            let _ = fs::remove_file(&self.tmp);
            return Err(e.into());
        }
        sync_moved(&self.path).map_err(FileError::Unsure)?;
        let file = OpenOptions::new().append(true).open(&self.path)?;
        Ok(Log {
            path: self.path.clone(),
            salt: self.salt,
            max: self.max,
            len: self.len,
            file: Some(file),
            poisoned: false,
        })
    }
}

impl LogWriter {
    /// Tests only: the log's first `n` bytes are left in its temporary
    /// file, and nothing more, as when the process dies there.
    #[cfg(test)]
    pub fn abandon(mut self, n: u64) -> io::Result<()> {
        let w = self.w.take().expect("unfinished");
        let f = w.into_inner().map_err(|e| e.into_error())?;
        f.set_len(n.min(self.len))?;
        f.sync_all()
    }
}

impl Drop for LogWriter {
    fn drop(&mut self) {
        if self.w.take().is_some() {
            let _ = fs::remove_file(&self.tmp);
        }
    }
}

/// A record's framed bytes under `salt`.
fn frame(salt: &B32, payload: &[u8]) -> Vec<u8> {
    let mut framed = Vec::with_capacity(payload.len() + RECORD_FRAMING);
    framed.extend_from_slice(&marker(salt));
    framed.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    framed.extend_from_slice(payload);
    framed.extend_from_slice(&keccak256_parts(&[salt, payload]));
    framed
}

/// The checked record framed at `at`, and where the next one starts.
fn next_record<'a>(log: &'a [u8], at: usize, salt: &B32, max: usize) -> Option<(&'a [u8], usize)> {
    if log.get(at..at.checked_add(8)?)? != marker(salt) {
        return None;
    }
    let len = u32::from_be_bytes(log.get(at + 8..at + 12)?.try_into().ok()?) as usize;
    if len > max {
        return None;
    }
    let end = at.checked_add(RECORD_FRAMING)?.checked_add(len)?;
    let payload = log.get(at + 12..at + 12 + len)?;
    let sum = log.get(at + 12 + len..end)?;
    (keccak256_parts(&[salt, payload]) == sum).then_some((payload, end))
}

/// Whether `tail`, the bytes from a record that doesn't check, holds no
/// good record: all zeros, or no record that checks at any later marker.
/// Only offsets holding the marker are hashed, so this costs one pass.
fn is_torn_tail(tail: &[u8], salt: &B32, max: usize) -> bool {
    if tail.iter().all(|&b| b == 0) {
        return true;
    }
    let m = marker(salt);
    !tail[1..].windows(8).enumerate().any(|(i, w)| w == m && next_record(tail, 1 + i, salt, max).is_some())
}

fn read_or_empty(path: &Path) -> io::Result<Vec<u8>> {
    match fs::read(path) {
        Ok(b) => Ok(b),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// A temporary name beside `path` that no other writer uses.
fn tmp_beside(path: &Path) -> io::Result<PathBuf> {
    let dir = path.parent().ok_or_else(|| io::Error::other("a store file needs a folder"))?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let r = random32();
    Ok(dir.join(format!(
        "{name}.{}.{}.{}.{TMP_EXTENSION}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        &chain_tx::hash::hex(&r[..8])[2..]
    )))
}

/// Writes `bytes` over `path` durably: a temporary file, synced, moved over
/// `path`, the move made durable. A crash leaves the old file or the new.
/// `Io` is a write that left the old file; `Unsure` one whose move went
/// through but could not be made durable.
pub fn replace_durably(path: &Path, bytes: &[u8]) -> Result<(), FileError> {
    let tmp = tmp_beside(path)?;
    let written = (|| {
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    sync_moved(path).map_err(FileError::Unsure)
}

/// Tests only: the first `n` bytes of a replace of `path` are written to its
/// temporary file, and nothing more, as when the process dies there.
#[cfg(test)]
pub fn replace_torn(path: &Path, bytes: &[u8], n: usize) -> io::Result<()> {
    let tmp = tmp_beside(path)?;
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(&bytes[..n.min(bytes.len())])?;
    f.sync_all()
}

/// Removes `path` durably; `Ok(false)` when there is no such file. `Io` is a
/// delete that left the file; `Unsure` one whose move went through but
/// could not be made durable.
pub fn remove_durably(path: &Path) -> Result<bool, FileError> {
    match fs::metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e.into()),
        Ok(_) => {}
    }
    let tmp = tmp_beside(path)?;
    fs::rename(path, &tmp)?;
    sync_moved(&tmp).map_err(FileError::Unsure)?;
    // Once the move is durable the name is gone; a file left here goes at
    // the next open.
    let _ = fs::remove_file(&tmp);
    Ok(true)
}

/// Tests only: a delete of `path` that moves it to its temporary name and
/// dies there.
#[cfg(test)]
pub fn remove_torn(path: &Path) -> io::Result<()> {
    let tmp = tmp_beside(path)?;
    fs::rename(path, &tmp)?;
    sync_moved(&tmp)
}

/// A checked file's bytes.
pub fn checked_bytes(magic: &[u8; 8], version: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(10 + payload.len() + 32);
    body.extend_from_slice(magic);
    body.extend_from_slice(&version.to_be_bytes());
    body.extend_from_slice(payload);
    let sum = keccak256(&body);
    body.extend_from_slice(&sum);
    body
}

/// Writes `payload` as a checked file at `path`, durably, as
/// `replace_durably` does.
pub fn write_checked(path: &Path, magic: &[u8; 8], version: u16, payload: &[u8]) -> Result<(), FileError> {
    replace_durably(path, &checked_bytes(magic, version, payload))
}

/// Reads a checked file: its version and payload, `None` when there is no
/// such file.
pub fn read_checked(path: &Path, magic: &[u8; 8]) -> Result<Option<(u16, Vec<u8>)>, FileError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    checked_payload(path, magic, &bytes).map(Some)
}

/// Read at most the payload budget and its framing, even if another
/// process changes the file between the length check and the read.
pub(crate) fn read_bounded(path: &Path, magic: &[u8; 8], budget: usize) -> Result<Option<(u16, Vec<u8>)>, FileError> {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let bad = || FileError::Damaged { path: path.to_path_buf(), offset: 0 };
    let max = (budget as u64).checked_add(42).ok_or_else(bad)?;
    if file.metadata()?.len() > max {
        return Err(bad());
    }
    let mut bytes = Vec::new();
    file.take(max.saturating_add(1)).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max {
        return Err(bad());
    }
    checked_payload(path, magic, &bytes).map(Some)
}

fn checked_payload(path: &Path, magic: &[u8; 8], bytes: &[u8]) -> Result<(u16, Vec<u8>), FileError> {
    if bytes.len() < 8 + 2 + 32 || &bytes[..8] != magic {
        return Err(FileError::Header { path: path.to_path_buf() });
    }
    let (body, sum) = bytes.split_at(bytes.len() - 32);
    if keccak256(body) != sum {
        return Err(FileError::Damaged { path: path.to_path_buf(), offset: 0 });
    }
    let version = u16::from_be_bytes([body[8], body[9]]);
    Ok((version, body[10..].to_vec()))
}

/// Tests only: removes the temporary files a crash left in `dir`,
/// returning their paths. The store's open finds them in its check and
/// removes them in its repairs.
#[cfg(test)]
pub fn remove_tmp(dir: &Path) -> io::Result<Vec<PathBuf>> {
    let mut gone = Vec::new();
    for e in fs::read_dir(dir)? {
        let p = e?.path();
        if p.is_file() && p.extension().and_then(|x| x.to_str()) == Some(TMP_EXTENSION) {
            fs::remove_file(&p)?;
            gone.push(p);
        }
    }
    Ok(gone)
}

/// Makes a rename durable: an fsync of the folder on Unix, a flush of the
/// moved file elsewhere (on NTFS it writes the rename out too, as keys'
/// signer records rely on).
fn sync_moved(path: &Path) -> io::Result<()> {
    #[cfg(test)]
    if FAIL_SYNC.with(|f| f.replace(false)) {
        return Err(io::Error::other("injected: the flush after the move failed"));
    }
    #[cfg(unix)]
    {
        let dir = path.parent().ok_or_else(|| io::Error::other("a store file needs a folder"))?;
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new().write(true).open(path)?.sync_all()
    }
}

#[cfg(test)]
thread_local! {
    static FAIL_SYNC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Tests only: on this thread, the next flush that makes a move durable
/// fails after the move went through.
#[cfg(test)]
pub fn fail_next_sync() {
    FAIL_SYNC.with(|f| f.set(true));
}

/// Makes `dir` and every missing folder above it, each one's own entry
/// made durable where the system allows it: an fsync of its parent on
/// Unix. NTFS journals folder entries in order, and the standard library
/// can't open a folder to flush on Windows.
pub fn make_dir(dir: &Path) -> io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
        make_dir(parent)?;
    }
    match fs::create_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return Ok(()),
        Err(e) => return Err(e),
    }
    #[cfg(unix)]
    if let Some(parent) = dir.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// An exclusive lock on one file, held until dropped.
#[derive(Debug)]
pub struct Lock {
    _file: File,
}

impl Lock {
    /// Takes the lock on `path` without waiting: `Locked` while another
    /// process, or another lock in this one, holds it.
    pub fn take(path: &Path) -> Result<Lock, FileError> {
        let f = OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)?;
        f.try_lock().map_err(|e| match e {
            fs::TryLockError::WouldBlock => FileError::Locked,
            fs::TryLockError::Error(e) => FileError::Io(e),
        })?;
        Ok(Lock { _file: f })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: &[u8; 8] = b"6529TEST";

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("chain-node-file-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn payloads() -> Vec<Vec<u8>> {
        vec![b"one".to_vec(), vec![], vec![7; 300]]
    }

    fn written(d: &Path) -> (PathBuf, Vec<Record>) {
        let p = d.join("a.log");
        let mut o = Log::open(&p, MAGIC, 1 << 20).unwrap();
        for x in payloads() {
            o.log.append(&x).unwrap();
        }
        drop(o);
        let back = Log::open(&p, MAGIC, 1 << 20).unwrap();
        assert_eq!(back.records.iter().map(|r| r.payload.clone()).collect::<Vec<_>>(), payloads());
        (p, back.records)
    }

    #[test]
    fn a_torn_append_is_cut_at_every_byte() {
        // A crash inside the last append, at each byte it could reach:
        // open cuts it and keeps the records before it whole.
        let d = dir("torn");
        let (p, records) = written(&d);
        let full = fs::read(&p).unwrap();
        let last = records.last().unwrap().offset as usize;
        for n in last..full.len() {
            fs::write(&p, &full[..n]).unwrap();
            let o = Log::open(&p, MAGIC, 1 << 20).unwrap();
            assert_eq!(o.records.len(), 2, "{n}");
            assert_eq!(o.cut, (n - last) as u64, "{n}");
            assert_eq!(fs::metadata(&p).unwrap().len() as usize, last, "{n}");
        }
        // Zeros where the record was: a crash after the length grew.
        let mut zeros = full[..last].to_vec();
        zeros.extend(std::iter::repeat_n(0, 50));
        fs::write(&p, &zeros).unwrap();
        assert_eq!(Log::open(&p, MAGIC, 1 << 20).unwrap().records.len(), 2);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_bad_record_before_a_good_one_is_damage() {
        let d = dir("damage");
        let (p, records) = written(&d);
        let mut b = fs::read(&p).unwrap();
        let mid = records[1].offset as usize + 9;
        b[mid] ^= 1;
        fs::write(&p, &b).unwrap();
        let err = Log::open(&p, MAGIC, 1 << 20).unwrap_err();
        assert!(matches!(err, FileError::Damaged { offset, .. } if offset == records[1].offset), "{err:?}");
        // The lenient read keeps what comes before.
        let (_, good, at) = Log::open_lenient(&p, MAGIC, 1 << 20).unwrap();
        assert_eq!((good.len(), at), (1, Some(records[1].offset)));
        // Another file's header is refused.
        assert!(matches!(Log::open(&p, b"6529XXXX", 1 << 20), Err(FileError::Header { .. })));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_record_is_checked_on_every_read() {
        let d = dir("read-at");
        let (p, records) = written(&d);
        let log = Log::open_header(&p, MAGIC, 1 << 20).unwrap();
        assert_eq!(log.read_at(records[2].offset).unwrap(), vec![7; 300]);
        assert_eq!(log.read_at_bounded(records[2].offset, 299).unwrap(), None);
        assert_eq!(log.read_at_bounded(records[2].offset, 300).unwrap(), Some(vec![7; 300]));
        assert!(log.read_at(records[2].offset + 1).is_err(), "not a record start");
        let mut b = fs::read(&p).unwrap();
        b[records[2].offset as usize + 20] ^= 1;
        fs::write(&p, &b).unwrap();
        assert!(matches!(log.read_at(records[2].offset), Err(FileError::Damaged { .. })));
        assert!(matches!(log.read_all(MAGIC), Err(FileError::Damaged { .. })));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_header_cut_short_makes_a_new_log() {
        let d = dir("header");
        let p = d.join("a.log");
        Log::create(&p, MAGIC, 64).unwrap();
        let b = fs::read(&p).unwrap();
        fs::write(&p, &b[..LOG_HEADER - 1]).unwrap();
        let o = Log::open(&p, MAGIC, 64).unwrap();
        assert_eq!((o.records.len(), o.cut), (0, LOG_HEADER as u64 - 1));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_checked_file_is_old_or_new_whole() {
        // A replace that dies before its move leaves the old file and a
        // temporary one, which the folder's next open removes.
        let d = dir("checked");
        let p = d.join("f.bin");
        write_checked(&p, MAGIC, 1, b"old").unwrap();
        let new = checked_bytes(MAGIC, 1, b"new");
        for n in 0..=new.len() {
            replace_torn(&p, &new, n).unwrap();
            assert_eq!(read_checked(&p, MAGIC).unwrap(), Some((1, b"old".to_vec())), "{n}");
            assert_eq!(remove_tmp(&d).unwrap().len(), 1);
        }
        write_checked(&p, MAGIC, 2, b"new").unwrap();
        assert_eq!(read_checked(&p, MAGIC).unwrap(), Some((2, b"new".to_vec())));
        assert_eq!(read_bounded(&p, MAGIC, 3).unwrap(), Some((2, b"new".to_vec())));
        assert!(matches!(read_bounded(&p, MAGIC, 2), Err(FileError::Damaged { .. })));
        let mut b = fs::read(&p).unwrap();
        b[11] ^= 1;
        fs::write(&p, &b).unwrap();
        assert!(matches!(read_checked(&p, MAGIC), Err(FileError::Damaged { .. })));
        assert!(matches!(read_bounded(&p, MAGIC, 3), Err(FileError::Damaged { .. })));
        assert!(matches!(read_checked(&p, b"6529XXXX"), Err(FileError::Header { .. })));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn a_delete_is_gone_or_whole() {
        let d = dir("delete");
        let p = d.join("f.bin");
        write_checked(&p, MAGIC, 1, b"x").unwrap();
        // Dying after the move: the name is gone, and its temporary file
        // goes at the next open.
        remove_torn(&p).unwrap();
        assert_eq!(read_checked(&p, MAGIC).unwrap(), None);
        assert_eq!(remove_tmp(&d).unwrap().len(), 1);
        write_checked(&p, MAGIC, 1, b"x").unwrap();
        assert!(remove_durably(&p).unwrap());
        assert!(!remove_durably(&p).unwrap());
        assert!(fs::read_dir(&d).unwrap().next().is_none());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn an_append_refused_writes_nothing() {
        let d = dir("append-fail");
        let p = d.join("a.log");
        let mut log = Log::open(&p, MAGIC, 8).unwrap().log;
        log.append(b"ok").unwrap();
        assert!(matches!(log.append(&[0; 9]), Err(FileError::TooLarge)));
        log.close_appends();
        assert!(log.append(b"x").is_err());
        assert_eq!(Log::open(&p, MAGIC, 8).unwrap().records.len(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_lock_refuses_a_second_holder() {
        let d = dir("lock");
        let p = d.join("node.lock");
        let held = Lock::take(&p).unwrap();
        assert!(matches!(Lock::take(&p), Err(FileError::Locked)));
        drop(held);
        Lock::take(&p).unwrap();
        let _ = fs::remove_dir_all(&d);
    }
}
