//! `mempool/own.log`: the holder's own transactions, so a restart keeps
//! sending them (PLAN 1.5).
//!
//! An append-only file of framed records. Each record is the marker
//! `6529OWN1`, a big-endian `u32` body length, the body, and keccak256 of
//! a tag and the body. A body is one of:
//! - **sent:** kind 1, txId, `sent_ms`, the SignedTx's length and bytes.
//!   Written once, when the shell takes the transaction, before anything
//!   goes out.
//! - **state:** kind 2, txId, then where it stands: held again after a
//!   head move (1), dropped with why and when (2), or in a block of the
//!   head's chain (3), with the block's root and slot.
//!
//! Every write is flushed to the disk before it returns, so an own
//! transaction the holder was told about is never lost to a power cut.
//!
//! **A failed append** may leave part of its record. The append cuts the
//! file back to its last good record before it returns the error, and
//! every append first checks the file ends where the last good record
//! did, cutting it back if not. So no record is ever written after part of
//! one, which the next open would read as damage. A file shorter than the
//! log's own length was cut under it: nothing more is written, and the
//! error says so.
//!
//! **Opening** replays the records in order. A tail that holds no good
//! record is an append a crash cut short, which never returned: it is cut
//! off. A bad record with a good one after it is damage, and the open
//! fails rather than lose what follows, as chain-state's `FileStore` does.
//! A state record for a txId no sent record named is damage too.
//!
//! **Salvage** ([`salvage`]). A damaged file is rebuilt from every record
//! in it that checks: those before the damage, and after it those from
//! each next marker whose record checks. The damaged file is first copied
//! aside, `own.log.damaged-<ms>`, a name never used before, and the kept
//! records are written to a new own.log as compaction writes them. So the
//! own transactions sent before the damage, and after it, are offered
//! again, and the node never picks a nonce whose other version peers still
//! hold.
//!
//! **Compaction.** When the file passes [`COMPACT_BYTES`], or holds more
//! than [`KEEP_FINISHED`] finished transactions (dropped or in a block),
//! opening writes a new file holding every held transaction, every
//! finished one whose `expiresAt` is after the newest `sent_ms` in the
//! file, and the latest [`KEEP_FINISHED`] other finished ones by
//! `sent_ms`, each as its sent record and its last state record, then
//! renames it over the old one. A dropped transaction's record so stays
//! until its expiry has passed: the API's send book shows it as waiting
//! until then and offers its nonce to a resend. own.log has no clock when
//! it opens, so the newest `sent_ms` is its measure of now. A crash during
//! compaction leaves the old file whole.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use chain_tx::codes::Reject;
use chain_tx::hash::{keccak256_parts, B32};

use super::{OwnState, OwnTx};
use crate::sm::mempool::Dropped;

const MARKER: &[u8; 8] = b"6529OWN1";
const TAG: &[u8] = b"6529.OwnLog.v1";
/// The largest body: a sent record of the largest SignedTx a pool item
/// list can carry (16,384 bytes) and its fixed fields, with room to spare.
pub const MAX_BODY: usize = 64 * 1024;
/// Opening compacts a file past this size.
pub const COMPACT_BYTES: u64 = 4 << 20;
/// Finished transactions a compaction keeps, the latest by `sent_ms`.
pub const KEEP_FINISHED: usize = 1_024;

const SENT: u8 = 1;
const STATE: u8 = 2;
const S_HELD: u8 = 1;
const S_DROPPED: u8 = 2;
const S_INCLUDED: u8 = 3;

/// Why own.log can't be opened or written.
#[derive(Debug)]
pub enum OwnLogError {
    Io(io::Error),
    /// A bad record with a good one after it, at this byte offset.
    Damaged {
        offset: u64,
    },
}

impl From<io::Error> for OwnLogError {
    fn from(e: io::Error) -> OwnLogError {
        OwnLogError::Io(e)
    }
}

impl std::fmt::Display for OwnLogError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OwnLogError::Io(e) => write!(f, "own.log: {e}"),
            OwnLogError::Damaged { offset } => write!(f, "own.log is damaged at byte {offset}"),
        }
    }
}

impl std::error::Error for OwnLogError {}

/// What opening found.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Opened {
    /// Bytes of a torn last record cut off.
    pub torn: u64,
    /// Whether opening compacted the file.
    pub compacted: bool,
}

/// The open own.log and the transactions it holds.
#[derive(Debug)]
pub struct OwnLog {
    path: PathBuf,
    file: File,
    len: u64,
    txs: BTreeMap<B32, OwnTx>,
}

impl OwnLog {
    /// Opens or creates the file at `path`, replays it, cuts a torn tail
    /// and compacts it when it has grown (the module doc).
    pub fn open(path: &Path) -> Result<(OwnLog, Opened), OwnLogError> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir)?;
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e.into()),
        };
        let mut txs = BTreeMap::new();
        let mut at = 0usize;
        while at < bytes.len() {
            match next_record(&bytes, at) {
                Some((body, next)) => {
                    apply(&mut txs, body).ok_or(OwnLogError::Damaged { offset: at as u64 })?;
                    at = next;
                }
                None if is_torn_tail(&bytes, at) => break,
                None => return Err(OwnLogError::Damaged { offset: at as u64 }),
            }
        }
        let mut opened = Opened { torn: (bytes.len() - at) as u64, compacted: false };
        if opened.torn > 0 {
            let f = OpenOptions::new().write(true).open(path)?;
            f.set_len(at as u64)?;
            f.sync_all()?;
        }
        let finished = txs.values().filter(|t| t.state != OwnState::Held).count();
        if at as u64 > COMPACT_BYTES || finished > KEEP_FINISHED {
            compact(path, &mut txs)?;
            opened.compacted = true;
        }
        let file = OpenOptions::new().create(true).append(true).open(path)?;
        let len = file.metadata()?.len();
        sync_dir(path)?;
        Ok((OwnLog { path: path.to_path_buf(), file, len, txs }, opened))
    }

    /// Writes an own transaction's sent record, durably. A txId already
    /// in the log is left as it is: false.
    pub fn sent(&mut self, tx_id: B32, bytes: &[u8], sent_ms: u64) -> Result<bool, OwnLogError> {
        if self.txs.contains_key(&tx_id) {
            return Ok(false);
        }
        self.append(&sent_body(&tx_id, bytes, sent_ms)?)?;
        self.txs.insert(tx_id, OwnTx { tx_id, bytes: bytes.to_vec(), sent_ms, state: OwnState::Held });
        Ok(true)
    }

    /// Writes where an own transaction stands now, durably. Nothing for a
    /// txId the log doesn't hold, or a state it already has: false.
    pub fn state(&mut self, tx_id: &B32, state: OwnState) -> Result<bool, OwnLogError> {
        match self.txs.get(tx_id) {
            Some(t) if t.state != state => {}
            _ => return Ok(false),
        }
        self.append(&state_body(tx_id, &state))?;
        if let Some(t) = self.txs.get_mut(tx_id) {
            t.state = state;
        }
        Ok(true)
    }

    /// One own transaction.
    pub fn get(&self, tx_id: &B32) -> Option<&OwnTx> {
        self.txs.get(tx_id)
    }

    /// The own transactions still held, oldest sent first, then by txId:
    /// those a restart sends again.
    pub fn held(&self) -> Vec<&OwnTx> {
        let mut v: Vec<&OwnTx> = self.txs.values().filter(|t| t.state == OwnState::Held).collect();
        v.sort_by_key(|t| (t.sent_ms, t.tx_id));
        v
    }

    /// Every own transaction the log holds, by txId.
    pub fn all(&self) -> impl Iterator<Item = &OwnTx> {
        self.txs.values()
    }

    /// The file's length.
    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The file's path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn append(&mut self, body: &[u8]) -> Result<(), OwnLogError> {
        let rec = frame(body);
        // Part of a record an earlier append failed to finish: cut it off
        // first, so this record follows the last good one.
        let on_disk = self.file.metadata()?.len();
        if on_disk < self.len {
            return Err(OwnLogError::Io(io::Error::other(format!(
                "own.log is {on_disk} bytes, shorter than the {} it wrote: it was cut under this node",
                self.len
            ))));
        }
        if on_disk > self.len {
            self.cut_back()?;
        }
        if let Err(e) = self.file.write_all(&rec).and_then(|()| self.file.sync_data()) {
            // At once, so a crash now leaves no part record either; the
            // next append tries again if this fails.
            let _ = self.cut_back();
            return Err(e.into());
        }
        self.len += rec.len() as u64;
        Ok(())
    }

    /// Cuts the file back to the end of its last good record, durably.
    /// Through a handle of its own: the append handle can't set the
    /// length on every system.
    fn cut_back(&self) -> io::Result<()> {
        let f = OpenOptions::new().write(true).open(&self.path)?;
        f.set_len(self.len)?;
        f.sync_all()
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(8 + 4 + body.len() + 32);
    rec.extend_from_slice(MARKER);
    rec.extend_from_slice(&(body.len() as u32).to_be_bytes());
    rec.extend_from_slice(body);
    rec.extend_from_slice(&keccak256_parts(&[TAG, body]));
    rec
}

fn sent_body(tx_id: &B32, bytes: &[u8], sent_ms: u64) -> Result<Vec<u8>, OwnLogError> {
    if 1 + 32 + 8 + 4 + bytes.len() > MAX_BODY {
        return Err(OwnLogError::Io(io::Error::new(io::ErrorKind::InvalidInput, "a SignedTx too large for own.log")));
    }
    let mut b = vec![SENT];
    b.extend_from_slice(tx_id);
    b.extend_from_slice(&sent_ms.to_be_bytes());
    b.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    b.extend_from_slice(bytes);
    Ok(b)
}

fn state_body(tx_id: &B32, state: &OwnState) -> Vec<u8> {
    let mut b = vec![STATE];
    b.extend_from_slice(tx_id);
    match state {
        OwnState::Held => b.push(S_HELD),
        OwnState::Dropped { why, at_ms } => {
            b.push(S_DROPPED);
            b.extend_from_slice(&at_ms.to_be_bytes());
            put_dropped(&mut b, why);
        }
        OwnState::Included { root, slot } => {
            b.push(S_INCLUDED);
            b.extend_from_slice(root);
            b.extend_from_slice(&slot.to_be_bytes());
        }
    }
    b
}

fn put_dropped(b: &mut Vec<u8>, why: &Dropped) {
    let (tag, reject) = match why {
        Dropped::NextPassed => (1, None),
        Dropped::Expired => (2, None),
        Dropped::Inadmissible(r) => (3, Some(*r)),
        Dropped::Replaced => (4, None),
        Dropped::OutsideWindow => (5, None),
        Dropped::Evicted => (6, None),
    };
    b.push(tag);
    if let Some(r) = reject {
        b.extend_from_slice(&r.code.to_be_bytes());
        b.extend_from_slice(&r.detail.to_be_bytes());
    }
}

/// What [`salvage`] kept of a damaged own.log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Salvaged {
    /// Own transactions kept.
    pub kept: usize,
    /// Of them, those still held: the ones offered again.
    pub held: usize,
    /// Bytes in no record that checks and applies.
    pub lost_bytes: u64,
    /// The damaged file's copy.
    pub aside: PathBuf,
}

/// Rebuilds the damaged own.log at `path` (the module doc's salvage) and
/// returns what it kept. `at_ms` names the copy of the damaged file. A
/// state record whose sent record was lost, or a second sent record of one
/// txId, is left out and counted lost. Opening the file afterwards finds
/// no damage. A crash part way leaves the damaged file at `path`, salvaged
/// again at the next open.
pub fn salvage(path: &Path, at_ms: u64) -> Result<Salvaged, OwnLogError> {
    let bytes = fs::read(path)?;
    let mut txs = BTreeMap::new();
    let (mut at, mut lost) = (0usize, 0u64);
    while at < bytes.len() {
        if let Some((body, next)) = next_record(&bytes, at) {
            if apply(&mut txs, body).is_none() {
                lost += (next - at) as u64;
            }
            at = next;
            continue;
        }
        let resume = bytes[at + 1..]
            .windows(MARKER.len())
            .enumerate()
            .find(|(i, w)| *w == MARKER && next_record(&bytes, at + 1 + i).is_some())
            .map_or(bytes.len(), |(i, _)| at + 1 + i);
        lost += (resume - at) as u64;
        at = resume;
    }
    let dir = path.parent().unwrap_or(Path::new("."));
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("own.log");
    let mut aside = dir.join(format!("{name}.damaged-{at_ms}"));
    let mut n = 0u32;
    while aside.exists() {
        n += 1;
        aside = dir.join(format!("{name}.damaged-{at_ms}-{n}"));
    }
    fs::copy(path, &aside)?;
    OpenOptions::new().write(true).open(&aside)?.sync_all()?;
    compact(path, &mut txs)?;
    sync_dir(path)?;
    let held = txs.values().filter(|t| t.state == OwnState::Held).count();
    Ok(Salvaged { kept: txs.len(), held, lost_bytes: lost, aside })
}

/// Reads bodies field by field; None past the end.
struct Rd<'a>(&'a [u8]);

impl<'a> Rd<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    fn b32(&mut self) -> Option<B32> {
        self.take(32)?.try_into().ok()
    }
}

fn get_dropped(r: &mut Rd<'_>) -> Option<Dropped> {
    Some(match r.u8()? {
        1 => Dropped::NextPassed,
        2 => Dropped::Expired,
        3 => {
            let code = r.u16()?;
            let detail = r.u32()?;
            Dropped::Inadmissible(Reject { code, detail })
        }
        4 => Dropped::Replaced,
        5 => Dropped::OutsideWindow,
        6 => Dropped::Evicted,
        _ => return None,
    })
}

/// Applies one checked body; None when it doesn't decode, or names a
/// txId no sent record has.
fn apply(txs: &mut BTreeMap<B32, OwnTx>, body: &[u8]) -> Option<()> {
    let mut r = Rd(body);
    match r.u8()? {
        SENT => {
            let tx_id = r.b32()?;
            let sent_ms = r.u64()?;
            let n = r.u32()? as usize;
            let bytes = r.take(n)?.to_vec();
            if !r.0.is_empty() || txs.contains_key(&tx_id) {
                return None;
            }
            txs.insert(tx_id, OwnTx { tx_id, bytes, sent_ms, state: OwnState::Held });
        }
        STATE => {
            let tx_id = r.b32()?;
            let state = match r.u8()? {
                S_HELD => OwnState::Held,
                S_DROPPED => {
                    let at_ms = r.u64()?;
                    OwnState::Dropped { why: get_dropped(&mut r)?, at_ms }
                }
                S_INCLUDED => OwnState::Included { root: r.b32()?, slot: r.u64()? },
                _ => return None,
            };
            if !r.0.is_empty() {
                return None;
            }
            txs.get_mut(&tx_id)?.state = state;
        }
        _ => return None,
    }
    Some(())
}

/// The checked record framed at `at`, and where the next starts.
fn next_record(log: &[u8], at: usize) -> Option<(&[u8], usize)> {
    if log.get(at..at.checked_add(8)?)? != MARKER {
        return None;
    }
    let len = u32::from_be_bytes(log.get(at + 8..at + 12)?.try_into().ok()?) as usize;
    if len > MAX_BODY {
        return None;
    }
    let end = at.checked_add(12)?.checked_add(len)?.checked_add(32)?;
    let body = log.get(at + 12..at + 12 + len)?;
    let sum = log.get(at + 12 + len..end)?;
    (keccak256_parts(&[TAG, body]) == sum).then_some((body, end))
}

/// Whether the bytes from `at` hold no good record: all zeros, or no
/// record that checks at any later marker.
fn is_torn_tail(log: &[u8], at: usize) -> bool {
    if log[at..].iter().all(|&b| b == 0) {
        return true;
    }
    !log[at + 1..].windows(8).enumerate().any(|(i, w)| w == MARKER && next_record(log, at + 1 + i).is_some())
}

/// Rewrites the file with every held transaction, every finished one not
/// yet expired, and the latest other finished ones (the module doc),
/// through a file beside it.
fn compact(path: &Path, txs: &mut BTreeMap<B32, OwnTx>) -> Result<(), OwnLogError> {
    let newest = txs.values().map(|t| t.sent_ms).max().unwrap_or(0);
    let unexpired = |t: &OwnTx| t.expires_at().is_some_and(|e| e > newest);
    let mut finished: Vec<(u64, B32)> =
        txs.values().filter(|t| t.state != OwnState::Held && !unexpired(t)).map(|t| (t.sent_ms, t.tx_id)).collect();
    finished.sort();
    let gone = finished.len().saturating_sub(KEEP_FINISHED);
    for (_, id) in finished.into_iter().take(gone) {
        txs.remove(&id);
    }
    let mut out = Vec::new();
    let mut order: Vec<&OwnTx> = txs.values().collect();
    order.sort_by_key(|t| (t.sent_ms, t.tx_id));
    for t in order {
        out.extend(frame(&sent_body(&t.tx_id, &t.bytes, t.sent_ms)?));
        if t.state != OwnState::Held {
            out.extend(frame(&state_body(&t.tx_id, &t.state)));
        }
    }
    let tmp = path.with_extension(format!("log.{}.tmp", std::process::id()));
    let mut f = File::create(&tmp)?;
    f.write_all(&out)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Flushes the folder's entry for the file, so a new file or a rename
/// survives a power cut. Windows has no such call for a folder; there it
/// does nothing.
fn sync_dir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

#[cfg(test)]
mod tests;
