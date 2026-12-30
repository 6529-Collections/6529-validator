//! Signer state per key (P53 §5.6, P36 §6.9, MK8): one vote per key per
//! cycle, ever.
//!
//! For each key the node records the highest cycle it signed and the digest
//! it signed. [`SignerState::sign_vote`] takes the vote's fields, computes
//! `voteDigest` itself (so the cycle it checks is the cycle it signs), and
//! writes the new record durably before the signature exists outside this
//! module. It refuses:
//!
//! - a cycle below the recorded one;
//! - the recorded cycle with a different digest (the same digest is a resend);
//! - a key with no state file, or one that is unreadable.
//!
//! **Exclusion between processes.** The whole load, decide, write and sign
//! sequence runs under an exclusive operating-system lock on the key's lock
//! file `<keyId>.lock` (`flock` on Unix, `LockFileEx` on Windows, through
//! [`std::fs::File::lock`]). Two processes on one machine, or two
//! [`SignerState`] values in one process, that share a directory therefore
//! take turns: the second reads the first's record and refuses a different
//! digest. The lock file is never deleted, so every process locks the same
//! file. The lock does not reach across machines: one key, one machine
//! (MK8). The key's chain records ([`crate::chain_signer`]) have a lock of
//! their own, `<keyId>.chain.lock`, which no daily request takes, so a
//! chain request never holds a daily vote or a stop. Only
//! [`SignerState::settle_stop`], off the daily driver, waits for it.
//!
//! **Durability.** Each write goes to a temporary file with a name no other
//! writer uses (process ID, a counter and 64 random bits), is flushed, then
//! replaces the record: on Windows with `MoveFileExW` and
//! `MOVEFILE_WRITE_THROUGH`, which returns only once the move is on disk; on
//! Unix with `rename` and an `fsync` of the directory.
//!
//! **Only here.** The raw signing call is crate-private
//! (`SecretKey::sign_digest`), so outside this crate a vote signature exists
//! only through [`SignerState::sign_vote`].
//!
//! A fresh install with an existing key imports its state
//! ([`SignerState::import`]) or starts an empty one that waits for the next
//! cycle ([`SignerState::create_empty`]).
//!
//! **A key that runs elsewhere** (rc.7, ARCHITECTURE.md §4.1). When the node
//! sees that its key signed a cycle this state never signed, or a second
//! vote of a cycle it did sign, the key runs on another machine (a copied
//! data folder, a restored disk image). The node stops the key
//! ([`SignerState::stop`]): a second file, `<keyId>.stopped`, written
//! durably under the key's lock, with the highest cycle the key was seen to
//! sign. While it exists [`SignerState::sign_vote`] refuses
//! ([`SignerError::Stopped`]), across restarts. [`SignerState::resume`],
//! the holder's own act once only one machine runs the key, first raises
//! the record so that the cycle seen and every one before it stay refused,
//! then removes the file. The record stays the authority: a stop never
//! lowers it, and a resume only raises it.
//!
//! The file is text, one field per line, closed by a `keccak256` check line,
//! so damage reads as "unreadable" and never as a lower cycle:
//!
//! ```text
//! 6529 validator signer state v1
//! keyId 0x<64 hex>
//! cycle <decimal>
//! digest 0x<64 hex> | none
//! check 0x<keccak256 of the lines above, each with its newline>
//! ```

use crate::bls::{SecretKey, Signature};
use crate::digests::{vote_digest, SourceClass};
#[cfg(test)]
use crate::durable::flush;
use crate::durable::{self, KeyLock};
use crate::{hex, keccak256, B32};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

const MAGIC: &str = "6529 validator signer state v1";
const STOP_MAGIC: &str = "6529 validator key seen elsewhere v1";
const EXTENSION: &str = "signer";
const STOP_EXTENSION: &str = "stopped";

/// One key's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerRecord {
    pub key_id: B32,
    /// The highest cycle signed, or for an empty state the last cycle that
    /// may not be signed.
    pub cycle: u32,
    /// The digest signed for `cycle`; `None` for an empty state, which
    /// refuses `cycle` and everything below it.
    pub digest: Option<B32>,
}

/// What the record allows for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// A new, higher cycle: record it, then sign.
    Advance,
    /// The recorded cycle and digest again: write the record again, durably,
    /// then sign.
    Resend,
}

/// Why a signature was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerError {
    /// No state for this key (P53 §5.6: refuse; import or start empty).
    Missing(PathBuf),
    /// The state exists but cannot be read or does not check.
    Unreadable(String),
    /// The cycle is at or below the recorded one with a different digest.
    Refused { recorded_cycle: u32, requested_cycle: u32 },
    /// A state already exists where a new one was to be created, or an
    /// import would lower it.
    Exists,
    /// Locking, writing or flushing the state failed, or a resume was
    /// asked of a key with chain signer records, which only
    /// [`crate::chain_signer::ChainSigner::resume`] lifts; nothing was
    /// signed.
    Io(String),
    /// The key was seen signing elsewhere ([`SignerState::stop`]): nothing
    /// is signed until [`SignerState::resume`]. `seen_cycle` is the highest
    /// cycle it was seen to sign.
    Stopped { seen_cycle: u32 },
}

impl fmt::Display for SignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SignerError::Missing(p) => write!(f, "signer state missing: {}", p.display()),
            SignerError::Unreadable(s) => write!(f, "signer state unreadable: {}", s),
            SignerError::Refused { recorded_cycle, requested_cycle } => {
                write!(f, "refused: cycle {} at or below recorded cycle {}", requested_cycle, recorded_cycle)
            }
            SignerError::Exists => f.write_str("signer state already exists or is higher"),
            SignerError::Io(s) => write!(f, "signer state write failed: {}", s),
            SignerError::Stopped { seen_cycle } => {
                write!(f, "stopped: the key was seen signing cycle {} on another machine", seen_cycle)
            }
        }
    }
}

impl std::error::Error for SignerError {}

fn io_err(e: std::io::Error) -> SignerError {
    SignerError::Io(e.to_string())
}

fn require_absent_record(path: &Path) -> Result<(), SignerError> {
    if path.try_exists().map_err(io_err)? {
        return Err(SignerError::Exists);
    }
    Ok(())
}

/// P53 §5.6's rule, without I/O.
pub fn decide(record: &SignerRecord, cycle: u32, digest: &B32) -> Result<Decision, SignerError> {
    let refused = SignerError::Refused { recorded_cycle: record.cycle, requested_cycle: cycle };
    if cycle > record.cycle {
        return Ok(Decision::Advance);
    }
    if cycle == record.cycle && record.digest == Some(*digest) {
        return Ok(Decision::Resend);
    }
    Err(refused)
}

impl SignerRecord {
    /// The file's bytes.
    pub fn encode(&self) -> String {
        let digest = match &self.digest {
            Some(d) => hex::encode0x(d),
            None => "none".into(),
        };
        let body =
            format!("{}\nkeyId {}\ncycle {}\ndigest {}\n", MAGIC, hex::encode0x(&self.key_id), self.cycle, digest);
        format!("{}check {}\n", body, hex::encode0x(&keccak256(body.as_bytes())))
    }

    /// Parse and check the file's bytes. Anything but the exact form is
    /// unreadable.
    pub fn decode(text: &str) -> Result<Self, SignerError> {
        let bad = |s: &str| SignerError::Unreadable(s.into());
        let lines: Vec<&str> = text.split_terminator('\n').collect();
        if lines.len() != 5 || !text.ends_with('\n') || lines[0] != MAGIC {
            return Err(bad("not a signer state file"));
        }
        let body_len = text.len() - lines[4].len() - 1;
        let field = |line: &str, name: &str| -> Result<String, SignerError> {
            line.strip_prefix(name)
                .and_then(|r| r.strip_prefix(' '))
                .map(str::to_string)
                .ok_or_else(|| bad(&format!("expected {}", name)))
        };
        let check = hex::decode_fixed::<32>(&field(lines[4], "check")?).map_err(|e| bad(&e))?;
        if check != keccak256(&text.as_bytes()[..body_len]) {
            return Err(bad("check line does not match"));
        }
        let key_id = hex::decode_fixed::<32>(&field(lines[1], "keyId")?).map_err(|e| bad(&e))?;
        let cycle_s = field(lines[2], "cycle")?;
        let cycle: u32 = cycle_s.parse().map_err(|_| bad("cycle"))?;
        let digest_s = field(lines[3], "digest")?;
        let digest =
            if digest_s == "none" { None } else { Some(hex::decode_fixed::<32>(&digest_s).map_err(|e| bad(&e))?) };
        let rec = SignerRecord { key_id, cycle, digest };
        // Exactly one encoding: what we read must be what we would write.
        if rec.encode() != text {
            return Err(bad("non-canonical signer state"));
        }
        Ok(rec)
    }
}

/// The text of a key's stop file: the highest cycle the key was seen to
/// sign elsewhere, closed by a `keccak256` check line as the record is.
fn encode_stop(key_id: &B32, seen_cycle: u32) -> String {
    let body = format!("{}\nkeyId {}\ncycle {}\n", STOP_MAGIC, hex::encode0x(key_id), seen_cycle);
    format!("{}check {}\n", body, hex::encode0x(&keccak256(body.as_bytes())))
}

/// A stop file's cycle; anything but the exact form is unreadable, and an
/// unreadable stop still stops (the caller refuses to sign).
fn decode_stop(key_id: &B32, text: &str) -> Result<u32, SignerError> {
    let bad = |s: &str| SignerError::Unreadable(format!("stop file: {}", s));
    let lines: Vec<&str> = text.split_terminator('\n').collect();
    if lines.len() != 4 || lines[0] != STOP_MAGIC {
        return Err(bad("not a stop file"));
    }
    let cycle = lines[2].strip_prefix("cycle ").and_then(|c| c.parse::<u32>().ok()).ok_or_else(|| bad("cycle"))?;
    if encode_stop(key_id, cycle) != text {
        return Err(bad("check line or keyId does not match"));
    }
    Ok(cycle)
}

/// The signer states of every key on this node, one file per key in `dir`,
/// for votes on one network.
///
/// **One record per chain** (the network D168). Votes on chain 1
/// (`6529-validator-1`) keep their record in `<keyId>.signer`, as before;
/// a later chain's are in `<keyId>.<tag>.signer`, its own record of the
/// same key, so a key that signed chain 1's cycle N may still sign chain 2's
/// cycle N. The two votes are different messages: each binds its chain's
/// NETWORK_ID, so neither counts on the other chain and the pair is never a
/// double vote. Within a chain the rule is unchanged: one digest per cycle.
/// The lock file and the stop file stay per key: a key seen signing on
/// another machine is stopped on every chain.
#[derive(Debug)]
pub struct SignerState {
    dir: PathBuf,
    network_id: B32,
    tag: Option<String>,
    /// The stops [`SignerState::settle_stop`] found settled, by key: the
    /// stop's cycle then. This process's view, for the status.
    settled: Mutex<BTreeMap<B32, u32>>,
}

/// Where a key's stop stands ([`SignerState::stop_state`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopState {
    /// The stop file is written, so no signature of the key starts; a chain
    /// signature past its check before it may still finish, until
    /// [`SignerState::settle_stop`] holds the chain lock.
    Stopping { seen_cycle: u32 },
    /// And no chain signature is under way: none completes from now on.
    Stopped { seen_cycle: u32 },
}

impl SignerState {
    /// Use `dir`, which must exist, for votes under `network_id`, with the
    /// record of chain 1, `<keyId>.signer`.
    pub fn open(dir: impl Into<PathBuf>, network_id: B32) -> Result<Self, SignerError> {
        let dir = dir.into();
        if !dir.is_dir() {
            return Err(SignerError::Io(format!("{} is not a directory", dir.display())));
        }
        Ok(SignerState { dir, network_id, tag: None, settled: Mutex::new(BTreeMap::new()) })
    }

    /// Use `dir` for votes under `network_id` on a later chain, with records
    /// `<keyId>.<tag>.signer` (`tag`: 1 to 64 characters of `a-z`, `0-9`
    /// and `-`, such as `6529-validator-2`).
    pub fn open_tagged(dir: impl Into<PathBuf>, network_id: B32, tag: &str) -> Result<Self, SignerError> {
        let ok = !tag.is_empty()
            && tag.len() <= 64
            && tag.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-');
        if !ok {
            return Err(SignerError::Io(format!("signer tag {tag:?}: 1 to 64 characters of a-z, 0-9 and -")));
        }
        let mut s = Self::open(dir, network_id)?;
        s.tag = Some(tag.to_string());
        Ok(s)
    }

    pub fn network_id(&self) -> &B32 {
        &self.network_id
    }

    pub fn path_for(&self, key_id: &B32) -> PathBuf {
        match &self.tag {
            None => self.dir.join(format!("{}.{}", hex::encode(key_id), EXTENSION)),
            Some(t) => self.dir.join(format!("{}.{}.{}", hex::encode(key_id), t, EXTENSION)),
        }
    }

    /// The key's stop file ([`SignerState::stop`]).
    pub fn stop_path_for(&self, key_id: &B32) -> PathBuf {
        self.dir.join(format!("{}.{}", hex::encode(key_id), STOP_EXTENSION))
    }

    /// The file every process locks before it touches the key's state.
    pub fn lock_path_for(&self, key_id: &B32) -> PathBuf {
        durable::lock_path(&self.dir, key_id)
    }

    /// Take the key's daily lock, waiting for any other holder. The chain's
    /// records ([`crate::chain_signer`]) take a lock of their own, which
    /// only [`SignerState::settle_stop`] takes here, alone.
    fn lock(&self, key_id: &B32) -> Result<KeyLock, SignerError> {
        durable::lock(&self.dir, key_id).map_err(io_err)
    }

    /// Read a key's record. A missing file is [`SignerError::Missing`].
    /// Records are replaced by an atomic rename, so a read without the lock
    /// sees one whole record; every decision to sign reads under the lock.
    pub fn load(&self, key_id: &B32) -> Result<SignerRecord, SignerError> {
        let path = self.path_for(key_id);
        let text = match fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Err(SignerError::Missing(path)),
            Err(e) => return Err(SignerError::Unreadable(e.to_string())),
        };
        let rec = SignerRecord::decode(&text)?;
        if rec.key_id != *key_id {
            return Err(SignerError::Unreadable("keyId does not match the file name".into()));
        }
        Ok(rec)
    }

    /// Start an empty state for a key that refuses every cycle up to and
    /// including `last_unsignable`. A new key passes the cycle before the
    /// first it may sign; an existing key without its state passes the
    /// current cycle, so it waits for the next one (P53 §5.6).
    pub fn create_empty(&self, key_id: &B32, last_unsignable: u32) -> Result<(), SignerError> {
        let lock = self.lock(key_id)?;
        require_absent_record(&self.path_for(key_id))?;
        self.write(&lock, &SignerRecord { key_id: *key_id, cycle: last_unsignable, digest: None })
    }

    /// Starts this chain's record of a key from the chain before it
    /// (D168): when this chain has no record of the key and `previous` (the
    /// record of chain 1, in the same directory) has one, an empty record
    /// that refuses every cycle up to and including `last_unsignable`, the
    /// cycle before this chain's first signed day. No vote of this chain can
    /// exist before that day, and the key's record on the chain before is
    /// on this machine, which runs the key (MK8). Returns whether it wrote
    /// one; a record already here is never touched.
    pub fn begin_chain(&self, key_id: &B32, previous: &SignerState, last_unsignable: u32) -> Result<bool, SignerError> {
        if previous.dir != self.dir || previous.tag == self.tag {
            return Err(SignerError::Io("the chain before must be another chain's record in the same folder".into()));
        }
        // One lock per key for every chain's record: the same file.
        let lock = self.lock(key_id)?;
        match self.load(key_id) {
            Ok(_) => return Ok(false),
            Err(SignerError::Missing(_)) => {}
            Err(e) => return Err(e),
        }
        match previous.load(key_id) {
            Ok(_) => {}
            Err(SignerError::Missing(_)) => return Ok(false),
            Err(e) => return Err(e),
        }
        self.write(&lock, &SignerRecord { key_id: *key_id, cycle: last_unsignable, digest: None })?;
        Ok(true)
    }

    /// Import a record from another installation. It never lowers a record
    /// already here.
    pub fn import(&self, record: &SignerRecord) -> Result<(), SignerError> {
        let lock = self.lock(&record.key_id)?;
        match self.load(&record.key_id) {
            Ok(existing) if existing.cycle > record.cycle => return Err(SignerError::Exists),
            Ok(existing) if existing.cycle == record.cycle && existing != *record => return Err(SignerError::Exists),
            Ok(_) | Err(SignerError::Missing(_)) => {}
            Err(e) => return Err(e),
        }
        self.write(&lock, record)
    }

    /// Sign the vote `(cycle_day, cycle_root, source_class)` with `sk`
    /// (P53 §7.2): compute `voteDigest` under this state's network, check the
    /// record under the key's lock, and put the record on disk durably before
    /// signing: the new one for a new cycle, the same one again for a resend.
    /// The only way out of this crate for a vote signature.
    pub fn sign_vote(
        &self,
        sk: &SecretKey,
        cycle_day: u32,
        cycle_root: &B32,
        source_class: SourceClass,
    ) -> Result<Signature, SignerError> {
        let digest = vote_digest(&self.network_id, cycle_day, cycle_root, source_class);
        let key_id = sk.public_key().key_id();
        let lock = self.lock(&key_id)?;
        let rec = self.load(&key_id)?;
        if let Some(seen_cycle) = self.stopped(&key_id)? {
            return Err(SignerError::Stopped { seen_cycle });
        }
        match decide(&rec, cycle_day, &digest)? {
            // The record may be in the operating system's cache only: a write whose
            // rename went through but whose flush failed leaves it there and
            // returns an error, so no vote left then. Write it again, durably,
            // before this vote leaves, so that a power loss cannot bring back
            // an older record under which another digest of this cycle would
            // be signed.
            Decision::Resend => self.write(&lock, &rec)?,
            Decision::Advance => self.write(&lock, &SignerRecord { key_id, cycle: cycle_day, digest: Some(digest) })?,
        }
        let sig = sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// The highest cycle the key was seen signing elsewhere, while it is
    /// stopped; `None` when it is not. An unreadable stop file is an error,
    /// and [`SignerState::sign_vote`] refuses on it.
    pub fn stopped(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        match fs::read_to_string(self.stop_path_for(key_id)) {
            Ok(t) => decode_stop(key_id, &t).map(Some),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(SignerError::Unreadable(e.to_string())),
        }
    }

    /// Stops the key: it was seen signing `seen_cycle` (or a second vote of
    /// it) on another machine. Written durably under the key's daily lock
    /// alone before this returns, so the daily driver that calls it never
    /// waits on a chain request, however long a chain write stalls. From
    /// then on no signature of the key starts: a daily vote and every chain
    /// request check the stop file under their own lock first. A chain
    /// signature already past its check may still finish;
    /// [`SignerState::settle_stop`], off the driver, waits for it, and
    /// [`SignerState::stop_state`] says `Stopping` until then. A stop
    /// already there keeps the higher of the two cycles. Nothing is signed
    /// with the key until the holder's resume.
    pub fn stop(&self, key_id: &B32, seen_cycle: u32) -> Result<(), SignerError> {
        let lock = self.lock(key_id)?;
        let cycle = match self.stopped(key_id) {
            Ok(Some(c)) => c.max(seen_cycle),
            Ok(None) | Err(SignerError::Unreadable(_)) => seen_cycle,
            Err(e) => return Err(e),
        };
        self.write_text(&lock, key_id, &self.stop_path_for(key_id), &encode_stop(key_id, cycle))?;
        // Settled again only by a settle after this write: one that held the
        // chain lock before it settled an older cycle, which reads lower.
        self.settled().remove(key_id);
        Ok(())
    }

    /// The stop's second step, never on the daily driver: waits for the
    /// key's chain lock, so for any chain request under way to finish or
    /// refuse, and with it held reads the stop file. While the stop file
    /// is there no chain request starts (each checks it under this lock),
    /// so from the moment this returns `Some` no chain signature of the key
    /// completes, and [`SignerState::stop_state`] says `Stopped`. `None`
    /// when the key is not stopped (a resume came first). It takes the
    /// chain lock alone, never the daily one, so it holds no daily request.
    /// An unreadable stop file stops the key all the same (cycle 0 here),
    /// and settles like any other.
    pub fn settle_stop(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let _chain = durable::chain_lock(&self.dir, key_id).map_err(io_err)?;
        let Some(cycle) = self.stop_cycle(key_id)? else { return Ok(None) };
        let mut settled = self.settled();
        let c = settled.entry(*key_id).or_insert(cycle);
        *c = (*c).max(cycle);
        Ok(Some(cycle))
    }

    /// Where the key's stop stands: `None` while it isn't stopped;
    /// `Stopping` from the stop until [`SignerState::settle_stop`] has held
    /// the chain lock after it, in this process; `Stopped` after. A stop
    /// raised to a higher cycle is `Stopping` again until settled again.
    pub fn stop_state(&self, key_id: &B32) -> Result<Option<StopState>, SignerError> {
        let Some(seen_cycle) = self.stop_cycle(key_id)? else { return Ok(None) };
        let settled = self.settled().get(key_id).is_some_and(|c| *c >= seen_cycle);
        Ok(Some(if settled { StopState::Stopped { seen_cycle } } else { StopState::Stopping { seen_cycle } }))
    }

    /// The stop's cycle, an unreadable stop file's 0: it stops the key.
    fn stop_cycle(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        match self.stopped(key_id) {
            Err(SignerError::Unreadable(_)) => Ok(Some(0)),
            r => r,
        }
    }

    fn settled(&self) -> MutexGuard<'_, BTreeMap<B32, u32>> {
        self.settled.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The holder's resume once only this machine runs the key: the record
    /// is raised so that it refuses the cycle the key was seen signing and
    /// every cycle before it (an empty record at that cycle, unless the
    /// record is already there or above), then the stop file is removed.
    /// Returns the cycle the record refuses through; `None`, and nothing
    /// changed, when the key is not stopped.
    ///
    /// A key with a chain signer record (P61 §8.6), or an attestation record
    /// (rule version 5), is refused here, and
    /// nothing changes: the stop file covers its chain signatures too, and
    /// only [`crate::chain_signer::ChainSigner::resume`] lifts it, after
    /// raising every chain record of the key over what the other machine
    /// may have signed.
    pub fn resume(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let lock = self.lock(key_id)?;
        if self.stopped(key_id)?.is_none() {
            return Ok(None);
        }
        // Its attestation records (rule version 5) count as chain records:
        // the chain signer's resume closes them too.
        let mut chain = crate::chain_signer::record_paths(&self.dir, key_id).map_err(io_err)?;
        chain.extend(crate::chain_signer::attest_paths(&self.dir, key_id).map_err(io_err)?);
        if !chain.is_empty() {
            return Err(SignerError::Io(format!(
                "the key has {} chain signer record(s): resume it through the chain signer, which raises them first",
                chain.len()
            )));
        }
        self.resume_locked(&lock, key_id)
    }

    /// [`SignerState::resume`]'s raise and removal, with the key's lock held
    /// and no check for chain records: [`crate::chain_signer::ChainSigner::resume`]
    /// calls it once it has raised them.
    pub(crate) fn resume_locked(&self, lock: &KeyLock, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let Some(seen) = self.stopped(key_id)? else { return Ok(None) };
        let rec = self.load(key_id)?;
        // Written durably before the stop file goes, also when the record is
        // already at `seen` or above: an earlier resume's raise may be in the
        // operating system's cache only (its rename went through, its flush failed), and
        // a power loss must not leave the key unstopped below `seen`.
        let raised = if seen > rec.cycle { SignerRecord { key_id: *key_id, cycle: seen, digest: None } } else { rec };
        self.write(lock, &raised)?;
        fs::remove_file(self.stop_path_for(key_id)).map_err(io_err)?;
        self.settled().remove(key_id);
        Ok(Some(seen.max(rec.cycle)))
    }

    /// A temporary file name no other writer uses.
    #[cfg(test)]
    fn tmp_path(&self, key_id: &B32) -> Result<PathBuf, SignerError> {
        durable::tmp_path(&self.dir, key_id).map_err(io_err)
    }

    /// Durable replace, with the key's lock held: write a temporary file of
    /// its own, flush it to disk, then move it over the record so that the
    /// move itself is on disk.
    fn write(&self, lock: &KeyLock, rec: &SignerRecord) -> Result<(), SignerError> {
        self.write_text(lock, &rec.key_id, &self.path_for(&rec.key_id), &rec.encode())
    }

    /// Writes `text` durably over `path`, with the key's lock held
    /// ([`durable::write_text`]).
    fn write_text(&self, lock: &KeyLock, key_id: &B32, path: &Path, text: &str) -> Result<(), SignerError> {
        durable::write_text(lock, &self.dir, key_id, path, text).map_err(io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    static N: AtomicU64 = AtomicU64::new(0);

    const NID: B32 = [0x6a; 32];

    /// A fresh directory under the system temp directory.
    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "keys-signer-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sk() -> SecretKey {
        SecretKey::from_ikm(&[42u8; 32]).unwrap()
    }

    fn root(label: &str) -> B32 {
        keccak256(label.as_bytes())
    }

    /// The files in a directory other than lock files.
    fn state_files(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| !n.ends_with(".lock"))
            .collect();
        v.sort();
        v
    }

    const NID2: B32 = [0x6b; 32];

    /// A write whose rename went through but whose flush failed leaves the
    /// new record visible and not durable, and returns an error, so nothing
    /// is signed. The same vote asked again is a resend: the record must be
    /// durable before that vote leaves, or a power loss brings back the
    /// older record and a second digest of the cycle is signed.
    #[test]
    fn a_resend_after_a_failed_flush_survives_a_power_loss() {
        let dir = temp_dir();
        let s = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        s.create_empty(&kid, 5).unwrap();
        flush::fail_next();
        assert!(matches!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode), Err(SignerError::Io(_))));
        // The record says cycle 6, but only in the operating system's cache.
        assert_eq!(s.load(&kid).unwrap().cycle, 6);
        let first = s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).unwrap();
        flush::power_loss(&dir);
        let s = SignerState::open(&dir, NID).unwrap();
        assert!(
            matches!(
                s.sign_vote(&k, 6, &root("b"), SourceClass::OwnNode),
                Err(SignerError::Refused { recorded_cycle: 6, requested_cycle: 6 })
            ),
            "a second digest of cycle 6 was signed after the power loss"
        );
        assert_eq!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).unwrap(), first);
    }

    /// A resend whose own rewrite also fails after its rename signs
    /// nothing; after a power loss the other digest of the cycle signs once,
    /// and the first never: one vote for the cycle in all.
    #[test]
    fn a_resend_whose_rewrite_fails_signs_nothing() {
        let dir = temp_dir();
        let s = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        s.create_empty(&kid, 5).unwrap();
        flush::fail_next();
        assert!(matches!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode), Err(SignerError::Io(_))));
        flush::fail_next();
        assert!(matches!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode), Err(SignerError::Io(_))));
        flush::power_loss(&dir);
        let s = SignerState::open(&dir, NID).unwrap();
        assert_eq!(s.load(&kid).unwrap().cycle, 5);
        s.sign_vote(&k, 6, &root("b"), SourceClass::OwnNode).unwrap();
        assert!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).is_err());
        assert!(s.sign_vote(&k, 6, &root("c"), SourceClass::OwnNode).is_err());
    }

    /// Every write of a record, and of a stop file, flushes what makes its
    /// rename durable before it returns: the directory on Unix, the moved
    /// file on Windows. Without that flush a power loss can bring back the
    /// record before the rename, after the vote it allowed has left.
    #[test]
    fn every_write_flushes_its_rename() {
        let dir = temp_dir();
        let s = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        let rec = s.path_for(&kid);
        s.create_empty(&kid, 5).unwrap();
        assert_eq!(flush::synced(&rec), 1);
        s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).unwrap();
        assert_eq!(flush::synced(&rec), 2, "an advance's rename was not flushed");
        s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).unwrap();
        assert_eq!(flush::synced(&rec), 3, "a resend's rename was not flushed");
        s.stop(&kid, 7).unwrap();
        assert_eq!(flush::synced(&s.stop_path_for(&kid)), 1, "a stop's rename was not flushed");
        s.resume(&kid).unwrap();
        assert_eq!(flush::synced(&rec), 4, "a resume's rename was not flushed");
    }

    /// A resume whose raise failed after its rename, then a resume that
    /// went through: the record must be durable at the cycle seen before
    /// the stop file goes, or a power loss that keeps the removal brings
    /// back the record below it, unstopped.
    #[test]
    fn a_resume_after_a_failed_flush_survives_a_power_loss() {
        let dir = temp_dir();
        let s = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        s.create_empty(&kid, 5).unwrap();
        s.stop(&kid, 9).unwrap();
        flush::fail_next();
        assert!(matches!(s.resume(&kid), Err(SignerError::Io(_))));
        assert_eq!(s.resume(&kid), Ok(Some(9)));
        flush::power_loss(&dir);
        // The removal of the stop file is kept: the worst order.
        let _ = fs::remove_file(s.stop_path_for(&kid));
        let s = SignerState::open(&dir, NID).unwrap();
        assert_eq!(s.load(&kid).unwrap().cycle, 9, "the record went back below the cycle seen elsewhere");
        assert!(s.sign_vote(&k, 9, &root("a"), SourceClass::OwnNode).is_err());
    }

    /// Without the resend, the failed write leaves nothing durable: a power
    /// loss brings back cycle 5's record, and cycle 6 may be signed once,
    /// with any digest, since none was released.
    #[test]
    fn a_failed_flush_alone_releases_nothing() {
        let dir = temp_dir();
        let s = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        s.create_empty(&kid, 5).unwrap();
        flush::fail_next();
        assert!(matches!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode), Err(SignerError::Io(_))));
        flush::power_loss(&dir);
        let s = SignerState::open(&dir, NID).unwrap();
        assert_eq!(s.load(&kid).unwrap(), SignerRecord { key_id: kid, cycle: 5, digest: None });
        s.sign_vote(&k, 6, &root("b"), SourceClass::OwnNode).unwrap();
        assert!(s.sign_vote(&k, 6, &root("a"), SourceClass::OwnNode).is_err());
    }

    /// D168: a key that signed chain 1's cycle N (an rc.8 node on Sunday)
    /// signs chain 2's cycle N after it updates; within chain 2 the rule is
    /// the same as ever; the stop file stops both chains.
    #[test]
    fn a_later_chain_has_its_own_record() {
        let dir = temp_dir();
        let one = SignerState::open(&dir, NID).unwrap();
        let two = SignerState::open_tagged(&dir, NID2, "6529-validator-2").unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        one.create_empty(&kid, 20_757).unwrap();
        // rc.8 signs Sunday on chain 1.
        let old = one.sign_vote(&k, 20_765, &root("old way"), SourceClass::OwnNode).unwrap();
        // The update: chain 2's record starts at the day before its first.
        assert_eq!(two.begin_chain(&kid, &one, 20_764), Ok(true));
        assert_eq!(two.load(&kid).unwrap(), SignerRecord { key_id: kid, cycle: 20_764, digest: None });
        // Chain 2's Sunday signs, a different message from chain 1's.
        let new = two.sign_vote(&k, 20_765, &root("new way"), SourceClass::OwnNode).unwrap();
        assert_ne!(old, new);
        // Within chain 2: a resend is the same, another digest is refused.
        assert_eq!(two.sign_vote(&k, 20_765, &root("new way"), SourceClass::OwnNode).unwrap(), new);
        assert!(matches!(
            two.sign_vote(&k, 20_765, &root("other"), SourceClass::OwnNode),
            Err(SignerError::Refused { recorded_cycle: 20_765, requested_cycle: 20_765 })
        ));
        // Chain 1's record is untouched and still refuses a second Sunday.
        assert_eq!(one.load(&kid).unwrap().cycle, 20_765);
        assert!(one.sign_vote(&k, 20_765, &root("new way"), SourceClass::OwnNode).is_err());
        // A second begin never touches chain 2's record.
        assert_eq!(two.begin_chain(&kid, &one, 20_764), Ok(false));
        assert_eq!(two.load(&kid).unwrap().cycle, 20_765);
        // The files: chain 1's name is rc.8's.
        let hexk = hex::encode(&kid);
        assert_eq!(state_files(&dir), vec![format!("{hexk}.6529-validator-2.signer"), format!("{hexk}.signer")]);
        // A stop stops both chains, and a resume raises the chain it runs on.
        two.stop(&kid, 20_770).unwrap();
        assert!(matches!(
            one.sign_vote(&k, 20_771, &root("a"), SourceClass::OwnNode),
            Err(SignerError::Stopped { .. })
        ));
        assert!(matches!(
            two.sign_vote(&k, 20_771, &root("a"), SourceClass::OwnNode),
            Err(SignerError::Stopped { .. })
        ));
        assert_eq!(two.resume(&kid).unwrap(), Some(20_770));
        assert_eq!(two.load(&kid).unwrap(), SignerRecord { key_id: kid, cycle: 20_770, digest: None });
        assert!(two.sign_vote(&k, 20_771, &root("a"), SourceClass::OwnNode).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// D168: chain 2's record starts only from a record of chain 1 on this
    /// machine; a key with neither waits for its record as on chain 1, and
    /// a damaged chain-1 record is an error, never an empty start.
    #[test]
    fn a_later_chain_starts_only_from_a_record_here() {
        let dir = temp_dir();
        let one = SignerState::open(&dir, NID).unwrap();
        let two = SignerState::open_tagged(&dir, NID2, "6529-validator-2").unwrap();
        let kid = sk().public_key().key_id();
        assert_eq!(two.begin_chain(&kid, &one, 20_764), Ok(false));
        assert!(matches!(two.load(&kid), Err(SignerError::Missing(_))));
        fs::write(one.path_for(&kid), "damaged").unwrap();
        assert!(matches!(two.begin_chain(&kid, &one, 20_764), Err(SignerError::Unreadable(_))));
        assert!(matches!(two.load(&kid), Err(SignerError::Missing(_))));
        // Same chain, or another folder: refused.
        assert!(two.begin_chain(&kid, &two, 20_764).is_err());
        let other = SignerState::open(temp_dir(), NID).unwrap();
        assert!(two.begin_chain(&kid, &other, 20_764).is_err());
        assert!(SignerState::open_tagged(&dir, NID2, "Chain 2").is_err());
        assert!(SignerState::open_tagged(&dir, NID2, "").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn create_empty_preserves_an_existing_record() {
        let dir = temp_dir();
        let state = SignerState::open(&dir, NID).unwrap();
        let id = [3; 32];
        state.create_empty(&id, 50).unwrap();
        let path = state.path_for(&id);
        let original = fs::read(&path).unwrap();
        assert_eq!(state.create_empty(&id, 12), Err(SignerError::Exists));
        assert_eq!(fs::read(&path).unwrap(), original);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn create_empty_propagates_record_lookup_errors() {
        let dir = temp_dir();
        let file = dir.join("file");
        fs::write(&file, b"ordinary file").unwrap();
        // A regular file in place of a parent directory produces ENOTDIR on Unix.
        assert!(matches!(require_absent_record(&file.join("record")), Err(SignerError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rules_without_io() {
        let rec = SignerRecord { key_id: [1; 32], cycle: 10, digest: Some([5; 32]) };
        assert_eq!(decide(&rec, 11, &[6; 32]), Ok(Decision::Advance));
        assert_eq!(decide(&rec, 10, &[5; 32]), Ok(Decision::Resend));
        assert!(decide(&rec, 10, &[6; 32]).is_err());
        assert!(decide(&rec, 9, &[5; 32]).is_err());
        let empty = SignerRecord { key_id: [1; 32], cycle: 10, digest: None };
        assert!(decide(&empty, 10, &[0; 32]).is_err());
        assert_eq!(decide(&empty, 11, &[0; 32]), Ok(Decision::Advance));
    }

    #[test]
    fn refuses_when_missing_and_signs_once_per_cycle() {
        let dir = temp_dir();
        let st = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        let (ra, rb) = (root("A"), root("B"));
        let d1 = vote_digest(&NID, 100, &ra, SourceClass::OwnNode);

        assert!(matches!(st.sign_vote(&k, 100, &ra, SourceClass::OwnNode), Err(SignerError::Missing(_))));
        st.create_empty(&kid, 99).unwrap();
        assert_eq!(st.create_empty(&kid, 99), Err(SignerError::Exists));

        let s1 = st.sign_vote(&k, 100, &ra, SourceClass::OwnNode).unwrap();
        assert!(k.public_key().verify(&d1, &s1));
        assert_eq!(st.load(&kid).unwrap(), SignerRecord { key_id: kid, cycle: 100, digest: Some(d1) });
        // A resend is allowed and gives the same signature.
        assert_eq!(st.sign_vote(&k, 100, &ra, SourceClass::OwnNode).unwrap(), s1);
        // A second, different vote for the cycle is refused: another root, or
        // the same root under the other source class.
        assert!(matches!(st.sign_vote(&k, 100, &rb, SourceClass::OwnNode), Err(SignerError::Refused { .. })));
        assert!(matches!(st.sign_vote(&k, 100, &ra, SourceClass::Verified), Err(SignerError::Refused { .. })));
        // A new cycle advances; the old one is then refused.
        st.sign_vote(&k, 101, &ra, SourceClass::OwnNode).unwrap();
        assert!(matches!(st.sign_vote(&k, 100, &ra, SourceClass::OwnNode), Err(SignerError::Refused { .. })));

        // The state survives a restart.
        let st2 = SignerState::open(&dir, NID).unwrap();
        assert_eq!(st2.load(&kid).unwrap().cycle, 101);
        assert!(st2.sign_vote(&k, 101, &rb, SourceClass::OwnNode).is_err());
        // No temporary file is left behind; the lock file stays.
        assert_eq!(state_files(&dir), vec![format!("{}.signer", hex::encode(&kid))]);
        assert!(st.lock_path_for(&kid).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The cycle checked is the cycle signed: the digest is computed from
    /// the vote's own fields under the state's network, so a caller cannot
    /// record one cycle and sign another's digest.
    #[test]
    fn the_signed_digest_is_the_recorded_one() {
        let dir = temp_dir();
        let st = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        st.create_empty(&kid, 4).unwrap();
        let r = root("five");
        let s = st.sign_vote(&k, 5, &r, SourceClass::Verified).unwrap();
        let rec = st.load(&kid).unwrap();
        assert_eq!(rec.cycle, 5);
        assert_eq!(rec.digest, Some(vote_digest(&NID, 5, &r, SourceClass::Verified)));
        assert!(k.public_key().verify(&rec.digest.unwrap(), &s));
        // Not valid for any other cycle, network or class.
        assert!(!k.public_key().verify(&vote_digest(&NID, 6, &r, SourceClass::Verified), &s));
        assert!(!k.public_key().verify(&vote_digest(&[0; 32], 5, &r, SourceClass::Verified), &s));
        assert!(!k.public_key().verify(&vote_digest(&NID, 5, &r, SourceClass::OwnNode), &s));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two `SignerState` values on one directory, racing from a barrier,
    /// many times: exactly one signature for the cycle is ever released.
    #[test]
    fn two_states_on_one_directory_release_one_signature() {
        let base = temp_dir();
        let k = Arc::new(sk());
        let kid = k.public_key().key_id();
        for t in 0..300 {
            let dir = base.join(t.to_string());
            fs::create_dir_all(&dir).unwrap();
            SignerState::open(&dir, NID).unwrap().create_empty(&kid, 99).unwrap();
            let bar = Arc::new(Barrier::new(2));
            let hs: Vec<_> = [root("A"), root("B")]
                .into_iter()
                .map(|r| {
                    let (dir, bar, k) = (dir.clone(), bar.clone(), k.clone());
                    std::thread::spawn(move || {
                        let st = SignerState::open(&dir, NID).unwrap();
                        bar.wait();
                        st.sign_vote(&k, 100, &r, SourceClass::OwnNode).map(|s| (r, s))
                    })
                })
                .collect();
            let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
            let signed: Vec<&(B32, Signature)> = rs.iter().filter_map(|r| r.as_ref().ok()).collect();
            assert_eq!(signed.len(), 1, "trial {}: {:?}", t, rs);
            assert!(rs.iter().any(|r| matches!(r, Err(SignerError::Refused { .. }))));
            // The record is the vote that was released.
            let rec = SignerState::open(&dir, NID).unwrap().load(&kid).unwrap();
            assert_eq!(rec.digest, Some(vote_digest(&NID, 100, &signed[0].0, SourceClass::OwnNode)));
            assert_eq!(state_files(&dir).len(), 1);
        }
        let _ = fs::remove_dir_all(&base);
    }

    const CHILD_DIR: &str = "KEYS_SIGNER_CHILD_DIR";
    const CHILD_ROOT: &str = "KEYS_SIGNER_CHILD_ROOT";

    /// The child half of [`two_processes_release_one_signature`]: it acts
    /// only when the parent spawns this test binary with the environment set.
    #[test]
    fn signer_child_process() {
        let (Some(dir), Ok(label)) = (std::env::var_os(CHILD_DIR), std::env::var(CHILD_ROOT)) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let st = SignerState::open(&dir, NID).unwrap();
        // Wait for the parent's start signal, so the children race.
        let go = dir.join("go");
        let t0 = std::time::Instant::now();
        while !go.exists() {
            assert!(t0.elapsed().as_secs() < 60, "no start signal");
            std::thread::yield_now();
        }
        let r = root(&label);
        match st.sign_vote(&sk(), 100, &r, SourceClass::OwnNode) {
            Ok(s) => println!("RESULT SIGNED {} {}", label, hex::encode(s.as_bytes())),
            Err(SignerError::Refused { .. }) => println!("RESULT REFUSED {}", label),
            Err(e) => println!("RESULT ERROR {} {}", label, e),
        }
    }

    /// Three real OS processes (this test binary, spawned again) on one
    /// directory and one key, racing for cycle 100 with different roots,
    /// many times: exactly one signature per cycle is released.
    #[test]
    fn two_processes_release_one_signature() {
        if std::env::var_os(CHILD_DIR).is_some() {
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let base = temp_dir();
        let k = sk();
        let kid = k.public_key().key_id();
        let pk = k.public_key();
        for t in 0..100 {
            let dir = base.join(t.to_string());
            fs::create_dir_all(&dir).unwrap();
            SignerState::open(&dir, NID).unwrap().create_empty(&kid, 99).unwrap();
            let children: Vec<_> = ["A", "B", "C"]
                .iter()
                .map(|label| {
                    std::process::Command::new(&exe)
                        .args(["--exact", "signer::tests::signer_child_process", "--nocapture", "--test-threads=1"])
                        .env(CHILD_DIR, &dir)
                        .env(CHILD_ROOT, label)
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .unwrap()
                })
                .collect();
            fs::write(dir.join("go"), b"go").unwrap();
            let mut signed = Vec::new();
            let mut refused = 0;
            for c in children {
                let out = c.wait_with_output().unwrap();
                assert!(out.status.success());
                let text = String::from_utf8(out.stdout).unwrap();
                // libtest prints the test's name on the same line first.
                let line = text.lines().find_map(|l| l.find("RESULT ").map(|i| &l[i..])).expect("child result");
                let f: Vec<&str> = line.split(' ').collect();
                match f[1] {
                    "SIGNED" => signed.push((f[2].to_string(), f[3].to_string())),
                    "REFUSED" => refused += 1,
                    _ => panic!("trial {}: {}", t, line),
                }
            }
            assert_eq!(signed.len(), 1, "trial {}: {:?}", t, signed);
            assert_eq!(refused, 2);
            let (label, sig) = &signed[0];
            let d = vote_digest(&NID, 100, &root(label), SourceClass::OwnNode);
            let sig = Signature::from_bytes(&hex::decode(sig).unwrap()).unwrap();
            assert!(pk.verify(&d, &sig));
            assert_eq!(SignerState::open(&dir, NID).unwrap().load(&kid).unwrap().digest, Some(d));
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn temporary_names_are_unique() {
        let dir = temp_dir();
        let st = SignerState::open(&dir, NID).unwrap();
        let names: std::collections::BTreeSet<PathBuf> = (0..1000).map(|_| st.tmp_path(&[1; 32]).unwrap()).collect();
        assert_eq!(names.len(), 1000);
        // A stale temporary file from a crashed writer of the old naming is
        // never written into or mistaken for the record.
        let k = sk();
        let kid = k.public_key().key_id();
        fs::write(dir.join(format!("{}.signer.tmp", hex::encode(&kid))), b"stale").unwrap();
        st.create_empty(&kid, 1).unwrap();
        st.sign_vote(&k, 2, &root("x"), SourceClass::OwnNode).unwrap();
        assert_eq!(st.load(&kid).unwrap().cycle, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn damaged_state_is_unreadable_and_refuses() {
        let dir = temp_dir();
        let st = SignerState::open(&dir, NID).unwrap();
        let k = sk();
        let kid = k.public_key().key_id();
        st.create_empty(&kid, 5).unwrap();
        st.sign_vote(&k, 6, &root("six"), SourceClass::OwnNode).unwrap();
        let p = st.path_for(&kid);
        let text = fs::read_to_string(&p).unwrap();

        // Lowering the cycle by hand breaks the check line.
        fs::write(&p, text.replace("cycle 6", "cycle 2")).unwrap();
        assert!(matches!(st.sign_vote(&k, 6, &root("other"), SourceClass::OwnNode), Err(SignerError::Unreadable(_))));
        // Truncation, too.
        fs::write(&p, &text[..text.len() / 2]).unwrap();
        assert!(matches!(st.load(&kid), Err(SignerError::Unreadable(_))));
        // A record for another key under this key's name.
        let other = SignerRecord { key_id: [9; 32], cycle: 1, digest: None };
        fs::write(&p, other.encode()).unwrap();
        assert!(matches!(st.load(&kid), Err(SignerError::Unreadable(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_never_lowers() {
        let dir = temp_dir();
        let st = SignerState::open(&dir, NID).unwrap();
        let rec = SignerRecord { key_id: [3; 32], cycle: 50, digest: Some([1; 32]) };
        st.import(&rec).unwrap();
        assert_eq!(st.import(&SignerRecord { cycle: 49, ..rec }), Err(SignerError::Exists));
        assert_eq!(st.import(&SignerRecord { digest: Some([2; 32]), ..rec }), Err(SignerError::Exists));
        st.import(&rec).unwrap();
        st.import(&SignerRecord { cycle: 51, ..rec }).unwrap();
        assert_eq!(st.load(&[3; 32]).unwrap().cycle, 51);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encoding_round_trip() {
        for rec in [
            SignerRecord { key_id: [1; 32], cycle: 20_737, digest: Some([2; 32]) },
            SignerRecord { key_id: [1; 32], cycle: 0, digest: None },
        ] {
            assert_eq!(SignerRecord::decode(&rec.encode()).unwrap(), rec);
        }
        let t = SignerRecord { key_id: [1; 32], cycle: 7, digest: None }.encode();
        assert!(SignerRecord::decode(&t.replace("cycle 7", "cycle 07")).is_err());
        assert!(SignerRecord::decode(&format!("{}\n", t)).is_err());
    }

    /// rc.7: a key seen signing elsewhere is stopped; the stop outlasts a
    /// new process; a resume raises the record over the cycle seen first.
    #[test]
    fn a_stopped_key_signs_nothing_until_resumed_and_then_not_the_cycles_seen() {
        let dir = temp_dir();
        let k = sk();
        let id = k.public_key().key_id();
        let st = SignerState::open(&dir, NID).unwrap();
        st.create_empty(&id, 9).unwrap();
        st.sign_vote(&k, 10, &root("a"), SourceClass::Verified).unwrap();
        assert_eq!(st.stopped(&id).unwrap(), None);
        // Another machine signed cycle 12 with this key.
        st.stop(&id, 12).unwrap();
        st.stop(&id, 11).unwrap();
        assert_eq!(st.stopped(&id).unwrap(), Some(12), "the higher cycle stays");
        let again = SignerState::open(&dir, NID).unwrap();
        for c in [10, 11, 13] {
            assert_eq!(
                again.sign_vote(&k, c, &root("a"), SourceClass::Verified),
                Err(SignerError::Stopped { seen_cycle: 12 }),
                "cycle {c}, even a resend"
            );
        }
        assert_eq!(again.load(&id).unwrap().cycle, 10, "a stop never touches the record");
        // The holder resumes: 12 and below stay refused, 13 signs.
        assert_eq!(again.resume(&id).unwrap(), Some(12));
        assert_eq!(again.stopped(&id).unwrap(), None);
        assert_eq!(again.load(&id).unwrap(), SignerRecord { key_id: id, cycle: 12, digest: None });
        assert!(again.sign_vote(&k, 12, &root("a"), SourceClass::Verified).is_err());
        assert!(again.sign_vote(&k, 13, &root("a"), SourceClass::Verified).is_ok());
        assert_eq!(again.resume(&id).unwrap(), None, "not stopped: nothing changes");
    }

    /// A second vote of a cycle this state signed: the stop names that
    /// cycle, and a resume keeps the record that signed it.
    #[test]
    fn a_resume_never_lowers_the_record() {
        let dir = temp_dir();
        let k = sk();
        let id = k.public_key().key_id();
        let st = SignerState::open(&dir, NID).unwrap();
        st.create_empty(&id, 4).unwrap();
        st.sign_vote(&k, 8, &root("a"), SourceClass::Verified).unwrap();
        let before = st.load(&id).unwrap();
        st.stop(&id, 6).unwrap();
        assert_eq!(st.resume(&id).unwrap(), Some(8));
        assert_eq!(st.load(&id).unwrap(), before);
        assert!(st.sign_vote(&k, 8, &root("a"), SourceClass::Verified).is_ok(), "its own resend");
    }

    /// A damaged stop file still stops; one for another key is unreadable.
    #[test]
    fn a_damaged_stop_file_stops() {
        let dir = temp_dir();
        let k = sk();
        let id = k.public_key().key_id();
        let st = SignerState::open(&dir, NID).unwrap();
        st.create_empty(&id, 4).unwrap();
        fs::write(st.stop_path_for(&id), "6529 validator key seen elsewhere v1\nkeyId 0x00\ncycle 5\ncheck 0x00\n")
            .unwrap();
        assert!(matches!(st.stopped(&id), Err(SignerError::Unreadable(_))));
        assert!(matches!(st.sign_vote(&k, 5, &root("a"), SourceClass::Verified), Err(SignerError::Unreadable(_))));
        st.stop(&id, 7).unwrap();
        assert_eq!(st.stopped(&id).unwrap(), Some(7), "a stop over a damaged one is readable again");
        let other = [9u8; 32];
        fs::write(st.stop_path_for(&other), encode_stop(&id, 7)).unwrap();
        assert!(st.stopped(&other).is_err());
    }
}
