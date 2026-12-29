//! [`FileStore`]: the node's [`Store`] under `<data>/node/`
//! (ARCHITECTURE.md, "Store layout").
//!
//! ```text
//! node/cycles/<day>.json                         CycleRecord (JSON)
//! node/objects/<day>/<kind>/<seq>-<keccak256 hex>.ce   protocol objects, CE bytes
//! node/rosters/<rosterRoot hex>.ce               Roster objects
//! node/weights/<day>.bin                         IdentityWeights (ARCHITECTURE.md's layout)
//! node/books/<book>.bin                          grants, lease, exclusions, alerts, settings
//! ```
//!
//! Every write: a uniquely named temporary file in the same directory,
//! flushed, renamed over the target, the directory flushed (as the signer
//! state does, P53 §5.6). A crash leaves the old file or the new one, and at
//! most a temporary file, which [`FileStore::open`] removes.
//!
//! Integrity: an object's file name is the keccak256 of its bytes, checked
//! on every read; weights and books end in a SHA-256 of what precedes it; a
//! cycle record must parse. A file that fails its check reads as
//! [`PortError::Invalid`] (the node raises an AL2 and rebuilds what it can
//! from peers; the signer state is never rebuilt from peers).
//!
//! Objects keep the order they were first kept in: each file name starts
//! with a sequence number, one above the highest in its directory.

use node_api::ports::{BookKind, ObjectKind, Store};
use node_api::status::CycleRecord;
use node_api::types::{Address, IdentityWeights};
use node_api::{PortError, B32};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

const TMP_SUFFIX: &str = ".tmp";
/// The settings' file, among the books.
pub const SETTINGS_FILE: &str = "settings.json";
/// The field of a cycle file that holds the state of the cycle's machine
/// ([`node_api::sm::cycle`]), beside the record's own fields.
pub const CYCLE_STATE_FIELD: &str = "machine";

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// The directory name of an object kind.
pub fn kind_dir(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Vote => "votes",
        ObjectKind::Certificate => "certificates",
        ObjectKind::CycleReport => "cycle-reports",
        ObjectKind::CompareReport => "compare-reports",
        ObjectKind::Evidence => "evidence",
        ObjectKind::ReceivedCertificate => "received-certificates",
    }
}

/// The file name of a book.
pub fn book_file(book: BookKind) -> &'static str {
    match book {
        BookKind::Grants => "grants.bin",
        BookKind::Lease => "lease.bin",
        BookKind::Exclusions => "exclusions.bin",
        BookKind::Alerts => "alerts.json",
        BookKind::Settings => SETTINGS_FILE,
    }
}

fn bare_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn io(e: std::io::Error) -> PortError {
    PortError::Io(e.to_string())
}

/// Writes `bytes` to `dir/name` durably: temporary file, flush, rename,
/// directory flush.
///
/// # Errors
///
/// I/O.
pub fn write_durably(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_with_mode(dir, name, bytes, false)
}

/// As `write_durably`, with owner-only creation on Unix for signer files.
pub(crate) fn write_private_durably(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    write_with_mode(dir, name, bytes, true)
}

fn write_with_mode(dir: &Path, name: &str, bytes: &[u8], private: bool) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(e.to_string()))?;
    let tmp = dir.join(format!(
        ".{name}.{}.{}.{}{TMP_SUFFIX}",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        bare_hex(&r)
    ));
    let target = dir.join(name);
    let written = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        if private {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private;
        let mut f = options.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, &target)?;
        sync_after_rename(dir, &target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    written
}

/// The name in `dir` a file of `bytes` is kept under as `name`
/// ([`Store::set_aside_cycle`]): `name` when free or when it holds those
/// bytes already, else the first free `name.<n>`.
fn kept_name(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<String> {
    let mut to = name.to_string();
    for n in 1u32.. {
        match fs::read(dir.join(&to)) {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(to),
            Ok(b) if b == bytes => return Ok(to),
            _ => to = format!("{name}.{n}"),
        }
    }
    Err(std::io::Error::other(format!("no free name for {name} in {}", dir.display())))
}

/// Renames `from`, a file in `dir` already flushed to disk, to `name` in
/// `dir`, replacing any file there, and flushes the rename: after a crash
/// `name` is the old file or the new one, whole.
pub fn rename_durably(dir: &Path, from: &Path, name: &str) -> std::io::Result<()> {
    let target = dir.join(name);
    fs::rename(from, &target)?;
    sync_after_rename(dir, &target)
}

#[cfg(unix)]
fn sync_after_rename(dir: &Path, _target: &Path) -> std::io::Result<()> {
    std::fs::File::open(dir)?.sync_all()
}

#[cfg(not(unix))]
fn sync_after_rename(_dir: &Path, target: &Path) -> std::io::Result<()> {
    // No directory handle to flush: flush the renamed file (its metadata
    // goes with it on NTFS's journal).
    OpenOptions::new().write(true).open(target)?.sync_all()
}

/// `bytes || SHA-256(bytes)`.
pub fn seal(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.extend_from_slice(&Sha256::digest(bytes));
    out
}

/// The bytes of a [`seal`]ed file, if its checksum holds.
pub fn unseal(sealed: &[u8]) -> Option<&[u8]> {
    if sealed.len() < 32 {
        return None;
    }
    let (body, sum) = sealed.split_at(sealed.len() - 32);
    (Sha256::digest(body).as_slice() == sum).then_some(body)
}

/// ARCHITECTURE.md's weights layout: `bytes32 weightBasis || uint32
/// cycleDay || uint64 networkTDH || uint32 n || n x (bytes32 cid || uint64
/// tdh || uint8 k || k x address)`, cids ascending, big-endian. (The
/// trailing SHA-256 is [`seal`]'s.)
pub fn encode_weights(w: &IdentityWeights) -> Vec<u8> {
    let mut out = Vec::with_capacity(48 + w.identity_tdh.len() * 64);
    out.extend_from_slice(&w.weight_basis);
    out.extend_from_slice(&w.cycle_day.to_be_bytes());
    out.extend_from_slice(&w.network_tdh.to_be_bytes());
    let cids: Vec<&B32> = w.identity_tdh.keys().chain(w.identity_wallets.keys()).collect();
    let mut cids: Vec<B32> = cids.into_iter().copied().collect();
    cids.sort();
    cids.dedup();
    out.extend_from_slice(&(cids.len() as u32).to_be_bytes());
    for cid in &cids {
        out.extend_from_slice(cid);
        out.extend_from_slice(&w.identity_tdh.get(cid).copied().unwrap_or(0).to_be_bytes());
        let wallets = w.identity_wallets.get(cid).map(Vec::as_slice).unwrap_or(&[]);
        out.push(wallets.len().min(255) as u8);
        for a in wallets.iter().take(255) {
            out.extend_from_slice(&a.0);
        }
    }
    out
}

/// The inverse of [`encode_weights`].
///
/// # Errors
///
/// Truncated, trailing or unordered input.
pub fn decode_weights(b: &[u8]) -> Result<IdentityWeights, String> {
    struct R<'a>(&'a [u8]);
    impl<'a> R<'a> {
        fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
            if self.0.len() < n {
                return Err("weights: truncated".into());
            }
            let (a, b) = self.0.split_at(n);
            self.0 = b;
            Ok(a)
        }
        fn b32(&mut self) -> Result<B32, String> {
            let mut x = [0u8; 32];
            x.copy_from_slice(self.take(32)?);
            Ok(x)
        }
        fn u32(&mut self) -> Result<u32, String> {
            let mut x = [0u8; 4];
            x.copy_from_slice(self.take(4)?);
            Ok(u32::from_be_bytes(x))
        }
        fn u64(&mut self) -> Result<u64, String> {
            let mut x = [0u8; 8];
            x.copy_from_slice(self.take(8)?);
            Ok(u64::from_be_bytes(x))
        }
    }
    let mut r = R(b);
    let weight_basis = r.b32()?;
    let cycle_day = r.u32()?;
    let network_tdh = r.u64()?;
    let n = r.u32()? as usize;
    // Each entry is at least 41 bytes: check before allocating.
    if n > r.0.len() / 41 {
        return Err("weights: count beyond the data".into());
    }
    let mut identity_tdh = BTreeMap::new();
    let mut identity_wallets = BTreeMap::new();
    let mut last: Option<B32> = None;
    for _ in 0..n {
        let cid = r.b32()?;
        if last.is_some_and(|l| l >= cid) {
            return Err("weights: cids not ascending".into());
        }
        last = Some(cid);
        let tdh = r.u64()?;
        let k = r.take(1)?[0] as usize;
        let mut wallets = Vec::with_capacity(k);
        for _ in 0..k {
            let mut a = [0u8; 20];
            a.copy_from_slice(r.take(20)?);
            wallets.push(Address(a));
        }
        identity_tdh.insert(cid, tdh);
        identity_wallets.insert(cid, wallets);
    }
    if !r.0.is_empty() {
        return Err("weights: trailing bytes".into());
    }
    Ok(IdentityWeights { cycle_day, weight_basis, network_tdh, identity_tdh, identity_wallets })
}

#[derive(Debug, Default)]
struct ObjIndex {
    hashes: HashSet<B32>,
    next: u64,
}

/// The store on disk.
#[derive(Debug)]
pub struct FileStore {
    root: PathBuf,
    index: Mutex<HashMap<(u32, ObjectKind), ObjIndex>>,
}

impl FileStore {
    /// Opens (creating) the store at `root` (`<data>/node`), and removes
    /// temporary files a crash left behind.
    ///
    /// # Errors
    ///
    /// I/O.
    pub fn open(root: &Path) -> Result<Self, PortError> {
        for d in ["cycles", "objects", "rosters", "weights", "books"] {
            fs::create_dir_all(root.join(d)).map_err(io)?;
        }
        let s = FileStore { root: root.to_path_buf(), index: Mutex::new(HashMap::new()) };
        s.remove_temporaries(&s.root, 0);
        Ok(s)
    }

    /// The store at `root`, for reading beside a running node (`validator
    /// verify cert`, `validator cert export`): nothing is created and no
    /// temporary file is removed, since one may be the running node's write
    /// in progress ([`FileStore::open`] removes them, for the node itself).
    ///
    /// # Errors
    ///
    /// No store at `root`.
    pub fn open_existing(root: &Path) -> Result<Self, PortError> {
        if !root.join("objects").is_dir() && !root.join("books").is_dir() {
            return Err(PortError::Unavailable(format!("no node store at {}", root.display())));
        }
        Ok(FileStore { root: root.to_path_buf(), index: Mutex::new(HashMap::new()) })
    }

    /// The store's directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn remove_temporaries(&self, dir: &Path, depth: u32) {
        let Ok(rd) = fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let p = e.path();
            if p.is_dir() {
                if depth < 3 {
                    self.remove_temporaries(&p, depth + 1);
                }
            } else if e.file_name().to_string_lossy().ends_with(TMP_SUFFIX) {
                let _ = fs::remove_file(&p);
            }
        }
    }

    fn cycles_dir(&self) -> PathBuf {
        self.root.join("cycles")
    }

    fn objects_dir(&self, day: u32, kind: ObjectKind) -> PathBuf {
        self.root.join("objects").join(day.to_string()).join(kind_dir(kind))
    }

    fn lock_index(&self) -> std::sync::MutexGuard<'_, HashMap<(u32, ObjectKind), ObjIndex>> {
        self.index.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The object files of a directory in their kept order: (seq, hash,
    /// path).
    fn listing(dir: &Path) -> Result<Vec<(u64, B32, PathBuf)>, PortError> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(io(e)),
        };
        let mut out = Vec::new();
        for e in rd {
            let e = e.map_err(io)?;
            let name = e.file_name().to_string_lossy().into_owned();
            let Some(stem) = name.strip_suffix(".ce") else { continue };
            let Some((seq, hash)) = stem.split_once('-') else { continue };
            let (Ok(seq), Ok(hash)) = (seq.parse::<u64>(), keys::hex::decode_fixed::<32>(hash)) else { continue };
            out.push((seq, hash, e.path()));
        }
        out.sort();
        Ok(out)
    }

    fn ensure_index<'a>(
        &self,
        idx: &'a mut HashMap<(u32, ObjectKind), ObjIndex>,
        day: u32,
        kind: ObjectKind,
    ) -> Result<&'a mut ObjIndex, PortError> {
        match idx.entry((day, kind)) {
            std::collections::hash_map::Entry::Occupied(e) => Ok(e.into_mut()),
            std::collections::hash_map::Entry::Vacant(e) => {
                let mut o = ObjIndex::default();
                for (seq, h, _) in Self::listing(&self.objects_dir(day, kind))? {
                    o.hashes.insert(h);
                    o.next = o.next.max(seq + 1);
                }
                Ok(e.insert(o))
            }
        }
    }

    /// The objects of `listed`, in its order, each checked against its
    /// hash.
    fn read_all(listed: Vec<(u64, B32, PathBuf)>) -> Result<Vec<Vec<u8>>, PortError> {
        let mut out = Vec::new();
        for (_, hash, path) in listed {
            let Some(b) = Self::read_checked(&path)? else { continue };
            if keys::keccak256(&b) != hash {
                return Err(PortError::Invalid(format!("object {} fails its hash", path.display())));
            }
            out.push(b);
        }
        Ok(out)
    }

    fn read_checked(path: &Path) -> Result<Option<Vec<u8>>, PortError> {
        match fs::read(path) {
            Ok(b) => Ok(Some(b)),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io(e)),
        }
    }
}

impl Store for FileStore {
    fn cycle(&self, day: u32) -> Result<Option<CycleRecord>, PortError> {
        let Some(b) = Self::read_checked(&self.cycles_dir().join(format!("{day}.json")))? else { return Ok(None) };
        let r: CycleRecord =
            serde_json::from_slice(&b).map_err(|e| PortError::Invalid(format!("cycle record {day}: {e}")))?;
        if r.day != day {
            return Err(PortError::Invalid(format!("cycle record {day} names cycle {}", r.day)));
        }
        Ok(Some(r))
    }

    fn put_cycle(&self, record: &CycleRecord) -> Result<(), PortError> {
        let json = serde_json::to_vec_pretty(record).map_err(|e| PortError::Invalid(e.to_string()))?;
        write_durably(&self.cycles_dir(), &format!("{}.json", record.day), &json).map_err(io)
    }

    fn cycle_with_state(&self, day: u32) -> Result<Option<(CycleRecord, Option<serde_json::Value>)>, PortError> {
        let Some(b) = Self::read_checked(&self.cycles_dir().join(format!("{day}.json")))? else { return Ok(None) };
        let invalid = |e: serde_json::Error| PortError::Invalid(format!("cycle record {day}: {e}"));
        let mut v: serde_json::Value = serde_json::from_slice(&b).map_err(invalid)?;
        let state = v.as_object_mut().and_then(|o| o.remove(CYCLE_STATE_FIELD));
        let r: CycleRecord = serde_json::from_value(v).map_err(invalid)?;
        if r.day != day {
            return Err(PortError::Invalid(format!("cycle record {day} names cycle {}", r.day)));
        }
        Ok(Some((r, state)))
    }

    fn put_cycle_with_state(&self, record: &CycleRecord, state: &node_api::sm::cycle::Cycle) -> Result<(), PortError> {
        // The record's own fields, as the API serves them, and the state in
        // one more field: a build that does not know it reads the record.
        #[derive(serde::Serialize)]
        struct File<'a> {
            #[serde(flatten)]
            record: &'a CycleRecord,
            #[serde(rename = "machine")]
            machine: &'a node_api::sm::cycle::Cycle,
        }
        let json = serde_json::to_vec_pretty(&File { record, machine: state })
            .map_err(|e| PortError::Invalid(e.to_string()))?;
        write_durably(&self.cycles_dir(), &format!("{}.json", record.day), &json).map_err(io)
    }

    fn cycle_days(&self) -> Result<Vec<u32>, PortError> {
        let mut days = Vec::new();
        for e in fs::read_dir(self.cycles_dir()).map_err(io)? {
            let e = e.map_err(io)?;
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(d) = name.strip_suffix(".json").and_then(|s| s.parse::<u32>().ok()) {
                days.push(d);
            }
        }
        days.sort_unstable();
        Ok(days)
    }

    fn put_object(&self, day: u32, kind: ObjectKind, ce: &[u8]) -> Result<bool, PortError> {
        let hash = keys::keccak256(ce);
        let mut idx = self.lock_index();
        let o = self.ensure_index(&mut idx, day, kind)?;
        if o.hashes.contains(&hash) {
            return Ok(false);
        }
        let name = format!("{:010}-{}.ce", o.next, bare_hex(&hash));
        write_durably(&self.objects_dir(day, kind), &name, ce).map_err(io)?;
        o.next += 1;
        o.hashes.insert(hash);
        Ok(true)
    }

    fn objects(&self, day: u32, kind: ObjectKind) -> Result<Vec<Vec<u8>>, PortError> {
        Self::read_all(Self::listing(&self.objects_dir(day, kind))?)
    }

    /// The listing's names alone are read for the whole directory; only the
    /// newest `max` files are read and checked.
    fn newest_objects(&self, day: u32, kind: ObjectKind, max: usize) -> Result<Vec<Vec<u8>>, PortError> {
        let mut listed = Self::listing(&self.objects_dir(day, kind))?;
        listed.reverse();
        listed.truncate(max);
        Self::read_all(listed)
    }

    fn put_roster(&self, roster_root: &B32, ce: &[u8]) -> Result<(), PortError> {
        let dir = self.root.join("rosters");
        let name = format!("{}.ce", bare_hex(roster_root));
        if dir.join(&name).exists() {
            return Ok(());
        }
        write_durably(&dir, &name, &seal(ce)).map_err(io)
    }

    fn roster(&self, roster_root: &B32) -> Result<Option<Vec<u8>>, PortError> {
        let path = self.root.join("rosters").join(format!("{}.ce", bare_hex(roster_root)));
        let Some(b) = Self::read_checked(&path)? else { return Ok(None) };
        unseal(&b)
            .map(|x| Some(x.to_vec()))
            .ok_or_else(|| PortError::Invalid(format!("roster {} fails its checksum", path.display())))
    }

    fn put_weights(&self, weights: &IdentityWeights) -> Result<(), PortError> {
        write_durably(
            &self.root.join("weights"),
            &format!("{}.bin", weights.cycle_day),
            &seal(&encode_weights(weights)),
        )
        .map_err(io)
    }

    fn weights(&self, day: u32) -> Result<Option<IdentityWeights>, PortError> {
        let path = self.root.join("weights").join(format!("{day}.bin"));
        let Some(b) = Self::read_checked(&path)? else { return Ok(None) };
        let body = unseal(&b).ok_or_else(|| PortError::Invalid(format!("weights {day} fail their checksum")))?;
        let w = decode_weights(body).map_err(PortError::Invalid)?;
        if w.cycle_day != day {
            return Err(PortError::Invalid(format!("weights {day} name cycle {}", w.cycle_day)));
        }
        Ok(Some(w))
    }

    fn put_book(&self, book: BookKind, bytes: &[u8]) -> Result<(), PortError> {
        write_durably(&self.root.join("books"), book_file(book), &seal(bytes)).map_err(io)
    }

    fn book(&self, book: BookKind) -> Result<Option<Vec<u8>>, PortError> {
        let path = self.root.join("books").join(book_file(book));
        let Some(b) = Self::read_checked(&path)? else { return Ok(None) };
        unseal(&b)
            .map(|x| Some(x.to_vec()))
            .ok_or_else(|| PortError::Invalid(format!("book {} fails its checksum", path.display())))
    }

    fn prune(&self, keep_from: u32) -> Result<(), PortError> {
        // Objects.
        let objects = self.root.join("objects");
        for e in fs::read_dir(&objects).map_err(io)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Ok(day) = name.parse::<u32>() {
                if day < keep_from {
                    fs::remove_dir_all(e.path()).map_err(io)?;
                    self.lock_index().retain(|(d, _), _| *d != day);
                }
            }
        }
        // Weights.
        for e in fs::read_dir(self.root.join("weights")).map_err(io)?.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(day) = name.strip_suffix(".bin").and_then(|s| s.parse::<u32>().ok()) {
                if day < keep_from {
                    fs::remove_file(e.path()).map_err(io)?;
                }
            }
        }
        // Rosters, by the cycle their bytes name.
        for e in fs::read_dir(self.root.join("rosters")).map_err(io)?.flatten() {
            let Ok(b) = fs::read(e.path()) else { continue };
            let day = unseal(&b).and_then(|body| match protocol::messages::peek(body) {
                Ok(protocol::messages::Peek::Roster { cycle_day }) => Some(cycle_day),
                _ => None,
            });
            if day.is_some_and(|d| d < keep_from) {
                fs::remove_file(e.path()).map_err(io)?;
            }
        }
        Ok(())
    }

    /// The record copied whole (a crash before the caller writes it anew
    /// leaves it in place, and the next start copies it again), then the
    /// weights moved, each durably. A name that holds the same bytes takes
    /// them again; one that holds other bytes (a copy kept earlier, the day
    /// computed again since under the old rule) keeps them, and these go to
    /// the first free `<day>.<tag>.<n>`. Weights already gone are no fault.
    fn set_aside_cycle(&self, day: u32, tag: &str) -> Result<(), PortError> {
        if tag.is_empty() || tag.ends_with(TMP_SUFFIX) || tag.contains(['/', '\\']) {
            return Err(PortError::Invalid(format!("{tag:?} names no file to set a cycle aside under")));
        }
        let cycles = self.cycles_dir();
        if let Some(b) = Self::read_checked(&cycles.join(format!("{day}.json")))? {
            let name = kept_name(&cycles, &format!("{day}.{tag}"), &b).map_err(io)?;
            write_durably(&cycles, &name, &b).map_err(io)?;
        }
        let weights = self.root.join("weights");
        let from = weights.join(format!("{day}.bin"));
        let Some(b) = Self::read_checked(&from)? else { return Ok(()) };
        let name = kept_name(&weights, &format!("{day}.{tag}"), &b).map_err(io)?;
        rename_durably(&weights, &from, &name).map_err(io)
    }

    fn drop_chain(&self, books: &[BookKind]) -> Result<(), PortError> {
        let mut idx = self.lock_index();
        for dir in ["cycles", "objects", "weights", "rosters"] {
            let path = self.root.join(dir);
            match fs::remove_dir_all(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io(e)),
            }
            fs::create_dir_all(&path).map_err(io)?;
        }
        idx.clear();
        drop(idx);
        for b in books {
            match fs::remove_file(self.root.join("books").join(book_file(*b))) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(io(e)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::status::WindowView;
    use node_api::types::CycleState;

    pub(crate) fn temp(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "node-store-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[cfg(unix)]
    #[test]
    fn only_private_writes_restrict_the_creation_mode() {
        use std::os::unix::fs::PermissionsExt;

        let d = temp("modes");
        fs::create_dir(&d).unwrap();
        let mode = |name: &str| fs::metadata(d.join(name)).unwrap().permissions().mode() & 0o777;
        fs::write(d.join("reference"), b"sample").unwrap();
        write_durably(&d, "shared", b"shared").unwrap();
        assert_eq!(mode("shared"), mode("reference"));
        for bytes in ["first", "second"] {
            write_private_durably(&d, "private", bytes.as_bytes()).unwrap();
            assert_eq!(mode("private"), 0o600);
            assert_eq!(fs::read_to_string(d.join("private")).unwrap(), bytes);
        }
        fs::remove_dir_all(d).unwrap();
    }

    fn record(day: u32) -> CycleRecord {
        let w = WindowView { opens: 0, closes: 68_400, final_at: 70_200, frozen_at: 604_800, late: false };
        CycleRecord::new(day, CycleState::Closed, w, 7)
    }

    fn weights(day: u32) -> IdentityWeights {
        let mut identity_tdh = BTreeMap::new();
        let mut identity_wallets = BTreeMap::new();
        for i in 1u8..=3 {
            identity_tdh.insert([i; 32], 1_000 * u64::from(i));
            identity_wallets.insert([i; 32], (0..i).map(|j| Address([j + 0x10; 20])).collect());
        }
        IdentityWeights { cycle_day: day, weight_basis: [9; 32], network_tdh: 6_000, identity_tdh, identity_wallets }
    }

    #[test]
    fn records_round_trip_and_list_ascending() {
        let d = temp("records");
        let s = FileStore::open(&d).unwrap();
        assert_eq!(s.cycle(5).unwrap(), None);
        for day in [9, 5, 7] {
            s.put_cycle(&record(day)).unwrap();
        }
        assert_eq!(s.cycle(5).unwrap(), Some(record(5)));
        assert_eq!(s.cycle_days().unwrap(), vec![5, 7, 9]);
        let mut r = record(5);
        r.state = CycleState::Signed;
        s.put_cycle(&r).unwrap();
        assert_eq!(s.cycle(5).unwrap().unwrap().state, CycleState::Signed);
        // A corrupt record reads as invalid, never as missing.
        fs::write(d.join("cycles").join("7.json"), b"{not json").unwrap();
        assert!(matches!(s.cycle(7), Err(PortError::Invalid(_))));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn objects_deduplicate_keep_order_and_survive_reopening() {
        let d = temp("objects");
        let s = FileStore::open(&d).unwrap();
        assert!(s.put_object(3, ObjectKind::Vote, b"zz").unwrap());
        assert!(s.put_object(3, ObjectKind::Vote, b"aa").unwrap());
        assert!(!s.put_object(3, ObjectKind::Vote, b"zz").unwrap());
        assert!(s.put_object(3, ObjectKind::Certificate, b"zz").unwrap());
        assert_eq!(s.objects(3, ObjectKind::Vote).unwrap(), vec![b"zz".to_vec(), b"aa".to_vec()]);
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert!(!s.put_object(3, ObjectKind::Vote, b"aa").unwrap());
        assert!(s.put_object(3, ObjectKind::Vote, b"mm").unwrap());
        assert_eq!(s.objects(3, ObjectKind::Vote).unwrap(), vec![b"zz".to_vec(), b"aa".to_vec(), b"mm".to_vec()]);
        assert!(s.objects(4, ObjectKind::Vote).unwrap().is_empty());
        // A tampered object fails its hash.
        let (_, _, p) = FileStore::listing(&s.objects_dir(3, ObjectKind::Vote)).unwrap().remove(0);
        fs::write(&p, b"tampered").unwrap();
        assert!(matches!(s.objects(3, ObjectKind::Vote), Err(PortError::Invalid(_))));
        let _ = fs::remove_dir_all(&d);
    }

    /// B110: a sync answer reads only the newest few objects of a directory,
    /// newest first, each still checked against its hash.
    #[test]
    fn the_newest_objects_are_read_alone() {
        let d = temp("newest");
        let s = FileStore::open(&d).unwrap();
        for i in 0..100u8 {
            s.put_object(9, ObjectKind::Certificate, &[i]).unwrap();
        }
        let newest = s.newest_objects(9, ObjectKind::Certificate, 3).unwrap();
        assert_eq!(newest, vec![vec![99], vec![98], vec![97]]);
        assert_eq!(s.newest_objects(9, ObjectKind::Certificate, 500).unwrap().len(), 100);
        assert!(s.newest_objects(8, ObjectKind::Certificate, 3).unwrap().is_empty());
        // An older file that fails its hash is not read; the newest is.
        let listed = FileStore::listing(&s.objects_dir(9, ObjectKind::Certificate)).unwrap();
        fs::write(&listed[0].2, b"tampered").unwrap();
        assert_eq!(s.newest_objects(9, ObjectKind::Certificate, 3).unwrap().len(), 3);
        fs::write(&listed[99].2, b"tampered").unwrap();
        assert!(matches!(s.newest_objects(9, ObjectKind::Certificate, 3), Err(PortError::Invalid(_))));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn weights_round_trip_with_their_checksum() {
        let d = temp("weights");
        let s = FileStore::open(&d).unwrap();
        s.put_weights(&weights(11)).unwrap();
        assert_eq!(s.weights(11).unwrap(), Some(weights(11)));
        assert_eq!(s.weights(12).unwrap(), None);
        let p = d.join("weights").join("11.bin");
        let mut b = fs::read(&p).unwrap();
        b[40] ^= 1;
        fs::write(&p, &b).unwrap();
        assert!(matches!(s.weights(11), Err(PortError::Invalid(_))));
        // The decoder refuses trailing bytes and unordered cids.
        let mut enc = encode_weights(&weights(1));
        enc.push(0);
        assert!(decode_weights(&enc).is_err());
        assert!(decode_weights(&enc[..10]).is_err());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn books_and_rosters_are_sealed() {
        let d = temp("books");
        let s = FileStore::open(&d).unwrap();
        assert_eq!(s.book(BookKind::Lease).unwrap(), None);
        s.put_book(BookKind::Lease, b"lease bytes").unwrap();
        assert_eq!(s.book(BookKind::Lease).unwrap().unwrap(), b"lease bytes");
        s.put_roster(&[7; 32], b"roster").unwrap();
        assert_eq!(s.roster(&[7; 32]).unwrap().unwrap(), b"roster");
        assert_eq!(s.roster(&[8; 32]).unwrap(), None);
        let p = d.join("books").join("lease.bin");
        fs::write(&p, b"short").unwrap();
        assert!(matches!(s.book(BookKind::Lease), Err(PortError::Invalid(_))));
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn opening_removes_what_a_crash_left_and_prune_keeps_records() {
        let d = temp("prune");
        let s = FileStore::open(&d).unwrap();
        for day in [1, 2, 3] {
            s.put_cycle(&record(day)).unwrap();
            s.put_object(day, ObjectKind::Vote, &[day as u8]).unwrap();
            s.put_weights(&weights(day)).unwrap();
        }
        let crashed = d.join("cycles").join(".2.json.1.2.ab.tmp");
        fs::write(&crashed, b"half").unwrap();
        drop(s);
        let s = FileStore::open(&d).unwrap();
        assert!(!crashed.exists());
        s.prune(3).unwrap();
        assert!(s.objects(1, ObjectKind::Vote).unwrap().is_empty());
        assert!(s.weights(2).unwrap().is_none());
        assert_eq!(s.objects(3, ObjectKind::Vote).unwrap().len(), 1);
        assert!(s.weights(3).unwrap().is_some());
        assert_eq!(s.cycle_days().unwrap(), vec![1, 2, 3], "records stay");
        let _ = fs::remove_dir_all(&d);
    }

    /// D168: the first run of chain 2 drops every day of chain 1 (records,
    /// objects, Roster objects, weights) and the books named, and keeps the
    /// others; an object of a dropped day can be held again afterwards.
    #[test]
    fn dropping_a_chain_keeps_only_the_other_books() {
        let d = temp("drop-chain");
        let s = FileStore::open(&d).unwrap();
        for day in [20_763, 20_764, 20_765] {
            s.put_cycle(&record(day)).unwrap();
            s.put_object(day, ObjectKind::Certificate, &[day as u8]).unwrap();
            s.put_weights(&weights(day)).unwrap();
        }
        s.put_roster(&[7; 32], b"a roster").unwrap();
        for b in [BookKind::Grants, BookKind::Lease, BookKind::Exclusions, BookKind::Alerts, BookKind::Settings] {
            s.put_book(b, book_file(b).as_bytes()).unwrap();
        }
        s.drop_chain(&[BookKind::Lease, BookKind::Exclusions, BookKind::Alerts]).unwrap();
        assert!(s.cycle_days().unwrap().is_empty());
        assert!(s.objects(20_764, ObjectKind::Certificate).unwrap().is_empty());
        assert!(s.weights(20_764).unwrap().is_none());
        assert!(s.roster(&[7; 32]).unwrap().is_none());
        assert!(s.book(BookKind::Lease).unwrap().is_none());
        assert!(s.book(BookKind::Exclusions).unwrap().is_none());
        assert!(s.book(BookKind::Alerts).unwrap().is_none());
        assert_eq!(s.book(BookKind::Grants).unwrap().unwrap(), b"grants.bin");
        assert_eq!(s.book(BookKind::Settings).unwrap().unwrap(), b"settings.json");
        // The index forgot the dropped objects: the same bytes are new again.
        assert!(s.put_object(20_764, ObjectKind::Certificate, &[20_764u32 as u8]).unwrap());
        // Twice is the same as once (a crash before the chain file).
        s.drop_chain(&[BookKind::Lease]).unwrap();
        assert!(s.cycle_days().unwrap().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn concurrent_puts_of_one_object_keep_it_once() {
        let d = temp("concurrent");
        let s = std::sync::Arc::new(FileStore::open(&d).unwrap());
        let hs: Vec<_> = (0..8)
            .map(|i| {
                let s = s.clone();
                std::thread::spawn(move || {
                    let mut n = 0;
                    for j in 0..20u8 {
                        if s.put_object(1, ObjectKind::Vote, &[j]).unwrap() {
                            n += 1;
                        }
                    }
                    let _ = i;
                    n
                })
            })
            .collect();
        let total: u32 = hs.into_iter().map(|h| h.join().unwrap()).sum();
        assert_eq!(total, 20);
        assert_eq!(s.objects(1, ObjectKind::Vote).unwrap().len(), 20);
        let _ = fs::remove_dir_all(&d);
    }
}
