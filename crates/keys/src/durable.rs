//! What the signer records share: the key's operating-system locks and the
//! durable replace of a record file. The daily records ([`crate::signer`])
//! and the chain's ([`crate::chain_signer`]) both use them, and write the
//! same way.
//!
//! **The locks** are exclusive locks in the signer directory (`flock` on
//! Unix, `LockFileEx` on Windows, through [`std::fs::File::lock`]), each
//! held until its guard is dropped, one a protocol:
//!
//! - `<keyId>.lock` ([`KeyLock`]) for the key's daily records and its stop
//!   file;
//! - `<keyId>.chain.lock` ([`ChainLock`]) for the key's chain records, of
//!   every network.
//!
//! So a chain request never holds the daily vote, whatever its writes or
//! its signature cost, nor a stall in them. The daily signer's stop writes
//! the stop file under the daily lock alone; its second step,
//! `SignerState::settle_stop`, off the daily driver, takes the chain lock
//! alone. Only the chain signer's resume takes both, the daily lock first,
//! so no two holders wait on each other. The files are never deleted, so
//! every process locks the same files.
//!
//! **A durable replace** writes a temporary file with a name no other
//! writer uses (process ID, a counter and 64 random bits), flushes it, then
//! moves it over the record: on Windows with `MoveFileExW` and
//! `MOVEFILE_WRITE_THROUGH`, then a flush of the moved file; on Unix with
//! `rename` and an `fsync` of the directory. It returns only once the move
//! is on disk.

use crate::{hex, B32};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

const LOCK_EXTENSION: &str = "lock";
const TMP_EXTENSION: &str = "tmp";

/// Distinguishes the temporary files of one process's writers.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// An exclusive lock on one key's daily records and stop file, held until
/// dropped (closing the file releases it).
#[derive(Debug)]
pub(crate) struct KeyLock {
    _file: File,
}

/// An exclusive lock on one key's chain records, held until dropped.
#[derive(Debug)]
pub(crate) struct ChainLock {
    _file: File,
}

/// A lock a record write is made under ([`write_text`]).
pub(crate) trait Held {}

impl Held for KeyLock {}

impl Held for ChainLock {}

/// The file every process locks before it touches the key's daily records
/// or its stop file.
pub(crate) fn lock_path(dir: &Path, key_id: &B32) -> PathBuf {
    dir.join(format!("{}.{}", hex::encode(key_id), LOCK_EXTENSION))
}

/// The file every process locks before it touches the key's chain records.
pub(crate) fn chain_lock_path(dir: &Path, key_id: &B32) -> PathBuf {
    dir.join(format!("{}.chain.{}", hex::encode(key_id), LOCK_EXTENSION))
}

/// Take the key's daily lock, waiting for any other holder.
pub(crate) fn lock(dir: &Path, key_id: &B32) -> std::io::Result<KeyLock> {
    Ok(KeyLock { _file: lock_file(&lock_path(dir, key_id))? })
}

/// Take the key's chain lock, waiting for any other holder.
pub(crate) fn chain_lock(dir: &Path, key_id: &B32) -> std::io::Result<ChainLock> {
    Ok(ChainLock { _file: lock_file(&chain_lock_path(dir, key_id))? })
}

/// Set the mode before creating a lock or a temporary record. Reopening
/// an existing lock leaves its inode and permissions alone.
fn private_writer() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// `path` opened, created if missing, and locked exclusively, waiting for
/// any other holder.
fn lock_file(path: &Path) -> std::io::Result<File> {
    let f = private_writer().read(true).create(true).truncate(false).open(path)?;
    f.lock()?;
    Ok(f)
}

/// A temporary file name no other writer uses.
pub(crate) fn tmp_path(dir: &Path, key_id: &B32) -> std::io::Result<PathBuf> {
    let mut r = [0u8; 8];
    getrandom::getrandom(&mut r).map_err(|e| std::io::Error::other(format!("randomness: {}", e)))?;
    Ok(dir.join(format!(
        "{}.{}.{}.{}.{}",
        hex::encode(key_id),
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed),
        hex::encode(&r),
        TMP_EXTENSION
    )))
}

/// Writes `text` durably over `path` in `dir` (the lock of the record's
/// protocol held by the caller): a temporary file of its own, flushed,
/// moved over `path` so that the move itself is on disk. On an error before
/// the move the temporary file is removed and `path` is untouched.
pub(crate) fn write_text(_lock: &impl Held, dir: &Path, key_id: &B32, path: &Path, text: &str) -> std::io::Result<()> {
    let tmp = tmp_path(dir, key_id)?;
    let written = (|| {
        let mut f = private_writer().create_new(true).open(&tmp)?;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        replace_durably(&tmp, path, dir)
    })();
    if let Err(e) = written {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    // Tests only: a failure after the rename went through, as when, on
    // Unix, opening the directory (out of file handles) or its fsync
    // (an I/O error) fails, or on Windows the flush of the moved file;
    // `flush` fakes it and the power loss after it.
    #[cfg(test)]
    if let Some(e) = flush::after_replace(path, text) {
        return Err(e);
    }
    Ok(())
}

/// Move `tmp` over `path` so that the move is on disk when this returns:
/// `MoveFileExW` with `MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH`,
/// then a flush of the moved file. Write-through is documented only for a
/// move that copies and deletes, between volumes; a rename within one
/// volume is a change to the file system's own records, which
/// `FlushFileBuffers` on the file (`sync_all`) writes out. Either failing is
/// an error, and nothing is signed.
#[cfg(windows)]
#[allow(unsafe_code)]
pub(crate) fn replace_durably(tmp: &Path, path: &Path, _dir: &Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH};
    let wide = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(std::iter::once(0)).collect() };
    let (from, to) = (wide(tmp), wide(path));
    // SAFETY: both pointers are to NUL-terminated UTF-16 strings that outlive
    // the call; MoveFileExW only reads them.
    let ok = unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error());
    }
    sync_moved(path)
}

/// Flush a file just moved into place, so the move is on disk (Windows and
/// other platforms).
#[cfg(not(unix))]
fn sync_moved(path: &Path) -> std::io::Result<()> {
    let f = OpenOptions::new().write(true).open(path)?;
    synced(path, f.sync_all())
}

/// Flush the directory a file was just renamed in, so the rename is on disk
/// (Unix).
#[cfg(unix)]
fn sync_dir(dir: &Path, path: &Path) -> std::io::Result<()> {
    let d = File::open(dir)?;
    synced(path, d.sync_all())
}

/// The result of the flush that makes `path`'s rename durable; the unit
/// tests count each one that went through.
fn synced(path: &Path, flushed: std::io::Result<()>) -> std::io::Result<()> {
    #[cfg(test)]
    if flushed.is_ok() {
        flush::synced_after_rename(path);
    }
    #[cfg(not(test))]
    let _ = path;
    flushed
}

/// Move `tmp` over `path`, then flush the directory entry: `rename` and an
/// `fsync` of the directory.
#[cfg(unix)]
pub(crate) fn replace_durably(tmp: &Path, path: &Path, dir: &Path) -> std::io::Result<()> {
    fs::rename(tmp, path)?;
    sync_dir(dir, path)
}

/// Other platforms: rename, then flush the renamed file.
#[cfg(not(any(unix, windows)))]
pub(crate) fn replace_durably(tmp: &Path, path: &Path, _dir: &Path) -> std::io::Result<()> {
    fs::rename(tmp, path)?;
    sync_moved(path)
}

#[cfg(all(test, unix))]
#[test]
fn signer_locks_and_replaced_records_are_owner_only() {
    use std::os::unix::fs::PermissionsExt;

    let id = [7; 32];
    let dir = tmp_path(&std::env::temp_dir(), &id).unwrap();
    fs::create_dir(&dir).unwrap();
    let record = dir.join("record");
    {
        let daily = lock(&dir, &id).unwrap();
        for text in ["first", "second"] {
            write_text(&daily, &dir, &id, &record, text).unwrap();
            assert_eq!(fs::metadata(&record).unwrap().permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::read_to_string(&record).unwrap(), text);
        }
    }
    drop(chain_lock(&dir, &id).unwrap());
    for path in [lock_path(&dir, &id), chain_lock_path(&dir, &id)] {
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    fs::remove_dir_all(dir).unwrap();
}

/// Tests only: a flush that fails after its rename went through, and a power
/// loss that brings back each file's last durable contents. Per thread, so
/// tests running side by side do not see each other's.
#[cfg(test)]
pub(crate) mod flush {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    thread_local! {
        static FAIL_NEXT: Cell<bool> = const { Cell::new(false) };
        static FAIL_PATH: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
        static DURABLE: RefCell<BTreeMap<PathBuf, String>> = const { RefCell::new(BTreeMap::new()) };
        static SYNCED: RefCell<BTreeMap<PathBuf, u64>> = const { RefCell::new(BTreeMap::new()) };
    }

    /// A replace flushed what makes its rename durable: the directory on
    /// Unix, the moved file on Windows and elsewhere.
    pub fn synced_after_rename(path: &Path) {
        SYNCED.with(|s| *s.borrow_mut().entry(path.to_path_buf()).or_default() += 1);
    }

    /// How many replaces of `path` flushed their rename.
    pub fn synced(path: &Path) -> u64 {
        SYNCED.with(|s| s.borrow().get(path).copied().unwrap_or(0))
    }

    /// The next replace goes through, then its flush fails.
    pub fn fail_next() {
        FAIL_NEXT.with(|f| f.set(true));
    }

    /// The next replace of `path`, and of no other file, goes through, then
    /// its flush fails.
    pub fn fail_next_of(path: &Path) {
        FAIL_PATH.with(|f| *f.borrow_mut() = Some(path.to_path_buf()));
    }

    /// After a replace went through: the injected failure of its flush, or
    /// else its contents are durable now.
    pub fn after_replace(path: &Path, text: &str) -> Option<std::io::Error> {
        let this_path = FAIL_PATH.with(|f| {
            let mut f = f.borrow_mut();
            let hit = f.as_deref() == Some(path);
            if hit {
                *f = None;
            }
            hit
        });
        if FAIL_NEXT.with(|f| f.replace(false)) || this_path {
            return Some(std::io::Error::other("injected: the flush after the rename failed"));
        }
        DURABLE.with(|d| d.borrow_mut().insert(path.to_path_buf(), text.to_string()));
        None
    }

    /// Power is lost: every record and stop file in `dir` goes back to its
    /// last durable contents, or away if it never had any.
    pub fn power_loss(dir: &Path) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if !matches!(p.extension().and_then(|x| x.to_str()), Some("signer" | "stopped")) {
                continue;
            }
            match DURABLE.with(|d| d.borrow().get(&p).cloned()) {
                Some(t) => std::fs::write(&p, t).unwrap(),
                None => std::fs::remove_file(&p).unwrap(),
            }
        }
    }
}
