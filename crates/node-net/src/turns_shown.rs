//! The node's own blocks that went out without padding while the holder
//! had Hide which blocks are mine on (`[tor] hide_block_turns`, W10): late
//! for their slot's message, gossiped as they were, or sent where the
//! padding isn't in force (a Bootstrap, Tor not the way out). Each showed
//! someone watching the home's connection which account it runs, and that
//! stays so after a restart. So the count is kept in the data directory
//! (`<data>/network/turns-shown.json`) from the first start with the
//! setting on, and dropped at a start with it off: the page says the
//! blocks can't be told from padding only while it is 0 (node-ui views.js
//! `torSees`), and Settings says how many went since it was turned on.
//!
//! **Fails closed.** A file that is there but can't be read counts 1 with
//! no time: the page then says the record was lost and claims nothing. A
//! write goes to disk before it takes the file's place, and a start
//! sweeps the temporary files a crash left.
//!
//! The hosts count into [`TurnsShown::counter`]
//! (`p2p::ChainConfig::turns_shown`); [`TurnsShown::save`] writes a count
//! that grew, with the time it saw it, from the session host's 1 s redial
//! tick, at each status read and at shutdown.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// The file, under the data directory's `network/`.
pub const FILE: &str = "turns-shown.json";

/// A count of 1 with no time: what a file that can't be read stands for.
const LOST: Record = Record { format: 1, shown: 1, last_unix: 0 };

/// Each write's own temporary file in the process: two networks (a chain
/// switch) may write at once.
static TMP: AtomicU64 = AtomicU64::new(0);

/// The file's form.
#[derive(serde::Serialize, serde::Deserialize, Default, Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    format: u32,
    /// Own blocks that went out unpadded since a start with the setting on.
    shown: u64,
    /// When the node saw the last of them, Unix seconds.
    last_unix: u64,
}

/// What the count is and what the file holds.
#[derive(Default)]
struct Seen {
    /// The count the node saw last, and when it saw it grow (Unix seconds,
    /// 0 for never).
    shown: u64,
    last_unix: u64,
    /// The count the file holds.
    written: u64,
}

/// The count of own blocks that went out unpadded, kept across starts.
#[derive(Default)]
pub struct TurnsShown {
    /// The file; `None` keeps the count in memory only (tests, and the
    /// onion host's side, which never pads).
    path: Option<PathBuf>,
    /// The hosts' counter.
    count: Arc<AtomicU64>,
    seen: Mutex<Seen>,
    /// Whether a failed write was logged: once, then it tries again quietly.
    warned: AtomicBool,
}

impl TurnsShown {
    /// The count at a start: with `on` (the holder's `[tor]
    /// hide_block_turns`) the one kept at `path`, 0 when none is; with it
    /// off none, and the file goes, so the next time it is on the count
    /// starts again. A file it can't read counts 1 with no time ([`LOST`]),
    /// with a warning.
    pub fn open(path: PathBuf, on: bool) -> Self {
        sweep(&path);
        let r = if on { read(&path) } else { drop_file(&path) };
        let seen = Seen { shown: r.shown, last_unix: r.last_unix, written: r.shown };
        Self { path: Some(path), count: Arc::new(AtomicU64::new(r.shown)), seen: Mutex::new(seen), ..Self::default() }
    }

    /// The counter the hosts add to (`p2p::ChainConfig::turns_shown`).
    pub fn counter(&self) -> Arc<AtomicU64> {
        self.count.clone()
    }

    /// Takes in a count that grew, with `now_unix` as the last one's time,
    /// and writes it. Cheap when it didn't: one counter read. A write that
    /// fails is tried again at the next call.
    pub fn save(&self, now_unix: u64) {
        let count = self.count.load(Ordering::Relaxed);
        let mut s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if count > s.shown {
            s.shown = count;
            s.last_unix = now_unix;
        }
        if s.written >= s.shown {
            return;
        }
        let Some(path) = &self.path else {
            s.written = s.shown;
            return;
        };
        match write(path, &Record { format: 1, shown: s.shown, last_unix: s.last_unix }) {
            Ok(()) => s.written = s.shown,
            Err(e) => {
                if !self.warned.swap(true, Ordering::Relaxed) {
                    tracing::warn!("the count of turns that went out without padding could not be saved: {e}");
                }
            }
        }
    }

    /// The count, and when the last one was seen (Unix seconds, 0 for none).
    pub fn view(&self) -> (u64, u64) {
        let s = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        (s.shown, s.last_unix)
    }
}

fn read(path: &Path) -> Record {
    let lost = |e: &dyn std::fmt::Display| {
        tracing::warn!(file = %path.display(), "the count of turns that went out without padding can't be read, so the page no longer says the blocks are hidden: {e}");
        LOST
    };
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| lost(&e)),
        Err(e) if absent(&e) => Record::default(),
        Err(e) => lost(&e),
    }
}

/// No file there: not found, or a folder on its path that is a file
/// (Windows says not found; Linux and macOS say not a directory, ENOTDIR).
fn absent(e: &std::io::Error) -> bool {
    matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)
}

/// Removes temporary files a crash left beside `path`'s file.
fn sweep(path: &Path) {
    let Some(dir) = path.parent() else { return };
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for e in entries.flatten() {
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with(&format!(".{FILE}.")) && name.ends_with(".tmp") {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

fn drop_file(path: &Path) -> Record {
    match std::fs::remove_file(path) {
        Ok(()) => tracing::info!(
            "Hide which blocks are mine is off: its count of turns that went out without padding is dropped"
        ),
        Err(e) if absent(&e) => {}
        Err(e) => {
            tracing::warn!(file = %path.display(), "the count of turns that went out without padding could not be removed: {e}")
        }
    }
    Record::default()
}

fn write(path: &Path, r: &Record) -> Result<(), String> {
    let bytes = serde_json::to_vec_pretty(r).map_err(|e| e.to_string())?;
    let dir = path.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
    let io = |e: std::io::Error| format!("{}: {e}", path.display());
    std::fs::create_dir_all(&dir).map_err(io)?;
    let tmp = dir.join(format!(".{FILE}.{}.{}.tmp", std::process::id(), TMP.fetch_add(1, Ordering::Relaxed)));
    let written = (|| -> std::io::Result<()> {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(&bytes)?;
        // On disk before it replaces the file: a power cut leaves the old
        // count or the new, never an empty file.
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)?;
        // And the rename: on Unix the folder holds it until synced (NTFS
        // logs it on Windows), or a power cut could leave no file, read as 0.
        #[cfg(unix)]
        std::fs::File::open(&dir)?.sync_all()?;
        Ok(())
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written.map_err(io)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("node-net-turns-shown-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// The count outlives a restart while the setting stays on, and a start
    /// with it off drops it.
    #[test]
    fn the_count_is_kept_across_starts_until_a_start_with_the_setting_off() {
        let d = dir("kept");
        let path = d.join("network").join(FILE);
        let t = TurnsShown::open(path.clone(), true);
        assert_eq!(t.view(), (0, 0));
        t.save(100);
        assert!(!path.exists(), "nothing written while none showed");
        t.counter().fetch_add(1, Ordering::Relaxed);
        t.save(200);
        t.save(300);
        assert_eq!(t.view(), (1, 200), "the time it was seen, not later saves'");
        // The next start, still on: the count and its time come back, and
        // the hosts count on from it.
        let t = TurnsShown::open(path.clone(), true);
        assert_eq!((t.view(), t.counter().load(Ordering::Relaxed)), ((1, 200), 1));
        t.counter().fetch_add(2, Ordering::Relaxed);
        t.save(400);
        assert_eq!(TurnsShown::open(path.clone(), true).view(), (3, 400));
        // A start with it off: none, and the file is gone, so turning it on
        // again starts from 0.
        assert_eq!(TurnsShown::open(path.clone(), false).view(), (0, 0));
        assert!(!path.exists());
        assert_eq!(TurnsShown::open(path, true).view(), (0, 0));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A path under a file reads as no file on every system: Windows says
    /// not found, Linux and macOS not a directory (the next test's start
    /// counted 1 on macOS before).
    #[test]
    fn a_path_under_a_file_is_no_file() {
        assert!(absent(&std::io::ErrorKind::NotFound.into()));
        assert!(absent(&std::io::ErrorKind::NotADirectory.into()));
        assert!(!absent(&std::io::ErrorKind::PermissionDenied.into()));
    }

    /// A write that fails is tried again; a file it can't read counts 1 with
    /// no time, so the page claims nothing.
    #[test]
    fn a_failed_write_is_tried_again_and_an_unreadable_file_counts_1() {
        let d = dir("retry");
        // `network` is a file, so the count's folder can't be made.
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("network"), b"").unwrap();
        let path = d.join("network").join(FILE);
        let t = TurnsShown::open(path.clone(), true);
        t.counter().fetch_add(1, Ordering::Relaxed);
        t.save(10);
        assert_eq!(t.view(), (1, 10), "the count stands though the file wasn't written");
        std::fs::remove_file(d.join("network")).unwrap();
        t.save(20);
        assert_eq!(TurnsShown::open(path.clone(), true).view(), (1, 10), "written at the next call");
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(TurnsShown::open(path.clone(), true).view(), (1, 0));
        std::fs::write(&path, b"").unwrap();
        let t = TurnsShown::open(path.clone(), true);
        assert_eq!((t.view(), t.counter().load(Ordering::Relaxed)), ((1, 0), 1), "an empty file too");
        // A turn shown after counts on from it, with its time.
        t.counter().fetch_add(1, Ordering::Relaxed);
        t.save(30);
        assert_eq!(TurnsShown::open(path.clone(), true).view(), (2, 30));
        // A temporary file a crash left is swept at the next start.
        let stale = d.join("network").join(format!(".{FILE}.1.0.tmp"));
        std::fs::write(&stale, b"{}").unwrap();
        assert_eq!(TurnsShown::open(path.clone(), true).view(), (2, 30));
        assert!(!stale.exists());
        // Off, it goes all the same.
        std::fs::write(&path, b"not json").unwrap();
        assert_eq!(TurnsShown::open(path.clone(), false).view(), (0, 0));
        assert!(!path.exists());
        let left: Vec<_> = std::fs::read_dir(d.join("network")).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert!(left.is_empty(), "no file left behind: {left:?}");
        let _ = std::fs::remove_dir_all(&d);
    }
}
