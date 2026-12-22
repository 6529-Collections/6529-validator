//! `logs/validator.log`, the running validator's log file, bounded like the
//! app's (crates/app/src/applog.rs): past [`CAP`] it becomes
//! [`OLD_FILE`], replacing the one before, and a new [`FILE`] starts. So
//! the folder holds at most two files of the validator's, about 16 MiB,
//! with the same names whatever happens; the app's Log view reads them
//! (old, then current), and the installer lets the installing user read the
//! folder (packaging/windows/validator.wxs, GrantLogs).
//!
//! Before rc.7 the file grew without end, and a failed write was dropped
//! unseen (Codex, rc.7 review, "Bound the daemon log"). Now a write that
//! fails (a full disk, a file another program holds) is counted, the file
//! is opened again at the next line, and [`Health`] says what failed and
//! since when; once a line is written again, the file says how many were
//! lost. Lines go to stderr as well, whatever the file does.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The current file.
pub const FILE: &str = "validator.log";
/// The file before it.
pub const OLD_FILE: &str = "validator.old.log";
/// The size past which a new file starts.
pub const CAP: u64 = 8 * 1024 * 1024;

/// What the log file's writes have met: `None` while they work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Problem {
    /// The first failure since the last good write, Unix seconds.
    pub since_unix: u64,
    /// The last failure, in words.
    pub error: String,
    /// Lines not written since then.
    pub lost: u64,
}

/// The log file's state, shared with whoever reports it.
#[derive(Debug, Default)]
pub struct Health(Mutex<Option<Problem>>);

impl Health {
    /// The current problem, if writes are failing.
    pub fn problem(&self) -> Option<Problem> {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// In plain words, for a status line or an alert.
    pub fn words(&self, dir: &Path) -> Option<String> {
        self.problem().map(|p| {
            format!(
                "The validator can't write its log in {} ({}); {} line{} lost so far. Check the disk's free space.",
                dir.display(),
                p.error,
                p.lost,
                if p.lost == 1 { "" } else { "s" }
            )
        })
    }
}

/// The log file of one process.
pub struct LogFile {
    dir: PathBuf,
    /// The current file's name and the one before's.
    names: (&'static str, &'static str),
    cap: u64,
    file: Option<File>,
    size: u64,
    health: Arc<Health>,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl LogFile {
    /// The log in `dir` (made if missing), past `cap` bytes rotated.
    ///
    /// # Errors
    ///
    /// The folder or the file cannot be made: the validator does not start
    /// without a log it was asked for.
    pub fn open(dir: &Path, cap: u64) -> std::io::Result<LogFile> {
        LogFile::open_named(dir, cap, FILE, OLD_FILE)
    }

    /// Another log in `dir` with the same rules, under its own two names:
    /// `file`, and `old` for the one before (`logs/transitions.jsonl`).
    ///
    /// # Errors
    ///
    /// As [`LogFile::open`].
    pub fn open_named(dir: &Path, cap: u64, file: &'static str, old: &'static str) -> std::io::Result<LogFile> {
        std::fs::create_dir_all(dir)?;
        let mut l =
            LogFile { dir: dir.to_path_buf(), names: (file, old), cap, file: None, size: 0, health: Arc::default() };
        l.reopen()?;
        Ok(l)
    }

    /// What the file's writes have met.
    pub fn health(&self) -> Arc<Health> {
        self.health.clone()
    }

    fn reopen(&mut self) -> std::io::Result<()> {
        let f = OpenOptions::new().create(true).append(true).open(self.dir.join(self.names.0))?;
        self.size = f.metadata().map(|m| m.len()).unwrap_or(0);
        self.file = Some(f);
        Ok(())
    }

    /// The current file becomes the old one ([`OLD_FILE`]) and a new one starts. When the
    /// rename fails (the old file held open by a program that does not let
    /// it be replaced), the current file starts again empty instead, so the
    /// folder never grows past the two files.
    fn rotate(&mut self) -> std::io::Result<()> {
        self.file = None;
        let (cur, old) = (self.dir.join(self.names.0), self.dir.join(self.names.1));
        if std::fs::rename(&cur, &old).is_err() {
            let _ = std::fs::remove_file(&old);
            if std::fs::rename(&cur, &old).is_err() {
                File::create(&cur)?;
            }
        }
        self.reopen()
    }

    fn failed(&mut self, e: &std::io::Error) {
        self.file = None;
        let mut h = self.health.0.lock().unwrap_or_else(|p| p.into_inner());
        let first = h.is_none();
        let p = h.get_or_insert_with(|| Problem { since_unix: unix_now(), ..Problem::default() });
        p.error = e.to_string();
        p.lost += 1;
        drop(h);
        if first {
            let _ = writeln!(
                std::io::stderr(),
                "the log file {} can't be written: {e}",
                self.dir.join(self.names.0).display()
            );
        }
    }

    /// Writes one line (or several, whole), rotating first when it would
    /// pass the cap.
    pub fn write_line(&mut self, buf: &[u8]) {
        let len = buf.len() as u64;
        let attempt = (|| -> std::io::Result<()> {
            if self.file.is_none() {
                self.reopen()?;
            }
            if self.size > 0 && self.size + len > self.cap {
                self.rotate()?;
            }
            let recovered = self.health.0.lock().unwrap_or_else(|p| p.into_inner()).clone();
            let f = self.file.as_mut().ok_or_else(|| std::io::Error::other("no log file"))?;
            if let Some(p) = &recovered {
                let note = format!(
                    "(the log could not be written from Unix time {} on: {} line{} lost, the last error: {})\n",
                    p.since_unix,
                    p.lost,
                    if p.lost == 1 { "" } else { "s" },
                    p.error
                );
                f.write_all(note.as_bytes())?;
                self.size += note.len() as u64;
            }
            f.write_all(buf)?;
            self.size += len;
            if recovered.is_some() {
                *self.health.0.lock().unwrap_or_else(|p| p.into_inner()) = None;
            }
            Ok(())
        })();
        if let Err(e) = attempt {
            self.failed(&e);
        }
    }

    /// Flushes the file (lines are written as they come; this is the
    /// writer's flush).
    pub fn flush(&mut self) {
        if let Some(f) = self.file.as_mut() {
            if let Err(e) = f.flush() {
                self.failed(&e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-logfile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn names(d: &Path) -> Vec<String> {
        let mut n: Vec<String> =
            std::fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        n.sort();
        n
    }

    /// Two files at most, with the same names, each under the cap; every
    /// line whole in one of them.
    #[test]
    fn the_log_rotates_into_two_files() {
        let d = dir("rotate");
        let mut l = LogFile::open(&d, 100).unwrap();
        for i in 0..40 {
            l.write_line(format!("line {i:02} of the validator's log\n").as_bytes());
        }
        assert_eq!(names(&d), [FILE, OLD_FILE]);
        let cur = std::fs::read_to_string(d.join(FILE)).unwrap();
        let old = std::fs::read_to_string(d.join(OLD_FILE)).unwrap();
        assert!(cur.len() <= 100 && old.len() <= 100, "{} {}", cur.len(), old.len());
        assert!(cur.ends_with("line 39 of the validator's log\n"), "{cur}");
        assert!(old.lines().chain(cur.lines()).all(|l| l.starts_with("line ") && l.ends_with(" log")));
        let mut seen: Vec<&str> = old.lines().chain(cur.lines()).collect();
        seen.dedup();
        assert_eq!(seen.last(), Some(&"line 39 of the validator's log"));
        // A restart appends to the current file and keeps rotating.
        drop(l);
        let mut l = LogFile::open(&d, 100).unwrap();
        l.write_line(b"after a restart\n");
        assert!(std::fs::read_to_string(d.join(FILE)).unwrap().contains("after a restart"));
        assert_eq!(names(&d), [FILE, OLD_FILE]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A line longer than the cap is written whole, alone in its file.
    #[test]
    fn a_long_line_is_kept_whole() {
        let d = dir("long");
        let mut l = LogFile::open(&d, 10).unwrap();
        l.write_line(b"short\n");
        l.write_line(b"a line well past the cap\n");
        assert_eq!(std::fs::read_to_string(d.join(FILE)).unwrap(), "a line well past the cap\n");
        assert_eq!(std::fs::read_to_string(d.join(OLD_FILE)).unwrap(), "short\n");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Writes that fail are counted and reported; once the file can be
    /// written again, it says how many lines were lost, and the problem
    /// clears.
    #[test]
    fn a_failed_write_is_counted_and_reported() {
        let d = dir("fail");
        let mut l = LogFile::open(&d, 1000).unwrap();
        let health = l.health();
        l.write_line(b"before\n");
        // The folder goes: the next lines can't be written.
        l.file = None;
        std::fs::remove_dir_all(&d).unwrap();
        l.write_line(b"lost 1\n");
        l.write_line(b"lost 2\n");
        let p = health.problem().unwrap();
        assert_eq!(p.lost, 2);
        assert!(health.words(&d).unwrap().contains("2 lines lost so far"), "{:?}", health.words(&d));
        // It comes back.
        std::fs::create_dir_all(&d).unwrap();
        l.write_line(b"after\n");
        let text = std::fs::read_to_string(d.join(FILE)).unwrap();
        assert!(text.starts_with("(the log could not be written from Unix time "), "{text}");
        assert!(text.contains(": 2 lines lost, the last error: ") && text.ends_with("after\n"), "{text}");
        assert_eq!(health.problem(), None);
        let _ = std::fs::remove_dir_all(&d);
    }
}
