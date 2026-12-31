//! "Update now" (`docs/releases-feed.md`, section 8; `node_api::install`):
//! the node downloads the newest release's file for this install and checks
//! it against the signed release list it holds. **It installs nothing
//! itself.** With automatic updates on, the separate updater installs the
//! checked file ([`crate::updater`]); otherwise the desktop app installs it
//! when the holder presses Install, and on Linux the holder runs the
//! command the page shows.
//!
//! - **On a press, or by itself.** [`Downloader::start`] runs when the
//!   holder presses "Update now" on the Update page (the control command
//!   `download_update`), and when automatic updates download a release
//!   (`crate::autodl`).
//! - **Through the node's route.** The same fetcher as the release list:
//!   through Tor at home, failing closed without it; direct in a rack. So
//!   6529.io and its file store never see a home validator's address. The
//!   file may be at most the listed size.
//! - **It resumes.** The bytes go to `<name>.part` as they arrive, beside
//!   [`PART_RECORD`], which names the file they are of (version, name,
//!   size, SHA-256). After a dropped connection, a stall, a failure or a
//!   restart of the node, the next attempt asks for the rest
//!   (`Fetcher::fetch_into`), never byte 0 again, as long as the record
//!   names the very file wanted. No byte for [`STALL`] ends an attempt;
//!   a slow download that keeps coming never times out.
//! - **Checked before it is kept.** The size and the SHA-256 the signed
//!   list gives for that file, byte for byte, once the whole file is on
//!   disk. A file that doesn't match is downloaded once more from byte 0;
//!   if that one doesn't match either, it is removed, the view says why,
//!   and the page offers the download page instead.
//! - **Kept in `run/update/`** ([`node_api::install::dir`]): the checked
//!   file under its name and [`node_api::install::READY_FILE`], in that
//!   order, each replaced in one step, so a record always names a whole,
//!   checked file. After an update (the record names this release or an
//!   older one, or no longer the newest), both are removed at start; so is
//!   a part of any file but the newest release's.
//! - **Progress** ([`DownloadView`]): the bytes on disk, the rate over the
//!   last minute, and when it should end, once there are 30 seconds of
//!   data to judge by and while data comes ([`Meter`]).

use compare::transport::{FetchError, Fetcher, Method, Request, Sink, GENERIC_USER_AGENT};
use node_api::install::{
    Install, Previous, Ready, LIST_FILE, PREVIOUS_FILE, READY_FILE, READY_FORMAT, WAY_BACK_DIR, WAY_BACK_FILE,
};
use node_api::status::{DownloadView, FetchState};
use node_api::Clock;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// The longest wait for the next byte of a download: then the attempt
/// ends, and the next one resumes where it stopped.
pub const STALL: Duration = Duration::from_secs(2 * 60);

/// One attempt's time, redirects included, for the fetcher. Only a link
/// that keeps sending data reaches it; the next attempt resumes.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(60 * 60);

/// Attempts in a row that add no byte before the download fails.
const TRIES: u32 = 3;

/// Why a download that was stopped (cancelled, or paused) ended.
const CANCELLED: &str = "the download was cancelled";

/// The wait after the first attempt that adds no byte; three times as long
/// after the second.
const PAUSE: Duration = Duration::from_secs(10);

/// The record of the part being downloaded, beside it.
pub const PART_RECORD: &str = "partial.json";

/// [`PartRecord::format`].
const PART_FORMAT: u32 = 1;

/// The part of `name` being downloaded.
pub fn part_name(name: &str) -> String {
    format!("{name}.part")
}

/// What to download: the newest release's file for this install, as the
/// signed list gives it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    /// The release.
    pub version: String,
    /// The file's name.
    pub name: String,
    /// Its bytes.
    pub size: u64,
    /// Its SHA-256, lowercase hex.
    pub sha256: String,
    /// Where it is fetched from (`node_api::install::file_url`).
    pub url: String,
    /// The release this validator runs (the record's `from`).
    pub from: String,
    /// This install's file of that release, as the list gives it.
    pub previous: Option<node_api::status::UpdateFile>,
}

/// [`PART_RECORD`]: the file a part is of. A part resumes only for the
/// very same file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PartRecord {
    format: u32,
    version: String,
    name: String,
    size: u64,
    sha256: String,
}

impl PartRecord {
    fn of(t: &Target) -> PartRecord {
        PartRecord {
            format: PART_FORMAT,
            version: t.version.clone(),
            name: t.name.clone(),
            size: t.size,
            sha256: t.sha256.clone(),
        }
    }

    /// The record in `dir`, if it can be read.
    fn read(dir: &Path) -> Option<PartRecord> {
        let r: PartRecord = serde_json::from_slice(&std::fs::read(dir.join(PART_RECORD)).ok()?).ok()?;
        (r.format == PART_FORMAT && node_api::install::safe_name(&r.name)).then_some(r)
    }

    /// Whether it is of `version`'s file (name, size, SHA-256).
    fn is(&self, (version, name, size, sha256): (&str, &str, u64, &str)) -> bool {
        (self.version.as_str(), self.name.as_str(), self.size, self.sha256.as_str()) == (version, name, size, sha256)
    }
}

/// How fast a download goes: the bytes on disk, and about a sample a
/// second over the last minute.
#[derive(Clone, Debug)]
struct Meter {
    done: u64,
    samples: VecDeque<(Instant, u64)>,
    /// When the first new byte came, since the start or a start from 0.
    first_byte: Option<Instant>,
    /// When the last new byte came.
    last_byte: Option<Instant>,
}

impl Meter {
    /// The rate is an average over this long.
    const WINDOW: Duration = Duration::from_secs(60);
    /// No estimate before this much data.
    const SETTLE: Duration = Duration::from_secs(30);
    /// No estimate while no byte has come for this long.
    const STALLED: Duration = Duration::from_secs(15);

    fn new(done: u64, now: Instant) -> Meter {
        Meter { done, samples: VecDeque::from([(now, done)]), first_byte: None, last_byte: None }
    }

    /// `done` bytes are on disk at `now`.
    fn record(&mut self, done: u64, now: Instant) {
        if done < self.done {
            // Started again from byte 0: a new measure.
            *self = Meter::new(done, now);
            return;
        }
        if done > self.done {
            self.first_byte.get_or_insert(now);
            self.last_byte = Some(now);
        }
        self.done = done;
        if self.samples.back().is_none_or(|(t, _)| now.duration_since(*t) >= Duration::from_secs(1)) {
            self.samples.push_back((now, done));
        }
        // The oldest sample kept is the last one at least a window old.
        while self.samples.get(1).is_some_and(|(t, _)| now.duration_since(*t) >= Self::WINDOW) {
            self.samples.pop_front();
        }
    }

    /// Bytes a second since the oldest sample kept: about the last minute,
    /// longer while no byte comes, so a stall brings it down. None before
    /// the first new byte.
    fn rate(&self, now: Instant) -> Option<u64> {
        self.first_byte?;
        let (t, d) = *self.samples.front()?;
        let secs = now.duration_since(t).as_secs_f64();
        (secs >= 1.0).then(|| (self.done.saturating_sub(d) as f64 / secs) as u64)
    }

    /// Seconds left for a file of `size`, rounded: none in the first
    /// [`Meter::SETTLE`] of data, nor while no byte has come for
    /// [`Meter::STALLED`].
    fn left(&self, now: Instant, size: u64) -> Option<u64> {
        if now.duration_since(self.first_byte?) < Self::SETTLE || now.duration_since(self.last_byte?) >= Self::STALLED {
            return None;
        }
        let rate = self.rate(now).filter(|&r| r > 0)?;
        Some(round_left(size.saturating_sub(self.done).div_ceil(rate)))
    }
}

/// A time left, rounded as it is said: to the minute under 10 minutes (at
/// least one), to 5 minutes under an hour, to 15 minutes above.
fn round_left(secs: u64) -> u64 {
    let to = |step: u64| ((secs + step / 2) / step).max(1) * step;
    match secs {
        s if s < 10 * 60 => to(60),
        s if s < 60 * 60 => to(5 * 60),
        _ => to(15 * 60),
    }
}

#[derive(Default)]
struct State {
    view: Option<DownloadView>,
    /// A download thread is running.
    running: Option<Target>,
    /// The holder still wants what the running thread fetches (Cancel
    /// clears it; the thread then stops and its file is removed).
    wanted: bool,
    /// Pressed for another file while a fetch ran: started when it ends,
    /// so two fetches never share the folder.
    queued: Option<Target>,
    /// [`Downloader::pause`]: the running fetch stops and its part stays.
    paused: bool,
    /// [`PREVIOUS_FILE`]: the release this validator ran before its last
    /// update.
    previous: Option<Previous>,
    /// The running download's progress.
    meter: Option<Meter>,
    /// The sequence of the list this run kept as [`LIST_FILE`].
    list_shown: Option<u64>,
    /// After a failed write of [`LIST_FILE`]: not again before then.
    list_retry_at: Option<Instant>,
    /// The last failed write's error, said once until another error or a
    /// write that works.
    list_error: Option<String>,
}

/// The download of "Update now", and the checked file it keeps.
pub struct Downloader {
    fetcher: Box<dyn Fetcher + Send + Sync>,
    dir: PathBuf,
    install: Install,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
    /// [`PAUSE`] (tests: none).
    pause: Duration,
    /// [`Downloader::pause_way_back`]: the way back's download stops.
    way_back_paused: std::sync::atomic::AtomicBool,
}

fn wall_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
fn sha256_hex(bytes: &[u8]) -> String {
    releases::hex(&Sha256::digest(bytes))
}

/// The SHA-256 of the file at `path`, read in pieces.
fn sha256_of(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match f.read(&mut buf)? {
            0 => return Ok(releases::hex(&h.finalize())),
            n => h.update(&buf[..n]),
        }
    }
}

/// [`sha256_hex`], for the release check's tests.
#[cfg(test)]
pub fn tests_sha(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// The fetch's failure in plain words, after "Couldn't download it: ".
fn fetch_words(e: &FetchError, host: &str) -> String {
    match e {
        // 6529.io serves the newest release's files only: a list held for a
        // while (Tor couldn't reach 6529.io) names a release that has been
        // replaced since. Not a broken update.
        FetchError::Status(404) => format!("{host} no longer offers this release's files, so a newer release is out"),
        FetchError::Status(s) => format!("{host} answered HTTP {s}"),
        FetchError::TooLarge { .. } => "the file was larger than 6529's release list says".into(),
        FetchError::Stalled { secs } => match secs {
            0..=89 => "no data came for a minute".into(),
            s => format!("no data came for {} minutes", (s + 30) / 60),
        },
        // Tor not connected yet: a home validator fetches nothing without
        // it (the log has the details).
        FetchError::Transport(t) if t.contains("Tor client is not running") => {
            "Tor isn't connected yet, and this validator downloads nothing without it".into()
        }
        FetchError::Transport(_) => format!("{host} could not be reached"),
        other => format!("{host} could not be reached ({other})"),
    }
}

/// Whether another attempt may get what this one didn't: a dropped or
/// stalled connection, a server error, a throttle; never a refusal of the
/// file itself.
fn worth_again(e: &FetchError) -> bool {
    match e {
        FetchError::Transport(_) | FetchError::Stalled { .. } => true,
        FetchError::Status(s) => *s >= 500 || matches!(s, 403 | 408 | 429),
        _ => false,
    }
}

/// [`fetch_to_part`] into a folder of its own, then the bytes: the checks
/// in plain words, for the tests.
///
/// # Errors
///
/// Why not, in plain words.
#[cfg(test)]
pub fn fetch_checked(fetcher: &dyn Fetcher, t: &Target) -> Result<Vec<u8>, String> {
    fetch_checked_why(fetcher, t).map_err(|(words, _)| words)
}

/// [`fetch_checked`], and whether the host no longer offers the file (HTTP
/// 404: a newer release is out).
#[cfg(test)]
fn fetch_checked_why(fetcher: &dyn Fetcher, t: &Target) -> Result<Vec<u8>, (String, bool)> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "validator-fetch-checked-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let got = fetch_to_part(fetcher, t, &dir, Duration::ZERO, &mut |_| Ok(()))
        .and_then(|p| std::fs::read(p).map_err(|e| (e.to_string(), false)));
    let _ = std::fs::remove_dir_all(&dir);
    got
}

/// The file a part is written to as it arrives.
struct PartSink<'a> {
    file: &'a mut File,
    /// Bytes of the file on disk.
    done: u64,
    /// Told the bytes on disk after each write; an error stops the fetch.
    keep_going: &'a mut dyn FnMut(u64) -> std::io::Result<()>,
    /// `keep_going` stopped it.
    stopped: bool,
    /// The server sent the file from byte 0 again, asked for the rest.
    restarted: bool,
}

impl PartSink<'_> {
    fn told(&mut self) -> std::io::Result<()> {
        let r = (self.keep_going)(self.done);
        self.stopped |= r.is_err();
        r
    }
}

impl Sink for PartSink<'_> {
    fn begin(&mut self, at: u64) -> std::io::Result<()> {
        self.restarted |= at < self.done;
        if at != self.done {
            self.file.set_len(at)?;
            self.done = at;
        }
        self.file.seek(SeekFrom::Start(at))?;
        self.told()
    }

    fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.file.write_all(bytes)?;
        self.done += bytes.len() as u64;
        self.told()
    }
}

/// Waits `d`, asking `keep_going` every half second.
fn pause(d: Duration, done: u64, keep_going: &mut dyn FnMut(u64) -> std::io::Result<()>) -> std::io::Result<()> {
    let end = Instant::now() + d;
    loop {
        keep_going(done)?;
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(());
        }
        std::thread::sleep(left.min(Duration::from_millis(500)));
    }
}

/// Downloads `t` into `dir`'s `<name>.part` and checks it: exactly the
/// listed size and SHA-256. A part of this very file kept there (its
/// [`PART_RECORD`] names it) resumes from its length; anything else starts
/// from byte 0. After an attempt that fails, the next resumes; [`TRIES`]
/// attempts in a row that add no byte, `pause` apart and then three times
/// that, end the download (the part stays, to resume later). A whole file
/// whose SHA-256 doesn't match starts once more from byte 0; a second one
/// is removed with its record. `keep_going` hears the bytes on disk as they
/// come; an error from it stops the download. Returns the part, whole,
/// checked and flushed to disk.
///
/// # Errors
///
/// Why not, in plain words, and whether the host no longer offers the file
/// (HTTP 404: a newer release is out).
fn fetch_to_part(
    fetcher: &dyn Fetcher,
    t: &Target,
    dir: &Path,
    wait: Duration,
    keep_going: &mut dyn FnMut(u64) -> std::io::Result<()>,
) -> Result<PathBuf, (String, bool)> {
    let host = crate::config::origin(&t.url);
    let host = host.split_once("://").map_or(host.as_str(), |(_, h)| h).to_string();
    let saved = |e: std::io::Error| (format!("it could not be saved in {} ({e})", dir.display()), false);
    let stopped = || (CANCELLED.to_string(), false);
    let part = dir.join(part_name(&t.name));
    let mine = PartRecord::of(t);
    std::fs::create_dir_all(dir).map_err(saved)?;
    let held = PartRecord::read(dir);
    if held.as_ref() != Some(&mine) {
        // Another file's part, or none: this one starts from byte 0.
        if let Some(old) = held {
            let _ = std::fs::remove_file(dir.join(part_name(&old.name)));
        }
        let _ = std::fs::remove_file(&part);
        let json = serde_json::to_vec_pretty(&mine).map_err(|e| saved(std::io::Error::other(e)))?;
        node::store::write_durably(dir, PART_RECORD, &json).map_err(saved)?;
    }
    #[cfg(target_os = "linux")]
    let mut file = updater_6529::appimage::open_partial(&part).map_err(saved)?;
    #[cfg(not(target_os = "linux"))]
    let mut file = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&part).map_err(saved)?;
    let request =
        Request { method: Method::Get, url: t.url.clone(), user_agent: GENERIC_USER_AGENT.into(), max_bytes: t.size };
    let mut fruitless = 0u32;
    let mut started_over = false;
    // Starts from byte 0 after a part was on disk: one is allowed, so a
    // store that keeps ending the file short and then refusing its rest
    // fails instead of looping.
    let mut from_zero = 0u32;
    let over_again = |done: u64| {
        (
            format!(
                "the download started over from its first byte again and never came whole ({done} of {} bytes), so \
                 it was not kept",
                t.size
            ),
            false,
        )
    };
    let short = |done: u64| {
        (
            format!("the file was {done} bytes, not the {} that 6529's release list says, so it was not kept", t.size),
            false,
        )
    };
    loop {
        let mut from = file.metadata().map_err(saved)?.len();
        if from > t.size {
            file.set_len(0).map_err(saved)?;
            from = 0;
        }
        if from < t.size {
            if from > 0 {
                tracing::info!("update: resuming {} at {from} of {} bytes", t.name, t.size);
            }
            let mut sink = PartSink {
                file: &mut file,
                done: from,
                keep_going: &mut *keep_going,
                stopped: false,
                restarted: false,
            };
            if sink.told().is_err() {
                return Err(stopped());
            }
            let got = fetcher.fetch_into(&request, from, STALL, &mut sink);
            let (done, was_stopped) = (sink.done, sink.stopped);
            // A start from byte 0 that gained bytes but didn't finish: the
            // try counters below would take it for progress.
            if sink.restarted && !was_stopped && done > from && done < t.size {
                from_zero += 1;
                if from_zero > 1 {
                    return Err(over_again(done));
                }
            }
            let gained = done > from;
            match got {
                Ok(()) if done == t.size => {}
                // The body ended short: the next attempt asks for the rest.
                Ok(()) => tracing::info!("update: {} ended at {done} of {} bytes", t.name, t.size),
                Err(_) if was_stopped => return Err(stopped()),
                Err(FetchError::Sink(e)) => return Err(saved(std::io::Error::other(e))),
                Err(e) => {
                    tracing::info!("update: fetching {}: {e}", t.url);
                    match e {
                        // A part the server can't continue: from byte 0.
                        FetchError::Status(416) | FetchError::Range(_) => {
                            from_zero += 1;
                            if from_zero > 1 {
                                return Err(over_again(done));
                            }
                            file.set_len(0).map_err(saved)?;
                        }
                        e if !worth_again(&e) => {
                            return Err((fetch_words(&e, &host), matches!(e, FetchError::Status(404))));
                        }
                        e if !gained && fruitless + 1 >= TRIES => return Err((fetch_words(&e, &host), false)),
                        _ => {}
                    }
                }
            }
            if gained {
                fruitless = 0;
            } else {
                fruitless += 1;
                if fruitless >= TRIES {
                    return Err(short(done));
                }
                let d = wait * 3u32.pow(fruitless - 1);
                if pause(d, done, keep_going).is_err() {
                    return Err(stopped());
                }
            }
            continue;
        }
        // Whole: the check.
        file.sync_all().map_err(saved)?;
        if sha256_of(&part).map_err(saved)? == t.sha256 {
            return Ok(part);
        }
        tracing::info!("update: {} doesn't match the SHA-256 of 6529's release list", t.name);
        if started_over {
            drop(file);
            let _ = std::fs::remove_file(&part);
            let _ = std::fs::remove_file(dir.join(PART_RECORD));
            return Err(("the file's SHA-256 doesn't match 6529's release list, so it was not kept".into(), false));
        }
        started_over = true;
        fruitless = 0;
        file.set_len(0).map_err(saved)?;
    }
}

impl Downloader {
    /// A downloader keeping its file in `dir` (`run/update/`), with the
    /// checked file a previous run kept there when it is still `newest`'s
    /// (the release offered now, with its listed SHA-256), and a part of
    /// `newest`'s file to resume; anything else there is removed.
    pub fn new(
        fetcher: Box<dyn Fetcher + Send + Sync>,
        dir: PathBuf,
        install: Install,
        clock: Arc<dyn Clock>,
        newest: Option<(&str, &str, u64, &str)>,
    ) -> Self {
        let d = Downloader {
            fetcher,
            dir,
            install,
            clock,
            state: Mutex::default(),
            pause: PAUSE,
            way_back_paused: std::sync::atomic::AtomicBool::new(false),
        };
        let kept = d.kept(newest);
        let mut keep = Vec::new();
        if let Some(v) = &kept {
            keep.extend([READY_FILE.to_string(), v.name.clone()]);
        }
        if let Some(n) = newest.filter(|n| PartRecord::read(&d.dir).is_some_and(|r| r.is(*n))) {
            keep.extend([PART_RECORD.to_string(), part_name(n.1)]);
        }
        d.remove_except(&keep);
        let previous = std::fs::read(d.dir.join(PREVIOUS_FILE)).ok().and_then(|b| Previous::parse(&b).ok());
        let mut st = d.lock();
        st.view = kept;
        st.previous = previous;
        drop(st);
        d
    }

    /// No wait between attempts.
    #[cfg(test)]
    fn without_pause(self) -> Self {
        Downloader { pause: Duration::ZERO, ..self }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The checked file a previous run kept, when it is `newest`'s
    /// (version, name, size, SHA-256) and still whole.
    fn kept(&self, newest: Option<(&str, &str, u64, &str)>) -> Option<DownloadView> {
        let (version, name, size, sha256) = newest?;
        let r = Ready::parse(&std::fs::read(self.dir.join(READY_FILE)).ok()?).ok()?;
        if (r.version.as_str(), r.name.as_str(), r.size, r.sha256.as_str()) != (version, name, size, sha256) {
            return None;
        }
        let path = self.dir.join(&r.name);
        (std::fs::metadata(&path).ok()?.len() == r.size && sha256_of(&path).ok()? == r.sha256).then(|| DownloadView {
            state: FetchState::Ready,
            version: r.version,
            name: r.name,
            size: r.size,
            sha256: r.sha256,
            path: Some(path.display().to_string()),
            started_unix: self.clock.now(),
            finished_unix: Some(self.clock.now()),
            error: None,
            superseded: false,
            done_bytes: r.size,
            rate_bytes_per_sec: None,
            eta_unix: None,
        })
    }

    /// Removes every file in `dir` but those named in `keep`,
    /// [`PREVIOUS_FILE`], [`WAY_BACK_FILE`], [`LIST_FILE`] and the Go back
    /// asked through the app ([`node_api::install::GO_BACK_FILE`], which only
    /// the node's start removes when stale); [`READY_FILE`] first, so a
    /// record never names a file that is gone. The release
    /// before an update stays known after it, and the app keeps a list to
    /// check it against.
    fn remove_except(&self, keep: &[String]) {
        let kept = |n: &std::ffi::OsStr| {
            n == PREVIOUS_FILE
                || n == WAY_BACK_FILE
                || n == LIST_FILE
                || n == node_api::install::GO_BACK_FILE
                || keep.iter().any(|k| n == k.as_str())
        };
        if !kept(READY_FILE.as_ref()) {
            let _ = std::fs::remove_file(self.dir.join(READY_FILE));
        }
        if let Ok(rd) = std::fs::read_dir(&self.dir) {
            for e in rd.flatten() {
                if e.path().is_file() && !kept(&e.file_name()) {
                    let _ = std::fs::remove_file(e.path());
                }
            }
        }
    }

    /// Removes every file in `dir` but [`PREVIOUS_FILE`], [`WAY_BACK_FILE`]
    /// and [`LIST_FILE`]: the checked file, a part, their records.
    fn remove_files(&self) {
        self.remove_except(&[]);
    }

    /// This install (`node_api::install::Install`).
    pub fn install(&self) -> Install {
        self.install
    }

    /// Keeps `held`, the list the node holds, as [`LIST_FILE`] in `dir`,
    /// for the desktop app to verify itself: once each run, then once for
    /// each newer list. A failed write is tried again at the next call
    /// after [`PAUSE`], the wait after a failed download attempt. The log
    /// says each new error once, and when a write works again.
    pub fn show_list(&self, held: &releases::Held) {
        let sequence = held.feed.sequence;
        {
            let st = self.lock();
            if st.list_shown == Some(sequence) || st.list_retry_at.is_some_and(|t| Instant::now() < t) {
                return;
            }
        }
        let written = node::store::write_durably(&self.dir, LIST_FILE, &held.envelope());
        let mut st = self.lock();
        match written {
            Ok(()) => {
                st.list_shown = Some(sequence);
                st.list_retry_at = None;
                if st.list_error.take().is_some() {
                    tracing::info!("the release list is kept in {} for the app again", self.dir.display());
                }
            }
            Err(e) => {
                st.list_retry_at = Some(Instant::now() + self.pause);
                let words = e.to_string();
                if st.list_error.as_deref() != Some(words.as_str()) {
                    st.list_error = Some(words);
                    drop(st);
                    tracing::warn!(
                        "the release list couldn't be kept in {} for the app ({e}), so the app's Install and Go back \
                         refuse until it is; trying again every {} seconds",
                        self.dir.display(),
                        PAUSE.as_secs()
                    );
                }
            }
        }
    }

    /// The view: the running download with its progress, the checked
    /// file, or a failure.
    pub fn view(&self) -> Option<DownloadView> {
        let st = self.lock();
        let mut v = st.view.clone()?;
        if let (FetchState::Downloading, Some(m)) = (v.state, &st.meter) {
            let now = Instant::now();
            v.done_bytes = m.done;
            v.rate_bytes_per_sec = m.rate(now);
            v.eta_unix = m.left(now, v.size).map(|left| self.clock.now() + left);
        }
        Some(v)
    }

    /// Whether a part of `version`'s file `sha256` is on disk to resume,
    /// from before a restart or a failure.
    pub fn holds_part(&self, version: &str, sha256: &str) -> bool {
        PartRecord::read(&self.dir).is_some_and(|r| {
            r.version == version
                && r.sha256 == sha256
                && std::fs::metadata(self.dir.join(part_name(&r.name))).is_ok_and(|m| m.len() > 0)
        })
    }

    /// The release this validator ran before its last update, as the list
    /// gave it then ([`PREVIOUS_FILE`]).
    pub fn previous(&self) -> Option<Previous> {
        self.lock().previous.clone()
    }

    /// "Update now": starts fetching `t` in the background, or answers with
    /// what is already under way or ready for it.
    pub fn start(self: &Arc<Self>, t: Target) -> DownloadView {
        let mut st = self.lock();
        // Pressed for: whatever was paused is wanted again.
        st.paused = false;
        let same = st.view.clone().filter(|v| {
            v.state != FetchState::Failed && v.version == t.version && v.name == t.name && v.sha256 == t.sha256
        });
        if let Some(v) = same {
            // Ready, or running for this very file: pressed again.
            if st.running.is_some() {
                st.wanted = true;
            }
            return v;
        }
        let view = DownloadView {
            state: FetchState::Downloading,
            version: t.version.clone(),
            name: t.name.clone(),
            size: t.size,
            sha256: t.sha256.clone(),
            path: None,
            started_unix: self.clock.now(),
            finished_unix: None,
            error: None,
            superseded: false,
            done_bytes: 0,
            rate_bytes_per_sec: None,
            eta_unix: None,
        };
        st.view = Some(view.clone());
        st.wanted = true;
        st.queued = None;
        match &st.running {
            // Cancelled, then pressed again while the fetch still runs: it
            // is wanted again, and goes on.
            Some(r) if *r == t => return view,
            // A fetch of another file still runs (cancelled, or the list
            // changed): this one starts once it ends.
            Some(_) => {
                st.queued = Some(t);
                return view;
            }
            None => {}
        }
        st.running = Some(t.clone());
        drop(st);
        self.spawn(t, view)
    }

    fn spawn(self: &Arc<Self>, t: Target, view: DownloadView) -> DownloadView {
        self.lock().meter = None;
        let me = self.clone();
        let spawned = std::thread::Builder::new().name("validator-download".into()).spawn(move || me.run(t));
        if let Err(e) = spawned {
            let mut st = self.lock();
            st.running = None;
            st.view = Some(DownloadView {
                state: FetchState::Failed,
                error: Some(format!("the download could not start ({e})")),
                finished_unix: Some(self.clock.now()),
                ..view.clone()
            });
            return st.view.clone().unwrap_or(view);
        }
        view
    }

    /// The download thread: fetch, check, keep, then say so, unless the
    /// holder cancelled meanwhile.
    fn run(self: &Arc<Self>, t: Target) {
        tracing::info!("update: downloading {} of {} from {}", t.name, t.version, crate::config::origin(&t.url));
        // The very file pressed for: the list re-signed with another
        // SHA-256 for the same name is another file.
        let current = |st: &State| {
            st.view.as_ref().is_some_and(|v| v.version == t.version && v.name == t.name && v.sha256 == t.sha256)
        };
        // The bytes on disk, for the view; Cancel, or another file pressed
        // for, stops the fetch at its next bytes.
        let mut keep_going = |done: u64| {
            let mut st = self.lock();
            if !(st.wanted && current(&st)) {
                return Err(std::io::Error::other("the download is no longer wanted"));
            }
            let now = Instant::now();
            match st.meter.as_mut() {
                Some(m) => m.record(done, now),
                None => st.meter = Some(Meter::new(done, now)),
            }
            Ok(())
        };
        let got = fetch_to_part(self.fetcher.as_ref(), &t, &self.dir, self.pause, &mut keep_going)
            .and_then(|part| self.keep(&t, &part).map_err(|words| (words, false)));
        let mut st = self.lock();
        // Pressed for again while a pause stopped it: once more, from its
        // part, rather than "cancelled".
        if st.wanted && current(&st) && matches!(&got, Err((w, _)) if w == CANCELLED) {
            let view = st.view.clone().unwrap_or_default();
            drop(st);
            self.spawn(t, view);
            return;
        }
        if st.wanted && current(&st) {
            st.running = None;
            let now = self.clock.now();
            let done = st.meter.take().map_or(0, |m| m.done);
            let Some(v) = st.view.as_mut() else { return };
            v.finished_unix = Some(now);
            match got {
                Ok(path) => {
                    tracing::info!("update: {} of {} downloaded and checked: {}", t.name, t.version, path.display());
                    v.state = FetchState::Ready;
                    v.path = Some(path.display().to_string());
                    v.done_bytes = v.size;
                }
                Err((e, superseded)) => {
                    tracing::info!("update: couldn't download {}: {e}", t.name);
                    v.state = FetchState::Failed;
                    v.error = Some(e);
                    v.superseded = superseded;
                    v.done_bytes = done;
                }
            }
            return;
        }
        // Cancelled, or another file pressed for: nothing is kept, the
        // part included. The fetch counts as running until its files are
        // gone. Paused: the part stays, to resume.
        let paused = std::mem::take(&mut st.paused);
        drop(st);
        if paused {
            tracing::info!("update: the download of {} waits, its part kept", t.name);
        } else {
            self.remove_files();
            tracing::info!("update: the download of {} was cancelled", t.name);
        }
        let mut st = self.lock();
        // Pressed again meanwhile: this file once more; else the one queued.
        let next = if st.wanted && current(&st) { Some(t.clone()) } else { st.queued.take() };
        st.running = next.clone();
        let view = st.view.clone();
        drop(st);
        if let (Some(next), Some(view)) = (next, view) {
            self.spawn(next, view);
        }
    }

    /// Keeps the checked part under the file's name, then its record:
    /// everything else in the folder goes first.
    fn keep(&self, t: &Target, part: &Path) -> Result<PathBuf, String> {
        let words = |e: std::io::Error| format!("it could not be saved in {} ({e})", self.dir.display());
        self.remove_except(&[part_name(&t.name), PART_RECORD.to_string()]);
        node::store::rename_durably(&self.dir, part, &t.name).map_err(words)?;
        let _ = std::fs::remove_file(self.dir.join(PART_RECORD));
        let record = Ready {
            format: READY_FORMAT,
            version: t.version.clone(),
            name: t.name.clone(),
            size: t.size,
            sha256: t.sha256.clone(),
            from: t.from.clone(),
            previous: t.previous.clone(),
            install: self.install.word().into(),
            checked_unix: wall_now(),
        };
        // The release before, for the app's Go back; none when the list
        // doesn't name this install's file of it.
        match &t.previous {
            Some(file) => {
                let p = Previous { format: READY_FORMAT, version: t.from.clone(), file: file.clone() };
                let json =
                    serde_json::to_vec_pretty(&p).map_err(|e| format!("its record could not be written ({e})"))?;
                node::store::write_durably(&self.dir, PREVIOUS_FILE, &json).map_err(words)?;
                self.lock().previous = Some(p);
            }
            None => {
                let _ = std::fs::remove_file(self.dir.join(PREVIOUS_FILE));
                self.lock().previous = None;
            }
        }
        let json = serde_json::to_vec_pretty(&record).map_err(|e| format!("its record could not be written ({e})"))?;
        node::store::write_durably(&self.dir, READY_FILE, &json).map_err(words)?;
        Ok(self.dir.join(&t.name))
    }

    /// Windows' way back: whether [`WAY_BACK_FILE`] names `file` of
    /// `version` and the file beside it has its size.
    pub fn way_back_held(&self, version: &str, file: &node_api::status::UpdateFile) -> bool {
        let Some(p) = std::fs::read(self.dir.join(WAY_BACK_FILE)).ok().and_then(|b| Previous::parse(&b).ok()) else {
            return false;
        };
        p.version == version
            && p.file == *file
            && std::fs::metadata(self.dir.join(WAY_BACK_DIR).join(&file.name)).is_ok_and(|m| m.len() == file.size)
    }

    /// Windows' way back: fetches `t`, the running release's own file, into
    /// [`WAY_BACK_DIR`] as Update now's (it resumes, and is checked), and
    /// keeps it with its record, replacing the one kept before. Blocks; the
    /// caller runs it apart.
    ///
    /// # Errors
    ///
    /// Why not, in plain words.
    pub fn fetch_way_back(&self, t: &Target) -> Result<(), String> {
        let dir = self.dir.join(WAY_BACK_DIR);
        self.way_back_paused.store(false, std::sync::atomic::Ordering::SeqCst);
        // Paused (the hold around the vote): stops at its next bytes, the
        // part kept for the next start.
        let mut keep_going = |_| {
            if self.way_back_paused.load(std::sync::atomic::Ordering::SeqCst) {
                Err(std::io::Error::other("paused"))
            } else {
                Ok(())
            }
        };
        let part = fetch_to_part(self.fetcher.as_ref(), t, &dir, self.pause, &mut keep_going).map_err(|(w, _)| w)?;
        let words = |e: std::io::Error| format!("it could not be saved in {} ({e})", dir.display());
        let _ = std::fs::remove_file(self.dir.join(WAY_BACK_FILE));
        // The release kept before goes; the checked part stays.
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.flatten().filter(|e| e.path() != part) {
                let _ =
                    if e.path().is_dir() { std::fs::remove_dir_all(e.path()) } else { std::fs::remove_file(e.path()) };
            }
        }
        node::store::rename_durably(&dir, &part, &t.name).map_err(words)?;
        let p = Previous {
            format: READY_FORMAT,
            version: t.version.clone(),
            file: node_api::status::UpdateFile { name: t.name.clone(), size: t.size, sha256: t.sha256.clone() },
        };
        let json = serde_json::to_vec_pretty(&p).map_err(|e| format!("its record could not be written ({e})"))?;
        node::store::write_durably(&self.dir, WAY_BACK_FILE, &json).map_err(words)?;
        tracing::info!("update: {} of {} kept as the way back", t.name, t.version);
        Ok(())
    }

    /// Writes the holder's Go back across a version drop, asked through the
    /// app, for the automatic updater ([`node_api::install::GO_BACK_FILE`]):
    /// `to` from `from` at `now`, with a new random id. Refused while one
    /// is pending: asked over `from` within the day and after the updater's
    /// last run (`updater_ran`), which reads it at its next.
    ///
    /// # Errors
    ///
    /// Already asked, or it couldn't be written, in the page's words.
    pub fn ask_back(&self, to: &str, from: &str, now: u64, updater_ran: u64) -> Result<(), String> {
        use node_api::install::{BackAsked, GO_BACK_FILE, GO_BACK_FORMAT, GO_BACK_FRESH_SECS};
        let pending = std::fs::read(self.dir.join(GO_BACK_FILE)).ok().and_then(|b| BackAsked::parse(&b).ok());
        if pending.is_some_and(|a| {
            a.from == from && a.asked_unix >= updater_ran && a.asked_unix.saturating_add(GO_BACK_FRESH_SECS) > now
        }) {
            return Err("Going back is already asked: the updater does it at its next run.".into());
        }
        let mut id = [0u8; 16];
        getrandom::getrandom(&mut id).map_err(|e| format!("Going back couldn't be asked ({e})."))?;
        let r = BackAsked {
            format: GO_BACK_FORMAT,
            id: releases::hex(&id),
            to: to.into(),
            from: from.into(),
            asked_unix: now,
        };
        let json = serde_json::to_vec_pretty(&r).map_err(|e| format!("Going back couldn't be asked ({e})."))?;
        node::store::write_durably(&self.dir, GO_BACK_FILE, &json)
            .map_err(|e| format!("Going back couldn't be asked: {} couldn't be written ({e}).", GO_BACK_FILE))
    }

    /// Removes a Go back asked through the app
    /// ([`node_api::install::GO_BACK_FILE`]) that is no request at the start
    /// of `release`: unreadable, asked over another release, or asked more
    /// than a day before `now`. Whether one was removed.
    pub fn forget_stale_back(&self, release: &str, now: u64) -> bool {
        use node_api::install::{BackAsked, GO_BACK_FILE, GO_BACK_FRESH_SECS};
        let path = self.dir.join(GO_BACK_FILE);
        let Ok(bytes) = std::fs::read(&path) else { return false };
        let fresh = BackAsked::parse(&bytes)
            .ok()
            .filter(|a| a.from == release && a.asked_unix.saturating_add(GO_BACK_FRESH_SECS) > now);
        if let Some(a) = fresh {
            tracing::info!("update: the Go back to {} asked through the app waits for the updater", a.to);
            return false;
        }
        let removed = std::fs::remove_file(&path).is_ok();
        if removed {
            tracing::info!("update: a Go back asked through the app for another release, or a day ago, is removed");
        }
        removed
    }

    /// Pauses the way back's download, if it runs: it stops at its next
    /// bytes, and its part stays for the next start.
    pub fn pause_way_back(&self) {
        self.way_back_paused.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Pause: the running download stops at its next bytes and its part
    /// stays, so it resumes when started again (an automatic download
    /// held around the vote; Update now is never paused).
    #[cfg(test)]
    pub fn pause(&self) {
        self.pause_if(&std::sync::atomic::AtomicBool::new(true));
    }

    /// [`Downloader::pause`], only while `still` holds, read under the
    /// download's own lock: Update now, which clears it before it starts,
    /// is never paused.
    pub fn pause_if(&self, still: &std::sync::atomic::AtomicBool) {
        let mut st = self.lock();
        if st.running.is_none() || !still.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        st.paused = true;
        st.wanted = false;
        st.view = None;
        st.queued = None;
        tracing::info!("update: download paused");
    }

    /// Cancel: the running download stops at its next bytes and its files
    /// go; a checked file is removed.
    pub fn cancel(&self) {
        let mut st = self.lock();
        st.paused = false;
        st.wanted = false;
        st.view = None;
        st.queued = None;
        let running = st.running.is_some();
        drop(st);
        if !running {
            self.remove_files();
        }
        tracing::info!("update: download cancelled");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::install::DebArch;
    use node_api::ManualClock;
    use std::path::Path;

    /// Serves one body per URL, after an optional gate, and counts calls.
    #[derive(Clone, Default)]
    struct Host(Arc<Mutex<Served>>, Arc<Mutex<()>>);

    /// Each URL's answer, and the calls made.
    type Served = (Vec<(String, Result<Vec<u8>, FetchError>)>, u32);

    impl Host {
        fn serve(&self, url: &str, r: Result<Vec<u8>, FetchError>) {
            self.0.lock().unwrap().0.push((url.into(), r));
        }
        fn calls(&self) -> u32 {
            self.0.lock().unwrap().1
        }
    }

    impl Fetcher for Host {
        fn fetch(&self, r: &Request) -> Result<Vec<u8>, FetchError> {
            let _gate = self.1.lock().unwrap();
            let mut g = self.0.lock().unwrap();
            g.1 += 1;
            assert_eq!(r.user_agent, GENERIC_USER_AGENT, "nothing names the validator");
            let body = g.0.iter().find(|(u, _)| *u == r.url).map(|(_, b)| b.clone());
            let body = body.unwrap_or(Err(FetchError::Status(404)))?;
            if body.len() as u64 > r.max_bytes {
                return Err(FetchError::TooLarge { limit: r.max_bytes });
            }
            Ok(body)
        }
    }

    const URL: &str = "https://6529.io/validator/download/0.1.0-rc.11/6529-Validator-0.1.0.dmg";

    fn target(body: &[u8]) -> Target {
        Target {
            version: "0.1.0-rc.11".into(),
            name: "6529-Validator-0.1.0.dmg".into(),
            size: body.len() as u64,
            sha256: sha256_hex(body),
            url: URL.into(),
            from: "0.1.0-rc.10".into(),
            previous: None,
        }
    }

    fn dir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-download-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    fn downloader(host: &Host, d: &Path, newest: Option<(&str, &str, u64, &str)>) -> Arc<Downloader> {
        over(Box::new(host.clone()), d, newest)
    }

    /// A downloader with `fetcher` over the folder `d`, no wait between
    /// attempts.
    fn over(
        fetcher: Box<dyn Fetcher + Send + Sync>,
        d: &Path,
        newest: Option<(&str, &str, u64, &str)>,
    ) -> Arc<Downloader> {
        Arc::new(
            Downloader::new(
                fetcher,
                d.to_path_buf(),
                Install::MacApp,
                Arc::new(ManualClock::at(1_794_000_000)),
                newest,
            )
            .without_pause(),
        )
    }

    /// A list as the node holds it: the copy only carries its bytes.
    fn held(sequence: u64) -> releases::Held {
        let feed = releases::Feed {
            format: 1,
            sequence,
            published: "2026-11-09T12:00:00Z".into(),
            download_page: None,
            min_supported: None,
            deadline: None,
            deadline_reason: None,
            unsafe_versions: vec![],
            checkpoints: vec![],
            beacon_checkpoint: None,
            backup_duty: None,
            rule_starts: vec![],
            content: None,
            releases: vec![],
        };
        releases::Held { json: feed.canonical(), sig: format!("signature {sequence}").into_bytes(), feed }
    }

    /// The app's copy of the list: written once for each list, and a write
    /// that failed is tried again, after the pause when there is one.
    #[test]
    fn a_failed_copy_of_the_list_is_written_again() {
        let d = dir("list-again");
        // A folder where the copy goes: the write fails until it's gone.
        std::fs::create_dir_all(d.join(LIST_FILE)).unwrap();
        let dl = over(Box::new(Host::default()), &d, None);
        dl.show_list(&held(5));
        assert!(d.join(LIST_FILE).is_dir());
        // The error is kept, so the log says it once while it repeats.
        let first = dl.lock().list_error.clone();
        assert!(first.is_some());
        dl.show_list(&held(5));
        assert_eq!(dl.lock().list_error, first);
        std::fs::remove_dir_all(d.join(LIST_FILE)).unwrap();
        dl.show_list(&held(5));
        assert_eq!(std::fs::read(d.join(LIST_FILE)).unwrap(), held(5).envelope());
        assert_eq!(dl.lock().list_error, None);
        // Kept: not written again for the same list, written for a newer.
        std::fs::write(d.join(LIST_FILE), b"changed").unwrap();
        dl.show_list(&held(5));
        assert_eq!(std::fs::read(d.join(LIST_FILE)).unwrap(), b"changed");
        dl.show_list(&held(6));
        assert_eq!(std::fs::read(d.join(LIST_FILE)).unwrap(), held(6).envelope());
        // With the pause, a failure waits for it.
        let paused = Downloader::new(
            Box::new(Host::default()),
            d.clone(),
            Install::Windows,
            Arc::new(ManualClock::at(1_794_000_000)),
            None,
        );
        std::fs::remove_file(d.join(LIST_FILE)).unwrap();
        std::fs::create_dir_all(d.join(LIST_FILE)).unwrap();
        paused.show_list(&held(7));
        std::fs::remove_dir_all(d.join(LIST_FILE)).unwrap();
        paused.show_list(&held(7));
        assert!(!d.join(LIST_FILE).exists(), "not before the pause");
        let _ = std::fs::remove_dir_all(&d);
    }

    fn newest(t: &Target) -> Option<(&str, &str, u64, &str)> {
        Some((&t.version, &t.name, t.size, &t.sha256))
    }

    /// Waits for the thread to end.
    fn settle(dl: &Downloader) -> DownloadView {
        for _ in 0..500 {
            if dl.lock().running.is_none() {
                return dl.view().unwrap_or_default();
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("the download did not end");
    }

    #[test]
    fn a_matching_file_is_kept_with_its_record() {
        let d = dir("ok");
        let body = b"the 0.1.0-rc.11 disk image".to_vec();
        let host = Host::default();
        host.serve(URL, Ok(body.clone()));
        let dl = downloader(&host, &d, None);
        let v = dl.start(target(&body));
        assert_eq!(v.state, FetchState::Downloading);
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Ready, "{v:?}");
        let file = d.join("6529-Validator-0.1.0.dmg");
        assert_eq!(v.path.as_deref(), Some(file.display().to_string().as_str()));
        assert_eq!(std::fs::read(&file).unwrap(), body);
        let r = Ready::parse(&std::fs::read(d.join(READY_FILE)).unwrap()).unwrap();
        assert_eq!((r.version.as_str(), r.from.as_str(), r.install.as_str()), ("0.1.0-rc.11", "0.1.0-rc.10", "mac"));
        assert_eq!(r.sha256, sha256_hex(&body));
        // Pressed again: the checked file, no second fetch.
        assert_eq!(dl.start(target(&body)).state, FetchState::Ready);
        assert_eq!(host.calls(), 1);
        // A restart keeps it while it is still the newest release's file.
        let t = target(&body);
        let again = downloader(&host, &d, Some((&t.version, &t.name, t.size, &t.sha256)));
        assert_eq!(again.view().map(|v| v.state), Some(FetchState::Ready));
        // After the update (no newer release, or another one): removed.
        let after = downloader(&host, &d, None);
        assert_eq!(after.view(), None);
        assert!(!file.exists() && !d.join(READY_FILE).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_that_does_not_match_the_list_is_never_kept() {
        let d = dir("bad");
        let body = b"the real image".to_vec();
        let t = target(&body);
        let host = Host::default();
        // Another body of the same size: the SHA-256 differs.
        host.serve(URL, Ok(b"the fake image".to_vec()));
        let dl = downloader(&host, &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Failed);
        assert_eq!(
            v.error.as_deref(),
            Some("the file's SHA-256 doesn't match 6529's release list, so it was not kept")
        );
        assert!(!d.join(&t.name).exists() && !d.join(READY_FILE).exists());
        // Downloaded once more from byte 0, then removed with its record.
        assert_eq!(host.calls(), 2);
        assert!(!d.join(part_name(&t.name)).exists() && !d.join(PART_RECORD).exists());
        // Shorter, longer.
        let short = Host::default();
        short.serve(URL, Ok(b"short".to_vec()));
        let e = fetch_checked(&short, &t).unwrap_err();
        assert!(e.starts_with("the file was 5 bytes, not the 14"), "{e}");
        let long = Host::default();
        long.serve(URL, Ok(b"the real image, and more".to_vec()));
        assert_eq!(fetch_checked(&long, &t).unwrap_err(), "the file was larger than 6529's release list says");
        // Not there; unreachable.
        assert_eq!(
            fetch_checked(&Host::default(), &t).unwrap_err(),
            "6529.io no longer offers this release's files, so a newer release is out"
        );
        assert!(fetch_checked_why(&Host::default(), &t).unwrap_err().1, "a 404: a newer release is out");
        assert!(!fetch_checked_why(&long, &t).unwrap_err().1);
        let down = Host::default();
        down.serve(URL, Err(FetchError::Transport("Tor is on for fetches but the Tor client is not running".into())));
        assert_eq!(
            fetch_checked(&down, &t).unwrap_err(),
            "Tor isn't connected yet, and this validator downloads nothing without it"
        );
        let refused = Host::default();
        refused.serve(URL, Err(FetchError::Transport("connection refused".into())));
        assert_eq!(fetch_checked(&refused, &t).unwrap_err(), "6529.io could not be reached");
        // A failure can be tried again.
        let fresh = Host::default();
        fresh.serve(URL, Ok(body.clone()));
        let dl = downloader(&fresh, &d, None);
        dl.start(t.clone());
        assert_eq!(settle(&dl).state, FetchState::Ready);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn cancel_drops_the_result_and_the_file() {
        let d = dir("cancel");
        let body = b"image".to_vec();
        let host = Host::default();
        host.serve(URL, Ok(body.clone()));
        let dl = downloader(&host, &d, None);
        // Hold the fetch until the test has cancelled.
        let gate = host.1.lock().unwrap();
        dl.start(target(&body));
        dl.cancel();
        assert_eq!(dl.view(), None);
        drop(gate);
        assert_eq!(settle(&dl), DownloadView::default());
        assert!(!d.join("6529-Validator-0.1.0.dmg").exists());
        // Ready, then cancelled: the file goes.
        dl.start(target(&body));
        assert_eq!(settle(&dl).state, FetchState::Ready);
        dl.cancel();
        assert!(!d.join("6529-Validator-0.1.0.dmg").exists() && !d.join(READY_FILE).exists());
        // Cancelled and pressed again while the fetch runs: kept after all.
        let gate = host.1.lock().unwrap();
        dl.start(target(&body));
        dl.cancel();
        assert_eq!(dl.start(target(&body)).state, FetchState::Downloading);
        drop(gate);
        assert_eq!(settle(&dl).state, FetchState::Ready);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The real route, once (`VALIDATOR_LIVE_DOWNLOAD=1`, network): 6529.io's
    /// signed list, verified with the built-in keys, and each install's file
    /// of its newest release from beside it, through the rack's direct
    /// fetcher (a 302 to the file store), checked byte for byte; a wrong
    /// SHA-256 refused.
    #[test]
    #[ignore = "network: VALIDATOR_LIVE_DOWNLOAD=1 cargo test -p validator live_ -- --ignored"]
    fn live_the_newest_releases_files_come_from_beside_the_list() {
        if std::env::var_os("VALIDATOR_LIVE_DOWNLOAD").is_none() {
            return;
        }
        let rack = node_api::Config::parse("mode = \"rack\"").unwrap().validate().unwrap();
        let f = node_outbound::OutboundFetcher::new(crate::run::route_policy(&rack)).with_timeout(ATTEMPT_TIMEOUT);
        let get = |url: &str, max: usize| {
            f.fetch(&Request {
                method: Method::Get,
                url: url.into(),
                user_agent: GENERIC_USER_AGENT.into(),
                max_bytes: max as u64,
            })
            .unwrap()
        };
        let url = releases::DEFAULT_URL;
        let held = releases::Held::verify(
            &get(url, releases::MAX_FEED_BYTES),
            &get(&format!("{url}.sig"), releases::MAX_SIG_BYTES),
            releases::TRUSTED,
        )
        .unwrap();
        let newest = &held.feed.releases[0];
        let files: Vec<node_api::status::UpdateFile> = newest
            .files
            .iter()
            .map(|f| node_api::status::UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
            .collect();
        /// A sink that keeps what comes from where it begins.
        struct Collect<'a>(&'a mut Vec<u8>);
        impl Sink for Collect<'_> {
            fn begin(&mut self, at: u64) -> std::io::Result<()> {
                assert!(at > 0, "a 206, not the whole file again");
                Ok(())
            }
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
                self.0.extend_from_slice(bytes);
                Ok(())
            }
        }
        let get_req = |url: &str| Request {
            method: Method::Get,
            url: url.into(),
            user_agent: GENERIC_USER_AGENT.into(),
            max_bytes: 0,
        };
        for install in [Install::Windows, Install::MacApp, Install::Deb(DebArch::Amd64), Install::Deb(DebArch::Arm64)] {
            let file = install
                .pick(&files)
                .unwrap_or_else(|| panic!("{} takes no file of {}", install.word(), newest.version));
            let t = Target {
                version: newest.version.clone(),
                name: file.name.clone(),
                size: file.size,
                sha256: file.sha256.clone(),
                url: node_api::install::file_url(url, &newest.version, &file.name).unwrap(),
                from: "test".into(),
                previous: None,
            };
            let started = std::time::Instant::now();
            let bytes = fetch_checked(&f, &t).unwrap();
            eprintln!("{}: {} bytes in {:?}", t.name, bytes.len(), started.elapsed());
            if install == Install::Windows {
                // The file store answers a range with the rest of the file.
                let mut half = Vec::new();
                let mut sink = Collect(&mut half);
                f.fetch_into(&Request { max_bytes: t.size, ..get_req(&t.url) }, t.size / 2, STALL, &mut sink).unwrap();
                assert!(half == bytes[(t.size / 2) as usize..], "the second half, as a 206");
                let wrong = Target { sha256: "0".repeat(64), ..t };
                assert_eq!(
                    fetch_checked(&f, &wrong).unwrap_err(),
                    "the file's SHA-256 doesn't match 6529's release list, so it was not kept"
                );
            }
        }
    }

    /// The same through Tor, as a home validator downloads
    /// (`VALIDATOR_LIVE_DOWNLOAD_TOR=1`, network, a few minutes): Tor
    /// bootstrapped in a temporary folder, the home policy (fails closed
    /// without Tor), 6529.io's 302 to the file store followed through Tor,
    /// the Windows and the Mac file checked.
    #[test]
    #[ignore = "network and Tor: VALIDATOR_LIVE_DOWNLOAD_TOR=1 cargo test -p validator live_ -- --ignored"]
    fn live_through_tor_as_a_home_validator() {
        if std::env::var_os("VALIDATOR_LIVE_DOWNLOAD_TOR").is_none() {
            return;
        }
        let home = node_api::Config::parse("").unwrap().validate().unwrap();
        let dir = std::env::temp_dir().join(format!("validator-download-tor-{}", std::process::id()));
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let tor = {
            let _enter = rt.enter();
            p2p::tor::Tor::new(&p2p::tor::TorSettings::in_dir(dir.join("tor"))).unwrap()
        };
        let started = std::time::Instant::now();
        rt.block_on(async { tokio::time::timeout(Duration::from_secs(300), tor.bootstrap()).await }).unwrap().unwrap();
        eprintln!("Tor connected in {:?}", started.elapsed());
        let f = node_outbound::OutboundFetcher::new(crate::run::route_policy(&home))
            .with_timeout(ATTEMPT_TIMEOUT)
            .with_tor(node_outbound::TorHttp::new(tor, node_outbound::TorHttpSettings::default()));
        let url = releases::DEFAULT_URL;
        assert_eq!(f.route(url), node_outbound::Route::Tor);
        let get = |url: &str, max: usize| {
            f.fetch(&Request {
                method: Method::Get,
                url: url.into(),
                user_agent: GENERIC_USER_AGENT.into(),
                max_bytes: max as u64,
            })
            .unwrap()
        };
        let held = releases::Held::verify(
            &get(url, releases::MAX_FEED_BYTES),
            &get(&format!("{url}.sig"), releases::MAX_SIG_BYTES),
            releases::TRUSTED,
        )
        .unwrap();
        let newest = &held.feed.releases[0];
        let files: Vec<node_api::status::UpdateFile> = newest
            .files
            .iter()
            .map(|f| node_api::status::UpdateFile { name: f.name.clone(), size: f.size, sha256: f.sha256.clone() })
            .collect();
        for install in [Install::Windows, Install::MacApp] {
            let file = install.pick(&files).unwrap();
            let t = Target {
                version: newest.version.clone(),
                name: file.name.clone(),
                size: file.size,
                sha256: file.sha256.clone(),
                url: node_api::install::file_url(url, &newest.version, &file.name).unwrap(),
                from: "test".into(),
                previous: None,
            };
            let started = std::time::Instant::now();
            let bytes = fetch_checked(&f, &t).unwrap();
            eprintln!("{} through Tor: {} bytes in {:?}", t.name, bytes.len(), started.elapsed());
        }
        rt.shutdown_timeout(Duration::from_secs(2));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_kept_file_that_changed_on_disk_is_not_ready() {
        let d = dir("changed");
        let body = b"image".to_vec();
        let host = Host::default();
        host.serve(URL, Ok(body.clone()));
        let dl = downloader(&host, &d, None);
        dl.start(target(&body));
        settle(&dl);
        std::fs::write(d.join("6529-Validator-0.1.0.dmg"), b"imagf").unwrap();
        let t = target(&body);
        let again = downloader(&host, &d, Some((&t.version, &t.name, t.size, &t.sha256)));
        assert_eq!(again.view(), None);
        assert!(!d.join(READY_FILE).exists());
        assert_eq!(
            Downloader::new(
                Box::new(host),
                d.clone(),
                Install::Deb(DebArch::Arm64),
                Arc::new(ManualClock::at(0)),
                None
            )
            .install()
            .word(),
            "deb"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    // ------------------------------------------------------- resuming --

    /// One answer of [`Store`].
    #[derive(Clone)]
    enum Step {
        /// The rest from the byte asked for (a 206), or with `whole` the
        /// whole file (a 200); with `cut`, only that many bytes, then the
        /// error.
        Serve { whole: bool, cut: Option<(usize, FetchError)> },
        /// These bytes as the whole file (another file).
        Other(Vec<u8>),
        /// No answer.
        Fail(FetchError),
    }

    /// A file store that streams: each call takes the next step of its
    /// script, then serves the rest as asked. It records where each call
    /// asked to start.
    #[derive(Clone)]
    struct Store {
        file: Vec<u8>,
        steps: Arc<Mutex<VecDeque<Step>>>,
        froms: Arc<Mutex<Vec<u64>>>,
        /// Held by the test: the next call waits for it, after its bytes.
        gate: Arc<Mutex<()>>,
    }

    impl Store {
        fn new(file: &[u8], steps: Vec<Step>) -> Store {
            Store {
                file: file.to_vec(),
                steps: Arc::new(Mutex::new(steps.into())),
                froms: Arc::default(),
                gate: Arc::default(),
            }
        }
        fn froms(&self) -> Vec<u64> {
            self.froms.lock().unwrap().clone()
        }
    }

    impl Fetcher for Store {
        fn fetch(&self, _: &Request) -> Result<Vec<u8>, FetchError> {
            panic!("a download streams")
        }

        fn fetch_into(&self, r: &Request, from: u64, stall: Duration, sink: &mut dyn Sink) -> Result<(), FetchError> {
            assert_eq!((r.max_bytes, stall), (self.file.len() as u64, STALL));
            self.froms.lock().unwrap().push(from);
            let step = self.steps.lock().unwrap().pop_front();
            let (at, body, end) = match step.unwrap_or(Step::Serve { whole: false, cut: None }) {
                Step::Fail(e) => return Err(e),
                Step::Other(b) => (0, b, Ok(())),
                Step::Serve { whole, cut } => {
                    let at = if whole { 0 } else { from };
                    let rest = self.file[at as usize..].to_vec();
                    match cut {
                        Some((n, e)) => (at, rest[..n].to_vec(), Err(e)),
                        None => (at, rest, Ok(())),
                    }
                }
            };
            sink.begin(at).map_err(FetchError::sink)?;
            let (first, second) = body.split_at(body.len() / 2);
            sink.write(first).map_err(FetchError::sink)?;
            drop(self.gate.lock().unwrap());
            sink.write(second).map_err(FetchError::sink)?;
            end
        }
    }

    /// A file of `n` bytes, and its target.
    fn image(n: usize) -> (Vec<u8>, Target) {
        let body: Vec<u8> = (0..n).map(|i| (i * 7 % 251) as u8).collect();
        let t = target(&body);
        (body, t)
    }

    fn cut(n: usize, e: FetchError) -> Step {
        Step::Serve { whole: false, cut: Some((n, e)) }
    }

    fn reset() -> FetchError {
        FetchError::Transport("reading the body: connection reset".into())
    }

    /// A connection that drops mid-body, and one that stalls: each next
    /// attempt asks for the rest, never byte 0 again, and the file is
    /// checked once whole.
    #[test]
    fn a_dropped_or_stalled_connection_resumes_where_it_stopped() {
        let d = dir("resume");
        let (body, t) = image(10_000);
        let store = Store::new(&body, vec![cut(4_000, reset()), cut(1_000, FetchError::Stalled { secs: 120 })]);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Ready, "{v:?}");
        assert_eq!(store.froms(), [0, 4_000, 5_000]);
        assert_eq!(std::fs::read(d.join(&t.name)).unwrap(), body);
        assert_eq!(v.done_bytes, 10_000);
        // The part and its record went with the check; the file, then its
        // record, stay.
        assert!(!d.join(part_name(&t.name)).exists() && !d.join(PART_RECORD).exists());
        assert!(d.join(READY_FILE).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A download that fails keeps its part; a new downloader over the
    /// same folder (a restart) resumes it while it is the newest release's
    /// file, and removes it once it isn't.
    #[test]
    fn a_restart_resumes_the_very_same_file_only() {
        let d = dir("restart");
        let (body, t) = image(9_000);
        // 3,000 bytes, then three attempts that add none.
        let fails = vec![cut(3_000, reset()), Step::Fail(reset()), Step::Fail(reset()), Step::Fail(reset())];
        let first = Store::new(&body, fails);
        let dl = over(Box::new(first.clone()), &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Failed);
        assert_eq!(v.error.as_deref(), Some("6529.io could not be reached"));
        assert_eq!((v.done_bytes, first.froms()), (3_000, vec![0, 3_000, 3_000, 3_000]));
        assert_eq!(std::fs::metadata(d.join(part_name(&t.name))).unwrap().len(), 3_000);
        assert!(dl.holds_part(&t.version, &t.sha256));
        assert!(!dl.holds_part(&t.version, &"0".repeat(64)));
        // A restart while it is still the newest release's file: the part
        // stays, and the download asks for the rest.
        let second = Store::new(&body, vec![]);
        let again = over(Box::new(second.clone()), &d, newest(&t));
        assert_eq!(again.view(), None);
        assert!(again.holds_part(&t.version, &t.sha256));
        again.start(t.clone());
        assert_eq!(settle(&again).state, FetchState::Ready);
        assert_eq!(second.froms(), [3_000]);
        assert_eq!(std::fs::read(d.join(&t.name)).unwrap(), body);
        // A part of another file than the newest goes at start: the list
        // re-signed with another SHA-256, or no newer release at all.
        for newest_now in [Some((t.version.as_str(), t.name.as_str(), t.size, "e".repeat(64))), None] {
            let _ = std::fs::remove_file(d.join(READY_FILE));
            std::fs::write(d.join(part_name(&t.name)), &body[..100]).unwrap();
            std::fs::write(d.join(PART_RECORD), serde_json::to_vec(&PartRecord::of(&t)).unwrap()).unwrap();
            let n = newest_now.as_ref().map(|(v, n, s, h)| (*v, *n, *s, h.as_str()));
            let _ = over(Box::new(Store::new(&body, vec![])), &d, n);
            assert!(!d.join(part_name(&t.name)).exists() && !d.join(PART_RECORD).exists(), "{n:?}");
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A server that answers a range with the whole file (200): the part
    /// starts again from byte 0, and the file is still whole and checked.
    #[test]
    fn a_whole_answer_to_a_range_starts_the_part_again() {
        let d = dir("whole");
        let (body, t) = image(6_000);
        let store = Store::new(&body, vec![cut(2_500, reset()), Step::Serve { whole: true, cut: None }]);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        assert_eq!(settle(&dl).state, FetchState::Ready);
        assert_eq!(store.froms(), [0, 2_500]);
        assert_eq!(std::fs::read(d.join(&t.name)).unwrap(), body);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A store whose answer ends short and then refuses the rest (416), or
    /// sends the whole file again to a range: one start from byte 0, then
    /// the download fails instead of fetching the same bytes for ever.
    #[test]
    fn a_short_file_the_store_wont_continue_fails() {
        let d = dir("short416");
        let (body, t) = image(5_000);
        let short = || Step::Other(body[..3_000].to_vec());
        let refused = || Step::Fail(FetchError::Status(416));
        let steps = (0..10).flat_map(|_| [short(), refused()]).collect();
        let store = Store::new(&body, steps);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Failed, "{v:?}");
        assert!(v.error.as_deref().is_some_and(|e| e.contains("started over")), "{v:?}");
        assert_eq!(store.froms(), [0, 3_000, 0, 3_000]);
        // The same with a 200 to the range: the whole file from byte 0.
        let d = dir("short200");
        let steps = (0..10).map(|_| short()).collect();
        let store = Store::new(&body, steps);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Failed, "{v:?}");
        assert_eq!(store.froms(), [0, 3_000, 3_000, 3_000], "no bytes gained: the usual tries");
    }

    /// A whole file whose SHA-256 is wrong starts once more from byte 0; a
    /// part of another file under the same name never resumes.
    #[test]
    fn a_wrong_sha256_at_the_end_starts_over_once() {
        let d = dir("sha");
        let (body, t) = image(5_000);
        let mut wrong = body.clone();
        wrong[4_999] ^= 1;
        let store = Store::new(&body, vec![Step::Other(wrong.clone())]);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        assert_eq!(settle(&dl).state, FetchState::Ready);
        assert_eq!(store.froms(), [0, 0]);
        assert_eq!(std::fs::read(d.join(&t.name)).unwrap(), body);
        // A part left by another release's file of the same name.
        let other = Target { version: "0.1.0-rc.12".into(), sha256: "f".repeat(64), ..t.clone() };
        let store = Store::new(&body, vec![]);
        let again = over(Box::new(store.clone()), &d, None);
        std::fs::write(d.join(part_name(&t.name)), &wrong[..4_000]).unwrap();
        std::fs::write(d.join(PART_RECORD), serde_json::to_vec(&PartRecord::of(&other)).unwrap()).unwrap();
        again.start(t.clone());
        assert_eq!(settle(&again).state, FetchState::Ready);
        assert_eq!(store.froms(), [0], "not the other file's 4,000 bytes");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// No data for the stall, three times in a row: the download fails in
    /// plain words, and keeps what it has for the next try.
    #[test]
    fn a_download_that_keeps_stalling_fails_and_keeps_its_part() {
        let d = dir("stall");
        let (body, t) = image(4_000);
        let stalled = FetchError::Stalled { secs: 120 };
        let store = Store::new(
            &body,
            vec![
                cut(1_000, stalled.clone()),
                Step::Fail(stalled.clone()),
                Step::Fail(stalled.clone()),
                Step::Fail(stalled),
            ],
        );
        let dl = over(Box::new(store.clone()), &d, None);
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!((v.state, v.error.as_deref()), (FetchState::Failed, Some("no data came for 2 minutes")));
        assert_eq!(std::fs::metadata(d.join(part_name(&t.name))).unwrap().len(), 1_000);
        // Try again resumes; Cancel removes the part.
        dl.start(t.clone());
        assert_eq!(settle(&dl).state, FetchState::Ready);
        assert_eq!(store.froms().last(), Some(&1_000));
        dl.cancel();
        let store =
            Store::new(&body, vec![cut(500, reset()), Step::Fail(reset()), Step::Fail(reset()), Step::Fail(reset())]);
        let dl = over(Box::new(store), &d, None);
        dl.start(t.clone());
        assert_eq!(settle(&dl).state, FetchState::Failed);
        assert!(d.join(part_name(&t.name)).exists());
        dl.cancel();
        assert!(!d.join(part_name(&t.name)).exists() && !d.join(PART_RECORD).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// While it runs, the view has the bytes on disk; Cancel stops the
    /// fetch at its next bytes and removes the part.
    #[test]
    fn the_view_shows_the_bytes_and_cancel_stops_the_fetch() {
        let d = dir("view");
        let (body, t) = image(8_000);
        let store = Store::new(&body, vec![]);
        let dl = over(Box::new(store.clone()), &d, None);
        let gate = store.gate.lock().unwrap();
        dl.start(t.clone());
        let mut v = dl.view().unwrap();
        for _ in 0..500 {
            if v.done_bytes > 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
            v = dl.view().unwrap();
        }
        assert_eq!((v.state, v.done_bytes, v.eta_unix), (FetchState::Downloading, 4_000, None));
        assert!(d.join(part_name(&t.name)).exists());
        dl.cancel();
        drop(gate);
        assert_eq!(settle(&dl), DownloadView::default());
        assert!(!d.join(part_name(&t.name)).exists() && !d.join(PART_RECORD).exists());
        assert!(!d.join(&t.name).exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Paused (an automatic download held around the vote): the fetch stops
    /// at its next bytes, the part stays, and the next start resumes it.
    #[test]
    fn a_paused_download_keeps_its_part_and_resumes() {
        let d = dir("pause");
        let (body, t) = image(8_000);
        let store = Store::new(&body, vec![]);
        let dl = over(Box::new(store.clone()), &d, None);
        let gate = store.gate.lock().unwrap();
        dl.start(t.clone());
        for _ in 0..500 {
            if dl.view().is_some_and(|v| v.done_bytes > 0) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        dl.pause();
        drop(gate);
        assert_eq!(settle(&dl), DownloadView::default());
        assert!(dl.holds_part(&t.version, &t.sha256), "the part stays");
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            let path = d.join(part_name(&t.name));
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o664)).unwrap();
        }
        dl.start(t.clone());
        let v = settle(&dl);
        assert_eq!(v.state, FetchState::Ready, "{v:?}");
        let froms = store.froms();
        assert_eq!(froms.iter().filter(|f| **f == 0).count(), 1, "never from byte 0 again: {froms:?}");
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(d.join(&t.name)).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(std::fs::read(d.join(&t.name)).unwrap(), body);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The rate is over about the last minute; the time left comes after 30
    /// seconds of data, rounded, and goes while no data comes.
    #[test]
    fn progress_and_the_time_left_are_honest() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let size = 94_000_000;
        // Resumed at 30 MB, then 100 kB a second.
        let mut m = Meter::new(30_000_000, t0);
        assert_eq!((m.rate(t0), m.left(t0, size)), (None, None), "no data yet");
        for s in 1..=20 {
            m.record(30_000_000 + s * 100_000, at(s));
        }
        assert_eq!(m.rate(at(20)), Some(100_000));
        assert_eq!(m.left(at(20), size), None, "under 30 seconds of data");
        for s in 21..=120 {
            m.record(30_000_000 + s * 100_000, at(s));
        }
        // 42 MB done, 52 MB left: 520 seconds, about 9 minutes.
        assert_eq!(m.done, 42_000_000);
        assert_eq!(m.rate(at(120)), Some(100_000));
        assert_eq!(m.left(at(120), size), Some(540));
        // The last minute counts: at 50 kB a second for a minute more.
        for s in 121..=180 {
            m.record(42_000_000 + (s - 120) * 50_000, at(s));
        }
        assert_eq!(m.rate(at(180)), Some(50_000));
        // 49 MB left at 50 kB a second: 980 s, about 15 minutes.
        assert_eq!(m.left(at(180), size), Some(15 * 60));
        // No byte for 15 seconds: no estimate, and the rate falls.
        assert_eq!(m.left(at(195), size), None);
        assert!(m.rate(at(195)).unwrap() < 50_000);
        // Data again: an estimate once more.
        m.record(45_100_000, at(196));
        assert!(m.left(at(196), size).is_some());
        // Started again from byte 0 (a 200 to a range): a new measure.
        m.record(1_000, at(200));
        assert_eq!((m.done, m.left(at(200), size)), (1_000, None));
        assert_eq!([round_left(20), round_left(100), round_left(1_000), round_left(4_000)], [60, 120, 900, 3_600]);
        // In the view, in words.
        let v = DownloadView {
            state: FetchState::Downloading,
            version: "0.1.1".into(),
            size,
            done_bytes: 42_000_000,
            eta_unix: Some(1_000 + 540),
            ..DownloadView::default()
        };
        assert_eq!(v.progress_words(1_000).as_deref(), Some("42 MB of 94 MB, about 9 minutes left"));
        assert_eq!(
            DownloadView { eta_unix: None, ..v.clone() }.progress_words(1_000).as_deref(),
            Some("42 MB of 94 MB")
        );
        assert_eq!(DownloadView { done_bytes: 0, ..v.clone() }.progress_words(1_000), None);
        assert_eq!(DownloadView { state: FetchState::Ready, ..v }.progress_words(1_000), None);
    }

    /// Windows' way back downloads the same way, into its own folder: a
    /// dropped connection resumes, and Update now's cleanup leaves it.
    #[test]
    fn the_way_back_resumes_in_its_own_folder() {
        let d = dir("wayback");
        let (body, t) = image(3_000);
        let store = Store::new(&body, vec![cut(1_200, reset())]);
        let dl = over(Box::new(store.clone()), &d, None);
        dl.fetch_way_back(&t).unwrap();
        assert_eq!(store.froms(), [0, 1_200]);
        assert_eq!(std::fs::read(d.join(WAY_BACK_DIR).join(&t.name)).unwrap(), body);
        assert!(!d.join(WAY_BACK_DIR).join(PART_RECORD).exists());
        let f = node_api::status::UpdateFile { name: t.name.clone(), size: t.size, sha256: t.sha256.clone() };
        assert!(dl.way_back_held(&t.version, &f));
        dl.cancel();
        assert!(dl.way_back_held(&t.version, &f));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The holder's Go back asked through the app: a request with a new
    /// random id each time, refused while one is pending (asked over the same
    /// release, within the day, after the updater's last run).
    #[test]
    fn a_go_back_asked_is_written_once_until_the_updater_reads_it() {
        use node_api::install::{BackAsked, GO_BACK_FILE, GO_BACK_FRESH_SECS};
        let d = dir("ask-back");
        let dl = over(Box::new(Host::default()), &d, None);
        let now = 1_794_000_000;
        dl.ask_back("0.1.0-rc.26", "0.27.0", now, now - 600).unwrap();
        // A downloader made again (each start, each Update now) keeps it.
        let dl = over(Box::new(Host::default()), &d, None);
        dl.cancel();
        assert!(d.join(GO_BACK_FILE).exists());
        let a = BackAsked::parse(&std::fs::read(d.join(GO_BACK_FILE)).unwrap()).unwrap();
        assert_eq!((a.to.as_str(), a.from.as_str(), a.asked_unix), ("0.1.0-rc.26", "0.27.0", now));
        assert_eq!(a.id.len(), 32);
        let again = dl.ask_back("0.1.0-rc.26", "0.27.0", now + 60, now - 600).unwrap_err();
        assert_eq!(again, "Going back is already asked: the updater does it at its next run.");
        // The updater ran since, a day passed, or another release is
        // installed: asked anew, with another id.
        // At the start of a release: a request over another release, a
        // day old, or not one, goes; a fresh one over it stays.
        assert!(!dl.forget_stale_back("0.27.0", now + 60));
        assert!(d.join(GO_BACK_FILE).exists());
        assert!(dl.forget_stale_back("0.1.0-rc.26", now + 60));
        std::fs::write(d.join(GO_BACK_FILE), serde_json::to_vec(&a).unwrap()).unwrap();
        assert!(dl.forget_stale_back("0.27.0", now + GO_BACK_FRESH_SECS));
        std::fs::write(d.join(GO_BACK_FILE), b"not a request").unwrap();
        assert!(dl.forget_stale_back("0.27.0", now));
        assert!(!d.join(GO_BACK_FILE).exists() && !dl.forget_stale_back("0.27.0", now));
        for (at, ran, from) in [
            (now + 60, now + 30, "0.27.0"),
            (now + GO_BACK_FRESH_SECS, now - 600, "0.27.0"),
            (now + 60, now - 600, "0.27.1"),
        ] {
            std::fs::write(d.join(GO_BACK_FILE), serde_json::to_vec(&a).unwrap()).unwrap();
            dl.ask_back("0.1.0-rc.26", from, at, ran).unwrap();
            let b = BackAsked::parse(&std::fs::read(d.join(GO_BACK_FILE)).unwrap()).unwrap();
            assert_ne!(b.id, a.id);
        }
        let _ = std::fs::remove_dir_all(&d);
    }
}
