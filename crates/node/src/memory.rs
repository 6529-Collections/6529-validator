//! The day's memory peaks (rc.27), for the page's Hardware row: the
//! validator's own resident memory and the machine's used memory, every
//! program's, at their highest on each UTC day.
//!
//! The page warned of a tight disk and never of memory, and holders guess
//! a server's size: a 3.8 GB cloud server held 2.2 GB in use while a new
//! validator caught up (1.87 GB of it the validator's), and an rc.24
//! validator was stopped for want of memory on one of that size. A thread
//! reads both once a minute ([`EVERY`]), and every second ([`BUSY_EVERY`])
//! while the node reads or works out a day ([`busy`]): the daily
//! computation's peak lasts seconds. The node also reads once right after
//! a computation returns, before its input is dropped and the heap trimmed
//! ([`read_now`]). The highest of each day is kept in [`Peaks`]: the last
//! two UTC days, in `run/memory.json` ([`node_api::DataDir::memory_file`]),
//! written in one step only when a peak rises by a whole MB, so a validator
//! stopped for want of memory still shows what it reached after its
//! restart.
//!
//! Readings come through sysinfo on every system: the validator's resident
//! size and the machine's used memory (what isn't available to programs).
//! On Linux the process's high-water mark (`VmHWM`) also counts on the day
//! it rises, for the validator and for the machine, so a peak between two
//! readings isn't missed. Windows' PeakWorkingSetSize and macOS's task_info
//! would need unsafe calls, which this crate has none of: there the
//! readings are a second apart at most while a day is worked out.

use node_api::DataDir;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

/// How often memory is read.
pub const EVERY: Duration = Duration::from_secs(60);

/// How often memory is read while the node reads or works out a day
/// ([`busy`]).
pub const BUSY_EVERY: Duration = Duration::from_secs(1);

/// The first hours of readings, a fresh install's catch-up (and a node's
/// back after days stopped), whose spike the page shouldn't call the
/// machine's daily peak: readings then keep when they began and the
/// process's high-water mark, and raise no peak ([`Peaks::add`]).
pub const SETTLED_SECS: u64 = 3 * 3600;

/// The most `run/memory.json` is read of: two days' peaks are a few
/// hundred bytes.
const MAX_FILE: u64 = 64 * 1024;

const DAY: u64 = 86_400;

/// One reading, in bytes; `None` where the system didn't say.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    /// The validator's resident memory now.
    pub own: Option<u64>,
    /// The validator's resident high-water mark since it started (Linux).
    pub own_high: Option<u64>,
    /// The machine's used memory now, every program's.
    pub used: Option<u64>,
    /// The machine's memory in all.
    pub total: Option<u64>,
}

/// One UTC day's peaks, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayPeak {
    /// Days since 1970-01-01, UTC.
    pub day: u64,
    /// The validator's own resident memory at its highest.
    #[serde(default)]
    pub own: u64,
    /// The machine's used memory at its highest.
    #[serde(default)]
    pub used: u64,
}

/// The peaks of today and yesterday, and since when readings were taken.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peaks {
    /// Oldest first; at most two.
    #[serde(default)]
    pub days: Vec<DayPeak>,
    /// When readings began (Unix seconds), kept across restarts; again
    /// after a day or more without any.
    #[serde(default)]
    pub since: Option<u64>,
    /// The machine's memory in all at the last reading, in bytes: peaks
    /// kept for another (a data folder copied to another machine) go.
    #[serde(default)]
    pub total: Option<u64>,
    /// The process's high-water mark at the last reading: a mark that
    /// rises since was reached since. This process's only.
    #[serde(skip)]
    pub high: Option<u64>,
}

/// The memory figures the page shows, in MB of 2^20 bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Daily {
    /// The validator's own at its daily peak.
    pub own_mb: Option<u32>,
    /// The machine's used memory at its daily peak, never under `own_mb`.
    pub used_mb: Option<u32>,
    /// The machine's memory in all.
    pub total_mb: Option<u32>,
}

/// Whole MB of 2^20 bytes, rounded to the nearest; none under half an MB.
fn mb(b: u64) -> Option<u32> {
    let m = u32::try_from(b.saturating_add(1 << 19) >> 20).unwrap_or(u32::MAX);
    (m > 0).then_some(m)
}

/// Whether the machine's memory in all went from `was` to `now` bytes by a
/// real change of size, more than a tenth or more than 512 MB: another
/// machine, or one resized. A kernel update or a virtual machine's balloon
/// moves it a little.
fn resized(was: u64, now: u64) -> bool {
    let by = was.abs_diff(now);
    by > was / 10 || by > 512 << 20
}

/// What `run/memory.json` says, in whole MB ([`Peaks::add`]).
type InMb = (Vec<(u64, Option<u32>, Option<u32>)>, Option<u64>, Option<u32>);

impl Peaks {
    /// Adds a reading taken at `now` (Unix seconds): today's peaks rise to
    /// it, a new day starts its own, and only today and yesterday are kept
    /// (a day after today, from a clock set back, goes). With neither kept,
    /// or kept for a machine of another size, readings begin again now; for
    /// their first [`SETTLED_SECS`] they raise no peak. Whether anything
    /// changed by a whole MB, so the file is written only then.
    pub fn add(&mut self, now: u64, r: Reading) -> bool {
        let before = self.in_mb();
        let day = now / DAY;
        if self.total.zip(r.total).is_some_and(|(was, t)| resized(was, t)) {
            self.days.clear();
        }
        self.total = r.total.or(self.total);
        self.days.retain(|d| d.day <= day && d.day.saturating_add(1) >= day);
        let since = match self.since {
            Some(s) if !self.days.is_empty() => s.min(now),
            _ => now,
        };
        self.since = Some(since);
        let i = match self.days.iter().position(|d| d.day == day) {
            Some(i) => i,
            None => {
                self.days.push(DayPeak { day, ..DayPeak::default() });
                self.days.sort_by_key(|d| d.day);
                self.days.iter().position(|d| d.day == day).unwrap_or(0)
            }
        };
        // A high-water mark above the last one was reached since that
        // reading, so today; one that didn't rise says nothing of today.
        let risen = r.own_high.filter(|h| self.high.is_none_or(|was| *h > was));
        if let Some(h) = r.own_high {
            self.high = Some(self.high.map_or(h, |was| was.max(h)));
        }
        if now >= since.saturating_add(SETTLED_SECS) {
            let own = r.own.unwrap_or(0);
            // The machine at the validator's risen mark: what the others
            // held now, and the mark.
            let at_high = r.used.zip(risen).map(|(u, h)| u.saturating_sub(own).saturating_add(h));
            let p = &mut self.days[i];
            p.own = p.own.max(own).max(risen.unwrap_or(0));
            p.used = p.used.max(r.used.unwrap_or(0)).max(at_high.unwrap_or(0));
        }
        // The high-water mark is this process's and not kept, so it
        // changes nothing worth writing.
        self.in_mb() != before
    }

    /// What the file says, in whole MB: what a write is for.
    fn in_mb(&self) -> InMb {
        (self.days.iter().map(|d| (d.day, mb(d.own), mb(d.used))).collect(), self.since, self.total.and_then(mb))
    }

    /// The figures the page shows at `now`: the machine's memory in all, and
    /// the higher of today's and yesterday's peaks, so the daily
    /// computation's peak, just after 00:00 UTC, stays shown until today's
    /// passes it; no peak until readings have been taken for
    /// [`SETTLED_SECS`]. The machine's peak is never under the validator's,
    /// which is part of it.
    pub fn daily(&self, now: u64) -> Daily {
        let total_mb = self.total.and_then(mb);
        if self.since.is_none_or(|s| now < s.saturating_add(SETTLED_SECS)) {
            return Daily { total_mb, ..Daily::default() };
        }
        let day = now / DAY;
        let recent = self.days.iter().filter(|d| d.day <= day && d.day.saturating_add(1) >= day);
        let (own, used) = recent.fold((0, 0), |(o, u), d| (o.max(d.own), u.max(d.used)));
        let own_mb = mb(own);
        let used_mb = mb(used).map(|u| u.max(own_mb.unwrap_or(0)));
        Daily { own_mb, used_mb, total_mb }
    }
}

/// `text` of `run/memory.json` as [`Peaks`]; empty when it isn't.
pub fn parse(text: &str) -> Peaks {
    serde_json::from_str(text).unwrap_or_default()
}

/// The process's high-water mark from the text of `/proc/self/status`
/// (`VmHWM`, kB), in bytes.
pub fn high_water(s: &str) -> Option<u64> {
    let kb: u64 = s.lines().find_map(|l| l.strip_prefix("VmHWM:"))?.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kb.checked_mul(1024)
}

/// Held while the node reads or works out a day ([`busy`]); memory is read
/// every [`BUSY_EVERY`] until the last one goes.
#[must_use = "memory is read every second only while this is held"]
pub struct Busy(&'static AtomicUsize);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// How many [`Busy`] are held.
static BUSY: AtomicUsize = AtomicUsize::new(0);

fn hold(count: &'static AtomicUsize) -> Busy {
    count.fetch_add(1, Ordering::SeqCst);
    Busy(count)
}

/// Memory is read every [`BUSY_EVERY`] while this is held: the node holds
/// it while it reads a day's input and works the day out.
pub fn busy() -> Busy {
    hold(&BUSY)
}

/// Whether the next reading is due, `slept` after the last.
fn due(slept: Duration, busy: bool) -> bool {
    slept >= if busy { BUSY_EVERY } else { EVERY }
}

/// The peaks this process keeps, for the page ([`daily`]).
static PEAKS: Mutex<Option<Peaks>> = Mutex::new(None);

/// Where the peaks are kept, and the readings: one at a time, each with
/// its write ([`load`]).
struct Kept {
    path: PathBuf,
    sampler: Mutex<Sampler>,
}

static KEPT: OnceLock<Kept> = OnceLock::new();

/// Unix seconds now.
fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The figures now ([`Peaks::daily`]); none before [`load`].
pub fn daily() -> Daily {
    PEAKS.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|p| p.daily(now())).unwrap_or_default()
}

/// Reads this process's and the machine's memory.
struct Sampler {
    sys: sysinfo::System,
    pid: Option<sysinfo::Pid>,
}

impl Sampler {
    fn new() -> Self {
        Sampler { sys: sysinfo::System::new(), pid: sysinfo::get_current_pid().ok() }
    }

    fn read(&mut self) -> Reading {
        use sysinfo::{MemoryRefreshKind, ProcessRefreshKind, ProcessesToUpdate};
        self.sys.refresh_memory_specifics(MemoryRefreshKind::nothing().with_ram());
        let used = Some(self.sys.used_memory()).filter(|u| *u > 0);
        let total = Some(self.sys.total_memory()).filter(|t| *t > 0);
        let own = self.pid.and_then(|pid| {
            self.sys.refresh_processes_specifics(
                ProcessesToUpdate::Some(&[pid]),
                false,
                ProcessRefreshKind::nothing().with_memory(),
            );
            self.sys.process(pid).map(|p| p.memory()).filter(|m| *m > 0)
        });
        let own_high = std::fs::read_to_string("/proc/self/status").ok().and_then(|s| high_water(&s));
        Reading { own, own_high, used, total }
    }
}

/// One reading, added to the peaks, and the file written when they rose.
fn sample(k: &Kept) {
    let mut sampler = k.sampler.lock().unwrap_or_else(|p| p.into_inner());
    sample_with(k, &mut sampler);
}

/// [`sample`] with the sampler held.
fn sample_with(k: &Kept, sampler: &mut Sampler) {
    let r = sampler.read();
    let changed = {
        let mut peaks = PEAKS.lock().unwrap_or_else(|p| p.into_inner());
        let p = peaks.get_or_insert_with(Peaks::default);
        p.add(now(), r).then(|| p.clone())
    };
    if let Some(p) = changed {
        save(&k.path, &p);
    }
}

/// One reading now, if [`load`] has run: the node takes one as a day's
/// computation returns, its memory at the height.
pub fn read_now() {
    if let Some(k) = KEPT.get() {
        read_now_in(k);
    }
}

/// [`read_now`] on `k`: on the computation's own thread, so it never waits
/// for the thread's reading and its write (an SD card's fsync), skipped
/// while that one runs, a second at most from the next; and a panic in it
/// is caught, so a finished day's result is never lost to it. Whether it
/// read.
fn read_now_in(k: &Kept) -> bool {
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let mut sampler = match k.sampler.try_lock() {
            Ok(s) => s,
            Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return false,
        };
        sample_with(k, &mut sampler);
        true
    }))
    .unwrap_or(false)
}

/// The peaks kept in `data`'s `run/memory.json`, for [`daily`], and the
/// file [`read_now`] keeps them in; once per process. [`start`] runs it.
pub fn load(data: &DataDir) {
    let path = data.memory_file();
    let _ = KEPT.get_or_init(|| {
        *PEAKS.lock().unwrap_or_else(|p| p.into_inner()) = Some(read_file(&path));
        Kept { path, sampler: Mutex::new(Sampler::new()) }
    });
}

/// Starts the readings, once per process: [`load`], then a reading now
/// and every [`EVERY`], or [`BUSY_EVERY`] while [`busy`] is held.
pub fn start(data: &DataDir) {
    static STARTED: std::sync::Once = std::sync::Once::new();
    load(data);
    STARTED.call_once(|| {
        let Some(k) = KEPT.get() else { return };
        let spawned = std::thread::Builder::new().name("validator-memory".into()).spawn(move || loop {
            sample(k);
            let mut slept = Duration::ZERO;
            while !due(slept, BUSY.load(Ordering::SeqCst) > 0) {
                std::thread::sleep(BUSY_EVERY);
                slept += BUSY_EVERY;
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("memory: the daily peaks aren't read in this run: {e}");
        }
    });
}

/// The peaks kept at `path`, at most [`MAX_FILE`] of it; none when it
/// can't be read.
fn read_file(path: &Path) -> Peaks {
    use std::io::Read;
    let mut text = String::new();
    match std::fs::File::open(path).and_then(|f| f.take(MAX_FILE).read_to_string(&mut text)) {
        Ok(_) => parse(&text),
        Err(_) => Peaks::default(),
    }
}

/// Writes `p` to `path` in one step (written beside it, then renamed).
fn save(path: &Path, p: &Peaks) {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name().and_then(|n| n.to_str())) else { return };
    let text = serde_json::to_string(p).unwrap_or_default();
    if let Err(e) = crate::store::write_durably(dir, name, text.as_bytes()) {
        tracing::warn!("memory: {} couldn't be written: {e}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GIB: u64 = 1 << 30;
    const MIB: u64 = 1 << 20;

    fn r(own: u64, used: u64) -> Reading {
        Reading { own: Some(own), own_high: None, used: Some(used), total: Some(4 * GIB) }
    }

    /// Readings since `t0 - SETTLED_SECS`, nothing raised then: the peaks
    /// settled at `t0`.
    fn settled(t0: u64) -> Peaks {
        let mut p = Peaks::default();
        p.add(t0 - SETTLED_SECS, r(MIB, MIB));
        p
    }

    /// The day's highest reading of each, today and yesterday, the higher
    /// shown; a third day drops the first.
    #[test]
    fn the_peaks_are_the_days_highest_readings() {
        let t0 = 20_780 * DAY + 4 * 3600;
        let mut p = settled(t0);
        assert!(p.add(t0, r(GIB, 2 * GIB)));
        assert!(p.add(t0 + 60, r(GIB / 2, 3 * GIB)), "the machine's rose");
        assert!(!p.add(t0 + 120, r(GIB / 2, GIB)), "nothing rose: nothing to write");
        assert!(!p.add(t0 + 180, r(GIB / 2, 3 * GIB + MIB / 3)), "under a whole MB more: nothing to write");
        assert_eq!(p.days[0].used, 3 * GIB + MIB / 3, "kept, and written with the next MB");
        assert_eq!(p.daily(t0), Daily { own_mb: Some(1024), used_mb: Some(3072), total_mb: Some(4096) });
        // The next day starts its own; yesterday's stays shown while higher.
        p.add(t0 + DAY, r(GIB / 4, GIB));
        assert_eq!(p.days.len(), 2);
        assert_eq!(p.daily(t0 + DAY), Daily { own_mb: Some(1024), used_mb: Some(3072), total_mb: Some(4096) });
        // A third day drops the first.
        p.add(t0 + 2 * DAY, r(GIB / 4, GIB));
        assert_eq!(p.days.iter().map(|d| d.day).collect::<Vec<_>>(), [20_781, 20_782]);
        assert_eq!(p.daily(t0 + 2 * DAY), Daily { own_mb: Some(256), used_mb: Some(1024), total_mb: Some(4096) });
        // A day of no readings since: nothing recent to show.
        assert_eq!(p.daily(t0 + 4 * DAY), Daily { own_mb: None, used_mb: None, total_mb: Some(4096) });
        // MB rounded to the nearest; what the system didn't say is no reading.
        let mut q = settled(t0);
        q.add(t0, Reading { own: Some(1_900 * MIB + 600 * 1024), ..Reading::default() });
        assert_eq!((q.daily(t0).own_mb, q.daily(t0).used_mb), (Some(1901), None));
        // The machine's peak holds the validator's, read a moment apart.
        q.add(t0 + 60, r(2 * GIB, GIB));
        assert_eq!((q.daily(t0).own_mb, q.daily(t0).used_mb), (Some(2048), Some(2048)));
    }

    /// The first three hours of readings are a fresh install's catch-up:
    /// they keep when readings began, across a restart, and raise no peak;
    /// so the catch-up's spike is never shown as the daily peak. Readings
    /// after days stopped begin again, as on a fresh install.
    #[test]
    fn a_fresh_installs_catch_up_is_not_its_daily_peak() {
        let t0 = 20_780 * DAY + 3600;
        let mut p = Peaks::default();
        assert!(p.add(t0, Reading { own_high: Some(2 * GIB), ..r(2 * GIB, 3 * GIB) }), "readings began: written");
        p.add(t0 + 3600, r(GIB, 3 * GIB + GIB / 2));
        assert_eq!((p.days[0].own, p.days[0].used), (0, 0), "no peak in the first hours");
        assert_eq!(p.daily(t0 + 3600), Daily { total_mb: Some(4096), ..Daily::default() });
        // A restart: the file keeps when readings began.
        let mut back = parse(&serde_json::to_string(&p).unwrap());
        assert_eq!(back.since, Some(t0));
        back.add(t0 + SETTLED_SECS, r(GIB / 2, GIB));
        let after = Daily { own_mb: Some(512), used_mb: Some(1024), total_mb: Some(4096) };
        assert_eq!(back.daily(t0 + SETTLED_SECS), after);
        // Without one, the process's mark from the catch-up, read again
        // after the three hours, didn't rise: not today's peak.
        p.add(t0 + SETTLED_SECS, Reading { own_high: Some(2 * GIB), ..r(GIB / 2, GIB) });
        assert_eq!(p.daily(t0 + SETTLED_SECS), after);
        // Readings again after days stopped begin again.
        back.add(t0 + 4 * DAY, r(GIB, 3 * GIB));
        assert_eq!(back.since, Some(t0 + 4 * DAY));
        assert_eq!(back.daily(t0 + 4 * DAY + 60).used_mb, None);
        back.add(t0 + 4 * DAY + SETTLED_SECS, r(GIB, 3 * GIB));
        assert_eq!(back.daily(t0 + 4 * DAY + SETTLED_SECS).used_mb, Some(3072));
    }

    /// Linux's high-water mark counts on the day it rises, the validator's
    /// and the machine's: a peak between two readings, as the daily
    /// computation's of a few seconds. One that didn't rise says nothing of
    /// today.
    #[test]
    fn a_risen_high_water_mark_is_the_days_peak() {
        let t0 = 20_780 * DAY + 4 * 3600;
        let mut p = settled(t0);
        let at = |high| Reading { own: Some(GIB / 2), own_high: Some(high), used: Some(GIB), total: Some(4 * GIB) };
        // The computation came and went between two readings: the validator
        // holds 0.5 GB now, its mark is 2 GB, the machine has 1 GB in use.
        p.add(t0, at(2 * GIB));
        assert_eq!(p.days[0].own, 2 * GIB, "the first mark is this process's, since its start today");
        assert_eq!(p.days[0].used, GIB / 2 + 2 * GIB, "the others' 0.5 GB and the mark");
        // The next day: the mark hasn't risen, so yesterday's spike isn't today's.
        p.add(t0 + DAY, at(2 * GIB));
        assert_eq!((p.days[1].own, p.days[1].used), (GIB / 2, GIB));
        // It rises between two readings: today's.
        p.add(t0 + DAY + 60, at(5 * GIB / 2));
        assert_eq!((p.days[1].own, p.days[1].used), (5 * GIB / 2, 3 * GIB));
        assert_eq!(
            high_water("Name:\tvalidator\nVmPeak:\t 9 kB\nVmHWM:\t  1953124 kB\nVmRSS:\t 1 kB\n"),
            Some(1_953_124 * 1024)
        );
        assert_eq!(high_water("VmRSS:\t 1 kB\n"), None);
    }

    /// A clock set back: a day after today goes; `since` is the earliest.
    #[test]
    fn a_clock_set_back_keeps_no_future_day() {
        let t0 = 20_780 * DAY + 3600;
        let mut p = Peaks::default();
        p.add(t0 + DAY, r(GIB, GIB));
        p.add(t0, r(GIB / 2, GIB / 2));
        assert_eq!(p.days.iter().map(|d| d.day).collect::<Vec<_>>(), [20_780]);
        assert_eq!(p.since, Some(t0));
    }

    /// A data folder copied to a machine of another size: the old
    /// machine's peaks go, and readings begin again. A kernel update or a
    /// balloon that moves the size a little keeps them.
    #[test]
    fn another_machines_peaks_go() {
        let t0 = 20_780 * DAY + 4 * 3600;
        let mut p = settled(t0);
        p.add(t0, r(GIB, 3 * GIB));
        // 4 GB less 400 MB, under a tenth and 512 MB: the same machine.
        p.add(t0 + 30, Reading { total: Some(4 * GIB - 400 * MIB), ..r(GIB, 2 * GIB) });
        assert_eq!((p.since, p.days[0].used), (Some(t0 - SETTLED_SECS), 3 * GIB), "kept");
        assert_eq!(p.total, Some(4 * GIB - 400 * MIB));
        assert!(p.add(t0 + 60, Reading { total: Some(16 * GIB), ..r(GIB, 2 * GIB) }));
        assert_eq!((p.since, p.total), (Some(t0 + 60), Some(16 * GIB)));
        assert_eq!(p.daily(t0 + 60 + SETTLED_SECS), Daily { total_mb: Some(16_384), ..Daily::default() });
        // A tenth, or 512 MB, either way.
        assert!(!resized(4 * GIB, 4 * GIB - 409 * MIB) && resized(4 * GIB, 4 * GIB - 410 * MIB));
        assert!(!resized(64 * GIB, 64 * GIB + 512 * MIB) && resized(64 * GIB, 64 * GIB + 513 * MIB));
        assert!(resized(4 * GIB, 16 * GIB) && !resized(16 * GIB, 16 * GIB));
        // The same size read again changes nothing; a reading without one
        // keeps the size known.
        let mut q = settled(t0);
        q.add(t0, r(GIB, 3 * GIB));
        q.add(t0 + 60, Reading { total: None, ..r(GIB, 2 * GIB) });
        assert_eq!((q.days[0].used, q.total), (3 * GIB, Some(4 * GIB)));
    }

    /// A hand-edited file with sizes near the largest number reads as the
    /// largest MB, never a panic in the page's setup answer.
    #[test]
    fn a_file_of_huge_numbers_is_no_panic() {
        assert_eq!(mb(u64::MAX), Some(u32::MAX));
        assert_eq!((mb(MIB / 3), mb(MIB / 2)), (None, Some(1)), "to the nearest MB");
        let t0 = 20_780 * DAY + 4 * 3600;
        let p = parse(&format!(
            r#"{{"days":[{{"day":{},"own":{m},"used":{m}}}],"since":1,"total":{m}}}"#,
            t0 / DAY,
            m = u64::MAX
        ));
        assert_eq!(p.daily(t0), Daily { own_mb: Some(u32::MAX), used_mb: Some(u32::MAX), total_mb: Some(u32::MAX) });
        let mut q = p.clone();
        let huge = Some(u64::MAX);
        q.add(t0, Reading { own: huge, own_high: huge, used: huge, total: huge });
        assert_eq!((q.days[0].own, q.days[0].used), (u64::MAX, u64::MAX));
    }

    /// Memory is read every second while a day is worked out, else every
    /// minute; each [`Busy`] counts until it goes.
    #[test]
    fn memory_is_read_every_second_while_a_day_is_worked_out() {
        assert!(!due(BUSY_EVERY, false) && due(EVERY, false));
        assert!(!due(Duration::ZERO, true) && due(BUSY_EVERY, true));
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let input = hold(&COUNT);
        let compute = hold(&COUNT);
        assert_eq!(COUNT.load(Ordering::SeqCst), 2);
        drop(input);
        assert_eq!(COUNT.load(Ordering::SeqCst), 1, "still busy");
        drop(compute);
        assert_eq!(COUNT.load(Ordering::SeqCst), 0);
    }

    /// The reading as a computation returns is skipped while the thread's
    /// own runs (its write can wait on a slow card), never waited for.
    #[test]
    fn the_reading_after_a_computation_never_waits() {
        let dir = std::env::temp_dir().join(format!("node-memory-now-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let k = Kept { path: DataDir::new(&dir).memory_file(), sampler: Mutex::new(Sampler::new()) };
        let held = k.sampler.lock().unwrap();
        let t = std::time::Instant::now();
        assert!(!read_now_in(&k), "skipped while the thread reads");
        assert!(t.elapsed() < Duration::from_secs(1));
        drop(held);
        assert!(read_now_in(&k), "read once it's free");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Kept across restarts in one file, read back as written; a file that
    /// isn't one, or is too long, reads as nothing kept.
    #[test]
    fn the_peaks_are_kept_in_run_memory_json() {
        let dir = std::env::temp_dir().join(format!("node-memory-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let data = DataDir::new(&dir);
        let mut p = settled(20_780 * DAY + 4 * 3600);
        p.add(20_780 * DAY + 4 * 3600, Reading { own_high: Some(2 * GIB), ..r(GIB, 3 * GIB) });
        save(&data.memory_file(), &p);
        let back = read_file(&data.memory_file());
        assert_eq!((back.days.clone(), back.since, back.total), (p.days.clone(), p.since, p.total));
        assert_eq!(back.high, None, "the high-water mark is the process's own");
        std::fs::write(data.memory_file(), "not json").unwrap();
        assert_eq!(read_file(&data.memory_file()), Peaks::default());
        std::fs::write(data.memory_file(), " ".repeat(MAX_FILE as usize + 10) + "{}").unwrap();
        assert_eq!(read_file(&data.memory_file()), Peaks::default(), "read only as far as the cap");
        assert_eq!(read_file(&dir.join("gone.json")), Peaks::default());
        assert_eq!(parse(r#"{"days":[{"day":3,"own":5}]}"#).days, vec![DayPeak { day: 3, own: 5, used: 0 }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A real reading on the machine running the tests: this process's
    /// memory and the machine's are there; on Linux the high-water mark
    /// too.
    #[test]
    fn a_reading_of_this_machine() {
        let r = Sampler::new().read();
        assert!(r.own.is_some_and(|o| o > 0) && r.used.is_some_and(|u| u > 0), "{r:?}");
        assert!(r.total.is_some_and(|t| t >= r.used.unwrap_or(0)), "{r:?}");
        if cfg!(target_os = "linux") {
            assert!(r.own_high.is_some_and(|h| h > 0), "{r:?}");
        }
    }
}
