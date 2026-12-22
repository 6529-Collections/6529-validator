//! Protocol time (P53 §10).
//!
//! Every window, receipt time and deadline the node computes is in
//! *protocol time*: Unix seconds as the protocol reads them. On mainnet
//! that is the system clock, NTP-synchronized. On a devnet it is
//! [`DevnetClock`]'s accelerated time, the same on every node of the devnet,
//! so `t_N`, `close_N = t_N + 19 h` and `final = close_N + 30 min` keep their
//! protocol values while a whole cycle passes in minutes. Timeouts towards
//! servers and peers are real durations ([`Clock::real_duration`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::sm::clock as book;

/// The largest clock offset at which a node still signs (P53 §13.2, CLOCK).
pub const CLOCK_MAX_OFFSET_SECS: i64 = 60;

/// How long a reference observation counts.
pub const REFERENCE_TTL: Duration = Duration::from_secs(3600);

/// How far the wall clock may move apart from monotonic time after a
/// reference before the reference no longer describes this clock. NTP's
/// gradual corrections stay well within it (at most 0.05 %, under 2 s in
/// [`REFERENCE_TTL`]); a clock set by hand, or by turning on automatic
/// time, moves further at once.
pub const CLOCK_STEP_SECS: u64 = 5;

/// How far a node trusts its own clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockHealth {
    /// References from at least one source put the clock within
    /// [`CLOCK_MAX_OFFSET_SECS`]; `offset_secs` is reference minus local,
    /// their median.
    Synchronized {
        /// Median of reference minus local time.
        offset_secs: i64,
        /// Distinct sources behind the median.
        sources: u32,
    },
    /// The clock is off by more than [`CLOCK_MAX_OFFSET_SECS`]: no vote
    /// (CLOCK, AL2).
    Off {
        /// Median of reference minus local time.
        offset_secs: i64,
    },
    /// No reference yet. The node does not sign until one arrives.
    Unknown,
}

impl ClockHealth {
    /// Whether the node may sign.
    pub fn may_sign(&self) -> bool {
        matches!(self, ClockHealth::Synchronized { .. })
    }
}

/// Protocol time.
pub trait Clock: Send + Sync + std::fmt::Debug {
    /// Protocol time in Unix milliseconds.
    fn now_millis(&self) -> u64;

    /// Protocol time in Unix seconds.
    fn now(&self) -> u64 {
        self.now_millis() / 1000
    }

    /// Protocol seconds per real second: 1 on mainnet, `86,400 /
    /// cycle_seconds` on a devnet.
    fn scale(&self) -> u32;

    /// The real duration of `protocol_secs` protocol seconds, at least one
    /// millisecond for any positive input.
    fn real_duration(&self, protocol_secs: u64) -> Duration {
        let ms = protocol_secs.saturating_mul(1000) / u64::from(self.scale().max(1));
        Duration::from_millis(if protocol_secs > 0 { ms.max(1) } else { 0 })
    }

    /// Sleeps until protocol time `unix` or for at most `max_real`,
    /// whichever comes first.
    fn sleep_until(&self, unix: u64, max_real: Duration) {
        let target = unix.saturating_mul(1000);
        if target <= self.now_millis() {
            return;
        }
        // Where the target falls on the system clock (`real_millis_at`): a
        // devnet's time before its epoch stands still, so a wait reckoned
        // from its reading would end early.
        let at = self.real_millis_at(target).unwrap_or(u64::MAX);
        std::thread::sleep(Duration::from_millis(at.saturating_sub(system_millis())).min(max_real));
    }

    /// Whether the clock is trusted for signing.
    fn health(&self) -> ClockHealth;

    /// When protocol time `protocol_ms` falls on the system clock, in Unix
    /// milliseconds, by where this clock stands now. `None` past the system
    /// clock's range. [`DevnetClock`] reads it from its epoch instead: its
    /// time stands still until then, so "now" would put it early by the time
    /// left to the epoch. A clock that wraps another forwards this method,
    /// with any shift it adds to the time taken off first
    /// (`inner.real_millis_at(protocol_ms - shift)`); the default suits only
    /// a clock with no epoch of its own, as a [`ManualClock`].
    fn real_millis_at(&self, protocol_ms: u64) -> Option<u64> {
        let now_real = i128::try_from(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_millis()).ok()?;
        let since = (i128::from(self.now_millis()) - i128::from(protocol_ms)) / i128::from(self.scale().max(1));
        u64::try_from(now_real - since).ok()
    }

    /// Protocol time, in Unix milliseconds, at `real_ms` on the system
    /// clock (Unix milliseconds): what this clock read, or will read, at
    /// that moment. The node maps a time the network stamps on the system
    /// clock, a gossiped block's receipt, onto the protocol clock its
    /// engine runs on. The identity by default, as on mainnet, where
    /// protocol time is the system's; [`DevnetClock`] puts it on its own
    /// scaled line. A clock that wraps a devnet's forwards it.
    fn protocol_millis_at(&self, real_ms: u64) -> u64 {
        real_ms
    }

    /// Records a reference time from `source`: what an independent clock
    /// (an HTTP `Date`) said it was, in Unix seconds, when the answer
    /// arrived.
    fn note_reference(&self, reference_unix: u64, source: &str);

    /// Where this clock stands now, for a request whose answer will be a
    /// reference ([`Clock::note_head`]). `None` for a clock that takes no
    /// reference.
    fn mark(&self) -> Option<book::Now> {
        None
    }

    /// Records a beacon server's head: its slot began at `slot_start` (Unix
    /// seconds), and the request was sent at `sent` ([`Clock::mark`]). The
    /// server's time is taken as the middle of the slot and this computer's
    /// as the middle of the request, so a slow answer does not read as a
    /// clock ahead. The data source feeds this.
    fn note_head(&self, source: &str, slot_start: u64, sent: Option<book::Now>) {
        let _ = sent;
        self.note_reference(slot_start, source);
    }

    /// Every beacon server was asked for its head ([`book::ClockView::feed_due`]).
    fn fed(&self) {}

    /// What the clock's book says now: its health, whether to ask the
    /// beacon servers for their heads, and what the CLOCK alert should be.
    /// A clock that judges itself (a devnet's, a test's) is never fed.
    fn view(&self) -> book::ClockView {
        book::fixed_view(self.health())
    }

    /// The time the references vouch for now, in Unix seconds: each
    /// source's latest reference within [`REFERENCE_TTL`], carried forward
    /// by monotonic time since it was taken, and the median of those (the
    /// lower of two). It holds after the
    /// wall clock was set, when no reference describes the clock any more
    /// ([`ClockHealth::Unknown`]). `None` for a clock that takes no
    /// reference, or has none this recent. On a clock that can't be trusted
    /// a day's own time is never later than it, so a clock set ahead can't
    /// end the day.
    fn vouched_now(&self) -> Option<u64> {
        None
    }

    /// The time a stamp taken now stands for ([`book::stamp`]): the clock's
    /// own time while it is trusted; otherwise the time its references vouch
    /// for, or, after they stopped, the last of it carried by monotonic
    /// time. `None` when nothing vouches: the caller then stamps the clock's
    /// own reading and says so. A clock that takes no reference vouches for
    /// itself while it reads as synchronized, and for nothing otherwise.
    fn stamp_now(&self) -> Option<u64> {
        matches!(self.health(), ClockHealth::Synchronized { .. }).then(|| self.now())
    }

    /// Whether the beacon servers have been asked for their heads at least
    /// once in this process ([`Clock::fed`]). Until then a clock that can't
    /// be checked hasn't had its chance yet, as on a slow start through Tor.
    /// `true` for a clock that takes no reference.
    fn servers_asked(&self) -> bool {
        true
    }
}

fn system_millis() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// What a [`SystemClock`] reads: monotonic and wall milliseconds.
pub type TimeSource = Arc<dyn Fn() -> book::Now + Send + Sync>;

/// This process's monotonic milliseconds and the system's wall clock.
pub fn system_now() -> book::Now {
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    let origin = *ORIGIN.get_or_init(Instant::now);
    book::Now { mono_ms: u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX), wall_ms: system_millis() }
}

/// The system clock, with its offset judged from reference observations
/// (P53 §10.3, §13.2): the shell of [`crate::sm::clock`]'s machine, which
/// holds the references and says what they mean.
pub struct SystemClock {
    book: Mutex<book::ClockBook>,
    time: TimeSource,
}

impl std::fmt::Debug for SystemClock {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SystemClock").field("book", &self.book).finish_non_exhaustive()
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl SystemClock {
    /// A system clock with no reference yet.
    pub fn new() -> Self {
        Self::with_time(Arc::new(system_now))
    }

    /// A clock that reads `time` (a test's, which sets the wall clock by
    /// hand), with no reference yet.
    pub fn with_time(time: TimeSource) -> Self {
        crate::sm::config_line(book::MACHINE, 1, &book::Cfg::MAINNET);
        SystemClock { book: Mutex::new(book::ClockBook::default()), time }
    }

    /// One step of the book, logged. The clock's table has a row for every
    /// pair, so no move is ever reported as illegal; the loop is the shape
    /// every shell shares.
    fn step(&self, e: book::Event) {
        let now = (self.time)();
        let (from, to, fx) = {
            let mut b = self.book.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            let from = b.clone();
            let (to, fx) = book::step(&book::Cfg::MAINNET, from.clone(), e.clone(), now);
            *b = to.clone();
            (from, to, fx)
        };
        // Logged after the lock is let go: a slow log never holds up
        // `health`.
        crate::sm::transition(book::MACHINE, 1, now.mono_ms, &from, &e, &to, &fx);
        for book::Effect::Illegal { from, event } in &fx {
            crate::sm::illegal(book::MACHINE, from, event);
        }
    }
}

impl Clock for SystemClock {
    fn now_millis(&self) -> u64 {
        (self.time)().wall_ms
    }

    fn scale(&self) -> u32 {
        1
    }

    fn health(&self) -> ClockHealth {
        self.view().health
    }

    fn vouched_now(&self) -> Option<u64> {
        let now = (self.time)();
        let b = self.book.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        book::vouched(&book::Cfg::MAINNET, &b, now)
    }

    fn stamp_now(&self) -> Option<u64> {
        let now = (self.time)();
        let b = self.book.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        book::stamp(&book::Cfg::MAINNET, &b, now)
    }

    fn servers_asked(&self) -> bool {
        self.book.lock().unwrap_or_else(std::sync::PoisonError::into_inner).fed.is_some()
    }

    fn note_reference(&self, reference_unix: u64, source: &str) {
        self.step(book::Event::Reference { source: source.to_string(), reference_unix });
    }

    fn mark(&self) -> Option<book::Now> {
        Some((self.time)())
    }

    fn note_head(&self, source: &str, slot_start: u64, sent: Option<book::Now>) {
        self.step(match sent {
            Some(m) => book::Event::Head {
                source: source.to_string(),
                slot_start,
                sent_wall_ms: m.wall_ms,
                sent_mono_ms: m.mono_ms,
            },
            None => book::Event::Reference { source: source.to_string(), reference_unix: slot_start },
        });
    }

    fn fed(&self) {
        self.step(book::Event::Fed);
    }

    fn view(&self) -> book::ClockView {
        let now = (self.time)();
        let b = self.book.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        book::view(&book::Cfg::MAINNET, &b, now)
    }
}

/// A devnet's accelerated clock: protocol time runs `scale` times faster
/// than real time from a shared epoch, so every node of the devnet reads the
/// same protocol time (DevnetGenesis, ARCHITECTURE.md "Devnet").
///
/// `protocol_ms = epoch_protocol_ms + (real_ms - epoch_real_ms) * scale`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevnetClock {
    epoch_real_ms: u64,
    epoch_protocol_ms: u64,
    scale: u32,
}

impl DevnetClock {
    /// At real time `epoch_real_ms` the protocol time is
    /// `epoch_protocol_unix`; it runs `scale` times faster.
    ///
    /// # Errors
    ///
    /// A scale of 0.
    pub fn new(epoch_real_ms: u64, epoch_protocol_unix: u64, scale: u32) -> Result<Self, String> {
        if scale == 0 {
            return Err("a devnet clock's scale must be at least 1".into());
        }
        Ok(DevnetClock { epoch_real_ms, epoch_protocol_ms: epoch_protocol_unix.saturating_mul(1000), scale })
    }

    /// Protocol milliseconds at real milliseconds `real_ms`. Before the
    /// epoch, time stands at the epoch.
    pub fn at_real(&self, real_ms: u64) -> u64 {
        let elapsed = real_ms.saturating_sub(self.epoch_real_ms);
        self.epoch_protocol_ms.saturating_add(elapsed.saturating_mul(u64::from(self.scale)))
    }
}

impl Clock for DevnetClock {
    fn now_millis(&self) -> u64 {
        self.at_real(system_millis())
    }

    fn scale(&self) -> u32 {
        self.scale
    }

    fn health(&self) -> ClockHealth {
        ClockHealth::Synchronized { offset_secs: 0, sources: 1 }
    }

    fn note_reference(&self, _reference_unix: u64, _source: &str) {}

    /// From the epoch, whether or not it has come: `epoch_real_ms` plus the
    /// protocol time from the epoch, `scale` times slower, rounded down.
    /// Times before the epoch fall before `epoch_real_ms` on the same line.
    fn real_millis_at(&self, protocol_ms: u64) -> Option<u64> {
        let from_epoch =
            (i128::from(protocol_ms) - i128::from(self.epoch_protocol_ms)).div_euclid(i128::from(self.scale));
        u64::try_from(i128::from(self.epoch_real_ms) + from_epoch).ok()
    }

    /// The devnet's own line ([`DevnetClock::at_real`]): the epoch's
    /// protocol time plus the real time since the epoch, `scale` times
    /// faster; before the epoch, the epoch's.
    fn protocol_millis_at(&self, real_ms: u64) -> u64 {
        self.at_real(real_ms)
    }
}

/// A clock moved by hand, for tests and simulations. Its sleeps return at
/// once.
#[derive(Debug)]
pub struct ManualClock {
    now_ms: AtomicU64,
    scale: u32,
    health: Mutex<ClockHealth>,
}

impl ManualClock {
    /// Stands at `unix` seconds, healthy.
    pub fn at(unix: u64) -> Self {
        ManualClock {
            now_ms: AtomicU64::new(unix.saturating_mul(1000)),
            scale: 1,
            health: Mutex::new(ClockHealth::Synchronized { offset_secs: 0, sources: 1 }),
        }
    }

    /// Moves to `unix` seconds.
    pub fn set(&self, unix: u64) {
        self.now_ms.store(unix.saturating_mul(1000), Ordering::SeqCst);
    }

    /// Moves forward `secs` seconds.
    pub fn advance(&self, secs: u64) {
        self.now_ms.fetch_add(secs.saturating_mul(1000), Ordering::SeqCst);
    }

    /// Sets what [`Clock::health`] reports.
    pub fn set_health(&self, h: ClockHealth) {
        *self.health.lock().unwrap_or_else(|p| p.into_inner()) = h;
    }
}

impl Clock for ManualClock {
    fn now_millis(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn scale(&self) -> u32 {
        self.scale
    }

    fn sleep_until(&self, _unix: u64, _max_real: Duration) {}

    fn health(&self) -> ClockHealth {
        *self.health.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn note_reference(&self, _reference_unix: u64, _source: &str) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A time the network stamps on the system clock, mapped onto the
    /// protocol clock: on a devnet its scaled line, the same as the time
    /// it reads at that moment; on the system's clock, as mainnet's, the
    /// time itself.
    #[test]
    fn a_system_time_maps_onto_the_protocol_clock() {
        let devnet = DevnetClock::new(1_000_000, 1_791_676_800, 120).unwrap();
        assert_eq!(devnet.protocol_millis_at(1_000_000), 1_791_676_800_000, "the epoch");
        assert_eq!(devnet.protocol_millis_at(1_000_500), 1_791_676_800_000 + 500 * 120, "half a second on");
        assert_eq!(devnet.protocol_millis_at(999_000), 1_791_676_800_000, "before the epoch, the epoch's");
        for real in [1_000_000, 1_000_500, 1_123_456] {
            assert_eq!(devnet.protocol_millis_at(real), devnet.at_real(real));
            let back = devnet.real_millis_at(devnet.protocol_millis_at(real)).unwrap();
            assert_eq!(back, real, "real_millis_at goes back");
        }
        let now = system_millis();
        let running = DevnetClock::new(now, 1_791_676_800, 10).unwrap();
        let read = running.now_millis();
        let mapped = running.protocol_millis_at(system_millis());
        assert!(mapped >= read && mapped - read < 10 * 1_000, "a receipt now reads as now: {read} {mapped}");
        assert_eq!(SystemClock::new().protocol_millis_at(now), now, "mainnet: the system's time");
        assert_eq!(ManualClock::at(5).protocol_millis_at(now), now, "a clock with no line of its own");
    }

    #[test]
    fn devnet_time_runs_scale_times_faster() {
        // A cycle every 12 minutes: 86,400 / 720 = 120.
        let c = DevnetClock::new(1_000_000, 1_791_676_800, 120).unwrap();
        assert_eq!(c.at_real(1_000_000), 1_791_676_800_000);
        assert_eq!(c.at_real(1_000_000 + 720_000), 1_791_676_800_000 + 86_400_000);
        assert_eq!(c.at_real(0), 1_791_676_800_000, "before the epoch time stands still");
        // 19 protocol hours are 9.5 real minutes; the 5-minute tolerance 2.5 s.
        assert_eq!(c.real_duration(19 * 3600), Duration::from_secs(570));
        assert_eq!(c.real_duration(300), Duration::from_millis(2500));
        assert_eq!(c.real_duration(0), Duration::ZERO);
        assert!(DevnetClock::new(0, 0, 0).is_err());
    }

    /// A devnet's protocol time falls on the system clock from its epoch,
    /// before the epoch has come too: there "now" reads the epoch's time and
    /// would put a later time early by what is left to the epoch (the W10
    /// live-Tor run of 14 November: T0 about 59 s early).
    #[test]
    fn a_devnet_time_falls_on_the_system_clock_from_its_epoch() {
        let now = system_millis();
        let epoch_real = now + 60_000;
        let c = DevnetClock::new(epoch_real, 1_791_676_800, 12).unwrap();
        let t0 = 1_791_676_800_000 + 90_000_000;
        assert_eq!(c.real_millis_at(t0), Some(epoch_real + 7_500_000));
        assert_eq!(c.real_millis_at(1_791_676_800_000), Some(epoch_real));
        assert_eq!(c.real_millis_at(1_791_676_800_000 - 12_000), Some(epoch_real - 1_000));
        assert_eq!(c.real_millis_at(1_791_676_800_000 - 1), Some(epoch_real - 1), "rounded down");
        assert_eq!(c.at_real(epoch_real + 7_500_000), t0, "at that real time the clock reads it");
        // A devnet clock that runs: the same as by "now", read at one moment.
        let running = DevnetClock::new(now - 60_000, 1_791_676_800, 12).unwrap();
        let real = system_millis();
        let by_now = i128::from(real) - (i128::from(running.at_real(real)) - i128::from(t0)) / 12;
        assert_eq!(running.real_millis_at(t0).map(i128::from), Some(by_now));
    }

    /// A sleep until a devnet time just past an epoch a minute away waits
    /// for the epoch, here as long as it is allowed; reckoned from the
    /// clock's reading, which stands at the epoch, it was over in 1 ms.
    #[test]
    fn a_sleep_on_a_devnet_before_its_epoch_waits_for_the_epoch() {
        let c = DevnetClock::new(system_millis() + 60_000, 1_791_676_800, 1_000).unwrap();
        let started = Instant::now();
        c.sleep_until(1_791_676_801, Duration::from_millis(50));
        assert!(started.elapsed() >= Duration::from_millis(40), "slept {:?}", started.elapsed());
    }

    /// The default reckons by "now": a manual clock 5 s past a time puts it
    /// 5 s before the system clock's now (its scale 1).
    #[test]
    fn a_clock_by_default_puts_a_time_where_now_says() {
        let c = ManualClock::at(2_000_000_000);
        let before = system_millis();
        let at = c.real_millis_at(2_000_000_000_000 - 5_000).unwrap();
        let after = system_millis();
        assert!((before - 5_000..=after - 5_000).contains(&at), "{at} not in {before}-5000..={after}-5000");
    }

    #[test]
    fn system_clock_needs_a_reference_and_judges_the_median() {
        let c = SystemClock::new();
        assert_eq!(c.health(), ClockHealth::Unknown);
        assert!(!c.health().may_sign());
        let now = c.now();
        c.note_reference(now + 2, "beacon-a");
        assert!(c.health().may_sign());
        c.note_reference(now + 500, "beacon-b");
        c.note_reference(now + 600, "beacon-c");
        assert!(matches!(c.health(), ClockHealth::Off { .. }), "two of three sources say 8 minutes off");
        // A source's later observation replaces its earlier one.
        c.note_reference(now + 1, "beacon-b");
        c.note_reference(now, "beacon-c");
        assert!(c.health().may_sign());
        // B109: an impossible reference is an offset, not a panic.
        c.note_reference(u64::MAX, "beacon-d");
        c.note_reference(1 << 63, "beacon-e");
        assert!(c.health().may_sign(), "two far-off sources of five do not move the median");
    }

    /// The servers are asked once the data source has fed the book; a
    /// clock that takes no reference never waits for them.
    #[test]
    fn the_servers_are_asked_once_the_book_is_fed() {
        let c = SystemClock::new();
        assert!(!c.servers_asked());
        c.fed();
        assert!(c.servers_asked());
        assert!(ManualClock::at(5).servers_asked());
    }

    #[test]
    fn system_clock_vouches_for_the_median_of_its_sources() {
        let c = SystemClock::new();
        assert_eq!(c.vouched_now(), None, "no reference");
        let now = c.now();
        c.note_reference(now - 7200, "beacon-a");
        let v = c.vouched_now().unwrap();
        assert!(v.abs_diff(now - 7200) <= 2, "{v}");
        // The median of the sources' latest: one source alone can't move it.
        c.note_reference(now + 30, "beacon-b");
        c.note_reference(now + 40, "beacon-c");
        assert!(c.vouched_now().unwrap().abs_diff(now + 30) <= 2);
        c.note_reference(now + 86_400, "beacon-d");
        assert!(c.vouched_now().unwrap().abs_diff(now + 30) <= 2, "a fourth far ahead: the lower middle");
        assert_eq!(ManualClock::at(5).vouched_now(), None, "a clock that takes no reference");
    }

    /// A clock set back while the node runs: three hours
    /// ahead, Off; set right, it is checked again at once and the next
    /// reference judges it. The rules themselves are tested in
    /// `crate::sm::clock`.
    #[test]
    fn a_clock_set_back_is_judged_again_by_the_next_reference() {
        let wall = Arc::new(AtomicU64::new(1_800_000_000_000 + 3 * 3_600_000));
        let mono = Arc::new(AtomicU64::new(0));
        let (w, m) = (wall.clone(), mono.clone());
        let c = SystemClock::with_time(Arc::new(move || book::Now {
            mono_ms: m.load(Ordering::SeqCst),
            wall_ms: w.load(Ordering::SeqCst),
        }));
        let real = 1_800_000_000;
        c.note_head("beacon-a", real - 6, c.mark());
        assert!(matches!(c.health(), ClockHealth::Off { offset_secs } if offset_secs < -10_000));
        assert!(matches!(c.view().alert, book::ClockAlert::Off { .. }));
        mono.store(30_000, Ordering::SeqCst);
        wall.store(1_800_000_000_000 + 30_000, Ordering::SeqCst);
        let v = c.view();
        assert_eq!((v.health, v.alert, v.feed_due), (ClockHealth::Unknown, book::ClockAlert::Unchecked, true));
        assert!(!v.health.may_sign());
        let sent = c.mark();
        mono.store(31_000, Ordering::SeqCst);
        wall.store(1_800_000_000_000 + 31_000, Ordering::SeqCst);
        c.note_head("beacon-a", real + 24, sent);
        c.fed();
        let v = c.view();
        assert!(v.health.may_sign(), "{v:?}");
        assert_eq!((v.alert, v.feed_due), (book::ClockAlert::Clear, false));
    }

    #[test]
    fn manual_clock_moves_by_hand() {
        let c = ManualClock::at(100);
        c.advance(50);
        assert_eq!(c.now(), 150);
        c.set(10);
        assert_eq!(c.now(), 10);
        c.sleep_until(1_000_000, Duration::from_secs(3600));
        c.set_health(ClockHealth::Off { offset_secs: 90 });
        assert!(!c.health().may_sign());
    }
}
