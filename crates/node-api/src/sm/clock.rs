//! How far the node trusts its own clock, as a machine: the references the
//! beacon servers' heads give, when to ask them again, and what the CLOCK
//! alert says.
//!
//! [`crate::clock::SystemClock`] is the shell: it holds a [`ClockBook`]
//! under its lock, feeds it [`Event`]s with the time from its time source,
//! and answers [`crate::Clock::health`] and [`crate::Clock::view`] from
//! [`view`]. Nothing here reads a clock.
//!
//! `now` is two readings in milliseconds ([`Now`]): monotonic time, which
//! no one sets, and the wall clock, which a holder or NTP can set. A
//! reference describes this clock only while the two have moved together
//! since it was taken, so a clock set forward or back is judged again from
//! new references, not from the hour of old ones.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::clock::ClockHealth;

/// The machine's name in the transition log and in vectors.
pub const MACHINE: &str = "clock";

/// The rules a clock is judged by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Cfg {
    /// The largest offset at which the node still signs.
    pub max_offset_secs: i64,
    /// How long a reference counts, monotonic milliseconds.
    pub ttl_ms: u64,
    /// How far the wall clock may move apart from monotonic time after a
    /// reference before the reference no longer describes this clock. NTP's
    /// gradual corrections stay well within it.
    pub step_ms: u64,
    /// How often the beacon servers are asked while the clock is
    /// synchronized; at every poll otherwise.
    pub feed_every_ms: u64,
    /// Half a beacon slot: the middle of the slot a server's head names is
    /// taken as the server's time when it answered.
    pub half_slot_ms: u64,
}

impl Cfg {
    /// Mainnet's rules: 60 s, references for an hour, a 5 s step, a feed
    /// each minute, 12 s slots.
    pub const MAINNET: Cfg = Cfg {
        max_offset_secs: crate::clock::CLOCK_MAX_OFFSET_SECS,
        ttl_ms: crate::clock::REFERENCE_TTL.as_secs() * 1000,
        step_ms: crate::clock::CLOCK_STEP_SECS * 1000,
        feed_every_ms: 60_000,
        half_slot_ms: 6_000,
    };
}

/// The two clocks when an event happens or a view is taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Now {
    /// Monotonic milliseconds since the process's own origin.
    pub mono_ms: u64,
    /// The wall clock, Unix milliseconds.
    pub wall_ms: u64,
}

/// What one source's clock said, as an offset from this one, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ref {
    /// Reference minus local time, whole seconds.
    pub offset_secs: i64,
    /// The wall clock when it was taken.
    pub wall_ms: u64,
    /// Monotonic time when it was taken.
    pub mono_ms: u64,
}

/// The machine's state.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockBook {
    /// The latest reference of each source.
    pub refs: BTreeMap<String, Ref>,
    /// When the beacon servers were last asked, monotonic milliseconds.
    pub fed: Option<u64>,
    /// The offset of the last reference that left the clock Off, until one
    /// leaves it Synchronized.
    pub was_off: Option<i64>,
}

/// What happens to the clock's book.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A beacon server's head, asked at `sent` and answered at the event's
    /// `now`: its slot began at `slot_start` (Unix seconds).
    Head {
        /// The server.
        source: String,
        /// The start of the head slot it named.
        slot_start: u64,
        /// The wall clock when the request was sent.
        sent_wall_ms: u64,
        /// Monotonic time when the request was sent.
        sent_mono_ms: u64,
    },
    /// What an independent clock said it was at the event's `now`, in Unix
    /// seconds, with no request time to account for.
    Reference {
        /// The source.
        source: String,
        /// Its time.
        reference_unix: u64,
    },
    /// Every beacon server was asked for its head.
    Fed,
}

impl Event {
    /// The variant's name, for the log.
    pub fn name(&self) -> &'static str {
        match self {
            Event::Head { .. } => "Head",
            Event::Reference { .. } => "Reference",
            Event::Fed => "Fed",
        }
    }
}

/// What the shell does after a step. The clock's table has a row for every
/// event in every state, so [`step`] never returns one; the type is the
/// shape every machine shares.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// A move the table has no row for.
    Illegal {
        /// The state.
        from: String,
        /// The event.
        event: String,
    },
}

/// What the CLOCK alert should be.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClockAlert {
    /// The clock is synchronized: no alert.
    Clear,
    /// Unknown, and nothing says it was off: leave the alert as it is (no
    /// reference yet in this run, or the last ones aged out).
    Keep,
    /// Unknown because the wall clock was set since it read off: it is
    /// checked again.
    Unchecked,
    /// Off by this much.
    Off {
        /// Reference minus local time, seconds.
        offset_secs: i64,
    },
}

/// What the book says now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockView {
    /// Whether the clock is trusted for signing.
    pub health: ClockHealth,
    /// Whether the beacon servers should be asked for their heads now.
    pub feed_due: bool,
    /// The CLOCK alert.
    pub alert: ClockAlert,
}

/// The CLOCK alert's words while the clock is checked again.
pub const UNCHECKED_WORDS: &str =
    "This computer's clock was changed. The validator is checking it against Ethereum's servers and won't sign until then.";

/// The CLOCK alert's words while the clock is off by `offset_secs`.
pub fn off_words(offset_secs: i64) -> String {
    format!(
        "This computer's clock is off by {} seconds, so it won't sign. Turn on automatic time.",
        offset_secs.unsigned_abs()
    )
}

/// Whether `r` still describes this clock at `now`: taken within the
/// reference's lifetime, and the wall clock has moved with monotonic time
/// since, within [`Cfg::step_ms`]. One taken after `now` (by another
/// thread) is current. A wall clock that moved further was set since, and
/// the offset measured before no longer holds; where monotonic time stops
/// while the computer sleeps, a sleep looks the same.
pub fn describes(cfg: &Cfg, r: &Ref, now: Now) -> bool {
    if now.mono_ms < r.mono_ms {
        return true;
    }
    let mono = i128::from(now.mono_ms - r.mono_ms);
    let wall = i128::from(now.wall_ms) - i128::from(r.wall_ms);
    mono <= i128::from(cfg.ttl_ms) && (wall - mono).unsigned_abs() <= u128::from(cfg.step_ms)
}

/// The median of the offsets of the references that describe the clock at
/// `now`: the lower one of an even count. Off beyond
/// [`Cfg::max_offset_secs`]; Unknown with none.
pub fn health(cfg: &Cfg, s: &ClockBook, now: Now) -> ClockHealth {
    let mut offs: Vec<i64> = s.refs.values().filter(|r| describes(cfg, r, now)).map(|r| r.offset_secs).collect();
    if offs.is_empty() {
        return ClockHealth::Unknown;
    }
    offs.sort_unstable();
    let median = offs[(offs.len() - 1) / 2];
    if median.unsigned_abs() > cfg.max_offset_secs.unsigned_abs() {
        ClockHealth::Off { offset_secs: median }
    } else {
        ClockHealth::Synchronized { offset_secs: median, sources: u32::try_from(offs.len()).unwrap_or(u32::MAX) }
    }
}

/// The time the references vouch for at `now`, in Unix seconds: each
/// source's latest reference within [`Cfg::ttl_ms`], carried forward by
/// monotonic time since it was taken, and the median of those (the lower
/// of two). Unlike [`health`] it holds after the wall clock was set, when
/// no reference describes the clock any more. `None` with no reference
/// this recent. On a clock that can't be trusted a validator's days never
/// run later than it (`node::sm::shell::day_offset`). It is in whole
/// seconds and can lag the true time by up to one. The finality stamp
/// reads [`stamp`], which also asks that the wall clock moved with
/// monotonic time.
pub fn vouched(cfg: &Cfg, s: &ClockBook, now: Now) -> Option<u64> {
    let mut times: Vec<u64> = s
        .refs
        .values()
        .filter(|r| now.mono_ms.saturating_sub(r.mono_ms) <= cfg.ttl_ms)
        .filter_map(|r| {
            let carried = i128::from(now.mono_ms.saturating_sub(r.mono_ms) / 1000);
            u64::try_from(i128::from(r.wall_ms / 1000) + i128::from(r.offset_secs) + carried).ok()
        })
        .collect();
    times.sort_unstable();
    times.get(times.len().checked_sub(1)? / 2).copied()
}

/// How long after its references stop vouching ([`vouched`]) the time
/// they vouched for is still carried by monotonic time ([`carried`]): as
/// long as they vouched. Monotonic time stops while some computers sleep,
/// so it isn't carried for longer. The node's own carry for a raw stamp
/// (`node::sm::shell::carried`) uses the same bounds.
pub const CARRY_SECS: u64 = 3600;

/// How far the wall clock may have moved apart from monotonic time since a
/// reference for its time still to be carried ([`carried`]): a clock set
/// some minutes ahead is carried past; a computer that slept longer (its
/// monotonic time stopped, so the carried time lags) is not.
pub const CARRY_STEP_SECS: u64 = 1800;

/// The times the steady references vouch for at `now`, sorted: each
/// source's latest reference taken at most [`Cfg::ttl_ms`] plus
/// [`CARRY_SECS`] before `now`, whose wall clock has moved with monotonic
/// time to within [`CARRY_STEP_SECS`] since, carried by monotonic time. A
/// reference from before a sleep longer than that, or a set further, is
/// left out: its carried time lags. So is one from later than now, whose
/// age is unknown (the book is kept in memory, so it doesn't arise).
fn steady(cfg: &Cfg, s: &ClockBook, now: Now) -> Vec<u64> {
    let mut times: Vec<u64> = s
        .refs
        .values()
        .filter(|r| {
            let Some(age) = now.mono_ms.checked_sub(r.mono_ms) else { return false };
            let apart = (i128::from(now.wall_ms) - i128::from(r.wall_ms) - i128::from(age)).unsigned_abs();
            age <= cfg.ttl_ms.saturating_add(CARRY_SECS * 1000) && apart <= u128::from(CARRY_STEP_SECS * 1000)
        })
        .filter_map(|r| {
            let gone = i128::from(now.mono_ms.saturating_sub(r.mono_ms) / 1000);
            u64::try_from(i128::from(r.wall_ms / 1000) + i128::from(r.offset_secs) + gone).ok()
        })
        .collect();
    times.sort_unstable();
    times
}

/// The time the steady references vouch for ([`steady`]): within their
/// lifetime and, after they stop vouching, for [`CARRY_SECS`] more, carried
/// by monotonic time. The median (the lower of two); `None` when there is
/// none.
pub fn carried(cfg: &Cfg, s: &ClockBook, now: Now) -> Option<u64> {
    median(&steady(cfg, s, now))
}

/// The median of sorted `times` (the lower of two); `None` when empty.
fn median(times: &[u64]) -> Option<u64> {
    times.get(times.len().checked_sub(1)? / 2).copied()
}

/// The time a stamp taken at `now` stands for: when the data source first
/// saw a day's B_N + 1 final, which the LATE rule reads. The clock's own
/// time while it is trusted. Otherwise the time the steady references
/// vouch for or carry ([`carried`]), behind the clock or ahead of it; ahead
/// only with two sources or more, so one server's high head moves no stamp
/// on. `None` when nothing vouches for the time that way: the stamp is
/// then the clock's own reading, and says so, and the node corrects it at
/// the input if the clock can't be checked then.
///
/// A limit: where monotonic time stops while the computer sleeps, a sleep
/// of up to [`CARRY_STEP_SECS`] looks like the clock set ahead. A stamp at
/// the first poll after waking, with every server's head failing then,
/// lags by the sleep.
pub fn stamp(cfg: &Cfg, s: &ClockBook, now: Now) -> Option<u64> {
    if let ClockHealth::Synchronized { .. } = health(cfg, s, now) {
        return Some(now.wall_ms / 1000);
    }
    let times = steady(cfg, s, now);
    let t = median(&times)?;
    (t <= now.wall_ms / 1000 || times.len() >= 2).then_some(t)
}

fn clamp(v: i128) -> i64 {
    i64::try_from(v).unwrap_or(if v < 0 { i64::MIN } else { i64::MAX })
}

/// A head's offset: the middle of its slot against the middle of the
/// request, whole seconds rounded down, so a slow answer through Tor does
/// not read as a clock ahead. `None` when the wall clock was
/// set while the request ran: the two ends are on different clocks.
fn head_offset(cfg: &Cfg, slot_start: u64, sent_wall_ms: u64, sent_mono_ms: u64, now: Now) -> Option<i64> {
    let mono = i128::from(now.mono_ms) - i128::from(sent_mono_ms);
    let wall = i128::from(now.wall_ms) - i128::from(sent_wall_ms);
    if mono < 0 || (wall - mono).unsigned_abs() > u128::from(cfg.step_ms) {
        return None;
    }
    let server = i128::from(slot_start) * 1000 + i128::from(cfg.half_slot_ms);
    let local = (i128::from(sent_wall_ms) + i128::from(now.wall_ms)) / 2;
    Some(clamp((server - local).div_euclid(1000)))
}

/// One step: no clock is read here. Every pair has a row.
///
/// - `Head`, `Reference`: the references that no longer describe the clock
///   at `now` are let go; the new one replaces its source's (a head asked
///   across a change of the wall clock gives none). `was_off` follows the
///   judgement that results: set while Off, cleared when Synchronized.
/// - `Fed`: the feed is timed from `now`.
pub fn step(cfg: &Cfg, mut s: ClockBook, e: Event, now: Now) -> (ClockBook, Vec<Effect>) {
    let (source, offset_secs) = match e {
        Event::Fed => {
            s.fed = Some(now.mono_ms);
            return (s, Vec::new());
        }
        Event::Head { source, slot_start, sent_wall_ms, sent_mono_ms } => {
            // A head asked across a change of the wall clock leaves the book
            // as it was: the references from before the change still say
            // the clock was set ([`stepped`]).
            let Some(o) = head_offset(cfg, slot_start, sent_wall_ms, sent_mono_ms, now) else {
                return (s, Vec::new());
            };
            (source, o)
        }
        Event::Reference { source, reference_unix } => {
            // Any u64 is taken without overflow.
            let o = i128::from(reference_unix) - i128::from(now.wall_ms / 1000);
            (source, clamp(o))
        }
    };
    s.refs.retain(|_, r| describes(cfg, r, now));
    s.refs.insert(source, Ref { offset_secs, wall_ms: now.wall_ms, mono_ms: now.mono_ms });
    match health(cfg, &s, now) {
        ClockHealth::Off { offset_secs } => s.was_off = Some(offset_secs),
        ClockHealth::Synchronized { .. } => s.was_off = None,
        ClockHealth::Unknown => {}
    }
    (s, Vec::new())
}

/// Whether a reference still young enough to count no longer describes the
/// clock because the wall clock moved apart from monotonic time: the clock
/// was set (or, where monotonic time stops, the computer slept).
pub fn stepped(cfg: &Cfg, s: &ClockBook, now: Now) -> bool {
    s.refs
        .values()
        .any(|r| now.mono_ms >= r.mono_ms && now.mono_ms - r.mono_ms <= cfg.ttl_ms && !describes(cfg, r, now))
}

/// What the book says at `now`. The CLOCK alert says the clock is checked
/// again only when it read off and was set since; references that merely
/// aged out leave the alert as it was.
pub fn view(cfg: &Cfg, s: &ClockBook, now: Now) -> ClockView {
    let health = health(cfg, s, now);
    let synchronized = matches!(health, ClockHealth::Synchronized { .. });
    let feed_due = !synchronized || s.fed.is_none_or(|f| now.mono_ms.saturating_sub(f) >= cfg.feed_every_ms);
    let alert = match health {
        ClockHealth::Synchronized { .. } => ClockAlert::Clear,
        ClockHealth::Off { offset_secs } => ClockAlert::Off { offset_secs },
        ClockHealth::Unknown if s.was_off.is_some() && stepped(cfg, s, now) => ClockAlert::Unchecked,
        ClockHealth::Unknown => ClockAlert::Keep,
    };
    ClockView { health, feed_due, alert }
}

/// The view a clock that judges itself gives (a devnet's, a test's): its
/// health, the alert that health means, and a feed due whenever the clock
/// is not synchronized, as a clock that keeps no book of its own would
/// need.
pub fn fixed_view(health: ClockHealth) -> ClockView {
    let alert = match health {
        ClockHealth::Synchronized { .. } => ClockAlert::Clear,
        ClockHealth::Off { offset_secs } => ClockAlert::Off { offset_secs },
        ClockHealth::Unknown => ClockAlert::Keep,
    };
    ClockView { health, feed_due: !matches!(health, ClockHealth::Synchronized { .. }), alert }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const C: Cfg = Cfg::MAINNET;
    /// Unix milliseconds at the tests' monotonic origin.
    const T0: u64 = 1_800_000_000_000;

    /// `mono_s` seconds after the origin, the wall clock `wall_s` seconds
    /// after its origin.
    fn at(mono_s: u64, wall_s: u64) -> Now {
        Now { mono_ms: mono_s * 1000, wall_ms: T0 + wall_s * 1000 }
    }

    #[test]
    fn the_references_vouch_for_the_time_after_the_clock_was_set() {
        let mut b = ClockBook::default();
        assert_eq!(vouched(&C, &b, at(0, 0)), None);
        // Taken at the origin, three hours ahead of this clock.
        b.refs.insert("a".into(), Ref { offset_secs: 3 * 3600, wall_ms: T0, mono_ms: 0 });
        let t0 = T0 / 1000;
        assert_eq!(vouched(&C, &b, at(60, 60)), Some(t0 + 3 * 3600 + 60));
        // The wall clock set five hours on: no reference describes it, the
        // carried time holds.
        assert_eq!(health(&C, &b, at(120, 5 * 3600)), ClockHealth::Unknown);
        assert_eq!(vouched(&C, &b, at(120, 5 * 3600)), Some(t0 + 3 * 3600 + 120));
        // The median of the sources: one far off alone moves nothing.
        b.refs.insert("b".into(), Ref { offset_secs: 3 * 3600 + 2, wall_ms: T0, mono_ms: 0 });
        b.refs.insert("c".into(), Ref { offset_secs: 9 * 86_400, wall_ms: T0, mono_ms: 0 });
        assert_eq!(vouched(&C, &b, at(60, 60)), Some(t0 + 3 * 3600 + 2 + 60));
        // Past its lifetime a reference vouches for nothing.
        let late = C.ttl_ms / 1000 + 1;
        assert_eq!(vouched(&C, &b, at(late, late)), None);
        // B109: an impossible reference is no panic.
        b.refs.insert("d".into(), Ref { offset_secs: i64::MIN, wall_ms: 0, mono_ms: 0 });
        let _ = vouched(&C, &b, at(1, 1));
    }

    /// A reference past its lifetime still carries its time by monotonic
    /// time for an hour, while the wall clock stays within half an hour of
    /// monotonic time; then nothing.
    #[test]
    fn the_references_time_is_carried_an_hour_past_their_lifetime() {
        let mut b = ClockBook::default();
        b.refs.insert("a".into(), Ref { offset_secs: 3 * 3600, wall_ms: T0, mono_ms: 0 });
        let (t0, ttl) = (T0 / 1000, C.ttl_ms / 1000);
        assert_eq!(carried(&C, &b, at(60, 60)), Some(t0 + 3 * 3600 + 60), "within the lifetime too");
        let lapsed = ttl + 60;
        assert_eq!(vouched(&C, &b, at(lapsed, lapsed)), None);
        assert_eq!(carried(&C, &b, at(lapsed, lapsed)), Some(t0 + 3 * 3600 + lapsed));
        assert_eq!(
            carried(&C, &b, at(lapsed, lapsed + 120)),
            Some(t0 + 3 * 3600 + lapsed),
            "the clock set 2 min ahead"
        );
        let end = ttl + CARRY_SECS;
        assert_eq!(carried(&C, &b, at(end, end)), Some(t0 + 3 * 3600 + end));
        assert_eq!(carried(&C, &b, at(end + 1, end + 1)), None, "past the hour");
        let apart = lapsed + CARRY_STEP_SECS;
        assert_eq!(carried(&C, &b, at(lapsed, apart)), Some(t0 + 3 * 3600 + lapsed), "set ahead half an hour");
        assert_eq!(carried(&C, &b, at(lapsed, apart + 1)), None, "slept longer, or set further");
        assert_eq!(carried(&C, &b, Now { mono_ms: 0, wall_ms: T0 }), Some(t0 + 3 * 3600));
        b.refs.insert("b".into(), Ref { offset_secs: 0, wall_ms: T0, mono_ms: 5_000 });
        assert_eq!(
            carried(&C, &b, at(2, 2)),
            Some(t0 + 3 * 3600 + 2),
            "a reference from later than now is left out: the other one"
        );
    }

    /// The stamp: the clock's own time while it is trusted, else the time
    /// the references vouch for or carry, ahead or behind the clock, else
    /// nothing.
    #[test]
    fn a_stamp_follows_the_time_the_clock_is_vouched_for() {
        let t0 = T0 / 1000;
        let mut b = ClockBook::default();
        assert_eq!(stamp(&C, &b, at(10, 10)), None, "no reference: nothing vouches");
        for (i, offset) in [0i64, 1, -1].into_iter().enumerate() {
            b = reference(b, &format!("s{i}"), offset, at(0, 0));
        }
        assert!(matches!(health(&C, &b, at(10, 10)), ClockHealth::Synchronized { .. }));
        assert_eq!(stamp(&C, &b, at(10, 10)), Some(t0 + 10), "trusted: the clock's own time");
        // The clock set two minutes ahead: the references vouch for the time.
        assert_eq!(stamp(&C, &b, at(20, 140)), Some(t0 + 20));
        // Set an hour ahead, or a sleep as long: nothing steady vouches.
        assert_eq!(stamp(&C, &b, at(20, 3_620)), None);
        // Ten minutes behind: set forward.
        let mut behind = ClockBook::default();
        for (i, offset) in [600i64, 601, 599].into_iter().enumerate() {
            behind = reference(behind, &format!("s{i}"), offset, at(0, 0));
        }
        assert!(matches!(health(&C, &behind, at(10, 10)), ClockHealth::Off { .. }));
        assert_eq!(stamp(&C, &behind, at(10, 10)), Some(t0 + 610), "a clock behind is set forward");
        // One source alone: never ahead of the clock, behind it as it says.
        let lone = reference(ClockBook::default(), "s0", 600, at(0, 0));
        assert_eq!(stamp(&C, &lone, at(10, 10)), None, "one server's high head moves no stamp on");
        let low = reference(ClockBook::default(), "s0", -600, at(0, 0));
        assert_eq!(stamp(&C, &low, at(10, 10)), Some(t0 - 590));
        // Past the lifetime, carried; past the carry, nothing.
        let lapsed = C.ttl_ms / 1000 + 60;
        assert_eq!(stamp(&C, &b, at(lapsed, lapsed + 120)), Some(t0 + lapsed));
        let gone = C.ttl_ms / 1000 + CARRY_SECS + 1;
        assert_eq!(stamp(&C, &b, at(gone, gone + 120)), None);
    }

    fn reference(s: ClockBook, source: &str, offset: i64, now: Now) -> ClockBook {
        let unix = u64::try_from(i128::from(now.wall_ms / 1000) + i128::from(offset)).unwrap();
        step(&C, s, Event::Reference { source: source.into(), reference_unix: unix }, now).0
    }

    fn sync(offset_secs: i64, sources: u32) -> ClockHealth {
        ClockHealth::Synchronized { offset_secs, sources }
    }

    /// The Lean model's vectors (`vectors/sm/clock/*.json`, `now` as
    /// `{"mono_ms", "wall_ms"}`): each case gives exactly the expected
    /// JSON, a kind with no arm fails, and so does a folder that is gone or
    /// empty. A "stamp" case expects the three times a finality stamp reads.
    #[test]
    fn the_lean_models_vectors_pass() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/sm/clock");
        let files = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let mut cases = 0;
        for f in files {
            let path = f.unwrap().path();
            let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            assert_eq!(v["machine"], MACHINE, "{}", path.display());
            for case in v["cases"].as_array().unwrap() {
                let id = &case["id"];
                let cfg: Cfg = serde_json::from_value(case["cfg"].clone()).unwrap();
                let s: ClockBook = serde_json::from_value(case["state"].clone()).unwrap();
                let now =
                    || -> Now { serde_json::from_value(case["now"].clone()).expect("a step and a view need `now`") };
                let got = match case["kind"].as_str().unwrap() {
                    "step" => {
                        let e: Event = serde_json::from_value(case["event"].clone()).unwrap();
                        let (s, fx) = step(&cfg, s, e, now());
                        serde_json::json!({"state": s, "effects": fx})
                    }
                    "view" => serde_json::json!({"view": view(&cfg, &s, now())}),
                    "stamp" => serde_json::json!({
                        "stamp": stamp(&cfg, &s, now()),
                        "vouched": vouched(&cfg, &s, now()),
                        "carried": carried(&cfg, &s, now()),
                    }),
                    "restart" => serde_json::json!({"state": ClockBook::default()}),
                    other => panic!("{id}: kind {other}"),
                };
                assert_eq!(got, case["expect"], "{} {id}", path.display());
                cases += 1;
            }
        }
        assert!(cases > 0, "no vectors in {}", dir.display());
    }

    #[test]
    fn a_clock_needs_a_reference_and_is_judged_by_the_median() {
        let s = ClockBook::default();
        assert_eq!(
            view(&C, &s, at(0, 0)),
            ClockView { health: ClockHealth::Unknown, feed_due: true, alert: ClockAlert::Keep }
        );
        let s = reference(s, "beacon-a", 2, at(1, 1));
        assert_eq!(health(&C, &s, at(1, 1)), sync(2, 1));
        let s = reference(s, "beacon-b", 500, at(2, 2));
        let s = reference(s, "beacon-c", 600, at(3, 3));
        assert_eq!(health(&C, &s, at(3, 3)), ClockHealth::Off { offset_secs: 500 }, "two of three say 8 minutes");
        assert_eq!(s.was_off, Some(500));
        // A source's later reference replaces its earlier one.
        let s = reference(s, "beacon-b", 1, at(4, 4));
        let s = reference(s, "beacon-c", 0, at(5, 5));
        assert_eq!(health(&C, &s, at(5, 5)), sync(1, 3));
        assert_eq!(s.was_off, None);
        // An impossible reference is an offset, not a panic.
        let now = at(6, 6);
        let s = step(&C, s, Event::Reference { source: "beacon-d".into(), reference_unix: u64::MAX }, now).0;
        let s = step(&C, s, Event::Reference { source: "beacon-e".into(), reference_unix: 1 << 63 }, now).0;
        assert!(health(&C, &s, now).may_sign(), "two far-off sources of five do not move the median");
    }

    /// A reference describes the clock while the wall clock moves with
    /// monotonic time, NTP's slewing included; after the clock was set
    /// forward or back, or (where monotonic time stops) the computer slept,
    /// it no longer does.
    #[test]
    fn a_reference_from_before_the_clock_was_set_no_longer_counts() {
        let s = reference(ClockBook::default(), "beacon-a", 90, at(0, 1_000));
        assert_eq!(health(&C, &s, at(600, 1_600)), ClockHealth::Off { offset_secs: 90 }, "no step");
        assert_eq!(health(&C, &s, at(3_600, 4_602)), ClockHealth::Off { offset_secs: 90 }, "slewed 2 s in an hour");
        assert_eq!(health(&C, &s, at(600, 1_690)), ClockHealth::Unknown, "set forward 90 s");
        assert_eq!(health(&C, &s, at(600, 1_510)), ClockHealth::Unknown, "set back 90 s");
        assert_eq!(health(&C, &s, at(600, 4_600)), ClockHealth::Unknown, "slept an hour, or set an hour forward");
        assert_eq!(health(&C, &s, at(3_601, 4_601)), ClockHealth::Unknown, "older than an hour");
    }

    /// Three sources put the clock 90 s behind; the holder turns on
    /// automatic time and the clock steps 90 s forward; one source answers
    /// again. The clock is Synchronized at once, and the references from
    /// before the step are let go.
    #[test]
    fn a_clock_set_right_is_synchronized_by_the_next_reference() {
        let mut s = ClockBook::default();
        for (i, source) in ["beacon-a", "beacon-b", "tor-c"].into_iter().enumerate() {
            s = reference(s, source, 90, at(i as u64, i as u64));
        }
        assert_eq!(view(&C, &s, at(10, 10)).alert, ClockAlert::Off { offset_secs: 90 });
        assert_eq!(view(&C, &s, at(70, 160)).alert, ClockAlert::Unchecked, "set right: checked again");
        let s = reference(s, "beacon-a", 0, at(70, 160));
        assert_eq!(health(&C, &s, at(70, 160)), sync(0, 1));
        assert_eq!(s.refs.len(), 1, "the references from before the step are let go");
        let s = reference(s, "tor-c", 1, at(600, 690));
        assert_eq!(health(&C, &s, at(600, 690)), sync(0, 2));
        assert_eq!(view(&C, &s, at(600, 690)).alert, ClockAlert::Clear);
    }

    /// A server at its head answers at once, and its answer
    /// takes 50 s to come back through Tor; this computer's clock is right.
    /// Measured from the slot's start at the answer's arrival, the clock
    /// reads 50-62 s ahead, Off near the end of a slot. From the middles
    /// of the slot and of the request it reads 19-31 s ahead.
    #[test]
    fn a_slow_answer_does_not_read_as_a_clock_ahead() {
        let slot_start = 1_800_000_000; // Unix seconds
        for into_slot_ms in [0, 6_000, 11_999] {
            let sent_wall = slot_start * 1000 + into_slot_ms;
            let now = Now { mono_ms: 200_000, wall_ms: sent_wall + 50_000 };
            let e = Event::Head { source: "a".into(), slot_start, sent_wall_ms: sent_wall, sent_mono_ms: 150_000 };
            let s = step(&C, ClockBook::default(), e, now).0;
            let o = s.refs["a"].offset_secs;
            assert!((-31..=-19).contains(&o), "{into_slot_ms}: {o}");
            assert!(health(&C, &s, now).may_sign());
            // The estimate before: the slot's start against the arrival.
            let r = Event::Reference { source: "a".into(), reference_unix: slot_start };
            let before = step(&C, ClockBook::default(), r, now).0;
            let o = before.refs["a"].offset_secs;
            assert_eq!(o, -50 - i64::try_from(into_slot_ms / 1000).unwrap(), "{into_slot_ms}");
        }
        // The other way the band moves: a clock 66 s ahead, asked
        // with no delay at the start of a slot, reads 60 s ahead from the
        // slot's middle (within the rule), where it read 66 s.
        let now = Now { mono_ms: 10_000, wall_ms: (slot_start + 66) * 1000 };
        let e = Event::Head { source: "a".into(), slot_start, sent_wall_ms: now.wall_ms, sent_mono_ms: 10_000 };
        let s = step(&C, ClockBook::default(), e, now).0;
        assert_eq!(s.refs["a"].offset_secs, -60);
    }

    /// A head asked across a change of the wall clock is no reference: its
    /// two ends are on different clocks. The book stays as it was, so a
    /// clock that read off and was set right still says it is checked
    /// again.
    #[test]
    fn a_head_asked_while_the_clock_was_set_is_no_reference() {
        let e = Event::Head { source: "a".into(), slot_start: 1_800_000_000, sent_wall_ms: T0, sent_mono_ms: 0 };
        let s = step(&C, ClockBook::default(), e, Now { mono_ms: 2_000, wall_ms: T0 + 3_602_000 }).0;
        assert!(s.refs.is_empty());
        // Off, then set right, then a head that was asked across the change.
        let off = reference(ClockBook::default(), "a", 120, at(0, 200));
        let set = at(30, 110);
        assert_eq!(view(&C, &off, set).alert, ClockAlert::Unchecked);
        let e = Event::Head { source: "b".into(), slot_start: 1, sent_wall_ms: T0 + 220_000, sent_mono_ms: 20_000 };
        let after = step(&C, off.clone(), e, set).0;
        assert_eq!(after, off);
        assert_eq!(view(&C, &after, set).alert, ClockAlert::Unchecked);
    }

    /// The CLOCK alert follows the clock. Off raises it with the offset;
    /// set right, it says the clock is checked again (it kept the old
    /// offset); the first reference after clears it. A clock that was never
    /// off, or whose references only aged out, leaves the alert as it is.
    #[test]
    fn the_clock_alert_follows_the_clock_through_a_correction() {
        // Three hours ahead: every server's reference reads -10,800 s.
        let ahead = 3 * 3600;
        let mut s = ClockBook::default();
        for (i, src) in ["a", "b", "c"].into_iter().enumerate() {
            s = reference(s, src, -ahead, at(i as u64, ahead as u64 + i as u64));
        }
        let v = view(&C, &s, at(10, ahead as u64 + 10));
        assert_eq!((v.alert, v.feed_due), (ClockAlert::Off { offset_secs: -ahead }, true));
        // The holder sets it right at 30 s: three hours back.
        let v = view(&C, &s, at(40, 40));
        assert_eq!((v.health, v.alert, v.feed_due), (ClockHealth::Unknown, ClockAlert::Unchecked, true));
        // The next poll asks the servers: one answer is enough.
        let s = reference(s, "a", 0, at(45, 45));
        let s = step(&C, s, Event::Fed, at(46, 46)).0;
        let v = view(&C, &s, at(46, 46));
        assert_eq!((v.health, v.alert, v.feed_due), (sync(0, 1), ClockAlert::Clear, false));
        assert_eq!(
            UNCHECKED_WORDS,
            [
                "This computer's clock was changed.",
                "The validator is checking it against Ethereum's servers",
                "and won't sign until then."
            ]
            .join(" ")
        );
        // Never off: Unknown leaves the alert as it is.
        assert_eq!(view(&C, &ClockBook::default(), at(0, 0)).alert, ClockAlert::Keep);
        // Off, and no answer for over an hour: the references age out, the
        // clock was not set, and the alert keeps its offset.
        let s = reference(ClockBook::default(), "a", 120, at(0, 0));
        let v = view(&C, &s, at(3_601, 3_601));
        assert_eq!((v.health, v.alert), (ClockHealth::Unknown, ClockAlert::Keep));
    }

    #[test]
    fn the_feed_is_due_each_minute_while_synchronized_and_at_once_otherwise() {
        let s = reference(ClockBook::default(), "a", 0, at(0, 0));
        assert!(view(&C, &s, at(0, 0)).feed_due, "never fed");
        let s = step(&C, s, Event::Fed, at(0, 0)).0;
        assert!(!view(&C, &s, at(59, 59)).feed_due);
        assert!(view(&C, &s, at(60, 60)).feed_due);
        let off = reference(s.clone(), "a", 120, at(1, 1));
        assert!(view(&C, &off, at(2, 2)).feed_due, "off: at every poll");
        assert!(view(&C, &s, at(10, 3_000)).feed_due, "set since: at once");
    }

    #[test]
    fn the_median_of_an_even_count_is_the_lower() {
        let mut s = ClockBook::default();
        for (src, o) in [("a", -90), ("b", -80), ("c", 0), ("d", 1)] {
            s = reference(s, src, o, at(0, 0));
        }
        assert_eq!(health(&C, &s, at(0, 0)), ClockHealth::Off { offset_secs: -80 }, "two of four lag");
        let s = reference(s, "e", 0, at(1, 1));
        assert_eq!(health(&C, &s, at(1, 1)), sync(0, 5));
    }

    #[test]
    fn the_encoding_is_the_interfaces() {
        let s = ClockBook {
            refs: [("beacon-a".to_string(), Ref { offset_secs: -10_800, wall_ms: 5, mono_ms: 6 })].into(),
            fed: Some(6),
            was_off: Some(-10_800),
        };
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"refs":{"beacon-a":{"offset_secs":-10800,"wall_ms":5,"mono_ms":6}},"fed":6,"was_off":-10800}"#
        );
        assert_eq!(serde_json::to_string(&Event::Fed).unwrap(), r#""Fed""#);
        let v = view(&C, &ClockBook::default(), at(0, 0));
        assert_eq!(serde_json::to_string(&v).unwrap(), r#"{"health":"Unknown","feed_due":true,"alert":"Keep"}"#);
        let v = fixed_view(ClockHealth::Off { offset_secs: 90 });
        assert_eq!(
            serde_json::to_string(&v).unwrap(),
            r#"{"health":{"Off":{"offset_secs":90}},"feed_due":true,"alert":{"Off":{"offset_secs":90}}}"#
        );
    }

    /// (kind, source, offset, monotonic seconds to advance, wall-clock
    /// drift in ms): mostly NTP-sized drift, sometimes a clock set by hand.
    fn event() -> impl Strategy<Value = (u8, usize, i64, u64, i64)> {
        (
            0u8..3,
            0usize..4,
            -200i64..200,
            0u64..1_300,
            prop_oneof![4 => -6_000i64..6_000, 1 => -20_000_000i64..20_000_000],
        )
    }

    proptest! {
        /// A right clock and a server at its head: whenever in its slot the
        /// server answers, and however long the request takes (up to two
        /// minutes, either way of it), the clock reads within 6 s plus half
        /// the request, rounded down a second.
        #[test]
        fn a_right_clock_reads_within_half_the_request(
            into_slot_ms in 0u64..12_000,
            out_ms in 0u64..60_000,
            back_ms in 0u64..60_000,
        ) {
            // Real time is the wall clock; the server answers `out_ms` after
            // the request leaves, `into_slot_ms` into its head slot, and the
            // answer takes `back_ms` to come back.
            let slot_start = 1_800_000_000u64;
            let answered = slot_start * 1000 + into_slot_ms;
            let sent = answered - out_ms;
            let now = Now { mono_ms: 1_000_000 + out_ms + back_ms, wall_ms: answered + back_ms };
            let e = Event::Head { source: "a".into(), slot_start, sent_wall_ms: sent, sent_mono_ms: 1_000_000 };
            let s = step(&C, ClockBook::default(), e, now).0;
            let o = s.refs["a"].offset_secs;
            let bound = i64::try_from((6_000 + (out_ms + back_ms) / 2) / 1000).unwrap() + 1;
            prop_assert!(o.abs() <= bound, "{} vs {}", o, bound);
        }

        /// The book against a plain model of its stated rules, kept as a
        /// list with a flag per reference: a new reference lets go of every
        /// one that no longer describes the clock (an hour old, or taken
        /// while the wall clock stood more than 5 s from where it stands
        /// now) and of its own source's older one; the health is the lower
        /// median of the references still kept that describe the clock now.
        /// The book judges the same; its alert is Off exactly when Off; it
        /// says the clock is checked again only after it read off and the
        /// wall clock moved apart from monotonic time.
        #[test]
        fn the_book_judges_as_a_plain_model_of_its_rules(events in prop::collection::vec(event(), 1..60)) {
            let mut s = ClockBook::default();
            let mut now = Now { mono_ms: 10_000_000, wall_ms: T0 };
            // (source, offset, the wall clock's lead over monotonic time, monotonic ms, kept)
            let mut model: Vec<(String, i64, i128, u64, bool)> = Vec::new();
            let mut model_was_off: Option<i64> = None;
            let lead = |n: Now| i128::from(n.wall_ms) - i128::from(n.mono_ms);
            let fresh = |n: Now, at_lead: i128, mono: u64| {
                n.mono_ms - mono <= C.ttl_ms && (lead(n) - at_lead).unsigned_abs() <= u128::from(C.step_ms)
            };
            for (kind, src, offset, advance_s, drift_ms) in events {
                now.mono_ms += advance_s * 1000;
                now.wall_ms = u64::try_from(i128::from(now.wall_ms) + i128::from(advance_s) * 1000 + i128::from(drift_ms)).unwrap();
                let source = ["a", "b", "c", "d"][src].to_string();
                let e = match kind {
                    0 => Event::Reference {
                        source: source.clone(),
                        reference_unix: u64::try_from(i128::from(now.wall_ms / 1000) + i128::from(offset)).unwrap(),
                    },
                    1 if drift_ms.unsigned_abs() > C.step_ms => Event::Head {
                        // Asked before this event's change of the wall
                        // clock, answered after it: no reference.
                        source: source.clone(),
                        slot_start: u64::try_from(i128::from(now.wall_ms / 1000) + i128::from(offset)).unwrap() - 6,
                        sent_wall_ms: u64::try_from(i128::from(now.wall_ms) - i128::from(drift_ms) - 1_000).unwrap(),
                        sent_mono_ms: now.mono_ms - 1_000,
                    },
                    1 => Event::Head {
                        source: source.clone(),
                        slot_start: u64::try_from(i128::from(now.wall_ms / 1000) + i128::from(offset)).unwrap() - 6,
                        sent_wall_ms: now.wall_ms - 1_000,
                        sent_mono_ms: now.mono_ms - 1_000,
                    },
                    _ => Event::Fed,
                };
                let s_before = s.clone();
                let (after, fx) = step(&C, s, e.clone(), now);
                prop_assert!(fx.is_empty());
                let across =
                    matches!(e, Event::Head { sent_wall_ms, .. } if i128::from(now.wall_ms) - i128::from(sent_wall_ms) != 1_000);
                if across {
                    prop_assert_eq!(&after, &s_before, "a head across a change takes nothing");
                } else if !matches!(e, Event::Fed) {
                    let r = after.refs[&source];
                    prop_assert_eq!((r.mono_ms, r.wall_ms), (now.mono_ms, now.wall_ms));
                    // The offset, worked out here: the reference's time
                    // against the wall clock's second; a head's slot middle
                    // against the request's middle, rounded down.
                    let want_offset = match &e {
                        Event::Reference { reference_unix, .. } => {
                            i64::try_from(i128::from(*reference_unix) - i128::from(now.wall_ms / 1000)).unwrap()
                        }
                        Event::Head { slot_start, sent_wall_ms, .. } => {
                            let mid = (i128::from(*sent_wall_ms) + i128::from(now.wall_ms)) / 2;
                            i64::try_from((i128::from(*slot_start) * 1000 + 6000 - mid).div_euclid(1000)).unwrap()
                        }
                        Event::Fed => unreachable!(),
                    };
                    prop_assert_eq!(r.offset_secs, want_offset);
                    for m in model.iter_mut() {
                        if !fresh(now, m.2, m.3) || m.0 == source {
                            m.4 = false;
                        }
                    }
                    model.push((source, r.offset_secs, lead(now), now.mono_ms, true));
                }
                let mut offs: Vec<i64> =
                    model.iter().filter(|m| m.4 && fresh(now, m.2, m.3)).map(|m| m.1).collect();
                offs.sort_unstable();
                let want = match offs.get(offs.len().wrapping_sub(1) / 2) {
                    None => ClockHealth::Unknown,
                    Some(m) if m.abs() > C.max_offset_secs => ClockHealth::Off { offset_secs: *m },
                    Some(m) => ClockHealth::Synchronized { offset_secs: *m, sources: u32::try_from(offs.len()).unwrap() },
                };
                // The model's own memory of a clock that read off: set by a
                // reference that leaves it off, cleared by one that leaves
                // it synchronized, kept otherwise.
                if !across && !matches!(e, Event::Fed) {
                    match want {
                        ClockHealth::Off { offset_secs } => model_was_off = Some(offset_secs),
                        ClockHealth::Synchronized { .. } => model_was_off = None,
                        ClockHealth::Unknown => {}
                    }
                }
                prop_assert_eq!(after.was_off, model_was_off);
                let v = view(&C, &after, now);
                prop_assert_eq!(v.health, want);
                match v.health {
                    ClockHealth::Off { offset_secs } => prop_assert_eq!(v.alert, ClockAlert::Off { offset_secs }),
                    ClockHealth::Synchronized { .. } => prop_assert_eq!(v.alert, ClockAlert::Clear),
                    ClockHealth::Unknown => {
                        prop_assert!(v.feed_due);
                        let set = model.iter().any(|m| m.4 && now.mono_ms - m.3 <= C.ttl_ms && !fresh(now, m.2, m.3));
                        prop_assert_eq!(v.alert == ClockAlert::Unchecked, model_was_off.is_some() && set);
                    }
                }
                s = after;
            }
        }
    }
}
