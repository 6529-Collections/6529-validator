//! The shell of the cycle machine ([`node_api::sm::cycle`]): the only code
//! that moves a cycle's state. The driver calls [`apply`] with an event
//! that carries every guard it knows; the shell steps the machine (after a
//! tick at the same time, so the cycle's time is current), writes the
//! transition log, reports an illegal step, and writes the record's
//! `state`, `waiting`, `not_signed` and `window` from the machine's view.
//! The machine's other effects wait in the cycle until [`drain`] turns
//! them into alerts once the driver no longer borrows the cycle.

use crate::core::{Core, CycleMem};
use node_api::ports::PeerRef;
use node_api::sm::cycle::{self, Ask, Effect, Event};
use node_api::types::{AlertLevel, Reason};
use node_api::ClockHealth;

/// The cycle machine's configuration.
pub(crate) fn cfg() -> cycle::Cfg {
    cycle::Cfg::default()
}

/// How long a clock with no reference at all ([`ClockHealth::Unknown`],
/// nothing vouched) holds the days' time before the days follow it: long
/// enough for the data source to bring a reference back after a start or
/// after the clock was set; short enough that a validator whose Ethereum
/// servers are all out still finalizes its days.
pub(crate) const UNKNOWN_HOLD_SECS: u64 = 600;

/// The longest a start whose beacon servers were never asked holds the
/// days' time ([`hold_for`]): the light client never synced (every server
/// out, Tor never through), so no reference can come, and the days follow
/// the clock an hour on.
pub(crate) const SLOW_START_SECS: u64 = 3600;

/// How long the hold has run, for [`day_offset`]'s `unknown_for`: from the
/// first reading with no reference after the beacon servers were first
/// asked (`asked_for`), so a slow start through Tor has its chance at a
/// reference first; or, while they were never asked, counted so that it
/// ends [`SLOW_START_SECS`] after the first reading with no reference
/// (`unknown_for`). `None` while the clock has a reference.
pub(crate) fn hold_for(unknown_for: Option<u64>, asked_for: Option<u64>) -> Option<u64> {
    let grace = SLOW_START_SECS - UNKNOWN_HOLD_SECS;
    unknown_for.map(|u| asked_for.unwrap_or(0).max(u.saturating_sub(grace)))
}

/// How long the last vouched time is carried by monotonic time
/// ([`carried`]), and how far the wall clock may move apart from it
/// meanwhile: the clock book's own bounds, so a raw stamp is corrected by
/// the same carry the source stamps by.
pub(crate) use node_api::sm::clock::{CARRY_SECS, CARRY_STEP_SECS};

/// The last time the references vouched for, carried by monotonic time to
/// `mono` (seconds): `anchor` is that time with the monotonic and wall
/// seconds it was read at. `None` past [`CARRY_SECS`], or once the wall
/// clock moved apart from monotonic time by more than [`CARRY_STEP_SECS`]
/// since (a long sleep where monotonic time stops).
pub(crate) fn carried(anchor: Option<(u64, u64, u64)>, mono: u64, wall: u64) -> Option<u64> {
    let (v, at_mono, at_wall) = anchor?;
    let mono_gone = mono.checked_sub(at_mono)?;
    let wall_gone = i128::from(wall) - i128::from(at_wall);
    let apart = (wall_gone - i128::from(mono_gone)).unsigned_abs();
    (mono_gone <= CARRY_SECS && apart <= u128::from(CARRY_STEP_SECS)).then(|| v.saturating_add(mono_gone))
}

/// The clock as the cycles read it in a pass ([`crate::core::Core::reading`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Reading {
    /// The clock is trusted: signing and the window's end may follow it.
    pub trusted: bool,
    /// The time the days' own time (their phase) follows, `None` while it
    /// holds. On a trusted clock, the clock's time.
    pub day: Option<u64>,
}

/// How far the days' time stands from the clock's, from one reading of
/// the clock at `now`: `None` while it holds. Trusted: the clock's time.
/// Otherwise the earlier of the clock's time and what the references say:
/// the time they vouch for (`vouched`, carried by monotonic time), else a
/// clock they put off by `offset_secs` corrected by it. With no reference
/// at all, the clock's own time once it has had none for `unknown_for`
/// seconds, at least [`UNKNOWN_HOLD_SECS`] (timed by monotonic time where
/// the clock has it, so setting the clock neither ends nor stretches the
/// hold). So a clock set ahead can't
/// take a day to its final step early, a reference can only hold this
/// validator's day back, never move it on, and a clock whose references
/// are all gone never holds the day back for good.
pub(crate) fn day_offset(now: u64, health: ClockHealth, vouched: Option<u64>, unknown_for: Option<u64>) -> Option<i64> {
    let wide = |t: u64| i64::try_from(t).unwrap_or(i64::MAX);
    match (health, vouched) {
        (ClockHealth::Synchronized { .. }, _) => Some(0),
        (_, Some(v)) => Some(wide(v).saturating_sub(wide(now)).min(0)),
        (ClockHealth::Off { offset_secs }, None) => Some(offset_secs.min(0)),
        (ClockHealth::Unknown, None) => unknown_for.filter(|d| *d >= UNKNOWN_HOLD_SECS).map(|_| 0),
    }
}

/// How far the LATE rule's finality time on a clock that can't be trusted
/// stands from the clock's, at `now`: the days' time's offset
/// (`day_offset`, see [`day_offset`]), except that after the references
/// stopped vouching it follows the last time they vouched for, carried by
/// monotonic time (`carried`, see [`carried`]). Never later than the
/// clock. Before, the hold's end left the finality time on the clock's own
/// time: a clock set ahead in the minutes before the references lapsed,
/// with the block final meanwhile, made a day LATE that wasn't
/// (consensus review R1's narrow path).
///
/// It corrects only a raw stamp: one the source took while nothing vouched
/// for the time ([`node_api::ports::Prepared::finality_raw`]). A stamp the
/// clock vouched for when it was taken ([`node_api::Clock::stamp_now`]) is
/// never corrected again. So a clock set right, set again or restarted
/// between the stamp and the input, or a lone source's low head after the
/// stamp, changes nothing. A raw stamp is corrected as the clock stands at
/// the input. A clock set more than [`CARRY_STEP_SECS`] ahead after the
/// references lapsed isn't carried. Each costs this validator that day's
/// signature at worst.
pub(crate) fn finality_offset(now: u64, vouched: Option<u64>, carried: Option<u64>, day_offset: i64) -> i64 {
    let wide = |t: u64| i64::try_from(t).unwrap_or(i64::MAX);
    match vouched.or(carried) {
        Some(v) => wide(v).saturating_sub(wide(now)).min(0),
        None => day_offset,
    }
}

/// What one reading of the clock leaves for the next ([`read`]): the
/// [`Core`] fields of the same names.
#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct Keep {
    /// [`Core::clock_unknown_since`].
    pub clock_unknown_since: Option<u64>,
    /// [`Core::clock_asked_since`].
    pub clock_asked_since: Option<u64>,
    /// [`Core::vouch_anchor`].
    pub vouch_anchor: Option<(u64, u64, u64)>,
    /// [`Core::day_offset`].
    pub day_offset: Option<i64>,
    /// [`Core::finality_offset`].
    pub finality_offset: Option<i64>,
}

/// One reading of the clock ([`read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct ClockRead {
    /// Its time, Unix seconds.
    pub now: u64,
    /// Its monotonic seconds, where it has them.
    pub mono: Option<u64>,
    /// [`node_api::Clock::health`].
    pub health: ClockHealth,
    /// [`node_api::Clock::vouched_now`].
    pub vouched: Option<u64>,
    /// [`node_api::Clock::servers_asked`].
    pub servers_asked: bool,
}

/// One reading of the clock, the round's (`Driver::read_clock`): the
/// hold's two stretches, timed by monotonic time where the clock has it,
/// so setting the clock neither ends nor stretches them ([`hold_for`]);
/// the days' time ([`day_offset`]); the last vouched time and when
/// ([`carried`]); and the LATE rule's finality time ([`finality_offset`]).
pub(crate) fn read(k: &Keep, r: &ClockRead) -> Keep {
    let since_start = r.mono.unwrap_or(r.now);
    let unknown = r.health == ClockHealth::Unknown;
    let clock_unknown_since = unknown.then(|| k.clock_unknown_since.unwrap_or(since_start));
    let clock_asked_since = (unknown && r.servers_asked).then(|| k.clock_asked_since.unwrap_or(since_start));
    let unknown_for = hold_for(
        clock_unknown_since.map(|s| since_start.saturating_sub(s)),
        clock_asked_since.map(|s| since_start.saturating_sub(s)),
    );
    let day = day_offset(r.now, r.health, r.vouched, unknown_for);
    let vouch_anchor = match (r.vouched, r.mono) {
        (Some(v), Some(m)) => Some((v, m, r.now)),
        _ => k.vouch_anchor,
    };
    let carried = r.mono.and_then(|m| carried(vouch_anchor, m, r.now));
    Keep {
        clock_unknown_since,
        clock_asked_since,
        vouch_anchor,
        day_offset: day,
        finality_offset: day.map(|o| finality_offset(r.now, r.vouched, carried, o)),
    }
}

/// The finality time a day's input takes, from its source's `stamp`
/// (`driver::on_input`): as it is on a trusted clock, else corrected by
/// [`finality_offset`]. `None` while the days' time holds: the input
/// waits.
pub(crate) fn input_time(
    day_offset: Option<i64>,
    finality_offset: Option<i64>,
    trusted: bool,
    stamp: u64,
) -> Option<u64> {
    let (Some(_), Some(o)) = (day_offset, finality_offset) else { return None };
    Some(if trusted { stamp } else { u64::try_from((i128::from(stamp) + i128::from(o)).max(0)).unwrap_or(u64::MAX) })
}

/// Feeds `e` to `c`'s machine at `now`, after a tick with the clock's
/// reading, and writes the record's fields from its view. `false` when the
/// machine's table has no row for the event: nothing changed, and the step
/// is reported ([`node_api::sm::illegal`]).
pub(crate) fn apply(c: &mut CycleMem, e: Event, now: u64, r: Reading) -> bool {
    tick(c, r);
    one(c, e, now)
}

/// A tick: the day's time moves to the reading's (any clock, never back);
/// on a trusted clock the window may end. Nothing while the reading holds:
/// a clock with no reference yet moves no day, not even past its close
/// (it never goes back, so a wrong clock would leave it there).
pub(crate) fn tick(c: &mut CycleMem, r: Reading) {
    if let Some(t) = r.day {
        one(c, Event::Tick { trusted: r.trusted }, t);
    }
}

fn one(c: &mut CycleMem, e: Event, now: u64) -> bool {
    let cfg = cfg();
    let from = c.sm.clone();
    let (to, fx) = cycle::step(&cfg, from.clone(), e.clone(), now);
    if to != from || !fx.is_empty() {
        node_api::sm::transition(&format!("{}/{}", cycle::MACHINE, c.day()), 1, now, &from, &e, &to, &fx);
    }
    let mut applied = true;
    for f in fx {
        match f {
            Effect::Illegal { from, event } => {
                node_api::sm::illegal(cycle::MACHINE, &node_api::sm::json(&from), &node_api::sm::json(&event));
                applied = false;
            }
            other => c.sm_fx.push(other),
        }
    }
    c.sm = to;
    sync_view(c, now);
    applied
}

/// Writes the record's `state`, `waiting`, `not_signed` and `window`, and
/// the cycle's window, from the machine's view: the only writer of them.
pub(crate) fn sync_view(c: &mut CycleMem, now: u64) {
    let v = cycle::view(&cfg(), &c.sm, now);
    c.record.state = v.state;
    c.record.waiting = v.waiting;
    c.record.not_signed = v.not_signed;
    c.record.window = v.window;
    c.window = c.sm.window.window(c.day());
}

/// Since when the cycle waits for what the record's `waiting` says.
pub(crate) fn waiting_since(c: &CycleMem, now: u64) -> Option<u64> {
    cycle::view(&cfg(), &c.sm, now).waiting_since
}

/// Whether the day's window closed before this node could sign it: it was
/// off, behind, before it first ran or before it held its history.
pub(crate) fn missed(c: &CycleMem) -> bool {
    matches!(c.sm.reason(), Some(Reason::WindowClosed | Reason::BeforeStart | Reason::BeforeHistory))
}

/// What the cycle machine reads of the day's certificates.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CertView {
    /// The node holds a certificate of the day.
    pub holds_any: bool,
    /// One of them is final.
    pub holds_final: bool,
}

/// The day's certificates as the cycle machine reads them. The one place
/// the machine's shell looks at certificate holding.
pub(crate) fn cert_view(c: &CycleMem) -> CertView {
    let final_view = |v: &node_api::status::CertificateView| v.flags.iter().any(|f| f == "FINAL");
    CertView {
        holds_any: !c.certs.is_empty() || c.record.certificate.is_some(),
        holds_final: c.certs.values().any(|x| x.has(protocol::messages::flags::FINAL))
            || c.record.certificate.as_ref().is_some_and(final_view),
    }
}

/// The peers to ask for the day's votes before the first key signs, at most
/// `want` in flight: not asked already, and not one whose answer failed in
/// the last `retry_secs`.
pub(crate) fn ask_targets(c: &CycleMem, peers: &[PeerRef], now: u64, want: usize, retry_secs: u64) -> Vec<PeerRef> {
    let (pending, failed) = match &c.sm.ask {
        Ask::Asking { pending, failed } => (pending.clone(), failed.clone()),
        Ask::Owed => Default::default(),
        Ask::Heard => return vec![],
    };
    peers
        .iter()
        .filter(|p| !pending.contains(&p.0))
        .filter(|p| failed.get(&p.0).is_none_or(|t| now >= t.saturating_add(retry_secs)))
        .take(want.saturating_sub(pending.len()))
        .cloned()
        .collect()
}

/// Turns the effects the cycles' machines left into alerts.
pub(crate) fn drain(core: &mut Core) {
    let mut alerts = Vec::new();
    for (day, c) in core.cycles.iter_mut() {
        for f in std::mem::take(&mut c.sm_fx) {
            match f {
                Effect::Nondeterminism { first, second } => alerts.push((
                    AlertLevel::AL1,
                    "NONDETERMINISM",
                    *day,
                    format!(
                        "This validator worked the day out twice and got two different results, so it signs nothing \
                         more that day. It tries again tomorrow. ({second} after {first})"
                    ),
                )),
                Effect::ComputeStuck { attempts } => alerts.push((
                    AlertLevel::AL2,
                    "COMPUTE_STUCK",
                    *day,
                    format!(
                        "This validator started working out the day {attempts} times without a result. It keeps \
                         trying. If it shows two days in a row, report it on 6529.io/validator."
                    ),
                )),
                // Reported when stepped.
                Effect::Illegal { .. } => {}
            }
        }
    }
    for (level, code, day, message) in alerts {
        core.alert(level, code, Some(day), message);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_days_time_follows_what_the_references_vouch_for() {
        let now = 1_000_000;
        let sync = ClockHealth::Synchronized { offset_secs: 3, sources: 2 };
        assert_eq!(day_offset(now, sync, Some(now + 50), None), Some(0), "trusted: the clock");
        let off = ClockHealth::Off { offset_secs: -7200 };
        assert_eq!(day_offset(now, off, None, None), Some(-7200), "off: corrected by the references");
        assert_eq!(day_offset(now, off, Some(now - 7000), None), Some(-7000), "vouched first");
        assert_eq!(day_offset(now, ClockHealth::Unknown, Some(now - 7200), Some(now)), Some(-7200));
        // The references never move the day on past the clock: a clock
        // behind (or a reference ahead) leaves the clock's own time.
        assert_eq!(day_offset(now, ClockHealth::Off { offset_secs: 7200 }, None, None), Some(0));
        assert_eq!(day_offset(now, ClockHealth::Unknown, Some(now + 86_400), None), Some(0));
        assert_eq!(day_offset(now, ClockHealth::Off { offset_secs: i64::MIN }, None, None), Some(i64::MIN));
        // No reference at all: held for ten minutes, then the clock.
        assert_eq!(day_offset(now, ClockHealth::Unknown, None, Some(0)), None);
        assert_eq!(day_offset(now, ClockHealth::Unknown, None, Some(UNKNOWN_HOLD_SECS - 1)), None);
        assert_eq!(day_offset(now, ClockHealth::Unknown, None, Some(UNKNOWN_HOLD_SECS)), Some(0));
        assert_eq!(day_offset(now, ClockHealth::Unknown, None, None), None);
    }

    /// The hold counts from the first ask of the beacon servers; never
    /// asked, it ends an hour after the first reading with no reference.
    #[test]
    fn the_hold_waits_for_the_first_ask_an_hour_at_most() {
        assert_eq!(hold_for(None, None), None, "a reference: no hold");
        assert_eq!(hold_for(Some(900), None), Some(0), "never asked: held");
        assert_eq!(hold_for(Some(900), Some(120)), Some(120), "from the first ask");
        assert_eq!(hold_for(Some(SLOW_START_SECS), None), Some(UNKNOWN_HOLD_SECS), "never asked: an hour");
        assert_eq!(hold_for(Some(300), Some(300)), Some(300), "asked before: from the first reading");
    }

    /// The last vouched time is carried for an hour, while the wall clock
    /// stays within half an hour of monotonic time.
    #[test]
    fn the_vouched_time_is_carried_an_hour_unless_the_computer_slept() {
        let anchor = Some((5_000, 100, 4_000));
        assert_eq!(carried(None, 200, 4_100), None);
        assert_eq!(carried(anchor, 700, 4_720), Some(5_600), "ten minutes on, the clock set 20 s ahead");
        assert_eq!(carried(anchor, 100 + CARRY_SECS, 4_000 + CARRY_SECS), Some(5_000 + CARRY_SECS));
        assert_eq!(carried(anchor, 101 + CARRY_SECS, 4_001 + CARRY_SECS), None, "past the hour");
        assert_eq!(carried(anchor, 700, 4_600 + CARRY_STEP_SECS), Some(5_600), "set ahead half an hour");
        assert_eq!(carried(anchor, 700, 4_601 + CARRY_STEP_SECS), None, "slept longer, or set further");
        assert_eq!(carried(anchor, 50, 4_000), None, "monotonic time never goes back");
    }

    /// The LATE rule's finality time follows what the references vouch
    /// for, then the last of it carried, then the days' time; never later
    /// than the clock.
    #[test]
    fn the_finality_time_follows_the_last_vouched_time() {
        let now = 1_000_000;
        assert_eq!(finality_offset(now, Some(now - 120), None, -120), -120, "vouched");
        assert_eq!(finality_offset(now, None, Some(now - 120), 0), -120, "carried after the hold");
        assert_eq!(finality_offset(now, Some(now - 60), Some(now - 120), -60), -60, "vouched first");
        assert_eq!(finality_offset(now, None, None, 0), 0, "nothing carried: the days' time");
        assert_eq!(finality_offset(now, None, Some(now + 300), 0), 0, "never later than the clock");
    }

    /// While the days' time holds, no day moves: a clock with no reference
    /// can't leave one past its close or its final time.
    #[test]
    fn a_held_reading_moves_no_day() {
        use node_api::sm::cycle::Phase;
        let mut c = CycleMem::new_closed(20_740, 0);
        let opens = c.window.opens;
        let input = Event::Input { finalized_unix: opens + 60, next_timestamp: opens + 12 };
        assert!(apply(&mut c, input, opens + 100, Reading { trusted: true, day: Some(opens + 100) }));
        let before = c.sm.clone();
        tick(&mut c, Reading { trusted: false, day: None });
        assert_eq!(c.sm, before);
        let ahead = c.window.final_at() + 86_400;
        tick(&mut c, Reading { trusted: true, day: Some(ahead) });
        assert_eq!(c.sm.phase, Phase::Final);
        assert!(c.sm.window_over);
    }

    /// The shell is the only writer of the record's fields the machine
    /// owns, and nothing reads a cycle's reason back from its code.
    #[test]
    fn nothing_but_the_shell_writes_a_cycles_state() {
        for (name, src) in [
            ("driver.rs", include_str!("../driver.rs")),
            ("node.rs", include_str!("../node.rs")),
            ("api.rs", include_str!("../api.rs")),
            ("inbound.rs", include_str!("../inbound.rs")),
        ] {
            for field in ["record.state = ", "record.waiting = ", "record.not_signed = ", "record.window = "] {
                assert!(!src.contains(field), "{name} writes `{field}` beside the cycle's state");
            }
            for read_back in ["not_signed.as_deref().and_then(Reason::of_code)", "window_missed("] {
                assert!(!src.contains(read_back), "{name} reads the cycle's state back from text: {read_back}");
            }
        }
    }
}
