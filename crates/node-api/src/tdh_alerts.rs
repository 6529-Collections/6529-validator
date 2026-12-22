//! The alerts about TDH days on the 6529 chain under rule version 5, when
//! the chain applies a day once enough validators attest one result for it
//! and the daily certificate is display only. Their codes, levels and words
//! are here, in one place for the validator that raises them, `validator
//! status` and the page. [`alerts`] says which hold, from what the chain's
//! attester knows ([`Attested`]):
//!
//! - **TDH_DISAGREE** (a day): the chain applied, or is passing, a result
//!   for the day other than this computer's own.
//! - **ATTEST_MISSED** (a day): this computer's attestation of the day isn't
//!   on its chain 2 hours after it signed it. Or it signed nothing for the
//!   next day to apply (no result, no ABSTAIN) 2 hours after Ethereum's last
//!   block of the day was final. A computer that may not sign now, or has no
//!   key on the day's roster, can't miss that way.
//! - **TDH_DAY_LATE** (a day): the day isn't applied on this computer's
//!   chain 2 hours after Ethereum's last block of the day was final.
//! - **TDH_LISTS_WAIT**: the chain on this computer has waited 10 minutes or
//!   more for a day's lists from other validators.
//!
//! **When Ethereum's last block of day N was final.** The attester doesn't
//! know that time. It is taken as the day's 00:00 UTC (N x 86,400,000 ms)
//! plus 15 minutes ([`final_ms`]), when it is final on a normal day. A day
//! whose daily path still waits for Ethereum to finalize it, or for a data
//! server whose answers pass the checks, raises neither ATTEST_MISSED nor
//! TDH_DAY_LATE: WAITING_FINALITY or WAITING_SOURCE says why.
//!
//! The node raises each as [`alerts`] gives it, every pass, and clears each
//! it no longer gives. None stands beside CHAIN_OFF, nor before rule
//! version 5 is in force. All four are AL2 ([`crate::alerts::spec`]): a
//! note until it has lasted, then the holder's, to restart or report it.

use crate::types::{AlertLevel, WaitReason};

/// The code of the alert for a day the chain applied, or is passing, with
/// a result other than this computer's ([`disagree`]).
pub const TDH_DISAGREE: &str = "TDH_DISAGREE";

/// The code of the alert for an own attestation not on the chain
/// ([`missed_unsigned`], [`missed_unincluded`]).
pub const ATTEST_MISSED: &str = "ATTEST_MISSED";

/// The code of the alert for a day the chain hasn't applied in time
/// ([`day_late`]).
pub const TDH_DAY_LATE: &str = "TDH_DAY_LATE";

/// The code of the alert for a chain waiting for a day's lists
/// ([`lists_wait`]).
pub const TDH_LISTS_WAIT: &str = "TDH_LISTS_WAIT";

/// The four codes: the node clears each of their ids that [`alerts`] no
/// longer gives.
pub const CODES: [&str; 4] = [TDH_DISAGREE, ATTEST_MISSED, TDH_DAY_LATE, TDH_LISTS_WAIT];

/// A day, in ms.
const DAY_MS: u64 = 86_400_000;

/// Ethereum's last block of a day is taken as final this long after the
/// day's 00:00 UTC.
pub const FINAL_AFTER_MS: u64 = 15 * 60_000;

/// How long a day may go unapplied, or an own attestation off the chain,
/// before its alert: 2 hours.
pub const LATE_MS: u64 = 2 * 3_600_000;

/// How long the chain waits for a day's lists before TDH_LISTS_WAIT: 10
/// minutes.
pub const LISTS_WAIT_MS: u64 = 600_000;

/// What the chain's attester knows of one TDH day (chain-node's `DayView`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AttestedDay {
    /// The TDH (cycle) day.
    pub day: u32,
    /// This computer's own day root, once it has the day's result.
    pub own_root: Option<[u8; 32]>,
    /// The day root the head applied for the day.
    pub applied_root: Option<[u8; 32]>,
    /// The day root past the bar on the head in this round.
    pub passing_root: Option<[u8; 32]>,
    /// When this computer's keys first signed the day this round, a root or
    /// ABSTAIN (ms).
    pub signed_ms: Option<u64>,
    /// Whether what they signed this round is ABSTAIN.
    pub abstained: bool,
    /// Whether an own attestation of the day is on the head's chain.
    pub included: bool,
    /// Every own key of the round had its attestations closed through it
    /// at start: its signing record was missing, or older than the chain
    /// shows (chain-node's start floor). ATTEST_MISSED says so.
    pub closed_at_start: bool,
}

/// What the chain's attester knows (chain-node's `AttestView`), as these
/// alerts read it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Attested {
    /// Rule version 5's attestations are in force at the clock.
    pub in_force: bool,
    /// The head's latest applied TDH day; 0 for none.
    pub applied: u32,
    /// The next day to apply on the head.
    pub next: u32,
    /// This computer may sign now: a trusted clock, following the chain,
    /// its head near the clock, no list wait.
    pub signs: bool,
    /// Own keys on the round's roster.
    pub keys: u32,
    /// The days of the head's window, the latest applied first.
    pub days: Vec<AttestedDay>,
    /// The engine's list wait on the head: the day and since when (ms).
    pub lists_wait: Option<(u32, u64)>,
}

/// One alert [`alerts`] gives: its code, the day its id names, its level
/// and its words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TdhAlert {
    /// One of [`CODES`].
    pub code: &'static str,
    /// The TDH day its id names (`TDH_DAY_LATE:20781`); `None` for
    /// TDH_LISTS_WAIT.
    pub day: Option<u32>,
    /// Its level.
    pub level: AlertLevel,
    /// Its words.
    pub words: String,
}

/// When Ethereum's last block of TDH day `day` is taken as final (ms): the
/// day's 00:00 UTC plus [`FINAL_AFTER_MS`].
pub fn final_ms(day: u32) -> u64 {
    u64::from(day).saturating_mul(DAY_MS).saturating_add(FINAL_AFTER_MS)
}

/// The alerts that hold at `now_ms` (the chain's clock) by `v`. `waiting`
/// gives what the daily path waits for on a day, if anything: a day it
/// holds for WAITING_FINALITY or WAITING_SOURCE raises neither
/// ATTEST_MISSED nor TDH_DAY_LATE. Nothing before rule version 5 is in
/// force.
pub fn alerts(v: &Attested, now_ms: u64, waiting: &dyn Fn(u32) -> Option<WaitReason>) -> Vec<TdhAlert> {
    let mut out = Vec::new();
    if !v.in_force {
        return out;
    }
    let at =
        |code: &'static str, day: Option<u32>, words: String| TdhAlert { code, day, level: AlertLevel::AL2, words };
    if let Some((day, since)) = v.lists_wait {
        if now_ms.saturating_sub(since) >= LISTS_WAIT_MS {
            out.push(at(TDH_LISTS_WAIT, None, lists_wait(day)));
        }
    }
    for d in &v.days {
        let date = crate::updates::date_words(d.day);
        // The chain's result: the applied one, else the one passing.
        if let Some(own) = d.own_root {
            let (chain, applied) = match d.applied_root {
                Some(r) => (Some(r), true),
                None => (d.passing_root, false),
            };
            if chain.is_some_and(|r| r != own) {
                out.push(at(TDH_DISAGREE, Some(d.day), disagree(&date, applied)));
            }
        }
        let waits = matches!(waiting(d.day), Some(WaitReason::WaitingFinality | WaitReason::WaitingSource));
        let late = !waits && now_ms >= final_ms(d.day).saturating_add(LATE_MS);
        if late && d.day > v.applied {
            out.push(at(TDH_DAY_LATE, Some(d.day), day_late(&date)));
        }
        // Nothing signed counts for the next day alone: an applied day this
        // computer signed before a restart reads as nothing signed here.
        let missed = !d.included
            && !waits
            && match d.signed_ms {
                Some(t) => now_ms >= t.saturating_add(LATE_MS),
                None => late && d.day == v.next && v.signs && v.keys > 0,
            };
        if missed {
            let words = match d.signed_ms {
                Some(_) => missed_unincluded(&date, d.abstained),
                None if d.closed_at_start => missed_closed_at_start(&date),
                None => missed_unsigned(&date),
            };
            out.push(at(ATTEST_MISSED, Some(d.day), words));
        }
    }
    out
}

/// TDH_DISAGREE's words for the TDH day `date` names (`Tue 24 Nov 2026`):
/// the chain `applied` a result other than this validator's, or it passes
/// in this round.
pub fn disagree(date: &str, applied: bool) -> String {
    let what = if applied {
        format!("The 6529 chain applied a TDH result for {date} that differs from this validator's.")
    } else {
        format!(
            "Most of the 6529 chain's weight attested a TDH result for {date} that differs from this validator's, \
             so the chain applies that result."
        )
    };
    format!(
        "{what} This validator follows the chain's result and works out the next day from it. If this shows for \
         more than an hour, report it."
    )
}

/// ATTEST_MISSED's words when this validator signed nothing for the day
/// `date` names.
pub fn missed_unsigned(date: &str) -> String {
    format!(
        "This validator hasn't attested the TDH of {date}, more than two hours after Ethereum's last block of that \
         day was final. Its block and vote awards for that day count only if it attests a result before the next \
         day applies. validator status says what the day is waiting for."
    )
}

/// ATTEST_MISSED's words when this validator signed nothing for the day
/// `date` names because its keys' attestations were closed for the round
/// at start: a key's signing record was missing, or older than the chain
/// shows.
pub fn missed_closed_at_start(date: &str) -> String {
    format!(
        "This validator hasn't attested the TDH of {date}: when it started, its key had no signing record here, or \
         an older one than the chain shows, so it attests again from the next UTC day. If this key was copied from \
         another computer, stop that one."
    )
}

/// ATTEST_MISSED's words when this validator signed the day `date` names
/// more than two hours ago and it isn't in a block yet. `abstained`: what
/// it signed says it couldn't work the day out, which earns no award
/// either way.
pub fn missed_unincluded(date: &str, abstained: bool) -> String {
    if abstained {
        format!(
            "More than two hours ago this validator told the 6529 chain it couldn't work out the TDH of {date}. That \
             isn't in a block on its chain yet. It keeps sending it to other validators. If this lasts, restart the \
             validator."
        )
    } else {
        format!(
            "This validator attested the TDH of {date} more than two hours ago, but its attestation isn't in a block \
             on its 6529 chain yet. It keeps sending it to other validators. Its block and vote awards for that day \
             count only once it is in a block, before the next day applies. If this lasts, restart the validator."
        )
    }
}

/// TDH_DAY_LATE's words for the TDH day `date` names.
pub fn day_late(date: &str) -> String {
    format!(
        "The 6529 chain on this computer hasn't applied the TDH of {date}, more than two hours after Ethereum's last \
         block of that day was final. The day applies once validators with more than two thirds of the chain's \
         weight attest one result. Blocks go on, and the day's awards are paid once it applies. If this lasts a day, \
         report it."
    )
}

/// TDH_LISTS_WAIT's words for the TDH day `day` whose lists the chain
/// waits for. They name the day, so a wait that lasts keeps one alert, and
/// its raise time, as long as it waits for that day.
pub fn lists_wait(day: u32) -> String {
    let date = crate::updates::date_words(day);
    format!(
        "The 6529 chain on this computer has waited more than 10 minutes for the lists of TDH day {day} ({date}) \
         from other validators. Until they come, it can't run the blocks after that day, so it doesn't vote or \
         propose. It asks another validator every 30 seconds. If this lasts an hour, report it."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{spec, AlertCode, Kind, Needs};

    const HOUR: u64 = 3_600_000;
    /// Rule version 5's first day, Tue 24 Nov 2026.
    const N: u32 = 20_781;
    const OWN: [u8; 32] = [1; 32];
    const OTHER: [u8; 32] = [2; 32];

    /// The head applied N - 1 with this computer's result; N is next.
    fn view() -> Attested {
        Attested {
            in_force: true,
            applied: N - 1,
            next: N,
            signs: true,
            keys: 1,
            days: vec![
                AttestedDay {
                    day: N - 1,
                    own_root: Some(OWN),
                    applied_root: Some(OWN),
                    signed_ms: Some(final_ms(N - 1)),
                    included: true,
                    ..AttestedDay::default()
                },
                AttestedDay { day: N, ..AttestedDay::default() },
                AttestedDay { day: N + 1, ..AttestedDay::default() },
            ],
            lists_wait: None,
        }
    }

    fn none(_: u32) -> Option<WaitReason> {
        None
    }

    fn ids(v: &Attested, now: u64, waiting: &dyn Fn(u32) -> Option<WaitReason>) -> Vec<(&'static str, Option<u32>)> {
        alerts(v, now, waiting).into_iter().map(|a| (a.code, a.day)).collect()
    }

    fn day(v: &mut Attested, d: u32) -> &mut AttestedDay {
        v.days.iter_mut().find(|x| x.day == d).expect("a day of the view")
    }

    /// A day that went to plan, and every case before rule version 5,
    /// raise nothing.
    #[test]
    fn a_day_that_goes_to_plan_raises_nothing() {
        let v = view();
        assert!(ids(&v, final_ms(N) + LATE_MS - 1, &none).is_empty());
        let mut done = view();
        let d = day(&mut done, N);
        (d.own_root, d.applied_root, d.signed_ms, d.included) = (Some(OWN), Some(OWN), Some(final_ms(N)), true);
        done.applied = N;
        done.next = N + 1;
        assert!(ids(&done, final_ms(N) + 10 * HOUR, &none).is_empty());
        // Before rule version 5 nothing at all, however late.
        let mut off = view();
        off.in_force = false;
        day(&mut off, N).own_root = Some(OWN);
        day(&mut off, N).passing_root = Some(OTHER);
        off.lists_wait = Some((N, 0));
        assert!(ids(&off, final_ms(N) + 10 * HOUR, &none).is_empty());
    }

    /// The final time is the day's 00:00 UTC plus 15 minutes: Tue 24 Nov
    /// 2026 00:15 UTC for N.
    #[test]
    fn the_final_time_is_the_days_start_plus_15_minutes() {
        assert_eq!(final_ms(N), 1_795_478_400_000 + 900_000);
        assert_eq!(crate::updates::date_words(N), "Tue 24 Nov 2026");
    }

    /// A passing or applied result other than this computer's: TDH_DISAGREE
    /// for that day, its words saying which; none while this computer has
    /// no result, or the chain none.
    #[test]
    fn another_result_passing_or_applied_is_a_disagreement() {
        let now = final_ms(N) + HOUR;
        let mut v = view();
        day(&mut v, N).passing_root = Some(OTHER);
        assert!(ids(&v, now, &none).is_empty(), "no own result yet: nothing to compare");
        day(&mut v, N).own_root = Some(OWN);
        let got = alerts(&v, now, &none);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].code, got[0].day, got[0].level), (TDH_DISAGREE, Some(N), AlertLevel::AL2));
        assert!(got[0].words.contains("Most of the 6529 chain's weight attested"), "{}", got[0].words);
        assert!(got[0].words.contains("Tue 24 Nov 2026"), "{}", got[0].words);
        // The same root passing: nothing.
        day(&mut v, N).passing_root = Some(OWN);
        assert!(ids(&v, now, &none).is_empty());
        // Applied, the applied root counts over a passing one.
        let mut a = view();
        day(&mut a, N - 1).applied_root = Some(OTHER);
        day(&mut a, N - 1).passing_root = Some(OWN);
        let got = alerts(&a, now, &none);
        assert_eq!((got[0].code, got[0].day), (TDH_DISAGREE, Some(N - 1)));
        assert!(
            got[0].words.starts_with("The 6529 chain applied a TDH result for Mon 23 Nov 2026"),
            "{}",
            got[0].words
        );
        // An ABSTAIN is no result: nothing to compare.
        let mut ab = view();
        day(&mut ab, N - 1).own_root = None;
        day(&mut ab, N - 1).applied_root = Some(OTHER);
        assert!(ids(&ab, now, &none).is_empty());
    }

    /// The next day not applied 2 hours after its final time: TDH_DAY_LATE,
    /// and for the day after it too once its own time comes; never for a
    /// day applied, and quiet while the daily path waits for Ethereum's
    /// finality or a data server.
    #[test]
    fn a_day_not_applied_two_hours_after_its_final_time_is_late() {
        let v = view();
        let due = final_ms(N) + LATE_MS;
        assert!(!ids(&v, due - 1, &none).contains(&(TDH_DAY_LATE, Some(N))));
        assert!(ids(&v, due, &none).contains(&(TDH_DAY_LATE, Some(N))));
        assert!(!ids(&v, due, &none).iter().any(|(c, d)| *c == TDH_DAY_LATE && *d != Some(N)));
        assert!(ids(&v, final_ms(N + 1) + LATE_MS, &none).contains(&(TDH_DAY_LATE, Some(N + 1))));
        let finality = |d: u32| (d == N).then_some(WaitReason::WaitingFinality);
        assert!(!ids(&v, due, &finality).contains(&(TDH_DAY_LATE, Some(N))), "Ethereum hasn't finalized");
        let source = |d: u32| (d == N).then_some(WaitReason::WaitingSource);
        assert!(!ids(&v, due, &source).contains(&(TDH_DAY_LATE, Some(N))));
        // Other waits don't hold it back.
        let history = |_: u32| Some(WaitReason::WaitingHistory);
        assert!(ids(&v, due, &history).contains(&(TDH_DAY_LATE, Some(N))));
        let words = &alerts(&v, due, &none).into_iter().find(|a| a.code == TDH_DAY_LATE).unwrap().words;
        assert!(
            words.contains("hasn't applied the TDH of Tue 24 Nov 2026") && words.ends_with("report it."),
            "{words}"
        );
    }

    /// Nothing signed for the next day 2 hours after its final time:
    /// ATTEST_MISSED, unless this computer may not sign, has no key on the
    /// roster, or the daily path waits for Ethereum.
    #[test]
    fn nothing_signed_for_the_next_day_is_missed() {
        let due = final_ms(N) + LATE_MS;
        let v = view();
        assert!(!ids(&v, due - 1, &none).contains(&(ATTEST_MISSED, Some(N))));
        let got = alerts(&v, due, &none);
        let a = got.iter().find(|a| a.code == ATTEST_MISSED).expect("missed");
        assert_eq!((a.day, a.level), (Some(N), AlertLevel::AL2));
        assert_eq!(a.words, missed_unsigned("Tue 24 Nov 2026"));
        for quiet in [
            Attested { signs: false, ..view() },
            Attested { keys: 0, ..view() },
            Attested { next: N + 1, applied: N, ..view() },
        ] {
            assert!(!ids(&quiet, due, &none).contains(&(ATTEST_MISSED, Some(N))), "{quiet:?}");
        }
        let finality = |d: u32| (d == N).then_some(WaitReason::WaitingFinality);
        assert!(!ids(&v, due, &finality).contains(&(ATTEST_MISSED, Some(N))));
        // The day after the next, and an applied day, never for nothing
        // signed.
        let later = final_ms(N + 1) + LATE_MS;
        assert!(!ids(&v, later, &none).contains(&(ATTEST_MISSED, Some(N + 1))));
        let mut restarted = view();
        (day(&mut restarted, N - 1).signed_ms, day(&mut restarted, N - 1).included) = (None, false);
        assert!(!ids(&restarted, later, &none).contains(&(ATTEST_MISSED, Some(N - 1))));
    }

    /// A round closed at start (chain-node's start floor: a key's signing
    /// record missing, or older than the chain shows): the same alert at
    /// the same time, in its own words, which say why and give the step.
    #[test]
    fn a_round_closed_at_start_says_why_nothing_is_signed() {
        let due = final_ms(N) + LATE_MS;
        let mut v = view();
        day(&mut v, N).closed_at_start = true;
        assert!(!ids(&v, due - 1, &none).contains(&(ATTEST_MISSED, Some(N))));
        let got = alerts(&v, due, &none);
        let a = got.iter().find(|a| a.code == ATTEST_MISSED).expect("missed");
        assert_eq!((a.day, a.level), (Some(N), AlertLevel::AL2));
        assert_eq!(a.words, missed_closed_at_start("Tue 24 Nov 2026"));
        assert!(a.words.contains("attests again from the next UTC day"), "{}", a.words);
        assert!(a.words.ends_with("If this key was copied from another computer, stop that one."), "{}", a.words);
        // Signed after all (a key not closed): the usual words.
        day(&mut v, N).signed_ms = Some(final_ms(N));
        let got = alerts(&v, due, &none);
        let a = got.iter().find(|a| a.code == ATTEST_MISSED).expect("missed");
        assert_eq!(a.words, missed_unincluded("Tue 24 Nov 2026", false));
    }

    /// Signed but not on the chain 2 hours later: ATTEST_MISSED, whatever
    /// the day's final time; cleared once it is on the chain. A signature
    /// in time clears the nothing-signed case.
    #[test]
    fn signed_but_not_on_the_chain_two_hours_later_is_missed() {
        let signed = final_ms(N) + 3 * HOUR;
        let mut v = view();
        day(&mut v, N).signed_ms = Some(signed);
        assert!(!ids(&v, signed + LATE_MS - 1, &none).contains(&(ATTEST_MISSED, Some(N))), "signed: not yet");
        let got = alerts(&v, signed + LATE_MS, &none);
        let a = got.iter().find(|a| a.code == ATTEST_MISSED).expect("missed");
        assert!(a.words.contains("isn't in a block") && a.words.contains("awards"), "{}", a.words);
        day(&mut v, N).included = true;
        assert!(!ids(&v, signed + LATE_MS, &none).contains(&(ATTEST_MISSED, Some(N))));
        // An ABSTAIN not on the chain: its own words, no award promised.
        let mut ab = view();
        (day(&mut ab, N).signed_ms, day(&mut ab, N).abstained) = (Some(signed), true);
        let got = alerts(&ab, signed + LATE_MS, &none);
        let a = got.iter().find(|a| a.code == ATTEST_MISSED).expect("missed");
        assert!(a.words.contains("couldn't work out") && !a.words.contains("awards"), "{}", a.words);
        // The late-credit signature of an applied day counts as well.
        let mut late = view();
        (day(&mut late, N - 1).signed_ms, day(&mut late, N - 1).included) = (Some(signed), false);
        assert!(ids(&late, signed + LATE_MS, &none).contains(&(ATTEST_MISSED, Some(N - 1))));
    }

    /// The list wait: TDH_LISTS_WAIT from its tenth minute, naming its day.
    #[test]
    fn a_list_wait_of_ten_minutes_is_alerted() {
        let since = final_ms(N);
        let mut v = view();
        v.lists_wait = Some((N - 1, since));
        assert!(!ids(&v, since + LISTS_WAIT_MS - 1, &none).contains(&(TDH_LISTS_WAIT, None)));
        let got = alerts(&v, since + LISTS_WAIT_MS, &none);
        let a = got.iter().find(|a| a.code == TDH_LISTS_WAIT).expect("raised");
        assert_eq!((a.day, a.level), (None, AlertLevel::AL2));
        assert!(a.words.contains("TDH day 20780 (Mon 23 Nov 2026)"), "{}", a.words);
    }

    /// Each code's rows: AL2, about a day or (TDH_LISTS_WAIT) not, ended by
    /// its owner, needing the holder once it has lasted.
    #[test]
    fn their_rows() {
        use AlertLevel::{AL1, AL2, AL3, AL4};
        for (code, dated, needs) in [
            (AlertCode::TdhDisagree, true, Needs::AfterHeld(3_600)),
            (AlertCode::AttestMissed, true, Needs::AfterHeld(3_600)),
            (AlertCode::TdhDayLate, true, Needs::AfterHeld(86_400)),
            (AlertCode::TdhListsWait, false, Needs::AfterHeld(3_600)),
        ] {
            assert!(CODES.contains(&code.as_str()));
            let day = dated.then_some(N);
            let row = spec(code, day, AL2).expect("a row");
            assert_eq!(row.needs, needs, "{code}");
            assert_eq!(row.ends_at, None, "{code}: the daily path's stages don't end it");
            assert_eq!(row.kind, if dated { Kind::Day } else { Kind::Condition }, "{code}");
            for level in [AL1, AL3, AL4] {
                assert!(spec(code, day, level).is_none(), "{code} {level:?}");
            }
            assert!(spec(code, (!dated).then_some(N), AL2).is_none(), "{code}: one shape");
        }
    }

    /// The words read as one line each, name no code, and keep to the
    /// writing rules' sentence length.
    #[test]
    fn the_words_are_plain() {
        let date = "Tue 24 Nov 2026";
        for w in [
            disagree(date, true),
            disagree(date, false),
            missed_unsigned(date),
            missed_unincluded(date, false),
            missed_unincluded(date, true),
            day_late(date),
            lists_wait(N),
        ] {
            assert!(!w.contains('\n') && !w.contains("  "), "{w}");
            assert!(!CODES.iter().any(|c| w.contains(c)), "{w}");
            for s in w.split(". ") {
                assert!(s.split_whitespace().count() <= 30, "{s}");
            }
        }
    }
}
