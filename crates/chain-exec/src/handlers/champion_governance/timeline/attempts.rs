//! P61, The schedule. Count attempts in slots on one accepted branch.
//! A list here has already passed the record checks. Its first inclusion
//! wins, including within a block. No tip-local timer participates.
use super::{History, Timeline};
use crate::{consensus::ffg::Finality, typed::Record as _};
use chain_state::{keys, records};
use chain_tx::{
    champion_keys::{switch_opens, term_start, CHAMPION_TERM_MS},
    hash::{B32, ZERO32},
    schedule::Schedule,
};

const HOUR: u64 = 3_600_000;
const DAY: u64 = 24 * HOUR;
const SEATS: u32 = 32;
const THRESHOLD: u32 = 2 * SEATS / 3 + 1;
const TURNS: u32 = 64;
const STRIDE: u32 = (2 * TURNS).div_ceil(SEATS) * SEATS + 1;
const WAIT: u64 = 60;
const TURN: u64 = 30;

fn floor(elapsed_ms: u64) -> u16 {
    // champion-keys::floor::SCHEDULE, rounded up before clamping.
    let n = match elapsed_ms / HOUR {
        0..=23 => 124,
        24..=47 => 116,
        48..=71 => 108,
        72..=119 => 100,
        120..=167 => 94,
        _ => 90,
    };
    (n * SEATS).div_ceil(128).clamp(THRESHOLD + 1, SEATS) as u16
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Attempt {
    pub trigger_slot: u64,
    pub start: u64,
    pub round2: Option<u64>,
    pub first: Option<B32>,
    pub second: Option<B32>,
    pub next_draw: Option<u64>,
    pub floor: u16,
    pub results_start: Option<u64>,
    pub results_end: Option<u64>,
    number: u32,
    term_end: u64,
    live_until: u64,
}

/// Issued only while verifying an accepted list in its own parent timeline.
/// A replay reconstructs this value. No raw cursor enters from storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Cursor {
    number: u32,
    start: u64,
    trigger: u64,
}

impl Cursor {
    pub(super) fn matches(&self, list: &chain_tx::champion_keys::ChampionList, slot: u64) -> bool {
        self.number == list.attempt && self.trigger < self.start && self.start <= slot
    }
}

impl Attempt {
    pub(super) fn cursor(&self) -> Cursor {
        Cursor { number: self.number, start: self.start, trigger: self.trigger_slot }
    }

    fn first_turn(&self, step: u8) -> Option<u32> {
        let base = self.number.checked_mul(STRIDE)?;
        match step {
            1 => Some(base),
            2 => base.checked_add(TURNS),
            _ => None,
        }
    }
    pub(crate) fn short_allowed(&self, turn: u32) -> bool {
        self.first_turn(2) == Some(turn)
    }

    pub(crate) fn accepts(&self, step: u8, turn: u32, slot: u64) -> bool {
        if slot >= self.term_end || self.next_draw.is_some_and(|cut| slot >= cut) {
            return false;
        }
        let Some(base) = self.first_turn(step) else { return false };
        let Some(k) = turn.checked_sub(base).filter(|&k| k < TURNS) else { return false };
        let start = match step {
            1 if self.round2.is_none_or(|b| slot < b) => self.start,
            2 => match self.round2 {
                Some(b) => b,
                None => return false,
            },
            _ => return false,
        };
        let from = if k == 0 { 0 } else { WAIT + TURN * u64::from(k) };
        let until = WAIT + TURN * u64::from((k + 2).min(TURNS));
        slot.checked_sub(start).is_some_and(|t| (from..until).contains(&t))
    }

    /// Applies to the results interval only. A later endorsement or
    /// installation of a key already taken need not land inside it.
    pub(crate) fn valid_result(&self, slot: u64) -> bool {
        self.results_start.zip(self.results_end).is_some_and(|(start, end)| (start..end).contains(&slot))
    }
}

#[derive(Clone, Copy)]
struct Row {
    slot: u64,
    tx: B32,
    turn: u32,
    dealers: u16,
    short: bool,
}

fn next(s: &Schedule, slot: u64) -> Option<u64> {
    s.epoch_first_slot(s.epoch(slot)?.checked_add(3)?)
}

fn starts(s: &Schedule, trigger: u64) -> Option<u64> {
    s.epoch_first_slot(s.epoch(trigger)?.checked_add(5)?)
}

fn window(release_ms: u64, term: u32) -> Option<(u64, u64, u64)> {
    let from = if term == 0 { release_ms } else { switch_opens(release_ms, term - 1)? };
    let start = term_start(release_ms, term)?;
    Some((from, start.checked_add(7 * DAY)?, start.checked_add(CHAMPION_TERM_MS)?))
}

#[derive(Clone, Copy)]
enum Source {
    // Tests compare indexed advancement with the exhaustive reference.
    #[cfg(test)]
    All,
    Indexed(Option<Cursor>),
}

#[cfg(test)]
fn resolve_on(
    (s, at_ms): (&Schedule, u64),
    window: (u64, u64, u64),
    attempt: impl Into<Option<u32>>,
    first_trigger: u64,
    row: impl Fn(u32, u8) -> Option<Row>,
    crossing: impl Fn(u64) -> Option<u64>,
    finalized: impl Fn(u64, u64) -> Option<bool>,
) -> Option<Attempt> {
    resolve_from((s, at_ms), window, attempt, (first_trigger, Source::All), row, crossing, finalized)
}

fn resolve_from(
    (s, at_ms): (&Schedule, u64),
    window: (u64, u64, u64),
    attempt: impl Into<Option<u32>>,
    (first_trigger, source): (u64, Source),
    row: impl Fn(u32, u8) -> Option<Row>,
    crossing: impl Fn(u64) -> Option<u64>,
    finalized: impl Fn(u64, u64) -> Option<bool>,
) -> Option<Attempt> {
    let requested = attempt.into();
    let mut latest = None;
    let (origin, mut due, end_ms) = window;
    if requested.is_none() && at_ms >= end_ms {
        return None;
    }
    let end = s.slot_at_ms(end_ms)?;
    let now = s.slot_at_ms(at_ms)?.min(end.checked_sub(1)?);
    if s.slot_start_ms(first_trigger)? < origin || first_trigger >= end {
        return None;
    }
    let mut trigger = first_trigger;
    let mut start = starts(s, trigger)?;
    let mut number = 0u32;
    if let Source::Indexed(Some(cursor)) = source {
        if cursor.trigger < first_trigger
            || cursor.start < starts(s, cursor.trigger)?
            || requested.is_some_and(|n| cursor.number > n)
        {
            return None;
        }
        number = cursor.number;
        trigger = cursor.trigger;
        start = cursor.start;
        let ms = s.slot_start_ms(start)?;
        if ms >= due {
            due = due.checked_add(((ms - due) / DAY + 1).checked_mul(DAY)?)?;
        }
    }
    let mut draw = None;
    loop {
        // Several elapsed intervals may share the same first accepted
        // block. This creates one draw, not any fictitious attempts.
        if draw.is_none() && due < end_ms && due <= at_ms {
            let cut = crossing(due)?;
            let ms = s.slot_start_ms(cut)?;
            if ms < due {
                return None;
            }
            let intervals = ms.checked_sub(due)?.checked_div(DAY)?.checked_add(1)?;
            due = due.checked_add(intervals.checked_mul(DAY)?)?;
            if cut < end {
                draw = Some(cut);
            }
        }
        if let Some(cut) = draw.filter(|&cut| start >= cut) {
            trigger = cut;
            start = starts(s, trigger)?;
            draw = None;
            continue;
        }
        // Chronology advances by at least a slot per attempt. Never
        // iterate to an arbitrary untrusted attempt counter.
        if start > now {
            return latest;
        }
        // The ordered range ends at the requested attempt. If its
        // predecessor is older (or absent), all intervening rounds are
        // empty. Jump whole empty intervals without reading historical
        // rows, never crossing a redraw or a schedule change.
        let has_entry = match source {
            #[cfg(test)]
            Source::All => true,
            Source::Indexed(ref cursor) => cursor.is_some_and(|c| c.number == number),
        };
        if !has_entry && s.epoch_first_slot(s.epoch(start)?)? == start {
            let expire = start.checked_add(WAIT + TURN * u64::from(TURNS))?;
            let stride = next(s, expire)?.checked_sub(start)?;
            let bound = s
                .entries()
                .iter()
                .find(|e| e.activation_slot > start)
                .map_or(u64::MAX, |e| e.activation_slot - 1)
                .min(draw.map_or(u64::MAX, |d| d - 1))
                .min(now);
            let skip =
                (bound - start).checked_div(stride)?.min(u64::from(requested.unwrap_or(u32::MAX).checked_sub(number)?));
            if skip > 0 {
                number = number.checked_add(u32::try_from(skip).ok()?)?;
                start = start.checked_add(skip.checked_mul(stride)?)?;
            }
        }
        let mut a = Attempt {
            trigger_slot: trigger,
            start,
            round2: None,
            first: None,
            second: None,
            next_draw: draw,
            floor: floor(s.slot_start_ms(start)?.checked_sub(origin)?),
            results_start: None,
            results_end: None,
            number,
            term_end: end,
            live_until: end.min(draw.unwrap_or(end)),
        };
        let expires = |w: u64| w.checked_add(WAIT + TURN * u64::from(TURNS));
        let following = match has_entry.then(|| row(number, 1)).flatten() {
            None => {
                let l = expires(start)?;
                a.live_until = a.live_until.min(l);
                next(s, l)?
            }
            Some(r1) => {
                if r1.short || !a.accepts(1, r1.turn, r1.slot) || r1.slot > now {
                    return None;
                }
                a.first = Some(r1.tx);
                let b = next(s, r1.slot)?;
                if r1.dealers < a.floor {
                    a.live_until = a.live_until.min(r1.slot);
                    b
                } else {
                    a.round2 = Some(b);
                    match row(number, 2) {
                        None => {
                            let l = expires(b)?;
                            a.live_until = a.live_until.min(l);
                            next(s, l)?
                        }
                        Some(r2) => {
                            if !a.accepts(2, r2.turn, r2.slot)
                                || r2.slot > now
                                || (r2.short && !a.short_allowed(r2.turn))
                            {
                                return None;
                            }
                            let c = next(s, r2.slot)?;
                            if r2.short {
                                a.live_until = a.live_until.min(r2.slot);
                                a.second = Some(r2.tx);
                                c
                            } else {
                                let finish = c.checked_add(WAIT)?;
                                let valid = match draw {
                                    Some(x) if x < finish => finalized(x, r2.slot)?,
                                    _ => true,
                                };
                                if valid {
                                    a.second = Some(r2.tx);
                                    a.results_start = Some(c);
                                    a.results_end = Some(finish.min(end));
                                    a.live_until = finish.min(end);
                                }
                                finish
                            }
                        }
                    }
                }
            }
        };
        if requested == Some(number) {
            return Some(a);
        }
        if requested.is_none() && now < a.live_until {
            // The most recent running draw wins. A final R2 of an older
            // one may still be producing results as its successor begins.
            if a.next_draw.is_none_or(|cut| now < cut) {
                return Some(a);
            }
            latest = Some(a);
        }
        if following <= start {
            return None;
        }
        number = number.checked_add(1)?;
        start = following;
    }
}

// The first accepted block at or after the deadline. No synthetic height
// for empty slots. The candidate may itself be the crossing, in which
// case it admits no lists and supplies no finalized evidence yet.
fn crossing(t: &Timeline<'_>, ms: u64) -> Option<u64> {
    let p = t.parent();
    if p.time_ms < ms {
        return (t.at_ms >= ms).then(|| t.schedule().slot_at_ms(t.at_ms))?;
    }
    let v = t.view();
    let h = v.height_at_or_before(&p.root, ms.checked_sub(1)?)?.checked_add(1)?;
    let point = v.checkpoint(&p.root, h)?;
    (point.time_ms >= ms && h <= p.height).then(|| t.schedule().slot_at_ms(point.time_ms))?
}

fn final_at(t: &Timeline<'_>, slot: u64, second: u64) -> Option<bool> {
    let s = t.schedule();
    let ms = s.slot_start_ms(slot)?;
    if ms == t.at_ms {
        return Some(false);
    }
    let p = t.parent();
    let v = t.view();
    let h = v.height_at_or_before(&p.root, ms)?;
    let at = v.checkpoint(&p.root, h)?;
    let key = keys::finality();
    let proof = v.proof(&at, &key)?;
    if at.time_ms != ms
        || proof.fields.height != h
        || proof.fields.native_time != ms
        || proof.fields.network_id != at.network
        || proof.fields.rule_version != at.rule_version
        || proof.proof.state_key != key
    {
        return None;
    }
    proof.verify(&at.root).ok()?;
    let f = Finality::from_fields(&records::decode_value_at(&key, proof.proof.value.as_deref()?).ok()?)?.finalized;
    let horizon = s.epoch_first_slot(f.epoch)?;
    if f.root == ZERO32 || horizon >= slot {
        return None;
    }
    if horizon < t.first_slot() {
        return Some(false);
    }
    let height = v.height_at_or_before(&p.root, s.slot_start_ms(horizon)?)?;
    let last = v.checkpoint(&p.root, height)?;
    if last.root != f.root || last.height >= h {
        return None;
    }
    Some(last.time_ms >= s.slot_start_ms(second)?)
}

pub(crate) fn resolve(
    t: &Timeline<'_>,
    champion: &B32,
    term: u32,
    attempt: impl Into<Option<u32>>,
    release_ms: u64,
    first_trigger: u64,
) -> Option<Attempt> {
    let attempt = attempt.into();
    let cursor = t
        .rows
        .cursors
        .range((*champion, term, 0)..=(*champion, term, attempt.unwrap_or(u32::MAX)))
        .next_back()
        .map(|(_, v)| *v);
    let row = |n, step| {
        let (slot, _, _, tx, list) = t.first_round(champion, term, n, step)?;
        Some(Row {
            slot,
            tx,
            turn: list.turn,
            dealers: list.seats.iter().map(|b| b.count_ones() as u16).sum(),
            short: list.mark == 1,
        })
    };
    resolve_from(
        (t.schedule(), t.at_ms),
        window(release_ms, term)?,
        attempt,
        (first_trigger, Source::Indexed(cursor)),
        row,
        |ms| crossing(t, ms),
        |draw, second| final_at(t, draw, second),
    )
}

impl Timeline<'_> {
    fn active_round(&self, champion: &B32, term: u32, n: Option<u32>) -> Option<Attempt> {
        let (release, trigger) = super::draw_history::issuance::joint::start(self, champion, term)?;
        if !chain_tx::champion_keys::in_reach(release, self.at_ms, term)
            || records::exists(self.state(), &keys::champion_term_key(champion, term)).ok()?
        {
            return None;
        }
        let candidate = resolve(self, champion, term, n, release, trigger)?;
        let slot = self.schedule().slot_at_ms(self.at_ms)?;
        (candidate.start <= slot && slot < candidate.live_until).then_some(candidate)
    }

    /// Newest running attempt, excluding the gaps after expiry or short
    /// records and any term for which the accepted state already has a key.
    pub fn current_attempt(&self, champion: &B32, term: u32) -> Option<u32> {
        self.active_round(champion, term, None).map(|a| a.number)
    }

    /// An earlier draw may still be live only through its proved R2 grace.
    pub fn active_attempt(&self, champion: &B32, term: u32, n: u32) -> bool {
        self.active_round(champion, term, Some(n)).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_tx::{ids::NETWORK_ID_CHAIN_1, schedule::decode_schedule_file};
    fn schedule() -> Schedule {
        let rows = decode_schedule_file(include_bytes!("../../../../../chain-node/release/schedule.bin")).unwrap();
        Schedule::new(rows, NETWORK_ID_CHAIN_1)
    }
    fn base(s: &Schedule) -> u64 {
        s.entries().iter().find(|e| e.rule_version == 19).unwrap().activation_slot
    }
    fn first(s: &Schedule, trigger: u64, n: u32, rows: &[(u32, u8, Row)], now: u64) -> Option<Attempt> {
        resolve_on(
            (s, s.slot_start_ms(now)?),
            window(s.slot_start_ms(trigger)?, 0)?,
            n,
            trigger,
            |n, k| rows.iter().find(|x| (x.0, x.1) == (n, k)).map(|x| x.2),
            |ms| s.slot_at_ms(ms),
            |_, _| Some(true),
        )
    }
    fn record(slot: u64, turn: u32, dealers: u16, short: bool) -> Row {
        Row { slot, tx: [turn as u8 + 1; 32], turn, dealers, short }
    }
    #[test]
    fn compact_floor_and_cap_are_relative_to_their_own_origins() {
        assert_eq!((SEATS, THRESHOLD, STRIDE), (32, 22, 129));
        for (h, a, b) in [(24, 31, 29), (48, 29, 27), (72, 27, 25), (120, 25, 24), (168, 24, 23)] {
            assert_eq!(floor(h * HOUR - 1), a);
            assert_eq!(floor(h * HOUR), b);
            assert_eq!(floor(h * HOUR + 1), b);
        }
        assert_eq!(floor(0), 31);
        assert_eq!(floor(1), 31);
        assert_eq!(floor(u64::MAX), 23);
        for term in [0, 1, 7, 1023] {
            let (opening, cap, end) = window(1, term).unwrap();
            assert_eq!(cap - opening, if term == 0 { 168 * HOUR } else { 240 * HOUR });
            assert_eq!(end - cap, 23 * DAY);
        }
        assert!(window(u64::MAX, 1).is_none());
    }
    #[test]
    fn each_turn_keeps_its_wait_and_exactly_one_carry_turn() {
        let s = schedule();
        let origin = base(&s);
        let a = starts(&s, origin).unwrap();
        let blank = first(&s, origin, 0, &[], a).unwrap();
        assert!(first(&s, origin, 0, &[], a - 1).is_none());
        for offset in 0..64u32 {
            let from = if offset == 0 { 0 } else { 60 + u64::from(offset) * 30 };
            let until = 60 + u64::from((offset + 2).min(64)) * 30;
            assert!(!blank.accepts(1, offset, a + from - 1));
            assert!(blank.accepts(1, offset, a + from));
            assert!(blank.accepts(1, offset, a + until - 1));
            assert!(!blank.accepts(1, offset, a + until));
        }
        assert!(!blank.accepts(1, 64, a));
        assert!(!blank.accepts(2, 64, a));
        let b = next(&s, a).unwrap();
        let got = first(&s, origin, 0, &[(0, 1, record(a, 0, 31, false))], b).unwrap();
        assert_eq!(got.round2, Some(b));
        assert!(!got.accepts(1, 0, b));
        assert!(got.accepts(2, 64, b));
        assert!(got.short_allowed(64));
        assert!(!got.short_allowed(65));
        assert!(!got.accepts(2, 64, b + 120));
    }
    #[test]
    fn no_record_short_and_success_rounds_select_distinct_following_starts() {
        let s = schedule();
        let x = base(&s);
        let a = starts(&s, x).unwrap();
        let l = a + WAIT + 64 * TURN;
        let after = next(&s, l).unwrap();
        let b = next(&s, a).unwrap();
        let c = next(&s, b).unwrap();
        let ok = record(a, 0, 31, false);
        for (rows, expected) in [
            (vec![], after),
            (vec![(0, 1, record(a, 0, 30, false))], b),
            (vec![(0, 1, ok)], next(&s, b + WAIT + 64 * TURN).unwrap()),
            (vec![(0, 1, ok), (0, 2, record(b, 64, 23, true))], c),
            (vec![(0, 1, ok), (0, 2, record(b, 64, 31, false))], c + WAIT),
        ] {
            assert!(first(&s, x, 1, &rows, expected - 1).is_none());
            let r = first(&s, x, 1, &rows, expected).unwrap();
            assert_eq!(r.start, expected);
            assert!(!r.accepts(1, 0, expected));
            assert!(r.accepts(1, 129, expected));
        }
        let rows = [(0, 1, ok), (0, 2, record(b, 64, 31, false))];
        let got = first(&s, x, 0, &rows, c + WAIT).unwrap();
        assert!(!got.valid_result(c - 1));
        assert!(got.valid_result(c));
        assert!(got.valid_result(c + WAIT - 1));
        assert!(!got.valid_result(c + WAIT));
        assert!(first(&s, x, u32::MAX, &[], l).is_none());
    }
    #[test]
    fn redraws_use_the_actual_crossing_and_grace_requires_proved_finality() {
        let s = schedule();
        let x = base(&s);
        let a = starts(&s, x).unwrap();
        let b = next(&s, a).unwrap();
        let c = next(&s, b).unwrap();
        let crossing = b + 3;
        let resolve = |n, prior: Option<bool>| {
            resolve_on(
                (&s, s.slot_start_ms(c + 100)?),
                (s.slot_start_ms(x)?, s.slot_start_ms(b + 1)?, s.slot_start_ms(x + 3000)?),
                n,
                x,
                |n, k| match (n, k) {
                    (0, 1) => Some(record(a, 0, 31, false)),
                    (0, 2) => Some(record(b, 64, 31, false)),
                    _ => None,
                },
                |_| Some(crossing),
                |at, slot| {
                    assert_eq!((at, slot), (crossing, b));
                    prior
                },
            )
        };
        let held = resolve(0, Some(true)).unwrap();
        assert_eq!(held.next_draw, Some(crossing));
        assert!(held.valid_result(c + 59));
        assert!(!held.valid_result(c + 60));
        assert!(!held.accepts(2, 64, crossing));
        assert!(held.accepts(2, 64, crossing - 1));
        assert!(resolve(0, Some(false)).unwrap().second.is_none());
        assert!(resolve(0, None).is_none());
        for prior in [true, false] {
            let redrawn = resolve(1, Some(prior)).unwrap();
            assert_eq!((redrawn.trigger_slot, redrawn.start), (crossing, starts(&s, crossing).unwrap()));
            assert!(redrawn.accepts(1, 129, redrawn.start));
        }
    }
    #[test]
    fn term_cap_daily_redraw_and_slot_gaps_never_reset_attempts() {
        let s = schedule();
        let x = base(&s);
        let cap = x + 7 * 2880;
        for cut in [cap, cap + 2880, cap + 2 * 2880] {
            for now in [cut - 1, cut, cut + 1] {
                let last = (0..120).map_while(|n| first(&s, x, n, &[], now)).last().unwrap();
                assert_eq!(last.next_draw == Some(cut), now >= cut);
                if now >= cut {
                    assert!(!last.accepts(1, last.first_turn(1).unwrap(), now));
                }
            }
            let start = starts(&s, cut).unwrap();
            let last = (0..120).map_while(|n| first(&s, x, n, &[], start)).last().unwrap();
            assert_eq!((last.trigger_slot, last.start), (cut, start));
            assert!(last.number > 0);
        }
    }

    #[test]
    fn current_never_promotes_a_future_gap_or_extends_an_exhausted_attempt() {
        let s = schedule();
        let x = base(&s);
        let a = starts(&s, x).unwrap();
        let b = next(&s, a).unwrap();
        let c = next(&s, b).unwrap();
        let expiry = a + WAIT + TURN * u64::from(TURNS);
        let now = |slot, records: &[(u32, u8, Row)]| {
            resolve_on(
                (&s, s.slot_start_ms(slot)?),
                window(s.slot_start_ms(x)?, 0)?,
                None,
                x,
                |n, k| records.iter().find(|r| (r.0, r.1) == (n, k)).map(|r| r.2),
                |ms| s.slot_at_ms(ms),
                |_, _| Some(true),
            )
            .map(|r| r.number)
        };
        assert_eq!(now(a - 1, &[]), None);
        assert_eq!(now(a, &[]), Some(0));
        assert_eq!(now(expiry - 1, &[]), Some(0));
        assert_eq!(now(expiry, &[]), None);
        assert_eq!(now(next(&s, expiry).unwrap(), &[]), Some(1));
        assert_eq!(now(a, &[(0, 1, record(a, 0, 29, false))]), None);
        let r1 = record(a, 0, 31, false);
        assert_eq!(now(b, &[(0, 1, r1), (0, 2, record(b, 64, 25, true))]), None);
        assert_eq!(now(c, &[(0, 1, r1), (0, 2, record(b, 64, 25, true))]), Some(1));
        let results = [(0, 1, r1), (0, 2, record(b, 64, 31, false))];
        assert_eq!(now(c + 59, &results), Some(0));
        assert_eq!(now(c + 60, &results), Some(1));
        assert_eq!(now(x + 30 * 2880, &[]), None);
    }

    #[test]
    fn cursor_jump_agrees_with_exhaustive_walk_without_extra_list_reads() {
        use std::cell::Cell;
        let s = schedule();
        let x = base(&s);
        let a = starts(&s, x).unwrap();
        let b = next(&s, a).unwrap();
        let pair = |n, k| match (n, k) {
            (0, 1) => Some(record(a, 0, 31, false)),
            (0, 2) => Some(record(b, 64, 31, false)),
            _ => None,
        };
        let w = window(s.slot_start_ms(x).unwrap(), 0).unwrap();
        let cursor = Cursor { number: 0, start: a, trigger: x };
        for known in [None, Some(cursor)] {
            for offset in [0, 39, 40, 100, 1999, 2000, 20159, 20160, 20161, 23040, 28 * 2880, 30 * 2880 - 1] {
                let now = s.slot_start_ms(x + offset).unwrap();
                for req in
                    [None, Some(0), Some(1), Some(3), Some(9), Some(17), Some(22), Some(38), Some(54), Some(u32::MAX)]
                {
                    let rows = |n, k| known.and_then(|_| pair(n, k));
                    let expected = resolve_on((&s, now), w, req, x, rows, |ms| s.slot_at_ms(ms), |_, _| Some(true));
                    let reads = Cell::new(0);
                    let actual = resolve_from(
                        (&s, now),
                        w,
                        req,
                        (x, Source::Indexed(known)),
                        |n, k| {
                            reads.set(reads.get() + 1);
                            rows(n, k)
                        },
                        |ms| s.slot_at_ms(ms),
                        |_, _| Some(true),
                    );
                    assert_eq!(actual, expected, "{known:?} {offset} {req:?}");
                    assert!(reads.get() <= 2);
                }
            }
        }
    }
}
