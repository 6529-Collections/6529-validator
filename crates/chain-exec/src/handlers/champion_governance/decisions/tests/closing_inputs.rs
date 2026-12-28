//! Bounded input adapter for an authenticated Champion vote close.
//!
//! The caller independently verifies the point, complete domain commitments,
//! counts and every supplied page against historical state. A page submitted
//! by a voter is not a source of authority. This fixture neither verifies
//! signatures nor assigns state keys. It separates page validation from tally.

use super::super::Point;
use chain_tx::hash::B32;

// Limit on work per adapter step, not a limit on the number of voters.
const CHUNK: usize = 64;

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Basis {
    Tdh,
    OnePerMember,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct View {
    network: B32,
    rules: u32,
    champion: B32,
    kind: u16,
    version: u32,
    action: B32,
    source: B32,
    proposed: Point,
    ranking: B32,
    basis: Basis,
    opens: u64,
    closes: u64,
    close_point: Point,
    root: B32,
    registration: B32,
    group: B32,
    group_version: u32,
    completed_cycle: u64,
    weight_source: B32,
    conflicts: B32,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Totals {
    raw: u64,
    bytes: u64,
    emitted: u64,
    weight: u128,
}

impl Totals {
    const EMPTY: Self = Self { raw: 0, bytes: 0, emitted: 0, weight: 0 };

    fn votes(count: u64, bytes: u64) -> Self {
        Self { raw: count, bytes, emitted: count, weight: 0 }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
struct Expected {
    view: View,
    // The candidate domain and the cast domain have distinct coverage.
    domain: B32,
    totals: Totals,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum Missing {
    Evidence,
    Position,
    Sequence,
    Order,
    Bounds,
    Amount,
    Overflow,
    Choice,
    Trailing,
    Incomplete,
    Unavailable,
}

struct Record<T> {
    raw: Vec<u8>,
    value: T,
}

#[derive(Debug, PartialEq, Eq)]
struct Checked<T> {
    raw: Vec<u8>,
    item: Option<T>,
}

struct Page<T> {
    at: View,
    domain: B32,
    first: u64,
    end: bool,
    // Terminal coverage attestation belongs to the exact same point and domain.
    terminal: Option<Expected>,
    // Reader bounds its allocation while decoding. The adapter checks again.
    rows: Vec<Record<T>>,
}

trait Input {
    type Output;
    fn id(&self) -> B32;
    fn resolve(&self, at: &View) -> Result<Option<(Self::Output, u128)>, Missing>;
}

// Each identity has exactly one authenticated effective weight at close.
// The upstream TDH producer must already have handled transfers and routes.
// A wallet, a proxy and an old balance must never become independent rows.
#[derive(Clone, Copy, Debug)]
struct Member {
    identity: B32,
    // Each tuple carries the exact queried identity. None means unavailable.
    member: Option<(B32, bool)>,
    excluded: Option<(B32, bool)>,
    effective: Option<(B32, u64, u128)>,
}

impl Input for Member {
    type Output = (B32, u128);

    fn id(&self) -> B32 {
        self.identity
    }

    fn resolve(&self, at: &View) -> Result<Option<(Self::Output, u128)>, Missing> {
        let (subject, member) = self.member.ok_or(Missing::Evidence)?;
        let (party, excluded) = self.excluded.ok_or(Missing::Evidence)?;
        if subject != self.identity || party != self.identity {
            return Err(Missing::Position);
        }
        let weight = match at.basis {
            Basis::OnePerMember => 1,
            Basis::Tdh => {
                let (owner, cycle, amount) = self.effective.ok_or(Missing::Evidence)?;
                if owner != self.identity || cycle != at.completed_cycle {
                    return Err(Missing::Position);
                }
                amount
            }
        };
        if !member || excluded || weight == 0 {
            return Ok(None);
        }
        Ok(Some(((self.identity, weight), weight)))
    }
}

#[derive(Clone, Copy, Debug)]
struct CastAt {
    identity: B32,
    action: B32,
    source: B32,
    accepted: Point,
    // Requires the authenticated acceptance time, not a claimed phone clock.
    when: Option<u64>,
    choice: u8,
}

impl Input for CastAt {
    type Output = (B32, u8, u64);

    fn id(&self) -> B32 {
        self.identity
    }

    fn resolve(&self, at: &View) -> Result<Option<(Self::Output, u128)>, Missing> {
        let when = self.when.ok_or(Missing::Evidence)?;
        if self.action != at.action
            || self.source != at.source
            || self.accepted <= at.proposed
            || self.accepted > at.close_point
            || when < at.opens
            || when >= at.closes
        {
            return Err(Missing::Position);
        }
        // The paired tally checks the actual number of pre-signed choices.
        if !(1..=8).contains(&self.choice) {
            return Err(Missing::Choice);
        }
        Ok(Some(((self.identity, self.choice, when), 0)))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Reading,
    End,
    Failed,
}

struct Cursor<T: Input> {
    _records: std::marker::PhantomData<fn() -> T>,
    expected: Expected,
    progress: Totals,
    previous: Option<B32>,
    phase: Phase,
}

impl<T: Input> Cursor<T> {
    fn begin(expected: Expected) -> Result<Self, Missing> {
        let v = expected.view;
        if v.opens >= v.closes
            || v.proposed > v.close_point
            || v.action == [0; 32]
            || v.source == [0; 32]
            || expected.totals.emitted > expected.totals.raw
        {
            return Err(Missing::Bounds);
        }
        Ok(Self {
            _records: std::marker::PhantomData,
            expected,
            progress: Totals::EMPTY,
            previous: None,
            phase: Phase::Reading,
        })
    }

    // One bounded unit of work. No output from a bad page is consumed. Failure
    // invalidates any preceding partial result; it cannot be resumed as a pass.
    fn advance(&mut self, page: Page<T>, byte_limit: u64) -> Result<Vec<Checked<T::Output>>, Missing> {
        if self.phase != Phase::Reading {
            self.phase = Phase::Failed;
            return Err(Missing::Trailing);
        }
        self.phase = Phase::Failed;
        let target = self.expected.totals;
        if self.expected.view != page.at || self.expected.domain != page.domain {
            return Err(Missing::Position);
        }
        if page.first != self.progress.raw {
            return Err(Missing::Sequence);
        }
        if page.rows.len() > CHUNK || (page.rows.is_empty() && target.raw != 0) {
            return Err(Missing::Bounds);
        }
        let mut next = self.progress;
        next.raw = next.raw.checked_add(page.rows.len() as u64).ok_or(Missing::Overflow)?;
        if next.raw > target.raw || page.end != (next.raw == target.raw) {
            return Err(Missing::Sequence);
        }
        let mut previous = self.previous;
        let mut out = Vec::with_capacity(page.rows.len());
        for Record { raw, value: row } in page.rows {
            if raw.is_empty() {
                return Err(Missing::Evidence);
            }
            next.bytes = next
                .bytes
                .checked_add(u64::try_from(raw.len()).map_err(|_| Missing::Overflow)?)
                .ok_or(Missing::Overflow)?;
            if next.bytes > target.bytes || next.bytes - self.progress.bytes > byte_limit {
                return Err(Missing::Bounds);
            }
            let who = row.id();
            if who == [0; 32] || previous.is_some_and(|prior| prior >= who) {
                return Err(Missing::Order);
            }
            previous = Some(who);
            if let Some((item, units)) = row.resolve(&self.expected.view)? {
                next.emitted = next.emitted.checked_add(1).ok_or(Missing::Overflow)?;
                next.weight = next.weight.checked_add(units).ok_or(Missing::Overflow)?;
                if next.weight > target.weight || next.emitted > target.emitted {
                    return Err(Missing::Amount);
                }
                out.push(Checked { raw, item: Some(item) });
            } else {
                out.push(Checked { raw, item: None });
            }
        }
        if page.end {
            if next != target {
                return Err(Missing::Amount);
            }
            if page.terminal.ok_or(Missing::Incomplete)? != self.expected {
                return Err(Missing::Position);
            }
        } else if page.terminal.is_some() {
            return Err(Missing::Sequence);
        }
        self.phase = if page.end { Phase::End } else { Phase::Reading };
        self.previous = previous;
        self.progress = next;
        Ok(out)
    }

    fn finish(self) -> Result<Totals, Missing> {
        if self.phase == Phase::End && self.progress == self.expected.totals {
            Ok(self.progress)
        } else {
            Err(Missing::Incomplete)
        }
    }
}

// Adapter for the single-pass calculator. The page-level API above is needed
// to bound work across stretches of valid pages containing only excluded rows.
// A consumer must drain both iterators and discard all partials on any error.
fn physical<T: Input, I: Iterator<Item = Result<Page<T>, Missing>>>(
    expected: Expected,
    mut pages: I,
    byte_limit: u64,
) -> Result<impl Iterator<Item = Result<Checked<T::Output>, Missing>>, Missing> {
    let mut cursor = Some(Cursor::<T>::begin(expected)?);
    let mut pending = Vec::new().into_iter();
    Ok(std::iter::from_fn(move || loop {
        if let Some(row) = pending.next() {
            return Some(Ok(row));
        }
        let mut current = cursor.take()?;
        let page = match pages.next() {
            Some(Ok(page)) => page,
            Some(Err(e)) => return Some(Err(e)),
            None => return Some(Err(Missing::Incomplete)),
        };
        let produced = match current.advance(page, byte_limit) {
            Ok(rows) => rows.into_iter(),
            Err(e) => return Some(Err(e)),
        };
        if current.phase == Phase::End {
            match pages.next() {
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(_)) => return Some(Err(Missing::Trailing)),
                None => {}
            }
            if let Err(e) = current.finish() {
                return Some(Err(e));
            }
        } else {
            cursor = Some(current);
        }
        pending = produced;
    }))
}

// Differential reference only. The metered path retains every physical row,
// including a member that contributes zero, through physical().
fn ordered<T: Input, I: Iterator<Item = Result<Page<T>, Missing>>>(
    expected: Expected,
    pages: I,
    limit: u64,
) -> Result<impl Iterator<Item = Result<T::Output, Missing>>, Missing> {
    Ok(physical(expected, pages, limit)?.filter_map(|row| row.map(|entry| entry.item).transpose()))
}

const LIMIT: u64 = 64 * 32;

fn key(i: u32) -> B32 {
    let mut id = [0; 32];
    id[28..].copy_from_slice(&i.to_be_bytes());
    id
}

fn view() -> View {
    let opens = super::NOW;
    View {
        network: [51; 32],
        rules: 19,
        champion: [53; 32],
        kind: 1,
        version: 4,
        action: [193; 32],
        source: [55; 32],
        proposed: Point { height: 99, transaction: 3, ordinal: 1 },
        ranking: [74; 32],
        basis: Basis::Tdh,
        opens,
        closes: opens + 86_400_000,
        close_point: Point { height: 150, transaction: 5, ordinal: 1 },
        root: [61; 32],
        registration: [60; 32],
        group: [62; 32],
        group_version: 6,
        completed_cycle: 12,
        weight_source: [63; 32],
        conflicts: [64; 32],
    }
}

fn person(v: View, i: u32, amount: u128) -> Member {
    let id = key(i);
    Member {
        identity: id,
        member: Some((id, true)),
        excluded: Some((id, false)),
        effective: Some((id, v.completed_cycle, amount)),
    }
}

fn cast_at(v: View, i: u32) -> CastAt {
    CastAt {
        identity: key(i),
        action: v.action,
        source: v.source,
        accepted: Point { height: 100 + u64::from((i - 1) / 128), transaction: 1 + (i - 1) % 128, ordinal: 0 },
        when: Some(v.opens + 1 + u64::from((i - 1) / 128) * 1000),
        choice: if i <= 2048 { 1 } else { 2 },
    }
}

fn census(v: View, n: u64) -> Expected {
    Expected { view: v, domain: [81; 32], totals: Totals { raw: n, bytes: n * 32, emitted: n, weight: n.into() } }
}

fn journal(v: View, n: u64) -> Expected {
    Expected { view: v, domain: [82; 32], totals: Totals::votes(n, n * 32) }
}

// Raw test labels are synthetic, not encodings or price measurements.
fn make<T: Input>(e: Expected, start: u64, rows: Vec<T>) -> Page<T> {
    let end = start + rows.len() as u64 == e.totals.raw;
    Page {
        at: e.view,
        domain: e.domain,
        first: start,
        end,
        terminal: end.then_some(e),
        rows: rows.into_iter().map(|value| Record { raw: value.id().to_vec(), value }).collect(),
    }
}

fn chunks<T: Input, F: Fn(u32) -> T>(
    e: Expected,
    width: usize,
    f: F,
) -> impl Iterator<Item = Result<Page<T>, Missing>> {
    assert!((1..=CHUNK).contains(&width));
    (0..e.totals.raw.max(1)).step_by(width).map(move |first| {
        let last = (first + width as u64).min(e.totals.raw);
        Ok(make(e, first, (first..last).map(|i| f(u32::try_from(i + 1).unwrap())).collect()))
    })
}

fn collect<T: Input>(e: Expected, pages: Vec<Page<T>>) -> Result<Vec<T::Output>, Missing> {
    ordered(e, pages.into_iter().map(Ok), LIMIT)?.collect()
}

#[test]
fn complete_stream_has_no_limit_at_first_middle_or_last_page() {
    let v = view();
    for n in [0u64, 1, 63, 64, 65, 4097] {
        let e = census(v, n);
        for step in [1, 17, 64] {
            let mut input = ordered(e, chunks(e, step, |i| person(v, i, 1)), LIMIT).unwrap();
            for i in 1..=n {
                assert_eq!(input.next(), Some(Ok((key(i as u32), 1))));
            }
            assert_eq!(input.next(), None);
            assert_eq!(input.next(), None);
        }
    }
    let same = View { close_point: v.proposed, ..v };
    let empty = journal(same, 0);
    assert_eq!(collect::<CastAt>(empty, vec![make(empty, 0, vec![])]), Ok(vec![]));
    let e = census(v, 0);
    assert_eq!(collect::<Member>(e, vec![]), Err(Missing::Incomplete));
}

#[test]
fn unavailable_first_middle_last_or_trailing_record_invalidates_coverage() {
    let v = view();
    let e = census(v, 3);
    let frame = |i: u32| make(e, u64::from(i - 1), vec![person(v, i, 1)]);
    assert_eq!(collect(e, vec![frame(2), frame(3)]), Err(Missing::Sequence));
    assert_eq!(collect(e, vec![frame(1), frame(3)]), Err(Missing::Sequence));
    assert_eq!(collect(e, vec![frame(1), frame(2)]), Err(Missing::Incomplete));
    assert_eq!(collect(e, vec![frame(1), frame(1)]), Err(Missing::Sequence));
    let mut early = frame(1);
    early.end = true;
    assert_eq!(collect(e, vec![early]), Err(Missing::Sequence));
    let mut missing_seal = frame(3);
    missing_seal.terminal = None;
    assert_eq!(collect(e, vec![frame(1), frame(2), missing_seal]), Err(Missing::Incomplete));
    let mut shifted = frame(3);
    shifted.terminal.as_mut().unwrap().view.completed_cycle -= 1;
    assert_eq!(collect(e, vec![frame(1), frame(2), shifted]), Err(Missing::Position));
    let mut late = frame(3);
    late.end = false;
    assert_eq!(collect(e, vec![frame(1), frame(2), late]), Err(Missing::Sequence));
    assert_eq!(collect(e, vec![frame(1), frame(2), frame(3), frame(3)]), Err(Missing::Trailing));
    for pages in [
        vec![Err(Missing::Unavailable)],
        vec![Ok(frame(1)), Err(Missing::Unavailable)],
        vec![Ok(frame(1)), Ok(frame(2)), Ok(frame(3)), Err(Missing::Unavailable)],
    ] {
        let mut input = ordered(e, pages.into_iter(), LIMIT).unwrap();
        assert_eq!(input.by_ref().collect::<Result<Vec<_>, _>>(), Err(Missing::Unavailable));
        assert_eq!(input.next(), None);
    }
}

#[test]
fn bounded_continuation_is_monotone_and_counts_excluded_rows() {
    let v = view();
    let mut e = census(v, 129);
    e.totals.emitted = 1;
    e.totals.weight = 1;
    let mut cursor = Cursor::<Member>::begin(e).unwrap();
    let mut pages = chunks(e, 64, |i| {
        let mut row = person(v, i, 1);
        row.excluded = Some((row.identity, i != 129));
        row
    });
    for nth in 1..=2 {
        let batch = cursor.advance(pages.next().unwrap().unwrap(), LIMIT).unwrap();
        assert_eq!(batch.len(), 64);
        assert_eq!(batch.iter().map(|entry| entry.raw.len()).sum::<usize>(), LIMIT as usize);
        assert!(batch.iter().all(|entry| entry.item.is_none()));
        assert_eq!(cursor.progress, Totals { raw: 64 * nth, bytes: LIMIT * nth, ..Totals::EMPTY });
        assert_eq!(cursor.phase, Phase::Reading);
    }
    let last = cursor.advance(pages.next().unwrap().unwrap(), 32).unwrap();
    assert_eq!(last[0].item, Some((key(129), 1)));
    assert_eq!(cursor.finish(), Ok(e.totals));
    let mut short = Cursor::<Member>::begin(e).unwrap();
    assert_eq!(short.advance(make(e, 0, vec![person(v, 1, 1)]), 31), Err(Missing::Bounds));
    assert_eq!(short.progress, Totals::EMPTY);
    assert_eq!(short.finish(), Err(Missing::Incomplete));
    let over = census(v, 65);
    let bad = make(over, 0, (1..=65).map(|i| person(v, i, 1)).collect());
    assert_eq!(collect(over, vec![bad]), Err(Missing::Bounds));
}

#[test]
fn stale_membership_or_cycle_cannot_restore_a_previous_holder() {
    let v = view();
    let mut e = census(v, 5);
    e.totals.emitted = 2;
    e.totals.weight = 19;
    let a = person(v, 1, 0);
    let b = person(v, 2, 14);
    let c = person(v, 3, 5);
    let d = Member { member: Some((key(4), false)), ..person(v, 4, 47) };
    let f = Member { excluded: Some((key(5), true)), ..person(v, 5, 31) };
    let rows = vec![a, b, c, d, f];
    assert_eq!(collect(e, vec![make(e, 0, rows.clone())]), Ok(vec![(key(2), 14), (key(3), 5)]));
    for at in [
        View { rules: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..v },
        View { source: [72; 32], ..v },
        View { closes: v.closes - 1, ..v },
        View { completed_cycle: 11, ..v },
        View { group_version: 5, ..v },
        View { root: [77; 32], ..v },
        View { conflicts: [78; 32], ..v },
        View { ranking: [79; 32], ..v },
        View { close_point: Point { ordinal: 2, ..v.close_point }, ..v },
    ] {
        let mut frame = make(e, 0, rows.clone());
        frame.at = at;
        assert_eq!(collect(e, vec![frame]), Err(Missing::Position));
    }
    for (replace, error) in [
        (Member { effective: Some((key(1), 12, 14)), ..b }, Missing::Position),
        (Member { effective: Some((key(2), 11, 14)), ..b }, Missing::Position),
        (Member { excluded: None, ..b }, Missing::Evidence),
        (Member { member: None, ..b }, Missing::Evidence),
        (Member { effective: None, ..b }, Missing::Evidence),
        (Member { member: Some((key(1), true)), ..b }, Missing::Position),
        (Member { excluded: Some((key(1), false)), ..b }, Missing::Position),
    ] {
        assert_eq!(collect(e, vec![make(e, 0, vec![a, replace, c, d, f])]), Err(error));
    }
    let mut units = census(View { basis: Basis::OnePerMember, ..v }, 5);
    units.totals.emitted = 3;
    units.totals.weight = 3;
    assert_eq!(collect(units, vec![make(units, 0, rows)]), Ok(vec![(key(1), 1), (key(2), 1), (key(3), 1)]));
}

#[test]
fn duplicates_and_reordering_fail_across_page_boundaries() {
    let v = view();
    let e = census(v, 2);
    let b = person(v, 2, 1);
    for i in [0u32, 1, 2] {
        let frames = vec![make(e, 0, vec![b]), make(e, 1, vec![person(v, i, 1)])];
        assert_eq!(collect(e, frames), Err(Missing::Order));
    }
    let mut cursor = Cursor::<Member>::begin(e).unwrap();
    cursor.advance(make(e, 0, vec![b]), 32).unwrap();
    assert_eq!(cursor.advance(make(e, 1, vec![b]), 32), Err(Missing::Order));
    assert_eq!(cursor.progress.raw, 1);
    assert_eq!(cursor.advance(make(e, 1, vec![person(v, 3, 1)]), 32), Err(Missing::Trailing));
    assert_eq!(cursor.finish(), Err(Missing::Incomplete));
    let j = journal(v, 2);
    let vote = cast_at(v, 2);
    assert_eq!(
        collect(j, vec![make(j, 0, vec![vote]), make(j, 1, vec![CastAt { choice: 2, ..vote }])]),
        Err(Missing::Order)
    );
}

#[test]
fn every_cast_needs_its_own_accepted_point_and_time() {
    let v = view();
    let j = journal(v, 1);
    let accepted = cast_at(v, 1);
    let inspect = |vote| collect(j, vec![make(j, 0, vec![vote])]);
    for when in [v.opens, v.closes - 1] {
        assert_eq!(inspect(CastAt { when: Some(when), ..accepted }), Ok(vec![(key(1), 1, when)]));
    }
    for vote in [
        CastAt { action: [97; 32], ..accepted },
        CastAt { source: [92; 32], ..accepted },
        CastAt { accepted: v.proposed, ..accepted },
        CastAt { accepted: Point { ordinal: 2, ..v.close_point }, ..accepted },
        CastAt { when: Some(v.opens - 1), ..accepted },
        CastAt { when: Some(v.closes), ..accepted },
    ] {
        assert_eq!(inspect(vote), Err(Missing::Position));
    }
    assert_eq!(inspect(CastAt { when: None, ..accepted }), Err(Missing::Evidence));
    assert_eq!(inspect(CastAt { choice: 0, ..accepted }), Err(Missing::Choice));
    assert_eq!(inspect(CastAt { choice: 9, ..accepted }), Err(Missing::Choice));
}

#[test]
fn byte_coverage_total_and_domain_are_independent_of_row_count() {
    let v = view();
    let e = census(v, 2);
    let rows = vec![person(v, 1, 1), person(v, 2, 1)];
    let mut wrong = make(e, 0, rows.clone());
    wrong.domain = journal(v, 2).domain;
    assert_eq!(collect(e, vec![wrong]), Err(Missing::Position));
    let mut wrong = make(e, 0, rows.clone());
    wrong.rows[1].raw.clear();
    assert_eq!(collect(e, vec![wrong]), Err(Missing::Evidence));
    let mut wrong = make(e, 0, rows.clone());
    wrong.rows[1].raw.pop();
    assert_eq!(collect(e, vec![wrong]), Err(Missing::Amount));
    for count in [0u128, 3] {
        let mut wrong = e;
        wrong.totals.weight = count;
        assert_eq!(collect(wrong, vec![make(e, 0, rows.clone())]), Err(Missing::Amount));
    }
    let mut max = e;
    max.totals.weight = u128::MAX;
    assert_eq!(
        collect(max, vec![make(max, 0, vec![person(v, 1, u128::MAX), person(v, 2, 1)])]),
        Err(Missing::Overflow)
    );
}

#[test]
fn a_later_stale_page_or_second_credit_cannot_seal_an_earlier_prefix() {
    let v = view();
    let e = census(v, 65);
    let first = || make(e, 0, (1..=64).map(|i| person(v, i, 1)).collect());
    let last = || make(e, 64, vec![person(v, 65, 1)]);
    let mut stale = last();
    stale.at.completed_cycle -= 1;
    assert_eq!(collect(e, vec![first(), stale]), Err(Missing::Position));
    let mut duplicate = last();
    duplicate.rows[0].value.effective = Some((key(64), v.completed_cycle, 1));
    assert_eq!(collect(e, vec![first(), duplicate]), Err(Missing::Position));
    let mut cursor = Cursor::<Member>::begin(e).unwrap();
    cursor.advance(first(), LIMIT).unwrap();
    assert_eq!(cursor.progress.raw, 64);
    assert_eq!(cursor.finish(), Err(Missing::Incomplete));
}
mod paired_consumer {
    use super::super::super::closing::{
        pages::{Input as Item, Row, Work},
        Coverage, ResultAtClose, Terms, Window,
    };
    use super::*;

    fn metered(
        v: View,
        ranked: &[B32],
        coverage: Coverage,
        rows: u64,
        mut people: impl Iterator<Item = Result<Checked<(B32, u128)>, Missing>>,
        mut ballots: impl Iterator<Item = Result<Checked<(B32, u8, u64)>, Missing>>,
    ) -> ResultAtClose {
        let expected = || Work { rows, bytes: rows * 32 };
        let calculator = Window::new(
            v.kind,
            Terms { kind: v.kind, mode: 3, duration_ms: None, quorum_bps: None },
            v.action,
            v.opens,
            ranked,
        )
        .unwrap();
        let mut steps = calculator.begin(v.closes, v.closes, coverage, expected()).unwrap();
        for _ in 0..rows {
            let (raw, item) = if steps.wants_vote() {
                let checked = ballots.next().unwrap().unwrap();
                let (id, choice, time) = checked.item.unwrap();
                (checked.raw, Item::Cast(id, choice, time))
            } else {
                let checked = people.next().unwrap().unwrap();
                let item = match checked.item {
                    Some((id, w)) => Item::Eligible(id, w),
                    None => Item::Excluded,
                };
                (checked.raw, item)
            };
            steps = steps.advance(&[Row { raw: &raw, item }], Work { rows: 1, bytes: 32 }).unwrap();
        }
        assert!(people.next().is_none());
        assert!(ballots.next().is_none());
        assert_eq!(steps.consumed().rows, rows);
        assert_eq!(steps.consumed().bytes, rows * 32);
        steps.finish::<Missing>(Ok(expected())).unwrap()
    }

    #[test]
    fn all_4097_in_both_metered_and_iterator_consumers() {
        let v = view();
        let n = 4097;
        let e = census(v, n);
        let j = journal(v, n);
        let ranked = [[201; 32], [202; 32]];
        let coverage = || Coverage { eligible_count: n, eligible_weight: n.into(), cast_count: n };
        let window = || {
            Window::new(
                v.kind,
                Terms { kind: v.kind, mode: 3, duration_ms: None, quorum_bps: None },
                v.action,
                v.opens,
                &ranked,
            )
            .unwrap()
        };
        assert_eq!(window().deadline(), v.closes);
        let members = || chunks(e, 64, |i| person(v, i, 1));
        let casts = || chunks(j, 43, |i| cast_at(v, i));
        let all = window()
            .tally_stream(
                v.closes,
                v.closes,
                coverage(),
                ordered(e, members(), LIMIT).unwrap(),
                ordered(j, casts(), LIMIT).unwrap(),
            )
            .unwrap();
        assert_eq!(all.eligible, 4097);
        assert_eq!(all.turnout, 4097);
        assert_eq!(all.needed, 205);
        assert_eq!(all.winner, Some(ranked[1]));
        let closed = metered(
            v,
            &ranked,
            coverage(),
            2 * n,
            physical(e, members(), LIMIT).unwrap(),
            physical(j, casts(), LIMIT).unwrap(),
        );
        assert_eq!(closed.eligible, all.eligible);
        assert_eq!(closed.needed, all.needed);
        assert_eq!(closed.turnout, all.turnout);
        assert_eq!(closed.excluded_casts, all.excluded_casts);
        assert_eq!(closed.winner, all.winner);
    }

    #[test]
    fn transfers_and_departures_are_charged_but_only_closing_weight_decides() {
        let v = view();
        let mut e = census(v, 5);
        e.totals.emitted = 2;
        e.totals.weight = 19;
        let j = journal(v, 5);
        let ranked = [[201; 32], [202; 32]];
        let coverage = Coverage { eligible_count: 2, eligible_weight: 19, cast_count: 5 };
        let people = physical(
            e,
            chunks(e, 2, |i| {
                // A's 11 units have moved to B. C joined, D left, E is recused.
                let mut m = person(v, i, [0, 14, 5, 47, 31][(i - 1) as usize]);
                m.member = Some((m.identity, i != 4));
                m.excluded = Some((m.identity, i == 5));
                m
            }),
            64,
        )
        .unwrap();
        let votes =
            physical(j, chunks(j, 3, |i| CastAt { choice: if i == 2 { 2 } else { 1 }, ..cast_at(v, i) }), 96).unwrap();
        let result = metered(v, &ranked, coverage, 10, people, votes);
        assert_eq!(result.eligible, 19);
        assert_eq!(result.turnout, 19);
        assert_eq!(result.excluded_casts, 3);
        assert_eq!(result.winner, Some(ranked[1]));
    }

    #[test]
    fn pre_signed_order_beats_digest_sort_after_paging() {
        let v = view();
        let e = census(v, 2);
        let j = journal(v, 2);
        let ranked = [[244; 32], [1; 32]];
        let people = physical(e, chunks(e, 1, |i| person(v, i, 1)), 32).unwrap();
        let votes = physical(j, chunks(j, 1, |i| CastAt { choice: i as u8, ..cast_at(v, i) }), 32).unwrap();
        let coverage = Coverage { eligible_count: 2, eligible_weight: 2, cast_count: 2 };
        let result = metered(v, &ranked, coverage, 4, people, votes);
        assert_eq!(result.turnout, 2);
        assert_eq!(result.needed, 1);
        assert_eq!(result.winner, Some(ranked[0]));
    }
}

mod real_reader {
    use super::*;
    use crate::{
        meter::Meter,
        numbers,
        tdh::{self, HeldLists, TdhLeaf},
        typed::{self, AddressBinding, BoundAt, Group, GroupDef, LegacyId, Meta, Principal, TdhDay},
        waves::Reader,
    };
    use chain_state::{
        keys, records,
        state::{StateScan, StateView},
        State,
    };
    use chain_tx::{
        hash::{address_word, ZERO32},
        wave_ops::{group, origin, GroupRef, Member as Listed},
    };

    const W: [u8; 20] = [11; 20];
    const LEGACY: [u8; 16] = [71; 16];
    const G: B32 = [62; 32];

    fn ids() -> [B32; 3] {
        [crate::import::identities::principal_id(&LEGACY, &W), key(2), key(3)]
    }

    fn fixture() -> State {
        let mut s = State::new();
        for (idx, id) in ids().into_iter().enumerate() {
            let address = [11 + idx as u8; 20];
            typed::put(
                &mut s,
                &keys::principal(&id),
                &Principal {
                    kind: Principal::PERSON,
                    status: Principal::ACTIVE,
                    anchor: address,
                    wallets: 1,
                    created_height: 1,
                    ..Default::default()
                },
            )
            .unwrap();
            typed::put(&mut s, &keys::bound_at(&id, 0), &BoundAt { address }).unwrap();
            typed::put(
                &mut s,
                &keys::address_binding(&address),
                &AddressBinding {
                    principal_id: id,
                    via: crate::membership::VIA_IMPORTED,
                    bound_cycle: 0,
                    ..Default::default()
                },
            )
            .unwrap();
            records::write(&mut s, &keys::principal_address(&id, &address), vec![]).unwrap();
            numbers::assign(&mut s, numbers::kind::BOUND_ADDRESS, &id, &address_word(&address), 1).unwrap();
        }
        typed::put(
            &mut s,
            &keys::legacy_id(LegacyId::PROFILE, &LEGACY),
            &LegacyId { object_id: ids()[0], reservation: None },
        )
        .unwrap();
        let mut reverse = ids();
        reverse.sort_unstable();
        for id in reverse.into_iter().rev() {
            numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
        }
        s
    }

    fn set_day(s: &mut State, lists: &mut HeldLists, day: u32, amounts: [u64; 3]) {
        let leaves = amounts
            .into_iter()
            .enumerate()
            .map(|(i, amount)| TdhLeaf {
                wallet: [11 + i as u8; 20],
                cid: ids()[i],
                identity_tdh: amount,
                wallet_tdh: amount,
                wallet_count: 1,
            })
            .collect();
        let (wallet_root, changes_root) = lists.insert(day, leaves, vec![]).unwrap();
        typed::put(
            s,
            &keys::tdh_day(day),
            &TdhDay { wallet_root, changes_root, wallet_count: 3, ..Default::default() },
        )
        .unwrap();
        typed::put(s, &keys::meta(), &Meta { tdh_cycle_current: day }).unwrap();
    }

    fn set_group(s: &mut State, version: u32, also: B32) {
        typed::put(
            s,
            &keys::group(&G),
            &Group { version, controller: ids()[0], visibility: 1, active_from: 1, origin: origin::NATIVE },
        )
        .unwrap();
        let definition = GroupDef {
            predicate_mode: group::LIST_ONLY,
            includes: vec![
                Listed { kind: group::PRINCIPAL, value: also },
                Listed { kind: group::ADDRESS, value: address_word(&W) },
            ],
            ..Default::default()
        };
        typed::put(s, &keys::group_def(&G, version), &definition).unwrap();
    }

    type Projection = (Vec<(B32, u128)>, Vec<usize>);

    // Trusted full-state index construction only. Sparse views cannot prove
    // the completeness of an arbitrary ordered prefix page.
    fn project(
        s: &State,
        lists: &HeldLists,
        expected: Expected,
        reference: GroupRef,
        width: usize,
    ) -> Result<Projection, Missing> {
        if s.is_witness() || s.roots() != (expected.view.root, expected.view.registration) {
            return Err(Missing::Unavailable);
        }
        if !(1..=CHUNK).contains(&width) {
            return Err(Missing::Bounds);
        }
        let day = tdh::current_day(s).map_err(|_| Missing::Unavailable)?.ok_or(Missing::Evidence)?;
        let version = if reference.version == 0 {
            typed::get::<Group, _>(s, &keys::group(&reference.group_id)).map_err(|_| Missing::Evidence)?.version
        } else {
            reference.version
        };
        if reference.group_id != expected.view.group
            || version != expected.view.group_version
            || day.wallet_root != expected.view.weight_source
            || u64::from(day.day) != expected.view.completed_cycle
        {
            return Err(Missing::Position);
        }
        let prefix = keys::family::PRINCIPAL.to_be_bytes();
        let mut previous: Option<Vec<u8>> = None;
        let mut cursor = Cursor::<Member>::begin(expected)?;
        let mut sizes = vec![];
        let mut voters = vec![];
        loop {
            let entries = s.range(&prefix, previous.as_deref(), width).map_err(|_| Missing::Unavailable)?;
            sizes.push(entries.len());
            if entries.is_empty() {
                if expected.totals.raw == 0 {
                    cursor.advance(make(expected, 0, vec![]), LIMIT)?;
                }
                break;
            }
            let mut rows = vec![];
            for (k, raw) in entries {
                let id: B32 = k.get(2..).ok_or(Missing::Bounds)?.try_into().map_err(|_| Missing::Bounds)?;
                let meter = Meter::unlimited();
                let mut reader = Reader::for_principal(id, expected.view.closes, 3700, lists, &meter);
                let yes = reader.is_member(s, &reference, false).map_err(|_| Missing::Unavailable)?;
                let units = reader.cap(s).map_err(|_| Missing::Unavailable)?;
                // The synthetic three-person control has no excluded parties.
                let value = Member {
                    identity: id,
                    member: Some((id, yes)),
                    excluded: Some((id, false)),
                    effective: Some((id, u64::from(day.day), units)),
                };
                rows.push(Record { raw, value });
                previous = Some(k);
            }
            let first = cursor.progress.raw;
            let end = first + rows.len() as u64 == expected.totals.raw;
            let page = Page {
                at: expected.view,
                domain: expected.domain,
                first,
                end,
                terminal: end.then_some(expected),
                rows,
            };
            let checked = cursor.advance(page, LIMIT)?;
            voters.extend(checked.into_iter().filter_map(|r| r.item));
        }
        cursor.finish()?;
        Ok((voters, sizes))
    }

    fn expect(s: &State, revision: u32, total: u128) -> Expected {
        let day = tdh::current_day(s).unwrap().unwrap();
        let v = View {
            root: s.roots().0,
            registration: s.roots().1,
            group: G,
            group_version: revision,
            completed_cycle: u64::from(day.day),
            weight_source: day.wallet_root,
            ..view()
        };
        let bytes = ids().iter().map(|id| s.get(&keys::principal(id)).unwrap().unwrap().len() as u64).sum();
        Expected { view: v, domain: [81; 32], totals: Totals { raw: 3, emitted: 2, weight: total, bytes } }
    }

    #[test]
    fn full_prefix_reprojects_legacy_wallet_addition_removal_and_changed_cycle() {
        let [a, b, c] = ids();
        let mut s = fixture();
        let mut lists = HeldLists::new();
        set_day(&mut s, &mut lists, 9, [11, 3, 5]);
        set_group(&mut s, 1, b);
        let live = || GroupRef { group_id: G, version: 0 };
        let old = expect(&s, 1, 14);
        let mut earlier = vec![(a, 11), (b, 3)];
        earlier.sort_unstable();
        assert_eq!(project(&s, &lists, old, live(), 2), Ok((earlier, vec![2, 1, 0])));
        let legacy: LegacyId = typed::get(&s, &keys::legacy_id(LegacyId::PROFILE, &LEGACY)).unwrap();
        let binding: AddressBinding = typed::get(&s, &keys::address_binding(&W)).unwrap();
        assert_eq!(legacy.object_id, a);
        assert_eq!((binding.principal_id, binding.bound_cycle), (a, 0));
        set_day(&mut s, &mut lists, 10, [14, 4, 9]);
        set_group(&mut s, 2, c);
        let now = expect(&s, 2, 23);
        let mut newest = vec![(a, 14), (c, 9)];
        newest.sort_unstable();
        let mut fixed = vec![(a, 14), (b, 4)];
        fixed.sort_unstable();
        let before = s.roots();
        assert_eq!(project(&s, &lists, old, live(), 2), Err(Missing::Unavailable));
        assert_eq!(project(&s, &lists, now, live(), 2), Ok((newest, vec![2, 1, 0])));
        assert_eq!(
            project(&s, &lists, expect(&s, 1, 18), GroupRef { group_id: G, version: 1 }, 3),
            Ok((fixed, vec![3, 0]))
        );
        assert_eq!(project(&s, &HeldLists::new(), now, live(), 2), Err(Missing::Unavailable));
        let sparse = s.witness(&[keys::principal(&a)].into_iter().collect());
        assert_eq!(project(&sparse, &lists, now, live(), 2), Err(Missing::Unavailable));
        assert_eq!(s.roots(), before);
    }

    #[test]
    fn numbered_point_reads_agree_on_sparse_state_but_missing_is_not_absent() {
        let s = fixture();
        let kind = numbers::kind::PRINCIPAL;
        let mut keys_used = std::collections::BTreeSet::new();
        keys_used.insert(keys::number_counter(kind, &ZERO32));
        for (i, id) in ids().iter().enumerate() {
            keys_used.insert(keys::number_to_id(kind, &ZERO32, 1 + i as u64));
            keys_used.insert(keys::id_to_number(kind, &ZERO32, id));
        }
        let witness = s.witness(&keys_used);
        assert!(witness.is_witness());
        assert_eq!(numbers::next(&witness, kind, &ZERO32).unwrap(), 4);
        let mut sorted = ids();
        sorted.sort_unstable();
        for n in 1..4 {
            let id = numbers::id_of(&witness, kind, &ZERO32, n).unwrap();
            assert_eq!(Some(n), numbers::number_of(&witness, kind, &ZERO32, &id).unwrap());
            assert_eq!(id, sorted[3 - n as usize]);
        }
        let sparse = s.witness(&[keys::number_counter(kind, &ZERO32)].into_iter().collect());
        assert!(numbers::id_of(&sparse, kind, &ZERO32, 1).is_err());
    }

    mod ordinal;
}
