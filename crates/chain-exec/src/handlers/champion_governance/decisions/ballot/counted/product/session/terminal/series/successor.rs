//! Read-only selection over the accepted session series. This does not
//! issue a voted mandate, change the funded reservation or spend money.
//!
//! Journal replays one record per call. It enforces scope, assignment
//! changes, due edges and canonical ordinal order. Only the independently
//! accepted complete watermark can turn this projection into a report.
//! Neither that issuer nor a payment authorization is supplied here.
use super::*;

type Problem<T> = Result<T, Fail>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super::super) struct Pick {
    pub row: Session,
    pub assignment: B32,
    pub from: u64,
    pub until: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super::super) enum Finding {
    // Coverage is complete to the observed point. Missing evidence is
    // always an error and cannot be reported as an empty interval.
    Waiting,
    Exhausted,
    Lapsed(Pick),
    Current(Pick),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in super::super::super::super) struct Prefix {
    pub sequence: u64,
    pub transcript: B32,
    pub pinned: Option<Session>,
}

impl Prefix {
    fn at(j: &Journal) -> Self {
        Self { sequence: j.sequence, transcript: j.transcript, pinned: j.pinned }
    }
}

// A transient projection. Neither a client-supplied prefix nor a later
// calendar slot can initialize the cursor after the authenticated birth.
pub(in super::super::super::super) struct Survey {
    journal: Journal,
    at_close: Prefix,
    assignment: Option<B32>,
}

impl Survey {
    pub(in super::super::super::super) fn begin(
        d: &Domain,
        expected: Expected,
        opening: Opening,
        at: Position,
        first_ordinal: u64,
    ) -> Problem<Self> {
        valid(
            d.kind == 1
                && d.binding.op == lifecycle::ACT
                && opening.deadline != u64::MAX
                && opening.deadline <= d.binding.expires,
        )?;
        let journal = Journal::begin(d, expected, opening, at, first_ordinal)?;
        Ok(Self { at_close: Prefix::at(&journal), journal, assignment: None })
    }

    pub(in super::super::super::super) fn step(&mut self, record: Record) -> Problem<()> {
        let j = &mut self.journal;
        let before = j.pinned;
        j.step(record)?;
        // Only Journal::step can install the first eligible row. Remember
        // its actual assignment after any successful pre-start change.
        if before != j.pinned {
            self.assignment = j.pinned.and_then(|chosen| {
                if chosen == record.row {
                    Some(record.assignment)
                } else {
                    j.overlap.filter(|pair| pair.0 == chosen).map(|pair| pair.1)
                }
            });
        }
        if record.at.time <= j.close {
            self.at_close = Prefix::at(j);
        }
        Ok(())
    }

    pub(super) fn bridge(&mut self, first: u64, last: u64, proof: B32, pre_close: bool) -> Problem<()> {
        self.journal.bridge(first, last, proof)?;
        if pre_close {
            self.at_close = Prefix::at(&self.journal);
        }
        Ok(())
    }

    fn classify(&self, d: &Domain, now: u64) -> Problem<Finding> {
        let j = &self.journal;
        let opening = j.seal.opening;
        let last = j.started.ok_or_else(invariant)?;
        let deadline = opening.deadline.min(opening.envelope_expires).min(d.binding.expires);
        // Only a prefix observed strictly after the logical deadline for
        // voting proves that no same-clock change at close is outstanding.
        // This does not move the start of a session open at close.
        valid(
            now > j.close
                && d.binding.closes == j.close
                && j.last.time <= now
                && last.ordinal >= opening.original.ordinal
                && self.at_close.sequence <= j.sequence
                && self.at_close.pinned.is_none_or(|row| Some(row) == j.pinned)
                && j.due.first().is_none_or(|(when, _)| *when > now),
        )?;
        let Some(row) = j.pinned else {
            valid(self.assignment.is_none() && !j.stopped)?;
            return Ok(if now >= deadline || last.ordinal == u64::MAX { Finding::Exhausted } else { Finding::Waiting });
        };
        let assignment = self.assignment.ok_or_else(invariant)?;
        let first = Pick { row, assignment, from: j.close.max(row.starts), until: deadline.min(row.ends) };
        valid(
            assignment != ZERO32
                && ((row == opening.original && !j.revoked_original)
                    || (row.ordinal > opening.original.ordinal
                        && row.id != opening.original.id
                        && (opening.original.ends <= j.close || j.revoked_original)))
                && row.starts <= now
                && row.ends > j.close
                && (row.starts <= j.close) == (self.at_close.pinned == Some(row)),
        )?;
        Ok(if j.stopped || now >= first.until { Finding::Lapsed(first) } else { Finding::Current(first) })
    }

    // Compare the two local projections without creating a registry or
    // accepting a transaction. This result cannot open a payment order.
    pub(super) fn preview(
        &self,
        state: &State,
        cx: &Cx<'_>,
        d: &Domain,
        projected: Watermark,
    ) -> Problem<(Seal, Prefix, Finding)> {
        let mut seal = self.journal.seal;
        valid(seal.opening.offer.asset == cx.params.currency_asset)?;
        let (_, mark) = self.journal.project(projected.through, *cx.tx_id)?;
        valid(
            mark == projected
                && mark.through.overlay == state.roots()
                && mark.through.height == cx.block.height
                && mark.through.time == cx.block.time_ms,
        )?;
        seal.roots = mark.roots;
        winner(state, d, seal)?;
        Ok((seal, self.at_close, self.classify(d, mark.through.time)?))
    }

    // Read the actual accepted result. Journal::bind checks the complete
    // transcript, both roots, through position, tx and birth. Never derive
    // History::accepted from the projection being checked here.
    pub(in super::super::super::super) fn bind<'a>(
        &self,
        cx: &Cx<'_>,
        d: &Domain,
        state: &'a State,
        history: Option<&'a dyn History>,
    ) -> Problem<Observed<'a>> {
        let authority = history.ok_or_else(|| Fail::field(codes::NOT_RELEASED, 0))?;
        joint(cx)?;
        valid(self.journal.seal.opening.offer.asset == cx.params.currency_asset)?;
        let registry = self.journal.bind(cx, d, state, authority)?;
        winner(state, d, registry.seal())?;
        let finding = self.classify(d, registry.mark.through.time)?;
        Ok(Observed { registry, prefix: self.at_close, finding })
    }
}

fn winner(state: &dyn StateWrite, d: &Domain, seal: Seal) -> Problem<()> {
    let e = seal.expected;
    valid(e.vote == digest(d)? && e.cut != ZERO32)?;
    let cursor = Cursor::read(state, d, &e.vote)?;
    valid(
        cursor.cut == e.cut
            && cursor.checkpoint(e.vote, e.cut).expected == e
            && cursor.outcome == Decision::Winner(seal.opening.offer.winner),
    )
}

pub(in super::super::super::super) struct Observed<'a> {
    registry: Registry<'a>,
    prefix: Prefix,
    finding: Finding,
}

// Match the accepted history to the executor's exact, unmodified world.
// The independent watermark's prefix is the branch immediately before
// this transaction. Its history index is not the transaction ordinal.
fn same_head(state: &State, overlay: &State, branch: B32, through: Position) -> Problem<()> {
    valid(
        !state.is_witness()
            && std::ptr::eq(state, overlay)
            && branch != ZERO32
            && branch == through.prefix
            && state.roots() == through.overlay,
    )
}

impl Observed<'_> {
    pub(in super::super::super::super) fn seal(&self) -> Seal {
        self.registry.seal()
    }

    pub(in super::super::super::super) fn same_head(&self, state: &State, branch: B32) -> Problem<()> {
        same_head(state, self.registry.overlay, branch, self.registry.mark.through)
    }

    pub(in super::super::super::super) fn report(&self, cx: &Cx<'_>, d: &Domain) -> Problem<(Prefix, Finding)> {
        self.registry.check(cx, d)?;
        valid(self.registry.history.accepted(cx, d)? == self.registry.mark)?;
        Ok((self.prefix, self.finding))
    }

    // Capacity funds the whole permissible interval. It never answers
    // which appointment is eligible. Replay and metered order must both
    // identify the very same first session before payment can proceed.
    pub(in super::super::super::super) fn order_at<'a>(
        &'a self,
        state: &State,
        branch: B32,
        cx: &'a Cx<'_>,
        d: &Domain,
        (p, rate): (&Plan, Tariff),
        terms: &Reservation,
    ) -> Problem<Order<'a>> {
        same_head(state, self.registry.overlay, branch, self.registry.mark.through)?;
        self.registry.check(cx, d)?;
        let Finding::Current(picked) = self.finding else {
            return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0));
        };
        let seal = self.registry.seal();
        let funding = Selection::funding_id(d, &seal.opening);
        let s = self.registry.overlay;
        let id = &seal.expected.vote;
        let receipt = terms.commitment(d, p, rate)?;
        let at = slot(cx, cx.block.time_ms)?;
        valid(
            receipt != ZERO32
                && cx.header.principal == d.binding.champion
                && p.asset == seal.opening.offer.asset
                && terms.capacity.rules == cx.params.rules.version
                && terms.capacity.until >= p.cutoff
                && terms.deadline == seal.opening.deadline
                && terms.deadline <= d.binding.expires
                && p.close_slot > crossing(cx, d.binding.closes)?
                && funding != ZERO32
                && funding == terms.session
                && terms.starts == d.binding.closes
                && terms.ends == terms.deadline
                && p.session_start == crossing(cx, terms.starts)?
                && p.cutoff == crossing(cx, terms.deadline)?
                && picked.from <= cx.block.time_ms
                && cx.block.time_ms < picked.until
                && p.close_slot <= at
                && at < p.cutoff,
        )?;
        // One origin and one plan read on the pre-envelope State. Order
        // separately meters the original row and all successor pairs.
        cx.meter.add(cx.params.rules.prices().read().checked_mul(2).ok_or_else(invariant)?)?;
        valid(s.get(&admission::origin(d)).map_err(AccessError::State)? == Some(admission::record(id, &receipt)))?;
        check_book(s, id, d, p, rate)?;
        let mut order = self.registry.open(cx, d)?;
        order.selected.funded = Some(funding);
        Ok(order)
    }
}

#[cfg(test)]
fn fixed(finding: Finding, id: B32, starts: u64, ends: u64) -> Problem<Pick> {
    match finding {
        Finding::Current(pick) if pick.row.id == id && pick.row.starts == starts && pick.row.ends == ends => Ok(pick),
        _ => Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 0)),
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::super::super::tests::with_completed;
    use super::super::super::tests::seed;
    use super::*;

    // The fixtures supply transitions, never a History implementation.
    // Synthetic projections exercise selection but cannot yield an Order.
    fn fixture(f: impl FnOnce(&Cx<'_>, &Domain, Seal, Session) -> Problem<()>) {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let width = u64::from(cx.params.slot_ms);
            let (seal, first, _) = seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width),
            )?;
            f(cx, d, seal, first)
        })
        .unwrap();
    }

    fn position(s: &Survey, time: u64) -> Position {
        let j = &s.journal;
        let index = j.sequence.checked_add(1).unwrap();
        let mut prefix = [0; 32];
        prefix[24..].copy_from_slice(&index.to_be_bytes());
        Position { height: j.last.height + u64::from(time > j.last.time), index, time, prefix, overlay: j.last.overlay }
    }

    fn emit(s: &mut Survey, row: Session, id: u8, transition: Transition, time: u64) -> Problem<()> {
        let at = position(s, time);
        s.step(Record { sequence: at.index, at, row, assignment: [id; 32], transition })
    }

    fn start(s: &mut Survey, row: Session, id: u8, eligible: bool) -> Problem<()> {
        emit(s, row, id, Transition::Assign, row.starts)?;
        emit(s, row, id, Transition::Start(Some(eligible)), row.starts)
    }

    fn initial(d: &Domain, seal: Seal) -> Problem<Survey> {
        let row = seal.opening.original;
        let birth = Position {
            height: 1,
            index: 0,
            time: row.starts.checked_sub(1).ok_or_else(invariant)?,
            prefix: [71; 32],
            overlay: ([72; 32], [73; 32]),
        };
        let mut s = Survey::begin(d, seal.expected, seal.opening, birth, row.ordinal)?;
        start(&mut s, row, 1, true)?;
        emit(&mut s, row, 1, Transition::End, row.ends)?;
        Ok(s)
    }

    fn projection(s: &Survey, d: &Domain, now: u64) -> Problem<Finding> {
        // Require the engine's complete due index even to inspect an
        // untrusted draft. The computed watermark is never accepted.
        s.journal.project(position(s, now), [91; 32])?;
        s.classify(d, now)
    }

    fn next(first: Session, starts: u64) -> Session {
        Session { id: [53; 32], ordinal: first.ordinal.checked_add(1).unwrap(), starts, ..first }
    }

    fn ongoing(d: &Domain, mut seal: Seal, end: u64) -> Problem<(Survey, Session)> {
        seal.opening.original.ends = end;
        let row = seal.opening.original;
        let birth = Position {
            height: 1,
            index: 0,
            time: row.starts.checked_sub(1).ok_or_else(invariant)?,
            prefix: [70; 32],
            overlay: ([72; 32], [73; 32]),
        };
        let mut s = Survey::begin(d, seal.expected, seal.opening, birth, row.ordinal)?;
        start(&mut s, row, 1, true)?;
        Ok((s, row))
    }

    #[test]
    fn opening_appointment_still_active_at_close_cannot_be_superseded() {
        fixture(|_, d, seal, later| {
            let t = d.binding.closes;
            let (mut s, original) = ongoing(d, seal, t + 4)?;
            start(&mut s, Session { starts: t - 1, ..later }, 2, true)?;
            let Finding::Current(pick) = projection(&s, d, t + 1)? else {
                return Err(invariant());
            };
            assert!(pick.row == original && pick.assignment == [1; 32]);
            assert_eq!((pick.from, pick.until), (t, t + 4));
            emit(&mut s, original, 1, Transition::End, t + 4)?;
            let Finding::Lapsed(expired) = projection(&s, d, t + 5)? else {
                return Err(invariant());
            };
            assert!(expired == pick);
            Ok(())
        });
    }

    #[test]
    fn original_ends_exactly_at_close_and_first_overlap_is_kept() {
        fixture(|_, d, seal, later| {
            let t = d.binding.closes;
            let (mut s, original) = ongoing(d, seal, t)?;
            let first = Session { starts: t - 1, ..later };
            start(&mut s, first, 2, true)?;
            assert!(projection(&s, d, t + 1).is_err());
            emit(&mut s, original, 1, Transition::End, t)?;
            let Finding::Current(pick) = projection(&s, d, t + 1)? else {
                return Err(invariant());
            };
            assert!(pick.row == first && pick.assignment == [2; 32]);
            assert_eq!(pick.from, t);
            Ok(())
        });
    }

    #[test]
    fn authenticated_preclose_revocation_retains_the_earliest_eligible_assignment() {
        fixture(|_, d, seal, later| {
            let t = d.binding.closes;
            for when in [t - 1, t] {
                let (mut s, original) = ongoing(d, seal, t + 10)?;
                let first = Session { starts: t - 2, ..later };
                start(&mut s, first, 2, true)?;
                emit(&mut s, original, 1, Transition::Revoke, when)?;
                start(&mut s, next(first, t), 3, true)?;
                let Finding::Current(pick) = projection(&s, d, t + 1)? else {
                    return Err(invariant());
                };
                assert!(pick.row == first && pick.assignment == [2; 32]);
                assert!(s.at_close.pinned == Some(first));
            }
            Ok(())
        });
    }

    #[test]
    fn revocation_after_close_is_terminal_even_if_another_appointment_is_live() {
        fixture(|_, d, seal, later| {
            let t = d.binding.closes;
            let (mut s, original) = ongoing(d, seal, t + 10)?;
            emit(&mut s, original, 1, Transition::Revoke, t + 1)?;
            start(&mut s, Session { starts: t + 2, ..later }, 2, true)?;
            let Finding::Lapsed(pick) = projection(&s, d, t + 3)? else {
                return Err(invariant());
            };
            assert!(pick.row == original && pick.assignment == [1; 32]);
            Ok(())
        });
    }

    #[test]
    fn close_prefix_uses_the_assigned_replacement_open_at_close() {
        fixture(|_, d, seal, first| {
            let mut s = initial(d, seal)?;
            let at = d.binding.closes;
            let early = Session { starts: at - 1, ..first };
            emit(&mut s, early, 2, Transition::Assign, early.starts)?;
            emit(&mut s, early, 3, Transition::Change([2; 32]), early.starts)?;
            let prior = s.at_close;
            assert!(emit(&mut s, early, 2, Transition::Start(Some(true)), early.starts).is_err());
            assert!(s.at_close == prior);
            emit(&mut s, early, 3, Transition::Start(Some(true)), early.starts)?;
            let cut = s.at_close;
            assert!(cut.pinned == Some(early));
            assert!(projection(&s, d, at).is_err());
            start(&mut s, next(early, at + 1), 4, true)?;
            assert!(cut == s.at_close && cut.sequence < s.journal.sequence);
            let Finding::Current(pick) = projection(&s, d, at + 2)? else {
                return Err(invariant());
            };
            assert!(pick.row == early && pick.assignment == [3; 32]);
            assert_eq!(pick.from, at);
            assert_eq!(pick.until, seal.opening.deadline);
            Ok(())
        });
    }

    #[test]
    fn changed_close_prefix_is_detectable_even_when_the_selected_row_matches() {
        fixture(|_, d, seal, row| {
            let at = d.binding.closes;
            let first = Session { starts: at, ..row };
            let mut a = initial(d, seal)?;
            let mut b = initial(d, seal)?;
            start(&mut a, first, 3, true)?;
            emit(&mut b, first, 2, Transition::Assign, at)?;
            emit(&mut b, first, 3, Transition::Change([2; 32]), at)?;
            emit(&mut b, first, 3, Transition::Start(Some(true)), at)?;
            assert!(projection(&a, d, at + 1)? == projection(&b, d, at + 1)?);
            assert!(a.at_close.pinned == b.at_close.pinned);
            assert_ne!(a.at_close.transcript, b.at_close.transcript);
            assert_ne!(a.at_close.sequence, b.at_close.sequence);
            Ok(())
        });
    }

    #[test]
    fn a_session_ending_at_close_gives_way_to_the_first_later_start() {
        fixture(|_, d, seal, row| {
            let mut s = initial(d, seal)?;
            let at = d.binding.closes;
            let ended = Session { starts: at - 1, ends: at, ..row };
            start(&mut s, ended, 2, true)?;
            assert!(projection(&s, d, at + 1).is_err());
            emit(&mut s, ended, 2, Transition::End, at)?;
            assert!(projection(&s, d, at + 1)? == Finding::Waiting);
            let chosen = next(row, at + 2);
            start(&mut s, chosen, 3, true)?;
            assert!(s.at_close.pinned.is_none());
            let Finding::Current(pick) = projection(&s, d, at + 2)? else {
                return Err(invariant());
            };
            assert!(pick.row == chosen);
            assert_eq!(pick.from, chosen.starts);
            Ok(())
        });
    }

    #[test]
    fn an_unresolved_start_blocks_later_ordinals_and_preserves_the_prefix() {
        fixture(|_, d, seal, row| {
            let mut s = initial(d, seal)?;
            let at = d.binding.closes;
            let first = Session { starts: at, ..row };
            let later = next(first, at + 1);
            emit(&mut s, first, 2, Transition::Assign, at)?;
            let edge = s.at_close;
            assert!(emit(&mut s, first, 2, Transition::Start(None), at).is_err());
            assert!(start(&mut s, later, 3, true).is_err());
            assert!(projection(&s, d, at + 2).is_err());
            assert!(s.at_close == edge);
            emit(&mut s, first, 2, Transition::Start(Some(false)), at)?;
            start(&mut s, later, 3, true)?;
            let found = projection(&s, d, at + 2)?;
            assert!(fixed(found, first.id, first.starts, first.ends).is_err());
            let active = fixed(found, later.id, later.starts, later.ends)?;
            assert!(active.row == later);
            Ok(())
        });
    }

    #[test]
    fn denial_at_close_can_skip_a_previously_revoked_assignment() {
        fixture(|_, d, seal, row| {
            let mut s = initial(d, seal)?;
            let at = d.binding.closes;
            let early = Session { starts: at - 2, ..row };
            // The externally established answer applies at close, not at
            // the earlier start. The adapter cannot infer it from Revoke.
            start(&mut s, early, 2, false)?;
            emit(&mut s, early, 2, Transition::Revoke, at - 1)?;
            let eligible = next(early, at);
            start(&mut s, eligible, 3, true)?;
            let Finding::Current(pick) = projection(&s, d, at + 1)? else {
                return Err(invariant());
            };
            assert!(pick.row == eligible && s.at_close.pinned == Some(eligible));
            Ok(())
        });
    }

    #[test]
    fn late_discovery_keeps_the_ended_or_revoked_first_row() {
        fixture(|_, d, seal, row| {
            let at = d.binding.closes;
            let first = Session { starts: at, ends: at + 2, ..row };
            let later = next(row, at + 2);
            for revoked in [false, true] {
                let mut s = initial(d, seal)?;
                start(&mut s, first, 2, true)?;
                let edge = s.at_close;
                if revoked {
                    emit(&mut s, first, 2, Transition::Revoke, at + 1)?;
                } else {
                    emit(&mut s, first, 2, Transition::End, at + 2)?;
                }
                start(&mut s, later, 3, true)?;
                let observed = projection(&s, d, at + 3)?;
                assert!(s.at_close == edge);
                let Finding::Lapsed(pin) = observed else {
                    return Err(invariant());
                };
                assert!(pin.row == first && pin.assignment == [2; 32]);
                assert!(fixed(observed, later.id, later.starts, later.ends).is_err());
                assert!(fixed(observed, first.id, first.starts, first.ends).is_err());
            }
            Ok(())
        });
    }

    #[test]
    fn a_proved_empty_interval_exhausts_separately_from_a_lapsed_first() {
        fixture(|_, d, seal, row| {
            let at = d.binding.closes;
            let absent = initial(d, seal)?;
            assert!(projection(&absent, d, at + 1)? == Finding::Waiting);
            let deadline = seal.opening.deadline;
            assert!(projection(&absent, d, deadline)? == Finding::Exhausted);
            let mut s = initial(d, seal)?;
            let first = Session { starts: at, ..row };
            start(&mut s, first, 2, true)?;
            assert!(matches!(projection(&s, d, deadline - 1)?, Finding::Current(_)));
            let Finding::Lapsed(pin) = projection(&s, d, deadline)? else {
                return Err(invariant());
            };
            assert_eq!(pin.until, deadline);
            assert!(pin.row == first && first.ends > pin.until);
            Ok(())
        });
    }

    #[test]
    fn final_ordinal_is_exhausted_without_wrapping_to_zero() {
        fixture(|_, d, mut seal, row| {
            seal.opening.original.ordinal = u64::MAX;
            let mut s = initial(d, seal)?;
            let at = d.binding.closes;
            let before = s.at_close;
            let wrapped = Session { ordinal: 0, starts: at, ..row };
            assert!(start(&mut s, wrapped, 2, true).is_err());
            assert!(s.at_close == before);
            assert!(projection(&s, d, at + 1)? == Finding::Exhausted);
            Ok(())
        });
    }

    #[test]
    fn the_reservation_must_match_both_endpoints_and_the_actual_id() {
        fixture(|_, d, seal, first| {
            let mut s = initial(d, seal)?;
            start(&mut s, first, 2, true)?;
            let when = first.starts.max(d.binding.closes) + 1;
            let found = projection(&s, d, when)?;
            assert!(fixed(found, first.id, first.starts, first.ends)?.row == first);
            assert!(fixed(found, seal.opening.original.id, first.starts, first.ends).is_err());
            assert!(fixed(found, first.id, first.starts + 1, first.ends).is_err());
            assert!(fixed(found, first.id, first.starts, first.ends + 1).is_err());
            Ok(())
        });
    }

    #[test]
    fn a_complete_local_replay_is_not_an_accepted_watermark() {
        fixture(|cx, d, seal, first| {
            let mut s = initial(d, seal)?;
            start(&mut s, first, 2, true)?;
            assert!(matches!(projection(&s, d, cx.block.time_ms)?, Finding::Current(_)));
            let state = State::new();
            let roots = state.roots();
            assert!(matches!(
                s.bind(cx, d, &state, None),
                Err(Fail::Rule(err)) if err.code == codes::NOT_RELEASED
            ));
            assert_eq!(state.roots(), roots);
            Ok(())
        });
    }

    #[test]
    fn through_position_needs_the_exact_overlay_and_branch_even_with_equal_roots() {
        let state = State::new();
        let twin = State::new();
        let branch = [71; 32];
        let through = Position { height: 8, index: 123_456, time: 99, prefix: branch, overlay: state.roots() };
        assert_eq!(state.roots(), twin.roots());
        same_head(&state, &state, branch, through).unwrap();
        assert!(same_head(&state, &twin, branch, through).is_err());
        assert!(same_head(&state, &state, [72; 32], through).is_err());
        let missing = Position { prefix: ZERO32, ..through };
        assert!(same_head(&state, &state, ZERO32, missing).is_err());
    }

    #[test]
    fn through_position_binds_application_and_registration_state() {
        let state = State::new();
        let branch = [71; 32];
        let through = Position { height: 8, index: 0, time: 99, prefix: branch, overlay: state.roots() };
        for application in [false, true] {
            let mut stale = through;
            if application {
                stale.overlay.0[0] ^= 1;
            } else {
                stale.overlay.1[0] ^= 1;
            }
            assert!(same_head(&state, &state, branch, stale).is_err());
        }
        same_head(&state, &state, branch, through).unwrap();
    }

    #[test]
    fn unsigned_projection_requires_the_exact_cursor_time_and_transcript() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let width = u64::from(cx.params.slot_ms);
            let (seal, row, _) = seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width),
            )?;
            let mut state = State::new();
            let vote = seal.expected.vote;
            let cursor = Cursor::read(s, d, &vote)?;
            cursor.put(&mut state, &vote)?;
            let roots = state.roots();
            let mut survey = initial(d, seal)?;
            let mut authority = initial(d, seal)?;
            for path in [&mut survey, &mut authority] {
                start(path, row, 2, true)?;
            }
            let through =
                Position { height: cx.block.height, overlay: roots, ..position(&authority, cx.block.time_ms) };
            let (_, mark) = authority.journal.project(through, *cx.tx_id)?;
            let (reviewed, _, found) = survey.preview(&state, cx, d, mark)?;
            assert!(matches!(found, Finding::Current(live) if live.row == row));
            assert!(reviewed.expected == seal.expected);
            assert_eq!(reviewed.roots, mark.roots);
            // A projection grants no right to spend. The normal position
            // and an independent accepted result remain mandatory.
            assert!(survey.bind(cx, d, &state, None).is_err());
            assert!(history::draft(&state, cx, d, seal.expected, &seal.opening.offer.winner).is_err());
            for i in 0..11 {
                let mut altered = mark;
                match i {
                    0 => altered.tx[0] ^= 1,
                    1 => altered.birth[0] ^= 1,
                    2 => altered.sequence ^= 1,
                    3 => altered.transcript[0] ^= 1,
                    4 => altered.roots.0[0] ^= 1,
                    5 => altered.roots.1[0] ^= 1,
                    6 => altered.through.height ^= 1,
                    7 => altered.through.time ^= 1,
                    8 => altered.through.overlay.0[0] ^= 1,
                    9 => altered.through.overlay.1[0] ^= 1,
                    _ => altered.through.prefix[0] ^= 1,
                }
                assert!(survey.preview(&state, cx, d, altered).is_err());
            }
            let mut stale = state.fork();
            Cursor::init(d)?.put(&mut stale, &vote)?;
            let (_, changed) = authority.journal.project(Position { overlay: stale.roots(), ..through }, *cx.tx_id)?;
            assert!(survey.preview(&stale, cx, d, changed).is_err());
            assert_eq!(state.roots(), roots);
            Ok(())
        })
        .unwrap();
    }

    mod replay_meter {
        use super::*;

        // Exercise the transient row codec and its actual read meter. These
        // synthetic event times test ordering, not wall-clock eligibility.
        // No candidate here supplies accepted History or authorizes a PAY.
        fn prior(d: &Domain, seal: Seal, count: u8) -> Problem<Survey> {
            let mut s = initial(d, seal)?;
            let close = d.binding.closes;
            for n in 2..count {
                let begins = close - 2 * u64::from(count - n);
                assert!(seal.opening.original.ends <= begins);
                let row = Session {
                    id: [100 + n; 32],
                    ordinal: seal.opening.original.ordinal + u64::from(n) - 1,
                    starts: begins,
                    ends: begins + 2,
                };
                start(&mut s, row, n, true)?;
                emit(&mut s, row, n, Transition::End, row.ends)?;
            }
            assert!(s.at_close.pinned.is_none());
            Ok(s)
        }

        fn last(d: &Domain, seal: Seal, count: u8) -> Session {
            Session {
                id: [100 + count; 32],
                ordinal: seal.opening.original.ordinal + u64::from(count) - 1,
                starts: d.binding.closes,
                ends: d.binding.closes + 5,
            }
        }

        #[test]
        fn five_and_fifty_pairs_charge_both_directions_even_at_the_last_boundary() {
            fixture(|cx, d, mut seal, _| {
                let read = cx.params.rules.prices().read();
                let at = d.binding.closes + 1;
                for count in [5_u8, 50] {
                    let mut s = prior(d, seal, count)?;
                    let chosen = last(d, seal, count);
                    start(&mut s, chosen, count, true)?;
                    let (rows, mark) = s.journal.project(position(&s, at), [91; 32])?;
                    assert!(matches!(s.classify(d, at)?, Finding::Current(p) if p.row == chosen));
                    seal.roots = mark.roots;
                    let cost = 2 * u64::from(count) * read;
                    for short in [0, 1] {
                        let meter = crate::meter::Meter::new(cost - short, 0, 0);
                        let local = Cx { meter: &meter, ..*cx };
                        let mut order = Order::open(&local, d, &rows, seal)?;
                        assert_eq!(meter.ru_used(), 2 * read);
                        for n in 2..count {
                            assert!(!order.advance()?);
                            assert_eq!(meter.ru_used(), 2 * u64::from(n) * read);
                        }
                        let before = order.selected.last;
                        if short == 0 {
                            assert!(order.advance()?);
                            assert!(order.already_pinned() && order.selected.last == chosen);
                            assert!(!meter.out_of_work());
                            assert!(order.advance().is_err());
                        } else {
                            assert!(order.advance().is_err());
                            assert!(!order.already_pinned() && order.selected.last == before);
                            assert!(meter.out_of_work());
                        }
                        assert_eq!(meter.ru_used(), cost);
                    }
                }
                Ok(())
            });
        }

        #[test]
        fn missing_last_and_corrupt_middle_are_never_evidence_of_denial() {
            fixture(|cx, d, mut seal, _| {
                let count = 50;
                let at = d.binding.closes + 1;
                let mut s = prior(d, seal, count)?;
                let (missing, mark) = s.journal.project(position(&s, at), [91; 32])?;
                assert!(matches!(s.classify(d, at)?, Finding::Waiting));
                let pair = 2 * cx.params.rules.prices().read();
                let cap = u64::from(count) * pair;
                let meter = crate::meter::Meter::new(cap, 0, 0);
                let local = Cx { meter: &meter, ..*cx };
                seal.roots = mark.roots;
                let mut order = Order::open(&local, d, &missing, seal)?;
                for _ in 2..count {
                    assert!(!order.advance()?);
                }
                assert!(order.advance().is_err());
                assert!(!order.already_pinned() && !meter.out_of_work());
                assert_eq!(meter.ru_used(), cap);

                let chosen = last(d, seal, count);
                start(&mut s, chosen, count, true)?;
                let (rows, complete) = s.journal.project(position(&s, at), [91; 32])?;
                assert_ne!(mark.transcript, complete.transcript);
                seal.roots = complete.roots;
                for kind in [FORWARD, REVERSE] {
                    let mut broken = rows.fork();
                    let context = scope(d, &seal);
                    let middle = seal.opening.original.ordinal + 24;
                    let k = if kind == FORWARD {
                        series_key(&context, kind, &middle.to_be_bytes())
                    } else {
                        series_key(&context, kind, &[125; 32])
                    };
                    let mut value = broken.get(&k).map_err(AccessError::State)?.unwrap();
                    // Break the predecessor link or the reverse ordinal.
                    value[5] ^= 1;
                    super::super::super::put(&mut broken, &k, value)?;
                    let meter = crate::meter::Meter::new(cap, 0, 0);
                    let local = Cx { meter: &meter, ..*cx };
                    assert!(Order::open(&local, d, &broken, seal).is_err());
                    assert_eq!(meter.ru_used(), 0);
                    // Check the second line of defence apart from the root.
                    let bad = Seal { roots: broken.roots(), ..seal };
                    let mut order = Order::open(&local, d, &broken, bad)?;
                    for _ in 2..25 {
                        assert!(!order.advance()?);
                    }
                    assert!(order.advance().is_err());
                    assert!(!order.already_pinned());
                    assert_eq!(order.selected.last.ordinal + 1, middle);
                    assert_eq!(meter.ru_used(), 25 * pair);
                }
                Ok(())
            });
        }

        #[test]
        fn post_close_denials_require_proof_and_a_lapsed_choice_is_never_reopened() {
            fixture(|_, d, seal, _| {
                let t = d.binding.closes;
                for stopped in [Transition::End, Transition::Revoke] {
                    let mut s = initial(d, seal)?;
                    for n in 2_u8..50 {
                        let begins = t + 2 * u64::from(n - 2);
                        let row = Session {
                            id: [100 + n; 32],
                            ordinal: seal.opening.original.ordinal + u64::from(n) - 1,
                            starts: begins,
                            ends: begins + 2,
                        };
                        let mut gap = row;
                        gap.ordinal += 1;
                        let prior = s.journal.transcript;
                        assert!(start(&mut s, gap, n, false).is_err());
                        assert_eq!(s.journal.transcript, prior);
                        emit(&mut s, row, n, Transition::Assign, begins)?;
                        assert!(emit(&mut s, row, n, Transition::Start(None), begins).is_err());
                        assert!(projection(&s, d, begins + 1).is_err());
                        // Only an independently proved false classification
                        // can skip an assignment overlapping or after close.
                        emit(&mut s, row, n, Transition::Start(Some(false)), begins)?;
                        emit(&mut s, row, n, Transition::Revoke, begins)?;
                    }
                    let chosen = Session { starts: t + 96, ends: t + 99, ..last(d, seal, 50) };
                    assert!(matches!(projection(&s, d, t + 95)?, Finding::Waiting));
                    start(&mut s, chosen, 50, true)?;
                    assert!(matches!(
                        projection(&s, d, t + 97)?,
                        Finding::Current(p) if p.row == chosen && p.from == t + 96
                    ));
                    let at = if matches!(stopped, Transition::End) { t + 99 } else { t + 98 };
                    emit(&mut s, chosen, 50, stopped, at)?;
                    let later = Session { id: [151; 32], starts: t + 100, ends: t + 110, ordinal: chosen.ordinal + 1 };
                    start(&mut s, later, 51, true)?;
                    assert!(matches!(
                        projection(&s, d, t + 101)?,
                        Finding::Lapsed(p) if p.row == chosen && p.assignment == [50; 32]
                    ));
                }
                Ok(())
            });
        }

        #[test]
        fn a_prefix_quote_counts_both_order_rows_and_keeps_the_full_endpoints() {
            // Sensitivity check for the W1 cold example. This does not
            // certify projection eligibility or set a consensus price.
            let read = 3_700_u64;
            let cold = 4_803_090 - 8 * read;
            let max = 6_150_000;
            let available = (max - cold) / read;
            assert_eq!(available, 372);
            assert!(cold + available * read <= max);
            assert!(cold + (available + 1) * read > max);
            for (k, direct, projected, high) in [(5_u64, 52, 28, 53), (50, 547, 163, 188)] {
                let middle = k - 2;
                let order = 2 * k;
                // Without a projection each middle receipt takes nine
                // additional reads. With one, only that receipt's lookup
                // replaces those nine. Original and final stay on full replay.
                assert_eq!(order + 7 + 9 * middle + 8, direct);
                assert_eq!(order + 7 + middle + 8, projected);
                // For the original replace its ordinary end anchor by a
                // session key, 22 probes, two adjacent statuses and anchor.
                assert_eq!(projected + 1 + 22 + 2, high);
                assert!(high <= available);
                if k == 50 {
                    assert_eq!(cold + high * read, 5_469_090);
                    assert!(direct > available);
                    // Full endpoint probes still fit this example even
                    // reserving the conservative 64-probe bound on both.
                    assert!(middle * 3 + 2 * (76 + 2) <= available);
                }
            }
        }
    }

    mod range_proof {
        use super::*;
        use chain_tx::{
            champion_keys::{term_of, term_start},
            champions::DAY_MS as DAY,
        };

        // Only the authenticated Timeline can supply these eligibility
        // answers in execution. Here both projections see the same scripted
        // events. Neither projection is used as an authority for the other.
        #[derive(Clone, Copy)]
        enum Phase {
            Live,
            InstalledLater,
            Ended,
            RevokeAtClose,
            RevokeAfterClose,
        }

        #[derive(Clone, Copy)]
        struct Event {
            row: Session,
            id: u8,
            eligible: bool,
            revoke: Option<u64>,
        }

        impl Event {
            fn apply(self, s: &mut Survey, now: u64) -> Problem<()> {
                start(s, self.row, self.id, self.eligible)?;
                if let Some(at) = self.revoke {
                    emit(s, self.row, self.id, Transition::Revoke, at)?;
                } else if self.row.ends <= now {
                    emit(s, self.row, self.id, Transition::End, self.row.ends)?;
                }
                Ok(())
            }
        }

        fn same(a: &Survey, b: &Survey, d: &Domain, at: u64) -> Problem<Finding> {
            let reference = projection(a, d, at)?;
            let compact = projection(b, d, at)?;
            assert!(reference == compact);
            assert!(a.assignment == b.assignment);
            assert!(a.at_close.pinned == b.at_close.pinned);
            assert!(a.journal.pinned == b.journal.pinned);
            assert_eq!(a.journal.revoked_original, b.journal.revoked_original);
            assert_eq!(a.journal.stopped, b.journal.stopped);
            assert_eq!(a.journal.sequence, b.journal.sequence);
            Ok(compact)
        }

        fn compare(
            cx: &Cx<'_>,
            template: &Domain,
            mut seal: Seal,
            count: u8,
            kind: Phase,
            first_after: Option<u8>,
            high: bool,
        ) -> Problem<()> {
            let release = 20_900 * DAY;
            let base = if high { u32::MAX - u32::from(count) } else { 0 };
            let at = |i: u8| term_start(release, base + u32::from(i)).unwrap();
            let last = count - 1;
            let close_term = count / 2 - 1;
            let close = at(close_term) + 3 * DAY;
            let now = at(last) + 4 * DAY;
            let deadline = now + DAY;
            let mut d = template.clone();
            d.binding.opens = at(0) + 3 * DAY;
            d.binding.closes = close;
            d.binding.expires = deadline + DAY;
            let id = digest(&d)?;
            seal.expected.vote = id;
            seal.opening.offer.vote = id;
            seal.opening.original =
                Session { starts: at(0) + 2 * DAY, ends: at(1), ordinal: u64::from(base) + 1, ..seal.opening.original };
            seal.opening.deadline = deadline;
            seal.opening.envelope_expires = d.binding.expires;
            let ordinal = |i: u8| u64::from(base) + 1 + u64::from(i);
            assert_eq!(term_of(release, close), Some(base + u32::from(close_term)));
            assert_eq!(term_of(release, now), Some(base + u32::from(last)));
            if high {
                assert_eq!(ordinal(last), u64::from(u32::MAX));
            }
            let first = match kind {
                Phase::Live | Phase::InstalledLater | Phase::RevokeAfterClose => Some(close_term),
                Phase::Ended | Phase::RevokeAtClose => first_after,
            };
            let mut full = initial(&d, seal)?;
            let mut thin = initial(&d, seal)?;
            let mut pending = None;
            let mut retained = vec![seal.opening.original];
            for i in 1..count {
                let mut event = Event {
                    row: Session { ordinal: ordinal(i), id: [60 + i; 32], starts: at(i) + 2 * DAY, ends: at(i + 1) },
                    id: i + 1,
                    eligible: true,
                    revoke: None,
                };
                if i == close_term {
                    match kind {
                        Phase::Live => {}
                        Phase::InstalledLater => event.row.starts = close + DAY,
                        Phase::Ended => event.row.ends = close,
                        Phase::RevokeAtClose => {
                            event.eligible = false;
                            event.revoke = Some(close);
                        }
                        Phase::RevokeAfterClose => event.revoke = Some(close + DAY),
                    }
                } else if i > close_term && first.is_none_or(|n| i < n) {
                    // Alternate a veto at install with withdrawal in the
                    // installing block. Both require a proved classification.
                    event.eligible = false;
                    if i % 2 == 1 {
                        event.revoke = Some(event.row.starts);
                    }
                } else if i < close_term && i % 2 == 0 {
                    event.revoke = Some(event.row.starts + DAY);
                }
                // The search retains the first eligible post-close
                // receipt, even if an older choice has already lapsed.
                // Include the unfinished parent term in the high cases.
                let retain = i == close_term
                    || i == last
                    || first.map(|n| n.max(close_term + 1)) == Some(i)
                    || (high && i + 1 == last);
                if retain {
                    if let Some(lo) = pending.take() {
                        let before = i == close_term;
                        let proof = [lo; 32];
                        thin.bridge(ordinal(lo), ordinal(i - 1), proof, before)?;
                    }
                    if i == close_term && matches!(kind, Phase::InstalledLater) {
                        assert!(matches!(same(&full, &thin, &d, close + 1)?, Finding::Waiting));
                    }
                    retained.push(event.row);
                    event.apply(&mut thin, now)?;
                } else if pending.is_none() {
                    pending = Some(i);
                }
                event.apply(&mut full, now)?;
            }
            assert!(pending.is_none());
            let found = same(&full, &thin, &d, now)?;
            assert!(retained.len() <= 5);
            if let Finding::Current(pick) = found {
                // Only inspect the projected ordering after a current
                // decision. Registry::open still requires authenticated
                // History and the exact matching state and branch.
                let point = position(&thin, now);
                let (rows, mark) = thin.journal.project(point, [91; 32])?;
                let bound = Seal { roots: mark.roots, ..seal };
                let pair = 2 * cx.params.rules.prices().read();
                let cap = pair * u64::try_from(retained.len()).unwrap();
                let meter = crate::meter::Meter::new(cap, 0, 0);
                let local = Cx { meter: &meter, ..*cx };
                let mut order = Order::open(&local, &d, &rows, bound)?;
                order.selected.closed = thin.journal.closed.clone();
                for (index, expected) in retained.iter().enumerate().skip(1) {
                    let pinned = order.advance()?;
                    assert!(order.selected.last == *expected);
                    assert_eq!(meter.ru_used(), (u64::try_from(index).unwrap() + 1) * pair);
                    assert_eq!(pinned, *expected == pick.row);
                    if pinned {
                        break;
                    }
                }
                assert!(order.already_pinned() && order.selected.last == pick.row);
                assert!(!meter.out_of_work());
            }
            if let Some(i) = first {
                let picked = match found {
                    Finding::Current(p) if i == last => p,
                    Finding::Lapsed(p) if i < last => p,
                    _ => return Err(invariant()),
                };
                assert_eq!(picked.row.ordinal, ordinal(i));
                assert_eq!(picked.row.id, [60 + i; 32]);
                assert_eq!(picked.assignment, [i + 1; 32]);
                assert_eq!(picked.from, close.max(picked.row.starts));
                assert_eq!(picked.until, deadline.min(picked.row.ends));
                assert!(matches!(
                    same(&full, &thin, &d, deadline)?,
                    Finding::Lapsed(p) if p == picked
                ));
            } else {
                assert!(matches!(found, Finding::Waiting));
                assert!(matches!(same(&full, &thin, &d, deadline)?, Finding::Exhausted));
            }
            Ok(())
        }

        #[test]
        fn bounded_selection_matches_replay_at_close_after_lag_and_after_expiry() {
            fixture(|cx, d, seal, _| {
                // The close falls in ordinal 3 of 6. An absent appointment
                // at close can still be installed later in the same term.
                for kind in [Phase::Live, Phase::InstalledLater, Phase::RevokeAfterClose] {
                    compare(cx, d, seal, 6, kind, None, false)?;
                }
                for first in [None, Some(3), Some(4), Some(5)] {
                    compare(cx, d, seal, 6, Phase::Ended, first, false)?;
                    compare(cx, d, seal, 6, Phase::RevokeAtClose, first, true)?;
                }
                Ok(())
            });
        }

        #[test]
        fn whole_term_ranges_preserve_the_first_selection_up_to_the_last_revision() {
            fixture(|cx, d, seal, _| {
                compare(cx, d, seal, 50, Phase::RevokeAtClose, Some(48), false)?;
                compare(cx, d, seal, 176, Phase::Ended, Some(175), true)?;
                // Both leading denials and a trailing range after lapse.
                compare(cx, d, seal, 176, Phase::RevokeAtClose, Some(132), false)
            });
        }

        #[test]
        fn a_bridge_never_covers_a_due_edge_a_missing_ordinal_or_an_unsigned_tip() {
            fixture(|cx, d, seal, _| {
                let next = seal.opening.original.ordinal + 1;
                let mut s = initial(d, seal)?;
                let old = s.journal.transcript;
                let sequence = s.journal.sequence;
                let high = u64::from(u32::MAX);
                for (lo, hi, proof) in [
                    (next, next, ZERO32),
                    (next, next - 1, [1; 32]),
                    (next + 1, next + 2, [1; 32]),
                    (next - 1, next + 1, [1; 32]),
                    (next, high + 1, [1; 32]),
                ] {
                    assert!(s.bridge(lo, hi, proof, true).is_err());
                    assert_eq!(s.journal.transcript, old);
                    assert_eq!(s.journal.sequence, sequence);
                }
                let (mut due, _) = ongoing(d, seal, d.binding.closes)?;
                assert!(due.bridge(next, next, [2; 32], true).is_err());
                s.bridge(next, high, [2; 32], true)?;
                assert_eq!(s.journal.sequence, sequence + 3 * (high + 1 - next));
                assert_ne!(s.journal.transcript, old);
                let mut other = initial(d, seal)?;
                other.bridge(next, high, [3; 32], true)?;
                assert_ne!(other.journal.transcript, s.journal.transcript);
                assert!(s.bridge(high, high, [2; 32], true).is_err());
                assert!(s.bind(cx, d, &State::new(), None).is_err());
                Ok(())
            });
        }

        #[test]
        fn cold_range_accounting_stays_bounded_across_all_u32_ordinals() {
            use chain_tx::{
                champion_lifecycle::voted,
                rules::Rules,
                work::{ED25519_SIG_WORK, POLICY_READ_MAX},
            };
            let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
            for v in 1..=19 {
                r.version = v;
                r.define(chain_tx::versions::definition(v).unwrap());
                if let Some(values) = chain_tx::versions::entry_params(v) {
                    r.apply_params(&values).unwrap();
                }
            }
            let read = r.prices().read();
            // Two indexed loads, checkpoint/duty, archive, frozen close,
            // two views, opening/standing/release, approval, issuer,
            // current authority and the original plan.
            let fixed = 6 + 4 + 1 + 32 + 14 + 7 + 14 + 26 + 13 + 2;
            let growth = 236 + 1510 + 402 + 285;
            let prior = voted::base(&r).unwrap()
                + ED25519_SIG_WORK
                + POLICY_READ_MAX
                + fixed * read
                + 2 * r.prices().commit()
                + growth * u64::from(r.state_ru_per_byte);
            assert_eq!((fixed, prior), (119, 4_773_490));

            // Original, close, last partial parent and current prefix.
            // Count every path as a full 64-probe revocation. Include
            // the selected completed term's pair even on a shorter path.
            let direct = 4;
            let each = 2 + 1 + 1 + 1 + 1 + 1 + 64 + 2 + 1 + 2;
            let ranges = 1 + 2 * 6;
            let order = 2 * (direct + 1);
            let total = direct * each + ranges + order;
            assert_eq!((each, total), (76, 327));
            let charged = prior + total * read;
            assert_eq!(charged, 5_983_390);
            // Even allow a separate final pair proving absence.
            assert!(charged + 2 * read <= r.max_tx_work);
        }
    }

    #[test]
    fn the_candidate_is_bound_to_the_actual_final_cursor() {
        with_completed(|s, cx, d, p, _, ledger, cut| {
            let width = u64::from(cx.params.slot_ms);
            let (seal, _, _) = seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width),
            )?;
            winner(s, d, seal)?;
            for i in 0..5 {
                let mut wrong = seal;
                match i {
                    0 => wrong.expected.vote[0] ^= 1,
                    1 => wrong.expected.cut[0] ^= 1,
                    2 => wrong.expected.prior[0] ^= 1,
                    3 => wrong.expected.index ^= 1,
                    _ => wrong.opening.offer.winner[0] ^= 1,
                }
                assert!(winner(s, d, wrong).is_err());
            }
            winner(s, d, seal)
        })
        .unwrap();
    }
}
