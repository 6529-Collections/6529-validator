//! Pure tally for a previously authorized Champion vote. The caller must
//! supply the prior charter terms for this kind and the complete eligible
//! group evaluated at the deadline. This code cannot authorize an opening,
//! establish eligibility, change the deadline or execute the outcome.
use chain_tx::hash::{B32, ZERO32};

#[cfg(test)]
mod next_session;
#[cfg(test)]
pub(crate) mod pages;

const VETO: u8 = 1;
const APPROVE: u8 = 2;
const WEIGHTED: u8 = 3;
// The existing choice field admits up to eight pre-approved alternatives.
// There is no corresponding limit on the number of voters here.
const OPTIONS: usize = 8;
const DAY_MS: u64 = 86_400_000;
const DEFAULT_BPS: u16 = 500;

#[derive(Clone, Copy)]
pub(crate) struct Terms {
    pub kind: u16,
    pub mode: u8,
    pub duration_ms: Option<u64>,
    pub quorum_bps: Option<u16>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Error<E = ()> {
    Terms,
    Ranking,
    #[cfg(test)]
    Boundary,
    #[cfg(test)]
    Eligibility,
    #[cfg(test)]
    Vote,
    EmptyWeight,
    Overflow,
    #[cfg(test)]
    Budget,
    #[cfg(test)]
    Coverage,
    Source(E),
}

impl<E> From<E> for Error<E> {
    fn from(source: E) -> Self {
        Self::Source(source)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct ResultAtClose {
    pub eligible: u128,
    pub needed: u128,
    pub turnout: u128,
    pub excluded_casts: u64,
    pub winner: Option<B32>,
}

/// The caller authenticates these counts and the effective close time
/// against the complete group and vote indexes. A page length alone
/// cannot establish coverage.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct Coverage {
    pub eligible_count: u64,
    pub eligible_weight: u128,
    pub cast_count: u64,
}

pub(crate) struct Window<'a> {
    digest: B32,
    mode: u8,
    #[cfg(test)]
    opens: u64,
    #[cfg(test)]
    closes: u64,
    bps: u16,
    ranked: &'a [B32],
}

impl<'a> Window<'a> {
    /// Freeze the numeric terms before voting. No default is provided for
    /// the mode itself. Only the committee's original ranking may be used.
    pub(crate) fn new(kind: u16, terms: Terms, digest: B32, opens: u64, ranked: &'a [B32]) -> Result<Self, Error> {
        let duration = terms.duration_ms.unwrap_or(DAY_MS);
        let bps = terms.quorum_bps.unwrap_or(DEFAULT_BPS);
        if terms.kind != kind
            || !matches!(terms.mode, VETO | APPROVE | WEIGHTED)
            || digest == ZERO32
            || duration == 0
            || !(1..=10_000).contains(&bps)
        {
            return Err(Error::Terms);
        }
        if terms.mode == WEIGHTED {
            if !(1..=OPTIONS).contains(&ranked.len())
                || ranked.iter().enumerate().any(|(i, d)| *d == ZERO32 || ranked[..i].contains(d))
            {
                return Err(Error::Ranking);
            }
        } else if !ranked.is_empty() {
            return Err(Error::Ranking);
        }
        let _deadline = opens.checked_add(duration).ok_or(Error::Overflow)?;
        Ok(Self {
            digest,
            mode: terms.mode,
            #[cfg(test)]
            opens,
            #[cfg(test)]
            closes: _deadline,
            bps,
            ranked,
        })
    }

    #[cfg(test)]
    pub(crate) fn deadline(&self) -> u64 {
        self.closes
    }

    // Test adapter only. The ordinary path requires independent totals.
    #[cfg(test)]
    fn tally(
        &self,
        now: u64,
        snapshot_ms: u64,
        eligible: &[(B32, u128)],
        votes: &[(B32, u8, u64)],
    ) -> Result<ResultAtClose, Error> {
        let coverage = Coverage {
            eligible_count: eligible.len().try_into().unwrap(),
            eligible_weight: eligible.iter().try_fold(0u128, |t, r| t.checked_add(r.1)).ok_or(Error::Overflow)?,
            cast_count: votes.len().try_into().unwrap(),
        };
        self.tally_stream(now, snapshot_ms, coverage, eligible.iter().copied().map(Ok), votes.iter().copied().map(Ok))
    }

    /// Both streams are strictly ordered by canonical identity. Include
    /// abstainers in eligible. Exclude recused identities and zero weights.
    /// Votes are (identity, one-based choice, cast time). Each iterator
    /// ends only after its final verified page. No truncation or partial
    /// result is allowed. Storage failures propagate with their cause.
    #[cfg(test)]
    pub(crate) fn tally_stream<I, V, E>(
        &self,
        now: u64,
        snapshot_ms: u64,
        expected: Coverage,
        eligible: I,
        mut votes: V,
    ) -> Result<ResultAtClose, Error<E>>
    where
        I: Iterator<Item = Result<(B32, u128), E>>,
        V: Iterator<Item = Result<(B32, u8, u64), E>>,
    {
        if now < self.closes || snapshot_ms != self.closes {
            return Err(Error::Boundary);
        }
        let count = if self.mode == WEIGHTED { self.ranked.len() } else { 2 };
        let mut previous = ZERO32;
        let mut cast = 0u64;
        let mut next_vote = || -> Result<Option<(B32, usize)>, Error<E>> {
            let Some(row) = votes.next() else {
                return if cast == expected.cast_count { Ok(None) } else { Err(Error::Coverage) };
            };
            let (id, choice, time) = row?;
            if cast >= expected.cast_count {
                return Err(Error::Coverage);
            }
            if id <= previous || time < self.opens || time >= self.closes || !(1..=count).contains(&usize::from(choice))
            {
                return Err(Error::Vote);
            }
            previous = id;
            cast += 1;
            Ok(Some((id, usize::from(choice) - 1)))
        };
        let mut total = 0u128;
        let mut turnout = 0u128;
        let mut tally = [0u128; OPTIONS];
        let mut excluded_casts = 0u64;
        let mut seen = 0u64;
        let mut last = ZERO32;
        let mut vote = next_vote()?;
        for row in eligible {
            let (id, weight) = row?;
            if seen >= expected.eligible_count {
                return Err(Error::Coverage);
            }
            if id <= last || weight == 0 {
                return Err(Error::Eligibility);
            }
            last = id;
            seen += 1;
            total = total.checked_add(weight).ok_or(Error::Overflow)?;
            while let Some((voter, index)) = vote {
                if voter > id {
                    break;
                }
                if voter == id {
                    tally[index] = tally[index].checked_add(weight).ok_or(Error::Overflow)?;
                    turnout = turnout.checked_add(weight).ok_or(Error::Overflow)?;
                } else {
                    excluded_casts += 1;
                }
                vote = next_vote()?;
            }
        }
        // Drain unmatched votes to validate order, time, count and any
        // final producer error, even when all such voters are excluded.
        while vote.is_some() {
            excluded_casts += 1;
            vote = next_vote()?;
        }
        if seen != expected.eligible_count || total != expected.eligible_weight {
            return Err(Error::Coverage);
        }
        self.outcome(total, turnout, excluded_casts, tally)
    }

    pub(super) fn outcome<E>(
        &self,
        total: u128,
        turnout: u128,
        excluded_casts: u64,
        tally: [u128; OPTIONS],
    ) -> Result<ResultAtClose, Error<E>> {
        if total == 0 {
            return Err(Error::EmptyWeight);
        }
        let bps = u128::from(self.bps);
        // Each part fits because bps <= 10,000. Round once, upwards.
        let needed = (total / 10_000) * bps + ((total % 10_000) * bps).div_ceil(10_000);
        let yes = tally[0];
        let no = tally[1];
        let winner = match self.mode {
            VETO => (!(no > yes && no >= needed)).then_some(self.digest),
            APPROVE => (yes > no && yes >= needed).then_some(self.digest),
            WEIGHTED => {
                let mut best = 0;
                if turnout >= needed {
                    for i in 1..self.ranked.len() {
                        // Equal totals preserve the higher pre-signed rank.
                        if tally[i] > tally[best] {
                            best = i;
                        }
                    }
                }
                Some(self.ranked[best])
            }
            _ => return Err(Error::Terms),
        };
        Ok(ResultAtClose { eligible: total, needed, turnout, excluded_casts, winner })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const D: B32 = [201; 32];
    const ORDER: [B32; 3] = [[2; 32], [250; 32], [1; 32]];
    const OPEN: u64 = 10;
    const END: u64 = OPEN + 86_400_000;

    fn id(n: u8) -> B32 {
        [n; 32]
    }

    fn defaults(mode: u8) -> Terms {
        Terms { kind: 1, mode, duration_ms: None, quorum_bps: None }
    }

    fn window(mode: u8) -> Window<'static> {
        Window::new(1, defaults(mode), D, OPEN, if mode == WEIGHTED { &ORDER } else { &[] }).unwrap()
    }

    #[test]
    fn defaults_are_per_kind_and_no_missing_mode_is_implied() {
        let mut policy = defaults(APPROVE);
        let original = Window::new(1, policy, D, OPEN, &[]).unwrap();
        policy.kind = 2;
        policy.duration_ms = Some(3_600_000);
        policy.quorum_bps = Some(1_001);
        let custom = Window::new(2, policy, D, OPEN, &[]).unwrap();
        assert_eq!(original.deadline(), END);
        assert_eq!(custom.deadline(), OPEN + 3_600_000);
        let group = [(id(1), 2_000)];
        assert_eq!(original.tally(END, END, &group, &[]).unwrap().needed, 100);
        assert_eq!(custom.tally(END, custom.deadline(), &group, &[]).unwrap().needed, 201);
        assert!(Window::new(1, policy, D, OPEN, &[]).is_err());
        for mode in [0, 4] {
            assert!(Window::new(1, defaults(mode), D, OPEN, &[]).is_err());
        }
        for bps in [0, 10_001] {
            let invalid = Terms { quorum_bps: Some(bps), ..policy };
            assert!(Window::new(2, invalid, D, OPEN, &[]).is_err());
        }
        policy.duration_ms = Some(0);
        assert!(Window::new(2, policy, D, OPEN, &[]).is_err());
        assert!(Window::new(1, defaults(APPROVE), D, u64::MAX, &[]).is_err());
    }

    #[test]
    fn closing_membership_and_weight_replace_both_opening_values() {
        let w = window(APPROVE);
        let cast = [(id(1), 1, OPEN), (id(2), 2, OPEN + 1), (id(3), 1, END - 1)];
        let opening = [(id(1), 200), (id(2), 1), (id(3), 2)];
        let closing = [(id(2), 90), (id(3), 30), (id(4), 80)];
        assert_eq!(w.tally(END, OPEN, &opening, &cast), Err(Error::Boundary));
        let outcome = w.tally(END, END, &closing, &cast).unwrap();
        assert_eq!(outcome.eligible, 200);
        assert_eq!(outcome.needed, 10);
        assert_eq!(outcome.excluded_casts, 1);
        assert_eq!(outcome.turnout, 120);
        assert_eq!(outcome.eligible - outcome.turnout, 80);
        assert_eq!(outcome.winner, None);
        assert_eq!(w.tally(END + 100, END, &closing, &cast).unwrap(), outcome);
        assert_eq!(w.tally(END + 100, END + 100, &closing, &cast), Err(Error::Boundary));
    }

    #[test]
    fn side_quorum_counts_abstainers_in_the_denominator() {
        for (support, pass) in [(99, false), (100, true)] {
            let group = [(id(1), support), (id(2), 98), (id(3), 1902 - support)];
            for (mode, yes, winner) in [(APPROVE, 1, pass), (VETO, 2, !pass)] {
                let votes = [(id(1), yes, OPEN), (id(2), 3 - yes, OPEN)];
                let out = window(mode).tally(END, END, &group, &votes).unwrap();
                assert_eq!((out.eligible, out.needed), (2000, 100));
                assert_eq!(out.winner, winner.then_some(D));
            }
        }
    }

    #[test]
    fn rank_is_preserved_at_quorum_and_below_quorum_uses_first() {
        let w = window(WEIGHTED);
        let group = [(id(1), 50), (id(2), 50), (id(3), 1900)];
        let tied = [(id(1), 3, OPEN), (id(2), 2, END - 1)];
        let out = w.tally(END, END, &group, &tied).unwrap();
        assert_eq!(out.turnout, out.needed);
        assert_eq!(out.winner, Some(ORDER[1]));
        let below = [(id(1), 49), (id(2), 50), (id(3), 1901)];
        assert_eq!(w.tally(END, END, &below, &tied).unwrap().winner, Some(ORDER[0]));
        let dup = [D, D];
        assert!(Window::new(1, defaults(WEIGHTED), D, OPEN, &dup).is_err());
        assert!(Window::new(1, defaults(WEIGHTED), D, OPEN, &[]).is_err());
        assert!(Window::new(1, defaults(VETO), D, OPEN, &ORDER).is_err());
    }

    #[test]
    fn a_voter_after_the_sixty_fourth_decides_the_result() {
        let group: Vec<_> = (1..=129).map(|v| (id(v), 1)).collect();
        let mut votes: Vec<_> = (1..=128).map(|v| (id(v), if v <= 64 { 1 } else { 2 }, OPEN)).collect();
        let w = window(APPROVE);
        let tied = w.tally(END, END, &group, &votes).unwrap();
        assert_eq!((tied.eligible, tied.turnout, tied.winner), (129, 128, None));
        votes.push((id(129), 1, END - 1));
        assert_eq!(w.tally(END, END, &group, &votes).unwrap().winner, Some(D));
    }

    #[test]
    fn four_thousand_ninety_seventh_identity_breaks_ranked_tie() {
        fn key(n: u32) -> B32 {
            let mut id = ZERO32;
            id[28..].copy_from_slice(&n.to_be_bytes());
            id
        }
        let group = || (1..=4097).map(|v| Ok::<_, ()>((key(v), 1u128)));
        let votes = |n| (1..=n).map(|v| Ok((key(v), if v <= 2048 { 1 } else { 2 }, OPEN)));
        let w = window(WEIGHTED);
        let mut expected = Coverage { eligible_count: 4097, eligible_weight: 4097, cast_count: 4096 };
        let tied = w.tally_stream(END, END, expected, group(), votes(4096)).unwrap();
        assert_eq!((tied.eligible, tied.turnout, tied.winner), (4097, 4096, Some(ORDER[0])));
        expected.cast_count += 1;
        let result = w.tally_stream(END, END, expected, group(), votes(4097)).unwrap();
        assert_eq!((result.needed, result.turnout, result.winner), (205, 4097, Some(ORDER[1])));
    }

    #[test]
    fn no_turnout_differs_from_an_empty_electorate() {
        for (mode, empty) in [(VETO, Some(D)), (APPROVE, None), (WEIGHTED, Some(ORDER[0]))] {
            let w = window(mode);
            assert_eq!(w.tally(END, END, &[], &[]), Err(Error::EmptyWeight));
            let out = w.tally(END, END, &[(id(2), 1)], &[(id(1), 1, OPEN)]).unwrap();
            assert_eq!((out.turnout, out.excluded_casts, out.winner), (0, 1, empty));
        }
    }

    #[test]
    fn only_unique_current_identities_and_timely_choices_can_be_tallied() {
        let w = window(APPROVE);
        let group = [(id(1), 1), (id(2), 2)];
        assert_eq!(w.tally(END - 1, END, &group, &[]), Err(Error::Boundary));
        for bad in
            [[(id(1), 1), (id(1), 1)], [(id(2), 1), (id(1), 1)], [(ZERO32, 1), (id(2), 1)], [(id(1), 1), (id(2), 0)]]
        {
            assert_eq!(w.tally(END, END, &bad, &[]), Err(Error::Eligibility));
        }
        for bad in [
            (id(1), 1, OPEN - 1),
            (id(1), 2, END),
            (id(1), 0, OPEN),
            (id(1), 3, OPEN),
            (ZERO32, 1, OPEN),
            (id(3), 3, OPEN),
        ] {
            assert_eq!(w.tally(END, END, &group, &[bad]), Err(Error::Vote));
        }
        for second in [id(1), id(2)] {
            let bad = [(id(2), 2, OPEN), (second, 1, OPEN + 1)];
            assert_eq!(w.tally(END, END, &group, &bad), Err(Error::Vote));
        }
    }

    #[test]
    fn five_percent_rounds_up_without_widening_or_wrapping() {
        const NEED: u128 = 17_014_118_346_046_923_173_168_730_371_588_410_573;
        let w = window(APPROVE);
        for n in [NEED - 1, NEED] {
            let group = [(id(1), n), (id(2), u128::MAX - n)];
            let out = w.tally(END, END, &group, &[(id(1), 1, OPEN)]).unwrap();
            assert_eq!(out.needed, NEED);
            assert_eq!(out.winner, (n == NEED).then_some(D));
        }
        let over = [Ok::<_, ()>((id(1), u128::MAX)), Ok((id(2), 1))];
        let expected = Coverage { eligible_count: 2, eligible_weight: u128::MAX, cast_count: 0 };
        let result = w.tally_stream(END, END, expected, over.into_iter(), std::iter::empty());
        assert_eq!(result, Err(Error::Overflow));
    }

    #[test]
    fn missing_or_excess_rows_and_wrong_total_cannot_produce_a_result() {
        let w = window(APPROVE);
        let coverage = Coverage { eligible_count: 2, eligible_weight: 15, cast_count: 2 };
        let eligible = [Ok::<_, ()>((id(1), 5)), Ok((id(2), 10))];
        let cast = [Ok((id(1), 1, OPEN)), Ok((id(2), 2, OPEN))];
        for invalid in [
            Coverage { eligible_count: 1, ..coverage },
            Coverage { eligible_count: 3, ..coverage },
            Coverage { eligible_weight: 14, ..coverage },
            Coverage { eligible_weight: 16, ..coverage },
            Coverage { cast_count: 1, ..coverage },
            Coverage { cast_count: 3, ..coverage },
        ] {
            let outcome = w.tally_stream(END, END, invalid, eligible.into_iter(), cast.into_iter());
            assert_eq!(outcome, Err(Error::Coverage));
        }
    }

    #[test]
    fn failure_in_either_final_page_survives_even_if_no_more_votes_count() {
        let w = window(APPROVE);
        let coverage = Coverage { eligible_count: 2, eligible_weight: 15, cast_count: 2 };
        let members = [Ok::<_, u8>((id(1), 5)), Ok((id(2), 10))];
        let votes = [Ok((id(1), 1, OPEN)), Ok((id(3), 2, OPEN))];
        let stale = members.into_iter().chain([Err(17)]);
        let out = w.tally_stream(END, END, coverage, stale, votes.into_iter());
        assert_eq!(out, Err(Error::Source(17)));
        let missing = votes.into_iter().chain([Err(18)]);
        let out = w.tally_stream(END, END, coverage, members.into_iter(), missing);
        assert_eq!(out, Err(Error::Source(18)));
        let dup = members[..1].iter().copied().chain(members[..1].iter().copied());
        let out = w.tally_stream(END, END, coverage, dup, votes.into_iter());
        assert_eq!(out, Err(Error::Eligibility));
    }

    #[test]
    fn default_close_always_falls_outside_the_original_payment_wake() {
        let start = 20_800 * DAY_MS;
        for opens in [start, start + 1, start + DAY_MS - 1] {
            let w = Window::new(1, defaults(APPROVE), D, opens, &[]).unwrap();
            assert_eq!(w.deadline() / DAY_MS, opens / DAY_MS + 1);
            // The tally answers the vote only. The old payment wake cannot
            // be reused, even when the vote approves the proposed action.
            let out = w.tally(w.deadline(), w.deadline(), &[(id(1), 1)], &[(id(1), 1, opens)]);
            assert_eq!(out.unwrap().winner, Some(D));
        }
    }
}
