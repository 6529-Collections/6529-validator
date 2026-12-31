//! Fixed-size vote accumulator for the authenticated issuance walk.
use super::*;
use crate::handlers::champion_governance::decisions::closing::{Terms, Window};

const FORMAT: u8 = 1;
const WIDTH: usize = 1 + 32 + 4 * 8 + 16 + 8 * 16;

#[derive(Clone, Copy, Default)]
struct Totals {
    scanned: u64,
    observed: u64,
    eligible: u64,
    ignored: u64,
    weight: u128,
    scores: [u128; 8],
}

impl Totals {
    // Every effective voter and every abstainer has at least one unit.
    // A score needs a voter and unused choices must remain exactly zero.
    fn turnout(&self, choices: u8) -> Result<u128, Fail> {
        let (scores, spare) = self.scores.split_at_checked(usize::from(choices)).ok_or_else(invariant)?;
        let nonzero = u64::try_from(scores.iter().filter(|&&x| x != 0).count()).map_err(|_| invariant())?;
        if self.scanned == u64::MAX
            || self.observed > self.scanned
            || self.eligible > self.scanned
            || self.ignored > self.scanned - self.eligible
            || spare.iter().any(|&x| x != 0)
        {
            return Err(invariant());
        }
        let voters = self.observed.checked_sub(self.ignored).ok_or_else(invariant)?;
        let abstainers = self.eligible.checked_sub(voters).ok_or_else(invariant)?;
        let turnout = scores.iter().try_fold(0u128, |a, &x| a.checked_add(x)).ok_or_else(invariant)?;
        let uncast = self.weight.checked_sub(turnout).ok_or_else(invariant)?;
        if (turnout == 0) != (voters == 0)
            || turnout < u128::from(voters)
            || nonzero > voters
            || (uncast == 0) != (abstainers == 0)
            || uncast < u128::from(abstainers)
        {
            return Err(invariant());
        }
        Ok(turnout)
    }
}

pub(super) struct Tally {
    domain: Domain,
    vote: B32,
    totals: Totals,
}

fn window(d: &Domain) -> Result<Window<'_>, Fail> {
    let b = &d.binding;
    let terms = Terms {
        kind: d.kind,
        mode: d.mode,
        duration_ms: Some(b.closes.checked_sub(b.opens).ok_or_else(invariant)?),
        quorum_bps: Some(d.quorum_bps),
    };
    Window::new(d.kind, terms, d.action, b.opens, &d.ranked).map_err(|_| invariant())
}

impl Tally {
    pub(super) fn new(d: &Domain) -> Result<Self, Fail> {
        let vote = super::digest(d)?;
        Ok(Self { domain: d.clone(), vote, totals: Totals::default() })
    }

    // Ledger::row authenticates n <-> who on the same cut as weight.
    // None is a verified exclusion or verified zero weight. Unavailable
    // evidence must abort the page before calling this method.
    pub(super) fn include(
        &mut self,
        d: &Domain,
        n: u64,
        who: B32,
        weight: Option<u128>,
        mark: Option<Marker>,
    ) -> Result<(), Fail> {
        if d != &self.domain
            || n == u64::MAX
            || n.checked_sub(1) != Some(self.totals.scanned)
            || who == ZERO32
            || weight == Some(0)
        {
            return Err(invariant());
        }
        // Stage all updates so a bad time, choice or sum consumes no row.
        let mut next = self.totals;
        next.scanned = n;
        if let Some(w) = weight {
            next.eligible = next.eligible.checked_add(1).ok_or_else(invariant)?;
            next.weight = next.weight.checked_add(w).ok_or_else(invariant)?;
        }
        if let Some(m) = mark {
            Marker::checked(m.choice, m.accepted_ms, d).map_err(|_| invariant())?;
            next.observed = next.observed.checked_add(1).ok_or_else(invariant)?;
            if let Some(w) = weight {
                let score = &mut next.scores[usize::from(m.choice - 1)];
                *score = score.checked_add(w).ok_or_else(invariant)?;
            } else {
                next.ignored = next.ignored.checked_add(1).ok_or_else(invariant)?;
            }
        }
        self.totals = next;
        Ok(())
    }

    pub(super) fn counts(&self) -> (u64, u64) {
        (self.totals.scanned, self.totals.observed)
    }

    #[cfg(feature = "test-clock")]
    pub(super) fn clock_weights(&self) -> (u128, u128, u128) {
        (self.totals.weight, self.totals.scores[0], self.totals.scores[1])
    }

    // Only label a terminal result empty after successful finish.
    pub(super) fn empty(&self) -> bool {
        self.totals.eligible == 0
    }

    pub(super) fn finish(&self, d: &Domain, issued: u64, distinct: u64) -> Result<Option<B32>, Fail> {
        if d != &self.domain || self.counts() != (issued, distinct) {
            return Err(invariant());
        }
        let t = &self.totals;
        let turnout = t.turnout(d.choices()?)?;
        if self.empty() {
            return Ok(None);
        }
        window(d)?.outcome::<()>(t.weight, turnout, t.ignored, t.scores).map(|out| out.winner).map_err(|_| invariant())
    }

    pub(super) fn bytes(&self) -> Vec<u8> {
        let t = &self.totals;
        let mut raw = Vec::with_capacity(WIDTH);
        raw.push(FORMAT);
        raw.extend(self.vote);
        for n in [t.scanned, t.observed, t.eligible, t.ignored] {
            raw.extend(n.to_be_bytes());
        }
        raw.extend(t.weight.to_be_bytes());
        for score in t.scores {
            raw.extend(score.to_be_bytes());
        }
        raw
    }

    // The enclosing checkpoint authenticates the cut and exact prefix.
    // This decoder verifies its ballot domain and accumulator invariants.
    pub(super) fn parse(d: &Domain, v: &[u8]) -> Result<Self, Fail> {
        fn take<const N: usize>(v: &mut &[u8]) -> Result<[u8; N], Fail> {
            let (head, rest) = v.split_first_chunk::<N>().ok_or_else(invariant)?;
            *v = rest;
            Ok(*head)
        }
        if v.len() != WIDTH || v[0] != FORMAT {
            return Err(invariant());
        }
        let mut result = Self::new(d)?;
        let mut raw = &v[1..];
        if take::<32>(&mut raw)? != result.vote {
            return Err(invariant());
        }
        let t = &mut result.totals;
        t.scanned = u64::from_be_bytes(take(&mut raw)?);
        t.observed = u64::from_be_bytes(take(&mut raw)?);
        t.eligible = u64::from_be_bytes(take(&mut raw)?);
        t.ignored = u64::from_be_bytes(take(&mut raw)?);
        t.weight = u128::from_be_bytes(take(&mut raw)?);
        for score in &mut t.scores {
            *score = u128::from_be_bytes(take(&mut raw)?);
        }
        t.turnout(d.choices()?)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::champion_governance::decisions::closing::Coverage;

    fn domain(mode: u8) -> Domain {
        Domain {
            network: [1; 32],
            action: [2; 32],
            policy: [3; 32],
            plan: [4; 32],
            kind: 1,
            mode,
            quorum_bps: 500,
            ranked: if mode == 3 { vec![[7; 32], [6; 32]] } else { vec![] },
            binding: Binding {
                champion: [8; 32],
                version: 1,
                source: [9; 32],
                op: lifecycle::ACT,
                opens: 10,
                closes: 20,
                expires: 21,
            },
        }
    }

    fn id(i: u64) -> B32 {
        let mut key = ZERO32;
        key[24..].copy_from_slice(&i.to_be_bytes());
        key
    }

    fn mark(choice: u8, accepted_ms: u64) -> Option<Marker> {
        Some(Marker { choice, accepted_ms })
    }

    fn restart(d: &Domain, t: &Tally) -> Tally {
        let raw = t.bytes();
        let loaded = Tally::parse(d, &raw).unwrap();
        assert_eq!(loaded.bytes(), raw);
        loaded
    }

    #[test]
    fn every_split_of_issuance_order_matches_sorted_reference() {
        // All 32 ways to partition this six-principal walk. Registration
        // order need not follow the lexicographic order of real identities.
        for mode in [1, 2, 3] {
            let d = domain(mode);
            let expected = window(&d)
                .unwrap()
                .tally_stream(
                    20,
                    20,
                    Coverage { eligible_count: 3, eligible_weight: 113, cast_count: 5 },
                    [(2, 14), (4, 94), (5, 5)].into_iter().map(|(i, w)| Ok::<_, ()>((id(i), w))),
                    [(1, 2), (2, 2), (3, 1), (5, 1), (6, 2)].into_iter().map(|(i, c)| Ok::<_, ()>((id(i), c, 10))),
                )
                .unwrap();
            let rows = [
                (6, None, mark(2, 10)),
                (5, Some(5), mark(1, 10)),
                (1, None, mark(2, 10)),
                (4, Some(94), None),
                (2, Some(14), mark(2, 10)),
                (3, None, mark(1, 10)),
            ];
            for mask in 0..32 {
                let mut t = Tally::new(&d).unwrap();
                for (i, (actor, weight, cast)) in rows.into_iter().enumerate() {
                    t.include(&d, i as u64 + 1, id(actor), weight, cast).unwrap();
                    if mask & (1 << i) != 0 {
                        t = restart(&d, &t);
                    }
                }
                assert_eq!(t.counts(), (6, 5));
                assert_eq!(t.totals.ignored, expected.excluded_casts);
                assert_eq!(t.totals.weight, expected.eligible);
                assert_eq!(t.totals.turnout(2).unwrap(), expected.turnout);
                assert_eq!(t.finish(&d, 6, 5).unwrap(), expected.winner);
            }
        }
    }

    #[test]
    fn decisive_last_principal_after_sixty_four_full_pages() {
        let d = domain(3);
        let mut t = Tally::new(&d).unwrap();
        for n in 1..=4097 {
            let choice = if n <= 2048 { 1 } else { 2 };
            t.include(&d, n, id(4098 - n), Some(1), mark(choice, 19)).unwrap();
            if n % 64 == 0 {
                t = restart(&d, &t);
                assert!(t.finish(&d, 4097, 4097).is_err());
            }
        }
        let t = restart(&d, &t);
        assert_eq!(t.totals.scores[..2], [2048, 2049]);
        assert_eq!(t.finish(&d, 4097, 4097).unwrap(), Some(d.ranked[1]));
    }

    #[test]
    fn empty_terminal_never_grants_a_default_action() {
        for mode in [1, 2, 3] {
            let d = domain(mode);
            let mut t = Tally::new(&d).unwrap();
            assert_eq!(t.finish(&d, 0, 0).unwrap(), None);
            t.include(&d, 1, id(1), None, mark(1, 10)).unwrap();
            t.include(&d, 2, id(2), None, None).unwrap();
            let t = restart(&d, &t);
            assert!(t.finish(&d, 2, 0).is_err());
            assert!(t.finish(&d, 2, 2).is_err());
            assert!(t.finish(&d, 3, 1).is_err());
            assert_eq!(t.finish(&d, 2, 1).unwrap(), None);
            assert!(t.empty());

            let mut t = Tally::new(&d).unwrap();
            t.include(&d, 1, id(1), Some(1), None).unwrap();
            let winner = match mode {
                1 => Some(d.action),
                2 => None,
                _ => Some(d.ranked[0]),
            };
            assert_eq!(t.finish(&d, 1, 0).unwrap(), winner);
            assert!(!t.empty());
        }
    }

    #[test]
    fn binary_quorum_tests_the_winning_side_and_counts_abstainers() {
        for (yes, no, idle, passes_veto, approved) in [
            (5, 4, 91, true, true),
            (5, 5, 90, true, false),
            (4, 5, 91, false, false),
            (4, 5, 92, true, false),
            (4, 3, 93, true, false),
            (5, 4, 92, true, false),
        ] {
            for (mode, passed) in [(1, passes_veto), (2, approved)] {
                let d = domain(mode);
                let mut t = Tally::new(&d).unwrap();
                t.include(&d, 1, id(1), Some(yes), mark(1, 10)).unwrap();
                t.include(&d, 2, id(2), Some(no), mark(2, 19)).unwrap();
                t.include(&d, 3, id(3), Some(idle), None).unwrap();
                assert_eq!(t.finish(&d, 3, 2).unwrap(), passed.then_some(d.action));
            }
        }
    }

    #[test]
    fn ranked_tie_prefers_prior_order_and_low_turnout_uses_first() {
        let mut d = domain(3);
        d.ranked = vec![[5; 32], [250; 32], [1; 32]];
        for (abstain, rank) in [(95, 1), (96, 0)] {
            let mut t = Tally::new(&d).unwrap();
            for (n, choice, w) in [(1, 3, 2), (2, 1, 1), (3, 2, 2)] {
                t.include(&d, n, id(n), Some(w), mark(choice, 11)).unwrap();
            }
            t.include(&d, 4, id(4), Some(abstain), None).unwrap();
            assert_eq!(t.finish(&d, 4, 3).unwrap(), Some(d.ranked[rank]));
        }
    }

    #[test]
    fn all_supported_rank_counts_and_last_choice_round_trip() {
        for count in 1u8..=8 {
            let mut d = domain(3);
            d.ranked = (1..=count).map(|x| [x + 10; 32]).collect();
            let mut t = Tally::new(&d).unwrap();
            assert!(t.include(&d, 1, id(1), Some(2), mark(count + 1, 19)).is_err());
            t.include(&d, 1, id(1), Some(2), mark(count, 19)).unwrap();
            let t = restart(&d, &t);
            assert_eq!(t.finish(&d, 1, 1).unwrap(), d.ranked.last().copied());
        }
        let mut d = domain(3);
        d.ranked = (1..=9).map(|x| [x; 32]).collect();
        assert!(Tally::new(&d).is_err());
    }

    #[test]
    fn full_width_weight_quorum_and_overflow_are_atomic() {
        let d = domain(2);
        let threshold = 17_014_118_346_046_923_173_168_730_371_588_410_573u128;
        for yes in [threshold - 1, threshold, u128::MAX - 1] {
            let mut t = Tally::new(&d).unwrap();
            t.include(&d, 1, id(1), Some(yes), mark(1, 10)).unwrap();
            t.include(&d, 2, id(2), Some(u128::MAX - yes), None).unwrap();
            let mut t = restart(&d, &t);
            let before = t.bytes();
            assert!(t.include(&d, 3, id(3), Some(1), mark(2, 10)).is_err());
            assert_eq!(t.bytes(), before);
            t.include(&d, 3, id(3), None, mark(2, 10)).unwrap();
            assert_eq!(t.finish(&d, 3, 2).unwrap(), (yes >= threshold).then_some(d.action));
        }
    }

    #[test]
    fn invalid_rows_never_consume_an_ordinal() {
        let d = domain(3);
        let mut t = Tally::new(&d).unwrap();
        t.include(&d, 1, id(1), Some(3), mark(1, 10)).unwrap();
        let before = t.bytes();
        for (n, who, weight, cast) in [
            (0, id(2), Some(1), None),
            (1, id(1), Some(1), None),
            (3, id(2), Some(1), None),
            (2, ZERO32, None, None),
            (2, id(2), Some(0), None),
            (2, id(2), Some(1), mark(1, 9)),
            (2, id(2), Some(1), mark(1, 20)),
            (2, id(2), None, mark(1, 20)),
            (2, id(2), None, mark(0, 11)),
            (2, id(2), None, mark(3, 11)),
        ] {
            assert!(t.include(&d, n, who, weight, cast).is_err());
            assert_eq!(t.bytes(), before);
        }
        t.include(&d, 2, id(2), Some(4), mark(2, 19)).unwrap();
        assert_eq!(t.finish(&d, 2, 2).unwrap(), Some(d.ranked[1]));
    }

    #[test]
    fn exclusive_counter_end_bounds_the_maximum_serial() {
        let d = domain(1);
        let mut t = Tally::new(&d).unwrap();
        let before = u64::MAX - 2;
        t.totals.scanned = before;
        t.totals.observed = before;
        t.totals.ignored = before;
        let mut t = restart(&d, &t);
        let last = before + 1;
        t.include(&d, last, id(1), Some(5), mark(2, 19)).unwrap();
        assert_eq!(t.counts(), (last, last));
        assert!(t.include(&d, u64::MAX, id(2), None, None).is_err());
        assert_eq!(t.finish(&d, last, last).unwrap(), None);
        assert!(!t.empty());
        t.totals.scanned = u64::MAX;
        assert!(Tally::parse(&d, &t.bytes()).is_err());
    }

    #[test]
    fn restart_binds_plan_policy_window_action_and_ranking() {
        let d = domain(3);
        let mut t = Tally::new(&d).unwrap();
        t.include(&d, 1, id(1), Some(1), mark(1, 10)).unwrap();
        let before = t.bytes();
        for change in 0..9 {
            let mut other = d.clone();
            match change {
                0 => other.network = [10; 32],
                1 => other.action = [10; 32],
                2 => other.binding.closes = 19,
                3 => other.policy = [10; 32],
                4 => other.plan = [10; 32],
                5 => other.ranked.reverse(),
                6 => other.quorum_bps += 1,
                7 => other.binding.version += 1,
                _ => other.kind += 1,
            }
            assert!(Tally::parse(&other, &before).is_err());
            assert!(t.include(&other, 2, id(2), None, None).is_err());
            assert!(t.finish(&other, 1, 1).is_err());
            assert_eq!(t.bytes(), before);
        }
    }

    #[test]
    fn canonical_payload_has_exact_count_and_weight_offsets() {
        let d = domain(2);
        let mut t = Tally::new(&d).unwrap();
        let w = (1u128 << 119) + 7;
        t.include(&d, 1, id(1), None, mark(1, 10)).unwrap();
        t.include(&d, 2, id(2), Some(w), mark(2, 10)).unwrap();
        t.include(&d, 3, id(3), Some(11), None).unwrap();
        t.include(&d, 4, id(4), None, None).unwrap();
        let mut expected = [0u8; 209];
        expected[0] = 1;
        expected[1..33].copy_from_slice(&digest(&d).unwrap());
        expected[40] = 4;
        expected[48] = 2;
        expected[56] = 2;
        expected[64] = 1;
        expected[65..81].copy_from_slice(&(w + 11).to_be_bytes());
        expected[97..113].copy_from_slice(&w.to_be_bytes());
        assert_eq!(t.bytes().as_slice(), &expected[..]);
        for len in 0..expected.len() {
            assert!(Tally::parse(&d, &expected[..len]).is_err());
        }
        let mut over = expected.to_vec();
        over.push(0);
        assert!(Tally::parse(&d, &over).is_err());
        for at in [0, 1, 32, 208] {
            let mut bad = expected;
            bad[at] ^= 1;
            assert!(Tally::parse(&d, &bad).is_err());
        }
    }

    #[test]
    fn impossible_counts_weights_and_score_shapes_fail_closed() {
        let d = domain(2);
        let mut t = Tally::new(&d).unwrap();
        t.include(&d, 1, id(1), Some(5), mark(1, 10)).unwrap();
        t.include(&d, 2, id(2), Some(2), None).unwrap();
        t.include(&d, 3, id(3), None, mark(2, 11)).unwrap();
        let valid = t.totals;
        for case in 0..16 {
            let mut x = valid;
            match case {
                0 => x.scanned = 1,
                1 => x.observed = 4,
                2 => x.eligible = 4,
                3 => x.ignored = 2,
                4 => x.observed = 0,
                5 => x.eligible = 0,
                6 => x.weight = 4,
                7 => x.weight = 5,
                8 => x.scores[0] = 0,
                9 => x.scores[1] = 1,
                10 => x.scores[2] = 1,
                11 => {
                    x.scores[0] = u128::MAX;
                    x.scores[1] = 1;
                }
                12 => {
                    x.eligible = 3;
                    x.ignored = 0;
                    x.scores[0] = 1;
                }
                13 => x.eligible = 1,
                14 => {
                    x.scanned = 4;
                    x.eligible = 3;
                    x.weight = 6;
                }
                _ => {
                    x.observed = 1;
                    x.ignored = 1;
                }
            }
            t.totals = x;
            assert!(Tally::parse(&d, &t.bytes()).is_err(), "case {case}");
            assert!(t.finish(&d, x.scanned, x.observed).is_err(), "case {case}");
        }
    }
}
