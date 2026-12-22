//! Bounded merge of the two authenticated close-time streams. Keep
//! one outstanding row from each side. A rejected page consumes the
//! cursor, so a caller cannot quietly skip it and finish a partial tally.
use super::*;

#[derive(Clone, Copy)]
pub(crate) enum Input {
    Excluded,
    Eligible(B32, u128),
    Cast(B32, u8, u64),
}

#[derive(Clone, Copy)]
pub(crate) struct Row<'a> {
    pub raw: &'a [u8],
    pub item: Input,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Work {
    pub rows: u64,
    pub bytes: u64,
}

impl Work {
    fn add(self, n: usize) -> Result<Self, Error> {
        let bytes = u64::try_from(n).map_err(|_| Error::Overflow)?;
        Ok(Self {
            rows: self.rows.checked_add(1).ok_or(Error::Overflow)?,
            bytes: self.bytes.checked_add(bytes).ok_or(Error::Overflow)?,
        })
    }

    fn fits(self, limit: Self) -> bool {
        self.rows <= limit.rows && self.bytes <= limit.bytes
    }
}

pub(crate) struct Pages<'w, 'a> {
    window: &'w Window<'a>,
    coverage: Coverage,
    expected: Work,
    used: Work,
    last_member: B32,
    last_vote: B32,
    member: Option<(B32, u128)>,
    vote: Option<(B32, usize)>,
    seen: u64,
    cast: u64,
    excluded: u64,
    weight: u128,
    turnout: u128,
    tally: [u128; OPTIONS],
}

impl<'a> Window<'a> {
    pub(crate) fn begin(
        &self,
        now: u64,
        snapshot_ms: u64,
        coverage: Coverage,
        expected: Work,
    ) -> Result<Pages<'_, 'a>, Error> {
        if now < self.closes || snapshot_ms != self.closes {
            return Err(Error::Boundary);
        }
        let minimum = coverage.eligible_count.checked_add(coverage.cast_count).ok_or(Error::Overflow)?;
        if minimum > expected.rows || expected.bytes < expected.rows {
            return Err(Error::Coverage);
        }
        Ok(Pages {
            window: self,
            coverage,
            expected,
            used: Work::default(),
            last_member: ZERO32,
            last_vote: ZERO32,
            member: None,
            vote: None,
            seen: 0,
            cast: 0,
            excluded: 0,
            weight: 0,
            turnout: 0,
            tally: [0; OPTIONS],
        })
    }
}

impl Pages<'_, '_> {
    pub(crate) fn consumed(&self) -> Work {
        self.used
    }

    fn members_done(&self) -> bool {
        self.used.rows - self.cast == self.expected.rows - self.coverage.cast_count
    }

    pub(crate) fn wants_vote(&self) -> bool {
        self.vote.is_none() && self.cast < self.coverage.cast_count && (self.member.is_some() || self.members_done())
    }

    fn merge(&mut self) -> Result<(), Error> {
        if let (Some((id, w)), Some((voter, index))) = (self.member, self.vote) {
            if voter < id {
                self.excluded += 1;
            } else if voter == id {
                self.turnout = self.turnout.checked_add(w).ok_or(Error::Overflow)?;
                self.tally[index] = self.tally[index].checked_add(w).ok_or(Error::Overflow)?;
            }
            if voter <= id {
                self.vote = None;
            }
            if id <= voter {
                self.member = None;
            }
        }
        if self.member.is_none() && self.members_done() && self.vote.take().is_some() {
            self.excluded += 1;
        }
        if self.vote.is_none() && self.cast == self.coverage.cast_count {
            self.member = None;
        }
        Ok(())
    }

    /// Charge each physical row, including exclusions, before advancing.
    /// Bounds are per call. The source supplies canonical bytes for the
    /// row itself, plus authenticated totals covering both input streams.
    pub(crate) fn advance(mut self, rows: &[Row<'_>], limit: Work) -> Result<Self, Error> {
        if rows.is_empty() || rows.len() as u128 > u128::from(limit.rows) {
            return Err(Error::Budget);
        }
        let mut work = Work::default();
        for row in rows {
            if row.raw.is_empty() {
                return Err(Error::Coverage);
            }
            work = work.add(row.raw.len())?;
            if !work.fits(limit) {
                return Err(Error::Budget);
            }
            let next = self.used.add(row.raw.len())?;
            if !next.fits(self.expected) || self.wants_vote() != matches!(row.item, Input::Cast(..)) {
                return Err(Error::Coverage);
            }
            match row.item {
                Input::Excluded => {}
                Input::Eligible(id, weight) => {
                    if id <= self.last_member || weight == 0 {
                        return Err(Error::Eligibility);
                    }
                    if self.seen >= self.coverage.eligible_count {
                        return Err(Error::Coverage);
                    }
                    self.seen += 1;
                    self.weight = self.weight.checked_add(weight).ok_or(Error::Overflow)?;
                    self.last_member = id;
                    self.member = Some((id, weight));
                }
                Input::Cast(id, choice, at) => {
                    let w = self.window;
                    let n = if w.mode == WEIGHTED { w.ranked.len() } else { 2 };
                    if id <= self.last_vote || at < w.opens || at >= w.closes || !(1..=n).contains(&usize::from(choice))
                    {
                        return Err(Error::Vote);
                    }
                    self.last_vote = id;
                    self.cast += 1;
                    self.vote = Some((id, usize::from(choice) - 1));
                }
            }
            self.used = next;
            self.merge()?;
        }
        Ok(self)
    }

    pub(crate) fn finish<E>(self, terminal: Result<Work, E>) -> Result<ResultAtClose, Error<E>> {
        if terminal.map_err(Error::Source)? != self.used
            || self.used != self.expected
            || self.seen != self.coverage.eligible_count
            || self.weight != self.coverage.eligible_weight
            || self.cast != self.coverage.cast_count
            || self.member.is_some()
            || self.vote.is_some()
        {
            return Err(Error::Coverage);
        }
        self.window.outcome(self.weight, self.turnout, self.excluded, self.tally)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Input::*;

    const RANK: [B32; 2] = [[201; 32], [202; 32]];
    const END: u64 = DAY_MS + 1;

    fn window() -> Window<'static> {
        let t = Terms { kind: 1, mode: WEIGHTED, duration_ms: None, quorum_bps: None };
        Window::new(1, t, [193; 32], 1, &RANK).unwrap()
    }

    fn row(item: Input) -> Row<'static> {
        Row { raw: &[1], item }
    }

    #[test]
    fn every_page_split_preserves_pending_matches_and_exclusions() {
        let w = window();
        let m = [([2; 32], 10), ([4; 32], 3)];
        let v = [([1; 32], 1, 1), ([2; 32], 2, 1), ([3; 32], 1, 1), ([6; 32], 1, 1)];
        let answer = w.tally(END, END, &m, &v).unwrap();
        assert_eq!((answer.turnout, answer.excluded_casts), (10, 3));
        let mut rows = [
            row(Excluded),
            row(Eligible([2; 32], 10)),
            row(Cast([1; 32], 1, 1)),
            row(Cast([2; 32], 2, 1)),
            row(Eligible([4; 32], 3)),
            row(Cast([3; 32], 1, 1)),
            row(Cast([6; 32], 1, 1)),
            row(Excluded),
        ];
        rows[7].raw = &[1; 9];
        let cost = Work { rows: 8, bytes: 16 };
        let coverage = Coverage { eligible_count: 2, eligible_weight: 13, cast_count: 4 };
        for mask in 0..128 {
            let mut p = w.begin(END, END, coverage, cost).unwrap();
            let mut from = 0;
            for i in 0..8 {
                if i == 7 || mask & (1 << i) != 0 {
                    p = p.advance(&rows[from..=i], cost).unwrap();
                    from = i + 1;
                }
            }
            assert_eq!(p.consumed(), cost);
            assert_eq!(p.finish(Ok::<_, ()>(cost)).unwrap(), answer);
        }
    }

    #[test]
    fn all_excluded_pages_consume_both_limits_and_cannot_spin() {
        let w = window();
        let c = Coverage { eligible_count: 0, eligible_weight: 0, cast_count: 0 };
        let price = Work { rows: 64, bytes: 128 };
        let all = Work { rows: 128, bytes: 256 };
        let rows = [Row { raw: &[1; 2], item: Excluded }; 64];
        let start = || w.begin(END, END, c, all).unwrap();
        for bad in [Work { rows: 63, ..price }, Work { bytes: 127, ..price }] {
            assert!(matches!(start().advance(&rows, bad), Err(Error::Budget)));
        }
        assert!(start().advance(&[], price).is_err());
        let first = start().advance(&rows, price).unwrap();
        assert_eq!(first.consumed(), price);
        assert_eq!(first.finish(Ok::<_, ()>(all)), Err(Error::Coverage));
        let done = || start().advance(&rows, price).unwrap().advance(&rows, price).unwrap();
        assert_eq!(done().finish(Ok::<_, ()>(all)), Err(Error::EmptyWeight));
        assert_eq!(done().finish(Err(43)), Err(Error::Source(43)));
        assert!(done().advance(&rows, price).is_err());
        assert!((Work { rows: 1, bytes: u64::MAX }).add(1).is_err());
        assert!((Work { rows: u64::MAX, bytes: 1 }).add(1).is_err());
    }

    #[test]
    fn a_conflict_exclusion_never_reassigns_a_member_vote_to_the_founder() {
        // The producer applies the four independence tests and any
        // relevant party conflict. WEIGHTED alone changes no identity.
        let w = window();
        let a = row(Eligible([1; 32], 9));
        let b = row(Eligible([2; 32], 1));
        let x = row(Cast([1; 32], 2, 1));
        let y = row(Cast([2; 32], 1, 1));
        for (rows, n, weight, winner) in [([a, x, b, y], 2, 10, RANK[1]), ([row(Excluded), b, x, y], 1, 1, RANK[0])] {
            let c = Coverage { eligible_count: n, eligible_weight: weight, cast_count: 2 };
            let work = Work { rows: 4, bytes: 4 };
            let p = w.begin(END, END, c, work).unwrap().advance(&rows, work).unwrap();
            let out = p.finish(Ok::<_, ()>(work)).unwrap();
            assert_eq!((out.turnout, out.excluded_casts, out.winner), (weight, 2 - n, Some(winner)));
        }
    }

    #[test]
    fn exact_large_decision_with_no_roster_buffer() {
        let w = window();
        let cost = Work { rows: 8194, bytes: 8194 };
        let c = Coverage { eligible_count: 4097, eligible_weight: 4097, cast_count: 4097 };
        let mut p = w.begin(END, END, c, cost).unwrap();
        for n in 1u32..=4097 {
            let mut id = ZERO32;
            id[28..].copy_from_slice(&n.to_be_bytes());
            let pair = [row(Eligible(id, 1)), row(Cast(id, if n <= 2048 { 1 } else { 2 }, 1))];
            p = p.advance(&pair, Work { rows: 2, bytes: 2 }).unwrap();
        }
        assert_eq!(p.consumed(), cost);
        let out = p.finish(Ok::<_, ()>(cost)).unwrap();
        assert_eq!((out.needed, out.turnout, out.winner), (205, 4097, Some(RANK[1])));
    }

    #[test]
    fn no_shortcuts_for_invalid_rows_or_weight_overflow() {
        let w = window();
        let limit = Work { rows: 2, bytes: 2 };
        let c = Coverage { eligible_count: 2, eligible_weight: u128::MAX, cast_count: 0 };
        let start = || w.begin(END, END, c, limit).unwrap();
        let one = row(Eligible([1; 32], u128::MAX));
        let two = row(Eligible([2; 32], 1));
        assert!(matches!(start().advance(&[one, two], limit), Err(Error::Overflow)));
        assert!(matches!(start().advance(&[one, one], limit), Err(Error::Eligibility)));
        assert!(start().advance(&[Row { raw: &[], ..one }], limit).is_err());
        let c = Coverage { eligible_count: 1, eligible_weight: 1, cast_count: 1 };
        let first = w.begin(END, END, c, limit).unwrap().advance(&[two], limit).unwrap();
        assert!(first.wants_vote());
        assert!(first.advance(&[row(Excluded)], limit).is_err());
    }
}
