//! Test-only comparison of the proposed distinct counter and the legacy
//! opening-list writer. The scalar is not present in any legacy ballot.
//! No current membership fact, ordered source or operation is introduced.
use super::*;

// Private arithmetic core for a separately versioned ballot aggregate.
// The caller must decode the typed marker and prove both issuance mappings
// under the same branch. Missing proof must not become a negative lookup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CastCount(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CastSlot {
    ProvedAbsent,
    Present,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CensusError {
    Encoding,
    Unissued,
    Duplicate,
    Inconsistent,
}

impl CastCount {
    // Only after the opening transition has proved a new binding and
    // an unused digest. Never a default for a missing state key.
    fn fresh() -> Self {
        Self(0)
    }

    fn decode_field(field: &[u8]) -> Result<Self, CensusError> {
        let bytes = field.try_into().map_err(|_| CensusError::Encoding)?;
        Ok(Self(u64::from_be_bytes(bytes)))
    }

    fn encode_field(self) -> [u8; 8] {
        self.0.to_be_bytes()
    }

    fn next(self, end: u64, issued: u64, slot: CastSlot) -> Result<Self, CensusError> {
        if issued == 0 || issued >= end {
            return Err(CensusError::Unissued);
        }
        if self.0 >= end {
            return Err(CensusError::Inconsistent);
        }
        if slot == CastSlot::Present {
            if self.0 == 0 {
                return Err(CensusError::Inconsistent);
            }
            return Err(CensusError::Duplicate);
        }
        let n = self.0.checked_add(1).ok_or(CensusError::Inconsistent)?;
        if n >= end {
            return Err(CensusError::Inconsistent);
        }
        Ok(Self(n))
    }

    // The close consumer must also prove one-to-one coverage and anchor
    // the same typed state. Arithmetic alone cannot establish membership.
    fn complete(self, end: u64, scanned: u64, eligible: u64, counted: u64, ignored: u64) -> Result<(), CensusError> {
        if scanned.checked_add(1) != Some(end)
            || self.0 > scanned
            || eligible > scanned
            || counted > eligible
            || ignored > scanned - eligible
            || counted.checked_add(ignored) != Some(self.0)
        {
            return Err(CensusError::Inconsistent);
        }
        Ok(())
    }
}

fn issued(end: u64, id: B32, reverse: Option<u64>, forward: Option<B32>) -> Result<u64, CensusError> {
    let n = reverse.ok_or(CensusError::Unissued)?;
    if n == 0 || n >= end || id == ZERO32 || forward != Some(id) {
        return Err(CensusError::Unissued);
    }
    Ok(n)
}

fn marker_key(d: &B32) -> Vec<u8> {
    KeyBuilder::new(0xe162).b32(d).b32(&VOTER).build()
}

fn legacy_marker(s: &State, digest: &B32, choice: u8) {
    assert_eq!(StateView::get(s, &marker_key(digest)).unwrap(), Some(vec![0xe1, 0x62, 0, 1, choice]),);
}

#[test]
fn fresh_count_has_exactly_eight_bytes_and_no_missing_default() {
    assert_eq!(CastCount::fresh().encode_field(), [0; 8]);
    for k in 0usize..=16 {
        let bytes = vec![0; k];
        let found = CastCount::decode_field(&bytes);
        if k == 8 {
            assert_eq!(found, Ok(CastCount::fresh()));
        } else {
            assert_eq!(found, Err(CensusError::Encoding));
        }
    }
    let count = CastCount::decode_field(&[1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    assert_eq!(count.0, 0x0102_0304_0506_0708);
    assert_eq!(count.encode_field(), [1, 2, 3, 4, 5, 6, 7, 8]);
}

#[test]
fn issuance_requires_real_identity_and_a_bounded_round_trip() {
    for (end, reverse, forward) in [
        (2, None, Some(VOTER)),
        (2, Some(1), None),
        (2, Some(1), Some(TARGET)),
        (2, Some(0), Some(VOTER)),
        (2, Some(2), Some(VOTER)),
        (0, Some(1), Some(VOTER)),
    ] {
        assert_eq!(issued(end, VOTER, reverse, forward), Err(CensusError::Unissued));
    }
    assert_eq!(issued(2, ZERO32, Some(1), Some(ZERO32)), Err(CensusError::Unissued));
    assert_eq!(issued(2, VOTER, Some(1), Some(VOTER)), Ok(1));
    assert_eq!(issued(5, VOTER, Some(4), Some(VOTER)), Ok(4));
}

#[test]
fn distinct_census_accepts_the_last_issued_number_but_never_wraps() {
    let m = u64::MAX;
    let last = CastCount(m - 2).next(m, m - 1, CastSlot::ProvedAbsent).unwrap();
    assert_eq!(last.0, m - 1);
    assert!(last.complete(m, m - 1, 0, 0, m - 1).is_ok());
    assert!(last.next(m, m - 1, CastSlot::ProvedAbsent).is_err());
    assert!(CastCount(m).next(m, 1, CastSlot::ProvedAbsent).is_err());
    assert!(CastCount::fresh().next(m, m, CastSlot::ProvedAbsent).is_err());
    assert!(CastCount::fresh().complete(0, m, 0, 0, 0).is_err());
    assert!(CastCount::fresh().complete(1, 0, 0, 0, 0).is_ok());
    assert!(CastCount::fresh().next(2, 1, CastSlot::Present).is_err());
    assert_eq!(last.next(m, 1, CastSlot::Present), Err(CensusError::Duplicate));
}

// Match the sealed close using real B32 fixture identities. Issuance
// numbers run in reverse order and never stand in for a principal ID.
fn compare_to_close() {
    use super::super::closing::{Coverage, Terms, Window};

    fn fixture_id(label: u32) -> B32 {
        let mut id = [0; 32];
        id[28..].copy_from_slice(&label.to_be_bytes());
        id
    }

    const PEOPLE: u32 = 4_097;
    let end = u64::from(PEOPLE) + 1;
    let mut c = CastCount::fresh();
    for label in 1..=PEOPLE {
        let serial = end - u64::from(label);
        c = c.next(end, serial, CastSlot::ProvedAbsent).unwrap();
    }
    assert_eq!(c.0, 4_097);

    let ranked = [[201; 32], [202; 32]];
    let t = Terms { kind: 1, mode: 3, duration_ms: None, quorum_bps: None };
    let w = Window::new(1, t, [177; 32], NOW, &ranked).unwrap();
    let close = w.deadline();
    assert_eq!(close, NOW + DAY_MS);
    for (ignored, expected_weight, rank) in [(0u64, 4_097u128, 1usize), (1, 4_097, 0), (2, 4_096, 0), (3, 4_094, 1)] {
        let eligible = c.0 - ignored;
        let run = |omit: bool| {
            // Transfer from 2049 to 2, then departure of 1 and recusal
            // of 2. Each step keeps all original casts in the census.
            let members = (1..=PEOPLE).filter_map(|i| {
                if (ignored >= 1 && i == 2049) || (ignored >= 2 && i == 1) || (ignored >= 3 && i == 2) {
                    return None;
                }
                let weight = if ignored >= 1 && i == 2 { 2u128 } else { 1 };
                Some(Ok::<_, ()>((fixture_id(i), weight)))
            });
            let casts = (1..=PEOPLE).filter_map(|i| {
                if omit && i == 2049 {
                    return None;
                }
                let choice = if i <= 2048 { 1u8 } else { 2 };
                Some(Ok::<_, ()>((fixture_id(i), choice, NOW)))
            });
            let coverage = Coverage { eligible_count: eligible, eligible_weight: expected_weight, cast_count: c.0 };
            w.tally_stream(close, close, coverage, members, casts)
        };
        let result = run(false).unwrap();
        assert_eq!(result.eligible, expected_weight);
        assert_eq!(result.needed, 205);
        assert_eq!(result.turnout, expected_weight);
        assert_eq!(result.excluded_casts, ignored);
        assert_eq!(result.winner, Some(ranked[rank]));
        assert!(c.complete(end, 4_097, eligible, eligible, ignored).is_ok());
        assert!(run(true).is_err());
    }
}

#[test]
fn every_close_subset_preserves_distinct_and_ignored_cardinality() {
    let mut comparisons = 0usize;
    for n in 0..=7u32 {
        let end = u64::from(n) + 1;
        for casts in 0..(1u32 << n) {
            let mut counter = CastCount::fresh();
            for slot in 0..n {
                if casts & (1u32 << slot) != 0 {
                    let number = u64::from(slot) + 1;
                    counter = counter.next(end, number, CastSlot::ProvedAbsent).unwrap();
                    assert_eq!(counter.next(end, number, CastSlot::Present), Err(CensusError::Duplicate),);
                }
            }
            assert_eq!(counter.0, u64::from(casts.count_ones()));
            for eligible in 0..(1u32 << n) {
                let e = u64::from(eligible.count_ones());
                let counted = u64::from((casts & eligible).count_ones());
                let ignored = u64::from((casts & !eligible).count_ones());
                assert!(counter.complete(end, u64::from(n), e, counted, ignored).is_ok());
                assert!(counter.complete(end, u64::from(n), e, counted, ignored + 1).is_err());
                assert!(counter.complete(end, u64::from(n) + 1, e, counted, ignored).is_err());
                if ignored != 0 {
                    assert!(counter.complete(end, u64::from(n), e, counted, ignored - 1).is_err());
                }
                comparisons += 1;
            }
        }
    }
    assert_eq!(comparisons, 21_845);
    compare_to_close();
}

#[test]
fn legacy_second_choice_and_identical_duplicate_leave_the_cast_unchanged() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let digest = [171; 32];
            let proposal = snapshot(digest, lifecycle::CONSTITUTION);
            open(&mut s, cx, &proposal).unwrap();
            assert!(StateView::get(&s, &marker_key(&digest)).unwrap().is_none());
            for first in [1u8, 2] {
                // Establish that both choices are independently valid.
                let mut fresh = s.fork();
                vote(&mut fresh, cx, &cast(&digest, first)).unwrap();
                legacy_marker(&fresh, &digest, first);
                let original = fresh.roots();
                for proposed in [first, 3 - first] {
                    let again = vote(&mut fresh, cx, &cast(&digest, proposed));
                    assert!(matches!(
                        again,
                        Err(Fail::Rule(r)) if r.code == codes::ALREADY_EXISTS
                    ));
                    assert_eq!(fresh.roots(), original);
                    legacy_marker(&fresh, &digest, first);
                }
            }
        });
    }
}

#[test]
fn later_inactive_or_recused_identity_keeps_the_original_cast() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let digest = [172; 32];
        let proposal = snapshot(digest, lifecycle::CONSTITUTION);
        open(&mut s, cx, &proposal).unwrap();
        vote(&mut s, cx, &cast(&digest, 1)).unwrap();
        legacy_marker(&s, &digest, 1);
        // The proposed scalar counter is deliberately independent of
        // the legacy row. No legacy ballot acquires this count.
        let c = CastCount::fresh().next(2, 1, CastSlot::ProvedAbsent).unwrap();
        assert!(c.complete(2, 1, 1, 1, 0).is_ok());
        let before = s.roots();
        // A supplied close exclusion cannot erase the accepted marker.
        assert!(c.complete(2, 1, 0, 0, 1).is_ok());
        assert!(c.complete(2, 1, 0, 0, 0).is_err());
        assert_eq!(s.roots(), before);
        let k = keys::principal(&VOTER);
        let mut who = typed::get::<Principal, _>(&s, &k).unwrap();
        who.status = Principal::MERGED;
        typed::put(&mut s, &k, &who).unwrap();
        let inactive_root = s.roots();
        assert!(matches!(
            vote(&mut s, cx, &cast(&digest, 2)),
            Err(Fail::Rule(r)) if r.code == codes::KEY_NOT_BOUND
        ));
        assert_eq!(s.roots(), inactive_root);
        assert!(c.complete(2, 1, 0, 0, 1).is_ok());
        legacy_marker(&s, &digest, 1);
    });
}

#[test]
fn result_expiry_confers_no_right_to_reopen_or_clear_the_cast() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = [173; 32];
        let proposal = snapshot(d, lifecycle::CONSTITUTION);
        open(&mut s, cx, &proposal).unwrap();
        vote(&mut s, cx, &cast(&d, 1)).unwrap();
        let root = s.roots();
        let expiry = proposal.ballot.expires;
        assert_eq!(winner(&s, &ID, &d, 1, proposal.op, expiry).unwrap(), None);
        let later = Cx {
            header: cx.header,
            tx_id: cx.tx_id,
            signer: cx.signer,
            block: &Block { height: 504, time_ms: expiry },
            params: cx.params,
            tdh: cx.tdh,
            rosters: cx.rosters,
            meter: cx.meter,
            fee: None,
            entry_ordinal: cx.entry_ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut retry = snapshot(d, lifecycle::CONSTITUTION);
        retry.ballot.opens = expiry;
        retry.ballot.closes = expiry + 10;
        retry.ballot.expires = expiry + 900;
        assert!(matches!(
            open(&mut s, &later, &retry),
            Err(Fail::Rule(r)) if r.code == codes::ALREADY_EXISTS
        ));
        assert_eq!(s.roots(), root);
        legacy_marker(&s, &d, 1);
        // The later window is valid for a genuinely new digest.
        retry.ballot.digest = [175; 32];
        let mut control = s.fork();
        open(&mut control, &later, &retry).unwrap();
        legacy_marker(&control, &d, 1);
    });
}

struct Cut<'a> {
    outer: &'a mut dyn StateWrite,
    writes: usize,
    until: usize,
}

impl StateView for Cut<'_> {
    fn get(&self, k: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.outer.get(k)
    }
    fn range_counted(&self, k: &[u8], n: u64) -> Result<Entries, StateError> {
        self.outer.range_counted(k, n)
    }
}

impl StateWrite for Cut<'_> {
    fn set(&mut self, k: &[u8], v: Vec<u8>) -> Result<(), StateError> {
        if self.writes == self.until {
            return Err(StateError::TooLarge);
        }
        self.outer.set(k, v)?;
        self.writes += 1;
        Ok(())
    }
    fn delete(&mut self, _: &[u8]) -> Result<(), StateError> {
        panic!("opening and first cast do not remove rows")
    }
}

#[test]
fn partial_ballot_publication_requires_discard_of_the_enclosing_overlay() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = [174; 32];
        let proposal = snapshot(d, lifecycle::CONSTITUTION);
        for opening in [true, false] {
            let stable = s.roots();
            let perform = |state: &mut dyn StateWrite| {
                if opening {
                    open(state, cx, &proposal)
                } else {
                    vote(state, cx, &cast(&d, 1))
                }
            };
            let mut control = s.fork();
            perform(&mut control).unwrap();
            for until in [0, 1] {
                let mut outer = Overlay::new(&s);
                let mut cut = Cut { outer: &mut outer, writes: 0, until };
                let result = perform(&mut cut);
                assert!(matches!(result, Err(Fail::Stop(_))));
                assert_eq!(cut.writes, until);
                // Never publish this partial parent diff into stable state.
                assert_eq!(outer.into_diff().len(), until);
                assert_eq!(s.roots(), stable);
                // Exercise the real outer helper, in addition to observing
                // the discarded partial parent above.
                let result = atomic(&mut s, |outer| perform(&mut Cut { outer, writes: 0, until }));
                assert!(matches!(result, Err(Fail::Stop(_))));
                assert_eq!(s.roots(), stable);
            }
            perform(&mut s).unwrap();
            assert_eq!(s.roots(), control.roots());
            if !opening {
                legacy_marker(&s, &d, 1);
            }
        }
    });
}
