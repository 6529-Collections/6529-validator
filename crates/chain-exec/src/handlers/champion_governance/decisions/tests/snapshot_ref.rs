//! Private differential tests, never an opener or source of authority.
//!
//! The legacy section inspects the existing E161/E175 structural transport at
//! opening. Those voter rows do not decide final eligibility. The close section
//! instead requires an independent authenticated close-time view.

use super::*;

#[derive(Debug, PartialEq, Eq)]
enum Gap {
    Missing,
    DifferentPosition,
    DifferentAction,
    InvalidRoster,
    InvalidExclusions,
    Overflow,
    Incomplete,
    BeyondTransport,
    DifferentRows,
}

mod legacy {
    use super::*;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Position {
        // Opaque fixture identities. These are comparison inputs, not new wire fields.
        network: B32,
        rule_version: u32,
        parent_height: u64,
        parent_root: B32,
        accepted_height: u64,
        transaction: u32,
        ordinal: u32,
        pre_action_root: B32,
        accepted_tx: B32,
        accepted_at: u64,
        actor: B32,
        policy: B32,
        policy_revision: u32,
        group: B32,
        group_revision: u32,
        completed_cycle: u64,
        eligibility_ref: B32,
        exclusion_ref: B32,
    }

    fn position(version: u32) -> Position {
        Position {
            network: [181; 32],
            rule_version: version,
            parent_height: 100,
            parent_root: [182; 32],
            accepted_height: 101,
            transaction: 2,
            ordinal: 3,
            pre_action_root: [183; 32],
            accepted_tx: [184; 32],
            accepted_at: NOW,
            actor: [185; 32],
            policy: [186; 32],
            policy_revision: 7,
            group: [187; 32],
            group_revision: 6,
            completed_cycle: 91,
            eligibility_ref: [188; 32],
            exclusion_ref: [189; 32],
        }
    }

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Counts {
        all: usize,
        non_recused: usize,
        weight: u128,
    }

    #[derive(Clone, Debug)]
    struct Retained {
        at: Position,
        declared: Counts,
        rows: Vec<(B32, u128)>,
        // None means the exclusion evidence is unavailable. Some([]) proves no exclusions.
        exclusions: Option<Vec<B32>>,
    }

    // Linear merge of two ordered streams. Only eligible weight is accumulated. No
    // division, rounding, default vote weight or quorum is needed for these checks.
    fn counts(retained: &Retained) -> Result<Counts, Gap> {
        let rows = &retained.rows;
        let excluded = retained.exclusions.as_deref().ok_or(Gap::Missing)?;
        if rows.is_empty()
            || rows.iter().any(|(id, w)| *id == [0; 32] || *w == 0)
            || rows.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(Gap::InvalidRoster);
        }
        let mut consumed = 0;
        let mut weight = 0u128;
        for (id, units) in rows {
            if excluded.get(consumed) == Some(id) {
                consumed += 1;
            } else {
                weight = weight.checked_add(*units).ok_or(Gap::Overflow)?;
            }
        }
        if consumed != excluded.len() || consumed == rows.len() {
            return Err(Gap::InvalidExclusions);
        }
        let actual = Counts { all: rows.len(), non_recused: rows.len() - consumed, weight };
        if actual != retained.declared {
            return Err(Gap::Incomplete);
        }
        Ok(actual)
    }

    // `original` and `expected_at` stand for independently verified admission evidence.
    // The receipt and the complete historical input are trusted test fixtures. This
    // comparison cannot replace the missing production proof of their authenticity.
    fn compare(
        expected_at: Position,
        original: &Proposal,
        retained: Option<&Retained>,
        claimed: &Proposal,
    ) -> Result<Counts, Gap> {
        let retained = retained.ok_or(Gap::Missing)?;
        if retained.at != expected_at {
            return Err(Gap::DifferentPosition);
        }
        let a = &original.ballot;
        let b = &claimed.ballot;
        if original.version != claimed.version
            || original.source != claimed.source
            || original.op != claimed.op
            || a.digest != b.digest
            || a.champion != b.champion
            || a.opens != expected_at.accepted_at
            || a.opens != b.opens
            || a.closes != b.closes
            || a.expires != b.expires
            || a.mode != b.mode
            || a.quorum_bps != b.quorum_bps
            || a.candidates != b.candidates
        {
            return Err(Gap::DifferentAction);
        }
        let actual = counts(retained)?;
        if actual.all > 64 {
            return Err(Gap::BeyondTransport);
        }
        if retained.rows != a.voters
            || retained.rows != b.voters
            || retained.exclusions.as_ref() != Some(&a.recused)
            || retained.exclusions.as_ref() != Some(&b.recused)
        {
            return Err(Gap::DifferentRows);
        }
        Ok(actual)
    }

    // Independent readback at open, before a vote can change the eight score slots.
    // read() removes the family/version prefix. Both keys carry the proposal digest.
    fn opened_rows(p: &Proposal, retained: &Retained) -> (Vec<u8>, Vec<u8>) {
        let a = &p.ballot;
        let mut ballot = Vec::new();
        let mut binding = Vec::new();
        ballot.extend(a.champion);
        binding.extend(a.champion);
        binding.extend(p.version.to_be_bytes());
        binding.extend(p.source);
        binding.extend(p.op.to_be_bytes());
        for t in [a.opens, a.closes, a.expires] {
            ballot.extend(t.to_be_bytes());
            binding.extend(t.to_be_bytes());
        }
        ballot.push(a.mode);
        ballot.extend(a.quorum_bps.to_be_bytes());
        ballot.push(u8::try_from(a.candidates.len()).unwrap());
        for id in &a.candidates {
            ballot.extend(*id);
        }
        ballot.push(u8::try_from(retained.rows.len()).unwrap());
        let excluded = retained.exclusions.as_ref().unwrap();
        for (id, units) in &retained.rows {
            ballot.extend(*id);
            ballot.extend(units.to_be_bytes());
            ballot.push(u8::from(excluded.contains(id)));
        }
        ballot.extend([0; 8 * 16]);
        assert_eq!(ballot.len(), 189 + a.candidates.len() * 32 + retained.rows.len() * 49);
        assert_eq!(binding.len(), 94);
        (ballot, binding)
    }

    fn sample(at: Position) -> (Proposal, Retained) {
        let mut p = snapshot([193; 32], lifecycle::CONSTITUTION);
        // Distinct identities deliberately share equal weights. Swapping their
        // conflict flags preserves all scalar totals but must not preserve eligibility.
        let retained = Retained {
            at,
            declared: Counts { all: 4, non_recused: 2, weight: 12 },
            rows: vec![([1; 32], 3), ([2; 32], 3), ([3; 32], 9), ([4; 32], 9)],
            exclusions: Some(vec![[1; 32], [4; 32]]),
        };
        p.ballot.voters = retained.rows.clone();
        p.ballot.recused = retained.exclusions.clone().unwrap();
        (p, retained)
    }

    #[test]
    fn a_matching_total_cannot_substitute_for_the_original_complete_set() {
        let at = position(19);
        let (original, source) = sample(at);
        assert_eq!(compare(at, &original, None, &original), Err(Gap::Missing));
        assert_eq!(compare(at, &original, Some(&source), &original), Ok(source.declared));
        let mut unavailable = source.clone();
        unavailable.exclusions = None;
        assert_eq!(counts(&unavailable), Err(Gap::Missing));

        let mut shifted = source.clone();
        shifted.exclusions = Some(vec![[2; 32], [3; 32]]);
        assert_eq!(counts(&shifted), Ok(source.declared));
        assert_eq!(compare(at, &original, Some(&shifted), &original), Err(Gap::DifferentRows));

        let (mut claim, _) = sample(at);
        claim.ballot.voters[1].1 += 1;
        claim.ballot.voters[2].1 -= 1;
        assert_eq!(compare(at, &original, Some(&source), &claim), Err(Gap::DifferentRows));
        let (mut claim, _) = sample(at);
        claim.ballot.voters[0].0[31] = 2;
        claim.ballot.recused[0] = claim.ballot.voters[0].0;
        assert_eq!(compare(at, &original, Some(&source), &claim), Err(Gap::DifferentRows));
        let (mut claim, _) = sample(at);
        claim.ballot.voters.pop();
        claim.ballot.recused.pop();
        assert_eq!(compare(at, &original, Some(&source), &claim), Err(Gap::DifferentRows));
    }

    #[test]
    fn omissions_duplicates_unbound_exclusions_and_overflow_stay_unavailable() {
        let (_, source) = sample(position(19));
        for count in [
            Counts { all: 3, ..source.declared },
            Counts { non_recused: 3, ..source.declared },
            Counts { weight: 11, ..source.declared },
        ] {
            assert_eq!(counts(&Retained { declared: count, ..source.clone() }), Err(Gap::Incomplete));
        }

        let mut repeated = source.clone();
        repeated.rows[1].0 = repeated.rows[0].0;
        assert_eq!(counts(&repeated), Err(Gap::InvalidRoster));
        let mut repeated = source.clone();
        repeated.rows.swap(0, 3);
        assert_eq!(counts(&repeated), Err(Gap::InvalidRoster));
        let mut zero = source.clone();
        zero.rows[0].1 = 0;
        assert_eq!(counts(&zero), Err(Gap::InvalidRoster));
        let mut zero = source.clone();
        zero.rows[0].0 = [0; 32];
        assert_eq!(counts(&zero), Err(Gap::InvalidRoster));
        for exclusions in [
            vec![[1; 32], [1; 32]],
            vec![[4; 32], [1; 32]],
            vec![[1; 32], [5; 32]],
            vec![[1; 32], [2; 32], [3; 32], [4; 32]],
        ] {
            let invalid = Retained { exclusions: Some(exclusions), ..source.clone() };
            assert_eq!(counts(&invalid), Err(Gap::InvalidExclusions));
        }

        let mut large = source;
        large.rows[0].1 = u128::MAX; // excluded
        large.rows[1].1 = u128::MAX - 9;
        large.declared.weight = u128::MAX;
        assert_eq!(counts(&large), Ok(large.declared));
        large.rows[1].1 += 1;
        assert_eq!(counts(&large), Err(Gap::Overflow));
    }

    #[test]
    fn authenticated_parent_or_current_view_cannot_replace_the_frozen_action_position() {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let at = position(version);
            let (p, source) = sample(at);
            for stale in [
                Position { network: [200; 32], ..at },
                Position { rule_version: version - 1, ..at },
                Position { parent_height: 99, ..at },
                Position { parent_root: [201; 32], ..at },
                Position { accepted_height: 102, ..at },
                Position { transaction: 3, ..at },
                Position { ordinal: 4, ..at },
                Position { pre_action_root: at.parent_root, ..at },
                Position { accepted_tx: [202; 32], ..at },
                Position { accepted_at: NOW + 1, ..at },
                Position { actor: [203; 32], ..at },
                Position { policy: [204; 32], ..at },
                Position { policy_revision: 8, ..at },
                Position { group: [205; 32], ..at },
                Position { group_revision: 7, ..at },
                Position { completed_cycle: 92, ..at },
                Position { eligibility_ref: [206; 32], ..at },
                Position { exclusion_ref: [207; 32], ..at },
            ] {
                let replaced = Retained { at: stale, ..source.clone() };
                assert_eq!(compare(at, &p, Some(&replaced), &p), Err(Gap::DifferentPosition), "{stale:?}",);
                // Existing transport bytes alone do not commit these source facts.
                assert_eq!(opened_rows(&p, &replaced), opened_rows(&p, &source));
            }
        }
    }

    #[test]
    fn action_identity_version_and_window_are_not_interchangeable() {
        let at = position(19);
        let (original, source) = sample(at);
        let changed = |mutate: fn(&mut Proposal)| {
            let (mut claim, _) = sample(at);
            mutate(&mut claim);
            assert_eq!(compare(at, &original, Some(&source), &claim), Err(Gap::DifferentAction));
        };
        changed(|p| p.source[0] ^= 1);
        changed(|p| p.op ^= 1);
        changed(|p| p.version += 1);
        changed(|p| p.ballot.champion[0] ^= 1);
        changed(|p| p.ballot.digest[0] ^= 1);
        changed(|p| p.ballot.opens += 1);
        changed(|p| p.ballot.closes += 1);
        changed(|p| p.ballot.expires += 1);
        changed(|p| p.ballot.mode ^= 1);
        changed(|p| p.ballot.quorum_bps -= 1);
        changed(|p| p.ballot.candidates.push([211; 32]));
    }

    #[test]
    fn full_source_and_encodable_ballot_remain_separate_when_a_member_is_recused() {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let at = position(version);
            for size in [63usize, 64, 65, 128, 257] {
                let mut rows = Vec::new();
                for j in 1..=size {
                    let mut id = [0; 32];
                    id[24..].copy_from_slice(&(j as u64).to_be_bytes());
                    rows.push((id, j as u128));
                }
                let excluded = rows.last().unwrap().0;
                let size128 = size as u128;
                let retained = Retained {
                    at,
                    declared: Counts { all: size, non_recused: size - 1, weight: size128 * (size128 - 1) / 2 },
                    rows,
                    exclusions: Some(vec![excluded]),
                };
                let (mut p, _) = sample(at);
                p.ballot.voters = retained.rows.clone();
                p.ballot.recused = vec![excluded];
                assert_eq!(counts(&retained), Ok(retained.declared));
                if size <= 65 {
                    native_rows(version, &p, &retained, size <= 64);
                }
                if size <= 64 {
                    assert_eq!(compare(at, &p, Some(&retained), &p), Ok(retained.declared));
                } else {
                    assert_eq!(compare(at, &p, Some(&retained), &p), Err(Gap::BeyondTransport));
                    let (mut truncated, _) = sample(at);
                    truncated.ballot.voters = retained.rows[..64].to_vec();
                    truncated.ballot.recused.clear();
                    assert_eq!(compare(at, &p, Some(&retained), &truncated), Err(Gap::BeyondTransport));
                }
            }
        }
    }

    // A small exhaustive corpus compares a closed-form mask census with the ordered
    // stream calculation. Active members carry distinct weights chosen to reveal any
    // moved exclusion bit, including first and last. This is not a voting threshold.
    #[test]
    fn every_small_exclusion_position_and_missing_proof_remain_distinct() {
        for size in 1..=8usize {
            let rows: Vec<(B32, u128)> = (0..size).map(|i| ([(i + 1) as u8; 32], 1u128 << i)).collect();
            let full = (1usize << size) - 1;
            for mask in 0..=full {
                let excluded: Vec<_> = (0..size).filter(|i| mask & (1usize << *i) != 0).map(|i| rows[i].0).collect();
                let retained = Retained {
                    at: position(19),
                    declared: Counts {
                        all: size,
                        non_recused: size - mask.count_ones() as usize,
                        weight: (full ^ mask) as u128,
                    },
                    rows: rows.clone(),
                    exclusions: Some(excluded),
                };
                let expected = if mask == full { Err(Gap::InvalidExclusions) } else { Ok(retained.declared) };
                assert_eq!(counts(&retained), expected, "{size}/{mask}");
                if mask == 0 {
                    let missing = Retained { exclusions: None, ..retained };
                    assert_eq!(counts(&missing), Err(Gap::Missing));
                }
            }
        }
    }

    // The native fixture can open the existing structural format. Historical source
    // eligibility is an independent prerequisite and never follows from that success.
    fn native_rows(version: u32, p: &Proposal, retained: &Retained, encodable: bool) {
        let params = profile(version);
        let (mut state, lists) = setup(5, &params);
        let key = |family| KeyBuilder::new(family).b32(&p.ballot.digest).build();
        let ballot_key = key(0xe161);
        let binding_key = key(0xe175);
        assert!(read(&state, &ballot_key).unwrap().is_none());
        assert!(read(&state, &binding_key).unwrap().is_none());
        context(&params, &lists, |cx| {
            assert_eq!(open(&mut state, cx, p).is_ok(), encodable);
        });
        if encodable {
            let (ballot, binding) = opened_rows(p, retained);
            assert_eq!(read(&state, &ballot_key).unwrap(), Some(ballot));
            assert_eq!(read(&state, &binding_key).unwrap(), Some(binding));
        } else {
            assert!(read(&state, &ballot_key).unwrap().is_none());
            assert!(read(&state, &binding_key).unwrap().is_none());
        }
    }

    #[test]
    fn native_readback_preserves_exclusions_and_original_admission_details() {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let at = position(version);
            let (p, retained) = sample(at);
            assert_eq!(compare(at, &p, Some(&retained), &p), Ok(retained.declared));
            native_rows(version, &p, &retained, true);

            let mut moved = retained.clone();
            moved.exclusions = Some(vec![[2; 32], [3; 32]]);
            let (mut claim, _) = sample(at);
            claim.ballot.recused = moved.exclusions.clone().unwrap();
            assert_eq!(counts(&moved), Ok(retained.declared));
            assert_ne!(opened_rows(&p, &retained).0, opened_rows(&claim, &moved).0);
            assert_eq!(compare(at, &p, Some(&retained), &claim), Err(Gap::DifferentRows));
        }
    }

    // A genuine write through the old private ballot and vote paths. The marker
    // records the choice only; the aggregate stores the weight as of opening.
    // A passing test is evidence of the old path's limitation, not a close proof.
    #[test]
    fn the_old_running_score_is_not_a_close_time_census() {
        for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
            let params = profile(version);
            let (mut state, lists) = setup(5, &params);
            let digest = [194; 32];
            let mut p = snapshot(digest, lifecycle::CONSTITUTION);
            p.ballot.voters = vec![(VOTER, 3)];
            p.ballot.recused.clear();
            let prior = Retained {
                at: position(version),
                declared: Counts { all: 1, non_recused: 1, weight: 3 },
                rows: p.ballot.voters.clone(),
                exclusions: Some(vec![]),
            };
            let (mut raw, binding) = opened_rows(&p, &prior);
            let ballot_key = KeyBuilder::new(0xe161).b32(&digest).build();
            let cast_key = KeyBuilder::new(0xe162).b32(&digest).b32(&VOTER).build();
            let binding_key = KeyBuilder::new(0xe175).b32(&digest).build();
            context(&params, &lists, |cx| {
                open(&mut state, cx, &p).unwrap();
                vote(&mut state, cx, &cast(&digest, 1)).unwrap();
                let once = state.roots();
                assert!(vote(&mut state, cx, &cast(&digest, 2)).is_err());
                assert_eq!(state.roots(), once);
            });
            let score = raw.len() - 128;
            raw[score..score + 16].copy_from_slice(&3u128.to_be_bytes());
            assert_eq!(read(&state, &cast_key).unwrap(), Some(vec![1]));
            assert_eq!(read(&state, &ballot_key).unwrap(), Some(raw));
            assert_eq!(read(&state, &binding_key).unwrap(), Some(binding));
        }
    }
}
mod close {
    //! Close-time electorate consistency. No transaction selector, state writer, role
    //! grant, threshold or finalization decision lives here. Labels stand for externally
    //! authenticated evidence. A payload cannot certify its own completeness.

    use super::{Gap, B32, NOW};
    use std::collections::BTreeMap;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    struct Cut {
        // The accepted action and signed order of choices stay pinned. Current
        // membership, TDH and conflict exclusions all refer to the exact same cut.
        network: B32,
        rule_version: u32,
        action_kind: u16,
        action: B32,
        accepted_tx: B32,
        signed_ranking: B32,
        charter_revision: u32,
        policy_ref: B32,
        closes: u64,
        height: u64,
        transaction: u32,
        ordinal: u32,
        state_root: B32,
        group_revision: u32,
        cycle: u64,
        eligibility_ref: B32,
        tdh_ref: B32,
        conflict_ref: B32,
        identities: usize,
        shares: usize,
        exclusions: usize,
    }

    // Every identity in the checked domain has an explicit close-time status
    // and amount. Zero is an observed value, while no row/proof is a gap.
    #[derive(Clone)]
    struct Evidence {
        at: Cut,
        // identity, membership and independently verified total at close
        people: Option<Vec<(B32, bool, u128)>>,
        // Synthetic proof components: unique source, credited identity, effective TDH.
        // These are evidence labels, not NFT serials or a new token transfer rule.
        shares: Option<Vec<(B32, B32, u128)>>,
        recused: Option<Vec<B32>>,
    }

    #[derive(Debug, PartialEq, Eq)]
    struct Eligible {
        voters: Vec<(B32, u128)>,
        total: u128,
    }

    fn eligible_at_close(expected: Cut, actual: Option<&Evidence>) -> Result<Eligible, Gap> {
        let e = actual.ok_or(Gap::Missing)?;
        if e.at != expected {
            return Err(Gap::DifferentPosition);
        }
        let people = e.people.as_deref().ok_or(Gap::Missing)?;
        let shares = e.shares.as_deref().ok_or(Gap::Missing)?;
        let recused = e.recused.as_deref().ok_or(Gap::Missing)?;
        if people.len() != expected.identities
            || shares.len() != expected.shares
            || recused.len() != expected.exclusions
        {
            return Err(Gap::Incomplete);
        }
        if people.windows(2).any(|r| r[0].0 >= r[1].0)
            || shares.windows(2).any(|r| r[0].0 >= r[1].0)
            || people.iter().any(|row| row.0 == [0; 32])
            || shares.iter().any(|row| row.0 == [0; 32])
        {
            return Err(Gap::InvalidRoster);
        }
        if recused.windows(2).any(|r| r[0] >= r[1])
            || recused.iter().any(|id| people.binary_search_by_key(id, |r| r.0).is_err())
        {
            return Err(Gap::InvalidExclusions);
        }

        let mut by_identity = BTreeMap::<B32, u128>::new();
        for (_, owner, amount) in shares {
            let units = by_identity.entry(*owner).or_default();
            *units = units.checked_add(*amount).ok_or(Gap::Overflow)?;
        }

        let mut voters = Vec::new();
        let mut total = 0u128;
        for (id, member, observed) in people {
            let units = by_identity.remove(id).unwrap_or_default();
            if units != *observed {
                return Err(Gap::DifferentRows);
            }
            if *member && units > 0 && recused.binary_search(id).is_err() {
                total = total.checked_add(units).ok_or(Gap::Overflow)?;
                voters.push((*id, units));
            }
        }
        if !by_identity.is_empty() {
            return Err(Gap::InvalidRoster);
        }
        Ok(Eligible { voters, total })
    }

    // Compare the entire denominator, not the (potentially much smaller) cast list.
    // The claim must never establish membership in its own right.
    fn denominator(expected: Cut, proof: Option<&Evidence>, submitted: &[(B32, u128)]) -> Result<u128, Gap> {
        let complete = eligible_at_close(expected, proof)?;
        if complete.voters.as_slice() != submitted {
            return Err(Gap::DifferentRows);
        }
        Ok(complete.total)
    }

    const A: B32 = [1; 32];
    const B: B32 = [2; 32];
    const C: B32 = [3; 32];
    const D: B32 = [4; 32];
    const E: B32 = [5; 32];

    fn closing() -> Evidence {
        Evidence {
            at: Cut {
                network: [181; 32],
                rule_version: 19,
                action_kind: 2,
                action: [193; 32],
                accepted_tx: [184; 32],
                signed_ranking: [201; 32],
                charter_revision: 5,
                policy_ref: [202; 32],
                closes: NOW + 86_400_000,
                height: 120,
                transaction: 1,
                ordinal: 0,
                state_root: [203; 32],
                group_revision: 7,
                cycle: 92,
                eligibility_ref: [204; 32],
                tdh_ref: [205; 32],
                conflict_ref: [206; 32],
                identities: 5,
                shares: 5,
                exclusions: 1,
            },
            people: Some(vec![(A, true, 0), (B, true, 14), (C, true, 5), (D, false, 47), (E, true, 31)]),
            shares: Some(vec![
                ([11; 32], B, 11),
                ([12; 32], B, 3),
                ([13; 32], C, 5),
                ([14; 32], D, 47),
                ([15; 32], E, 31),
            ]),
            recused: Some(vec![E]),
        }
    }

    #[test]
    fn moving_weight_and_changing_membership_between_open_and_close_replaces_the_census() {
        let close = closing();
        let mut prior = close.clone();
        prior.at.closes = NOW;
        prior.at.height -= 1;
        prior.at.state_root[0] ^= 1;
        prior.at.group_revision -= 1;
        prior.at.cycle -= 1;
        prior.at.eligibility_ref[0] ^= 1;
        prior.at.tdh_ref[0] ^= 1;
        // Source 11 leaves A for B. C joins and D leaves. E remains recused.
        prior.people = Some(vec![(A, true, 11), (B, true, 3), (C, false, 5), (D, true, 47), (E, true, 31)]);
        prior.shares.as_mut().unwrap()[0].1 = A;
        assert_eq!(eligible_at_close(close.at, Some(&prior)), Err(Gap::DifferentPosition));
        let result = eligible_at_close(close.at, Some(&close)).unwrap();
        assert_eq!(result.voters, vec![(B, 14), (C, 5)]);
        assert_eq!(result.total, 19);

        let stale = Evidence { shares: prior.shares, ..close.clone() };
        assert_eq!(eligible_at_close(close.at, Some(&stale)), Err(Gap::DifferentRows));
        let mut duplicate = close.clone();
        duplicate.shares.as_mut().unwrap()[1].0 = [11; 32];
        assert_eq!(eligible_at_close(close.at, Some(&duplicate)), Err(Gap::InvalidRoster));
        let mut duplicate = close.clone();
        duplicate.people.as_mut().unwrap()[2].0 = B;
        assert_eq!(eligible_at_close(close.at, Some(&duplicate)), Err(Gap::InvalidRoster));
    }

    #[test]
    fn balanced_but_stale_denominator_and_second_credit_are_rejected() {
        let close = closing();
        let expected = [(B, 14), (C, 5)];
        assert_eq!(denominator(close.at, Some(&close), &expected), Ok(19));
        assert_eq!(denominator(close.at, None, &expected), Err(Gap::Missing));
        for invalid in [
            vec![(A, 11), (B, 3), (C, 5)],  // pre-transfer holder retained
            vec![(A, 11), (B, 14), (C, 5)], // same transfer credited twice
            vec![(B, 11), (B, 3), (C, 5)],  // two sources credited to one identity
            vec![(B, 14), (D, 5)],          // member who left
            vec![(B, 14), (E, 5)],          // excluded member
            vec![(C, 5), (B, 14)],          // unordered
            vec![(B, 14)],                  // no row for a new member
        ] {
            assert_eq!(denominator(close.at, Some(&close), &invalid), Err(Gap::DifferentRows));
        }
    }

    #[test]
    fn a_named_key_or_unrelated_cut_cannot_certify_the_complete_close_set() {
        let close = closing();
        let at = close.at;
        assert_eq!(eligible_at_close(at, None), Err(Gap::Missing));
        for different in [
            Cut { network: [210; 32], ..at },
            Cut { rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..at },
            Cut { action_kind: 3, ..at },
            Cut { action: [211; 32], ..at },
            Cut { accepted_tx: [212; 32], ..at },
            Cut { signed_ranking: [213; 32], ..at },
            Cut { charter_revision: 6, ..at },
            Cut { policy_ref: [214; 32], ..at },
            Cut { closes: at.closes - 1, ..at },
            Cut { closes: at.closes + 1, ..at },
            Cut { height: at.height + 1, ..at },
            Cut { transaction: 2, ..at },
            Cut { ordinal: 1, ..at },
            Cut { state_root: [215; 32], ..at },
            Cut { group_revision: 6, ..at },
            Cut { cycle: 91, ..at },
            Cut { eligibility_ref: [216; 32], ..at },
            Cut { tdh_ref: [217; 32], ..at },
            Cut { conflict_ref: [218; 32], ..at },
        ] {
            assert_eq!(eligible_at_close(different, Some(&close)), Err(Gap::DifferentPosition));
        }
        for missing in [
            Evidence { people: None, ..close.clone() },
            Evidence { shares: None, ..close.clone() },
            Evidence { recused: None, ..close.clone() },
        ] {
            assert_eq!(eligible_at_close(at, Some(&missing)), Err(Gap::Missing));
        }
        let mut removed = close.clone();
        removed.people.as_mut().unwrap().remove(0); // verified zero is still a row
        assert_eq!(eligible_at_close(at, Some(&removed)), Err(Gap::Incomplete));
        let mut unknown = close.clone();
        unknown.recused = Some(vec![[254; 32]]);
        assert_eq!(eligible_at_close(at, Some(&unknown)), Err(Gap::InvalidExclusions));
        let mut overflow = close.clone();
        overflow.shares.as_mut().unwrap()[0].2 = u128::MAX;
        assert_eq!(eligible_at_close(at, Some(&overflow)), Err(Gap::Overflow));
    }

    #[test]
    fn eligible_at_close_has_no_legacy_sixty_four_voter_cutoff() {
        for n in [63usize, 64, 65, 128, 257] {
            let mut e = closing();
            let mut people = vec![];
            let mut shares = vec![];
            for i in 1..=n {
                let mut id = [0; 32];
                id[24..].copy_from_slice(&(i as u64).to_be_bytes());
                people.push((id, true, i as u128));
                shares.push((id, id, i as u128));
            }
            e.at.identities = n;
            e.at.shares = n;
            e.at.exclusions = 0;
            e.people = Some(people);
            e.shares = Some(shares);
            e.recused = Some(vec![]);
            let eligible = eligible_at_close(e.at, Some(&e)).unwrap();
            assert_eq!(eligible.voters.len(), n);
            assert_eq!(eligible.total, n as u128 * (n as u128 + 1) / 2);
            e.people.as_mut().unwrap().pop();
            assert_eq!(eligible_at_close(e.at, Some(&e)), Err(Gap::Incomplete));
        }
    }

    #[test]
    fn conflicting_ownership_evidence_cannot_be_substituted_at_close() {
        // B founded E, an affected entry owner. The first proof establishes
        // independent open autonomy despite ranked choices. The second proves
        // common control. No extra cap is applied in either denominator.
        let terms = Controls {
            open_autonomous: true,
            founder_change_control: false,
            founder_voting_role: false,
            private_founder_inputs: false,
            members_choose_ranked_work: true,
        };
        assert_eq!(grouped_under_existing_cap(true, Some(terms)), Ok(Some(false)));
        let independent = closing();
        assert_eq!(denominator(independent.at, Some(&independent), &[(B, 14), (C, 5)]), Ok(19));
        let controlled = Controls { founder_change_control: true, ..terms };
        assert_eq!(grouped_under_existing_cap(true, Some(controlled)), Ok(Some(true)));
        let mut grouped = independent.clone();
        grouped.at.conflict_ref = [220; 32];
        grouped.at.exclusions = 2;
        grouped.recused = Some(vec![B, E]);
        assert_eq!(denominator(grouped.at, Some(&grouped), &[(C, 5)]), Ok(5));
        assert_eq!(eligible_at_close(independent.at, Some(&grouped)), Err(Gap::DifferentPosition));
        assert_eq!(eligible_at_close(grouped.at, Some(&independent)), Err(Gap::DifferentPosition));
        for e in [&independent, &grouped] {
            let mut unresolved = e.clone();
            unresolved.recused = None;
            assert_eq!(eligible_at_close(e.at, Some(&unresolved)), Err(Gap::Missing));
        }
        let mut duplicate = grouped.clone();
        duplicate.recused = Some(vec![B, B]);
        assert_eq!(eligible_at_close(grouped.at, Some(&duplicate)), Err(Gap::InvalidExclusions));
    }

    #[test]
    fn complete_zero_and_a_missing_denominator_are_different_conditions() {
        let mut empty = closing();
        empty.at.exclusions = 3;
        empty.recused = Some(vec![B, C, E]);
        assert_eq!(denominator(empty.at, Some(&empty), &[]), Ok(0));
        empty.recused = None;
        assert_eq!(denominator(empty.at, Some(&empty), &[]), Err(Gap::Missing));
        let mut high = closing();
        high.people.as_mut().unwrap()[1].2 = u128::MAX - 5;
        high.shares.as_mut().unwrap()[0].2 = u128::MAX - 8;
        assert_eq!(denominator(high.at, Some(&high), &[(B, u128::MAX - 5), (C, 5)]), Ok(u128::MAX));
        high.people.as_mut().unwrap()[1].2 += 1;
        high.shares.as_mut().unwrap()[0].2 += 1;
        assert_eq!(eligible_at_close(high.at, Some(&high)), Err(Gap::Overflow));
    }

    #[test]
    fn every_one_of_4097_unit_weights_reaches_the_consumer_in_identity_order() {
        let mut full = closing();
        full.at.identities = 4097;
        full.at.shares = 4097;
        full.at.exclusions = 0;
        let expected: Vec<_> = (1u32..=4097)
            .map(|n| {
                let mut id = [0; 32];
                id[28..].copy_from_slice(&n.to_be_bytes());
                (id, 1u128)
            })
            .collect();
        full.people = Some(expected.iter().map(|&(id, w)| (id, true, w)).collect());
        full.shares = Some(expected.iter().map(|&(id, w)| (id, id, w)).collect());
        full.recused = Some(vec![]);
        assert_eq!(denominator(full.at, Some(&full), &expected), Ok(4097));
        assert_eq!(denominator(full.at, Some(&full), &expected[..4096]), Err(Gap::DifferentRows));
        let mut shifted = expected;
        shifted[2048].0 = shifted[2047].0;
        assert_eq!(denominator(full.at, Some(&full), &shifted), Err(Gap::DifferentRows));
    }

    // Party treatment is evaluated only when a per-party cap already
    // applies. An uncapped decision does not create a new cap here.
    #[derive(Clone, Copy)]
    struct Controls {
        open_autonomous: bool,
        founder_change_control: bool,
        founder_voting_role: bool,
        private_founder_inputs: bool,
        members_choose_ranked_work: bool,
    }

    fn grouped_under_existing_cap(capped: bool, controls: Option<Controls>) -> Result<Option<bool>, Gap> {
        if !capped {
            return Ok(None);
        }
        let c = controls.ok_or(Gap::Missing)?;
        let independent =
            c.open_autonomous && !c.founder_change_control && !c.founder_voting_role && !c.private_founder_inputs;
        Ok(Some(!independent))
    }

    #[test]
    fn ranked_member_choice_does_not_change_party_status_or_create_a_cap() {
        assert_eq!(grouped_under_existing_cap(true, None), Err(Gap::Missing));
        assert_eq!(grouped_under_existing_cap(false, None), Ok(None));
        for mask in 0..16u8 {
            for ranked in [false, true] {
                let terms = Controls {
                    open_autonomous: mask & 1 != 0,
                    founder_change_control: mask & 2 != 0,
                    founder_voting_role: mask & 4 != 0,
                    private_founder_inputs: mask & 8 != 0,
                    members_choose_ranked_work: ranked,
                };
                assert_eq!(grouped_under_existing_cap(false, Some(terms)), Ok(None));
                assert_eq!(
                    grouped_under_existing_cap(true, Some(terms)),
                    Ok(Some(mask != 1)),
                    "mask {mask} ranked {}",
                    terms.members_choose_ranked_work,
                );
            }
        }
    }

    #[test]
    fn existing_cap_groups_only_a_controlled_champion() {
        // A fixed reference total in an already capped decision. This is
        // only a grouping boundary check, not a consensus weight formula.
        let reference = 10_000u128;
        let limit = reference * 1_999 / 10_000;
        let founder = 1_200u128;
        let independent = Controls {
            open_autonomous: true,
            founder_change_control: false,
            founder_voting_role: false,
            private_founder_inputs: false,
            members_choose_ranked_work: true,
        };
        let controlled = Controls { founder_voting_role: true, ..independent };
        let exceeds = |terms, weight: u128| {
            let grouped = grouped_under_existing_cap(true, Some(terms)).unwrap().unwrap();
            if grouped {
                founder + weight > limit
            } else {
                founder > limit || weight > limit
            }
        };
        assert_eq!(limit, 1_999);
        assert!(!exceeds(controlled, 799));
        assert!(exceeds(controlled, 800));
        assert!(!exceeds(independent, 800));
        assert!(!exceeds(independent, 1_999));
        assert!(exceeds(independent, 2_000));
        assert_eq!(grouped_under_existing_cap(false, Some(controlled)), Ok(None));
    }
}
