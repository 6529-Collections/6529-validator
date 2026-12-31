use super::*;

pub(super) fn refused(s: &mut Book, d: &Decision, cx: &Context<'_>, reason: Refusal) {
    let before = s.clone();
    assert_eq!(s.settle(d, cx), Err(reason));
    assert_eq!(s, &before);
}

#[test]
fn no_other_source_covers_an_absent_or_insufficient_budget() {
    let d = first();
    let mut s = book();
    let approved = s.budget.unwrap();
    for budget in [
        None,
        Some(Budget { id: [77; 32], ..approved }),
        Some(Budget { scope: Scope { champion: [78; 32], ..SUBJECT }, ..approved }),
        Some(Budget { scope: Scope { network: [79; 32], ..SUBJECT }, ..approved }),
    ] {
        s.budget = budget;
        refused(&mut s, &d, &context(&d, FIRST), Refusal::Budget);
    }
    s.budget = Some(Budget { remaining: 16, ..approved });
    refused(&mut s, &d, &context(&d, FIRST), Refusal::Insufficient);
    let quote = d.expected_quote();
    s.budget = Some(Budget { remaining: 17, ..approved });
    for price in [
        None,
        Some(Quote { id: [17; 32], ..quote }),
        Some(Quote { scope: Scope { network: [1; 32], ..SUBJECT }, ..quote }),
        Some(Quote { budget_id: [23; 32], ..quote }),
        Some(Quote { revision: 2, ..quote }),
        Some(Quote { term: 1, ..quote }),
        Some(Quote { fee: 0, ..quote }),
    ] {
        refused(&mut s, &d, &Context { quote: price, ..context(&d, FIRST) }, Refusal::Quote);
    }
    assert_eq!(s.settle(&d, &context(&d, FIRST)), Ok(Outcome::Applied { fee: 17 }));
    assert_eq!(s.budget.unwrap().remaining, 0);
    let after = s.clone();
    assert_eq!(s.settle(&d, &context(&d, NEXT)), Ok(Outcome::Duplicate { original: FIRST }));
    assert_eq!(s, after);
}

#[test]
fn wide_quotes_do_not_wrap_and_no_revision_can_be_charged_twice() {
    let mut d = first();
    for fee in [1, 17, u64::MAX as u128 + 1, u128::MAX] {
        for available in [0, fee - 1, fee, u128::MAX] {
            let mut s = book();
            s.budget.as_mut().unwrap().remaining = available;
            d.fee = fee;
            if available < fee {
                refused(&mut s, &d, &context(&d, FIRST), Refusal::Insufficient);
                continue;
            }
            assert_eq!(s.settle(&d, &context(&d, FIRST)), Ok(Outcome::Applied { fee }));
            assert_eq!(s.budget.unwrap().remaining, available - fee);
            let once = s.clone();
            for at in [FIRST, NEXT, LAST, Position { height: u64::MAX, ..FIRST }] {
                assert_eq!(s.settle(&d, &context(&d, at)), Ok(Outcome::Duplicate { original: FIRST }));
                assert_eq!(s, once);
            }
            let altered = Decision { fee: fee - 1, ..d.clone() };
            refused(&mut s, &altered, &context(&altered, NEXT), Refusal::Conflict);
        }
    }
}

#[test]
fn only_an_exact_selection_and_threshold_can_take_effect() {
    let mut s = book();
    let mut d = first();
    for rules in [0, 18, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1] {
        refused(&mut s, &d, &Context { rules, ..context(&d, FIRST) }, Refusal::Rules);
    }
    for n in 0..=65 {
        d.selection = selection(n);
        let majority = u16::from(n) / 2 + 1;
        for threshold in [majority - 1, majority, majority + 1] {
            d.threshold = threshold;
            if (3..=64).contains(&n) && threshold == majority {
                let mut trial = s.clone();
                let cx = Context { rules: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..context(&d, FIRST) };
                assert_eq!(trial.settle(&d, &cx), Ok(Outcome::Applied { fee: 17 }));
            } else {
                refused(&mut s, &d, &context(&d, FIRST), Refusal::Roster);
            }
        }
    }
    let d = first();
    let mut wrong = d.selection.clone();
    wrong.root[31] ^= 1;
    refused(&mut s, &d, &Context { selection: &wrong, ..context(&d, FIRST) }, Refusal::Roster);
    for change in 0..8 {
        let mut d = first();
        let m = &mut d.selection.members;
        match change {
            0 => m[0].account = SUBJECT.champion,
            1 => m[0].operator = m[1].operator,
            2 => m[0].account = m[1].account,
            3 => m[0].validator = m[1].validator,
            4 => m.swap(0, 1),
            5 => m[0].account = ZERO,
            6 => m[0].operator = ZERO,
            _ => m[0].validator = ZERO,
        }
        refused(&mut s, &d, &context(&d, FIRST), Refusal::Roster);
    }
}

#[test]
fn the_previous_threshold_controls_refills_and_new_terms() {
    // The existing five-member committee needs three. A refill needs
    // four retained members. The turn of a term can proceed with three.
    let (s, d) = opened();
    for (term, retained) in [(0, vec![4]), (1, vec![3, 4, 5]), (2, vec![])] {
        for count in 0..=5 {
            let next = replace(&d, count, term);
            let mut trial = s.clone();
            if retained.contains(&count) {
                assert_eq!(trial.settle(&next, &context(&next, NEXT)), Ok(Outcome::Applied { fee: 17 }));
                assert_eq!(trial.budget.unwrap().remaining, 66);
            } else {
                refused(&mut trial, &next, &context(&next, NEXT), Refusal::Term);
            }
        }
    }
    let mut s = s;
    let next = replace(&d, 4, 0);
    let changed = Decision { public_key: [33; 48], ..next.clone() };
    refused(&mut s, &changed, &context(&changed, NEXT), Refusal::Conflict);
    let unchanged = Decision { commitments: d.commitments, ..next.clone() };
    refused(&mut s, &unchanged, &context(&unchanged, NEXT), Refusal::Conflict);
    let skipped = Decision { revision: 3, ..next.clone() };
    refused(&mut s, &skipped, &context(&skipped, NEXT), Refusal::Conflict);
    refused(&mut s, &next, &context(&next, FIRST), Refusal::Position);
}

#[test]
fn changing_the_committee_size_changes_the_next_refill_threshold() {
    let (mut s, first) = opened();
    let mut seven = replace(&first, 3, 1);
    seven.selection.members.extend_from_slice(&selection(9).members[7..9]);
    seven.threshold = 4;
    // Three of five serve again. Their old threshold decides the turn.
    assert_eq!(s.settle(&seven, &context(&seven, NEXT)), Ok(Outcome::Applied { fee: 17 }));
    // This time four of seven cannot refill the committee. Five can.
    let mut newer = seven.clone();
    newer.revision += 1;
    newer.commitments[1] ^= 1;
    newer.selection.day += 1;
    newer.selection.root[1] ^= 1;
    newer.quote_id[1] ^= 1;
    let extras = selection(12);
    newer.selection.members[4..].copy_from_slice(&extras.members[9..12]);
    refused(&mut s, &newer, &context(&newer, LAST), Refusal::Term);
    newer.selection.members[4] = seven.selection.members[4];
    assert_eq!(s.settle(&newer, &context(&newer, LAST)), Ok(Outcome::Applied { fee: 17 }));
    assert_eq!(s.budget.unwrap().remaining, 49);
    let old = s.clone();
    for earlier in [&first, &seven, &newer] {
        assert!(matches!(s.settle(earlier, &context(&newer, LAST)), Ok(Outcome::Duplicate { .. })));
    }
    assert_eq!(s, old);
}

#[test]
fn matching_positions_on_another_branch_cannot_replace_the_accepted_record() {
    let (original, d) = opened();
    let mut alternate = book();
    let missing = Context { source: ZERO, ..context(&d, FIRST) };
    refused(&mut alternate, &d, &missing, Refusal::Position);
    let other = Context { source: [77; 32], ..context(&d, FIRST) };
    assert_eq!(alternate.settle(&d, &other), Ok(Outcome::Applied { fee: 17 }));
    let a = approved(&d);
    let b = CertifiedAct { source: other.source, ..approved(&d) };
    let live = observe(&d, &a, NEXT);
    assert!(original.confirm(&a, &live).is_ok());
    assert!(alternate.confirm(&b, &live).is_ok());
    assert_eq!(alternate.confirm(&a, &live), Err(Refusal::Stale));
    assert_eq!(original.confirm(&b, &live), Err(Refusal::Stale));
}
