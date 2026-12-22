use super::history::refused;
use super::*;

#[test]
fn the_same_block_can_contain_two_different_committee_revisions() {
    let (mut s, first) = opened();
    let later = replace(&first, 4, 0);
    let original = approved(&first);
    assert_eq!(s.confirm(&original, &observe(&first, &original, FIRST)), Err(Refusal::Stale));
    assert!(s.confirm(&original, &observe(&first, &original, NEXT)).is_ok());
    assert_eq!(s.settle(&later, &context(&later, NEXT)), Ok(Outcome::Applied { fee: 17 }));
    let updated = CertifiedAct { authority_at: NEXT, ..approved(&later) };
    assert!(s.confirm(&original, &observe(&first, &original, NEXT)).is_ok());
    assert_eq!(s.confirm(&updated, &observe(&later, &updated, NEXT)), Err(Refusal::Stale));
    assert_eq!(s.confirm(&original, &observe(&later, &original, LAST)), Err(Refusal::Stale));
    assert!(s.confirm(&updated, &observe(&later, &updated, LAST)).is_ok());
    let before = s.clone();
    // A late delivery can still read its original record after a new
    // committee has been installed and the old quote has expired.
    let duplicate = Context { quote: None, ..context(&later, LAST) };
    assert_eq!(s.settle(&first, &duplicate), Ok(Outcome::Duplicate { original: FIRST }));
    assert_eq!(s, before);
    let diff = Decision { quote_id: later.quote_id, ..first.clone() };
    refused(&mut s, &diff, &duplicate, Refusal::Conflict);
    let before_first = Context { at: Position { height: 98, ..FIRST }, ..context(&first, FIRST) };
    refused(&mut s, &first, &before_first, Refusal::Position);
}

#[test]
fn the_act_names_the_exact_history_and_current_record() {
    let (s, d) = opened();
    let proposed = approved(&d);
    let expected = observe(&d, &proposed, NEXT);
    assert!(s.confirm(&proposed, &expected).is_ok());
    for i in 0..6 {
        let mut other = proposed.clone();
        match i {
            0 => other.term += 1,
            1 => other.revision += 1,
            2 => other.key[47] ^= 1,
            3 => other.commitments[0] ^= 1,
            4 => other.roster_root[0] ^= 1,
            _ => other.authority_at.transaction -= 1,
        }
        assert_eq!(s.confirm(&other, &expected), Err(Refusal::Stale));
    }
    for i in 0..15 {
        let mut other = proposed.clone();
        let a = &mut other.act;
        match i {
            0 => a.scope.network[0] ^= 1,
            1 => a.scope.champion[0] ^= 1,
            2 => a.digest[31] ^= 1,
            3 => a.wake += 1,
            4 => a.index += 1,
            5 => a.charter += 1,
            6 => a.leaf[31] ^= 1,
            7 => a.runner[31] ^= 1,
            8 => a.auditor[31] ^= 1,
            9 => a.expires += 1,
            10 => a.mandate += 1,
            11 => a.asset[31] ^= 1,
            12 => a.recipient[31] ^= 1,
            13 => a.amount += 1,
            _ => a.budget_id[31] ^= 1,
        }
        assert_eq!(s.confirm(&other, &expected), Err(Refusal::Scope));
    }
    assert_eq!(s.confirm(&proposed, &Observed { rules: 18, ..expected }), Err(Refusal::Rules));
    assert_eq!(s.confirm(&proposed, &Observed { term: 1, ..expected }), Err(Refusal::Stale));
    let expires = proposed.act.expires;
    assert!(s.confirm(&proposed, &Observed { now: expires - 1, ..expected }).is_ok());
    assert_eq!(s.confirm(&proposed, &Observed { now: expires, ..expected }), Err(Refusal::Stale));
    let changes = replace(&d, 4, 0);
    let stale = Observed { active: &changes.selection, ..expected };
    assert_eq!(s.confirm(&proposed, &stale), Err(Refusal::Roster));
    let mut other = d.selection.clone();
    other.root[0] ^= 1;
    assert_eq!(s.confirm(&proposed, &Observed { active: &other, ..expected }), Err(Refusal::Roster));
}

#[test]
fn a_pause_holds_the_act_but_never_the_committee() {
    let (mut s, d) = opened();
    let next = replace(&d, 4, 0);
    let act = approved(&d);
    let paused = Observed { frozen: true, ..observe(&d, &act, NEXT) };
    assert_eq!(s.confirm(&act, &paused), Err(Refusal::Frozen));
    assert_eq!(s.settle(&next, &context(&next, NEXT)), Ok(Outcome::Applied { fee: 17 }));
    let mut updated = CertifiedAct { authority_at: NEXT, ..approved(&next) };
    let still_paused = Observed { frozen: true, ..observe(&next, &updated, LAST) };
    assert_eq!(s.confirm(&updated, &still_paused), Err(Refusal::Frozen));
    assert!(s.confirm(&updated, &observe(&next, &updated, LAST)).is_ok());
    let runner = updated.act.runner;
    updated.act.runner = next.selection.members[0].account;
    assert_eq!(s.confirm(&updated, &observe(&next, &updated, LAST)), Err(Refusal::Recused));
    updated.act.runner = runner;
    updated.act.auditor = runner;
    assert_eq!(s.confirm(&updated, &observe(&next, &updated, LAST)), Err(Refusal::Recused));
}

#[test]
fn no_change_to_choices_snapshot_recusal_or_timing_after_confirmation() {
    let (s, d) = opened();
    let proposed = CertifiedAct { poll: Some(poll()), ..approved(&d) };
    let expected = observe(&d, &proposed, NEXT);
    assert_eq!(s.confirm(&proposed, &expected).unwrap().poll, proposed.poll.as_ref());
    for i in 0..10 {
        let mut cert = proposed.clone();
        let p = cert.poll.as_mut().unwrap();
        match i {
            0 => p.snapshot[31] ^= 1,
            1 => p.opens -= 1,
            2 => p.closes += 1,
            3 => p.expires += 1,
            4 => p.mode = 1,
            5 => p.quorum_bps += 1,
            6 => p.candidates.swap(0, 1),
            7 => p.voters[1].1 += 1,
            8 => p.recused.clear(),
            _ => cert.poll = None,
        }
        assert_eq!(s.confirm(&cert, &expected), Err(Refusal::Stale));
    }
    let plain = approved(&d);
    assert_eq!(s.confirm(&proposed, &observe(&d, &plain, NEXT)), Err(Refusal::Stale));
}

#[test]
fn resuming_a_pending_payment_requires_fresh_clearance_for_that_exact_act() {
    use Disposition::{Discard, SubmitForExecution, Wait};
    let (mut s, d) = opened();
    let cert = CertifiedAct { poll: Some(poll()), ..approved(&d) };
    let origin = s.admit(&cert, &observe(&d, &cert, NEXT), [91; 32]).unwrap();
    let pending = Pending { origin, act: cert.act, budget_id: [42; 32], amount: 13, submitted: [31; 32] };
    let latest = Observed { now: 210, ..observe(&d, &cert, LAST) };
    let allowance = Allowance {
        origin,
        act: cert.act,
        at: LAST,
        amount: 13,
        budget: Budget { scope: SUBJECT, id: [42; 32], remaining: 15 },
        normal_fee: 2,
        latest_settled: None,
        winner: Some([31; 32]),
        candidate: pending.submitted,
        per_act: 13,
        remaining_today: 13,
    };
    let original = s.clone();
    assert_eq!(pending.resume(&s, &cert, &Observed { frozen: true, ..latest }, None), Wait);
    assert_eq!(pending.resume(&s, &cert, &latest, None), Discard);
    assert_eq!(pending.resume(&s, &cert, &latest, Some(allowance)), SubmitForExecution);
    let prior = Allowance { latest_settled: Some((cert.act.wake, cert.act.index - 1)), ..allowance };
    assert_eq!(pending.resume(&s, &cert, &latest, Some(prior)), SubmitForExecution);
    let b = allowance.budget;
    for changed in [
        Allowance { origin: Origin { source: [93; 32], ..origin }, ..allowance },
        Allowance { origin: Origin { at: FIRST, ..origin }, ..allowance },
        Allowance { winner: None, ..allowance },
        Allowance { winner: Some([32; 32]), ..allowance },
        Allowance { candidate: [32; 32], ..allowance },
        Allowance { at: NEXT, ..allowance },
        Allowance { act: Act { charter: 6, ..cert.act }, ..allowance },
        Allowance { act: Act { index: 4, ..cert.act }, ..allowance },
        Allowance { amount: 0, ..allowance },
        Allowance { act: Act { amount: 12, ..cert.act }, ..allowance },
        Allowance { act: Act { recipient: [33; 32], ..cert.act }, ..allowance },
        Allowance { act: Act { mandate: 3, ..cert.act }, ..allowance },
        Allowance { act: Act { asset: [43; 32], ..cert.act }, ..allowance },
        Allowance { latest_settled: Some((cert.act.wake, cert.act.index)), ..allowance },
        Allowance { latest_settled: Some((cert.act.wake, cert.act.index + 1)), ..allowance },
        Allowance { budget: Budget { remaining: 14, ..b }, ..allowance },
        Allowance { budget: Budget { id: [3; 32], ..b }, ..allowance },
        Allowance { budget: Budget { scope: Scope { champion: [19; 32], ..SUBJECT }, ..b }, ..allowance },
        Allowance { normal_fee: u128::MAX, ..allowance },
        Allowance { per_act: 12, ..allowance },
        Allowance { remaining_today: 12, ..allowance },
    ] {
        assert_eq!(pending.resume(&s, &cert, &latest, Some(changed)), Discard);
    }
    for now in [199, 300] {
        assert_eq!(pending.resume(&s, &cert, &Observed { now, ..latest }, Some(allowance)), Discard);
    }
    let expired = Observed { now: cert.act.expires, ..latest };
    assert_eq!(pending.resume(&s, &cert, &expired, Some(allowance)), Discard);
    assert_eq!(s, original);
}

#[test]
fn a_held_act_keeps_its_admission_after_turnover_but_a_new_act_needs_the_new_committee() {
    use Disposition::{Discard, SubmitForExecution};
    let (mut s, first) = opened();
    let old = CertifiedAct { poll: Some(poll()), ..approved(&first) };
    let initial = observe(&first, &old, NEXT);
    assert_eq!(s.admit(&old, &Observed { frozen: true, ..initial }, [91; 32]), Err(Refusal::Frozen));
    let origin = s.admit(&old, &initial, [91; 32]).unwrap();
    assert_eq!(s.admit(&old, &initial, [92; 32]), Err(Refusal::Position));
    let pending = Pending { origin, act: old.act, budget_id: [42; 32], amount: 13, submitted: [31; 32] };

    let changed = replace(&first, 3, 1);
    assert_eq!(s.settle(&changed, &context(&changed, LAST)), Ok(Outcome::Applied { fee: 17 }));
    let pos = Position { height: LAST.height + 1, transaction: 0, ordinal: 0 };
    let now = Observed { now: 225, ..observe(&changed, &old, pos) };
    let fresh = Allowance {
        origin,
        act: old.act,
        at: pos,
        amount: 13,
        budget: Budget { scope: SUBJECT, id: [42; 32], remaining: 15 },
        normal_fee: 2,
        latest_settled: None,
        winner: Some([31; 32]),
        candidate: pending.submitted,
        per_act: 13,
        remaining_today: 13,
    };
    assert_eq!(s.confirm(&old, &now), Err(Refusal::Stale));
    assert_eq!(s.admit(&old, &now, [93; 32]), Err(Refusal::Stale));
    assert_eq!(pending.resume(&s, &old, &now, Some(fresh)), SubmitForExecution);
    let edited = CertifiedAct { poll: Some(Poll { closes: 222, ..poll() }), ..old.clone() };
    let changed_vote = Observed { poll: edited.poll.as_ref(), ..now };
    assert_eq!(pending.resume(&s, &edited, &changed_vote, Some(fresh)), Discard);
    let updated = CertifiedAct { authority_at: LAST, poll: Some(poll()), ..approved(&changed) };
    assert!(s.confirm(&updated, &now).is_ok());
    assert_eq!(pending.resume(&s, &updated, &now, Some(fresh)), Discard);
    let stale = Observed { active: &first.selection, ..now };
    assert_eq!(pending.resume(&s, &old, &stale, Some(fresh)), Discard);
    let mut fork = s.clone();
    fork.admitted.get_mut(&NEXT).unwrap().source[0] ^= 1;
    assert_eq!(pending.resume(&fork, &old, &now, Some(fresh)), Discard);
    let mut other = s.clone();
    other.history.get_mut(&FIRST).unwrap().source[0] ^= 1;
    assert_eq!(pending.resume(&other, &old, &now, Some(fresh)), Discard);
    assert_eq!(pending.resume(&s, &old, &now, Some(fresh)), SubmitForExecution);
}

#[test]
fn a_held_payment_cannot_cross_a_wake_or_reuse_an_index() {
    let (mut s, d) = opened();
    let mut cert = approved(&d);
    cert.act.expires = DAY_MS + 50;
    let start = Observed { now: DAY_MS - 2, ..observe(&d, &cert, NEXT) };
    let origin = s.admit(&cert, &start, [91; 32]).unwrap();
    let pending = Pending { origin, act: cert.act, budget_id: [42; 32], amount: 13, submitted: cert.act.digest };
    let allowance = Allowance {
        origin,
        act: cert.act,
        at: LAST,
        amount: 13,
        budget: Budget { scope: SUBJECT, id: [42; 32], remaining: 15 },
        normal_fee: 2,
        latest_settled: None,
        winner: None,
        candidate: pending.submitted,
        per_act: 13,
        remaining_today: 13,
    };
    let prior = Observed { at: LAST, now: DAY_MS - 1, ..start };
    let next_day = Observed { now: DAY_MS, ..prior };
    let before = s.clone();
    assert_eq!(s.admit(&cert, &prior, [92; 32]), Err(Refusal::Stale));
    assert_eq!(pending.resume(&s, &cert, &prior, Some(allowance)), Disposition::SubmitForExecution);
    assert_eq!(pending.resume(&s, &cert, &next_day, Some(allowance)), Disposition::Discard);
    assert_eq!(s, before);
}
