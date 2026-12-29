//! Cross the admission boundary only with accepted position evidence.
//! These fixtures check typed projections and refusals. None certifies
//! a real committee, service verdict or charge.
use super::super::super::p61;
use super::super::execution;
use super::*;

#[test]
fn signed_appointment_maps_all_guarded_term_and_budget_fields() {
    for next in [false, true] {
        let terms = p61::vectors::sample(next);
        let id = terms.source().unwrap();
        let at = Point { height: terms.anchor_height + 1, transaction: 3, ordinal: 0 };
        let now = terms.valid_from_ms;
        let key = execution::request(&terms, &id, at, terms.rule, now).unwrap();
        assert_eq!(key.at, at);
        assert_eq!(key.network, terms.network);
        assert_eq!(key.champion, terms.champion);
        assert_eq!(key.term, terms.term);
        assert_eq!(key.revision, terms.revision);
        assert_eq!((key.day, key.roster_root), (terms.day, terms.root));
        assert_eq!((key.draw_seats, key.floor, key.threshold), (terms.seats, terms.floor, terms.threshold));
        assert_eq!(key.commitments, terms.round1s);
        assert_eq!(key.source, id);
        assert_eq!(key.authority, terms.authority);
        assert_eq!(key.transcript, terms.transcript);
        assert_eq!(key.group_key, terms.group_key);
        assert_eq!((key.key_id, key.grant_id), (terms.key_id, terms.grant_id));
        assert_eq!(
            key.bill,
            budget::Charge {
                champion: terms.champion,
                op: wire::RESHARE,
                subject: id,
                term: terms.term,
                revision: terms.revision,
                budget: terms.budget,
                quote: terms.quote,
                amount: terms.amount,
            }
        );
        assert!(execution::request(&terms, &id, at, 18, now).is_err());
        assert!(execution::request(&terms, &id, at, terms.rule, terms.expires_ms).is_err());
        assert!(execution::request(&terms, &id, at, terms.rule, now - 1).is_err());
        for point in [Point { ordinal: 1, ..at }, Point { height: terms.anchor_height, ..at }] {
            assert!(execution::request(&terms, &id, point, terms.rule, now).is_err());
        }
        let mut changed = terms.clone();
        changed.amount += 1;
        assert!(execution::request(&changed, &id, at, terms.rule, now).is_err());
    }
}

#[test]
fn direct_shape_carries_no_unapproved_hold_and_still_requires_an_earlier_appointment() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let mut a = transfer(&s, cx, &d, 1, 0);
            a.request.at.height += 1;
            a.hold.budget = ZERO32;
            a.hold.quote = ZERO32;
            a.hold.amount = 0;
            let at = a.request.at;
            let source = p61::action_source(version, &a, None).unwrap();
            a.request.source = source;
            execution::action_at(&a, None, &source, at, version).unwrap();
            let wrong = Point { transaction: at.transaction + 1, ..at };
            assert!(execution::action_at(&a, None, &source, wrong, version).is_err());
            let mut same = a.clone();
            same.request.at.height = d.at.height;
            assert!(execution::action_at(&same, None, &source, same.request.at, version).is_err());
            for i in 0..6 {
                let mut changed = a.clone();
                match i {
                    0 => changed.hold.amount = 1,
                    1 => changed.hold.quote = [10; 32],
                    2 => changed.hold.budget = [11; 32],
                    3 => changed.hold.subject = [12; 32],
                    4 => changed.hold.op = lifecycle::ACT,
                    _ => changed.payments[0].amount += 1,
                }
                // Even a matching source cannot make a noncanonical
                // direct hold valid or change the service payment.
                let id = p61::action_source(version, &changed, None).unwrap();
                changed.request.source = id;
                assert!(execution::action_at(&changed, None, &id, at, version).is_err());
            }
        });
    }
}

#[test]
fn every_ballot_field_is_bound_before_any_state_change() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let mut a = transfer(&s, cx, &d, 1, 200_000);
        a.request.at.height += 1;
        let at = a.request.at;
        let mut proposal = snapshot(a.request.digest, lifecycle::ACT);
        let source = p61::action_source(19, &a, Some(&proposal.ballot)).unwrap();
        a.request.source = source;
        proposal.source = source;
        execution::action_at(&a, Some(&proposal), &source, at, 19).unwrap();
        let before = s.roots();
        for i in 0..10 {
            let mut wrong =
                Proposal { source, version: proposal.version, op: proposal.op, ballot: proposal.ballot.clone() };
            match i {
                0 => wrong.source = ZERO32,
                1 => wrong.version += 1,
                2 => wrong.op = lifecycle::MANDATE,
                3 => wrong.ballot.opens += 1,
                4 => wrong.ballot.closes += 1,
                5 => wrong.ballot.expires -= 1,
                6 => wrong.ballot.voters[0].1 += 1,
                7 => wrong.ballot.recused.push(VOTER),
                8 => wrong.ballot.quorum_bps += 1,
                _ => wrong.ballot.mode = 1,
            }
            assert!(execution::action_at(&a, Some(&wrong), &source, at, 19).is_err());
        }
        assert!(execution::action_at(&a, None, &source, at, 19).is_err());
        assert_eq!(s.roots(), before);
    });
}

#[test]
fn neither_kind_of_accepted_decision_can_be_created_from_a_free_context() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = profile(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let root = s.roots();
            assert!(matches!(accept_key(&mut s, cx), Err(Fail::Rule(e)) if e.code == codes::NOT_RELEASED));
            assert_eq!(s.roots(), root);
            let d = activate_fixture(&mut s, cx);
            let a = transfer(&s, cx, &d, 1, 0);
            prepare(&mut s, &p, &a, 0, NOW + 500);
            let root = s.roots();
            authority::fixture::with_act(cx, &a, &d, None, || {
                assert!(matches!(accept_action(&mut s, cx), Err(Fail::Rule(e)) if e.code == codes::NOT_RELEASED));
            });
            assert_eq!(s.roots(), root);
            assert_eq!(paid(&s, &p), 0);
        });
    }
}
