//! Only the admission comparisons are injected. Role registrations,
//! time checks, budget transitions and balances use the state handlers.
use super::*;

fn reference(a: &Action) -> Vec<u8> {
    KeyBuilder::new(ACTS).u8(3).b32(&a.request.digest).build()
}

fn queue_one(s: &mut State, cx: &Cx<'_>, committee: &Committee) -> Action {
    let action = transfer(s, cx, committee, 1, 200_000);
    prepare(s, cx.params, &action, 200_000, NOW + 700);
    let proposal = snapshot(action.request.digest, lifecycle::ACT);
    schedule(s, cx, committee, &action, &proposal);
    action
}

#[test]
fn ordinary_verdict_path_refuses_absent_and_unsigned_evidence_before_charging() {
    let p = profile(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = transfer(&s, cx, &d, 1, 0);
        prepare(&mut s, &p, &a, 0, NOW + 500);
        let proof = lifecycle::Proof {
            act: payment::body(&a.request, &a.payments[0]),
            runner_key: 0,
            auditor_key: 0,
            runner_sig: [0; 64],
            auditor_sig: [0; 64],
        };
        let before = s.roots();
        for supplied in [vec![], vec![proof.clone()], vec![proof.clone(), proof.clone()]] {
            authority::fixture::with_act(cx, &a, &d, None, || {
                let result = submit(&mut s, cx, &a, None, &supplied);
                assert!(matches!(result, Err(Fail::Rule(e)) if e.code == 0x3112));
            });
            assert_eq!(s.roots(), before);
        }
        assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount);
        assert!(read(&s, &reference(&a)).unwrap().is_none());
    });
}

#[test]
fn delayed_settlement_requires_the_same_keys_and_active_bond_on_resume() {
    use crate::handlers::ai_payments::{put_bond, Bond};
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(version);
        let (mut s, list) = setup(5, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let a = queue_one(&mut s, cx, &d);
            let k = reference(&a);
            assert_eq!(read(&s, &k).unwrap().unwrap().len(), 132);
            frozen_until(&mut s, NOW + 40);
            assert_eq!(run_due(&mut s, &at(cx, 504, NOW + 10), 1, WORK).unwrap(), (1, WORK));
            let left = budget::remaining(&s, &d.bill).unwrap();
            assert_eq!(left, CEILING - d.bill.amount - a.charge.amount - a.hold.amount);
            for issue in 0..4 {
                let mut changed = s.fork();
                let provider = address_word(&[AUDITOR[0]; 20]);
                match issue {
                    0 => {
                        let next = typed::ServingKey { public_key: [55; 32], ..Default::default() };
                        typed::put(&mut changed, &keys::serving_key(&provider, 0), &next).unwrap();
                        let owner = typed::ServingKeyOwner { provider, key_index: 0 };
                        typed::put(&mut changed, &keys::serving_key_owner(&next.public_key), &owner).unwrap();
                    }
                    1 => {
                        let bond = Bond { suspended_until: NOW + 41, ..Default::default() };
                        put_bond(&mut changed, &provider, &a.asset, &bond).unwrap();
                    }
                    2 => changed.delete(&keys::runner_opt_in(&ID, &AUDITOR)).unwrap(),
                    _ => changed.delete(&keys::serving_key_owner(&[RUNNER[0] - 30; 32])).unwrap(),
                }
                let remaining =
                    measure(&mut changed, &p, "service-lapse", 1_415, |s| run_due(s, &at(cx, 505, NOW + 40), 1, WORK));
                assert_eq!(remaining, (1, WORK));
                assert_eq!(read_word(&changed, &receipt(&a.request.digest)).unwrap(), Some(ZERO32));
                assert!(read(&changed, &k).unwrap().is_none());
                assert_eq!(paid(&changed, &p), 0);
                assert_eq!(budget::remaining(&changed, &d.bill).unwrap(), left);
            }
            let ok = measure(&mut s, &p, "service-delivery", 1_415, |s| run_due(s, &at(cx, 505, NOW + 40), 1, WORK));
            assert_eq!(ok, (1, WORK));
            assert!(read(&s, &k).unwrap().is_none());
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), left - PAY);
            assert_eq!(paid(&s, &p), PAY);
        });
    }
}

#[test]
fn a_missing_or_damaged_reference_rolls_back_the_queue_pop() {
    let p = pending_capacity_fixture(19);
    let (mut s, list) = setup(5, &p);
    context(&p, &list, |cx| {
        let d = activate_fixture(&mut s, cx);
        let a = queue_one(&mut s, cx, &d);
        let k = reference(&a);
        for size in [0, 1, 131, 132, 133, 264] {
            let mut replica = s.fork();
            if size == 0 {
                replica.delete(&k).unwrap();
            } else {
                write(&mut replica, &k, &vec![0; size]).unwrap();
            }
            let before = replica.roots();
            let answer = run_due(&mut replica, &at(cx, 504, NOW + 10), 1, WORK);
            assert!(matches!(answer, Err(Fail::Stop(_))));
            assert_eq!(replica.roots(), before);
        }
    });
}

#[test]
fn full_weighted_ballot_retains_one_reference_per_alternative_and_charges_once() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let p = pending_capacity_fixture(version);
        let (mut s, list) = setup(64, &p);
        context(&p, &list, |cx| {
            let d = activate_fixture(&mut s, cx);
            let mut a = transfer(&s, cx, &d, 1, 200_000);
            a.payments = (1..=8).map(|amount| Payment { recipient: TARGET, amount, mandate: 0 }).collect();
            prepare(&mut s, &p, &a, 200_000, NOW + 500);
            let mut proposal = snapshot(a.request.digest, lifecycle::ACT);
            let b = &mut proposal.ballot;
            b.mode = 3;
            b.voters = (1u8..=63).map(|x| ([x; 32], 1)).collect();
            b.voters.push((VOTER, 100));
            b.candidates = a
                .payments
                .iter()
                .map(|item| payment::body(&a.request, item).digest(&p.network_id, &a.asset, &ID, 1))
                .collect();
            let choice = b.candidates[7];
            let expected = a.charge.amount;
            authority::fixture::with_act(cx, &a, &d, Some(&proposal.ballot), || {
                measure(&mut s, &p, "eight-choices", 7_170, |s| act(s, cx, &a, Some(&proposal)));
            });
            let k = reference(&a);
            assert_eq!(k.len(), 35);
            assert_eq!(read(&s, &k).unwrap().unwrap().len(), 8 * 132);
            assert_eq!(k.len() + 4 + 64 + 8 * 132, 1_159);
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount - expected);
            vote(&mut s, cx, &cast(&a.request.digest, 8)).unwrap();
            let ok = measure(&mut s, &p, "weighted-delivery", 1_415, |s| run_due(s, &at(cx, 504, NOW + 10), 1, WORK));
            assert_eq!(ok, (1, WORK));
            assert_eq!(paid(&s, &p), 8);
            assert_eq!(read_word(&s, &receipt(&a.request.digest)).unwrap(), Some(choice));
            assert!(read(&s, &k).unwrap().is_none());
            assert_eq!(budget::remaining(&s, &d.bill).unwrap(), CEILING - d.bill.amount - expected - 8);
        });
    }
}
