//! The same holder rates directly, votes in a batch and lends rating power.
use super::*;
use chain_exec::ptdh::{holder, status};
use chain_tx::{mixed::MixedRequest, ops, ptdh_ops as po};

const HOLDER: u8 = 4;

fn nic(target: u8, value: i64, prior_version: u64) -> ops::RatingSet {
    ops::RatingSet {
        matter: ops::MATTER_NIC,
        target_kind: ops::TARGET_PRINCIPAL,
        target: person(target),
        category: ZERO32,
        category_name: String::new(),
        value,
        prior_version,
    }
}

fn rating(rater: u8, target: u8) -> Vec<u8> {
    keys::rating(&person(rater), ops::MATTER_NIC, ops::TARGET_PRINCIPAL, &person(target), &ZERO32)
}

pub(super) fn mixed(life: &mut Story<'_>, decision_id: B32, entry_id: B32) {
    let voter = person(HOLDER);
    let rate = |amount, version| Op::RatingSet(nic(2, amount, version));
    let batch = |prior_vote_version| {
        Op::MixedRequest(MixedRequest {
            entries: vec![
                rate(4, 0),
                Op::VoteSet(wo::VoteSet {
                    decision_id,
                    expected_config_version: 1,
                    entry_id,
                    amount: 11,
                    prior_vote_version,
                    budget_scope: chain_exec::decisions::SCOPE_DECISION,
                }),
            ],
        })
    };
    let rk = rating(HOLDER, 2);
    let total = keys::rating_total(ops::TARGET_PRINCIPAL, &person(2), ops::MATTER_NIC, &ZERO32);
    let rater = keys::rater_budget(&voter, ops::MATTER_NIC);
    let budget = keys::voter_budget(&voter, &decision_id);
    let vk = keys::vote(&voter, &decision_id, &entry_id);
    let entry = |x: &Story<'_>| typed::get::<typed::Entry, _>(&x.chain.state, &keys::entry(&entry_id)).unwrap();
    let before = entry(life);
    // The second operation is stale. Even the first rating must roll back.
    request(life, HOLDER, &batch(1), STALE);
    for key in [&rk, &total, &rater, &vk, &budget] {
        assert!(!records::exists(&life.chain.state, key).unwrap());
    }
    assert_eq!(entry(life), before);
    request(life, HOLDER, &batch(0), 0);
    let at = life.chain.height;
    let rated = typed::get::<typed::Rating, _>(&life.chain.state, &rk).unwrap();
    let voted = typed::get::<typed::Vote, _>(&life.chain.state, &vk).unwrap();
    assert_eq!((rated.value, rated.updated_height), (4, at));
    assert_eq!((voted.value, voted.updated_height, entry(life).total), (11, at, 11));
    assert_eq!(typed::get::<typed::VoterBudget, _>(&life.chain.state, &budget).unwrap().spent, 11);
    request(life, HOLDER, &rate(-7, 0), STALE);
    assert_eq!(typed::get::<typed::Rating, _>(&life.chain.state, &rk).unwrap(), rated);
    request(life, HOLDER, &rate(-7, at), 0);
    let spent = typed::get::<typed::RaterBudget, _>(&life.chain.state, &rater).unwrap();
    assert_eq!((spent.count, spent.spent), (1, 7));
    assert_eq!(
        typed::get::<typed::RatingTotal, _>(&life.chain.state, &total).unwrap(),
        typed::RatingTotal { sum: -7, raters: 1 }
    );
    assert_eq!(typed::get::<typed::Vote, _>(&life.chain.state, &vk).unwrap(), voted);
}

pub(super) fn delegated(life: &mut Story<'_>) {
    let day = typed::get::<typed::Meta, _>(&life.chain.state, &keys::meta()).unwrap().tdh_cycle_current;
    let grant = |end_day| {
        Op::PtdhGrant(Box::new(po::PtdhGrant {
            scope: po::GrantScope { flags: po::scope::NIC, ..Default::default() },
            end_day,
            grantees: vec![po::PtdhGrantee { kind: holder::PRINCIPAL, id: person(2) }],
            amounts: vec![40],
        }))
    };
    let invalid = request(life, HOLDER, &grant(day + 1), codes::PTDH_END_DAY);
    let denied = object_id(&invalid, 0, kind::PTDH_GRANT);
    assert!(!records::exists(&life.chain.state, &keys::ptdh_grant(&denied)).unwrap());
    let grant_id = object_id(&request(life, HOLDER, &grant(day + 8), 0), 0, kind::PTDH_GRANT);
    let key = keys::ptdh_grant(&grant_id);
    let read = |x: &Story<'_>| typed::get::<typed::PtdhGrant, _>(&x.chain.state, &key).unwrap();
    let initial = read(life);
    assert_eq!((initial.grantor, initial.grantee, initial.amount), (person(HOLDER), person(2), 40));
    assert_eq!((initial.status, initial.end_day, initial.used_nic), (status::ACTIVE, day + 8, 0));
    let by_grantee = keys::ptdh_by_grantee(holder::PRINCIPAL, &person(2), &grant_id);
    assert!(records::exists(&life.chain.state, &by_grantee).unwrap());
    let extend = Op::PtdhEndSet(po::PtdhEndSet { grant_id, end_day: day + 9 });
    request(life, 2, &extend, codes::PTDH_NOT_PARTY);
    assert_eq!(read(life), initial);
    request(life, HOLDER, &extend, 0);
    assert_eq!(read(life).end_day, day + 9);
    let rate = Op::PtdhRate(po::PtdhRate { grant_id, rating: nic(5, 5, 0) });
    request(life, 3, &rate, codes::PTDH_NOT_GRANTEE);
    assert_eq!(read(life).used_nic, 0);
    request(life, 2, &rate, 0);
    let at = life.chain.height;
    assert_eq!(read(life).used_nic, 5);
    let rated = |x: &Story<'_>| typed::get::<typed::Rating, _>(&x.chain.state, &rating(HOLDER, 5)).unwrap();
    let delegated = rated(life);
    let key_total = keys::rating_total(ops::TARGET_PRINCIPAL, &person(5), ops::MATTER_NIC, &ZERO32);
    let total = |x: &Story<'_>| typed::get::<typed::RatingTotal, _>(&x.chain.state, &key_total).unwrap();
    assert_eq!(total(life), typed::RatingTotal { sum: 5, raters: 1 });
    assert_eq!((delegated.via_grant, delegated.value, delegated.updated_height), (grant_id, 5, at));
    assert!(!records::exists(&life.chain.state, &rating(2, 5)).unwrap());
    let revoke = Op::PtdhRevoke(po::PtdhRevoke { grant_ids: vec![grant_id] });
    request(life, 3, &revoke, codes::PTDH_NOT_PARTY);
    request(life, 2, &revoke, 0);
    for key in [&key, &by_grantee] {
        assert!(!records::exists(&life.chain.state, key).unwrap());
    }
    request(life, HOLDER, &revoke, codes::PTDH_GRANT_ABSENT);
    request(life, 2, &rate, codes::PTDH_GRANT_ABSENT);
    assert_eq!(rated(life), delegated);
    assert_eq!(total(life), typed::RatingTotal { sum: 5, raters: 1 });
    request(life, HOLDER, &Op::RatingSet(nic(5, 2, at)), 0);
    assert_eq!(total(life), typed::RatingTotal { sum: 2, raters: 1 });
    assert_eq!((rated(life).via_grant, rated(life).value), (ZERO32, 2));
}
