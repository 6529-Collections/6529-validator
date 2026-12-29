//! The wallet prices the signed synthetic mixed request against the same
//! head as the executor. Check the exact same child order and budget.
use super::*;
use chain_exec::tdh::{lone_cid, HeldLists, Lists, TdhLeaf};
use chain_tx::ops::Op;

pub(super) fn mixed_request(v: &Views, a: &envelope::Admitted, result: TxOutcome, reviewed: &J) {
    let Op::MixedRequest(batch) = &a.op else { panic!("mixed request") };
    let r = v.schedule.rules_at(v.head.at.slot + 1).unwrap();
    let s = &v.head.state;
    let p = a.tx.header.principal;
    let tx = &a.tx;
    chain_exec::tx::check_mixed_for_draft(s, tx, r, batch).unwrap();
    let Some(decision) =
        batch.entries.iter().find_map(|o| if let Op::VoteSet(b) = o { Some(b.decision_id) } else { None })
    else {
        return;
    };
    let key = keys::voter_budget(&p, &decision);
    let old: typed::VoterBudget = typed::get(s, &key).unwrap();
    let price = |s: &State| {
        chain_tx::work::mixed_admission_bound_for(&a.op, false, &tx.signatures, r, false, |op| {
            chain_exec::tx::stored_for_admission(s, op, &p).ok()
        })
        .unwrap()
    };
    let base = price(s);
    let maximum = chain_tx::work::admission_bound_stored(&a.op, &tx.signatures, r, false, &Default::default()).unwrap();
    assert!(base <= tx.header.max_work);
    assert_eq!(reviewed["complete"], true);
    assert_eq!(reviewed["workOk"], true);
    println!("MIXED_COSTS|{maximum}|{base}|{}|{}|{}", tx.header.max_work, old.active_votes, reviewed["ready"]);

    // Rebuild the executor's original five-account list. Compare the
    // stored day before execution, including the wallet and changes roots.
    if !matches!(batch.entries.as_slice(), [Op::RatingSet(_), Op::VoteSet(_), Op::PollBallotSet(_)])
        || p != opening::person(3)
        || v.made_ms != samples::NOW
    {
        return;
    }
    assert_eq!(reviewed["ready"], true);
    assert!(maximum > r.max_tx_work);
    assert!(!records::exists(s, &key).unwrap());
    let day = (v.made_ms / 86_400_000) as u32;
    let mut lists = HeldLists::new();
    let mut leaves: Vec<_> = (1..=5)
        .map(|i| {
            let wallet = opening::wallet(i).address();
            TdhLeaf { wallet, cid: lone_cid(&wallet), identity_tdh: 10_000, wallet_tdh: 10_000, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|t| t.wallet);
    let d = lists.insert_lists(day, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
    assert!(typed::get::<typed::TdhDay, _>(s, &keys::tdh_day(day)).unwrap() == d.tdh_day());
    let block = chain_exec::Block { height: v.head.at.height + 1, time_ms: v.made_ms };
    let (_, out) = submission::run_paid(s, block, r, &tx.encode().unwrap(), &lists);
    assert_eq!(
        (out.code, out.detail, out.ru_used, out.fee.unwrap().charge),
        (result.code, result.detail, result.ru_used, result.fee_paid)
    );
    let mut after = s.fork();
    after.apply(&out.diff).unwrap();
    let new: typed::VoterBudget = typed::get(&after, &key).unwrap();
    assert_eq!(new.active_votes, old.active_votes + u32::from(result.code == 0));
    println!("MIXED_STORED|{:04X}|{}|{}|{}|{}", result.code, old.active_votes, new.active_votes, base, price(&after));
}

#[test]
fn ordinary_votes_use_the_head_budget_and_retain_the_earlier_price() {
    use chain_exec::{
        decisions::{self, phase, status, CREDIT_TDH, NATIVE, SCOPE_DECISION},
        typed::{Decision, VoterBudget},
    };
    use chain_tx::wave_ops::{DecisionConfig, VoteSet};
    let slot = calendar().slot_at_ms(samples::NOW).unwrap();
    let r = calendar().rules_at(slot).unwrap();
    let mut v = fixture::view(slot);
    let p = opening::person(2);
    let id = [0xd1; 32];
    let budget = keys::voter_budget(&p, &id);
    let decision = keys::decision(&id);
    let config = DecisionConfig {
        kind: decisions::RANK,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -1_000_000,
        max_vote: 1_000_000,
        first_result: samples::NOW + 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..Default::default()
    };
    let d = Decision {
        wave_id: [0x33; 32],
        config_version: 1,
        status: status::PUBLISHED,
        frozen: true,
        origin: NATIVE,
        config,
        next_result_time: samples::NOW + 86_400_000,
        phase: phase::OPEN,
        active_entries: 3,
        ..Default::default()
    };
    typed::put(&mut v.head.state, &decision, &d).unwrap();
    let vote = |entry_id| {
        Op::VoteSet(VoteSet {
            decision_id: id,
            entry_id,
            amount: 1,
            prior_vote_version: 0,
            expected_config_version: 1,
            budget_scope: SCOPE_DECISION,
        })
    };
    let op = Op::MixedRequest(chain_tx::mixed::MixedRequest { entries: vec![vote([0xe1; 32]), vote([0xe2; 32])] });
    let cost = |v: &Views, n: u32| {
        chain_tx::work::mixed_admission_bound_for(
            &op,
            false,
            &fixture::sign(v, 2, p, &op, r.max_tx_work).signatures,
            r,
            false,
            |_| Some(chain_tx::work::Stored { active_votes: n, live_pauses: 0 }),
        )
        .unwrap()
    };
    let exact = cost(&v, 0);
    let more = cost(&v, 1);
    assert!(more > exact);
    let tx = fixture::sign(&v, 2, p, &op, exact);
    let review = |v: &Views, t: &SignedTx, ok: bool| {
        let j = fixture::describe(v, t).unwrap();
        assert_eq!(j["workOk"], ok);
        assert_eq!(j["ready"], ok);
    };
    review(&v, &tx, true);
    review(&v, &fixture::sign(&v, 2, p, &op, exact - 1), false);
    let full = v.head.state.fork();
    typed::put(&mut v.head.state, &budget, &VoterBudget { active_votes: 1, spent: 1, peak: 1, ..Default::default() })
        .unwrap();
    review(&v, &tx, false);
    review(&v, &fixture::sign(&v, 2, p, &op, more), true);
    typed::put(
        &mut v.head.state,
        &budget,
        &VoterBudget { active_votes: u32::from(r.max_votes_per_voter) + 1, ..Default::default() },
    )
    .unwrap();
    review(&v, &tx, false);
    v.head.state.set(&budget, vec![6, 9, 0, 1]).unwrap();
    assert!(fixture::describe(&v, &tx).is_err());
    for key in [decision, keys::address_binding(&opening::wallet(2).address())] {
        v.head.state = full.fork();
        v.head.state.delete(&key).unwrap();
        review(&v, &tx, false);
    }
    v.head.state = full;
    fixture::set_slot(&mut v, calendar().entries().last().unwrap().activation_slot - 1);
    let prior = fixture::sign(&v, 2, p, &op, exact);
    assert_eq!(prior.header.rule_version, 19);
    let j = fixture::describe(&v, &prior).unwrap();
    assert_eq!(j["admission"], J::Null);
    assert_eq!(j["workOk"], false);
}
