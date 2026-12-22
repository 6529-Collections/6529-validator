//! Check the preview's actual fee table, including exact reservations after
//! mixed charges and the largest counters a caller can supply.
mod common;
#[path = "common/world.rs"]
mod world;

use chain_econ::fees::{KIND_RU, SECTION_TXS};
use chain_exec::{
    error::Fail,
    fees::{block_budget, BlockFees, FeeStep},
};
use chain_tx::{codes::Reject, rules::Rules};

#[test]
fn work_remaining_is_exact() {
    let rules = Rules::rule19_preview([7; 32]);
    let fees = world::fee_rules_of(&rules);
    let cap = rules
        .fee_resources
        .iter()
        .find(|(_, r)| (r.kind, r.section_id) == (KIND_RU, SECTION_TXS))
        .unwrap()
        .1
        .max_per_block;
    let check = |used, reserved| {
        let block = BlockFees { fee_rules: &fees, base_fees: vec![], ru_so_far: used, proposer: ([0; 32], [0; 32]) };
        let result = block_budget(&FeeStep::new(&block, true, &rules), reserved);
        if used <= cap && reserved <= cap - used {
            result.unwrap();
        } else {
            assert!(
                matches!(result,Err(Fail::Rule(r)) if r==Reject::header(0x030b,14)),
                "{used} + {reserved} against {cap}"
            );
        }
    };
    assert!(cap > 0 && cap < u64::MAX);
    for i in 0..=4096 {
        let used = (u128::from(cap) * (i as u128) / 4096) as u64;
        let left = cap - used;
        check(used, left);
        check(used, left + 1);
        check(used, u64::MAX);
    }
    check(cap + 1, 0);
    check(u64::MAX, 1);
    check(u64::MAX, u64::MAX);
    eprintln!("TXS capacity {cap} RU");
}

#[test]
fn system_day_and_commit_cutoffs() {
    let mut r = Rules::rule19_preview([7; 32]);
    let worst = r.worst_system_day().0;
    let budget = r.system_day_budget();
    let ns = r.system_commit_ns();
    eprintln!("worst day {worst}/{budget} RU, commit {ns} ns, deadline {} ms", r.vote_deadline_ms);
    assert!(worst > 0 && worst * 10 <= budget * 7);
    // Two percent of each millisecond buys 20,000 ns of commit work.
    let minimum = ns.div_ceil(20_000);
    assert!((1..=u64::from(r.vote_deadline_ms)).contains(&minimum));
    r.vote_deadline_ms = minimum.try_into().unwrap();
    assert!(r.commit_rule_holds());
    r.vote_deadline_ms -= 1;
    assert!(!r.commit_rule_holds());
}
