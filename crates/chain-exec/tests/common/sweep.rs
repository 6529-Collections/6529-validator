//! lapseSweep's world (8.1, `vectors.json` "8"), as
//! the reference's `_sweep_setup` and `lapse_sweep_vectors` build it, for
//! the tests that replay its cases: spec_worlds' the_lapse_sweep_vector,
//! renewedBeforeSweep and acrossActivation, and m4_lapse's sweepOrder,
//! hookAfterRemoval and renewalClears. A test crate that includes it
//! declares `mod world` (common/world.rs) at its root.
#![allow(dead_code)]

use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;

use crate::world::*;

/// The network id the vectors' worlds run on.
pub fn nid(v: &Json) -> B32 {
    unhex32(v["1"]["network"]["validator2"]["networkId"].as_str().unwrap()).unwrap()
}

/// lapseSweep's rules: the logs' clock with maxRosterKeys 1, leaseMs 30
/// hours and AUTH's maxItems 2, so maxCandidates is 22 and the sweep's cap 3.
pub fn sweep_rules(v: &Json) -> chain_tx::rules::Rules {
    let mut rules = log_rules(nid(v));
    rules.max_roster_keys = 1;
    rules.lease_ms = 30 * 3_600_000;
    rules.section_caps[3].max_items = 2;
    rules
}

/// A vote raising `a`'s lastVoteMs to `t`, as 8.3 writes it with 8.1's
/// hooks (the reference's `raise_last_vote`), `a` itself the account.
pub fn vote_at(w: &mut World, a: &B32, t: u64) {
    chain_exec::consensus::votes::raise_last_vote(&mut w.s, a, t, false, &mut Default::default()).unwrap();
}

/// The lapseSweep world under `sched` when given: g1, then j0 to j20 listed
/// in slot 1 after block 1, j0 to j9's leases ended at slot 1's time, g1's
/// vote at it. `extra`'s wallets hold 50 TDH on N0 too, as
/// `lapse_sweep_vectors`' own world gives jx1 and jx2. Returns the world and
/// j0 to j9.
pub fn sweep_setup(v: &Json, sched: Option<chain_tx::schedule::Schedule>, extra: &[&str]) -> (World, Vec<B32>) {
    use chain_exec::typed::{self, ValidatorAuth};
    use chain_state::keys;
    let mut w = anchor_world(&sweep_rules(v), test_keys(), &[("g1", vec![(0, 1)], 500)]);
    if let Some(sc) = sched {
        w.sched = std::rc::Rc::new(sc);
    }
    let joiners: Vec<(String, usize)> = (0..21).map(|i| (format!("j{i}"), i + 1)).collect();
    let mut tdh = vec![(wallet("g1"), 500)];
    tdh.extend(joiners.iter().map(|(l, _)| (wallet(l), 50)));
    tdh.extend(extra.iter().map(|l| (wallet(l), 50)));
    w.tdh_day(N0, &tdh);
    w.block(1, &[], &[], &[], "ls1");
    for (lab, k) in &joiners {
        let it = w.auth(lab, &[(*k, 1)], [0; 32], 1);
        w.apply_auth(1, &it).unwrap();
    }
    let t1 = w.lease_at(1);
    let lease = w.rules_at(1).lease_ms;
    let lapsed: Vec<B32> = joiners[..10].iter().map(|(l, _)| account(l)).collect();
    for a in &lapsed {
        let k = keys::validator_auth(a);
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: t1 - lease, ..va }).unwrap();
        w.refresh(&[*a]);
    }
    vote_at(&mut w, &account("g1"), t1);
    (w, lapsed)
}

/// The candidate list's accounts, in order.
pub fn listed(w: &World) -> Vec<B32> {
    use chain_exec::typed::{self, CandidateAt, RosterScan};
    use chain_state::keys;
    let n = typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap().candidates;
    (0..n).map(|i| typed::get::<CandidateAt, _>(&w.s, &keys::candidate_at(i)).unwrap().account).collect()
}

/// Blocks from `first`, each with its budget, until the lapse pass ends,
/// at the sweep's cap a block: the accounts each removed, in order. The
/// reference's `_sweep_to_end`.
pub fn sweep_to_end(w: &mut World, first: u64, label: &str) -> Vec<B32> {
    let k = chain_state::keys::lapse_sweep();
    let mut removed = vec![];
    let mut t = first;
    while chain_state::records::exists(&w.s, &k).unwrap() && t < first + 8 {
        removed.extend(w.block(t, &[], &[], &[], &format!("{label}{t}")).system.sweep.removed);
        t += 1;
    }
    assert!(!chain_state::records::exists(&w.s, &k).unwrap(), "the pass ended");
    removed
}

/// An authorization's outcome as the vectors write it: null when applied,
/// else the refusal's code.
pub fn join(w: &mut World, slot: u64, it: &chain_tx::consensus::Authorization) -> Json {
    match w.apply_auth(slot, it) {
        Ok(_) => Json::Null,
        Err(r) => Json::from(r.code),
    }
}
