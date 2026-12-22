//! 0.28.0: a cycle an older release computed under tdh-v1.4 from the
//! identity switch's day C on (`node::stale_rule`). Devnet case UP on the
//! simulation: nodes 1 to 3 run with the switch at C; node 0 runs a release
//! without it through C, computes C under the old rule and signs it, and is
//! then updated with its data kept, while C's window is still open.

mod common;

use std::sync::Arc;

use common::*;
use node::stale_rule::{rule_v15, set_aside_cycles};
use node_api::hex::h32;
use node_api::ports::Consolidations;
use node_api::status::{CycleRecord, Outcome};
use node_api::types::CycleState;
use node_api::Clock;
use protocol::messages::boundary;
use tdh_core::consolidation::Source;

/// The identity switch at day `.0`, as the chain's membership gives the
/// daily path its source: from C on, the events up to the freeze block.
struct SwitchAt(u32);

impl Consolidations for SwitchAt {
    fn source_of(&self, day: u32) -> Result<Source, String> {
        Ok(if day >= self.0 { Source::EventsThrough(cutoff_number(self.0 - 1)) } else { Source::Events })
    }
}

fn outcome(r: &CycleRecord, key: &[u8; 32]) -> Option<Outcome> {
    r.keys.iter().find(|k| k.key_id == h32(key)).map(|k| k.outcome)
}

/// Node 0's update: its store's stale cycles set aside, as `validator run`
/// does before the node opens, then the node started with the switch.
fn update(sim: &mut Sim, c: u32) -> Vec<u32> {
    sim.kill(0);
    let store = node::FileStore::open(&sim.dirs[0].store()).unwrap();
    let aside = set_aside_cycles(&store, c, &rule_v15(), sim.clock.now()).unwrap();
    drop(store);
    sim.specs[0].consolidations = Some(Arc::new(SwitchAt(c)));
    sim.start(0);
    aside
}

/// Node 0's cycle C, computed under the old rule and signed, is set aside
/// at the update, kept, and computed again under the switch: its root is
/// the other nodes', its weights weigh C + 1, and C + 1's certificates
/// carry the same weight basis on every node, with node 0's key in them.
/// Node 0's key signs nothing more for C (its signer record holds its vote
/// of the first result): one vote of C goes out, and no SIGNER_STATE or
/// NONDETERMINISM is raised. A second start sets nothing more aside.
#[test]
fn a_cycle_under_the_old_rule_is_computed_again_and_weighs_the_next() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let c = D0 + 1;
    for s in specs.iter_mut().skip(1) {
        s.consolidations = Some(Arc::new(SwitchAt(c)));
    }
    let mut sim = Sim::new("stale-rule", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let k0 = kid(&keys[0]);

    sim.run_until(boundary(c) + 3 * 3600, 300);
    let before = sim.record(0, c);
    let theirs = sim.record(1, c).cycle_root.expect("node 1 computed C");
    assert_eq!(outcome(&before, &k0), Some(Outcome::Signed), "{before:?}");
    let old_root = before.cycle_root.clone().expect("node 0 computed C");
    assert_ne!(old_root, theirs, "node 0 grouped C by the old rule");
    assert_ne!(before.header.as_ref().unwrap().tdh_rule_id, h32(&rule_v15()));
    assert_eq!(sim.published_votes(&k0, c).len(), 1);

    assert_eq!(update(&mut sim, c), vec![c]);
    let kept = sim.dirs[0].store().join("cycles").join(format!("{c}.old-rule"));
    assert!(kept.exists(), "the first record is kept");
    assert!(sim.dirs[0].store().join("weights").join(format!("{c}.old-rule")).exists());

    sim.run_until(boundary(c) + 5 * 3600, 300);
    let after = sim.record(0, c);
    assert_eq!(after.cycle_root.as_deref(), Some(theirs.as_str()), "computed again: {after:?}");
    assert_eq!(after.header.as_ref().unwrap().tdh_rule_id, h32(&rule_v15()));
    assert_eq!(outcome(&after, &k0), Some(Outcome::Signed), "its vote of the first result stands");
    assert_eq!(after.state, CycleState::Signed, "it shows signed, as it did, not computing");
    assert_eq!(sim.published_votes(&k0, c).len(), 1, "no second vote of C");
    let w = sim.node(0).ports().store.weights(c).unwrap().expect("C's weights");
    assert_eq!(h32(&w.weight_basis), theirs);
    let alerts = sim.node(0).status_api().status().alerts;
    assert!(
        !alerts.iter().any(|a| a.id.starts_with("SIGNER_STATE") || a.id.starts_with("NONDETERMINISM")),
        "{:?}",
        alerts.iter().map(|a| &a.id).collect::<Vec<_>>()
    );

    // C + 1, weighed by the new C on every node.
    sim.run_until(after_final(c + 1) + 600, 300);
    for i in 0..4 {
        let r = sim.record(i, c + 1);
        let Some(cert) = r.certificate.clone() else { panic!("node {i}: C + 1's certificate: {r:?}") };
        assert_eq!(cert.weight_basis, theirs, "node {i}");
        assert_eq!(cert.signed_keys, 4, "node {i}: node 0's key counts on the same weights");
    }
    assert_eq!(outcome(&sim.record(0, c + 1), &k0), Some(Outcome::Signed));

    // A second start: nothing more set aside, C as computed again.
    sim.kill(0);
    let store = node::FileStore::open(&sim.dirs[0].store()).unwrap();
    assert!(set_aside_cycles(&store, c, &rule_v15(), sim.clock.now()).unwrap().is_empty());
    drop(store);
    sim.start(0);
    sim.run_until(after_final(c + 1) + 1200, 300);
    assert_eq!(sim.record(0, c).cycle_root.as_deref(), Some(theirs.as_str()));
    assert_eq!(sim.published_votes(&k0, c).len(), 1);
}

/// Both TDH programs on the Friday fallback's days, each day's source taken
/// from the identity switch as the node's data source asks it
/// (`membership::Days::source_of`), with a one-day gap between the file's
/// tdhDay and C as the fallback has (20782, C 20784): tdhDay and the day
/// after it group by the events up to their own cutoffs, as on 0.27.x,
/// under tdh-v1.4's rule; day C by the events up to B_T, under the rule
/// `stale_rule` holds days from C to. The two programs agree every day.
#[test]
fn both_programs_agree_on_the_fallbacks_days_under_the_rule_in_force() {
    use chain_node::membership::{Days, Keeper, Switch};
    use node_compute::dual::{self, Together};
    use node_compute::faults::Perturb;
    use node_compute::synthetic::SyntheticChain;
    let (first, last) = (20_745, 20_748);
    let chain = SyntheticChain::new(6529, first, last).unwrap();
    let (tdh_day, c) = (first + 1, last);
    let b_t = chain.cutoff(tdh_day).number;
    let dir = std::env::temp_dir().join(format!("node-stale-rule-fallback-{}", std::process::id()));
    let days = Days::new(Some(Switch { day_c: c, tdh_day, freeze_block: b_t }), Keeper::new(&dir));
    assert_eq!(days.v15_from(), Some(c));
    let net = node_api::NetworkParams::mainnet();
    let v14 = commit::tdh::rule_id(tdh_core::RULE_VERSION, &tdh_core::registry::Registry::v1_0().registry_hash());
    for (day, rule) in [(tdh_day, v14), (tdh_day + 1, v14), (c, rule_v15())] {
        let source = days.source_of(day).unwrap();
        let input = chain.input(day).unwrap();
        let out = dual::dual_run_as(
            &input,
            day,
            &net.network_id,
            commit::tdh::Sinks::Kept,
            &source,
            Perturb::None,
            None,
            Together::InTurn,
        )
        .map_err(|e| e.0)
        .unwrap();
        assert_eq!(out.report.outcome, protocol::messages::DualRun::Agreed, "day {day}: {:?}", out.report.differences);
        assert_eq!(out.core.header.tdh_rule_id, rule, "day {day}");
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// The common late upgrader: a release without the switch computed and
/// signed C and C + 1, and the update comes after C's window closed. Both
/// are set aside and computed again, C first; C + 1 is weighed by the new C;
/// no key signs either again; C + 1 shows signed, as it was.
#[test]
fn a_late_update_computes_c_and_the_next_day_again_in_order() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let c = D0 + 1;
    for s in specs.iter_mut().skip(1) {
        s.consolidations = Some(Arc::new(SwitchAt(c)));
    }
    let mut sim = Sim::new("stale-rule-late", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let k0 = kid(&keys[0]);

    sim.run_until(boundary(c + 1) + 3 * 3600, 300);
    let theirs: Vec<String> =
        [c, c + 1].iter().map(|d| sim.record(1, *d).cycle_root.expect("node 1 computed the day")).collect();
    for (i, d) in [c, c + 1].into_iter().enumerate() {
        let r = sim.record(0, d);
        assert_eq!(outcome(&r, &k0), Some(Outcome::Signed), "day {d}: {r:?}");
        assert_ne!(r.cycle_root.as_ref(), Some(&theirs[i]), "day {d} under the old rule");
        assert_eq!(sim.published_votes(&k0, d).len(), 1);
    }

    assert_eq!(update(&mut sim, c), vec![c, c + 1]);
    sim.run_until(boundary(c + 1) + 5 * 3600, 300);
    let (rc, rc1) = (sim.record(0, c), sim.record(0, c + 1));
    for (i, (d, r)) in [(c, &rc), (c + 1, &rc1)].into_iter().enumerate() {
        assert_eq!(r.cycle_root.as_ref(), Some(&theirs[i]), "day {d} computed again: {r:?}");
        assert_eq!(r.header.as_ref().unwrap().tdh_rule_id, h32(&rule_v15()));
        assert_eq!(outcome(r, &k0), Some(Outcome::Signed), "day {d}: its vote of the first result stands");
        assert_eq!(sim.published_votes(&k0, d).len(), 1, "no second vote of day {d}");
    }
    assert!(rc.computed_unix <= rc1.computed_unix, "C first");
    assert_eq!(rc1.state, CycleState::Signed, "C + 1 shows signed, as it did");
    let w = sim.node(0).ports().store.weights(c).unwrap().expect("C's weights");
    assert_eq!(h32(&w.weight_basis), theirs[0], "C + 1 is weighed by the new C");
    let alerts = sim.node(0).status_api().status().alerts;
    assert!(
        !alerts.iter().any(|a| a.id.starts_with("SIGNER_STATE") || a.id.starts_with("NONDETERMINISM")),
        "{:?}",
        alerts.iter().map(|a| &a.id).collect::<Vec<_>>()
    );

    sim.run_until(after_final(c + 1) + 600, 300);
    let r = sim.record(0, c + 1);
    let Some(cert) = r.certificate.clone() else { panic!("C + 1's certificate: {r:?}") };
    assert_eq!(cert.weight_basis, theirs[0], "C + 1's certificate weighs by the new C");
}
