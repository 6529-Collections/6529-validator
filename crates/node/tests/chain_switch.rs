//! D168: signed TDH starts again on chain 2 at its first day. A devnet chain
//! 1 that switches at `S`, beside an rc.8 node that never switches:
//!
//! - nodes 0 and 1 run chain 1 and restart on chain 2 at `t_S`, as the
//!   runner does;
//! - node 2 is rc.8: it signs day `S` on chain 1, then updates inside day
//!   `S`'s window (a restart on chain 2 over the same folder): the late
//!   updater;
//! - node 3 is down across the switch and starts on chain 2 inside the
//!   window.
//!
//! Chain 2's day `S` is FINAL and STRONG with all four accounts, one root;
//! no node holds evidence against anyone, excludes anyone or stops a key;
//! chain 1's days are gone from every chain-2 node; the late updater's two
//! signer records stand side by side.
//!
//! The simulation's bus carries every message to every node, chain 1's
//! included (real peers on different chains never share topics), so a
//! chain-1 vote reaches chain-2 nodes here: it must never count and never
//! become evidence.

mod common;

use common::*;
use node_api::types::{AlertLevel, CycleState};
use node_api::Clock;
use protocol::messages::boundary;

#[test]
fn chain_switch_with_a_late_updater_and_a_node_down_across_it() {
    let s = D0 + 2;
    let (specs, ids, keys) = equal(4, 1_000);
    let rc8 = devnet();
    let one = devnet().switching_at(s);
    let two = one.next_chain().unwrap();
    assert_eq!((two.chain, two.first_signed_day), (2, s));
    let mut sim = Sim::new("d168", specs, ids.clone(), grants_for(&rc8, &ids, &keys));
    // rc.9 on nodes 0, 1 and 3; rc.8 on node 2.
    sim.net = one.clone();
    sim.net_of.insert(2, rc8.clone());
    for i in [0, 1, 3] {
        sim.kill(i);
        sim.start(i);
    }

    // Chain 1: every node agrees, as before.
    sim.run_until(after_final(s - 1), 600);
    let mut chain_1_root = None;
    for i in 0..4 {
        let r = sim.record(i, s - 1);
        assert_eq!(r.state, CycleState::Certified, "node {i}: {r:?}");
        let c = r.certificate.unwrap();
        assert_eq!(c.level, "STRONG");
        assert_eq!(c.signing_accounts, 4);
        chain_1_root.get_or_insert(c.cycle_root.clone());
        assert_eq!(chain_1_root.as_ref(), Some(&c.cycle_root));
    }

    // Node 3 goes down before the switch.
    sim.kill(3);
    // t_S: nodes 0 and 1 stop and start again on chain 2.
    sim.run_until(boundary(s), 60);
    for i in [0, 1] {
        sim.kill(i);
        sim.net_of.insert(i, two.clone());
        sim.start(i);
    }
    // Node 2 (rc.8) signs S on chain 1.
    let k2 = kid(&keys[2]);
    sim.run_until(boundary(s) + 3 * 3600, 60);
    let old_way = sim.published_votes(&k2, s);
    assert_eq!(old_way.len(), 1, "rc.8 signed Sunday on chain 1");
    let rec1 = keys::signer::SignerState::open(sim.dirs[2].signer(), rc8.network_id).unwrap().load(&k2).unwrap();
    assert_eq!(rec1.cycle, s);

    // The late updater: rc.9 on the same folder, inside S's window.
    sim.kill(2);
    sim.net_of.insert(2, two.clone());
    sim.start(2);
    // Node 3, down across the switch, comes up: on chain 2 at once.
    sim.net_of.insert(3, two.clone());
    sim.start(3);
    sim.run_until(after_final(s), 60);

    // Chain 2's first day: one root, FINAL, STRONG, all four accounts.
    let mut root = None;
    for i in 0..4 {
        let r = sim.record(i, s);
        assert_eq!(r.state, CycleState::Certified, "node {i}: {r:?}");
        let c = r.certificate.unwrap();
        assert!(c.flags.contains(&"FINAL".to_string()), "node {i}: {:?}", c.flags);
        assert_eq!(c.level, "STRONG", "node {i}");
        assert_eq!(c.signing_accounts, 4, "node {i}");
        assert_eq!(c.excluded_accounts, 0, "node {i}");
        root.get_or_insert(c.cycle_root.clone());
        assert_eq!(root.as_ref(), Some(&c.cycle_root), "node {i}");
        assert_ne!(chain_1_root.as_ref(), Some(&c.cycle_root));
    }
    // Every node holds the same certificate: one W, one signer set.
    assert_eq!(one_certificate(&sim, &[0, 1, 2, 3], s), ("STRONG".to_string(), 4, 4));
    // Two votes of node 2's key for S were published, one per chain, and
    // neither became evidence, an exclusion or a stop anywhere.
    assert_eq!(sim.published_votes(&k2, s).len(), 2);
    for i in 0..4 {
        let st = sim.node(i).status_api().status();
        assert_eq!(st.network.chain_id, two.chain_id, "node {i}");
        for a in &st.alerts {
            assert!(
                !matches!(a.code.as_str(), "DOUBLE_VOTE" | "EXCLUDED" | "KEY_ELSEWHERE" | "EQUIVOCATION"),
                "node {i}: {a:?}"
            );
            assert!(a.level != AlertLevel::AL1, "node {i}: {a:?}");
        }
        for day in s - 1..=s {
            let ev = sim.dirs[i].store().join("objects").join(day.to_string()).join("evidence");
            assert!(!ev.is_dir() || std::fs::read_dir(&ev).unwrap().next().is_none(), "node {i} holds evidence");
        }
        // Chain 1's days are gone: the first record is the day before S,
        // computed only for S's weights.
        let days: Vec<u32> = std::fs::read_dir(sim.dirs[i].store().join("cycles"))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().to_string_lossy().strip_suffix(".json")?.parse().ok())
            .collect();
        assert!(days.iter().all(|d| *d >= s - 1), "node {i}: {days:?}");
        assert!(node_api::network::ran_chain(&sim.dirs[i], &two.chain_id), "node {i}");
        let before = sim.record(i, s - 1);
        assert!(before.certificate.is_none(), "node {i}: no chain-1 certificate stays");
    }
    // The late updater's two records: chain 1's at S with rc.8's digest,
    // chain 2's at S with its own.
    let one_state = keys::signer::SignerState::open(sim.dirs[2].signer(), rc8.network_id).unwrap();
    let two_state =
        keys::signer::SignerState::open_tagged(sim.dirs[2].signer(), two.network_id, &two.chain_id).unwrap();
    assert_eq!(one_state.load(&k2).unwrap(), rec1);
    let rec2 = two_state.load(&k2).unwrap();
    assert_eq!(rec2.cycle, s);
    assert_ne!(rec2.digest, rec1.digest);
    // A restart with the clock set back stays on chain 2.
    let back = one.clone().current_for(boundary(s) - 86_400, &sim.dirs[0]);
    assert_eq!(back.chain_id, two.chain_id);
    let _ = sim.clock.now();
}

/// What one node's certificate says: root, roster, `W`, signed weight,
/// signing accounts, roster accounts, signer weights.
type Seen = (String, String, u64, u64, u32, u32, Vec<u64>);

/// Every chain-2 node's FINAL certificate of `day`: one root, one roster,
/// one `W` and one signer set. Returns (level, signing accounts, roster
/// accounts).
fn one_certificate(sim: &Sim, nodes: &[usize], day: u32) -> (String, u32, u32) {
    let mut first: Option<Seen> = None;
    for &i in nodes {
        let r = sim.record(i, day);
        let c = r.certificate.unwrap_or_else(|| panic!("node {i} holds no certificate of {day}: {:?}", r.state));
        assert!(c.flags.contains(&"FINAL".to_string()), "node {i}: {:?}", c.flags);
        let mut signers = c.signer_weights.clone();
        signers.sort_unstable();
        let this = (
            c.cycle_root.clone(),
            c.roster_root.clone(),
            c.w,
            c.signed_weight,
            c.signing_accounts,
            c.roster_accounts,
            signers,
        );
        match &first {
            None => first = Some(this),
            Some(f) => assert_eq!(f, &this, "node {i}'s certificate of {day} differs"),
        }
    }
    let f = first.unwrap();
    let r = sim.record(nodes[0], day);
    (r.certificate.unwrap().level, f.4, f.5)
}

/// D168, decision B: chain 1's lease carries into chain 2, so day one's `W`
/// is the accounts active in chain 1's last week, known to every node before
/// the day. One rc.8 holdout of four (equal TDH) never updates: it stays in
/// `W`, three of four signing is STRONG, and every chain-2 node holds the
/// same certificate.
#[test]
fn one_holdout_of_four_stays_in_w_and_three_signers_agree_the_day() {
    let s = D0 + 2;
    let (specs, ids, keys) = equal(4, 1_000);
    let rc8 = devnet();
    let one = devnet().switching_at(s);
    let two = one.next_chain().unwrap();
    let mut sim = Sim::new("d168-holdout", specs, ids.clone(), grants_for(&rc8, &ids, &keys));
    sim.net = one.clone();
    sim.net_of.insert(3, rc8.clone());
    for i in [0, 1, 2] {
        sim.kill(i);
        sim.start(i);
    }
    sim.run_until(boundary(s), 600);
    for i in [0, 1, 2] {
        sim.kill(i);
        sim.net_of.insert(i, two.clone());
        sim.start(i);
    }
    sim.run_until(after_final(s), 60);
    let (level, signing, roster) = one_certificate(&sim, &[0, 1, 2], s);
    assert_eq!((level.as_str(), signing, roster), ("STRONG", 3, 4), "the holdout is in W, three of four signed");
}

/// Two holdouts of four: half of `W` signed chain 2, so the day is FINAL
/// and not agreed on every chain-2 node, with the same certificate.
#[test]
fn two_holdouts_of_four_leave_the_day_not_agreed() {
    let s = D0 + 2;
    let (specs, ids, keys) = equal(4, 1_000);
    let rc8 = devnet();
    let one = devnet().switching_at(s);
    let two = one.next_chain().unwrap();
    let mut sim = Sim::new("d168-holdouts", specs, ids.clone(), grants_for(&rc8, &ids, &keys));
    sim.net = one.clone();
    sim.net_of.insert(2, rc8.clone());
    sim.net_of.insert(3, rc8.clone());
    for i in [0, 1] {
        sim.kill(i);
        sim.start(i);
    }
    sim.run_until(boundary(s), 600);
    for i in [0, 1] {
        sim.kill(i);
        sim.net_of.insert(i, two.clone());
        sim.start(i);
    }
    sim.run_until(after_final(s), 60);
    let (level, signing, roster) = one_certificate(&sim, &[0, 1], s);
    assert_ne!(level, "STRONG");
    assert_eq!((signing, roster), (2, 4));
}
