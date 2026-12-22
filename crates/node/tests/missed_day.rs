//! A day this node missed whole: the final certificate it takes from peers.
//!
//! A node off at a day's final time asks peers for the day's FINAL
//! certificate and keeps it as the day's record. Peers serve a day's roots
//! in ascending order, and the node kept the first that verified: on a
//! split day, as likely the minority's. It keeps the heaviest now.

mod common;

use common::*;
use protocol::messages::boundary;

#[test]
fn a_missed_split_day_keeps_the_heaviest_final_certificate() {
    let (specs, ids, keys) = equal(5, 1_000);
    let net = devnet();
    let total: u64 = ids.iter().map(|i| i.tdh).sum();
    let right = header(D0, false, total).root(&net.network_id);
    let wrong = header(D0, true, total).root(&net.network_id);
    // The minority computes the root that sorts first, so peers serve its
    // certificate before the majority's.
    let minority_wrong = wrong < right;
    let mut specs = specs;
    for (i, s) in specs.iter_mut().enumerate().take(4) {
        let is_wrong = if minority_wrong { i == 2 } else { i != 2 };
        if is_wrong {
            *s = s.clone().faults(&format!("wrong_root_days = [{D0}]"));
        }
    }
    let majority = node_api::hex::h32(if minority_wrong { &right } else { &wrong });
    let mut sim = Sim::new("missed-split", specs, ids.clone(), grants_for(&net, &ids, &keys));
    sim.run_until(boundary(D0) - 1800, 600);
    sim.kill(4);
    sim.run_until(after_final(D0) + 3600, 900);
    let theirs = sim.record(0, D0);
    assert_eq!(theirs.certificate.as_ref().map(|c| c.cycle_root.as_str()), Some(majority.as_str()));
    assert_eq!(theirs.other_roots.len(), 1, "a split day: {theirs:?}");
    sim.start(4);
    sim.run_until(after_final(D0) + 3 * 3600, 600);
    let r = sim.record(4, D0);
    let mine = r.certificate.expect("the day's final certificate, from peers");
    assert!(mine.flags.iter().any(|f| f == "FINAL"), "{mine:?}");
    assert_eq!(mine.cycle_root, majority, "the heaviest, not the first served");
    assert_eq!(mine.signing_accounts, 3);
    // A restart reads both final certificates back: the heaviest again,
    // in the record and in what it serves. No peer is asked again: the
    // store alone decides.
    sim.bus.deaf.lock().unwrap().insert((4, node_api::ports::TopicKind::Certs));
    sim.bus.no_sync.lock().unwrap().insert(4);
    sim.kill(4);
    sim.start(4);
    sim.run_until(after_final(D0) + 4 * 3600, 600);
    assert_eq!(sim.record(4, D0).certificate.unwrap().cycle_root, majority);
    let served = sim.node(4).status_api().certificate_ce(D0).expect("its certificate file");
    let cert = <protocol::messages::Certificate as protocol::ce::TopLevel>::decode(&served).unwrap();
    assert_eq!(node_api::hex::h32(&cert.root(&net.network_id)), majority);
    assert!(cert.has(protocol::messages::flags::FINAL));
}
