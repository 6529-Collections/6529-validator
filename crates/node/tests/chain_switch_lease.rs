//! The lease of a node that was not live in the old chain's last week
//! (D168, decision B; RC10-LIST "lease rebuild gap on chain 2").
//!
//! At the switch every node keeps its lease, so chain 2's first days weigh
//! the accounts that voted in chain 1's last week. A node new on chain 2, or
//! back after a week away, cannot rebuild that part from peers' FINAL
//! certificates: every chain-2 node dropped chain 1's at the switch, and
//! chain-1 signatures do not verify under chain 2's network ID. It takes it
//! from the chain's first checkpoint instead: every account that checkpoint's
//! roster lists voted in chain 1's last week, and counts as having voted on
//! its last day (`sm::lease_catchup`).
//!
//! The network here: four accounts; nodes 0, 1 and 2 switch at `S`, node 3
//! keeps running chain 1 (a holdout, so in chain 2's `W` without signing);
//! node 4 comes up on chain 2 only once day `S` is final, new, with the
//! update list's checkpoint of `S`.

mod common;

use common::*;
use node_api::Clock;
use protocol::messages::boundary;

/// What one node's certificate says: root, roster, `W`, signed weight,
/// signing accounts, roster accounts, signer weights.
type Seen = (String, String, u64, u64, u32, u32, Vec<u64>);

/// Every listed node's FINAL certificate of `day`, which must be one
/// certificate: one root, one roster, one `W`, one signer set. Returns
/// (level, signing accounts, roster accounts).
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
            Some(f) => assert_eq!(f, &this, "node {i}'s certificate of {day} differs from node {}'s", nodes[0]),
        }
    }
    let f = first.unwrap();
    (sim.record(nodes[0], day).certificate.unwrap().level, f.4, f.5)
}

/// The checkpoint of `day` as the update list carries it, from node `i`'s
/// record of the day.
fn checkpoint_of(sim: &Sim, i: usize, day: u32) -> String {
    let r = sim.record(i, day);
    let cert = r.certificate.as_ref().expect("a certificate");
    assert!(cert.flags.iter().any(|f| f == "FINAL"), "{r:?}");
    format!(
        "{day}:{}:{}:{}:{}:{}",
        r.header.as_ref().unwrap().cutoff_number,
        r.history_root.as_ref().unwrap(),
        r.history_count.unwrap(),
        r.cycle_root.as_ref().unwrap(),
        cert.roster_root
    )
}

/// Runs the switch at `s` with node 3 a holdout and node 4 down, until day
/// `s` is final. With `node3_stops`, node 3's validator stops before chain
/// 1's day `node3_stops` instead: its last vote is the day before.
fn switch(tag: &str, s: u32, joiner: bool, node3_stops: Option<u32>) -> (Sim, node_api::NetworkParams) {
    let (mut specs, ids, keys) = equal(5, 1_000);
    specs[4].joining = joiner;
    let rc8 = devnet();
    let one = devnet().switching_at(s);
    let two = one.next_chain().unwrap();
    let mut sim = Sim::new(tag, specs, ids.clone(), grants_for(&rc8, &ids, &keys));
    sim.net = one.clone();
    sim.net_of.insert(3, rc8.clone());
    if !joiner {
        // New: it never ran before chain 2.
        sim.kill(4);
    }
    for i in [0, 1, 2] {
        sim.kill(i);
        sim.start(i);
    }
    if let Some(d) = node3_stops {
        sim.run_until(boundary(d), 600);
        sim.kill(3);
    }
    sim.run_until(boundary(s), 600);
    for i in [0, 1, 2] {
        sim.kill(i);
        sim.net_of.insert(i, two.clone());
        sim.start(i);
    }
    sim.run_until(after_final(s), 60);
    let (level, signing, roster) = one_certificate(&sim, &[0, 1, 2], s);
    assert_eq!((level.as_str(), signing, roster), ("STRONG", 3, 4), "node 3 is in chain 2's W");
    (sim, two)
}

/// Starts node 4 on chain 2 with the update list's checkpoint of `s`.
fn start_new(sim: &mut Sim, two: &node_api::NetworkParams, s: u32) {
    let cp = checkpoint_of(sim, 0, s);
    sim.specs[4].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    sim.net_of.insert(4, two.clone());
    sim.start(4);
}

/// A node with its own history, new on chain 2: its rosters of chain 2's
/// first week hold the holdout, as every other node's do.
#[test]
fn a_node_new_on_chain_two_weighs_the_old_chains_last_week() {
    let s = D0 + 2;
    let (mut sim, two) = switch("lease-new", s, false, None);
    start_new(&mut sim, &two, s);
    sim.run_until(after_final(s + 2), 60);
    for day in [s + 1, s + 2] {
        let (_, _, roster) = one_certificate(&sim, &[0, 1, 2, 4], day);
        assert!(roster >= 4, "day {day}: the holdout stays in W");
    }
}

/// A node that takes its history from the network on chain 2, from the
/// checkpoint of its first day: its lease of the days before comes from the
/// agreed roster, so its rosters are the network's.
#[test]
fn a_joiner_on_chain_two_weighs_the_old_chains_last_week() {
    let s = D0 + 2;
    let (mut sim, two) = switch("lease-joiner", s, true, None);
    start_new(&mut sim, &two, s);
    sim.run_until(after_final(s + 2), 60);
    for day in [s + 1, s + 2] {
        let (_, _, roster) = one_certificate(&sim, &[0, 1, 2, 4], day);
        assert!(roster >= 4, "day {day}: the holdout stays in W");
    }
}

/// The seed alone cannot stand in for the certificates of the new chain's
/// days, nor for the exclusion timeline. Node 5's account first votes on
/// chain 2's second day and then stops: it is on no checkpoint's roster, so
/// only that day's certificate puts it in a new node's lease. Node 4 comes
/// up on the third day with one peer: the seed runs (one peer is enough);
/// once a second peer connects, its certificates of the chain's days come,
/// and it asks the network's exclusion timeline, as any node that was not
/// live does.
#[test]
fn a_new_node_takes_the_chains_own_days_and_the_timeline_too() {
    use node_api::sync::{ObjectQuery, SyncRequest};
    let s = D0 + 2;
    let (specs, ids, keys) = equal(6, 1_000);
    let rc8 = devnet();
    let one = devnet().switching_at(s);
    let two = one.next_chain().unwrap();
    let mut sim = Sim::new("lease-own-days", specs, ids.clone(), grants_for(&rc8, &ids, &keys));
    sim.net = one.clone();
    sim.net_of.insert(3, rc8.clone());
    sim.kill(4);
    sim.kill(5);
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
    // Node 5 votes on s + 1 only.
    sim.net_of.insert(5, two.clone());
    sim.start(5);
    sim.run_until(boundary(s + 2), 60);
    sim.kill(5);
    // Node 4, new, with one peer.
    sim.bus.set_links(&[4], &[1, 2, 3, 5], false);
    let cp = checkpoint_of(&sim, 0, s);
    sim.specs[4].extra = format!("[ethereum.history]\ncheckpoints = [\"{cp}\"]\n");
    sim.net_of.insert(4, two.clone());
    sim.start(4);
    let t = sim.clock.now();
    sim.run_until(t + 1_800, 60);
    // The timeline walks back from today past the lease's eight days; the
    // lease asks only those eight, and the seed only day s.
    let timeline = |sim: &Sim| {
        sim.bus
            .requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(from, _, r)| {
                *from == 4 && matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d + 9 < s + 2)
            })
            .count()
    };
    let seed_asked =
        sim.bus.requests.lock().unwrap().iter().any(|(from, _, r)| {
            *from == 4 && matches!(r, SyncRequest::Objects(ObjectQuery::Certificates(d)) if *d == s)
        });
    assert!(seed_asked, "one peer: the seed asked for the checkpoint's day");
    assert_eq!(timeline(&sim), 0, "one peer: no timeline yet");
    sim.bus.set_links(&[4], &[1, 2], true);
    sim.run_until(after_final(s + 3), 60);
    assert!(timeline(&sim) > 0, "the timeline is asked once a second peer is here");
    for day in [s + 2, s + 3] {
        let (_, _, roster) = one_certificate(&sim, &[0, 1, 2, 4], day);
        assert!(roster >= 5, "day {day}: the holdout and node 5's account are in W");
    }
}

/// The stated limit (decided D4): an account whose validator stopped
/// before chain 1's last day is live on the network until its last vote's
/// lease ends, and on a new node until chain 2's sixth day. Here node 3
/// last voted on `s - 4`: the network drops it from `s + 4`, the new node
/// from `s + 7`. Until `s + 3` they agree.
#[test]
fn an_account_that_stopped_early_is_counted_a_few_days_longer_on_a_new_node() {
    let s = D0 + 5;
    let (mut sim, two) = switch("lease-early-stop", s, false, Some(s - 3));
    start_new(&mut sim, &two, s);
    sim.run_until(after_final(s + 4), 120);
    for day in [s + 1, s + 3] {
        one_certificate(&sim, &[0, 1, 2, 4], day);
    }
    let w = |i: usize, d: u32| sim.record(i, d).certificate.unwrap().w;
    assert!(w(4, s + 4) > w(0, s + 4), "the new node still counts node 3's account on s + 4");
}
