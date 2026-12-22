//! rc.8 catch-up (validator-v1 §6.6): grants, the open window's votes,
//! final certificates and evidence converge by gossip and by sync. A node
//! that was not there when they were gossiped (started late, joined, or
//! asleep) asks peers for them (`Driver::catch_up_due`), so every node
//! knows who signed today, not only those online at the time.

mod common;

use common::*;
use node_api::ports::{InboundValidator, Store, TopicKind, Verdict};
use protocol::messages::{boundary, Message};
use std::time::Duration;

/// The keys node `i` holds votes of for cycle `day`, every root together.
fn votes_held(sim: &Sim, i: usize, day: u32) -> u32 {
    sim.node(i).status_api().cycle(day).map_or(0, |c| c.votes_by_root.iter().map(|(_, n, _)| *n).sum())
}

/// A node with no key (a Watcher) started three hours into the window,
/// after the four signers voted, holds their four votes within minutes
/// (rc.8, B145's node half: a late-joined Watcher held none of the day's
/// votes until 15 minutes before the close).
#[test]
fn a_node_started_in_the_window_holds_the_days_votes_within_minutes() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs.push(Spec::keys(vec![]));
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("catch-up-late", specs, ids, grants);
    sim.kill(4);
    sim.run_until(boundary(D0) + 3 * 3_600, 600);
    assert_eq!(votes_held(&sim, 0, D0), 4);
    sim.start(4);
    sim.run_until(boundary(D0) + 3 * 3_600 + 1_800, 300);
    assert_eq!(votes_held(&sim, 4, D0), 4, "the watcher holds the day's four votes");
}

/// A node that slept through the votes (gossip passed it by) asks for them
/// when it wakes: the wall clock moved minutes between two of its steps.
#[test]
fn a_node_woken_from_sleep_takes_the_votes_it_missed() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("catch-up-wake", specs, ids, grants);
    sim.run_until(boundary(D0) - 600, 600);
    {
        // Asleep: gossip passes it by.
        let mut deaf = sim.bus.deaf.lock().unwrap();
        deaf.insert((3, TopicKind::Votes));
        deaf.insert((3, TopicKind::Certs));
    }
    sim.run_until(boundary(D0) + 2 * 3_600, 600);
    assert_eq!(votes_held(&sim, 0, D0), 4);
    assert_eq!(votes_held(&sim, 3, D0), 1, "asleep, it holds its own vote only");
    sim.bus.deaf.lock().unwrap().clear();
    sim.node(3).pretend_slept(Duration::from_secs(20 * 60));
    sim.run_until(boundary(D0) + 2 * 3_600 + 1_200, 300);
    assert_eq!(votes_held(&sim, 3, D0), 4, "awake, it holds the day's four votes");
}

/// A grant gossiped while a node was down reaches it at its next start:
/// it asks two peers for every grant they hold (`GrantQuery::After`).
#[test]
fn a_restarted_node_takes_the_grants_it_missed() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let mut sim = Sim::new("catch-up-grants", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3_600, 600);
    sim.kill(3);
    let k = bls("catch-up second key");
    let newer = grant(&net, &ids[0], 2, cutoff_number(D0), &[(&keys[0], 1), (&k, 1)]);
    let hash = newer.grant_hash(&net.registry_domain);
    for i in 0..3 {
        assert!(sim.node(i).import_grant(&newer).unwrap());
    }
    sim.start(3);
    sim.run_until(boundary(D0) + 3 * 3_600, 600);
    let held = sim.node(3).import_grant(&newer).unwrap();
    assert!(!held, "the restarted node holds the grant it missed ({})", node_api::hex::h32(&hash));
}

/// rc.8: evidence a node held when it restarted, not yet recorded in its
/// exclusion book (that waits for the named cycle's close), is recorded
/// after the restart as on a node that ran through: the incident proven on
/// the cycle it first arrived in. It used to be lost with the restart.
#[test]
fn evidence_held_at_a_restart_is_recorded_at_its_cycles_close() {
    let (mut specs, ids, keys) = equal(5, 1_000);
    let ids: Vec<Identity> = ids.into_iter().take(4).collect();
    // Node 4 runs a copy of node 0's key and computes another root on D0:
    // a double vote, kept going (`ignore_key_elsewhere`).
    specs[4] =
        Spec::keys(vec![keys[0].clone()]).faults(&format!("wrong_root_days = [{D0}]\nignore_key_elsewhere = true"));
    specs[0] = specs[0].clone().faults("ignore_key_elsewhere = true");
    let grants = grants_for(&devnet(), &ids, &keys[..4]);
    let mut sim = Sim::new("catch-up-evidence", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3 * 3_600, 600);
    let book = |sim: &Sim, i: usize| {
        let store = node::FileStore::open_existing(&sim.dirs[i].store()).unwrap();
        let raw = store.book(node_api::ports::BookKind::Exclusions).unwrap().unwrap();
        node::books::Exclusions::decode(&raw).unwrap()
    };
    // Node 1 holds the evidence, before D0's close.
    let held = node::FileStore::open_existing(&sim.dirs[1].store())
        .unwrap()
        .objects(D0, node_api::ports::ObjectKind::Evidence)
        .unwrap()
        .len();
    assert_eq!(held, 1, "node 1 holds the double vote's evidence");
    sim.kill(1);
    sim.start(1);
    sim.run_until(after_final(D0 + 1), 1_800);
    let offender = ids[0].cid;
    let incidents = |sim: &Sim, i: usize| {
        book(sim, i).book.incidents(&offender).iter().map(|x| (x.proven, x.step)).collect::<Vec<_>>()
    };
    assert_eq!(incidents(&sim, 2), vec![(D0, 1)], "the network proved it on D0");
    assert_eq!(incidents(&sim, 1), vec![(D0, 1)], "the restarted node too");
}

/// rc.10 (a tester's second computer): the laptop authorized the
/// desktop's key while the desktop was taking the network's history.
/// Gossip judges a grant by this node's latest computed weights (P53
/// §8.4), and a joiner has none before it reproduces the agreed cycle, so
/// it leaves the grant. Once it has weights, the join's catch-up asks two
/// peers for every grant they hold (`GrantQuery::After`, paged), and the
/// node holds it, with no restart: its key counts.
#[test]
fn a_joiner_holds_a_grant_gossiped_before_it_had_the_history() {
    let (sim, laptop) = joiner_with_a_gossiped_grant("catch-up-unjudged-join", 900);
    assert!(!sim.node(3).import_grant(&laptop).unwrap(), "node 3 holds the grant");
    assert_eq!(sim.node(3).status_api().status().keys[0].standing, node_api::status::STANDING_AUTHORIZED);
}

/// The same for a joiner that computes its first cycle more than 12 hours
/// after the join (a slow rebuild of the history): the join's catch-up gave
/// up before it had weights to ask for grants with, and the grant left for
/// want of them was held only after a restart. A node that left a grant for
/// want of weights asks two peers for the grants they hold once it has
/// weights (rc.11).
#[test]
fn a_joiner_whose_first_weights_outlast_the_catch_up_still_holds_the_grant() {
    // D0's certificate is final at t + 19.5 h, and node 3 joins then; its own
    // view of Ethereum makes D0 final at t + 33 h, 13.5 hours later.
    let (sim, laptop) = joiner_with_a_gossiped_grant("catch-up-unjudged-slow", 33 * 3_600);
    assert!(!sim.node(3).import_grant(&laptop).unwrap(), "node 3 holds the grant");
}

/// Four nodes; node 3 joins by the network's history, and its own view of
/// Ethereum makes a day final `finality` after t_N. An hour into D0, before any cycle is final, the laptop's
/// grant for node 3's key reaches the others and node 3, which leaves it.
/// Runs until node 3 has computed D0 and two hours more.
fn joiner_with_a_gossiped_grant(tag: &str, finality: u64) -> (Sim, protocol::messages::Grant) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    specs[3].joining = true;
    specs[3].finality_delay = finality;
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let mut sim = Sim::new(tag, specs, ids.clone(), grants);
    sim.start(3);
    sim.run_until(boundary(D0) + 3_600, 600);
    let laptop = grant(&net, &ids[3], 1, cutoff_number(D0), &[(&keys[3], 1)]);
    for i in 0..3 {
        assert!(sim.node(i).import_grant(&laptop).unwrap());
    }
    let at = boundary(D0) + 3_600;
    let v = sim.node(3).inbound().validate(TopicKind::Grants, &Message::Grant(laptop.clone()), &peer(0), at);
    assert_eq!(v, Verdict::Ignore, "no history, no weights: left");
    let mut t = boundary(D0) + 3_600;
    while sim.record(3, D0).cycle_root.is_none() && t < boundary(D0) + 40 * 3_600 {
        t += 3_600;
        sim.run_until(t, 600);
    }
    assert!(sim.record(3, D0).cycle_root.is_some(), "node 3 computed D0");
    sim.run_until(t + 2 * 3_600, 600);
    (sim, laptop)
}
