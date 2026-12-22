//! A key the holder retires leaves the 6529 chain's signing too: the node's
//! retired set, which the chain's key ring reads (`Node::chain_retired`,
//! `ChainRun::set_retired`), holds it from the retirement on, with no
//! restart, and from the saved settings after a restart, so the ring never
//! holds it again (`chain_engine::keys`). While the settings that name the
//! retired keys can't be read, the set is unknown until the holder resumes
//! signing, and the chain signs with no key meanwhile.

mod common;

use std::collections::BTreeSet;

use common::*;
use node_api::ports::{BookKind, Store};
use node_api::status::{ControlCommand, ControlReply};

fn store_of(sim: &Sim, i: usize) -> node::FileStore {
    node::FileStore::open_existing(&sim.dirs[i].store()).unwrap()
}

#[test]
fn a_retired_key_is_in_the_chains_retired_set_at_once_and_after_a_restart() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("retire-chain", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let key = kid(&keys[0]);
    let retired = sim.node(0).chain_retired();
    assert_eq!(retired(), Some(BTreeSet::new()), "none retired yet");
    let api = sim.node(0).status_api();
    let retire = ControlCommand::RetireKey { key_id: node_api::hex::h32(&key) };
    assert_eq!(api.control(retire), Ok(ControlReply::Ok));
    assert_eq!(retired(), Some([key].into()), "at once, with no restart");
    sim.kill(0);
    sim.start(0);
    assert_eq!(sim.node(0).chain_retired()(), Some([key].into()), "from the saved settings after a restart");
    assert_eq!(sim.node(1).chain_retired()(), Some(BTreeSet::new()), "another node's set is its own");
}

/// Settings that can't be read leave the retired keys unknown (`None`), so
/// the chain's key ring pauses the duties' signer, across a restart too,
/// until the holder resumes signing, as the daily side waits behind AL1
/// SETTINGS; then the set is what the settings hold now.
#[test]
fn unreadable_settings_leave_the_retired_keys_unknown_until_the_holder_resumes() {
    let (specs, ids, keys) = equal(2, 1_000);
    let mut sim = Sim::new("retire-chain-unread", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    store_of(&sim, 0).put_book(BookKind::Settings, b"{ not settings").unwrap();
    sim.start(0);
    assert!(sim.node(0).status_api().status().alerts.iter().any(|a| a.code == node::node::SETTINGS_ALERT));
    assert_eq!(sim.node(0).chain_retired()(), None, "unknown: the chain signs with no key");
    sim.step();
    sim.kill(0);
    sim.start(0);
    assert_eq!(sim.node(0).chain_retired()(), None, "still unknown after a restart, the holder not back yet");
    // A key retired meanwhile stays out once the set is known.
    let key = kid(&keys[0]);
    let api = sim.node(0).status_api();
    assert_eq!(api.control(ControlCommand::RetireKey { key_id: node_api::hex::h32(&key) }), Ok(ControlReply::Ok));
    assert_eq!(sim.node(0).chain_retired()(), None);
    assert_eq!(api.control(ControlCommand::ResumeSigning), Ok(ControlReply::Ok));
    assert_eq!(sim.node(0).chain_retired()(), Some([key].into()), "known again, as the settings hold them now");
    assert_eq!(sim.node(1).chain_retired()(), Some(BTreeSet::new()));
}
