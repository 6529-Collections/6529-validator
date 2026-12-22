//! A validator's settings and its stopped keys across damaged files: it
//! never signs more than its holder chose because a file was lost.
//!
//! - A key the signer stopped (seen signing on another computer) whose
//!   settings entry was lost stays stopped, and the page offers Resume;
//!   before, it was refused with no way out but a raw API call.
//! - An entry whose stop file was lost stops the key again.
//! - Settings that can't be read pause signing and say so; before, they
//!   were replaced by defaults, which resumed a paused validator and
//!   forgot retired and stopped keys.

mod common;

use common::*;
use node_api::ports::{BookKind, Signer, Store};
use node_api::status::Outcome;
use node_api::types::CycleState;
use protocol::messages::boundary;

fn store_of(sim: &Sim, i: usize) -> node::FileStore {
    node::FileStore::open_existing(&sim.dirs[i].store()).unwrap()
}

fn settings(sim: &Sim, i: usize) -> serde_json::Value {
    serde_json::from_slice(&store_of(sim, i).book(BookKind::Settings).unwrap().unwrap()).unwrap()
}

/// Node `i`'s signer, opened on its data directory while it is stopped.
fn signer_of(sim: &Sim, i: usize) -> node::signer::KeystoreSigner {
    node::signer::KeystoreSigner::in_memory(&sim.dirs[i], &sim.net, sim.specs[i].keys.clone()).unwrap()
}

#[test]
fn a_stopped_key_whose_reason_was_lost_stays_stopped_and_can_be_resumed() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("stop-file", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    sim.kill(1);
    signer_of(&sim, 1).stop_key(&kid(&keys[1]), D0).unwrap();
    assert!(settings(&sim, 1).get("key_elsewhere").is_none());
    sim.start(1);
    sim.run_until(boundary(D0 + 1) + 3600, 600);
    let st = sim.node(1).status_api().status();
    let k = st.keys.iter().find(|k| k.key.key_id == node_api::hex::h32(&kid(&keys[1]))).unwrap();
    let e = k.elsewhere.as_ref().expect("the page offers Resume");
    assert_eq!((e.evidence.as_str(), e.cycle_day), (node_api::status::ELSEWHERE_STOPPED, D0));
    assert!(st.alerts.iter().any(|a| a.code == "KEY_ELSEWHERE"));
    assert_eq!(sim.record(1, D0 + 1).keys[0].outcome, Outcome::NotSigned);
    // Resumed: it signs the next day, and the signer's stop is lifted.
    let id = node_api::hex::h32(&kid(&keys[1]));
    sim.node(1).status_api().control(node_api::status::ControlCommand::ResumeKey { key_id: id }).unwrap();
    sim.run_until(boundary(D0 + 2) + 3600, 600);
    assert_eq!(sim.record(1, D0 + 2).keys[0].outcome, Outcome::Signed);
    sim.kill(1);
    assert_eq!(signer_of(&sim, 1).key_stopped(&kid(&keys[1])).unwrap(), None);
}

#[test]
fn a_stop_whose_file_was_lost_is_written_again() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("stop-entry", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    sim.kill(1);
    let mut s = settings(&sim, 1);
    s["key_elsewhere"] = serde_json::json!({
        node_api::hex::h32(&kid(&keys[1])): {"evidence": "VOTE", "cycle_day": D0, "since_unix": 1}
    });
    store_of(&sim, 1).put_book(BookKind::Settings, &serde_json::to_vec(&s).unwrap()).unwrap();
    sim.start(1);
    sim.step();
    sim.kill(1);
    assert_eq!(signer_of(&sim, 1).key_stopped(&kid(&keys[1])).unwrap(), Some(D0));
}

#[test]
fn unreadable_settings_pause_signing_and_say_so() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("settings-lost", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    sim.kill(1);
    store_of(&sim, 1).put_book(BookKind::Settings, b"{ not settings").unwrap();
    sim.start(1);
    sim.run_until(boundary(D0 + 1) + 3600, 600);
    let st = sim.node(1).status_api().status();
    assert!(st.signing_paused, "paused until the holder checks");
    assert!(st.alerts.iter().any(|a| a.code == node::node::SETTINGS_ALERT));
    // The file as it was, sealed: what was there can still be read by hand.
    let copy = sim.dirs[1].store().join("books").join(node::node::SETTINGS_UNREADABLE);
    assert!(std::fs::read(copy).unwrap().starts_with(b"{ not settings"));
    let r = sim.record(1, D0 + 1);
    assert_eq!(r.keys[0].outcome, Outcome::NotSigned);
    assert_ne!(r.state, CycleState::Signed);
    // The pause is kept, as any pause: a second start reads it.
    sim.kill(1);
    sim.start(1);
    sim.step();
    assert!(sim.node(1).status_api().status().signing_paused);
}

#[test]
fn settings_that_fail_their_checksum_pause_signing_too() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("settings-torn", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 900);
    sim.kill(1);
    // A torn write: the file's checksum does not hold.
    let file = sim.dirs[1].store().join("books").join(node::store::SETTINGS_FILE);
    let mut b = std::fs::read(&file).unwrap();
    b.truncate(b.len() / 2);
    std::fs::write(&file, &b).unwrap();
    sim.start(1);
    sim.step();
    let st = sim.node(1).status_api().status();
    assert!(st.signing_paused);
    assert!(st.alerts.iter().any(|a| a.code == node::node::SETTINGS_ALERT));
    let copy = sim.dirs[1].store().join("books").join(node::node::SETTINGS_UNREADABLE);
    assert_eq!(std::fs::read(copy).unwrap(), b, "the torn file is kept as it was");
}
