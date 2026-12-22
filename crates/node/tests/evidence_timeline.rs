//! Double-vote evidence and the exclusion timeline across restarts and
//! damaged files: nothing a validator held is lost by a crash or a file
//! it can't read.
//!
//! - Evidence stored but in no list (a crash between the two writes in an
//!   older release) is recorded after a restart, as arriving on the cycle
//!   it names; before, it stayed in the pool for good, never recorded.
//! - Evidence listed but never stored is dropped at the restart and taken
//!   again when it comes.
//! - An exclusion book that can't be read owes the timeline walk; before, a
//!   live validator holding its own lease never walked it, and its book
//!   stayed empty.

mod common;

use common::*;
use node::books::JournalEntry;
use node_api::ports::{BookKind, Network, Store, TopicKind};
use protocol::ce::TopLevel;
use protocol::messages::{boundary, Evidence, Vote};

fn raw_vote(sk: &keys::bls::SecretKey, day: u32, root: [u8; 32], grant_hash: [u8; 32], nid: &[u8; 32]) -> Vote {
    let class = keys::digests::SourceClass::Verified;
    let raw = blst::min_pk::SecretKey::from_bytes(keys::test_utils::secret_bytes(sk).as_ref()).unwrap();
    let digest = keys::digests::vote_digest(nid, day, &root, class);
    let signature = keys::bls::Signature::from_bytes(&raw.sign(&digest, keys::bls::SIG_DST, &[]).compress()).unwrap();
    Vote { cycle_day: day, cycle_root: root, source_class: class, key_id: kid(sk), grant_hash, signature }
}

fn double_vote(sk: &keys::bls::SecretKey, day: u32, grant_hash: [u8; 32], nid: &[u8; 32]) -> Evidence {
    Evidence::new(raw_vote(sk, day, [0x11; 32], grant_hash, nid), raw_vote(sk, day, [0x22; 32], grant_hash, nid))
        .unwrap()
}

fn store_of(sim: &Sim, i: usize) -> node::FileStore {
    node::FileStore::open_existing(&sim.dirs[i].store()).unwrap()
}

fn exclusions(sim: &Sim, i: usize) -> node::books::Exclusions {
    node::books::Exclusions::decode(&store_of(sim, i).book(BookKind::Exclusions).unwrap().unwrap()).unwrap()
}

fn settings(sim: &Sim, i: usize) -> serde_json::Value {
    serde_json::from_slice(&store_of(sim, i).book(BookKind::Settings).unwrap().unwrap()).unwrap()
}

fn put_settings(sim: &Sim, i: usize, v: &serde_json::Value) {
    store_of(sim, i).put_book(BookKind::Settings, &serde_json::to_vec(v).unwrap()).unwrap();
}

fn relay(sim: &Sim, e: &Evidence) {
    let net = SimNet { i: 0, bus: sim.bus.clone() };
    net.publish(TopicKind::Evidence, e.encode().unwrap()).unwrap();
}

#[test]
fn evidence_stored_in_no_list_is_recorded_after_a_restart() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let gh: Vec<[u8; 32]> = grants.iter().map(|g| g.grant_hash(&net.registry_domain)).collect();
    let mut sim = Sim::new("orphan", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    // Key 3 signs two results for D0, seen in D0's window: pending until
    // D0's window closes.
    let e = double_vote(&keys[3], D0, gh[3], &net.network_id);
    relay(&sim, &e);
    sim.step();
    sim.step();
    let key = node::books::pending_evidence_key(&kid(&keys[3]), D0);
    assert_eq!(settings(&sim, 2)["pending_evidence"][&key], serde_json::json!(D0), "listed with its arrival");
    // Node 2 stops as an older release could: the piece stored, no list.
    sim.kill(2);
    let mut s = settings(&sim, 2);
    s.as_object_mut().unwrap().remove("pending_evidence");
    put_settings(&sim, 2, &s);
    sim.start(2);
    sim.run_until(boundary(D0) + 20 * 3600, 600);
    // Relayed from node 0's place on the bus: nodes 1 to 3 received it.
    for i in 1..4 {
        let x = exclusions(&sim, i);
        assert_eq!(x.book.proof_cycle(&ids[3].cid, D0, &kid(&keys[3])), Some(D0), "node {i} recorded it on D0");
    }
    assert!(settings(&sim, 2).get("pending_evidence").is_none(), "and lists it no more");
}

#[test]
fn evidence_listed_but_never_stored_is_dropped_at_the_start() {
    let (specs, ids, keys) = equal(3, 1_000);
    let mut sim = Sim::new("unstored", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3600, 600);
    sim.kill(1);
    let mut s = settings(&sim, 1);
    let key = node::books::pending_evidence_key(&kid(&keys[2]), D0);
    s["pending_evidence"] = serde_json::json!({ key.clone(): D0 });
    put_settings(&sim, 1, &s);
    sim.start(1);
    sim.run_until(boundary(D0) + 3 * 3600, 600);
    assert!(settings(&sim, 1).get("pending_evidence").is_none());
    assert!(!exclusions(&sim, 1).holds_faults());
}

#[test]
fn an_unreadable_exclusion_book_walks_the_timeline() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("book-lost", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 900);
    assert!(matches!(exclusions(&sim, 2).journal().first(), Some(JournalEntry::Start { .. })));
    // Node 2's book is damaged while it is stopped.
    sim.kill(2);
    store_of(&sim, 2).put_book(BookKind::Exclusions, b"not a book").unwrap();
    sim.start(2);
    sim.run_until(boundary(D0 + 2) + 3600, 600);
    let x = exclusions(&sim, 2);
    assert!(
        matches!(x.journal().first(), Some(JournalEntry::Joining { .. })),
        "the book is the network's timeline: {:?}",
        x.journal().first()
    );
    assert!(settings(&sim, 2).get("timeline_owed").is_none_or(|v| v == false), "and is owed no more");
}

#[test]
fn an_orphan_waits_for_an_owed_timeline_across_two_restarts() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let gh: Vec<[u8; 32]> = grants.iter().map(|g| g.grant_hash(&net.registry_domain)).collect();
    let mut sim = Sim::new("orphan-owed", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    relay(&sim, &double_vote(&keys[3], D0, gh[3], &net.network_id));
    sim.step();
    sim.step();
    // Node 2 stops with the piece in no list and its exclusion book
    // unreadable: the walk is owed, and the orphan must wait for it, or a
    // fault recorded first would keep the walk from setting the book.
    sim.kill(2);
    let mut s = settings(&sim, 2);
    s.as_object_mut().unwrap().remove("pending_evidence");
    put_settings(&sim, 2, &s);
    store_of(&sim, 2).put_book(BookKind::Exclusions, b"not a book").unwrap();
    // Too few peers for the walk at first: node 2 alone on the bus.
    sim.bus.set_links(&[2], &[0, 1, 3], false);
    sim.start(2);
    sim.run_until(boundary(D0) + 20 * 3600, 600);
    // Nothing recorded while the walk is owed: the damaged book is still as
    // it was, or holds no fault.
    let b = store_of(&sim, 2).book(BookKind::Exclusions).unwrap().unwrap();
    assert!(node::books::Exclusions::decode(&b).is_ok_and(|x| !x.holds_faults()) || b == b"not a book");
    sim.kill(2);
    sim.start(2);
    sim.bus.set_links(&[2], &[0, 1, 3], true);
    sim.run_until(boundary(D0 + 1) + 3600, 600);
    let x = exclusions(&sim, 2);
    assert!(matches!(x.journal().first(), Some(JournalEntry::Joining { .. })), "{:?}", x.journal().first());
    // The account is excluded on node 2 exactly as on a node that ran
    // through.
    let live = exclusions(&sim, 1);
    assert!(x.book.proof_cycle(&ids[3].cid, D0, &kid(&keys[3])).is_some(), "recorded");
    for d in D0..D0 + 40 {
        assert_eq!(x.book.is_excluded(&ids[3].cid, d), live.book.is_excluded(&ids[3].cid, d), "cycle {d}");
    }
}

#[test]
fn evidence_that_comes_as_the_clock_is_set_ahead_is_not_dated_by_it() {
    // Node 1's clock is set two days ahead between two passes, and a double
    // vote arrives in the first round after it. It is dated once the clock
    // is checked again, on the right day. Before, that round went by the
    // last pass's reading, trusted, and dated it two days on; arrivals
    // never go back, so later pieces would have been dated late too.
    use std::sync::atomic::Ordering::SeqCst;
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    let grants = grants_for(&net, &ids, &keys);
    let gh: Vec<[u8; 32]> = grants.iter().map(|g| g.grant_hash(&net.registry_domain)).collect();
    let mut sim = Sim::new("evidence-ahead", specs, ids.clone(), grants);
    sim.run_until(boundary(D0) + 3600, 600);
    sim.specs[1].ahead.store(2 * 86_400, SeqCst);
    *sim.specs[1].health.lock().unwrap() = Some(node_api::ClockHealth::Unknown);
    relay(&sim, &double_vote(&keys[3], D0, gh[3], &net.network_id));
    sim.step();
    sim.specs[1].ahead.store(0, SeqCst);
    *sim.specs[1].health.lock().unwrap() = None;
    sim.step();
    sim.step();
    let key = node::books::pending_evidence_key(&kid(&keys[3]), D0);
    let s = settings(&sim, 1);
    assert_eq!(s["pending_evidence"][&key].as_u64(), Some(u64::from(D0)), "dated today: {s}");
}
