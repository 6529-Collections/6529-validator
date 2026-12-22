//! rc.7, rc.6 known issue 15: a node stops signing with a key it sees sign
//! on another machine (ARCHITECTURE.md §4.1, "A key that runs elsewhere";
//! `node::elsewhere`). One key on two computers is a double vote sooner or
//! later, and a double vote excludes the account for 30 days.

mod common;

use common::*;
use node_api::ports::{Network, ObjectKind, TopicKind};
use node_api::status::Outcome;
use node_api::status::{ControlCommand, ELSEWHERE_VOTE, STOP_STOPPED};
use protocol::messages::boundary;

/// Node `i`'s first key's stop as its status reads it, once its chain
/// step (a thread of its own, in real time) has run: within 10 s.
fn settled(sim: &Sim, i: usize) -> Option<String> {
    let end = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let stop = sim.node(i).status_api().status().keys[0].elsewhere.as_ref().and_then(|e| e.stop.clone());
        if stop.as_deref() == Some(STOP_STOPPED) || std::time::Instant::now() > end {
            return stop;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Four nodes; node 3 holds node 0's key (a copy of its data folder, or a
/// restored image) and starts once node 0 signed D0, after `before`.
fn copy_after_the_original_signed(tag: &str, before: impl FnOnce(&Sim)) -> (Sim, keys::bls::SecretKey) {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3] = Spec::keys(vec![keys[0].clone()]);
    let ids3: Vec<_> = ids.iter().take(3).cloned().collect();
    let grants = grants_for(&devnet(), &ids3, &keys[..3]);
    let mut sim = Sim::new(tag, specs, ids3, grants);
    sim.kill(3);
    sim.run_until(boundary(D0) + 3_600, 600);
    assert_eq!(sim.record(0, D0).keys[0].outcome, Outcome::Signed, "the original signed D0");
    before(&sim);
    sim.start(3);
    (sim, keys[0].clone())
}

/// The copy sees the original's vote of D0, a day its own record never
/// signed, and stops before it signs: one vote of the key, no evidence, no
/// exclusion; it says why, and the original signs on.
#[test]
fn a_copy_that_starts_after_the_original_signed_stops_before_it_signs() {
    let (mut sim, k0) = copy_after_the_original_signed("elsewhere-copy", |_| {});
    let key = kid(&k0);
    sim.run_until(after_final(D0 + 1), 600);
    for day in [D0, D0 + 1] {
        let r = sim.record(3, day);
        assert_eq!(r.keys[0].outcome, Outcome::NotSigned, "day {day}: {r:?}");
        assert_eq!(r.keys[0].reason.as_deref(), Some("KEY_ELSEWHERE"), "day {day}");
        assert_eq!(sim.published_votes(&key, day).len(), 1, "day {day}: one vote of the key, the original's");
        assert_eq!(sim.record(0, day).keys[0].outcome, Outcome::Signed, "the original signs on");
    }
    assert!(sim.published(TopicKind::Evidence).is_empty(), "no double vote");
    assert_eq!(sim.record(1, D0 + 1).certificate.unwrap().excluded_accounts, 0);
    let st = sim.node(3).status_api().status();
    let e = st.keys[0].elsewhere.clone().expect("the copy says why it stopped");
    // The first evidence, and the highest day seen since.
    assert_eq!((e.evidence.as_str(), e.cycle_day), (ELSEWHERE_VOTE, D0 + 1));
    // The stop's chain step ran off the driver (no chain signature was
    // under way), so the stop reads "stopped".
    assert_eq!(settled(&sim, 3).as_deref(), Some(STOP_STOPPED), "the stop's chain step");
    assert!(st.alerts.iter().any(|a| a.code == "KEY_ELSEWHERE"), "{:?}", st.alerts);
    assert!(sim.node(0).status_api().status().keys[0].elsewhere.is_none(), "the original is not stopped");
    // The stop is the signer's: it outlasts a restart, and the start
    // settles it again ("stopped" is this process's own view).
    sim.kill(3);
    sim.start(3);
    assert_eq!(settled(&sim, 3).as_deref(), Some(STOP_STOPPED), "the start's chain step");
    sim.run_until(after_final(D0 + 2), 600);
    assert_eq!(sim.record(3, D0 + 2).keys[0].reason.as_deref(), Some("KEY_ELSEWHERE"));
    assert_eq!(sim.published_votes(&key, D0 + 2).len(), 1);
}

/// The copy stopped on D0 and D0 + 1, with one vote of the key on each
/// day (the original's), no double vote and no exclusion.
fn stopped_on_both_days(sim: &Sim, key: &keys::B32) {
    for day in [D0, D0 + 1] {
        let r = sim.record(3, day);
        assert_eq!(r.keys[0].reason.as_deref(), Some("KEY_ELSEWHERE"), "day {day}: {r:?}");
        assert_eq!(sim.published_votes(key, day).len(), 1, "day {day}: one vote of the key, the original's");
    }
    assert!(sim.published(TopicKind::Evidence).is_empty(), "no double vote");
    assert_eq!(sim.record(1, D0 + 1).certificate.unwrap().excluded_accounts, 0);
}

/// B144: a copy that starts after the original signed, with no peer
/// connected, waits. Its vote could not go out, and would meet the
/// original's once it did: a double vote. It signs only after a peer has
/// answered the day's votes, so when the first one connects, the original's
/// vote stops it.
#[test]
fn a_copy_that_starts_with_no_peer_waits_for_one_before_it_signs() {
    let (mut sim, k0) =
        copy_after_the_original_signed("elsewhere-alone", |sim| sim.bus.set_links(&[3], &[0, 1, 2], false));
    let key = kid(&k0);
    sim.run_until(boundary(D0) + 4 * 3_600, 600);
    assert_eq!(sim.published_votes(&key, D0).len(), 1, "alone for three hours, the copy has not signed");
    let r = sim.record(3, D0);
    assert!(r.keys.first().is_none_or(|k| k.outcome != Outcome::Signed), "{r:?}");
    sim.bus.set_links(&[3], &[0, 1, 2], true);
    sim.run_until(after_final(D0 + 1), 600);
    stopped_on_both_days(&sim, &key);
}

/// B144: the peers' answers to the copy's question fail at once. A failed
/// answer is no answer: the copy asks again, for as long as the window is
/// open, and signs nothing meanwhile; the first full answer stops it.
#[test]
fn a_copy_whose_questions_fail_signs_nothing_until_a_peer_answers() {
    let (mut sim, k0) =
        copy_after_the_original_signed("elsewhere-fails", |sim| _ = sim.bus.no_sync.lock().unwrap().insert(3));
    let key = kid(&k0);
    sim.run_until(boundary(D0) + 4 * 3_600, 600);
    assert_eq!(sim.published_votes(&key, D0).len(), 1, "every answer failed: the copy has not signed");
    let r = sim.record(3, D0);
    assert!(r.keys.first().is_none_or(|k| k.outcome != Outcome::Signed), "{r:?}");
    sim.bus.no_sync.lock().unwrap().remove(&3);
    sim.run_until(after_final(D0 + 1), 600);
    stopped_on_both_days(&sim, &key);
}

/// The holder stops the original and resumes the copy: its record is
/// raised over the day it saw, so it signs from the next day on, never a
/// day the original signed.
#[test]
fn a_resumed_key_signs_again_but_never_a_day_it_was_seen_signing() {
    let (mut sim, k0) = copy_after_the_original_signed("elsewhere-resume", |_| {});
    let key = kid(&k0);
    sim.run_until(boundary(D0) + 7_200, 600);
    assert!(sim.node(3).status_api().status().keys[0].elsewhere.is_some());
    sim.kill(0);
    let id = node_api::hex::h32(&key);
    sim.node(3).status_api().control(ControlCommand::ResumeKey { key_id: id }).unwrap();
    let st = sim.node(3).status_api().status();
    assert!(st.keys[0].elsewhere.is_none() && !st.alerts.iter().any(|a| a.code == "KEY_ELSEWHERE"), "{st:?}");
    sim.run_until(after_final(D0 + 1), 600);
    assert_eq!(sim.record(3, D0).keys[0].outcome, Outcome::NotSigned, "D0 stays the original's");
    assert_eq!(sim.record(3, D0 + 1).keys[0].outcome, Outcome::Signed);
    assert_eq!(sim.published_votes(&key, D0).len(), 1);
}

/// A copy of the node's own vote, replayed to it after a restart (its
/// gossip has forgotten it), never stops it: the vote is the one its
/// record signed.
#[test]
fn a_replay_of_its_own_vote_never_stops_a_node() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("elsewhere-replay", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(boundary(D0) + 3_600, 600);
    let key = kid(&keys[0]);
    let own = sim.node(0).ports().store.objects(D0, ObjectKind::Vote).unwrap();
    let ce = own
        .into_iter()
        .find(|ce| <protocol::messages::Vote as protocol::ce::TopLevel>::decode(ce).is_ok_and(|v| v.key_id == key))
        .expect("node 0's own vote");
    sim.kill(0);
    sim.start(0);
    let replayer = SimNet { i: 1, bus: sim.bus.clone() };
    replayer.publish(TopicKind::Votes, ce).unwrap();
    sim.run_until(after_final(D0 + 1), 600);
    assert!(sim.node(0).status_api().status().keys[0].elsewhere.is_none());
    assert_eq!(sim.record(0, D0 + 1).keys[0].outcome, Outcome::Signed);
}
