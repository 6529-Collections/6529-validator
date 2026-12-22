//! The grant re-ask in a running node (`sm::grant_reask`): an ask for every
//! grant that no peer answered is made again after six hours, and an
//! answered one is not.

mod common;

use common::*;
use node_api::sync::{GrantQuery, SyncRequest};
use node_api::Clock;

/// Requests node `i` made for every grant a peer holds (the first page).
fn grant_book_asks(sim: &Sim, i: usize) -> usize {
    sim.bus
        .requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(from, _, r)| *from == i && matches!(r, SyncRequest::Grants(GrantQuery::After(None))))
        .count()
}

/// Node 3 restarts with weights while none of its requests gets an answer:
/// the start's catch-up asks twice, then the re-ask once; six hours later,
/// with answers back, the re-ask asks again, and that answer ends it.
/// Before, the flag ended when the ask was sent, answered or not.
#[test]
fn an_ask_no_peer_answered_is_made_again() {
    let (specs, ids, keys) = equal(4, 1_000);
    let mut sim = Sim::new("reask-no-answer", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0 + 1), 600);
    sim.kill(3);
    let before = grant_book_asks(&sim, 3);
    sim.bus.no_sync.lock().unwrap().insert(3);
    sim.start(3);
    let t0 = sim.clock.now();
    sim.run_until(t0 + 3_600, 60);
    // The catch-up's two rounds and the re-ask, two peers each (a request
    // to a peer still in flight from the round before is not sent twice).
    let first = grant_book_asks(&sim, 3);
    assert!(first - before >= 5, "{}", first - before);
    sim.bus.no_sync.lock().unwrap().remove(&3);
    sim.run_until(t0 + 7 * 3_600, 60);
    let second = grant_book_asks(&sim, 3);
    assert!(second > first, "asked again after six hours");
    sim.run_until(t0 + 14 * 3_600, 600);
    assert_eq!(grant_book_asks(&sim, 3), second, "that one was answered, which ends it");
}
