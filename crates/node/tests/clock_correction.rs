//! A clock set wrong and then right, through the node: the data source's
//! polls feed the clock's book beacon heads at real time, as `EthSource`
//! does; the driver polls again at once after the clock steps back, and
//! raises and clears CLOCK from what the book says.

mod common;

use common::*;
use node_api::sm::clock::{ClockAlert, Now, UNCHECKED_WORDS};
use node_api::{Clock, SystemClock};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::Arc;

/// The CLOCK alert's message on node `i`, if raised: the clock's own, not
/// a day's (a day's says that day was not signed for the clock, and goes
/// when that day's signing next runs).
fn clock_alert(sim: &Sim, i: usize) -> Option<String> {
    sim.node(i).status_api().alerts().into_iter().find(|a| a.id == "CLOCK").map(|a| a.message)
}

#[test]
fn a_clock_set_right_clears_the_clock_alert_through_poll_and_driver() {
    let (specs, ids, keys) = equal(4, 1_000);
    let grants = grants_for(&devnet(), &ids, &keys);
    let mut sim = Sim::new("clock-correction", specs, ids, grants);
    // Real time is the simulation's clock; node 0's wall clock runs three
    // hours ahead of it until the holder sets it right.
    let real = sim.clock.clone();
    let origin = real.now_millis();
    let ahead_ms = Arc::new(AtomicU64::new(3 * 3_600_000));
    let (r, a) = (real.clone(), ahead_ms.clone());
    let book = Arc::new(SystemClock::with_time(Arc::new(move || {
        let real_ms = r.now_millis();
        Now { mono_ms: real_ms - origin, wall_ms: real_ms + a.load(SeqCst) }
    })));
    // A beacon server at its head at real time, asked when the book says a
    // feed is due, as `EthSource::feed_clock` asks; the polls are counted.
    let answering = Arc::new(AtomicBool::new(true));
    let polls = Arc::new(AtomicU64::new(0));
    let (b, r, on, n) = (book.clone(), real.clone(), answering.clone(), polls.clone());
    let feed: OnPoll = Arc::new(move || {
        n.fetch_add(1, SeqCst);
        if b.view().feed_due {
            let sent = b.mark();
            if on.load(SeqCst) {
                b.note_head("beacon-a", r.now() / 12 * 12, sent);
            }
            b.fed();
        }
    });
    sim.specs[0].clock = Some(book.clone());
    sim.specs[0].on_poll = Some(feed);
    sim.kill(0);
    sim.start(0);

    // Three hours ahead: the first poll measures it, and CLOCK says so.
    let t = real.now() + 120;
    sim.run_until(t, 30);
    assert!(matches!(book.view().alert, ClockAlert::Off { offset_secs } if offset_secs < -10_000));
    let words = clock_alert(&sim, 0).expect("CLOCK raised");
    let secs: u64 = words
        .strip_prefix("This computer's clock is off by ")
        .and_then(|w| w.split(' ').next())
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{words}"));
    assert!((10_780..=10_810).contains(&secs), "{words}");
    assert!(!book.health().may_sign());

    // The holder sets it right while the servers are silent: the wall clock
    // steps back three hours. The node polls at once (its next poll was
    // three hours ahead by its clock), and CLOCK says the clock is checked
    // again, where it kept the old offset until a server answered.
    answering.store(false, SeqCst);
    ahead_ms.store(0, SeqCst);
    assert_eq!(book.view().alert, ClockAlert::Unchecked);
    let before = polls.load(SeqCst);
    sim.step();
    assert!(polls.load(SeqCst) > before, "polled at once after the step back");
    assert_eq!(clock_alert(&sim, 0).as_deref(), Some(UNCHECKED_WORDS));
    assert!(!book.health().may_sign());
    // A server answers: synchronized, and CLOCK goes.
    answering.store(true, SeqCst);
    let t = real.now() + 60;
    sim.run_until(t, 30);
    assert!(book.health().may_sign(), "{:?}", book.view());
    assert_eq!(clock_alert(&sim, 0), None, "CLOCK cleared");
}
