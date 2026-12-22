//! The records a node keeps for the comparison with 6529.io while it works
//! out days back to back, and its first comparison (rc.26). The node runs on
//! its own threads, as `validator run` runs it, after ten days off. No
//! comparison starts while days are left to work out, so at most two days
//! hold records; the first comparison is of the newest day no key can
//! still sign, and it is held a long while, as one through Tor can be.
//! Meanwhile the newest two days keep their records; the others let them go
//! and are recorded as not compared, by the catch-up's cap. One comparison
//! runs at a time.

mod common;

use common::*;
use protocol::messages::boundary;
use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Waits, in real time, for `what` to hold, moving protocol time 30 s
/// every tenth of a second meanwhile (the node's passes come about once a
/// real second).
fn until(clock: &node_api::ManualClock, what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < deadline, "waited {secs} s for {what}");
        clock.advance(30);
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn a_catch_up_compares_nothing_until_its_last_day_and_the_newest_two_days_keep_their_records() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    let release = Arc::new(AtomicBool::new(false));
    // Every comparison finds the blind gate shut (each day would keep its
    // records), and the first is held until released.
    let cmp = Arc::new(SimComparator {
        shut_first: AtomicU32::new(u32::MAX),
        hold_first: Some(release.clone()),
        ..SimComparator::default()
    });
    specs[3].records_bytes = 1 << 20;
    let mut sim = Sim::new("compare-cap", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    // Node 3 runs an hour, then is off for ten days, and comes back, now
    // with the comparison on.
    sim.run_until(boundary(D0), 600);
    sim.kill(3);
    sim.run_until(boundary(D0 + 10) + 2 * 3_600, 1_800);
    let before = sim.made.lock().unwrap().iter().filter(|(n, _, _)| *n == 3).count();
    sim.specs[3].compare = Some(cmp.clone());
    sim.start(3);
    let node = sim.nodes[3].take().unwrap();
    let made = sim.made.clone();
    let clock = sim.clock.clone();
    // The days node 3 worked out since it came back, and those whose
    // records are still in memory.
    let seen = || -> (Vec<u32>, BTreeSet<u32>) {
        let m = made.lock().unwrap();
        let mine: Vec<&(usize, u32, std::sync::Weak<_>)> = m.iter().filter(|(n, _, _)| *n == 3).skip(before).collect();
        (
            mine.iter().map(|(_, d, _)| *d).collect(),
            mine.iter().filter(|(_, _, w)| w.upgrade().is_some()).map(|(_, d, _)| *d).collect(),
        )
    };
    let skipped = |days: &[u32]| -> BTreeSet<u32> {
        days.iter()
            .copied()
            .filter(|d| {
                node.status_api().cycle(*d).is_some_and(|c| c.record.compare.is_some_and(|x| x.status == "SKIPPED"))
            })
            .collect()
    };
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        // A failed assertion ends the test, not its threads' waits.
        struct Release<'a>(&'a AtomicBool, &'a AtomicBool);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                self.1.store(true, Ordering::SeqCst);
            }
        }
        let _release = Release(&release, &stop);
        let running = s.spawn(|| node.run(&stop));
        // What the node holds, for a failure's message.
        let diag = || {
            let (days, kept) = seen();
            let states: Vec<String> = (D0..=D0 + 10)
                .filter_map(|d| node.status_api().cycle(d))
                .map(|c| {
                    let r = c.record;
                    format!("{}: {:?} {:?} {:?}", r.day, r.state, r.not_signed, r.compare.map(|v| v.status))
                })
                .collect();
            let calls = cmp.calls.lock().unwrap().clone();
            format!("days {days:?}, kept {kept:?}, comparisons {calls:?}, {states:?}")
        };
        // While it works the days out, no comparison starts, and at most
        // two days hold records, three for the pass after a day is computed
        // (the cap lets the oldest go in that pass).
        let mut most_kept = 0;
        until(&clock, "today worked out", 120, || {
            let (days, kept) = seen();
            most_kept = most_kept.max(kept.len());
            days.contains(&(D0 + 10))
        });
        assert!(most_kept <= 3, "days holding records at once: {most_kept}: {}", diag());
        // Then the first comparison starts, of one of the two newest days
        // (D0 + 9, or today's if its key signed in the same pass), and is
        // held.
        until(&clock, "a comparison held", 60, || cmp.held.lock().unwrap().is_some());
        let held = cmp.held.lock().unwrap().expect("a comparison is held");
        assert!(held == D0 + 9 || held == D0 + 10, "the first day compared: {held}: {}", diag());
        until(&clock, "the cap after the last day", 30, || seen().1.len() == 2);
        let (days, kept) = seen();
        assert_eq!(days, (D0..=D0 + 10).collect::<Vec<u32>>());
        assert_eq!(kept, BTreeSet::from([D0 + 9, D0 + 10]), "the newest two: {}", diag());
        // D0 to D0 + 3 froze as they were computed; D0 + 4 to D0 + 8 let
        // their records go, each recorded as not compared, by the cap.
        let cap_skipped = (D0 + 4..=D0 + 8).collect::<BTreeSet<u32>>();
        assert_eq!(skipped(&days), cap_skipped, "not compared: {}", diag());
        for d in &cap_skipped {
            let view = node.status_api().cycle(*d).unwrap().record.compare.unwrap();
            assert_eq!(view.skip_reason.as_deref(), Some(node_api::status::SKIP_CATCH_UP), "day {d}");
        }
        // The held comparison ends (the gate shut): the newest two keep
        // their records, and no other comparison ran beside it.
        release.store(true, Ordering::SeqCst);
        until(&clock, "the held comparison ends", 60, || !cmp.calls.lock().unwrap().is_empty());
        until(&clock, "a pass after it", 10, || cmp.running.load(Ordering::SeqCst) == 0);
        let (days, kept) = seen();
        assert_eq!(kept, BTreeSet::from([D0 + 9, D0 + 10]));
        assert_eq!(skipped(&days), cap_skipped);
        assert_eq!(cmp.most.load(Ordering::SeqCst), 1, "one comparison at a time");
        stop.store(true, Ordering::SeqCst);
        running.join().unwrap().unwrap();
    });
}
