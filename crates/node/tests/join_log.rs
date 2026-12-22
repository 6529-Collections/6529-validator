//! A joiner's log (D130, ARCHITECTURE.md §2.9): one line per stage of the
//! join, and a reason that does not change logged once, not per attempt.
//! Alone in its test binary: a log subscriber set for one thread is not
//! reliable while other tests run (`tracing` caches each call site's
//! interest across threads).

mod common;

use common::*;
use protocol::messages::boundary;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// A writer the test's log subscriber appends to.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl Write for Lines {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Round 3: "history: this attempt found no agreement; the next comes in 10
/// minutes" once per attempt (132 lines in six real minutes on a devnet,
/// six an hour on mainnet), while the stages a holder waits through had no
/// line of their own. A release-night joiner waits 20 hours here, an
/// attempt every ten minutes: its reason is logged when it changes and
/// hourly, and each stage of the join has its line, in order.
#[test]
fn a_joiner_logs_each_stage_once_and_its_wait_hourly() {
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[3].joining = true;
    let lines = Lines::default();
    let sink = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let mut sim = Sim::new("join-log", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
        sim.start(3);
        sim.run_until(boundary(D0) + 20 * 3600, 300);
        assert_eq!(*sim.joined[3].lock().unwrap(), Some((D0, true)));
    });
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    // The protocol hours waited, from the start (D0 - 1, 23:00) to day
    // one's final certificate (D0, 19:30): about 21.
    let waits = text.lines().filter(|l| l.contains("history: no agreement yet")).count();
    assert!((1..=24).contains(&waits), "{waits} lines for about 21 hours of attempts every ten minutes:\n{text}");
    assert!(!text.contains("this attempt found no agreement"), "{text}");
    let stages = [
        "history: asking ".to_string(),
        format!("history: no agreement yet (waiting for the certificate of cycle {D0} to be final at 19:30 UTC"),
        format!("history: the network agreed on the history of cycle {D0}"),
        format!("history: checking the history of cycle {D0}"),
        format!("history: the history of cycle {D0} is checked"),
        format!("history: cycle {D0}'s certificate, the one the network agreed on, is held here"),
        format!("history: history from cycle {D0}'s agreement, reproduced here"),
    ];
    let mut at = 0;
    for want in &stages {
        let Some(i) = text[at..].find(want.as_str()) else {
            panic!("missing {want:?} after byte {at} in the log:\n{text}");
        };
        at += i;
    }
}
