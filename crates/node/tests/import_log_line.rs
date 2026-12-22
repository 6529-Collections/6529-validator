//! The import watch's lines reach the log at their level, under the
//! watch's own target, through the read the daily driver makes each pass
//! (16 Nov: the ops nodes' log held CHAIN_DAY_MISSING's raise and clear
//! but no line naming the block). Alone in its test binary: a log
//! subscriber set for one thread is not reliable while other tests run
//! (`tracing` caches each call site's interest across threads).

use std::io::Write;
use std::sync::{Arc, Mutex};

use chain_node::driver::snapshot::{Snapshot, TdhHeld};
use node::chain_engine::import_log::{Watch, ALERT_AFTER_MS};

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

#[test]
fn the_watchs_lines_reach_the_log() {
    let lines = Lines::default();
    let sink = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .with_max_level(tracing::Level::INFO)
        .finish();
    let held = TdhHeld {
        slot: 8137,
        root: [0x11; 32],
        parent: [0x01; 32],
        proposer: [0x5a; 32],
        day: 20_770,
        head: [0x01; 32],
        on_head: true,
        built_on: false,
        differs: false,
        old: false,
    };
    let on_head = |passes| Snapshot { passes, tdh_held: Some(held), tdh_waiting: vec![held], ..Snapshot::default() };
    let w = Watch::default();
    tracing::subscriber::with_default(subscriber, || {
        assert!(w.read_at(Some(&on_head(1)), 0).is_empty());
        assert_eq!(w.read_at(Some(&on_head(2)), ALERT_AFTER_MS).len(), 1, "CHAIN_DAY_MISSING");
        assert!(w.read_at(Some(&Snapshot { passes: 3, ..Snapshot::default() }), ALERT_AFTER_MS + 1).is_empty());
    });
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    for want in [
        " INFO node::chain_engine::import_log: chain: key 5a5a5a5a's block at slot 8137 (11111111) applies TDH day \
         20770 (Fri 13 Nov 2026), which this validator hasn't worked out yet; this node takes neither it nor any \
         block built on it until it has that day\n",
        " WARN node::chain_engine::import_log: chain: the block at slot 8137 (11111111) applies TDH day 20770 (Fri \
         13 Nov 2026), which this validator hasn't worked out; for an hour this node's head hasn't moved, with this \
         block built on it. The chain here can't apply that day until this validator has it\n",
        " INFO node::chain_engine::import_log: chain: the block at slot 8137 (11111111) no longer waits for TDH day \
         20770",
        " INFO node::chain_engine::import_log: chain: TDH day 20770 no longer holds the chain here back",
    ] {
        assert!(text.contains(want), "{want:?} not in the log:\n{text}");
    }
}
