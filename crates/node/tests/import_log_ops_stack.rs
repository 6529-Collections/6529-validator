//! The import watch's lines under the validator's own log stack, as an ops
//! node runs it (`validator run`'s init_logs with `[log] file = false`):
//! the registry, the transition log's layer absent, the text layer and the
//! progress layer behind one per-layer filter, rc.19's default filter
//! `info,arti_client=warn,...` and'ed with "not a transition line". Set as
//! the global subscriber, read from another thread inside catch_unwind, as
//! the daily driver reads it. 16 Nov: the ops nodes' log held no line of
//! the watch's. Alone in its test binary: it sets the global subscriber.
//!
//! It mirrors crates/validator/src/run.rs's `log_filter` and `init_logs`
//! (lines 257-317 at rc.19, draft A) and the `progress` and `smlog`
//! layers' filters; it is a copy, so a change there needs the same here.

use std::io::Write;
use std::sync::{Arc, Mutex};

use chain_node::driver::snapshot::{Snapshot, TdhHeld};
use node::chain_engine::import_log::{Watch, ALERT_AFTER_MS};
use tracing_subscriber::filter::{filter_fn, FilterExt};
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::Layer as _;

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

/// The progress layer's place in the stack: it reads events and filters
/// nothing.
struct Beside;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Beside {}

/// The transition log's layer, absent with `file = false`.
struct Transitions;

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Transitions {}

fn is_transition(m: &tracing::Metadata<'_>) -> bool {
    m.target() == node_api::sm::TARGET && *m.level() == tracing::Level::DEBUG
}

#[test]
fn the_watchs_lines_reach_the_ops_log() {
    let lines = Lines::default();
    let sink = lines.clone();
    let transitions: Option<_> = None::<()>
        .map(|_| Transitions.with_filter(filter_fn(is_transition).with_max_level_hint(tracing::Level::DEBUG)));
    let filter = tracing_subscriber::EnvFilter::try_new(
        "info,arti_client=warn,tor_chanmgr=warn,tor_circmgr=warn,tor_dirmgr=warn,tor_guardmgr=warn,libp2p=warn",
    )
    .unwrap();
    let keep = filter.and(filter_fn(|m| !is_transition(m)));
    tracing_subscriber::registry()
        .with(transitions)
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(move || sink.clone())
                .and_then(Beside)
                .with_filter(keep),
        )
        .try_init()
        .unwrap();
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
    let on_head =
        move |passes| Snapshot { passes, tdh_held: Some(held), tdh_waiting: vec![held], ..Snapshot::default() };
    let w = Arc::new(Watch::default());
    let reader = w.clone();
    std::thread::spawn(move || {
        tracing::info!("the daily driver's pass begins");
        let read = |s: Option<&Snapshot>, at: u64| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| reader.read_at(s, at))).expect("no panic")
        };
        assert!(read(Some(&on_head(1)), 0).is_empty());
        assert_eq!(read(Some(&on_head(2)), ALERT_AFTER_MS).len(), 1, "CHAIN_DAY_MISSING");
        assert!(read(Some(&Snapshot { passes: 3, ..Snapshot::default() }), ALERT_AFTER_MS + 1).is_empty());
    })
    .join()
    .unwrap();
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("the daily driver's pass begins"), "the stack writes nothing:\n{text}");
    for want in [" INFO node::chain_engine::import_log: chain: ", " WARN node::chain_engine::import_log: chain: "] {
        assert!(text.contains(want), "{want:?} not in the log:\n{text}");
    }
}
