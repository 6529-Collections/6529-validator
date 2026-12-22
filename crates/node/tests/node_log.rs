//! The node logs its day (ARCHITECTURE.md §2.10), one line per step:
//! computed, the dual result, signed, published, the certificate's level,
//! final, and every alert raised or cleared. Alone in its test binary: a
//! log subscriber set for one thread is not reliable while other tests
//! run (`tracing` caches each call site's interest across threads).

mod common;

use common::*;
use node_api::status::ControlCommand;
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

/// The operator's report: the log held only the startup lines.
#[test]
fn the_node_logs_its_day() {
    let (specs, ids, keys) = equal(4, 1_000);
    let net = devnet();
    // Node 3's grant arrives during D0 and counts from D0 + 1: a
    // NOT_GRANTED note is raised for D0, then cleared once it signs.
    let grants: Vec<_> = grants_for(&net, &ids, &keys).into_iter().take(3).collect();
    let late = grant(&net, &ids[3], 1, cutoff_number(D0), &[(&keys[3], 1)]);
    let lines = Lines::default();
    let sink = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let mut sim = Sim::new("truth-log", specs, ids.clone(), grants);
        sim.node(0).status_api().control(ControlCommand::PauseSigning).unwrap();
        sim.run_until(boundary(D0) + 4 * 3600, 600);
        sim.node(0).status_api().control(ControlCommand::ResumeSigning).unwrap();
        for i in 0..4 {
            sim.node(i).import_grant(&late).unwrap();
        }
        sim.run_until(after_final(D0 + 1), 900);
    });
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    let (k0, k3) = (key_code(&keys[0]), key_code(&keys[3]));
    for want in [
        format!("cycle {D0} computed: root 0x"),
        format!("cycle {D0}: the two TDH programs agree"),
        format!("cycle {D0}: key {k0} does not sign: signing was paused"),
        format!("cycle {}: key {k0} signed root 0x", D0 + 1),
        format!("cycle {}: key {k0}'s vote published", D0 + 1),
        format!("cycle {D0}: certificate STRONG so far"),
        format!("cycle {D0}: final, STRONG"),
        format!("alert AL4 NOT_GRANTED:{D0}: Key {k3} isn't in your authorization for the day."),
        format!("alert AL4 NOT_GRANTED:{D0} cleared"),
    ] {
        assert!(
            text.contains(&want),
            "missing {want:?} in the log:
{text}"
        );
    }
    // A note is not an alert to watch for: at DEBUG, once (round 6's
    // operator: "alert AL4 WAITING_HISTORY:20757" raised and cleared 6 ms
    // later at INFO, and every alert logged twice).
    for line in text.lines().filter(|l| l.contains("alert AL4 ")) {
        assert!(line.contains("DEBUG"), "{line}");
    }
    // Once in the log; the transition log (target `sm`, its own file in a
    // running validator) carries the alert's state beside it.
    let said = format!("Key {k3} isn't in your authorization for the day.");
    let logged = text.lines().filter(|l| !l.contains(" sm: ")).filter(|l| l.contains(&said)).count();
    assert_eq!(logged, 1, "{text}");
}

fn key_code(k: &keys::bls::SecretKey) -> String {
    node_api::hex::key_code(&k.public_key().to_bytes())
}
