//! A pretend validator for trying the app without one (packaging/QA-desktop.md):
//! node-ui's page and API over its fake node, with `run/api.json` in a data
//! folder of your choice, on a free loopback port (or PORT), until killed.
//!
//! ```text
//! cargo run -p validator-app --example fake_validator -- DIR [SCENARIO] [mac|win|pi] [PORT]
//! cargo run -p validator-app -- --data-dir DIR
//! ```
//!
//! Scenarios are node-ui's fake ones (`final`, `window`, `waiting`,
//! `empty`, ...), each optionally `+follow` (a grant it receives counts:
//! `empty` becomes `launch`) or `+test`; the default is `final` on a
//! Windows PC.

use node_api::DataDir;
use node_ui::fake::{FakeNode, Machine, Scenario};
use std::sync::Arc;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(dir) = args.first() else {
        eprintln!("usage: fake_validator DIR [SCENARIO] [mac|win|pi] [PORT]");
        std::process::exit(2);
    };
    // SCENARIO+follow: a grant it receives counts (empty becomes launch), so
    // the app's window can be seen following a browser that signs.
    let spec = args.get(1).map(String::as_str).unwrap_or("final");
    let mut parts = spec.split('+');
    let flags: Vec<&str> = parts.clone().skip(1).collect();
    let scenario = parts.next().and_then(Scenario::parse).unwrap_or_else(|| {
        eprintln!("unknown scenario");
        std::process::exit(2)
    });
    let machine = args.get(2).map_or(Some(Machine::Pc), |m| Machine::parse(m)).unwrap_or_else(|| {
        eprintln!("unknown machine");
        std::process::exit(2)
    });
    // PORT: the same address on each start, as the validator's own 6529, so
    // a restart can be seen from the app's window.
    let port: u16 = args.get(3).and_then(|p| p.parse().ok()).unwrap_or(0);
    let params = node_ui::UiParams { bind: ([127, 0, 0, 1], port).into(), lan: false, data: DataDir::new(dir) };
    let fake = FakeNode::on(scenario, machine);
    let fake = if flags.contains(&"follow") { fake.following_grants() } else { fake };
    let fake = if flags.contains(&"test") { fake.on_test_network() } else { fake };
    let h = node_ui::start(params, Arc::new(fake)).unwrap_or_else(|e| {
        eprintln!("fake_validator: {e}");
        std::process::exit(1)
    });
    println!("READY {} {}", scenario.name(), h.local_addr);
    loop {
        std::thread::park();
    }
}
