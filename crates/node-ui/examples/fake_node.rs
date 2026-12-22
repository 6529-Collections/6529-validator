//! The UI against a fake node (node_ui::fake): one server per scenario, on
//! loopback, until stdin closes or the process is killed.
//!
//! ```text
//! cargo run -p node-ui --example fake_node -- [--port P] [SCENARIO[:MACHINE] ...]
//! ```
//!
//! Scenarios: `node_ui::fake::Scenario::ALL`'s names (welcome, launch,
//! final, ...), or `all`, each optionally `+test` (the same story on a test
//! network), `+follow` (a grant it receives counts: empty becomes launch),
//! `+small` or `+single` (B96: a network of three accounts and six
//! validators, or of one account), and one 6529 chain story of
//! `node_ui::fake::chain::ChainStory` (`+awards`, `+awardsblocks`,
//! `+awardsalone`, `+awards6529`, `+awardsfirst`, `+awardssoon`,
//! `+awardscatch`, `+awardsstopped`, `+awardsoff`; without one, the chain's
//! routes answer 404), and with it one story of the TDH days on the chain,
//! `node_ui::fake::chain::TdhStory` (`+tdhsoon`, `+tdhwait`, `+tdhsent`,
//! `+tdhpassing`, `+tdhapplied`, `+tdhfinal`, `+tdhdiffers`, `+tdhlists`,
//! `+tdhabstain`, `+tdhlate`); machines `mac` (default), `win`, `pi`. Each
//! prints one line: `READY <scenario> <url> <login-url> <admin-token>`. Ports are P,
//! P + 1, ... (0: any).

use node_api::DataDir;
use node_ui::fake::chain::{ChainStory, TdhStory};
use node_ui::fake::{FakeNode, Machine, Scenario, Shape, TorStory};
use node_ui::UiParams;
use std::io::Read;
use std::net::SocketAddr;
use std::sync::Arc;

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut port: u16 = 0;
    if let Some(i) = args.iter().position(|a| a == "--port") {
        port = args.get(i + 1).and_then(|p| p.parse().ok()).unwrap_or_else(|| usage("--port needs a number"));
        args.drain(i..=i + 1);
    }
    let picks: Vec<(String, Scenario, Machine)> = if args.is_empty() {
        vec![("final".into(), Scenario::Final, Machine::Mac)]
    } else if args.iter().any(|a| a == "all") {
        Scenario::ALL.iter().map(|s| (s.name().to_string(), *s, Machine::Mac)).collect()
    } else {
        args.iter()
            .map(|a| {
                let (s, m) = a.split_once(':').unwrap_or((a, "mac"));
                let s = s.split('+').next().unwrap_or(s);
                let sc = Scenario::parse(s).unwrap_or_else(|| usage(&format!("unknown scenario {s}")));
                let ma = Machine::parse(m).unwrap_or_else(|| usage(&format!("unknown machine {m}")));
                (a.clone(), sc, ma)
            })
            .collect()
    };
    let data = std::env::temp_dir().join(format!("node-ui-fake-{}", std::process::id()));
    let mut handles = vec![];
    for (i, (name, s, m)) in picks.iter().enumerate() {
        let p = if port == 0 { 0 } else { port + i as u16 };
        let params = UiParams {
            bind: SocketAddr::from(([127, 0, 0, 1], p)),
            lan: false,
            data: DataDir::new(data.join(name.replace([':', '+'], "-"))),
        };
        let fake = FakeNode::on(*s, *m);
        let flags: Vec<&str> = name.split(':').next().unwrap_or("").split('+').skip(1).collect();
        let fake = if flags.contains(&"test") { fake.on_test_network() } else { fake };
        let fake = if flags.contains(&"keys3") { fake.with_three_keys() } else { fake };
        let fake = if flags.contains(&"twokeys") { fake.with_two_keys() } else { fake };
        let fake = if flags.contains(&"follow") { fake.following_grants() } else { fake };
        let fake = if flags.contains(&"small") { fake.with_shape(Shape::Small) } else { fake };
        let fake = if flags.contains(&"single") { fake.with_shape(Shape::Single) } else { fake };
        let fake = if flags.contains(&"short") { fake.with_short_lease() } else { fake };
        let fake = if flags.contains(&"rack") { fake.in_rack() } else { fake };
        let fake = if flags.contains(&"chain2") { fake.on_chain_2() } else { fake };
        let fake = match flags.iter().find_map(|f| TorStory::parse(f)) {
            Some(story) => fake.with_tor_story(story),
            None => fake,
        };
        // The 6529 chain, when a flag names a story: on the fake's own day.
        // The TDH days on it, when a flag names their story (`+tdhfinal`).
        let tdh = flags.iter().find_map(|f| TdhStory::parse(f));
        let chain =
            flags.iter().find_map(|f| ChainStory::parse(f)).map(|story| fake.fake_chain(story)).map(|c| match tdh {
                Some(t) => c.with_tdh(t),
                None => c,
            });
        let started = match chain {
            Some(chain) => node_ui::start_demo_with_chain(params, Arc::new(fake), Arc::new(chain)),
            None => node_ui::start_demo(params, Arc::new(fake)),
        };
        let h = started.unwrap_or_else(|e| {
            eprintln!("fake_node: {e}");
            std::process::exit(1)
        });
        // The fake's admin token too: the screenshot script mints a login link
        // per browser context with it (a fake node holds nothing to protect).
        println!("READY {name} http://{} {} {}", h.local_addr, h.login_url, h.admin_token());
        handles.push(h);
    }
    // Serve until stdin closes (the screenshot script holds it open).
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
    drop(handles);
    let _ = std::fs::remove_dir_all(&data);
}

fn usage(msg: &str) -> ! {
    eprintln!(
        "fake_node: {msg}\nusage: fake_node [--port P] [SCENARIO[+test][+follow][+keys3][+twokeys][+small|+single][+short][+rack][+torwait|+torstuck|+torfailed|+offline|+ethask|+notor][+awards|+awardsblocks|+awardsalone|+awards6529|+awardsfirst|+awardssoon|+awardscatch|+awardsstopped|+awardsoff][+tdhsoon|+tdhwait|+tdhsent|+tdhpassing|+tdhapplied|+tdhfinal|+tdhdiffers|+tdhlists|+tdhabstain|+tdhlate][:mac|win|pi] ... | all]"
    );
    std::process::exit(2)
}
