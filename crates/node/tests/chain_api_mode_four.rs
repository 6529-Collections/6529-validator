//! API mode on node 0 of the four-node rig (`chain_rig`), over real slots:
//! once the four finalize, its feed covers the finalized heights from its
//! start, its stamps follow the engine, and a proof at the finalized
//! block is a StateProof v1 that verifies against that block's root. Then
//! node 0 stops, and its data dir served as a frozen snapshot for
//! recordings (`node::chain_engine::frozen`) answers at the block it
//! stopped at, above height 0, with the block root, feed and day
//! memberships it served live, and leaves the data dir untouched.
//!
//! Slow (real slots), so `#[ignore]`d; run it with `--ignored`.

mod chain_rig;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use chain_rig::{clock_before_t0, four_api, genesis_files, stop, BEFORE_T0_S, DEVNET};
use chain_state::StateProof;
use node_api::{DataDir, Network, NetworkParams};

fn get(addr: std::net::SocketAddr, path: &str) -> (u16, serde_json::Value) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes()).unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).unwrap();
    let status = std::str::from_utf8(&out[9..12]).unwrap().parse().unwrap();
    let body = out.windows(4).position(|w| w == b"\r\n\r\n").map(|i| out[i + 4..].to_vec()).unwrap_or_default();
    (status, serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null))
}

#[test]
#[ignore = "four nodes over real slots; run with --ignored"]
fn api_mode_follows_finality_with_its_feed_and_proves_at_the_finalized_block() {
    let nodes = four_api(clock_before_t0(), None, &genesis_files(), true);
    let addr = nodes[0].api.as_ref().expect("API mode on node 0").server.addr();
    let start = Instant::now();
    let fin = loop {
        let (_, s) = get(addr, "/v1/status");
        let fin = s["data"]["finalized"]["height"].as_u64().unwrap_or(0);
        if fin >= 4 {
            break fin;
        }
        assert!(start.elapsed() < Duration::from_secs(400 + BEFORE_T0_S), "no finality the API saw: {s}");
        std::thread::sleep(Duration::from_millis(500));
    };
    eprintln!("API mode saw finalized height {fin} after {:?}", start.elapsed());
    // The feed covers every finalized height from its start up to what it
    // has written (its writer runs behind the driver by a message).
    std::thread::sleep(Duration::from_secs(1));
    let (_, s) = get(addr, "/v1/status");
    let ranges = s["data"]["feed"].as_array().unwrap().clone();
    assert!(!ranges.is_empty(), "the feed holds finalized heights: {s}");
    let first = ranges[0][0].as_u64().unwrap();
    let (code, page) = get(addr, &format!("/v1/feed?from={first}"));
    assert_eq!(code, 200, "{page}");
    assert!(page["data"]["through"].as_u64().unwrap() >= first);
    // A proof at the finalized block: a StateProof bound to its root.
    let meta = "0x0001";
    let (code, p) = get(addr, &format!("/v1/proof/{meta}"));
    assert_eq!(code, 200, "{p}");
    let root = chain_tx::hash::unhex32(p["read"]["root"].as_str().unwrap()).unwrap();
    let bytes =
        chain_tx::hash::unhex(p["data"]["stateProof"].as_str().expect("a StateProof: the block was held")).unwrap();
    let sp = StateProof::decode(&bytes).unwrap();
    sp.verify(&root).expect("the StateProof verifies against the finalized block's root");
    assert_eq!(p["data"]["stateProofBlockRoot"], p["read"]["root"]);
    // Head reads are at the head, at or above the finalized height.
    let (_, h) = get(addr, "/v1/membership?at=head");
    assert!(h["read"]["height"].as_u64().unwrap() >= fin);
    // The relays' reads (waves API): the chain's tag, and a finalized
    // block's time by its height, as the status stamps it.
    let (_, s) = get(addr, "/v1/status");
    let tag = s["data"]["chainTag"].as_str().expect("the chain tag once the anchor is read").to_string();
    assert!(tag.len() == 16 && tag.bytes().all(|b| b.is_ascii_hexdigit()), "{tag}");
    let f = s["data"]["finalized"]["height"].as_u64().unwrap();
    let (code, b) = get(addr, &format!("/v1/blocks/{f}"));
    assert_eq!(code, 200, "{b}");
    assert_eq!(
        (b["data"]["time"].clone(), b["data"]["slot"].clone(), b["data"]["root"].clone()),
        (
            s["data"]["finalized"]["time"].clone(),
            s["data"]["finalized"]["slot"].clone(),
            s["data"]["finalized"]["root"].clone()
        ),
        "the finalized block's own root"
    );
    assert_eq!(get(addr, &format!("/v1/blocks/{}", f + 1_000)).0, 404);
    // Rule version 7's routes answer on a chain without it: no wave, no
    // waves import.
    let (code, w) = get(addr, "/v1/waves");
    assert_eq!((code, w["data"].clone()), (200, serde_json::json!([])), "{w}");
    assert_eq!(get(addr, "/v1/waves/import").1["data"]["started"], false);
    // Node 0 stopped: its network first, then its chain, whose drop joins
    // the driver, so finality can't move after the mark. API mode's hub
    // keeps its last views; once its feed's writer is done (its ranges
    // steady), its status and its feed are the mark, as it served it.
    let mut nodes = nodes;
    let n0 = nodes.remove(0);
    n0.net.shutdown();
    let chain_rig::TestNode { net, chain, bridge, dir, api, .. } = n0;
    drop(chain);
    let api = api.expect("API mode on node 0");
    let (mut live, mut since) = (get(addr, "/v1/status").1, Instant::now());
    let deadline = Instant::now() + Duration::from_secs(60);
    while since.elapsed() < Duration::from_secs(3) {
        assert!(Instant::now() < deadline, "node 0's feed never settled after its stop: {live}");
        std::thread::sleep(Duration::from_millis(250));
        let (_, now) = get(addr, "/v1/status");
        if now["data"]["feed"] != live["data"]["feed"] || now["data"]["finalized"] != live["data"]["finalized"] {
            (live, since) = (now, Instant::now());
        }
    }
    let (code, live_page) = get(addr, &format!("/v1/feed?from={first}"));
    assert_eq!(code, 200, "{live_page}");
    drop(api);
    drop(bridge);
    drop(net);
    // Its data dir served frozen, once its store is let go.
    let data = DataDir::new(&dir);
    let parent = std::env::temp_dir().join(format!("chain-four-frozen-{}", std::process::id()));
    std::fs::create_dir_all(&parent).unwrap();
    let network = NetworkParams::devnet(DEVNET).unwrap();
    let halt = std::sync::atomic::AtomicBool::new(false);
    let room = |_: &std::path::Path| -> Option<u64> { None };
    let say = |_: &str| {};
    let started = Instant::now();
    let served = loop {
        let setup = node::chain_engine::frozen::Setup {
            network: &network,
            data: &data,
            parent: &parent,
            listen: "127.0.0.1:0".parse().unwrap(),
            free_bytes: &room,
            stop: &halt,
            say: &say,
            bls: None,
        };
        match node::chain_engine::frozen::serve(setup) {
            Ok(s) => break s,
            Err(e) if e.contains("is running") && started.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(250));
            }
            Err(e) => panic!("node 0's data dir served frozen: {e}"),
        }
    };
    let (code, f) = get(served.server.addr(), "/v1/status");
    assert_eq!(code, 200, "{f}");
    let (fd, ld) = (&f["data"], &live["data"]);
    assert!(fd["snapshot"]["height"].as_u64().unwrap() >= 4, "above height 0: {fd}");
    assert_eq!(fd["snapshot"]["height"], ld["finalized"]["height"], "the block node 0 stopped at");
    assert_eq!(fd["snapshot"]["root"], ld["finalized"]["root"]);
    assert_eq!((fd["feed"].clone(), fd["membershipDays"].clone()), (ld["feed"].clone(), ld["membershipDays"].clone()));
    // The same feed page as node 0 served at the mark: its blocks and its
    // `through`.
    let (code, page) = get(served.server.addr(), &format!("/v1/feed?from={first}"));
    assert_eq!(code, 200, "{page}");
    assert_eq!(
        (page["data"]["through"].clone(), page["data"]["blocks"].clone(), page["next"].clone()),
        (live_page["data"]["through"].clone(), live_page["data"]["blocks"].clone(), live_page["next"].clone()),
        "the feed as node 0 served it"
    );
    drop(served);
    let _ = std::fs::remove_dir_all(&parent);
    let _ = std::fs::remove_dir_all(&dir);
    stop(nodes);
}
