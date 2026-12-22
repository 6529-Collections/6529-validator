//! API mode on a node's chain run, as the validator starts it: set before
//! `begin`, its taps go on the driver's ports at the open, and its
//! listener answers from the engine's views once the engine runs. A run
//! whose keystore holds a validator key refuses it off a devnet.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_block::testing::{self, Keyed, NID};
use chain_tx::schedule::encode_schedule_file;
use common::*;
use node::chain_engine::run::{self, devnet_genesis_dir, ChainRun, ChainSetup};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::config::KeysSection;
use node_api::{Clock, DataDir, ManualClock};

/// A devnet data folder whose chain genesis is the test chain's.
fn chain_data(tag: &str) -> DataDir {
    let root: PathBuf = temp_root(&format!("{tag}-api-mode"));
    let data = DataDir::new(root);
    let dir = devnet_genesis_dir(&data);
    std::fs::create_dir_all(&dir).unwrap();
    let hex: String = NID.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.join("network-id"), format!("0x{hex}\n")).unwrap();
    std::fs::write(dir.join("roster"), testing::roster_file_in(&devnet().registry_domain)).unwrap();
    let sched = testing::sched(vec![]);
    std::fs::write(dir.join("schedule"), encode_schedule_file(&sched.entries()[..1]).unwrap()).unwrap();
    data
}

fn open(data: &DataDir, has_keys: bool) -> Arc<ChainRun> {
    let net = devnet();
    let signer = Arc::new(KeystoreSigner::open(data, &KeysSection::default(), &net).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(1_794_096_000));
    Arc::new(run::open(ChainSetup {
        network: net,
        data: data.clone(),
        clock,
        facts: NodeFacts { registry_domain: [3; 32], has_keys },
        signer,
        net: None,
        outlets: None,
        sync: None,
        on_thread: None,
        on_running: None,
        bls: Some(Arc::new(Keyed)),
        before_open: None,
        releases: None,
        devnet: None,
        checkpoint: None,
    }))
}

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
fn api_mode_answers_from_the_engine_once_it_runs_and_never_beside_a_key() {
    let data = chain_data("runs");
    let run = open(&data, false);
    let mode =
        run.api_mode(&data, "127.0.0.1:0".parse().unwrap(), false, Vec::new()).expect("API mode on a keyless node");
    let addr = mode.server.addr();
    // Before the engine: the listener answers, with nothing to read yet,
    // and its status is 503 for the load balancer.
    let (code, s) = get(addr, "/v1/status");
    assert_eq!((code, s["data"]["ready"].clone()), (503, serde_json::json!(false)));
    assert_eq!(get(addr, "/v1/identities").0, 503);
    run.begin();
    let until = Instant::now() + Duration::from_secs(60);
    let mut ready = serde_json::Value::Null;
    while Instant::now() < until {
        if matches!(run.chain(), ChainOnNode::Running { .. }) {
            // The views are there once a pass published them (ready also
            // needs a recent head, which this test's fixed clock may not
            // give).
            let (_, s) = get(addr, "/v1/status");
            if !s["data"]["head"].is_null() {
                ready = s;
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!ready["data"]["head"].is_null(), "the read tap published the engine's views");
    assert_eq!(ready["data"]["finalized"]["height"], 0);
    let (status, ids) = get(addr, "/v1/identities");
    assert_eq!((status, ids["data"].clone()), (200, serde_json::json!([])));
    assert!(data.root().join("chain").join("api").join("feed.log").exists());
    drop(mode);
    drop(run);
    // A run whose keystore holds a validator key refuses it, but on a
    // devnet.
    let keyed = chain_data("keyed");
    let run = open(&keyed, true);
    let refused = run.api_mode(&keyed, "127.0.0.1:0".parse().unwrap(), false, Vec::new());
    assert!(refused.as_ref().is_err_and(|e| e.contains("no validator key")), "{:?}", refused.as_ref().err());
    assert!(
        run.api_mode(&keyed, "127.0.0.1:0".parse().unwrap(), true, Vec::new()).is_ok(),
        "a devnet's validator may run it"
    );
}

/// Without API mode, the node's own hub answers the local API's identity
/// routes (`/api/v1/chain/id/`): the read tap fills it once the engine
/// runs, beside a validator key, with no listener and no files.
#[test]
fn the_local_identity_routes_answer_from_the_engine_without_api_mode() {
    use node_api::chain::ChainApi;
    let data = chain_data("local-id");
    let run = open(&data, true);
    let api = run.api(Arc::new(|| 0), Arc::new(|| None));
    let ask = |route: &str| {
        let a = api.identity_route("GET", route, &[], b"");
        (a.status, serde_json::from_slice::<serde_json::Value>(&a.body).unwrap_or(serde_json::Value::Null))
    };
    assert_eq!(ask("identities").0, 503, "nothing read before the engine runs");
    run.begin();
    let until = Instant::now() + Duration::from_secs(60);
    let mut status = (0, serde_json::Value::Null);
    while Instant::now() < until {
        // The views are there once a pass published them (ready also needs
        // a recent head, which this test's fixed clock may not give).
        status = ask("status");
        if !status.1["data"]["head"].is_null() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!status.1["data"]["head"].is_null(), "the read tap filled the node's own hub");
    let (code, ids) = ask("identities");
    assert_eq!((code, ids["data"].clone()), (200, serde_json::json!([])));
    let (code, m) = ask("membership");
    assert_eq!((code, m["data"]["daysSaved"].clone()), (200, serde_json::json!([])));
    assert_eq!(ask("ops").0, 200);
    assert!(!data.root().join("chain").join("api").exists(), "the node's own hub writes no file");
}
