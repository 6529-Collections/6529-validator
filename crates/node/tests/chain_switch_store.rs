//! The move to the next chain in one process (the validator's
//! `run_chains`): chain 1's run ends and chain 2's starts at once on the
//! same data folder, with a data source of its own over the same store of
//! Ethereum data. Threads of chain 1's run can hold its node a while
//! longer (a worker with a poll in hand, the status watchers), so chain 1's
//! data source lets go of the store when the run ends, and chain 2 opens
//! it. Live, without this, every validator stopped at the switch: "the
//! store is open in another process".

use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::config::{Config, HistoryChoice, Mode, CONFIG_FORMAT};
use node_api::ports::{DataSource, InboundValidator, NetEvent, NetStatus, Network, PeerRef, SyncServer, TopicKind};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::{Clock, DataDir, ManualClock, NetworkParams, PortError};
use node_compute::{DualCompute, EthParams, EthSource};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

struct Offline;

impl eth::Transport for Offline {
    fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        Err("offline".into())
    }
    fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
        Err("offline".into())
    }
}

/// A network with no peers.
struct Alone;

impl Network for Alone {
    fn start(&self, _: Arc<dyn InboundValidator>, _: Arc<dyn SyncServer>) -> Result<(), PortError> {
        Ok(())
    }
    fn publish(&self, _: TopicKind, _: Vec<u8>) -> Result<(), PortError> {
        Ok(())
    }
    fn request(&self, _: &PeerRef, _: &SyncRequest, _: Duration) -> Result<SyncAnswer, PortError> {
        Err(PortError::Unavailable("no peers".into()))
    }
    fn peers(&self) -> Vec<PeerRef> {
        vec![]
    }
    fn next_event(&self, _: Duration) -> Option<NetEvent> {
        None
    }
    fn status(&self) -> NetStatus {
        NetStatus::default()
    }
    fn shutdown(&self) {}
}

fn config() -> Config {
    let mut c = Config::defaults(Mode::Rack);
    c.format = CONFIG_FORMAT;
    c.tor.enabled = Some(false);
    c.ethereum.history.mode = HistoryChoice::Full;
    c
}

/// A node on `data` over a real `EthSource` (its store in `data/eth/store`).
fn node(data: &DataDir) -> Node<EthSource, DualCompute> {
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(20_765 * 86_400 + 2));
    let source = EthSource::new(EthParams {
        config: config().validate().unwrap(),
        data: data.clone(),
        clock: clock.clone(),
        transport: Arc::new(Offline),
    })
    .with_history_pin(None);
    let ports = Ports {
        clock,
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::in_memory(data, &NetworkParams::mainnet(), vec![]).unwrap()),
        data: source,
        compute: DualCompute,
        network: Arc::new(Alone),
        comparator: None,
        chain_days: None,
    };
    let params = NodeParams {
        network: NetworkParams::mainnet(),
        config: config().validate().unwrap(),
        data: data.clone(),
        devnet: None,
    };
    Node::new(params, ports).unwrap()
}

#[test]
fn the_next_chain_opens_the_store_the_chain_before_held() {
    let dir = std::env::temp_dir().join(format!("node-chain-switch-store-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let data = DataDir::new(&dir);
    let first = node(&data);
    first.start_data().unwrap();
    assert!(first.ports().data.store_ready(), "{:?}", first.ports().data.trouble());
    // The run on chain 1 ends at the switch.
    first.run(&AtomicBool::new(true)).unwrap();
    // What its threads still hold for a while: the node's state, through
    // the status they watch.
    let held = first.status_api();
    first.close_data().unwrap();
    drop(first);
    let second = node(&data);
    second.start_data().unwrap();
    assert!(second.ports().data.store_ready(), "chain 2 opens the store: {:?}", second.ports().data.trouble());
    assert_eq!(second.ports().data.trouble(), None);
    drop(held);
    drop(second);
    let _ = std::fs::remove_dir_all(&dir);
}
