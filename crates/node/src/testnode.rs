//! A node for the lib's own tests: an idle data source, a compute that
//! never runs, a network with no peers, on a temporary data directory.
//! Nothing is ever computed or signed, so a pass is the driver's
//! bookkeeping alone: what a test of the core lock or the alerts needs.

use crate::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use keys::bls::SecretKey;
use node_api::ports::{
    AgreedImport, Compute, ComputeContext, ComputeOutcome, ConfirmError, DataError, DataSource, DataStatus,
    HistoryState, InboundValidator, NetEvent, NetStatus, Network, PeerRef, Prepared, SyncServer, TopicKind,
};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::types::WaitReason;
use node_api::{Config, DataDir, ManualClock, NetworkParams, PortError, B32};
use protocol::messages::NotSignedReason;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// The tests' time: 2026-11-08 00:00 UTC.
pub(crate) const NOW: u64 = 1_794_096_000;

/// A data source with nothing to give: no final block, no cycle input.
pub(crate) struct Idle;

impl DataSource for Idle {
    type Input = ();

    fn start(&self) -> Result<(), PortError> {
        Ok(())
    }
    fn poll(&self, _: u64) -> Result<DataStatus, PortError> {
        Ok(DataStatus::default())
    }
    fn cycle_input(&self, _: u32) -> Result<Prepared<()>, DataError> {
        Err(DataError::Waiting(WaitReason::WaitingSource, "the test's source gives nothing".into()))
    }
    fn block_is_canonical(&self, _: u64, _: &B32) -> Result<bool, PortError> {
        Ok(true)
    }
    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        Err(PortError::Unavailable("the test's source gives nothing".into()))
    }
    fn history_state(&self) -> HistoryState {
        HistoryState::Empty
    }
    fn import_agreed(&self, _: AgreedImport) -> Result<(), PortError> {
        Err(PortError::Refused("the test's source imports nothing".into()))
    }
    fn confirm_agreed(&self, _: u32, _: &B32) -> Result<(), ConfirmError> {
        Ok(())
    }
    fn status(&self) -> DataStatus {
        DataStatus::default()
    }
}

/// A compute that has no result, should the driver ever ask.
pub(crate) struct NoCompute;

impl Compute for NoCompute {
    type Input = ();

    fn compute(&self, _: &Prepared<()>, _: &ComputeContext) -> ComputeOutcome {
        ComputeOutcome::NoResult(NotSignedReason::InputInvalid, "the test's compute runs nothing".into())
    }
}

/// A network with no peers.
pub(crate) struct Alone;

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
        Vec::new()
    }
    fn next_event(&self, _: Duration) -> Option<NetEvent> {
        None
    }
    fn status(&self) -> NetStatus {
        NetStatus::default()
    }
    fn shutdown(&self) {}
}

/// The node and its signer. Its data directory is removed once the node
/// is gone (the fields drop in this order).
pub(crate) struct TestNode {
    pub(crate) node: Node<Idle, NoCompute>,
    pub(crate) signer: Arc<KeystoreSigner>,
    _remove: Remove,
}

/// Removes its folder on drop.
pub(crate) struct Remove(pub(crate) std::path::PathBuf);

impl Drop for Remove {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A fresh data directory of its own for `tag`.
pub(crate) fn data_dir(tag: &str) -> DataDir {
    static N: AtomicU64 = AtomicU64::new(0);
    let d = std::env::temp_dir().join(format!(
        "node-testnode-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    DataDir::new(d)
}

/// The devnet the tests' nodes run on.
pub(crate) fn network(tag: &str) -> NetworkParams {
    NetworkParams::devnet(&format!("testnode-{tag}")).unwrap()
}

impl TestNode {
    /// A node on `data` and `network` with the keys `secrets`, each with an
    /// empty signer record, not yet started.
    pub(crate) fn on(data: DataDir, network: NetworkParams, secrets: Vec<SecretKey>) -> TestNode {
        let signer = Arc::new(KeystoreSigner::in_memory(&data, &network, secrets).unwrap());
        let text = "network = \"devnet\"\nmode = \"rack\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n";
        let config = Config::parse(text).unwrap().validate().unwrap();
        let ports = Ports {
            clock: Arc::new(ManualClock::at(NOW)),
            store: Arc::new(FileStore::open(&data.store()).unwrap()),
            signer: signer.clone(),
            data: Idle,
            compute: NoCompute,
            network: Arc::new(Alone),
            comparator: None,
            chain_days: None,
        };
        let remove = Remove(data.root().to_path_buf());
        let params = NodeParams { network, config, data, devnet: None };
        TestNode { node: Node::new(params, ports).unwrap(), signer, _remove: remove }
    }

    /// [`TestNode::on`] a fresh data directory of its own.
    pub(crate) fn new(tag: &str, secrets: Vec<SecretKey>) -> TestNode {
        TestNode::on(data_dir(tag), network(tag), secrets)
    }
}
