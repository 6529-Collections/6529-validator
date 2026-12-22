//! The chain's authorization route for a wallet the genesis left out of
//! the first roster (`ChainRun::api`'s `with_left_out`). From a devnet
//! genesis that carries a `left-out` file, a listed wallet with no
//! authorization on the chain reads state none with the file's reason and
//! TDH day; any other such wallet is not found. `GET
//! /api/v1/chain/authorization?wallet=` answers what `ChainApi::
//! authorization` gives: Ok is 200, NotFound 404 (node-ui's
//! chain_routes).

use std::sync::Arc;
use std::time::{Duration, Instant};

use chain_block::testing::{self, Keyed, NID};
use chain_node::genesis::{LeftOutFile, Reason, LEFT_OUT};
use chain_tx::schedule::encode_schedule_file;
use node::chain_engine::run::{self, devnet_genesis_dir, ChainSetup};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::KeystoreSigner;
use node_api::chain::{AuthorizationState, ChainApi, ChainApiError, LeftOut, LeftOutReason};
use node_api::config::KeysSection;
use node_api::{Clock, DataDir, ManualClock, NetworkParams};

/// The TDH day the test's left-out file counted.
const DAY: u32 = 20_739;

#[test]
fn a_wallet_the_genesis_left_out_reads_why_and_any_other_is_not_found() {
    let root = std::env::temp_dir().join(format!("node-chain-left-out-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let data = DataDir::new(root.clone());
    let dir = devnet_genesis_dir(&data);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("network-id"), format!("{}\n", chain_tx::hash::hex(&NID))).unwrap();
    // A devnet's roster is signed in its family's registry domain.
    let network = NetworkParams::devnet("chain-left-out").unwrap();
    std::fs::write(dir.join("roster"), testing::roster_file_in(&network.registry_domain)).unwrap();
    let sched = testing::sched(vec![]);
    std::fs::write(dir.join("schedule"), encode_schedule_file(&sched.entries()[..1]).unwrap()).unwrap();
    let (listed, other) = ([0x11; 20], [0x22; 20]);
    let file = LeftOutFile::new(DAY, vec![(listed, Reason::Tie)]).unwrap();
    std::fs::write(dir.join(LEFT_OUT), file.encode()).unwrap();

    let signer = Arc::new(KeystoreSigner::open(&data, &KeysSection::default(), &network).unwrap());
    let clock: Arc<dyn Clock> = Arc::new(ManualClock::at(1_794_096_000));
    let chain = Arc::new(run::open(ChainSetup {
        network,
        data,
        clock,
        facts: NodeFacts { registry_domain: [3; 32], has_keys: false },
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
    }));
    chain.begin();
    assert!(chain.wait_open(Duration::from_secs(60)), "the chain's open didn't end");
    match chain.chain() {
        ChainOnNode::Running { .. } => {}
        ChainOnNode::Off { detail, .. } | ChainOnNode::NoGenesis { detail } => {
            panic!("the chain isn't running: {detail}")
        }
        ChainOnNode::Opening { .. } => panic!("the chain is still opening"),
    }

    let api = chain.api(Arc::new(|| 1), Arc::new(|| None));
    let hex = |w: &[u8; 20]| chain_tx::hash::hex(w);
    // The route reads the engine's head, which its first pass publishes.
    let start = Instant::now();
    let view = loop {
        match api.authorization(&hex(&listed)) {
            Err(ChainApiError::Unavailable) if start.elapsed() < Duration::from_secs(30) => {
                std::thread::sleep(Duration::from_millis(50))
            }
            r => break r,
        }
    };
    let view = view.expect("a wallet the genesis left out is found (200)");
    assert_eq!(view.state, AuthorizationState::None);
    assert_eq!(view.left_out, Some(LeftOut { reason: LeftOutReason::Tie, tdh_day: DAY }));
    assert_eq!(
        api.authorization(&hex(&other)).map(|v| v.state),
        Err(ChainApiError::NotFound),
        "a wallet the file doesn't list is not found (404)"
    );

    drop(api);
    drop(chain);
    let _ = std::fs::remove_dir_all(&root);
}
