//! The 6529 chain beside the daily path (ENGINE.md 1): its genesis checked
//! and its TDH days opened before the daily node, its hosts' side given to
//! the network before the network starts, its store, index and engine
//! opened on its own thread once the daily node and the network run
//! ([`OnNode::begin`], the node review's H1), and its routes mounted on
//! the page's server. Its `chain` and `chain-days` threads run below normal priority
//! (crate::priority). A chain that doesn't open, or stops later, leaves the
//! daily path as it is; it says why in the log, in the chain's routes
//! (`GET /api/v1/chain`) and in the CHAIN_OFF alert the node raises from
//! [`OnNode::stopped`] (`validator status`, the page).

use std::sync::Arc;

use chain_node::genesis::Genesis;
use node::chain_engine::run::{self, ChainRun, ChainSetup, DiskChain, Outlets};
use node::chain_engine::start::{ChainOnNode, NodeFacts};
use node::ChainStopped;
use node::KeystoreSigner;
use node_api::ports::Signer;
use node_api::Clock;
use node_net::chain::bridge::ChainNet;
use node_net::chain::ChainParams;
use node_net::P2pNetwork;
use p2p::VoteSchedule;

use crate::common::Loaded;

/// The chain as the validator holds it: the node's run of it, and the
/// network's bridge, whose peers are the chain's.
pub struct OnNode {
    pub run: Arc<ChainRun>,
    bridge: Arc<ChainNet<DiskChain>>,
}

impl OnNode {
    /// Why the chain stopped, for the node's CHAIN_OFF
    /// (`Node::set_chain_stop`).
    pub fn stopped(&self) -> ChainStopped {
        self.run.stopped_fn()
    }

    /// CHAIN_UNPLANNED's words, for the node to read each pass.
    pub fn unplanned(&self) -> node::ChainUnplanned {
        self.run.unplanned_fn()
    }

    /// The own chain turns' alerts, for the node to read each pass.
    pub fn turn_alerts(&self) -> node::ChainAlerts {
        self.run.turn_alerts_fn()
    }

    /// The TDH days under rule version 5, for the node to read each pass:
    /// their alerts, and whether the daily certificate is display only.
    pub fn tdh(&self) -> node::ChainTdh {
        self.run.tdh_fn()
    }

    /// Opens the store, the index and the engine on the chain's own
    /// thread. Call it after the daily node and the network start: however
    /// long a restart's replay takes, no daily vote waits for it. Call it
    /// after [`api`] too: the engine's first read then holds this
    /// computer's accounts (`ChainRun::set_own`).
    pub fn begin(&self) {
        self.run.begin();
    }
}

/// Whether this node reads the devnet knobs (chain-node's
/// `devnet_knobs`): a devnet's genesis, on a devnet network whose
/// NETWORK_ID is not mainnet's.
pub fn devnet_knobs_on(l: &Loaded) -> bool {
    l.genesis.is_some() && l.network.kind == node_api::NetworkKind::Devnet && !l.network.is_mainnet_id()
}

// The network opens once, possibly before activation. Prepare only the
// transport on a released first chain carrying the joint entry. This does
// not select a committee, authorize a sender or start a signing duty.
// The duty must check its selected branch and slot on every message.
fn released_topic(
    network: &node_api::NetworkParams,
    local_genesis: bool,
    chain: &[u8; 32],
    schedule: &chain_tx::schedule::Schedule,
) -> bool {
    !local_genesis
        && network.kind == node_api::NetworkKind::Mainnet
        && network.is_mainnet_id()
        && chain_node::genesis::chain_k(chain) == Some(1)
        && schedule.entries().iter().enumerate().any(|(i, entry)| {
            entry.rule_version == 19
                && schedule.rules(i).is_some_and(|r| r.network_id == *chain && r.joint_version() == 19 && r.joint_19())
        })
}

/// Checks this computer's chain's genesis and opens its TDH days, and gives
/// the network its tag and the bridge, which the driver's inboxes reach
/// once the engine runs. Call it before the network starts; the store and
/// the engine open at [`OnNode::begin`]. `updates` is the release check:
/// when the network follows blocks this release can't, the chain fetches
/// the list through it before it stops (P61 3.3, 8.7).
pub fn open(
    l: &Loaded,
    clock: Arc<dyn Clock>,
    signer: &Arc<KeystoreSigner>,
    net: &Arc<P2pNetwork>,
    updates: Arc<dyn node_api::ports::Updates>,
) -> OnNode {
    let facts = NodeFacts {
        // registryDomain is H("6529.RegistryDomain.v1", keccak256("6529-validator")),
        // with no chain ID in it: the daily grants serve every chain launch
        // (P61 2.7), so the daily network's is the chain's too.
        registry_domain: l.network.registry_domain,
        has_keys: signer.keys().is_ok_and(|k| !k.is_empty()),
    };
    let bridge = ChainNet::<DiskChain>::new();
    // A gossiped block's receipt reaches the driver on the protocol clock,
    // a devnet's scaled one among them.
    bridge.set_clock(clock.clone());
    // A devnet's knobs for its test harness (chain-node's devnet_knobs):
    // installed, and sync's lists requests behind the block-lists knob, on
    // a devnet's network only.
    let sync: Arc<dyn chain_node::sync::SyncNet> = if devnet_knobs_on(l) {
        chain_node::devnet_knobs::install(chain_node::devnet_knobs::knobs_dir(l.data.root()));
        Arc::new(chain_node::devnet_knobs::KnobbedSync(bridge.clone()))
    } else {
        bridge.clone()
    };
    let refused = bridge.clone();
    let vote_clock = clock.clone();
    let chain = run::open(ChainSetup {
        network: l.network.clone(),
        data: l.data.clone(),
        clock,
        facts,
        signer: signer.clone(),
        net: Some(bridge.port()),
        outlets: Some(Outlets { blocks: bridge.block_out(), votes: bridge.vote_out(), verdicts: bridge.vote_back() }),
        sync: Some(sync),
        on_thread: Some(Arc::new(crate::priority::below_normal)),
        on_running: Some({
            let bridge = bridge.clone();
            Box::new(move |inboxes| {
                bridge.attach(inboxes);
            })
        }),
        bls: None,
        before_open: None,
        // 8.7's first step: the release list fetched now, and whether it
        // names a release newer than this one (P61 3.3). With the holder's
        // release check off, the list it holds answers: nothing is fetched.
        releases: Some(Arc::new(move || {
            let held = updates.view();
            if held.check {
                updates.check_now().newer
            } else {
                held.newer
            }
        })),
        // A devnet's test identities weigh on its chain as on its daily
        // side.
        devnet: l.genesis.clone(),
        // A devnet's own chain checkpoint ([chain] checkpoint), in place of
        // the release's; off a devnet the chain takes the release's only.
        checkpoint: l.config.config.chain.checkpoint.clone(),
    });
    // GET /chain's `sync`: the requests from peers this node refused.
    chain.set_refused_count(Arc::new(move || refused.counts().refused));
    if let (Some(tag), Some(genesis)) = (chain.tag, &chain.genesis) {
        match vote_schedule(genesis, &*vote_clock) {
            Some(s) => bridge.set_vote_schedule(s),
            None => tracing::warn!("the chain's rules give no vote schedule; this node sends and takes no vote"),
        }
        let champion_keys = (devnet_knobs_on(l) && l.genesis.as_ref().is_some_and(|g| g.champion_keys.is_some()))
            || released_topic(&l.network, l.genesis.is_some(), genesis.network_id(), &genesis.schedule);
        net.set_chain(ChainParams { tag, sink: bridge.clone(), champion_keys });
    }
    match chain.chain() {
        ChainOnNode::Opening { genesis } => {
            tracing::info!(tag = %genesis.tag_hex(), "the 6529 chain opens once the daily path runs")
        }
        ChainOnNode::Running { genesis, .. } => {
            tracing::info!(tag = %genesis.tag_hex(), "the 6529 chain's engine is running")
        }
        ChainOnNode::NoGenesis { detail } => tracing::info!("the 6529 chain isn't open: {detail}"),
        ChainOnNode::Off { detail, .. } => tracing::warn!("the 6529 chain is off: {detail}"),
    }
    OnNode { run: Arc::new(chain), bridge }
}

/// The vote protocol's values from the genesis rules (entry 0) on the
/// system clock ([`node_net::chain::bridge::vote_schedule`]). A later
/// schedule entry that changes the slot's times would need these from the
/// rules in force; rule versions 2 and 3 change none.
fn vote_schedule(genesis: &Genesis, clock: &dyn Clock) -> Option<VoteSchedule> {
    let rules = genesis.schedule.rules(0)?;
    node_net::chain::bridge::vote_schedule(rules, genesis.activation_ms(), genesis.anchor.roster.entries.len(), clock)
}

/// The chain's routes for the page's server. Its peers are the chain's,
/// those the bridge's hosts have a chain connection to, not every peer: a
/// node whose peers all run older releases has no chain peer
/// (`no_peers`). `GET /chain/me` shows the daily grant's account, the
/// wallet this computer's keys are registered with, for a key no chain
/// authorization names yet.
///
/// The awards routes' accounts are this computer's, from the node's keys
/// and the grants that list them (`chain_engine::own`), taken at each of
/// the engine's passes. Call it before [`OnNode::begin`]: a pass before it
/// reads no account, and the awards answer 404 until the next one.
///
/// The document routes (`/api/v1/chain/id/docs/`) keep the holder's
/// documents in `data`'s `docs/` (node-api's `DocStore`). A folder that
/// can't be opened leaves them answering 404, with a warn line; the rest
/// of the chain's routes are as they were. With `content` ([`content`]), a
/// document read that names its identity reads the document the chain
/// names from IPFS, and the picture route serves its pictures.
pub fn api(
    chain: &OnNode,
    status: Arc<dyn node_api::ports::StatusApi>,
    data: &node_api::DataDir,
    content: Option<Arc<node_api::content::Content>>,
) -> Arc<dyn node_api::chain::ChainApi> {
    let daily = status.clone();
    chain.run.set_own(Arc::new(move || node::chain_engine::own::accounts(&daily.keys())));
    let bridge = chain.bridge.clone();
    let grant = Arc::new(move || {
        let account = status.status().account?;
        keys::Address::parse(&account.address).ok().map(|a| a.0)
    });
    let api = chain.run.api(Arc::new(move || bridge.peers().len()), grant);
    let api = match content {
        Some(c) => api.with_content(c),
        None => api,
    };
    match node_api::docs::DocStore::open(data.docs()) {
        Ok(store) => {
            // The sweep deletes the words no detail on the chain uses any
            // more, a day after: at the start, then every hour.
            let api = Arc::new(api.with_docs(Arc::new(store)));
            let said = Arc::new(|n: usize| {
                tracing::info!("the document sweep deleted {n} documents no detail on the chain uses any more");
            });
            if let Err(e) = api.spawn_docs_sweep(said) {
                tracing::warn!("the document sweep didn't start, so old documents stay until it does: {e}");
            }
            api
        }
        Err(e) => {
            tracing::warn!("the document store in docs/ didn't open, so this computer keeps no documents: {e}");
            Arc::new(api)
        }
    }
}

/// Whether the picture map's entries are used: pictures copied from
/// 6529.io and refreshed documents. Off in this release: the map is neither
/// fetched nor read, and the page shows the documents the chain names,
/// their text, colours and pictures, subject to the configured block list.
pub const MAP_COPIES: bool = false;

/// The block list and the picture map the release check delivers, in
/// `<data>/content/`.
pub fn content_dir(data: &node_api::DataDir) -> std::path::PathBuf {
    data.root().join("content")
}

/// Identities' documents and pictures from IPFS (`[content]`,
/// [`node_api::content`]): the cache in `<data>/docs/ipfs/`, the gateways,
/// `fetch` (the node's route policy, so through Tor when `tor.fetches` is
/// on), and the block list and picture map in [`content_dir`], read now
/// and every ten minutes by a thread of its own. With `updates` (the
/// release check) and fetching on, another thread fetches the files the
/// newest release list points to ([`node_api::content::Content::follow`]).
/// `None` when the cache can't open or the thread can't start, which the
/// log says: the page then shows what the node's own store holds.
pub fn content(
    chain: &OnNode,
    l: &Loaded,
    fetch: Option<node_api::content::Fetch>,
    updates: Option<Arc<dyn node_api::ports::Updates>>,
) -> Option<Arc<node_api::content::Content>> {
    use node_api::config::BlockListChoice;
    use node_api::content::{Cache, Content, Files, CACHE_BYTES};
    let c = &l.config.config.content;
    let cache = match Cache::open(l.data.docs().join("ipfs"), CACHE_BYTES) {
        Ok(cache) => cache,
        Err(e) => {
            tracing::warn!(
                "the IPFS cache in docs/ipfs/ didn't open, so this computer fetches no identity's details: {e}"
            );
            return None;
        }
    };
    let dir = content_dir(&l.data);
    let (block_list, block_list_is_6529) = match c.block_list_choice() {
        BlockListChoice::Of6529 => (Some(dir.join("block-list")), true),
        BlockListChoice::Off => (None, false),
        BlockListChoice::File(p) => (Some(if p.is_absolute() { p } else { l.data.root().join(p) }), false),
    };
    let network_id = chain.run.chain().genesis().map(|g| *g.network_id()).unwrap_or_default();
    let files = Files {
        block_list,
        block_list_is_6529,
        pictures: Some(dir.join("pictures")),
        network_id,
        refreshed: c.refreshed,
        copies: MAP_COPIES,
    };
    let fetch = fetch.filter(|_| c.enabled);
    let follows = fetch.is_some();
    let mut content = Content::new(cache, c.gateways_or_default(), fetch, files);
    if let Some(u) = updates.filter(|_| follows) {
        content = content.with_pointers(Box::new(move || u.content()));
    }
    let content = Arc::new(content);
    match content.spawn() {
        Ok(()) => Some(content),
        Err(e) => {
            // a thread that did start ends
            content.stop();
            tracing::warn!("the IPFS fetch didn't start, so this computer fetches no identity's details: {e}");
            None
        }
    }
}

/// API mode (`[chain.api] enabled`), the chain's public read-and-submit
/// API for the gateway, on its own listener: `None` when the config leaves
/// it off, or when it can't start (a validator key on this node, the
/// listener's address taken), which the log says. A devnet's validator
/// runs it beside its key only with `[chain.api] devnet_beside_keys`. Call
/// it before
/// [`OnNode::begin`], and hold what it gives for the run.
pub fn api_mode(chain: &OnNode, l: &Loaded) -> Option<node::chain_engine::run::ApiMode> {
    let api = l.config.config.chain.api.as_ref().filter(|a| a.enabled)?;
    // Beside a validator key only with a devnet's own switch on a devnet
    // network (config.toml refuses the switch on any other); anywhere else
    // a node with a key refuses it.
    let devnet = matches!(l.network.kind, node_api::NetworkKind::Devnet) && !l.network.is_mainnet_id();
    let beside_keys = devnet && api.devnet_beside_keys;
    let started = api
        .listen_addr()
        .and_then(|listen| chain.run.api_mode(&l.data, listen, beside_keys, api.trusted_proxy_addrs()?));
    match started {
        Ok(m) => Some(m),
        Err(e) => {
            tracing::warn!("API mode is off: {e}");
            None
        }
    }
}

#[cfg(test)]
mod champion_topic_tests {
    use super::released_topic;
    use chain_tx::{
        ids::NETWORK_ID_CHAIN_1 as FIRST,
        schedule::{decode_schedule_file, rule_entry, Schedule},
    };
    use node_api::{NetworkKind, NetworkParams};

    #[test]
    fn released_transport_requires_the_first_chain_and_joint_schedule() {
        let mut rows = decode_schedule_file(chain_node::release_schedule::CARRIED).unwrap();
        rows.truncate(18);
        let before = Schedule::new(rows.clone(), FIRST);
        let day = rows.last().unwrap().activation_time_ms / 86_400_000 + 3;
        rows.push(rule_entry(&before, 19, Some(day.try_into().unwrap())).unwrap());
        let scheduled = Schedule::new(rows, FIRST);
        for network in [NetworkParams::mainnet(), NetworkParams::mainnet_2()] {
            assert!(!released_topic(&network, false, &FIRST, &before));
            assert!(released_topic(&network, false, &FIRST, &scheduled));
            assert!(!released_topic(&network, true, &FIRST, &scheduled));
            assert!(!released_topic(&network, false, &network.network_id, &scheduled));
            let mut other = network;
            other.kind = NetworkKind::Devnet;
            assert!(!released_topic(&other, false, &FIRST, &scheduled));
            other.kind = NetworkKind::Mainnet;
            other.network_id = [0; 32];
            assert!(!released_topic(&other, false, &FIRST, &scheduled));
        }
    }
}
