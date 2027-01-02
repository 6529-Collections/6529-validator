//! The chain as the validator runs it: where its genesis comes from, its
//! folder, and everything the engine is started with (ENGINE.md 1, 9).
//!
//! - **Genesis.** A release build takes the files compiled into it
//!   (`chain_node::genesis::release`); this release has none, so the chain
//!   isn't open and nothing starts. A devnet takes the folder `validator
//!   devnet init --chain` wrote, `<data>/chain/genesis/`; a devnet made
//!   without it has no chain.
//! - **Folder.** `<data>/chain/<tag>/` for the chain tagged by its
//!   genesis: the store, `days/` (this node's TDH days, C1's
//!   [`OwnDays`]), `index/` (the API's index, rebuilt from the store
//!   when damaged) and `mempool/own.log` (this node's own transactions,
//!   set aside and begun again when damaged).
//! - **Ports.** The network's (the bridge the validator gives, which takes
//!   the driver's inboxes after the start), the mempool's shell, and the
//!   API's index and read. The duties, the votes and sync join as they
//!   land.
//!
//! **Order (the node review's H1).** [`open`] runs on the validator's start
//! before the daily node: it checks the genesis and opens `days/` and the
//! TDH feed the daily node is given, nothing else. The store, the index and
//! the engine (a restart's replay of every block above the finalized one,
//! an index rebuild) open on the chain's own thread, `chain-open`, which
//! [`ChainRun::begin`] starts once the daily node and the network run.
//! Until it ends the chain is [`ChainOnNode::Opening`]: catching up,
//! signing nothing, and the bridge answers Ignore and refuses requests. So
//! however long the open takes, the daily vote doesn't wait for it.
//!
//! [`ChainRun::info`] is what `GET /chain` and `validator status` take from
//! the node; [`ChainRun::api`] mounts the chain's routes.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

use chain_api::authorization::left_out_reason;
pub use chain_api::evidence::{check_state, checked_roster};
use chain_api::{AskFn, ChainInfo, EngineChainApi, LeftOutFn, Mine, MineFn, OwnAllFn, OwnFn, SubmitFn};
use chain_exec::consensus::Bls;
use chain_exec::tdh::TdhLeaf;
use chain_exec::typed::Meta;
use chain_node::bls::KeysBls;
use chain_node::bls::KeysSigSum;
use chain_node::driver::attest::{AttestView, Attester};
use chain_node::driver::clock::Time;
use chain_node::driver::duties::{Duties, Shared};
use chain_node::driver::eth_attest::{Differs, EthAttester, EthReading, ReadingSlot};
use chain_node::driver::joiner::{Joiner, Picks};
use chain_node::driver::planner::Planner;
use chain_node::driver::ports::{Command, IndexPort, NetPort, Now, ReadPort};
use chain_node::driver::ports::{Cx, SyncPort, VotePort};
use chain_node::driver::proposer::{Proposer, Publish, StoreInbox, StoreRefusal};
use chain_node::driver::start_floor::{EngineWitness, FloorView, StartFloor, Wait};
use chain_node::driver::vote_port::{SharedSums, VoteShell};
use chain_node::driver::vote_shell::{Sums, VoteHost};
use chain_node::driver::voter::{VoteOut, Voter};
use chain_node::driver::Choice;
use chain_node::driver::{Caps, Driver, Inboxes, Peer, Ports, Pushed};
use chain_node::engine::daily::days::OwnDays;
use chain_node::engine::{EngineError, NodeBls};
use chain_node::genesis::{self, Found, Genesis};
use chain_node::keyring::{duty_signer, ring_keys, ring_retired, KeyRing, NoKeys, Reconcile};
use chain_node::read::ports::{self as read_ports, Reads};
use chain_node::read::OwnAccount;
use chain_node::shell::own_log::{self, OwnLogError};
use chain_node::shell::port::ShellPort;
use chain_node::shell::run::Shell;
use chain_node::sm::forkchoice::Release as FcRelease;
use chain_node::sm::mempool::{Cfg, Rules as MempoolRules};
use chain_node::sm::sync::Release as SyncRelease;
use chain_node::store::disk::DiskStore;
use chain_node::store::index::backfill::{backfill_after_open_at, Budget};
use chain_node::store::index::rebuild::{rebuild, refill_after_open_at, OpenSaid};
use chain_node::store::index::{Index, IndexError};
use chain_node::store::StoreError;
use chain_node::sync::{Cfg as SyncCfg, Releases, SyncNet, SyncShell};
use chain_tx::rules::DAY_MS;
use chain_tx::schedule::Schedule;
use node_api::chain::{CatchUp, ChainReason, ChainState, LeftOut};
use node_api::chain_off::{ChainStop, Fix};
use node_api::release::ChainCheckpoint;
use node_api::{Clock, DataDir, NetworkKind, NetworkParams};

use super::keys::ChainKeys;
use super::start::{
    start, stop_of_snapshot, ChainOnNode, ChainStart, NodeChain, NodeFacts, NodeTime, OnThread, StartError, Started,
};
use crate::chain_days::Feed;
use crate::KeystoreSigner;

/// The engine on its disk store.
pub type DiskChain = NodeChain<DiskStore>;

/// The file in the chain's folder that keeps 8.7's stop across a restart
/// (`SyncShell::with_kept_stop`).
pub const FOLLOW_STOP: &str = "follow-stop";

/// How long a TDH derivation waits for the engine's lists of the day
/// before: an API command, run at the driver's next pass.
const PREV_LISTS_WAIT: Duration = Duration::from_secs(10);

/// What the validator gives the chain.
/// API mode running ([`ChainRun::api_mode`]): dropping it stops the
/// listener; the taps run with the engine.
pub struct ApiMode {
    pub hub: Arc<chain_api::api_mode::Hub>,
    pub server: chain_api::api_mode::Server,
}

pub struct ChainSetup {
    pub network: NetworkParams,
    pub data: DataDir,
    pub clock: Arc<dyn Clock>,
    pub facts: NodeFacts,
    /// This computer's keystore: the chain's key ring opens each key's
    /// chain signer under the chain's own NETWORK_ID.
    pub signer: Arc<KeystoreSigner>,
    /// The network's side of the driver: the bridge's port.
    pub net: Option<Box<dyn NetPort>>,
    /// Run first on the `chain` and `chain-days` threads: the validator
    /// lowers their priority below the daily path's with it (ENGINE.md 1).
    pub on_thread: Option<OnThread>,
    /// The proposer's block outlet and the voter's piece outlet: the
    /// network bridge's. Without one, that duty doesn't run.
    pub outlets: Option<Outlets>,
    /// Sync's network: the bridge's. Without it the node follows only
    /// what gossip brings.
    pub sync: Option<Arc<dyn SyncNet>>,
    /// Given the driver's inboxes once the engine runs: the network's
    /// bridge attaches with it. Until then it answers Ignore and refuses
    /// requests.
    pub on_running: Option<OnRunning>,
    /// The BLS the genesis and the engine check with: `None`, keys' own
    /// (`KeysBls`). A test gives the test chain's.
    pub bls: Option<Arc<dyn NodeBls + Send + Sync>>,
    /// Run before each of the open's steps ([`OpenStep`]): `None` in a
    /// release. A test holds the open at a step with it, as a long replay
    /// or an index rebuild would; it runs on whichever thread opens the
    /// store, which is `chain-open`.
    pub before_open: Option<BeforeStep>,
    /// A devnet's genesis: its test identities give the chain's TDH days
    /// their wallet list (`chain_node::engine::daily::derive::DevnetTdh`),
    /// so test wallets weigh on the chain what they weigh on the daily
    /// side. `None` off a devnet; ignored on any network but a devnet.
    pub devnet: Option<node_api::DevnetGenesis>,
    /// 8.7's first step (P61 3.3): fetches the newest release list and
    /// says whether it names a newer release, so a stop says an update is
    /// coming. `None`: the stop says the release may need one.
    pub releases: Option<Releases>,
    /// A devnet's own chain checkpoint (`[chain] checkpoint`), in place of
    /// the release's (`chain_checkpoint_of`); ignored off a devnet.
    pub checkpoint: Option<String>,
}

/// The open's steps on `chain-open`. A dropped run's open stops before the
/// next one, so the drop waits for the step under way at most.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenStep {
    /// The store: its files, its lock, and a restart's replay.
    Store,
    /// The API's index, or its rebuild from the store.
    Index,
    /// The engine's start.
    Start,
}

/// [`ChainSetup::before_open`]: run with each step before it.
pub type BeforeStep = Arc<dyn Fn(OpenStep) + Send + Sync>;

/// What the network's bridge is given once the engine runs.
pub type OnRunning = Box<dyn FnOnce(Arc<Inboxes<DiskChain>>) + Send>;

/// This computer's accounts on the chain as they stand now
/// ([`ChainRun::set_own`]).
pub type OwnSource = Arc<dyn Fn() -> Vec<OwnAccount> + Send + Sync>;

/// The daily grants this computer's keys sign under on the daily node's
/// newest roster ([`ChainRun::set_join_grants`]): what the chain's joiner
/// sends under rule version 2's join rules.
pub type JoinSource = Arc<dyn Fn() -> Vec<protocol::messages::Grant> + Send + Sync>;

/// The prove route's Ethereum source and its settings
/// ([`ChainRun::set_eth_proofs`]).
type EthProve = chain_api::eth_prove::ProveHandles;

/// Whether the newest verified release list leaves the chain's backup duty
/// on ([`ChainRun::set_backup_duty`], P61 8.2): `backup_duty` in
/// `docs/releases-feed.md`.
pub type BackupSource = Arc<dyn Fn() -> bool + Send + Sync>;

/// The rule starts the newest verified release list held gives this chain,
/// and whether it names a newer release ([`ChainRun::set_rule_starts`]):
/// `rule_starts` in `docs/releases-feed.md`, `chain_node::sync::rules`.
pub type RuleStartsSource = chain_node::sync::rules::RuleStarts;

/// The devnet knob that holds each own proposer block back from the
/// network this many ms after it is signed (`Proposer::with_publish_delay`),
/// read only on a devnet's network: a backup can then be seen to fill a
/// late slot (the backup's devnet scenario G3).
pub const DEVNET_BLOCK_DELAY_MS: &str = "DEVNET_BLOCK_DELAY_MS";

/// Where the duties' own blocks and vote pieces go, and the vote
/// shell's verdicts on the network's pieces.
pub struct Outlets {
    pub blocks: Box<dyn Publish>,
    pub votes: Box<dyn VoteOut>,
    pub verdicts: Box<dyn VoteHost>,
}

/// The chain on this computer, as the validator holds it.
pub struct ChainRun {
    /// The chain as status reads it: opening, then running or off. The
    /// `chain-open` thread sets it once.
    state: Arc<RwLock<ChainOnNode>>,
    /// What the API reads once the engine runs.
    handles: Arc<Handles>,
    /// The engine's driver, once it runs: owned here, so dropping the run
    /// stops the engine. Nothing that reads status holds it.
    driver: Arc<Mutex<Option<Driver<DiskChain>>>>,
    /// Set when the run drops: an open that ends after it starts nothing.
    closing: Arc<AtomicBool>,
    /// The open [`ChainRun::begin`] starts, until it does.
    pending: Mutex<Option<Pending>>,
    /// Where the read port takes this computer's accounts from each pass
    /// ([`ChainRun::set_own`]).
    own: Arc<RwLock<Option<OwnSource>>>,
    /// Where the joiner takes this computer's daily grants from
    /// ([`ChainRun::set_join_grants`]).
    joins: Arc<RwLock<Option<JoinSource>>>,
    /// Where the proposer reads the backup duty's switch from
    /// ([`ChainRun::set_backup_duty`]).
    backup: Arc<RwLock<Option<BackupSource>>>,
    /// Where sync reads the release list's rule starts from
    /// ([`ChainRun::set_rule_starts`]).
    rule_starts: Arc<RwLock<Option<RuleStartsSource>>>,
    /// Where the key ring reads the keys the holder retired
    /// ([`ChainRun::set_retired`]).
    retired: super::keys::Retired,
    /// Where the Ethereum head attester reads finalized Ethereum
    /// ([`ChainRun::set_eth_reading`]).
    eth_reading: Arc<ReadingSlot>,
    /// Where the prove route reads Ethereum's proofs, and its settings
    /// ([`ChainRun::set_eth_proofs`]).
    eth_proofs: Arc<std::sync::RwLock<Option<EthProve>>>,
    /// The committed Ethereum head this computer reads otherwise, while it
    /// does: ETH_HEAD_DIFFERS ([`ChainRun::turn_alerts_fn`]).
    eth_differs: Arc<Mutex<Option<Differs>>>,
    /// API mode's hub, when [`ChainRun::api_mode`] set one before the open:
    /// its taps go on the driver's index and read ports.
    api_mode: Arc<RwLock<Option<Arc<chain_api::api_mode::Hub>>>>,
    /// The node's own hub for the local API's identity routes
    /// (`/api/v1/chain/id/`) when API mode doesn't run: the read tap fills
    /// it, with no feed and no listener ([`chain_api::api_mode::Hub::local`]).
    local_hub: Arc<chain_api::api_mode::Hub>,
    opener: Mutex<Option<JoinHandle<()>>>,
    /// The planner's failing draws ([`super::unplanned`]): CHAIN_UNPLANNED's
    /// words ([`ChainRun::unplanned_fn`]).
    unplanned: Arc<super::unplanned::Unplanned>,
    /// Sync's view while the engine runs, for `GET /chain`'s `sync`: each
    /// open's own.
    sync_view: Arc<Mutex<Option<chain_node::sync::SyncHandle>>>,
    /// The requests from peers the bridge refused
    /// ([`ChainRun::set_refused_count`]).
    refused: OnceLock<RefusedCount>,
    /// This computer's own turns ([`super::turns`]): `GET /chain`'s
    /// `own_turns` and CHAIN_TURNS_MISSED's words.
    turns: Arc<super::turns::Board>,
    /// What the attester knows of the TDH days under rule version 5, as it
    /// publishes it about once a second (`chain_node::driver::attest`): the
    /// TDH days' alerts ([`ChainRun::tdh_fn`]).
    attest: Arc<Mutex<AttestView>>,
    /// What the start floor did for each own key
    /// (`chain_node::driver::start_floor`): CHAIN_RECORD_UNCHECKED's keys
    /// ([`ChainRun::turn_alerts_fn`]).
    floor: Arc<Mutex<FloorView>>,
    /// What the engine holds back or refuses, said in the log, and
    /// CHAIN_DAY_MISSING ([`super::import_log`]).
    import_log: Arc<super::import_log::Watch>,
    /// The chain fetched again from the release's checkpoint ([`super::refetch`]):
    /// its folder and marker, from the open that set the store aside or
    /// found its marker, until the chain is live again.
    refetch: Arc<Mutex<Option<(PathBuf, super::refetch::Marker)>>>,
    /// The chain's tag, while it has a genesis: the hosts carry it.
    pub tag: Option<[u8; 8]>,
    /// The genesis, once checked.
    pub genesis: Option<Arc<Genesis>>,
    /// The daily path's hand-over of each computed TDH day
    /// (`Ports::chain_days`).
    pub feed: Option<Arc<Feed>>,
    /// Each TDH day's consolidation source on this node (P26 §6.0): the
    /// identity switch of the genesis's schedule, and the membership the
    /// engine keeps at each day's first block ([`ChainRun::consolidations`]).
    pub membership: Option<Arc<chain_node::membership::Days>>,
    facts: NodeFacts,
    keys: Arc<dyn KeyRing>,
    clock: Arc<dyn Clock>,
}

/// The driver's inboxes and the API's reads, set once the engine runs.
#[derive(Default)]
struct Handles {
    storage_enabled: bool,
    storage: OnceLock<Arc<StoreInbox>>,
    grants: chain_node::grant_views::GrantViews,
    inboxes: OnceLock<Arc<Inboxes<DiskChain>>>,
    reads: OnceLock<Reads>,
}

/// How many chain requests from peers the bridge refused, read for `GET
/// /chain` (node-net's `ChainNet::counts`).
pub type RefusedCount = Arc<dyn Fn() -> u64 + Send + Sync>;

/// What the `chain-open` thread opens.
struct Pending {
    genesis: Arc<Genesis>,
    dir: PathBuf,
    bls: Arc<dyn NodeBls + Send + Sync>,
    wired: Wired,
    days: Arc<OwnDays>,
    on_running: Option<OnRunning>,
}

/// The chain checkpoint this chain starts from (CHAIN-SPEC 2.7, hook 9):
/// the release's ([`node_api::release::chain_checkpoint`]), or on a devnet
/// the one its `[chain] checkpoint` names, `override_line`. One for another
/// chain, or that doesn't fit the schedule (its block's slot past its
/// epoch's first slot, its time not that slot's start), is left out with a
/// warn line: the chain then starts as with none.
fn chain_checkpoint_of(genesis: &Genesis, devnet: bool, override_line: Option<&str>) -> Option<ChainCheckpoint> {
    // A devnet takes its own checkpoint alone: the release's is another
    // chain's, and a devnet with none starts with none, quietly.
    let (cp, whose) = if devnet {
        let line = override_line?;
        match ChainCheckpoint::parse(line) {
            Ok(c) => (c, "the configured"),
            Err(e) => {
                tracing::warn!("chain: the configured chain checkpoint doesn't read ({e}); none is used");
                return None;
            }
        }
    } else {
        match node_api::release::chain_checkpoint_read()? {
            Ok(c) => (c, "this release's"),
            Err(e) => {
                tracing::warn!("chain: this release's chain checkpoint doesn't read ({e}); none is used");
                return None;
            }
        }
    };
    if cp.network_id != *genesis.network_id() {
        tracing::warn!(checkpoint = %cp, "chain: {whose} chain checkpoint is for another chain; none is used");
        return None;
    }
    // Its slot and time are the line's own word on its block, which the
    // node reads from the block itself (sync's walk, or the store), so a
    // line that doesn't fit the schedule is said, and used.
    if !fits_schedule(&genesis.schedule, &cp) {
        tracing::warn!(
            checkpoint = %cp,
            "chain: {whose} chain checkpoint doesn't fit this chain's schedule (its slot past its epoch's first, or \
             its time not its slot's start); it is used by its epoch and root, the slot and time its block gives"
        );
    }
    Some(cp)
}

/// Whether chain checkpoint `cp`'s line fits the chain's schedule: its slot
/// at or before its epoch's first, its time its slot's start.
fn fits_schedule(sched: &chain_tx::schedule::Schedule, cp: &ChainCheckpoint) -> bool {
    sched.epoch_first_slot(cp.epoch).is_some_and(|first| cp.slot <= first)
        && sched.slot_start_ms(cp.slot) == Some(cp.time_ms)
}

/// What sync and fork choice take of chain checkpoint `cp` on `store`:
/// - a new store (no fork choice write yet), or one whose first walk a
///   restart cut short (a fork choice write, finalized the anchor, no
///   block past it, the checkpoint's block not held): sync's release,
///   whose walk fetches the checkpoint's block and its chain down to the
///   anchor and gives fork choice its release before any block;
/// - a store whose walk ended but whose checkpoint's block it doesn't hold
///   yet, a restart having come while the walked chain came in: the
///   release fork choice took and wrote at the walk's end
///   (`chain_node::driver::choice::stored_release`), for both, the walk
///   done. One an earlier release took, an update having come mid-way,
///   stands for this run;
/// - a store that holds the checkpoint's block: its chain, read from the
///   store, for both, so the walk is done and fork choice's restore takes
///   the release (its age, its check of the finalized chain, and the
///   release chain rule), and its slot's blocks are old days. The chain
///   read stops at the first block at or below the store's finalized
///   block's slot: reason 5 refuses every block below it, the restart
///   checks finalized against the chain, and once finalized's block is at
///   or after the checkpoint's slot reason 6 checks nothing (P61 8.8), so a
///   restart on the release it runs under reads the checkpoint's block
///   alone;
/// - a store with blocks but not the checkpoint's block (a node that
///   stopped before it, or one held below it, as at a TDH day it could
///   never compute): sync walks the release chain as for a new store, and
///   fork choice, which holds blocks already, takes the release at the next
///   restart, from the store (8.8). Until then the engine takes the walked
///   chain's blocks at or below the checkpoint as old days, by root
///   (chain-node `Chain::trust_roots`). A store on its own fork below the
///   checkpoint is set aside at that restart (`refetch`); a long-off one's
///   restart is refused too old, which the restart half answers;
/// - a store that holds the checkpoint's block but has a gap in its chain
///   down to finalized: the chain read so far, without finalized's block,
///   which fork choice's restart refuses as damage (`OffRelease`).
fn releases_of<S: chain_node::store::Store>(
    store: &S,
    cp: &ChainCheckpoint,
) -> (Option<SyncRelease>, Option<FcRelease>) {
    let anchor = store.anchor().map(|a| a.root);
    let walk = (Some(SyncRelease { epoch: cp.epoch, root: cp.root, known: None }), None);
    let Some(saved) = store.saved() else { return walk };
    let stored = chain_node::driver::choice::stored_release(store);
    if stored.is_none() && store.blobs().contains(&chain_node::store::Blob::Release) {
        tracing::warn!(
            checkpoint = %cp,
            "chain: the release fork choice took doesn't read back from the store; it isn't used"
        );
    }
    let top = match store.known(&cp.root) {
        Some(chain_node::store::Known::Valid(top)) => top,
        Some(chain_node::store::Known::Invalid(_)) => {
            tracing::warn!(
                checkpoint = %cp,
                "chain: this store judged the release's chain checkpoint block invalid; the chain starts from its own, \
                 and this store can't take the release's chain"
            );
            return (None, None);
        }
        None => {
            // The walk ended and the release was written (fork choice took
            // it, or the store was behind it), and a restart came while the
            // walked chain was coming in, before the checkpoint's block: both
            // take it again, the walk done. An earlier release's, an update
            // having come mid-way, stands for this run while its own walked
            // chain is still coming in (`refetch::standing_release`, which
            // the restart's check reads too).
            if let Some(r) = super::refetch::standing_release(stored, store, cp) {
                tracing::info!(
                    checkpoint = %cp,
                    taken_epoch = r.epoch,
                    "chain: the release's chain checkpoint the walk left, its walked chain still coming in"
                );
                let known = Some((r.slot, r.chain.keys().copied().collect()));
                return (Some(SyncRelease { epoch: r.epoch, root: r.root, known }), Some(r));
            }
            // A store that holds nothing past the anchor, finalized the
            // anchor: fork choice wrote at its first start, and the walk
            // from the checkpoint, which adds no block before it ends, was
            // cut short by a restart. It walks again, as a new store does;
            // fork choice takes the release when the walk ends, holding the
            // anchor alone.
            let at_anchor = saved.finalized.root == [0; 32] || Some(saved.finalized.root) == anchor;
            if at_anchor && store.valid_above(0).is_empty() {
                tracing::info!(checkpoint = %cp, "chain: the walk from the release's chain checkpoint starts again");
                return walk;
            }
            tracing::info!(
                checkpoint = %cp,
                "chain: this computer's chain stops before the release's checkpoint (slot {}). It fetches the chain \
                 back from that block, then catches up; votes and blocks pause until it has. Nothing to do.",
                cp.slot
            );
            return walk;
        }
    };
    // The checkpoint's block and its ancestors above the anchor, down to
    // the first at or below the store's finalized block's slot.
    let fin_slot = Some(saved.finalized.root)
        .filter(|r| *r != [0; 32])
        .and_then(|r| match store.known(&r) {
            Some(chain_node::store::Known::Valid(b)) => Some(b.slot),
            _ => None,
        })
        .unwrap_or(0);
    let mut chain = Vec::new();
    let mut at = top;
    loop {
        // The first block at or below finalized's slot ends the walk: it
        // is finalized's own when finalized is on the release chain, which
        // fork choice's restart checks (P61 8.8). Each root with its slot
        // as the store's record gives it, the record the restart walks.
        chain.push((at.root, at.slot));
        if at.slot <= fin_slot || Some(at.parent) == anchor {
            break;
        }
        match store.known(&at.parent) {
            Some(chain_node::store::Known::Valid(p)) => at = p,
            _ => {
                // A gap: the chain read so far, without finalized's block,
                // so fork choice's restart refuses the store as damaged.
                tracing::warn!(
                    checkpoint = %cp,
                    "chain: the store holds the chain checkpoint's block but not all of its chain down to finalized"
                );
                break;
            }
        }
    }
    let roots = chain.iter().map(|(root, _)| *root).collect();
    let sync = SyncRelease { epoch: cp.epoch, root: cp.root, known: Some((top.slot, roots)) };
    let fc = FcRelease { epoch: cp.epoch, root: cp.root, slot: top.slot, chain: chain.into_iter().collect() };
    (Some(sync), Some(fc))
}

/// The release checkpoint, `(epoch, root, tdhDay)` of the line `old`, whose
/// days at or below its TDH day OwnDays leaves to the chain: the line's,
/// when the release the run uses is that checkpoint (sync's walk to it, or
/// fork choice's from the store); none for an earlier release's standing
/// walk, whose TDH day isn't known here, nor with no release.
fn old_days_of(
    old: Option<(u64, chain_tx::hash::B32, u32)>,
    sync: Option<&SyncRelease>,
    fc: Option<&FcRelease>,
) -> Option<(u64, chain_tx::hash::B32, u32)> {
    let used = sync.map(|s| (s.epoch, s.root)).or(fc.map(|r| (r.epoch, r.root)))?;
    old.filter(|(epoch, root, _)| used == (*epoch, *root))
}

/// How long the follow machine waits for a first trusted peer status
/// before a node with none follows alone (`sm::follow::Cfg::alone_ms`): 60
/// s, or [`ALONE_SLOTS`] slots of the rules in force at `now_ms`, whichever
/// is longer. Until then a node that has just started signs nothing, so it
/// can't propose or vote on the head it stopped with before a peer says
/// the chain is ahead. The machine counts protocol time, which a devnet
/// runs some 120 times faster than real time while its peers still connect
/// in real time: 60 s of it was half a real second there, and a restarted
/// node signed a block on its old head before any status came (the
/// rule-change devnet of 15 Nov, node-3 at slot 777). A devnet slot is 2
/// real seconds or more (`devnet_chain::slot_ms`), so slots keep the wait
/// in real seconds there too.
pub fn alone_ms(schedule: &chain_tx::schedule::Schedule, now_ms: u64) -> u64 {
    let slot = schedule.slot_at_ms(now_ms).unwrap_or(0);
    let slot_ms = schedule.rules_at(slot).map_or(0, |r| u64::from(r.slot_ms));
    ALONE_MIN_MS.max(slot_ms.saturating_mul(ALONE_SLOTS))
}

/// [`alone_ms`]'s floor: the follow machine's own 60 s.
pub const ALONE_MIN_MS: u64 = 60_000;

/// [`alone_ms`]'s slots: two minutes of rule version 1's 30 s slots.
pub const ALONE_SLOTS: u64 = 4;

/// The engine's last snapshot while it runs, read without waiting: `None`
/// while either lock is held, or when no engine runs.
fn last_snapshot(state: &RwLock<ChainOnNode>) -> Option<Arc<chain_node::driver::snapshot::Snapshot>> {
    let s = match state.try_read() {
        Ok(s) => s,
        Err(std::sync::TryLockError::Poisoned(p)) => p.into_inner(),
        Err(std::sync::TryLockError::WouldBlock) => return None,
    };
    match &*s {
        ChainOnNode::Running { snapshots, .. } => snapshots.try_read(),
        _ => None,
    }
}

/// `GET /chain`'s state while the chain is fetched again from the
/// release's checkpoint (`refetch`): its store finalizes nothing until the
/// fetch reaches the checkpoint, so it is catching up, not stalled.
fn refetch_state(state: ChainState, refetch: bool) -> ChainState {
    match state {
        ChainState::Stalled if refetch => ChainState::CatchingUp,
        s => s,
    }
}

/// Ends a fetch of the chain from the release's checkpoint once the
/// driver's `snapshot` says the chain runs and is followed, and fork
/// choice's finalized has reached the marker's checkpoint (its block added),
/// the chain's own word, on the driver's pass: a node with no peer follows
/// alone after a while, before the fetch has brought anything. The marker
/// goes, and with it the note in status and the app. The set-aside store
/// stays, the one kept, and the log says where, for the holder to delete.
fn end_refetch(
    refetch: &Mutex<Option<(PathBuf, super::refetch::Marker)>>,
    snapshot: Option<&chain_node::driver::snapshot::Snapshot>,
) {
    use chain_node::driver::ports::Follow;
    use chain_node::driver::snapshot::Run;
    let Some(s) = snapshot else { return };
    if !matches!(s.run, Run::Running) || s.follows != Follow::Following {
        return;
    }
    let mut held = refetch.lock().unwrap_or_else(|p| p.into_inner());
    let Some((_, m)) = held.as_ref() else { return };
    // A marker whose line doesn't read (none this release writes) ends on
    // the follow alone.
    let reached =
        ChainCheckpoint::parse(&m.checkpoint).map_or(true, |cp| s.finalized.is_some_and(|f| f.epoch >= cp.epoch));
    if !reached {
        return;
    }
    let Some((dir, m)) = held.take() else { return };
    drop(held);
    if let Err(e) = super::refetch::clear_marker(&dir) {
        // The next start reads it, and ends the fetch again once followed.
        tracing::warn!(path = %dir.join(super::refetch::MARKER).display(), "chain: the fetch's marker couldn't be removed: {e}");
    }
    tracing::warn!(
        path = %m.to(&dir).display(),
        mb = m.bytes / 1_000_000,
        "chain: the chain fetched again from the release's checkpoint is followed; the store set aside before it \
         stays, and can be deleted"
    );
}

/// Dropping the run stops the chain on this computer: an open still under
/// way stops before its next step ([`OpenStep`]), closing the store if it
/// has taken it, or, if it already started the engine, stops it; and the
/// drop waits for the `chain-open` thread, so the store's lock is free when
/// it returns. A chain switch in the same process (`run_chains`, a
/// relaunch) then opens its own store at once. The wait is the step under
/// way at most (the store's open and replay, the index or its rebuild, or
/// the engine's start), never the engine's run.
impl Drop for ChainRun {
    fn drop(&mut self) {
        self.closing.store(true, Ordering::Release);
        let opener = self.opener.get_mut().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(j) = opener {
            // The thread catches its own panics; a join error leaves nothing
            // more to wait for.
            let _ = j.join();
        }
    }
}

impl ChainRun {
    fn new(state: ChainOnNode, facts: NodeFacts, keys: Arc<dyn KeyRing>, clock: Arc<dyn Clock>) -> ChainRun {
        let genesis = state.genesis().cloned();
        ChainRun {
            tag: genesis.as_ref().map(|g| g.tag()),
            genesis,
            state: Arc::new(RwLock::new(state)),
            handles: Arc::new(Handles {
                storage_enabled: std::env::var("VALIDATOR_STORAGE_OFFERS").as_deref() == Ok("1"),
                ..Handles::default()
            }),
            driver: Arc::default(),
            closing: Arc::default(),
            pending: Mutex::new(None),
            own: Arc::default(),
            joins: Arc::default(),
            backup: Arc::default(),
            rule_starts: Arc::default(),
            retired: Arc::default(),
            eth_reading: Arc::default(),
            eth_proofs: Arc::default(),
            eth_differs: Arc::default(),
            api_mode: Arc::default(),
            local_hub: chain_api::api_mode::Hub::local(),
            unplanned: Arc::default(),
            sync_view: Arc::default(),
            refused: OnceLock::new(),
            turns: Arc::default(),
            attest: Arc::default(),
            floor: Arc::default(),
            import_log: Arc::default(),
            refetch: Arc::default(),
            opener: Mutex::new(None),
            feed: None,
            membership: None,
            facts,
            keys,
            clock,
        }
    }

    /// The chain as status reads it now.
    pub fn chain(&self) -> ChainOnNode {
        self.state.read().unwrap_or_else(|p| p.into_inner()).clone()
    }

    /// The driver's inboxes, once the engine runs.
    pub fn inboxes(&self) -> Option<Arc<Inboxes<DiskChain>>> {
        self.handles.inboxes.get().cloned()
    }

    /// One opt-in local offer, never a submitted transaction. The driver
    /// checks its selected branch first. A timed-out command cannot queue
    /// the pair because only this waiter receives the admission ticket.
    fn offer_store(&self, offer: chain_api::storage::Envelope) -> Result<[u8; 32], StoreRefusal> {
        use chain_node::driver::ports::Follow;
        use std::time::Instant;
        if self.closing.load(Ordering::Acquire) || !matches!(self.chain(), ChainOnNode::Running { .. }) {
            return Err(StoreRefusal::Unavailable);
        }
        let storage = self.handles.storage.get().ok_or(StoreRefusal::Unavailable)?;
        let inboxes = self.inboxes().ok_or(StoreRefusal::Unavailable)?;
        let request = storage.prepare(offer.slot, offer.parent, &offer.tx, &offer.attachment)?;
        if !request.confirms(&offer.tx_id, offer.max_fee) {
            return Err(StoreRefusal::Invalid);
        }
        let (send, recv) = std::sync::mpsc::sync_channel(1);
        let until = Instant::now() + chain_api::ASK_WAIT;
        let command = Box::new(move |cx: &mut Cx<'_, DiskChain>| {
            let checked = if *cx.following() == Follow::Following && cx.chain.lists_wait().is_none() {
                request.check_before(cx.chain, cx.now, until)
            } else {
                Err(StoreRefusal::Unavailable)
            };
            let _ = send.try_send(checked);
        });
        if inboxes.api.push(Peer::Own, command) != Pushed::Queued {
            return Err(StoreRefusal::Busy);
        }
        let ticket = recv
            .recv_timeout(until.saturating_duration_since(Instant::now()))
            .map_err(|_| StoreRefusal::Unavailable)??;
        if self.closing.load(Ordering::Acquire) || Instant::now() >= until {
            return Err(StoreRefusal::Unavailable);
        }
        ticket.queue()
    }

    /// The chain states that can count grants across days.
    pub fn grant_views(&self) -> chain_node::grant_views::GrantViews {
        self.handles.grants.clone()
    }

    /// Opens the store, the index and the engine on the chain's own
    /// thread, `chain-open`, which runs the validator's hook first (below
    /// normal priority). Call it once the daily node and the network run
    /// (the node review's H1); a second call does nothing. When it ends the
    /// chain runs, the bridge is attached and the keys' records are read,
    /// or the chain is off and says why.
    pub fn begin(&self) {
        let Some(p) = self.pending.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
        let (state, handles, driver, closing) =
            (self.state.clone(), self.handles.clone(), self.driver.clone(), self.closing.clone());
        let (keys, clock, genesis) = (self.keys.clone(), self.clock.clone(), p.genesis.clone());
        let spawned = std::thread::Builder::new().name("chain-open".into()).spawn(move || {
            if let Some(f) = &p.wired.on_thread {
                let _ = catch_unwind(AssertUnwindSafe(|| f()));
            }
            let Pending { genesis, dir, bls, wired, days, on_running } = p;
            let opened = catch_unwind(AssertUnwindSafe(|| open_on(&genesis, &dir, clock, bls, wired, days, &handles)))
                .unwrap_or_else(|_| Err(OpenError::release("the chain's open panicked".into())));
            let set = |s: ChainOnNode| *state.write().unwrap_or_else(|e| e.into_inner()) = s;
            match opened {
                Ok((started, reads)) => {
                    if closing.load(Ordering::Acquire) {
                        started.driver.stop();
                        return;
                    }
                    load_floors(&*keys, &started.inboxes);
                    let _ = handles.reads.set(reads);
                    let _ = handles.inboxes.set(started.inboxes.clone());
                    if let Some(f) = on_running {
                        let inboxes = started.inboxes.clone();
                        if catch_unwind(AssertUnwindSafe(move || f(inboxes))).is_err() {
                            tracing::warn!("the 6529 chain's bridge didn't attach; the chain takes nothing from peers");
                        }
                    }
                    let running = ChainOnNode::Running {
                        snapshots: started.driver.snapshots(),
                        genesis: genesis.clone(),
                        proposer: started.proposer,
                    };
                    *driver.lock().unwrap_or_else(|e| e.into_inner()) = Some(started.driver);
                    set(running);
                    tracing::info!(tag = %genesis.tag_hex(), "the 6529 chain's engine is running");
                }
                Err(_) if closing.load(Ordering::Acquire) => {}
                Err(OpenError { fix, detail }) => {
                    tracing::warn!("the 6529 chain is off: {detail}");
                    set(ChainOnNode::Off { reason: ChainReason::Error, detail, genesis: Some(genesis), fix });
                }
            }
        });
        match spawned {
            Ok(j) => *self.opener.lock().unwrap_or_else(|e| e.into_inner()) = Some(j),
            Err(e) => {
                let why = format!("the chain's open thread didn't start: {e}");
                tracing::warn!("the 6529 chain is off: {why}");
                *self.state.write().unwrap_or_else(|e| e.into_inner()) = ChainOnNode::Off {
                    reason: ChainReason::Error,
                    detail: why,
                    genesis: Some(genesis),
                    fix: Fix::Release,
                };
            }
        }
    }

    /// Where this computer's accounts come from: the awards routes read
    /// each of them from the chain (`ChainRead::accounts`). The read port
    /// calls `own` at each pass of the engine, on its thread, and hands the
    /// list on when it changed, so a key or a grant added while the
    /// validator runs shows from the next pass. A panic in it keeps the
    /// last list. A second call replaces the first.
    ///
    /// Call it before [`ChainRun::begin`]: the engine's passes start there,
    /// and a pass with no source publishes a read with no account, which
    /// the awards routes answer with 404 until the next pass. The daily
    /// node's keys view is read from `Node::new` on, so with this order the
    /// first read already holds this computer's accounts.
    pub fn set_own(&self, own: OwnSource) {
        *self.own.write().unwrap_or_else(|e| e.into_inner()) = Some(own);
    }

    /// Where the chain's joiner takes this computer's daily grants from:
    /// those its keys sign under on the daily node's newest roster. Under
    /// rule version 2's join rules the joiner sends one whose account the
    /// chain doesn't hold at its authVersion as an AUTH kind 2, so the
    /// account joins with nothing to sign (`chain_node::driver::joiner`).
    /// The joiner calls it on the engine's thread at most once a slot and a
    /// head move; until it is set, it sends no grant. A second call
    /// replaces the first.
    pub fn set_join_grants(&self, grants: JoinSource) {
        *self.joins.write().unwrap_or_else(|e| e.into_inner()) = Some(grants);
    }

    /// Where the chain's key ring reads the keys this computer's holder
    /// retired (`Node::chain_retired`): none of them is ever in the ring,
    /// so none enters the chain duties, and one retired while the node runs
    /// leaves them at the next slot (chain_node's keyring::Reconcile). Set
    /// it before [`ChainRun::begin`], as `validator run` does, so a retired
    /// key never enters at a start. A second call replaces the first.
    pub fn set_retired(&self, retired: super::keys::RetiredFn) {
        *self.retired.write().unwrap_or_else(|e| e.into_inner()) = Some(retired);
    }

    /// Where the Ethereum head attester reads finalized Ethereum (rule
    /// version 13): the node's own checked source, which the attester reads
    /// on a thread of its own (`eth_attest::Background`), never on the
    /// driver's. Until it is set the attester signs no head; it still checks
    /// and pools the network's. A second call replaces the first.
    pub fn set_eth_reading(&self, reading: Arc<dyn EthReading>) {
        self.eth_reading.set(reading);
    }

    /// Where the prove route (`POST /api/v1/chain/eth/prove`, and API
    /// mode's `POST /v1/eth/prove` when it runs) reads Ethereum's proofs:
    /// the node's own checked source, or a devnet's own Ethereum; and its
    /// settings (`[chain.eth_prove]`, each absent value its default, and
    /// `[ethereum] state_keep_blocks`, with the source's finalized block the
    /// answers' `state_oldest`). Until it is set the route answers 503. A
    /// second call replaces the first.
    pub fn set_eth_proofs(
        &self,
        reads: node_api::ports::EthProofReads,
        settings: Option<&node_api::config::ChainEthProveSection>,
        state_keep_blocks: u64,
    ) {
        let settings = chain_api::eth_prove::ProveSettings::of(settings, state_keep_blocks);
        let handles = chain_api::eth_prove::ProveHandles {
            proofs: reads.proofs,
            finalized: reads.finalized,
            window: reads.window,
            settings,
            // One budget for the node: API mode's requests, every client's.
            reads: node_api::ports::ReadBudget::new(settings.reads_per_minute),
        };
        *self.eth_proofs.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(handles);
    }

    /// The prove route's source as a request reads it: what
    /// [`ChainRun::set_eth_proofs`] gave, `None` before.
    fn eth_prove_source(&self) -> chain_api::eth_prove::ProveSource {
        let slot = self.eth_proofs.clone();
        Arc::new(move || slot.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone())
    }

    /// Where the proposer reads the backup duty's switch (P61 8.2): the
    /// newest verified release list's `backup_duty`, the one held on disk
    /// from the start. Until it is set, the duty is on. A second call
    /// replaces the first.
    pub fn set_backup_duty(&self, on: BackupSource) {
        *self.backup.write().unwrap_or_else(|e| e.into_inner()) = Some(on);
    }

    /// Where sync reads the rule starts of the newest verified release
    /// list held, the one held on disk from the start
    /// (`chain_node::sync::rules`): from the first slot of a rule version
    /// this release can't run, the chain stops following, as 8.7's stop
    /// does, and signs nothing. Read at each of sync's passes, at most once
    /// a second; until it is set, none. A second call replaces the first.
    pub fn set_rule_starts(&self, starts: RuleStartsSource) {
        *self.rule_starts.write().unwrap_or_else(|e| e.into_inner()) = Some(starts);
    }

    /// API mode on this run: its hub under `<data>/chain/api`, its taps on
    /// the driver's ports once the engine opens, the driver's pool and
    /// index for its submit and its transactions' status, and its listener
    /// on `listen`. Call it before [`ChainRun::begin`]: the taps go in at
    /// the open. Refused on a node whose keystore holds a validator key
    /// (`NodeFacts::has_keys`): API mode never runs beside a signing key,
    /// unless `beside_keys`, which the validator gives only on a devnet
    /// whose config turns `[chain.api] devnet_beside_keys` on (no route of
    /// API mode reaches a key).
    ///
    /// # Errors
    ///
    /// A validator key here without `beside_keys`, no chain, the hub's
    /// files, or the listener.
    pub fn api_mode(
        self: &Arc<Self>,
        data: &DataDir,
        listen: std::net::SocketAddr,
        beside_keys: bool,
        trusted_proxies: Vec<std::net::IpAddr>,
    ) -> Result<ApiMode, String> {
        chain_api::api_mode::refuse_keys(self.facts.has_keys && !beside_keys)?;
        if self.facts.has_keys {
            tracing::warn!("API mode runs beside this devnet node's validator key; off a devnet it is refused");
        }
        if self.genesis.is_none() {
            return Err("API mode needs the 6529 chain, which this node doesn't run".into());
        }
        let dir = chain_dir(data).join("api");
        let hub =
            chain_api::api_mode::Hub::open(&dir).map_err(|e| format!("API mode's files at {}: {e}", dir.display()))?;
        let handles = Arc::downgrade(&self.handles);
        let push = move |command: Command<DiskChain>| {
            let Some(inboxes) = handles.upgrade().and_then(|h| h.inboxes.get().cloned()) else { return false };
            inboxes.api.push(Peer::Own, command) == Pushed::Queued
        };
        let (p1, p2, p3) = (push.clone(), push.clone(), push);
        let reads = Arc::downgrade(&self.handles);
        let wallet = p3.clone();
        hub.set_wallet_check(Arc::new(move |q| wallet(read_ports::wallet_command::<DiskStore>(q))));
        hub.set_driver(chain_api::api_mode::Driver {
            relay: Arc::new(move |bytes, reply| p1(read_ports::add_relayed_command::<DiskStore>(bytes, reply))),
            holds: Arc::new(move |ids, reply| p2(read_ports::holds_command::<DiskStore>(ids, reply))),
            read: Arc::new(move || reads.upgrade().and_then(|h| h.reads.get().and_then(Reads::latest))),
        });
        // A transaction list's block bodies, read on the driver's thread.
        let ask: AskFn = Arc::new(move |q| p3(read_ports::command::<DiskStore>(q)));
        hub.set_ask(ask);
        // Its TDH token rows: the node's own days keep each derived day's
        // token leaves from now on (`OwnDays::keep_tokens`, API mode only).
        let days = self.pending.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|p| p.days.clone());
        if let Some(days) = days {
            days.keep_tokens();
            days.keep_profiles(dir.join("tdh-profiles")).map_err(|e| format!("API mode's TDH profiles: {e}"))?;
            let profiles = days.clone();
            hub.set_profiles(Arc::new(move |day| profiles.profiles(day)));
            let source = days.clone();
            hub.set_details(Arc::new(move |day, wallet, token| source.details(day, wallet, token)));
            hub.set_tokens(Arc::new(move |day, root, count| days.tokens(day, root, count)));
        }
        // `/v1/eth/prove`: the source and settings set_eth_proofs gave, its
        // clients keyed on a listed proxy's forwarded address.
        hub.set_eth_prove(self.eth_prove_source());
        hub.set_trusted_proxies(trusted_proxies);
        let cfg = chain_api::api_mode::Config::new(listen, dir);
        let server = chain_api::api_mode::start(&cfg, hub.clone())
            .map_err(|e| format!("API mode can't listen on {listen}: {e}"))?;
        // Listening: the taps go on the driver's ports at the open.
        *self.api_mode.write().unwrap_or_else(|e| e.into_inner()) = Some(hub.clone());
        let listen = server.addr();
        tracing::info!(%listen, "API mode: the chain's public read-and-submit API listens");
        Ok(ApiMode { hub, server })
    }

    /// Waits for the `chain-open` thread to end, at most `within`: whether
    /// it did, or never started.
    pub fn wait_open(&self, within: Duration) -> bool {
        let end = std::time::Instant::now() + within;
        loop {
            let done = self.opener.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_none_or(|j| j.is_finished());
            if done {
                return true;
            }
            if std::time::Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// The holder's resume of a stopped key while the chain has a genesis
    /// (`Node::set_chain_resume`): its chain record raised to the floor of
    /// the chain's slot and epoch now, then the daily record. `None`
    /// without a genesis, and the resume is the daily one. It doesn't wait
    /// for the open: the floor is the chain's, whichever state it is in.
    pub fn resume(&self) -> Option<crate::ChainResume> {
        let genesis = self.genesis.clone()?;
        let (keys, clock) = (self.keys.clone(), self.clock.clone());
        Some(Arc::new(move |key| {
            let sched = &genesis.schedule;
            let slot = sched.slot_at_ms(clock.now_millis()).unwrap_or(0);
            let epoch = sched.epoch(slot).unwrap_or(0);
            // The TDH attestations' round: the UTC day now (rule version 5).
            let round = u32::try_from(clock.now_millis() / DAY_MS).unwrap_or(u32::MAX);
            keys.resume_round(key, slot, epoch, round).map_err(|e| e.to_string())
        }))
    }

    /// What the start floor did for each own key this run
    /// (`chain_node::driver::start_floor`), as its view stands.
    pub fn start_floor_view(&self) -> FloorView {
        self.floor.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    /// Where the node reads CHAIN_UNPLANNED's words each pass: `Some` while
    /// a failure to work out the current epoch's duties is fresh, `None`
    /// once it isn't ([`super::unplanned`]).
    pub fn unplanned_fn(&self) -> crate::ChainUnplanned {
        let (watch, clock) = (self.unplanned.clone(), self.clock.clone());
        Arc::new(move || watch.words(clock.now_millis()).map(str::to_string))
    }

    /// Where the node reads the chain's alerts each pass: the own turns'
    /// ([`super::turns::Board::alerts`]), CHAIN_TURNS_MISSED and
    /// CHAIN_KEY_ELSEWHERE; and CHAIN_DAY_MISSING from the engine's last
    /// snapshot, whose held and refused blocks the read says in the log
    /// ([`super::import_log`]), timed in real time on the watch's own clock,
    /// as the daily path's work is. It never waits on the chain's thread:
    /// while a lock is held the snapshot is left for the next read.
    ///
    /// The same pass ends a fetch of the chain from the release's
    /// checkpoint once the chain is followed (`end_refetch`).
    pub fn turn_alerts_fn(&self) -> crate::ChainAlerts {
        let (board, clock) = (self.turns.clone(), self.clock.clone());
        let (state, log) = (self.state.clone(), self.import_log.clone());
        let (refetch, floor) = (self.refetch.clone(), self.floor.clone());
        let eth_differs = self.eth_differs.clone();
        let last = Mutex::new(FloorKeys::default());
        Arc::new(move || {
            let mut out = board.alerts(clock.now_millis());
            // ETH_HEAD_DIFFERS (rule version 13): while the chain's newest
            // committed Ethereum head is not this computer's reading.
            if let Some(d) = *eth_differs.lock().unwrap_or_else(|p| p.into_inner()) {
                let hex = |h: &[u8; 32]| chain_tx::hash::hex(h);
                let words = node_api::chain_off::eth_head_differs(d.number, &hex(&d.chain), &hex(&d.own));
                out.push((node_api::chain_off::ETH_HEAD_DIFFERS, node_api::types::AlertLevel::AL2, words));
            }
            let snapshot = last_snapshot(&state);
            end_refetch(&refetch, snapshot.as_deref());
            out.extend(log.read(snapshot.as_deref()));
            out.extend(floor_alerts(&floor, &last));
            out
        })
    }

    /// What the daily driver reads of the TDH days under rule version 5
    /// ([`crate::Node::set_chain_tdh`]):
    /// - `agrees`: whether the chain applies TDH days by attestation at its
    ///   clock (rule version 5 with `tdhAgreeMode` 1, from the genesis
    ///   schedule), so the daily certificate is display only. False with no
    ///   genesis.
    /// - `alerts`: TDH_DISAGREE, ATTEST_MISSED, TDH_DAY_LATE and
    ///   TDH_LISTS_WAIT ([`node_api::tdh_alerts::alerts`]) from the
    ///   attester's last view, at the chain's clock. It never waits on the
    ///   chain's thread: while the view's lock is held it gives `None`, and
    ///   the driver changes nothing that pass.
    pub fn tdh_fn(&self) -> crate::ChainTdh {
        let (genesis, clock) = (self.genesis.clone(), self.clock.clone());
        let agrees = Arc::new(move || {
            let Some(g) = genesis.as_deref() else { return false };
            let sched = &g.schedule;
            let slot = sched.slot_at_ms(clock.now_millis());
            slot.and_then(|s| sched.rules_at(s)).is_some_and(chain_node::engine::agree::in_force)
        });
        let (view, clock) = (self.attest.clone(), self.clock.clone());
        let alerts = Arc::new(move |waiting: &dyn Fn(u32) -> Option<node_api::types::WaitReason>| {
            let attested = match view.try_lock() {
                Ok(v) => attested_of(&v),
                Err(std::sync::TryLockError::Poisoned(p)) => attested_of(&p.into_inner()),
                Err(std::sync::TryLockError::WouldBlock) => return None,
            };
            Some(node_api::tdh_alerts::alerts(&attested, clock.now_millis(), waiting))
        });
        crate::ChainTdh { agrees, alerts }
    }

    /// Why the chain stopped on this computer, for the daily driver's
    /// CHAIN_OFF ([`crate::Node::set_chain_stop`]). It reads the chain's
    /// state, which holds the driver's snapshot reader, never the driver:
    /// the daily driver never keeps the engine running. Nor does it wait
    /// on a chain thread, which runs below normal priority: while either
    /// lock is held it gives the last stop it read.
    pub fn stopped_fn(&self) -> crate::ChainStopped {
        let state = self.state.clone();
        let last: Mutex<Option<ChainStop>> = Mutex::new(None);
        Arc::new(move || {
            let mut last = last.lock().unwrap_or_else(|p| p.into_inner());
            let now = match state.try_read() {
                Ok(s) => Some(s.clone()),
                Err(std::sync::TryLockError::Poisoned(p)) => Some(p.into_inner().clone()),
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            let read = match now {
                Some(ChainOnNode::Running { snapshots, .. }) => snapshots.try_read().map(|s| stop_of_snapshot(&s)),
                Some(other) => Some(other.stopped()),
                None => None,
            };
            if let Some(stop) = read {
                *last = stop;
            }
            last.clone()
        })
    }

    /// Whether the chain stopped here as this release is too old to follow
    /// it ([`super::start::release_too_old`]), for the restart gap and the
    /// automatic download ([`crate::Node::set_release_too_old`]). The last
    /// reading while the state is busy.
    pub fn release_too_old_fn(&self) -> crate::ReleaseTooOld {
        let state = self.state.clone();
        let last = std::sync::atomic::AtomicBool::new(false);
        Arc::new(move || {
            let read = match state.try_read() {
                Ok(s) => match &*s {
                    ChainOnNode::Running { snapshots, .. } => {
                        snapshots.try_read().map(|s| super::start::release_too_old(&s))
                    }
                    _ => Some(false),
                },
                Err(std::sync::TryLockError::Poisoned(_)) => Some(false),
                Err(std::sync::TryLockError::WouldBlock) => None,
            };
            if let Some(r) = read {
                last.store(r, Ordering::Relaxed);
            }
            last.load(Ordering::Relaxed)
        })
    }

    /// What `GET /chain` takes from the node: its `sync` once sync runs
    /// or the bridge counts.
    pub fn info(&self, peers: usize, catch_up: Option<CatchUp>) -> ChainInfo {
        let progress = self.sync_view.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|h| h.api_progress());
        let rested = progress.map(|(count, _)| count);
        let catch_up = catch_up.or_else(|| {
            let (have, target) = progress?.1?;
            Some(CatchUp { have, target, seconds_left: None })
        });
        let refused = self.refused.get().map(|f| f());
        let sync = (rested.is_some() || refused.is_some()).then(|| node_api::chain::ChainSyncCounts {
            rested_peers: u32::try_from(rested.unwrap_or(0)).unwrap_or(u32::MAX),
            refused_requests: refused.unwrap_or(0),
        });
        let info = self.chain().info(&self.facts, peers, catch_up);
        let refetch = self.refetch_note(info.state);
        let state = refetch_state(info.state, refetch.is_some());
        let follows = self.feed.as_ref().and_then(|f| f.follows());
        let missing = self.feed.as_ref().and_then(|f| f.missing()).filter(|_| follows == Some(false));
        let tdh_days = info.tdh_days.map(|t| node_api::chain::TdhDays { follows, missing, ..t });
        let own_turns_day = self.turns.day();
        ChainInfo { sync, own_turns: self.turns.turns(), own_turns_day, refetch, state, tdh_days, ..info }
    }

    /// `GET /chain`'s `refetch` while the chain is fetched again from the
    /// release's checkpoint: until the driver's pass ends it
    /// ([`end_refetch`]), and never beside `live`.
    fn refetch_note(&self, state: ChainState) -> Option<node_api::chain::RefetchNote> {
        if state == ChainState::Live {
            return None;
        }
        let held = self.refetch.lock().unwrap_or_else(|p| p.into_inner());
        held.as_ref().map(|(_, m)| node_api::chain::RefetchNote {
            why: m.why,
            words: m.why.words().to_string(),
            since: m.at_ms,
        })
    }

    /// Where `GET /chain` reads how many chain requests from peers the
    /// bridge refused. The first call sets it.
    pub fn set_refused_count(&self, count: RefusedCount) {
        let _ = self.refused.set(count);
    }

    /// The chain's routes over this run: `peers` says how many peers are
    /// up. While the engine runs, a route that reads at a state key asks
    /// the driver, as an API command at its next pass.
    ///
    /// `grant` is the account of the daily grant this computer signs
    /// under, when it has one: `GET /chain/me` shows it for a key no chain
    /// authorization names yet. `GET /chain/authorization` says why the
    /// genesis left a wallet out, from its left-out file.
    pub fn api(
        self: &Arc<Self>,
        peers: Arc<dyn Fn() -> usize + Send + Sync>,
        grant: Arc<dyn Fn() -> Option<[u8; 20]> + Send + Sync>,
    ) -> EngineChainApi {
        let keys = self.keys.clone();
        let mine: MineFn = Arc::new(move || Mine {
            keys: keys.keys().0.into_iter().map(|k| (k.key_id, k.pubkey)).collect(),
            grant: grant(),
        });
        let api = self.routes(peers).with_mine(mine);
        let Some(genesis) = self.genesis.clone() else { return api };
        // A wallet the genesis left out of the first roster, with no
        // authorization on the chain, reads why from the genesis's
        // left-out file: a release's, or a devnet's when it has one.
        let left_out: LeftOutFn = Arc::new(move |w| {
            genesis.left_out(w).map(|lo| LeftOut { reason: left_out_reason(lo.reason.code()), tdh_day: lo.tdh_day })
        });
        let api = api.with_left_out(left_out);
        let api = if self.handles.storage_enabled {
            let run = Arc::downgrade(self);
            api.with_store_offer(Arc::new(move |request| {
                run.upgrade().ok_or(StoreRefusal::Unavailable)?.offer_store(request)
            }))
        } else {
            api
        };
        // Each of these runs on the driver's thread as an API command, at
        // its next pass; the route waits for its answer. Before the engine
        // runs there are no inboxes, and nothing is asked.
        let handles = Arc::downgrade(&self.handles);
        let push = move |command: Command<DiskChain>| {
            let Some(inboxes) = handles.upgrade().and_then(|h| h.inboxes.get().cloned()) else { return false };
            inboxes.api.push(Peer::Own, command) == Pushed::Queued
        };
        let api = if std::env::var("VALIDATOR_FINALIZED_RECORD").as_deref() == Ok("1") {
            let enqueue = push.clone();
            let evidence = push.clone();
            let snapshot = push.clone();
            api.with_finalized_record(Arc::new(move |reply| {
                enqueue(read_ports::finalized_record_command::<DiskStore>(reply))
            }))
            .with_evidence(Arc::new(move |read, from, limit, reply| {
                evidence(read_ports::evidence_command::<DiskStore>(read, from, limit, reply))
            }))
            .with_snapshot(Arc::new(move |read, request, reply| {
                snapshot(read_ports::snapshot_command::<DiskStore>(read, request, reply))
            }))
        } else {
            api
        };
        let (p1, p2, p3, p4) = (push.clone(), push.clone(), push.clone(), push);
        let ask: AskFn = Arc::new(move |q| p1(read_ports::command::<DiskStore>(q)));
        let submit: SubmitFn = Arc::new(move |bytes, reply| p2(read_ports::add_own_command::<DiskStore>(bytes, reply)));
        let own: OwnFn = Arc::new(move |ids, reply| p3(read_ports::own_states_command::<DiskStore>(ids, reply)));
        // The send book's transfers still out, from the pool's own records,
        // so a restart remembers them.
        let own_all: OwnAllFn = Arc::new(move |reply| {
            p4(Box::new(move |cx: &mut Cx<'_, DiskChain>| reply(cx.pool().map(|p| p.own_all()).unwrap_or_default())))
        });
        api.with_ask(ask).with_submit(submit).with_own(own).with_own_all(own_all)
    }

    fn routes(self: &Arc<Self>, peers: Arc<dyn Fn() -> usize + Send + Sync>) -> EngineChainApi {
        let handles = Arc::downgrade(&self.handles);
        let read = Arc::new(move || handles.upgrade().and_then(|h| h.reads.get().and_then(Reads::latest)));
        let run = Arc::downgrade(self);
        let info = Arc::new(move || match run.upgrade() {
            Some(r) => r.info(peers(), None),
            None => ChainOnNode::Off {
                reason: ChainReason::Error,
                detail: "the validator is stopping".into(),
                genesis: None,
                fix: Fix::Release,
            }
            .info(&NodeFacts::none(), 0, None),
        });
        // The identity routes read API mode's hub when it runs, else the
        // node's own, whose submit relays into the pool as API mode's does
        // (a wallet's operation, never this computer's own.log) and whose
        // tx reads the index.
        let handles = Arc::downgrade(&self.handles);
        let push = move |command: Command<DiskChain>| {
            let Some(inboxes) = handles.upgrade().and_then(|h| h.inboxes.get().cloned()) else { return false };
            inboxes.api.push(Peer::Own, command) == Pushed::Queued
        };
        let (p1, p2, p3) = (push.clone(), push.clone(), push);
        let reads = Arc::downgrade(&self.handles);
        let wallet = p3.clone();
        self.local_hub.set_wallet_check(Arc::new(move |q| wallet(read_ports::wallet_command::<DiskStore>(q))));
        self.local_hub.set_driver(chain_api::api_mode::Driver {
            relay: Arc::new(move |bytes, reply| p1(read_ports::add_relayed_command::<DiskStore>(bytes, reply))),
            holds: Arc::new(move |ids, reply| p2(read_ports::holds_command::<DiskStore>(ids, reply))),
            read: Arc::new(move || reads.upgrade().and_then(|h| h.reads.get().and_then(Reads::latest))),
        });
        let ask: AskFn = Arc::new(move |q| p3(read_ports::command::<DiskStore>(q)));
        self.local_hub.set_ask(ask);
        let (api_mode, local) = (self.api_mode.clone(), self.local_hub.clone());
        let hub: chain_api::HubFn = Arc::new(move || {
            Some(api_mode.read().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_else(|| local.clone()))
        });
        // GET /chain/days: the TDH days the driver left in the read, said in
        // the API's words; a request reads no state.
        // POST /chain/eth/prove: the source and settings set_eth_proofs
        // gave, read when a request comes.
        EngineChainApi::new(read, info)
            .with_days(Arc::new(chain_api::days::of_read))
            .with_identity(hub)
            .with_eth_proofs(self.eth_prove_source())
    }
}

impl NodeFacts {
    fn none() -> NodeFacts {
        NodeFacts { registry_domain: [0; 32], has_keys: false }
    }
}

/// `<data>/chain/`: the chain's genesis folder on a devnet, and a folder
/// for each chain tag.
pub fn chain_dir(data: &DataDir) -> PathBuf {
    data.root().join("chain")
}

/// A devnet's genesis folder, which `validator devnet init --chain` writes.
pub fn devnet_genesis_dir(data: &DataDir) -> PathBuf {
    chain_dir(data).join("genesis")
}

/// Opens what the daily node needs of the chain before it starts: the
/// genesis, checked, and `days/` with the TDH feed. Nothing else: the
/// store, the index and the engine open on the chain's own thread once
/// [`ChainRun::begin`] is called, after the daily node and the network
/// start (the node review's H1). Whatever fails, the daily path runs on;
/// the chain says it is off, and why. A panic here is caught as
/// [`ChainRun::begin`]'s thread catches its own: the chain is off and the
/// validator's start goes on to the daily node.
pub fn open(setup: ChainSetup) -> ChainRun {
    let (facts, clock) = (setup.facts.clone(), setup.clock.clone());
    catch_unwind(AssertUnwindSafe(|| open_caught(setup))).unwrap_or_else(|p| {
        let detail = format!("the chain's open panicked: {}", crate::node::panic_message(&*p));
        tracing::warn!("the 6529 chain is off: {detail}");
        let off = ChainOnNode::Off { reason: ChainReason::Error, detail, genesis: None, fix: Fix::Release };
        ChainRun::new(off, facts, Arc::new(NoKeys), clock)
    })
}

/// The chain's devnet TDH list on `network`: only on a devnet (a devnet
/// network whose ID isn't mainnet's, the daily side's rule), and only with
/// its genesis; on any other network `None`, whatever `devnet` holds, so
/// the main network's TDH lists are the export's. The genesis's own check
/// refuses what [`devnet_tdh`] refuses; should it pass one, the chain runs
/// on the replay's wallet list, its test wallets weighing 0, and says so.
fn devnet_tdh_on(
    network: &NetworkParams,
    devnet: Option<&node_api::DevnetGenesis>,
) -> Option<chain_node::engine::daily::derive::DevnetTdh> {
    if network.kind != NetworkKind::Devnet || network.is_mainnet_id() {
        return None;
    }
    match devnet.map(devnet_tdh)? {
        Ok(d) => Some(d),
        Err(why) => {
            tracing::warn!(
                "the devnet's test identities give the chain no TDH list: {why}; its test wallets weigh 0 on the \
                 chain"
            );
            None
        }
    }
}

/// A devnet genesis's test identities as the chain's TDH days weigh them:
/// each identity's wallets and its rank.
fn devnet_tdh(g: &node_api::DevnetGenesis) -> Result<chain_node::engine::daily::derive::DevnetTdh, String> {
    let mut ids = Vec::with_capacity(g.identities.len());
    for (i, id) in g.identities.iter().enumerate() {
        let wallets = id
            .wallets
            .iter()
            .map(|w| keys::Address::parse(w).map(|a| a.0))
            .collect::<Result<Vec<[u8; 20]>, String>>()
            .map_err(|e| format!("identity {i}: {e}"))?;
        ids.push((wallets, id.rank));
    }
    chain_node::engine::daily::derive::DevnetTdh::new(ids)
}

/// A devnet's champion signing service on `network`
/// ([`super::champion_keys`]): only on a devnet (a devnet network whose ID
/// isn't mainnet's) whose genesis names a committee (`[champion_keys]`),
/// the test the validator turns the network's topic on with; on any other
/// network `None`, whatever `devnet` holds. Its folder is under `data`,
/// its messages carry `network_id`, and `signer`'s validator keys sign
/// its holder records and its lists' endorsements, whose aggregates `bls`,
/// the engine's BLS checker, checks. It takes the devnet genesis's scale on
/// a chain [`floor_kind`] knows for the devnet's; on any other the
/// service refuses that scale and doesn't start. Its CHAMPION_LIST
/// records' file ([`super::champion_lists`]) is opened here, before the
/// engine, whose index port keeps it. One that can't be opened, or a
/// champion ID that isn't hex, starts no service, said once, as no
/// committee does: the node takes no part in key creation, and runs on.
fn champion_keys_on(
    network: &NetworkParams,
    data: &DataDir,
    devnet: Option<&node_api::DevnetGenesis>,
    network_id: [u8; 32],
    signer: &Arc<KeystoreSigner>,
    bls: &Arc<dyn NodeBls + Send + Sync>,
) -> Option<super::champion_keys::Setup> {
    if network.kind != NetworkKind::Devnet || network.is_mainnet_id() {
        return None;
    }
    let devnet = devnet?;
    let committee = devnet.champion_keys.clone()?;
    tracing::info!(
        "devnet: champion {}'s signing committee for term {} ({} seats) runs on this node",
        committee.champion_id,
        committee.term,
        committee.seats
    );
    let dir = super::champion_keys::dir_of(data);
    let lists = node_api::hex::parse32(&committee.champion_id)
        .map_err(|e| format!("the devnet genesis's champion_keys.champion_id: {e}"))
        .and_then(|champion| super::champion_lists::Lists::open(&dir, &network_id, &champion));
    let lists = match lists {
        Ok(l) => Arc::new(Mutex::new(l)),
        Err(e) => {
            tracing::warn!(
                "champion keys: the service doesn't start, so this node takes no part in key creation; the chain runs on: {e}"
            );
            return None;
        }
    };
    Some(super::champion_keys::Setup {
        committee,
        network_id,
        dir,
        signer: signer.clone(),
        scale: devnet.scale(),
        kind: floor_kind(network, devnet, &network_id),
        lists,
        bls: bls.clone(),
    })
}

/// Whether the chain whose NETWORK_ID is `chain_id` is devnet `devnet`'s,
/// for the champion service's scale check, fail-closed: `Devnet` only when
/// `network` is a devnet's, its ID is none of mainnet's, no release launch
/// (`6529-chain-k`) has the chain's ID, and the chain is the devnet's own
/// at a launch from 1 to [`genesis::CHAIN_K_MAX`]: the genesis `validator
/// devnet init --chain` writes into the devnet's folder, which a node reads
/// on a devnet only. Mainnet, a fakenet and any chain this node doesn't
/// know for the devnet's are `NotDevnet`.
fn floor_kind(
    network: &NetworkParams,
    devnet: &node_api::DevnetGenesis,
    chain_id: &[u8; 32],
) -> champion_keys::service::NetworkKind {
    let own = |k: u32| crate::devnet_chain::network_id(&crate::devnet_chain::chain_id(&devnet.name, k)) == *chain_id;
    let known = network.kind == NetworkKind::Devnet
        && !network.is_mainnet_id()
        && genesis::chain_k(chain_id).is_none()
        && (1..=genesis::CHAIN_K_MAX).any(own);
    if !known {
        return champion_keys::service::NetworkKind::NotDevnet;
    }
    champion_keys::service::NetworkKind::Devnet
}

/// [`open`]'s work, which may panic.
fn open_caught(setup: ChainSetup) -> ChainRun {
    let ChainSetup {
        network,
        data,
        clock,
        facts,
        signer,
        net,
        outlets,
        sync,
        on_thread,
        on_running,
        bls,
        before_open,
        releases,
        devnet,
        checkpoint,
    } = setup;
    let no_keys: Arc<dyn KeyRing> = Arc::new(NoKeys);
    let bls: Arc<dyn NodeBls + Send + Sync> = bls.unwrap_or_else(|| Arc::new(KeysBls::new()));
    let genesis = match genesis_of(&network, &data, &*bls) {
        Ok(Some(g)) => Arc::new(g),
        Ok(None) => {
            let words = match network.kind {
                NetworkKind::Devnet => "this devnet was made without a chain".to_string(),
                _ => genesis::NO_GENESIS.to_string(),
            };
            return ChainRun::new(ChainOnNode::NoGenesis { detail: words }, facts, no_keys, clock);
        }
        Err(why) => {
            // The genesis didn't check (the identities file among the
            // reasons), but the release's schedule still says when the
            // identity switch is: from its day the TDH days wait rather
            // than group by NFTDelegation.
            let membership = unchecked_switch(&network, &data, &why).map(Arc::new);
            let off = ChainOnNode::Off { reason: ChainReason::Error, detail: why, genesis: None, fix: Fix::Release };
            let mut run = ChainRun::new(off, facts, no_keys, clock);
            run.membership = membership;
            return run;
        }
    };
    // The keys the holder retired, as the node says once it runs
    // (ChainRun::set_retired, before the engine opens): never in the ring.
    let retired = super::keys::Retired::default();
    // A devnet's champion signing service, where its genesis names a
    // committee: made before the ring takes the keystore.
    let champion_keys = champion_keys_on(&network, &data, devnet.as_ref(), *genesis.network_id(), &signer, &bls);
    let keys: Arc<dyn KeyRing> = Arc::new(ChainKeys::new(signer, *genesis.network_id(), retired.clone()));
    let dir = genesis.store_dir(&chain_dir(&data));
    let genesis_day = (genesis.activation_ms() / DAY_MS) as u32;
    // The chain's latest applied TDH day, as the API's read port notes it
    // each pass once the engine runs: OwnDays removes a day's file only
    // below it, so before then it keeps every day.
    let applied = Applied::default();
    let noted = applied.clone();
    let read = applied.clone();
    let own_keys = keys.clone();
    // A devnet's own switch slot from its genesis file, else the release's.
    let devnet_x = devnet.as_ref().and_then(|d| d.chain_tdh_days_from_slot);
    let switch_slot =
        devnet_x.unwrap_or_else(|| chain_node::tdh_from::switch_slot(genesis.network_id(), &genesis.schedule));
    let switch_ms = genesis.schedule.slot_start_ms(switch_slot).unwrap_or(u64::MAX);
    let switch_clock = clock.clone();
    // A devnet's chain weighs its test wallets as the daily side does.
    let devnet_tdh = devnet_tdh_on(&network, devnet.as_ref());
    // Each TDH day's consolidation source: the schedule's identity switch.
    let membership = Arc::new(membership_days(&genesis, &dir));
    let v15_from = membership.v15_from();
    let opened = OwnDays::open(dir.join("days"), genesis_day)
        .map(|d| match devnet_tdh {
            Some(t) => d.on_devnet(t),
            None => d,
        })
        .map(Arc::new)
        .and_then(|d| {
            // The backfill wants no day before the engine has read its head,
            // and counts no match of a block by one of this computer's keys.
            d.set_read(move || read.read());
            d.set_own(move |id| own_key(&*own_keys, id));
            // The days worked out again stay where no older release looks
            // until the switch slot's start on this computer's clock.
            d.set_switch(move || switch_clock.now_millis() >= switch_ms);
            // 0.28.0: from the switch's first tdh-v1.5 day on, a day a
            // release before the switch computed under tdh-v1.4 is set aside
            // and worked out again, before anything reads the days.
            if let Some(from) = v15_from {
                d.set_rule_from(from, crate::stale_rule::rule_v15());
            }
            let feed = Feed::to_own_days_on(d.clone(), move || noted.get(), on_thread.clone())?;
            Ok((d, feed))
        });
    let (days, feed) = match opened {
        Ok(x) => x,
        Err(e) => {
            // A folder that can't be made or written: the holder's disk.
            let detail = format!("the chain's TDH days: {e}");
            // The genesis checked: day C and B_T are known, and a day after
            // C waits for a membership this off chain never keeps.
            let off = ChainOnNode::Off { reason: ChainReason::Error, detail, genesis: Some(genesis), fix: Fix::Disk };
            let mut run = ChainRun::new(off, facts, keys, clock);
            run.membership = Some(membership);
            run.retired = retired;
            return run;
        }
    };
    let mut run = ChainRun::new(ChainOnNode::Opening { genesis: genesis.clone() }, facts, keys.clone(), clock);
    run.retired = retired;
    run.feed = Some(feed);
    run.membership = Some(membership);
    let wired = Wired {
        net,
        outlets,
        sync,
        releases,
        keys,
        applied,
        on_thread,
        before_open,
        closing: run.closing.clone(),
        refetch: run.refetch.clone(),
        own: run.own.clone(),
        joins: run.joins.clone(),
        backup: run.backup.clone(),
        eth_reading: run.eth_reading.clone(),
        eth_differs: run.eth_differs.clone(),
        rule_starts: run.rule_starts.clone(),
        api_mode: run.api_mode.clone(),
        local_hub: run.local_hub.clone(),
        unplanned: run.unplanned.clone(),
        sync_view: run.sync_view.clone(),
        turns: run.turns.clone(),
        attest: run.attest.clone(),
        floor: run.floor.clone(),
        devnet: network.kind == NetworkKind::Devnet && !network.is_mainnet_id(),
        released_committee: network.kind == NetworkKind::Mainnet
            && network.is_mainnet_id()
            && genesis::chain_k(genesis.network_id()) == Some(1),
        champion_keys,
        tdh_from: devnet_x,
        checkpoint: chain_checkpoint_of(
            &genesis,
            network.kind == NetworkKind::Devnet && !network.is_mainnet_id(),
            checkpoint.as_deref(),
        ),
    };
    *run.pending.get_mut().unwrap_or_else(|e| e.into_inner()) =
        Some(Pending { genesis, dir, bls, wired, days, on_running });
    run
}

/// Each own key's chain record read before any duty runs: a key whose
/// record doesn't read is named and signs nothing, as its signer refuses.
/// That is all `Inboxes::floor_loaded` tells the driver. The floor itself
/// is the duties' (`chain_node::driver::start_floor`): in the first pass
/// with a trusted clock and following, before any duty signs with a key,
/// it is written where the key's record is missing or older than the chain
/// shows (P61 8.6, the node's rule). A resume while the chain runs raises
/// the record to the chain's floor as well ([`ChainRun::resume`]).
fn load_floors(keys: &dyn KeyRing, inboxes: &Inboxes<DiskChain>) {
    let (held, errors) = keys.keys();
    for k in &held {
        if let Err(e) = k.signer.load() {
            tracing::warn!(
                "chain key {}: its record doesn't read, so it signs nothing: {e}",
                node_api::hex::h32(&k.key_id)
            );
        }
    }
    for e in errors {
        tracing::warn!("{e}");
    }
    inboxes.floor_loaded();
}

/// The genesis this node runs: `None` when there is none. Its NETWORK_ID
/// is the chain's own, never the daily network's. Its roster's signatures,
/// a v2 roster's daily grants and from rc.18 a v1 roster's chain
/// authorizations, are checked under the daily network's registryDomain:
/// the main family's on the main network, a devnet's own on a devnet (the
/// coordinator's option (a)).
pub(crate) fn genesis_of(network: &NetworkParams, data: &DataDir, bls: &dyn Bls) -> Result<Option<Genesis>, String> {
    // A refused genesis signature says which registryDomain this node used,
    // so a node set up for another network reads apart from a bad file.
    let code = |e: genesis::GenesisError| {
        if e.grant_signature_refused() {
            let d: String = network.registry_domain[..4].iter().map(|b| format!("{b:02x}")).collect();
            format!(
                "{}: {e}. This node checked the genesis signatures under the {} family's registryDomain (0x{d}...); a \
                 node given another network's refuses them.",
                e.code(),
                network.network_family
            )
        } else {
            format!("{}: {e}", e.code())
        }
    };
    if network.kind == NetworkKind::Devnet {
        let dir = devnet_genesis_dir(data);
        if !dir.exists() {
            return Ok(None);
        }
        return genesis::load_dir(&dir, &network.network_id, &network.registry_domain, bls).map(Some).map_err(code);
    }
    match genesis::release(bls, &network.network_id, &network.registry_domain).map_err(code)? {
        Found::Off(_) => Ok(None),
        Found::Genesis(g) => Ok(Some(*g)),
    }
}

/// The ports the validator wires, the keys the duties sign with, and the
/// hook each chain thread runs first.
struct Wired {
    /// Where the open puts the refetch's folder and marker
    /// (`ChainRun::refetch`).
    refetch: Arc<Mutex<Option<(PathBuf, super::refetch::Marker)>>>,
    net: Option<Box<dyn NetPort>>,
    outlets: Option<Outlets>,
    sync: Option<Arc<dyn SyncNet>>,
    releases: Option<Releases>,
    keys: Arc<dyn KeyRing>,
    /// The head's applied TDH day, which the feed's OwnDays reads.
    applied: Applied,
    /// Run first on the `chain` and `chain-days` threads.
    on_thread: Option<OnThread>,
    /// Run before each step ([`ChainSetup::before_open`]).
    before_open: Option<BeforeStep>,
    /// Set when the run drops: the open takes no further step.
    closing: Arc<AtomicBool>,
    /// This computer's accounts ([`ChainRun::set_own`]).
    own: Arc<RwLock<Option<OwnSource>>>,
    /// This computer's daily grants ([`ChainRun::set_join_grants`]).
    joins: Arc<RwLock<Option<JoinSource>>>,
    /// The backup duty's switch ([`ChainRun::set_backup_duty`]).
    backup: Arc<RwLock<Option<BackupSource>>>,
    /// The Ethereum reading ([`ChainRun::set_eth_reading`]).
    eth_reading: Arc<ReadingSlot>,
    /// ETH_HEAD_DIFFERS's state.
    eth_differs: Arc<Mutex<Option<Differs>>>,
    /// The release list's rule starts ([`ChainRun::set_rule_starts`]).
    rule_starts: Arc<RwLock<Option<RuleStartsSource>>>,
    /// API mode's hub ([`ChainRun::api_mode`]).
    api_mode: Arc<RwLock<Option<Arc<chain_api::api_mode::Hub>>>>,
    /// The node's own hub, read-tapped when API mode doesn't run.
    local_hub: Arc<chain_api::api_mode::Hub>,
    /// The planner's failing draws ([`super::unplanned`]).
    unplanned: Arc<super::unplanned::Unplanned>,
    /// Where the sync shell's handle goes once made.
    sync_view: Arc<Mutex<Option<chain_node::sync::SyncHandle>>>,
    /// The own turns' board ([`super::turns::Board`]).
    turns: Arc<super::turns::Board>,
    /// The attester's view ([`ChainRun::tdh_fn`]).
    attest: Arc<Mutex<AttestView>>,
    /// The start floor's view ([`ChainRun::turn_alerts_fn`]).
    floor: Arc<Mutex<FloorView>>,
    /// A devnet's chain: the planner's proposers and each block kept are
    /// logged for the devnet scripts ([`super::devnet_log`]).
    devnet: bool,
    released_committee: bool,
    /// A devnet's champion signing service ([`champion_keys_on`]): `None`
    /// off a devnet and on one whose genesis names no committee.
    champion_keys: Option<super::champion_keys::Setup>,
    /// The chain checkpoint this chain starts from ([`chain_checkpoint_of`]).
    checkpoint: Option<ChainCheckpoint>,
    /// A devnet's own switch slot, which the engine takes in place of the
    /// release's ([`ChainStart::tdh_from`]).
    tdh_from: Option<u64>,
}

/// The chain's store under `dir`, checked against the release's chain
/// checkpoint at a restart (R2's restart half, [`super::refetch`]): a store
/// the checkpoint can't start is closed, set aside, and opened again empty,
/// so the chain is fetched again from the checkpoint. A set-aside a crash
/// cut short is finished first; a disk that can't finish it stops the open,
/// the holder's to fix. A marker an earlier open left is read, and while it
/// stands (until the chain is followed) nothing is set aside again under
/// the same checkpoint.
fn open_checked(
    genesis: &Genesis,
    dir: &Path,
    clock: &Arc<dyn Clock>,
    closing: &AtomicBool,
    checkpoint: Option<&ChainCheckpoint>,
    refetch: &Mutex<Option<(PathBuf, super::refetch::Marker)>>,
) -> Result<DiskStore, OpenError> {
    let open = || {
        DiskStore::open(dir).map_err(|e| OpenError { fix: store_fix(&e), detail: format!("the chain's store: {e}") })
    };
    let disk = |what: &str, e: std::io::Error| OpenError {
        fix: Fix::Disk,
        detail: format!("the chain's store couldn't be set aside to fetch the chain again ({what}): {e}"),
    };
    let done = super::refetch::finish_set_aside(dir).map_err(|e| disk("finishing an earlier set-aside", e))?;
    if let Some(to) = &done.moved {
        tracing::warn!(to = %to.display(), "chain: finished setting the chain store aside");
    }
    for (old, bytes) in &done.removed {
        tracing::warn!(path = %old.display(), mb = bytes / 1_000_000, "chain: removed the chain store set aside before");
    }
    let store = open()?;
    let note = |m: super::refetch::Marker| {
        *refetch.lock().unwrap_or_else(|p| p.into_inner()) = Some((dir.to_path_buf(), m));
    };
    let line = checkpoint.map(ToString::to_string);
    if let Some(m) = super::refetch::marker(dir) {
        // A fetch already under way, its store set aside at an earlier
        // start: never again under the same checkpoint before the chain is
        // followed, so a release that can't take its own chain doesn't set
        // a store aside at every start. A newer release's checkpoint reads
        // the store as any start does.
        let same = line.as_deref().is_none_or(|l| l == m.checkpoint);
        note(m);
        if same {
            return Ok(store);
        }
    }
    let Some(cp) = checkpoint else { return Ok(store) };
    let Ok(sched) = chain_node::driver::clock::ScheduleClock::new(Arc::new(genesis.schedule.clone())) else {
        return Ok(store);
    };
    let fits = fits_schedule(&genesis.schedule, cp);
    let mut now = || trusted_now(clock.as_ref(), closing);
    let Some(why) = super::refetch::refetch_of(&store, genesis.anchor.root, cp, fits, &sched, &mut now) else {
        return Ok(store);
    };
    drop(store);
    // The folder's stamp and the marker's time read the computer's own
    // clock, which a devnet's scaled chain time isn't.
    let wall = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
    let set = super::refetch::set_aside(dir, why, &cp.to_string(), wall).map_err(|e| disk("moving it", e))?;
    tracing::warn!(
        checkpoint = %cp,
        from = %dir.display(),
        to = %set.to.display(),
        mb = set.bytes / 1_000_000,
        "chain: set the chain store aside, to fetch the chain again from the release's checkpoint: {}",
        why.words()
    );
    for (old, bytes) in &set.removed {
        tracing::warn!(path = %old.display(), mb = bytes / 1_000_000, "chain: removed the chain store set aside before");
    }
    if let Some(m) = super::refetch::marker(dir) {
        note(m);
    }
    open()
}

/// The node's time once its clock may sign, waiting up to two minutes for
/// it, the stop's flag read each half second; `None` if it doesn't come.
/// The age at a restart reads only a trusted time.
fn trusted_now(clock: &dyn Clock, closing: &AtomicBool) -> Option<u64> {
    let end = std::time::Instant::now() + Duration::from_secs(120);
    loop {
        if clock.health().may_sign() {
            return Some(clock.now_millis());
        }
        if closing.load(Ordering::Acquire) || std::time::Instant::now() >= end {
            return None;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Each TDH day's consolidation source for a chain of `genesis` whose
/// store is in `dir` (`chain_node::membership`): its schedule's identity
/// switch, with the release's identities file, and the membership kept
/// beside the store. A release need not carry the first identities file
/// once the import has completed in the state it starts from: then the days
/// from day C take tdhDay and B_T from the chain's record, kept after each
/// finalization, and wait until it is kept; never NFTDelegation's grouping.
pub fn membership_days(genesis: &Genesis, dir: &Path) -> chain_node::membership::Days {
    use chain_node::membership::{dir_beside, first_import, Days, Keeper, Switch};
    let keeper = Keeper::new(dir_beside(dir));
    let first = first_import(genesis.schedule.entries());
    let days = match Switch::of(&genesis.schedule, genesis.anchor.start.imports.identities()) {
        Ok(switch) => {
            if let Some(s) = switch {
                tracing::info!(
                    day_c = s.day_c,
                    freeze_block = s.freeze_block,
                    "chain: TDH groups wallets by the events up to the freeze block on day C and by the chain's \
                     membership after it"
                );
            }
            Days::new(switch, keeper.clone())
        }
        // A switch whose file this node can't read: from day C the days
        // take tdhDay and B_T from the chain's record once it is kept, and
        // wait until then, never NFTDelegation's grouping (a root no other
        // node signs).
        Err(why) => match first {
            Some((day_c, _)) => {
                tracing::warn!(
                    day_c,
                    "chain: the identity switch's file isn't in this release, so TDH days from C take the chain's \
                     record and wait for it: {why}"
                );
                Days::without_file(day_c, why, keeper.clone())
            }
            None => Days::new(None, keeper.clone()),
        },
    };
    match first {
        Some((_, hash)) => days.with_import_hash(hash),
        None => {
            // A kept switch with no import in the schedule: another chain's
            // file in this folder, or a release older than the chain's
            // import. Never read; said once.
            if keeper.switch().is_some() {
                tracing::warn!(
                    "chain: this store's membership folder holds an identity switch, and this release's schedule \
                     has no identity import; TDH groups every day by NFTDelegation's events"
                );
            }
            days
        }
    }
}

/// The identity switch of a chain whose genesis didn't check: day C from
/// the release's own schedule file (a devnet's from its genesis folder), no
/// identities file. `None` when no schedule reads or none sets a switch.
fn unchecked_switch(network: &NetworkParams, data: &DataDir, why: &str) -> Option<chain_node::membership::Days> {
    use chain_node::membership::{first_import, Days, Keeper};
    let bytes = match network.kind {
        NetworkKind::Devnet => std::fs::read(devnet_genesis_dir(data).join(genesis::RELEASE_SCHEDULE)).ok()?,
        _ => chain_node::release_schedule::CARRIED.to_vec(),
    };
    let entries = chain_tx::schedule::decode_schedule_file(&bytes).ok()?;
    let (day_c, _) = first_import(&entries)?;
    tracing::warn!(day_c, "chain: the genesis didn't check, so TDH days from the identity switch's day C wait: {why}");
    // No chain runs here, so nothing is kept and the days from C wait: no
    // import hash is set, so no kept switch ever counts.
    Some(Days::without_file(day_c, why, Keeper::new(chain_dir(data).join("membership-unchecked"))))
}

impl ChainRun {
    /// The days TDH groups wallets by this chain's identities
    /// ([`crate::standing::IdentityDays`]): from the identity switch's first
    /// tdh-v1.5 day ([`chain_node::membership::Days::v15_from`]), each with
    /// maxWalletsPerIdentity (0x0613) in the genesis's schedule at the
    /// day's start. `None` with no switch.
    pub fn identity_days(&self) -> Option<crate::standing::IdentityDays> {
        let days = self.membership.clone()?;
        // v15_from may read the kept switch (and day C + 1's membership):
        // asked again at most every ten minutes.
        let kept: Arc<Mutex<FromRead>> = Arc::default();
        let from = move || {
            let mut k = kept.lock().unwrap_or_else(|p| p.into_inner());
            match *k {
                Some((at, v)) if at.elapsed() < IDENTITY_DAYS_REREAD => v,
                _ => {
                    let v = days.v15_from();
                    *k = Some((std::time::Instant::now(), v));
                    v
                }
            }
        };
        let genesis = self.genesis.clone();
        let max_wallets = move |day: u32| max_wallets_on(&genesis.as_ref()?.schedule, day);
        Some(crate::standing::IdentityDays { from: Arc::new(from), max_wallets: Arc::new(max_wallets) })
    }

    /// The daily path's consolidation port (P26 §6.0): this chain's
    /// identity switch and kept membership, read from the schedule even when
    /// the chain is off (the days from the switch then wait); with no
    /// genesis or schedule at all, every day groups by the events up to B_N.
    pub fn consolidations(&self) -> Arc<dyn node_api::ports::Consolidations> {
        match &self.membership {
            Some(days) => Arc::new(ChainSwitch(days.clone())),
            None => Arc::new(no_chain::NoSwitch),
        }
    }

    /// The Ethereum fork horizon in force at a Unix time (seconds) on this
    /// chain's schedule (`crate::eth_horizon::eth_horizon`), read even when
    /// the chain is off; `None` with no genesis, where this release's date
    /// stands.
    pub fn eth_horizon(&self) -> Option<node_api::HorizonAt> {
        let genesis = self.genesis.clone()?;
        Some(Arc::new(move |now| crate::eth_horizon::eth_horizon(&genesis.schedule, now)))
    }
}

/// How often [`ChainRun::identity_days`] asks again which day TDH starts
/// grouping by the chain's identities.
const IDENTITY_DAYS_REREAD: std::time::Duration = std::time::Duration::from_secs(600);

/// The first identity-grouped day [`ChainRun::identity_days`] last read,
/// and when.
type FromRead = Option<(std::time::Instant, Option<u32>)>;

/// maxWalletsPerIdentity (0x0613) in `schedule`'s rule set in force at TDH
/// day `day`'s start; `None` before the schedule starts.
pub fn max_wallets_on(schedule: &Schedule, day: u32) -> Option<usize> {
    let rules = schedule.rules_at(schedule.slot_at_ms(u64::from(day).saturating_mul(DAY_MS))?)?;
    Some(usize::from(rules.max_wallets_per_identity))
}

/// [`chain_node::membership::Days`] as the daily path's port.
pub struct ChainSwitch(pub Arc<chain_node::membership::Days>);

impl node_api::ports::Consolidations for ChainSwitch {
    fn source_of(&self, day: u32) -> Result<tdh_core::consolidation::Source, String> {
        self.0.source_of(day)
    }
}

/// The port of a node with no chain: the events up to B_N every day.
mod no_chain {
    #[derive(Clone, Copy, Debug)]
    pub struct NoSwitch;

    impl node_api::ports::Consolidations for NoSwitch {
        fn source_of(&self, _day: u32) -> Result<tdh_core::consolidation::Source, String> {
            Ok(tdh_core::consolidation::Source::Events)
        }
    }
}

/// The store, the index and the engine under `dir`, on the `chain-open`
/// thread: a restart's replay and an index rebuild run here.
fn open_on(
    genesis: &Arc<Genesis>,
    dir: &Path,
    clock: Arc<dyn Clock>,
    bls: Arc<dyn NodeBls + Send + Sync>,
    wired: Wired,
    days: Arc<OwnDays>,
    handles: &Handles,
) -> Result<(Started<DiskStore>, Reads), OpenError> {
    let Wired {
        refetch,
        net,
        outlets,
        sync,
        releases,
        keys,
        applied,
        on_thread,
        before_open,
        closing,
        own,
        joins,
        backup,
        eth_reading,
        eth_differs,
        rule_starts,
        api_mode,
        local_hub,
        unplanned,
        sync_view,
        turns,
        attest,
        floor,
        devnet,
        released_committee,
        champion_keys,
        checkpoint,
        tdh_from,
    } = wired;
    // Before each step: a test's long step, then the drop's check. A run
    // dropped meanwhile takes no further step, so its drop waits for one
    // step at most, and the store, if this open took it, closes on the way
    // out: the next run's open meets no lock.
    let step = |s: OpenStep| -> Result<(), OpenError> {
        if let Some(f) = &before_open {
            f(s);
        }
        if closing.load(Ordering::Acquire) {
            return Err(OpenError::release("the validator is stopping".into()));
        }
        Ok(())
    };
    step(OpenStep::Store)?;
    let store = open_checked(genesis, dir, &clock, &closing, checkpoint.as_ref(), &refetch)?;
    step(OpenStep::Index)?;
    let schedule = Arc::new(genesis.schedule.clone());
    let index = open_index(&store, &genesis.schedule, &dir.join("index"), clock.now_millis())?;
    // The devnet gate's restart check reads this line after the daily
    // node's and the network's.
    tracing::info!(tag = %genesis.tag_hex(), "the 6529 chain's store is open");
    let entry0 =
        genesis.schedule.rules(0).ok_or_else(|| OpenError::release("the chain's schedule has no entry 0".into()))?;
    let txs = mempool(entry0, &dir.join("mempool"), clock.now_millis())?;
    // This computer's accounts come at each pass, before the read is built
    // (WithApplied).
    let (ix, rd, reads) = read_ports::ports(index, schedule, Vec::new());
    // The TDH days in each read take this computer's own result and
    // attestation from the attester's view (rule version 5).
    let rd = rd.with_attest(attest.clone());
    let own = OwnRefresh { source: own, reads: reads.clone(), last: None, failing: false };
    let read = WithApplied { inner: rd, applied, own };
    let time: Arc<dyn Time> = Arc::new(NodeTime(clock.clone()));
    // The vote shell first: it checks and sums the network's pieces and
    // this node's own (the voter's go out through the shell's own_out, so
    // they count in this node's fork choice too), and the proposer merges
    // its running sums into VOTES.
    let sums = SharedSums::new(Sums::new(*genesis.network_id()));
    // Sync, and its follow machine, which 8.7's count in the vote shell
    // stops (P61 3.3): the release list fetched for it when given. The
    // follow machine's wait for a first peer status is [`alone_ms`]'s.
    let alone = alone_ms(&genesis.schedule, clock.now_millis());
    // The release's chain checkpoint: sync walks down from it on a new
    // store; a store that holds it gives fork choice its chain at once.
    let old = checkpoint.as_ref().map(|c| (c.epoch, c.root, c.tdh_day));
    let (sync_release, release) = checkpoint.map_or((None, None), |c| releases_of(&store, &c));
    // When the run uses this checkpoint, the days at or below its TDH day
    // come from the chain as old days once the engine trusts it
    // (OwnDays::set_checkpoint, Daily::trusted_release): the backfill wants
    // none of them, and none is missing.
    if let Some((epoch, root, day)) = old_days_of(old, sync_release.as_ref(), release.as_ref()) {
        days.set_checkpoint(epoch, root, day);
    }
    // The line's epoch against its block's slot: fork choice leaves out a
    // release whose block comes after its epoch's first slot (the driver
    // counts it); say so here, where there is a log.
    if let Some(r) = &release {
        if genesis.schedule.epoch_first_slot(r.epoch).is_some_and(|first| first < r.slot) {
            tracing::warn!(
                epoch = r.epoch,
                slot = r.slot,
                "chain: the release's chain checkpoint names an epoch its block comes after; fork choice doesn't take it"
            );
        }
    }
    let sync = sync.map(|n| {
        let mut cfg = SyncCfg::default();
        cfg.follow.alone_ms = alone;
        // The release list's rule starts, read through the run's slot, so a
        // source set after the open is read too.
        let starts = rule_starts.clone();
        let shell = SyncShell::new(n, cfg, sync_release)
            .with_kept_stop(dir.join(FOLLOW_STOP), node_api::RELEASE, genesis.schedule.entries().len())
            .with_rule_starts(Arc::new(move |chain: &[u8; 32]| {
                let source = starts.read().unwrap_or_else(|e| e.into_inner()).clone()?;
                source(chain)
            }));
        match releases {
            Some(r) => shell.with_releases(r),
            None => shell,
        }
    });
    let follow = sync.as_ref().map(SyncShell::handle);
    *sync_view.lock().unwrap_or_else(|p| p.into_inner()) = follow.clone();
    let (outlets, votes) = match outlets {
        Some(Outlets { blocks, votes, verdicts }) => {
            let mut shell = VoteShell::new(verdicts, sums.clone(), Box::new(KeysSigSum));
            if let Some(h) = follow {
                shell = shell.with_stop(Box::new(move |target| {
                    tracing::warn!(
                        epoch = target.epoch,
                        root = %node_api::hex::h32(&target.root),
                        "more than two thirds of the chain's weight voted for a block this release can't hold as \
                         valid; fetching the release list before the chain stops following (P61 8.7)"
                    );
                    h.unfollowable(target)
                }));
            }
            let own: Box<dyn VoteOut> = Box::new(shell.own_out(votes));
            (Some((blocks, own)), Some(Box::new(shell) as Box<dyn VotePort<DiskChain>>))
        }
        None => (None, None),
    };
    let storage = (handles.storage_enabled && outlets.is_some())
        .then(|| handles.storage.get_or_init(|| Arc::new(StoreInbox::new(Arc::new(genesis.schedule.clone())))).clone());
    let watches = Watches { unplanned, turns, joins, backup, attest, floor, eth_reading, eth_differs, storage };
    let lists = champion_keys.as_ref().map(|s| s.lists.clone());
    let duties = duties(
        &genesis.schedule,
        days.clone(),
        &keys,
        outlets,
        sums,
        time.clone(),
        watches,
        devnet,
        released_committee,
        champion_keys,
    );
    // The duties port is always wired; its proposer only with an outlet for
    // its blocks.
    let proposes = duties.proposer.is_some();
    let sync = sync.map(|s| Box::new(s) as Box<dyn SyncPort<DiskChain>>);
    let index: Box<dyn IndexPort<DiskChain>> = super::devnet_log::index(Box::new(ix), devnet);
    // A champion signing service's CHAMPION_LIST records, kept as the chain
    // finalizes them, inside API mode's tap, which hands finalizing on.
    let index = match lists {
        Some(lists) => super::champion_lists::index(index, lists),
        None => index,
    };
    let read: Box<dyn ReadPort<DiskChain>> = Box::new(read);
    // API mode's taps, when it runs: the feed's and the views' halves on
    // the driver thread (chain_api::api_mode::taps). Without it, the views'
    // half alone over the node's own hub, for the local API's identity
    // routes: two state forks (pointer copies) when the head or the
    // finalized block moved, and a TDH day's lists once a day; no head
    // feed blocks, as that hub has no feed.
    let hub = api_mode.read().unwrap_or_else(|e| e.into_inner()).clone();
    let (index, read): (Box<dyn IndexPort<DiskChain>>, Box<dyn ReadPort<DiskChain>>) = match hub {
        Some(hub) => (
            Box::new(chain_api::api_mode::taps::IndexTap::new(index, hub.clone())),
            Box::new(chain_api::api_mode::taps::ReadTap::new(read, hub)),
        ),
        None => (index, Box::new(chain_api::api_mode::taps::ReadTap::new(read, local_hub))),
    };
    let ports: Ports<DiskChain> = Ports {
        duties: Some(Box::new(duties)),
        votes,
        sync,
        net,
        txs: Some(Box::new(txs)),
        index: Some(index),
        read: Some(read),
    };
    step(OpenStep::Start)?;
    let membership = Some(
        chain_node::membership::Keeper::new(chain_node::membership::dir_beside(dir))
            .with_grants(handles.grants.clone()),
    );
    let started = start(ChainStart {
        membership,
        genesis: genesis.clone(),
        store,
        daily: days.clone(),
        bls,
        time,
        ports,
        caps: Caps::default(),
        on_thread,
        release,
        tdh_from,
    })
    .map_err(|e| OpenError { fix: start_fix(&e), detail: e.to_string() })?;
    let started = Started { proposer: proposes, ..started };
    days.set_prev_lists(prev_lists(Arc::downgrade(&started.inboxes)));
    days.set_follow_chain(follow_chain(genesis.schedule.clone()));
    wake_on_days(&days, &started.inboxes);
    Ok((started, reads))
}

/// Each day OwnDays writes from now on wakes the engine's driver, whose
/// next pass judges the blocks waiting for that day (`Inboxes::tdh_waker`)
/// and gives each the verdict its import after the write would give: in,
/// or invalid when the day doesn't match its item. Before, nothing did: a
/// block applying a day that came before this node had written the day
/// waited for it until a restart, and the chain here followed nothing past
/// it. A day written between the engine's open and now is judged at the
/// first pass.
fn wake_on_days(days: &OwnDays, inboxes: &Arc<Inboxes<DiskChain>>) {
    days.set_on_written(inboxes.tdh_waker());
    inboxes.tdh_ready();
}

/// The mempool's shell over `dir/own.log` (ENGINE.md 5 and 6). The hold's
/// random wait is keyed by a secret drawn for each run and never written,
/// so no peer can tell when a transaction becomes eligible here. The shell
/// starts from `rules`, entry 0's, and no base fees; the driver's first
/// pass moves it to its head, which gives the next slot's values, before
/// anything is judged.
///
/// A damaged own.log is salvaged (`own_log::salvage`): every record that
/// still checks is kept, before the damage and after it, so the own
/// transactions it held are offered again, and the damaged file is copied
/// aside named with `now_ms`, never over an earlier copy. The chain runs
/// on, and the log line says what was kept and lost. Any other failure
/// keeps the chain off, with its reason and who fixes it; the daily path
/// runs on either way. own.log's reads and writes, the salvage's among
/// them, are the holder's disk; the hold secret, from the system's random
/// source, and damage still there after a salvage are a release's.
fn mempool(rules: &chain_tx::Rules, dir: &Path, now_ms: u64) -> Result<ShellPort, OpenError> {
    let mut secret = [0u8; 32];
    getrandom::getrandom(&mut secret).map_err(|e| OpenError::release(format!("the mempool's hold secret: {e}")))?;
    let path = dir.join("own.log");
    let open = || Shell::open(&path, Cfg::new(secret), MempoolRules::from(rules), 0, 0);
    let (shell, opened) = match open() {
        Err(OwnLogError::Damaged { offset }) => {
            let s = own_log::salvage(&path, now_ms).map_err(|e| OpenError {
                fix: Fix::Disk,
                detail: format!("the chain's own.log is damaged at byte {offset} and can't be salvaged: {e}"),
            })?;
            tracing::warn!(
                "the chain's own.log was damaged at byte {offset}. It kept {} own transactions, {} of them waiting to go out again, and lost {} bytes. The damaged file is kept as {}.",
                s.kept,
                s.held,
                s.lost_bytes,
                s.aside.display()
            );
            open()
        }
        other => other,
    }
    .map_err(|e| OpenError { fix: own_log_fix(&e), detail: format!("the chain's own.log: {e}") })?;
    if opened.torn > 0 {
        tracing::info!("the chain's own.log: a torn last record of {} bytes was cut", opened.torn);
    }
    Ok(ShellPort::new(shell))
}

/// Who fixes an own.log that didn't open: its reads and writes are the
/// holder's disk; damage still there after a salvage is a release's.
fn own_log_fix(e: &OwnLogError) -> Fix {
    match e {
        OwnLogError::Io(_) => Fix::Disk,
        OwnLogError::Damaged { .. } => Fix::Release,
    }
}

/// The chain's latest applied TDH day, `Meta.tdhCycleCurrent` at the
/// engine's head, as the last pass read it; `None` before a day is
/// applied. OwnDays removes a day's file only below it, so a halt never
/// loses a day the chain has still to apply.
#[derive(Clone, Debug)]
pub struct Applied(Arc<AtomicU32>);

/// [`Applied`] before the engine's first read of its head: told apart from
/// 0, the head state's own "no TDH day applied yet".
const NOT_READ: u32 = u32::MAX;

impl Default for Applied {
    fn default() -> Applied {
        Applied(Arc::new(AtomicU32::new(NOT_READ)))
    }
}

impl Applied {
    /// The latest applied day; `None` before the first, or before the
    /// engine's first read.
    pub fn get(&self) -> Option<u32> {
        Some(self.0.load(Ordering::Acquire)).filter(|d| *d != 0 && *d != NOT_READ)
    }

    /// Whether the engine has read its head's applied day at least once.
    pub fn read(&self) -> bool {
        self.0.load(Ordering::Acquire) != NOT_READ
    }

    fn set(&self, day: u32) {
        self.0.store(day, Ordering::Release);
    }
}

/// The head state's applied TDH day: 0 until the first is applied.
pub fn applied_day(state: &chain_state::State) -> u32 {
    chain_exec::typed::get::<Meta, _>(state, &chain_state::keys::meta()).map_or(0, |m| m.tdh_cycle_current)
}

/// The API's read port, which also notes the head's applied TDH day and
/// takes this computer's accounts each pass, on the driver's thread.
struct WithApplied<R> {
    inner: R,
    applied: Applied,
    own: OwnRefresh,
}

impl<R: ReadPort<DiskChain>> ReadPort<DiskChain> for WithApplied<R> {
    fn publish(&mut self, chain: &DiskChain, choice: &Choice, now: Now) {
        self.applied.set(applied_day(chain.tree().head_state()));
        self.own.refresh();
        self.inner.publish(chain, choice, now);
    }
}

/// This computer's accounts from [`ChainRun::set_own`]'s source into the
/// read's handle, when they changed.
struct OwnRefresh {
    source: Arc<RwLock<Option<OwnSource>>>,
    reads: Reads,
    /// The list last handed on.
    last: Option<Vec<OwnAccount>>,
    /// The source panicked at the last call: said once, until it reads
    /// again.
    failing: bool,
}

impl OwnRefresh {
    fn refresh(&mut self) {
        let Some(source) = self.source.read().unwrap_or_else(|e| e.into_inner()).clone() else { return };
        match catch_unwind(AssertUnwindSafe(|| source())) {
            Ok(own) => {
                self.failing = false;
                if self.last.as_ref() != Some(&own) {
                    self.reads.set_own(own.clone());
                    self.last = Some(own);
                }
            }
            Err(p) => {
                if !self.failing {
                    tracing::warn!(
                        "the chain's awards can't read this computer's accounts: {}; the last ones stay",
                        crate::node::panic_message(&*p)
                    );
                }
                self.failing = true;
            }
        }
    }
}

/// The start floor's margin: twice the clock's largest offset, since this
/// computer and another that ran the key may each be that far off true
/// time (`chain_node::driver::start_floor`).
pub const START_FLOOR_MARGIN_MS: u64 = 2 * node_api::clock::CLOCK_MAX_OFFSET_SECS.unsigned_abs() * 1_000;

/// The duties (ENGINE.md 5): the key ring's step (a key made on this
/// computer while the node runs joins the duties within a slot, held), the
/// planner (the engine's draw of each epoch's plan on the head's chain),
/// then the start floor, which holds each own key until its floor is
/// written where its record is missing or older than the chain shows, then
/// the proposer and the voter, each signing through this computer's chain
/// signers (the keys the ring holds), the proposer's blocks and the voter's pieces going
/// out through `outlets`. The proposer merges the vote shell's running
/// sums into VOTES, and its own turns and what came of each are logged
/// ([`super::turns`]). On a devnet the planner's draw logs each epoch's
/// proposers ([`super::devnet_log`]), and each failing draw is logged
/// and alerted ([`super::unplanned`]). Then the joiner, and the attester
/// (TDH attestations under rule version 5), whose view the TDH days'
/// alerts read ([`ChainRun::tdh_fn`]). Last, a devnet's champion signing
/// service where `champion_keys` gives one ([`super::champion_keys`]).
#[allow(clippy::too_many_arguments)]
fn duties(
    sched: &Schedule,
    days: Arc<OwnDays>,
    keys: &Arc<dyn KeyRing>,
    outlets: Option<(Box<dyn Publish>, Box<dyn VoteOut>)>,
    sums: SharedSums,
    time: Arc<dyn Time>,
    watches: Watches,
    devnet: bool,
    released_committee: bool,
    champion_keys: Option<super::champion_keys::Setup>,
) -> Duties<DiskChain> {
    let Watches { unplanned, turns, joins, backup, attest, floor, eth_reading, eth_differs, storage } = watches;
    let (signer, errors) = duty_signer(&**keys);
    for e in &errors {
        tracing::warn!("{e}");
    }
    let mut d = Duties::new(Shared { signer, ..Shared::default() });
    // Each failing draw logged once and alerted (CHAIN_UNPLANNED), while
    // this computer has keys: the ring's now, a key made since the start
    // among them.
    let has_keys: Arc<dyn Fn() -> bool + Send + Sync> = {
        let ring = keys.clone();
        Arc::new(move || !ring.keys().0.is_empty())
    };
    let draw =
        super::unplanned::WatchedDraw { inner: super::devnet_log::draw(devnet), watch: unplanned, keys: has_keys };
    d.planner = Some(Box::new(Planner::new(Box::new(draw))));
    // No own key signs before its start floor is written where its record
    // is missing or older than the chain shows (chain_node's start_floor),
    // in the first pass with a trusted clock and following.
    d.with_start_floor(Box::new(StartFloor::new(Box::new(EngineWitness), START_FLOOR_MARGIN_MS, floor.clone())));
    // A key made while the node runs (setup's) joins the duties within a
    // slot, held until the start floor's step above has floored it as it
    // floors a key at start; one gone from the ring leaves them. A key that
    // signs nothing for two minutes while the node follows is named in the
    // start floor's view, for CHAIN_KEY_IDLE.
    let step = Reconcile::new(ring_keys(keys.clone())).with_retired(ring_retired(keys.clone()));
    d.with_key_ring(Box::new(step.with_said(&errors).with_view(floor)));
    if let Some((blocks, votes)) = outlets {
        let notes: Arc<Mutex<Vec<chain_node::driver::proposer::Note>>> = Arc::default();
        let sched = Arc::new(sched.clone());
        // A block whose build ends past blockSendMs isn't signed.
        let proposer = Proposer::new(sched.clone(), days, Arc::new(KeysSigSum), Arc::new(sums), blocks, notes.clone());
        // The backup duty (P61 8.2) while the newest verified release list
        // leaves it on; on until a source is set.
        let switch: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
            let source = backup.read().unwrap_or_else(|e| e.into_inner()).clone();
            source.is_none_or(|on| on())
        });
        let mut proposer = proposer.with_backup_switch(switch);
        if let Some(storage) = storage {
            proposer = proposer.with_store_inbox(storage);
        }
        // Rule version 18: a proposer carries a committed head's events from
        // this computer's own Ethereum reading.
        let reading: Arc<dyn EthReading> = eth_reading.clone();
        proposer = proposer.with_eth_reading(reading);
        // A devnet's knob: own proposer blocks published late, signed on
        // time (the backup's scenario G3). Never read on another network.
        if devnet {
            let delay = std::env::var(DEVNET_BLOCK_DELAY_MS).ok().and_then(|v| v.trim().parse::<u64>().ok());
            if let Some(ms) = delay.filter(|ms| *ms > 0) {
                tracing::warn!("devnet: own proposer blocks are published {ms} ms after they are signed");
                proposer = proposer.with_publish_delay(ms);
            }
        }
        // Its turns, what came of each and why, in the log; a turn too late
        // says where its time went, from the proposer's own clock.
        let watched = super::turns::Turns::new(Box::new(proposer.with_clock(time.clone())), notes, turns, time, sched);
        d.proposer = Some(Box::new(watched));
        d.voter = Some(Box::new(Voter::new(Box::new(KeysSigSum), votes)));
    }
    // This computer's own joins and rejoins under rule version 2, in the
    // log (super::joins).
    d.joiner = Some(Box::new(Joiner::new(join_picks(joins), Box::new(super::joins::log))));
    // TDH attestations under rule version 5: the network's checked before
    // they are passed on, and this computer's own signed with its chain
    // keys and sent. On every node, outlets or not: one with no key signs
    // nothing and still checks the network's. Before rule version 5 it
    // takes none and signs none, and its view says so.
    d.attester = Some(Box::new(Attester::new(Arc::new(sched.clone()), attest)));
    // Ethereum head attestations under rule version 13: the network's
    // checked and pooled for the proposer's pick, and this computer's own
    // signed from its Ethereum reading. Before rule version 13 it takes
    // none and signs none; with no reading wired yet it signs none.
    let mut eth = EthAttester::new(Arc::new(sched.clone()), eth_reading);
    eth.view = eth_differs;
    d.eth_attester = Some(Box::new(eth));
    // A devnet's champion signing service: it signs no block, vote or
    // attestation, and no chain rule reads what it does.
    if let Some(setup) = champion_keys {
        d.champion_keys = Some(Box::new(super::champion_keys::ChampionKeys::new(setup)));
    } else if released_committee {
        d.champion_keys = Some(Box::new(super::committee::relay::Relay::default()));
    }
    d
}

/// The joiner's picks from [`ChainRun::set_join_grants`]'s source, each
/// grant in the Authorization form RosterFile v2 seats it by. None until
/// it is set; a source that panics gives none this time, logged once
/// until it reads again.
fn join_picks(source: Arc<RwLock<Option<JoinSource>>>) -> Picks {
    let failing = AtomicBool::new(false);
    Arc::new(move || {
        let Some(f) = source.read().unwrap_or_else(|e| e.into_inner()).clone() else { return Vec::new() };
        match catch_unwind(AssertUnwindSafe(|| f())) {
            Ok(grants) => {
                failing.store(false, Ordering::Relaxed);
                grants.iter().map(chain_node::grant_roster::authorization_of).collect()
            }
            Err(p) => {
                if !failing.swap(true, Ordering::Relaxed) {
                    tracing::warn!(
                        "the 6529 chain's joiner can't read this computer's daily grants: {}; it sends none until \
                         they read",
                        crate::node::panic_message(&*p)
                    );
                }
                Vec::new()
            }
        }
    })
}

/// The keys the start floor's view names, each as its keyId's first 4
/// bytes: those it couldn't check against the chain, signing with their
/// saved chain record or attesting with their saved attest record alone;
/// those waiting, and whether for a justified checkpoint; and those that
/// haven't started signing, each with why.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FloorKeys {
    signing: Vec<String>,
    attesting: Vec<String>,
    waiting: Vec<String>,
    for_justified: bool,
    idle: Vec<(String, node_api::chain_off::KeyIdle)>,
}

/// Why an own key hasn't started signing, in CHAIN_KEY_IDLE's words: its
/// start floor's write failing, its signing files not opening (each with
/// the error), or no reason named.
fn idle_why(why: &chain_node::driver::start_floor::IdleWhy) -> node_api::chain_off::KeyIdle {
    use chain_node::driver::start_floor::IdleWhy;
    use node_api::chain_off::KeyIdle;
    match why {
        IdleWhy::Unwritten(e) => KeyIdle::CantSave(e.clone()),
        IdleWhy::Unopened(e) => KeyIdle::CantOpen(e.clone()),
        IdleWhy::Held => KeyIdle::Unknown,
    }
}

/// The start floor's alerts, each at AL3 while its view names a key:
/// CHAIN_RECORD_UNCHECKED for a key whose record it couldn't check against
/// the chain, for the rest of the run, the view being the run's, so the
/// next start that checks it clears it; CHAIN_KEY_WAITING for a key held
/// while its floor waits, cleared the pass it signs. And at AL2,
/// CHAIN_KEY_IDLE for a key that hasn't started signing two minutes after
/// it could, the node following the chain (its start floor not written, or
/// its signer not open: chain_node's keyring::Reconcile), one sentence a
/// reason, cleared the pass it signs. It never waits on the chain's
/// thread: while the view's lock is held it gives the keys it read last,
/// kept in `last`.
fn floor_alerts(
    floor: &Mutex<FloorView>,
    last: &Mutex<FloorKeys>,
) -> Vec<(&'static str, node_api::types::AlertLevel, String)> {
    use node_api::chain_off::{
        key_waiting, keys_idle, record_unchecked, CHAIN_KEY_IDLE, CHAIN_KEY_WAITING, CHAIN_RECORD_UNCHECKED,
    };
    let short = |k: &chain_tx::hash::B32| keys::hex::encode0x(&k[..4]);
    let read = |v: &FloorView| FloorKeys {
        signing: v.unchecked.iter().filter(|u| !u.attest_only).map(|u| short(&u.key)).collect(),
        attesting: v.unchecked.iter().filter(|u| u.attest_only).map(|u| short(&u.key)).collect(),
        waiting: v.waiting.iter().map(short).collect(),
        for_justified: v.waiting_for == Some(Wait::Justified),
        idle: v.idle.iter().map(|i| (short(&i.key), idle_why(&i.why))).collect(),
    };
    let mut last = last.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    match floor.try_lock() {
        Ok(v) => *last = read(&v),
        Err(std::sync::TryLockError::Poisoned(p)) => *last = read(&p.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => {}
    }
    let al3 = node_api::types::AlertLevel::AL3;
    let mut out = Vec::new();
    if !last.signing.is_empty() || !last.attesting.is_empty() {
        out.push((CHAIN_RECORD_UNCHECKED, al3, record_unchecked(&last.signing, &last.attesting)));
    }
    if !last.waiting.is_empty() {
        out.push((CHAIN_KEY_WAITING, al3, key_waiting(&last.waiting, last.for_justified)));
    }
    if !last.idle.is_empty() {
        out.push((CHAIN_KEY_IDLE, node_api::types::AlertLevel::AL2, keys_idle(&last.idle)));
    }
    out
}

/// The attester's view as the TDH days' alerts read it
/// ([`node_api::tdh_alerts::Attested`]).
fn attested_of(v: &AttestView) -> node_api::tdh_alerts::Attested {
    use node_api::tdh_alerts::{Attested, AttestedDay};
    Attested {
        in_force: v.in_force,
        applied: v.applied,
        next: v.next,
        signs: v.signs,
        keys: v.keys,
        lists_wait: v.lists_wait,
        days: v
            .days
            .iter()
            .map(|d| AttestedDay {
                day: d.day,
                own_root: d.own_root,
                applied_root: d.applied_root,
                passing_root: d.passing_root,
                signed_ms: d.signed_ms,
                abstained: d.abstained,
                included: d.included,
                closed_at_start: d.closed_at_start,
            })
            .collect(),
    }
}

/// What the duties report to and read: the planner's failing draws, the
/// own turns' board, the joiner's daily grants, the backup duty's switch
/// the attester's view and the start floor's.
struct Watches {
    storage: Option<Arc<StoreInbox>>,
    unplanned: Arc<super::unplanned::Unplanned>,
    turns: Arc<super::turns::Board>,
    joins: Arc<RwLock<Option<JoinSource>>>,
    backup: Arc<RwLock<Option<BackupSource>>>,
    attest: Arc<Mutex<AttestView>>,
    floor: Arc<Mutex<FloorView>>,
    eth_reading: Arc<ReadingSlot>,
    eth_differs: Arc<Mutex<Option<Differs>>>,
}

/// The API's index: opened, or rebuilt from the store's finalized chain
/// when a log is damaged (the damaged files moved aside). Damage or a torn
/// tail in `extra.log`, which never fails the open, is warned of; for
/// each block left without a record, the accounts its transactions name
/// are read again from the store's blocks and written back
/// (`refill_named`). Then the ratings an earlier release kept without
/// naming whom they rate are named from the store's blocks, an open's
/// budget at a time (`backfill_after_open`).
fn open_index(
    store: &DiskStore,
    sched: &chain_tx::schedule::Schedule,
    dir: &Path,
    now_ms: u64,
) -> Result<Index, OpenError> {
    let failed = |e: IndexError| OpenError { fix: index_fix(&e), detail: format!("the chain's index: {e}") };
    match Index::open(dir) {
        Ok((mut index, opened)) => {
            if opened.firsts_damaged {
                tracing::warn!(
                    "the chain's index had a damaged record in firsts.log; only that record's first days are lost"
                );
            }
            // extra.log's damage and torn tail, then the accounts the blocks
            // it has no record of name, read again from the store: their
            // count before, what was done after.
            let say = |said: OpenSaid| match said.warns() {
                true => tracing::warn!("{}", said.words()),
                false => tracing::info!("{}", said.words()),
            };
            refill_after_open_at(&mut index, store, &opened, Some(sched), say).map_err(failed)?;
            backfill_after_open_at(&mut index, store, Budget::OPEN, Some(sched), say).map_err(failed)?;
            Ok(index)
        }
        Err(e @ IndexError::Damaged { .. }) => {
            tracing::warn!("the chain's index is damaged ({e}); rebuilding it from the store");
            rebuild(store, sched, Some(dir), Some(e.to_string()), now_ms).map(|(index, _)| index).map_err(failed)
        }
        Err(e) => Err(failed(e)),
    }
}

/// Why the chain's open failed: its words, and who fixes it.
#[derive(Debug)]
struct OpenError {
    fix: Fix,
    detail: String,
}

impl OpenError {
    fn release(detail: String) -> OpenError {
        OpenError { fix: Fix::Release, detail }
    }
}

/// Who fixes a store that didn't open: another validator holding its lock
/// is the holder's; so is a file that can't be read or written (a full
/// disk, a permission). Damage a crash can't explain, and the rest, are
/// a release's.
fn store_fix(e: &StoreError) -> Fix {
    match e {
        StoreError::Locked => Fix::Locked,
        StoreError::Io(_) | StoreError::Poisoned | StoreError::State(chain_state::store::StoreError::Io(_)) => {
            Fix::Disk
        }
        _ => Fix::Release,
    }
}

/// Who fixes an index that didn't open: its files the holder's disk's;
/// damage a rebuild couldn't mend, a release's.
fn index_fix(e: &IndexError) -> Fix {
    match e {
        IndexError::Io(_) | IndexError::Poisoned => Fix::Disk,
        IndexError::Damaged { .. } => Fix::Release,
    }
}

/// Who fixes an engine that didn't start: its store's, as [`store_fix`];
/// the clock, the engine and the thread, a release.
fn start_fix(e: &StartError) -> Fix {
    match e {
        StartError::Engine(EngineError::Store(s)) => store_fix(s),
        _ => Fix::Release,
    }
}

/// Whether day N's change list is made on the chain's applied day N - 1
/// first: rule version 5 in force at the start of day N + 1, when day N
/// applies (design 2.1; `OwnDays::set_follow_chain`).
fn follow_chain(sched: Schedule) -> impl Fn(u32) -> bool + Send + Sync {
    move |day| {
        let ms = u64::from(day).saturating_add(1).saturating_mul(chain_tx::rules::DAY_MS);
        sched.slot_at_ms(ms).and_then(|s| sched.rules_at(s)).is_some_and(chain_node::engine::agree::in_force)
    }
}

/// Day N - 1's wallet list for a TDH derivation this node couldn't do from
/// its own day: the engine's applied lists of that day
/// (`Engine::applied_wallet_list`: the finalized chain's, else the head's
/// chain's, else what execution or the store holds; under rule version 5
/// only a day a chain applied), read on the driver's thread by an API
/// command.
fn prev_lists(inboxes: Weak<Inboxes<DiskChain>>) -> impl Fn(u32) -> Option<Arc<Vec<TdhLeaf>>> + Send + Sync {
    move |day| {
        let inboxes = inboxes.upgrade()?;
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let read: Command<DiskChain> = Box::new(move |cx| {
            let _ = tx.send(cx.chain.applied_wallet_list(day).map(Arc::new));
        });
        if inboxes.api.push(Peer::Own, read) != Pushed::Queued {
            return None;
        }
        drop(inboxes);
        rx.recv_timeout(PREV_LISTS_WAIT).ok().flatten()
    }
}

/// Whether `id` is one of this computer's keys for the TDH days' check of
/// a block's maker (`OwnDays::set_own`): any key it holds or held
/// (`KeyRing::own_ids`), a key retired since or one whose signer doesn't
/// open among them. A block it made with such a key proves nothing about
/// another node's days.
fn own_key(ring: &dyn KeyRing, id: &chain_tx::hash::B32) -> bool {
    ring.own_ids().contains(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The TDH days' own-block check counts a key this computer retired
    /// since, which the ring no longer holds: a block it made with that key
    /// is still its own, never another node's match. Must fail: the check
    /// reading the ring's keys alone.
    #[test]
    fn a_block_made_with_a_key_retired_since_is_still_this_computers_own() {
        use super::super::keys::Retired;
        let dir = std::env::temp_dir().join(format!("node-own-key-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = node_api::DataDir::new(dir.clone());
        let a = keys::bls::SecretKey::from_ikm(&[21; 32]).unwrap();
        let b = keys::bls::SecretKey::from_ikm(&[22; 32]).unwrap();
        let (ka, kb) = (a.public_key().key_id(), b.public_key().key_id());
        let net = node_api::NetworkParams::devnet("own-key").unwrap();
        let s = Arc::new(KeystoreSigner::in_memory(&data, &net, vec![a, b]).unwrap());
        let retired = Retired::default();
        *retired.write().unwrap() = Some(Arc::new(move || Some([kb].into())));
        let ring = ChainKeys::new(s, [0xc4; 32], retired);
        assert!(!ring.keys().0.iter().any(|k| k.key_id == kb), "out of the ring");
        assert!(own_key(&ring, &ka), "a key of the ring");
        assert!(own_key(&ring, &kb), "a key retired since: still this computer's own");
        assert!(!own_key(&ring, &[9; 32]), "another node's key");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The start floor's alerts from its view, at AL3, naming each key:
    /// CHAIN_RECORD_UNCHECKED while the view holds a key it couldn't check,
    /// nothing for a view with none, as the next start's is when its read
    /// works; CHAIN_KEY_WAITING while a key waits to hear from a peer,
    /// cleared once it signs (the view no longer names it). While the
    /// view's lock is held, the keys read last, never a pass without them.
    #[test]
    fn the_start_floors_alerts_come_from_its_view_and_clear() {
        use chain_node::driver::start_floor::Unchecked;
        use node_api::chain_off::{CHAIN_KEY_WAITING, CHAIN_RECORD_UNCHECKED};
        let al3 = node_api::types::AlertLevel::AL3;
        let floor = Mutex::new(FloorView::default());
        let last = Mutex::new(FloorKeys::default());
        assert!(floor_alerts(&floor, &last).is_empty());
        let why = "the roster list isn't held".to_string();
        floor.lock().unwrap().unchecked.push(Unchecked { key: [0x12; 32], why, attest_only: false });
        let got = floor_alerts(&floor, &last);
        assert_eq!(got.len(), 1);
        let (code, level, words) = got[0].clone();
        assert_eq!((code, level), (CHAIN_RECORD_UNCHECKED, al3));
        assert_eq!(words, node_api::chain_off::record_unchecked(&["0x12121212".to_string()], &[]));
        assert!(words.starts_with("Couldn't check the signing record of chain key 0x12121212"), "{words}");
        let held = floor.lock().unwrap();
        assert_eq!(floor_alerts(&floor, &last), got, "the lock held: as read last");
        drop(held);
        // The next start: a view of its own, its read working.
        assert!(floor_alerts(&Mutex::new(FloorView::default()), &Mutex::new(FloorKeys::default())).is_empty());
        // A key whose attest record alone went unchecked attests with it.
        let floor = Mutex::new(FloorView::default());
        let why = "the head didn't read".to_string();
        floor.lock().unwrap().unchecked.push(Unchecked { key: [0x56; 32], why, attest_only: true });
        let got = floor_alerts(&floor, &Mutex::new(FloorKeys::default()));
        assert_eq!(got[0].2, node_api::chain_off::record_unchecked(&[], &["0x56565656".to_string()]));
        // A key waiting for a peer, then signing.
        let waiting = vec![[0x34; 32]];
        let floor = Mutex::new(FloorView { waiting, waiting_for: Some(Wait::Peer), ..FloorView::default() });
        let last = Mutex::new(FloorKeys::default());
        let got = floor_alerts(&floor, &last);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (CHAIN_KEY_WAITING, al3));
        let words = &got[0].2;
        assert!(words.starts_with("Waiting to hear from a peer before chain key 0x34343434 signs."), "{words}");
        floor.lock().unwrap().waiting_for = Some(Wait::Justified);
        let words = floor_alerts(&floor, &last)[0].2.clone();
        assert!(words.starts_with("Waiting for the 6529 chain to justify a checkpoint"), "{words}");
        floor.lock().unwrap().waiting.clear();
        assert!(floor_alerts(&floor, &last).is_empty(), "cleared once it signs");
    }

    /// CHAIN_KEY_IDLE at AL2 from the view's keys that haven't started
    /// signing, each named once with its own reason, one sentence a reason:
    /// a record that can't be saved before signing files that can't be
    /// opened, then no reason named. Cleared the pass the view no longer
    /// names one.
    #[test]
    fn a_key_that_isnt_signing_raises_chain_key_idle_and_clears() {
        use chain_node::driver::start_floor::{Idle, IdleWhy};
        use node_api::chain_off::{key_idle, KeyIdle, CHAIN_KEY_IDLE};
        let al2 = node_api::types::AlertLevel::AL2;
        let floor = Mutex::new(FloorView::default());
        let last = Mutex::new(FloorKeys::default());
        let opened = Idle { key: [0x56; 32], why: IdleWhy::Unopened("Permission denied (os error 13)".into()) };
        floor.lock().unwrap().idle = vec![opened.clone()];
        let got = floor_alerts(&floor, &last);
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].0, got[0].1), (CHAIN_KEY_IDLE, al2));
        let why = KeyIdle::CantOpen("Permission denied (os error 13)".into());
        assert_eq!(got[0].2, key_idle(&["0x56565656".to_string()], &why));
        let saved = Idle { key: [0x12; 32], why: IdleWhy::Unwritten("No space left on device (os error 28)".into()) };
        floor.lock().unwrap().idle = vec![saved, opened];
        let words = floor_alerts(&floor, &last)[0].2.clone();
        let save = KeyIdle::CantSave("No space left on device (os error 28)".into());
        let open = KeyIdle::CantOpen("Permission denied (os error 13)".into());
        let (first, second) =
            (key_idle(&["0x12121212".to_string()], &save), key_idle(&["0x56565656".to_string()], &open));
        assert_eq!(words, format!("{first} {second}"), "each key with its own reason");
        assert!(words.starts_with("Chain key 0x12121212 isn't signing"), "{words}");
        floor.lock().unwrap().idle = vec![Idle { key: [0x34; 32], why: IdleWhy::Held }];
        let words = floor_alerts(&floor, &last)[0].2.clone();
        assert_eq!(words, key_idle(&["0x34343434".to_string()], &KeyIdle::Unknown));
        floor.lock().unwrap().idle.clear();
        assert!(floor_alerts(&floor, &last).is_empty(), "cleared once it signs");
    }

    use chain_exec::daily::TdhDailyApply;
    use chain_exec::tdh::Lists;
    use chain_exec::typed;
    use chain_node::engine::daily::OwnDay;
    use chain_node::store::Store;

    /// A devnet's genesis file with one test identity and one node.
    fn local_devnet_genesis() -> node_api::DevnetGenesis {
        node_api::DevnetGenesis::parse(
            "format = 1
name = \"local\"
epoch_real_unix_ms = 1000000
first_day = 20740
last_day = 20756
             cycle_seconds = 720
[bundles]
kind = \"synthetic\"
seed = 6529
[[identities]]
             wallets = [\"0x1111111111111111111111111111111111111111\"]
rank = 1
[[nodes]]
name = \"node-0\"
             listen = \"/ip4/127.0.0.1/tcp/47000\"
peer_id = \"x\"
ui_bind = \"127.0.0.1:46000\"
bootstrap = true
",
        )
        .unwrap()
    }

    /// The main network's TDH lists are the export's, whatever devnet
    /// genesis the setup holds: the devnet list is wired on a devnet alone.
    #[test]
    fn the_devnet_tdh_list_is_wired_on_a_devnet_only() {
        let genesis = local_devnet_genesis();
        for main in [NetworkParams::mainnet(), NetworkParams::mainnet_2()] {
            assert!(devnet_tdh_on(&main, Some(&genesis)).is_none(), "{}", main.chain_id);
        }
        let devnet = NetworkParams::devnet("local").unwrap();
        assert!(devnet_tdh_on(&devnet, Some(&genesis)).is_some(), "a devnet with its genesis");
        assert!(devnet_tdh_on(&devnet, None).is_none(), "a devnet with no genesis");
    }

    /// A champion signing service only on a devnet whose genesis names a
    /// committee: none on the main networks whatever the genesis holds,
    /// none on a devnet without the section, and on one with it, the
    /// committee as given, the chain's NETWORK_ID and the data folder's
    /// `devnet/champion-keys/`.
    #[test]
    fn the_champion_signing_service_runs_on_a_devnet_with_a_committee_only() {
        let dir = std::env::temp_dir().join(format!("node-champion-keys-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = node_api::DataDir::new(dir.clone());
        let devnet = NetworkParams::devnet("local").unwrap();
        let key = keys::bls::SecretKey::from_ikm(&[23; 32]).unwrap();
        let signer = Arc::new(KeystoreSigner::in_memory(&data, &devnet, vec![key]).unwrap());
        let bls: Arc<dyn NodeBls + Send + Sync> = Arc::new(KeysBls::new());
        let committee = node_api::DevnetChampionKeys {
            champion_id: format!("0x{}", "c1".repeat(32)),
            term: 1,
            seats: 16,
            threshold: None,
            epoch: 40,
            runner: format!("0x{}", "22".repeat(32)),
            ops: vec![34],
            wait_ms: 20_000,
            max_per_hour: 60,
        };
        let mut genesis = local_devnet_genesis();
        assert!(champion_keys_on(&devnet, &data, Some(&genesis), [0xc4; 32], &signer, &bls).is_none(), "no section");
        assert!(champion_keys_on(&devnet, &data, None, [0xc4; 32], &signer, &bls).is_none(), "no genesis");
        genesis.champion_keys = Some(committee.clone());
        for main in [NetworkParams::mainnet(), NetworkParams::mainnet_2()] {
            assert!(
                champion_keys_on(&main, &data, Some(&genesis), [0xc4; 32], &signer, &bls).is_none(),
                "{}",
                main.chain_id
            );
        }
        let setup = champion_keys_on(&devnet, &data, Some(&genesis), [0xc4; 32], &signer, &bls).expect("a devnet's");
        assert_eq!(setup.committee, committee);
        assert_eq!(setup.network_id, [0xc4; 32]);
        assert_eq!(setup.dir, dir.join("devnet").join("champion-keys"));
        assert!(setup.dir.join("lists.bin").is_file(), "its CHAMPION_LIST records' file, made");
        assert_eq!(setup.scale, 120);
        let own = crate::devnet_chain::network_id(&crate::devnet_chain::chain_id("local", 1));
        let setup = champion_keys_on(&devnet, &data, Some(&genesis), own, &signer, &bls).expect("a devnet's");
        assert_eq!((setup.scale, setup.kind), (120, champion_keys::service::NetworkKind::Devnet), "its own chain");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A CHAMPION_LIST records' file that can't be opened stops only the
    /// champion signing service: its setup gives none, as with no
    /// committee, and returns, the file left as it was; once the file
    /// opens the service starts. Must-fail: unwrap the open error, and the
    /// setup panics.
    #[test]
    fn a_champion_list_file_that_cant_be_opened_stops_only_the_service() {
        let dir = std::env::temp_dir().join(format!("node-champion-lists-on-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let data = node_api::DataDir::new(dir.clone());
        let devnet = NetworkParams::devnet("local").unwrap();
        let key = keys::bls::SecretKey::from_ikm(&[23; 32]).unwrap();
        let signer = Arc::new(KeystoreSigner::in_memory(&data, &devnet, vec![key]).unwrap());
        let bls: Arc<dyn NodeBls + Send + Sync> = Arc::new(KeysBls::new());
        let mut genesis = local_devnet_genesis();
        genesis.champion_keys = Some(node_api::DevnetChampionKeys {
            champion_id: format!("0x{}", "c1".repeat(32)),
            term: 1,
            seats: 16,
            threshold: None,
            epoch: 40,
            runner: format!("0x{}", "22".repeat(32)),
            ops: vec![34],
            wait_ms: 20_000,
            max_per_hour: 60,
        });
        // A folder where the file goes: no one reads it as a file, root or
        // not.
        let file = crate::chain_engine::champion_keys::dir_of(&data).join("lists.bin");
        std::fs::create_dir_all(&file).unwrap();
        assert!(champion_keys_on(&devnet, &data, Some(&genesis), [0xc4; 32], &signer, &bls).is_none());
        assert!(file.is_dir(), "left as it was");
        std::fs::remove_dir(&file).unwrap();
        assert!(
            champion_keys_on(&devnet, &data, Some(&genesis), [0xc4; 32], &signer, &bls).is_some(),
            "the file opens"
        );
        assert!(file.is_file());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The champion service refuses a devnet genesis's scale on a mainnet
    /// network: either chain's, and one that calls itself a devnet under
    /// mainnet's ID, each maps to NotDevnet even with the devnet's own
    /// chain, and 120 chain ms a real ms is refused there. Must fail: the
    /// mapping always answering Devnet.
    #[test]
    fn a_mainnet_network_refuses_a_devnets_floor_clock_scale() {
        use champion_keys::service::{ChainScale, NetworkKind as Kind};
        let g = local_devnet_genesis();
        assert_eq!(g.scale(), 120);
        let own = crate::devnet_chain::network_id(&crate::devnet_chain::chain_id("local", 1));
        let renamed = NetworkParams { kind: NetworkKind::Devnet, ..NetworkParams::mainnet_2() };
        for main in [NetworkParams::mainnet(), NetworkParams::mainnet_2(), renamed] {
            let kind = floor_kind(&main, &g, &own);
            assert_eq!(kind, Kind::NotDevnet, "{}", main.chain_id);
            let refused = Err(champion_keys::Error::Params("a chain scale other than 1 off a devnet"));
            assert_eq!(ChainScale::new(g.scale(), kind), refused, "{}", main.chain_id);
        }
    }

    /// The champion service refuses a devnet genesis's scale on a release
    /// launch's chain (`6529-chain-k`, a fakenet's), even on a devnet
    /// network, and on a chain the node doesn't know for the devnet's
    /// (another devnet's, or no devnet's): each maps to NotDevnet, and 120
    /// chain ms a real ms is refused there. Must fail: the mapping always
    /// answering Devnet.
    #[test]
    fn a_release_launch_or_unknown_chain_refuses_a_devnets_floor_clock_scale() {
        use champion_keys::service::{ChainScale, NetworkKind as Kind};
        let g = local_devnet_genesis();
        let devnet = NetworkParams::devnet("local").unwrap();
        let refused = Err(champion_keys::Error::Params("a chain scale other than 1 off a devnet"));
        for k in [1, 2, genesis::CHAIN_K_MAX] {
            let launch = chain_block::genesis::chain_network_id(k).unwrap();
            assert_eq!(genesis::chain_k(&launch), Some(k));
            let kind = floor_kind(&devnet, &g, &launch);
            assert_eq!(kind, Kind::NotDevnet, "6529-chain-{k}");
            assert_eq!(ChainScale::new(g.scale(), kind), refused, "6529-chain-{k}");
        }
        let other = crate::devnet_chain::network_id(&crate::devnet_chain::chain_id("other", 1));
        for (id, what) in [(other, "another devnet's chain"), ([0xc4; 32], "no devnet's chain")] {
            let kind = floor_kind(&devnet, &g, &id);
            assert_eq!(kind, Kind::NotDevnet, "{what}");
            assert_eq!(ChainScale::new(g.scale(), kind), refused, "{what}");
        }
    }

    /// A devnet's own chain, at its first launch and at a relaunch, maps to
    /// Devnet, where the champion service takes the devnet genesis's 120.
    #[test]
    fn a_devnets_own_chain_takes_its_floor_clock_scale() {
        use champion_keys::service::{ChainScale, NetworkKind as Kind};
        let g = local_devnet_genesis();
        let devnet = NetworkParams::devnet("local").unwrap();
        for launch in [1, 2] {
            let own = crate::devnet_chain::network_id(&crate::devnet_chain::chain_id("local", launch));
            let kind = floor_kind(&devnet, &g, &own);
            assert_eq!(kind, Kind::Devnet, "launch {launch}");
            assert_eq!(ChainScale::new(g.scale(), kind).map(ChainScale::get), Ok(120), "launch {launch}");
        }
    }

    /// The joiner's grants: none until the validator gives the source; the
    /// source's grants, each in the Authorization form a daily grant joins
    /// by; none for a source that panics, and the source's again once it
    /// reads.
    #[test]
    fn the_joiners_picks_come_from_the_source_once_set() {
        let source: Arc<RwLock<Option<JoinSource>>> = Arc::default();
        let picks = join_picks(source.clone());
        assert!(picks().is_empty(), "no source yet");
        let pk = keys::bls::SecretKey::from_ikm(&[5; 32]).unwrap().public_key();
        let pop = keys::bls::SecretKey::from_ikm(&[5; 32]).unwrap().sign_pop(&[0; 32], &keys::Address([0xa1; 20]));
        let grant = protocol::messages::Grant {
            account: keys::Address([0xa1; 20]),
            auth_version: 4,
            ref_block_number: 9,
            ref_block_hash: [8; 32],
            keys: vec![protocol::messages::GrantKey { pubkey: pk, share: 10_000, pop }],
            wallet_signature: [7; 65],
        };
        let g = grant.clone();
        let fail = Arc::new(AtomicBool::new(false));
        let f = fail.clone();
        let src: JoinSource = Arc::new(move || {
            assert!(!f.load(Ordering::Relaxed), "the source fails");
            vec![g.clone()]
        });
        *source.write().unwrap() = Some(src);
        let got = picks();
        assert_eq!(got, vec![chain_node::grant_roster::authorization_of(&grant)]);
        let a = &got[0];
        assert_eq!((a.wallet, a.auth_version, a.principal, a.limited_key.is_none()), ([0xa1; 20], 4, [0; 32], true));
        assert!(chain_tx::consensus::GrantAuthorization::of(a).is_some(), "a kind 2's form");
        fail.store(true, Ordering::Relaxed);
        assert!(picks().is_empty(), "a source that panics gives none");
        fail.store(false, Ordering::Relaxed);
        assert_eq!(picks().len(), 1, "and its grants again once it reads");
    }

    /// CHAIN_OFF's stop reader never waits on the chain's state: while it
    /// is locked (a chain thread writing it), the reader gives the last
    /// stop it read, not "no stop", which would clear the alert for a
    /// pass. Free again, it reads afresh, a stop gone included.
    #[test]
    fn the_stop_reader_gives_the_last_stop_while_the_state_is_held() {
        let facts = NodeFacts { registry_domain: [3; 32], has_keys: false };
        let clock: Arc<dyn Clock> = Arc::new(node_api::clock::ManualClock::at(1_794_096_000));
        let off = |fix| ChainOnNode::Off { reason: ChainReason::Error, detail: format!("{fix:?}"), genesis: None, fix };
        let run = ChainRun::new(off(Fix::Disk), facts, Arc::new(NoKeys), clock);
        let stopped = run.stopped_fn();
        let disk = stopped().expect("a stop");
        assert_eq!(disk.fix, Fix::Disk);
        {
            let mut held = run.state.write().unwrap();
            *held = off(Fix::Locked);
            assert_eq!(stopped(), Some(disk.clone()), "held: the last stop, without waiting");
            *held = ChainOnNode::NoGenesis { detail: "none".into() };
            assert_eq!(stopped(), Some(disk), "held: not read as no stop");
        }
        assert_eq!(stopped(), None, "free: read afresh");
        *run.state.write().unwrap() = off(Fix::Locked);
        assert_eq!(stopped().map(|s| s.fix), Some(Fix::Locked));
    }

    /// The horizon a run gives the node's readers is its genesis
    /// schedule's, the chain off included: a rule entry that moves
    /// ethKnownUntil moves it from the entry's slot. With no genesis, none,
    /// and this release's date stands. Must fail: `eth_horizon` giving none.
    #[test]
    fn the_runs_horizon_is_its_genesis_schedules() {
        use crate::eth_horizon::{tests::schedule, FALLBACK};
        let early = FALLBACK - 10 * 86_400;
        let (_, open) = schedule(&[]);
        let (planted, _) = schedule(&[(open + 3, early)]);
        let mut genesis = Arc::try_unwrap(crate::chain_engine::start::tests::genesis()).expect("its own genesis");
        genesis.schedule = planted;
        let facts = || NodeFacts { registry_domain: [3; 32], has_keys: false };
        let clock: Arc<dyn Clock> = Arc::new(node_api::clock::ManualClock::at(1_794_096_000));
        let off = ChainOnNode::Off {
            reason: ChainReason::Error,
            detail: "off".into(),
            genesis: Some(Arc::new(genesis)),
            fix: Fix::Disk,
        };
        let run = ChainRun::new(off, facts(), Arc::new(NoKeys), clock.clone());
        let at = run.eth_horizon().expect("a run with a genesis reads its schedule");
        let day = |d: u32| u64::from(d) * 86_400;
        assert_eq!(at(day(open + 3) - 1), FALLBACK);
        assert_eq!(at(day(open + 3)), early, "the entry's value from its slot");
        let none = ChainRun::new(ChainOnNode::NoGenesis { detail: "none".into() }, facts(), Arc::new(NoKeys), clock);
        assert!(none.eth_horizon().is_none());
    }

    /// The head state's applied TDH day reads as OwnDays takes it: none
    /// before the first day, then the day.
    #[test]
    fn the_applied_day_is_the_head_states() {
        let mut s = chain_state::State::default();
        assert_eq!(applied_day(&s), 0);
        let a = Applied::default();
        a.set(applied_day(&s));
        assert_eq!(a.get(), None);
        typed::put(&mut s, &chain_state::keys::meta(), &Meta { tdh_cycle_current: 20_771 }).unwrap();
        a.set(applied_day(&s));
        assert_eq!(a.get(), Some(20_771));
    }

    /// R2's restart half on the disk store: a restart past 2.7's bound on
    /// a store older than a young release checkpoint sets the store aside
    /// and opens an empty one, whose sync then walks from the checkpoint
    /// (the join from a fresh store is cut_gate's
    /// `cut_gate_a_new_node_joins_from_its_release_chain_checkpoint`); the
    /// note says why until the chain is followed, and while the marker
    /// stands a restart under the same checkpoint sets nothing aside, a
    /// newer release's reads the store again. A restart under the bound
    /// sets nothing aside.
    #[test]
    fn a_long_off_restart_sets_the_store_aside_and_an_under_bound_one_does_not() {
        use chain_node::sm::forkchoice::SlotClock;
        use chain_node::sm::forkchoice::{ChainCheckpoint as FcCheckpoint, Saved};
        let g = super::super::start::tests::genesis();
        let sched = chain_node::driver::clock::ScheduleClock::new(Arc::new(g.schedule.clone())).unwrap();
        let hour = 3_600_000;
        let saved_ms = sched.slot_start(20);
        let fresh = |name: &str| {
            let dir = std::env::temp_dir().join(format!("r2-restart-{name}-{}", std::process::id())).join("tag");
            let _ = std::fs::remove_dir_all(dir.parent().unwrap());
            std::fs::create_dir_all(dir.join("days")).unwrap();
            {
                let mut store = DiskStore::open(&dir).unwrap();
                let cp = FcCheckpoint { epoch: 0, root: [0; 32] };
                store
                    .put_saved(&Saved {
                        justified: cp,
                        finalized: cp,
                        unrealized_justified: cp,
                        unrealized_finalized: cp,
                        time_ms: saved_ms,
                        marks: None,
                    })
                    .unwrap();
            }
            dir
        };
        // A line that fits the schedule: an epoch's first slot, between 1
        // and 13 hours before `now_ms` (the test schedule's epochs are 12).
        let line = |now_ms: u64| {
            let s = &g.schedule;
            let epoch = s.epoch(sched.slot_at(now_ms - 13 * hour)).unwrap() + 1;
            let slot = s.epoch_first_slot(epoch).unwrap();
            let cp = ChainCheckpoint {
                network_id: *g.network_id(),
                epoch,
                slot,
                root: [7; 32],
                tdh_day: 0,
                time_ms: s.slot_start_ms(slot).unwrap(),
            };
            assert!(fits_schedule(s, &cp) && cp.time_ms <= now_ms, "{cp}");
            cp
        };
        let open = |dir: &Path, now_ms: u64| {
            let clock: Arc<dyn Clock> = Arc::new(node_api::clock::ManualClock::at(now_ms / 1000));
            let cp = line(now_ms);
            let note = Mutex::new(None);
            let store = open_checked(&g, dir, &clock, &AtomicBool::new(false), Some(&cp), &note).unwrap();
            (store, note.into_inner().unwrap())
        };
        // Past the bound by two of the test schedule's six-hour slots.
        let dir = fresh("long");
        let (store, note) = open(&dir, saved_ms + 144 * hour + 12 * hour);
        assert!(store.saved().is_none(), "an empty store");
        let (at, m) = note.expect("the note");
        assert_eq!((at, m.why), (dir.clone(), node_api::chain::Refetch::OffLong));
        assert!(dir.join("days").exists(), "the days stay");
        let olds: Vec<_> = std::fs::read_dir(dir.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("tag.old-"))
            .collect();
        assert_eq!(olds.len(), 1, "one set-aside store");
        // A restart while that fetch is under way: its marker stands, and
        // nothing is set aside again, even past the bound.
        // The fresh store's first write, as its first start would make it.
        let anchor_cp = FcCheckpoint { epoch: 0, root: [0; 32] };
        let saved = Saved {
            justified: anchor_cp,
            finalized: anchor_cp,
            unrealized_justified: anchor_cp,
            unrealized_finalized: anchor_cp,
            time_ms: saved_ms,
            marks: None,
        };
        let mut store = store;
        store.put_saved(&saved).unwrap();
        drop(store);
        let (store, note) = open(&dir, saved_ms + 144 * hour + 12 * hour);
        assert!(store.saved().is_some(), "the same store");
        assert_eq!(note.map(|(_, m)| m.why), Some(node_api::chain::Refetch::OffLong), "the note from the marker");
        drop(store);
        // A newer release's checkpoint reads the store as any start does:
        // this one, as long off, goes aside too, and the store before it.
        let later = saved_ms + 144 * hour + 36 * hour;
        let (store, note) = open(&dir, later);
        assert!(store.saved().is_none(), "an empty store");
        let m = note.expect("the note").1;
        assert_eq!(m.checkpoint, line(later).to_string(), "the newer checkpoint's fetch");
        let olds: Vec<_> = std::fs::read_dir(dir.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("tag.old-"))
            .map(|e| e.path())
            .collect();
        assert_eq!(olds, vec![std::path::PathBuf::from(&m.set_aside)], "one set-aside store");
        drop(store);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        // A day off: under the bound, nothing set aside.
        let dir = fresh("short");
        let (store, note) = open(&dir, saved_ms + 24 * hour);
        assert!(store.saved().is_some() && note.is_none());
        assert_eq!(std::fs::read_dir(dir.parent().unwrap()).unwrap().count(), 1, "nothing beside the store");
        drop(store);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// While the chain is fetched again, `GET /chain` says catching up
    /// where it would say stalled; nothing else changes.
    #[test]
    fn a_refetch_is_catching_up_not_stalled() {
        assert_eq!(refetch_state(ChainState::Stalled, true), ChainState::CatchingUp);
        assert_eq!(refetch_state(ChainState::Stalled, false), ChainState::Stalled);
        for s in [ChainState::Live, ChainState::NoPeers, ChainState::CatchingUp, ChainState::Off] {
            assert_eq!(refetch_state(s, true), s);
        }
    }

    /// A fetch from the release's checkpoint ends on the driver's pass once
    /// the chain runs and is followed and fork choice's finalized has
    /// reached the checkpoint, with no `GET /chain` read: the marker and
    /// the note go, the set-aside store stays. Starting, catching up,
    /// stopped by 8.7, or followed alone before the fetch brought the
    /// checkpoint's block, it stands. A marker whose line doesn't read ends
    /// on the follow alone.
    #[test]
    fn a_fetch_ends_on_the_drivers_pass_once_the_chain_is_followed() {
        use chain_node::driver::ports::Follow;
        use chain_node::driver::snapshot::{Run, Snapshot};
        use chain_node::sm::forkchoice::ChainCheckpoint as Fc;
        let dir = std::env::temp_dir().join(format!("r2-end-{}", std::process::id())).join("tag");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        std::fs::create_dir_all(dir.join("blocks")).unwrap();
        let line = ChainCheckpoint { network_id: [9; 32], epoch: 5, slot: 10, root: [7; 32], tdh_day: 3, time_ms: 0 };
        let why = node_api::chain::Refetch::Mismatch;
        let set = super::super::refetch::set_aside(&dir, why, &line.to_string(), 0).unwrap();
        let refetch = Mutex::new(super::super::refetch::marker(&dir).map(|m| (dir.clone(), m)));
        let standing = |r: &Mutex<Option<(PathBuf, super::super::refetch::Marker)>>| {
            r.lock().unwrap().is_some() && super::super::refetch::marker(&dir).is_some()
        };
        assert!(standing(&refetch));
        end_refetch(&refetch, None);
        let followed = |finalized: Option<Fc>| Snapshot {
            run: Run::Running,
            follows: Follow::Following,
            finalized,
            ..Snapshot::default()
        };
        let reached = Some(Fc { epoch: 5, root: [7; 32] });
        for (snap, what) in [
            (Snapshot { run: Run::Starting, ..followed(reached) }, "starting"),
            (Snapshot { follows: Follow::CatchingUp, ..followed(reached) }, "catching up"),
            (Snapshot { follows: Follow::Stopped("a newer release".into()), ..followed(reached) }, "8.7's stop"),
            (followed(None), "followed alone, nothing finalized"),
            (followed(Some(Fc { epoch: 4, root: [4; 32] })), "followed, finalized before the checkpoint"),
        ] {
            end_refetch(&refetch, Some(&snap));
            assert!(standing(&refetch), "{what}");
        }
        end_refetch(&refetch, Some(&followed(reached)));
        assert!(refetch.lock().unwrap().is_none() && super::super::refetch::marker(&dir).is_none());
        assert!(set.to.join("blocks").exists(), "the set-aside store stays");
        end_refetch(&refetch, Some(&followed(reached)));
        // A line that doesn't read: the follow alone.
        let set2 = super::super::refetch::set_aside(&dir, why, "a line", 1000).unwrap();
        *refetch.lock().unwrap() = super::super::refetch::marker(&dir).map(|m| (dir.clone(), m));
        end_refetch(&refetch, Some(&followed(None)));
        assert!(refetch.lock().unwrap().is_none() && super::super::refetch::marker(&dir).is_none());
        let _ = std::fs::remove_dir_all(&set2.to);
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
    }

    /// What sync and fork choice take of the release's chain checkpoint:
    /// on a new store sync's release, whose walk fetches the chain; on a
    /// store that holds the checkpoint's block its chain for both, read
    /// from the store down to the anchor; on a store with blocks but not
    /// it, behind it, sync's walk too, and fork choice takes the walked
    /// release at the next restart.
    #[test]
    fn a_chain_checkpoint_goes_to_sync_and_fork_choice_by_what_the_store_holds() {
        use chain_node::store::mem::MemStore;
        use chain_node::store::{BlockRecord, Store};
        let g = super::super::start::tests::genesis();
        let anchor = g.anchor.root;
        let cp =
            |root| ChainCheckpoint { network_id: *g.network_id(), epoch: 1, slot: 3, root, tdh_day: 0, time_ms: 0 };
        let r = |n: u8| [n; 32];
        // A new store: the walk fetches the chain.
        let mut store = MemStore::new();
        store
            .put_anchor(chain_node::store::AnchorRecord {
                chain_activation_id: [1; 32],
                root: anchor,
                genesis_files_root: [2; 32],
            })
            .unwrap();
        let (sync, fc) = releases_of(&store, &cp(r(3)));
        assert_eq!(sync, Some(SyncRelease { epoch: 1, root: r(3), known: None }));
        assert_eq!(fc, None);
        // A store with blocks 1 to 3 on the anchor and a fork choice write.
        let cp0 = chain_node::sm::forkchoice::ChainCheckpoint { epoch: 0, root: anchor };
        let saved = chain_node::sm::forkchoice::Saved {
            justified: cp0,
            finalized: cp0,
            unrealized_justified: cp0,
            unrealized_finalized: cp0,
            time_ms: 0,
            marks: None,
        };
        store.put_saved(&saved).unwrap();
        // A first walk a restart cut short: fork choice's first write, the
        // anchor alone. It walks again.
        assert_eq!(releases_of(&store, &cp(r(3))), (Some(SyncRelease { epoch: 1, root: r(3), known: None }), None));
        let zero = chain_node::sm::forkchoice::ChainCheckpoint { epoch: 0, root: [0; 32] };
        store.put_saved(&chain_node::sm::forkchoice::Saved { finalized: zero, ..saved.clone() }).unwrap();
        assert_eq!(releases_of(&store, &cp(r(3))).0.and_then(|s| s.known), None, "the anchor as the zero root");
        store.put_saved(&saved).unwrap();
        let mut parent = anchor;
        for n in 1..=3u8 {
            let rec = BlockRecord {
                root: r(n),
                parent,
                slot: u64::from(n),
                height: u64::from(n),
                day: 0,
                beside: Default::default(),
            };
            store.put_block(&rec, &[n]).unwrap();
            parent = r(n);
        }
        let (sync, fc) = releases_of(&store, &cp(r(2)));
        assert_eq!(sync, Some(SyncRelease { epoch: 1, root: r(2), known: Some((2, vec![r(2), r(1)])) }));
        let fc = fc.expect("the store holds it");
        assert_eq!((fc.epoch, fc.root, fc.slot), (1, r(2), 2));
        assert_eq!(fc.chain, [(r(1), 1), (r(2), 2)].into_iter().collect());
        // A checkpoint past what the store holds, which holds blocks past
        // the anchor: the store is behind it, and sync walks the release
        // chain; fork choice holds blocks, and takes it at a restart.
        let walk = |root| (Some(SyncRelease { epoch: 1, root, known: None }), None);
        assert_eq!(releases_of(&store, &cp(r(9))), walk(r(9)));
        // The same, with the release fork choice took at the walk's end
        // written: a restart while the walked chain came in. Both take it
        // again, the walk done; another checkpoint's is not read.
        let walked = FcRelease {
            epoch: 1,
            root: r(9),
            slot: 9,
            chain: [(r(1), 1), (r(2), 2), (r(3), 3), (r(9), 9)].into_iter().collect(),
        };
        store.put_blob(chain_node::store::Blob::Release, &chain_node::driver::choice::release_bytes(&walked)).unwrap();
        let (sync, fc) = releases_of(&store, &cp(r(9)));
        assert_eq!(sync, Some(SyncRelease { epoch: 1, root: r(9), known: Some((9, vec![r(1), r(2), r(3), r(9)])) }));
        assert_eq!(fc, Some(walked.clone()));
        // An update mid-way: this release's checkpoint is later, its block
        // not held. The earlier one stands for this run.
        let later = |root| ChainCheckpoint { epoch: 2, ..cp(root) };
        let (sync, fc) = releases_of(&store, &later(r(5)));
        assert_eq!(sync.and_then(|s| s.known).map(|k| k.0), Some(9));
        assert_eq!(fc, Some(walked.clone()), "the earlier release's");
        // Another checkpoint of the same epoch, or an earlier one: not read,
        // and the store, behind this release's, walks it.
        assert_eq!(releases_of(&store, &cp(r(5))), walk(r(5)), "another checkpoint");
        let earlier = |root| ChainCheckpoint { epoch: 0, ..cp(root) };
        let walk0 = (Some(SyncRelease { epoch: 0, root: r(5), known: None }), None);
        assert_eq!(releases_of(&store, &earlier(r(5))), walk0, "an earlier checkpoint");
        // Bytes that don't read: said in the log, and walked again.
        store.put_blob(chain_node::store::Blob::Release, &[7]).unwrap();
        assert_eq!(releases_of(&store, &cp(r(9))), walk(r(9)), "bytes that don't read");
        store.delete_blob(chain_node::store::Blob::Release).unwrap();
        // One the store judged invalid: none.
        store
            .put_invalid(&chain_node::store::InvalidRecord { root: r(8), parent: r(3), slot: 4, day: 0, reject: None })
            .unwrap();
        assert_eq!(releases_of(&store, &cp(r(8))), (None, None));
        // A gap below the checkpoint's block: the chain read so far, which
        // fork choice's restart refuses, since it lacks finalized's block.
        let gap = BlockRecord { root: r(7), parent: r(6), slot: 7, height: 7, day: 0, beside: Default::default() };
        store.put_block(&gap, &[7]).unwrap();
        let (sync, fc) = releases_of(&store, &cp(r(7)));
        assert_eq!(sync.and_then(|s| s.known), Some((7, vec![r(7)])));
        assert_eq!(fc.map(|f| f.chain.into_iter().collect::<Vec<_>>()), Some(vec![(r(7), 7)]));
        // Finalized at block 3, past the checkpoint's block: no chain read.
        let fin3 = chain_node::sm::forkchoice::Saved {
            finalized: chain_node::sm::forkchoice::ChainCheckpoint { epoch: 1, root: r(3) },
            ..saved.clone()
        };
        store.put_saved(&fin3).unwrap();
        let (sync, fc) = releases_of(&store, &cp(r(2)));
        assert_eq!(sync, Some(SyncRelease { epoch: 1, root: r(2), known: Some((2, vec![r(2)])) }));
        assert_eq!(fc.map(|f| (f.slot, f.chain.len())), Some((2, 1)));
        // Finalized at block 1, below it: the chain down to block 1.
        let fin1 = chain_node::sm::forkchoice::Saved {
            finalized: chain_node::sm::forkchoice::ChainCheckpoint { epoch: 0, root: r(1) },
            ..saved.clone()
        };
        store.put_saved(&fin1).unwrap();
        let (sync, _) = releases_of(&store, &cp(r(3)));
        assert_eq!(sync.and_then(|s| s.known), Some((3, vec![r(3), r(2), r(1)])));
        // An earlier release whose walk is done, its block held (a store
        // walked at its first start, then held below a newer checkpoint, as
        // at a TDH day it never computed): the newer one is walked, never
        // the earlier one taken again.
        store.put_blob(chain_node::store::Blob::Release, &chain_node::driver::choice::release_bytes(&walked)).unwrap();
        let nine = BlockRecord { root: r(9), parent: r(3), slot: 9, height: 4, day: 0, beside: Default::default() };
        store.put_block(&nine, &[9]).unwrap();
        let later = |root| ChainCheckpoint { epoch: 2, ..cp(root) };
        assert_eq!(
            releases_of(&store, &later(r(12))),
            (Some(SyncRelease { epoch: 2, root: r(12), known: None }), None)
        );
    }

    /// A chain checkpoint is used only for this chain. One that doesn't
    /// fit the schedule (its slot past its epoch's first, its time not that
    /// slot's start) is said and used: the node reads its block's slot and
    /// time from the block. A devnet takes its configured one alone, never
    /// the release's, and with none configured it has none.
    #[test]
    fn a_chain_checkpoint_for_another_chain_is_left_out() {
        let g = super::super::start::tests::genesis();
        let sched = &g.schedule;
        let first = sched.epoch_first_slot(2).unwrap();
        let ok = ChainCheckpoint {
            network_id: *g.network_id(),
            epoch: 2,
            slot: first,
            root: [5; 32],
            tdh_day: 0,
            time_ms: sched.slot_start_ms(first).unwrap(),
        };
        assert_eq!(chain_checkpoint_of(&g, true, Some(&ok.to_string())), Some(ok));
        let earlier = ChainCheckpoint { slot: first - 1, time_ms: sched.slot_start_ms(first - 1).unwrap(), ..ok };
        assert_eq!(
            chain_checkpoint_of(&g, true, Some(&earlier.to_string())),
            Some(earlier),
            "a block before the epoch's first slot"
        );
        let other = ChainCheckpoint { network_id: [9; 32], ..ok };
        assert_eq!(chain_checkpoint_of(&g, true, Some(&other.to_string())), None, "another chain's");
        let past = ChainCheckpoint { slot: first + 1, time_ms: sched.slot_start_ms(first + 1).unwrap(), ..ok };
        assert_eq!(chain_checkpoint_of(&g, true, Some(&past.to_string())), Some(past), "a slot past its epoch's first");
        let off = ChainCheckpoint { time_ms: ok.time_ms + 1, ..ok };
        assert_eq!(chain_checkpoint_of(&g, true, Some(&off.to_string())), Some(off), "a time not its slot's start");
        assert_eq!(chain_checkpoint_of(&g, true, Some("not a checkpoint")), None);
        // A devnet with none configured has none; this build's own line, header
        // alone, gives none off a devnet either.
        assert_eq!(chain_checkpoint_of(&g, true, None), None);
        if node_api::release::chain_checkpoint_read().is_none() {
            assert_eq!(chain_checkpoint_of(&g, false, Some(&ok.to_string())), None);
        }
    }

    /// The wait for a first peer status is four slots at least: two minutes
    /// on the main chain's 30 s slots; on a devnet's fast clock, whose 60 s
    /// were half a real second, four of its slots, eight real seconds or
    /// more. The follow machine with it signs nothing in 60 s of protocol
    /// time with no status, and follows alone after four slots. Must-fail:
    /// the 60 s alone, where a restarted devnet node signed on its old head.
    #[test]
    fn a_node_alone_waits_four_slots_before_signing() {
        use chain_node::sm::follow::{Event as FollowEvent, Follow};
        let launch = |cycle| crate::devnet_chain::rules([7; 32], cycle, 20_746).unwrap();
        let main = chain_tx::schedule::Schedule::new(
            vec![chain_tx::schedule::Entry::new(1, chain_tx::Rules::v1([7; 32]).params(), 0, 20_746 * 86_400_000)],
            [7; 32],
        );
        let t0 = 20_746 * 86_400_000;
        assert_eq!(alone_ms(&main, t0 + 1), 120_000, "two minutes on 30 s slots");
        let rules = launch(576);
        let dev =
            chain_tx::schedule::Schedule::new(vec![chain_tx::schedule::Entry::new(1, rules.params(), 0, t0)], [7; 32]);
        let slot_ms = u64::from(rules.slot_ms);
        let alone = alone_ms(&dev, t0 + 1);
        assert_eq!(alone, 4 * slot_ms);
        // In real time at 576 s cycles (150 times faster): at least 8 s.
        assert!(alone * 576 / 86_400 >= 8_000, "{alone} protocol ms");
        let cfg = chain_node::sm::follow::Cfg { alone_ms: alone, ..Default::default() };
        let mut f = Follow::new(cfg, t0);
        f.apply(t0 + 60_000, FollowEvent::Tick);
        assert!(!f.may_sign(), "60 s of protocol time with no status: nothing signed");
        f.apply(t0 + alone, FollowEvent::Tick);
        assert!(f.may_sign(), "four slots with no peer: it follows alone");
    }

    /// The open's wiring: each day OwnDays writes wakes the driver at
    /// once, as the first pass does for a day written before it. Must-fail:
    /// no wake_on_days, where a block that came before its day waited for
    /// it until a restart.
    #[test]
    fn a_day_written_wakes_the_engines_driver() {
        use std::time::{Duration, Instant};
        let dir = std::env::temp_dir().join(format!("node-chain-days-wake-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let days = OwnDays::open(dir.clone(), 20_700).unwrap();
        let inboxes: Arc<Inboxes<DiskChain>> = Arc::new(Inboxes::new(Caps::default()));
        wake_on_days(&days, &inboxes);
        // A wake ends the wait at once; without one it lasts the full cap,
        // which no runner's slowness comes near.
        let woken = |what: &str| {
            let t = Instant::now();
            inboxes.wake().wait(Duration::from_secs(60));
            assert!(t.elapsed() < Duration::from_secs(59), "{what}: woken, not the wait's end");
        };
        woken("the first pass, for a day written before the wiring");
        let day =
            OwnDay { item: TdhDailyApply { cycle_day: 20_700, ..TdhDailyApply::default() }, lists: Lists::default() };
        days.put(day).unwrap();
        woken("a day written");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// OwnDays keeps every day until the chain has applied past it, then
    /// removes the files below min(newest - 8, applied - 1).
    #[test]
    fn a_day_goes_once_the_head_applied_past_it() {
        let dir = std::env::temp_dir().join(format!("node-chain-days-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let days = OwnDays::open(dir.clone(), 20_700).unwrap();
        let applied = Applied::default();
        let a = applied.clone();
        days.set_applied(move || a.get());
        let file = |d: u32| dir.join(format!("{d}.bin"));
        let day = |d: u32| OwnDay {
            item: TdhDailyApply { cycle_day: d, ..TdhDailyApply::default() },
            lists: Lists::default(),
        };
        for d in 20_700..20_712 {
            days.put(day(d)).unwrap();
        }
        assert!(file(20_700).exists(), "nothing applied: every day stays");
        applied.set(20_702);
        days.put(day(20_712)).unwrap();
        assert!(!file(20_700).exists(), "below the applied day minus one");
        assert!(file(20_701).exists(), "the day before the applied one stays");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// H2's M1: damage between two held own transactions. The mempool
    /// opens, both are held again, and the damaged file is kept aside
    /// whole, named with the time.
    #[test]
    fn a_damaged_own_log_is_salvaged_and_its_held_transactions_kept() {
        use chain_node::shell::own_log::OwnLog;
        use chain_node::shell::OwnState;
        let dir = std::env::temp_dir().join(format!("node-chain-mempool-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rules = chain_tx::Rules::v1([0x6d; 32]);
        let path = dir.join("own.log");
        {
            let (mut log, _) = OwnLog::open(&path).unwrap();
            assert!(log.sent([1; 32], &[0xAA; 40], 1).unwrap());
            assert!(log.sent([3; 32], &[0xCC; 40], 2).unwrap());
            assert!(log.sent([2; 32], &[0xBB; 40], 3).unwrap());
        }
        // A byte of the middle record's body changed, with a good record
        // after it: damage, not a torn tail.
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.iter().position(|b| *b == 0xCC).unwrap();
        bytes[at] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        assert!(matches!(OwnLog::open(&path), Err(OwnLogError::Damaged { .. })));
        let port = mempool(&rules, &dir, 1_234).unwrap();
        assert_eq!(std::fs::read(dir.join("own.log.damaged-1234")).unwrap(), bytes, "kept aside whole");
        for id in [[1; 32], [2; 32]] {
            assert_eq!(port.shell().own(&id).map(|o| o.state), Some(OwnState::Held));
        }
        assert!(port.shell().own(&[3; 32]).is_none());
        assert_eq!(port.shell().unsent(), 2, "both go out again at the first pass");
        drop(port);
        // own.log as a folder: the mempool, and so the chain, stays off
        // with the reason; nothing here touches the daily path.
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("own.log")).unwrap();
        let e = mempool(&rules, &dir, 1_235).err().unwrap();
        assert!(e.detail.starts_with("the chain's own.log"), "{}", e.detail);
        assert_eq!(e.fix, Fix::Disk, "own.log's I/O is the holder's disk");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A damaged own.log whose salvage fails on the disk: the chain stays
    /// off, and the holder's disk is named, not a release. The salvage's
    /// rebuilt file can't be written here, a folder standing at its name;
    /// the damaged file stays for the next open to salvage.
    #[test]
    fn a_damaged_own_log_the_salvage_cant_mend_is_the_disks() {
        use chain_node::shell::own_log::OwnLog;
        let dir = std::env::temp_dir().join(format!("node-chain-salvage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let rules = chain_tx::Rules::v1([0x6d; 32]);
        let path = dir.join("own.log");
        {
            let (mut log, _) = OwnLog::open(&path).unwrap();
            assert!(log.sent([1; 32], &[0xAA; 40], 1).unwrap());
            assert!(log.sent([3; 32], &[0xCC; 40], 2).unwrap());
            assert!(log.sent([2; 32], &[0xBB; 40], 3).unwrap());
        }
        let mut bytes = std::fs::read(&path).unwrap();
        let at = bytes.iter().position(|b| *b == 0xCC).unwrap();
        bytes[at] ^= 0xFF;
        std::fs::write(&path, &bytes).unwrap();
        std::fs::create_dir_all(path.with_extension(format!("log.{}.tmp", std::process::id()))).unwrap();
        let e = mempool(&rules, &dir, 1_236).err().unwrap();
        assert!(e.detail.contains("can't be salvaged"), "{}", e.detail);
        assert_eq!(e.fix, Fix::Disk);
        assert_eq!(std::fs::read(&path).unwrap(), bytes, "the damaged file stays for the next open");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A BLS that panics at its first use.
    struct Panics;

    impl chain_exec::consensus::Bls for Panics {
        fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
            panic!("the test's BLS panics")
        }
        fn decodes_signature(&self, _: &[u8; 96]) -> bool {
            panic!("the test's BLS panics")
        }
        fn verify_pop(&self, _: &[u8; 32], _: &[u8; 48], _: &[u8; 96]) -> bool {
            panic!("the test's BLS panics")
        }
        fn verify_counted(&self, _: &[u8; 32], _: &[(&[u8; 48], u16)], _: &[u8; 96]) -> chain_exec::consensus::Counted {
            panic!("the test's BLS panics")
        }
        fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
            panic!("the test's BLS panics")
        }
        fn verify_sum(&self, _: &[u8; 32], _: &[u8; 48], _: &[u8; 96]) -> chain_exec::consensus::Counted {
            panic!("the test's BLS panics")
        }
        fn keep_roster(&self, _: &[[u8; 48]]) {}
        fn keep_foreign(&self, _: &[[u8; 48]]) {}
    }

    impl NodeBls for Panics {}

    /// A panic in the chain's open, here in its genesis check: the chain
    /// is off and says why, the daily node on the same folder starts, and
    /// its first pass raises CHAIN_OFF.
    #[test]
    fn a_panic_in_the_chains_open_leaves_it_off_and_the_daily_node_starts() {
        use chain_block::testing;
        let data = crate::testnode::data_dir("chain-open-panics");
        let network = crate::testnode::network("chain-open-panics");
        let dir = devnet_genesis_dir(&data);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("network-id"), format!("{}\n", chain_tx::hash::hex(&testing::NID))).unwrap();
        // A devnet's roster is signed in its family's registry domain.
        std::fs::write(dir.join("roster"), testing::roster_file_in(&network.registry_domain)).unwrap();
        let sched = testing::sched(vec![]);
        let schedule = chain_tx::schedule::encode_schedule_file(&sched.entries()[..1]).unwrap();
        std::fs::write(dir.join("schedule"), schedule).unwrap();
        let keys = node_api::config::KeysSection::default();
        let signer = Arc::new(KeystoreSigner::open(&data, &keys, &network).unwrap());
        let run = open(ChainSetup {
            network: network.clone(),
            data: data.clone(),
            clock: Arc::new(node_api::clock::ManualClock::at(crate::testnode::NOW)),
            facts: NodeFacts { registry_domain: [3; 32], has_keys: true },
            signer,
            net: None,
            outlets: None,
            sync: None,
            on_thread: None,
            on_running: None,
            bls: Some(Arc::new(Panics)),
            before_open: None,
            releases: None,
            devnet: None,
            checkpoint: None,
        });
        let ChainOnNode::Off { detail, fix, .. } = run.chain() else { panic!("the chain isn't off") };
        assert!(detail.contains("the chain's open panicked: the test's BLS panics"), "{detail}");
        assert_eq!(fix, Fix::Release);
        assert!(run.feed.is_none(), "no TDH day goes to it");
        let sk = keys::bls::SecretKey::from_ikm(&[43; 32]).unwrap();
        let t = crate::testnode::TestNode::on(data, network, vec![sk]);
        t.node.set_chain_stop(run.stopped_fn());
        t.node.start().unwrap();
        t.node.tick().unwrap();
        let core = t.node.shared.lock();
        assert!(core.alerts.level_of(node_api::chain_off::CHAIN_OFF).is_some(), "CHAIN_OFF raised");
        assert!(!core.settings.signing_paused, "the daily path signs on");
    }

    /// `wallet`'s daily grant (authVersion 1) of `keys`, signed with the
    /// wallet's secret, under `network`'s registryDomain.
    fn daily_grant(
        network: &NetworkParams,
        secret: &[u8; 32],
        keys: &[&keys::bls::SecretKey],
    ) -> protocol::messages::Grant {
        let rd = network.registry_domain;
        let account = keys::eip712::address_of_secret(secret).unwrap();
        let d = crate::api::GrantDraft {
            account: account.to_string(),
            auth_version: 1,
            ref_block_number: 10,
            ref_block_hash: node_api::hex::h32(&[3; 32]),
            keys: keys
                .iter()
                .map(|sk| crate::api::DraftKey {
                    pubkey: node_api::hex::h(&sk.public_key().to_bytes()),
                    share: 1,
                    pop: node_api::hex::h(sk.sign_pop(&rd, &account).as_bytes()),
                })
                .collect(),
            typed_data: String::new(),
            digest: String::new(),
            submitted: None,
        };
        let unsigned = d.grant([0; 65]).unwrap();
        d.grant(keys::eip712::sign(secret, &unsigned.grant_hash(&rd)).unwrap()).unwrap()
    }

    /// A real daily node whose key a devnet genesis seats for the wallet
    /// that granted it, wired in the validator's order: the very first read
    /// holds its account. Once the engine runs, after the chain's start, the
    /// awards view answers for that wallet's address account, with the key
    /// this computer's and named. A grant that comes while the node runs,
    /// from a second wallet for the node's other key, is in the next pass's
    /// read: an account this computer watches, its key its own and not
    /// named.
    #[test]
    fn the_awards_answer_for_this_computers_account() {
        use chain_block::testing::{self, Keyed};
        use chain_tx::consensus::{GenesisAccount, RosterFile, ROSTER_AUTHORIZATIONS};
        use chain_tx::testing::Wallet;
        use node_api::chain::{AccountKind, ChainApi, ChainApiError, Role};
        use std::time::{Duration, Instant};
        let first = keys::bls::SecretKey::from_ikm(&[51; 32]).unwrap();
        let other = keys::bls::SecretKey::from_ikm(&[52; 32]).unwrap();
        let (seed, seed2) = (b"awards wallet".as_slice(), b"awards watched wallet".as_slice());
        let (secret, secret2) = (keys::keccak256(seed), keys::keccak256(seed2));
        let wallet = Wallet::from_seed(seed).address();
        assert_eq!(keys::eip712::address_of_secret(&secret).unwrap().0, wallet, "one wallet on both sides");
        // The genesis: six accounts as the test chain's, the first seated
        // with this node's first key, signed in the devnet family's
        // registry domain.
        let network = crate::testnode::network("chain-awards");
        let rd = network.registry_domain;
        let mut accounts: Vec<GenesisAccount> = (0..6u8)
            .map(|i| {
                let (w, keys) = match i {
                    0 => (Wallet::from_seed(seed), vec![first.public_key().to_bytes()]),
                    _ => (testing::validator(i), vec![[0x10 + 2 * i; 48], [0x11 + 2 * i; 48]]),
                };
                GenesisAccount { auth: testing::authorization_in(&rd, &w, 1, &keys), weight: 100 + 10 * u64::from(i) }
            })
            .collect();
        accounts.sort_by_key(|a| a.auth.wallet);
        let roster = RosterFile { version: ROSTER_AUTHORIZATIONS, tdh_day: testing::N0 - 1, accounts };
        let data = crate::testnode::data_dir("chain-awards");
        let dir = devnet_genesis_dir(&data);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("network-id"), format!("{}\n", chain_tx::hash::hex(&testing::NID))).unwrap();
        std::fs::write(dir.join("roster"), roster.encode().unwrap()).unwrap();
        let sched = testing::sched(vec![]);
        let schedule = chain_tx::schedule::encode_schedule_file(&sched.entries()[..1]).unwrap();
        std::fs::write(dir.join("schedule"), schedule).unwrap();
        // The daily node, which holds the wallet's grant of its first key.
        let t = crate::testnode::TestNode::on(data.clone(), network.clone(), vec![first.clone(), other.clone()]);
        assert!(t.node.import_grant(&daily_grant(&network, &secret, &[&first])).unwrap());
        t.node.start().unwrap();
        t.node.tick().unwrap();
        // The chain on the same folder, an hour after its start.
        let after_start = testing::T0 / 1000 + 3600;
        let run = Arc::new(open(ChainSetup {
            network: network.clone(),
            data,
            clock: Arc::new(node_api::clock::ManualClock::at(after_start)),
            facts: NodeFacts { registry_domain: network.registry_domain, has_keys: true },
            signer: t.signer.clone(),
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
        // The validator's order: Node::new (which reads the keys view),
        // set_own, begin. At the source's first call, from the engine's
        // first pass, no read has gone out yet, and the read that pass
        // publishes is built from what the call gives: the very first read
        // holds the account.
        let status = t.node.status_api();
        let handles = run.handles.clone();
        let first_pass: Arc<Mutex<Option<(bool, usize)>>> = Arc::default();
        let seen = first_pass.clone();
        run.set_own(Arc::new(move || {
            let own = crate::chain_engine::own::accounts(&status.keys());
            let mut seen = seen.lock().unwrap();
            if seen.is_none() {
                // The handle is set as soon as the engine starts.
                let start = Instant::now();
                while handles.reads.get().is_none() && start.elapsed() < Duration::from_secs(10) {
                    std::thread::sleep(Duration::from_millis(5));
                }
                let out_before = handles.reads.get().and_then(Reads::latest).is_some();
                *seen = Some((out_before, own.len()));
            }
            own
        }));
        // GET /chain's `sync`: the bridge's refused count, and no rests
        // with no sync wired.
        run.set_refused_count(Arc::new(|| 7));
        let want = node_api::chain::ChainSyncCounts { rested_peers: 0, refused_requests: 7 };
        assert_eq!(run.info(1, None).sync, Some(want));
        run.begin();
        assert!(run.wait_open(Duration::from_secs(60)), "the chain's open didn't end");
        assert!(matches!(run.chain(), ChainOnNode::Running { .. }), "the chain isn't running");
        // The routes answer from the engine's first read on.
        let reads = run.handles.reads.get().expect("the engine runs").clone();
        let start = Instant::now();
        while reads.latest().is_none() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        while first_pass.lock().unwrap().is_none() && start.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let (out_before, accounts) = first_pass.lock().unwrap().expect("a pass asked for the accounts");
        assert!(!out_before, "a read went out before the first pass asked for this computer's accounts");
        assert_eq!(accounts, 1, "the first pass's read holds this computer's account");
        let api = run.api(Arc::new(|| 1), Arc::new(|| None));
        let view = loop {
            match api.awards() {
                Err(ChainApiError::Unavailable) if start.elapsed() < Duration::from_secs(30) => {
                    std::thread::sleep(Duration::from_millis(50))
                }
                r => break r,
            }
        };
        let view = view.expect("the awards answer for this computer's account (200)");
        assert_eq!(view.account, node_api::hex::h(&wallet));
        assert_eq!(view.kind, AccountKind::Address);
        assert_eq!(view.role, Role::Signer, "its key is this computer's and named");
        // A grant from a second wallet for the other key, while it runs.
        let wallet2 = keys::eip712::address_of_secret(&secret2).unwrap().0;
        assert!(t.node.import_grant(&daily_grant(&network, &secret2, &[&other])).unwrap());
        t.node.tick().unwrap();
        let start = Instant::now();
        let read = loop {
            let read = reads.latest().expect("a read");
            if read.accounts.len() == 2 || start.elapsed() > Duration::from_secs(30) {
                break read;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let by = |w: [u8; 20]| read.accounts.iter().find(|a| a.address == Some(w)).expect("the account is read");
        let (seated, watched) = (by(wallet), by(wallet2));
        assert_eq!(seated.account, chain_tx::hash::address_word(&wallet));
        let key = |a: &chain_node::read::AccountRead, id| a.keys.iter().find(|k| k.key_id == id).cloned().unwrap();
        let k = key(seated, first.public_key().key_id());
        assert!(k.own && k.named, "{k:?}");
        let k = key(watched, other.public_key().key_id());
        assert!(k.own && !k.named, "{k:?}");
        assert_eq!(api.awards().unwrap().account, node_api::hex::h(&wallet), "the account it signs for comes first");
        drop(api);
        drop(run);
    }

    /// The read port takes this computer's accounts at each pass and keeps
    /// the list it last took: a new list replaces it, and a source that
    /// panics leaves it as it was, said once until the source reads again.
    #[test]
    fn the_own_accounts_change_with_the_source_and_a_panic_keeps_the_last() {
        use chain_node::read::OwnKey;
        let account =
            |b: u8| OwnAccount { account: [b; 32], address: None, keys: vec![OwnKey { key_id: [b; 32], name: None }] };
        let now = Arc::new(Mutex::new(Some(vec![account(1)])));
        let given = now.clone();
        let source: OwnSource = Arc::new(move || {
            let list = given.lock().unwrap().clone();
            list.expect("the test's source panics")
        });
        let mut own =
            OwnRefresh { source: Arc::new(RwLock::new(None)), reads: Reads::default(), last: None, failing: false };
        own.refresh();
        assert_eq!(own.last, None, "no source yet");
        *own.source.write().unwrap() = Some(source);
        own.refresh();
        assert_eq!(own.last, Some(vec![account(1)]));
        *now.lock().unwrap() = None;
        own.refresh();
        own.refresh();
        assert!(own.failing);
        assert_eq!(own.last, Some(vec![account(1)]), "a panic keeps the last list");
        *now.lock().unwrap() = Some(vec![account(1), account(2)]);
        own.refresh();
        assert!(!own.failing);
        assert_eq!(own.last, Some(vec![account(1), account(2)]), "a key or grant added shows at the next pass");
    }

    /// OwnDays takes the line's checkpoint for its old days only when the
    /// run uses that checkpoint: not an earlier release's standing walk,
    /// whose TDH day isn't known, nor with no release.
    #[test]
    fn the_old_days_bound_is_the_line_used() {
        let line = Some((7, [7; 32], 20_775));
        let walk = |epoch, root| SyncRelease { epoch, root, known: None };
        let fc = |epoch, root| FcRelease { epoch, root, slot: 1, chain: Default::default() };
        assert_eq!(old_days_of(line, Some(&walk(7, [7; 32])), None), line, "its walk");
        assert_eq!(old_days_of(line, None, Some(&fc(7, [7; 32]))), line, "fork choice's from the store");
        assert_eq!(old_days_of(line, Some(&walk(6, [6; 32])), Some(&fc(6, [6; 32]))), None, "an earlier one stands");
        assert_eq!(old_days_of(line, None, None), None, "no release");
        assert_eq!(old_days_of(None, Some(&walk(7, [7; 32])), None), None, "no line");
    }

    /// maxWalletsPerIdentity as the schedule's rule set in force at a TDH
    /// day's start sets it (ChainRun::identity_days): a devnet's row 6
    /// entry of 8 (`entry_params_with`) reads 8 from its day on, not the
    /// code's 16; before the schedule starts, nothing.
    #[test]
    fn the_wallet_limit_is_read_from_the_schedule() {
        use chain_tx::schedule::{rule_entry, Entry, Schedule};
        let nid = [7; 32];
        let r = chain_tx::rules::Rules::v1(nid);
        let t0 = r.issuance_start_day;
        let mut es = vec![Entry::new(1, r.params(), 0, u64::from(t0) * DAY_MS)];
        for v in 2..=6u32 {
            es.push(rule_entry(&Schedule::new(es.clone(), nid), v, Some(t0 + v - 1)).unwrap());
        }
        let six = es.pop().unwrap();
        let params = chain_tx::membership::entry_params_with([0; 32], 8);
        es.push(Entry::new(6, params, six.activation_slot, six.activation_time_ms));
        let s = Schedule::new(es, nid);
        assert_eq!(s.check(), Vec::<String>::new());
        assert_eq!((max_wallets_on(&s, t0 + 5), max_wallets_on(&s, t0 + 40)), (Some(8), Some(8)));
        assert_eq!(max_wallets_on(&s, t0 - 1), None);
    }
}
