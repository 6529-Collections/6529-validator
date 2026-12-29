//! The node: the ports wired together, and the driver loop
//! (ARCHITECTURE.md, "The daily state machine").
//!
//! [`Node::tick`] is one pass of the driver at the clock's protocol time:
//! network events and finished jobs are applied, then every cycle in memory
//! is moved on (`crate::driver`). Slow work runs as jobs: the data source's
//! `poll` and `cycle_input`, `Compute`, the comparison and sync requests.
//! Under [`Node::run`] each kind has its own thread and a job's result is
//! applied on a later tick; when ticks are driven by hand (tests and
//! simulations) the jobs run inline and a tick goes on until nothing more
//! follows, so a whole cycle step completes deterministically in one call.

use crate::books::{decode_lease, Alerts, Exclusions, Grants, Settings};
use crate::core::{Core, CycleMem, Dirty};
use crate::inbound::Inbound;
use crate::labels::Labels;
use node_api::ports::{
    BookKind, Comparator, CompareOutcome, ComparisonInput, Compute, ComputeContext, ComputeOutcome, DataError,
    DataSource, DataStatus, HistoryState, NetEvent, Network, PeerRef, Prepared, ReportedUpload, Signer, Store,
};
use node_api::sm::alerts::{Event as AlertEvent, Note as StartNote};
use node_api::sync::{SyncAnswer, SyncRequest};
use node_api::{Clock, DataDir, NetworkKind, NetworkParams, PortError, StatusApi, Validated, B32};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::File;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use std::time::Duration;

/// What the node is: its network, its validated configuration, its data
/// directory.
#[derive(Clone, Debug)]
pub struct NodeParams {
    /// Mainnet or the devnet of the genesis.
    pub network: NetworkParams,
    /// The configuration with the mode's defaults resolved.
    pub config: Validated,
    /// The data directory.
    pub data: DataDir,
    /// The devnet's genesis, on a devnet.
    pub devnet: Option<node_api::DevnetGenesis>,
}

/// The parts, built by `validator run` (ARCHITECTURE.md, "Wiring").
pub struct Ports<D, C>
where
    D: DataSource,
    C: Compute<Input = D::Input>,
{
    /// Protocol time.
    pub clock: Arc<dyn Clock>,
    /// The node's state.
    pub store: Arc<dyn Store>,
    /// The keys.
    pub signer: Arc<dyn Signer>,
    /// Ethereum, or the devnet's replay.
    pub data: D,
    /// TDH v1.4 with the dual run.
    pub compute: C,
    /// Peers.
    pub network: Arc<dyn Network>,
    /// Historical comparison port. The validator leaves this unset.
    pub comparator: Option<Arc<dyn Comparator>>,
    /// The 6529 chain's TDH day bridge, when the chain is on: handed each
    /// computed day once, never waited for ([`crate::chain_days`]).
    pub chain_days: Option<Arc<dyn node_api::ports::ChainDays>>,
}

/// What one pass of the driver did, for tests and logs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tick {
    /// Cycles whose state changed: (day, new state).
    pub changed: Vec<(u32, node_api::types::CycleState)>,
    /// Objects published.
    pub published: u32,
}

/// The chain's resume of a key: its chain record raised to the chain's
/// floor, then the daily record; the daily resume's cycle.
pub type ChainResume = Arc<dyn Fn(&B32) -> Result<Option<u32>, String> + Send + Sync>;

/// Why the 6529 chain stopped on this computer, while it is stopped; `None`
/// while it runs, before it starts, or when this release has none. The
/// driver reads it each pass for CHAIN_OFF ([`Node::set_chain_stop`]).
pub type ChainStopped = Arc<dyn Fn() -> Option<node_api::chain_off::ChainStop> + Send + Sync>;

/// Whether the chain stopped on this computer as this release is too old to
/// follow it ([`Node::set_release_too_old`]).
pub type ReleaseTooOld = Arc<dyn Fn() -> bool + Send + Sync>;

/// CHAIN_UNPLANNED's words while the current epoch's chain duties can't be
/// worked out on this computer (`chain_engine::unplanned`); `None` while
/// they can.
pub type ChainUnplanned = Arc<dyn Fn() -> Option<String> + Send + Sync>;

/// What the compute lane calls after each computation, its input dropped
/// ([`Node::set_after_compute`]): `validator run` gives the heap's freed
/// memory back to the system there.
pub type AfterCompute = Arc<dyn Fn() + Send + Sync>;

/// Power and sleep on a Mac or a Windows PC as `validator run` sees them
/// ([`Node::set_power`]), for `StatusSnapshot::power`.
pub type PowerSource = Arc<dyn Fn() -> Option<node_api::status::PowerView> + Send + Sync>;

/// The chain's alerts a node reads each pass, each its code, level and
/// words ([`Node::set_chain_turn_alerts`]).
pub type ChainAlerts = Arc<dyn Fn() -> Vec<(&'static str, node_api::types::AlertLevel, String)> + Send + Sync>;

/// The 6529 chain's TDH days under rule version 5, as the driver reads them
/// each pass ([`Node::set_chain_tdh`]).
#[derive(Clone)]
pub struct ChainTdh {
    /// Whether the chain applies TDH days by attestation at its clock now
    /// (rule version 5 in force): the daily certificate is then display
    /// only, and CERTIFICATE, SPLIT and ROOT_NOT_STRONG aren't raised.
    pub agrees: Arc<dyn Fn() -> bool + Send + Sync>,
    /// The TDH days' alerts as they stand ([`node_api::tdh_alerts::alerts`]),
    /// given what the daily path waits for on each day; `None` when the
    /// chain's view couldn't be read this time.
    #[allow(clippy::type_complexity)]
    pub alerts: Arc<
        dyn Fn(&dyn Fn(u32) -> Option<node_api::types::WaitReason>) -> Option<Vec<node_api::tdh_alerts::TdhAlert>>
            + Send
            + Sync,
    >,
}

/// The data source as the parts that are not generic over it see it.
pub(crate) trait Chain: Send + Sync {
    fn latest_finalized(&self) -> Result<(u64, B32), PortError>;
    fn block_is_canonical(&self, number: u64, hash: &B32) -> Result<bool, PortError>;
    fn history_state(&self) -> HistoryState;
    fn scan_progress(&self) -> Option<(u64, u64)>;
    fn scan_headers(&self) -> Option<(u64, u64)>;
    fn connecting(&self) -> Option<node_api::ports::SourceConnecting>;
    fn live_status(&self) -> node_api::ports::DataStatus;
    fn trouble(&self) -> Option<String>;
    fn history_page(
        &self,
        history: &protocol::messages::History,
        from_leaf: u64,
        max_leaves: u32,
    ) -> Result<(Vec<u8>, bool), PortError>;
}

struct PortsChain<D: DataSource, C: Compute<Input = D::Input>>(Arc<Ports<D, C>>);

impl<D: DataSource, C: Compute<Input = D::Input>> Chain for PortsChain<D, C> {
    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        self.0.data.latest_finalized()
    }
    fn block_is_canonical(&self, number: u64, hash: &B32) -> Result<bool, PortError> {
        self.0.data.block_is_canonical(number, hash)
    }
    fn history_state(&self) -> HistoryState {
        self.0.data.history_state()
    }
    fn scan_progress(&self) -> Option<(u64, u64)> {
        self.0.data.scan_progress()
    }
    fn scan_headers(&self) -> Option<(u64, u64)> {
        self.0.data.scan_headers()
    }
    fn connecting(&self) -> Option<node_api::ports::SourceConnecting> {
        self.0.data.connecting()
    }
    fn live_status(&self) -> node_api::ports::DataStatus {
        self.0.data.status()
    }
    fn trouble(&self) -> Option<String> {
        self.0.data.trouble()
    }
    fn history_page(
        &self,
        history: &protocol::messages::History,
        from_leaf: u64,
        max_leaves: u32,
    ) -> Result<(Vec<u8>, bool), PortError> {
        self.0.data.history_page(history, from_leaf, max_leaves)
    }
}

/// What the process meets outside the node: `(code, words)` for each
/// problem now ([`Node::set_local_problems`]).
pub type LocalProblems = Arc<dyn Fn() -> Vec<(&'static str, String)> + Send + Sync>;

/// The codes of [`LocalProblems`]: `LOG`, the log file can't be written;
/// `BRIDGE_LINE`, `config.toml` lists bridge lines Tor can't use, which the
/// run left out (B139); `TOR_FOLDER`, Tor refused a folder (which, why, the
/// command that fixes it); `TOR_STATE`, Tor's saved state couldn't be read,
/// so this run set it aside and started Tor fresh; `TOR_PROXY`, the proxy Tor
/// goes through doesn't answer while Tor isn't connected (rc.13).
pub const LOCAL_CODES: &[&str] = &["LOG", "BRIDGE_LINE", "TOR_FOLDER", "TOR_STATE", "TOR_PROXY"];

/// The level of a [`LOCAL_CODES`] alert: `TOR_STATE` is a notice (the
/// validator dealt with it), the others need the holder (AL2).
pub fn local_level(code: &str) -> node_api::types::AlertLevel {
    match code {
        "TOR_STATE" => node_api::types::AlertLevel::AL4,
        _ => node_api::types::AlertLevel::AL2,
    }
}

/// What the driver, the inbound validator and the local API share.
pub(crate) struct Shared {
    pub network: NetworkParams,
    pub config: Validated,
    pub data_dir: DataDir,
    pub devnet: Option<node_api::DevnetGenesis>,
    pub core: Mutex<Core>,
    pub cache: RwLock<crate::api::Cache>,
    pub signer: Arc<dyn Signer>,
    pub store: Arc<dyn Store>,
    pub net: Arc<dyn Network>,
    pub clock: Arc<dyn Clock>,
    pub chain: Arc<dyn Chain>,
    /// The 6529 chain's side of P53 §5.2's delegate test, for the grants a
    /// contract wallet's delegate signs. A node without a chain has none.
    pub delegates: std::sync::OnceLock<chain_node::grant_views::GrantViews>,
    /// D130's peer queries, when `validator run` wired node-net's client
    /// (bootstrap operators); else [`crate::history::PeersHistory`].
    pub history: Mutex<Option<Arc<dyn node_api::HistoryPeers>>>,
    /// D130's walks the driver gave up ([`crate::sm::walk_watch`]): the
    /// newest one's number. A walk numbered at or below it stops at its next
    /// step. Set under the core lock.
    pub walk_given_up: std::sync::atomic::AtomicU64,
    /// The steps D130's walks have done, for the driver's watch: a walk that
    /// counts none for ten minutes is given up.
    pub walk_steps: std::sync::atomic::AtomicU64,
    /// `StatusSnapshot::cli_data_dir`, as `validator run` set it.
    pub cli_data_dir: Mutex<Option<String>>,
    /// When the account page last asked peers for a wallet's grants
    /// (`crate::api::account_grants`), so a page that looks a wallet up
    /// again does not ask again within a minute.
    pub grant_asks: Mutex<BTreeMap<node_api::types::Address, u64>>,
    /// Each wallet's newest grant as peers last served it, with verified
    /// signatures (`crate::api::account_grants`). The account page shows
    /// it while its reference block can't be checked yet and the book
    /// leaves it out (B135: a new computer's setup didn't see the keys its
    /// account already listed, and drafted without them).
    pub grants_served: Mutex<BTreeMap<node_api::types::Address, crate::api::Served>>,
    /// The `SubmitGrant`s running now: the same grant sent again meanwhile
    /// waits for the first and is answered as kept
    /// (`crate::api::Submitting`).
    pub submitting: crate::api::Submitting,
    /// The automatic Tor report went to the log in this run (it goes once).
    pub tor_report_logged: std::sync::atomic::AtomicBool,
    /// This computer's own proxy, for `TorView::system_proxy`: never used
    /// by itself.
    pub system_proxy: crate::system_proxy::SystemProxy,
    /// The release check (`docs/releases-feed.md`), when `validator run`
    /// wired one: `StatusSnapshot::update`, the update alerts,
    /// `CheckUpdates`.
    pub updates: Mutex<Option<Arc<dyn node_api::ports::Updates>>>,
    /// What this machine's process meets outside the node, by alert code
    /// ([`LOCAL_CODES`]): `validator run` wires its log file's failed
    /// writes (`LOG`). Each pass raises an AL2 alert for each, and clears it
    /// once it holds no more.
    pub local_problems: Mutex<Option<LocalProblems>>,
    /// How Settings and the status check `[tor] bridges` lines (B139):
    /// node-net's, with Arti's parser, from `validator run`; else web
    /// addresses only (`api::plain_bridge_check`).
    pub bridge_check: Mutex<Option<node_api::config::BridgeCheck>>,
    /// This node's answer to `ObjectQuery::PeerKeys` (D156), signed once for
    /// its peer ID and the keys that stand authorized, and signed again when
    /// either changes.
    pub peer_keys: Mutex<Option<crate::sources::OwnStatements>>,
    /// The connected peers as the last background round saw them
    /// (`crate::members::refresh`), by peer ID: `NetworkView.connections`.
    pub peers_seen: Mutex<BTreeMap<String, crate::members::PeerSeen>>,
    /// The peers this node lists: the release's built-in ones, as
    /// `validator run` sets them, and `config.toml`'s bootstrap entries.
    pub bootstrap_peers: Mutex<crate::members::Listed>,
    /// Names a report's `softwareId` from the signed release list held, as
    /// `validator run` sets it.
    pub release_names: Mutex<Option<crate::members::ReleaseNames>>,
    /// The chain's resume of a key, while the chain runs
    /// ([`Node::set_chain_resume`]).
    pub chain_resume: Mutex<Option<ChainResume>>,
    /// Why the chain stopped, while it is stopped ([`Node::set_chain_stop`]).
    pub chain_stop: Mutex<Option<ChainStopped>>,
    /// The chain stopped as this release is too old to follow it
    /// ([`Node::set_release_too_old`]).
    pub release_too_old: Mutex<Option<ReleaseTooOld>>,
    /// An epoch whose chain duties can't be worked out
    /// ([`Node::set_chain_unplanned`]).
    pub chain_unplanned: Mutex<Option<ChainUnplanned>>,
    /// The own chain turns' alerts ([`Node::set_chain_turn_alerts`]).
    pub chain_turn_alerts: Mutex<Option<ChainAlerts>>,
    /// The chain's TDH days under rule version 5 ([`Node::set_chain_tdh`]).
    pub chain_tdh: Mutex<Option<ChainTdh>>,
    /// The days TDH groups wallets by the chain's identities, and the most
    /// wallets an identity holds ([`Node::set_identity_days`]).
    pub identity_days: Mutex<Option<crate::standing::IdentityDays>>,
    /// Called on the compute lane after each computation
    /// ([`Node::set_after_compute`]).
    pub after_compute: Mutex<Option<AfterCompute>>,
    /// `StatusSnapshot::power` ([`Node::set_power`]).
    pub power: Mutex<Option<PowerSource>>,
    /// The Ethereum fork horizon in force ([`Node::set_eth_horizon`]): the
    /// alerts', the status's and the daily inputs' (`crate::eth_horizon`).
    pub eth_horizon: node_api::EthHorizon,
    /// The keys the holder retired, as the chain's key ring reads them
    /// ([`Node::chain_retired`]): the settings' retired set at start, and
    /// each key `ControlCommand::RetireKey` puts there; `None` while the
    /// settings couldn't be read and the holder hasn't resumed signing since
    /// (AL1 SETTINGS), when the chain signs with no key. Its own lock, so
    /// the chain's thread never waits on the core.
    pub chain_retired: RwLock<Option<BTreeSet<B32>>>,
}

impl Shared {
    pub(crate) fn delegate_view(&self) -> &dyn protocol::delegates::DelegateView {
        match self.delegates.get() {
            Some(view) => view,
            None => &protocol::delegates::NoChain,
        }
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, Core> {
        self.core.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The Ethereum fork horizon this node shows at `now`: mainnet's in
    /// force, none on a devnet (`crate::eth_horizon::on_network`).
    pub(crate) fn eth_horizon_at(&self, now: u64) -> Option<u64> {
        crate::eth_horizon::on_network(self.network.kind, &self.eth_horizon, now)
    }

    pub(crate) fn is_devnet(&self) -> bool {
        self.network.kind == NetworkKind::Devnet && !self.network.is_mainnet_id()
    }

    /// Whether the driver gave up D130's walk `seq` ([`Self::walk_given_up`]).
    pub(crate) fn walk_stopped(&self, seq: u64) -> bool {
        seq <= self.walk_given_up.load(Ordering::SeqCst)
    }

    /// The bridge check (B139): the one `validator run` set, else web
    /// addresses only.
    pub(crate) fn bridge_check(&self) -> node_api::config::BridgeCheck {
        self.bridge_check
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
            .unwrap_or_else(crate::api::plain_bridge_check)
    }

    /// Every history checkpoint this node checks a joining history against
    /// (D156), oldest first: on mainnet the release's own (set at build
    /// time) and the signed release list's; on any network the operator's
    /// (`ethereum.history.checkpoints`). One per cycle: a second for the
    /// same cycle that differs is dropped, with the first kept (the
    /// release's before the list's, the list's before the operator's).
    pub(crate) fn history_checkpoints(&self) -> Vec<protocol::checkpoint::Checkpoint> {
        let mut all: Vec<node_api::release::HistoryCheckpoint> = Vec::new();
        if self.network.is_mainnet_id() {
            all.extend(node_api::release::history_checkpoint());
            let listed =
                self.updates.lock().unwrap_or_else(|p| p.into_inner()).as_ref().map(|u| u.history_checkpoints());
            all.extend(
                listed.unwrap_or_default().iter().filter_map(|t| node_api::release::HistoryCheckpoint::parse(t).ok()),
            );
        }
        for t in &self.config.config.ethereum.history.checkpoints {
            if let Ok(c) = node_api::release::HistoryCheckpoint::parse(t) {
                all.push(c);
            }
        }
        let mut by_day: BTreeMap<u32, protocol::checkpoint::Checkpoint> = BTreeMap::new();
        // Only this chain's days (D168): chain 1's checkpoints name roots and
        // certificates chain 2 never holds; chain 2's are no use to chain 1.
        for c in all.into_iter().filter(|c| self.network.counts_day(c.pin.cycle_day)) {
            by_day.entry(c.pin.cycle_day).or_insert_with(|| c.checkpoint());
        }
        by_day.into_values().collect()
    }
}

/// Why a sync request was sent.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Purpose {
    /// Grants a vote named.
    Grants,
    /// The grants of one of this node's accounts, before signing cycle `day`.
    GrantRefresh(u32, node_api::types::Address),
    /// A page of a cycle's votes, and which (0 for the first).
    Votes(u32, u16),
    /// A peer's Roster object of a cycle, by `rosterRoot` (conformance I12).
    Roster(u32, B32),
    /// The final certificates of a cycle this node missed the final time
    /// of (it was off): round 3, a day missed whole kept no certificate.
    Finals(u32),
    /// What a peer holds of a day this node cannot check yet (no roster:
    /// its history is not here), for [`crate::core::Core::heard`]. Gossip
    /// carries a certificate's bytes once however many validators hold
    /// it, so a second statement that a day is final comes only by asking.
    Heard(u32),
    /// rc.8 catch-up: every grant the peer holds, page by page.
    GrantBook,
    /// rc.8 catch-up: the evidence the peer holds naming this cycle.
    Evidence(u32),
    /// The certificates a peer holds of a day whose signing time this
    /// process started in ([`crate::core::StartCatchUp`]): merged as
    /// gossiped ones are.
    StartCerts(u32),
    /// One page of a day's votes from one key on: that key's vote, asked
    /// once its grant came after its places were taken.
    KeyVote(u32),
}

pub(crate) enum Job<I> {
    Poll(u64),
    Input(u32),
    Compute(u32, Prepared<I>),
    Compare(u32, ComparisonInput, Vec<ReportedUpload>),
    Request(Purpose, PeerRef, SyncRequest),
    /// D130: the agreed history of a recent STRONG cycle, from peers: today,
    /// and the walk's number ([`crate::sm::walk_watch`]).
    Join(u32, u64),
    /// B93: the network's recent days, checked forward from a history
    /// checkpoint while the node has no history; apart from [`Job::Join`],
    /// on its own thread.
    Chain(u32),
    /// The lease of the eight cycles before `today`, from peers' FINAL
    /// certificates of `certs_from..today` when `certs` (conformance I14),
    /// and of the days before the chain's first from its checkpoint when
    /// `seed` (D168; [`crate::sm::lease_catchup`]).
    Lease {
        today: u32,
        certs: Option<u32>,
        seed: bool,
    },
    /// The exclusion timeline of the cycles before this one, from peers'
    /// FINAL certificates (P53 §8.3, §13.1 "Joining nodes"; conformance
    /// I14, C8.14, C13.9).
    Timeline(u32),
    /// A 6529 chain TDH day this node lacks, worked out again from its own
    /// stored Ethereum data ([`crate::backfill`]), on the compute lane.
    Backfill(u32),
}

/// What [`Job::Timeline`] found.
#[derive(Debug)]
pub(crate) struct Timeline {
    /// The cycles asked.
    pub asked: std::ops::Range<u32>,
    /// Per peer asked, each cycle's excluded accounts as the FINAL
    /// certificates it served list them: when and how long (P53 §13.1).
    pub served: Vec<BTreeMap<u32, Vec<B32>>>,
    /// The double votes the peers served, each checked here against its
    /// named cycle's roster: what opens an incident (D162).
    pub faults: Vec<SyncedFault>,
}

/// A double vote a joining node fetched by sync and checked against its
/// named cycle's roster (P53 §13.1, "Whose fault"; D162).
#[derive(Clone, Debug)]
pub(crate) struct SyncedFault {
    /// The evidence.
    pub evidence: protocol::messages::Evidence,
    /// Its CE bytes, for the store.
    pub ce: Vec<u8>,
    /// The account the named cycle's roster lists for the key.
    pub cid: B32,
    /// VA8: the keys of the grant that roster lists for the account.
    pub grant_keys: Vec<B32>,
    /// The grants that prove the key, so that the evidence checks again
    /// after a restart (`EvidencePool::insert_stored`).
    pub grants: Vec<protocol::grants::ValidGrant>,
}

/// Evidence a timeline walk checks, at most: double votes are rare, and each
/// one a node does not hold the roster of costs a round of requests.
pub const SYNCED_EVIDENCE_MAX: usize = 64;

/// The earliest cycle a strict majority of the peers asked served a FINAL
/// certificate for, in a [`Timeline`]'s answers: the network's first day as
/// its peers record it (`NetworkView.first_day` on a node that was not live
/// then). One peer cannot move it.
pub(crate) fn network_first_day(served: &[BTreeMap<u32, Vec<B32>>]) -> Option<u32> {
    let mut backers: BTreeMap<u32, usize> = BTreeMap::new();
    for s in served {
        for d in s.keys() {
            *backers.entry(*d).or_default() += 1;
        }
    }
    backers.into_iter().find(|(_, n)| 2 * n > served.len()).map(|(d, _)| d)
}

/// After a restart, the evidence this node kept comes back from the store
/// into its pool, for every day it keeps objects of: each piece the pool
/// would still keep (`EvidencePool::insert_stored`: the last 730 cycles, or
/// a fault the exclusion book holds). The node then serves it to joining
/// nodes again (P53 §8.3, §13.1; D162) and keeps its slot. Only the
/// evidence of cycles not yet frozen used to come back, so a restarted
/// node served no older evidence (B105).
fn restore_evidence(core: &mut Core, store: &dyn Store) {
    use protocol::ce::TopLevel;
    let today = crate::core::day_of(core.now);
    let grants = core.grants.book.clone();
    let book = core.exclusions.book.clone();
    let mut stored: BTreeMap<String, u32> = BTreeMap::new();
    let mut refused: Vec<String> = Vec::new();
    // The days kept, and any later day a listed piece names: the clock at a
    // start is not trusted yet, and one behind across midnight would
    // otherwise leave a piece listed yesterday unread.
    let listed = core.settings.pending_evidence.keys().chain(&core.settings.pending_evidence_unknown);
    let later: BTreeSet<u32> = listed.filter_map(|k| crate::sm::evidence::named(k)).filter(|d| *d > today).collect();
    for day in (today.saturating_sub(crate::core::KEEP_CYCLES)..=today).chain(later) {
        for ce in store.objects(day, node_api::ports::ObjectKind::Evidence).unwrap_or_default() {
            match protocol::messages::Evidence::decode(&ce) {
                Ok(e) if e.cycle_day() == day => {
                    let key_id = e.key_id();
                    let _ = core.evidence.insert_stored(e, &grants, today.max(day), &book);
                    // Only a piece the pool holds can be recorded.
                    let key = crate::books::pending_evidence_key(&key_id, day);
                    if !core.evidence.contains(&key_id, day) {
                        refused.push(key);
                    } else if !book.is_void(day, &key_id) {
                        // Held and not yet in the exclusion book.
                        stored.insert(key, day);
                    }
                }
                _ => {}
            }
        }
    }
    // Evidence not yet recorded in the exclusion book goes back to wait for
    // its cycle's close, with the cycle it first arrived in; a stored piece
    // no list names (a crash in an older release) comes back as an orphan.
    let r = crate::sm::evidence::restore(
        &core.settings.pending_evidence,
        &core.settings.pending_evidence_unknown,
        &stored,
        today,
    );
    for k in &r.unstored {
        if refused.contains(k) {
            tracing::info!(
                "evidence: the double vote {} can't be checked against the grants this validator holds; set aside",
                crate::sm::evidence::piece_words(k)
            );
        } else {
            tracing::info!(
                "evidence: the double vote {} was listed but never stored; it comes again from peers",
                crate::sm::evidence::piece_words(k)
            );
        }
    }
    for k in &r.orphans {
        tracing::warn!(
            "evidence: the double vote {} was stored but not listed; it is recorded as arriving on the cycle it names",
            crate::sm::evidence::piece_words(k)
        );
    }
    core.evidence_sm = r.state;
    let (known, unknown) = crate::sm::evidence::persist(&core.evidence_sm);
    if core.settings.pending_evidence != known || core.settings.pending_evidence_unknown != unknown {
        core.settings.pending_evidence = known;
        core.settings.pending_evidence_unknown = unknown;
        core.dirty.settings = true;
    }
    if !core.evidence_sm.pieces.is_empty() {
        tracing::info!(
            pieces = core.evidence_sm.pieces.len(),
            "evidence: {} piece(s) held before the restart wait to be recorded at their cycle's close",
            core.evidence_sm.pieces.len()
        );
    }
}

/// The alert raised when the saved settings could not be read.
pub const SETTINGS_ALERT: &str = "SETTINGS";

/// The keyIds of `settings`' retired keys.
pub(crate) fn retired_ids(settings: &crate::books::Settings) -> BTreeSet<B32> {
    settings.retired.iter().filter_map(|k| node_api::hex::parse32(k).ok()).collect()
}
/// Its words.
pub const SETTINGS_WORDS: &str =
    "This validator couldn't read its saved settings, which say which keys are retired or \
                                  stopped, so it paused signing, on the 6529 chain too. Check your keys, then \
                                  resume.";
/// The copy of settings that could not be read, beside the settings file.
pub const SETTINGS_UNREADABLE: &str = "settings.json.unreadable";

/// A key stopped for running elsewhere is kept in two places, the signer's
/// stop file and the settings' entry; a crash between the two writes, or
/// settings that could not be read, leaves one without the other. At the
/// start they are put back together, the key always kept stopped
/// ([`crate::sm::elsewhere::reconcile`]).
fn reconcile_stopped_keys(core: &mut Core, signer: &dyn node_api::Signer) {
    use crate::sm::elsewhere::{reconcile, Action};
    for key in core.key_ids.clone() {
        let id = node_api::hex::h32(&key);
        let stopped = match signer.key_stopped(&key) {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!("key {}: can't read whether it is stopped: {e}", core.key_code(&key));
                continue;
            }
        };
        let entry = core.settings.key_elsewhere.get(&id).map(|v| v.cycle_day);
        match reconcile(stopped, entry) {
            Action::None => {}
            Action::Recreate { cycle_day } => {
                tracing::warn!(
                    cycle = cycle_day,
                    "key {}: this computer stopped it earlier for running elsewhere, and the reason wasn't kept",
                    core.key_code(&key)
                );
                let now = core.now;
                core.settings.key_elsewhere.insert(
                    id,
                    node_api::status::KeyElsewhereView {
                        evidence: node_api::status::ELSEWHERE_STOPPED.to_string(),
                        cycle_day,
                        since_unix: now,
                        peer_id: None,
                        stop: None,
                    },
                );
                core.dirty.settings = true;
                let code = core.key_code(&key);
                core.alert(
                    node_api::types::AlertLevel::AL1,
                    crate::elsewhere::ALERT,
                    None,
                    format!(
                        "This computer stopped key {code} earlier, after it saw the key sign on another computer. \
                         The details weren't kept. Resume it only if no other computer runs it."
                    ),
                );
            }
            Action::Restop { cycle_day } => {
                tracing::warn!(
                    cycle = cycle_day,
                    "key {}: its settings say it was stopped for running elsewhere; stopping it again",
                    core.key_code(&key)
                );
                if let Err(e) = signer.stop_key(&key, cycle_day) {
                    tracing::error!("key {}: the stop could not be written: {e}", core.key_code(&key));
                }
            }
        }
    }
}

/// Pages of a peer's grant book asked in one catch-up (`Purpose::GrantBook`).
pub const GRANT_BOOK_PAGES: usize = 64;

/// Peers asked for the exclusion timeline, at most.
pub const TIMELINE_PEERS_MAX: usize = 8;
/// The walk back stops after this many cycles in a row that no peer served
/// a FINAL certificate for: before the network's first certified cycle.
/// More than a month, so an outage of the network's own does not end it.
pub const TIMELINE_EMPTY_STOP: u32 = 45;
/// A peer that fails this many requests in a row is not asked again in the
/// walk (it then serves nothing: it counts against, P53 §13.1).
const TIMELINE_PEER_FAILURES: u32 = 3;

pub(crate) enum Done<I> {
    Poll(Result<DataStatus, PortError>),
    Input(u32, Result<Prepared<I>, DataError>),
    Computed(u32, ComputeOutcome),
    Compared(u32, Result<CompareOutcome, PortError>),
    Answer(Purpose, PeerRef, SyncRequest, Result<SyncAnswer, PortError>),
    /// A `sync/grants` answer, checked off the core lock
    /// (`crate::grantsync::check_answer`): what may be kept.
    Grants(Purpose, PeerRef, crate::grantsync::Checked),
    /// What D130's walk found, or why it found nothing, with the walk's
    /// number.
    Joined(u64, Result<JoinFound, crate::sm::join::Why>),
    /// What a run of the checkpoint chain checked, or why it could not
    /// start.
    Chained(Result<crate::chain::ChainFound, String>),
    /// (account, cycle) of every signer of a FINAL certificate peers
    /// served for the cycles asked, verified (conformance I14).
    /// The lease entries, what the seed came to, and whether a peer served
    /// a certificate of the days asked for.
    Leased(Vec<(B32, u32)>, crate::sm::lease_catchup::SeedOutcome, bool),
    /// The exclusion timeline peers served, if any certificate was had.
    Timeline(Option<Timeline>),
    /// What working a chain TDH day out again came to.
    Backfilled(u32, crate::backfill::Outcome),
    /// The job panicked (security review M2): its thread lives on, the
    /// driver raises AL1, and the job runs again when next due.
    Panicked(JobKey, String),
}

/// The words of a panic's payload.
pub(crate) fn panic_message(p: &(dyn std::any::Any + Send)) -> String {
    if let Some(s) = p.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = p.downcast_ref::<String>() {
        s.clone()
    } else {
        "a panic without a message".into()
    }
}

/// Runs a job, turning a panic into [`Done::Panicked`] so that no worker
/// thread dies silently (security review M2).
fn run_caught<D: DataSource, C: Compute<Input = D::Input>>(w: &Worker<D, C>, job: Job<D::Input>) -> Done<D::Input> {
    let key = job.key();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| w.run(job))) {
        Ok(d) => d,
        Err(p) => Done::Panicked(key, panic_message(&*p)),
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum JobKey {
    Poll,
    Input(u32),
    Compute(u32),
    Compare(u32),
    Request(Purpose, PeerRef),
    Join,
    Chain,
    Lease,
    Timeline,
    Backfill(u32),
}

impl<I> Job<I> {
    fn key(&self) -> JobKey {
        match self {
            Job::Poll(_) => JobKey::Poll,
            Job::Input(d) => JobKey::Input(*d),
            Job::Compute(d, _) => JobKey::Compute(*d),
            Job::Compare(d, _, _) => JobKey::Compare(*d),
            Job::Request(p, peer, _) => JobKey::Request(p.clone(), peer.clone()),
            Job::Join(..) => JobKey::Join,
            Job::Chain(_) => JobKey::Chain,
            Job::Lease { .. } => JobKey::Lease,
            Job::Timeline(_) => JobKey::Timeline,
            Job::Backfill(d) => JobKey::Backfill(*d),
        }
    }
}

impl JobKey {
    /// The job as a PANIC alert names it (its kind, without the peer) and
    /// the day it is about: the alert ends when that job next runs without
    /// a panic.
    pub(crate) fn subject(&self) -> (String, Option<u32>) {
        let (job, day) = match self {
            JobKey::Poll => ("poll", None),
            JobKey::Input(d) => ("input", Some(*d)),
            JobKey::Compute(d) => ("compute", Some(*d)),
            JobKey::Compare(d) => ("compare", Some(*d)),
            // A request is about its purpose, not the peer: another
            // purpose's success ends nothing.
            JobKey::Request(p, _) => {
                let what = format!("{p:?}");
                return (format!("request {}", what.split('(').next().unwrap_or("")), None);
            }
            JobKey::Join => ("join", None),
            JobKey::Chain => ("chain", None),
            JobKey::Lease => ("lease", None),
            JobKey::Timeline => ("timeline", None),
            JobKey::Backfill(d) => ("backfill", Some(*d)),
        };
        (job.to_string(), day)
    }
}

impl<I> Done<I> {
    pub(crate) fn key(&self) -> JobKey {
        match self {
            Done::Poll(_) => JobKey::Poll,
            Done::Input(d, _) => JobKey::Input(*d),
            Done::Computed(d, _) => JobKey::Compute(*d),
            Done::Compared(d, _) => JobKey::Compare(*d),
            Done::Answer(p, peer, _, _) | Done::Grants(p, peer, _) => JobKey::Request(p.clone(), peer.clone()),
            Done::Joined(..) => JobKey::Join,
            Done::Chained(_) => JobKey::Chain,
            Done::Leased(..) => JobKey::Lease,
            Done::Timeline(_) => JobKey::Timeline,
            Done::Backfilled(d, _) => JobKey::Backfill(*d),
            Done::Panicked(k, _) => k.clone(),
        }
    }
}

/// What D130's walk found.
#[derive(Clone, Debug)]
pub(crate) struct JoinFound {
    /// The agreement.
    pub agreed: protocol::reports::AgreedHistory,
    /// The lease rebuilt from the certificates of the eight cycles up to
    /// it: (account, cycle) of every verified signer.
    pub lease: Vec<(B32, u32)>,
    /// The `grantHash` of every key on the agreed roster: asked of peers
    /// once the history is held, through the checks every synced grant
    /// passes (security review H2), so a joiner's first rosters are the
    /// network's rather than its own account alone (round 2: a joiner's
    /// first certificate counted one account, and its pages said "1 key").
    pub grants: Vec<B32>,
    /// The machines that served the history, each with the account its
    /// statements name, checked against the grants the walk verified
    /// (D156, for transparency only).
    pub sources: node_api::status::HistorySources,
}

/// Where a walk of the checkpoint chain starts ([`Worker::chain_walk`]).
pub(crate) enum ChainStart<'a> {
    /// A history checkpoint: its cycle's Roster object comes from peers.
    /// With `check`, its own cycle's certificate is checked and walked as
    /// the first day.
    Checkpoint { cp: &'a protocol::checkpoint::Checkpoint, check: bool },
    /// A day the chain reached before from the same checkpoint, and that
    /// checkpoint's roster, which every day is checked against.
    Checked(protocol::checkpoint::ChainEnd, Arc<protocol::messages::Roster>),
}

/// One day of a walk of the checkpoint chain, as [`Worker::chain_walk`]
/// hands it on.
pub(crate) struct Walked<'a> {
    /// The cycle.
    pub day: u32,
    /// What the peers asked served of it; `None` when too few answered.
    pub served: Option<&'a [protocol::reports::Served]>,
    /// The FINAL certificate the checkpoint's roster endorsed, the Roster
    /// object it verified against, and what verifying it found.
    pub endorsed: Option<(
        &'a protocol::messages::Certificate,
        &'a protocol::messages::Roster,
        &'a protocol::certificate::Verified,
    )>,
}

/// What a job runs with.
pub(crate) struct Worker<D: DataSource, C: Compute<Input = D::Input>> {
    pub ports: Arc<Ports<D, C>>,
    pub ctx: ComputeContext,
    pub shared: Arc<Shared>,
}

impl<D: DataSource, C: Compute<Input = D::Input>> Clone for Worker<D, C> {
    fn clone(&self) -> Self {
        Worker { ports: self.ports.clone(), ctx: self.ctx.clone(), shared: self.shared.clone() }
    }
}

impl<D: DataSource, C: Compute<Input = D::Input>> Worker<D, C> {
    /// D130, D156 (ARCHITECTURE.md §2.9): the history of one cycle from
    /// peers. With history checkpoints (mainnet always has the release's),
    /// the cycle is a checkpoint's own, the newest at or before today first
    /// (`protocol::checkpoint::at_checkpoint`; one peer is enough): its
    /// history and its roster are the checkpoint's, and every later day
    /// this node computes itself (AGREE-01, rc.8: a later day's signatures
    /// cover its root, never its roster's weights). A devnet without one
    /// asks at least two peers for recent cycles, newest first, until one
    /// STRONG cycle's history is agreed by a strict majority
    /// (`protocol::reports::agreed_history`). Takes the bundle (the
    /// configured file, else from peers) and hands it to the data source.
    /// The grants that prove the rosters' keys come from the same peers and
    /// are checked (wallet signature, possession proofs); they serve only
    /// to verify those certificates and are not kept.
    ///
    /// A joining node was not live in the window of those cycles, so it
    /// takes their signers from certificates that verify (P53 §7.2,
    /// "receipt time applies to live votes only"): the lease of the eight
    /// cycles up to the agreed one is rebuilt from them, each signer's key
    /// placed with its account by the agreed roster ([`LeaseAccounts`]).
    ///
    /// `seq` is the walk's number: once the driver gives it up (nothing new
    /// for ten minutes, [`crate::sm::walk_watch`]) it stops at its next step
    /// before the import, and leaves the status alone.
    fn join(&self, today: u32, seq: u64) -> Result<JoinFound, crate::sm::join::Why> {
        use crate::sm::join::{Agreed, Walk, Why};
        let nid = self.shared.network.network_id;
        let timeout = self.walk_timeout();
        let hp = self.history_peers(timeout);
        // Once the walk is given up, the history client's round or download
        // under way ends at its next wait, not only the walk at its next
        // step; cleared when the walk ends, however it ends.
        let shared = self.shared.clone();
        hp.stop_when(Some(Arc::new(move || shared.walk_stopped(seq))));
        let _clear = StopOnEnd(&*hp);
        // Mainnet's agreement must extend the history this release knows
        // (security review H7); a devnet has its own past.
        let pin = if self.shared.network.is_mainnet_id() { node_api::release::RELEASE_HISTORY } else { None };
        let deadline = std::time::Instant::now() + HISTORY_JOB_DEADLINE;
        // The grants this node holds, each checked when it came, as the
        // chain at connect starts from them (`Worker::chain`): a signer's
        // grant need not come again from the peers asked, whose books may
        // be short (TRIAGE-21NOV F). On 22 Nov an Arm joiner's walk refused
        // its checkpoint's certificate eleven times for want of grants, then
        // the chain at connect verified the same certificate from the node's
        // own book.
        let mut book = (*self.shared.lock().grants.book).clone();
        // Why no agreement was found: the newest day's reason, and a
        // refusal by the release's pin over that (round 1 kept the oldest
        // day's, often a day before the network's first certificate).
        let mut why: Option<Why> = None;
        // The newest cycle whose certificates are all partial still, and
        // whether any peer served a certificate of any cycle walked.
        let mut being_signed: Option<u32> = None;
        let mut any_certificate = false;
        // D156: the history is taken only if it fits a checkpoint, and then
        // from any peer, one being enough. Mainnet always has one (the
        // release's); a devnet has one only if its operator set one, and
        // without one takes what a strict majority of at least two peers
        // serve, as before D156.
        let checkpoints = self.shared.history_checkpoints();
        if checkpoints.is_empty() && self.shared.network.is_mainnet_id() {
            // A later chain's first checkpoint comes in the update list once
            // its first day is final (D168).
            return Err(if self.shared.network.chain >= 2 { Why::NoChainCheckpoint } else { Why::NoCheckpoint });
        }
        let peers_min = if checkpoints.is_empty() { protocol::reports::HISTORY_PEERS_MIN } else { 1 };
        // With checkpoints, their own cycles, newest first: one no peer
        // serves gives way to the one before it. Without, the last nine
        // days, today first: its certificate is FINAL at close + 30 min of
        // the same UTC day (P53 §2), and from then on it is the network's
        // newest STRONG cycle. Round 3: the walk began at yesterday, so a
        // node waiting on release night took the history only after the
        // next UTC midnight, about five hours after day one was final, and
        // said "no recent STRONG cycle" all that time.
        let days: Vec<u32> = if checkpoints.is_empty() {
            (today.saturating_sub(8)..=today).rev().collect()
        } else {
            checkpoints.iter().rev().map(|c| c.cycle_day).filter(|d| *d <= today).collect()
        };
        if days.is_empty() {
            return Err(Why::CheckpointsAfterToday { today });
        }
        for day in days {
            self.walk_on(seq)?;
            let checkpoint = checkpoints.iter().find(|c| c.cycle_day == day);
            let served = match hp.served_or_short(day, peers_min) {
                Ok(s) => s,
                // Too few peers answered: the same peers answer for every
                // older day, so the walk ends here with the client's own
                // words (through Tor, asking for eight days took minutes
                // per attempt).
                Err(e) => {
                    let short = match e {
                        node_api::ports::HistoryError::Short(s) => Why::Short(s),
                        node_api::ports::HistoryError::Port(p) => Why::Unavailable { detail: port_words(&p) },
                    };
                    return Err(why.or(being_signed.map(|day| Why::BeingSigned { day })).unwrap_or(short));
                }
            };
            if served.iter().all(|s| s.certificates.is_empty()) {
                // Nothing certified that day: no grants to ask for.
                if let Some(cp) = checkpoint {
                    let e = protocol::checkpoint::ChainError::NoCertificate(cp.cycle_day);
                    why.get_or_insert_with(|| checkpoint_refusal(&e, cp, &served, &book, &nid, true));
                }
                continue;
            }
            any_certificate = true;
            if !served.iter().flat_map(|s| s.certificates.iter()).any(|c| c.has(protocol::messages::flags::FINAL)) {
                // Being signed: only its FINAL certificate can carry the
                // agreement (`agreed_history`), and that comes at its final
                // time. An older day may still have one; the reason shown is
                // an older day's, if one has certificates.
                being_signed.get_or_insert(day);
                continue;
            }
            self.walk_on(seq)?;
            self.fetch_roster_grants(&served, &mut book, timeout, deadline, &|| self.walk_on(seq).is_ok());
            let excl = protocol::exclusion::ExclusionBook::new();
            // The agreement, and the roster it names: the checkpoint's (its
            // root pins it), or on a devnet without one the majority's.
            let (agreed, agreed_roster) = match checkpoint {
                Some(cp) => match protocol::checkpoint::at_checkpoint(cp, &served, &book, &excl, &nid) {
                    Ok(found) => found,
                    Err(e) => {
                        let anchored = self.shared.chain.latest_finalized().is_ok();
                        why.get_or_insert_with(|| checkpoint_refusal(&e, cp, &served, &book, &nid, anchored));
                        continue;
                    }
                },
                None => {
                    let Some(a) = protocol::reports::agreed_history(day, &served, &book, &excl, &nid) else {
                        why.get_or_insert(Why::NoAgreement { day });
                        continue;
                    };
                    let roster = served
                        .iter()
                        .flat_map(|s| s.rosters.iter())
                        .find(|r| r.root().is_ok_and(|x| x.0 == a.roster_root))
                        .cloned();
                    let Some(roster) = roster else { continue };
                    (a, roster)
                }
            };
            let header = served
                .iter()
                .flat_map(|s| s.certificates.iter())
                .find(|c| c.root(&nid) == agreed.cycle_root)
                .map(|c| c.header.clone())
                .ok_or(Why::NoHeader)?;
            if let Some(p) = pin {
                if let Err(e) = p.admits(day, header.cutoff_number, &agreed.history.root, agreed.history.count) {
                    tracing::warn!(cycle = day, "history: the agreement is refused by this release's history: {e}");
                    if !matches!(why, Some(Why::PinRefused { .. })) {
                        why = Some(Why::PinRefused { day, detail: e.to_string() });
                    }
                    continue;
                }
            }
            self.walk_on(seq)?;
            self.hold_agreed_certificate(&served, &agreed, &book);
            let how = Agreed {
                agreed: u32::try_from(agreed.peers_agreed).unwrap_or(u32::MAX),
                asked: u32::try_from(agreed.peers_asked).unwrap_or(u32::MAX),
                checkpoint: checkpoint.is_some(),
            };
            self.join_stage(Walk::Agreed { day, how }, seq);
            // The blocks after it are checked meanwhile (rc.8 join speed).
            self.ports.data.history_coming(header.cutoff_number);
            let bundle = match &self.shared.config.config.ethereum.history.bundle {
                Some(b) if b.starts_with("https://") => return Err(Why::BundleUrl),
                Some(path) => {
                    std::fs::read(path).map_err(|e| Why::BundleFile { path: path.clone(), detail: e.to_string() })?
                }
                None => hp
                    .checked_bundle(&agreed.history, &|bytes| {
                        self.ports.data.check_history_bundle(&agreed.history, &header, bytes)
                    })
                    .map_err(|e| Why::Download { detail: e.to_string() })?,
            };
            self.walk_on(seq)?;
            self.join_stage(Walk::Checking { day, bytes: bundle.len() as u64 }, seq);
            // The watch never gives a walk up at this stage (an import can't
            // be stopped, and a long one on a slow disk is no stall). A walk
            // given up before the stage was set stops here, so an import, and
            // a refusal of it, is always the machine's own walk's, and the
            // refusal counts toward its retry limit.
            self.walk_on(seq)?;
            self.ports
                .data
                .import_agreed(node_api::ports::AgreedImport { agreed, header, bundle, network_id: nid })
                .map_err(|e| Why::ImportRefused { detail: e.to_string() })?;
            // Imported: the walk goes on to the lease and the sources.
            self.walk_moved();
            self.join_stage(Walk::Signers { day }, seq);
            // B101: the days before it asked at once, their certificates
            // and rosters only, and the grants of all their rosters asked
            // together (the rc.6 home joiner: 12.6 minutes through Tor,
            // one day after another).
            // Never a day before this chain's first: every peer dropped the
            // old chain's certificates at the switch (D168).
            let first = if self.shared.network.chain >= 2 { self.shared.network.first_signed_day } else { 0 };
            let before: Vec<u32> = (day.saturating_sub(keys::provisional::LEASE_CYCLES).max(first)..day).collect();
            let mut days = crate::walk::signers_of(&*hp, &before, peers_min);
            self.walk_moved();
            days.push((day, served.clone()));
            let all: Vec<protocol::reports::Served> = days.iter().flat_map(|(_, s)| s.iter().cloned()).collect();
            self.fetch_roster_grants(&all, &mut book, timeout, deadline, &|| {
                self.walk_moved();
                true
            });
            let accounts = LeaseAccounts::new(&agreed_roster, &book);
            let mut lease = Vec::new();
            for (d, served_d) in &days {
                let d = *d;
                for s in served_d {
                    for cert in s.certificates.iter().filter(|c| c.cycle_day == d) {
                        for roster in s.rosters.iter().filter(|r| r.root().is_ok_and(|x| x.0 == cert.roster_root)) {
                            // At the certificate's own basis, as the
                            // checkpoint's certificate is checked: neither
                            // basis is under the root or a signature.
                            let roster = crate::inbound::roster_on_basis(roster, cert.weight_basis);
                            let Ok(v) = protocol::certificate::verify_with_peer_roster(cert, &roster, &book, &nid)
                            else {
                                continue;
                            };
                            for k in v.signers {
                                if let Some(cid) = accounts.of(&book, &k) {
                                    lease.push((cid, d));
                                }
                            }
                        }
                    }
                }
            }
            // The days before the chain's first in the lease's window: each
            // account the checkpoint's roster lists counts as voting on the
            // old chain's last day (D168, `sm::lease_catchup`). Only from a
            // checkpoint, whose root pins the roster.
            let voted_day_before_first =
                self.shared.lock().lease.iter().any(|(_, days)| days.contains(&first.saturating_sub(1)));
            if checkpoint.is_some()
                && first > 0
                && day.saturating_sub(keys::provisional::LEASE_CYCLES) < first
                && !voted_day_before_first
            {
                let cids: Vec<B32> = agreed_roster.entries.iter().map(|e| e.cid).collect();
                let seeded = crate::sm::lease_catchup::seed_before_chain(&cids, first);
                tracing::info!(
                    cycle = day,
                    accounts = seeded.len(),
                    "history: the {} accounts on the checkpoint of cycle {day} count as voting on cycle {}, the last \
                     day of the chain before",
                    seeded.len(),
                    first - 1
                );
                lease.extend(seeded);
            }
            lease.sort_unstable();
            lease.dedup();
            let grants: BTreeSet<B32> = agreed_roster.entries.iter().map(|e| e.grant_hash).collect();
            // D156: who served it, for transparency; the checkpoint (or,
            // on a test network without one, the majority) decided.
            let machines = crate::sources::checked(&hp.sources(day), &book, &nid);
            let sources =
                node_api::status::HistorySources { cycle_day: day, checkpoint: checkpoint.is_some(), machines };
            return Ok(JoinFound { agreed, lease, grants: grants.into_iter().collect(), sources });
        }
        // Release night, as a fact and with nothing to do (round 5: "the
        // peers asked hold no certificate of the last nine cycles" read as a
        // fault): `Why::FirstCertificate`.
        Err(why.or(being_signed.map(|day| Why::BeingSigned { day })).unwrap_or(if any_certificate {
            Why::NoStrongAgreed
        } else {
            Why::FirstCertificate
        }))
    }

    /// The checkpoint chain at connect (B93, ARCHITECTURE.md §2.9) from
    /// `start` to day `to`: for each day after the start, the first FINAL
    /// certificate any peer serves that the checkpoint's roster endorses
    /// (`protocol::checkpoint::endorse`). The roster every day is checked
    /// against stays the checkpoint's own: a later day's signatures cover
    /// its root and nothing about its Roster object, so that object only
    /// says which key each bit is (AGREE-01, rc.8). A day none endorses is
    /// skipped. Each day walked goes to `each`, with what peers served and
    /// the certificate endorsed; with a checkpoint start whose `check` is
    /// set, the checkpoint's own cycle first, with its FINAL certificate of
    /// the checkpoint's root that verifies and is STRONG on the checkpoint's
    /// roster. Returns the newest day endorsed and the checkpoint's roster.
    ///
    /// # Errors
    ///
    /// From a checkpoint: no peer answered for its cycle, or none served
    /// its roster.
    #[allow(clippy::too_many_arguments)]
    fn chain_walk(
        &self,
        hp: &dyn node_api::HistoryPeers,
        start: ChainStart<'_>,
        to: u32,
        book: &mut protocol::grants::GrantBook,
        timeout: Duration,
        deadline: std::time::Instant,
        mut each: impl FnMut(Walked<'_>),
    ) -> Result<(protocol::checkpoint::ChainEnd, Arc<protocol::messages::Roster>), String> {
        use protocol::checkpoint::{endorse, is_checkpoint_roster, ChainEnd, ChainError, Step};
        let nid = self.shared.network.network_id;
        let excl = protocol::exclusion::ExclusionBook::new();
        let (mut end, trusted) = match start {
            ChainStart::Checkpoint { cp, check } => {
                let start = hp.served(cp.cycle_day, 1).map_err(|e| port_words(&e))?;
                let trusted = start
                    .iter()
                    .flat_map(|s| &s.rosters)
                    .find(|r| is_checkpoint_roster(cp, r))
                    .cloned()
                    .map(Arc::new)
                    .ok_or_else(|| ChainError::NoStartRoster.to_string())?;
                if check {
                    self.fetch_roster_grants(&start, book, timeout, deadline, &|| true);
                    let own = start.iter().flat_map(|s| &s.certificates).find_map(|c| {
                        if c.cycle_day != cp.cycle_day || c.root(&nid) != cp.cycle_root {
                            return None;
                        }
                        let v = endorse(&trusted, Step { certificate: c, roster: &trusted }, book, &excl, &nid).ok()?;
                        Some((c, v))
                    });
                    let endorsed = own.as_ref().map(|(c, v)| (*c, &*trusted, v));
                    each(Walked { day: cp.cycle_day, served: Some(&start), endorsed });
                }
                let end = ChainEnd { cycle_day: cp.cycle_day, cycle_root: cp.cycle_root, roster_root: cp.roster_root };
                (end, trusted)
            }
            ChainStart::Checked(end, roster) => (end, roster),
        };
        for d in end.cycle_day + 1..=to {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let fetched = hp.served(d, 1);
            if let Ok(f) = &fetched {
                self.fetch_roster_grants(f, book, timeout, deadline, &|| true);
            }
            let served_d = fetched.as_deref().ok();
            let found = served_d.unwrap_or_default().iter().find_map(|s| {
                s.certificates.iter().filter(|c| c.cycle_day == d).find_map(|c| {
                    let roster = s.rosters.iter().find(|r| r.root().is_ok_and(|(root, _)| root == c.roster_root))?;
                    let v = endorse(&trusted, Step { certificate: c, roster }, book, &excl, &nid).ok()?;
                    Some((c, roster, v))
                })
            });
            each(Walked { day: d, served: served_d, endorsed: found.as_ref().map(|(c, r, v)| (*c, *r, v)) });
            if let Some((_, _, v)) = found {
                end = ChainEnd { cycle_day: d, cycle_root: v.cycle_root, roster_root: v.roster_root };
            }
        }
        Ok((end, trusted))
    }

    /// B93 (ARCHITECTURE.md §2.9, "The chain at connect"): what this node
    /// can check of the network's recent days while it has no history,
    /// forward from its newest history checkpoint at or before `today`, or
    /// from the newest day it checked before from that same checkpoint: each
    /// day's FINAL certificate the checkpoint's roster endorsed, with its
    /// Roster object (which key each bit is) and signers, for the last
    /// [`crate::chain::DAYS_KEPT`] days walked, weighed with the
    /// checkpoint's roster when shown; and per key, the newest place the
    /// reports of those days name, from a report whose signature verifies
    /// against a grant the walk holds. Certificates are small and their
    /// grants few: the run takes seconds, and asks through a client of its
    /// own, so it never waits for D130's walk or its download. A request
    /// waits at most [`CHAIN_TIMEOUT_MAX`]: a peer that does not answer
    /// holds a run up for seconds, and the run that came up short is tried
    /// again soon.
    fn chain(&self, today: u32) -> Result<crate::chain::ChainFound, String> {
        use crate::chain::{place_of, ChainDay, ChainFound, DAYS_KEPT};
        use protocol::messages::{flags, CycleReport};
        let nid = self.shared.network.network_id;
        let checkpoints = self.shared.history_checkpoints();
        let cp = checkpoints
            .iter()
            .rev()
            .find(|c| c.cycle_day <= today)
            .ok_or_else(|| "no history checkpoint at or before today".to_string())?;
        let timeout = self.walk_timeout().min(CHAIN_TIMEOUT_MAX);
        let hp = crate::history::PeersHistory::new(self.ports.network.clone(), timeout);
        let deadline = std::time::Instant::now() + HISTORY_JOB_DEADLINE;
        let (mut book, resume) = {
            let core = self.shared.lock();
            let same = core.chain.checkpoint_day == Some(cp.cycle_day);
            let resume = core.chain.checkpoint_roster.clone().filter(|_| same).and_then(|roster| {
                let (d, x) = core.chain.newest()?;
                let end = protocol::checkpoint::ChainEnd {
                    cycle_day: *d,
                    cycle_root: x.cert.root(&nid),
                    roster_root: x.cert.roster_root,
                };
                Some((end, roster))
            });
            ((*core.grants.book).clone(), resume)
        };
        let mut found = ChainFound::default();
        let start = match resume {
            Some((end, roster)) => ChainStart::Checked(end, roster),
            None => {
                found.checkpoint_day = Some(cp.cycle_day);
                ChainStart::Checkpoint { cp, check: true }
            }
        };
        let keep_from = today.saturating_sub(DAYS_KEPT as u32 - 1);
        // Per key, its reports of the days kept, newest day first once
        // sorted: only the newest that verifies is checked through.
        let mut reports: BTreeMap<B32, Vec<CycleReport>> = BTreeMap::new();
        let (end, checkpoint_roster) = self.chain_walk(&hp, start, today, &mut book, timeout, deadline, |w| {
            let Some(served) = w.served else {
                found.unanswered = true;
                return;
            };
            // A FINAL certificate that says it is STRONG and that the chain
            // did not reach is worth asking again for soon; a day the
            // network did not make STRONG is not.
            let strong = |c: &protocol::messages::Certificate| {
                protocol::certificate::level(c.signed_weight, c.w) == protocol::certificate::Level::Strong
            };
            if served
                .iter()
                .flat_map(|s| &s.certificates)
                .any(|c| c.cycle_day == w.day && c.has(flags::FINAL) && strong(c))
            {
                found.newest_final = found.newest_final.max(Some(w.day));
            }
            if w.day < keep_from {
                return;
            }
            if let Some((cert, roster, v)) = w.endorsed {
                let day = ChainDay {
                    cert: cert.clone(),
                    roster: Arc::new(roster.clone()),
                    signers: v.signers.iter().copied().collect(),
                };
                found.days.push((w.day, day));
            }
            for r in served.iter().flat_map(|s| &s.reports).filter(|r| r.cycle_day == w.day) {
                let held = reports.entry(r.key_id).or_default();
                if !held.contains(r) {
                    held.push(r.clone());
                }
            }
        })?;
        found.reached = Some(end.cycle_day);
        found.checkpoint_roster = Some(checkpoint_roster);
        for (key, mut list) in reports {
            let Some(pk) = book.proven_key(&key) else { continue };
            list.sort_by_key(|r| std::cmp::Reverse(r.cycle_day));
            if let Some(r) = list.iter().find(|r| protocol::reports::validate_cycle_report(r, &pk, &nid).is_ok()) {
                found.places.insert(key, place_of(r));
            }
        }
        Ok(found)
    }

    /// The client D130's walks ask through: the one `validator run` wired
    /// in (node-net's, with its bootstrap-operator rule), else this crate's
    /// own, kept so the status can read its progress.
    fn history_peers(&self, timeout: Duration) -> Arc<dyn node_api::HistoryPeers> {
        let mut wired = self.shared.history.lock().unwrap_or_else(|p| p.into_inner());
        match &*wired {
            Some(h) => h.clone(),
            None => {
                let h: Arc<dyn node_api::HistoryPeers> =
                    Arc::new(crate::history::PeersHistory::new(self.ports.network.clone(), timeout));
                *wired = Some(h.clone());
                h
            }
        }
    }

    /// The call after each computation ([`Node::set_after_compute`]), when
    /// one is set. Cloned out of its lock first: it may take a while.
    fn after_compute(&self) {
        let after = self.shared.after_compute.lock().unwrap_or_else(|p| p.into_inner()).clone();
        if let Some(f) = after {
            f();
        }
    }

    /// How long one request of a walk over peers may take, in real time: a
    /// protocol half-minute, but never under five seconds, or
    /// [`PEER_WALK_TIMEOUT_TOR`] through Tor (a devnet's half-minute is a
    /// fraction of a second, and an onion circuit takes seconds to build:
    /// round 1's Tor joiner timed its grant requests out and took minutes
    /// to agree).
    fn walk_timeout(&self) -> Duration {
        let floor = if self.shared.config.tor { PEER_WALK_TIMEOUT_TOR } else { Duration::from_secs(5) };
        self.shared.clock.real_duration(30).max(floor)
    }

    /// Where D130 stands, from the walk's thread: the status's note and
    /// progress, and one log line. Never backwards: the driver can be ahead
    /// of the walk, which still takes the signers of the cycles before the
    /// agreed one while the agreed root is reproduced and the history held
    /// (round 3: "the history of cycle N is checked; taking the signers"
    /// stayed the note of a node that held its history). Nothing from walk
    /// `seq` once the driver gave it up: the machine's walk is another one,
    /// or none.
    fn join_stage(&self, stage: crate::sm::join::Walk, seq: u64) {
        self.walk_moved();
        let mut core = self.shared.lock();
        // Read under the core lock, under which the driver gives a walk up.
        if self.shared.walk_stopped(seq) {
            return;
        }
        let now = core.now;
        crate::driver::join_step_logged(&self.shared, &mut core, crate::sm::join::Event::WalkStage(stage), now);
    }

    /// A step of D130's walk done, for the driver's watch
    /// ([`crate::sm::walk_watch`]).
    fn walk_moved(&self) {
        self.shared.walk_steps.fetch_add(1, Ordering::SeqCst);
    }

    /// A step of walk `seq` done; `Err` once the driver gave it up, which
    /// ends the walk there.
    fn walk_on(&self, seq: u64) -> Result<(), crate::sm::join::Why> {
        self.walk_moved();
        if self.shared.walk_stopped(seq) {
            return Err(crate::sm::join::Why::Unavailable { detail: crate::sm::walk_watch::GIVEN_UP.into() });
        }
        Ok(())
    }

    /// The agreed cycle's FINAL certificate, and the Roster object it
    /// verifies against, as the peers that agreed serve them: kept in the
    /// store, and that cycle's record shows the certificate from now on
    /// ([`crate::core::Core::agreed_cert`]). Round 3: a joiner held no
    /// certificate of the day it joined from, so while the history came its
    /// pages said "No certificate here yet" and later "Not held here: this
    /// validator wasn't connected that day", and release night's "Day one is
    /// agreed" and "Checking the history" never showed. Only a certificate
    /// that verifies against the agreed roster with the grants the walk
    /// checked is kept, the heaviest of the agreed root.
    fn hold_agreed_certificate(
        &self,
        served: &[protocol::reports::Served],
        agreed: &protocol::reports::AgreedHistory,
        book: &protocol::grants::GrantBook,
    ) {
        use protocol::ce::TopLevel;
        let nid = self.shared.network.network_id;
        let Some(roster) = served
            .iter()
            .flat_map(|s| s.rosters.iter())
            .find(|r| r.cycle_day == agreed.cycle_day && r.root().is_ok_and(|x| x.0 == agreed.roster_root))
        else {
            return;
        };
        let agreed_root = |c: &&protocol::messages::Certificate| {
            c.cycle_day == agreed.cycle_day
                && c.has(protocol::messages::flags::FINAL)
                && c.roster_root == agreed.roster_root
                && c.root(&nid) == agreed.cycle_root
        };
        // Each certificate is checked on its own basis, which the roster's
        // root doesn't cover; of the heaviest, the one on the basis most
        // served certificates carry.
        let mut bases: std::collections::BTreeMap<B32, usize> = std::collections::BTreeMap::new();
        for c in served.iter().flat_map(|s| s.certificates.iter()).filter(agreed_root) {
            *bases.entry(c.weight_basis).or_default() += 1;
        }
        let cert = served
            .iter()
            .flat_map(|s| s.certificates.iter())
            .filter(agreed_root)
            .filter(|c| {
                let on_its_basis = crate::inbound::roster_on_basis(roster, c.weight_basis);
                protocol::certificate::verify_with_peer_roster(c, &on_its_basis, book, &nid).is_ok()
            })
            .max_by_key(|c| (c.signed_weight, bases.get(&c.weight_basis).copied().unwrap_or(0)));
        let Some(cert) = cert.cloned() else { return };
        // The roster is kept on the certificate's basis, so the pair agrees.
        let roster = crate::inbound::roster_on_basis(roster, cert.weight_basis).into_owned();
        let (Ok(ce), Ok(rce)) = (cert.encode(), roster.encode()) else { return };
        let store = &self.shared.store;
        let kept = store
            .put_roster(&agreed.roster_root, &rce)
            .and_then(|()| store.put_object(agreed.cycle_day, node_api::ports::ObjectKind::Certificate, &ce));
        if let Err(e) = kept {
            tracing::warn!(cycle = agreed.cycle_day, "history: the agreed certificate is not kept: {e}");
        }
        let mut core = self.shared.lock();
        core.agreed_cert = Some(cert);
        core.agreed_roster = Some(Arc::new(roster));
    }

    /// The grants the served rosters name, from up to three peers, checked
    /// into `book`: only the hashes asked for; the wallet's signature and
    /// every possession proof first; then the reference block on this
    /// node's own light client (security review H7). A reference block
    /// this node calls not canonical, or above its finalized block, drops
    /// the grant. One deeper than the source links cheaply is kept: the
    /// grant only serves to verify a served certificate's signatures, and
    /// what the agreement trusts rests on the operators, the majority and
    /// the release's pinned history.
    ///
    /// Each chunk of hashes is asked of one peer at a time, up to three, and
    /// of no other once one answered with all of them kept (security
    /// re-review N1). An answer that lacks some (a peer whose own book is
    /// short, TRIAGE-21NOV F) brings the next peer's: on 22 Nov the first
    /// peer to answer left a joiner without some signers' grants, attempt
    /// after attempt. With no finalized block yet nothing can be kept, and
    /// no other peer is asked. Nothing is asked after `deadline`, or once
    /// `go` says stop. `go` is asked before each chunk (D130's walk counts
    /// its steps there).
    fn fetch_roster_grants(
        &self,
        served: &[protocol::reports::Served],
        book: &mut protocol::grants::GrantBook,
        timeout: Duration,
        deadline: std::time::Instant,
        go: &dyn Fn() -> bool,
    ) {
        let hashes: std::collections::BTreeSet<B32> = served
            .iter()
            .flat_map(|s| s.rosters.iter().flat_map(|r| r.entries.iter().map(|e| e.grant_hash)))
            .filter(|h| book.get(h).is_none())
            .collect();
        let latest = self.shared.chain.latest_finalized().ok().map(|(n, _)| n);
        let wanted: Vec<B32> = hashes.iter().copied().collect();
        for chunk in wanted.chunks(node_api::sync::GRANTS_MAX) {
            if std::time::Instant::now() >= deadline || !go() {
                return;
            }
            // B101: of one peer, the next as well once it is a quarter of
            // the timeout late, so a peer that stopped answering holds
            // nothing up (rc.6 home: a minute per request asked of it
            // first); never of three at once (security re-review N1, 4).
            let req = SyncRequest::Grants(node_api::sync::GrantQuery::ByHash(chunk.to_vec()));
            let peers = || self.ports.network.peers();
            let hedge = (timeout / 4).max(Duration::from_secs(5));
            // An answer with every grant of the chunk ends it.
            crate::walk::ask_hedged(&self.ports.network, &peers, 3, &req, timeout, hedge, |answer| {
                let SyncAnswer::Grants(list) = answer else { return false };
                self.keep_roster_grants(&list, &hashes, book, latest);
                latest.is_none() || chunk.iter().all(|h| book.get(h).is_some())
            });
        }
    }

    /// The grants of one answer to [`Self::fetch_roster_grants`], checked
    /// into `book`.
    fn keep_roster_grants(
        &self,
        list: &[Vec<u8>],
        hashes: &std::collections::BTreeSet<B32>,
        book: &mut protocol::grants::GrantBook,
        latest: Option<u64>,
    ) {
        use protocol::ce::TopLevel;
        let rd = self.shared.network.registry_domain;
        for ce in list.iter().take(node_api::sync::GRANTS_MAX) {
            let Ok(g) = protocol::messages::Grant::decode(ce) else { continue };
            let h = g.grant_hash(&rd);
            if !hashes.contains(&h) || book.get(&h).is_some() {
                continue;
            }
            let Ok(v) = protocol::grants::validate_grant(&g, &rd, true) else { continue };
            let keep = match self.shared.chain.block_is_canonical(g.ref_block_number, &g.ref_block_hash) {
                Ok(canonical) => canonical,
                Err(_) => latest.is_some_and(|l| g.ref_block_number <= l),
            };
            if keep {
                book.insert(v);
            }
        }
    }

    fn run(&self, job: Job<D::Input>) -> Done<D::Input> {
        match job {
            Job::Poll(now) => Done::Poll(self.ports.data.poll(now)),
            // rc.27: memory is read every second while a day is read and
            // worked out, for the page's daily peak (crate::memory).
            Job::Input(day) => {
                let _busy = crate::memory::busy();
                Done::Input(day, self.ports.data.cycle_input(day))
            }
            Job::Compute(day, prepared) => {
                let _busy = crate::memory::busy();
                let outcome = self.ports.compute.compute(&prepared, &self.ctx);
                // The computation's memory at its height, before its input
                // goes and the heap is trimmed.
                crate::memory::read_now();
                // The input is the lane's to drop before the call after it.
                drop(prepared);
                self.after_compute();
                Done::Computed(day, outcome)
            }
            Job::Backfill(day) => {
                let _busy = crate::memory::busy();
                let r = crate::backfill::run_day(&self.ports, &self.ctx, day);
                self.after_compute();
                Done::Backfilled(day, r)
            }
            Job::Compare(day, input, uploads) => {
                let view = crate::compare::View { shared: self.shared.clone() };
                let r = match &self.ports.comparator {
                    Some(c) => c.compare(&input, &view, &uploads),
                    None => Ok(CompareOutcome::Skipped("the comparison is off".into())),
                };
                Done::Compared(day, r)
            }
            Job::Request(purpose, peer, request) => {
                // Through Tor never under half a minute: on a devnet the
                // protocol half-minute is a fraction of a second, and votes
                // asked over an onion circuit came back too late to count.
                let floor = if self.shared.config.tor { SYNC_TIMEOUT_TOR } else { Duration::from_secs(2) };
                let timeout = self.shared.clock.real_duration(30).max(floor);
                if let SyncRequest::Grants(node_api::sync::GrantQuery::After(first)) = &request {
                    // A peer that did not answer the first page answered
                    // nothing: a failed request, as any other.
                    return match self.grant_book_of(&peer, *first, timeout) {
                        Some(kept) => Done::Grants(purpose, peer, crate::grantsync::Checked { kept, missed: vec![] }),
                        None => Done::Answer(purpose, peer, request, Err(PortError::Unavailable("no answer".into()))),
                    };
                }
                let r = self.ports.network.request(&peer, &request, timeout);
                match r {
                    // Grants are checked here, on the job's thread (H2).
                    Ok(SyncAnswer::Grants(list)) => {
                        let now = self.shared.clock.now();
                        let ok = crate::grantsync::check_answer(&self.shared, &request, &list, now);
                        Done::Grants(purpose, peer, ok)
                    }
                    r => Done::Answer(purpose, peer, request, r),
                }
            }
            Job::Join(today, seq) => Done::Joined(seq, self.join(today, seq)),
            Job::Chain(today) => Done::Chained(self.chain(today)),
            Job::Lease { today, certs, seed } => {
                let (lease, seeded, served) = self.lease_from_peers(today, certs, seed);
                Done::Leased(lease, seeded, served)
            }
            Job::Timeline(today) => Done::Timeline(self.timeline_from_peers(today)),
        }
    }

    /// rc.8 catch-up: every grant `peer` holds after `first`, a page at a
    /// time ([`GRANT_BOOK_PAGES`] at most), each page checked as any grant
    /// answer is (H2). A failed page, an empty one, or one whose cursor does
    /// not move ends it. `None` when the first page got no answer.
    fn grant_book_of(
        &self,
        peer: &PeerRef,
        first: Option<B32>,
        timeout: Duration,
    ) -> Option<Vec<protocol::grants::ValidGrant>> {
        use protocol::ce::TopLevel;
        let rd = self.shared.network.registry_domain;
        let mut cursor = first;
        let mut ok = Vec::new();
        for page in 0..GRANT_BOOK_PAGES {
            let request = SyncRequest::Grants(node_api::sync::GrantQuery::After(cursor));
            let Ok(SyncAnswer::Grants(list)) = self.ports.network.request(peer, &request, timeout) else {
                if page == 0 {
                    return None;
                }
                break;
            };
            let next = list
                .iter()
                .filter_map(|ce| protocol::messages::Grant::decode(ce).ok())
                .map(|g| g.grant_hash(&rd))
                .max();
            let now = self.shared.clock.now();
            ok.extend(crate::grantsync::check_answer(&self.shared, &request, &list, now).kept);
            match next {
                Some(n) if cursor.is_none_or(|c| n > c) => cursor = Some(n),
                _ => break,
            }
        }
        Some(ok)
    }

    /// The exclusion timeline of a node that was not live through the past
    /// (P53 §8.3: "to time synced evidence and rebuild the ladder, it also
    /// fetches the certificates of the last 1,461 + 737 cycles"; §13.1,
    /// "Joining nodes"; conformance I14, C8.14, C13.9): each connected peer,
    /// up to [`TIMELINE_PEERS_MAX`], is asked for each cycle's certificates,
    /// newest first, and the excluded accounts its FINAL certificates list
    /// are kept per peer. A peer that serves none for a cycle, or does not
    /// answer, counts against (`CertificateTimeline`'s strict majority of
    /// the peers asked). The walk ends at the 1,461 + 737 cycles, or after
    /// [`TIMELINE_EMPTY_STOP`] cycles in a row with no certificate (before
    /// the network's first one). `None` with fewer than two peers, or when
    /// no peer served any certificate.
    ///
    /// The certificates' signatures are not checked here: only their
    /// excluded lists are read, and a list counts only when a strict
    /// majority of the peers asked serve it (the lease, which counts
    /// signers, verifies each certificate: [`Self::lease_from_peers`]).
    /// Those lists only time and measure an incident. What opens one is a
    /// double vote this node holds and checked (D162): the walk then asks
    /// the same peers for the evidence they hold ([`Self::synced_faults`]).
    fn timeline_from_peers(&self, today: u32) -> Option<Timeline> {
        use node_api::sync::{ObjectQuery, RefusedReason};
        use protocol::ce::TopLevel;
        let timeout = self.walk_timeout();
        let mut peers = self.ports.network.peers();
        peers.truncate(TIMELINE_PEERS_MAX);
        if peers.len() < protocol::reports::HISTORY_PEERS_MIN {
            return None;
        }
        let floor = today.saturating_sub(crate::core::KEEP_CYCLES);
        let mut served: Vec<BTreeMap<u32, Vec<B32>>> = vec![BTreeMap::new(); peers.len()];
        let mut failures = vec![0u32; peers.len()];
        let (mut oldest, mut empty_run, mut d) = (None, 0u32, today);
        let deadline = std::time::Instant::now() + HISTORY_JOB_DEADLINE;
        while d > floor && empty_run < TIMELINE_EMPTY_STOP && std::time::Instant::now() < deadline {
            d -= 1;
            let mut any = false;
            for (i, p) in peers.iter().enumerate() {
                if failures[i] >= TIMELINE_PEER_FAILURES {
                    continue;
                }
                match self.ports.network.request(p, &SyncRequest::Objects(ObjectQuery::Certificates(d)), timeout) {
                    Ok(SyncAnswer::Objects(list)) => {
                        failures[i] = 0;
                        let finals: Vec<protocol::messages::Certificate> = list
                            .iter()
                            .filter_map(|b| protocol::messages::Certificate::decode(b).ok())
                            .filter(|c| c.cycle_day == d && c.has(protocol::messages::flags::FINAL))
                            .collect();
                        if !finals.is_empty() {
                            let listed: BTreeSet<B32> =
                                finals.iter().flat_map(|c| c.excluded_accounts.iter().copied()).collect();
                            served[i].insert(d, listed.into_iter().collect());
                            any = true;
                        }
                    }
                    Ok(SyncAnswer::Refused(RefusedReason::NotHeld)) => failures[i] = 0,
                    _ => failures[i] += 1,
                }
            }
            if any {
                oldest = Some(d);
                empty_run = 0;
            } else {
                empty_run += 1;
            }
        }
        let asked = oldest?..today;
        let faults = self.synced_faults(&peers, asked.clone(), timeout, deadline);
        Some(Timeline { asked, served, faults })
    }

    /// D162: the double votes `peers` hold for the cycles `asked`
    /// (`sync/objects`, evidence naming `asked.start` or later, P53 §8.3),
    /// each checked against its named cycle's roster as P53 §13.1's "Whose
    /// fault" reads it: this node's own roster for a cycle it was live in
    /// ([`crate::history::stored_roster`]), else the roster of the cycle's
    /// FINAL certificate with the most signed weight that a strict majority
    /// of the peers asked serve, each certificate verified here against its
    /// Roster object and the grants that prove its keys
    /// (`exclusion::fault_accounts_by_certificate`). A piece that checks
    /// against neither, or that this node holds already, is dropped. At
    /// most [`SYNCED_EVIDENCE_MAX`] pieces are checked: first those whose
    /// key a held grant proves and whose signatures verify, then the
    /// others, the newest named cycles first in each.
    fn synced_faults(
        &self,
        peers: &[PeerRef],
        asked: std::ops::Range<u32>,
        timeout: Duration,
        deadline: std::time::Instant,
    ) -> Vec<SyncedFault> {
        use node_api::sync::ObjectQuery;
        use protocol::ce::TopLevel;
        use protocol::exclusion::{attributing_certificate, fault_accounts, fault_accounts_by_certificate};
        use protocol::messages::{flags, Evidence};
        let nid = self.shared.network.network_id;
        let mut offered: BTreeMap<(u32, B32), (Evidence, Vec<u8>)> = BTreeMap::new();
        for p in peers {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let q = SyncRequest::Objects(ObjectQuery::Evidence(asked.start));
            let Ok(SyncAnswer::Objects(list)) = self.ports.network.request(p, &q, timeout) else { continue };
            for ce in list {
                let Ok(e) = Evidence::decode(&ce) else { continue };
                if asked.contains(&e.cycle_day()) {
                    offered.entry((e.cycle_day(), e.key_id())).or_insert((e, ce));
                }
            }
        }
        let (mut book, held) = {
            let core = self.shared.lock();
            let held: BTreeSet<(u32, B32)> =
                offered.keys().filter(|(d, k)| core.evidence.contains(k, *d)).copied().collect();
            ((*core.grants.book).clone(), held)
        };
        // The pieces checked: first those whose key a held grant proves
        // and whose two signatures verify, which no one can forge, then the
        // others; the newest named cycles first in each. A peer serving
        // pieces it made up cannot crowd out a real double vote.
        let proven: BTreeSet<(u32, B32)> = offered
            .iter()
            .filter(|(_, (e, _))| {
                book.proven_key(&e.key_id())
                    .is_some_and(|pk| protocol::exclusion::verify_evidence(e, &pk, &nid).is_ok())
            })
            .map(|(s, _)| *s)
            .collect();
        let mut pieces: Vec<_> = offered.into_iter().filter(|(s, _)| !held.contains(s)).collect();
        pieces.sort_by_key(|(s, _)| (!proven.contains(s), std::cmp::Reverse(s.0)));
        let hp = self.history_peers(timeout);
        let mut found = Vec::new();
        for ((day, key), (e, ce)) in pieces.into_iter().take(SYNCED_EVIDENCE_MAX) {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let attributed = match crate::history::stored_roster(&*self.shared.store, day, None) {
                Some(roster) => fault_accounts(&e, &roster, &nid).ok().map(|cids| (cids, roster)),
                None => {
                    let Ok(served) = hp.served(day, protocol::reports::HISTORY_PEERS_MIN) else { continue };
                    self.fetch_roster_grants(&majority_rosters(&served), &mut book, timeout, deadline, &|| true);
                    let verified: Vec<Vec<protocol::messages::Certificate>> = served
                        .iter()
                        .map(|s| {
                            s.certificates
                                .iter()
                                .filter(|c| c.cycle_day == day && c.has(flags::FINAL))
                                .filter(|c| {
                                    s.rosters.iter().any(|r| {
                                        r.root().is_ok_and(|(x, _)| x == c.roster_root)
                                            && protocol::certificate::verify_with_peer_roster(c, r, &book, &nid).is_ok()
                                    })
                                })
                                .cloned()
                                .collect()
                        })
                        .collect();
                    let roster = attributing_certificate(day, &verified).and_then(|c| {
                        served.iter().flat_map(|s| &s.rosters).find(|r| r.root().is_ok_and(|(x, _)| x == c.roster_root))
                    });
                    roster.and_then(|r| {
                        fault_accounts_by_certificate(&e, &verified, r, &nid).ok().map(|cids| (cids, r.clone()))
                    })
                }
            };
            let Some((cids, roster)) = attributed else { continue };
            for cid in cids {
                let grants: Vec<protocol::grants::ValidGrant> = roster
                    .entries
                    .iter()
                    .filter(|x| x.cid == cid && x.key_id == key)
                    .filter_map(|x| book.get(&x.grant_hash).cloned())
                    .collect();
                let grant_keys = protocol::exclusion::grant_keys_of(&roster, &cid, &book);
                found.push(SyncedFault { evidence: e.clone(), ce: ce.clone(), cid, grant_keys, grants });
            }
        }
        found
    }

    /// Conformance I14: a node that was not live in the window of the last
    /// eight cycles (new with the full check, or back after days away)
    /// takes their signers from FINAL certificates that verify, as a D130
    /// joiner does (P53 §7.2, "receipt time applies to live votes only";
    /// §8.3), so its roster is the network's from its first vote. Each
    /// signer's account is the identity of the wallet whose grant proves
    /// the key, by this node's own weights; a key no such grant proves is
    /// left out.
    ///
    /// `certs`: the first day asked; never one before a later chain's first
    /// day, whose old-chain certificates every peer dropped at the switch
    /// (D168). `seed`: those days come from the chain's checkpoint instead
    /// ([`Self::seed_before_chain`]).
    fn lease_from_peers(
        &self,
        today: u32,
        certs: Option<u32>,
        seed: bool,
    ) -> (Vec<(B32, u32)>, crate::sm::lease_catchup::SeedOutcome, bool) {
        let nid = self.shared.network.network_id;
        let timeout = self.walk_timeout();
        let hp = self.history_peers(timeout);
        // The node's own grants, and the identities of its own weights; the
        // book is seeded with its own grants, so only grants it lacks are
        // asked of peers (security re-review N1).
        let (own_book, wallet_cid) = {
            let core = self.shared.lock();
            (core.grants.book.clone(), core.wallet_cid.clone())
        };
        let mut book = (*own_book).clone();
        let deadline = std::time::Instant::now() + HISTORY_JOB_DEADLINE;
        let mut lease = Vec::new();
        for d in certs.map_or(today, |from| from.min(today))..today {
            if std::time::Instant::now() >= deadline {
                break;
            }
            let Ok(served) = hp.served(d, protocol::reports::HISTORY_PEERS_MIN) else { continue };
            self.fetch_roster_grants(&majority_rosters(&served), &mut book, timeout, deadline, &|| true);
            // A signer counts only from a certificate that verifies against
            // a roster a strict majority of the peers asked back, as
            // `agreed_history` chooses one (N1): one peer cannot make an
            // account look live here.
            for k in protocol::reports::majority_signers(d, &served, &book, &nid) {
                let cid = book.grants_listing(&k).find_map(|g| wallet_cid.get(&g.wallet()).copied());
                if let Some(cid) = cid {
                    lease.push((cid, d));
                }
            }
        }
        // Some peer served a certificate whose signers this node could
        // place: what a refill that got nothing is tried again for.
        let served = !lease.is_empty();
        let seeded = if seed {
            self.seed_before_chain(&*hp, today, &mut lease)
        } else {
            crate::sm::lease_catchup::SeedOutcome::NotNeeded
        };
        lease.sort_unstable();
        lease.dedup();
        (lease, seeded, served)
    }

    /// D168: the lease of the days before this chain's first day F, for a
    /// node that was not live on the old chain's last day. Their
    /// certificates are gone and their signatures name the old chain, so
    /// only a checkpoint of this chain can say who was live then: each
    /// account its roster lists counts as voting on F - 1
    /// ([`crate::sm::lease_catchup::seed_before_chain`]). The roster comes
    /// from a peer and is taken only if its root is the checkpoint's. The
    /// earliest checkpoint of the chain's first week at or before today: F's
    /// own when F was STRONG (the update list carries it), else the next
    /// one. A later day's roster can also list an account whose first vote
    /// came on the new chain, counted live here from F; the days this node
    /// builds rosters of from now on count it live either way.
    fn seed_before_chain(
        &self,
        hp: &dyn node_api::HistoryPeers,
        today: u32,
        lease: &mut Vec<(B32, u32)>,
    ) -> crate::sm::lease_catchup::SeedOutcome {
        use crate::sm::lease_catchup::SeedOutcome;
        let first = self.shared.network.first_signed_day;
        let last = today.min(first.saturating_add(keys::provisional::LEASE_CYCLES - 1));
        let Some(cp) =
            self.shared.history_checkpoints().into_iter().find(|c| c.cycle_day >= first && c.cycle_day <= last)
        else {
            return SeedOutcome::NoCheckpoint;
        };
        let Ok(served) = hp.signers(cp.cycle_day, 1) else { return SeedOutcome::NoRoster };
        let Some(roster) =
            served.iter().flat_map(|s| &s.rosters).find(|r| protocol::checkpoint::is_checkpoint_roster(&cp, r))
        else {
            return SeedOutcome::NoRoster;
        };
        let cids: Vec<B32> = roster.entries.iter().map(|e| e.cid).collect();
        let seeded = crate::sm::lease_catchup::seed_before_chain(&cids, first);
        tracing::info!(
            cycle = cp.cycle_day,
            accounts = seeded.len(),
            "lease: the {} accounts on the checkpoint of cycle {} count as voting on cycle {}, the last day of the \
             chain before",
            seeded.len(),
            cp.cycle_day,
            first.saturating_sub(1)
        );
        lease.extend(seeded);
        SeedOutcome::Done
    }
}

/// The longest a walk over peers (`Job::Join`, `Job::Lease`,
/// `Job::Timeline`) runs, in real time, before it stops with what it has
/// (security re-review N1). They run on their own thread, never on the one
/// that sends sync requests.
pub const HISTORY_JOB_DEADLINE: Duration = Duration::from_secs(20 * 60);

/// The shortest real time one request of a walk over peers may take through
/// Tor (`Job::Join`, `Job::Lease`, `Job::Timeline`): an onion circuit
/// takes seconds to build.
pub const PEER_WALK_TIMEOUT_TOR: Duration = Duration::from_secs(60);
/// The shortest real time any other sync request may take through Tor.
pub const SYNC_TIMEOUT_TOR: Duration = Duration::from_secs(30);
/// The longest real time one request of the checkpoint chain at connect
/// (`Job::Chain`, B93) may take, through Tor too: it should show the
/// network's newest day within seconds, and a run that comes up short is
/// tried again within seconds.
pub const CHAIN_TIMEOUT_MAX: Duration = Duration::from_secs(20);

/// Why a mainnet node with no history checkpoint takes no history from the
/// network (D156): a build the release pipeline did not make.
pub const NO_CHECKPOINT: &str = "this copy of the validator wasn't built with the record it checks the history \
                                 against, so it takes no history from other validators. Install the release from \
                                 6529.io/validator";

/// A new validator on a later chain before the update list carries that
/// chain's first checkpoint (D168): Sunday 8 November, until the evening
/// UTC.
pub const NO_CHAIN_CHECKPOINT: &str = "signed TDH started again on its first day, and a new validator takes the \
                                       network's history once that day is final and the update list carries its \
                                       checkpoint, in the evening UTC. It checks again on its own";

/// The join's words the CLI reads (`validator status`), now kept with the
/// join's machine.
pub use crate::sm::join::{being_signed_note, BEING_SIGNED, FIRST_CERTIFICATE};

/// Clears a history client's stop ([`node_api::HistoryPeers::stop_when`])
/// when the walk that set it ends: the lease and the timeline walks use the
/// same client after it.
struct StopOnEnd<'a>(&'a dyn node_api::HistoryPeers);

impl Drop for StopOnEnd<'_> {
    fn drop(&mut self) {
        self.0.stop_when(None);
    }
}

/// A port error's own words, without its kind ("unavailable: ").
pub(crate) fn port_words(e: &PortError) -> String {
    match e {
        PortError::Unavailable(m) | PortError::Invalid(m) | PortError::Refused(m) | PortError::Io(m) => m.clone(),
        PortError::NotYet(w) => format!("not yet: {w}"),
    }
}

/// Why D130's walk took nothing from checkpoint `cp`'s own cycle, in what
/// this node saw (`at_checkpoint`'s error `e`, the peers' answers `served`,
/// the grants `book` held, whether the data source has a finalized block).
/// `NoCertificate` used to read "no peer served a final STRONG certificate
/// on the checkpoint's roster" also when peers served one and this node
/// could not prove its signers' keys: on 22 Nov an Arm joiner said so
/// eleven times, and verified the same certificate later from its own
/// grant book. Peers that served one, and none that verified here, is a
/// wait (`Why::Unavailable`), with the check that failed; none served on
/// the roster, or another error, is the checkpoint's refusal.
pub(crate) fn checkpoint_refusal(
    e: &protocol::checkpoint::ChainError,
    cp: &protocol::checkpoint::Checkpoint,
    served: &[protocol::reports::Served],
    book: &protocol::grants::GrantBook,
    network_id: &B32,
    anchored: bool,
) -> crate::sm::join::Why {
    use crate::sm::join::Why;
    use protocol::checkpoint::{is_checkpoint_roster, ChainError};
    let day = cp.cycle_day;
    let refused = |detail: String| Why::CheckpointRefused { day, detail };
    let ChainError::NoCertificate(_) = e else { return refused(e.to_string()) };
    let ours = |c: &&protocol::messages::Certificate| {
        c.cycle_day == day && c.roster_root == cp.roster_root && c.root(network_id) == cp.cycle_root
    };
    let peers = served.iter().filter(|s| s.certificates.iter().any(|c| ours(&c))).count();
    let roster = served.iter().flat_map(|s| &s.rosters).find(|r| is_checkpoint_roster(cp, r));
    let (Some(roster), true) = (roster, peers > 0) else {
        return refused(format!(
            "none of the {} peers asked served a certificate of cycle {day} on the checkpoint's roster",
            served.len()
        ));
    };
    let certs: Vec<&protocol::messages::Certificate> =
        served.iter().flat_map(|s| s.certificates.iter()).filter(ours).collect();
    // The signers of the served certificates whose grants this node holds
    // none of: `verify_with_peer_roster` proves every signer's key.
    // Every key that signed one of them, and of those, the ones whose grant
    // this node doesn't hold: one set within the other, so the words never
    // count more keys without a grant than keys that signed.
    let signers: BTreeSet<B32> = certs.iter().flat_map(|c| crate::core::signers_in(c, roster)).collect();
    let unproven: BTreeSet<&B32> = signers
        .iter()
        .filter(|k| {
            let entry = roster.entries.iter().find(|x| x.key_id == **k);
            entry.is_none_or(|x| book.proven_key(k) != Some(x.pubkey))
        })
        .collect();
    let failed = if !unproven.is_empty() && !anchored {
        "this validator has no finalized Ethereum block yet to check its keys' grants against, and asks again"
            .to_string()
    } else if !unproven.is_empty() {
        format!(
            "the grants of {} of the {} keys that signed it are not held here, and the peers asked didn't send \
             them",
            unproven.len(),
            signers.len()
        )
    } else {
        // The first check that failed, as `at_checkpoint` makes them.
        let check = |c: &&protocol::messages::Certificate| -> Option<String> {
            if !c.has(protocol::messages::flags::FINAL) {
                return Some("it is not final".into());
            }
            let on_basis = crate::inbound::roster_on_basis(roster, c.weight_basis);
            match protocol::certificate::verify_with_peer_roster(c, &on_basis, book, network_id) {
                Ok(v) if v.level != protocol::certificate::Level::Strong => {
                    Some("it is not STRONG on that roster".into())
                }
                Ok(_) => None,
                Err(e) => Some(format!("it does not verify here ({e})")),
            }
        };
        certs.iter().find_map(check).unwrap_or_else(|| "it does not verify here".into())
    };
    let n = served.len();
    Why::Unavailable {
        detail: format!(
            "cycle {day}: {peers} of the {n} peers asked served its certificate on the checkpoint's roster, and none \
             verified here: {failed}"
        ),
    }
}

/// The accounts a joiner's lease places signers' keys with
/// ([`Worker::join`]), from the agreed roster: the checkpoint's, which its
/// root pins (on a devnet without one, the majority's). Never from the
/// Roster object a signer's certificate came with: a peer's word places no
/// account, and so moves no weight into or out of this node's rosters.
pub(crate) struct LeaseAccounts {
    by_key: BTreeMap<B32, B32>,
    by_wallet: BTreeMap<keys::Address, B32>,
}

impl LeaseAccounts {
    /// From `agreed`, with the grants of `book` that its entries name.
    pub(crate) fn new(agreed: &protocol::messages::Roster, book: &protocol::grants::GrantBook) -> Self {
        let by_key = agreed.entries.iter().map(|e| (e.key_id, e.cid)).collect();
        let by_wallet =
            agreed.entries.iter().filter_map(|e| book.get(&e.grant_hash).map(|g| (g.wallet(), e.cid))).collect();
        LeaseAccounts { by_key, by_wallet }
    }

    /// The account of `key`: the one the agreed roster lists it under, else
    /// the one it lists for the wallet of a grant in `book` that lists the
    /// key (a key its wallet replaced before the agreed cycle). `None` for
    /// a key whose wallet has no key on the agreed roster.
    pub(crate) fn of(&self, book: &protocol::grants::GrantBook, key: &B32) -> Option<B32> {
        self.by_key
            .get(key)
            .copied()
            .or_else(|| book.grants_listing(key).find_map(|g| self.by_wallet.get(&g.wallet()).copied()))
    }
}

/// What peers served, with only the Roster objects whose root a strict
/// majority of the peers asked serve (a peer that served nothing counts
/// against): only those can carry a certificate that counts
/// ([`protocol::reports::majority_signers`]), so only their grants are
/// fetched. A roster one peer serves makes this node ask for nothing.
pub(crate) fn majority_rosters(served: &[protocol::reports::Served]) -> Vec<protocol::reports::Served> {
    let roots: Vec<BTreeSet<B32>> =
        served.iter().map(|s| s.rosters.iter().filter_map(|r| r.root().ok().map(|x| x.0)).collect()).collect();
    let mut backers: BTreeMap<B32, usize> = BTreeMap::new();
    for set in &roots {
        for r in set {
            *backers.entry(*r).or_default() += 1;
        }
    }
    served
        .iter()
        .map(|s| protocol::reports::Served {
            rosters: s
                .rosters
                .iter()
                .filter(|r| r.root().is_ok_and(|x| 2 * backers.get(&x.0).copied().unwrap_or(0) > served.len()))
                .cloned()
                .collect(),
            certificates: s.certificates.clone(),
            reports: Vec::new(),
        })
        .collect()
}

/// The thread a job runs on: the long walks over peers on their own, apart
/// from the sync requests (security re-review N1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Lane {
    Data,
    Compute,
    Aux,
    History,
    Chain,
}

pub(crate) fn lane_of<I>(job: &Job<I>) -> Lane {
    match job {
        Job::Poll(_) | Job::Input(_) => Lane::Data,
        // One job at a time on the compute lane: a day worked out again
        // never runs beside the daily computation.
        Job::Compute(..) | Job::Backfill(_) => Lane::Compute,
        Job::Compare(..) | Job::Request(..) => Lane::Aux,
        Job::Join(..) | Job::Lease { .. } | Job::Timeline(_) => Lane::History,
        Job::Chain(_) => Lane::Chain,
    }
}

enum Exec<I> {
    Inline(VecDeque<Done<I>>),
    Threads {
        data: Sender<Job<I>>,
        compute: Sender<Job<I>>,
        aux: Sender<Job<I>>,
        /// The long walks over peers (D130's join, the lease and the
        /// exclusion timeline), apart from the sync requests on `aux`.
        history: Sender<Job<I>>,
        /// The checkpoint chain at connect (B93): never behind D130's walk,
        /// which can take minutes downloading the history.
        chain: Sender<Job<I>>,
        done: Receiver<Done<I>>,
    },
}

/// What the node does instead of exiting when a devnet's
/// `crash_after_signer_write_days` fault fires. Without one the process
/// exits (code 86), as the fault means.
pub type CrashHook = Box<dyn Fn(u32) + Send + Sync>;

/// The validator node.
pub struct Node<D, C>
where
    D: DataSource,
    C: Compute<Input = D::Input>,
{
    pub(crate) params: NodeParams,
    pub(crate) ports: Arc<Ports<D, C>>,
    pub(crate) shared: Arc<Shared>,
    pub(crate) ctx: ComputeContext,
    exec: Mutex<Exec<D::Input>>,
    in_flight: Mutex<BTreeSet<JobKey>>,
    /// Jobs whose lane could not take them (its thread is gone): reported
    /// as panicked at the next drain, so what waits for them (a join's walk,
    /// the lease) is not left waiting for good (inventory J1).
    lost: Mutex<Vec<JobKey>>,
    events: Mutex<VecDeque<NetEvent>>,
    started: AtomicBool,
    data_started: AtomicBool,
    pub(crate) crash_hook: Mutex<Option<CrashHook>>,
    pub(crate) crashed: AtomicBool,
    status_written: Mutex<Option<std::time::Instant>>,
    _lock: File,
}

/// Rounds of jobs one hand-driven tick runs at most.
const MAX_ROUNDS: usize = 16;

fn load_or<T>(r: Result<Option<Vec<u8>>, PortError>, f: impl FnOnce(&[u8]) -> Result<T, String>) -> Option<T> {
    match r {
        Ok(Some(b)) => f(&b).ok(),
        _ => None,
    }
}

impl<D, C> Node<D, C>
where
    D: DataSource + 'static,
    C: Compute<Input = D::Input> + 'static,
{
    /// Wires the node: takes the data directory's lock (one node per data
    /// directory), opens the books and the cycles not yet frozen.
    ///
    /// # Errors
    ///
    /// [`PortError::Refused`] when another node holds the data directory;
    /// I/O; a signer that cannot list its keys.
    pub fn new(params: NodeParams, ports: Ports<D, C>) -> Result<Self, PortError> {
        std::fs::create_dir_all(params.data.root())?;
        let lock = File::options().read(true).write(true).create(true).truncate(false).open(params.data.lock())?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(PortError::Refused(format!(
                    "another validator runs on the data directory {}",
                    params.data.root().display()
                )))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(e.into()),
        }
        let ports = Arc::new(ports);
        let is_devnet = params.network.kind == NetworkKind::Devnet && !params.network.is_mainnet_id();
        let faults = match (&params.config.config.devnet, is_devnet) {
            (Some(d), true) => d.faults.clone(),
            _ => Default::default(),
        };
        let dr = &params.config.config.dual_run;
        let python = match (&dr.reference_dir, dr.python) {
            (Some(dir), true) => Some((dr.python_bin.clone(), dir.clone(), Duration::from_secs(dr.timeout_secs))),
            _ => None,
        };
        let ctx = ComputeContext { network: params.network.clone(), faults, python };

        let store = ports.store.clone();
        let mut core = Self::open_core(&params, &*store, is_devnet, ports.clock.now())?;
        // A retired key stays on disk but is never this node's again.
        let keys: Vec<_> = ports
            .signer
            .keys()
            .map_err(|e| PortError::Io(e.to_string()))?
            .into_iter()
            .filter(|k| !core.settings.retired.contains(&k.key_id.to_lowercase()))
            .collect();
        core.key_ids = keys.iter().filter_map(|k| node_api::hex::parse32(&k.key_id).ok()).collect();
        core.keys = keys;
        core.now = ports.clock.now();
        core.process_started = core.now;
        // Nothing is trusted to the clock before a pass has read it.
        core.clock_trust.untrusted_since = Some(core.now);
        if core.alerts.level_of(SETTINGS_ALERT).is_some() && core.settings.paused_unix.is_none() {
            // Written at the first pass: the next start reads them paused.
            core.settings.paused_unix = Some(core.now);
            core.dirty.settings = true;
        }
        restore_evidence(&mut core, &*store);
        reconcile_stopped_keys(&mut core, &*ports.signer);
        // Each stopped key's chain step, off the driver: after a restart no
        // chain signature is under way, so it reads "stopped" at once.
        for key in core.key_ids.clone() {
            if matches!(ports.signer.key_stopped(&key), Ok(Some(_))) {
                crate::elsewhere::settle_off_driver(&ports.signer, key, core.key_code(&key));
            }
        }

        let chain: Arc<dyn Chain> = Arc::new(PortsChain(ports.clone()));
        // Settings that couldn't be read leave the retired keys unknown until
        // the holder resumes signing (AL1 SETTINGS stands till then, across a
        // restart too).
        let chain_retired = core.alerts.level_of(SETTINGS_ALERT).is_none().then(|| retired_ids(&core.settings));
        let shared = Arc::new(Shared {
            network: params.network.clone(),
            config: params.config.clone(),
            data_dir: params.data.clone(),
            devnet: params.devnet.clone(),
            core: Mutex::new(core),
            cache: RwLock::new(crate::api::Cache::default()),
            signer: ports.signer.clone(),
            store,
            net: ports.network.clone(),
            clock: ports.clock.clone(),
            chain,
            delegates: std::sync::OnceLock::new(),
            history: Mutex::new(None),
            walk_given_up: std::sync::atomic::AtomicU64::new(0),
            walk_steps: std::sync::atomic::AtomicU64::new(0),
            cli_data_dir: Mutex::new(None),
            grant_asks: Mutex::new(BTreeMap::new()),
            grants_served: Mutex::new(BTreeMap::new()),
            submitting: crate::api::Submitting::default(),
            tor_report_logged: std::sync::atomic::AtomicBool::new(false),
            system_proxy: crate::system_proxy::SystemProxy::default(),
            updates: Mutex::new(None),
            local_problems: Mutex::new(None),
            bridge_check: Mutex::new(None),
            peer_keys: Mutex::new(None),
            peers_seen: Mutex::new(BTreeMap::new()),
            bootstrap_peers: Mutex::new(crate::members::Listed {
                built_in: BTreeSet::new(),
                all: params.config.config.p2p.bootstrap.iter().filter_map(|e| crate::members::peer_id_of(e)).collect(),
            }),
            release_names: Mutex::new(None),
            chain_resume: Mutex::new(None),
            chain_stop: Mutex::new(None),
            release_too_old: Mutex::new(None),
            chain_unplanned: Mutex::new(None),
            chain_turn_alerts: Mutex::new(None),
            chain_tdh: Mutex::new(None),
            identity_days: Mutex::new(None),
            after_compute: Mutex::new(None),
            power: Mutex::new(None),
            eth_horizon: node_api::EthHorizon::default(),
            chain_retired: RwLock::new(chain_retired),
        });
        let node = Node {
            params,
            ports,
            shared,
            ctx,
            exec: Mutex::new(Exec::Inline(VecDeque::new())),
            in_flight: Mutex::new(BTreeSet::new()),
            lost: Mutex::new(Vec::new()),
            events: Mutex::new(VecDeque::new()),
            started: AtomicBool::new(false),
            data_started: AtomicBool::new(false),
            crash_hook: Mutex::new(None),
            crashed: AtomicBool::new(false),
            status_written: Mutex::new(None),
            _lock: lock,
        };
        node.refresh_cache();
        Ok(node)
    }

    /// The first run of a later chain on this data directory (the network
    /// D168): drops what the chain before held ([`Store::drop_chain`]: its
    /// cycle records, votes, certificates, reports, evidence, Roster
    /// objects and weights, the exclusion book and the alerts but an open
    /// GRANT_CHANGED), keeps the
    /// settings a holder chose ([`Settings::begin_chain`]), the grants and
    /// the Ethereum history, then writes the data directory's chain file, so
    /// this runs once and the folder never runs chain 1 again. A crash
    /// before the chain file is written runs it again.
    ///
    /// **The lease is kept** (STUDY §1.7, the coordinator's decision B):
    /// which accounts voted on which day of chain 1's last week says who
    /// runs a validator, so chain 2's first day weighs the same accounts as
    /// any day of chain 1 would, a roster every node knows before the day.
    /// An empty lease would make day one's `W` the signers each node
    /// happened to hear, and each node's partial view STRONG. Nothing the
    /// chain-1 votes signed counts on chain 2, and none of them is evidence
    /// there.
    fn begin_chain(params: &NodeParams, store: &dyn Store) -> Result<(), PortError> {
        let net = &params.network;
        if net.chain < 2 || node_api::network::ran_chain(&params.data, &net.chain_id) {
            return Ok(());
        }
        tracing::warn!(
            chain = %net.chain_id,
            first_day = net.first_signed_day,
            "signed TDH starts again on {} at cycle {}: this validator drops every day of the \
             chain before it, certificates included, and keeps its keys, grants and Ethereum history",
            net.chain_id,
            net.first_signed_day
        );
        let mut settings: Settings =
            load_or(store.book(BookKind::Settings), |b| serde_json::from_slice(b).map_err(|e| e.to_string()))
                .unwrap_or_default();
        // An account's authorization that changed while the holder hasn't
        // dismissed it is about their wallets, not the chain: it stays,
        // as the watch it was raised from does (`Settings::begin_chain`).
        // The book is written over with those alone before anything is
        // dropped, so a crash in between never loses one; a book that
        // can't be read goes whole.
        let kept: Option<crate::books::Alerts> =
            load_or(store.book(BookKind::Alerts), |b| serde_json::from_slice(b).map_err(|e| e.to_string()));
        match kept {
            Some(mut book) => {
                book.by_id.retain(|_, a| a.code == "GRANT_CHANGED" && !a.acknowledged);
                let json = serde_json::to_vec(&book).map_err(|e| PortError::Invalid(e.to_string()))?;
                store.put_book(BookKind::Alerts, &json)?;
                store.drop_chain(&[BookKind::Exclusions])?;
            }
            None => store.drop_chain(&[BookKind::Exclusions, BookKind::Alerts])?,
        }
        settings.begin_chain();
        let json = serde_json::to_vec_pretty(&settings).map_err(|e| PortError::Invalid(e.to_string()))?;
        store.put_book(BookKind::Settings, &json)?;
        node_api::network::mark_chain(&params.data, &net.chain_id)?;
        Ok(())
    }

    /// Settings that could not be read: a copy of the file as it was beside
    /// it (an earlier copy is never overwritten), signing paused, and an
    /// alert that says so (AL1, `SETTINGS`). A copy that can't be made fails
    /// the start: the first pass would write the defaults over the file.
    fn settings_unreadable(params: &NodeParams, notes: &mut Vec<StartNote>, why: &str) -> Result<Settings, PortError> {
        let books = params.data.store().join("books");
        let mut copy = books.join(SETTINGS_UNREADABLE);
        if copy.exists() {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            copy = books.join(format!("{SETTINGS_UNREADABLE}-{t}"));
        }
        if let Err(e) = std::fs::copy(books.join(crate::store::SETTINGS_FILE), &copy) {
            tracing::error!("the unreadable settings could not be copied to {}: {e}", copy.display());
            return Err(PortError::Io(format!("the unreadable settings could not be copied aside: {e}")));
        }
        tracing::error!("the saved settings can't be read ({why}): signing is paused until the holder checks the keys");
        // Raised through this start's notes (crate::alerts): a Holder alert,
        // kept until the holder resumes signing.
        notes.push(StartNote {
            code: SETTINGS_ALERT.into(),
            level: node_api::types::AlertLevel::AL1,
            day: None,
            message: SETTINGS_WORDS.to_string(),
        });
        Ok(Settings { signing_paused: true, ..Settings::default() })
    }

    /// The node's state from its store, at `now` (protocol seconds): the
    /// alerts book starts there (`crate::alerts`), with what this start
    /// found as its notes.
    fn open_core(params: &NodeParams, store: &dyn Store, is_devnet: bool, now: u64) -> Result<Core, PortError> {
        Self::begin_chain(params, store)?;
        let net = &params.network;
        let mut notes: Vec<StartNote> = Vec::new();
        // Settings this release can't read are never replaced by defaults
        // in silence: those would resume a validator its holder paused,
        // bring retired keys back and forget stopped ones. Signing stays
        // paused until the holder has looked (the copy keeps what was there).
        let settings: Settings = match store.book(BookKind::Settings) {
            Ok(None) => Settings::default(),
            Ok(Some(b)) => match serde_json::from_slice(&b) {
                Ok(s) => s,
                Err(e) => Self::settings_unreadable(params, &mut notes, &e.to_string())?,
            },
            // A read that failed is no verdict on the file: the start fails,
            // and the next one reads it again.
            Err(e @ PortError::Io(_)) => return Err(e),
            Err(e) => Self::settings_unreadable(params, &mut notes, &e.to_string())?,
        };
        let mut note = |code: &str, what: String| {
            notes.push(StartNote {
                code: code.into(),
                level: node_api::types::AlertLevel::AL2,
                day: None,
                message: what,
            });
        };
        let grants = match store.book(BookKind::Grants) {
            Ok(Some(b)) => match Grants::decode(&b, &net.registry_domain) {
                Ok((g, 0)) => g,
                Ok((g, n)) => {
                    note(
                        "STORE",
                        format!("{n} saved authorizations no longer pass the checks, so this validator dropped them."),
                    );
                    g
                }
                Err(e) => {
                    note(
                        "STORE",
                        format!(
                            "The saved authorizations can't be read, so this validator gets them again from other \
                             validators. ({e})"
                        ),
                    );
                    Grants::default()
                }
            },
            Ok(None) => Grants::default(),
            Err(e) => {
                note(
                    "STORE",
                    format!(
                        "The saved authorizations can't be read, so this validator gets them again from other \
                         validators. ({e})"
                    ),
                );
                Grants::default()
            }
        };
        let lease = match store.book(BookKind::Lease) {
            Ok(Some(b)) => decode_lease(&b).unwrap_or_else(|e| {
                note(
                    "STORE",
                    format!(
                        "The saved list of accounts that signed recently can't be read, so this validator builds \
                         it again from their signatures. ({e})"
                    ),
                );
                Default::default()
            }),
            Ok(None) => Default::default(),
            Err(e) => {
                note(
                    "STORE",
                    format!(
                        "The saved list of accounts that signed recently can't be read, so this validator builds it \
                         again from their signatures. ({e})"
                    ),
                );
                Default::default()
            }
        };
        // An exclusion book that can't be read owes the timeline walk: the
        // node's own lease would otherwise tell it that it needs none.
        let mut book_lost = false;
        let exclusions = match store.book(BookKind::Exclusions) {
            Ok(Some(b)) => Exclusions::decode(&b).unwrap_or_else(|e| {
                book_lost = true;
                note(
                    "STORE",
                    format!(
                        "The saved list of excluded accounts can't be read, so this validator gets the evidence \
                         again from other validators. ({e})"
                    ),
                );
                Exclusions::new(0)
            }),
            Ok(None) => Exclusions::new(0),
            Err(e) => {
                book_lost = true;
                note(
                    "STORE",
                    format!(
                        "The saved list of excluded accounts can't be read, so this validator gets the evidence again \
                         from other validators. ({e})"
                    ),
                );
                Exclusions::new(0)
            }
        };
        let reloaded =
            load_or(store.book(BookKind::Alerts), |b| serde_json::from_slice::<Alerts>(b).map_err(|e| e.to_string()))
                .unwrap_or_default();
        let groups = match (&params.devnet, is_devnet) {
            (Some(g), true) => crate::devnet::groups(g).map_err(PortError::Invalid)?,
            (_, true) => protocol::cap::GroupSet::none(),
            _ => protocol::cap::GroupSet::d115(),
        };
        let loc = &params.config.config.location;
        let labels = Labels::new(loc, &params.config.infrastructure, None, None);
        let owed_timeline = settings.timeline_owed;
        // A join's grants still to come, asked again at once.
        let grant_fetch = crate::sm::grantfetch::restore(
            crate::grantsync::cfg(),
            crate::sm::grantfetch::Saved { join: settings.grants_wanted.clone() },
        );
        node_api::sm::config_line(crate::sm::grantfetch::MACHINE, 1, crate::grantsync::cfg());
        let mut core = Core {
            grants,
            lease,
            exclusions,
            evidence: protocol::exclusion::EvidencePool::new(net.network_id),
            alerts: Alerts::default(),
            settings,
            cycles: Default::default(),
            backfill: Default::default(),
            keys: vec![],
            key_ids: vec![],
            proofs: BTreeMap::new(),
            groups,
            labels,
            location: None,
            software_id: crate::reports::development_software_id(),
            latest_weights: None,
            wallet_cid: Default::default(),
            grant_fetch,
            wanted_votes: Default::default(),
            catch_up: Some(crate::core::CatchUp::new("a start", 0)),
            reask: crate::sm::grant_reask::Reask::start(),
            last_step_wall: None,
            wanted_rosters: Default::default(),
            conflicts: vec![],
            conflicts_evidence: vec![],
            next_poll_at: 0,
            join: crate::sm::join::Join::new(&crate::sm::join::Cfg {
                network_mode: params.config.config.ethereum.history.mode == node_api::config::HistoryChoice::Network,
                log_gap: 0,
            }),
            walk_watch: Default::default(),
            lease_catchup: crate::sm::lease_catchup::LeaseCatchUp::start(),
            lease_short: None,
            join_shown: None,
            history_from_checked: false,
            agreed_cert: None,
            // rc.8: a join's lease whose timeline walk a restart cut short.
            timeline: crate::sm::timeline_shell::restore(owed_timeline),
            chain: Default::default(),
            chain_runs: Default::default(),
            agreed_roster: None,
            blocks: Default::default(),
            stage_clock: Default::default(),
            clock_trust: Default::default(),
            day_offset: None,
            clock_unknown_since: None,
            clock_asked_since: None,
            vouch_anchor: None,
            finality_offset: None,
            cert_rate: Default::default(),
            grant_rate: Default::default(),
            grants_logged: Default::default(),
            heard: Default::default(),
            heard_asked: Default::default(),
            reported: Default::default(),
            evidence_sm: Default::default(),
            peers: Default::default(),
            net_warnings: vec![],
            poll_failing_since: None,
            dirty: Dirty::default(),
            now: 0,
            process_started: 0,
            // A devnet's genesis, or the first signed day of a later chain
            // (D168): the network's first signing cycle.
            grant_looked: BTreeMap::new(),
            first_sure_at: 0,
            network_first_day: match (&params.devnet, is_devnet, net.chain >= 2) {
                (Some(g), true, _) => Some(g.first_day.max(net.first_signed_day)),
                (_, _, true) => Some(net.first_signed_day),
                _ => None,
            },
            changed: true,
            cache_seq: 0,
            no_peers: crate::sm::no_peers::NoPeers::default(),
            next_grant_send_at: 0,
            other_keys_at: 0,
        };
        // Cycles not yet frozen, and the evidence of recent ones.
        let days = store.cycle_days()?;
        let newest = days.last().copied().unwrap_or(0);
        // The latest weights this node computed, so a restart does not
        // forget which wallets hold TDH until it computes the next cycle:
        // every gossiped grant is judged by them (P53 §8.4), and so are the
        // account lookup and tomorrow's roster (round 3: a devnet restarted
        // before day one dropped every new grant unseen, and day one's
        // certificate counted 3 accounts on the founders and 4 elsewhere).
        for day in days.iter().rev().take(16) {
            let w = match store.weights(*day) {
                Ok(Some(w)) => w,
                Ok(None) => continue,
                Err(e) => {
                    let m = format!(
                        "The saved TDH of {} can't be read, so this validator works it out again. ({e})",
                        crate::updates::date_words(*day)
                    );
                    notes.push(StartNote {
                        code: "STORE".into(),
                        level: node_api::types::AlertLevel::AL2,
                        day: None,
                        message: m,
                    });
                    continue;
                }
            };
            let w = match (&params.devnet, is_devnet) {
                (Some(g), true) => crate::devnet::proxy_weights(&w, g).map_err(PortError::Invalid)?,
                _ => w,
            };
            tracing::info!("the weights of cycle {day} are this node's latest: {} identities", w.identity_tdh.len());
            core.set_latest_weights(Arc::new(w));
            break;
        }
        // The transition log's configuration lines, before any step: a
        // checker takes each as the start, where states are restored. The
        // evidence and timeline machines have no configuration: `{}`.
        node_api::sm::config_line(node_api::sm::cycle::MACHINE, 1, &crate::sm::shell::cfg());
        node_api::sm::config_line(node_api::sm::clock_trust::MACHINE, 1, &node_api::sm::clock_trust::Cfg::default());
        for machine in [crate::sm::evidence::MACHINE, crate::sm::timeline::MACHINE] {
            node_api::sm::config_line(machine, 1, &serde_json::Map::new());
        }
        for day in days {
            match store.cycle_with_state(day) {
                Ok(Some((r, state))) if r.state != node_api::types::CycleState::Frozen || day + 8 >= newest => {
                    core.cycles.insert(day, CycleMem::from_stored(r, state));
                }
                Ok(_) => {}
                Err(e) => {
                    notes.push(StartNote {
                        code: "STORE".into(),
                        level: node_api::types::AlertLevel::AL2,
                        day: Some(day),
                        message: format!(
                            "The saved record of {} can't be read, so this validator works that day out again. \
                             ({e})",
                            crate::updates::date_words(day)
                        ),
                    });
                    core.cycles.insert(day, CycleMem::new_closed(day, 0));
                }
            }
        }
        // The saved alerts and this start's notes (crate::alerts).
        let out = crate::alerts::run(&mut core.alerts, AlertEvent::Start { reloaded, notes }, now);
        core.dirty.alerts |= out.persist;
        // The book this start couldn't read: what it lost.
        if book_lost {
            crate::sm::timeline_shell::book_lost(&mut core);
        }
        Ok(core)
    }

    /// The node's parameters.
    pub fn params(&self) -> &NodeParams {
        &self.params
    }

    /// The ports.
    pub fn ports(&self) -> &Ports<D, C> {
        &self.ports
    }

    /// The local API over this node's state.
    pub fn status_api(&self) -> Arc<dyn StatusApi> {
        Arc::new(crate::api::NodeStatus::over(self.shared.clone()))
    }

    /// The inbound validator and sync server the network calls (what
    /// [`Node::start`] hands to `Network::start`).
    pub fn inbound(&self) -> Arc<Inbound> {
        Arc::new(Inbound { shared: self.shared.clone() })
    }

    /// Votes of `day` held back for a grant this node lacks, or not judged
    /// yet (the tests read their bounds).
    #[doc(hidden)]
    pub fn held_votes(&self, day: u32) -> usize {
        self.shared.lock().cycles.get(&day).map_or(0, |c| c.pending.len())
    }

    /// Peers' certificates of `day` kept until their roster is here (the
    /// tests read their bound).
    #[doc(hidden)]
    pub fn held_peer_certs(&self, day: u32) -> usize {
        self.shared.lock().cycles.get(&day).map_or(0, |c| c.peer_certs.len())
    }

    /// Of [`Self::held_peer_certs`], those to forward once they verify
    /// (the tests read which).
    #[doc(hidden)]
    pub fn held_peer_certs_to_forward(&self, day: u32) -> usize {
        self.shared.lock().cycles.get(&day).map_or(0, |c| c.peer_certs.iter().filter(|p| p.forward).count())
    }

    /// The other `weightBasis` values valid certificates of `day` came on,
    /// each with the distinct peers that relayed one (tests).
    #[doc(hidden)]
    pub fn other_basis_relayers(&self, day: u32) -> Vec<(B32, Vec<node_api::ports::PeerRef>)> {
        let core = self.shared.lock();
        let Some(c) = core.cycles.get(&day) else { return Vec::new() };
        c.other_bases.iter().map(|(basis, peers)| (*basis, peers.iter().cloned().collect())).collect()
    }

    /// Holds `roster` as a peer's Roster object of its cycle, as a fetch
    /// would, unchecked (tests: one served on a made-up basis).
    #[doc(hidden)]
    pub fn hold_peer_roster(&self, roster: protocol::messages::Roster) {
        let Ok((root, _)) = roster.root() else { return };
        if let Some(c) = self.shared.lock().cycles.get_mut(&roster.cycle_day) {
            c.peer_rosters.insert(root, Arc::new(roster));
        }
    }

    /// The labels of where this node runs, once `geo` located it (the CLI
    /// calls this after detection; the configuration's are used until then).
    pub fn set_location(&self, detected_country: Option<&str>, detected_state: Option<&str>) {
        let loc = &self.params.config.config.location;
        let labels = Labels::new(loc, &self.params.config.infrastructure, detected_country, detected_state);
        self.shared.lock().labels = labels;
    }

    /// D126's detection on its own thread, when `[location] detect` is on
    /// and the configuration does not already give the country, the state
    /// and the kind of place: [`crate::labels::detect`] over the first of
    /// `geo_dirs` that holds IP data, then [`Labels::detected`]. With Tor
    /// on, only this machine's interfaces and the router are asked, unless
    /// the holder turned `[location] outside_lookup` on (owner, rc.5). A
    /// failure leaves the configured labels and raises an AL4 note saying
    /// how to give the location, unless the configuration names the
    /// country: then the failure goes to the log.
    pub fn detect_location(&self, geo_dirs: Vec<std::path::PathBuf>) {
        let loc = self.params.config.config.location.clone();
        let all_given = loc.country.is_some() && loc.state.is_some() && loc.infrastructure.is_some();
        if !loc.detect.unwrap_or(true) || all_given {
            return;
        }
        let outside = crate::labels::may_ask_outside(&loc, self.params.config.tor);
        let shared = self.shared.clone();
        let infrastructure = self.params.config.infrastructure.clone();
        let spawned = std::thread::Builder::new().name("validator-geo".into()).spawn(move || {
            let found = crate::labels::detect(&geo_dirs, &crate::labels::discovery(outside));
            let mut core = shared.lock();
            // A change from Settings while it looked stands (owner, 14 Nov:
            // [location] applies at once).
            let loc = core.location.clone().unwrap_or(loc);
            match found {
                Ok(found) => {
                    core.labels = Labels::detected(&loc, &infrastructure, &found);
                    core.changed = true;
                    core.alert_ok("LOCATION", None, None);
                }
                // The country is configured: the note would say it was
                // not found, after the holder gave it. Why stays, for a
                // country removed later.
                Err(e) if loc.country.is_some() => {
                    tracing::info!("location: the state was not found: {e:?}");
                    core.labels.detected = Some(Err(e.code(outside)));
                }
                // Settings says why, from the code (owner, rc.5: at home
                // with Tor on, "It has no continent until you pick your
                // country", and no reason).
                Err(e) => {
                    core.labels.not_found = Some(e.code(outside));
                    core.labels.detected = Some(Err(e.code(outside)));
                    core.changed = true;
                    core.alert(node_api::types::AlertLevel::AL4, "LOCATION", None, e.to_string());
                }
            }
        });
        if let Err(e) = spawned {
            self.shared.lock().alert(
                node_api::types::AlertLevel::AL4,
                "LOCATION",
                None,
                format!(
                    "This validator couldn't look for its country, so its reports name no continent. Pick your \
                     country in Settings › Privacy. ({e})"
                ),
            );
        }
    }

    /// The release's built-in peers (`p2p.bootstrap` entries, or bare
    /// multiaddrs ending in `/p2p/<peer id>`): a connected one shows as
    /// built in (`NetworkView.connections`). `config.toml`'s own entries are
    /// listed already.
    pub fn set_built_in_peers<S: AsRef<str>>(&self, entries: &[S]) {
        let ids: BTreeSet<String> = entries.iter().filter_map(|e| crate::members::peer_id_of(e.as_ref())).collect();
        let mut l = self.shared.bootstrap_peers.lock().unwrap_or_else(|p| p.into_inner());
        l.all.extend(ids.iter().cloned());
        l.built_in = ids;
    }

    /// How a report's `softwareId` is named (`NetworkView.members`): the
    /// release the signed release list held names by it.
    pub fn set_release_names(&self, names: crate::members::ReleaseNames) {
        *self.shared.release_names.lock().unwrap_or_else(|p| p.into_inner()) = Some(names);
    }

    /// While the 6529 chain runs, the holder's resume of a stopped key goes
    /// through `resume`: the key's chain record is raised to the floor of
    /// the chain's current slot and epoch, then the daily record, so no
    /// chain duty signs at or below where the other computer may have
    /// (ENGINE.md 10, M2). Without it the resume is the daily one alone.
    pub fn set_chain_resume(&self, resume: ChainResume) {
        *self.shared.chain_resume.lock().unwrap_or_else(|p| p.into_inner()) = Some(resume);
    }

    /// Where the driver reads whether the 6529 chain stopped on this
    /// computer: each pass it raises CHAIN_OFF while `stopped` gives a stop,
    /// and clears it once it gives none ([`node_api::chain_off`]). It may be
    /// set at any time; until it is, nothing is raised.
    pub fn set_chain_stop(&self, stopped: ChainStopped) {
        *self.shared.chain_stop.lock().unwrap_or_else(|p| p.into_inner()) = Some(stopped);
    }

    /// Whether the chain stopped here as this release is too old to follow
    /// it: the restart gap is then safe at once, as its votes count for
    /// nothing ([`node_api::install::restart_gap_with`]). Unset: never.
    pub fn set_release_too_old(&self, too_old: ReleaseTooOld) {
        *self.shared.release_too_old.lock().unwrap_or_else(|p| p.into_inner()) = Some(too_old);
    }

    /// Where the driver reads whether an epoch's chain duties can't be
    /// worked out: each pass it raises CHAIN_UNPLANNED while `unplanned`
    /// gives words, and clears it once it gives none. Until it is set,
    /// nothing is raised.
    pub fn set_chain_unplanned(&self, unplanned: ChainUnplanned) {
        *self.shared.chain_unplanned.lock().unwrap_or_else(|p| p.into_inner()) = Some(unplanned);
    }

    /// Where the driver reads the chain's alerts: each pass it raises
    /// CHAIN_TURNS_MISSED, CHAIN_KEY_ELSEWHERE and CHAIN_DAY_MISSING as
    /// `alerts` gives them, and clears each it doesn't. Until it is set,
    /// nothing is raised.
    pub fn set_chain_turn_alerts(&self, alerts: ChainAlerts) {
        *self.shared.chain_turn_alerts.lock().unwrap_or_else(|p| p.into_inner()) = Some(alerts);
    }

    /// Where the driver reads the chain's TDH days under rule version 5:
    /// each pass it raises TDH_DISAGREE, ATTEST_MISSED, TDH_DAY_LATE and
    /// TDH_LISTS_WAIT as `tdh` gives them and clears each it doesn't; and
    /// while the chain applies days by attestation it raises no
    /// CERTIFICATE, SPLIT or ROOT_NOT_STRONG. Until it is set, nothing of
    /// the TDH days is raised, and the daily certificate's alerts are as
    /// under rule versions 1 to 4.
    pub fn set_chain_tdh(&self, tdh: ChainTdh) {
        *self.shared.chain_tdh.lock().unwrap_or_else(|p| p.into_inner()) = Some(tdh);
    }

    /// The days TDH groups wallets by the 6529 chain's identities (from the
    /// identity switch's first tdh-v1.5 day) and the most wallets an
    /// identity holds on each, from the chain's schedule: a key's
    /// authorization note ([`crate::standing::authorization_note`]) gives
    /// those days' limit and says "identity". Until it is set, every day
    /// groups by consolidations of four wallets, as before the switch.
    pub fn set_identity_days(&self, days: crate::standing::IdentityDays) {
        *self.shared.identity_days.lock().unwrap_or_else(|p| p.into_inner()) = Some(days);
    }

    /// Attach this chain's grant reader once, before the daily node runs.
    pub fn set_grant_views(&self, views: chain_node::grant_views::GrantViews) {
        let _ = self.shared.delegates.set(views);
    }

    /// What the compute lane calls after each computation, the day's or a
    /// past day's worked out again, once the computation's input is dropped
    /// and before the next starts. A new validator works out days back to
    /// back, seconds apart; `validator run` gives the heap's freed memory
    /// back to the system here, so one day's freed memory is not still
    /// resident when the next day's computation allocates its own.
    pub fn set_after_compute(&self, after: AfterCompute) {
        *self.shared.after_compute.lock().unwrap_or_else(|p| p.into_inner()) = Some(after);
    }

    /// Where the status (`StatusSnapshot::power`) reads power and sleep on a
    /// Mac or a Windows PC, at each pass: `validator run`'s keep-awake
    /// thread, which holds the request while "Keep this computer awake
    /// while plugged in" is on, and knows the battery and FileVault.
    pub fn set_power(&self, power: PowerSource) {
        *self.shared.power.lock().unwrap_or_else(|p| p.into_inner()) = Some(power);
    }

    /// Where the node reads the Ethereum fork horizon in force at a time
    /// (`ChainRun::eth_horizon`: the 6529 chain's rule set in force): until
    /// set, this release's date (`crate::eth_horizon::FALLBACK`).
    pub fn set_eth_horizon(&self, at: node_api::HorizonAt) {
        self.shared.eth_horizon.set(at);
    }

    /// The Ethereum fork horizon this node reads by at Unix time `now`
    /// ([`Node::set_eth_horizon`]'s, else this release's date): the one its
    /// status and page show on mainnet.
    pub fn eth_horizon_in_force(&self, now: u64) -> u64 {
        self.shared.eth_horizon.at(now)
    }

    /// Whether the newest release list the release check holds leaves the
    /// 6529 chain's backup duty on (`Updates::backup_duty`, P61 8.2): the
    /// proposer asks it at each backup turn (`ChainRun::set_backup_duty`).
    /// On with no release check set.
    pub fn chain_backup_duty(&self) -> crate::chain_engine::run::BackupSource {
        let shared = Arc::downgrade(&self.shared);
        Arc::new(move || match shared.upgrade() {
            Some(s) => s.updates.lock().unwrap_or_else(|p| p.into_inner()).as_ref().is_none_or(|u| u.backup_duty()),
            None => true,
        })
    }

    /// The rule starts the newest release list the release check holds
    /// gives the 6529 chain (`Updates::rule_starts`), and whether it names a
    /// newer release: sync stops the chain at the first slot of a rule
    /// version this release can't run (`ChainRun::set_rule_starts`). None
    /// with no release check set, or no list held. Sync reads it at most
    /// once a second on the chain's thread: one lock of the release check,
    /// no view rebuilt.
    pub fn chain_rule_starts(&self) -> crate::chain_engine::run::RuleStartsSource {
        let shared = Arc::downgrade(&self.shared);
        Arc::new(move |chain: &[u8; 32]| {
            let s = shared.upgrade()?;
            // The check's handle, out of the lock before it is asked.
            let updates = s.updates.lock().unwrap_or_else(|p| p.into_inner()).clone()?;
            let listed = updates.rule_starts(chain)?;
            Some(chain_node::sync::rules::Listed {
                sequence: listed.sequence,
                starts: listed.starts,
                newer: listed.newer,
            })
        })
    }

    /// The keys this computer's holder retired, as the 6529 chain's key ring
    /// reads them (`ChainRun::set_retired`): the settings' retired set, read
    /// at start, and each key retired since. It never waits on the core.
    pub fn chain_retired(&self) -> crate::chain_engine::keys::RetiredFn {
        let shared = Arc::downgrade(&self.shared);
        Arc::new(move || match shared.upgrade() {
            Some(s) => s.chain_retired.read().unwrap_or_else(|p| p.into_inner()).clone(),
            None => None,
        })
    }

    /// The daily grants this computer's keys sign under on its newest daily
    /// roster, as the API's cache last built them: the 6529 chain's joiner
    /// sends one the chain doesn't hold yet under rule version 2's join
    /// rules (`ChainRun::set_join_grants`). It reads the cache only, so the
    /// chain's thread never waits on the daily node.
    pub fn chain_join_grants(&self) -> crate::chain_engine::run::JoinSource {
        let shared = Arc::downgrade(&self.shared);
        Arc::new(move || match shared.upgrade() {
            Some(s) => s.cache.read().unwrap_or_else(|p| p.into_inner()).join.clone(),
            None => Vec::new(),
        })
    }

    /// This node's own reading of finalized Ethereum for the 6529 chain's
    /// Ethereum head attester (rule version 13; `ChainRun::set_eth_reading`):
    /// its data source's finalized anchor, chain and class, and a
    /// finalized block's head linked to that anchor.
    pub fn chain_eth_reading(&self) -> Arc<dyn chain_node::driver::eth_attest::EthReading>
    where
        D: 'static,
        C: 'static,
    {
        Arc::new(PortsReading(self.ports.clone()))
    }

    /// The prove route's reads (`ChainRun::set_eth_proofs`): its data
    /// source's `eth_proof_inputs`, each piece checked by the source, and
    /// its finalized block.
    pub fn chain_eth_proofs(&self) -> node_api::ports::EthProofReads
    where
        D: 'static,
        C: 'static,
    {
        let (ports, at, window) = (self.ports.clone(), self.ports.clone(), self.ports.clone());
        node_api::ports::EthProofReads {
            proofs: Arc::new(move |ask| ports.data.eth_proof_inputs(ask)),
            finalized: Arc::new(move || at.data.latest_finalized().ok().map(|(n, _)| n)),
            window: Arc::new(move || window.data.eth_proof_window()),
        }
    }

    /// One round of what a background thread does every few seconds under
    /// [`Node::run`]: the connected peers' addresses, and each new peer's
    /// statements of which keys run on it (D156), for
    /// `NetworkView.connections`. Waits on the network; takes no lock
    /// meanwhile. Tests and simulations call it by hand.
    pub fn refresh_peers(&self) {
        crate::members::refresh(&self.shared);
    }

    /// `softwareId` for this build's CycleReports: keccak256 of the release
    /// manifest (P53 §7.5). Development builds keep the default.
    pub fn set_software_id(&self, id: B32) {
        self.shared.lock().software_id = id;
    }

    /// D130's peer queries (security review H7): `validator run` hands in
    /// node-net's `HistoryClient`, which counts an answer only when the
    /// peers that answered include bootstrap nodes of at least two
    /// operators (P53 §11.4). Without it the node asks its connected peers
    /// itself ([`crate::history::PeersHistory`]).
    pub fn set_history_peers(&self, peers: Arc<dyn node_api::HistoryPeers>) {
        *self.shared.history.lock().unwrap_or_else(|p| p.into_inner()) = Some(peers);
    }

    /// Tests: the last step's wall clock moved `ago` back, as a computer
    /// that slept that long finds it at its next step (rc.8 catch-up).
    #[doc(hidden)]
    pub fn pretend_slept(&self, ago: Duration) {
        let mut core = self.shared.lock();
        let now = std::time::SystemTime::now();
        core.last_step_wall = Some(now.checked_sub(ago).unwrap_or(now));
    }

    /// The data directory `validator` commands on this machine must be
    /// given with `--data-dir` to reach this node, or `None` when they find
    /// it by themselves (`StatusSnapshot::cli_data_dir`).
    pub fn set_cli_data_dir(&self, dir: Option<String>) {
        *self.shared.cli_data_dir.lock().unwrap_or_else(|p| p.into_inner()) = dir;
    }

    /// The release check (`docs/releases-feed.md`): the status shows its
    /// view, the driver raises the update alerts from it, and the API's
    /// `CheckUpdates` and Settings switch go to it. It only reports: the
    /// node installs nothing (P36).
    pub fn set_updates(&self, updates: Arc<dyn node_api::ports::Updates>) {
        *self.shared.updates.lock().unwrap_or_else(|p| p.into_inner()) = Some(updates);
    }

    /// What the process meets outside the node ([`LocalProblems`]): each a
    /// code of [`LOCAL_CODES`] and its words, raised as alerts of
    /// [`local_level`].
    pub fn set_local_problems(&self, f: LocalProblems) {
        *self.shared.local_problems.lock().unwrap_or_else(|p| p.into_inner()) = Some(f);
    }

    /// How Settings and the status check bridge lines (B139): node-net's
    /// check, with Arti's parser, which the node can't hold itself (it
    /// depends on no Tor).
    pub fn set_bridge_check(&self, check: node_api::config::BridgeCheck) {
        *self.shared.bridge_check.lock().unwrap_or_else(|p| p.into_inner()) = Some(check);
    }

    /// Replaces exiting the process when a devnet's
    /// `crash_after_signer_write_days` fault fires (tests and simulations:
    /// the node stops acting, as if killed, and is dropped).
    pub fn set_crash_hook(&self, hook: CrashHook) {
        *self.crash_hook.lock().unwrap_or_else(|p| p.into_inner()) = Some(hook);
    }

    /// Whether the crash fault fired (the node does nothing more).
    pub fn crashed(&self) -> bool {
        self.crashed.load(Ordering::SeqCst)
    }

    /// Keeps a grant after checking it (`protocol::grants::validate_grant`:
    /// the wallet's signature, every possession proof, and the refBlock
    /// canonical on this node's data source). `Ok(false)` if already held.
    /// `validator grant import` and `devnet init` seed grant books with it;
    /// the local API's `SubmitGrant` also publishes.
    ///
    /// # Errors
    ///
    /// [`PortError::Invalid`] for a grant that does not validate; the data
    /// source's error when the refBlock cannot be checked yet.
    pub fn import_grant(&self, grant: &protocol::messages::Grant) -> Result<bool, PortError> {
        let rd = self.shared.network.registry_domain;
        // Signatures first, then the reference block (which may cost header
        // fetches).
        let v = protocol::grants::validate_grant(grant, &rd, true)
            .map_err(|e| PortError::Invalid(format!("This authorization doesn't check out: {e}")))?;
        if !self.shared.chain.block_is_canonical(grant.ref_block_number, &grant.ref_block_hash)? {
            let e = protocol::grants::GrantError::RefBlockNotCanonical;
            return Err(PortError::Invalid(format!("This authorization doesn't check out: {e}")));
        }
        let mut core = self.shared.lock();
        let new = core.grants.insert(v);
        if new {
            core.dirty.grants = true;
            core.changed = true;
            self.persist(&mut core)?;
        }
        Ok(new)
    }

    /// Start-up, first half: the data source's own start, which asks no
    /// server ([`DataSource::start`]), so the page can come up next with
    /// what the source holds. Idempotent.
    ///
    /// # Errors
    ///
    /// The data source's: its configuration. A store that won't open is no
    /// error here: the source says so ([`DataSource::trouble`]) and opens it
    /// again at each poll.
    pub fn start_data(&self) -> Result<(), PortError> {
        if self.data_started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        if let Err(e) = self.ports.data.start() {
            self.data_started.store(false, Ordering::SeqCst);
            return Err(e);
        }
        // The status shows what the data source holds from now on: a
        // restarted joiner's kept history, not the empty state the first
        // snapshot was built with (merge round 6: S14's first answer said
        // NONE until the first tick finished).
        self.refresh_cache();
        Ok(())
    }

    /// The data source lets go of what it holds open, its store above all
    /// ([`DataSource::close`]). The validator's run does this when it moves
    /// to the next chain in the same process: the next chain's data source
    /// opens the same store at once, while threads of this run (a worker
    /// with a poll in hand, the status watchers) may still hold this node.
    ///
    /// # Errors
    ///
    /// The data source's: its store still in use after its wait.
    pub fn close_data(&self) -> Result<(), PortError> {
        self.ports.data.close()
    }

    /// Start-up: the data source ([`Node::start_data`]), then the network
    /// with this node's validator and sync server. Idempotent. The status
    /// keeps up while the network starts (it can wait minutes for Tor when
    /// `p2p.relays` is set), so a page already up shows Tor connecting.
    ///
    /// # Errors
    ///
    /// The ports'.
    pub fn start(&self) -> Result<(), PortError> {
        self.start_data()?;
        if self.started.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        let starting = Arc::new(AtomicBool::new(true));
        self.refresh_while(starting.clone());
        let inbound = self.inbound();
        let r = self.ports.network.start(inbound.clone(), inbound);
        starting.store(false, Ordering::SeqCst);
        r?;
        self.refresh_cache();
        Ok(())
    }

    /// Refreshes the status every second on a thread of its own while
    /// `on` holds, for a start that blocks the driver (B118).
    fn refresh_while(&self, on: Arc<AtomicBool>) {
        let weak = Arc::downgrade(&self.shared);
        let spawned = std::thread::Builder::new().name("validator-starting".into()).spawn(move || loop {
            std::thread::sleep(Duration::from_secs(1));
            if !on.load(Ordering::SeqCst) {
                return;
            }
            let Some(shared) = weak.upgrade() else { return };
            let snapshot = crate::api::build_cache(&shared);
            *shared.cache.write().unwrap_or_else(|p| p.into_inner()) = snapshot;
        });
        if let Err(e) = spawned {
            tracing::warn!("the status is not refreshed while the network starts: {e}");
        }
    }

    /// Hands a network event to the next tick (the network's own queue is
    /// read by the tick too).
    pub fn push_event(&self, e: NetEvent) {
        self.events.lock().unwrap_or_else(|p| p.into_inner()).push_back(e);
    }

    fn submit(&self, worker: &Worker<D, C>, jobs: Vec<Job<D::Input>>) -> usize {
        let mut n = 0;
        for job in jobs {
            let key = job.key();
            if !self.in_flight.lock().unwrap_or_else(|p| p.into_inner()).insert(key.clone()) {
                continue;
            }
            let inline = matches!(&*self.exec.lock().unwrap_or_else(|p| p.into_inner()), Exec::Inline(_));
            if inline {
                // Run outside every lock: a job may read the node's state.
                let d = run_caught(worker, job);
                if let Exec::Inline(q) = &mut *self.exec.lock().unwrap_or_else(|p| p.into_inner()) {
                    q.push_back(d);
                }
                n += 1;
                continue;
            }
            let sent = match &*self.exec.lock().unwrap_or_else(|p| p.into_inner()) {
                Exec::Threads { data, compute, aux, history, chain, .. } => {
                    let tx = match lane_of(&job) {
                        Lane::Data => data,
                        Lane::Compute => compute,
                        Lane::Aux => aux,
                        Lane::History => history,
                        Lane::Chain => chain,
                    };
                    tx.send(job).is_ok()
                }
                Exec::Inline(_) => false,
            };
            if sent {
                n += 1;
            } else {
                self.in_flight.lock().unwrap_or_else(|p| p.into_inner()).remove(&key);
                self.lost.lock().unwrap_or_else(|p| p.into_inner()).push(key);
            }
        }
        n
    }

    /// The days whose external comparison is out: handed to its lane and
    /// not back yet.
    pub(crate) fn comparing(&self) -> BTreeSet<u32> {
        let f = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
        f.iter()
            .filter_map(|k| match k {
                JobKey::Compare(d) => Some(*d),
                _ => None,
            })
            .collect()
    }

    fn drain_done(&self) -> Vec<Done<D::Input>> {
        let mut exec = self.exec.lock().unwrap_or_else(|p| p.into_inner());
        let mut out: Vec<Done<D::Input>> = match &mut *exec {
            Exec::Inline(q) => q.drain(..).collect(),
            Exec::Threads { done, .. } => done.try_iter().collect(),
        };
        drop(exec);
        let lost: Vec<JobKey> = std::mem::take(&mut *self.lost.lock().unwrap_or_else(|p| p.into_inner()));
        out.extend(lost.into_iter().map(|k| Done::Panicked(k, "its thread is gone, so it could not start".into())));
        let mut f = self.in_flight.lock().unwrap_or_else(|p| p.into_inner());
        for d in &out {
            f.remove(&d.key());
        }
        out
    }

    fn drain_events(&self) -> Vec<NetEvent> {
        let mut v: Vec<NetEvent> = self.events.lock().unwrap_or_else(|p| p.into_inner()).drain(..).collect();
        while v.len() < 100_000 {
            match self.ports.network.next_event(Duration::ZERO) {
                Some(e) => v.push(e),
                None => break,
            }
        }
        v
    }

    pub(crate) fn worker(&self) -> Worker<D, C> {
        Worker { ports: self.ports.clone(), ctx: self.ctx.clone(), shared: self.shared.clone() }
    }

    /// One pass of the driver at the clock's protocol time.
    ///
    /// # Errors
    ///
    /// [`PortError::NotYet`] from a part not built yet; I/O from the store.
    /// A crashed node (the devnet fault) refuses.
    pub fn tick(&self) -> Result<Tick, PortError> {
        if self.crashed() {
            return Err(PortError::Refused(
                "Test network: the node stopped on purpose (a devnet fault) and must be restarted".into(),
            ));
        }
        let worker = self.worker();
        let mut out = Tick::default();
        let inline = matches!(&*self.exec.lock().unwrap_or_else(|p| p.into_inner()), Exec::Inline(_));
        for round in 0..MAX_ROUNDS {
            let now = self.ports.clock.now();
            let events = self.drain_events();
            let done = self.drain_done();
            if round > 0 && events.is_empty() && done.is_empty() {
                break;
            }
            let mut fx = crate::driver::Effects::default();
            {
                let mut core = self.shared.lock();
                core.now = now;
                // The clock first: the round's events and results go by it.
                self.read_clock(&mut core, now);
                for e in events {
                    self.apply_event(&mut core, e, &mut fx)?;
                }
                for d in done {
                    self.apply_done(&mut core, d, &mut fx)?;
                }
                if self.crashed() {
                    return Err(PortError::Refused(
                        "Test network: the node stopped on purpose (a devnet fault)".into(),
                    ));
                }
                if let Err(e) = self.step(&mut core, now, &mut fx, &mut out).and_then(|()| self.persist(&mut core)) {
                    // The jobs this pass made still go out: a poll dropped
                    // here is not asked for again until the next interval,
                    // so a step that kept failing left the data source
                    // unpolled, without Ethereum's newest final block (B132).
                    drop(core);
                    self.submit(&worker, std::mem::take(&mut fx.jobs));
                    return Err(e);
                }
            }
            out.published += fx.published;
            let submitted = self.submit(&worker, std::mem::take(&mut fx.jobs));
            if !inline || submitted == 0 {
                // Results of inline jobs are applied in the next round.
                if !inline || self.exec_is_empty() {
                    break;
                }
            }
        }
        self.refresh_cache();
        Ok(out)
    }

    fn exec_is_empty(&self) -> bool {
        match &*self.exec.lock().unwrap_or_else(|p| p.into_inner()) {
            Exec::Inline(q) => q.is_empty(),
            Exec::Threads { .. } => true,
        }
    }

    fn persist(&self, core: &mut Core) -> Result<(), PortError> {
        let store = &self.shared.store;
        let d = std::mem::take(&mut core.dirty);
        if d.grants {
            store.put_book(BookKind::Grants, &core.grants.encode())?;
        }
        if d.lease {
            store.put_book(BookKind::Lease, &crate::books::encode_lease(&core.lease))?;
        }
        if d.exclusions {
            store.put_book(BookKind::Exclusions, &core.exclusions.encode())?;
        }
        if d.alerts {
            let json = serde_json::to_vec(&core.alerts).map_err(|e| PortError::Io(e.to_string()))?;
            store.put_book(BookKind::Alerts, &json)?;
        }
        if d.settings {
            let json = serde_json::to_vec(&core.settings).map_err(|e| PortError::Io(e.to_string()))?;
            store.put_book(BookKind::Settings, &json)?;
        }
        Ok(())
    }

    fn refresh_cache(&self) {
        self.refresh_cache_and_status(false);
    }

    /// [`Node::refresh_cache`], and the status file written whatever its
    /// 10 s pace with `now`: at a clean stop, so a stopped node's
    /// `validator status`, which reads that file, has the node's last state.
    fn refresh_cache_and_status(&self, now: bool) {
        let snapshot = crate::api::build_cache(&self.shared);
        let write_status = {
            let mut last = self.status_written.lock().unwrap_or_else(|p| p.into_inner());
            let due = now || last.is_none_or(|t| t.elapsed() >= Duration::from_secs(10));
            if due {
                *last = Some(std::time::Instant::now());
            }
            due
        };
        if write_status {
            if let Ok(json) = serde_json::to_vec_pretty(&snapshot.status) {
                let dir = self.params.data.status_file();
                if let (Some(parent), Some(name)) = (dir.parent(), dir.file_name()) {
                    let _ = crate::store::write_durably(parent, &name.to_string_lossy(), &json);
                }
            }
        }
        *self.shared.cache.write().unwrap_or_else(|p| p.into_inner()) = snapshot;
    }

    /// Runs until `stop` is set: start-up and recovery, then
    /// [`Node::tick`] every `max(50 ms, min(1 s, 30 protocol seconds))`,
    /// with the network's events in between. Jobs run on their own threads;
    /// a job that panics is an AL1 alert and runs again when next due, its
    /// thread lives on (security review M2). A panic in the driver itself is
    /// not caught: it ends the process with a failure, and the service
    /// manager starts it again.
    ///
    /// # Errors
    ///
    /// A part not built yet, or a start-up failure.
    pub fn run(&self, stop: &AtomicBool) -> Result<(), PortError> {
        self.use_threads();
        self.start()?;
        self.spawn_peer_rounds();
        let interval = self.ports.clock.real_duration(30).clamp(Duration::from_millis(50), Duration::from_secs(1));
        let mut result = Ok(());
        // A NODE alert may be held, from before this start: the first pass
        // that works ends it.
        let mut node_alert = true;
        let network = self.shared.network.kind;
        let mut last_notice_day = None;
        while !stop.load(Ordering::SeqCst) {
            let now = self.ports.clock.now();
            let horizon = self.shared.eth_horizon.at(now);
            if let Some(line) = crate::updates::operator_notice(network, horizon, now, &mut last_notice_day) {
                tracing::warn!(horizon_unix = horizon, "{line}");
            }
            match self.tick() {
                Ok(_) if node_alert => {
                    self.shared.lock().alert_ok("NODE", None, None);
                    node_alert = false;
                }
                Ok(_) => {}
                Err(e @ PortError::NotYet(_)) => {
                    result = Err(e);
                    break;
                }
                Err(e) if self.crashed() => {
                    result = Err(e);
                    break;
                }
                Err(e) => {
                    node_alert = true;
                    let mut core = self.shared.lock();
                    core.alert(
                        node_api::types::AlertLevel::AL2,
                        "NODE",
                        None,
                        format!("Part of the validator hit an error and is trying again. ({e})"),
                    );
                }
            }
            if let Some(e) = self.ports.network.next_event(interval) {
                self.push_event(e);
            }
        }
        // A clean stop: the status file once more, with what changed since
        // its last write, up to 10 s before.
        if result.is_ok() {
            self.refresh_cache_and_status(true);
        }
        if self.started.swap(false, Ordering::SeqCst) {
            self.ports.network.shutdown();
        }
        result
    }

    /// The background rounds of [`Node::refresh_peers`], every 10 seconds
    /// until the node is dropped.
    fn spawn_peer_rounds(&self) {
        let weak = Arc::downgrade(&self.shared);
        let spawned = std::thread::Builder::new().name("validator-peers".into()).spawn(move || {
            while let Some(s) = weak.upgrade() {
                crate::members::refresh(&s);
                drop(s);
                std::thread::sleep(Duration::from_secs(10));
            }
        });
        if let Err(e) = spawned {
            tracing::warn!("the round over connected peers could not start: {e}");
        }
    }

    fn use_threads(&self) {
        let mut exec = self.exec.lock().unwrap_or_else(|p| p.into_inner());
        if matches!(&*exec, Exec::Threads { .. }) {
            return;
        }
        let (done_tx, done_rx) = mpsc::channel::<Done<D::Input>>();
        let spawn = |name: &str| {
            let (tx, rx) = mpsc::channel::<Job<D::Input>>();
            let w = self.worker();
            let done = done_tx.clone();
            let _ = std::thread::Builder::new().name(format!("validator-{name}")).spawn(move || {
                while let Ok(job) = rx.recv() {
                    if done.send(run_caught(&w, job)).is_err() {
                        break;
                    }
                }
            });
            tx
        };
        let data = spawn("data");
        let compute = spawn("compute");
        let aux = spawn("aux");
        let history = spawn("history");
        let chain = spawn("chain");
        *exec = Exec::Threads { data, compute, aux, history, chain, done: done_rx };
    }
}

impl<D, C> Drop for Node<D, C>
where
    D: DataSource,
    C: Compute<Input = D::Input>,
{
    fn drop(&mut self) {
        // Dropping the senders ends the worker threads after their job.
        if let Ok(mut e) = self.exec.lock() {
            *e = Exec::Inline(VecDeque::new());
        }
        // The network holds this node's validator, which holds the node's
        // state: stopping it ends that cycle of references.
        if self.started.load(Ordering::SeqCst) {
            self.ports.network.shutdown();
        }
    }
}

/// A node's data source as the chain's Ethereum reading
/// ([`Node::chain_eth_reading`]).
struct PortsReading<D: DataSource, C: Compute<Input = D::Input>>(Arc<Ports<D, C>>);

impl<D, C> chain_node::driver::eth_attest::EthReading for PortsReading<D, C>
where
    D: DataSource + 'static,
    C: Compute<Input = D::Input> + 'static,
{
    fn finalized(&self) -> Option<chain_node::driver::eth_attest::Finalized> {
        source_finalized(&self.0.data)
    }

    fn head(&self, number: u64) -> Option<chain_tx::eth_input::EthHead> {
        source_head(&self.0.data, number)
    }

    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
        source_logs(&self.0.data, from, to, accounts)
    }
}

/// A data source of its own as the chain's Ethereum reading: a devnet's
/// `[devnet.ethereum]` (its own proof-of-stake Ethereum, read by an
/// `EthSource` beside the replay that serves its TDH days), as
/// [`Node::chain_eth_reading`] reads the node's own source.
pub fn eth_reading_of<D: DataSource + 'static>(data: Arc<D>) -> Arc<dyn chain_node::driver::eth_attest::EthReading> {
    Arc::new(SourceReading(data))
}

/// A data source of its own as the prove route's reads, as
/// [`eth_reading_of`] is its reading.
pub fn eth_proofs_of<D: DataSource + 'static>(data: Arc<D>) -> node_api::ports::EthProofReads {
    let (at, window) = (data.clone(), data.clone());
    node_api::ports::EthProofReads {
        proofs: Arc::new(move |ask| data.eth_proof_inputs(ask)),
        finalized: Arc::new(move || at.latest_finalized().ok().map(|(n, _)| n)),
        window: Arc::new(move || window.eth_proof_window()),
    }
}

/// [`eth_reading_of`].
struct SourceReading<D: DataSource>(Arc<D>);

impl<D: DataSource + 'static> chain_node::driver::eth_attest::EthReading for SourceReading<D> {
    fn finalized(&self) -> Option<chain_node::driver::eth_attest::Finalized> {
        source_finalized(&*self.0)
    }

    fn head(&self, number: u64) -> Option<chain_tx::eth_input::EthHead> {
        source_head(&*self.0, number)
    }

    fn logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Option<Vec<chain_tx::eth_lines::Log>> {
        source_logs(&*self.0, from, to, accounts)
    }
}

/// The listed contracts' logs in finalized blocks `from..=to` from a
/// source (rule version 18), each with Ethereum's block-wide `logIndex`;
/// `None` until the source holds the range, and on any failure.
fn source_logs<D: DataSource>(
    d: &D,
    from: u64,
    to: u64,
    accounts: &[[u8; 20]],
) -> Option<Vec<chain_tx::eth_lines::Log>> {
    let logs = d.eth_logs(from, to, accounts).ok().flatten()?;
    logs.into_iter()
        .map(|l| {
            Some(chain_tx::eth_lines::Log {
                account: l.account,
                block_number: l.block_number,
                log_index: u32::try_from(l.log_index).ok()?,
                topics: l.topics,
                data: l.data,
            })
        })
        .collect()
}

/// A source's finalized Ethereum: its chain and class, and the light
/// client's last final block.
fn source_finalized<D: DataSource>(d: &D) -> Option<chain_node::driver::eth_attest::Finalized> {
    let (chain_id, class) = d.eth_chain()?;
    let (number, _) = d.latest_finalized().ok()?;
    Some(chain_node::driver::eth_attest::Finalized { chain_id, class, number })
}

/// A finalized block's head from a source, its header linked to the anchor.
fn source_head<D: DataSource>(d: &D, number: u64) -> Option<chain_tx::eth_input::EthHead> {
    let h = d.eth_head(number).ok().flatten()?;
    Some(chain_tx::eth_input::EthHead {
        number: h.number,
        hash: h.hash,
        state_root: h.state_root,
        receipts_root: h.receipts_root,
        timestamp: h.timestamp,
    })
}

/// [`source_logs`]: a data source's logs as the chain's Ethereum reading
/// takes them (rule version 18), each with Ethereum's block-wide
/// `logIndex`; none while the source can't read the range, when it fails,
/// and for a `logIndex` past 32 bits, so a key signs nothing rather than
/// a root of logs cut short.
#[cfg(test)]
mod source_logs_tests {
    use super::source_logs;
    use crate::testnode::Idle;
    use node_api::ports::{
        AgreedImport, ConfirmError, DataError, DataSource, DataStatus, EthLogRead, HistoryState, Prepared,
    };
    use node_api::{PortError, B32};

    /// [`Idle`], with the logs it reads given, or a failure.
    struct Logs(Result<Option<Vec<EthLogRead>>, ()>);

    impl DataSource for Logs {
        type Input = ();

        fn start(&self) -> Result<(), PortError> {
            Idle.start()
        }
        fn poll(&self, t: u64) -> Result<DataStatus, PortError> {
            Idle.poll(t)
        }
        fn cycle_input(&self, c: u32) -> Result<Prepared<()>, DataError> {
            Idle.cycle_input(c)
        }
        fn block_is_canonical(&self, n: u64, h: &B32) -> Result<bool, PortError> {
            Idle.block_is_canonical(n, h)
        }
        fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
            Idle.latest_finalized()
        }
        fn history_state(&self) -> HistoryState {
            Idle.history_state()
        }
        fn import_agreed(&self, a: AgreedImport) -> Result<(), PortError> {
            Idle.import_agreed(a)
        }
        fn confirm_agreed(&self, c: u32, h: &B32) -> Result<(), ConfirmError> {
            Idle.confirm_agreed(c, h)
        }
        fn status(&self) -> DataStatus {
            Idle.status()
        }
        fn eth_logs(&self, _: u64, _: u64, _: &[[u8; 20]]) -> Result<Option<Vec<EthLogRead>>, PortError> {
            self.0.clone().map_err(|()| PortError::Unavailable("the test's source fails".into()))
        }
    }

    fn read(block_number: u64, log_index: u64) -> EthLogRead {
        EthLogRead { account: [6; 20], block_number, log_index, topics: vec![[7; 32]], data: vec![1, 2] }
    }

    #[test]
    fn a_sources_logs_reach_the_reading_whole_or_not_at_all() {
        let lines = [[6; 20]];
        let got = source_logs(&Logs(Ok(Some(vec![read(10, 0), read(11, 3)]))), 10, 11, &lines).unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!((got[1].account, got[1].block_number, got[1].log_index), ([6; 20], 11, 3));
        assert_eq!((got[1].topics.clone(), got[1].data.clone()), (vec![[7; 32]], vec![1, 2]));
        // The range not held yet, a failing source, or none that reads
        // logs: none.
        assert_eq!(source_logs(&Logs(Ok(None)), 10, 11, &lines), None);
        assert_eq!(source_logs(&Logs(Err(())), 10, 11, &lines), None);
        assert_eq!(source_logs(&Idle, 10, 11, &lines), None);
        // A logIndex past 32 bits: none, never the range without that log.
        let past = read(11, u64::from(u32::MAX) + 1);
        assert_eq!(source_logs(&Logs(Ok(Some(vec![read(10, 0), past]))), 10, 11, &lines), None);
        let last = read(11, u64::from(u32::MAX));
        assert_eq!(source_logs(&Logs(Ok(Some(vec![last]))), 10, 11, &lines).unwrap()[0].log_index, u32::MAX);
    }
}
