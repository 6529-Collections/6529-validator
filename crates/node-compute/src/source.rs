//! [`EthSource`]: Ethereum through the eth crate's checked reads (D118,
//! P53 §11), as the node's `DataSource`.
//!
//! - **Anchor.** The node's own light client, from the state it saved last
//!   time (its own result), else from the configured checkpoint (confirmed
//!   by two beacon servers), else from the release's checkpoint
//!   (`node_api::release`, confirmed by one), to the latest finalized
//!   execution block. A root a beacon server supplied is never confirmed
//!   by that server (security review M1). Every beacon server's head slot
//!   feeds the clock as a reference.
//! - **History**, by `[ethereum.history] mode`:
//!   - `full`: every block from A_N's deployment checked (era1 files for the
//!     pre-merge range when `era1_dir` is set, otherwise the servers, which
//!     must keep receipts from genesis: an own archive node), then each new
//!     block as it finalizes. The input is `eth::CanonicalInput<FullCheck>`:
//!     signable.
//!   - `unchecked`: `eth_getLogs` history on trust up to about two days
//!     below the anchor, then every new block checked. The input is
//!     `UncheckedHistory`: computed and reported, never signed.
//!   - `network` (D130): the node hands over the network's agreement on a
//!     recent STRONG cycle M with a history bundle ([`DataSource::import_agreed`]);
//!     the bundle's leaves must hash to the agreed `historyRoot` and count
//!     through the certificate's B_M, and it starts the store. Every block
//!     after B_M is checked here. Cycle M itself comes back from the bundle
//!     alone (`CycleData::AgreedBundle`, never signed) so the node can
//!     reproduce the agreed root; [`DataSource::confirm_agreed`] records the
//!     agreement in the store when the roots are equal, and from then on
//!     the cycles after M are `CycleData::NetworkAgreed`: signable. A root
//!     that differs drops the bundle and the store.
//! - **Floors** at B_N from the own node (recent state) or the archive
//!   servers, proven against stateRoot(B_N), kept in the store.
//! - **Serving the history** (D130, [`DataSource::history_page`]): a node
//!   that holds its history (in any mode, a store seeded from another's
//!   files included) serves `sync/history` pages of it to joining nodes,
//!   from its own store ([`crate::served`]): every stored log through the
//!   boundary of a cycle whose leaves count and hash to the `historyRoot`
//!   asked for. The pages are built once per history (one read of the
//!   store, under its lock for about as long as a cycle's input takes) and
//!   kept while joiners ask for them. A node still checking its history, or
//!   waiting for the network's, refuses at once; so does one whose history
//!   is another.
//! - **Class** (P53 §11.1): OWN_NODE only when `[ethereum.own_node]` is
//!   configured, its consensus client says the light client's finalized
//!   block is canonical and finalized and that it is synced, and its
//!   execution client is synced and holds the anchor's block; VERIFIED
//!   otherwise. Set by what was checked, never by configuration alone.
//!
//! Calls go through the transport the node passes in (direct or Tor,
//! node-outbound's route policy).

use crate::served::{self, HeldCutoff, HistoryServer};
use crate::sm::{history, light, poll};
use crate::CycleData;
use eth::anchor::{now_unix, AnchorState, LightClientAnchor};
use eth::beacon::{BeaconClient, BeaconEndpoint};
use eth::canonical::{prepare_checked, prepare_network_agreed, prepare_proof_anchored, prepare_unchecked};
use eth::contracts::{address_set, HISTORY_START};
use eth::cutoff::cutoff_from_store;
use eth::era1::{PreMergeAccumulator, MERGE_BLOCK};
use eth::rpc::EndpointHealth;
use eth::store::Boundary;
use eth::{
    BeaconNetwork, CheckpointConfig, Endpoint, FinalizedAnchor, Progress, RetryPolicy, RpcClient, ScanConfig, Scanner,
};
use eth::{MemorySink, SegmentSink, Store};
use ethverify::{Schedule, B256};
use keys::digests::SourceClass;
use node_api::config::{HistoryChoice, OwnNodeSection, ServerSpec};
use node_api::ports::{
    take_reads, AgreedImport, ConfirmError, DataError, DataSource, DataStatus, HistoryState, Prepared, ServerStatus,
};
use node_api::types::{Cutoff, HistoryKind, SourceEvidence, WaitReason};
use node_api::{Clock, DataDir, PortError, Validated, B32};
use protocol::messages::{History, NotSignedReason};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, Instant};

/// Mainnet's beacon genesis time: slot `s` starts at `genesis + 12 s`.
pub const MAINNET_BEACON_GENESIS: u64 = 1_606_824_023;

/// Blocks below the anchor that the unchecked development mode leaves to
/// the checked scan, so that the cutoffs of the last two days are linked.
pub const UNCHECKED_MARGIN: u64 = 16_000;

/// The deepest refBlock [`EthSource::block_is_canonical`] links to the
/// anchor (about a week of blocks).
pub const CANONICAL_LINK_MAX: u64 = 50_000;

/// A link of more headers than this waits its turn: one at a time, and a
/// check that finds another running answers "busy" (security review M7).
pub const CANONICAL_LINK_SHALLOW: u64 = 1_024;

/// The reads at once of a deep link while a long check of the history's
/// blocks runs (the check during the download, or a store's scan that
/// counts its blocks): it gives way to them. A joiner's first grant checks link tens of thousands of
/// headers; through Tor, at the scan's 16 reads at once, one such link
/// slowed the check's segments from about 20 s to 60-110 s each.
pub const CANONICAL_LINK_WORKERS_BUSY: usize = 2;

// The light client accepts updates signed as far ahead of this machine's
// clock as the clock rule lets a node be off and still sign (B65): a
// clock within the rule never stalls the anchor.
const _: () = assert!(eth::anchor::CLOCK_TOLERANCE_SECS as i64 == node_api::clock::CLOCK_MAX_OFFSET_SECS);

/// What [`EthSource`] is built from.
#[derive(Clone)]
pub struct EthParams {
    /// The validated configuration: servers, own node, history mode.
    pub config: Validated,
    /// The data directory (`eth/`).
    pub data: DataDir,
    /// Protocol time, fed with references from the beacon servers.
    pub clock: Arc<dyn Clock>,
    /// The carrier for every call: direct or Tor, per server
    /// (node-outbound's `OutboundTransport`).
    pub transport: Arc<dyn eth::Transport>,
}

struct Clients {
    rpc: RpcClient,
    /// The prove routes' client ([`DataSource::eth_proof_inputs`]): the
    /// execution servers of `rpc`, with rests and rate turns of its own,
    /// and a server's JSON-RPC error reply an answer
    /// ([`RpcClient::with_rpc_errors_as_answers`]): what anyone asks can't
    /// make a server rest for the node's own reads, nor wait on their turns.
    /// Its turns add to `rpc`'s at a server, so a provider's shared limit
    /// sees both: the node's budget for others (`[chain.eth_prove]
    /// api_reads_per_minute`, 300 a minute by default, at most 5 a second
    /// over every server) keeps API mode's share small, and the holder's
    /// own page asks rarely.
    prove: RpcClient,
    archive: RpcClient,
    logs: Option<RpcClient>,
    beacon: BeaconClient,
    /// Endpoint 0 of `rpc`, `archive` and `beacon` is the own node.
    own: bool,
    /// Every server, for the status.
    servers: Vec<ServerRow>,
}

/// How often the data source logs what its Ethereum servers sent.
const BYTES_LINE_EVERY: Duration = Duration::from_secs(3600);

/// What the JSON-RPC clients of a [`Clients`] have received so far: per
/// method, the calls answered and the bytes of their answers after
/// decompression (`eth::rpc::RpcStats`, the counts
/// `RpcClient::method_bytes` reads), counted only for answers read in full
/// as JSON; the HTTP requests sent, the retry rounds, and the requests or
/// checks that failed, on any server (`RpcClient::share`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Received {
    requests: u64,
    retries: u64,
    failed: u64,
    methods: BTreeMap<String, (u64, u64)>,
}

impl Received {
    fn of(c: &Clients) -> Received {
        let mut r = Received::default();
        for client in [Some(&c.rpc), Some(&c.archive), c.logs.as_ref()].into_iter().flatten() {
            let s = client.stats();
            r.requests = r.requests.saturating_add(s.requests);
            r.retries = r.retries.saturating_add(s.retries);
            for ep in 0..client.len() {
                r.failed = r.failed.saturating_add(client.share(ep).failures);
            }
            for (m, (calls, bytes)) in s.per_method {
                let e = r.methods.entry(m).or_default();
                *e = (e.0.saturating_add(calls), e.1.saturating_add(bytes));
            }
        }
        r
    }
}

/// `1 KB` below a megabyte, `12.3 MB` below a gigabyte, else `4.56 GB`,
/// each as it rounds (999,500 bytes is `1.0 MB`, never `1000 KB`).
fn data_size(b: u64) -> String {
    if b < 999_500 {
        format!("{} KB", b.div_ceil(1000))
    } else if b < 999_950_000 {
        format!("{:.1} MB", b as f64 / 1e6)
    } else {
        format!("{:.2} GB", b as f64 / 1e9)
    }
}

/// The line: what Ethereum's RPC servers sent between `before` and `now`
/// (`span`: "the last hour"), by method, the most bytes first, then the
/// requests, retry rounds and reads that failed on a server, and the total
/// since this run started; `None` when nothing was asked meanwhile. A node
/// on a metered or VPN connection can tell from it which reads use the
/// data (a tester saw 150 GB in a few days, where 2-3 GB a day is normal).
/// Only answers read in full as JSON are in the bytes, a JSON-RPC error
/// among them: a transport failure, an HTTP error status, an answer too
/// large or not JSON are not. The beacon servers' answers are not in it.
fn bytes_line(before: &Received, now: &Received, span: &str) -> Option<String> {
    let requests = now.requests.saturating_sub(before.requests);
    if requests == 0 {
        return None;
    }
    let retries = now.retries.saturating_sub(before.retries);
    let failed = now.failed.saturating_sub(before.failed);
    let mut by: Vec<(&str, u64, u64)> = now
        .methods
        .iter()
        .map(|(m, &(calls, bytes))| {
            let (c0, b0) = before.methods.get(m).copied().unwrap_or_default();
            (m.as_str(), calls.saturating_sub(c0), bytes.saturating_sub(b0))
        })
        .filter(|&(_, calls, bytes)| calls > 0 || bytes > 0)
        .collect();
    by.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(b.0)));
    let count = |n: u64, one: &str, many: &str| if n == 1 { format!("1 {one}") } else { format!("{n} {many}") };
    let calls = |n: u64| count(n, "call", "calls");
    let hour: u64 = by.iter().map(|x| x.2).sum();
    let all: u64 = now.methods.values().map(|x| x.1).sum();
    let methods = if by.is_empty() {
        "none".to_string()
    } else {
        by.iter()
            .map(|&(m, n, bytes)| {
                let m = if m == "(mixed)" { "mixed batches" } else { m };
                format!("{m} {} in {}", data_size(bytes), calls(n))
            })
            .collect::<Vec<_>>()
            .join(", ")
    };
    Some(format!(
        "Ethereum RPC in {span}: {} of JSON in answers read in full (after decompression); by method: {methods}; \
         {}, {}, {} failed on a server; {} since this run started",
        data_size(hour),
        count(requests, "request", "requests"),
        count(retries, "retry round", "retry rounds"),
        count(failed, "read", "reads"),
        data_size(all)
    ))
}

/// The first line comes this long after the clients are built, so a run
/// that restarts within the hour (a crash, a restart, an update) still
/// says what it fetched; then one every [`BYTES_LINE_EVERY`].
const BYTES_FIRST_LINE: Duration = Duration::from_secs(10 * 60);

/// Logs [`bytes_line`] while `clients` are in use: after
/// [`BYTES_FIRST_LINE`], then every [`BYTES_LINE_EVERY`]. The thread ends
/// within 10 s of their last owner letting go.
fn log_bytes_hourly(clients: std::sync::Weak<Clients>) {
    let spawned = std::thread::Builder::new().name("eth-bytes".into()).spawn(move || {
        let mut before = Received::default();
        let mut since = std::time::Instant::now();
        let mut first = true;
        loop {
            std::thread::sleep(Duration::from_secs(10));
            let Some(c) = clients.upgrade() else { return };
            if since.elapsed() < if first { BYTES_FIRST_LINE } else { BYTES_LINE_EVERY } {
                continue;
            }
            let now = Received::of(&c);
            drop(c);
            let span = if first { "the first 10 minutes" } else { "the last hour" };
            if let Some(line) = bytes_line(&before, &now, span) {
                tracing::info!("{line}");
            }
            before = now;
            since = std::time::Instant::now();
            first = false;
        }
    });
    if let Err(e) = spawned {
        tracing::warn!("the bytes Ethereum servers send are not logged in this run: {e}");
    }
}

/// A server as the status lists it.
struct ServerRow {
    name: String,
    role: &'static str,
    host: String,
    /// It may hold an access key: never logged.
    url: String,
}

impl ServerRow {
    fn new(name: &str, role: &'static str, spec: &ServerSpec) -> Self {
        ServerRow { name: name.to_string(), role, host: spec.host(), url: spec.url.clone() }
    }
}

impl Clients {
    /// What the client of `role` knows of the server `name`.
    fn health(&self, name: &str, role: &str) -> EndpointHealth {
        let rpc = |c: &RpcClient| (0..c.len()).find(|&i| c.endpoint(i).name == name).map(|i| c.health(i));
        let found = match role {
            "execution" | "own-execution" => rpc(&self.rpc),
            "archive" => rpc(&self.archive),
            "beacon" | "own-beacon" => {
                (0..self.beacon.len()).find(|&i| self.beacon.endpoint(i).name == name).map(|i| self.beacon.health(i))
            }
            _ => None,
        };
        found.unwrap_or_default()
    }
}

/// How long [`DataSource::close`] waits for a poll under way to give the
/// store back: a poll's scan of the blocks since the last one takes
/// seconds.
const CLOSE_WAIT: Duration = Duration::from_secs(60);

/// A closed source's answer ([`DataSource::close`]).
const CLOSED: &str = "this run of the data source is over";

/// An era1 step's error, with how to go on: the check stays on the files
/// until the folder holds what it needs, or `era1_dir` goes. The store's
/// own errors are the store's.
fn era1_failed(e: eth::Error) -> PortError {
    let how = |m: String| {
        format!(
            "{m}. Add or replace that era1 file, or remove [ethereum.history] era1_dir to read these blocks \
             from Ethereum's servers"
        )
    };
    match port(e) {
        PortError::Invalid(m) => PortError::Invalid(how(m)),
        PortError::Unavailable(m) => PortError::Unavailable(how(m)),
        other => other,
    }
}

/// The blocks checked once an era1 file's `report` is in: `done` goes on
/// from file to file, never back to the file's own count.
fn count_on(done: &mut u64, report: &eth::ScanReport) -> u64 {
    *done += report.stats.blocks;
    *done
}

/// What a full check reads from era1 files next.
#[derive(Debug, PartialEq, Eq)]
struct Era1Step {
    /// The block after the last commit.
    from: u64,
    /// The last block before the merge.
    to: u64,
    /// The blocks already checked, where the count goes on from.
    done: u64,
}

/// The blocks a full check reads from era1 files: those before the merge
/// from the block after the last commit, while any are left. A check cut
/// short goes on from there at the next poll, as a scan does.
fn era1_step(last_commit_to: Option<u64>) -> Option<Era1Step> {
    let from = last_commit_to.map_or(HISTORY_START, |to| to + 1);
    (from < MERGE_BLOCK).then_some(Era1Step { from, to: MERGE_BLOCK - 1, done: from - HISTORY_START })
}

/// Writes `text` to `path` whole (a temporary file renamed over it):
/// whether it landed.
fn write_whole(path: &std::path::Path, text: &str) -> bool {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text).is_ok() && std::fs::rename(&tmp, path).is_ok()
}

/// A server's state on the status page (`node_api::status::SERVER_*`), from
/// what its client knows: a timeout or a long `Retry-After` is slow, an
/// HTTP 403 through Tor is a refusal of Tor (a server can answer that to
/// Tor's exits only), any other failure of a request or a check is
/// failing.
pub fn server_state(h: &EndpointHealth, via_tor: bool) -> &'static str {
    use node_api::status::{SERVER_FAILING, SERVER_NOT_ASKED, SERVER_OK, SERVER_SLOW, SERVER_TOR_REFUSED};
    if h.cooling {
        return SERVER_SLOW;
    }
    match h.last_error.as_deref().map(str::to_ascii_lowercase) {
        Some(m)
            if ["timed out", "timeout", "http 429", "rate limit", "too many requests"]
                .iter()
                .any(|x| m.contains(x)) =>
        {
            SERVER_SLOW
        }
        Some(m) if via_tor && (m.contains("http 403") || m.contains("forbidden")) => SERVER_TOR_REFUSED,
        Some(_) => SERVER_FAILING,
        None if h.failures > 0 => SERVER_FAILING,
        None if h.asked => SERVER_OK,
        None => SERVER_NOT_ASKED,
    }
}

/// The own node's cross-check (P53 §11.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnNodeCheck {
    /// Every condition held.
    pub ok: bool,
    /// `reth/2.7.0+lighthouse/8.2.3`, from the clients' own version answers.
    pub source_text: String,
    /// What failed, when one did.
    pub note: Option<String>,
    /// The anchor it was checked at.
    pub anchor: u64,
}

struct View {
    /// The light client's last final block, for the source's own reads (the
    /// status shows [`poll`]'s record of it).
    anchor: Option<FinalizedAnchor>,
    /// Protocol time at which this node first saw B_N + 1 of each day final,
    /// as the clock vouched for it then ([`node_api::Clock::stamp_now`]).
    finalized_at: BTreeMap<u64, u64>,
    /// The days whose stamp the clock vouched for when it was taken. Any
    /// other is raw, the clock's own reading, and the node corrects it at
    /// the input.
    finality_vouched: BTreeSet<u64>,
    /// Every header hash linked to the anchor so far, within
    /// [`CANONICAL_LINK_MAX`] of it: a later check below a linked block
    /// links only the gap to the nearest one above it (M7).
    canonical: BTreeMap<u64, B256>,
    /// [`DataSource::scan_progress`]: the scan under way, blocks done and
    /// blocks to do from [`HISTORY_START`] ([`scan_counted`]).
    scan: Option<(u64, u64)>,
    /// [`DataSource::scan_headers`]: while that scan links headers, the
    /// headers linked and the headers to link (B101).
    headers: Option<(u64, u64)>,
}

/// Ethereum through checked reads.
pub struct EthSource {
    params: EthParams,
    clients: Mutex<Option<Arc<Clients>>>,
    /// Whether the servers prove state at the finalized block
    /// ([`DataSource::eth_proof_window`]).
    proof_window: Arc<Mutex<WindowProbe>>,
    store: Mutex<Option<Store>>,
    light: Mutex<Option<LightClientAnchor>>,
    view: RwLock<View>,
    /// Held while a deep link (more than [`CANONICAL_LINK_SHALLOW`] headers)
    /// runs.
    deep_link: Mutex<()>,
    /// The checkpoint a node without one of its own starts from.
    release_checkpoint: Option<node_api::release::ReleaseCheckpoint>,
    /// The signed release list's checkpoint, when the list held carries
    /// one (B8; `beacon_checkpoint` in docs/releases-feed.md): the root and
    /// its slot.
    list_checkpoint: Option<ListCheckpoint>,
    /// The history a D130 agreement must extend (security review H7).
    history_pin: Option<node_api::release::HistoryPin>,
    /// `sync/history`'s pages of the histories last asked for.
    served: HistoryServer,
    /// The light client's life in this run ([`light`]): its rounds over the
    /// beacon servers, tried in `poll` (B118), and following finality.
    light_sm: Arc<LightShell>,
    /// What the polls found and whether the store is open ([`poll`]).
    poll_sm: PollShell,
    /// What the store holds, for [`history::derive`].
    facts: Mutex<Facts>,
    /// A scan of the store runs now (a deep link then gives way to it).
    scanning: AtomicBool,
    /// A scan reached the final block in this run.
    caught_up: AtomicBool,
    /// [`DataSource::close`]: the store let go, never opened again.
    closed: AtomicBool,
    /// The blocks after the history the node is taking from peers, checked
    /// meanwhile (rc.8 join speed; [`EthSource::prescan`]), committed to
    /// the store once the history is in it ([`EthSource::merge_prescan`]).
    /// Taken by the polls alone: a check holds it for minutes.
    prescan: Mutex<Prescan>,
    /// The last block of the history on its way, as the node last named it
    /// ([`DataSource::history_coming`]). Apart from `prescan`, so the
    /// join's thread never waits on a check under way.
    coming: Mutex<Option<u64>>,
    /// Each day's consolidation source (P26 §6.0); none: the events up to
    /// B_N on every day.
    consolidations: Option<Arc<dyn node_api::ports::Consolidations>>,
    /// The Ethereum it reads: the beacon chain its light client follows and
    /// the execution chain id ([`eth_network`]; mainnet but on a devnet
    /// with `[devnet.ethereum]`), with this release's fallback horizon:
    /// `EthSource::beacon` gives mainnet's forks up to the horizon in force.
    network: BeaconNetwork,
    chain_id: u64,
    /// The Ethereum fork horizon in force ([`EthSource::with_eth_horizon`]):
    /// the scan's and, on mainnet, the light client's.
    eth_horizon: node_api::EthHorizon,
    /// The execution servers' `eth_chainId`, once one answered: the reading
    /// ([`DataSource::eth_chain`]) is given only when it is `chain_id`.
    chain_seen: Mutex<Option<u64>>,
    /// Reads finalized Ethereum and nothing else ([`EthSource::reading_only`]).
    reading_only: bool,
    /// Each beacon server's highest head slot counted for the clock
    /// ([`EthSource::feed_clock`]).
    heads_seen: Mutex<BTreeMap<String, u64>>,
    /// Rule version 18: the last range of listed contracts' logs read
    /// ([`DataSource::eth_logs`]): finalized blocks never change, so a
    /// key's next pass and the proposer read it again for free.
    logs_read: Mutex<Option<LogsRead>>,
}

/// What a poll says once the fork horizon in force has passed: by time, or
/// because a rule moved it earlier than the light client's finalized
/// block. The poll stops there: the light client takes nothing more, and
/// the store's scan, which a poll runs after the sync, reads nothing more
/// either.
pub const PAST_HORIZON_WORDS: &str =
    "the Ethereum fork horizon in force has passed, so the light client reads no further";

/// Past the horizon, how many slots below the highest head a beacon server
/// gave a later head of its can be and still count for the clock: a
/// reorg's ([`EthSource::feed_clock`]).
const HEAD_REORG_SLOTS: u64 = 2;

/// What a poll says when the fork horizon in force moved: the light client
/// starts again, at the next poll, on the forks it now reads by.
pub const HORIZON_MOVED_WORDS: &str =
    "the Ethereum fork horizon in force moved, so the light client starts again on its forks";

/// [`PAST_HORIZON_WORDS`], with the light client's finalized beacon slot.
fn past_horizon(slot: u64) -> PortError {
    PortError::Unavailable(format!("{PAST_HORIZON_WORDS} (its finalized beacon slot is {slot})"))
}

/// Whether beacon slot `slot` comes before `net`'s horizon: its epoch is
/// before the first an unknown fork may start in.
fn before_horizon(slot: u64, net: &BeaconNetwork) -> bool {
    slot / lightclient::config::SLOTS_PER_EPOCH < net.forks.unknown_fork_epoch()
}

/// What a light client on `on`, its finalized block at beacon slot
/// `finalized`, does when the horizon in force gives `net`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HorizonStep {
    /// The same forks: it goes on.
    Keep,
    /// Moved, its finalized block before the new horizon: it starts again
    /// on `net` from that block.
    Restart,
    /// Moved earlier than its finalized block: it keeps the block and
    /// takes no update again until a later horizon is in force.
    Past,
}

fn horizon_step(on: &BeaconNetwork, finalized: u64, net: &BeaconNetwork) -> HorizonStep {
    if on == net {
        HorizonStep::Keep
    } else if before_horizon(finalized, net) {
        HorizonStep::Restart
    } else {
        HorizonStep::Past
    }
}

/// One range of logs [`EthSource`] read: `(from, to, accounts)` and the logs.
type LogsRead = ((u64, u64, Vec<[u8; 20]>), Vec<node_api::ports::EthLogRead>);

/// The Ethereum a configuration reads: mainnet (chain id 1), or a devnet's
/// own with `[devnet.ethereum]` on a devnet's network. `None` when that
/// section's values don't check (`Config::validate` refuses them first).
pub fn eth_network(config: &node_api::config::Config) -> Option<(BeaconNetwork, u64)> {
    let devnet = (config.network == node_api::config::NetworkChoice::Devnet)
        .then(|| config.devnet.as_ref().and_then(|d| d.ethereum.as_ref()))
        .flatten();
    let Some(e) = devnet else {
        return Some((BeaconNetwork::mainnet(), 1));
    };
    let v = e.values().ok()?;
    let net = BeaconNetwork::devnet(
        v.genesis_time,
        v.seconds_per_slot,
        v.genesis_validators_root,
        v.fork_versions,
        v.fork_epochs,
        v.unknown_fork_epoch,
    )
    .ok()?;
    Some((net, v.chain_id))
}

/// The blocks after a history on its way ([`DataSource::history_coming`]).
#[derive(Default)]
struct Prescan {
    /// The history's last block they follow.
    after: Option<u64>,
    /// The blocks checked from `after + 1`.
    sink: MemorySink,
}

/// The pauses between rounds over the beacon servers while none starts the
/// light client: 30 s, 1 min, 2 min, then 5 min each time (B118).
pub const LIGHT_RETRY_PAUSES: [Duration; 4] = [
    Duration::from_secs(light::PAUSES_SECS[0]),
    Duration::from_secs(light::PAUSES_SECS[1]),
    Duration::from_secs(light::PAUSES_SECS[2]),
    Duration::from_secs(light::PAUSES_SECS[3]),
];

/// The pause after `rounds` rounds that failed ([`LIGHT_RETRY_PAUSES`]).
pub fn light_retry_pause(rounds: u32) -> Duration {
    Duration::from_secs(light::pause(&light::Cfg::new(0), rounds))
}

/// The shell of [`poll`]: the machine under its own lock, held for one step
/// or one view; the step's line is logged after it is let go.
struct PollShell {
    machine: Mutex<poll::Poll>,
}

impl PollShell {
    fn new() -> Self {
        PollShell { machine: Mutex::new(poll::Poll::start()) }
    }

    /// One step at protocol time `now`; the effects come back.
    fn step(&self, e: poll::Event, now: u64) -> Vec<poll::Effect> {
        let (from, to, fx) = {
            let mut m = self.machine.lock().unwrap_or_else(PoisonError::into_inner);
            let from = m.clone();
            let (to, fx) = poll::step(from.clone(), e.clone(), now);
            *m = to.clone();
            (from, to, fx)
        };
        node_api::sm::transition(poll::MACHINE, 1, now, &from, &e, &to, &fx);
        for f in &fx {
            if let poll::Effect::Illegal { from, event } = f {
                node_api::sm::illegal(poll::MACHINE, from, event);
            }
        }
        fx
    }

    fn view(&self) -> poll::PollView {
        poll::view(&self.machine.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// The own node's last check, which a vote's class and source text
    /// come from.
    fn own_node(&self) -> Option<poll::OwnNode> {
        self.machine.lock().unwrap_or_else(PoisonError::into_inner).own_node.clone()
    }
}

/// What the store holds, kept in memory and written whenever the store
/// changes: [`history::derive`] works the history out from it at every read.
#[derive(Default)]
struct Facts {
    /// The store's last committed block.
    through: Option<u64>,
    /// It holds a confirmed agreement.
    confirmed: bool,
    /// The agreement imported and not yet reproduced
    /// (`agreement-pending.json`).
    pending: Option<eth::Agreement>,
    /// A full or unchecked scan reached a finalized block once
    /// (`history-held.json`).
    full_done: bool,
}

/// The shell of [`light`]: the machine under its own lock, and this
/// process's monotonic seconds for its pauses, so a clock set back never
/// holds a round back. Its lock is held for one step or one view only:
/// effects run, and the step's line is logged, after it is released.
struct LightShell {
    machine: Mutex<light::Light>,
    born: std::time::Instant,
    /// The beacon servers a round can ask, once the clients are built.
    servers: std::sync::atomic::AtomicU32,
}

impl LightShell {
    fn new() -> Self {
        LightShell {
            machine: Mutex::new(light::Light::NotStarted),
            born: std::time::Instant::now(),
            servers: std::sync::atomic::AtomicU32::new(0),
        }
    }

    fn cfg(&self) -> light::Cfg {
        light::Cfg::new(self.servers.load(Relaxed))
    }

    fn now(&self) -> u64 {
        self.born.elapsed().as_secs()
    }

    /// One step, logged; a move with no row is reported. The state it left
    /// and the effects come back for the caller to perform.
    fn step(&self, e: light::Event) -> (light::Light, Vec<light::Effect>) {
        let (now, cfg) = (self.now(), self.cfg());
        let (from, to, fx) = {
            let mut m = self.machine.lock().unwrap_or_else(PoisonError::into_inner);
            let from = m.clone();
            let (to, fx) = light::step(&cfg, from.clone(), e.clone(), now);
            *m = to.clone();
            (from, to, fx)
        };
        node_api::sm::transition(light::MACHINE, 1, now, &from, &e, &to, &fx);
        for f in &fx {
            if let light::Effect::Illegal { from, event } = f {
                node_api::sm::illegal(light::MACHINE, from, event);
            }
        }
        (to, fx)
    }

    fn view(&self) -> light::LightView {
        let m = self.machine.lock().unwrap_or_else(PoisonError::into_inner);
        light::view(&self.cfg(), &m, self.now())
    }
}

/// Why a poll failed, and where.
struct Failed {
    stage: poll::Stage,
    err: PortError,
}

/// Why a round over the beacon servers ended without a start.
#[derive(Debug)]
struct RoundFail {
    /// The checkpoint no longer starts the light client.
    too_old: bool,
    err: PortError,
}

impl RoundFail {
    fn of(err: PortError) -> Self {
        RoundFail { too_old: false, err }
    }
}

/// A port error's own words, without the kind's prefix: a confirm refusal
/// carries them, and its `PortError` adds the prefix once.
fn port_words(e: PortError) -> String {
    match e {
        PortError::NotYet(m) => m.to_string(),
        PortError::Unavailable(m) | PortError::Io(m) | PortError::Invalid(m) | PortError::Refused(m) => m,
    }
}

/// Whether `e` is the light client's store past its weak-subjectivity
/// period: it must start again from a trusted root.
fn expired(e: &eth::Error) -> bool {
    matches!(e, eth::Error::LightClient { error: lightclient::Error::WeakSubjectivityExpired { .. }, .. })
}

/// The words of a light client that must start again after its own state
/// expired, in a build that carries no checkpoint and was given none.
const RENEW_WITHOUT_CHECKPOINT: &str = "the light client's own state is too old to follow Ethereum, and this build \
     carries no checkpoint to start it again: if this computer's date is right, update the validator";

fn port(e: eth::Error) -> PortError {
    match e {
        eth::Error::Store(m) => PortError::Io(m),
        eth::Error::InputInvalid(m) | eth::Error::Config(m) => PortError::Invalid(m),
        other => PortError::Unavailable(other.to_string()),
    }
}

/// What an execution server's error says when it no longer keeps a block's
/// state (a pruning node's `eth_getProof` or `eth_getCode` at an old
/// block), in lower case: geth's "missing trie node" and "historical state
/// ... is not available", erigon's and reth's "pruned", and reth's proof
/// window (`--rpc.eth-proof-window`, its ExceedsMaxProofWindow). A bare
/// "not available" counts only beside "state" ([`state_pruned`]): geth's
/// method-not-found and a busy provider say it too.
const STATE_PRUNED: [&str; 4] =
    ["missing trie node", "historical state", "pruned", "distance to target block exceeds maximum proof window"];

/// JSON-RPC's method-not-found: a server without the method, which took no
/// call, whatever its words.
const METHOD_NOT_FOUND: i64 = -32601;

/// How often the source asks again whether its servers prove state at the
/// finalized block ([`DataSource::eth_proof_window`]), and sooner while no
/// server answered.
const PROOF_WINDOW_EVERY: Duration = Duration::from_secs(3600);
const PROOF_WINDOW_RETRY: Duration = Duration::from_secs(300);

/// The last answer to [`probe_proof_window`], when it came, and whether
/// one is being asked.
#[derive(Default)]
struct WindowProbe {
    window: node_api::ports::ProofWindow,
    asked: Option<Instant>,
    asking: bool,
}

/// One `eth_getProof` of the zero address with no slot at `block`, through
/// the prove routes' client: `Some(true)` for an answer, `Some(false)` for a
/// refusal for pruned state ([`state_pruned`]: reth past its
/// `--rpc.eth-proof-window`, -32602 or 4444, geth's "missing trie node"),
/// `None` for anything else (no server reached, the method missing).
fn proves_at(rpc: &RpcClient, block: u64) -> Option<bool> {
    let zero = "0x0000000000000000000000000000000000000000";
    match rpc.call("eth_getProof", serde_json::json!([zero, [], format!("0x{block:x}")])) {
        Ok(_) => Some(true),
        Err(e) if state_pruned(&e) => Some(false),
        Err(_) => None,
    }
}

/// Whether the servers prove state across the blocks the prove routes
/// offer, `oldest` (`stateOldest`) to `finalized`: asked at `oldest`, which
/// proving means the whole range does (`Covers`); refused there, asked at
/// `finalized`, which tells `Partial` (the newer part proves) from `Short`
/// (nothing does). An answer that isn't one of those is `Unknown`.
fn probe_proof_window(rpc: &RpcClient, finalized: u64, oldest: u64) -> node_api::ports::ProofWindow {
    use node_api::ports::ProofWindow;
    match proves_at(rpc, oldest) {
        Some(true) => ProofWindow::Covers,
        None => ProofWindow::Unknown,
        Some(false) if oldest == finalized => ProofWindow::Short,
        Some(false) => match proves_at(rpc, finalized) {
            Some(true) => ProofWindow::Partial,
            Some(false) => ProofWindow::Short,
            None => ProofWindow::Unknown,
        },
    }
}

/// Resets a probe's `asking` when its thread ends, a panic's unwind
/// included, so a later probe can run.
struct AskingDone(Arc<Mutex<WindowProbe>>);

impl Drop for AskingDone {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(PoisonError::into_inner).asking = false;
    }
}

/// Whether `e`, a state read no server answered, says the servers no longer
/// keep that block's state: every server that took the call returned an
/// error naming pruned state ([`STATE_PRUNED`], or "not available" beside
/// "state"), and one did at least. A server without the method (-32601)
/// took none. A timeout, a refused connection, a bad answer or a busy
/// server leaves it UNAVAILABLE, as another try may reach a server that
/// keeps it.
fn state_pruned(e: &eth::Error) -> bool {
    let said = |m: &str| {
        let m = m.to_ascii_lowercase();
        STATE_PRUNED.iter().any(|k| m.contains(k)) || (m.contains("not available") && m.contains("state"))
    };
    // An attempt as `eth::Error`'s Display writes a server's error reply:
    // "<server>: <method> returned error <code>: <message>".
    let reply = |a: &str| -> Option<(Option<i64>, String)> {
        let (_, rest) = a.split_once(" returned error ")?;
        let (code, message) = rest.split_once(": ").unwrap_or((rest, ""));
        Some((code.trim().parse().ok(), message.to_string()))
    };
    match e {
        eth::Error::Rpc { code, message, .. } => *code != METHOD_NOT_FOUND && said(message),
        eth::Error::Unavailable { attempts, .. } => {
            let took: Vec<&String> = attempts
                .iter()
                .filter(|a| !(a.ends_with(": no eth_getProof") || a.ends_with(": no eth_getCode")))
                .filter(|a| reply(a).is_none_or(|(code, _)| code != Some(METHOD_NOT_FOUND)))
                .collect();
            !took.is_empty() && took.iter().all(|a| reply(a).is_some_and(|(_, m)| said(&m)))
        }
        _ => false,
    }
}

/// The signed release list's light-client checkpoint, as the node's
/// release check holds it: the root and its slot.
pub type ListCheckpoint = Arc<dyn Fn() -> Option<([u8; 32], u64)> + Send + Sync>;

/// Where the light client's first trusted root came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointSource {
    /// `[ethereum] checkpoint`.
    Configured,
    /// `node_api::release::RELEASE_CHECKPOINT`.
    Release,
    /// The signed release list's, newer than the release's (B8).
    ReleaseList,
    /// The first beacon server's finality update (a build with no release
    /// checkpoint): that server does not confirm its own root.
    FirstServer,
}

impl CheckpointSource {
    /// The light client's root, as [`light`] names it.
    pub fn root(self) -> light::Root {
        match self {
            CheckpointSource::Configured => light::Root::Configured,
            CheckpointSource::Release => light::Root::Release,
            CheckpointSource::ReleaseList => light::Root::ReleaseList,
            CheckpointSource::FirstServer => light::Root::FirstServer,
        }
    }
}

/// Asks the beacon servers about `cfg`'s root (`eth::anchor::check_checkpoint`),
/// leaving out the server that supplied it when it came from one (security
/// review M1: a root and its confirmation from the same server prove
/// nothing).
///
/// # Errors
///
/// Fewer confirmations than `cfg` requires, among the servers that count.
pub fn confirm_checkpoint(
    beacon: &BeaconClient,
    transport: &Arc<dyn eth::Transport>,
    cfg: &CheckpointConfig,
    source: CheckpointSource,
) -> Result<eth::anchor::CheckpointCheck, PortError> {
    if source != CheckpointSource::FirstServer {
        return eth::anchor::check_checkpoint(beacon, cfg).map_err(port);
    }
    let others: Vec<BeaconEndpoint> =
        (1..beacon.len()).map(|i| beacon.endpoint(i)).filter(|ep| ep.url != beacon.endpoint(0).url).cloned().collect();
    if others.len() < cfg.min_confirmations.max(1) {
        return Err(PortError::Unavailable(format!(
            "the checkpoint came from beacon server {}; {} other server(s) cannot give the {} confirmations it needs: \
             set [ethereum] checkpoint, or add beacon servers",
            beacon.endpoint(0).name,
            others.len(),
            cfg.min_confirmations.max(1)
        )));
    }
    let mut others =
        BeaconClient::new_with_waits(transport.clone(), others, &mut beacon.provider_waits()).map_err(port)?;
    if let Some(o) = beacon.observer() {
        others = others.with_observer(o);
    }
    eth::anchor::check_checkpoint(&others, cfg).map_err(port)
}

/// The registrable domain of a host, as a VERIFIED report names its server
/// (`ethereum-rpc.publicnode.com` gives `publicnode.com`); a local or
/// numeric host gives `local`.
pub fn registrable_domain(host: &str) -> String {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let numeric = h.parse::<std::net::IpAddr>().is_ok();
    if numeric || h == "localhost" || h.ends_with(".local") || !h.contains('.') {
        return "local".into();
    }
    let labels: Vec<&str> = h.split('.').collect();
    let n = labels.len();
    // Two-label public suffixes the defaults could meet (co.uk and the like).
    let take = if n >= 3 && labels[n - 2].len() <= 3 && labels[n - 1].len() == 2 { 3 } else { 2 };
    let d = labels[n.saturating_sub(take)..].join(".");
    d.chars().filter(|c| c.is_ascii_graphic()).take(64).collect()
}

/// `name/version` from a client's version string: `reth/v2.7.0-3d592ec/x86_64`
/// gives `reth/2.7.0`, `Lighthouse/v8.2.3-6db6ae9/x86_64-linux` gives
/// `lighthouse/8.2.3`.
pub fn client_label(version: &str) -> String {
    let mut parts = version.split('/');
    let name = parts.next().unwrap_or("").to_ascii_lowercase();
    let v = parts.next().unwrap_or("").trim_start_matches('v');
    let v = v.split(['-', '+']).next().unwrap_or("");
    let label = if v.is_empty() { name } else { format!("{name}/{v}") };
    label.chars().filter(|c| c.is_ascii_graphic()).take(31).collect()
}

fn cutoff_of(b: &Boundary) -> Cutoff {
    Cutoff {
        day: u32::try_from(b.day()).unwrap_or(u32::MAX),
        number: b.number(),
        hash: b.hash().0,
        timestamp: b.timestamp(),
        next_hash: b.next_hash().0,
        next_timestamp: b.next_timestamp(),
    }
}

fn build_clients(params: &EthParams, observer: Option<eth::beacon::Observer>) -> Result<Clients, PortError> {
    let cfg = &params.config;
    let eth = &cfg.config.ethereum;
    let rate = if eth.rpc_rate > 0.0 { eth.rpc_rate } else { 15.0 };
    let own: Option<&OwnNodeSection> = eth.own_node.as_ref();
    let mut servers = Vec::new();
    let mut exec = Vec::new();
    let mut archive = Vec::new();
    let mut beacon = Vec::new();
    let mut waits = eth::transport::ProviderWaits::default();
    if let Some(o) = own {
        let spec = ServerSpec::parse(&format!("own-execution={}", o.execution)).map_err(PortError::Invalid)?;
        let bspec = ServerSpec::parse(&format!("own-beacon={}", o.beacon)).map_err(PortError::Invalid)?;
        let own_exec = || {
            // Asked first while healthy: its answers stay on the
            // operator's machines; the public servers are its fallback.
            Endpoint::new("own-execution", &spec.url)
                .with_rate(2_000.0)
                .with_batch(100)
                .with_timeout(Duration::from_secs(120))
                .with_header_method()
                .as_primary()
        };
        exec.push(own_exec());
        archive.push(own_exec());
        beacon.push(BeaconEndpoint::new("own-beacon", &bspec.url).as_primary());
        servers.push(ServerRow::new("own-execution", "own-execution", &spec));
        servers.push(ServerRow::new("own-beacon", "own-beacon", &bspec));
    }
    for s in &cfg.execution {
        // B101: headers alone (`eth_getHeaderByNumber`) where a server has
        // the method, about 1.7 KB a block where a block without its
        // transactions is about 21 KB (2026-11-04: publicnode and bloxroute
        // have it). A server without it says so once, and is asked for
        // blocks from then on (`eth::rpc`, method not found). The headers
        // since the agreed day took 7 minutes in a data center and 13
        // through Tor on rc.6's joiners.
        exec.push(
            Endpoint::new(&s.name, &s.url)
                .with_rate(rate)
                .with_batch(25)
                .with_timeout(Duration::from_secs(90))
                .with_header_method(),
        );
        servers.push(ServerRow::new(&s.name, "execution", s));
    }
    for s in &cfg.archive {
        archive
            .push(Endpoint::new(&s.name, &s.url).with_rate(5.0).with_batch(10).with_timeout(Duration::from_secs(120)));
        servers.push(ServerRow::new(&s.name, "archive", s));
    }
    for s in &cfg.beacon {
        beacon.push(BeaconEndpoint::new(&s.name, &s.url));
        servers.push(ServerRow::new(&s.name, "beacon", s));
    }
    let logs = if eth.history.mode == HistoryChoice::Unchecked && !cfg.logs.is_empty() {
        let eps = cfg
            .logs
            .iter()
            .map(|s| {
                Endpoint::new(&s.name, &s.url).with_rate(4.0).with_batch(10).with_timeout(Duration::from_secs(120))
            })
            .collect();
        Some(
            RpcClient::new_with_waits(
                params.transport.clone(),
                eps,
                RetryPolicy { attempts: 3, ..RetryPolicy::default() },
                &mut waits,
            )
            .map_err(port)?,
        )
    } else {
        None
    };
    let t = params.transport.clone();
    let mut beacon = BeaconClient::new_with_waits(t.clone(), beacon, &mut waits).map_err(port)?;
    if let Some(o) = observer {
        beacon = beacon.with_observer(o);
    }
    Ok(Clients {
        prove: RpcClient::new_with_waits(t.clone(), exec.clone(), RetryPolicy::default(), &mut waits)
            .map_err(port)?
            .with_rpc_errors_as_answers(),
        rpc: RpcClient::new_with_waits(t.clone(), exec, RetryPolicy::default(), &mut waits).map_err(port)?,
        archive: RpcClient::new_with_waits(t, archive, RetryPolicy::default(), &mut waits).map_err(port)?,
        logs,
        beacon,
        own: own.is_some(),
        servers,
    })
}

impl EthSource {
    /// A source not started yet.
    pub fn new(params: EthParams) -> Self {
        // A configuration whose devnet Ethereum doesn't check (validate
        // refuses it first) reads no Ethereum: chain id 0 is none's.
        let (network, chain_id) = eth_network(&params.config.config).unwrap_or((BeaconNetwork::mainnet(), 0));
        EthSource {
            params,
            clients: Mutex::new(None),
            proof_window: Arc::new(Mutex::new(WindowProbe::default())),
            store: Mutex::new(None),
            light: Mutex::new(None),
            view: RwLock::new(View {
                anchor: None,
                finalized_at: BTreeMap::new(),
                finality_vouched: BTreeSet::new(),
                canonical: BTreeMap::new(),
                scan: None,
                headers: None,
            }),
            deep_link: Mutex::new(()),
            release_checkpoint: node_api::release::RELEASE_CHECKPOINT,
            list_checkpoint: None,
            history_pin: node_api::release::RELEASE_HISTORY,
            served: HistoryServer::new(),
            light_sm: Arc::new(LightShell::new()),
            poll_sm: PollShell::new(),
            facts: Mutex::new(Facts::default()),
            scanning: AtomicBool::new(false),
            caught_up: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            prescan: Mutex::new(Prescan::default()),
            coming: Mutex::new(None),
            consolidations: None,
            network,
            chain_id,
            eth_horizon: node_api::EthHorizon::default(),
            chain_seen: Mutex::new(None),
            reading_only: false,
            heads_seen: Mutex::new(BTreeMap::new()),
            logs_read: Mutex::new(None),
        }
    }

    /// A source that reads finalized Ethereum and nothing else: its light
    /// client, the execution chain id, and finalized blocks' heads linked to
    /// the anchor ([`DataSource::eth_chain`], [`DataSource::eth_head`]),
    /// for the 6529 chain's Ethereum input on a devnet whose TDH days come
    /// from a replay. No store, no history scan, no clock references (a
    /// devnet's clock is its own): its polls end once the anchor is set.
    #[must_use]
    pub fn reading_only(mut self) -> Self {
        self.reading_only = true;
        self
    }

    /// The beacon chain the light client follows, with this release's
    /// fallback horizon (the light client reads by the one in force).
    pub fn network(&self) -> &BeaconNetwork {
        &self.network
    }

    /// Reads the Ethereum fork horizon from `horizon` (node's `eth_horizon`:
    /// the rule set in force on the 6529 chain's schedule), in place of this
    /// release's fallback date.
    #[must_use]
    pub fn with_eth_horizon(mut self, horizon: node_api::EthHorizon) -> Self {
        self.eth_horizon = horizon;
        self
    }

    /// The Ethereum fork horizon in force now, Unix seconds.
    pub fn horizon(&self) -> u64 {
        self.eth_horizon.at(self.params.clock.now())
    }

    /// The beacon chain the light client follows now: mainnet's forks up to
    /// the horizon in force; a devnet's own Ethereum as configured.
    fn beacon(&self) -> BeaconNetwork {
        if self.network.is_mainnet() {
            BeaconNetwork::mainnet_until(self.horizon())
        } else {
            self.network
        }
    }

    /// Whether this mainnet node's clock is past the horizon in force: in
    /// the first epoch that starts at or after it, or later. The light
    /// client takes no update signed from then on ([`before_horizon`]), so
    /// a sync can only fail. A devnet's own Ethereum has no fork date.
    fn past_horizon_by_time(&self) -> bool {
        let net = self.beacon();
        self.network.is_mainnet() && !before_horizon(net.slot_at(self.params.clock.now()), &net)
    }

    /// Asks `port` for each day's consolidation source (P26 §6.0): the 6529
    /// chain's identity switch.
    pub fn with_consolidations(mut self, port: Arc<dyn node_api::ports::Consolidations>) -> Self {
        self.consolidations = Some(port);
        self
    }

    /// Replaces the release's checkpoint (tests, and tools that pin another).
    pub fn with_release_checkpoint(mut self, c: Option<node_api::release::ReleaseCheckpoint>) -> Self {
        self.release_checkpoint = c;
        self
    }

    /// Reads the signed release list's checkpoint, when it carries one,
    /// each time the light client starts with no state of its own (B8).
    pub fn with_list_checkpoint(mut self, f: ListCheckpoint) -> Self {
        self.list_checkpoint = Some(f);
        self
    }

    /// Replaces the release's known history (tests on synthetic chains).
    pub fn with_history_pin(mut self, pin: Option<node_api::release::HistoryPin>) -> Self {
        self.history_pin = pin;
        self
    }

    /// The parameters.
    pub fn params(&self) -> &EthParams {
        &self.params
    }

    fn mode(&self) -> HistoryChoice {
        self.params.config.config.ethereum.history.mode
    }

    fn store_dir(&self) -> PathBuf {
        self.params.data.eth().join("store")
    }

    /// Opens the store (`eth/store`), if it is not open, and takes in the
    /// history it holds: the first step of [`DataSource::start`], before the
    /// light client. The history is said now, not after the first poll
    /// (the light client can take a minute over Tor).
    ///
    /// # Errors
    ///
    /// The store's: another process holds it, I/O, corruption. The source
    /// goes on without it and opens it again at each poll ([`poll`]).
    pub fn open_store(&self) -> Result<(), PortError> {
        let pending = self.read_pending();
        self.facts.lock().unwrap_or_else(PoisonError::into_inner).pending = pending;
        let mut g = self.store_guard();
        self.open_into(&mut g)
    }

    /// Opens the store into `slot` if it is empty, and takes in its facts.
    fn open_into(&self, slot: &mut Option<Store>) -> Result<(), PortError> {
        if self.closed.load(Relaxed) {
            return Err(PortError::Refused(CLOSED.into()));
        }
        let now = self.params.clock.now();
        if slot.is_none() {
            let opened = std::fs::create_dir_all(self.params.data.eth())
                .map_err(|e| PortError::Io(e.to_string()))
                .and_then(|()| Store::open(&self.store_dir()).map_err(port));
            match opened {
                Ok(store) => *slot = Some(store),
                Err(e) => {
                    if self.poll_sm.view().trouble.is_none() {
                        tracing::warn!("the Ethereum store does not open: {e}");
                    } else {
                        tracing::debug!("the Ethereum store does not open yet: {e}");
                    }
                    self.poll_sm.step(poll::Event::OpenFailed, now);
                    return Err(e);
                }
            }
        }
        if let Some(store) = slot.as_ref() {
            self.note_store(store);
            // A store just opened says itself whether its history is held.
            let mark = self.read_full_done();
            self.facts.lock().unwrap_or_else(PoisonError::into_inner).full_done = mark;
        }
        self.poll_sm.step(poll::Event::Opened, now);
        Ok(())
    }

    /// The store, opened again: what is left of the old handle goes first
    /// (it holds the store's lock file), then the store opens from disk.
    fn reopen(&self) {
        if self.closed.load(Relaxed) {
            return;
        }
        let mut g = self.store_guard();
        *g = None;
        let _ = self.open_into(&mut g);
    }

    /// The store's lock. After a panic while it was held, the store in
    /// memory is in no known state: it is let go, the machine says the
    /// store is lost, and the next poll opens it again from disk.
    fn store_guard(&self) -> std::sync::MutexGuard<'_, Option<Store>> {
        match self.store.lock() {
            Ok(g) => g,
            Err(p) => {
                let mut g = p.into_inner();
                *g = None;
                self.store.clear_poison();
                let lost = poll::Event::StoreLost { fault: poll::StoreFault::LockPoisoned };
                self.poll_sm.step(lost, self.params.clock.now());
                g
            }
        }
    }

    /// Takes in what `store` holds now. Whether its history is held is
    /// read with the store's open ([`EthSource::open_into`]) and set by the
    /// scan that reaches a final block ([`EthSource::mark_full_done`]).
    fn note_store(&self, store: &Store) {
        let mut f = self.facts.lock().unwrap_or_else(PoisonError::into_inner);
        f.through = store.last_commit().map(eth::store::Commit::to);
        f.confirmed = store.agreement().is_some();
    }

    /// In the store's own folder: a store dropped, replaced or deleted
    /// takes its mark with it.
    fn full_done_path(&self) -> PathBuf {
        self.store_dir().join("history-held.json")
    }

    /// Whether a scan in this mode reached a finalized block once.
    fn read_full_done(&self) -> bool {
        let Ok(text) = std::fs::read_to_string(self.full_done_path()) else { return false };
        let mode = serde_json::to_value(self.mode()).ok();
        serde_json::from_str::<Value>(&text).ok().and_then(|v| v.get("mode").cloned()) == mode
    }

    /// Records that a full or unchecked scan reached a finalized block, so a
    /// restart says the history is held at once.
    fn mark_full_done(&self) {
        if self.read_full_done() {
            self.facts.lock().unwrap_or_else(PoisonError::into_inner).full_done = true;
            return;
        }
        let text = serde_json::json!({ "mode": self.mode() }).to_string();
        let tmp = self.full_done_path().with_extension("tmp");
        if std::fs::write(&tmp, text).and_then(|()| std::fs::rename(&tmp, self.full_done_path())).is_err() {
            tracing::warn!("history-held.json could not be written; the next start says the history at its first poll");
        }
        self.facts.lock().unwrap_or_else(PoisonError::into_inner).full_done = true;
    }

    /// The cutoffs whose history `store` holds: its boundaries.
    fn held_cutoffs(store: &Store) -> Vec<HeldCutoff> {
        store
            .boundaries()
            .values()
            .map(|b| HeldCutoff {
                day: u32::try_from(b.day()).unwrap_or(u32::MAX),
                number: b.number(),
                hash: b.hash(),
                timestamp: b.timestamp(),
            })
            .collect()
    }

    fn light_state_path(&self) -> PathBuf {
        self.params.data.eth().join("light-client.txt")
    }

    fn agreement_path(&self) -> PathBuf {
        self.params.data.eth().join("agreement-pending.json")
    }

    /// D130's agreement as imported, before its root is reproduced.
    fn pending_agreement(&self) -> Option<eth::Agreement> {
        self.facts.lock().unwrap_or_else(PoisonError::into_inner).pending
    }

    /// The pending agreement's file, read at the start.
    fn read_pending(&self) -> Option<eth::Agreement> {
        let text = std::fs::read_to_string(self.agreement_path()).ok()?;
        let v: Value = serde_json::from_str(&text).ok()?;
        let b = |k: &str| -> Option<B256> { v.get(k)?.as_str()?.parse().ok() };
        Some(eth::Agreement {
            day: v.get("day")?.as_u64()?,
            through: v.get("through")?.as_u64()?,
            through_hash: b("through_hash")?,
            history: eth::HistoryCommitment { root: b("history_root")?, count: v.get("history_count")?.as_u64()? },
            cycle_root: b("cycle_root")?,
        })
    }

    fn write_pending(&self, a: &eth::Agreement) -> Result<(), PortError> {
        let text = serde_json::json!({
            "day": a.day,
            "through": a.through,
            "through_hash": format!("{:#x}", a.through_hash),
            "history_root": format!("{:#x}", a.history.root),
            "history_count": a.history.count,
            "cycle_root": format!("{:#x}", a.cycle_root),
        })
        .to_string();
        let tmp = self.agreement_path().with_extension("tmp");
        std::fs::write(&tmp, text).map_err(|e| PortError::Io(e.to_string()))?;
        std::fs::rename(&tmp, self.agreement_path()).map_err(|e| PortError::Io(e.to_string()))?;
        self.facts.lock().unwrap_or_else(PoisonError::into_inner).pending = Some(*a);
        Ok(())
    }

    /// The pending agreement goes: dropped, or confirmed in the store.
    fn clear_pending(&self) {
        let _ = std::fs::remove_file(self.agreement_path());
        self.facts.lock().unwrap_or_else(PoisonError::into_inner).pending = None;
    }

    /// Drops a bundle whose agreed root was not reproduced: an empty store,
    /// no pending agreement (D130: "the bundle is dropped"). The old store
    /// is set aside before a new one opens, and put back if either step
    /// fails (a file another program holds), so the source never ends up
    /// with no store; the agreement goes only once the new store is open.
    fn drop_bundle(&self, store: &mut Option<Store>) -> Result<(), PortError> {
        self.served.forget();
        let dir = self.store_dir();
        let aside = dir.with_extension("dropped");
        // The handle holds the store's lock file: let go of it first.
        *store = None;
        let _ = std::fs::remove_dir_all(&aside);
        if let Err(e) = std::fs::rename(&dir, &aside) {
            let _ = self.open_into(store);
            return Err(PortError::Io(format!("the store could not be set aside: {e}")));
        }
        if let Err(e) = self.open_into(store) {
            *store = None;
            let _ = std::fs::remove_dir_all(&dir);
            let _ = std::fs::rename(&aside, &dir);
            let _ = self.open_into(store);
            return Err(e);
        }
        self.clear_pending();
        let _ = std::fs::remove_dir_all(&aside);
        Ok(())
    }

    fn finalized_path(&self) -> PathBuf {
        self.params.data.eth().join("finalized-at.json")
    }

    /// The days of [`Self::finalized_path`] whose stamp the clock vouched
    /// for. Written after it, so a stamp is never read as vouched for that
    /// wasn't.
    fn finality_vouched_path(&self) -> PathBuf {
        self.params.data.eth().join("finalized-vouched.json")
    }

    fn clients(&self) -> Result<Arc<Clients>, PortError> {
        let mut c = self.clients.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        if let Some(c) = c.as_ref() {
            return Ok(c.clone());
        }
        // Each beacon request tells the light client's machine which server
        // a round asked and heard from, so `tried` counts the round's
        // servers, not the whole run's.
        let shell = self.light_sm.clone();
        let observer: eth::beacon::Observer = Arc::new(move |server: &str, reached: bool| {
            shell.step(light::Event::Asked { server: server.to_string(), reached });
        });
        let built = Arc::new(build_clients(&self.params, Some(observer))?);
        log_bytes_hourly(Arc::downgrade(&built));
        let servers = u32::try_from(built.beacon.len()).unwrap_or(u32::MAX);
        self.light_sm.servers.store(servers, Relaxed);
        node_api::sm::config_line(light::MACHINE, 1, &light::Cfg::new(servers));
        *c = Some(built.clone());
        Ok(built)
    }

    /// A step that went wrong, for the log: the status says what failed
    /// through [`poll`].
    fn note_error(&self, who: &str, what: Option<String>) {
        if let Some(e) = what {
            tracing::debug!("the data source's {who}: {e}");
        }
    }

    /// The configured checkpoint, else the release's, read without asking
    /// any server: a root that is not 32 bytes of hex is an error that no
    /// wait fixes, so [`DataSource::start`] reports it. `None` in a build
    /// that ships no checkpoint and is given none.
    fn given_checkpoint(&self) -> Result<Option<(CheckpointConfig, CheckpointSource)>, PortError> {
        if let Some(hex) = &self.params.config.config.ethereum.checkpoint {
            let root = lightclient::json::hex_bytes::<32>(hex.trim())
                .map_err(|_| PortError::Invalid("[ethereum] checkpoint is not a 32-byte hex root".into()))?;
            return Ok(Some((CheckpointConfig { root, min_confirmations: 2 }, CheckpointSource::Configured)));
        }
        if let Some(cp) = self.release_checkpoint {
            let root = lightclient::json::hex_bytes::<32>(cp.root)
                .map_err(|_| PortError::Invalid("the release's checkpoint is not a 32-byte hex root".into()))?;
            return Ok(Some((CheckpointConfig { root, min_confirmations: 1 }, CheckpointSource::Release)));
        }
        Ok(None)
    }

    /// Starts the light client unless it follows finality: at most one round
    /// over the beacon servers each pause the machine gives ([`light`]; B118:
    /// a network that blocks Tor stopped the node at its start, an hour of
    /// restarts). A failed round is the error, with when the next one
    /// begins; while it waits, the poll says so at once.
    fn ensure_light(&self, clients: &Clients) -> Result<(), PortError> {
        let (_, fx) = self.light_sm.step(light::Event::Poll { unix: self.params.clock.now() });
        self.perform(&fx);
        let run = fx.iter().find_map(|f| match f {
            light::Effect::RunRound { renew } => Some(*renew),
            _ => None,
        });
        let Some(renew) = run else {
            let v = self.light_sm.view();
            if v.following {
                return Ok(());
            }
            return Err(PortError::Unavailable(v.wait.unwrap_or_else(|| "the data source is not started".into())));
        };
        let r = self.start_light(clients, renew);
        let unix = self.params.clock.now();
        let result = match &r {
            Ok((_, root)) => Ok(*root),
            Err(f) => Err(light::RoundError { too_old: f.too_old, words: f.err.to_string() }),
        };
        let (to, fx) = self.light_sm.step(light::Event::RoundEnded { unix, result });
        self.perform(&fx);
        match r {
            // The light client and its saved state are kept only once the
            // machine took the start: a root it may not start from is
            // neither used nor written for the next start.
            Ok((lc, _)) if matches!(to, light::Light::Following { .. }) => {
                let mut light = self.light.lock().unwrap_or_else(PoisonError::into_inner);
                self.keep_light(&mut light, lc);
                drop(light);
                self.light.clear_poison();
                Ok(())
            }
            Ok(_) => Err(PortError::Unavailable("the light client did not start from this root".into())),
            Err(f) => {
                let next = self.light_sm.view().connecting.and_then(|c| c.next_try_unix);
                let pause = next.map_or(0, |n| n.saturating_sub(unix));
                Err(match f.err {
                    PortError::Unavailable(m) => PortError::Unavailable(format!("{m}; asking again in {pause} s")),
                    other => other,
                })
            }
        }
    }

    /// Performs the light client machine's effects, other than a round
    /// (which only [`EthSource::ensure_light`] runs). A move with no row was
    /// reported by the step.
    fn perform(&self, fx: &[light::Effect]) {
        for f in fx {
            if let light::Effect::DropLight = f {
                let mut g = self.light.lock().unwrap_or_else(PoisonError::into_inner);
                *g = None;
                drop(g);
                self.light.clear_poison();
            }
        }
    }

    /// The light client's lock. After a panic while it was held (a server's
    /// answer that broke a parser mid-sync), the light client is in no
    /// known state: it is dropped and started again, from its saved state
    /// or the checkpoint, at the next poll, where before every later poll
    /// failed with "a poisoned lock" until a restart (B132).
    fn light_lock(&self) -> Result<std::sync::MutexGuard<'_, Option<LightClientAnchor>>, PortError> {
        match self.light.lock() {
            Ok(g) => Ok(g),
            Err(p) => {
                let mut g = p.into_inner();
                *g = None;
                self.light.clear_poison();
                drop(g);
                let (_, fx) = self.light_sm.step(light::Event::Lost { unix: self.params.clock.now() });
                self.perform(&fx);
                Err(PortError::Unavailable(light::LOST_WORDS.into()))
            }
        }
    }

    /// Drops the light client `guard` holds for a new start on the forks in
    /// force (the horizon in force moved): the machine's row 20 takes it to
    /// Due, and the next poll's round starts one as a node's restart does
    /// ([`EthSource::start_light`]). What the poll says.
    fn restart_light(&self, guard: std::sync::MutexGuard<'_, Option<LightClientAnchor>>) -> PortError {
        drop(guard);
        let (_, fx) = self.light_sm.step(light::Event::Restart { unix: self.params.clock.now() });
        self.perform(&fx);
        PortError::Unavailable(HORIZON_MOVED_WORDS.into())
    }

    /// One round: the light client from this node's own earlier result, else
    /// from the checkpoint, confirmed, for the caller to keep once the
    /// machine takes the start. With `renew` (its own state expired
    /// while it ran), never from a root a server supplies alone: the saved
    /// state starts it only while it is within the weak-subjectivity period
    /// by this computer's clock (a clock set right again), and otherwise a
    /// checkpoint the build or the signed release list carries, or the
    /// holder's own.
    fn start_light(&self, clients: &Clients, renew: bool) -> Result<(LightClientAnchor, light::Root), RoundFail> {
        let now = now_unix();
        // This node's own earlier result needs no server's word; when it is
        // too old (past the weak-subjectivity period) or no server serves
        // its bootstrap, the configured checkpoint, confirmed. A saved state
        // that can't be read (cut short, or a file another program holds)
        // is no state: the checkpoint starts it instead. It failed every
        // round before any server was asked, so the page said "not asked
        // yet" for hours, across restarts (B132).
        let state = AnchorState::load(&self.light_state_path()).unwrap_or_else(|e| {
            self.note_error("light-client-state", Some(e.to_string()));
            None
        });
        // A state of another network (a devnet's Ethereum changed) starts
        // nothing: the checkpoint does.
        let state = state.filter(|s| s.is_of(&self.network));
        let had_state = state.is_some();
        // On the forks of the horizon in force (the 6529 chain's
        // ethKnownUntil on mainnet).
        let net = self.beacon();
        let saved = state.and_then(|state| {
            LightClientAnchor::bootstrap_unchecked_on(&net, &clients.beacon, &state.beacon_root, now).ok()
        });
        if let Some(lc) = saved {
            return Ok((lc, light::Root::Saved));
        }
        // A node that followed Ethereum before and can't start from its own
        // state again (it expired while the node was off) is past an expiry
        // too: never the first server's root alone.
        let (cfg, source) = self.checkpoint(&clients.beacon, renew || had_state)?;
        confirm_checkpoint(&clients.beacon, &self.params.transport, &cfg, source).map_err(RoundFail::of)?;
        let lc = LightClientAnchor::bootstrap_unchecked_on(&self.beacon(), &clients.beacon, &cfg.root, now).map_err(
            |e| {
                let too_old = expired(&e);
                let err = match (&e, source) {
                    (eth::Error::LightClient { .. }, CheckpointSource::Release) => PortError::Unavailable(format!(
                    "this release's checkpoint no longer starts the light client ({e}): if this computer's date is \
                     right, set [ethereum] checkpoint to a recent finalized beacon block root from a source you \
                     trust, or upgrade"
                )),
                    (eth::Error::LightClient { .. }, CheckpointSource::ReleaseList) => PortError::Unavailable(format!(
                    "the signed release list's checkpoint does not start the light client ({e}): if this computer's \
                     date is right, set [ethereum] checkpoint to a recent finalized beacon block root from a source \
                     you trust, or upgrade"
                )),
                    _ => port(e),
                };
                RoundFail { too_old, err }
            },
        )?;
        Ok((lc, source.root()))
    }

    /// Keeps a light client that started, and its state for the next start.
    /// A state that can't be saved now never throws away a light client
    /// that started (B132).
    fn keep_light(&self, light: &mut Option<LightClientAnchor>, lc: LightClientAnchor) {
        let saved = lc.state().save(&self.light_state_path());
        self.note_error("light-client-state", saved.err().map(|e| e.to_string()));
        *light = Some(lc);
    }

    /// The checkpoint the light client starts from, and where it came from
    /// (security review M1): the configured root (two beacon servers must
    /// confirm it); else the newer of this release's (`node_api::release`;
    /// the binary vouches for it) and the signed release list's (B8; 6529's
    /// release key vouches for it), either confirmed by one server; else,
    /// only in a build that ships none, the first beacon server's finalized
    /// root, which two *other* servers must confirm. With `renew`, never
    /// that last one: a light client whose own state expired while it ran
    /// says to update instead.
    fn checkpoint(
        &self,
        beacon: &BeaconClient,
        renew: bool,
    ) -> Result<(CheckpointConfig, CheckpointSource), RoundFail> {
        let given = self.given_checkpoint().map_err(RoundFail::of)?;
        // `[ethereum] checkpoint` first; then the newer of the release's
        // and the signed list's (B8).
        if !matches!(given, Some((_, CheckpointSource::Configured))) {
            if let Some((root, slot)) = self.list_checkpoint.as_ref().and_then(|f| f()) {
                if self.release_checkpoint.is_none_or(|b| slot > b.slot) {
                    return Ok((CheckpointConfig { root, min_confirmations: 1 }, CheckpointSource::ReleaseList));
                }
            }
        }
        if let Some(c) = given {
            return Ok(c);
        }
        if renew {
            return Err(RoundFail { too_old: true, err: PortError::Unavailable(RENEW_WITHOUT_CHECKPOINT.into()) });
        }
        let text = beacon.finality_update(0).map_err(|e| RoundFail::of(port(e)))?;
        let u = lightclient::json::parse_finality_update(&text, &self.beacon().forks)
            .map_err(|e| RoundFail::of(PortError::Unavailable(format!("a finality update: {e:?}"))))?;
        let root = u.finalized_header.beacon.hash_tree_root();
        Ok((CheckpointConfig { root, min_confirmations: 2 }, CheckpointSource::FirstServer))
    }

    /// One poll's work: the light client, its sync, the own node, the check
    /// during a download, the store's scan. A failure says where it failed.
    fn poll_once(&self) -> Result<(), Failed> {
        let sync = |err: PortError| Failed { stage: poll::Stage::Sync, err };
        let clients = self.clients().map_err(sync)?;
        if let Err(e) = self.ensure_light(&clients) {
            // No light client holds a finalized slot: a round failed, or
            // waits its pause, as after a restart past the horizon.
            self.feed_saved_past_horizon(&clients);
            return Err(sync(e));
        }
        let (synced, behind) = {
            let mut guard = self.light_lock().map_err(sync)?;
            let Some(lc) = guard.as_mut() else {
                // Following, with no light client: one a panic left half
                // kept. It starts again, as a lost one does.
                drop(guard);
                let (_, fx) = self.light_sm.step(light::Event::Lost { unix: self.params.clock.now() });
                self.perform(&fx);
                return Err(sync(PortError::Unavailable(light::LOST_WORDS.into())));
            };
            // The horizon in force moved (a rule entry came into force), and
            // a light client keeps the one fork schedule it started on: this
            // one is dropped before it syncs, and the next poll's round
            // starts one on the forks in force as a node's restart does
            // (`start_light`: from the saved state, the client's own
            // finalized block saved after its last sync, else from the
            // checkpoint). One whose finalized block is at or past a horizon
            // moved earlier keeps it and takes nothing more; it asks the
            // servers for their heads only, for the clock. So does one on
            // the same forks once the horizon is reached by time: it takes
            // no update signed from then on, so its syncs could only fail.
            let held = lc.state().beacon_slot;
            let step = match horizon_step(lc.network(), held, &self.beacon()) {
                HorizonStep::Keep if self.past_horizon_by_time() => HorizonStep::Past,
                step => step,
            };
            match step {
                HorizonStep::Keep => {}
                HorizonStep::Restart => return Err(sync(self.restart_light(guard))),
                HorizonStep::Past => {
                    // The heads are this node's only clock references: fed
                    // when due, they keep its clock, the 6529 chain's, and a
                    // held day's "not final" trusted. Each counts while it
                    // leads the held slot by at most MAX_HEAD_LEAD_SLOTS
                    // (seven days), and is not below its server's highest;
                    // past that lead the clock has none, and nothing
                    // signs. A head more than a minute from this clock
                    // makes it Off; no head ever sets the time.
                    drop(guard);
                    self.feed_clock(&clients, held);
                    return Err(sync(past_horizon(held)));
                }
            }
            let a = lc.sync(&clients.beacon, now_unix());
            let behind = lc.clock_behind_slot();
            if a.is_ok() {
                // Kept for the next start; a file that can't be written now
                // (a lock held by another program) never holds back the
                // block just checked (B132: a failed save returned before
                // the anchor was set, on every poll).
                let saved = lc.state().save(&self.light_state_path());
                self.note_error("light-client-state", saved.err().map(|e| e.to_string()));
            }
            (a, behind)
        };
        self.note_error("light-client", synced.as_ref().err().map(ToString::to_string));
        let anchor = match synced {
            Ok(a) => a,
            Err(e) => {
                self.on_sync_failed(&clients, &e, behind);
                return Err(sync(port(e)));
            }
        };
        {
            // A panic elsewhere while the view was held leaves its lock
            // poisoned; the view is plain data, so it is used as it is
            // rather than never showing a final block again (B132).
            let mut v = self.view.write().unwrap_or_else(PoisonError::into_inner);
            v.anchor = Some(anchor);
        }
        let synced = poll::Event::Synced {
            number: anchor.number(),
            hash: anchor.hash().0,
            block_unix: anchor_chain_time(&anchor),
        };
        self.poll_sm.step(synced, self.params.clock.now());
        if let eth::anchor::AnchorSource::LightClient { beacon_slot, .. } = anchor.source() {
            self.feed_clock(&clients, beacon_slot);
        }
        if clients.own {
            let check = self.check_own_node(&clients, &anchor);
            let checked =
                poll::Event::OwnNodeChecked { ok: check.ok, source_text: check.source_text, note: check.note };
            self.poll_sm.step(checked, self.params.clock.now());
        }
        self.check_chain_id(&clients);
        if self.reading_only {
            return Ok(());
        }
        if self.prescan_due() {
            // Outside the store's lock: the agreed history may arrive
            // meanwhile (`import_agreed`), and is not held up.
            let r = self.prescan(&clients, &anchor);
            self.note_error("prescan", r.err().map(|e| e.to_string()));
        }
        let store_failed = |err: PortError| Failed { stage: poll::Stage::Store, err };
        let mut guard = self.store_guard();
        let Some(store) = guard.as_mut() else {
            return Err(store_failed(PortError::Io("the Ethereum store is not open".into())));
        };
        self.merge_prescan(store);
        self.scanning.store(true, Relaxed);
        let advanced = self.advance(&clients, store, &anchor);
        self.scanning.store(false, Relaxed);
        self.note_error("history", advanced.as_ref().err().map(ToString::to_string));
        self.note_finality(store, &anchor);
        self.note_store(store);
        // Said while the store is still held, so nothing can shut it in
        // between.
        let result = self.end_scan(store.is_poisoned(), advanced);
        drop(guard);
        self.served.drop_idle(served::IDLE);
        result
    }

    /// A full or unchecked history's first catch-up of this run, while its
    /// scan runs: the blocks done and to do. Its store is the scan's until
    /// it ends, which can be hours after days off.
    fn catching_up(&self) -> Option<(u64, u64)> {
        let first = self.mode() != HistoryChoice::Network && !self.caught_up.load(Relaxed);
        (first && self.scanning.load(Relaxed)).then(|| self.scan_progress()).flatten()
    }

    /// The end of a poll's scan, said to the machine while the store is
    /// held: a store left refusing writes (`poisoned`: a write it could not
    /// undo) is lost, and the poll did not answer whatever the scan said;
    /// otherwise the scan's result is the poll's.
    fn end_scan(&self, poisoned: bool, advanced: Result<(), PortError>) -> Result<(), Failed> {
        let now = self.params.clock.now();
        if poisoned {
            self.poll_sm.step(poll::Event::StoreLost { fault: poll::StoreFault::Poisoned }, now);
            let err = PortError::Io("the Ethereum store refuses writes; it opens again".into());
            return Err(Failed { stage: poll::Stage::Store, err });
        }
        advanced.map_err(|err| Failed { stage: poll::Stage::Scan, err })?;
        self.poll_sm.step(poll::Event::PollAnswered, now);
        Ok(())
    }

    /// A sync of the light client failed. When it refused an answer because
    /// this computer's clock is behind the slot it was signed in (`behind`
    /// holds the last slot it verified), the clock is measured all the same,
    /// so the clock alert says how far off it is. Past its weak-subjectivity
    /// period the light client starts again, never from a root a server
    /// supplies alone; any other failure is this poll's.
    fn on_sync_failed(&self, clients: &Clients, e: &eth::Error, behind: Option<u64>) {
        if let Some(slot) = behind {
            self.feed_clock(clients, slot);
        }
        let unix = self.params.clock.now();
        let (_, fx) = self.light_sm.step(light::Event::SyncFailed { unix, expired: expired(e), words: e.to_string() });
        self.perform(&fx);
    }

    /// Feeds the clock each beacon server's head slot start
    /// (ARCHITECTURE.md §3.1: no NTP, the beacon chain's slots), when the
    /// clock's book says a feed is due (`node_api::sm::clock`): once a
    /// minute while the clock is synchronized, else at every poll. A clock
    /// the holder just set right (its references from before no longer
    /// count) or one that is off is measured again at the next poll. Each
    /// head is taken with the time its request was sent, so a slow answer
    /// through Tor does not read as a clock ahead.
    /// A head outside the range that `finalized_slot`, the light client's
    /// verified one, allows is that server's bad answer and no reference
    /// (B109, [`BeaconClient::head_slot`]); the others still count.
    /// Past the horizon that slot no longer moves, so it bounds a head from
    /// below less and less as time passes: a head more than
    /// [`HEAD_REORG_SLOTS`] below the highest one its server gave is no
    /// reference either. Servers that agree with a clock set back since
    /// can't vouch for it.
    fn feed_clock(&self, clients: &Clients, finalized_slot: u64) {
        let clock = &self.params.clock;
        if self.reading_only || !clock.view().feed_due {
            return;
        }
        let past = self.past_horizon_by_time();
        for ep in 0..clients.beacon.len() {
            let name = clients.beacon.endpoint(ep).name.clone();
            let sent = clock.mark();
            let slot = clients.beacon.head_slot(ep, finalized_slot).ok().filter(|&s| self.head_counts(&name, s, past));
            if let Some(t) = slot.and_then(|s| self.network.slot_start(s)) {
                clock.note_head(&name, t, sent);
            }
        }
        clock.fed();
    }

    /// Whether server `name`'s head `slot` counts for the clock: `past` the
    /// horizon, only if it is at most [`HEAD_REORG_SLOTS`] below the
    /// highest head that server gave. A head that counts is kept as that
    /// server's highest when it is.
    fn head_counts(&self, name: &str, slot: u64, past: bool) -> bool {
        let mut seen = self.heads_seen.lock().unwrap_or_else(PoisonError::into_inner);
        let highest = seen.entry(name.to_owned()).or_insert(slot);
        if past && slot.saturating_add(HEAD_REORG_SLOTS) < *highest {
            return false;
        }
        *highest = (*highest).max(slot);
        true
    }

    /// Past the horizon in force by time, with no light client to hold a
    /// finalized slot (a round failed, or waits its pause): feeds the clock
    /// against the slot of the light client's saved state, this node's own
    /// last verified one.
    fn feed_saved_past_horizon(&self, clients: &Clients) {
        if !self.past_horizon_by_time() {
            return;
        }
        let saved = AnchorState::load(&self.light_state_path()).ok().flatten();
        if let Some(state) = saved.filter(|s| s.is_of(&self.network)) {
            self.feed_clock(clients, state.beacon_slot);
        }
    }

    /// Asks the execution servers for `eth_chainId` until one answers, and
    /// keeps the answer: the reading is given only for the configured chain
    /// ([`DataSource::eth_chain`]). The headers are checked against the
    /// light client's anchor in any case; this says plainly when a server is
    /// on another chain.
    fn check_chain_id(&self, clients: &Clients) {
        if self.chain_seen.lock().unwrap_or_else(PoisonError::into_inner).is_some() {
            return;
        }
        // Asked without the lock: the attester reads it every pass.
        let answer = clients.rpc.call("eth_chainId", serde_json::json!([]));
        let id = answer
            .as_ref()
            .ok()
            .and_then(Value::as_str)
            .and_then(|h| u64::from_str_radix(h.trim_start_matches("0x"), 16).ok());
        match id {
            Some(id) => {
                if id != self.chain_id {
                    tracing::error!(
                        "the execution servers are on Ethereum chain {id}, not {}: this node signs no Ethereum head",
                        self.chain_id
                    );
                }
                *self.chain_seen.lock().unwrap_or_else(PoisonError::into_inner) = Some(id);
            }
            None => self.note_error("eth_chainId", answer.err().map(|e| e.to_string())),
        }
    }

    /// The own node's cross-check against the light client's anchor.
    fn check_own_node(&self, clients: &Clients, anchor: &FinalizedAnchor) -> OwnNodeCheck {
        let fail = |note: String, text: String| OwnNodeCheck {
            ok: false,
            source_text: text,
            note: Some(note),
            anchor: anchor.number(),
        };
        let exec_version = clients.rpc.call_on(0, "web3_clientVersion", serde_json::json!([])).ok();
        let beacon_version = clients.beacon.get(0, "/eth/v1/node/version").ok().and_then(|t| {
            let v: Value = serde_json::from_str(&t).ok()?;
            Some(v.pointer("/data/version")?.as_str()?.to_string())
        });
        let text = format!(
            "{}+{}",
            client_label(exec_version.as_ref().and_then(Value::as_str).unwrap_or("execution")),
            client_label(beacon_version.as_deref().unwrap_or("consensus"))
        );
        let eth::AnchorSource::LightClient { beacon_root, .. } = anchor.source() else {
            return fail("the anchor is not the light client's".into(), text);
        };
        match clients.beacon.header_status(0, &beacon_root) {
            Ok((true, Some(true))) => {}
            Ok(s) => return fail(format!("the own consensus client calls the finalized block {s:?}"), text),
            Err(e) => return fail(format!("the own consensus client: {e}"), text),
        }
        let synced = clients.beacon.get(0, "/eth/v1/node/syncing").ok().and_then(|t| {
            let v: Value = serde_json::from_str(&t).ok()?;
            let d = v.get("data")?;
            Some(!d.get("is_syncing")?.as_bool()? && !d.get("is_optimistic").and_then(Value::as_bool).unwrap_or(false))
        });
        if synced != Some(true) {
            return fail("the own consensus client is not synced".into(), text);
        }
        match clients.rpc.call_on(0, "eth_syncing", serde_json::json!([])) {
            Ok(Value::Bool(false)) => {}
            other => return fail(format!("the own execution client is syncing: {other:?}"), text),
        }
        match eth::api::headers(&clients.rpc, 0, &[anchor.number()], &Schedule::mainnet()) {
            Ok(h) if h.first().map(ethverify::Header::hash) == Some(anchor.hash()) => {}
            Ok(_) => return fail("the own execution client holds another block at the anchor".into(), text),
            Err(e) => return fail(format!("the own execution client: {e}"), text),
        }
        OwnNodeCheck { ok: true, source_text: text, note: None, anchor: anchor.number() }
    }

    /// Whether the blocks after the history on its way are worth checking
    /// now (rc.8 join speed): in the network mode, once the node named that
    /// history's end ([`DataSource::history_coming`]), while the store holds
    /// no history yet.
    fn prescan_due(&self) -> bool {
        self.mode() == HistoryChoice::Network
            && self.coming.lock().ok().is_some_and(|c| c.is_some())
            && self.store_guard().as_ref().is_some_and(|s| s.last_commit().is_none())
            && self.pending_agreement().is_none()
    }

    /// Checks the blocks after the history on its way, to `anchor`, into
    /// memory as the store's own scan would, from where the last call
    /// stopped. The first segment reads the history's last header too, so a
    /// day boundary right after it is found ([`Scanner::scan_after`]). Once
    /// the history is in (the check goes on to `anchor`), its count is
    /// shown as the store's scan after it shows its own ([`scan_counted`]),
    /// counted the same way, so the page's count goes on from it.
    fn prescan(&self, clients: &Clients, anchor: &FinalizedAnchor) -> Result<(), PortError> {
        let coming = *self.coming.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        let mut p = self.prescan.lock().map_err(|_| PortError::Io("a poisoned lock".into()))?;
        if p.after != coming {
            // Another history's end named: what followed the last one goes.
            *p = Prescan { after: coming, sink: MemorySink::default() };
        }
        let Some(after) = p.after else { return Ok(()) };
        let from = p.sink.last_commit().map_or(after + 1, |c| c.to() + 1);
        if from > anchor.number() {
            return Ok(());
        }
        let total = anchor.number().saturating_sub(HISTORY_START) + 1;
        let done = std::sync::atomic::AtomicU64::new(from.saturating_sub(HISTORY_START));
        // B101: once the history is in, the headers this check reads before
        // any block are counted too, as the store's scan counts its own.
        let to_link = (anchor.number() + 1).saturating_sub(from);
        let linking = std::sync::atomic::AtomicBool::new(true);
        let progress = |p: Progress| {
            let imported = matches!(self.history_state(), HistoryState::Imported { .. });
            match p {
                Progress::Committed { to, to_hash, stats } => {
                    // Linked to the anchor: a canonical check below it links
                    // only the gap (`block_is_canonical`).
                    if let Ok(mut v) = self.view.write() {
                        v.canonical.insert(to, to_hash);
                    }
                    linking.store(false, Relaxed);
                    let n = done.fetch_add(stats.blocks, Relaxed) + stats.blocks;
                    if imported {
                        self.set_headers(None);
                        self.set_scan(Some((n, total)));
                    }
                }
                // B145: the blocks of the segment under way as they are
                // checked, not only at its commit.
                Progress::Checked { blocks } if imported => {
                    linking.store(false, Relaxed);
                    self.set_headers(None);
                    self.raise_scan(done.load(Relaxed) + blocks, total);
                }
                Progress::Fetched { headers } | Progress::Linked { headers, .. }
                    if imported && linking.load(Relaxed) =>
                {
                    if self.scan_progress().is_none() {
                        self.set_scan(Some((done.load(Relaxed), total)));
                    }
                    if self.scan_headers().is_none() {
                        self.set_headers(Some((0, to_link)));
                    }
                    self.raise_headers(headers.min(to_link), to_link);
                }
                _ => {}
            }
        };
        let scanner = Scanner::new(&clients.rpc, self.scan_config()).map_err(port)?.with_progress(&progress);
        scanner.scan_after(&mut p.sink, anchor, from, anchor.number()).map(|_| ()).map_err(port)
    }

    /// Commits the checked blocks of [`EthSource::prescan`] to `store` once
    /// it holds the agreed history (with its agreement, confirmed or
    /// pending): each segment after the history's last block, if its first
    /// block's parent is that block (`Store`'s own check). A segment the
    /// history already covers is skipped. One across its end (the history
    /// ends elsewhere than the node said) or one that does not link to it
    /// is dropped with every one after it: the store's own scan reads those
    /// blocks again.
    fn merge_prescan(&self, store: &mut Store) {
        let Ok(mut p) = self.prescan.lock() else { return };
        let held = store.agreement().is_some() || self.pending_agreement().is_some();
        if p.sink.segments().is_empty() || store.last_commit().is_none() || !held {
            return;
        }
        let Prescan { sink, .. } = std::mem::take(&mut *p);
        drop(p);
        for seg in sink.into_segments() {
            let Some(last) = store.last_commit().map(eth::store::Commit::to) else { break };
            if seg.commit().to() <= last {
                continue;
            }
            if seg.commit().from() != last + 1 {
                break;
            }
            if let Err(e) = store.commit(seg) {
                self.note_error(
                    "prescan",
                    Some(format!("the blocks checked before the history came do not follow it: {e}")),
                );
                return;
            }
        }
    }

    /// The scan's configuration, with the fork horizon in force.
    fn scan_config(&self) -> ScanConfig {
        let mut cfg = ScanConfig::mainnet_until(self.horizon());
        cfg.workers = (self.params.config.config.ethereum.workers as usize).max(1);
        cfg
    }

    /// Brings the store to the anchor in the configured mode.
    fn advance(&self, clients: &Clients, store: &mut Store, anchor: &FinalizedAnchor) -> Result<(), PortError> {
        let cfg = self.scan_config();
        match self.mode() {
            HistoryChoice::Full => {
                let era1 = self.params.config.config.ethereum.history.era1_dir.clone();
                if let (Some(dir), Some(Era1Step { from, to, done })) =
                    (era1, era1_step(store.last_commit().map(|c| c.to())))
                {
                    let acc = PreMergeAccumulator::mainnet();
                    let total = anchor.number().saturating_sub(HISTORY_START) + 1;
                    let mut done = done;
                    let mut note = |r: &eth::ScanReport| self.set_progress(count_on(&mut done, r), total);
                    let scanned = eth::era1::scan_dir(store, &dir, &acc, &cfg, from, to, &mut note);
                    self.note_store(store);
                    scanned.map_err(era1_failed)?;
                }
                self.scan_to(clients, store, anchor, cfg, HISTORY_START)
            }
            HistoryChoice::Unchecked => {
                if store.last_commit().is_none() {
                    let logs = clients.logs.as_ref().ok_or_else(|| {
                        PortError::Invalid("the unchecked mode needs [ethereum.history] logs servers".into())
                    })?;
                    let to = anchor.number().saturating_sub(UNCHECKED_MARGIN).max(HISTORY_START);
                    eth::history::ingest_unchecked(
                        logs,
                        store,
                        &Schedule::mainnet(),
                        &address_set(),
                        HISTORY_START,
                        to,
                        250_000,
                        |_, _| {},
                    )
                    .map_err(port)?;
                }
                self.scan_to(clients, store, anchor, cfg, HISTORY_START)
            }
            HistoryChoice::Network => {
                // History with neither a confirmed agreement nor a pending
                // one is an import cut short: not held, and not scanned on
                // (`import_agreed` starts it again).
                if store.last_commit().is_none() || (store.agreement().is_none() && self.pending_agreement().is_none())
                {
                    return Ok(());
                }
                self.scan_to(clients, store, anchor, cfg, HISTORY_START)
            }
        }
    }

    fn set_progress(&self, done: u64, total: u64) {
        if let Ok(mut v) = self.view.write() {
            v.scan = Some((done, total));
        }
    }

    fn set_scan(&self, scan: Option<(u64, u64)>) {
        if let Ok(mut v) = self.view.write() {
            v.scan = scan;
            if scan.is_none() {
                v.headers = None;
            }
        }
    }

    /// B145: the scan's count within a segment, `done` of `total`, never
    /// lower than shown (the batches of a segment report from several
    /// threads). A full check's count is its history's state too
    /// ([`history::derive`]).
    fn raise_scan(&self, done: u64, total: u64) {
        if let Ok(mut v) = self.view.write() {
            let shown = v.scan.map_or(0, |(d, _)| d);
            if done <= shown {
                return;
            }
            v.scan = Some((done, total));
        }
    }

    fn set_headers(&self, headers: Option<(u64, u64)>) {
        if let Ok(mut v) = self.view.write() {
            v.headers = headers;
        }
    }

    /// The headers read of a scan's walk, never lower than shown before.
    fn raise_headers(&self, read: u64, of: u64) {
        if let Ok(mut v) = self.view.write() {
            if let Some((shown, _)) = v.headers {
                v.headers = Some((read.max(shown), of));
            }
        }
    }

    fn scan_to(
        &self,
        clients: &Clients,
        store: &mut Store,
        anchor: &FinalizedAnchor,
        cfg: ScanConfig,
        start: u64,
    ) -> Result<(), PortError> {
        let from = store.last_commit().map_or(start, |c| c.to() + 1);
        let total = anchor.number().saturating_sub(start) + 1;
        let state = self.history_state();
        // B82: the blocks after an imported agreement are counted too, apart
        // from the history's state, which stays Imported for the driver. A
        // full or unchecked history held at start counts its first catch-up
        // of the run: a node off for a while shows how far it has to go.
        let first_catch_up = self.mode() != HistoryChoice::Network && !self.caught_up.load(Relaxed);
        let counted = first_catch_up || scan_counted(&state, (anchor.number() + 1).saturating_sub(from));
        if from <= anchor.number() {
            let base = from.saturating_sub(start);
            if counted {
                self.set_scan(Some((base, total)));
            }
            let done = std::sync::atomic::AtomicU64::new(base);
            // B101: the walk links every header from the anchor down to
            // `from` before it reads a block; its count is shown meanwhile.
            let to_link = (anchor.number() + 1).saturating_sub(from);
            if counted {
                self.set_headers(Some((0, to_link)));
            }
            let progress = |p: Progress| {
                if !counted {
                    return;
                }
                match p {
                    // B101: the headers as they come, then as they link;
                    // never back (a wave's ranges come out of order).
                    Progress::Fetched { headers } | Progress::Linked { headers, .. } => {
                        self.raise_headers(headers.min(to_link), to_link)
                    }
                    Progress::Resumed { .. } => {}
                    // B145: the segment under way, batch by batch.
                    Progress::Checked { blocks } => {
                        self.set_headers(None);
                        self.raise_scan(done.load(Relaxed) + blocks, total);
                    }
                    Progress::Committed { stats, .. } => {
                        self.set_headers(None);
                        let n = done.fetch_add(stats.blocks, Relaxed) + stats.blocks;
                        self.set_scan(Some((n, total)));
                    }
                }
            };
            let scanner = Scanner::new(&clients.rpc, cfg).map_err(port)?.with_progress(&progress);
            let scanned = scanner.scan(store, anchor, from, anchor.number());
            self.note_store(store);
            scanned.map_err(port)?;
        }
        // The scan is done. One cut short returned above and keeps its count:
        // the next poll goes on from the last block committed. A full or
        // unchecked history is held from here, also after a restart.
        if self.mode() != HistoryChoice::Network {
            self.mark_full_done();
        }
        self.caught_up.store(true, Relaxed);
        self.set_scan(None);
        Ok(())
    }

    /// Records when this node first saw each day's B_N + 1 final.
    fn note_finality(&self, store: &Store, anchor: &FinalizedAnchor) {
        // The stamp is the time the clock vouches for now. Only when nothing
        // does is it the clock's own reading, marked raw, which the node
        // corrects at the input. So the clock set ahead or behind, or set
        // again or restarted before the input, moves no stamp.
        let vouched = self.params.clock.stamp_now();
        let now = vouched.unwrap_or_else(|| self.params.clock.now());
        let mut changed = false;
        if let Ok(mut v) = self.view.write() {
            for (day, b) in store.boundaries() {
                if b.number() < anchor.number() && !v.finalized_at.contains_key(day) {
                    v.finalized_at.insert(*day, now);
                    if vouched.is_some() {
                        v.finality_vouched.insert(*day);
                    } else {
                        v.finality_vouched.remove(day);
                    }
                    changed = true;
                }
            }
            if changed {
                // The stamps first, then the days vouched for: a stamp whose
                // mark didn't land, a crash between the two, or a release
                // that kept no list reads as raw, which the node corrects.
                let text = serde_json::to_string(&v.finalized_at).unwrap_or_default();
                if write_whole(&self.finalized_path(), &text) {
                    // Each mark with its stamp: a mark counts only for the
                    // same stamp, so a day stamped again raw (its file lost)
                    // is never read as vouched for by an old mark.
                    let marks: BTreeMap<u64, u64> =
                        v.finality_vouched.iter().filter_map(|d| v.finalized_at.get(d).map(|t| (*d, *t))).collect();
                    write_whole(&self.finality_vouched_path(), &serde_json::to_string(&marks).unwrap_or_default());
                }
            }
        }
    }

    fn source_evidence(&self, clients: &Clients, anchor: &FinalizedAnchor) -> SourceEvidence {
        let own = self.poll_sm.own_node();
        let servers: Vec<String> = (0..clients.rpc.len()).map(|i| clients.rpc.endpoint(i).name.clone()).collect();
        match own.filter(|o| o.ok) {
            Some(o) => SourceEvidence {
                class: SourceClass::OwnNode,
                source_text: o.source_text,
                anchor_number: anchor.number(),
                anchor_hash: anchor.hash().0,
                servers,
            },
            None => {
                // The servers are mixed at random (D154): the one whose
                // answers passed the most checks since the node started is
                // the data server named (D159). A server that answered only
                // errors, or data that failed a check, supplied none (B113,
                // ETH-02); its traffic stays a diagnostic.
                let first = (0..clients.rpc.len())
                    .max_by_key(|&i| (clients.rpc.share(i).accepted, std::cmp::Reverse(i)))
                    .unwrap_or(0);
                let name = clients.rpc.endpoint(first).name.clone();
                let host = clients.servers.iter().find(|s| s.name == name).map(|s| s.host.clone()).unwrap_or_default();
                SourceEvidence {
                    class: SourceClass::Verified,
                    source_text: registrable_domain(&host),
                    anchor_number: anchor.number(),
                    anchor_hash: anchor.hash().0,
                    servers,
                }
            }
        }
    }

    /// The floors of `prepared` at its B_N: from the store, or read and
    /// kept.
    fn floors<H: eth::history::History>(
        &self,
        clients: &Clients,
        store: &mut Store,
        prepared: &eth::canonical::Prepared<H>,
    ) -> Result<eth::store::FloorRecord, DataError> {
        let day = prepared.day();
        if let Some(f) = store.floors(day) {
            if f.block_hash() == prepared.cutoff().hash() {
                return Ok(f.clone());
            }
        }
        let f = eth::floors::read_floors(&clients.archive, &Schedule::mainnet(), prepared)
            .map_err(|e| DataError::Waiting(WaitReason::WaitingSource, format!("the floors at B_N: {e}")))?;
        store.put_floors(&f).map_err(|e| DataError::Port(port(e)))?;
        Ok(f)
    }
}

impl EthSource {
    /// The input of cycle `day` ([`DataSource::cycle_input`] before the
    /// chain-time check of its waits).
    fn prepare_input(&self, day: u32) -> Result<Prepared<CycleData>, DataError> {
        // The day's consolidation source first: a day that waits for the
        // 6529 chain reads nothing from the store.
        let consolidation = crate::consolidation_of(self.consolidations.as_ref(), day)?;
        let clients = self.clients().map_err(DataError::Port)?;
        let (anchor, finalized_at, vouched) = {
            let v = self.view.read().map_err(|_| DataError::Port(PortError::Io("a poisoned lock".into())))?;
            (v.anchor, v.finalized_at.get(&u64::from(day)).copied(), v.finality_vouched.contains(&u64::from(day)))
        };
        let Some(anchor) = anchor else {
            // After a restart past the horizon in force the light client sets
            // no anchor: it syncs nothing past it. A day whose
            // t_N is at or past that horizon can't be read with one either:
            // it waits for finality as it does with one, so the node keeps
            // its "not final" for the LATE window (P53 §10.2). A devnet's own
            // Ethereum has no fork date.
            if self.network.is_mainnet() && u64::from(day) * 86_400 >= self.horizon() {
                return Err(DataError::Waiting(WaitReason::WaitingFinality, PAST_HORIZON_WORDS.into()));
            }
            return Err(DataError::Waiting(WaitReason::WaitingSource, "no finalized anchor yet".into()));
        };
        let mut guard = self.store_guard();
        let store = guard
            .as_mut()
            .ok_or_else(|| DataError::Waiting(WaitReason::WaitingSource, "the data source is not started".into()))?;
        let d = u64::from(day);
        let boundary = cutoff_from_store(store, d).map_err(prepare_error)?;
        let previous = d.checked_sub(1).and_then(|p| store.boundary(p)).copied();
        let input = match self.mode() {
            HistoryChoice::Full => {
                let p = prepare_checked(store, d, self.horizon()).map_err(prepare_error)?;
                let floors = self.floors(&clients, store, &p)?;
                CycleData::FullCheck(p.finish(floors).map_err(prepare_error)?)
            }
            HistoryChoice::Unchecked => {
                let logs = store.logs(HISTORY_START, boundary.number()).map_err(prepare_error)?;
                let p = prepare_unchecked(logs, boundary, previous).map_err(prepare_error)?;
                let floors = self.floors(&clients, store, &p)?;
                CycleData::Unchecked(p.finish(floors).map_err(prepare_error)?)
            }
            HistoryChoice::Network => {
                let agreed = store.agreement().copied().or_else(|| self.pending_agreement()).ok_or_else(|| {
                    DataError::Waiting(WaitReason::WaitingHistory, "waiting for the network's agreement".into())
                })?;
                if d <= agreed.day {
                    // The agreed cycle from the bundle alone: to reproduce
                    // the agreed root, never to sign.
                    let p = prepare_proof_anchored(store, d, self.horizon()).map_err(prepare_error)?;
                    let floors = self.floors(&clients, store, &p)?;
                    CycleData::AgreedBundle(p.finish(floors).map_err(prepare_error)?)
                } else if store.agreement().is_none() {
                    return Err(DataError::Waiting(
                        WaitReason::WaitingHistory,
                        format!("the agreed root of cycle {} is not reproduced yet", agreed.day),
                    ));
                } else {
                    let p = prepare_network_agreed(store, d, self.horizon()).map_err(prepare_error)?;
                    let floors = self.floors(&clients, store, &p)?;
                    CycleData::NetworkAgreed(p.finish(floors).map_err(prepare_error)?)
                }
            }
        };
        let kind = input.kind();
        // Not seen final by a poll yet (an input asked first): stamped now,
        // as a poll would.
        let (finalized_unix, finality_raw) = match finalized_at {
            Some(t) => (t, !vouched),
            None => match self.params.clock.stamp_now() {
                Some(t) => (t, false),
                None => (self.params.clock.now(), true),
            },
        };
        Ok(Prepared {
            day,
            input: Arc::new(input),
            kind,
            cutoff: cutoff_of(&boundary),
            previous_cutoff: previous.as_ref().map(cutoff_of),
            source: self.source_evidence(&clients, &anchor),
            finalized_unix,
            finality_raw,
            consolidation,
        })
    }
}

/// Whether a scan shows its progress ("checking blocks") in the state: not
/// when the history is held and only follows the chain (the few blocks
/// since the last poll are not a check of the history, and the status
/// would flick to "checking" and back on every poll), and not while an
/// imported agreement waits for its root (the status shows that).
pub fn scan_shows_progress(state: &HistoryState) -> bool {
    !matches!(state, HistoryState::Held { .. } | HistoryState::Imported { .. })
}

/// The fewest blocks a scan after an imported agreement reads for its
/// count to be kept ([`scan_counted`]): about 3 hours of the chain. The
/// polls after that scan read a few blocks each, and their counts would
/// flash on the page.
pub const SCAN_COUNTED_BLOCKS: u64 = 1_000;

/// Whether a scan's count is kept for [`DataSource::scan_progress`] (B82),
/// with `to_read` blocks to read: a scan that shows its progress in the
/// state ([`scan_shows_progress`]), and the scan of the blocks after an
/// imported agreement, which the driver waits for before it rebuilds the
/// agreed day, when it reads at least [`SCAN_COUNTED_BLOCKS`]. Never one
/// that follows the chain once the history is held.
pub fn scan_counted(state: &HistoryState, to_read: u64) -> bool {
    match state {
        HistoryState::Held { .. } => false,
        HistoryState::Imported { .. } => to_read >= SCAN_COUNTED_BLOCKS,
        _ => true,
    }
}

/// The chain time of a finalized anchor: after the merge an execution
/// block's timestamp is its beacon slot's start, so the light client's
/// finalized beacon slot dates the finalized execution block without the
/// local clock. `None` for an anchor the caller assumed.
pub fn anchor_chain_time(anchor: &FinalizedAnchor) -> Option<u64> {
    match anchor.source() {
        eth::anchor::AnchorSource::LightClient { beacon_slot, .. } => {
            Some(MAINNET_BEACON_GENESIS.saturating_add(beacon_slot.saturating_mul(12)))
        }
        eth::anchor::AnchorSource::Assumed => None,
    }
}

/// "B_N + 1 not final" by chain time (conformance I1, G2): only while the
/// light client's finalized execution block is stamped before `t_N`. Once
/// it is at or past `t_N`, B_N + 1 (the first block stamped at or after
/// `t_N`) is final, and a wait is the scan's, not finality's: the node,
/// which judges LATE from its own "not final" near `t_N + 18 h` (P53
/// §10.2), must not read a slow catch-up after a restart as a finality
/// stall.
pub fn finality_wait(e: DataError, anchor_time: Option<u64>, t_n: u64) -> DataError {
    match e {
        DataError::Waiting(WaitReason::WaitingFinality, m) if anchor_time.is_some_and(|a| a >= t_n) => {
            DataError::Waiting(
                WaitReason::WaitingSource,
                format!("B_N + 1 is final; the checked scan has not reached it yet ({m})"),
            )
        }
        other => other,
    }
}

/// Cycle `day`'s input once more from `store` alone, as `kind`, for the 6529
/// chain's TDH day (the backfill of the TDH days the chain lacks): B_N and
/// B_(N-1) from the store's cutoff witnesses, the floors it kept at B_N,
/// and nothing else: no server, no anchor, no clock. Its segments are read
/// by `horizon`, the fork horizon in force. Only a full check, or the
/// network's agreement past the agreed cycle; any other kind never carries
/// a chain day.
///
/// # Errors
///
/// A kind not taken, an agreed cycle or one before it, no B_(N-1), no
/// floors at B_N, or the store's own refusal of the input.
pub fn past_input_from(
    store: &Store,
    day: u32,
    kind: HistoryKind,
    horizon: u64,
) -> Result<Prepared<CycleData>, DataError> {
    let refused = |m: String| DataError::Port(PortError::Refused(m));
    past_kind_taken(day, kind, store.agreement().map(|a| a.day)).map_err(refused)?;
    let d = u64::from(day);
    let boundary = cutoff_from_store(store, d).map_err(prepare_error)?;
    let previous = d
        .checked_sub(1)
        .and_then(|p| store.boundary(p))
        .copied()
        .ok_or_else(|| refused(format!("the store keeps no B_(N-1) for cycle {day}")))?;
    let floors_at = |b: &Boundary| {
        store
            .floors(d)
            .filter(|f| f.block_hash() == b.hash())
            .cloned()
            .ok_or_else(|| refused(format!("the store keeps no floors at cycle {day}'s B_N")))
    };
    let input = match kind {
        HistoryKind::FullCheck => {
            let p = prepare_checked(store, d, horizon).map_err(prepare_error)?;
            let floors = floors_at(p.cutoff())?;
            CycleData::FullCheck(p.finish(floors).map_err(prepare_error)?)
        }
        HistoryKind::NetworkAgreed => {
            let p = prepare_network_agreed(store, d, horizon).map_err(prepare_error)?;
            let floors = floors_at(p.cutoff())?;
            CycleData::NetworkAgreed(p.finish(floors).map_err(prepare_error)?)
        }
        // past_kind_taken refused the rest.
        other => return Err(refused(format!("a {other:?} history is never worked out again for the chain"))),
    };
    Ok(Prepared {
        day,
        input: Arc::new(CycleData::Recomputed(crate::Past(Arc::new(input)))),
        kind,
        cutoff: cutoff_of(&boundary),
        previous_cutoff: Some(cutoff_of(&previous)),
        source: SourceEvidence {
            class: SourceClass::Verified,
            source_text: "stored history".into(),
            anchor_number: 0,
            anchor_hash: [0; 32],
            servers: vec![],
        },
        finalized_unix: 0,
        finality_raw: false,
        consolidation: tdh_core::consolidation::Source::Events,
    })
}

/// Whether cycle `day`'s input may be built again as `kind`, the store
/// holding the agreement of cycle `agreed` if any: a full check, or the
/// network's agreement past the agreed cycle. An agreed cycle's day comes
/// from the bundle alone, which never carries the chain's day.
fn past_kind_taken(day: u32, kind: HistoryKind, agreed: Option<u64>) -> Result<(), String> {
    match (kind, agreed) {
        (HistoryKind::FullCheck, _) => Ok(()),
        (HistoryKind::NetworkAgreed, Some(m)) if u64::from(day) > m => Ok(()),
        (HistoryKind::NetworkAgreed, Some(m)) => {
            Err(format!("cycle {day} is at or before the agreed cycle {m}, whose day comes from the bundle alone"))
        }
        (HistoryKind::NetworkAgreed, None) => Err(format!("cycle {day} is network-agreed, and no agreement is held")),
        (other, _) => Err(format!("a {other:?} history is never worked out again for the chain")),
    }
}

fn prepare_error(e: eth::Error) -> DataError {
    if e.is_schema_pause() {
        return DataError::NoResult(NotSignedReason::UnknownFormat, e.to_string());
    }
    match e {
        eth::Error::Waiting(m) => DataError::Waiting(WaitReason::WaitingFinality, m),
        eth::Error::InputInvalid(m) => DataError::NoResult(NotSignedReason::InputInvalid, m),
        eth::Error::Store(m) => DataError::Waiting(WaitReason::WaitingHistory, m),
        other => DataError::Waiting(WaitReason::WaitingSource, other.to_string()),
    }
}

impl DataSource for EthSource {
    type Input = CycleData;

    fn start(&self) -> Result<(), PortError> {
        // The configuration's servers and checkpoint, the store: nothing
        // here asks a server (B118). The light client starts in `poll`.
        self.clients()?;
        self.given_checkpoint()?;
        if self.reading_only {
            let (_, fx) = self.light_sm.step(light::Event::Start { unix: self.params.clock.now() });
            self.perform(&fx);
            return Ok(());
        }
        // A store that won't open (another program holds it, a damaged
        // file) does not stop the start, and with it the page: the source
        // goes on without it, says so, and opens it again at each poll
        // ([`poll`]).
        let _ = self.open_store();
        if let Ok(text) = std::fs::read_to_string(self.finalized_path()) {
            if let Ok(m) = serde_json::from_str::<BTreeMap<u64, u64>>(&text) {
                // Only the days marked vouched for with this very stamp: any
                // other stamp, an older release's among them, is raw.
                let vouched: BTreeSet<u64> = std::fs::read_to_string(self.finality_vouched_path())
                    .ok()
                    .and_then(|t| serde_json::from_str::<BTreeMap<u64, u64>>(&t).ok())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|(d, t)| m.get(d) == Some(t))
                    .map(|(d, _)| d)
                    .collect();
                if let Ok(mut v) = self.view.write() {
                    v.finalized_at = m;
                    v.finality_vouched = vouched;
                }
            }
        }
        let (_, fx) = self.light_sm.step(light::Event::Start { unix: self.params.clock.now() });
        self.perform(&fx);
        Ok(())
    }

    fn connecting(&self) -> Option<node_api::ports::SourceConnecting> {
        let c = self.light_sm.view().connecting?;
        Some(node_api::ports::SourceConnecting {
            since_unix: c.since_unix,
            tried: c.tried,
            of: c.of,
            rounds: c.rounds,
            next_try_unix: c.next_try_unix,
            last_error: c.last_error,
            why: c.why,
        })
    }

    fn poll(&self, _now: u64) -> Result<DataStatus, PortError> {
        if self.closed.load(Relaxed) {
            return Err(PortError::Refused(CLOSED.into()));
        }
        // A store lock a panic poisoned, or a store a write left refusing
        // writes (an import's, a confirmation's, a floor's), is found now,
        // so this poll opens the store again, not the next one. A store
        // held by an import under way is not waited for here.
        if self.store.is_poisoned() {
            drop(self.store_guard());
        } else if let Ok(g) = self.store.try_lock() {
            let refusing = g.as_ref().is_some_and(Store::is_poisoned);
            drop(g);
            if refusing {
                let lost = poll::Event::StoreLost { fault: poll::StoreFault::Poisoned };
                self.poll_sm.step(lost, self.params.clock.now());
            }
        }
        if self.reading_only {
            return match self.poll_once() {
                Ok(()) => Ok(self.status()),
                Err(Failed { stage, err }) => {
                    self.poll_sm.step(poll::Event::PollFailed { stage }, self.params.clock.now());
                    Err(err)
                }
            };
        }
        // A poll that panicked mid-scan left the flag set; no scan runs now.
        self.scanning.store(false, Relaxed);
        let now = self.params.clock.now();
        if self.poll_sm.step(poll::Event::PollStarted, now).contains(&poll::Effect::Reopen) {
            self.reopen();
        }
        match self.poll_once() {
            Ok(()) => Ok(self.status()),
            Err(Failed { stage, err }) => {
                self.poll_sm.step(poll::Event::PollFailed { stage }, self.params.clock.now());
                Err(err)
            }
        }
    }

    fn cycle_input(&self, day: u32) -> Result<Prepared<CycleData>, DataError> {
        let anchor_time = self.view.read().ok().and_then(|v| v.anchor.as_ref().and_then(anchor_chain_time));
        let t_n = u64::from(day) * 86_400;
        self.prepare_input(day).map_err(|e| finality_wait(e, anchor_time, t_n))
    }

    /// [`past_input_from`] on this source's store, taken within
    /// [`served::STORE_WAIT`] as the history pages take it, and held while
    /// the input is read and its history hashed: as long as the daily
    /// path's own input reading (3-4 s on a mainnet store), during which the
    /// poll and the history pages wait. Never during the computation, which
    /// [`crate::recompute`] runs after the store is let go.
    fn past_input(&self, day: u32, kind: HistoryKind) -> Result<Prepared<CycleData>, DataError> {
        if self.closed.load(Relaxed) {
            return Err(DataError::Port(PortError::Refused(CLOSED.into())));
        }
        // A store a panicking writer left is the daily path's to reopen
        // (store_guard); nothing is read from it here.
        if self.store.is_poisoned() {
            return Err(DataError::Waiting(WaitReason::WaitingSource, "the store is being opened again".into()));
        }
        let guard = served::lock_within(&self.store, served::STORE_WAIT, "the store").map_err(DataError::Port)?;
        let store = guard
            .as_ref()
            .ok_or_else(|| DataError::Waiting(WaitReason::WaitingSource, "the data source is not started".into()))?;
        // It only reads, so a panic in it leaves the store as it was: caught
        // here, while the guard is held, it never poisons the daily path's
        // store.
        let consolidation = crate::consolidation_of(self.consolidations.as_ref(), day)?;
        let horizon = self.horizon();
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| past_input_from(store, day, kind, horizon)))
            .unwrap_or_else(|_| {
                Err(DataError::Port(PortError::Refused(format!("building cycle {day}'s input again panicked"))))
            })
            .map(|p| Prepared { consolidation, ..p })
    }

    fn block_is_canonical(&self, number: u64, hash: &B32) -> Result<bool, PortError> {
        let anchor = self
            .view
            .read()
            .ok()
            .and_then(|v| v.anchor)
            .ok_or(PortError::Unavailable("no finalized anchor yet".into()))?;
        if number > anchor.number() {
            return Err(PortError::Unavailable(format!("block {number} is not finalized here yet")));
        }
        if number == anchor.number() {
            return Ok(anchor.hash().0 == *hash);
        }
        if let Some(h) = self.view.read().ok().and_then(|v| v.canonical.get(&number).copied()) {
            return Ok(h.0 == *hash);
        }
        if let Ok(guard) = self.store.try_lock() {
            if let Some(store) = guard.as_ref() {
                let known = store
                    .boundaries()
                    .values()
                    .find(|b| b.number() == number)
                    .map(Boundary::hash)
                    .or_else(|| store.commits().iter().find(|c| c.to() == number).map(eth::store::Commit::to_hash));
                if let Some(h) = known {
                    return Ok(h.0 == *hash);
                }
            }
        }
        if anchor.number() - number >= CANONICAL_LINK_MAX {
            return Err(PortError::Unavailable(format!(
                "block {number} is more than {CANONICAL_LINK_MAX} blocks below the anchor"
            )));
        }
        // Link only the gap to the nearest block above it already linked
        // (every cached hash is canonical: it was linked to an anchor), and
        // keep every hash the link passes (security review M7: a grant with
        // a deep reference block costs its headers once, not on every check).
        let top = self
            .view
            .read()
            .ok()
            .and_then(|v| v.canonical.range(number + 1..).next().map(|(n, h)| (*n, *h)))
            .filter(|(n, _)| *n < anchor.number())
            .map_or(anchor, |(n, h)| FinalizedAnchor::assumed(n, h));
        let gap = top.number() - number;
        let _turn = if gap > CANONICAL_LINK_SHALLOW {
            match self.deep_link.try_lock() {
                Ok(g) => Some(g),
                Err(_) => {
                    return Err(PortError::Unavailable(format!(
                        "block {number} is {gap} blocks below the nearest linked one, and another deep link runs"
                    )))
                }
            }
        } else {
            None
        };
        let clients = self.clients()?;
        let mut cfg = self.scan_config();
        cfg.keep_headers = gap + 1;
        // The check during the download holds the prescan's lock for its
        // whole run; a long scan of the store's (a joiner's, a full check's)
        // counts its blocks. A held node's scan of the few blocks of a poll
        // does neither, so its deep links keep their pace.
        let long_check =
            self.prescan.try_lock().is_err() || (self.scan_progress().is_some() && self.scanning.load(Relaxed));
        if gap > CANONICAL_LINK_SHALLOW && long_check {
            cfg.workers = cfg.workers.min(CANONICAL_LINK_WORKERS_BUSY);
        }
        let headers = Scanner::new(&clients.rpc, cfg).map_err(port)?.link_range(&top, number).map_err(port)?;
        let linked = headers.first().map(ethverify::Header::hash).ok_or(PortError::Unavailable("no header".into()))?;
        if let Ok(mut v) = self.view.write() {
            let floor = anchor.number().saturating_sub(CANONICAL_LINK_MAX);
            v.canonical.retain(|n, _| *n >= floor);
            for h in &headers {
                v.canonical.insert(h.number(), h.hash());
            }
        }
        Ok(linked.0 == *hash)
    }

    /// The chain id this source reads (mainnet's 1, or a devnet's own with
    /// `[devnet.ethereum]`), once its execution servers answered
    /// `eth_chainId` with it. The class is the polls' (`poll::Class`).
    fn eth_chain(&self) -> Option<(u64, u8)> {
        let class = match self.poll_sm.view().class? {
            poll::Class::OwnNode => 1,
            poll::Class::Verified => 2,
        };
        self.view.read().ok()?.anchor.as_ref()?;
        let seen = *self.chain_seen.lock().unwrap_or_else(PoisonError::into_inner);
        (self.chain_id != 0 && seen == Some(self.chain_id)).then_some((self.chain_id, class))
    }

    /// The headers from the nearest linked block above `number` (or the
    /// anchor) down to it, linked by parent hash as `block_is_canonical`
    /// links them, each hash kept; `number`'s header gives the head.
    fn eth_head(&self, number: u64) -> Result<Option<node_api::ports::EthHeadRead>, PortError> {
        let anchor = self
            .view
            .read()
            .ok()
            .and_then(|v| v.anchor)
            .ok_or(PortError::Unavailable("no finalized anchor yet".into()))?;
        if number > anchor.number() {
            return Ok(None);
        }
        if anchor.number() - number >= CANONICAL_LINK_MAX {
            return Err(PortError::Unavailable(format!(
                "block {number} is more than {CANONICAL_LINK_MAX} blocks below the anchor"
            )));
        }
        let top = self
            .view
            .read()
            .ok()
            .and_then(|v| v.canonical.range(number + 1..).next().map(|(n, h)| (*n, *h)))
            .filter(|(n, _)| *n < anchor.number())
            .map_or(anchor, |(n, h)| FinalizedAnchor::assumed(n, h));
        let clients = self.clients()?;
        let mut cfg = self.scan_config();
        cfg.keep_headers = top.number() - number + 1;
        let headers = Scanner::new(&clients.rpc, cfg).map_err(port)?.link_range(&top, number).map_err(port)?;
        let h = headers.first().filter(|h| h.number() == number).ok_or(PortError::Unavailable("no header".into()))?;
        if let Ok(mut v) = self.view.write() {
            let floor = anchor.number().saturating_sub(CANONICAL_LINK_MAX);
            v.canonical.retain(|n, _| *n >= floor);
            for x in &headers {
                v.canonical.insert(x.number(), x.hash());
            }
        }
        Ok(Some(node_api::ports::EthHeadRead {
            number,
            hash: h.hash().0,
            state_root: h.state_root().0,
            receipts_root: h.receipts_root().0,
            timestamp: h.timestamp(),
        }))
    }

    /// The logs of `accounts` in `from..=to`: the headers from the nearest
    /// linked block above `to` (or the anchor) down to `from`, linked as
    /// `eth_head` links them, then each block the blooms don't rule out by
    /// its checked receipts and transactions (`Scanner::logs_of_linked`).
    /// The last range read is kept. A range from block 0 is an invalid
    /// request, with or without an anchor: the blocks read follow a head,
    /// and an empty answer would say block 0 and the blocks after it hold
    /// no logs.
    fn eth_logs(
        &self,
        from: u64,
        to: u64,
        accounts: &[[u8; 20]],
    ) -> Result<Option<Vec<node_api::ports::EthLogRead>>, PortError> {
        if from == 0 {
            return Err(PortError::Invalid("no block 0 follows a head; no logs read".into()));
        }
        let anchor = self
            .view
            .read()
            .ok()
            .and_then(|v| v.anchor)
            .ok_or(PortError::Unavailable("no finalized anchor yet".into()))?;
        if to > anchor.number() {
            return Ok(None);
        }
        if from > to || accounts.is_empty() {
            return Ok(Some(Vec::new()));
        }
        let key = (from, to, accounts.to_vec());
        if let Some((k, logs)) = self.logs_read.lock().unwrap_or_else(PoisonError::into_inner).as_ref() {
            if *k == key {
                return Ok(Some(logs.clone()));
            }
        }
        let top = self
            .view
            .read()
            .ok()
            .and_then(|v| v.canonical.range(to + 1..).next().map(|(n, h)| (*n, *h)))
            .filter(|(n, _)| *n < anchor.number())
            .map_or(anchor, |(n, h)| FinalizedAnchor::assumed(n, h));
        if top.number() - from >= CANONICAL_LINK_MAX {
            return Err(PortError::Unavailable(format!(
                "block {from} is more than {CANONICAL_LINK_MAX} blocks below a linked block"
            )));
        }
        let clients = self.clients()?;
        let mut cfg = self.scan_config();
        cfg.keep_headers = top.number() - from + 1;
        cfg.addresses = accounts.iter().map(|a| ethverify::Address::from(*a)).collect();
        let scanner = Scanner::new(&clients.rpc, cfg).map_err(port)?;
        let headers = scanner.link_range(&top, from).map_err(port)?;
        let within: Vec<_> = headers.into_iter().filter(|h| (from..=to).contains(&h.number())).collect();
        let logs: Vec<node_api::ports::EthLogRead> = scanner
            .logs_of_linked(&within)
            .map_err(port)?
            .into_iter()
            .map(|l| node_api::ports::EthLogRead {
                account: <[u8; 20]>::from(l.address),
                block_number: l.block_number,
                log_index: l.log_index,
                topics: l.topics.iter().map(|t| t.0).collect(),
                data: l.data.to_vec(),
            })
            .collect();
        *self.logs_read.lock().unwrap_or_else(PoisonError::into_inner) = Some((key, logs.clone()));
        Ok(Some(logs))
    }

    /// The prove route's data (rule version 13, `chain_api::eth_prove`),
    /// from this source's own servers. The block's header and, when asked,
    /// the headers from `headers_from` down to it are linked by parent hash
    /// to the finalized anchor, as `eth_head` links them; a receipt's path
    /// comes from rebuilding the block's receipts trie to its receiptsRoot
    /// (`ethverify::proofs::receipt_proof`). The proofs and the code are
    /// given as the servers gave them, a HISTORY reach's at its anchor too:
    /// the route walks every proof from the roots of the headers the chain
    /// holds or it linked, and hashes the code, before it drafts anything.
    /// A block above the finalized anchor is refused (`not_final`).
    fn eth_proof_inputs(
        &self,
        ask: &node_api::ports::EthProofAsk,
    ) -> Result<node_api::ports::EthProofInputs, PortError> {
        let clients = self.clients()?;
        // On first use, whether the servers prove state at the finalized
        // block at all (`eth_proof_window`), asked in the background.
        let _ = self.eth_proof_window();
        // The prove routes' own client (`Clients::prove`); a request from
        // outside the node takes each read from the node's budget for others
        // first (`take_reads`), and is refused before any server is asked
        // once it is used.
        let call = |m: &str, p: Value| clients.prove.call(m, p).map_err(port);
        // A state read (`eth_getProof`, `eth_getCode`) at block `at`: refused
        // `state_not_held` (the route's 409) when the servers no longer keep
        // its state, not UNAVAILABLE.
        let state_call = |m: &str, p: Value, at: u64| {
            clients.prove.call(m, p).map_err(|e| {
                if state_pruned(&e) {
                    PortError::Refused(format!("state_not_held: block {at}"))
                } else {
                    port(e)
                }
            })
        };
        let qty = |v: &Value, what: &str| -> Result<u64, PortError> {
            v.as_str()
                .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .ok_or_else(|| PortError::Unavailable(format!("the server's {what} isn't a quantity")))
        };
        let bytes = |v: &Value, what: &str| -> Result<Vec<u8>, PortError> {
            let s = v.as_str().ok_or_else(|| PortError::Unavailable(format!("the server's {what} isn't hex")))?;
            let s = s.trim_start_matches("0x");
            if s.len() % 2 != 0 {
                return Err(PortError::Unavailable(format!("the server's {what} isn't whole bytes")));
            }
            (0..s.len() / 2)
                .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
                .map_err(|_| PortError::Unavailable(format!("the server's {what} isn't hex")))
        };
        let hex0x = |b: &[u8]| -> String { format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()) };
        // A receipt's block and place, from its transaction.
        let (number, tx_index) = match ask.tx {
            Some(tx) => {
                take_reads(ask, 1)?;
                let r = call("eth_getTransactionReceipt", serde_json::json!([hex0x(&tx)]))?;
                if r.is_null() {
                    return Err(PortError::Refused(format!("no transaction {} on this source's chain", hex0x(&tx))));
                }
                let i = qty(&r["transactionIndex"], "transactionIndex")?;
                let i = u16::try_from(i).map_err(|_| PortError::Refused(format!("transaction index {i}")))?;
                (qty(&r["blockNumber"], "blockNumber")?, Some(i))
            }
            None => (ask.number.ok_or_else(|| PortError::Refused("no block asked".into()))?, None),
        };
        let anchor = self
            .view
            .read()
            .ok()
            .and_then(|v| v.anchor)
            .ok_or(PortError::Unavailable("no finalized anchor yet".into()))?;
        let high = ask.headers_from.unwrap_or(number).max(number);
        if high > anchor.number() {
            return Err(PortError::Refused(format!(
                "not_final: block {high} is above the finalized block {}",
                anchor.number()
            )));
        }
        if anchor.number() - number >= CANONICAL_LINK_MAX {
            return Err(PortError::Refused(format!(
                "block {number} is more than {CANONICAL_LINK_MAX} blocks below the finalized block"
            )));
        }
        // The headers from `number` up to `high`, linked to the anchor.
        let top = self
            .view
            .read()
            .ok()
            .and_then(|v| v.canonical.range(high..).next().map(|(n, h)| (*n, *h)))
            .filter(|(n, _)| *n < anchor.number())
            .map_or(anchor, |(n, h)| FinalizedAnchor::assumed(n, h));
        let mut cfg = self.scan_config();
        cfg.keep_headers = top.number() - number + 1;
        take_reads(ask, cfg.keep_headers.div_ceil(node_api::ports::ETH_READ_BATCH))?;
        let headers = Scanner::new(&clients.prove, cfg).map_err(port)?.link_range(&top, number).map_err(port)?;
        let first =
            headers.first().filter(|h| h.number() == number).ok_or(PortError::Unavailable("no header".into()))?;
        let receipts_root = first.receipts_root();
        let mut out = node_api::ports::EthProofInputs {
            number,
            finalized: anchor.number(),
            header: first.rlp().to_vec(),
            ..Default::default()
        };
        if ask.headers_from.is_some() {
            out.chain = headers.iter().filter(|h| h.number() <= high).rev().map(|h| h.rlp().to_vec()).collect();
        }
        if let Some(a) = ask.account {
            take_reads(ask, 1 + u64::from(ask.code))?;
            let slots: Vec<String> = ask.slots.iter().map(|s| hex0x(s)).collect();
            let v = state_call("eth_getProof", serde_json::json!([hex0x(&a), slots, format!("0x{number:x}")]), number)?;
            let proof = ethverify::json::account_proof_from_json(&v)
                .map_err(|e| PortError::Unavailable(format!("the server's account proof: {e}")))?;
            if proof.address.as_slice() != a.as_slice() {
                return Err(PortError::Unavailable("the server proved another account".into()));
            }
            out.account_proof = proof.account_proof.iter().map(|n| n.to_vec()).collect();
            for s in &ask.slots {
                let sp =
                    proof.storage_proof.iter().find(|x| x.key.as_slice() == s.as_slice()).ok_or_else(|| {
                        PortError::Unavailable(format!("the server gave no proof of slot {}", hex0x(s)))
                    })?;
                out.storage_proofs.push(sp.proof.iter().map(|n| n.to_vec()).collect());
            }
            if ask.code {
                let c = state_call("eth_getCode", serde_json::json!([hex0x(&a), format!("0x{number:x}")]), number)?;
                out.code = Some(bytes(&c, "code")?);
            }
        }
        // A HISTORY reach's account and slot at its anchor, a header the
        // chain holds: the route walks them from the anchor's state root.
        if let Some(hs) = ask.history {
            take_reads(ask, 1)?;
            let at = format!("0x{:x}", hs.number);
            let v =
                state_call("eth_getProof", serde_json::json!([hex0x(&hs.account), [hex0x(&hs.slot)], at]), hs.number)?;
            let proof = ethverify::json::account_proof_from_json(&v)
                .map_err(|e| PortError::Unavailable(format!("the server's history proof: {e}")))?;
            if proof.address.as_slice() != hs.account.as_slice() {
                return Err(PortError::Unavailable("the server proved another account".into()));
            }
            out.history_account = proof.account_proof.iter().map(|n| n.to_vec()).collect();
            let sp = proof
                .storage_proof
                .iter()
                .find(|x| x.key.as_slice() == hs.slot.as_slice())
                .ok_or_else(|| PortError::Unavailable("the server gave no proof of the history slot".into()))?;
            out.history_slot = sp.proof.iter().map(|n| n.to_vec()).collect();
        }
        if let Some(i) = tx_index {
            take_reads(ask, 1 + u64::from(ask.tx.is_some()))?;
            // The asked hash is the transaction at `i`: the block's
            // transactions rebuild the linked header's transactionsRoot, so
            // the receipt at `i` is that transaction's.
            if let Some(tx) = ask.tx {
                let at = eth::api::BlockRef { number, hash: first.hash() };
                let txs = clients
                    .prove
                    .first_ok(&format!("transactions of block {number}"), "eth_getBlockByNumber", |ep| {
                        eth::api::block_transactions(&clients.prove, ep, at)
                    })
                    .map_err(port)?;
                let verified = ethverify::verify_transactions(first, &txs)
                    .map_err(|e| PortError::Unavailable(format!("block {number}'s transactions: {e}")))?;
                if verified.get(usize::from(i)).map(|v| v.hash.as_slice()) != Some(tx.as_slice()) {
                    return Err(PortError::Unavailable(format!(
                        "block {number}'s transaction {i} isn't {}: the server's receipt is another transaction's",
                        hex0x(&tx)
                    )));
                }
            }
            let v = call("eth_getBlockReceipts", serde_json::json!([format!("0x{number:x}")]))?;
            let list =
                v.as_array().ok_or_else(|| PortError::Unavailable("the server's receipts aren't a list".into()))?;
            let receipts = ethverify::json::receipts_from_json(list)
                .map_err(|e| PortError::Unavailable(format!("the server's receipts: {e}")))?;
            let nodes =
                ethverify::proofs::receipt_proof(&receipts, usize::from(i), receipts_root).ok_or_else(|| {
                    PortError::Unavailable(format!("block {number}'s receipts don't rebuild its receiptsRoot"))
                })?;
            out.receipt = Some(node_api::ports::EthReceiptPath {
                tx_index: i,
                nodes: nodes.iter().map(|n| n.to_vec()).collect(),
            });
        }
        Ok(out)
    }

    /// The last answer, and on first use, hourly after it, and every five
    /// minutes while no server answered, one `probe_proof_window` across
    /// the blocks offered (at `stateOldest`, and at the finalized block when
    /// that is refused) on a thread of its own: nothing waits on it, and an
    /// Ethereum out of reach is only unknown. A window found short or
    /// partial is said once in the log, with what to set.
    fn eth_proof_window(&self) -> node_api::ports::ProofWindow {
        use node_api::ports::ProofWindow;
        let mut p = self.proof_window.lock().unwrap_or_else(PoisonError::into_inner);
        let every = if p.window == ProofWindow::Unknown { PROOF_WINDOW_RETRY } else { PROOF_WINDOW_EVERY };
        if !p.asking && p.asked.is_none_or(|t| t.elapsed() >= every) {
            let finalized = self.view.read().ok().and_then(|v| v.anchor).map(|a| a.number());
            if let (Some(n), Ok(clients)) = (finalized, self.clients()) {
                p.asking = true;
                let keep = self.params.config.config.ethereum.state_keep_blocks();
                let oldest = node_api::chain::eth_state_oldest(n, keep);
                let slot = self.proof_window.clone();
                let asked = std::thread::Builder::new().name("proof window".into()).spawn(move || {
                    let _done = AskingDone(slot.clone());
                    let window = probe_proof_window(&clients.prove, n, oldest);
                    let mut p = slot.lock().unwrap_or_else(PoisonError::into_inner);
                    let fix = "reth: --rpc.eth-proof-window of at least 10064, which covers the default \
                               [ethereum] state_keep_blocks of 9,950 counted from the finalized block (a larger \
                               state_keep_blocks needs that plus the finalized block's lag behind the head, and a full \
                               node's state ends 10,064 blocks below its head, so raise its prune distances with the \
                               window); geth: its default full node keeps about 128 blocks of state, so use an \
                               archive or history-keeping node, or lower [ethereum] state_keep_blocks";
                    if window != p.window && window == ProofWindow::Short {
                        tracing::warn!(
                            "the Ethereum source proves no state from block {oldest} to the finalized block {n}, so \
                             every account or slot request is refused ({fix})"
                        );
                    }
                    if window != p.window && window == ProofWindow::Partial {
                        tracing::warn!(
                            "the Ethereum source proves state at the finalized block {n} but not at block {oldest}, \
                             the oldest the prove route offers, so the older account or slot requests are refused \
                             ({fix})"
                        );
                    }
                    *p = WindowProbe { window, asked: Some(Instant::now()), asking: false };
                });
                if asked.is_err() {
                    p.asking = false;
                }
            }
        }
        p.window
    }

    fn latest_finalized(&self) -> Result<(u64, B32), PortError> {
        self.view
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .anchor
            .as_ref()
            .map(|a| (a.number(), a.hash().0))
            .ok_or(PortError::Unavailable("no finalized anchor yet".into()))
    }

    fn history_state(&self) -> HistoryState {
        let checking = self.view.read().unwrap_or_else(PoisonError::into_inner).scan;
        let f = self.facts.lock().unwrap_or_else(PoisonError::into_inner);
        let facts = history::StoreFacts {
            through: f.through,
            confirmed: f.confirmed,
            pending_day: f.pending.map(|p| u32::try_from(p.day).unwrap_or(u32::MAX)),
            full_done: f.full_done,
            checking,
        };
        history::derive(self.mode(), &facts)
    }

    fn store_ready(&self) -> bool {
        self.poll_sm.view().store_ready && !self.closed.load(Relaxed)
    }

    /// Waits up to `CLOSE_WAIT` for a poll under way to give the store
    /// back, then drops it, which frees its folder's lock. The next chain's
    /// source opens it at once, while this one may live on in threads of
    /// the run before.
    fn close(&self) -> Result<(), PortError> {
        self.closed.store(true, Relaxed);
        let mut guard = served::lock_within(&self.store, CLOSE_WAIT, "the store of Ethereum data")?;
        *guard = None;
        Ok(())
    }

    fn trouble(&self) -> Option<String> {
        self.poll_sm.view().trouble
    }

    fn scan_progress(&self) -> Option<(u64, u64)> {
        self.view.read().ok().and_then(|v| v.scan)
    }

    fn history_coming(&self, through: u64) {
        if let Ok(mut c) = self.coming.lock() {
            *c = Some(through);
        }
    }

    fn scan_headers(&self) -> Option<(u64, u64)> {
        self.view.read().ok().and_then(|v| v.scan.and(v.headers))
    }

    fn import_agreed(&self, import: AgreedImport) -> Result<(), PortError> {
        if self.mode() != HistoryChoice::Network {
            return Err(PortError::Refused("[ethereum.history] mode is not \"network\"".into()));
        }
        let (agreed, header) = (&import.agreed, &import.header);
        if header.cycle_day != agreed.cycle_day {
            return Err(PortError::Invalid(format!(
                "the header is of cycle {}, the agreement of {}",
                header.cycle_day, agreed.cycle_day
            )));
        }
        if header.root(&import.network_id) != agreed.cycle_root {
            return Err(PortError::Invalid("the header's root is not the agreed root".into()));
        }
        let mut bundle = eth::history::HistoryBundle::decode(&import.bundle).map_err(port)?;
        // The bundle ends at the agreed certificate's B_M. A peer whose store
        // holds the same leaves through another day's cutoff (no log of A_N
        // between the two) names that day's block: the leaves are what the
        // agreement commits to, and `anchor_bundle` checks every one of them
        // against B_M here.
        (bundle.through, bundle.through_hash, bundle.through_timestamp) =
            (header.cutoff_number, B256::from(header.cutoff_hash), header.cutoff_timestamp);
        let proven = eth::history::ProvenHistory {
            cut_number: header.cutoff_number,
            cut_hash: B256::from(header.cutoff_hash),
            cut_timestamp: header.cutoff_timestamp,
            history: eth::HistoryCommitment { root: B256::from(agreed.history.root), count: agreed.history.count },
        };
        let anchored = eth::history::anchor_bundle(bundle, &proven).map_err(|e| PortError::Refused(e.to_string()))?;
        // The history this release knows must be the agreed one's beginning:
        // the bundle's leaves through the pinned B_N hash to the pinned root
        // (security review H7: a few peers cannot hand a joining node
        // another past).
        if let Some(pin) = self.history_pin {
            pin.admits(agreed.cycle_day, header.cutoff_number, &agreed.history.root, agreed.history.count)
                .map_err(PortError::Refused)?;
            let logs = &anchored.bundle().logs;
            let through = logs.partition_point(|l| l.block_number <= pin.cutoff_number);
            let prefix = eth::canonical::history_root(&logs[..through]).map_err(port)?;
            if prefix.root.0 != pin.history_root || prefix.count != pin.history_count {
                return Err(PortError::Refused(format!(
                    "the bundle's history through block {} is not the one this release knows ({} leaves, root {}): \
                     refused",
                    pin.cutoff_number,
                    prefix.count,
                    node_api::hex::h32(&prefix.root.0)
                )));
            }
        }
        let mut guard = self.store_guard();
        if guard.as_ref().is_some_and(|s| s.last_commit().is_some()) {
            if guard.as_ref().is_some_and(|s| s.agreement().is_some()) || self.pending_agreement().is_some() {
                return Err(PortError::Refused("the store already holds history".into()));
            }
            // An import cut short between the bundle and its agreement (the
            // process killed in between): started again from an empty store.
            self.drop_bundle(&mut guard)?;
        }
        let store = guard.as_mut().ok_or(PortError::Unavailable("the data source is not started".into()))?;
        store.import_bundle(anchored).map_err(port)?;
        self.note_store(store);
        self.write_pending(&eth::Agreement {
            day: u64::from(agreed.cycle_day),
            through: proven.cut_number,
            through_hash: proven.cut_hash,
            history: proven.history,
            cycle_root: B256::from(agreed.cycle_root),
        })?;
        Ok(())
    }

    fn confirm_agreed(&self, day: u32, reproduced: &B32) -> Result<(), ConfirmError> {
        let store_error = |e: PortError| ConfirmError::Store { detail: port_words(e) };
        let mut guard = self.store_guard();
        let Some(pending) = self.pending_agreement() else {
            // Confirmed already: the store holds this cycle's agreement, of
            // this root. Confirming again is harmless.
            return match guard.as_ref().and_then(|s| s.agreement().copied()) {
                Some(a) if a.day == u64::from(day) && a.cycle_root.0 == *reproduced => Ok(()),
                _ => Err(ConfirmError::NoAgreement { detail: "no imported agreement".into() }),
            };
        };
        if pending.day != u64::from(day) {
            return Err(ConfirmError::OtherCycle { held: u32::try_from(pending.day).unwrap_or(u32::MAX), day });
        }
        if pending.cycle_root.0 != *reproduced {
            self.drop_bundle(&mut guard).map_err(store_error)?;
            return Err(ConfirmError::NotTheAgreedRoot { day });
        }
        let store = guard.as_mut().ok_or(ConfirmError::Store { detail: "the data source is not started".into() })?;
        if store.agreement() != Some(&pending) {
            store.confirm_agreement(pending).map_err(|e| store_error(port(e)))?;
        }
        self.note_store(store);
        // The agreement is the store's now; the pending file goes, so it is
        // not held twice.
        self.clear_pending();
        Ok(())
    }

    fn history_page(&self, history: &History, from_leaf: u64, max_leaves: u32) -> Result<(Vec<u8>, bool), PortError> {
        served::check_request(history, from_leaf, max_leaves)?;
        // A node still checking its history, or waiting for the network's,
        // has none to serve, and is not made to wait for the store its scan
        // holds; nor is one whose full check catches up after a restart.
        // Any other serves what its store holds (before its first poll too:
        // a store kept from the last run, or seeded).
        match self.history_state() {
            HistoryState::Checking { done, total } => {
                return Err(PortError::Refused(format!(
                    "this node is still checking its history ({done} of {total} blocks)"
                )))
            }
            HistoryState::AwaitingAgreement => {
                return Err(PortError::Refused("this node is waiting for the network's history itself".into()))
            }
            HistoryState::Empty | HistoryState::Imported { .. } | HistoryState::Held { .. } => {}
        }
        if let Some((done, total)) = self.catching_up() {
            return Err(PortError::Refused(format!(
                "this node is catching up with Ethereum's newest blocks ({done} of {total} blocks)"
            )));
        }
        self.served.page(history, from_leaf, max_leaves, |srv| {
            let read = {
                let guard = served::lock_within(&self.store, served::STORE_WAIT, "the store")?;
                let store = guard.as_ref().ok_or(PortError::Refused("the data source is not started".into()))?;
                srv.read_store(store, &Self::held_cutoffs(store), history)
            };
            srv.finish(read, history)
        })
    }

    fn status(&self) -> DataStatus {
        let clients = self.clients.lock().ok().and_then(|c| c.clone());
        let pv = self.poll_sm.view();
        let tor = self.params.config.tor_ethereum;
        let servers = clients
            .map(|c| {
                c.servers
                    .iter()
                    .map(|ServerRow { name, role, host, url }| {
                        // The router's own answer: its direct list and the
                        // holder's "without Tor" switch. A transport that
                        // doesn't route calls has none, so the setting says.
                        let via_tor = self
                            .params
                            .transport
                            .via_tor(url)
                            .unwrap_or_else(|| tor && registrable_domain(host) != "local");
                        let mut health = c.health(name, role);
                        // The own node's cross-check fails apart from any
                        // one request (P53 §11.1).
                        if *role == "own-execution" {
                            if let Some(e) = &pv.own_node_note {
                                health.failures = health.failures.max(1);
                                health.last_error.get_or_insert_with(|| e.clone());
                            }
                        }
                        ServerStatus {
                            name: name.clone(),
                            role: (*role).to_string(),
                            state: server_state(&health, via_tor).to_string(),
                            via_tor,
                            last_error: health.last_error,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();
        let class = pv.class.map(|c| match c {
            poll::Class::OwnNode => SourceClass::OwnNode,
            poll::Class::Verified => SourceClass::Verified,
        });
        DataStatus {
            anchor: pv.anchor,
            anchor_unix: pv.anchor_unix,
            anchor_block_unix: pv.anchor_block_unix,
            history: self.history_state(),
            servers,
            class,
            failing: pv.failing,
        }
    }
}

#[cfg(test)]
mod tests {
    /// A data directory of this test's own: the source writes under it,
    /// and test runs on one machine share the temp folder.
    fn scratch_data() -> DataDir {
        static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        DataDir::new(std::env::temp_dir().join(format!("node-compute-source-{}-{n}", std::process::id())))
    }

    use super::*;
    use node_api::types::HistoryKind;

    /// A closed source lets go of its store and opens nothing again: a
    /// source made after it on the same folder opens the store at once,
    /// while the closed one, still alive, refuses to poll.
    #[test]
    fn a_closed_source_lets_its_store_go() {
        let dir = std::env::temp_dir().join(format!("node-compute-closed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(s.store_ready());
        s.close().unwrap();
        assert!(!s.store_ready());
        assert!(matches!(s.poll(0), Err(PortError::Refused(_))));
        let next = source(&dir, "full");
        assert!(next.store_ready(), "the next source opens the store");
        assert!(s.open_store().is_err(), "the closed one opens nothing again");
        drop((s, next));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full check from era1 files cut short (a missing file, a restart)
    /// goes on from the block after its last commit, not from the servers:
    /// with the store holding the first blocks and their file gone, the
    /// next step asks the era1 folder for the next blocks' file. Once past
    /// the merge, the files have nothing left to give.
    #[test]
    fn an_era1_check_goes_on_from_its_last_commit() {
        let to = MERGE_BLOCK - 1;
        assert_eq!(era1_step(None), Some(Era1Step { from: HISTORY_START, to, done: 0 }));
        let resumed = Era1Step { from: HISTORY_START + 2, to, done: 2 };
        assert_eq!(era1_step(Some(HISTORY_START + 1)), Some(resumed), "two blocks checked: the count goes on");
        assert_eq!(era1_step(Some(to - 1)), Some(Era1Step { from: to, to, done: to - HISTORY_START }));
        assert_eq!(era1_step(Some(to)), None);
        let file = |blocks: u64| {
            let mut r = eth::ScanReport::default();
            r.stats.blocks = blocks;
            r
        };
        let mut done = 2;
        assert_eq!([count_on(&mut done, &file(8_190)), count_on(&mut done, &file(8_192))], [8_192, 16_384]);
        assert_eq!(era1_step(Some(MERGE_BLOCK + 5)), None);

        let dir = std::env::temp_dir().join(format!("node-compute-era1-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let era1_dir = dir.join("era1");
        std::fs::create_dir_all(&era1_dir).unwrap();
        let text = format!(
            "[ethereum.history]\nmode = \"full\"\nera1_dir = \"{}\"\n",
            era1_dir.display().to_string().replace('\\', "/")
        );
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse(&text).unwrap().validate().unwrap(),
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        })
        .with_history_pin(None);
        s.open_store().unwrap();
        let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../eth/tests/fixtures");
        let proofs: Value = serde_json::from_str(
            &std::fs::read_to_string(fixtures.join("era1-13360862-13360864-proofs.json")).unwrap(),
        )
        .unwrap();
        let proofs: Vec<[B256; 15]> = proofs["blocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| {
                let v: Vec<B256> =
                    b["proof"].as_array().unwrap().iter().map(|h| h.as_str().unwrap().parse().unwrap()).collect();
                <[B256; 15]>::try_from(v).unwrap()
            })
            .collect();
        let file = eth::era1::Era1File::open(&fixtures.join("era1-13360862-13360864.era1")).unwrap();
        let era = eth::era1::VerifiedEra1::verify_with_proofs(file, &PreMergeAccumulator::mainnet(), &proofs).unwrap();
        let clients = s.clients().unwrap();
        let mut g = s.store.lock().unwrap();
        let store = g.as_mut().unwrap();
        eth::era1::scan_file(store, &era, &ScanConfig::mainnet(), HISTORY_START, HISTORY_START + 1).unwrap();
        assert_eq!(store.last_commit().map(|c| c.to()), Some(HISTORY_START + 1));
        let anchor = FinalizedAnchor::assumed(24_000_000, B256::repeat_byte(7));
        let err = s.advance(&clients, store, &anchor).unwrap_err().to_string();
        let epoch = (HISTORY_START + 2) / 8192;
        assert!(err.contains(&format!("era1 epoch {epoch}")), "the files, from the next block: {err}");
        assert!(err.contains("remove [ethereum.history] era1_dir"), "how to go on: {err}");
        let bad = era1_failed(eth::Error::InputInvalid("epoch 1630: the records do not hash to its root".into()));
        assert!(matches!(bad, PortError::Invalid(m) if m.contains("replace that era1 file")));
        assert!(matches!(era1_failed(eth::Error::Store("full".into())), PortError::Io(m) if m == "full"));
        drop(g);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Settings › Ethereum lists each server with its live state (owner,
    /// rc.3): the status said every server was healthy, whatever it
    /// answered, because errors were kept under other names. The state now
    /// comes from each server's own client.
    #[test]
    fn a_server_is_ok_slow_failing_or_refusing_tor_from_its_own_answers() {
        use node_api::status::{SERVER_FAILING, SERVER_NOT_ASKED, SERVER_OK, SERVER_SLOW, SERVER_TOR_REFUSED};
        let h = |asked: bool, e: Option<&str>, failures: u32, cooling: bool| EndpointHealth {
            asked,
            last_error: e.map(str::to_string),
            failures,
            cooling,
        };
        assert_eq!(server_state(&h(false, None, 0, false), true), SERVER_NOT_ASKED);
        assert_eq!(server_state(&h(true, None, 0, false), true), SERVER_OK);
        assert_eq!(server_state(&h(true, None, 2, false), true), SERVER_FAILING, "answers that failed a check");
        let slow = "tenderly: transport: over Tor to gateway.tenderly.co: timed out (60s; 120 s for the call)";
        assert_eq!(server_state(&h(true, Some(slow), 1, false), true), SERVER_SLOW);
        assert_eq!(server_state(&h(true, Some("x: transport: HTTP 429: busy"), 1, false), false), SERVER_SLOW);
        assert_eq!(server_state(&h(true, None, 0, true), true), SERVER_SLOW, "cooling down after a Retry-After");
        let refused = "tenderly: transport: HTTP 403: ";
        assert_eq!(server_state(&h(true, Some(refused), 1, false), true), SERVER_TOR_REFUSED);
        assert_eq!(server_state(&h(true, Some(refused), 1, false), false), SERVER_FAILING, "not Tor's doing");
        let method = "blast: transport: HTTP 401: Only core evm requests are allowed.";
        assert_eq!(server_state(&h(true, Some(method), 1, false), true), SERVER_FAILING);
    }

    /// Conformance I1: a wait counts as "B_N + 1 not final" only while the
    /// light client's finalized block is stamped before t_N, by chain time.
    /// Round 1: a held or imported history flicked to "checking" on every
    /// poll, and a network node's history read "held" for a moment before
    /// its agreed root was reproduced.
    #[test]
    fn a_scan_shows_progress_and_holds_the_history_only_when_it_should() {
        assert!(scan_shows_progress(&HistoryState::Empty));
        assert!(scan_shows_progress(&HistoryState::Checking { done: 1, total: 2 }));
        assert!(!scan_shows_progress(&HistoryState::Held { kind: HistoryKind::FullCheck, through: 1 }));
        assert!(!scan_shows_progress(&HistoryState::Imported { day: 20_746 }));
        // B82: the blocks after an imported agreement are counted apart from
        // the state, when there are more than a few polls' worth.
        assert!(scan_counted(&HistoryState::Empty, 1));
        assert!(scan_counted(&HistoryState::Checking { done: 1, total: 2 }, 1));
        assert!(scan_counted(&HistoryState::Imported { day: 20_746 }, 96_000));
        assert!(!scan_counted(&HistoryState::Imported { day: 20_746 }, 12));
        assert!(!scan_counted(&HistoryState::Held { kind: HistoryKind::NetworkAgreed, through: 1 }, 96_000));
    }

    /// Round 2: a restarted network-mode node read "no history" until its
    /// light client synced, and the driver started D130 again (the whole
    /// bundle from peers, then "the store already holds history"). A
    /// restarted full-check node read "no history" until its first poll's
    /// scan. Each now says the history its store holds as the store opens.
    #[test]
    fn a_restarted_node_says_its_history_as_its_store_opens() {
        let dir = tmp("restart-full");
        mainnet_store::write(&dir.join("eth").join("store"), 20_000, false);
        let s = opened(&dir, "full");
        assert_eq!(s.history_state(), HistoryState::Empty, "a first check not finished yet");
        s.mark_full_done();
        drop(s);
        let s = opened(&dir, "full");
        let through = s.store.lock().unwrap().as_ref().unwrap().last_commit().unwrap().to();
        assert_eq!(s.history_state(), HistoryState::Held { kind: HistoryKind::FullCheck, through });
        drop(s);
        // The marker is of the mode that wrote it.
        let s = opened(&dir, "unchecked");
        assert_eq!(s.history_state(), HistoryState::Empty);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_scan_catching_up_after_finality_is_not_a_finality_wait() {
        let t_n = 20_757 * 86_400;
        let slot_at = |t: u64| (t - MAINNET_BEACON_GENESIS) / 12;
        let wait = || DataError::Waiting(WaitReason::WaitingFinality, "the store ends before t_N".into());
        // The chain finalized past t_N (a node back after 18:00, still
        // scanning the day): the scan's wait, never finality's.
        assert_eq!(anchor_chain_time(&FinalizedAnchor::assumed(1, B256::ZERO)), None, "an assumed anchor");
        let past = Some(MAINNET_BEACON_GENESIS + slot_at(t_n + 3_600) * 12);
        assert!(matches!(finality_wait(wait(), past, t_n), DataError::Waiting(WaitReason::WaitingSource, _)));
        // At exactly t_N the anchor is B_N + 1 or later.
        let at = Some(MAINNET_BEACON_GENESIS + slot_at(t_n) * 12 + 12);
        assert!(matches!(finality_wait(wait(), at, t_n), DataError::Waiting(WaitReason::WaitingSource, _)));
        // The finalized block is stamped before t_N: B_N + 1 is not final.
        let before = Some(t_n - 12);
        assert!(matches!(finality_wait(wait(), before, t_n), DataError::Waiting(WaitReason::WaitingFinality, _)));
        // No anchor yet: unchanged; other errors pass through.
        assert!(matches!(finality_wait(wait(), None, t_n), DataError::Waiting(WaitReason::WaitingFinality, _)));
        let other = DataError::Waiting(WaitReason::WaitingHistory, "x".into());
        assert!(matches!(finality_wait(other, past, t_n), DataError::Waiting(WaitReason::WaitingHistory, _)));
    }

    #[test]
    fn reports_name_a_registrable_domain_never_a_url_or_address() {
        assert_eq!(registrable_domain("ethereum-rpc.publicnode.com"), "publicnode.com");
        assert_eq!(registrable_domain("eth.drpc.org"), "drpc.org");
        assert_eq!(registrable_domain("rpc.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("127.0.0.1"), "local");
        assert_eq!(registrable_domain("2001:db8::1"), "local");
        assert_eq!(registrable_domain("localhost"), "local");
        assert_eq!(registrable_domain("node.local"), "local");
    }

    #[test]
    fn client_versions_become_short_labels() {
        assert_eq!(client_label("reth/v2.7.0-3d592ec/x86_64-unknown-linux-gnu"), "reth/2.7.0");
        assert_eq!(client_label("Lighthouse/v8.2.3-6db6ae9/x86_64-linux"), "lighthouse/8.2.3");
        assert_eq!(client_label("Geth/v1.16.4-stable-41714b49/linux-amd64/go1.24.6"), "geth/1.16.4");
        let text = format!("{}+{}", client_label("reth/v2.7.0-3d592ec/x"), client_label("Lighthouse/v8.2.3-6/x"));
        assert_eq!(text, "reth/2.7.0+lighthouse/8.2.3");
        assert!(text.len() <= protocol::schema::SOURCE_TEXT_MAX);
    }

    /// D154: 6529's gateway is one more server of the public mix, built
    /// like the others (rate, batch, timeout, answer limit), never primary,
    /// with or without the operator's own node; it is drawn first about as
    /// often as each other execution server, and a failure rests it like
    /// any other. It serves no archive or logs reads.
    #[test]
    fn the_6529_gateway_is_one_server_of_the_mix_never_primary() {
        for own in [false, true] {
            let text = if own {
                "[ethereum.own_node]\nexecution = \"http://127.0.0.1:8545\"\nbeacon = \"http://127.0.0.1:5052\"\n"
            } else {
                ""
            };
            let params = EthParams {
                config: node_api::Config::parse(text).unwrap().validate().unwrap(),
                data: scratch_data(),
                clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
                transport: Arc::new(Offline),
            };
            let c = build_clients(&params, None).unwrap();
            let find = |name: &str| (0..c.rpc.len()).find(|&i| c.rpc.endpoint(i).name == name);
            let gw = find("6529").expect("in the execution mix");
            assert_eq!(c.rpc.len(), 4 + usize::from(own));
            assert_eq!(c.beacon.len(), 2 + usize::from(own));
            assert!(["senseinode", "polkachu", "bloxroute"].iter().all(|name| find(name).is_some()));
            assert!((0..c.beacon.len()).any(|i| c.beacon.endpoint(i).name == "lodestar"));
            let (g, o) = (c.rpc.endpoint(gw), c.rpc.endpoint(find("senseinode").unwrap()));
            assert!(!g.primary, "own node {own}");
            assert_eq!(
                (g.calls_per_second, g.max_batch, g.timeout, g.header_method, g.max_response_bytes),
                (o.calls_per_second, o.max_batch, o.timeout, o.header_method, o.max_response_bytes)
            );
            let b = (0..c.beacon.len()).find(|&i| c.beacon.endpoint(i).name == "6529-beacon").expect("beacon mix");
            assert!(!c.beacon.endpoint(b).primary);
            assert!((0..c.archive.len()).all(|i| !c.archive.endpoint(i).url.contains("6529")));
            assert!(c.servers.iter().any(|r| r.name == "6529" && r.role == "execution"));
            let firsts = (0..2_000).filter(|_| c.rpc.order()[0] == gw).count();
            if own {
                assert_eq!(firsts, 0, "the own node is asked first while it answers");
            } else {
                // One of four servers at the same rate: 500 expected.
                assert!((400..=600).contains(&firsts), "{firsts}");
            }
            c.rpc.note_failure(gw);
            assert!(c.rpc.backoff(gw).is_some());
            assert_eq!(c.rpc.order().last(), Some(&gw), "resting, after the healthy servers");
            c.rpc.note_success(gw);
            assert!(c.rpc.backoff(gw).is_none());
        }
    }

    #[test]
    fn the_default_execution_mix_tries_all_four_servers_and_stops() {
        let params = EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: scratch_data(),
            clock: Arc::new(node_api::ManualClock::at(0)),
            transport: Arc::new(Offline),
        };
        for failures in 0..=4 {
            let clients = build_clients(&params, None).unwrap();
            let mut tried = std::collections::BTreeSet::new();
            let answer = clients.rpc.first_ok("a block", "eth_getBlockByNumber", |i| {
                let name = clients.rpc.endpoint(i).name.clone();
                assert!(tried.insert(name.clone()));
                if tried.len() <= failures {
                    return Err(eth::Error::Transport { endpoint: name, reason: "offline".into() });
                }
                Ok(i)
            });
            if failures == 4 {
                assert!(matches!(answer, Err(eth::Error::Unavailable { attempts, .. }) if attempts.len() == 4));
                assert_eq!(tried.len(), 4);
            } else {
                assert!(answer.is_ok());
                assert_eq!(tried.len(), failures + 1);
            }
        }
    }

    /// A transport that never reaches a server: the D130 steps below need none.
    struct Offline;

    impl eth::Transport for Offline {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("offline".into())
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("offline".into())
        }
    }

    /// Says some servers are called directly, as the router does for its
    /// direct list or while the holder connects without Tor.
    struct Routed;

    impl eth::Transport for Routed {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("offline".into())
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("offline".into())
        }
        fn via_tor(&self, url: &str) -> Option<bool> {
            Some(!url.contains("senseinode"))
        }
    }

    /// Whether a server is called through Tor is the router's word, not
    /// a guess from the configuration: a server on the router's direct list
    /// shows as direct, so its HTTP 403 is no refusal of Tor.
    #[test]
    fn via_tor_is_the_routers_word() {
        let dir = std::env::temp_dir().join(format!("node-compute-routed-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = node_api::Config::parse("").unwrap().validate().unwrap();
        assert!(config.tor_ethereum, "the default");
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Routed),
        });
        assert!(s.start().is_ok());
        let servers = s.status().servers;
        assert!(servers.iter().any(|v| v.name.contains("senseinode")));
        for v in &servers {
            assert_eq!(v.via_tor, !v.name.contains("senseinode"), "{}", v.name);
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Whether `dir`'s data folder holds a pending agreement's file.
    fn pending_file_exists(dir: &std::path::Path) -> bool {
        dir.join("eth").join("agreement-pending.json").exists()
    }

    fn source(dir: &std::path::Path, mode: &str) -> EthSource {
        let config =
            node_api::Config::parse(&format!("[ethereum.history]\nmode = \"{mode}\"\n")).unwrap().validate().unwrap();
        // The synthetic chain is not mainnet's history: no release pin.
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        })
        .with_history_pin(None);
        s.open_store().unwrap();
        s
    }

    /// The fork horizon in force is the source's (node's `eth_horizon`: the
    /// 6529 chain's ethKnownUntil): the scan's schedule and the mainnet
    /// light client's forks, whose first refused epoch is the first that
    /// starts at or after it, a rule earlier than 15 Jan or later alike.
    /// Before the node gives it one: the fallback. A light client whose
    /// finalized slot is in that first epoch or later reads no further.
    #[test]
    fn the_source_reads_by_the_horizon_in_force() {
        use lightclient::config::{epoch_at_or_after_time, MAINNET_GENESIS_TIME, SLOTS_PER_EPOCH};
        let config = node_api::Config::parse("").unwrap().validate().unwrap();
        let cell = node_api::EthHorizon::default();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(std::env::temp_dir().join("node-compute-horizon-unopened")),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        })
        .with_eth_horizon(cell.clone());
        assert_eq!(s.horizon(), eth::scan::MAINNET_HORIZON);
        assert_eq!(s.beacon(), BeaconNetwork::mainnet());
        assert_eq!(s.scan_config().schedule, ScanConfig::mainnet().schedule);
        for h in [eth::scan::MAINNET_HORIZON - 10 * 86_400, eth::scan::MAINNET_HORIZON + 7 * 86_400] {
            cell.set(Arc::new(move |_| h));
            assert_eq!(s.horizon(), h);
            assert_eq!(s.scan_config().schedule.horizon(), Some(h));
            let net = s.beacon();
            let e = epoch_at_or_after_time(MAINNET_GENESIS_TIME, h);
            assert_eq!(net.forks.unknown_fork_epoch(), e);
            assert_eq!(net.forks.fork_at_epoch(e - 1), Ok(lightclient::Fork::Fulu));
            assert_eq!(net.forks.fork_at_epoch(e), Err(lightclient::Error::UnknownFork { epoch: e }));
            assert!(before_horizon(e * SLOTS_PER_EPOCH - 1, &net));
            assert!(!before_horizon(e * SLOTS_PER_EPOCH, &net));
            // A light client on the fallback's forks starts again on the
            // moved ones from a finalized block before the new horizon, and
            // keeps one at or past it, taking nothing more.
            let main = BeaconNetwork::mainnet();
            assert_eq!(horizon_step(&main, e * SLOTS_PER_EPOCH - 1, &net), HorizonStep::Restart);
            assert_eq!(horizon_step(&main, e * SLOTS_PER_EPOCH, &net), HorizonStep::Past);
            assert_eq!(horizon_step(&net, e * SLOTS_PER_EPOCH - 1, &net), HorizonStep::Keep);
        }
        cell.set(Arc::new(|_| eth::scan::MAINNET_HORIZON));
        assert_eq!(s.beacon(), BeaconNetwork::mainnet(), "back at the fallback date: mainnet's own forks");
        assert_eq!(horizon_step(&s.beacon(), 0, &BeaconNetwork::mainnet()), HorizonStep::Keep);
    }

    /// The beacon chain of a devnet's own Ethereum (`[devnet.ethereum]`).
    fn own_ethereum() -> BeaconNetwork {
        let own = "network = \"devnet\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n[devnet.ethereum]\n\
                   chain_id = 65290\ngenesis_time = 1795000000\nseconds_per_slot = 2\n";
        let own = format!(
            "{own}genesis_validators_root = \"0x{}\"\nfork_versions = [\"0x10000038\", \"0x20000038\", \"0x30000038\", \
             \"0x40000038\", \"0x50000038\", \"0x60000038\", \"0x70000038\"]\nfork_epochs = [0, 0, 0, 0, 0, 0, 0]\n",
            "07".repeat(32)
        );
        eth_network(&node_api::Config::parse(&own).unwrap()).unwrap().0
    }

    /// A devnet's own Ethereum keeps its configured forks whatever the
    /// horizon in force: it has no fork date.
    #[test]
    fn a_devnets_own_ethereum_keeps_its_forks() {
        let net = own_ethereum();
        assert!(!net.is_mainnet());
        let cell = node_api::EthHorizon::default();
        cell.set(Arc::new(|_| eth::scan::MAINNET_HORIZON - 10 * 86_400));
        let mut s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: DataDir::new(std::env::temp_dir().join("node-compute-horizon-devnet")),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        })
        .with_eth_horizon(cell);
        assert!(s.beacon().is_mainnet() && s.beacon() != BeaconNetwork::mainnet(), "mainnet's forks move");
        s.network = net;
        assert_eq!(s.beacon(), net);
    }

    /// Serves lightclient's fixtures' bootstrap (the first checkpoint of
    /// period 1881) at any beacon server, unless `refuse_bootstrap`, and
    /// `head`, once set, as every server's head slot. Counts the heads
    /// asked, and every other request, which finds no server; among those,
    /// the light client's updates and finality asked.
    #[derive(Default)]
    struct Bootstraps {
        others: std::sync::atomic::AtomicU64,
        head: std::sync::atomic::AtomicU64,
        heads: std::sync::atomic::AtomicUsize,
        updates: std::sync::atomic::AtomicU64,
        refuse_bootstrap: std::sync::atomic::AtomicBool,
    }

    impl eth::Transport for Bootstraps {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            self.others.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("offline".into())
        }
        fn get_json(&self, url: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            let refused = self.refuse_bootstrap.load(std::sync::atomic::Ordering::SeqCst);
            if url.contains("/eth/v1/beacon/light_client/bootstrap/") && !refused {
                let body = std::fs::read(lightclient_fixtures().join("bootstrap.json")).map_err(|e| e.to_string())?;
                return Ok(eth::HttpReply { status: 200, body, retry_after: None });
            }
            let head = self.head.load(std::sync::atomic::Ordering::SeqCst);
            if head > 0 && url.ends_with("/eth/v1/beacon/headers/head") {
                self.heads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = serde_json::json!({"data": {"header": {"message": {"slot": head.to_string()}}}});
                return Ok(eth::HttpReply { status: 200, body: body.to_string().into_bytes(), retry_after: None });
            }
            let light = ["/light_client/updates", "/light_client/finality_update", "/light_client/optimistic_update"];
            if light.iter().any(|p| url.contains(p)) {
                self.updates.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            self.others.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err("offline".into())
        }
    }

    fn lightclient_fixtures() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../lightclient/tests/fixtures")
    }

    /// A mainnet source that reads by `cell`, its light client following
    /// finality on the forks of the horizon `cell` gives (the fallback's
    /// when unset) from the fixtures' bootstrap; the transport, and the
    /// client's finalized beacon slot.
    fn following(name: &str, cell: &node_api::EthHorizon) -> (EthSource, Arc<Bootstraps>, u64) {
        following_on(name, cell, Arc::new(node_api::ManualClock::at(20_750 * 86_400)))
    }

    /// [`following`], on `clock`.
    fn following_on(
        name: &str,
        cell: &node_api::EthHorizon,
        clock: Arc<dyn node_api::Clock>,
    ) -> (EthSource, Arc<Bootstraps>, u64) {
        use lightclient::config::{MAINNET_GENESIS_TIME, SECONDS_PER_SLOT};
        let text = std::fs::read_to_string(lightclient_fixtures().join("manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_str(&text).unwrap();
        let root = lightclient::json::hex_bytes::<32>(manifest["trusted_block_root"].as_str().unwrap()).unwrap();
        let now = MAINNET_GENESIS_TIME + manifest["wall_clock_slot_at_fetch"].as_u64().unwrap() * SECONDS_PER_SLOT;
        let transport = Arc::new(Bootstraps::default());
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: DataDir::new(std::env::temp_dir().join(format!("node-compute-{name}-{}", std::process::id()))),
            clock,
            transport: transport.clone(),
        })
        .with_eth_horizon(cell.clone());
        let clients = s.clients().unwrap();
        let lc = LightClientAnchor::bootstrap_unchecked_on(&s.beacon(), &clients.beacon, &root, now).unwrap();
        let slot = lc.state().beacon_slot;
        *s.light.lock().unwrap() = Some(lc);
        *s.light_sm.machine.lock().unwrap() = light::Light::Following { root: light::Root::Saved, since: 1 };
        (s, transport, slot)
    }

    /// The horizon in force moved past the light client's finalized block
    /// (a rule entry came into force): the client on the old forks is
    /// dropped before it syncs, and the machine is due a round at the next
    /// poll, not renewing, which starts one on the forks in force as a
    /// node's restart does, from its saved state or the checkpoint. Must
    /// fail: the Restart step doing nothing.
    #[test]
    fn a_moved_horizon_starts_the_light_client_again_through_its_round() {
        let cell = node_api::EthHorizon::default();
        let (s, transport, slot) = following("horizon-restart", &cell);
        let h = eth::scan::MAINNET_HORIZON + 7 * 86_400;
        cell.set(Arc::new(move |_| h));
        assert_eq!(horizon_step(&BeaconNetwork::mainnet(), slot, &s.beacon()), HorizonStep::Restart);
        let failed = s.poll_once().unwrap_err();
        assert!(matches!(failed.stage, poll::Stage::Sync));
        assert_eq!(failed.err.to_string(), PortError::Unavailable(HORIZON_MOVED_WORDS.into()).to_string());
        assert_eq!(transport.others.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing synced on the old forks");
        assert!(s.light.lock().unwrap().is_none(), "the client on the old forks is dropped");
        let due = matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Due { rounds: 0, renew: false, .. });
        assert!(due, "a round at the next poll, not renewing");
    }

    /// A source past the horizon, as [`following_on`] gives it, on a clock
    /// whose wall time is `real_ms` plus the monotonic `mono` (in ms): the
    /// source, its transport, the clock and the client's finalized slot.
    fn past_on(
        name: &str,
        real_ms: u64,
        mono: Arc<std::sync::atomic::AtomicU64>,
    ) -> (EthSource, Arc<Bootstraps>, Arc<node_api::SystemClock>, u64) {
        use std::sync::atomic::Ordering::SeqCst;
        let time: node_api::clock::TimeSource = Arc::new(move || {
            let mono_ms = mono.load(SeqCst);
            node_api::sm::clock::Now { mono_ms, wall_ms: real_ms + mono_ms }
        });
        past_with(name, time)
    }

    /// [`past_on`], on a clock that reads `time`.
    fn past_with(
        name: &str,
        time: node_api::clock::TimeSource,
    ) -> (EthSource, Arc<Bootstraps>, Arc<node_api::SystemClock>, u64) {
        use lightclient::config::{MAINNET_GENESIS_TIME, SECONDS_PER_SLOT};
        let clock = Arc::new(node_api::SystemClock::with_time(time));
        let cell = node_api::EthHorizon::default();
        let (s, transport, slot) = following_on(name, &cell, clock.clone());
        let h = MAINNET_GENESIS_TIME + slot * SECONDS_PER_SLOT - 86_400;
        cell.set(Arc::new(move |_| h));
        assert_eq!(horizon_step(&BeaconNetwork::mainnet(), slot, &s.beacon()), HorizonStep::Past);
        (s, transport, clock, slot)
    }

    /// A light client whose finalized block is at or past a horizon moved
    /// earlier keeps it, and the machine keeps following: the poll syncs
    /// nothing and says why, with the slot. It asks each beacon server for
    /// its head, for the clock, when a feed is due, and for nothing else.
    /// Must fail: the Past step falling through to a sync, or the heads
    /// left unasked.
    #[test]
    fn past_the_horizon_the_light_client_asks_only_for_the_heads_for_the_clock() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let held = following("horizon-past-slot", &node_api::EthHorizon::default()).2;
        // Real time: the middle of the slot an epoch after the held one.
        let head = held + 32;
        let real_ms = eth::anchor::slot_start(head).unwrap() * 1000 + 6_000;
        let (s, transport, clock, slot) = past_on("horizon-past", real_ms, Arc::new(AtomicU64::new(0)));
        assert_eq!(slot, held);
        transport.head.store(head, SeqCst);
        let servers = s.clients().unwrap().beacon.len();
        assert!(servers > 0);
        let failed = s.poll_once().unwrap_err();
        assert!(matches!(failed.stage, poll::Stage::Sync));
        let words = failed.err.to_string();
        assert!(words.contains(PAST_HORIZON_WORDS), "{words}");
        assert!(words.contains(&format!("its finalized beacon slot is {slot}")), "{words}");
        assert_eq!(transport.heads.load(SeqCst), servers, "each server's head, once");
        assert_eq!(transport.others.load(SeqCst), 0, "nothing else asked");
        let offset = match clock.health() {
            node_api::ClockHealth::Synchronized { offset_secs, .. } => offset_secs,
            other => panic!("the heads set no reference: {other:?}"),
        };
        assert!(offset.abs() <= 6, "{offset} s");
        // Asked again at once, before a feed is due: nothing more.
        assert!(s.poll_once().is_err());
        assert_eq!((transport.heads.load(SeqCst), transport.others.load(SeqCst)), (servers, 0));
        assert!(s.light.lock().unwrap().is_some(), "the light client is kept");
        assert!(matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Following { .. }));
    }

    /// Past the horizon the heads keep the clock trusted for longer than a
    /// reference lasts (`REFERENCE_TTL`), as real time passes, while they
    /// lead the held finalized slot by `MAX_HEAD_LEAD_SLOTS` or less. Past
    /// that lead no head counts: once the last reference lapses the clock
    /// is Unknown, and nothing signs. Must fail: the heads left unasked, or
    /// a head past that lead counted.
    #[test]
    fn past_the_horizon_the_heads_keep_the_clock_until_they_lead_too_far() {
        use eth::beacon::MAX_HEAD_LEAD_SLOTS;
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let held = following("horizon-ttl-slot", &node_api::EthHorizon::default()).2;
        let first = held + 64;
        let real_ms = eth::anchor::slot_start(first).unwrap() * 1000 + 6_000;
        let mono = Arc::new(AtomicU64::new(0));
        let (s, transport, clock, _) = past_on("horizon-ttl", real_ms, mono.clone());
        // A poll `ms` into the run, each server at its head then.
        let poll = |ms: u64| {
            mono.store(ms, SeqCst);
            transport.head.store(first + ms / 12_000, SeqCst);
            assert!(s.poll_once().is_err());
            clock.health()
        };
        let ttl = node_api::clock::REFERENCE_TTL.as_secs();
        for secs in (0..=ttl + 600).step_by(60) {
            let h = poll(secs * 1000);
            assert!(h.may_sign(), "{secs} s past the horizon: {h:?}");
        }
        // The heads lead the held slot by MAX_HEAD_LEAD_SLOTS: still counted.
        let at_most = (held + MAX_HEAD_LEAD_SLOTS - first) * 12_000;
        let h = poll(at_most);
        assert!(h.may_sign(), "a head at the most lead: {h:?}");
        // Past it no head counts, and the last reference lapses.
        for secs in (60..=ttl + 60).step_by(60) {
            poll(at_most + secs * 1000);
        }
        let h = clock.health();
        assert_eq!(h, node_api::ClockHealth::Unknown, "past the most lead, once the last reference lapsed");
        assert!(!h.may_sign());
        assert_eq!(transport.others.load(SeqCst), 0, "never anything but the heads");
    }

    /// A horizon in force a day after beacon slot `held`, and a clock an
    /// hour past it, in the middle of slot `head`: `(h, head, clock)`.
    fn an_hour_past(held: u64) -> (u64, u64, Arc<node_api::SystemClock>) {
        let h = eth::anchor::slot_start(held).unwrap() + 86_400;
        let head = eth::anchor::slot_at(h) + 300;
        let wall_ms = eth::anchor::slot_start(head).unwrap() * 1000 + 6_000;
        let time: node_api::clock::TimeSource = Arc::new(move || node_api::sm::clock::Now { mono_ms: 0, wall_ms });
        (h, head, Arc::new(node_api::SystemClock::with_time(time)))
    }

    /// The horizon in force reached by time, on the forks the light client
    /// started on: no rule moved it, as on 15 January. The client takes no
    /// update signed from then on, so the poll syncs nothing. It asks each
    /// beacon server for its head, for the clock, and for nothing else, and
    /// the clock may sign. Must fail: the poll going on to a sync, which
    /// fails and feeds the clock nothing.
    #[test]
    fn past_the_horizon_by_time_the_heads_feed_the_clock() {
        use std::sync::atomic::Ordering::SeqCst;
        let held = following("horizon-time-slot", &node_api::EthHorizon::default()).2;
        let (h, head, clock) = an_hour_past(held);
        let cell = node_api::EthHorizon::default();
        cell.set(Arc::new(move |_| h));
        let (s, transport, slot) = following_on("horizon-time", &cell, clock.clone());
        assert_eq!(slot, held);
        let on = *s.light.lock().unwrap().as_ref().unwrap().network();
        assert_eq!(horizon_step(&on, slot, &s.beacon()), HorizonStep::Keep, "the forks it started on");
        assert!(s.past_horizon_by_time());
        transport.head.store(head, SeqCst);
        let servers = s.clients().unwrap().beacon.len();
        let failed = s.poll_once().unwrap_err();
        assert!(matches!(failed.stage, poll::Stage::Sync));
        let words = failed.err.to_string();
        assert!(words.contains(PAST_HORIZON_WORDS), "{words}");
        assert!(words.contains(&format!("its finalized beacon slot is {slot}")), "{words}");
        assert_eq!(transport.heads.load(SeqCst), servers, "each server's head, once");
        assert_eq!(transport.others.load(SeqCst), 0, "nothing else asked");
        assert!(clock.health().may_sign(), "{:?}", clock.health());
        assert!(matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Following { .. }));
    }

    /// [`past_the_horizon_by_time_the_heads_feed_the_clock`] after a restart:
    /// a source made fresh, with the light client's state saved before the
    /// horizon, whose round can't start the client (no server serves the
    /// bootstrap). The clock is fed against the saved state's finalized
    /// slot, with no update or finality asked. A day past the horizon then
    /// waits for finality on a clock that may sign: the node marks its wait
    /// trusted from that clock, so the day keeps its "not final". Must
    /// fail: no feed while the round fails.
    #[test]
    fn past_the_horizon_by_time_a_restarted_source_feeds_the_clock() {
        use std::sync::atomic::Ordering::SeqCst;
        let (old, _, held) = following("horizon-time-restart", &node_api::EthHorizon::default());
        let state = old.light.lock().unwrap().as_ref().unwrap().state();
        let path = old.light_state_path();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        state.save(&path).unwrap();
        let (h, head, clock) = an_hour_past(held);
        let cell = node_api::EthHorizon::default();
        cell.set(Arc::new(move |_| h));
        let transport = Arc::new(Bootstraps::default());
        transport.refuse_bootstrap.store(true, SeqCst);
        transport.head.store(head, SeqCst);
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: old.params.data.clone(),
            clock: clock.clone(),
            transport: transport.clone(),
        })
        .with_eth_horizon(cell);
        drop(old);
        assert!(s.start().is_ok());
        let servers = s.clients().unwrap().beacon.len();
        let failed = s.poll_once().unwrap_err();
        assert!(matches!(failed.stage, poll::Stage::Sync));
        assert!(s.light.lock().unwrap().is_none(), "the round started no light client");
        assert_eq!(transport.heads.load(SeqCst), servers, "each server's head, once");
        assert_eq!(transport.updates.load(SeqCst), 0, "no update and no finality asked");
        assert!(clock.health().may_sign(), "{:?}", clock.health());
        let day = u32::try_from(h.div_ceil(86_400)).unwrap();
        let waits = match s.cycle_input(day) {
            Err(DataError::Waiting(WaitReason::WaitingFinality, m)) => m == PAST_HORIZON_WORDS,
            _ => false,
        };
        assert!(waits, "day {day}, past the horizon, waits for finality");
    }

    /// Past the horizon the held slot no longer bounds a head from below in
    /// real time: a head more than a reorg's slots below the highest its
    /// server gave is no reference. A computer's clock set back ten minutes
    /// loses its references, and servers whose heads agree with it can't
    /// vouch for it. Must fail: such a head counted.
    #[test]
    fn past_the_horizon_a_head_below_one_counted_is_no_reference() {
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let held = following("horizon-back-slot", &node_api::EthHorizon::default()).2;
        let first = held + 64;
        let real_ms = eth::anchor::slot_start(first).unwrap() * 1000 + 6_000;
        let (mono, back) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let (m, b) = (mono.clone(), back.clone());
        let time: node_api::clock::TimeSource = Arc::new(move || {
            let mono_ms = m.load(SeqCst);
            node_api::sm::clock::Now { mono_ms, wall_ms: real_ms + mono_ms - b.load(SeqCst) }
        });
        let (s, transport, clock, _) = past_with("horizon-back", time);
        transport.head.store(first, SeqCst);
        assert!(s.poll_once().is_err());
        assert!(clock.health().may_sign(), "{:?}", clock.health());
        // A minute on, the clock set back ten minutes, and the servers'
        // heads agree with it: 45 slots below the ones they gave.
        mono.store(60_000, SeqCst);
        back.store(600_000, SeqCst);
        transport.head.store(first - 45, SeqCst);
        assert!(s.poll_once().is_err());
        let servers = s.clients().unwrap().beacon.len();
        assert_eq!(transport.heads.load(SeqCst), 2 * servers, "asked again: the clock was set");
        assert_eq!(clock.health(), node_api::ClockHealth::Unknown);
    }

    /// A day whose stored segment reaches a horizon moved earlier waits as
    /// a day past the horizon does (the store's check, `check_full`, says
    /// so with a wait): for finality, which the node shows for a day past
    /// the horizon as its one plain line (`PAST_HORIZON_DAY`), and never
    /// for the history, which it would look for from the network.
    #[test]
    fn a_segment_past_a_lowered_horizon_waits_as_a_day_past_it() {
        let e = eth::Error::Waiting("blocks 1-2 reach the fork horizon in force 3, at 4".into());
        assert!(matches!(prepare_error(e), DataError::Waiting(WaitReason::WaitingFinality, _)));
        let refused = eth::Error::Store("blocks 1-2 were decoded without a fork horizon".into());
        assert!(matches!(prepare_error(refused), DataError::Waiting(WaitReason::WaitingHistory, _)));
    }

    /// The Ethereum a configuration reads (`eth_network`): mainnet, and a
    /// devnet's own with `[devnet.ethereum]`. The reading
    /// (`DataSource::eth_chain`) is given for the configured chain alone,
    /// once the light client has an anchor and the execution servers said
    /// that chain id.
    #[test]
    fn the_reading_is_given_for_the_configured_chain_alone() {
        let main = node_api::Config::parse("").unwrap();
        assert_eq!(eth_network(&main), Some((BeaconNetwork::mainnet(), 1)));
        let devnet = "network = \"devnet\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n";
        assert_eq!(eth_network(&node_api::Config::parse(devnet).unwrap()), Some((BeaconNetwork::mainnet(), 1)));
        let own = format!(
            "{devnet}[devnet.ethereum]\nchain_id = 65290\ngenesis_time = 1795000000\nseconds_per_slot = 2\n\
             genesis_validators_root = \"0x{}\"\nfork_versions = [\"0x10000038\", \"0x20000038\", \"0x30000038\", \
             \"0x40000038\", \"0x50000038\", \"0x60000038\", \"0x70000038\"]\nfork_epochs = [0, 0, 0, 0, 0, 0, 0]\n",
            "07".repeat(32)
        );
        let own = node_api::Config::parse(&own).unwrap();
        let (net, id) = eth_network(&own).unwrap();
        assert_eq!(
            (id, net.seconds_per_slot, net.genesis_validators_root, net.is_mainnet()),
            (65_290, 2, [7; 32], false)
        );
        assert_eq!(net.slot_at(1_795_000_000 + 2 * 50), 50);

        let dir = std::env::temp_dir().join(format!("source-reading-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = EthSource::new(EthParams {
            config: own.validate().unwrap(),
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        })
        .reading_only();
        assert_eq!(s.network(), &net);
        assert_eq!(s.eth_chain(), None, "no anchor yet");
        s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(100, B256::from([1; 32])));
        s.poll_sm.step(poll::Event::Synced { number: 100, hash: [1; 32], block_unix: None }, 5);
        assert_eq!(s.eth_chain(), None, "its execution servers haven't said the chain id");
        *s.chain_seen.lock().unwrap() = Some(5);
        assert_eq!(s.eth_chain(), None, "its servers are on another chain");
        *s.chain_seen.lock().unwrap() = Some(65_290);
        assert_eq!(s.eth_chain(), Some((65_290, 2)));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B132: a panic while the light client's lock was held no longer fails
    /// every later poll until a restart. The next look drops the light client
    /// and says it starts again; the start after it asks the servers anew.
    #[test]
    fn a_panic_in_the_light_client_starts_it_again() {
        let dir = std::env::temp_dir().join(format!("source-light-poison-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        *s.light_sm.machine.lock().unwrap() = light::Light::Following { root: light::Root::Release, since: 1 };
        std::thread::scope(|sc| {
            let r = sc
                .spawn(|| {
                    let _held = s.light.lock().unwrap();
                    panic!("a parser broke mid-sync");
                })
                .join();
            assert!(r.is_err());
        });
        assert!(s.light.is_poisoned());
        match s.light_lock() {
            Err(PortError::Unavailable(m)) => assert!(m.contains("starts again"), "{m}"),
            other => panic!("{:?}", other.map(|g| g.is_some())),
        }
        assert!(!s.light.is_poisoned());
        assert!(
            matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Paused { renew: false, rounds: 1, .. }),
            "a round starts it again after a pause"
        );
        assert!(s.light_lock().unwrap().is_none());
        // The newest final block reads through a poisoned view too.
        s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(24_000_000, B256::repeat_byte(7)));
        std::thread::scope(|sc| {
            let _ = sc
                .spawn(|| {
                    let _w = s.view.write().unwrap();
                    panic!("broke while the view was held");
                })
                .join();
        });
        assert!(s.view.is_poisoned());
        assert_eq!(s.latest_finalized().unwrap(), (24_000_000, [7; 32]));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The agreement on cycle `day` of the synthetic chain's history, with
    /// its bundle and the certificate's header.
    fn agreement(day: u32) -> AgreedImport {
        let chain = crate::synthetic::SyntheticChain::new(5, 20_745, 20_748).unwrap();
        let cut = chain.cutoff(day);
        let logs: Vec<eth::IngestedLog> = chain.logs.iter().filter(|l| l.block_number <= cut.number).cloned().collect();
        let bundle = eth::history::HistoryBundle {
            start: HISTORY_START,
            start_parent_hash: B256::repeat_byte(3),
            through: cut.number,
            through_hash: cut.hash,
            through_timestamp: cut.timestamp,
            logs,
        };
        let history = bundle.commitment().unwrap();
        let header = node_api::types::CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: cut.number,
            cutoff_hash: cut.hash.0,
            cutoff_timestamp: cut.timestamp,
            wallet_root: [2; 32],
            wallet_count: 1,
            identity_count: 1,
            total_tdh: 10,
            token_root: [3; 32],
            token_count: 1,
        };
        AgreedImport {
            agreed: protocol::reports::AgreedHistory {
                cycle_day: day,
                history: protocol::messages::History { root: history.root.0, count: history.count },
                cycle_root: header.root(&node_api::NetworkParams::mainnet().network_id),
                roster_root: [4; 32],
                peers_agreed: 2,
                peers_asked: 3,
            },
            header,
            bundle: bundle.encode(),
            network_id: node_api::NetworkParams::mainnet().network_id,
        }
    }

    /// D168: from chain 2's first day the agreed root commits to chain 2's
    /// NETWORK_ID. rc.11 checked every header against chain 1's, so a node
    /// that joined after the switch was refused every agreement ("the
    /// header's root is not the agreed root"). A chain-1 agreement is still
    /// taken.
    #[test]
    fn a_chain_2_agreement_is_imported_and_a_chain_1_one_still_is() {
        let dir = std::env::temp_dir().join(format!("node-compute-chain2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for net in [node_api::NetworkParams::mainnet(), node_api::NetworkParams::mainnet_2()] {
            let s = source(&dir.join(&net.chain_id), "network");
            let mut import = agreement(20_746);
            import.network_id = net.network_id;
            // A root under the other chain's ID is still refused.
            let wrong =
                if net.chain == 1 { node_api::NetworkParams::mainnet_2() } else { node_api::NetworkParams::mainnet() };
            let mut other = import.clone();
            other.agreed.cycle_root = other.header.root(&wrong.network_id);
            assert!(matches!(s.import_agreed(other), Err(PortError::Invalid(_))), "chain {}", net.chain);
            import.agreed.cycle_root = import.header.root(&net.network_id);
            let root = import.agreed.cycle_root;
            s.import_agreed(import).unwrap_or_else(|e| panic!("chain {}: {e}", net.chain));
            assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 });
            s.confirm_agreed(20_746, &root).unwrap();
            drop(s);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before the light client has an anchor nothing is claimed: inputs
    /// wait, refBlocks and the latest block are unknown, the class is none.
    #[test]
    fn without_an_anchor_the_source_waits_and_claims_nothing() {
        let dir = std::env::temp_dir().join(format!("node-compute-noanchor-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(matches!(s.cycle_input(20_750), Err(DataError::Waiting(WaitReason::WaitingSource, _))));
        assert!(matches!(s.latest_finalized(), Err(PortError::Unavailable(_))));
        assert!(matches!(s.block_is_canonical(1, &[0; 32]), Err(PortError::Unavailable(_))));
        let st = s.status();
        assert_eq!((st.anchor, st.class, st.history), (None, None, HistoryState::Empty));
        // Polling without a started light client is an error, not a result.
        assert!(s.start().is_ok());
        assert!(s.poll(0).is_err());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// After a restart past the horizon in force the light client sets no
    /// anchor, yet a day whose t_N is at or past that horizon waits for
    /// finality, as it does with one: the node keeps its "not final" for
    /// the LATE window. A day before the horizon, and any day on a devnet's
    /// own Ethereum, which has no fork date, still waits for the source.
    /// Must fail: the wait for the source put back.
    #[test]
    fn without_an_anchor_a_day_past_the_horizon_waits_for_finality() {
        let dir = std::env::temp_dir().join(format!("node-compute-noanchor-past-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let h = 20_760 * 86_400;
        let cell = node_api::EthHorizon::default();
        cell.set(Arc::new(move |_| h));
        let mut s = source(&dir, "full").with_eth_horizon(cell);
        for day in [20_760, 20_761] {
            let past = match s.cycle_input(day) {
                Err(DataError::Waiting(WaitReason::WaitingFinality, m)) => m == PAST_HORIZON_WORDS,
                _ => false,
            };
            assert!(past, "day {day}, at or past the horizon");
        }
        let before = s.cycle_input(20_759);
        assert!(matches!(before, Err(DataError::Waiting(WaitReason::WaitingSource, _))), "the day before it");
        s.network = own_ethereum();
        let own = s.cycle_input(20_760);
        assert!(matches!(own, Err(DataError::Waiting(WaitReason::WaitingSource, _))), "a devnet's own Ethereum");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// B118: with every beacon server out of reach (Tor blocked), rc.6's
    /// start failed and the process stopped. The start asks no server; the
    /// polls start the light client, one round over the servers at a time
    /// with a growing pause between, and say how it goes.
    #[test]
    fn servers_out_of_reach_never_fail_the_start_and_are_asked_again_later() {
        let dir = std::env::temp_dir().join(format!("node-compute-unreached-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(s.start().is_ok(), "the start needs no server");
        let c = s.connecting().expect("Ethereum not reached yet");
        assert_eq!((c.since_unix, c.tried, c.rounds, c.next_try_unix), (20_750 * 86_400, 0, 0, None));
        let of = c.of;
        assert!(of >= 2, "the default beacon servers: {of}");

        // A round over every server, which fails: an error the node rides
        // out, with when it asks again.
        let e = s.poll(0).unwrap_err();
        assert!(matches!(&e, PortError::Unavailable(m) if m.ends_with("asking again in 30 s")), "{e}");
        let c = s.connecting().unwrap();
        assert_eq!((c.tried, c.of, c.rounds), (of, of, 1));
        assert_eq!(c.next_try_unix, Some(20_750 * 86_400 + 30));
        assert!(c.last_error.as_deref().is_some_and(|m| m.contains("offline")), "{c:?}");

        // Within the pause no server is asked: the answer is at once.
        let t = std::time::Instant::now();
        let e = s.poll(0).unwrap_err().to_string();
        assert!(e.contains("asking again in") && t.elapsed() < Duration::from_secs(1), "{e}");
        assert_eq!(s.connecting().unwrap().rounds, 1);

        // Past the pause the next round runs, and the pauses grow.
        for (round, pause) in [(2u32, 60u64), (3, 120), (4, 300), (5, 300)] {
            if let light::Light::Paused { next, .. } = &mut *s.light_sm.machine.lock().unwrap() {
                *next = 0;
            }
            let e = s.poll(0).unwrap_err().to_string();
            assert!(e.ends_with(&format!("asking again in {pause} s")), "{e}");
            assert_eq!(s.connecting().unwrap().rounds, round);
        }
        assert_eq!(light_retry_pause(0), Duration::from_secs(30));
        assert_eq!(light_retry_pause(99), Duration::from_secs(300));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A sync that fails because the light client's store passed its
    /// weak-subjectivity period starts it again; any other failure does not.
    #[test]
    fn only_an_expired_store_starts_the_light_client_again() {
        let ws = lightclient::Error::WeakSubjectivityExpired { finalized_epoch: 1, current_epoch: 99_999 };
        assert!(expired(&eth::Error::LightClient { endpoint: None, error: ws }));
        assert!(!expired(&eth::Error::LightClient {
            endpoint: None,
            error: lightclient::Error::UnknownFork { epoch: 1 }
        }));
        assert!(!expired(&eth::Error::Transport { endpoint: "a".into(), reason: "timed out".into() }));
        // Through the shell: following, then a failed sync.
        let dir = std::env::temp_dir().join(format!("node-compute-expired-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(s.start().is_ok());
        let following = light::Light::Following { root: light::Root::Release, since: 1 };
        *s.light_sm.machine.lock().unwrap() = following.clone();
        let clients = s.clients().unwrap();
        s.on_sync_failed(&clients, &eth::Error::Transport { endpoint: "a".into(), reason: "timed out".into() }, None);
        assert_eq!(*s.light_sm.machine.lock().unwrap(), following, "another failure is the poll's");
        let ws = lightclient::Error::WeakSubjectivityExpired { finalized_epoch: 1, current_epoch: 99_999 };
        s.on_sync_failed(&clients, &eth::Error::LightClient { endpoint: None, error: ws }, None);
        assert!(matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Due { renew: true, .. }));
        assert!(s.light_lock().unwrap().is_none(), "the light client is dropped");
        assert_eq!(s.connecting().unwrap().why.as_deref(), Some("CHECKPOINT"));
        // The next poll's round starts it again from this build's
        // checkpoint; out of reach, it waits as any round does, still
        // renewing.
        assert!(s.poll(0).is_err());
        let m = s.light_sm.machine.lock().unwrap().clone();
        assert!(
            matches!(&m, light::Light::Paused { renew: true, rounds: 1, last, .. } if last.why == light::Why::NoAnswer),
            "{m:?}"
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
        // A build with no checkpoint says to update, and asks no server for
        // a root.
        let s = source(&dir, "full").with_release_checkpoint(None);
        assert!(s.start().is_ok());
        *s.light_sm.machine.lock().unwrap() = light::Light::Following { root: light::Root::Saved, since: 1 };
        let ws = lightclient::Error::WeakSubjectivityExpired { finalized_epoch: 1, current_epoch: 99_999 };
        s.on_sync_failed(&s.clients().unwrap(), &eth::Error::LightClient { endpoint: None, error: ws }, None);
        let e = s.poll(0).unwrap_err().to_string();
        assert!(e.contains("update the validator"), "{e}");
        let c = s.connecting().unwrap();
        assert_eq!((c.why.as_deref(), c.tried), (Some("CHECKPOINT"), 0), "{c:?}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store another program holds no longer stops the start (and with
    /// it the page): the source starts without it, says so, and opens it at
    /// the next poll once it is free.
    #[test]
    fn a_store_that_wont_open_is_opened_at_a_later_poll() {
        let dir = std::env::temp_dir().join(format!("node-compute-locked-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = node_api::Config::parse("").unwrap().validate().unwrap();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        });
        std::fs::create_dir_all(s.params.data.eth()).unwrap();
        let other = Store::open(&s.store_dir()).unwrap();
        assert!(s.start().is_ok(), "the start goes on without the store");
        assert!(!s.store_ready());
        assert_eq!(s.trouble().as_deref(), Some(poll::STORE_TROUBLE_WORDS));
        assert!(s.connecting().is_some(), "the light client starts all the same");
        assert!(s.poll(0).is_err());
        assert!(!s.store_ready(), "still held");
        let failing = s.status().failing.expect("the status says the polls fail");
        assert!(!failing.1.is_empty());
        drop(other);
        assert!(s.poll(0).is_err(), "the light client is out of reach");
        assert!(s.store_ready(), "opened at the poll");
        assert_eq!(s.trouble(), None);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A scan that left the store refusing writes (a write it could not
    /// undo) does not answer the poll, whatever the scan said: the store is
    /// lost, and the next poll opens it again. A scan that ended well
    /// answers it.
    #[test]
    fn a_scan_that_left_the_store_refusing_writes_does_not_answer() {
        let dir = std::env::temp_dir().join(format!("node-compute-endscan-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        let Err(Failed { stage, .. }) = s.end_scan(true, Ok(())) else { panic!("answered") };
        assert_eq!(stage, poll::Stage::Store);
        assert!(!s.store_ready(), "lost");
        assert_eq!(s.poll_sm.machine.lock().unwrap().answered, None);
        assert!(s.poll(0).is_err());
        assert!(s.store_ready(), "opened again at the next poll");
        assert!(s.end_scan(false, Ok(())).is_ok());
        assert!(s.poll_sm.machine.lock().unwrap().answered.is_some());
        let Err(Failed { stage, .. }) = s.end_scan(false, Err(PortError::Unavailable("x".into()))) else { panic!() };
        assert_eq!(stage, poll::Stage::Scan);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A store a panic left half written in memory (its lock poisoned), or
    /// one that refused every write after a write it could not undo, is
    /// let go and opened again from disk at the next poll, where every
    /// later poll, input and import failed until a restart.
    #[test]
    fn a_lost_store_is_opened_again_at_the_next_poll() {
        let dir = std::env::temp_dir().join(format!("node-compute-lost-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(s.start().is_ok());
        std::thread::scope(|sc| {
            let r = sc
                .spawn(|| {
                    let _held = s.store.lock().unwrap();
                    panic!("a scan's answer broke a parser");
                })
                .join();
            assert!(r.is_err());
        });
        assert!(s.store_guard().is_none(), "what the panic left is let go");
        assert!(!s.store.is_poisoned());
        assert!(!s.store_ready());
        assert!(s.poll(0).is_err());
        assert!(s.store_guard().is_some() && s.store_ready(), "opened again from disk");
        s.poll_sm.step(poll::Event::StoreLost { fault: poll::StoreFault::Poisoned }, 1);
        assert!(!s.store_ready());
        assert!(s.poll(0).is_err());
        assert!(s.store_ready(), "opened again");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A bundle whose root differs is dropped; when its folder can't be set
    /// aside (Windows refuses while a program holds a file in it), the old
    /// store is opened again as it was, where the source was left with no
    /// store until a restart. Once the file is let go, the drop goes
    /// through.
    #[test]
    fn a_bundle_that_cant_be_dropped_whole_leaves_the_store_as_it_was() {
        let dir = std::env::temp_dir().join(format!("node-compute-drop-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "network");
        s.import_agreed(agreement(20_746)).unwrap();
        assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 });
        let path = s.store_dir().join("held-by-another-program");
        std::fs::write(&path, b"x").unwrap();
        let held = std::fs::File::open(&path).unwrap();
        let r = s.confirm_agreed(20_746, &[9; 32]);
        assert!(s.store_guard().is_some(), "never no store");
        if cfg!(windows) {
            assert!(matches!(r, Err(ConfirmError::Store { .. })), "{r:?}");
            assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 }, "as it was");
            assert!(pending_file_exists(&dir));
            drop(held);
            assert_eq!(s.confirm_agreed(20_746, &[9; 32]), Err(ConfirmError::NotTheAgreedRoot { day: 20_746 }));
        } else {
            drop(held);
            assert_eq!(r, Err(ConfirmError::NotTheAgreedRoot { day: 20_746 }));
        }
        assert!(s.store_guard().as_ref().is_some_and(|st| st.last_commit().is_none()), "an empty store");
        assert_eq!(s.history_state(), HistoryState::AwaitingAgreement);
        assert!(!pending_file_exists(&dir));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A full check's scan that reaches the final block marks the history
    /// held in the store's own folder: a restart says so at once, also
    /// with its view's lock poisoned (it read "no history" then). A store
    /// replaced takes its mark with it.
    #[test]
    fn a_full_scan_that_reaches_the_final_block_marks_its_history_held() {
        let dir = tmp("full-scan");
        mainnet_store::write(&dir.join("eth").join("store"), 5_000, true);
        let s = opened(&dir, "full");
        assert_eq!(s.history_state(), HistoryState::Empty, "a first check not finished yet");
        let chain = Arc::new(mainnet_store::FixtureChain::new());
        let anchor = FinalizedAnchor::assumed(mainnet_store::LAST, chain.hash(mainnet_store::LAST));
        {
            let mut g = s.store_guard();
            s.advance(&fixture_clients(&chain), g.as_mut().unwrap(), &anchor).unwrap();
        }
        let held = HistoryState::Held { kind: HistoryKind::FullCheck, through: mainnet_store::LAST };
        assert_eq!(s.history_state(), held);
        drop(s);
        let s = opened(&dir, "full");
        assert_eq!(s.history_state(), held, "said at once after a restart");
        std::thread::scope(|sc| {
            let _ = sc
                .spawn(|| {
                    let _w = s.view.write().unwrap();
                    panic!("broke while the view was held");
                })
                .join();
        });
        assert!(s.view.is_poisoned());
        assert_eq!(s.history_state(), held, "never \"no history\" for a poisoned lock");
        drop(s);
        std::fs::remove_dir_all(dir.join("eth").join("store")).unwrap();
        assert_eq!(opened(&dir, "full").history_state(), HistoryState::Empty, "a new store, no mark");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A failed poll keeps what the last sync gave in the status (the final
    /// block, when this node first saw it, its own time, the class) and
    /// says since when the polls fail and why; a poll that answers ends it.
    #[test]
    fn a_failed_poll_keeps_the_status_and_says_why() {
        let dir = std::env::temp_dir().join(format!("node-compute-keeps-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(24_000_000, B256::repeat_byte(7)));
        s.poll_sm.step(poll::Event::Synced { number: 24_000_000, hash: [7; 32], block_unix: Some(1_000) }, 1_100);
        s.poll_sm.step(poll::Event::PollAnswered, 1_100);
        let before = s.status();
        s.poll_sm.step(poll::Event::PollFailed { stage: poll::Stage::Scan }, 1_130);
        let after = s.status();
        assert_eq!(
            (after.anchor, after.anchor_unix, after.anchor_block_unix),
            (Some((24_000_000, [7; 32])), Some(1_100), Some(1_000))
        );
        assert_eq!(after.class, Some(SourceClass::Verified));
        assert_eq!((after.anchor, after.class), (before.anchor, before.class));
        assert_eq!(after.failing, Some((1_130, poll::failing_words(poll::Stage::Scan).to_string())));
        s.poll_sm.step(poll::Event::PollAnswered, 1_160);
        assert_eq!(s.status().failing, None);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Every beacon server replies, each with an HTTP error.
    struct Refusing;

    impl eth::Transport for Refusing {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no execution here".into())
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Ok(eth::HttpReply { status: 404, body: b"not found".to_vec(), retry_after: None })
        }
    }

    /// Servers that reply, each with an HTTP error, were "no answer" to the
    /// page and the CLI, which guessed from the servers' states. The round
    /// says itself why it ended: servers replied and none started the light
    /// client; servers out of reach gave no answer.
    #[test]
    fn a_round_says_whether_servers_replied() {
        let dir = std::env::temp_dir().join(format!("node-compute-refusing-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        for (transport, why) in [
            (Arc::new(Refusing) as Arc<dyn eth::Transport>, "REFUSED"),
            (Arc::new(Offline) as Arc<dyn eth::Transport>, "NO_ANSWER"),
        ] {
            let s = EthSource::new(EthParams {
                config: node_api::Config::parse("").unwrap().validate().unwrap(),
                data: DataDir::new(&dir),
                clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
                transport,
            });
            assert!(s.start().is_ok());
            assert_eq!(s.connecting().unwrap().why, None, "no round has ended");
            assert!(s.poll(0).is_err());
            let c = s.connecting().unwrap();
            assert_eq!((c.why.as_deref(), c.tried, c.rounds), (Some(why), c.of, 1), "{c:?}");
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// B132: a Windows tester's validator said "not asked yet" for every
    /// server for hours, across a restart. A saved light-client state that
    /// can't be read failed each round before any server was asked; it is
    /// now no state, and the round asks the servers from the checkpoint.
    #[test]
    fn a_saved_state_that_cant_be_read_never_stops_the_start() {
        let dir = std::env::temp_dir().join(format!("node-compute-badstate-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "full");
        assert!(s.start().is_ok());
        std::fs::write(s.light_state_path(), "0x12\n").unwrap();
        let e = s.poll(0).unwrap_err().to_string();
        assert!(!e.contains("anchor state"), "{e}");
        let c = s.connecting().unwrap();
        assert_eq!((c.tried, c.rounds), (c.of, 1), "every server asked: {c:?}");
        assert!(c.last_error.as_deref().is_some_and(|m| m.contains("offline")), "{c:?}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A configured checkpoint that is not a root still stops the start,
    /// with its message: waiting would not fix it.
    #[test]
    fn a_bad_checkpoint_still_stops_the_start() {
        let dir = std::env::temp_dir().join(format!("node-compute-badcp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // The configuration's check refuses it; a configuration that passed
        // an older check reaches the start, which refuses it too.
        assert!(node_api::Config::parse("[ethereum]\ncheckpoint = \"0x1234\"\n").unwrap().validate().is_err());
        let mut config = node_api::Config::parse("").unwrap().validate().unwrap();
        config.config.ethereum.checkpoint = Some("0x1234".into());
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: Arc::new(Offline),
        });
        let e = s.start().unwrap_err();
        assert!(matches!(&e, PortError::Invalid(m) if m.contains("checkpoint")), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A JSON-RPC server of a synthetic linked header chain, counting the
    /// headers it serves and the most calls it answered at once (each takes
    /// `delay_ms`).
    #[derive(Default)]
    struct Chain {
        by_number: BTreeMap<u64, Value>,
        served: std::sync::atomic::AtomicU64,
        delay_ms: u64,
        in_flight: std::sync::atomic::AtomicU64,
        most_in_flight: std::sync::atomic::AtomicU64,
    }

    fn header_json(h: &ethverify::Header) -> Value {
        let f = h.fields();
        let hex = |b: &[u8]| format!("0x{}", ethverify::alloy_primitives::hex::encode(b));
        let q = |v: u64| format!("0x{v:x}");
        serde_json::json!({
            "parentHash": format!("{:#x}", f.parent_hash), "sha3Uncles": format!("{:#x}", f.ommers_hash),
            "miner": format!("{:#x}", f.beneficiary), "stateRoot": format!("{:#x}", f.state_root),
            "transactionsRoot": format!("{:#x}", f.transactions_root), "receiptsRoot": format!("{:#x}", f.receipts_root),
            "logsBloom": hex(f.logs_bloom.as_slice()), "difficulty": format!("{:#x}", f.difficulty),
            "number": q(f.number), "gasLimit": q(f.gas_limit), "gasUsed": q(f.gas_used), "timestamp": q(f.timestamp),
            "extraData": hex(&f.extra_data), "mixHash": format!("{:#x}", f.mix_hash), "nonce": hex(f.nonce.as_slice()),
            "baseFeePerGas": q(f.base_fee_per_gas.unwrap_or(7)),
            "withdrawalsRoot": format!("{:#x}", f.withdrawals_root.unwrap_or_default()),
            "blobGasUsed": q(0), "excessBlobGas": q(0),
            "parentBeaconBlockRoot": format!("{:#x}", f.parent_beacon_block_root.unwrap_or_default()),
            "requestsHash": format!("{:#x}", f.requests_hash.unwrap_or_default()),
            "hash": format!("{:#x}", h.hash()),
        })
    }

    /// `n` linked Osaka headers from block `first`, 12 s apart, in October
    /// 2026. Their bloom has one bit: no address of the set (three bits
    /// each) can be in it, so a scan reads no receipts of them.
    fn synthetic_headers(first: u64, n: u64) -> Vec<ethverify::Header> {
        let mut out: Vec<ethverify::Header> = Vec::new();
        let mut bloom = [0u8; 256];
        bloom[0] = 1;
        for i in 0..n {
            let inner = ethverify::alloy_consensus::Header {
                parent_hash: out.last().map_or(B256::repeat_byte(0x65), ethverify::Header::hash),
                logs_bloom: ethverify::alloy_primitives::Bloom::from(bloom),
                number: first + i,
                timestamp: 20_750 * 86_400 + 12 * i,
                gas_limit: 60_000_000,
                base_fee_per_gas: Some(7),
                withdrawals_root: Some(B256::repeat_byte(1)),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::repeat_byte(2)),
                requests_hash: Some(B256::repeat_byte(3)),
                ..Default::default()
            };
            out.push(ethverify::Header::from_fields(inner, ethverify::Schema::Osaka).unwrap());
        }
        out
    }

    impl eth::Transport for Chain {
        fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.in_flight.fetch_add(1, SeqCst) + 1;
            self.most_in_flight.fetch_max(now, SeqCst);
            std::thread::sleep(Duration::from_millis(self.delay_ms));
            self.in_flight.fetch_sub(1, SeqCst);
            let request: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let one = |c: &Value| {
                let n = c["params"][0].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let result = n.and_then(|n| self.by_number.get(&n).cloned());
                if result.is_some() {
                    self.served.fetch_add(1, Relaxed);
                }
                match result {
                    Some(r) => serde_json::json!({"jsonrpc": "2.0", "id": c["id"], "result": r}),
                    None => {
                        serde_json::json!({"jsonrpc": "2.0", "id": c["id"], "error": {"code": -32000, "message": "no"}})
                    }
                }
            };
            let reply = match &request {
                Value::Array(calls) => Value::Array(calls.iter().map(one).collect()),
                c => one(c),
            };
            Ok(eth::HttpReply { status: 200, body: serde_json::to_vec(&reply).unwrap(), retry_after: None })
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no beacon here".into())
        }
    }

    /// Security review H7: a bundle is imported only when its leaves through
    /// the release's pinned B_N hash to the pinned history; an agreement
    /// older than the pin, or another past, is refused.
    #[test]
    fn the_agreed_history_must_extend_the_release_pin() {
        let dir = std::env::temp_dir().join(format!("node-compute-pin-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let chain = crate::synthetic::SyntheticChain::new(5, 20_745, 20_748).unwrap();
        let cut = chain.cutoff(20_745);
        let logs: Vec<eth::IngestedLog> = chain.logs.iter().filter(|l| l.block_number <= cut.number).cloned().collect();
        let h = eth::canonical::history_root(&logs).unwrap();
        let pin = node_api::release::HistoryPin {
            cycle_day: 20_745,
            cutoff_number: cut.number,
            history_root: h.root.0,
            history_count: h.count,
        };
        let pinned = |d: &std::path::Path, p| source(d, "network").with_history_pin(Some(p));
        // The right past: taken.
        let s = pinned(&dir.join("a"), pin);
        s.import_agreed(agreement(20_746)).unwrap();
        assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 });
        drop(s);
        // Another past through the pinned block: refused, nothing kept.
        let other = node_api::release::HistoryPin { history_root: [7; 32], ..pin };
        let s = pinned(&dir.join("b"), other);
        assert!(matches!(s.import_agreed(agreement(20_746)), Err(PortError::Refused(_))));
        assert!(s.store.lock().unwrap().as_ref().unwrap().last_commit().is_none());
        drop(s);
        // An agreement older than the pin cannot be checked against it.
        let later =
            node_api::release::HistoryPin { cycle_day: 20_747, cutoff_number: chain.cutoff(20_747).number, ..pin };
        let s = pinned(&dir.join("c"), later);
        assert!(matches!(s.import_agreed(agreement(20_746)), Err(PortError::Refused(_))));
        drop(s);
        // Mainnet's pin is the release's.
        assert_eq!(source(&dir.join("d"), "network").history_pin, None);
        let fresh = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: DataDir::new(dir.join("e")),
            clock: Arc::new(node_api::ManualClock::at(0)),
            transport: Arc::new(Offline),
        });
        assert_eq!(fresh.history_pin, node_api::release::RELEASE_HISTORY);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Beacon servers that each report every root canonical and finalized.
    struct Confirming;

    impl eth::Transport for Confirming {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no execution here".into())
        }
        fn get_json(&self, url: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            let root = url.rsplit('/').next().unwrap_or_default();
            let body = serde_json::json!({"data": {"root": root, "canonical": true}, "finalized": true});
            Ok(eth::HttpReply { status: 200, body: body.to_string().into_bytes(), retry_after: None })
        }
    }

    /// Security review M1: the beacon server that supplied a root does not
    /// confirm it; a configured root needs two servers, the release's one.
    #[test]
    fn the_server_that_supplied_the_root_does_not_confirm_it() {
        let t: Arc<dyn eth::Transport> = Arc::new(Confirming);
        let beacon = |n: usize| {
            let eps = (0..n).map(|i| BeaconEndpoint::new(format!("b{i}"), format!("https://b{i}.example"))).collect();
            BeaconClient::new(t.clone(), eps).unwrap()
        };
        let two = CheckpointConfig { root: [5; 32], min_confirmations: 2 };
        let one = CheckpointConfig { root: [5; 32], min_confirmations: 1 };
        let first = CheckpointSource::FirstServer;
        assert!(confirm_checkpoint(&beacon(2), &t, &two, first).is_err(), "one other server is not two");
        assert_eq!(confirm_checkpoint(&beacon(3), &t, &two, first).unwrap().confirmed, 2, "the supplier left out");
        let aliases = vec![
            BeaconEndpoint::new("supplier", "https://a.example"),
            BeaconEndpoint::new("same", "https://a.example/"),
            BeaconEndpoint::new("other", "https://b.example"),
        ];
        let aliased = BeaconClient::new(t.clone(), aliases).unwrap();
        assert!(confirm_checkpoint(&aliased, &t, &two, first).is_err());
        assert_eq!(confirm_checkpoint(&aliased, &t, &two, CheckpointSource::Configured).unwrap().confirmed, 2);
        assert_eq!(confirm_checkpoint(&beacon(2), &t, &two, CheckpointSource::Configured).unwrap().confirmed, 2);
        assert_eq!(confirm_checkpoint(&beacon(1), &t, &one, CheckpointSource::Release).unwrap().confirmed, 1);
        assert!(confirm_checkpoint(&beacon(1), &t, &two, CheckpointSource::Configured).is_err());
        // The release ships one, and no default beacon server is plain HTTP.
        let cfg = node_api::Config::parse("").unwrap().validate().unwrap();
        let s = EthSource::new(EthParams {
            config: cfg.clone(),
            data: scratch_data(),
            clock: Arc::new(node_api::ManualClock::at(0)),
            transport: t.clone(),
        });
        let (c, src) = s.checkpoint(&beacon(1), false).unwrap();
        assert_eq!((src, c.min_confirmations), (CheckpointSource::Release, 1));
        assert!(cfg.beacon.iter().all(|b| b.url.starts_with("https://")), "{:?}", cfg.beacon);
        assert!(cfg.warnings.iter().all(|w| !w.contains("checkpoint")), "{:?}", cfg.warnings);
    }

    /// Beacon servers answering `headers/head` by host: `bad` with an
    /// impossible slot, `good` with `slot`, any other with an error.
    struct Heads {
        bad: String,
        slot: u64,
    }

    impl eth::Transport for Heads {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no execution here".into())
        }
        fn get_json(&self, url: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            let slot = match url.strip_suffix("/eth/v1/beacon/headers/head") {
                Some("https://bad.example") => self.bad.clone(),
                Some("https://good.example") => self.slot.to_string(),
                _ => return Err("connection refused".into()),
            };
            let body = serde_json::json!({"data": {"header": {"message": {"slot": slot}}}});
            Ok(eth::HttpReply { status: 200, body: body.to_string().into_bytes(), retry_after: None })
        }
    }

    /// B109 (Codex ETH-01): one beacon server's impossible head slot used to
    /// overflow `genesis + 12 × slot` and panic the poll before its scan.
    /// Now that server's answer is dropped and marked failing, and the
    /// healthy server's reference still sets the clock. Offline, a few
    /// requests per case.
    #[test]
    fn an_impossible_head_slot_drops_that_servers_reference_only() {
        use node_api::status::{SERVER_FAILING, SERVER_OK};
        let slot = eth::anchor::slot_at(now_unix());
        let finalized = slot - 64;
        let overflow = (u64::MAX - MAINNET_BEACON_GENESIS) / 12 + 1;
        for bad in [u64::MAX, overflow, finalized - 1, finalized + eth::beacon::MAX_HEAD_LEAD_SLOTS + 1] {
            let t = Arc::new(Heads { bad: bad.to_string(), slot });
            let clock = Arc::new(node_api::SystemClock::new());
            let s = EthSource::new(EthParams {
                config: node_api::Config::parse("").unwrap().validate().unwrap(),
                data: scratch_data(),
                clock: clock.clone(),
                transport: t.clone(),
            });
            let t: Arc<dyn eth::Transport> = t;
            let rpc =
                || RpcClient::new(t.clone(), vec![Endpoint::new("e", "https://e.example")], RetryPolicy::default());
            let eps = ["bad", "good", "down"].map(|n| BeaconEndpoint::new(n, format!("https://{n}.example")));
            let clients = Clients {
                rpc: rpc().unwrap(),
                prove: rpc().unwrap(),
                archive: rpc().unwrap(),
                logs: None,
                beacon: BeaconClient::new(t.clone(), eps.to_vec()).unwrap(),
                own: false,
                servers: vec![],
            };
            s.feed_clock(&clients, finalized);
            let h = clock.health();
            assert!(
                matches!(h, node_api::ClockHealth::Synchronized { offset_secs, sources: 1 } if offset_secs.abs() <= 13),
                "{bad}: the healthy server's reference alone, {h:?}"
            );
            let state = |n: &str| server_state(&clients.health(n, "beacon"), false);
            assert_eq!([state("bad"), state("good"), state("down")], [SERVER_FAILING, SERVER_OK, SERVER_FAILING]);
            let e = clients.beacon.health(0).last_error.unwrap_or_default();
            assert!(e.contains("head") && e.contains(&bad.to_string()), "{bad}: {e}");
        }
    }

    /// A beacon server at its head as real time passes: real time is the
    /// slot `first`'s start plus `mono` milliseconds.
    struct RealHead {
        first: u64,
        mono: Arc<std::sync::atomic::AtomicU64>,
        asked: std::sync::atomic::AtomicUsize,
    }

    impl eth::Transport for RealHead {
        fn post_json(&self, _: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no execution here".into())
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let slot = self.first + self.mono.load(std::sync::atomic::Ordering::SeqCst) / 12_000;
            let body = serde_json::json!({"data": {"header": {"message": {"slot": slot.to_string()}}}});
            Ok(eth::HttpReply { status: 200, body: body.to_string().into_bytes(), retry_after: None })
        }
    }

    /// A clock three hours ahead reads Off and is measured at every poll.
    /// The holder sets it right: it is checked again at once, says so, and
    /// signs nothing until the next poll's feed judges it. Synchronized, the
    /// servers are asked once a minute, and the clock stays within a few
    /// seconds as real time passes.
    #[test]
    fn a_clock_set_right_is_judged_again_at_the_next_poll() {
        use node_api::sm::clock::{ClockAlert, Now};
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let first = eth::anchor::slot_at(now_unix());
        let real_ms = eth::anchor::slot_start(first).unwrap() * 1000;
        let mono = Arc::new(AtomicU64::new(0));
        let heads = Arc::new(RealHead { first, mono: mono.clone(), asked: std::sync::atomic::AtomicUsize::new(0) });
        // The wall clock: real time plus `ahead_ms`.
        let ahead = Arc::new(AtomicU64::new(3 * 3_600_000));
        let (m, a) = (mono.clone(), ahead.clone());
        let clock = Arc::new(node_api::SystemClock::with_time(Arc::new(move || {
            let mono_ms = m.load(SeqCst);
            Now { mono_ms, wall_ms: real_ms + mono_ms + a.load(SeqCst) }
        })));
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: scratch_data(),
            clock: clock.clone(),
            transport: heads.clone(),
        });
        let t: Arc<dyn eth::Transport> = heads.clone();
        let rpc = || RpcClient::new(t.clone(), vec![Endpoint::new("e", "https://e.example")], RetryPolicy::default());
        let clients = Clients {
            rpc: rpc().unwrap(),
            prove: rpc().unwrap(),
            archive: rpc().unwrap(),
            logs: None,
            beacon: BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("a", "https://a.example")]).unwrap(),
            own: false,
            servers: vec![],
        };
        // A poll's feed `secs` into the run: the heads asked so far.
        let poll = |secs: u64| {
            mono.store(secs * 1000, SeqCst);
            s.feed_clock(&clients, first - 64);
            heads.asked.load(SeqCst)
        };
        assert_eq!(poll(0), 1);
        assert!(matches!(clock.view().alert, ClockAlert::Off { offset_secs } if offset_secs < -10_000));
        assert_eq!(poll(30), 2, "off: at every poll");
        // Set right between two polls: checked again, and not signing yet.
        ahead.store(0, SeqCst);
        mono.store(40_000, SeqCst);
        let v = clock.view();
        assert_eq!((v.alert, v.feed_due, v.health.may_sign()), (ClockAlert::Unchecked, true, false));
        assert_eq!(poll(60), 3, "set since its last references: at once");
        for (secs, asked) in [(60, 3), (90, 3), (120, 4), (150, 4), (180, 5), (3_000, 6)] {
            assert_eq!(poll(secs), asked, "synchronized: once a minute ({secs} s)");
            let v = clock.view();
            assert!(
                matches!(v.health, node_api::ClockHealth::Synchronized { offset_secs, .. } if offset_secs.abs() <= 6),
                "{v:?}"
            );
            assert_eq!(v.alert, ClockAlert::Clear);
        }
    }

    /// A clock set an hour behind: the light client refuses the servers'
    /// answers as signed in the future, so the sync fails and the poll
    /// never reached the feed; the clock stayed unmeasured and the alert
    /// silent. A failed sync that refused an answer for the clock measures
    /// it all the same and the clock reads off; any other failed sync asks
    /// the servers nothing more.
    #[test]
    fn a_sync_refused_for_the_clock_still_measures_it() {
        use node_api::sm::clock::{ClockAlert, Now};
        use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
        let first = eth::anchor::slot_at(now_unix());
        let real_ms = eth::anchor::slot_start(first).unwrap() * 1000;
        let mono = Arc::new(AtomicU64::new(0));
        let heads = Arc::new(RealHead { first, mono: mono.clone(), asked: std::sync::atomic::AtomicUsize::new(0) });
        let m = mono.clone();
        let clock = Arc::new(node_api::SystemClock::with_time(Arc::new(move || {
            let mono_ms = m.load(SeqCst);
            Now { mono_ms, wall_ms: real_ms + mono_ms - 3_600_000 }
        })));
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: scratch_data(),
            clock: clock.clone(),
            transport: heads.clone(),
        });
        let t: Arc<dyn eth::Transport> = heads.clone();
        let rpc = || RpcClient::new(t.clone(), vec![Endpoint::new("e", "https://e.example")], RetryPolicy::default());
        let clients = Clients {
            rpc: rpc().unwrap(),
            prove: rpc().unwrap(),
            archive: rpc().unwrap(),
            logs: None,
            beacon: BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("a", "https://a.example")]).unwrap(),
            own: false,
            servers: vec![],
        };
        *s.light_sm.machine.lock().unwrap() = light::Light::Following { root: light::Root::Saved, since: 1 };
        let refused = eth::Error::Unavailable { what: "a light-client finality update".into(), attempts: vec![] };
        s.on_sync_failed(&clients, &refused, None);
        assert_eq!(heads.asked.load(SeqCst), 0, "another failure asks for no head");
        assert_eq!(clock.view().alert, ClockAlert::Keep);
        s.on_sync_failed(&clients, &refused, Some(first - 64));
        assert_eq!(heads.asked.load(SeqCst), 1);
        assert!(
            matches!(clock.view().alert, ClockAlert::Off { offset_secs } if (3_590..=3_610).contains(&offset_secs))
        );
        assert!(matches!(*s.light_sm.machine.lock().unwrap(), light::Light::Following { .. }), "still following");
    }

    /// `tried` counts the servers the round asked, not the whole run's: the
    /// first round confirms the signed list's checkpoint with every server;
    /// the next, with no checkpoint left, asks the first server alone for
    /// a root.
    #[test]
    fn tried_counts_the_rounds_servers() {
        let dir = std::env::temp_dir().join(format!("node-compute-tried-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let listed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let l = listed.clone();
        let s = source(&dir, "full").with_release_checkpoint(None).with_list_checkpoint(Arc::new(move || {
            l.load(std::sync::atomic::Ordering::SeqCst).then_some(([7; 32], 64))
        }));
        assert!(s.start().is_ok());
        assert!(s.poll(0).is_err());
        let c = s.connecting().unwrap();
        assert!(c.of >= 2 && c.tried == c.of, "{c:?}");
        listed.store(false, std::sync::atomic::Ordering::SeqCst);
        if let light::Light::Paused { next, .. } = &mut *s.light_sm.machine.lock().unwrap() {
            *next = 0;
        }
        assert!(s.poll(0).is_err());
        let c = s.connecting().unwrap();
        assert_eq!((c.tried, c.rounds), (1, 2), "{c:?}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Execution servers by URL: `busy` answers every call with a JSON-RPC
    /// busy error, `good` with a block number.
    struct BusyAndGood;

    impl eth::Transport for BusyAndGood {
        fn post_json(&self, url: &str, _: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            let body = match url {
                "https://rpc.busy.example" => r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"busy"}}"#,
                _ => r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#,
            };
            Ok(eth::HttpReply { status: 200, body: body.into(), retry_after: None })
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no beacon here".into())
        }
    }

    /// B113 (Codex ETH-02): a server that answered only errors used to be
    /// named the data source when its retries outnumbered the calls of the
    /// server that served the data. The report names the server whose
    /// answers passed.
    #[test]
    fn the_data_source_named_is_the_server_whose_answers_passed() {
        let t: Arc<dyn eth::Transport> = Arc::new(BusyAndGood);
        let s = EthSource::new(EthParams {
            config: node_api::Config::parse("").unwrap().validate().unwrap(),
            data: scratch_data(),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: t.clone(),
        });
        let quick =
            RetryPolicy { attempts: 4, base_delay: Duration::ZERO, max_delay: Duration::ZERO, ..Default::default() };
        let eps = vec![
            Endpoint::new("busy", "https://rpc.busy.example").as_primary(),
            Endpoint::new("good", "https://rpc.good.example"),
        ];
        let clients = Clients {
            rpc: RpcClient::new(t.clone(), eps.clone(), quick).unwrap(),
            prove: RpcClient::new(t.clone(), eps.clone(), quick).unwrap().with_rpc_errors_as_answers(),
            archive: RpcClient::new(t.clone(), eps, quick).unwrap(),
            logs: None,
            beacon: BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b", "https://b.example")]).unwrap(),
            own: false,
            servers: vec![
                ServerRow::new("busy", "execution", &ServerSpec::parse("busy=https://rpc.busy.example").unwrap()),
                ServerRow::new("good", "execution", &ServerSpec::parse("good=https://rpc.good.example").unwrap()),
            ],
        };
        let read = |ep: usize| clients.rpc.call_on(ep, "eth_blockNumber", serde_json::json!([]));
        assert_eq!(clients.rpc.first_ok("the latest block", "eth_blockNumber", read).unwrap(), "0x10");
        let (busy, good) = (clients.rpc.share(0), clients.rpc.share(1));
        assert!(busy.calls > good.calls, "the old rule's pick: {busy:?} {good:?}");
        let e = s.source_evidence(&clients, &FinalizedAnchor::assumed(1, B256::ZERO));
        assert_eq!((e.class, e.source_text.as_str()), (SourceClass::Verified, "good.example"));
    }

    /// The hourly line of what Ethereum's RPC servers sent: per method, from
    /// the clients' own counts, the hour's share and the total since the
    /// run started, with the requests, retry rounds and failures.
    #[test]
    fn the_hourly_line_says_the_bytes_by_method() {
        let t: Arc<dyn eth::Transport> = Arc::new(BusyAndGood);
        let quick =
            RetryPolicy { attempts: 2, base_delay: Duration::ZERO, max_delay: Duration::ZERO, ..Default::default() };
        let good = || vec![Endpoint::new("good", "https://rpc.good.example")];
        let busy_first = || {
            vec![
                Endpoint::new("busy", "https://rpc.busy.example").as_primary(),
                Endpoint::new("good", "https://rpc.good.example"),
            ]
        };
        let clients = Clients {
            rpc: RpcClient::new(t.clone(), busy_first(), quick).unwrap(),
            prove: RpcClient::new(t.clone(), busy_first(), quick).unwrap().with_rpc_errors_as_answers(),
            archive: RpcClient::new(t.clone(), good(), quick).unwrap(),
            logs: Some(RpcClient::new(t.clone(), good(), quick).unwrap()),
            beacon: BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b", "https://b.example")]).unwrap(),
            own: false,
            servers: vec![],
        };
        let start = Received::of(&clients);
        assert_eq!(start, Received::default());
        assert_eq!(bytes_line(&start, &start, "the last hour"), None, "nothing asked: no line");
        // The busy server answers "busy" twice (one retry round), then the
        // good one answers.
        clients.rpc.call("eth_blockNumber", serde_json::json!([])).unwrap();
        clients.archive.call("eth_getBalance", serde_json::json!([])).unwrap();
        clients.logs.as_ref().unwrap().call("eth_blockNumber", serde_json::json!([])).unwrap();
        let hour = Received::of(&clients);
        let answer = r#"{"jsonrpc":"2.0","id":1,"result":"0x10"}"#.len() as u64;
        let busy = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32005,"message":"busy"}}"#.len() as u64;
        // The busy answers are JSON read in full too: counted, under their
        // method, with the failure.
        assert_eq!(hour.requests, 5);
        assert_eq!((hour.retries, hour.failed), (1, 1));
        assert_eq!(hour.methods["eth_blockNumber"], (4, 2 * busy + 2 * answer));
        assert_eq!(hour.methods["eth_getBalance"], (1, answer));
        assert_eq!(
            bytes_line(&start, &hour, "the first 10 minutes").as_deref(),
            Some(
                "Ethereum RPC in the first 10 minutes: 1 KB of JSON in answers read in full (after decompression); by \
                 method: eth_blockNumber 1 KB in 4 calls, eth_getBalance 1 KB in 1 call; 5 requests, 1 retry round, 1 \
                 read failed on a server; 1 KB since this run started"
            )
        );
        // The next hour counts from this one, and names only what was asked.
        let before = Received {
            requests: 100,
            retries: 4,
            failed: 2,
            methods: [
                ("eth_getBlockReceipts".to_string(), (90, 900_000_000)),
                ("eth_blockNumber".to_string(), (10, 500)),
            ]
            .into(),
        };
        let now = Received {
            requests: 220,
            retries: 9,
            failed: 40,
            methods: [
                ("eth_getBlockReceipts".to_string(), (190, 2_150_000_000)),
                ("eth_blockNumber".to_string(), (10, 500)),
                ("eth_getHeaderByNumber".to_string(), (20, 34_000_000)),
                ("(mixed)".to_string(), (3, 120_000)),
            ]
            .into(),
        };
        assert_eq!(
            bytes_line(&before, &now, "the last hour").as_deref(),
            Some(
                "Ethereum RPC in the last hour: 1.28 GB of JSON in answers read in full (after decompression); by \
                 method: eth_getBlockReceipts 1.25 GB in 100 calls, eth_getHeaderByNumber 34.0 MB in 20 calls, mixed \
                 batches 120 KB in 3 calls; 120 requests, 5 retry rounds, 38 reads failed on a server; 2.18 GB since \
                 this run started"
            )
        );
        // Sizes as they round.
        assert_eq!(
            [999_499, 999_500, 999_949_999, 999_950_000].map(data_size),
            ["1000 KB", "1.0 MB", "999.9 MB", "1.00 GB"].map(String::from)
        );
    }

    /// B8: a fresh light client starts from the signed release list's
    /// checkpoint when it is newer than the release's; an older one, or
    /// none, leaves the release's. One server confirms either.
    #[test]
    fn a_newer_checkpoint_in_the_signed_list_is_the_start() {
        let t: Arc<dyn eth::Transport> = Arc::new(Confirming);
        let beacon =
            BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b0".to_string(), "https://b0.example".to_string())])
                .unwrap();
        let cfg = node_api::Config::parse("").unwrap().validate().unwrap();
        let make = |listed: Option<([u8; 32], u64)>| {
            EthSource::new(EthParams {
                config: cfg.clone(),
                data: scratch_data(),
                clock: Arc::new(node_api::ManualClock::at(0)),
                transport: t.clone(),
            })
            .with_list_checkpoint(Arc::new(move || listed))
        };
        let built_in = node_api::release::RELEASE_CHECKPOINT.unwrap();
        let (c, src) = make(Some(([7; 32], built_in.slot + 32))).checkpoint(&beacon, false).unwrap();
        assert_eq!((c.root, c.min_confirmations, src), ([7; 32], 1, CheckpointSource::ReleaseList));
        let (c, src) = make(Some(([7; 32], built_in.slot))).checkpoint(&beacon, false).unwrap();
        assert_eq!((c.min_confirmations, src), (1, CheckpointSource::Release), "not newer: the release's");
        assert_ne!(c.root, [7; 32]);
        let (_, src) = make(None).checkpoint(&beacon, false).unwrap();
        assert_eq!(src, CheckpointSource::Release);
        // A release without one (a test build): the list's.
        let s = make(Some(([7; 32], 64))).with_release_checkpoint(None);
        assert_eq!(s.checkpoint(&beacon, false).unwrap().1, CheckpointSource::ReleaseList);
        // Starting again after its own state expired: a checkpoint the build
        // or the signed list carries, never a root the first server supplies;
        // with none, the words say to update and no server is asked.
        assert_eq!(make(None).checkpoint(&beacon, true).unwrap().1, CheckpointSource::Release);
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counted = asked.clone();
        let watched = BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b0", "https://b0.example")])
            .unwrap()
            .with_observer(Arc::new(move |_: &str, _: bool| {
                counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }));
        let e = make(None).with_release_checkpoint(None).checkpoint(&watched, true).unwrap_err();
        assert!(e.too_old && e.err.to_string().contains("update the validator"), "{e:?}");
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0, "no server is asked for a root");
        // Without `renew` the same build asks the first server for one.
        let _ = make(None).with_release_checkpoint(None).checkpoint(&watched, false);
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    /// Security review M7: a grant whose reference block is deep below the
    /// anchor costs its headers once. A later check below a linked block
    /// links only the gap to it; one at or above it costs nothing.
    #[test]
    fn deep_reference_blocks_link_their_headers_once() {
        let headers = synthetic_headers(24_000_000, 3_000);
        let chain = Arc::new(Chain {
            by_number: headers.iter().map(|h| (h.number(), header_json(h))).collect(),
            ..Default::default()
        });
        let dir = std::env::temp_dir().join(format!("node-compute-m7-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = node_api::Config::parse(
            "[ethereum]\nexecution = [\"chain=https://rpc.example\"]\nrpc_rate = 100000.0\n[ethereum.history]\nmode = \"full\"\n",
        )
        .unwrap()
        .validate()
        .unwrap();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: chain.clone(),
        });
        let top = headers.last().unwrap();
        s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(top.number(), top.hash()));
        let at = |n: u64| headers[(n - 24_000_000) as usize].hash().0;
        let deep = top.number() - 2_000;
        assert_eq!(s.block_is_canonical(deep, &at(deep)), Ok(true));
        let first = chain.served.load(Relaxed);
        assert!((2_000..2_100).contains(&first), "{first} headers for a block 2,000 below the anchor");
        // Above it: free. A wrong hash: false, free.
        assert_eq!(s.block_is_canonical(deep + 700, &at(deep + 700)), Ok(true));
        assert_eq!(s.block_is_canonical(deep + 5, &[9; 32]), Ok(false));
        assert_eq!(chain.served.load(Relaxed), first, "linked blocks are not fetched again");
        // Deeper: only the gap.
        assert_eq!(s.block_is_canonical(deep - 500, &at(deep - 500)), Ok(true));
        let gap = chain.served.load(Relaxed) - first;
        assert!((500..600).contains(&gap), "{gap} headers for 500 more");
        // Past the bound: not linked at all.
        assert!(matches!(
            s.block_is_canonical(top.number() - CANONICAL_LINK_MAX, &[0; 32]),
            Err(PortError::Unavailable(_))
        ));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A JSON-RPC server of linked headers that also serves a block's
    /// receipts by hash and its full transactions by number, noting each
    /// block hash whose receipts are asked. Any other call by number, with
    /// or without `false`, is a header's.
    #[derive(Default)]
    struct LogsChain {
        headers: BTreeMap<u64, Value>,
        blocks: BTreeMap<u64, Value>,
        receipts: BTreeMap<String, Value>,
        receipts_asked: Mutex<Vec<String>>,
    }

    impl eth::Transport for LogsChain {
        fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            let request: Value = serde_json::from_slice(body).map_err(|e| e.to_string())?;
            let one = |c: &Value| {
                let p = &c["params"];
                let n = p[0].as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok());
                let result = match c["method"].as_str() {
                    Some("eth_getBlockReceipts") => {
                        let hash = p[0].as_str().unwrap_or_default().to_ascii_lowercase();
                        self.receipts_asked.lock().unwrap().push(hash.clone());
                        self.receipts.get(&hash).cloned()
                    }
                    _ if p[1].as_bool() == Some(true) => n.and_then(|n| self.blocks.get(&n).cloned()),
                    _ => n.and_then(|n| self.headers.get(&n).cloned()),
                };
                match result {
                    Some(r) => serde_json::json!({"jsonrpc": "2.0", "id": c["id"], "result": r}),
                    None => {
                        serde_json::json!({"jsonrpc": "2.0", "id": c["id"], "error": {"code": -32000, "message": "no"}})
                    }
                }
            };
            let reply = match &request {
                Value::Array(calls) => Value::Array(calls.iter().map(one).collect()),
                c => one(c),
            };
            Ok(eth::HttpReply { status: 200, body: serde_json::to_vec(&reply).unwrap(), retry_after: None })
        }
        fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
            Err("no beacon here".into())
        }
    }

    /// Rule version 18's logs as the real source reads them
    /// (`EthSource::eth_logs`, P61 1.24): the headers linked to the anchor,
    /// then each block its bloom doesn't rule out, by receipts checked
    /// against its receiptsRoot and transactions against its
    /// transactionsRoot. One block holds two receipts: an unlisted
    /// account's two logs, then a third of its logs and the listed
    /// account's, whose topic0 is not Transfer's. The listed log comes
    /// whole, with its block-wide logIndex, 3, not its place in its
    /// receipt, and the unlisted account's logs not at all. A second
    /// block, whose bloom holds the unlisted account alone, is never asked
    /// for its receipts, though the server holds them. Above the anchor
    /// there are no logs yet (`None`); a range from block 0 is an error,
    /// and one with `from` above `to` holds none.
    #[test]
    fn the_sources_logs_are_the_listed_accounts_logs_of_checked_receipts() {
        fn x(b: &[u8]) -> String {
            format!("0x{}", ethverify::alloy_primitives::hex::encode(b))
        }
        fn log_json(a: &[u8], t: &[u8], d: &[u8]) -> Value {
            serde_json::json!({"address": x(a), "topics": [x(t)], "data": x(d)})
        }
        fn receipt(gas: u64, logs: Vec<Value>) -> Value {
            serde_json::json!({"type": "0x2", "status": "0x1", "cumulativeGasUsed": format!("0x{gas:x}"), "logs": logs})
        }
        fn tx(nonce: u64) -> Value {
            serde_json::json!({
                "type": "0x2", "chainId": "0x1", "nonce": format!("0x{nonce:x}"), "gas": "0x5208",
                "maxFeePerGas": "0x3b9aca00", "maxPriorityFeePerGas": "0x1", "to": x(&[0x55; 20]), "value": "0x0",
                "input": "0x", "accessList": [], "r": "0x1", "s": "0x2", "yParity": "0x0"
            })
        }
        let (listed, other): ([u8; 20], [u8; 20]) = ([0x4c; 20], [0x55; 20]);
        let transfer = ethverify::alloy_primitives::keccak256(b"Transfer(address,address,uint256)");
        let deposited = ethverify::alloy_primitives::keccak256(b"Deposited");
        let (tr, de) = (transfer.as_slice(), deposited.as_slice());
        let receipts = vec![
            receipt(21_000, vec![log_json(&other, tr, &[1; 32]), log_json(&other, tr, &[2; 32])]),
            receipt(42_000, vec![log_json(&other, tr, &[3; 32]), log_json(&listed, de, &[7; 160])]),
        ];
        let receipts_b = vec![receipt(21_000, vec![log_json(&other, tr, &[4; 32])])];
        let txs = vec![tx(0), tx(1)];
        let receipts_root = ethverify::receipts_root(&ethverify::json::receipts_from_json(&receipts).unwrap());
        let receipts_root_b = ethverify::receipts_root(&ethverify::json::receipts_from_json(&receipts_b).unwrap());
        let transactions_root = ethverify::transactions_root(&ethverify::json::transactions_from_json(&txs).unwrap());
        // Block a's bloom holds every log of its receipts; block b's, the
        // unlisted account's alone.
        let mut bloom_a = [0u8; ethverify::BLOOM_BYTES];
        for item in [&other[..], tr, &listed[..], de] {
            ethverify::bloom_accrue(&mut bloom_a, item);
        }
        let mut bloom_b = [0u8; ethverify::BLOOM_BYTES];
        for item in [&other[..], tr] {
            ethverify::bloom_accrue(&mut bloom_b, item);
        }
        assert!(ethverify::bloom_has(&bloom_a, &listed) && !ethverify::bloom_has(&bloom_b, &listed));
        let (first, a, b) = (24_000_000u64, 24_000_003u64, 24_000_005u64);
        let mut headers: Vec<ethverify::Header> = Vec::new();
        for i in 0..8 {
            let number = first + i;
            let mut bloom = [0u8; 256];
            bloom[0] = 1;
            let mut inner = ethverify::alloy_consensus::Header {
                parent_hash: headers.last().map_or(B256::repeat_byte(0x65), ethverify::Header::hash),
                logs_bloom: ethverify::alloy_primitives::Bloom::from(bloom),
                number,
                timestamp: 20_750 * 86_400 + 12 * i,
                gas_limit: 60_000_000,
                base_fee_per_gas: Some(7),
                withdrawals_root: Some(B256::repeat_byte(1)),
                blob_gas_used: Some(0),
                excess_blob_gas: Some(0),
                parent_beacon_block_root: Some(B256::repeat_byte(2)),
                requests_hash: Some(B256::repeat_byte(3)),
                ..Default::default()
            };
            if number == a {
                inner.logs_bloom = ethverify::alloy_primitives::Bloom::from(bloom_a);
                inner.receipts_root = receipts_root;
                inner.transactions_root = transactions_root;
                inner.gas_used = 42_000;
            } else if number == b {
                inner.logs_bloom = ethverify::alloy_primitives::Bloom::from(bloom_b);
                inner.receipts_root = receipts_root_b;
                inner.gas_used = 21_000;
            }
            headers.push(ethverify::Header::from_fields(inner, ethverify::Schema::Osaka).unwrap());
        }
        let hash_a = format!("{:#x}", headers[(a - first) as usize].hash());
        let hash_b = format!("{:#x}", headers[(b - first) as usize].hash());
        let chain = Arc::new(LogsChain {
            headers: headers.iter().map(|h| (h.number(), header_json(h))).collect(),
            blocks: BTreeMap::from([(a, serde_json::json!({"hash": hash_a.clone(), "transactions": txs}))]),
            receipts: BTreeMap::from([(hash_a.clone(), Value::Array(receipts)), (hash_b, Value::Array(receipts_b))]),
            ..Default::default()
        });
        let dir = std::env::temp_dir().join(format!("node-compute-eth-logs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let config = node_api::Config::parse(
            "[ethereum]\nexecution = [\"chain=https://rpc.example\"]\nrpc_rate = 100000.0\n[ethereum.history]\nmode = \"full\"\n",
        )
        .unwrap()
        .validate()
        .unwrap();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: chain.clone(),
        });
        let top = headers.last().unwrap();
        s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(top.number(), top.hash()));
        let want = node_api::ports::EthLogRead {
            account: listed,
            block_number: a,
            log_index: 3,
            topics: vec![deposited.0],
            data: vec![7; 160],
        };
        assert_eq!(s.eth_logs(first + 1, first + 6, &[listed]), Ok(Some(vec![want])));
        assert_eq!(*chain.receipts_asked.lock().unwrap(), [hash_a], "block b's bloom rules it out");
        // A range without block a: no logs, and no receipts asked.
        assert_eq!(s.eth_logs(a + 1, first + 6, &[listed]), Ok(Some(Vec::new())));
        assert_eq!(chain.receipts_asked.lock().unwrap().len(), 1);
        // Above the anchor: none yet. From block 0: an invalid request,
        // never an empty answer, though block a holds a listed log, and
        // the same above the anchor. From above to: none.
        assert_eq!(s.eth_logs(first + 1, top.number() + 1, &[listed]), Ok(None));
        assert!(matches!(s.eth_logs(0, a, &[listed]), Err(PortError::Invalid(_))));
        assert!(matches!(s.eth_logs(0, top.number() + 1, &[listed]), Err(PortError::Invalid(_))));
        assert_eq!(s.eth_logs(a + 1, a, &[listed]), Ok(Some(Vec::new())));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D130 as the data source sees it: the bundle must hash to the agreed
    /// history through the certificate's B_M; a root the node does not
    /// reproduce drops it; the right one is recorded in the store, durably.
    #[test]
    fn the_networks_agreement_starts_the_store_and_is_confirmed_by_the_reproduced_root() {
        let dir = std::env::temp_dir().join(format!("node-compute-d130-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = source(&dir, "network");
        let import = agreement(20_746);
        let root = import.agreed.cycle_root;

        // A bundle that is not the agreed history is refused.
        let mut other = agreement(20_746);
        other.agreed.history.count += 1;
        assert!(matches!(s.import_agreed(other), Err(PortError::Refused(_))));
        let mut other = agreement(20_746);
        other.header.cycle_day += 1;
        assert!(matches!(s.import_agreed(other), Err(PortError::Invalid(_))));
        let mut other = agreement(20_746);
        other.header.total_tdh += 1;
        assert!(matches!(s.import_agreed(other), Err(PortError::Invalid(_))), "the header must be the agreed root's");

        s.import_agreed(import.clone()).unwrap();
        assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 });
        assert!(matches!(s.import_agreed(import.clone()), Err(PortError::Refused(_))), "the store holds history");
        assert_eq!(s.confirm_agreed(20_745, &root), Err(ConfirmError::OtherCycle { held: 20_746, day: 20_745 }));

        // Another root: the bundle and the store are dropped.
        assert_eq!(s.confirm_agreed(20_746, &[9; 32]), Err(ConfirmError::NotTheAgreedRoot { day: 20_746 }));
        assert_eq!(s.history_state(), HistoryState::AwaitingAgreement);
        assert!(s.store.lock().unwrap().as_ref().unwrap().last_commit().is_none());

        // The agreed root: recorded in the store.
        s.import_agreed(import.clone()).unwrap();
        s.confirm_agreed(20_746, &root).unwrap();
        let through = import.header.cutoff_number;
        assert_eq!(s.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, through });
        let a = *s.store.lock().unwrap().as_ref().unwrap().agreement().unwrap();
        assert_eq!((a.day, a.through, a.cycle_root.0), (20_746, through, root));
        drop(s);
        assert!(!pending_file_exists(&dir), "the agreement is the store's: its pending file is gone");
        let again = source(&dir, "network");
        assert_eq!(again.store.lock().unwrap().as_ref().unwrap().agreement(), Some(&a));
        // A restart says the history is held before any poll (round 2).
        assert_eq!(again.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, through });
        // Confirming again is harmless.
        again.confirm_agreed(20_746, &root).unwrap();
        drop(again);

        // An import cut short between the bundle and its agreement (killed
        // in between): not held at the next start, and imported again.
        let cut = dir.join("cut");
        let s = source(&cut, "network");
        s.import_agreed(import.clone()).unwrap();
        std::fs::remove_file(s.agreement_path()).unwrap();
        drop(s);
        let s = source(&cut, "network");
        assert_eq!(s.history_state(), HistoryState::AwaitingAgreement);
        s.import_agreed(import.clone()).unwrap();
        assert_eq!(s.history_state(), HistoryState::Imported { day: 20_746 });
        s.confirm_agreed(20_746, &root).unwrap();
        assert_eq!(s.history_state(), HistoryState::Held { kind: HistoryKind::NetworkAgreed, through });
        drop(s);

        // Another mode does not take an agreement.
        let full = source(&dir.join("full"), "full");
        assert!(matches!(full.import_agreed(agreement(20_746)), Err(PortError::Refused(_))));
        drop(full);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ------------------------------------------------- serving the history

    use crate::mainnet_store;
    use protocol::messages::History;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("node-compute-serve-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A source of `mode` over the data directory `dir`, its store opened
    /// as `start` opens it (no light client: the tests are offline).
    fn opened(dir: &std::path::Path, mode: &str) -> EthSource {
        let config =
            node_api::Config::parse(&format!("[ethereum.history]\nmode = \"{mode}\"\n")).unwrap().validate().unwrap();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(dir),
            clock: Arc::new(node_api::ManualClock::at(20_759 * 86_400)),
            transport: Arc::new(Offline),
        })
        .with_history_pin(None);
        s.open_store().unwrap();
        s
    }

    /// A clock two minutes ahead whose references vouch for the time, or
    /// with nothing vouching.
    #[derive(Debug)]
    struct Vouching {
        wall: u64,
        vouched: std::sync::Mutex<Option<u64>>,
    }

    impl node_api::Clock for Vouching {
        fn now_millis(&self) -> u64 {
            self.wall * 1000
        }
        fn scale(&self) -> u32 {
            1
        }
        fn health(&self) -> node_api::ClockHealth {
            node_api::ClockHealth::Unknown
        }
        fn note_reference(&self, _: u64, _: &str) {}
        fn vouched_now(&self) -> Option<u64> {
            *self.vouched.lock().unwrap()
        }
        fn stamp_now(&self) -> Option<u64> {
            self.vouched_now()
        }
    }

    /// The stamp of when B_N + 1 was first seen final is the time the clock
    /// vouches for when the source takes it, not the clock's own; only when
    /// nothing vouches is it the clock's reading, marked raw. Both stay
    /// across a restart; an older release's stamps (no marks) and a stamp
    /// whose mark is for another time read as raw.
    #[test]
    fn a_finality_stamp_is_the_time_the_clock_vouches_for() {
        let dir = tmp("stamp");
        mainnet_store::write(&dir.join("eth").join("store"), 20, false);
        let true_time = u64::from(mainnet_store::DAY + 1) * 86_400 + 3_600;
        let clock = Arc::new(Vouching { wall: true_time + 120, vouched: std::sync::Mutex::new(Some(true_time)) });
        let source = |clock: Arc<Vouching>| {
            let config = node_api::Config::parse(
                "[ethereum.history]
mode = \"full\"
",
            )
            .unwrap()
            .validate()
            .unwrap();
            let s = EthSource::new(EthParams { config, data: DataDir::new(&dir), clock, transport: Arc::new(Offline) })
                .with_history_pin(None);
            s.open_store().unwrap();
            s
        };
        let s = source(clock.clone());
        let anchor = FinalizedAnchor::assumed(mainnet_store::B_N + 100, B256::repeat_byte(1));
        let day = u64::from(mainnet_store::DAY);
        {
            let g = s.store_guard();
            s.note_finality(g.as_ref().unwrap(), &anchor);
        }
        let stamped = |s: &EthSource| {
            let v = s.view.read().unwrap();
            (v.finalized_at.get(&day).copied(), !v.finality_vouched.contains(&day))
        };
        assert_eq!(stamped(&s), (Some(true_time), false), "the vouched time, two minutes before the clock's");
        let p = s.finalized_path();
        drop(s);
        // Kept across a restart: read back as vouched for.
        let s = source(clock.clone());
        s.start().unwrap();
        assert_eq!(stamped(&s), (Some(true_time), false));
        drop(s);
        // Nothing vouching: the clock's own reading, raw, and so read back.
        std::fs::remove_file(&p).unwrap();
        *clock.vouched.lock().unwrap() = None;
        let s = source(clock.clone());
        {
            let g = s.store_guard();
            s.note_finality(g.as_ref().unwrap(), &anchor);
        }
        assert_eq!(stamped(&s), (Some(true_time + 120), true));
        drop(s);
        let s = source(clock.clone());
        s.start().unwrap();
        assert_eq!(stamped(&s), (Some(true_time + 120), true));
        drop(s);
        // A mark for another stamp of the day: raw.
        std::fs::write(dir.join("eth").join("finalized-vouched.json"), format!("{{\"{day}\":{}}}", true_time + 1))
            .unwrap();
        std::fs::write(&p, format!("{{\"{day}\":{true_time}}}")).unwrap();
        let s = source(clock.clone());
        s.start().unwrap();
        assert_eq!(stamped(&s), (Some(true_time), true));
        drop(s);
        // An older release's file alone: its stamps are raw.
        std::fs::remove_file(dir.join("eth").join("finalized-vouched.json")).unwrap();
        let s = source(clock);
        s.start().unwrap();
        assert_eq!(stamped(&s), (Some(true_time), true));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The history through cycle 20,737's B_N of the store at `dir`.
    fn held(store_dir: &std::path::Path) -> History {
        let s = Store::open(store_dir).unwrap();
        let h = s.history_commitment(mainnet_store::B_N).unwrap();
        History { root: h.root.0, count: h.count }
    }

    /// Every page of `h` from `s`, put together as the joiner's assembler
    /// does (node-net's `BundleAssembler`): whole leaves, the header on the
    /// first page, the trailing hash added. And how many pages.
    fn download(s: &EthSource, h: &History) -> (Vec<u8>, usize) {
        let mut bytes = Vec::new();
        let (mut leaf, mut pages) = (0u64, 0usize);
        loop {
            let (entries, more) = s.history_page(h, leaf, node_api::sync::HISTORY_PAGE_LEAVES_MAX).unwrap();
            assert!(entries.len() <= served::PAGE_ENTRIES_MAX);
            let mut at = if leaf == 0 { served::BUNDLE_HEADER_LEN } else { 0 };
            while at < entries.len() {
                at += 4 + u32::from_be_bytes(entries[at..at + 4].try_into().unwrap()) as usize;
                leaf += 1;
            }
            assert_eq!(at, entries.len(), "whole leaves only");
            bytes.extend_from_slice(&entries);
            pages += 1;
            if !more {
                break;
            }
        }
        assert_eq!(leaf, h.count);
        let hash = ethverify::alloy_primitives::keccak256(&bytes);
        bytes.extend_from_slice(hash.as_slice());
        (bytes, pages)
    }

    /// The agreement on cycle 20,737's history `h`, with the certificate's
    /// header (B_N the fixtures' block) and `bundle`.
    fn agreed(h: History, bundle: Vec<u8>) -> AgreedImport {
        let chain = mainnet_store::FixtureChain::new();
        let header = node_api::types::CycleHeader {
            cycle_day: mainnet_store::DAY,
            boundary: u64::from(mainnet_store::DAY) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: mainnet_store::B_N,
            cutoff_hash: chain.hash(mainnet_store::B_N).0,
            cutoff_timestamp: 1_791_676_799,
            wallet_root: [2; 32],
            wallet_count: 1,
            identity_count: 1,
            total_tdh: 10,
            token_root: [3; 32],
            token_count: 1,
        };
        AgreedImport {
            agreed: protocol::reports::AgreedHistory {
                cycle_day: mainnet_store::DAY,
                history: h,
                cycle_root: header.root(&node_api::NetworkParams::mainnet().network_id),
                roster_root: [4; 32],
                peers_agreed: 1,
                peers_asked: 1,
            },
            header,
            bundle,
            network_id: node_api::NetworkParams::mainnet().network_id,
        }
    }

    /// The live network, 2026-11-02: every mainnet node refused
    /// `sync/history` (this source served nothing), so no new validator
    /// could take the history from the network. A full-check node now
    /// serves the history its store holds, page by page, and nothing else.
    #[test]
    fn a_node_serves_the_history_its_store_holds_and_refuses_any_other() {
        let dir = tmp("full");
        mainnet_store::write(&dir.join("eth").join("store"), 20_000, false);
        let h = held(&dir.join("eth").join("store"));
        assert_eq!(h.count, 20_000);
        let s = opened(&dir, "full");
        let (bytes, pages) = download(&s, &h);
        assert_eq!(pages, 3, "8,192 leaves a page");
        let b = eth::history::HistoryBundle::decode(&bytes).unwrap();
        let chain = mainnet_store::FixtureChain::new();
        assert_eq!((b.through, b.through_hash), (mainnet_store::B_N, chain.hash(mainnet_store::B_N)));
        assert_eq!(b.through_timestamp, 1_791_676_799, "23:59:59 on 2026-10-11");
        assert_eq!((b.start, b.start_parent_hash), (HISTORY_START, eth::contracts::CHAIN_START.1));
        let c = b.commitment().unwrap();
        assert_eq!((c.root.0, c.count), (h.root, h.count), "the leaves hash to the history asked for");
        assert_eq!(s.served.held().map(|(x, day, _)| (x, day)), Some((h, mainnet_store::DAY)));

        // Another root of the same count, another count, a page past the end.
        let refused = |x: History| s.history_page(&x, 0, 8_192);
        let Err(PortError::Refused(why)) = refused(History { root: [7; 32], ..h }) else { panic!() };
        assert!(why.contains("has root"), "{why}");
        let Err(PortError::Refused(why)) = refused(History { count: h.count - 1, ..h }) else { panic!() };
        assert!(why.contains("no cycle this node holds has a history of 19999 leaves"), "{why}");
        assert!(matches!(refused(History { count: h.count + 1, ..h }), Err(PortError::Refused(_))));
        assert!(matches!(s.history_page(&h, h.count, 1), Err(PortError::Invalid(_))));
        // The history held is still served after a refusal of another.
        assert!(s.history_page(&h, 8_192, 8_192).unwrap().1);

        // A node still checking its history, or waiting for the network's,
        // refuses at once, its store untouched.
        let busy = s.store.lock().unwrap();
        s.view.write().unwrap().scan = Some((5, 9));
        let Err(PortError::Refused(why)) = s.history_page(&h, 0, 1) else { panic!() };
        assert!(why.contains("still checking its history (5 of 9 blocks)"), "{why}");
        // So does one whose check finished in an earlier run while its first
        // catch-up of this run holds the store; once caught up, it serves.
        s.facts.lock().unwrap().full_done = true;
        s.scanning.store(true, Relaxed);
        let Err(PortError::Refused(why)) = s.history_page(&h, 0, 1) else { panic!() };
        assert!(why.contains("catching up with Ethereum's newest blocks (5 of 9 blocks)"), "{why}");
        drop(busy);
        s.caught_up.store(true, Relaxed);
        assert!(s.history_page(&h, 0, 1).is_ok());
        s.scanning.store(false, Relaxed);
        drop(s);
        let waiting = opened(&dir.join("waiting"), "network");
        assert_eq!(waiting.history_state(), HistoryState::AwaitingAgreement);
        assert!(matches!(waiting.history_page(&h, 0, 1), Err(PortError::Refused(_))));
        drop(waiting);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The live nodes were seeded with a full check's `ingest.log` and
    /// `ingest.commit` and then scanned on themselves. A store seeded that
    /// way serves a cycle once its own scan has crossed that cycle's cutoff
    /// (the boundary is recorded by the scan, not by the seed), and serves
    /// the same pages as the node it was seeded from; in the full mode, the
    /// seed's own.
    #[test]
    fn a_seeded_store_serves_once_its_scan_crossed_the_cycle() {
        let dir = tmp("seeded");
        let origin = dir.join("origin").join("eth").join("store");
        mainnet_store::write(&origin, 5_000, true);
        let seeded = dir.join("seeded");
        mainnet_store::seed(&origin, &seeded.join("eth").join("store"));
        let h = held(&origin);

        let s = opened(&seeded, "full");
        let Err(PortError::Refused(why)) = s.history_page(&h, 0, 8_192) else { panic!() };
        assert!(why.contains("no cycle's cutoff"), "before its scan crossed the cutoff: {why}");
        // The node scans on (its poll): B_N + 1 is checked, the boundary
        // recorded, and the refusal judged again.
        {
            let chain = Arc::new(mainnet_store::FixtureChain::new());
            let mut g = s.store.lock().unwrap();
            let store = g.as_mut().unwrap();
            let from = store.last_commit().unwrap().to() + 1;
            mainnet_store::scan(&chain, store, from, mainnet_store::LAST);
        }
        let (mine, _) = download(&s, &h);
        drop(s);
        mainnet_store::scan_on(&origin);
        let theirs = download(&opened(&dir.join("origin"), "full"), &h).0;
        assert_eq!(mine, theirs, "the seeded node serves what its origin serves");
        // A full check's store under `mode = "network"` is no held history:
        // it has no agreement, so the node waits for the network's (and its
        // import would start the store again). It serves nothing.
        let s = opened(&seeded, "network");
        assert_eq!(s.history_state(), HistoryState::AwaitingAgreement);
        let Err(PortError::Refused(why)) = s.history_page(&h, 0, 8_192) else { panic!() };
        assert!(why.contains("waiting for the network's history"), "{why}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The joiner's side of the same pages: a network-mode node imports the
    /// bundle served from a store in the mainnet format against the agreed
    /// root and B_M (and this release's pin), and once its own scan crosses
    /// the agreed cycle's cutoff, it serves that history to the next joiner.
    #[test]
    fn a_joiner_takes_the_served_history_against_the_agreed_root_and_serves_it_on() {
        let dir = tmp("join");
        mainnet_store::write(&dir.join("server").join("eth").join("store"), 9_000, false);
        let h = held(&dir.join("server").join("eth").join("store"));
        let server = opened(&dir.join("server"), "full");
        let (bundle, _) = download(&server, &h);

        let pin = node_api::release::HistoryPin {
            cycle_day: mainnet_store::DAY,
            cutoff_number: mainnet_store::B_N,
            history_root: h.root,
            history_count: h.count,
        };
        let joiner = opened(&dir.join("joiner"), "network").with_history_pin(Some(pin));
        // One leaf changed: not the agreed history.
        let mut bad = eth::history::HistoryBundle::decode(&bundle).unwrap();
        bad.logs[4_321].data = ethverify::Bytes::from(vec![9u8; 64]);
        assert!(matches!(joiner.import_agreed(agreed(h, bad.encode())), Err(PortError::Refused(_))));
        joiner.import_agreed(agreed(h, bundle.clone())).unwrap();
        assert_eq!(joiner.history_state(), HistoryState::Imported { day: mainnet_store::DAY });
        {
            let g = joiner.store.lock().unwrap();
            let c = g.as_ref().unwrap().history_commitment(mainnet_store::B_N).unwrap();
            assert_eq!((c.root.0, c.count), (h.root, h.count));
        }
        // Its bundle ends at B_M: no boundary yet, so nothing to serve.
        assert!(matches!(joiner.history_page(&h, 0, 8_192), Err(PortError::Refused(_))));
        {
            let chain = Arc::new(mainnet_store::FixtureChain::new());
            let mut g = joiner.store.lock().unwrap();
            mainnet_store::scan(&chain, g.as_mut().unwrap(), mainnet_store::LAST, mainnet_store::LAST);
        }
        let (again, _) = download(&joiner, &h);
        let (a, b) = (
            eth::history::HistoryBundle::decode(&again).unwrap(),
            eth::history::HistoryBundle::decode(&bundle).unwrap(),
        );
        assert_eq!((a.logs, a.through, a.through_hash), (b.logs, b.through, b.through_hash));
        drop((server, joiner));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The fixture chain's servers, as a node's clients.
    fn fixture_clients(chain: &Arc<mainnet_store::FixtureChain>) -> Clients {
        let t: Arc<dyn eth::Transport> = chain.clone();
        let rpc = || {
            let ep = Endpoint::new("fixtures", "https://fixtures.invalid").with_rate(1_000_000.0).with_batch(4);
            RpcClient::new(t.clone(), vec![ep], RetryPolicy { attempts: 1, ..RetryPolicy::default() }).unwrap()
        };
        Clients {
            rpc: rpc(),
            prove: rpc(),
            archive: rpc(),
            logs: None,
            beacon: BeaconClient::new(t.clone(), vec![BeaconEndpoint::new("b", "https://b.invalid")]).unwrap(),
            own: false,
            servers: vec![],
        }
    }

    /// rc.8 join speed: a joiner checks the blocks after the history it is
    /// taking from peers while the history downloads. Once the history is
    /// in, they follow it into the store, linked to the bundle's last
    /// block, and the joiner serves the agreed history on as after its own
    /// scan. Nothing is committed before the history is in.
    #[test]
    fn blocks_checked_while_the_history_downloads_follow_it_into_the_store() {
        let dir = tmp("prescan");
        mainnet_store::write(&dir.join("server").join("eth").join("store"), 9_000, false);
        let h = held(&dir.join("server").join("eth").join("store"));
        let (bundle, _) = download(&opened(&dir.join("server"), "full"), &h);
        let full = opened(&dir.join("full"), "full");
        full.history_coming(mainnet_store::B_N);
        assert!(!full.prescan_due(), "a full check reads its own history");

        let joiner = opened(&dir.join("joiner"), "network");
        assert!(!joiner.prescan_due(), "no history on its way yet");
        joiner.history_coming(mainnet_store::B_N);
        assert!(joiner.prescan_due());
        let chain = Arc::new(mainnet_store::FixtureChain::new());
        let clients = fixture_clients(&chain);
        let anchor = FinalizedAnchor::assumed(mainnet_store::LAST, chain.hash(mainnet_store::LAST));
        joiner.prescan(&clients, &anchor).unwrap();
        {
            let p = joiner.prescan.lock().unwrap();
            let c = p.sink.last_commit().unwrap();
            assert_eq!((c.from(), c.to()), (mainnet_store::B_N + 1, mainnet_store::LAST));
            assert_eq!(c.from_parent_hash(), chain.hash(mainnet_store::B_N));
            assert_eq!(p.sink.segments()[0].boundaries().len(), 1, "B_N's boundary, as the store's scan records it");
        }
        // Called again with nothing new, or told the same end again:
        // nothing read, nothing lost.
        joiner.prescan(&clients, &anchor).unwrap();
        joiner.history_coming(mainnet_store::B_N);
        assert_eq!(joiner.prescan.lock().unwrap().sink.segments().len(), 1);
        {
            let mut g = joiner.store.lock().unwrap();
            joiner.merge_prescan(g.as_mut().unwrap());
            assert!(g.as_ref().unwrap().last_commit().is_none(), "no history yet: nothing committed");
        }

        joiner.import_agreed(agreed(h, bundle.clone())).unwrap();
        assert!(!joiner.prescan_due(), "the history is in");
        {
            let mut g = joiner.store.lock().unwrap();
            let store = g.as_mut().unwrap();
            joiner.merge_prescan(store);
            let c = store.last_commit().unwrap();
            assert_eq!((c.to(), c.to_hash()), (mainnet_store::LAST, chain.hash(mainnet_store::LAST)));
            assert!(store.boundary(u64::from(mainnet_store::DAY)).is_some());
        }
        assert!(joiner.prescan.lock().unwrap().sink.segments().is_empty());
        let (again, _) = download(&joiner, &h);
        let (a, b) = (
            eth::history::HistoryBundle::decode(&again).unwrap(),
            eth::history::HistoryBundle::decode(&bundle).unwrap(),
        );
        assert_eq!((a.logs, a.through, a.through_hash), (b.logs, b.through, b.through_hash));
        drop((full, joiner));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The check during the download leaves each segment's last block as a
    /// linked block: a canonical check below one links only the gap to it,
    /// not the whole way from the anchor.
    #[test]
    fn the_blocks_checked_during_the_download_shorten_later_canonical_checks() {
        let headers = synthetic_headers(24_000_000, 3_000);
        let chain = Arc::new(Chain {
            by_number: headers.iter().map(|h| (h.number(), header_json(h))).collect(),
            ..Default::default()
        });
        let dir = tmp("prescan-canonical");
        let config = node_api::Config::parse(
            "[ethereum]\nexecution = [\"chain=https://rpc.example\"]\nrpc_rate = 100000.0\n[ethereum.history]\nmode = \"network\"\n",
        )
        .unwrap()
        .validate()
        .unwrap();
        let s = EthSource::new(EthParams {
            config,
            data: DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
            transport: chain.clone(),
        })
        .with_history_pin(None);
        s.open_store().unwrap();
        let top = headers.last().unwrap();
        let anchor = FinalizedAnchor::assumed(top.number(), top.hash());
        s.view.write().unwrap().anchor = Some(anchor);
        s.history_coming(24_000_000);
        assert!(s.prescan_due());
        s.prescan(&s.clients().unwrap(), &anchor).unwrap();
        let ends: Vec<u64> = s.prescan.lock().unwrap().sink.segments().iter().map(|g| g.commit().to()).collect();
        assert_eq!(ends, [24_001_000, 24_002_000, 24_002_999]);
        let at = |n: u64| headers[(n - 24_000_000) as usize].hash().0;
        let before = chain.served.load(Relaxed);
        assert_eq!(s.block_is_canonical(24_001_000, &at(24_001_000)), Ok(true), "a segment's end: no read");
        assert_eq!(chain.served.load(Relaxed), before);
        assert_eq!(s.block_is_canonical(24_000_500, &at(24_000_500)), Ok(true));
        let linked = chain.served.load(Relaxed) - before;
        assert!((500..600).contains(&linked), "{linked} headers for 500 below a segment's end");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A deep canonical link gives way to a long check of the history's
    /// blocks under way (the check during the download, or a store's scan
    /// that counts its blocks): two reads at once instead of sixteen.
    #[test]
    fn a_deep_canonical_link_gives_way_to_a_check_under_way() {
        use std::sync::atomic::Ordering::SeqCst;
        let headers = synthetic_headers(24_000_000, 3_000);
        let top = headers.last().unwrap();
        let deep = top.number() - 2_500;
        let at = headers[(deep - 24_000_000) as usize].hash().0;
        let config =
            node_api::Config::parse("[ethereum]\nexecution = [\"chain=https://rpc.example\"]\nrpc_rate = 100000.0\n")
                .unwrap()
                .validate()
                .unwrap();
        let most = |check: u8| {
            let chain = Arc::new(Chain {
                by_number: headers.iter().map(|h| (h.number(), header_json(h))).collect(),
                delay_ms: 20,
                ..Default::default()
            });
            let s = EthSource::new(EthParams {
                config: config.clone(),
                data: scratch_data(),
                clock: Arc::new(node_api::ManualClock::at(20_750 * 86_400)),
                transport: chain.clone(),
            });
            s.view.write().unwrap().anchor = Some(FinalizedAnchor::assumed(top.number(), top.hash()));
            let running = (check == 1).then(|| s.prescan.lock().unwrap());
            if check >= 2 {
                s.set_scan(Some((1_000, 9_000)));
                s.scanning.store(check == 2, SeqCst);
            }
            assert_eq!(s.block_is_canonical(deep, &at), Ok(true));
            drop(running);
            chain.most_in_flight.load(SeqCst)
        };
        let idle = most(0);
        assert!(idle > CANONICAL_LINK_WORKERS_BUSY as u64, "{idle} at once with nothing else running");
        for (check, what) in [(1, "the check during the download"), (2, "a counted scan")] {
            let busy = most(check);
            assert!(busy <= CANONICAL_LINK_WORKERS_BUSY as u64, "{busy} at once during {what}");
        }
        // A count left from a scan that a failed poll cut short, with no
        // scan running now, does not slow the link.
        let stale = most(3);
        assert!(stale > CANONICAL_LINK_WORKERS_BUSY as u64, "{stale} at once with only a stale count");
    }

    /// A history that ends elsewhere than the node said: the blocks checked
    /// meanwhile run across its end, so they are dropped and the store's
    /// own scan reads them again. Another end named starts the check again.
    #[test]
    fn blocks_checked_after_another_end_are_read_again() {
        let dir = tmp("prescan-other");
        mainnet_store::write(&dir.join("server").join("eth").join("store"), 9_000, false);
        let h = held(&dir.join("server").join("eth").join("store"));
        let (bundle, _) = download(&opened(&dir.join("server"), "full"), &h);
        let joiner = opened(&dir.join("joiner"), "network");
        let chain = Arc::new(mainnet_store::FixtureChain::new());
        let clients = fixture_clients(&chain);
        let anchor = FinalizedAnchor::assumed(mainnet_store::LAST, chain.hash(mainnet_store::LAST));
        joiner.history_coming(mainnet_store::LAST - 1);
        joiner.prescan(&clients, &anchor).unwrap();
        assert_eq!(joiner.prescan.lock().unwrap().sink.segments().len(), 1);
        assert_eq!(joiner.scan_progress(), None, "the download's progress is shown, not this");
        // Another end, named while a check runs: the join's thread does
        // not wait for it. The next check drops what followed the first.
        let running = joiner.prescan.lock().unwrap();
        joiner.history_coming(mainnet_store::B_N - 1);
        drop(running);
        // The history comes in while the check runs; the bundle ends at
        // B_N, so the segment from B_N runs across it. Its count is shown
        // from then on, as the store's scan after the history counts.
        joiner.import_agreed(agreed(h, bundle)).unwrap();
        joiner.prescan(&clients, &anchor).unwrap();
        let p = joiner.prescan.lock().unwrap();
        let first: Vec<u64> = p.sink.segments().iter().map(|s| s.commit().from()).collect();
        assert_eq!(first, [mainnet_store::B_N]);
        drop(p);
        let total = mainnet_store::LAST - HISTORY_START + 1;
        assert_eq!(joiner.scan_progress(), Some((total, total)));
        let mut g = joiner.store.lock().unwrap();
        let store = g.as_mut().unwrap();
        joiner.merge_prescan(store);
        assert_eq!(store.last_commit().map(eth::store::Commit::to), Some(mainnet_store::B_N), "the bundle's end");
        assert!(joiner.prescan.lock().unwrap().sink.segments().is_empty(), "dropped");
        mainnet_store::scan(&chain, store, mainnet_store::LAST, mainnet_store::LAST);
        assert_eq!(store.last_commit().map(eth::store::Commit::to), Some(mainnet_store::LAST), "read again");
        drop(g);
        drop(joiner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The fixture chain with no block's receipts: a check links its
    /// headers and fails at the first block.
    struct NoReceipts(Arc<mainnet_store::FixtureChain>);

    impl eth::Transport for NoReceipts {
        fn post_json(&self, url: &str, body: &[u8], t: Duration, max: u64) -> Result<eth::HttpReply, String> {
            if String::from_utf8_lossy(body).contains("eth_getBlockReceipts") {
                return Err("down".into());
            }
            self.0.post_json(url, body, t, max)
        }
        fn get_json(&self, url: &str, t: Duration, max: u64) -> Result<eth::HttpReply, String> {
            self.0.get_json(url, t, max)
        }
    }

    /// B101: the history came in while the blocks after it were being
    /// checked. The headers that check links before its first block are
    /// counted from then on, as the store's scan counts its own, so the
    /// page's count moves while they are read.
    #[test]
    fn the_headers_checked_after_a_history_that_came_in_are_counted() {
        let dir = tmp("prescan-headers");
        mainnet_store::write(&dir.join("server").join("eth").join("store"), 9_000, false);
        let h = held(&dir.join("server").join("eth").join("store"));
        let (bundle, _) = download(&opened(&dir.join("server"), "full"), &h);
        let joiner = opened(&dir.join("joiner"), "network");
        joiner.history_coming(mainnet_store::B_N);
        joiner.import_agreed(agreed(h, bundle)).unwrap();
        let chain = Arc::new(mainnet_store::FixtureChain::new());
        let mut clients = fixture_clients(&chain);
        let t: Arc<dyn eth::Transport> = Arc::new(NoReceipts(chain.clone()));
        let ep = Endpoint::new("fixtures", "https://fixtures.invalid").with_rate(1_000_000.0).with_batch(4);
        clients.rpc = RpcClient::new(t, vec![ep], RetryPolicy { attempts: 1, ..RetryPolicy::default() }).unwrap();
        let anchor = FinalizedAnchor::assumed(mainnet_store::LAST, chain.hash(mainnet_store::LAST));
        assert!(joiner.prescan(&clients, &anchor).is_err());
        let to_link = mainnet_store::LAST - mainnet_store::B_N;
        assert_eq!(joiner.scan_headers(), Some((to_link, to_link)));
        let total = mainnet_store::LAST - HISTORY_START + 1;
        assert_eq!(joiner.scan_progress(), Some((mainnet_store::B_N + 1 - HISTORY_START, total)));
        drop(joiner);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Two cutoffs with no log of A_N between them hold the same leaves: a
    /// server names its own day's B_N, the joiner takes the leaves at the
    /// agreed cycle's B_M, checked against it.
    #[test]
    fn a_bundle_ending_at_another_cutoff_with_the_same_leaves_is_taken_at_the_agreed_one() {
        let dir = tmp("other-cutoff");
        let logs = mainnet_store::logs(300, 1_791_676_775);
        let last = logs.last().unwrap().clone();
        let bundle = eth::history::HistoryBundle {
            start: HISTORY_START,
            start_parent_hash: eth::contracts::CHAIN_START.1,
            through: last.block_number,
            through_hash: last.block_hash,
            through_timestamp: last.block_timestamp,
            logs,
        };
        let c = bundle.commitment().unwrap();
        let h = History { root: c.root.0, count: c.count };
        let joiner = opened(&dir, "network");
        joiner.import_agreed(agreed(h, bundle.encode())).unwrap();
        let g = joiner.store.lock().unwrap();
        let first = &g.as_ref().unwrap().commits()[0];
        let chain = mainnet_store::FixtureChain::new();
        assert_eq!((first.to(), first.to_hash()), (mainnet_store::B_N, chain.hash(mainnet_store::B_N)));
        drop(g);
        // A bundle with a log after the agreed B_M (consistent with the end
        // it names) is not taken at B_M.
        let mut late = bundle.clone();
        let mut extra = late.logs.last().unwrap().clone();
        extra.block_number = mainnet_store::LAST;
        extra.block_hash = ethverify::B256::repeat_byte(0x48);
        extra.block_timestamp = 1_791_676_811;
        (late.through, late.through_hash, late.through_timestamp) =
            (extra.block_number, extra.block_hash, extra.block_timestamp);
        late.logs.push(extra);
        assert!(eth::history::HistoryBundle::decode(&late.encode()).is_ok(), "a well-formed bundle");
        let other = opened(&dir.join("b"), "network");
        assert!(matches!(other.import_agreed(agreed(h, late.encode())), Err(PortError::Refused(_))));
        drop((joiner, other));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// What serving the live history's size costs here, measured: a store
    /// of 417,143 leaves (about 132 MB of bundle), its first page (one read
    /// of the store and the pages built), the pages after it, and how long
    /// the node's own work waits for the store meanwhile. `--ignored`.
    #[test]
    #[ignore = "a measurement: about a minute, and 1 GB of disk and memory"]
    fn serving_the_live_historys_size_costs_this_much() {
        use std::time::Instant;
        let dir = tmp("measure");
        let t = Instant::now();
        mainnet_store::write(&dir.join("eth").join("store"), mainnet_store::MAINNET_LEAVES, false);
        let written = t.elapsed();
        let h = held(&dir.join("eth").join("store"));
        let s = Arc::new(opened(&dir, "full"));
        // The node's own work: a poll or a cycle's input takes the store's
        // lock; how long does it wait while the pages are built?
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waits = {
            let (s, stop) = (s.clone(), stop.clone());
            std::thread::spawn(move || {
                let mut worst = Duration::ZERO;
                while !stop.load(Relaxed) {
                    let t = Instant::now();
                    drop(s.store.lock().unwrap());
                    worst = worst.max(t.elapsed());
                    std::thread::sleep(Duration::from_millis(5));
                }
                worst
            })
        };
        let t = Instant::now();
        let first = s.history_page(&h, 0, 8_192).unwrap();
        let built = t.elapsed();
        let t = Instant::now();
        let (bytes, pages) = download(&s, &h);
        let rest = t.elapsed();
        stop.store(true, Relaxed);
        let worst = waits.join().unwrap();
        assert!(first.1, "more pages follow the first");
        assert_eq!(eth::history::HistoryBundle::decode(&bytes).unwrap().logs.len() as u64, h.count);
        println!(
            "store of {} leaves written in {:.1} s; first page (store read, root, pages) in {:.2} s; \
             all {pages} pages ({:.1} MB) in {:.2} s more; the store's lock waited at most {:.2} s",
            h.count,
            written.as_secs_f64(),
            built.as_secs_f64(),
            bytes.len() as f64 / 1e6,
            rest.as_secs_f64(),
            worst.as_secs_f64()
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A past cycle's input is built for the chain only as a kind the chain
    /// takes its day from, only with B_(N-1) held, and never for an agreed
    /// cycle or one before it: each refused, with why, and no panic.
    #[test]
    fn a_past_input_is_refused_for_a_kind_the_chain_never_takes() {
        let dir = tmp("past-input");
        mainnet_store::write(&dir.join("eth").join("store"), 2_000, false);
        let store = Store::open(&dir.join("eth").join("store")).unwrap();
        let day = mainnet_store::DAY;
        let refusal = |kind: HistoryKind| match past_input_from(&store, day, kind, node_api::UPDATE_BY_UNIX) {
            Err(DataError::Port(PortError::Refused(why))) => why,
            other => panic!("{kind:?}: {other:?}"),
        };
        for kind in [HistoryKind::Unchecked, HistoryKind::Replay] {
            assert!(refusal(kind).contains("never worked out again"), "{kind:?}");
        }
        // The fixture's store holds day 20737's witness alone: no B_(N-1).
        assert!(refusal(HistoryKind::FullCheck).contains("no B_(N-1)"));
        assert!(refusal(HistoryKind::NetworkAgreed).contains("no agreement"));
        // The agreement's rule, on its own.
        assert_eq!(past_kind_taken(20_771, HistoryKind::NetworkAgreed, Some(20_770)), Ok(()));
        for m in [20_771, 20_772] {
            let why = past_kind_taken(20_771, HistoryKind::NetworkAgreed, Some(m)).unwrap_err();
            assert!(why.contains("bundle alone"), "{why}");
        }
        assert_eq!(past_kind_taken(20_771, HistoryKind::FullCheck, Some(20_772)), Ok(()));
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A state read every server refused for pruned state is refused
    /// `state_not_held` (the prove route's 409); a server that timed out,
    /// or another error, leaves it UNAVAILABLE. Servers without the method
    /// aren't counted.
    #[test]
    fn pruned_state_is_state_not_held() {
        let rpc = |name: &str, message: &str| eth::Error::Rpc {
            endpoint: name.into(),
            method: "eth_getProof".into(),
            code: -32000,
            message: message.into(),
        };
        let gone = |attempts: Vec<String>| eth::Error::Unavailable { what: "eth_getProof".into(), attempts };
        let geth = rpc("a", "missing trie node 5f2c... (path ) state 0x1234 is not available").to_string();
        let geth_new = rpc("b", "historical state 0xabcd is not available").to_string();
        let erigon = rpc("c", "Block state was Pruned").to_string();
        assert!(state_pruned(&rpc("a", "missing trie node 00")));
        assert!(state_pruned(&gone(vec![geth.clone(), geth_new.clone(), erigon.clone()])));
        assert!(state_pruned(&gone(vec!["d: no eth_getProof".into(), geth.clone()])), "d takes no eth_getProof");
        // One server timed out: another try may reach one that keeps it.
        let timeout = eth::Error::Transport { endpoint: "e".into(), reason: "timed out".into() }.to_string();
        assert!(!state_pruned(&gone(vec![geth.clone(), timeout])));
        // Another error, or none taken.
        assert!(!state_pruned(&rpc("a", "invalid argument 0: hex string has length 3")));
        assert!(!state_pruned(&gone(vec![rpc("a", "header not found").to_string()])));
        assert!(!state_pruned(&gone(vec!["d: no eth_getProof".into()])));
        assert!(!state_pruned(&gone(Vec::new())));
        // An endpoint's name never counts: only its error's words.
        let named = eth::Error::Transport { endpoint: "pruned-node".into(), reason: "refused".into() }.to_string();
        assert!(!state_pruned(&gone(vec![named])));
        // A bare "not available" isn't pruned state: geth's method-not-found
        // (-32601, never pruned, whatever it says), a busy provider.
        let coded = |name: &str, code: i64, message: &str| eth::Error::Rpc {
            endpoint: name.into(),
            method: "eth_getProof".into(),
            code,
            message: message.into(),
        };
        let missing = coded("m", -32601, "the method eth_getProof does not exist/is not available");
        assert!(!state_pruned(&missing));
        assert!(!state_pruned(&coded("m", -32601, "historical state 0xabcd is not available")), "-32601 never");
        assert!(!state_pruned(&gone(vec![missing.to_string()])), "no server took it");
        assert!(state_pruned(&gone(vec![missing.to_string(), geth.clone()])), "the one that took it: pruned");
        let busy = rpc("o", "service temporarily not available, try again later");
        assert!(!state_pruned(&busy));
        assert!(!state_pruned(&gone(vec![geth.clone(), busy.to_string()])));
        assert!(state_pruned(&rpc("s", "requested state is not available")), "\"state\" beside it");
        // reth: beyond its proof window (`--rpc.eth-proof-window`, code
        // 4444, ExceedsMaxProofWindow), and its pruned history.
        let reth = coded("r", 4444, "distance to target block exceeds maximum proof window");
        assert!(state_pruned(&reth));
        assert!(state_pruned(&gone(vec![reth.to_string(), erigon.clone()])));
        assert!(state_pruned(&coded("r", 4444, "pruned history unavailable: requested 5, earliest available 9")));
    }

    /// The proof window probe: eth_getProof of the zero address at
    /// `stateOldest`, the oldest block the route offers, and at the
    /// finalized block when that is refused. Proving at the oldest is ok,
    /// with nothing more asked; refused there but proving at the finalized
    /// block, partial (geth's default full node, or reth's window counted
    /// from its head); refused at both, short (reth by default, -32602, or
    /// 4444 in its error table; geth's pruned state). A missing method or
    /// no server reached is unknown, and nothing waits.
    #[test]
    fn the_proof_window_probe() {
        use node_api::ports::ProofWindow;
        type Answer = Box<dyn Fn(&str) -> serde_json::Value + Send + Sync>;
        struct Answers(Answer, std::sync::Mutex<Vec<String>>);
        impl eth::Transport for Answers {
            fn post_json(&self, _: &str, body: &[u8], _: Duration, _: u64) -> Result<eth::HttpReply, String> {
                let req: serde_json::Value = serde_json::from_slice(body).unwrap();
                assert_eq!(req["method"], "eth_getProof");
                let at = req["params"][2].as_str().unwrap().to_string();
                self.1.lock().unwrap().push(at.clone());
                let mut out = (self.0)(&at);
                if out.is_null() {
                    return Err("connection refused".into());
                }
                out["jsonrpc"] = "2.0".into();
                out["id"] = req["id"].clone();
                Ok(eth::HttpReply { status: 200, body: out.to_string().into_bytes(), retry_after: None })
            }
            fn get_json(&self, _: &str, _: Duration, _: u64) -> Result<eth::HttpReply, String> {
                Err("no beacon here".into())
            }
        }
        let (finalized, oldest) = (21_000_000u64, 21_000_000u64 - node_api::chain::ETH_STATE_KEEP_BLOCKS);
        let (fin, old) = (format!("0x{finalized:x}"), format!("0x{oldest:x}"));
        // The probe with `at_oldest` and `at_finalized` the servers'
        // answers there: its window and the blocks it asked, in order.
        let probe = |at_oldest: serde_json::Value, at_finalized: serde_json::Value| {
            let (o, f) = (old.clone(), fin.clone());
            let answer: Answer = Box::new(move |at| match at {
                a if a == o => at_oldest.clone(),
                a if a == f => at_finalized.clone(),
                a => panic!("asked at {a}"),
            });
            let mock = Arc::new(Answers(answer, std::sync::Mutex::new(Vec::new())));
            let eps = vec![Endpoint::new("e", "https://e.example")];
            let once = RetryPolicy { attempts: 1, ..RetryPolicy::default() };
            let rpc = RpcClient::new(mock.clone(), eps, once).unwrap().with_rpc_errors_as_answers();
            let w = probe_proof_window(&rpc, finalized, oldest);
            let asked = mock.1.lock().unwrap().clone();
            (w, asked)
        };
        let err = |code: i64, m: &str| serde_json::json!({"error": {"code": code, "message": m}});
        let window = "distance to target block exceeds maximum proof window";
        let proof = serde_json::json!({"result": {"address": "0x0000000000000000000000000000000000000000"}});
        let none = serde_json::Value::Null;
        // Proving at the oldest block offered: the whole range, one call.
        assert_eq!(probe(proof.clone(), none.clone()), (ProofWindow::Covers, vec![old.clone()]));
        // Refused there, proving at the finalized block: partial.
        assert_eq!(probe(err(-32602, window), proof.clone()), (ProofWindow::Partial, vec![old.clone(), fin.clone()]));
        let geth = err(-32000, "missing trie node 00 (path ) state 0x12 is not available");
        assert_eq!(probe(geth.clone(), proof.clone()).0, ProofWindow::Partial, "geth's default full node");
        // Refused at both: short, whatever the server's words.
        assert_eq!(probe(err(-32602, window), err(-32602, window)).0, ProofWindow::Short, "reth by default");
        assert_eq!(probe(err(4444, window), err(4444, window)).0, ProofWindow::Short);
        assert_eq!(probe(geth.clone(), geth).0, ProofWindow::Short);
        // Unknown: a missing method, no server reached, at either block.
        let missing = err(-32601, "the method eth_getProof does not exist/is not available");
        assert_eq!(probe(missing, none.clone()), (ProofWindow::Unknown, vec![old.clone()]));
        assert_eq!(probe(none.clone(), none.clone()).0, ProofWindow::Unknown, "no server reached: unknown");
        assert_eq!(probe(err(-32602, window), none).0, ProofWindow::Unknown, "the finalized block unanswered");
        let words =
            [ProofWindow::Covers, ProofWindow::Partial, ProofWindow::Short, ProofWindow::Unknown].map(|w| w.word());
        assert_eq!(words, ["ok", "partial", "short", "unknown"]);
    }
}
