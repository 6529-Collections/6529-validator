//! [`P2pNetwork`]: node-api's [`Network`] over the p2p crate's host.
//!
//! The adapter owns a tokio runtime; the node calls it from plain threads.
//! At start it builds the host for the node's mode ([`crate::hosts`]) and
//! runs these tasks:
//!
//! - **Gossip.** Accepted messages (the node's [`InboundValidator`] judged
//!   them on the host's validation threads, [`crate::gossip`]) become
//!   [`NetEvent::Accepted`], lossless: a full event queue holds the host
//!   back, it never drops one.
//! - **Sync.** Each request is decoded ([`crate::wire`]) and answered by the
//!   node's [`SyncServer`] on a blocking thread, [`SYNC_WORKERS`] at a time.
//!   A request that is malformed, out of bounds or on another protocol's
//!   stream is refused (`Refused: invalid`) without the node seeing it; a
//!   peer's second history request while one is answered is refused
//!   (`busy`); an answer is fitted to the 4 MiB limit
//!   ([`crate::wire::fit_answer`]).
//! - **Peers.** The host's table of connections ([`p2p::sm::peer_table`])
//!   says who is connected: a peer identified on this network. Its changes
//!   become `PeerConnected` and `PeerDisconnected` for the node. The
//!   bootstrap nodes are dialed while not connected by the redial plan
//!   ([`crate::sm::redial`]): one dial at a time per peer, a wait that
//!   follows how the last ended, at once after a wake from sleep, and
//!   within seconds, by another address, when the host closed a peer whose
//!   requests kept failing ([`p2p::Event::PeerBroken`]).
//! - **Onion.** A node with an onion service watches it
//!   ([`crate::sm::onion_health`]): Arti's state, and tests of its own
//!   address from outside. Once the tests fail, it rebuilds the service with
//!   the same keys, then restarts its Tor client, and raises
//!   `ONION_UNREACHABLE` if the trouble lasts; the status shows each step.
//!   The watcher ends with its host.
//! - **Two hosts at home** (the peer-to-peer release, [`hosts::two_hosts`]):
//!   a home with Tor runs the session host above, which carries the home's
//!   own messages and requests, and an onion host with the stable identity
//!   and the onion service, which takes other validators' connections and
//!   relays their messages ([`crate::sm::home_hosts`] starts and stops it).
//!   Each has its own tasks, redial plan and watchers; the node is told of
//!   the session host's peers only, publishes and asks through it only, and
//!   is given each gossip message once, from whichever host had it first.
//!   The onion host tells no peer which keys run here.
//! - **Peer exchange** ([`crate::exchange`]): a home's onion host, a rack
//!   and a devnet node keep a signed record of themselves, answer
//!   `/6529/validator/1/peers` and ask the peers they dialed; a relay
//!   answers any peer and asks every peer. A home's session host refuses
//!   every such request and asks none. The node is never involved.
//! - **Tor.** The connect machine ([`crate::sm::connect`], its shell
//!   [`crate::connect`]) decides how the node reaches the network: through
//!   Tor and the bridge ladder, or, if Tor cannot connect within
//!   [`TOR_BOOTSTRAP_TIMEOUT`] at the start and `p2p.relays` are configured,
//!   the node runs through the relays instead (they see its IP address; a
//!   warning says so). Without relays it keeps trying Tor, and connects
//!   without it only on a network where its holder chose so (B119,
//!   [`Network::connect_without_tor`]), never by itself. It reads
//!   the network the computer is on every [`NETWORK_CHECK_EVERY`] (every
//!   2 s while without Tor), leaves a chosen network at the first other
//!   reading, and asks this adapter to rebuild its host ([`HostKind`]). The
//!   status's `tor.*` fields and Tor's warnings are its view.

use crate::below_votes::{AnswerSender, Budget, Reply, SendBudget, Sent, VoteClock};
use crate::chain::{self, ChainHost, ChainParams};
use crate::connect::{ConnectHandle, HostPort, PlainDoor, Setup};
use crate::exchange::{self, Exchange};
use crate::gossip::GossipValidator;
use crate::hosts::{self, HostPlan};
use crate::sm::connect::{Cfg as ConnectCfg, Host as Want};
use crate::sm::home_hosts::{self as home, OnionHost};
use crate::sm::onion_health::{self as health, ONION_ALERT};
use crate::sm::redial::{self as plan, Plan};
use crate::wire::{self, protocol_of};
use crate::without_tor::WithoutTorHere;
use crate::{p2p_topic, peer_ref, release_of_agent, topic_of, NetParams};
use node_api::ports::{InboundValidator, NetEvent, NetStatus, Network, PeerRef, ReleaseFeed, SyncServer, TopicKind};
use node_api::status::{CloseView, GossipView, OnionView};
use node_api::sync::{RefusedReason, SyncAnswer, SyncRequest};
use node_api::Clock;
use node_api::PortError;
use p2p::{Event, Host, HostConfig, HostError, HostHandle, Multiaddr, PeerId, Topic, TransportKind};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// Sync requests answered at once, at most.
pub const SYNC_WORKERS: usize = 8;
/// Events queued for the node, at most; past it the host waits.
pub const EVENT_QUEUE: usize = 4096;
/// How long a home node waits for Tor before it falls back to its relays
/// (only when relays are configured).
pub const TOR_BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(180);
/// How long Tor may take to connect before the status says `BLOCKED`
/// (`node_api::status::TOR_BLOCKED_AFTER_SECS`). It keeps trying after.
pub const TOR_BLOCKED_AFTER: Duration = Duration::from_secs(node_api::status::TOR_BLOCKED_AFTER_SECS);
/// How long a restarted Tor client may take to connect before the old one
/// is kept.
pub const TOR_RESTART_BOOTSTRAP: Duration = Duration::from_secs(180);
/// How long a status read waits for the host.
const STATUS_WAIT: Duration = Duration::from_secs(2);
/// How often a home node with Tor on reads which network the computer is
/// on, for "Connect without Tor on this network" (B119).
pub const NETWORK_CHECK_EVERY: Duration = Duration::from_secs(15);

/// The adapter's state the tasks and the node's threads share.
#[derive(Default)]
struct Shared {
    connected: Mutex<BTreeSet<PeerId>>,
    /// The host's own warnings (its configuration); Tor's come from the
    /// connect machine's view.
    warnings: Mutex<Vec<String>>,
    onion: Mutex<Option<OnionView>>,
    /// How this run's last vote publish went (P2P-01): `Sent` once gossip
    /// queued it to a connected peer that takes votes, `NoPeer` when it
    /// found none. `None` before the first.
    last_vote: Mutex<Option<VoteSent>>,
    /// This run's own publishes that gossipsub refused with every queue
    /// full ([`HostError::is_publish_queues_full`]), by topic and the
    /// SHA-256 of their bytes. Gossipsub puts a message's ID in its
    /// duplicate cache before its queues refuse it, so the same bytes
    /// published again are refused as `Duplicate`, which otherwise means
    /// "published already" (a restart publishing again), though no peer
    /// was sent them (gossipsub's message cache holds them, and gives them
    /// only to a peer that asks for one by ID). Each stays until a publish
    /// of it goes out; at most [`REFUSED_KEPT`], the oldest let go first.
    /// Two publishes of the same bytes at once could settle out of order;
    /// the vote outbox publishes one at a time. [`Shared::settle`].
    refused: Mutex<std::collections::VecDeque<PublishKey>>,
    /// "Connect without Tor on this network" (B119), at home with Tor on:
    /// the book a network started without a connect machine gives its own.
    here: Mutex<Option<Arc<WithoutTorHere>>>,
    /// The connect machine, given ([`P2pNetwork::set_connect`]) or started
    /// with the network.
    connect: Mutex<Option<ConnectHandle>>,
    /// The host's generation: each rebuild for that choice adds one, and
    /// the tasks of an older host stop.
    generation: AtomicU64,
    /// The computer's sleeps the redial task noticed: how many, and the
    /// last one's length in milliseconds. The onion watcher reads them.
    woke: AtomicU64,
    woke_gap: AtomicU64,
    /// Whether other validators can be given this node's onion address
    /// ([`P2pNetwork::onion_reach`]).
    reach: tokio::sync::watch::Sender<OnionReach>,
    /// Whether the node's own vote is due now ([`P2pNetwork::set_vote_due`]):
    /// Tor's carry check tries no onion meanwhile (its circuit through an
    /// exit runs whatever the vote: a ready Tor that carries nothing would
    /// otherwise go unseen for as long as votes come due).
    vote_due: Mutex<Option<Arc<dyn Fn() -> bool + Send + Sync>>>,
    /// The peers the node has been told are connected, each with the host
    /// table's count from when it came up. One writer at a time: the
    /// current host's `watch_peers`, or a rebuild telling the node every
    /// peer is gone; a task of an older host finds the generation moved on
    /// under this lock and sends nothing.
    told: tokio::sync::Mutex<std::collections::BTreeMap<PeerId, u64>>,
    /// Whether the host last launched sends the node's own blocks in the
    /// padded block message ([`pads_own_blocks`]): what the status calls
    /// `hide_block_turns`, the setting as it is in force.
    pads_blocks: std::sync::atomic::AtomicBool,
    /// The own blocks its hosts sent unpadded although they pad them
    /// (`p2p::ChainConfig::turns_shown`), since a start with Hide which
    /// blocks are mine on: one counter for every host it launches, rebuilds
    /// included, kept in the data directory across starts.
    turns: crate::turns_shown::TurnsShown,
    /// What each protocol's streams carried on this host, since the
    /// network started: one count for every host it launches in this role,
    /// rebuilds included (`p2p::traffic`, the hourly line of `traffic`).
    traffic: Arc<p2p::traffic::Traffic>,
}

/// [`Shared::last_vote`]: what gossip did with the node's last vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum VoteSent {
    /// Queued to at least one connected peer subscribed to the votes topic
    /// (gossipsub's flood publishing sends a node's own messages to every
    /// subscribed peer with a good enough score, in the mesh or not).
    Sent,
    /// No connected peer took votes: none subscribed, or every queue full.
    NoPeer,
}

/// Whether other validators can be given this node's onion address, for
/// the address book (the peer-to-peer release): the onion watcher's
/// [`health::reach`], with the address and since when.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum OnionReach {
    /// No onion service has been launched in this run yet.
    #[default]
    Unknown,
    /// A self-test passed and no trouble since: give the address out.
    Up {
        /// The onion address, with its port.
        addr: Multiaddr,
    },
    /// Don't give it out, and withdraw it.
    Down {
        /// Why.
        reason: OnionDown,
        /// Since when, protocol time.
        since_unix: u64,
    },
}

/// Why [`OnionReach::Down`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnionDown {
    /// Launched; no self-test has passed yet.
    Starting,
    /// No self-test has passed yet, and its descriptor uploads fail.
    NotUploaded,
    /// Self-tests fail: the watcher is in trouble.
    FailingTests,
    /// Stopped by itself, being launched again.
    Rebuilding,
    /// Tor itself is not connected.
    TorDown,
    /// No service: closed with its host, or none runs here.
    Off,
}

impl OnionDown {
    fn of(r: health::Reach) -> Option<Self> {
        match r {
            health::Reach::Up => None,
            health::Reach::Starting => Some(Self::Starting),
            health::Reach::NotUploaded => Some(Self::NotUploaded),
            health::Reach::FailingTests => Some(Self::FailingTests),
            health::Reach::Relaunching => Some(Self::Rebuilding),
            health::Reach::TorDown => Some(Self::TorDown),
            health::Reach::Closed => Some(Self::Off),
        }
    }
}

/// An own publish as [`Shared::refused`] keeps it: its topic and the
/// SHA-256 of its bytes.
type PublishKey = (Topic, [u8; 32]);

/// How many own publishes refused with every queue full are kept: far
/// more than the votes and reports of the days a node signs at once.
const REFUSED_KEPT: usize = 64;

fn publish_key(topic: Topic, ce: &[u8]) -> PublishKey {
    use sha2::{Digest, Sha256};
    (topic, Sha256::digest(ce).into())
}

impl Shared {
    /// What gossipsub's answer to an own publish (`key`) comes to for the
    /// node, and what the vote line says of it ([`Shared::last_vote`]):
    /// - out to a peer: `Ok`, sent, and no longer refused;
    /// - refused with no peer to take it, or with every queue full: not
    ///   sent, tried again later; a full-queue refusal is kept;
    /// - `Duplicate` of bytes this run refused with every queue full and
    ///   hasn't sent since: still not sent (the vote outbox tries again
    ///   until gossipsub forgets the ID and the publish goes out), never
    ///   "published already";
    /// - any other `Duplicate`: published already, `Ok`, the vote line as
    ///   it was;
    /// - anything else: the host's error.
    fn settle<T>(&self, key: PublishKey, result: Result<T, HostError>) -> (Result<(), PortError>, Option<VoteSent>) {
        let mut refused = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        match result {
            Ok(_) => {
                refused.retain(|k| *k != key);
                (Ok(()), Some(VoteSent::Sent))
            }
            Err(e) if e.is_publish_queues_full() => {
                if !refused.contains(&key) {
                    if refused.len() >= REFUSED_KEPT {
                        refused.pop_front();
                    }
                    refused.push_back(key);
                }
                (Err(host_error(e)), Some(VoteSent::NoPeer))
            }
            Err(e) if e.is_duplicate_publish() && refused.contains(&key) => {
                let why = "not sent yet: gossip refused it with every peer's queue full, and holds it as published \
                           until it forgets it";
                (Err(PortError::Unavailable(why.into())), Some(VoteSent::NoPeer))
            }
            Err(e) if e.is_duplicate_publish() => (Ok(()), None),
            Err(e) if e.is_publish_without_peers() => (Err(host_error(e)), Some(VoteSent::NoPeer)),
            Err(e) => (Err(host_error(e)), None),
        }
    }

    /// Sets [`OnionReach`] from the watcher's `reach` of the service at
    /// `addr`, keeping since when a down one is down for the same reason.
    fn set_reach(&self, reach: health::Reach, addr: &str, now_unix: u64) {
        let next = match OnionDown::of(reach) {
            None => match addr.parse::<Multiaddr>() {
                Ok(addr) => OnionReach::Up { addr },
                Err(_) => OnionReach::Down { reason: OnionDown::Starting, since_unix: now_unix },
            },
            Some(reason) => OnionReach::Down { reason, since_unix: now_unix },
        };
        self.reach.send_if_modified(|now| {
            let same = match (&*now, &next) {
                (OnionReach::Down { reason: a, .. }, OnionReach::Down { reason: b, .. }) => a == b,
                (a, b) => a == b,
            };
            if !same {
                *now = next;
            }
            !same
        });
    }

    fn vote_due(&self) -> bool {
        self.vote_due.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|f| f())
    }

    fn warn(&self, w: String) {
        tracing::warn!("{w}");
        let mut ws = self.warnings.lock().unwrap_or_else(|e| e.into_inner());
        if !ws.contains(&w) {
            ws.push(w);
        }
    }

    fn here(&self) -> Option<Arc<WithoutTorHere>> {
        self.here.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn generation(&self) -> u64 {
        self.generation.load(Ordering::SeqCst)
    }

    fn connect(&self) -> Option<ConnectHandle> {
        self.connect.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// A host's gossip health as the status shows it.
fn gossip_view(h: &p2p::GossipHealth) -> GossipView {
    GossipView {
        disabled_inbound: h.disabled_inbound,
        disabled_outbound: h.disabled_outbound,
        last_disabled_unix: h.last_disabled,
        decode_limit_errors: h.decode_limit_errors,
        last_decode_limit_error_unix: h.last_decode_limit_error,
        other_read_errors: h.other_read_errors,
        last_other_read_error_unix: h.last_other_read_error,
        not_supported: h.not_supported,
        last_not_supported_unix: h.last_not_supported,
        refusal_closes: h.refusal_closes,
        last_refusal_close_unix: h.last_refusal_close,
        queue_full_drops: h.queue_full_drops,
        last_queue_full_unix: h.last_queue_full,
    }
}

/// A host's closed connections by cause as the status shows them.
fn close_view(c: &p2p::ConnectionCloses) -> CloseView {
    CloseView { here: c.here, by_peer: c.by_peer, io_error: c.io_error, idle: c.idle, last_unix: c.last }
}

#[derive(Clone)]
struct Running {
    handle: HostHandle,
    rt: tokio::runtime::Handle,
    /// The host's task, to end it if it doesn't stop when told.
    task: tokio::task::AbortHandle,
    /// `true` once the host's task has ended (or the sender is gone).
    ended: tokio::sync::watch::Receiver<bool>,
    /// Its onion services, closed with it.
    onions: Vec<p2p::tor::OnionService>,
}

/// How long a rebuild waits for the old host to stop when told before it
/// ends the host's task.
const HOST_STOP_WITHIN: Duration = Duration::from_secs(5);
/// How long it then waits for the ended task to go: an abort takes effect
/// when the task next yields.
const HOST_ABORT_WITHIN: Duration = Duration::from_secs(2);

/// Until `ended` says the task has ended, or its sender is gone (the task
/// ended without saying, aborted).
async fn wait_ended(ended: &mut tokio::sync::watch::Receiver<bool>) {
    while !*ended.borrow_and_update() {
        if ended.changed().await.is_err() {
            break;
        }
    }
}

/// Stops a host: `shutdown` tells it, then the wait for its task to end
/// (its listeners and connections closed before a new host binds). If the
/// command can't be queued, or the host doesn't end, within `within`, its
/// task is ended: otherwise the tasks that hold its handle (the sync pump
/// answering its requests) would keep it running beside the new host.
/// Whether it stopped when told.
async fn stop_task(
    shutdown: impl std::future::Future<Output = ()>,
    mut ended: tokio::sync::watch::Receiver<bool>,
    task: &tokio::task::AbortHandle,
    within: Duration,
) -> bool {
    let told = async {
        shutdown.await;
        wait_ended(&mut ended).await;
    };
    if tokio::time::timeout(within, told).await.is_ok() {
        return true;
    }
    tracing::warn!("The previous network connection did not close within {} s; it was stopped.", within.as_secs());
    task.abort();
    if tokio::time::timeout(HOST_ABORT_WITHIN, wait_ended(&mut ended)).await.is_err() {
        tracing::warn!(
            "The previous network connection was still running {} s after it was stopped. If no peer connects within \
             a few minutes, restart the validator.",
            HOST_ABORT_WITHIN.as_secs()
        );
    }
    false
}

/// node-api's [`Network`] over the p2p host.
pub struct P2pNetwork {
    params: NetParams,
    host_config: Mutex<Option<HostConfig>>,
    tor_timeout: Duration,
    check_every: Duration,
    /// Tests: `BLOCKED` after this long without the bridge ladder.
    blocked_after: Option<Duration>,
    runtime: Mutex<Option<tokio::runtime::Runtime>>,
    /// The runtime's handle once started: events are awaited on it while a
    /// host is rebuilt.
    rt: Mutex<Option<tokio::runtime::Handle>>,
    running: Arc<RwLock<Option<Running>>>,
    events: Mutex<Option<mpsc::Receiver<NetEvent>>>,
    shared: Arc<Shared>,
    redialer: Arc<Mutex<Redials>>,
    releases: Mutex<Option<Arc<dyn ReleaseFeed>>>,
    /// The 6529 chain the hosts carry, if the node runs it.
    chain: Mutex<Option<ChainParams>>,
    /// What builds a host again, once started.
    launch: Mutex<Option<Launch>>,
    /// The Tor speed test (rc.13).
    speed: crate::torspeed::SpeedRunner,
    /// Whether this network runs two hosts ([`hosts::two_hosts`], or a
    /// test's [`P2pNetwork::with_two_hosts`]).
    two: bool,
    /// The onion host's slot: its own state, as `shared` is the session
    /// host's, kept across its stops and starts.
    onion_shared: Arc<Shared>,
    onion_running: Arc<RwLock<Option<Running>>>,
    onion_redialer: Arc<Mutex<Redials>>,
    onion_launch: Mutex<Option<Launch>>,
    /// A test's two hosts: the onion host's configuration, what the
    /// machine looks at, and its settings.
    two_given: Mutex<Option<TwoGiven>>,
    /// Asks the onion host's machine to look now (after a rebuild of the
    /// session host).
    kick: Arc<tokio::sync::Notify>,
    /// The onion host's machine, as it stands (for tests and the status).
    onion_host: Arc<Mutex<OnionHost>>,
    /// The task that drives it: ended before the onion host is stopped at
    /// shutdown, so no start under way leaves a host behind.
    onion_driver: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// Peer exchange's timings ([`exchange::Timings`]; tests shorten them).
    exchange_timings: exchange::Timings,
    /// The lower-ranked budget in place of the plan's (tests).
    send_budget: Option<Arc<dyn SendBudget>>,
    /// Where the address book dials a record's address, in place of the
    /// address itself (tests over `/memory`).
    book_addrs: Option<crate::book::AddrOf>,
    /// The chain node's delivery side for the racks a home keeps (H8's
    /// `keep_rack` and `set_kept_racks`): [`crate::book::NoKeep`] until it
    /// is on this branch.
    keep: Arc<dyn crate::book::KeepRacks>,
    /// The racks kept, as the address book's driver last told.
    kept_racks: Arc<tokio::sync::watch::Sender<crate::book::KeptRacks>>,
    /// The exchange of the host that takes part in it: a home's onion host,
    /// or a rack's or a devnet node's only host. `None` elsewhere, and
    /// before the start.
    exchange: Mutex<Option<Arc<Exchange>>>,
}

/// What the onion host's machine looks at ([`home::Look`]).
pub type LookFn = Arc<dyn Fn() -> home::Look + Send + Sync>;

/// A test's two hosts ([`P2pNetwork::with_two_hosts`]).
struct TwoGiven {
    onion: HostConfig,
    look: LookFn,
    cfg: home::Cfg,
    look_every: Duration,
}

/// Which host a [`Launch`] builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The session host, or the only host: the node hears of its peers,
    /// publishes and asks through it.
    Session,
    /// A home's onion host: relays and answers, tells the node nothing of
    /// its peers, and tells no peer which keys run here.
    Onion,
}

/// What a host needs, kept so that the host can be rebuilt over another
/// transport while the node runs ("Connect without Tor on this network").
#[derive(Clone)]
struct Launch {
    params: NetParams,
    shared: Arc<Shared>,
    redialer: Arc<Mutex<Redials>>,
    running: Arc<RwLock<Option<Running>>>,
    gossip: GossipValidator,
    sync: Arc<dyn SyncServer>,
    events: mpsc::Sender<NetEvent>,
    /// The 6529 chain each host carries, if the node runs it.
    chain: Option<ChainParams>,
    /// One rebuild at a time.
    switching: Arc<tokio::sync::Mutex<()>>,
    /// Which host this builds.
    role: Role,
    /// Peer exchange, for a host that takes part: `None` for a home's
    /// session host, which refuses `/peers` and asks no one.
    exchange: Option<Arc<Exchange>>,
    /// What lower-ranked bytes draw on ([`below_votes`]): one for both of a
    /// home's hosts, which share one uplink. Each host's hold follows its
    /// own votes only (its own `VoteClock`, made at its start).
    low: Arc<dyn SendBudget>,
    /// Where the address book dials a record's address.
    book_addrs: crate::book::AddrOf,
    /// The racks kept: asked through this, and told on this watch.
    keep: Arc<dyn crate::book::KeepRacks>,
    kept_racks: Arc<tokio::sync::watch::Sender<crate::book::KeptRacks>>,
    /// The node runs an onion host beside its session host (a home with
    /// Tor that accepts connections).
    two: bool,
}

/// Whether a host runs the ceiling over Tor (`p2p::HostConfig::ceiling`):
/// every host but a home's session host beside an onion host. That one
/// keeps its fixed rates: the two hosts share one Tor client and its guard,
/// so its ceiling would read the onion host's queue and make a timing
/// channel between them (the coordinator, 11 November).
fn runs_ceiling(role: Role, two: bool) -> bool {
    !(role == Role::Session && two)
}

/// Whether a host sends its own vote pieces padded, k frames every slot
/// (`p2p::ChainConfig::pad_own_votes`, D164(a); the owner, 13 Nov): the
/// session host, or a home's only host, when its connections go through
/// Tor. Someone watching a home's line then can't tell which slots carry
/// its vote. The onion host sends no own items; a rack, a sentry-backed
/// validator and a home without Tor send theirs as they are; and a home
/// Bootstrap, whose one host has a stable identity anyone can reach, gains
/// nothing from it.
fn pads_own_votes(role: Role, through_tor: bool, bootstrap_service: bool) -> bool {
    role == Role::Session && through_tor && !bootstrap_service
}

/// `addrs`, each ending in `/p2p/<id>`: what the status announces for a
/// home's onion host, whose ID isn't the status's `peer_id` (the session
/// host's), so Settings > Peers and `validator id` give an address that
/// works. One that names another peer ID is left out.
fn with_peer_id(addrs: Vec<Multiaddr>, id: PeerId) -> Vec<String> {
    addrs.into_iter().filter_map(|a| a.with_p2p(id).ok()).map(|a| a.to_string()).collect()
}

/// Whether a host sends the node's own block in the padded block message,
/// one block-sized message to two peers every slot
/// (`p2p::ChainConfig::pad_own_blocks`, W10; the owner, 13 Nov: optional,
/// off by default): a host that pads its own votes ([`pads_own_votes`]),
/// when the holder turned `[tor] hide_block_turns` on. Its votes and its
/// blocks then don't show which slots are its by their size or count (when
/// blocks come in still can, `p2p::chain::home_block`); padded blocks beside
/// unpadded votes would hide nothing, so a home Bootstrap never pads them.
fn pads_own_blocks(pads_votes: bool, hide_block_turns: bool) -> bool {
    pads_votes && hide_block_turns
}

/// Wall-clock time, Unix seconds.
fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// The chain configuration a host launches with: its plan's
/// ([`chain::config_for`]); the session host beside an onion host (one the
/// configuration wants: two hosts and "Accept connections through Tor" on)
/// on its own, smaller share of the Tor uplink they share
/// (`ChainBudget::home_session`, 6,250 B/s), the onion host on the onion
/// host's; its own votes padded where [`pads_own_votes`] says, and its own
/// blocks where [`pads_own_blocks`] does. With `[tor] hide_block_turns` on,
/// every own block that goes out unpadded counts as a turn shown, padding
/// in force or not (`ChainConfig::count_turns`).
fn host_chain(
    plan: HostPlan,
    tag: [u8; 8],
    role: Role,
    beside_onion: bool,
    through_tor: bool,
    bootstrap_service: bool,
    hide_block_turns: bool,
) -> p2p::chain::ChainConfig {
    let mut chain = chain::config_for(plan, tag);
    if role == Role::Session && beside_onion {
        chain.budget = p2p::chain::ChainBudget::home_session();
    }
    chain.pad_own_votes = pads_own_votes(role, through_tor, bootstrap_service);
    chain.pad_own_blocks = pads_own_blocks(chain.pad_own_votes, hide_block_turns);
    chain.count_turns = hide_block_turns;
    chain
}

impl Launch {
    /// Builds and starts a host from `config` and its tasks. Must run inside
    /// the network's runtime.
    fn launch(&self, mut config: HostConfig) -> Result<(), PortError> {
        // Peers the holder took out of the list are not dialed again, by
        // the new host at its start either.
        {
            let r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
            config.bootstrap.retain(|a| r.kept(a));
        }
        // The address book's relays: the bootstrap list less the holder's
        // peers. A home's onion host dials 3 of them at random for its first
        // records, and keeps one (design 4.2): the rest of the list stays
        // out of its redial plan. Elsewhere the list is the plan's.
        let holder = holder_peers(&self.params);
        let relays = relay_addrs(&config.bootstrap, &holder);
        let keeps_relay = self.role == Role::Onion && self.exchange.as_ref().is_some_and(|ex| ex.book().is_some());
        let start_relays = keeps_relay.then(|| {
            let ids: Vec<PeerId> = relays.keys().copied().collect();
            crate::book::start_relays(&ids, crate::book::random(), crate::book::PLAN_RELAYS)
        });
        if let Some(start) = &start_relays {
            config.bootstrap.retain(|a| p2p::peer_of(a).is_none_or(|p| !relays.contains_key(&p) || start.contains(&p)));
        }
        // The redial plan makes every dial of the list, the first at once,
        // and hears how each ended.
        config.dial_bootstrap = false;
        // Peer exchange signs the host's record with the host's own
        // identity: the stable one (a home's onion host, a rack, a devnet
        // node), or a rack's fresh one, made here so the record can name it.
        let cap = config.max_inbound;
        if let Some(ex) = &self.exchange {
            let key = match &config.identity {
                p2p::Identity::Stable(k) => Some((**k).clone()),
                p2p::Identity::FreshPerSession if config.mode == p2p::Mode::Rack => {
                    let k = p2p::Keypair::generate_ed25519();
                    config.identity = p2p::Identity::Stable(Box::new(k.clone()));
                    Some(k)
                }
                p2p::Identity::FreshPerSession => None,
            };
            ex.started(key, self.params.clock.now());
        }
        let tor = match &config.transport {
            TransportKind::Tor { tor, .. } | TransportKind::ClearnetAndOnion { tor, .. } => Some(tor.clone()),
            _ => None,
        };
        let through_tor = matches!(config.transport, TransportKind::Tor { .. });
        // Every host carries the chain the node runs; a configuration given
        // as is (tests) keeps its own.
        if let Some(c) = &self.chain {
            if config.chain.is_none() {
                let chain = host_chain(
                    hosts::plan(&self.params),
                    c.tag,
                    self.role,
                    self.two && hosts::onion_host_wanted(&self.params.config),
                    through_tor,
                    self.params.config.bootstrap_service,
                    self.params.config.config.tor.hide_block_turns,
                );
                // A devnet's champion signing topic, where its genesis
                // names a committee.
                config.chain = Some(if c.champion_keys { chain.with_champion_keys() } else { chain });
            }
        }
        if let Some(c) = config.chain.as_mut() {
            c.turns_shown = self.shared.turns.counter();
        }
        // A clearnet rack or a devnet node with `[p2p] wave_relay_records`
        // on keeps the provider records of the chain's wave relays, so that
        // relays find each other through the validator network without
        // being its peers (wave-net; p2p's `providers` says what it keeps).
        // With the flag off, the release's default, and at home, behind
        // sentries or on a home Bootstrap, nothing changes.
        if let Some(tag) = config.chain.as_ref().map(|c| c.tag) {
            for key in hosts::wave_relay_keys(&self.params, &config, &tag) {
                if !config.kad_provider_keys.contains(&key) {
                    config.kad_provider_keys.push(key);
                }
            }
        }
        let pads_blocks = config.chain.as_ref().is_some_and(|c| c.pad_own_blocks);
        self.shared.pads_blocks.store(pads_blocks, std::sync::atomic::Ordering::Relaxed);
        let home = config.mode == p2p::Mode::Home;
        let bootstrap = config.bootstrap.clone();
        // Whether Tor carries anything (Arti's own readiness never expires):
        // a circuit through an exit, always; if that says nothing, two of the
        // bootstrap list's onions, except while the node's own vote is due.
        if let Some(t) = &tor {
            let onions = bootstrap.iter().filter_map(onion_target).collect();
            // Weak: the Tor client outlives this network (a chain switch).
            let shared = Arc::downgrade(&self.shared);
            let quiet = Arc::new(move || shared.upgrade().is_some_and(|s| s.vote_due()));
            t.watch_carrying(p2p::tor::carry::CarryCheck { onions, quiet });
        }
        // `/peers` answers go out below this host's own daily votes: at
        // home, never the other host's, or their timing would link the two.
        // The host writes them in pieces, each after this sender's rules.
        let votes = VoteClock::default();
        let held_at_most =
            self.exchange.as_ref().map_or(crate::below_votes::HELD_AT_MOST, |ex| ex.timings().held_at_most);
        let below = Arc::new(AnswerSender::with_held_at_most(self.low.clone(), votes.clone(), held_at_most));
        config.peers_pace = Some(below.pieces());
        // Over Tor, the host's ceiling caps its lower-ranked budgets
        // together: the answers' here, home-sized at a home's onion host and
        // none at a host that answers no `/peers`; the chain's joins at the
        // merge with the chain node's p2p change.
        config.lower_ranked = crate::below_votes::lower_ranked(&*self.low, self.exchange.as_ref().map(|ex| ex.home()));
        config.ceiling = runs_ceiling(self.role, self.two);
        // This host's traffic counts, kept across its rebuilds (`traffic`).
        config.traffic = self.shared.traffic.clone();
        let (host, handle, mut events) = Host::new(config, self.gossip.clone()).map_err(|e| match e {
            HostError::Config(m) | HostError::Listen(m) | HostError::Transport(m) => PortError::Invalid(m),
            e => PortError::Unavailable(e.to_string()),
        })?;
        // This host's warnings, in place of the last host's.
        self.shared.warnings.lock().unwrap_or_else(|e| e.into_inner()).clear();
        for w in host.warnings() {
            self.shared.warn(w.clone());
        }
        let onions = host.onion_services().to_vec();
        let (ended_tx, ended) = tokio::sync::watch::channel(false);
        let task = tokio::spawn(async move {
            host.run().await;
            let _ = ended_tx.send(true);
        })
        .abort_handle();
        let chain_events = events.take_chain();
        let (messages, requests, others) = events.into_parts();
        let (broken_tx, broken_rx) = mpsc::channel(BROKEN_QUEUE);
        let generation = self.shared.generation();
        if let (Some(c), Some(e)) = (&self.chain, chain_events) {
            // An id of the process's, not this slot's generation: a home's
            // onion host counts its generations from 0 as the session host
            // does, and the sink keeps each host by its id.
            let own = self.role == Role::Session;
            let host =
                ChainHost { id: chain::next_host_id(), own, hides_turns: pads_blocks, home, handle: handle.clone() };
            tokio::spawn(chain::pump(e, host, c.sink.clone()));
        }
        {
            // A rebuilt host dials its own bootstrap list from the start;
            // the old host's redial task sees the generation and stops.
            let mut r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
            // An ordinary home's service leaves a stuck Tor to the redial
            // plan's suspicion and the connect machine's restarts; a
            // Bootstrap's or a rack's onion watcher owns them.
            let own =
                redial_own_onion(self.role, !onions.is_empty(), hosts::onion_owns_tor_restarts(&self.params.config));
            r.reset(through_tor, own, generation, &bootstrap);
        }
        tokio::spawn(pump_gossip(messages, self.gossip.clone(), self.events.clone(), self.exchange.clone()));
        // The onion host tells no peer which keys run here: anyone can reach
        // its onion address.
        let keys_to =
            if self.role == Role::Onion { KeysTo::Nobody } else { keys_to(hosts::plan(&self.params), &self.redialer) };
        let redials = self.redialer.clone();
        let book = self.exchange.as_ref().and_then(|ex| ex.book().cloned());
        let dialed: Dialed = Arc::new(move |p: &PeerId| {
            chosen(&redials, p) || book.as_ref().is_some_and(|b| b.may_ask(&crate::sm::address_book::Peer(*p)))
        });
        let peers = self.exchange.clone().map(|ex| PeersServer {
            ex,
            dialed: dialed.clone(),
            clock: self.params.clock.clone(),
        });
        tokio::spawn(votes.follow(handle.daily_votes_sent()));
        // Its answers back off by this host's own delay probe (clearnet), or
        // take their share of its own ceiling (Tor), never the other host's.
        tokio::spawn(below.clone().follow_delay(handle.lower_ranked_delay()));
        tokio::spawn(pump_sync(requests, self.sync.clone(), handle.clone(), keys_to, peers, below));
        tokio::spawn(pump_peers(others, self.shared.clone(), broken_tx, generation));
        // The node hears of the session host's peers only: it asks them,
        // and its own messages go to them.
        let told = (self.role == Role::Session).then(|| self.events.clone());
        tokio::spawn(watch_peers(handle.peers(), self.shared.clone(), told, generation, self.exchange.clone()));
        if let Some(ex) = &self.exchange {
            let alive = |shared: Arc<Shared>| move || shared.generation() == generation;
            tokio::spawn(exchange::keep_record(
                ex.clone(),
                self.shared.reach.subscribe(),
                handle.clone(),
                cap,
                self.params.clock.clone(),
                alive(self.shared.clone()),
            ));
            tokio::spawn(exchange::ask_peers(
                ex.clone(),
                handle.clone(),
                dialed,
                self.params.clock.clone(),
                alive(self.shared.clone()),
            ));
            if let Some(book) = ex.book() {
                let (add, release) = relay_fns(&self.redialer, generation, &relays);
                let drive = crate::book::Drive {
                    holder,
                    relays: relays.keys().copied().collect(),
                    start_relays,
                    relay_add: add,
                    relay_release: release,
                    outbound: !book.cfg().relay,
                    tick: ex.timings().book_tick,
                    rotate: ex.timings().book_rotate,
                    need: ex.timings().book_need,
                    keeping: ex.timings().book_keeping,
                    addr_of: self.book_addrs.clone(),
                    tor_ready: tor_ready(tor.clone()),
                    tor_carries: tor_carries(tor.clone()),
                    // H6's chain_role_of is not on this branch yet: the rack
                    // rules stay off.
                    chain: Arc::new(crate::book::NoChain),
                    keep: self.keep.clone(),
                    kept_racks: self.kept_racks.clone(),
                };
                tokio::spawn(crate::book::drive(
                    book.clone(),
                    handle.clone(),
                    drive,
                    self.params.clock.clone(),
                    alive(self.shared.clone()),
                ));
            }
        }
        tokio::spawn(redial(
            handle.clone(),
            self.redialer.clone(),
            self.shared.clone(),
            broken_rx,
            tor.clone(),
            generation,
        ));
        let held = onions.clone();
        if onions.is_empty() && *self.shared.reach.borrow() != OnionReach::Unknown {
            // No service on this host ("without Tor", the relays, the
            // setting off): the address is not served.
            self.shared.set_reach(health::Reach::Closed, "", self.params.clock.now());
        }
        for onion in onions {
            let clock = self.params.clock.clone();
            let home = self.params.config.config.mode == node_api::config::Mode::Home;
            tokio::spawn(watch_onion(onion, self.shared.clone(), self.events.clone(), clock, generation, home));
        }
        // NO_MESH is about the node's own votes: the session host's mesh.
        if self.role == Role::Session {
            tokio::spawn(watch_mesh(handle.clone(), self.shared.clone(), self.events.clone(), generation));
        }
        *self.running.write().unwrap_or_else(|e| e.into_inner()) =
            Some(Running { handle, rt: tokio::runtime::Handle::current(), task, ended, onions: held });
        Ok(())
    }

    /// Rebuilds the host as `host`, whatever runs now: the old host stops
    /// first and its peers are reported gone. Who asks sets the Tor
    /// client's sleep and the network's choice itself; one rebuild at a
    /// time. (The connect machine's port takes the lock itself, to drop a
    /// rebuild a newer one replaced.)
    #[allow(dead_code)]
    pub(crate) async fn rebuild(&self, host: HostKind) -> Result<(), PortError> {
        self.rebuild_now(host, &|| true).await
    }

    /// [`Launch::rebuild`] once its turn came; `still` says whether it is
    /// still the newest asked.
    async fn rebuild_now(&self, host: HostKind, still: &(dyn Fn() -> bool + Sync)) -> Result<(), PortError> {
        // The new host's configuration first: one that can't be made
        // leaves the old host running.
        let config = self.config_for(host)?;
        self.replace(config, still).await
    }

    /// The configuration of a host of kind `host`.
    fn config_for(&self, host: HostKind) -> Result<HostConfig, PortError> {
        match host {
            HostKind::Tor => hosts::host_config(&self.params),
            HostKind::Direct => hosts::without_tor_config(&self.params),
            HostKind::Relays => hosts::relay_fallback_config(&self.params)?
                .ok_or_else(|| PortError::Unavailable("no relay configured".into())),
        }
    }

    /// Stops the old host, tells the node its peers are gone, and launches
    /// one from `config`, unless a newer rebuild was asked meanwhile
    /// (`still`). The caller holds the turn.
    async fn replace(&self, config: HostConfig, still: &(dyn Fn() -> bool + Sync)) -> Result<(), PortError> {
        self.stop_host().await;
        // A newer rebuild asked meanwhile builds its own host.
        if !still() {
            return Ok(());
        }
        self.launch(config)
    }

    /// Stops the host that runs, tells the node its peers are gone, and
    /// builds none.
    async fn stop_host(&self) {
        let stop = async {
            let old = self.running.write().unwrap_or_else(|e| e.into_inner()).take();
            if let Some(r) = old {
                // Its onion services end with it, also when its task was
                // ended before it closed them, and when this stop is itself
                // ended part way (a shutdown aborting the onion host's
                // driver): their watchers see them closed and stop. (A new
                // host's service under the same name starts down while these
                // still hold their state, and is launched once Tor lets go:
                // `OnionService::launch`.)
                let closing = CloseOnDrop(r.onions.clone());
                stop_task(r.handle.shutdown(), r.ended.clone(), &r.task, HOST_STOP_WITHIN).await;
                drop(closing);
                if !r.onions.is_empty() {
                    // Nobody serves the address until a new host's watcher
                    // says otherwise.
                    self.shared.set_reach(health::Reach::Closed, "", self.params.clock.now());
                }
            }
        };
        end_generation(&self.shared, &self.events, stop).await;
    }
}

/// Ends the running host's generation, under the lock of what the node was
/// told: that host's `watch_peers` either finished its sends, or finds the
/// generation moved on and sends nothing more. `stop` (the host's shutdown)
/// runs under the lock too; then the node hears that each peer it was told
/// of is gone, once.
async fn end_generation(shared: &Shared, events: &mpsc::Sender<NetEvent>, stop: impl std::future::Future<Output = ()>) {
    let mut told = shared.told.lock().await;
    shared.generation.fetch_add(1, Ordering::SeqCst);
    stop.await;
    // The old host's onion service is closed with it: the new host's
    // watcher says what its own does.
    shared.onion.lock().unwrap_or_else(|e| e.into_inner()).take();
    shared.connected.lock().unwrap_or_else(|e| e.into_inner()).clear();
    for p in std::mem::take(&mut *told).into_keys() {
        let _ = events.send(NetEvent::PeerDisconnected(peer_ref(&p))).await;
    }
}

/// Closes its onion services when dropped: at the end of a host's stop, or
/// when the stop is ended part way.
struct CloseOnDrop(Vec<p2p::tor::OnionService>);

impl Drop for CloseOnDrop {
    fn drop(&mut self) {
        for s in &self.0 {
            s.close();
        }
    }
}

/// The host a rebuild makes ([`Launch::rebuild`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostKind {
    /// Through Tor: the node's mode as configured.
    Tor,
    /// Without Tor, on a network where the holder chose so.
    Direct,
    /// Through the configured relays, Tor being blocked.
    Relays,
}

/// A network's own connect machine, given up unless its start worked.
struct OwnConnect<'a> {
    shared: &'a Shared,
    armed: bool,
}

impl Drop for OwnConnect<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.shared.connect.lock().unwrap_or_else(|e| e.into_inner()).take();
        }
    }
}

/// The connect machine's way to rebuild the host ([`HostPort`]): one
/// rebuild at a time on the network's runtime, the newest asked only, and
/// none when that host runs already.
struct NetPort {
    launch: Launch,
    rt: tokio::runtime::Handle,
    /// The newest rebuild asked.
    latest: Arc<AtomicU64>,
    /// The host that runs.
    running: Arc<Mutex<Option<HostKind>>>,
    /// The onion host's machine looks again after each rebuild.
    kick: Arc<tokio::sync::Notify>,
}

fn kind_of(h: Want) -> HostKind {
    match h {
        Want::Tor => HostKind::Tor,
        Want::Direct => HostKind::Direct,
        Want::Relays => HostKind::Relays,
    }
}

impl HostPort for NetPort {
    fn rebuild(&self, seq: u64, host: Want) -> crate::bridges::Fut<'static, Result<(), String>> {
        let (launch, latest, running, kick) =
            (self.launch.clone(), self.latest.clone(), self.running.clone(), self.kick.clone());
        latest.fetch_max(seq, Ordering::SeqCst);
        let job = self.rt.spawn(async move {
            let _turn = launch.switching.lock().await;
            let newest = || latest.load(Ordering::SeqCst) == seq;
            if !newest() {
                // A newer rebuild was asked: it does the work.
                return Ok(());
            }
            let kind = kind_of(host);
            let now = *running.lock().unwrap_or_else(|e| e.into_inner());
            if now == Some(kind) && launch.running.read().unwrap_or_else(|e| e.into_inner()).is_some() {
                return Ok(());
            }
            match kind {
                HostKind::Direct => tracing::info!("{}", crate::sm::connect::WITHOUT_TOR_LOG),
                HostKind::Tor => tracing::info!("using Tor on this network"),
                HostKind::Relays => tracing::info!("running through the configured relays"),
            }
            let r = launch.rebuild_now(kind, &newest).await.map_err(|e| e.to_string());
            if r.is_err() && now == Some(HostKind::Direct) && kind != HostKind::Direct {
                // Never leave a host without Tor running on a network the
                // holder left: stop it, and the retry builds the new one.
                launch.stop_host().await;
                *running.lock().unwrap_or_else(|e| e.into_inner()) = None;
            } else if r.is_ok() {
                let built = launch.running.read().unwrap_or_else(|e| e.into_inner()).is_some();
                *running.lock().unwrap_or_else(|e| e.into_inner()) = built.then_some(kind);
            }
            // Without Tor or through the relays, a home's onion host stops;
            // through Tor again, it starts.
            kick.notify_one();
            r
        });
        Box::pin(async move { job.await.map_err(|e| e.to_string())? })
    }
}

impl P2pNetwork {
    /// A network not started yet; [`Network::start`] builds the host from
    /// `params` ([`crate::host_config`]).
    ///
    /// # Errors
    ///
    /// None yet; kept for the configuration checks a later release adds.
    pub fn new(params: NetParams) -> Result<Self, PortError> {
        Ok(Self::build(params, None))
    }

    /// A network that starts the host from `config` as given, in place of
    /// the one `params` describe (in-process tests, tools). Its NETWORK_ID
    /// is set to `params`' whatever `config` says.
    pub fn with_host_config(params: NetParams, mut config: HostConfig) -> Self {
        config.network_id = params.network.network_id;
        Self::build(params, Some(config))
    }

    fn build(params: NetParams, host_config: Option<HostConfig>) -> Self {
        // The turns that showed though Hide which blocks are mine was on,
        // kept since a start with it on (dropped at one with it off).
        let turns = crate::turns_shown::TurnsShown::open(
            params.data.root().join("network").join(crate::turns_shown::FILE),
            params.config.config.tor.hide_block_turns,
        );
        let shared = Arc::new(Shared { turns, ..Shared::default() });
        let two = host_config.is_none() && hosts::two_hosts(&params.config);
        P2pNetwork {
            params,
            host_config: Mutex::new(host_config),
            tor_timeout: TOR_BOOTSTRAP_TIMEOUT,
            check_every: NETWORK_CHECK_EVERY,
            blocked_after: None,
            runtime: Mutex::new(None),
            rt: Mutex::new(None),
            running: Arc::default(),
            events: Mutex::new(None),
            shared,
            redialer: Arc::new(Mutex::new(Redials::new(false, false))),
            releases: Mutex::new(None),
            chain: Mutex::new(None),
            launch: Mutex::new(None),
            speed: crate::torspeed::SpeedRunner::default(),
            two,
            onion_shared: Arc::new(Shared::default()),
            onion_running: Arc::default(),
            onion_redialer: Arc::new(Mutex::new(Redials::new(false, false))),
            onion_launch: Mutex::new(None),
            two_given: Mutex::new(None),
            kick: Arc::default(),
            onion_host: Arc::default(),
            onion_driver: Mutex::new(None),
            exchange_timings: exchange::Timings::default(),
            send_budget: None,
            book_addrs: None,
            keep: Arc::new(crate::book::NoKeep),
            kept_racks: Arc::new(tokio::sync::watch::channel(crate::book::KeptRacks::default()).0),
            exchange: Mutex::new(None),
        }
    }

    /// Lower-ranked bytes draw on `budget` in place of the plan's
    /// ([`Budget::home`] or [`Budget::rack`]): for tests on a throttled
    /// link.
    #[doc(hidden)]
    pub fn with_send_budget(mut self, budget: Arc<dyn SendBudget>) -> Self {
        self.send_budget = Some(budget);
        self
    }

    /// The address book dials a record's address where `addrs` says
    /// (tests, which map onion addresses onto `/memory`).
    #[doc(hidden)]
    pub fn with_book_addrs(mut self, addrs: crate::book::AddrOf) -> Self {
        self.book_addrs = Some(addrs);
        self
    }

    /// The racks a home keeps are asked, and told, through `keep` in place
    /// of [`crate::book::NoKeep`] (tests, until H8's are on this branch).
    #[doc(hidden)]
    pub fn with_keep_racks(mut self, keep: Arc<dyn crate::book::KeepRacks>) -> Self {
        self.keep = keep;
        self
    }

    /// The racks this home keeps, for the chain node's field check: at its
    /// onion host, each kept rack with its slot (0 or 1) and when it was
    /// kept, in unix seconds; none elsewhere. The current value, and an
    /// event at every change of the racks kept (a keep, a loss, a redraw,
    /// the daily replacement), never at a look that changed nothing. A
    /// replacement keeps its slot with another peer.
    pub fn kept_racks(&self) -> tokio::sync::watch::Receiver<crate::book::KeptRacks> {
        self.kept_racks.subscribe()
    }

    /// The address book of the host that takes part in peer exchange, as it
    /// stands (tests and the status).
    #[doc(hidden)]
    pub fn address_book(&self) -> Option<crate::sm::address_book::Book> {
        self.exchange().and_then(|ex| ex.book().map(|b| b.snapshot()))
    }

    /// Peer exchange with `timings` in place of [`exchange::Timings`]'s
    /// defaults (tests).
    #[doc(hidden)]
    pub fn with_exchange_timings(mut self, timings: exchange::Timings) -> Self {
        self.exchange_timings = timings;
        self
    }

    /// The exchange of the host that takes part in it, once started.
    fn exchange(&self) -> Option<Arc<Exchange>> {
        self.exchange.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// The host that takes part in peer exchange, and its redial plan: a
    /// home's onion host, else the only host if it does.
    fn exchange_host(&self) -> Result<(Running, &Arc<Mutex<Redials>>), PortError> {
        let none = || PortError::Refused("this host takes no part in peer exchange".into());
        let ex = self.exchange().ok_or_else(none)?;
        let (slot, redials) =
            if ex.home() { (&self.onion_running, &self.onion_redialer) } else { (&self.running, &self.redialer) };
        let r = slot.read().unwrap_or_else(|e| e.into_inner()).clone().ok_or_else(none)?;
        Ok((r, redials))
    }

    /// Asks `peer` for its signed records now, through the host that takes
    /// part in peer exchange (never a home's session host), and keeps what
    /// passes. The answer as given (tests and tools). Only over a connection
    /// open now: a `/peers` ask never dials.
    ///
    /// # Errors
    ///
    /// No such host here; a peer that can't be named, isn't connected or
    /// doesn't answer; a malformed answer.
    #[doc(hidden)]
    pub fn ask_records(&self, peer: &PeerRef, timeout: Duration) -> Result<crate::records::Answer, PortError> {
        let id = PeerId::from_str(&peer.0).map_err(|e| PortError::Invalid(format!("peer {}: {e}", peer.0)))?;
        let (r, redials) = self.exchange_host()?;
        let source =
            if chosen(redials, &id) { crate::records::Source::Dialed } else { crate::records::Source::Inbound };
        let ask = r.handle.request(id, p2p::SyncProtocol::Peers, crate::records::encode_request());
        let answer = block(&r.rt, timeout, ask)?.map_err(host_error)?;
        if let Some(ex) = self.exchange() {
            ex.take(id, source, &answer, self.params.clock.now());
        }
        crate::records::decode_answer(&answer)
            .map_err(|e| PortError::Invalid(format!("peer {} answered with a malformed record list: {e}", peer.0)))
    }

    /// This host's own signed record while it is handed out (tests).
    #[doc(hidden)]
    pub fn own_record(&self) -> Option<Vec<u8>> {
        self.exchange().and_then(|ex| ex.own_record())
    }

    /// The record kept of `peer`, and which bucket holds it (tests).
    #[doc(hidden)]
    pub fn held_record(&self, peer: &PeerRef) -> Option<(Vec<u8>, crate::records::Source)> {
        let id = PeerId::from_str(&peer.0).ok()?;
        self.exchange().and_then(|ex| ex.held_record(&id))
    }

    /// Sets what the onion watcher says of the service, in place of the
    /// watcher (in-process tests, which run no Tor).
    #[doc(hidden)]
    pub fn set_onion_reach(&self, reach: OnionReach) {
        self.reach_slot().reach.send_replace(reach);
    }

    /// A network with two hosts built from the configurations given, in
    /// place of a home's (in-process tests: hosts without Tor). `session`
    /// carries the node's own messages and requests, `onion` takes other
    /// peers' connections and relays; `look` stands for what the onion
    /// host's machine sees (Snowflake, the setting), taken every
    /// `look_every`, with `cfg`'s timings.
    #[doc(hidden)]
    pub fn with_two_hosts(
        params: NetParams,
        mut session: HostConfig,
        mut onion: HostConfig,
        look: LookFn,
        cfg: home::Cfg,
        look_every: Duration,
    ) -> Self {
        session.network_id = params.network.network_id;
        onion.network_id = params.network.network_id;
        let mut n = Self::build(params, Some(session));
        n.two = true;
        *n.two_given.get_mut().unwrap_or_else(|e| e.into_inner()) = Some(TwoGiven { onion, look, cfg, look_every });
        n
    }

    /// The onion host's machine as it stands (tests).
    #[doc(hidden)]
    pub fn onion_host_state(&self) -> OnionHost {
        *self.onion_host.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The onion host's peer ID while it runs (tests; the status has it).
    pub fn onion_host_peer(&self) -> Option<PeerRef> {
        self.onion_running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|r| peer_ref(&r.handle.local_peer_id()))
    }

    /// The addresses the onion host listens on while it runs (tests).
    #[doc(hidden)]
    pub fn onion_host_listen_addrs(&self) -> Vec<Multiaddr> {
        let r = self.onion_running.read().unwrap_or_else(|e| e.into_inner()).clone();
        let Some(r) = r else { return vec![] };
        block(&r.rt, STATUS_WAIT, r.handle.listen_addrs()).ok().and_then(Result::ok).unwrap_or_default()
    }

    /// A message the node publishes, as the hosts' shared validator knows it
    /// ([`crate::gossip::GossipValidator::own`]): when it comes back to the
    /// onion host from the network, it is forwarded like any other.
    fn mark_own(&self, topic: Topic, ce: &[u8]) {
        if !self.two {
            return;
        }
        if let Some(l) = self.launch.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            l.gossip.own(topic, ce);
        }
    }

    /// The slot whose onion service the address book follows: the onion
    /// host's with two hosts, else the only host's.
    fn reach_slot(&self) -> &Arc<Shared> {
        if self.two {
            &self.onion_shared
        } else {
            &self.shared
        }
    }

    /// "Connect without Tor on this network" (B119) for a home node with
    /// Tor on: the holder's choices, and the switch the outbound calls
    /// read. Set before [`Network::start`]; without it the choice is not
    /// offered.
    pub fn set_without_tor(&self, here: Arc<WithoutTorHere>) {
        *self.shared.here.lock().unwrap_or_else(|e| e.into_inner()) = Some(here);
    }

    /// The connect machine the validator started with Tor ([`crate::connect`]):
    /// it decides the host; without it the network starts its own over its
    /// Tor client, with no bridge ladder. Set before [`Network::start`].
    pub fn set_connect(&self, connect: ConnectHandle) {
        *self.shared.connect.lock().unwrap_or_else(|e| e.into_inner()) = Some(connect);
    }

    /// The connect machine, once there is one.
    pub fn connect(&self) -> Option<ConnectHandle> {
        self.shared.connect()
    }

    /// How the network knows the node's own vote is due: Tor's carry check
    /// tries no onion meanwhile. Without it, never. With two hosts both
    /// slots read it: the Tor client keeps the carry check of the host
    /// that launched last, which may be the onion host.
    pub fn set_vote_due(&self, due: Arc<dyn Fn() -> bool + Send + Sync>) {
        *self.onion_shared.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = Some(due.clone());
        *self.shared.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = Some(due);
    }

    /// Forgets [`P2pNetwork::set_vote_due`]'s answer: at the end of a run,
    /// so the node it reads (which holds this network) can be freed.
    pub fn clear_vote_due(&self) {
        *self.shared.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = None;
        *self.onion_shared.vote_due.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Whether other validators can be given this node's onion address, as
    /// it changes: the address book gives it out while [`OnionReach::Up`]
    /// and withdraws it at [`OnionReach::Down`].
    pub fn onion_reach(&self) -> tokio::sync::watch::Receiver<OnionReach> {
        self.reach_slot().reach.subscribe()
    }

    /// Reads which network the computer is on every `every`
    /// ([`NETWORK_CHECK_EVERY`] by default). Tests.
    pub fn with_network_check_every(mut self, every: Duration) -> Self {
        self.check_every = every;
        self
    }

    /// The status says `BLOCKED` after `after` without a Tor connection,
    /// in place of [`TOR_BLOCKED_AFTER`]. Tests.
    pub fn with_tor_blocked_after(mut self, after: Duration) -> Self {
        self.blocked_after = Some(after);
        self
    }

    /// Signed release lists on the `releases` topic go to `feed` (the
    /// release check, `docs/releases-feed.md`). Set before
    /// [`Network::start`]; without it they are ignored.
    pub fn set_release_feed(&self, feed: Arc<dyn ReleaseFeed>) {
        *self.releases.lock().unwrap_or_else(|e| e.into_inner()) = Some(feed);
    }

    /// The 6529 chain the node runs: each host it builds carries the chain
    /// tagged `chain.tag`, and its chain queues go to `chain.sink`
    /// ([`crate::chain`]). Set before [`Network::start`]; without it the
    /// hosts carry no chain.
    pub fn set_chain(&self, chain: ChainParams) {
        *self.chain.lock().unwrap_or_else(|e| e.into_inner()) = Some(chain);
    }

    /// Sets how long a home node with relays configured waits for Tor at
    /// start before it falls back to them ([`TOR_BOOTSTRAP_TIMEOUT`] by
    /// default).
    pub fn with_tor_timeout(mut self, timeout: Duration) -> Self {
        self.tor_timeout = timeout;
        self
    }

    /// The parameters.
    pub fn params(&self) -> &NetParams {
        &self.params
    }

    /// This host's peer ID, once started.
    pub fn local_peer(&self) -> Option<PeerRef> {
        self.running().ok().map(|r| peer_ref(&r.handle.local_peer_id()))
    }

    /// The addresses the host listens on, once started (for tests and
    /// tools; the status lists only what it announces).
    pub fn listen_addrs(&self) -> Vec<Multiaddr> {
        let Ok(r) = self.running() else { return vec![] };
        block(&r.rt, STATUS_WAIT, r.handle.listen_addrs()).ok().and_then(Result::ok).unwrap_or_default()
    }

    /// Dials `addr` (ending in `/p2p/<peer id>` to check the peer), and
    /// from then on redials it like the bootstrap nodes while it is not
    /// connected (a peer a holder added while the node runs).
    ///
    /// # Errors
    ///
    /// Not started; the host refused the address (sentry-only mode, a
    /// relay fallback address without a peer).
    pub fn dial(&self, addr: Multiaddr) -> Result<(), PortError> {
        let r = self.running()?;
        if p2p::peer_of(&addr).is_none() {
            return Err(PortError::Invalid(format!("{addr}: no /p2p/<peer id> at its end")));
        }
        block(&r.rt, STATUS_WAIT, r.handle.can_dial(addr.clone()))?.map_err(host_error)?;
        {
            // The redial plan dials it at its next tick, and while it is
            // not connected.
            let mut r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(p) = p2p::peer_of(&addr) {
                r.removed.remove(&p);
            }
            r.dropped.retain(|a| *a != addr);
            r.apply(plan::Event::Add { addr: addr.clone() });
            // Kept through a rebuild of the host.
            if !r.added.contains(&addr) {
                r.added.push(addr);
            }
        }
        Ok(())
    }

    /// The peers connected now, each by the addresses it can be dialed at
    /// (what it announced; else where it was reached), ending in
    /// `/p2p/<peer id>`: what a node takes to its next chain (the network
    /// D168) to find the network again at once ([`P2pNetwork::carry`]).
    pub fn connected_addrs(&self) -> Vec<Multiaddr> {
        let Ok(r) = self.running() else { return vec![] };
        let peers: Vec<PeerId> =
            self.shared.connected.lock().unwrap_or_else(|e| e.into_inner()).iter().copied().collect();
        let mut out = Vec::new();
        for peer in peers {
            let mut addrs: Vec<Multiaddr> =
                block(&r.rt, STATUS_WAIT, r.handle.routing_addrs(peer)).ok().and_then(Result::ok).unwrap_or_default();
            if addrs.is_empty() {
                addrs =
                    block(&r.rt, STATUS_WAIT, r.handle.peer_addrs(peer)).ok().and_then(Result::ok).unwrap_or_default();
            }
            for a in addrs.into_iter().take(2) {
                let a = if p2p::peer_of(&a).is_some() { Some(a) } else { a.with_p2p(peer).ok() };
                out.extend(a);
            }
        }
        // A peer or address the holder took out goes to no next chain.
        {
            let r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
            out.retain(|a| r.kept(a));
        }
        out
    }

    /// The peers of the chain before (D168, [`P2pNetwork::connected_addrs`]):
    /// each is dialed now, and again while it is not connected, a few times
    /// ([`crate::sm::redial::Event::Carry`]). Those that moved to this chain
    /// answer; those that did not are dropped at identify.
    pub fn carry(&self, addrs: Vec<Multiaddr>) {
        let mut r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
        let before = r.plan.targets.len();
        for a in addrs {
            if !r.carried.contains(&a) && r.carried.len() < CARRIED_KEPT {
                r.carried.push(a.clone());
            }
            r.apply(plan::Event::Carry { addr: a });
        }
        let n = r.plan.targets.len() - before;
        if n > 0 {
            tracing::info!("dialing {n} addresses of the peers this node had on the chain before");
        }
    }

    /// Stops dialing `addr`, one of a peer's addresses the holder took out
    /// of the list; a peer left with none is no longer dialed.
    pub fn forget_addr(&self, addr: &Multiaddr) {
        self.redialer.lock().unwrap_or_else(|e| e.into_inner()).forget_addr(addr);
        self.onion_redialer.lock().unwrap_or_else(|e| e.into_inner()).forget_addr(addr);
    }

    /// Stops dialing `peer` (a peer the holder took out of the list); a
    /// connection open now stays until it closes.
    pub fn forget(&self, peer: PeerId) {
        self.redialer.lock().unwrap_or_else(|e| e.into_inner()).forget(peer);
        self.onion_redialer.lock().unwrap_or_else(|e| e.into_inner()).forget(peer);
    }

    /// While no peer is connected and every known validator's onion address
    /// fails through a working Tor (the redial plan's onion window), or the
    /// Tor connection restarted in this spell and no peer is back yet: since
    /// when, whether the connect machine restarts Tor for it, this spell's
    /// restarts and the ladder's next (`status.tor.onion_trouble`,
    /// `onion_trouble_of`).
    pub fn onion_trouble(&self) -> Option<node_api::status::OnionTrouble> {
        let (alone_since, _) = self.alone()?;
        let now_unix = self.params.clock.now();
        let scale = u64::from(self.params.clock.scale());
        let unix_of = |ago_ms: u64| now_unix.saturating_sub(ago_ms / 1000 * scale);
        let (window_since, restarts) = {
            let r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
            let now = r.now();
            let window = r.plan.onion_window.as_ref().map(|w| unix_of(now.saturating_sub(w.start)));
            (
                window,
                r.spell
                    .restarts_in(r.plan.alone_since)
                    .iter()
                    .map(|&t| unix_of(now.saturating_sub(t)))
                    .collect::<Vec<_>>(),
            )
        };
        let connect = self.shared.connect();
        let restarts_tor = connect.as_ref().is_some_and(ConnectHandle::restarts_on_suspicion);
        let next = connect.map(|h| h.state()).and_then(|c| {
            crate::sm::connect::tor_ref(&c.mode)
                .filter(|t| t.suspect.asked > 0)
                .map(|t| c.unix0.saturating_add(t.suspect.next_at))
        });
        onion_trouble_of(alone_since, window_since, &restarts, next, restarts_tor, now_unix)
    }

    /// While no peer is connected: since when (Unix seconds) and what the
    /// redial plan's dials met, for `NO_PEERS`.
    pub fn alone(&self) -> Option<(u64, plan::Cause)> {
        let r = self.redialer.lock().unwrap_or_else(|e| e.into_inner());
        let (since, cause) = plan::alone(&r.cfg, &r.plan, r.now())?;
        let ago = r.now().saturating_sub(since) / 1000;
        Some((self.params.clock.now().saturating_sub(ago * u64::from(self.params.clock.scale())), cause))
    }

    fn running(&self) -> Result<Running, PortError> {
        self.running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| PortError::Unavailable("the network is not running".into()))
    }

    /// Whether the host is built from `params` (not a test's own
    /// [`P2pNetwork::with_host_config`]).
    fn host_config_is_planned(&self) -> bool {
        self.host_config.lock().unwrap_or_else(|e| e.into_inner()).is_none()
    }

    /// The connect machine of a network started without one: its Tor client
    /// alone (no bridge ladder), the book given, the tests' timings.
    fn own_connect(&self, rt: &tokio::runtime::Runtime, plan: HostPlan) -> Option<ConnectHandle> {
        let tor = self.params.tor.clone().filter(|_| self.params.config.tor)?;
        let planned = self.host_config_is_planned();
        let here = self.shared.here().filter(|_| plan == HostPlan::HomeTor && planned);
        let mut timers = crate::sm::connect::Timers::default();
        if let Some(b) = self.blocked_after {
            timers.blocked_after = b.as_secs().max(1);
        }
        let cfg = ConnectCfg {
            tor: true,
            shows: hosts::host_uses_tor(&self.params.config),
            book: here.is_some(),
            ladder: None,
            onion: hosts::onion_owns_tor_restarts(&self.params.config),
            proxy: self.params.config.config.tor.proxy.clone(),
            plain_way: if self.params.config.config.tor.bridges.is_empty() {
                node_api::status::WAY_RELAYS.into()
            } else {
                node_api::status::WAY_CONFIGURED.into()
            },
            timers,
        };
        let mut setup = Setup::new(cfg, Arc::new(PlainDoor::new(tor)), self.params.clock.now());
        setup.book = here;
        setup.reading_every = self.check_every;
        setup.direct_every = self.check_every.min(setup.direct_every);
        Some(crate::connect::spawn(setup, rt.handle()))
    }

    /// The host configuration of `kind`.
    fn config_of(&self, kind: HostKind) -> Result<HostConfig, PortError> {
        match kind {
            HostKind::Tor => hosts::host_config(&self.params),
            HostKind::Direct => hosts::without_tor_config(&self.params),
            HostKind::Relays => hosts::relay_fallback_config(&self.params)?
                .ok_or_else(|| PortError::Unavailable("no relay configured".into())),
        }
    }
}

/// Runs `f` on the adapter's runtime from a plain thread, for at most
/// `limit`.
fn block<F: std::future::Future>(rt: &tokio::runtime::Handle, limit: Duration, f: F) -> Result<F::Output, PortError> {
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(PortError::Invalid("a network port was called from inside a tokio runtime".into()));
    }
    rt.block_on(async { tokio::time::timeout(limit, f).await })
        .map_err(|_| PortError::Unavailable(format!("no answer within {} s", limit.as_secs_f32())))
}

/// A request's outcome, a backoff waited out first. Over Tor a peer and
/// protocol in backoff (`HostError::Backoff`) fail at once; a caller that
/// asked again on that would spin, so the port waits the backoff's time
/// left (cut at the caller's own limit, [`block`]'s) before it says so.
/// Every caller through the port then asks a backed-off peer at most once
/// a backoff; one asking several peers at once (the history walk, the
/// grants' asks) has the others' answers meanwhile. A serial caller (the
/// votes' pages, `all_votes`; history's `ask`) waits a backoff out up to
/// its own timeout: no worse than the timeout it met before, and the price
/// of never spinning.
async fn waiting_out_backoff<T>(f: impl std::future::Future<Output = Result<T, HostError>>) -> Result<T, HostError> {
    let r = f.await;
    if let Err(HostError::Backoff { left, .. }) = &r {
        tokio::time::sleep(*left).await;
    }
    r
}

fn host_error(e: HostError) -> PortError {
    match e {
        HostError::Stopped => PortError::Unavailable("the network has stopped".into()),
        HostError::Request(m) => PortError::Unavailable(format!("request: {m}")),
        HostError::Unsupported(m) => PortError::Unavailable(format!("request: {m}")),
        HostError::Dial(m) => PortError::Unavailable(format!("dial: {m}")),
        e @ HostError::Backoff { .. } => PortError::Unavailable(e.to_string()),
        e if e.is_publish_without_peers() => PortError::Unavailable(format!("no peer to publish to yet ({e})")),
        e => PortError::Invalid(e.to_string()),
    }
}

impl Network for P2pNetwork {
    fn start(&self, validator: Arc<dyn InboundValidator>, sync: Arc<dyn SyncServer>) -> Result<(), PortError> {
        let mut runtime = self.runtime.lock().unwrap_or_else(|e| e.into_inner());
        if runtime.is_some() {
            return Err(PortError::Refused("the network is started already".into()));
        }
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(32)
            .thread_name("net")
            .enable_all()
            .build()
            .map_err(|e| PortError::Io(format!("network runtime: {e}")))?;
        let (events_tx, events_rx) = mpsc::channel(EVENT_QUEUE);
        let plan = hosts::plan(&self.params);
        let planned = self.host_config_is_planned();
        // The connect machine decides the host: the validator's, or one of
        // the network's own, shown in the status from now on and given up
        // if the start fails (its runtime goes with the failed start).
        let given_connect = self.shared.connect();
        let connect = given_connect.clone().or_else(|| self.own_connect(&rt, plan));
        let mut own = OwnConnect { shared: &self.shared, armed: given_connect.is_none() && connect.is_some() };
        if own.armed {
            *self.shared.connect.lock().unwrap_or_else(|e| e.into_inner()) = connect.clone();
        }
        // With relays to fall back to, a home node waits for Tor first, up
        // to [`TOR_BOOTSTRAP_TIMEOUT`] (the machine says when it ran out).
        if let Some(h) = &connect {
            if planned && plan == HostPlan::HomeTor && hosts::relay_fallback_config(&self.params)?.is_some() {
                h.wait_fallback(self.tor_timeout);
            }
        }
        let given = self.host_config.lock().unwrap_or_else(|e| e.into_inner()).take();
        let releases = self.releases.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let gossip = GossipValidator::new(validator, self.params.clock.clone(), &self.params.network.network_id)
            .with_releases(releases);
        // Peer exchange: a home's onion host takes part, its session host
        // never; with one host, a rack or a devnet node does.
        let exchange_of = |home: bool| {
            let seq = exchange::seq_path(&self.params.data.p2p_identity());
            // The relay role: a rack's or a devnet node's relay service.
            let relay = !home && self.params.config.config.p2p.relay_service;
            // Its address book (piece B). A relay's learns first-hand only
            // and has no outbound set: it makes only feelers and checks,
            // and Started's restart dials pick nothing (design 4.3). A
            // home's learns from relays' samples and the holder's peers
            // (4.2); a rack without the relay role takes a home's settings.
            let cfg = {
                use crate::sm::address_book::{Cfg, Rule};
                if relay {
                    Cfg { outbound: 0, ..Cfg::relay_first_hand(Rule::Teller) }
                } else {
                    Cfg { relay_sourced: true, ..Cfg::home(Rule::Teller) }
                }
            };
            let system = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
            let path = crate::book::book_path(&self.params.data.p2p_identity());
            let book = Arc::new(crate::book::BookShell::open(cfg, path, system));
            Exchange::with_book(self.params.network.network_id, home, relay, seq, self.exchange_timings, book)
        };
        let slot = exchange::slot(plan, self.two);
        let single = (slot == Some(exchange::Slot::OnlyHost)).then(|| exchange_of(false));
        let onion_exchange = (slot == Some(exchange::Slot::OnionHost)).then(|| exchange_of(true));
        *self.exchange.lock().unwrap_or_else(|e| e.into_inner()) = single.clone().or_else(|| onion_exchange.clone());
        let launch = Launch {
            params: self.params.clone(),
            shared: self.shared.clone(),
            redialer: self.redialer.clone(),
            running: self.running.clone(),
            gossip,
            sync,
            events: events_tx.clone(),
            chain: self.chain.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            switching: Arc::default(),
            role: Role::Session,
            exchange: single,
            low: self.send_budget.clone().unwrap_or_else(|| Arc::new(low_budget(plan)) as Arc<dyn SendBudget>),
            book_addrs: self.book_addrs.clone().unwrap_or_else(crate::book::addr_itself),
            keep: self.keep.clone(),
            kept_racks: self.kept_racks.clone(),
            two: self.two,
        };
        // The session host's kind (Tor, without Tor, through the relays), as
        // the connect machine last had it built.
        let running = Arc::new(Mutex::new(None));
        {
            // The first host under the rebuilds' lock: a rebuild the machine
            // asks from the attach on waits for it.
            let _guard = rt.enter();
            let _turn = rt.block_on(launch.switching.lock());
            // From the attach on the machine's rebuilds come to this host;
            // the first host is the one the machine wants at that moment.
            let first = connect.as_ref().and_then(|h| {
                let port = NetPort {
                    launch: launch.clone(),
                    rt: rt.handle().clone(),
                    latest: Arc::default(),
                    running: running.clone(),
                    kick: self.kick.clone(),
                };
                h.attach(Arc::new(port)).map(kind_of)
            });
            let config = match (given, first) {
                (Some(c), _) => c,
                (None, Some(kind)) => self.config_of(kind)?,
                (None, None) => hosts::host_config(&self.params)?,
            };
            launch.launch(config)?;
            *running.lock().unwrap_or_else(|e| e.into_inner()) = first;
        }
        if self.two {
            let onion = Launch {
                shared: self.onion_shared.clone(),
                redialer: self.onion_redialer.clone(),
                running: self.onion_running.clone(),
                switching: Arc::default(),
                role: Role::Onion,
                gossip: launch.gossip.for_onion_host(),
                exchange: onion_exchange,
                ..launch.clone()
            };
            let given = self.two_given.lock().unwrap_or_else(|e| e.into_inner()).take();
            let (config, look, cfg, every): (OnionConfig, LookFn, home::Cfg, Duration) = match given {
                Some(TwoGiven { onion, look, cfg, look_every }) => {
                    (Arc::new(move || Ok(onion.clone())), look, cfg, look_every)
                }
                None => {
                    let params = self.params.clone();
                    let config: OnionConfig = Arc::new(move || hosts::onion_host_config(&params));
                    let look = production_look(&self.params, running.clone());
                    (config, look, home::Cfg::default(), home::LOOK_EVERY)
                }
            };
            *self.onion_launch.lock().unwrap_or_else(|e| e.into_inner()) = Some(onion.clone());
            let state = self.onion_host.clone();
            let driver = rt.spawn(drive_onion_host(onion, config, look, cfg, every, self.kick.clone(), state));
            *self.onion_driver.lock().unwrap_or_else(|e| e.into_inner()) = Some(driver);
        }
        // Each hour, what each protocol's streams carried, by host.
        let onion_traffic = self.two.then(|| self.onion_shared.traffic.clone());
        let sink = self.chain.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|c| c.sink.clone());
        rt.spawn(crate::traffic::log_hourly(self.shared.traffic.clone(), onion_traffic, sink));
        own.armed = false;
        for w in self.shared.warnings.lock().unwrap_or_else(|e| e.into_inner()).iter() {
            let _ = events_tx.try_send(NetEvent::Warning(w.clone()));
        }
        *self.events.lock().unwrap_or_else(|e| e.into_inner()) = Some(events_rx);
        *self.launch.lock().unwrap_or_else(|e| e.into_inner()) = Some(launch);
        *self.rt.lock().unwrap_or_else(|e| e.into_inner()) = Some(rt.handle().clone());
        *runtime = Some(rt);
        Ok(())
    }

    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError> {
        if topic == TopicKind::Proofs {
            return Err(PortError::Refused("T proofs are not published in 0.1 (no verifier is wired)".into()));
        }
        if topic == TopicKind::Releases {
            // The release check publishes only lists it verified; this
            // checks only that the message is an envelope that fits.
            if ce.len() > releases::envelope::MAX_ENVELOPE_BYTES || !ce.starts_with(releases::envelope::MAGIC) {
                return Err(PortError::Invalid("publish: not a release list envelope".into()));
            }
            let r = self.running()?;
            self.mark_own(p2p::Topic::Releases, &ce);
            let key = publish_key(p2p::Topic::Releases, &ce);
            let result = block(&r.rt, Duration::from_secs(30), r.handle.publish(p2p::Topic::Releases, ce))?;
            return self.shared.settle(key, result).0;
        }
        let message = protocol::messages::Message::decode(&ce)
            .map_err(|e| PortError::Invalid(format!("publish: not a protocol object: {e}")))?;
        if topic_of(&message) != Some(topic) {
            return Err(PortError::Invalid(format!("publish: this object does not travel on {topic:?}")));
        }
        let r = self.running()?;
        self.mark_own(p2p_topic(topic), &ce);
        let key = publish_key(p2p_topic(topic), &ce);
        let result = block(&r.rt, Duration::from_secs(30), r.handle.publish(p2p_topic(topic), ce))?;
        // A duplicate is published already (a restart publishing what is
        // due again), unless this run's own send of it was refused with
        // every queue full (`Shared::settle`).
        let (out, sent) = self.shared.settle(key, result);
        if topic == TopicKind::Votes && sent.is_some() {
            *self.shared.last_vote.lock().unwrap_or_else(|e| e.into_inner()) = sent;
        }
        out
    }

    fn request(&self, peer: &PeerRef, request: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError> {
        let id = PeerId::from_str(&peer.0).map_err(|e| PortError::Invalid(format!("peer {}: {e}", peer.0)))?;
        let bytes = wire::encode_request(request)?;
        let r = self.running()?;
        let ask = waiting_out_backoff(r.handle.request(id, protocol_of(request), bytes));
        let answer = block(&r.rt, timeout, ask)?.map_err(host_error)?;
        wire::decode_answer(request, &answer)
            .map_err(|e| PortError::Invalid(format!("peer {} answered with a malformed record: {e}", peer.0)))
    }

    fn peers(&self) -> Vec<PeerRef> {
        self.shared.connected.lock().unwrap_or_else(|e| e.into_inner()).iter().map(peer_ref).collect()
    }

    fn next_event(&self, max_wait: Duration) -> Option<NetEvent> {
        let rt = self.rt.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
        let mut events = self.events.lock().unwrap_or_else(|e| e.into_inner());
        let rx = events.as_mut()?;
        if let Ok(ev) = rx.try_recv() {
            return Some(ev);
        }
        block(&rt, max_wait, rx.recv()).ok().flatten()
    }

    fn status(&self) -> NetStatus {
        // Tor's fields: the connect machine's view, the only writer.
        let v = self.shared.connect().map(|h| h.view()).unwrap_or_default();
        let mut warnings = self.shared.warnings.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if self.two {
            for w in self.onion_shared.warnings.lock().unwrap_or_else(|e| e.into_inner()).iter() {
                if !warnings.contains(w) {
                    warnings.push(w.clone());
                }
            }
        }
        for w in &v.warnings {
            if !warnings.contains(w) {
                warnings.push(w.clone());
            }
        }
        let peers = self.shared.connected.lock().unwrap_or_else(|e| e.into_inner()).len() as u32;
        let onion = self.shared.onion.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.shared.turns.save(unix_now());
        let (turns_shown, turns_shown_last_unix) = self.shared.turns.view();
        let mut s = NetStatus {
            peers,
            tor_state: v.state.as_str().into(),
            tor_progress: v.progress,
            warnings,
            onion,
            bootstrap_service: self.params.config.bootstrap_service,
            // In force, not as configured: off at a Bootstrap, off Tor, and
            // until the hosts launch with it.
            hide_block_turns: self.shared.pads_blocks.load(std::sync::atomic::Ordering::Relaxed),
            turns_shown,
            turns_shown_last_unix,
            tor_since_unix: v.since_unix,
            tor_percent: v.percent,
            tor_reason: v.reason,
            tor_detail: v.detail,
            tor_attempts: v.attempts,
            tor_via: v.via,
            tor_network_state: v.network_state,
            tor_next_try_unix: v.next_try_unix,
            without_tor_here: v.without_tor_here,
            tor_lost_since_unix: v.lost_since_unix,
            tor_relays_fallback: v.relays_fallback,
            tor_proxy_url: v.proxy,
            tor_proxy_answers: v.proxy_answers,
            ..NetStatus::default()
        };
        if let Ok(r) = self.running() {
            s.peer_id = Some(r.handle.local_peer_id().to_base58());
            let mesh = block(&r.rt, STATUS_WAIT, votes_peers(&r.handle)).ok().and_then(Result::ok);
            s.mesh_peers = mesh.map_or(0, |m| m as u32);
            // What each peer named itself in identify: the release from
            // 0.1.0-rc.9 on (`p2p::protocols::agent_version`).
            let agents = block(&r.rt, STATUS_WAIT, r.handle.peer_agents()).ok().and_then(Result::ok);
            s.peer_agents = node_api::status::count_peer_agents(agents.unwrap_or_default().into_iter().map(|(_, a)| a));
            // The host adds only what it may announce: an onion address at
            // home, public or named addresses in a rack.
            let ext = block(&r.rt, STATUS_WAIT, r.handle.external_addrs()).ok().and_then(Result::ok);
            s.announced = ext.unwrap_or_default().iter().map(ToString::to_string).collect();
            s.gossip = gossip_view(&r.handle.gossip_health().borrow());
            s.closes = close_view(&r.handle.connection_closes().borrow());
        }
        s.peer_records = self.exchange().map_or(0, |ex| ex.held() as u32);
        s.alone = self.alone().map(|(since_unix, cause)| alone_view(since_unix, cause));
        s.onion_trouble = self.onion_trouble();
        if self.two {
            // The onion host: its service, its peers and what it announces.
            s.onion = self.onion_shared.onion.lock().unwrap_or_else(|e| e.into_inner()).clone();
            s.onion_host_peers = self.onion_shared.connected.lock().unwrap_or_else(|e| e.into_inner()).len() as u32;
            let onion = self.onion_running.read().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some(r) = onion {
                let id = r.handle.local_peer_id();
                s.onion_host_peer_id = Some(id.to_base58());
                // Each with the onion host's peer ID: `peer_id` above is the
                // session host's, which isn't at this address.
                let ext = block(&r.rt, STATUS_WAIT, r.handle.external_addrs()).ok().and_then(Result::ok);
                s.announced.extend(with_peer_id(ext.unwrap_or_default(), id));
                s.gossip.add(&gossip_view(&r.handle.gossip_health().borrow()));
                s.closes.add(&close_view(&r.handle.connection_closes().borrow()));
            }
        }
        s
    }

    fn peer_addresses(&self, peer: &PeerRef) -> Vec<String> {
        let (Ok(id), Ok(r)) = (PeerId::from_str(&peer.0), self.running()) else { return Vec::new() };
        let addrs = block(&r.rt, STATUS_WAIT, r.handle.peer_addrs(id)).ok().and_then(Result::ok);
        addrs.unwrap_or_default().iter().map(ToString::to_string).collect()
    }

    fn peer_releases(&self) -> Vec<(PeerRef, String)> {
        // The session host's, as `peers` and `status().peer_agents` are.
        let Ok(r) = self.running() else { return Vec::new() };
        let agents = block(&r.rt, STATUS_WAIT, r.handle.peer_agents()).ok().and_then(Result::ok);
        agents.unwrap_or_default().iter().map(|(id, agent)| (peer_ref(id), release_of_agent(agent))).collect()
    }

    fn without_tor_here(&self) -> Option<bool> {
        self.shared.here().filter(|_| hosts::plan(&self.params) == HostPlan::HomeTor).map(|h| h.is_on())
    }

    fn tor_stuck(&self) -> bool {
        let Some(h) = self.shared.connect() else { return false };
        tor_stuck_in(hosts::plan(&self.params), &h.view(), self.params.config.tor)
    }

    fn alone_cause(&self) -> Option<node_api::ports::AloneCause> {
        use node_api::ports::AloneCause as A;
        match self.alone()?.1 {
            plan::Cause::TorNotReady => Some(A::TorNotReady),
            plan::Cause::Asleep { minutes } => Some(A::Asleep { minutes }),
            plan::Cause::NotFound => Some(A::NotFound),
            plan::Cause::Refused => Some(A::Refused),
            plan::Cause::OtherNetwork => Some(A::OtherNetwork),
            plan::Cause::Timeout => Some(A::Timeout),
            plan::Cause::OnionsOnly => Some(A::OnionsOnly),
            plan::Cause::Unknown => None,
        }
    }

    fn tor_speed_start(&self, hooks: node_api::ports::TorSpeedHooks) -> Result<(), &'static str> {
        // The node's own Tor client, and only while this run has one and
        // the host goes through it: the test never starts Tor.
        let tor = self.params.tor.clone().filter(|_| self.params.config.tor).ok_or(node_api::torspeed::NO_TOR)?;
        if !tor.is_ready() || tor.is_dormant() {
            return Err(node_api::torspeed::TOR_NOT_READY);
        }
        let rt = self.rt.lock().unwrap_or_else(|e| e.into_inner()).clone().ok_or(node_api::torspeed::TOR_NOT_READY)?;
        // Tor serves the test while it is ready, awake and the same client:
        // a restart or a new proxy ends it, and a holder's "without Tor"
        // ends it before it touches the sleeping client (a use wakes it).
        let generation = tor.restarts();
        let (watched, slept, measured) = (tor.clone(), tor.clone(), tor.clone());
        let settings = tor.settings();
        let (ways, passes) =
            speed_ways(&settings, crate::bridges::built_in(), p2p::tor::lyrebird::beside_this_program());
        let parts = crate::torspeed::RunParts {
            hooks,
            tor_ok: Arc::new(move || watched.is_ready() && !watched.is_dormant() && watched.restarts() == generation),
            state_dir: settings.state_dir,
            // Asleep by the holder's choice meanwhile: Arti asleep again, in
            // case the test's last use woke it.
            on_end: Box::new(move || slept.resleep_if_dormant()),
            ways,
        };
        let measure: crate::torspeed::Measure = Box::new(move |progress, go_on| {
            Box::pin(async move { p2p::tor::speed::run(&measured, &passes, &progress, &go_on).await })
        });
        self.speed.start(&rt, parts, measure)
    }

    fn tor_speed_cancel(&self) {
        self.speed.cancel();
    }

    fn tor_speed(&self) -> node_api::torspeed::TorSpeedView {
        self.speed.view()
    }

    fn connect_without_tor(&self, without_tor: bool) -> Result<(), PortError> {
        // The connect machine decides, and answers once the host is rebuilt.
        match self.shared.connect() {
            Some(h) => h.choose(without_tor).map_err(PortError::Refused),
            None => Err(PortError::Refused(if self.params.config.tor {
                crate::sm::connect::NOT_HERE.into()
            } else {
                crate::sm::connect::TOR_OFF.into()
            })),
        }
    }

    fn set_tor_proxy(&self, proxy: Option<String>) -> Result<bool, PortError> {
        // The connect machine puts it in place; no machine, no Tor in this
        // run: the saved file has it for the next start.
        match self.shared.connect() {
            Some(h) => match h.set_proxy(proxy) {
                Ok(()) => Ok(true),
                Err(e) if e == crate::sm::connect::NEXT_START => Ok(false),
                // Under way: it goes on, and the saved file has it.
                Err(e) if e == crate::connect::STILL_GOING => Err(PortError::Unavailable(e)),
                Err(e) => Err(PortError::Refused(e)),
            },
            None => Ok(false),
        }
    }

    fn shutdown(&self) {
        // The machine outlives this network (a chain switch builds another
        // one); its port here goes with the next attach.
        self.shared.connect.lock().unwrap_or_else(|e| e.into_inner()).take();
        // The onion host's machine first, then its host: a start under way
        // can't leave a host running past this.
        if let Some(driver) = self.onion_driver.lock().unwrap_or_else(|e| e.into_inner()).take() {
            driver.abort();
            if let Some(rt) = self.rt.lock().unwrap_or_else(|e| e.into_inner()).clone() {
                let _ = block(&rt, Duration::from_secs(5), async {
                    let _ = driver.await;
                });
            }
        }
        self.onion_launch.lock().unwrap_or_else(|e| e.into_inner()).take();
        let onion = self.onion_running.write().unwrap_or_else(|e| e.into_inner()).take();
        let running = self.running.write().unwrap_or_else(|e| e.into_inner()).take();
        for r in onion.iter().chain(running.iter()) {
            let within = HOST_STOP_WITHIN + HOST_ABORT_WITHIN + Duration::from_secs(1);
            let _ = block(&r.rt, within, stop_task(r.handle.shutdown(), r.ended.clone(), &r.task, HOST_STOP_WITHIN));
            for s in &r.onions {
                s.close();
            }
        }
        drop(running);
        drop(onion);
        // The book saved after its host stopped: the driver may not see its
        // host end before the runtime goes.
        if let Some(book) = self.exchange().and_then(|ex| ex.book().cloned()) {
            book.save();
        }
        // So is the count of turns that showed: its hosts stopped, so it
        // grows no more.
        self.shared.turns.save(unix_now());
        self.onion_shared.connected.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.events.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.shared.connected.lock().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(rt) = self.runtime.lock().unwrap_or_else(|e| e.into_inner()).take() {
            if tokio::runtime::Handle::try_current().is_ok() {
                rt.shutdown_background();
            } else {
                rt.shutdown_timeout(Duration::from_secs(5));
            }
        }
    }
}

impl Drop for P2pNetwork {
    fn drop(&mut self) {
        self.shared.connect.lock().unwrap_or_else(|e| e.into_inner()).take();
        self.running.write().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(driver) = self.onion_driver.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            driver.abort();
        }
        self.onion_running.write().unwrap_or_else(|e| e.into_inner()).take();
        self.launch.get_mut().unwrap_or_else(|e| e.into_inner()).take();
        self.onion_launch.get_mut().unwrap_or_else(|e| e.into_inner()).take();
        // Every task, the host's included, ends with the runtime.
        if let Some(rt) = self.runtime.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            rt.shutdown_background();
        }
    }
}

async fn pump_gossip(
    mut messages: mpsc::Receiver<p2p::GossipMessage>,
    gossip: GossipValidator,
    events: mpsc::Sender<NetEvent>,
    exchange: Option<Arc<Exchange>>,
) {
    while let Some(m) = messages.recv().await {
        // This host accepted it, and gossipsub gives a host each message
        // once, from the first peer that relays it: a useful delivery of
        // that peer's, counted on this host alone.
        if let Some(ex) = &exchange {
            ex.delivered(&m.propagation_source);
        }
        // A release list is the release check's alone: it kept the list
        // when it accepted it.
        if m.topic == Topic::Releases {
            continue;
        }
        // A home's two hosts receive most messages: the node is given each
        // once, from whichever host delivers it first.
        let Some((message, receipt_unix)) = gossip.deliver_once(&m) else { continue };
        let inbound = node_api::ports::Inbound {
            topic: crate::topic_kind(m.topic),
            message,
            from: gossip.from_ref(&m.propagation_source),
            receipt_unix,
            ce: m.data,
        };
        if events.send(NetEvent::Accepted(Box::new(inbound))).await.is_err() {
            break;
        }
    }
}

/// Peers the host found broken, queued for the redial task, at most.
const BROKEN_QUEUE: usize = 64;

/// The host's other events: a peer it found broken goes to the redial
/// task, a ban to the log. Who is connected comes from [`watch_peers`].
async fn pump_peers(
    mut others: mpsc::Receiver<Event>,
    shared: Arc<Shared>,
    broken: mpsc::Sender<(PeerId, Vec<Multiaddr>)>,
    generation: u64,
) {
    while let Some(e) = others.recv().await {
        // A host rebuilt since (B119): this one's last events are not news.
        if shared.generation() != generation {
            return;
        }
        match e {
            Event::PeerBanned { peer, score } => tracing::info!(%peer, score, "peer blocked for its score"),
            // The host closed its connections and said why; the redial task
            // dials it again (its disconnection follows in the table).
            Event::PeerBroken { peer, addrs, .. } => {
                let _ = broken.try_send((peer, addrs));
            }
            _ => {}
        }
    }
}

/// Keeps [`Shared::connected`] equal to the host's table of connections
/// (`p2p::sm::peer_table`): the peers identified on this network. Each
/// change goes to the node as `PeerConnected` or `PeerDisconnected`, in a
/// send that waits for room: the table is a state the host keeps, read
/// here as it is now, so no change is lost when the node falls behind.
async fn watch_peers(
    mut table: tokio::sync::watch::Receiver<p2p::host::PeerView>,
    shared: Arc<Shared>,
    events: Option<mpsc::Sender<NetEvent>>,
    generation: u64,
    exchange: Option<Arc<Exchange>>,
) {
    let mut illegal = 0;
    loop {
        let closed = table.changed().await.is_err();
        let mut told = shared.told.lock().await;
        // A host rebuilt since: the rebuild told the node, under this lock.
        if shared.generation() != generation {
            return;
        }
        if closed {
            // The host ended without a rebuild: nobody is connected.
            shared.connected.lock().unwrap_or_else(|e| e.into_inner()).clear();
            if let Some(ex) = &exchange {
                ex.connected(&std::collections::BTreeMap::new());
            }
            for p in std::mem::take(&mut *told).into_keys() {
                if let Some(events) = &events {
                    let _ = events.send(NetEvent::PeerDisconnected(peer_ref(&p))).await;
                }
            }
            return;
        }
        let view = table.borrow_and_update().clone();
        if view.illegal > illegal {
            // Each new move by name; any beyond those the view keeps,
            // counted.
            let new = usize::try_from(view.illegal - illegal).unwrap_or(usize::MAX);
            let kept = view.recent_illegal.len().min(new);
            if new > kept {
                let more = format!("{} more events it has no row for", new - kept);
                node_api::sm::illegal("peer_table", "the host's table", &more);
            }
            for (from, event) in &view.recent_illegal[view.recent_illegal.len() - kept..] {
                node_api::sm::illegal("peer_table", from, event);
            }
            illegal = view.illegal;
        }
        if let Some(ex) = &exchange {
            ex.connected(&view.up_seq);
        }
        *shared.connected.lock().unwrap_or_else(|e| e.into_inner()) = view.up.clone();
        // A host the node isn't told of (a home's onion host) keeps its
        // table here for the status only, and nothing in `told`: its stop
        // must tell the node of no peer, least of all one the session host
        // still holds.
        let Some(events) = &events else { continue };
        // A peer that left and came back between two reads has a new count:
        // the node is told both.
        let gone: Vec<PeerId> =
            told.iter().filter(|(p, seq)| view.up_seq.get(*p) != Some(*seq)).map(|(p, _)| *p).collect();
        let new: Vec<PeerId> =
            view.up_seq.iter().filter(|(p, seq)| told.get(*p) != Some(*seq)).map(|(p, _)| *p).collect();
        told.clone_from(&view.up_seq);
        for p in gone {
            if events.send(NetEvent::PeerDisconnected(peer_ref(&p))).await.is_err() {
                return;
            }
        }
        for p in new {
            if events.send(NetEvent::PeerConnected(peer_ref(&p))).await.is_err() {
                return;
            }
        }
    }
}

/// Peers with a history request being answered: one each (P53 §8.4's
/// answer budget, the architecture's section 3.5).
type InFlight = Arc<Mutex<HashSet<PeerId>>>;

/// A peer's history slot, freed when the answer is made, or when the
/// node's server panics.
struct HistorySlot<'a>(&'a Mutex<HashSet<PeerId>>, PeerId);

impl Drop for HistorySlot<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.1);
    }
}

/// Who may learn which keys run on this machine (D156's statements,
/// `ObjectQuery::PeerKeys`).
#[derive(Clone)]
enum KeysTo {
    /// Any peer: a rack, whose address is public anyway.
    Anyone,
    /// Only the peers in this node's list: the redial plan's targets that
    /// are not carried from the chain before (the built-in Bootstraps,
    /// `p2p.bootstrap`, peers the holder added). A home's onion address,
    /// kept across restarts by "Help new validators" and found through the
    /// DHT, would otherwise let anyone who reaches it look its account up.
    /// A carried peer may be any peer of the chain before, inbound ones
    /// included, so it isn't told.
    Chosen(Arc<Mutex<Redials>>),
    /// No peer: a home's onion host, which anyone can reach at its onion
    /// address (the peer-to-peer release). Its answer is an empty list.
    Nobody,
}

/// At home, which keys run here goes only to the peers this node chose to
/// dial; a rack, a sentry or a devnet node tells anyone.
fn keys_to(plan: HostPlan, redials: &Arc<Mutex<Redials>>) -> KeysTo {
    match plan {
        HostPlan::HomeTor | HostPlan::HomeViaRelays | HostPlan::HomeWithoutTor => KeysTo::Chosen(redials.clone()),
        HostPlan::Rack | HostPlan::RackBehindSentries | HostPlan::Devnet => KeysTo::Anyone,
    }
}

/// Whether `peer` may learn which keys run here.
fn tells_keys(keys_to: &KeysTo, peer: &PeerId) -> bool {
    match keys_to {
        KeysTo::Anyone => true,
        KeysTo::Nobody => false,
        KeysTo::Chosen(r) => chosen(r, peer),
    }
}

/// Whether this host dialed `peer` by its own choice: one of its redial
/// plan's targets (its bootstrap list, peers the holder added), not one
/// carried from the chain before, which may be any peer of that chain.
fn chosen(redials: &Mutex<Redials>, peer: &PeerId) -> bool {
    redials.lock().unwrap_or_else(|e| e.into_inner()).plan.targets.get(peer).is_some_and(|t| t.carried.is_none())
}

/// Which peers a host dialed: [`chosen`], or its address book's outbound
/// peers and the relay connection kept.
type Dialed = Arc<dyn Fn(&PeerId) -> bool + Send + Sync>;

/// The peers the holder added (`p2p.bootstrap`), at their addresses.
fn holder_peers(params: &NetParams) -> Vec<(PeerId, String)> {
    params
        .config
        .config
        .p2p
        .bootstrap
        .iter()
        .filter_map(|e| hosts::parse_bootstrap(e).ok())
        .map(|b| (b.peer, b.addr.to_string()))
        .collect()
}

/// The release's relays of a bootstrap list, each with its addresses: the
/// list's peers but the holder's.
fn relay_addrs(bootstrap: &[Multiaddr], holder: &[(PeerId, String)]) -> BTreeMap<PeerId, Vec<Multiaddr>> {
    let mut out: BTreeMap<PeerId, Vec<Multiaddr>> = BTreeMap::new();
    for a in bootstrap {
        if let Some(p) = p2p::peer_of(a).filter(|p| !holder.iter().any(|h| h.0 == *p)) {
            out.entry(p).or_default().push(a.clone());
        }
    }
    out
}

/// What puts a release relay into the redial plan of `generation`, at its
/// addresses in `relays`, and what takes one out: an older host's plan is
/// left alone.
fn relay_fns(
    redialer: &Arc<Mutex<Redials>>,
    generation: u64,
    relays: &BTreeMap<PeerId, Vec<Multiaddr>>,
) -> (crate::book::RelayFn, crate::book::RelayFn) {
    let (r, addrs) = (redialer.clone(), relays.clone());
    let add: crate::book::RelayFn = Arc::new(move |p: PeerId| {
        let mut r = r.lock().unwrap_or_else(|e| e.into_inner());
        if r.generation == generation {
            for a in addrs.get(&p).into_iter().flatten().filter(|a| r.kept(a)).cloned().collect::<Vec<_>>() {
                r.apply(plan::Event::Add { addr: a });
            }
        }
    });
    let r = redialer.clone();
    let release: crate::book::RelayFn = Arc::new(move |p: PeerId| {
        let mut r = r.lock().unwrap_or_else(|e| e.into_inner());
        if r.generation == generation {
            r.apply(plan::Event::Remove { peer: p });
        }
    });
    (add, release)
}

/// Whether Arti is ready (always without Tor).
fn tor_ready(tor: Option<p2p::tor::Tor>) -> Arc<dyn Fn() -> bool + Send + Sync> {
    Arc::new(move || tor.as_ref().is_none_or(p2p::tor::Tor::is_ready))
}

/// `status.tor.onion_trouble` from what the node knows, all in Unix
/// seconds: `alone_since`, the spell with no peer; `window_since`, the onion
/// window's start while it is open; `restarts`, the Tor clients that took
/// over in this spell, oldest first; `next`, the connect machine's next
/// restart, not before (its record lasts a day, across spells); `now`.
/// Present while the window is open, or after a restart in this spell; the
/// count and the last restart are this spell's alone, and the next only
/// while it is still ahead.
fn onion_trouble_of(
    alone_since: u64,
    window_since: Option<u64>,
    restarts: &[u64],
    next: Option<u64>,
    restarts_tor: bool,
    now: u64,
) -> Option<node_api::status::OnionTrouble> {
    if window_since.is_none() && restarts.is_empty() {
        return None;
    }
    Some(node_api::status::OnionTrouble {
        since_unix: window_since.unwrap_or(alone_since),
        restarts: u32::try_from(restarts.len()).unwrap_or(u32::MAX),
        restarts_tor,
        last_restart_unix: restarts.last().copied(),
        next_offer_unix: next.filter(|&n| n > now),
    })
}

/// The Tor clients that took over during the spell with no peer: the
/// spell (the redial plan's `alone_since`), the Tor generation last seen
/// (`Tor::restarts`, which counts only the restarts that replaced the
/// client), and when (plan ms) each change was seen. Any new client counts,
/// whatever asked for it: the ladder's restart on the peers' suspicion,
/// `Tor::replace` on a move to bridges, or an own onion service's watcher.
/// Each is a new Tor connection, so "it restarted its Tor connection" stays
/// true.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SpellRestarts {
    since: Option<u64>,
    generation: u64,
    at: Vec<u64>,
}

impl SpellRestarts {
    /// A tick's look: a new spell starts the count, a new generation in
    /// the same spell is a restart at `now`, and a peer ends it.
    fn note(&mut self, alone_since: Option<u64>, generation: u64, now: u64) {
        match alone_since {
            None => *self = Self::default(),
            Some(since) if self.since != Some(since) => *self = Self { since: Some(since), generation, at: Vec::new() },
            Some(_) => {
                if generation != self.generation {
                    self.generation = generation;
                    self.at.push(now);
                }
            }
        }
    }

    /// The restarts of the spell that began at `alone_since`.
    fn restarts_in(&self, alone_since: Option<u64>) -> &[u64] {
        if alone_since.is_some() && self.since == alone_since {
            &self.at
        } else {
            &[]
        }
    }
}

/// Whether a step's Tor restart offer was the onion arm's: its window
/// `after` the step holds more offers than the same window did `before`
/// (one opened in the step counts from none). The arm fires only with its
/// window open and counts each offer there; the timeout arm leaves the
/// window as it was, and the two never offer in one step (each waits on
/// the other's `suspect_at`).
fn onion_offered(before: Option<&plan::OnionWindow>, after: Option<&plan::OnionWindow>) -> bool {
    let Some(a) = after else { return false };
    let was = before.filter(|b| b.start == a.start).map_or(0, |b| b.offers);
    a.offers > was
}

/// The redial task's line for a Tor restart it asks for: what the dials
/// met, by the arm that asked.
fn suspect_words(onion: bool, alone_ms: u64) -> String {
    let minutes = alone_ms / 60_000;
    if onion {
        format!(
            "no peer for {minutes} minutes: Tor carries traffic, but every validator's onion address fails \
             through it; asking for a Tor restart"
        )
    } else {
        format!("every dial through Tor has failed for {minutes} minutes while Tor says it is connected")
    }
}

/// Whether a host's redial plan leaves Tor restarts to others, so its
/// onion arm never offers one: a home's onion host always (only the
/// session host's offers reach the connect machine's ladder), and a host
/// whose onion service's watcher owns Tor restarts (a Bootstrap's, a
/// rack's).
fn redial_own_onion(role: Role, has_onions: bool, watcher_owns: bool) -> bool {
    role == Role::Onion || (has_onions && watcher_owns)
}

/// `status.net.alone` from the redial plan's cause.
fn alone_view(since_unix: u64, cause: plan::Cause) -> node_api::status::Alone {
    let (code, asleep_minutes) = match cause {
        plan::Cause::TorNotReady => ("TOR_NOT_READY", None),
        plan::Cause::Asleep { minutes } => ("ASLEEP", Some(minutes)),
        plan::Cause::NotFound => ("NOT_FOUND", None),
        plan::Cause::Refused => ("REFUSED", None),
        plan::Cause::OtherNetwork => ("OTHER_NETWORK", None),
        plan::Cause::Timeout => ("TIMEOUT", None),
        plan::Cause::OnionsOnly => ("ONIONS_ONLY", None),
        plan::Cause::Unknown => ("UNKNOWN", None),
    };
    node_api::status::Alone { since_unix, cause: code.into(), asleep_minutes }
}

/// Whether Tor carries: ready, and proven since its way began (always
/// without Tor).
fn tor_carries(tor: Option<p2p::tor::Tor>) -> Arc<dyn Fn() -> bool + Send + Sync> {
    Arc::new(move || tor.as_ref().is_none_or(|t| t.is_ready() && t.carry_given(true) == p2p::tor::carry::Carrying::Yes))
}

/// What a host that takes part in peer exchange answers `/peers` from.
#[derive(Clone)]
struct PeersServer {
    ex: Arc<Exchange>,
    dialed: Dialed,
    clock: Arc<dyn Clock>,
}

/// The answer to a `/peers` request from `peer`, and what it took from the
/// limits: `None` for a refusal. A host that takes no part in peer
/// exchange (a home's session host) refuses every one.
fn peers_answer(server: Option<&PeersServer>, peer: PeerId, request: &[u8]) -> (Vec<u8>, Option<exchange::Charge>) {
    match server {
        Some(s) => s.ex.answer_charged(peer, request, &*s.dialed, s.clock.now()),
        None => (crate::records::encode_answer(&crate::records::Answer::Refused).unwrap_or_default(), None),
    }
}

/// The lower-ranked budget of a host plan: a home's for a home, which
/// assumes a slow Tor uplink; a rack's otherwise.
fn low_budget(plan: HostPlan) -> Budget {
    match plan {
        HostPlan::HomeTor | HostPlan::HomeViaRelays | HostPlan::HomeWithoutTor => Budget::home(),
        HostPlan::Rack | HostPlan::RackBehindSentries | HostPlan::Devnet => Budget::rack(),
    }
}

/// A `/peers` answer's way out: the request it answers, on its host.
struct PeersReply {
    handle: HostHandle,
    responder: p2p::SyncResponder,
}

impl Reply for PeersReply {
    fn is_open(&self) -> bool {
        self.responder.is_open()
    }

    fn send(self, bytes: Vec<u8>) -> futures::future::BoxFuture<'static, ()> {
        Box::pin(async move {
            match self.handle.respond_written(self.responder, bytes).await {
                Ok(written) => written.await,
                Err(e) => tracing::debug!("peer records answer not sent: {e}"),
            }
        })
    }
}

async fn pump_sync(
    mut requests: mpsc::Receiver<p2p::SyncRequest>,
    sync: Arc<dyn SyncServer>,
    handle: HostHandle,
    keys_to: KeysTo,
    peers: Option<PeersServer>,
    below: Arc<AnswerSender>,
) {
    let workers = Arc::new(tokio::sync::Semaphore::new(SYNC_WORKERS));
    let history: InFlight = Arc::default();
    while let Some(req) = requests.recv().await {
        // `/peers` is answered here, from this host's own state: the node
        // never sees it. An answer goes out below the host's daily votes; a
        // refusal at once, as it is a few bytes, and held it would show the
        // hold to anyone who asks.
        if req.protocol == p2p::SyncProtocol::Peers {
            let p2p::SyncRequest { peer, request, responder, .. } = req;
            let (bytes, charge) = peers_answer(peers.as_ref(), peer, &request);
            let handle = handle.clone();
            let Some(charge) = charge else {
                tokio::spawn(async move {
                    if let Err(e) = handle.respond(responder, bytes).await {
                        tracing::debug!(%peer, "peer records refusal not sent: {e}");
                    }
                });
                continue;
            };
            let reply = PeersReply { handle, responder };
            let (below, ex) = (below.clone(), peers.as_ref().map(|s| s.ex.clone()));
            tokio::spawn(async move {
                let sent = below.send(peer, bytes, reply).await;
                if sent != Sent::Written {
                    // Dropped: it costs the asker no turn.
                    if let Some(ex) = ex {
                        ex.refund(charge);
                    }
                    tracing::debug!(%peer, "peer records answer dropped ({sent:?})");
                }
            });
            continue;
        }
        let Ok(permit) = workers.clone().acquire_owned().await else { break };
        // A request that waited for a worker until its answer can no longer
        // be written before the asker's timeout is refused now (dropped), not
        // served to a stream given up: no answer here waits past it.
        if too_late(req.responder.is_open(), req.responder.age()) {
            tracing::debug!(peer = %req.peer, protocol = %req.protocol, "sync request refused: waited too long for a worker");
            continue;
        }
        let (sync, handle, history, keys_to) = (sync.clone(), handle.clone(), history.clone(), keys_to.clone());
        tokio::spawn(async move {
            let p2p::SyncRequest { peer, protocol, request, responder } = req;
            let answer = tokio::task::spawn_blocking(move || {
                serve_as(sync.as_ref(), &history, peer, protocol, &request, &keys_to)
            })
            .await;
            drop(permit);
            match answer {
                Ok(bytes) => {
                    if let Err(e) = handle.respond(responder, bytes).await {
                        tracing::debug!(%peer, %protocol, "sync answer not sent: {e}");
                    }
                }
                // The node's server panicked: dropping the responder
                // refuses the request.
                Err(e) => tracing::warn!(%peer, %protocol, "sync server failed: {e}"),
            }
        });
    }
}

/// Whether a request a worker reaches at `age` is better refused: its asker
/// gone, or too old for its answer to be written before the asker's
/// timeout (p2p's request timeout less its I/O base time, the margin, less
/// the write's least deadline).
fn too_late(open: bool, age: Duration) -> bool {
    let limit = p2p::provisional::REQUEST_TIMEOUT
        .saturating_sub(p2p::provisional::SYNC_IO_BASE_TIME)
        .saturating_sub(p2p::codec::io_deadline(0));
    !open || age > limit
}

/// The encoded answer to one inbound request, as a rack gives it.
#[cfg(test)]
fn serve(
    sync: &dyn SyncServer,
    history: &Mutex<HashSet<PeerId>>,
    peer: PeerId,
    protocol: p2p::SyncProtocol,
    bytes: &[u8],
) -> Vec<u8> {
    serve_as(sync, history, peer, protocol, bytes, &KeysTo::Anyone)
}

/// The encoded answer to one inbound request. A peer that may not learn
/// which keys run here ([`tells_keys`]) asking for them gets an empty list:
/// the answer of a machine with no keys.
fn serve_as(
    sync: &dyn SyncServer,
    history: &Mutex<HashSet<PeerId>>,
    peer: PeerId,
    protocol: p2p::SyncProtocol,
    bytes: &[u8],
    keys_to: &KeysTo,
) -> Vec<u8> {
    let refuse = |r: RefusedReason| wire::encode_answer(&SyncAnswer::Refused(r)).expect("a refusal encodes");
    let Ok(req) = wire::decode_request(bytes) else { return refuse(RefusedReason::Invalid) };
    if protocol_of(&req) != protocol {
        return refuse(RefusedReason::Invalid);
    }
    if req == SyncRequest::Objects(node_api::sync::ObjectQuery::PeerKeys) && !tells_keys(keys_to, &peer) {
        return wire::encode_answer_to(&req, &SyncAnswer::Objects(vec![]))
            .unwrap_or_else(|_| refuse(RefusedReason::Invalid));
    }
    let slot = if protocol == p2p::SyncProtocol::History {
        if !history.lock().unwrap_or_else(|e| e.into_inner()).insert(peer) {
            return refuse(RefusedReason::Busy);
        }
        Some(HistorySlot(history, peer))
    } else {
        None
    };
    let answer = sync.answer(&peer_ref(&peer), &req);
    drop(slot);
    if !wire::answers(&req, &answer) {
        tracing::warn!(%protocol, "the node answered a sync request with another kind of answer");
        return refuse(RefusedReason::Invalid);
    }
    let answer = wire::fit_answer(&req, answer);
    wire::encode_answer_to(&req, &answer).unwrap_or_else(|e| {
        tracing::warn!(%protocol, "the node's sync answer does not encode: {e}");
        refuse(RefusedReason::Invalid)
    })
}

/// The redial plan ([`crate::sm::redial`]) with its settings and clock,
/// shared by the redial task and [`P2pNetwork::dial`] and
/// [`P2pNetwork::carry`].
struct Redials {
    plan: Plan,
    cfg: plan::Cfg,
    epoch: Instant,
    /// The host generation the plan belongs to: an older host's task stops.
    generation: u64,
    /// Peers added while the node runs ([`P2pNetwork::dial`]), kept
    /// through a rebuild of the host.
    added: Vec<Multiaddr>,
    /// Peers taken out of the list while the node runs
    /// ([`P2pNetwork::forget`]), never dialed again, after a rebuild too.
    removed: BTreeSet<PeerId>,
    /// Addresses taken out of the list while the node runs
    /// ([`P2pNetwork::forget_addr`]), not dialed again, after a rebuild too.
    dropped: Vec<Multiaddr>,
    /// The peers of the chain before ([`P2pNetwork::carry`]), carried
    /// through a rebuild too.
    carried: Vec<Multiaddr>,
    /// This spell's Tor restarts, for `status.tor.onion_trouble`.
    spell: SpellRestarts,
    /// Whether the last step's Tor restart offer was the onion arm's, for
    /// its log line ([`onion_offered`]; outside the model, like `spell`).
    onion_offer: bool,
}

impl Redials {
    /// Whether `addr` may be dialed: neither its peer nor the address
    /// itself was taken out of the list.
    fn kept(&self, addr: &Multiaddr) -> bool {
        p2p::peer_of(addr).is_none_or(|p| !self.removed.contains(&p)) && !self.dropped.contains(addr)
    }

    /// `peer` taken out of the list: out of the plan, the runtime
    /// additions and the carried peers, and never dialed again.
    fn forget(&mut self, peer: PeerId) {
        self.apply(plan::Event::Remove { peer });
        self.added.retain(|a| p2p::peer_of(a) != Some(peer));
        self.carried.retain(|a| p2p::peer_of(a) != Some(peer));
        self.removed.insert(peer);
    }

    /// One address taken out of the list, the same way.
    fn forget_addr(&mut self, addr: &Multiaddr) {
        self.apply(plan::Event::DropAddr { addr: addr.clone() });
        self.added.retain(|a| a != addr);
        self.carried.retain(|a| a != addr);
        if !self.dropped.contains(addr) {
            self.dropped.push(addr.clone());
        }
    }

    /// The plan for a host of generation `generation`, built anew: the
    /// bootstrap list, the runtime additions and the carried peers, all
    /// but what the holder took out.
    fn reset(&mut self, through_tor: bool, own_onion: bool, generation: u64, bootstrap: &[Multiaddr]) {
        let added = std::mem::take(&mut self.added);
        let removed = std::mem::take(&mut self.removed);
        let dropped = std::mem::take(&mut self.dropped);
        let mut carried = std::mem::take(&mut self.carried);
        *self = Redials::new(through_tor, own_onion);
        self.generation = generation;
        self.removed = removed;
        self.dropped = dropped;
        carried.retain(|a| self.kept(a));
        let adds: Vec<Multiaddr> = bootstrap.iter().chain(added.iter()).filter(|a| self.kept(a)).cloned().collect();
        for a in adds {
            self.apply(plan::Event::Add { addr: a });
        }
        for a in &carried {
            self.apply(plan::Event::Carry { addr: a.clone() });
        }
        self.added = added;
        self.carried = carried;
    }

    fn new(through_tor: bool, own_onion: bool) -> Self {
        let seed =
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        Self {
            plan: Plan::default(),
            cfg: plan::Cfg::new(through_tor, own_onion, seed),
            epoch: Instant::now(),
            generation: 0,
            added: Vec::new(),
            removed: BTreeSet::new(),
            dropped: Vec::new(),
            carried: Vec::new(),
            spell: SpellRestarts::default(),
            onion_offer: false,
        }
    }

    /// Milliseconds since the plan began.
    fn now(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    /// One step; the effects to perform. Logged as a transition when the
    /// transition log is on.
    fn apply(&mut self, event: plan::Event) -> Vec<plan::Effect> {
        let now = self.now();
        let tor_gen = match &event {
            plan::Event::Tick { tor_generation, .. } => Some(*tor_generation),
            _ => None,
        };
        let window = self.plan.onion_window.clone();
        let logged = tracing::enabled!(target: node_api::sm::TARGET, tracing::Level::DEBUG)
            .then(|| (self.plan.clone(), event.clone()));
        let (next, effects) = plan::step(&self.cfg, std::mem::take(&mut self.plan), event, now);
        if let Some((before, event)) = &logged {
            node_api::sm::transition("redial", plan::VERSION, now, before, event, &next, &effects);
        }
        self.plan = next;
        self.onion_offer = onion_offered(window.as_ref(), self.plan.onion_window.as_ref());
        if let Some(g) = tor_gen {
            self.spell.note(self.plan.alone_since, g, now);
        }
        effects
    }
}

/// Addresses of the chain before kept for a rebuild, at most.
const CARRIED_KEPT: usize = 64;

/// How often the addresses a disconnected bootstrap node announced are
/// read again from the host (Kademlia's).
const LEARN_EVERY: Duration = Duration::from_secs(60);

/// The gap (ms) in a wait of a second for the redial tick that says the
/// computer slept: a minute more, on the monotonic clock (which some systems
/// stop while asleep) or the wall clock (which a step can move too; nothing
/// is closed on the gap alone, see [`check_peers`]).
fn wake_gap(mono: Duration, wall: Option<Duration>) -> Option<u64> {
    let gap = mono.max(wall.unwrap_or_default()).saturating_sub(Duration::from_secs(1));
    (gap >= Duration::from_secs(60)).then_some(gap.as_millis() as u64)
}

/// How long a peer has to answer the check after a long sleep.
const WAKE_CHECK_WITHIN: Duration = Duration::from_secs(30);

/// After a long sleep: asks each of `peers` for a small answer (its key
/// statements) and closes those that don't answer within `within`, whose
/// circuits died while the computer slept. A peer that answers stays, so a
/// step of the wall clock, which reads as a sleep, drops no one.
async fn check_peers(handle: HostHandle, peers: Vec<PeerId>, within: Duration) {
    let request = SyncRequest::Objects(node_api::sync::ObjectQuery::PeerKeys);
    let (Ok(bytes), protocol) = (wire::encode_request(&request), protocol_of(&request)) else { return };
    let checks = peers.into_iter().map(|peer| {
        let (handle, bytes) = (handle.clone(), bytes.clone());
        async move {
            // Silence for `within` is the dead circuit this looks for. An
            // error is an answer: a live peer refused or reset the stream
            // (its answer budget full, a protocol it lacks), or the
            // connection closed and is gone already.
            let answered = tokio::time::timeout(within, handle.request(peer, protocol, bytes)).await.is_ok();
            if !answered {
                tracing::info!(%peer, "after the sleep this peer did not answer; closing its connection and dialing it again");
                let _ = handle.disconnect(peer).await;
            }
        }
    });
    futures::future::join_all(checks).await;
}

/// [`Network::tor_stuck`] from the connect machine's view `v`: `tor_use`
/// on Tor's own state (the fields it looks at), and only where Tor is how
/// this node reaches its peers. The screens read the same rule with the
/// peers counted (`tor_use_with_peers`), which agrees while no peer is
/// connected. A rack with an onion
/// service shows Tor's state too, but its peers come over clearnet.
fn tor_stuck_in(plan: HostPlan, v: &crate::sm::view::View, enabled: bool) -> bool {
    if plan != HostPlan::HomeTor {
        return false;
    }
    let t = node_api::status::TorView {
        enabled,
        state: v.state.as_str().into(),
        attempts: v.attempts.clone(),
        network_state: v.network_state.clone(),
        without_tor_here: v.without_tor_here,
        lost_since_unix: v.lost_since_unix,
        relays_fallback: v.relays_fallback,
        ..Default::default()
    };
    node_api::display::tor_use(&t, "home").stuck()
}

/// The redial task's measure of a wake from sleep ([`wake_gap`]): the time
/// between two ticks, less the time the task spent on its own work, on the
/// monotonic clock. A sleep while it waits shows on either clock; one while
/// it waits on the host shows on the wall clock where the monotonic clock
/// stops while asleep (macOS); a task that was slow, and no sleep, is no
/// wake.
struct WakeClock {
    last: (Instant, std::time::SystemTime),
    busy: Duration,
    busy_since: Option<Instant>,
}

impl WakeClock {
    fn new(now: Instant, wall: std::time::SystemTime) -> Self {
        Self { last: (now, wall), busy: Duration::ZERO, busy_since: None }
    }

    /// The task starts its own work.
    fn busy(&mut self, now: Instant) {
        self.busy_since.get_or_insert(now);
    }

    /// The task waits again.
    fn idle(&mut self, now: Instant) {
        if let Some(t) = self.busy_since.take() {
            self.busy += now.saturating_duration_since(t);
        }
    }

    /// A tick at `now`: the wake's gap in ms, if it was one.
    fn tick(&mut self, now: Instant, wall: std::time::SystemTime) -> Option<u64> {
        self.idle(now);
        let busy = std::mem::take(&mut self.busy);
        let mono = now.saturating_duration_since(self.last.0).saturating_sub(busy);
        let waited = wall.duration_since(self.last.1).ok().map(|w| w.saturating_sub(busy));
        self.last = (now, wall);
        wake_gap(mono, waited)
    }
}

/// Drives the redial plan ([`crate::sm::redial`]): a tick every second
/// with the connected peers and Tor's state, the host's broken peers, each
/// dial's result, the addresses the peers announced, and a wake from sleep
/// (the clock jumped between two ticks). It performs what the plan says.
/// Ends with its host.
async fn redial(
    handle: HostHandle,
    redials: Arc<Mutex<Redials>>,
    shared: Arc<Shared>,
    mut broken: mpsc::Receiver<(PeerId, Vec<Multiaddr>)>,
    tor: Option<p2p::tor::Tor>,
    generation: u64,
) {
    let (results_tx, mut results) = mpsc::channel::<(PeerId, u64, Option<p2p::sm::peer_table::Outcome>)>(64);
    let mut learned: HashMap<PeerId, Instant> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // `None` stands for the tick's look at the host, made when its turn
    // comes: after a wake's effects (closing every connection) have run.
    let mut queue: std::collections::VecDeque<Option<plan::Event>> = std::collections::VecDeque::new();
    let mut clock = WakeClock::new(Instant::now(), std::time::SystemTime::now());
    loop {
        if queue.is_empty() {
            clock.idle(Instant::now());
            tokio::select! {
                _ = tick.tick() => {
                    // A turn that showed is kept (Hide which blocks are mine).
                    shared.turns.save(unix_now());
                    // A wake from sleep: the clock moved much more than a
                    // tick, less this task's own work.
                    if let Some(gap) = clock.tick(Instant::now(), std::time::SystemTime::now()) {
                        queue.push_back(Some(plan::Event::Wake { gap }));
                    }
                    clock.busy(Instant::now());
                    let up = handle.peers().borrow().up.clone();
                    // The addresses each disconnected one announced, now and
                    // then: a sentry's IP address beside its onion address.
                    let peers: Vec<PeerId> = redials.lock().unwrap_or_else(|e| e.into_inner()).plan.targets.keys().copied().collect();
                    for peer in peers {
                        if up.contains(&peer) || learned.get(&peer).is_some_and(|t| t.elapsed() < LEARN_EVERY) {
                            continue;
                        }
                        learned.insert(peer, Instant::now());
                        match handle.routing_addrs(peer).await {
                            Ok(addrs) => queue.push_back(Some(plan::Event::Learn { peer, addrs })),
                            Err(HostError::Stopped) => return,
                            Err(_) => {}
                        }
                    }
                    queue.push_back(None);
                }
                Some((peer, addrs)) = broken.recv() => {
                    clock.busy(Instant::now());
                    queue.push_back(Some(plan::Event::Broken { peer, addrs }));
                }
                Some((peer, dial, outcome)) = results.recv() => {
                    clock.busy(Instant::now());
                    queue.push_back(Some(plan::Event::Result { peer, dial, outcome }));
                }
            }
        }
        let Some(next) = queue.pop_front() else { continue };
        // Who is connected, from the host's table itself, read now.
        let event = next.unwrap_or_else(|| plan::Event::Tick {
            up: handle.peers().borrow().up.clone(),
            // Arti's own readiness: a dial that connects proves the way
            // (the carry check counts it), so dials go while it is unproven.
            tor_ready: tor.as_ref().is_none_or(p2p::tor::Tor::is_ready),
            // Proven: something went through this way lately, as
            // `tor_carries` says. Only then can failing onion addresses
            // offer a Tor restart.
            proven: tor.as_ref().is_none_or(|t| t.is_ready() && t.carry_given(true) == p2p::tor::carry::Carrying::Yes),
            tor_generation: tor.as_ref().map_or(0, p2p::tor::Tor::restarts),
        });
        let (effects, onion_offer) = {
            let mut r = redials.lock().unwrap_or_else(|e| e.into_inner());
            // A host rebuilt since: its own task drives the plan now.
            if r.generation != generation || shared.generation() != generation {
                return;
            }
            let fx = r.apply(event);
            (fx, r.onion_offer)
        };
        for effect in effects {
            match effect {
                plan::Effect::Dial { peer, addr, dial } => match handle.dial_tracked(peer, vec![addr.clone()]).await {
                    Ok(Some(rx)) => {
                        tracing::debug!(%peer, %addr, "dialing a bootstrap node again");
                        let tx = results_tx.clone();
                        tokio::spawn(async move {
                            // The host gone before the dial ended: as failed.
                            let outcome = rx
                                .await
                                .unwrap_or(p2p::sm::peer_table::Outcome::Failed(p2p::sm::peer_table::FailKind::Other));
                            let _ = tx.send((peer, dial, Some(outcome))).await;
                        });
                    }
                    Ok(None) => queue.push_back(Some(plan::Event::Result { peer, dial, outcome: None })),
                    Err(HostError::Stopped) => return,
                    Err(e) => {
                        tracing::debug!(%peer, "bootstrap redial: {e}");
                        let outcome = Some(p2p::sm::peer_table::Outcome::Failed(p2p::sm::peer_table::FailKind::Other));
                        queue.push_back(Some(plan::Event::Result { peer, dial, outcome }));
                    }
                },
                plan::Effect::CheckAll => {
                    let up: Vec<PeerId> = handle.peers().borrow().up.iter().copied().collect();
                    tokio::spawn(check_peers(handle.clone(), up, WAKE_CHECK_WITHIN));
                }
                plan::Effect::Woke { gap } => {
                    shared.woke_gap.store(gap, Ordering::SeqCst);
                    shared.woke.fetch_add(1, Ordering::SeqCst);
                    if let Some(h) = shared.connect() {
                        h.wake(gap / 1000);
                    }
                }
                plan::Effect::TorSuspect { alone } => {
                    tracing::info!("{}", suspect_words(onion_offer, alone));
                    if let Some(h) = shared.connect() {
                        h.tor_suspect();
                    }
                }
                plan::Effect::Log(line) => tracing::info!("{}", line.words()),
                plan::Effect::Illegal { from, event } => node_api::sm::illegal("redial", &from, &event),
            }
        }
    }
}

/// The Tor speed test's ways ([`node_api::torspeed::WAYS`]) and their
/// passes, for the node's Tor `settings`: its own way first, then
/// Snowflake and one built-in obfs4 bridge, each on a short-lived client of
/// its own in the test's folder. A way the node goes already is not run
/// (`SAME_AS_NODE`), nor one the release has no line for or no lyrebird to
/// run (`NO_LINE`), nor Snowflake through the holder's proxy, which can't
/// carry its UDP (`PROXY`).
fn speed_ways(
    settings: &p2p::tor::TorSettings,
    built_in: &crate::bridges::BuiltIn,
    lyrebird: Option<std::path::PathBuf>,
) -> (Vec<crate::torspeed::WayPlan>, Vec<p2p::tor::speed::Pass>) {
    use node_api::torspeed as ts;
    use p2p::tor::speed::Pass;
    let vanguards = if settings.full_vanguards { ts::VANGUARDS_FULL } else { ts::VANGUARDS_LITE };
    let proxy = settings.outbound_proxy.is_some();
    let goes = |t: &str| settings.bridges.iter().any(|b| b.trim_start().to_ascii_lowercase().starts_with(t));
    let folder = p2p::tor::speed::test_folder(&settings.state_dir);
    let mut ways = vec![crate::torspeed::WayPlan { way: ts::WAY_NODE, path: None, vanguards, skip: None }];
    let mut passes = vec![Pass::Node];
    for (way, transport) in [(ts::WAY_SNOWFLAKE, "snowflake"), (ts::WAY_OBFS4, "obfs4")] {
        let lines = built_in.bridges.get(transport).cloned().unwrap_or_default();
        let skip = if goes(transport) {
            Some(ts::SAME_AS_NODE)
        } else if lines.is_empty() || lyrebird.is_none() {
            Some(ts::STOP_NO_LINE)
        } else if transport == "snowflake" && proxy {
            Some(ts::STOP_PROXY)
        } else {
            None
        };
        ways.push(crate::torspeed::WayPlan {
            way,
            path: Some((ts::REACH_BRIDGE.to_string(), Some(transport.to_string()), proxy)),
            vanguards,
            skip,
        });
        passes.push(match (skip, &lyrebird) {
            (None, Some(program)) => Pass::Bridge {
                transport: transport.into(),
                lines,
                lyrebird: program.clone(),
                folder: folder.join(transport),
            },
            (Some(why), _) => Pass::Skip(why),
            (None, None) => Pass::Skip(ts::STOP_NO_LINE),
        });
    }
    (ways, passes)
}

/// An onion bootstrap address's host (with `.onion`) and port, for Tor's
/// carry check.
fn onion_target(addr: &Multiaddr) -> Option<(String, u16)> {
    match addr.iter().next()? {
        p2p::multiaddr::Protocol::Onion3(o) => Some((p2p::onion::onion3_host(&o), o.port())),
        _ => None,
    }
}

/// The protocol time `at` was, by `clock`, now.
/// Builds the onion host's configuration ([`hosts::onion_host_config`], or a
/// test's).
type OnionConfig = Arc<dyn Fn() -> Result<HostConfig, PortError> + Send + Sync>;

/// What the onion host's machine sees at a home: the configuration's wish
/// (two hosts, "Accept connections through Tor"), the session host built
/// through Tor, Snowflake and Tor's readiness.
fn production_look(params: &NetParams, kind: Arc<Mutex<Option<HostKind>>>) -> LookFn {
    let params = params.clone();
    Arc::new(move || {
        let tor = params.tor.as_ref();
        let through_tor = *kind.lock().unwrap_or_else(|e| e.into_inner()) == Some(HostKind::Tor);
        home::Look {
            wanted: hosts::onion_host_wanted(&params.config) && through_tor,
            over_snowflake: hosts::over_snowflake(&params.config, tor),
            tor_ready: tor.is_some_and(p2p::tor::Tor::is_ready),
        }
    })
}

/// Drives [`crate::sm::home_hosts`]: looks every [`home::LOOK_EVERY`] and
/// after each rebuild of the session host, and starts or stops the onion
/// host as the machine says. A host that ended by itself is told to it as
/// stopped. Ends with the network's runtime.
async fn drive_onion_host(
    onion: Launch,
    config: OnionConfig,
    look: LookFn,
    cfg: home::Cfg,
    every: Duration,
    kick: Arc<tokio::sync::Notify>,
    state: Arc<Mutex<OnionHost>>,
) {
    use home::{Effect, Event};
    let t0 = tokio::time::Instant::now();
    loop {
        let mut queue = std::collections::VecDeque::new();
        let now_state = *state.lock().unwrap_or_else(|e| e.into_inner());
        // The host ended by itself: it said so, or its task is gone without
        // saying (a panic, an abort drops the sender).
        let ended = onion
            .running
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|r| *r.ended.borrow() || r.ended.has_changed().is_err() || r.task.is_finished());
        if now_state == OnionHost::Running && ended {
            onion.stop_host().await;
            queue.push_back(Event::Stopped);
        }
        queue.push_back(Event::Look(look()));
        while let Some(event) = queue.pop_front() {
            let before = *state.lock().unwrap_or_else(|e| e.into_inner());
            let now = t0.elapsed().as_millis() as u64;
            let (after, fx) = home::step(&cfg, before, event, now);
            *state.lock().unwrap_or_else(|e| e.into_inner()) = after;
            node_api::sm::transition("home_hosts", home::VERSION, now, &before, &event, &after, &fx);
            for f in fx {
                match f {
                    Effect::Start => {
                        let built = config().and_then(|c| onion.launch(c));
                        match &built {
                            Ok(()) => tracing::info!("the onion host started"),
                            Err(e) => tracing::warn!("the onion host could not start: {e}"),
                        }
                        queue.push_back(Event::Started { ok: built.is_ok() });
                    }
                    Effect::Stop => {
                        onion.stop_host().await;
                        tracing::info!("the onion host stopped");
                        queue.push_back(Event::Stopped);
                    }
                    Effect::Illegal { from, event } => node_api::sm::illegal("home_hosts", &from, &event),
                }
            }
        }
        tokio::select! {
            () = tokio::time::sleep(every) => {}
            () = kick.notified() => {}
        }
    }
}

fn unix_at(clock: &dyn Clock, at: Instant) -> u64 {
    let ago = at.elapsed().as_secs().saturating_mul(u64::from(clock.scale()));
    clock.now().saturating_sub(ago)
}

/// What the onion watcher reads of a service and does to it: the node's
/// own (`p2p::tor::OnionService`), or a test's stand-in.
trait OnionPort: Send + Sync + 'static {
    fn status(&self) -> p2p::tor::OnionStatus;
    fn closed(&self) -> bool;
    fn stopped(&self) -> bool;
    /// Not launched yet in this run.
    fn waiting(&self) -> bool;
    /// Tor itself carries traffic.
    fn tor_ready(&self) -> bool;
    /// It runs on the node's current Tor client.
    fn on_current_client(&self) -> bool;
    /// Tor goes through Snowflake now (the ladder chose it): the address is
    /// not given out there.
    fn over_snowflake(&self) -> bool;
    fn address(&self) -> String;
    /// A connection to its own address, within `within`: how long it took.
    fn probe(&self, within: Duration) -> impl std::future::Future<Output = Result<Duration, String>> + Send;
    /// Takes `action`: what came of it, in words for the status.
    fn act(&self, action: health::Action) -> impl std::future::Future<Output = (health::Outcome, String)> + Send;
}

impl OnionPort for p2p::tor::OnionService {
    fn status(&self) -> p2p::tor::OnionStatus {
        p2p::tor::OnionService::status(self)
    }
    fn closed(&self) -> bool {
        p2p::tor::OnionService::closed(self)
    }
    fn stopped(&self) -> bool {
        p2p::tor::OnionService::stopped(self)
    }
    fn waiting(&self) -> bool {
        p2p::tor::OnionService::waiting(self)
    }
    fn tor_ready(&self) -> bool {
        // Not while a change of way, network or wake is unproven (the
        // service's failures then are Tor's). A stale Tor counts, so the
        // watcher's restart of Tor still comes.
        self.tor().ready_for_restarts()
    }
    fn on_current_client(&self) -> bool {
        p2p::tor::OnionService::on_current_client(self)
    }
    fn over_snowflake(&self) -> bool {
        self.tor().settings().bridges.iter().any(|b| b.trim_start().to_ascii_lowercase().starts_with("snowflake"))
    }
    fn address(&self) -> String {
        p2p::tor::OnionService::address(self).to_string()
    }
    async fn probe(&self, within: Duration) -> Result<Duration, String> {
        p2p::tor::OnionService::probe(self, within).await.map_err(|e| e.to_string())
    }
    fn act(&self, action: health::Action) -> impl std::future::Future<Output = (health::Outcome, String)> + Send {
        act_on_onion(self, action)
    }
}

/// Takes `action` on the node's onion service: what came of it, and its
/// words for the status.
async fn act_on_onion(onion: &p2p::tor::OnionService, action: health::Action) -> (health::Outcome, String) {
    use health::{Action, Outcome};
    match action {
        Action::Launch => match onion.rebuild().await {
            Ok(()) => (Outcome::Ok, "launched the onion service, now that Tor is connected".into()),
            Err(e) => (Outcome::Failed, format!("could not launch the onion service: {e}")),
        },
        Action::Move => match onion.rebuild().await {
            Ok(()) => (Outcome::Ok, "launched the onion service on the new Tor client (a new proxy)".into()),
            Err(e) => (Outcome::Failed, format!("could not launch the onion service on the new Tor client: {e}")),
        },
        Action::Rebuild | Action::Relaunch => match onion.rebuild().await {
            Ok(()) if action == Action::Rebuild => (Outcome::Ok, "rebuilt the onion service with the same keys".into()),
            Ok(()) => (Outcome::Ok, "the onion service had stopped; launched it again with the same keys".into()),
            Err(e) => (Outcome::Failed, format!("could not launch the onion service again: {e}")),
        },
        Action::RestartTor => match onion.tor().restart(TOR_RESTART_BOOTSTRAP).await {
            Ok(()) => {
                // The new client sleeps if the old one was put to sleep while
                // it restarted (the node connects without Tor now).
                if onion.tor().is_dormant() {
                    onion.tor().set_dormant(true);
                }
                if onion.closed() {
                    return (Outcome::RestartedNotRebuilt, "restarted Tor; the service closed meanwhile".into());
                }
                match onion.rebuild().await {
                    Ok(()) => (Outcome::Ok, "restarted Tor and rebuilt the onion service on it".into()),
                    Err(e) => (
                        Outcome::RestartedNotRebuilt,
                        format!("restarted Tor; could not rebuild the onion service: {e}"),
                    ),
                }
            }
            Err(e) => (Outcome::Failed, format!("could not restart Tor: {e}")),
        },
    }
}

/// Watches the node's onion service: feeds [`health::step`] what Arti and
/// the service say every [`health::CHECK_EVERY`], runs the self-tests and
/// actions it asks for, sends its alert, and puts its view in the status.
/// Ends when the service is closed, with its host.
async fn watch_onion<O: OnionPort>(
    onion: O,
    shared: Arc<Shared>,
    events: mpsc::Sender<NetEvent>,
    clock: Arc<dyn Clock>,
    generation: u64,
    home: bool,
) {
    use health::{Effect, Event, Slot};
    let t0 = tokio::time::Instant::now();
    let now_ms = || t0.elapsed().as_millis() as u64;
    let unix = |at_ms: u64| unix_at(clock.as_ref(), (t0 + Duration::from_millis(at_ms)).into_std());
    // A host rebuilt since reads as a closed service: from the generation's
    // move on, this watcher neither tests nor acts on the old service,
    // which the rebuild closes once the old host has stopped.
    let gone = || onion.closed() || shared.generation() != generation;
    // What the service says now. A service closed with its host while a
    // test or an action was under way is seen before anything else is done.
    let look = || {
        let status = onion.status();
        let outbound_ok = !shared.connected.lock().unwrap_or_else(|e| e.into_inner()).is_empty();
        let slot = if gone() {
            Slot::Closed
        } else if onion.waiting() {
            Slot::Waiting
        } else if onion.stopped() {
            Slot::Stopped
        } else {
            Slot::Running
        };
        Event::Tick {
            arti: status.state,
            problem: status.problem,
            tor_ready: onion.tor_ready(),
            slot,
            on_current_client: onion.on_current_client(),
            outbound_ok,
            upload_failing: status.upload_failing,
        }
    };
    let mut state = health::OnionHealth::started(0, home);
    let mut woke = shared.woke.load(Ordering::SeqCst);
    let mut snowflake_cleared = false;
    shared.set_reach(health::reach(&state, 0), &onion.address(), clock.now());
    let mut tick = tokio::time::interval(health::CHECK_EVERY);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tick.tick().await;
        // A host rebuilt since: the new host's watcher looks after its own
        // service; this one neither tests nor acts on the old.
        if shared.generation() != generation {
            if state.alerted {
                let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: None }).await;
            }
            return;
        }
        // Over Snowflake (the ladder chose it after the start) the home is
        // outbound only: the service is neither tested nor acted on, and its
        // address is not given out. (Its host is rebuilt without it by the
        // peers lane's host lifecycle.)
        if onion.over_snowflake() && !gone() {
            shared.set_reach(health::Reach::Closed, &onion.address(), clock.now());
            // Nor does its alert stand meanwhile; it comes back with its
            // trouble once Tor leaves Snowflake.
            if state.alerted && !snowflake_cleared {
                let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: None }).await;
            }
            snowflake_cleared = true;
            continue;
        }
        if std::mem::take(&mut snowflake_cleared) && state.alerted {
            let words = health::alert_words(&state, now_ms());
            let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: Some(words) }).await;
        }
        let mut queue = vec![look()];
        // The computer slept since the last look (the redial task saw the
        // gap): before the look.
        let slept = shared.woke.load(Ordering::SeqCst);
        if slept != woke {
            woke = slept;
            queue.push(Event::Woke { gap: shared.woke_gap.load(Ordering::SeqCst) });
        }
        while let Some(event) = queue.pop() {
            let now = now_ms();
            let before = state.clone();
            let (next, effects) = health::step(state, event.clone(), now);
            node_api::sm::transition("onion_health", health::VERSION, now, &before, &event, &next, &effects);
            state = next;
            for effect in effects {
                match effect {
                    Effect::Probe | Effect::Act(_) if gone() => queue.push(look()),
                    Effect::Probe => {
                        let r = onion.probe(health::PROBE_TIMEOUT).await;
                        if let Ok(took) = &r {
                            tracing::debug!(secs = took.as_secs_f32(), "onion: the address answered its own test");
                        }
                        queue.push(Event::Probed(r.map(|d| d.as_millis() as u64)));
                    }
                    Effect::Act(action) => {
                        let (outcome, words) = onion.act(action).await;
                        queue.push(Event::Done { action, outcome, words });
                    }
                    Effect::Raise(words) => {
                        let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: Some(words) }).await;
                    }
                    Effect::Clear => {
                        let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: None }).await;
                    }
                    Effect::Log(line) if line.warns() => tracing::warn!("{}", line.words()),
                    Effect::Log(line) if line.shown() => tracing::info!("{}", line.words()),
                    Effect::Log(line) => tracing::debug!("{}", line.words()),
                    Effect::Illegal { from, event } => node_api::sm::illegal("onion_health", &from, &event),
                    Effect::Stop => {
                        tracing::debug!("onion: the service is closed; its watcher ends");
                        if shared.generation() == generation {
                            shared.set_reach(health::Reach::Closed, &onion.address(), clock.now());
                        }
                        return;
                    }
                }
            }
            if queue.is_empty() && gone() && state.phase != health::Phase::Stopped {
                queue.push(look());
            }
        }
        let v = health::view(&state);
        let view = OnionView {
            address: onion.address(),
            state: v.state,
            problem: v.problem,
            reachable: v.reachable,
            unreachable_since_unix: v.unreachable_since.map(unix),
            last_probe_unix: v.last_probe_at.map(unix),
            last_probe_ok: v.last_probe_ok,
            last_probe_ms: v.last_probe_ms,
            last_probe_error: v.last_probe_error,
            rebuilds: v.rebuilds,
            tor_restarts: v.tor_restarts,
            last_action: v.last_action,
            last_action_unix: v.last_action_at.map(unix),
        };
        // A host rebuilt since cleared the view: its own watcher writes it,
        // and raises its own alert if it must.
        if shared.generation() != generation {
            if state.alerted {
                let _ = events.send(NetEvent::Alert { code: ONION_ALERT.into(), message: None }).await;
            }
            return;
        }
        *shared.onion.lock().unwrap_or_else(|e| e.into_inner()) = Some(view);
        shared.set_reach(health::reach(&state, now_ms()), &onion.address(), clock.now());
    }
}

/// The alert raised while peers are connected and the votes mesh stays
/// empty.
pub const MESH_ALERT: &str = "NO_MESH";
/// How long the votes mesh may stay empty with peers connected before
/// [`MESH_ALERT`]: a mesh forms within a few heartbeats.
pub const MESH_EMPTY_ALERT_AFTER: Duration = Duration::from_secs(10 * 60);

/// What [`MESH_ALERT`] says (P2P-01): what the node saw, the votes mesh
/// empty for `minutes` with `peers` connected, and, when this run has sent
/// a vote, what gossip did with the last one. An empty mesh alone says
/// nothing of the node's own votes: gossipsub's flood publishing sends
/// them to every connected peer that takes votes, in the mesh or not. Only
/// when the last one found no such peer do the others get it by asking,
/// in their rounds of `sync/votes` from a quarter of an hour before the
/// window closes.
pub fn mesh_alert_words(peers: usize, minutes: u64, last_vote: Option<VoteSent>) -> String {
    let seen = format!(
        "{peers} peers are connected, but none has been in this validator's votes mesh for {minutes} minutes, so \
         other validators' votes may reach it later, through gossip from further away or through sync"
    );
    let vote = match last_vote {
        Some(VoteSent::Sent) => ". Its last vote went out to connected peers that take votes when it was signed",
        Some(VoteSent::NoPeer) => {
            ". Its last vote found no connected peer that takes votes, so other validators get it only when they \
             ask for the day's votes, from 15 minutes before the window closes"
        }
        None => "",
    };
    format!("{seen}{vote}. If it lasts for hours, restart the validator: stop it, wait a minute, start it")
}

/// The peers that send this node every vote and get every one of its: the
/// votes mesh, and the direct peers taking votes (`[p2p] direct_peers`),
/// which are never in the mesh. A validator behind sentries that lists
/// them has no mesh at all; the status and [`MESH_ALERT`] count them.
async fn votes_peers(handle: &HostHandle) -> Result<usize, HostError> {
    let mesh = handle.mesh_peers(Topic::Votes).await?.len();
    Ok(mesh + handle.direct_peers(Topic::Votes).await?.len())
}

/// Raises [`MESH_ALERT`] (AL3) when peers have been connected for
/// [`MESH_EMPTY_ALERT_AFTER`] and the votes topic's mesh is still empty,
/// with no direct peer taking votes ([`votes_peers`]), and clears it once
/// there is one (6529's Signers on rc.4 sat there for hours, and nothing
/// in their logs said so). The words are [`mesh_alert_words`]: an empty
/// mesh slows the votes this node hears; what happened to its own is said
/// only from its last publish.
async fn watch_mesh(handle: HostHandle, shared: Arc<Shared>, events: mpsc::Sender<NetEvent>, generation: u64) {
    use crate::sm::mesh_alert::{self, Effect, MeshAlert};
    let t0 = Instant::now();
    let mut state = MeshAlert::default();
    let mut tick = tokio::time::interval(Duration::from_secs(30));
    loop {
        tick.tick().await;
        let peers = shared.connected.lock().unwrap_or_else(|e| e.into_inner()).len();
        let votes_peers = match votes_peers(&handle).await {
            // Its host is gone, or rebuilt: the next host's watcher starts
            // quiet.
            Err(HostError::Stopped) | Ok(_) if shared.generation() != generation => {
                if matches!(state, MeshAlert::Raised { .. }) {
                    let _ = events.send(NetEvent::Alert { code: MESH_ALERT.into(), message: None }).await;
                }
                return;
            }
            Err(HostError::Stopped) => {
                if matches!(state, MeshAlert::Raised { .. }) {
                    let _ = events.send(NetEvent::Alert { code: MESH_ALERT.into(), message: None }).await;
                }
                return;
            }
            Ok(m) => m,
            Err(_) => continue,
        };
        let last_vote = *shared.last_vote.lock().unwrap_or_else(|e| e.into_inner());
        let raised = matches!(state, MeshAlert::Raised { .. });
        let t = mesh_alert::Tick { peers, votes_peers, last_vote };
        let now = t0.elapsed().as_millis() as u64;
        let (next, effects) = mesh_alert::step(state, t, now);
        node_api::sm::transition("mesh_alert", mesh_alert::VERSION, now, &state, &t, &next, &effects);
        state = next;
        for effect in effects {
            match effect {
                Effect::Raise(m) => {
                    if !raised {
                        tracing::warn!("{m}");
                    }
                    let _ = events.send(NetEvent::Alert { code: MESH_ALERT.into(), message: Some(m) }).await;
                }
                Effect::Clear(why) => {
                    tracing::info!(votes_peers, "{}", why.words());
                    let _ = events.send(NetEvent::Alert { code: MESH_ALERT.into(), message: None }).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use node_api::sync::{GrantQuery, ObjectQuery};

    /// A Tor restart offer is the onion arm's when the same window holds
    /// more offers after the step, or one opened in the step holds one;
    /// the timeout arm's leaves the window as it was.
    #[test]
    fn the_onion_arms_offer_is_told_from_the_timeout_arms() {
        let w = |start: u64, offers: u32| plan::OnionWindow { start, peers: BTreeSet::new(), offers };
        assert!(onion_offered(Some(&w(10, 0)), Some(&w(10, 1))), "the window's first offer");
        assert!(onion_offered(Some(&w(10, 3)), Some(&w(10, 4))), "a later one");
        assert!(onion_offered(None, Some(&w(20, 1))), "opened and offered in one step");
        assert!(onion_offered(Some(&w(10, 5)), Some(&w(20, 1))), "a new window's first");
        assert!(!onion_offered(Some(&w(10, 2)), Some(&w(10, 2))), "the timeout arm's, or none");
        assert!(!onion_offered(None, Some(&w(20, 0))), "opened, no offer yet");
        assert!(!onion_offered(Some(&w(10, 2)), None), "closed");
        assert!(!onion_offered(None, None));
        // the words name the arm
        assert!(suspect_words(true, 8 * 60_000).contains("every validator's onion address fails"));
        assert!(suspect_words(true, 8 * 60_000).starts_with("no peer for 8 minutes"));
        assert!(suspect_words(false, 15 * 60_000).contains("every dial through Tor has failed for 15 minutes"));
        assert!(!suspect_words(true, 8 * 60_000).contains("every dial"));
        // the connect machine's own line, true of both arms
        let restarting = crate::sm::connect::Note::Restarting.words();
        assert_eq!(restarting, "Tor: no validator answers through it; restarting the Tor client");
        assert!(!restarting.contains("timed out"), "{restarting}");
    }

    /// A home's onion host's plan never offers a Tor restart: only the
    /// session host's offers reach the ladder (its shared state alone holds
    /// the connect machine), and the status reads the session host's plan.
    /// The session host's arm is as before: off only where an onion
    /// service's watcher owns restarts.
    #[test]
    fn only_the_session_hosts_redial_plan_offers_tor_restarts() {
        assert!(redial_own_onion(Role::Onion, true, false), "a home's onion host");
        assert!(redial_own_onion(Role::Onion, false, false));
        assert!(!redial_own_onion(Role::Session, false, false), "an ordinary home's session host");
        assert!(!redial_own_onion(Role::Session, false, true), "no service on this host");
        assert!(redial_own_onion(Role::Session, true, true), "a Bootstrap's or a rack's");
        assert!(!redial_own_onion(Role::Session, true, false), "an ordinary home with its service");
    }

    /// This spell's restarts only: a second spell the same day starts at
    /// none, whatever the connect machine's day-long record says, and a
    /// next restart already past isn't sent.
    #[test]
    fn the_onion_trouble_is_this_spells_and_its_next_restart_still_ahead() {
        let h = 3600;
        // the morning's spell: two restarts, the next not before 09:42
        let morning =
            onion_trouble_of(9 * h, Some(9 * h), &[9 * h + 720, 9 * h + 1500], Some(9 * h + 2520), true, 9 * h + 1600)
                .unwrap();
        assert_eq!(
            (morning.restarts, morning.last_restart_unix, morning.next_offer_unix),
            (2, Some(9 * h + 1500), Some(9 * h + 2520))
        );
        // a second spell at 14:00, its window open: none of the morning's
        let afternoon =
            onion_trouble_of(14 * h - 360, Some(14 * h - 60), &[], Some(9 * h + 2520), true, 14 * h).unwrap();
        assert_eq!(
            (afternoon.since_unix, afternoon.restarts, afternoon.last_restart_unix, afternoon.next_offer_unix),
            (14 * h - 60, 0, None, None)
        );
        // a next restart the day's record still holds back: sent while ahead
        let held = onion_trouble_of(14 * h - 360, Some(14 * h - 60), &[], Some(14 * h + 900), true, 14 * h).unwrap();
        assert_eq!(held.next_offer_unix, Some(14 * h + 900));
        // in a spell, the next already past at 15:20: not sent
        let past = onion_trouble_of(15 * h - 600, None, &[15 * h], Some(15 * h + 900), true, 15 * h + 1200).unwrap();
        assert_eq!(
            (past.since_unix, past.restarts, past.last_restart_unix, past.next_offer_unix),
            (15 * h - 600, 1, Some(15 * h), None)
        );
        // no window and no restart in this spell: nothing to say
        assert_eq!(onion_trouble_of(15 * h, None, &[], Some(16 * h), true, 15 * h + 60), None);
    }

    /// The spell's restarts are the Tor clients that took over in it, seen
    /// tick by tick; a new spell or a peer starts the count again.
    #[test]
    fn a_spell_counts_the_tor_clients_that_took_over_in_it() {
        let mut s = SpellRestarts::default();
        s.note(Some(1_000), 4, 1_000);
        s.note(Some(1_000), 4, 6_000);
        assert_eq!(s.restarts_in(Some(1_000)), &[] as &[u64], "the client it began with");
        s.note(Some(1_000), 5, 11_000);
        s.note(Some(1_000), 5, 16_000);
        s.note(Some(1_000), 6, 21_000);
        assert_eq!(s.restarts_in(Some(1_000)), &[11_000, 21_000]);
        assert_eq!(s.restarts_in(Some(2_000)), &[] as &[u64], "another spell's");
        assert_eq!(s.restarts_in(None), &[] as &[u64]);
        // a peer ends the spell; the next one starts at none
        s.note(None, 6, 26_000);
        s.note(Some(30_000), 6, 30_000);
        assert_eq!(s.restarts_in(Some(30_000)), &[] as &[u64]);
        s.note(Some(30_000), 7, 35_000);
        assert_eq!(s.restarts_in(Some(30_000)), &[35_000]);
    }

    #[test]
    fn the_alone_cause_names_itself_in_the_status() {
        let cases = [
            (plan::Cause::TorNotReady, "TOR_NOT_READY", None),
            (plan::Cause::Asleep { minutes: 42 }, "ASLEEP", Some(42)),
            (plan::Cause::NotFound, "NOT_FOUND", None),
            (plan::Cause::Refused, "REFUSED", None),
            (plan::Cause::OtherNetwork, "OTHER_NETWORK", None),
            (plan::Cause::Timeout, "TIMEOUT", None),
            (plan::Cause::OnionsOnly, "ONIONS_ONLY", None),
            (plan::Cause::Unknown, "UNKNOWN", None),
        ];
        for (cause, code, minutes) in cases {
            let a = alone_view(1_800, cause);
            assert_eq!((a.since_unix, a.cause.as_str(), a.asleep_minutes), (1_800, code, minutes), "{cause:?}");
        }
    }

    /// The vote outbox's lost send: gossipsub refuses a vote with every
    /// queue full after putting its ID in its duplicate cache, so the
    /// outbox's retry is refused as a duplicate. That retry is not
    /// published: it is an error the outbox tries again, and the vote line
    /// says no peer took it, until a send goes out. A duplicate of bytes
    /// never refused here, or sent since, is published already; another
    /// vote's refusal doesn't touch it; the oldest refusals go past
    /// REFUSED_KEPT.
    #[test]
    fn a_vote_refused_with_every_queue_full_is_not_published_by_its_retry() {
        let s = Shared::default();
        let full = || Err::<(), _>(HostError::Publish(p2p::PublishError::AllQueuesFull(3)));
        let dup = || Err::<(), _>(HostError::Publish(p2p::PublishError::Duplicate));
        let none = || Err::<(), _>(HostError::Publish(p2p::PublishError::NoPeersSubscribedToTopic));
        let vote = publish_key(Topic::Votes, b"a signed vote");
        let other = publish_key(Topic::Votes, b"another vote");
        // All queues full, then the outbox's retries: not sent, each time.
        let (r, sent) = s.settle(vote, full());
        assert!(matches!(r, Err(PortError::Unavailable(_))) && sent == Some(VoteSent::NoPeer), "{r:?}");
        for _ in 0..3 {
            let (r, sent) = s.settle(vote, dup());
            assert!(matches!(&r, Err(PortError::Unavailable(m)) if m.starts_with("not sent yet")), "{r:?}");
            assert_eq!(sent, Some(VoteSent::NoPeer));
        }
        // The same bytes on another topic, and another vote: published
        // already, as before.
        assert_eq!(s.settle(publish_key(Topic::Reports, b"a signed vote"), dup()), (Ok(()), None));
        assert_eq!(s.settle(other, dup()), (Ok(()), None));
        // No peer at all: not sent, nothing kept.
        assert_eq!(s.settle(other, none()).1, Some(VoteSent::NoPeer));
        assert_eq!(s.settle(other, dup()), (Ok(()), None));
        // Gossipsub forgot the ID and the retry went out: sent, and a later
        // duplicate is published already.
        assert_eq!(s.settle(vote, Ok(())), (Ok(()), Some(VoteSent::Sent)));
        assert_eq!(s.settle(vote, dup()), (Ok(()), None));
        // At most REFUSED_KEPT kept, the oldest let go first.
        s.settle(vote, full()).0.unwrap_err();
        for i in 0..REFUSED_KEPT {
            s.settle(publish_key(Topic::Votes, &i.to_be_bytes()), full()).0.unwrap_err();
        }
        assert_eq!(s.settle(vote, dup()), (Ok(()), None));
        assert!(s.settle(publish_key(Topic::Votes, &0usize.to_be_bytes()), dup()).0.is_err());
    }

    /// The status shows each of the host's gossip counts under its own
    /// name, with its own last second.
    #[test]
    fn the_status_shows_each_gossip_count() {
        let h = p2p::GossipHealth {
            disabled_inbound: 1,
            disabled_outbound: 2,
            last_disabled: Some(11),
            decode_limit_errors: 3,
            last_decode_limit_error: Some(12),
            other_read_errors: 4,
            last_other_read_error: Some(13),
            not_supported: 5,
            last_not_supported: Some(14),
            refusal_closes: 6,
            last_refusal_close: Some(15),
            queue_full_drops: 7,
            last_queue_full: Some(16),
        };
        let v = gossip_view(&h);
        assert_eq!((v.disabled_inbound, v.disabled_outbound, v.decode_limit_errors, v.other_read_errors), (1, 2, 3, 4));
        assert_eq!((v.not_supported, v.refusal_closes, v.queue_full_drops), (5, 6, 7));
        assert_eq!(
            [
                v.last_disabled_unix,
                v.last_decode_limit_error_unix,
                v.last_other_read_error_unix,
                v.last_not_supported_unix,
                v.last_refusal_close_unix,
                v.last_queue_full_unix
            ],
            [Some(11), Some(12), Some(13), Some(14), Some(15), Some(16)]
        );
    }

    /// The status shows each of the host's close counts under its cause.
    #[test]
    fn the_status_shows_each_close_count() {
        let c = p2p::ConnectionCloses { here: 1, by_peer: 2, io_error: 3, idle: 4, last: Some(17) };
        let v = close_view(&c);
        assert_eq!(v, CloseView { here: 1, by_peer: 2, io_error: 3, idle: 4, last_unix: Some(17) });
    }

    /// A request a worker reaches too late is refused before its write: its
    /// asker gone, or older than 40 s (60 s less the 10 s margin less the
    /// write's 10 s), past which its answer would reach a stream given up.
    #[test]
    fn a_request_that_waited_too_long_for_a_worker_is_refused() {
        assert!(!too_late(true, Duration::from_secs(39)));
        assert!(too_late(true, Duration::from_secs(41)), "too old");
        assert!(too_late(false, Duration::ZERO), "its asker gone");
    }

    /// A backoff is waited out, never spun on: the port's request that meets
    /// one returns after the backoff's time left (here 90 s), as
    /// unavailable, so a caller asking again and again asks at most once a
    /// backoff; any other outcome comes at once.
    #[tokio::test(start_paused = true)]
    async fn a_backoff_is_waited_out_and_reads_as_unavailable() {
        let t = tokio::time::Instant::now();
        let backoff = HostError::Backoff { protocol: p2p::SyncProtocol::Votes, left: Duration::from_secs(90) };
        let r: Result<(), HostError> = waiting_out_backoff(async { Err(backoff) }).await;
        assert_eq!(t.elapsed(), Duration::from_secs(90));
        let e = host_error(r.expect_err("backed off"));
        assert!(matches!(e, PortError::Unavailable(_)), "{e:?}");
        let t = tokio::time::Instant::now();
        let r: Result<(), HostError> = waiting_out_backoff(async {
            Err(HostError::Request(p2p::RequestError { kind: p2p::RequestFailure::Timeout, why: "timeout".into() }))
        })
        .await;
        assert!(r.is_err() && t.elapsed().is_zero(), "other errors at once");
        // A caller looping over one backed-off peer for ten minutes asks it
        // seven times, not thousands.
        let t = tokio::time::Instant::now();
        let mut asks = 0;
        while t.elapsed() < Duration::from_secs(600) {
            let backoff = HostError::Backoff { protocol: p2p::SyncProtocol::Votes, left: Duration::from_secs(90) };
            let _: Result<(), HostError> = waiting_out_backoff(async { Err(backoff) }).await;
            asks += 1;
        }
        assert_eq!(asks, 7);
    }

    /// The ceiling runs on every host but a home's session host beside an
    /// onion host: on the onion host, on a home's only host, on a rack's.
    #[test]
    fn a_home_session_host_beside_an_onion_host_runs_no_ceiling() {
        assert!(!runs_ceiling(Role::Session, true));
        assert!(runs_ceiling(Role::Onion, true));
        assert!(runs_ceiling(Role::Session, false));
    }

    /// D164(a): only a session host (or a home's only host) whose
    /// connections go through Tor pads its own votes. The onion host sends
    /// none, and a host off Tor sends its own as they are.
    #[test]
    fn a_session_host_over_tor_pads_its_own_votes() {
        assert!(pads_own_votes(Role::Session, true, false));
        assert!(!pads_own_votes(Role::Session, false, false));
        assert!(!pads_own_votes(Role::Onion, true, false));
        assert!(!pads_own_votes(Role::Onion, false, false));
        assert!(!pads_own_votes(Role::Session, true, true), "a home Bootstrap");
    }

    /// rc.18: the onion host's announced addresses carry its own peer ID,
    /// not the session host's, which the status names as `peer_id`.
    #[test]
    fn the_onion_hosts_addresses_name_its_peer_id() {
        let id = || p2p::Keypair::generate_ed25519().public().to_peer_id();
        let (onion, other) = (id(), id());
        let bare: Multiaddr = format!("/onion3/{}:6529", "a".repeat(56)).parse().unwrap();
        let named = bare.clone().with_p2p(onion).unwrap();
        let wrong = bare.clone().with_p2p(other).unwrap();
        assert_eq!(
            with_peer_id(vec![bare, named.clone(), wrong], onion),
            vec![named.to_string(), named.to_string()],
            "its own ID added or kept; another peer's address left out"
        );
    }

    /// A host's chain configuration: the session host beside an onion host
    /// on the session share; without one (Tor's connections not accepted,
    /// one host) on the plan's, as the onion host is; padding as
    /// [`pads_own_votes`] says.
    #[test]
    fn a_hosts_chain_configuration() {
        let tag = [7; 8];
        let rate = |c: &p2p::chain::ChainConfig| c.budget.bytes_per_sec();
        let session = p2p::chain::ChainBudget::home_session().bytes_per_sec();
        let onion = p2p::chain::ChainBudget::home_onion().bytes_per_sec();
        assert!(session < onion);
        let beside = host_chain(HostPlan::HomeTor, tag, Role::Session, true, true, false, false);
        assert_eq!((rate(&beside), beside.pad_own_votes), (session, true));
        let alone = host_chain(HostPlan::HomeTor, tag, Role::Session, false, true, false, false);
        assert_eq!((rate(&alone), alone.pad_own_votes), (onion, true));
        let o = host_chain(HostPlan::HomeTor, tag, Role::Onion, true, true, false, false);
        assert_eq!((rate(&o), o.pad_own_votes), (onion, false));
        let boot = host_chain(HostPlan::HomeTor, tag, Role::Session, false, true, true, false);
        assert!(!boot.pad_own_votes);
        let rack = host_chain(HostPlan::Rack, tag, Role::Session, false, false, false, false);
        assert_eq!((rate(&rack), rack.pad_own_votes), (p2p::chain::ChainBudget::rack().bytes_per_sec(), false));
        // P61 3.5: a home's hosts, the session host beside the onion host or
        // alone, the onion host and a home Bootstrap's one host, send no
        // chain-tx list back to a peer that dialed them and sent it; a rack,
        // its Bootstrap too, does.
        for (what, c) in [("session host", &beside), ("only host", &alone), ("onion host", &o), ("Bootstrap", &boot)] {
            assert!(!c.forward_to_dialers, "a home's {what}");
        }
        assert!(rack.forward_to_dialers, "a rack");
        let rack_boot = host_chain(HostPlan::Rack, tag, Role::Session, false, false, true, false);
        assert!(rack_boot.forward_to_dialers, "a rack's Bootstrap");
    }

    /// W10: `[tor] hide_block_turns` pads the own blocks of the hosts that
    /// pad their own votes, and of no other: the session host over Tor, or
    /// a home's only host; never the onion host, a Bootstrap, a host off
    /// Tor or a rack. Off by default, as the setting is.
    #[test]
    fn hiding_block_turns_pads_the_blocks_of_a_host_that_pads_its_votes() {
        let tag = [7; 8];
        let pads = |plan, role, beside, tor, boot, hide| {
            let c = host_chain(plan, tag, role, beside, tor, boot, hide);
            (c.pad_own_votes, c.pad_own_blocks)
        };
        assert_eq!(pads(HostPlan::HomeTor, Role::Session, true, true, false, true), (true, true));
        assert_eq!(pads(HostPlan::HomeTor, Role::Session, false, true, false, true), (true, true), "the only host");
        assert_eq!(pads(HostPlan::HomeTor, Role::Session, true, true, false, false), (true, false), "the setting off");
        assert_eq!(pads(HostPlan::HomeTor, Role::Onion, true, true, false, true), (false, false), "the onion host");
        assert_eq!(pads(HostPlan::HomeTor, Role::Session, false, true, true, true), (false, false), "a Bootstrap");
        assert_eq!(pads(HostPlan::HomeTor, Role::Session, true, false, false, true), (false, false), "off Tor");
        assert_eq!(pads(HostPlan::Rack, Role::Session, false, false, false, true), (false, false), "a rack");
        assert!(!node_api::config::TorSection::default().hide_block_turns, "off by default");
        // With the setting on, own blocks sent unpadded count wherever it
        // is: a Bootstrap's and those off Tor show the account too.
        let counts =
            |boot, tor, hide| host_chain(HostPlan::HomeTor, tag, Role::Session, false, tor, boot, hide).count_turns;
        assert!(counts(true, true, true) && counts(false, false, true) && counts(false, true, true));
        assert!(!counts(false, true, false), "the setting off");
    }

    /// Lower-ranked bytes at home draw on the home budget, a quarter of a
    /// slow Tor uplink; on a rack or a devnet node, on the rack's.
    #[test]
    fn the_lower_ranked_budget_follows_the_plan() {
        use HostPlan::*;
        for plan in [HomeTor, HomeViaRelays, HomeWithoutTor] {
            assert_eq!(low_budget(plan).bytes_per_sec(), crate::below_votes::HOME_BYTES_PER_SEC, "{plan:?}");
        }
        for plan in [Rack, RackBehindSentries, Devnet] {
            assert_eq!(low_budget(plan).bytes_per_sec(), crate::below_votes::RACK_BYTES_PER_SEC, "{plan:?}");
        }
    }

    struct Echo;

    impl SyncServer for Echo {
        fn answer(&self, _from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
            match request {
                SyncRequest::Objects(ObjectQuery::Certificates(_)) => SyncAnswer::Objects(vec![vec![1, 2, 3]]),
                SyncRequest::Objects(_) => SyncAnswer::Grants(vec![]),
                SyncRequest::History { from_leaf, .. } => {
                    SyncAnswer::History { from_leaf: *from_leaf, entries: vec![], more: false }
                }
                _ => SyncAnswer::Refused(RefusedReason::NotHeld),
            }
        }
    }

    /// Answers `PeerKeys` with one statement, as a machine with a key does.
    struct WithKey;

    impl SyncServer for WithKey {
        fn answer(&self, _from: &PeerRef, request: &SyncRequest) -> SyncAnswer {
            match request {
                SyncRequest::Objects(ObjectQuery::PeerKeys) => SyncAnswer::Objects(vec![vec![7; 4]]),
                _ => SyncAnswer::Refused(RefusedReason::NotHeld),
            }
        }
    }

    fn peer_keys_answer(keys_to: &KeysTo, peer: PeerId) -> SyncAnswer {
        let ask = SyncRequest::Objects(ObjectQuery::PeerKeys);
        let bytes = wire::encode_request(&ask).unwrap();
        let a = serve_as(&WithKey, &Mutex::default(), peer, p2p::SyncProtocol::Objects, &bytes, keys_to);
        wire::decode_answer(&ask, &a).unwrap()
    }

    fn redials_with(peers: &[PeerId]) -> Arc<Mutex<Redials>> {
        let mut r = Redials::new(true, true);
        for p in peers {
            let addr: Multiaddr = format!("/ip4/192.0.2.1/tcp/4001/p2p/{p}").parse().unwrap();
            r.apply(plan::Event::Add { addr });
        }
        Arc::new(Mutex::new(r))
    }

    /// At home, a peer the node didn't choose (one that found its onion
    /// address) asking which keys run here gets an empty list, as from a
    /// machine with no keys; a peer it chose gets the statements. Before,
    /// anyone who reached a home's onion address could look its account up.
    #[test]
    fn a_stranger_learns_no_keys_from_a_home() {
        let (chosen, stranger) = (PeerId::random(), PeerId::random());
        let home = keys_to(HostPlan::HomeTor, &redials_with(&[chosen]));
        assert_eq!(peer_keys_answer(&home, stranger), SyncAnswer::Objects(vec![]));
        assert_eq!(peer_keys_answer(&home, chosen), SyncAnswer::Objects(vec![vec![7; 4]]));
        // Every other question is answered as before.
        let certs = SyncRequest::Objects(ObjectQuery::Certificates(9));
        let bytes = wire::encode_request(&certs).unwrap();
        let a = serve_as(&Echo, &Mutex::default(), stranger, p2p::SyncProtocol::Objects, &bytes, &home);
        assert_eq!(wire::decode_answer(&certs, &a).unwrap(), SyncAnswer::Objects(vec![vec![1, 2, 3]]));
    }

    /// Which machines gate the question: every home plan, and no other. A
    /// home plan that told anyone would bring the lookup back.
    #[test]
    fn every_home_plan_and_no_other_keeps_its_keys_to_its_chosen_peers() {
        let stranger = PeerId::random();
        let r = redials_with(&[]);
        for plan in [HostPlan::HomeTor, HostPlan::HomeViaRelays, HostPlan::HomeWithoutTor] {
            assert!(matches!(keys_to(plan, &r), KeysTo::Chosen(_)), "{plan:?}");
            assert_eq!(peer_keys_answer(&keys_to(plan, &r), stranger), SyncAnswer::Objects(vec![]), "{plan:?}");
        }
        for plan in [HostPlan::Rack, HostPlan::RackBehindSentries, HostPlan::Devnet] {
            assert!(matches!(keys_to(plan, &r), KeysTo::Anyone), "{plan:?}");
            assert_eq!(peer_keys_answer(&keys_to(plan, &r), stranger), SyncAnswer::Objects(vec![vec![7; 4]]));
        }
    }

    /// A listed Bootstrap and a peer the holder added are told; a stranger
    /// and a peer carried from the chain before are not; a rack tells
    /// anyone.
    #[test]
    fn the_members_view_still_names_the_peers_a_home_chose() {
        let sentry = PeerId::random();
        let added = PeerId::random();
        let stranger = PeerId::random();
        let home = keys_to(HostPlan::HomeTor, &redials_with(&[sentry, added]));
        assert!(tells_keys(&home, &sentry), "a built-in Bootstrap");
        assert!(tells_keys(&home, &added), "a peer the holder added");
        assert!(!tells_keys(&home, &stranger), "a peer that found the onion address");
        let carried = PeerId::random();
        if let KeysTo::Chosen(r) = &home {
            let addr: Multiaddr = format!("/ip4/192.0.2.2/tcp/4001/p2p/{carried}").parse().unwrap();
            r.lock().unwrap().apply(plan::Event::Carry { addr });
            assert!(r.lock().unwrap().plan.targets.contains_key(&carried), "carried into the plan");
        }
        assert!(!tells_keys(&home, &carried), "a peer of the chain before, maybe one that came in");
        assert!(tells_keys(&KeysTo::Anyone, &stranger), "a rack tells anyone");
    }

    #[test]
    fn requests_are_refused_unless_well_formed_and_on_their_protocol() {
        let set = Mutex::default();
        let p = PeerId::random();
        let certs = SyncRequest::Objects(ObjectQuery::Certificates(9));
        let bytes = wire::encode_request(&certs).unwrap();
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::Objects, &bytes);
        assert_eq!(wire::decode_answer(&certs, &a).unwrap(), SyncAnswer::Objects(vec![vec![1, 2, 3]]));
        let refused = |a: &[u8]| wire::decode_answer(&certs, a).unwrap();
        // On another protocol's stream, malformed: refused unseen.
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::Votes, &bytes);
        assert_eq!(refused(&a), SyncAnswer::Refused(RefusedReason::Invalid));
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::Objects, &bytes[..5]);
        assert_eq!(refused(&a), SyncAnswer::Refused(RefusedReason::Invalid));
        // A server answering with another kind: refused, not passed on.
        let roster = SyncRequest::Objects(ObjectQuery::Roster([1; 32]));
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::Objects, &wire::encode_request(&roster).unwrap());
        assert_eq!(wire::decode_answer(&roster, &a).unwrap(), SyncAnswer::Refused(RefusedReason::Invalid));
        let grants = SyncRequest::Grants(GrantQuery::ByHash(vec![[1; 32]]));
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::Grants, &wire::encode_request(&grants).unwrap());
        assert_eq!(wire::decode_answer(&grants, &a).unwrap(), SyncAnswer::Refused(RefusedReason::NotHeld));
    }

    /// A validator behind sentries that lists them as direct peers has no
    /// votes mesh: a direct peer is never grafted. The status's mesh count
    /// and AL3 (both [`votes_peers`]) count the direct peers that take
    /// votes, or they would read 0 for as long as it runs.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn direct_peers_count_as_votes_peers() {
        let keys = [p2p::Keypair::generate_ed25519(), p2p::Keypair::generate_ed25519()];
        let ids = [keys[0].public().to_peer_id(), keys[1].public().to_peer_id()];
        let addrs: [Multiaddr; 2] = ["/memory/7052901".parse().unwrap(), "/memory/7052902".parse().unwrap()];
        let mut handles = Vec::new();
        for i in 0..2 {
            let mut c = HostConfig::memory(p2p::Identity::Stable(Box::new(keys[i].clone())), vec![addrs[i].clone()]);
            c.gossip_heartbeat = Duration::from_millis(100);
            c.direct_peers = vec![ids[1 - i]];
            let (host, handle, mut events) =
                Host::new(c, |_: Topic, _: &PeerId, _: &[u8]| p2p::Validation::Accept).unwrap();
            host.spawn();
            tokio::spawn(async move { while events.recv().await.is_some() {} });
            handles.push(handle);
        }
        handles[0].dial(addrs[1].clone().with_p2p(ids[1]).unwrap()).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        for h in &handles {
            while votes_peers(h).await.unwrap() != 1 {
                assert!(Instant::now() < deadline, "the direct peer was never counted");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert!(h.mesh_peers(Topic::Votes).await.unwrap().is_empty());
        }
        assert_eq!(handles[0].direct_peers(Topic::Votes).await.unwrap(), vec![ids[1]]);
    }

    fn view_of(view: &[(PeerId, u64)]) -> p2p::host::PeerView {
        let mut v = p2p::sm::peer_table::View::default();
        for (p, seq) in view {
            v.up.insert(*p);
            v.up_seq.insert(*p, *seq);
        }
        Arc::new(v)
    }

    /// What the node was told, read back from its events: who it holds
    /// connected after them all.
    fn replay(rx: &mut mpsc::Receiver<NetEvent>, held: &mut BTreeSet<String>) -> Vec<String> {
        let mut seen = Vec::new();
        while let Ok(e) = rx.try_recv() {
            match e {
                NetEvent::PeerConnected(p) => {
                    assert!(held.insert(p.0.clone()), "told {} connected twice", p.0);
                    seen.push(format!("+{}", p.0));
                }
                NetEvent::PeerDisconnected(p) => {
                    assert!(held.remove(&p.0), "told {} gone while not connected", p.0);
                    seen.push(format!("-{}", p.0));
                }
                _ => {}
            }
        }
        seen
    }

    /// A rebuild tells the node each peer of the old host is gone, once;
    /// the old host's table says nothing after it; the new host's peers
    /// are told again, the same peer included; a host that ends by itself
    /// tells its peers gone too.
    #[tokio::test]
    async fn a_rebuild_tells_the_node_each_peer_gone_once() {
        let shared = Arc::new(Shared::default());
        let (tx, mut rx) = mpsc::channel(16);
        let mut held = BTreeSet::new();
        let (a, b) = (PeerId::random(), PeerId::random());
        let settle = || tokio::time::sleep(Duration::from_millis(50));

        let (old_tx, old_rx) = tokio::sync::watch::channel(view_of(&[]));
        let old = tokio::spawn(watch_peers(old_rx, shared.clone(), Some(tx.clone()), shared.generation(), None));
        old_tx.send(view_of(&[(a, 1)])).unwrap();
        settle().await;
        assert_eq!(replay(&mut rx, &mut held), [format!("+{}", a.to_base58())]);
        assert_eq!(*shared.connected.lock().unwrap(), BTreeSet::from([a]));

        end_generation(&shared, &tx, async {}).await;
        assert_eq!(replay(&mut rx, &mut held), [format!("-{}", a.to_base58())]);
        assert!(shared.connected.lock().unwrap().is_empty());
        // The old host's table moves on after the rebuild: nothing is told.
        old_tx.send(view_of(&[(a, 1), (b, 2)])).unwrap();
        tokio::time::timeout(Duration::from_secs(5), old).await.expect("the old watcher stopped").unwrap();
        assert!(replay(&mut rx, &mut held).is_empty());
        assert!(shared.connected.lock().unwrap().is_empty());

        // The new host: its count starts again, and the same peer is told.
        let (new_tx, new_rx) = tokio::sync::watch::channel(view_of(&[]));
        let new = tokio::spawn(watch_peers(new_rx, shared.clone(), Some(tx.clone()), shared.generation(), None));
        new_tx.send(view_of(&[(a, 1)])).unwrap();
        settle().await;
        assert_eq!(replay(&mut rx, &mut held), [format!("+{}", a.to_base58())]);
        // It ends without a rebuild (its task died): nobody is connected.
        drop(new_tx);
        tokio::time::timeout(Duration::from_secs(5), new).await.expect("the watcher stopped").unwrap();
        assert_eq!(replay(&mut rx, &mut held), [format!("-{}", a.to_base58())]);
        assert!(held.is_empty() && shared.connected.lock().unwrap().is_empty());
    }

    /// A rebuild while the node is behind (its queue full, the watcher
    /// waiting to send): the node still ends with no peer held, each told
    /// connected once and gone once.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rebuild_while_the_node_is_behind_leaves_no_peer_held() {
        for round in 0..20u64 {
            let shared = Arc::new(Shared::default());
            let (tx, mut rx) = mpsc::channel(1);
            let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
            let (view_tx, view_rx) = tokio::sync::watch::channel(view_of(&[]));
            let task = tokio::spawn(watch_peers(view_rx, shared.clone(), Some(tx.clone()), shared.generation(), None));
            let all: Vec<(PeerId, u64)> = peers.iter().copied().zip(1..).collect();
            view_tx.send(view_of(&all)).unwrap();
            // The rebuild starts while the watcher waits on the full queue
            // (or before it reads the view, as the timing falls).
            tokio::time::sleep(Duration::from_millis(round % 5)).await;
            let rebuild = {
                let (shared, tx) = (shared.clone(), tx.clone());
                tokio::spawn(async move { end_generation(&shared, &tx, async {}).await })
            };
            let mut held = BTreeSet::new();
            let mut seen = Vec::new();
            while !rebuild.is_finished() {
                seen.extend(replay(&mut rx, &mut held));
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            // The old host's end after the rebuild: its watcher stops and
            // tells nothing more.
            drop(view_tx);
            while !task.is_finished() {
                seen.extend(replay(&mut rx, &mut held));
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            seen.extend(replay(&mut rx, &mut held));
            assert!(held.is_empty(), "round {round}: still held after the rebuild: {held:?} ({seen:?})");
            assert!(shared.connected.lock().unwrap().is_empty());
        }
    }

    /// After a long sleep, a peer that answers the check stays, one that
    /// refuses it stays too (it is alive), and one that stays silent is
    /// closed: a step of the wall clock drops no one that is there.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_check_after_a_sleep_keeps_a_peer_that_answers() {
        let keys: Vec<p2p::Keypair> = (0..4).map(|_| p2p::Keypair::generate_ed25519()).collect();
        let ids: Vec<PeerId> = keys.iter().map(|k| k.public().to_peer_id()).collect();
        let addrs: Vec<Multiaddr> = (0..4).map(|i| format!("/memory/{}", 7_053_001 + i).parse().unwrap()).collect();
        let mut handles = Vec::new();
        for i in 0..4 {
            let c = HostConfig::memory(p2p::Identity::Stable(Box::new(keys[i].clone())), vec![addrs[i].clone()]);
            let (host, handle, events) =
                Host::new(c, |_: Topic, _: &PeerId, _: &[u8]| p2p::Validation::Accept).unwrap();
            host.spawn();
            let (_, mut requests, mut others) = events.into_parts();
            let h = handle.clone();
            // Host 1 answers every request; host 2 holds them unanswered,
            // as a dead circuit would; host 3 drops them, which closes the
            // stream: an error, from a peer that is there.
            tokio::spawn(async move {
                let mut held = Vec::new();
                while let Some(r) = requests.recv().await {
                    match i {
                        1 => {
                            let _ = h.respond(r.responder, b"answer".to_vec()).await;
                        }
                        2 => held.push(r),
                        _ => drop(r),
                    }
                }
            });
            tokio::spawn(async move { while others.recv().await.is_some() {} });
            handles.push(handle);
        }
        for i in 1..4 {
            handles[0].dial(addrs[i].clone().with_p2p(ids[i]).unwrap()).await.unwrap();
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        while handles[0].peers().borrow().up.len() < 3 {
            assert!(Instant::now() < deadline, "never connected");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        check_peers(handles[0].clone(), vec![ids[1], ids[2], ids[3]], Duration::from_secs(5)).await;
        let up = handles[0].peers().borrow().up.clone();
        assert!(up.contains(&ids[1]), "the peer that answered was dropped");
        assert!(!up.contains(&ids[2]), "the peer that stayed silent stayed");
        assert!(up.contains(&ids[3]), "the peer that refused, alive, was dropped");
    }

    /// A host told to stop that ends: stopped. One whose stop can't be
    /// queued, or that doesn't end: its task is ended at the deadline, so
    /// it can't run on beside the new host.
    #[tokio::test]
    async fn a_host_that_does_not_stop_when_told_is_ended() {
        let (tx, ended) = tokio::sync::watch::channel(false);
        let (go_tx, go) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _ = go.await;
            let _ = tx.send(true);
        });
        let told = async move {
            let _ = go_tx.send(());
        };
        assert!(stop_task(told, ended, &task.abort_handle(), Duration::from_secs(5)).await);
        assert!(task.await.is_ok(), "ended by itself");

        // Told at once, gone 200 ms later: the stop waits for it to go.
        let (tx, ended) = tokio::sync::watch::channel(false);
        let slow = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(true);
        });
        assert!(stop_task(async {}, ended, &slow.abort_handle(), Duration::from_secs(5)).await);
        assert!(slow.is_finished(), "the stop returned before the host's task ended");

        // Never told: ended at the deadline, and gone when the stop returns.
        let (tx, ended) = tokio::sync::watch::channel(false);
        let stuck = tokio::spawn(async move {
            futures::future::pending::<()>().await;
            drop(tx);
        });
        let never_queued = futures::future::pending::<()>();
        assert!(!stop_task(never_queued, ended, &stuck.abort_handle(), Duration::from_millis(100)).await);
        assert!(stuck.is_finished(), "the stop returned before the ended task went");
        assert!(stuck.await.unwrap_err().is_cancelled(), "ended at the deadline");
    }

    /// An onion service as the watcher sees it, every test failing. The
    /// host's generation moves on, as a rebuild's would, at the first look
    /// at the service after test `rebuild_at`: after the watcher looked at
    /// the generation for that tick. Counts the tests and the actions.
    struct StandIn {
        shared: Arc<Shared>,
        rebuild_at: u32,
        rebuilt: std::sync::atomic::AtomicBool,
        probes: Arc<std::sync::atomic::AtomicU32>,
        acts: Arc<std::sync::atomic::AtomicU32>,
    }

    impl OnionPort for StandIn {
        fn status(&self) -> p2p::tor::OnionStatus {
            if self.probes.load(Ordering::SeqCst) >= self.rebuild_at && !self.rebuilt.swap(true, Ordering::SeqCst) {
                self.shared.generation.fetch_add(1, Ordering::SeqCst);
            }
            p2p::tor::OnionStatus { state: p2p::tor::OnionState::Running, problem: None, upload_failing: false }
        }
        fn closed(&self) -> bool {
            false
        }
        fn stopped(&self) -> bool {
            false
        }
        fn waiting(&self) -> bool {
            false
        }
        fn tor_ready(&self) -> bool {
            true
        }
        fn on_current_client(&self) -> bool {
            true
        }
        fn over_snowflake(&self) -> bool {
            false
        }
        fn address(&self) -> String {
            "/onion3/stand-in".into()
        }
        fn probe(&self, _: Duration) -> impl std::future::Future<Output = Result<Duration, String>> + Send {
            self.probes.fetch_add(1, Ordering::SeqCst);
            async { Err("tor operation timed out: Failed to obtain hidden service circuit".to_string()) }
        }
        fn act(&self, _: health::Action) -> impl std::future::Future<Output = (health::Outcome, String)> + Send {
            self.acts.fetch_add(1, Ordering::SeqCst);
            async { (health::Outcome::Ok, "done".to_string()) }
        }
    }

    /// The old watcher of a host rebuilt between its look at the generation
    /// and its look at the service takes no action on the old service, and
    /// stops: before, it went on to rebuild the service, or restart Tor,
    /// beside the new host. The same run with no rebuild acts after the
    /// third failed test.
    #[tokio::test(start_paused = true)]
    async fn a_watcher_whose_host_was_rebuilt_takes_no_action() {
        for (rebuild_at, acts) in [(u32::MAX, true), (3, false)] {
            let shared = Arc::new(Shared::default());
            let probes = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let counted = Arc::new(std::sync::atomic::AtomicU32::new(0));
            let s = StandIn {
                shared: shared.clone(),
                rebuild_at,
                rebuilt: std::sync::atomic::AtomicBool::new(false),
                probes: probes.clone(),
                acts: counted.clone(),
            };
            let (tx, _rx) = mpsc::channel(64);
            let clock: Arc<dyn Clock> = Arc::new(node_api::ManualClock::at(1_000_000));
            let w = tokio::spawn(watch_onion(s, shared.clone(), tx, clock, shared.generation(), false));
            let ended = tokio::time::timeout(Duration::from_secs(30 * 60), w).await.is_ok();
            assert!(probes.load(Ordering::SeqCst) >= 3, "tested");
            assert_eq!(counted.load(Ordering::SeqCst) > 0, acts, "rebuilt at {rebuild_at}");
            assert_eq!(ended, !acts, "the old watcher stops; the current one runs on");
        }
    }

    /// A peer the holder removed stays removed through a rebuild, carried
    /// from the chain before or not, and so does an address dropped.
    /// Before, the rebuild carried it again and dialed it up to ten times.
    #[test]
    fn a_removed_peer_is_not_dialed_after_a_rebuild() {
        let addr = |p: PeerId, n: u8| -> Multiaddr { format!("/ip4/192.0.2.{n}/tcp/6529/p2p/{p}").parse().unwrap() };
        let (a, b, c) = (PeerId::random(), PeerId::random(), PeerId::random());
        let mut r = Redials::new(false, false);
        r.carried = vec![addr(a, 1), addr(b, 2), addr(c, 3)];
        r.added = vec![addr(a, 4)];
        r.forget(a);
        r.forget_addr(&addr(b, 2));
        r.reset(false, false, 1, &[addr(a, 5), addr(b, 2)]);
        assert_eq!(r.plan.targets.keys().copied().collect::<Vec<_>>(), vec![c], "only the peer left in");
        let fx = r.apply(plan::Event::Tick { up: BTreeSet::new(), tor_ready: true, proven: true, tor_generation: 0 });
        let dialed: Vec<PeerId> = fx
            .iter()
            .filter_map(|f| if let plan::Effect::Dial { peer, .. } = f { Some(*peer) } else { None })
            .collect();
        assert_eq!(dialed, vec![c]);
        assert!(r.carried.iter().all(|x| p2p::peer_of(x) == Some(c)));
    }

    /// NO_PEERS gives way to Tor's state only where Tor is the way: a
    /// rack's onion service shows Tor's state, its peers come over
    /// clearnet.
    #[test]
    fn tor_is_stuck_only_where_it_is_the_way() {
        use crate::sm::view::View;
        use node_api::status::TorState;
        // What a machine whose Tor lost its way shows: connecting again,
        // with the time it was lost.
        let lost = View { state: TorState::Bootstrapping, lost_since_unix: Some(5), ..Default::default() };
        assert!(tor_stuck_in(HostPlan::HomeTor, &lost, true));
        for plan in [
            HostPlan::Rack,
            HostPlan::RackBehindSentries,
            HostPlan::Devnet,
            HostPlan::HomeViaRelays,
            HostPlan::HomeWithoutTor,
        ] {
            assert!(!tor_stuck_in(plan, &lost, true), "{plan:?}: its peers don't come through Tor");
        }
        assert!(!tor_stuck_in(HostPlan::HomeTor, &lost, false), "Tor off");
        let connecting = View { state: TorState::Bootstrapping, ..Default::default() };
        assert!(!tor_stuck_in(HostPlan::HomeTor, &connecting, true), "still connecting, never lost");
    }

    /// A wake is a gap between two ticks less the task's own work: a slow
    /// task is no wake; a sleep while it waited on the host is one where
    /// the monotonic clock stopped; a sleep while it waited, as before.
    #[test]
    fn a_slow_task_is_no_wake_and_a_sleep_while_busy_is_one() {
        let s = Duration::from_secs;
        let (t0, w0) = (Instant::now(), std::time::SystemTime::now());
        let mut c = WakeClock::new(t0, w0);
        c.busy(t0);
        assert_eq!(c.tick(t0 + s(91), w0 + s(91)), None, "busy 90 s, no sleep");
        let mut c = WakeClock::new(t0, w0);
        c.busy(t0);
        c.idle(t0 + s(1));
        assert_eq!(c.tick(t0 + s(2), w0 + s(1802)), Some(1_800_000), "asleep while busy, the monotonic clock stopped");
        let mut c = WakeClock::new(t0, w0);
        assert_eq!(c.tick(t0 + s(1), w0 + s(901)), Some(900_000), "asleep while waiting");
        assert_eq!(c.tick(t0 + s(2), w0 + s(902)), None, "the next tick");
    }

    /// `tor_stuck` builds its Tor view without the attempts the status
    /// adds when the connect machine lists none (`api.rs`); the attempts
    /// never change whether `tor.use` is stuck (Blocked and Failed both
    /// are), so the two agree.
    #[test]
    fn the_attempts_never_change_whether_tor_is_stuck() {
        use node_api::display::tor_use;
        use node_api::status::{TorAttempt, TorView};
        let attempts = |state: &str| vec![TorAttempt { state: state.into(), ..TorAttempt::default() }];
        for state in ["OFF", "BOOTSTRAPPING", "READY", "BLOCKED", ""] {
            for network in [None, Some("OFFLINE"), Some("PORTAL")] {
                for lost in [None, Some(5)] {
                    for (relays, here) in [(None, None), (Some(true), None), (None, Some(true))] {
                        for mode in ["home", "rack"] {
                            let t = TorView {
                                enabled: true,
                                state: state.into(),
                                network_state: network.map(str::to_string),
                                lost_since_unix: lost,
                                relays_fallback: relays,
                                without_tor_here: here,
                                ..TorView::default()
                            };
                            let bare = tor_use(&t, mode).stuck();
                            for a in ["failed", "trying", "connected"] {
                                let with = TorView { attempts: attempts(a), ..t.clone() };
                                assert_eq!(tor_use(&with, mode).stuck(), bare, "{t:?} with {a}");
                            }
                        }
                    }
                }
            }
        }
    }

    /// A sleep shows on one clock or the other: macOS stops the monotonic
    /// clock while asleep, the wall clock goes on. A wall clock that steps
    /// back reads as no gap.
    #[test]
    fn a_wake_is_a_gap_of_a_minute_on_either_clock() {
        let s = Duration::from_secs;
        assert_eq!(wake_gap(s(1), Some(s(1))), None);
        assert_eq!(wake_gap(s(1), Some(s(59))), None);
        assert_eq!(wake_gap(s(1), Some(s(1801))), Some(1_800_000), "asleep: the wall clock moved");
        assert_eq!(wake_gap(s(901), Some(s(901))), Some(900_000), "both clocks moved");
        assert_eq!(wake_gap(s(1), None), None, "the wall clock stepped back");
    }

    /// P2P-01: the empty-mesh alert said the node's own vote reached the
    /// network only through sync, "from an hour before the close", which
    /// it never measured (flood publishing sends it to every subscribed
    /// peer, in the mesh or not; and others ask for votes from 15 minutes
    /// before the close). It says what it saw, and of the node's own vote
    /// only what its last publish showed.
    #[test]
    fn the_empty_mesh_alert_says_only_what_it_saw() {
        let none = mesh_alert_words(3, 12, None);
        assert!(none.starts_with("3 peers are connected, but none has been in this validator's votes mesh for 12"));
        assert!(!none.contains("vote went") && !none.contains("hour before"), "{none}");
        assert!(none.ends_with("If it lasts for hours, restart the validator: stop it, wait a minute, start it"));
        let sent = mesh_alert_words(3, 12, Some(VoteSent::Sent));
        assert!(sent.contains("Its last vote went out to connected peers that take votes"), "{sent}");
        assert!(!sent.contains("only when they ask"), "{sent}");
        let lost = mesh_alert_words(3, 12, Some(VoteSent::NoPeer));
        assert!(lost.contains("found no connected peer that takes votes"), "{lost}");
        assert!(lost.contains("from 15 minutes before the window closes"), "{lost}");
    }

    #[test]
    fn a_peer_has_one_history_request_in_flight() {
        let set: Mutex<HashSet<PeerId>> = Mutex::default();
        let p = PeerId::random();
        let h = SyncRequest::History { history_root: [1; 32], history_count: 9, from_leaf: 0, max_leaves: 9 };
        let bytes = wire::encode_request(&h).unwrap();
        set.lock().unwrap().insert(p);
        let a = serve(&Echo, &set, p, p2p::SyncProtocol::History, &bytes);
        assert_eq!(wire::decode_answer(&h, &a).unwrap(), SyncAnswer::Refused(RefusedReason::Busy));
        // Another peer is served, and its slot is freed after.
        let q = PeerId::random();
        let a = serve(&Echo, &set, q, p2p::SyncProtocol::History, &bytes);
        assert!(matches!(wire::decode_answer(&h, &a).unwrap(), SyncAnswer::History { .. }));
        assert!(!set.lock().unwrap().contains(&q));
    }

    /// The speed test's ways: the node's first, then Snowflake and obfs4,
    /// each a pass on a client of its own in the test's folder, unless the
    /// node goes that way already (`SAME_AS_NODE`), there is no lyrebird to
    /// run it (`NO_LINE`), or Snowflake would have to go through the
    /// holder's proxy (`PROXY`; obfs4 goes through it).
    #[test]
    fn the_speed_test_s_ways() {
        use node_api::torspeed as ts;
        use p2p::tor::speed::Pass;
        let built_in = crate::bridges::built_in();
        let lyrebird = Some(std::path::PathBuf::from("lyrebird"));
        let mut s = p2p::tor::TorSettings::in_dir(std::env::temp_dir().join("speed-ways").join("tor"));
        let folder = p2p::tor::speed::test_folder(&s.state_dir);
        let (ways, passes) = speed_ways(&s, built_in, lyrebird.clone());
        assert_eq!(ways.iter().map(|w| w.way).collect::<Vec<_>>(), ts::WAYS);
        assert!(ways.iter().all(|w| w.skip.is_none()));
        assert_eq!(ways[0].path, None, "the node's own way, read as the test ends");
        assert!(matches!(passes[0], Pass::Node));
        for (i, kind) in [(1, "snowflake"), (2, "obfs4")] {
            assert_eq!(ways[i].path, Some((ts::REACH_BRIDGE.to_string(), Some(kind.to_string()), false)));
            let Pass::Bridge { transport, lines, folder: own, .. } = &passes[i] else {
                panic!("{kind}: not a bridge pass")
            };
            assert_eq!(transport, kind);
            assert_eq!(lines, &built_in.bridges[kind]);
            assert_eq!(own, &folder.join(kind));
        }
        // The node on Snowflake already.
        s.bridges = built_in.bridges["snowflake"].clone();
        let (ways, passes) = speed_ways(&s, built_in, lyrebird.clone());
        assert_eq!((ways[1].skip, ways[2].skip), (Some(ts::SAME_AS_NODE), None));
        assert!(matches!(passes[1], Pass::Skip(ts::SAME_AS_NODE)));
        // Behind a proxy: Snowflake can't, obfs4 goes through it.
        s.bridges.clear();
        s.outbound_proxy = Some("socks5://192.0.2.1:1080".into());
        let (ways, passes) = speed_ways(&s, built_in, lyrebird);
        assert_eq!((ways[1].skip, ways[2].skip), (Some(ts::STOP_PROXY), None));
        assert!(matches!(passes[1], Pass::Skip(ts::STOP_PROXY)));
        assert!(ways[2].path.as_ref().is_some_and(|p| p.2), "obfs4 through the proxy");
        // No lyrebird beside the program.
        let (ways, passes) = speed_ways(&s, built_in, None);
        assert_eq!((ways[1].skip, ways[2].skip), (Some(ts::STOP_NO_LINE), Some(ts::STOP_NO_LINE)));
        assert!(matches!(passes[2], Pass::Skip(ts::STOP_NO_LINE)));
    }

    /// With two hosts, the node's vote being due quiets the carry check
    /// whichever host installed it last: both slots read the flag, and
    /// clearing it clears both.
    #[test]
    fn both_hosts_slots_read_that_the_vote_is_due() {
        let mut c = node_api::config::Config::defaults(node_api::config::Mode::Home);
        c.format = node_api::config::CONFIG_FORMAT;
        c.tor.enabled = Some(false);
        let dir = std::env::temp_dir().join(format!("node-net-vote-due-{}", std::process::id()));
        let params = NetParams {
            network: node_api::NetworkParams::devnet("nettest").unwrap(),
            config: c.validate().unwrap(),
            data: node_api::DataDir::new(&dir),
            clock: Arc::new(node_api::ManualClock::at(1_794_000_000)),
            tor: None,
        };
        let n = P2pNetwork::new(params).unwrap();
        n.set_vote_due(Arc::new(|| true));
        assert!(n.shared.vote_due() && n.onion_shared.vote_due());
        n.clear_vote_due();
        assert!(!n.shared.vote_due() && !n.onion_shared.vote_due());
    }
}
