//! The ports between the node's parts (ARCHITECTURE.md, "Interfaces").
//!
//! | Port | Implemented by (lane) | Used by |
//! | --- | --- | --- |
//! | [`Clock`](crate::Clock) | node-api (system, devnet, manual) | everything |
//! | [`Store`] | node-core (`node::store::FileStore`) | node-core |
//! | [`Signer`] | node-core (`node::signer::KeystoreSigner`) | node-core, the CLI |
//! | [`DataSource`] | dual-checked (`node_compute::EthSource`, `node_compute::ReplaySource`) | node-core |
//! | [`Compute`] | dual-checked (`node_compute::DualCompute`) | node-core |
//! | [`Network`] | net (`node_net::P2pNetwork`) | node-core |
//! | [`InboundValidator`], [`SyncServer`], [`HistoryPeers`] | node-core | net, dual-checked |
//! | [`Comparator`] | Historical comparison fixtures | node-core |
//! | [`ChainDays`] | node-core (`node::chain_days::Feed`, the chain's TDH day bridge) | node-core |
//! | [`StatusApi`] | node-core | ui (HTTP server), cli (`status`) |
//!
//! All are synchronous and `Send + Sync`; see the crate documentation.

use crate::gate::SignableRoot;
use crate::network::NetworkParams;
use crate::status::{
    ControlCommand, ControlReply, CycleDetail, CycleRecord, KeysView, NetworkView, OnionView, StatusSnapshot,
};
use crate::sync::{SyncAnswer, SyncRequest};
use crate::types::{
    Address, Alert, ComputedCycle, ComputedRecords, Cutoff, CycleHeader, HistoryKind, IdentityWeights, KeyInfo,
    SourceEvidence, WaitReason,
};
use crate::{PortError, B32};
use protocol::messages::{
    CompareReport, CompareReportBody, CycleReport, CycleReportBody, History, Message, NotSignedReason, Vote,
};
use std::sync::Arc;
use std::time::Duration;

// ------------------------------------------------------------------ Store

/// The kinds of protocol object the Store keeps per cycle, as CE bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObjectKind {
    /// Every valid vote received or made (raw: merges need them, P53 §9.1).
    Vote,
    /// Certificates this node made (assembled, or merged with a peer's),
    /// and the ones it holds as a day's record: the join's agreed one, a
    /// missed day's final one once published again. A data folder written
    /// before received certificates were kept apart holds those that
    /// verified here too.
    Certificate,
    /// CycleReports.
    CycleReport,
    /// CompareReports.
    CompareReport,
    /// Evidence naming the cycle.
    Evidence,
    /// Certificates received from peers that verified, kept apart
    /// from this node's own so a restart knows which is which (a peer's
    /// final certificate was taken up again as this node's own).
    ReceivedCertificate,
}

/// Node-wide state kept as one value each.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BookKind {
    /// Every valid grant held (CE `Grant` list).
    Grants,
    /// The lease book: last in-window vote per account.
    Lease,
    /// The exclusion book: incidents with their steps and lengths, kept
    /// past their evidence (P53 §13.1).
    Exclusions,
    /// Alerts.
    Alerts,
    /// The node's own settings changed at run time (pause, acknowledged
    /// alerts).
    Settings,
}

/// The node's persistent state (ARCHITECTURE.md, "Store"). Every write is
/// durable when it returns: a temporary file, flushed, renamed over the old
/// one, the directory flushed. A crash leaves the old value or the new one.
pub trait Store: Send + Sync {
    /// A cycle's record.
    fn cycle(&self, day: u32) -> Result<Option<CycleRecord>, PortError>;
    /// Writes a cycle's record.
    fn put_cycle(&self, record: &CycleRecord) -> Result<(), PortError>;
    /// A cycle's record and its state ([`crate::sm::cycle`]) as written
    /// beside it, as JSON: a state this build cannot read is left to the
    /// caller, which falls back to the record's own fields. `None` for a
    /// record written before the state was. Required of every store: one
    /// that dropped the state would make every restart forget it.
    fn cycle_with_state(&self, day: u32) -> Result<Option<(CycleRecord, Option<serde_json::Value>)>, PortError>;
    /// Writes a cycle's record and its state in one write, so the two never
    /// disagree on disk. [`Store::cycle`] reads the record alone.
    fn put_cycle_with_state(&self, record: &CycleRecord, state: &crate::sm::cycle::Cycle) -> Result<(), PortError>;
    /// The days with a record, ascending.
    fn cycle_days(&self) -> Result<Vec<u32>, PortError>;
    /// Keeps a protocol object of a cycle. `false` if already held (by the
    /// keccak256 of its bytes).
    fn put_object(&self, day: u32, kind: ObjectKind, ce: &[u8]) -> Result<bool, PortError>;
    /// The objects of a kind held for a cycle, in the order first kept.
    fn objects(&self, day: u32, kind: ObjectKind) -> Result<Vec<Vec<u8>>, PortError>;
    /// The newest `max` objects of a kind held for a cycle, newest first:
    /// what a sync answer reads, so that it never loads a whole directory
    /// it does not send (B110). A store that lists its objects without
    /// reading them reads only these.
    fn newest_objects(&self, day: u32, kind: ObjectKind, max: usize) -> Result<Vec<Vec<u8>>, PortError> {
        let mut all = self.objects(day, kind)?;
        all.reverse();
        all.truncate(max);
        Ok(all)
    }
    /// Keeps a Roster object under its root.
    fn put_roster(&self, roster_root: &B32, ce: &[u8]) -> Result<(), PortError>;
    /// A Roster object by its root.
    fn roster(&self, roster_root: &B32) -> Result<Option<Vec<u8>>, PortError>;
    /// Keeps the weights a computed cycle gives the next.
    fn put_weights(&self, weights: &IdentityWeights) -> Result<(), PortError>;
    /// The weights computed for cycle `day` (which weigh `day + 1`).
    fn weights(&self, day: u32) -> Result<Option<IdentityWeights>, PortError>;
    /// Writes a book.
    fn put_book(&self, book: BookKind, bytes: &[u8]) -> Result<(), PortError>;
    /// Reads a book.
    fn book(&self, book: BookKind) -> Result<Option<Vec<u8>>, PortError>;
    /// Drops objects and weights of cycles before `keep_from` (records and
    /// books stay: P53 §13.1 keeps incidents longer than evidence).
    fn prune(&self, keep_from: u32) -> Result<(), PortError>;
    /// Sets cycle `day`'s record and weights aside under `tag`, kept and
    /// never read again: the record copied to `cycles/<day>.<tag>`, the
    /// weights moved to `weights/<day>.<tag>` (0.28.0: a day an older
    /// release computed under another TDH rule than the one in force,
    /// `node::stale_rule`). The record stays in place for the caller to
    /// write anew. Unsupported by default.
    fn set_aside_cycle(&self, day: u32, tag: &str) -> Result<(), PortError> {
        let _ = (day, tag);
        Err(PortError::Refused("this store sets nothing aside".into()))
    }
    /// Drops what the chain before held (the network D168), once, when the
    /// node first runs the next chain: every cycle record, every object
    /// (votes, certificates, reports, evidence), every Roster object and
    /// all weights, and the books named. The other books stay.
    fn drop_chain(&self, books: &[BookKind]) -> Result<(), PortError>;
}

// ----------------------------------------------------------------- Signer

/// Why a signer refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SignerError {
    /// The key's signer state records a higher cycle, or this cycle with
    /// another digest: signing would be a double vote (P53 §5.6).
    DoubleVote(String),
    /// The signer state is missing or unreadable (SIGNER_STATE).
    StateMissing(String),
    /// Another process holds the key's lock.
    Locked,
    /// No such key here.
    UnknownKey,
    /// The keystore could not be opened (password, format).
    Keystore(String),
    /// I/O.
    Io(String),
    /// Not built yet.
    NotYet(&'static str),
    /// The key was seen signing on another machine, and stays stopped
    /// until its holder resumes it (rc.7, ARCHITECTURE.md §4.1): the
    /// highest cycle it was seen to sign.
    KeyElsewhere(u32),
}

impl std::fmt::Display for SignerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignerError::DoubleVote(m) => write!(f, "refused, it would be a double vote: {m}"),
            SignerError::StateMissing(m) => write!(f, "signer state missing or unreadable: {m}"),
            SignerError::Locked => f.write_str("another process holds the key's lock"),
            SignerError::UnknownKey => f.write_str("no such key on this machine"),
            SignerError::Keystore(m) => write!(f, "keystore: {m}"),
            SignerError::Io(m) => write!(f, "i/o: {m}"),
            SignerError::NotYet(w) => write!(f, "not yet: {w}"),
            SignerError::KeyElsewhere(c) => {
                write!(f, "stopped: the key was seen signing cycle {c} on another machine, and waits for its holder")
            }
        }
    }
}

impl std::error::Error for SignerError {}

/// The node's validator keys (P53 §5). Votes only through
/// `keys::signer::SignerState::sign_vote`, over a [`SignableRoot`].
pub trait Signer: Send + Sync {
    /// The keys held.
    fn keys(&self) -> Result<Vec<KeyInfo>, SignerError>;
    /// Signs the vote for `root` with `key_id` under the key's OS lock, the
    /// signer record on disk before the signature leaves (P53 §5.6). A
    /// resend of the same digest is allowed.
    fn sign_vote(&self, key_id: &B32, root: &SignableRoot, grant_hash: &B32) -> Result<Vote, SignerError>;
    /// Signs a CycleReport body with `key_id`.
    fn sign_cycle_report(&self, key_id: &B32, day: u32, body: CycleReportBody) -> Result<CycleReport, SignerError>;
    /// Signs a CompareReport body with `key_id`.
    fn sign_compare_report(
        &self,
        key_id: &B32,
        day: u32,
        body: CompareReportBody,
    ) -> Result<CompareReport, SignerError>;
    /// Generates a key on this machine (IETF KeyGen from OS randomness),
    /// writes its keystore and an empty signer record (P53 §5.6: a fresh
    /// key cannot have signed).
    fn generate(&self, label: Option<&str>) -> Result<KeyInfo, SignerError>;
    /// The key's possession proof for `account` (P53 §5.1).
    fn pop(&self, key_id: &B32, account: &Address) -> Result<keys::bls::Signature, SignerError>;
    /// The key's statement that it runs on the machine whose peer ID is
    /// `peer_id` (its base58 text's bytes) on this signer's network, D156
    /// (`keys::bls::SecretKey::sign_peer_key`): a node that took its
    /// history from this machine shows which account runs it.
    fn sign_peer_key(&self, key_id: &B32, peer_id: &[u8]) -> Result<keys::bls::Signature, SignerError>;
    /// The highest cycle the key's signer state records, `None` if never.
    fn last_signed(&self, key_id: &B32) -> Result<Option<u32>, SignerError>;
    /// The key's signer record as it is on disk now: the highest cycle it
    /// signed and its digest, or for an empty record the last cycle it may
    /// not sign and no digest (rc.7: what a vote of this key seen elsewhere
    /// is judged against). Unknown by default.
    fn record(&self, key_id: &B32) -> Result<(u32, Option<B32>), SignerError> {
        let _ = key_id;
        Err(SignerError::NotYet("this signer keeps no record"))
    }
    /// Stops the key: it was seen signing cycle `seen_cycle` on another
    /// machine. Durable before this returns; every [`Signer::sign_vote`]
    /// with it is [`SignerError::KeyElsewhere`] until
    /// [`Signer::resume_key`], across restarts.
    fn stop_key(&self, key_id: &B32, seen_cycle: u32) -> Result<(), SignerError> {
        let _ = (key_id, seen_cycle);
        Err(SignerError::NotYet("this signer cannot stop a key"))
    }
    /// While the key is stopped, the highest cycle it was seen signing on
    /// another machine; `None` when it is not (and by default).
    fn key_stopped(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let _ = key_id;
        Ok(None)
    }
    /// The stop's second step, which blocks: never call it on the daily
    /// driver. It returns once no chain signature of the key is under way
    /// (`keys::signer::SignerState::settle_stop`): the stop's cycle, or
    /// `None` when the key isn't stopped. A signer with no chain signer has
    /// nothing to wait for (the default).
    fn settle_stop(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        self.key_stopped(key_id)
    }
    /// Where the key's stop stands, for the status: `Stopping` until
    /// [`Signer::settle_stop`] returns after it, `Stopped` after; `None`
    /// when the key isn't stopped. By default a stop is `Stopped` at once:
    /// no chain signer, nothing under way.
    fn stop_state(&self, key_id: &B32) -> Result<Option<keys::signer::StopState>, SignerError> {
        Ok(self.key_stopped(key_id)?.map(|seen_cycle| keys::signer::StopState::Stopped { seen_cycle }))
    }
    /// The holder's resume: the record is raised to refuse every cycle up
    /// to the one seen, then the stop removed. Returns the cycle the
    /// record refuses through, `None` when the key was not stopped.
    fn resume_key(&self, key_id: &B32) -> Result<Option<u32>, SignerError> {
        let _ = key_id;
        Ok(None)
    }
}

// ------------------------------------------------------------- DataSource

/// What a cycle's input waits for, or why it has none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DataError {
    /// Not yet: B_N + 1 not finalized, sources down, history still coming.
    Waiting(WaitReason, String),
    /// No result exists for the cycle (P53 §13.2): INPUT_INVALID,
    /// UNKNOWN_FORMAT, READS_MISSING. No vote; an AL2.
    NoResult(NotSignedReason, String),
    /// The port failed otherwise.
    Port(PortError),
}

impl From<PortError> for DataError {
    fn from(e: PortError) -> Self {
        DataError::Port(e)
    }
}

/// A cycle's input with its provenance.
#[derive(Clone, Debug)]
pub struct Prepared<I> {
    /// N.
    pub day: u32,
    /// The input; its type belongs to the data source and its compute.
    pub input: Arc<I>,
    /// How its history was obtained.
    pub kind: HistoryKind,
    /// B_N.
    pub cutoff: Cutoff,
    /// B_(N-1).
    pub previous_cutoff: Option<Cutoff>,
    /// Where the data came from; sets the vote's class.
    pub source: SourceEvidence,
    /// Protocol time at which B_N + 1 was finalized here (the late rule,
    /// P53 §10.2), as the clock vouched for it when the source first saw it
    /// final ([`crate::Clock::stamp_now`]).
    pub finalized_unix: u64,
    /// `finalized_unix` is the clock's own reading, taken while nothing
    /// vouched for the time. The node corrects it when it takes the input
    /// if the clock can't be checked at that moment, and takes it as it is
    /// on a checked clock. A stamp that isn't raw is always taken as it is.
    pub finality_raw: bool,
    /// Where the cycle's clusters come from (P26 §6.0): an input like the
    /// cutoff, which both TDH programs take as given. The events up to B_N
    /// (tdh-v1.4) unless the 6529 chain's identity switch says otherwise
    /// for the day ([`Consolidations`]).
    pub consolidation: tdh_core::consolidation::Source,
}

/// Each TDH day's consolidation source (P26 §6.0, tdh-v1.5), from the 6529
/// chain's identity switch: the events up to B_N before it, up to the
/// freeze block B_T on day C, the chain's membership at the day's record
/// height after it. A data source asks it for each day it prepares.
pub trait Consolidations: Send + Sync {
    /// Day `day`'s source; `Err` says what the day waits for (its
    /// membership not yet kept on this node).
    fn source_of(&self, day: u32) -> Result<tdh_core::consolidation::Source, String>;
}

/// The history the data source holds.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HistoryState {
    /// Nothing yet.
    #[default]
    Empty,
    /// A full check runs: blocks checked of blocks to check.
    Checking {
        /// Blocks checked.
        done: u64,
        /// Blocks to check.
        total: u64,
    },
    /// Waiting for D130's agreement and bundle from the node.
    AwaitingAgreement,
    /// A bundle imported, its cycle root not yet reproduced.
    Imported {
        /// The cycle of the agreement.
        day: u32,
    },
    /// Held and checked through `through` (B of the latest cycle).
    Held {
        /// How.
        kind: HistoryKind,
        /// The last block held.
        through: u64,
    },
}

/// D130's result, handed by the node to the data source: the agreed
/// history, the header of the STRONG certificate it belongs to, and the
/// bundle (from peers or a file).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AgreedImport {
    /// `protocol::reports::agreed_history`'s result.
    pub agreed: protocol::reports::AgreedHistory,
    /// The certificate's header: B_M, hash and timestamp for the anchor.
    pub header: CycleHeader,
    /// The bundle, in `eth::HistoryBundle`'s encoding.
    pub bundle: Vec<u8>,
    /// The running chain's NETWORK_ID, which the agreed root commits to
    /// (D168: chain 2's from its first day).
    pub network_id: B32,
}

/// The data source's state, for the status API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DataStatus {
    /// The light client's latest finalized execution block.
    pub anchor: Option<(u64, B32)>,
    /// When this node first saw a final block of that number, protocol
    /// time.
    pub anchor_unix: Option<u64>,
    /// That block's own time, when the source knows it (its beacon slot).
    pub anchor_block_unix: Option<u64>,
    /// While its polls fail: since when, and why in plain words.
    pub failing: Option<(u64, String)>,
    /// The history.
    pub history: HistoryState,
    /// Each server, with how its recent answers went.
    pub servers: Vec<ServerStatus>,
    /// The class a cycle prepared now would carry.
    pub class: Option<keys::digests::SourceClass>,
}

/// One server of [`DataStatus::servers`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerStatus {
    /// Its name.
    pub name: String,
    /// `execution`, `beacon`, `archive`, `own-execution`, `own-beacon`.
    pub role: String,
    /// `crate::status::SERVER_OK`, `SERVER_SLOW`, `SERVER_FAILING`,
    /// `SERVER_TOR_REFUSED` or `SERVER_NOT_ASKED`.
    pub state: String,
    /// Calls go through Tor.
    pub via_tor: bool,
    /// The last failure, in the client's words.
    pub last_error: Option<String>,
}

impl ServerStatus {
    /// Nothing has gone wrong with it (asked or not yet).
    pub fn healthy(&self) -> bool {
        self.state == crate::status::SERVER_OK || self.state == crate::status::SERVER_NOT_ASKED
    }
}

/// [`DataSource::connecting`]: the source has not reached Ethereum yet.
/// See `crate::status::ConnectingView`, which shows it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SourceConnecting {
    /// When it first asked, protocol time.
    pub since_unix: u64,
    /// Beacon servers asked so far.
    pub tried: u32,
    /// Beacon servers it can ask.
    pub of: u32,
    /// Rounds that ended without an answer.
    pub rounds: u32,
    /// When the next round starts, protocol time, while it waits.
    pub next_try_unix: Option<u64>,
    /// How the last round ended.
    pub last_error: Option<String>,
    /// Why the last round ended: `NOT_ASKED`, `NO_ANSWER`, `REFUSED` or
    /// `CHECKPOINT` (a newer checkpoint or an update is needed). `None`
    /// while the first round runs.
    pub why: Option<String>,
}

/// Why [`DataSource::confirm_agreed`] did not confirm an agreed history.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConfirmError {
    /// The root reproduced from the bundle is not the agreed root of `day`:
    /// the bundle was dropped, and the node asks its peers again.
    NotTheAgreedRoot {
        /// The agreement's cycle.
        day: u32,
    },
    /// No imported agreement: the node asks its peers again.
    NoAgreement {
        /// In the data source's words.
        detail: String,
    },
    /// The imported agreement is of cycle `held`, not the one confirmed:
    /// no verdict on either; the held one is confirmed when its own day is
    /// computed.
    OtherCycle {
        /// The cycle of the agreement held.
        held: u32,
        /// The cycle asked about.
        day: u32,
    },
    /// The store could not be read or written, or the bundle of a root that
    /// differed could not be dropped whole: no verdict on the history. When
    /// the drop got as far as letting go of the agreement, a later confirm
    /// says [`ConfirmError::NoAgreement`].
    Store {
        /// In the data source's words.
        detail: String,
    },
}

impl std::fmt::Display for ConfirmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfirmError::NotTheAgreedRoot { day } => write!(
                f,
                "the root reproduced from the bundle is not the agreed root of cycle {day}: the bundle is dropped"
            ),
            ConfirmError::OtherCycle { held, day } => write!(f, "the agreement is of cycle {held}, not {day}"),
            ConfirmError::NoAgreement { detail } | ConfirmError::Store { detail } => f.write_str(detail),
        }
    }
}

impl From<ConfirmError> for PortError {
    /// What callers read before the refusal was typed: a refusal for a
    /// root or a missing agreement, an invalid request for another cycle's,
    /// an I/O error for the store.
    fn from(e: ConfirmError) -> Self {
        match e {
            ConfirmError::Store { detail } => PortError::Io(detail),
            e @ ConfirmError::OtherCycle { .. } => PortError::Invalid(e.to_string()),
            other => PortError::Refused(other.to_string()),
        }
    }
}

/// A log of a listed contract as a data source reads it
/// ([`DataSource::eth_logs`], rule version 18): its emitter, its block,
/// Ethereum's block-wide `logIndex`, its topics and its whole data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EthLogRead {
    /// The emitting contract.
    pub account: [u8; 20],
    /// The block's number.
    pub block_number: u64,
    /// Ethereum's: the log's place across every receipt of its block.
    pub log_index: u64,
    /// Its topics, at most four.
    pub topics: Vec<B32>,
    /// Its whole data.
    pub data: Vec<u8>,
}

/// A finalized Ethereum block's head as a data source reads it
/// ([`DataSource::eth_head`], rule version 13).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthHeadRead {
    /// The block's number.
    pub number: u64,
    /// keccak256 of its header's RLP.
    pub hash: B32,
    /// Its header's state root.
    pub state_root: B32,
    /// Its header's receipts root.
    pub receipts_root: B32,
    /// Its header's timestamp: Ethereum's, in seconds.
    pub timestamp: u64,
}

/// What the prove route (`chain::eth_prove`, rule version 13) asks the
/// node's Ethereum source for: the data behind an account's, its slots' or
/// a receipt's proof at a finalized block, and the headers between a held
/// header and the block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthProofAsk {
    /// The block; `None` for a receipt's log, whose block is its
    /// transaction's (`tx`).
    pub number: Option<u64>,
    /// An account whose proof (and with `slots`, its slots' proofs) the
    /// answer carries.
    pub account: Option<[u8; 20]>,
    /// The account's storage slots whose proofs the answer carries.
    pub slots: Vec<B32>,
    /// Whether the answer carries the account's code at the block.
    pub code: bool,
    /// A transaction whose receipt's path the answer carries.
    pub tx: Option<B32>,
    /// The headers from this block down to the asked one, both included:
    /// the CHILD chain from a header the chain holds. `None` for none.
    pub headers_from: Option<u64>,
    /// A HISTORY reach's proof at its anchor, a header the chain holds:
    /// EIP-2935's history contract and its slot for the asked block
    /// (`number mod 8,191`).
    pub history: Option<EthSlotAt>,
    /// For a request from outside the node (API mode), the node's budget
    /// its reads take from ([`take_reads`]); `None` for the node's own.
    pub budget: Option<ReadBudget>,
}

/// The headers one read of the prove routes' budget covers: a batch's
/// most ([`ReadBudget`]).
pub const ETH_READ_BATCH: u64 = 25;

/// A node's reads of its Ethereum servers a minute for prove requests from
/// outside it (API mode's `POST /v1/eth/prove`, `[chain.eth_prove]
/// api_reads_per_minute`): one for the whole node, every request taking
/// from it, in fixed minute windows. A read is one call, or one batch of
/// up to [`ETH_READ_BATCH`] headers. The node's own reads (its floors, the
/// Ethereum head it attests, everything consensus asks) never take from
/// it, nor does the holder's own page: only an ask that carries it
/// ([`EthProofAsk::budget`]).
#[derive(Clone)]
pub struct ReadBudget(Arc<ReadBudgetState>);

struct ReadBudgetState {
    per_minute: u32,
    /// The minute (Unix ms / 60,000) and the reads taken in it.
    used: std::sync::Mutex<(u64, u64)>,
}

/// Why a [`ReadBudget`] took nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetRefusal {
    /// Fewer reads are left this minute than asked: the seconds until the
    /// next minute starts.
    Wait(u64),
    /// More reads than a whole minute's.
    TooMany,
}

impl ReadBudget {
    /// A budget of `per_minute` reads a minute.
    pub fn new(per_minute: u32) -> ReadBudget {
        ReadBudget(Arc::new(ReadBudgetState { per_minute, used: std::sync::Mutex::new((0, 0)) }))
    }

    /// Its reads a minute.
    pub fn per_minute(&self) -> u32 {
        self.0.per_minute
    }

    /// The reads left in the minute of `now_ms` (Unix ms).
    pub fn left_at(&self, now_ms: u64) -> u64 {
        let used = self.0.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let taken = if used.0 == now_ms / 60_000 { used.1 } else { 0 };
        u64::from(self.0.per_minute).saturating_sub(taken)
    }

    /// Takes `reads` in the minute of `now_ms`, all or none.
    ///
    /// # Errors
    ///
    /// [`BudgetRefusal::Wait`] when fewer are left this minute,
    /// [`BudgetRefusal::TooMany`] when no minute has that many.
    pub fn take_at(&self, reads: u64, now_ms: u64) -> Result<(), BudgetRefusal> {
        if reads > u64::from(self.0.per_minute) {
            return Err(BudgetRefusal::TooMany);
        }
        let minute = now_ms / 60_000;
        let mut used = self.0.used.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if used.0 != minute {
            *used = (minute, 0);
        }
        if used.1 + reads > u64::from(self.0.per_minute) {
            return Err(BudgetRefusal::Wait(((minute + 1) * 60_000 - now_ms).div_ceil(1_000)));
        }
        used.1 += reads;
        Ok(())
    }

    /// [`ReadBudget::take_at`] now.
    ///
    /// # Errors
    ///
    /// As [`ReadBudget::take_at`].
    pub fn take(&self, reads: u64) -> Result<(), BudgetRefusal> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        self.take_at(reads, now)
    }
}

impl PartialEq for ReadBudget {
    fn eq(&self, other: &ReadBudget) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ReadBudget {}

impl std::fmt::Debug for ReadBudget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReadBudget({} a minute)", self.0.per_minute)
    }
}

/// What a data source does before `reads` reads of its servers for `ask`:
/// takes them from the ask's budget when it carries one (a request from
/// outside the node), refused as the prove route words it: `busy: <s>`
/// (429, `Retry-After` s) when the minute's are used, `not_reachable: ...`
/// (409) for more than a minute's. An ask without one takes nothing.
///
/// # Errors
///
/// [`PortError::Refused`] as above; nothing taken.
pub fn take_reads(ask: &EthProofAsk, reads: u64) -> Result<(), PortError> {
    let Some(b) = &ask.budget else { return Ok(()) };
    b.take(reads).map_err(|r| match r {
        BudgetRefusal::Wait(s) => PortError::Refused(format!("busy: {s}")),
        BudgetRefusal::TooMany => PortError::Refused(format!(
            "not_reachable: this needs {reads} reads of Ethereum's servers, more than the {} a minute this node \
             gives requests from others; its cache of recent blocks grows from its own reads, so try again shortly",
            b.per_minute()
        )),
    })
}

/// An account's storage slot at a block, whose proofs an
/// [`EthProofAsk`] asks for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EthSlotAt {
    /// The block.
    pub number: u64,
    /// The account.
    pub account: [u8; 20],
    /// The slot.
    pub slot: B32,
}

/// A receipt's place and its path in its block's receipts trie.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthReceiptPath {
    /// The transaction's index in its block: the receipt's trie key.
    pub tx_index: u16,
    /// The nodes from the trie's root to the receipt's leaf, the leaf last.
    pub nodes: Vec<Vec<u8>>,
}

/// The source's answer to an [`EthProofAsk`], each piece checked against
/// the block's header before it is given: the header linked by parent
/// hashes to the source's finalized anchor, the proofs against its state
/// root, the code against the account's codeHash, the receipts' path
/// against its receiptsRoot (rebuilt from every receipt of the block).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EthProofInputs {
    /// The block's number.
    pub number: u64,
    /// The source's finalized block when it answered.
    pub finalized: u64,
    /// The block's header, its RLP.
    pub header: Vec<u8>,
    /// `headers_from`'s chain: the headers' RLP from that block down to
    /// this one, both included; empty when not asked.
    pub chain: Vec<Vec<u8>>,
    /// The account's proof (eth_getProof's accountProof), root first.
    pub account_proof: Vec<Vec<u8>>,
    /// Each asked slot's proof, in the ask's order.
    pub storage_proofs: Vec<Vec<Vec<u8>>>,
    /// The account's code, when asked (empty for none).
    pub code: Option<Vec<u8>>,
    /// The asked transaction's receipt path, when asked.
    pub receipt: Option<EthReceiptPath>,
    /// With `history` asked: its account's proof at its block
    /// (eth_getProof's accountProof), root first.
    pub history_account: Vec<Vec<u8>>,
    /// With `history` asked: its slot's proof, root first.
    pub history_slot: Vec<Vec<u8>>,
}

/// A data source's [`DataSource::eth_proof_inputs`], as the node hands it
/// to the prove route.
pub type EthProofsFn = std::sync::Arc<dyn Fn(&EthProofAsk) -> Result<EthProofInputs, PortError> + Send + Sync>;

/// A data source's finalized Ethereum block number now, as the node hands
/// it to the prove routes (`state_oldest`); `None` before it has one.
pub type EthFinalizedFn = std::sync::Arc<dyn Fn() -> Option<u64> + Send + Sync>;

/// Whether a data source's servers prove state across the blocks the prove
/// routes offer, from the finalized block back to `stateOldest` (the
/// finalized block less `[ethereum] state_keep_blocks`), as their
/// `eth_getProof` asks ([`DataSource::eth_proof_window`]). A server whose
/// proof window misses part of it (reth's `--rpc.eth-proof-window`, 0 by
/// default and counted from its head; geth's default full node, about 128
/// blocks) refuses those account and slot requests, 409 `state_not_held`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProofWindow {
    /// Not known yet: no finalized block, not asked yet, or no server
    /// answered.
    #[default]
    Unknown,
    /// A server proved an account at the oldest block offered, so across
    /// the whole range.
    Covers,
    /// The oldest block offered refused for pruned state, but the finalized
    /// block proves: the window covers the newer part of the range only.
    Partial,
    /// Both refused for pruned state: no block offered proves.
    Short,
}

impl ProofWindow {
    /// As `GET /api/v1/chain/id/eth/held`'s `proofWindow` names it.
    pub fn word(self) -> &'static str {
        match self {
            ProofWindow::Unknown => "unknown",
            ProofWindow::Covers => "ok",
            ProofWindow::Partial => "partial",
            ProofWindow::Short => "short",
        }
    }
}

/// A data source's [`ProofWindow`] now, as the node hands it to the prove
/// routes; it never waits on a server.
pub type EthWindowFn = std::sync::Arc<dyn Fn() -> ProofWindow + Send + Sync>;

/// A data source's reads for the prove routes: its proofs
/// ([`DataSource::eth_proof_inputs`]), its finalized block
/// ([`DataSource::latest_finalized`]) and whether its servers prove state
/// there ([`DataSource::eth_proof_window`]).
#[derive(Clone)]
pub struct EthProofReads {
    /// The proofs a request asks for.
    pub proofs: EthProofsFn,
    /// The finalized block now.
    pub finalized: EthFinalizedFn,
    /// Whether the servers prove state at the finalized block.
    pub window: EthWindowFn,
}

/// Ethereum, as the node needs it (P53 §11). Implementations: the eth
/// crate's checked reads (`EthSource`), a devnet's replay (`ReplaySource`).
pub trait DataSource: Send + Sync {
    /// The input type its [`Compute`] takes.
    type Input: Send + Sync + 'static;

    /// Starts what needs no server: the configuration's checks, the store,
    /// the history mode. Resumable. It asks no server (B118: with Tor
    /// blocked the light client's first answers never came, and the node
    /// stopped before its page came up); an error here is one that waiting
    /// does not fix.
    fn start(&self) -> Result<(), PortError>;

    /// Follows finality: ingests and checks up to the latest finalized
    /// block. Cheap when nothing is new. Feeds the clock's references.
    /// The first polls also start the light client from the checkpoint,
    /// trying the servers again with a growing pause until one answers
    /// ([`DataSource::connecting`] says how it goes).
    fn poll(&self, now: u64) -> Result<DataStatus, PortError>;

    /// Cycle N's input once B_N + 1 is finalized and every check passed.
    fn cycle_input(&self, day: u32) -> Result<Prepared<Self::Input>, DataError>;

    /// Cycle N's input once more, for a 6529 chain TDH day this node's
    /// chain never got (the backfill of the TDH days the chain lacks): built
    /// from what the source keeps alone, asking no server, reading no
    /// anchor and no clock, and only as `kind`, the history kind the node's
    /// own record of the cycle names. Only a kind the chain may take its day
    /// from: a full check, or the network's agreement past the agreed day.
    /// Refused by a source that keeps no history (the default).
    fn past_input(&self, day: u32, kind: HistoryKind) -> Result<Prepared<Self::Input>, DataError> {
        let _ = kind;
        Err(DataError::Port(PortError::Refused(format!("this data source doesn't build cycle {day}'s input again"))))
    }

    /// Whether `(number, hash)` is a canonical mainnet block, checked with
    /// this source (a grant's refBlock, P53 §7.3). `Ok(false)` only when
    /// shown non-canonical; unknown is an error.
    fn block_is_canonical(&self, number: u64, hash: &B32) -> Result<bool, PortError>;

    /// The latest finalized block: a new grant's refBlock.
    fn latest_finalized(&self) -> Result<(u64, B32), PortError>;

    /// Rule version 13's reading of Ethereum: the chain id this source
    /// reads and the class of its finality (1 its own node checked against
    /// its light client, 2 its light client), `None` while it holds no
    /// finalized anchor. By default none: such a source signs no head.
    fn eth_chain(&self) -> Option<(u64, u8)> {
        None
    }

    /// Rule version 13's reading of a finalized block's head: its number,
    /// hash and the state root, receipts root and timestamp of its header,
    /// once keccak256 of the header's RLP links to the finalized anchor by
    /// parent hashes. `Ok(None)` for a block above the anchor. By default
    /// unavailable.
    fn eth_head(&self, number: u64) -> Result<Option<EthHeadRead>, PortError> {
        Err(PortError::Unavailable(format!("this data source reads no Ethereum head (block {number})")))
    }

    /// Rule version 18's reading of the listed contracts' logs: every log
    /// `accounts` emitted in the finalized blocks `from..=to`, each block's
    /// receipts checked against its header linked to the finalized anchor.
    /// `Ok(None)` while `to` is above the anchor. By default unavailable.
    fn eth_logs(&self, from: u64, to: u64, accounts: &[[u8; 20]]) -> Result<Option<Vec<EthLogRead>>, PortError> {
        let _ = accounts;
        Err(PortError::Unavailable(format!("this data source reads no Ethereum logs (blocks {from} to {to})")))
    }

    /// The prove route's data ([`EthProofAsk`]), each piece checked before
    /// it is given ([`EthProofInputs`]), from this source's own servers. By
    /// default unavailable.
    fn eth_proof_inputs(&self, ask: &EthProofAsk) -> Result<EthProofInputs, PortError> {
        let _ = ask;
        Err(PortError::Unavailable("this data source reads no Ethereum proofs".into()))
    }

    /// Whether this source's servers prove state at its finalized block
    /// ([`ProofWindow`]), as last asked; never waits on a server. By
    /// default unknown.
    fn eth_proof_window(&self) -> ProofWindow {
        ProofWindow::Unknown
    }

    /// The history held.
    fn history_state(&self) -> HistoryState;

    /// While the source has not reached Ethereum yet: what it tried, and
    /// when it tries again (B118). `None` once it has, and for a source
    /// that needs no server (a devnet's replay).
    fn connecting(&self) -> Option<SourceConnecting> {
        None
    }

    /// Whether the source's store is open, so a history taken from the
    /// network can go into it. A node starts no join while it isn't. True
    /// by default.
    fn store_ready(&self) -> bool {
        true
    }

    /// A lasting problem of the source that needs its holder (a store that
    /// won't open), in words: the node raises DATA_STORE while there is
    /// one. None by default.
    fn trouble(&self) -> Option<String> {
        None
    }

    /// This source's run is over: it lets go of what it holds open (a
    /// store's lock above all), so that a source made after it in the same
    /// process can open the same files, as the move to the next chain does,
    /// while threads of the run before may still hold this one. A source
    /// closed opens nothing again.
    ///
    /// # Errors
    ///
    /// What it holds is still in use after a wait (a check under way): the
    /// caller ends the process, which lets go of everything.
    fn close(&self) -> Result<(), PortError> {
        Ok(())
    }

    /// A scan of blocks under way while the history is not held (B82): the
    /// blocks done and the blocks to do, both counted from the history's
    /// first block, as [`HistoryState::Checking`] counts them. Also while
    /// an imported agreement waits for its root and the source reads the
    /// blocks after it, which [`HistoryState::Imported`] does not count.
    /// `None` when no such scan runs, and by default.
    fn scan_progress(&self) -> Option<(u64, u64)> {
        None
    }

    /// D130 step 7: the history this node is about to take from peers ends
    /// at block `through` (the agreed certificate's B_N), so the source may
    /// check the blocks after it while the history downloads (rc.8 join
    /// speed). A hint: [`DataSource::import_agreed`] checks everything, and
    /// a wrong one costs reads only. Ignored by default.
    fn history_coming(&self, through: u64) {
        let _ = through;
    }

    /// While the scan of [`DataSource::scan_progress`] links block headers
    /// down from the finalized anchor, before it reads any block (B101: the
    /// count of blocks read stood at 0 for 7 to 13 minutes): the headers
    /// linked so far and the headers to link. `None` once they are linked,
    /// when no scan runs, and by default.
    fn scan_headers(&self) -> Option<(u64, u64)> {
        None
    }

    /// Check a peer download before importing it. Only the contents of the
    /// candidate are tested here. A local store or release-policy refusal
    /// must never cause another peer to be tried. The import still checks
    /// the entire agreement independently.
    fn check_history_bundle(&self, history: &History, header: &CycleHeader, bytes: &[u8]) -> Result<(), PortError> {
        let invalid = |e: eth::Error| PortError::Invalid(e.to_string());
        let mut bundle = eth::history::HistoryBundle::decode(bytes).map_err(invalid)?;
        // Two cutoffs can have the same leaves. As on import, use the
        // agreed cutoff after checking the bundle's own internal consistency.
        let proven = eth::history::ProvenHistory {
            cut_number: header.cutoff_number,
            cut_hash: header.cutoff_hash.into(),
            cut_timestamp: header.cutoff_timestamp,
            history: eth::HistoryCommitment { root: history.root.into(), count: history.count },
        };
        bundle.through = proven.cut_number;
        bundle.through_hash = proven.cut_hash;
        bundle.through_timestamp = proven.cut_timestamp;
        eth::history::anchor_bundle(bundle, &proven).map(|_| ()).map_err(invalid)
    }

    /// D130: anchors `import.bundle` to the agreed history and starts the
    /// store from it. The input of `import.agreed.cycle_day` then comes
    /// back from [`DataSource::cycle_input`] with kind `NetworkAgreed`,
    /// unconfirmed: not signable until [`DataSource::confirm_agreed`].
    fn import_agreed(&self, import: AgreedImport) -> Result<(), PortError>;

    /// D130 step 3: the node reproduced the agreed cycle's root from the
    /// bundle (`reproduced` is the root it computed, which must equal the
    /// agreement's). From here every later day is checked here. Any other
    /// root drops the bundle ([`ConfirmError::NotTheAgreedRoot`]).
    fn confirm_agreed(&self, day: u32, reproduced: &B32) -> Result<(), ConfirmError>;

    /// The state, for the status API.
    fn status(&self) -> DataStatus;

    /// A page of `sync/history` (D130, ARCHITECTURE.md §3.5) for a peer
    /// that is joining: the bytes of the bundle whose leaves hash to
    /// `history`, for leaves `from_leaf .. from_leaf + max_leaves` (fewer
    /// only on the last page; the first page starts with the bundle's
    /// header, the last ends with its trailing hash, so the pages'
    /// bytes concatenated are the bundle in `eth::HistoryBundle`'s
    /// encoding), and whether more pages follow.
    ///
    /// The node answers an error as `Refused`: `Unavailable` as `Busy` (ask
    /// again: the source is preparing the pages, or its own work holds its
    /// store), `Invalid` as `Invalid`, any other as `NotHeld`.
    ///
    /// The default serves nothing, for a source that holds no history to
    /// serve (the tests'). Mainnet's source serves from its store, the
    /// devnet's replay what it replays. On the live network (2026-11-02)
    /// every mainnet node refused: only the replay implemented this.
    fn history_page(&self, history: &History, from_leaf: u64, max_leaves: u32) -> Result<(Vec<u8>, bool), PortError> {
        let _ = (history, from_leaf, max_leaves);
        Err(PortError::Refused("this data source serves no history bundle".into()))
    }
}

// ---------------------------------------------------------------- Compute

/// What compute is told besides the input.
#[derive(Clone, Debug)]
pub struct ComputeContext {
    /// The network: the root binds its NETWORK_ID, and only a devnet signs
    /// replayed cycles.
    pub network: NetworkParams,
    /// Devnet faults (empty on mainnet; ignored there whatever they say).
    pub faults: crate::devnet::DevnetFaults,
    /// The optional Python reference: (interpreter, reference directory,
    /// timeout).
    pub python: Option<(String, std::path::PathBuf, Duration)>,
}

/// A computed cycle and the gate's verdict on it.
#[derive(Clone, Debug)]
pub struct Computed {
    /// The cycle.
    pub cycle: ComputedCycle,
    /// A [`SignableRoot`], or why not: DUAL_RUN_MISMATCH; for an
    /// unchecked history no reason (`None`): the record says UNCHECKED and
    /// no key signs.
    pub signable: Result<SignableRoot, Option<NotSignedReason>>,
}

/// The result of computing one cycle.
#[derive(Clone, Debug)]
pub enum ComputeOutcome {
    /// A result, and the gate's verdict.
    Computed(Box<Computed>),
    /// No result exists (INPUT_INVALID, P26 §3, §7.1, §8.7).
    NoResult(NotSignedReason, String),
}

/// TDH v1.4 with the dual run (P53 §4, D125).
pub trait Compute: Send + Sync {
    /// The data source's input type.
    type Input: Send + Sync + 'static;

    /// Computes cycle N: the Rust core and program B on the same input,
    /// every value compared; the trees, the cycle root, the diagnostics,
    /// the next cycle's weights; then the gate.
    fn compute(&self, prepared: &Prepared<Self::Input>, ctx: &ComputeContext) -> ComputeOutcome;

    /// A past cycle worked out once more, from [`DataSource::past_input`],
    /// for the 6529 chain's TDH day: both programs, one after the other,
    /// every value compared, the day's delegation events kept for the
    /// chain. Never signable, and nothing written. `Err`, with why, when the
    /// programs disagree or no result exists. Refused by default.
    fn recompute(&self, prepared: &Prepared<Self::Input>, ctx: &ComputeContext) -> Result<ComputedCycle, String> {
        let _ = (prepared, ctx);
        Err("this compute doesn't work a past cycle out again".into())
    }
}

// ---------------------------------------------------------------- Network

/// A gossip topic (P53 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum TopicKind {
    /// Votes.
    Votes,
    /// Grants.
    Grants,
    /// Certificates.
    Certs,
    /// CycleReports and CompareReports.
    Reports,
    /// Evidence.
    Evidence,
    /// T proofs (ignored in 0.1: no verifier is wired).
    Proofs,
    /// The signed release list (`docs/releases-feed.md`): not a protocol
    /// object. The network hands it to [`ReleaseFeed::offer`], never to the
    /// [`InboundValidator`], and delivers nothing to the node. Added in
    /// 0.1.0-rc.5; older nodes do not subscribe to it.
    Releases,
}

/// A peer, by its libp2p peer ID in base58. Never an address.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerRef(pub String);

/// How a home's onion host (the peer-to-peer release) names to the node a
/// peer that relayed it a message: `onion-host:<peer id>`, which is no peer
/// ID, so no request can reach it. The session host carries the home's own
/// messages and requests; a peer connected to both hosts must not see the
/// session host act on what it sent the onion host alone.
pub const ONION_HOST_FROM: &str = "onion-host:";

impl PeerRef {
    /// Whether this names a peer that relayed a message to a home's onion
    /// host ([`ONION_HOST_FROM`]). On such input alone the node and the
    /// release check do nothing the network can see: no request (a grant,
    /// a roster, the day's votes) and no republish. The same message
    /// usually reaches the session host too, and is acted on from there.
    pub fn via_onion_host(&self) -> bool {
        self.0.starts_with(ONION_HOST_FROM)
    }
}

/// A gossip verdict (P53 §8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Valid: deliver and forward.
    Accept,
    /// Not now (out of window, unknown grant pending a fetch): not
    /// forwarded, no penalty, a later copy is judged afresh.
    Ignore,
    /// Invalid (bad signature, bad encoding): the relayer loses score.
    Reject,
}

/// The receiver of signed release lists from peers (topic `releases`,
/// `docs/releases-feed.md`): the release check of `validator run`.
pub trait ReleaseFeed: Send + Sync {
    /// Judges an envelope (`releases.json` and its signature) from `from`:
    /// [`Verdict::Accept`] for a list signed by 6529 with a higher sequence
    /// than the one held (it is kept, and the network forwards it);
    /// [`Verdict::Ignore`] for the list already held, or past the sender's
    /// rate; [`Verdict::Reject`] for anything malformed, badly signed, or
    /// older than the list held, which counts against the sender as other
    /// invalid gossip does.
    fn offer(&self, envelope: &[u8], from: &PeerRef) -> Verdict;
}

/// The rule starts a release list gives one 6529 chain
/// ([`Updates::rule_starts`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListedRuleStarts {
    /// The list's sequence.
    pub sequence: u64,
    /// Each rule version with the UTC day it starts (days since
    /// 1970-01-01), in the list's order.
    pub starts: Vec<(u32, u32)>,
    /// The list names a release newer than this one.
    pub newer: bool,
}

/// The release check, as the node reads it (`docs/releases-feed.md`):
/// `validator run` hands the node one (`Node::set_updates`). The node puts
/// its view in the status, raises and clears the update alerts from it,
/// and answers `CheckUpdates` and the Settings switch through it.
pub trait Updates: Send + Sync {
    /// What the newest list held says to this build now.
    fn view(&self) -> crate::status::UpdateView;
    /// Fetches the list now and answers when the check ends (bounded by
    /// the fetch's own timeout).
    fn check_now(&self) -> crate::status::UpdateView;
    /// Turns the scheduled fetch on or off at once (Settings).
    fn set_check(&self, on: bool);
    /// Turns automatic updates on or off at once (Settings, `[update]
    /// auto`). The default does nothing: an implementation without them.
    fn set_auto(&self, _on: bool) {}
    /// The history checkpoints of the newest list held (D156; `checkpoints`
    /// in `docs/releases-feed.md`), in their text form.
    fn history_checkpoints(&self) -> Vec<String> {
        Vec::new()
    }
    /// Whether the newest list held leaves the 6529 chain's backup duty on
    /// (`backup_duty` in `docs/releases-feed.md`, P61 8.2): only a list
    /// that says false turns it off. The default, with no list: on.
    fn backup_duty(&self) -> bool {
        true
    }
    /// The rule starts the newest list held gives the 6529 chain of
    /// networkId `chain` (`rule_starts` in `docs/releases-feed.md`), with
    /// the list's sequence: read from the list held, never fetched. `None`
    /// with no list held, or one that gives that chain none. The default:
    /// none.
    fn rule_starts(&self, _chain: &[u8; 32]) -> Option<ListedRuleStarts> {
        None
    }
    /// Where the newest list held says the block list and the picture map
    /// are (`content` in `docs/releases-feed.md`): read from the list held,
    /// never fetched. `None` with no list held, or one without the field (a
    /// field that breaks its rules reads as absent). The default: none.
    fn content(&self) -> Option<releases::content::ContentPointers> {
        None
    }
    /// "Update now" (`crate::install`): starts downloading the newest
    /// release's file for this install, or says why it can't, and answers
    /// at once with the view (its `download`). Installs nothing.
    ///
    /// # Errors
    ///
    /// Why there is nothing to download, in plain words.
    fn download(&self) -> Result<crate::status::UpdateView, String> {
        Err("this validator can't download releases".into())
    }
    /// Stops a download and forgets a checked file.
    fn cancel_download(&self) -> crate::status::UpdateView {
        self.view()
    }
    /// Windows, across a version drop: asks the automatic updater to go
    /// back to `to` ([`crate::status::ControlCommand::GoBackByUpdater`]).
    /// The release asked for, and when (Unix seconds).
    ///
    /// # Errors
    ///
    /// Why not, in the page's words.
    fn ask_back(&self, to: &str) -> Result<(String, u64), String> {
        Err(format!("This validator can't go back to {to} through the updater."))
    }
    /// Every release the held list offers to this build, with its notes
    /// checked as they are read. `None`: this implementation keeps none.
    fn releases(&self) -> Option<crate::status::ReleasesView> {
        None
    }
    /// The holder closed What's new for `version`.
    fn whats_new_seen(&self, _version: &str) -> crate::status::UpdateView {
        self.view()
    }
    /// The holder closed the automatic update's line whose `at_unix` this
    /// is ([`crate::status::AutoView::last`]).
    fn auto_result_seen(&self, _at_unix: u64) -> crate::status::UpdateView {
        self.view()
    }
}

/// A gossip message the node's validator accepted (already forwarded).
#[derive(Clone, Debug)]
pub struct Inbound {
    /// Its topic.
    pub topic: TopicKind,
    /// Decoded.
    pub message: Message,
    /// Its bytes as received.
    pub ce: Vec<u8>,
    /// The peer that relayed it. A home's onion host names its relaying
    /// peers `onion-host:<peer id>` ([`ONION_HOST_FROM`],
    /// [`PeerRef::via_onion_host`]).
    pub from: PeerRef,
    /// Protocol time of receipt.
    pub receipt_unix: u64,
}

/// What the network tells the node.
#[derive(Clone, Debug)]
pub enum NetEvent {
    /// A message the validator accepted.
    Accepted(Box<Inbound>),
    /// A peer connected.
    PeerConnected(PeerRef),
    /// A peer disconnected.
    PeerDisconnected(PeerRef),
    /// Something the operator should see ("Tor blocked; using relays").
    Warning(String),
    /// An alert the network raises (`message` set) or clears (`None`), by
    /// its code: `ONION_UNREACHABLE` (AL3) while the node's onion address
    /// cannot be reached, `NO_MESH` (AL3) while peers are connected and the
    /// votes topic's mesh stays empty, with no direct peer taking votes.
    Alert {
        /// The alert's code.
        code: String,
        /// What it says; `None` clears it.
        message: Option<String>,
    },
}

/// The network's state, for the status API.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetStatus {
    /// Connected peers.
    pub peers: u32,
    /// Peers in the votes mesh, and the direct peers (`[p2p] direct_peers`)
    /// connected and taking votes, which get every vote outside the mesh.
    pub mesh_peers: u32,
    /// Connected peers by the agent string each sent in identify
    /// ([`crate::status::count_peer_agents`]).
    pub peer_agents: Vec<crate::status::PeerAgents>,
    /// Announced addresses (onion or public only).
    pub announced: Vec<String>,
    /// `OFF`, `BOOTSTRAPPING`, `READY`, `BLOCKED`.
    pub tor_state: String,
    /// Arti's progress text.
    pub tor_progress: Option<String>,
    /// Warnings.
    pub warnings: Vec<String>,
    /// This host's libp2p peer ID (base58), once started. A home node with
    /// a fresh identity has a new one each session.
    pub peer_id: Option<String>,
    /// A home's onion host (the peer-to-peer release), while it runs: its
    /// peer ID, the stable identity other validators know its onion address
    /// by. Local status only: never in a report or anything else that leaves
    /// the computer, where it would tie the holder to that identity.
    pub onion_host_peer_id: Option<String>,
    /// Peers connected to a home's onion host.
    pub onion_host_peers: u32,
    /// A home Bootstrap (`p2p.bootstrap_service`): its own votes go as they
    /// are, not padded.
    pub bootstrap_service: bool,
    /// The running configuration's `[tor] hide_block_turns` (Hide which
    /// blocks are mine).
    pub hide_block_turns: bool,
    /// The node's own blocks that went out unpadded although Hide which
    /// blocks are mine was on (late, gossiped as they were, or where the
    /// padding isn't in force), since the first start with it on, kept
    /// across starts: each showed a turn.
    pub turns_shown: u64,
    /// When the node saw the last of [`Self::turns_shown`], Unix seconds; 0
    /// for none, or for a record it couldn't read (counted as 1).
    pub turns_shown_last_unix: u64,
    /// Signed peer records held for the address book (the peer-to-peer
    /// release): by a home's onion host, a rack or a devnet node. A count
    /// only; the records name other validators' addresses.
    pub peer_records: u32,
    /// The node's own onion service, when it runs one.
    pub onion: Option<OnionView>,
    /// When the network started waiting for Tor, protocol time.
    pub tor_since_unix: Option<u64>,
    /// Arti's bootstrap, 0 to 100, while it connects.
    pub tor_percent: Option<u8>,
    /// While `BLOCKED`: `crate::status::TOR_TIMEOUT`, `TOR_REFUSED`,
    /// `TOR_TLS` or `TOR_OTHER`.
    pub tor_reason: Option<String>,
    /// Arti's words for what holds it up.
    pub tor_detail: Option<String>,
    /// The bridge ladder's ways this round, in order (empty when no ladder
    /// runs: Tor off, or the holder's own bridges).
    pub tor_attempts: Vec<crate::status::TorAttempt>,
    /// Once connected through the ladder: the way (`relays`, `obfs4`, ...).
    pub tor_via: Option<String>,
    /// `OFFLINE` or `PORTAL` while the ladder waits for the network.
    pub tor_network_state: Option<String>,
    /// Once every way failed: when the ladder starts again, protocol time.
    pub tor_next_try_unix: Option<u64>,
    /// At home with Tor on: whether the node connects without Tor on the
    /// network the computer is on now, as its holder chose for that network
    /// ([`Network::connect_without_tor`]). `None` where the choice does not
    /// apply (a rack, Tor off, a network without it).
    pub without_tor_here: Option<bool>,
    /// A loss after `READY`: when Tor stopped carrying traffic
    /// ([`crate::status::TorView::lost_since_unix`]).
    pub tor_lost_since_unix: Option<u64>,
    /// The host runs through `p2p.relays`
    /// ([`crate::status::TorView::relays_fallback`]).
    pub tor_relays_fallback: Option<bool>,
    /// The proxy Tor goes through now
    /// ([`crate::status::TorView::proxy_url`]).
    pub tor_proxy_url: Option<String>,
    /// Whether that proxy answers while Tor is not ready
    /// ([`crate::status::TorView::proxy_answers`]).
    pub tor_proxy_answers: Option<bool>,
    /// Gossip's health on the running hosts
    /// ([`crate::status::NetView::gossip`]).
    pub gossip: crate::status::GossipView,
    /// The running hosts' closed connections by cause
    /// ([`crate::status::NetView::closes`]).
    pub closes: crate::status::CloseView,
    /// `net.alone`: while no other validator is connected.
    pub alone: Option<crate::status::Alone>,
    /// `tor.onion_trouble`: Tor works, but no known validator's onion
    /// address answers through it.
    pub onion_trouble: Option<crate::status::OnionTrouble>,
}

/// Judges gossip before it is forwarded. Called on the network's
/// validation threads; must not block on the network.
pub trait InboundValidator: Send + Sync {
    /// The verdict for `message`, received on `topic` from `from` at
    /// protocol time `receipt_unix`.
    fn validate(&self, topic: TopicKind, message: &Message, from: &PeerRef, receipt_unix: u64) -> Verdict;
}

/// Answers the sync protocols from what the node holds.
pub trait SyncServer: Send + Sync {
    /// The answer to `request` from `from`.
    fn answer(&self, from: &PeerRef, request: &SyncRequest) -> SyncAnswer;
}

/// The peer-to-peer network (P53 §8): the p2p crate's host and the
/// protocol's topics, behind a synchronous adapter.
pub trait Network: Send + Sync {
    /// Starts the host with the node's validator and sync server.
    fn start(&self, validator: Arc<dyn InboundValidator>, sync: Arc<dyn SyncServer>) -> Result<(), PortError>;
    /// Publishes CE bytes on a topic now (the node applies the home publish
    /// delay itself).
    fn publish(&self, topic: TopicKind, ce: Vec<u8>) -> Result<(), PortError>;
    /// Sends a sync request to a peer and waits for the answer.
    fn request(&self, peer: &PeerRef, request: &SyncRequest, timeout: Duration) -> Result<SyncAnswer, PortError>;
    /// Connected peers.
    fn peers(&self) -> Vec<PeerRef>;
    /// The next event, waiting at most `max_wait` (real time).
    fn next_event(&self, max_wait: Duration) -> Option<NetEvent>;
    /// The state.
    fn status(&self) -> NetStatus;
    /// Stops the host.
    fn shutdown(&self);
    /// The holder's choice for the network the computer is on now (B119):
    /// `true` connects without Tor on it from now on, and again each time
    /// the computer is back on it; `false` uses Tor on it again. Never
    /// called by the node by itself. Not built by default.
    ///
    /// # Errors
    ///
    /// The choice does not apply (Tor off, a rack), Tor is connected or has
    /// not yet been given its time, the network cannot be told apart, or
    /// the choice cannot be saved.
    fn connect_without_tor(&self, without_tor: bool) -> Result<(), PortError> {
        let _ = without_tor;
        Err(PortError::NotYet("connecting without Tor on one network"))
    }
    /// The holder's proxy for Tor (`[tor] proxy`, [`crate::proxy::check`]'s
    /// form; `None` removes it), saved already: Tor goes through it from
    /// now on. `Ok(true)` once in effect, `Ok(false)` when it takes effect
    /// at the next start (no Tor in this run, or an onion service of its
    /// own).
    ///
    /// # Errors
    ///
    /// Tor refused it.
    fn set_tor_proxy(&self, proxy: Option<String>) -> Result<bool, PortError> {
        let _ = proxy;
        Ok(false)
    }
    /// The remote addresses of `peer`'s open connections (multiaddrs), for
    /// where a machine that served the history is (D156). Whoever calls it
    /// shows a network prefix at most, never a whole address. None by
    /// default.
    fn peer_addresses(&self, peer: &PeerRef) -> Vec<String> {
        let _ = peer;
        Vec::new()
    }
    /// 0.31.2: the release each connected peer named in identify, as
    /// [`crate::status::ConnectionView::agent_release`] shows it (a release,
    /// or [`crate::status::AGENT_RELEASE_UNKNOWN`]). A peer that has not
    /// identified yet is not listed. Self-reported and unsigned: for
    /// counting peers by release only. None by default.
    fn peer_releases(&self) -> Vec<(PeerRef, String)> {
        Vec::new()
    }
    /// Whether the node connects without Tor on the network the computer is
    /// on now (B119), at home with Tor on; `None` where that does not apply,
    /// and by default. Cheap: no call to the host.
    fn without_tor_here(&self) -> Option<bool> {
        None
    }
    /// While no peer is connected, what the node's dials met: the cause
    /// `NO_PEERS` names. None by default, and while a peer is connected.
    fn alone_cause(&self) -> Option<AloneCause> {
        None
    }
    /// Tor is this computer's way out and isn't getting through: `tor.use`
    /// is one of [`crate::display::STUCK`] (offline, a sign-in page, lost,
    /// blocked or failed). Tor's state speaks for the node then, so
    /// `NO_PEERS` is down. `false` by default, and wherever Tor isn't the
    /// way. Cheap: no call to the host.
    fn tor_stuck(&self) -> bool {
        false
    }
    /// Starts the Tor speed test ([`crate::torspeed`]) on the node's own Tor
    /// client, in the background.
    ///
    /// # Errors
    ///
    /// Why it doesn't start: [`crate::torspeed::ALREADY_RUNNING`],
    /// [`crate::torspeed::NO_TOR`] (no Tor client in this run), or
    /// [`crate::torspeed::TOR_NOT_READY`].
    fn tor_speed_start(&self, hooks: TorSpeedHooks) -> Result<(), &'static str> {
        let _ = hooks;
        Err(crate::torspeed::NO_TOR)
    }
    /// Stops the Tor speed test; nothing when none runs.
    fn tor_speed_cancel(&self) {}
    /// The Tor speed test as it stands.
    fn tor_speed(&self) -> crate::torspeed::TorSpeedView {
        crate::torspeed::TorSpeedView::default()
    }
}

/// What the Tor speed test asks the node while it runs.
#[derive(Clone)]
pub struct TorSpeedHooks {
    /// Why it must stop now, if it must ([`crate::torspeed::stop`] on the
    /// node's status): asked every few seconds.
    pub stop: Arc<dyn Fn() -> Option<&'static str> + Send + Sync>,
    /// Protocol time now, for the view's times.
    pub now: Arc<dyn Fn() -> u64 + Send + Sync>,
    /// The way into Tor now, by kind only ([`crate::torspeed::path`]):
    /// reach, bridge kind, through a proxy.
    pub path: Arc<dyn Fn() -> (String, Option<String>, bool) + Send + Sync>,
}

impl std::fmt::Debug for TorSpeedHooks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TorSpeedHooks").finish_non_exhaustive()
    }
}

/// What a node's dials met while no peer is connected
/// ([`Network::alone_cause`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum AloneCause {
    /// Tor is not connected.
    TorNotReady,
    /// The computer was asleep.
    Asleep {
        /// For how long.
        minutes: u64,
    },
    /// The bootstrap peers' onion services could not be found.
    NotFound,
    /// The bootstrap peers closed each connection as it opened.
    Refused,
    /// The bootstrap peers are on another network.
    OtherNetwork,
    /// The dials got no answer in time.
    Timeout,
    /// Tor carries traffic, but none of the known validators' onion
    /// addresses can be reached through it.
    OnionsOnly,
}

/// What a joining node asks peers for D130 (P53 §8.3, §11.4). Implemented
/// by node-core over [`Network`].
pub trait HistoryPeers: Send + Sync {
    /// What each of at least `peers` peers serves for `day`: rosters,
    /// certificates and CycleReports, for
    /// `protocol::reports::agreed_history`.
    fn served(&self, day: u32, peers: usize) -> Result<Vec<protocol::reports::Served>, PortError>;
    /// What each of at least `peers` peers serves of `day`'s certificates
    /// and their rosters, for the signers of the days before the agreed one
    /// (P53 §7.2): as [`HistoryPeers::served`], which it is by default, but
    /// a client may leave the CycleReports out (B101: over Tor each request
    /// is a round trip of seconds).
    fn signers(&self, day: u32, peers: usize) -> Result<Vec<protocol::reports::Served>, PortError> {
        self.served(day, peers)
    }
    /// As [`HistoryPeers::served`], with a round too few peers answered
    /// told apart from any other failure ([`HistoryError::Short`]): the
    /// joining node shows the first as waiting for peers and asks again
    /// within a minute. A client that cannot tell them apart says
    /// [`HistoryError::Port`], the default.
    fn served_or_short(&self, day: u32, peers: usize) -> Result<Vec<protocol::reports::Served>, HistoryError> {
        self.served(day, peers).map_err(HistoryError::Port)
    }
    /// The bundle whose leaves hash to `history`, from peers, in
    /// `eth::HistoryBundle`'s encoding.
    fn bundle(&self, history: &History) -> Result<Vec<u8>, PortError>;
    /// Download for import. The check is read-only and must only reject
    /// the bytes of this candidate. Clients that know which peers served
    /// the pages can retry independently before handing a bundle back.
    fn checked_bundle(
        &self,
        history: &History,
        check: &dyn Fn(&[u8]) -> Result<(), PortError>,
    ) -> Result<Vec<u8>, PortError> {
        let bytes = self.bundle(history)?;
        check(&bytes)?;
        Ok(bytes)
    }
    /// While [`HistoryPeers::bundle`] runs: the leaves taken so far and the
    /// history's leaf count, for the status's progress. `None` otherwise.
    fn bundle_progress(&self) -> Option<(u64, u64)> {
        None
    }
    /// D156, for transparency only: the machines that served cycle `day`
    /// (a certificate of it in the last [`HistoryPeers::served`] for the
    /// day) and the pages of the last bundle, each once, with where each
    /// is and its account statements (`ObjectQuery::PeerKeys`, asked
    /// here), unchecked. None by default.
    fn sources(&self, day: u32) -> Vec<HistorySource> {
        let _ = day;
        Vec::new()
    }
    /// While a D130 walk runs, its own stop: once `stop` says true (the
    /// node gave the walk up), a round or a download under way ends at its
    /// next wait, with an error. `None` when the walk ends. A single
    /// request still runs to its timeout. Nothing by default.
    fn stop_when(&self, stop: Option<HistoryStop>) {
        let _ = stop;
    }
}

/// [`HistoryPeers::stop_when`]'s test: true once the walk is given up.
pub type HistoryStop = std::sync::Arc<dyn Fn() -> bool + Send + Sync>;

/// A machine that served a joining node its history (D156), as the history
/// client saw it. Nothing here is checked: the node verifies the statements
/// against the grants it holds (`protocol::peerkeys`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistorySource {
    /// The peer.
    pub peer: PeerRef,
    /// Where it is, in words, never its address
    /// ([`crate::status::HistorySourceView::location`]).
    pub location: String,
    /// Its statements that its keys run on it, as it sent them; `None` when
    /// it refused the question (an older release) or did not answer: its
    /// account is not known.
    pub statements: Option<Vec<Vec<u8>>>,
}

/// [`HistorySource::location`] when nothing is known of where it is.
pub const LOCATION_UNKNOWN: &str = "location unknown";
/// [`HistorySource::location`] of a peer reached through an onion service:
/// Tor hides where it is.
pub const LOCATION_TOR: &str = "Tor, location unknown";
/// [`HistorySource::location`] of a peer on this machine or a local network.
pub const LOCATION_LOCAL: &str = "this machine or a local network";
/// [`HistorySource::location`] of a peer reached through a relay's circuit:
/// the relay's address is not the peer's.
pub const LOCATION_RELAYED: &str = "through a relay";

/// Words a [`HistoryPeers::served`] error holds when what is missing is a
/// bootstrap node that was asked this round and did not answer (it
/// restarted, or its Tor circuit was still being built), not one the node's
/// list lacks. The node then asks again within a minute, not at its usual
/// retry, so the note it shows changes as soon as a round succeeds.
pub const HISTORY_NO_ANSWER_THIS_ROUND: &str = "did not answer this round";

/// A round of [`HistoryPeers::served`] that too few peers answered: `need`
/// were wanted, `answered` of the `asked` did, and `silent` of those asked
/// did not answer at all this round (a restart, an onion circuit still being
/// built). Its words are the status note a joining node shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HistoryShort {
    /// Peers wanted: one with a history checkpoint, two without.
    pub need: u32,
    /// Peers that answered.
    pub answered: u32,
    /// Peers asked.
    pub asked: u32,
    /// Peers asked that did not answer this round.
    pub silent: u32,
}

/// Why [`HistoryPeers::served_or_short`] has no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HistoryError {
    /// Too few peers answered this round.
    Short(HistoryShort),
    /// Anything else.
    Port(PortError),
}

impl From<HistoryError> for PortError {
    fn from(e: HistoryError) -> Self {
        match e {
            HistoryError::Short(s) => PortError::Unavailable(s.to_string()),
            HistoryError::Port(p) => p,
        }
    }
}

impl std::fmt::Display for HistoryShort {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let who = match self.need {
            1 => "a peer".to_string(),
            2 => "two peers".to_string(),
            n => format!("{n} peers"),
        };
        write!(f, "waiting for {who} to serve the history: {} of the {} asked answered", self.answered, self.asked)?;
        if self.silent > 0 {
            write!(f, "; {} {HISTORY_NO_ANSWER_THIS_ROUND}", self.silent)?;
        }
        Ok(())
    }
}

// ------------------------------------------------------------- Comparator

/// What the comparison needs of our result.
#[derive(Clone, Debug)]
pub struct ComparisonInput {
    /// N.
    pub day: u32,
    /// Our header.
    pub header: CycleHeader,
    /// Our records.
    pub records: Arc<ComputedRecords>,
}

/// An upload's Arweave id and file hash as a peer's CompareReport stated
/// them (P53 §12.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportedUpload {
    /// The Arweave transaction id.
    pub arweave_id: String,
    /// `keccak256` of the file.
    pub file_hash: B32,
}

/// A finished comparison: the CompareReport body to sign and the summary
/// to show.
#[derive(Clone, Debug)]
pub struct Compared {
    /// The body.
    pub body: CompareReportBody,
    /// The summary.
    pub view: crate::status::CompareView,
}

/// The comparison's outcome.
#[derive(Clone, Debug)]
pub enum CompareOutcome {
    /// Compared.
    Compared(Box<Compared>),
    /// The uploads are not out yet (PENDING_LIVE; LIVE_GAP after 24 h).
    Pending,
    /// Off, or no key to compare for: recorded, not tried again.
    Skipped(String),
    /// The blind gate was shut when the comparator asked (a key of this
    /// node not yet done with the cycle, or the key set changed meanwhile):
    /// tried again later, never recorded.
    GateShut(String),
}

/// The chain's read of a computed day (the 6529 chain's TDH day bridge,
/// chain-node `engine::daily::days`): the driver hands it each day it
/// computed, once, and goes on. It must return at once and never fail the
/// daily path: an implementation only queues the cycle's `Arc`s for its own
/// thread, and the driver calls it inside `catch_unwind`.
pub trait ChainDays: Send + Sync {
    /// Day `cycle.day` was computed. `sinks` is the export rule the
    /// computation ran under.
    fn computed(&self, cycle: &ComputedCycle, sinks: commit::tdh::Sinks);

    /// Notes whether this computer follows the chain's TDH days, as the
    /// backfill last found it (`GET /chain` `tdh_days.follows`): every day
    /// held, a day it can't work out again, or not known yet. Nothing by
    /// default.
    fn set_follows(&self, follows: Option<bool>, missing: Option<String>) {
        let _ = (follows, missing);
    }

    /// Whether the chain's days can say what they lack yet: not before the
    /// engine has read its head's applied day. True by default.
    fn read_yet(&self) -> bool {
        true
    }

    /// The days the chain will apply that its own days lack, held neither
    /// whole nor pending, in order, through `through`, at most `max`: what
    /// the backfill works out again. None by default.
    fn wanted(&self, through: u32, max: usize) -> Vec<u32> {
        let _ = (through, max);
        Vec::new()
    }

    /// The release checkpoint's TDH day when the run uses the release's
    /// chain checkpoint, and whether the chain trusts the checkpoint yet:
    /// once it does, the days at or below come from the chain as old days,
    /// and the backfill wants none of them. None by default.
    fn old_days(&self) -> Option<(u32, bool)> {
        None
    }

    /// Whether day `day`'s change list can be made now: the day before is
    /// held (this node's own, the chain's, or the chain's applied lists of
    /// it), or `day` needs none. The backfill runs a day's input and both
    /// programs only then. True by default.
    fn day_before_held(&self, day: u32) -> bool {
        let _ = day;
        true
    }

    /// This node's own days, unmarked, that the chain will apply and the
    /// backfill hasn't checked yet, in order, through `through`, at most
    /// `max`. None by default.
    fn to_verify(&self, through: u32, max: usize) -> Vec<u32> {
        let _ = (through, max);
        Vec::new()
    }

    /// Day `cycle.day`, held as this node handed it over when it came,
    /// checked against the same day worked out again and checked:
    /// `Ok(Some(true))` when the day worked out again took its place,
    /// `Ok(Some(false))` when they are the same, `Ok(None)` for a day not
    /// held. None by default.
    fn verified_again(&self, cycle: &ComputedCycle, sinks: commit::tdh::Sinks) -> Result<Option<bool>, AgainError> {
        let _ = (cycle, sinks);
        Ok(None)
    }

    /// Day `cycle.day` worked out again from this node's own stored
    /// Ethereum data (the backfill) and checked: derived and written whole
    /// on the caller's thread, as the hand-over writes a day, and marked as
    /// worked out again. `Ok(false)` when the day was held already (the
    /// hand-over came first): nothing written. Refused by default.
    fn computed_again(&self, cycle: &ComputedCycle, sinks: commit::tdh::Sinks) -> Result<bool, AgainError> {
        let _ = (cycle, sinks);
        Err(AgainError::Refused("this node keeps no chain days".into()))
    }
}

/// Why [`ChainDays::computed_again`] didn't write a day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgainError {
    /// For now: the day before isn't held yet, or the disk; tried again.
    Wait(String),
    /// For good: the day can't be made from what was worked out.
    Refused(String),
}

/// Historical comparisons (P53 §12) run after this node's vote in fixtures.
pub trait Comparator: Send + Sync {
    /// Compares cycle `day`. `signer` is the blind gate's view: the
    /// comparator must get a `compare::BlindToken` from it before it reads
    /// any live data.
    fn compare(
        &self,
        ours: &ComparisonInput,
        signer: &dyn compare::SignerStateView,
        peer_uploads: &[ReportedUpload],
    ) -> Result<CompareOutcome, PortError>;
}

// -------------------------------------------------------------- StatusApi

/// The words of a [`ControlError::Refused`] for an authorization whose
/// Ethereum block the node can't check yet. The CLI tries such a grant
/// again and finds the refusal by these words, so the node's message and
/// the CLI read this one constant.
pub const BLOCK_NOT_CHECKABLE: &str = "can't be checked yet";

/// Why a control command failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlError {
    /// Malformed or contradictory.
    Invalid(String),
    /// Refused by a rule (pausing a paused node is fine; a grant that does
    /// not validate is not).
    Refused(String),
    /// Not built yet.
    NotYet(&'static str),
}

/// The local API (D120), implemented by the node; served over HTTP by the
/// UI's server and read by `validator status`.
pub trait StatusApi: Send + Sync {
    /// `GET /api/v1/status`.
    fn status(&self) -> StatusSnapshot;
    /// `GET /api/v1/cycles?from&to`.
    fn cycles(&self, from: u32, to: u32) -> Vec<CycleRecord>;
    /// `GET /api/v1/cycles/{day}`.
    fn cycle(&self, day: u32) -> Option<CycleDetail>;
    /// `GET /api/v1/certificates/{day}?format=ce`: the latest certificate's
    /// CE bytes for this node's root.
    fn certificate_ce(&self, day: u32) -> Option<Vec<u8>>;
    /// `GET /api/v1/keys`.
    fn keys(&self) -> KeysView;
    /// `GET /api/v1/network`.
    fn network(&self) -> NetworkView;
    /// `GET /api/v1/alerts`.
    fn alerts(&self) -> Vec<Alert>;
    /// `POST /api/v1/control`.
    fn control(&self, command: ControlCommand) -> Result<ControlReply, ControlError>;
    /// `GET /api/v1/setup` (UI-SPEC A3): what this machine worked out by
    /// itself. `None` from an implementation that does not detect: the
    /// page then names "this computer" and reads the mode from the status.
    fn setup(&self) -> Option<crate::status::SetupView> {
        None
    }
    /// `GET /api/v1/account/{address}` (UI-SPEC A4): the account a wallet
    /// belongs to, as this node knows it. `None`: nothing known.
    fn account(&self, _address: &str) -> Option<crate::status::AccountView> {
        None
    }
    /// `GET /api/v1/diagnose/tor`: the Tor report ([`crate::diagnose`]),
    /// made now. `None` from an implementation that makes none.
    fn diagnose_tor(&self) -> Option<crate::status::TorReport> {
        None
    }
    /// `GET /api/v1/releases`: the releases offered to this build, with
    /// their notes. `None` from an implementation that keeps no list.
    fn releases(&self) -> Option<crate::status::ReleasesView> {
        None
    }
    /// `GET /api/v1/tor_speed`: the Tor speed test ([`crate::torspeed`]).
    fn tor_speed(&self) -> crate::torspeed::TorSpeedView {
        crate::torspeed::TorSpeedView::default()
    }
}

#[cfg(test)]
mod read_budget_tests {
    use super::*;

    const MIN: u64 = 60_000;

    /// A minute's reads, all or none, in fixed windows: past them a take
    /// waits for the next minute; more than a minute's never fits.
    #[test]
    fn a_minutes_reads_all_or_none() {
        let b = ReadBudget::new(10);
        let t = 1_800_000_000_000 - 1_800_000_000_000 % MIN;
        assert_eq!((b.per_minute(), b.left_at(t)), (10, 10));
        assert_eq!(b.take_at(7, t), Ok(()));
        assert_eq!(b.take_at(4, t + 20_000), Err(BudgetRefusal::Wait(40)), "none taken");
        assert_eq!(b.left_at(t + 20_000), 3);
        assert_eq!(b.take_at(3, t + 59_999), Ok(()));
        assert_eq!(b.take_at(1, t + 59_999), Err(BudgetRefusal::Wait(1)));
        assert_eq!(b.left_at(t + MIN), 10, "the next minute");
        assert_eq!(b.take_at(11, t + MIN), Err(BudgetRefusal::TooMany));
        assert_eq!(b.take_at(10, t + MIN), Ok(()));
        // A clone is the same budget.
        assert_eq!(b.clone().take_at(1, t + MIN + 1), Err(BudgetRefusal::Wait(60)));
        assert_eq!(b.clone(), b);
        assert_ne!(ReadBudget::new(10), b);
    }

    /// An ask from outside the node takes its reads, refused as the prove
    /// route words it; the node's own ask takes nothing.
    #[test]
    fn take_reads_only_from_an_ask_that_carries_a_budget() {
        let own = EthProofAsk::default();
        for _ in 0..1_000 {
            assert_eq!(take_reads(&own, 25), Ok(()));
        }
        let b = ReadBudget::new(3);
        let outside = EthProofAsk { budget: Some(b.clone()), ..EthProofAsk::default() };
        assert_eq!(take_reads(&outside, 2), Ok(()));
        match take_reads(&outside, 2) {
            Err(PortError::Refused(m)) => {
                let secs: u64 = m.strip_prefix("busy: ").and_then(|s| s.parse().ok()).expect("busy: <s>");
                assert!((1..=60).contains(&secs), "{m}");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(take_reads(&outside, 4), Err(PortError::Refused(m)) if m.starts_with("not_reachable: ")));
        assert_eq!(take_reads(&own, 4), Ok(()), "the node's own reads while others' are refused");
    }
}
