//! The canonical cycle input of TDH v1.4 (P53 §4.1 step 1, P26 §2-§6): the
//! verified logs decoded into exactly `tdh-core`'s input types, the cutoff,
//! the registry and the floors; and the commitments to them.
//!
//! # Steps
//!
//! 1. [`prepare_checked`] (or [`prepare_proof_anchored`], or in the
//!    development mode [`prepare_unchecked`]) takes every stored log of A_N
//!    in blocks `<= B_N` and decodes it with `tdh_core::decode` (P26 §3.2,
//!    §6.1). A malformed log makes the input invalid: no vote (P26 §3.1,
//!    §3.2); so does a log given twice or out of order, ignored logs
//!    included, or header timestamps that do not increase through B_N
//!    stamped T (P26 §4.2; [`decode_logs`]). The ignored logs' positions
//!    stay in the input, so tdh-core checks them again with the transfers.
//!    It also computes the floor read set ([`crate::floors::read_set`]).
//! 2. The caller reads the floors of that set at B_N with
//!    [`crate::floors::read_floors`], which proves them against the header
//!    whose hash is the prepared B_N's, and stores them.
//! 3. [`Prepared::finish`] checks that the floors were read for this day at
//!    B_N for exactly the read set, and returns the [`CanonicalInput`], whose
//!    type carries the history mode ([`crate::history`]).
//!
//! Nothing on this path can be made outside the crate: the cutoff comes
//! from the store or from linked headers, the floors only from proofs
//! against B_N, and a [`Prepared<FullCheck>`] only from a store whose every
//! segment through B_N + 1 was checked against a trusted anchor, for P26's
//! full address set, under the mainnet fork schedule.
//!
//! # Commitments
//!
//! Two leaves, each over one log, in `(block, logIndex)` order under P28
//! §3.3's list tree, with `topicsHash = keccak256(topic_0 || ...)` and
//! `dataHash = keccak256(data)`:
//!
//! ```text
//! P28 §5.4   log leaf     = H("6529.EthLog.v1", uint64 block, bytes32 blockHash,
//!                             uint32 txIndex, uint32 logIndex, address emitter,
//!                             uint8 topicCount, bytes32 topicsHash, bytes32 dataHash)
//! P53 §4.6   history leaf = H("6529.TdhHistoryLog.v1", uint64 block, bytes32 blockHash,
//!                             uint64 timestamp, uint32 txIndex, bytes32 txHash,
//!                             uint32 logIndex, address emitter, uint8 topicCount,
//!                             bytes32 topicsHash, bytes32 dataHash)
//! ```
//!
//! - [`logs_root`] is `ROOT("6529.EthLogsRoot.v1", log leaves)` with a
//!   `uint32` count: P53 §4.4's `logsRoot` and `logCount` when taken over
//!   the cycle `(B_(N-1), B_N]` ([`CanonicalInput::cycle_logs`]);
//! - [`history_root`] is `ROOT("6529.TdhLogHistoryRoot.v1", history
//!   leaves)` with a `uint64` count: P53 §4.6's `historyRoot` and
//!   `historyCount` over every log since deployment through B_N
//!   ([`CanonicalInput::history`]), and through B_(N-1) for the statement's
//!   `prevHistoryRoot`. The root class is its own, registered in P28 §3.2
//!   since the reference; P39's `6529.TdhHistoryRoot.v1` roots other
//!   leaves. Its leaf binds everything TDH v1.4 reads from a log (P26 §3.2),
//!   the block timestamp and the transaction hash included, so a history
//!   bundle anchored to it cannot carry other ones. An empty previous
//!   history is allowed only at P53 §4.6's chain start
//!   ([`contracts::CHAIN_START`]).
//!
//! A `txIndex` or `logIndex` that does not fit its 32 bits, or more topics
//! than four, is refused ([`Error::InputInvalid`]), never truncated.
//!
//! [`CanonicalInput::commitments`] gathers them, with `floorsHash` (P53
//! §4.4), for a CycleReport and for the T proof's public inputs.

use crate::contracts::{self, HISTORY_START};
use crate::cutoff::{boundary_time, cutoff_from_store};
use crate::error::{Error, Result};
use crate::floors;
use crate::history::{FullCheck, History, HistoryMode, NetworkAgreed, ProofAnchored, Signable, UncheckedHistory};
use crate::store::{AnchorKind, Boundary, Commit, FloorRecord, IngestedLog, SegmentMode, Store};
use commit::abi::Abi;
use ethverify::alloy_primitives::keccak256;
use ethverify::{Schedule, B256};
use std::collections::{BTreeMap, BTreeSet};
use tdh_core::consolidation::DelegationEvent;
use tdh_core::registry::Registry;
use tdh_core::snapshot::{self, CycleInput, CycleOutput};
use tdh_core::types::Transfer;

/// A logs commitment: P28 §5.4's `logsRoot` and `logCount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogsCommitment {
    /// `ROOT("6529.EthLogsRoot.v1", leaves)`.
    pub root: B256,
    /// The number of leaves.
    pub count: u32,
}

/// A history commitment: P53 §4.6's `historyRoot` and `historyCount`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryCommitment {
    /// `ROOT("6529.TdhLogHistoryRoot.v1", leaves)`.
    pub root: B256,
    /// The number of leaves.
    pub count: u64,
}

impl HistoryCommitment {
    /// The root of no logs, `H("6529.TdhLogHistoryRoot.v1", uint64 0,
    /// bytes32 0)` = `0xbc45dfca…5a94ae`: the `prevHistoryRoot` of the
    /// catch-up from deployment, whose `prevCutNumber` and `prevCutHash` are
    /// [`contracts::CHAIN_START`], the only cut it is allowed at (P53 §4.6).
    #[must_use]
    pub fn empty() -> Self {
        history_root_of_leaves(&[])
    }
}

/// P53 §4.6's chain start: a previous history that is empty is allowed only
/// with the previous cut at [`contracts::CHAIN_START`], so no statement can
/// root a history over one day's logs alone. A previous history with logs
/// may follow any cut.
///
/// # Errors
///
/// [`Error::Config`] for an empty previous history at any other block or
/// hash.
pub fn check_chain_start(prev_cut: (u64, B256), prev_history: HistoryCommitment) -> Result<()> {
    if prev_history.count == 0 && prev_cut != contracts::CHAIN_START {
        return Err(Error::Config(format!(
            "an empty previous history after block {} {}: one is allowed only after block {} {}",
            prev_cut.0,
            prev_cut.1,
            contracts::CHAIN_START.0,
            contracts::CHAIN_START.1
        )));
    }
    Ok(())
}

/// The tag of P53 §4.6's history root (P28 §3.2's `6529.TdhLogHistoryRoot.v1`).
pub const HISTORY_ROOT_TAG: &str = "6529.TdhLogHistoryRoot.v1";
/// The tag of P53 §4.6's history leaf.
pub const HISTORY_LOG_TAG: &str = "6529.TdhHistoryLog.v1";
/// The tag of P28 §5.4's logs root.
pub const LOGS_ROOT_TAG: &str = "6529.EthLogsRoot.v1";
/// The tag of P28 §5.4's log leaf.
pub const LOG_TAG: &str = "6529.EthLog.v1";

/// The fields both leaves share, checked against their widths: `txIndex`
/// and `logIndex` as `uint32`, at most four topics, and the two hashes.
struct LeafFields {
    tx_index: u64,
    log_index: u64,
    topic_count: u64,
    topics_hash: [u8; 32],
    data_hash: [u8; 32],
    emitter: tdh_core::types::Address,
}

fn leaf_fields(l: &IngestedLog) -> Result<LeafFields> {
    let narrow = |what: &str, v: u64| {
        u32::try_from(v).map(u64::from).map_err(|_| {
            Error::InputInvalid(format!(
                "the log at {:?}: {what} {v} does not fit uint32; refused, not truncated",
                l.position()
            ))
        })
    };
    if l.topics.len() > 4 {
        return Err(Error::InputInvalid(format!("the log at {:?} has {} topics", l.position(), l.topics.len())));
    }
    let topics: Vec<u8> = l.topics.iter().flat_map(|t| t.0).collect();
    Ok(LeafFields {
        tx_index: narrow("txIndex", l.tx_index)?,
        log_index: narrow("logIndex", l.log_index)?,
        topic_count: l.topics.len() as u64,
        topics_hash: keccak256(&topics).0,
        data_hash: keccak256(&l.data).0,
        emitter: tdh_core::types::Address(l.address.0 .0),
    })
}

/// P28 §5.4's log leaf: the leaf of the per-cycle `logsRoot`.
///
/// # Errors
///
/// [`Error::InputInvalid`] for a `txIndex` or `logIndex` of 2^32 or more,
/// or more than four topics.
pub fn log_leaf(l: &IngestedLog) -> Result<[u8; 32]> {
    let f = leaf_fields(l)?;
    Ok(Abi::tagged(LOG_TAG)
        .uint(l.block_number)
        .bytes32(&l.block_hash.0)
        .uint(f.tx_index)
        .uint(f.log_index)
        .address(&f.emitter)
        .uint(f.topic_count)
        .bytes32(&f.topics_hash)
        .bytes32(&f.data_hash)
        .hash())
}

/// P53 §4.6's history leaf: everything TDH v1.4 reads from a log, the block
/// timestamp and the transaction hash included.
///
/// # Errors
///
/// As [`log_leaf`].
pub fn history_leaf(l: &IngestedLog) -> Result<[u8; 32]> {
    let f = leaf_fields(l)?;
    Ok(Abi::tagged(HISTORY_LOG_TAG)
        .uint(l.block_number)
        .bytes32(&l.block_hash.0)
        .uint(l.block_timestamp)
        .uint(f.tx_index)
        .bytes32(&l.tx_hash.0)
        .uint(f.log_index)
        .address(&f.emitter)
        .uint(f.topic_count)
        .bytes32(&f.topics_hash)
        .bytes32(&f.data_hash)
        .hash())
}

/// P28 §5.4's `logsRoot` over `logs`, which must be in (block, logIndex)
/// order (P27 §2.4).
///
/// # Errors
///
/// As [`log_leaf`], and [`Error::InputInvalid`] for more than 2^32 - 1
/// logs (`logCount` is a `uint32`).
pub fn logs_root(logs: &[IngestedLog]) -> Result<LogsCommitment> {
    let count = u32::try_from(logs.len())
        .map_err(|_| Error::InputInvalid(format!("{} logs do not fit logCount's uint32", logs.len())))?;
    let leaves = logs.iter().map(log_leaf).collect::<Result<Vec<_>>>()?;
    Ok(LogsCommitment { root: B256::from(commit::tree::root(LOGS_ROOT_TAG, &leaves)), count })
}

/// P53 §4.6's `historyRoot` over `logs`, every log of A_N since deployment
/// through a cutoff, in (block, logIndex) order.
///
/// # Errors
///
/// As [`history_leaf`].
pub fn history_root(logs: &[IngestedLog]) -> Result<HistoryCommitment> {
    let leaves = logs.iter().map(history_leaf).collect::<Result<Vec<_>>>()?;
    Ok(history_root_of_leaves(&leaves))
}

/// [`history_root`] over leaves already computed.
#[must_use]
pub fn history_root_of_leaves(leaves: &[[u8; 32]]) -> HistoryCommitment {
    HistoryCommitment { root: B256::from(commit::tree::root(HISTORY_ROOT_TAG, leaves)), count: leaves.len() as u64 }
}

/// A stored log as tdh-core's decoder takes it. A stored log is on the
/// canonical chain: it came from a verified receipt, or from `eth_getLogs`,
/// whose logs marked `removed` are refused at ingestion. So it is never
/// `removed` (P26 §3.1: a removed log is not an input).
#[must_use]
pub fn tdh_log(l: &IngestedLog) -> tdh_core::decode::Log {
    tdh_core::decode::Log {
        address: tdh_core::types::Address(l.address.0 .0),
        topics: l.topics.iter().map(|t| t.0).collect(),
        data: l.data.to_vec(),
        block: l.block_number,
        tx_index: l.tx_index,
        log_index: l.log_index,
        tx_hash: l.tx_hash.0,
        removed: false,
    }
}

/// Logs decoded into tdh-core's input types.
#[derive(Debug, Clone, Default)]
pub struct Decoded {
    /// The transfers of P26 §3.2.
    pub transfers: Vec<Transfer>,
    /// The delegation events of P26 §6.1, before the use-case filter.
    pub delegation_events: Vec<DelegationEvent>,
    /// `(block, logIndex)` to `txIndex` of the logs of the four log-source
    /// contracts that are neither (other topics, or a `TransferBatch` of no
    /// ids). They are inputs all the same (P26 §3.1): no transfer or
    /// delegation event may share one's position, and they count in the
    /// `txIndex` order, so they go into the [`CycleInput`] too.
    pub ignored_logs: BTreeMap<(u64, u64), u64>,
    /// Logs that are neither (other topics, P26 §3.1): kept in the
    /// commitments, ignored by the rule.
    pub ignored: u64,
}

/// Decodes logs with tdh-core's `decode_logs` (P26 §3.1, §3.2, §4.2, §6.1).
///
/// `cutoff` is `(B, T)`: the cutoff block and its header timestamp. Every
/// log given must be of a block `<= B`; the caller selects the blocks.
///
/// The input rules on the logs of the four log-source contracts come with
/// the decoding, ignored logs included: each `(block, logIndex)` at most
/// once, and `txIndex` never decreasing as `logIndex` increases within a
/// block. The header set (P26 §4.2) is the logs' blocks with `B` stamped
/// `T`; its timestamps must strictly increase with the block number, so a
/// log below `B` is stamped before `T`, and a log of block `B` at `T`.
/// Every log of one block carries that block's header timestamp, and so
/// does each delegation event decoded from one: the time of a registration,
/// which TDH v1.4's fourth-wallet gate reads (P26 §6.2, §6.3; D136).
///
/// # Errors
///
/// [`Error::Config`] for a log after `B`; [`Error::InputInvalid`] for a
/// malformed transfer or delegation log, a log given twice or out of order,
/// or header timestamps that do not increase through `(B, T)`.
pub fn decode_logs(logs: &[IngestedLog], cutoff: (u64, u64), reg: &Registry) -> Result<Decoded> {
    let (b, t) = cutoff;
    if let Some(l) = logs.iter().find(|l| l.block_number > b) {
        return Err(Error::Config(format!("a log of block {} after B {b}", l.block_number)));
    }
    let mut stamps: BTreeMap<u64, u64> = BTreeMap::new();
    for l in logs {
        if *stamps.entry(l.block_number).or_insert(l.block_timestamp) != l.block_timestamp {
            return Err(Error::InputInvalid(format!("two header timestamps for block {}", l.block_number)));
        }
    }
    let tdh_logs: Vec<tdh_core::decode::Log> = logs.iter().map(tdh_log).collect();
    let d = tdh_core::decode::decode_logs(&tdh_logs, &stamps, b, t, reg).map_err(Error::InputInvalid)?;
    // Positions are unique now, so the logs that gave something are counted
    // once each; the rest are neither (P26 §3.1).
    let used: BTreeSet<(u64, u64)> = d
        .transfers
        .iter()
        .map(|t| (t.block, t.log_index))
        .chain(d.events.iter().map(|e| (e.position.0, e.position.2)))
        .collect();
    Ok(Decoded {
        ignored: (logs.len() - used.len()) as u64,
        ignored_logs: d.ignored,
        transfers: d.transfers,
        delegation_events: d.events,
    })
}

/// A cycle's input before its floors are read.
#[derive(Debug, Clone)]
pub struct Prepared<H: History> {
    day: u64,
    cutoff: Boundary,
    previous_cutoff: Option<Boundary>,
    registry: Registry,
    logs: Vec<IngestedLog>,
    /// P53 §4.6's history leaf of each log.
    leaves: Vec<[u8; 32]>,
    decoded: Decoded,
    read_set: BTreeSet<u64>,
    marker: core::marker::PhantomData<H>,
}

impl<H: History> Prepared<H> {
    /// The cycle day N.
    #[must_use]
    pub fn day(&self) -> u64 {
        self.day
    }

    /// The cutoff witness.
    #[must_use]
    pub fn cutoff(&self) -> &Boundary {
        &self.cutoff
    }

    /// The Memes whose floors must be read at B_N (P53 §11.3).
    #[must_use]
    pub fn read_set(&self) -> &BTreeSet<u64> {
        &self.read_set
    }

    /// The decoded logs.
    #[must_use]
    pub fn decoded(&self) -> &Decoded {
        &self.decoded
    }

    /// Adds the floors and returns the canonical input.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] unless `floors` were read for this day at B_N's
    /// hash, for exactly the read set, or for an empty history through
    /// B_(N-1) after any block but the chain start ([`check_chain_start`]);
    /// [`Error::InputInvalid`] for more logs in the cycle than `logCount`
    /// holds.
    pub fn finish(self, floors: FloorRecord) -> Result<CanonicalInput<H>> {
        if floors.day() != self.day
            || floors.block_number() != self.cutoff.number()
            || floors.block_hash() != self.cutoff.hash()
        {
            return Err(Error::Config(format!(
                "floors read at block {} {} for day {}, not at B_N {} {} of day {}",
                floors.block_number(),
                floors.block_hash(),
                floors.day(),
                self.cutoff.number(),
                self.cutoff.hash(),
                self.day
            )));
        }
        let ids: BTreeSet<u64> = floors.entries().iter().map(|e| e.meme_id).collect();
        if ids != self.read_set || ids.len() != floors.entries().len() {
            return Err(Error::Config(format!(
                "floors cover {} Memes, the read set has {}",
                floors.entries().len(),
                self.read_set.len()
            )));
        }
        let input = CycleInput {
            cutoff_block: self.cutoff.number(),
            cutoff_timestamp: self.cutoff.timestamp(),
            transfers: self.decoded.transfers,
            delegation_events: self.decoded.delegation_events,
            claim_total_max: floors::claim_total_max(floors.entries()),
            ignored_logs: self.decoded.ignored_logs,
            consolidation: tdh_core::consolidation::Source::Events,
        };
        let (cycle_logs, prev_history) = match self.previous_cutoff {
            Some(p) => {
                let split = self.logs.partition_point(|l| l.block_number <= p.number());
                let prev_history = history_root_of_leaves(&self.leaves[..split]);
                check_chain_start((p.number(), p.hash()), prev_history)?;
                (Some(logs_root(&self.logs[split..])?), Some(prev_history))
            }
            None => (None, None),
        };
        Ok(CanonicalInput {
            day: self.day,
            cutoff: self.cutoff,
            previous_cutoff: self.previous_cutoff,
            registry: self.registry,
            floors_hash: floors::floors_hash(floors.entries()),
            floors,
            cycle_logs,
            prev_history,
            history: history_root_of_leaves(&self.leaves),
            log_count: self.logs.len() as u64,
            ignored_logs: self.decoded.ignored,
            input,
            logs: self.logs,
            marker: self.marker,
        })
    }
}

fn prepare<H: History>(
    logs: Vec<IngestedLog>,
    cutoff: Boundary,
    previous_cutoff: Option<Boundary>,
) -> Result<Prepared<H>> {
    let t_n = boundary_time(cutoff.day())?;
    if !(cutoff.timestamp() < t_n && t_n <= cutoff.next_timestamp()) {
        return Err(Error::Config(format!("the witness of day {} does not straddle t_N", cutoff.day())));
    }
    if let Some(p) = previous_cutoff {
        if p.day().checked_add(1) != Some(cutoff.day()) || p.number() > cutoff.number() {
            return Err(Error::Config("the previous cutoff is not day N - 1's".into()));
        }
    }
    if let Some(w) = logs.windows(2).find(|w| w[0].position() >= w[1].position()) {
        return Err(Error::InputInvalid(format!("logs out of order or repeated at {:?}", w[1].position())));
    }
    if let Some(l) = logs.iter().find(|l| l.block_number > cutoff.number()) {
        return Err(Error::Config(format!("a log of block {} after B_N {}", l.block_number, cutoff.number())));
    }
    // Every leaf now: an index that does not fit is refused before anything else.
    let leaves = logs.iter().map(history_leaf).collect::<Result<Vec<_>>>()?;
    let registry = Registry::v1_0();
    let decoded = decode_logs(&logs, (cutoff.number(), cutoff.timestamp()), &registry)?;
    let read_set = floors::read_set(&decoded.transfers, &registry, cutoff.number())?;
    Ok(Prepared {
        day: cutoff.day(),
        cutoff,
        previous_cutoff,
        registry,
        logs,
        leaves,
        decoded,
        read_set,
        marker: core::marker::PhantomData,
    })
}

/// Whether a checked commit may enter a [`FullCheck`] input: authenticated
/// by the node's own light client or the pre-merge accumulator, scanned for
/// exactly P26's address set, its headers decoded under the mainnet fork
/// schedule with a fork horizon, no later than `horizon` (the one in force:
/// the 6529 chain's ethKnownUntil, else this build's fallback) unless every
/// block of the segment comes before it (P53 §11.1: the class follows what
/// the software did).
///
/// One rule: the segment's last block comes before both its own horizon
/// and `horizon`. A segment decoded under an earlier horizon holds only
/// blocks stamped before it, which this build decodes the same way, so a
/// store survives a rule or a release that moves the horizon later. A
/// segment decoded under a later horizon whose last block comes before
/// `horizon` decodes the same way too, so a store survives going back to
/// an older release. A block at or after the segment's own horizon is a
/// wrong stamp: no correct scan reads one. Without a horizon, or with a
/// block at or after `horizon`, blocks past the horizon in force could have
/// been read under a schema this build does not vouch for (P52 TP11). So a
/// horizon moved earlier than blocks already stored refuses every segment
/// that reaches it with [`Error::Waiting`] (a day past the horizon waits
/// too), and the days that need one wait: nothing is deleted, and a
/// horizon moved back past them reads them again as they are. A segment
/// that runs across the horizon in force holds back the days before the
/// horizon that need it as well, until a scan's segment ends before it.
/// Once such a day's anchor is past t_N, the node shows it as waiting for
/// an Ethereum server whose answers pass the checks (its `finality_wait`),
/// not as a day past the horizon. The
/// stamp covers how the execution headers were decoded; the anchor they
/// link to is checked by this build's own light client.
fn check_full(c: &Commit, horizon: u64) -> Result<()> {
    let refuse = |why: String| Err(Error::store(format!("blocks {}-{} {why}", c.from(), c.to())));
    if c.mode() != SegmentMode::Checked || !c.anchor_kind().is_trusted() {
        return refuse(format!(
            "were not checked against the node's own light client or the pre-merge accumulator ({:?}, {:?})",
            c.mode(),
            c.anchor_kind()
        ));
    }
    if c.addresses() != contracts::address_set().as_slice() {
        return refuse(format!(
            "were scanned for {} addresses, not the TDH specification's address set",
            c.addresses().len()
        ));
    }
    if c.schedule().entries() != Schedule::mainnet().entries() {
        return refuse("were decoded under another fork schedule than mainnet's".into());
    }
    match c.schedule().horizon() {
        Some(h) if c.to_timestamp() < h.min(horizon) => Ok(()),
        // Decoded right, and at or past the horizon in force alone (a rule
        // moved it earlier): the days that need the segment wait, as a day
        // past the horizon does, until a horizon moved back reads it again.
        Some(h) if c.to_timestamp() < h => Err(Error::Waiting(format!(
            "blocks {}-{} reach the fork horizon in force {horizon}, at {}",
            c.from(),
            c.to(),
            c.to_timestamp()
        ))),
        Some(h) => refuse(format!("were decoded with the fork horizon {h} and reach it, at {}", c.to_timestamp())),
        None => refuse("were decoded without a fork horizon".into()),
    }
}

/// The commits of `store` that hold `[HISTORY_START, B_N + 1]` for `day`,
/// with the cutoff and the previous one.
fn store_range(store: &Store, day: u64) -> Result<(Boundary, Option<Boundary>, Vec<&Commit>)> {
    let cutoff = cutoff_from_store(store, day)?;
    let (from, to) = (HISTORY_START, cutoff.number().saturating_add(1));
    let covered =
        store.first_block().is_some_and(|f| f <= from) && store.commits().last().is_some_and(|c| c.to() >= to);
    if !covered {
        return Err(Error::store(format!("the store does not hold every block of {from}-{to}")));
    }
    let commits = store.commits().iter().filter(|c| c.to() >= from && c.from() <= to).collect();
    let previous = day.checked_sub(1).and_then(|d| store.boundary(d)).copied();
    Ok((cutoff, previous, commits))
}

/// Prepares day `day`'s input from a store that checked every block from
/// A_N's history start through B_N + 1: the only way to a [`FullCheck`]
/// input.
///
/// # Errors
///
/// [`Error::Waiting`] while B_N + 1 is not scanned; [`Error::Store`] when
/// the store does not hold the whole range, or any of it is unchecked, was
/// linked to an assumed anchor, was scanned for another address set or
/// under another fork schedule, or without a horizon, or with a block at
/// or after its own horizon or `horizon`, the fork horizon in force (Unix
/// seconds; `check_full`); [`Error::InputInvalid`] for a malformed log or
/// an index that does not fit its leaf.
pub fn prepare_checked(store: &Store, day: u64, horizon: u64) -> Result<Prepared<FullCheck>> {
    let (cutoff, previous, commits) = store_range(store, day)?;
    for c in commits {
        check_full(c, horizon)?;
    }
    prepare(store.logs(HISTORY_START, cutoff.number())?, cutoff, previous)
}

/// Prepares day `day`'s input from a store that starts with an anchored
/// history bundle ([`crate::Store::import_bundle`]) and checked every block
/// after it through B_N + 1, as for [`prepare_checked`]. Not signable.
///
/// # Errors
///
/// As [`prepare_checked`], and [`Error::Store`] unless the range is one
/// proof-anchored segment followed by checked ones.
pub fn prepare_proof_anchored(store: &Store, day: u64, horizon: u64) -> Result<Prepared<ProofAnchored>> {
    let (cutoff, previous, commits) = store_range(store, day)?;
    let (first, rest) = commits.split_first().ok_or_else(|| Error::store("no commits"))?;
    if first.mode() != SegmentMode::ProofAnchored || first.anchor_kind() != AnchorKind::None {
        return Err(Error::store("the store does not start with an anchored bundle"));
    }
    for c in rest {
        check_full(c, horizon)?;
    }
    prepare(store.logs(HISTORY_START, cutoff.number())?, cutoff, previous)
}

/// Prepares day `day`'s input from a store started with the network's
/// agreed bundle (D130) and confirmed ([`crate::Store::confirm_agreement`]),
/// with every block after the bundle checked through B_N + 1, as for
/// [`prepare_checked`]: signable. Only for cycles after the agreed one; the
/// agreed cycle itself comes from [`prepare_proof_anchored`], which the node
/// computes to reproduce the agreed root before it confirms.
///
/// # Errors
///
/// As [`prepare_checked`]; [`Error::Store`] without a confirmed agreement,
/// for the agreed cycle or an earlier one, or unless the range is the
/// agreed bundle followed by checked segments.
pub fn prepare_network_agreed(store: &Store, day: u64, horizon: u64) -> Result<Prepared<NetworkAgreed>> {
    let agreement = *store.agreement().ok_or_else(|| Error::store("no confirmed agreement"))?;
    if day <= agreement.day {
        return Err(Error::store(format!(
            "cycle {day} is not after the agreed cycle {}: it is not checked here",
            agreement.day
        )));
    }
    let (cutoff, previous, commits) = store_range(store, day)?;
    let (first, rest) = commits.split_first().ok_or_else(|| Error::store("no commits"))?;
    if first.mode() != SegmentMode::ProofAnchored
        || (first.to(), first.to_hash()) != (agreement.through, agreement.through_hash)
    {
        return Err(Error::store("the store does not start with the agreed bundle"));
    }
    for c in rest {
        check_full(c, horizon)?;
    }
    prepare(store.logs(HISTORY_START, cutoff.number())?, cutoff, previous)
}

/// The development mode: prepares an input from logs of any provenance,
/// for example `eth_getLogs` history ([`crate::history::ingest_unchecked`]),
/// with a cutoff this crate linked ([`crate::cutoff::locate_cutoff`] or a
/// store). Its type is never signable.
///
/// # Errors
///
/// [`Error::InputInvalid`] for a malformed or repeated log; [`Error::Config`]
/// for logs after B_N or a witness that does not straddle t_N.
pub fn prepare_unchecked(
    logs: Vec<IngestedLog>,
    cutoff: Boundary,
    previous_cutoff: Option<Boundary>,
) -> Result<Prepared<UncheckedHistory>> {
    prepare(logs, cutoff, previous_cutoff)
}

/// A cutoff witness as a record states it (the daily job's
/// `canonical-input.jsonl.gz`, `cutoff` and `previous_cutoff`): taken on
/// trust, for the development replay only ([`prepare_recorded`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecordedCutoff {
    /// The cycle day N.
    pub day: u64,
    /// B_N.
    pub number: u64,
    /// hash(B_N).
    pub hash: B256,
    /// ts(B_N).
    pub timestamp: u64,
    /// hash(B_N + 1).
    pub next_hash: B256,
    /// ts(B_N + 1).
    pub next_timestamp: u64,
}

/// The development replay of a recorded cycle (a devnet, docs/node
/// ARCHITECTURE.md §9.3): the input from logs, cutoffs and floors as a
/// record states them, none of them checked here. The logs go through the
/// same decoding and input rules as every other input ([`prepare_unchecked`]),
/// and the floors must cover exactly the read set those logs give. Its type
/// is [`UncheckedHistory`]: never signable.
///
/// # Errors
///
/// [`Error::Config`] for a witness whose timestamps do not straddle t_N,
/// a previous cutoff that is not day N - 1's, logs after B_N, or floors
/// that are not the read set; [`Error::InputInvalid`] as for
/// [`prepare_unchecked`].
pub fn prepare_recorded(
    logs: Vec<IngestedLog>,
    cutoff: RecordedCutoff,
    previous: Option<RecordedCutoff>,
    mut floors: Vec<crate::store::FloorEntry>,
) -> Result<CanonicalInput<UncheckedHistory>> {
    let b = Boundary::recorded(&cutoff)?;
    let p = previous.as_ref().map(Boundary::recorded).transpose()?;
    let prepared = prepare::<UncheckedHistory>(logs, b, p)?;
    floors.sort_by_key(|e| e.meme_id);
    prepared.finish(FloorRecord::new(b.day(), b.number(), b.hash(), floors, Vec::new()))
}

/// The commitments of one cycle, for its CycleReport (P53 §4.4, §7.5) and
/// as the T proof's public inputs (P53 §4.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CycleCommitments {
    /// N.
    pub day: u64,
    /// B_N.
    pub cut_number: u64,
    /// hash(B_N).
    pub cut_hash: B256,
    /// ts(B_N).
    pub cut_timestamp: u64,
    /// hash(B_N + 1).
    pub next_hash: B256,
    /// B_(N-1) and its hash, when known.
    pub prev_cut: Option<(u64, B256)>,
    /// `logsRoot` and `logCount` over `(B_(N-1), B_N]` (P53 §4.4), when
    /// B_(N-1) is known.
    pub logs: Option<LogsCommitment>,
    /// `prevHistoryRoot` and `prevHistoryCount`: the history through
    /// B_(N-1), when known.
    pub prev_history: Option<HistoryCommitment>,
    /// `historyRoot` and `historyCount`: the history through B_N.
    pub history: HistoryCommitment,
    /// `floorsHash` (P53 §4.4).
    pub floors_hash: B256,
}

/// A cycle's canonical input. `H` is how its history was obtained; only a
/// [`Signable`] marker lets the protocol layer sign it
/// ([`CanonicalInput::signable`]).
#[derive(Debug, Clone)]
pub struct CanonicalInput<H: History> {
    day: u64,
    cutoff: Boundary,
    previous_cutoff: Option<Boundary>,
    registry: Registry,
    input: CycleInput,
    floors: FloorRecord,
    floors_hash: B256,
    cycle_logs: Option<LogsCommitment>,
    prev_history: Option<HistoryCommitment>,
    history: HistoryCommitment,
    log_count: u64,
    ignored_logs: u64,
    /// Every log of A_N through B_N, as stored: the raw logs a second
    /// implementation decodes itself (D125).
    logs: Vec<IngestedLog>,
    marker: core::marker::PhantomData<H>,
}

impl<H: History> CanonicalInput<H> {
    /// The history mode.
    #[must_use]
    pub fn mode(&self) -> HistoryMode {
        H::MODE
    }

    /// The cycle day N.
    #[must_use]
    pub fn day(&self) -> u64 {
        self.day
    }

    /// The cutoff witness: B_N, hash(B_N), T, and B_N + 1.
    #[must_use]
    pub fn cutoff(&self) -> &Boundary {
        &self.cutoff
    }

    /// B_(N-1), when known.
    #[must_use]
    pub fn previous_cutoff(&self) -> Option<&Boundary> {
        self.previous_cutoff.as_ref()
    }

    /// The registry of `tdh-v1.4` (P26 §10).
    #[must_use]
    pub fn registry(&self) -> &Registry {
        &self.registry
    }

    /// The input as tdh-core takes it.
    #[must_use]
    pub fn input(&self) -> &CycleInput {
        &self.input
    }

    /// The floors read at B_N.
    #[must_use]
    pub fn floors(&self) -> &FloorRecord {
        &self.floors
    }

    /// P53 §4.4's `floorsHash`.
    #[must_use]
    pub fn floors_hash(&self) -> B256 {
        self.floors_hash
    }

    /// P53 §4.4's `logsRoot` and `logCount` over `(B_(N-1), B_N]`, when
    /// B_(N-1) is known.
    #[must_use]
    pub fn cycle_logs(&self) -> Option<LogsCommitment> {
        self.cycle_logs
    }

    /// P53 §4.6's `historyRoot` and `historyCount` through B_N.
    #[must_use]
    pub fn history(&self) -> HistoryCommitment {
        self.history
    }

    /// The history through B_(N-1), when B_(N-1) is known.
    #[must_use]
    pub fn prev_history(&self) -> Option<HistoryCommitment> {
        self.prev_history
    }

    /// Every commitment of the cycle, for its report and the T proof.
    #[must_use]
    pub fn commitments(&self) -> CycleCommitments {
        CycleCommitments {
            day: self.day,
            cut_number: self.cutoff.number(),
            cut_hash: self.cutoff.hash(),
            cut_timestamp: self.cutoff.timestamp(),
            next_hash: self.cutoff.next_hash(),
            prev_cut: self.previous_cutoff.map(|p| (p.number(), p.hash())),
            logs: self.cycle_logs,
            prev_history: self.prev_history,
            history: self.history,
            floors_hash: self.floors_hash,
        }
    }

    /// Logs of the input, and those the rule ignores (other topics).
    #[must_use]
    pub fn log_counts(&self) -> (u64, u64) {
        (self.log_count, self.ignored_logs)
    }

    /// Every log of A_N from the history start through B_N, in `(block,
    /// logIndex)` order, as they were checked (or, for an unchecked input,
    /// taken): what [`CanonicalInput::input`] was decoded from. A second
    /// implementation decodes these itself (the dual run, D125), and the
    /// history leaves are over them.
    #[must_use]
    pub fn raw_logs(&self) -> &[IngestedLog] {
        &self.logs
    }

    /// Computes TDH v1.4 on the input (P26 §3-§9).
    ///
    /// # Errors
    ///
    /// [`Error::InputInvalid`] when the input has no result (P26 §3.1, §5.2,
    /// §7.1, §8.7).
    pub fn compute(&self) -> Result<CycleOutput> {
        snapshot::compute(&self.input, &self.registry).map_err(Error::InputInvalid)
    }
}

impl<H: Signable> CanonicalInput<H> {
    /// The input as the protocol layer may sign it. The method exists only
    /// for a [`Signable`] history, so an unchecked input cannot reach a
    /// signature by mistake.
    #[must_use]
    pub fn signable(&self) -> SignableInput<'_, H> {
        SignableInput(self)
    }
}

/// An input whose history allows a signature; the protocol layer's signing
/// path takes only this type.
#[derive(Debug, Clone, Copy)]
pub struct SignableInput<'a, H: Signable>(&'a CanonicalInput<H>);

impl<H: Signable> core::ops::Deref for SignableInput<'_, H> {
    type Target = CanonicalInput<H>;

    fn deref(&self) -> &CanonicalInput<H> {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::MAINNET_HORIZON;
    use crate::store::tests::{checked, tmp};
    use crate::store::{FloorEntry, Segment, SegmentSink};
    use ethverify::{Address, Bytes, U256};

    fn b(s: &str) -> B256 {
        s.parse().unwrap()
    }

    const MEMES: &str = "0x33fd426905f149f8376e227d0c9d3340aad17af1";
    const DELEGATION: &str = "0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d";
    const SINGLE: &str = "0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62";
    const REGISTER: &str = "0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217";
    const T_N: u64 = 1_791_676_800;
    const DAY: u64 = 20_737;

    fn word_addr(a: u8) -> B256 {
        let mut w = [0u8; 32];
        w[12..].copy_from_slice(&[a; 20]);
        B256::from(w)
    }

    fn word(v: u64) -> [u8; 32] {
        U256::from(v).to_be_bytes()
    }

    /// A TransferSingle of Meme `id` from `from` to `to`.
    fn single(block: u64, log_index: u64, ts: u64, id: u64, amount: u64, from: B256, to: u8) -> IngestedLog {
        IngestedLog {
            block_number: block,
            block_hash: B256::repeat_byte(block as u8),
            block_timestamp: ts,
            tx_index: log_index,
            tx_hash: B256::repeat_byte(0xaa),
            log_index,
            address: MEMES.parse().unwrap(),
            topics: vec![b(SINGLE), word_addr(0xee), from, word_addr(to)],
            data: Bytes::from([word(id), word(amount)].concat()),
        }
    }

    /// B_N at `number`.
    fn cutoff_at(number: u64) -> Boundary {
        Boundary::for_tests(DAY, number, B256::repeat_byte(0x10), T_N - 1, B256::repeat_byte(0x11), T_N + 11)
    }

    fn cutoff() -> Boundary {
        cutoff_at(1_000)
    }

    fn history_at(shift: u64) -> Vec<IngestedLog> {
        let zero = B256::ZERO;
        let mut logs = vec![
            // Meme 1: 320 minted long ago; Meme 2: 100 minted, read for its floor.
            single(10, 0, T_N - 10 * 86_400, 1, 320, zero, 1),
            single(10, 1, T_N - 10 * 86_400, 2, 100, zero, 2),
            // A delegation registration (consolidation use case 999).
            IngestedLog {
                block_number: 11,
                block_hash: B256::repeat_byte(11),
                block_timestamp: T_N - 9 * 86_400,
                tx_index: 0,
                tx_hash: B256::repeat_byte(0xbb),
                log_index: 0,
                address: DELEGATION.parse().unwrap(),
                topics: vec![
                    b(REGISTER),
                    word_addr(1),
                    b(&format!("0x{}{}", "00".repeat(12), &MEMES[2..])),
                    word_addr(2),
                ],
                data: Bytes::from([word(999), word(1), word(0)].concat()),
            },
            // An ApprovalForAll: kept in the commitments, ignored by the rule.
            IngestedLog {
                block_number: 12,
                block_hash: B256::repeat_byte(12),
                block_timestamp: T_N - 8 * 86_400,
                tx_index: 0,
                tx_hash: B256::repeat_byte(0xcc),
                log_index: 4,
                address: MEMES.parse().unwrap(),
                topics: vec![
                    b("0x17307eab39ab6107e8899845ad3d59bd9653f200f220920489ca2b5937696c31"),
                    word_addr(1),
                    word_addr(9),
                ],
                data: Bytes::from(word(1).to_vec()),
            },
            // Meme 3, first minted during the cycle.
            single(900, 2, T_N - 3_600, 3, 5, zero, 3),
        ];
        for l in &mut logs {
            l.block_number += shift;
        }
        logs
    }

    fn history() -> Vec<IngestedLog> {
        history_at(0)
    }

    fn floors_at(number: u64, ids: &[(u64, u64)]) -> FloorRecord {
        FloorRecord::new(
            DAY,
            number,
            B256::repeat_byte(0x10),
            ids.iter()
                .map(|&(meme_id, total_max)| FloorEntry {
                    meme_id,
                    instance_id: B256::from(U256::from(meme_id)),
                    total_max,
                    has_claim: total_max > 0,
                })
                .collect(),
            vec![],
        )
    }

    fn floors(ids: &[(u64, u64)]) -> FloorRecord {
        floors_at(1_000, ids)
    }

    #[test]
    fn a_malformed_log_makes_the_input_invalid() {
        let mut logs = history();
        logs[1].topics[2].0[0] = 1;
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::InputInvalid(_))));
        let mut logs = history();
        logs.insert(1, logs[0].clone());
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::InputInvalid(_))));
    }

    #[test]
    fn the_input_needs_exactly_the_read_sets_floors_at_b_n() {
        let prepared = prepare_unchecked(history(), cutoff(), None).unwrap();
        // Meme 2 (100 < 300) and Meme 3 (5 < 300, not yet eligible), not
        // Meme 1 (320 copies).
        assert_eq!(prepared.read_set().iter().copied().collect::<Vec<_>>(), vec![2, 3]);
        assert!(matches!(prepared.clone().finish(floors(&[(2, 300)])), Err(Error::Config(_))));
        assert!(matches!(prepared.clone().finish(floors(&[(1, 0), (2, 300), (3, 0)])), Err(Error::Config(_))));
        let elsewhere = FloorRecord::new(DAY, 1_000, B256::repeat_byte(0x99), vec![], vec![]);
        assert!(matches!(prepared.clone().finish(elsewhere), Err(Error::Config(_))));

        let input = prepared.finish(floors(&[(2, 300), (3, 0)])).unwrap();
        assert_eq!(input.mode(), HistoryMode::UncheckedHistory);
        assert_eq!(input.input().claim_total_max.len(), 1);
        assert_eq!(input.history(), history_root(&history()).unwrap());
        assert_eq!(input.history().count, 5);
        assert_eq!(input.log_counts(), (5, 1));
        // The ignored ApprovalForAll keeps its position in the input (P26 §3.1).
        assert_eq!(input.input().ignored_logs, BTreeMap::from([((12, 4), 0)]));
        assert!(input.cycle_logs().is_none() && input.prev_history().is_none(), "no B_(N-1) given");
        let out = input.compute().unwrap();
        // Meme 2's edition is its floor, min(300, 310) = 300.
        assert_eq!(out.eligibility.editions[&tdh_core::bignum::U256::from_u128(2)], 300);
        assert_eq!(out.wallets.len(), 2);
    }

    /// The development replay (docs/node ARCHITECTURE.md §9.3): a recorded
    /// day's logs, cutoffs and floors give the same input as the same logs
    /// prepared from a linked cutoff, unchecked; the raw logs come back as
    /// given; a witness that does not straddle t_N, floors that are not the
    /// read set or a previous cutoff of another day are refused.
    #[test]
    fn a_recorded_day_gives_the_same_unchecked_input_with_its_raw_logs() {
        let rec = |b: &Boundary| RecordedCutoff {
            day: b.day(),
            number: b.number(),
            hash: b.hash(),
            timestamp: b.timestamp(),
            next_hash: b.next_hash(),
            next_timestamp: b.next_timestamp(),
        };
        let previous =
            Boundary::for_tests(DAY - 1, 800, B256::repeat_byte(0x20), T_N - 86_401, B256::ZERO, T_N - 86_390);
        let entries = floors(&[(3, 0), (2, 300)]).entries().to_vec();
        let replayed = prepare_recorded(history(), rec(&cutoff()), Some(rec(&previous)), entries.clone()).unwrap();
        let linked = prepare_unchecked(history(), cutoff(), Some(previous))
            .unwrap()
            .finish(floors(&[(2, 300), (3, 0)]))
            .unwrap();
        assert_eq!(replayed.mode(), HistoryMode::UncheckedHistory);
        assert_eq!(replayed.commitments(), linked.commitments());
        assert_eq!(replayed.raw_logs(), history().as_slice());
        assert_eq!(linked.raw_logs(), history().as_slice());
        assert_eq!(replayed.compute().unwrap().totals, linked.compute().unwrap().totals);
        // A witness whose timestamps do not straddle t_N.
        let mut late = rec(&cutoff());
        late.timestamp = T_N;
        assert!(matches!(prepare_recorded(history(), late, None, entries.clone()), Err(Error::Config(_))));
        // Floors that are not the read set.
        assert!(matches!(
            prepare_recorded(history(), rec(&cutoff()), None, entries[..1].to_vec()),
            Err(Error::Config(_))
        ));
        // A previous cutoff of another day.
        let mut wrong = rec(&previous);
        wrong.day -= 1;
        wrong.timestamp -= 86_400;
        wrong.next_timestamp -= 86_400;
        assert!(matches!(prepare_recorded(history(), rec(&cutoff()), Some(wrong), entries), Err(Error::Config(_))));
    }

    #[test]
    fn the_cycle_and_history_commitments_split_at_b_n_minus_1() {
        let previous =
            Boundary::for_tests(DAY - 1, 800, B256::repeat_byte(0x20), T_N - 86_401, B256::ZERO, T_N - 86_390);
        let input = prepare_unchecked(history(), cutoff(), Some(previous))
            .unwrap()
            .finish(floors(&[(2, 300), (3, 0)]))
            .unwrap();
        let c = input.commitments();
        assert_eq!(c.logs, Some(logs_root(&history()[4..]).unwrap()));
        assert_eq!(c.prev_history, Some(history_root(&history()[..4]).unwrap()));
        assert_eq!(c.history, history_root(&history()).unwrap());
        assert_eq!((c.cut_number, c.prev_cut), (1_000, Some((800, B256::repeat_byte(0x20)))));
        // A previous cutoff from another day is refused.
        let wrong = Boundary::for_tests(DAY - 2, 800, B256::ZERO, T_N - 2 * 86_401, B256::ZERO, T_N - 86_401);
        assert!(matches!(prepare_unchecked(history(), cutoff(), Some(wrong)), Err(Error::Config(_))));
    }

    /// P53 §4.6: an empty previous history only after
    /// block 13,360,862 with its hash, so no statement roots a history over
    /// one day's logs alone.
    #[test]
    fn an_empty_previous_history_is_allowed_only_at_the_chain_start() {
        let (start, start_hash) = contracts::CHAIN_START;
        assert_eq!(start, 13_360_862);
        let empty = HistoryCommitment::empty();
        assert_eq!(empty.root, b("0xbc45dfca9d8b97adf1759b68c8815e74becb37f9648a59937a3c5a315e5a94ae"));
        assert!(check_chain_start((start, start_hash), empty).is_ok());
        for cut in
            [(start, B256::repeat_byte(0x48)), (start - 1, start_hash), (start + 1, start_hash), (800, B256::ZERO)]
        {
            assert!(matches!(check_chain_start(cut, empty), Err(Error::Config(_))), "{cut:?}");
        }
        // A history with logs may follow any cut.
        let some = history_root(&history()[..1]).unwrap();
        assert!(check_chain_start((800, B256::ZERO), some).is_ok());

        // Through an input: B_(N-1) before every log of the history.
        let floors_shifted = |ids: &[(u64, u64)]| floors_at(HISTORY_START + 1_000, ids);
        let b_n = cutoff_at(HISTORY_START + 1_000);
        let previous =
            |number, hash| Boundary::for_tests(DAY - 1, number, hash, T_N - 86_401, B256::ZERO, T_N - 86_390);
        let prepared = |p| prepare_unchecked(history_at(HISTORY_START), b_n, Some(p)).unwrap();
        let input = prepared(previous(start, start_hash)).finish(floors_shifted(&[(2, 300), (3, 0)])).unwrap();
        assert_eq!(input.prev_history(), Some(empty));
        assert_eq!(input.commitments().prev_cut, Some((start, start_hash)));
        for p in [previous(start, B256::repeat_byte(0x20)), previous(start - 1, start_hash)] {
            let err = prepared(p).finish(floors_shifted(&[(2, 300), (3, 0)])).unwrap_err();
            assert!(matches!(&err, Error::Config(m) if m.contains("empty previous history")), "{err}");
        }
    }

    #[test]
    fn logs_after_b_n_or_a_bad_witness_are_refused() {
        let mut logs = history();
        logs.push(single(1_001, 0, T_N + 20, 4, 1, B256::ZERO, 4));
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::Config(_))));
        let late = Boundary::for_tests(DAY, 1_000, B256::ZERO, T_N, B256::ZERO, T_N + 11);
        assert!(matches!(prepare_unchecked(history(), late, None), Err(Error::Config(_))));
    }

    /// P26 §4.2 (the reference, vectors 61 and 62): the header set
    /// holds B_N stamped T, so a log below B_N stamped at T, or a log of
    /// B_N stamped otherwise, makes the input invalid.
    #[test]
    fn the_cutoff_block_is_in_the_header_set() {
        let t = cutoff().timestamp();
        let mut logs = history();
        logs[4].block_timestamp = t; // block 900, stamped as B_N is
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::InputInvalid(_))));
        let mut logs = history();
        logs.push(single(1_000, 0, t - 1, 4, 1, B256::ZERO, 4));
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::InputInvalid(_))));
        let mut logs = history();
        logs.push(single(1_000, 0, t, 4, 1, B256::ZERO, 4));
        assert!(prepare_unchecked(logs, cutoff(), None).is_ok());
    }

    /// Synthetic logs: block 26,165,000 + i, block hash bytes i + 1,
    /// timestamp 1,791,676,000 + 12 i, txIndex i, txHash bytes 0xa0 + i,
    /// logIndex 3 i, emitter 0x33.., the first i mod 3 of the topics
    /// [0xc3.., i..], data bytes 0..7 i.
    fn synthetic(i: u8) -> IngestedLog {
        let topics = [B256::repeat_byte(0xc3), B256::repeat_byte(i)];
        IngestedLog {
            block_number: 26_165_000 + u64::from(i),
            block_hash: B256::repeat_byte(i + 1),
            block_timestamp: 1_791_676_000 + 12 * u64::from(i),
            tx_index: u64::from(i),
            tx_hash: B256::repeat_byte(0xa0 + i),
            log_index: 3 * u64::from(i),
            address: Address::repeat_byte(0x33),
            topics: topics[..usize::from(i % 3)].to_vec(),
            data: Bytes::from((0..7 * i).collect::<Vec<u8>>()),
        }
    }

    /// P53 §4.6's history leaf and `ROOT("6529.TdhHistoryRoot.v1", leaves)`
    /// for n = 0..5 of the synthetic logs, as `scripts/history_vectors.py`
    /// computes them with the network's `crates/chain-tx/vectors/p40/encoding-vectors.py`
    /// (its `H` and `lt_root`).
    #[test]
    fn history_root_matches_p53s_leaf_built_in_python() {
        assert_eq!(
            B256::from(history_leaf(&synthetic(0)).unwrap()),
            b("0x0313a827d74fbba3993f24202aa3df9d0614a437daf7571724c3880f667c610a")
        );
        let expected = [
            "0xbc45dfca9d8b97adf1759b68c8815e74becb37f9648a59937a3c5a315e5a94ae",
            "0x2f31b0c7fd00a32e39e85623aca5b595fc5b3c96b5f5351583ced9640dcd85a8",
            "0x9e35140ed6d4ce7d2ceca5e7095d6572fcfcff1afff9183141f43dc7f614f333",
            "0x23fff2f7510ed9398bdaecd5b33eb99b3d57777837397772648208802317d3d2",
            "0x22649efa4c60deb97a3594ec0ad0d22cb4ffb21a68049c360ad43c31b9c47cce",
            "0xdedeb20d70e3c4b5a5dec902c6b35bedaed44749ce0b1ae3bafe369582c9d0e9",
        ];
        let logs: Vec<IngestedLog> = (0..5).map(synthetic).collect();
        for (n, want) in expected.iter().enumerate() {
            assert_eq!(
                history_root(&logs[..n]).unwrap(),
                HistoryCommitment { root: b(want), count: n as u64 },
                "n = {n}"
            );
        }
        assert_eq!(HistoryCommitment::empty().root, b(expected[0]));
        // Not the logs root: the leaf and the tag differ.
        assert_ne!(history_root(&logs).unwrap().root, logs_root(&logs).unwrap().root);
    }

    /// The review's seam: under P28's leaf, a bundle could carry other block
    /// timestamps or transaction hashes than the history it was proven for.
    /// The history leaf binds both; the per-cycle logsRoot keeps P28's leaf.
    #[test]
    fn the_history_leaf_binds_the_timestamp_and_the_transaction_hash() {
        let logs: Vec<IngestedLog> = (0..5).map(synthetic).collect();
        let base = history_root(&logs).unwrap();
        let mut shifted = logs.clone();
        shifted[3].block_timestamp -= 400 * 86_400;
        assert_ne!(history_root(&shifted).unwrap(), base);
        assert_eq!(logs_root(&shifted).unwrap(), logs_root(&logs).unwrap(), "P28's leaf has no timestamp");
        let mut other_tx = logs.clone();
        other_tx[3].tx_hash = B256::repeat_byte(0xee);
        assert_ne!(history_root(&other_tx).unwrap(), base);
        assert_eq!(logs_root(&other_tx).unwrap(), logs_root(&logs).unwrap(), "nor a transaction hash");
    }

    /// An index of 2^32 or more is refused by both leaves, never truncated
    /// to a value that would hash like another log's.
    #[test]
    fn indexes_past_32_bits_are_refused_not_truncated() {
        // 2^32 + 1 would truncate to txIndex 1, synthetic(1)'s own.
        for (tx, log) in [((1u64 << 32) + 1, 3u64), (1, (1 << 32) + 3), (u64::MAX, 3)] {
            let mut l = synthetic(1);
            (l.tx_index, l.log_index) = (tx, log);
            assert!(matches!(history_leaf(&l), Err(Error::InputInvalid(_))), "{tx} {log}");
            assert!(matches!(log_leaf(&l), Err(Error::InputInvalid(_))), "{tx} {log}");
            assert!(matches!(history_root(&[synthetic(0), l.clone()]), Err(Error::InputInvalid(_))));
            assert!(matches!(logs_root(&[l.clone()]), Err(Error::InputInvalid(_))));
        }
        // The largest values that fit are leaves.
        let mut l = synthetic(1);
        (l.tx_index, l.log_index) = (u64::from(u32::MAX), u64::from(u32::MAX));
        assert!(history_leaf(&l).is_ok() && log_leaf(&l).is_ok());
        // And an input holding such a log is refused before anything else.
        let mut logs = history();
        logs[4].log_index += 1 << 32;
        assert!(matches!(prepare_unchecked(logs, cutoff(), None), Err(Error::InputInvalid(_))));
    }

    /// A store of fabricated checkpoints: the history through `split`, then
    /// through B_N + 1 = HISTORY_START + 1,001 with the day's boundary.
    fn store(name: &str, first: Segment, second: Segment) -> (Store, std::path::PathBuf) {
        let dir = tmp(&format!("canonical-{name}"));
        let mut s = Store::open(&dir).unwrap();
        s.commit(first).unwrap();
        s.commit(second).unwrap();
        (s, dir)
    }

    fn segments(start: u64) -> (Segment, Segment) {
        let logs = history_at(HISTORY_START);
        let split = HISTORY_START + 500;
        let b_n = HISTORY_START + 1_000;
        let mut first = checked(
            start,
            split,
            logs.iter().filter(|l| l.block_number <= split).cloned().collect(),
            AnchorKind::LightClient,
        );
        let mut second = checked(
            split + 1,
            b_n + 1,
            logs.iter().filter(|l| l.block_number > split).cloned().collect(),
            AnchorKind::PreMergeAccumulator,
        );
        second.boundaries.push(cutoff_at(b_n));
        // Stamped as the 2026-10-11 cycle: B_N + 1 just after t_N.
        first.commit.to_timestamp = T_N - 3_000;
        second.commit.to_timestamp = T_N + 11;
        (first, second)
    }

    #[test]
    fn only_a_store_checked_from_the_first_deployment_gives_a_signable_input() {
        let (a, b2) = segments(HISTORY_START);
        let (s, dir) = store("ok", a, b2);
        let prepared = prepare_checked(&s, DAY, MAINNET_HORIZON).unwrap();
        let input = prepared.finish(floors_at(HISTORY_START + 1_000, &[(2, 300), (3, 0)])).unwrap();
        assert_eq!(input.mode(), HistoryMode::FullCheck);
        assert_eq!(input.signable().compute().unwrap().wallets.len(), 2);
        assert_eq!(input.history(), s.history_commitment(HISTORY_START + 1_000).unwrap());
        // The day before was never crossed; the day after is not finalized.
        assert!(matches!(prepare_checked(&s, DAY + 1, MAINNET_HORIZON), Err(Error::Waiting(_))));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);

        // A segment decoded under an earlier horizon holds only blocks this
        // build decodes the same way: still signable.
        let (mut a, b2) = segments(HISTORY_START);
        a.commit.schedule = Schedule::mainnet().with_horizon(MAINNET_HORIZON - 86_400);
        let (s, dir) = store("earlier-horizon", a, b2);
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_ok());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);

        // One decoded under a later horizon, every block of it before this
        // build's: the same blocks, so still signable (a go-back to this
        // release from one with a later horizon).
        let (mut a, b2) = segments(HISTORY_START);
        a.commit.schedule = Schedule::mainnet().with_horizon(MAINNET_HORIZON + 86_400);
        assert!(a.commit.to_timestamp < MAINNET_HORIZON);
        let (s, dir) = store("later-horizon-before-it", a, b2);
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_ok());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);

        type Spoil = fn(&mut Segment, &mut Segment);
        let cases: [(&str, Spoil); 9] = [
            ("unchecked", |a, _| {
                a.commit.mode = SegmentMode::UncheckedHistory;
                a.commit.anchor_kind = AnchorKind::None;
            }),
            ("assumed", |_, b| b.commit.anchor_kind = AnchorKind::Assumed),
            ("late-start", |a, _| {
                a.commit.from = HISTORY_START + 1;
            }),
            // Finding 6: a segment scanned for part of A_N.
            ("partial-set", |_, b| {
                b.commit.addresses.retain(|x| *x != contracts::DELEGATION.address);
                b.logs.retain(|l| l.address != contracts::DELEGATION.address);
            }),
            ("other-schedule", |a, _| {
                a.commit.schedule =
                    Schedule::new(vec![(ethverify::Activation::Block(0), ethverify::Schema::London)]).unwrap();
            }),
            ("proof-anchored", |a, _| {
                a.commit.mode = SegmentMode::ProofAnchored;
                a.commit.anchor_kind = AnchorKind::None;
            }),
            // The review's LOW item: the horizon was not compared. Without
            // one, blocks past this build's horizon could have been read.
            ("no-horizon", |_, b| b.commit.schedule = Schedule::mainnet()),
            // A later horizon, and a block at this build's horizon: what a
            // rule that lowers the horizon leaves, so the day waits as one
            // past the horizon in force, and nothing is signed from it.
            ("later-horizon", |a, _| {
                a.commit.schedule = Schedule::mainnet().with_horizon(MAINNET_HORIZON + 1);
                a.commit.to_timestamp = MAINNET_HORIZON;
            }),
            // A wrong stamp: an earlier horizon than a block of the segment.
            ("past-its-own-horizon", |a, _| {
                a.commit.schedule = Schedule::mainnet().with_horizon(a.commit.to_timestamp);
            }),
        ];
        for (name, spoil) in cases {
            let (mut a, mut b2) = segments(HISTORY_START);
            spoil(&mut a, &mut b2);
            let (s, dir) = store(name, a, b2);
            let err = prepare_checked(&s, DAY, MAINNET_HORIZON).unwrap_err();
            if name == "later-horizon" {
                assert!(matches!(err, Error::Waiting(_)), "{name}: {err}");
                assert!(err.to_string().contains("reach the fork horizon in force"), "{name}: {err}");
            } else {
                assert!(matches!(err, Error::Store(_)), "{name}: {err}");
            }
            if name == "past-its-own-horizon" {
                assert!(err.to_string().contains("and reach it"), "{name}: {err}");
            }
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// 0.1.0-rc.24's horizon test as it shipped: its `check_full` against
    /// its own horizon, day 20,788 (2026-12-01).
    fn rc24_accepts(c: &crate::store::Commit) -> bool {
        matches!(c.schedule().horizon(), Some(h) if h <= 20_788 * 86_400)
    }

    /// A go-back from this release to rc.24: rc.24 still reads the segments
    /// this one wrote before rc.24's horizon, which are stamped with it
    /// (scan::stamped_schedule), and this build reads them too. A segment
    /// that reaches 1 Dec keeps this build's horizon.
    #[test]
    fn rc24_reads_the_segments_this_release_wrote_before_its_horizon() {
        use crate::scan::{stamped_schedule, ScanConfig, PREVIOUS_HORIZON};
        let ours = ScanConfig::mainnet().schedule;
        let (a, b2) = segments(HISTORY_START);
        assert!(a.commit.to_timestamp < PREVIOUS_HORIZON && b2.commit.to_timestamp < PREVIOUS_HORIZON);
        // Without the stamp, this build's schedule: rc.24 refuses blocks of
        // 2026-10-11 (the must-fail).
        let mut plain = a.clone();
        plain.commit.schedule = ours.clone();
        assert!(!rc24_accepts(&plain.commit));
        assert!(check_full(&plain.commit, MAINNET_HORIZON).is_ok());
        // Stamped: rc.24's horizon, accepted by rc.24 and by this build.
        let (mut a, mut b2) = (a, b2);
        for s in [&mut a, &mut b2] {
            s.commit.schedule = stamped_schedule(&ours, s.commit.to_timestamp);
            assert_eq!(s.commit.schedule.horizon(), Some(1_796_083_200));
            assert_eq!(s.commit.schedule.entries(), ours.entries());
            assert!(rc24_accepts(&s.commit));
        }
        let (s, dir) = store("stamped", a.clone(), b2);
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_ok());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
        // A segment that reaches rc.24's horizon keeps this build's: rc.24
        // could not compute those days anyway.
        for last in [PREVIOUS_HORIZON, PREVIOUS_HORIZON + 86_400, MAINNET_HORIZON - 1] {
            let mut late = a.clone();
            late.commit.to_timestamp = last;
            late.commit.schedule = stamped_schedule(&ours, last);
            assert_eq!(late.commit.schedule.horizon(), Some(MAINNET_HORIZON), "{last}");
            assert!(!rc24_accepts(&late.commit));
            assert!(check_full(&late.commit, MAINNET_HORIZON).is_ok());
        }
    }

    /// The horizon in force is the reader's, on either side of the fallback
    /// (the 6529 chain's ethKnownUntil): a rule earlier than 15 Jan refuses
    /// a segment that reaches it, though the fallback reads it; a later one
    /// reads a segment the scan stamped with it past 15 Jan.
    #[test]
    fn the_horizon_in_force_decides_either_way() {
        let (mut early, _) = segments(HISTORY_START);
        early.commit.schedule = crate::scan::ScanConfig::mainnet().schedule;
        let h = MAINNET_HORIZON - 10 * 86_400;
        early.commit.to_timestamp = h;
        assert!(check_full(&early.commit, MAINNET_HORIZON).is_ok());
        let err = check_full(&early.commit, h).unwrap_err();
        assert!(err.is_waiting() && err.to_string().contains("reach the fork horizon in force"), "{err}");
        early.commit.to_timestamp = h - 1;
        assert!(check_full(&early.commit, h).is_ok());
        let mut late = early.clone();
        let h2 = MAINNET_HORIZON + 7 * 86_400;
        late.commit.schedule = crate::scan::ScanConfig::mainnet_until(h2).schedule;
        late.commit.to_timestamp = MAINNET_HORIZON + 86_400;
        assert!(check_full(&late.commit, MAINNET_HORIZON).is_err());
        assert!(check_full(&late.commit, h2).is_ok());
    }

    /// A horizon moved earlier after the store took blocks past it (a rule
    /// that rolls it back): every segment that reaches it is refused, the
    /// days that need one wait, and nothing is deleted; moved back past
    /// them, the same segments read again as they are. The boundary is the
    /// segment's last block: at it refused, one second later read.
    #[test]
    fn a_rolled_back_horizon_holds_the_days_and_keeps_the_store() {
        let (a, b2) = segments(HISTORY_START);
        let last = a.commit.to_timestamp.max(b2.commit.to_timestamp);
        let (s, dir) = store("rolled-back", a, b2);
        let commits = s.commits().len();
        assert!(prepare_checked(&s, DAY, last + 1).is_ok());
        let err = prepare_checked(&s, DAY, last).unwrap_err();
        assert!(matches!(err, Error::Waiting(_)), "a wait, as a day past the horizon: {err}");
        assert!(err.to_string().contains("reach the fork horizon in force"), "{err}");
        assert!(prepare_checked(&s, DAY, last - 86_400).is_err());
        assert_eq!(s.commits().len(), commits, "the store keeps every segment");
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_ok());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_proof_anchored_start_gives_a_proof_anchored_input() {
        let (mut a, b2) = segments(HISTORY_START);
        a.commit.mode = SegmentMode::ProofAnchored;
        a.commit.anchor_kind = AnchorKind::None;
        let (s, dir) = store("anchored", a, b2);
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_err());
        let input = prepare_proof_anchored(&s, DAY, MAINNET_HORIZON)
            .unwrap()
            .finish(floors_at(HISTORY_START + 1_000, &[(2, 300), (3, 0)]))
            .unwrap();
        assert_eq!(input.mode(), HistoryMode::ProofAnchored);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// D130: a store started with the network's agreed bundle gives a
    /// signable input for the cycles after the agreed one only once the
    /// node confirmed the agreement, which binds the bundle's end and its
    /// history, survives a restart, and can be recorded once.
    #[test]
    fn an_agreed_bundle_gives_signable_inputs_only_after_its_confirmation() {
        let (mut a, b2) = segments(HISTORY_START);
        a.commit.mode = SegmentMode::ProofAnchored;
        a.commit.anchor_kind = AnchorKind::None;
        let through = (a.commit.to, a.commit.to_hash);
        let history = history_root(a.logs()).unwrap();
        let (mut s, dir) = store("agreed", a, b2);
        assert!(prepare_network_agreed(&s, DAY, MAINNET_HORIZON).is_err(), "no agreement confirmed yet");
        let agreement = crate::store::Agreement {
            day: DAY - 1,
            through: through.0,
            through_hash: through.1,
            history,
            cycle_root: B256::repeat_byte(0x77),
        };
        let wrong_history =
            crate::store::Agreement { history: HistoryCommitment { count: history.count + 1, ..history }, ..agreement };
        assert!(matches!(s.confirm_agreement(wrong_history), Err(Error::Store(_))));
        let elsewhere = crate::store::Agreement { through_hash: B256::repeat_byte(1), ..agreement };
        assert!(matches!(s.confirm_agreement(elsewhere), Err(Error::Store(_))));
        s.confirm_agreement(agreement).unwrap();
        assert!(s.confirm_agreement(agreement).is_err(), "one agreement per store");
        let input = prepare_network_agreed(&s, DAY, MAINNET_HORIZON)
            .unwrap()
            .finish(floors_at(HISTORY_START + 1_000, &[(2, 300), (3, 0)]))
            .unwrap();
        let _signable: SignableInput<'_, NetworkAgreed> = input.signable();
        assert!(
            prepare_network_agreed(&s, DAY - 1, MAINNET_HORIZON).is_err(),
            "the agreed cycle itself is not checked here"
        );
        assert!(prepare_checked(&s, DAY, MAINNET_HORIZON).is_err());
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.agreement(), Some(&agreement), "the confirmation is durable");
        assert!(prepare_network_agreed(&s, DAY, MAINNET_HORIZON).is_ok());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
        // A fully checked store has no bundle to confirm.
        let (a, b2) = segments(HISTORY_START);
        let (mut s, dir) = store("agreed-checked", a, b2);
        assert!(matches!(s.confirm_agreement(agreement), Err(Error::Store(_))));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Finding 13: day 0 does not underflow. The store holds a witness for
    /// day 0, so the preparation gets past the cutoff to day - 1, the
    /// previous cutoff's lookup, and only then refuses: no block is stamped
    /// before t_0 = 0.
    #[test]
    fn day_zero_is_an_error_not_a_panic() {
        let (a, mut b2) = segments(HISTORY_START);
        b2.boundaries = vec![Boundary::for_tests(0, HISTORY_START + 1_000, B256::repeat_byte(0x10), 0, B256::ZERO, 12)];
        let (s, dir) = store("day0", a, b2);
        assert_eq!(cutoff_from_store(&s, 0).unwrap().day(), 0, "the store holds day 0's witness");
        let err = prepare_checked(&s, 0, MAINNET_HORIZON).unwrap_err();
        assert!(matches!(err, Error::Config(_)) && err.to_string().contains("does not straddle"), "{err}");
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Finding 2: floors read at another block, or for another day, are
    /// refused even when they cover the read set.
    #[test]
    fn floors_of_another_day_or_block_are_refused() {
        let prepared = prepare_unchecked(history(), cutoff(), None).unwrap();
        let other_day = FloorRecord::new(
            DAY + 1,
            1_000,
            B256::repeat_byte(0x10),
            floors(&[(2, 1), (3, 0)]).entries().to_vec(),
            vec![],
        );
        assert!(prepared.clone().finish(other_day).is_err());
        let other_block = floors_at(999, &[(2, 1), (3, 0)]);
        assert!(prepared.finish(other_block).is_err());
    }
}
