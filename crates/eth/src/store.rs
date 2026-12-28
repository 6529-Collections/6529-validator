//! The crash-safe local store of ingestion (P53 §11.4, "Cursor"): the
//! verified logs of A_N with their positions and transaction hashes, the
//! linked header chain as checkpoints, the cycle boundaries, the floor
//! reads and the progress of the header walk, so that a restart resumes
//! where the last commit ended.
//!
//! # What is kept, and what is not
//!
//! Only what TDH v1.4 and the reports need (P53 §4.1, §4.4, §4.6): every log
//! of the four log-source contracts, whatever its topic (the logsRoot and
//! the historyRoot cover all of them), with its block, block hash, block
//! timestamp, transaction index and authenticated transaction hash; one
//! record per committed segment of the header chain, holding the hash it
//! ends at, its parent link, the RLP of its last header, what authenticated
//! it, the address set it was scanned for and the fork schedule its headers
//! were decoded under; the cutoff pair of every UTC day the scan crossed;
//! the floors read at a cutoff; and the hashes the walk from an anchor down
//! has linked so far. No receipt, transaction or other header is stored: a
//! segment record is a checkpoint, and segments link by hash, so the
//! stored range is one chain.
//!
//! # Checked artifacts
//!
//! A [`Segment`], a [`Commit`], a [`Boundary`], a [`FloorRecord`] and a
//! [`LinkUpdate`] can be made only inside this crate, by the checks that
//! produce them (the scan, the era1 reader, the floor adapter, the
//! development mode, an anchored bundle), so a store cannot be handed a
//! checked segment, a cutoff or a floor read that no check produced. The
//! one public constructor, [`Segment::unchecked`], makes the development
//! mode's segments, which are never signable. None of these compiles (each
//! did before this check existed, with the fields public):
//!
//! ```compile_fail,E0451
//! let _ = eth::store::FloorRecord { day: 1, block_number: 1, block_hash: Default::default(), entries: vec![],
//!     accounts: vec![] };
//! ```
//!
//! ```compile_fail,E0451
//! let _ = eth::store::Boundary { day: 1, number: 1, hash: Default::default(), timestamp: 0,
//!     next_hash: Default::default(), next_timestamp: 1 };
//! ```
//!
//! ```compile_fail,E0451
//! fn forge(c: eth::store::Commit) -> eth::store::Segment {
//!     eth::store::Segment { commit: c, logs: vec![], boundaries: vec![] }
//! }
//! ```
//!
//! ```compile_fail,E0616
//! fn forge(c: &mut eth::store::Commit) {
//!     c.mode = eth::store::SegmentMode::Checked;
//! }
//! ```
//!
//! ```compile_fail,E0451
//! let _ = eth::store::LinkUpdate { reset: true, anchor: (1, Default::default()), low: 0,
//!     low_parent: Default::default(), tops: vec![] };
//! ```
//!
//! # Format
//!
//! One append-only file, `ingest.log`, starting with an 8-byte magic. Each
//! record is `u32 len (LE) || body || 8-byte check`, where `body` is a kind
//! byte and a payload of big-endian fields, and `check` is the first eight
//! bytes of keccak256(body). Log and boundary records belong to the next
//! COMMIT record. A commit is made durable with `fsync`, and then the
//! committed length is written to `ingest.commit` (a temporary file renamed
//! over the old one), before the call returns.
//!
//! On open the file is read through. A torn tail beyond the committed
//! length and complete records of an unfinished segment are truncated.
//! Without a commit pointer, recovery requires a clean read through EOF.
//! A failed record check then leaves the file intact for repair. The store
//! also refuses to open if a check fails within the committed length, the
//! file is shorter than that length, or commits do not link.
//!
//! A write that fails inside the process (a full disk, an I/O error) is
//! rolled back before the error is returned: the file is truncated to the
//! last committed length, so a retry writes the segment once. If the
//! failure came after the commit pointer was renamed into place (syncing
//! the directory), the old pointer is written back first, and the file is
//! truncated only once it is: a pointer is never left naming bytes that
//! are gone. If the rollback fails too, the store refuses every later write
//! until it is reopened, which recovers as after a crash.
//!
//! One process at a time: [`Store::open`] takes an exclusive lock on
//! `ingest.lock` (not on the data file, which Windows would then refuse to
//! let the store's own readers open) and holds it until the store is
//! dropped.
//!
//! redb or sled were not needed: the access pattern is append and scan,
//! the data is a few hundred megabytes at most (about 600,000 logs since
//! 2021), and an own format keeps the dependency tree and the audit surface
//! where they are.

use crate::canonical::{history_leaf, history_root_of_leaves, HistoryCommitment};
use crate::contracts;
use crate::error::{Error, Result};
use crate::history::{AnchoredBundle, HistoryBundle};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Activation, Address, Bytes, Header, Schedule, Schema, B256};
use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"6529ETH\x02";
const FILE_NAME: &str = "ingest.log";
const POINTER_NAME: &str = "ingest.commit";
const LOCK_NAME: &str = "ingest.lock";
const KIND_LOG: u8 = 1;
const KIND_BOUNDARY: u8 = 2;
const KIND_FLOORS: u8 = 3;
const KIND_COMMIT: u8 = 4;
const KIND_LINK: u8 = 5;
const KIND_AGREEMENT: u8 = 6;
/// The largest record body: a log's data is bounded by the block gas limit.
const MAX_RECORD: usize = 64 * 1024 * 1024;

/// How a segment's logs were obtained (P53 VA21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SegmentMode {
    /// Every block's receipts checked against a header chain linked to a
    /// finalized anchor (or, before the merge, against the pre-merge
    /// accumulator), or its bloom proving absence (P53 §11.2).
    Checked,
    /// `eth_getLogs` taken on trust: the development mode. Never signable.
    UncheckedHistory,
    /// A peer's history bundle whose leaves hash to a given historyRoot
    /// (P53 §4.6, §11.4). Not signable until the proofs run.
    ProofAnchored,
}

/// What authenticated a segment's headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AnchorKind {
    /// Nothing this node checked: an unchecked or a proof-anchored segment.
    None,
    /// Linked to a finalized block of the node's own light client (D118).
    LightClient,
    /// Pre-merge headers from era1 files, checked against Ethereum's
    /// pre-merge accumulator (EIP-7643, P27 §3.5, P53 §11.4).
    PreMergeAccumulator,
    /// An anchor the caller vouched for (tests, offline replays). Never
    /// signable.
    Assumed,
}

impl AnchorKind {
    /// Whether the kind authenticates headers for a signable input: the
    /// node's own light client, or the pre-merge accumulator.
    #[must_use]
    pub fn is_trusted(self) -> bool {
        matches!(self, AnchorKind::LightClient | AnchorKind::PreMergeAccumulator)
    }
}

/// One log of A_N with its position and its block's facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestedLog {
    /// The block number.
    pub block_number: u64,
    /// The block hash.
    pub block_hash: B256,
    /// The block's header timestamp (P26 §3.2).
    pub block_timestamp: u64,
    /// The transaction's index in the block.
    pub tx_index: u64,
    /// The transaction hash (authenticated through transactionsRoot in a
    /// checked segment).
    pub tx_hash: B256,
    /// The block-wide log index.
    pub log_index: u64,
    /// The emitting contract.
    pub address: Address,
    /// The topics, at most four.
    pub topics: Vec<B256>,
    /// The data.
    pub data: Bytes,
}

impl IngestedLog {
    /// The log's position `(block, logIndex)` (P27 §2.4).
    #[must_use]
    pub fn position(&self) -> (u64, u64) {
        (self.block_number, self.log_index)
    }
}

/// The cutoff witness of one UTC day: block `number` is B_N with
/// ts(B_N) < t_N <= ts(B_N + 1) (P26 §4.2), found between two headers this
/// crate linked. It cannot be made outside the crate. The development
/// replay ([`crate::canonical::prepare_recorded`]) also makes one from a
/// record, inside an input that is never signable; nothing that takes a
/// witness makes a checked value from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Boundary {
    day: u64,
    number: u64,
    hash: B256,
    timestamp: u64,
    next_hash: B256,
    next_timestamp: u64,
}

impl Boundary {
    /// The witness of `day` between `b` and its child `next`, checked by
    /// `ethverify::verify_cutoff`. The caller must have linked both.
    pub(crate) fn between(day: u64, b: &Header, next: &Header) -> Result<Self> {
        let t_n = crate::cutoff::boundary_time(day)?;
        ethverify::verify_cutoff(b, next, t_n).map_err(|e| Error::verify(None, e))?;
        Ok(Boundary {
            day,
            number: b.number(),
            hash: b.hash(),
            timestamp: b.timestamp(),
            next_hash: next.hash(),
            next_timestamp: next.timestamp(),
        })
    }

    /// The cycle day N; t_N = 86,400 N.
    #[must_use]
    pub fn day(&self) -> u64 {
        self.day
    }

    /// B_N.
    #[must_use]
    pub fn number(&self) -> u64 {
        self.number
    }

    /// hash(B_N).
    #[must_use]
    pub fn hash(&self) -> B256 {
        self.hash
    }

    /// ts(B_N), the age reference T.
    #[must_use]
    pub fn timestamp(&self) -> u64 {
        self.timestamp
    }

    /// hash(B_N + 1).
    #[must_use]
    pub fn next_hash(&self) -> B256 {
        self.next_hash
    }

    /// ts(B_N + 1).
    #[must_use]
    pub fn next_timestamp(&self) -> u64 {
        self.next_timestamp
    }

    /// A witness as a record states it, for the development replay only
    /// ([`crate::canonical::prepare_recorded`], whose input is never
    /// signable): its two timestamps must straddle t_N, nothing else is
    /// checked.
    pub(crate) fn recorded(r: &crate::canonical::RecordedCutoff) -> Result<Self> {
        let t_n = crate::cutoff::boundary_time(r.day)?;
        if !(r.timestamp < t_n && t_n <= r.next_timestamp) || r.number == u64::MAX {
            return Err(Error::Config(format!("the recorded witness of day {} does not straddle t_N", r.day)));
        }
        Ok(Boundary {
            day: r.day,
            number: r.number,
            hash: r.hash,
            timestamp: r.timestamp,
            next_hash: r.next_hash,
            next_timestamp: r.next_timestamp,
        })
    }

    #[cfg(test)]
    pub(crate) fn for_tests(
        day: u64,
        number: u64,
        hash: B256,
        timestamp: u64,
        next_hash: B256,
        next_timestamp: u64,
    ) -> Self {
        Boundary { day, number, hash, timestamp, next_hash, next_timestamp }
    }
}

/// One floor read (P26 §5.2, P53 §11.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloorEntry {
    /// The Meme id.
    pub meme_id: u64,
    /// The claim instance `getClaimForToken` would use (0 when unset).
    pub instance_id: B256,
    /// `totalMax`, 0 when the token has no claim.
    pub total_max: u64,
    /// Whether a claim exists (its storage protocol is not INVALID).
    pub has_claim: bool,
}

/// An account whose code hash was proven at B_N (P27 §4.4, §5 rule 3; P52
/// §3.2): the floor contract, each contract of A_N and, for a proxy, the
/// implementation its EIP-1967 slot names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenAccount {
    /// The account.
    pub address: Address,
    /// Its proven code hash, equal to the pinned one.
    pub code_hash: B256,
    /// For a proxy, the implementation its EIP-1967 slot holds at B_N.
    pub implementation: Option<Address>,
}

/// The floors read at one cutoff, proven against stateRoot(B_N), and the
/// code hashes proven with them. Made only by
/// [`crate::floors::read_floors`], against the header whose hash is the
/// stored hash of B_N.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorRecord {
    day: u64,
    block_number: u64,
    block_hash: B256,
    entries: Vec<FloorEntry>,
    accounts: Vec<ProvenAccount>,
}

impl FloorRecord {
    pub(crate) fn new(
        day: u64,
        block_number: u64,
        block_hash: B256,
        entries: Vec<FloorEntry>,
        accounts: Vec<ProvenAccount>,
    ) -> Self {
        FloorRecord { day, block_number, block_hash, entries, accounts }
    }

    /// The cycle day.
    #[must_use]
    pub fn day(&self) -> u64 {
        self.day
    }

    /// B_N.
    #[must_use]
    pub fn block_number(&self) -> u64 {
        self.block_number
    }

    /// hash(B_N): the reads were proven against this block's stateRoot.
    #[must_use]
    pub fn block_hash(&self) -> B256 {
        self.block_hash
    }

    /// One entry per Meme of the read set, ascending.
    #[must_use]
    pub fn entries(&self) -> &[FloorEntry] {
        &self.entries
    }

    /// The accounts whose code hashes were proven at B_N.
    #[must_use]
    pub fn accounts(&self) -> &[ProvenAccount] {
        &self.accounts
    }
}

/// Counters of one segment, for the measurements of P53 §11.2.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SegmentStats {
    /// Blocks in the segment.
    pub blocks: u64,
    /// Blocks whose bloom proved absence.
    pub bloom_skipped: u64,
    /// Blocks whose receipts were fetched and checked.
    pub receipt_blocks: u64,
    /// Blocks whose transactions were fetched and checked.
    pub tx_blocks: u64,
    /// Logs of A_N.
    pub logs: u64,
    /// EIP-2718 bytes of the receipts checked.
    pub receipt_rlp_bytes: u64,
    /// Bytes of receipt data received: JSON-RPC response bodies, retries
    /// and refused answers included, or the compressed era1 entries.
    pub receipt_json_bytes: u64,
}

impl SegmentStats {
    /// The sum of two counters.
    #[must_use]
    pub fn add(&self, o: &SegmentStats) -> SegmentStats {
        SegmentStats {
            blocks: self.blocks + o.blocks,
            bloom_skipped: self.bloom_skipped + o.bloom_skipped,
            receipt_blocks: self.receipt_blocks + o.receipt_blocks,
            tx_blocks: self.tx_blocks + o.tx_blocks,
            logs: self.logs + o.logs,
            receipt_rlp_bytes: self.receipt_rlp_bytes + o.receipt_rlp_bytes,
            receipt_json_bytes: self.receipt_json_bytes + o.receipt_json_bytes,
        }
    }
}

/// A committed range of blocks: the checkpoint of the header chain. Read
/// only; made inside the crate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commit {
    pub(crate) mode: SegmentMode,
    pub(crate) from: u64,
    pub(crate) to: u64,
    pub(crate) from_parent_hash: B256,
    pub(crate) to_hash: B256,
    pub(crate) to_timestamp: u64,
    pub(crate) anchor: (u64, B256),
    pub(crate) anchor_kind: AnchorKind,
    pub(crate) addresses: Vec<Address>,
    pub(crate) schedule: Schedule,
    pub(crate) stats: SegmentStats,
    pub(crate) last_header_rlp: Bytes,
}

impl Commit {
    /// How the logs were obtained.
    #[must_use]
    pub fn mode(&self) -> SegmentMode {
        self.mode
    }

    /// The first block.
    #[must_use]
    pub fn from(&self) -> u64 {
        self.from
    }

    /// The last block.
    #[must_use]
    pub fn to(&self) -> u64 {
        self.to
    }

    /// hash(from - 1): the link to the previous commit.
    #[must_use]
    pub fn from_parent_hash(&self) -> B256 {
        self.from_parent_hash
    }

    /// hash(to).
    #[must_use]
    pub fn to_hash(&self) -> B256 {
        self.to_hash
    }

    /// ts(to); a server's or a peer's claim unless the segment is checked.
    #[must_use]
    pub fn to_timestamp(&self) -> u64 {
        self.to_timestamp
    }

    /// What the headers were linked to (number, hash): the finalized anchor,
    /// the last block of an era1 epoch, or for an unchecked or proof-anchored
    /// segment the block that named `to_hash`.
    #[must_use]
    pub fn anchor(&self) -> (u64, B256) {
        self.anchor
    }

    /// What authenticated the headers.
    #[must_use]
    pub fn anchor_kind(&self) -> AnchorKind {
        self.anchor_kind
    }

    /// Whether the node's own light client produced the anchor.
    #[must_use]
    pub fn anchored_by_light_client(&self) -> bool {
        self.anchor_kind == AnchorKind::LightClient
    }

    /// The address set the segment was scanned for, ascending.
    #[must_use]
    pub fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    /// The fork schedule the headers were decoded under.
    #[must_use]
    pub fn schedule(&self) -> &Schedule {
        &self.schedule
    }

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> &SegmentStats {
        &self.stats
    }

    /// The RLP of header `to`, so that the next segment can check the
    /// boundary pair across the commit: empty for `eth_getLogs` history and
    /// bundles, whose headers this node did not read.
    #[must_use]
    pub fn last_header_rlp(&self) -> &Bytes {
        &self.last_header_rlp
    }
}

/// A segment to commit: its logs and boundaries, and its checkpoint. Made
/// by the crate's checks; [`Segment::unchecked`] makes the development
/// mode's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    pub(crate) commit: Commit,
    pub(crate) logs: Vec<IngestedLog>,
    pub(crate) boundaries: Vec<Boundary>,
}

impl Segment {
    /// A development-mode segment: logs of `addresses` in blocks
    /// `[from, to]` taken on trust, with the hashes and the timestamp a
    /// server claimed. Never signable.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] for an empty range, logs outside it, out of order,
    /// of another address or with more than four topics.
    pub fn unchecked(
        (from, to): (u64, u64),
        from_parent_hash: B256,
        (to_hash, to_timestamp): (B256, u64),
        addresses: &[Address],
        logs: Vec<IngestedLog>,
    ) -> Result<Self> {
        let mut addresses = addresses.to_vec();
        addresses.sort();
        addresses.dedup();
        let blocks = to.checked_sub(from).and_then(|d| d.checked_add(1)).unwrap_or(0);
        let s = Segment {
            commit: Commit {
                mode: SegmentMode::UncheckedHistory,
                from,
                to,
                from_parent_hash,
                to_hash,
                to_timestamp,
                anchor: (to, to_hash),
                anchor_kind: AnchorKind::None,
                addresses,
                schedule: Schedule::mainnet(),
                stats: SegmentStats { blocks, logs: logs.len() as u64, ..Default::default() },
                last_header_rlp: Bytes::new(),
            },
            logs,
            boundaries: Vec::new(),
        };
        check_follows(None, &s)?;
        Ok(s)
    }

    /// The checkpoint.
    #[must_use]
    pub fn commit(&self) -> &Commit {
        &self.commit
    }

    /// Every log of A_N in the segment, in (block, logIndex) order.
    #[must_use]
    pub fn logs(&self) -> &[IngestedLog] {
        &self.logs
    }

    /// The day boundaries found in it.
    #[must_use]
    pub fn boundaries(&self) -> &[Boundary] {
        &self.boundaries
    }
}

/// How far a walk from a finalized anchor down has linked headers: every
/// header from `low` up to the anchor hashed to its child's parentHash.
/// Kept so that a restart resumes the walk (P53 §11.4) instead of linking
/// millions of headers again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkCheckpoint {
    anchor: (u64, B256),
    low: u64,
    low_parent: B256,
    tops: BTreeMap<u64, B256>,
}

impl LinkCheckpoint {
    /// The anchor the walk started from (number, hash).
    #[must_use]
    pub fn anchor(&self) -> (u64, B256) {
        self.anchor
    }

    /// The lowest block linked.
    #[must_use]
    pub fn low(&self) -> u64 {
        self.low
    }

    /// hash(low - 1), the parentHash of block `low`.
    #[must_use]
    pub fn low_parent(&self) -> B256 {
        self.low_parent
    }

    /// The linked hashes kept: segment ends and range ends, by number.
    #[must_use]
    pub fn tops(&self) -> &BTreeMap<u64, B256> {
        &self.tops
    }

    fn apply(slot: &mut Option<LinkCheckpoint>, u: &LinkUpdate) -> Result<()> {
        if u.low > u.anchor.0.saturating_add(1) || u.tops.iter().any(|&(n, _)| n < u.low || n > u.anchor.0) {
            return Err(Error::store("a link checkpoint with hashes outside its range"));
        }
        match slot {
            Some(cp) if !u.reset => {
                if u.anchor.0 < cp.anchor.0 || u.low > cp.low {
                    return Err(Error::store("a link checkpoint that does not extend the last one"));
                }
                cp.anchor = u.anchor;
                cp.low = u.low;
                cp.low_parent = u.low_parent;
                cp.tops.extend(u.tops.iter().copied());
            }
            _ => {
                *slot = Some(LinkCheckpoint {
                    anchor: u.anchor,
                    low: u.low,
                    low_parent: u.low_parent,
                    tops: u.tops.iter().copied().collect(),
                });
            }
        }
        Ok(())
    }

    /// Drops the hashes at or below `n`: committed segments end there.
    fn prune_below(&mut self, n: u64) {
        self.tops = self.tops.split_off(&n.saturating_add(1));
    }
}

/// The network's agreement on one cycle's history (D130, P53 §11.4), as a
/// node confirmed it: the bundle that started its store hashes to the
/// agreed `historyRoot` and count through B_M, and the node reproduced the
/// agreed cycle root from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Agreement {
    /// The agreed cycle M.
    pub day: u64,
    /// B_M: the bundle's last block.
    pub through: u64,
    /// hash(B_M).
    pub through_hash: B256,
    /// `historyRoot` and `historyCount` through B_M.
    pub history: crate::canonical::HistoryCommitment,
    /// The STRONG cycle root of M the node reproduced.
    pub cycle_root: B256,
}

fn encode_agreement(w: &mut Vec<u8>, a: &Agreement) {
    put_u64(w, a.day);
    put_u64(w, a.through);
    w.extend_from_slice(a.through_hash.as_slice());
    w.extend_from_slice(a.history.root.as_slice());
    put_u64(w, a.history.count);
    w.extend_from_slice(a.cycle_root.as_slice());
}

/// One step of the header walk, to record in a [`SegmentSink`]: made only
/// by the scanner, from headers it linked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkUpdate {
    pub(crate) reset: bool,
    pub(crate) anchor: (u64, B256),
    pub(crate) low: u64,
    pub(crate) low_parent: B256,
    pub(crate) tops: Vec<(u64, B256)>,
}

/// Where scanned segments go: the [`Store`], or memory.
pub trait SegmentSink {
    /// The last committed checkpoint, if any.
    fn last_commit(&self) -> Option<&Commit>;
    /// Commits one segment.
    ///
    /// # Errors
    ///
    /// When the segment does not follow the last one, or it cannot be made durable.
    fn commit(&mut self, segment: Segment) -> Result<()>;
    /// The walk's progress, if the sink keeps it.
    fn link_checkpoint(&self) -> Option<&LinkCheckpoint> {
        None
    }
    /// Records a step of the walk.
    ///
    /// # Errors
    ///
    /// When it cannot be made durable, or does not extend the last one.
    fn save_link(&mut self, update: LinkUpdate) -> Result<()> {
        let _ = update;
        Ok(())
    }
}

/// Segments kept in memory, for a scan whose result is used at once.
#[derive(Debug, Default, Clone)]
pub struct MemorySink {
    segments: Vec<Segment>,
    link: Option<LinkCheckpoint>,
}

impl MemorySink {
    /// The segments, in order.
    #[must_use]
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// Every log, in order.
    #[must_use]
    pub fn logs(&self) -> Vec<IngestedLog> {
        self.segments.iter().flat_map(|s| s.logs.iter().cloned()).collect()
    }

    /// Every boundary, in order.
    #[must_use]
    pub fn boundaries(&self) -> Vec<Boundary> {
        self.segments.iter().flat_map(|s| s.boundaries.iter().copied()).collect()
    }

    /// The counters summed over the segments.
    #[must_use]
    pub fn stats(&self) -> SegmentStats {
        self.segments.iter().fold(SegmentStats::default(), |a, s| a.add(&s.commit.stats))
    }

    /// The segments, in order, to commit elsewhere (a [`Store`] checks
    /// that each one follows its last commit).
    #[must_use]
    pub fn into_segments(self) -> Vec<Segment> {
        self.segments
    }
}

impl SegmentSink for MemorySink {
    fn last_commit(&self) -> Option<&Commit> {
        self.segments.last().map(|s| &s.commit)
    }

    fn commit(&mut self, segment: Segment) -> Result<()> {
        check_follows(self.last_commit(), &segment)?;
        if let Some(cp) = &mut self.link {
            cp.prune_below(segment.commit.to);
        }
        self.segments.push(segment);
        Ok(())
    }

    fn link_checkpoint(&self) -> Option<&LinkCheckpoint> {
        self.link.as_ref()
    }

    fn save_link(&mut self, update: LinkUpdate) -> Result<()> {
        LinkCheckpoint::apply(&mut self.link, &update)
    }
}

/// A segment must start right after the last commit and link to it, its
/// mode and anchor must agree, and its logs and boundaries must lie inside
/// it, in order, of its address set.
fn check_follows(last: Option<&Commit>, s: &Segment) -> Result<()> {
    let c = &s.commit;
    if c.from > c.to {
        return Err(Error::store(format!("segment {}-{} is empty", c.from, c.to)));
    }
    if (c.mode == SegmentMode::Checked) == (c.anchor_kind == AnchorKind::None) {
        return Err(Error::store(format!(
            "segment {}-{}: mode {:?} with anchor {:?}",
            c.from, c.to, c.mode, c.anchor_kind
        )));
    }
    if c.addresses.is_empty() || c.addresses.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Error::store(format!("segment {}-{}: the address set is empty or not ascending", c.from, c.to)));
    }
    if let Some(last) = last {
        if Some(c.from) != last.to.checked_add(1) || c.from_parent_hash != last.to_hash {
            return Err(Error::store(format!(
                "segment {}-{} does not link to the last commit, which ends at {} {}",
                c.from, c.to, last.to, last.to_hash
            )));
        }
    }
    check_log_count(c, s.logs.len() as u64)?;
    let mut previous = None;
    for l in &s.logs {
        check_log(c, l, previous)?;
        previous = Some(l.position());
    }
    for b in &s.boundaries {
        if b.number.saturating_add(1) < c.from || b.number.saturating_add(1) > c.to {
            return Err(Error::store(format!("boundary of day {} outside segment {}-{}", b.day, c.from, c.to)));
        }
    }
    Ok(())
}

fn check_log_count(c: &Commit, actual: u64) -> Result<()> {
    if c.stats.logs != actual {
        return Err(Error::store(format!(
            "segment {}-{} has {actual} logs, but its commit records {}",
            c.from, c.to, c.stats.logs
        )));
    }
    Ok(())
}

fn check_log(c: &Commit, l: &IngestedLog, previous: Option<(u64, u64)>) -> Result<()> {
    if l.block_number < c.from || l.block_number > c.to {
        return Err(Error::store(format!("a log of block {} in segment {}-{}", l.block_number, c.from, c.to)));
    }
    if previous.is_some_and(|p| p >= l.position()) {
        return Err(Error::store(format!("logs out of order at {:?}", l.position())));
    }
    if l.topics.len() > 4 {
        return Err(Error::store("a log with more than four topics"));
    }
    if u32::try_from(l.tx_index).is_err() || u32::try_from(l.log_index).is_err() {
        return Err(Error::store(format!(
            "the log at {:?} has txIndex {} or logIndex {} past 32 bits; refused, not truncated",
            l.position(),
            l.tx_index,
            l.log_index
        )));
    }
    if c.addresses.binary_search(&l.address).is_err() {
        return Err(Error::store(format!("a log of {} outside the segment's address set", l.address)));
    }
    Ok(())
}

/// Where a test makes the next write fail.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fault {
    /// After writing this many records of the batch (flushed to the file).
    AfterRecords(usize),
    /// At the data file's fsync, after every record was written.
    Sync,
    /// At the commit pointer, after the data was made durable.
    Pointer,
    /// After the new pointer was renamed into place, as when syncing the
    /// directory fails.
    AfterPointerRename,
    /// As `AfterPointerRename`, and writing the old pointer back fails too.
    AfterPointerRenameNoRestore,
}

/// The store's durable steps as a test reads them, in order: the syncs
/// `Store::open` makes once the file is read, and every pointer put in
/// place.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Step {
    /// The data file synced.
    Sync,
    /// A pointer naming this length renamed into place.
    Pointer(u64),
}

/// A failed write, and whether the commit pointer had already moved.
struct WriteFailure {
    error: Error,
    pointer_moved: bool,
}

/// The store: one append-only file and an index of its checkpoints.
pub struct Store {
    path: PathBuf,
    pointer: PathBuf,
    file: File,
    _lock: File,
    committed: u64,
    poisoned: bool,
    commits: Vec<Commit>,
    boundaries: BTreeMap<u64, Boundary>,
    floors: BTreeMap<u64, FloorRecord>,
    link: Option<LinkCheckpoint>,
    agreement: Option<Agreement>,
    log_count: u64,
    last_log: Option<(u64, u64)>,
    #[cfg(test)]
    pub(crate) fault: Option<Fault>,
    #[cfg(test)]
    pub(crate) steps: std::sync::Mutex<Vec<Step>>,
}

impl Store {
    /// Whether it refuses every append: a write it could not undo left the
    /// file in no known state. It is usable again once opened again.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Opens the store in `dir`, creating it if needed, takes its lock, and
    /// recovers from a crash: a torn tail and uncommitted records are
    /// truncated.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when another process (or another `Store` in this
    /// one) has it open, on an I/O failure, a foreign file or one of an
    /// older format, a damaged record within the committed length or when
    /// the commit pointer is missing, or commits that do not link.
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir).map_err(|e| Error::store(format!("{}: {e}", dir.display())))?;
        let lock_path = dir.join(LOCK_NAME);
        let lock_io = |e: std::io::Error| Error::store(format!("{}: {e}", lock_path.display()));
        let lock =
            OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&lock_path).map_err(lock_io)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(Error::store(format!("{}: the store is open in another process", dir.display())))
            }
            Err(std::fs::TryLockError::Error(e)) => return Err(lock_io(e)),
        }
        let path = dir.join(FILE_NAME);
        let io = |e: std::io::Error| Error::store(format!("{}: {e}", path.display()));
        let pointer = dir.join(POINTER_NAME);
        let committed = read_pointer(&pointer)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(committed.is_none())
            .truncate(false)
            .open(&path)
            .map_err(io)?;
        let len = file.metadata().map_err(io)?.len();
        // Before the first pointer, a stop can leave just a prefix of
        // the header. Complete only that prefix, without replacing bytes.
        if committed.is_none() && len < MAGIC.len() as u64 {
            let n = len as usize;
            let mut prefix = [0u8; MAGIC.len()];
            file.read_exact(&mut prefix[..n]).map_err(io)?;
            if prefix[..n] != MAGIC[..n] {
                return Err(Error::store(format!("{} is not an ingestion store", path.display())));
            }
            file.write_all(&MAGIC[n..]).map_err(io)?;
            file.sync_all().map_err(io)?;
        }
        let mut store = Store {
            path: path.clone(),
            pointer,
            file,
            _lock: lock,
            committed: MAGIC.len() as u64,
            poisoned: false,
            commits: Vec::new(),
            boundaries: BTreeMap::new(),
            floors: BTreeMap::new(),
            link: None,
            agreement: None,
            log_count: 0,
            last_log: None,
            #[cfg(test)]
            fault: None,
            #[cfg(test)]
            steps: std::sync::Mutex::new(Vec::new()),
        };
        let (keep, torn_at) = store.load()?;
        if let Some(t) = torn_at {
            // A failed read can also be damage before a later commit.
            // Only the pointer establishes that these bytes are expendable.
            let Some(c) = committed else {
                return Err(Error::store(format!(
                    "{}: damaged record at byte {t} with no commit pointer, leaving the file intact for repair",
                    path.display()
                )));
            };
            if t < c {
                return Err(Error::store(format!(
                    "{}: a record at byte {t} fails its check inside the committed length {c}",
                    path.display()
                )));
            }
        }
        if let Some(c) = committed {
            if keep < c {
                return Err(Error::store(format!("{}: {keep} bytes hold commits, {c} were committed", path.display())));
            }
        }
        let len = store.file.metadata().map_err(io)?.len();
        let moves = committed != Some(keep);
        if keep < len {
            store.file.set_len(keep).map_err(io)?;
        }
        // The records the pointer names are synced before it moves. A
        // process stopped after its write and before its sync leaves them
        // whole in the page cache, where this open reads them. If the
        // pointer moved over them unsynced, a power loss would leave it
        // naming bytes that never reached the disk, and every later open
        // would refuse the store.
        if keep < len || moves {
            store.sync_file().map_err(io)?;
        }
        if moves {
            store.write_pointer(keep)?;
        }
        store.committed = keep;
        store.file.seek(SeekFrom::End(0)).map_err(io)?;
        if let (Some(cp), Some(last)) = (&mut store.link, store.commits.last()) {
            cp.prune_below(last.to);
        }
        Ok(store)
    }

    /// Builds the index and returns the length to keep and the offset of
    /// the first torn or corrupt record, if any.
    fn load(&mut self) -> Result<(u64, Option<u64>)> {
        let mut reader = Reader::new(&self.path)?;
        let mut kept = MAGIC.len() as u64;
        let mut torn_at = None;
        let mut open_logs: Vec<IngestedLog> = Vec::new();
        let mut open_boundaries: Vec<Boundary> = Vec::new();
        loop {
            let (body, end) = match reader.next()? {
                Next::Record(body, end) => (body, end),
                Next::End => break,
                Next::Torn => {
                    torn_at = Some(reader.offset);
                    break;
                }
            };
            let mut p = Payload::new(&body[1..]);
            match body[0] {
                KIND_LOG => open_logs.push(p.log()?),
                KIND_BOUNDARY => open_boundaries.push(p.boundary()?),
                KIND_FLOORS | KIND_LINK | KIND_AGREEMENT => {
                    if !open_logs.is_empty() || !open_boundaries.is_empty() {
                        return Err(Error::store("a floor, link or agreement record inside an open segment"));
                    }
                    if body[0] == KIND_FLOORS {
                        let f = p.floors()?;
                        self.floors.insert(f.day, f);
                    } else if body[0] == KIND_AGREEMENT {
                        let a = p.agreement()?;
                        self.check_agreement(&a)?;
                        self.agreement = Some(a);
                    } else {
                        let u = p.link()?;
                        LinkCheckpoint::apply(&mut self.link, &u)?;
                    }
                    kept = end;
                }
                KIND_COMMIT => {
                    let commit = p.commit()?;
                    // Check the segment as if it were being committed now.
                    let segment = Segment {
                        commit,
                        logs: std::mem::take(&mut open_logs),
                        boundaries: std::mem::take(&mut open_boundaries),
                    };
                    check_follows(self.commits.last(), &segment)?;
                    if let (Some(last), Some(first)) = (self.last_log, segment.logs.first()) {
                        if first.position() <= last {
                            return Err(Error::store(format!("stored log {:?} is out of place", first.position())));
                        }
                    }
                    self.index(segment);
                    kept = end;
                }
                k => return Err(Error::store(format!("unknown record kind {k}"))),
            }
            p.finish()?;
        }
        Ok((kept, torn_at))
    }

    /// Adds a committed segment to the in-memory index.
    fn index(&mut self, segment: Segment) {
        self.log_count += segment.logs.len() as u64;
        if let Some(l) = segment.logs.last() {
            self.last_log = Some(l.position());
        }
        for b in segment.boundaries {
            self.boundaries.insert(b.day, b);
        }
        if let Some(cp) = &mut self.link {
            cp.prune_below(segment.commit.to);
        }
        self.commits.push(segment.commit);
    }

    /// Syncs the data file, its length included.
    fn sync_file(&self) -> std::io::Result<()> {
        self.file.sync_all()?;
        #[cfg(test)]
        self.steps.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(Step::Sync);
        Ok(())
    }

    /// Records the committed length, atomically: a temporary file renamed
    /// over the pointer.
    fn write_pointer(&self, len: u64) -> Result<()> {
        self.write_pointer_staged(len).map_err(|f| f.error)
    }

    /// [`Store::write_pointer`], saying on failure whether the rename had
    /// already put the new pointer in place.
    fn write_pointer_staged(&self, len: u64) -> std::result::Result<(), WriteFailure> {
        let io = |pointer_moved: bool| {
            move |e: std::io::Error| WriteFailure {
                error: Error::store(format!("{}: {e}", self.pointer.display())),
                pointer_moved,
            }
        };
        #[cfg(test)]
        if self.fault == Some(Fault::Pointer) {
            return Err(io(false)(std::io::Error::other("injected failure writing the pointer")));
        }
        let tmp = self.pointer.with_extension("commit.tmp");
        let mut body = len.to_be_bytes().to_vec();
        body.extend_from_slice(&keccak256(len.to_be_bytes())[..8]);
        {
            let mut f = File::create(&tmp).map_err(io(false))?;
            f.write_all(&body).map_err(io(false))?;
            f.sync_all().map_err(io(false))?;
        }
        std::fs::rename(&tmp, &self.pointer).map_err(io(false))?;
        #[cfg(test)]
        self.steps.lock().unwrap_or_else(std::sync::PoisonError::into_inner).push(Step::Pointer(len));
        #[cfg(test)]
        if matches!(self.fault, Some(Fault::AfterPointerRename | Fault::AfterPointerRenameNoRestore)) {
            return Err(io(true)(std::io::Error::other("injected failure after the pointer's rename")));
        }
        // The rename is durable once the directory is (POSIX); Windows
        // cannot open a directory as a file, and NTFS journals the rename.
        #[cfg(unix)]
        if let Some(dir) = self.pointer.parent() {
            File::open(dir).and_then(|d| d.sync_all()).map_err(io(true))?;
        }
        Ok(())
    }

    /// The path of the store's file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every commit, in order.
    #[must_use]
    pub fn commits(&self) -> &[Commit] {
        &self.commits
    }

    /// The number of committed logs.
    #[must_use]
    pub fn log_count(&self) -> u64 {
        self.log_count
    }

    /// The first committed block.
    #[must_use]
    pub fn first_block(&self) -> Option<u64> {
        self.commits.first().map(|c| c.from)
    }

    /// The first block of the checked run that ends the store: where
    /// unchecked or proof-anchored history meets the first checked block,
    /// when the store holds both (P53 §11.4).
    #[must_use]
    pub fn checked_from(&self) -> Option<u64> {
        let tail = self.commits.iter().rev().take_while(|c| c.mode == SegmentMode::Checked).last()?;
        Some(tail.from)
    }

    /// The store's history as ranges of one mode and anchor kind:
    /// `(from, to, mode, anchor kind)`, ascending.
    #[must_use]
    pub fn mode_ranges(&self) -> Vec<(u64, u64, SegmentMode, AnchorKind)> {
        let mut out: Vec<(u64, u64, SegmentMode, AnchorKind)> = Vec::new();
        for c in &self.commits {
            match out.last_mut() {
                Some(r) if r.2 == c.mode && r.3 == c.anchor_kind => r.1 = c.to,
                _ => out.push((c.from, c.to, c.mode, c.anchor_kind)),
            }
        }
        out
    }

    /// The cutoff witness of `day`, if the scan crossed it.
    #[must_use]
    pub fn boundary(&self, day: u64) -> Option<&Boundary> {
        self.boundaries.get(&day)
    }

    /// Every boundary, by day.
    #[must_use]
    pub fn boundaries(&self) -> &BTreeMap<u64, Boundary> {
        &self.boundaries
    }

    /// The floors read for `day`.
    #[must_use]
    pub fn floors(&self, day: u64) -> Option<&FloorRecord> {
        self.floors.get(&day)
    }

    /// The modes of the commits that hold blocks `[from, to]`, or `None`
    /// if the store does not hold the whole range.
    #[must_use]
    pub fn modes(&self, from: u64, to: u64) -> Option<Vec<SegmentMode>> {
        let first = self.commits.first()?;
        let last = self.commits.last()?;
        if from < first.from || to > last.to || from > to {
            return None;
        }
        let mut modes: Vec<SegmentMode> =
            self.commits.iter().filter(|c| c.to >= from && c.from <= to).map(|c| c.mode).collect();
        modes.sort();
        modes.dedup();
        Some(modes)
    }

    /// The network's agreement this store's bundle was confirmed against
    /// (D130), if any.
    #[must_use]
    pub fn agreement(&self) -> Option<&Agreement> {
        self.agreement.as_ref()
    }

    /// Whether `a` fits the store: its first segment is a proof-anchored
    /// bundle ending at the agreement's B_M, with that hash.
    fn check_agreement(&self, a: &Agreement) -> Result<()> {
        match self.commits.first() {
            Some(c)
                if c.mode == SegmentMode::ProofAnchored
                    && c.anchor_kind == AnchorKind::None
                    && (c.to, c.to_hash) == (a.through, a.through_hash) =>
            {
                Ok(())
            }
            _ => Err(Error::store("an agreement that is not the store's bundle's")),
        }
    }

    /// Records that the node reproduced the agreed cycle's root from this
    /// store's bundle (D130 step 6): the store's history through the
    /// bundle's end must hash to the agreed `historyRoot` and count, and the
    /// bundle must end at the agreed cycle's B_M. Durable when it returns.
    /// From then on, [`crate::canonical::prepare_network_agreed`] gives
    /// inputs of the cycles after M.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store does not start with that bundle, its
    /// history differs, or an agreement is already recorded; I/O.
    pub fn confirm_agreement(&mut self, a: Agreement) -> Result<()> {
        if self.agreement.is_some() {
            return Err(Error::store("an agreement is already recorded"));
        }
        self.check_agreement(&a)?;
        let own = self.history_commitment(a.through)?;
        if own != a.history {
            return Err(Error::store(format!(
                "the store's {} logs through block {} hash to {}, the agreement has {} and {}",
                own.count, a.through, own.root, a.history.count, a.history.root
            )));
        }
        let mut w = Vec::new();
        encode_agreement(&mut w, &a);
        self.append(&[(KIND_AGREEMENT, w)])?;
        self.agreement = Some(a);
        Ok(())
    }

    /// Records the floors of one cycle. Durable when it returns.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on an I/O failure.
    pub fn put_floors(&mut self, floors: &FloorRecord) -> Result<()> {
        let mut w = Vec::new();
        encode_floors(&mut w, floors);
        self.append(&[(KIND_FLOORS, w)])?;
        self.floors.insert(floors.day, floors.clone());
        Ok(())
    }

    /// Check the entire committed prefix, including the end of a segment
    /// that straddles the requested range. Only filter the output. Callers
    /// discard their accumulated results if any check fails.
    fn each_log(&self, from: u64, to: u64, mut f: impl FnMut(IngestedLog)) -> Result<()> {
        let mut reader = Reader::new(&self.path)?;
        let mut commits = self.commits.iter();
        let mut expected = commits.next();
        let mut previous = None;
        let mut count = 0;
        while reader.offset < self.committed {
            let body = match reader.next()? {
                Next::Record(body, end) if end <= self.committed => body,
                _ => return Err(Error::store("an incomplete or damaged record inside the committed length")),
            };
            let mut p = Payload::new(&body[1..]);
            match body[0] {
                KIND_LOG => {
                    let c = expected.ok_or_else(|| Error::store("a log after the last indexed commit"))?;
                    let l = p.log()?;
                    p.finish()?;
                    check_log(c, &l, previous)?;
                    previous = Some(l.position());
                    count += 1;
                    if (from..=to).contains(&l.block_number) {
                        f(l);
                    }
                }
                KIND_COMMIT => {
                    let c = p.commit()?;
                    p.finish()?;
                    if Some(&c) != expected {
                        return Err(Error::store("a stored commit differs from the index"));
                    }
                    check_log_count(&c, count)?;
                    expected = commits.next();
                    count = 0;
                }
                KIND_BOUNDARY | KIND_FLOORS | KIND_LINK | KIND_AGREEMENT => {}
                k => return Err(Error::store(format!("unknown record kind {k}"))),
            }
        }
        if expected.is_some() {
            return Err(Error::store("a missing indexed commit"));
        }
        Ok(())
    }

    /// The committed logs of blocks `[from, to]`, in order, read from the file.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] on I/O failure, an incomplete or damaged committed
    /// record, or a mismatch with the indexed segments or their log counts.
    pub fn logs(&self, from: u64, to: u64) -> Result<Vec<IngestedLog>> {
        let mut out = Vec::new();
        self.each_log(from, to, |l| out.push(l))?;
        Ok(out)
    }

    /// P53 §4.6's `historyRoot` and `historyCount` over the stored logs of
    /// blocks `<= through`: every log of A_N since deployment, whatever its
    /// topic, in (block, logIndex) order, each under P53 §4.6's history leaf.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store does not hold every block from A_N's
    /// history start through `through`, or on an I/O failure.
    pub fn history_commitment(&self, through: u64) -> Result<HistoryCommitment> {
        self.check_holds(contracts::HISTORY_START, through)?;
        let mut leaves = Vec::new();
        let mut failed = None;
        self.each_log(0, through, |l| match history_leaf(&l) {
            Ok(leaf) => leaves.push(leaf),
            Err(e) => {
                failed.get_or_insert(e);
            }
        })?;
        match failed {
            // Stored logs passed the same check when they were committed.
            Some(e) => Err(Error::store(format!("a stored log: {e}"))),
            None => Ok(history_root_of_leaves(&leaves)),
        }
    }

    fn check_holds(&self, from: u64, to: u64) -> Result<()> {
        if self.first_block().is_none_or(|f| f > from) || self.commits.last().is_none_or(|c| c.to < to) {
            return Err(Error::store(format!("the store does not hold every block of {from}-{to}")));
        }
        Ok(())
    }

    /// Exports the history through B_N of `day` as a bundle (P53 §11.4):
    /// every stored log through B_N, with B_N's hash and timestamp.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] when the store has no witness for `day` or does not
    /// hold every block from A_N's history start through B_N.
    pub fn export_bundle(&self, day: u64) -> Result<HistoryBundle> {
        let b = *self.boundary(day).ok_or_else(|| Error::store(format!("no boundary of day {day}")))?;
        self.check_holds(contracts::HISTORY_START, b.number)?;
        let first = &self.commits[0];
        Ok(HistoryBundle {
            start: first.from,
            start_parent_hash: first.from_parent_hash,
            through: b.number,
            through_hash: b.hash,
            through_timestamp: b.timestamp,
            logs: self.logs(0, b.number)?,
        })
    }

    /// Takes an anchored bundle as the store's first segment, of mode
    /// [`SegmentMode::ProofAnchored`], recorded with the mainnet schedule
    /// and this release's fallback fork horizon (`ScanConfig::mainnet`),
    /// whatever the horizon in force: the proven statement's program
    /// carries its own (P53 §4.6). A checked scan then continues from the
    /// bundle's last block, linking to its hash.
    ///
    /// # Errors
    ///
    /// [`Error::Store`] unless the store is empty; an I/O failure.
    pub fn import_bundle(&mut self, anchored: AnchoredBundle) -> Result<()> {
        if !self.commits.is_empty() {
            return Err(Error::store("a bundle can only start an empty store"));
        }
        let b = anchored.into_bundle();
        let segment = Segment {
            commit: Commit {
                mode: SegmentMode::ProofAnchored,
                from: b.start,
                to: b.through,
                from_parent_hash: b.start_parent_hash,
                to_hash: b.through_hash,
                to_timestamp: b.through_timestamp,
                anchor: (b.through, b.through_hash),
                anchor_kind: AnchorKind::None,
                addresses: contracts::address_set(),
                schedule: crate::scan::ScanConfig::mainnet().schedule,
                stats: SegmentStats {
                    blocks: b.through.saturating_sub(b.start).saturating_add(1),
                    logs: b.logs.len() as u64,
                    ..Default::default()
                },
                last_header_rlp: Bytes::new(),
            },
            logs: b.logs,
            boundaries: Vec::new(),
        };
        self.commit(segment)
    }

    /// The walk's progress, if a walk recorded one.
    #[must_use]
    pub fn link_checkpoint(&self) -> Option<&LinkCheckpoint> {
        self.link.as_ref()
    }

    fn append(&mut self, records: &[(u8, Vec<u8>)]) -> Result<()> {
        if self.poisoned {
            return Err(Error::store(format!(
                "{}: an earlier write could not be rolled back; reopen the store",
                self.path.display()
            )));
        }
        match self.try_append(records) {
            Ok(len) => {
                self.committed = len;
                Ok(())
            }
            Err(WriteFailure { error, pointer_moved }) => match self.rollback(pointer_moved) {
                Ok(()) => Err(error),
                Err(r) => {
                    self.poisoned = true;
                    Err(Error::store(format!("{error}; rolling back to byte {} failed: {r}", self.committed)))
                }
            },
        }
    }

    /// Writes `records`, makes them durable and moves the commit pointer;
    /// returns the new committed length.
    fn try_append(&self, records: &[(u8, Vec<u8>)]) -> std::result::Result<u64, WriteFailure> {
        let io = |e: std::io::Error| WriteFailure {
            error: Error::store(format!("writing {}: {e}", self.path.display())),
            pointer_moved: false,
        };
        let mut w = BufWriter::new(&self.file);
        // A test can make the write stop after some records.
        #[cfg(test)]
        let (records, partial) = match self.fault {
            Some(Fault::AfterRecords(k)) => (&records[..k.min(records.len())], true),
            _ => (records, false),
        };
        for (kind, payload) in records {
            let mut body = Vec::with_capacity(payload.len() + 1);
            body.push(*kind);
            body.extend_from_slice(payload);
            if body.len() > MAX_RECORD {
                return Err(WriteFailure {
                    error: Error::store("a record larger than the format allows"),
                    pointer_moved: false,
                });
            }
            let check = keccak256(&body);
            w.write_all(&(body.len() as u32).to_le_bytes()).map_err(io)?;
            w.write_all(&body).map_err(io)?;
            w.write_all(&check[..8]).map_err(io)?;
        }
        w.flush().map_err(io)?;
        #[cfg(test)]
        if partial {
            return Err(io(std::io::Error::other("injected failure after a partial write")));
        }
        drop(w);
        #[cfg(test)]
        if self.fault == Some(Fault::Sync) {
            return Err(io(std::io::Error::other("injected failure at fsync")));
        }
        self.file.sync_data().map_err(io)?;
        let len = self.file.metadata().map_err(io)?.len();
        self.write_pointer_staged(len)?;
        Ok(len)
    }

    /// Truncates the file to the last committed length. When the failed
    /// write had already put a new pointer in place, the old one is written
    /// back first; if that fails, nothing is truncated (the pointer may name
    /// the new bytes) and the error is returned, so the store is poisoned
    /// and a reopen recovers.
    fn rollback(&mut self, pointer_moved: bool) -> std::result::Result<(), String> {
        if pointer_moved {
            #[cfg(test)]
            if self.fault == Some(Fault::AfterPointerRenameNoRestore) {
                return Err("injected failure restoring the pointer".into());
            }
            // The injected failure must not hit the restore itself.
            #[cfg(test)]
            let fault = self.fault.take();
            let restored = self.write_pointer(self.committed);
            #[cfg(test)]
            {
                self.fault = fault;
            }
            restored.map_err(|e| format!("restoring the commit pointer: {e}"))?;
        }
        let truncate = |f: &mut File, len: u64| -> std::io::Result<()> {
            f.set_len(len)?;
            f.sync_all()?;
            f.seek(SeekFrom::End(0))?;
            Ok(())
        };
        truncate(&mut self.file, self.committed).map_err(|e| e.to_string())
    }
}

/// The committed length recorded in the pointer file, if there is one.
fn read_pointer(path: &Path) -> Result<Option<u64>> {
    match std::fs::read(path) {
        Ok(b) if b.len() == 16 => {
            let len = u64::from_be_bytes(b[..8].try_into().expect("8 bytes"));
            if keccak256(&b[..8])[..8] != b[8..] {
                return Err(Error::store(format!("{} fails its check", path.display())));
            }
            Ok(Some(len))
        }
        Ok(_) => Err(Error::store(format!("{} is not a commit pointer", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::store(format!("{}: {e}", path.display()))),
    }
}

impl SegmentSink for Store {
    fn last_commit(&self) -> Option<&Commit> {
        self.commits.last()
    }

    fn commit(&mut self, segment: Segment) -> Result<()> {
        check_follows(self.commits.last(), &segment)?;
        if let (Some(last), Some(first)) = (self.last_log, segment.logs.first()) {
            if first.position() <= last {
                return Err(Error::store("a log at or before the last stored one"));
            }
        }
        let mut commit = Vec::new();
        encode_commit(&mut commit, &segment.commit)?;
        let mut records = Vec::with_capacity(segment.logs.len() + segment.boundaries.len() + 1);
        for l in &segment.logs {
            let mut w = Vec::new();
            encode_log(&mut w, l);
            records.push((KIND_LOG, w));
        }
        for b in &segment.boundaries {
            let mut w = Vec::new();
            encode_boundary(&mut w, b);
            records.push((KIND_BOUNDARY, w));
        }
        records.push((KIND_COMMIT, commit));
        self.append(&records)?;
        self.index(segment);
        Ok(())
    }

    fn link_checkpoint(&self) -> Option<&LinkCheckpoint> {
        self.link.as_ref()
    }

    fn save_link(&mut self, update: LinkUpdate) -> Result<()> {
        // Check it against the current state before writing it.
        let mut probe = self.link.clone();
        LinkCheckpoint::apply(&mut probe, &update)?;
        let mut w = Vec::new();
        encode_link(&mut w, &update);
        self.append(&[(KIND_LINK, w)])?;
        self.link = probe;
        if let (Some(cp), Some(last)) = (&mut self.link, self.commits.last()) {
            cp.prune_below(last.to);
        }
        Ok(())
    }
}

enum Next {
    Record(Vec<u8>, u64),
    End,
    Torn,
}

struct Reader {
    inner: BufReader<File>,
    offset: u64,
    path: PathBuf,
}

impl Reader {
    fn new(path: &Path) -> Result<Reader> {
        let io = |e: std::io::Error| Error::store(format!("{}: {e}", path.display()));
        let mut inner = BufReader::with_capacity(1 << 20, File::open(path).map_err(io)?);
        let mut magic = [0u8; 8];
        inner.read_exact(&mut magic).map_err(io)?;
        if &magic != MAGIC {
            if magic[..7] == MAGIC[..7] {
                return Err(Error::store(format!(
                    "{} is an ingestion store of format {}; this build reads format {}: scan again into a new store",
                    path.display(),
                    magic[7],
                    MAGIC[7]
                )));
            }
            return Err(Error::store(format!("{} is not an ingestion store", path.display())));
        }
        Ok(Reader { inner, offset: MAGIC.len() as u64, path: path.to_path_buf() })
    }

    /// The next record, the end of the file, or a damaged record. A bad
    /// length or check does not establish where the file ends.
    fn next(&mut self) -> Result<Next> {
        let mut len = [0u8; 4];
        match read_full(&mut self.inner, &mut len) {
            Ok(0) => return Ok(Next::End),
            Ok(4) => {}
            Ok(_) => return Ok(Next::Torn),
            Err(e) => return Err(Error::store(format!("{}: {e}", self.path.display()))),
        }
        let len = u32::from_le_bytes(len) as usize;
        if len == 0 || len > MAX_RECORD {
            return Ok(Next::Torn);
        }
        let mut body = vec![0u8; len + 8];
        match read_full(&mut self.inner, &mut body) {
            Ok(n) if n == body.len() => {}
            Ok(_) => return Ok(Next::Torn),
            Err(e) => return Err(Error::store(format!("{}: {e}", self.path.display()))),
        }
        let check = body.split_off(len);
        if keccak256(&body)[..8] != check[..] {
            return Ok(Next::Torn);
        }
        self.offset += 4 + len as u64 + 8;
        Ok(Next::Record(body, self.offset))
    }
}

/// Reads until `buf` is full or the file ends; returns the bytes read.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

pub(crate) fn put_u8(w: &mut Vec<u8>, v: u8) {
    w.push(v);
}
pub(crate) fn put_u32(w: &mut Vec<u8>, v: u32) {
    w.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_u64(w: &mut Vec<u8>, v: u64) {
    w.extend_from_slice(&v.to_be_bytes());
}
pub(crate) fn put_bytes(w: &mut Vec<u8>, v: &[u8]) {
    put_u32(w, v.len() as u32);
    w.extend_from_slice(v);
}

pub(crate) fn encode_log(w: &mut Vec<u8>, l: &IngestedLog) {
    put_u64(w, l.block_number);
    w.extend_from_slice(l.block_hash.as_slice());
    put_u64(w, l.block_timestamp);
    put_u64(w, l.tx_index);
    w.extend_from_slice(l.tx_hash.as_slice());
    put_u64(w, l.log_index);
    w.extend_from_slice(l.address.as_slice());
    put_u8(w, l.topics.len() as u8);
    for t in &l.topics {
        w.extend_from_slice(t.as_slice());
    }
    put_bytes(w, &l.data);
}

fn encode_boundary(w: &mut Vec<u8>, b: &Boundary) {
    put_u64(w, b.day);
    put_u64(w, b.number);
    w.extend_from_slice(b.hash.as_slice());
    put_u64(w, b.timestamp);
    w.extend_from_slice(b.next_hash.as_slice());
    put_u64(w, b.next_timestamp);
}

fn encode_floors(w: &mut Vec<u8>, f: &FloorRecord) {
    put_u64(w, f.day);
    put_u64(w, f.block_number);
    w.extend_from_slice(f.block_hash.as_slice());
    put_u32(w, f.entries.len() as u32);
    for e in &f.entries {
        put_u64(w, e.meme_id);
        w.extend_from_slice(e.instance_id.as_slice());
        put_u64(w, e.total_max);
        put_u8(w, u8::from(e.has_claim));
    }
    put_u32(w, f.accounts.len() as u32);
    for a in &f.accounts {
        w.extend_from_slice(a.address.as_slice());
        w.extend_from_slice(a.code_hash.as_slice());
        match a.implementation {
            Some(i) => {
                put_u8(w, 1);
                w.extend_from_slice(i.as_slice());
            }
            None => put_u8(w, 0),
        }
    }
}

fn encode_link(w: &mut Vec<u8>, u: &LinkUpdate) {
    put_u8(w, u8::from(u.reset));
    put_u64(w, u.anchor.0);
    w.extend_from_slice(u.anchor.1.as_slice());
    put_u64(w, u.low);
    w.extend_from_slice(u.low_parent.as_slice());
    put_u32(w, u.tops.len() as u32);
    for (n, h) in &u.tops {
        put_u64(w, *n);
        w.extend_from_slice(h.as_slice());
    }
}

const MODES: [SegmentMode; 3] = [SegmentMode::Checked, SegmentMode::UncheckedHistory, SegmentMode::ProofAnchored];
const ANCHOR_KINDS: [AnchorKind; 4] =
    [AnchorKind::None, AnchorKind::LightClient, AnchorKind::PreMergeAccumulator, AnchorKind::Assumed];

fn index_of<T: PartialEq>(all: &[T], v: &T) -> u8 {
    all.iter().position(|x| x == v).expect("a listed value") as u8
}

// The store format uses one byte for each of these counts.
fn commit_counts(addresses: usize, entries: usize) -> Result<(u8, u8)> {
    let addresses = u8::try_from(addresses).map_err(|_| Error::store("too many addresses in a segment"))?;
    let entries = u8::try_from(entries).map_err(|_| Error::store("too many entries in a fork schedule"))?;
    Ok((addresses, entries))
}

fn encode_schedule(w: &mut Vec<u8>, s: &Schedule, entry_count: u8) {
    put_u8(w, entry_count);
    for (activation, schema) in s.entries() {
        match activation {
            Activation::Block(n) => {
                put_u8(w, 0);
                put_u64(w, *n);
            }
            Activation::Timestamp(t) => {
                put_u8(w, 1);
                put_u64(w, *t);
            }
        }
        put_u8(w, index_of(&Schema::ALL, schema));
    }
    match s.horizon() {
        Some(h) => {
            put_u8(w, 1);
            put_u64(w, h);
        }
        None => put_u8(w, 0),
    }
}

fn encode_commit(w: &mut Vec<u8>, c: &Commit) -> Result<()> {
    let (address_count, entry_count) = commit_counts(c.addresses.len(), c.schedule.entries().len())?;
    put_u8(w, index_of(&MODES, &c.mode));
    put_u64(w, c.from);
    put_u64(w, c.to);
    w.extend_from_slice(c.from_parent_hash.as_slice());
    w.extend_from_slice(c.to_hash.as_slice());
    put_u64(w, c.to_timestamp);
    put_u64(w, c.anchor.0);
    w.extend_from_slice(c.anchor.1.as_slice());
    put_u8(w, index_of(&ANCHOR_KINDS, &c.anchor_kind));
    put_u8(w, address_count);
    for a in &c.addresses {
        w.extend_from_slice(a.as_slice());
    }
    encode_schedule(w, &c.schedule, entry_count);
    let s = &c.stats;
    for v in
        [s.blocks, s.bloom_skipped, s.receipt_blocks, s.tx_blocks, s.logs, s.receipt_rlp_bytes, s.receipt_json_bytes]
    {
        put_u64(w, v);
    }
    put_bytes(w, &c.last_header_rlp);
    Ok(())
}

/// A cursor over a record's payload; every read is bounds-checked, and
/// every count is checked against the bytes left before it allocates.
pub(crate) struct Payload<'a> {
    b: &'a [u8],
}

impl<'a> Payload<'a> {
    pub(crate) fn new(b: &'a [u8]) -> Self {
        Payload { b }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        if self.b.len() < n {
            return Err(Error::store("a record shorter than its fields"));
        }
        let (head, rest) = self.b.split_at(n);
        self.b = rest;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    pub(crate) fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    pub(crate) fn b256(&mut self) -> Result<B256> {
        Ok(B256::from_slice(self.take(32)?))
    }

    fn address(&mut self) -> Result<Address> {
        Ok(Address::from_slice(self.take(20)?))
    }

    fn flag(&mut self) -> Result<bool> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::store("a flag that is neither 0 nor 1")),
        }
    }

    fn bytes(&mut self) -> Result<Bytes> {
        let n = self.u32()? as usize;
        Ok(Bytes::copy_from_slice(self.take(n)?))
    }

    /// The next `n` bytes.
    pub(crate) fn bytes_exact(&mut self, n: usize) -> Result<&'a [u8]> {
        self.take(n)
    }

    /// A count of items each at least `min_size` bytes long.
    pub(crate) fn count(&mut self, min_size: usize) -> Result<usize> {
        let n = self.u32()? as usize;
        if n.checked_mul(min_size).is_none_or(|need| need > self.b.len()) {
            return Err(Error::store("a count larger than the record"));
        }
        Ok(n)
    }

    /// A u64 count, as [`Payload::count`].
    pub(crate) fn count64(&mut self, min_size: usize) -> Result<usize> {
        let n = usize::try_from(self.u64()?).map_err(|_| Error::store("a count larger than memory"))?;
        if n.checked_mul(min_size).is_none_or(|need| need > self.b.len()) {
            return Err(Error::store("a count larger than the record"));
        }
        Ok(n)
    }

    fn agreement(&mut self) -> Result<Agreement> {
        Ok(Agreement {
            day: self.u64()?,
            through: self.u64()?,
            through_hash: self.b256()?,
            history: crate::canonical::HistoryCommitment { root: self.b256()?, count: self.u64()? },
            cycle_root: self.b256()?,
        })
    }

    pub(crate) fn finish(&self) -> Result<()> {
        if self.b.is_empty() {
            Ok(())
        } else {
            Err(Error::store("a record longer than its fields"))
        }
    }

    pub(crate) fn log(&mut self) -> Result<IngestedLog> {
        let block_number = self.u64()?;
        let block_hash = self.b256()?;
        let block_timestamp = self.u64()?;
        let tx_index = self.u64()?;
        let tx_hash = self.b256()?;
        let log_index = self.u64()?;
        let address = self.address()?;
        let n = self.u8()?;
        if n > 4 {
            return Err(Error::store("a stored log with more than four topics"));
        }
        let topics = (0..n).map(|_| self.b256()).collect::<Result<Vec<_>>>()?;
        let data = self.bytes()?;
        Ok(IngestedLog {
            block_number,
            block_hash,
            block_timestamp,
            tx_index,
            tx_hash,
            log_index,
            address,
            topics,
            data,
        })
    }

    fn boundary(&mut self) -> Result<Boundary> {
        Ok(Boundary {
            day: self.u64()?,
            number: self.u64()?,
            hash: self.b256()?,
            timestamp: self.u64()?,
            next_hash: self.b256()?,
            next_timestamp: self.u64()?,
        })
    }

    fn floors(&mut self) -> Result<FloorRecord> {
        let day = self.u64()?;
        let block_number = self.u64()?;
        let block_hash = self.b256()?;
        let n = self.count(49)?;
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let meme_id = self.u64()?;
            let instance_id = self.b256()?;
            let total_max = self.u64()?;
            let has_claim = self.flag()?;
            entries.push(FloorEntry { meme_id, instance_id, total_max, has_claim });
        }
        let n = self.count(53)?;
        let mut accounts = Vec::with_capacity(n);
        for _ in 0..n {
            let address = self.address()?;
            let code_hash = self.b256()?;
            let implementation = if self.flag()? { Some(self.address()?) } else { None };
            accounts.push(ProvenAccount { address, code_hash, implementation });
        }
        Ok(FloorRecord { day, block_number, block_hash, entries, accounts })
    }

    fn link(&mut self) -> Result<LinkUpdate> {
        let reset = self.flag()?;
        let anchor = (self.u64()?, self.b256()?);
        let low = self.u64()?;
        let low_parent = self.b256()?;
        let n = self.count(40)?;
        let tops = (0..n).map(|_| Ok((self.u64()?, self.b256()?))).collect::<Result<Vec<_>>>()?;
        Ok(LinkUpdate { reset, anchor, low, low_parent, tops })
    }

    fn schedule(&mut self) -> Result<Schedule> {
        let n = self.u8()?;
        let mut entries = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let activation = match self.u8()? {
                0 => Activation::Block(self.u64()?),
                1 => Activation::Timestamp(self.u64()?),
                k => return Err(Error::store(format!("unknown activation kind {k}"))),
            };
            let schema = *Schema::ALL
                .get(usize::from(self.u8()?))
                .ok_or_else(|| Error::store("an unknown schema in a stored schedule"))?;
            entries.push((activation, schema));
        }
        let schedule = Schedule::new(entries).map_err(|e| Error::store(format!("a stored schedule: {e}")))?;
        Ok(if self.flag()? { schedule.with_horizon(self.u64()?) } else { schedule })
    }

    fn commit(&mut self) -> Result<Commit> {
        let mode = *MODES.get(usize::from(self.u8()?)).ok_or_else(|| Error::store("unknown segment mode"))?;
        let from = self.u64()?;
        let to = self.u64()?;
        let from_parent_hash = self.b256()?;
        let to_hash = self.b256()?;
        let to_timestamp = self.u64()?;
        let anchor = (self.u64()?, self.b256()?);
        let anchor_kind =
            *ANCHOR_KINDS.get(usize::from(self.u8()?)).ok_or_else(|| Error::store("unknown anchor kind"))?;
        let n = self.u8()?;
        let addresses = (0..n).map(|_| self.address()).collect::<Result<Vec<_>>>()?;
        let schedule = self.schedule()?;
        let mut s = [0u64; 7];
        for v in &mut s {
            *v = self.u64()?;
        }
        let stats = SegmentStats {
            blocks: s[0],
            bloom_skipped: s[1],
            receipt_blocks: s[2],
            tx_blocks: s[3],
            logs: s[4],
            receipt_rlp_bytes: s[5],
            receipt_json_bytes: s[6],
        };
        let last_header_rlp = self.bytes()?;
        Ok(Commit {
            mode,
            from,
            to,
            from_parent_hash,
            to_hash,
            to_timestamp,
            anchor,
            anchor_kind,
            addresses,
            schedule,
            stats,
            last_header_rlp,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ethverify::U256;

    pub(crate) fn tmp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("eth-store-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    pub(crate) fn h(n: u64) -> B256 {
        B256::from(U256::from(n * 1_000_003 + 7))
    }

    pub(crate) fn log(block: u64, index: u64) -> IngestedLog {
        IngestedLog {
            block_number: block,
            block_hash: h(block),
            block_timestamp: 1_700_000_000 + 12 * block,
            tx_index: index / 3,
            tx_hash: B256::repeat_byte(index as u8),
            log_index: index,
            address: contracts::MEMES.address,
            topics: vec![B256::repeat_byte(1), B256::repeat_byte(2)],
            data: Bytes::from(vec![index as u8; (index % 70) as usize]),
        }
    }

    /// A checked segment as the scanner would commit it, for tests inside
    /// the crate.
    pub(crate) fn checked(from: u64, to: u64, logs: Vec<IngestedLog>, kind: AnchorKind) -> Segment {
        Segment {
            commit: Commit {
                mode: SegmentMode::Checked,
                from,
                to,
                from_parent_hash: h(from - 1),
                to_hash: h(to),
                to_timestamp: 1_700_000_000 + 12 * to,
                anchor: (to + 100, h(to + 100)),
                anchor_kind: kind,
                addresses: contracts::address_set(),
                schedule: crate::scan::ScanConfig::mainnet().schedule,
                stats: SegmentStats { blocks: to - from + 1, logs: logs.len() as u64, ..Default::default() },
                last_header_rlp: Bytes::new(),
            },
            logs,
            boundaries: vec![],
        }
    }

    #[test]
    fn a_first_header_resumes_at_each_byte_before_the_first_pointer() {
        for n in 0..=MAGIC.len() {
            let dir = tmp(&format!("first-header-{n}"));
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join(FILE_NAME);
            std::fs::write(&path, &MAGIC[..n]).unwrap();
            let mut s = Store::open(&dir).unwrap();
            assert_eq!(std::fs::read(&path).unwrap(), MAGIC.as_slice());
            assert_eq!(read_pointer(&s.pointer).unwrap(), Some(MAGIC.len() as u64));
            assert!(s.commits().is_empty());
            s.commit(checked(10, 19, vec![log(15, 0)], AnchorKind::LightClient)).unwrap();
            drop(s);
            let committed = std::fs::read(&path).unwrap();
            let s = Store::open(&dir).unwrap();
            assert_eq!(s.logs(10, 19).unwrap(), vec![log(15, 0)]);
            assert_eq!(std::fs::read(&path).unwrap(), committed);
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn a_foreign_prefix_or_short_committed_header_is_left_untouched() {
        let dir = tmp("refuse-short-header");
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(FILE_NAME);
        let pointer = dir.join(POINTER_NAME);
        std::fs::write(&path, b"6529X").unwrap();
        assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
        assert_eq!(std::fs::read(&path).unwrap(), b"6529X".as_slice());
        assert!(!pointer.exists());

        std::fs::remove_file(&path).unwrap();
        drop(Store::open(&dir).unwrap());
        let original = std::fs::read(&pointer).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
        assert!(!path.exists());
        assert_eq!(std::fs::read(&pointer).unwrap(), original);
        for n in 0..MAGIC.len() {
            std::fs::write(&path, &MAGIC[..n]).unwrap();
            assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
            assert_eq!(std::fs::read(&path).unwrap(), &MAGIC[..n]);
            assert_eq!(std::fs::read(&pointer).unwrap(), original);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commit_counts_must_fit_one_byte_each() {
        assert_eq!(commit_counts(255, 255).unwrap(), (255, 255));
        assert!(matches!(commit_counts(256, 1), Err(Error::Store(_))));
        // Schedule::new currently allows only strictly increasing schemas.
        assert!(matches!(commit_counts(1, 256), Err(Error::Store(_))));
    }

    #[test]
    fn a_development_segment_at_the_address_limit_survives_reopening() {
        let dir = tmp("commit-counts");
        let addresses: Vec<_> = (0..u8::MAX).map(Address::repeat_byte).collect();
        let segment = || Segment::unchecked((1, 1), h(0), (h(1), 12), &addresses, vec![]).unwrap();
        {
            let mut s = Store::open(&dir).unwrap();
            let committed = std::fs::metadata(s.path()).unwrap().len();
            let mut oversized = segment();
            oversized.commit.addresses.push(Address::repeat_byte(u8::MAX));
            assert!(matches!(s.commit(oversized), Err(Error::Store(_))));
            assert_eq!(std::fs::metadata(s.path()).unwrap().len(), committed);
            assert!(s.commits().is_empty());
            s.commit(segment()).unwrap();
        }
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.commits().len(), 1);
        assert_eq!(s.commits()[0].addresses(), addresses.as_slice());
        assert_eq!(s.commits()[0].schedule(), &Schedule::mainnet());
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn commits_and_floors_survive_reopening() {
        let dir = tmp("reopen");
        {
            let mut s = Store::open(&dir).unwrap();
            s.commit(checked(10, 19, vec![log(12, 0), log(12, 5), log(19, 1)], AnchorKind::LightClient)).unwrap();
            let mut seg = checked(20, 29, vec![log(25, 0)], AnchorKind::PreMergeAccumulator);
            seg.boundaries.push(Boundary::for_tests(5, 21, h(21), 431_999, h(22), 432_011));
            s.commit(seg).unwrap();
            s.put_floors(&FloorRecord::new(
                5,
                21,
                h(21),
                vec![FloorEntry { meme_id: 559, instance_id: h(1), total_max: 332, has_claim: true }],
                vec![ProvenAccount {
                    address: contracts::MEMES.address,
                    code_hash: h(3),
                    implementation: Some(Address::repeat_byte(4)),
                }],
            ))
            .unwrap();
        }
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.commits().len(), 2);
        assert_eq!(s.commits()[1].anchor_kind(), AnchorKind::PreMergeAccumulator);
        assert_eq!(s.commits()[0].addresses(), contracts::address_set().as_slice());
        assert_eq!(s.commits()[0].schedule(), &crate::scan::ScanConfig::mainnet().schedule);
        assert_eq!(s.log_count(), 4);
        assert_eq!(s.logs(13, 24).unwrap(), vec![log(19, 1)]);
        assert_eq!(s.boundary(5).unwrap().number(), 21);
        let f = s.floors(5).unwrap();
        assert_eq!((f.entries()[0].total_max, f.accounts()[0].implementation), (332, Some(Address::repeat_byte(4))));
        assert_eq!(
            s.mode_ranges(),
            vec![
                (10, 19, SegmentMode::Checked, AnchorKind::LightClient),
                (20, 29, SegmentMode::Checked, AnchorKind::PreMergeAccumulator)
            ]
        );
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn segment_log_counts_must_match_on_commit_and_reopen() {
        let dir = tmp("segment-count");
        let mut s = Store::open(&dir).unwrap();
        let mut segment = checked(10, 19, vec![log(12, 0)], AnchorKind::LightClient);
        segment.commit.stats.logs = 0;
        assert!(matches!(s.commit(segment), Err(Error::Store(_))));
        assert_eq!(s.log_count(), 0);
        assert!(s.commits().is_empty());

        // An existing segment with no log records but a nonzero count.
        let mut body = Vec::new();
        encode_commit(&mut body, &checked(10, 19, vec![log(12, 0)], AnchorKind::LightClient).commit).unwrap();
        s.append(&[(KIND_COMMIT, body)]).unwrap();
        drop(s);
        assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn log_reads_require_the_whole_committed_prefix_even_for_a_partial_range() {
        let dir = tmp("committed-prefix");
        let mut s = Store::open(&dir).unwrap();
        let start = contracts::HISTORY_START;
        s.commit(checked(start, start + 9, vec![], AnchorKind::LightClient)).unwrap();
        let first_end = s.committed;
        let logs = vec![log(start + 10, 0), log(start + 15, 1)];
        s.commit(checked(start + 10, start + 19, logs.clone(), AnchorKind::LightClient)).unwrap();
        // Bytes outside the committed prefix do not affect the read.
        s.file.write_all(&[0xaa; 3]).unwrap();
        let cutoff = start + 12;
        assert_eq!(s.logs(start, cutoff).unwrap(), logs[..1]);
        assert_eq!(s.history_commitment(cutoff).unwrap().count, 1);
        assert!(s.logs(start, start + 9).unwrap().is_empty());

        // A short record and a clean EOF between segments are both
        // incomplete. Neither may yield a partial list or history root.
        for end in [s.committed - 1, first_end] {
            s.file.set_len(end).unwrap();
            assert!(matches!(s.logs(start, cutoff), Err(Error::Store(_))));
            assert!(matches!(s.history_commitment(cutoff), Err(Error::Store(_))));
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Finding 3: a write that fails inside the process is rolled back, so
    /// a retry commits the segment exactly once and the store reopens.
    #[test]
    fn a_failed_write_is_rolled_back_and_a_retry_commits_once() {
        for fault in
            [Fault::AfterRecords(1), Fault::AfterRecords(2), Fault::Sync, Fault::Pointer, Fault::AfterPointerRename]
        {
            let dir = tmp(&format!("fault-{fault:?}"));
            let mut s = Store::open(&dir).unwrap();
            s.commit(checked(10, 19, vec![log(15, 0)], AnchorKind::LightClient)).unwrap();
            let committed = std::fs::metadata(s.path()).unwrap().len();
            let seg = checked(20, 29, vec![log(25, 0), log(26, 1)], AnchorKind::LightClient);
            s.fault = Some(fault);
            assert!(matches!(s.commit(seg.clone()), Err(Error::Store(_))), "{fault:?}");
            // Nothing of the failed write is left, in memory or on disk,
            // and the pointer names the committed length again.
            assert_eq!(std::fs::metadata(s.path()).unwrap().len(), committed, "{fault:?}");
            assert_eq!(read_pointer(&s.pointer).unwrap(), Some(committed), "{fault:?}");
            assert_eq!((s.commits().len(), s.log_count()), (1, 1), "{fault:?}");
            // The store as a restart would find it now opens.
            assert!(!s.poisoned, "{fault:?}");
            // The retry succeeds, and the store reopens with one copy.
            s.fault = None;
            s.commit(seg).unwrap();
            drop(s);
            let s = Store::open(&dir).unwrap();
            assert_eq!((s.commits().len(), s.log_count()), (2, 3), "{fault:?}");
            assert_eq!(s.logs(0, 100).unwrap(), vec![log(15, 0), log(25, 0), log(26, 1)], "{fault:?}");
            drop(s);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// The review's LOW item: a failure after the new pointer was renamed
    /// into place used to truncate the file under it, and the store then
    /// refused to open ("bytes hold commits, ... were committed"). When the
    /// old pointer cannot be written back either, nothing is truncated: the
    /// store refuses further writes, and a reopen finds the segment whole.
    #[test]
    fn a_failure_after_the_pointer_moved_never_leaves_it_past_the_file() {
        let dir = tmp("fault-after-rename");
        let mut s = Store::open(&dir).unwrap();
        s.commit(checked(10, 19, vec![log(15, 0)], AnchorKind::LightClient)).unwrap();
        s.fault = Some(Fault::AfterPointerRenameNoRestore);
        assert!(s.commit(checked(20, 29, vec![log(25, 0)], AnchorKind::LightClient)).is_err());
        assert!(s.poisoned);
        let len = std::fs::metadata(s.path()).unwrap().len();
        assert_eq!(read_pointer(&s.pointer).unwrap(), Some(len), "the pointer and the file agree");
        s.fault = None;
        assert!(s.commit(checked(20, 29, vec![], AnchorKind::LightClient)).is_err(), "poisoned until reopened");
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!((s.commits().len(), s.log_count()), (2, 2));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Records a process wrote before it stopped, its pointer not moved
    /// yet, may be in the page cache only. The open that moves the pointer
    /// over them syncs the data file first, so after a power loss the
    /// pointer never names bytes that didn't reach the disk. An open syncs
    /// once when it also cuts off a torn tail, and not at all when it moves
    /// nothing.
    #[test]
    fn an_open_that_moves_the_pointer_syncs_the_records_first() {
        let dir = tmp("open-sync");
        let steps = |s: &Store| s.steps.lock().unwrap().clone();
        let mut s = Store::open(&dir).unwrap();
        // A new store's first pointer, over the header synced as it was
        // written.
        assert_eq!(steps(&s).last(), Some(&Step::Pointer(MAGIC.len() as u64)));
        s.commit(checked(10, 19, vec![log(15, 0)], AnchorKind::LightClient)).unwrap();
        let first = s.committed;
        s.commit(checked(20, 29, vec![log(25, 0)], AnchorKind::LightClient)).unwrap();
        let len = std::fs::metadata(s.path()).unwrap().len();
        // As a stop between the write and the pointer leaves the folder:
        // the second segment whole in the file, the pointer at the first.
        s.write_pointer(first).unwrap();
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert_eq!(s.commits().len(), 2);
        assert_eq!(read_pointer(&s.pointer).unwrap(), Some(len));
        assert_eq!(steps(&s), [Step::Sync, Step::Pointer(len)], "synced before the pointer moves");
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert!(steps(&s).is_empty(), "nothing moved, nothing synced: {:?}", steps(&s));
        drop(s);
        let torn = || {
            let mut f = OpenOptions::new().append(true).open(dir.join(FILE_NAME)).unwrap();
            f.write_all(&[0xaa; 3]).unwrap();
        };
        // A torn record after the last commit, the pointer already at the
        // length kept: cut off and synced.
        torn();
        let s = Store::open(&dir).unwrap();
        assert_eq!(steps(&s), [Step::Sync]);
        assert_eq!(std::fs::metadata(s.path()).unwrap().len(), len);
        // A torn record after a stop: cut off, synced once, then the
        // pointer moves.
        s.write_pointer(first).unwrap();
        drop(s);
        torn();
        let s = Store::open(&dir).unwrap();
        assert_eq!(steps(&s), [Step::Sync, Step::Pointer(len)]);
        assert_eq!(std::fs::metadata(s.path()).unwrap().len(), len);
        assert_eq!(read_pointer(&s.pointer).unwrap(), Some(len));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_pointer_requires_a_clean_scan_before_recovery() {
        let dir = tmp("missing-pointer");
        let file = dir.join(FILE_NAME);
        let pointer = dir.join(POINTER_NAME);
        let mut s = Store::open(&dir).unwrap();
        s.commit(checked(10, 19, vec![log(15, 0)], AnchorKind::LightClient)).unwrap();
        let first = s.committed as usize;
        s.commit(checked(20, 29, vec![log(25, 0)], AnchorKind::LightClient)).unwrap();
        drop(s);
        let complete = std::fs::read(&file).unwrap();
        std::fs::remove_file(&pointer).unwrap();

        // A failed check in the first commit and a short final record are
        // both ambiguous without the pointer. Preserve all bytes on retry.
        let mut bad_check = complete.clone();
        bad_check[first - 1] ^= 1;
        for bytes in [&bad_check[..], &complete[..complete.len() - 1]] {
            std::fs::write(&file, bytes).unwrap();
            for _ in 0..2 {
                assert!(matches!(Store::open(&dir), Err(Error::Store(_))));
                assert_eq!(std::fs::read(&file).unwrap(), bytes);
                assert_eq!(read_pointer(&pointer).unwrap(), None);
            }
        }

        // A complete file still recovers the missing pointer after sync.
        std::fs::write(&file, &complete).unwrap();
        let s = Store::open(&dir).unwrap();
        let len = complete.len() as u64;
        assert_eq!((s.commits().len(), s.log_count()), (2, 2));
        assert_eq!(std::fs::read(&file).unwrap(), complete);
        assert_eq!(read_pointer(&pointer).unwrap(), Some(len));
        assert_eq!(*s.steps.lock().unwrap(), [Step::Sync, Step::Pointer(len)]);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// P53 §4.6: an index that does not fit 32 bits never reaches the
    /// store, from any source.
    #[test]
    fn indexes_past_32_bits_are_refused_at_commit() {
        let mut far = log(15, 0);
        far.log_index = 1 << 32;
        assert!(check_follows(None, &checked(10, 19, vec![far], AnchorKind::LightClient)).is_err());
        let mut far = log(15, 0);
        far.tx_index = u64::from(u32::MAX) + 1;
        assert!(check_follows(None, &checked(10, 19, vec![far], AnchorKind::LightClient)).is_err());
        let mut edge = log(15, 0);
        (edge.tx_index, edge.log_index) = (u64::from(u32::MAX), u64::from(u32::MAX));
        assert!(check_follows(None, &checked(10, 19, vec![edge], AnchorKind::LightClient)).is_ok());
    }

    #[test]
    fn a_failed_floor_or_link_write_is_rolled_back_too() {
        let dir = tmp("fault-floors");
        let mut s = Store::open(&dir).unwrap();
        s.commit(checked(10, 19, vec![], AnchorKind::LightClient)).unwrap();
        let committed = std::fs::metadata(s.path()).unwrap().len();
        let f = FloorRecord::new(1, 15, h(15), vec![], vec![]);
        s.fault = Some(Fault::Pointer);
        assert!(s.put_floors(&f).is_err());
        let u = LinkUpdate { reset: true, anchor: (100, h(100)), low: 50, low_parent: h(49), tops: vec![(99, h(99))] };
        assert!(s.save_link(u.clone()).is_err());
        assert_eq!(std::fs::metadata(s.path()).unwrap().len(), committed);
        assert!(s.floors(1).is_none() && s.link_checkpoint().is_none());
        s.fault = None;
        s.put_floors(&f).unwrap();
        s.save_link(u).unwrap();
        drop(s);
        let s = Store::open(&dir).unwrap();
        assert!(s.floors(1).is_some());
        assert_eq!(s.link_checkpoint().unwrap().tops().get(&99), Some(&h(99)));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn link_checkpoints_extend_and_survive_reopening() {
        let dir = tmp("link");
        {
            let mut s = Store::open(&dir).unwrap();
            let first = LinkUpdate {
                reset: true,
                anchor: (1_000, h(1_000)),
                low: 800,
                low_parent: h(799),
                tops: vec![(999, h(999)), (899, h(899))],
            };
            s.save_link(first).unwrap();
            // A later anchor, the walk resumed below 800.
            let more = LinkUpdate {
                reset: false,
                anchor: (1_200, h(1_200)),
                low: 500,
                low_parent: h(499),
                tops: vec![(1_199, h(1_199)), (799, h(799)), (599, h(599))],
            };
            s.save_link(more).unwrap();
            // Going back up is refused.
            let up = LinkUpdate { reset: false, anchor: (1_200, h(1_200)), low: 900, low_parent: h(899), tops: vec![] };
            assert!(s.save_link(up).is_err());
        }
        let mut s = Store::open(&dir).unwrap();
        let cp = s.link_checkpoint().unwrap();
        assert_eq!((cp.anchor(), cp.low(), cp.low_parent()), ((1_200, h(1_200)), 500, h(499)));
        assert_eq!(cp.tops().len(), 5);
        // Committed segments prune the hashes at or below them.
        s.commit(checked(500, 699, vec![], AnchorKind::LightClient)).unwrap();
        assert_eq!(s.link_checkpoint().unwrap().tops().keys().copied().collect::<Vec<_>>(), vec![799, 899, 999, 1_199]);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Finding 15: a store exports its history through a cycle's B_N as a
    /// bundle; another store takes it only anchored to that history's root
    /// and count, and then holds the same history.
    #[test]
    fn a_bundle_exported_and_anchored_starts_another_store() {
        use crate::history::{anchor_bundle, HistoryBundle, ProvenHistory};
        let start = contracts::HISTORY_START;
        let dir = tmp("bundle-export");
        let mut s = Store::open(&dir).unwrap();
        let mut seg = checked(start, start + 20, vec![log(start + 3, 0), log(start + 15, 2)], AnchorKind::LightClient);
        let ts = |n: u64| 1_700_000_000 + 12 * n;
        seg.boundaries.push(Boundary::for_tests(
            9,
            start + 15,
            h(start + 15),
            ts(start + 15),
            h(start + 16),
            ts(start + 16),
        ));
        s.commit(seg).unwrap();
        let bundle = s.export_bundle(9).unwrap();
        assert_eq!((bundle.start, bundle.through, bundle.through_hash), (start, start + 15, h(start + 15)));
        assert_eq!(bundle.logs.len(), 2);
        let proven = ProvenHistory {
            cut_number: start + 15,
            cut_hash: h(start + 15),
            cut_timestamp: ts(start + 15),
            history: s.history_commitment(start + 15).unwrap(),
        };
        assert!(s.export_bundle(10).is_err());
        let received = HistoryBundle::decode(&bundle.encode()).unwrap();
        let dir2 = tmp("bundle-import");
        let mut t = Store::open(&dir2).unwrap();
        t.import_bundle(anchor_bundle(received, &proven).unwrap()).unwrap();
        assert_eq!(t.history_commitment(start + 15).unwrap(), proven.history);
        assert_eq!(t.mode_ranges(), vec![(start, start + 15, SegmentMode::ProofAnchored, AnchorKind::None)]);
        // The review's LOW item: the bundle's segment records the horizon.
        assert_eq!(t.commits()[0].schedule().horizon(), Some(crate::scan::MAINNET_HORIZON));
        assert_eq!(t.commits()[0].schedule(), &crate::scan::ScanConfig::mainnet().schedule);
        drop((s, t));
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn mode_and_anchor_must_agree() {
        let mut s = checked(10, 19, vec![], AnchorKind::None);
        assert!(check_follows(None, &s).is_err());
        s.commit.anchor_kind = AnchorKind::Assumed;
        assert!(check_follows(None, &s).is_ok());
        s.commit.mode = SegmentMode::UncheckedHistory;
        assert!(check_follows(None, &s).is_err());
        // A log of an address outside the segment's set.
        let mut other = log(15, 0);
        other.address = Address::repeat_byte(0x77);
        assert!(check_follows(None, &checked(10, 19, vec![other], AnchorKind::LightClient)).is_err());
    }
}
