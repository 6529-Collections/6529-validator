//! How a node holds its history (P53 §11.4, VA21): the history modes, the
//! development mode that takes history on trust, and the seam of
//! proof-anchored history bundles (P53 §4.6).
//!
//! The mode is part of the cycle input's type, so the protocol layer
//! cannot sign an input whose history was not checked: it accepts only
//! inputs whose history marker implements [`Signable`]: [`FullCheck`], and
//! [`NetworkAgreed`] once the node confirmed the network's agreement.
//!
//! | Marker | History | Signable |
//! | --- | --- | --- |
//! | [`FullCheck`] | Every block from A_N's first deployment to B_N + 1 checked: post-merge blocks against headers linked to the node's own light client, pre-merge blocks from era1 files against the pre-merge accumulator (P53 §11.2, §11.4) | Yes |
//! | [`UncheckedHistory`] | `eth_getLogs` taken on trust for some range: a development flag | Never |
//! | [`ProofAnchored`] | A peer's history bundle whose leaves hash to the `historyRoot` of a statement programs A and B proved (VA21's default once the T proof runs, D119), or to the network's agreement (D130) before the node reproduced the agreed root, then checked blocks | Not yet: the seam exists, the proof verifier does not |
//! | [`NetworkAgreed`] | A bundle whose leaves hash to the network's agreed `historyRoot` of cycle M (D130), from which the node reproduced M's STRONG root ([`crate::Store::confirm_agreement`]), then every block after B_M checked; for the cycles after M | Yes |
//!
//! The markers are uninhabited types: no value of them exists, and a
//! `CanonicalInput<FullCheck>` comes only from
//! [`crate::canonical::prepare_checked`], a `CanonicalInput<NetworkAgreed>`
//! only from [`crate::canonical::prepare_network_agreed`]. A fully checked
//! input can be handed to the signing path:
//!
//! ```
//! fn sign_path(input: &eth::CanonicalInput<eth::FullCheck>) {
//!     let _for_signing: eth::SignableInput<'_, eth::FullCheck> = input.signable();
//! }
//! ```
//!
//! An unchecked one cannot; this does not compile:
//!
//! ```compile_fail
//! fn sign_path(input: &eth::CanonicalInput<eth::UncheckedHistory>) {
//!     let _for_signing = input.signable();
//! }
//! ```
//!
//! Nor can a proof-anchored one, until the verifier exists:
//!
//! ```compile_fail
//! fn sign_path(input: &eth::CanonicalInput<eth::ProofAnchored>) {
//!     let _for_signing = input.signable();
//! }
//! ```
//!
//! Nor can a caller make a marker value:
//!
//! ```compile_fail,E0423
//! let _forged = eth::FullCheck;
//! ```
//!
//! ```compile_fail,E0423
//! let _forged = eth::NetworkAgreed;
//! ```
//!
//! # Bundles
//!
//! [`crate::Store::export_bundle`] writes the history through a cycle's
//! B_N as a [`HistoryBundle`], [`HistoryBundle::encode`] serializes it,
//! and [`HistoryBundle::decode`] reads one strictly. Each log carries every
//! field of P53 §4.6's history leaf: block, block hash, block timestamp,
//! transaction index and hash, log index, emitter, topics and data.
//! [`anchor_bundle`] accepts a bundle only if it is consistent
//! ([`HistoryBundle::check`]) and its leaves hash to a given `historyRoot`
//! and `historyCount` for the same B_N (a [`ProvenHistory`]); the leaf binds
//! every one of those fields, so no timestamp or transaction hash can
//! differ from the proven history's. [`crate::Store::import_bundle`] then
//! starts a store with it. Today the
//! [`ProvenHistory`] is whatever the caller supplies; once programs A and B
//! run, it is what [`BundleProofVerifier`] returns for a verified
//! statement. Either way the result is [`ProofAnchored`], never signable.

use crate::api;
use crate::canonical::{history_root, HistoryCommitment};
use crate::contracts;
use crate::error::{Error, Result};
use crate::rpc::RpcClient;
use crate::store::{encode_log, put_u32, put_u64, IngestedLog, Payload, Segment, SegmentSink};
use ethverify::alloy_primitives::keccak256;
use ethverify::{Address, Bytes, Schedule, B256};
use serde_json::Value;
use std::time::{Duration, Instant};

mod sealed {
    pub trait Sealed {}
}

/// The three ways of holding history (P53 VA21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HistoryMode {
    /// Every block checked (P53 §11.2).
    FullCheck,
    /// Some range taken from `eth_getLogs` on trust: development only.
    UncheckedHistory,
    /// A bundle anchored by programs A and B's proofs, or to the network's
    /// agreement (D130): [`ProofAnchored`] before the node reproduced the
    /// agreed root, [`NetworkAgreed`] after. The marker type tells the two
    /// apart; the mode is the same, so no match on it changes.
    ProofAnchored,
}

/// A history marker. Sealed: only this crate defines markers.
pub trait History: sealed::Sealed + Copy + core::fmt::Debug + Send + Sync + 'static {
    /// The mode the marker stands for.
    const MODE: HistoryMode;
}

/// The history markers whose inputs may be signed: [`FullCheck`] and
/// [`NetworkAgreed`].
pub trait Signable: History {}

/// Every block checked. Uninhabited: it exists only as a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FullCheck {}

/// Some history taken on trust. Never signable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UncheckedHistory {}

/// History from a proof-anchored bundle. Not signable until the verifier
/// of programs A and B exists and P53 makes it the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofAnchored {}

/// History from the network's agreement (D130): a bundle whose leaves hash
/// to the agreed `historyRoot` of cycle M, from which this node reproduced
/// M's STRONG root, and every block after B_M checked here (D118).
/// Uninhabited: it exists only as a type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkAgreed {}

impl sealed::Sealed for FullCheck {}
impl sealed::Sealed for UncheckedHistory {}
impl sealed::Sealed for ProofAnchored {}
impl sealed::Sealed for NetworkAgreed {}

impl History for FullCheck {
    const MODE: HistoryMode = HistoryMode::FullCheck;
}
impl History for UncheckedHistory {
    const MODE: HistoryMode = HistoryMode::UncheckedHistory;
}
impl History for ProofAnchored {
    const MODE: HistoryMode = HistoryMode::ProofAnchored;
}
impl History for NetworkAgreed {
    const MODE: HistoryMode = HistoryMode::ProofAnchored;
}
impl Signable for FullCheck {}
impl Signable for NetworkAgreed {}

/// A history bundle (P53 §11.4): every log of A_N from `start` through
/// `through`, a cycle's B_N, as a peer claims them. Nothing in it counts
/// until [`anchor_bundle`] accepts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryBundle {
    /// The first block the bundle covers (A_N's history start).
    pub start: u64,
    /// hash(start - 1), as the exporter's store holds it.
    pub start_parent_hash: B256,
    /// The last block the bundle covers: B_N of a cycle.
    pub through: u64,
    /// hash(through).
    pub through_hash: B256,
    /// ts(through).
    pub through_timestamp: u64,
    /// The logs, in (block, logIndex) order.
    pub logs: Vec<IngestedLog>,
}

const BUNDLE_MAGIC: &[u8; 8] = b"6529HB\x00\x01";
/// The smallest encoded log: a length word and a log without topics or data.
const MIN_LOG_BYTES: usize = 4 + 8 + 32 + 8 + 8 + 32 + 8 + 20 + 1 + 4;

impl HistoryBundle {
    /// P53 §4.6's `historyRoot` and `historyCount` over the bundle's logs.
    ///
    /// # Errors
    ///
    /// [`Error::InputInvalid`] for an index that does not fit its leaf.
    pub fn commitment(&self) -> Result<HistoryCommitment> {
        history_root(&self.logs)
    }

    /// Checks what a bundle must be, whatever its source: a range
    /// `start <= through`, logs of A_N inside it in strictly increasing
    /// (block, logIndex) order, each index within 32 bits, and logs that
    /// agree with each other and with B_N:
    /// - in one block, one block hash and one timestamp; a later block, a
    ///   later timestamp and another hash;
    /// - at `through`, its hash and its timestamp; before it, an earlier
    ///   timestamp;
    /// - in one block, transaction indexes that never decrease along the
    ///   log index, one hash per transaction index and another for each
    ///   other index.
    ///
    /// # Errors
    ///
    /// [`Error::InputInvalid`] naming the first departure.
    pub fn check(&self) -> Result<()> {
        let bad = |what: String| Err(Error::InputInvalid(format!("history bundle: {what}")));
        if self.start > self.through {
            return bad("an empty range".into());
        }
        let set = contracts::address_set();
        let mut prev: Option<&IngestedLog> = None;
        for l in &self.logs {
            let at = l.position();
            if l.block_number < self.start || l.block_number > self.through {
                return bad(format!("a log of block {} outside {}-{}", l.block_number, self.start, self.through));
            }
            if !set.contains(&l.address) {
                return bad(format!("a log of {}, not of A_N", l.address));
            }
            if u32::try_from(l.tx_index).is_err() || u32::try_from(l.log_index).is_err() {
                return bad(format!(
                    "the log at {at:?} has txIndex {} or logIndex {} past 32 bits; refused, not truncated",
                    l.tx_index, l.log_index
                ));
            }
            if l.topics.len() > 4 {
                return bad(format!("the log at {at:?} has more than four topics"));
            }
            let at_cut = l.block_number == self.through;
            if at_cut && (l.block_hash != self.through_hash || l.block_timestamp != self.through_timestamp) {
                return bad(format!("the log at {at:?} names another hash or time for B_N"));
            }
            if !at_cut && l.block_timestamp >= self.through_timestamp {
                return bad(format!("the log at {at:?} is stamped at or after B_N"));
            }
            if let Some(p) = prev {
                if p.position() >= at {
                    return bad(format!("logs out of order or repeated at {at:?}"));
                }
                if p.block_number == l.block_number {
                    if (p.block_hash, p.block_timestamp) != (l.block_hash, l.block_timestamp) {
                        return bad(format!("the logs of block {} name two hashes or times", l.block_number));
                    }
                    if l.tx_index < p.tx_index || (l.tx_index == p.tx_index) != (l.tx_hash == p.tx_hash) {
                        return bad(format!("the transactions of the log at {at:?} do not agree with its block"));
                    }
                } else if l.block_timestamp <= p.block_timestamp || l.block_hash == p.block_hash {
                    return bad(format!("block {} is not stamped after block {}", l.block_number, p.block_number));
                }
            }
            prev = Some(l);
        }
        Ok(())
    }

    /// The bundle's bytes: an 8-byte magic, `start`, `start_parent_hash`,
    /// `through`, `through_hash`, `through_timestamp`, a u64 count, each log
    /// as a u32 length and the store's log encoding, and keccak256 of all
    /// that. Integers are big-endian.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut w = BUNDLE_MAGIC.to_vec();
        put_u64(&mut w, self.start);
        w.extend_from_slice(self.start_parent_hash.as_slice());
        put_u64(&mut w, self.through);
        w.extend_from_slice(self.through_hash.as_slice());
        put_u64(&mut w, self.through_timestamp);
        put_u64(&mut w, self.logs.len() as u64);
        let mut one = Vec::new();
        for l in &self.logs {
            one.clear();
            encode_log(&mut one, l);
            put_u32(&mut w, one.len() as u32);
            w.extend_from_slice(&one);
        }
        let check = keccak256(&w);
        w.extend_from_slice(check.as_slice());
        w
    }

    /// Reads a bundle strictly: the magic and the trailing hash must match,
    /// every count and length is checked against the bytes left before
    /// anything is allocated, nothing may follow the last log, and the
    /// bundle must pass [`HistoryBundle::check`].
    ///
    /// # Errors
    ///
    /// [`Error::InputInvalid`] for any departure from the format.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let bad = |what: &str| Error::InputInvalid(format!("history bundle: {what}"));
        if bytes.len() < BUNDLE_MAGIC.len() + 32 || &bytes[..8] != BUNDLE_MAGIC {
            return Err(bad("not a bundle of this format"));
        }
        let (body, check) = bytes.split_at(bytes.len() - 32);
        if keccak256(body).as_slice() != check {
            return Err(bad("its hash does not match"));
        }
        let mut p = Payload::new(&body[8..]);
        let wrap = |e: Error| bad(&e.to_string());
        let start = p.u64().map_err(wrap)?;
        let start_parent_hash = p.b256().map_err(wrap)?;
        let through = p.u64().map_err(wrap)?;
        let through_hash = p.b256().map_err(wrap)?;
        let through_timestamp = p.u64().map_err(wrap)?;
        let n = p.count64(MIN_LOG_BYTES).map_err(wrap)?;
        let mut logs: Vec<IngestedLog> = Vec::with_capacity(n);
        for _ in 0..n {
            let len = p.u32().map_err(wrap)? as usize;
            let mut one = Payload::new(p.bytes_exact(len).map_err(wrap)?);
            logs.push(one.log().map_err(wrap)?);
            one.finish().map_err(wrap)?;
        }
        p.finish().map_err(wrap)?;
        let bundle = HistoryBundle { start, start_parent_hash, through, through_hash, through_timestamp, logs };
        bundle.check()?;
        Ok(bundle)
    }
}

/// What a verified statement of programs A and B says about a cycle's
/// history (P53 §4.6): B_N, and `historyRoot` and `historyCount` through it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProvenHistory {
    /// cutNumber: B_N.
    pub cut_number: u64,
    /// cutHash: hash(B_N).
    pub cut_hash: B256,
    /// cutTimestamp: ts(B_N).
    pub cut_timestamp: u64,
    /// historyRoot and historyCount through B_N.
    pub history: HistoryCommitment,
}

/// What will confirm a bundle: the statement programs A and B proved for
/// the cycle whose cutoff is `through` (D119). No verifier exists yet (P53
/// M10); this trait is the seam it will fill.
pub trait BundleProofVerifier {
    /// The proven history through `through`, if a verified proof of a cycle
    /// with that cutoff exists.
    ///
    /// # Errors
    ///
    /// When no verified proof covers `through`.
    fn proven_history(&self, through: u64, through_hash: B256) -> Result<ProvenHistory>;
}

/// A bundle whose leaves hash to a proven `historyRoot`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredBundle {
    bundle: HistoryBundle,
    proven: ProvenHistory,
}

impl AnchoredBundle {
    /// The bundle.
    #[must_use]
    pub fn bundle(&self) -> &HistoryBundle {
        &self.bundle
    }

    /// What it was anchored to.
    #[must_use]
    pub fn proven(&self) -> &ProvenHistory {
        &self.proven
    }

    pub(crate) fn into_bundle(self) -> HistoryBundle {
        self.bundle
    }
}

/// Accepts a bundle only if it passes [`HistoryBundle::check`], covers the
/// history from A_N's start through the proven B_N, and its leaves (P53
/// §4.6's, which bind every field of every log) hash to the proven
/// `historyRoot` with `historyCount` leaves.
///
/// # Errors
///
/// [`Error::InputInvalid`] for a bundle that fails its check;
/// [`Error::Unavailable`] for a bundle of another cutoff, or whose logs do
/// not hash to the proven root and count.
pub fn anchor_bundle(bundle: HistoryBundle, proven: &ProvenHistory) -> Result<AnchoredBundle> {
    bundle.check()?;
    let refuse = |why: String| Error::Unavailable {
        what: format!("history bundle through block {}", bundle.through),
        attempts: vec![why],
    };
    if (bundle.through, bundle.through_hash, bundle.through_timestamp)
        != (proven.cut_number, proven.cut_hash, proven.cut_timestamp)
    {
        return Err(refuse(format!(
            "it ends at {} {}, the proof's B_N is {} {}",
            bundle.through, bundle.through_hash, proven.cut_number, proven.cut_hash
        )));
    }
    if bundle.start > contracts::HISTORY_START {
        return Err(refuse(format!("it starts at {}, after A_N's history start", bundle.start)));
    }
    let own = bundle.commitment()?;
    if own != proven.history {
        return Err(refuse(format!(
            "its {} leaves hash to {}, the proof has {} leaves and root {}",
            own.count, own.root, proven.history.count, proven.history.root
        )));
    }
    Ok(AnchoredBundle { bundle, proven: *proven })
}

/// [`anchor_bundle`] against what `verifier` says was proven for the
/// bundle's cutoff.
///
/// # Errors
///
/// The verifier's error, or [`anchor_bundle`]'s.
pub fn anchor_bundle_with(bundle: HistoryBundle, verifier: &dyn BundleProofVerifier) -> Result<AnchoredBundle> {
    let proven = verifier.proven_history(bundle.through, bundle.through_hash)?;
    anchor_bundle(bundle, &proven)
}

/// What [`ingest_unchecked`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UncheckedReport {
    /// `eth_getLogs` requests answered.
    pub requests: u64,
    /// Requests that failed and were split.
    pub splits: u64,
    /// Logs taken.
    pub logs: u64,
    /// Headers fetched for missing timestamps and segment ends.
    pub headers: u64,
    /// Wall-clock time.
    pub elapsed: Duration,
}

/// Converts one `eth_getLogs` entry. `blockTimestamp` is taken when the
/// server gives it; otherwise the timestamp is 0 and must be filled in.
///
/// Every field is read at its JSON-RPC type, as P26 §3.1 reads a raw log:
/// quantities are `0x` and hex digits below `2^64` (no sign, no second
/// prefix), and `removed`, when present, is a JSON boolean. A log marked
/// removed is refused: this mode cannot follow a reorganization. Any other
/// `removed` (a string, a number, `null`) is a malformed answer.
fn log_from_json(endpoint: &str, v: &Value) -> Result<(IngestedLog, bool)> {
    let bad = |what: &str| Error::bad(endpoint, format!("eth_getLogs: {what}"));
    let s = |k: &str| v.get(k).and_then(Value::as_str).ok_or_else(|| bad(&format!("no {k}")));
    let q = |k: &str| -> Result<u64> {
        let t = s(k)?;
        tdh_core::types::parse_quantity(t).map_err(|e| bad(&format!("{k}: {e}")))
    };
    let h = |k: &str| -> Result<B256> { s(k)?.parse::<B256>().map_err(|_| bad(&format!("{k} is not 32 bytes"))) };
    match v.get("removed") {
        None | Some(Value::Bool(false)) => {}
        Some(Value::Bool(true)) => return Err(bad("a removed log")),
        Some(other) => return Err(bad(&format!("removed {other} is not a boolean"))),
    }
    let topics = v
        .get("topics")
        .and_then(Value::as_array)
        .ok_or_else(|| bad("no topics"))?
        .iter()
        .map(|t| t.as_str().and_then(|t| t.parse::<B256>().ok()).ok_or_else(|| bad("a topic is not 32 bytes")))
        .collect::<Result<Vec<_>>>()?;
    if topics.len() > 4 {
        return Err(bad("more than four topics"));
    }
    let data =
        ethverify::alloy_primitives::hex::decode(s("data")?.trim_start_matches("0x")).map_err(|_| bad("data"))?;
    let (block_timestamp, has_ts) = match v.get("blockTimestamp") {
        Some(_) => (q("blockTimestamp")?, true),
        None => (0, false),
    };
    Ok((
        IngestedLog {
            block_number: q("blockNumber")?,
            block_hash: h("blockHash")?,
            block_timestamp,
            tx_index: q("transactionIndex")?,
            tx_hash: h("transactionHash")?,
            log_index: q("logIndex")?,
            address: s("address")?.parse::<Address>().map_err(|_| bad("address"))?,
            topics,
            data: Bytes::from(data),
        },
        has_ts,
    ))
}

/// The development mode: takes the logs of `addresses` in `[from, to]`
/// from `eth_getLogs` on trust, and commits them to `sink` as
/// [`crate::store::SegmentMode::UncheckedHistory`] segments, one per
/// `segment_blocks`. A later checked scan that links its first block to the
/// last unchecked segment's hash authenticates that hash (and records the
/// cutoff witness across the junction), but never these logs.
///
/// Ranges adapt: a failed request is split in two; a quiet one doubles
/// the next. Every log must be of the set and the range, none may repeat,
/// and none may be marked removed.
///
/// # Errors
///
/// [`Error::Config`] for an empty range or one that does not follow the
/// sink; [`Error::Unavailable`] when a single block's logs cannot be had.
#[allow(clippy::too_many_arguments)]
pub fn ingest_unchecked(
    rpc: &RpcClient,
    sink: &mut dyn SegmentSink,
    schedule: &Schedule,
    addresses: &[Address],
    from: u64,
    to: u64,
    segment_blocks: u64,
    mut progress: impl FnMut(u64, u64),
) -> Result<UncheckedReport> {
    let started = Instant::now();
    let mut report = UncheckedReport::default();
    if from > to || segment_blocks == 0 || addresses.is_empty() {
        return Err(Error::Config(format!("empty range {from}-{to}, segment or address set")));
    }
    let mut parent_hash = match sink.last_commit() {
        Some(c) if c.to().checked_add(1) != Some(from) => {
            return Err(Error::Config(format!("the sink ends at {}, the range starts at {from}", c.to())))
        }
        Some(c) => c.to_hash(),
        // The genesis block's parent hash is zero.
        None => match from.checked_sub(1) {
            None => B256::ZERO,
            Some(before) => {
                let h =
                    rpc.first_ok("a header", "eth_getBlockByNumber", |ep| api::headers(rpc, ep, &[before], schedule))?;
                report.headers += 1;
                h[0].hash()
            }
        },
    };
    let mut span: u64 = 10_000;
    let mut seg_from = from;
    // The server a range split stays on: its range or result limit is
    // what the split works down to. Otherwise each request is drawn from
    // the mix.
    let mut splitting: Option<usize> = None;
    loop {
        let seg_to = seg_from.saturating_add(segment_blocks - 1).min(to);
        let mut logs: Vec<IngestedLog> = Vec::new();
        let mut missing_ts: Vec<usize> = Vec::new();
        let mut lo = seg_from;
        loop {
            let hi = lo.saturating_add(span - 1).min(seg_to);
            let ep =
                splitting.take().filter(|&e| rpc.supports(e, "eth_getLogs")).unwrap_or_else(|| rpc.pick("eth_getLogs"));
            match api::get_logs(rpc, ep, lo, hi, addresses) {
                Ok(items) => {
                    rpc.note_success(ep);
                    report.requests += 1;
                    let name = rpc.endpoint(ep).name.clone();
                    for v in &items {
                        let (l, has_ts) = log_from_json(&name, v)?;
                        if l.block_number < lo || l.block_number > hi || !addresses.contains(&l.address) {
                            return Err(Error::bad(
                                &name,
                                format!("eth_getLogs answered a log of block {}", l.block_number),
                            ));
                        }
                        if !has_ts {
                            missing_ts.push(logs.len());
                        }
                        logs.push(l);
                    }
                    if items.len() < 2_000 {
                        span = span.saturating_mul(2).min(500_000);
                    }
                    progress(hi, logs.len() as u64);
                    if hi == seg_to {
                        break;
                    }
                    lo = hi + 1;
                }
                Err(e) => {
                    // A JSON-RPC error here is usually the server's range or
                    // result limit: split, same server. Anything else counts
                    // against the server, so the next try may go elsewhere.
                    if matches!(e, Error::Rpc { .. }) {
                        splitting = Some(ep);
                    } else {
                        rpc.note_failure(ep);
                    }
                    report.splits += 1;
                    if span == 1 {
                        return Err(Error::Unavailable {
                            what: format!("logs of block {lo}"),
                            attempts: vec![e.to_string()],
                        });
                    }
                    span = (span / 2).max(1);
                }
            }
        }
        // Timestamps the server did not give: the blocks' headers (unchecked).
        if !missing_ts.is_empty() {
            let mut blocks: Vec<u64> = missing_ts.iter().map(|&i| logs[i].block_number).collect();
            blocks.sort_unstable();
            blocks.dedup();
            let mut ts = std::collections::BTreeMap::new();
            for chunk in blocks.chunks(100) {
                let hs =
                    rpc.first_ok("headers", "eth_getBlockByNumber", |ep| api::headers(rpc, ep, chunk, schedule))?;
                report.headers += hs.len() as u64;
                for h in hs {
                    ts.insert(h.number(), h.timestamp());
                }
            }
            for i in missing_ts {
                logs[i].block_timestamp = *ts
                    .get(&logs[i].block_number)
                    .ok_or_else(|| Error::Unavailable { what: "a header".into(), attempts: vec![] })?;
            }
        }
        logs.sort_by_key(IngestedLog::position);
        if let Some(w) = logs.windows(2).find(|w| w[0].position() == w[1].position()) {
            return Err(Error::InputInvalid(format!("eth_getLogs gave the log at {:?} twice", w[0].position())));
        }
        let end = rpc.first_ok("a header", "eth_getBlockByNumber", |ep| api::headers(rpc, ep, &[seg_to], schedule))?;
        report.headers += 1;
        report.logs += logs.len() as u64;
        let segment =
            Segment::unchecked((seg_from, seg_to), parent_hash, (end[0].hash(), end[0].timestamp()), addresses, logs)?;
        sink.commit(segment)?;
        parent_hash = end[0].hash();
        if seg_to == to {
            break;
        }
        seg_from = seg_to + 1;
    }
    report.elapsed = started.elapsed();
    Ok(report)
}

/// The history start of TDH v1.4's address set.
#[must_use]
pub fn history_start() -> u64 {
    contracts::HISTORY_START
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A log of Gradients in `block`, stamped 12 s a block after the history
    /// start, one transaction per log index.
    fn log(block: u64, index: u64) -> IngestedLog {
        IngestedLog {
            block_number: block,
            block_hash: B256::repeat_byte(block as u8),
            block_timestamp: 1_700_000_000 + 12 * (block - contracts::HISTORY_START),
            tx_index: index,
            tx_hash: B256::repeat_byte(0x10 + index as u8),
            log_index: index,
            address: contracts::GRADIENTS.address,
            topics: vec![B256::repeat_byte(1)],
            data: Bytes::from(vec![7u8; index as usize]),
        }
    }

    fn bundle() -> HistoryBundle {
        let s = contracts::HISTORY_START;
        HistoryBundle {
            start: s,
            start_parent_hash: B256::repeat_byte(9),
            through: s + 100,
            through_hash: B256::repeat_byte(8),
            through_timestamp: 1_700_000_000 + 12 * 100,
            logs: vec![log(s, 0), log(s, 3), log(s + 50, 1)],
        }
    }

    #[test]
    fn bundles_round_trip_and_decode_strictly() {
        let b = bundle();
        let bytes = b.encode();
        assert_eq!(HistoryBundle::decode(&bytes).unwrap(), b);
        // Any changed byte: the trailing hash catches it.
        for i in [0, 9, 60, bytes.len() / 2, bytes.len() - 1] {
            let mut x = bytes.clone();
            x[i] ^= 1;
            assert!(HistoryBundle::decode(&x).is_err(), "byte {i}");
        }
        // Well-formed but out of order, outside the range, or not of A_N.
        let spoilers: [fn(&mut HistoryBundle); 4] = [
            |b| b.logs.swap(0, 1),
            |b| b.logs[2].block_number = b.through + 1,
            |b| b.logs[1].address = Address::repeat_byte(5),
            |b| b.logs.push(b.logs[2].clone()),
        ];
        for f in spoilers {
            let mut bad = bundle();
            f(&mut bad);
            assert!(matches!(HistoryBundle::decode(&bad.encode()), Err(Error::InputInvalid(_))));
        }
        // A count larger than the bytes is refused before allocating.
        let mut huge = bundle();
        huge.logs.clear();
        let mut x = huge.encode();
        let at = 8 + 8 + 32 + 8 + 32 + 8;
        x[at..at + 8].copy_from_slice(&u64::MAX.to_be_bytes());
        let n = x.len() - 32;
        let check = keccak256(&x[..n]);
        x[n..].copy_from_slice(check.as_slice());
        assert!(HistoryBundle::decode(&x).is_err());
    }

    /// Every field of the history leaf is checked for consistency before a
    /// bundle is anchored: within a block, across blocks and at B_N; and an
    /// index past 32 bits is refused from the bytes, not truncated.
    #[test]
    fn a_bundle_whose_logs_disagree_is_refused() {
        assert!(bundle().check().is_ok());
        type Spoil = fn(&mut HistoryBundle);
        let spoilers: [(&str, Spoil); 9] = [
            ("two times in one block", |b| b.logs[1].block_timestamp += 1),
            ("two hashes in one block", |b| b.logs[1].block_hash = B256::repeat_byte(0x77)),
            ("a later block stamped earlier", |b| b.logs[2].block_timestamp = b.logs[0].block_timestamp),
            ("one transaction hash for two indexes", |b| b.logs[1].tx_hash = b.logs[0].tx_hash),
            ("two hashes for one transaction", |b| b.logs[1].tx_index = 0),
            ("a transaction index going back", |b| {
                b.logs[0].tx_index = 5;
                b.logs[0].tx_hash = B256::repeat_byte(0x55);
            }),
            ("a log stamped at B_N's time", |b| b.logs[2].block_timestamp = b.through_timestamp),
            ("a log of B_N with another hash", |b| {
                b.logs.push(log(b.through, 0));
                b.logs[3].block_timestamp = b.through_timestamp;
            }),
            ("a log index past 32 bits", |b| b.logs[2].log_index += 1 << 32),
        ];
        for (name, spoil) in spoilers {
            let mut b = bundle();
            spoil(&mut b);
            assert!(matches!(b.check(), Err(Error::InputInvalid(_))), "{name}");
            assert!(matches!(HistoryBundle::decode(&b.encode()), Err(Error::InputInvalid(_))), "{name}");
            let proven = ProvenHistory {
                cut_number: b.through,
                cut_hash: b.through_hash,
                cut_timestamp: b.through_timestamp,
                history: bundle().commitment().unwrap(),
            };
            assert!(matches!(anchor_bundle(b, &proven), Err(Error::InputInvalid(_))), "{name}");
        }
        // A log of B_N that agrees with it is fine.
        let mut b = bundle();
        let mut at_cut = log(b.through, 0);
        (at_cut.block_hash, at_cut.block_timestamp) = (b.through_hash, b.through_timestamp);
        b.logs.push(at_cut);
        assert!(b.check().is_ok());
    }

    /// P26 §3.1 (vector 69): `removed`, when present, is a JSON boolean. A
    /// log marked removed is refused, and any other value is a malformed
    /// answer, never read as false. Quantities have no sign or second prefix.
    #[test]
    fn an_eth_get_logs_entry_is_read_at_its_types() {
        let entry = |removed: Option<serde_json::Value>| {
            let mut v = serde_json::json!({
                "address": format!("{:#x}", contracts::GRADIENTS.address),
                "topics": [format!("{:#x}", B256::repeat_byte(1))],
                "data": "0x07",
                "blockNumber": "0x10",
                "blockHash": format!("{:#x}", B256::repeat_byte(2)),
                "transactionHash": format!("{:#x}", B256::repeat_byte(3)),
                "transactionIndex": "0x0",
                "logIndex": "0x1",
            });
            if let Some(r) = removed {
                v["removed"] = r;
            }
            v
        };
        let (l, has_ts) = log_from_json("e", &entry(None)).unwrap();
        assert_eq!((l.block_number, l.tx_index, l.log_index, has_ts), (16, 0, 1, false));
        assert!(log_from_json("e", &entry(Some(serde_json::json!(false)))).is_ok());
        let refused = |v: serde_json::Value| match log_from_json("e", &v) {
            Err(Error::BadAnswer { reason, .. }) => reason,
            other => panic!("accepted {v}: {other:?}"),
        };
        assert!(refused(entry(Some(serde_json::json!(true)))).contains("a removed log"));
        let not_booleans = [serde_json::json!("false"), serde_json::json!(0), Value::Null, serde_json::json!("true")];
        for r in not_booleans {
            assert!(refused(entry(Some(r.clone()))).contains("is not a boolean"), "{r}");
        }
        for (k, q) in [("blockNumber", "+0x10"), ("blockNumber", "0x+10"), ("logIndex", "0x0x1"), ("logIndex", "1")] {
            let mut v = entry(None);
            v[k] = serde_json::json!(q);
            refused(v);
        }
        let mut v = entry(None);
        v["blockNumber"] = serde_json::json!("0x10000000000000000");
        refused(v);
    }

    #[test]
    fn a_bundle_is_anchored_only_by_its_proven_root_and_count() {
        let b = bundle();
        let proven = ProvenHistory {
            cut_number: b.through,
            cut_hash: b.through_hash,
            cut_timestamp: b.through_timestamp,
            history: b.commitment().unwrap(),
        };
        assert_eq!(anchor_bundle(b.clone(), &proven).unwrap().bundle(), &b);
        // The same logs, every one shifted by a day and given another
        // transaction hash, still consistent with each other: the history
        // leaf binds both, so the root differs.
        let mut shifted = b.clone();
        for l in &mut shifted.logs {
            l.block_timestamp -= 86_400;
            l.tx_hash.0[0] ^= 0xff;
        }
        assert!(shifted.check().is_ok());
        assert!(matches!(anchor_bundle(shifted, &proven), Err(Error::Unavailable { .. })));
        // One log dropped: the count and the root differ.
        let mut short = b.clone();
        short.logs.pop();
        assert!(matches!(anchor_bundle(short, &proven), Err(Error::Unavailable { .. })));
        // The right logs claimed for another cutoff.
        let other = ProvenHistory { cut_hash: B256::repeat_byte(7), ..proven };
        assert!(anchor_bundle(b.clone(), &other).is_err());
        // The right root with a wrong count.
        let wrong_count = ProvenHistory {
            history: HistoryCommitment { count: proven.history.count + 1, ..proven.history },
            ..proven
        };
        assert!(anchor_bundle(b, &wrong_count).is_err());
    }
}
