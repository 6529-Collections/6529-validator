//! The checked scan (P53 §11.2, P52 §3.3 steps 1-4, P27 §4.1): for a block
//! range linked to a finalized anchor, every log of the address set, each
//! with an authenticated transaction hash.
//!
//! 1. **Link.** Headers are fetched from the anchor down to the first block
//!    of the range, and each must hash to its child's parentHash, the top
//!    one to the anchor's hash. The walk keeps the hash of every segment's
//!    last block (a "top"), and the headers of at most
//!    [`ScanConfig::keep_headers`] blocks at the top of the range, whole
//!    segments only; any other segment's headers are fetched again when its
//!    turn comes and linked to its top. Each segment is checked again with
//!    `ethverify::verify_chain` against the hash its top must have, which
//!    also checks numbers, timestamps and the fork schema of every header.
//! 2. **Bloom or receipts.** A block whose header bloom excludes every
//!    address of the set is skipped (`ethverify::bloom_proves_absence`).
//!    Every other block's receipts are fetched by block hash and must
//!    rebuild its receiptsRoot (`ethverify::verify_receipts`), which binds
//!    every log in order: a server cannot omit, add or reorder one. An
//!    answer may not exceed what the block's authenticated gas use allows
//!    ([`crate::api::receipts_cap`]).
//! 3. **Transactions.** For each block with a log of the set, the block's
//!    transactions are fetched and must rebuild its transactionsRoot, which
//!    gives each log its transaction hash (`VerifiedReceipts::into_logs`).
//! 4. **Boundaries.** Each pair of linked headers that straddles a UTC
//!    midnight t_N is the cutoff witness of that day (P26 §4.2), checked by
//!    `ethverify::verify_cutoff`; both headers are at or below the
//!    finalized anchor, so B_N + 1 is final. Where the range follows an
//!    unchecked or proof-anchored segment, whose header the store does not
//!    hold, the header before the range is fetched and must hash to the
//!    first block's parentHash, so the witness across the junction is
//!    recorded too.
//!
//! # A walk that resumes
//!
//! A full check links every header from the anchor down to A_N's first
//! deployment, more than ten million of them. The walk records its progress
//! in the sink ([`SegmentSink::save_link`]): the anchor, the lowest block
//! linked, its parent hash and the tops, every
//! [`ScanConfig::link_checkpoint_every`] headers. A later scan walks from
//! its own, newer anchor down to the recorded anchor; if that block's hash
//! is the recorded one, it continues below the recorded lowest block
//! instead of walking the same headers again.
//!
//! # The fork horizon
//!
//! [`ScanConfig::mainnet`] carries a horizon (P52 TP11, P53 §4.6, §11): the
//! earliest candidate date of the next Ethereum fork. A block stamped at or
//! after it has no schema, whatever its shape: once linked it is
//! UNKNOWN_FORMAT, a schema pause, and nothing in it is read. The walk to
//! the anchor may pass such headers, reading only their hash and
//! parentHash.
//!
//! An answer that fails a check moves that request to the next server
//! (UNAVAILABLE from the first only); when no server passes, the scan stops
//! with [`Error::Unavailable`] and commits nothing for the segment. A
//! format the schema registry does not know stops it at once
//! ([`Error::is_schema_pause`]). Each segment is committed to the sink only
//! when all its blocks passed, with the address set and the schedule it was
//! checked under, or rc.24's horizon, for a segment wholly before it
//! ([`stamped_schedule`]). That stamp covers how the execution headers were
//! decoded; the anchor they link to is checked by this build's light
//! client.

use crate::anchor::FinalizedAnchor;
use crate::api::{self, BlockRef, ServedReceipts};
use crate::contracts;
use crate::error::{Error, Result};
use crate::rpc::RpcClient;
use crate::store::{
    AnchorKind, Boundary, Commit, IngestedLog, LinkCheckpoint, LinkUpdate, Segment, SegmentMode, SegmentSink,
    SegmentStats,
};
use ethverify::alloy_eips::eip2718::Encodable2718;
use ethverify::{
    bloom_proves_absence, verify_chain, verify_receipts, Address, Header, Schedule, VerifiedReceipts, B256, DAY,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The mainnet fork horizon this release falls back to (P52 TP11; RG3 as
/// amended for rc.25): 2027-01-15 00:00:00 UTC, day 20,833, the light
/// client's `lightclient::config::MAINNET_NEXT_FORK_EARLIEST_TIME`, and
/// program B's default (`ethverify_b::fork::MAINNET_HORIZON`). Glamsterdam,
/// Ethereum's next fork, has no mainnet date set: its Hoodi upgrade was
/// postponed on 22 Oct 2026 with no new date, and mid-January 2027 is the
/// earliest date reported. A node reads by the rule set in force
/// (ethKnownUntil, [`ScanConfig::mainnet_until`]); this date only where no
/// rule sets one. A release that adds the Amsterdam schema moves it to the
/// fork after.
pub const MAINNET_HORIZON: u64 = lightclient::config::MAINNET_NEXT_FORK_EARLIEST_TIME;

/// The earliest fork horizon among the releases that may still read this
/// store: 0.1.0-rc.24's, 2026-12-01 00:00:00 UTC (day 20,788). The updater
/// can send a node back to rc.24, whose canonical check refuses a segment
/// stamped with a later horizon than its own, whatever its blocks.
pub const PREVIOUS_HORIZON: u64 = 20_788 * DAY;

/// The schedule a segment is stored with: `schedule` with
/// [`PREVIOUS_HORIZON`] when the segment's last block, stamped
/// `to_timestamp`, comes before it and `schedule`'s own horizon is later;
/// else `schedule` as it is. The blocks of such a segment decode the same
/// under both horizons, since a horizon only cuts the schedule off, so an
/// older release that reads the store accepts them and this one reads them
/// as before. A segment with a block at or after [`PREVIOUS_HORIZON`] keeps
/// this build's horizon: no older release could compute those days.
pub fn stamped_schedule(schedule: &Schedule, to_timestamp: u64) -> Schedule {
    match schedule.horizon() {
        Some(h) if h > PREVIOUS_HORIZON && to_timestamp < PREVIOUS_HORIZON => {
            schedule.clone().with_horizon(PREVIOUS_HORIZON)
        }
        _ => schedule.clone(),
    }
}

/// How the scan reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanConfig {
    /// The address set A_N.
    pub addresses: Vec<Address>,
    /// The fork schedule headers are decoded under, with its horizon.
    pub schedule: Schedule,
    /// Headers per batch.
    pub header_batch: usize,
    /// `eth_getBlockReceipts` calls per batch.
    pub receipts_batch: usize,
    /// Requests in flight at once.
    pub workers: usize,
    /// Header ranges in one wave of the walk, per worker. A wave waits for
    /// its slowest range before the next starts, so a wide one keeps every
    /// server busy for longer between waits (rc.8 join speed: two ranges
    /// per worker left one request in flight for most of the walk).
    pub wave_per_worker: usize,
    /// Blocks per committed segment.
    pub segment_blocks: u64,
    /// The most linked headers kept in memory; the segments below them are
    /// fetched again (step 1).
    pub keep_headers: u64,
    /// Headers walked between two records of the walk's progress.
    pub link_checkpoint_every: u64,
}

impl ScanConfig {
    /// TDH v1.4's address set on the mainnet schedule with this release's
    /// fallback horizon ([`MAINNET_HORIZON`]), and defaults sized for a
    /// public server.
    #[must_use]
    pub fn mainnet() -> Self {
        Self::mainnet_until(MAINNET_HORIZON)
    }

    /// [`ScanConfig::mainnet`] with the fork horizon `horizon`, Unix
    /// seconds: the one in force (the 6529 chain's ethKnownUntil). No
    /// header stamped at or after it decodes.
    #[must_use]
    pub fn mainnet_until(horizon: u64) -> Self {
        ScanConfig {
            addresses: contracts::address_set(),
            schedule: Schedule::mainnet().with_horizon(horizon),
            header_batch: 100,
            receipts_batch: 4,
            workers: 4,
            wave_per_worker: 6,
            segment_blocks: 1_000,
            keep_headers: 50_000,
            link_checkpoint_every: 100_000,
        }
    }
}

/// What one block came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BlockOutcome {
    /// The header's bloom proves the block holds no log of the set.
    BloomSkipped,
    /// The receipts were checked and hold no log of the set.
    NoLogs,
    /// The receipts and transactions were checked; the logs of the set.
    Logs(Vec<IngestedLog>),
}

/// What a scan did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanReport {
    /// The first block scanned.
    pub from: u64,
    /// The last block scanned.
    pub to: u64,
    /// Counters summed over the segments.
    pub stats: SegmentStats,
    /// Headers fetched, linking and refetching included.
    pub headers_fetched: u64,
    /// Whether the walk resumed from a recorded checkpoint.
    pub resumed: bool,
    /// The boundaries found.
    pub boundaries: Vec<Boundary>,
    /// Wall-clock time.
    pub elapsed: Duration,
}

impl ScanReport {
    /// Blocks checked per second.
    #[must_use]
    pub fn blocks_per_second(&self) -> f64 {
        self.stats.blocks as f64 / self.elapsed.as_secs_f64().max(1e-9)
    }

    /// The share of blocks whose bloom proved absence.
    #[must_use]
    pub fn bloom_skip_rate(&self) -> f64 {
        self.stats.bloom_skipped as f64 / (self.stats.blocks.max(1)) as f64
    }
}

/// A cutoff witness found by a walk, with its two headers, both linked to
/// the anchor. Made only by [`Scanner::link_boundaries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkedBoundary {
    boundary: Boundary,
    b_n: Header,
    next: Header,
}

impl LinkedBoundary {
    /// The witness.
    #[must_use]
    pub fn boundary(&self) -> &Boundary {
        &self.boundary
    }

    /// B_N's header.
    #[must_use]
    pub fn b_n(&self) -> &Header {
        &self.b_n
    }

    /// B_N + 1's header.
    #[must_use]
    pub fn next(&self) -> &Header {
        &self.next
    }
}

/// The scanner.
pub struct Scanner<'a> {
    rpc: &'a RpcClient,
    cfg: ScanConfig,
    /// The schedule without its horizon: the walk decodes headers past the
    /// horizon only to hash them and read their parentHash.
    walk_schedule: Schedule,
    progress: Option<&'a (dyn Fn(Progress) + Sync)>,
}

/// What a long scan reports as it goes ([`Scanner::with_progress`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Headers linked so far, walking down from the anchor, and the lowest
    /// block reached.
    Linked {
        /// Headers linked.
        headers: u64,
        /// The lowest block linked.
        down_to: u64,
    },
    /// Headers read so far in the walk, linked or not yet: each range of a
    /// wave as it comes (B101: a wave is up to `workers x wave_per_worker`
    /// ranges, about 9,600 headers by default, linked only once all of them
    /// are here, and a joiner's count of headers stood still meanwhile).
    Fetched {
        /// Headers read.
        headers: u64,
    },
    /// The walk reached a recorded checkpoint and continues below it.
    Resumed {
        /// The lowest block the checkpoint had linked.
        low: u64,
    },
    /// Blocks of the segment under way checked so far, as each batch of
    /// receipts is in and checked (B145: the count moved only when a
    /// segment of 1,000 blocks was committed, and a joiner over Tor read "0
    /// of 11,345" for ten minutes). The blocks its header's summary rules
    /// out count in step with the others. Reports from several threads may
    /// come out of order; a reader keeps the highest.
    Checked {
        /// Blocks of this segment checked, at most its length.
        blocks: u64,
    },
    /// A segment was checked and committed.
    Committed {
        /// Its last block.
        to: u64,
        /// That block's hash, linked to the scan's anchor.
        to_hash: B256,
        /// Its counters.
        stats: SegmentStats,
    },
}

/// One step of a walk, as [`Scanner::walk_down`] reports it.
enum WalkEvent<'h> {
    /// A linked header, in descending order.
    Header(&'h Header),
    /// A wave was linked down to `low`, whose parentHash is `low_parent`.
    Linked { low: u64, low_parent: B256, fetched: u64 },
    /// The walk reached the checkpoint's anchor and continues below it.
    Jumped(&'h LinkCheckpoint),
}

/// What a scan's walk produced.
struct Linked {
    /// The kept headers, ascending, ending at `to`.
    kept: Vec<Header>,
    /// The hash of every segment end, of `to` and of the anchor.
    tops: BTreeMap<u64, B256>,
    /// hash(from - 1), when the walk or a checkpoint gave it.
    below: Option<B256>,
    fetched: u64,
    resumed: bool,
}

impl<'a> Scanner<'a> {
    /// A scanner over `rpc`.
    ///
    /// # Errors
    ///
    /// [`Error::Config`] for an empty address set or one of more than 255
    /// addresses, or zero batch sizes.
    pub fn new(rpc: &'a RpcClient, mut cfg: ScanConfig) -> Result<Self> {
        cfg.addresses.sort();
        cfg.addresses.dedup();
        if cfg.addresses.is_empty() || cfg.addresses.len() > 255 {
            return Err(Error::Config("the address set must have 1-255 addresses".into()));
        }
        if cfg.header_batch == 0
            || cfg.receipts_batch == 0
            || cfg.workers == 0
            || cfg.wave_per_worker == 0
            || cfg.segment_blocks == 0
            || cfg.link_checkpoint_every == 0
        {
            return Err(Error::Config("batch sizes, workers and the segment length must be positive".into()));
        }
        let walk_schedule =
            Schedule::new(cfg.schedule.entries().to_vec()).map_err(|e| Error::Config(format!("the schedule: {e}")))?;
        Ok(Scanner { rpc, cfg, walk_schedule, progress: None })
    }

    /// Reports progress to `f` as headers link and segments commit.
    #[must_use]
    pub fn with_progress(mut self, f: &'a (dyn Fn(Progress) + Sync)) -> Self {
        self.progress = Some(f);
        self
    }

    fn report(&self, p: Progress) {
        if let Some(f) = self.progress {
            f(p);
        }
    }

    /// The configuration.
    #[must_use]
    pub fn config(&self) -> &ScanConfig {
        &self.cfg
    }

    /// Scans blocks `[from, to]` linked to `anchor` and commits them to
    /// `sink` segment by segment. When the sink holds commits, `from` must
    /// follow the last one and the linked chain must reach its hash. The
    /// walk resumes from the sink's link checkpoint when one is on the
    /// anchor's chain, and records its own.
    ///
    /// # Errors
    ///
    /// [`Error::Waiting`] if `to` is above the anchor; [`Error::Config`]
    /// for a range that does not follow the sink; [`Error::Unavailable`] or
    /// a schema pause (a block past the horizon included) from the checks;
    /// [`Error::Store`] from the sink. The segments committed before an
    /// error stay committed.
    pub fn scan(&self, sink: &mut dyn SegmentSink, anchor: &FinalizedAnchor, from: u64, to: u64) -> Result<ScanReport> {
        self.scan_inner(sink, anchor, from, to, false)
    }

    /// [`Scanner::scan`], where an empty `sink` is taken to follow block
    /// `from - 1`, as a store whose last commit ends there: that block's
    /// header is read (checked against the first block's parent hash) and a
    /// day boundary between the two is found, as the scan after such a
    /// commit finds it. For blocks checked ahead of a history that ends at
    /// `from - 1` and is committed later (the joiner's scan while the
    /// network's history downloads); the store checks the link then.
    ///
    /// # Errors
    ///
    /// As [`Scanner::scan`].
    pub fn scan_after(
        &self,
        sink: &mut dyn SegmentSink,
        anchor: &FinalizedAnchor,
        from: u64,
        to: u64,
    ) -> Result<ScanReport> {
        self.scan_inner(sink, anchor, from, to, true)
    }

    fn scan_inner(
        &self,
        sink: &mut dyn SegmentSink,
        anchor: &FinalizedAnchor,
        from: u64,
        to: u64,
        after_parent: bool,
    ) -> Result<ScanReport> {
        let started = Instant::now();
        if to > anchor.number() {
            return Err(Error::Waiting(format!("block {to} is above the finalized anchor {}", anchor.number())));
        }
        if from > to {
            return Err(Error::Config(format!("empty range {from}-{to}")));
        }
        let (mut prev_hash, mut prev_header) = match sink.last_commit() {
            Some(c) if c.to().checked_add(1) != Some(from) => {
                return Err(Error::Config(format!("the sink ends at {}, the scan starts at {from}", c.to())))
            }
            Some(c) => (
                Some(c.to_hash()),
                if c.last_header_rlp().is_empty() {
                    None
                } else {
                    Some(
                        Header::decode_linked(c.last_header_rlp(), &self.cfg.schedule, c.to_hash())
                            .map_err(|e| Error::store(format!("the last commit's header: {e}")))?,
                    )
                },
            ),
            None => (None, None),
        };
        // The junction after an unchecked or proof-anchored segment: its
        // last header is fetched once the first block's parentHash is known.
        let mut junction = (prev_hash.is_some() || after_parent) && prev_header.is_none();

        let segments = self.segments(from, to);
        let keep_from = self.keep_from(from, to);
        let linked = self.link(sink, anchor, from, to, keep_from)?;
        if let (Some(h), Some(below)) = (prev_hash, linked.below) {
            if below != h {
                return Err(Error::store(format!(
                    "block {} on the anchor's chain is {below}, the store holds {h}",
                    from.saturating_sub(1)
                )));
            }
        }
        let mut report =
            ScanReport { from, to, headers_fetched: linked.fetched, resumed: linked.resumed, ..Default::default() };
        // The kept headers end at `to`: one chain, checked once under the
        // schedule with its horizon.
        if !linked.kept.is_empty() {
            verify_chain(&linked.kept, &self.cfg.schedule, linked.tops[&to]).map_err(|e| Error::verify(None, e))?;
        }
        let kept_from = linked.kept.first().map_or(u64::MAX, Header::number);

        for (a, b) in segments {
            let refetched;
            let headers: &[Header] = if a >= kept_from {
                let i = (a - kept_from) as usize;
                &linked.kept[i..=(b - kept_from) as usize]
            } else {
                refetched = self.fetch_segment(a, b, &linked.tops)?;
                report.headers_fetched += refetched.len() as u64;
                &refetched
            };
            let first_parent = headers[0].parent_hash();
            if prev_hash.is_some_and(|h| h != first_parent) {
                return Err(Error::store(format!("block {a} does not follow the previous segment")));
            }
            if junction {
                prev_header = Some(self.junction_header(a, first_parent)?);
                report.headers_fetched += 1;
                junction = false;
            }
            let (logs, mut stats) = self.process(headers)?;
            stats.blocks = headers.len() as u64;
            let found = boundaries(prev_header.as_ref(), headers)?;
            let last = headers.last().expect("a segment has headers");
            let segment = Segment {
                commit: Commit {
                    mode: SegmentMode::Checked,
                    from: a,
                    to: b,
                    from_parent_hash: first_parent,
                    to_hash: last.hash(),
                    to_timestamp: last.timestamp(),
                    anchor: (anchor.number(), anchor.hash()),
                    anchor_kind: if anchor.is_light_client() { AnchorKind::LightClient } else { AnchorKind::Assumed },
                    addresses: self.cfg.addresses.clone(),
                    schedule: stamped_schedule(&self.cfg.schedule, last.timestamp()),
                    stats,
                    last_header_rlp: last.rlp().clone(),
                },
                logs,
                boundaries: found.clone(),
            };
            sink.commit(segment)?;
            self.report(Progress::Committed { to: b, to_hash: last.hash(), stats });
            report.stats = report.stats.add(&stats);
            report.boundaries.extend(found);
            prev_hash = Some(last.hash());
            prev_header = Some(last.clone());
        }
        report.elapsed = started.elapsed();
        Ok(report)
    }

    /// The segments of `[from, to]`: `segment_blocks` each from `from` on,
    /// the last one shorter.
    fn segments(&self, from: u64, to: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut a = from;
        loop {
            let b = a.saturating_add(self.cfg.segment_blocks - 1).min(to);
            out.push((a, b));
            if b == to {
                return out;
            }
            a = b + 1;
        }
    }

    /// The first block whose header is kept: at most `keep_headers` blocks
    /// below `to`, moved up to a segment's first block so that a segment is
    /// either kept whole or fetched again whole (finding 1).
    fn keep_from(&self, from: u64, to: u64) -> u64 {
        let raw = to.saturating_add(1).saturating_sub(self.cfg.keep_headers).max(from);
        let s = self.cfg.segment_blocks;
        let offset = (raw - from).div_ceil(s).saturating_mul(s);
        from.saturating_add(offset).min(to.saturating_add(1))
    }

    /// Whether block `n` ends a segment of a scan from `from`.
    fn is_segment_end(&self, from: u64, n: u64) -> bool {
        n >= from && (n - from + 1).is_multiple_of(self.cfg.segment_blocks)
    }

    /// Step 1 for a scan: walks from the anchor down to `from`, resuming
    /// from the sink's checkpoint when it is on this anchor's chain, records
    /// its progress in the sink, and keeps the headers of `[keep_from, to]`.
    fn link(
        &self,
        sink: &mut dyn SegmentSink,
        anchor: &FinalizedAnchor,
        from: u64,
        to: u64,
        keep_from: u64,
    ) -> Result<Linked> {
        let cp = sink
            .link_checkpoint()
            .filter(|cp| cp.anchor().0 <= anchor.number() && cp.anchor().0 >= from && cp.low() <= cp.anchor().0)
            .cloned();
        let mut reset = cp.is_none();
        // Until the walk reaches the checkpoint, its progress is not saved:
        // the checkpoint's own low is lower.
        let mut awaiting_jump = cp.is_some();
        let mut tops: BTreeMap<u64, B256> = BTreeMap::new();
        let mut delta: Vec<(u64, B256)> = Vec::new();
        let mut kept_desc: Vec<Header> = Vec::new();
        let mut kept_closed = false;
        let mut resumed = false;
        let mut last_saved = 0u64;
        let mut fetched_total = 0u64;
        let every = self.cfg.link_checkpoint_every;
        let anchor_ref = (anchor.number(), anchor.hash());
        let mut on_event = |e: WalkEvent<'_>| -> Result<()> {
            match e {
                WalkEvent::Header(h) => {
                    let n = h.number();
                    if n == to || n == anchor.number() || self.is_segment_end(from, n) {
                        tops.insert(n, h.hash());
                        delta.push((n, h.hash()));
                    }
                    if !kept_closed && n >= keep_from && n <= to {
                        kept_desc.push(h.clone());
                    }
                }
                WalkEvent::Linked { low, low_parent, fetched } => {
                    fetched_total = fetched;
                    self.report(Progress::Linked { headers: fetched, down_to: low });
                    if !awaiting_jump && fetched - last_saved >= every {
                        sink.save_link(LinkUpdate {
                            reset,
                            anchor: anchor_ref,
                            low,
                            low_parent,
                            tops: std::mem::take(&mut delta),
                        })?;
                        reset = false;
                        last_saved = fetched;
                    }
                }
                WalkEvent::Jumped(cp) => {
                    kept_closed = true;
                    resumed = true;
                    awaiting_jump = false;
                    for (&n, &h) in cp.tops().range(from.saturating_sub(1)..) {
                        tops.insert(n, h);
                    }
                    sink.save_link(LinkUpdate {
                        reset: false,
                        anchor: anchor_ref,
                        low: cp.low(),
                        low_parent: cp.low_parent(),
                        tops: std::mem::take(&mut delta),
                    })?;
                    self.report(Progress::Resumed { low: cp.low() });
                }
            }
            Ok(())
        };
        let (low, low_parent) = self.walk_down(anchor, from, cp.as_ref(), &mut on_event)?;
        if !delta.is_empty() || reset {
            sink.save_link(LinkUpdate {
                reset,
                anchor: anchor_ref,
                low,
                low_parent,
                tops: std::mem::take(&mut delta),
            })?;
        }
        let below = if low == from { Some(low_parent) } else { tops.get(&(from.saturating_sub(1))).copied() };
        kept_desc.reverse();
        Ok(Linked { kept: kept_desc, tops, below, fetched: fetched_total, resumed })
    }

    /// Walks from `anchor` down to `stop`: in waves of
    /// `workers × wave_per_worker` batches, each server pulling the next
    /// batch when it is free ([`Scanner::pull`]), then linked in order; a
    /// batch that does not link is fetched again from the others. With `jump`,
    /// the walk first goes down to the checkpoint's anchor, checks its hash
    /// and continues below the checkpoint's lowest block. Returns the lowest
    /// block linked and its parentHash.
    fn walk_down(
        &self,
        anchor: &FinalizedAnchor,
        stop: u64,
        jump: Option<&LinkCheckpoint>,
        visit: &mut dyn FnMut(WalkEvent<'_>) -> Result<()>,
    ) -> Result<(u64, B256)> {
        let batch = self.cfg.header_batch as u64;
        let mut hi = anchor.number();
        let mut expected = anchor.hash();
        let mut pending = jump.filter(|cp| cp.anchor().0 >= stop && cp.anchor().0 <= hi);
        let mut floor = pending.map_or(stop, |cp| cp.anchor().0);
        let mut fetched = 0u64;
        loop {
            let mut ranges = Vec::new();
            let mut n = hi;
            while ranges.len() < self.cfg.workers * self.cfg.wave_per_worker {
                let lo = n.saturating_sub(batch - 1).max(floor);
                ranges.push((lo, n));
                if lo == floor {
                    break;
                }
                n = lo - 1;
            }
            let headers = self.link_wave(&ranges, expected, fetched)?;
            for h in &headers {
                visit(WalkEvent::Header(h))?;
            }
            let lowest = headers.last().expect("a wave links at least one header");
            fetched += headers.len() as u64;
            expected = lowest.parent_hash();
            let low = lowest.number();
            visit(WalkEvent::Linked { low, low_parent: expected, fetched })?;
            if low > floor {
                hi = low - 1;
                continue;
            }
            match pending.take() {
                Some(cp) => {
                    if lowest.hash() != cp.anchor().1 {
                        return Err(Error::store(format!(
                            "block {} on the anchor's chain is {}, the walk's checkpoint recorded {}",
                            low,
                            lowest.hash(),
                            cp.anchor().1
                        )));
                    }
                    visit(WalkEvent::Jumped(cp))?;
                    if cp.low() <= stop {
                        return Ok((cp.low(), cp.low_parent()));
                    }
                    hi = cp.low() - 1;
                    expected = cp.low_parent();
                    floor = stop;
                }
                None => return Ok((low, expected)),
            }
        }
    }

    /// Fetches the headers of `ranges` (descending and contiguous) and
    /// links them down from `expected`; returns them, descending. `before`:
    /// the headers the walk read before this wave, for
    /// [`Progress::Fetched`].
    fn link_wave(&self, ranges: &[(u64, u64)], mut expected: B256, before: u64) -> Result<Vec<Header>> {
        // Each server pulls the next range when it is free (`pull`), so a
        // fast server takes more and a slow one fewer, and the wave does not
        // wait on a slow server's backlog. The ranges link to each other by
        // hash, whoever served them.
        let read = std::sync::atomic::AtomicU64::new(before);
        let prefetched = self.pull(ranges, "eth_getBlockByNumber", |&(lo, hi), ep| {
            let numbers: Vec<u64> = (lo..=hi).collect();
            let got = api::headers(self.rpc, ep, &numbers, &self.walk_schedule).ok();
            if let Some(hs) = &got {
                let n = read.fetch_add(hs.len() as u64, Ordering::Relaxed) + hs.len() as u64;
                self.report(Progress::Fetched { headers: n });
            }
            got
        });
        let mut out = Vec::new();
        for (&(lo, hi), (ep, got)) in ranges.iter().zip(prefetched) {
            let headers = match got.filter(|hs| links_down(hs, expected)) {
                Some(hs) => {
                    let ep = ep.expect("a range fetched has its server");
                    self.rpc.note_success(ep);
                    self.rpc.note_accepted(ep, hs.len() as u64);
                    hs
                }
                None => {
                    if let Some(ep) = ep {
                        self.rpc.note_failure(ep);
                    }
                    let numbers: Vec<u64> = (lo..=hi).collect();
                    self.rpc.first_ok(&format!("headers {lo}-{hi}"), "eth_getBlockByNumber", |ep| {
                        let hs = api::headers(self.rpc, ep, &numbers, &self.walk_schedule)?;
                        if links_down(&hs, expected) {
                            Ok(hs)
                        } else {
                            Err(Error::verify(
                                Some(&self.rpc.endpoint(ep).name),
                                ethverify::Error::AnchorMismatch {
                                    anchor: expected,
                                    last_hash: hs[hs.len() - 1].hash(),
                                },
                            ))
                        }
                    })?
                }
            };
            for h in headers.into_iter().rev() {
                expected = h.parent_hash();
                out.push(h);
            }
        }
        Ok(out)
    }

    /// Links blocks `[from, anchor]` and returns their headers, ascending,
    /// checked by `verify_chain` against the anchor under the schedule with
    /// its horizon (step 1 alone).
    ///
    /// # Errors
    ///
    /// [`Error::Waiting`] if `from` is above the anchor; [`Error::Config`]
    /// for more headers than [`ScanConfig::keep_headers`] (use
    /// [`Scanner::link_boundaries`] or [`Scanner::scan`], which keep few);
    /// [`Error::Unavailable`] when no server supplies headers that link.
    pub fn link_range(&self, anchor: &FinalizedAnchor, from: u64) -> Result<Vec<Header>> {
        if from > anchor.number() {
            return Err(Error::Waiting(format!("block {from} is above the finalized anchor {}", anchor.number())));
        }
        if anchor.number() - from >= self.cfg.keep_headers {
            return Err(Error::Config(format!(
                "linking {} headers to keep them all exceeds keep_headers ({})",
                anchor.number() - from + 1,
                self.cfg.keep_headers
            )));
        }
        let mut desc = Vec::new();
        self.walk_down(anchor, from, None, &mut |e| {
            if let WalkEvent::Header(h) = e {
                desc.push(h.clone());
            }
            Ok(())
        })?;
        desc.reverse();
        verify_chain(&desc, &self.cfg.schedule, anchor.hash()).map_err(|e| Error::verify(None, e))?;
        Ok(desc)
    }

    /// The logs of the configured address set in linked `headers` (rule
    /// version 18's listed contracts, P61 "Listed contracts on the Ethereum
    /// input"): steps 2 and 3 of a scan on them, each block its bloom does
    /// not rule out read by its receipts checked against its receiptsRoot
    /// and its transactions against its transactionsRoot, in (block,
    /// logIndex) order with the block-wide `logIndex`.
    ///
    /// # Errors
    ///
    /// A failed check, or no server that supplies a block's receipts.
    pub fn logs_of_linked(&self, headers: &[Header]) -> Result<Vec<IngestedLog>> {
        Ok(self.process(headers)?.0)
    }

    /// Walks from `anchor` down to `from` and returns the cutoff witness of
    /// every UTC midnight between two linked headers, ascending by day,
    /// with both headers. Memory stays at one wave of headers, however far
    /// down `from` is.
    ///
    /// # Errors
    ///
    /// [`Error::Waiting`] if `from` is above the anchor;
    /// [`Error::Unavailable`] when no server supplies headers that link; a
    /// schema pause for a witness past the horizon.
    pub fn link_boundaries(&self, anchor: &FinalizedAnchor, from: u64) -> Result<Vec<LinkedBoundary>> {
        if from > anchor.number() {
            return Err(Error::Waiting(format!("block {from} is above the finalized anchor {}", anchor.number())));
        }
        let mut child: Option<Header> = None;
        let mut out = Vec::new();
        let schedule = &self.cfg.schedule;
        self.walk_down(anchor, from, None, &mut |e| {
            if let WalkEvent::Header(h) = e {
                if let Some(c) = &child {
                    for day in (h.timestamp() / DAY + 1)..=(c.timestamp() / DAY) {
                        // Both headers are read: they must be inside the horizon.
                        verify_chain(&[h.clone(), c.clone()], schedule, c.hash())
                            .map_err(|e| Error::verify(None, e))?;
                        out.push(LinkedBoundary {
                            boundary: Boundary::between(day, h, c)?,
                            b_n: h.clone(),
                            next: c.clone(),
                        });
                    }
                }
                child = Some(h.clone());
            }
            Ok(())
        })?;
        out.sort_by_key(|b| b.boundary.day());
        Ok(out)
    }

    /// Fetches the headers of `[a, b]` again and links them to the nearest
    /// top at or above `b` that the walk recorded.
    fn fetch_segment(&self, a: u64, b: u64, tops: &BTreeMap<u64, B256>) -> Result<Vec<Header>> {
        let (&t, &top) = tops
            .range(b..)
            .next()
            .ok_or_else(|| Error::store(format!("no linked hash at or above block {b} to check {a}-{b} against")))?;
        let batch = self.cfg.header_batch as u64;
        let mut ranges = Vec::new();
        let mut lo = a;
        loop {
            let hi = lo.saturating_add(batch - 1).min(t);
            ranges.push((lo, hi));
            if hi == t {
                break;
            }
            lo = hi + 1;
        }
        let fetched = self.parallel(&ranges, |&(lo, hi)| {
            let numbers: Vec<u64> = (lo..=hi).collect();
            self.rpc.first_ok(&format!("headers {lo}-{hi}"), "eth_getBlockByNumber", |ep| {
                api::headers(self.rpc, ep, &numbers, &self.walk_schedule)
            })
        })?;
        let headers: Vec<Header> = fetched.into_iter().flatten().collect();
        match self.check_segment(headers, a, b, top) {
            Ok(hs) => Ok(hs),
            Err(e) if e.is_schema_pause() => Err(e),
            Err(_) => {
                // Some server answered with headers off the chain: fetch the
                // whole range from each server in turn.
                let numbers: Vec<u64> = (a..=t).collect();
                self.rpc.first_ok(&format!("headers {a}-{t}"), "eth_getBlockByNumber", |ep| {
                    let hs = api::headers(self.rpc, ep, &numbers, &self.walk_schedule)?;
                    self.check_segment(hs, a, b, top).map_err(|e| match e {
                        Error::Verify { endpoint: None, error } => {
                            Error::verify(Some(&self.rpc.endpoint(ep).name), error)
                        }
                        other => other,
                    })
                })
            }
        }
    }

    /// Checks headers of `[a, t]` against `top`, the hash of block `t`: all
    /// of them by hash link, and `[a, b]` by `verify_chain` under the
    /// schedule with its horizon. Returns `[a, b]`.
    fn check_segment(&self, mut headers: Vec<Header>, a: u64, b: u64, top: B256) -> Result<Vec<Header>> {
        if !links_down(&headers, top) || headers[0].number() != a {
            let last_hash = headers.last().map_or(B256::ZERO, Header::hash);
            return Err(Error::verify(None, ethverify::Error::AnchorMismatch { anchor: top, last_hash }));
        }
        let keep = (b - a + 1) as usize;
        let end_hash = if headers.len() > keep { headers[keep].parent_hash() } else { top };
        headers.truncate(keep);
        verify_chain(&headers, &self.cfg.schedule, end_hash).map_err(|e| Error::verify(None, e))?;
        Ok(headers)
    }

    /// The header before block `a`, which must hash to `a`'s parentHash.
    fn junction_header(&self, a: u64, parent: B256) -> Result<Header> {
        let n = a.checked_sub(1).ok_or_else(|| Error::Config("no block before the genesis".into()))?;
        let h = self.rpc.first_ok(&format!("header {n}"), "eth_getBlockByNumber", |ep| {
            let h = api::headers(self.rpc, ep, &[n], &self.walk_schedule)?.remove(0);
            if h.hash() != parent {
                return Err(Error::verify(
                    Some(&self.rpc.endpoint(ep).name),
                    ethverify::Error::HeaderHashMismatch { number: n, expected: parent, computed: h.hash() },
                ));
            }
            Ok(h)
        })?;
        // Linked now: read only within the horizon.
        Header::decode_linked(h.rlp(), &self.cfg.schedule, parent).map_err(|e| Error::verify(None, e))
    }

    /// Steps 2 and 3 for linked headers.
    fn process(&self, headers: &[Header]) -> Result<(Vec<IngestedLog>, SegmentStats)> {
        let mut stats = SegmentStats::default();
        let candidates: Vec<&Header> =
            headers.iter().filter(|h| !bloom_proves_absence(h, &self.cfg.addresses)).collect();
        stats.bloom_skipped = (headers.len() - candidates.len()) as u64;
        stats.receipt_blocks = candidates.len() as u64;

        let bytes_before = self.rpc.method_bytes("eth_getBlockReceipts");
        let chunks: Vec<&[&Header]> = candidates.chunks(self.cfg.receipts_batch).collect();
        // B145: the segment's blocks checked so far, each chunk as it is in.
        let (all, of) = (headers.len() as u64, candidates.len().max(1) as u64);
        let read = AtomicU64::new(0);
        let checked = self.parallel(&chunks, |chunk| {
            let r = self.checked_receipts(chunk)?;
            let n = read.fetch_add(chunk.len() as u64, Ordering::Relaxed) + chunk.len() as u64;
            self.report(Progress::Checked { blocks: n.min(of) * all / of });
            Ok(r)
        })?;
        stats.receipt_json_bytes = self.rpc.method_bytes("eth_getBlockReceipts").saturating_sub(bytes_before);
        let mut with_logs = Vec::new();
        for (header, verified, rlp) in checked.into_iter().flatten() {
            stats.receipt_rlp_bytes += rlp as u64;
            if verified.needs_transactions() {
                with_logs.push((header, verified));
            }
        }
        stats.tx_blocks = with_logs.len() as u64;
        let logs_by_block = self.parallel(&with_logs, |(h, v)| self.logs_of(h, v))?;
        let mut logs: Vec<IngestedLog> = logs_by_block.into_iter().flatten().collect();
        logs.sort_by_key(IngestedLog::position);
        stats.logs = logs.len() as u64;
        Ok((logs, stats))
    }

    /// The receipts of a chunk of blocks, each checked against its header;
    /// a block that fails on the batch's server is retried on the others.
    fn checked_receipts<'h>(&self, chunk: &[&'h Header]) -> Result<Vec<(&'h Header, VerifiedReceipts, usize)>> {
        let ep = self.preferred("eth_getBlockReceipts");
        let refs: Vec<BlockRef> = chunk.iter().map(|h| BlockRef { number: h.number(), hash: h.hash() }).collect();
        let caps: Vec<u64> = chunk.iter().map(|h| api::receipts_cap(h.gas_used())).collect();
        let answers = match api::block_receipts_capped(self.rpc, ep, &refs, &caps) {
            Ok(a) => a.into_iter().map(Some).collect(),
            Err(_) => vec![None; chunk.len()],
        };
        let mut out = Vec::with_capacity(chunk.len());
        let mut all_passed = true;
        let mut passed = 0;
        for ((h, answer), cap) in chunk.iter().zip(answers).zip(caps) {
            let first = answer.and_then(|a| a.and_then(|served| self.check_receipts(ep, h, served)).ok());
            let checked = match first {
                Some(c) => {
                    passed += 1;
                    c
                }
                None => {
                    // One failure of the batch's server, however many of
                    // its blocks failed.
                    if std::mem::take(&mut all_passed) {
                        self.rpc.note_failure(ep);
                    }
                    let r = BlockRef { number: h.number(), hash: h.hash() };
                    self.rpc.first_ok(&format!("receipts of block {}", h.number()), "eth_getBlockReceipts", |ep| {
                        let served = api::block_receipts_capped(self.rpc, ep, &[r], &[cap])?.remove(0)?;
                        self.check_receipts(ep, h, served)
                    })?
                }
            };
            out.push((*h, checked.0, checked.1));
        }
        // One call per block: the blocks whose receipts passed are the
        // batch server's data; the others are whoever served them after.
        self.rpc.note_accepted(ep, passed);
        if all_passed {
            self.rpc.note_success(ep);
        }
        Ok(out)
    }

    fn check_receipts(&self, ep: usize, h: &Header, served: ServedReceipts) -> Result<(VerifiedReceipts, usize)> {
        let rlp: usize = served.receipts.iter().map(Encodable2718::encode_2718_len).sum();
        let verified = verify_receipts(h, &served.receipts, &self.cfg.addresses)
            .map_err(|e| Error::verify(Some(&self.rpc.endpoint(ep).name), e))?;
        Ok((verified, rlp))
    }

    /// Step 3: the block's transactions, checked, give the logs their hashes.
    fn logs_of(&self, h: &Header, verified: &VerifiedReceipts) -> Result<Vec<IngestedLog>> {
        let r = BlockRef { number: h.number(), hash: h.hash() };
        let logs =
            self.rpc.first_ok(&format!("transactions of block {}", h.number()), "eth_getBlockByNumber", |ep| {
                let txs = api::block_transactions(self.rpc, ep, r)?;
                verified.clone().into_logs(Some(&txs)).map_err(|e| Error::verify(Some(&self.rpc.endpoint(ep).name), e))
            })?;
        Ok(logs.into_iter().map(|l| ingested(l, h.timestamp())).collect())
    }

    /// The server for the next request of `method`: drawn from the mix
    /// ([`RpcClient::pick`]).
    fn preferred(&self, method: &str) -> usize {
        self.rpc.pick(method)
    }

    /// Runs `f(item, server)` over `items` with each server pulling the next
    /// item when it is free: the servers of [`RpcClient::healthy`], with
    /// `workers / servers` threads each (at least one; the operator's own
    /// node alone gets all of them). A server whose `f` gives `None` stops
    /// pulling. Each result comes with the server that tried it; an item no
    /// server got to is `(None, None)`, for the caller's failover.
    fn pull<T: Sync, R: Send>(
        &self,
        items: &[T],
        method: &str,
        f: impl Fn(&T, usize) -> Option<R> + Sync,
    ) -> Vec<(Option<usize>, Option<R>)> {
        let servers = self.rpc.healthy(method);
        let per = (self.cfg.workers / servers.len()).max(1);
        let next = AtomicUsize::new(0);
        let results: Mutex<Vec<(Option<usize>, Option<R>)>> =
            Mutex::new((0..items.len()).map(|_| (None, None)).collect());
        std::thread::scope(|scope| {
            for &ep in &servers {
                for _ in 0..per.min(items.len()) {
                    let (next, results, f) = (&next, &results, &f);
                    scope.spawn(move || loop {
                        let i = next.fetch_add(1, Ordering::Relaxed);
                        if i >= items.len() {
                            break;
                        }
                        let got = f(&items[i], ep);
                        let failed = got.is_none();
                        if let Ok(mut v) = results.lock() {
                            v[i] = (Some(ep), got);
                        }
                        if failed {
                            break;
                        }
                    });
                }
            }
        });
        results.into_inner().unwrap_or_else(|p| p.into_inner())
    }

    /// Runs `f` over `items` on up to `workers` threads, in order; the
    /// first error stops the rest.
    fn parallel<T: Sync, R: Send>(&self, items: &[T], f: impl Fn(&T) -> Result<R> + Sync) -> Result<Vec<R>> {
        if items.len() <= 1 || self.cfg.workers == 1 {
            return items.iter().map(&f).collect();
        }
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let results: Mutex<Vec<Option<R>>> = Mutex::new((0..items.len()).map(|_| None).collect());
        let error: Mutex<Option<Error>> = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..self.cfg.workers.min(items.len()) {
                scope.spawn(|| loop {
                    if stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= items.len() {
                        break;
                    }
                    match f(&items[i]) {
                        Ok(r) => {
                            if let Ok(mut v) = results.lock() {
                                v[i] = Some(r);
                            }
                        }
                        Err(e) => {
                            stop.store(true, Ordering::Relaxed);
                            if let Ok(mut slot) = error.lock() {
                                slot.get_or_insert(e);
                            }
                            break;
                        }
                    }
                });
            }
        });
        if let Some(e) = error.into_inner().unwrap_or_else(|p| p.into_inner()) {
            return Err(e);
        }
        Ok(results
            .into_inner()
            .unwrap_or_else(|p| p.into_inner())
            .into_iter()
            .map(|r| r.expect("every item ran"))
            .collect())
    }
}

/// A verified log as the store keeps it.
pub(crate) fn ingested(l: ethverify::VerifiedLog, block_timestamp: u64) -> IngestedLog {
    IngestedLog {
        block_number: l.block_number,
        block_hash: l.block_hash,
        block_timestamp,
        tx_index: l.tx_index,
        tx_hash: l.tx_hash,
        log_index: l.log_index,
        address: l.address,
        topics: l.topics,
        data: l.data,
    }
}

/// Whether `headers`, ascending, link down from `expected`: the last hashes
/// to it and each hashes to its successor's parentHash.
fn links_down(headers: &[Header], expected: B256) -> bool {
    let mut e = expected;
    for h in headers.iter().rev() {
        if h.hash() != e {
            return false;
        }
        e = h.parent_hash();
    }
    !headers.is_empty()
}

/// Step 4: the cutoff witnesses among consecutive linked headers, `prev`
/// (the header before the first, if known) included. The caller must have
/// linked the headers.
///
/// # Errors
///
/// The witness check's error, which on linked headers cannot happen.
pub(crate) fn boundaries(prev: Option<&Header>, headers: &[Header]) -> Result<Vec<Boundary>> {
    let mut out = Vec::new();
    let all: Vec<&Header> = prev.into_iter().chain(headers.iter()).collect();
    for w in all.windows(2) {
        let (p, c) = (w[0], w[1]);
        for day in (p.timestamp() / DAY + 1)..=(c.timestamp() / DAY) {
            out.push(Boundary::between(day, p, c)?);
        }
    }
    Ok(out)
}

/// Checks one block offline: the outcome of steps 2 and 3 for a linked
/// header, the receipts and, where a log matched, the transactions.
///
/// # Errors
///
/// The failed check.
pub fn check_block(
    header: &Header,
    receipts: Option<&[ethverify::ReceiptEnvelope]>,
    transactions: Option<&[ethverify::Bytes]>,
    addresses: &[Address],
) -> Result<BlockOutcome> {
    if bloom_proves_absence(header, addresses) {
        return Ok(BlockOutcome::BloomSkipped);
    }
    let receipts = receipts.ok_or_else(|| Error::Unavailable {
        what: format!("receipts of block {}", header.number()),
        attempts: vec!["none supplied".into()],
    })?;
    let verified = verify_receipts(header, receipts, addresses).map_err(|e| Error::verify(None, e))?;
    if !verified.needs_transactions() {
        return Ok(BlockOutcome::NoLogs);
    }
    let logs = verified.into_logs(transactions).map_err(|e| Error::verify(None, e))?;
    Ok(BlockOutcome::Logs(logs.into_iter().map(|l| ingested(l, header.timestamp())).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethverify::Schema;

    fn header(number: u64, parent: B256, timestamp: u64) -> Header {
        let inner = ethverify::alloy_consensus::Header {
            parent_hash: parent,
            number,
            timestamp,
            base_fee_per_gas: Some(7),
            withdrawals_root: Some(B256::repeat_byte(1)),
            blob_gas_used: Some(0),
            excess_blob_gas: Some(0),
            parent_beacon_block_root: Some(B256::repeat_byte(2)),
            requests_hash: Some(B256::repeat_byte(3)),
            ..Default::default()
        };
        Header::from_fields(inner, Schema::Osaka).unwrap()
    }

    #[test]
    fn every_midnight_between_two_headers_is_a_boundary() {
        let t_n = 20_737 * DAY;
        let a = header(1, B256::ZERO, t_n - 1);
        let b = header(2, a.hash(), t_n + 11);
        let got = boundaries(None, &[a.clone(), b.clone()]).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!((got[0].day(), got[0].number(), got[0].next_hash()), (20_737, 1, b.hash()));
        // The previous segment's last header counts as the pair's first.
        assert_eq!(boundaries(Some(&a), std::slice::from_ref(&b)).unwrap(), got);
        assert!(boundaries(None, std::slice::from_ref(&b)).unwrap().is_empty());
        // A block stamped exactly at midnight belongs to the next cycle.
        let c = header(2, a.hash(), t_n);
        assert_eq!(boundaries(Some(&a), &[c]).unwrap()[0].day(), 20_737);
        // No block for two midnights: both days have the same B_N.
        let d = header(2, a.hash(), t_n + DAY + 5);
        let two = boundaries(Some(&a), &[d]).unwrap();
        assert_eq!(two.iter().map(|b| (b.day(), b.number())).collect::<Vec<_>>(), vec![(20_737, 1), (20_738, 1)]);
        // Headers that do not link are refused, not read as a boundary.
        let e = header(2, B256::repeat_byte(9), t_n + 11);
        assert!(boundaries(Some(&a), &[e]).is_err());
    }

    /// A segment wholly before rc.24's horizon is stored with it; one that
    /// reaches it keeps this build's; a schedule with no later horizon is
    /// stored as it is.
    #[test]
    fn segments_before_the_previous_horizon_are_stamped_with_it() {
        assert_eq!(PREVIOUS_HORIZON, 1_796_083_200, "2026-12-01, 0.1.0-rc.24's horizon");
        const { assert!(PREVIOUS_HORIZON < MAINNET_HORIZON) };
        let ours = ScanConfig::mainnet().schedule;
        for t in [0, 1_791_676_800, PREVIOUS_HORIZON - 1] {
            let s = stamped_schedule(&ours, t);
            assert_eq!(s.horizon(), Some(PREVIOUS_HORIZON), "{t}");
            assert_eq!(s.entries(), ours.entries());
        }
        for t in [PREVIOUS_HORIZON, PREVIOUS_HORIZON + 1, MAINNET_HORIZON - 1] {
            assert_eq!(stamped_schedule(&ours, t), ours, "{t}");
        }
        // An earlier horizon, or none, is never moved.
        let early = Schedule::mainnet().with_horizon(PREVIOUS_HORIZON - DAY);
        assert_eq!(stamped_schedule(&early, 0), early);
        let at = Schedule::mainnet().with_horizon(PREVIOUS_HORIZON);
        assert_eq!(stamped_schedule(&at, 0), at);
        assert_eq!(stamped_schedule(&Schedule::mainnet(), 0), Schedule::mainnet());
    }

    /// Program A's two horizons are one time: the scan's and its light
    /// client's, whose first refused epoch is the first that starts at or
    /// after it.
    #[test]
    fn the_scan_and_the_light_client_stop_at_one_horizon() {
        use lightclient::config::{
            epoch_at_or_after_time, MAINNET_GENESIS_TIME, MAINNET_NEXT_FORK_EARLIEST_TIME, MAINNET_UNKNOWN_FORK_EPOCH,
        };
        assert_eq!(MAINNET_HORIZON, MAINNET_NEXT_FORK_EARLIEST_TIME);
        assert_eq!(MAINNET_UNKNOWN_FORK_EPOCH, epoch_at_or_after_time(MAINNET_GENESIS_TIME, MAINNET_HORIZON));
        assert_eq!(MAINNET_UNKNOWN_FORK_EPOCH, 502_988);
        assert_eq!(lightclient::ForkSchedule::mainnet().unknown_fork_epoch(), MAINNET_UNKNOWN_FORK_EPOCH);
    }

    /// The fallback, pinned: 15 Jan 2027 is the light client's date and
    /// the release's scan horizon (program B's: a page test).
    #[test]
    fn the_mainnet_horizon_is_the_earliest_reported_date_of_glamsterdam() {
        // 2027-01-15 00:00:00 UTC: day 20,737 is 2026-10-11, 96 days before.
        assert_eq!(MAINNET_HORIZON, (20_737 + 96) * DAY);
        assert_eq!(MAINNET_HORIZON, 1_799_971_200);
        assert_eq!(ScanConfig::mainnet().schedule.horizon(), Some(MAINNET_HORIZON));
        // Glamsterdam went live on Sepolia at 1,791,294,816 (P27 §2.5).
        const { assert!(MAINNET_HORIZON > 1_791_294_816) };
    }

    /// The horizon in force, earlier or later than the fallback, is the
    /// scan's: no other schema change, and the fallback only by default.
    #[test]
    fn the_scan_reads_by_the_horizon_it_is_given() {
        for h in [MAINNET_HORIZON - 10 * DAY, MAINNET_HORIZON, MAINNET_HORIZON + 7 * DAY] {
            let cfg = ScanConfig::mainnet_until(h);
            assert_eq!(cfg.schedule.horizon(), Some(h));
            assert_eq!(cfg.schedule.entries(), ScanConfig::mainnet().schedule.entries());
            assert_eq!(ScanConfig { schedule: ScanConfig::mainnet().schedule, ..cfg }, ScanConfig::mainnet());
        }
    }
}
