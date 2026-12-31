//! The driver's two API ports over the engine (ENGINE.md 8), both run on
//! the driver thread only:
//! - [`EngineIndex`] writes each kept block's rows, each finalization and
//!   the engine's running time to the [`Index`];
//! - [`EngineRead`] builds a [`ChainRead`] in the pass's seventh step and
//!   publishes it to [`Reads`], the handle the local API's routes hold,
//!   with the TDH days its days index ([`days`]) followed the head to.
//!
//! - [`Reading`] is what an API query reads at an arbitrary state key, on
//!   the driver thread within a pass: [`command`] turns a [`Query`] into
//!   the driver's API command.
//!
//! A reader takes the latest read whole and never waits on a pass.
//!
//! **The index after a crash or a failed write.** The driver writes the
//! index after the store, so a crash between the two leaves the index
//! behind the store. A write that fails poisons the index
//! ([`Index::is_poisoned`]): the rows already read stay, and nothing more is
//! written this run. Either way the next start repairs it:
//! - open cuts a torn last frame away, as a crash in an append leaves it,
//!   and rebuilds from the store only when a frame before a good one is
//!   damaged;
//! - the read port's first publish of each run calls [`reconcile`] over
//!   the engine as its open left it, before it builds a read. That marks
//!   final what the store finalized, adds what the index lacks, and feeds
//!   the blocks the engine holds above the finalized one. So every start
//!   catches up, whoever opened the index.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, PoisonError, RwLock};

use chain_block::codec::Block;
use chain_exec::consensus::RosterEntry;
use chain_exec::typed::{self, Roster};
use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;

use super::days::{self, DaysIndex, DaysRead, SharedView};
use super::{ChainRead, OwnAccount, RosterRead};
use crate::driver::choice::Choice;
use crate::driver::inbox::Peer;
use crate::driver::ports::{Command, Cx, IndexPort, Now, ReadPort};
use crate::engine::finalize::Finalization;
use crate::engine::Engine;
use crate::shell::{Added, OwnTx, Refused};
use crate::store::index::days::{RosterAt, TurnRows};
use crate::store::index::rebuild::{self, Reconciled};
use crate::store::index::{Index, IndexBlock, IndexError};
use crate::store::Store;

/// How often the running time goes to the uptime log while the engine
/// runs on: the log's resolution, so a crash loses at most this much.
pub const UPTIME_EVERY_MS: u64 = 60_000;

/// What the API's routes hold: the latest read, this computer's accounts
/// for the next one, and the index.
#[derive(Clone, Debug, Default)]
pub struct Reads {
    latest: Arc<RwLock<Option<Arc<ChainRead>>>>,
    own: Arc<RwLock<Arc<Vec<OwnAccount>>>>,
    index: Arc<RwLock<Index>>,
    reconciled: Arc<RwLock<Option<Result<Reconciled, String>>>>,
}

impl Reads {
    /// The latest pass's read; `None` before the first.
    pub fn latest(&self) -> Option<Arc<ChainRead>> {
        self.latest.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// This computer's accounts and keys, from the next pass on: after a
    /// key is added or named.
    pub fn set_own(&self, own: Vec<OwnAccount>) {
        *self.own.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(own);
    }

    /// What this run's reconcile at the first pass did, for `validator
    /// status`; `None` before it ran.
    pub fn reconciled(&self) -> Option<Result<Reconciled, String>> {
        self.reconciled.read().unwrap_or_else(PoisonError::into_inner).clone()
    }

    /// The index the ports write: for `validator status` to say whether a
    /// write failed ([`Index::is_poisoned`]).
    pub fn index(&self) -> Arc<RwLock<Index>> {
        Arc::clone(&self.index)
    }

    fn own(&self) -> Arc<Vec<OwnAccount>> {
        self.own.read().unwrap_or_else(PoisonError::into_inner).clone()
    }
}

/// The index port: the engine's kept blocks, finalizations and running
/// time into the index.
#[derive(Debug)]
pub struct EngineIndex {
    index: Arc<RwLock<Index>>,
    /// The run under way, `[from, to)`, and how far of it the log holds.
    run: Option<(u64, u64)>,
    written_to: u64,
}

/// The read port: a [`ChainRead`] each pass, and the index caught up with
/// the engine at its first ([`reconcile`]).
#[derive(Debug)]
pub struct EngineRead {
    schedule: Arc<Schedule>,
    index: Arc<RwLock<Index>>,
    reads: Reads,
    /// What this run's reconcile did, once it has run.
    reconciled: Option<Result<Reconciled, String>>,
    /// The TDH days (rule version 5), built in the pass ([`days`]).
    days: DaysIndex,
    /// The attester's view: this computer's own result and attestation of
    /// each day.
    attest: Option<SharedView>,
    /// After a days step panicked: the head's UTC day then, and the time
    /// (Unix ms) the days are off until, unless that day ends first.
    days_off: Option<(u32, u64)>,
}

impl EngineRead {
    /// What this run's reconcile did: `None` before the first pass.
    pub fn reconciled(&self) -> Option<&Result<Reconciled, String>> {
        self.reconciled.as_ref()
    }

    /// With the attester's view, which the days read this computer's own
    /// result and attestation from.
    #[must_use]
    pub fn with_attest(mut self, view: SharedView) -> EngineRead {
        self.attest = Some(view);
        self
    }

    /// The days at this pass, for read `r` of `chain`. A step that panics
    /// never stops the driver: it is said once, and the days are off (none
    /// listed, the pages as before rule version 5) for [`DAYS_OFF_MS`], or
    /// until the head's UTC day changes if that is sooner; the index then
    /// starts again from the head.
    fn days<S: Store + Send>(&mut self, chain: &Engine<S, Peer>, r: &ChainRead) -> Arc<DaysRead> {
        let head_day = u32::try_from(r.head.time_ms / chain_tx::rules::DAY_MS).unwrap_or(u32::MAX);
        if self.days_off.is_some_and(|(d, until)| d == head_day && r.at_ms < until) {
            return Arc::default();
        }
        let index = self.index.read().unwrap_or_else(PoisonError::into_inner);
        if self.days_off.take().is_some() {
            self.days = index.dir().map_or_else(DaysIndex::new, DaysIndex::in_dir);
        }
        let own: Vec<B32> = r.own.iter().flat_map(|a| a.keys.iter().map(|k| k.key_id)).collect();
        let view = days::view_of(self.attest.as_ref());
        let on = days::OnEngine { engine: chain, index: Some(&index) };
        let days = &mut self.days;
        let step =
            std::panic::catch_unwind(AssertUnwindSafe(|| days.step(&on, &own, view.as_ref(), r.finalized_tdh_day)));
        step.unwrap_or_else(|_| {
            tracing::warn!(
                "chain: the TDH days' index failed; the pages show no TDH day line for an hour, or until the \
                 chain's next UTC day"
            );
            self.days_off = Some((head_day, r.at_ms.saturating_add(DAYS_OFF_MS)));
            Arc::default()
        })
    }
}

/// How long the TDH days are off after a days step panicked, at most: an
/// hour ([`EngineRead`]'s `days`).
pub const DAYS_OFF_MS: u64 = 3_600_000;

/// The two ports over `index`, opened or rebuilt by the node, for an
/// engine under `schedule`, with this computer's accounts `own`; and the
/// readers' handle.
pub fn ports(index: Index, schedule: Arc<Schedule>, own: Vec<OwnAccount>) -> (EngineIndex, EngineRead, Reads) {
    // The applied TDH days' file lives beside the index's.
    let days = index.dir().map_or_else(DaysIndex::new, DaysIndex::in_dir);
    let index = Arc::new(RwLock::new(index));
    let reads = Reads { index: Arc::clone(&index), ..Reads::default() };
    reads.set_own(own);
    let ix = EngineIndex { index: Arc::clone(&index), run: None, written_to: 0 };
    let rd = EngineRead { schedule, index, reads: reads.clone(), reconciled: None, days, attest: None, days_off: None };
    (ix, rd, reads)
}

impl EngineIndex {
    fn write<T>(&self, w: impl FnOnce(&mut Index) -> T) -> T {
        w(&mut self.index.write().unwrap_or_else(PoisonError::into_inner))
    }

    /// The run under way into the uptime log, when it has grown since.
    fn flush(&mut self) {
        if let Some((from, to)) = self.run {
            if to > self.written_to {
                // A failure poisons the index (the module's rule).
                let _ = self.write(|ix| ix.ran(from, to));
                self.written_to = to;
            }
        }
    }
}

impl Drop for EngineIndex {
    /// The driver stopping: the last minute of running time.
    fn drop(&mut self) {
        self.flush();
    }
}

/// The chain's time of a finalization the engine just made: its head's slot
/// start, else its finalized block's; 0 when the schedule can't place it.
pub fn final_time<S: Store, P: Clone + Ord + core::fmt::Debug>(e: &Engine<S, P>) -> u64 {
    let tree = e.tree();
    let slot = tree.get(&tree.head()).map_or(tree.base().slot, |h| h.record.slot);
    e.sched().slot_start_ms(slot).unwrap_or(0)
}

/// Block `root`'s rows as the engine kept it: its record and execution
/// from the tree, its body from the store; and its turn for its day's
/// log, its votes placed on the store's roster lists.
fn rows_of<S: Store, P: Clone + Ord + core::fmt::Debug>(
    e: &Engine<S, P>,
    root: &B32,
) -> Option<(IndexBlock, TurnRows)> {
    let held = e.tree().get(root)?;
    let bytes = e.store().block_bytes(root).ok()??;
    let block = Block::decode(&bytes).ok()?;
    let (mut index, turn) = rows(&held.record, &held.applied, &block.body, e.sched(), &EngineRosters(e));
    let _ = crate::store::index::mixed::capture(&mut index, &block, e.sched(), Some(&held.applied));
    Some((index, turn))
}

/// A kept block's rows: its index record and its turn, from its record,
/// its execution and its body, its votes placed on `rosters`. Both name the
/// block's maker, field 6's entry (`Applied.proposer`), the slot's backup
/// for a backup's block (P61 8.2), whose turn says its rank too; never the
/// slot's drawn proposer.
pub fn rows(
    record: &crate::store::BlockRecord,
    applied: &chain_block::frame::Applied,
    body: &chain_block::codec::BlockBody,
    sched: &Schedule,
    rosters: &dyn RosterAt,
) -> (IndexBlock, TurnRows) {
    let time_ms = sched.slot_start_ms(record.slot).unwrap_or(0);
    let mut turn = TurnRows::of(&record.info(), &applied.proposer, &applied.votes.first, sched, rosters);
    turn.turn.rank = applied.rank;
    let mut rows = IndexBlock::kept(record, applied, body, time_ms);
    rows.add_custody(body, sched, &applied.results);
    (rows, turn)
}

/// The store's roster lists, by day, for a turn's votes: a day's one list,
/// or, when forks fixed two, the one the head's state names. A day whose
/// list the store no longer holds (8.1 keeps about a week) gives none, and
/// the turn keeps its votes whole.
struct EngineRosters<'e, S: Store, P: Clone + Ord + core::fmt::Debug>(&'e Engine<S, P>);

impl<S: Store, P: Clone + Ord + core::fmt::Debug> RosterAt for EngineRosters<'_, S, P> {
    fn at(&self, day: u32) -> Option<(B32, &[RosterEntry])> {
        let store = self.0.store();
        let roots: Vec<B32> = store.rosters().into_iter().filter(|(d, _)| *d == day).map(|(_, r)| r).collect();
        let root = match roots.as_slice() {
            [] => return None,
            [one] => *one,
            _ => {
                let view = self.0.tree().head_state();
                let k = keys::roster(day);
                if !chain_state::records::exists(view, &k).ok()? {
                    return None;
                }
                let named = typed::get::<Roster, _>(view, &k).ok()?.roster_root;
                *roots.iter().find(|r| **r == named)?
            }
        };
        store.roster(day, &root).map(|l| (root, l))
    }
}

/// The index made to agree with the engine just after its open, before
/// the driver starts: the finalizations the store made that the index
/// missed ([`rebuild::reconcile`]), then each block the engine holds above
/// the finalized one that the index lacks, with its execution. The driver
/// writes the index after the store, so a crash between the two leaves
/// the index behind, and the engine's open replays its blocks without a
/// `Kept` for each.
pub fn reconcile<S: Store, P: Clone + Ord + core::fmt::Debug>(
    index: &mut Index,
    e: &Engine<S, P>,
) -> Result<Reconciled, IndexError> {
    let mut done = rebuild::reconcile(index, e.store(), e.sched())?;
    let mut held: Vec<(u64, B32)> = e.tree().blocks().map(|h| (h.record.height, h.record.root)).collect();
    held.sort_unstable();
    for (_, root) in held {
        if index.block(&root).is_none() {
            if let Some((rows, turn)) = rows_of(e, &root) {
                index.kept_turn(rows, Some(&turn))?;
                done.added += 1;
            }
        }
    }
    Ok(done)
}

impl<S: Store + Send> IndexPort<Engine<S, Peer>> for EngineIndex {
    fn kept(&mut self, chain: &Engine<S, Peer>, root: &B32) {
        if let Some((rows, turn)) = rows_of(chain, root) {
            let _ = self.write(|ix| ix.kept_turn(rows, Some(&turn)));
        }
    }

    /// When: the chain's time, the slot start of the engine's head that
    /// finalized them, not when this node noticed (a node that catches up
    /// a day finalizes yesterday's blocks at yesterday's times).
    fn finalized(&mut self, chain: &Engine<S, Peer>, f: &Finalization) {
        let at_ms = final_time(chain);
        let _ = self.write(|ix| ix.finalized_at(&f.finalized, &f.pruned, at_ms));
    }

    /// Passes come back to back, each from the last one's time: one run,
    /// written each [`UPTIME_EVERY_MS`]. A pass that doesn't follow on
    /// starts another.
    fn ran(&mut self, from_ms: u64, to_ms: u64) {
        match &mut self.run {
            Some((_, to)) if from_ms <= *to => *to = (*to).max(to_ms),
            _ => {
                self.flush();
                self.run = Some((from_ms, to_ms));
                self.written_to = from_ms;
            }
        }
        if self.run.is_some_and(|(_, to)| to.saturating_sub(self.written_to) >= UPTIME_EVERY_MS) {
            self.flush();
        }
    }
}

impl<S: Store + Send> ReadPort<Engine<S, Peer>> for EngineRead {
    fn publish(&mut self, chain: &Engine<S, Peer>, choice: &Choice, now: Now) {
        if self.reconciled.is_none() {
            let done = reconcile(&mut self.index.write().unwrap_or_else(PoisonError::into_inner), chain);
            *self.reads.reconciled.write().unwrap_or_else(PoisonError::into_inner) =
                Some(done.as_ref().map(Clone::clone).map_err(ToString::to_string));
            self.reconciled = Some(done.map_err(|e| e.to_string()));
        }
        let own = self.reads.own();
        let fc = choice.fc();
        let (epoch, justified) = (Some(fc.finalized().epoch), Some(fc.justified()));
        // A read that fails keeps the last one: the routes answer from it.
        let built =
            ChainRead::build(chain, Arc::clone(&self.schedule), own, Arc::clone(&self.index), epoch, justified, now.ms);
        if let Ok(mut r) = built {
            r.days = self.days(chain, &r);
            *self.reads.latest.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(r));
        }
    }
}

/// What an API query reads, on the driver thread within a pass: the head's
/// and the finalized block's state, the rule schedule, and the store's
/// roster lists and blocks. It lives for the call alone, and its states are
/// views, so no query can take a State out of the pass.
pub struct Reading<'a> {
    pub head: &'a dyn StateView,
    pub head_root: B32,
    pub finalized: &'a dyn StateView,
    pub finalized_root: B32,
    pub schedule: &'a Schedule,
    pub rosters: &'a dyn RosterRead,
    /// The store's blocks: a query reads one block, or a small fixed
    /// number, never a scan.
    pub blocks: &'a dyn super::BlockRead,
    /// The TDH lists the engine holds, for a query that reads a wallet's
    /// leaf (rule version 12's seat reasons). A node's reads always pass
    /// them (`Reading::of`); `None` is for tests and tools with no engine,
    /// where only the identity's reasons, not_named and none_named, can
    /// come out.
    pub tdh: Option<&'a dyn chain_exec::tdh::TdhInputs>,
}

impl<'a> Reading<'a> {
    /// The engine as it stands.
    pub fn of<S: Store, P: Clone + Ord + core::fmt::Debug>(e: &'a Engine<S, P>) -> Reading<'a> {
        let tree = e.tree();
        Reading {
            head: tree.head_state(),
            head_root: tree.head(),
            finalized: &tree.base().state,
            finalized_root: tree.base().root,
            schedule: e.sched(),
            rosters: e.store(),
            blocks: e.store(),
            tdh: Some(e.tdh()),
        }
    }
}

/// A query the local API runs on the driver thread.
pub type Query = Box<dyn FnOnce(&Reading<'_>) + Send>;

/// A local checkpoint read. A missing record or a store error leaves the
/// caller with no bytes. Never substitute a record from an earlier pass.
pub type FinalizedReply = Box<dyn FnOnce(Option<Vec<u8>>) + Send>;

pub type EvidenceReply = Box<dyn FnOnce(Option<super::evidence::Page>) + Send>;

pub type SnapshotReply = Box<dyn FnOnce(Result<super::evidence::Snapshot, super::evidence::SnapshotError>) + Send>;

/// Capture one ancestry in a pass. The local API holds its admission
/// permit through the reply, including after a caller disconnects.
pub fn snapshot_command<S: Store + Send + 'static>(
    read: Arc<ChainRead>,
    request: super::evidence::SnapshotRequest,
    reply: SnapshotReply,
) -> Command<Engine<S, Peer>> {
    use super::evidence::SnapshotError::Unavailable;
    use crate::engine::history::export::Plan;
    let expires = std::time::Instant::now() + std::time::Duration::from_secs(2);
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        if std::panic::catch_unwind(AssertUnwindSafe(|| {
            let plan = match Plan::capture(cx.chain, &read, request, expires) {
                Ok(plan) => plan,
                Err(e) => return reply(Err(e)),
            };
            // No join on the driver. Failure to start drops the reply
            // channel. A stale or incomplete read never returns bytes.
            let _ = std::thread::Builder::new().name("chain-history-read".into()).spawn(move || {
                let result = std::panic::catch_unwind(AssertUnwindSafe(|| plan.finish())).unwrap_or(Err(Unavailable));
                reply(result);
            });
        }))
        .is_err()
        {
            QUERY_PANICS.fetch_add(1, Ordering::Relaxed);
        }
    })
}

/// Read the checkpoint and selected ancestry within a single pass.
pub fn evidence_command<S: Store + Send + 'static>(
    read: Arc<ChainRead>,
    from: u64,
    limit: u64,
    reply: EvidenceReply,
) -> Command<Engine<S, Peer>> {
    let expires = std::time::Instant::now() + std::time::Duration::from_secs(2);
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        if std::panic::catch_unwind(AssertUnwindSafe(|| {
            reply(super::evidence::page(cx.chain, &read, from, limit, expires));
        }))
        .is_err()
        {
            QUERY_PANICS.fetch_add(1, Ordering::Relaxed);
        }
    })
}

/// Read at most one block in the API step of a driver pass. As with
/// [`command`], a failed reader cannot stop the driver.
pub fn finalized_record_command<S: Store + Send + 'static>(reply: FinalizedReply) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        if std::panic::catch_unwind(AssertUnwindSafe(|| {
            reply(cx.chain.finalized_record().ok().flatten().map(|r| r.encode()));
        }))
        .is_err()
        {
            QUERY_PANICS.fetch_add(1, Ordering::Relaxed);
        }
    })
}

/// Where an own transaction's verdict goes: the pool's, or `None` with no
/// pool wired.
pub type OwnReply = Box<dyn FnOnce(Option<Result<Added, Refused>>) + Send>;

/// Signed transaction `bytes` from the local API (C2's submit) as the
/// driver's API command: the pool judges it against the engine, writes it
/// to own.log and sends it (`Cx::add_own`), and `reply` gets the verdict.
pub fn add_own_command<S: Store + Send + 'static>(bytes: Vec<u8>, reply: OwnReply) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| reply(cx.add_own(bytes)))
}

/// Signed transaction `bytes` from the API mode's submit (the public
/// gateway's relay) as the driver's API command: the pool judges it
/// against the engine as a chosen peer's copy, holds and sends it, and
/// never writes it to own.log (`Cx::add_relayed`); `reply` gets the
/// verdict.
pub fn add_relayed_command<S: Store + Send + 'static>(bytes: Vec<u8>, reply: OwnReply) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| reply(cx.add_relayed(bytes)))
}

/// Where the pool's answer to [`holds_command`] goes: one per txId asked,
/// all false with no pool wired.
pub type Holds = Box<dyn FnOnce(Vec<bool>) + Send>;

/// Whether the mempool holds each of `ids` now, as the driver's API
/// command: read-only.
pub fn holds_command<S: Store + Send + 'static>(ids: Vec<B32>, reply: Holds) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        let got = match cx.pool() {
            Some(p) => ids.iter().map(|id| p.holds(id)).collect(),
            None => vec![false; ids.len()],
        };
        reply(got)
    })
}

/// Ask about already-filled committee approvals before the outer wallet
/// signs. This is a read only: never add the request to the transaction pool.
pub struct WalletQuery {
    pub head: B32,
    pub candidate: B32,
    pub raw_unsigned: Vec<u8>,
    pub gone: Arc<std::sync::atomic::AtomicBool>,
    pub reply: Box<dyn FnOnce(Option<chain_exec::ordered::WalletCheck>) + Send>,
}

pub fn wallet_command<S: Store + Send + 'static>(query: WalletQuery) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        let checked = || {
            let chain = cx.chain;
            let tree = chain.tree();
            let clock = chain.sched();
            if query.gone.load(Ordering::SeqCst)
                || !matches!(cx.following(), crate::driver::ports::Follow::Following)
                || tree.head() != query.head
                || cx.choice.head() != Some(query.head)
                || cx.choice.slot() != cx.now.slot
                || clock.slot_at_ms(cx.now.ms) != Some(cx.now.slot)
                || !clock.rules_at(cx.now.slot)?.joint_19()
            {
                return None;
            }
            let slot = tree.slot_of(&query.head)?.checked_add(1)?.max(cx.now.slot);
            let rules = clock.rules_at(slot)?;
            if !rules.joint_19() || query.raw_unsigned.len() > rules.max_tx_bytes {
                return None;
            }
            let proof = chain.check_wallet_draft(&query.head, slot, &query.raw_unsigned, &query.candidate).ok()??;
            (proof.parent_root() == query.head && proof.slot() == slot && proof.candidate() == query.candidate)
                .then_some(proof)
        };
        if std::panic::catch_unwind(AssertUnwindSafe(|| (query.reply)(checked()))).is_err() {
            QUERY_PANICS.fetch_add(1, Ordering::Relaxed);
        }
    })
}

/// Where the pool's own records go: one per txId asked, `None` for one it
/// doesn't hold, or for each with no pool wired.
pub type OwnStates = Box<dyn FnOnce(Vec<Option<OwnTx>>) + Send>;

/// The pool's own records of `ids` (C2's txstatus) as the driver's API
/// command: read-only, over `Pool::own`.
pub fn own_states_command<S: Store + Send + 'static>(ids: Vec<B32>, reply: OwnStates) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        let got = match cx.pool() {
            Some(p) => ids.iter().map(|id| p.own(id)).collect(),
            None => vec![None; ids.len()],
        };
        reply(got)
    })
}

/// Queries that panicked, since the process started.
static QUERY_PANICS: AtomicU64 = AtomicU64::new(0);

/// How many API queries panicked: each is caught, counted, and its asker
/// gets no answer (the route's 503), while the engine runs on.
pub fn query_panics() -> u64 {
    QUERY_PANICS.load(Ordering::Relaxed)
}

/// Query `q` as the driver's API command: it reads the engine and writes
/// nothing. A query that panics is caught over its read-only Reading, so
/// it never stops the driver ([`query_panics`]).
pub fn command<S: Store + Send + 'static>(q: Query) -> Command<Engine<S, Peer>> {
    Box::new(move |cx: &mut Cx<'_, Engine<S, Peer>>| {
        let r = Reading::of(cx.chain);
        if std::panic::catch_unwind(AssertUnwindSafe(|| q(&r))).is_err() {
            QUERY_PANICS.fetch_add(1, Ordering::Relaxed);
        }
    })
}
