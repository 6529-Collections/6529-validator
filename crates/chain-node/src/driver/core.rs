//! One pass of the engine (ENGINE.md 2), in this order:
//!
//! 0. The clock: fork choice ticks on a trusted time, the engine judges the
//!    copies held for a slot that began, and the gossip verdicts that
//!    waited for them go out (`offer_held`), then the blocks that waited
//!    for a TDH day now computed, rosters fork choice waits for are given, and
//!    the votes the vote shell held for their slot's end, that slot over,
//!    count (`VotePort::due`), before any duty reads the head. A stop sync
//!    gave for a slot to come (`Cx::stop_from`) holds from that slot's
//!    first pass, before its duties.
//! 1. Duties due now; then the engine's finalize held from step 0 and
//!    step 1, if any (below).
//! 2. Blocks.
//! 3. Votes.
//! 4. Sync answers.
//! 5. Transactions.
//! 6. API commands.
//! 7. The snapshot.
//!
//! A pass that runs long yields after each of steps 2 to 6, and between
//! two API commands, when a duty becomes due. It can also yield before
//! step 4 if a new slot started while it worked and sync answers wait.
//!
//! **The finalize waits for the duties.** At an epoch's first slot fork
//! choice's tick pulls up the unrealized checkpoints and finalizes, often
//! a whole epoch's blocks: the engine's finalize commits each (three disk
//! syncs a block, and the index's), which on a slow disk took the turn's
//! build past `blockSendMs` (0.27.1's missed epoch-start turns). So a
//! finalize order fork choice gives in step 0 or step 1 is held, and the
//! engine's finalize runs right after step 1, to fork choice's finalized
//! checkpoint then, the index's calls around it as before. One ordered
//! later in the pass, or at the start, runs at once. Fork choice itself
//! decides exactly as before and writes its `Saved` in the tick; the head
//! moves (`set_head`, `head_moved`) apply at once, so the duties build and
//! vote on the head fork choice gives after the pull-up. Only the engine is
//! one finalization behind in steps 0 and 1. (`Core::run_held` has
//! what that changes, read by read.)
//!
//! **A block's way through.** The engine checks it and writes nothing
//! durable (`Chain::receive`); fork choice adds it and its write is made
//! (`Choice::block`); then the engine keeps it (`Chain::keep`). Each call
//! gives [`Out`]s: the work queue takes them in order, a kept block's
//! waiting children among them.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::Instant;

use chain_tx::hash::B32;

use super::arrival_log::{Arrival, ArrivalLog, Given, Hold, Via, What};
use super::chain::{
    BlockCopy, Chain, ChainError, CopyHeader, CopyMaker, DoubleProposal, DropWhy, Gossip, Open, Out, WaitFor,
};
use super::choice::{Choice, Opened, Orders, StartError};
use super::clock::{ScheduleClock, Time};
use super::inbox::{Caps, Inbox, Inboxes, Peer, Received, Ticket};
use super::ports::{
    Command, Cx, Follow, HeadMove, ImportId, Imported, Inbound, NetPort, Now, Outcome, PassTimes, Ports, Requests,
};
use super::run::{Pass, Passed};
use super::snapshot::{
    Cause, Counts, Off, Queue, Queues, Refusal, Refused, Run, Snapshot, Wired, ALERTS_KEPT, REFUSALS_KEPT,
};
use crate::sm::forkchoice::{self as fc, Alert, ChainCheckpoint, Release, SlotClock, VoteOutcome};
use crate::store::{Known, Store, StoreError};

/// The net port as a context lends it.
fn net_of(net: &mut Option<Box<dyn NetPort>>) -> Option<&mut dyn NetPort> {
    match net {
        Some(n) => Some(n.as_mut()),
        None => None,
    }
}

/// The halt a port asked for in its call ([`Cx::halt`]), as the run's end.
fn halted(r: &mut Requests) -> Result<(), Run> {
    match r.halt.take() {
        Some(e) => Err(Run::from(e)),
        None => Ok(()),
    }
}

/// A port's requests, the context's next id kept.
fn cx_done<C>(next: &mut ImportId, cx: Cx<'_, C>) -> Requests {
    let r = cx.into_requests();
    *next = r.next;
    r
}

/// A head move from `from` to `to` in fork choice's tree, given as each
/// block's parent: the blocks of the old head's chain it left and of the
/// new head's it joined, each oldest first ([`HeadMove`]). Each chain runs
/// from its oldest block in the tree to its head, so two chains share a
/// prefix, up to their common ancestor, and nothing after it: the move is
/// what follows the prefix in each, found in one walk up each chain, a map
/// lookup a block. Finality can stay off for days, and the unfinalized
/// chain grows by a block a slot: rc.16 compared each block of one chain
/// with the other's, about 16 million comparisons a head move at 4,000
/// blocks.
fn moved(parents: &BTreeMap<B32, B32>, from: Option<B32>, to: B32) -> (Vec<B32>, Vec<B32>) {
    let chain_of = |mut r: B32| {
        let mut out = vec![r];
        while let Some(p) = parents.get(&r).copied().filter(|p| parents.contains_key(p)) {
            out.push(p);
            r = p;
        }
        out.reverse();
        out
    };
    let new = chain_of(to);
    let old = from.filter(|r| parents.contains_key(r)).map(chain_of).unwrap_or_default();
    let shared = old.iter().zip(&new).take_while(|(a, b)| a == b).count();
    (old[shared..].to_vec(), new[shared..].to_vec())
}

impl From<StoreError> for Run {
    fn from(e: StoreError) -> Run {
        Run::Off(Off::new(Cause::Store, e.to_string()))
    }
}

impl From<ChainError> for Run {
    fn from(e: ChainError) -> Run {
        let detail = e.to_string();
        Run::Off(match e {
            ChainError::Store(_) => Off::new(Cause::Store, detail),
            ChainError::Halt { code, .. } => Off { cause: Cause::Halt, code: Some(code), detail },
            ChainError::Engine(_) => Off::new(Cause::Engine, detail),
        })
    }
}

impl From<StartError> for Run {
    fn from(e: StartError) -> Run {
        let detail = match e {
            StartError::Restore(fc::Restore::TooOld { down_ms, start_ms, clock_ms, bound_ms }) => {
                return Run::TooOld { down_ms, start_ms, clock_ms, bound_ms };
            }
            StartError::Restore(fc::Restore::Invalid(fc::Invalid(why))) => format!("fork choice's restart: {why}"),
            StartError::Restore(fc::Restore::OffRelease { finalized_epoch, release_epoch, release_slot, at, held }) => {
                let at = at.iter().map(|b| format!("{b:02x}")).collect::<String>();
                let why = if held {
                    format!("the chain it holds has block 0x{at} at or before that slot")
                } else {
                    format!("its chain has a gap: it lacks block 0x{at}, above that slot")
                };
                format!(
                    "fork choice's restart: the chain this computer holds, finalized at epoch {finalized_epoch}, doesn't \
                     pass through this release's chain checkpoint (epoch {release_epoch}, its block at slot \
                     {release_slot}): {why}. This store can't follow this release. Move this chain's folder, under \
                     chain/ in the validator's data folder, aside and start the validator again: it fetches the chain \
                     from the checkpoint"
                )
            }
            StartError::Holding(c) => format!("evidence/holding.bin: {c:?}"),
            StartError::Unwritten => "blocks or day unions on disk without fork choice's write".into(),
            StartError::Store(e) => return e.into(),
        };
        Run::Off(Off::new(Cause::Start, detail))
    }
}

/// Which port handed a block to import.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Duties,
    Votes,
    Sync,
    Txs,
    Api,
}

/// The engine as the `chain` thread runs it.
pub struct Core<C: Chain> {
    chain: C,
    anchor: B32,
    /// The engine's open, until fork choice starts from it.
    opened: Option<Opened>,
    /// The release checkpoint a restart already knows (sync's walk, as it
    /// left it), for fork choice's restore.
    release: Option<Release>,
    clock: ScheduleClock,
    /// `None` until a trusted clock lets it start, and inside a pass.
    choice: Option<Choice>,
    time: Arc<dyn Time>,
    ports: Ports<C>,
    inboxes: Arc<Inboxes<C>>,
    /// The Outs not yet worked through, oldest first.
    work: VecDeque<Out>,
    /// Rosters fork choice waits for that the engine couldn't give yet.
    wanted: Vec<ChainCheckpoint>,
    /// Held bundles a restart wants rechecked, for the evidence path.
    rechecks: Vec<B32>,
    /// The slot last given to `slot_began`.
    began: Option<u64>,
    /// Sync's follow state, for the duties.
    follows: Follow,
    /// Sync's stop from a slot to come, from its last call
    /// ([`Cx::stop_from`]).
    stop_from: Option<(u64, Follow)>,
    /// Whether sync has heard a trusted peer's status, for the duties.
    heard: bool,
    /// Whether the last pass yielded.
    yielded: bool,
    /// API commands a pass yielded before, oldest first: the next pass
    /// runs them before the inbox's. At most the inbox's bound, since a
    /// pass after a yield runs every one.
    api_left: VecDeque<Command<C>>,
    /// The end of the last pass's interval, for the uptime log.
    ran_to: Option<u64>,
    /// The old days' lists sync was asked for, by day and key: the only
    /// lists the driver stores.
    wanted_lists: BTreeMap<(u32, B32), chain_exec::daily::TdhDailyApply>,
    /// Double proposals for the mempool port's next call.
    doubles: Vec<DoubleProposal>,
    /// The head and the slot the mempool port last had.
    tx_head: Option<B32>,
    tx_slot: Option<u64>,
    /// The next import's id.
    next_import: ImportId,
    /// Each port's import outcomes, for its next call.
    outcomes: BTreeMap<Origin, Vec<Outcome>>,
    /// Imports checked and with fork choice, by root, until kept or let go.
    awaiting: BTreeMap<B32, (Origin, ImportId)>,
    now: Now,
    passes: u64,
    counts: Counts,
    alerts: VecDeque<Alert>,
    last_illegal: Option<&'static str>,
    /// The last stored lists the engine dropped, by day and key.
    last_lists_dropped: Option<(u32, B32)>,
    /// The latest blocks refused, and how many so far.
    refusals: VecDeque<Refusal>,
    /// The latest blocks kept, for the snapshot's arrivals.
    arrivals: VecDeque<super::snapshot::Arrival>,
    kept_seq: u64,
    refused: u64,
    /// When the blocks inbox was last taken and judged, and when a chain
    /// message last came in: the backup duty's reads (8.2).
    inbound: Inbound,
    /// Backup copies that came before their slot's boost floor, held
    /// unjudged and unforwarded until it (8.2, `hold_early`).
    early: Vec<Early>,
    /// Gossip copies the engine holds for their slot whose verdict the
    /// network still waits for, until the slot begins (`hold_verdict`).
    held_verdicts: Vec<HeldVerdict>,
    /// What became of each block that reached this node (`arrival_log`).
    arrival_log: ArrivalLog,
    /// This node's own results for the TDH days the duties asked about
    /// last (`Cx::ask_own`, rule version 5), for their calls until they ask
    /// again.
    own_results: BTreeMap<u32, Option<crate::engine::agree::OwnResult>>,
    /// What this pass did before its duties, timed, for theirs
    /// (`Cx::times`): set anew at each pass's start.
    times: PassTimes,
    /// Whether a finalize order is held now, not carried out: from step 0
    /// to the end of step 1 (`Core::run_held`).
    holding: bool,
    /// Whether fork choice gave a finalize order while `holding`.
    held: bool,
}

/// A backup's copy held until its slot's boost floor (8.2): when, the
/// copy, its sender, and what its kept step says of it. The copy keeps its
/// ticket when the floor comes within its verdict time.
struct Early {
    at_ms: u64,
    from: Peer,
    copy: Received,
    maker: CopyMaker,
    /// What the arrival log noted of it when it was held.
    noted: Option<Noted>,
}

/// What the arrival log noted of a copy held to its floor: its root,
/// whether it was its root's first copy, and the verdict it had when it
/// was held, if it had one.
#[derive(Clone, Copy, Debug)]
struct Noted {
    root: B32,
    first: bool,
    given: Option<Given>,
    /// Its ticket as it came.
    ticket: Option<Ticket>,
}

/// At most this many early backup copies are held; past it a copy is
/// judged as it comes.
pub const EARLY_MAX: usize = 16;

/// A gossip copy that came before its slot began, which the engine holds
/// for that slot (2.8's buffer, the engine's own), and whose verdict the
/// network still waits for: P53 8.2's validation, which gossipsub keeps
/// the message for until its verdict comes or its verdict time is up. The
/// engine's Ignore for holding it is held back, and the copy kept, so
/// that the engine's verdict on the copy at its slot's start goes out
/// instead, and an Accept forwards the block then. Before, the Ignore went
/// out at once and no relay forwarded a block that came early, so the
/// validators behind it took it by sync, after their backup's block.
struct HeldVerdict {
    ticket: Ticket,
    /// When the network stops waiting for the verdict.
    due_ms: u64,
    slot: u64,
    root: B32,
    /// The key its field 6 names.
    key: B32,
    copy: BlockCopy,
    /// Its parent is the head and its field 6 names the slot's proposer:
    /// it goes first for a place ([`Core::hold_verdict`]).
    first_place: bool,
    /// A backup's copy waits for its slot's boost floor too (8.2): the
    /// floor, and the copy's maker as its first offer found it.
    floor: Option<(u64, CopyMaker)>,
}

/// At most this many gossip verdicts wait for their slot, and at most
/// [`HELD_VERDICTS_PER_PEER`] of them for one peer's copies; past either a
/// copy's Ignore goes out at once, as before. The places go first to the
/// copies of the slot's proposer's block on the head.
pub const HELD_VERDICTS_MAX: usize = 16;
pub const HELD_VERDICTS_PER_PEER: usize = 4;

/// Whether a copy received at `received_ms`, whose verdict the network
/// waits for until `due_ms`, can be judged at `at_ms` in time: by `due_ms`
/// less a quarter of its verdict time, which leaves a pass and the copy
/// check room (0.5 s of the 2 s a block has).
fn in_time(received_ms: u64, due_ms: u64, at_ms: u64) -> bool {
    let margin = due_ms.saturating_sub(received_ms) / 4;
    at_ms.saturating_add(margin) <= due_ms
}

/// The out of a call that is the copy's own: the first that is neither a
/// double proposal it showed nor a lists wish.
fn own_out(outs: &[Out]) -> Option<&Out> {
    outs.iter().find(|o| !matches!(o, Out::DoubleProposal(_) | Out::WantLists { .. } | Out::ListsRefused { .. }))
}

/// `t` from `start`, in milliseconds, negative before it.
fn ms_from(t: u64, start: u64) -> i64 {
    i64::try_from(t).unwrap_or(i64::MAX).saturating_sub(i64::try_from(start).unwrap_or(i64::MAX))
}

/// What the engine's out for a copy says of it, for the arrival log.
fn what_of(o: Option<&Out>) -> What {
    match o {
        Some(Out::Checked { .. } | Out::Kept { .. }) => What::Valid,
        Some(Out::Invalid { why, .. }) => What::Invalid(why.clone()),
        Some(Out::BadCopy { .. }) => What::BadCopy,
        Some(Out::Waiting { wait, .. }) => what_of_wait(*wait),
        Some(Out::Dropped { why, .. }) => What::Dropped(*why),
        _ => What::Unsaid,
    }
}

fn what_of_wait(w: WaitFor) -> What {
    match w {
        WaitFor::Parent => What::WaitsForParent,
        WaitFor::Slot => What::WaitsForSlot,
        WaitFor::Tdh(d) => What::WaitsForDay(d),
        WaitFor::BeforeX(_) => What::BelowSwitch,
    }
}

/// Whether `o` only repeats what the engine said of `root` before: the
/// drop of a copy of a root it holds or judged, or a bad copy it refused.
fn repeats(o: &Out, root: &B32) -> bool {
    match o {
        Out::Dropped { root: r, why: DropWhy::Duplicate } => r == root,
        Out::BadCopy { root: Some(r), .. } => r == root,
        _ => false,
    }
}

impl<C: Chain> Core<C> {
    /// The engine `chain` as its open left it, with what the open gave.
    /// Fork choice starts in the first pass on a trusted clock, and then
    /// the driver works through what the replay left. An inbox whose
    /// extension point isn't wired is closed.
    pub fn new(
        chain: C,
        anchor: B32,
        open: Open,
        clock: ScheduleClock,
        time: Arc<dyn Time>,
        ports: Ports<C>,
        caps: Caps,
    ) -> Core<C> {
        let inboxes = Arc::new(Inboxes::new(caps));
        if ports.votes.is_none() {
            inboxes.votes.close();
        }
        if ports.sync.is_none() {
            inboxes.sync.close();
        }
        if ports.txs.is_none() {
            inboxes.txs.close();
        }
        // TDH attestations go to the duties (rule version 5).
        if ports.duties.is_none() {
            inboxes.attests.close();
        }
        let Open { saved, blocks, refused, left } = open;
        let counts = Counts { refused_lists: refused.len() as u64, ..Counts::default() };
        Core {
            chain,
            anchor,
            opened: Some(Opened { saved, blocks }),
            release: None,
            clock,
            choice: None,
            time,
            ports,
            inboxes,
            work: left.into(),
            wanted: Vec::new(),
            rechecks: Vec::new(),
            began: None,
            follows: Follow::CatchingUp,
            stop_from: None,
            heard: false,
            yielded: false,
            api_left: VecDeque::new(),
            ran_to: None,
            doubles: Vec::new(),
            wanted_lists: BTreeMap::new(),
            tx_head: None,
            tx_slot: None,
            next_import: 0,
            outcomes: BTreeMap::new(),
            awaiting: BTreeMap::new(),
            now: Now::default(),
            passes: 0,
            counts,
            alerts: VecDeque::new(),
            last_illegal: None,
            last_lists_dropped: None,
            refusals: VecDeque::new(),
            arrivals: VecDeque::new(),
            kept_seq: 0,
            refused: 0,
            inbound: Inbound::default(),
            early: Vec::new(),
            held_verdicts: Vec::new(),
            arrival_log: ArrivalLog::new(),
            own_results: BTreeMap::new(),
            times: PassTimes::default(),
            holding: false,
            held: false,
        }
    }

    /// From rule version 4 (2.8, 8.2): a copy whose parent is the head and
    /// whose field 6 names its slot's backup on that parent's state (the
    /// slot step on the head, computed if not kept), that came before
    /// `backupDelayMs - blockSendMs` into its slot, is held unjudged and
    /// unforwarded until then, with its receipt time. Its gossip verdict
    /// waits with it when the floor comes within the copy's verdict time
    /// ([`in_time`]), so the verdict at the floor forwards it or not; else
    /// it is Ignore now, as before. Any other copy, of another fork or an
    /// older parent, comes back to be judged now.
    fn hold_early(&mut self, ch: &Choice, from: Peer, r: Received, m: Option<CopyMaker>) -> Option<Received> {
        let Some(m) = m else { return Some(r) };
        if m.rank != 1 || !self.clock.backup_rules(m.slot) || self.early.len() >= EARLY_MAX {
            return Some(r);
        }
        let floor = self.clock.slot_start(m.slot).saturating_add(self.clock.values(m.slot).backup_floor_ms());
        if r.received_ms >= floor || ch.head() != Some(m.parent) {
            return Some(r);
        }
        let mut ticket = None;
        let mut given = None;
        if let Some(t) = r.ticket {
            if self
                .ports
                .net
                .as_mut()
                .and_then(|n| n.verdict_due_ms(t))
                .is_some_and(|d| in_time(r.received_ms, d, floor))
            {
                ticket = Some(t);
            } else {
                let live = self.give(t, Gossip::Ignore);
                given = Some(self.given(Gossip::Ignore, m.slot, live));
            }
        }
        let noted = match self.chain.copy_header(&r.bytes) {
            Some(h) => {
                let a = self.arrival(&h, &from, Via::Gossip, r.received_ms);
                let first = self.arrival_log.came(&a, r.ticket);
                if first {
                    self.arrival_log.held(a, Hold::Floor, r.ticket);
                }
                Some(Noted { root: h.root, first, given, ticket: r.ticket })
            }
            None => {
                self.arrival_log.no_header();
                None
            }
        };
        self.counts.waited += 1;
        self.early.push(Early { at_ms: floor, from, copy: Received { ticket, ..r }, maker: m, noted });
        None
    }

    /// The held early backup copies whose floor has come by `now_ms`: each
    /// dropped with no verdict when a valid block of its slot by the slot's
    /// proposer is held (Ignore to a ticket it kept), else judged with its
    /// receipt time (8.2), its verdict to the ticket it kept.
    fn release_early(&mut self, ch: &mut Choice, now_ms: u64) -> Result<(), Run> {
        if self.early.iter().all(|e| e.at_ms > now_ms) {
            return Ok(());
        }
        let (due, wait): (Vec<Early>, Vec<Early>) =
            std::mem::take(&mut self.early).into_iter().partition(|e| e.at_ms <= now_ms);
        self.early = wait;
        for e in due {
            // Dropped only for a valid block of the slot by its proposer
            // (2.8): a proposer copy with no verdict yet, in the TDH wait
            // or the pool's, may still prove invalid, and the slot keeps
            // its backup's copy.
            if !self.chain.maker_blocks(e.maker.slot, &e.maker.proposer).is_empty() {
                self.counts.dropped += 1;
                let given = match e.copy.ticket {
                    Some(t) => {
                        let live = self.give(t, Gossip::Ignore);
                        Some(self.given(Gossip::Ignore, e.maker.slot, live))
                    }
                    None => e.noted.and_then(|n| n.given),
                };
                if let Some(n) = e.noted.filter(|n| n.first) {
                    self.arrival_log.outcome(&n.root, n.ticket, What::DroppedAtFloor, given, None, Instant::now());
                }
                continue;
            }
            let r = e.copy;
            let copy = BlockCopy { bytes: r.bytes, from: e.from, received_ms: r.received_ms };
            self.import_from(ch, copy, r.ticket, None, e.noted)?;
        }
        Ok(())
    }

    /// The release checkpoint and its chain that a restart already knows,
    /// sync's walk as it left it (2.7, hook 9), given before the driver
    /// starts: fork choice's restore takes it, as no release can come once
    /// it holds blocks. A first start's release comes from sync through
    /// `Cx::release`.
    pub fn set_release(&mut self, release: Release) {
        self.release = Some(release);
    }

    pub fn inboxes(&self) -> &Arc<Inboxes<C>> {
        &self.inboxes
    }

    pub fn chain(&self) -> &C {
        &self.chain
    }

    /// The engine back, as a stop leaves it: what its store holds is what
    /// a restart opens.
    pub fn into_chain(self) -> C {
        self.chain
    }

    /// Fork choice and the holding, once started.
    pub fn choice(&self) -> Option<&Choice> {
        self.choice.as_ref()
    }

    /// Held bundles a restart wants rechecked, in order, for the evidence
    /// path's queue, which takes them when it is wired.
    pub fn take_rechecks(&mut self) -> Vec<B32> {
        std::mem::take(&mut self.rechecks)
    }

    /// Whether a release checkpoint's epoch fits its block's slot: the
    /// block at or before the epoch's first slot, as every checkpoint's is.
    /// The slot is the block's own (sync's walk, or the store's record);
    /// the epoch is the release line's word, which fork choice would take
    /// as justified and finalized. One that doesn't fit is left out of
    /// fork choice and counted as a refused request, its chain still
    /// trusted (the walk checked it by root).
    fn release_fits(&self, r: &Release) -> bool {
        crate::sm::forkchoice::SlotClock::first_slot(&self.clock, r.epoch) >= r.slot
    }

    fn start(&mut self) -> Result<Choice, Run> {
        let opened = self.opened.take().expect("the open is held until fork choice starts");
        // A restart: fork choice restores from its write, whose finalized
        // block the open replayed.
        let restart = opened.saved.is_some();
        let release = self.release.take();
        let fits = release.as_ref().is_some_and(|r| self.release_fits(r));
        let trusted = release.as_ref().map(|r| (r.slot, r.epoch, r.root, r.chain.keys().copied().collect::<Vec<_>>()));
        let release = release.filter(|_| {
            self.counts.refused_requests += u64::from(!fits);
            fits
        });
        let (mut ch, o) =
            Choice::open(self.anchor, opened, release, self.now.ms, self.clock.clone(), self.chain.store_mut())?;
        // A release fork choice took at a restart: its blocks at or below
        // its slot are old days (2.8 step 7), as after a first start's walk.
        // One left out of fork choice, which then holds no block to its
        // chain, is trusted by root alone.
        if let Some((slot, epoch, root, roots)) = trusted {
            if fits {
                self.chain.trust_through(slot);
            } else {
                self.chain.trust_roots((slot, root), roots);
            }
            self.chain.trusted_release(epoch, root);
        }
        self.now.slot = ch.slot();
        self.settle(&mut ch, o)?;
        // A restart whose fork choice wrote a finalized checkpoint past the
        // store's finalized block, as a crash inside a finalize leaves it,
        // or one after the duties and before a held finalize (`run_held`):
        // the engine finalizes to fork choice's checkpoint now, whose block
        // the open replayed (fork choice's restore refuses a write whose
        // finalized block isn't among the open's blocks). Compared with the
        // engine's own finalized block as it is now, so a finalize the
        // settle above made is not made again. Before rc.29 nothing did
        // until the next checkpoint finalized, so a crash in the middle of a
        // finalize left the engine's base behind fork choice's, with blocks
        // fork choice had pruned still in its tree, until then.
        //
        // When the restore's head is `NoWeights` (the roster of its
        // justified checkpoint not given yet), the engine's head is still
        // its old finalized block, the open's replay leaves it there: the
        // finalize moves it to the finalized block (`Tree::finalize`), while
        // `Choice::head` stays `None` until the roster comes in a pass and
        // fork choice gives its head.
        let fin = ch.fc().finalized().root;
        let fin = if fin == [0; 32] { self.anchor } else { fin };
        if restart && self.chain.finalized_root().is_some_and(|b| b != fin) {
            self.finalize(&fin)?;
        }
        Ok(ch)
    }

    /// Steps 0 to 6; whether another pass should start at once.
    fn steps(&mut self, ch: &mut Choice) -> Result<bool, Run> {
        // A duty due already at the pass's start runs in step 1; the pass
        // can yield to one that becomes due during it or to tick before
        // sync, never in two passes running. Steps 3 to 6 therefore run at
        // least every other pass.
        let may_yield = !self.yielded && !self.duty_due();
        // A finalize order from here to the end of step 1 is held: the
        // engine's finalize runs after the duties (`run_held`).
        (self.holding, self.held) = (true, false);
        // Step 0's parts are timed for the duties (`Cx::times`), each less
        // the engine's finalize in it, which is timed on its own (`follow`).
        let (t, fin) = (Instant::now(), self.times.finalize);
        if self.now.may_sign {
            let o = ch.tick(self.now.ms, self.chain.store_mut())?;
            self.settle(ch, o)?;
        }
        self.times.choice = t.elapsed().saturating_sub(self.times.finalize.saturating_sub(fin));
        let (t, fin) = (Instant::now(), self.times.finalize);
        self.now.slot = ch.slot();
        let slot = self.now.slot;
        // Sync's stop from a slot (`Cx::stop_from`, a start of rules this
        // release can't run) holds from that slot's first pass, before its
        // duties sign; sync's call later in the pass stops its machine.
        if let Some((from, gate)) = &self.stop_from {
            if slot >= *from && self.follows != *gate {
                self.follows = gate.clone();
            }
        }
        if self.began != Some(slot) {
            self.began = Some(slot);
            let outs = self.chain.slot_began(slot)?;
            self.work.extend(outs);
            self.work(ch)?;
        }
        // The verdicts that waited for a slot that began, now that the
        // engine judged the copies it held for it, or whose time is up.
        self.offer_held(ch)?;
        if self.inboxes.take_tdh() {
            let outs = self.chain.tdh_ready()?;
            self.work.extend(outs);
            self.work(ch)?;
        }
        self.answer_weights(ch)?;
        // The votes of a slot that is over, held by the vote shell since
        // their slot, count before the duties run (8.8 check 5): at a slot's
        // start the boost is gone (the tick), and the slot's maker reads the
        // head with the last slot's votes in it, so a timely proposer's
        // block the voters voted for is the parent, not whichever of it and
        // a backup's block has the larger root (8.2, 8.8).
        if let Some(v) = self.ports.votes.as_mut() {
            for vote in v.due(self.now) {
                self.counts.votes_checked += 1;
                let o = ch.vote(vote, self.chain.store_mut())?;
                self.settle(ch, o)?;
            }
        }
        self.times.slot_start = t.elapsed().saturating_sub(self.times.finalize.saturating_sub(fin));
        // The guard (`run_held`'s item 2): a block that waits for a TDH
        // day's lists on the head (rule version 5, `Chain::lists_wait`)
        // stops the proposer, the voter and the attester's signing in the
        // pass. The case it is for is a wait the finalize clears: a copy on
        // a block this finalization puts below the finalized one, which
        // `let_go_finalized` lets go. So while a wait shows as step 1
        // starts, the held finalize runs now, before the duties, as before
        // rc.29, and the duties read the wait as the finalize leaves it: a
        // wait it clears lets the pass sign. Step 0's `slot_began` and
        // `tdh_ready` have run on the old base by then (items 1 and 6).
        if self.held && self.chain.lists_wait().is_some() {
            let before = self.times.finalized;
            self.run_held(ch)?;
            let n = self.times.finalized.saturating_sub(before);
            tracing::info!(
                "chain: finalized {n} block{} before this slot's duties, since a block waits for a TDH day's lists",
                if n == 1 { "" } else { "s" }
            );
        }

        // 1. Duties.
        if self.ports.duties.is_some() {
            let outcomes = self.outcomes.remove(&Origin::Duties).unwrap_or_default();
            let Ports { duties, net, txs, .. } = &mut self.ports;
            let pool = txs.as_mut().map(|t| t.pool());
            let attests = self.inboxes.attests.take();
            let mut cx = Cx::new(&self.chain, &*ch, self.now, net_of(net), pool, outcomes, self.next_import)
                .with_follows(self.follows.clone(), self.heard, self.inboxes.is_floor_loaded())
                .with_inbound(self.inbound)
                .with_attests(attests, self.own_results.clone())
                .with_times(self.times);
            if let Some(d) = duties.as_mut() {
                d.run(&mut cx);
            }
            let imports = cx_done(&mut self.next_import, cx);
            self.import_all(ch, Origin::Duties, imports)?;
        }
        // The finalize held from step 0 and step 1, now that the duties'
        // blocks and votes are out.
        self.run_held(ch)?;

        // 2. Blocks. Every copy received before the take is judged here:
        // the backup duty decides only after such a take at or past its
        // time (8.2), since duties run before blocks. First the early
        // backup copies whose time came (`hold_early`).
        let taken_ms = self.time.now_ms();
        self.release_early(ch, taken_ms)?;
        // From rule version 4 each copy's maker, as the kept slot step names
        // it: a slot's proposer copies go before its backup copies (8.2), a
        // stable sort by rank, 0 first.
        let now_slot = self.now.slot;
        let backup_rules = self.clock.backup_rules(now_slot);
        let mut blocks: Vec<(Option<CopyMaker>, (Peer, Received))> = self
            .inboxes
            .blocks
            .take()
            .into_iter()
            .map(|b| (if backup_rules { self.chain.copy_maker(&b.1.bytes, now_slot) } else { None }, b))
            .collect();
        blocks.sort_by_key(|(m, _)| m.map_or(0, |m| m.rank));
        for (m, (from, r)) in blocks {
            let Some(r) = self.hold_early(ch, from.clone(), r, m) else { continue };
            self.import(ch, BlockCopy { bytes: r.bytes, from, received_ms: r.received_ms }, r.ticket, None)?;
        }
        self.inbound.blocks_judged_ms = self.inbound.blocks_judged_ms.max(taken_ms);
        // What the network answered without the driver, and the arrival
        // log's minute.
        if let Some(n) = self.ports.net.as_mut() {
            self.arrival_log.answered(n.answered());
        }
        self.arrival_log.tick(Instant::now());
        if may_yield && self.duty_due() {
            return Ok(true);
        }

        // 3. Votes.
        let pieces = self.inboxes.votes.take();
        if self.ports.votes.is_some() {
            let outcomes = self.outcomes.remove(&Origin::Votes).unwrap_or_default();
            // The pool takes the kind-1 items of the double votes the port
            // finds (8.5).
            let Ports { votes, net, txs, .. } = &mut self.ports;
            let pool = txs.as_mut().map(|t| t.pool());
            let mut cx = Cx::new(&self.chain, &*ch, self.now, net_of(net), pool, outcomes, self.next_import)
                .with_follows(self.follows.clone(), self.heard, self.inboxes.is_floor_loaded());
            let (votes, heard) = match votes.as_mut() {
                Some(v) => {
                    let got = v.pieces(&mut cx, pieces);
                    (got, v.heard())
                }
                None => (Vec::new(), false),
            };
            let mut imports = cx_done(&mut self.next_import, cx);
            halted(&mut imports)?;
            // A checked vote piece came in (8.2's liveness): one that counts
            // now, or one of its own slot that the shell holds for the
            // slot's end and `due` gives fork choice then.
            if heard || !votes.is_empty() {
                self.inbound.last_vote_ms = self.inbound.last_vote_ms.max(self.time.now_ms());
            }
            for v in votes {
                self.counts.votes_checked += 1;
                let o = ch.vote(v, self.chain.store_mut())?;
                self.settle(ch, o)?;
            }
            self.import_all(ch, Origin::Votes, imports)?;
        }
        if may_yield && self.duty_due() {
            return Ok(true);
        }

        // 4. Sync answers. During a slow import a new slot can begin
        // before we take the answers. An up-to-date peer could then look
        // ahead of our clock and be rested for ten minutes. Leave the
        // answers queued and tick normally before judging them. Never
        // yield twice in a row or wait for a clock we cannot tick.
        if may_yield
            && self.now.may_sign
            && self.ports.sync.is_some()
            && !self.inboxes.sync.is_empty()
            && self.time.now_ms() >= self.clock.slot_start(self.now.slot.saturating_add(1))
        {
            return Ok(true);
        }
        let answers = self.inboxes.sync.take();
        if self.ports.sync.is_some() {
            let outcomes = self.outcomes.remove(&Origin::Sync).unwrap_or_default();
            let Ports { sync, net, .. } = &mut self.ports;
            let mut cx = Cx::new(&self.chain, &*ch, self.now, net_of(net), None, outcomes, self.next_import)
                .with_follows(self.follows.clone(), self.heard, self.inboxes.is_floor_loaded());
            if let Some(s) = sync.as_mut() {
                s.answers(&mut cx, answers);
            }
            let imports = cx_done(&mut self.next_import, cx);
            self.import_all(ch, Origin::Sync, imports)?;
        }
        if may_yield && self.duty_due() {
            return Ok(true);
        }

        // 5. Transactions.
        let lists = self.inboxes.txs.take();
        if self.ports.txs.is_some() {
            let moved = self.head_move(ch);
            let ticked = self.tx_slot != Some(self.now.slot);
            let doubles = std::mem::take(&mut self.doubles);
            if moved.is_some()
                || ticked
                || !lists.is_empty()
                || !doubles.is_empty()
                || self.outcomes.contains_key(&Origin::Txs)
            {
                self.tx_slot = Some(self.now.slot);
                let outcomes = self.outcomes.remove(&Origin::Txs).unwrap_or_default();
                let Ports { txs, net, .. } = &mut self.ports;
                let mut cx = Cx::new(&self.chain, &*ch, self.now, net_of(net), None, outcomes, self.next_import)
                    .with_follows(self.follows.clone(), self.heard, self.inboxes.is_floor_loaded());
                if let Some(t) = txs.as_mut() {
                    if let Some(m) = &moved {
                        t.head(&mut cx, m);
                    }
                    if ticked {
                        t.tick(&mut cx);
                    }
                    if !doubles.is_empty() {
                        t.double_proposals(&mut cx, doubles);
                    }
                    if !lists.is_empty() || !cx.outcomes().is_empty() {
                        t.lists(&mut cx, lists);
                    }
                }
                let imports = cx_done(&mut self.next_import, cx);
                self.import_all(ch, Origin::Txs, imports)?;
            }
        }
        if may_yield && self.duty_due() {
            return Ok(true);
        }

        // 6. API commands, a peer's request among them. A duty that becomes
        // due between two takes the next pass, and the rest wait for it.
        let mut cmds = std::mem::take(&mut self.api_left);
        cmds.extend(self.inboxes.api.take().into_iter().map(|(_, cmd)| cmd));
        while let Some(cmd) = cmds.pop_front() {
            let Ports { net, txs, .. } = &mut self.ports;
            let pool = txs.as_mut().map(|t| t.pool());
            let mut cx = Cx::new(&self.chain, &*ch, self.now, net_of(net), pool, Vec::new(), self.next_import)
                .with_follows(self.follows.clone(), self.heard, self.inboxes.is_floor_loaded());
            cmd(&mut cx);
            let imports = cx_done(&mut self.next_import, cx);
            self.import_all(ch, Origin::Api, imports)?;
            if may_yield && !cmds.is_empty() && self.duty_due() {
                self.api_left = cmds;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The head's move since the mempool port last had the head, from fork
    /// choice's tree.
    fn head_move(&mut self, ch: &Choice) -> Option<HeadMove> {
        let to = ch.head()?;
        if self.tx_head == Some(to) {
            return None;
        }
        let from = self.tx_head.replace(to);
        let parents: BTreeMap<B32, B32> = ch.fc().blocks().map(|(r, b)| (r, b.parent)).collect();
        let (left, joined) = moved(&parents, from, to);
        Some(HeadMove { from, to, left, joined })
    }

    fn duty_due(&self) -> bool {
        self.ports.duties.as_ref().is_some_and(|d| d.due(self.time.now_ms()))
    }

    /// Carries out a port's requests. Sync's alone may give the follow
    /// state, the release checkpoint and an old day's lists; any other's
    /// are refused and counted. A release above fork choice's slot, or one
    /// fork choice refuses, makes the engine trust nothing. A store behind
    /// the release, whose fork choice held blocks before sync's walk ended,
    /// keeps it for its next restart (8.8) and has the engine trust the
    /// walked chain's blocks by root ([`Chain::trust_roots`]). Lists are
    /// stored only as one of the wishes sent ([`Out::WantLists`]), under
    /// its key, and only if the engine finds they match its item. Then the
    /// blocks that waited for them are judged, then the imports, in order.
    fn import_all(&mut self, ch: &mut Choice, origin: Origin, mut r: Requests) -> Result<(), Run> {
        halted(&mut r)?;
        let sync = origin == Origin::Sync;
        let refused = |n: usize| if sync { 0 } else { n as u64 };
        self.counts.refused_requests += refused(usize::from(r.following.is_some()))
            + refused(usize::from(r.stop_from.is_some()))
            + refused(usize::from(r.release.is_some()))
            + refused(r.lists.len());
        if let Some(f) = r.following.filter(|_| sync) {
            self.follows = f;
        }
        if sync {
            self.stop_from = r.stop_from;
        }
        if let Some(h) = r.heard.filter(|_| sync) {
            self.heard = h;
        }
        if let Some(release) = r.release.filter(|_| sync) {
            if release.slot > ch.slot() {
                self.counts.refused_requests += 1;
                tracing::warn!(
                    "chain: this computer doesn't take the release's chain checkpoint (epoch {}): its block's slot {} \
                     is past this computer's slot {}, so its TDH days stay this validator's to work out for now; \
                     check this computer's clock, then restart the validator to take it again",
                    release.epoch,
                    release.slot,
                    ch.slot()
                );
            } else if ch.behind() {
                // Fork choice takes a release only before any block is
                // added: this store's takes it at its next restart, from
                // the store, under 8.8's restart rules. Until then the
                // release chain's own blocks are old days, by root, and no
                // other block at or below its slot is.
                let kept = self.release_fits(&release);
                if kept {
                    ch.keep_release(&release, self.chain.store_mut())?;
                }
                tracing::debug!(
                    "chain: the release chain walked to slot {}: its blocks are old days by root, and fork choice \
                     takes the release at the next start",
                    release.slot
                );
                // A finalized block off the walked chain: that start sets
                // the store aside and fetches the chain again from the
                // checkpoint (8.8), so it is said now.
                let fin = ch.fc().finalized();
                let fin_root = if fin.root == [0; 32] { self.anchor } else { fin.root };
                let first = crate::sm::forkchoice::SlotClock::first_slot(&self.clock, fin.epoch);
                if release.checkpoint_at(self.anchor, first) != fin_root {
                    if kept {
                        tracing::warn!(
                            "chain: this computer's chain parted from the network's before the release's checkpoint \
                             (slot {}). At its next start it sets its chain data aside and fetches the chain again \
                             from that checkpoint; a restart does that now.",
                            release.slot
                        );
                    } else {
                        tracing::warn!(
                            "chain: this computer's chain parted from the network's before the release's checkpoint \
                             (slot {}), and this release can't keep that checkpoint for its next start, since the \
                             checkpoint's epoch doesn't fit its block; the next release brings one that does",
                            release.slot
                        );
                    }
                }
                self.chain.trust_roots((release.slot, release.root), release.chain.keys().copied().collect());
                self.chain.trusted_release(release.epoch, release.root);
                // Copies it held for a day before now ask for old days'
                // lists.
                let outs = self.chain.tdh_ready()?;
                self.work.extend(outs);
                self.work(ch)?;
            } else if !self.release_fits(&release) {
                // Left out of fork choice, which then checks no block
                // against its chain: its blocks are old days by root alone.
                self.chain.trust_roots((release.slot, release.root), release.chain.keys().copied().collect());
                self.chain.trusted_release(release.epoch, release.root);
                self.counts.refused_requests += 1;
            } else {
                let (slot, epoch, root) = (release.slot, release.epoch, release.root);
                let o = ch.release(release, self.chain.store_mut())?;
                if o.illegal.is_empty() {
                    self.chain.trust_through(slot);
                    self.chain.trusted_release(epoch, root);
                } else {
                    self.counts.refused_requests += 1;
                    tracing::warn!(
                        "chain: fork choice doesn't take the release's chain checkpoint (epoch {epoch}): {}; fork \
                         choice's release stays as it was, so its TDH days stay this validator's to work out",
                        o.illegal.join("; ")
                    );
                }
                self.settle(ch, o)?;
            }
        }
        let mut stored = false;
        for (day, key, lists) in r.lists.iter().filter(|_| sync) {
            let fits = self.wanted_lists.get(&(*day, *key)).is_some_and(|item| self.chain.lists_match(item, lists));
            if fits {
                self.chain.store_mut().put_tdh(*day, key, lists)?;
                self.wanted_lists.remove(&(*day, *key));
                stored = true;
            } else {
                self.counts.lists_refused += 1;
            }
        }
        if stored {
            let outs = self.chain.tdh_ready()?;
            self.work.extend(outs);
            self.work(ch)?;
        }
        for root in std::mem::take(&mut r.fetches) {
            match self.ports.sync.as_mut() {
                Some(s) => {
                    self.counts.fetches += 1;
                    s.want(root, None);
                }
                None => self.counts.unfetched += 1,
            }
        }
        if origin == Origin::Duties {
            self.own_asks(ch, std::mem::take(&mut r.own_asks), std::mem::take(&mut r.lists_asks))?;
        }
        for (id, copy) in r.imports {
            self.import(ch, copy, None, Some((origin, id)))?;
        }
        Ok(())
    }

    /// The duties' asks of the engine about TDH days (rule version 5): this
    /// node's own result for each day asked (`Chain::own_result`), kept for
    /// their next call, and each day's lists asked for ahead of its apply
    /// (`Chain::want_lists`). The engine's wishes go to the work queue. An
    /// engine error here is said and answered as no result: a TDH day only
    /// delays its own apply, never the chain.
    fn own_asks(
        &mut self,
        ch: &mut Choice,
        days: Vec<(u32, Option<chain_exec::daily::TdhDailyApply>)>,
        lists: Vec<chain_exec::daily::TdhDailyApply>,
    ) -> Result<(), Run> {
        let mut got = BTreeMap::new();
        let mut worked = false;
        for (day, on) in days {
            let r = match &on {
                Some(passing) => self.chain.own_result_on(day, passing),
                None => self.chain.own_result(day),
            };
            match r {
                Ok((r, outs)) => {
                    got.insert(day, r);
                    worked |= !outs.is_empty();
                    self.work.extend(outs);
                }
                Err(e) => {
                    tracing::warn!("chain: this node's own TDH day {day} couldn't be read for its attestation: {e}");
                    got.insert(day, None);
                }
            }
        }
        // Kept until the duties ask again: they ask at most once a second,
        // and read in that step what the last ask gave.
        if !got.is_empty() {
            self.own_results = got;
        }
        let slot = self.now.slot;
        for item in lists {
            let outs = self.chain.want_lists(&item, slot);
            worked |= !outs.is_empty();
            self.work.extend(outs);
        }
        if worked {
            self.work(ch)?;
        }
        Ok(())
    }

    /// A copy through ENGINE.md 4's path, its verdict to the network, and
    /// for a port's import, its outcome tracked. A gossip copy that comes
    /// while a later slot can begin within its verdict time may be one the
    /// engine holds for its slot: its Ignore is held back, and the copy
    /// kept, for [`Core::hold_verdict`].
    fn import(
        &mut self,
        ch: &mut Choice,
        copy: BlockCopy,
        ticket: Option<Ticket>,
        origin: Option<(Origin, ImportId)>,
    ) -> Result<(), Run> {
        self.import_from(ch, copy, ticket, origin, None)
    }

    /// [`Core::import`], with what the arrival log noted of a copy held to
    /// its floor when it was held (`noted`): its line is said here, with
    /// its outcome, and it isn't counted again.
    fn import_from(
        &mut self,
        ch: &mut Choice,
        copy: BlockCopy,
        ticket: Option<Ticket>,
        origin: Option<(Origin, ImportId)>,
        noted: Option<Noted>,
    ) -> Result<(), Run> {
        self.counts.received += 1;
        let header = self.chain.copy_header(&copy.bytes);
        let via = match origin {
            None => Via::Gossip,
            Some((Origin::Sync, _)) => Via::Sync,
            Some((Origin::Duties, _)) => Via::Own,
            Some(_) => Via::Port,
        };
        let (arrival, first) = match (&header, noted) {
            (Some(h), Some(n)) => (Some(self.arrival(h, &copy.from, via, copy.received_ms)), n.first),
            (Some(h), None) => {
                let a = self.arrival(h, &copy.from, via, copy.received_ms);
                let first = self.arrival_log.came(&a, ticket);
                (Some(a), first)
            }
            (None, _) => {
                self.arrival_log.no_header();
                (None, false)
            }
        };
        let due = match (self.ports.net.as_mut(), ticket) {
            (Some(n), Some(t)) if origin.is_none() => n.verdict_due_ms(t),
            _ => None,
        };
        let next = self.clock.slot_start(self.now.slot.saturating_add(1));
        let may_hold = due.is_some_and(|d| in_time(copy.received_ms, d, next));
        let kept = may_hold.then(|| copy.clone());
        let net = &mut self.ports.net;
        let time = &self.time;
        let mut lost = 0;
        let mut held_back = false;
        let mut given: Option<(Gossip, u64, bool)> = None;
        let mut verdict = |g: Gossip| match (net.as_mut(), ticket) {
            (Some(_), Some(_)) if may_hold && g == Gossip::Ignore => held_back = true,
            (Some(n), Some(t)) => {
                let live = n.verdict_due_ms(t).is_some();
                n.verdict(t, g);
                given = Some((g, time.now_ms(), live));
            }
            (None, Some(_)) => lost += 1,
            (_, None) => {}
        };
        let outs = self.chain.receive(copy, self.now.slot, &mut verdict);
        self.counts.lost_verdicts += lost;
        let mut held = false;
        if held_back {
            let live = match (ticket, due, kept, &outs) {
                (Some(t), Some(d), Some(c), Ok(o)) => self.hold_verdict(t, d, c, header, ch.head(), o),
                (Some(t), ..) => Some(self.give(t, Gossip::Ignore)),
                _ => None,
            };
            match live {
                Some(live) => given = Some((Gossip::Ignore, self.time.now_ms(), live)),
                None => held = true,
            }
        }
        let outs = outs?;
        // A gossip copy the engine had no room for: its Ignore says nothing
        // of the block, so the network keeps it for no later copy, which
        // the engine then judges again (a later copy of the head's next
        // block, once its parent is held).
        if let (Some(t), None, Some(Out::Dropped { why: DropWhy::Full, .. })) = (ticket, origin, own_out(&outs)) {
            if let Some(n) = self.ports.net.as_mut() {
                n.unkeep(t);
                self.counts.unkept += 1;
            }
        }
        if let Some(a) = arrival {
            let start = self.clock.slot_start(a.slot);
            let g = given.map(|(verdict, at, in_time)| Given { verdict, at_ms: ms_from(at, start), in_time });
            let what = what_of(own_out(&outs));
            let now = Instant::now();
            match noted {
                Some(n) if first => self.arrival_log.outcome(&a.root, n.ticket, what, g.or(n.given), None, now),
                None if first && held => self.arrival_log.held(a, Hold::Slot, ticket),
                None if first => self.arrival_log.say(&a, None, &what, g, ticket.is_some(), now),
                // A later copy: said when it is forwarded and no copy of its
                // root was.
                Some(_) | None => self.arrival_log.later(&a, g, now),
            }
        }
        if let Some((origin, id)) = origin {
            self.track(origin, id, &outs);
        }
        self.work.extend(outs);
        self.work(ch)
    }

    /// `g` for `ticket`, to the network wired: whether the network still
    /// waited for it, so that an Accept forwards the block.
    fn give(&mut self, ticket: Ticket, g: Gossip) -> bool {
        match self.ports.net.as_mut() {
            Some(n) => {
                let live = n.verdict_due_ms(ticket).is_some();
                n.verdict(ticket, g);
                live
            }
            None => false,
        }
    }

    /// A copy of `h` from `from` that came `received_ms`, as the arrival
    /// log reads it.
    fn arrival(&self, h: &CopyHeader, from: &Peer, via: Via, received_ms: u64) -> Arrival {
        let at_ms = ms_from(received_ms, self.clock.slot_start(h.slot));
        Arrival { slot: h.slot, root: h.root, key: h.key, from: from.clone(), via, at_ms }
    }

    /// Verdict `g` given now on a copy of `slot`, as the arrival log reads it.
    fn given(&self, g: Gossip, slot: u64, in_time: bool) -> Given {
        Given { verdict: g, at_ms: ms_from(self.time.now_ms(), self.clock.slot_start(slot)), in_time }
    }

    /// The Ignore [`Core::import`] held back for gossip copy `copy` under
    /// `ticket`, which the network waits for until `due_ms`, with its
    /// header, the head and the outs the engine gave for it: when the engine
    /// holds the copy for its slot and that slot begins in time
    /// ([`in_time`]), with a place for it, the copy and its ticket wait for
    /// the slot ([`HeldVerdict`]), and `None` comes back; else the Ignore
    /// goes now, as it always did, and whether the network still waited
    /// for it comes back.
    ///
    /// The places go first to the copies of the slot's proposer's block on
    /// the head: its parent the head, and its field 6 the slot's proposer
    /// by the slot step on the head (`Chain::copy_maker_ahead`). Any other
    /// copy takes a free place only, and gives its place up to such a copy,
    /// the newest first, so copies on parents nobody holds can't keep the
    /// proposer's block from being forwarded at its slot's start.
    fn hold_verdict(
        &mut self,
        ticket: Ticket,
        due_ms: u64,
        copy: BlockCopy,
        header: Option<CopyHeader>,
        head: Option<B32>,
        outs: &[Out],
    ) -> Option<bool> {
        let for_slot = matches!(own_out(outs), Some(Out::Waiting { wait: WaitFor::Slot, .. }));
        let header = header.filter(|h| for_slot && in_time(copy.received_ms, due_ms, self.clock.slot_start(h.slot)));
        let peers = self.held_verdicts.iter().filter(|v| v.copy.from == copy.from).count();
        let Some(h) = header.filter(|_| peers < HELD_VERDICTS_PER_PEER) else {
            return Some(self.give(ticket, Gossip::Ignore));
        };
        let first_place = head == Some(h.parent)
            && self
                .chain
                .copy_maker_ahead(&copy.bytes, self.now.slot)
                .is_some_and(|m| m.rank == 0 && m.proposer == h.key);
        if self.held_verdicts.len() >= HELD_VERDICTS_MAX {
            match self.held_verdicts.iter().rposition(|v| !v.first_place).filter(|_| first_place) {
                Some(i) => {
                    let v = self.held_verdicts.remove(i);
                    let a = self.held_arrival(&v);
                    let live = self.give(v.ticket, Gossip::Ignore);
                    let g = self.given(Gossip::Ignore, v.slot, live);
                    self.arrival_log.outcome(&v.root, Some(v.ticket), What::GaveWay, Some(g), Some(&a), Instant::now());
                }
                None => return Some(self.give(ticket, Gossip::Ignore)),
            }
        }
        let (slot, root, key) = (h.slot, h.root, h.key);
        self.held_verdicts.push(HeldVerdict { ticket, due_ms, slot, root, key, copy, first_place, floor: None });
        None
    }

    /// A held verdict's copy as the arrival log reads it.
    fn held_arrival(&self, v: &HeldVerdict) -> Arrival {
        let at_ms = ms_from(v.copy.received_ms, self.clock.slot_start(v.slot));
        Arrival { slot: v.slot, root: v.root, key: v.key, from: v.copy.from.clone(), via: Via::Gossip, at_ms }
    }

    /// The gossip verdicts that wait for their slot ([`HeldVerdict`]):
    /// Ignore for each whose time is up, its slot not begun (the clock not
    /// trusted, or a pass that ran long); and for each whose slot began, the
    /// copy offered to the engine again with its ticket, once the engine
    /// judged the copies it held for the slot (`Chain::slot_began`). The
    /// engine then holds or judged that root, and its verdict is its rule
    /// for a copy of a root it knows (`Engine::duplicate`): Accept for the
    /// same bytes of a block it holds as valid (in the tree, checked or in
    /// the TDH wait), which forwards the block; Ignore for a copy waiting
    /// for its parent, or a block it holds as invalid; Reject for other
    /// bytes under a root it holds. What the engine only repeats (the
    /// duplicate's drop, a bad copy it refused at the slot's start) is left
    /// out of the work.
    ///
    /// One state differs from a copy that comes in its slot: a copy that
    /// passed its copy check at the slot's start and waits in the pool for
    /// a TDH day or its lists (2.8 step 7's unjudged hold) had Accept at its
    /// check on the normal path; offered again it is a copy the pool holds,
    /// Ignore, so it isn't forwarded. Telling that copy from others the pool
    /// holds needs the engine's own record of the copies that passed, which
    /// no read gives the driver; it is rare (a block that applies a TDH day
    /// this node hasn't worked out, come early), and the block is still
    /// judged and kept here.
    ///
    /// A backup's copy is never forwarded before its slot's boost floor
    /// (8.2: held "unjudged and unforwarded, until the floor"), as
    /// `hold_early` holds one that comes after its slot began: it waits for
    /// the floor when that comes within its verdict time, else its Ignore
    /// goes now; at the floor it is Ignore when a valid block of the slot by
    /// its proposer is held (2.8's drop, with no verdict), else offered. Its
    /// maker is the one its first offer found.
    fn offer_held(&mut self, ch: &mut Choice) -> Result<(), Run> {
        if self.held_verdicts.is_empty() {
            return Ok(());
        }
        let (now_ms, now_slot) = (self.time.now_ms(), self.now.slot);
        let (due, wait): (Vec<HeldVerdict>, Vec<HeldVerdict>) = std::mem::take(&mut self.held_verdicts)
            .into_iter()
            .partition(|v| v.due_ms <= now_ms || (v.slot <= now_slot && v.floor.is_none_or(|(f, _)| f <= now_ms)));
        self.held_verdicts = wait;
        for v in due {
            let a = self.held_arrival(&v);
            if v.due_ms <= now_ms {
                let live = self.give(v.ticket, Gossip::Ignore);
                let g = self.given(Gossip::Ignore, v.slot, live);
                self.arrival_log.outcome(&v.root, Some(v.ticket), What::TimeRanOut, Some(g), Some(&a), Instant::now());
                continue;
            }
            let maker = match v.floor {
                Some((_, m)) => Some(m),
                None => self.chain.copy_maker(&v.copy.bytes, now_slot),
            };
            if let Some(m) = maker.filter(|m| m.rank == 1 && self.clock.backup_rules(m.slot)) {
                let floor = self.clock.slot_start(m.slot).saturating_add(self.clock.values(m.slot).backup_floor_ms());
                if now_ms < floor {
                    if in_time(v.copy.received_ms, v.due_ms, floor) {
                        self.held_verdicts.push(HeldVerdict { floor: Some((floor, m)), ..v });
                    } else {
                        let live = self.give(v.ticket, Gossip::Ignore);
                        let g = self.given(Gossip::Ignore, v.slot, live);
                        let now = Instant::now();
                        self.arrival_log.outcome(&v.root, Some(v.ticket), What::FloorPastTime, Some(g), Some(&a), now);
                    }
                    continue;
                }
                if !self.chain.maker_blocks(m.slot, &m.proposer).is_empty() {
                    let live = self.give(v.ticket, Gossip::Ignore);
                    let g = self.given(Gossip::Ignore, v.slot, live);
                    let now = Instant::now();
                    self.arrival_log.outcome(&v.root, Some(v.ticket), What::DroppedAtFloor, Some(g), Some(&a), now);
                    continue;
                }
            }
            let HeldVerdict { ticket, root, copy, slot, .. } = v;
            let net = &mut self.ports.net;
            let mut given = None;
            let mut verdict = |g: Gossip| {
                if let Some(n) = net.as_mut() {
                    let live = n.verdict_due_ms(ticket).is_some();
                    n.verdict(ticket, g);
                    given = Some((g, live));
                }
            };
            let outs = self.chain.receive(copy, now_slot, &mut verdict)?;
            self.work.extend(outs.into_iter().filter(|o| !repeats(o, &root)));
            self.work(ch)?;
            let g = given.map(|(g, live)| self.given(g, slot, live));
            self.arrival_log.outcome(&root, Some(ticket), What::Unsaid, g, Some(&a), Instant::now());
        }
        Ok(())
    }

    /// The engine let go of a copy of `root` it held to judge later, for
    /// its bound (2.8's buffer): no verdict waits for that copy any more.
    /// Ignore for each copy of `root` waiting for its slot that the engine
    /// no longer holds, by its bytes: a root's copies with other bytes wait
    /// apart, each in its own peer's share, so the engine may let go of a
    /// forged copy and keep the genuine one.
    fn let_go_held(&mut self, root: &B32) {
        let chain = &self.chain;
        let (gone, kept): (Vec<HeldVerdict>, Vec<HeldVerdict>) = std::mem::take(&mut self.held_verdicts)
            .into_iter()
            .partition(|v| v.root == *root && v.floor.is_none() && !chain.holds_copy(&v.root, &v.copy.bytes));
        self.held_verdicts = kept;
        for v in gone {
            let a = self.held_arrival(&v);
            let live = self.give(v.ticket, Gossip::Ignore);
            // Let go for room: kept for no later copy (`NetPort::unkeep`).
            if let Some(n) = self.ports.net.as_mut() {
                n.unkeep(v.ticket);
                self.counts.unkept += 1;
            }
            let g = self.given(Gossip::Ignore, v.slot, live);
            self.arrival_log.outcome(&v.root, Some(v.ticket), What::LetGo, Some(g), Some(&a), Instant::now());
        }
    }

    /// The arrival log's last lines, oldest first (`arrival_log`).
    pub fn arrival_lines(&self) -> Vec<String> {
        self.arrival_log.recent().map(str::to_string).collect()
    }

    /// An import's Outs: the first other than a double proposal or a lists
    /// wish is the copy's own, and gives its outcome now, or once fork
    /// choice has it. A copy waiting for its parent is `UnknownParent` when
    /// the engine asks for the parent (a fetch follows), and `Waiting` when
    /// the parent is on its way already, held by the engine itself.
    fn track(&mut self, origin: Origin, id: ImportId, outs: &[Out]) {
        let own = outs
            .iter()
            .position(|o| !matches!(o, Out::DoubleProposal(_) | Out::WantLists { .. } | Out::ListsRefused { .. }));
        let fetched = own.is_some_and(|i| outs[i + 1..].iter().any(|o| matches!(o, Out::Fetch { .. })));
        // The driver gives the network an executed block's penalty itself
        // (`Out::Invalid`), when a network is wired.
        let charged = matches!(own.map(|i| &outs[i]), Some(Out::Invalid { .. })) && self.ports.net.is_some();
        let (root, imported) = match own.map(|i| &outs[i]) {
            Some(Out::Checked { root, .. }) => {
                self.awaiting.insert(*root, (origin, id));
                return;
            }
            Some(Out::Kept { root }) => (Some(*root), Imported::Added),
            Some(Out::Invalid { root, .. }) => (Some(*root), Imported::Invalid),
            Some(Out::BadCopy { root, .. }) => (*root, Imported::BadCopy),
            Some(Out::Waiting { root, wait: WaitFor::Parent }) if fetched => (Some(*root), Imported::UnknownParent),
            Some(Out::Waiting { root, .. }) => (Some(*root), Imported::Waiting),
            Some(Out::Dropped { root, why }) => (Some(*root), self.dropped(root, *why)),
            Some(
                Out::Fetch { .. }
                | Out::Behind { .. }
                | Out::DoubleProposal(_)
                | Out::WantLists { .. }
                | Out::ListsRefused { .. },
            )
            | None => (None, Imported::Dropped),
        };
        self.outcome(origin, Outcome { id, root, imported, charged });
    }

    fn outcome(&mut self, origin: Origin, o: Outcome) {
        if origin == Origin::Api {
            self.counts.outcomes_unread += 1;
        } else {
            self.outcomes.entry(origin).or_default().push(o);
        }
    }

    /// What a drop is to the port that imported the copy: a duplicate of a
    /// root the store holds invalid is `Invalid`, of any other `AlreadyHeld`.
    fn dropped(&self, root: &B32, why: DropWhy) -> Imported {
        match why {
            DropWhy::Duplicate if matches!(self.chain.store().known(root), Some(Known::Invalid(_))) => {
                Imported::Invalid
            }
            DropWhy::Duplicate => Imported::AlreadyHeld,
            DropWhy::ParentInvalid => Imported::Invalid,
            // Off the walked release chain: refused as fork choice's reason
            // 6 refuses, nothing on it can be added; sync charges the peer
            // that served it, as for that refusal.
            DropWhy::OffRelease => Imported::Refused,
            // A rule version's verdict is this release's: no port charges
            // the sender for it (P61 3.3).
            DropWhy::ParentNotHeld
            | DropWhy::Full
            | DropWhy::Evicted
            | DropWhy::Finalized
            | DropWhy::NotInForce
            | DropWhy::Unjudged => Imported::Dropped,
        }
    }

    /// A checked import's outcome, once the engine kept it or let it go.
    fn settled(&mut self, root: &B32, imported: Imported) {
        if let Some((origin, id)) = self.awaiting.remove(root) {
            self.outcome(origin, Outcome { id, root: Some(*root), imported, charged: false });
        }
    }

    /// Works through the Outs queued, and those they give, in order.
    fn work(&mut self, ch: &mut Choice) -> Result<(), Run> {
        while let Some(out) = self.work.pop_front() {
            match out {
                Out::Checked { root, block } => {
                    self.arrival_log.engine_said(&root, What::Valid);
                    self.counts.checked += 1;
                    self.inbound.last_block_ms = self.inbound.last_block_ms.max(self.time.now_ms());
                    let o = ch.block(*block, self.chain.store_mut())?;
                    // A block fork choice neither added nor refused had no
                    // move there: the engine lets it go, and the illegal
                    // move is counted.
                    if !o.keep.contains(&root) && !o.discard.iter().any(|(r, _)| *r == root) {
                        let outs = self.chain.discard(&root);
                        self.settled(&root, Imported::Dropped);
                        self.work.extend(outs);
                    }
                    self.follow(ch, o)?;
                }
                Out::Invalid { root, from, why } => {
                    self.arrival_log.engine_said(&root, What::Invalid(why.clone()));
                    self.counts.invalid += 1;
                    match self.ports.net.as_mut() {
                        Some(n) => n.penalize(&from, &why),
                        None => self.counts.lost_penalties += 1,
                    }
                    self.refuse(Some(root), Refused::Invalid { why, from });
                }
                Out::Kept { root } => {
                    self.counts.kept += 1;
                    self.arrived(&root);
                    if let Some(i) = self.ports.index.as_mut() {
                        i.kept(&self.chain, &root);
                    }
                    self.settled(&root, Imported::Added);
                }
                Out::BadCopy { root, from } => {
                    if let Some(r) = root {
                        self.arrival_log.engine_said(&r, What::BadCopy);
                    }
                    self.counts.bad_copies += 1;
                    self.refuse(root, Refused::BadCopy { from });
                }
                Out::Waiting { root, wait } => {
                    self.counts.waited += 1;
                    // The hold for its slot is the copy's own; what comes
                    // at the slot's start is what the log says.
                    if wait != WaitFor::Slot {
                        self.arrival_log.engine_said(&root, what_of_wait(wait));
                    }
                }
                Out::Dropped { root, why } => {
                    self.counts.dropped += 1;
                    if why == DropWhy::Evicted {
                        self.let_go_held(&root);
                    } else if why != DropWhy::Duplicate {
                        self.arrival_log.engine_said(&root, What::Dropped(why));
                    }
                    let imported = self.dropped(&root, why);
                    self.settled(&root, imported);
                    if !matches!(why, DropWhy::Duplicate | DropWhy::Finalized) {
                        self.refuse(Some(root), Refused::Dropped(why));
                    }
                }
                Out::DoubleProposal(d) => {
                    self.counts.double_proposals += 1;
                    if self.ports.txs.is_some() {
                        self.doubles.push(*d);
                    } else {
                        self.counts.unpooled_doubles += 1;
                    }
                }
                Out::Fetch { root, from } => match self.ports.sync.as_mut() {
                    Some(s) => {
                        self.counts.fetches += 1;
                        s.want(root, from);
                    }
                    None => self.counts.unfetched += 1,
                },
                Out::Behind { from } => {
                    if let Some(s) = self.ports.sync.as_mut() {
                        self.counts.behind += 1;
                        s.behind(from);
                    }
                }
                Out::ListsRefused { day, key } => {
                    self.counts.lists_dropped += 1;
                    self.last_lists_dropped = Some((day, key));
                }
                Out::WantLists { day, apply, apply_slot } => match self.ports.sync.as_mut() {
                    Some(s) => {
                        self.wanted_lists.insert((day, self.chain.lists_key(&apply)), *apply);
                        s.want_lists(day, *apply, apply_slot);
                    }
                    None => self.counts.unfetched_lists += 1,
                },
            }
        }
        Ok(())
    }

    /// Keeps a kept block's arrival for the snapshot's arrivals: how it came
    /// (a sync's or the duties' import is awaited; gossip isn't), and when,
    /// against its slot's start.
    fn arrived(&mut self, root: &B32) {
        use super::snapshot::{Arrival, Via, ARRIVALS_KEPT};
        let Some((slot, height, proposer, at)) = self.chain.arrival(root) else { return };
        let via = match self.awaiting.get(root) {
            Some((Origin::Sync, _)) => Via::Sync,
            Some((Origin::Duties, _)) => Via::Own,
            _ => Via::Gossip,
        };
        let start = crate::sm::forkchoice::SlotClock::slot_start(&self.clock, slot);
        let after_ms = i64::try_from(at).unwrap_or(i64::MAX).saturating_sub(i64::try_from(start).unwrap_or(i64::MAX));
        self.kept_seq += 1;
        if self.arrivals.len() == ARRIVALS_KEPT {
            self.arrivals.pop_front();
        }
        self.arrivals.push_back(Arrival { seq: self.kept_seq, slot, height, proposer, after_ms, via });
    }

    /// Keeps a refused block for the snapshot's [`Snapshot::refusals`].
    fn refuse(&mut self, root: Option<B32>, why: Refused) {
        self.refused += 1;
        if self.refusals.len() == REFUSALS_KEPT {
            self.refusals.pop_front();
        }
        self.refusals.push_back(Refusal { seq: self.refused, root, why });
    }

    /// Orders, then the Outs they gave.
    fn settle(&mut self, ch: &mut Choice, o: Orders) -> Result<(), Run> {
        self.follow(ch, o)?;
        self.work(ch)
    }

    /// Carries out fork choice's and the holding's orders: keep, discard,
    /// finalize, then the head, whose move the holding learns. The Outs of
    /// keep join the work queue.
    fn follow(&mut self, ch: &mut Choice, o: Orders) -> Result<(), Run> {
        let Orders {
            keep,
            discard,
            finalize,
            weights,
            head,
            alerts,
            votes,
            statuses: _,
            refetch,
            rechecks,
            pruned: _,
            waits_dropped,
            illegal,
        } = o;
        self.counts.votes_applied += votes.iter().filter(|v| **v == VoteOutcome::Applied).count() as u64;
        self.counts.votes_waits_dropped += waits_dropped;
        self.counts.illegal += illegal.len() as u64;
        self.last_illegal = illegal.last().copied().or(self.last_illegal);
        for a in alerts {
            if self.alerts.len() == ALERTS_KEPT {
                self.alerts.pop_front();
            }
            self.alerts.push_back(a);
        }
        for root in keep {
            let outs = self.chain.keep(&root, self.now.slot)?;
            self.work.extend(outs);
        }
        for (root, _) in discard {
            let outs = self.chain.discard(&root);
            self.settled(&root, Imported::Refused);
            self.work.extend(outs);
            self.counts.refused += 1;
        }
        if let Some(to) = finalize {
            // Held from step 0 to the end of step 1 (`run_held`).
            if self.holding {
                self.held = true;
            } else {
                self.finalize(&to.root)?;
            }
        }
        for cp in weights {
            if !self.wanted.contains(&cp) {
                self.wanted.push(cp);
            }
        }
        for (pair, roots) in refetch {
            match self.ports.net.as_mut() {
                Some(n) => n.refetch(pair, roots),
                None => self.counts.unfetched_bundles += 1,
            }
        }
        self.rechecks.extend(rechecks);
        if let Some(root) = head {
            let moved = self.chain.set_head(&root)?;
            let o = ch.head_moved(root, moved, self.chain.store_mut())?;
            self.follow(ch, o)?;
        }
        Ok(())
    }

    /// The engine's finalize to the checkpoint block `root`, with the
    /// index's calls around it: the index sees the blocks to be finalized
    /// while the tree holds them (a block kept in this step has its Kept
    /// still queued in `work`). Timed with the index's calls, for the
    /// duties' times.
    fn finalize(&mut self, root: &B32) -> Result<(), Run> {
        let t = Instant::now();
        if let Some(i) = self.ports.index.as_mut() {
            i.finalizing(&self.chain, root);
        }
        let f = self.chain.finalize(root)?;
        if let Some(i) = self.ports.index.as_mut() {
            i.finalized(&self.chain, &f);
        }
        self.times.finalize += t.elapsed();
        self.times.finalized += self.chain.committed(&f) as u64;
        Ok(())
    }

    /// Ends the hold: from here on a finalize order runs at once, and the
    /// one held since the pass's start, if any, runs now, to fork choice's
    /// finalized checkpoint now.
    ///
    /// **The finalize held** (the module doc): a finalize order fork
    /// choice gives from the pass's start to the end of step 1 (the tick's
    /// pull-up at an epoch's first slot, a block judged in `slot_began` or
    /// `tdh_ready`, a roster given, a vote due, the duties' own blocks) is
    /// held, and the engine's finalize runs here, right after step 1.
    /// Unless a block waits for a TDH day's lists on the head as step 1
    /// starts (`Chain::lists_wait`): then this runs before the duties, as
    /// before rc.29, and the duties read the wait the finalize leaves (item
    /// 2). One ordered after step 1, or at the start (`start`), runs at
    /// once.
    ///
    /// Why it is safe:
    ///
    /// - (i) Fork choice decides exactly as before: its tick, pull-up,
    ///   prune, head and `Saved` write are unchanged and made at once, and
    ///   the head moves apply at once. A block of the epoch's last slot that
    ///   came before the pass is in fork choice before the pull-up, as
    ///   before.
    /// - (ii) What steps 0 and 1 read of what the finalize changes (the
    ///   tree's base, the blocks fork choice pruned but the tree still
    ///   holds, the store's finalized block and state, the kept steps and
    ///   proposals, the copies `let_go_finalized` lets go, the days
    ///   sealed, the roster and TDH lists, the daily path's old days and
    ///   membership) decides the same with the engine one finalization
    ///   behind, but in these cases. Each needs a block on a branch this
    ///   same finalization prunes or passes, or a walked release, and each
    ///   is bounded as it says:
    ///   1. A copy the engine held for its slot or a TDH day whose parent
    ///      this finalization prunes, or puts at or below the finalized
    ///      block, is judged in `slot_began` or `tdh_ready` (executed, its
    ///      state built from the old base) where it would have been dropped
    ///      (`ParentNotHeld`, `Finalized`). Fork choice refuses it and the
    ///      engine lets it go. Bound: one such execution before the duties
    ///      a copy; an invalid one as in item 10.
    ///   2. `Chain::lists_wait` (rule version 5) counts a copy waiting for a
    ///      day's lists on a block this finalization puts below the
    ///      finalized one, which `let_go_finalized` lets go: it would stop
    ///      the proposer, the voter and the attester's signing. Bound: none
    ///      left, the guard: while a wait shows as step 1 starts, the held
    ///      finalize runs first, and the duties read the wait it leaves.
    ///   3. The backup duty's `maker_blocks` (8.2) holds a valid block of
    ///      its slot by the slot's proposer on a branch this finalization
    ///      prunes: the backup stays silent. Bound: a finalize ordered in
    ///      step 0 of the backup's decision pass, at or past
    ///      `backupDelayMs`, from `tdh_ready`, or from the tick in the case
    ///      of item 12; one backup block not made, where fork choice would
    ///      have refused the proposer's anyway.
    ///   4. The voter's `waits_maker`: a proposer's copy waiting for its
    ///      TDH day on such a branch makes the voter wait to the slot's end
    ///      past its deadline, under a backup's head. Bound: as item 3's
    ///      case, at the vote deadline; one late vote.
    ///   5. `Engine::off_release` in a run under a walked release: in the
    ///      pass whose finalization passes the release's slot, a copy or the
    ///      own block off the release chain is dropped (`OffRelease`) one
    ///      pass longer. Bound: that one pass, on a store behind a release.
    ///   6. The daily path's old days (`give_old_days`) and the days
    ///      applied on the head's chain (`applied_on`): while finality
    ///      passes a walked release's old-day blocks, read one pass later.
    ///      Bound: one pass, while finality crosses old-day blocks.
    ///   7. `Chain::weights` gives a roster for a checkpoint whose block
    ///      this finalization prunes or passes, where it gave none: fork
    ///      choice takes a roster only for its justified checkpoint, which
    ///      is on the finalized chain. Bound: nothing changes there.
    ///   8. A head move (`set_head`) runs on the old base, so
    ///      `Tree::head_proven` walks the head's chain down to it: the vote
    ///      pairs the FAULTS of the blocks this finalization commits prove
    ///      go to the holding again, which lets go of their records
    ///      (`hold::Event::Head`) and writes holding.bin when that changes
    ///      it. Earlier head moves over those blocks proved the same pairs.
    ///      Bound: a record re-added since let go, and a holding.bin write;
    ///      fork choice's marks don't change.
    ///   9. The backup's witness (8.2, `Proposer::votes_elsewhere`) counts
    ///      a vote head on a branch this finalization prunes as held
    ///      (`Engine::holds`), so it doesn't wait for it: the backup makes
    ///      its block rather than asking peers for that head and waiting.
    ///      Bound: as item 3's case; the block made up to
    ///      `BACKUP_WITNESS_MS` sooner, no fetch of a block fork choice
    ///      would refuse.
    ///   10. Item 1's copy, found invalid by its run: `mark` writes its
    ///       `InvalidRecord` while its day isn't sealed (its slot can be at
    ///       or below fork choice's new finalized slot), which 8.7's stop
    ///       counts (`driver::stop`), and its sender is charged, as for an
    ///       invalid block on any branch. Fork choice's refusal raises
    ///       `AnotherChainFinalized` only when the block's own finalized
    ///       checkpoint is at or past fork choice's and another one: a real
    ///       conflicting finality, never a stale fork's block. Bound: a
    ///       verdict the block's own fault earns.
    ///   11. The node's turn log (`chain_engine::turns`, which runs in the
    ///       duties) reads the tree's base to judge a turn an epoch after
    ///       its slot: in this pass a turn whose slot this finalization passes
    ///       reads Made or NotTaken (the block at the slot on the head's
    ///       chain above the old base) where it would read BuiltFinal (final
    ///       before it was checked), which moves `own_turns` and the
    ///       CHAIN_TURNS_MISSED count. Bound: the turns judged in this pass;
    ///       log and alert only.
    ///   12. Item 3's case at an epoch's start: the tick pulls up at the
    ///       node's first pass of the epoch, at its first slot (no backup)
    ///       unless a long pass or a stall carries it into the next slot,
    ///       which has one. Bound: a first pass of the epoch at or past that
    ///       slot's `backupDelayMs`.
    ///
    ///   Everything else reads the head or fork choice, which are as
    ///   before: the planner's draw, the proposer's step and build on the
    ///   head (and its floor, fork choice's finalized block), the pool's
    ///   pick, the voter's head and blocks (fork choice's), the joiner and
    ///   the attester on the head's state, the votes due (fork choice
    ///   alone), and the duties' own blocks, built on the head. Some cost
    ///   more: a state built from the old base, kept steps not yet let go.
    /// - (iii) A crash after the duties and before the held finalize
    ///   leaves fork choice's `Saved` ahead of the store's finalized block,
    ///   as a crash inside a finalize does: the restart's open replays the
    ///   held blocks, fork choice restores its finalized checkpoint, and
    ///   the start's catch-up finalizes the engine to it (`start`).
    /// - (iv) A block on a branch fork choice pruned at the tick, judged
    ///   before the held finalize, is refused by fork choice and discarded,
    ///   and the held finalize still runs.
    fn run_held(&mut self, ch: &Choice) -> Result<(), Run> {
        self.holding = false;
        if !std::mem::take(&mut self.held) {
            return Ok(());
        }
        let fin = ch.fc().finalized().root;
        self.finalize(&if fin == [0; 32] { self.anchor } else { fin })
    }

    /// Gives fork choice each roster it waits for that the engine has,
    /// each at most once a pass: a roster fork choice doesn't take leaves
    /// it waiting, and the next pass tries again.
    fn answer_weights(&mut self, ch: &mut Choice) -> Result<(), Run> {
        let mut tried = Vec::new();
        while let Some(i) = self.wanted.iter().position(|cp| !tried.contains(cp)) {
            let cp = self.wanted.remove(i);
            tried.push(cp);
            match self.chain.weights(cp)? {
                Some(roster) => {
                    let o = ch.weights(cp, roster, self.chain.store_mut())?;
                    self.settle(ch, o)?;
                }
                None => self.wanted.push(cp),
            }
        }
        Ok(())
    }

    fn snapshot(&self, ch: Option<&Choice>, run: Run) -> Snapshot {
        fn queue<T>(i: &Inbox<T>) -> Queue {
            Queue { queued: i.len(), dropped: i.dropped(), open: i.is_open() }
        }
        let ib = &self.inboxes;
        let fc = ch.map(|c| c.fc());
        let tdh_waiting = self.chain.tdh_waiting();
        Snapshot {
            run,
            passes: self.passes,
            now: self.now,
            head: fc.map(|s| s.head()),
            justified: fc.map(|s| s.justified()),
            finalized: fc.map(|s| s.finalized()),
            equivocators: fc.map_or(0, |s| s.equivocators().count()),
            held_bundles: ch.map_or(0, |c| c.hold().bundles()),
            waiting_votes: ch.map_or(0, |c| c.waiting()),
            rechecks: self.rechecks.len(),
            counts: self.counts,
            queues: Queues {
                blocks: queue(&ib.blocks),
                votes: queue(&ib.votes),
                sync: queue(&ib.sync),
                txs: queue(&ib.txs),
                api: Queue { queued: ib.api.len() + self.api_left.len(), ..queue(&ib.api) },
            },
            alerts: self.alerts.iter().copied().collect(),
            follows: self.follows.clone(),
            signer_floor: self.inboxes.is_floor_loaded(),
            last_illegal: self.last_illegal,
            last_lists_dropped: self.last_lists_dropped,
            tdh_held: super::snapshot::holding(&tdh_waiting),
            tdh_waiting,
            tdh_compared: self.chain.tdh_compared(),
            refusals: self.refusals.iter().cloned().collect(),
            arrivals: self.arrivals.iter().copied().collect(),
            wired: Wired {
                duties: self.ports.duties.is_some(),
                votes: self.ports.votes.is_some(),
                sync: self.ports.sync.is_some(),
                net: self.ports.net.is_some(),
                txs: self.ports.txs.is_some(),
                index: self.ports.index.is_some(),
                read: self.ports.read.is_some(),
            },
        }
    }
}

impl<C: Chain + 'static> Pass for Core<C> {
    fn pass(&mut self) -> Passed {
        self.passes += 1;
        self.now.ms = self.time.now_ms();
        self.now.may_sign = self.time.may_sign();
        self.times = PassTimes::default();
        // The start's finalize runs at once; `steps` holds one from step 0
        // to the end of step 1.
        (self.holding, self.held) = (false, false);
        let mut ch = match self.choice.take() {
            Some(ch) => ch,
            None if !self.now.may_sign => return Passed { snapshot: self.snapshot(None, Run::Starting), again: false },
            None => match self.start() {
                Ok(ch) => ch,
                Err(run) => return Passed { snapshot: self.snapshot(None, run), again: false },
            },
        };
        let (run, again) = match self.steps(&mut ch) {
            Ok(again) => (Run::Running, again),
            Err(run) => (run, false),
        };
        self.yielded = again;
        // 7. What the API reads, with the uptime log's interval.
        if !run.ended() {
            if let Some(i) = self.ports.index.as_mut() {
                i.ran(self.ran_to.unwrap_or(self.now.ms), self.now.ms);
            }
            self.ran_to = Some(self.now.ms);
            if let Some(r) = self.ports.read.as_mut() {
                r.publish(&self.chain, &ch, self.now);
            }
        }
        let snapshot = self.snapshot(Some(&ch), run);
        self.choice = Some(ch);
        Passed { snapshot, again }
    }

    fn end(&mut self) {
        self.inboxes.close();
        // As the inbox lets its commands go, so their callers hear.
        self.api_left.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    fn root(fork: u8, i: usize) -> B32 {
        let mut r = [0u8; 32];
        r[0] = fork;
        r[1..9].copy_from_slice(&(i as u64).to_be_bytes());
        r
    }

    /// The move as the driver found it in rc.16, by comparing every block
    /// of one chain with every block of the other.
    fn by_pairs(parents: &BTreeMap<B32, B32>, from: Option<B32>, to: B32) -> (Vec<B32>, Vec<B32>) {
        let chain_of = |mut r: B32| {
            let mut out = vec![r];
            while let Some(p) = parents.get(&r).copied().filter(|p| parents.contains_key(p)) {
                out.push(p);
                r = p;
            }
            out.reverse();
            out
        };
        let new = chain_of(to);
        let old = from.filter(|r| parents.contains_key(r)).map(chain_of).unwrap_or_default();
        let left = old.iter().filter(|r| !new.contains(r)).copied().collect();
        let joined = new.iter().filter(|r| !old.contains(r)).copied().collect();
        (left, joined)
    }

    /// A trunk of `n / 2` blocks above a parent outside the tree (the
    /// finalized block, say), and two forks of `n / 2` on its top: each
    /// fork's head heads a chain of `n` blocks.
    fn two_forks(n: usize) -> BTreeMap<B32, B32> {
        let half = n / 2;
        let mut parents = BTreeMap::new();
        for i in 0..half {
            parents.insert(root(0, i), if i == 0 { root(9, 0) } else { root(0, i - 1) });
        }
        for f in [1, 2] {
            for i in 0..half {
                parents.insert(root(f, i), if i == 0 { root(0, half - 1) } else { root(f, i - 1) });
            }
        }
        parents
    }

    /// The move is what it was in rc.16, for every pair of blocks of a tree
    /// with a fork off a fork and a second root, and from no head or a
    /// pruned one.
    #[test]
    fn a_head_move_is_the_blocks_each_chain_has_alone() {
        let mut parents = two_forks(12);
        parents.insert(root(3, 0), root(1, 2));
        parents.insert(root(3, 1), root(3, 0));
        parents.insert(root(4, 0), root(8, 0));
        let blocks: Vec<B32> = parents.keys().copied().collect();
        let froms = blocks.iter().copied().map(Some).chain([None, Some(root(7, 7))]);
        for from in froms {
            for &to in &blocks {
                assert_eq!(moved(&parents, from, to), by_pairs(&parents, from, to), "{from:?} to {to:?}");
            }
        }
        let (left, joined) = moved(&parents, Some(root(3, 1)), root(2, 5));
        assert_eq!(left, [root(1, 0), root(1, 1), root(1, 2), root(3, 0), root(3, 1)]);
        assert_eq!(joined, (0..6).map(|i| root(2, i)).collect::<Vec<_>>());
    }

    /// A head move across an unfinalized chain takes time about linear in
    /// its length (a map lookup a block): from one fork's head to the
    /// other's, at 5,000 blocks a chain and at 80,000. Sixteen times the
    /// blocks take less than 64 times as long, the best of 5 runs each,
    /// taken in turn (21 times in a debug build on Windows: 4.6 ms and
    /// 97 ms); by pairs they take about 256 times as long. (Must-fail:
    /// [`by_pairs`] in its place.)
    #[test]
    fn a_head_move_is_linear_in_the_chains_length() {
        let (small, large) = (5_000, 80_000);
        let trees = [two_forks(small), two_forks(large)];
        let mut best = [Duration::MAX; 2];
        for _ in 0..5 {
            for (k, n) in [small, large].into_iter().enumerate() {
                let t = Instant::now();
                let (left, joined) = moved(&trees[k], Some(root(1, n / 2 - 1)), root(2, n / 2 - 1));
                best[k] = best[k].min(t.elapsed());
                assert_eq!((left.len(), joined.len()), (n / 2, n / 2));
            }
        }
        eprintln!("a head move: {:?} at {small} blocks, {:?} at {large}", best[0], best[1]);
        assert!(best[1] < best[0] * 64, "{:?} at {small} blocks, {:?} at {large}", best[0], best[1]);
    }
}
