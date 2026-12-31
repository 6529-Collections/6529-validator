//! The proposer duty (P61 2.4 to 2.8, 8.2; ENGINE.md 5): a block at each
//! slot whose proposer is one of this node's keys, built on the head,
//! signed once and imported like any other.
//!
//! Once a slot, from its start, when the clock is trusted and the node
//! follows the chain (`Cx::following`):
//! 1. **Whose slot.** The epoch's plan (`Shared::plans`), when the planner
//!    has drawn it, names this node's own slots; a slot it doesn't name
//!    ends here. Then the slot step on the head (`frame::slot_step`) names
//!    the slot's proposer, the roster fixes of the step among what it
//!    reads, which is what the block's NOT_PROPOSER check (0x2C0B) reads:
//!    the block is built only for a key that step names, plan or not. With
//!    no plan held (the planner holds none once the head is two epochs
//!    behind the clock), the step alone decides: the head's state advanced
//!    to the slot, across day boundaries and the roster fixes in them, so
//!    the chain keeps moving. A head at or past the slot builds nothing.
//! 2. **The reveal** (header field 7) comes from the key's signer first:
//!    it is inside the block root.
//! 3. **The contents,** 2.4's filling: the consensus items first, up to the
//!    reserve, then transactions.
//!    - SYSTEM: this node's own TDH day, the next to apply, once the
//!      daily path has it and the block's time is past its
//!      `tdhApplyFromMs` (5.3, 2.8 step 7). From rule version 5
//!      (`tdh_v5`): the round's attestations from the pool
//!      (`super::attest`), then the next day's apply once its root passes
//!      the bar after them; a TDH part that fails is left out, noted
//!      (`Note::TdhLeftOut`), and the block built without it. AUTH goes
//!      only in a block that carries no apply.
//!    - VOTES: the vote shell's held parts, merged (`votes::merge`) on the
//!      block's own VOTES view (`frame::with_votes_view`) within the
//!      reserve.
//!    - AUTH, FAULTS and TXS: the pool's pick (`Cx::pick`) within the
//!      rest of the reserve and the block. Each FAULTS item is tried again
//!      on the block's state after its VOTES and AUTH
//!      (`frame::with_faults_view`): within FAULTS' cap, counted here,
//!      then `try_item`; an item that doesn't fit or is refused is left
//!      out, and the next tried.
//! 4. **The build** (`propose::assemble`) on a clone of the step. An item
//!    the block's own run refuses is left out and the block built again,
//!    at most `REPAIRS` times; then the block with its BlockContext alone.
//!    Each picked item the block refuses, and each FAULTS item `try_item`
//!    refuses, goes back to the pool (`Cx::refused`), which holds it back
//!    from picks at this slot.
//! 5. **The signature** over the block root, from the key's signer, which
//!    writes its record first: a second block for the slot is refused by
//!    the record itself. Then the block goes to import (`Cx::import`), to
//!    the network (`Publish`), and to the voter through `Shared::proposed`.
//!
//! **Ahead, and on time.** `LEAD_MS` before a slot of its own, on the head
//! as it then is, the duty computes the slot's step, the slow part of a
//! block (8.1's roster fix and 7.5's settle start run in it), and again if
//! the head moves before the slot. At the slot's start it builds on that
//! step when the head is still its parent, else on a step computed then.
//! The block is sent by the slot's `blockSendMs` or not at all: a pass
//! that starts past it, or a build that ends past it (`with_clock`), skips
//! the slot and signs nothing. Late is worse than empty, and a smaller
//! block would not be sooner, since the step is the slow part; a block the
//! voters see after their deadline takes no votes.
//!
//! What it did each slot goes to its notes; a block made, and one too late,
//! carry the turn's times ([`Timing`]): where the pass's time went before
//! the duties, the step's, the build's, and the check's and the send's
//! offsets into the slot.
//!
//! **The backup duty** (8.2 from rule version 4). At a slot one of this
//! node's keys is the backup of (the plan's `own_backups`, or with no plan
//! the slot step's), but an epoch's first slot, which has none:
//! - From the slot's start, while the head's chain holds no block at the
//!   slot, the duty computes the slot's step on the head, again when the
//!   head moves.
//! - At `backupDelayMs` into the slot, once a pass has judged the blocks
//!   inbox at or after that time (duties run before blocks), it decides
//!   ([`backup_call`]). It stays silent, with a note, when the head's chain
//!   holds a block at the slot; when the node holds a valid block of the
//!   slot by its proposer, on any branch (a copy with no verdict, waiting
//!   for a TDH day, its parent or its copy check, counts for nothing:
//!   the reference); when no valid block and no
//!   checked vote piece came in the last two slot lengths; when it hasn't
//!   followed the chain since before the slot began; at or past
//!   `voteDeadlineMs`; or when the step names another key.
//! - The witness: while checked vote pieces for the slot naming one head
//!   this node doesn't hold carry a third of `W_s` or more, it asks peers
//!   for that block and waits, until `BACKUP_WITNESS_MS` past
//!   `backupDelayMs`; then it makes its block unless it holds a valid
//!   block of the slot by its proposer, read as the
//!   silence above reads it.
//! - Else it builds on the step with the backup's key in field 6
//!   (`propose::assemble_as`), signs through the same per-slot record as
//!   any block, and sends by `voteDeadlineMs`, or not at all.
//! - A feed that says `backup_duty` false turns it off
//!   ([`Proposer::with_backup_switch`]): no rule changes, it makes no
//!   backup blocks.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chain_block::codec::Block;
use chain_block::frame::{
    slot_step, with_faults_view, with_step_view, with_votes_view, Inputs, Invalid, Parent, StepAhead,
};
use chain_block::propose::{assemble_as, fixed_bytes, section_bytes, Contents, SECTION_HEAD};
use chain_block::votes::{self, SigSum};
use chain_exec::attest::{self, AgreeRules, TdhAttest};
use chain_exec::consensus::faults::{try_item, FaultsBlock};
use chain_exec::consensus::{committees, Bls, Counted};
use chain_exec::daily::TDH_DAILY_APPLY;
use chain_exec::eth::head::EthHeadAttest;
use chain_exec::typed::{self, Meta};
use chain_state::keys;
use chain_tx::codes::Reject;
use chain_tx::consensus::{decode_fault_item, CommitteeAggregate};
use chain_tx::hash::{keccak256, B32};
use chain_tx::rules::{Rules, DAY_MS, SECTION_AUTH, SECTION_FAULTS, SECTION_TXS};
use chain_tx::schedule::Schedule;
use chain_tx::sig::Native;

use super::chain::BlockCopy;
use super::clock::Time;
use super::duties::{Duty, Shared};
use super::inbox::Peer;
use super::join::Reads;
use super::ports::{Cx, Follow, PassTimes};
use crate::engine::daily::{Daily, OwnDay};
use crate::engine::import::ordered;
use crate::engine::Engine;
use crate::shell::{Cap, Room};
use crate::sm::mempool::Budget;
use crate::store::Store;

mod storage;
pub use storage::{StoreInbox, StoreRefusal, StoreRequest, StoreTicket};

/// The builds after the first, each without the item the last refused.
pub const REPAIRS: usize = 3;

/// The notes kept, the oldest dropped first.
pub const NOTES: usize = 256;

/// How long before a slot's start its step is computed, by default: the
/// slow part of a block (8.1's roster fix, 7.5's settle start, up to about
/// 0.4 s each at the bound) runs before the slot, so the build at its
/// start is the block's own sections.
pub const LEAD_MS: u64 = 2_000;

/// The wall-clock time a build gives its VOTES work, from its start: past
/// it, at a fill step's start, a merge checks nothing new and keeps what
/// passed (`votes::Work::with_time_up`).
///
/// The merge's own bounds are counts, priced from this server's release
/// timings: about 100 ms of checks (`CHECK_BUDGET_NS`), 77 ms of sums
/// (`MAX_SUMMANDS`), 70 ms of fill steps, and the grouping of the pool once
/// a build (`votes::Pool`), 91 to 95 ms at the vote port's bound of 27,600
/// messages. That is about 340 ms at the worst here, and a loaded or slower
/// machine takes longer: one check ran 1.44 times its estimate on this
/// server under other builds. The clock bounds it on any machine: a fill
/// step starts only before 200 ms, so the work ends within that step, one
/// sum and one check, at most about 21 ms and 37 ms here, and the second
/// merge, for the room transactions leave, runs only before it too. The
/// clock starts before the grouping, which, like a merge's first read of
/// the pool (about 13 to 16 ms here at the port's bound), runs whatever the
/// time. So the work ends by about 260 ms here, and the slot's
/// `blockSendMs` of 500 keeps the rest for the block's runs, root and
/// signature. On a machine k times slower, only that last step, the read
/// and a grouping past the time grow k times; a grouping that alone takes
/// the time leaves the block without votes, never late. An honest pool,
/// hundreds of pieces, takes a few ms to group and well under the time to
/// merge.
pub const VOTES_MS: u64 = 200;

/// The vote pieces the node holds: the vote shell's running sums' parts
/// (`votes::running`), every message's, read when a block is built.
pub trait HeldPieces: Send + Sync {
    fn pieces(&self) -> Vec<CommitteeAggregate>;
}

/// Where an own block goes besides import: the network's block topic.
pub trait Publish: Send {
    fn publish(&mut self, bytes: &[u8]);
}

/// How a turn's slot step came to its build.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepTime {
    /// Computed ahead, on the head the build found (`LEAD_MS`).
    Ahead,
    /// Computed in the turn, in this time.
    Now(Duration),
}

/// A turn's times, on its notes [`Note::Late`] and [`Note::Proposed`], for
/// the turn's log line: where the pass's time went before the duties
/// ([`PassTimes`]), and the proposer's own.
///
/// Durations are real time, measured with `Instant`. Offsets into the slot
/// are the slot's own ms, protocol time, from the clock the driver reads:
/// that equals real time on the main chain, and runs faster than it on a
/// devnet whose clock is sped up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Timing {
    /// The slot's `blockSendMs`.
    pub send_ms: u64,
    /// When the pass began, ms into the slot.
    pub began_ms: u64,
    /// The pass's work before the duties, the planner's among it.
    pub pass: PassTimes,
    /// The slot step; `None` for a turn checked at the pass's start, before
    /// it.
    pub step: Option<StepTime>,
    /// The build: the block's contents and its assembly. `None` for a turn
    /// checked at the pass's start.
    pub build: Option<Duration>,
    /// When the check after the build ran, ms into the slot. `None` for a
    /// turn checked at the pass's start.
    pub checked_ms: Option<u64>,
    /// When the block, signed, went to the network, ms into the slot: a
    /// block made only.
    pub sent_ms: Option<u64>,
}

/// What the proposer did at a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// Its block, imported and published, with its contents' counts, and
    /// the build's counted signature checks (VOTES' check 7, the reveal):
    /// those made, and those answered again from the build's verdicts
    /// (`Verdicts`); and the turn's times, with when it was sent.
    Proposed {
        slot: u64,
        root: B32,
        votes: usize,
        auth: usize,
        faults: usize,
        txs: usize,
        repairs: usize,
        bls_checks: usize,
        bls_checks_kept: usize,
        times: Box<Timing>,
    },
    /// A build left out an item the block's run refused.
    LeftOut { slot: u64, why: Invalid },
    /// The slot's proposer is not one of this node's keys.
    NotOurs { slot: u64 },
    /// The head is at or past the slot.
    HeadPast { slot: u64 },
    /// The key's signer refused the reveal or the proposal.
    SignRefused { slot: u64, why: String },
    /// Past the slot's `blockSendMs`, at the pass's start or after the
    /// build: no block, nothing signed. With the turn's times: one checked
    /// at the pass's start has no step, build or check after it.
    Late { slot: u64, times: Box<Timing> },
    /// The next slot's step, computed ahead on the head.
    Ahead { slot: u64 },
    /// No block: execution's error, or a block its own run refused bare.
    Failed { slot: u64, why: String },
    /// No block: the head, at `parent_slot`, is below the finalized
    /// checkpoint's block, at `final_slot`, and no peer can keep a block on
    /// it (8.4). Noted once a finalized checkpoint.
    BelowFinal { slot: u64, parent_slot: u64, final_slot: u64 },
    /// The day's TDH item is past SYSTEM's cap (`bytes` against `cap`),
    /// so no block of this rule version can carry it: this node doesn't
    /// propose that day's TDH.
    SystemPastCap { slot: u64, bytes: u64, cap: u64 },
    /// Rule version 5's TDH part, or a piece of it, left out of the
    /// block, and why: the block is built without it.
    TdhLeftOut { slot: u64, why: String },
    /// The backup duty at a slot whose backup is this node's key `key`
    /// (8.2 from rule version 4): what it did. Never a proposer's turn.
    Backup { slot: u64, key: B32, did: BackupDid },
}

impl Note {
    /// The turn's times, on a note that has them: a block made, or too
    /// late.
    pub fn times(&self) -> Option<&Timing> {
        match self {
            Note::Proposed { times, .. } | Note::Late { times, .. } => Some(times),
            _ => None,
        }
    }
}

/// What the backup duty did at its slot (8.2), one note a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackupDid {
    /// Its block, signed, imported and published.
    Made { root: B32 },
    /// No block needed: the head's chain holds the slot's block `block`,
    /// which came `after_ms` after the slot's start as fork choice holds
    /// it.
    NotNeeded { block: B32, after_ms: Option<u64> },
    /// No block, and why ([`BackupCall`]).
    Skipped(BackupSkip),
    /// No block: the key's signer refused the reveal or the proposal.
    Refused(String),
    /// No block: the build failed.
    Failed(String),
}

/// Why the backup duty made no block (8.2), each its own turn line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupSkip {
    /// The node holds a valid block of the slot by its proposer, on any
    /// branch.
    ProposerCopy,
    /// No valid block and no checked vote piece came in the last two slot
    /// lengths: a node cut off from the network would fill a slot only on
    /// its own side.
    Quiet,
    /// The node hasn't followed the chain since before the slot began.
    NotFollowed,
    /// At or past `voteDeadlineMs`, at the decision or after the build.
    Late,
    /// The slot step on the head names another key as backup, or none.
    NotNamed,
    /// The head is below the finalized checkpoint's block.
    BelowFinal,
    /// The newest verified release list says `backup_duty` false, the
    /// kill switch.
    SwitchedOff,
}

impl BackupSkip {
    /// Why, in words, for the turn line.
    pub fn why(self) -> &'static str {
        match self {
            BackupSkip::ProposerCopy => "the proposer's block for the slot is valid here",
            BackupSkip::Quiet => "no valid block and no checked vote came in the last two slots",
            BackupSkip::NotFollowed => "this computer hasn't followed the chain since before the slot began",
            BackupSkip::Late => "it was too late to send before the vote deadline",
            BackupSkip::NotNamed => "the head's chain names another key as the slot's backup",
            BackupSkip::BelowFinal => "the head was below the finalized checkpoint",
            BackupSkip::SwitchedOff => "the release list turns the backup duty off",
        }
    }
}

/// How long past `backupDelayMs` the backup duty waits while votes for its
/// slot name a head this node doesn't hold (8.2's witness): it asks peers
/// for that block meanwhile, and makes its own after it unless it then
/// holds a valid block of the slot by its proposer.
pub const BACKUP_WITNESS_MS: u64 = 1_000;

/// What the backup duty reads at its slot (8.2), for [`backup_call`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BackupSeen {
    /// The time since the slot's start, ms.
    pub into_slot_ms: u64,
    /// `backupDelayMs` for the slot (`committees::backup_delay_at`): 0 for
    /// none, and `voteDeadlineMs` in force at the slot.
    pub backup_delay_ms: u32,
    pub vote_deadline_ms: u32,
    /// A pass took the blocks inbox and judged it at or after
    /// `backupDelayMs` into the slot.
    pub blocks_judged: bool,
    /// The head's chain holds a block at the slot.
    pub head_has_block: bool,
    /// The node holds a valid block of the slot by its proposer, on any
    /// branch.
    pub proposer_copy: bool,
    /// Checked vote pieces for the slot naming one head this node doesn't
    /// hold carry a third of `W_s` or more: the witness.
    pub witness: bool,
    /// `slotMs` in force at the slot, and the time since a valid block or
    /// a checked vote piece last came in, ms.
    pub slot_ms: u32,
    pub since_heard_ms: u64,
    /// The node has followed the chain since before the slot began.
    pub followed_before: bool,
    /// The slot step on the head names this node's key as the backup.
    pub named: bool,
}

/// The backup duty's decision (8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupCall {
    /// Before `backupDelayMs`, or before a pass judged the blocks inbox
    /// from then: ask again.
    Wait,
    /// Build and sign, by `voteDeadlineMs`.
    Make,
    /// The slot has no backup time.
    Off,
    /// The head's chain holds a block at the slot.
    NotNeeded,
    /// Silent, and why.
    Skip(BackupSkip),
}

/// The backup duty's decision on what it read (8.2), a pure function:
/// no backup time, no block; before `backupDelayMs`, wait; a block of the
/// slot on the head's chain, none needed; at or past `voteDeadlineMs`, too
/// late; before a pass judged the inbox from `backupDelayMs`, wait; a valid
/// block of the slot by its proposer, on any branch, silent; the witness,
/// wait until
/// `BACKUP_WITNESS_MS` past `backupDelayMs`; then each other silence; else
/// make the block.
pub fn backup_call(s: &BackupSeen) -> BackupCall {
    if s.backup_delay_ms == 0 {
        return BackupCall::Off;
    }
    if s.into_slot_ms < u64::from(s.backup_delay_ms) {
        return BackupCall::Wait;
    }
    if s.head_has_block {
        return BackupCall::NotNeeded;
    }
    if s.into_slot_ms >= u64::from(s.vote_deadline_ms) {
        return BackupCall::Skip(BackupSkip::Late);
    }
    if !s.blocks_judged {
        return BackupCall::Wait;
    }
    if s.proposer_copy {
        return BackupCall::Skip(BackupSkip::ProposerCopy);
    }
    if s.witness && s.into_slot_ms < u64::from(s.backup_delay_ms) + BACKUP_WITNESS_MS {
        return BackupCall::Wait;
    }
    let skip = if s.since_heard_ms > 2 * u64::from(s.slot_ms) {
        BackupSkip::Quiet
    } else if !s.followed_before {
        BackupSkip::NotFollowed
    } else if !s.named {
        BackupSkip::NotNamed
    } else {
        return BackupCall::Make;
    };
    BackupCall::Skip(skip)
}

/// Who a build is for (8.2): the slot's proposer, or its backup, this
/// node's key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Maker {
    Proposer,
    Backup(B32),
}

/// A slot's backup times, ms (8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct BackupTimes {
    start: u64,
    delay: u32,
    deadline_ms: u32,
}

impl BackupTimes {
    fn at(&self) -> u64 {
        self.start.saturating_add(u64::from(self.delay))
    }

    fn deadline(&self) -> u64 {
        self.start.saturating_add(u64::from(self.deadline_ms))
    }
}

/// Rule version 5's TDH part of a block (`Proposer::tdh_v5`): its
/// attestation items' bytes, and the apply when its root passes after
/// them, with this node's own day when that is its item.
#[derive(Clone, Debug, Default)]
struct TdhPart {
    attests: Vec<Vec<u8>>,
    /// Whether the apply's root passed before this block's attestations.
    passed_before: bool,
    apply: Option<chain_exec::daily::TdhDailyApply>,
    own: Option<Arc<OwnDay>>,
}

/// An own block whose publish waits (`Proposer::with_publish_delay`).
struct Delayed {
    at_ms: u64,
    bytes: Vec<u8>,
}

/// The proposer duty, on the engine itself ([`Reads`]).
pub struct Proposer {
    storage: Option<Arc<StoreInbox>>,
    sched: Arc<Schedule>,
    daily: Arc<dyn Daily + Send + Sync>,
    sigs: Arc<dyn SigSum + Send + Sync>,
    held: Arc<dyn HeldPieces>,
    out: Box<dyn Publish>,
    notes: Arc<Mutex<Vec<Note>>>,
    /// The clock read after a build, before the signature: a block past
    /// its send time is not signed (`with_clock`).
    time: Option<Arc<dyn Time>>,
    /// How long before a slot's start its step is computed ahead.
    lead_ms: u64,
    /// The VOTES work's time in a build (`VOTES_MS`).
    votes_ms: u64,
    /// The next slot's step, computed ahead on the head it was then.
    ahead: Option<Ahead>,
    /// The last slot it built for, or passed.
    done: Option<u64>,
    /// The finalized checkpoint a head below it was last noted for.
    below_final: Option<B32>,
    /// When it is next due.
    next_ms: u64,
    /// The last own day's lists held for a block's execution, by its item
    /// ([`Proposer::lists_of`]).
    beside: Mutex<Option<(chain_exec::daily::TdhDailyApply, Arc<chain_exec::tdh::HeldLists>)>>,
    /// The backup duty (8.2): on unless a verified release feed says
    /// `backup_duty` false.
    backup_on: Arc<dyn Fn() -> bool + Send + Sync>,
    /// The last slot the backup duty decided, or passed.
    backup_done: Option<u64>,
    /// The backup's slot step, computed on the head it was then.
    backup_ahead: Option<Ahead>,
    /// The slot from which the node has followed the chain with a trusted
    /// clock, without a break: the backup duty acts only at a later slot.
    followed_from: Option<u64>,
    /// How long an own proposer block waits before it is published, a
    /// devnet's knob (`with_publish_delay`); 0 everywhere else.
    publish_delay_ms: u64,
    /// An own block waiting for its publish.
    delayed: Option<Delayed>,
    /// Rule version 18: the node's own Ethereum reading, from which it
    /// carries a committed head's events (`with_eth_reading`); none until
    /// the node sets it.
    eth_reading: Arc<dyn super::eth_attest::EthReading>,
    /// The committed head whose events the reading didn't hold, said once.
    events_unread: Mutex<Option<u64>>,
    /// The committed head whose events the reading gives another root,
    /// said once.
    events_other: Mutex<Option<u64>>,
}

/// Whether head `number` is new to `latch`, which then holds it: a warning
/// about a committed head's events is said once a head, not on every block
/// this node builds until the head is delivered.
fn once(latch: &Mutex<Option<u64>>, number: u64) -> bool {
    let mut said = latch.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let new = *said != Some(number);
    *said = Some(number);
    new
}

/// The floor for a block at `slot` on a head at `parent_slot`: skip it
/// when the head is below the finalized checkpoint `fin`'s block, at
/// `final_slot` (`None` when unknown), with a note the first time for that
/// checkpoint (`noted` keeps the last one noted).
fn below_final(
    noted: &mut Option<B32>,
    slot: u64,
    parent_slot: u64,
    fin: B32,
    final_slot: Option<u64>,
) -> (bool, Option<Note>) {
    match final_slot {
        Some(final_slot) if parent_slot < final_slot => {
            let first = *noted != Some(fin);
            *noted = Some(fin);
            (true, first.then_some(Note::BelowFinal { slot, parent_slot, final_slot }))
        }
        _ => (false, None),
    }
}

/// A slot step computed ahead: its parent, its slot.
struct Ahead {
    parent: B32,
    slot: u64,
    step: StepAhead,
}

impl Proposer {
    /// `notes` is shared with whoever reads them.
    pub fn new(
        sched: Arc<Schedule>,
        daily: Arc<dyn Daily + Send + Sync>,
        sigs: Arc<dyn SigSum + Send + Sync>,
        held: Arc<dyn HeldPieces>,
        out: Box<dyn Publish>,
        notes: Arc<Mutex<Vec<Note>>>,
    ) -> Proposer {
        Proposer {
            storage: None,
            sched,
            daily,
            sigs,
            held,
            out,
            notes,
            time: None,
            lead_ms: LEAD_MS,
            votes_ms: VOTES_MS,
            ahead: None,
            done: None,
            below_final: None,
            next_ms: 0,
            beside: Mutex::new(None),
            backup_on: Arc::new(|| true),
            backup_done: None,
            backup_ahead: None,
            followed_from: None,
            publish_delay_ms: 0,
            delayed: None,
            eth_reading: Arc::new(super::eth_attest::NoReading),
            events_unread: Mutex::new(None),
            events_other: Mutex::new(None),
        }
    }

    /// Accept operator-supplied signed pairs for a single primary turn.
    pub fn with_store_inbox(mut self, storage: Arc<StoreInbox>) -> Proposer {
        self.storage = Some(storage);
        self
    }

    /// The node's Ethereum reading (rule version 18): a proposer carries a
    /// committed head's events from its own reading, checked against the
    /// head's root before it carries them (P61 "Listed contracts", P53).
    pub fn with_eth_reading(mut self, reading: Arc<dyn super::eth_attest::EthReading>) -> Proposer {
        self.eth_reading = reading;
        self
    }

    /// The backup duty's switch (8.2): a verified release feed's
    /// `backup_duty`. While it reads false the duty makes no backup block;
    /// validity, the boost and the voter don't change.
    pub fn with_backup_switch(mut self, on: Arc<dyn Fn() -> bool + Send + Sync>) -> Proposer {
        self.backup_on = on;
        self
    }

    /// A devnet's knob (`DEVNET_BLOCK_DELAY_MS`): each own proposer block,
    /// built and signed on time, is published `ms` later, so a backup can
    /// be seen to fill a late slot. The node sets it only on a devnet's
    /// network.
    pub fn with_publish_delay(mut self, ms: u64) -> Proposer {
        self.publish_delay_ms = ms;
        self
    }

    /// The clock it reads after a build: a block whose build ends past its
    /// slot's `blockSendMs` is not signed. Without one, only the pass's
    /// start time is checked.
    pub fn with_clock(mut self, time: Arc<dyn Time>) -> Proposer {
        self.time = Some(time);
        self
    }

    /// How long before a slot's start its step is computed (`LEAD_MS`).
    pub fn with_lead(mut self, lead_ms: u64) -> Proposer {
        self.lead_ms = lead_ms;
        self
    }

    /// The VOTES work's time in a build (`VOTES_MS`).
    pub fn with_votes_time(mut self, votes_ms: u64) -> Proposer {
        self.votes_ms = votes_ms;
        self
    }

    fn note(&self, n: Note) {
        if let Ok(mut v) = self.notes.lock() {
            if v.len() >= NOTES {
                v.remove(0);
            }
            v.push(n);
        }
    }

    /// `n` as `maker`'s note: a backup's build says what it did as the
    /// backup's (`Note::Backup`), never as a proposer's turn. A note that
    /// decides no turn goes as it is.
    fn said(&self, maker: Maker, n: Note) {
        let Maker::Backup(key) = maker else {
            return self.note(n);
        };
        let (slot, did) = match n {
            Note::Proposed { slot, root, .. } => (slot, BackupDid::Made { root }),
            Note::Late { slot, .. } => (slot, BackupDid::Skipped(BackupSkip::Late)),
            Note::SignRefused { slot, why } => (slot, BackupDid::Refused(why)),
            Note::Failed { slot, why } => (slot, BackupDid::Failed(why)),
            Note::NotOurs { slot } => (slot, BackupDid::Skipped(BackupSkip::NotNamed)),
            Note::BelowFinal { slot, .. } => (slot, BackupDid::Skipped(BackupSkip::BelowFinal)),
            other => return self.note(other),
        };
        self.note(Note::Backup { slot, key, did });
    }
}

impl<S: Store + Send> Duty<Engine<S, Peer>> for Proposer {
    fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_ms
    }

    fn run(&mut self, cx: &mut Cx<'_, Engine<S, Peer>>, shared: &mut Shared) {
        let now = cx.now;
        let Some(slot) = self.sched.slot_at_ms(now.ms) else {
            return;
        };
        // An own block a devnet's knob holds back goes out at its time,
        // signed already.
        if self.delayed.as_ref().is_some_and(|d| now.ms >= d.at_ms) {
            if let Some(d) = self.delayed.take() {
                self.out.publish(&d.bytes);
            }
        }
        // An untrusted clock, or a node that doesn't follow the chain yet,
        // signs nothing; the slot stays due until it may or the slot ends.
        // The backup duty acts only once the node has followed the chain
        // since before its slot began (8.2).
        // Under rule version 5, not while a block it can't execute for a
        // TDH day's lists waits on its head (design 2.4, step 6): a block of
        // its own would start a sibling branch.
        let signs = now.may_sign && *cx.following() == Follow::Following && cx.chain.lists_wait().is_none();
        match (signs, self.followed_from) {
            (false, _) => self.followed_from = None,
            (true, None) => self.followed_from = Some(slot),
            (true, Some(_)) => {}
        }
        if !signs {
            if let Some(inbox) = &self.storage {
                inbox.expire(slot);
            }
            return;
        }
        let chain = cx.chain;
        if slot > 0 && self.done != Some(slot) {
            self.done = Some(slot);
            if let Some((block, root)) = self.slot_block(cx, shared, slot) {
                let bytes = block.encode();
                if self.publish_delay_ms > 0 {
                    self.delayed =
                        Some(Delayed { at_ms: now.ms.saturating_add(self.publish_delay_ms), bytes: bytes.clone() });
                } else {
                    self.out.publish(&bytes);
                }
                cx.import(BlockCopy { bytes, from: Peer::Own, received_ms: now.ms });
                shared.proposed = Some((slot, root));
            }
        }
        if let Some(inbox) = &self.storage {
            inbox.expire(slot);
        }
        // The backup duty (8.2 from rule version 4): its own times inside
        // the slot.
        let backup_next = self.backup_turn(cx, shared, slot);
        if cx.halted() {
            return;
        }
        // The next slot's step, ahead, once its lead has begun, on the head
        // as it is; again when the head moves before the slot.
        let next = slot + 1;
        let next_start = self.sched.slot_start_ms(next).unwrap_or(u64::MAX);
        let lead_from = next_start.saturating_sub(self.lead_ms);
        let head = chain.tree().head();
        let stale = self.ahead.as_ref().is_none_or(|a| a.slot != next || a.parent != head);
        if now.ms >= lead_from && stale && self.ours(shared, next) != Some(false) {
            let ahead = chain.at_head(|parent, inp| {
                if parent.slot >= next {
                    return None;
                }
                let step = slot_step(parent, next, inp).ok()?;
                shared.signer.key(&step.proposer().key_id)?;
                Some(Ahead { parent: parent.root, slot: next, step })
            });
            self.ahead = match ahead {
                Ok(a) => a,
                // A tree without its head: the node's own bug, which stops
                // the chain.
                Err(e) => {
                    cx.halt(e);
                    None
                }
            };
            if self.ahead.is_some() {
                self.note(Note::Ahead { slot: next });
            }
        }
        // Due again at the next slot's lead, then in each pass until its
        // start, so a head that moves in between gets its step too; and at
        // the backup's times, and a held-back publish's.
        let primary_next = if now.ms >= lead_from { now.ms.saturating_add(1).min(next_start) } else { lead_from };
        let delayed_next = self.delayed.as_ref().map_or(u64::MAX, |d| d.at_ms);
        self.next_ms = primary_next.min(backup_next).min(delayed_next);
    }
}

impl Proposer {
    /// Whether `slot` is this node's by the epoch's plan; `None` with no
    /// plan held.
    fn ours(&self, shared: &Shared, slot: u64) -> Option<bool> {
        let plan = self.sched.epoch(slot).and_then(|e| shared.plans.get(&e))?;
        Some(plan.own_proposals.iter().any(|(s, _)| *s == slot))
    }

    /// The slot's block, built and signed by its send time, or nothing.
    /// **Late is worse than empty, and a late block is skipped:** a slot
    /// whose pass starts past its `blockSendMs`, or whose build ends past
    /// it (`with_clock`), gets no block and nothing is signed. A smaller
    /// block wouldn't help: the slot step is the slow part, and a block
    /// that reaches the voters after their deadline takes no votes. A step
    /// computed ahead on the head is used; one on another parent is
    /// dropped and the step computed now, its time counted against the
    /// send time.
    fn slot_block<S: Store + Send>(
        &mut self,
        cx: &mut Cx<'_, Engine<S, Peer>>,
        shared: &Shared,
        slot: u64,
    ) -> Option<(Block, B32)> {
        let ahead = self.ahead.take().filter(|a| a.slot == slot);
        if self.ours(shared, slot) == Some(false) {
            self.note(Note::NotOurs { slot });
            return None;
        }
        let chain = cx.chain;
        match chain.at_head(|parent, _| parent.slot) {
            Ok(s) if s >= slot => {
                self.note(Note::HeadPast { slot });
                return None;
            }
            Ok(s) => {
                // A second line: fork choice's orders keep the engine's head
                // at or above its finalized block (`Choice::take` moves the
                // head to the finalized block at once when the head given
                // doesn't descend from it, a finalize the driver may hold
                // past the duties or not), and a later path that left it
                // stale still can't sign below finality. Fork choice holds
                // its finalized block; a floor it doesn't know stops nothing.
                let fin = cx.choice.fc().finalized();
                let floor = cx.choice.fc().block(&fin.root).map(|b| b.slot);
                let (skip, note) = below_final(&mut self.below_final, slot, s, fin.root, floor);
                if let Some(n) = note {
                    self.note(n);
                }
                if skip {
                    return None;
                }
            }
            Err(e) => {
                self.note(Note::Failed { slot, why: format!("{e:?}") });
                cx.halt(e);
                return None;
            }
        }
        let start = self.sched.slot_start_ms(slot)?;
        let send_ms = u64::from(self.sched.rules_at(slot)?.block_send_ms);
        let send_by = start.saturating_add(send_ms);
        // The turn's times, for its line: the pass's start and its work
        // before the duties, then the step's and the build's.
        let mut timing =
            Timing { send_ms, began_ms: cx.now.ms.saturating_sub(start), pass: cx.times(), ..Timing::default() };
        if cx.now.ms > send_by {
            self.note(Note::Late { slot, times: Box::new(timing) });
            return None;
        }
        let x = chain.tdh_from();
        let built = chain.at_head(|parent, inp| {
            let step = match ahead {
                Some(a) if a.parent == parent.root => {
                    timing.step = Some(StepTime::Ahead);
                    a.step
                }
                _ => {
                    if parent.slot >= slot {
                        self.note(Note::HeadPast { slot });
                        return None;
                    }
                    let t = Instant::now();
                    let step = slot_step(parent, slot, inp);
                    timing.step = Some(StepTime::Now(t.elapsed()));
                    match step {
                        Ok(s) => s,
                        Err(e) => {
                            self.note(Note::Failed { slot, why: format!("{e:?}") });
                            return None;
                        }
                    }
                }
            };
            self.build(cx, shared, parent, inp, slot, step, send_by, x, Maker::Proposer, timing)
        });
        match built {
            Ok(b) => b,
            Err(e) => {
                self.note(Note::Failed { slot, why: format!("{e:?}") });
                cx.halt(e);
                None
            }
        }
    }

    /// The slot's block on `parent` by `maker`, the slot's proposer or its
    /// backup, signed, and its root; `None` when the key isn't this node's
    /// or no block can be built. `timing` is the turn's so far: the build
    /// adds its own time, the check's and the send's.
    #[allow(clippy::too_many_arguments)]
    fn build<S: Store + Send>(
        &self,
        cx: &mut Cx<'_, Engine<S, Peer>>,
        shared: &Shared,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        slot: u64,
        step: StepAhead,
        send_by: u64,
        x: u64,
        maker: Maker,
        timing: Timing,
    ) -> Option<(Block, B32)> {
        let built_from = Instant::now();
        let failed = |why: String| Note::Failed { slot, why };
        let key_id = match maker {
            Maker::Proposer => step.proposer().key_id,
            Maker::Backup(k) => k,
        };
        let Some(key) = shared.signer.key(&key_id) else {
            self.said(maker, Note::NotOurs { slot });
            return None;
        };
        let epoch = self.sched.epoch(slot)?;
        let reveal = match key.sign_randao(epoch) {
            Ok(r) => r,
            Err(e) => {
                self.said(maker, Note::SignRefused { slot, why: e.0 });
                return None;
            }
        };
        // One build's verdicts of VOTES' check 7: both merges and every run
        // of the block ask the same of each carried item.
        let verdicts = Verdicts::new(inp.bls);
        let inp = &Inputs { bls: &verdicts, ..*inp };
        // Rule version 5 (`tdh_v5`): the round's attestations from the
        // pool, then the apply once its root passes after them. A failure
        // there drops the TDH part and builds the block anyway.
        let agree = inp.sched.rules_at(slot).map(AgreeRules::of).unwrap_or_default();
        let v5 = (agree.attests && slot >= x).then(|| self.tdh_v5(shared, parent, inp, &step, slot, &agree));
        // This node's own TDH day when the block carries it: the block's
        // own execution reads its lists after the item applies it
        // (crate::engine::ahead), before any block that applies it is kept.
        // Below the switch slot this node's blocks carry no TDH day. Under
        // rule version 5's mode 1 the apply is the attestations' (`v5`),
        // with this node's own day's lists when the roots agree.
        let own = if agree.gated() {
            v5.as_ref().and_then(|t| t.own.clone())
        } else {
            match self.own_day(parent, inp, slot).map(|o| o.filter(|_| slot >= x)) {
                Ok(o) => o,
                Err(why) => {
                    self.said(maker, failed(why));
                    return None;
                }
            }
        };
        let mut tdh: Vec<Vec<u8>> = v5.as_ref().map(|t| t.attests.clone()).unwrap_or_default();
        // Rule version 13: the Ethereum head items after the TDH
        // attestations, before the apply (`eth_part`).
        let eth = self.eth_part(shared, parent, inp, &step, slot, &tdh);
        tdh.extend(eth);
        let apply = match (&v5, agree.gated()) {
            (Some(t), true) => t.apply.map(|a| a.system_item()),
            (None, true) => None,
            _ => own.as_ref().map(|d| d.item.system_item()),
        };
        let has_apply = apply.is_some();
        // Rule version 18: the committed head's next events after the head
        // items, as many as SYSTEM's room leaves before the apply
        // (`events_part`).
        let apply_len = apply.as_ref().map_or(0, Vec::len);
        if let Some(ev) = self.events_part(parent, inp, &step, slot, &tdh, apply_len, has_apply) {
            tdh.push(ev);
        }
        tdh.extend(apply);
        let beside = own.as_ref().and_then(|d| self.lists_of(d));
        let with = beside.as_deref().map(|day| crate::engine::ahead::WithDay { base: inp.tdh, day });
        let layered;
        let inp = match &with {
            Some(w) => {
                layered = Inputs { tdh: w, ..*inp };
                &layered
            }
            None => inp,
        };
        let apply_first = v5.as_ref().is_some_and(|t| t.passed_before);
        let contents = match self.contents(cx, parent, inp, &step, slot, tdh, has_apply, apply_first) {
            Ok(c) => c,
            Err(why) => {
                self.said(maker, failed(why));
                return None;
            }
        };
        let u = self.assembled(cx, parent, inp, &step, &key_id, reveal, contents, slot, maker)?;
        let root = u.0.root();
        // Offsets into the slot from the clock read after the build, else
        // the pass's start.
        let (start, pass_ms) = (self.sched.slot_start_ms(slot).unwrap_or(0), cx.now.ms);
        let into = |now: Option<u64>| now.unwrap_or(pass_ms).saturating_sub(start);
        let checked = self.time.as_ref().map(|t| t.now_ms());
        let mut timing = Timing { build: Some(built_from.elapsed()), checked_ms: Some(into(checked)), ..timing };
        // Past the send time after the build: nothing signed.
        if checked.is_some_and(|now| now > send_by) {
            self.said(maker, Note::Late { slot, times: Box::new(timing) });
            return None;
        }
        // The same per-slot record whichever maker the key is (8.6): a key
        // signs one block a slot.
        let sig = match key.sign_proposal(slot, &root) {
            Ok(s) => s,
            Err(e) => {
                self.said(maker, Note::SignRefused { slot, why: e.0 });
                return None;
            }
        };
        let (c, repairs) = (u.1, u.2);
        let (block, _) = u.0.seal(sig);
        // Sent as soon as this returns: the signer's record is written.
        timing.sent_ms = Some(into(self.time.as_ref().map(|t| t.now_ms())));
        self.said(
            maker,
            Note::Proposed {
                slot,
                root,
                votes: c.votes.len(),
                auth: c.auth.len(),
                faults: c.faults.len(),
                txs: c.txs.len(),
                repairs,
                bls_checks: verdicts.made.get(),
                bls_checks_kept: verdicts.kept.get(),
                times: Box::new(timing),
            },
        );
        Some((block, root))
    }

    /// 2.4's filling, consensus items first.
    #[allow(clippy::too_many_arguments)]
    fn contents<C>(
        &self,
        cx: &mut Cx<'_, C>,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        tdh: Vec<Vec<u8>>,
        has_apply: bool,
        apply_first: bool,
    ) -> Result<Contents, String> {
        let rules = inp.sched.rules_at(slot).ok_or("a slot past the rule schedule")?;
        let total = u64::from(rules.block_max_bytes).saturating_sub(fixed_bytes(rules));
        // SYSTEM: the TDH items, the apply last (rule versions 1 to 4 allow
        // the one apply alone, 5.3), within SYSTEM's own cap: its items, and
        // their bytes together (2.4's container rule). Attestations past
        // the cap are left out from the last; an apply
        // past it never fits a block of this rule version: it is noted,
        // and left out.
        let sys_cap = rules.section_cap(chain_block::codec::SEC_SYSTEM);
        let cap_bytes = u64::from(sys_cap.max_bytes);
        let mut attests = tdh;
        let mut apply = if has_apply { attests.pop() } else { None };
        // The apply's room first when its root passed before this block's
        // attestations (an earlier block of the round carried them): the
        // attestations then fill what it leaves. Otherwise it needs them.
        let fits = |taken: &[&Vec<u8>], item: &Vec<u8>| {
            taken.len() < usize::from(sys_cap.max_items)
                && taken.iter().map(|i| i.len() as u64).sum::<u64>() + item.len() as u64 <= cap_bytes
        };
        let past_cap = |item: Vec<u8>| {
            self.note(Note::SystemPastCap { slot, bytes: item.len() as u64, cap: cap_bytes });
        };
        if apply_first {
            if let Some(a) = apply.take() {
                if fits(&[], &a) {
                    apply = Some(a);
                } else {
                    past_cap(a);
                }
            }
        }
        let mut system: Vec<Vec<u8>> = Vec::new();
        for item in attests.drain(..) {
            let taken: Vec<&Vec<u8>> = system.iter().chain(apply.iter().filter(|_| apply_first)).collect();
            if fits(&taken, &item) {
                system.push(item);
            }
        }
        if let Some(a) = apply.take() {
            let taken: Vec<&Vec<u8>> = system.iter().collect();
            if fits(&taken, &a) {
                system.push(a);
            } else if !apply_first {
                past_cap(a);
            }
        }
        let has_apply = has_apply && system.last().is_some_and(|i| i.starts_with(&TDH_DAILY_APPLY.to_be_bytes()));
        let system_bytes = section_bytes(system.iter().map(|i| i.len() as u64));

        // VOTES within the reserve. Both merges share one budget (`Work`):
        // each item shape is summed and checked once in the build, and a
        // second merge after a first that spent the budget carries what
        // passed in it and checks nothing new. The work has `votes_ms` of
        // wall-clock time, and the pieces are grouped once, on the first
        // merge's view, which the second's is (`votes::Pool`).
        let pieces = self.held.pieces();
        let sigs = &*self.sigs;
        let deadline = Instant::now() + Duration::from_millis(self.votes_ms);
        let mut work = votes::Work::new().with_time_up(move || Instant::now() >= deadline);
        let mut pool: Option<votes::Pool> = None;
        let mut merge_in = |room: Option<u64>| {
            with_votes_view(parent, step, &system, inp, |view, c8| {
                let reserve = votes::reserve(view, c8)?;
                let room = room.unwrap_or(reserve.min(total).saturating_sub(system_bytes).saturating_sub(SECTION_HEAD));
                let grouped = match pool.take() {
                    Some(p) => p,
                    None => votes::Pool::group(view, c8, &pieces)?,
                };
                let merged = votes::merge_pool(view, c8, sigs, &grouped, room, &mut work);
                pool = Some(grouped);
                merged.map(|m| (reserve, m))
            })
            .map_err(|e| format!("{e:?}"))?
            .map_err(|why| format!("the block's SYSTEM: {why:?}"))?
            .map_err(|e| format!("{e:?}"))
        };
        let (reserve, mut merged) = merge_in(None)?;
        let votes_bytes = if merged.items.is_empty() { 0 } else { SECTION_HEAD + merged.bytes };

        // AUTH and FAULTS within what the reserve has left, TXS within the
        // rest of the block.
        let used = system_bytes + votes_bytes;
        let consensus = reserve.saturating_sub(used).saturating_sub(2 * SECTION_HEAD);
        let txs_bytes =
            total.saturating_sub(used).saturating_sub(consensus + 2 * SECTION_HEAD).saturating_sub(SECTION_HEAD);
        let room = room_of(rules, consensus, txs_bytes);
        let mut picked = cx.pick(slot, &room).unwrap_or_default();
        // A block that applies a TDH day carries no AUTH item. Check 9
        // reads each item's weight on the day the block applies: this
        // release reads that day's lists in the block's own run
        // (engine::ahead), but a release before rc.21 takes a day's lists
        // only once it keeps a block applying it, and couldn't run the
        // block. The items stay in the pool for the next block.
        if has_apply {
            picked.auth.clear();
        }

        // 2.4: consensus items past the reserve may take the room the
        // transactions leave. Votes the reserve left out for room are
        // merged again with it, the second merge in place of the first.
        let taken = used
            + section_bytes(picked.auth.iter().map(|i| i.len() as u64))
            + section_bytes(picked.faults.iter().map(|i| i.len() as u64))
            + section_bytes(picked.txs.iter().map(|i| i.len() as u64));
        let spare = total.saturating_sub(taken);
        // Past the VOTES work's time, no second merge: it could take only
        // shapes that passed, and its read of the pool costs time anyway.
        if spare > 0 && merged.left.iter().any(|l| l.why == votes::Why::Room) && Instant::now() < deadline {
            // The block's bytes for VOTES now: its items' and the spare,
            // less the section's head when it had none.
            let room2 = if merged.items.is_empty() { spare.saturating_sub(SECTION_HEAD) } else { merged.bytes + spare };
            let (_, again) = merge_in(Some(room2))?;
            if again.bytes > merged.bytes {
                merged = again;
            }
        }

        let faults = with_faults_view(parent, step, &system, &merged.items, &picked.auth, inp, |s, c8| {
            let mut b = FaultsBlock::new(c8)?;
            let mut kept: Vec<Vec<u8>> = Vec::new();
            let mut refused: Vec<(Vec<u8>, Reject)> = Vec::new();
            // FAULTS' own cap (2.4's container rule): `try_item` takes only
            // an item that fits beside those taken, so one that doesn't is
            // skipped first; a smaller one after it may still fit. An item
            // the block's state refuses goes back to the pool.
            for bytes in &picked.faults {
                let Ok(ev) = decode_fault_item(bytes) else { continue };
                if !b.fits(&ev) {
                    continue;
                }
                match try_item(s, c8, &mut b, &ev)? {
                    Ok(_) => kept.push(bytes.clone()),
                    Err(reject) => refused.push((bytes.clone(), reject)),
                }
            }
            Ok::<_, chain_exec::ExecError>((kept, refused))
        });
        let faults = match faults {
            Ok(Ok(Ok((f, refused)))) => {
                // Each one the block's state refused goes back to the pool,
                // which holds it back from picks at this slot.
                for (item, reject) in refused {
                    cx.refused(slot, SECTION_FAULTS, &item, reject);
                }
                f
            }
            // VOTES or AUTH refused: the build's repairs leave them out.
            Ok(Err(_)) => picked.faults.clone(),
            Ok(Ok(Err(e))) | Err(e) => return Err(format!("{e:?}")),
        };
        Ok(Contents { system, votes: merged.items, auth: picked.auth, faults, txs: picked.txs })
    }

    /// Rule version 5's TDH part of a block at `slot` (design 2.3):
    /// - the round's attestations, the pool's pick on the slot step's state
    ///   (`AttestPool::pick`), at most `tdhAttestItemsMax`, each with at
    ///   most `tdhAttestKeysMax` keys new to the state;
    /// - under mode 1, the apply of the next day to apply once its root
    ///   passes the bar in the round after those attestations
    ///   (`attest::passing` on the block's SYSTEM view): this node's own
    ///   day when its root is that, else the item the pool holds for it
    ///   (the block runs without the day's lists; the engine fetches them
    ///   for its children).
    ///
    /// Never an error and never a panic out of it: whatever fails drops the
    /// TDH part it was building, noted, and the block is built without it
    /// (the owner's liveness rule).
    fn tdh_v5(
        &self,
        shared: &Shared,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        agree: &AgreeRules,
    ) -> TdhPart {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.tdh_v5_inner(shared, parent, inp, step, slot, agree)
        }));
        let why = match run {
            Ok(Ok(t)) => return t,
            Ok(Err(why)) => why,
            Err(_) => "the TDH part's build panicked".to_string(),
        };
        tracing::warn!("chain: the block for slot {slot} goes without its TDH attestations and apply: {why}");
        self.note(Note::TdhLeftOut { slot, why });
        TdhPart::default()
    }

    /// Rule version 13's Ethereum head part of a block at `slot`, to follow
    /// the TDH attestations `tdh` in SYSTEM: the pool's pick on the slot
    /// step's state (`EthPool::pick`), then each item the block's SYSTEM
    /// run refuses left out by its index, as `tdh_v5` does. Never an error
    /// and never a panic out of it: a failure leaves the part out, noted,
    /// and the block is built without it (the owner's liveness rule).
    fn eth_part(
        &self,
        shared: &Shared,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        tdh: &[Vec<u8>],
    ) -> Vec<Vec<u8>> {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.eth_part_inner(shared, parent, inp, step, slot, tdh)
        }));
        let why = match run {
            Ok(Ok(items)) => return items,
            Ok(Err(why)) => why,
            Err(_) => "the Ethereum head part's build panicked".to_string(),
        };
        tracing::warn!("chain: the block for slot {slot} goes without its Ethereum head items: {why}");
        Vec::new()
    }

    /// SYSTEM's ETH_EVENTS item for a block at `slot` (rule version 18;
    /// P61 "Listed contracts", proposer rules): the committed head's next
    /// events from `first` on, from this node's own reading, checked
    /// against the head's root before they are carried, as many as fit the
    /// room `before` and an apply of `apply_len` bytes leave, with the link
    /// after the last; then the block's SYSTEM run with it, and none if it
    /// refuses. Never an error: a failure is noted and the block goes
    /// without it.
    #[allow(clippy::too_many_arguments)]
    fn events_part(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        before: &[Vec<u8>],
        apply_len: usize,
        has_apply: bool,
    ) -> Option<Vec<u8>> {
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.events_part_inner(parent, inp, step, slot, before, apply_len, has_apply)
        }));
        match run {
            Ok(Ok(item)) => item,
            Ok(Err(why)) => {
                tracing::warn!("chain: the block for slot {slot} goes without Ethereum events: {why}");
                None
            }
            Err(_) => {
                tracing::warn!("chain: the Ethereum events part's build panicked for slot {slot}");
                None
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn events_part_inner(
        &self,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        before: &[Vec<u8>],
        apply_len: usize,
        has_apply: bool,
    ) -> Result<Option<Vec<u8>>, String> {
        let rules = inp.sched.rules_at(slot).ok_or("a slot past the rule schedule")?;
        if !rules.eth_lines() || rules.eth_input_frozen != 0 {
            return Ok(None);
        }
        let read = with_step_view(parent, step, inp, |view, _| {
            let d = chain_exec::eth::lines::deliver(view).ok().flatten()?;
            let head = chain_exec::eth::facts::eth_head(view).ok().flatten()?;
            let lines = chain_exec::eth::lines::listed(view).ok()?;
            Some((d, head, lines))
        })
        .map_err(|e| format!("{e:?}"))?;
        let Some((d, head, lines)) = read else { return Ok(None) };
        if d.expect == chain_tx::eth_input::no_events() {
            return Ok(None);
        }
        let Some(events) = super::eth_attest::head_events(d.done_number, head.number, &*self.eth_reading, &lines)
        else {
            if once(&self.events_unread, head.number) {
                tracing::warn!(
                    "chain: the listed contracts' logs of Ethereum blocks {} to {} aren't readable here yet; this \
                     node's blocks carry no events for block {} until they are",
                    d.done_number.saturating_add(1),
                    head.number,
                    head.number
                );
            }
            return Ok(None);
        };
        if chain_tx::eth_lines::root_of(&events) != d.root {
            if once(&self.events_other, head.number) {
                tracing::warn!(
                    "chain: this node's reading of Ethereum block {} gives another events root than the chain \
                     committed; this node's blocks carry no events for it",
                    head.number
                );
            }
            return Ok(None);
        }
        let cap = rules.section_cap(chain_tx::rules::SECTION_SYSTEM);
        let used: usize = before.iter().map(Vec::len).sum::<usize>() + apply_len;
        let items = before.len() + 1 + usize::from(has_apply);
        if items > usize::from(cap.max_items) {
            return Ok(None);
        }
        let room = usize::try_from(cap.max_bytes).unwrap_or(usize::MAX).saturating_sub(used);
        let Some(item) = chain_tx::eth_lines::item_for(head.number, &events, d.delivered, room) else {
            return Ok(None);
        };
        let bytes = item.system_item();
        let all: Vec<Vec<u8>> = before.iter().cloned().chain([bytes.clone()]).collect();
        match with_votes_view(parent, step, &all, inp, |_, _| ()) {
            Ok(Ok(())) => Ok(Some(bytes)),
            Ok(Err(why)) => Err(format!("the block's SYSTEM refuses its ETH_EVENTS item: {why:?}")),
            Err(e) => Err(format!("{e:?}")),
        }
    }

    fn eth_part_inner(
        &self,
        shared: &Shared,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        tdh: &[Vec<u8>],
    ) -> Result<Vec<Vec<u8>>, String> {
        let rules = inp.sched.rules_at(slot).ok_or("a slot past the rule schedule")?;
        if !rules.eth_input() {
            return Ok(Vec::new());
        }
        let time = inp.sched.slot_start_ms(slot).ok_or("a slot past the rule schedule")?;
        let round = attest::round_of(time);
        let sums = &*self.sigs;
        let picked = with_step_view(parent, step, inp, |view, c8| {
            super::eth_attest::pool(shared).pick(view, c8.rosters, rules, round, time, sums, c8.bls)
        })
        .map_err(|e| format!("{e:?}"))?;
        let mut items: Vec<Vec<u8>> = picked.iter().map(EthHeadAttest::system_item).collect();
        while !items.is_empty() {
            let all: Vec<Vec<u8>> = tdh.iter().chain(items.iter()).cloned().collect();
            let named = match with_votes_view(parent, step, &all, inp, |_, _| ()) {
                Ok(Ok(())) => break,
                Ok(Err(Invalid::System { item: Some(i), .. })) => usize::from(i).checked_sub(tdh.len()),
                _ => None,
            };
            match named.filter(|i| *i < items.len()) {
                Some(i) => {
                    tracing::info!("chain: an Ethereum head item the block for slot {slot} refuses is left out");
                    items.remove(i);
                }
                None => return Err("the block's SYSTEM refuses its Ethereum head items".to_string()),
            }
        }
        Ok(items)
    }

    fn tdh_v5_inner(
        &self,
        shared: &Shared,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        slot: u64,
        agree: &AgreeRules,
    ) -> Result<TdhPart, String> {
        let time = inp.sched.slot_start_ms(slot).ok_or("a slot past the rule schedule")?;
        let round = attest::round_of(time);
        let activation = inp.sched.entries().first().ok_or("an empty schedule")?.activation_time_ms / DAY_MS;
        let activation = u32::try_from(activation).map_err(|_| "a day past 2^32")?;
        let sums = &*self.sigs;
        let network_id = inp.sched.rules_at(slot).ok_or("a slot past the rule schedule")?.network_id;
        let picked = with_step_view(parent, step, inp, |view, c8| {
            let current = typed::get::<Meta, _>(view, &keys::meta()).map_err(|e| format!("{e:?}"))?.tdh_cycle_current;
            let next = if current == 0 { activation } else { current.saturating_add(1) };
            let Some(window) = attest::window_of(current, activation, agree.pending_days) else {
                return Ok((Vec::new(), next));
            };
            let mut pool = super::attest::pool(shared);
            let picked = pool.pick(view, c8.rosters, round, agree, window, time, next, sums, c8.bls, &network_id);
            Ok::<_, String>((picked, next))
        })
        .map_err(|e| format!("{e:?}"))??;
        let (attests, next) = picked;
        let mut part = TdhPart { attests: attests.iter().map(TdhAttest::system_item).collect(), ..TdhPart::default() };
        if !agree.gated() {
            return Ok(part);
        }
        // The root past the bar this round after the block's attestations.
        // An attestation item the block's view refuses is left out alone,
        // with a note, and the rest tried again (the pick checked each
        // aggregate, so this is a state the pool didn't know); one the
        // refusal names no item of leaves them all out.
        let mut passing;
        loop {
            passing = with_votes_view(parent, step, &part.attests, inp, |view, _| attest::passing(view, next, round));
            let named = match &passing {
                Ok(Ok(Ok(_))) => break,
                Ok(Err(Invalid::System { item: Some(i), .. })) => Some(usize::from(*i)),
                _ => None,
            };
            if part.attests.is_empty() {
                break;
            }
            self.note(Note::TdhLeftOut { slot, why: format!("an attestation item: {passing:?}") });
            match named.filter(|i| *i < part.attests.len()) {
                Some(i) => {
                    part.attests.remove(i);
                }
                None => part.attests.clear(),
            }
        }
        let root = match passing {
            Ok(Ok(Ok(Some(p)))) => p.day_root,
            Ok(Ok(Ok(None))) => return Ok(part),
            other => return Err(format!("the passing root of TDH day {next}: {other:?}")),
        };
        // Passed already, before this block's attestations: the apply may
        // go first for SYSTEM's room.
        part.passed_before = with_step_view(parent, step, inp, |view, _| attest::passing(view, next, round))
            .ok()
            .and_then(Result::ok)
            .flatten()
            .is_some_and(|p| p.day_root == root);
        let own = self.daily.day(next).filter(|d| attest::day_root(&d.item) == root);
        part.apply = match &own {
            Some(d) => Some(d.item),
            None => super::attest::pool(shared).item(&root),
        };
        part.own = own;
        Ok(part)
    }

    /// Day `d`'s lists held for the block's execution, the last day's kept
    /// for the next build: `None` when they don't give its item's roots,
    /// which the daily path's checks never let happen.
    fn lists_of(&self, d: &OwnDay) -> Option<Arc<chain_exec::tdh::HeldLists>> {
        let day = d.item.cycle_day;
        let mut kept = self.beside.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((_, h)) = kept.as_ref().filter(|(k, _)| *k == d.item) {
            return Some(h.clone());
        }
        let want = chain_exec::tdh::DayLists::of(day, &d.item.record());
        let held = Arc::new(crate::engine::ahead::one_day(day, d.lists.clone(), &want)?);
        *kept = Some((d.item, held.clone()));
        Some(held)
    }

    /// This node's own TDH day for the block, when it is due: the next day
    /// to apply (5.3), once the daily path has it and the block's time is
    /// past that day's `tdhApplyFromMs`.
    fn own_day(&self, parent: &Parent<'_>, inp: &Inputs<'_, Native>, slot: u64) -> Result<Option<Arc<OwnDay>>, String> {
        let rules = inp.sched.rules_at(slot).ok_or("a slot past the rule schedule")?;
        let time = inp.sched.slot_start_ms(slot).ok_or("a slot past the rule schedule")?;
        let activation = inp.sched.entries().first().ok_or("an empty schedule")?.activation_time_ms;
        let activation_day = u32::try_from(activation / DAY_MS).map_err(|_| "a day past 2^32")?;
        let current =
            typed::get::<Meta, _>(parent.state, &keys::meta()).map_err(|e| format!("{e:?}"))?.tdh_cycle_current;
        let next = if current == 0 { activation_day } else { current.saturating_add(1) };
        // A day worked out again that a block's item differed from goes in
        // no block of this node's until one matches it (Daily::proposable).
        if !self.daily.proposable(next) {
            return Ok(None);
        }
        Ok(self.daily.day(next).filter(|own| time >= own.item.earliest_ms(u64::from(rules.tdh_apply_from_ms))))
    }

    /// `assemble_as` for `key_id`, the maker's key, with the repairs: the
    /// contents built, how many repairs.
    #[allow(clippy::too_many_arguments)]
    fn assembled<S: Store + Send>(
        &self,
        cx: &mut Cx<'_, Engine<S, Peer>>,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        key_id: &B32,
        reveal: [u8; 96],
        mut c: Contents,
        slot: u64,
        maker: Maker,
    ) -> Option<(chain_block::propose::Unsigned, Contents, usize)> {
        if let Some(inbox) = &self.storage {
            let early = || {
                let now = self.time.as_ref().map_or(cx.now.ms, |t| t.now_ms());
                let start = self.sched.slot_start_ms(slot)?;
                let send = u64::from(self.sched.rules_at(slot)?.block_send_ms);
                (now >= start && now - start < send / 2).then_some(())
            };
            if maker == Maker::Proposer && cx.now.may_sign && *key_id == step.proposer().key_id && early().is_some() {
                if let Some((block, with_store)) = inbox.assemble(cx.chain, parent, inp, step, reveal, &c) {
                    return Some((block, with_store, 0));
                }
            }
        }
        for repairs in 0..=REPAIRS + 1 {
            if repairs == REPAIRS + 1 {
                c = Contents::default();
            }
            match ordered::run(cx.chain.tree(), cx.chain.store(), parent, step.slot(), inp, &c.txs, |order| match order
            {
                None => assemble_as(parent, step.clone(), key_id, reveal, &c, inp),
                Some(o) => chain_block::propose::assemble_ordered_as(
                    parent,
                    step.clone(),
                    key_id,
                    reveal,
                    &c,
                    &Inputs { rosters: o.rosters, ..*inp },
                    o.timeline,
                    o.opening,
                    o.archive,
                ),
            }) {
                Ok(Ok(u)) => return Some((u, c, repairs)),
                Ok(Err(why)) => {
                    self.note(Note::LeftOut { slot, why });
                    if let Some((section, item, reject)) = refused_item(&c, why) {
                        cx.refused(slot, section, &item, reject);
                    }
                    // An attestation item the block refused is left out of
                    // this build alone (`leave_out`). The pool keeps the
                    // claim: its next pick checks the aggregate and, if it
                    // fails, each signature, and lets go of the bad ones
                    // only (`AttestPool::pick`), never the honest.
                    // Even the block with its BlockContext alone refused:
                    // no block. Else the item it names left out, or, when it
                    // names none to leave out, the bare block next.
                    if c == Contents::default() {
                        self.said(maker, Note::Failed { slot, why: format!("a block its own run refuses: {why:?}") });
                        return None;
                    }
                    if !leave_out(&mut c, why) {
                        c = Contents::default();
                    }
                }
                Err(e) => {
                    self.said(maker, Note::Failed { slot, why: format!("{e:?}") });
                    return None;
                }
            }
        }
        None
    }

    /// Whether `slot` is this node's to back up by the epoch's plan
    /// (8.2); `None` with no plan held.
    fn backup_ours(&self, shared: &Shared, slot: u64) -> Option<bool> {
        let plan = self.sched.epoch(slot).and_then(|e| shared.plans.get(&e))?;
        Some(plan.own_backups.iter().any(|(s, _)| *s == slot))
    }

    /// The slot's backup times (8.2): `None` when it has no backup time,
    /// before rule version 4, with backupDelayMs 0, or at an epoch's first
    /// slot (`committees::backup_delay_at`).
    fn backup_times(&self, slot: u64) -> Option<BackupTimes> {
        let first = self.sched.epoch_first_slot(self.sched.epoch(slot)?)?;
        let delay = committees::backup_delay_at(self.sched.rules_at(first)?, first, slot);
        (delay > 0).then_some(())?;
        let start = self.sched.slot_start_ms(slot)?;
        Some(BackupTimes { start, delay, deadline_ms: self.sched.rules_at(slot)?.vote_deadline_ms })
    }

    /// The backup duty at `slot` (the module doc): its step from the
    /// slot's start, its decision at `backupDelayMs` once a pass judged the
    /// inbox from then, and its block. Gives when it is next due, `u64::MAX`
    /// when it is done with the slot.
    fn backup_turn<S: Store + Send>(
        &mut self,
        cx: &mut Cx<'_, Engine<S, Peer>>,
        shared: &mut Shared,
        slot: u64,
    ) -> u64 {
        if self.backup_done == Some(slot) {
            return u64::MAX;
        }
        let Some(t) = self.backup_times(slot) else {
            self.backup_done = Some(slot);
            return u64::MAX;
        };
        let planned = self.backup_ours(shared, slot);
        if planned == Some(false) {
            self.backup_done = Some(slot);
            return u64::MAX;
        }
        // The kill switch: said once for a slot the plan gives an own key
        // as backup, at the slot's start.
        if !(self.backup_on)() {
            self.backup_done = Some(slot);
            let plan = self.sched.epoch(slot).and_then(|e| shared.plans.get(&e));
            if let Some(key) = plan.and_then(|p| p.own_backups.iter().find(|(s, _)| *s == slot).map(|(_, k)| *k)) {
                self.note(Note::Backup { slot, key, did: BackupDid::Skipped(BackupSkip::SwitchedOff) });
            }
            return u64::MAX;
        }
        let now = cx.now.ms;
        let chain = cx.chain;
        let tree = chain.tree();
        let head = tree.head();
        let head_slot = match chain.at_head(|parent, _| parent.slot) {
            Ok(s) => s,
            Err(e) => {
                cx.halt(e);
                return u64::MAX;
            }
        };
        // The step on the head from the slot's start, while the head's chain
        // holds no block at the slot; again when the head moves.
        let stale = self.backup_ahead.as_ref().is_none_or(|a| a.slot != slot || a.parent != head);
        if head_slot < slot && stale {
            let ahead = chain.at_head(|parent, inp| {
                let step = slot_step(parent, slot, inp).ok()?;
                Some(Ahead { parent: parent.root, slot, step })
            });
            self.backup_ahead = match ahead {
                Ok(a) => a,
                Err(e) => {
                    cx.halt(e);
                    return u64::MAX;
                }
            };
        }
        let step = self.backup_ahead.as_ref().filter(|a| a.slot == slot && a.parent == head).map(|a| &a.step);
        let named = step.and_then(|s| s.backup()).map(|b| b.key_id).filter(|k| shared.signer.key(k).is_some());
        // The key the note names: the step's, else the plan's.
        let key = named.or_else(|| {
            let plan = self.sched.epoch(slot).and_then(|e| shared.plans.get(&e))?;
            plan.own_backups.iter().find(|(s, _)| *s == slot).map(|(_, k)| *k)
        });
        if now < t.at() {
            return t.at();
        }
        let inbound = cx.inbound();
        let proposer = step.map(|s| s.proposer().key_id);
        let mut seen = BackupSeen {
            into_slot_ms: now.saturating_sub(t.start),
            backup_delay_ms: t.delay,
            vote_deadline_ms: t.deadline_ms,
            blocks_judged: inbound.blocks_judged_ms >= t.at(),
            head_has_block: head_slot >= slot,
            // A valid block of the slot by its proposer alone, in the tree
            // on any branch (8.2): a proposer copy with
            // no verdict, waiting for a TDH day, its parent or its copy
            // check, silences nothing, so a TDH day holding the proposer's
            // block across the network leaves the slot its backup.
            proposer_copy: proposer.is_some_and(|p| !chain.maker_blocks(slot, &p).is_empty()),
            witness: false,
            slot_ms: self.sched.rules_at(slot).map_or(0, |r| r.slot_ms),
            since_heard_ms: now.saturating_sub(inbound.last_vote_ms.max(inbound.last_block_ms)),
            followed_before: self.followed_from.is_some_and(|f| f < slot),
            named: named.is_some(),
        };
        // The votes' read is the costly one: only for a block it would make
        // otherwise, within the witness's wait. The block they name is asked
        // of peers.
        let witness_until = t.at().saturating_add(BACKUP_WITNESS_MS);
        if backup_call(&seen) == BackupCall::Make && now < witness_until {
            if let Some(named_head) = step.and_then(|s| self.votes_elsewhere(chain, s, slot)) {
                seen.witness = true;
                cx.fetch(named_head);
            }
        }
        let call = backup_call(&seen);
        let note = |did: BackupDid| key.map(|key| Note::Backup { slot, key, did });
        match call {
            BackupCall::Wait => return now.saturating_add(1).min(t.deadline()),
            BackupCall::Off => {}
            BackupCall::NotNeeded => {
                let block = block_at(tree, head, slot).unwrap_or(head);
                let after_ms = cx.choice.fc().block(&block).map(|b| b.arrival_ms.saturating_sub(t.start));
                if let Some(n) = note(BackupDid::NotNeeded { block, after_ms }) {
                    self.note(n);
                }
            }
            BackupCall::Skip(why) => {
                if let Some(n) = note(BackupDid::Skipped(why)) {
                    self.note(n);
                }
            }
            BackupCall::Make => {
                let (Some(key), Some(ahead)) = (named, self.backup_ahead.take()) else {
                    return u64::MAX;
                };
                self.backup_done = Some(slot);
                let fin = cx.choice.fc().finalized();
                let floor = cx.choice.fc().block(&fin.root).map(|b| b.slot);
                if below_final(&mut self.below_final, slot, head_slot, fin.root, floor).0 {
                    self.said(Maker::Backup(key), Note::BelowFinal { slot, parent_slot: head_slot, final_slot: 0 });
                    return u64::MAX;
                }
                // Sent before voteDeadlineMs, or not at all.
                let send_by = t.deadline().saturating_sub(1);
                // The switch slot, as the proposer's build reads it: below
                // it the backup's block carries no TDH day either.
                let x = chain.tdh_from();
                // A backup's notes keep no times (`said`): no proposer's
                // turn line reads them.
                let built = chain.at_head(|parent, inp| {
                    if parent.root != ahead.parent {
                        return None;
                    }
                    let (maker, timing) = (Maker::Backup(key), Timing::default());
                    self.build(cx, shared, parent, inp, slot, ahead.step, send_by, x, maker, timing)
                });
                match built {
                    Ok(Some((block, root))) => {
                        let bytes = block.encode();
                        self.out.publish(&bytes);
                        cx.import(BlockCopy { bytes, from: Peer::Own, received_ms: now });
                        shared.proposed = Some((slot, root));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        self.said(Maker::Backup(key), Note::Failed { slot, why: format!("{e:?}") });
                        cx.halt(e);
                    }
                }
                return u64::MAX;
            }
        }
        self.backup_done = Some(slot);
        u64::MAX
    }

    /// The head this node doesn't hold that vote pieces for `slot` name
    /// with a third of `W_s` or more, if one does (8.2's witness): the
    /// slot's committees, as `step` draws them, weigh each piece's signers,
    /// each seat once a head. The pieces are the vote shell's, checked.
    fn votes_elsewhere<S: Store + Send>(&self, chain: &Engine<S, Peer>, step: &StepAhead, slot: u64) -> Option<B32> {
        let pieces: Vec<_> = self.held.pieces().into_iter().filter(|p| p.vote.slot == slot).collect();
        if pieces.is_empty() {
            return None;
        }
        let mut seats: BTreeMap<B32, BTreeSet<(u16, usize)>> = BTreeMap::new();
        for p in &pieces {
            if chain.holds(&p.vote.head) {
                continue;
            }
            let at = seats.entry(p.vote.head).or_default();
            at.extend(p.counts.iter().enumerate().filter(|(_, n)| **n > 0).map(|(i, _)| (p.committee, i)));
        }
        if seats.is_empty() {
            return None;
        }
        let heavy = chain.at_head(|parent, inp| {
            with_step_view(parent, step, inp, |view, c8| {
                let sc = committees::of_slot(view, c8, slot)?;
                let w_s = u128::from(committees::slot_weight(view, c8, slot)?);
                let day = c8.sched.cycle_day(slot).and_then(|d| u32::try_from(d).ok());
                let day = day.ok_or(chain_exec::ExecError::Invariant("a slot past the rule schedule"))?;
                for (head, at) in &seats {
                    let mut w = 0u128;
                    for (c, i) in at {
                        if let Some(&index) = sc.members.get(usize::from(*c)).and_then(|m| m.get(*i)) {
                            w += u128::from(c8.rosters.entry(day, index)?.weight);
                        }
                    }
                    if w_s > 0 && w * 3 >= w_s {
                        return Ok(Some(*head));
                    }
                }
                Ok::<Option<B32>, chain_exec::ExecError>(None)
            })
        });
        // A read that fails says nothing against the block: the other
        // gates still hold.
        match heavy {
            Ok(Ok(Ok(head))) => head,
            _ => None,
        }
    }
}

/// The block at `slot` on the chain of `head`, walking back by parents
/// through the tree; `None` when there is none.
fn block_at(tree: &crate::engine::tree::Tree, head: B32, slot: u64) -> Option<B32> {
    let mut r = head;
    loop {
        let h = tree.get(&r)?;
        if h.record.slot == slot {
            return Some(r);
        }
        if h.record.slot < slot {
            return None;
        }
        r = h.record.parent;
    }
}

/// The picked item `why` names, for the pool (`Cx::refused`): an AUTH or
/// FAULTS item, or the transaction refused at its place, with its section
/// and the refusal. Not the transactions after it, which the build leaves
/// out only because they may lean on it.
fn refused_item(c: &Contents, why: Invalid) -> Option<(u16, Vec<u8>, Reject)> {
    match why {
        Invalid::Auth(r) => c.auth.get(usize::from(r.item)).map(|i| (SECTION_AUTH, i.clone(), r.reject)),
        Invalid::Faults(r) => c.faults.get(usize::from(r.item)).map(|i| (SECTION_FAULTS, i.clone(), r.reject)),
        Invalid::Tx { item, reject } => c.txs.get(usize::from(item)).map(|i| (SECTION_TXS, i.clone(), reject)),
        _ => None,
    }
}

/// The contents without what `why` names; `false` when it names nothing
/// the contents can leave out.
fn leave_out(c: &mut Contents, why: Invalid) -> bool {
    match why {
        // The item it names, or every one when it names none: an apply
        // that the attestations left no longer carry past the bar is left
        // out at the next build.
        Invalid::System { item: Some(i), .. } => drop_at(&mut c.system, i),
        Invalid::System { item: None, .. } => c.system.clear(),
        Invalid::Votes(_) | Invalid::End(_) => c.votes.clear(),
        Invalid::Auth(r) => drop_at(&mut c.auth, r.item),
        Invalid::Faults(r) => drop_at(&mut c.faults, r.item),
        // A transaction after a refused one may lean on it (a nonce): the
        // ones before it stay.
        Invalid::Tx { item, .. } => c.txs.truncate(usize::from(item)),
        Invalid::SlotNotAboveParent(_) | Invalid::Block(_) | Invalid::NotProposer | Invalid::Reveal => return false,
    }
    true
}

fn drop_at(v: &mut Vec<Vec<u8>>, i: u16) {
    if usize::from(i) < v.len() {
        v.remove(usize::from(i));
    } else {
        v.clear();
    }
}

/// What the pool may pick: AUTH and FAULTS within their caps and
/// `consensus` bytes together, TXS within its cap and `txs` bytes.
fn room_of(rules: &Rules, consensus: u64, txs: u64) -> Room {
    let cap = |id| {
        let c = rules.section_cap(id);
        Cap { items: u32::from(c.max_items), bytes: u64::from(c.max_bytes) }
    };
    let t = rules.section_cap(SECTION_TXS);
    Room {
        auth: cap(SECTION_AUTH),
        faults: cap(SECTION_FAULTS),
        consensus_bytes: consensus,
        txs: Budget { items: u32::from(t.max_items), bytes: txs.min(u64::from(t.max_bytes)), ru: t.max_ru },
    }
}

/// One build's verdicts of VOTES' check 7 (8.3), over the node's BLS. The
/// build's merges check each item they carry, and `assembled` runs the
/// block up to five times, each run checking every carried item again:
/// `verify_counted` and `verify_sum` are answered once a build and kept,
/// keyed by the keccak256 of all they read, so an answer is reused only for
/// the same question. Everything else goes to the node's BLS as it is.
struct Verdicts<'a> {
    bls: &'a dyn Bls,
    answers: RefCell<BTreeMap<B32, Counted>>,
    made: Cell<usize>,
    kept: Cell<usize>,
}

impl<'a> Verdicts<'a> {
    fn new(bls: &'a dyn Bls) -> Verdicts<'a> {
        Verdicts { bls, answers: RefCell::new(BTreeMap::new()), made: Cell::new(0), kept: Cell::new(0) }
    }

    /// The answer kept under `key`, or `f`'s, kept.
    fn answer(&self, key: B32, f: impl FnOnce() -> Counted) -> Counted {
        if let Some(&a) = self.answers.borrow().get(&key) {
            self.kept.set(self.kept.get() + 1);
            return a;
        }
        self.made.set(self.made.get() + 1);
        let a = f();
        self.answers.borrow_mut().insert(key, a);
        a
    }
}

impl Bls for Verdicts<'_> {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        self.bls.decodes_pubkey(pubkey)
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        self.bls.decodes_signature(sig)
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        self.bls.verify_pop(digest, pubkey, pop)
    }

    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let mut asked = Vec::with_capacity(9 + 32 + 50 * keys.len() + 96);
        asked.extend_from_slice(b"counted");
        asked.extend_from_slice(digest);
        for (k, n) in keys {
            asked.extend_from_slice(*k);
            asked.extend_from_slice(&n.to_be_bytes());
        }
        asked.extend_from_slice(sig);
        self.answer(keccak256(&asked), || self.bls.verify_counted(digest, keys, sig))
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        self.bls.key_sum(start, keys)
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        let asked = [b"sum".as_slice(), digest, sum, sig].concat();
        self.answer(keccak256(&asked), || self.bls.verify_sum(digest, sum, sig))
    }

    // The notices a fix and a kind-3 FAULTS item give in the build's runs
    // go to the node's BLS, as they did before the build kept verdicts.
    fn keep_roster(&self, keys: &[[u8; 48]]) {
        self.bls.keep_roster(keys)
    }

    fn keep_foreign(&self, keys: &[[u8; 48]]) {
        self.bls.keep_foreign(keys)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A warning about a committed head's events is said once a head: not
    /// again for the same head, and again for the next.
    #[test]
    fn a_heads_events_warning_is_said_once_a_head() {
        let latch = Mutex::new(None);
        assert!(once(&latch, 1_056));
        assert!(!once(&latch, 1_056));
        assert!(!once(&latch, 1_056));
        assert!(once(&latch, 1_088));
        assert!(!once(&latch, 1_088));
        assert_eq!(*latch.lock().unwrap(), Some(1_088));
    }

    /// A BLS that counts its checks, and passes only signatures of 1s.
    #[derive(Default)]
    struct Counting {
        checks: Cell<usize>,
    }

    impl Bls for Counting {
        fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
            true
        }
        fn decodes_signature(&self, _: &[u8; 96]) -> bool {
            true
        }
        fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
            true
        }
        fn verify_counted(&self, _: &B32, _: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
            self.checks.set(self.checks.get() + 1);
            if *sig == [1; 96] {
                Counted::Verifies
            } else {
                Counted::Fails
            }
        }
        fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
            None
        }
        fn verify_sum(&self, _: &B32, _: &[u8; 48], sig: &[u8; 96]) -> Counted {
            self.checks.set(self.checks.get() + 1);
            if *sig == [1; 96] {
                Counted::Verifies
            } else {
                Counted::Fails
            }
        }
        fn keep_roster(&self, _: &[[u8; 48]]) {}
        fn keep_foreign(&self, _: &[[u8; 48]]) {}
    }

    /// The floor: a head below the finalized checkpoint's block skips the
    /// slot, noted once a checkpoint; a head on it or above, or a floor not
    /// known, builds.
    #[test]
    fn a_head_below_the_finalized_block_skips_the_slot() {
        let mut noted = None;
        let (fin, later) = ([3; 32], [4; 32]);
        assert_eq!(
            below_final(&mut noted, 41, 8, fin, Some(16)),
            (true, Some(Note::BelowFinal { slot: 41, parent_slot: 8, final_slot: 16 }))
        );
        assert_eq!(below_final(&mut noted, 42, 8, fin, Some(16)), (true, None), "noted once");
        assert_eq!(
            below_final(&mut noted, 43, 8, later, Some(24)),
            (true, Some(Note::BelowFinal { slot: 43, parent_slot: 8, final_slot: 24 })),
            "a new checkpoint is noted again"
        );
        assert_eq!(below_final(&mut noted, 44, 24, later, Some(24)), (false, None), "on the finalized block");
        assert_eq!(below_final(&mut noted, 45, 30, later, Some(24)), (false, None), "above it");
        assert_eq!(below_final(&mut noted, 46, 8, later, None), (false, None), "no floor known");
    }

    /// A backup's view at 15.2 s with every gate open.
    fn open() -> BackupSeen {
        BackupSeen {
            into_slot_ms: 15_200,
            backup_delay_ms: 15_000,
            vote_deadline_ms: 17_000,
            blocks_judged: true,
            head_has_block: false,
            proposer_copy: false,
            witness: false,
            slot_ms: 30_000,
            since_heard_ms: 400,
            followed_before: true,
            named: true,
        }
    }

    #[test]
    fn the_backup_makes_its_block_only_when_every_gate_is_open() {
        // 8.2's duty as a pure function. Must fail: signing before
        // backupDelayMs or at or after voteDeadlineMs, with the slot's
        // block on the head's chain, while it holds a valid block of the
        // slot by its proposer, before a pass judged the inbox from
        // backupDelayMs, or past any other gate.
        assert_eq!(backup_call(&open()), BackupCall::Make);
        let with = |f: &dyn Fn(&mut BackupSeen)| {
            let mut s = open();
            f(&mut s);
            backup_call(&s)
        };
        assert_eq!(with(&|s| s.backup_delay_ms = 0), BackupCall::Off, "no backup time");
        assert_eq!(with(&|s| s.into_slot_ms = 14_999), BackupCall::Wait, "before backupDelayMs");
        assert_eq!(with(&|s| s.into_slot_ms = 15_000), BackupCall::Make, "at backupDelayMs");
        assert_eq!(with(&|s| s.into_slot_ms = 16_999), BackupCall::Make, "just before the deadline");
        assert_eq!(with(&|s| s.into_slot_ms = 17_000), BackupCall::Skip(BackupSkip::Late), "at the deadline");
        assert_eq!(with(&|s| s.head_has_block = true), BackupCall::NotNeeded);
        assert_eq!(
            with(&|s| (s.head_has_block, s.into_slot_ms) = (true, 18_000)),
            BackupCall::NotNeeded,
            "a block on the head's chain says so after the deadline too"
        );
        assert_eq!(with(&|s| s.blocks_judged = false), BackupCall::Wait, "the inbox not judged since 15 s");
        assert_eq!(with(&|s| s.proposer_copy = true), BackupCall::Skip(BackupSkip::ProposerCopy));
        // The witness waits until 1 s past backupDelayMs, then the block
        // is made unless a valid block of the slot by its proposer is
        // held by then (8.2).
        assert_eq!(with(&|s| s.witness = true), BackupCall::Wait, "15.2 s, the witness");
        assert_eq!(with(&|s| (s.witness, s.into_slot_ms) = (true, 15_999)), BackupCall::Wait);
        assert_eq!(with(&|s| (s.witness, s.into_slot_ms) = (true, 16_000)), BackupCall::Make);
        assert_eq!(
            with(&|s| (s.witness, s.proposer_copy) = (true, true)),
            BackupCall::Skip(BackupSkip::ProposerCopy),
            "a valid proposer block held by then"
        );
        // Liveness: a valid block or a checked vote piece within the last
        // two slot lengths. Slot s - 1 on time, its committee voting early,
        // about 1 s in, and slot s empty: at 15.2 s into s the last thing
        // heard is about 44 s old, and the backup of s fires.
        assert_eq!(with(&|s| s.since_heard_ms = 44_200), BackupCall::Make, "one empty slot after a timely one");
        assert_eq!(with(&|s| s.since_heard_ms = 60_000), BackupCall::Make, "two slots exactly");
        assert_eq!(with(&|s| s.since_heard_ms = 60_001), BackupCall::Skip(BackupSkip::Quiet));
        assert_eq!(with(&|s| s.followed_before = false), BackupCall::Skip(BackupSkip::NotFollowed));
        assert_eq!(with(&|s| s.named = false), BackupCall::Skip(BackupSkip::NotNamed));
    }

    #[test]
    fn a_backups_build_notes_as_the_backups() {
        // A backup's build says what it did as the backup's (Note::Backup),
        // never as a proposer's turn; a proposer's as before.
        struct NoSums;
        impl SigSum for NoSums {
            fn sum(&self, _: &[&[u8; 96]]) -> Option<[u8; 96]> {
                None
            }
        }
        struct NoPieces;
        impl HeldPieces for NoPieces {
            fn pieces(&self) -> Vec<CommitteeAggregate> {
                Vec::new()
            }
        }
        struct NoPublish;
        impl Publish for NoPublish {
            fn publish(&mut self, _: &[u8]) {}
        }
        let notes = Arc::new(Mutex::new(Vec::new()));
        let p = Proposer::new(
            Arc::new(Schedule::new(vec![], [0; 32])),
            Arc::new(crate::engine::daily::GivenDays::new()),
            Arc::new(NoSums),
            Arc::new(NoPieces),
            Box::new(NoPublish),
            notes.clone(),
        );
        let k = [7; 32];
        p.said(Maker::Backup(k), Note::Late { slot: 5, times: Box::default() });
        p.said(Maker::Backup(k), Note::SignRefused { slot: 5, why: "a second digest".into() });
        p.said(Maker::Backup(k), Note::Ahead { slot: 6 });
        p.said(Maker::Proposer, Note::Late { slot: 5, times: Box::default() });
        let got = notes.lock().unwrap().clone();
        assert_eq!(
            got,
            vec![
                Note::Backup { slot: 5, key: k, did: BackupDid::Skipped(BackupSkip::Late) },
                Note::Backup { slot: 5, key: k, did: BackupDid::Refused("a second digest".into()) },
                Note::Ahead { slot: 6 },
                Note::Late { slot: 5, times: Box::default() },
            ]
        );
    }

    #[test]
    fn a_builds_verdicts_answer_each_question_once() {
        // The same check asked again is answered from the build's
        // verdicts; a check that differs in its digest, a key, a count or
        // the signature is asked of the node's BLS.
        let node = Counting::default();
        let v = Verdicts::new(&node);
        let (k1, k2) = ([7u8; 48], [8u8; 48]);
        let keys = [(&k1, 1u16), (&k2, 3)];
        assert_eq!(v.verify_counted(&[1; 32], &keys, &[1; 96]), Counted::Verifies);
        assert_eq!(v.verify_counted(&[1; 32], &keys, &[1; 96]), Counted::Verifies);
        assert_eq!((node.checks.get(), v.made.get(), v.kept.get()), (1, 1, 1));
        assert_eq!(v.verify_counted(&[1; 32], &keys, &[2; 96]), Counted::Fails);
        assert_eq!(v.verify_counted(&[2; 32], &keys, &[1; 96]), Counted::Verifies);
        assert_eq!(v.verify_counted(&[1; 32], &[(&k1, 1), (&k2, 4)], &[1; 96]), Counted::Verifies);
        assert_eq!(v.verify_counted(&[1; 32], &[(&k1, 1), (&k1, 3)], &[1; 96]), Counted::Verifies);
        assert_eq!((node.checks.get(), v.made.get(), v.kept.get()), (5, 5, 1));
        // A failed check is kept too.
        assert_eq!(v.verify_counted(&[1; 32], &keys, &[2; 96]), Counted::Fails);
        assert_eq!(v.verify_sum(&[1; 32], &k1, &[1; 96]), Counted::Verifies);
        assert_eq!(v.verify_sum(&[1; 32], &k1, &[1; 96]), Counted::Verifies);
        assert_eq!((node.checks.get(), v.kept.get()), (6, 3));
    }
}
