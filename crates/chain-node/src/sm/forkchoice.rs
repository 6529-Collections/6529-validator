//! Fork choice, forkChoiceVersion 1 (CHAIN-SPEC section 8.8), as a pure
//! state machine.
//!
//! The store picks the head a node builds on and votes for: LMD-GHOST from
//! the justified checkpoint over each key's latest vote, with the
//! viable-block filter, proposer boost, the equivocation discount and
//! unrealized justification, as consensus-specs v1.5.0 gives them on the
//! chain's daily rosters. The machine never reads chain state. The shell
//! gives it the time, each block's checkpoints, the votes and evidence that
//! 8.3's and 8.5's checks passed, each item of evidence as the keys
//! [`evidence_keys`] reads from its votes' roster lists, the release
//! checkpoint with its chain, and the weights of the justified checkpoint's
//! roster when the machine asks for them. A restart ([`restore`]) starts
//! from what the store last wrote ([`Saved`]).
//!
//! [`step`] takes the store and one event and returns the next store and
//! what the shell must do. Every map is ordered and no rule reads arrival
//! order, so two stores that hold the same values pick the same head.
//!
//! The head costs one pass over the held blocks, which the store keeps as
//! indices until a block comes or goes. Each block's own vote weight is
//! kept as votes arrive, and a branch's weight is the sum over its blocks,
//! which equals 8.8's walk from each latest vote's head. The viable blocks
//! are kept until the blocks, the epoch, `justified` or `finalized` change.
//! tests/forkchoice_size.rs measures it at 13,796 keys and 3,000 blocks.

use chain_tx::rules::Rules;
use chain_tx::B32;
use std::collections::{BTreeMap, BTreeSet};

pub use chain_tx::consensus::{ChainCheckpoint, ChainVote};

pub mod trace;

/// The machine's name in vectors.
pub const MACHINE: &str = "forkchoice";

/// A mark from the network lasts until `finalized.epoch` is at least this
/// many epochs past the epoch the node made it in (8.8).
pub const MARK_EXPIRY_EPOCHS: u64 = 4;

const ZERO: B32 = [0; 32];
const ZERO_CP: Cp = (0, ZERO);

/// A block's rank when field 6 names the slot's proposer (8.2, 8.8).
pub const RANK_PROPOSER: u8 = 0;
/// A block's rank when field 6 names the slot's backup (8.2 from rule
/// version 4).
pub const RANK_BACKUP: u8 = 1;

/// 8.8 step 2's time test for the boost, `late` ms after the block's
/// slot's start, under `v`, the values in force at the slot: within the
/// boost window, and for a backup's block (rank 1) at or after its floor,
/// `backupDelayMs - blockSendMs`, so an early backup never takes the
/// boost from the proposer's timely block (the reference's `timely`).
pub fn timely(v: &Values, rank: u8, late: u64) -> bool {
    late < v.window_ms() && (rank == RANK_PROPOSER || late >= v.backup_floor_ms())
}

/// A checkpoint as the store orders it: by epoch, then by root as a
/// big-endian number.
type Cp = (u64, B32);

fn cp(c: ChainCheckpoint) -> Cp {
    (c.epoch, c.root)
}

fn chain(c: Cp) -> ChainCheckpoint {
    ChainCheckpoint { epoch: c.0, root: c.1 }
}

/// The values fork choice reads from one rule set (3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Values {
    /// `voteDeadlineMs`.
    pub vote_deadline_ms: u32,
    /// `proposerBoostWindowBps`.
    pub proposer_boost_window_bps: u16,
    /// `proposerBoostPct`.
    pub proposer_boost_pct: u16,
    /// 2.7's age bound for a restart, `leaseMs - activeWindowMs`; `None`
    /// checks no age (the traces that don't test it).
    pub restart_age_bound_ms: Option<u64>,
    /// `backupDelayMs` (8.2 from rule version 4): 0 with no backup.
    pub backup_delay_ms: u32,
    /// `blockSendMs`, which with `backup_delay_ms` gives a backup's block
    /// its boost floor (8.8). The traces give it only with a backup.
    pub block_send_ms: u32,
}

impl Values {
    /// The boost window: `floor(voteDeadlineMs x proposerBoostWindowBps /
    /// 10,000)` ms after the slot's start.
    pub fn window_ms(&self) -> u64 {
        u64::from(self.vote_deadline_ms) * u64::from(self.proposer_boost_window_bps) / 10_000
    }

    /// The backup's boost floor (8.8 step 2): a block of rank 1 is boosted
    /// only from `backupDelayMs - blockSendMs` ms after its slot's start
    /// (the reference's `backup_floor`). 3.2 holds `backupDelayMs` above
    /// `blockSendMs` where it is above 0.
    pub fn backup_floor_ms(&self) -> u64 {
        u64::from(self.backup_delay_ms.saturating_sub(self.block_send_ms))
    }
}

impl From<&Rules> for Values {
    fn from(r: &Rules) -> Values {
        Values {
            vote_deadline_ms: r.vote_deadline_ms,
            proposer_boost_window_bps: r.proposer_boost_window_bps,
            proposer_boost_pct: r.proposer_boost_pct,
            restart_age_bound_ms: Some(r.lease_ms.saturating_sub(r.active_window_ms)),
            backup_delay_ms: r.backup_delay(),
            block_send_ms: r.block_send_ms,
        }
    }
}

/// The slot clock (3.4) and the values in force at a slot. The shell
/// implements it with chain-tx's `Schedule`. Before the schedule's first
/// slot it gives slot 0.
pub trait SlotClock {
    /// `slotAt(t)`: the slot in progress at time `t_ms`.
    fn slot_at(&self, t_ms: u64) -> u64;
    /// `slotStart(s)`.
    fn slot_start(&self, slot: u64) -> u64;
    /// `epoch(s)`.
    fn epoch(&self, slot: u64) -> u64;
    /// `firstSlot(e)`: the first slot of epoch `e`.
    fn first_slot(&self, epoch: u64) -> u64;
    /// The fork choice values in force at `slot`.
    fn values(&self, slot: u64) -> Values;
}

/// A clock of fixed slots from `genesis_ms`, one schedule entry: the
/// traces' clock, and the tests'.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedClock {
    pub genesis_ms: u64,
    pub slot_ms: u64,
    pub slots_per_epoch: u64,
    pub values: Values,
}

impl SlotClock for FixedClock {
    fn slot_at(&self, t_ms: u64) -> u64 {
        t_ms.saturating_sub(self.genesis_ms).checked_div(self.slot_ms).unwrap_or(0)
    }

    fn slot_start(&self, slot: u64) -> u64 {
        slot.saturating_mul(self.slot_ms).saturating_add(self.genesis_ms)
    }

    fn epoch(&self, slot: u64) -> u64 {
        slot.checked_div(self.slots_per_epoch).unwrap_or(0)
    }

    fn first_slot(&self, epoch: u64) -> u64 {
        epoch.saturating_mul(self.slots_per_epoch)
    }

    fn values(&self, _slot: u64) -> Values {
        self.values
    }
}

/// A block as the shell hands it over: held as valid (2.8), with its
/// post-state's checkpoints and pulled-up pair, its FAULTS items and its
/// VOTES items. A checkpoint `(0, zero)` reads as `(0, anchor)`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewBlock {
    pub root: B32,
    pub slot: u64,
    pub parent: B32,
    /// When the node first held a copy that passed the copy check.
    pub arrival_ms: u64,
    /// The post-state's `Finality.currJustified`.
    pub justified: ChainCheckpoint,
    /// The post-state's `Finality.finalized`.
    pub finalized: ChainCheckpoint,
    /// What 8.4's step 1 would make `currJustified` if the block's epoch
    /// ended at its post-state.
    pub unrealized_justified: ChainCheckpoint,
    /// The same for `finalized`.
    pub unrealized_finalized: ChainCheckpoint,
    /// Each kind-1 FAULTS item, as the keys [`evidence_keys`] gives for it
    /// when the block is added.
    pub faults: Vec<Vec<B32>>,
    /// Each VOTES item, in the block's order.
    pub votes: Vec<Vote>,
    /// For the two-thirds guard only; the node leaves both false.
    pub two_thirds: TwoThirds,
    /// The block's rank (8.2, 8.8), as 2.8 step 2 found it: 0 when field 6
    /// names the slot's proposer, 1 when it names the slot's backup (from
    /// rule version 4). Only the boost reads it, when the block is added;
    /// no held block keeps it.
    pub rank: u8,
}

/// Whether more than two thirds of W justified a block's two justified
/// checkpoints. The simulator computes these for the two-thirds guard
/// ([`Options::two_thirds_guard`]); with the guard off the store ignores
/// them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TwoThirds {
    /// For the block's `justified`.
    pub justified: bool,
    /// For the block's `unrealized_justified`.
    pub unrealized_justified: bool,
}

/// A vote that 8.3's checks passed, from a block or the network: the
/// ChainVote and the keys with a positive count in it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Vote {
    pub vote: ChainVote,
    pub keys: Vec<B32>,
}

/// A vote day's roster list as evidence is read against it: each key it
/// carries, with the key's account.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RosterList {
    accounts: BTreeMap<B32, B32>,
}

impl FromIterator<(B32, B32)> for RosterList {
    /// A list from (key, account) pairs.
    fn from_iter<I: IntoIterator<Item = (B32, B32)>>(keys: I) -> RosterList {
        RosterList { accounts: keys.into_iter().collect() }
    }
}

impl RosterList {
    /// The account the list carries `key` under, if it carries it.
    pub fn account(&self, key: &B32) -> Option<B32> {
        self.accounts.get(key).copied()
    }
}

/// The keys an item of evidence of a double or surround vote marks (8.8's
/// evidence), each signer list read in the roster list of its own vote's
/// day, `None` for a list the node no longer holds. The shell calls it for
/// a block's FAULTS items and for evidence from the network, and gives the
/// store the keys it returns.
///
/// 1. A key in `a` is a signer only when `list_a` carries it, and the same
///    for `b`: on the wire the signers are indices into those lists. The
///    proven keys are the signers of both votes.
/// 2. Each proven key's account, as either list carries it, leaves fork
///    choice (D114): every key either list carries under one of those
///    accounts is marked too. An account found through one vote's day so
///    expands in the other's as well, as the Lean model's `marksOf_account`
///    and `marksOf_only` state it, and the reference's `marks_of` does.
/// 3. When either list is gone, nothing is proven and nothing is marked: a
///    double or surround vote needs both votes' signers. A mark made while
///    the list was held stays, since the store keeps its marks.
///
/// Rule 3 and rule 1's filter follow the spec lane's ruling on a dropped
/// list, which the Lean model at v5 has too: its `marksOf` is empty unless
/// both lists are held (`marksOf_gone`), `provenIn` keeps only the keys
/// both lists carry, and `marksOf_proven` marks a key both votes name when
/// both lists are held and carry it. Only CHAIN-SPEC 8.8's text
/// and its reference's `marks_of` lag: they still mark every key both votes
/// name, whatever the lists hold. No 8.9 trace tells the two
/// apart.
pub fn evidence_keys(a: &[B32], list_a: Option<&RosterList>, b: &[B32], list_b: Option<&RosterList>) -> Vec<B32> {
    let (Some(la), Some(lb)) = (list_a, list_b) else {
        return Vec::new();
    };
    let signers_a: BTreeSet<B32> = a.iter().filter(|k| la.accounts.contains_key(*k)).copied().collect();
    let proven: BTreeSet<B32> =
        b.iter().filter(|k| lb.accounts.contains_key(*k) && signers_a.contains(*k)).copied().collect();
    let accounts: BTreeSet<B32> = [la, lb].iter().flat_map(|l| proven.iter().filter_map(|k| l.account(k))).collect();
    let mut marked = proven;
    for list in [la, lb] {
        marked.extend(list.accounts.iter().filter(|(_, acct)| accounts.contains(*acct)).map(|(k, _)| *k));
    }
    marked.into_iter().collect()
}

/// The roster of the justified checkpoint's state: each key's slice, W, and
/// `slotsPerEpoch` in force at the checkpoint epoch's first slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Roster {
    pub w: u64,
    pub slots_per_epoch: u64,
    pub slices: BTreeMap<B32, u64>,
}

/// The release checkpoint (2.7, hook 9), with its block's slot and the
/// release chain: the headers the node fetched first, from the checkpoint
/// block back by `parentRoot` to the anchor. The shell checks the block's
/// state commitment before it hands the block over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub epoch: u64,
    pub root: B32,
    pub slot: u64,
    /// The release chain's roots, each with its slot: the checkpoint block
    /// and its ancestors above the anchor, or, for a store that held blocks
    /// when it walked, down to the first at or below its finalized block's
    /// slot (reason 5 refuses every block below that). While finalized's
    /// block is before `slot`, a block before `slot` must be one of them
    /// (L7).
    pub chain: BTreeMap<B32, u64>,
}

impl Release {
    /// `relCpAt(e)` (8.8), with `first_slot` epoch e's first slot: the
    /// release chain's checkpoint at e, the latest root, of the anchor at
    /// slot 0 and the chain, at or before that slot.
    pub fn checkpoint_at(&self, anchor: B32, first_slot: u64) -> B32 {
        let mut best = (0, anchor);
        for (&root, &slot) in &self.chain {
            if slot <= first_slot && slot >= best.0 {
                best = (slot, root);
            }
        }
        best.1
    }
}

/// The store's choices that are not CHAIN-SPEC's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Options {
    /// Option (b) of CHAIN-SPEC 8.8's capture case, for the simulator; the
    /// node never turns it on. The store moves `justified` or `finalized` to
    /// a checkpoint that conflicts with its `justified` only when more than
    /// two thirds of W justified that checkpoint ([`TwoThirds`]). Two
    /// checkpoints conflict when neither is on the other's chain
    /// (`onChain` both ways), so two checkpoints of one epoch on different
    /// blocks conflict.
    pub two_thirds_guard: bool,
}

/// What the node keeps on disk and a restart starts from (8.8): the four
/// checkpoints, the store's clock and its equivocators, each mark with its
/// source. A step asks for the write ([`Effect::Persist`]) when a
/// checkpoint or a mark changed or the clock moved to another slot, not on
/// every move of the clock. Fork choice reads its clock only through its
/// slot, so a clock written at each slot change keeps a restart's clock in
/// the slot the store last reached, which is what the rule needs. Writing
/// on every move would cost a write to disk on every message for a shell
/// that ticks before each one. A restart's downtime, read from this clock,
/// can so come out up to a slot longer than it was.
///
/// The marks are written only when one changed: a write for a new slot or
/// a checkpoint carries `marks: None`, and the shell keeps the marks it
/// last wrote. The shell must write each [`Effect::Persist`] no later than
/// it stores the block whose event asked for it, or with it in one atomic
/// write: [`restore`] reads no FAULTS again, so a block stored without the
/// write that holds its marks comes back from a restart without them.
///
/// A write's clock and its marks are one write, and land whole. [`restore`]
/// refuses a disk with a network mark made after its clock's epoch, a check
/// for damage this store adds and 8.8 has not, and it holds only then: a
/// shell that kept the marks in a file of their own and crashed between
/// the two writes, its clock left behind a mark's epoch, would be refused
/// a start.
///
/// The day unions' marks are written here too, for the store's own reads
/// between restarts alone. [`restore`] takes them from the shell's holding
/// ([`Disk::unions`]) and never from here, so the holding is their one
/// authority, and no order between its write and this one matters for
/// them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    pub justified: ChainCheckpoint,
    pub finalized: ChainCheckpoint,
    pub unrealized_justified: ChainCheckpoint,
    pub unrealized_finalized: ChainCheckpoint,
    /// The store's `timeMs`.
    pub time_ms: u64,
    /// Each marked key with each of its marks, ascending; `None` in a
    /// write where no mark changed since the last, and to [`restore`] for
    /// a store that holds none. The store keeps only the marks that decide
    /// a key's status: the chain mark alone, as it never ends, or else at
    /// most one network mark, the latest, as it ends last, a mark for each
    /// held block whose FAULTS items marked the key, and one for each day
    /// whose union holds it. Its equivocators are 8.8's. So K keys, B held
    /// blocks and D days in the fault window take at most K x (B + D + 1)
    /// entries, each a keyId and a source of at most 65 bytes. A block's
    /// FAULTS, 4,096 bytes, prove at most 298 roster keys, then their
    /// accounts' keys. A roster's 13,796 keys at launch, each marked once,
    /// are 13,796 entries, about 0.9 MB, and each held block or day union
    /// that marks them all again adds as much, until the prune that removes
    /// the block or the day's [`Event::UnionOut`].
    pub marks: Option<Vec<(B32, Mark)>>,
}

/// A held block as the store keeps it, checkpoints read with the anchor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlockInfo {
    pub slot: u64,
    pub parent: B32,
    /// The later of the block's arrival and its slot's start.
    pub arrival_ms: u64,
    pub justified: ChainCheckpoint,
    pub finalized: ChainCheckpoint,
    pub unrealized_justified: ChainCheckpoint,
    pub unrealized_finalized: ChainCheckpoint,
}

/// A key's latest vote: its target's epoch and its head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LatestVote {
    pub epoch: u64,
    pub head: B32,
}

/// What moves the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// The node's clock reads `time_ms`.
    Tick { time_ms: u64 },
    /// A block held as valid, with its evidence and votes.
    Block(Box<NewBlock>),
    /// A vote from the network.
    Vote(Vote),
    /// Evidence from the network, a peer's kind-1 item or one this node
    /// built from two votes it received, as the keys [`evidence_keys`]
    /// gives for it. The shell gives only evidence a block can still
    /// include (8.5's `faultWindowDays`).
    Evidence { keys: Vec<B32> },
    /// Day `day`'s union gained `keys` (6.5, 8.8): the keys a bundle the
    /// node fetched whole and checked, or built from both votes'
    /// aggregates, proves, newly in that day's union of every variant the
    /// node checked. `day` is the vote pair's day: the native vote's day,
    /// or the earlier vote's when both are native. The shell resolves the
    /// keys through [`evidence_keys`] with the two votes' roster lists.
    /// Their marks last while the day is in the fault window, through any
    /// finality stall, until [`Event::UnionOut`]. Nothing else takes a key
    /// out of a day's union: not its record leaving, a rule for room, a
    /// failed recheck, nor a damaged bundle at a restart. The shell keeps
    /// the bundles' bytes, the records and the day unions, its holding, and
    /// writes them beside [`Saved`]; a restart takes the unions' marks from
    /// the holding ([`Disk::unions`]).
    Union { day: u64, keys: Vec<B32> },
    /// Day `day` left the fault window (8.8: the first slot of day
    /// `day + faultWindowDays + 1`, under the value in force there), which
    /// the shell's clock decides: its union's marks go. A key a block or
    /// the network also marked stays marked by that. A day the store holds
    /// no mark of changes nothing.
    UnionOut { day: u64 },
    /// The roster of `checkpoint`'s state, which the store asked for.
    Weights { checkpoint: ChainCheckpoint, roster: Roster },
    /// The release checkpoint, given before any block is added.
    Release(Release),
}

/// Why a block held as valid is not added (8.8), in the order checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Refusal {
    /// The store holds its root.
    Duplicate,
    /// The store doesn't hold its parent.
    UnknownParent,
    /// Its slot is at or before its parent's.
    SlotNotAboveParent,
    /// Its slot is after the current slot.
    FutureSlot,
    /// Its ancestor at `finalized`'s epoch's first slot is another block.
    OffFinalized,
    /// While finalized's block is before the release checkpoint block's
    /// slot: at or after that slot, its ancestor there is another block;
    /// before it, it is off the release chain.
    Release,
}

impl Refusal {
    /// The reason as the traces write it.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Duplicate => "duplicate",
            Refusal::UnknownParent => "unknown-parent",
            Refusal::SlotNotAboveParent => "slot-not-above-parent",
            Refusal::FutureSlot => "future-slot",
            Refusal::OffFinalized => "off-finalized",
            Refusal::Release => "release",
        }
    }
}

/// What became of one vote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteOutcome {
    /// Its keys' latest votes took it where it was later.
    Applied,
    /// A vote from a block whose target or head the store lacks.
    Skipped,
    Refused(VoteRefusal),
    /// A vote from the network to offer again: when a block arrives
    /// (`UnknownRoot`), or once the slot after the vote's slot begins
    /// (`OwnSlot`). The store keeps no queue.
    Waits(Wait),
}

impl VoteOutcome {
    /// The outcome and reason as the traces write them.
    pub fn words(self) -> (&'static str, Option<&'static str>) {
        match self {
            VoteOutcome::Applied => ("applied", None),
            VoteOutcome::Skipped => ("skipped", None),
            VoteOutcome::Refused(r) => ("refused", Some(r.reason())),
            VoteOutcome::Waits(w) => ("waits", Some(w.reason())),
        }
    }
}

/// Why a vote is refused (8.8's checks 1, 3, 4 and 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VoteRefusal {
    /// A network vote whose target epoch is neither the current epoch nor
    /// the one before.
    EpochWindow,
    /// Its head's slot is after the vote's slot.
    HeadAfterSlot,
    /// Its head is not on its target's chain.
    HeadOffTarget,
    /// A vote from a block at or after the current slot, which 8.3's check
    /// 1 makes impossible.
    OwnSlot,
}

impl VoteRefusal {
    pub fn reason(self) -> &'static str {
        match self {
            VoteRefusal::EpochWindow => "epoch-window",
            VoteRefusal::HeadAfterSlot => "head-after-slot",
            VoteRefusal::HeadOffTarget => "head-off-target",
            VoteRefusal::OwnSlot => "own-slot",
        }
    }
}

/// Why a network vote waits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    /// The store lacks its target or its head.
    UnknownRoot,
    /// Its slot is the current slot or later.
    OwnSlot,
}

impl Wait {
    pub fn reason(self) -> &'static str {
        match self {
            Wait::UnknownRoot => "unknown-root",
            Wait::OwnSlot => "own-slot",
        }
    }
}

/// What the node tells its holder.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alert {
    /// "The chain this computer follows changed its justified point to
    /// another branch": `justified` moved to a checkpoint whose root
    /// doesn't descend from the old one's.
    JustifiedBranch { from: ChainCheckpoint, to: ChainCheckpoint },
    /// "Another chain finalized; this computer keeps its own": a block
    /// refused as off-finalized whose own `finalized` is another checkpoint
    /// of the store's epoch or later.
    AnotherChainFinalized { theirs: ChainCheckpoint },
}

impl Alert {
    /// The alert as the traces write it.
    pub fn name(&self) -> &'static str {
        match self {
            Alert::JustifiedBranch { .. } => "justified-branch",
            Alert::AnotherChainFinalized { .. } => "another-chain-finalized",
        }
    }
}

/// The head, or the checkpoint whose roster the store waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Head {
    Block(B32),
    NoWeights(ChainCheckpoint),
}

/// What a step asks of the shell, in this order: the event's outcome, the
/// alerts, the checkpoints that moved, the prune and the marks it ended,
/// the write of the checkpoints and the clock, the weights wanted, the new
/// head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The block was added; its votes' outcomes in order.
    Added {
        root: B32,
        votes: Vec<VoteOutcome>,
    },
    /// The block was not added; its votes and evidence count for nothing.
    Refused {
        root: B32,
        why: Refusal,
    },
    /// A network vote's outcome.
    Vote(VoteOutcome),
    Alert(Alert),
    Justified {
        from: ChainCheckpoint,
        to: ChainCheckpoint,
    },
    Finalized {
        from: ChainCheckpoint,
        to: ChainCheckpoint,
    },
    /// The blocks that don't descend from `finalized`, removed.
    Pruned {
        roots: Vec<B32>,
    },
    /// The key's last mark ended, expired or with its day's union out of
    /// the window: its latest vote weighs again.
    MarkExpired {
        key: B32,
    },
    /// Write the four checkpoints, the clock and, when one changed, the
    /// marks to disk ([`Saved`]), no later than the block of this event,
    /// or with it in one atomic write.
    Persist(Saved),
    /// Send the roster of this checkpoint's state ([`Event::Weights`]).
    NeedWeights {
        checkpoint: ChainCheckpoint,
    },
    Head(Head),
    /// The event has no move here; nothing changed.
    Illegal {
        why: &'static str,
    },
}

/// Input [`Store::new`] or [`restore`] refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Invalid(pub &'static str);

/// Why [`restore`] gives no store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Restore {
    /// Input it can't build on.
    Invalid(Invalid),
    /// 2.7's age: down for the bound or more (`down_ms`, the restart time
    /// less the start of the persisted clock's slot), and the start block's
    /// slot time,
    /// `start_ms`, the bound or more before the clock the store would start
    /// with, `clock_ms`. `start_ms` is `None` when the node holds neither a
    /// finalized block nor a release checkpoint. The node needs a newer
    /// release first.
    TooOld { down_ms: u64, start_ms: Option<u64>, clock_ms: u64, bound_ms: u64 },
    /// The release (8.8's restart): under a release whose block's slot is
    /// at or before the persisted finalized block's, finalized's ancestor
    /// at that slot, walked through the blocks on disk, is `at`, not the
    /// release block. The store finalized a chain the release block is not
    /// on, which reason 6 no longer checks once finalized is past it: the
    /// node fetches the chain again from the release's checkpoint (2.7).
    /// The epochs of the persisted finalized checkpoint and the release's.
    /// `held`: whether the disk holds `at`, a block at or before the
    /// release block's slot (finalized's own, when it is before that slot
    /// and off the release chain); otherwise `at` is a block the disk
    /// lacks, above that slot, where the walk ran out (a gap: damage).
    OffRelease { finalized_epoch: u64, release_epoch: u64, release_slot: u64, at: B32, held: bool },
}

impl From<Invalid> for Restore {
    fn from(e: Invalid) -> Restore {
        Restore::Invalid(e)
    }
}

/// Adds `m` to a key's marks; whether they changed. Only the marks that
/// decide the key's status are kept: a chain mark never ends, so it stands
/// alone, and of the network marks the latest ends last.
///
/// The equivocators come out as from 8.8's list of every mark, which the
/// Lean model keeps: a key is marked while any of its marks lasts. A chain
/// mark lasts for the life of the store. A block's mark is kept for each
/// held block, and a day union's for each day, as each lasts while its
/// block is held or its day in the window. A network mark made in epoch e
/// lasts while `finalized.epoch < e + 4` (`keepMark`), so whenever an
/// earlier network mark lasts, a later one does too. And no network mark
/// is made before a key's latest: evidence makes it at the current epoch,
/// as the prune (`pruneSrc`) and the restart (`restartSrc`) do for a block
/// gone, and the clock never goes back. So a key's latest network mark
/// lasts exactly as long as all of them together, and a chain mark as
/// long as anything. The argument breaks if a network mark's life stopped
/// growing with the epoch it was made in, or a network mark were made at
/// an epoch before a key's latest: [`network_made`] checks the second in
/// debug builds, and [`restore`] refuses a disk with network marks made
/// after its clock.
fn add_mark(set: &mut BTreeSet<Mark>, m: Mark) -> bool {
    if set.contains(&Mark::Chain) {
        return false;
    }
    match m {
        Mark::Chain => {
            set.clear();
        }
        Mark::Network(e) => {
            if set.iter().any(|x| matches!(x, Mark::Network(made) if *made >= e)) {
                return false;
            }
            set.retain(|x| !matches!(x, Mark::Network(_)));
        }
        Mark::Block(_) | Mark::Union(_) => {}
    }
    set.insert(m)
}

/// A network mark about to be made at epoch `e` for a key with marks
/// `set`: in debug builds, a check that `e` is not before the key's latest
/// network mark, which [`add_mark`]'s retention rests on. Every network
/// mark takes the current epoch, the clock never goes back, and
/// [`restore`] refuses network marks from after its clock, so no path
/// reaches the check failing and no test makes it fire; it is there for a
/// change that breaks the premise.
fn network_made(set: &BTreeSet<Mark>, e: u64) {
    debug_assert!(
        set.iter().all(|m| !matches!(m, Mark::Network(made) if *made > e)),
        "a network mark made at epoch {e}, before the key's latest: {set:?}"
    );
}

/// The marks `marks` leave a key with, as [`add_mark`] keeps them.
fn kept(marks: impl IntoIterator<Item = Mark>) -> BTreeSet<Mark> {
    let mut set = BTreeSet::new();
    for m in marks {
        add_mark(&mut set, m);
    }
    set
}

/// Where a key's mark comes from (8.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mark {
    /// A FAULTS item of this held block.
    Block(B32),
    /// A FAULTS item of a block a prune removed as an ancestor of
    /// `finalized`: it stays for the life of the store.
    Chain,
    /// The network, in this epoch.
    Network(u64),
    /// The union of this day (6.5): it lasts until the day leaves the fault
    /// window ([`Event::UnionOut`]).
    Union(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Held {
    slot: u64,
    parent: B32,
    arrival_ms: u64,
    j: Cp,
    f: Cp,
    uj: Cp,
    uf: Cp,
}

/// A held block as [`Store::blocks`] and [`Store::block`] give it.
fn info(h: &Held) -> BlockInfo {
    BlockInfo {
        slot: h.slot,
        parent: h.parent,
        arrival_ms: h.arrival_ms,
        justified: chain(h.j),
        finalized: chain(h.f),
        unrealized_justified: chain(h.uj),
        unrealized_finalized: chain(h.uf),
    }
}

/// What a step compares to know whether to ask for the write: the four
/// checkpoints, the clock and the count of mark changes as it began.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Written {
    checkpoints: (Cp, Cp, Cp, Cp),
    time_ms: u64,
    marks_changed: u64,
}

/// The held blocks in (slot, root) order, as indices: each one's parent
/// and children. Rebuilt when the held blocks change.
#[derive(Clone, Debug, Default)]
struct Topo {
    roots: Vec<B32>,
    slots: Vec<u64>,
    parent: Vec<Option<usize>>,
    children: Vec<Vec<usize>>,
    at: BTreeMap<B32, usize>,
}

impl Topo {
    fn of(blocks: &BTreeMap<B32, Held>, by_slot: &BTreeSet<(u64, B32)>) -> Topo {
        let mut t = Topo::default();
        for (i, &(s, r)) in by_slot.iter().enumerate() {
            // A parent is at a lower slot, so it already has its index.
            let p = blocks.get(&r).and_then(|h| t.at.get(&h.parent).copied());
            t.at.insert(r, i);
            t.roots.push(r);
            t.slots.push(s);
            t.parent.push(p);
            t.children.push(Vec::new());
            if let Some(p) = p {
                t.children[p].push(i);
            }
        }
        t
    }

    /// `ancestor(r, slot)` of every held block, `None` where the walk leaves
    /// the held blocks.
    fn at_slot(&self, slot: u64) -> Vec<Option<usize>> {
        let mut out: Vec<Option<usize>> = Vec::with_capacity(self.roots.len());
        for i in 0..self.roots.len() {
            let a = if self.slots[i] <= slot { Some(i) } else { self.parent[i].and_then(|p| out[p]) };
            out.push(a);
        }
        out
    }
}

/// 8.8's store.
#[derive(Clone, Debug)]
pub struct Store {
    anchor: B32,
    time_ms: u64,
    justified: Cp,
    finalized: Cp,
    uj: Cp,
    uf: Cp,
    boost_root: B32,
    /// The boosted block's rank (8.8): 1 for a backup's block, which a
    /// timely proposer's block of its slot takes the boost from. Reset
    /// with `boost_root`.
    boost_rank: u8,
    blocks: BTreeMap<B32, Held>,
    by_slot: BTreeSet<(u64, B32)>,
    /// `blocks` as indices; `None` once they changed.
    topo: Option<Topo>,
    /// The viable blocks by index for (current epoch, justified,
    /// finalized), under `topo`.
    viable: Option<((u64, Cp, Cp), Vec<bool>)>,
    latest: BTreeMap<B32, LatestVote>,
    /// Each marked key's marks; a key is an equivocator while it has one.
    marks: BTreeMap<B32, BTreeSet<Mark>>,
    /// How many times the marks changed: a step asks for the write when it
    /// moved, without comparing every mark on every event.
    marks_changed: u64,
    /// The justified checkpoint's roster, once the shell sent it.
    roster: Option<(Cp, Roster)>,
    /// Each held block's own vote weight: the slices of the unmarked keys
    /// whose latest vote's head is that block. Valid while `own_valid`.
    own: BTreeMap<B32, u128>,
    own_valid: bool,
    release: Option<Release>,
    options: Options,
    /// Checkpoints more than two thirds of W justified, for the guard.
    two_thirds: BTreeSet<Cp>,
    head: Head,
}

/// One step: the next store and the effects.
pub fn step<C: SlotClock + ?Sized>(mut s: Store, e: Event, clock: &C) -> (Store, Vec<Effect>) {
    let fx = s.apply(e, clock);
    (s, fx)
}

impl Store {
    /// The store at the anchor (8.8): the anchor block alone, all four
    /// checkpoints `(0, anchor)`, no boost, marks or latest votes. It asks
    /// for the anchor checkpoint's roster.
    pub fn new<C: SlotClock + ?Sized>(
        anchor: B32,
        start_ms: u64,
        options: Options,
        clock: &C,
    ) -> Result<(Store, Vec<Effect>), Invalid> {
        if anchor == ZERO {
            return Err(Invalid("an anchor root of zero"));
        }
        let a = (0, anchor);
        let mut s = Store::empty(anchor, start_ms, (a, a, a, a), options);
        s.insert(anchor, Held { slot: 0, parent: ZERO, arrival_ms: clock.slot_start(0), j: a, f: a, uj: a, uf: a });
        let fx = vec![Effect::Persist(s.saved()), Effect::NeedWeights { checkpoint: chain(a) }, Effect::Head(s.head)];
        Ok((s, fx))
    }

    fn empty(anchor: B32, time_ms: u64, (j, f, uj, uf): (Cp, Cp, Cp, Cp), options: Options) -> Store {
        Store {
            anchor,
            time_ms,
            justified: j,
            finalized: f,
            uj,
            uf,
            boost_root: ZERO,
            boost_rank: 0,
            blocks: BTreeMap::new(),
            by_slot: BTreeSet::new(),
            topo: None,
            viable: None,
            latest: BTreeMap::new(),
            marks: BTreeMap::new(),
            marks_changed: 0,
            roster: None,
            own: BTreeMap::new(),
            own_valid: false,
            release: None,
            options,
            two_thirds: BTreeSet::new(),
            head: Head::NoWeights(chain(j)),
        }
    }

    // ------------------------------------------------------------ reading

    /// The head, as of the last step.
    pub fn head(&self) -> Head {
        self.head
    }

    pub fn time_ms(&self) -> u64 {
        self.time_ms
    }

    pub fn anchor(&self) -> B32 {
        self.anchor
    }

    pub fn justified(&self) -> ChainCheckpoint {
        chain(self.justified)
    }

    pub fn finalized(&self) -> ChainCheckpoint {
        chain(self.finalized)
    }

    pub fn unrealized_justified(&self) -> ChainCheckpoint {
        chain(self.uj)
    }

    pub fn unrealized_finalized(&self) -> ChainCheckpoint {
        chain(self.uf)
    }

    /// What the store holds as far as a write goes.
    fn written(&self) -> Written {
        Written {
            checkpoints: (self.justified, self.finalized, self.uj, self.uf),
            time_ms: self.time_ms,
            marks_changed: self.marks_changed,
        }
    }

    /// Whether the write is due since `w`: a checkpoint or a mark changed,
    /// or the clock moved to another slot.
    fn write_due<C: SlotClock + ?Sized>(&self, w: &Written, clock: &C) -> bool {
        let now = self.written();
        now.checkpoints != w.checkpoints
            || now.marks_changed != w.marks_changed
            || clock.slot_at(now.time_ms) != clock.slot_at(w.time_ms)
    }

    /// The four checkpoints, the clock and every mark: what the disk holds
    /// once the shell has written each [`Effect::Persist`].
    pub fn saved(&self) -> Saved {
        self.saved_with(true)
    }

    fn saved_with(&self, marks: bool) -> Saved {
        Saved {
            justified: chain(self.justified),
            finalized: chain(self.finalized),
            unrealized_justified: chain(self.uj),
            unrealized_finalized: chain(self.uf),
            time_ms: self.time_ms,
            marks: marks.then(|| self.marks.iter().flat_map(|(k, set)| set.iter().map(move |m| (*k, *m))).collect()),
        }
    }

    /// The write due since `w`, its marks only when one changed.
    fn write_since(&self, w: &Written) -> Saved {
        self.saved_with(self.marks_changed != w.marks_changed)
    }

    /// The boosted block, or zero.
    pub fn boost_root(&self) -> B32 {
        self.boost_root
    }

    /// The boosted block's rank (8.8): 0 a proposer's block, 1 a backup's;
    /// 0 with no boost. The voter votes before its deadline only on a
    /// boosted block of rank 0 (8.3).
    pub fn boost_rank(&self) -> u8 {
        self.boost_rank
    }

    pub fn release(&self) -> Option<&Release> {
        self.release.as_ref()
    }

    /// The held blocks, by root.
    pub fn blocks(&self) -> impl Iterator<Item = (B32, BlockInfo)> + '_ {
        self.blocks.iter().map(|(r, h)| (*r, info(h)))
    }

    /// The held block of `root`, if fork choice holds it.
    pub fn block(&self, root: &B32) -> Option<BlockInfo> {
        self.blocks.get(root).map(info)
    }

    /// Each key's latest vote, by key.
    pub fn latest(&self) -> &BTreeMap<B32, LatestVote> {
        &self.latest
    }

    /// The marked keys, ascending.
    pub fn equivocators(&self) -> impl Iterator<Item = B32> + '_ {
        self.marks.keys().copied()
    }

    /// `weight(r)` of every held block, the boost included; `None` while
    /// the store has no roster for `justified`.
    pub fn weights<C: SlotClock + ?Sized>(&self, clock: &C) -> Option<BTreeMap<B32, u128>> {
        let (_, roster) = self.roster.as_ref()?;
        let fresh;
        let t = match &self.topo {
            Some(t) => t,
            None => {
                fresh = Topo::of(&self.blocks, &self.by_slot);
                &fresh
            }
        };
        let w = self.tree_weights(t, &self.own_weights(), self.boost(roster, clock));
        Some(t.roots.iter().copied().zip(w).collect())
    }

    fn current_slot<C: SlotClock + ?Sized>(&self, clock: &C) -> u64 {
        clock.slot_at(self.time_ms)
    }

    fn current_epoch<C: SlotClock + ?Sized>(&self, clock: &C) -> u64 {
        clock.epoch(self.current_slot(clock))
    }

    /// `(0, zero)`, the state's anchor stub, reads as `(0, anchor)`.
    fn norm(&self, c: Cp) -> Cp {
        if c == (0, ZERO) {
            (0, self.anchor)
        } else {
            c
        }
    }

    /// `ancestor(r, slot)`: the latest block at or before `slot` on r's
    /// chain. A walk that leaves the held blocks ends at the root it
    /// reached. Each step goes to a lower slot, so the walk ends.
    fn anc(&self, mut r: B32, slot: u64) -> B32 {
        while let Some(h) = self.blocks.get(&r) {
            if h.slot <= slot {
                break;
            }
            r = h.parent;
        }
        r
    }

    /// `ancestor(r, slot)` of every held block, in one pass up the slots.
    fn ancestors_at(&self, slot: u64) -> BTreeMap<B32, B32> {
        let mut out = BTreeMap::new();
        for &(s, r) in &self.by_slot {
            let a = if s <= slot {
                r
            } else {
                let p = self.blocks[&r].parent;
                out.get(&p).copied().unwrap_or(p)
            };
            out.insert(r, a);
        }
        out
    }

    /// Block r is `a` or descends from it.
    fn descends(&self, a: B32, r: B32) -> bool {
        self.blocks.get(&a).is_some_and(|h| self.anc(r, h.slot) == a)
    }

    /// `onChain(c, F)`: the store holds c's root, and its checkpoint block
    /// of F's epoch is F's root.
    fn on_chain<C: SlotClock + ?Sized>(&self, c: Cp, f: Cp, clock: &C) -> bool {
        self.blocks.contains_key(&c.1) && self.anc(c.1, clock.first_slot(f.0)) == f.1
    }

    // ------------------------------------------------------------ weights

    /// The boost: `floor(floor(W / slotsPerEpoch) x proposerBoostPct /
    /// 100)`, with `slotsPerEpoch` in force at the justified epoch's first
    /// slot.
    fn boost<C: SlotClock + ?Sized>(&self, roster: &Roster, clock: &C) -> u128 {
        let pct = clock.values(self.current_slot(clock)).proposer_boost_pct;
        u128::from(roster.w / roster.slots_per_epoch) * u128::from(pct) / 100
    }

    /// Each held block's own vote weight under the justified roster.
    fn own_weights(&self) -> BTreeMap<B32, u128> {
        if self.own_valid {
            return self.own.clone();
        }
        let mut own = BTreeMap::new();
        let Some((_, roster)) = &self.roster else {
            return own;
        };
        for (k, v) in &self.latest {
            if self.marks.contains_key(k) || !self.blocks.contains_key(&v.head) {
                continue;
            }
            if let Some(&slice) = roster.slices.get(k) {
                *own.entry(v.head).or_insert(0u128) += u128::from(slice);
            }
        }
        own
    }

    /// `weight(r)` of every held block, by index: its own vote weight and
    /// its descendants', and the boost on the boosted block's chain. This
    /// is 8.8's sum over the keys whose latest vote's head descends from r.
    fn tree_weights(&self, t: &Topo, own: &BTreeMap<B32, u128>, boost: u128) -> Vec<u128> {
        let mut w = vec![0u128; t.roots.len()];
        for (r, x) in own {
            if let Some(&i) = t.at.get(r) {
                w[i] += x;
            }
        }
        if let Some(&i) = t.at.get(&self.boost_root) {
            w[i] += boost;
        }
        for i in (0..w.len()).rev() {
            if let Some(p) = t.parent[i] {
                w[p] += w[i];
            }
        }
        w
    }

    /// The viable blocks by index, as consensus-specs v1.5.0's
    /// `filter_block_tree`: a leaf by its voting source and the finalized
    /// checkpoint, any other block when one of its children is viable.
    fn viable_of<C: SlotClock + ?Sized>(&self, t: &Topo, clock: &C) -> Vec<bool> {
        let ce = self.current_epoch(clock);
        let (je, (fe, froot)) = (self.justified.0, self.finalized);
        let at_f = if fe == 0 { Vec::new() } else { t.at_slot(clock.first_slot(fe)) };
        let fi = t.at.get(&froot).copied();
        let mut viable = vec![false; t.roots.len()];
        for i in (0..viable.len()).rev() {
            viable[i] = if t.children[i].is_empty() {
                let h = &self.blocks[&t.roots[i]];
                let source = if clock.epoch(t.slots[i]) < ce { h.uj } else { h.j };
                let correct_j = je == 0 || source.0 == je || source.0.saturating_add(2) >= ce;
                let correct_f = fe == 0 || (fi.is_some() && at_f[i] == fi);
                correct_j && correct_f
            } else {
                t.children[i].iter().any(|&c| viable[c])
            };
        }
        viable
    }

    /// LMD-GHOST from `justified`: at each block the viable child with the
    /// largest (weight, root).
    fn compute_head<C: SlotClock + ?Sized>(&mut self, clock: &C) -> Head {
        let t = self.topo.take().unwrap_or_else(|| Topo::of(&self.blocks, &self.by_slot));
        let head = self.head_on(&t, clock);
        self.topo = Some(t);
        head
    }

    fn head_on<C: SlotClock + ?Sized>(&mut self, t: &Topo, clock: &C) -> Head {
        let Some(boost) = self.roster.as_ref().map(|(_, r)| self.boost(r, clock)) else {
            return Head::NoWeights(chain(self.justified));
        };
        if !self.own_valid {
            self.own = self.own_weights();
            self.own_valid = true;
        }
        // Viability changes only with the blocks, the epoch, justified and
        // finalized: votes, evidence and the boost leave it as it was.
        let key = (self.current_epoch(clock), self.justified, self.finalized);
        let viable = match self.viable.take() {
            Some((k, v)) if k == key => v,
            _ => self.viable_of(t, clock),
        };
        let w = self.tree_weights(t, &self.own, boost);
        // Justified's block is always held: update and a restart's rebuild
        // take a justified checkpoint only on finalized's chain.
        let mut h = self.justified.1;
        if let Some(&i) = t.at.get(&h) {
            let mut kids = &t.children[i];
            while let Some(&c) = kids.iter().filter(|&&c| viable[c]).max_by_key(|&&c| (w[c], t.roots[c])) {
                h = t.roots[c];
                kids = &t.children[c];
            }
        }
        self.viable = Some((key, viable));
        Head::Block(h)
    }

    // ------------------------------------------------------------ the checkpoints

    /// Whether the two-thirds guard lets the store move to `c`. With the
    /// guard on, a checkpoint that conflicts with `justified` (neither on
    /// the other's chain) needs more than two thirds of W behind it.
    fn guard_allows<C: SlotClock + ?Sized>(&self, c: Cp, clock: &C) -> bool {
        if !self.options.two_thirds_guard || self.two_thirds.contains(&c) {
            return true;
        }
        let j = self.justified;
        self.on_chain(c, j, clock) || self.on_chain(j, c, clock)
    }

    /// `bestJustified(F)`: the latest checkpoint, ties to the larger root,
    /// among F and, for each held block r with `onChain((epoch(r), r), F)`,
    /// r's justified and, when r's epoch is before the current one, its
    /// unrealized justified, each only when it is on F's chain itself. So
    /// `justified` is always a held block's.
    fn best_justified<C: SlotClock + ?Sized>(&self, f: Cp, clock: &C) -> Cp {
        let ce = self.current_epoch(clock);
        let at_f = self.ancestors_at(clock.first_slot(f.0));
        let on = |c: &Cp| at_f.get(&c.1) == Some(&f.1);
        let mut best = f;
        for (r, h) in &self.blocks {
            if at_f.get(r) != Some(&f.1) {
                continue;
            }
            if on(&h.j) {
                best = best.max(h.j);
            }
            if clock.epoch(h.slot) < ce && on(&h.uj) {
                best = best.max(h.uj);
            }
        }
        best
    }

    /// `releaseFinOk(c)` (8.8): under a release, while finalized's block
    /// is before the release block's slot, a new finalized checkpoint whose
    /// block is before that slot is the release chain's checkpoint at its
    /// epoch ([`Release::checkpoint_at`]), what reason 5 tests the release
    /// block against; one whose block is at or after it has the release
    /// block as its ancestor there, walked through the held blocks, which
    /// every held block there has (reason 6 and the restart's drop). Reason
    /// 6 checks every block added, but a restart under a newer release
    /// keeps the held blocks before the slot, which it never checked; one
    /// finalized that isn't the release chain's checkpoint would have the
    /// release block refused, and the node stall.
    fn release_fin_ok<C: SlotClock + ?Sized>(&self, c: Cp, clock: &C) -> bool {
        let fin_slot = self.blocks.get(&self.finalized.1).map_or(0, |h| h.slot);
        let Some(r) = self.release.as_ref().filter(|r| fin_slot < r.slot) else { return true };
        match self.blocks.get(&c.1) {
            Some(h) if h.slot >= r.slot => self.anc(c.1, r.slot) == r.root,
            Some(_) => c.1 == r.checkpoint_at(self.anchor, clock.first_slot(c.0)),
            None => false,
        }
    }

    /// `update(j, f)`: `finalized` moves only to a later checkpoint on its
    /// own chain whose block is held at or before its epoch's first slot,
    /// and under a release only as [`Self::release_fin_ok`] allows; and
    /// `justified` stays on `finalized`'s chain.
    fn update<C: SlotClock + ?Sized>(&mut self, j: Cp, f: Cp, clock: &C) {
        let (j, f) = (self.norm(j), self.norm(f));
        if f.0 > self.finalized.0
            && self.on_chain(f, self.finalized, clock)
            && self.blocks.get(&f.1).is_some_and(|h| h.slot <= clock.first_slot(f.0))
            && self.guard_allows(f, clock)
            && self.release_fin_ok(f, clock)
        {
            self.finalized = f;
        }
        let fin = self.finalized;
        if self.on_chain(self.justified, fin, clock) {
            if self.on_chain(j, fin, clock) && j.0 > self.justified.0 && self.guard_allows(j, clock) {
                self.justified = j;
            }
        } else {
            let b = self.best_justified(fin, clock);
            self.justified = if self.on_chain(j, fin, clock) && j.0 >= b.0 { j } else { b };
        }
    }

    // ------------------------------------------------------------ events

    fn apply<C: SlotClock + ?Sized>(&mut self, e: Event, clock: &C) -> Vec<Effect> {
        let before = self.written();
        let mut fx = Vec::new();
        match e {
            Event::Tick { time_ms } => self.tick(time_ms, clock),
            Event::Block(b) => {
                if b.root == ZERO {
                    return vec![Effect::Illegal { why: "a block root of zero" }];
                }
                match self.check(&b, clock) {
                    Some(why) => self.refuse(&b, why, &mut fx),
                    // A block that passes every check, under the root a held
                    // block names as its parent: another block under a root
                    // already used. It would give that block a parent at a
                    // later slot. The real parent coming back has its own
                    // parent pruned, and is refused as unknown-parent.
                    None if self.blocks.values().any(|h| h.parent == b.root) => {
                        return vec![Effect::Illegal { why: "a block under the root of a held block's parent" }];
                    }
                    None => self.add(*b, clock, &mut fx),
                }
            }
            Event::Vote(v) => fx.push(Effect::Vote(self.vote(&v, false, clock))),
            Event::Evidence { keys } => {
                let made = self.current_epoch(clock);
                self.mark(&keys, Mark::Network(made));
            }
            Event::Union { day, keys } => self.mark(&keys, Mark::Union(day)),
            Event::UnionOut { day } => {
                let ended = self.end_unions(|d| d != day);
                fx.extend(ended.into_iter().map(|key| Effect::MarkExpired { key }));
            }
            Event::Weights { checkpoint, roster } => {
                if roster.slots_per_epoch == 0 {
                    return vec![Effect::Illegal { why: "a roster with 0 slots an epoch" }];
                }
                if self.norm(cp(checkpoint)) == self.justified {
                    self.roster = Some((self.justified, roster));
                    self.own_valid = false;
                }
            }
            Event::Release(r) => {
                if self.release.is_some() || self.blocks.len() > 1 {
                    return vec![Effect::Illegal { why: "a release checkpoint after blocks were added" }];
                }
                self.release = Some(r);
            }
        }
        self.end_event(before, clock, &mut fx);
        fx
    }

    /// A tick (8.8): at each slot start crossed the boost ends, and at each
    /// epoch start crossed the store's unrealized pair is pulled up, with
    /// the clock at that slot's start. A time at or before the clock
    /// changes nothing.
    fn tick<C: SlotClock + ?Sized>(&mut self, t: u64, clock: &C) {
        if t <= self.time_ms {
            return;
        }
        let now = self.current_slot(clock);
        let end = clock.slot_at(t);
        if end > now {
            self.boost_root = ZERO;
            self.boost_rank = 0;
            // Past the last held block's epoch, bestJustified no longer
            // changes with the clock, so once a pull-up changes nothing the
            // later ones change nothing either.
            let top = self.by_slot.last().map_or(0, |&(s, _)| clock.epoch(s));
            let mut e = clock.epoch(now).saturating_add(1);
            while e <= clock.epoch(end) {
                self.time_ms = clock.slot_start(clock.first_slot(e));
                let was = (self.justified, self.finalized);
                self.update(self.uj, self.uf, clock);
                if e > top && was == (self.justified, self.finalized) {
                    break;
                }
                let Some(next) = e.checked_add(1) else { break };
                e = next;
            }
        }
        self.time_ms = t;
    }

    /// The first reason a block is not added (8.8), or none.
    fn check<C: SlotClock + ?Sized>(&self, b: &NewBlock, clock: &C) -> Option<Refusal> {
        if self.blocks.contains_key(&b.root) {
            return Some(Refusal::Duplicate);
        }
        let Some(parent) = self.blocks.get(&b.parent) else {
            return Some(Refusal::UnknownParent);
        };
        if b.slot <= parent.slot {
            return Some(Refusal::SlotNotAboveParent);
        }
        if b.slot > self.current_slot(clock) {
            return Some(Refusal::FutureSlot);
        }
        // ancestor(B, slot) for B not yet held: B itself, or a walk from
        // its parent.
        let anc = |slot: u64| if b.slot <= slot { b.root } else { self.anc(b.parent, slot) };
        if anc(clock.first_slot(self.finalized.0)) != self.finalized.1 {
            return Some(Refusal::OffFinalized);
        }
        // Reason 6 only while finalized's block is before the release
        // block's slot. From then on finalized is the release block or
        // descends from it, every block held at or after that slot having
        // passed this check, so reason 5 refuses all it would; and the
        // prune has removed the release block, so a walk from b would end
        // below finalized's block and refuse every later block.
        let fin_slot = self.blocks.get(&self.finalized.1).map_or(0, |h| h.slot);
        if let Some(r) = self.release.as_ref().filter(|r| fin_slot < r.slot) {
            // At or after the release block's slot, its ancestor there is
            // the release block; before it, it is on the release chain.
            let on = if b.slot >= r.slot { anc(r.slot) == r.root } else { r.chain.contains_key(&b.root) };
            if !on {
                return Some(Refusal::Release);
            }
        }
        None
    }

    fn insert(&mut self, root: B32, h: Held) {
        self.blocks.insert(root, h);
        self.by_slot.insert((h.slot, root));
        self.topo = None;
        self.viable = None;
    }

    /// A block not added (8.8), with the alert when it is off finalized and
    /// its own finalized is another checkpoint of the store's epoch or
    /// later.
    fn refuse(&self, b: &NewBlock, why: Refusal, fx: &mut Vec<Effect>) {
        fx.push(Effect::Refused { root: b.root, why });
        let theirs = self.norm(cp(b.finalized));
        if why == Refusal::OffFinalized && theirs.0 >= self.finalized.0 && theirs != self.finalized {
            fx.push(Effect::Alert(Alert::AnotherChainFinalized { theirs: chain(theirs) }));
        }
    }

    /// A block added (8.8): its arrival, the boost, `update`, the unrealized
    /// pair, its evidence, then its votes, and the release checkpoint's
    /// `update(c, c)`.
    fn add<C: SlotClock + ?Sized>(&mut self, b: NewBlock, clock: &C, fx: &mut Vec<Effect>) {
        let (root, s) = (b.root, b.slot);
        let start = clock.slot_start(s);
        let arrival_ms = b.arrival_ms.max(start);
        let (j, f) = (self.norm(cp(b.justified)), self.norm(cp(b.finalized)));
        let (uj, uf) = (self.norm(cp(b.unrealized_justified)), self.norm(cp(b.unrealized_finalized)));
        self.insert(root, Held { slot: s, parent: b.parent, arrival_ms, j, f, uj, uf });
        if s == self.current_slot(clock)
            && self.takes_boost(b.rank)
            && timely(&clock.values(s), b.rank, arrival_ms - start)
        {
            self.boost_root = root;
            self.boost_rank = b.rank;
        }
        if self.options.two_thirds_guard {
            self.note_two_thirds(j, uj, b.two_thirds);
        }
        self.update(j, f, clock);
        let fin = self.finalized;
        if uj.0 > self.uj.0 && self.on_chain(uj, fin, clock) {
            self.uj = uj;
        }
        if uf.0 > self.uf.0 && self.on_chain(uf, fin, clock) {
            self.uf = uf;
        }
        if clock.epoch(s) < self.current_epoch(clock) {
            self.update(uj, uf, clock);
        }
        for keys in &b.faults {
            self.mark(keys, Mark::Block(root));
        }
        let votes = b.votes.iter().map(|v| self.vote(v, true, clock)).collect();
        if let Some(c) = self.release.as_ref().filter(|r| r.root == root).map(|r| (r.epoch, root)) {
            if self.options.two_thirds_guard {
                // The release checkpoint comes signed with the release, so
                // the guard never holds it back.
                self.two_thirds.insert(c);
            }
            self.update(c, c, clock);
        }
        fx.push(Effect::Added { root, votes });
    }

    /// 8.8 step 2: a block of rank `rank` may take the boost when no block
    /// of its slot holds it, and a proposer's block (rank 0) may take it
    /// from a backup's (rank 1), so a timely proposer's block keeps its
    /// slot whatever order the two are added in. Never the reverse, and
    /// never one proposer's block from another (the first block rule).
    fn takes_boost(&self, rank: u8) -> bool {
        self.boost_root == ZERO || (self.boost_rank == RANK_BACKUP && rank == RANK_PROPOSER)
    }

    fn note_two_thirds(&mut self, j: Cp, uj: Cp, t: TwoThirds) {
        if t.justified {
            self.two_thirds.insert(j);
        }
        if t.unrealized_justified {
            self.two_thirds.insert(uj);
        }
    }

    /// A vote (8.8): its checks in Ethereum's order, then each unmarked
    /// key's latest vote where the vote's target epoch is later.
    fn vote<C: SlotClock + ?Sized>(&mut self, v: &Vote, from_block: bool, clock: &C) -> VoteOutcome {
        let t = self.norm(cp(v.vote.target));
        let head = v.vote.head;
        let ce = self.current_epoch(clock);
        if !from_block && t.0 != ce && t.0.checked_add(1) != Some(ce) {
            return VoteOutcome::Refused(VoteRefusal::EpochWindow);
        }
        let Some(h) = self.blocks.get(&head).filter(|_| self.blocks.contains_key(&t.1)) else {
            return if from_block { VoteOutcome::Skipped } else { VoteOutcome::Waits(Wait::UnknownRoot) };
        };
        if h.slot > v.vote.slot {
            return VoteOutcome::Refused(VoteRefusal::HeadAfterSlot);
        }
        if self.anc(head, clock.first_slot(t.0)) != t.1 {
            return VoteOutcome::Refused(VoteRefusal::HeadOffTarget);
        }
        if v.vote.slot >= self.current_slot(clock) {
            return if from_block {
                VoteOutcome::Refused(VoteRefusal::OwnSlot)
            } else {
                VoteOutcome::Waits(Wait::OwnSlot)
            };
        }
        for k in &v.keys {
            if self.marks.contains_key(k) || self.latest.get(k).is_some_and(|l| t.0 <= l.epoch) {
                continue;
            }
            let old = self.latest.insert(*k, LatestVote { epoch: t.0, head });
            self.move_own(k, old.map(|o| o.head), head);
        }
        VoteOutcome::Applied
    }

    /// Keeps the own vote weights exact when key k's latest vote moves from
    /// `old` to `new` (k unmarked).
    fn move_own(&mut self, k: &B32, old: Option<B32>, new: B32) {
        let Some(slice) = self.roster.as_ref().and_then(|(_, r)| r.slices.get(k)).map(|&s| u128::from(s)) else {
            return;
        };
        if !self.own_valid {
            return;
        }
        if let Some(o) = old {
            match self.own.get_mut(&o).map(|w| w.checked_sub(slice)) {
                Some(Some(left)) => self.own.insert(o, left),
                Some(None) => {
                    self.own_valid = false;
                    return;
                }
                None => None,
            };
        }
        *self.own.entry(new).or_insert(0) += slice;
    }

    /// Removes the marks of every day union `keep` doesn't keep, as when
    /// the day leaves the fault window or a restart rebuilds the unions
    /// from the holding; returns the keys left with no mark. Every removal
    /// of a union's marks goes through here.
    fn end_unions(&mut self, keep: impl Fn(u64) -> bool) -> Vec<B32> {
        let mut ended = Vec::new();
        for (k, set) in self.marks.iter_mut() {
            let before = set.len();
            set.retain(|m| !matches!(m, Mark::Union(d) if !keep(*d)));
            if set.len() != before {
                self.marks_changed += 1;
                if set.is_empty() {
                    ended.push(*k);
                }
            }
        }
        for k in &ended {
            self.marks.remove(k);
            self.own_valid = false;
        }
        ended
    }

    /// Marks `keys` as equivocators (8.8's evidence).
    fn mark(&mut self, keys: &[B32], m: Mark) {
        for k in keys {
            let set = self.marks.entry(*k).or_default();
            if set.is_empty() {
                self.own_valid = false;
            }
            if let Mark::Network(e) = m {
                network_made(set, e);
            }
            if add_mark(set, m) {
                self.marks_changed += 1;
            }
        }
    }

    /// The end of every event (8.8): the alert on `justified`; when
    /// `finalized` moved, the prune and the unrealized pair recomputed;
    /// then the write of the checkpoints, the clock and the marks, the
    /// weights wanted and the head.
    fn end_event<C: SlotClock + ?Sized>(&mut self, before: Written, clock: &C, fx: &mut Vec<Effect>) {
        let (j0, f0) = (before.checkpoints.0, before.checkpoints.1);
        if self.justified != j0 {
            if !self.descends(j0.1, self.justified.1) {
                fx.push(Effect::Alert(Alert::JustifiedBranch { from: chain(j0), to: chain(self.justified) }));
            }
            fx.push(Effect::Justified { from: chain(j0), to: chain(self.justified) });
        }
        if self.finalized != f0 {
            fx.push(Effect::Finalized { from: chain(f0), to: chain(self.finalized) });
            self.prune(clock, fx);
            self.recompute_unrealized(clock);
        }
        if self.write_due(&before, clock) {
            fx.push(Effect::Persist(self.write_since(&before)));
        }
        if self.roster.as_ref().is_some_and(|(c, _)| *c != self.justified) {
            self.roster = None;
            self.own_valid = false;
        }
        if self.justified != j0 && self.roster.is_none() {
            fx.push(Effect::NeedWeights { checkpoint: chain(self.justified) });
        }
        let head = self.compute_head(clock);
        if head != self.head {
            self.head = head;
            fx.push(Effect::Head(head));
        }
    }

    /// Removes the blocks that don't descend from `finalized`. A removed
    /// block's marks stay for good when it is an ancestor of `finalized`,
    /// and otherwise become network marks made now; network marks expire
    /// once `finalized` is 4 epochs past the epoch they were made in.
    fn prune<C: SlotClock + ?Sized>(&mut self, clock: &C, fx: &mut Vec<Effect>) {
        self.prune_with(clock, fx, &BTreeSet::new());
    }

    /// The prune, removing the blocks of `drop` too: a restart's release
    /// drop ([`Store::release_drop`]).
    fn prune_with<C: SlotClock + ?Sized>(&mut self, clock: &C, fx: &mut Vec<Effect>, drop: &BTreeSet<B32>) {
        let (fe, froot) = self.finalized;
        let Some(fslot) = self.blocks.get(&froot).map(|h| h.slot) else {
            return;
        };
        let at = self.ancestors_at(fslot);
        let gone: BTreeSet<B32> =
            self.blocks.keys().filter(|r| at[*r] != froot || drop.contains(*r)).copied().collect();
        let ce = self.current_epoch(clock);
        // The held ancestors of finalized's block: a removed block among
        // them is on the finalized chain.
        let mut below = BTreeSet::new();
        let mut at_f = froot;
        while let Some(h) = self.blocks.get(&at_f) {
            below.insert(at_f);
            at_f = h.parent;
        }
        let turn = |src: &B32| if below.contains(src) { Mark::Chain } else { Mark::Network(ce) };
        let mut expired = Vec::new();
        for (k, set) in self.marks.iter_mut() {
            if set.iter().any(|m| matches!(m, Mark::Block(src) if gone.contains(src) && !below.contains(src))) {
                network_made(set, ce);
            }
            let next = kept(
                set.iter()
                    .map(|m| match m {
                        Mark::Block(src) if gone.contains(src) => turn(src),
                        _ => *m,
                    })
                    .filter(|m| !matches!(m, Mark::Network(made) if fe >= made.saturating_add(MARK_EXPIRY_EPOCHS))),
            );
            if next != *set {
                *set = next;
                self.marks_changed += 1;
            }
            if set.is_empty() {
                expired.push(*k);
            }
        }
        for k in &expired {
            self.marks.remove(k);
            self.own_valid = false;
        }
        for r in &gone {
            if let Some(h) = self.blocks.remove(r) {
                self.by_slot.remove(&(h.slot, *r));
            }
            self.own.remove(r);
        }
        self.two_thirds.retain(|c| self.blocks.contains_key(&c.1));
        if !gone.is_empty() {
            self.topo = None;
            self.viable = None;
            fx.push(Effect::Pruned { roots: gone.into_iter().collect() });
        }
        fx.extend(expired.into_iter().map(|key| Effect::MarkExpired { key }));
    }

    /// A restart's release drop (8.8): under a release whose block's slot
    /// is after finalized's block's, the held blocks at or after that slot
    /// whose ancestor there, walked through the blocks on disk, isn't the
    /// release block. The rebuild kept them without reason 6, and a
    /// persisted unrealized checkpoint on one could carry finalized past
    /// the release block's slot off its chain, where reason 6 no longer
    /// checks.
    fn release_drop(&self) -> BTreeSet<B32> {
        let fin_slot = self.blocks.get(&self.finalized.1).map_or(0, |h| h.slot);
        match self.release.as_ref().filter(|r| fin_slot < r.slot) {
            Some(r) => self
                .blocks
                .iter()
                .filter(|(root, h)| h.slot >= r.slot && self.anc(**root, r.slot) != r.root)
                .map(|(root, _)| *root)
                .collect(),
            None => BTreeSet::new(),
        }
    }

    /// After a prune: each of the store's unrealized pair keeps its value
    /// while on `finalized`'s chain, else takes the latest of the held
    /// blocks' own values on it, ties to the larger root, else `finalized`.
    fn recompute_unrealized<C: SlotClock + ?Sized>(&mut self, clock: &C) {
        let f = self.finalized;
        let at_f = self.ancestors_at(clock.first_slot(f.0));
        let on = |c: &Cp| at_f.get(&c.1) == Some(&f.1);
        if !on(&self.uj) {
            self.uj = self.blocks.values().map(|h| h.uj).filter(on).max().unwrap_or(f);
        }
        if !on(&self.uf) {
            self.uf = self.blocks.values().map(|h| h.uf).filter(on).max().unwrap_or(f);
        }
    }
}

/// What a restart reads back (8.8): the store's last write, the blocks the
/// node still holds, and the day unions of the shell's holding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    /// The store's writes, merged as [`Saved`] says: the marks are those of
    /// the last write that carried them.
    pub saved: Saved,
    /// Every block of the finalized chain and every held block above
    /// `finalized` that descends from it.
    pub blocks: Vec<NewBlock>,
    /// Each day union the restored holding lists, its day in the fault
    /// window, with its keys, as written (6.5). A stored bundle whose bytes
    /// no longer give its chunkRoot is the shell's damage to mend, its
    /// bytes dropped and its record fetched again; its keys stay in their
    /// union. The holding is the one authority for the unions' marks: the
    /// restart rebuilds them all from this, whatever the store's own write
    /// holds of them.
    pub unions: BTreeMap<u64, Vec<B32>>,
    /// Where the restart's release check's walk ends when it leaves
    /// `blocks` above the release block's slot ([`Restore::OffRelease`]):
    /// `ancestor(finalized, release slot)` as the node's block records
    /// give it, walked from finalized's block. The node keeps every block
    /// of the finalized chain on disk but hands fork choice only
    /// finalized's block and those above it, so it walks the rest itself,
    /// collecting nothing. `None` where `blocks` holds the whole finalized
    /// chain, as the traces give it. With it, whether the records hold that
    /// block: they don't when the walk ran out of records above the slot.
    pub release_at: Option<(B32, bool)>,
}

impl Disk {
    /// A disk with `saved` and `blocks`, and no day unions.
    pub fn new(saved: Saved, blocks: Vec<NewBlock>) -> Disk {
        Disk { saved, blocks, unions: BTreeMap::new(), release_at: None }
    }
}

/// 2.7's age at a restart at `time_ms` (8.8), as [`restore`] reads it:
/// refused only when the node was down for the bound or more, `time_ms`
/// less the start of the slot of the persisted clock `saved_time_ms`, and
/// its start block, at `start_slot` (the later of finalized's block and the
/// release checkpoint's), is that old against the later of `time_ms` and
/// `saved_time_ms`; `None` start is any age. `Some` with the refusal's
/// figures, `(down_ms, start_ms, clock_ms, bound_ms)`, when refused. A
/// clock behind the persisted one was down for no time, and a start block
/// after the clock is no age, whatever the bound.
pub fn restart_too_old<C: SlotClock + ?Sized>(
    saved_time_ms: u64,
    start_slot: Option<u64>,
    time_ms: u64,
    clock: &C,
) -> Option<(u64, Option<u64>, u64, u64)> {
    let bound = clock.values(clock.slot_at(time_ms)).restart_age_bound_ms?;
    let written_slot = clock.slot_start(clock.slot_at(saved_time_ms));
    let down_ms = time_ms.checked_sub(written_slot).filter(|d| *d >= bound)?;
    let start_ms = start_slot.map(|slot| clock.slot_start(slot));
    let clock_ms = time_ms.max(saved_time_ms);
    start_ms
        .is_none_or(|t| clock_ms.checked_sub(t).is_some_and(|age| age >= bound))
        .then_some((down_ms, start_ms, clock_ms, bound))
}

/// The store rebuilt at a restart (8.8), from `disk`. It keeps the four
/// checkpoints, the clock and the equivocators, starts with no boost, and
/// holds in `blocks` every block of the finalized chain and every held
/// block above `finalized` that descends from it. A mark whose block isn't
/// among them becomes a network mark made at the restart. The day unions'
/// marks come back at once, before fork choice runs, as `disk.unions`
/// gives them, and no others. Each block, in (slot, root)
/// order, applies its VOTES as votes from a block; its FAULTS items are not
/// read again, since their signer indices can name roster lists the node no
/// longer holds. Last, the blocks that don't descend from `finalized` are
/// removed, their marks kept, turned into network marks or expired as at
/// any prune. Votes seen only on the network are lost.
///
/// First, 2.7's age, at the bound the rules give at the restart's slot
/// ([`Values::restart_age_bound_ms`]). The restart is refused
/// ([`Restore::TooOld`]) only when the node was down for the bound or more,
/// at slot precision: `time_ms` less the start of the persisted clock's
/// slot, at most a slot over the true downtime, never under, as the clock
/// is written once a slot (a clock behind that slot's start was down for
/// no time). And its start block must be that old: the later of the
/// persisted finalized block and the release checkpoint's block, held or
/// not, against the clock it would start with. A node that kept running restarts however
/// old its finalized block. Then the release: under a release whose block's
/// slot is at or before the persisted finalized block's, finalized's
/// ancestor at that slot, walked through `blocks` and on through the node's
/// records (`Disk::release_at`), must be the release block; under one whose
/// block's slot is after it, finalized's block must be the anchor or on the
/// release chain. Otherwise the restart is refused
/// ([`Restore::OffRelease`]). Under such a release the prune also drops the
/// held blocks reason 6 would refuse ([`Store::release_drop`]). A walk that ends at a block the
/// disk doesn't hold, above that slot, is refused too: every node holds its
/// whole finalized chain, so a gap is damage, and the chain is fetched
/// again from the checkpoint as for a missing finalized block. A refused
/// restart gives no store and no effects.
///
/// The clock starts at the later of `time_ms`, the restart time, and
/// `saved.time_ms`, the clock as last written. A write comes at each slot
/// change, so that is in the slot the store last reached, and the clock
/// never runs back a slot across a restart. Within a slot fork choice reads
/// no finer time.
///
/// A persisted clock also keeps a clock that jumped ahead: one bad tick,
/// even to u64::MAX, stays across every restart until the store is rebuilt
/// from the anchor. The shell must tick only from a trusted clock. The
/// store made every network mark at its clock's epoch, so a disk with one
/// made after the epoch of the clock it starts with is damaged, and is
/// refused ([`Restore::Invalid`]).
///
/// Finalized's block must be among `blocks`: without it the store can't
/// start, and the node syncs again from a release's checkpoint (2.7). The
/// checkpoints on disk can name a block the store no longer holds, as a
/// damaged store or a crash between a write and a prune leaves them, so the
/// rebuild checks them last. A persisted `justified` off finalized's chain
/// becomes `bestJustified(finalized)`, and each of the unrealized pair keeps
/// its value only while on finalized's chain, else falls back as the end of
/// an event recomputes it. When the rebuild changes a checkpoint or a mark,
/// or the restart time moves the clock to another slot, the step asks for
/// the write again. The shell writes that [`Effect::Persist`] as a step's
/// ([`Saved`]): no later than it stores the block of the next event, or
/// with it in one atomic write.
pub fn restore<C: SlotClock + ?Sized>(
    anchor: B32,
    disk: Disk,
    time_ms: u64,
    release: Option<Release>,
    options: Options,
    clock: &C,
) -> Result<(Store, Vec<Effect>), Restore> {
    let Disk { saved, blocks, unions, release_at } = disk;
    if anchor == ZERO {
        return Err(Invalid("an anchor root of zero").into());
    }
    let mut s = Store::empty(anchor, saved.time_ms, (ZERO_CP, ZERO_CP, ZERO_CP, ZERO_CP), options);
    s.justified = s.norm(cp(saved.justified));
    s.finalized = s.norm(cp(saved.finalized));
    s.uj = s.norm(cp(saved.unrealized_justified));
    s.uf = s.norm(cp(saved.unrealized_finalized));
    for (k, m) in saved.marks.iter().flatten() {
        add_mark(s.marks.entry(*k).or_default(), *m);
    }
    let as_read = s.written();
    let fin = blocks.iter().find(|b| b.root == s.finalized.1).map(|b| b.slot);
    let start = fin.into_iter().chain(release.as_ref().map(|r| r.slot)).max();
    if let Some((down_ms, start_ms, clock_ms, bound_ms)) = restart_too_old(saved.time_ms, start, time_ms, clock) {
        return Err(Restore::TooOld { down_ms, start_ms, clock_ms, bound_ms });
    }
    if let Some(r) = &release {
        // The release: under a release whose block is at or before
        // finalized's block's slot, finalized's chain on disk passes
        // through the release block. A walk that leaves the blocks on disk
        // ends at the root it reached.
        let held: BTreeMap<B32, (u64, B32)> = blocks.iter().map(|b| (b.root, (b.slot, b.parent))).collect();
        let fin = s.finalized;
        // Before the release block's slot, finalized is the release chain's
        // checkpoint at its epoch: otherwise the release block would be
        // refused, off finalized's chain, and the node would stall for
        // good.
        if held.get(&fin.1).is_some_and(|(slot, _)| *slot < r.slot)
            && fin.1 != r.checkpoint_at(anchor, clock.first_slot(fin.0))
        {
            return Err(Restore::OffRelease {
                finalized_epoch: fin.0,
                release_epoch: r.epoch,
                release_slot: r.slot,
                at: fin.1,
                held: true,
            });
        }
        if held.get(&fin.1).is_some_and(|(slot, _)| r.slot <= *slot) {
            let mut at = fin.1;
            while let Some(&(slot, parent)) = held.get(&at) {
                if slot <= r.slot {
                    break;
                }
                at = parent;
            }
            // Left `blocks` above the release block's slot: the node's
            // records carry the walk on.
            let mut on_disk = held.contains_key(&at);
            if let Some((x, recorded)) = release_at.filter(|_| !on_disk) {
                (at, on_disk) = (x, recorded);
            }
            if at != r.root {
                return Err(Restore::OffRelease {
                    finalized_epoch: fin.0,
                    release_epoch: r.epoch,
                    release_slot: r.slot,
                    at,
                    held: on_disk,
                });
            }
        }
    }
    s.time_ms = time_ms.max(saved.time_ms);
    let ce = s.current_epoch(clock);
    if s.marks.values().flatten().any(|m| matches!(m, Mark::Network(made) if *made > ce)) {
        return Err(Invalid("a network mark made after the clock's epoch").into());
    }
    s.release = release;
    let mut order: Vec<NewBlock> = blocks;
    order.sort_by_key(|b| (b.slot, b.root));
    for b in &order {
        if b.root == ZERO {
            return Err(Invalid("a block root of zero").into());
        }
        if s.blocks.contains_key(&b.root) {
            return Err(Invalid("a block given twice").into());
        }
        let (j, f) = (s.norm(cp(b.justified)), s.norm(cp(b.finalized)));
        let (uj, uf) = (s.norm(cp(b.unrealized_justified)), s.norm(cp(b.unrealized_finalized)));
        let arrival_ms = b.arrival_ms.max(clock.slot_start(b.slot));
        s.insert(b.root, Held { slot: b.slot, parent: b.parent, arrival_ms, j, f, uj, uf });
        if options.two_thirds_guard {
            s.note_two_thirds(j, uj, b.two_thirds);
        }
    }
    for b in &order {
        if s.blocks.get(&b.parent).is_some_and(|p| p.slot >= b.slot) {
            return Err(Invalid("a block at or before its parent's slot").into());
        }
    }
    if !s.blocks.contains_key(&s.finalized.1) {
        return Err(Invalid("the blocks lack finalized's block").into());
    }
    // The unions' marks as the holding gives them; a write only when that
    // changes what the store's own write held.
    let read = s.marks.clone();
    s.end_unions(|_| false);
    for (day, keys) in &unions {
        s.mark(keys, Mark::Union(*day));
    }
    s.marks_changed = as_read.marks_changed + u64::from(s.marks != read);
    for set in s.marks.values_mut() {
        if set.iter().any(|m| matches!(m, Mark::Block(src) if !s.blocks.contains_key(src))) {
            network_made(set, ce);
        }
        let next = kept(set.iter().map(|m| match m {
            Mark::Block(src) if !s.blocks.contains_key(src) => Mark::Network(ce),
            _ => *m,
        }));
        if next != *set {
            *set = next;
            s.marks_changed += 1;
        }
    }
    for b in &order {
        for v in &b.votes {
            s.vote(v, true, clock);
        }
    }
    let mut fx = Vec::new();
    let drop = s.release_drop();
    s.prune_with(clock, &mut fx, &drop);
    if !s.on_chain(s.justified, s.finalized, clock) {
        s.justified = s.best_justified(s.finalized, clock);
    }
    s.recompute_unrealized(clock);
    if s.write_due(&as_read, clock) {
        fx.push(Effect::Persist(s.write_since(&as_read)));
    }
    fx.push(Effect::NeedWeights { checkpoint: chain(s.justified) });
    s.head = s.compute_head(clock);
    fx.push(Effect::Head(s.head));
    Ok((s, fx))
}
