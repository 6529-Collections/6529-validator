//! This computer's own proposer turns, in the log: which slots the planner
//! gave its keys, and an epoch after each, whether the chain has its block
//! and, when not, why. Before, a validator that made no block in its turns
//! couldn't tell bad luck in the draw from blocks lost.
//!
//! [`Turns`] wraps the proposer duty and keeps a [`Book`]. At each of its
//! runs (every pass, the planner's already done):
//! - **Turns drawn.** Each epoch's own turns as the planner drew them, once,
//!   and again if a redraw changes them: `chain: own turns in epoch E: slot
//!   S (key K), ...`. A redraw changes only the turns still to come; a plan
//!   that comes late (after a restart, or a failed draw) brings its past
//!   turns too.
//! - **What the proposer did** at each slot: its notes (block built, too
//!   late, signer refused, build failed, head below the finalized
//!   checkpoint, head past the slot, the slot another key's), which nothing
//!   read before; what it skips without a note, a clock not trusted or a
//!   chain not followed, seen from the pass; and, failing both, that it ran.
//!   A block built stands over every other word, the proposer's notes over
//!   the skips, and those over its having run. A block built in a slot no
//!   plan gave (the proposer goes by the slot's step, plan or not) is a
//!   turn too.
//! - **Each turn judged** one epoch after its slot, on the head's chain:
//!   made (the chain's block at the slot is this key's, the one built when
//!   one was), built but not taken (another block or none there), or no
//!   block, with the reason. A turn the head hasn't reached waits, up to
//!   [`HOLD_EPOCHS`]. A turn made is said at info, and so is one skipped
//!   for the clock or the chain not followed, which raise alerts of their
//!   own; the rest at warn. A turn too late says where its pass's time went,
//!   and a block built when it was sent, from the proposer's notes
//!   ([`times_said`]); the API's words for a turn leave the times out.
//!
//! The current epoch's turns and the two before, and what came of each, go
//! to a [`Board`] each pass: `GET /chain`'s `own_turns` and `validator
//! status` read it, and the daily driver raises its alerts from it:
//! CHAIN_TURNS_MISSED once turns in a row put no block of this computer's
//! on the chain (AL3 at two, AL2 from three that span an epoch), or while
//! the last day's turns missed are many enough ([`DAY_MISSED`],
//! [`DAY_SHARE`]), and CHAIN_KEY_ELSEWHERE once a block by one of its keys
//! that it didn't make is on the chain.
//!
//! **Why, in plain words.** Each turn judged takes a reason
//! (`node_api::chain::TurnWhy`, [`reason`]) from what came of it and what
//! the proposer did, which `GET /chain` shows beside the log's words and
//! the alert and `validator status` put in plain words
//! (`node_api::chain_off::turn_why`, `turn_todo`). Two more things are seen
//! from the pass, and change nothing the proposer does: where a turn too
//! late lost its time, from the clock read as the duties reach the proposer
//! and once it is done ([`late_why`]); and a turn passed without a note
//! for a block waiting for a TDH day's lists ([`Tried::ListsWait`]), not
//! counted, as a skip for the clock isn't. The turns counted in the last
//! day, and why, are kept in memory only (`GET /chain`'s `own_turns_day`,
//! [`Book::day`]).
//!
//! The proposer notes a head below the finalized checkpoint once a
//! checkpoint; the engine keeps its head at or above the finalized block,
//! so no later own turn is left without a note by it. It changes nothing
//! the proposer does.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chain_block::codec::Block;
use chain_node::driver::clock::Time;
use chain_node::driver::duties::{Duty, Shared};
use chain_node::driver::ports::{Cx, Follow};
use chain_node::driver::proposer::{BackupDid, BackupSkip, Note, StepTime, Timing};
use chain_node::sm::forkchoice::SlotClock;
use chain_node::store::Store;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use node_api::chain::{OwnTurn, OwnTurnsDay, TurnCount, TurnOutcome, TurnWhy};
use node_api::types::AlertLevel;

use super::run::DiskChain;

/// How many epochs past its slot a turn the head hasn't reached waits
/// before it is said as such.
pub const HOLD_EPOCHS: u64 = 4;

/// How many slots back what the proposer did is kept for a plan that
/// comes late.
const KEEP_SLOTS: u64 = 64;

/// How many slots the board stands for after its last write, two epochs:
/// past them the chain's thread has stalled or not started, and
/// CHAIN_TURNS_MISSED says nothing. A thread starved below normal
/// priority for a few slots doesn't make the alert flap.
pub const STALE_SLOTS: u64 = 16;

/// CHAIN_TURNS_MISSED is raised, at AL3, once the turns missed in the
/// last day are at least this many and at least one in [`DAY_SHARE`] of
/// its turns: a node that misses one or two turns of forty in a day hears
/// nothing, one that misses one in eight (a slow part of its work at some
/// turns) does, with the reason. Once raised it holds while they are at
/// least one in [`DAY_SHARE_HELD`], so a share near the line doesn't flap.
pub const DAY_MISSED: u32 = 2;

/// See [`DAY_MISSED`]: one in this many raises it.
pub const DAY_SHARE: u32 = 10;

/// See [`DAY_MISSED`]: one in this many holds it once raised.
pub const DAY_SHARE_HELD: u32 = 15;

/// The first 4 bytes of `b`, in hex: a key's or a block's short name.
fn short(b: &B32) -> String {
    b[..4].iter().map(|x| format!("{x:02x}")).collect()
}

/// What the proposer did at a slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tried {
    /// It built, signed and sent this block.
    Built(B32),
    Late,
    Refused(String),
    Failed(String),
    BelowFinal,
    HeadPast,
    /// The head's chain gave the slot to another key.
    NotOurs,
    /// It skipped the slot: the clock wasn't trusted.
    Clock,
    /// It skipped the slot: this computer didn't follow the chain.
    NotFollowing,
    /// It skipped the slot: a block waiting for a TDH day's lists on the
    /// head (rule version 5) stops this node's blocks and votes, which the
    /// proposer skips without a note (seen from the pass, [`Book::waiting`]).
    ListsWait,
    /// It ran in the slot, clock trusted and chain followed, and noted
    /// nothing.
    Ran,
}

impl Tried {
    /// The slot and what was tried, from a proposer's note; `None` for a
    /// note that decides nothing (an item left out, a step ahead, a TDH
    /// item past the cap).
    pub fn of(n: &Note) -> Option<(u64, Tried)> {
        Some(match n {
            Note::Proposed { slot, root, .. } => (*slot, Tried::Built(*root)),
            Note::Late { slot, .. } => (*slot, Tried::Late),
            Note::SignRefused { slot, why } => (*slot, Tried::Refused(why.clone())),
            Note::Failed { slot, why } => (*slot, Tried::Failed(why.clone())),
            Note::BelowFinal { slot, .. } => (*slot, Tried::BelowFinal),
            Note::HeadPast { slot } => (*slot, Tried::HeadPast),
            Note::NotOurs { slot } => (*slot, Tried::NotOurs),
            // A backup's turn is never a proposer's (8.2): its own lines
            // ([`backup_line`]), no turn judged, never a miss.
            Note::LeftOut { .. }
            | Note::Ahead { .. }
            | Note::SystemPastCap { .. }
            | Note::TdhLeftOut { .. }
            | Note::Backup { .. } => return None,
        })
    }

    /// How strongly it says what happened: a block built, then the
    /// proposer's notes, then its skips, then its having run.
    fn rank(&self) -> u8 {
        match self {
            Tried::Built(_) => 3,
            Tried::Clock | Tried::NotFollowing | Tried::ListsWait => 1,
            Tried::Ran => 0,
            _ => 2,
        }
    }

    /// Why no block, in words.
    fn why(&self) -> String {
        match self {
            Tried::Built(_) => "it was built".into(),
            Tried::Late => "it was too late to send by the slot's send time".into(),
            Tried::Refused(w) => format!("the key's signer refused: {w}"),
            Tried::Failed(w) => format!("the block couldn't be built: {w}"),
            Tried::BelowFinal => "the head was below the finalized checkpoint".into(),
            Tried::HeadPast => "the head was already at or past the slot".into(),
            Tried::NotOurs => "the head's chain gave the slot to another key".into(),
            Tried::Clock => "this computer's clock wasn't trusted".into(),
            Tried::NotFollowing => "this computer wasn't following the chain".into(),
            Tried::ListsWait => "a block waiting for a TDH day's lists on the head held this computer's blocks".into(),
            Tried::Ran => "the proposer ran in the slot but noted no reason".into(),
        }
    }
}

/// The head chain at a slot, as far as the tree tells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AtSlot {
    /// This block, by this proposer key (`None` when unknown).
    Block(B32, Option<B32>),
    /// No block at the slot.
    Empty,
    /// The head is below the slot.
    Behind,
    /// The slot is below the finalized block: final, and not looked at.
    Final,
}

/// The head chain's block at `slot`: back from `head` by parents, `get`
/// giving a held block's slot, parent and proposer key; `base` the
/// finalized block's root and slot.
pub fn at_slot(head: B32, base: (B32, u64), get: impl Fn(&B32) -> Option<(u64, B32, B32)>, slot: u64) -> AtSlot {
    let mut r = head;
    let mut first = true;
    loop {
        if r == base.0 {
            return match base.1.cmp(&slot) {
                std::cmp::Ordering::Equal => AtSlot::Block(r, None),
                std::cmp::Ordering::Less if first => AtSlot::Behind,
                std::cmp::Ordering::Less => AtSlot::Empty,
                std::cmp::Ordering::Greater => AtSlot::Final,
            };
        }
        let Some((s, parent, key)) = get(&r) else { return AtSlot::Final };
        if s == slot {
            return AtSlot::Block(r, Some(key));
        }
        if s < slot {
            return if first { AtSlot::Behind } else { AtSlot::Empty };
        }
        first = false;
        r = parent;
    }
}

/// A turn's outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The chain's block at the slot is this key's, the one built.
    Made(B32),
    /// Built, but the chain has another block there, or none.
    NotTaken { built: B32, chain: Option<B32> },
    /// Built, but the chain's block there is another of this key's: a
    /// second computer signs with it.
    Twin { built: B32, chain: B32 },
    /// Not built here (late, refused, skipped, or run with no note), but
    /// the chain's block there is this key's: a second computer signs
    /// with it.
    Elsewhere(B32),
    /// The head never reached the slot; what was tried there, if anything.
    Behind(Option<Tried>),
    /// No pass ran in the slot, which was before this run's first.
    BeforeStart,
    /// Built, and the slot went final before the turn was judged.
    BuiltFinal(B32),
    /// No block, and why; `None` when no pass ran in the slot.
    NoBlock(Option<Tried>),
}

/// The outcome of the turn of `key` (`None` for a turn no plan gave), the
/// chain at its slot `at` and what the proposer did there, `tried`.
pub fn outcome(key: Option<&B32>, at: AtSlot, tried: Option<&Tried>) -> Outcome {
    let built = match tried {
        Some(Tried::Built(r)) => Some(*r),
        _ => None,
    };
    let none = || Outcome::NoBlock(tried.cloned());
    match at {
        AtSlot::Block(r, k) => {
            let ours = built == Some(r) || key.is_some_and(|key| k == Some(*key));
            match (ours, built) {
                (true, Some(b)) if b != r => Outcome::Twin { built: b, chain: r },
                // Its block, though this run tried and didn't build it.
                (true, None) if tried.is_some() => Outcome::Elsewhere(r),
                (true, _) => Outcome::Made(r),
                (false, Some(b)) => Outcome::NotTaken { built: b, chain: Some(r) },
                (false, None) => none(),
            }
        }
        AtSlot::Empty => built.map_or_else(none, |b| Outcome::NotTaken { built: b, chain: None }),
        AtSlot::Behind => Outcome::Behind(tried.cloned()),
        AtSlot::Final => built.map_or_else(none, Outcome::BuiltFinal),
    }
}

/// The log line of a turn's outcome, and whether it is a warning.
pub fn outcome_line(slot: u64, key: Option<&B32>, o: &Outcome) -> (bool, String) {
    let (warn, what) = said(o);
    (warn, format!("{}: {what}", turn_of(slot, key)))
}

/// [`outcome_line`] with the turn's times (the proposer's [`Timing`]), when
/// it has them: for a turn too late, the send time and where the time went;
/// for a block built, when it was sent ([`times_said`]). The log line
/// alone: `GET /chain`'s `why` keeps the words without them ([`shown`]).
pub fn timed_line(slot: u64, key: Option<&B32>, o: &Outcome, times: Option<&Timing>) -> (bool, String) {
    let (warn, mut line) = outcome_line(slot, key, o);
    if let Some(t) = times {
        line.push_str(&times_said(o, t));
    }
    (warn, line)
}

/// A turn's times in words, to follow what came of it, or nothing:
/// - a turn too late: the send time; when the pass began in the slot; the
///   pass's work before the duties (fork choice's step, the engine's
///   finalize when it committed blocks, the slot's start, the planner); the
///   slot step, ready ahead or its time; the build; and when the check
///   after the build ran, or that the check was at the pass's start;
/// - a block built, made or not taken: when it was sent, and the finalize
///   before it when the pass committed blocks first.
///
/// Durations are real time; the offsets are the slot's own ms, protocol
/// time, which is real time on the main chain and runs faster on a devnet.
pub fn times_said(o: &Outcome, t: &Timing) -> String {
    let ms = |d: Duration| d.as_millis();
    let finalizing = (t.pass.finalized > 0).then(|| {
        let n = t.pass.finalized;
        format!("finalizing {n} block{} {} ms", if n == 1 { "" } else { "s" }, ms(t.pass.finalize))
    });
    match o {
        Outcome::NoBlock(Some(Tried::Late)) | Outcome::Behind(Some(Tried::Late)) => {
            let mut parts = vec![format!("fork choice {} ms", ms(t.pass.choice))];
            parts.extend(finalizing);
            parts.push(format!("slot start {} ms", ms(t.pass.slot_start)));
            parts.extend(t.pass.plan.map(|p| format!("plan {} ms", ms(p))));
            parts.extend(t.step.map(|s| match s {
                StepTime::Ahead => "slot step ready ahead".to_string(),
                StepTime::Now(d) => format!("slot step {} ms", ms(d)),
            }));
            parts.extend(t.build.map(|b| format!("build {} ms", ms(b))));
            let checked = match t.checked_ms {
                Some(at) => format!("checked {at} ms into the slot"),
                None => "checked at the pass's start".to_string(),
            };
            format!(
                ", {} ms: the pass began {} ms into the slot; {}; {checked}",
                t.send_ms,
                t.began_ms,
                parts.join(", ")
            )
        }
        Outcome::Made(_) | Outcome::NotTaken { .. } => match t.sent_ms.or(t.checked_ms) {
            Some(at) => match finalizing {
                Some(f) => format!("; sent {at} ms into the slot, after {f}"),
                None => format!("; sent {at} ms into the slot"),
            },
            None => String::new(),
        },
        _ => String::new(),
    }
}

/// A turn's words before what came of it.
fn turn_of(slot: u64, key: Option<&B32>) -> String {
    match key {
        Some(k) => format!("chain: own turn at slot {slot} (key {})", short(k)),
        None => format!("chain: own block at slot {slot}, in no planned turn"),
    }
}

/// The line of a turn whose block `built` the chain didn't take, taking
/// the slot's backup's block `chain` instead (P61 8.2 from rule version
/// 4): when this computer's block came, `came_ms` after the slot's start,
/// so the holder sees it was late. A warning, and a miss, as any block
/// not taken.
pub fn backup_taken_line(
    slot: u64,
    key: Option<&B32>,
    built: &B32,
    chain: &B32,
    came_ms: Option<u64>,
) -> (bool, String) {
    let came = came_ms.map_or_else(String::new, |ms| format!(" came at +{ms} ms"));
    (
        true,
        format!(
            "{}: your block {}{came}; the backup's block {} was taken",
            turn_of(slot, key),
            short(built),
            short(chain)
        ),
    )
}

/// What came of a turn, in words, and whether it is a warning.
fn said(o: &Outcome) -> (bool, String) {
    match o {
        Outcome::Made(r) => (false, format!("made, block {} is on the chain", short(r))),
        Outcome::NotTaken { built, chain: Some(c) } => {
            (true, format!("built block {}, but the chain took block {} at that slot", short(built), short(c)))
        }
        Outcome::NotTaken { built, chain: None } => {
            (true, format!("built block {}, but the chain has no block at that slot", short(built)))
        }
        Outcome::Twin { built, chain } => (
            true,
            format!(
                "built block {}, but the chain has another block by this key at that slot, {}: is the key \
                 signing on a second computer?",
                short(built),
                short(chain)
            ),
        ),
        Outcome::Elsewhere(r) => (
            true,
            format!(
                "the chain has block {} by this key at that slot, which this computer didn't build: is the \
                 key signing on a second computer?",
                short(r)
            ),
        ),
        Outcome::Behind(Some(Tried::Built(b))) => {
            (true, format!("built block {}, but the head hasn't reached the slot", short(b)))
        }
        Outcome::Behind(Some(t)) => (
            !matches!(t, Tried::Clock | Tried::NotFollowing | Tried::ListsWait),
            format!("the head hasn't reached the slot; no block, {}", t.why()),
        ),
        Outcome::Behind(None) => (true, "the head hasn't reached the slot".to_string()),
        Outcome::BeforeStart => (false, "no block, the slot was before this run started".to_string()),
        Outcome::BuiltFinal(b) => {
            (false, format!("built block {}; the slot went final before it was checked", short(b)))
        }
        Outcome::NoBlock(Some(t)) => {
            (!matches!(t, Tried::Clock | Tried::NotFollowing | Tried::ListsWait), format!("no block, {}", t.why()))
        }
        Outcome::NoBlock(None) => (true, "no block, no pass of the chain's duties ran in the slot".to_string()),
    }
}

/// A turn as `GET /chain` shows it: what came of it, its block, and in
/// words what happened, for all but one made.
pub fn shown(slot: u64, epoch: u64, key: Option<&B32>, o: &Outcome) -> OwnTurn {
    let (outcome, block) = match o {
        Outcome::Made(r) => (TurnOutcome::Made, Some(r)),
        Outcome::NotTaken { built, .. } => (TurnOutcome::Missed, Some(built)),
        Outcome::Twin { chain, .. } | Outcome::Elsewhere(chain) => (TurnOutcome::SecondComputer, Some(chain)),
        Outcome::Behind(Some(Tried::Clock | Tried::NotFollowing | Tried::ListsWait)) => (TurnOutcome::NotCounted, None),
        Outcome::Behind(Some(Tried::Built(b))) => (TurnOutcome::Missed, Some(b)),
        Outcome::Behind(_) => (TurnOutcome::Missed, None),
        Outcome::BuiltFinal(b) => (TurnOutcome::NotCounted, Some(b)),
        // Skips with alerts of their own, a turn before this run, and a
        // slot the head's chain gave to another key: none this key's doing.
        Outcome::BeforeStart
        | Outcome::NoBlock(Some(Tried::Clock | Tried::NotFollowing | Tried::ListsWait | Tried::NotOurs)) => {
            (TurnOutcome::NotCounted, None)
        }
        Outcome::NoBlock(_) => (TurnOutcome::Missed, None),
    };
    OwnTurn {
        slot,
        epoch,
        key: key.map(short),
        outcome,
        block: block.map(short),
        why: (outcome != TurnOutcome::Made).then(|| said(o).1),
        reason: None,
        at: None,
    }
}

/// Whether a turn counts towards CHAIN_TURNS_MISSED: `Some(true)` missed,
/// `Some(false)` made (the count starts over), `None` neither (a skip
/// with an alert of its own, a turn before this run, one final before it
/// was checked, or a block by this key from elsewhere, which has its own).
fn counts(o: &Outcome) -> Option<bool> {
    match shown(0, 0, None, o).outcome {
        TurnOutcome::Made => Some(false),
        TurnOutcome::Missed => Some(true),
        _ => None,
    }
}

/// What the board holds ([`Board`]).
#[derive(Debug, Default)]
struct Posted {
    turns: Vec<OwnTurn>,
    missed: u32,
    /// The slots the turns missed in a row span, first to last.
    missed_span: u64,
    elsewhere: Option<u64>,
    /// When it was last written, and the slot's and the epoch's lengths
    /// then, in ms and slots.
    at_ms: u64,
    slot_ms: u64,
    epoch_slots: u64,
    /// The turns judged in the last day ([`Book::day`]).
    day: Option<OwnTurnsDay>,
    /// Whether the last day's misses raise CHAIN_TURNS_MISSED, with
    /// [`DAY_SHARE`] to raise and [`DAY_SHARE_HELD`] to hold.
    day_held: bool,
    /// The latest missed turn's reason while turns in a row are missed.
    last_why: Option<TurnWhy>,
}

/// The turns `GET /chain` shows and the chain-turn alerts, as the watch
/// last left them: written by the chain's thread each pass, read by the
/// API and the daily driver.
#[derive(Debug, Default)]
pub struct Board {
    inner: Mutex<Posted>,
}

impl Board {
    /// The current epoch's own turns and the two before, by slot.
    pub fn turns(&self) -> Vec<OwnTurn> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).turns.clone()
    }

    /// The turns judged in the last day, or since this run's first pass
    /// (`GET /chain`'s `own_turns_day`).
    pub fn day(&self) -> Option<OwnTurnsDay> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).day.clone()
    }

    /// The alerts at `now_ms`, each its code, level and words, nothing
    /// once the board is stale ([`STALE_SLOTS`]):
    /// - CHAIN_TURNS_MISSED at AL3 after two turns in a row missed, or
    ///   while the last day's turns missed are [`DAY_MISSED`] or more and
    ///   at least one in [`DAY_SHARE`] of its turns (held to one in
    ///   [`DAY_SHARE_HELD`]); AL2 from the third in a row once they span an
    ///   epoch (a node of many keys can miss three in a minute of a network
    ///   blip). Its words say how many of how many, why (the latest miss's
    ///   reason while turns in a row are missed, else the day's most
    ///   common) and what to do ([`node_api::chain_off::turns_missed`]).
    /// - CHAIN_KEY_ELSEWHERE at AL1, for the rest of this run, once a block
    ///   by one of this computer's keys that it didn't make is on the
    ///   chain.
    pub fn alerts(&self, now_ms: u64) -> Vec<(&'static str, AlertLevel, String)> {
        use node_api::chain_off::{key_elsewhere, turns_missed, CHAIN_KEY_ELSEWHERE, CHAIN_TURNS_MISSED, TURNS_MISSED};
        let h = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let mut out = Vec::new();
        let fresh = now_ms <= h.at_ms.saturating_add(STALE_SLOTS.saturating_mul(h.slot_ms));
        if fresh && (h.missed >= 2 || h.day_held) {
            let level = if h.missed >= 3 && h.missed_span >= h.epoch_slots { AlertLevel::AL2 } else { AlertLevel::AL3 };
            // Turns missed in a row: the latest one's reason, the one AL2
            // asks the holder about.
            let streak = (h.missed >= 2).then_some(h.missed).zip(h.last_why);
            let words = h.day.as_ref().map_or_else(|| TURNS_MISSED.to_string(), |d| turns_missed(d, streak));
            out.push((CHAIN_TURNS_MISSED, level, words));
        }
        if let Some(slot) = h.elsewhere {
            out.push((CHAIN_KEY_ELSEWHERE, AlertLevel::AL1, key_elsewhere(slot)));
        }
        out
    }

    fn set(&self, turns: Vec<OwnTurn>, book: &Book, at_ms: u64, slot_ms: u64, epoch_slots: u64) {
        let mut h = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let missed_span = book.missed_from.map_or(0, |(first, last)| last.saturating_sub(first));
        *h = Posted {
            turns,
            missed: book.missed,
            missed_span,
            elsewhere: book.elsewhere.or(h.elsewhere),
            at_ms,
            slot_ms,
            epoch_slots,
            day: h.day.take(),
            day_held: h.day_held,
            last_why: book.last_missed,
        };
    }

    /// The turns judged in the last day ([`Book::day`]), when they change,
    /// and whether they raise CHAIN_TURNS_MISSED: at one in [`DAY_SHARE`],
    /// held down to one in [`DAY_SHARE_HELD`].
    fn set_day(&self, day: Option<OwnTurnsDay>) {
        let mut h = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let share = if h.day_held { DAY_SHARE_HELD } else { DAY_SHARE };
        h.day_held = day.as_ref().is_some_and(|d| d.missed >= DAY_MISSED && d.missed.saturating_mul(share) >= d.turns);
        h.day = day;
    }
}

/// A backup turn's line (8.2 from rule version 4), and whether it is a
/// warning: made, not needed (the proposer's block came), or skipped and
/// why. A backup turn is never a proposer's: it is judged by no epoch's
/// check and never counts towards CHAIN_TURNS_MISSED, made or not.
pub fn backup_line(slot: u64, key: &B32, did: &BackupDid) -> (bool, String) {
    let turn = format!("chain: own backup turn at slot {slot} (key {})", short(key));
    let (warn, what) = match did {
        BackupDid::Made { root } => (false, format!("made, block {} sent", short(root))),
        BackupDid::NotNeeded { after_ms: Some(ms), .. } => {
            (false, format!("not needed (the proposer's block came at +{ms} ms)"))
        }
        BackupDid::NotNeeded { block, after_ms: None } => {
            (false, format!("not needed (the slot's block {} is on the head's chain)", short(block)))
        }
        BackupDid::Skipped(why) => {
            (matches!(why, BackupSkip::Late | BackupSkip::NotNamed), format!("skipped ({})", why.why()))
        }
        BackupDid::Refused(w) => (true, format!("skipped (the key's signer refused: {w})")),
        BackupDid::Failed(w) => (true, format!("skipped (the block couldn't be built: {w})")),
    };
    (warn, format!("{turn}: {what}"))
}

/// The line of an epoch's own turns.
pub fn turns_line(epoch: u64, turns: &[(u64, B32)], again: bool) -> String {
    let list = if turns.is_empty() {
        "none".to_string()
    } else {
        turns.iter().map(|(s, k)| format!("slot {s} (key {})", short(k))).collect::<Vec<_>>().join(", ")
    };
    let again = if again { " drawn again" } else { "" };
    format!("chain: own turns in epoch {epoch}{again}: {list}")
}

/// The turns kept between passes (the module doc), without the clock or
/// the chain: what a pass reads is handed in.
#[derive(Debug, Default)]
pub struct Book {
    /// Each epoch's own turns, as last said.
    said: BTreeMap<u64, Vec<(u64, B32)>>,
    /// The turns still to judge: slot and key, `None` for a block built in
    /// a slot no plan gave.
    open: BTreeMap<u64, Option<B32>>,
    /// What the proposer did at each slot.
    tried: BTreeMap<u64, Tried>,
    /// The times of the note that stands in `tried` at a slot, when it has
    /// them (a block built, or too late), for the turn's line.
    timing: BTreeMap<u64, Timing>,
    /// When this computer's block of a slot came, ms after the slot's
    /// start: when fork choice took it in ([`Book::came`]).
    came: BTreeMap<u64, u64>,
    /// This run's first pass's slot.
    started: Option<u64>,
    /// The last pass's slot, and whether it could sign and followed.
    last: Option<(u64, Tried)>,
    /// The turns judged, as shown, by slot: the current epoch's and the
    /// last's.
    judged: BTreeMap<u64, OwnTurn>,
    /// Turns missed in a row ([`counts`]).
    missed: u32,
    /// The first and the last of them, by slot.
    missed_from: Option<(u64, u64)>,
    /// The slot of the first block by one of this computer's keys that it
    /// didn't make, judged this run.
    elsewhere: Option<u64>,
    /// Where a turn too late lost its time, by slot ([`Book::late_at`]).
    late: BTreeMap<u64, TurnWhy>,
    /// The turns counted ([`counts`]) judged in the last day, by slot:
    /// `None` made, else why not ([`Book::day`]).
    day: BTreeMap<u64, Option<TurnWhy>>,
    /// The latest missed turn's reason, while turns in a row are missed.
    last_missed: Option<TurnWhy>,
}

impl Book {
    /// Keeps `t` at `slot` unless what is kept says more ([`Tried::rank`]):
    /// of two notes the later stands, of two skips the first.
    fn note(&mut self, slot: u64, t: Tried) {
        match self.tried.get(&slot) {
            Some(e) if e.rank() > t.rank() || (e.rank() == t.rank() && t.rank() != 2) => {}
            _ => {
                self.tried.insert(slot, t);
            }
        }
    }

    /// A pass at `slot`, before the proposer runs: a skip it makes without
    /// a note, or that it runs. A turn in a slot no pass ran in since the
    /// last pass takes that pass's skip: a pass can outlast slots while the
    /// chain catches up, and the node stays as its last pass found it until
    /// the next.
    pub fn before(&mut self, slot: u64, may_sign: bool, following: bool) {
        self.started.get_or_insert(slot);
        let t = match (may_sign, following) {
            (false, _) => Tried::Clock,
            (true, false) => Tried::NotFollowing,
            (true, true) => Tried::Ran,
        };
        // A second pass in a slot whose first found a lists wait
        // ([`Book::waiting`]) runs no proposer either: the wait stands for
        // the slots no pass runs in after it.
        let waited = matches!(&self.last, Some((s, Tried::ListsWait)) if *s == slot);
        let carried = if waited && t == Tried::Ran { Tried::ListsWait } else { t.clone() };
        if let Some((last, was)) = self.last.take() {
            // The slots after the last pass's and before this one's: none
            // when two passes fall in one slot, or the clock went back, and
            // a range from past its end panics.
            let from = last.saturating_add(1);
            if matches!(was, Tried::Clock | Tried::NotFollowing | Tried::ListsWait) && from < slot {
                let turns: Vec<u64> = self.open.range(from..slot).map(|(s, _)| *s).collect();
                for s in turns {
                    self.note(s, was.clone());
                }
            }
        }
        self.last = Some((slot, carried));
        self.note(slot, t);
    }

    /// When this computer's block of `slot` came, `ms` after the slot's
    /// start; the first time kept.
    pub fn came(&mut self, slot: u64, ms: u64) {
        self.came.entry(slot).or_insert(ms);
    }

    /// The proposer's notes since the last pass, with the times of each
    /// note that stands at its slot.
    pub fn noted(&mut self, notes: &[Note]) {
        for n in notes {
            let Some((slot, t)) = Tried::of(n) else { continue };
            self.note(slot, t.clone());
            if self.tried.get(&slot) == Some(&t) {
                match n.times() {
                    Some(times) => self.timing.insert(slot, *times),
                    None => self.timing.remove(&slot),
                };
            }
        }
    }

    /// Epoch `epoch`'s own turns as the planner holds them, at `slot`: its
    /// line when they are new or changed. A redraw replaces the turns to
    /// come and keeps those past; a first draw brings them all. Slot 0 is
    /// the anchor's, which no block proposes: it is no turn.
    pub fn drawn(
        &mut self,
        slot: u64,
        epoch: u64,
        own: &[(u64, B32)],
        epoch_of: impl Fn(u64) -> u64,
    ) -> Option<String> {
        let own: Vec<(u64, B32)> = own.iter().copied().filter(|(s, _)| *s > 0).collect();
        let own = own.as_slice();
        let again = self.said.contains_key(&epoch);
        if self.said.get(&epoch).is_some_and(|s| s == own) {
            return None;
        }
        if !again && own.is_empty() {
            // Said by nothing, but known: a later redraw changes only the
            // turns to come.
            self.said.insert(epoch, Vec::new());
            return None;
        }
        if again {
            self.open.retain(|s, _| *s < slot || epoch_of(*s) != epoch);
            self.open.extend(own.iter().filter(|(s, _)| *s >= slot).map(|(s, k)| (*s, Some(*k))));
        } else {
            self.open.extend(own.iter().map(|(s, k)| (*s, Some(*k))));
        }
        self.said.insert(epoch, own.to_vec());
        Some(turns_line(epoch, own, again))
    }

    /// Judges each turn an epoch past its slot at `slot` (`len_of` an
    /// epoch's length at a slot, `epoch_of` a slot's epoch), the head's
    /// chain at its slot `at`, and lets go of what no turn needs: the
    /// lines, and whether each warns. A block built in a slot no plan gave
    /// is a turn first. A turn the head hasn't reached waits up to
    /// [`HOLD_EPOCHS`].
    pub fn due(
        &mut self,
        slot: u64,
        len_of: impl Fn(u64) -> u64,
        epoch_of: impl Fn(u64) -> u64,
        at: impl Fn(u64) -> AtSlot,
        backup: impl Fn(&B32) -> bool,
    ) -> Vec<(bool, String)> {
        let built: Vec<u64> =
            self.tried.iter().filter(|(_, t)| matches!(t, Tried::Built(_))).map(|(s, _)| *s).collect();
        for s in built {
            self.open.entry(s).or_insert(None);
        }
        let mut lines = Vec::new();
        let due: Vec<(u64, Option<B32>)> =
            self.open.iter().filter(|(s, _)| s.saturating_add(len_of(**s)) <= slot).map(|(s, k)| (*s, *k)).collect();
        for (s, key) in due {
            let a = at(s);
            if a == AtSlot::Behind && s.saturating_add(HOLD_EPOCHS.saturating_mul(len_of(s))) > slot {
                continue;
            }
            let o = match outcome(key.as_ref(), a, self.tried.get(&s)) {
                Outcome::NoBlock(None) | Outcome::Behind(None) if self.started.is_some_and(|f| s < f) => {
                    Outcome::BeforeStart
                }
                // This run started in the slot: the run before may have
                // built the block this run didn't.
                Outcome::Elsewhere(r) if self.started == Some(s) => Outcome::Made(r),
                o => o,
            };
            // Why it made no block, as `GET /chain` and the alert say it.
            let why = reason(&o, self.late.remove(&s), &backup);
            lines.push(match &o {
                Outcome::NotTaken { built, chain: Some(c) } if backup(c) => {
                    backup_taken_line(s, key.as_ref(), built, c, self.came.get(&s).copied())
                }
                o => timed_line(s, key.as_ref(), o, self.timing.get(&s)),
            });
            match counts(&o) {
                Some(true) => {
                    self.missed = self.missed.saturating_add(1);
                    self.missed_from = Some(self.missed_from.map_or((s, s), |(first, _)| (first, s)));
                    let why = why.unwrap_or(TurnWhy::NoReason);
                    self.day.insert(s, Some(why));
                    self.last_missed = Some(why);
                }
                Some(false) => {
                    (self.missed, self.missed_from, self.last_missed) = (0, None, None);
                    self.day.insert(s, None);
                }
                None => {}
            }
            if matches!(o, Outcome::Twin { .. } | Outcome::Elsewhere(_)) {
                self.elsewhere.get_or_insert(s);
            }
            self.judged.insert(s, OwnTurn { reason: why, ..shown(s, epoch_of(s), key.as_ref(), &o) });
            self.open.remove(&s);
            self.tried.remove(&s);
            self.timing.remove(&s);
            self.came.remove(&s);
        }
        let now = epoch_of(slot);
        self.judged.retain(|_, t| t.epoch.saturating_add(2) >= now);
        self.said.retain(|e, _| e.saturating_add(2) >= now);
        let open = &self.open;
        self.tried.retain(|s, _| s.saturating_add(KEEP_SLOTS) >= slot || open.contains_key(s));
        self.timing.retain(|s, _| s.saturating_add(KEEP_SLOTS) >= slot || open.contains_key(s));
        self.came.retain(|s, _| s.saturating_add(KEEP_SLOTS) >= slot || open.contains_key(s));
        lines
    }

    /// The turns of the epoch of `slot` and the two before, by slot: those
    /// judged, and those still to judge, to come or, their slot past,
    /// checking, with the block built for them, if any.
    pub fn shown(&self, slot: u64, epoch_of: impl Fn(u64) -> u64) -> Vec<OwnTurn> {
        let now = epoch_of(slot);
        let mut all: BTreeMap<u64, OwnTurn> = self
            .judged
            .iter()
            .filter(|(_, t)| t.epoch.saturating_add(2) >= now)
            .map(|(s, t)| (*s, t.clone()))
            .collect();
        for (s, key) in &self.open {
            let epoch = epoch_of(*s);
            if epoch.saturating_add(2) < now || epoch > now {
                continue;
            }
            let block = match self.tried.get(s) {
                Some(Tried::Built(b)) => Some(short(b)),
                _ => None,
            };
            all.insert(
                *s,
                OwnTurn {
                    slot: *s,
                    epoch,
                    key: key.as_ref().map(short),
                    outcome: if *s <= slot { TurnOutcome::Checking } else { TurnOutcome::ToCome },
                    block,
                    why: None,
                    reason: None,
                    at: None,
                },
            );
        }
        all.into_values().collect()
    }

    /// Turns missed in a row ([`counts`]).
    pub fn missed(&self) -> u32 {
        self.missed
    }

    /// Whether `slot` is an own turn still to judge where the proposer, so
    /// far, ran and noted nothing.
    pub fn ran_open(&self, slot: u64) -> bool {
        self.open.contains_key(&slot) && self.tried.get(&slot) == Some(&Tried::Ran)
    }

    /// The pass at `slot` found a block waiting for a TDH day's lists on
    /// the head, which keeps the proposer from building: a skip, as one for
    /// the clock is, for this slot and the slots no pass runs in before the
    /// next ([`Book::before`]).
    pub fn waiting(&mut self, slot: u64) {
        if let Some((last, was)) = self.last.as_mut() {
            if *last == slot && *was == Tried::Ran {
                *was = Tried::ListsWait;
            }
        }
        self.note(slot, Tried::ListsWait);
    }

    /// After the proposer's run in a pass ([`PassSeen`]), with what it
    /// tried by slot (`tried`, its notes through [`Tried::of`]): where its
    /// turn, too late to send, lost its time; and an own turn it passed
    /// without a note while a block waited for a TDH day's lists
    /// (`lists_wait`, read only then, once a turn).
    pub fn seen(&mut self, p: &PassSeen, tried: &[(u64, Tried)], lists_wait: impl FnOnce() -> bool) {
        // The proposer noted something at the slot: it ran, so a lists
        // wait an earlier pass in the slot found is over, and the slots no
        // pass runs in next are this pass's to say, not the wait's.
        if tried.iter().any(|(s, _)| *s == p.slot) {
            if let Some((s, was)) = self.last.as_mut() {
                if *s == p.slot && *was == Tried::ListsWait {
                    *was = Tried::Ran;
                }
            }
        }
        if tried.iter().any(|(s, t)| *s == p.slot && *t == Tried::Late) {
            let into = |ms: u64| ms.saturating_sub(p.start_ms);
            let why = late_why(into(p.began_ms), Some(into(p.reached_ms)), Some(into(p.done_ms)), p.send_ms);
            self.late_at(p.slot, why);
        }
        if self.ran_open(p.slot) && lists_wait() {
            self.waiting(p.slot);
        }
    }

    /// [`Book::shown`], each turn with when it began (`start_of`, a slot's
    /// start in ms): `GET /chain`'s `own_turns`.
    pub fn shown_at(&self, slot: u64, epoch_of: impl Fn(u64) -> u64, start_of: impl Fn(u64) -> u64) -> Vec<OwnTurn> {
        let mut turns = self.shown(slot, epoch_of);
        for t in &mut turns {
            t.at = Some(start_of(t.slot));
        }
        turns
    }

    /// Where the turn at `slot`, too late to send, lost its time
    /// ([`late_why`]); kept until the turn is judged, or [`KEEP_SLOTS`]
    /// for a slot no turn needs.
    pub fn late_at(&mut self, slot: u64, why: TurnWhy) {
        self.late.insert(slot, why);
        let open = &self.open;
        self.late.retain(|s, _| s.saturating_add(KEEP_SLOTS) >= slot || open.contains_key(s));
    }

    /// The turns counted, judged in the day of `day_slots` slots up to
    /// `slot`, or since this run's first pass when that is later
    /// (`OwnTurnsDay`, `start_of` a slot's start in ms); older ones let go.
    /// `None` with none.
    pub fn day(&mut self, slot: u64, day_slots: u64, start_of: impl Fn(u64) -> u64) -> Option<OwnTurnsDay> {
        let from = slot.saturating_sub(day_slots.saturating_sub(1));
        self.day.retain(|s, _| *s >= from);
        if self.day.is_empty() {
            return None;
        }
        let since_start = self.started.is_some_and(|f| f > from);
        let since = start_of(self.started.filter(|_| since_start).unwrap_or(from));
        // Each reason once, by how many turns it stands for, most first,
        // then by its latest turn; with that turn's times.
        let mut by: Vec<(TurnWhy, u32, u64)> = Vec::new();
        for (s, why) in &self.day {
            let Some(w) = why else { continue };
            match by.iter_mut().find(|(k, ..)| k.kind() == w.kind()) {
                Some(e) => *e = (*w, e.1.saturating_add(1), *s),
                None => by.push((*w, 1, *s)),
            }
        }
        by.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
        let missed = by.iter().map(|e| e.1).sum();
        Some(OwnTurnsDay {
            since,
            since_start,
            turns: u32::try_from(self.day.len()).unwrap_or(u32::MAX),
            missed,
            reasons: by.into_iter().map(|(reason, count, _)| TurnCount { reason, count }).collect(),
        })
    }
}

/// A pass around the proposer's run ([`Book::seen`]), in ms of the clock
/// the proposer reads: its slot and the slot's start, when the pass began,
/// when the duties reached the proposer and when it was done, and the
/// slot's send time (`blockSendMs`), when the rules give one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassSeen {
    pub slot: u64,
    pub start_ms: u64,
    pub began_ms: u64,
    pub reached_ms: u64,
    pub done_ms: u64,
    pub send_ms: Option<u64>,
}

/// Why a turn too late to send lost its time, from the turn's pass: when
/// it began (`began_ms`), when the duties reached the proposer
/// (`reached_ms`) and when the proposer was done (`done_ms`), each ms into
/// the turn, and the send time, `blockSendMs` (`send_ms`). The pass began
/// past the send time; else the chain's work before the proposer ended
/// past it; else the build did; each with when it ended, past the send
/// time. With no send time or no clock, or no part past it, no times.
pub fn late_why(began_ms: u64, reached_ms: Option<u64>, done_ms: Option<u64>, send_ms: Option<u64>) -> TurnWhy {
    let Some(send_ms) = send_ms else { return TurnWhy::Late };
    if began_ms > send_ms {
        return TurnWhy::StartedLate { at_ms: began_ms, send_ms };
    }
    match (reached_ms, done_ms) {
        (Some(r), _) if r > send_ms => TurnWhy::BusyBefore { took_ms: r.saturating_sub(began_ms), end_ms: r, send_ms },
        (r, Some(d)) if d > send_ms => {
            TurnWhy::SlowBuild { took_ms: d.saturating_sub(r.unwrap_or(began_ms)), end_ms: d, send_ms }
        }
        _ => TurnWhy::Late,
    }
}

/// Why a turn made no block, as `GET /chain` (`OwnTurn::reason`) and
/// CHAIN_TURNS_MISSED say it: `None` for one made. A turn too late takes
/// `late`, its times, when the pass kept them; a block not taken over the
/// slot's backup's block (`backup`) is the backup's. A reason counts as
/// missed ([`TurnWhy::missed`]) exactly when [`shown`] says missed.
pub fn reason(o: &Outcome, late: Option<TurnWhy>, backup: impl Fn(&B32) -> bool) -> Option<TurnWhy> {
    let of = |t: &Tried| match t {
        Tried::Built(_) => TurnWhy::NotKept,
        Tried::Late => late.filter(TurnWhy::late).unwrap_or(TurnWhy::Late),
        // Held until its start floor is written (CHAIN_KEY_WAITING).
        Tried::Refused(w) if w == chain_node::driver::duties::HELD => TurnWhy::KeyWaiting,
        Tried::Refused(_) => TurnWhy::KeyRefused,
        Tried::Failed(_) => TurnWhy::BuildFailed,
        Tried::BelowFinal => TurnWhy::OldChain,
        Tried::HeadPast => TurnWhy::ChainMovedOn,
        Tried::NotOurs => TurnWhy::OtherKey,
        Tried::Clock => TurnWhy::ClockOff,
        Tried::NotFollowing => TurnWhy::CatchingUp,
        Tried::ListsWait => TurnWhy::ListsWait,
        Tried::Ran => TurnWhy::NoReason,
    };
    Some(match o {
        Outcome::Made(_) => return None,
        Outcome::NotTaken { chain: Some(c), .. } if backup(c) => TurnWhy::BackupTaken,
        Outcome::NotTaken { chain: Some(_), .. } => TurnWhy::OtherBlock,
        Outcome::NotTaken { chain: None, .. } => TurnWhy::NotKept,
        Outcome::Twin { .. } | Outcome::Elsewhere(_) => TurnWhy::SecondComputer,
        Outcome::Behind(Some(t @ (Tried::Clock | Tried::NotFollowing | Tried::ListsWait))) => of(t),
        Outcome::Behind(_) => TurnWhy::FellBehind,
        Outcome::BeforeStart => TurnWhy::BeforeStart,
        Outcome::BuiltFinal(_) => TurnWhy::CheckedLate,
        Outcome::NoBlock(Some(t)) => of(t),
        Outcome::NoBlock(None) => TurnWhy::DidNotRun,
    })
}

/// The proposer duty, its turns watched (the module doc).
pub struct Turns {
    inner: Box<dyn Duty<DiskChain>>,
    /// The proposer's notes, which it shares with this watch alone.
    notes: Arc<Mutex<Vec<Note>>>,
    book: Book,
    board: Arc<Board>,
    /// The clock the proposer reads after a build, and the rules' send
    /// times: where a turn too late lost its time ([`late_why`]).
    time: Arc<dyn Time>,
    sched: Arc<Schedule>,
    /// The slot the day's turns were last posted for ([`Book::day`]).
    day_at: Option<u64>,
}

impl Turns {
    /// The proposer `inner`, its notes, the board, and the clock it reads
    /// after a build with the rule schedule: a turn too late says where its
    /// time went ([`late_why`]), from the clock read as the duties reach
    /// the proposer and once it is done, two reads that wait for nothing.
    pub fn new(
        inner: Box<dyn Duty<DiskChain>>,
        notes: Arc<Mutex<Vec<Note>>>,
        board: Arc<Board>,
        time: Arc<dyn Time>,
        sched: Arc<Schedule>,
    ) -> Turns {
        Turns { inner, notes, book: Book::default(), board, time, sched, day_at: None }
    }
}

impl Duty<DiskChain> for Turns {
    fn due(&self, now_ms: u64) -> bool {
        self.inner.due(now_ms)
    }

    fn run(&mut self, cx: &mut Cx<'_, DiskChain>, shared: &mut Shared) {
        let slot = cx.now.slot;
        // When the duties reached the proposer, and when it was done.
        let reached = self.time.now_ms();
        self.book.before(slot, cx.now.may_sign, *cx.following() == Follow::Following);
        self.inner.run(cx, shared);
        let done = self.time.now_ms();
        let notes = std::mem::take(&mut *self.notes.lock().unwrap_or_else(|p| p.into_inner()));
        self.book.noted(&notes);
        // The backup duty's turns (8.2), a line each as it decides.
        for n in &notes {
            if let Note::Backup { slot, key, did } = n {
                match backup_line(*slot, key, did) {
                    (true, line) => tracing::warn!("{line}"),
                    (false, line) => tracing::info!("{line}"),
                }
            }
        }
        let clock = cx.choice.clock();
        // When each own block of this pass came: fork choice takes it in at
        // the pass's time.
        for n in &notes {
            if let Note::Proposed { slot: s, .. } = n {
                self.book.came(*s, cx.now.ms.saturating_sub(clock.slot_start(*s)));
            }
        }
        for (epoch, plan) in &shared.plans {
            if let Some(line) = self.book.drawn(slot, *epoch, &plan.own_proposals, |s| clock.epoch(s)) {
                tracing::info!("{line}");
            }
        }
        // Where this pass's turn, too late to send, lost its time (the
        // proposer builds only for the pass's own slot); and an own turn
        // it passed without a note for a block waiting for a TDH day's
        // lists on the head (rule version 5), read once a turn, after the
        // proposer ran.
        let send_ms = self.sched.rules_at(slot).map(|r| u64::from(r.block_send_ms));
        let p = PassSeen {
            slot,
            start_ms: clock.slot_start(slot),
            began_ms: cx.now.ms,
            reached_ms: reached,
            done_ms: done,
            send_ms,
        };
        let tried: Vec<(u64, Tried)> = notes.iter().filter_map(Tried::of).collect();
        self.book.seen(&p, &tried, || cx.chain.lists_wait().is_some());
        let chain = cx.chain;
        let tree = chain.tree();
        let base = (tree.base().root, tree.base().slot);
        let get = |r: &B32| tree.get(r).map(|h| (h.record.slot, h.record.parent, h.header.proposer_key_id));
        // The finalized block's proposer, from its stored bytes: the tree
        // holds no header of it.
        let key_of = |r: &B32| {
            chain
                .store()
                .block_bytes(r)
                .ok()
                .flatten()
                .and_then(|b| Block::decode(&b).ok())
                .map(|b| b.header.proposer_key_id)
        };
        let at = |s: u64| match at_slot(tree.head(), base, get, s) {
            AtSlot::Block(r, None) => AtSlot::Block(r, key_of(&r)),
            a => a,
        };
        let len_of = |s: u64| {
            let e = clock.epoch(s);
            clock.first_slot(e.saturating_add(1)).saturating_sub(clock.first_slot(e))
        };
        // A block the tree holds as a backup's (8.2).
        let backup = |r: &B32| tree.get(r).is_some_and(|h| h.applied.rank == 1);
        let lines = self.book.due(slot, len_of, |s| clock.epoch(s), at, backup);
        let judged = !lines.is_empty();
        for (warn, line) in lines {
            if warn {
                tracing::warn!("{line}");
            } else {
                tracing::info!("{line}");
            }
        }
        let slot_ms = clock.slot_start(slot.saturating_add(1)).saturating_sub(clock.slot_start(slot));
        let epoch = clock.epoch(slot);
        let epoch_slots = clock.first_slot(epoch.saturating_add(1)).saturating_sub(clock.first_slot(epoch));
        // The day's turns change only when a turn is judged or the window
        // moves, once a slot.
        if judged || self.day_at != Some(slot) {
            let day_slots = chain_tx::rules::DAY_MS / slot_ms.max(1);
            self.board.set_day(self.book.day(slot, day_slots, |s| clock.slot_start(s)));
            self.day_at = Some(slot);
        }
        let turns = self.book.shown_at(slot, |s| clock.epoch(s), |s| clock.slot_start(s));
        self.board.set(turns, &self.book, cx.now.ms, slot_ms, epoch_slots);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(n: u8) -> B32 {
        [n; 32]
    }

    /// 8 slots an epoch.
    fn epoch_of(s: u64) -> u64 {
        s / 8
    }

    fn len(_: u64) -> u64 {
        8
    }

    impl Book {
        /// `due` on 8-slot epochs.
        fn due_t(&mut self, slot: u64, len: impl Fn(u64) -> u64, at: impl Fn(u64) -> AtSlot) -> Vec<(bool, String)> {
            self.due(slot, len, epoch_of, at, |_| false)
        }
    }

    fn proposed(slot: u64, root: B32) -> Note {
        Note::Proposed {
            slot,
            root,
            votes: 0,
            auth: 0,
            faults: 0,
            txs: 0,
            repairs: 0,
            bls_checks: 0,
            bls_checks_kept: 0,
            times: Box::default(),
        }
    }

    fn late(slot: u64) -> Note {
        Note::Late { slot, times: Box::default() }
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// The times of the turn the module doc's example gives: finalizing 8
    /// blocks at an epoch's first slot pushed the build past the send time.
    fn epoch_start_late() -> Timing {
        Timing {
            send_ms: 500,
            began_ms: 4,
            pass: chain_node::driver::ports::PassTimes {
                choice: ms(38),
                finalize: ms(641),
                finalized: 8,
                slot_start: ms(3),
                plan: Some(ms(2)),
            },
            step: Some(StepTime::Ahead),
            build: Some(ms(88)),
            checked_ms: Some(776),
            sent_ms: None,
        }
    }

    /// A turn too late says, on its log line alone, the send time and where
    /// the pass's time went; a turn checked at the pass's start has no step,
    /// build or check after it. A block made says when it was sent, and the
    /// finalize before it when the pass committed blocks. `GET /chain`'s
    /// words stay as they are.
    #[test]
    fn a_turns_line_says_where_its_time_went() {
        let k = r(0xa1);
        let t = "chain: own turn at slot 40 (key a1a1a1a1)";
        let late = Outcome::NoBlock(Some(Tried::Late));
        assert_eq!(
            timed_line(40, Some(&k), &late, Some(&epoch_start_late())),
            (
                true,
                format!(
                    "{t}: no block, it was too late to send by the slot's send time, 500 ms: the pass began 4 ms \
                     into the slot; fork choice 38 ms, finalizing 8 blocks 641 ms, slot start 3 ms, plan 2 ms, slot \
                     step ready ahead, build 88 ms; checked 776 ms into the slot"
                )
            )
        );
        // Checked at the pass's start: the pass began past the send time,
        // with nothing finalized and the step not reached.
        let at_start = Timing {
            began_ms: 612,
            pass: chain_node::driver::ports::PassTimes { choice: ms(1), plan: Some(ms(0)), ..Default::default() },
            ..Timing { send_ms: 500, ..Timing::default() }
        };
        assert_eq!(
            timed_line(40, Some(&k), &late, Some(&at_start)).1,
            format!(
                "{t}: no block, it was too late to send by the slot's send time, 500 ms: the pass began 612 ms into \
                 the slot; fork choice 1 ms, slot start 0 ms, plan 0 ms; checked at the pass's start"
            )
        );
        // A step computed in the turn, one block finalized, no planner.
        let now = Timing {
            step: Some(StepTime::Now(ms(140))),
            pass: chain_node::driver::ports::PassTimes { finalized: 1, finalize: ms(70), ..Default::default() },
            ..epoch_start_late()
        };
        assert!(
            timed_line(40, Some(&k), &Outcome::Behind(Some(Tried::Late)), Some(&now)).1.ends_with(
                "the head hasn't reached the slot; no block, it was too late to send by the slot's send time, 500 \
                 ms: the pass began 4 ms into the slot; fork choice 0 ms, finalizing 1 block 70 ms, slot start 0 \
                 ms, slot step 140 ms, build 88 ms; checked 776 ms into the slot"
            ),
            "{:?}",
            timed_line(40, Some(&k), &Outcome::Behind(Some(Tried::Late)), Some(&now))
        );
        // A block made: when it was sent, and the finalize first.
        let sent = Timing { sent_ms: Some(312), ..epoch_start_late() };
        assert_eq!(
            timed_line(40, Some(&k), &Outcome::Made(r(5)), Some(&sent)),
            (
                false,
                format!(
                    "{t}: made, block 05050505 is on the chain; sent 312 ms into the slot, after finalizing 8 blocks \
                     641 ms"
                )
            )
        );
        let quiet = Timing { pass: Default::default(), ..sent };
        assert_eq!(
            timed_line(40, Some(&k), &Outcome::NotTaken { built: r(5), chain: None }, Some(&quiet)).1,
            format!("{t}: built block 05050505, but the chain has no block at that slot; sent 312 ms into the slot")
        );
        // Times say nothing of other outcomes, and no times, no words.
        assert_eq!(timed_line(40, Some(&k), &Outcome::NoBlock(Some(Tried::Clock)), Some(&sent)).1.find(';'), None);
        assert_eq!(timed_line(40, Some(&k), &late, None), outcome_line(40, Some(&k), &late));
        // The API's words, whatever the times.
        assert_eq!(
            shown(40, 5, Some(&k), &late).why.as_deref(),
            Some("no block, it was too late to send by the slot's send time")
        );
    }

    /// The times of the note that stands at a slot reach its line, judged
    /// an epoch on; the board's words leave them out.
    #[test]
    fn a_late_notes_times_reach_its_turns_line() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, k), (11, k)], epoch_of);
        b.before(9, true, true);
        b.noted(&[Note::Late { slot: 9, times: Box::new(epoch_start_late()) }]);
        b.before(11, true, true);
        // A later note at the slot stands, and its times with it: none.
        b.noted(&[Note::Late { slot: 11, times: Box::new(epoch_start_late()) }]);
        b.noted(&[Note::Failed { slot: 11, why: "a read".into() }]);
        let lines = b.due_t(19, len, |_| AtSlot::Empty);
        assert_eq!(lines.len(), 2, "{lines:?}");
        let want =
            "slot 9 (key a1a1a1a1): no block, it was too late to send by the slot's send time, 500 ms: the pass \
             began 4 ms into the slot; fork choice 38 ms, finalizing 8 blocks 641 ms, slot start 3 ms, plan 2 \
             ms, slot step ready ahead, build 88 ms; checked 776 ms into the slot";
        assert!(lines[0].0 && lines[0].1.ends_with(want), "{lines:?}");
        assert_eq!(
            lines[1].1,
            "chain: own turn at slot 11 (key a1a1a1a1): no block, the block couldn't be built: a read"
        );
        let shown = b.shown(19, epoch_of);
        assert_eq!(shown[0].why.as_deref(), Some("no block, it was too late to send by the slot's send time"));
        assert!(b.timing.is_empty(), "let go once judged");
    }

    /// The head chain at a slot: a block there, none (skipped), the head
    /// below it, the finalized block, and below that.
    #[test]
    fn the_head_chains_block_at_a_slot() {
        // The finalized block 1 at slot 10; blocks 2 at 11 and 3 at 13 by
        // keys 0xa2 and 0xa3; the head is block 3.
        let get = |x: &B32| match x[0] {
            2 => Some((11, r(1), r(0xa2))),
            3 => Some((13, r(2), r(0xa3))),
            _ => None,
        };
        let base = (r(1), 10);
        assert_eq!(at_slot(r(3), base, get, 13), AtSlot::Block(r(3), Some(r(0xa3))));
        assert_eq!(at_slot(r(3), base, get, 11), AtSlot::Block(r(2), Some(r(0xa2))));
        assert_eq!(at_slot(r(3), base, get, 12), AtSlot::Empty, "skipped");
        assert_eq!(at_slot(r(3), base, get, 14), AtSlot::Behind, "past the head");
        assert_eq!(at_slot(r(1), base, get, 12), AtSlot::Behind, "the head is the finalized block, below it");
        assert_eq!(at_slot(r(3), base, get, 10), AtSlot::Block(r(1), None), "the finalized block");
        assert_eq!(at_slot(r(3), base, get, 9), AtSlot::Final);
    }

    /// Made when the chain's block is this key's, the one built when one
    /// was; built but not taken when it is another's or none; a twin when
    /// it is another block of this key's; no block, with the reason,
    /// otherwise.
    #[test]
    fn each_turn_is_made_not_taken_or_missed_with_its_reason() {
        let key = r(0xa1);
        let k = Some(&key);
        let built = Tried::Built(r(5));
        assert_eq!(outcome(k, AtSlot::Block(r(5), Some(key)), Some(&built)), Outcome::Made(r(5)));
        assert_eq!(outcome(k, AtSlot::Block(r(5), Some(key)), None), Outcome::Made(r(5)), "built before a restart");
        assert_eq!(outcome(None, AtSlot::Block(r(5), None), Some(&built)), Outcome::Made(r(5)), "no plan, no key");
        assert_eq!(
            outcome(k, AtSlot::Block(r(6), Some(key)), Some(&built)),
            Outcome::Twin { built: r(5), chain: r(6) },
            "another block by this key"
        );
        assert_eq!(
            outcome(k, AtSlot::Block(r(6), Some(r(0xb0))), Some(&built)),
            Outcome::NotTaken { built: r(5), chain: Some(r(6)) }
        );
        assert_eq!(outcome(k, AtSlot::Empty, Some(&built)), Outcome::NotTaken { built: r(5), chain: None });
        assert_eq!(outcome(k, AtSlot::Behind, Some(&built)), Outcome::Behind(Some(built.clone())));
        assert_eq!(
            outcome(k, AtSlot::Block(r(6), Some(key)), Some(&Tried::Late)),
            Outcome::Elsewhere(r(6)),
            "late here, and the chain has a block by this key"
        );
        assert_eq!(outcome(k, AtSlot::Final, Some(&built)), Outcome::BuiltFinal(r(5)));
        assert_eq!(outcome(k, AtSlot::Empty, Some(&Tried::Clock)), Outcome::NoBlock(Some(Tried::Clock)));
        assert_eq!(outcome(k, AtSlot::Block(r(6), Some(r(0xb0))), None), Outcome::NoBlock(None));
    }

    /// The lines: made at info, and a skip for the clock or the chain not
    /// followed, which have alerts of their own; the rest at warn, each
    /// saying why.
    #[test]
    fn the_lines_say_what_happened_and_why() {
        let k = r(0xa1);
        let t = "chain: own turn at slot 40 (key a1a1a1a1)";
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::Made(r(5))),
            (false, format!("{t}: made, block 05050505 is on the chain"))
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::NotTaken { built: r(5), chain: Some(r(6)) }),
            (true, format!("{t}: built block 05050505, but the chain took block 06060606 at that slot"))
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::NotTaken { built: r(5), chain: None }).1,
            format!("{t}: built block 05050505, but the chain has no block at that slot")
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::Twin { built: r(5), chain: r(6) }).1,
            format!(
                "{t}: built block 05050505, but the chain has another block by this key at that slot, 06060606: is \
                 the key signing on a second computer?"
            )
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::Behind(None)),
            (true, format!("{t}: the head hasn't reached the slot"))
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::Behind(Some(Tried::NotFollowing))),
            (
                false,
                format!("{t}: the head hasn't reached the slot; no block, this computer wasn't following the chain")
            )
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::Elsewhere(r(6))),
            (
                true,
                format!(
                    "{t}: the chain has block 06060606 by this key at that slot, which this computer didn't build: \
                     is the key signing on a second computer?"
                )
            )
        );
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::BeforeStart),
            (false, format!("{t}: no block, the slot was before this run started"))
        );
        assert_eq!(
            outcome_line(40, None, &Outcome::Made(r(5))).1,
            "chain: own block at slot 40, in no planned turn: made, block 05050505 is on the chain"
        );
        for (tried, warn, why) in [
            (Tried::Clock, false, "this computer's clock wasn't trusted"),
            (Tried::NotFollowing, false, "this computer wasn't following the chain"),
            (Tried::Late, true, "it was too late to send by the slot's send time"),
            (Tried::Refused("stopped".into()), true, "the key's signer refused: stopped"),
            (Tried::Failed("a read".into()), true, "the block couldn't be built: a read"),
            (Tried::BelowFinal, true, "the head was below the finalized checkpoint"),
            (Tried::HeadPast, true, "the head was already at or past the slot"),
            (Tried::NotOurs, true, "the head's chain gave the slot to another key"),
            (Tried::Ran, true, "the proposer ran in the slot but noted no reason"),
        ] {
            assert_eq!(
                outcome_line(40, Some(&k), &Outcome::NoBlock(Some(tried))),
                (warn, format!("{t}: no block, {why}"))
            );
        }
        assert_eq!(
            outcome_line(40, Some(&k), &Outcome::NoBlock(None)),
            (true, format!("{t}: no block, no pass of the chain's duties ran in the slot"))
        );
        assert_eq!(
            turns_line(5, &[(40, k), (43, r(0xa2))], false),
            "chain: own turns in epoch 5: slot 40 (key a1a1a1a1), slot 43 (key a2a2a2a2)"
        );
        assert_eq!(turns_line(5, &[], true), "chain: own turns in epoch 5 drawn again: none");
    }

    /// The proposer's notes that decide a turn; the ones that don't.
    #[test]
    fn the_notes_that_decide_a_turn() {
        assert_eq!(Tried::of(&proposed(7, r(5))), Some((7, Tried::Built(r(5)))));
        assert_eq!(Tried::of(&late(7)), Some((7, Tried::Late)));
        assert_eq!(Tried::of(&Note::Ahead { slot: 8 }), None);
        assert_eq!(Tried::of(&Note::SystemPastCap { slot: 7, bytes: 1, cap: 0 }), None);
    }

    /// A block built stands over everything; a proposer's note over a skip,
    /// whichever comes first; a skip over the proposer's having run; of two
    /// notes the later.
    #[test]
    fn a_block_built_stands_over_every_other_word() {
        let mut b = Book::default();
        b.before(9, false, true);
        b.noted(&[proposed(9, r(5))]);
        b.before(9, false, true);
        assert_eq!(b.tried.get(&9), Some(&Tried::Built(r(5))));
        b.noted(&[late(10)]);
        b.before(10, false, true);
        assert_eq!(b.tried.get(&10), Some(&Tried::Late), "a later skip doesn't hide the note");
        b.before(11, true, true);
        b.before(11, true, false);
        assert_eq!(b.tried.get(&11), Some(&Tried::NotFollowing), "a skip over having run");
        b.before(11, true, true);
        assert_eq!(b.tried.get(&11), Some(&Tried::NotFollowing));
        b.noted(&[late(12), Note::Failed { slot: 12, why: "a read".into() }]);
        assert_eq!(b.tried.get(&12), Some(&Tried::Failed("a read".into())), "the later note");
    }

    /// Two passes in one slot, the first unable to sign, with own turns
    /// open: no slot lies between them, and nothing panics (the rc.20
    /// devnet's engine stopped 0.8 s after start on `range start is greater
    /// than range end`). A clock that steps back is the same. The slots
    /// between two passes still take the first's skip.
    #[test]
    fn two_passes_in_one_slot_with_turns_open_note_no_slot_between() {
        let k = r(0xa1);
        let mut b = Book::default();
        assert!(b.drawn(8, 1, &[(9, k), (13, k)], epoch_of).is_some());
        b.before(9, false, true);
        b.before(9, false, true);
        b.before(9, true, false);
        assert_eq!(b.tried.get(&9), Some(&Tried::Clock), "of two skips the first");
        b.before(8, true, false);
        assert_eq!(b.tried.get(&13), None);
        b.before(14, true, true);
        assert_eq!(b.tried.get(&13), Some(&Tried::NotFollowing), "turn 13, between the passes at 8 and 14");
        assert_eq!(b.tried.get(&9), Some(&Tried::Clock));
    }

    /// Each turn is judged once, an epoch after its slot; a redraw mid-epoch
    /// keeps the turns past and swaps those to come; a block built in a slot
    /// no plan gave is judged too; a plan that comes late brings its past
    /// turns; and what was tried is let go once no turn needs it.
    #[test]
    fn each_turn_is_judged_once_an_epoch_after_its_slot() {
        let (k, k2) = (r(0xa1), r(0xa2));
        let mut b = Book::default();
        // Epoch 1 (slots 8 to 15): turns at 9 and 13, drawn at slot 8.
        assert!(b.drawn(8, 1, &[(9, k), (13, k)], epoch_of).unwrap().contains("slot 9 (key a1a1a1a1), slot 13"));
        assert_eq!(b.drawn(8, 1, &[(9, k), (13, k)], epoch_of), None, "said once");
        b.before(9, true, true);
        b.noted(&[proposed(9, r(5))]);
        // A redraw at slot 11 gives 12 in place of 13, and drops 9.
        let line = b.drawn(11, 1, &[(12, k2)], epoch_of).unwrap();
        assert_eq!(line, "chain: own turns in epoch 1 drawn again: slot 12 (key a2a2a2a2)");
        assert_eq!(b.open.keys().copied().collect::<Vec<_>>(), [9, 12], "9 is past and kept, 13 swapped for 12");
        // A block built at 14, a slot no plan gave.
        b.noted(&[proposed(14, r(6))]);
        let chain = |s: u64| match s {
            9 => AtSlot::Block(r(5), Some(k)),
            14 => AtSlot::Block(r(6), Some(k2)),
            _ => AtSlot::Empty,
        };
        assert!(b.due_t(16, len, chain).is_empty(), "not an epoch on");
        let lines = b.due_t(17, len, chain);
        assert_eq!(
            lines,
            [(false, "chain: own turn at slot 9 (key a1a1a1a1): made, block 05050505 is on the chain".into())]
        );
        let lines = b.due_t(22, len, chain);
        assert_eq!(lines.len(), 2, "12 and 14: {lines:?}");
        assert!(
            lines[0].1.contains("slot 12") && lines[0].1.ends_with("no pass of the chain's duties ran in the slot")
        );
        assert!(lines[1].1.starts_with("chain: own block at slot 14, in no planned turn: made"));
        assert!(b.due_t(40, len, chain).is_empty(), "each judged once");
        // Epoch 4 first drawn with no turns, then redrawn at slot 35 with
        // turns at 33 and 37: only 37, still to come, opens.
        assert_eq!(b.drawn(32, 4, &[], epoch_of), None);
        assert!(b.drawn(35, 4, &[(33, k), (37, k)], epoch_of).unwrap().contains("drawn again"));
        assert!(b.open.contains_key(&37) && !b.open.contains_key(&33));
        b.before(37, true, true);
        b.due_t(45, len, chain);
        // A plan for epoch 5 (40 to 47) that comes at slot 44 brings 41.
        b.before(41, true, true);
        assert!(b.drawn(44, 5, &[(41, k)], epoch_of).is_some());
        let lines = b.due_t(49, len, chain);
        assert_eq!(
            lines[0].1,
            "chain: own turn at slot 41 (key a1a1a1a1): no block, the proposer ran in the slot but noted no reason"
        );
        // What was tried, let go once no turn needs it.
        for s in 50..200 {
            b.before(s, true, true);
        }
        b.due_t(200, len, chain);
        assert!(b.tried.len() as u64 <= KEEP_SLOTS + 1, "{}", b.tried.len());
        assert!(b.said.keys().all(|e| *e + 2 >= 25));
    }

    /// Slot 0, the anchor's, is no turn.
    #[test]
    fn the_anchors_slot_is_no_turn() {
        let mut b = Book::default();
        let k = r(0xa1);
        assert_eq!(
            b.drawn(0, 0, &[(0, k), (2, k)], epoch_of).unwrap(),
            "chain: own turns in epoch 0: slot 2 (key a1a1a1a1)"
        );
        assert_eq!(b.drawn(0, 0, &[(0, k), (2, k)], epoch_of), None, "the same turns");
        assert_eq!(b.drawn(0, 1, &[(0, k)], epoch_of), None);
        assert_eq!(b.open.keys().copied().collect::<Vec<_>>(), [2]);
    }

    /// A turn of a slot before this run's first pass says so, at info.
    #[test]
    fn a_turn_before_this_run_started_says_so() {
        let mut b = Book::default();
        b.before(12, true, true);
        b.drawn(12, 1, &[(9, r(0xa1)), (14, r(0xa1))], epoch_of);
        let lines = b.due_t(22, len, |_| AtSlot::Empty);
        assert_eq!(
            lines[0],
            (false, "chain: own turn at slot 9 (key a1a1a1a1): no block, the slot was before this run started".into())
        );
        assert!(lines[1].0 && lines[1].1.ends_with("no pass of the chain's duties ran in the slot"), "{lines:?}");
    }

    /// A run that starts in its own turn's slot, after the run before built
    /// the block: its proposer finds the head past the slot, and the
    /// chain's block by this key is made, not a second computer's. A run
    /// that saw the whole slot and built nothing is asked about one.
    #[test]
    fn a_restart_in_its_own_slot_is_no_second_computer() {
        let (k, chain) = (r(0xa1), |_: u64| AtSlot::Block(r(7), Some(r(0xa1))));
        let mut b = Book::default();
        b.before(12, true, true);
        b.drawn(12, 1, &[(12, k)], epoch_of);
        b.noted(&[Note::HeadPast { slot: 12 }]);
        assert_eq!(
            b.due_t(20, len, chain),
            [(false, "chain: own turn at slot 12 (key a1a1a1a1): made, block 07070707 is on the chain".into())]
        );
        let mut b = Book::default();
        b.before(11, true, true);
        b.drawn(11, 1, &[(12, k)], epoch_of);
        b.before(12, true, true);
        b.noted(&[Note::HeadPast { slot: 12 }]);
        assert!(b.due_t(20, len, chain)[0].1.contains("is the key signing on a second computer?"));
    }

    /// A turn in a slot no pass ran in, a pass outlasting slots while the
    /// chain catches up: after a pass that wasn't following, it isn't
    /// counted; after one that was, no pass ran in the slot, and it is.
    #[test]
    fn a_turn_no_pass_ran_in_while_catching_up_is_not_counted() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, false);
        b.drawn(8, 1, &[(9, k), (11, k), (13, k)], epoch_of);
        b.before(10, true, false);
        b.before(12, true, true);
        b.before(14, true, true);
        let lines = b.due_t(22, len, |_| AtSlot::Empty);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert_eq!(
            lines[0],
            (
                false,
                "chain: own turn at slot 9 (key a1a1a1a1): no block, this computer wasn't following the chain".into()
            )
        );
        assert!(!lines[1].0 && lines[1].1.contains("slot 11") && lines[1].1.ends_with("wasn't following the chain"));
        assert!(
            lines[2].0
                && lines[2].1.contains("slot 13")
                && lines[2].1.ends_with("no pass of the chain's duties ran in the slot")
        );
        assert_eq!(b.missed, 1);
    }

    /// A turn the head hasn't reached waits, and is said as such after
    /// HOLD_EPOCHS.
    #[test]
    fn a_turn_the_head_hasnt_reached_waits() {
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, r(0xa1))], epoch_of);
        let behind = |_: u64| AtSlot::Behind;
        assert!(b.due_t(17, len, behind).is_empty());
        assert!(b.due_t(9 + 4 * 8 - 1, len, behind).is_empty());
        assert_eq!(
            b.due_t(9 + 4 * 8, len, behind),
            [(true, "chain: own turn at slot 9 (key a1a1a1a1): the head hasn't reached the slot".into())]
        );
    }

    /// What `GET /chain` shows of each outcome: made with its block, missed
    /// with what happened, the skips with alerts of their own and the
    /// turns before this run not counted, and a block by this key from
    /// elsewhere on its own.
    #[test]
    fn each_outcome_shows_as_made_missed_not_counted_or_second_computer() {
        let k = r(0xa1);
        let show = |o: Outcome| {
            let t = shown(40, 5, Some(&k), &o);
            (t.outcome, t.block, t.why)
        };
        assert_eq!(show(Outcome::Made(r(5))), (TurnOutcome::Made, Some("05050505".into()), None));
        assert_eq!(
            show(Outcome::NotTaken { built: r(5), chain: Some(r(6)) }),
            (
                TurnOutcome::Missed,
                Some("05050505".into()),
                Some("built block 05050505, but the chain took block 06060606 at that slot".into())
            )
        );
        assert_eq!(
            show(Outcome::NoBlock(Some(Tried::Late))),
            (TurnOutcome::Missed, None, Some("no block, it was too late to send by the slot's send time".into()))
        );
        assert_eq!(show(Outcome::NoBlock(Some(Tried::Clock))).0, TurnOutcome::NotCounted);
        assert_eq!(show(Outcome::Behind(Some(Tried::NotFollowing))).0, TurnOutcome::NotCounted);
        assert_eq!(show(Outcome::BeforeStart).0, TurnOutcome::NotCounted);
        assert_eq!(show(Outcome::BuiltFinal(r(5))).0, TurnOutcome::NotCounted);
        assert_eq!(show(Outcome::Behind(None)).0, TurnOutcome::Missed);
        assert_eq!(show(Outcome::Elsewhere(r(6))).0, TurnOutcome::SecondComputer);
        assert_eq!(show(Outcome::Twin { built: r(5), chain: r(6) }).1, Some("06060606".into()));
        let t = shown(40, 5, None, &Outcome::Made(r(5)));
        assert_eq!((t.slot, t.epoch, t.key), (40, 5, None));
        assert_eq!(shown(40, 5, Some(&k), &Outcome::Made(r(5))).key, Some("a1a1a1a1".into()));
    }

    /// Turns missed in a row raise CHAIN_TURNS_MISSED, at AL3 at two and AL2
    /// from three that span an epoch; a turn made starts the count over; a
    /// skip with its own alert, a slot the head's chain gave another key,
    /// and a head behind a slot before this run neither count nor start it
    /// over.
    #[test]
    fn turns_missed_in_a_row_raise_the_alert_by_count() {
        use node_api::chain_off::{CHAIN_TURNS_MISSED, TURNS_MISSED};
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k), (10, k), (11, k), (12, k), (13, k), (14, k), (15, k)], epoch_of);
        b.noted(&[proposed(10, r(5)), Note::NotOurs { slot: 13 }]);
        b.before(12, false, true);
        let chain = |s: u64| if s == 10 { AtSlot::Block(r(5), Some(k)) } else { AtSlot::Empty };
        let board = Board::default();
        let step = |b: &mut Book, slot: u64| {
            b.due_t(slot, len, chain);
            board.set(b.shown(slot, epoch_of), b, slot * 1_000, 1_000, 8);
            board.alerts(slot * 1_000).into_iter().map(|(c, l, w)| (c, l, w == TURNS_MISSED)).collect::<Vec<_>>()
        };
        assert_eq!(step(&mut b, 17), [], "9 missed: one");
        assert_eq!(step(&mut b, 18), [], "10 made: the count starts over");
        assert_eq!(step(&mut b, 19), [], "11 missed: one");
        assert_eq!(step(&mut b, 20), [], "12 skipped for the clock: not counted");
        assert_eq!(step(&mut b, 21), [], "13 the head's chain gave another key: not counted");
        assert_eq!(step(&mut b, 22), [(CHAIN_TURNS_MISSED, AlertLevel::AL3, true)], "14 missed: two in a row");
        assert_eq!(step(&mut b, 23), [(CHAIN_TURNS_MISSED, AlertLevel::AL3, true)], "15 missed: three within an epoch");
        let shown: Vec<(u64, TurnOutcome)> = board.turns().iter().map(|t| (t.slot, t.outcome)).collect();
        assert_eq!(
            shown,
            [
                (9, TurnOutcome::Missed),
                (10, TurnOutcome::Made),
                (11, TurnOutcome::Missed),
                (12, TurnOutcome::NotCounted),
                (13, TurnOutcome::NotCounted),
                (14, TurnOutcome::Missed),
                (15, TurnOutcome::Missed)
            ]
        );
        // Three that span an epoch are the holder's.
        b.drawn(16, 2, &[(17, k), (19, k), (22, k)], epoch_of);
        for slot in [25, 27, 32] {
            step(&mut b, slot);
        }
        assert_eq!(
            step(&mut b, 33),
            [(CHAIN_TURNS_MISSED, AlertLevel::AL2, true)],
            "six in a row, 11 to 22: the holder's"
        );
        assert_eq!(board.alerts(33_000 + STALE_SLOTS * 1_000), board.alerts(33_000), "fresh to the last slot");
        assert!(board.alerts(33_001 + STALE_SLOTS * 1_000).is_empty(), "stale: the chain's thread stalled");
        // A head behind a slot before this run started isn't counted.
        let mut b = Book::default();
        b.before(12, true, true);
        b.drawn(12, 1, &[(9, k)], epoch_of);
        b.due_t(9 + 4 * 8, len, |_| AtSlot::Behind);
        assert_eq!(b.shown(41, epoch_of).len(), 0, "epoch 1 is out of the window by now");
        assert_eq!((b.missed(), b.judged.get(&9).map(|t| t.outcome)), (0, None));
    }

    /// A block by one of this computer's keys that it didn't make raises
    /// CHAIN_KEY_ELSEWHERE at AL1, naming the slot, for the rest of the
    /// run, stale or not.
    #[test]
    fn a_block_by_this_key_from_elsewhere_raises_the_key_elsewhere_alert() {
        use node_api::chain_off::{key_elsewhere, CHAIN_KEY_ELSEWHERE};
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(10, k)], epoch_of);
        b.before(10, true, true);
        b.noted(&[Note::HeadPast { slot: 10 }]);
        let board = Board::default();
        b.due_t(18, len, |_| AtSlot::Block(r(6), Some(k)));
        board.set(b.shown(18, epoch_of), &b, 18_000, 1_000, 8);
        let want = vec![(CHAIN_KEY_ELSEWHERE, AlertLevel::AL1, key_elsewhere(10))];
        assert_eq!(board.alerts(18_000), want);
        b.due_t(60, len, |_| AtSlot::Empty);
        board.set(b.shown(60, epoch_of), &b, 60_000, 1_000, 8);
        assert_eq!(board.alerts(10_000_000), want, "for the rest of the run, stale or not");
        // A chain re-opened in the run: a new Book, the same Board.
        let fresh = Book::default();
        board.set(Vec::new(), &fresh, 70_000, 1_000, 8);
        assert_eq!(board.alerts(70_000), want, "held over a re-open: only a restart clears it");
    }

    /// The board shows the current epoch's turns and the two before: those
    /// judged, those whose slot has passed as checking, and those to come,
    /// each with the block built for it, if any; older epochs' and later
    /// ones' not.
    #[test]
    fn the_board_shows_this_epoch_and_the_two_before() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k)], epoch_of);
        b.drawn(8, 2, &[(17, k), (20, k)], epoch_of);
        b.drawn(8, 3, &[(25, k)], epoch_of);
        b.noted(&[proposed(17, r(5))]);
        b.due_t(18, len, |_| AtSlot::Empty);
        let at = |b: &Book, slot: u64| {
            b.shown(slot, epoch_of).iter().map(|t| (t.slot, t.outcome, t.block.clone())).collect::<Vec<_>>()
        };
        assert_eq!(
            at(&b, 18),
            [
                (9, TurnOutcome::Missed, None),
                (17, TurnOutcome::Checking, Some("05050505".into())),
                (20, TurnOutcome::ToCome, None)
            ],
            "epochs 1 and 2; epoch 3 not yet"
        );
        b.due_t(26, len, |_| AtSlot::Empty);
        assert_eq!(at(&b, 26).iter().map(|t| t.0).collect::<Vec<_>>(), [9, 17, 20, 25], "epochs 1 to 3");
        assert_eq!(at(&b, 25).last().map(|t| t.1), Some(TurnOutcome::Checking), "its slot now: checking");
        b.due_t(33, len, |_| AtSlot::Empty);
        assert_eq!(at(&b, 33).iter().map(|t| t.0).collect::<Vec<_>>(), [17, 20, 25], "epoch 1 gone at epoch 4");
    }

    #[test]
    fn a_backup_turn_is_never_a_proposers_turn_or_a_miss() {
        // 8.2: the backup duty's notes, made or skipped, open no turn, are
        // judged by no epoch's check, count for no CHAIN_TURNS_MISSED and
        // no CHAIN_KEY_ELSEWHERE, even when the chain's block at the slot
        // is this key's, a backup block made before a restart.
        let mut b = Book::default();
        b.before(10, true, true);
        b.noted(&[
            Note::Backup { slot: 10, key: r(7), did: BackupDid::Made { root: r(70) } },
            Note::Backup { slot: 11, key: r(7), did: BackupDid::Skipped(BackupSkip::Late) },
            Note::Backup { slot: 12, key: r(7), did: BackupDid::Failed("no".into()) },
        ]);
        let lines = b.due_t(40, len, |s| AtSlot::Block(r(60 + s as u8), Some(r(7))));
        assert_eq!(lines, Vec::<(bool, String)>::new());
        assert_eq!((b.missed(), b.elsewhere), (0, None));
        assert!(b.shown(40, epoch_of).is_empty());
    }

    #[test]
    fn a_turn_lost_to_the_backup_says_when_its_block_came() {
        // Slot 9's block built here came at +16,200 ms; the chain took
        // the backup's block 0x06 there (rank 1): the line says both, a
        // warning and a miss. A block taken over another proposer's block,
        // or with no time kept, keeps its words.
        let k = r(0xa1);
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, k)], epoch_of);
        b.before(9, true, true);
        b.noted(&[proposed(9, r(5))]);
        b.came(9, 16_200);
        b.came(9, 17_000);
        let lines = b.due(17, len, epoch_of, |_| AtSlot::Block(r(6), Some(r(0xb2))), |x: &B32| *x == r(6));
        assert_eq!(
            lines,
            [(
                true,
                "chain: own turn at slot 9 (key a1a1a1a1): your block 05050505 came at +16200 ms; the backup's \
                 block 06060606 was taken"
                    .into()
            )]
        );
        assert_eq!(b.missed(), 1);
        assert!(b.came.is_empty(), "let go once judged");
        let (warn, line) = backup_taken_line(9, Some(&k), &r(5), &r(6), None);
        assert!(warn && line.ends_with("your block 05050505; the backup's block 06060606 was taken"), "{line}");
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, k)], epoch_of);
        b.before(9, true, true);
        b.noted(&[proposed(9, r(5))]);
        let lines = b.due_t(17, len, |_| AtSlot::Block(r(6), Some(r(0xb2))));
        assert!(lines[0].1.ends_with("but the chain took block 06060606 at that slot"), "{:?}", lines);
    }

    #[test]
    fn a_backup_turns_lines() {
        let (k, x) = (r(0xab), r(0xcd));
        let line = |did| backup_line(9, &k, &did);
        assert_eq!(
            line(BackupDid::Made { root: x }),
            (false, "chain: own backup turn at slot 9 (key abababab): made, block cdcdcdcd sent".to_string())
        );
        assert_eq!(
            line(BackupDid::NotNeeded { block: x, after_ms: Some(812) }).1,
            "chain: own backup turn at slot 9 (key abababab): not needed (the proposer's block came at +812 ms)"
        );
        let late = line(BackupDid::Skipped(BackupSkip::Late));
        assert_eq!(
            late,
            (
                true,
                "chain: own backup turn at slot 9 (key abababab): skipped (it was too late to send before the vote deadline)"
                    .to_string()
            )
        );
        assert!(!line(BackupDid::Skipped(BackupSkip::ProposerCopy)).0, "a silence the rules ask for, at info");
        assert!(!line(BackupDid::Skipped(BackupSkip::Quiet)).0);
        let off = line(BackupDid::Skipped(BackupSkip::SwitchedOff));
        assert!(!off.0, "the holder's own switch, at info");
        assert!(off.1.ends_with("skipped (the release list turns the backup duty off)"), "{}", off.1);
    }

    /// Each outcome's reason (`GET /chain`'s `reason`, the alert's and
    /// `validator status`'s why): the signal in the turn, a reason, and its
    /// words. A reason counts as missed exactly when the turn shows as
    /// missed, so the alert's counts and the turns shown agree.
    #[test]
    fn each_turns_signal_maps_to_its_reason_and_words() {
        use node_api::chain_off::turn_why;
        let k = r(0xa1);
        let busy = TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 };
        let held = Tried::Refused(chain_node::driver::duties::HELD.into());
        let no = |b: &B32| *b == r(0xee);
        let cases = [
            (Outcome::Made(r(5)), None, None, ""),
            (
                Outcome::NoBlock(Some(Tried::Late)),
                Some(busy),
                Some(busy),
                "other work kept your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block \
                 has to be sent within",
            ),
            (
                Outcome::NoBlock(Some(Tried::Late)),
                None,
                Some(TurnWhy::Late),
                "your validator was too late to send its block in time",
            ),
            (
                Outcome::NoBlock(Some(Tried::HeadPast)),
                None,
                Some(TurnWhy::ChainMovedOn),
                "by the time your validator got to its turn, the chain had already moved past it",
            ),
            (
                Outcome::NotTaken { built: r(5), chain: None },
                None,
                Some(TurnWhy::NotKept),
                "your validator made its block, but the other validators didn't keep it",
            ),
            (
                Outcome::NotTaken { built: r(5), chain: Some(r(6)) },
                None,
                Some(TurnWhy::OtherBlock),
                "your validator made its block, but the other validators kept a different block for that turn",
            ),
            (
                Outcome::NotTaken { built: r(5), chain: Some(r(0xee)) },
                None,
                Some(TurnWhy::BackupTaken),
                "your validator's block came too late, so the other validators kept a backup block from another \
                 validator",
            ),
            (
                Outcome::Behind(None),
                None,
                Some(TurnWhy::FellBehind),
                "the chain on this computer never got as far as that turn: your validator was behind, or the \
                 network made no blocks then",
            ),
            (Outcome::Behind(Some(Tried::Built(r(5)))), None, Some(TurnWhy::FellBehind), "never got as far"),
            (Outcome::Behind(Some(Tried::Late)), None, Some(TurnWhy::FellBehind), "never got as far"),
            (
                Outcome::NoBlock(None),
                None,
                Some(TurnWhy::DidNotRun),
                "your validator did no chain work while its turn lasted",
            ),
            (
                Outcome::NoBlock(Some(held)),
                None,
                Some(TurnWhy::KeyWaiting),
                "your validator's key was still waiting to sign again after the validator started",
            ),
            (
                Outcome::NoBlock(Some(Tried::Refused("refused: a slot below".into()))),
                None,
                Some(TurnWhy::KeyRefused),
                "your validator's key refused to sign the block",
            ),
            (
                Outcome::NoBlock(Some(Tried::Failed("a read".into()))),
                None,
                Some(TurnWhy::BuildFailed),
                "your validator couldn't build the block because of an error",
            ),
            (
                Outcome::NoBlock(Some(Tried::BelowFinal)),
                None,
                Some(TurnWhy::OldChain),
                "your validator's copy of the chain was out of date, so it couldn't build on it",
            ),
            (
                Outcome::NoBlock(Some(Tried::Ran)),
                None,
                Some(TurnWhy::NoReason),
                "your validator ran at its turn but didn't record why it made no block",
            ),
            (
                Outcome::NoBlock(Some(Tried::Clock)),
                None,
                Some(TurnWhy::ClockOff),
                "your validator couldn't trust this computer's clock, so it signed nothing",
            ),
            (
                Outcome::Behind(Some(Tried::NotFollowing)),
                None,
                Some(TurnWhy::CatchingUp),
                "your validator was catching up with the chain, so it signed nothing",
            ),
            (
                Outcome::NoBlock(Some(Tried::ListsWait)),
                None,
                Some(TurnWhy::ListsWait),
                "your validator was waiting for a day's TDH lists from other validators, so it signed nothing",
            ),
            (
                Outcome::NoBlock(Some(Tried::NotOurs)),
                None,
                Some(TurnWhy::OtherKey),
                "the chain gave that turn to another validator",
            ),
            (Outcome::BeforeStart, None, Some(TurnWhy::BeforeStart), "the turn came before your validator started"),
            (Outcome::BuiltFinal(r(5)), None, Some(TurnWhy::CheckedLate), "the chain settled that turn"),
            (
                Outcome::Elsewhere(r(6)),
                None,
                Some(TurnWhy::SecondComputer),
                "another computer made a block for that turn with this key",
            ),
            (Outcome::Twin { built: r(5), chain: r(6) }, None, Some(TurnWhy::SecondComputer), "another computer"),
        ];
        for (o, late, want, words) in cases {
            let got = reason(&o, late, no);
            assert_eq!(got, want, "{o:?}");
            if let Some(w) = got {
                assert!(turn_why(&w).contains(words), "{o:?}: {}", turn_why(&w));
            }
            let missed = shown(40, 5, Some(&k), &o).outcome == TurnOutcome::Missed;
            assert_eq!(got.is_some_and(|w| w.missed()), missed, "{o:?}: the alert's count and the turn shown agree");
        }
        // Times kept for a turn too late stand only for a turn too late.
        assert_eq!(reason(&Outcome::NoBlock(Some(Tried::HeadPast)), Some(busy), no), Some(TurnWhy::ChainMovedOn));
    }

    /// Where a turn too late lost its time, from its pass: the pass began
    /// past the send time; the work before the proposer ended past it; or
    /// the build did; each with when it ended, past the send time. A short
    /// build after a long wait is the build's, ending past the send time.
    /// No send time, no times; no part past it, no times.
    #[test]
    fn a_late_turns_time_goes_to_the_part_that_ran_past_the_send_time() {
        let late = |b, r, d| late_why(b, r, d, Some(500));
        assert_eq!(late(812, Some(830), Some(840)), TurnWhy::StartedLate { at_ms: 812, send_ms: 500 });
        assert_eq!(late(4, Some(645), Some(733)), TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 });
        assert_eq!(late(4, Some(42), Some(733)), TurnWhy::SlowBuild { took_ms: 691, end_ms: 733, send_ms: 500 });
        assert_eq!(late(4, None, Some(733)), TurnWhy::SlowBuild { took_ms: 729, end_ms: 733, send_ms: 500 });
        // The planner ran to 0.45 s, then a build of 0.3 s.
        assert_eq!(late(4, Some(450), Some(750)), TurnWhy::SlowBuild { took_ms: 300, end_ms: 750, send_ms: 500 });
        assert_eq!(late(4, Some(501), Some(501)), TurnWhy::BusyBefore { took_ms: 497, end_ms: 501, send_ms: 500 });
        assert_eq!(late(4, Some(42), Some(480)), TurnWhy::Late, "nothing ran past the send time");
        assert_eq!(late_why(4, Some(42), Some(733), None), TurnWhy::Late, "no send time");
        assert_eq!(late(4, None, None), TurnWhy::Late, "no clock");
        assert_eq!(late(500, None, None), TurnWhy::Late, "at the send time is not past it");
        // Whatever part ran past it, the words name a time past the send
        // time.
        for (b, r, d) in [(812, Some(830), Some(840)), (4, Some(501), Some(501)), (4, Some(450), Some(750))] {
            let words = node_api::chain_off::turn_why(&late(b, r, d));
            assert!(words.contains("past the 0.5 seconds a block has to be sent within"), "{words}");
            assert!(!words.contains(" 0.5 seconds into") && !words.contains("took 0 seconds"), "{words}");
        }
    }

    /// A turn too late with its times: its reason has them, judged an
    /// epoch on, and `GET /chain`'s turn carries it; the log's words stay.
    /// Times kept for a slot no turn needs are let go.
    #[test]
    fn a_late_turns_times_reach_its_reason() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, k)], epoch_of);
        b.before(9, true, true);
        b.note(9, Tried::Late);
        let busy = TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 };
        b.late_at(9, busy);
        let lines = b.due_t(17, len, |_| AtSlot::Empty);
        assert_eq!(
            lines,
            [(
                true,
                "chain: own turn at slot 9 (key a1a1a1a1): no block, it was too late to send by the slot's send time"
                    .into()
            )]
        );
        let t = &b.shown(17, epoch_of)[0];
        assert_eq!((t.outcome, t.reason), (TurnOutcome::Missed, Some(busy)));
        assert_eq!(t.why.as_deref(), Some("no block, it was too late to send by the slot's send time"));
        assert!(b.late.is_empty(), "let go once judged");
        b.late_at(20, busy);
        b.late_at(20 + KEEP_SLOTS + 1, busy);
        assert_eq!(b.late.keys().copied().collect::<Vec<_>>(), [20 + KEEP_SLOTS + 1], "no turn needs slot 20");
    }

    /// A turn the proposer passed without a note while a block waited for
    /// a TDH day's lists: not counted, as a skip for the clock isn't, and
    /// so are the turns no pass ran in before the next pass.
    #[test]
    fn a_turn_held_by_a_lists_wait_is_not_counted() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k), (10, k), (12, k)], epoch_of);
        b.before(9, true, true);
        assert!(b.ran_open(9));
        b.waiting(9);
        assert!(!b.ran_open(9), "once a turn");
        // No pass at 10; the pass at 11 runs.
        b.before(11, true, true);
        b.before(12, true, true);
        let lines = b.due_t(20, len, |_| AtSlot::Empty);
        assert_eq!(lines.len(), 3, "{lines:?}");
        assert!(!lines[0].0 && lines[0].1.ends_with("held this computer's blocks"), "{lines:?}");
        assert!(!lines[1].0 && lines[1].1.contains("slot 10"), "the slot no pass ran in: {lines:?}");
        assert!(lines[2].0 && lines[2].1.ends_with("the proposer ran in the slot but noted no reason"), "{lines:?}");
        let shown: Vec<_> = b.shown(20, epoch_of).iter().map(|t| (t.slot, t.outcome, t.reason)).collect();
        assert_eq!(
            shown,
            [
                (9, TurnOutcome::NotCounted, Some(TurnWhy::ListsWait)),
                (10, TurnOutcome::NotCounted, Some(TurnWhy::ListsWait)),
                (12, TurnOutcome::Missed, Some(TurnWhy::NoReason))
            ]
        );
        assert_eq!(b.missed(), 1);
        // A note stands over the wait; a turn that isn't open isn't read.
        let mut b = Book::default();
        b.drawn(8, 1, &[(9, k)], epoch_of);
        b.before(9, true, true);
        b.note(9, Tried::Late);
        assert!(!b.ran_open(9));
        b.before(10, true, true);
        assert!(!b.ran_open(10), "no turn at 10");
    }

    /// The turns counted in the last day: how many, how many missed, and
    /// why, most first, a reason's times its last turn's; older ones let
    /// go; since the first pass while the run is younger than a day.
    #[test]
    fn the_days_turns_say_how_many_missed_and_why() {
        let k = r(0xa1);
        let start = |s: u64| s * 1_000;
        let mut b = Book::default();
        assert_eq!(b.day(10, 100, start), None, "no turn judged");
        b.before(8, true, true);
        // Epoch 1: 9 made, 10 and 12 too late with times, 11 not kept, 13
        // skipped for the clock (not counted).
        b.drawn(8, 1, &[(9, k), (10, k), (11, k), (12, k), (13, k)], epoch_of);
        b.noted(&[proposed(9, r(5)), proposed(11, r(7))]);
        for (s, took) in [(10, 600), (12, 700)] {
            b.note(s, Tried::Late);
            b.late_at(s, TurnWhy::SlowBuild { took_ms: took, end_ms: took + 40, send_ms: 500 });
        }
        b.before(13, false, true);
        b.due_t(22, len, |s| if s == 9 { AtSlot::Block(r(5), Some(k)) } else { AtSlot::Empty });
        let d = b.day(22, 100, start).unwrap();
        assert_eq!((d.since, d.since_start, d.turns, d.missed), (8_000, true, 4, 3));
        assert_eq!(
            d.reasons,
            [
                TurnCount { reason: TurnWhy::SlowBuild { took_ms: 700, end_ms: 740, send_ms: 500 }, count: 2 },
                TurnCount { reason: TurnWhy::NotKept, count: 1 }
            ],
            "most first, with the last one's times"
        );
        // A day of 10 slots on: the window starts at slot 13, past the
        // first pass, and only turns from it on count.
        assert_eq!(b.day(22, 10, start).map(|d| (d.since, d.since_start, d.turns)), None, "all let go");
        assert!(b.day.is_empty());
    }

    /// Turns at `slots` for key 0xa1, drawn by epoch; those in `late` too
    /// late after 0.65 s of other work, the rest made; judged at `at`.
    fn turns_of(b: &mut Book, slots: std::ops::Range<u64>, late: &[u64], at: u64) {
        let k = r(0xa1);
        for e in (slots.start / 8)..=((slots.end - 1) / 8) {
            let own: Vec<(u64, B32)> = slots.clone().filter(|s| s / 8 == e).map(|s| (s, k)).collect();
            b.drawn(slots.start, e, &own, epoch_of);
        }
        for s in slots.clone() {
            if late.contains(&s) {
                b.note(s, Tried::Late);
                b.late_at(s, TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 });
            } else {
                b.noted(&[proposed(s, r(s as u8))]);
            }
        }
        let chain = |s: u64| if late.contains(&s) { AtSlot::Empty } else { AtSlot::Block(r(s as u8), Some(k)) };
        b.due(at, len, epoch_of, chain, |_| false);
    }

    /// The board after a pass at `slot`, and its alerts then.
    fn posted(board: &Board, b: &mut Book, slot: u64) -> Vec<(&'static str, AlertLevel, String)> {
        board.set(b.shown(slot, epoch_of), b, slot * 1_000, 1_000, 8);
        board.set_day(b.day(slot, 2_880, |s| s * 1_000));
        board.alerts(slot * 1_000)
    }

    /// CHAIN_TURNS_MISSED from the day's turns: raised once the last day's
    /// misses are two or more and at least one in ten of its turns, even
    /// with turns made since; held while they are at least one in fifteen,
    /// then cleared; never raised for two of twenty-one. Its words say how
    /// many of how many, why and the alert's step, never "if this is rare".
    /// Stale, nothing; one of one, nothing.
    #[test]
    fn the_days_turns_raise_the_alert_with_how_many_and_why() {
        use node_api::chain_off::CHAIN_TURNS_MISSED;
        let board = Board::default();
        let mut b = Book::default();
        b.before(8, true, true);
        // Two late turns of eighteen, apart: one in nine.
        turns_of(&mut b, 9..27, &[12, 20], 40);
        let alerts = posted(&board, &mut b, 40);
        assert_eq!(alerts.len(), 1, "{alerts:?}");
        let (code, level, words) = &alerts[0];
        assert_eq!((*code, *level), (CHAIN_TURNS_MISSED, AlertLevel::AL3));
        assert!(
            words.starts_with(
                "Your validator missed 2 of its 18 turns to make a block since it started. Why: other work kept \
                 your validator busy until 0.65 seconds into the turn, past the 0.5 seconds a block has to be sent \
                 within. These times are from the most recent one. What to do: keep this computer awake and free \
                 of other heavy work, and report it if that doesn't help."
            ),
            "{words}"
        );
        // Two of twenty-one: held, at least one in fifteen.
        turns_of(&mut b, 41..44, &[], 52);
        assert_eq!(b.day(52, 2_880, |s| s * 1_000).map(|d| (d.turns, d.missed)), Some((21, 2)));
        assert_eq!(posted(&board, &mut b, 52).len(), 1, "held at two of twenty-one");
        // Two of thirty-two: under one in fifteen, cleared.
        turns_of(&mut b, 49..60, &[], 70);
        assert_eq!(b.day(70, 2_880, |s| s * 1_000).map(|d| (d.turns, d.missed)), Some((32, 2)));
        assert!(posted(&board, &mut b, 70).is_empty(), "two of thirty-two");
        // A board that never raised it: two of twenty-one, under one in
        // ten, quiet.
        let (fresh, mut c) = (Board::default(), Book::default());
        c.before(8, true, true);
        turns_of(&mut c, 9..30, &[12, 20], 40);
        assert!(posted(&fresh, &mut c, 40).is_empty(), "two of twenty-one, never raised");
        // Stale: nothing, as before.
        board.set_day(Some(OwnTurnsDay { since: 0, since_start: false, turns: 4, missed: 4, reasons: vec![] }));
        assert!(board.alerts(70_000 + (STALE_SLOTS + 1) * 1_000).is_empty());
        // One of one isn't enough.
        let (one, mut b) = (Board::default(), Book::default());
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, r(0xa1))], epoch_of);
        b.due_t(17, len, |_| AtSlot::Empty);
        assert!(posted(&one, &mut b, 17).is_empty(), "one missed");
    }

    /// While turns in a row are missed, the alert names the latest one's
    /// reason, the one AL2 asks the holder about, whatever the day's most
    /// common; once a turn is made, the day's most common again.
    #[test]
    fn the_alert_names_the_latest_miss_while_turns_in_a_row_are_missed() {
        let k = r(0xa1);
        let (board, mut b) = (Board::default(), Book::default());
        b.before(8, true, true);
        // 9 to 12 too late; 13 made; 17, 21 and 26 built and not kept.
        b.drawn(8, 1, &[(9, k), (10, k), (11, k), (12, k), (13, k)], epoch_of);
        b.drawn(8, 2, &[(17, k), (21, k)], epoch_of);
        b.drawn(8, 3, &[(26, k)], epoch_of);
        b.drawn(8, 4, &[(33, k)], epoch_of);
        for s in 9..13 {
            b.note(s, Tried::Late);
            b.late_at(s, TurnWhy::SlowBuild { took_ms: 700, end_ms: 740, send_ms: 500 });
        }
        b.noted(&[proposed(13, r(13)), proposed(17, r(17)), proposed(21, r(21)), proposed(26, r(26))]);
        let chain = |s: u64| match s {
            13 | 33 => AtSlot::Block(r(s as u8), Some(k)),
            _ => AtSlot::Empty,
        };
        b.due_t(34, len, chain);
        let a = posted(&board, &mut b, 34);
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].1, AlertLevel::AL2, "three in a row across an epoch");
        assert!(
            a[0].2.starts_with(
                "Your validator missed 7 of its 8 turns to make a block since it started, the last 3 in a row. Why \
                 the most recent one was missed: your validator made its block, but the other validators didn't \
                 keep it. What to do: check this computer's internet connection."
            ),
            "{}",
            a[0].2
        );
        assert!(!a[0].2.contains("building the block"), "not the day's most common: {}", a[0].2);
        // 33 made: the day's most common again, a note.
        b.noted(&[proposed(33, r(33))]);
        b.due_t(41, len, chain);
        let a = posted(&board, &mut b, 41);
        assert_eq!(a[0].1, AlertLevel::AL3);
        assert!(
            a[0].2.starts_with(
                "Your validator missed 7 of its 9 turns to make a block since it started. Why, for 4 of them: \
                 building the block took 0.7 seconds and ended 0.74 seconds into the turn"
            ),
            "{}",
            a[0].2
        );
    }

    /// A second pass in a slot whose first found a lists wait keeps it: a
    /// turn in a slot no pass runs in after it isn't counted, never "no
    /// chain work in the turn". A second pass that can't sign keeps its
    /// own skip; one whose proposer notes something ends the wait.
    #[test]
    fn a_repeat_pass_in_a_lists_wait_slot_keeps_the_wait() {
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k), (10, k)], epoch_of);
        b.before(9, true, true);
        b.waiting(9);
        b.before(9, true, true);
        assert_eq!(b.last, Some((9, Tried::ListsWait)), "the second pass in slot 9");
        // No pass at 10.
        b.before(11, true, true);
        b.due_t(20, len, |_| AtSlot::Empty);
        let shown: Vec<_> = b.shown(20, epoch_of).iter().map(|t| (t.slot, t.outcome, t.reason)).collect();
        assert_eq!(
            shown,
            [
                (9, TurnOutcome::NotCounted, Some(TurnWhy::ListsWait)),
                (10, TurnOutcome::NotCounted, Some(TurnWhy::ListsWait))
            ]
        );
        assert_eq!(b.missed(), 0);
        let mut b = Book::default();
        b.before(9, true, true);
        b.waiting(9);
        b.before(9, false, true);
        assert_eq!(b.last, Some((9, Tried::Clock)));
        // A later pass in the slot whose proposer notes something: the wait
        // is over, and a turn in a slot no pass runs in after it is a turn
        // with no chain work, counted.
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k), (10, k)], epoch_of);
        b.before(9, true, true);
        b.waiting(9);
        b.before(9, true, true);
        let p = PassSeen {
            slot: 9,
            start_ms: 9_000,
            began_ms: 9_300,
            reached_ms: 9_310,
            done_ms: 9_400,
            send_ms: Some(500),
        };
        b.noted(&[proposed(9, r(5))]);
        b.seen(&p, &[(9, Tried::Built(r(5)))], || true);
        assert_eq!(b.last, Some((9, Tried::Ran)));
        b.before(11, true, true);
        b.due_t(20, len, |s| if s == 9 { AtSlot::Block(r(5), Some(k)) } else { AtSlot::Empty });
        let shown: Vec<_> = b.shown(20, epoch_of).iter().map(|t| (t.slot, t.outcome, t.reason)).collect();
        assert_eq!(
            shown,
            [(9, TurnOutcome::Made, None), (10, TurnOutcome::Missed, Some(TurnWhy::DidNotRun))],
            "a note at 9 ends the wait"
        );
    }

    /// After the proposer's run, the pass's view (the Turns wiring): a turn
    /// too late at the pass's slot keeps where its time went, from the
    /// clock's reads into the slot; a note at another slot doesn't; the
    /// lists wait is read only for an own turn the proposer passed without
    /// a note, and once; with no send time, too late with no times; and the
    /// turns shown carry when each began.
    #[test]
    fn the_pass_after_the_proposer_keeps_late_times_reads_a_lists_wait_once_and_dates_turns() {
        use std::cell::Cell;
        let k = r(0xa1);
        let mut b = Book::default();
        b.before(8, true, true);
        b.drawn(8, 1, &[(9, k), (10, k)], epoch_of);
        b.before(9, true, true);
        let p = PassSeen {
            slot: 9,
            start_ms: 9_000,
            began_ms: 9_004,
            reached_ms: 9_645,
            done_ms: 9_733,
            send_ms: Some(500),
        };
        let reads = Cell::new(0);
        let wait = || {
            reads.set(reads.get() + 1);
            true
        };
        b.note(9, Tried::Late);
        b.seen(&p, &[(9, Tried::Late), (7, Tried::Late)], wait);
        assert_eq!(b.late.get(&9), Some(&TurnWhy::BusyBefore { took_ms: 641, end_ms: 645, send_ms: 500 }));
        assert!(!b.late.contains_key(&7), "not this pass's turn");
        assert_eq!(reads.get(), 0, "a turn with a note: no read");
        // Slot 10: the proposer noted nothing; a lists wait, read once.
        b.before(10, true, true);
        let p10 = PassSeen { slot: 10, start_ms: 10_000, began_ms: 10_002, reached_ms: 10_010, done_ms: 10_011, ..p };
        b.seen(&p10, &[], wait);
        b.seen(&p10, &[], wait);
        assert_eq!(reads.get(), 1, "once a turn");
        assert_eq!(b.tried.get(&10), Some(&Tried::ListsWait));
        // No send time in the rules: too late, no times.
        let mut c = Book::default();
        c.seen(&PassSeen { send_ms: None, ..p }, &[(9, Tried::Late)], || false);
        assert_eq!(c.late.get(&9), Some(&TurnWhy::Late));
        // The turns shown carry when each began.
        let at: Vec<_> = b.shown_at(10, epoch_of, |s| s * 1_000).iter().map(|t| (t.slot, t.at)).collect();
        assert_eq!(at, [(9, Some(9_000)), (10, Some(10_000))]);
    }
}
