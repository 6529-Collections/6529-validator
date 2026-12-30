//! Slot processing (CHAIN-SPEC 5.1 step 1, 3.6, 7.2, 8.1, 8.4, the network
//! draft A), at the start of a block at slot S whose parent is at slot p:
//! the checkpoints of the epochs that start from p up to S; then each slot
//! from p + 1 to S in turn: at the activation slot of an entry that
//! changes `currencyAsset`, the switch step (3.6, `crate::switch::step`),
//! right after the entry is appended to `ruleScheduleRoot`, which the
//! frame does; an epoch's first slot running that epoch's processing and,
//! when it is the first epoch start at or after `rosterFixMs` into its day,
//! the next day's roster fix; and each slot's committee weight `W_s`
//! joining its day's `voteTotal` (7.2). At the first slot whose rule
//! version is 2 or more, before that slot's epoch processing, rule version
//! 2's activation writes the genesis roster's AuthSource records
//! (`activate_seat_refs`, 8.1). A block after a gap so runs every switch
//! step, activation, epoch processing and fix the gap holds, each under its
//! own slot's rule values.

use std::cell::RefCell;
use std::collections::BTreeMap;

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::rules::DAY_MS;

use chain_tx::hash::B32;

use super::auth::GenesisSeats;
use super::cap::{self, Group};
use super::ffg::{self, Finality};
use super::roster::{self, Fixed};
use super::{committees, Cx8, RosterEntry, RosterLists, RosterStore};
use crate::awards;
use crate::error::ExecError;
use crate::prices::Prices;
use crate::switch::{self, Switched};
use crate::tdh::TdhInputs;
use crate::typed::{self, AuthSource, Roster, ValidatorAuth};

fn gap() -> ExecError {
    ExecError::Invariant("a slot past the rule schedule")
}

/// What a block's slot processing did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SlotRan {
    /// The epochs whose Checkpoint the block wrote.
    pub checkpoints: Vec<u64>,
    /// Each epoch whose processing ran, with the Finality after it.
    pub epochs: Vec<(u64, Finality)>,
    /// Each roster fix it ran, after its slot's epoch processing and
    /// before its slot's weight: the node keeps each one's list beside the
    /// state, and drops the lists of the days it `dropped`.
    pub fixes: Vec<Fixed>,
    /// Each slot from the parent's on whose committees were drawn, with
    /// its `W_s`: every slot but those of `whole`.
    pub weights: Vec<(u64, u64)>,
    /// Each whole epoch of a gap before the block's own epoch, with the W
    /// it added at once (8.2: its `W_s` add up to its day's W, epoch 0
    /// aside). A gap so draws committees only for its first and last
    /// epochs, however long it is.
    pub whole: Vec<(u64, u64)>,
    /// The switch step (3.6), when an entry that changes `currencyAsset`
    /// activates at one of the block's slots: its slot and what it did.
    pub switch: Option<(u64, Switched)>,
    /// Rule version 2's activation (8.1, `activate_seat_refs`), when the
    /// first slot whose rule version is 2 or more is one of the block's.
    pub seat_refs: Option<SeatRefs>,
    /// Rule version 12's activation (`activate_fences`), when the
    /// first slot whose rule set runs the validator seat is one of the
    /// block's: its reads and writes in the same shape as rule version 2's.
    pub fences: Option<SeatRefs>,
    /// The draw behind each epoch's `weights` (`committees::EpochDraw`),
    /// once for each epoch a run weighed slot by slot. A whole epoch draws
    /// none. For the node's awards archive, which says from it who was due
    /// to vote: API only, no rule reads it.
    pub draws: Vec<committees::EpochDraw>,
    /// Each import that activated at one of the block's slots (1.14,
    /// `crate::import::activate_at`): its kind, slot, file hash and count.
    pub imports: Vec<crate::import::Activated>,
    /// Rule version 13's opening (`eth::head::open`), when the first slot
    /// whose rule set has the Ethereum input is one of the block's: its
    /// slot and its work, outside every budget as an activation's is.
    pub eth_opening: Option<(u64, u64)>,
    /// Rule version 18's opening of the delivery (`eth::lines::open`), at
    /// the first slot whose rule set has the listed contracts: its slot and
    /// its work, outside every budget.
    pub eth_lines_opening: Option<(u64, u64)>,
    /// Each slot at which an activating entry set a listed line's key or a
    /// bridge line's (`eth::lines::activate_at`, `bridge::make_lines_at`):
    /// its slot and the work, outside every budget.
    pub listings: Vec<(u64, u64)>,
}

/// What rule version 2's activation did (8.1 lines
/// 50285-50327, the reference's `activate_seat_refs`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SeatRefs {
    /// The slot it ran at: the first whose rule version is 2 or more.
    pub slot: u64,
    /// The genesis roster file's accounts, each one ValidatorAuth read.
    pub read: u64,
    /// The AuthSource GRANT records it wrote, one for each account whose
    /// `authorizedMs` was still T0.
    pub written: u64,
    /// Its work at 5.4's read and write prices for the rule set in force at
    /// its slot, `read` reads and `written` writes: at most 13,796 x (3,700 +
    /// 6,900) = 146,237,600 RU ([L] 95,192,400 at 500 and 6,400), once (lines
    /// 50310-50313). A performance statement outside
    /// every budget, as a fix's work is; `SlotRan::work` adds it into the
    /// block's.
    pub work: u64,
}

/// 7.5's day boundary in slot processing for the block `cx`, at slot `x`
/// (`settle::day_boundary`): at the first slot of each day the run
/// reaches, `last` the day of the slot it reached before (`None` before
/// any slot of the chain's first block), and before that slot's switch
/// step. 7.5 (lines 47338 to 47344): "The first block
/// of each day, the chain's first among them, sets them before its
/// sections run"; the reference's `settle.run_block` runs it once, first,
/// before its slot loop. The list does not change within slot processing,
/// so running it at each day's first slot ends where the block's one run
/// does: a later day's overwrites the ends an earlier one set, and a
/// switch step's stop keeps them (3.6). A gap advanced a day at a time
/// ends there too.
pub fn day_start(s: &mut dyn StateWrite, cx: &Cx8<'_>, x: u64, last: &mut Option<u32>) -> Result<(), ExecError> {
    let day_of = |x: u64| u32::try_from(cx.sched.cycle_day(x).ok_or_else(gap)?).map_err(|_| gap());
    let d = day_of(x)?;
    if last.is_none_or(|l| d > l) {
        let parent_day = match cx.parent_slot {
            0 => None,
            p => Some(day_of(p)?),
        };
        crate::settle::day_boundary(s, parent_day, d)?;
    }
    *last = Some(d);
    Ok(())
}

/// The switch step at slot `x` of the block at `height`, when an entry
/// activating at `x` changes `currencyAsset` from the one before it (3.6):
/// its rule sets, the one before and its own, and `x`'s cycle day, S.
/// Slot processing runs it at the top of each slot it passes (`run_with`);
/// section 7's log harness, which weighs its slots itself, calls it so.
pub fn switch_at(s: &mut dyn StateWrite, cx: &Cx8<'_>, x: u64, height: u64) -> Result<Option<Switched>, ExecError> {
    for (i, e) in cx.sched.entries().iter().enumerate().skip(1) {
        if e.activation_slot != x {
            continue;
        }
        let (prev, next) = (cx.sched.rules(i - 1).ok_or_else(gap)?, cx.sched.rules(i).ok_or_else(gap)?);
        if switch::changes_currency(prev, next)? {
            let day = u32::try_from(cx.sched.cycle_day(x).ok_or_else(gap)?).map_err(|_| gap())?;
            return switch::step(s, prev, next, day, height).map(Some);
        }
    }
    Ok(None)
}

/// The day whose roster the epoch starting at slot `first` fixes, if it
/// fixes one (8.1): the fix of day D runs at the first epoch of day D - 1
/// that starts at or after `rosterFixMs` into the day, under the rule
/// values in force at that slot.
pub fn fix_day(cx: &Cx8<'_>, first: u64) -> Result<Option<u32>, ExecError> {
    let rules = cx.sched.rules_at(first).ok_or_else(gap)?;
    let t = cx.sched.slot_start_ms(first).ok_or_else(gap)?;
    let fix = t - t % DAY_MS + u64::from(rules.roster_fix_ms);
    let epoch_ms = u64::from(rules.slot_ms) * u64::from(rules.slots_per_epoch);
    if t.saturating_sub(epoch_ms) < fix && fix <= t {
        let day = u32::try_from(t / DAY_MS + 1).map_err(|_| gap())?;
        return Ok(Some(day));
    }
    Ok(None)
}

type DayRoster = (u32, B32, B32);

/// The node's roster lists as a block reads them, by day: each day's list
/// is the one `store` keeps under the `rosterRoot` of that day's Roster
/// record in `parent`, the parent's post-state. A list from another fork,
/// under another root, is never served for this state, even with the same
/// key count and W. The record is read once, on the day's first read: one
/// record read a day and no hashing a block. A day with no record, or
/// whose root the store holds no list under, stops the block; so does a
/// list whose length is not the record's `keys`, which a store that only
/// admits proved lists never serves.
///
/// The parent's post-state is what the block's own writes and retention's
/// deletes leave as it was. So any day whose record the parent holds can
/// be read, a day 8.1's retention keeps past the fault window while its
/// class-S raise is RAISING among them. A day the block fixes is read from
/// the fix (`WithFixed`), never from here.
pub struct Committed<'a> {
    store: &'a dyn RosterStore,
    parent: &'a dyn StateView,
    /// Each day's `(keys, rosterRoot, top)`, read once and checked against
    /// the store; `None` for a day with no record.
    records: RefCell<BTreeMap<u32, Option<DayRoster>>>,
}

impl<'a> Committed<'a> {
    /// `store`'s lists for a block whose parent's post-state is `parent`.
    pub fn new(parent: &'a dyn StateView, store: &'a dyn RosterStore) -> Committed<'a> {
        Committed { store, parent, records: RefCell::default() }
    }

    /// Day `day`'s root, its record read and its list checked on the
    /// day's first read.
    fn root(&self, day: u32) -> Result<B32, ExecError> {
        self.held(day)?.map(|(_, root, _)| root).ok_or(no_record())
    }

    /// Day `day`'s record's `(keys, rosterRoot, top)`, read and its list
    /// checked on the day's first read; `None` for a day with no record.
    fn held(&self, day: u32) -> Result<Option<DayRoster>, ExecError> {
        if let Some(r) = self.records.borrow().get(&day) {
            return Ok(*r);
        }
        let k = keys::roster(day);
        let r = match records::exists(self.parent, &k)? {
            true => Some(typed::get::<Roster, _>(self.parent, &k)?),
            false => None,
        };
        let Some((keys, root, top)) = r.map(|r| (r.keys, r.roster_root, r.top)) else {
            self.records.borrow_mut().insert(day, None);
            return Ok(None);
        };
        // Held only once the store's list passes, so every read of a day
        // whose list fails stops.
        match self.store.len(day, &root)? {
            None => Err(ExecError::Invariant("no roster list under the day's Roster record's rosterRoot")),
            Some(n) if n != keys => {
                Err(ExecError::Invariant("a roster list whose length is not its Roster record's keys"))
            }
            Some(_) => {
                self.records.borrow_mut().insert(day, Some((keys, root, top)));
                Ok(Some((keys, root, top)))
            }
        }
    }
}

fn no_record() -> ExecError {
    ExecError::Invariant("a roster list of a day the block reads no Roster record of")
}

impl RosterLists for Committed<'_> {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        let root = self.root(day)?;
        self.store.len(day, &root)?.ok_or(ExecError::Invariant("a roster list the store no longer holds"))
    }

    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        let root = self.root(day)?;
        self.store.entry(day, &root, i)
    }

    fn find(&self, day: u32, key_id: &B32) -> Result<Option<RosterEntry>, ExecError> {
        let root = self.root(day)?;
        self.store.find(day, &root, key_id)
    }

    /// While the parent holds the day's Roster record of this top, the
    /// list under its root; after 8.1's retention deletes it, the list the
    /// store keeps of the day under this top (rule version 19). A store
    /// without that list stops the block as a broken invariant: a node
    /// keeps each list a NETWORK proposal names from its create, and no
    /// state sync yet starts a node past a list's retention.
    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        let root = match self.held(day)? {
            Some((_, root, t)) if t == *top => Some(root),
            _ => self.store.root_at(day, top)?,
        };
        let root = root.ok_or(ExecError::Invariant("no roster list of the day under its snapshot's top"))?;
        self.store.entry(day, &root, i)
    }
}

/// The block's roster lists, `Committed`, with the lists this block's
/// fixes made: later slots of a gap read them, and so does the rest of
/// the block once slot processing has run (`SlotRan::fixes`). A block
/// whose slot processing fixes the roster of its own day, its first block
/// of the day, draws its proposer, checks its votes and names its keys
/// from that list before the node keeps it beside the state, so whoever
/// runs the block's later steps reads the lists through this. Its base is
/// a `Committed`, so every list it serves is the store's under its
/// record's root or a fix of the block's own.
pub struct WithFixed<'a> {
    base: &'a Committed<'a>,
    fixed: &'a [Fixed],
}

impl<'a> WithFixed<'a> {
    /// `base` with the lists of `fixed`, the block's fixes in order: a
    /// later fix of a day wins.
    pub fn new(base: &'a Committed<'a>, fixed: &'a [Fixed]) -> WithFixed<'a> {
        WithFixed { base, fixed }
    }

    fn made(&self, day: u32) -> Option<&Vec<RosterEntry>> {
        self.fixed.iter().rev().find(|f| f.day == day).map(|f| &f.entries)
    }
}

impl RosterLists for WithFixed<'_> {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        match self.made(day) {
            Some(l) => Ok(l.len() as u32),
            None => self.base.len(day),
        }
    }

    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        match self.made(day) {
            Some(l) => l.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past its list")),
            None => self.base.entry(day, i),
        }
    }

    fn find(&self, day: u32, key_id: &B32) -> Result<Option<RosterEntry>, ExecError> {
        match self.made(day) {
            Some(l) => Ok(l.binary_search_by(|e| e.key_id.cmp(key_id)).ok().map(|i| l[i])),
            None => self.base.find(day, key_id),
        }
    }

    fn entry_at(&self, day: u32, top: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        match self.fixed.iter().rev().find(|f| f.day == day && f.record.top == *top) {
            Some(f) => f.entries.get(i as usize).copied().ok_or(ExecError::Invariant("a roster index past its list")),
            None => self.base.entry_at(day, top, i),
        }
    }
}

/// How a gap block's fixes after its first run (8.1). Every way
/// gives the same records, lists and roots; `FAST` is the one a node runs,
/// and `RECORDS` the guards' oracle. Callers take `FULL`, `MEMORY`, `FAST`
/// or `RECORDS`, so a way added later changes no caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Later {
    /// A later fix whose four gates hold (`roster::settled`) takes the exact
    /// shortcut (`roster::fix_settled`); else it runs in full.
    pub shortcut: bool,
    /// The block's fixes share one `roster::Reads`: its later fixes read
    /// from memory what the first read from state.
    pub memory: bool,
    /// Every fix by records (`roster::fix_by_records`), the guards'
    /// oracle, which reads the records themselves: the same records,
    /// lists and roots whenever 8.1's invariant holds.
    pub records: bool,
}

impl Later {
    /// Every fix in full from state, as the reference's `fix_roster`.
    pub const FULL: Later = Later { shortcut: false, memory: false, records: false };
    /// Every fix in full, the later ones from memory.
    pub const MEMORY: Later = Later { shortcut: false, memory: true, records: false };
    /// The exact shortcut whenever it holds, else the fix from memory.
    pub const FAST: Later = Later { shortcut: true, memory: true, records: false };
    /// Every fix by records, the oracle the guards hold the others to.
    pub const RECORDS: Later = Later { shortcut: false, memory: false, records: true };
}

/// Slot processing for the block at `cx.slot` and `height` (above),
/// before the block's system work: the settle that starts there reads the
/// day's `voteTotal` this completes. The fixes use rule version 1's
/// designated groups (`cap::groups_v1`), `tdh` the TDH lists their cap
/// reads an address account's party from, and a gap block's later fixes
/// the exact shortcut whenever it holds (`Later::FAST`).
///
/// It reads the roster lists through `lists`, the node's store as the
/// block's parent commits it, and the lists its own fixes make
/// (`WithFixed`), never through `cx.rosters`: a raw `RosterLists` cannot
/// reach it.
///
/// `genesis` is the genesis roster's seats as the node's start check read
/// them from its pinned files (`auth::verify_genesis_grants`), which rule
/// version 2's activation reads (8.1). This parameter is where the spec's
/// activation halt is enforced (the reference, 8.1 lines 50293-50298:
/// a node without the genesis roster file halts with 0x2C27 GENESIS_FILES
/// field 1 and writes nothing, and a node that refuses at its start with
/// the same code and field conforms). Slot processing cannot run without a
/// `GenesisSeats`, and only the start check makes one, refusing a release
/// with no roster file with that code and field, so the activation never
/// meets a missing or empty roster.
pub fn run(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    lists: &Committed<'_>,
    tdh: &dyn TdhInputs,
    genesis: &GenesisSeats,
    height: u64,
) -> Result<SlotRan, ExecError> {
    run_imported(s, cx, lists, tdh, genesis, &crate::import::Imports::default(), height)
}

/// `run` with the start check's import plans `imports` (1.14,
/// `VerifiedGenesis::imports`): an entry whose import hash activates at
/// one of the slots writes its kind's cursor. A node's blocks run this;
/// `run` is for callers whose schedule sets no import hash, and stops the
/// block if one does (`crate::import::activate_at`).
pub fn run_imported(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    lists: &Committed<'_>,
    tdh: &dyn TdhInputs,
    genesis: &GenesisSeats,
    imports: &crate::import::Imports,
    height: u64,
) -> Result<SlotRan, ExecError> {
    let checkpoints = checkpoints(s, cx)?;
    let mut p = Progress::after(cx);
    let groups = cap::groups_v1();
    advance_imported(s, cx, lists, tdh, genesis, imports, &groups, Later::FAST, cx.slot, height, &mut p)?;
    Ok(p.ran.join(SlotRan { checkpoints, ..SlotRan::default() }))
}

/// `run`, its fixes under the designated groups `groups`, a gap block's
/// later fixes run as `later` says. Each fix's leases run against the
/// parent's slot time, the last block before it, so a gap freezes them
/// (8.1 step 1): the checkpoints (`checkpoints`), then `advance` from the
/// parent to the block's slot.
#[allow(clippy::too_many_arguments)]
pub fn run_with(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    lists: &Committed<'_>,
    tdh: &dyn TdhInputs,
    genesis: &GenesisSeats,
    groups: &[Group],
    later: Later,
    height: u64,
) -> Result<SlotRan, ExecError> {
    let checkpoints = checkpoints(s, cx)?;
    let mut p = Progress::after(cx);
    advance(s, cx, lists, tdh, genesis, groups, later, cx.slot, height, &mut p)?;
    Ok(p.ran.join(SlotRan { checkpoints, ..SlotRan::default() }))
}

/// The block's own part of slot processing, for a node that ran the
/// slots before it ahead (`advance`): the checkpoints of the epochs that
/// start from the parent's slot up to the block's (8.4), each the block's
/// `parentRoot`. Run after the slots or before them, the records are the
/// same (vector `gapAdvanceIncremental`).
pub fn checkpoints(s: &mut dyn StateWrite, cx: &Cx8<'_>) -> Result<Vec<u64>, ExecError> {
    ffg::checkpoints(s, cx)
}

/// How far a block's slot processing has run from its parent: what it ran,
/// the slot it has run to, and what its later fixes carry, the last fix's
/// slot for the exact shortcut's gates and the reads they share
/// (`roster::Reads`). A node runs a gap a day at a time in the background
/// with one `Progress` from the parent (`advance`), and the block adds its
/// checkpoints (`checkpoints`).
///
/// The reads may run on across the days of one advance from one parent:
/// between its fixes nothing writes a CandidateAt entry, an AccountKeys
/// record, `Meta` or the TDH lists, since no block runs; the fixes' own
/// writes, Roster, LapseSweep and LapseBits, are read from the advancing
/// state, never from the reads. A block applied in between ends it: the
/// next advance starts a new `Progress` from that block. It holds the
/// block it runs after, its slot and root, and an advance whose context
/// has another parent is refused (`advance`), so a `Progress` kept past a
/// block fails rather than running on.
/// It is Clone, so a node can try one advance and keep another.
#[derive(Clone, Debug)]
pub struct Progress {
    pub ran: SlotRan,
    /// The last slot run.
    pub at: u64,
    parent: (u64, B32),
    last_slot: Option<u64>,
    reads: roster::Reads,
}

impl Progress {
    /// Nothing run yet after `cx`'s parent, the block at `cx.parent_slot`
    /// whose root is `cx.parent_root`.
    pub fn after(cx: &Cx8<'_>) -> Progress {
        Progress {
            ran: SlotRan::default(),
            at: cx.parent_slot,
            parent: (cx.parent_slot, cx.parent_root),
            last_slot: None,
            reads: roster::Reads::default(),
        }
    }

    /// The block it runs after: its slot and root.
    pub fn parent(&self) -> (u64, B32) {
        self.parent
    }
}

impl SlotRan {
    /// This run followed by `later`'s: a block's slot processing in parts,
    /// a gap's days and then the block's own part.
    pub fn join(mut self, later: SlotRan) -> SlotRan {
        self.checkpoints.extend(later.checkpoints);
        self.epochs.extend(later.epochs);
        self.fixes.extend(later.fixes);
        self.weights.extend(later.weights);
        self.whole.extend(later.whole);
        self.draws.extend(later.draws);
        self.imports.extend(later.imports);
        // One run keeps the last switch step it ran, so the later part's
        // wins here too.
        self.switch = later.switch.or(self.switch);
        self.seat_refs = self.seat_refs.or(later.seat_refs);
        self.fences = self.fences.or(later.fences);
        self.eth_opening = self.eth_opening.or(later.eth_opening);
        self.eth_lines_opening = self.eth_lines_opening.or(later.eth_lines_opening);
        self.listings.extend(later.listings);
        self
    }

    /// The work its steps priced, each fix's and rule version 2's
    /// activation's, at 8.1's prices for the rule set in force at each: the
    /// block's slot processing total those parts give (8.3, the gap
    /// block's `launchGapBlockActivation`).
    pub fn work(&self) -> u64 {
        self.fixes.iter().map(|f| f.work).sum::<u64>()
            + self.seat_refs.map_or(0, |r| r.work)
            + self.fences.map_or(0, |r| r.work)
            + self.eth_opening.map_or(0, |(_, w)| w)
            + self.eth_lines_opening.map_or(0, |(_, w)| w)
            + self.listings.iter().map(|(_, w)| w).sum::<u64>()
    }
}

/// Rule version 2's activation (8.1 lines 50282-50327,
/// the reference's `activate_seat_refs`), in the slot processing of slot
/// `x`, the first whose rule version is 2 or more: for each account of the
/// release's genesis roster file, v1 or v2 (`genesis`, from the start
/// check), its ValidatorAuth read, and when its `authorizedMs` is still T0,
/// unchanged since the anchor, AuthSource GRANT with its file entry's
/// `refBlockNumber` and `authVersion`. Only the anchor writes T0: every
/// block's time is at least T0 + `slotMs`. An account a kind 1 changed under
/// rule version 1 keeps no record and reads CHAIN at 2^64 - 1
/// (`roster::seat_key`). A node without the file never gets here: the
/// start check refuses it (`run`'s `genesis`).
pub fn activate_seat_refs(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    genesis: &GenesisSeats,
    x: u64,
) -> Result<SeatRefs, ExecError> {
    let t0 = cx.sched.entries().first().ok_or_else(gap)?.activation_time_ms;
    let prices = Prices::of(cx.sched.rules_at(x).ok_or_else(gap)?);
    let mut out = SeatRefs { slot: x, ..SeatRefs::default() };
    for &(account, ref_block_number, auth_version) in genesis.seats() {
        let k = keys::validator_auth(&account);
        let present = records::exists(&*s, &k)?;
        let va = typed::get::<ValidatorAuth, _>(&*s, &k)?;
        out.read += 1;
        if present && va.authorized_ms == t0 {
            // Nothing writes AuthSource before rule version 2, so each
            // such account's write is a change.
            let rec = AuthSource { source: AuthSource::GRANT, ref_block_number, auth_version };
            if rec.put_if_changed(s, &account)? {
                out.written += 1;
            }
        }
    }
    out.work = out.read * prices.read() + out.written * prices.commit();
    Ok(out)
}

/// Rule version 12's activation (P61 "Identity validator seat:
/// rule version 12", the fence), in the slot processing of slot `x`, the
/// first whose rule set runs the validator seat (`activates_fences`):
/// the fence's cursor (`entries::fence_start`) at the candidate list's
/// length, RosterScan's `candidates` read, and FenceScan written, none
/// for an empty list. Entries written before rule version 12 carry no
/// fence; the blocks after it stamp them a chunk a block
/// (`entries::fence_step`), so the activation itself is one read and at
/// most one write, outside every budget, as rule version 2's activation
/// is. Rule set L runs no validator seat, so never this.
pub fn activate_fences(s: &mut dyn StateWrite, cx: &Cx8<'_>, x: u64) -> Result<SeatRefs, ExecError> {
    let prices = Prices::of(cx.sched.rules_at(x).ok_or_else(gap)?);
    let written = super::entries::fence_start(s)?;
    Ok(SeatRefs { slot: x, read: 1, written, work: prices.read() + written * prices.commit() })
}

/// Whether the slot processing of the block at `cx.slot` runs a roster
/// fix: an epoch's first slot after `cx.parent_slot`, up to `cx.slot`, at
/// its day's fix (`fix_day`), where `advance` runs it. Rule version 12's
/// fence chunk never runs in such a block, so a fix's block keeps its own
/// figures, also when every slot of the fix's epoch was missed and the fix
/// runs in a later block's slot processing.
pub fn runs_fix(cx: &Cx8<'_>) -> Result<bool, ExecError> {
    let starts = ffg::epoch_starts(&|x| cx.sched.epoch(x), cx.parent_slot, cx.slot, u64::MAX).ok_or_else(gap)?;
    for &(_, first) in &starts.processed {
        if fix_day(cx, first)?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether rule version 12's fence chunk stays out of the block at
/// `cx.slot`: its slot processing runs a roster fix (`runs_fix`), or its
/// slot lies in the epoch before a fix's epoch, where the fix-slot
/// block's parent lies whichever of that epoch's slots are missed. Then
/// neither block of 8.3's parent-and-child pair carries a chunk; a parent
/// before that epoch leaves the fix computed ahead over a whole epoch
/// more.
pub fn bars_fence_chunk(cx: &Cx8<'_>) -> Result<bool, ExecError> {
    let per = u64::from(cx.sched.rules_at(cx.slot).ok_or_else(gap)?.slots_per_epoch);
    let next = cx.slot.checked_add(per.max(1)).ok_or_else(gap)?;
    Ok(runs_fix(cx)? || runs_fix(&Cx8 { parent_slot: cx.slot, slot: next, ..*cx })?)
}

/// Whether slot `x` is the first whose rule set runs the validator seat
/// (`Rules::validator_seat`), where `activate_fences` runs.
fn activates_fences(cx: &Cx8<'_>, x: u64) -> Result<bool, ExecError> {
    let seat = |x: u64| cx.sched.rules_at(x).map(|r| r.validator_seat()).ok_or_else(gap);
    Ok(x > 0 && seat(x)? && !seat(x - 1)?)
}

/// Whether slot `x` is the first whose rule version is 2 or more, where
/// rule version 2's activation runs (8.1, line 50286).
fn activates_join(cx: &Cx8<'_>, x: u64) -> Result<bool, ExecError> {
    let version = |x: u64| cx.sched.rules_at(x).map(|r| r.version).ok_or_else(gap);
    let v2 = chain_tx::rules::JOIN_RULE_VERSION;
    Ok(x > 0 && version(x)? >= v2 && version(x - 1)? < v2)
}

/// Slot processing's steps for the slots after `p.at` up to `to`, on the
/// state the slots before them left, after the block at `cx.parent_slot`:
/// each epoch's first slot its epoch processing and, at its day's fix
/// slot, the next day's roster fix, then each slot's `W_s` (above). Each
/// step reads its own slot and that slot's rule values, and every fix's
/// leases run against the parent's slot time, `cx.parent_slot`'s, never
/// its own day's (8.1 step 1: the lease time and its `leaseMs` are the
/// parent's). It writes no checkpoint and reads nothing of `cx.slot`: a
/// node runs it a gap day at a time from a context at the day's last
/// slot, before the block comes (vector `gapAdvanceIncremental`). `p`
/// gains what it ran.
///
/// `p` must be from `cx`'s parent (`Progress::after`), its slot and root,
/// and `to` at or past `p.at`; else it returns `ExecError::Invariant`
/// before it writes anything. `height` is the height of the block the
/// slots run for, the parent's plus one: a switch step among them (3.6)
/// assigns $6529's ASSET number at it (1.6).
#[allow(clippy::too_many_arguments)]
pub fn advance(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    lists: &Committed<'_>,
    tdh: &dyn TdhInputs,
    genesis: &GenesisSeats,
    groups: &[Group],
    later: Later,
    to: u64,
    height: u64,
    p: &mut Progress,
) -> Result<(), ExecError> {
    let none = crate::import::Imports::default();
    advance_imported(s, cx, lists, tdh, genesis, &none, groups, later, to, height, p)
}

/// `advance` with the start check's import plans `imports` (`run_imported`):
/// at each slot, after the day's start, its membership record and the
/// switch step, each import whose hash an entry activating at that slot
/// sets (1.14, `crate::import::activate_at`).
#[allow(clippy::too_many_arguments)]
pub fn advance_imported(
    s: &mut dyn StateWrite,
    cx: &Cx8<'_>,
    lists: &Committed<'_>,
    tdh: &dyn TdhInputs,
    genesis: &GenesisSeats,
    imports: &crate::import::Imports,
    groups: &[Group],
    later: Later,
    to: u64,
    height: u64,
    p: &mut Progress,
) -> Result<(), ExecError> {
    if (cx.parent_slot, cx.parent_root) != p.parent {
        return Err(ExecError::Invariant("a Progress from another parent"));
    }
    if to < p.at {
        return Err(ExecError::Invariant("an advance behind its Progress"));
    }
    // 8.1 step 1: the lease time is the parent's slot time.
    let lease_ms = cx.sched.slot_start_ms(cx.parent_slot).ok_or_else(gap)?;
    let cx = &Cx8 { rosters: lists, ..*cx };
    let processed = ffg::epoch_starts(&|x| cx.sched.epoch(x), p.at, to, u64::MAX).ok_or_else(gap)?.processed;
    let mut starts = processed.iter().peekable();
    let mut epoch: Option<(u64, Vec<(u64, u64)>)> = None;
    // 7.5's day boundary first at each day's first slot (`day_start`).
    let mut last_day = match p.at {
        0 => None,
        x => Some(u32::try_from(cx.sched.cycle_day(x).ok_or_else(gap)?).map_err(|_| gap())?),
    };
    let mut x = p.at.checked_add(1).ok_or_else(gap)?;
    while x <= to {
        let before = last_day;
        day_start(s, cx, x, &mut last_day)?;
        // 1.14's daily membership record, at each day's first slot the walk
        // crosses, as the parent left the log (`membership_day`).
        if let (Some(b), Some(d)) = (before, last_day) {
            if d > b {
                crate::membership_day::at_day_start(s, cx.sched, x, d, height)?;
            }
        }
        if let Some(done) = switch_at(s, cx, x, height)? {
            p.ran.switch = Some((x, done));
        }
        // 1.14: an entry activating at `x` whose import hash is new writes
        // its kind's cursor, after the day's membership record (none is
        // written on the import's own day) and the switch step.
        p.ran.imports.extend(crate::import::activate_at(s, cx.sched, x, imports)?);
        // P65 section 8: the pTDH row's activation writes PtdhScan, which
        // the grant scan and the settle read from the row's first block.
        if crate::ptdh::scan::row_starts_at(cx.sched, x)? {
            crate::ptdh::scan::activate_row(s)?;
        }
        // Rule version 13's opening (P61 "Ethereum input", "The opening"):
        // EthInput[0] from the rule set alone, at the first slot whose rule
        // set has the Ethereum input.
        if crate::eth::head::opens_at(cx.sched, x)? {
            let rules = cx.sched.rules_at(x).ok_or_else(gap)?;
            p.ran.eth_opening = Some((x, crate::eth::head::open(s, rules)?));
        }
        // Rule version 18's opening (P61 "Listed contracts", "The
        // opening"): EthDeliver from the committed head, at the first slot
        // whose rule set has the listed contracts, after rule version 13's.
        if crate::eth::lines::opens_at(cx.sched, x)? {
            let rules = cx.sched.rules_at(x).ok_or_else(gap)?;
            p.ran.eth_lines_opening = Some((x, crate::eth::lines::open(s, rules)?));
        }
        // Rule version 18 (5.1 step 1): an entry activating at `x` that sets
        // a listed line's key lists, changes or ends it, at the block's time;
        // one that sets a bridge line's keys makes the line.
        let now_ms = cx.sched.slot_start_ms(cx.slot).ok_or_else(gap)?;
        let listed = crate::eth::lines::activate_at(s, cx.sched, x, now_ms)?;
        let made = crate::bridge::make_lines_at(s, cx.sched, x, height)?;
        if listed.work > 0 || !listed.lines.is_empty() || !made.lines.is_empty() {
            p.ran.listings.push((x, listed.work.saturating_add(made.work)));
        }
        // Rule version 2's activation, before the slot's epoch processing and
        // fix (8.1, lines 50285-50287). Entries activate
        // at an epoch's first slot (3.4), which the walk visits.
        if activates_join(cx, x)? {
            p.ran.seat_refs = Some(activate_seat_refs(s, cx, genesis, x)?);
        }
        // Rule version 12's activation, at the same place: before the
        // slot's epoch processing and fix, so the first fix under the
        // rule reads every entry's fence.
        if activates_fences(cx, x)? {
            p.ran.fences = Some(activate_fences(s, cx, x)?);
        }
        if let Some(&&(e, first)) = starts.peek() {
            if first == x {
                starts.next();
                p.ran.epochs.push((e, ffg::epoch_processing(s, cx, e, x)?));
                if let Some(day) = fix_day(cx, x)? {
                    // The fix reads the day before's list.
                    let with = WithFixed { base: lists, fixed: &p.ran.fixes };
                    let fcx = &Cx8 { rosters: &with, ..*cx };
                    let last = p.ran.fixes.last().zip(p.last_slot);
                    let fixed = match last {
                        Some((prev, _)) if later.shortcut && roster::settled(&*s, fcx, day, x, last)? => {
                            roster::fix_settled(s, fcx, day, x, prev)?
                        }
                        _ if later.records => {
                            let at = roster::FixAt { day, slot: x, lease_ms, anchor: false };
                            roster::fix_by_records(s, fcx, tdh, at, groups)?
                        }
                        _ => {
                            if !later.memory {
                                p.reads = roster::Reads::default();
                            }
                            let at = roster::FixAt { day, slot: x, lease_ms, anchor: false };
                            roster::fix_with(s, fcx, tdh, at, groups, &mut p.reads)?
                        }
                    };
                    super::handover::after_fix(s, cx.sched, x, &fixed)?;
                    p.ran.fixes.push(fixed);
                    p.last_slot = Some(x);
                }
                // 8.2: a whole epoch of a gap, one whose next epoch starts
                // by `to`, adds its day's W at once: every key sits in one
                // of its committees. Epoch 0, whose slot 0 counts 0, never
                // starts inside a gap. An epoch whose next starts later is
                // drawn slot by slot: its W_s add up to the same W. An
                // entry activates at an epoch's first slot (3.4), which the
                // walk visits, so the shortcut never passes a switch step
                // (3.6).
                if let Some(&&(_, next)) = starts.peek() {
                    if e > 0 {
                        let day = u32::try_from(cx.sched.cycle_day(x).ok_or_else(gap)?).map_err(|_| gap())?;
                        let k = chain_state::keys::roster(day);
                        let w = typed::get_present::<Roster, _>(&*s, &k, "a whole epoch of a day with no Roster")?.w;
                        awards::slot_weight(s, day, u128::from(w))?;
                        p.ran.whole.push((e, w));
                        x = next;
                        continue;
                    }
                }
            }
        }
        let with = WithFixed { base: lists, fixed: &p.ran.fixes };
        let cx = &Cx8 { rosters: &with, ..*cx };
        let e = cx.sched.epoch(x).ok_or_else(gap)?;
        if epoch.as_ref().is_none_or(|(at, _)| *at != e) {
            let (draw, weights) = committees::epoch_draw_weights(&*s, cx, x)?;
            p.ran.draws.push(draw);
            epoch = Some((e, weights));
        }
        let w = epoch
            .as_ref()
            .and_then(|(_, ws)| ws.iter().find(|(slot, _)| *slot == x))
            .map(|(_, w)| *w)
            .ok_or(ExecError::Invariant("a slot outside its epoch's weights"))?;
        let day = u32::try_from(cx.sched.cycle_day(x).ok_or_else(gap)?).map_err(|_| gap())?;
        awards::slot_weight(s, day, u128::from(w))?;
        p.ran.weights.push((x, w));
        x += 1;
    }
    p.at = to;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::fixture::{roster, sched, state, store, Day, Store, N0, ROOT};
    use crate::consensus::NoBls;
    use crate::settle::EveryHolder;
    use crate::typed::{self, AwardDay, Checkpoint};
    use chain_state::keys;
    use chain_tx::rules::Rules;
    use chain_tx::schedule::{Entry, Schedule};

    /// `run` of the block at `height` on a chain's lists: the fixture's
    /// roster under its records' roots, `s` before the run as the parent.
    fn run_on(s: &mut chain_state::State, cx: &Cx8<'_>, height: u64) -> Result<SlotRan, ExecError> {
        let (parent, store) = (s.copy_full(), store());
        run(
            s,
            cx,
            &Committed::new(&parent, &store),
            &crate::tdh::HeldLists::new(),
            &crate::consensus::fixture::genesis(),
            height,
        )
    }

    fn with<T>(sc: &Schedule, parent: u64, slot: u64, f: impl FnOnce(&Cx8<'_>) -> T) -> T {
        let r = roster();
        f(&Cx8 {
            slot,
            parent_slot: parent,
            parent_root: [parent as u8 + 0xB0; 32],
            sched: sc,
            names: &EveryHolder,
            bls: &NoBls,
            rosters: &r,
        })
    }

    #[test]
    fn each_fork_reads_the_list_under_its_own_roster_root() {
        // 8.1, 5.1: two forks whose Roster records of N0 and N0 + 1 share
        // their keys and W but not their lists (B's weights reversed) and
        // so not their rosterRoots. A node keeps both lists, each under
        // its root; each fork's block reads its own, as a run on a store
        // of that list alone does, and the two runs differ. Slot
        // processing takes a `Committed`, so it checks the root whatever
        // `cx.rosters` holds.
        let sc = sched(2);
        let a = roster();
        let mut b = roster();
        for (i, e) in b.0.iter_mut().enumerate() {
            e.weight = 21 - i as u64;
        }
        let rb = [0xBB; 32];
        let mut store = Store::default();
        for day in [N0, N0 + 1] {
            store.0.insert((day, ROOT), a.0.clone());
            store.0.insert((day, rb), b.0.clone());
        }
        let fork_b = || {
            let mut s = state();
            for day in [N0, N0 + 1] {
                let k = keys::roster(day);
                let r = typed::get::<Roster, _>(&s, &k).unwrap();
                typed::put(&mut s, &k, &Roster { roster_root: rb, ..r }).unwrap();
            }
            s
        };
        let run_on = |parent: &chain_state::State, lists: &Committed<'_>| {
            let mut s = parent.copy_full();
            // The other fork's list as cx.rosters: slot processing reads
            // `lists` alone.
            let cx = Cx8 {
                slot: 3,
                parent_slot: 0,
                parent_root: [0xB0; 32],
                sched: &sc,
                names: &EveryHolder,
                bls: &NoBls,
                rosters: if parent.roots() == state().roots() { &b } else { &a },
            };
            run(&mut s, &cx, lists, &crate::tdh::HeldLists::new(), &crate::consensus::fixture::genesis(), 1)
                .map(|r| r.weights)
        };
        let alone = |root: B32, l: &Day| {
            let mut one = Store::default();
            for day in [N0, N0 + 1] {
                one.0.insert((day, root), l.0.clone());
            }
            one
        };
        let (only_a, only_b) = (alone(ROOT, &a), alone(rb, &b));
        let (sa, sb) = (state(), fork_b());
        let on_a = run_on(&sa, &Committed::new(&sa, &store)).unwrap();
        let on_b = run_on(&sb, &Committed::new(&sb, &store)).unwrap();
        assert_eq!(on_a, run_on(&sa, &Committed::new(&sa, &only_a)).unwrap(), "fork A reads A's list");
        assert_eq!(on_b, run_on(&sb, &Committed::new(&sb, &only_b)).unwrap(), "fork B reads B's list");
        assert_ne!(on_a, on_b, "the lists give different weights");
        let c = Committed::new(&sb, &store);
        assert_eq!(
            (c.entry(N0, 0).map(|e| e.weight), c.find(N0, &[1; 32]).map(|e| e.map(|e| e.weight))),
            (Ok(21), Ok(Some(21)))
        );
        // A store with no list under the record's root, or a list of
        // another length under it, stops the block.
        assert_eq!(
            run_on(&sb, &Committed::new(&sb, &only_a)),
            Err(ExecError::Invariant("no roster list under the day's Roster record's rosterRoot"))
        );
        let mut short = Store::default();
        let mut l = a.0.clone();
        l.pop();
        short.0.insert((N0, ROOT), l);
        assert_eq!(
            run_on(&sa, &Committed::new(&sa, &short)),
            Err(ExecError::Invariant("a roster list whose length is not its Roster record's keys"))
        );
        let c = Committed::new(&sa, &short);
        for _ in 0..2 {
            let len = Err(ExecError::Invariant("a roster list whose length is not its Roster record's keys"));
            assert_eq!(c.len(N0), len, "every read of the day stops");
        }
        // Any day whose record the parent holds can be read, however old,
        // and a day with no record cannot: its list is none the state
        // commits.
        let c = Committed::new(&sa, &store);
        assert_eq!((c.len(N0), c.len(N0 + 1)), (Ok(12), Ok(12)));
        assert_eq!(
            c.len(N0 + 2),
            Err(ExecError::Invariant("a roster list of a day the block reads no Roster record of"))
        );
        assert_eq!(
            c.entry(N0 - 1, 0),
            Err(ExecError::Invariant("a roster list of a day the block reads no Roster record of"))
        );
    }

    #[test]
    fn a_network_snapshot_reads_its_list_by_top_past_its_record() {
        // Rule version 19: an approval reads its snapshot's entries by the
        // day and top its proposal keeps. While the parent holds the day's
        // Roster record of that top, the list under the record's root; once
        // 8.1's retention deletes the record, the list the store keeps of
        // the day under that top; with neither, the block stops.
        let list = roster().0;
        let top = crate::consensus::roster::top_of(&list).unwrap();
        let mut s = state();
        let k = keys::roster(N0);
        let r = typed::get::<Roster, _>(&s, &k).unwrap();
        typed::put(&mut s, &k, &Roster { top, ..r }).unwrap();
        let held = store();
        assert_eq!(Committed::new(&s, &held).entry_at(N0, &top, 3), Ok(list[3]));
        records::remove(&mut s, &k).unwrap();
        let c = Committed::new(&s, &held);
        assert_eq!(c.entry_at(N0, &top, 3), Ok(list[3]), "the record gone, the list kept by its top");
        assert_eq!(c.len(N0), Err(no_record()), "a read by day alone still needs the record");
        let none = || Err(ExecError::Invariant("no roster list of the day under its snapshot's top"));
        assert_eq!(c.entry_at(N0, &[0xEE; 32], 3), none(), "another top");
        assert_eq!(c.entry_at(N0 + 5, &top, 3), none(), "another day");
        assert_eq!(Committed::new(&s, &Store::default()).entry_at(N0, &top, 3), none(), "a list dropped");
        // A list this block's fix made of the day and top is read from the
        // fix; any other from the base.
        let mut made = list.clone();
        made.truncate(4);
        let made_top = crate::consensus::roster::top_of(&made).unwrap();
        let fix = Fixed {
            day: N0 + 2,
            record: Roster { top: made_top, keys: 4, ..Roster::default() },
            entries: made.clone(),
            dropped: vec![],
            work: 0,
            seat_reads: 0,
            identity_reads: 0,
            settled: false,
        };
        let fixed = [fix];
        let w = WithFixed::new(&c, &fixed);
        assert_eq!(w.entry_at(N0 + 2, &made_top, 1), Ok(made[1]));
        assert_eq!(w.entry_at(N0 + 2, &made_top, 4), Err(ExecError::Invariant("a roster index past its list")));
        assert_eq!(w.entry_at(N0, &top, 5), Ok(list[5]), "the base's");
        assert_eq!(w.entry_at(N0 + 2, &top, 1), none(), "a fix of the day under another top");
        // A store with no index answers no top (`RosterStore::root_at`).
        let lists = Day(list);
        assert_eq!(
            lists.entry_at(N0, &top, 0),
            Err(ExecError::Invariant("a roster read by its top with no lists kept by top"))
        );
    }

    #[test]
    fn the_fix_runs_at_the_first_epoch_start_from_roster_fix_ms() {
        // The logs' clock: epochs start at 00:00 and 12:00, rosterFixMs is
        // 12:00, so the epoch at slot 2 (12:00 of N0) fixes N0 + 1, and
        // slot 6 fixes N0 + 2.
        let mut r = Rules::with_later_ops([7; 32]);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.roster_fix_ms = 43_200_000;
        let t0 = u64::from(N0) * DAY_MS;
        let logs = Schedule::new_l(vec![Entry::new(1, r.params(), 0, t0)], [7; 32]);
        let days: Vec<Option<u32>> = (0..5).map(|e| with(&logs, 0, 1, |cx| fix_day(cx, 2 * e).unwrap())).collect();
        assert_eq!(days, [None, Some(N0 + 1), None, Some(N0 + 2), None]);
        // Rule version 1's: four-minute epochs, the fix at 22:00, an
        // epoch start: the epoch before and the one after fix nothing.
        let v1 = Schedule::new(vec![Entry::new(1, Rules::v1([7; 32]).params(), 0, t0)], [7; 32]);
        let at = |first: u64| with(&v1, 0, 1, |cx| fix_day(cx, first).unwrap());
        let ten = 79_200_000 / 30_000;
        assert_eq!((at(ten - 8), at(ten), at(ten + 8)), (None, Some(N0 + 1), None));
        // The fixture's clock keeps v1's 22:00 with 12-hour epochs: no
        // epoch of a day starts at or after 22:00, so no fix runs.
        assert_eq!(with(&sched(2), 0, 1, |cx| fix_day(cx, 2).unwrap()), None);
    }

    #[test]
    fn a_block_runs_a_fix_when_its_slot_processing_reaches_the_fix_epoch() {
        // Rule version 1's clock: the fix at the epoch starting at 22:00,
        // slot `ten`. The block at it runs the fix, the next block in the
        // same epoch doesn't; a block after a gap over the whole fix epoch
        // runs it, though its own slot is past that epoch; a block before
        // it runs none.
        let t0 = u64::from(N0) * DAY_MS;
        let v1 = Schedule::new(vec![Entry::new(1, Rules::v1([7; 32]).params(), 0, t0)], [7; 32]);
        let ten = 79_200_000 / 30_000;
        let r = roster();
        let runs = |parent: u64, slot: u64| {
            let cx = Cx8 {
                slot,
                parent_slot: parent,
                parent_root: [0; 32],
                sched: &v1,
                names: &EveryHolder,
                bls: &NoBls,
                rosters: &r,
            };
            runs_fix(&cx).unwrap()
        };
        assert!(runs(ten - 1, ten), "the fix epoch's first slot");
        assert!(!runs(ten, ten + 1), "after the fix, in its epoch");
        assert!(runs(ten - 1, ten + 20), "the whole fix epoch missed");
        assert!(!runs(ten - 9, ten - 1), "before it");
        // The chunk's bar: the fix's block and every block of the epoch
        // before the fix epoch, where its parent lies; not a block of the
        // epoch before that, nor one after the fix.
        let barred = |parent: u64, slot: u64| {
            let cx = Cx8 {
                slot,
                parent_slot: parent,
                parent_root: [0; 32],
                sched: &v1,
                names: &EveryHolder,
                bls: &NoBls,
                rosters: &r,
            };
            bars_fence_chunk(&cx).unwrap()
        };
        assert!(barred(ten - 1, ten) && barred(ten - 2, ten - 1) && barred(ten - 5, ten + 20));
        assert!(barred(ten - 9, ten - 8) && barred(ten - 4, ten - 3), "the epoch before the fix epoch");
        assert!(!barred(ten - 10, ten - 9) && !barred(ten, ten + 1));
    }

    /// The bound this gives a gap, measured in release (spec_worlds'
    /// ignored measurements): one epoch's draw at 13,796 keys takes 5.5
    /// ms, so a 30-day gap's 10,800 epochs drawn whole took 59 s; with
    /// whole epochs adding W, a 30-day gap on the genesis world takes 308
    /// ms, and its 30 fixes at the roster limit (one 87 ms at 13,792 keys)
    /// add 2.6 s: about 3 s at full size, within a slot.
    #[test]
    fn a_whole_epoch_of_a_gap_adds_w_at_once() {
        // 8.2: a block at slot 7 after one at slot 1. Epochs 1 (slots 2
        // and 3, day N0) and 2 (4 and 5, day N0 + 1) are whole and add
        // their day's W at once; epoch 3 holds the block's slot and draws
        // its committees. The totals are the slot by slot sums, and a gap
        // of any length draws only its first and last epochs.
        let sc = sched(2);
        let w: u64 = (10..22).sum();
        let mut s = state();
        let ran = with(&sc, 1, 7, |cx| run_on(&mut s, cx, 2)).unwrap();
        assert_eq!(ran.whole, [(1, w), (2, w)]);
        assert_eq!(ran.weights.iter().map(|x| x.0).collect::<Vec<_>>(), [6, 7]);
        assert_eq!(ran.epochs.iter().map(|x| x.0).collect::<Vec<_>>(), [1, 2, 3], "every epoch's processing runs");
        let one = |s: &chain_state::State, x: u64| with(&sc, 0, x, |cx| committees::slot_weight(s, cx, x)).unwrap();
        let sum = |xs: std::ops::RangeInclusive<u64>| xs.map(|x| u128::from(one(&s, x))).sum::<u128>();
        let total =
            |s: &chain_state::State, day: u32| typed::get::<AwardDay, _>(s, &keys::award_day(day)).unwrap().vote_total;
        assert_eq!((total(&s, N0), sum(2..=3)), (u128::from(w), u128::from(w)));
        assert_eq!(total(&s, N0 + 1), sum(4..=7));
        // From the anchor, epoch 0 is never whole: its slot 0 counts 0, so
        // its slot 1 draws its committees (8.2), and epoch 1 is whole.
        let mut s = state();
        let ran = with(&sc, 0, 5, |cx| run_on(&mut s, cx, 1)).unwrap();
        assert_eq!(ran.whole, [(1, w)]);
        assert_eq!(ran.weights.iter().map(|x| x.0).collect::<Vec<_>>(), [1, 4, 5]);
        assert_eq!(total(&s, N0), u128::from(w) + sum(1..=1));
        // A block at the epoch's first slot after a gap: the epoch before
        // it is whole, its own is not.
        let mut s = state();
        let ran = with(&sc, 1, 6, |cx| run_on(&mut s, cx, 2)).unwrap();
        assert_eq!((ran.whole.len(), ran.weights.iter().map(|x| x.0).collect::<Vec<_>>()), (2, vec![6]));
    }

    #[test]
    fn each_weighed_epoch_keeps_its_draw_and_a_whole_one_none() {
        // `SlotRan::draws` (the awards archive's): one draw for each epoch
        // the run weighs slot by slot, none for a whole epoch. Each weighed
        // slot's W_s is its draw's due members' weights, and slot 0's due
        // is empty. A block at slot 7 after one at slot 1 weighs epoch 3
        // (slots 6 and 7) and adds epochs 1 and 2 whole; one from the
        // anchor to slot 5 weighs epochs 0 and 2.
        let sc = sched(2);
        let weight = |i: u32| roster().entry(N0, i).unwrap().weight;
        let held = |ran: &SlotRan| {
            for &(x, w) in &ran.weights {
                let e = sc.epoch(x).unwrap();
                let d = ran.draws.iter().find(|d| d.epoch == e).unwrap_or_else(|| panic!("no draw for slot {x}"));
                let due = d.due(x).unwrap();
                assert_eq!(due.iter().map(|&i| weight(i)).sum::<u64>(), w, "slot {x}'s W_s");
                if x == 0 {
                    assert!(due.is_empty(), "slot 0's committees cast no vote");
                }
            }
        };
        let mut s = state();
        let ran = with(&sc, 1, 7, |cx| run_on(&mut s, cx, 2)).unwrap();
        assert_eq!(ran.draws.iter().map(|d| d.epoch).collect::<Vec<_>>(), [3]);
        assert!(ran.whole.iter().all(|(e, _)| ran.draws.iter().all(|d| d.epoch != *e)), "no draw for a whole epoch");
        held(&ran);
        let mut s = state();
        let ran = with(&sc, 0, 5, |cx| run_on(&mut s, cx, 1)).unwrap();
        assert_eq!(ran.draws.iter().map(|d| (d.epoch, d.first_slot)).collect::<Vec<_>>(), [(0, 0), (2, 4)]);
        assert_eq!(ran.draws[0].due(0), Some(vec![]), "slot 0's committees cast no vote");
        held(&ran);
    }

    #[test]
    fn a_join_keeps_both_parts_draws_and_the_later_switch() {
        // `SlotRan::join` (a gap's days, then the block's own part): the
        // draws in order, and the switch step of the later part when it
        // has one, as one run keeps the last it ran.
        let draw = |epoch| committees::EpochDraw {
            epoch,
            first_slot: 2 * epoch,
            day: N0,
            slots_per_epoch: 2,
            n: 12,
            k: 1,
            seed: [epoch as u8; 32],
        };
        let switched = |slot: u64| {
            let done =
                Switched { work: 0, shares_deleted: vec![], burned: 0, from_day: N0, cursor: Default::default() };
            Some((slot, done))
        };
        let a = SlotRan { draws: vec![draw(1)], switch: switched(2), ..SlotRan::default() };
        let b = SlotRan { draws: vec![draw(3)], switch: switched(6), ..SlotRan::default() };
        let j = a.clone().join(b.clone());
        assert_eq!((j.draws, j.switch.map(|x| x.0)), (vec![draw(1), draw(3)], Some(6)));
        let j = a.clone().join(SlotRan { switch: None, ..b });
        assert_eq!(j.switch.map(|x| x.0), Some(2), "an earlier switch stays when the later part has none");
        assert_eq!(SlotRan::default().join(a.clone()).switch.map(|x| x.0), Some(2));
    }

    /// The fixture's rule set, and a schedule that switches to $6529 at
    /// slot `at` (3.6): rule version 2, minTxRuleVersion 2, issuanceStartDay
    /// the slot's day.
    fn switching_at(at: u64) -> Schedule {
        let mut r = Rules::with_later_ops(crate::consensus::fixture::NID);
        r.slot_ms = 21_600_000;
        r.slots_per_epoch = 2;
        r.committee_cap = 3;
        r.max_committees_per_slot = 4;
        r.vote_inclusion_epochs = 2;
        let t = u64::from(N0) * DAY_MS + at * 21_600_000;
        let s = Rules {
            version: 2,
            min_tx_rule_version: 2,
            issuance_start_day: (t / DAY_MS) as u32,
            currency_asset: chain_tx::ids::asset_6529(),
            ..r.clone()
        };
        Schedule::new_l(
            vec![Entry::new(1, r.params(), 0, u64::from(N0) * DAY_MS), Entry::new(2, s.params(), at, t)],
            crate::consensus::fixture::NID,
        )
    }

    fn switch_state() -> chain_state::State {
        let mut s = state();
        let fake = chain_tx::ids::asset_fake6529();
        let a = typed::Asset { kind: 1, decimals: 18, cap: chain_econ::SUPPLY_CAP, ..typed::Asset::default() };
        typed::put(&mut s, &keys::asset(&fake), &a).unwrap();
        s
    }

    #[test]
    fn a_gap_over_the_switch_runs_its_step_at_its_slot() {
        // 3.6, 5.1: a block at slot 7 after one at slot 1, the switch
        // entry activating at slot 4, day N0 + 1's first: epochs 1 and 2
        // are whole, and slot 4, epoch 2's first, runs the switch step
        // before the epoch's processing, at height 2, the whole-epoch
        // shortcut taken only after it.
        let sc = switching_at(4);
        let mut s = switch_state();
        let ran = with(&sc, 1, 7, |cx| run_on(&mut s, cx, 2)).unwrap();
        let (at, done) = ran.switch.clone().expect("the switch step ran");
        assert_eq!((at, done.cursor.day), (4, N0 + 1));
        assert!(crate::switch::under_way(&s).unwrap());
        assert_eq!(ran.whole.iter().map(|x| x.0).collect::<Vec<_>>(), [1, 2]);
        // The same gap whose block is the activation slot's: the step runs
        // there too, and epoch 2 is the block's own.
        let mut s = switch_state();
        let ran = with(&sc, 1, 4, |cx| run_on(&mut s, cx, 2)).unwrap();
        assert_eq!((ran.switch.map(|x| x.0), ran.whole.iter().map(|x| x.0).collect::<Vec<_>>()), (Some(4), vec![1]));
        // A block whose parent is at or after the activation slot runs no
        // switch step: none after the one that ran, and none on a chain
        // that passed the slot with its step, whatever its state.
        let sc = switching_at(4);
        let mut s = switch_state();
        assert!(with(&sc, 1, 4, |cx| run_on(&mut s, cx, 2)).unwrap().switch.is_some());
        for (parent, slot) in [(4, 5), (4, 7), (5, 6)] {
            assert_eq!(with(&sc, parent, slot, |cx| run_on(&mut s, cx, 3)).unwrap().switch, None, "{parent}..{slot}");
        }
        let mut t = switch_state();
        assert_eq!(with(&sc, 4, 7, |cx| run_on(&mut t, cx, 3)).unwrap().switch, None);
        assert!(!crate::switch::under_way(&t).unwrap());
        // No switch without the entry.
        let sc = sched(2);
        let mut s = state();
        assert_eq!(with(&sc, 1, 7, |cx| run_on(&mut s, cx, 2)).unwrap().switch, None);
    }

    #[test]
    fn the_day_boundary_runs_first_switch_or_no_switch() {
        // Review (b) H1, 7.5 (lines 47338 to 47344): the
        // first block of each day sets prevDayEnd and dayEnd before its
        // sections run, the reference's settle.run_block before its slot
        // loop and so before the switch step. Five accounts listed, dayEnd
        // 3 and prevDayEnd 2 at the end of day N0, and the switch entry at
        // slot 4, day S = N0 + 1's first.
        use chain_econ::daily::SettleCursor;
        let sc = switching_at(4);
        // Day N0 + 2's roster too, for blocks of S + 1.
        let listed = || {
            let mut s = switch_state();
            let c = SettleCursor { accounts: 5, prev_day_end: 2, day_end: 3, ..SettleCursor::default() };
            typed::put(&mut s, &keys::settle_cursor(), &typed::SettleCursorRecord::from(c)).unwrap();
            let r = typed::get::<typed::Roster, _>(&s, &keys::roster(N0 + 1)).unwrap();
            typed::put(&mut s, &keys::roster(N0 + 2), &r).unwrap();
            s
        };
        let run_on = |s: &mut chain_state::State, cx: &Cx8<'_>, height: u64| {
            let mut st = store();
            st.0.insert((N0 + 2, ROOT), roster().0);
            let parent = s.copy_full();
            run(
                s,
                cx,
                &Committed::new(&parent, &st),
                &crate::tdh::HeldLists::new(),
                &crate::consensus::fixture::genesis(),
                height,
            )
        };
        let ends = |s: &chain_state::State| {
            let c: SettleCursor = crate::awards::cursor(s).unwrap().into();
            (c.finished_day, c.accounts, c.prev_day_end, c.day_end)
        };
        // The switch block is S's first, its parent of S - 1: the boundary
        // first, (3, 5), which the switch's stop keeps.
        let mut s = listed();
        assert!(with(&sc, 3, 4, |cx| run_on(&mut s, cx, 2)).unwrap().switch.is_some());
        assert_eq!(ends(&s), (N0, 5, 3, 5), "the switch block, S's first");
        // A gap over the switch to a block of S: the same.
        let mut s = listed();
        assert!(with(&sc, 3, 7, |cx| run_on(&mut s, cx, 2)).unwrap().switch.is_some());
        assert_eq!(ends(&s), (N0, 5, 3, 5), "a block of S after a gap over the switch");
        // A gap over the switch to S + 1, its parent of S - 1: the list's
        // length for both, as one boundary for the block gives.
        let mut s = listed();
        assert!(with(&sc, 3, 9, |cx| run_on(&mut s, cx, 2)).unwrap().switch.is_some());
        assert_eq!(ends(&s), (N0, 5, 5, 5), "a block of S + 1 after a gap from S - 1");
        // The review's probe: the switch at S with the ends at (2, 3), then
        // the first block of S + 1, its parent of S, while the deletion
        // runs: (3, 5), as the reference gives.
        let mut s = listed();
        let mut prev = Rules::with_later_ops(crate::consensus::fixture::NID);
        prev.slot_ms = 21_600_000;
        prev.slots_per_epoch = 2;
        let next = sc.rules_at(4).unwrap().clone();
        crate::switch::step(&mut s, &prev, &next, N0 + 1, 2).unwrap();
        assert_eq!(ends(&s), (N0, 5, 2, 3));
        assert!(with(&sc, 7, 8, |cx| run_on(&mut s, cx, 3)).unwrap().switch.is_none());
        assert!(crate::switch::under_way(&s).unwrap(), "the deletion runs");
        assert_eq!(ends(&s), (N0, 5, 3, 5), "S + 1's first block while the deletion runs");
        // A block of the parent's day sets nothing.
        assert!(with(&sc, 8, 9, |cx| run_on(&mut s, cx, 4)).unwrap().switch.is_none());
        assert_eq!(ends(&s), (N0, 5, 3, 5));
    }

    #[test]
    fn a_progress_runs_on_only_from_its_parent_and_forward() {
        // The delta review's L1: a Progress holds the block it runs after,
        // its slot and root, and each advance checks that its context's
        // parent is that block. A Progress kept past a block applied after
        // it, or given a context whose parent is another fork's block at
        // the same slot, is refused, and so is an advance back to a slot
        // before the one it ran to. Each refusal comes before any write.
        let sc = sched(2);
        let mut s = state();
        let (parent, store) = (s.copy_full(), store());
        let lists = Committed::new(&parent, &store);
        let tdh = crate::tdh::HeldLists::new();
        let groups = cap::groups_v1();
        let go = |s: &mut chain_state::State, cx: &Cx8<'_>, to: u64, p: &mut Progress| {
            advance(s, cx, &lists, &tdh, &crate::consensus::fixture::genesis(), &groups, Later::FAST, to, 2, p)
        };
        let mut p = with(&sc, 1, 3, Progress::after);
        assert_eq!(p.parent(), (1, [0xB1; 32]));
        with(&sc, 1, 3, |cx| go(&mut s, cx, 3, &mut p)).unwrap();
        let (roots, at) = (s.roots(), p.at);
        assert_eq!(at, 3);
        let other = Err(ExecError::Invariant("a Progress from another parent"));
        // A block at slot 3 applied: the next context's parent is it.
        assert_eq!(with(&sc, 3, 5, |cx| go(&mut s, cx, 5, &mut p)), other);
        // Another fork's block at the parent's slot.
        let fork = with(&sc, 1, 5, |cx| go(&mut s, &Cx8 { parent_root: [0xEE; 32], ..*cx }, 5, &mut p));
        assert_eq!(fork, other);
        // Back to slot 2.
        let behind = Err(ExecError::Invariant("an advance behind its Progress"));
        assert_eq!(with(&sc, 1, 5, |cx| go(&mut s, cx, 2, &mut p)), behind);
        assert_eq!((s.roots(), p.at), (roots, at), "nothing written");
        // To the slot it ran to: nothing to run, and no refusal.
        with(&sc, 1, 3, |cx| go(&mut s, cx, 3, &mut p)).unwrap();
        assert_eq!((s.roots(), p.at, p.ran.weights.len()), (roots, at, 2), "an advance to p.at runs nothing");
        // From its parent it runs on.
        with(&sc, 1, 5, |cx| go(&mut s, cx, 5, &mut p)).unwrap();
        assert_eq!(p.at, 5);
        assert_eq!(p.ran.weights.iter().map(|x| x.0).collect::<Vec<_>>(), [2, 3, 4, 5]);
    }

    #[test]
    fn a_block_after_a_gap_runs_every_slot_it_passes() {
        // A block at slot 3 after the anchor: Checkpoint[0] and [1] are the
        // parent's root; epoch 1's processing runs at slot 2; slots 1 to 3
        // each weigh their committees into day N0's voteTotal. Then a
        // block at slot 5 runs epoch 2's at slot 4 and weighs slots 4 and
        // 5 into day N0 + 1's.
        let sc = sched(2);
        let mut s = state();
        let ran = with(&sc, 0, 3, |cx| run_on(&mut s, cx, 1)).unwrap();
        assert_eq!(ran.checkpoints, [0, 1]);
        for e in [0, 1] {
            assert_eq!(typed::get::<Checkpoint, _>(&s, &keys::checkpoint(e)).unwrap().root, [0xB0; 32]);
        }
        assert_eq!(ran.epochs.iter().map(|x| x.0).collect::<Vec<_>>(), [1]);
        assert!(ran.fixes.is_empty(), "the fixture's fix is at 22:00");
        let one = |s: &chain_state::State, x: u64| with(&sc, 0, x, |cx| committees::slot_weight(s, cx, x)).unwrap();
        let want: Vec<(u64, u64)> = (1..=3).map(|x| (x, one(&s, x))).collect();
        assert_eq!(ran.weights, want);
        let total =
            |s: &chain_state::State, day: u32| typed::get::<AwardDay, _>(s, &keys::award_day(day)).unwrap().vote_total;
        assert_eq!(total(&s, N0), want.iter().map(|x| u128::from(x.1)).sum::<u128>());
        let ran = with(&sc, 3, 5, |cx| run_on(&mut s, cx, 2)).unwrap();
        assert_eq!(ran.checkpoints, [2]);
        assert_eq!(ran.epochs.iter().map(|x| x.0).collect::<Vec<_>>(), [2]);
        let want: Vec<(u64, u64)> = (4..=5).map(|x| (x, one(&s, x))).collect();
        assert_eq!(ran.weights, want);
        assert_eq!(total(&s, N0 + 1), want.iter().map(|x| u128::from(x.1)).sum::<u128>());
        assert!(want.iter().all(|x| x.1 > 0));
    }

    #[test]
    fn the_ptdh_rows_activation_writes_ptdh_scan_at_its_first_slot() {
        // P65 section 8, "Activation": slot processing writes PtdhScan at
        // the pTDH entry's activation slot, from Meta's day, and never again.
        // Entry 1 at epoch 1's first slot carries a marker, vote_inclusion_epochs
        // 3 where the fixture's entry has 2, which the map turns into the pTDH
        // row's rule set.
        let base = sched(2);
        let e0 = base.entries()[0].clone();
        let mut marked = base.rules_at(0).unwrap().clone();
        marked.vote_inclusion_epochs = 3;
        let x = 2;
        let e1 = Entry::new(1, marked.params(), x, e0.activation_time_ms + x * u64::from(marked.slot_ms));
        let ptdh = |r: &Rules| match r.vote_inclusion_epochs {
            3 => r.clone().into_ptdh_preview(),
            _ => r.clone(),
        };
        let sc = Schedule::new_l(vec![e0, e1], crate::consensus::fixture::NID).map_rule_sets(ptdh);
        assert!(sc.rules_at(x).unwrap().ptdh() && !sc.rules_at(x - 1).unwrap().ptdh());
        let mut s = state();
        typed::put(&mut s, &keys::meta(), &typed::Meta { tdh_cycle_current: N0 }).unwrap();
        assert!(!chain_state::records::exists(&s, &keys::ptdh_scan()).unwrap());
        with(&sc, 1, x, |cx| run_on(&mut s, cx, 2)).unwrap();
        let written = typed::get::<typed::PtdhScan, _>(&s, &keys::ptdh_scan()).unwrap();
        let want = typed::PtdhScan {
            lent_next: crate::ptdh::LENT_NEXT_NONE,
            group_tail: crate::ptdh::GROUP_TAIL_NONE,
            finished_day: N0,
            lapse_day: N0,
            settle_cursor: N0,
            ..typed::PtdhScan::default()
        };
        assert_eq!(written, want);
        // The next block's slots leave it as the scan has it.
        let moved = typed::PtdhScan { grantors: 1, ..want };
        typed::put(&mut s, &keys::ptdh_scan(), &moved).unwrap();
        with(&sc, x, x + 1, |cx| run_on(&mut s, cx, 3)).unwrap();
        assert_eq!(typed::get::<typed::PtdhScan, _>(&s, &keys::ptdh_scan()).unwrap(), moved);
    }
}
