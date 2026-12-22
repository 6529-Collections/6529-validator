//! The grant scan (P65 section 8): each TDH day, lapses, then cuts of the
//! grants their grantors' TDH no longer covers, then P69's lent-vote cuts.
//!
//! - **Start.** No scan is under way while `PtdhScan.phase` is 0. Once
//!   `Meta.tdhCycleCurrent` (N) is above `finishedDay` and the binding step
//!   has finished day N, a scan starts: `scanDay` N, `phase` 1, `startMs`
//!   the block's time. It is a free step (section 3), ahead of the vote
//!   scan's start, so a grant scan of day N always starts first; a scan
//!   that falls a day behind is followed in the same block by the next.
//! - **Phase 1, lapses.** Each day from `lapseDay + 1` to N, that day's
//!   LAPSE list, walked down from `lapseNext`. An entry acts only when its
//!   grant exists, names that end day and is PENDING or ACTIVE; it then
//!   ends as a revoke does (`book::end`).
//! - **Phase 2, grantors.** PtdhGrantorAt walked down from `next`, each
//!   grantor once a scan. Over C on a budget family, or over T on the
//!   decision side, a PtdhReduce starts and the grantor's grants are walked
//!   down, each cut to the smallest ratio that applies to it.
//! - **Phase 3, lent-vote cuts**, under a rule set that defines P69: once
//!   P69's day queue holds no day at or before `scanDay` (a wait with no
//!   time bound), and then once its group queue has taken every entry
//!   before the tail recorded then (`groupTail`) or `grantScanWaitMs` has
//!   passed since the scan's start, the lent-cut queue in order, one
//!   identity's grants at a time.
//! - **Done**, once no PtdhReduce exists and the lent-cut queue is empty:
//!   `finishedDay` N, `phase` 0, `next` 0.
//!
//! **Day lists.** A day's list is walked only once nothing can join it, so
//! its cursor is set from its count when the walk begins. The unit that
//! visits entry 0 deletes the count, so a cursor at 0 means the walk has
//! not begun while the count exists, and is over once it is gone.
//!
//! **Work**, from the system budget, as the rating scan's (P61 5.6): each
//! unit's room is worked out from the records it names before it runs;
//! the block's first unit always runs, and after it a unit runs only while
//! the budget holds its room. A unit is charged its room, but for a
//! grantor's check, whose room counts a worst-case recompute and whose
//! charge counts the recompute only when it runs (P65 section 3, "Units");
//! the block's first unit also pays for PtdhScan, Meta and VoteScan, which
//! the later ones reuse (section 12, "System work's reads").
//! The free steps (section 3, "Free steps") run before the first unit or
//! while 3,000 RU remain. The scan is lag work outside 3.2's 70% rule: it
//! can fall behind, but never stops.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;
use chain_tx::work::ptdh as units;
use chain_tx::work::Prices;

use super::book::{self, Ended, LentOutcome, Loaded};
use super::holder::{ADDRESS, PRINCIPAL};
use super::key::{ALL_DECISIONS, DECISION, UNLIMITED, WAVE};
use super::list::LAPSE;
use super::narrow;
use super::phase::{GRANTORS, LAPSES, LENT_CUTS, NONE};
use super::status::{ACTIVE, ENDED, PENDING};
use super::{signer, GROUP_TAIL_NONE, LENT_NEXT_NONE};
use crate::error::ExecError;
use crate::params::Env;
use crate::ratings::cap;
use crate::tdh::TdhInputs;
use crate::typed::{
    self, BindingScan, LentCut, LentCutAt, Meta, PtdhGrant, PtdhGrantAt, PtdhGrantorAt, PtdhHolder, PtdhList,
    PtdhListCount, PtdhOut, PtdhReduce, PtdhScan, VoteScan,
};

/// The room a free step needs once a unit has run: the pTDH row's own
/// figure (P65 section 3), which does not follow 5.6's room for the rating
/// scan's free steps.
pub const FREE_ROOM: u64 = 3_000;

const NO_LIST_ENTRY: &str = "a day list's entry below its cursor is absent";
const NO_GRANT_AT: &str = "a PtdhGrantAt index below the cursor with no record";
const NO_GRANT: &str = "a listed grant with no PtdhGrant";
const NO_GRANTOR_AT: &str = "a PtdhGrantorAt index below the cursor with no record";
const NO_OUT: &str = "a narrow key with no PtdhOut";
const NO_LENT_AT: &str = "a lent-cut entry between head and tail is absent";
const NO_REDUCE: &str = "a reduction step with no PtdhReduce";
const PAST_DAY: &str = "a lapse day past 2^32";

/// The grant scan's and the settle's unit prices: the prices lane's
/// (`chain_tx::work::ptdh`, P65 section 12), worked out before a unit runs
/// from its grant's narrow keys and whether its grantee is a wallet, at
/// the rule set's read price; and PtdhScan, Meta and VoteScan, which a
/// step's first unit in a block reads for its later ones (section 12,
/// "System work's reads").
#[derive(Clone, Copy, Debug)]
pub struct Work {
    p: &'static Prices,
}

impl Work {
    /// The prices of the rule set's table.
    pub fn of(p: &'static Prices) -> Work {
        Work { p }
    }

    /// PtdhScan, Meta and VoteScan, read and decoded with a step's first
    /// unit in a block.
    pub fn cursor(&self) -> u64 {
        units::block_start().price(self.p)
    }

    /// A lapse, a cut or a lent-vote cut of grant `l`, the worst of their
    /// paths: its decision side moving to held, or its leaving state.
    pub fn end(&self, l: &Loaded) -> u64 {
        units::end(narrow(l), wallet(l)).price(self.p)
    }

    /// A day-list entry whose grant is gone, ENDED, or names another day.
    pub fn skip(&self) -> u64 {
        units::skip().price(self.p)
    }

    /// A walked grant no ratio reaches: PtdhReduce, its entry, the grant,
    /// its scope and its narrow keys' Out records.
    pub fn walked(&self, l: &Loaded) -> u64 {
        units::walked(narrow(l)).price(self.p)
    }

    /// A walked grant skipped: PtdhReduce, its PtdhGrantAt entry and the
    /// grant.
    pub fn passed(&self) -> u64 {
        units::walk_skipped().price(self.p)
    }

    /// A grantor already checked in this scan: PtdhReduce, absent, its
    /// PtdhGrantorAt entry and its holder.
    pub fn grantor_skipped(&self) -> u64 {
        units::grantor_skipped().price(self.p)
    }

    /// A grant the lent cut passes: LentCut, the head LentCutAt, its
    /// PtdhGrantAt entry, the grant and its scope.
    pub fn lent_passed(&self) -> u64 {
        units::lent_passed().price(self.p)
    }

    /// A grantor's check over `wallets` wallets of C, with a recompute over
    /// `narrow` narrow keys; `narrow` 0 is the check alone (P65 section 3,
    /// "Units").
    pub fn check(&self, wallets: u64, narrow: u32) -> u64 {
        units::check(wallets, u64::from(narrow)).price(self.p)
    }

    /// A look at P69's queues.
    pub fn queue_check(&self) -> u64 {
        units::queue_check().price(self.p)
    }

    /// Taking a lent-cut entry, ending one, and dropping one whose identity
    /// or PtdhHolder is gone.
    pub fn take_entry(&self) -> u64 {
        units::take_entry().price(self.p)
    }
    pub fn end_entry(&self) -> u64 {
        units::end_entry().price(self.p)
    }
    pub fn gone_entry(&self) -> u64 {
        units::gone_entry().price(self.p)
    }

    /// The settle's activation of grant `l`, and its release.
    pub fn activation(&self, l: &Loaded) -> u64 {
        units::activation(narrow(l), wallet(l)).price(self.p)
    }
    pub fn release(&self, l: &Loaded) -> u64 {
        units::release(narrow(l)).price(self.p)
    }
}

/// A grant's narrow keys, the prices' k: its scope's WAVE and DECISION items.
fn narrow(l: &Loaded) -> u64 {
    u64::try_from(l.keys.iter().filter(|(k, _)| *k == WAVE || *k == DECISION).count()).unwrap_or(u64::MAX)
}

/// Whether a grant's grantee is a wallet, whose mask bit a unit may read.
fn wallet(l: &Loaded) -> bool {
    l.grant.grantee_kind == ADDRESS
}

/// One unit of the scan, one kind for each the reference names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// A LAPSE entry that ended its grant.
    Lapsed,
    /// A LAPSE entry whose grant is gone, names another end day, or ENDED.
    LapseSkipped,
    /// A grantor checked earlier in this scan.
    GrantorSkipped,
    /// A grantor within C and T, with no recompute.
    Checked,
    /// A grantor over on the decision side, within C and T once recomputed.
    Recomputed,
    /// A grantor over on the decision side, and over C or T once
    /// recomputed: a reduction started.
    Reduced,
    /// A grantor over on a budget family alone: a reduction started with no
    /// recompute and `denDec` 0.
    BudgetReduced,
    /// A walked grant no ratio applies to.
    Kept,
    /// A walked grant cut, some of its amount left.
    Cut,
    /// A walked grant cut to 0 and ENDED, its `held` left to its settle.
    CutEnded,
    /// A walked grant cut to 0 and deleted.
    CutDeleted,
    /// A walked grant ENDED or cut already that day.
    WalkSkipped,
    /// A check of P69's queues.
    Look(Look),
    /// A lent-cut entry taken.
    Taken,
    /// A lent-cut entry whose identity is gone or holds nothing, deleted.
    Dropped,
    /// A lent-cut entry walked to 0, deleted.
    LentDone,
    /// A grant the lent cut leaves alone.
    LentSkipped,
    /// A grant with no budget family, ended by the lent cut as a lapse
    /// ends it.
    LentEnded,
    /// A grant whose decision side the lent cut ended, its budget side
    /// kept with `votesEnded` 1.
    LentVotesEnded,
}

impl Unit {
    /// The reference's name of the unit (P65's vectors).
    pub fn name(self) -> &'static str {
        match self {
            Unit::Lapsed => "lapse",
            Unit::LapseSkipped => "lapseSkip",
            Unit::GrantorSkipped => "grantorSkip",
            Unit::Checked => "grantorWithin",
            Unit::Recomputed => "recompute",
            Unit::Reduced => "recomputeReduce",
            Unit::BudgetReduced => "grantorOverReduce",
            Unit::Kept => "walkKept",
            Unit::Cut => "cut:cut",
            Unit::CutEnded => "cut:ended",
            Unit::CutDeleted => "cut:deleted",
            Unit::WalkSkipped => "walkSkip",
            Unit::Look(l) => l.name(),
            Unit::Taken => "lentTake",
            Unit::Dropped => "lentGone",
            Unit::LentDone => "lentDone",
            Unit::LentSkipped => "lentSkip",
            Unit::LentEnded => "lentEnd",
            Unit::LentVotesEnded => "lentVotesEnded",
        }
    }
}

/// A check of P69's queues before phase 3 (P65 section 8), by its stage
/// and outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Look {
    /// Stage 1 waits: the day queue's head is a day at or before `scanDay`.
    DayQueueWait,
    /// The day queue is clear; `groupTail` recorded, the group queue's head
    /// below it and `grantScanWaitMs` not yet passed.
    HandoverWait,
    /// The day queue is clear, and the group queue's head is already at the
    /// tail or `grantScanWaitMs` has passed: phase 3 starts.
    HandoverPass,
    /// Stage 2 waits: the group queue's head is below `groupTail` and
    /// `grantScanWaitMs` has not passed.
    GroupQueueWait,
    /// Stage 2 passes: phase 3 starts.
    GroupQueuePass,
}

impl Look {
    /// Whether phase 3 starts.
    pub fn passes(self) -> bool {
        matches!(self, Look::HandoverPass | Look::GroupQueuePass)
    }

    /// The reference's name of the check.
    pub fn name(self) -> &'static str {
        match self {
            Look::DayQueueWait => "dayQueueWait",
            Look::HandoverWait => "handoverWait",
            Look::HandoverPass => "handoverPass",
            Look::GroupQueueWait => "groupQueueWait",
            Look::GroupQueuePass => "groupQueuePass",
        }
    }
}

/// What a block's share of the scan did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scanned {
    /// The RU it used from the system budget.
    pub used: u64,
    /// Its units, in order.
    pub units: Vec<Unit>,
}

/// What the scan reads besides state.
pub struct Cx<'a> {
    pub now_ms: u64,
    pub inputs: &'a dyn TdhInputs,
    pub work: Work,
    /// Whether the rule set defines P69's records (`signer::defined`). Without
    /// them nothing of P69's is read: T is C and phase 3 has no queue (P65
    /// section 1, "P69").
    pub p69: bool,
    /// `grantScanWaitMs`: as it ends the vote scan's wait for the grant
    /// scan, it ends phase 3's wait on P69's group queue (P65 section 8).
    pub wait_ms: u64,
}

/// Whether slot `x` of `sched` is the first whose rule set has the pTDH
/// row, where its activation runs. It runs once: each later rule version
/// registers the keys of the one before it (P65 section 1, "Keys"), so the
/// row's flag never drops and comes back.
pub fn row_starts_at(sched: &Schedule, x: u64) -> Result<bool, ExecError> {
    let ptdh = |x: u64| sched.rules_at(x).map(Rules::ptdh).ok_or(ExecError::Invariant("a slot before the schedule"));
    Ok(x > 0 && ptdh(x)? && !ptdh(x - 1)?)
}

/// The pTDH row's activation (P65 section 8), in slot processing at the
/// entry's activation slot: PtdhScan with `startMs` 0, `lentNext` and
/// `groupTail` their sentinels, and `finishedDay`, `lapseDay` and
/// `settleCursor` the day execution reads. No grant exists yet, so no day
/// before it has a list.
pub fn activate_row(s: &mut dyn StateWrite) -> Result<(), ExecError> {
    let m = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let sc = PtdhScan {
        start_ms: 0,
        lent_next: LENT_NEXT_NONE,
        group_tail: GROUP_TAIL_NONE,
        finished_day: m,
        lapse_day: m,
        settle_cursor: m,
        ..PtdhScan::default()
    };
    typed::put(s, &keys::ptdh_scan(), &sc)
}

/// Whether the vote scan of `day` may start as far as the grant scan goes
/// (P65 section 8): the day's grant scan has finished, or a grant scan, of
/// this day or an earlier one, has run `grantScanWaitMs` since it started.
/// Under a rule set without the pTDH row it reads nothing and allows.
pub fn votes_may_start<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    now_ms: u64,
    day: u32,
) -> Result<bool, ExecError> {
    if !rules.ptdh() {
        return Ok(true);
    }
    let sc = typed::get::<PtdhScan, _>(view, &keys::ptdh_scan())?;
    Ok(grants_allow_votes(&sc, now_ms, day, rules.grant_scan_wait_ms))
}

/// `votes_may_start` on the grant scan's record, at `grantScanWaitMs`
/// `wait_ms`. A scan under way is one of day N or an earlier day still
/// running, so the wait never spans days.
pub fn grants_allow_votes(sc: &PtdhScan, now_ms: u64, day: u32, wait_ms: u64) -> bool {
    sc.finished_day >= day || (sc.phase != NONE && now_ms >= sc.start_ms.saturating_add(wait_ms))
}

/// Whether the vote scan's units run before the grant scan's this block
/// (P65 section 8, "Past the bound"): a vote scan is under way for a day
/// the grant scan has not finished, which only the bound lets happen.
pub fn votes_first<V: StateView + ?Sized>(view: &V, rules: &Rules) -> Result<bool, ExecError> {
    if !rules.ptdh() {
        return Ok(false);
    }
    let vs = typed::get::<VoteScan, _>(view, &keys::vote_scan())?;
    if vs.scanning == 0 {
        return Ok(false);
    }
    Ok(vs.scan_day > typed::get::<PtdhScan, _>(view, &keys::ptdh_scan())?.finished_day)
}

impl<'a> Cx<'a> {
    /// A block's: its time, its TDH inputs, its rule set's prices and
    /// `grantScanWaitMs`, and whether that rule set defines P69's records.
    pub fn of(env: &Env<'a>) -> Cx<'a> {
        let p = env.params;
        Cx {
            now_ms: env.block.time_ms,
            inputs: env.tdh,
            work: Work::of(p.prices()),
            p69: signer::defined(&p.rules),
            wait_ms: p.grant_scan_wait_ms,
        }
    }
}

/// The block's share of the grant scan, `budget` RU of its system budget,
/// at the rule set's prices.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<Scanned, ExecError> {
    step(s, &Cx::of(env), budget)
}

/// A step that costs nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Free {
    /// A scan of this day starts.
    Start(u32),
    LapseBegin(u32),
    LapsePast,
    ToGrantors,
    EndReduce,
    ToLent,
    Done,
}

/// A unit, worked out before it runs.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Planned {
    Lapse { day: u32, i: u32, grant: Option<B32> },
    GrantorSkip { i: u32 },
    Grantor { i: u32, grantor: B32 },
    Walk { i: u32, grant: B32, cut: Option<u64> },
    WalkSkip { i: u32 },
    Wait { look: Look, tail: u32 },
    Take { p: B32 },
    Drop,
    LentEnd,
    Lent { i: u32, grant: Option<B32> },
}

enum Next {
    Idle,
    Free(Free),
    /// A unit and its room.
    Unit(Planned, u64),
}

/// The scan's share of one block's system budget, `budget` RU: its free
/// steps, a scan's start among them, and its units.
pub fn step(s: &mut dyn StateWrite, cx: &Cx<'_>, budget: u64) -> Result<Scanned, ExecError> {
    step_capped(s, cx, budget, usize::MAX)
}

/// `step`, stopping before a unit once `max_units` units have run; the free
/// steps before that unit still run. The vectors' `maxUnits` (their
/// `format.systemWork`) is this cap; a block's share has none.
pub fn step_capped(s: &mut dyn StateWrite, cx: &Cx<'_>, budget: u64, max_units: usize) -> Result<Scanned, ExecError> {
    let mut out = Scanned::default();
    // Whether the block's first unit has run: after it, every step needs
    // room, a free one 3,000 RU.
    let mut ran = false;
    // At most one check of P69's queues a block, passing or not, even when
    // a scan that passed one finishes and the next starts (section 3).
    let mut looked = false;
    loop {
        match next(&*s, cx)? {
            Next::Idle => return Ok(out),
            Next::Free(f) => {
                if ran && out.used.saturating_add(FREE_ROOM) > budget {
                    return Ok(out);
                }
                free(s, cx, f)?;
            }
            Next::Unit(p, room) => {
                let look = matches!(p, Planned::Wait { .. });
                if (look && looked) || out.units.len() >= max_units || (ran && out.used.saturating_add(room) > budget) {
                    return Ok(out);
                }
                let (unit, charged) = apply(s, cx, p, room)?;
                // The block's first unit reads PtdhScan, Meta and VoteScan for the rest.
                let cursor = if ran { 0 } else { cx.work.cursor() };
                ran = true;
                looked |= look;
                out.used = out.used.saturating_add(charged).saturating_add(cursor);
                out.units.push(unit);
                // After a check that waits the next step is that check again,
                // which `looked` refuses: stop before planning it, since its
                // plan reads P69's queues.
                if matches!(unit, Unit::Look(l) if !l.passes()) {
                    return Ok(out);
                }
            }
        }
    }
}

fn scan_of<V: StateView + ?Sized>(view: &V) -> Result<PtdhScan, ExecError> {
    typed::get(view, &keys::ptdh_scan())
}

fn meta_day<V: StateView + ?Sized>(view: &V) -> Result<u32, ExecError> {
    Ok(typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current)
}

/// The scan's next step, read from state without writing.
fn next(s: &dyn StateView, cx: &Cx<'_>) -> Result<Next, ExecError> {
    let sc = scan_of(s)?;
    match sc.phase {
        NONE => {
            let n = meta_day(s)?;
            let bound = typed::get::<BindingScan, _>(s, &keys::binding_scan())?.finished_day;
            match n > sc.finished_day && bound >= n {
                true => Ok(Next::Free(Free::Start(n))),
                false => Ok(Next::Idle),
            }
        }
        LAPSES => {
            if sc.lapse_next > 0 {
                return plan_lapse(s, cx, &sc);
            }
            if sc.lapse_day >= sc.scan_day {
                return Ok(Next::Free(Free::ToGrantors));
            }
            let day = sc.lapse_day + 1;
            match typed::get::<PtdhListCount, _>(s, &keys::ptdh_list_count(LAPSE, day))?.count {
                0 => Ok(Next::Free(Free::LapsePast)),
                c => Ok(Next::Free(Free::LapseBegin(c))),
            }
        }
        GRANTORS => {
            let rk = keys::ptdh_reduce();
            if records::exists(s, &rk)? {
                let red = typed::get::<PtdhReduce, _>(s, &rk)?;
                return match red.next {
                    0 => Ok(Next::Free(Free::EndReduce)),
                    _ => plan_walk(s, cx, &red),
                };
            }
            if sc.next > 0 {
                return plan_grantor(s, cx, &sc);
            }
            // Under P69 the move to phase 3 waits for its queues, a priced
            // look each time (section 3, "Phase 3's wait"), whose first read
            // is PtdhReduce's above: its absence lets the check run.
            match cx.p69 {
                true => plan_wait(s, cx, &sc),
                false => Ok(Next::Free(Free::ToLent)),
            }
        }
        LENT_CUTS => {
            if !cx.p69 {
                return Ok(Next::Free(Free::Done));
            }
            match sc.lent_next {
                LENT_NEXT_NONE => {
                    let lc = typed::get::<LentCut, _>(s, &keys::lent_cut())?;
                    if lc.head >= lc.tail {
                        return Ok(Next::Free(Free::Done));
                    }
                    let at = keys::lent_cut_at(lc.head);
                    let p = typed::get_present::<LentCutAt, _>(s, &at, NO_LENT_AT)?.p;
                    // An identity gone, or holding nothing, has nothing lent.
                    let held = records::exists(s, &keys::principal(&p))?
                        && records::exists(s, &keys::ptdh_holder(PRINCIPAL, &p))?;
                    match held {
                        true => Ok(Next::Unit(Planned::Take { p }, cx.work.take_entry())),
                        false => Ok(Next::Unit(Planned::Drop, cx.work.gone_entry())),
                    }
                }
                0 => Ok(Next::Unit(Planned::LentEnd, cx.work.end_entry())),
                _ => plan_lent(s, cx, &sc),
            }
        }
        _ => Err(ExecError::Invariant("a grant scan phase past 3")),
    }
}

fn free(s: &mut dyn StateWrite, cx: &Cx<'_>, f: Free) -> Result<(), ExecError> {
    let sk = keys::ptdh_scan();
    let mut sc = scan_of(&*s)?;
    match f {
        Free::Start(n) => {
            sc.scan_day = n;
            sc.phase = LAPSES;
            sc.start_ms = cx.now_ms;
        }
        Free::LapseBegin(c) => sc.lapse_next = c,
        Free::LapsePast => sc.lapse_day = sc.lapse_day.checked_add(1).ok_or(ExecError::Invariant(PAST_DAY))?,
        Free::ToGrantors => {
            sc.phase = GRANTORS;
            sc.next = sc.grantors;
        }
        Free::EndReduce => return Ok(records::remove(s, &keys::ptdh_reduce())?),
        Free::ToLent => sc.phase = LENT_CUTS,
        Free::Done => {
            sc.finished_day = sc.scan_day;
            sc.phase = NONE;
            sc.next = 0;
        }
    }
    typed::put(s, &sk, &sc)
}

/// Phase 1's next entry: it acts when its grant exists, names this end day
/// and is PENDING or ACTIVE.
fn plan_lapse(s: &dyn StateView, cx: &Cx<'_>, sc: &PtdhScan) -> Result<Next, ExecError> {
    let (day, i) = (sc.lapse_day + 1, sc.lapse_next - 1);
    let id = typed::get_present::<PtdhList, _>(s, &keys::ptdh_list(LAPSE, day, i), NO_LIST_ENTRY)?.grant_id;
    // The grant alone decides a skip; its scope is read only for a lapse.
    let acts = book::grant(s, &id)?.is_some_and(|g| g.end_day == day && (g.status == PENDING || g.status == ACTIVE));
    match acts {
        true => Ok(Next::Unit(Planned::Lapse { day, i, grant: Some(id) }, cx.work.end(&book::load(s, &id)?))),
        false => Ok(Next::Unit(Planned::Lapse { day, i, grant: None }, cx.work.skip())),
    }
}

/// Phase 2's next grantor, priced from its PtdhHolder and the wallets of C
/// alone: skipped once checked in this scan; else the check's room counts
/// a worst-case recompute of every narrow key, with a write each.
fn plan_grantor(s: &dyn StateView, cx: &Cx<'_>, sc: &PtdhScan) -> Result<Next, ExecError> {
    let i = sc.next - 1;
    let grantor = typed::get_present::<PtdhGrantorAt, _>(s, &keys::ptdh_grantor_at(i), NO_GRANTOR_AT)?.grantor;
    let h = book::holder(s, PRINCIPAL, &grantor)?;
    if h.checked_day == sc.scan_day {
        return Ok(Next::Unit(Planned::GrantorSkip { i }, cx.work.grantor_skipped()));
    }
    let room = cx.work.check(cap::wallets_read(s, &grantor)?, h.narrow_keys);
    Ok(Next::Unit(Planned::Grantor { i, grantor }, room))
}

/// Phase 3's wait (P65 section 8), a look at P69's queues worked out
/// before it runs. Stage 1, while no group tail is recorded, waits while
/// the day queue's head is a day at or before `scanDay`. The look that
/// finds it clear records the group queue's tail and tests it at once, so
/// day N's group entries, which the day step queues only once it has
/// taken day N, are counted. Stage 2 waits while the group queue's head is
/// below that tail; entries queued after it never hold phase 3 back. The
/// group wait, at the handover and in stage 2, ends once the block's time
/// reaches `startMs + grantScanWaitMs`, with group entries still untaken:
/// a day's actions can queue more group units than a day's system work
/// holds, and a backlog would hold back every later grant cut. The day
/// queue's wait has no such bound.
fn plan_wait(s: &dyn StateView, cx: &Cx<'_>, sc: &PtdhScan) -> Result<Next, ExecError> {
    let price = cx.work.queue_check();
    // A recorded tail of 2^32 - 1 would read as none; a queue never grows
    // that long.
    let handover = sc.group_tail == GROUP_TAIL_NONE;
    if handover && signer::day_queue_head(s)?.is_some_and(|d| d <= sc.scan_day) {
        return Ok(Next::Unit(Planned::Wait { look: Look::DayQueueWait, tail: GROUP_TAIL_NONE }, price));
    }
    // One read of the group queue: its tail at the handover, its head in
    // either stage.
    let (head, tail) = signer::group_queue(s)?;
    let tail = if handover { tail } else { sc.group_tail };
    let waited = cx.now_ms >= sc.start_ms.saturating_add(cx.wait_ms);
    let look = match (handover, head >= tail || waited) {
        (true, true) => Look::HandoverPass,
        (true, false) => Look::HandoverWait,
        (false, true) => Look::GroupQueuePass,
        (false, false) => Look::GroupQueueWait,
    };
    Ok(Next::Unit(Planned::Wait { look, tail }, price))
}

/// What a recompute found: the exact `decPeak`, and each live key over T
/// with its contest total.
struct Recompute {
    peak: u64,
    over: Vec<(u8, B32, u64)>,
}

/// The recompute (P65 section 8), over g's narrow keys, live amounts only
/// and dead keys at 0. A DECISION key's contest is B + its wave's Out +
/// its own Out; a WAVE key's is B + its Out + its wave's largest DECISION
/// key, since a WAVE grant counts in every decision of its wave.
fn recompute(s: &dyn StateView, g: &B32, h: &PtdhHolder, t: u128) -> Result<Recompute, ExecError> {
    let b = u128::from(h.out_u) + u128::from(h.out_a);
    let keys = narrow::walk(s, g, h.narrow_keys)?;
    let waves = narrow::wave_totals(&keys, false);
    let mut over = Vec::new();
    for k in keys.iter().filter(|k| !k.dead) {
        let wave_total = waves.get(&k.wave).copied().unwrap_or(0);
        let narrow_total = match k.kind {
            WAVE => wave_total,
            _ => wave_total - narrow::largest_decision_in(&keys, &k.wave, false) + k.amount(false),
        };
        let total = b + narrow_total;
        if total > t {
            let total = u64::try_from(total).map_err(|_| ExecError::Invariant("a contest total past 2^64"))?;
            over.push((k.kind, k.id, total));
        }
    }
    let peak = narrow::largest_total(&keys, false);
    let peak = u64::try_from(peak).map_err(|_| ExecError::Invariant("a narrow total past 2^64"))?;
    Ok(Recompute { peak, over })
}

/// A u128 cap as a ratio's numerator: exact whenever a den uses it, since
/// a den is a total above it that fits 64 bits.
fn num(x: u128) -> u64 {
    u64::try_from(x).unwrap_or(u64::MAX)
}

/// A ratio `num / den`, with `den` above `num`.
type Ratio = (u64, u64);

/// Whether `a` is below `b`, by cross-multiplying in u128.
fn below(a: Ratio, b: Ratio) -> bool {
    u128::from(a.0) * u128::from(b.1) < u128::from(b.0) * u128::from(a.1)
}

/// Phase 2's next grant of the reduction: skipped when ENDED or cut that
/// day; else the smallest ratio that applies to it, or none.
fn plan_walk(s: &dyn StateView, cx: &Cx<'_>, red: &PtdhReduce) -> Result<Next, ExecError> {
    let i = red.next - 1;
    let id = typed::get_present::<PtdhGrantAt, _>(s, &keys::ptdh_grant_at(&red.grantor, i), NO_GRANT_AT)?.grant_id;
    let g = typed::get_present::<PtdhGrant, _>(s, &keys::ptdh_grant(&id), NO_GRANT)?;
    if g.status == ENDED || g.cut_day == red.day {
        return Ok(Next::Unit(Planned::WalkSkip { i }, cx.work.passed()));
    }
    let l = book::load(s, &id)?;
    let mut ratios: Vec<Ratio> = Vec::new();
    for (on, den) in
        [(l.families.rep, red.den_rep), (l.families.nic, red.den_nic), (l.families.wave_rep, red.den_wave_rep)]
    {
        if on && den != 0 {
            ratios.push((red.num_budget, den));
        }
    }
    if l.votes_live() {
        for (kind, key) in &l.keys {
            match *kind {
                UNLIMITED | ALL_DECISIONS => {
                    if red.den_dec != 0 {
                        ratios.push((red.num_dec, red.den_dec));
                    }
                }
                _ => {
                    let o = typed::get_present::<PtdhOut, _>(s, &keys::ptdh_out(&red.grantor, *kind, key), NO_OUT)?;
                    if o.reduce_day == red.day {
                        ratios.push((red.num_dec, o.reduce_den));
                    }
                }
            }
        }
    }
    let smallest = ratios.into_iter().reduce(|a, b| if below(b, a) { b } else { a });
    let Some((n, d)) = smallest else {
        return Ok(Next::Unit(Planned::Walk { i, grant: id, cut: None }, cx.work.walked(&l)));
    };
    let amount = l.grant.amount;
    // trunc(amount x num / den) < amount, since den > num: the cut is never 0.
    let left = u128::from(amount) * u128::from(n) / u128::from(d);
    let left = u64::try_from(left).map_err(|_| ExecError::Invariant("a cut grant above its amount"))?;
    Ok(Next::Unit(Planned::Walk { i, grant: id, cut: Some(amount - left) }, cx.work.end(&l)))
}

/// Phase 3's next grant of the taken identity.
fn plan_lent(s: &dyn StateView, cx: &Cx<'_>, sc: &PtdhScan) -> Result<Next, ExecError> {
    let i = sc.lent_next - 1;
    let lc = typed::get::<LentCut, _>(s, &keys::lent_cut())?;
    let p = typed::get_present::<LentCutAt, _>(s, &keys::lent_cut_at(lc.head), NO_LENT_AT)?.p;
    let id = typed::get_present::<PtdhGrantAt, _>(s, &keys::ptdh_grant_at(&p, i), NO_GRANT_AT)?.grant_id;
    let l = book::load(s, &id)?;
    if l.grant.status == ENDED || !l.votes_live() {
        // Its scope was read to see its decision family.
        return Ok(Next::Unit(Planned::Lent { i, grant: None }, cx.work.lent_passed()));
    }
    // Priced as a lapse of its decision side (P65 section 12).
    Ok(Next::Unit(Planned::Lent { i, grant: Some(id) }, cx.work.end(&l)))
}

/// Runs unit `p`, whose room was `room`, and returns what it was and its
/// charge. Each cursor moves before the bookkeeping, which can clamp it
/// (a grant or a grantor leaving a list being walked).
fn apply(s: &mut dyn StateWrite, cx: &Cx<'_>, p: Planned, room: u64) -> Result<(Unit, u64), ExecError> {
    let sk = keys::ptdh_scan();
    let unit = match p {
        Planned::Lapse { day, i, grant } => {
            records::remove(s, &keys::ptdh_list(LAPSE, day, i))?;
            if i == 0 {
                records::remove(s, &keys::ptdh_list_count(LAPSE, day))?;
            }
            let mut sc = scan_of(&*s)?;
            sc.lapse_next = i;
            typed::put(s, &sk, &sc)?;
            match grant {
                Some(id) => {
                    let m = meta_day(&*s)?;
                    book::end(s, &id, m)?;
                    Unit::Lapsed
                }
                None => Unit::LapseSkipped,
            }
        }
        Planned::GrantorSkip { i } => {
            let sc = scan_of(&*s)?;
            typed::put(s, &sk, &PtdhScan { next: i, ..sc })?;
            Unit::GrantorSkipped
        }
        Planned::Grantor { i, grantor } => {
            let sc = scan_of(&*s)?;
            typed::put(s, &sk, &PtdhScan { next: i, ..sc })?;
            return check(s, cx, &grantor, sc.scan_day);
        }
        Planned::WalkSkip { i } => {
            set_reduce_next(s, i)?;
            Unit::WalkSkipped
        }
        Planned::Walk { i, grant, cut } => {
            let day = set_reduce_next(s, i)?;
            match cut {
                None => Unit::Kept,
                Some(c) => {
                    let m = meta_day(&*s)?;
                    match book::cut(s, &grant, c, day, m)? {
                        None => Unit::Cut,
                        Some(Ended::Held) => Unit::CutEnded,
                        Some(Ended::Deleted) => Unit::CutDeleted,
                    }
                }
            }
        }
        Planned::Wait { look, tail } => {
            let sc = scan_of(&*s)?;
            match look.passes() {
                true => {
                    // The tail is spent once phase 3 starts.
                    typed::put(s, &sk, &PtdhScan { phase: LENT_CUTS, group_tail: GROUP_TAIL_NONE, ..sc })?;
                }
                false => {
                    if sc.group_tail != tail {
                        typed::put(s, &sk, &PtdhScan { group_tail: tail, ..sc })?;
                    }
                }
            }
            Unit::Look(look)
        }
        Planned::Take { p } => {
            let grants = book::holder(&*s, PRINCIPAL, &p)?.grants_out;
            let sc = scan_of(&*s)?;
            typed::put(s, &sk, &PtdhScan { lent_next: grants, ..sc })?;
            Unit::Taken
        }
        Planned::Drop => {
            next_entry(s)?;
            Unit::Dropped
        }
        Planned::LentEnd => {
            next_entry(s)?;
            let sc = scan_of(&*s)?;
            typed::put(s, &sk, &PtdhScan { lent_next: LENT_NEXT_NONE, ..sc })?;
            Unit::LentDone
        }
        Planned::Lent { i, grant } => {
            let sc = scan_of(&*s)?;
            typed::put(s, &sk, &PtdhScan { lent_next: i, ..sc })?;
            match grant {
                None => Unit::LentSkipped,
                Some(id) => {
                    let m = meta_day(&*s)?;
                    match book::end_votes(s, &id, m)? {
                        LentOutcome::Ended(_) => Unit::LentEnded,
                        LentOutcome::VotesEnded => Unit::LentVotesEnded,
                        // The plan passed over every grant end_votes skips.
                        LentOutcome::Skipped => {
                            return Err(ExecError::Invariant("a lent cut planned on a skipped grant"))
                        }
                    }
                }
            }
        }
    };
    Ok((unit, room))
}

/// Deletes the lent-cut queue's head entry and moves the head on.
fn next_entry(s: &mut dyn StateWrite) -> Result<(), ExecError> {
    let lk = keys::lent_cut();
    let mut lc = typed::get::<LentCut, _>(&*s, &lk)?;
    records::remove(s, &keys::lent_cut_at(lc.head))?;
    lc.head = lc.head.checked_add(1).ok_or(ExecError::Invariant("a lent-cut head past 2^32"))?;
    typed::put(s, &lk, &lc)
}

/// Lowers the reduction's cursor to `i` and returns its day.
fn set_reduce_next(s: &mut dyn StateWrite, i: u32) -> Result<u32, ExecError> {
    let rk = keys::ptdh_reduce();
    let red = typed::get_present::<PtdhReduce, _>(&*s, &rk, NO_REDUCE)?;
    let day = red.day;
    typed::put(s, &rk, &PtdhReduce { next: i, ..red })?;
    Ok(day)
}

/// A grantor's check (P65 section 8, phase 2) on scan day `day`, with its
/// charge: `checkedDay`, C and T and the over test; over on the decision
/// side, the recompute's exact `decPeak` and over contests; and, still
/// over, the PtdhReduce, after which `decPeak` stays an upper bound under
/// the cut.
fn check(s: &mut dyn StateWrite, cx: &Cx<'_>, g: &B32, day: u32) -> Result<(Unit, u64), ExecError> {
    let mut h = book::holder(&*s, PRINCIPAL, g)?;
    let wallets = cap::wallets_read(&*s, g)?;
    let c = cap::cap(&*s, cx.inputs, g)?;
    // T (P69 5.7): C over the wallets P69 reads, read with SignerChange[g].
    let t = match cx.p69 {
        true => {
            let unread = signer::read(&*s, g, meta_day(&*s)?)?.unread_mask;
            match unread {
                0 => c,
                _ => signer::t(&*s, cx.inputs, &cap::bound_wallets(&*s, g)?, unread, c)?,
            }
        }
        false => c,
    };
    let mut charged = cx.work.check(wallets, 0);
    h.checked_day = day;
    let dec = u128::from(h.out_u) + u128::from(h.out_a) + u128::from(h.dec_peak);
    let recomputed = dec > t;
    if recomputed {
        let r = recompute(&*s, g, &h, t)?;
        charged = cx.work.check(wallets, h.narrow_keys);
        h.dec_peak = r.peak;
        for (kind, id, total) in &r.over {
            let k = keys::ptdh_out(g, *kind, id);
            let o = typed::get_present::<PtdhOut, _>(&*s, &k, NO_OUT)?;
            typed::put(s, &k, &PtdhOut { reduce_den: *total, reduce_day: day, ..o })?;
        }
    }
    let den = |total: u64| if u128::from(total) > c { total } else { 0 };
    let (den_rep, den_nic, den_wave_rep) = (den(h.out_rep), den(h.out_nic), den(h.out_wave_rep));
    let dec = u128::from(h.out_u) + u128::from(h.out_a) + u128::from(h.dec_peak);
    let den_dec = match dec > t {
        true => u64::try_from(dec).map_err(|_| ExecError::Invariant("a decision total past 2^64"))?,
        false => 0,
    };
    if den_rep == 0 && den_nic == 0 && den_wave_rep == 0 && den_dec == 0 {
        super::put_holder(s, PRINCIPAL, g, &h)?;
        let unit = if recomputed { Unit::Recomputed } else { Unit::Checked };
        return Ok((unit, charged));
    }
    let (num_dec, num_budget) = (num(t), num(c));
    if den_dec != 0 {
        // ceil(decPeak x numDec / denDec): numDec < denDec, both 64-bit.
        let p = u128::from(h.dec_peak) * u128::from(num_dec);
        h.dec_peak = u64::try_from(p.div_ceil(u128::from(den_dec))).map_err(|_| ExecError::Invariant("decPeak"))?;
    }
    let red = PtdhReduce {
        grantor: *g,
        day,
        next: h.grants_out,
        num_dec,
        num_budget,
        den_rep,
        den_nic,
        den_wave_rep,
        den_dec,
    };
    super::put_holder(s, PRINCIPAL, g, &h)?;
    typed::put(s, &keys::ptdh_reduce(), &red)?;
    let unit = if recomputed { Unit::Reduced } else { Unit::BudgetReduced };
    Ok((unit, charged))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod order;
