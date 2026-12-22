//! The daily vote scan (P61 1.16 "The vote scan"): votes shrink with
//! credit, as ratings do in 5.6's rating scan, which it follows in system
//! work.
//!
//! - **Start.** No scan is under way while `VoteScan.scanning` is 0. Once
//!   `Meta.tdhCycleCurrent` is above `finishedDay`, the binding step has
//!   finished that day, the waves import has completed, none is under
//!   way, and under the pTDH row the day's grant scan has finished or run
//!   `grantScanWaitMs` (P65 section 8), a scan starts: `scanDay` that day,
//!   `scanning` 1, `scanNext = voters`. It starts before the block's steps,
//!   so a new scan never starts in the block where one finishes.
//! - **A check**, while no VoteReduce exists: the budget at
//!   `VoterAt[scanNext - 1]`, `scanNext` lowered. Its decision ENDED or
//!   ARCHIVED: the budget leaves the list. Else, a due decision's as any
//!   other's (R1, 22 Nov), with c its voter's credit: in DECISION scope
//!   `spent > c`, in ENTRY scope `peak > c`, or a voter above
//!   `maxVotesPerVoter` with stale votes, starts a reduction: `VoteReduce
//!   = (voter, d, phase, activeVotes, min(c, 2^64 - 1), spent, h)`, phase 1
//!   RELEASE when `leftHeight >= walkedHeight`, else 2 CUT. A cut after a
//!   decision's result time changes no score of that count, which reads
//!   the history at or before D.
//! - **The finish**, at `scanNext` 0 once no VoteReduce exists:
//!   `finishedDay = scanDay`, the rest back to 0.
//! - **A reduction step**, while VoteReduce exists: its decision no longer
//!   PUBLISHED ends it (the cuts made stay); one that becomes due
//!   continues (R1). Phase 1 walks the
//!   voter's VoteAt list down and releases each vote on an entry not
//!   ACTIVE; at its end `walkedHeight` takes the reduction's start height,
//!   and a voter within credit ends it, else phase 2 starts with `den =
//!   spent`. Phase 2 walks the list down again: a vote on an entry no
//!   longer ACTIVE is released (DECISION scope: `den` falls by its size,
//!   so a withdrawal cuts no deeper); any other becomes `divTrunc(v x num,
//!   den)` (DECISION scope, unchanged once `den <= num`) or `sign(v) x
//!   min(abs(v), num)` (ENTRY scope), an entry change, and a vote cut to 0
//!   is removed. At its end ENTRY scope lowers `peak` to `num`. Ending
//!   deletes VoteReduce, and the budget when it holds no vote.
//! - **Work**, from the system budget after the rating scan: each unit's
//!   price is read from the records it names before it runs; the first
//!   unit of a block always runs, and after it a unit runs only if the
//!   budget has room for its price.
//! - **pTDH** (P65 section 5), from the pTDH row: a TDH credit is
//!   `max(0, T - out) + in`, unscaled by P69's factor, and a check reads it
//!   only as far as the budget's spending needs. A check that writes
//!   VoteReduce asks for the whole credit, which `num` keeps.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::credit;
use super::entry::{self, At};
use super::votes::{self, entry_at};
use super::{entry_status, status, Work, PHASE_CUT, PHASE_RELEASE, SCOPE_ENTRY};
use crate::error::ExecError;
use crate::params::Env;
use crate::typed::{self, BindingScan, Decision, Entry, Meta, Vote, VoteReduce, VoteScan, VoterAt, VoterBudget};

const NO_DECISION: &str = "a listed budget's decision is absent";
const NO_BUDGET: &str = "a listed or reduced budget is absent";

/// One unit of the scan, as the reference's vectors name them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// A check that started a reduction.
    Reduce,
    /// A check that found the budget within its credit.
    Checked,
    /// A budget of an ENDED or ARCHIVED decision, off the list.
    Left,
    /// A reduction ended.
    End,
    /// Phase 1 turned to phase 2.
    Phase,
    /// Phase 1 read a vote on an ACTIVE entry and kept it.
    Kept,
    /// A vote on an entry no longer ACTIVE, released.
    Released,
    /// Phase 2 cut a vote.
    Cut,
    /// Phase 2's share left a vote as it was.
    Unchanged,
    /// Phase 2 cut a vote to 0 and removed it.
    CutToZero,
}

impl Unit {
    /// The reference's name of the unit.
    pub fn name(self) -> &'static str {
        match self {
            Unit::Reduce => "reduce",
            Unit::Checked => "checked",
            Unit::Left => "left",
            Unit::End => "end",
            Unit::Phase => "phase",
            Unit::Kept => "kept",
            Unit::Released => "released",
            Unit::Cut => "cut",
            Unit::Unchanged => "unchanged",
            Unit::CutToZero => "cutToZero",
        }
    }
}

/// A voter's credit in a decision, and the reads it makes (for its price),
/// as the scan has reached state.
pub trait ScanCredit {
    /// `credit(voter, d)` (1.16), below 0 read as 0, for decision `d_id`
    /// whose record is `d`. `need` is the spending the check tests: from
    /// the pTDH row a credit within which `need` fits may be answered
    /// without the reads past P65 section 5's first test, so a value at or
    /// above `need` means only "within credit".
    fn credit(
        &mut self,
        s: &dyn StateView,
        voter: &B32,
        d_id: &B32,
        d: &Decision,
        need: u128,
    ) -> Result<u128, ExecError>;
    /// The records that credit reads: TDH's Principal and a wallet each, or
    /// REP's one record (source 3 is reserved from rule version 7). From the pTDH
    /// row a TDH credit's reads are priced by P65 section 5's room test, the
    /// most its check can read, so the check is charged that whatever it
    /// reads.
    fn reads(&mut self, s: &dyn StateView, voter: &B32, d: &Decision) -> Result<u64, ExecError>;
}

/// Starts a scan of `day` when none is under way, `day` is above the last
/// finished one, the binding step has finished `day` (`bound`), the
/// waves import has completed, and the pTDH row's grant scan lets it
/// (`ptdh_ready`, P65 section 8; true under the waves row alone). Returns
/// whether it started one.
pub fn start(
    s: &mut dyn StateWrite,
    day: u32,
    bound: u32,
    import_done: bool,
    ptdh_ready: bool,
) -> Result<bool, ExecError> {
    let sk = keys::vote_scan();
    let sc = typed::get::<VoteScan, _>(&*s, &sk)?;
    if sc.scanning != 0 || day <= sc.finished_day || bound < day || !import_done || !ptdh_ready {
        return Ok(false);
    }
    typed::put(s, &sk, &VoteScan { scan_day: day, scanning: 1, scan_next: sc.voters, ..sc })?;
    Ok(true)
}

/// Phase 2's new value of a vote: ENTRY scope caps its size at `num`;
/// DECISION scope takes the share `num / den`, rounded toward zero, and
/// leaves the vote as it is once `den <= num`.
pub fn cut(value: i64, red: &VoteReduce, entry_scope: bool) -> Result<i64, ExecError> {
    if entry_scope {
        let size = value.unsigned_abs().min(red.num);
        // size <= abs(value) <= 2^63, and -2^63 is the only size 2^63.
        let signed = i128::from(size);
        return i64::try_from(if value < 0 { -signed } else { signed })
            .map_err(|_| ExecError::Invariant("a cut vote past int64"));
    }
    if red.den <= red.num {
        return Ok(value);
    }
    let den = i128::from(red.den);
    let product = i128::from(value) * i128::from(red.num);
    // Rust's `/` rounds toward zero, as divTrunc does.
    i64::try_from(product / den).map_err(|_| ExecError::Invariant("a cut vote past int64"))
}

fn budget_of<V: StateView + ?Sized>(s: &V, voter: &B32, d_id: &B32) -> Result<VoterBudget, ExecError> {
    typed::get_present::<VoterBudget, _>(s, &keys::voter_budget(voter, d_id), NO_BUDGET)
}

fn decision_of<V: StateView + ?Sized>(s: &V, d_id: &B32) -> Result<Decision, ExecError> {
    typed::get_present::<Decision, _>(s, &keys::decision(d_id), NO_DECISION)
}

/// One step of the reduction under way.
fn reduction_step(s: &mut dyn StateWrite, at: &At<'_>, mut red: VoteReduce) -> Result<Unit, ExecError> {
    let rk = keys::vote_reduce();
    let (voter, d_id) = (red.voter, red.decision_id);
    let d = decision_of(&*s, &d_id)?;
    let bk = keys::voter_budget(&voter, &d_id);
    let mut b = budget_of(&*s, &voter, &d_id)?;
    if d.status != status::PUBLISHED {
        records::remove(s, &rk)?;
        votes::budget_store(s, &voter, &d_id, &mut b)?;
        return Ok(Unit::End);
    }
    let entry_scope = d.config.credit_scope == SCOPE_ENTRY;
    if red.next == 0 {
        if red.phase == PHASE_RELEASE {
            // Every entry that left before the reduction started has been
            // met; one that left during it may sit above the cursor.
            b.walked_height = red.start_height;
            let held = if entry_scope { b.peak } else { b.spent };
            if held <= red.num {
                records::remove(s, &rk)?;
                votes::budget_store(s, &voter, &d_id, &mut b)?;
                return Ok(Unit::End);
            }
            typed::put(s, &rk, &VoteReduce { phase: PHASE_CUT, den: b.spent, next: b.active_votes, ..red })?;
            typed::put(s, &bk, &b)?;
            return Ok(Unit::Phase);
        }
        if entry_scope {
            b.peak = b.peak.min(red.num);
        }
        records::remove(s, &rk)?;
        votes::budget_store(s, &voter, &d_id, &mut b)?;
        return Ok(Unit::End);
    }
    let i = red.next - 1;
    let e_id = entry_at(&*s, &voter, &d_id, i)?;
    let ek = keys::entry(&e_id);
    let mut e = typed::get_present::<Entry, _>(&*s, &ek, "a voted entry is absent")?;
    let mut unit = Unit::Kept;
    if e.status != entry_status::ACTIVE {
        let vk = keys::vote(&voter, &d_id, &e_id);
        let size = typed::get_present::<Vote, _>(&*s, &vk, "a listed vote has no Vote")?.value.unsigned_abs();
        votes::release(s, &voter, &d_id, &mut b, i)?;
        unit = Unit::Released;
        if red.phase == PHASE_CUT && !entry_scope {
            // A vote released in phase 2 leaves the share: the rest is cut
            // against what is left, so a withdrawal cuts no deeper.
            red.den = red.den.checked_sub(size).ok_or(ExecError::Invariant("a share's den below a vote"))?;
        }
    } else if red.phase == PHASE_CUT {
        let vk = keys::vote(&voter, &d_id, &e_id);
        let vote = typed::get_present::<Vote, _>(&*s, &vk, "a listed vote has no Vote")?;
        let val = vote.value;
        let new = cut(val, &red, entry_scope)?;
        unit = Unit::Unchanged;
        if new != val {
            unit = Unit::Cut;
            let total = e
                .total
                .checked_sub(i128::from(val))
                .and_then(|t| t.checked_add(i128::from(new)))
                .ok_or(ExecError::Invariant("an entry's total past int128"))?;
            entry::change(s, at, &e_id, &mut e, &d, total)?;
            typed::put(s, &ek, &e)?;
            let less = val.unsigned_abs() - new.unsigned_abs();
            b.spent = b.spent.checked_sub(less).ok_or(ExecError::Invariant("spent below a vote's size"))?;
            if new == 0 {
                votes::remove(s, &voter, &d_id, &mut b, i)?;
                unit = Unit::CutToZero;
            } else {
                typed::put(s, &vk, &Vote { value: new, ..vote })?;
            }
        }
    }
    typed::put(s, &rk, &VoteReduce { next: i, ..red })?;
    typed::put(s, &bk, &b)?;
    Ok(unit)
}

/// The price of the scan's next unit, read from the records it names
/// before it runs; 0 when nothing is left to do.
pub fn unit_price(s: &dyn StateView, work: &Work, credit: &mut dyn ScanCredit) -> Result<u64, ExecError> {
    let rk = keys::vote_reduce();
    if records::exists(s, &rk)? {
        let red = typed::get::<VoteReduce, _>(s, &rk)?;
        let d = decision_of(s, &red.decision_id)?;
        let ending = d.status != status::PUBLISHED;
        if ending || red.next == 0 {
            // An end, or the turn to phase 2: free, but an end that
            // deletes an empty budget reads VoterAt's last and the moved
            // VoterBudget.
            let b = budget_of(s, &red.voter, &red.decision_id)?;
            let held = if d.config.credit_scope == SCOPE_ENTRY { b.peak } else { b.spent };
            let ends = ending || red.phase == PHASE_CUT || held <= red.num;
            let empty = if ends && b.active_votes == 0 { work.scan_end_empty } else { 0 };
            return Ok(work.scan_step + empty);
        }
        let e_id = entry_at(s, &red.voter, &red.decision_id, red.next - 1)?;
        let e = typed::get_present::<Entry, _>(s, &keys::entry(&e_id), "a voted entry is absent")?;
        if e.status != entry_status::ACTIVE {
            return Ok(work.scan_step + work.walk_read + work.release_more);
        }
        if red.phase == PHASE_RELEASE {
            return Ok(work.scan_step + work.walk_read);
        }
        let vk = keys::vote(&red.voter, &red.decision_id, &e_id);
        let val = typed::get_present::<Vote, _>(s, &vk, "a listed vote has no Vote")?.value;
        let new = cut(val, &red, d.config.credit_scope == SCOPE_ENTRY)?;
        return Ok(work.scan_step
            + match new {
                n if n == val => work.scan_unchanged,
                0 => work.scan_cut_to_zero,
                _ => work.scan_cut,
            });
    }
    let sc = typed::get::<VoteScan, _>(s, &keys::vote_scan())?;
    if sc.scanning == 0 || sc.scan_next == 0 {
        return Ok(0);
    }
    let at = typed::get_present::<VoterAt, _>(s, &keys::voter_at(sc.scan_next - 1), "a VoterAt below scanNext")?;
    let d = decision_of(s, &at.decision_id)?;
    if d.status == status::ENDED || d.status == status::ARCHIVED {
        return Ok(work.scan_leave);
    }
    Ok(work.scan_check + work.credit_read * credit.reads(s, &at.voter, &d)?)
}

/// What a block's share of the scan did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Scanned {
    /// The RU it used from the system budget.
    pub used: u64,
    /// Its units, in order.
    pub units: Vec<Unit>,
}

/// The scan's share of one block's system budget, `budget` RU, at `at`:
/// reductions first, then checks; the first unit always runs.
/// `max_votes` is `maxVotesPerVoter`.
pub fn step(
    s: &mut dyn StateWrite,
    at: &At<'_>,
    budget: u64,
    max_votes: u32,
    work: &Work,
    credit: &mut dyn ScanCredit,
) -> Result<Scanned, ExecError> {
    let rk = keys::vote_reduce();
    let sk = keys::vote_scan();
    let mut out = Scanned::default();
    loop {
        let price = unit_price(&*s, work, credit)?;
        if out.used > 0 && out.used.saturating_add(price) > budget {
            return Ok(out);
        }
        if records::exists(&*s, &rk)? {
            let red = typed::get::<VoteReduce, _>(&*s, &rk)?;
            let unit = reduction_step(s, at, red)?;
            out.used = out.used.saturating_add(price);
            out.units.push(unit);
            continue;
        }
        let mut sc = typed::get::<VoteScan, _>(&*s, &sk)?;
        if sc.scanning == 0 {
            return Ok(out);
        }
        if sc.scan_next == 0 {
            sc = VoteScan { finished_day: sc.scan_day, scan_day: 0, scanning: 0, scan_next: 0, ..sc };
            typed::put(s, &sk, &sc)?;
            return Ok(out);
        }
        let i = sc.scan_next - 1;
        let pair = typed::get_present::<VoterAt, _>(&*s, &keys::voter_at(i), "a VoterAt below scanNext")?;
        sc.scan_next = i;
        typed::put(s, &sk, &sc)?;
        out.used = out.used.saturating_add(price);
        let (voter, d_id) = (pair.voter, pair.decision_id);
        let bk = keys::voter_budget(&voter, &d_id);
        let mut b = budget_of(&*s, &voter, &d_id)?;
        let d = decision_of(&*s, &d_id)?;
        if d.status == status::ENDED || d.status == status::ARCHIVED {
            votes::leave_list(s, &mut b)?;
            typed::put(s, &bk, &b)?;
            out.units.push(Unit::Left);
            continue;
        }
        let stale = d.left_height >= b.walked_height;
        // A voter above maxVotesPerVoter (the import can leave one) whose
        // bounded walk cannot reach its first vote is walked here.
        let walk = stale && b.active_votes > max_votes;
        let held = if d.config.credit_scope == SCOPE_ENTRY { b.peak } else { b.spent };
        // A check that writes VoteReduce stores the whole credit as `num`,
        // so a walk asks for all of it, past pTDH's first test. An over
        // budget needs no such ask: spending above the whole credit is above
        // pTDH's first answer too, so the whole credit is read anyway.
        let need = if walk { u128::MAX } else { u128::from(held) };
        let c = credit.credit(&*s, &voter, &d_id, &d, need)?;
        let over = u128::from(held) > c;
        if over || walk {
            let red = VoteReduce {
                voter,
                decision_id: d_id,
                phase: if stale { PHASE_RELEASE } else { PHASE_CUT },
                next: b.active_votes,
                num: u64::try_from(c).unwrap_or(u64::MAX),
                den: b.spent,
                start_height: at.height,
            };
            typed::put(s, &rk, &red)?;
            out.units.push(Unit::Reduce);
        } else {
            out.units.push(Unit::Checked);
        }
    }
}

/// The block's share of the vote scan, `budget` RU of its system budget
/// after the rating scan (5.1): a scan starts on `Meta`'s day once the
/// binding step has finished it and the waves import has completed, then
/// units run, each voter's credit read on the day execution reads, at the
/// rule set's prices. Its entry changes take the block's ordinal first.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<Scanned, ExecError> {
    let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
    let bound = typed::get::<BindingScan, _>(&*s, &keys::binding_scan())?.finished_day;
    let imported = crate::waves::import_completed(&*s)?;
    // P65 section 8: the day's cuts land before any grantee is checked,
    // unless the grant scan has run past grantScanWaitMs.
    let ptdh_ready = crate::ptdh::scan::votes_may_start(&*s, &env.params.rules, env.block.time_ms, day)?;
    start(s, day, bound, imported, ptdh_ready)?;
    let at = At { height: env.block.height, tau: env.block.time_ms, ordinal: env.entry_ordinal };
    let p = env.params;
    let work = Work::of(p.prices());
    let mut credit = credit::OfState { tdh: env.tdh, rows: credit::Rows::of(&p.rules) };
    step(s, &at, budget, u32::from(p.max_votes_per_voter), &work, &mut credit)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn red(num: u64, den: u64) -> VoteReduce {
        VoteReduce { voter: [1; 32], decision_id: [2; 32], phase: PHASE_CUT, next: 1, num, den, start_height: 1 }
    }

    #[test]
    fn a_share_rounds_toward_zero_and_never_raises_a_size() {
        // 1.16: divTrunc(v x num, den), a 128-bit product; v itself once den
        // is at most num.
        assert_eq!(cut(50, &red(99, 100), false), Ok(49));
        assert_eq!(cut(-50, &red(99, 100), false), Ok(-49));
        assert_eq!(cut(-1, &red(1, 3), false), Ok(0));
        assert_eq!(cut(7, &red(10, 10), false), Ok(7));
        assert_eq!(cut(i64::MAX, &red(u64::MAX - 1, u64::MAX), false), Ok(i64::MAX - 1));
        assert_eq!(cut(i64::MIN, &red(1, 2), false), Ok(i64::MIN / 2));
        // ENTRY scope: the size capped at num, the sign kept.
        assert_eq!(cut(-80, &red(30, 0), true), Ok(-30));
        assert_eq!(cut(20, &red(30, 0), true), Ok(20));
        assert_eq!(cut(i64::MIN, &red(u64::MAX, 0), true), Ok(i64::MIN));
    }

    #[test]
    fn a_blocks_scan_starts_after_the_binding_step_and_the_import() {
        // 1.16: a scan of Meta's day starts once the binding step has
        // finished it and the waves import has completed; with no budget
        // listed it finishes in the same block, and none starts again that
        // day.
        use crate::params::{Block, Params};
        use crate::tdh::HeldLists;
        use crate::typed::WavesImport;
        let mut s = chain_state::State::new();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        let p = Params::new(chain_tx::rules::Rules::row7_preview([0; 32]));
        let held = HeldLists::new();
        let ordinal = crate::EntryOrdinal::new();
        let env = Env {
            block: Block { height: 5, time_ms: 9 * 86_400_000 },
            params: &p,
            tdh: &held,
            entry_ordinal: &ordinal,
        };
        let finished = |s: &chain_state::State| typed::get::<VoteScan, _>(s, &keys::vote_scan()).unwrap().finished_day;
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 8, ..BindingScan::default() }).unwrap();
        run(&mut s, &env, 2_000_000).unwrap();
        assert_eq!(finished(&s), 0, "the binding step is on day 9 still");
        typed::put(&mut s, &keys::binding_scan(), &BindingScan { finished_day: 9, ..BindingScan::default() }).unwrap();
        let running = WavesImport { file_hash: [1; 32], count: 3, next: 2, start_ms: 0, done_height: 0 };
        typed::put(&mut s, &keys::waves_import(), &running).unwrap();
        run(&mut s, &env, 2_000_000).unwrap();
        assert_eq!(finished(&s), 0, "the waves import runs");
        typed::put(&mut s, &keys::waves_import(), &WavesImport { next: 3, done_height: 4, ..running }).unwrap();
        assert_eq!(run(&mut s, &env, 2_000_000).unwrap(), Scanned::default());
        assert_eq!(finished(&s), 9, "started and finished: no budget listed");
        let before = s.copy_full();
        run(&mut s, &env, 2_000_000).unwrap();
        assert_eq!(s, before, "no second scan of day 9");
    }

    #[test]
    fn units_carry_the_references_names() {
        let all = [
            (Unit::Reduce, "reduce"),
            (Unit::Checked, "checked"),
            (Unit::Left, "left"),
            (Unit::End, "end"),
            (Unit::Phase, "phase"),
            (Unit::Kept, "kept"),
            (Unit::Released, "released"),
            (Unit::Cut, "cut"),
            (Unit::Unchanged, "unchanged"),
            (Unit::CutToZero, "cutToZero"),
        ];
        for (u, n) in all {
            assert_eq!(u.name(), n);
        }
    }
}
