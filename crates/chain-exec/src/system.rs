//! A block's system work (CHAIN-SPEC §5.1 step 1),
//! in its order and within its budget.
//!
//! System work has its own budget: `systemWorkBps` of TXS's RU maximum,
//! 2,000,000 RU in rule version 1, beside the transactions'. Once per block,
//! after slot processing, the steps draw on it in this order:
//!
//! 1. the lapse sweep (8.1, `consensus::lapse::sweep`), at its cap of AUTH's
//!    `maxItems` + 1 steps, first so that no other step can take its room;
//! 2. while CurrencySwitch exists, the switch's deletion (3.6,
//!    `crate::switch::deletion`), within `systemChunkItems` units: no
//!    settle starts or runs meanwhile;
//! 3. the settle's chunks (7.5, `settle::step`), after the start of a day's
//!    settle, whose work is outside the budget;
//! 4. class S's raise (8.5, `consensus::faults::raise`), with section 8's
//!    context;
//! 5. the expiry queue (`items::run_queue`), at most systemChunkItems items;
//! 6. the binding step (`bindings::step::step`);
//! 7. MERGE_WORK, a merge under way (`bindings::merge::step_under`, with
//!    messaging devices or not, `merge_devices`); under a rule
//!    set that runs rule version 10's merges, the chain's queue of them
//!    (`merges::queue::step`), which reads MergeDueQueue in every block;
//! 8. the rating scan (`ratings::scan::run`), while the rule set accepts
//!    RATING_SET: rule version 1 runs none (5.6 is [L]); then, under a rule
//!    set that runs founder-run champions (rule version 17), the daily
//!    champion pass (`champions::scan`), once the rating scan has finished
//!    the current TDH day;
//! 9. under the pTDH row, the grant scan (P65 section 8,
//!    `ptdh::scan::run`), then the vote scan (P61 1.16,
//!    `decisions::scan::run`), under a rule set with waves (rule version
//!    7). A vote scan that started past `grantScanWaitMs` runs first while
//!    its day's grant scan has not finished;
//! 10. the off-roster list's best-effort walk (7.5, `OffRosterWalk`), at
//!     its share and outside 3.2's 70% rule;
//! 11. the roster scan (8.1, `consensus::roster::scan_step`);
//! 12. from rule version 5, the TDH attestations' clean-up
//!     (`attest::clean`): the dead (day, round) pairs' records, a key at a
//!     time. Before rule version 5 it doesn't run and reads nothing; from
//!     rule version 13 the Ethereum head attestations' clean-up right
//!     after it (`eth::head::clean`), a root at a time;
//!     from rule version 13 the marks' clean-up after it and after the
//!     Ethereum input's (P61 7.5, `settle::marks::clean`), a settled
//!     day's award mark at a time;
//! 13. under native membership (1.14), step 5's expiry queue, moved here;
//! 14. under the pTDH row, the grant settle (P65 section 8,
//!     `ptdh::settle::run`);
//! 15. the imports' share (1.14);
//! 16. from rule version 14, the MARKET queue (`items::run_market_queue`),
//!     last, from what every step before it left, so a stack of the
//!     market's ORDER_END items delays only those items (P61, "6529 NFT
//!     market: rule version 14").
//!
//! Each step gets what the steps before it left, and its own first unit
//! always runs, so no step stalls behind another; the budget can be passed
//! by at most one unit per step. The best-effort walk is the exception: its
//! units run only while room is left (5.1). The block's SYSTEM items
//! (TDH_DAILY_APPLY's 5,000 RU, `daily::apply`) draw on it after these.
//!
//! 7.5's day boundary is not system work: slot processing runs it first,
//! at each day's first slot, before that slot's switch step
//! (`consensus::slot::advance`, `settle::day_boundary`), in every block,
//! whatever CurrencySwitch holds. 7.5 (lines 47338 to
//! 47344): "The first block of each day, the chain's first among them,
//! sets them before its sections run"; the reference's `settle.run_block`
//! runs it first, before its slot loop and so before the switch step.
//!
//! Assumption: a day's settle starts inside `settle::step`, so here after
//! the sweep and the switch's deletion, where 5.1 (draft A lines 42135 to
//! 42179: "Then, once per block: a day's settle starts when its votes can
//! no longer come (7.5), outside the system budget; and system work runs")
//! and the reference start it before system work. The order changes no
//! state. The start and the sweep touch no common record: the start reads
//! and writes section 7's AwardDay, KeyDay, Bucket, SettleAccount,
//! SettleCursor, DaySplits and SettleRange records, and the sweep section
//! 8's CandidateAt, ValidatorAuth, RosterScan, LapseSweep and LapseBits.
//! No settle starts while CurrencySwitch exists (`settle::ready`), so none
//! starts beside the deletion, in either order. And the boundary the start
//! reads has run in slot processing before both. So the state is 5.1's,
//! and the start stays outside the budget.

use chain_state::state::StateWrite;

use crate::bindings;
use crate::consensus::Cx8;
use crate::error::ExecError;
use crate::items::{self, QueueRun};
use crate::params::Env;
use crate::ratings::scan;
use crate::settle::{self, SettleRun};

/// What a block's system work did, step by step.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SystemRun {
    /// Standing seed groups updated before settle.
    pub standing_seed: u64,
    /// The switch's deletion (3.6), while CurrencySwitch exists.
    pub deletion: Option<crate::switch::Deleted>,
    /// The settle's start, outside the budget, and its chunks.
    pub settle: SettleRun,
    /// Class S's raise (8.5): its work and its units.
    pub raise_work: u64,
    pub raise: Vec<crate::consensus::faults::RaiseUnit>,
    pub queue: QueueRun,
    pub bindings: u64,
    pub merge: u64,
    pub scan: u64,
    /// Founder-run champions' daily champion pass (rule version 17), after
    /// the rating scan. Includes freeze notices after the other queues
    /// when the rules enable them.
    pub champions: u64,
    /// The grant scan (P65 section 8), after the rating scan.
    pub grants: u64,
    /// The vote scan (P61 1.16), after the grant scan, or before it past
    /// `grantScanWaitMs`.
    pub votes: u64,
    /// The lapse sweep (8.1), first.
    pub sweep: crate::consensus::lapse::Swept,
    /// The off-roster list's best-effort walk (7.5), after the rating scan.
    pub off_roster: u64,
    /// The roster scan (8.1).
    pub roster: crate::consensus::roster::Scanned,
    /// Rule version 5's attestation clean-up.
    pub tdh_clean: crate::attest::Cleaned,
    /// Rule version 13's head attestations' clean-up, after it.
    pub eth_clean: crate::eth::head::Cleaned,
    /// Rule version 13's marks' clean-up (7.5), after it.
    pub marks: crate::settle::marks::Cleaned,
    /// The grant settle (P65 section 8), after the queue.
    pub grant_settle: u64,
    /// The imports' share (1.14, `crate::import::step`).
    pub import: crate::import::ImportRun,
    /// From rule version 14, the MARKET queue, last.
    pub market: QueueRun,
    pub deadlines: QueueRun,
    pub reclaim: QueueRun,
    pub payment_migration: crate::handlers::ai_payments::legacy::Report,
    /// Rule version 12's fence cursor's chunk (`entries::fence_step`):
    /// the records it read and wrote, the cursor's and RosterScan's
    /// included. A one-time
    /// migration outside the system budget, first, never in a block whose
    /// slot processing runs a roster fix nor in the epoch before a fix's
    /// (`slot::bars_fence_chunk`).
    pub fences: (u64, u64),
}

impl SystemRun {
    /// The RU the steps used together from the system budget: the
    /// settle's start is outside it.
    pub fn used(&self) -> u64 {
        let steps = [
            self.sweep.work,
            self.deletion.as_ref().map_or(0, |d| d.work),
            self.standing_seed,
            self.settle.chunks.work,
            self.raise_work,
            self.queue.work,
            self.bindings,
            self.merge,
            self.scan,
            self.champions,
            self.grants,
            self.votes,
            self.off_roster,
            self.roster.work,
            self.tdh_clean.work,
            self.eth_clean.work,
            self.marks.work,
            self.grant_settle,
            self.import.work,
            self.market.work,
            self.payment_migration.work,
            self.deadlines.work,
            self.reclaim.work,
        ];
        steps.into_iter().fold(0u64, u64::saturating_add)
    }
}

/// 7.5's best-effort walk of the off-roster list, which the settle driver
/// fills (move 4). It runs after the rating scan and before the roster
/// scan, outside 3.2's 70% rule. `budget` is the block's whole system
/// budget, from which the walk takes its share (`offRosterWorkBps`), and
/// `left` is what the steps before it left. Its units run only while both
/// have room, so with none it does nothing: 5.1's one step with no first
/// unit regardless. Returns its work, counted in `SystemRun::off_roster`.
pub trait OffRosterWalk {
    fn walk(
        &mut self,
        s: &mut dyn StateWrite,
        env: &Env<'_>,
        cx: &Cx8<'_>,
        budget: u64,
        left: u64,
    ) -> Result<u64, ExecError>;
}

/// No best-effort walk: the walk's place in the order until the settle
/// driver's walk fills it.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoWalk;

impl OffRosterWalk for NoWalk {
    fn walk(&mut self, _: &mut dyn StateWrite, _: &Env<'_>, _: &Cx8<'_>, _: u64, _: u64) -> Result<u64, ExecError> {
        Ok(0)
    }
}

/// Runs the block's system work at `env.block.time_ms`, after slot
/// processing at `cx.slot`. `env.params` must be the rule set in force at
/// that slot, or the block stops.
pub fn run(s: &mut dyn StateWrite, env: &Env<'_>, cx: &Cx8<'_>) -> Result<SystemRun, ExecError> {
    run_with_budget(s, env, cx, env.params.system_work_ru())
}

/// `run` with a system budget of `budget` RU in place of the rule set's
/// `systemWorkBps` share (5.1). 5.9's `scanBudget` runs one state at two
/// budgets; a block runs `run`.
pub fn run_with_budget(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    budget: u64,
) -> Result<SystemRun, ExecError> {
    run_with(s, env, cx, budget, &mut crate::off_roster::Walk::new())
}

/// The block's system work under `budget`, `walk` the best-effort walk
/// of the off-roster list: each step takes what the steps before it left,
/// in 5.1's order (above), the roster scan last.
pub fn run_with(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    budget: u64,
    walk: &mut dyn OffRosterWalk,
) -> Result<SystemRun, ExecError> {
    run_with_imports(s, env, cx, budget, walk, &crate::import::Imports::default())
}

/// `run` with the start check's import plans `imports` (1.14,
/// `VerifiedGenesis::imports`), which the import's share reads: a node's
/// blocks run this.
pub fn run_imported(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    imports: &crate::import::Imports,
) -> Result<SystemRun, ExecError> {
    let budget = env.params.system_work_ru();
    run_with_imports(s, env, cx, budget, &mut crate::off_roster::Walk::new(), imports)
}

/// `run_with` with the import plans `imports`: the import's share runs
/// last, with what the steps before it left, where the rule set holds
/// importRecordsPerBlock (1.14); elsewhere it reads nothing.
pub fn run_with_imports(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    budget: u64,
    walk: &mut dyn OffRosterWalk,
    imports: &crate::import::Imports,
) -> Result<SystemRun, ExecError> {
    let p = env.params;
    crate::consensus::in_force(cx, p)?;
    // 8.1's lapse sweep, first and at its cap, so its rate holds whatever
    // the settle, the raise or a switch's deletion takes.
    // Rule version 12's fence cursor: one chunk a block, outside
    // the budget, in no block whose slot processing runs a roster fix nor
    // in the epoch before a fix's (`slot::bars_fence_chunk`), its writes
    // within 3.2's commit rule (`FENCE_CHUNK_WRITES`).
    let fences = match p.rules.validator_seat() && !crate::consensus::slot::bars_fence_chunk(cx)? {
        true => crate::consensus::entries::fence_step(
            s,
            crate::consensus::entries::FENCE_CHUNK_ENTRIES,
            crate::consensus::entries::FENCE_CHUNK_WRITES,
        )?,
        false => (0, 0),
    };
    let sweep = crate::consensus::lapse::sweep(s, cx, budget)?;
    let mut used = sweep.work;
    let (deletion, settle, standing_seed) = deletion_seed_settle(s, env, cx, budget.saturating_sub(used))?;
    used = used
        .saturating_add(standing_seed)
        .saturating_add(deletion.as_ref().map_or(0, |d| d.work))
        .saturating_add(settle.chunks.work);
    let (raise_work, raise) = crate::consensus::faults::raise(s, cx, budget.saturating_sub(used))?;
    used = used.saturating_add(raise_work);
    // 1.14 (N12): under native membership the queue runs after the roster
    // scan, so a flood of tidying items delays only cleanup.
    let native = p.native_membership();
    let queue = match native {
        false => items::run_queue(s, env, p.system_chunk_items.into(), budget.saturating_sub(used))?,
        true => items::QueueRun::default(),
    };
    used = used.saturating_add(queue.work);
    let (height, now) = (env.block.height, env.block.time_ms);
    let mut notes = Vec::new();
    let bindings = bindings::step::step(
        s,
        env.tdh,
        p,
        budget.saturating_sub(used),
        env.block,
        &mut notes,
        bindings::Detail::Spec,
    )?;
    used = used.saturating_add(bindings);
    let left = budget.saturating_sub(used);
    let merge = match crate::merges::queue::runs(&p.rules) {
        true => crate::merges::queue::step(
            s,
            &p.rules,
            left,
            budget / 2,
            now,
            height,
            p.handle_cooldown_ms,
            &mut notes,
            &p.currency_asset,
        )?,
        false => merge_l(s, p, left, budget / 2, now, height, &mut notes)?,
    };
    used = used.saturating_add(merge);
    crate::halt_clock::decide(s, env, cx)?;
    let deadlines = crate::halt_clock::deadlines(s, env, budget.saturating_sub(used))?;
    used = used.saturating_add(deadlines.work);
    // 5.6 is [L]: rule version 1 has no rating and runs no rating scan
    // (5.1). Assumption: the scan runs while the rule set accepts
    // RATING_SET, as rule set L does.
    let scan = match p.ops.iter().any(|(c, _)| *c == chain_tx::ops::code::RATING_SET) {
        true => {
            let prices = crate::prices::Prices::of(&p.rules).scan();
            scan::run_priced(s, env.tdh, &p.rules, budget.saturating_sub(used), &prices)?
        }
        false => 0,
    };
    used = used.saturating_add(scan);
    // Founder-run champions (rule version 17): the daily champion pass,
    // once the rating scan has finished the current TDH day, a champion a
    // unit (`champions::scan`). A rule set without them reads nothing.
    let champions = match p.rules.champions() {
        true => crate::champions::scan(s, env.tdh, budget.saturating_sub(used), env.block.time_ms)?,
        false => 0,
    };
    used = used.saturating_add(champions);
    // P65 section 8: the grant scan, then the vote scan (P61 1.16), before
    // the best-effort walk. A vote scan the bound let start ahead of the
    // grant scan takes its units first, so it keeps its speed without pTDH.
    let (grants, votes) = match crate::ptdh::scan::votes_first(&*s, &p.rules)? {
        true => {
            let votes = vote_scan(s, env, budget.saturating_sub(used))?;
            (grant_scan(s, env, budget.saturating_sub(used.saturating_add(votes)))?, votes)
        }
        false => {
            let grants = grant_scan(s, env, budget.saturating_sub(used))?;
            (grants, vote_scan(s, env, budget.saturating_sub(used.saturating_add(grants)))?)
        }
    };
    used = used.saturating_add(grants).saturating_add(votes);
    // 7.5's best-effort walk, at its share of `budget` and within what is
    // left; its units run only while room is left, and while CurrencySwitch
    // exists it takes no account (3.6).
    let off_roster = walk.walk(s, env, cx, budget, budget.saturating_sub(used))?;
    used = used.saturating_add(off_roster);
    let prices = crate::prices::Prices::of(&p.rules);
    let roster = crate::consensus::roster::scan_step(s, env.tdh, &prices, budget.saturating_sub(used))?;
    used = used.saturating_add(roster.work);
    // Rule version 5's clean-up, last: its first unit always runs, so the
    // dead pairs go at least a key a block whatever the steps before took.
    let tdh_clean = match crate::attest::AgreeRules::of(&p.rules).attests {
        true => {
            let day = crate::attest::round_of(env.block.time_ms);
            crate::attest::clean(s, &p.rules, day, budget.saturating_sub(used), p.system_chunk_items)?
        }
        false => crate::attest::Cleaned::default(),
    };
    used = used.saturating_add(tdh_clean.work);
    // Rule version 13's clean-up of head attestations, right after 8.10's
    // (5.1): its first unit always runs.
    let eth_clean = match p.rules.eth_input() {
        true => {
            let left = budget.saturating_sub(used);
            crate::eth::head::clean(s, &p.rules, env.block.time_ms, left, crate::eth::head::CLEAN_UNITS_MAX)?
        }
        false => crate::eth::head::Cleaned::default(),
    };
    used = used.saturating_add(eth_clean.work);
    // Rule version 13's marks' clean-up (P61 7.5,
    // 5.1): after 8.10's clean-up and the Ethereum input's, on what they
    // left; its first unit always runs, and later ones within
    // systemChunkItems. Without the flag it reads nothing.
    let marks = match crate::settle::marks::runs(&p.rules) {
        true => crate::settle::marks::clean(s, &p.rules, budget.saturating_sub(used), p.system_chunk_items)?,
        false => crate::settle::marks::Cleaned::default(),
    };
    used = used.saturating_add(marks.work);
    // 1.14 (N12): under native membership the queue runs here, after the
    // roster scan and rule version 5's clean-up, and before the import.
    let queue = match native {
        true => {
            let late = items::run_queue(s, env, p.system_chunk_items.into(), budget.saturating_sub(used))?;
            used = used.saturating_add(late.work);
            late
        }
        false => queue,
    };
    // P65 section 8: the grant settle after the roster scan and the queue,
    // so a backlog of settles never delays the roster's weights.
    let grant_settle = match p.ptdh() {
        true => crate::ptdh::settle::run(s, env, budget.saturating_sub(used))?.used,
        false => 0,
    };
    used = used.saturating_add(grant_settle);
    // 1.14: the imports' share, from what the steps before left.
    let import = match p.holds_key(chain_tx::params::IMPORT_RECORDS_PER_BLOCK) {
        true => {
            crate::import::step(s, imports, &p.rules, budget.saturating_sub(used), env.block.height, env.block.time_ms)?
        }
        false => crate::import::ImportRun::default(),
    };
    used = used.saturating_add(import.work);
    // Rule version 14: the MARKET queue last, from what every other step
    // left, so its items delay only each other.
    let market = items::run_market_queue(s, env, p.system_chunk_items.into(), budget.saturating_sub(used))?;
    let payment_migration =
        crate::handlers::ai_payments::legacy::run(s, env, budget.saturating_sub(used.saturating_add(market.work)))?;
    let reclaim = crate::halt_clock::reclaim(
        s,
        env,
        budget.saturating_sub(used).saturating_sub(market.work).saturating_sub(payment_migration.work),
    )?;
    // A separate item limit and first-item guarantee. Keep each earlier
    // queue's work allowance and the existing accounting of Champion work.
    let champions = {
        let room = budget
            .saturating_sub(used)
            .saturating_sub(market.work)
            .saturating_sub(payment_migration.work)
            .saturating_sub(reclaim.work);
        let notices = crate::handlers::champion_governance::notices::run(s, env, room)?;
        champions.saturating_add(notices.work)
    };
    Ok(SystemRun {
        deadlines,
        reclaim,
        payment_migration,
        standing_seed,
        deletion,
        settle,
        raise_work,
        raise,
        queue,
        bindings,
        merge,
        scan,
        champions,
        grants,
        votes,
        sweep,
        off_roster,
        roster,
        tdh_clean,
        eth_clean,
        marks,
        grant_settle,
        import,
        market,
        fences,
    })
}

/// P65 section 8's grant scan, under the pTDH row.
fn grant_scan(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<u64, ExecError> {
    match env.params.ptdh() {
        true => Ok(crate::ptdh::scan::run(s, env, budget)?.used),
        false => Ok(0),
    }
}

/// P61 1.16's vote scan, under a rule set with waves (rule version 7).
fn vote_scan(s: &mut dyn StateWrite, env: &Env<'_>, budget: u64) -> Result<u64, ExecError> {
    match env.params.waves() {
        true => Ok(crate::decisions::scan::run(s, env, budget)?.used),
        false => Ok(0),
    }
}

/// System work's switch and settle steps (5.1, 3.6) within `budget`, after
/// the lapse sweep: while CurrencySwitch exists the switch's deletion, and
/// no settle; else the settle (`settle::step`), its start once a day is
/// ready and its chunks. A day's settle starts before system work, so in
/// the block whose deletion finishes it still sees CurrencySwitch and does
/// not start (7.5). While the deletion runs no settle is under way: the
/// switch step stopped the one there was (`chain_econ::switch::settle_stop`),
/// and one found is a broken invariant. `run_with` runs it after the
/// sweep; section 7's log harness, whose other system work is stand-ins,
/// calls it so.
pub fn deletion_then_settle(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    budget: u64,
) -> Result<(Option<crate::switch::Deleted>, SettleRun), ExecError> {
    let (deletion, settle, _) = deletion_seed_settle(s, env, cx, budget)?;
    Ok((deletion, settle))
}

fn deletion_seed_settle(
    s: &mut dyn StateWrite,
    env: &Env<'_>,
    cx: &Cx8<'_>,
    budget: u64,
) -> Result<(Option<crate::switch::Deleted>, SettleRun, u64), ExecError> {
    let p = env.params;
    let switching = crate::switch::under_way(&*s)?;
    let deletion = match switching {
        // Under vestRule 2 in the rule set in force each bucket's unit reads
        // and deletes its VestEntries too (D181), and a rule set that runs
        // pools walks phase 6 too (rule version 19, "Pools").
        true => crate::switch::deletion_in(s, budget, p)?,
        false => None,
    };
    let standing_seed =
        if p.rules.runs(0x0b10, 1) && (p.rules.private_full_19() || chain_tx::standing::enabled(&p.rules)) {
            crate::handlers::standing::seed_apply(s, env)?
        } else {
            0
        };
    let used = deletion.as_ref().map_or(0, |d| d.work).saturating_add(standing_seed);
    let settle = match switching {
        true if crate::awards::settle_cursor(&*s)?.under_way() => {
            return Err(ExecError::Invariant("a settle under way beside the switch's deletion"))
        }
        true => SettleRun::default(),
        false => settle::step(s, env.block, p, cx, budget.saturating_sub(used))?,
    };
    Ok((deletion, settle, standing_seed))
}

/// What MERGE_WORK's step 3 reads of the rule set (P61 "Messaging devices
/// and records", rule version 18, proposed; `merge::unit_in`): its present
/// read price when the rule set has devices, so a merge's grant
/// revocation also ends the key's device record at one read more; `None`
/// without devices.
fn merge_devices(p: &crate::params::Params) -> Option<u64> {
    p.rules.devices().then(|| p.rules.prices().read())
}

/// MERGE_WORK in rule set L's form (`bindings::merge::step_under`): at
/// most `share` RU of the `left` the block has, under the rule set's
/// validator seat and messaging devices (`merge_devices`). Returns the RU
/// used.
fn merge_l(
    s: &mut dyn StateWrite,
    p: &crate::params::Params,
    left: u64,
    share: u64,
    now: u64,
    height: u64,
    notes: &mut Vec<bindings::Note>,
) -> Result<u64, ExecError> {
    bindings::merge::step_under(
        s,
        left,
        share,
        crate::prices::Prices::of(&p.rules).binding().min_room(),
        now,
        height,
        p.handle_cooldown_ms,
        notes,
        &p.currency_asset,
        p.rules.validator_seat(),
        merge_devices(p),
    )
}

#[cfg(test)]
pub(crate) use tests::count_work_probe;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bindings::cost;
    use crate::bindings::merge::work as merge_work;
    use crate::numbers;
    use crate::params::{Block, Params};
    use crate::prices::{BindingPrices, Prices};
    use crate::ratings::cap::CAP_WALLET_WORK;
    use crate::ratings::lists::{self, RatingKey, REP};
    use crate::ratings::scan::{RATER_CHECK_WORK, RATING_REDUCED_WORK};
    use crate::tdh::{HeldLists, Lists, TdhLeaf};
    use crate::typed::{self, BindingScan, MergeWork, Meta, Principal, Rating, RatingScan};
    use chain_state::queue;
    use chain_state::{keys, records, State};
    use chain_tx::hash::{B32, ZERO32};

    const P: B32 = [0xa1; 32];
    const DAY: u64 = 86_400_000;

    /// P with wallets 1, 2 and 3, each senior. Day 8, the activation day,
    /// keeps 1 and 2 together and puts 3 alone, with no pair joining 3 to
    /// either, and lists 3 as changed: (a) holds, and 3 leaves P. P holds
    /// 100 TDH in {1, 2} and has rated 500 REP; and a GRANT_END waits in the
    /// queue for a grant that no longer exists.
    fn world() -> (State, HeldLists) {
        let mut s = State::new();
        numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &P, 1).unwrap();
        let pr = Principal { kind: 1, status: 1, anchor: [1; 20], ..Principal::default() };
        typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
        for x in [[1u8; 20], [2; 20], [3; 20]] {
            crate::bindings::bind(&mut s, &P, &x, 1, [0xc1; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
        }
        lists::set(&mut s, &rated(), 500, 1, &ZERO32).unwrap();
        queue::add(&mut s, queue::EXPIRY, 0, crate::items::grant_end(&[9; 32], 0)).unwrap();
        let mut held = HeldLists::new();
        let leaf = |w: u8, cid: u8, identity_tdh: u64, wallet_tdh: u64, wallet_count: u8| TdhLeaf {
            wallet: [w; 20],
            cid: [cid; 32],
            identity_tdh,
            wallet_tdh,
            wallet_count,
        };
        let leaves = vec![leaf(1, 0xc1, 100, 60, 2), leaf(2, 0xc1, 100, 40, 2), leaf(3, 0xc3, 50, 50, 1)];
        let lists = Lists { leaves, changes: vec![[3; 20]], pairs: vec![([1; 20], [2; 20])], actors: vec![] };
        let d = held.insert_lists(8, lists).unwrap();
        typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        (s, held)
    }

    fn params() -> Params {
        Params { activation_day: 8, ..Params::with_later_ops() }
    }

    fn env<'a>(params: &'a Params, held: &'a HeldLists) -> Env<'a> {
        static ORDINAL: crate::EntryOrdinal = crate::EntryOrdinal::new();
        Env { block: Block { height: 9, time_ms: 9 * DAY }, params, tdh: held, entry_ordinal: &ORDINAL }
    }

    /// The binding step's prices of rule set L, `params()`'s.
    fn l() -> BindingPrices {
        Prices::table(chain_tx::rules::RuleSetKind::L).binding()
    }

    /// The rule's work for P at prices `b`: the principal, its three
    /// wallets, two pair proofs for (a), and wallet 3's unbinding with its
    /// incident move.
    const fn rule(b: BindingPrices) -> u64 {
        b.principal() + 3 * b.wallet() + 2 * cost::PROOF + cost::UNBINDING
    }
    /// `rule` at rule set L's prices.
    fn rule_l() -> u64 {
        rule(l())
    }

    // Run the ordinary mixed-work fixture. Its result measures that block
    // only and cannot certify a later block's available capacity.
    pub(crate) fn count_work_probe() -> SystemRun {
        let (mut s, held) = world();
        let p = params();
        run_at(&mut s, &env(&p, &held)).unwrap()
    }

    #[test]
    fn the_steps_run_in_order_within_one_budget() {
        let (mut s, held) = world();
        let p = params();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        // The queue's item; then the binding pass: wallet 3 in phase 1 and
        // again in phase 2 with P's rule (3 leaves P), and its end; then the
        // scan: P's check reads its two wallets left, and its 500 over its
        // cap of 100 is reduced.
        assert_eq!(r.queue.ran.len(), 1);
        assert_eq!(r.queue.work, 20_000);
        assert_eq!(r.bindings, 2 * l().changed() + rule_l());
        assert_eq!(r.merge, 0);
        assert_eq!(r.scan, RATER_CHECK_WORK + 2 * CAP_WALLET_WORK + RATING_REDUCED_WORK);
        assert_eq!(r.used(), 20_000 + 15_500 + 27_000);
        assert!(!records::exists(&s, &keys::address_binding(&[3; 20])).unwrap());
        let b = typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap();
        assert_eq!(b, BindingScan { finished_day: 8, ..BindingScan::default() });
        // 8.1's roster scan follows the rating scan: with the binding step
        // through day 8, it scans day 8's list, here empty, at once.
        let rs = typed::get::<crate::typed::RosterScan, _>(&s, &keys::roster_scan()).unwrap();
        assert_eq!((rs.finished_day, rs.scan_day, r.roster.work), (8, 0, 0));
        let sc = typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap();
        assert_eq!(sc.finished_day, 8);
        // The scan read P's cap after the binding step: {1, 2}'s 100 alone.
        // Before it, wallet 3's 50 would count too, and the rating would
        // come down to 150.
        assert_eq!(typed::get::<Rating, _>(&s, &rated().rating()).unwrap().value, 100);
        assert_eq!(p.system_work_ru() - r.used(), 500_000 - 62_500);
    }

    #[test]
    fn rule_version_1_runs_no_rating_scan() {
        // 5.1, 5.6 [L]: the same world under rule version 1 runs the queue,
        // the binding step and the roster scan, and no rating scan: no
        // RatingScan is written, and P's rating keeps its 500.
        let (mut s, held) = world();
        let p = Params { activation_day: 8, ..Params::v1() };
        let before = typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        // At rule version 1's prices (5.4).
        let v1 = Prices::table(chain_tx::rules::RuleSetKind::V1).binding();
        assert_eq!((r.bindings, r.scan), (2 * v1.changed() + rule(v1), 0));
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap(), before);
        assert_eq!(typed::get::<Rating, _>(&s, &rated().rating()).unwrap().value, 500);
        let rs = typed::get::<crate::typed::RosterScan, _>(&s, &keys::roster_scan()).unwrap();
        assert_eq!(rs.finished_day, 8, "the roster scan still follows the binding step");
    }

    /// P's rating of 500 REP.
    fn rated() -> RatingKey {
        RatingKey { rater: P, matter: REP, target_kind: 1, target: [7; 32], category: [0xca; 32] }
    }

    /// Q, merging into P.
    const Q: B32 = [0xa2; 32];

    #[test]
    fn merge_work_runs_before_the_rating_scan() {
        // 5.1: MERGE_WORK runs after the binding step and before the
        // rating scan. The scan passes over a rater MergeWork names (5.7),
        // so the order shows in P's rating: here the merge adds Q's 300 to
        // P's 500 and closes, and only then does the scan check P, 800
        // against its cap of 100. Run the other way, the scan would pass
        // over P and finish the day, and the 800 would stand.
        let (mut s, held) = world();
        let q = Principal { kind: 1, status: Principal::MERGING, merged_into: P, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&Q), &q).unwrap();
        let theirs = RatingKey { rater: Q, ..rated() };
        lists::set(&mut s, &theirs, 300, 1, &ZERO32).unwrap();
        let mw = MergeWork { from: Q, into: P, day: 8, stage: 4, matter: REP, next: 0 };
        typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
        let p = params();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        // Q's rating added to P's; P's own read; the aliases; the handle;
        // the close.
        let w = merge_work::RATING + merge_work::RATING_READ + merge_work::ALIASES + merge_work::HANDLE;
        assert_eq!(r.merge, w + merge_work::CLOSE);
        assert!(!records::exists(&s, &keys::merge_work()).unwrap(), "the merge closed");
        assert!(!records::exists(&s, &theirs.rating()).unwrap(), "Q's rating moved");
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().finished_day, 8);
        assert_eq!(typed::get::<Rating, _>(&s, &rated().rating()).unwrap().value, 100);
    }

    /// Messaging devices in the system step's MERGE_WORK (`merge_l`, which
    /// passes `merge_devices` to `merge::step_under`; the draft rules lines
    /// 26322-26329): under the pTDH row with devices
    /// opened, MERGE_WORK's step 3 revokes Q's grant and deletes its key's
    /// MlsDevice record, the unit 3,000 + 15,700 + 3,700 = 22,400; without
    /// devices the record stays and the unit is 18,700. A share of 1 RU runs
    /// the block's first unit alone.
    #[test]
    fn merge_work_ends_qs_device_records_under_devices() {
        use crate::typed::{Capability, MlsDevice, SessionKey};
        let (mut s, _) = world();
        let (key, grant) = ([0x5a; 32], [0x6a; 32]);
        let q = Principal {
            kind: 1,
            status: Principal::MERGING,
            merged_into: P,
            grants: 1,
            session_keys: 1,
            ..Principal::default()
        };
        typed::put(&mut s, &keys::principal(&Q), &q).unwrap();
        let g = Capability {
            version: 1,
            grantor: Q,
            grantee_kind: chain_tx::ops::GRANTEE_KEY,
            grantee: key,
            expires_at: u64::MAX,
            status: Capability::ACTIVE,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&grant), &g).unwrap();
        numbers::assign(&mut s, numbers::kind::GRANT, &Q, &grant, 1).unwrap();
        let k = SessionKey { key_type: 2, grant_id: grant, status: SessionKey::ACTIVE, ..SessionKey::default() };
        typed::put(&mut s, &keys::session_key(&Q, &key), &k).unwrap();
        let device = MlsDevice { version: 1, status: 1, ..MlsDevice::default() };
        typed::put(&mut s, &keys::mls_device(&Q, &key), &device).unwrap();
        let mw = MergeWork { from: Q, into: P, day: 8, stage: 3, matter: 0, next: 1 };
        typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
        let ptdh = chain_tx::rules::Rules::ptdh_preview([0; 32]);
        let with = Params::new(chain_tx::mls_devices::opened(ptdh.clone()));
        let without = Params::new(ptdh);
        assert_eq!((merge_devices(&with), merge_devices(&without)), (Some(3_700), None));
        let run = |p: &Params| {
            let mut s = s.fork();
            let mut notes = Vec::new();
            let used = merge_l(&mut s, p, p.system_work_ru(), 1, 9 * DAY, 9, &mut notes).unwrap();
            let key_status = typed::get::<SessionKey, _>(&s, &keys::session_key(&Q, &key)).unwrap().status;
            let grant_status = typed::get::<Capability, _>(&s, &keys::capability(&grant)).unwrap().status;
            (used, records::exists(&s, &keys::mls_device(&Q, &key)).unwrap(), key_status, grant_status)
        };
        assert_eq!(run(&with), (22_400, false, SessionKey::REVOKED, Capability::REVOKED));
        assert_eq!(run(&without), (18_700, true, SessionKey::REVOKED, Capability::REVOKED));
        assert_eq!(merge_work::GRANT_READ + merge_work::GRANT_REVOKE, 18_700);
    }

    #[test]
    fn the_binding_step_runs_before_merge_work() {
        // 5.1 and 5.7: MERGE_WORK runs after the binding step, in the same
        // block. Q's one wallet, 3, joins P's cluster on day 8: the binding
        // step's rule for Q takes {1, 2, 3}, its merge check starts Q's
        // merge into P, the older, and MERGE_WORK takes it on in the same
        // block. Run the other way, MERGE_WORK would find no MergeWork and
        // do nothing until the next block.
        let mut s = State::new();
        for (id, anchor, ws) in [(P, 1u8, &[1u8, 2][..]), (Q, 3, &[3][..])] {
            numbers::assign(&mut s, numbers::kind::PRINCIPAL, &ZERO32, &id, 1).unwrap();
            let pr = Principal { kind: 1, status: 1, anchor: [anchor; 20], ..Principal::default() };
            typed::put(&mut s, &keys::principal(&id), &pr).unwrap();
            for x in ws {
                crate::bindings::bind(&mut s, &id, &[*x; 20], 1, [0xc1; 32], 0, 1, &chain_tx::ids::asset_fake6529())
                    .unwrap();
            }
        }
        let mut held = HeldLists::new();
        let leaves = (1..=3u8)
            .map(|w| TdhLeaf { wallet: [w; 20], cid: [0xc1; 32], identity_tdh: 90, wallet_tdh: 30, wallet_count: 3 })
            .collect();
        let pairs = vec![([1; 20], [2; 20]), ([1; 20], [3; 20]), ([2; 20], [3; 20])];
        let d = held.insert_lists(8, Lists { leaves, changes: vec![[3; 20]], pairs, actors: vec![] }).unwrap();
        typed::put(&mut s, &keys::tdh_day(8), &d.tdh_day()).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 8 }).unwrap();
        let p = params();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert!(r.bindings > 0, "the binding step ran");
        assert!(r.merge > 0, "MERGE_WORK went on with the merge it started, in the same block");
        let q = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
        assert_eq!(q.merged_into, P);
        assert_eq!(crate::bindings::binding_of(&s, &[3; 20]).unwrap().map(|b| b.principal_id), Some(P));
    }

    #[test]
    fn a_queue_that_takes_the_budget_leaves_the_later_steps_their_first_unit() {
        // After the GRANT_END (20,000), 106 cooldown ends for handles that
        // are gone, 5,000 each: 107 items in all.
        let (mut s, held) = world();
        for i in 0..106u8 {
            queue::add(&mut s, queue::EXPIRY, 0, crate::items::cooldown_end(&format!("gone_{i}"), 0)).unwrap();
        }
        let p = params();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        // The queue stops at the budget, 500,000: 97 items, 10 wait.
        assert_eq!((r.queue.ran.len(), r.queue.work), (97, 500_000));
        assert_eq!(queue::head(&s, queue::EXPIRY).unwrap().pending, 10);
        // The binding step starts its pass and runs its first unit, which
        // marks P; the pass waits.
        assert_eq!(r.bindings, l().changed());
        let pr = typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap();
        assert_eq!(pr.reconcile_day, 8);
        assert_eq!(typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap().scan_day, 8);
        // The scan waits for the binding step to finish day 8 (CHAIN-SPEC
        // 5.6), so it doesn't start.
        assert_eq!(r.scan, 0);
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().scan_matter, 0);
        assert_eq!(r.used(), 500_000 + 2_000);
        // The next block: the queue's 10, phase 2 with P's rule and the
        // pass's end, then the scan: P's check against the cap the binding
        // step left, 100, and the reduction.
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert_eq!((r.queue.ran.len(), r.bindings), (10, l().changed() + rule_l()));
        assert_eq!(r.scan, RATER_CHECK_WORK + 2 * CAP_WALLET_WORK + RATING_REDUCED_WORK);
        assert_eq!(typed::get::<Rating, _>(&s, &rated().rating()).unwrap().value, 100);
        assert_eq!(typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap().finished_day, 8);
    }

    /// 1.14 (N8, N12): under native membership the binding step's pass for
    /// day 8 starts and ends with no unit, so wallet 3 stays bound and P is
    /// never marked; and the queue runs after the roster scan, so a queue
    /// that takes the budget leaves the rating scan its day: it starts in
    /// the same block, where under rule set L it waits
    /// (`a_queue_that_takes_the_budget_leaves_the_later_steps_their_first_unit`).
    #[test]
    fn under_native_membership_the_queue_runs_after_the_roster_scan() {
        let (mut s, held) = world();
        for i in 0..400u16 {
            queue::add(&mut s, queue::EXPIRY, 0, crate::items::cooldown_end(&format!("gone_{i}"), 0)).unwrap();
        }
        let rules = chain_tx::rules::Rules::with_later_ops([0; 32]).into_row6_preview();
        let p = Params { activation_day: 8, ..Params::new(rules) };
        let e = env(&p, &held);
        let sched = p.lone_schedule().map_rule_sets(|_| p.rules.clone());
        let slot = sched.slot_at_ms(e.block.time_ms).unwrap();
        let r = run(&mut s, &e, &Cx8::bare(&sched, slot)).unwrap();
        assert_eq!(r.bindings, 0, "a pass with no unit");
        assert_eq!(typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap().finished_day, 8);
        assert!(records::exists(&s, &keys::address_binding(&[3; 20])).unwrap(), "no rule ran");
        assert_eq!(typed::get::<Principal, _>(&s, &keys::principal(&P)).unwrap().reconcile_day, 0);
        assert!(r.scan > 0, "the rating scan ran before the queue");
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().finished_day, 8);
        assert!(
            !r.queue.ran.is_empty() && queue::head(&s, queue::EXPIRY).unwrap().pending > 0,
            "the queue took the rest"
        );
        assert!(r.used() <= p.system_work_ru() + r.queue.work, "within the budget but the queue's last item");
    }

    /// Rule version 14: the MARKET queue runs last, from what every other
    /// step left. A stack of its items far past the budget leaves every
    /// other step's work and every other record as they are without it,
    /// and only its own head moves.
    #[test]
    fn a_full_market_queue_leaves_every_other_step_as_it_was() {
        let (base, held) = world();
        let p = Params { activation_day: 8, ..Params::new(chain_tx::rules::Rules::market_preview([0; 32])) };
        let e = env(&p, &held);
        let sched = p.lone_schedule().map_rule_sets(|_| p.rules.clone());
        let slot = sched.slot_at_ms(e.block.time_ms).unwrap();
        let mut a = base.copy_full();
        let ra = run(&mut a, &e, &Cx8::bare(&sched, slot)).unwrap();
        let mut b = base.copy_full();
        for i in 0..2_000u32 {
            let mut order = [0x5e; 32];
            order[..4].copy_from_slice(&i.to_be_bytes());
            queue::add(&mut b, queue::MARKET, 0, crate::handlers::market::order_end_item(&order, 0)).unwrap();
        }
        let rb = run(&mut b, &e, &Cx8::bare(&sched, slot)).unwrap();
        assert_eq!(ra.market, QueueRun::default());
        assert!(!rb.market.ran.is_empty(), "the MARKET queue ran");
        assert!(queue::head(&b, queue::MARKET).unwrap().pending > 0, "and most of its stack waits");
        assert_eq!(SystemRun { market: QueueRun::default(), ..rb.clone() }, ra, "every other step as without it");
        // Every record but the MARKET queue's is the same.
        let market_queue = |k: &[u8]| {
            let f = keys::family_of(k);
            k.get(2) == Some(&queue::MARKET)
                && [keys::family::QUEUE, keys::family::QUEUE_ITEM, keys::family::QUEUE_BUCKET].map(Some).contains(&f)
        };
        let others = |s: &State| s.entries().unwrap().into_iter().filter(|(k, _)| !market_queue(k)).collect::<Vec<_>>();
        assert_eq!(others(&b), others(&a));
    }

    /// Day 20,769's settle under way: P listed alone, its own bucket
    /// holding 91 $fake6529 unvested, of which the day releases one, and a
    /// key bucket with nothing, which keeps P on the settle's list (an
    /// account with its own bucket alone leaves for the off-roster list,
    /// draft B 7.5).
    fn settling(s: &mut State) {
        use crate::typed::{Bucket, BucketAt, SettleAccount, SettleAccountAt, SettleCursorRecord};
        let k = [0x4b; 32];
        let c = chain_econ::daily::SettleCursor {
            day: 20_769,
            accounts: 1,
            walk_end: 1,
            prev_day_end: 1,
            day_end: 1,
            ..Default::default()
        };
        typed::put(s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        typed::put(s, &keys::settle_account_at(0), &SettleAccountAt { account: P }).unwrap();
        typed::put(s, &keys::settle_account(&P), &SettleAccount { index: 0, buckets: 2 }).unwrap();
        typed::put(s, &keys::bucket(&P, &ZERO32), &Bucket { index: 0, last_day: 20_769, ..Bucket::default() }).unwrap();
        typed::put(s, &keys::bucket_at(&P, 1), &BucketAt { key_id: k }).unwrap();
        typed::put(
            s,
            &keys::bucket(&P, &k),
            &Bucket { index: 1, last_day: 20_769, cycle: 20_768, ..Bucket::default() },
        )
        .unwrap();
        crate::money::credit(
            s,
            chain_state::keys::HolderKind::Unvested,
            &P,
            &chain_tx::ids::asset_fake6529(),
            91 * 10u128.pow(18),
        )
        .unwrap();
    }

    /// `run` on the block `env` gives, at its time's slot of `env.params`'
    /// lone schedule, with no section 8 work.
    fn run_at(s: &mut State, env: &Env<'_>) -> Result<SystemRun, ExecError> {
        let sched = env.params.lone_schedule();
        let slot = sched.slot_at_ms(env.block.time_ms).unwrap();
        run(s, env, &Cx8::bare(&sched, slot))
    }

    /// A block at `slot` of `p`'s lone schedule, with no section 8 work.
    fn clock_at(p: &Params, slot: u64, run_it: impl FnOnce(&Cx8<'_>)) {
        run_it(&Cx8::bare(&p.lone_schedule(), slot))
    }

    #[test]
    fn the_settle_runs_first_and_the_queue_gets_what_it_leaves() {
        // 5.1: the settle's chunks are the first system step. At 13 bps,
        // a budget of 26,000, the queue alone runs its GRANT_END (20,000)
        // and a cooldown end (5,000); after the settle's unit it has less
        // than 20,000 left, runs only its first item, and the cooldown
        // waits.
        let p = Params { rules: chain_tx::rules::Rules { system_work_bps: 13, ..params().rules }, ..params() };
        assert_eq!(p.system_work_ru(), 26_000);
        let (mut s, held) = world();
        queue::add(&mut s, queue::EXPIRY, 0, crate::items::cooldown_end("gone", 0)).unwrap();
        let alone = run_at(&mut s.copy_full(), &env(&p, &held)).unwrap();
        assert_eq!((alone.settle, alone.queue.ran.len()), (SettleRun::default(), 2));
        settling(&mut s);
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        let ch = &r.settle.chunks;
        assert_eq!((ch.units, ch.done), (2, Some(20_769)), "P's two units, and the settle finishes");
        // The block's shared reads, the account, its key bucket settled
        // with nothing to pay, its own bucket settled, P's delivery mode
        // (1.13), the route read that finds none, and the credit to P
        // (draft C 7.5). At rule set L's prices, `params()`'s.
        let w = chain_econ::daily::work::Prices::L;
        assert_eq!(ch.work, w.chunk() + w.account() + 2 * w.settled() + w.mode_read() + w.route_read() + w.credit());
        assert_eq!(r.queue.ran.len(), 1, "the queue drew on what the settle left");
        assert_eq!(r.used(), ch.work + r.queue.work + r.bindings + r.merge + r.scan);
        // The day released 1 $fake6529 to P, which has no route.
        let held_by = |s: &State, kind| crate::money::balance(s, kind, &P, &chain_tx::ids::asset_fake6529()).unwrap();
        assert_eq!(held_by(&s, chain_state::keys::HolderKind::Principal), 10u128.pow(18));
    }

    #[test]
    fn a_ready_day_starts_its_settle_outside_the_budget() {
        // Day 20,769's last slot is the last of epoch e; its settle may
        // start from epoch e + 2 (voteInclusionEpochs 2), the next day's
        // ninth slot. Its one key, K, a proposer that day, costs the start
        // 3,000, which is not the system budget's. With no account listed
        // the settle finishes as it starts.
        use crate::typed::{AwardDay, KeyDay, KeyDayAt};
        let first_of_next = 20_770 * DAY / 30_000;
        assert_eq!(first_of_next % 8, 0);
        let (mut s, held) = world();
        let k = [0x4b; 32];
        typed::put(&mut s, &keys::award_day(20_769), &AwardDay { vote_total: 0, keys: 1 }).unwrap();
        typed::put(&mut s, &keys::key_day_at(20_769, 0), &KeyDayAt { key_id: k }).unwrap();
        let kd = KeyDay { account: P, blocks: 1, votes: 0, index: 0 };
        typed::put(&mut s, &keys::key_day(20_769, &k), &kd).unwrap();
        let p = params();
        clock_at(&p, first_of_next + 7, |at| {
            let r = run(&mut s, &env(&p, &held), at).unwrap();
            assert_eq!(r.settle, SettleRun::default(), "day 20,769's votes can still come");
        });
        clock_at(&p, first_of_next + 8, |at| {
            let r = run(&mut s, &env(&p, &held), at).unwrap();
            assert_eq!(r.settle.started, Some((20_769, chain_econ::daily::work::Prices::L.start_per_key())));
            assert_eq!(r.used(), r.queue.work + r.bindings + r.merge + r.scan, "the start is outside the budget");
        });
        let c = crate::awards::cursor(&s).unwrap();
        assert_eq!((c.finished_day, c.day), (20_769, 0));
        assert!(!records::exists(&s, &keys::award_day(20_769)).unwrap(), "the day's AwardDay goes");
    }

    #[test]
    fn the_switch_deletion_runs_first_and_no_settle_starts_beside_it() {
        // 3.6, 5.1, 7.5: while CurrencySwitch exists its deletion is system
        // work's first step, within the budget, and no settle starts: not
        // through system work, not through `settle::step` alone, and not in
        // the block whose deletion finishes, which saw CurrencySwitch at
        // its start. The next block starts day S's settle, $6529's day 0.
        // A settle under way beside the deletion is a broken invariant.
        use crate::typed::{Asset, AwardDay, KeyDay, KeyDayAt, SettleCursorRecord};
        let fake = chain_tx::ids::asset_fake6529();
        let sw_day = 20_770u32;
        let mut s = State::new();
        let a = Asset {
            kind: chain_econ::switch::ASSET_KIND_NATIVE,
            decimals: chain_econ::switch::ASSET_DECIMALS,
            cap: chain_econ::SUPPLY_CAP,
            issued: 0,
            burned: 0,
            controller: ZERO32,
            symbol: "$fake6529".to_string(),
        };
        typed::put(&mut s, &keys::asset(&fake), &a).unwrap();
        let c = chain_econ::daily::SettleCursor { finished_day: sw_day - 2, ..Default::default() };
        typed::put(&mut s, &keys::settle_cursor(), &SettleCursorRecord::from(c)).unwrap();
        let prev = params().rules;
        let next = chain_tx::rules::Rules {
            version: 2,
            min_tx_rule_version: 2,
            issuance_start_day: sw_day,
            currency_asset: chain_tx::ids::asset_6529(),
            ..prev.clone()
        };
        crate::switch::step(&mut s, &prev, &next, sw_day, 1).unwrap();
        // Day S's one key, a proposer that day: its settle may start from
        // day S + 1's ninth slot.
        let k = [0x4b; 32];
        typed::put(&mut s, &keys::award_day(sw_day), &AwardDay { vote_total: 0, keys: 1 }).unwrap();
        typed::put(&mut s, &keys::key_day_at(sw_day, 0), &KeyDayAt { key_id: k }).unwrap();
        typed::put(&mut s, &keys::key_day(sw_day, &k), &KeyDay { account: P, blocks: 1, votes: 0, index: 0 }).unwrap();
        let p = Params { rules: next, ..params() };
        let held = HeldLists::new();
        let ready = (u64::from(sw_day) + 1) * DAY / 30_000 + 8;
        // A settle step alone, mid-deletion, starts nothing either.
        clock_at(&p, ready, |at| {
            let block = Block { height: 2, time_ms: 9 * DAY };
            let alone = crate::settle::step(&mut s.copy_full(), block, &p, at, p.system_work_ru()).unwrap();
            assert_eq!(alone.started, None, "settle::ready sees CurrencySwitch");
        });
        let mut blocks = 0;
        loop {
            blocks += 1;
            assert!(blocks < 20, "the deletion ends");
            let mut r = None;
            clock_at(&p, ready, |at| r = Some(run(&mut s, &env(&p, &held), at).unwrap()));
            let r = r.unwrap();
            let d = r.deletion.clone().expect("the deletion runs while CurrencySwitch exists");
            assert_eq!(r.settle, SettleRun::default(), "block {blocks}: no settle beside the deletion");
            assert!(r.used() >= d.work, "the deletion's work is the budget's");
            if d.finished {
                break;
            }
        }
        assert!(crate::switch::cursor(&s).unwrap().is_none());
        // FORFEIT_POOL's Q is read in the currency: 5 $6529 in it.
        let q = 5 * 10u128.pow(18);
        let pool = crate::settle::forfeit_pool();
        crate::money::credit(&mut s, chain_state::keys::HolderKind::System, &pool, &p.rules.currency_asset, q).unwrap();
        clock_at(&p, ready, |at| {
            let r = run(&mut s, &env(&p, &held), at).unwrap();
            assert_eq!(r.deletion, None);
            assert_eq!(r.settle.started.map(|x| x.0), Some(sw_day), "day S's settle, the block after");
            assert_eq!(r.settle.start.map(|x| x.forfeit_pool), Some(q), "Q in $6529");
        });
        // A settle under way beside a deletion.
        let mut t = State::new();
        typed::put(&mut t, &keys::asset(&fake), &a).unwrap();
        crate::switch::step(&mut t, &prev, &p.rules, sw_day, 1).unwrap();
        settling(&mut t);
        clock_at(&p, ready, |at| {
            let why = ExecError::Invariant("a settle under way beside the switch's deletion");
            assert_eq!(run(&mut t, &env(&p, &held), at), Err(why));
        });
    }

    #[test]
    fn the_switch_deletion_takes_its_work_from_the_budget() {
        // 3.6, 5.1: the deletion is system work's first step within the
        // block's budget, and the steps after it get what it leaves. Three
        // cooldown ends of 5,000 RU wait in the queue: after a deletion
        // block's work the queue runs its first item, which always runs,
        // and no more than the rest of the budget holds.
        use crate::typed::Asset;
        let fake = chain_tx::ids::asset_fake6529();
        let mut s = State::new();
        let a = Asset {
            kind: chain_econ::switch::ASSET_KIND_NATIVE,
            decimals: chain_econ::switch::ASSET_DECIMALS,
            cap: chain_econ::SUPPLY_CAP,
            symbol: "$fake6529".to_string(),
            ..Asset::default()
        };
        typed::put(&mut s, &keys::asset(&fake), &a).unwrap();
        for i in 0..3 {
            queue::add(&mut s, queue::EXPIRY, 0, crate::items::cooldown_end(&format!("gone {i}"), 0)).unwrap();
        }
        let prev = params().rules;
        let next = chain_tx::rules::Rules {
            version: 2,
            min_tx_rule_version: 2,
            issuance_start_day: 20_770,
            currency_asset: chain_tx::ids::asset_6529(),
            ..prev.clone()
        };
        crate::switch::step(&mut s, &prev, &next, 20_770, 1).unwrap();
        let p = Params { rules: next, ..params() };
        let held = HeldLists::new();
        let budget = 20_000;
        clock_at(&p, 20_771 * DAY / 30_000, |at| {
            let r = run_with_budget(&mut s, &env(&p, &held), at, budget).unwrap();
            let d = r.deletion.expect("the deletion runs");
            assert!(d.work > budget - 5_000, "the deletion takes most of the budget: {}", d.work);
            assert_eq!(r.queue.ran.len(), 1, "the queue gets what the deletion leaves, its first item");
        });
    }

    #[test]
    fn a_block_given_other_rule_values_stops() {
        // 3.4: the block's rule values are the ones in force at its slot;
        // system work under others stops the block before any step.
        let (mut s, held) = world();
        let p = params();
        let other = Params { rules: chain_tx::rules::Rules { system_work_bps: 13, ..p.rules.clone() }, ..p.clone() };
        let sched = p.lone_schedule();
        let slot = sched.slot_at_ms(9 * DAY).unwrap();
        let before = s.copy_full();
        assert_eq!(
            run(&mut s, &env(&other, &held), &Cx8::bare(&sched, slot)),
            Err(ExecError::Invariant("the block's rule values are not the ones in force at its slot"))
        );
        assert_eq!(s.roots(), before.roots(), "nothing written");
        assert!(run(&mut s, &env(&p, &held), &Cx8::bare(&sched, slot)).is_ok());
    }

    /// `n` listed address accounts whose leases ended long before day 9,
    /// each marked by a fix at day 9's start, so a lapse pass is under way.
    fn lapsed(s: &mut State, n: u32) {
        use crate::typed::{CandidateAt, RosterScan, ValidatorAuth};
        for i in 0..n {
            let mut a = [0u8; 32];
            a[12..].copy_from_slice(&[0x60 + i as u8; 20]);
            let va = ValidatorAuth { keys: 1, candidate_at: i + 1, weight: 1, ..ValidatorAuth::default() };
            typed::put(s, &keys::validator_auth(&a), &va).unwrap();
            typed::put(s, &keys::candidate_at(i), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
            crate::consensus::entries::refresh(s, &[a]).unwrap();
        }
        let sc = typed::get::<RosterScan, _>(&*s, &keys::roster_scan()).unwrap();
        typed::put(s, &keys::roster_scan(), &RosterScan { candidates: n, ..sc }).unwrap();
        let rules = params().rules;
        crate::consensus::lapse::mark(s, &(0..n).collect::<Vec<_>>(), 9 * DAY, &rules).unwrap();
    }

    #[test]
    fn the_lapse_sweep_runs_first_at_its_cap() {
        // draft B's 5.1: the sweep is system work's first step, so a block
        // whose later steps would take the budget still leaves it its cap.
        // Twelve marks under a budget of the cap's nine steps (rule set L's
        // AUTH maxItems 8): the sweep removes nine, and the queue, the
        // binding step and the rating scan still run their first units on
        // what it leaves. After the queue's 20,000 RU, the sweep in its old
        // place would have had room for its first step alone.
        let (mut s, held) = world();
        lapsed(&mut s, 12);
        let p = params();
        let pr = Prices::of(&p.rules);
        let cap = crate::consensus::lapse::cap(&p.rules);
        assert_eq!(cap, 9);
        let budget = u64::from(cap) * (pr.sweep_chunk() + pr.sweep_entry() + pr.sweep_removal());
        let sched = p.lone_schedule();
        let slot = sched.slot_at_ms(9 * DAY).unwrap();
        let r = run_with_budget(&mut s, &env(&p, &held), &Cx8::bare(&sched, slot), budget).unwrap();
        assert_eq!(r.sweep.removed.len(), 9, "the cap's nine, first");
        assert_eq!(r.sweep.work, pr.sweep_chunk() + 9 * (pr.sweep_entry() + pr.sweep_removal()));
        assert_eq!(r.queue.ran.len(), 1, "the queue's first item, on what the sweep left");
        assert_eq!(r.bindings, l().changed(), "the binding step's first unit");
        assert_eq!(crate::consensus::roster::scan(&s).unwrap().candidates, 3);
    }

    /// An off-roster walk that records what it was given and what it saw.
    struct Recorder {
        calls: Vec<(u64, u64, bool, bool)>,
        work: u64,
    }

    impl OffRosterWalk for Recorder {
        fn walk(
            &mut self,
            s: &mut dyn StateWrite,
            _: &Env<'_>,
            _: &Cx8<'_>,
            budget: u64,
            left: u64,
        ) -> Result<u64, ExecError> {
            // After the rating scan, which has finished day 8, and before
            // the roster scan, which has not.
            let rating = typed::get::<RatingScan, _>(&*s, &keys::rating_scan())?.finished_day == 8;
            let roster = typed::get::<crate::typed::RosterScan, _>(&*s, &keys::roster_scan())?.finished_day == 8;
            self.calls.push((budget, left, rating, roster));
            Ok(self.work)
        }
    }

    #[test]
    fn the_off_roster_walk_runs_after_the_rating_scan_and_before_the_roster_scan() {
        // draft B's 5.1: the best-effort walk runs after the rating scan
        // and before the roster scan, given the block's whole budget for its
        // share and what the steps before it left; its work counts in the
        // block's, and the roster scan gets what it leaves.
        let (mut s, held) = world();
        let p = params();
        let sched = p.lone_schedule();
        let slot = sched.slot_at_ms(9 * DAY).unwrap();
        let budget = p.system_work_ru();
        let mut walk = Recorder { calls: vec![], work: 1_234 };
        let r = run_with(&mut s, &env(&p, &held), &Cx8::bare(&sched, slot), budget, &mut walk).unwrap();
        let before = r.sweep.work + r.settle.chunks.work + r.raise_work + r.queue.work + r.bindings + r.merge + r.scan;
        assert_eq!(walk.calls, vec![(budget, budget - before, true, false)]);
        assert_eq!(r.off_roster, 1_234);
        assert_eq!(r.used(), before + 1_234 + r.roster.work);
        let rs = typed::get::<crate::typed::RosterScan, _>(&s, &keys::roster_scan()).unwrap();
        assert_eq!(rs.finished_day, 8, "the roster scan ran after the walk");
        // `run`'s walk, the off-roster list's, with no list does nothing.
        let (mut s, held) = world();
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert_eq!(r.off_roster, 0);
    }

    #[test]
    fn each_step_runs_its_first_unit_on_an_empty_budget() {
        let (mut s, held) = world();
        let p = Params { rules: chain_tx::rules::Rules { system_work_bps: 0, ..(params()).rules.clone() }, ..params() };
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert_eq!(r.queue.ran.len(), 1, "the queue's first item");
        assert_eq!(r.bindings, l().changed(), "the binding step's first unit, after starting its pass");
        // Each stopped after its first unit: the binding pass is still
        // under way, so the scan waits for it.
        assert_eq!(typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap().scan_day, 8);
        assert_eq!(r.scan, 0, "no scan before the binding step finishes the day");
        // Phase 2's unit, P's rule with it.
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert_eq!((r.bindings, r.scan), (l().changed() + rule_l(), 0));
        // The pass ends at the start of a block, a free step, and the scan's
        // first unit runs in that block on an empty budget too.
        let r = run_at(&mut s, &env(&p, &held)).unwrap();
        assert_eq!((r.bindings, r.scan), (0, RATER_CHECK_WORK + 2 * CAP_WALLET_WORK));
        assert_eq!(typed::get::<BindingScan, _>(&s, &keys::binding_scan()).unwrap().finished_day, 8);
        assert_eq!(typed::get::<RatingScan, _>(&s, &keys::rating_scan()).unwrap().scan_day, 8);
    }
}
