//! The count of a decision's due result (P61 1.16, "The count"): the whole
//! of P40's RESULT_SETTLE and RESULT_OPEN_SCHEDULED, run in rule version 7
//! only by SETTLEMENT_REQUEST, in as many transactions as its senders pay
//! for. With D = `nextResultTime`, k = `nextOccurrence`, W =
//! `winnersPerResult` and L = `timeLock`:
//!
//! 1. **Opening,** when `Result[(d, D)]` is absent: the PauseAt walk
//!    (`pauses::opening`). A pause covering D writes a SKIPPED Result
//!    with the lowest covering pauseId and runs the schedule step: the
//!    count is closed with no closing unit. Else a SCORING Result.
//! 2. **Scoring,** at most n units, while `next < activeEntries`: the
//!    entry at `DecisionEntryAt[(d, next)]` is scored and kept in rank
//!    order if it ranks among the best W so far.
//! 3. **Closing,** when `next == activeEntries`, at once for no entries,
//!    not counted in n: each kept entry in rank order takes `resultTime`
//!    D and rank r from 1 and leaves ACTIVE as WINNER; the Result becomes
//!    DECIDED and FINAL; the schedule step.
//! 4. **The schedule step:** an ARCHIVED decision's `phase` becomes OPEN.
//!    Otherwise the first time of the series after tau, or ENDED with
//!    `leftHeight` the block's height when there is none.
//!
//! The cursor and the best so far are in the Result, so any split of the
//! units writes the same Result but for `settledHeight`.
//!
//! **Work** (5.4, rule version 7's prices), added to the meter as it goes:
//! 3,700 per PauseAt entry the opening reads, 196,400 per scoring unit
//! (its two binary searches, A(D)'s and A(D - L)'s, 25 reads each at
//! most, priced whole), 241,800 for a DECIDED closing unit. A SKIPPED
//! opening has no closing unit. SETTLEMENT_REQUEST's admission counts the
//! stored `livePauses`, the closing unit and `maxEntries` units, so an
//! admitted count never runs out.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use super::score::{self, History, Point, Winner};
use super::series::{self, Schedule};
use super::{entry, entry_status, pauses, phase, status, NATIVE, RESULT_DECIDED, STAGE_FINAL};
use crate::error::{ExecError, Fail};
use crate::meter::Meter;
use crate::typed::{self, Decision, DecisionEntryAt, Entry, EntryHistory, ResultRecord};

/// `Result.status` SKIPPED, and 0 while a count runs (1.16).
pub const RESULT_SKIPPED: u8 = 1;
/// `Result.stage` SCORING (1.16); 2 RELEASING is never written.
pub const STAGE_SCORING: u8 = 1;

/// A Result's winner as the rank order reads it.
pub fn ranked(w: &typed::Winner) -> Winner {
    Winner {
        entry_id: w.entry_id,
        rank: w.rank,
        score: w.score,
        last_increase_time: w.last_increase_time,
        last_increase_height: w.last_increase_height,
        last_increase_index: w.last_increase_index,
    }
}

/// A ranked winner as its Result holds it.
pub fn recorded(w: &Winner) -> typed::Winner {
    typed::Winner {
        entry_id: w.entry_id,
        rank: w.rank,
        score: w.score,
        last_increase_time: w.last_increase_time,
        last_increase_height: w.last_increase_height,
        last_increase_index: w.last_increase_index,
    }
}

/// The count's prices at the rule set in force (5.4, rule version 7's
/// prices): a PauseAt entry's read, a scoring unit (DecisionEntryAt, the
/// Entry and two searches of at most 25 EntryHistory reads, compute 4,000)
/// and a DECIDED closing unit (16 winners' Entry, AuthorEntries,
/// DecisionEntryAt's last and the moved Entry, compute 5,000).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CountPrices {
    pub pause_read: u64,
    pub scoring_unit: u64,
    pub closing_unit: u64,
}

impl CountPrices {
    /// The rule set's.
    pub fn of(p: &chain_tx::work::Prices) -> CountPrices {
        CountPrices {
            pause_read: p.read(),
            scoring_unit: p.settle_scoring_unit(),
            closing_unit: p.settle_closing_unit(),
        }
    }
}

/// What one call of `settle_step` did, as the reference returns it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Step {
    /// Scoring units run.
    pub units: u32,
    /// PauseAt entries the opening read.
    pub pauses_read: u32,
    /// The most history records one unit read (its two searches).
    pub history_reads: u32,
    /// The count closed in this call.
    pub closed: bool,
}

/// The Result of a count while it runs, and as it closes.
pub fn opening_result(k: u32) -> ResultRecord {
    ResultRecord {
        occurrence: k,
        status: 0,
        pause_id: 0,
        winners: Vec::new(),
        outcome_hash: ZERO32,
        settled_height: 0,
        stage: STAGE_SCORING,
        next: 0,
        origin: NATIVE,
    }
}

/// A SKIPPED Result: closed at once, no winners.
pub fn skipped_result(k: u32, pause_id: u32, height: u64) -> ResultRecord {
    ResultRecord {
        occurrence: k,
        status: RESULT_SKIPPED,
        pause_id,
        winners: Vec::new(),
        outcome_hash: ZERO32,
        settled_height: height,
        stage: STAGE_FINAL,
        next: 0,
        origin: NATIVE,
    }
}

/// The schedule step (RESULT_OPEN_SCHEDULED) after the occurrence at
/// `d.nextResultTime` closed, at block time `tau`. The caller writes `d`.
pub fn schedule_step(d: &mut Decision, height: u64, tau: u64) -> Result<(), ExecError> {
    if d.status == status::ARCHIVED {
        d.phase = phase::OPEN;
        return Ok(());
    }
    let s = Schedule {
        first_result: d.config.first_result,
        gaps: &d.config.gaps,
        rolling: d.config.rolling,
        schedule_end: d.config.schedule_end,
    };
    match series::next_time(&s, d.next_occurrence, d.next_result_time, tau)? {
        None => {
            d.status = status::ENDED;
            d.left_height = height;
        }
        Some((k, t)) => {
            d.next_occurrence = k;
            d.next_result_time = t;
        }
    }
    Ok(())
}

/// EntryHistory record `seq` of entry `e`, which the entry's
/// `[historyFirst, historyNext)` says is there.
fn point(s: &dyn StateView, e: &B32, seq: u32) -> Result<Point, ExecError> {
    let r: EntryHistory = typed::get_present(s, &keys::entry_history(e, seq), "an EntryHistory record in range")?;
    Ok(Point { t: r.t, total_after: r.total_after, integral_at: r.integral_at })
}

/// The score of entry `id` at `at_d` with time lock `lock`, and the
/// records it read: from the entry's history only, so the records the
/// vote scan appends at or after `at_d` change nothing.
pub fn entry_score(s: &dyn StateView, id: &B32, e: &Entry, at_d: u64, lock: u64) -> Result<(i128, u32), ExecError> {
    let h = History { history_first: e.history_first, history_next: e.history_next };
    score::score(&h, at_d, lock, |seq| point(s, id, seq))
}

/// The count's step for decision `id` (1.16): at most `n` scoring units,
/// with the work added to `meter` as it goes. The caller has checked the
/// decision is due. Writes the Result and the Decision.
pub fn settle_step(
    s: &mut dyn StateWrite,
    meter: &Meter,
    prices: &CountPrices,
    height: u64,
    tau: u64,
    id: &B32,
    n: u32,
) -> Result<Step, Fail> {
    let dk = keys::decision(id);
    let mut d: Decision = typed::get_present(&*s, &dk, "the Decision a count names")?;
    let (at_d, k) = (d.next_result_time, d.next_occurrence);
    let rk = keys::result(id, at_d);
    let mut out = Step::default();

    // 1. The opening.
    let mut r = if records::exists(&*s, &rk)? {
        typed::get::<ResultRecord, _>(&*s, &rk)?
    } else {
        meter.add(prices.pause_read * u64::from(d.live_pauses))?;
        let (covering, read) = pauses::opening(s, id, &mut d, at_d)?;
        out.pauses_read = read;
        if let Some(pause_id) = covering {
            typed::put(s, &rk, &skipped_result(k, pause_id, height))?;
            schedule_step(&mut d, height, tau)?;
            typed::put(s, &dk, &d)?;
            out.closed = true;
            return Ok(out);
        }
        opening_result(k)
    };
    if r.stage != STAGE_SCORING {
        return Err(Fail::Stop(ExecError::Invariant("a due occurrence whose Result is already final")));
    }

    // 2. Scoring.
    let w = usize::from(d.config.winners_per_result);
    let lock = d.config.time_lock;
    while r.next < d.active_entries && out.units < n {
        meter.add(prices.scoring_unit)?;
        let at: DecisionEntryAt = typed::get_present(
            &*s,
            &keys::decision_entry_at(id, r.next),
            "a DecisionEntryAt entry below activeEntries",
        )?;
        let e: Entry = typed::get_present(&*s, &keys::entry(&at.entry_id), "an ACTIVE entry's Entry")?;
        let (sc, reads) = entry_score(&*s, &at.entry_id, &e, at_d, lock)?;
        out.history_reads = out.history_reads.max(reads);
        let c = Winner {
            entry_id: at.entry_id,
            rank: 0,
            score: sc,
            last_increase_time: e.last_increase_time,
            last_increase_height: e.last_increase_height,
            last_increase_index: e.last_increase_index,
        };
        let mut kept: Vec<Winner> = r.winners.iter().map(ranked).collect();
        score::keep(&mut kept, c, w);
        r.winners = kept.iter().map(recorded).collect();
        r.next += 1;
        out.units += 1;
    }

    // 3. The closing unit, with the schedule step.
    if r.next == d.active_entries {
        meter.add(prices.closing_unit)?;
        let kept: Vec<Winner> = r.winners.iter().map(ranked).collect();
        let mut ranked_list = Vec::with_capacity(kept.len());
        for (i, wn) in kept.into_iter().enumerate() {
            let rank = u8::try_from(i + 1).map_err(|_| ExecError::Invariant("more than 255 winners"))?;
            let ek = keys::entry(&wn.entry_id);
            let mut e: Entry = typed::get_present(&*s, &ek, "a kept entry's Entry")?;
            e.result_time = at_d;
            e.rank = rank;
            entry::leave(s, height, &wn.entry_id, &mut e, id, &mut d, entry_status::WINNER)?;
            typed::put(s, &ek, &e)?;
            ranked_list.push(Winner { rank, ..wn });
        }
        r.status = RESULT_DECIDED;
        r.winners = ranked_list.iter().map(recorded).collect();
        r.outcome_hash = d.config.outcome_template_hash;
        r.settled_height = height;
        r.stage = STAGE_FINAL;
        schedule_step(&mut d, height, tau)?;
        out.closed = true;
    }
    typed::put(s, &rk, &r)?;
    typed::put(s, &dk, &d)?;
    Ok(out)
}
