//! System work (the scan lane's steps): GRANT_SCAN, SETTLE, VOTE_SCAN_START,
//! VOTE_SCAN_RUN and LENT_CUT_APPEND. `step` returns false for any other
//! step, and fails one of these that carries a field it doesn't compare.
//!
//! - **GRANT_SCAN and SETTLE** are one block's share each, run by
//!   `scan::step_capped` and `settle::step_capped` at the step's time
//!   with no budget limit and the step's `maxUnits` as the cap, under P69's
//!   answers as injected; their units are compared by the reference's
//!   names. A grant scan's check of P69's queues is compared as
//!   `queueCheck` gives it.
//! - **VOTE_SCAN_START** starts the vote scan as `decisions::scan::run`
//!   does before its units, from the same records: Meta's day, the binding
//!   step's day, the waves import, and the pTDH row's condition.
//! - **VOTE_SCAN_RUN** runs `decisions::scan::step` once a block, from
//!   height `fromHeight + 1`, at the step's time: with no budget limit
//!   until no scan and no reduction is left, or, with `oneUnit`, one block
//!   at a budget of 1 RU, whose share stops after its first unit. Its units
//!   are compared, and the world's height is left at its last block, as
//!   the reference's is.
//! - **LENT_CUT_APPEND** is P69's day step (P69 5.8 item 4 and 5.9), which
//!   the validator doesn't run. `applied` is checked against section 9's
//!   rule and `queued` against section 16's test, both over the state; the
//!   entry is then made with the validator's encoding of the records phase
//!   3 reads, and its writes compared with the step's.

use chain_state::keys;
use chain_state::records;
use chain_state::State;
use chain_tx::hash::hex;
use chain_tx::work::ptdh as units;
use serde_json::Value as Json;

use super::{b32, named, s, u, World};
use crate::decisions::scan as vote_scan;
use crate::decisions::{credit, entry::At};
use crate::error::ExecError;
use crate::params::Env;
use crate::ptdh::book;
use crate::ptdh::holder::PRINCIPAL;
use crate::ptdh::scan::{self as grant_scan, Cx, Look, Unit, Work};
use crate::ptdh::settle;
use crate::typed::{self, BindingScan, LentCut, LentCutAt, Meta, VoteScan};

/// The most blocks a VOTE_SCAN_RUN may take, past which its scan is taken
/// for one that never finishes.
const MOST_BLOCKS: u64 = 100_000;

/// The fields each of these step kinds carries, `root` the core's.
fn known(op: &str) -> Option<&'static [&'static str]> {
    Some(match op {
        "GRANT_SCAN" => &["op", "now", "maxUnits", "units", "queueCheck", "root"],
        "SETTLE" => &["op", "now", "maxUnits", "units", "root"],
        "VOTE_SCAN_START" => &["op", "day", "now", "started", "root"],
        "VOTE_SCAN_RUN" => &["op", "now", "fromHeight", "units", "oneUnit", "root"],
        "LENT_CUT_APPEND" => {
            &["op", "principal", "day", "queued", "writes", "applied", "climbDay", "climbFullDays", "root"]
        }
        _ => return None,
    })
}

/// The scan lane's steps; false for any other.
pub(super) fn step(w: &mut World, st: &Json) -> Result<bool, String> {
    let op = s(&st["op"])?;
    let Some(fields) = known(op) else { return Ok(false) };
    if let Some(k) = st.as_object().ok_or("a step")?.keys().find(|k| !fields.contains(&k.as_str())) {
        return Err(format!("a field this replay doesn't compare: {k}"));
    }
    match op {
        "GRANT_SCAN" => grant_scan_step(w, st)?,
        "SETTLE" => settle_step(w, st)?,
        "VOTE_SCAN_START" => vote_scan_start(w, st)?,
        "VOTE_SCAN_RUN" => vote_scan_run(w, st)?,
        _ => lent_cut_append(w, st)?,
    }
    Ok(true)
}

/// `maxUnits`: null runs to the end.
fn max_units(j: &Json) -> Result<usize, String> {
    match j {
        Json::Null => Ok(usize::MAX),
        n => usize::try_from(u(n)?).map_err(|_| format!("maxUnits {n}")),
    }
}

/// The step's `units` against the names the code gave.
fn compare_units(got: Vec<&str>, st: &Json) -> Result<(), String> {
    let want: Vec<&str> = st["units"].as_array().ok_or("units")?.iter().map(s).collect::<Result<_, _>>()?;
    match got == want {
        true => Ok(()),
        false => Err(format!("units {got:?}, want {want:?}")),
    }
}

/// The block time a vote scan step gives, which the world already holds.
fn same_now(w: &World, st: &Json) -> Result<(), String> {
    match u(&st["now"])? == w.now {
        true => Ok(()),
        false => Err(format!("now {}, the world at {}", st["now"], w.now)),
    }
}

fn grant_scan_step(w: &mut World, st: &Json) -> Result<(), String> {
    w.now = u(&st["now"])?;
    let max = max_units(&st["maxUnits"])?;
    let (params, block, ordinal) = (w.params(), w.block(), crate::EntryOrdinal::new());
    let lists = std::mem::take(&mut w.lists);
    // The scan's context as a block's is made, P69's records defined while
    // the world injects them.
    let ran = w.apply(|s| {
        let env = Env { block, params: &params, tdh: &lists, entry_ordinal: &ordinal };
        Ok(grant_scan::step_capped(s, &Cx::of(&env), u64::MAX, max)?)
    });
    w.lists = lists;
    let done = ran?.map_err(|e| format!("the grant scan stopped: {e:?}"))?;
    compare_units(done.units.iter().map(|u| u.name()).collect(), st)?;
    let looks: Vec<Look> =
        done.units.iter().filter_map(|u| if let Unit::Look(l) = u { Some(*l) } else { None }).collect();
    let got = match looks[..] {
        [] => Json::Null,
        [l] => queue_check(w, l)?,
        _ => return Err(format!("{} checks of P69's queues in one block", looks.len())),
    };
    let want = st.get("queueCheck").cloned().unwrap_or(Json::Null);
    match got == want {
        true => Ok(()),
        false => Err(format!("queueCheck {got}, want {want}")),
    }
}

/// A check of P69's queues as `queueCheck` gives it (P65 sections 8 and 12):
/// PtdhReduce first in both stages, whose absence lets it run (the scan's
/// phase 2 reads it before planning the check); then in stage 1 DayQueue
/// and its head entry when it holds one, plus GroupQueue and the write of
/// `groupTail` at the handover; in stage 2 GroupQueue. P69's records are
/// injected, so the reads are named from the check's stage; each is
/// priced at the rule set's read price, and the unit's price must hold
/// them all.
fn queue_check(w: &World, l: Look) -> Result<Json, String> {
    let mut reads = vec!["PtdhReduce"];
    match l {
        Look::GroupQueueWait | Look::GroupQueuePass => reads.push("GroupQueue"),
        Look::DayQueueWait | Look::HandoverWait | Look::HandoverPass => {
            reads.push("DayQueue");
            if !w.p69.day_queue.is_empty() {
                reads.push("DayQueue head entry");
            }
            if l != Look::DayQueueWait {
                reads.push("GroupQueue");
            }
        }
    }
    let n = reads.len() as u64;
    if units::queue_check().reads < n {
        return Err(format!("a check of P69's queues priced at {} reads, short of {n}", units::queue_check().reads));
    }
    let handover = matches!(l, Look::HandoverWait | Look::HandoverPass);
    Ok(serde_json::json!({
        "kind": l.name(),
        "reads": reads,
        "readRu": n * w.rules.prices().read(),
        "writesGroupTail": handover,
    }))
}

fn settle_step(w: &mut World, st: &Json) -> Result<(), String> {
    w.now = u(&st["now"])?;
    let max = max_units(&st["maxUnits"])?;
    let work = Work::of(w.rules.prices());
    let done = w
        .apply(|s| Ok(settle::step_capped(s, &work, u64::MAX, max)?))?
        .map_err(|e| format!("the settle stopped: {e:?}"))?;
    compare_units(done.units.iter().map(|u| u.name()).collect(), st)
}

fn vote_scan_start(w: &mut World, st: &Json) -> Result<(), String> {
    same_now(w, st)?;
    let (rules, now) = (w.rules.clone(), w.now);
    let err = |e: ExecError| format!("{e:?}");
    let view = w.view();
    let day = typed::get::<Meta, _>(&view, &keys::meta()).map_err(err)?.tdh_cycle_current;
    if u64::from(day) != u(&st["day"])? {
        return Err(format!("Meta's day {day}, the step's {}", st["day"]));
    }
    let bound = typed::get::<BindingScan, _>(&view, &keys::binding_scan()).map_err(err)?.finished_day;
    let imported = crate::waves::import_completed(&view).map_err(err)?;
    let ready = grant_scan::votes_may_start(&view, &rules, now, day).map_err(err)?;
    let started = w
        .apply(|s| Ok(vote_scan::start(s, day, bound, imported, ready)?))?
        .map_err(|e| format!("the vote scan's start stopped: {e:?}"))?;
    let want = st["started"].as_bool().ok_or("started")?;
    match started == want {
        true => Ok(()),
        false => Err(format!("started {started}, want {want}")),
    }
}

fn vote_scan_run(w: &mut World, st: &Json) -> Result<(), String> {
    same_now(w, st)?;
    let lists = std::mem::take(&mut w.lists);
    let one_unit = match st.get("oneUnit") {
        None => false,
        Some(j) => j.as_bool().ok_or("oneUnit")?,
    };
    let names = vote_blocks(w, &lists, u(&st["fromHeight"])?, one_unit);
    w.lists = lists;
    compare_units(names?, st)
}

/// The vote scan's blocks from `from + 1`, each one step with no budget
/// limit, until neither a scan nor a reduction is left; with `one_unit`,
/// the first block's share alone, stopped after its first unit. Their
/// units' names. The world's height is left at the last block, which later
/// steps write at.
fn vote_blocks(
    w: &mut World,
    lists: &crate::tdh::HeldLists,
    from: u64,
    one_unit: bool,
) -> Result<Vec<&'static str>, String> {
    // The reference's budgets: 10^12 RU stops no block of a vector for
    // room, and 1 RU holds only the first unit, which always runs.
    let budget = if one_unit { 1 } else { 1_000_000_000_000 };
    let (rules, now) = (w.rules.clone(), w.now);
    let work = crate::decisions::Work::of(rules.prices());
    let mut names = Vec::new();
    for height in from + 1..=from + MOST_BLOCKS {
        let ordinal = crate::EntryOrdinal::new();
        let done = w
            .apply(|s| {
                let at = At { height, tau: now, ordinal: &ordinal };
                let mut c = credit::OfState { tdh: lists, rows: credit::Rows::of(&rules) };
                Ok(vote_scan::step(s, &at, budget, u32::from(rules.max_votes_per_voter), &work, &mut c)?)
            })?
            .map_err(|e| format!("the vote scan stopped at height {height}: {e:?}"))?;
        names.extend(done.units.iter().map(|u| u.name()));
        let view = w.view();
        let scanning = typed::get::<VoteScan, _>(&view, &keys::vote_scan()).map_err(|e| format!("{e:?}"))?.scanning;
        if one_unit || (scanning == 0 && !records::exists(&view, &keys::vote_reduce()).map_err(|e| format!("{e:?}"))?) {
            w.height = height;
            return Ok(names);
        }
    }
    Err(format!("the vote scan still runs after {MOST_BLOCKS} blocks"))
}

fn lent_cut_append(w: &mut World, st: &Json) -> Result<(), String> {
    let err = |e: ExecError| format!("{e:?}");
    let p = b32(&st["principal"])?;
    let day = u32::try_from(u(&st["day"])?).map_err(|_| "day")?;
    // P69 5.9 as P65 section 9 mirrors it: a MAJORITY action whose climb
    // day is climbFullDays or more back is applied as a DIP, with no entry.
    let dip = match st.get("applied") {
        // A climb with no action applied would go uncompared.
        None if st.get("climbDay").is_some() || st.get("climbFullDays").is_some() => {
            return Err("a climb without how P69 applied the action".to_string());
        }
        None => false,
        Some(applied) => {
            let back = i64::from(day) - i64::try_from(u(&st["climbDay"])?).map_err(|_| "climbDay")?;
            let dip = back >= i64::try_from(u(&st["climbFullDays"])?).map_err(|_| "climbFullDays")?;
            let want = if dip { "DIP" } else { "MAJORITY" };
            if s(applied)? != want {
                return Err(format!("applied {applied}, want {want} ({back} days back)"));
            }
            dip
        }
    };
    // P65's test for P69 5.8 item 4 (section 16): no entry for an identity
    // with no PtdhHolder, or one with outU + outA 0 and narrowKeys 0.
    let view = w.view();
    let h = book::holder(&view, PRINCIPAL, &p).map_err(err)?;
    let lends = u128::from(h.out_u) + u128::from(h.out_a) > 0 || h.narrow_keys > 0;
    let queued = st["queued"].as_bool().ok_or("queued")?;
    if queued != (lends && !dip) {
        return Err(format!("queued {queued}, but the identity lends {lends} and the action is a DIP {dip}"));
    }
    // The entry phase 3 takes, (p, day) at the tail, and the tail one on.
    let entry = match queued {
        false => None,
        true => {
            let before = typed::get::<LentCut, _>(&view, &keys::lent_cut()).map_err(err)?;
            let tail = before.tail.checked_add(1).ok_or("a lent-cut tail past 2^32")?;
            Some((LentCut { tail, ..before }, before.tail, LentCutAt { p, day }))
        }
    };
    let mut made = State::new();
    if let Some((lc, i, at)) = &entry {
        typed::put(&mut made, &keys::lent_cut(), lc).map_err(err)?;
        typed::put(&mut made, &keys::lent_cut_at(*i), at).map_err(err)?;
    }
    let mut got: Vec<(String, String, String)> = made
        .entries()
        .map_err(|e| format!("{e:?}"))?
        .into_iter()
        .map(|(k, v)| {
            let (family, key) = named(&k);
            (family, key, hex(&v))
        })
        .collect();
    let mut want: Vec<(String, String, String)> = st["writes"]
        .as_array()
        .ok_or("writes")?
        .iter()
        .map(|wr| Ok((s(&wr[0])?.to_string(), s(&wr[1])?.to_string(), s(&wr[2])?.to_string())))
        .collect::<Result<_, String>>()?;
    got.sort();
    want.sort();
    if got != want {
        return Err(format!("writes {got:?}, want {want:?}"));
    }
    if let Some((lc, i, at)) = entry {
        w.apply(|s| {
            typed::put(s, &keys::lent_cut(), &lc)?;
            Ok(typed::put(s, &keys::lent_cut_at(i), &at)?)
        })?
        .map_err(|e| format!("the append stopped: {e:?}"))?;
    }
    Ok(())
}
