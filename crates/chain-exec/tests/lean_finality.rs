//! Replays the Lean finality model's vectors (a byte copy of the Lean
//! lane's `vectors/sm/finality/finality.json`, format `6529-sm-vectors/1`,
//! machine `finality`, version 4, 83 cases, the reference,
//! SHA-256 `FINALITY_SHA256`, which follows fix8c's active bit in
//! draft B) through `chain_exec::consensus`. The model's W is the weight
//! FFG counts, the spec's W - F: an account on its first roster day, one
//! the day before's roster does not carry, is outside it and X (8.1's
//! first-day rule). An entry is active when its account is in X at the
//! day's fix (`roster::in_x`), and only active entries' votes count.
//!
//! - `justified`: `ffg::justified`, the model's W as W - F with F 0;
//! - `totals`: `roster::totals`, the fix's W - F and X, and each entry's
//!   active flag in input order (`roster::in_x`);
//! - `count`: `ffg::count`, a first-included vote's FFG count, which
//!   `votes::apply` runs;
//! - `checkpoints`: `ffg::epoch_starts`, which `ffg::slot_epochs` runs;
//! - `epoch`: `ffg::step_detail` with step 3's retention floor, as
//!   `ffg::epoch_processing` runs them;
//! - `run`: a sequence of those from the anchor, its accounts active at T0
//!   and on no first day, with each vote's activity and each fix's kept
//!   weights given. Each fix's first-day flags come from the day before's
//!   roster, and its active flags from `roster::in_x` at the fix's time;
//!   a fix with no entries keeps the day before's roster whole, its
//!   accounts, flags, X and F (8.1, step 6). A counted vote adds the weight
//!   of the accounts active at the fix of its epoch's day, as
//!   `votes::apply` counts only an active entry's weight (`ffg_weight`).

mod common;

use std::collections::BTreeMap;

use chain_exec::consensus::ffg::{self, ChainCheckpoint, Finality, Target, Weights};
use chain_exec::consensus::roster;
use chain_tx::hash::{unhex32, B32};
use chain_tx::rules::Rules;
use serde_json::Value as Json;

/// The Lean lane's file.
const FINALITY_SHA256: &str = "9f873ce393d039fef89434893a442e7539583b095dcf76d7688a676b01ece1d1";

fn vectors() -> Json {
    let path = format!("{}/vectors/lean/finality.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn cp(v: &Json) -> ChainCheckpoint {
    ChainCheckpoint { epoch: n(&v["epoch"]), root: b32(&v["root"]) }
}

fn finality(v: &Json) -> Finality {
    Finality {
        bits: n(&v["bits"]) as u8,
        prev_justified: cp(&v["prevJustified"]),
        curr_justified: cp(&v["currJustified"]),
        finalized: cp(&v["finalized"]),
        prev_target_weight: n(&v["prevTargetWeight"]),
        curr_target_weight: n(&v["currTargetWeight"]),
        oldest_epoch: n(&v["oldestEpoch"]),
    }
}

fn rules(v: &Json) -> Rules {
    let mut r = Rules::with_later_ops([0; 32]);
    r.finality_num = n(&v["finalityNum"]) as u16;
    r.finality_den = n(&v["finalityDen"]) as u16;
    r.floor_num = n(&v["floorNum"]) as u16;
    r.floor_den = n(&v["floorDen"]) as u16;
    r.active_window_ms = n(&v["activeWindowMs"]);
    r.vote_inclusion_epochs = n(&v["voteInclusionEpochs"]) as u16;
    r
}

/// The model's `{W, X}`: W is the weight FFG counts, so F is 0.
fn weights(v: &Json) -> Weights {
    Weights { w: n(&v["W"]), x: n(&v["X"]), f: 0 }
}

/// A fix's totals as the model gives them: W - F and X.
fn counted(t: Weights) -> Weights {
    Weights { w: t.counted(), x: t.x, f: 0 }
}

fn list(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap()
}

/// Epoch e's day on the case's clock: `day0 + e x slotsPerEpoch /
/// slotsPerDay`.
fn day_of(clock: &Json, e: u64) -> u64 {
    n(&clock["day0"]) + e * n(&clock["slotsPerEpoch"]) / n(&clock["slotsPerDay"])
}

/// Epoch processing at the first slot of epoch c, for E = c - 1: steps 1
/// and 2, and step 3's floor, `c - max(voteInclusionEpochs - 1, 1)`.
fn epoch(
    r: &Rules,
    clock: &Json,
    c: u64,
    rosters: &BTreeMap<u64, Weights>,
    cps: &BTreeMap<u64, B32>,
    before: Finality,
) -> ffg::Step {
    let e = c - 1;
    let day = |x: u64| rosters.get(&day_of(clock, x)).copied();
    let cp = |x: u64| cps.get(&x).copied().unwrap_or_default();
    let mut out = ffg::step_detail(before, e, (cp(e.saturating_sub(1)), cp(e)), (day(e.saturating_sub(1)), day(e)), r);
    let floor = c.saturating_sub(u64::from(r.vote_inclusion_epochs).saturating_sub(1).max(1));
    out.finality.oldest_epoch = out.finality.oldest_epoch.max(floor);
    out
}

fn justified_list(v: &Json) -> Vec<(u64, u64)> {
    list(v).iter().map(|j| (n(&j["epoch"]), n(&j["weight"]))).collect()
}

fn checkpoints(v: &Json) -> BTreeMap<u64, B32> {
    list(v).iter().map(|c| (n(&c["epoch"]), b32(&c["root"]))).collect()
}

fn kind(t: Option<Target>) -> &'static str {
    match t {
        Some(Target::Current) => "current",
        Some(Target::Previous) => "previous",
        None => "none",
    }
}

fn function(c: &Json) -> Result<(), String> {
    let i = &c["input"];
    let x = &c["expect"];
    match c["fn"].as_str().unwrap() {
        "justified" => {
            let got = ffg::justified(n(&i["weight"]), weights(i), &rules(&i["rules"]));
            if got != x.as_bool().unwrap() {
                return Err(format!("{got}"));
            }
        }
        "totals" => {
            let (fix_ms, window) = (n(&i["fixMs"]), n(&i["activeWindowMs"]));
            let entries: Vec<(u64, u64, bool)> = list(&i["entries"])
                .iter()
                .map(|e| (n(&e["weight"]), n(&e["lastVoteMs"]), e["firstDay"].as_bool().unwrap()))
                .collect();
            let got = roster::totals(entries.iter().copied(), fix_ms, window).map_err(|e| e.to_string())?;
            let active: Vec<bool> = entries.iter().map(|(_, l, f)| roster::in_x(*f, *l, fix_ms, window)).collect();
            let want: Vec<bool> = list(&x["active"]).iter().map(|a| a.as_bool().unwrap()).collect();
            if (counted(got), &active) != (weights(x), &want) {
                return Err(format!("{got:?} {active:?}"));
            }
        }
        "count" => {
            let mut f = finality(&i["finality"]);
            let t = ffg::count(&mut f, n(&i["blockEpoch"]), n(&i["voteEpoch"]), &cp(&i["source"]), n(&i["weight"]))
                .map_err(|e| e.to_string())?;
            if (kind(t), f) != (x["kind"].as_str().unwrap(), finality(&x["finality"])) {
                return Err(format!("{} {f:?}", kind(t)));
            }
        }
        "checkpoints" => {
            let spe = n(&i["slotsPerEpoch"]);
            let got = ffg::epoch_starts(&|s| Some(s / spe), n(&i["parentSlot"]), n(&i["slot"]), n(&i["floor"]))
                .ok_or("no clock")?
                .written;
            let want: Vec<u64> = list(x).iter().map(n).collect();
            if got != want {
                return Err(format!("{got:?}"));
            }
        }
        "epoch" => {
            let rosters: BTreeMap<u64, Weights> =
                list(&i["rosters"]).iter().map(|r| (n(&r["day"]), weights(r))).collect();
            let got = epoch(
                &rules(&i["rules"]),
                &i["clock"],
                n(&i["c"]),
                &rosters,
                &checkpoints(&i["checkpoints"]),
                finality(&i["before"]),
            );
            let rules_applied: Vec<u8> = list(&x["rules"]).iter().map(|r| n(r) as u8).collect();
            if (got.finality, &got.justified, &got.rules)
                != (finality(&x["after"]), &justified_list(&x["justified"]), &rules_applied)
            {
                return Err(format!("{got:?}"));
            }
        }
        other => return Err(format!("an unknown function {other}")),
    }
    Ok(())
}

/// A day's roster in a run: its totals and the accounts it carries, each
/// with whether it is first-day and whether it is active at the fix.
#[derive(Clone)]
struct Day {
    totals: Weights,
    carries: BTreeMap<B32, (bool, bool)>,
}

/// A `run` case: the anchor's accounts, active at T0 and on no first day,
/// fix the activation day's roster; then each op in order.
fn run(c: &Json) -> Result<(), String> {
    let r = rules(&c["rules"]);
    let clock = &c["clock"];
    let t0 = n(&clock["t0"]);
    let mut last_vote: BTreeMap<B32, u64> = BTreeMap::new();
    let mut weight: BTreeMap<B32, u64> = BTreeMap::new();
    for g in list(&c["genesis"]) {
        last_vote.insert(b32(&g["account"]), t0);
        weight.insert(b32(&g["account"]), n(&g["weight"]));
    }
    let day0 = n(&clock["day0"]);
    let mut days: BTreeMap<u64, Day> = BTreeMap::new();
    let genesis =
        roster::totals(weight.values().map(|w| (*w, t0, false)), t0, r.active_window_ms).map_err(|e| e.to_string())?;
    // The activation day: every anchor account active at T0, none first-day.
    let carries = weight.keys().map(|a| (*a, (false, roster::in_x(false, t0, t0, r.active_window_ms)))).collect();
    days.insert(day0, Day { totals: genesis, carries });
    let mut f = Finality::default();
    let mut justified = Vec::new();
    for op in list(&c["ops"]) {
        match op["op"].as_str().unwrap() {
            "vote" => {
                let t = n(&op["t"]);
                let at = last_vote.entry(b32(&op["account"])).or_default();
                *at = (*at).max(t);
            }
            "auth" => {
                last_vote.entry(b32(&op["account"])).or_default();
            }
            "fix" => {
                let day = n(&op["day"]);
                let entries = list(&op["entries"]);
                let before = day.checked_sub(1).and_then(|d| days.get(&d)).cloned();
                let d = if entries.is_empty() {
                    // KEPT: the day before's roster whole, its active
                    // accounts with it.
                    before.ok_or("a kept roster with none before")?
                } else {
                    let fix_ms = n(&op["fixMs"]);
                    let carried = before.map(|b| b.carries).unwrap_or_default();
                    let carries: BTreeMap<B32, (bool, bool)> = entries
                        .iter()
                        .map(|e| {
                            let a = b32(&e["account"]);
                            let first = !carried.contains_key(&a);
                            let last = last_vote.get(&a).copied().unwrap_or(0);
                            (a, (first, roster::in_x(first, last, fix_ms, r.active_window_ms)))
                        })
                        .collect();
                    let kept = entries.iter().map(|e| {
                        let a = b32(&e["account"]);
                        (n(&e["weight"]), last_vote.get(&a).copied().unwrap_or(0), carries[&a].0)
                    });
                    let totals = roster::totals(kept, fix_ms, r.active_window_ms).map_err(|e| e.to_string())?;
                    Day { totals, carries }
                };
                days.insert(day, d);
            }
            "count" => {
                // Only the votes of accounts active at the fix of the
                // vote's day count: not those first-day or dormant on it,
                // nor those on no roster of it.
                let day = days.get(&day_of(clock, n(&op["voteEpoch"])));
                let w: u64 = list(&op["votes"])
                    .iter()
                    .filter(|v| day.is_some_and(|d| d.carries.get(&b32(&v["account"])).is_some_and(|c| c.1)))
                    .map(|v| n(&v["weight"]))
                    .sum();
                if w > 0 {
                    ffg::count(&mut f, n(&op["blockEpoch"]), n(&op["voteEpoch"]), &cp(&op["source"]), w)
                        .map_err(|e| e.to_string())?;
                }
            }
            "epoch" => {
                let rosters: BTreeMap<u64, Weights> = days.iter().map(|(d, x)| (*d, x.totals)).collect();
                let s = epoch(&r, clock, n(&op["c"]), &rosters, &checkpoints(&op["checkpoints"]), f);
                f = s.finality;
                justified.extend(s.justified);
            }
            other => return Err(format!("an unknown op {other}")),
        }
    }
    let x = &c["expect"];
    for want in list(&x["rosters"]) {
        let got = days.get(&n(&want["day"])).map(|d| counted(d.totals));
        if got != Some(weights(want)) {
            return Err(format!("the roster of day {}: {got:?}", n(&want["day"])));
        }
    }
    if f != finality(&x["finality"]) {
        return Err(format!("Finality {f:?}"));
    }
    if justified != justified_list(&x["justified"]) {
        return Err(format!("justified {justified:?}"));
    }
    for want in list(&x["lastVoteMs"]) {
        let got = last_vote.get(&b32(&want["account"])).copied().unwrap_or(0);
        if got != n(&want["ms"]) {
            return Err(format!("lastVoteMs of {}: {got}", want["account"]));
        }
    }
    Ok(())
}

#[test]
fn the_finality_vectors() {
    use sha2::Digest;
    let path = format!("{}/vectors/lean/finality.json", env!("CARGO_MANIFEST_DIR"));
    let sum = sha2::Sha256::digest(std::fs::read(&path).unwrap());
    assert_eq!(
        chain_tx::hash::hex(&sum).trim_start_matches("0x"),
        FINALITY_SHA256,
        "the Lean lane's file, byte for byte"
    );
    let v = vectors();
    assert_eq!((v["format"].as_str(), v["machine"].as_str()), (Some("6529-sm-vectors/1"), Some("finality")));
    let cases = list(&v["cases"]);
    assert_eq!(v["version"], 4);
    assert_eq!(cases.len(), 83);
    for id in ["run/silent-joiners-honest", "run/silent-joiners-fork", "run/dormant", "run/past-the-window"] {
        assert!(cases.iter().any(|c| c["id"] == id), "{id}");
    }
    let mut by: BTreeMap<String, usize> = BTreeMap::new();
    let mut failed = Vec::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let k = if c["kind"] == "run" { "run".to_string() } else { c["fn"].as_str().unwrap().to_string() };
        *by.entry(k).or_default() += 1;
        let got = if c["kind"] == "run" { run(c) } else { function(c) };
        if let Err(e) = got {
            failed.push(format!("{id}: {e}"));
        }
    }
    assert!(failed.is_empty(), "{} of 83 differ:\n{}", failed.len(), failed.join("\n"));
    let want: BTreeMap<String, usize> =
        [("justified", 33), ("epoch", 12), ("totals", 13), ("count", 8), ("checkpoints", 7), ("run", 10)]
            .into_iter()
            .map(|(k, n)| (k.to_string(), n))
            .collect();
    assert_eq!(by, want);
}
