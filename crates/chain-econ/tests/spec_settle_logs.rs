//! CHAIN-SPEC section 7's logs (move 4), each replayed
//! whole through the section 7 model (`section7`), twice: with the
//! reference's money ported (`Port`) and with chain-econ's (`Src`), which
//! also asks chain-econ's own bookkeeping at each decision the model takes
//! (`section7::shadow`). Each step's start over its range, each unit of the
//! walk and of the best-effort walk, the cursor with its three ranges, the
//! pools, `issued`, the live FeeShares and every watched balance are
//! checked against the vector. Then each log's own statements: what each
//! account is paid and holds against the walks of a day each, the
//! mutation cases run on the model under the reference's switches, the
//! next payouts, and the parts of section 7 that are not logs.

mod common;
mod section7;

use std::collections::{BTreeMap, BTreeSet};

use chain_econ::daily;
use chain_tx::hash::keccak256;
use common::exact;
use section7::model::{holder, Bucket, Cursor, Mutant, OffWalk, Prices, State, UNVESTED, ZERO};
use section7::replay::{b32, cursor_json, int, log_rules, norm, r7, replay, run, Seen};
use section7::{Incident, Money, Port, Src, B32};
use serde_json::Value;

/// The spec's vectors, every integer past 15 digits a decimal string.
fn spec() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn seven() -> Value {
    spec()["7"].clone()
}

/// Every whole log of section 7, by its key and the case inside it.
const LOGS: [&str; 42] = [
    "feeShareLog",
    "settleLog",
    "incidentLog",
    "statusLog",
    "emptyStartLog",
    "accountChangeLog",
    "foldLog",
    "keyMoveLog",
    "foldReceiverLog",
    "creditDayLog",
    "keyFollowLog",
    "bindingLog",
    "mergeLog",
    "walkLog",
    "zeroWeightLog",
    "voteDayLog",
    "ruleChangeLog",
    "unnamedKeyLog",
    "slotLengthLog",
    "relistLog",
    "settleWriteLog",
    "midWalkIncidentLog",
    "firstDayJoinLog",
    "ownHeldStepLog",
    "v1SettleLog",
    "rangeWalk.log",
    "walkRange.joiners",
    "nextPayout",
    "offRosterLog",
    "offRosterOrder",
    "dustCloseLog",
    "leave",
    "foldTheft",
    "rejoin",
    "foldWalk.own",
    "foldWalk.move",
    "foldWalk.later",
    "foldWalk.linked",
    "foldWalk.twoWalks",
    "ownFold.ownPassed",
    "ownFold.ownRejoin",
    "ownFold.offRoster",
];

/// The log a name gives: section 7's key, or a case inside it.
fn log_of<'a>(seven: &'a Value, name: &str) -> &'a Value {
    name.split('.').fold(seven, |x, k| &x[k])
}

fn replay_all<M: Money>(m: &M) -> BTreeMap<&'static str, Seen> {
    let seven = seven();
    LOGS.iter().map(|name| (*name, replay(name, log_of(&seven, name), &seven, m))).collect()
}

/// A log replayed both ways, each step checked against the vector each
/// time and chain-econ's bookkeeping asked at each decision; the two runs'
/// units and payouts are alike. Returns the port's run.
fn both(name: &str, x: &Value, seven: &Value) -> Seen {
    let (p, s) = (replay(name, x, seven, &Port), replay(name, x, seven, &Src));
    assert_eq!((&p.units_log, &p.off_log, &p.paid), (&s.units_log, &s.off_log, &s.paid), "{name}");
    p
}

/// Every log's units and starts, both ways alike.
#[test]
fn the_logs_through_the_port() {
    let all = replay_all(&Port);
    for (name, s) in &all {
        assert!(s.starts > 0 && s.units > 0, "{name}");
    }
    let units: usize = all.values().map(|s| s.units).sum();
    let off: usize = all.values().map(|s| s.off_units).sum();
    let folds: usize = all.values().map(|s| s.folds).sum();
    assert_eq!((units, off, folds), (444, 58, 44));
}

#[test]
fn the_logs_through_chain_econ() {
    let all = replay_all(&Src);
    let units: usize = all.values().map(|s| s.units).sum();
    assert_eq!(units, 444);
}

/// 7.4 under vestRule 2's log (D181, `"7".linearVesting.log` in
/// draft A), made up block by block on the section 7 model as the
/// reference makes it, both ways: 538 blocks across A, every start from A,
/// settle and fold checked against the independent model as they run, and
/// against the vector the walk across A, the fold into a bucket holding
/// entries, every fold, D1's best-effort settles, the most entries each
/// bucket held, the picked days' starts, units, balances and issued, and
/// the final entries. The final app root is chain-exec's.
#[test]
fn the_linear_log() {
    let seven = seven();
    let x = &seven["linearVesting"]["log"];
    let runs = [
        ("port", section7::linear::linear_log(&Port, &seven)),
        ("chain-econ", section7::linear::linear_log(&Src, &seven)),
    ];
    for (name, run) in &runs {
        assert_eq!((run.blocks as u128, run.checks as u128), (int(&x["blocks"]), int(&x["modelChecks"])), "{name}");
        // The log meets none of the variants' shapes, as the reference's
        // model counts it (`MODEL_VARIANTS` meets them).
        let shapes: Vec<usize> = ["awardInside", "forfeitInRun", "crossStart"].iter().map(|k| run.shapes[k]).collect();
        assert_eq!(shapes, [0, 0, 0], "{name}: the log's shapes");
        // The conservation checks ran after every block, and on every list.
        assert!(run.conserved > run.blocks * 2, "{name}: {} conservation checks", run.conserved);
        assert_eq!(norm(&run.walk_across_a), norm(&x["walkAcrossA"]), "{name}: the walk across A");
        assert_eq!(norm(&run.fold_into_entries), norm(&x["foldIntoEntries"]), "{name}: the fold into entries");
        assert_eq!(norm(&Value::Array(run.folds.clone())), norm(&x["folds"]), "{name}: the folds");
        assert_eq!(
            norm(&Value::Array(run.off_roster_d1.clone())),
            norm(&x["offRosterD1"]),
            "{name}: D1 off the roster"
        );
        let across = run.off_roster_d1.iter().find(|u| {
            let r = &u["record"];
            r.get("firstDay").is_some_and(|f| int(f) < 20_779) && int(&r["cycle"]) >= 20_779
        });
        assert_eq!(across.map(norm), Some(norm(&x["offRosterAcrossA"])), "{name}: an off-roster settle across A");
        let most: serde_json::Map<String, Value> =
            run.most.iter().map(|(k, n)| (k.clone(), Value::from(*n as u64))).collect();
        assert_eq!(norm(&Value::Object(most)), norm(&x["mostEntries"]), "{name}: the most entries");
        let picked = x["settleStarts"].as_object().unwrap();
        assert_eq!(picked.len(), run.settle_starts.len(), "{name}");
        for (day, want) in picked {
            let mut want = want.clone();
            want.as_object_mut().unwrap().remove("appStateRoot");
            assert_eq!(norm(&run.settle_starts[day]), norm(&want), "{name}: {day}");
        }
        assert_eq!(norm(&run.final_entries), norm(&x["finalEntries"]), "{name}: the final entries");
    }
}

/// 7.4's shapes the linear log does not hold (the reference,
/// `vectors_linear.MODEL_VARIANTS`, which the reference's self-test runs
/// and the vectors don't carry), each a variant of the log made up on the
/// section 7 model both ways and checked block by block against the same
/// independent model, which reads what each unit and start did from the
/// trace: an award from A with later days in the same settle (a gap over
/// days 44 and 45); a walk's pool start across A with a pool to enter (A
/// on day 45, the walk taking days 43 to 45), checked from its first day
/// before A; and a forfeit after a settle's first day (C's step 2 day, 40,
/// inside a gap). Each variant meets its shape, every check passes, every
/// block conserves each asset, and the port and chain-econ make the same
/// checks. The checks and the shapes met are the reference's own
/// (`vectors_linear.linear_log(**kw)` per variant, run): (checks,
/// awardInside, forfeitInRun, crossStart).
#[test]
fn the_linear_log_model_variants() {
    let seven = seven();
    let want: BTreeMap<&str, (usize, usize, usize, usize)> =
        [("awardInside", (1_138, 3, 0, 0)), ("crossStart", (1_135, 0, 0, 1)), ("forfeitInRun", (1_138, 3, 2, 0))]
            .into_iter()
            .collect();
    for (shape, a_off, gap, cross) in section7::linear::MODEL_VARIANTS {
        let port = section7::linear::linear_log_at(&Port, &seven, a_off, gap, cross);
        let src = section7::linear::linear_log_at(&Src, &seven, a_off, gap, cross);
        for (name, run) in [("port", &port), ("chain-econ", &src)] {
            assert!(run.shapes[shape] > 0, "{shape}, {name}: the variant meets its shape");
            assert!(run.conserved > run.blocks * 2, "{shape}, {name}: {} conservation checks", run.conserved);
        }
        assert_eq!((port.blocks, port.checks, &port.shapes), (src.blocks, src.checks, &src.shapes), "{shape}");
        let met = (port.checks, port.shapes["awardInside"], port.shapes["forfeitInRun"], port.shapes["crossStart"]);
        assert_eq!(met, want[shape], "{shape}: the reference's checks and shapes");
        assert_eq!(norm(&port.final_entries), norm(&src.final_entries), "{shape}: the final entries");
    }
}

/// 7.4 under vestRule 2 across the switch to $6529 (D181, 3.6,
/// `"7".linearVesting.switchLog`), made up on the
/// section 7 model both ways: the entries live before the switch's block,
/// the step deleting every open FeeShare and ForfeitEntries with
/// FORFEIT_POOL at its price, the deletion's cursor, the deletion in one
/// block taking each bucket's VestEntries with its balance, and $6529's
/// entries from day S after. The final app root is chain-exec's.
///
/// Both ways here run on the section 7 model with chain-econ's switch
/// arithmetic under it, and chain-exec's replay of the log runs chain-econ
/// too, so the vector is the only independent check of the switch under
/// vestRule 2: what it gives (entries, prices, roots) is the reference's,
/// not ours.
#[test]
fn the_linear_switch_log() {
    let seven = seven();
    let x = &seven["linearVesting"]["switchLog"];
    for (name, run) in [
        ("port", section7::linear::switch_log(&Port, &seven)),
        ("chain-econ", section7::linear::switch_log(&Src, &seven)),
    ] {
        assert_eq!(int(&x["blocks"]), run.blocks as u128, "{name}");
        assert_eq!(norm(&run.before), norm(&x["beforeSwitch"]), "{name}: the entries before the switch");
        let (slot, step, cursor) = run.step.expect("a switch step");
        let st = &x["switchStep"];
        assert_eq!(u128::from(slot), int(&st["slot"]), "{name}");
        let want = &st["switch"];
        for k in ["work", "sharesDeleted", "burned", "fromDay"] {
            assert_eq!(norm(&step[k]), norm(&want[k]), "{name}: the step's {k}");
        }
        assert_eq!(cursor, common::switch_walk::cursor_of(&want["cursor"]), "{name}: the deletion's cursor");
        assert_eq!(norm(&run.pool_after_step), norm(&st["poolEntriesAfterStep"]), "{name}");
        assert_eq!(run.deletion_blocks as u128, int(&x["deletionBlocks"]), "{name}");
        assert_eq!(norm(&run.after), norm(&x["after"]), "{name}: the entries after the switch");
    }
}

/// Section 7's parts no test reads yet, each with the item that will
/// (the rc.17 fan-out): a part leaves this list only for a test.
const PENDING: [(&str, &str); 0] = [];

/// Each part of section 7's vectors has a test: the logs here, the rest
/// in spec_settle.rs, spec_vest_closed.rs and below, or is pending.
#[test]
fn every_part_is_read() {
    let x = seven();
    let mut names: BTreeSet<&str> = x.as_object().unwrap().keys().map(|k| k.as_str()).collect();
    for (part, _) in PENDING {
        assert!(names.remove(part), "{part}: pending, not in the vectors");
    }
    let mut read: BTreeSet<&str> = LOGS.iter().map(|n| n.split('.').next().unwrap()).collect();
    read.extend([
        // spec_settle.rs
        "systemAccounts",
        "work",
        "issuance",
        "split",
        "vesting",
        "creditFee",
        "creditBound",
        "creditDrain",
        "mergedRecipient",
        "logRules",
        "periodWrites",
        "startExclusion",
        // spec_vest_closed.rs
        "vestClosed",
        // chain-exec's src/awards/list_vectors.rs, and settleListRuns'
        // blocks in chain-exec's spec_awards.rs
        "intoWalkTie",
        "settleListRuns",
        // spec_linear.rs (its pure cases, record shape, prices and
        // mutations) and here (its log and switchLog); its schedules and its
        // budget's worst day are chain-tx's (3.2 at rule version 3)
        "linearVesting",
        // here
        "rangePeriodWrite",
        "v1ChurnDay",
        "switchRejoin",
        "switchWait",
        "lateFirstWeight",
    ]);
    assert!(PENDING.iter().all(|(p, _)| !read.contains(p)), "a part both read and pending");
    assert_eq!(names, read);
}

// ------------------------------------------------------- the accounts

/// vectors_settle's `_id` and `_addr`: a log's ids from their labels.
fn id(label: &str) -> B32 {
    keccak256(format!("P61 settle {label}").as_bytes())
}

fn addr(label: &str) -> B32 {
    let h = keccak256(format!("P61 settle address {label}").as_bytes());
    let mut w = ZERO;
    w[12..].copy_from_slice(&h[..20]);
    w
}

/// What an account is paid and holds after a run, as the vectors give it.
fn holdings(s: &Seen, a: &B32, keys: &[(&str, B32)]) -> Value {
    let st = s.state.as_ref().unwrap();
    let mut out = serde_json::Map::new();
    out.insert("paid".into(), Value::String(s.paid.get(a).copied().unwrap_or(0).to_string()));
    out.insert("ownUnvested".into(), Value::String(st.bal(UNVESTED, a).to_string()));
    for (name, k) in keys {
        out.insert((*name).into(), Value::String(st.bal(UNVESTED, &holder(a, k)).to_string()));
    }
    Value::Object(out)
}

/// vectors_settle's `_same_per_account`: paid and held alike, the paid
/// amounts within 7.4's closed-form bound of each other.
fn same_per_account(a: &Value, b: &Value, who: &[&str]) -> bool {
    let total = |r: &Value, w: &str| -> u128 { r[w].as_object().unwrap().values().map(int).sum() };
    who.iter().all(|w| total(a, w) == total(b, w) && int(&a[w]["paid"]).abs_diff(int(&b[w]["paid"])) <= 91)
}

/// foldWalk's case: X, Z and their keys (vectors_settle's `_fold_run`).
fn fold_walk_result(case: &str, s: &Seen) -> Value {
    let (x, k) = (addr("foldWalk X"), id("foldWalk k"));
    let z = if matches!(case, "linked" | "twoWalks") { id("foldWalk Z principal") } else { addr("foldWalk Z") };
    let st = s.state.as_ref().unwrap();
    serde_json::json!({
        "X": holdings(s, &x, &[("keyUnvested", k)]),
        "Z": holdings(s, &z, &[("keyUnvested", k), ("ownKeyUnvested", id("foldWalk kz"))]),
        "issued": st.issued.to_string(),
        "finishedDay": st.cursor.finished_day.to_string(),
    })
}

/// 7.5's fold against walks of a day each, per account (vector
/// `foldWalk`): each account's paid and held amounts are those of the
/// walks of a day each, its paid amount within the closed form's bound.
/// Each mutation, run on the model under the reference's switch, gives
/// the vector's result and fails that check: a fold inside the walk into
/// the own bucket with a new bucket from the walk's first day overpays X,
/// and a fold into a passed bucket waiting a walk shifts Z's payouts.
#[test]
fn the_fold_walks() {
    let seven = seven();
    for case in ["own", "move", "later", "linked", "twoWalks"] {
        let name = format!("foldWalk.{case}");
        let x = log_of(&seven, &name);
        let s = both(&name, x, &seven);
        let walk = fold_walk_result(case, &s);
        assert_eq!(norm(&walk), norm(&x["walk"]), "{name}");
        assert!(same_per_account(&walk, &x["perDayWalks"], &["X", "Z"]), "{name}");
        let mutant = match case {
            "own" | "move" => Mutant { fold_in_walk: true, enroll_at_walk: true, ..Mutant::default() },
            "linked" | "twoWalks" => Mutant { fold_waits: true, ..Mutant::default() },
            _ => continue,
        };
        let bad = fold_walk_result(case, &run(&name, x, &seven, &Port, mutant));
        let want = &x["mutation"]["result"];
        for who in ["X", "Z"] {
            assert_eq!(norm(&bad[who]), norm(&want[who]), "{name}: the mutation's {who}");
        }
        assert!(!same_per_account(&bad, &x["perDayWalks"], &["X", "Z"]), "{name}: the mutation is caught");
        if let Some(over) = x["mutation"].get("overpaid") {
            assert_eq!(int(&bad["X"]["paid"]) - int(&x["perDayWalks"]["X"]["paid"]), int(over), "{name}");
        }
    }
}

/// foldTheft: A drops K and B names it. A keeps what K earned, B's bucket
/// of K starts empty, as walks of a day each pay; the mutation, the fold
/// to the key's namer, moves A's balance to B.
#[test]
fn the_fold_theft() {
    let seven = seven();
    let x = &seven["foldTheft"];
    let s = both("foldTheft", x, &seven);
    let walk = fold_walk_result("move", &s);
    assert_eq!(norm(&walk["X"]), norm(&x["A"]));
    assert_eq!(norm(&walk["Z"]), norm(&x["B"]));
    assert!(same_per_account(&walk, &x["perDayWalks"], &["X", "Z"]));
    let stolen = fold_walk_result(
        "move",
        &run("foldTheft", x, &seven, &Port, Mutant { fold_to_namer: true, ..Mutant::default() }),
    );
    let held = |r: &Value| int(&r["Z"]["paid"]) + int(&r["Z"]["keyUnvested"]);
    assert_eq!(held(&stolen) - held(&walk), int(&x["mutation"]["BTakes"]));
}

/// ownFold [L]: an own bucket's fold, exact, per account.
#[test]
fn the_own_folds() {
    let seven = seven();
    let (x, z, kz) = (addr("ownFold X"), id("ownFold Z principal"), id("ownFold kz"));
    let result = |s: &Seen| {
        let st = s.state.as_ref().unwrap();
        serde_json::json!({
            "X": holdings(s, &x, &[]),
            "Z": holdings(s, &z, &[("keyUnvested", kz)]),
            "issued": st.issued.to_string(),
            "finishedDay": st.cursor.finished_day.to_string(),
        })
    };
    let fold_unit = |s: &Seen| -> Value {
        let units: Vec<&Value> = s
            .units_log
            .iter()
            .chain(&s.off_log)
            .map(|(_, u)| u)
            .filter(|u| u["keyId"] == section7::model::hex(&ZERO) && u.get("fold").is_some())
            .collect();
        assert_eq!(units.len(), 1);
        units[0].clone()
    };
    for case in ["ownPassed", "ownRejoin"] {
        let name = format!("ownFold.{case}");
        let v = log_of(&seven, &name);
        let s = both(&name, v, &seven);
        let walk = result(&s);
        assert_eq!(norm(&walk), norm(&v["walk"]), "{name}");
        assert!(same_per_account(&walk, &v["perDayWalks"], &["X", "Z"]), "{name}");
        assert_eq!(norm(&fold_unit(&s)), norm(&v["foldUnit"]), "{name}");
        let bad = result(&run(&name, v, &seven, &Port, Mutant { fold_waits: true, ..Mutant::default() }));
        assert_eq!(norm(&bad["Z"]), norm(&v["mutation"]["result"]["Z"]), "{name}: the mutation");
        assert!(!same_per_account(&bad, &v["perDayWalks"], &["X", "Z"]), "{name}: the mutation is caught");
    }
    // offRoster: the best-effort walk folds X's bucket on its first pending
    // day; the moved part's later days settle at once within 7.4's bound.
    let v = &seven["ownFold"]["offRoster"];
    let (x, z) = (addr("ownFold off X"), id("ownFold off Z principal"));
    let s = both("ownFold.offRoster", v, &seven);
    let u = fold_unit(&s);
    assert_eq!(norm(&u), norm(&v["foldUnit"]));
    let res = &v["result"];
    let st = s.state.as_ref().unwrap();
    assert_eq!(int(&res["Z"]["paid"]), s.paid[&z]);
    assert_eq!(int(&res["Z"]["ownUnvested"]), st.bal(UNVESTED, &z));
    assert_eq!(int(&res["X"]["ownUnvested"]), st.bal(UNVESTED, &x));
    let fs = &u["foldSettled"];
    let left = int(&u["fold"]["unvested"]) - int(&fs["released"]) - int(&fs["forfeited"]);
    let (dl, j) = (int(&v["dailyLeft"]), int(&v["pendingDays"]));
    assert!(left + 1 >= dl && left <= dl + (j - 1).min(91), "7.4's bound: {left} against {dl}");
    let bad = run("ownFold.offRoster", v, &seven, &Port, Mutant { fold_waits: true, ..Mutant::default() });
    assert_eq!(int(&v["mutation"]["result"]["Z"]["paid"]), bad.paid.get(&z).copied().unwrap_or(0));
    assert!(bad.paid.get(&z).copied().unwrap_or(0) + 1_000_000_000_000_000_000 < s.paid[&z]);
}

/// leave: X leaves with its own bucket unsettled, and the best-effort walk
/// pays it. To the same finished day X is paid and holds the same under
/// walks of a day each and under the earlier rule, which settled the own
/// bucket in the walk first.
#[test]
fn the_leave() {
    let seven = seven();
    let v = &seven["leave"];
    let (x, k) = (b32(&v["account"]), b32(&v["keyId"]));
    let s = both("leave", v, &seven);
    let got = holdings(&s, &x, &[("keyUnvested", k)]);
    for want in ["result", "perDayWalks", "earlierRule"] {
        assert_eq!(norm(&got), norm(&v[want]), "{want}");
    }
    assert_eq!(s.state.as_ref().unwrap().cursor.finished_day, int(&v["finishedDay"]) as u32);
    let slot = int(&v["leaveSlot"]) as u64;
    let left: Vec<&Value> =
        s.units_log.iter().filter(|(_, u)| u.get("leftUnsettled").is_some()).map(|(_, u)| u).collect();
    assert_eq!(left.len(), 1);
    assert_eq!(norm(left[0]), norm(&v["leaveUnit"]));
    assert!(s.units_log.iter().any(|(sl, u)| *sl == slot && u == left[0]));
    let first_off = s.off_log.iter().find(|(_, u)| b32(&u["account"]) == x && u.get("record").is_some()).unwrap();
    assert_eq!(norm(&first_off.1), norm(&v["firstOffRosterUnit"]));
    let earlier = run("leave", v, &seven, &Port, Mutant { leave_settles: true, ..Mutant::default() });
    assert_eq!(norm(&holdings(&earlier, &x, &[("keyUnvested", k)])), norm(&v["earlierRule"]));
}

/// rangeWalk: a 20-day gap, one walk of twenty days, every bucket's days
/// walked at most once and in order, and what the units issue what the
/// starts' splits issue. Its mutation, the finish a day short and each
/// unit from the walk's first day, walks the vector's bucket days twice.
#[test]
fn the_range_walk() {
    let seven = seven();
    let x = &seven["rangeWalk"];
    let coverage = |s: &Seen| {
        let mut cov: BTreeMap<(String, String), Vec<u32>> = BTreeMap::new();
        for (_, u) in &s.units_log {
            let Some(rec) = u.get("record") else { continue };
            let first = rec.get("firstDay").map_or(int(&rec["cycle"]), int) as u32;
            let key = (
                u["account"].as_str().unwrap().trim_start_matches("0x").to_string(),
                u["keyId"].as_str().unwrap().trim_start_matches("0x").to_string(),
            );
            cov.entry(key).or_default().extend(first..=int(&rec["cycle"]) as u32);
        }
        cov
    };
    let s = both("rangeWalk.log", &x["log"], &seven);
    for days in coverage(&s).values() {
        assert!(days.windows(2).all(|w| w[0] < w[1]), "{days:?}");
    }
    let issued: u128 = s.units_log.iter().filter_map(|(_, u)| u.get("record")).map(|r| int(&r["issued"])).sum();
    assert_eq!(issued, s.state.as_ref().unwrap().issued);
    let bad = run("rangeWalk.log", &x["log"], &seven, &Port, Mutant { finish_short: true, ..Mutant::default() });
    let mut twice: BTreeSet<(String, String, u32)> = BTreeSet::new();
    for ((a, k), days) in coverage(&bad) {
        for d in &days {
            if days.iter().filter(|e| *e == d).count() > 1 {
                twice.insert((a.clone(), k.clone(), *d));
            }
        }
    }
    let want: BTreeSet<(String, String, u32)> = x["mutation"]["bucketDaysWalkedTwice"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (t[0].as_str().unwrap().to_string(), t[1].as_str().unwrap().to_string(), int(&t[2]) as u32))
        .collect();
    assert_eq!(twice, want);
}

/// walkRange: day N0's walk takes A, B and C, its range; J and K, listed
/// while it runs, wait for N0 + 1's. The mutation, a walk that takes every
/// account listed while it runs, walks them on N0.
#[test]
fn the_walk_range() {
    let seven = seven();
    let v = &seven["walkRange"]["joiners"];
    let who: BTreeMap<B32, String> =
        v["accounts"].as_object().unwrap().iter().map(|(n, a)| (b32(a), n.clone())).collect();
    let day_n0 = |s: &Seen| -> Vec<String> {
        let starts: Vec<u64> = s.after.iter().filter(|(_, st)| st.cursor.day == 20_769).map(|(sl, _)| *sl).collect();
        let (from, to) = (starts[0], s.after.iter().find(|(_, st)| st.cursor.day > 20_769).map_or(u64::MAX, |x| x.0));
        let set: BTreeSet<String> = s
            .units_log
            .iter()
            .filter(|(sl, _)| *sl >= from && *sl < to)
            .map(|(_, u)| who[&b32(&u["account"])].clone())
            .collect();
        set.into_iter().collect()
    };
    let s = both("walkRange.joiners", v, &seven);
    let want: Vec<String> =
        v["dayN0Walk"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
    assert_eq!(day_n0(&s), want);
    let bad = run("walkRange.joiners", v, &seven, &Port, Mutant { no_range: true, ..Mutant::default() });
    let want: Vec<String> =
        v["mutation"]["dayN0Walk"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
    assert_eq!(day_n0(&bad), want);
}

/// A list of accounts L0 up with the cursor's day, next and ends, for the
/// removal cases.
fn listed(n: usize, label: &str, day: u32, next: u32, ends: (u32, u32, u32), shadow: bool) -> (State, Vec<B32>) {
    let mut s = State { shadow, ..State::default() };
    let ids: Vec<B32> = (0..n).map(|k| id(&format!("{label}{k}"))).collect();
    for a in &ids {
        s.list_account(*a);
    }
    s.cursor = Cursor { day, next, walk_end: ends.0, prev_day_end: ends.1, day_end: ends.2, ..s.cursor };
    (s, ids)
}

/// 7.3, 7.5's enrolment by a late vote (`lateFirstWeight`, the network
/// draft C; the draft rules lines 46652-46654 and 47346-47349): on
/// N0 + 1, B proposes and is listed, and C's key, with no bucket yet, votes
/// for a slot of N0. That late vote is C's first weight: C joins the list
/// after B, and its earlier day brings it into dayEnd's range, at B's
/// place. C's authorization then drops the key, and the next walks fold
/// its key bucket and send C to the off-roster list, which unlists it.
/// Replayed both ways, every block checked; after slot 4 and at the end
/// each listed account's place and SettleAccount index are the vector's,
/// so no two accounts name one index (its mutation, ENROLL_STALE_INDEX,
/// writes C's record back with the index from before the move).
#[test]
fn the_late_first_weight_log() {
    let seven = seven();
    let x = &seven["lateFirstWeight"];
    let s = both("lateFirstWeight", x, &seven);
    assert!(s.starts > 0 && s.units > 0 && s.off_units > 0, "two walks and the off-roster list");
    let acct = |l: &Value| b32(&x["accounts"][l.as_str().unwrap()]);
    let places = |slot: u64, want: &Value, at: &str| {
        let st = &s.after.iter().find(|(t, _)| *t == slot).unwrap_or_else(|| panic!("{at}: no block at slot {slot}")).1;
        let want = want.as_array().unwrap();
        assert_eq!(st.cursor.accounts as usize, want.len(), "{at}: the list's length");
        for p in want {
            let (place, a) = (int(&p["place"]) as u32, acct(&p["account"]));
            assert_eq!(int(&p["index"]) as u32, place, "{at}: the vector's index is its place");
            assert_eq!(st.settle_at[&place], a, "{at}: place {place}");
            assert_eq!(st.settle_account[&a].0, place, "{at}: the SettleAccount index at place {place}");
        }
    };
    places(4, &x["placesAfterSlot4"], "after slot 4");
    let last = s.after.last().unwrap().0;
    places(last, &x["placesAtEnd"], "at the end");
    assert_eq!(
        (x["mutation"]["switch"].as_str(), x["mutation"]["caughtBy"].as_str()),
        (Some("ENROLL_STALE_INDEX"), Some("each listed account's index is its place"))
    );
}

/// walkRange's seven removals, each keeping every range exact, through
/// the model and chain-econ's `unlist`.
#[test]
fn the_unlist_cases() {
    let seven = seven();
    for c in seven["walkRange"]["unlist"].as_array().unwrap() {
        let at = c["name"].as_str().unwrap();
        let e = &c["endsBefore"];
        let before = c["before"].as_array().unwrap();
        for shadow in [false, true] {
            let ends = (int(&e["walkEnd"]) as u32, int(&e["prevDayEnd"]) as u32, int(&e["dayEnd"]) as u32);
            let (mut s, ids) =
                listed(before.len(), "unlist L", int(&c["day"]) as u32, int(&c["next"]) as u32, ends, shadow);
            let gone: usize = c["removed"].as_str().unwrap()[1..].parse().unwrap();
            s.unlist(ids[gone]);
            let got: Vec<String> = (0..s.cursor.accounts)
                .map(|i| format!("L{}", ids.iter().position(|a| *a == s.settle_at[&i]).unwrap()))
                .collect();
            let want: Vec<String> =
                c["after"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
            assert_eq!(got, want, "{at}");
            let a = &c["endsAfter"];
            assert_eq!(
                (s.cursor.walk_end, s.cursor.prev_day_end, s.cursor.day_end),
                (int(&a["walkEnd"]) as u32, int(&a["prevDayEnd"]) as u32, int(&a["dayEnd"]) as u32),
                "{at}"
            );
        }
    }
}

/// offRosterOrder: the best-effort walk's pass, and a removal below `next`
/// that keeps the pass's taken part taken.
#[test]
fn the_off_roster_order() {
    let seven = seven();
    let v = &seven["offRosterOrder"];
    let s = both("offRosterOrder", v, &seven);
    let names: BTreeMap<B32, String> =
        ["A", "B", "C", "D"].iter().map(|n| (addr(&format!("offOrder {n}")), n.to_string())).collect();
    let last_slot = s.off_log.last().unwrap().0;
    let units: Vec<Value> = s
        .off_log
        .iter()
        .filter(|(sl, _)| *sl == last_slot)
        .map(|(_, u)| {
            serde_json::json!({ "account": names[&b32(&u["account"])], "settled": u.get("record").is_some(),
                "passed": u.get("passed").is_some(), "closed": u.get("closed").is_some() })
        })
        .collect();
    assert_eq!(Value::Array(units), v["units"]);
    let ow = s.state.as_ref().unwrap().off_walk;
    let w = &v["walkAfter"];
    assert_eq!((ow.count, ow.next, ow.left), (int(&w["count"]) as u32, int(&w["next"]) as u32, int(&w["left"]) as u32));
    let r = &v["removal"];
    for shadow in [false, true] {
        let mut st = State { shadow, ..State::default() };
        let ws: Vec<B32> = (0..5).map(|i| addr(&format!("offOrder W{i}"))).collect();
        for (i, a) in ws.iter().enumerate() {
            st.off_at.insert(i as u32, *a);
            st.off_account.insert(*a, i as u32 + 1);
        }
        st.off_walk = OffWalk { count: 5, next: int(&r["next"]) as u32, left: 0 };
        let gone: usize = r["removed"].as_str().unwrap()[1..].parse().unwrap();
        st.remove_off_roster(ws[gone]);
        let got: Vec<String> = (0..st.off_walk.count)
            .map(|i| format!("W{}", ws.iter().position(|a| *a == st.off_at[&i]).unwrap()))
            .collect();
        let want: Vec<String> =
            r["after"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().to_string()).collect();
        assert_eq!((got, st.off_walk.next), (want, int(&r["nextAfter"]) as u32));
    }
}

/// dustCloseLog: twenty off-roster own buckets in one best-effort walk.
/// Each at or below vestDust releases all, loses its record and leaves the
/// list; the dust released, the credit fees and what is left add up to
/// what the buckets held.
#[test]
fn the_dust_close() {
    let seven = seven();
    let v = &seven["dustCloseLog"];
    let s = both("dustCloseLog", v, &seven);
    let st = s.state.as_ref().unwrap();
    let zs: Vec<B32> = (0..20).map(|i| addr(&format!("dust Z{i}"))).collect();
    let paid: u128 = zs.iter().map(|z| s.paid.get(z).copied().unwrap_or(0)).sum();
    let left: u128 = zs.iter().map(|z| st.bal(UNVESTED, z)).sum();
    let held: u128 = v["amounts"].as_array().unwrap().iter().map(int).sum();
    assert_eq!((paid, int(&v["charged"]), left), (int(&v["paid"]), 0, int(&v["left"])));
    assert_eq!(paid + left, held, "the dust is conserved");
    let closed = s.off_log.iter().filter(|(_, u)| u.get("closed").is_some()).count();
    assert_eq!(closed, 10);
    for z in &zs[..10] {
        assert!(!st.off_account.contains_key(z) && !st.bucket.contains_key(&(*z, ZERO)));
    }
}

/// rejoin: an off-roster account's 301 pending days paid at its next
/// settle by the closed form at 1,500 RU, within 7.4's bound of the daily
/// steps.
#[test]
fn the_rejoin() {
    let seven = seven();
    let v = &seven["rejoin"];
    let s = both("rejoin", v, &seven);
    let u = s.units_log.iter().map(|(_, u)| u).find(|u| u["record"].get("firstDay").is_some()).unwrap();
    assert_eq!(norm(&u["record"]), norm(&v["record"]));
    let rec = &v["record"];
    let j = int(&v["pendingDays"]) as u32;
    assert_eq!(int(&rec["cycle"]) - int(&rec["firstDay"]) + 1, u128::from(j));
    // The daily steps over the same days.
    let vest = r7(&log_rules(&seven).0, (7, 1_350)).vest;
    let mut u0 = int(&rec["released"]) + int(&rec["unvested"]);
    let start = u0;
    for _ in 0..j {
        u0 -= section7::port::release(vest, u0);
    }
    assert_eq!((start - u0, u0), (int(&v["dailyReleased"]), int(&v["dailyLeft"])));
    let closed = int(&rec["unvested"]);
    assert!(closed + 1 >= u0 && closed <= u0 + u128::from(j - 1).min(vest.divisor), "7.4's bound");
    // Its unit's price: the turn, the settled bucket and the closed form.
    let p = Prices::L;
    assert_eq!(p.account + p.bucket + p.closed_form, int(&v["unitWork"]) as u64);
    assert!(int(&u["work"]) as u64 >= int(&v["unitWork"]) as u64);
}

/// next_payout at the vectors' points (`nextPayout`, `offRosterLog`), from
/// the state after each block, through the model and chain-econ's.
#[test]
fn the_next_payouts() {
    let seven = seven();
    let check = |name: &str, x: &Value, cases: &Value, who: &dyn Fn(&str) -> B32| {
        let s = both(name, x, &seven);
        let rules = log_rules(&seven);
        let r = r7(&rules.0, rules.1);
        for c in cases.as_array().unwrap() {
            let after = int(&c["after"]) as u64;
            let st = &s.after.iter().find(|(sl, _)| *sl == after).unwrap().1;
            let a = who(c["account"].as_str().unwrap());
            let got = st.next_payout(&r, &Prices::L, &a).unwrap();
            for k in ["day", "firstDay", "lastDay", "expected"] {
                assert_eq!(norm(&got[k]), norm(&c[k]), "{name}: {} after slot {after}: {k}", c["account"]);
            }
            // chain-econ's estimate from the same state.
            let place = match (st.settle_account.get(&a), st.off_account.get(&a)) {
                (Some(sa), _) => daily::ListPlace::Settle { index: sa.0 },
                (None, Some(p)) => daily::ListPlace::OffRoster { index: p - 1 },
                _ => panic!("on no list"),
            };
            let c_ = section7::shadow::cursor(st);
            let ow = st.off_walk;
            let pace = st.off_roster_pace(&r, &Prices::L) as u32;
            let np = daily::next_payout(
                &c_,
                place,
                st.bucket.get(&(a, ZERO)).map(|b| b.cycle),
                (ow.count, ow.next, ow.left),
                pace,
            );
            assert_eq!(
                (np.day, np.first_day, np.last_day, np.expected),
                (int(&c["day"]) as u32, int(&c["firstDay"]) as u32, int(&c["lastDay"]) as u32, c["expected"] == true),
                "{name}: chain-econ's next_payout"
            );
        }
    };
    let np = &seven["nextPayout"];
    check("nextPayout", np, &np["cases"], &|n| b32(&np["accounts"][n]));
    let off = &seven["offRosterLog"];
    let zs = off["accounts"]["Z"].as_array().unwrap().clone();
    check("offRosterLog", off, &off["nextPayout"], &|n| match n {
        "X" => b32(&off["accounts"]["X"]),
        z => b32(&zs[z[1..].parse::<usize>().unwrap() - 1]),
    });
}

/// rangePeriodWrite: 7.2's write during a walk of four days whose start
/// read N at step 2 and N + 1 to N + 3 uncovered. A step 3 write from
/// N + 4 joins it, so the walk's units read all four days at step 3.
#[test]
fn the_range_period_write() {
    let x = &seven()["rangePeriodWrite"];
    let rec = &x["record"];
    let (n, m) = (int(&x["walk"]["day"]) as u32, int(&x["walk"]["lastDay"]) as u32);
    let mut s = State { cursor: Cursor { day: n, ..Cursor::default() }, settle_range: Some(m), ..State::default() };
    assert_eq!((s.open_day(), s.unfinished_day(None)), (int(&x["o"]) as u32, int(&x["u"]) as u32));
    let a = id("range period A");
    // The record the start read: N at step 2, from the record's fromDay.
    let first = Incident { from_day: int(&rec["fromDay"]) as u32, to_day: n, step: 2, ..Incident::default() };
    s.incident.insert(a, first);
    let steps = |s: &State| -> Vec<u128> { (n..=m).map(|d| u128::from(s.incident_step(&a, d))).collect() };
    assert_eq!(steps(&s), x["before"].as_array().unwrap().iter().map(int).collect::<Vec<_>>());
    s.write_period(a, s.open_day(), int(&rec["toDay"]) as u32, int(&rec["step"]) as u8);
    assert_eq!(steps(&s), x["after"].as_array().unwrap().iter().map(int).collect::<Vec<_>>());
    assert_eq!(s.incident(&a), section7::replay::incident_of(rec));
    // chain-econ's write from the same o and u.
    let src = daily::Incident { from_day: first.from_day, to_day: n, step: 2, ..daily::Incident::default() };
    let got = src.with_period(s.open_day(), n, s.open_day(), int(&rec["toDay"]) as u32, 3).unwrap();
    assert_eq!((got.from_day, got.to_day, got.step), (s.incident(&a).from_day, s.incident(&a).to_day, 3));
}

/// v1ChurnDay: 3.2's W(1) measured. Each steady walk, less each block's
/// shared reads and resumed turn, is at most three seats at
/// `schedule.seat_walk`'s 143,100; the two mutations, three accounts a
/// seat, pass it. The model's figures at rule version 1's prices, the
/// port's and chain-econ's.
#[test]
fn the_v1_churn_day() {
    let x = &seven()["v1ChurnDay"];
    let (p, q) = (Prices::V1, daily::work::Prices::V1);
    let seats = int(&x["seats"]) as u64;
    let shared = p.chunk + p.account;
    assert_eq!((shared, q.chunk() + q.account()), (int(&x["blockSharedWork"]) as u64, shared));
    // Key churn: a turn, the fold of the key left the day before, the key
    // bucket that pays, the own bucket paying what folded and the closed
    // form for a rejoin's pending days.
    let pays = p.bucket + p.mode + p.credit;
    let key_churn = p.account + p.fold + pays + pays + p.closed_form;
    // Account churn: the day before's account, its turn, its fold and its
    // leave; the day's, its turn, its key bucket and its own paying a
    // rejoin's days by the closed form.
    let account_churn = (p.account + p.fold + p.leave) + (p.account + pays + pays + p.closed_form);
    let model = &x["model"];
    assert_eq!(
        (key_churn, account_churn, account_churn.max(key_churn)),
        (int(&model["keyChurn"]) as u64, int(&model["accountChurn"]) as u64, int(&model["seat"]) as u64)
    );
    // The same from chain-econ's table.
    let q_pays = q.settled() + q.mode_read() + q.credit();
    let q_key = q.account() + q.fold() + q_pays + q_pays + q.closed_form();
    let q_account = (q.account() + q.fold() + q.leave()) + (q.account() + q_pays + q_pays + q.closed_form());
    assert_eq!((q_key, q_account), (key_churn, account_churn), "chain-econ's prices");
    let seat = int(&model["seat"]) as u64;
    for c in x["cases"].as_array().unwrap() {
        let walks = c["walks"].as_array().unwrap();
        let steady =
            walks.iter().map(|w| (int(&w["work"]) as u64 - int(&w["blocks"]) as u64 * shared) / seats).max().unwrap();
        assert_eq!(steady, int(&c["seatWork"]) as u64, "{c}");
        assert!(steady <= seat);
    }
    for mu in x["mutations"].as_array().unwrap() {
        assert!(int(&mu["seatWork"]) as u64 > seat, "{mu}");
    }
}

/// switchRejoin, section 7's part (the deletion is 3.6's): an off-roster
/// account whose key earns while a switch's deletion runs rejoins the
/// settle's list and keeps its off-roster place; the mutation, which
/// removes the place at once, leaves the list a place short.
#[test]
fn the_switch_rejoin() {
    let x = &seven()["switchRejoin"];
    for (mutant, want) in [(false, &x["keepsPlace"]), (true, &x["mutation"])] {
        for shadow in [false, true] {
            let mut s = State { switch_under_way: true, shadow: shadow && !mutant, ..State::default() };
            s.mutant.off_drops_place = mutant;
            let ids: Vec<B32> = (0..3).map(|i| id(&format!("switch rejoin {i}"))).collect();
            for (i, a) in ids.iter().enumerate() {
                s.off_at.insert(i as u32, *a);
                s.off_account.insert(*a, i as u32 + 1);
                s.bucket.insert((*a, ZERO), Bucket { cycle: 1, ..Bucket::default() });
            }
            s.off_walk = OffWalk { count: 3, next: 0, left: 0 };
            s.list_account(ids[0]);
            let w = &want["offWalkAfterRejoin"];
            assert_eq!(
                (s.off_walk.count, s.off_walk.next, s.off_walk.left),
                (int(&w["count"]) as u32, int(&w["next"]) as u32, int(&w["left"]) as u32)
            );
        }
    }
}

/// switchWait, 7.5's exception: no walk starts while CurrencySwitch
/// exists, and the deletion's 18,500 RU an off-roster account at rule
/// version 1's prices delays day S's payouts by the days the vector gives.
#[test]
fn the_switch_wait() {
    let x = &seven()["switchWait"];
    assert_eq!(x["noWalkWhileUnderWay"], true);
    let unit = int(&x["v1UnitRu"]);
    assert_eq!(unit, u128::from(Prices::V1.chunk), "a deletion unit at rule version 1's shared-read price");
    assert_eq!(unit, u128::from(daily::work::Prices::V1.chunk()), "chain-econ's");
    let room = int(&x["v1BlockRoom"]);
    for (n, days) in x["extraDays"].as_object().unwrap() {
        let n: u128 = n.parse().unwrap();
        // days = n x unit / (room x 2,880 blocks), to two places.
        let hundredths = (n * unit * 100 * 2 + room * 2_880) / (room * 2_880 * 2);
        assert_eq!(format!("{}.{:02}", hundredths / 100, hundredths % 100), days.to_string(), "{n}");
    }
}

/// v1SettleLog's own statements, rule version 1's: the idle key bucket
/// keeps its index and lastDay with the day's values, the walk stops
/// inside an account with its credits copied, and X's turn is 119,400 RU.
#[test]
fn the_v1_settle_log() {
    let seven = seven();
    let v = &seven["v1SettleLog"];
    let (before, after) = (&v["idleBucketBefore"], &v["idleBucketAfter"]);
    for f in ["index", "lastDay"] {
        assert_eq!(before[f], after[f], "{f}");
    }
    for f in ["award", "released", "fees", "forfeited", "charged"] {
        assert_eq!(int(&after[f]), 0, "{f}");
    }
    assert_eq!(int(&after["cycle"]), int(&v["cursorMidAccount"]["day"]));
    let s = both("v1SettleLog", v, &seven);
    let mid = s.after.iter().map(|(_, st)| st).find(|st| st.cursor.buckets_left == 1).unwrap();
    assert_eq!(norm(&cursor_json(mid)), norm(&v["cursorMidAccount"]));
    let p = Prices::V1;
    let pays = p.bucket + p.mode + p.credit;
    assert_eq!(int(&v["xTurnWork"]) as u64, p.account + pays + p.fold + pays);
    let q = daily::work::Prices::V1;
    let q_pays = q.settled() + q.mode_read() + q.credit();
    assert_eq!(int(&v["xTurnWork"]) as u64, q.account() + q_pays + q.fold() + q_pays, "chain-econ's prices");
    assert_eq!(int(&v["xTurnWork"]), 119_400);
}

// ------------------------------------- 7.2's writes during a walk, draft E

/// A log with the stand-in write of its block at `slot` left out, the
/// step it held kept: 7.2's write logs' twins (vectors_settle.py's
/// `write=False`).
fn without_write(x: &Value, slot: u64) -> Value {
    let mut t = x.clone();
    let mut found = false;
    for b in t["log"].as_array_mut().unwrap()[1..].iter_mut() {
        if int(&b["slot"]) as u64 == slot {
            let held = b["txs"].get("heldStep").cloned();
            assert!(b["txs"].get("write").is_some(), "slot {slot}: the write");
            b["txs"] = serde_json::json!({});
            if let Some(h) = held {
                b["txs"]["heldStep"] = h;
            }
            found = true;
        }
    }
    assert!(found);
    t
}

/// A run's settle units with a record, as (slot, account, keyId, record).
fn unit_records(s: &Seen) -> Vec<(u64, B32, B32, Value)> {
    s.units_log
        .iter()
        .filter(|(_, u)| u.get("record").is_some())
        .map(|(sl, u)| (*sl, b32(&u["account"]), b32(&u["keyId"]), u["record"].clone()))
        .collect()
}

/// The units of a run in the blocks at `slots`.
fn units_in(s: &Seen, slots: std::ops::RangeInclusive<u64>) -> Vec<(u64, B32, B32, Value)> {
    unit_records(s).into_iter().filter(|u| slots.contains(&u.0)).collect()
}

/// The record of (a, k)'s unit among `units`, the one unit it has.
fn record_of(units: &[(u64, B32, B32, Value)], a: B32, k: B32) -> Value {
    let mut it = units.iter().filter(|u| u.1 == a && u.2 == k);
    let r = it.next().expect("a unit of the bucket").3.clone();
    assert!(it.next().is_none(), "one unit of the bucket");
    r
}

/// The state after the block at `slot`.
fn state_at(s: &Seen, slot: u64) -> State {
    s.after.iter().find(|(sl, _)| *sl == slot).expect("a block at the slot").1.clone()
}

/// The block at `slot` of a log.
fn block_at(x: &Value, slot: u64) -> &Value {
    x["log"].as_array().unwrap()[1..].iter().find(|b| int(&b["slot"]) as u64 == slot).expect("a block at the slot")
}

/// The units' issued, returned and forfeited.
fn sums(units: &[(u64, B32, B32, Value)]) -> (u128, u128, u128) {
    let sum = |f: &str| units.iter().map(|u| int(&u.3[f])).sum();
    (sum("issued"), sum("returned"), sum("forfeited"))
}

fn src_split(s: &section7::Split) -> daily::AwardSplit {
    daily::AwardSplit { amount: s.amount, total: s.total, cut_remainder: s.cut_remainder, cut_key: s.cut_key }
}

/// The twin run of a log, its write at `slot` left out, on the port.
fn twin(name: &str, x: &Value, seven: &Value, slot: u64) -> Seen {
    section7::replay::run(name, &without_write(x, slot), seven, &Port, Mutant { twin: true, ..Mutant::default() })
}

/// midWalkIncidentLog (the reference, 7.2 and 7.5, the draft rules lines
/// 46512-46542 and 47160-47166): a walk of N0 + 1 to N0 + 3, one unit a block.
/// The start counted X's weight absent on N0 + 1 and present on N0 + 2;
/// after the walk's first unit a write from N0 + 4 at step 1 joins X's
/// period, which then covers N0 + 2 and N0 + 3. Replayed both ways above;
/// here its own statements:
/// - X's key bucket takes no award: its share of N0 + 2 that the start
///   split, the vector's `unpaidForX`, read from the start's DaySplits and
///   the day's KeyDay, is never issued and stays in FORFEIT_POOL; the twin
///   run without the write pays it to X (`twinAwardForX`);
/// - C's units are the same in both runs, and C's shares of N0 + 2 are
///   within a unit of each split of a start that read N0 + 2 as covered
///   (`cSharesDayTwo`);
/// - the walk issues and returns what its units pay, C's alone;
/// - N0 + 3's Q was released from the pool less X's Q share, less than
///   daily settles would offer (`laterDayQ`).
#[test]
fn the_mid_walk_incident_log() {
    let seven = seven();
    let x = &seven["midWalkIncidentLog"];
    let (c, xa) = (b32(&x["accounts"]["C"]), b32(&x["accounts"]["X"]));
    let (kc, kx) = (b32(&x["keys"]["C"]), b32(&x["keys"]["X"]));
    let run = both("midWalkIncidentLog", x, &seven);
    let tw = twin("midWalkIncidentLog", x, &seven, 18);
    let (rw, tw) = (units_in(&run, 18..=21), units_in(&tw, 18..=21));
    assert_eq!((rw.len(), tw.len()), (4, 4), "a unit a block");
    let unpaid = &x["unpaidForX"];
    let (d2, xd, xq) = (int(&unpaid["day"]) as u32, int(&unpaid["issue"]), int(&unpaid["return"]));
    let n0 = d2 - 2;
    let start = &block_at(x, 18)["start"];
    assert_eq!((int(&start["day"]) as u32, int(&start["lastDay"]) as u32), (n0 + 1, n0 + 3));
    // What the start split for N0 + 2, read before X's unit, from its
    // DaySplits, and the day's KeyDays before the walk.
    let sp = state_at(&run, 18).day_splits[&d2].0;
    let before = state_at(&run, 9);
    let shares = |k: B32| -> [u128; 4] {
        let kd = before.key_day[&(d2, k)];
        let ws = [kd.blocks, kd.votes, kd.blocks, kd.votes];
        std::array::from_fn(|i| daily::share(&src_split(&sp[i]), &k, ws[i]).unwrap())
    };
    let xs = shares(kx);
    assert_eq!((xs[0] + xs[1], xs[2] + xs[3]), (xd, xq), "X's share of N0 + 2 that the start split");
    assert!(xd > 0 && xq > 0);
    let rx = record_of(&rw, xa, kx);
    assert_eq!((int(&rx["award"]), int(&rx["issued"]), int(&rx["forfeited"])), (0, 0, 0), "X's key bucket");
    let tx = record_of(&tw, xa, kx);
    assert_eq!((int(&tx["issued"]), int(&tx["returned"])), (xd, xq), "the twin pays X the share");
    assert_eq!(int(&tx["award"]), int(&x["twinAwardForX"]));
    for k in [kc, ZERO] {
        assert_eq!(record_of(&rw, c, k), record_of(&tw, c, k), "C's units, with or without the write");
    }
    // C's shares of N0 + 2, and those of a start that had read it as
    // covered for X.
    let cs = shares(kc);
    let kd = before.key_day[&(d2, kc)];
    for (i, name) in ["proposerIssue", "voterIssue", "proposerReturn", "voterReturn"].into_iter().enumerate() {
        let wc = [kd.blocks, kd.votes][i % 2];
        let alone = daily::make_split(sp[i].amount, &[(kc, wc)], sp[i].total).unwrap();
        let would = daily::share(&alone, &kc, wc).unwrap();
        let want = &x["cSharesDayTwo"][name];
        assert_eq!((cs[i], would), (int(&want["share"]), int(&want["ifCoveredAtStart"])), "{name}");
        assert!(cs[i].abs_diff(would) <= 1, "{name}");
    }
    // The walk issues and returns what its units pay, C's alone.
    let (issued, returned, forfeited) = sums(&rw);
    let after = state_at(&run, 21);
    assert_eq!(forfeited, 0, "step 1 forfeits nothing");
    assert_eq!(after.issued, before.issued + issued);
    assert_eq!(after.forfeit_pool, before.forfeit_pool - returned);
    assert_eq!(after.cursor.finished_day, n0 + 3);
    // N0 + 3's Q: released by the start from the pool less every share it
    // split, X's included; daily settles would not count X's.
    let q = &x["laterDayQ"];
    let q3 = int(&start["days"][2]["returned"]);
    assert_eq!((int(&q["day"]) as u32, q3), (n0 + 3, int(&q["start"])));
    let pool0 = before.forfeit_pool;
    assert_eq!(q3, chain_econ::vesting::release(pool0 - returned - xq));
    assert_eq!(int(&q["dailySettles"]), chain_econ::vesting::release(pool0 - returned));
    assert!(q3 < int(&q["dailySettles"]), "less is offered, never more");
}

/// firstDayJoinLog (draft D, 7.2 and 7.5, the draft rules):
/// the walk's first day newly covered between the start and the account's
/// first unit. X's own bucket has settled to N0 - 3, so u is N0 - 2; X's
/// period, N0 - 5 to N0 - 2 at step 1, leaves X present at N0's start.
/// After the walk's first unit a write of N0 + 2 to N0 + 30 at step 2 joins
/// it, covering N0. X's first unit reads step 2 and holds it: its key
/// bucket forfeits its 91 and takes no award, its share of N0 unpaid; its
/// own bucket forfeits its 50 on N0 - 2, a pending day the join raised to
/// step 2. The twin without the write pays the share and forfeits nothing.
#[test]
fn the_first_day_join_log() {
    let seven = seven();
    let x = &seven["firstDayJoinLog"];
    let (c, xa) = (b32(&x["accounts"]["C"]), b32(&x["accounts"]["X"]));
    let (kc, kx) = (b32(&x["keys"]["C"]), b32(&x["keys"]["X"]));
    let e = 10u128.pow(18);
    let run = both("firstDayJoinLog", x, &seven);
    let tw = twin("firstDayJoinLog", x, &seven, 6);
    assert_eq!((state_at(&run, 8).cursor.step, state_at(&tw, 8).cursor.step), (2, 0), "X's first unit's step");
    let (rw, tw) = (units_in(&run, 6..=9), units_in(&tw, 6..=9));
    let unpaid = &x["unpaidForX"];
    let (n0, xd, xq) = (int(&unpaid["day"]) as u32, int(&unpaid["issue"]), int(&unpaid["return"]));
    let rx = record_of(&rw, xa, kx);
    assert_eq!((int(&rx["award"]), int(&rx["issued"]), int(&rx["forfeited"])), (0, 0, 91 * e));
    assert_eq!(int(&record_of(&rw, xa, ZERO)["forfeited"]), 50 * e, "X's own bucket, on N0 - 2");
    let tx = record_of(&tw, xa, kx);
    assert_eq!((int(&tx["issued"]), int(&tx["returned"]), int(&tx["forfeited"])), (xd, xq, 0));
    assert_eq!(int(&tx["award"]), int(&x["twinAwardForX"]));
    assert_eq!(int(&record_of(&tw, xa, ZERO)["forfeited"]), 0);
    for k in [kc, ZERO] {
        assert_eq!(record_of(&rw, c, k), record_of(&tw, c, k), "C's units, with or without the write");
    }
    let (issued, returned, forfeited) = sums(&rw);
    let (before, after) = (state_at(&run, 4), state_at(&run, 9));
    assert_eq!(forfeited, 141 * e);
    assert_eq!(after.issued, before.issued + issued);
    assert_eq!(after.forfeit_pool, before.forfeit_pool - returned + forfeited);
    assert_eq!(after.cursor.finished_day, n0);
}

/// ownHeldStepLog (draft D, 7.5, the draft rules): an own
/// bucket with pending days takes the walk's first day at the step held.
/// X's own bucket has settled to N0 - 3 and X's period is N0 to N0 + 3 at
/// step 1. X's first unit holds step 1; a write of N0 + 2 to N0 + 10 at
/// step 2 then joins the period, N0 to N0 + 10 at step 2. X's own bucket
/// reads N0 - 2 and N0 - 1 by its Incident, uncovered, and N0 by the step
/// held: it forfeits nothing, its record the twin's without the write.
/// Under the mutation OWN_FIRST_DAY_FRESH, N0 from the Incident, it
/// forfeits what is left on N0, the vector's `ownForfeited`, on the port
/// and on chain-econ (`Src`), whose `forfeit_day` the replay runs.
#[test]
fn the_own_held_step_log() {
    let seven = seven();
    let x = &seven["ownHeldStepLog"];
    let xa = b32(&x["accounts"]["X"]);
    let kx = b32(&x["keys"]["X"]);
    let run = both("ownHeldStepLog", x, &seven);
    let txs = &block_at(x, 8)["txs"];
    assert_eq!(int(&txs["heldStep"]), 1);
    assert_eq!(state_at(&run, 8).cursor.step, 1, "the step held at the write");
    let tw = twin("ownHeldStepLog", x, &seven, 8);
    let (rw, tw) = (units_in(&run, 6..=9), units_in(&tw, 6..=9));
    let own = record_of(&rw, xa, ZERO);
    assert_eq!(int(&own["forfeited"]), 0, "N0 at the step held");
    assert_eq!(own, record_of(&tw, xa, ZERO), "as without the write");
    assert_eq!(int(&record_of(&rw, xa, kx)["forfeited"]), 0);
    let m = &x["mutation"];
    assert_eq!(m["name"], "OWN_FIRST_DAY_FRESH");
    let fresh = Mutant { own_first_day_fresh: true, ..Mutant::default() };
    for bad in [
        section7::replay::run("ownHeldStepLog", x, &seven, &Port, fresh),
        section7::replay::run("ownHeldStepLog", x, &seven, &Src, fresh),
    ] {
        let mown = record_of(&units_in(&bad, 6..=9), xa, ZERO);
        assert_eq!(int(&mown["forfeited"]), int(&m["ownForfeited"]), "the mutation forfeits the own bucket on N0");
        assert!(int(&mown["forfeited"]) > 0);
    }
}
