//! CHAIN-SPEC 7.5's fold (move 4, E5), the parts its
//! vectors state per unit and per account, through `daily`'s fold
//! functions: vectors `foldWalk` (own, move, later, linked, twoWalks),
//! `foldTheft` and `ownFold` (ownPassed, ownRejoin, offRoster). Each log's
//! whole replay, block by block, is the section 7 Model's
//! (`spec_settle.rs`); this file pins what each unit and each account
//! show:
//! - per account, the walk against the walks of a day each: paid and held
//!   adding up to the same, unit for unit, the paid part within 7.4's
//!   closed-form bound; and each mutation the vector runs, refused;
//! - every unit of the dropped key's bucket: what it settles and whether
//!   and where it folds, from `fold_into` and `key_unit`;
//! - every exact fold's settles around the move, from `linked_fold`,
//!   `own_next_day` and `own_fold`, and the moved part's release over its
//!   days after the fold, from `linked_passed`, to the base unit.

mod common;

use chain_econ::daily::work::Prices;
use chain_econ::daily::{
    fold_into, key_unit, linked_fold, linked_passed, off_unit, own_fold, own_next_day, DestPrep, FoldInto, FoldPlan,
    Folded, KeyFold, KeyUnit, OffUnit, OwnUnit, WalkAt, B32,
};
use chain_econ::vesting::Vesting;
use common::{exact, int};
use serde_json::Value;

/// The spec's vectors, every integer past 15 digits a decimal string.
fn seven() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    let v: Value = serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap();
    v["7"].clone()
}

fn b32(v: &Value) -> B32 {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..64).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect::<Vec<u8>>().try_into().unwrap()
}

const ZERO: B32 = [0; 32];

/// The day of N0 (`issuanceStartDay` of the logs' rule set), and the logs'
/// clock: four 6-hour slots a day.
const N0: u32 = 20_769;
fn day_of(slot: u64) -> u32 {
    N0 + (slot / 4) as u32
}

/// What an account holds besides what it was paid: each of its unvested
/// balances.
fn held(r: &Value) -> u128 {
    r.as_object().unwrap().iter().filter(|(k, _)| *k != "paid").map(|(_, v)| int(v)).sum()
}

/// Whether two results pay and hold the same per account, unit for unit,
/// the paid part within 7.4's closed-form bound (at most a 91st of a day's
/// release apart).
fn same_per_account(a: &Value, b: &Value, who: &[&str]) -> bool {
    who.iter().all(|w| {
        let (x, y) = (&a[*w], &b[*w]);
        let total = |r: &Value| r.get("paid").map_or(0, int) + held(r);
        let (px, py) = (x.get("paid").map_or(0, int), y.get("paid").map_or(0, int));
        total(x) == total(y) && px.abs_diff(py) <= 91
    })
}

/// foldWalk: each case's walk against the walks of a day each, per
/// account, with what the chain issued; each mutation refused. own and
/// move's (a fold inside the walk into the own bucket, a new bucket from
/// the walk's first day) overpays X; linked and twoWalks' (a fold into a
/// passed bucket waiting a walk) pays Z otherwise.
#[test]
fn the_walks_against_a_day_each() {
    let x = seven()["foldWalk"].clone();
    for case in ["own", "move", "later", "linked", "twoWalks"] {
        let c = &x[case];
        let (walk, daily) = (&c["walk"], &c["perDayWalks"]);
        assert!(same_per_account(walk, daily, &["X", "Z"]), "{case}");
        assert_eq!((&walk["issued"], &walk["finishedDay"]), (&daily["issued"], &daily["finishedDay"]), "{case}");
        match case {
            "own" | "move" => {
                let bad = &c["mutation"]["result"];
                let over = int(&bad["X"]["paid"]) - int(&daily["X"]["paid"]);
                assert_eq!(int(&c["mutation"]["overpaid"]), over, "{case}");
                assert!(over > 1_000_000_000_000_000_000, "{case}: the folded balance vested twice");
                assert!(!same_per_account(bad, daily, &["X", "Z"]), "{case}");
            }
            "linked" | "twoWalks" => {
                assert!(!same_per_account(&c["mutation"]["result"], daily, &["X", "Z"]), "{case}");
            }
            _ => assert!(c.get("mutation").is_none()),
        }
    }
}

/// Where a log's dropped key's bucket stands: the key, its account X, the
/// account that names it after the drop (none for `own`), the account X's
/// payouts reach from then (Z, when X's address binds to it, [L]), and the
/// day of its last weight under X.
struct Dropped {
    key: B32,
    x: B32,
    namer: Option<B32>,
    receiver: B32,
    last_day: u32,
}

fn dropped(log: &[Value]) -> Dropped {
    let (step, change) =
        log[1..].iter().find_map(|s| s.get("authorizationChanges").map(|c| (s, &c[0]))).expect("the drop");
    let key = b32(&change["keyId"]);
    let x = log[0]["initialAuthorization"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| b32(&a["keyId"]) == key)
        .map(|a| b32(&a["account"]))
        .unwrap();
    let namer = change["account"].as_str().map(|_| b32(&change["account"]));
    // [L] The binding in the drop's block makes Z, the namer, X's receiver.
    let bound = step.get("txs").and_then(|t| t.get("bound")).is_some();
    let receiver = if bound { namer.unwrap() } else { x };
    // The key's last weight under X: its blocks, and its votes by slot.
    let mut last_day = 0;
    for s in &log[1..] {
        let p = &s["proposer"];
        if b32(&p["keyId"]) == key && p["account"].as_str().is_some() && b32(&p["account"]) == x {
            last_day = last_day.max(int(&s["cycleDay"]) as u32);
        }
        for v in s["votes"].as_array().unwrap() {
            if b32(&v["keyId"]) == key && v["account"].as_str().is_some() && b32(&v["account"]) == x {
                last_day = last_day.max(day_of(int(&v["slot"]) as u64));
            }
        }
        assert_eq!(day_of(int(&s["slot"]) as u64), int(&s["cycleDay"]) as u32, "the logs' clock");
    }
    Dropped { key, x, namer, receiver, last_day }
}

/// The units of one account's buckets in a log, with the walk's first and
/// last days at each.
fn units_of<'a>(log: &'a [Value], account: &B32) -> Vec<(u32, u32, &'a Value)> {
    let (mut n, mut m) = (0, 0);
    let mut out = Vec::new();
    for s in &log[1..] {
        if let Some(st) = s.get("start") {
            n = int(&st["day"]) as u32;
            m = st.get("lastDay").map_or(n, |d| int(d) as u32);
        }
        for u in s.get("settle").and_then(|x| x.get("units")).and_then(Value::as_array).into_iter().flatten() {
            if b32(&u["account"]) == *account {
                out.push((n, m, u));
            }
        }
    }
    out
}

/// The moved part a fold unit shows, as `daily::fold` gave it.
fn moved(u: &Value) -> Folded {
    let f = &u["fold"];
    Folded { forfeited: int(&f["forfeited"]), unvested: int(&f["unvested"]), fees: int(&f["fees"]), forfeit_pool: 0 }
}

/// A unit's settle of the moved part after the fold, `foldSettled`: its
/// days, and its release to the base unit by `linked_passed`, nothing
/// forfeited (no incident in these logs), paid once with the moved fees.
fn check_passed(at: &str, u: &Value, plan: &FoldPlan) {
    let got = u.get("foldSettled").map(|fs| (int(&fs["days"][0]) as u32, int(&fs["days"][1]) as u32));
    assert_eq!(plan.passed, got, "{at}: the moved part's days");
    if let Some((lo, hi)) = plan.passed {
        let fs = &u["foldSettled"];
        let p = linked_passed(&moved(u), lo, hi, None, &Vesting::V1).unwrap();
        assert_eq!((p.released, p.forfeited, p.fees), (int(&fs["released"]), 0, int(&fs["fees"])), "{at}");
        let credits: u128 = fs["credits"].as_array().unwrap().iter().map(|c| int(&c["amount"])).sum();
        assert_eq!(p.payout(), Ok(credits), "{at}: paid once");
        assert_eq!(p.released + p.kept, moved(u).unvested, "{at}: no unit made or lost");
    }
}

/// Every unit of the dropped key's bucket (X, K) in every foldWalk log
/// and foldTheft's: what it settles and whether and where it folds, by
/// `fold_into` and `key_unit` from the bucket's first day, the day of its
/// last weight and the walk's last day. In own, move and later it folds
/// into X's own bucket, on its first day of the walk: `later`'s walk of
/// N0 to N0 + 1 settles it, as its last weight falls inside, and the next
/// walk folds it at once. [L] In linked and twoWalks it folds on the day
/// after its last weight, into Z's bucket of K, which the walk has passed:
/// it settles the day before, and the moved part's later days settle at
/// once. X's own bucket, its address bound to Z, folds into Z's own the
/// same exact way. Mutants: the fold to any namer (foldTheft's, which
/// `move` and `later` refuse), an own fold inside the walk, a linked fold
/// waiting a walk, the passed part at the next walk.
#[test]
fn every_unit_of_the_dropped_key() {
    let x = seven();
    let mut logs: Vec<(String, &Value)> = ["own", "move", "later", "linked", "twoWalks"]
        .iter()
        .map(|c| (c.to_string(), &x["foldWalk"][c]["log"]))
        .collect();
    logs.push(("foldTheft".into(), &x["foldTheft"]["log"]));
    let mut folds = 0;
    for (name, log) in logs {
        let log = log.as_array().unwrap();
        let d = dropped(log);
        assert_eq!(d.last_day, N0 + 1, "{name}");
        let into = fold_into(&d.x, d.namer.as_ref(), &d.receiver).unwrap();
        let linked = name == "linked" || name == "twoWalks";
        assert_eq!(matches!(into, FoldInto::Linked(_)), linked, "{name}");
        let mut cycle: Option<u32> = None;
        for (n, m, u) in units_of(log, &d.x) {
            let at = format!("{name}: walk {n} to {m}");
            if b32(&u["keyId"]) == ZERO {
                // [L] X's own bucket, its payouts reaching Z: an exact fold
                // on the walk's first day into Z's own, which the walk has
                // passed (Z is listed first).
                if let Some(f) = u.get("fold") {
                    assert!(linked, "{at}: only a bound address's own bucket folds");
                    assert_eq!((b32(&f["to"]), b32(&f["keyId"])), (d.receiver, ZERO), "{at}");
                    let next = own_next_day(None, Some(WalkAt { first: n, last: m, passed: true }), n - 1).unwrap();
                    check_passed(&at, u, &own_fold(next, n, None).unwrap());
                    folds += 1;
                }
                continue;
            }
            if b32(&u["keyId"]) != d.key {
                continue;
            }
            let first = cycle.map_or(n, |c| c + 1).max(n);
            let plan = key_unit(first, d.last_day, m, Some(into)).unwrap();
            let got = u.get("record").map(|r| {
                let c = int(&r["cycle"]) as u32;
                (r.get("firstDay").map_or(c, |f| int(f) as u32), c)
            });
            assert_eq!(plan.settle, got, "{at}: the days it settles");
            assert_eq!(plan.fold.is_some(), u.get("fold").is_some(), "{at}: whether it folds");
            if let Some(k) = plan.fold {
                let f = &u["fold"];
                let want = match k.into {
                    FoldInto::Own => (d.x, ZERO),
                    FoldInto::Linked(z) => (z, d.key),
                };
                assert_eq!((b32(&f["to"]), b32(&f["keyId"])), want, "{at}: where it folds");
                if linked {
                    check_passed(&at, u, &linked_fold(None, true, k.day, m).unwrap());
                } else {
                    assert_eq!(k.day, n, "{at}: into the own bucket on its first day, the walk's");
                }
                folds += 1;
            }
            if let Some((_, c)) = got {
                cycle = Some(c);
            }
        }
    }
    // later's fold, linked's and twoWalks' key folds and own folds.
    assert_eq!(folds, 7);
}

/// foldTheft: A drops key K, and B proves possession and names it. A's
/// balance stays A's, as walks of a day each leave it, and B's bucket of K
/// starts empty from its enrolment day, holding only what K earns under
/// B. The fold to K's namer would move A's balance to B (`BTakes`).
#[test]
fn a_key_does_not_take_its_old_accounts_balance() {
    let x = seven()["foldTheft"].clone();
    let walk = serde_json::json!({ "X": x["A"], "Z": x["B"] });
    assert!(same_per_account(&walk, &x["perDayWalks"], &["X", "Z"]));
    assert!(int(&x["mutation"]["BTakes"]) > 1_000_000_000_000_000_000);
    let d = dropped(x["log"].as_array().unwrap());
    let b = d.namer.unwrap();
    assert_ne!(b, d.x);
    assert_eq!(fold_into(&d.x, Some(&b), &d.receiver), Ok(FoldInto::Own), "the namer takes nothing");
    assert_eq!(d.receiver, d.x);
}

/// ownFold: an own bucket's exact fold, per unit and per account.
/// - ownPassed: X's own bucket folds into Z's, which the walk has passed:
///   the moved part's days after the fold settle at once and Z is paid
///   once (`own_fold`'s passed path).
/// - ownRejoin: Z's own bucket has pending days from a rejoin: they
///   settle first, so it vests the moved balance from the fold's day
///   only (its `dest`), by the closed form over those days.
/// - offRoster: the best-effort walk folds X's own bucket on its first
///   pending day, the moved part's days to finishedDay at once, within
///   7.4's bound of the daily steps.
///
/// Each mutation, the own fold as before, pays Z otherwise. Mutants: the
/// rejoin's days left unsettled, the passed part at the next walk.
#[test]
fn the_own_folds() {
    let x = seven()["ownFold"].clone();
    let v = Vesting::V1;
    for case in ["ownPassed", "ownRejoin"] {
        let c = &x[case];
        assert!(same_per_account(&c["walk"], &c["perDayWalks"], &["X", "Z"]), "{case}");
        assert!(!same_per_account(&c["mutation"]["result"], &c["perDayWalks"], &["X", "Z"]), "{case}");
        assert_eq!(b32(&c["foldUnit"]["keyId"]), ZERO, "{case}");
    }
    // ownPassed: the walk of N0 alone, Z passed and settled through N0 + 3
    // already, its next day N0 + 4.
    let u = &x["ownPassed"]["foldUnit"];
    let day = int(&u["settleDone"]) as u32;
    let fs = &u["foldSettled"];
    let last = int(&fs["days"][1]) as u32;
    let plan = own_fold(last + 1, day, Some(last)).unwrap();
    assert_eq!(plan.dest, DestPrep::None);
    check_passed("ownPassed", u, &plan);
    // ownRejoin: Z's own bucket last settled before its pending days; the
    // fold on the walk's first day settles them first.
    let u = &x["ownRejoin"]["foldUnit"];
    // destinationSettled is the pair its unit reports, record and credits
    // (7.5).
    let ds = &u["destinationSettled"]["record"];
    assert!(u["destinationSettled"]["credits"].is_array(), "the destination's credits");
    let (first, cycle) = (int(&ds["firstDay"]) as u32, int(&ds["cycle"]) as u32);
    let day = cycle + 1;
    let next = own_next_day(Some(first - 1), Some(WalkAt { first: day, last: day, passed: false }), day - 1).unwrap();
    let plan = own_fold(next, day, Some(first - 1)).unwrap();
    assert_eq!(plan, FoldPlan { dest: DestPrep::Settle { first, last: cycle }, passed: None });
    assert!(u.get("foldSettled").is_none());
    let found = int(&ds["released"]) + int(&ds["unvested"]);
    assert_eq!(v.vest_days(found, cycle - first + 1).released, int(&ds["released"]), "its pending days at once");
    assert_eq!((int(&ds["award"]), int(&ds["forfeited"])), (0, 0));
    // offRoster: the best-effort walk's fold on X's first pending day.
    let o = &x["offRoster"];
    let u = &o["foldUnit"];
    assert!(u["offRoster"].as_bool().unwrap());
    let fs = &u["foldSettled"];
    let (lo, fin) = (int(&fs["days"][0]) as u32, int(&fs["days"][1]) as u32);
    let (a, z) = (b32(&u["account"]), b32(&u["fold"]["to"]));
    assert_eq!(off_unit(&a, false, Some(lo - 2), fin, &z), Ok(OffUnit::FoldOwn { day: lo - 1, into: z }));
    let plan = own_fold(fin + 1, lo - 1, Some(fin)).unwrap();
    check_passed("offRoster", u, &plan);
    assert_eq!(u128::from(fin - lo + 1), int(&o["pendingDays"]));
    let r = int(&fs["released"]);
    let daily = int(&o["dailyReleased"]);
    assert_eq!(daily + int(&o["dailyLeft"]), moved(u).unvested);
    assert!(r.abs_diff(daily) <= u128::from(fin - lo + 1), "within 7.4's bound: {r} {daily}");
    assert!(!same_per_account(&o["mutation"]["result"], &o["result"], &["Z"]));
}

/// foldLog, keyFollowLog, creditDayLog and mergeLog, and [L] bindingLog
/// and foldReceiverLog: every fold unit's target and price. A dropped
/// key's bucket folds into its own account's own bucket, settling
/// nothing, except [L] into the bucket of the key under the account a
/// binding links it to; an own bucket whose payout reaches another account
/// folds into that account's own. Each fold's price is the unit's own
/// (`KeyUnit::work`, `OwnUnit::work`), with the block's shared reads on
/// its first unit and the account's turn on the unit that starts it; a
/// leaver after its fold is `OwnUnit::Leave`'s. foldLog's chunk under its
/// 12,500 budget runs two folds, 8,500 and 4,000. Mutant: a key fold into
/// the own bucket priced as a linked one.
#[test]
fn the_older_logs_folds() {
    let x = seven();
    let p = Prices::L;
    let mut priced = 0;
    for name in ["foldLog", "keyFollowLog", "creditDayLog", "mergeLog", "bindingLog", "foldReceiverLog"] {
        let linked = matches!(name, "bindingLog" | "foldReceiverLog");
        let log = x[name]["log"].as_array().unwrap();
        let (mut n, mut m) = (0, 0);
        for s in &log[1..] {
            if let Some(st) = s.get("start") {
                n = int(&st["day"]) as u32;
                m = st.get("lastDay").map_or(n, |d| int(d) as u32);
            }
            let units = s.get("settle").and_then(|x| x.get("units")).and_then(Value::as_array);
            let mut turn: Option<B32> = None;
            for (i, u) in units.into_iter().flatten().enumerate() {
                let a = b32(&u["account"]);
                let shared = if i == 0 { p.chunk() + p.range_day() * u64::from(m - n) } else { 0 };
                let started = if turn != Some(a) { p.account() } else { 0 };
                turn = Some(a);
                let own = b32(&u["keyId"]) == ZERO;
                let price = if let Some(f) = u.get("fold") {
                    assert!(u.get("record").is_none() && u.get("foldSettled").is_none(), "{name}");
                    let (to, key) = (b32(&f["to"]), b32(&f["keyId"]));
                    if own {
                        assert_ne!(to, a, "{name}: an own bucket folds into another account's");
                        Some(OwnUnit::Fold { into: to }.work(&p))
                    } else {
                        let into = if to == a {
                            assert_eq!(key, ZERO, "{name}: into the own bucket");
                            FoldInto::Own
                        } else {
                            assert!(linked, "{name}: a key fold leaves its account only by a link");
                            assert_eq!(key, b32(&u["keyId"]), "{name}: into the linked account's bucket of the key");
                            FoldInto::Linked(to)
                        };
                        Some(KeyUnit { settle: None, fold: Some(KeyFold { day: n, into }) }.work(&p))
                    }
                } else if u.get("leftUnsettled").and_then(Value::as_bool) == Some(true) {
                    Some(OwnUnit::Leave.work(&p))
                } else {
                    None
                };
                if let Some(price) = price {
                    assert_eq!(int(&u["work"]) as u64, shared + started + price, "{name} slot {}: unit {i}", s["slot"]);
                    priced += 1;
                }
                if u.get("accountDone").and_then(Value::as_bool) == Some(true) {
                    turn = None;
                }
            }
        }
    }
    // Fourteen folds and four leavers.
    assert_eq!(priced, 18);
    let six = x["foldLog"]["log"].as_array().unwrap()[1..].iter().find(|s| int(&s["slot"]) == 6).unwrap();
    let f = &six["settle"]["units"];
    assert_eq!((int(&f[0]["work"]), int(&f[1]["work"])), (8_500, 4_000));
}
