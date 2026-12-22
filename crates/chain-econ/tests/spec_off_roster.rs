//! CHAIN-SPEC 7.5's leavers and off-roster list
//! (move 4, E6), the parts its vectors state per unit and per account,
//! through `daily`'s off-roster functions: vectors `offRosterOrder`,
//! `leave`, `dustCloseLog`, `rejoin` and `offRosterLog` (its nextPayout is
//! 7.4's `next_payout`, pinned elsewhere). Each log's whole replay, block
//! by block, is the section 7 Model's (`spec_settle.rs`); this file pins
//! what each unit and each account show:
//! - every best-effort unit's price, from `OffUnit::work` and the payout
//!   it makes, under rule set L's prices, which the logs' rule set takes;
//! - every best-effort settle's record: its last day `finishedDay`, its
//!   days the closed form's (`Vesting::vest_days`), released and kept
//!   adding up to the balance it found;
//! - the list's order through a pass (`OffRosterWalk`), from the
//!   records the log starts with, and a removal below `next`;
//! - the leaver's unit, the dust close and the rejoin's long pending days.

mod common;

use std::collections::BTreeMap;

use chain_econ::daily::{
    close_account, dust_closes, off_unit, own_unit, work::Prices, Close, OffMoves, OffRosterWalk, OffUnit, OwnUnit, B32,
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

fn b32(h: &str) -> B32 {
    let h = h.trim_start_matches("0x");
    (0..64).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect::<Vec<u8>>().try_into().unwrap()
}

/// `n` hex digits of `s` from `at`.
fn hx(s: &str, at: usize, n: usize) -> u128 {
    u128::from_str_radix(&s[at..at + n], 16).unwrap()
}

/// The records a log starts with that the list reads: OffRosterAt by
/// index, OffRosterWalk, each own Bucket's `cycle` and each holder's
/// UNVESTED balance (holder kind 3).
#[derive(Default)]
struct Start {
    at: BTreeMap<u32, B32>,
    walk: OffRosterWalk,
    own_cycle: BTreeMap<B32, u32>,
    unvested: BTreeMap<B32, u128>,
}

fn start_of(log: &Value) -> Start {
    let mut s = Start::default();
    for r in log[0]["initialRecords"].as_array().unwrap() {
        let (k, v) = (r["stateKey"].as_str().unwrap(), r["valueBytes"].as_str().unwrap());
        let (k, v) = (&k[2..], &v[2..]);
        match &k[..4] {
            // 0x091D OffRosterAt (uint32 i) = (bytes32 account)
            "091d" => {
                s.at.insert(hx(k, 4, 8) as u32, b32(&v[8..72]));
            }
            // 0x091F OffRosterWalk = (count, next, left)
            "091f" => {
                s.walk =
                    OffRosterWalk { count: hx(v, 8, 8) as u32, next: hx(v, 16, 8) as u32, left: hx(v, 24, 8) as u32 };
            }
            // 0x0916 Bucket (account, keyId) = (index, lastDay, cycle, ...)
            "0916" if k[68..132].bytes().all(|c| c == b'0') => {
                s.own_cycle.insert(b32(&k[4..68]), hx(v, 24, 8) as u32);
            }
            // 0x0901 Balance (holderKind, holder, assetId) = (amount)
            "0901" if &k[4..6] == "03" => {
                s.unvested.insert(b32(&k[6..70]), hx(v, 8, 32));
            }
            _ => {}
        }
    }
    s
}

/// What a best-effort unit's payout adds to its price: the mode's read and
/// one credit for each credit it makes, when it pays (1.13, 7.5's table).
fn payout_work(p: &Prices, u: &Value) -> u64 {
    let credits = u.get("credits").and_then(Value::as_array).map_or(0, |c| c.len() as u64);
    if credits == 0 {
        0
    } else {
        p.mode_read() + credits * p.credit()
    }
}

/// A best-effort unit as the log shows it: passed over, left, or settled.
fn kind_of(u: &Value) -> OffUnit {
    if u.get("passed").and_then(Value::as_bool) == Some(true) {
        return OffUnit::Pass;
    }
    if u.get("left").and_then(Value::as_bool) == Some(true) {
        return OffUnit::Leave;
    }
    let r = &u["record"];
    let last = int(&r["cycle"]) as u32;
    let first = r.get("firstDay").map_or(last, |d| int(d) as u32);
    OffUnit::Settle { first, last }
}

/// Every best-effort unit of every log that has one: its price from
/// `OffUnit::work` and its payout, a settle's last day `finishedDay` with
/// the closed form over its days, released and kept adding up to what it
/// found, no fees and no forfeit. Mutant: `off_block` charged on every
/// unit, not the block's first alone.
#[test]
fn every_best_effort_unit() {
    let x = seven();
    let (p, v) = (Prices::L, Vesting::V1);
    let logs: [(&str, &Value); 5] = [
        ("offRosterOrder", &x["offRosterOrder"]["log"]),
        ("leave", &x["leave"]["log"]),
        ("dustCloseLog", &x["dustCloseLog"]["log"]),
        ("offRosterLog", &x["offRosterLog"]["log"]),
        ("rejoin", &x["rejoin"]["log"]),
    ];
    let mut seen = BTreeMap::new();
    for (name, log) in logs {
        let mut n = 0;
        for step in &log.as_array().unwrap()[1..] {
            let Some(walk) = step.get("offRosterWalk") else { continue };
            let fin = int(&step["settleCursor"]["finishedDay"]) as u32;
            let mut total = 0;
            for (i, u) in walk["units"].as_array().unwrap().iter().enumerate() {
                let kind = kind_of(u);
                let mut want = kind.work(&p, i == 0) + payout_work(&p, u);
                if let OffUnit::Settle { first, last } = kind {
                    let r = &u["record"];
                    assert_eq!(last, fin, "{name}: a unit settles through finishedDay");
                    assert_eq!((int(&r["award"]), int(&r["fees"]), int(&r["forfeited"])), (0, 0, 0), "{name}");
                    let found = int(&r["released"]) + int(&r["unvested"]);
                    let days = last - first + 1;
                    assert_eq!(v.vest_days(found, days).released, int(&r["released"]), "{name}: {days} days");
                    if days > 1 {
                        want += p.closed_form();
                    }
                }
                assert_eq!(int(&u["work"]) as u64, want, "{name} slot {}: unit {i}", step["slot"]);
                total += want;
                n += 1;
            }
            assert_eq!(int(&walk["work"]) as u64, total, "{name}: the block's walk");
        }
        seen.insert(name, n);
    }
    let want: BTreeMap<&str, usize> =
        [("offRosterOrder", 4), ("leave", 5), ("dustCloseLog", 20), ("offRosterLog", 18), ("rejoin", 0)].into();
    assert_eq!(seen, want);
}

/// Applies a removal's moves to a list by index.
fn apply(list: &mut Vec<B32>, m: &OffMoves) {
    for mv in m.moves.iter().flatten() {
        list[mv.to as usize] = list[mv.from as usize];
    }
    assert_eq!(m.deleted as usize, list.len() - 1);
    list.pop();
}

/// offRosterOrder: at offRosterSettleDays 1, the pass over [A, B, C, D]
/// after day N0's walk finishes. A closes, D, the list's last, takes its
/// place, which the pass has not taken, so the walk takes it next and
/// passes over it without counting; then B and C, and the pass ends at
/// the list's end, `walkAfter`. Replayed from the log's own OffRosterAt
/// and OffRosterWalk through `top_up`, `off_unit`, `remove`, `advance` and
/// `unit_done`. And the removal below `next` in a list of five. Mutants:
/// the plain swap removal, a strict pass-over, and `left` not counted.
#[test]
fn the_pass_keeps_its_order() {
    let x = seven()["offRosterOrder"].clone();
    let log = &x["log"];
    let s = start_of(log);
    let mut list: Vec<B32> = (0..s.walk.count).map(|i| s.at[&i]).collect();
    assert_eq!(list.len(), 4);
    let mut w = s.walk;
    // Day N0's walk finishes in slot 6: the top-up at offRosterSettleDays 1.
    w.top_up(1).unwrap();
    assert_eq!((w.next, w.left), (0, 4));
    let step = &log[2];
    let fin = int(&step["settleCursor"]["finishedDay"]) as u32;
    let units = step["offRosterWalk"]["units"].as_array().unwrap();
    let mut labels = BTreeMap::new();
    for (i, label) in ["A", "B", "C", "D"].iter().enumerate() {
        labels.insert(list[i], *label);
    }
    let mut order = Vec::new();
    for u in units {
        assert!(w.may_take());
        let a = list[w.next as usize];
        assert_eq!(a, b32(u["account"].as_str().unwrap()), "the walk takes the account at next");
        order.push(labels[&a]);
        let left_before = w.left;
        let kind = off_unit(&a, false, s.own_cycle.get(&a).copied(), fin, &a).unwrap();
        assert_eq!(kind, kind_of(u), "{}", labels[&a]);
        if let OffUnit::Settle { .. } = kind {
            let r = &u["record"];
            let closes = dust_closes(int(&r["unvested"]), int(&r["fees"]), 0);
            assert_eq!(closes, u.get("closed").and_then(Value::as_bool) == Some(true), "{}: the close", labels[&a]);
            if closes {
                let next = w.next;
                apply(&mut list, &w.remove(next).unwrap());
            } else {
                w.advance().unwrap();
            }
        } else {
            w.advance().unwrap();
        }
        w.unit_done(left_before, kind.counted()).unwrap();
    }
    assert_eq!(order, ["A", "D", "B", "C"]);
    let after = &x["walkAfter"];
    assert_eq!(
        w,
        OffRosterWalk {
            count: int(&after["count"]) as u32,
            next: int(&after["next"]) as u32,
            left: int(&after["left"]) as u32,
        }
    );
    assert!(!w.may_take(), "the pass waits for the next finish");
    // The removal below `next`: W0 leaves a list of five with the walk at
    // 3, and the last account the pass took, W2, takes its place.
    let r = &x["removal"];
    let names: Vec<String> = r["before"].as_array().unwrap().iter().map(|n| n.as_str().unwrap().into()).collect();
    let mut list: Vec<B32> = (0..names.len()).map(|i| [i as u8 + 1; 32]).collect();
    let mut w = OffRosterWalk { count: 5, next: int(&r["next"]) as u32, left: 5 };
    let gone = names.iter().position(|n| n == r["removed"].as_str().unwrap()).unwrap();
    apply(&mut list, &w.remove(gone as u32).unwrap());
    let after: Vec<&str> = list.iter().map(|b| names[usize::from(b[0]) - 1].as_str()).collect();
    let want: Vec<&str> = r["after"].as_array().unwrap().iter().map(|n| n.as_str().unwrap()).collect();
    assert_eq!((after, w.next), (want, int(&r["nextAfter"]) as u32));
}

/// leave: X's list holds only its own bucket at its own unit, so it goes
/// to the off-roster list unsettled at a leaver's price, and the
/// best-effort walk pays it from there: to the same finished day, as
/// walks of a day each pay it and as the earlier rule did. Mutant: the
/// leaver settled in the walk, which `own_unit` would give as Settle.
#[test]
fn the_leaver() {
    let x = seven()["leave"].clone();
    let p = Prices::L;
    let a = b32(x["account"].as_str().unwrap());
    for f in ["paid", "ownUnvested", "keyUnvested"] {
        assert_eq!(x["result"][f], x["perDayWalks"][f], "{f}: as walks of a day each");
        assert_eq!(x["result"][f], x["earlierRule"][f], "{f}: as the earlier rule");
    }
    let u = &x["leaveUnit"];
    assert_eq!(b32(u["account"].as_str().unwrap()), a);
    assert_eq!(b32(u["keyId"].as_str().unwrap()), [0; 32]);
    assert!(u["leftUnsettled"].as_bool().unwrap() && u["offRoster"].as_bool().unwrap());
    assert!(u.get("record").is_none(), "nothing settled");
    // Its own unit, after its folded key bucket's unit took the account's
    // turn in the block: the leaver's price alone.
    let n = 20_773;
    assert_eq!(own_unit(&a, &a, 1, n, n), Ok(OwnUnit::Leave));
    assert_eq!(int(&u["work"]) as u64, OwnUnit::Leave.work(&p));
    assert_eq!(close_account(1, true), Ok(Close::OffRoster));
    // The first best-effort unit: the leaver's one pending day, what the
    // fold moved into its own bucket released by the daily step, paid to
    // its address.
    let f = &x["firstOffRosterUnit"];
    let r = &f["record"];
    let found = int(&r["released"]) + int(&r["unvested"]);
    let cycle = int(&r["cycle"]) as u32;
    assert_eq!(off_unit(&a, false, Some(cycle - 1), cycle, &a), Ok(OffUnit::Settle { first: cycle, last: cycle }));
    assert_eq!(Vesting::V1.release(found), int(&r["released"]));
    let credits = f["credits"].as_array().unwrap();
    assert_eq!(credits.len(), 1);
    assert_eq!(int(&credits[0]["amount"]), int(&r["released"]));
    let work = OffUnit::Settle { first: cycle, last: cycle }.work(&p, true) + p.mode_read() + p.credit();
    assert_eq!(int(&f["work"]) as u64, work);
}

/// dustCloseLog (offRosterSettleDays 1, offRosterWorkBps 10,000): twenty
/// own buckets at and below vestDust and above it. Each at or below
/// releases whole, holds nothing and closes, its account leaving the list
/// in that unit; each above releases a 91st and stays. The dust is paid
/// as release: what was paid and what is left add up to the amounts, no
/// unit lost. Mutant: no close (`dust_closes` false). The unit test
/// refuses a close that ignores the claimable.
#[test]
fn the_dust_close() {
    let x = seven()["dustCloseLog"].clone();
    let v = Vesting::V1;
    let amounts: Vec<u128> = x["amounts"].as_array().unwrap().iter().map(int).collect();
    assert_eq!(amounts.len(), 20);
    let total: u128 = amounts.iter().sum();
    assert_eq!(int(&x["paid"]) + int(&x["left"]), total, "no unit lost");
    assert_eq!(int(&x["charged"]), 0);
    let s = start_of(&x["log"]);
    let units: Vec<&Value> = x["log"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|st| st.get("offRosterWalk"))
        .flat_map(|w| w["units"].as_array().unwrap())
        .collect();
    let (mut paid, mut left) = (0, 0);
    for u in units {
        let a = b32(u["account"].as_str().unwrap());
        let r = &u["record"];
        let (released, kept) = (int(&r["released"]), int(&r["unvested"]));
        let found = s.unvested[&a];
        assert_eq!(released + kept, found, "released and kept are what it held");
        assert_eq!(released, v.release(found));
        let closed = u.get("closed").and_then(Value::as_bool) == Some(true);
        assert_eq!(closed, dust_closes(kept, int(&r["fees"]), 0));
        assert_eq!(closed, found <= v.dust(), "closed exactly when at or below vestDust");
        assert_eq!(u.get("accountRemoved").and_then(Value::as_bool) == Some(true), closed);
        paid += released;
        left += kept;
    }
    assert_eq!((paid, left), (int(&x["paid"]), int(&x["left"])));
}

/// rejoin: an off-roster account whose own bucket was last settled 301
/// days before gains a bucket and rejoins the settle's list, and its next
/// walk pays the pending days at once by the closed form, at a flat
/// 1,500 RU, within 7.4's bound of the daily steps (the vector's
/// `dailyReleased` and `dailyLeft`). Mutant: the own bucket's settle
/// priced as a fold.
#[test]
fn the_rejoin() {
    let x = seven()["rejoin"].clone();
    let (p, v) = (Prices::L, Vesting::V1);
    let r = &x["record"];
    let (first, last) = (int(&r["firstDay"]) as u32, int(&r["cycle"]) as u32);
    let j = last - first + 1;
    assert_eq!(u128::from(j), int(&x["pendingDays"]));
    assert_eq!(j, 301);
    let found = 4_556 * 1_000_000_000_000_000_000u128;
    let (released, kept) = (int(&r["released"]), int(&r["unvested"]));
    assert_eq!(released + kept, found, "no unit made or lost");
    assert_eq!(v.vest_days(found, j).released, released);
    // 7.4's bound against the daily walk: the closed form keeps at most
    // one base unit a day more, and at most a 91st of a day's.
    let (daily, dleft) = (int(&x["dailyReleased"]), int(&x["dailyLeft"]));
    assert_eq!(daily + dleft, found);
    let over = kept as i128 - dleft as i128;
    assert!((-1..=i128::from(j.min(92) - 1)).contains(&over), "{over}");
    // Its own unit in the settle's walk, the account's turn taken by its
    // key bucket's unit: a settle over 301 days, the closed form, and one
    // credit to its address.
    let unit = OwnUnit::Settle { first, last }.work(&p) + p.closed_form() + p.mode_read() + p.credit();
    assert_eq!(int(&x["unitWork"]) as u64, unit);
}

/// offRosterLog: X stays on the roster, the seven Z accounts leave it one
/// by one and go to the off-roster list. Pinned here: its accounts and
/// keys are the log's, each Z leaves by a leaver's unit at its own price
/// and goes to the off-roster list, and every best-effort unit is
/// `every_best_effort_unit`'s. Its nextPayout is 7.4's.
#[test]
fn the_off_roster_log() {
    let x = seven()["offRosterLog"].clone();
    let p = Prices::L;
    let zs: Vec<B32> = x["accounts"]["Z"].as_array().unwrap().iter().map(|a| b32(a.as_str().unwrap())).collect();
    assert_eq!(zs.len(), 7);
    let mut leavers = Vec::new();
    for step in &x["log"].as_array().unwrap()[1..] {
        for u in step.get("settle").and_then(|s| s.get("units")).and_then(Value::as_array).into_iter().flatten() {
            if u.get("leftUnsettled").and_then(Value::as_bool) == Some(true) {
                let a = b32(u["account"].as_str().unwrap());
                assert_eq!(b32(u["keyId"].as_str().unwrap()), [0; 32]);
                assert!(u["offRoster"].as_bool().unwrap() && u.get("record").is_none());
                // The leaver's price, and the account's turn when its own
                // unit began it, the block's shared reads when it was the
                // block's first.
                let w = int(&u["work"]) as u64;
                assert!(
                    [0, p.account(), p.account() + p.chunk()].iter().any(|t| w == OwnUnit::Leave.work(&p) + t),
                    "{w}"
                );
                leavers.push(a);
            }
        }
    }
    leavers.sort_unstable();
    let mut want = zs.clone();
    want.sort_unstable();
    assert_eq!(leavers, want, "each Z leaves once, by a leaver's unit");
}
