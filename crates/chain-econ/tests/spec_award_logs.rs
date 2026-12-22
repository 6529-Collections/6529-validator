//! CHAIN-SPEC section 1's award delivery logs (1.13, `"1".awardDelivery`,
//! the reference) and section 3's currencySwitchLog (3.6,
//! `section7::switch`), each replayed whole through the section 7 model
//! (`section7`), twice: with the reference's money ported (`Port`) and with
//! chain-econ's (`Src`). Each block's settle units, best-effort units,
//! SettleCursor, live FeeShares, fee credits, pools, `issued` and watched
//! buckets are section 7's checks; the award logs add each transaction's
//! step 9 checks, fee terms, payer, charge, refund and record, the
//! stand-ins' claimable moves, and every account's AwardDelivery and
//! address balance after each block (`section7::awards`).
//!
//! An account's claimable is `Balance[CLAIMABLE, account, currencyAsset]`,
//! holder kind 27, and CLAIM_POOL is gone. `log` and `edgeLog`
//! settle by move 4's range walk, which reference/ledger.py's one-day model
//! does not run (its MOVED1); the section 7 model does.

mod common;
mod section7;

use common::exact;
use section7::replay::{replay, Seen};
use section7::{Money, Port, Src};
use serde_json::Value;

/// The spec's vectors, every integer past 15 digits a decimal string.
fn spec() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

/// The four award logs as a replay reads each: `log` with the log's
/// `accounts`; `edgeLog`, `switchLog` and `capLog`, which name their
/// accounts in their transactions; capLog with its own rules.
fn award_log(ad: &Value, name: &str) -> Value {
    let mut x = ad.clone();
    match name {
        "log" => {}
        "capLog" => {
            x.as_object_mut().unwrap().remove("accounts");
            x["log"] = ad["capLog"]["log"].clone();
            x["rules"] = ad["capLog"]["rules"].clone();
        }
        other => {
            x.as_object_mut().unwrap().remove("accounts");
            x["log"] = ad[other].clone();
        }
    }
    x
}

/// A log replayed both ways, each step checked against the vector each
/// time; the two runs' units and payouts are alike. Returns the port's run.
fn both(name: &str, x: &Value, seven: &Value) -> Seen {
    let (p, s) = (replay(name, x, seven, &Port), replay(name, x, seven, &Src));
    assert_eq!((&p.units_log, &p.off_log, &p.paid), (&s.units_log, &s.off_log, &s.paid), "{name}");
    assert_eq!((p.txs, p.claims, p.sets, p.moves), (s.txs, s.claims, s.sets, s.moves), "{name}");
    p
}

fn names() -> [(&'static str, &'static str); 4] {
    [
        ("log", "awardDelivery.log"),
        ("edgeLog", "awardDelivery.edgeLog"),
        ("switchLog", "awardDelivery.switchLog"),
        ("capLog", "awardDelivery.capLog"),
    ]
}

/// Each award log, whole, both ways. The 16-block log's and the edge log's
/// two folds each (M's and X's own buckets into Q's; M2's and Y's into
/// Q2's); switchLog's W1 setting CLAIM and W2 AUTO while day N0's walk
/// takes their accounts, one unit a block; capLog's claim counted as 2
/// credits under maxPayoutRecipients and maxPayoutCredits 4.
#[test]
fn the_award_delivery_logs() {
    let v = spec();
    let ad = &v["1"]["awardDelivery"];
    assert_eq!(ad["claimableHolderKind"], 27);
    assert!(ad.get("claimPool").is_none());
    let seven = &v["7"];
    let mut seen = Vec::new();
    for (key, name) in names() {
        let x = award_log(ad, key);
        let s = both(name, &x, seven);
        seen.push((name, s.starts, s.units, s.folds, s.txs, s.claims, s.sets, s.moves));
    }
    for (name, starts, units, _, txs, ..) in &seen {
        assert!(*txs > 0 && (*starts > 0 || *units == 0), "{name}: {seen:?}");
    }
    let get = |n: &str| *seen.iter().find(|s| s.0 == n).unwrap();
    let (_, _, _, log_folds, _, log_claims, log_sets, log_moves) = get("awardDelivery.log");
    assert!(log_folds == 2 && log_claims > 0 && log_sets > 0 && log_moves > 0, "{seen:?}");
    let (_, _, _, edge_folds, _, edge_claims, edge_sets, edge_moves) = get("awardDelivery.edgeLog");
    assert!(edge_folds == 2 && edge_claims > 0 && edge_sets > 0 && edge_moves > 0, "{seen:?}");
    let (_, w_starts, w_units, _, _, w_claims, w_sets, w_moves) = get("awardDelivery.switchLog");
    assert_eq!((w_starts, w_units, w_sets, w_claims, w_moves), (1, 4, 2, 0, 0), "{seen:?}");
    let (_, c_starts, _, _, _, c_claims, c_sets, c_moves) = get("awardDelivery.capLog");
    assert_eq!((c_starts, c_claims, c_sets, c_moves), (0, 1, 0, 0), "{seen:?}");
}

/// Each award log's replay checks its lines: one value moved in one step
/// of each log makes the replay fail. The moved lines: a transaction's
/// refund (log), an AwardDelivery claimable (edgeLog), a settle unit's
/// work (switchLog), and a transaction's base fee (capLog).
#[test]
fn a_moved_line_fails_each_award_log() {
    let v = spec();
    let ad = &v["1"]["awardDelivery"];
    let seven = &v["7"];
    let bump = |x: &mut Value| {
        let n = section7::replay::int(x);
        *x = Value::String((n + 1).to_string());
    };
    for (key, name) in names() {
        let mut x = award_log(ad, key);
        let log = x["log"].as_array_mut().unwrap();
        let moved = match key {
            "log" => {
                let i = log
                    .iter()
                    .position(|s| s["txs"]["transactions"].as_array().is_some_and(|t| !t.is_empty()))
                    .unwrap();
                bump(&mut log[i]["txs"]["transactions"][0]["refund"]);
                format!("step {i}'s refund")
            }
            "edgeLog" => {
                let i = log[1..]
                    .iter()
                    .position(|s| {
                        s["awardDelivery"].as_object().unwrap().values().any(|d| d.is_object() && d["claimable"] != 0)
                    })
                    .unwrap()
                    + 1;
                let d = log[i]["awardDelivery"]
                    .as_object_mut()
                    .unwrap()
                    .values_mut()
                    .find(|d| d.is_object() && d["claimable"] != 0)
                    .unwrap();
                bump(&mut d["claimable"]);
                format!("step {i}'s claimable")
            }
            "switchLog" => {
                let i = log[1..]
                    .iter()
                    .position(|s| s["settle"]["units"].as_array().is_some_and(|u| !u.is_empty()))
                    .unwrap()
                    + 1;
                bump(&mut log[i]["settle"]["units"][0]["work"]);
                format!("step {i}'s unit work")
            }
            _ => {
                let i = log
                    .iter()
                    .position(|s| s["txs"]["transactions"].as_array().is_some_and(|t| !t.is_empty()))
                    .unwrap();
                bump(&mut log[i]["txs"]["transactions"][0]["base"]);
                format!("step {i}'s base fee")
            }
        };
        let port = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay(name, &x, seven, &Port)));
        let src = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay(name, &x, seven, &Src)));
        assert!(port.is_err(), "{name} ({}): {moved} moved, and the replay passed", Port.name());
        assert!(src.is_err(), "{name} ({}): {moved} moved, and the replay passed", Src.name());
    }
}

/// Section 3's currencySwitchLog (3.6), whole, both ways: N0's settle,
/// N0 + 1's, stopped by the switch step; the deletion's five blocks of 3,
/// 3, 2, 2 and 376 units over the model's state, the $fake6529 balances left
/// after each and the records it leaves; three votes for a day before
/// issuanceStartDay, which earn nothing; the EXPIRY queue's run of a
/// $fake6529 pending credit, which returns nothing; both Asset records; and
/// day S's and S + 1's settles in $6529.
#[test]
fn the_currency_switch_log() {
    let v = spec();
    let x = &v["3"]["currencySwitchLog"];
    let s = both("currencySwitchLog", x, &v["7"]);
    assert_eq!((s.switches, s.deletion_blocks, s.deletion_units, s.unearned), (1, 5, 386, 3), "{s:?}");
    assert_eq!((s.starts, s.units), (4, 20), "{s:?}");
}

/// currencySwitchLog's replay checks its lines: one unit's work in the
/// deletion's first block, moved by one, makes it fail both ways.
#[test]
fn a_moved_line_fails_the_currency_switch_log() {
    let v = spec();
    let mut x = v["3"]["currencySwitchLog"].clone();
    let log = x["log"].as_array_mut().unwrap();
    let i = log.iter().position(|s| s.get("deletion").is_some_and(|d| !d.is_null())).unwrap();
    let w = section7::replay::int(&log[i]["deletion"]["work"]);
    log[i]["deletion"]["work"] = Value::from(w as u64 + 1);
    let seven = &v["7"];
    let port = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay("currencySwitchLog", &x, seven, &Port)));
    let src = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| replay("currencySwitchLog", &x, seven, &Src)));
    assert!(port.is_err() && src.is_err(), "step {i}'s deletion work moved, and the replay passed");
}

/// 1.13: an account's claimable is `Balance[27, account, currencyAsset]`.
/// A CLAIMABLE balance of another asset in a log's first state is none of
/// it: the replay's first state reads the currency's alone.
#[test]
fn a_claimable_of_another_asset_is_none() {
    use section7::awards::{delivery_of, view};
    let fake = chain_tx::ids::asset_fake6529();
    let other = chain_tx::ids::asset_6529();
    let a = [0xc1; 32];
    let h = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let balance = |asset: &[u8; 32], amount: u128| {
        serde_json::json!({
            "stateKey": format!("0x0901{:02x}{}{}", chain_econ::delivery::CLAIMABLE, h(&a), h(asset)),
            "valueBytes": format!("0x09010001{amount:032x}"),
        })
    };
    let mode = serde_json::json!({ "stateKey": format!("0x0919{}", h(&a)), "valueBytes": "0x0919000102" });
    let both = [balance(&fake, 7), balance(&other, 5), mode.clone()];
    let st = section7::replay::from_records(&both, &fake);
    assert_eq!(view(&delivery_of(&st, &a)), Some((2, 7)), "the currency's claimable alone");
    let only_other = [balance(&other, 5), mode];
    let st = section7::replay::from_records(&only_other, &fake);
    assert_eq!(view(&delivery_of(&st, &a)), Some((2, 0)));
}
