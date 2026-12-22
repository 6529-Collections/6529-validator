//! CHAIN-SPEC section 7's vectors (`vectors.json` "7")
//! that are not whole logs, the parts that are chain-econ's, through
//! `daily`, `awards` and `delivery`:
//! - the issuance curve, its totals and the cap; the cuts and their
//!   shares; the halves; vesting's V1, V2, V3 and dust; the work prices;
//! - the logs' rule set and incidentLog's first state;
//! - `creditFee`'s parts under the fee, `creditBound`'s and
//!   `creditDrain`'s credit counts and sums, `mergedRecipient`'s credits
//!   and the incident's second write;
//! - 7.2's period writes, the start's exclusion and 8.8's exclusion moves.
//!
//! Every whole log of section 7 replays in `spec_settle_logs.rs`, through
//! the section 7 model (`section7`); section 1's award delivery logs and
//! section 3's currencySwitchLog in `spec_award_logs.rs`.

mod common;
mod section7;

use std::collections::BTreeMap;

use chain_econ::daily::{
    self, credit_part, day_issuance, halves, make_split, share, work, AwardSplit, Credits, DayKey, Incident, Part,
    SettleCursor, SettlePrices, SettleRules, SettleValues, StartIn, B32,
};
use chain_econ::delivery::{self, Recipient};
use chain_econ::vesting::Vesting;
use chain_econ::SUPPLY_CAP;
use chain_tx::hash::{keccak256, Abi};
use chain_tx::rules::Rules;
use common::{exact, int};
use serde_json::Value;

/// The spec's vectors, every integer past 15 digits a decimal string.
fn spec() -> Value {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn seven() -> Value {
    spec()["7"].clone()
}

fn b32(v: &Value) -> B32 {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    let b: Vec<u8> = (0..64).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap()).collect();
    b.try_into().unwrap()
}

fn hex(b: &[u8]) -> String {
    format!("0x{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn split_json(s: &AwardSplit) -> Value {
    serde_json::json!({
        "amount": s.amount.to_string(), "total": s.total.to_string(),
        "cutRemainder": s.cut_remainder.to_string(), "cutKey": hex(&s.cut_key),
    })
}

/// A JSON split with its amounts as decimal strings, as `split_json`.
fn split_of(j: &Value) -> Value {
    serde_json::json!({
        "amount": int(&j["amount"]).to_string(), "total": int(&j["total"]).to_string(),
        "cutRemainder": int(&j["cutRemainder"]).to_string(), "cutKey": j["cutKey"],
    })
}

#[test]
fn the_constants() {
    let x = seven();
    let id = |name: &str| hex(&Abi::tagged("6529.SystemAccount.v1").bytes32(&keccak256(name.as_bytes())).hash());
    for name in ["FEE_POOL", "FORFEIT_POOL"] {
        assert_eq!(x["systemAccounts"][name].as_str().unwrap(), id(name));
    }
    // Section 7's prices as the vectors give them, rule set L's: the
    // reference writes section 7 under prices.use("L").
    let w = &x["work"];
    assert_eq!(w.as_object().unwrap().len(), 11);
    let p = work::Prices::L;
    for (k, v) in [
        ("startPerKey", p.start_per_key()),
        ("account", p.account()),
        ("bucket", p.settled()),
        ("fold", p.fold()),
        ("blockChunk", p.chunk()),
        ("modeRead", p.mode_read()),
        ("toClaimable", p.to_claimable()),
        ("routeRead", p.route_read()),
        ("routePerRecipient", p.route_per_recipient()),
        ("credit", p.credit()),
        ("creditPends", p.credit_pends()),
    ] {
        assert_eq!(int(&w[k]) as u64, v, "{k}");
    }
}

/// 5.4's settle prices against the reference's
/// `prices.py`, which chain-tx pins: rule set L's row by row against
/// `L_PRICES` (`prices.use("L")`), the settle's seven and the credits'
/// three; rule version 1's, each price's compute and its reads at 3,700
/// (`prices.from_reads`); and the rows chain-tx's table shares, alike.
#[test]
fn the_settle_prices() {
    let path = format!("{}/../chain-tx/vectors/spec/prices.py", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
    let row = |module: &str, name: &str| -> u64 {
        let key = format!("    (\"{module}\", \"{name}\", None, ");
        let line = text.lines().find(|l| l.starts_with(&key)).unwrap_or_else(|| panic!("{module}.{name}"));
        line[key.len()..].trim_end_matches("),").replace('_', "").parse().unwrap()
    };
    let l = work::Prices::L;
    for (name, mine) in [
        ("WORK_START_KEY", l.start_per_key()),
        ("WORK_ACCOUNT", l.account()),
        ("WORK_BUCKET", l.settled()),
        ("WORK_FOLD", l.fold()),
        ("WORK_FOLD_LINKED", l.fold_linked()),
        ("WORK_FOLD_PASSED", l.fold_passed()),
        ("WORK_LEAVE", l.leave()),
        ("WORK_CHUNK", l.chunk()),
        ("WORK_MODE", l.mode_read()),
        ("WORK_DAY_KEYDAY", l.day_keyday()),
        ("WORK_RANGE_DAY", l.range_day()),
        ("WORK_OFF_BLOCK", l.off_block()),
        ("WORK_TO_CLAIMABLE", l.to_claimable()),
        // 7.4 under vestRule 2 (D181): a unit's
        // VestEntries with its first day's compute, and the start's
        // ForfeitEntries.
        ("WORK_VEST_ENTRIES", l.vest_entries()),
        ("WORK_POOL_ENTRIES", l.pool_entries()),
    ] {
        assert_eq!(row("settle", name), mine, "settle.{name}");
    }
    // Every settle row of L_PRICES is one of the above (move 4, draft B:
    // 13; D181, draft C: 2 more), and the compute rows, the further day's
    // vesting step and 7.4's closed form, and under vestRule 2 the linear
    // day and range, are on no row: the same in both tables.
    assert_eq!(text.lines().filter(|x| x.starts_with("    (\"settle\", ")).count(), 15);
    assert_eq!((l.day_vest(), l.closed_form()), (500, 1_500));
    let v = work::Prices::V1;
    assert_eq!((l.linear_day(), l.linear_range()), (v.linear_day(), v.linear_range()));
    for (name, mine) in
        [("WORK_ROUTE", l.route_read()), ("WORK_CREDIT", l.credit()), ("WORK_CREDIT_PENDS", l.credit_pends())]
    {
        assert_eq!(row("accounts", name), mine, "accounts.{name}");
    }
    // Rule version 1's: compute 1,500 for the start's key and 500 for the
    // vesting step, 3,700 a read.
    let v = work::Prices::V1;
    assert_eq!(
        (v.start_per_key(), v.chunk(), v.account(), v.settled(), v.fold(), v.mode_read(), v.to_claimable()),
        (1_500 + 3 * 3_700, 5 * 3_700, 4 * 3_700, 500 + 6 * 3_700, 8 * 3_700, 3_700, 3_700)
    );
    // Move 4's rows (7.5's table, draft B): a linked or own fold 9 reads,
    // a passed bucket's Incident 1, a leave 2, a further day's KeyDay 1,
    // each further day's DaySplits 1, OffRosterWalk 1; the compute rows as
    // under L.
    assert_eq!(
        (v.fold_linked(), v.fold_passed(), v.leave(), v.day_keyday(), v.range_day(), v.off_block()),
        (9 * 3_700, 3_700, 2 * 3_700, 3_700, 3_700, 3_700)
    );
    assert_eq!((v.day_vest(), v.closed_form()), (l.day_vest(), l.closed_form()));
    // 8.9's v1Prices states rule version 1's settle rows.
    let spec = spec();
    let s = &spec["8"]["v1Prices"]["settle"];
    for (k, mine) in [
        ("startKey", v.start_per_key()),
        ("account", v.account()),
        ("bucket", v.settled()),
        ("fold", v.fold()),
        ("chunk", v.chunk()),
        ("payoutRead", v.mode_read()),
        ("credit", v.credit()),
    ] {
        assert_eq!(int(&s[k]) as u64, mine, "v1Prices.settle.{k}");
    }
    // The payout prices chain-tx's table holds too.
    use chain_tx::rules::RuleSetKind;
    for (tx, econ) in
        [(*chain_tx::work::Prices::table(RuleSetKind::V1), v), (*chain_tx::work::Prices::table(RuleSetKind::L), l)]
    {
        assert_eq!(
            (tx.route_read(), tx.route_per_recipient(), tx.credit(), tx.credit_pends()),
            (econ.route_read(), econ.route_per_recipient(), econ.credit(), econ.credit_pends())
        );
    }
}

#[test]
fn the_issuance() {
    let x = seven()["issuance"].clone();
    assert_eq!(int(&x["r0"]), daily::R0);
    assert_eq!(int(&x["rho"]), daily::RHO);
    assert_eq!(int(&x["periodDays"]) as u32, daily::PERIOD_DAYS);
    assert_eq!(int(&x["halvings"]) as u32, daily::HALVINGS);
    assert_eq!(int(&x["tail"]), daily::TAIL);
    assert_eq!(int(&x["tailFromDay"]) as u32, daily::TAIL_FROM_DAY);
    assert_eq!(int(&x["cap"]), SUPPLY_CAP);
    for d in x["days"].as_array().unwrap() {
        assert_eq!(day_issuance(int(&d["d"]) as u32), int(&d["issuance"]), "day {}", d["d"]);
    }
    // The totals, day by day: the same recurrence day_issuance runs, from
    // R0 and from R0 plus one $fake6529.
    let sum = |r0: u128, days: u32| -> u128 {
        let mut s = 0u128;
        let mut x = 0u128;
        for d in 0..days {
            if d >= daily::TAIL_FROM_DAY {
                s += r0 >> daily::HALVINGS;
                continue;
            }
            x = if d % daily::PERIOD_DAYS == 0 {
                r0 >> (d / daily::PERIOD_DAYS)
            } else {
                chain_econ::arith::mul_div(x, daily::RHO, 1 << 64).unwrap()
            };
            s += x;
        }
        s
    };
    assert_eq!(sum(daily::R0, 365), int(&x["firstYear"]));
    let all = sum(daily::R0, 73_048);
    assert_eq!(all, int(&x["first73048Days"]));
    assert!(all <= SUPPLY_CAP);
    let more = sum(daily::R0 + 10u128.pow(18), 73_048);
    assert_eq!(more, int(&x["first73048DaysOneCoinMore"]));
    assert!(more > SUPPLY_CAP, "R0 is the largest whole $fake6529 that fits");
    let start_day = SettleValues::V1.issuance_start_day;
    for c in x["capCases"].as_array().unwrap() {
        assert_eq!(day_issuance(5), int(&c["dayIssuance"]));
        assert_eq!(daily::issuance(start_day, start_day + 5, int(&c["issuedBefore"])), Ok(int(&c["issuance"])));
    }
    // A settle that starts a day below the cap: one key, the whole day.
    let at = &x["startAtCap"];
    let st = &at["start"];
    let keys = [DayKey { key_id: [7; 32], blocks: 4, votes: 100, incident: 0 }];
    // Section 7's prices, rule set L's (prices.use("L")).
    let rules = SettleRules::new(SettleValues::V1, SettlePrices::L).unwrap();
    let s = daily::start(
        &rules,
        &StartIn {
            day: int(&st["day"]) as u32,
            issued: SUPPLY_CAP - 10u128.pow(24),
            forfeit_pool: int(&st["forfeitPool"]),
            slots: int(&st["slots"]),
            vote_total: int(&st["voteTotal"]),
            keys: &keys,
        },
    )
    .unwrap();
    assert_eq!((s.issuance, s.returned, s.work), (int(&st["issuance"]), int(&st["returned"]), int(&st["work"]) as u64));
    let c = &at["cursor"];
    for (name, mine) in [
        ("proposerIssue", &s.proposer_issue),
        ("voterIssue", &s.voter_issue),
        ("proposerReturn", &s.proposer_return),
        ("voterReturn", &s.voter_return),
    ] {
        assert_eq!(split_json(mine), split_of(&c[name]), "{name}");
    }
}

#[test]
fn the_cuts_and_halves() {
    let x = seven()["split"].clone();
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let ws: Vec<(B32, u128)> =
            c["weights"].as_array().unwrap().iter().map(|w| (b32(&w["keyId"]), int(&w["w"]))).collect();
        let s = make_split(int(&c["amount"]), &ws, int(&c["total"])).unwrap();
        assert_eq!(split_json(&s), split_of(&c["split"]), "{name}");
        let mut paid = 0;
        for (sh, (k, w)) in c["shares"].as_array().unwrap().iter().zip(&ws) {
            assert_eq!(b32(&sh["keyId"]), *k, "{name}");
            let got = share(&s, k, *w).unwrap();
            assert_eq!(got, int(&sh["share"]), "{name}");
            paid += got;
        }
        assert_eq!(s.amount - paid, int(&c["absent"]), "{name}");
    }
    for h in x["halves"].as_array().unwrap() {
        let (p, v) = halves(int(&h["amount"]), int(&h["proposerShareBps"]) as u16).unwrap();
        assert_eq!((p, v), (int(&h["halves"][0]), int(&h["halves"][1])));
    }
}

#[test]
fn vesting() {
    let x = seven()["vesting"].clone();
    let v = Vesting::V1;
    let v1 = &x["v1"];
    let mut u = int(&v1["award"]);
    let rows: BTreeMap<u64, (u128, u128)> = v1["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (int(&r["cycle"]) as u64, (int(&r["released"]), int(&r["unvested"]))))
        .collect();
    assert_eq!(rows[&0], (0, u));
    let mut cycle = 0;
    while u > 0 {
        cycle += 1;
        let r = v.release(u);
        u -= r;
        if let Some(want) = rows.get(&cycle) {
            assert_eq!((r, u), *want, "cycle {cycle}");
        }
    }
    assert_eq!(cycle, int(&v1["zeroAtCycle"]) as u64);
    // V2: 100 $fake6529 a day for a year; V3: 10 a day for 30 days, then
    // forfeited, and the pool returns at the pace of a release.
    let run = |days: u32, award: u128| {
        let (mut u, mut out) = (0u128, 0u128);
        for _ in 0..days {
            let r = v.release(u);
            u -= r;
            out += r;
            u += award;
        }
        (out, u)
    };
    assert_eq!(run(365, 100 * 10u128.pow(18)), (int(&x["v2"]["released"]), int(&x["v2"]["unvested"])));
    let (out3, mut pool) = run(30, 10 * 10u128.pow(18));
    assert_eq!((out3, pool), (int(&x["v3"]["releasedBefore"]), int(&x["v3"]["forfeited"])));
    for r in x["v3"]["poolReturns"].as_array().unwrap() {
        let q = v.release(pool);
        pool -= q;
        assert_eq!((q, pool), (int(&r["returned"]), int(&r["pool"])), "day {}", r["day"]);
    }
    for d in x["dust"].as_array().unwrap() {
        assert_eq!(v.release(int(&d["unvested"])), int(&d["released"]));
    }
}

// ------------------------------------------------------------ the logs
//
// The logs themselves replay whole in `spec_settle_logs.rs`, through the
// section 7 model (`section7`).

/// The logs' rule set (7.7): rule set L with section 7's `logRules`, as
/// `slotLengthLog`'s first entry holds it (vectors_settle's LOG_RULES).
fn log_rules() -> Rules {
    section7::replay::log_rules(&seven()).0
}

/// Section 7's values of a rule set at the prices `p` names, checked by
/// 3.2's rules (`SettleRules::new`).
fn settle_rules(r: &Rules, p: SettlePrices) -> SettleRules {
    let v = SettleValues {
        issuance_start_day: r.issuance_start_day,
        proposer_share_bps: r.proposer_share_bps,
        vesting: Vesting::new(r.vest_divisor, r.vest_dust).unwrap(),
        max_payout_credits: r.max_payout_credits,
        max_settle_credits: r.max_settle_credits,
        payout_credit_fee: r.payout_credit_fee,
        off_roster_settle_days: r.off_roster_settle_days,
        off_roster_work_bps: r.off_roster_work_bps,
        // vestRule 1: section 7's vectors here, before rule version 3.
        linear: None,
    };
    SettleRules::new(v, p).unwrap()
}

/// A log's settle prices (5.4): rule set L's 9 November ones, as the
/// reference writes section 7's logs and 1.13's under prices.use("L"),
/// but v1SettleLog's, rule version 1's at the cold read price.
fn log_prices(name: &str) -> SettlePrices {
    match name {
        "v1SettleLog" => SettlePrices::V1,
        _ => SettlePrices::L,
    }
}

/// An Incident record as the logs give it.
fn incident_of(j: &Value) -> Incident {
    let d = |k: &str| int(&j[k]) as u32;
    Incident {
        from_day: d("fromDay"),
        to_day: d("toDay"),
        step: int(&j["step"]) as u8,
        excluded_until_day: d("excludedUntilDay"),
        last_incident_day: d("lastIncidentDay"),
        prev_incident_day: d("prevIncidentDay"),
    }
}

/// The logs' rule set (7.7): section 7's `logRules`, the values the logs
/// change from rule version 1, which then passes every rule of 3.2,
/// section 8's bounds on the roster included. Rule version 1's own roster
/// size does not fit that clock's committee seats.
#[test]
fn the_log_rules() {
    let x = seven()["logRules"].clone();
    let r = log_rules();
    // At draft D the logs' rule set names move 4's two keys too.
    assert_eq!(x.as_object().unwrap().len(), 7);
    for (k, mine) in [
        ("slotMs", u128::from(r.slot_ms)),
        ("slotsPerEpoch", u128::from(r.slots_per_epoch)),
        ("voteInclusionEpochs", u128::from(r.vote_inclusion_epochs)),
        ("maxRosterKeys", u128::from(r.max_roster_keys)),
        ("rosterFixMs", u128::from(r.roster_fix_ms)),
        ("offRosterSettleDays", u128::from(r.off_roster_settle_days)),
        ("offRosterWorkBps", u128::from(r.off_roster_work_bps)),
    ] {
        assert_eq!(int(&x[k]), mine, "{k}");
    }
    // Every other value is rule set L's (appendix A): its system budget,
    // 250 bps of the block's RU. Its off-roster share's two keys are the
    // launch values, 7 and 1,350.
    assert_eq!(r.system_work_bps, 250);
    assert_eq!(section7::replay::log_rules(&seven()).1, (7, 1_350));
    // The logs' clock is the vectors' own: 3.2's system-budget rule, which
    // reads a day's slots, does not apply to it.
    assert_eq!(r.faults_test_only(), Vec::<String>::new());
}

/// incidentLog's first state: each account's Incident, one record with the
/// period N0 to N0 at its step, E's too, though E has no bucket; and no
/// write listed an account.
#[test]
fn the_incident_log_starts_with_its_incidents() {
    let x = seven()["incidentLog"].clone();
    let fake = chain_tx::ids::asset_fake6529();
    let m = section7::replay::from_records(x["log"][0]["initialRecords"].as_array().unwrap(), &fake);
    let n0 = SettleValues::V1.issuance_start_day;
    let want: BTreeMap<B32, section7::Incident> = x["incidents"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(label, s)| {
            (
                b32(&x["accounts"][label]),
                section7::Incident { from_day: n0, to_day: n0, step: int(s) as u8, ..Default::default() },
            )
        })
        .collect();
    assert_eq!(m.incident, want);
    assert!(!m.settle_account.contains_key(&b32(&x["accounts"]["E"])), "E is never listed");
}

#[test]
fn the_settle_log_rules() {
    let x = seven()["settleLog"].clone();
    assert_eq!(int(&x["rules"]["payoutCreditFee"]), SettleValues::V1.payout_credit_fee);
    assert_eq!(int(&x["rules"]["systemBudget"]), 100);
}

#[test]
fn the_credit_fee() {
    let x = seven()["creditFee"].clone();
    let fee = int(&x["payoutCreditFee"]);
    assert_eq!(fee, SettleValues::V1.payout_credit_fee);
    for c in x["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let mut credits = Credits { account: 1_024, day: 16_384 };
        let (mut charged, mut to_self, mut paid) = (0u128, 0u128, Vec::new());
        // Only a part above the fee makes a credit and counts; one at or
        // below it goes to the account whole.
        for part in c["parts"].as_array().unwrap() {
            match credit_part(int(part), fee) {
                Part::Charged { paid: p, fee: f } => {
                    assert!(credits.take(1), "{name}");
                    charged += f;
                    paid.push(p);
                }
                Part::ToAccount(x) => to_self += x,
            }
        }
        assert_eq!(charged, int(&c["charged"]), "{name}");
        let mut got: Vec<u128> = c["credits"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|x| x.get("fee").is_some())
            .map(|x| int(&x["amount"]))
            .collect();
        got.sort_unstable();
        paid.sort_unstable();
        assert_eq!(paid, got, "{name}");
        let own: u128 =
            c["credits"].as_array().unwrap().iter().filter(|x| x.get("fee").is_none()).map(|x| int(&x["amount"])).sum();
        assert_eq!(own, to_self, "{name}");
        assert_eq!(
            vec![u128::from(credits.account), u128::from(credits.day)],
            c["creditsLeft"].as_array().unwrap().iter().map(int).collect::<Vec<_>>(),
            "{name}"
        );
    }
}

/// A route case's sums: every credit is charged the fee or goes to the
/// account, so the parts add up to the amount.
fn route_sums(c: &Value, fee: u128, amount: u128) {
    let name = c["name"].as_str().unwrap();
    let counted = int(&c["counted"]);
    assert_eq!(int(&c["charged"]), counted * fee, "{name}");
    assert_eq!(int(&c["toAccount"]) + int(&c["paidOthers"]) + int(&c["charged"]), amount, "{name}");
    for cr in c["firstCredits"].as_array().unwrap().iter().chain(c["lastCredits"].as_array().unwrap()) {
        match cr.get("fee") {
            Some(f) => {
                assert_eq!(int(f), fee, "{name}");
                assert_eq!(
                    credit_part(int(&cr["amount"]) + fee, fee),
                    Part::Charged { paid: int(&cr["amount"]), fee },
                    "{name}"
                );
            }
            None => assert_eq!(cr["to"], "account", "{name}"),
        }
    }
}

#[test]
fn the_credit_bound() {
    let x = seven()["creditBound"].clone();
    let v = SettleValues { max_settle_credits: int(&x["maxSettleCredits"]) as u32, ..SettleValues::V1 };
    let rules = SettleRules::new(v, SettlePrices::V1).unwrap();
    assert_eq!(int(&x["maxPayoutCredits"]) as u16, rules.max_payout_credits);
    assert_eq!(rules.check(), Ok(()));
    let cases = x["cases"].as_array().unwrap();
    for c in cases {
        route_sums(c, rules.payout_credit_fee, int(&x["amount"]));
    }
    // P's first bucket: 32 accounts of 32 addresses each, each account's
    // 32 credits taken at once while they fit.
    let mut credits = Credits { account: rules.max_payout_credits, day: rules.max_settle_credits };
    let mut counted = 0;
    for _ in 0..32 {
        if credits.take(32) {
            counted += 32;
        }
    }
    let left = |c: &Credits| vec![u128::from(c.account), u128::from(c.day)];
    let want_left = |i: usize| cases[i]["creditsLeft"].as_array().unwrap().iter().map(int).collect::<Vec<_>>();
    assert_eq!((counted, left(&credits)), (int(&cases[0]["counted"]) as u32, want_left(0)));
    // Its second bucket finds none left.
    assert!(!credits.take(1));
    assert_eq!((0, left(&credits)), (int(&cases[1]["counted"]) as u32, want_left(1)));
    // P2's 32 addresses, with the day's credits nearly spent.
    let mut p2 = Credits { account: rules.max_payout_credits, day: credits.day };
    let counted = (0..32).filter(|_| p2.take(1)).count() as u128;
    assert_eq!((counted, left(&p2)), (int(&cases[2]["counted"]), want_left(2)));
}

#[test]
fn the_credit_drain() {
    let x = seven()["creditDrain"].clone();
    let fee = int(&x["payoutCreditFee"]);
    let v = SettleValues { max_settle_credits: int(&x["maxSettleCredits"]) as u32, ..SettleValues::V1 };
    let rules = SettleRules::new(v, SettlePrices::V1).unwrap();
    assert_eq!((fee, int(&x["maxPayoutCredits"]) as u16), (rules.payout_credit_fee, rules.max_payout_credits));
    let cases = x["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 3);
    let left = |c: &Credits| vec![u128::from(c.account), u128::from(c.day)];
    let want_left = |i: usize| cases[i]["creditsLeft"].as_array().unwrap().iter().map(int).collect::<Vec<_>>();
    for c in cases {
        route_sums(c, fee, int(&c["amount"]));
    }
    // P's first bucket: the whole amount is at or below the fee, so every
    // part is too, and all of it goes to P, counting nothing.
    let amount = int(&cases[0]["amount"]);
    assert_eq!(credit_part(amount, fee), Part::ToAccount(amount));
    let mut p = Credits { account: rules.max_payout_credits, day: rules.max_settle_credits };
    assert_eq!((0, amount, left(&p)), (int(&cases[0]["counted"]), int(&cases[0]["toAccount"]), want_left(0)));
    // P's second bucket: each account is paid directly and counts one.
    let n = x["accountRecipients"].as_array().unwrap().len() as u32;
    assert!(p.take(n));
    assert_eq!((u128::from(n), left(&p)), (int(&cases[1]["counted"]), want_left(1)));
    // P2's bucket: its 32 addresses, each one credit.
    let mut p2 = Credits { account: rules.max_payout_credits, day: p.day };
    let counted = (0..32).filter(|_| p2.take(1)).count() as u128;
    assert_eq!((counted, left(&p2)), (int(&cases[2]["counted"]), want_left(2)));
}

/// 7.2's period writes (vector `periodWrites`), the parts that
/// are chain-econ's: a write (`Incident::with_period`) and a wallet's move
/// (`move_incident`), with o and u from the case's SettleCursor. A write
/// joins a period that covers u, the first day whose settle has not
/// finished, so one covering the day under way keeps covering it; a move
/// passes the giver's period only when its toDay is o or later, from o.
/// The opening and the raise (8.5's ladder) are chain-exec's.
#[test]
fn the_period_writes() {
    let x = seven();
    let cases = x["periodWrites"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 15);
    let mut ran = 0;
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let sc = &c["settleCursor"];
        let cursor = SettleCursor {
            finished_day: int(&sc["finishedDay"]) as u32,
            day: int(&sc["day"]) as u32,
            ..SettleCursor::default()
        };
        let (o, u) = (cursor.open_day(), cursor.unfinished_day(None));
        assert_eq!((u128::from(o), u128::from(u)), (int(&c["o"]), int(&c["u"])), "{at}");
        let want = incident_of(&c["after"]);
        match c["caller"].as_str().unwrap() {
            "write" => {
                let w = &c["write"];
                let (f, t, s) = (int(&w["f"]) as u32, int(&w["t"]) as u32, int(&w["s"]) as u8);
                assert_eq!(incident_of(&c["before"]).with_period(o, u, f, t, s), Ok(want), "{at}");
                ran += 1;
            }
            "move" => {
                let (g, r) = (incident_of(&c["before"]["g"]), incident_of(&c["before"]["r"]));
                let got = daily::move_incident(&g, &r, o, u).unwrap().unwrap_or(r);
                assert_eq!(got, want, "{at}");
                ran += 1;
            }
            "incident" | "raise" => {}
            other => panic!("{at}: {other}"),
        }
    }
    // draft F's two moves during a running settle (o = N + 1, u = N)
    // among them: a period ending on N passes nothing, one ending on N + 1
    // gives r (N + 1, N + 1, 2).
    assert_eq!(ran, 10);
}

/// 7.5's start leaves an excluded key's weight absent (vector
/// `startExclusion`): FORFEIT_POOL holds 14 on the
/// logs' day of 4 proposer slots, so the return's proposer half is 7; k1
/// made 1 block and k2 2. With k2's account excluded the cut is (3, k1);
/// counted, it is (3, the absent recipient). The start and the whole
/// SettleCursor it writes, in both cases. The vector names the exclusion,
/// not its incident's step: every step above 0 excludes alike (daily's
/// `the_start_leaves_out_an_excluded_key`).
#[test]
fn the_start_exclusion() {
    let x = seven();
    let cases = x["startExclusion"]["cases"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    let rules = settle_rules(&log_rules(), log_prices("startExclusion"));
    let mut cuts = Vec::new();
    for c in cases {
        let at = c["name"].as_str().unwrap();
        let (k1, k2) = (b32(&c["k1"]), b32(&c["k2"]));
        let step = if c["excluded"].as_bool().unwrap() { 2 } else { 0 };
        let keys = [
            DayKey { key_id: k1, blocks: 1, votes: 0, incident: 0 },
            DayKey { key_id: k2, blocks: 2, votes: 0, incident: step },
        ];
        let st = &c["start"];
        let day = int(&st["day"]) as u32;
        // The vector's tree issued the pool's 14 and nothing else.
        let pool = int(&c["forfeitPool"]);
        let input =
            StartIn { day, issued: pool, forfeit_pool: pool, slots: int(&st["slots"]), vote_total: 0, keys: &keys };
        let s = daily::start(&rules, &input).unwrap();
        let got = [u128::from(day), s.issuance, pool, s.returned, input.slots, input.vote_total, keys.len() as u128];
        let want = ["day", "issuance", "forfeitPool", "returned", "slots", "voteTotal", "keys"].map(|k| int(&st[k]));
        assert_eq!(got, want, "{at}: the start");
        assert_eq!(s.work, int(&st["work"]) as u64, "{at}");
        // Both accounts are listed by their keys' earning.
        let mut cursor = SettleCursor { accounts: 2, ..SettleCursor::default() };
        cursor.begin_day(day, &s, &rules).unwrap();
        let cur = &c["cursor"];
        let got = serde_json::json!({
            "finishedDay": cursor.finished_day, "day": cursor.day, "accounts": cursor.accounts, "next": cursor.next,
            "bucketsLeft": cursor.buckets_left, "creditsLeft": cursor.credits_left,
            "dayCreditsLeft": cursor.day_credits_left, "step": cursor.step,
            "proposerIssue": split_json(&cursor.proposer_issue), "voterIssue": split_json(&cursor.voter_issue),
            "proposerReturn": split_json(&cursor.proposer_return), "voterReturn": split_json(&cursor.voter_return),
        });
        let n = |k: &str| int(&cur[k]) as u64;
        let want = serde_json::json!({
            "finishedDay": n("finishedDay"), "day": n("day"), "accounts": n("accounts"), "next": n("next"),
            "bucketsLeft": n("bucketsLeft"), "creditsLeft": n("creditsLeft"), "dayCreditsLeft": n("dayCreditsLeft"),
            "step": n("step"),
            "proposerIssue": split_of(&cur["proposerIssue"]), "voterIssue": split_of(&cur["voterIssue"]),
            "proposerReturn": split_of(&cur["proposerReturn"]), "voterReturn": split_of(&cur["voterReturn"]),
        });
        assert_eq!(got, want, "{at}: the cursor");
        assert_eq!(split_json(&s.proposer_return), split_of(&c["proposerReturn"]), "{at}");
        cuts.push((s.proposer_return.cut_remainder, s.proposer_return.cut_key));
    }
    let (k1, absent) = (b32(&cases[0]["k1"]), daily::ABSENT);
    assert_eq!(cuts, [(3, k1), (3, absent)], "excluded, then counted");
}

// ------------------------------------------------- 1.13: the award logs
//
// The award delivery logs (section 1) and currencySwitchLog (section 3)
// replay whole in spec_award_logs.rs, through the section 7 model.

/// `mergedRecipient`: a route naming an ACCOUNT recipient that has merged
/// into the account, and an address. The merged part counts one credit and
/// pays the fee, and its rest joins the account's own credit (1.11, 5.7).
/// Step 9 counts an AWARD_CLAIM by such a route the same: the merged
/// recipient is not ACTIVE, so its part counts one.
#[test]
fn the_merged_recipient() {
    let x = seven()["mergedRecipient"].clone();
    let fee = SettleValues::V1.payout_credit_fee;
    let amount = int(&x["amount"]);
    let route = x["route"].as_array().unwrap();
    let bps: Vec<u16> = route.iter().map(|r| int(&r["bps"]) as u16).collect();
    let parts = delivery::split_by_bps(amount, &bps).unwrap();
    let mut credits = Credits { account: 1_024, day: 16_384 };
    let (mut charged, mut paid) = (0u128, Vec::new());
    for (r, part) in route.iter().zip(&parts) {
        match credit_part(*part, fee) {
            Part::Charged { paid: p, fee: f } => {
                assert!(credits.take(1));
                charged += f;
                // The merged recipient's rest reaches the account.
                let to = if int(&r["kind"]) == 1 { x["accounts"]["P"].clone() } else { r["id"].clone() };
                paid.push((b32(&to), p));
            }
            Part::ToAccount(_) => panic!("every part is above the fee"),
        }
    }
    let mut got: Vec<(B32, u128)> = paid;
    got.sort_unstable();
    let mut want: Vec<(B32, u128)> = x["credits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let id = c["id"].as_str().unwrap();
            let id = if c["to"] == "address" { format!("0x{}{}", "00".repeat(12), &id[2..]) } else { id.to_string() };
            assert_eq!(int(&c["fee"]), fee);
            (b32(&Value::String(id)), int(&c["amount"]))
        })
        .collect();
    want.sort_unstable();
    assert_eq!(got, want);
    assert_eq!(charged, int(&x["charged"]));
    let left: Vec<u128> = x["creditsLeft"].as_array().unwrap().iter().map(int).collect();
    assert_eq!(vec![u128::from(credits.account), u128::from(credits.day)], left);
    // Its work: the route read of two recipients, the two counted credits
    // and the account's own, at rule set L's prices (section 7's).
    let p = work::Prices::L;
    assert_eq!(p.route(Some(2)) + p.credit() * 3, int(&x["work"]) as u64);
    let rs = [Recipient::Account { bps: bps[0] }, Recipient::Address { bps: bps[1] }];
    let count = delivery::claim_credits(amount, &rs, fee, 1_024, u16::MAX, |_| Ok::<_, chain_econ::Error>(Vec::new()));
    assert_eq!(count, Ok(2));
}

/// `incidentLog`'s second write (7.2): a period written into a record
/// whose period still covers the first day whose settle has not started
/// joins it, at the higher step.
#[test]
fn the_incident_second_write() {
    let x = seven()["incidentLog"].clone();
    let w = &x["secondWrite"];
    let a = b32(&w["account"]);
    let label = x["accounts"].as_object().unwrap().iter().find(|(_, v)| b32(v) == a).unwrap().0.clone();
    let n0 = SettleValues::V1.issuance_start_day;
    let first = Incident { from_day: n0, to_day: n0, step: int(&x["incidents"][&label]) as u8, ..Incident::default() };
    let second = first.with_period(n0, n0, n0, n0, int(&w["step"]) as u8).unwrap();
    assert_eq!(second, incident_of(&w["kept"]));
    assert_eq!(second, first, "the higher step kept");
}

/// 8.8's `exclusionMoves`, the part that is chain-econ's: 5.7's
/// incident move (`move_incident`) at a binding, a merge's wallet and an
/// unbinding. Each runs with its giving period's first day not yet
/// settled, so the receiving account takes the period whole; the open day
/// here is that first day, the latest the vector allows.
#[test]
fn the_exclusion_moves() {
    let x = spec()["8"]["exclusionMoves"].clone();
    let none = Incident::default();
    // A binding: the excluded address account's state to the new identity.
    let b = &x["binding"];
    let g = incident_of(&b["accountIncident"]);
    assert_eq!(daily::move_incident(&g, &none, g.from_day, g.from_day), Ok(Some(incident_of(&b["identityIncident"]))));
    // A merge: q's step 2 period and both ladders' two latest days to p.
    let m = &x["merge"];
    let q = incident_of(&m["qIncident"]);
    let p = incident_of(&m["pBefore"]);
    assert_eq!(daily::move_incident(&q, &p, q.from_day, q.from_day), Ok(Some(incident_of(&m["pAfter"]))));
    // An unbinding: the identity's state to the wallet's address account.
    let u = &x["unbinding"];
    let after = incident_of(&m["pAfter"]);
    assert_eq!(
        daily::move_incident(&after, &none, after.from_day, after.from_day),
        Ok(Some(incident_of(&u["incident"])))
    );
}
