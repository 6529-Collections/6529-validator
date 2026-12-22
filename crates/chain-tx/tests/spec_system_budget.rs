//! CHAIN-SPEC 3.2's two system rules against the
//! spec's vectors: the system-budget rule, the worst day's must-end work,
//! 8.1's lapse sweep first in each block at its cap, 7.5's settle walk at
//! its worst churn and a class-S raise, within 70% of the day's system
//! budget (`Rules::worst_system_day`, `least_system_work_bps`; vectors
//! `leastSystemWorkBps`, `sweepFirst` and 8.9's `v1BudgetDays`); the commit
//! rule, a block's system writes within 2% of the vote deadline at 14.3 us
//! a record (`Rules::system_commit_records`, `system_commit_ns`; vector
//! `systemCommit`); 7.5's
//! figures that follow from them, test-side (`settle_bound`, `gap_walks`,
//! `gap_catch_up`, `off_roster_lists`, `off_roster_pass`, as the
//! reference's `schedule` names them; vectors `settleLag` and
//! `v1BudgetDays`); and 5.4's rule version 1 prices as 8.9's `v1Prices`
//! states them. The invalid schedules each rule refuses are
//! `spec_schedule`'s.

use chain_tx::hash::{unhex, unhex32};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::params::Param;
use chain_tx::rules::{self, Rules};
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::work;
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn n(v: &Value) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

/// A figure in us, a decimal of at most three places, in exact ns.
fn ns(v: &Value) -> u64 {
    let s = v.to_string();
    let (int, frac) = s.split_once('.').unwrap_or((&s, ""));
    assert!(frac.len() <= 3 && frac.bytes().all(|b| b.is_ascii_digit()), "not a us figure in ns: {s}");
    int.parse::<u64>().unwrap() * 1_000 + format!("{frac:0<3}").parse::<u64>().unwrap()
}

fn big(v: &Value) -> u128 {
    u128::from(n(v))
}

fn entry(e: &Value) -> Entry {
    let s = |v: &Value| v.as_str().unwrap().to_string();
    let params: Vec<Param> = e["params"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| (n(&p["key"]) as u16, unhex(&s(&p["value"])).unwrap()))
        .collect();
    Entry {
        rule_version: n(&e["ruleVersion"]) as u32,
        params,
        params_hash: unhex32(&s(&e["paramsHash"])).unwrap(),
        activation_slot: n(&e["activationSlot"]),
        activation_time_ms: n(&e["activationTimeMs"]),
        program_ids_root: unhex32(&s(&e["programIdsRoot"])).unwrap(),
    }
}

fn schedule(entries: &Value) -> Schedule {
    let es: Vec<Entry> = entries.as_array().unwrap().iter().map(entry).collect();
    Schedule::new(es, NETWORK_ID_VALIDATOR_2)
}

/// A valid schedule's last rule set.
fn last_rules(entries: &Value) -> Rules {
    let sched = schedule(entries);
    assert_eq!(sched.check(), Vec::<String>::new());
    sched.rules(sched.entries().len() - 1).unwrap().clone()
}

/// A share of the day's system budget, in tenths of a percent, rounded.
fn share_tenths(work: u128, budget: u128) -> u128 {
    (work * 1_000 + budget / 2) / budget
}

/// A vector's figure in tenths of a percent.
fn tenths(v: &Value) -> u128 {
    (v.as_f64().unwrap() * 10.0).round() as u128
}

/// A figure as the reference rounds it, to `places` decimals.
fn fixed(x: f64, places: usize) -> String {
    format!("{x:.places$}")
}

fn fixed_of(v: &Value, places: usize) -> String {
    fixed(v.as_f64().unwrap(), places)
}

/// Rule version 1's read price, at which 3.2's figures are priced.
fn fr(old: u64, compute: u64) -> u64 {
    let read = work::Prices::table(rules::RuleSetKind::V1).read();
    work::from_reads(old, compute, read)
}

#[test]
fn the_commit_rule() {
    let v = vectors();
    let x = &v["3"]["systemCommit"];
    let w = &x["unitWrites"];
    assert_eq!(
        [
            n(&w["settle"]),
            n(&w["deletion"]),
            n(&w["scan"]),
            n(&w["offRosterRemoval"]),
            n(&w["offRosterSettle"]),
            n(&x["blockSharedWrites"])
        ],
        [
            rules::UNIT_WRITES_SETTLE,
            rules::UNIT_WRITES_DELETION,
            rules::UNIT_WRITES_SCAN,
            rules::UNIT_WRITES_OFF_ROSTER_REMOVAL,
            rules::UNIT_WRITES_OFF_ROSTER_SETTLE,
            rules::BLOCK_SHARED_WRITES
        ]
    );
    assert_eq!(
        (ns(&x["commitUsPerRecord"]), n(&x["shareBps"])),
        (rules::COMMIT_NS_MAX, u64::from(rules::COMMIT_SHARE_BPS))
    );
    let check = |r: &Rules, c: &Value| {
        let (records, p) = r.system_commit_records();
        let parts = &c["parts"];
        assert_eq!(
            [records, p.chunked, p.raise, p.scan, p.sweep, p.off_roster, p.renewal_marks, p.shared],
            ["records", "chunked", "raise", "scan", "sweep", "offRoster", "renewalMarks", "shared"]
                .map(|k| n(if k == "records" { &c[k] } else { &parts[k] }))
        );
        assert_eq!(
            (r.system_commit_ns(), u64::from(r.system_chunk_items)),
            (ns(&c["commitUs"]), n(&c["systemChunkItems"]))
        );
        assert!(r.commit_rule_holds());
    };
    // Entry 0: 13,805 records, 197.4 ms. The sweep's 47 at its cap, AUTH's
    // 8 items and one more, 4 a removal, its 10 LapseBits chunks and
    // LapseSweep; the best-effort walk's 123, 19 units of 6 at its 13.5%,
    // the last a settle of 8, and OffRosterWalk; the renewals' marks, 10.
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    assert_eq!(u64::from(v1.vote_deadline_ms), n(&x["voteDeadlineMs"]));
    check(&v1, &x["entry0"]);
    assert_eq!((v1.lapse_chunks(), v1.sweep_cap()), (10, 9));
    // The edge, 1,791 units a block: its schedule is valid, and 1,792, one
    // past it, is refused (`invalidSchedules`).
    let edge = last_rules(&x["edge"]["entries"]);
    check(&edge, &x["edge"]);
    assert_eq!((v1.most_system_chunk_items(), edge.most_system_chunk_items()), (1_791, 1_791));
    let over = Rules { system_chunk_items: 1_792, ..v1.clone() };
    assert_eq!(over.faults(), ["a block's system commit at most 2% of the vote deadline (3.2, 8.3)"]);
}

#[test]
fn the_least_system_work_bps() {
    // 3.2's table: each row's schedule is valid at its least value, and
    // that is least_system_work_bps; one step under is `invalidSchedules`'.
    let v = vectors();
    let rows = v["3"]["leastSystemWorkBps"].as_array().unwrap();
    assert_eq!(rows.len(), 12);
    let mut got = Vec::new();
    for row in rows {
        let r = last_rules(&row["entries"]);
        assert_eq!(u64::from(r.max_roster_keys), n(&row["maxRosterKeys"]));
        assert_eq!(u64::from(r.fault_exclusion_from), n(&row["faultExclusionFrom"]));
        assert_eq!(u64::from(r.system_work_bps), n(&row["leastSystemWorkBps"]));
        assert_eq!(r.least_system_work_bps().map(u64::from), Some(n(&row["leastSystemWorkBps"])), "{row}");
        let under = Rules { system_work_bps: r.system_work_bps - 100, ..r.clone() };
        assert!(under.worst_system_day().0 * 10 > under.system_day_budget() * 7);
        got.push(r.system_work_bps);
    }
    // 13,796, 14,407, 20,000 and 32,000 keys; exclusion off, on, bars.
    assert_eq!(got, [900, 1_000, 1_000, 1_000, 1_100, 1_100, 1_300, 1_400, 1_400, 2_000, 2_100, 2_200]);
}

/// 3.2's 70% rule with the sweep first and inside it (vector
/// `sweepFirst`): each exclusion answer at 1,000 and 1,100, its must-end
/// work, the sweep's 394,346,000 among it, its share in basis points and
/// its schedule's verdict.
#[test]
fn the_sweep_first_inside_the_rule() {
    let v = vectors();
    let rows = v["3"]["sweepFirst"].as_array().unwrap();
    assert_eq!(rows.len(), 8);
    for row in rows {
        let name = row["name"].as_str().unwrap();
        let sched = schedule(&row["entries"]);
        let fails: Vec<String> =
            row["failures"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect();
        assert_eq!(sched.check(), fails, "{name}");
        let r = sched.rules(sched.entries().len() - 1).unwrap();
        assert_eq!(u64::from(r.system_work_bps), n(&row["systemWorkBps"]), "{name}");
        let (total, day) = r.worst_system_day();
        let budget = r.system_day_budget();
        assert_eq!((total, day.sweep, budget), (big(&row["mustEnd"]), big(&row["sweep"]), big(&row["dayBudget"])));
        assert_eq!(total * 10_000 / budget, big(&row["shareBps"]), "{name}");
        assert_eq!(total * 10 <= budget * 7, row["passes"].as_bool().unwrap(), "{name}");
    }
}

/// The days a five-day run of the worst day gives (8.9's
/// `v1BudgetDays`, the reference's `budget_days_vectors`): the must-end
/// work first, then 7.5's best-effort walk's share of the room left,
/// then the roster scan at 8.1's bound, carried while it lags. Each day:
/// (must-end backlog, the walk's work, the scan left).
fn days_of(r: &Rules, scan_bound: u128) -> Vec<(u128, u128, u128)> {
    let (worst, _) = r.worst_system_day();
    let cap = r.system_day_budget();
    let (mut must, mut scan, mut out) = (0, scan_bound, Vec::new());
    for _ in 0..5 {
        must += worst;
        let served = must.min(cap);
        must -= served;
        let room = cap - served;
        let off = room * u128::from(r.off_roster_work_bps) / 10_000;
        let ran = scan.min(room - off);
        scan -= ran;
        out.push((must, off, scan));
    }
    out
}

#[test]
fn the_worst_day() {
    // 8.9's v1BudgetDays: rule version 1's worst day at 1,000, 62.3% of
    // the day's 5.76 billion, by part (the settle 35.9%, the raise 19.5%,
    // the sweep 6.8%), with the scan outside the rule; at 250, the
    // mutation, 249.1% and a backlog that grows; the scan at 8.1's bound
    // ending on the fourth day.
    let v = vectors();
    let x = &v["8"]["v1BudgetDays"];
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    for (case, r) in [("ruleVersion1", v1.clone()), ("mutationAt250", Rules { system_work_bps: 250, ..v1.clone() })] {
        let c = &x[case];
        assert_eq!(u64::from(r.system_work_bps), n(&c["systemWorkBps"]), "{case}");
        let (total, day) = r.worst_system_day();
        let p = &c["parts"];
        let u = &p["raiseUnit"];
        assert_eq!((r.system_day_budget(), total), (big(&c["dayBudget"]), big(&c["worstDay"])), "{case}");
        assert_eq!(
            [day.settle, day.raise, day.sweep, day.scan_outside_the_rule],
            [big(&p["settle"]), big(&p["raise"]), big(&p["sweep"]), big(&p["scanOutsideTheRule"])],
            "{case}"
        );
        assert_eq!((n(&p["bindingStep"]), n(&p["queue"])), (0, 0));
        let ru = day.raise_unit;
        assert_eq!(
            [ru.accounts, ru.reads, ru.writes, ru.work],
            [n(&u["accounts"]), n(&u["reads"]), n(&u["writes"]), n(&u["work"])],
            "{case}"
        );
        // The scan of 308,484 accounts, 20,000 RU each.
        let scan_bound = 308_484 * u128::from(fr(3_000, 1_500) + fr(1_000, 0));
        assert_eq!(scan_bound, big(&c["scanAtBound"]));
        let days = days_of(&r, scan_bound);
        let want: Vec<(u128, u128, u128)> = c["days"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (big(&d["mustEndBacklog"]), big(&d["offRosterWalk"]), big(&d["scanLeft"])))
            .collect();
        assert_eq!(days, want, "{case}");
        for d in c["days"].as_array().unwrap() {
            assert_eq!(share_tenths(total, r.system_day_budget()), tenths(&d["mustEndShare"]), "{case}");
        }
    }
    assert_eq!(share_tenths(v1.worst_system_day().0, v1.system_day_budget()), 623);
    let ends = days_of(&v1, big(&x["ruleVersion1"]["scanAtBound"])).iter().position(|d| d.2 == 0).unwrap() + 1;
    assert_eq!(ends as u64, n(&x["ruleVersion1"]["scanEndsOnDay"]));
    // 7.5's walk at a seat: key churn 120,900, account churn 143,100
    // (vector v1ChurnDay's model), the settle at the larger.
    let m = &v["7"]["v1ChurnDay"]["model"];
    let s = v1.seat_walk(1, None);
    assert_eq!([s.key_churn, s.account_churn, s.seat], [n(&m["keyChurn"]), n(&m["accountChurn"]), n(&m["seat"])]);
    assert_eq!(v1.worst_system_day().1.settle, v1.roster_walk(1, None));
}

/// 3.2's figures for entry 0, exclusion on and bars at 1,000 (8.9's
/// `v1BudgetDays.shares`): the must-end work by part, the room it leaves,
/// 7.5's best-effort walk's share of it and the scan's, and the days a
/// scan at 8.1's bound takes.
#[test]
fn the_shares_of_the_day() {
    let v = vectors();
    let x = &v["8"]["v1BudgetDays"]["shares"];
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let scan_bound = 308_484 * u128::from(fr(3_000, 1_500) + fr(1_000, 0));
    for (case, r) in [
        ("entry0", v1.clone()),
        ("exclusionOn", Rules { fault_exclusion_from: 1, ..v1.clone() }),
        ("bars", Rules { fault_exclusion_from: 2, ..v1.clone() }),
    ] {
        let c = &x[case];
        let (must, day) = r.worst_system_day();
        let budget = r.system_day_budget();
        let room = budget - must;
        let off = room * u128::from(r.off_roster_work_bps) / 10_000;
        for (k, ru) in [
            ("settle", day.settle),
            ("raise", day.raise),
            ("sweep", day.sweep),
            ("mustEnd", must),
            ("room", room),
            ("offRosterWalk", off),
            ("scan", room - off),
        ] {
            assert_eq!(big(&c[k]["ru"]), ru, "{case} {k}");
            assert_eq!(share_tenths(ru, budget), tenths(&c[k]["share"]), "{case} {k}");
        }
        assert_eq!(c["mustEnd"]["passes"].as_bool(), Some(must * 10 <= budget * 7));
        let pass = scan_bound as f64 / (room - off) as f64;
        assert_eq!(fixed(pass, 2), fixed_of(&c["scan"]["passDays"], 2), "{case}");
    }
}

/// 8.9's v1BudgetDays.rule, every row (vectors_v1.py's `case`s): each
/// rule set the reference builds, its worst day's share of the day's
/// budget and `faults` against `check_rule_set`, valid or not and the exact
/// failures in order. Rule version 1's entry 0; each C11 change at its
/// least systemWorkBps, 1,000 for each, and one step under; the longest
/// faultWindowDays that passes at 1,000, 8, the first that fails and it at
/// 1,100, each with randaoKeepMs of the window and three days; and an
/// [L]-keyed rule set at 250 and 32,000 keys, which the rules still check.
#[test]
fn every_row_of_the_rule() {
    let v = vectors();
    let x = &v["8"]["v1BudgetDays"];
    let rows = x["rule"].as_array().unwrap();
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let mut sets: Vec<(String, Rules)> = vec![("rule version 1's entry 0".into(), v1.clone())];
    type Change = fn(&mut Rules);
    let c11: [(&str, Change); 3] = [
        ("C11 answered with option (a), faultExclusionFrom 1", |r| r.fault_exclusion_from = 1),
        ("safetyExclusion 1", |r| r.safety_exclusion = 1),
        ("C11 answered with option (c), faultExclusionFrom 2", |r| r.fault_exclusion_from = 2),
    ];
    let thousands = |n: u16| if n >= 1_000 { format!("{},{:03}", n / 1_000, n % 1_000) } else { n.to_string() };
    for (name, change) in c11 {
        let mut r = v1.clone();
        change(&mut r);
        let least = r.least_system_work_bps().unwrap();
        assert_eq!(least, 1_000, "{name}");
        sets.push((
            format!("{name} at {}, its least", thousands(least)),
            Rules { system_work_bps: least, ..r.clone() },
        ));
        let under = least - 100;
        sets.push((format!("{name} at {}, one step under", thousands(under)), Rules { system_work_bps: under, ..r }));
    }
    let window = |days: u16, bps| Rules {
        fault_window_days: days,
        randao_keep_ms: (u64::from(days) + 3) * 86_400_000,
        system_work_bps: bps,
        ..v1.clone()
    };
    let edge = (5..20u16).filter(|w| window(*w, 1_000).faults().is_empty()).max().unwrap();
    assert_eq!(u64::from(edge), n(&x["faultWindowEdge"]));
    sets.push((format!("faultWindowDays {edge} at 1,000, the longest window that passes"), window(edge, 1_000)));
    sets.push((format!("faultWindowDays {} at 1,000, the first that fails", edge + 1), window(edge + 1, 1_000)));
    sets.push((format!("faultWindowDays {} at 1,100", edge + 1), window(edge + 1, 1_100)));
    let l = Rules::with_later_ops(NETWORK_ID_VALIDATOR_2);
    sets.push((
        "an [L]-keyed rule set under the shipped registry at 250 and 32,000 keys: still checked".into(),
        Rules { system_work_bps: 250, max_roster_keys: 32_000, ..l },
    ));
    // Every row is run: one more in the vector fails here.
    assert_eq!(sets.len(), rows.len());
    assert_eq!(rows.len(), 11);
    for ((name, r), row) in sets.iter().zip(rows) {
        assert_eq!(row["name"].as_str(), Some(name.as_str()));
        assert_eq!(u64::from(r.system_work_bps), n(&row["systemWorkBps"]), "{name}");
        let share = share_tenths(r.worst_system_day().0, r.system_day_budget());
        assert_eq!(share, tenths(&row["share"]), "{name}");
        let failures: Vec<String> =
            row["failures"].as_array().unwrap().iter().map(|f| f.as_str().unwrap().to_string()).collect();
        assert_eq!(r.faults(), failures, "{name}");
        assert_eq!(r.values_valid(), row["valid"].as_bool().unwrap(), "{name}");
    }
}

/// Rule set L (`Rules::with_later_ops`, the reference's RULE_SET_L at
/// the reference) against the reference's `check_rule_set`: its 9
/// November budget, 250 bps of TXS's 20,000,000 RU a block, holds the
/// worst day 3.2 counts at rule version 1's prices at 398.0%, so `faults`
/// gives the 70% rule's fault, as `check_rule_set(RULE_SET_L)` does, and
/// the test-only check none, as `check_rule_set(RULE_SET_L,
/// test_only=True)`. The worst day: the settle, 2,070,111,600, the sweep,
/// 394,346,000, and a raise over 13,796 keys at a unit of 236,800 (12
/// accounts, where identities can move keys, 61 reads and 25 writes with
/// exclusion on), 5,731,350,400 RU of a budget of 1,440,000,000, its least
/// systemWorkBps 1,500; its commit, 13,546 records, holds the rule up to
/// 1,810 units a block at 14.3 us a record (`most_system_chunk_items`).
/// A rule set L schedule is checked the test-only way
/// (`Schedule::new_l`), as 3.3 says: its harness builds its schedules
/// `test_only`.
#[test]
fn rule_set_l_against_the_reference() {
    let l = Rules::with_later_ops(NETWORK_ID_VALIDATOR_2);
    let budget = "systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)";
    assert_eq!(l.faults(), [budget]);
    assert!(!l.values_valid());
    assert_eq!(l.faults_test_only(), Vec::<String>::new());
    let (worst, day) = l.worst_system_day();
    assert_eq!(
        (worst, day.settle, day.raise, day.sweep, l.system_day_budget()),
        (5_731_350_400, 2_070_111_600, 3_266_892_800, 394_346_000, 1_440_000_000)
    );
    let u = day.raise_unit;
    assert_eq!((u.accounts, u.reads, u.writes, u.work), (12, 61, 25, 236_800));
    assert_eq!(share_tenths(worst, l.system_day_budget()), 3_980);
    assert_eq!(l.least_system_work_bps(), Some(1_500));
    let (records, p) = l.system_commit_records();
    assert_eq!(
        (records, p.chunked, p.raise, p.scan, p.sweep, p.off_roster, p.renewal_marks, p.shared),
        (13_546, 13_312, 75, 52, 47, 39, 10, 11)
    );
    assert_eq!(l.most_system_chunk_items(), 1_810);
    // Its schedule, entry 0 at its own day, passes as the reference's L
    // harness passes it.
    let e = Entry::new(1, l.params(), 0, u64::from(l.issuance_start_day) * 86_400_000);
    assert_eq!(Schedule::new_l(vec![e.clone()], NETWORK_ID_VALIDATOR_2).check(), Vec::<String>::new());
    // The same entry under rule version 1's definitions is not a rule
    // version 1 schedule: rule set L's keys are not registered there.
    assert!(!Schedule::new(vec![e], NETWORK_ID_VALIDATOR_2).check().is_empty());
}

#[test]
fn rule_version_1s_prices() {
    // 8.9's v1Prices: 5.4's cold read price and what it builds, chain-tx's
    // part; the settle's rows are chain-econ's, the scan's, the binding
    // step's and the fix's chain-exec's, the switch's the switch round's.
    let v = vectors();
    let x = &v["8"]["v1Prices"];
    let p = *work::Prices::table(rules::RuleSetKind::V1);
    assert_eq!(n(&x["designRecords"]), 64_000_000);
    assert_eq!((p.read(), p.absent(), p.commit()), (n(&x["readRu"]), n(&x["absentRu"]), n(&x["commitRu"])));
    assert_eq!(p.transfer_op_work(), n(&x["transferOpWork"]));
    // The least maxWork: opWork, one secp256k1 signature and the 800
    // state bytes at 50 RU a byte.
    let r = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let least = p.transfer_op_work() + work::SECP256K1_SIG_WORK + (236 + 564) * u64::from(r.state_ru_per_byte);
    assert_eq!(least, n(&x["leastMaxWork"]));
    assert_eq!((p.credit(), x["settle"]["credit"].as_u64()), (11_100, Some(11_100)));
    assert_eq!(p.auth().cap_wallet(), n(&x["scan"]["wallet"]));
    // The worst day's settle reads 3.2 counts, at draft A's prices: an
    // account's turn, the fold into an own bucket (29,600), the chunk.
    let s = &x["settle"];
    assert_eq!([fr(2_000, 0), fr(4_000, 0), fr(2_500, 0)], [n(&s["account"]), n(&s["fold"]), n(&s["chunk"])]);
}

// ------------------------------------------------- 7.5's figures, test-side

/// 7.5's bound on the active validators' payouts (the reference's
/// `schedule.settle_bound`): the room a day leaves the settle's walk, the
/// day's system budget less the rest of the must-end work, and the least
/// L whose walk W(L) fits L days of it, at most 16; a day's payouts end
/// within `ceil(W(L) / room) + 1` days. (budget, room, L, W(L), lag).
fn settle_bound(r: &Rules) -> Option<(u128, u128, u64, u128, u128)> {
    let (total, day) = r.worst_system_day();
    let budget = r.system_day_budget();
    let room = budget.checked_sub(total - day.settle).filter(|x| *x > 0)?;
    (1..=MAX_SETTLE_LAG_DAYS).find_map(|days| {
        let w = r.roster_walk(days, None);
        (w <= u128::from(days) * room).then(|| (budget, room, days, w, w.div_ceil(room) + 1))
    })
}

/// 3.2's bound on the walk's lag: at most this many days.
const MAX_SETTLE_LAG_DAYS: u64 = 16;

/// The walks after a gap of `gap` days at 7.5's worst roster (the
/// reference's `schedule.gap_walks`), each (days, the walk before's days,
/// its run in days), on an exact clock in units of 1 / room.
fn gap_walks(r: &Rules, gap: u64) -> Vec<(u64, u64, f64)> {
    let room = settle_bound(r).unwrap().1;
    let (mut out, mut now, mut done, mut prev) = (Vec::new(), u128::from(gap) * room, 0u64, 1u64);
    for _ in 0..4 * gap + 4 * MAX_SETTLE_LAG_DAYS {
        let days = (now / room) as u64 - done;
        if days == 0 {
            now = (now / room + 1) * room;
            continue;
        }
        let t = r.roster_walk(days, Some(prev));
        out.push((days, prev, t as f64 / room as f64));
        if days == 1 && t <= room {
            return out;
        }
        (done, prev, now) = ((now / room) as u64, days, now + t);
    }
    panic!("the walks after a gap do not come back to one day")
}

/// The catch-up after a gap (the reference's `schedule.gap_catch_up`): each
/// walk (days, the walk before's, starts and ends after the resume), the
/// gap's first day paid after, the latest a day after the resume is paid,
/// and the first day after the resume from which every day is within the
/// bound's lag again.
struct CatchUp {
    walks: Vec<(u64, u64, f64, f64)>,
    first_paid_after: f64,
    latest_after_resume: f64,
    bound_back_from_day: u64,
    lag: u128,
}

fn gap_catch_up(r: &Rules, gap: u64) -> CatchUp {
    let (_, room, _, _, lag) = settle_bound(r).unwrap();
    let f = |x: i128| x as f64 / room as f64;
    let (mut walks, mut late) = (Vec::new(), std::collections::BTreeMap::<u64, i128>::new());
    let (mut now, mut done, mut prev) = (i128::from(gap) * room as i128, 0u64, 1u64);
    let r_ = room as i128;
    for _ in 0..8 * gap + 8 * MAX_SETTLE_LAG_DAYS {
        let days = (now / r_) as u64 - done;
        if days == 0 {
            now = (now / r_ + 1) * r_;
            continue;
        }
        let t = r.roster_walk(days, Some(prev)) as i128;
        let end = now + t;
        for d in done + 1..=done + days {
            late.insert(d, end - (i128::from(d) - 1) * r_);
        }
        let start = now - i128::from(gap) * r_;
        walks.push((days, prev, f(start), f(end - i128::from(gap) * r_)));
        let steady = days == 1 && prev == 1 && now % r_ == 0 && t <= r_;
        (done, prev, now) = ((now / r_) as u64, days, end);
        if steady {
            let mut after: std::collections::BTreeMap<u64, i128> =
                late.iter().filter(|(d, _)| **d > gap).map(|(d, x)| (d - gap, *x)).collect();
            if after.is_empty() {
                after.insert(1, late[&gap]);
            }
            let lag_n = lag as i128 * r_;
            let back = *after.keys().find(|k| after.range(**k..).all(|(_, x)| *x <= lag_n)).unwrap();
            return CatchUp {
                walks,
                first_paid_after: f(late[&1]),
                latest_after_resume: f(*after.values().max().unwrap()),
                bound_back_from_day: back,
                lag,
            };
        }
    }
    panic!("the catch-up does not end")
}

/// The settles an own bucket holding `amount` takes to vest down to
/// vestDust and close (7.4; the reference's `schedule.vest_lifetime`).
fn vest_lifetime(r: &Rules, amount: u128) -> u64 {
    let (mut u, mut days) = (amount, 0);
    while u > 0 {
        u -= if u <= r.vest_dust { u } else { u.div_ceil(u128::from(r.vest_divisor)) };
        days += 1;
    }
    days
}

/// 7.5's off-roster list sizes at its formula's bound (the reference's
/// `schedule.off_roster_lists`): lease churn and an empty authorization's,
/// each (churn a day, lifetime, accounts).
fn off_roster_lists(r: &Rules, r0: u128) -> [(u128, u64, u128); 2] {
    let k = u128::from(r.max_roster_keys);
    let lease = k * 86_400_000 / u128::from(r.lease_ms);
    [lease, k].map(|churn| {
        let life = vest_lifetime(r, r0 / churn);
        (churn, life, (churn * u128::from(life)).min(u128::from(r.vest_divisor) * r0 / r.vest_dust))
    })
}

/// The best-effort walk's pass over `accounts` off-roster accounts, in
/// days, normally and on the worst day modelled (the reference's
/// `schedule.off_roster_pass`), never under offRosterSettleDays.
fn off_roster_pass(r: &Rules, accounts: u128) -> (f64, f64) {
    let budget = r.system_day_budget();
    let share = u128::from(r.off_roster_work_bps) * budget / 10_000;
    let free = budget - r.worst_system_day().0;
    // settle.off_unit_estimate at rule version 1's prices: the closed form's
    // 1,500 of compute, or under vestRule 2 VestEntries' read and the linear
    // range (`Rules::off_roster_unit`).
    let unit = u128::from(r.off_roster_unit());
    assert!(r.is_linear() || unit == u128::from(fr(2_000, 0) + fr(3_500, 500) + fr(500, 0) + fr(1_500, 0) + 1_500));
    let k = f64::from(r.off_roster_settle_days);
    let normal = (accounts * unit) as f64 / share as f64;
    let worst = (accounts * unit * budget) as f64 / (share * free) as f64;
    (normal.max(k), worst.max(k))
}

/// 7.5's figures (vectors `settleLag` and `v1BudgetDays`): the bound at
/// entry 0, offRosterSettleDays 1, exclusion on and bars, a 2-day lag each
/// at any off-roster list; the off-roster lists at their formula's bound;
/// the best-effort walk's passes at 10k, 100k and those lists; the walks
/// after a 20-day gap; and the catch-up after gaps of 2, 5 and 20 days.
#[test]
fn the_settles_figures() {
    let v = vectors();
    let x = &v["3"]["settleLag"];
    assert_eq!(n(&x["maxSettleLagDays"]), MAX_SETTLE_LAG_DAYS);
    let r0: u128 = v["7"]["issuance"]["r0"].as_str().map(|s| s.parse().unwrap()).unwrap_or_else(|| {
        let f = v["7"]["issuance"]["r0"].as_f64().unwrap();
        assert_eq!(f, 8.975_396e24);
        8_975_396 * 10u128.pow(18)
    });
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let lists = off_roster_lists(&v1, r0);
    for (got, k) in lists.iter().zip(["lease", "empty"]) {
        for w in [&x["offRosterLists"][k], &v["8"]["v1BudgetDays"]["offRosterLists"][k]] {
            assert_eq!(*got, (big(&w["churnADay"]), n(&w["lifetimeDays"]), big(&w["accounts"])), "{k}");
        }
    }
    let check_bound = |r: &Rules, w: &Value, name: &str| {
        let (budget, room, days, walk, lag) = settle_bound(r).unwrap();
        assert_eq!(
            (budget, room, days, walk, lag),
            (big(&w["dayBudget"]), big(&w["room"]), n(&w["walkDays"]), big(&w["walk"]), big(&w["lagDays"])),
            "{name}"
        );
        assert_eq!(lag, 2, "{name}");
    };
    let check_passes = |r: &Rules, w: &Value, name: &str| {
        let lists = off_roster_lists(r, r0);
        for (k, accounts) in [("10k", 10_000), ("100k", 100_000), ("lease", lists[0].2), ("empty", lists[1].2)] {
            let (normal, worst) = off_roster_pass(r, accounts);
            let c = &w[k];
            assert_eq!(big(&c["accounts"]), accounts, "{name} {k}");
            assert_eq!(fixed(normal, 1), fixed_of(&c["normalDays"], 1), "{name} {k}");
            assert_eq!(fixed(worst, 1), fixed_of(&c["worstDays"], 1), "{name} {k}");
        }
    };
    // settleLag's valid rule sets, each its schedule.
    let names = ["rule version 1's entry 0", "offRosterSettleDays 1", "exclusion on", "bars"];
    let valid = x["valid"].as_array().unwrap();
    assert_eq!(valid.len(), names.len());
    for (w, name) in valid.iter().zip(names) {
        assert_eq!(w["name"].as_str(), Some(name));
        let r = last_rules(&w["entries"]);
        check_bound(&r, w, name);
        check_passes(&r, &w["offRosterPass"], name);
    }
    // v1BudgetDays' bound and passes.
    let b = &v["8"]["v1BudgetDays"];
    for (k, r) in [
        ("launch", v1.clone()),
        ("offRosterSettleDays1", Rules { off_roster_settle_days: 1, ..v1.clone() }),
        ("exclusionOn", Rules { fault_exclusion_from: 1, ..v1.clone() }),
        ("bars", Rules { fault_exclusion_from: 2, ..v1.clone() }),
    ] {
        check_bound(&r, &b["settleBound"][k], k);
    }
    check_passes(&v1, &b["offRosterPass"], "v1BudgetDays");
    // The walks after a 20-day gap: 20 days, then 7, 6, 3, 2 and 1.
    let walks = gap_walks(&v1, 20);
    for w in [&x["gapWalks"], &b["gap"]["walks"]] {
        let want: Vec<(u64, u64, String)> = w
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (n(&w["days"]), n(&w["afterDays"]), fixed_of(&w["runDays"], 2)))
            .collect();
        let got: Vec<(u64, u64, String)> = walks.iter().map(|(d, a, t)| (*d, *a, fixed(*t, 2))).collect();
        assert_eq!(got, want);
    }
    assert_eq!(n(&b["gap"]["gapDays"]), 20);
    assert_eq!(walks.iter().map(|w| w.0).collect::<Vec<_>>(), [20, 7, 6, 3, 2, 1]);
    // The catch-up after gaps of 2, 5 and 20 days: 3.0 days late at most
    // after 5, 13.4 after 20, the bound back from the twentieth day.
    let catch = x["catchUp"].as_array().unwrap();
    for (c, gap) in catch.iter().zip([2, 5, 20]) {
        assert_eq!(n(&c["gapDays"]), gap);
        let got = gap_catch_up(&v1, gap);
        let want: Vec<(u64, u64, String, String)> = c["walks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| (n(&w["days"]), n(&w["afterDays"]), fixed_of(&w["startsAfter"], 2), fixed_of(&w["endsAfter"], 2)))
            .collect();
        let walks: Vec<(u64, u64, String, String)> =
            got.walks.iter().map(|(d, a, s, e)| (*d, *a, fixed(*s, 2), fixed(*e, 2))).collect();
        assert_eq!(walks, want, "gap {gap}");
        assert_eq!(fixed(got.first_paid_after, 2), fixed_of(&c["gapDayOnePaidAfter"], 2), "gap {gap}");
        assert_eq!(fixed(got.latest_after_resume, 2), fixed_of(&c["latestAfterResume"], 2), "gap {gap}");
        assert_eq!((got.bound_back_from_day, got.lag), (n(&c["boundBackFromDay"]), big(&c["lagDays"])), "gap {gap}");
    }
}

// ------------------------------------------------- rule version 3's budget

/// 7.5's off-roster list sizes under vestRule 2 (7.4, the reference's
/// `schedule.off_roster_lists`): an account stays
/// listed until a pass of the best-effort walk finds its bucket empty, at
/// most `vestDivisor` days after it left and a pass more, so `N = d x churn
/// x rate / (rate - churn)`, at least `churn x (d + offRosterSettleDays)`,
/// and no bound where the walk's rate on a churn day is at most the churn.
/// Each (churn a day, lifetime, the rate on a churn day, accounts or the
/// list's growth a day).
type LinearList = (u128, u64, u128, Result<u128, u128>);

fn off_roster_lists_linear(r: &Rules) -> [LinearList; 2] {
    let k = u128::from(r.max_roster_keys);
    let lease = k * 86_400_000 / u128::from(r.lease_ms);
    let rate = r.off_roster_rate_at(r.churn_day_work());
    let life = u64::from(r.vest_divisor);
    [lease, k].map(|churn| {
        if rate <= churn {
            return (churn, life, rate, Err(churn - rate));
        }
        let n = (u128::from(life) * churn * rate).div_ceil(rate - churn);
        (churn, life, rate, Ok(n.max(churn * u128::from(life + u64::from(r.off_roster_settle_days)))))
    })
}

/// 3.2's figures at rule version 3 (the draft rules lines
/// 38747-38748 and 47068-47086; vector `"7".linearVesting.budget`, the
/// reference's `vectors_linear.budget`): entry 0's values with rule version
/// 3's entry, at rule version 1's prices. 3.2's rules hold: this
/// release's guards are both gone with their code. The day's budget; the worst day with exclusion off
/// at 67.7%, C11's three answers at 1,100; rule version 1's beside it; the
/// least `systemWorkBps` table at 13,796, 14,407, 20,000 and 32,000 keys;
/// the settle's lag bound; a block's system commit; the best-effort walk's
/// unit, its rate on a light day (19,361, and 13,068 at offRosterWorkBps
/// 1,350) and on a churn day, the lists it then bounds and its pass; and
/// rule version 3's prices as chain-tx states them. The switch's deletion
/// at rule version 4 (`switchDeletionRuleVersion4`,
/// `switchStepRuleVersion4`) is chain-econ's spec_linear's.
#[test]
fn rule_version_3s_budget() {
    let v = vectors();
    let b = &v["7"]["linearVesting"]["budget"];
    let v1 = Rules::v1(NETWORK_ID_VALIDATOR_2);
    let entry = &b["ruleVersion3Entry"];
    assert_eq!(entry, &v["3"]["ruleV3Entry"]);
    let rs = Rules {
        version: rules::LIVENESS_RULE_VERSION,
        proposer_window_epochs: n(&entry["proposerWindowEpochs"]) as u16,
        vest_rule: n(&entry["vestRule"]) as u16,
        vest_divisor: n(&entry["vestDivisor"]) as u16,
        off_roster_work_bps: n(&entry["offRosterWorkBps"]) as u16,
        ..v1.clone()
    };
    assert_eq!(rs.faults(), Vec::<String>::new());
    let day = rs.system_day_budget();
    assert_eq!(day, big(&b["dayBudget"]));
    // The worst day, with C11's three answers.
    let worst = &b["worstSystemDay"];
    for (name, r) in [
        ("exclusionOff", rs.clone()),
        ("optionA", Rules { fault_exclusion_from: 1, ..rs.clone() }),
        ("safetyExclusion", Rules { safety_exclusion: 1, ..rs.clone() }),
        ("optionC", Rules { fault_exclusion_from: 2, ..rs.clone() }),
    ] {
        let (total, parts) = r.worst_system_day();
        let w = &worst[name];
        assert_eq!(
            (total, total * 10_000 / day, parts.settle, parts.raise, r.least_system_work_bps().map(u64::from)),
            (
                big(&w["ru"]),
                big(&w["shareBps"]),
                big(&w["settle"]),
                big(&w["raise"]),
                Some(n(&w["leastSystemWorkBps"]))
            ),
            "{name}"
        );
    }
    assert_eq!(n(&worst["exclusionOff"]["shareBps"]), 6_774);
    let (w1, p1) = v1.worst_system_day();
    assert_eq!((w1, p1.settle), (big(&b["ruleVersion1"]["ru"]), big(&b["ruleVersion1"]["settle"])));
    // The least systemWorkBps table (the reference's `_table`): at 20,000
    // keys 16 slots an epoch, at 32,000 18 with committeeCap 256 and VOTES
    // at 16 items and 9,000 bytes; each at its least passes 3.2, and a
    // step under breaks the budget rule.
    let budget_rule = "systemWorkBps holds the worst day's system work within 70% of the day's system budget (3.2)";
    let rows = b["leastSystemWorkBps"].as_array().unwrap();
    assert_eq!(rows.len(), 12);
    let mut i = 0;
    for keys in [13_796u16, 14_407, 20_000, 32_000] {
        for fx in [0u8, 1, 2] {
            let mut r = Rules {
                max_roster_keys: keys,
                fault_exclusion_from: fx,
                slots_per_epoch: match keys {
                    20_000 => 16,
                    32_000 => 18,
                    _ => 8,
                },
                ..rs.clone()
            };
            if keys == 32_000 {
                r.committee_cap = 256;
                r.section_caps[2] = rules::SectionCap { max_items: 16, max_bytes: 9_000, max_ru: 0 };
            }
            let least = r.least_system_work_bps().unwrap();
            let at = Rules { system_work_bps: least, ..r.clone() };
            assert_eq!(at.faults(), Vec::<String>::new(), "{keys} keys, exclusion {fx}");
            assert!(Rules { system_work_bps: least - 100, ..r }.faults().iter().any(|f| f == budget_rule));
            let row = &rows[i];
            let share = at.worst_system_day().0 * 10_000 / at.system_day_budget();
            assert_eq!(
                (u64::from(keys), u64::from(fx), u64::from(least), share),
                (
                    n(&row["maxRosterKeys"]),
                    n(&row["faultExclusionFrom"]),
                    n(&row["leastSystemWorkBps"]),
                    big(&row["shareBps"])
                ),
                "{keys} keys, exclusion {fx}"
            );
            i += 1;
        }
    }
    // The settle's lag bound and a block's system commit.
    let sb = &b["settleBound"];
    assert_eq!(
        settle_bound(&rs).unwrap(),
        (big(&sb["dayBudget"]), big(&sb["room"]), n(&sb["walkDays"]), big(&sb["walk"]), big(&sb["lagDays"]))
    );
    assert_eq!(rs.system_commit_records().0, n(&b["systemCommitRecords"]));
    // The best-effort walk: its unit, its rate on a light day, at 2,000
    // and 1,350, around the roster's 13,796 keys (3.2's capacity rule).
    assert_eq!(rs.off_roster_unit(), n(&b["offRosterUnit"]));
    assert_eq!(rs.off_roster_rate(), Some(big(&b["offRosterRate"])));
    let at_1350 = Rules { off_roster_work_bps: 1_350, ..rs.clone() };
    assert_eq!(at_1350.off_roster_rate(), Some(big(&b["offRosterRateAt1350"])));
    assert!(at_1350.off_roster_rate().unwrap() < 13_796 && 13_796 < rs.off_roster_rate().unwrap());
    // Rule version 3's prices as chain-tx states them for 3.2: VestEntries'
    // read, a unit's first day with it, the linear range and the pool's
    // read; the walk's unit is next_payout's (`settle.off_unit_estimate`).
    let p = &b["prices"];
    let vest = work::Prices::table(rules::RuleSetKind::V1).vest_read();
    assert_eq!(
        (vest, vest + rules::VEST_COMPUTE, rules::LINEAR_RANGE, vest),
        (n(&p["vestRead"]), n(&p["unitVestEntries"]), n(&p["linearRange"]), n(&p["poolEntries"]))
    );
    assert_eq!(work::Prices::table(rules::RuleSetKind::L).vest_read(), 500);
    assert_eq!(rs.off_roster_unit(), n(&p["nextPayoutUnit"]));
    // The off-roster lists at the walk's churn-day rate, and the walk's
    // pass at 10k, 100k and the lease churn's list; the empty
    // authorizations' churn outgrows it, 3,776 a day.
    let lists = off_roster_lists_linear(&rs);
    for ((churn, life, rate, n_or_growth), k) in lists.iter().zip(["lease", "empty"]) {
        let w = &b["offRosterLists"][k];
        assert_eq!((*churn, *life, *rate), (big(&w["churnADay"]), n(&w["lifetimeDays"]), big(&w["ratePerDay"])), "{k}");
        match n_or_growth {
            Ok(accounts) => {
                assert_eq!(*accounts, big(&w["accounts"]), "{k}");
                let pass = (*accounts as f64 / *rate as f64).max(f64::from(rs.off_roster_settle_days));
                assert_eq!(fixed(pass, 1), fixed_of(&w["passDays"], 1), "{k}");
            }
            Err(growth) => {
                assert!(w["accounts"].is_null(), "{k}");
                assert_eq!(*growth, big(&w["growthPerDay"]), "{k}");
            }
        }
    }
    let lease = *lists[0].3.as_ref().unwrap();
    let pass = &b["offRosterPass"];
    assert_eq!(pass.as_object().unwrap().len(), 3, "the empty list has no bound");
    for (k, accounts) in [("10k", 10_000), ("100k", 100_000), ("lease", lease)] {
        let (normal, worst) = off_roster_pass(&rs, accounts);
        let c = &pass[k];
        assert_eq!(big(&c["accounts"]), accounts, "{k}");
        assert_eq!(fixed(normal, 1), fixed_of(&c["normalDays"], 1), "{k}");
        assert_eq!(fixed(worst, 1), fixed_of(&c["worstDays"], 1), "{k}");
    }
    // A day of the roster's whole churn with no raise, and the walk on it
    // at five shares: its light-day and churn-day rates, the churn it
    // can't keep up with, the list's bound where it can, and on the worst
    // day its share and the roster scan's of the room left, the scan's pass
    // over the vector's figure at the candidate bound.
    let c = &b["churnDay"];
    let churn = rs.churn_day_work();
    assert_eq!((churn, churn * 10_000 / day), (big(&c["work"]), big(&c["shareBps"])));
    let scan = big(&c["scanAtBound"]);
    let room = day - big(&worst["exclusionOff"]["ru"]);
    let k = u128::from(rs.max_roster_keys);
    let shares = c["byShare"].as_array().unwrap();
    assert_eq!(shares.len(), 5);
    for (row, bps) in shares.iter().zip([1_350u16, 2_000, 2_800, 3_000, 3_500]) {
        let r = Rules { off_roster_work_bps: bps, ..rs.clone() };
        let rate = r.off_roster_rate_at(churn);
        let bound = (rate > k).then(|| (90 * k * rate).div_ceil(rate - k));
        let walk = room * u128::from(bps) / 10_000;
        assert_eq!(
            (n(&row["offRosterWorkBps"]), r.off_roster_rate(), rate, k.saturating_sub(rate), bound),
            (
                u64::from(bps),
                Some(big(&row["lightDayRate"])),
                big(&row["churnDayRate"]),
                big(&row["maxChurnGrowthPerDay"]),
                row["boundAccounts"].as_u64().map(u128::from)
            ),
            "{bps}"
        );
        let wd = &row["worstDay"];
        let shares = (walk * 10_000 / day, (room - walk) * 10_000 / day);
        assert_eq!(shares, (big(&wd["walkBps"]), big(&wd["scanBps"])), "{bps}");
        assert_eq!(fixed(scan as f64 / (room - walk) as f64, 2), fixed_of(&wd["scanPassDays"], 2), "{bps}");
    }
}
